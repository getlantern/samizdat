package shapingmodel

import (
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// PackGzip converts a gzipped SZSM v1 model into the read-only sampling layout.
func PackGzip(input io.Reader) ([]byte, error) {
	zr, err := gzip.NewReader(input)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	return Pack(raw)
}

// Pack converts an uncompressed SZSM v1 model into the read-only sampling layout.
//
// The little-endian source starts with "SZSM", version 1 (u8), and a position
// count (u8). Each position contains the following fields in order.
//
//   - Size kind (u8). Kind 0 uses exact sizes. Kind 1 has a lookup length
//     (u16), lookup[size-1] = bin (u16), then a bin count (u16). Each bin
//     has a value count (u16) followed by (value u16, count u32) pairs.
//   - Row count (u16), then rows keyed by previous direction (u8, 0xff for
//     none) and previous size or bin (u16) under this position's quantizer.
//     Each key is followed by its outcomes.
//   - Fallback outcomes for a previous server packet, then a client packet.
//
// An outcome list starts with a count (u16) followed by
// (direction<<15 | size-or-bin, weight) pairs of u16s.
// Direction 1 means client to server.
func Pack(raw []byte) ([]byte, error) {
	if len(raw) < 6 || string(raw[:5]) != "SZSM\x01" || raw[5] == 0 {
		return nil, errors.New("shaping model: bad SZSM v1 header")
	}
	src := source{data: raw[6:]}
	n := int(raw[5])
	data := make([]byte, headerSize+4*positionFields*n, len(raw)+4*positionFields*n)
	copy(data, magic)
	data[len(magic)] = raw[5]
	for i := range n {
		var fields [positionFields]int
		var err error
		data, fields, err = packPosition(data, &src, i == 0)
		if err != nil {
			return nil, fmt.Errorf("shaping model position %d: %w", i, err)
		}
		if len(data) > math.MaxInt32 {
			return nil, errors.New("shaping model: packed model exceeds offset range")
		}
		fields[positionEnd] = len(data)
		for j, field := range fields {
			binary.LittleEndian.PutUint32(data[headerSize+4*(positionFields*i+j):], uint32(field))
		}
	}
	if len(src.data) != 0 {
		return nil, fmt.Errorf("shaping model: %d trailing bytes", len(src.data))
	}
	return data, nil
}

type source struct {
	data []byte
	err  error
}

func (s *source) take(n int) []byte {
	if s.err != nil {
		return nil
	}
	if n > len(s.data) {
		s.err = io.ErrUnexpectedEOF
		return nil
	}
	data := s.data[:n]
	s.data = s.data[n:]
	return data
}

func (s *source) byte() byte {
	if data := s.take(1); data != nil {
		return data[0]
	}
	return 0
}

func (s *source) count() int {
	if data := s.take(2); data != nil {
		return int(binary.LittleEndian.Uint16(data))
	}
	return 0
}

func packPosition(data []byte, src *source, initial bool) ([]byte, [positionFields]int, error) {
	var fields [positionFields]int
	le := binary.LittleEndian
	width := MaxPacket + 1
	var usableBins []bool
	switch src.byte() {
	case 0:
	case 1:
		n := src.count()
		lookup := src.take(2 * n)
		width = src.count()
		if src.err != nil {
			return nil, fields, src.err
		}
		if n == 0 {
			return nil, fields, errors.New("empty size lookup")
		}
		for entry := 0; entry < len(lookup); entry += 2 {
			if bin := int(le.Uint16(lookup[entry:])); bin >= width {
				return nil, fields, fmt.Errorf("lookup refers to bin %d of %d", bin, width)
			}
		}
		fields[lookupOffset], fields[lookupLength] = len(data), n
		data = append(data, lookup...)
		fields[binsOffset] = len(data)
		fields[binCount] = width
		data = append(data, make([]byte, 4*width)...)
		usableBins = make([]bool, width)
		for i := range width {
			le.PutUint32(data[fields[binsOffset]+4*i:], uint32(len(data)))
			var total uint64
			data, total = packBin(data, src.take(6*src.count()))
			usableBins[i] = total > 0
		}
	default:
		return nil, fields, errors.New("unknown size kind")
	}
	if !initial {
		fields[rowsOffset], fields[rowWidth] = len(data), width
		data = append(data, make([]byte, 8*width)...)
	}
	for range src.count() {
		dir, key := src.byte(), src.count()
		entries := src.take(4 * src.count())
		offset := len(data)
		var err error
		data, err = packOutcomes(data, entries, usableBins, false)
		if err != nil {
			return nil, fields, err
		}
		switch {
		case initial && dir == 0xff:
			fields[first], fields[firstClient] = offset, len(data)
			data, err = packOutcomes(data, entries, usableBins, true)
			if err != nil {
				return nil, fields, err
			}
		case !initial && dir <= 1 && key < width:
			le.PutUint32(data[fields[rowsOffset]+4*(int(dir)*width+key):], uint32(offset))
		}
	}
	for dir := range 2 {
		entries := src.take(4 * src.count())
		fields[fallbackServer+dir] = len(data)
		var err error
		data, err = packOutcomes(data, entries, usableBins, false)
		if err != nil {
			return nil, fields, err
		}
		if initial && dir == 0 {
			fields[fallbackFirstClient] = len(data)
			data, err = packOutcomes(data, entries, usableBins, true)
			if err != nil {
				return nil, fields, err
			}
		}
	}
	if src.err != nil {
		return nil, fields, src.err
	}
	if initial && fields[first] == 0 {
		return nil, fields, errors.New("no row for the first position")
	}
	return data, fields, nil
}

func packBin(data, entries []byte) ([]byte, uint64) {
	le := binary.LittleEndian
	offset := len(data)
	data = le.AppendUint16(data, 0)
	var count uint16
	var total uint64
	for entry := 0; entry < len(entries); entry += 6 {
		value := le.Uint16(entries[entry:])
		if value > MaxPacket {
			continue
		}
		total += uint64(le.Uint32(entries[entry+2:]))
		data = le.AppendUint16(data, value)
		data = le.AppendUint64(data, total)
		count++
	}
	le.PutUint16(data[offset:], count)
	return data, total
}

func packOutcomes(data, entries []byte, usableBins []bool, clientOnly bool) ([]byte, error) {
	le := binary.LittleEndian
	offset := len(data)
	data = append(data, make([]byte, rowHeaderSize)...)
	var total uint32
	var count uint16
	for entry := 0; entry < len(entries); entry += 4 {
		value := int(le.Uint16(entries[entry:]) & 0x7fff)
		if usableBins == nil {
			if value > MaxPacket {
				continue
			}
		} else {
			if value >= len(usableBins) {
				return nil, fmt.Errorf("outcome refers to bin %d of %d", value, len(usableBins))
			}
			if !usableBins[value] {
				continue
			}
		}
		if clientOnly && entries[entry+1]&0x80 == 0 {
			continue
		}
		total += uint32(le.Uint16(entries[entry+2:]))
		count++
		data = append(data, entries[entry:entry+4]...)
	}
	le.PutUint32(data[offset:], total)
	le.PutUint16(data[offset+4:], count)
	return data, nil
}
