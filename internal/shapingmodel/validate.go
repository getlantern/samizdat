package shapingmodel

import (
	"errors"
	"math"
	"slices"
)

func (p position) validate(start, end int, initial bool, refs []uint32) error {
	rowEnd := p.field(fallbackServer)
	if rowEnd < start || rowEnd >= end {
		return errors.New("invalid fallback row offset")
	}
	cursor, width, err := p.validateSizes(start, rowEnd)
	if err != nil {
		return err
	}
	if initial {
		if p.field(rowsOffset) != 0 || p.field(rowWidth) != 0 {
			return errors.New("invalid first position row index")
		}
		for _, offset := range [2]int{p.field(first), p.field(firstClient)} {
			if offset < cursor || offset >= rowEnd {
				return errors.New("invalid first row offset")
			}
			refs = append(refs, uint32(offset))
		}
	} else {
		if p.field(first) != 0 || p.field(firstClient) != 0 || p.field(fallbackFirstClient) != 0 {
			return errors.New("invalid first row offset")
		}
		if p.field(rowsOffset) != cursor || p.field(rowWidth) != width || 8*width > rowEnd-cursor {
			return errors.New("invalid row index extent")
		}
		for range 2 * width {
			if offset := u32(p.data[cursor:]); offset != 0 {
				refs = append(refs, offset)
			}
			cursor += 4
		}
	}

	slices.Sort(refs)
	// Superseded rows still occupy space in the packed table.
	for cursor < rowEnd {
		if len(refs) > 0 && refs[0] < uint32(cursor) {
			return errors.New("invalid row offset")
		}
		for len(refs) > 0 && refs[0] == uint32(cursor) {
			refs = refs[1:]
		}
		n, err := validateRow(p.data[cursor:rowEnd], width)
		if err != nil {
			return err
		}
		cursor += n
	}
	if len(refs) > 0 {
		return errors.New("invalid row offset")
	}

	fallbacks := [4]int{rowEnd, p.field(fallbackClient), end}
	limits := fallbacks[:3]
	if initial {
		fallbacks = [4]int{rowEnd, p.field(fallbackFirstClient), p.field(fallbackClient), end}
		limits = fallbacks[:]
	}
	for i := 0; i+1 < len(limits); i++ {
		offset, limit := limits[i], limits[i+1]
		if limit <= offset || limit > end {
			return errors.New("invalid fallback row offset")
		}
		n, err := validateRow(p.data[offset:limit], width)
		if err != nil {
			return err
		}
		if n != limit-offset {
			return errors.New("invalid fallback row extent")
		}
	}
	return nil
}

func (p position) validateSizes(start, end int) (cursor, width int, err error) {
	n, bins := p.field(lookupLength), p.field(binCount)
	lookup, index := p.field(lookupOffset), p.field(binsOffset)
	if n == 0 && bins == 0 && lookup == 0 && index == 0 {
		return start, MaxPacket + 1, nil
	}
	if n <= 0 || n > math.MaxUint16 || bins <= 0 || bins > math.MaxUint16 ||
		lookup != start || 2*n > end-start || index != start+2*n || 4*bins > end-index {
		return 0, 0, errors.New("invalid quantizer extent")
	}
	for offset := start; offset < index; offset += 2 {
		if int(u16(p.data[offset:])) >= bins {
			return 0, 0, errors.New("invalid size lookup bin")
		}
	}
	cursor = index + 4*bins
	for i := range bins {
		if u32(p.data[index+4*i:]) != uint32(cursor) || end-cursor < 2 {
			return 0, 0, errors.New("invalid bin offset")
		}
		n := int(u16(p.data[cursor:]))
		cursor += 2
		if 10*n > end-cursor {
			return 0, 0, errors.New("invalid bin extent")
		}
		var previous uint64
		for range n {
			total := u64(p.data[cursor+2:])
			if u16(p.data[cursor:]) > MaxPacket || total < previous {
				return 0, 0, errors.New("invalid bin entry")
			}
			previous = total
			cursor += 10
		}
	}
	return cursor, bins, nil
}

func validateRow(data string, width int) (int, error) {
	if len(data) < rowHeaderSize {
		return 0, errors.New("truncated outcome row")
	}
	size := rowHeaderSize + 4*int(u16(data[4:]))
	if size > len(data) {
		return 0, errors.New("invalid outcome row extent")
	}
	var sum uint32
	for offset := rowHeaderSize; offset < size; offset += 4 {
		if int(u16(data[offset:])&0x7fff) >= width {
			return 0, errors.New("invalid outcome value")
		}
		sum += uint32(u16(data[offset+2:]))
	}
	if sum != u32(data) {
		return 0, errors.New("outcome total does not match entries")
	}
	return size, nil
}
