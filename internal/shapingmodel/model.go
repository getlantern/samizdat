package shapingmodel

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
)

const (
	magic         = "SZP\x02"
	headerSize    = len(magic) + 1
	rowHeaderSize = 6
)

// Position directories use little-endian uint32 fields and zero for absent offsets.
const (
	lookupOffset = iota
	lookupLength
	binsOffset
	binCount
	rowsOffset
	rowWidth
	first
	firstClient
	fallbackServer
	fallbackClient
	fallbackFirstClient
	positionEnd
	positionFields
)

// MaxPacket is the IPv4 MSS for a 1,500-byte MTU with TCP timestamps.
const MaxPacket = 1448

// Model is a read-only view of the packed shaping tables.
type Model string

// Open validates the packed tables without copying them.
func Open(data string) (Model, error) {
	if len(data) < headerSize || data[:len(magic)] != magic {
		return "", errors.New("shaping model: bad packed header")
	}
	n := int(data[len(magic)])
	start := headerSize + 4*positionFields*n
	if n == 0 || len(data) < start || len(data) > math.MaxInt32 {
		return "", errors.New("shaping model: bad position directory")
	}
	model := Model(data)
	var refs [2 * (MaxPacket + 1)]uint32
	for i := range n {
		p := model.position(i)
		end := p.field(positionEnd)
		if end <= start || end > len(data) {
			return "", fmt.Errorf("shaping model position %d: invalid extent", i)
		}
		if err := p.validate(start, end, i == 0, refs[:0]); err != nil {
			return "", fmt.Errorf("shaping model position %d: %w", i, err)
		}
		start = end
	}
	if start != len(data) {
		return "", errors.New("shaping model: trailing packed data")
	}
	return model, nil
}

func u16(data string) uint16 {
	_ = data[1]
	return uint16(data[0]) | uint16(data[1])<<8
}

func u32(data string) uint32 {
	_ = data[3]
	return uint32(data[0]) | uint32(data[1])<<8 | uint32(data[2])<<16 | uint32(data[3])<<24
}

func u64(data string) uint64 {
	return uint64(u32(data)) | uint64(u32(data[4:]))<<32
}

type position struct {
	data   string
	fields string
}

func (m Model) position(i int) position {
	start := headerSize + 4*positionFields*i
	return position{string(m), string(m)[start : start+4*positionFields]}
}

func (p position) field(index int) int {
	return int(u32(p.fields[4*index:]))
}

func (p position) row(dir, size int) int {
	if n := p.field(lookupLength); n != 0 {
		i := min(max(size, 1), n) - 1
		size = int(u16(p.data[p.field(lookupOffset)+2*i:]))
	}
	width := p.field(rowWidth)
	if size >= width {
		return 0
	}
	return int(u32(p.data[p.field(rowsOffset)+4*(dir*width+size):]))
}

func (p position) size(rng *rand.Rand, value uint16) int {
	bins := p.field(binsOffset)
	if bins == 0 {
		return int(value)
	}
	offset := int(u32(p.data[bins+4*int(value):]))
	bin := p.data[offset:]
	n := int(u16(bin))
	if n == 0 {
		return 1
	}
	entries := bin[2 : 2+10*n]
	total := u64(entries[len(entries)-8:])
	if total == 0 {
		return 1
	}
	r := rng.Uint64N(total)
	i := sort.Search(n, func(i int) bool { return u64(entries[10*i+2:]) > r })
	return int(u16(entries[10*i:]))
}

func sample(data string, offset int, rng *rand.Rand) (uint16, bool) {
	if offset == 0 {
		return 0, false
	}
	total := u32(data[offset:])
	if total == 0 {
		return 0, false
	}
	r := uint32(rng.Uint64N(uint64(total)))
	for entry := offset + rowHeaderSize; ; entry += 4 {
		weight := uint32(u16(data[entry+2:]))
		if r < weight {
			return u16(data[entry:]), true
		}
		r -= weight
	}
}

// Schedule draws signed packet sizes, positive for client to server.
func (m Model) Schedule(rng *rand.Rand, n int, clientFirst bool) []int {
	n = min(n, int(m[len(magic)]))
	sched := make([]int, 0, n)
	var prevDir, prevSize int
	for i := range n {
		p := m.position(i)
		fallback := p.field(fallbackServer + prevDir)
		var row int
		if i == 0 {
			row = p.field(first)
			if clientFirst {
				row = p.field(firstClient)
				fallback = p.field(fallbackFirstClient)
			}
		} else {
			row = p.row(prevDir, prevSize)
		}
		outcome, ok := sample(p.data, row, rng)
		if !ok {
			outcome, _ = sample(p.data, fallback, rng)
		}
		prevDir = int(outcome >> 15)
		// Zero cannot encode the packet's direction in the signed schedule.
		prevSize = max(1, p.size(rng, outcome&0x7fff))
		size := prevSize
		if prevDir == 0 {
			size = -size
		}
		sched = append(sched, size)
	}
	return sched
}
