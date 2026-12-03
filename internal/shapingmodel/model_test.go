package shapingmodel

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

func TestOpenRejectsCorruption(t *testing.T) {
	data, err := os.ReadFile("../../shaping_model.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(string(data)); err != nil {
		t.Fatal(err)
	}
	const offset = headerSize + 4*firstClient
	le := binary.LittleEndian
	t.Run("client-first offset at EOF", func(t *testing.T) {
		value := le.Uint32(data[offset:])
		defer le.PutUint32(data[offset:], value)
		le.PutUint32(data[offset:], uint32(len(data)))
		if _, err := Open(string(data)); err == nil || !strings.Contains(err.Error(), "row offset") {
			t.Fatalf("Open returned %v, want a row offset error", err)
		}
	})
	t.Run("incorrect outcome total", func(t *testing.T) {
		row := data[le.Uint32(data[offset:]):]
		total := le.Uint32(row)
		defer le.PutUint32(row, total)
		le.PutUint32(row, total+1)
		if _, err := Open(string(data)); err == nil || !strings.Contains(err.Error(), "outcome total") {
			t.Fatalf("Open returned %v, want an outcome total error", err)
		}
	})
}

func BenchmarkOpen(b *testing.B) {
	raw, err := os.ReadFile("../../shaping_model.bin")
	if err != nil {
		b.Fatal(err)
	}
	data := string(raw)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Open(data); err != nil {
			b.Fatal(err)
		}
	}
}
