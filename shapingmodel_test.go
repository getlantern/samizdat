package samizdat

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/getlantern/samizdat/internal/shapingmodel"
)

func TestShapingScheduleProtocolGolden(t *testing.T) {
	model, err := loadShapingModel()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	writeSchedule := func(schedule []int) {
		t.Helper()
		if len(schedule) != 10 {
			t.Fatalf("schedule length = %d, want 10", len(schedule))
		}
		var encoded [40]byte
		for i, size := range schedule {
			binary.LittleEndian.PutUint32(encoded[4*i:], uint32(int32(size)))
		}
		digest.Write(encoded[:])
	}
	for i := range uint64(8192) {
		var seed [32]byte
		binary.LittleEndian.PutUint64(seed[:], i)
		draw, err := shapingDraw(seed)
		if err != nil {
			t.Fatal(err)
		}
		writeSchedule(draw)
		for _, clientFirst := range []bool{false, true} {
			rng := rand.New(rand.NewChaCha8(seed))
			for range 2 {
				writeSchedule(model.schedule(rng, 10, clientFirst))
			}
		}
	}
	const wantDigest = "d8cbc16b6083a819f68f9659c4346e9e31e5d06d09832df8b2bcdf0d4d22424b"
	if got := fmt.Sprintf("%x", digest.Sum(nil)); got != wantDigest {
		t.Errorf("schedule digest = %s, want %s", got, wantDigest)
	}
	for _, tc := range []struct {
		seed byte
		want []int
	}{
		{0, []int{435, -897, 24, -24, 24, -24, 24, -24, 24, -24}},
		{1, []int{92, 310, 31, 39, -24, 24, -24, 24, -473, -31}},
		{2, []int{438, -521, 1388, 1388, 788, -31, -225, -24, 31, -31}},
	} {
		got, err := shapingDraw([32]byte{tc.seed})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("seed %d: schedule = %v, want %v", tc.seed, got, tc.want)
		}
	}
}

func TestShapingModelReproducible(t *testing.T) {
	source, err := os.Open("shaping_model.bin.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	packed, err := shapingmodel.PackGzip(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(packed, []byte(shapingModelData)) {
		t.Fatal("embedded model differs from packed source; run go generate .")
	}
}

func TestShapingModelMemory(t *testing.T) {
	const child = "SAMIZDAT_TEST_SHAPING_MEMORY"
	if os.Getenv(child) != "1" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(executable, "-test.run=^TestShapingModelMemory$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1", "GOMAXPROCS=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("memory probe: %v\n%s", err, output)
		}
		t.Logf("\n%s", output)
		return
	}
	snapshot := func() (runtime.MemStats, int64) {
		t.Helper()
		dirty := int64(-1)
		if runtime.GOOS == "linux" {
			raw, err := os.ReadFile("/proc/self/smaps_rollup")
			if err == nil {
				for line := range strings.Lines(string(raw)) {
					if value, ok := strings.CutPrefix(line, "Private_Dirty:"); ok {
						dirty, err = strconv.ParseInt(strings.Fields(value)[0], 10, 64)
						if err != nil {
							t.Fatal(err)
						}
						dirty *= 1024
						break
					}
				}
			}
		}
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		return mem, dirty
	}
	snapshot()
	runtime.GC()
	before, beforeDirty := snapshot()
	if _, err := loadShapingModel(); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	after, afterDirty := snapshot()
	t.Logf("HeapAlloc delta = %d B; HeapInuse delta = %d B",
		int64(after.HeapAlloc)-int64(before.HeapAlloc), int64(after.HeapInuse)-int64(before.HeapInuse))
	if beforeDirty >= 0 && afterDirty >= 0 {
		t.Logf("Private_Dirty delta = %d B", afterDirty-beforeDirty)
	} else if runtime.GOOS == "linux" {
		t.Log("Private_Dirty unavailable")
	}
}

func BenchmarkShapingModelSchedule(b *testing.B) {
	model, err := loadShapingModel()
	if err != nil {
		b.Fatal(err)
	}
	rng := rand.New(rand.NewChaCha8([32]byte{}))
	b.ReportAllocs()
	for b.Loop() {
		model.schedule(rng, shapingPackets, true)
	}
}

func BenchmarkShapingModelDraw(b *testing.B) {
	if _, err := loadShapingModel(); err != nil {
		b.Fatal(err)
	}
	var seed [32]byte
	b.ReportAllocs()
	for i := uint64(0); b.Loop(); i++ {
		binary.LittleEndian.PutUint64(seed[:], i)
		if _, err := shapingDraw(seed); err != nil {
			b.Fatal(err)
		}
	}
}
