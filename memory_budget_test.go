//go:build unix && !race

package samizdat

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	clientFixedBudgetBytes    = 122_000
	clientIdleBudgetBytes     = 42_000
	clientBurstBudgetBytes    = 233_000
	clientMemoryTunnels       = 50
	clientMemorySamples       = 5
	clientMemorySampleEnv     = "SAMIZDAT_TEST_CLIENT_MEMORY_SAMPLE"
	clientMemorySamplePrefix  = "memory-budget sample "
	clientMemorySampleTimeout = 45 * time.Second
)

type clientMemorySample struct {
	fixed, idle, burst int64
}

// TestClientMemoryBudget gates fixed and per-tunnel retained client heap.
func TestClientMemoryBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("measures retained heap with fresh client processes")
	}
	if os.Getenv(clientMemorySampleEnv) == "1" {
		sample := measureClientMemory(t)
		fmt.Printf("%s%d %d %d\n", clientMemorySamplePrefix, sample.fixed, sample.idle, sample.burst)
		return
	}

	samples := make([]clientMemorySample, clientMemorySamples)
	for i := range samples {
		samples[i] = runClientMemorySample(t)
	}
	median := medianClientMemory(samples)
	t.Logf("retained client heap (median of %d samples, %d tunnels): fixed=%d B, idle=%d B/tunnel, burst=%d B/tunnel",
		len(samples), clientMemoryTunnels, median.fixed, median.idle, median.burst)
	for _, metric := range []struct {
		name, unit       string
		measured, budget int64
	}{
		{"fixed", "B", median.fixed, clientFixedBudgetBytes},
		{"idle", "B/tunnel", median.idle, clientIdleBudgetBytes},
		{"burst", "B/tunnel", median.burst, clientBurstBudgetBytes},
	} {
		if metric.measured > metric.budget {
			t.Errorf("%s client heap exceeds budget: measured %d %s, budget %d %s",
				metric.name, metric.measured, metric.unit, metric.budget, metric.unit)
		}
	}
}

// BenchmarkClientMemoryBudget reports retained heap, with idle and burst costs per tunnel.
func BenchmarkClientMemoryBudget(b *testing.B) {
	if testing.Short() {
		b.Skip("measures retained heap with fresh client processes")
	}
	var samples []clientMemorySample
	for b.Loop() {
		samples = append(samples, runClientMemorySample(b))
	}
	median := medianClientMemory(samples)
	b.ReportMetric(float64(median.fixed), "fixed-bytes")
	b.ReportMetric(float64(median.idle), "bytes/tunnel")
	b.ReportMetric(float64(median.burst), "burst-bytes")
	b.ReportMetric(0, "ns/op")
}

func runClientMemorySample(t testing.TB) clientMemorySample {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), clientMemorySampleTimeout)
	defer cancel()
	// A fresh process includes the one-time shaping model in the fixed cost.
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestClientMemoryBudget$")
	cmd.Env = append(os.Environ(), clientMemorySampleEnv+"=1", "SAMIZDAT_TEST_LEGACY_CLIENTS=")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("client memory subprocess: %v\n%s", err, out)
	}
	for line := range strings.Lines(string(out)) {
		if values, ok := strings.CutPrefix(line, clientMemorySamplePrefix); ok {
			var sample clientMemorySample
			if _, err := fmt.Sscanf(values, "%d %d %d", &sample.fixed, &sample.idle, &sample.burst); err != nil {
				t.Fatalf("parse client memory subprocess sample: %v\n%s", err, out)
			}
			return sample
		}
	}
	t.Fatalf("client memory subprocess returned no sample:\n%s", out)
	return clientMemorySample{}
}

func medianClientMemory(samples []clientMemorySample) clientMemorySample {
	byMetric := make([]int64, len(samples))
	median := func(metric func(clientMemorySample) int64) int64 {
		for i, sample := range samples {
			byMetric[i] = metric(sample)
		}
		slices.Sort(byMetric)
		return (byMetric[(len(byMetric)-1)/2] + byMetric[len(byMetric)/2]) / 2
	}
	return clientMemorySample{
		fixed: median(func(s clientMemorySample) int64 { return s.fixed }),
		idle:  median(func(s clientMemorySample) int64 { return s.idle }),
		burst: median(func(s clientMemorySample) int64 { return s.burst }),
	}
}

func measureClientMemory(t *testing.T) clientMemorySample {
	t.Helper()
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		t.Fatalf("client/server socket pair: %v", err)
	}
	serverFile := os.NewFile(uintptr(fds[1]), "memory-server-conn")
	defer serverFile.Close()
	if err := syscall.SetNonblock(fds[0], true); err != nil {
		syscall.Close(fds[0])
		t.Fatalf("client socket: %v", err)
	}
	clientFile := os.NewFile(uintptr(fds[0]), "memory-client-conn")
	t.Cleanup(func() { clientFile.Close() })
	p, config := startBenchServerProcess(t, serverFile, "SAMIZDAT_BENCH_LEAN=")
	serverFile.Close()
	var dialed atomic.Bool
	config.Dialer = func(context.Context, string, string) (net.Conn, error) {
		if dialed.Swap(true) {
			return nil, fmt.Errorf("memory workload requires one connection")
		}
		return benchSocket{clientFile}, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), clientMemorySampleTimeout)
	defer cancel()

	config.applyDefaults()
	burstSize := min(config.MaxReceiveBufferPerStream, config.MaxReceiveBufferPerConn/clientMemoryTunnels)
	burstDest := fmt.Sprintf("mem:%d:%d", burstSize, 16<<10)
	var tunnels [clientMemoryTunnels]net.Conn
	baseline := retainedClientHeap()

	client, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	p.client = client
	bootstrap, err := client.DialContext(ctx, "tcp", "ul")
	if err != nil {
		t.Fatalf("open bootstrap tunnel: %v", err)
	}
	if err := bootstrap.Close(); err != nil {
		t.Fatalf("close bootstrap tunnel: %v", err)
	}
	client.pool.mu.Lock()
	if len(client.pool.transports) != 1 {
		client.pool.mu.Unlock()
		t.Fatal("bootstrap did not leave one pooled connection")
	}
	transport := client.pool.transports[0]
	client.pool.mu.Unlock()
	cc := transport.pool.clientConn()
	for cc.State().StreamsActive != 0 || transport.streamCount() != 0 {
		if ctx.Err() != nil {
			t.Fatalf("wait for bootstrap tunnel to close: %v", ctx.Err())
		}
		runtime.Gosched()
	}
	if err := cc.Ping(ctx); err != nil {
		t.Fatalf("ping pooled connection: %v", err)
	}
	fixed := retainedClientHeap()

	for i := range tunnels {
		conn, err := client.DialContext(ctx, "tcp", burstDest)
		if err != nil {
			t.Fatalf("open tunnel %d: %v", i, err)
		}
		tunnels[i] = conn
	}
	if active := cc.State().StreamsActive; active != len(tunnels) {
		t.Fatalf("pooled connection has %d active tunnels, want %d", active, len(tunnels))
	}
	idle := retainedClientHeap()

	for i, conn := range tunnels {
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatalf("start burst on tunnel %d: %v", i, err)
		}
		if !p.out.Scan() || p.out.Text() != benchBurstReady {
			t.Fatalf("wait for server to finish burst on tunnel %d: got %q, scan error %v", i, p.out.Text(), p.out.Err())
		}
	}
	// The ping ACK follows the server's flushed DATA on the wire.
	if err := cc.Ping(ctx); err != nil {
		t.Fatalf("ping after server bursts: %v", err)
	}
	burst := retainedClientHeap()
	runtime.KeepAlive(tunnels)

	return clientMemorySample{
		fixed: fixed - baseline,
		idle:  (idle - fixed) / clientMemoryTunnels,
		burst: (burst - fixed) / clientMemoryTunnels,
	}
}

func retainedClientHeap() int64 {
	// Two collections drop buffers kept only by sync.Pool.
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}
