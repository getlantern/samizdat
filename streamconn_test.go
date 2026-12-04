package samizdat

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type pumpTestBody struct {
	nopWriteCloser
	read   func([]byte) (int, error)
	closed chan struct{}
}

func (b *pumpTestBody) Read(p []byte) (int, error) { return b.read(p) }
func (b *pumpTestBody) Close() error {
	close(b.closed)
	return nil
}

func newPumpTestConn(t *testing.T, body *pumpTestBody) *streamConn {
	t.Helper()
	sc := newStreamConn(body, nil, nil, "")
	t.Cleanup(func() {
		sc.Close()
		<-sc.pumpDone
	})
	return sc
}

func TestStreamConnIdlePumpBuffer(t *testing.T) {
	const tunnels = 64
	sizes := make(chan int, tunnels)
	for range tunnels {
		body := &pumpTestBody{closed: make(chan struct{})}
		body.read = func(p []byte) (int, error) {
			sizes <- cap(p)
			<-body.closed
			return 0, io.EOF
		}
		newPumpTestConn(t, body)
	}
	var total int
	for range tunnels {
		total += <-sizes
	}
	if total != 0 {
		t.Fatalf("%d idle pumps retain %d bytes, want zero", tunnels, total)
	}
}

func TestStreamConnStalledConsumerPumpBuffer(t *testing.T) {
	body := &pumpTestBody{closed: make(chan struct{})}
	sizes := make(chan int, 1)
	readData := false
	body.read = func(p []byte) (int, error) {
		if readData {
			<-body.closed
			return 0, io.EOF
		}
		if len(p) == 0 {
			return 0, nil
		}
		readData = true
		clear(p)
		sizes <- cap(p)
		return len(p), nil
	}
	newPumpTestConn(t, body)
	if size := <-sizes; size > 4<<10 {
		t.Fatalf("stalled pump retains %d bytes, want at most 4096", size)
	}
}

func TestStreamConnIdlePumpBufferAfterFullRead(t *testing.T) {
	body := &pumpTestBody{closed: make(chan struct{})}
	sizes := make(chan int, 2)
	readData := false
	body.read = func(p []byte) (int, error) {
		if readData {
			sizes <- cap(p)
			<-body.closed
			return 0, io.EOF
		}
		if len(p) == 0 {
			return 0, nil
		}
		readData = true
		sizes <- cap(p)
		clear(p)
		return len(p), nil
	}
	sc := newPumpTestConn(t, body)
	size := <-sizes
	var b [largeReadChunkSize]byte
	if n, err := sc.Read(b[:]); n != size || err != nil {
		t.Fatalf("full read = (%d, %v), want (%d, nil)", n, err, size)
	}
	if size := <-sizes; size != 0 {
		t.Fatalf("idle pump after a full read retains %d bytes, want zero", size)
	}
}

func TestStreamConnPumpBufferSizesAfterData(t *testing.T) {
	sizes := make(chan int, 4)
	body := &pumpTestBody{closed: make(chan struct{})}
	reads := 0
	body.read = func(p []byte) (int, error) {
		reads++
		sizes <- cap(p)
		switch reads {
		case 1, 3:
			return 0, nil
		case 2:
			clear(p)
			return len(p), nil
		case 4:
			return copy(p, "x"), nil
		default:
			return 0, io.EOF
		}
	}
	sc := newPumpTestConn(t, body)
	var b [32 << 10]byte
	for i, want := range []int{0, 4 << 10, 0, 32 << 10, 0} {
		if got := <-sizes; got != want {
			t.Fatalf("pump buffer = %d bytes, want %d", got, want)
		}
		if i == 1 || i == 3 {
			if _, err := sc.Read(b[:]); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range 2 {
		if n, err := sc.Read(b[:]); n != 0 || err != io.EOF {
			t.Fatalf("read after empty probe returned EOF = (%d, %v), want (0, EOF)", n, err)
		}
	}
}

func TestStreamConnPumpNonblockingEmptyRead(t *testing.T) {
	body := &pumpTestBody{closed: make(chan struct{})}
	readStarted := make(chan struct{})
	dataReady := make(chan struct{})
	var probes int
	body.read = func(p []byte) (int, error) {
		if len(p) == 0 {
			probes++
			if probes > 1 {
				return 0, io.ErrNoProgress
			}
			return 0, nil
		}
		close(readStarted)
		select {
		case <-dataReady:
			return copy(p, "x"), io.EOF
		case <-body.closed:
			return 0, io.EOF
		}
	}
	sc := newPumpTestConn(t, body)
	select {
	case <-readStarted:
		close(dataReady)
	case res := <-sc.readResults:
		t.Fatalf("pump returned %v without attempting a data read", res.err)
	}
	var b [1]byte
	if n, err := sc.Read(b[:]); n != 1 || err != nil || b[0] != 'x' {
		t.Fatalf("read after empty probe = (%d, %v, %q), want (1, nil, 'x')", n, err, b)
	}
	<-sc.pumpDone
	if probes != 1 {
		t.Fatalf("made %d empty reads before reading data, want one", probes)
	}
}

func TestStreamConnPumpBufferOwnership(t *testing.T) {
	const first, last = 'a', 'p'
	firstTail := make(chan *byte, 1)
	secondRead := make(chan struct{})
	body := &pumpTestBody{closed: make(chan struct{})}
	firstRead := true
	body.read = func(p []byte) (int, error) {
		if len(p) == 0 {
			return 0, nil
		}
		if firstRead {
			firstRead = false
			firstTail <- &p[1]
			return copy(p, "abcdefgh"), nil
		}
		n := copy(p, "ijklmnop")
		close(secondRead)
		return n, io.EOF
	}
	sc := newPumpTestConn(t, body)
	var one [1]byte
	if n, err := sc.Read(one[:]); n != 1 || err != nil || one[0] != first {
		t.Fatalf("first read = (%d, %v, %q)", n, err, one[0])
	}
	<-secondRead
	if len(sc.readBuf) == 0 || &sc.readBuf[0] == <-firstTail {
		t.Fatal("unread tail aliases the buffer returned to the pump pool")
	}

	readers := func(read func(i int)) {
		var wg sync.WaitGroup
		wg.Add(2)
		start := make(chan struct{})
		for i := range 2 {
			go func() {
				defer wg.Done()
				<-start
				read(i)
			}()
		}
		close(start)
		wg.Wait()
	}

	sc.SetReadDeadline(time.Unix(1, 0))
	readers(func(_ int) {
		var b [1]byte
		n, err := sc.Read(b[:])
		var timeout net.Error
		if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Errorf("read with an expired deadline = (%d, %v), want (0, timeout)", n, err)
		}
	})
	sc.SetReadDeadline(time.Time{})

	var seen [2][256]int
	readers(func(i int) {
		var b [1]byte
		for {
			n, err := sc.Read(b[:])
			if n > 0 {
				seen[i][b[0]]++
			}
			if err == io.EOF {
				return
			}
			if err != nil {
				t.Errorf("read after clearing deadline: %v", err)
				return
			}
		}
	})
	for b := range seen[0] {
		count := seen[0][b] + seen[1][b]
		if want := b > first && b <= last; count > 1 || (count == 1) != want {
			t.Errorf("received byte %q %d times, expected present: %t", byte(b), count, want)
		}
	}
}
