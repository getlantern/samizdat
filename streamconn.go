package samizdat

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	smallReadChunkSize = 4 * 1024
	largeReadChunkSize = 32 * 1024

	// drainForceTimeout bounds how long Close waits for the server to end the
	// stream cleanly before force-closing the reader. Draining to EOF rather
	// than sending RST_STREAM avoids an abrupt-reset fingerprint.
	drainForceTimeout = 5 * time.Second
)

var (
	smallReadChunkPool = sync.Pool{New: func() any { b := make([]byte, smallReadChunkSize); return &b }}
	largeReadChunkPool = sync.Pool{New: func() any { b := make([]byte, largeReadChunkSize); return &b }}
)

// streamConn wraps an io.ReadWriteCloser (typically an HTTP/2 stream body)
// as a net.Conn. Because the underlying stream body reads block in a way that
// a socket deadline cannot interrupt (the body is fed by a background HTTP/2
// frame-reader goroutine), a dedicated read pump owns all reads from rwc and
// Read selects the pump's output against the read deadline. This makes
// SetReadDeadline actually interrupt an in-flight blocked read.
type streamConn struct {
	rwc         io.ReadWriteCloser
	localAddr   net.Addr
	remoteAddr  net.Addr
	destination string

	readDeadline  *pipeDeadline
	writeDeadline *pipeDeadline

	readResults chan readResult
	readWaiting atomic.Bool
	done        chan struct{} // closed by Close; stops Read and drains the pump
	pumpDone    chan struct{} // closed when the pump goroutine exits

	// readMu protects the unread tail and sticky terminal error.
	readMu  sync.Mutex
	readBuf []byte
	readErr error

	closeOnce    sync.Once
	rwcCloseOnce sync.Once
	mu           sync.Mutex
	closed       bool
}

// A readResult transfers ownership of buf to the receiver.
type readResult struct {
	buf *[]byte
	n   int
	err error
}

// newStreamConn creates a net.Conn backed by the given ReadWriteCloser.
func newStreamConn(rwc io.ReadWriteCloser, localAddr, remoteAddr net.Addr, destination string) *streamConn {
	sc := &streamConn{
		rwc:           rwc,
		localAddr:     localAddr,
		remoteAddr:    remoteAddr,
		destination:   destination,
		readDeadline:  newPipeDeadline(),
		writeDeadline: newPipeDeadline(),
		readResults:   make(chan readResult),
		done:          make(chan struct{}),
		pumpDone:      make(chan struct{}),
	}
	go sc.readLoop()
	return sc
}

// readLoop owns reads from rwc until it reaches a terminal error, even after Close.
func (sc *streamConn) readLoop() {
	defer close(sc.pumpDone)
	full := false
	for {
		var res readResult
		// The HTTP/2 response body waits for data on a zero-length read.
		_, res.err = sc.rwc.Read(nil)
		if res.err == nil {
			pool := &smallReadChunkPool
			if full || sc.readWaiting.Load() {
				pool = &largeReadChunkPool
			}
			res.buf = pool.Get().(*[]byte)
			res.n, res.err = sc.rwc.Read(*res.buf)
			full = res.n == len(*res.buf)
			if res.n == 0 && res.err == nil {
				pool.Put(res.buf)
				continue
			}
		}
		// Final data and its error share one send: a second could block forever
		// on a caller that takes the data but never reads again or closes.
		select {
		case sc.readResults <- res:
		case <-sc.done:
			putReadChunk(res.buf)
		}
		if res.err != nil {
			return
		}
	}
}

func putReadChunk(buf *[]byte) {
	switch {
	case buf == nil:
	case len(*buf) == largeReadChunkSize:
		largeReadChunkPool.Put(buf)
	default:
		smallReadChunkPool.Put(buf)
	}
}

func (sc *streamConn) Read(b []byte) (int, error) {
	// Per io.Reader/net.Conn convention a zero-length read returns immediately
	// and must not block on the pump, deadline, or done channels.
	if len(b) == 0 {
		return 0, nil
	}

	sc.readMu.Lock()
	defer sc.readMu.Unlock()

	// Once closed, reads stop promptly with an error rather than draining any
	// buffered tail or sticky error (net.Conn semantics).
	select {
	case <-sc.done:
		return 0, net.ErrClosed
	default:
	}

	// An already-expired deadline takes precedence over buffered or new data.
	select {
	case <-sc.readDeadline.wait():
		return 0, &timeoutError{}
	default:
	}

	if len(sc.readBuf) > 0 {
		n := copy(b, sc.readBuf)
		if n == len(sc.readBuf) {
			sc.readBuf = nil
		} else {
			sc.readBuf = sc.readBuf[n:]
		}
		return n, nil
	}
	if sc.readErr != nil {
		return 0, sc.readErr
	}

	var res readResult
	var err error
	sc.readWaiting.Store(true)
	select {
	case res = <-sc.readResults:
	case <-sc.readDeadline.wait():
		err = &timeoutError{}
	case <-sc.done:
		err = net.ErrClosed
	}
	sc.readWaiting.Store(false)
	if err != nil {
		return 0, err
	}
	if res.err != nil {
		sc.readErr = res.err
	}
	if res.n == 0 {
		putReadChunk(res.buf)
		return 0, sc.readErr
	}
	data := (*res.buf)[:res.n]
	n := copy(b, data)
	if n < res.n {
		// The tail must outlive the buffer's return to the pool.
		sc.readBuf = append([]byte(nil), data[n:]...)
	}
	putReadChunk(res.buf)
	return n, nil
}

func (sc *streamConn) Write(b []byte) (int, error) {
	select {
	case <-sc.done:
		return 0, net.ErrClosed
	case <-sc.writeDeadline.wait():
		return 0, &timeoutError{}
	default:
	}
	return sc.rwc.Write(b)
}

func (sc *streamConn) Close() error {
	sc.closeOnce.Do(func() {
		sc.mu.Lock()
		sc.closed = true
		sc.mu.Unlock()

		sc.readDeadline.set(time.Time{})
		sc.writeDeadline.set(time.Time{})

		close(sc.done)

		cw, canHalfClose := sc.rwc.(interface{ CloseWrite() error })
		if !canHalfClose {
			// Without half-close there's no way to elicit a clean remote EOF, so
			// draining would just block until the force timer. Close rwc now to
			// unblock the pump and release resources immediately.
			sc.closeRWC()
			return
		}

		// Half-close so the server ends the stream; the pump then drains the
		// response to EOF and the goroutine runs the graceful close once the
		// pump exits. The timer only aborts the read to unblock a stalled pump;
		// it must not run closeRWC's drain while the pump is still reading rwc.
		cw.CloseWrite()
		forceTimer := time.AfterFunc(drainForceTimeout, sc.abortRWC)
		go func() {
			<-sc.pumpDone
			forceTimer.Stop()
			sc.closeRWC()
		}()
	})
	return nil
}

// readAborter can force its read side closed to unblock a stalled read,
// bypassing the drain that Close performs.
type readAborter interface {
	abort()
}

// abortRWC unblocks a pump stalled in rwc.Read. A readAborter (the H2 stream)
// closes just its reader; a plain conn is closed outright, since that is its
// only way to interrupt a blocked read.
func (sc *streamConn) abortRWC() {
	if a, ok := sc.rwc.(readAborter); ok {
		a.abort()
		return
	}
	sc.closeRWC()
}

func (sc *streamConn) closeRWC() {
	sc.rwcCloseOnce.Do(func() { sc.rwc.Close() })
}

func (sc *streamConn) LocalAddr() net.Addr  { return sc.localAddr }
func (sc *streamConn) RemoteAddr() net.Addr { return sc.remoteAddr }

func (sc *streamConn) SetDeadline(t time.Time) error {
	sc.readDeadline.set(t)
	sc.writeDeadline.set(t)
	return nil
}

func (sc *streamConn) SetReadDeadline(t time.Time) error {
	sc.readDeadline.set(t)
	return nil
}

func (sc *streamConn) SetWriteDeadline(t time.Time) error {
	sc.writeDeadline.set(t)
	return nil
}

// CloseWrite performs a half-close on the write side of the connection,
// signaling EOF to the remote peer while keeping the read side open.
// This is critical for protocols like TLS where the server sends remaining
// data after the client signals it's done writing.
func (sc *streamConn) CloseWrite() error {
	sc.mu.Lock()
	closed := sc.closed
	sc.mu.Unlock()
	if closed {
		return nil
	}
	if cw, ok := sc.rwc.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// pipeDeadline is a net.Conn deadline whose expiry is observable on a channel,
// so a blocked Read can select against it. It follows the implementation of
// the standard library's net.Pipe deadline.
type pipeDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{} // closed when the deadline is reached; never nil
}

func newPipeDeadline() *pipeDeadline {
	return &pipeDeadline{cancel: make(chan struct{})}
}

// set arms the deadline. A zero time clears it.
func (d *pipeDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // a fired timer already closed cancel; drain it
	}
	d.timer = nil

	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}

	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		d.timer = time.AfterFunc(dur, func() { close(d.cancel) })
		return
	}

	// Deadline in the past: expire immediately.
	if !closed {
		close(d.cancel)
	}
}

// wait returns a channel that is closed when the deadline is reached.
func (d *pipeDeadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// timeoutError implements the net.Error interface for deadline timeouts.
type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }

// streamAddr implements net.Addr for H2 stream connections.
type streamAddr struct {
	network string
	address string
}

func (a *streamAddr) Network() string { return a.network }
func (a *streamAddr) String() string  { return a.address }
