package samizdat

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The lean HTTP/2 server serves samizdat's CONNECT tunnels with the frames
// x/net's http2.Server sends, at a fraction of its CPU. x/net's server passes
// every write between three goroutines (the handler, its serve loop and a
// writeFrameAsync goroutine it starts per frame) and flushes each frame as its
// own TLS record and write syscall. Here a handler's Write appends frames to
// the connection's write buffer under a mutex, and one writer goroutine sends
// everything queued since its last write through TLS in a single socket
// write. The connection's goroutine reads frames and hands DATA straight to
// the stream.
//
// It implements the part of HTTP/2 samizdat's client, x/net's Transport,
// uses: CONNECT streams, flow control, SETTINGS, PING, RST_STREAM and GOAWAY.
// It never pushes and ignores priorities.

// The settings and windows the x/net server advertises (see newH2Server).
// The lean server copies them, so its SETTINGS frame is the same.
const (
	leanMaxReadFrameSize  = serverMaxReadFrameSize
	leanMaxHeaderListSize = http.DefaultMaxHeaderBytes + 32*10
	leanStreamRecvWindow  = serverStreamRecvWindow
	leanConnRecvWindow    = serverConnRecvWindow

	leanInitialPeerWindow = 65535 // until the client's SETTINGS says otherwise
	leanDefaultMaxFrame   = 16384 // the client sends no SETTINGS_MAX_FRAME_SIZE
	leanMaxWriteBuffer    = 512 << 10
	// The writer sends queued stream frames in chunks of about this size,
	// each one socket write, and sends any control frames queued meanwhile
	// ahead of the next chunk. A PING or SETTINGS acknowledgement or a
	// WINDOW_UPDATE then waits behind one chunk at most, not behind a full
	// write buffer, which on a slow link is seconds of a bulk download. No
	// DATA frame carries more, whatever frame size the client accepts, so
	// one frame can't make a chunk much larger.
	leanWriteChunk = 64 << 10
	// leanMaxStreamQueue caps one stream's share of the write buffer, so a
	// stream with a download to send can't keep the buffer full and a new
	// stream waiting for room.
	leanMaxStreamQueue = 256 << 10
	// leanTurn is how much of a stream's queue the writer takes in its
	// turn, in whole frames: a new stream waits behind at most this from
	// each of the others, while small frames still go out many at a time.
	leanTurn = 16 << 10
	// leanWakeRoom is how much room a download must have to be woken, so it
	// refills a good deal at a time rather than waking for every frame the
	// writer takes; another stream is woken as soon as what it's writing
	// fits. A stream counts as a download once it has queued leanBulk without
	// its queue sitting empty for leanBulkIdle, or while it has
	// leanWriteChunk queued.
	leanWakeRoom       = 192 << 10
	leanBulk           = 1 << 20
	leanBulkIdle       = time.Second
	leanReadBuffer     = 32 << 10
	leanFrameHeaderLen = 9
	leanMaxWindow      = 1<<31 - 1 // the largest a flow-control window may grow
	// An idle connection keeps write buffers up to this size and drops larger
	// ones, so thousands of idle connections don't each hold a burst's worth
	// while a busy one reuses its buffers write after write.
	leanIdleBufKeep = 64 << 10
	// leanIdleStreamBufKeep is how much of its queue buffer a stream keeps
	// when the connection goes idle.
	leanIdleStreamBufKeep = 4 << 10
	// leanIdleTrimDelay is how long the writer must have been idle before
	// its buffers are trimmed; trimming at every pause would make a busy
	// connection reallocate after each burst.
	leanIdleTrimDelay = time.Second
	// leanMaxQueuedControl caps the control frames (PING and SETTINGS
	// acknowledgements, RST_STREAM) the read loop may queue while the writer
	// hasn't sent them, as x/net's maxQueuedControlFrames does. A peer that
	// keeps sending frames that need an answer without reading ours would
	// otherwise grow the write buffer without bound.
	leanMaxQueuedControl = 10000
	// leanMaxHandlersFactor caps the streams whose handlers are still running,
	// counting ones already reset, at this many times MaxConcurrentStreams,
	// as x/net's server caps its handlers at 4x. Reset streams stop counting
	// against MaxConcurrentStreams, so without this cap a client could open
	// and reset streams in a loop ("rapid reset") and leave a handler running
	// for each.
	leanMaxHandlersFactor = 4
	// leanMaxBatch caps the records batchConn collects while a batch is being
	// sent. TLS can write records of its own then, such as KeyUpdate
	// replies, which no other limit bounds; past it the connection fails.
	leanMaxBatch = 4 * leanMaxWriteBuffer

	// leanCloseFlush bounds how long closing waits for the writer to send
	// what's queued, such as a GOAWAY, before closing the connection.
	leanCloseFlush   = time.Second
	leanDrainTimeout = 5 * time.Second
	// A WINDOW_UPDATE goes out once a quarter of a window has been consumed.
	leanWindowUpdateDivisor = 4
)

// leanPrefaceTimeout bounds how long a client may take to send its preface
// and first SETTINGS, as x/net's server does. A variable for tests.
var leanPrefaceTimeout = 10 * time.Second

var (
	errLeanBatchFull = errors.New("samizdat: too many TLS records pending")
	// A stream's Read or Write fails with these when its connection closes
	// or the client resets it. They match net.ErrClosed and ECONNRESET under
	// errors.Is, so a relay that ends this way counts as a normal close
	// (sing-box's E.IsClosed, for one) rather than as a transport failure.
	errLeanConnClosed  = &leanCloseError{"samizdat: connection closed", net.ErrClosed}
	errLeanStreamReset = &leanCloseError{"samizdat: stream reset by peer", syscall.ECONNRESET}
	errLeanProtocol    = errors.New("samizdat: HTTP/2 protocol error")
	errLeanFlow        = errors.New("samizdat: HTTP/2 flow control error")
	// errLeanCalm ends a connection whose peer exceeded a cap (queued
	// control frames, running handlers) with ENHANCE_YOUR_CALM, as x/net does.
	errLeanCalm = errors.New("samizdat: peer exceeded a limit")
)

// leanCloseError is an error with its own message that also matches the
// standard error it stands for.
type leanCloseError struct {
	msg string
	is  error
}

func (e *leanCloseError) Error() string { return e.msg }
func (e *leanCloseError) Unwrap() error { return e.is }

// serveLeanH2 serves HTTP/2 CONNECT tunnels on tlsConn until the peer goes
// away or the connection fails. bc is the batching layer beneath tlsConn.
func (s *Server) serveLeanH2(tlsConn net.Conn, bc *batchConn, rawConn net.Conn, shortID [8]byte) {
	base := context.WithValue(
		context.WithValue(context.Background(), sessionConnKey{}, rawConn),
		shortIDKey{}, shortID,
	)
	ctx, cancel := context.WithCancel(base)
	c := &leanConn{
		s:             s,
		conn:          tlsConn,
		bc:            bc,
		ctx:           ctx,
		cancel:        cancel,
		localAddr:     tlsConn.LocalAddr(),
		remoteAddr:    tlsConn.RemoteAddr(),
		streams:       make(map[uint32]*leanStream),
		maxStreams:    s.config.MaxConcurrentStreams,
		connSendWin:   leanInitialPeerWindow,
		peerInitWin:   leanInitialPeerWindow,
		peerMaxFrame:  leanDefaultMaxFrame,
		connRecvAvail: leanConnRecvWindow,
		hpackBuf:      new(bytes.Buffer),
		writerDone:    make(chan struct{}),
	}
	c.wcond = sync.NewCond(&c.mu)
	c.hpackEnc = hpack.NewEncoder(c.hpackBuf)
	c.serve()
}

type leanConn struct {
	s          *Server
	conn       net.Conn
	bc         *batchConn
	ctx        context.Context
	cancel     context.CancelFunc
	localAddr  net.Addr
	remoteAddr net.Addr

	// mu guards everything below and every leanStream's fields. wcond wakes
	// the writer when frames are queued. A stream waits on its own cond for
	// data, flow control and room in the write buffer.
	mu    sync.Mutex
	wcond *sync.Cond

	// wbuf holds the frames whose order on the connection matters: HEADERS,
	// whose HPACK encoding follows the order they're queued in, and
	// RST_STREAM, GOAWAY and the SETTINGS acknowledgement. The writer sends
	// them ahead of the streams' DATA, so a new stream's response goes out
	// at once rather than behind the data the other streams have queued.
	wbuf  []byte
	spare []byte // the writer's previous buffer, for reuse
	// sched holds the streams with DATA queued in their out buffers, in the
	// order the writer serves them: a frame from each in turn, so a stream
	// with a little to send isn't left behind one with a download's worth.
	// dataQueued counts the bytes queued in all of them, and dspare is the
	// writer's previous chunk of them, for reuse.
	sched      []*leanStream
	dataQueued int
	dspare     []byte
	// tookFrom are the streams the writer last took frames from, the ones
	// whose room in the write buffer it made.
	tookFrom []*leanStream
	// streamBufHeld is set once a stream's queue buffer grows past
	// leanIdleStreamBufKeep, so an idle connection trims it, and
	// drainTrimmedAt is when the writer last trimmed drained streams'.
	streamBufHeld  bool
	drainTrimmedAt time.Time
	// closedOut holds the streams finished with frames still queued, so a
	// RST_STREAM for one follows them.
	closedOut map[uint32]*leanStream
	// cbuf holds the control frames that have no place in the order of the
	// frames in wbuf (PING acknowledgements, WINDOW_UPDATE, the first
	// SETTINGS). The writer sends them ahead of wbuf, as x/net's server sends
	// control frames first. A SETTINGS acknowledgement is not one of them:
	// it tells the client its settings are in effect, so it must follow the
	// frames queued under the old ones. cspare is cbuf's previous buffer,
	// for reuse.
	cbuf   []byte
	cspare []byte
	closed bool
	// connWaiters are the streams waiting for connection-level send credit,
	// woken by the client's connection WINDOW_UPDATE.
	connWaiters []*leanStream
	// roomWaiters are the streams waiting for room in the write buffer,
	// woken when the writer takes it.
	roomWaiters []*leanStream
	// hdrWaiters are the streams waiting for wbuf to have room for their
	// HEADERS, woken when the writer takes it.
	hdrWaiters []*leanStream
	// writerIdle is set while the writer waits for frames; trimTimer trims
	// the buffers once it has stayed idle for leanIdleTrimDelay.
	writerIdle bool
	trimTimer  *time.Timer
	// queuedControl counts the control frames the read loop queued in wbuf
	// since the writer last took it, and queuedPriority those it queued in
	// cbuf since the writer last took that; see leanMaxQueuedControl.
	queuedControl  int
	queuedPriority int

	streams map[uint32]*leanStream
	// peekedStreamID is the highest stream ID of a HEADERS frame read so
	// far, including one that failed to decode; see goAway.
	peekedStreamID uint32
	// active counts the streams in streams that neither side has reset,
	// which are the ones MaxConcurrentStreams limits.
	active       int
	maxStreams   int
	lastStreamID uint32
	goingAway    bool

	connSendWin  int64 // what the client still lets us send on the connection
	peerInitWin  int64 // the client's SETTINGS_INITIAL_WINDOW_SIZE
	peerMaxFrame int

	// connRecvAvail is what the client may still send on the connection, and
	// connRecvUnacked what has been consumed but not yet returned to it.
	connRecvAvail   int64
	connRecvUnacked int64

	hpackEnc *hpack.Encoder
	hpackBuf *bytes.Buffer

	writerDone chan struct{} // closed when writeLoop returns
}

func (c *leanConn) serve() {
	defer c.close()
	go c.writeLoop()

	// x/net's server queues its SETTINGS and connection WINDOW_UPDATE before
	// it reads the client preface, and so does this. (x/net's writer can send
	// its SETTINGS ACK between the two; either order is valid HTTP/2.)
	c.mu.Lock()
	c.cbuf = appendSettings(c.cbuf, []http2.Setting{
		{ID: http2.SettingMaxFrameSize, Val: leanMaxReadFrameSize},
		{ID: http2.SettingMaxConcurrentStreams, Val: uint32(c.maxStreams)},
		{ID: http2.SettingMaxHeaderListSize, Val: leanMaxHeaderListSize},
		{ID: http2.SettingHeaderTableSize, Val: 4096},
		{ID: http2.SettingInitialWindowSize, Val: leanStreamRecvWindow},
		// x/net's server sends this with its random write scheduler (since
		// v0.50): it ignores RFC 7540 priorities, as this server does.
		{ID: http2.SettingNoRFC7540Priorities, Val: 1},
	})
	c.cbuf = appendWindowUpdate(c.cbuf, 0, leanConnRecvWindow-leanInitialPeerWindow)
	c.queued()
	c.mu.Unlock()

	// Frames are read through a buffer: without one, each frame costs two
	// TLS reads, one for its header and one for its payload.
	br := bufio.NewReaderSize(c.conn, leanReadBuffer)
	// The deadline is cleared once the client's first SETTINGS arrives.
	c.conn.SetReadDeadline(time.Now().Add(leanPrefaceTimeout))
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(br, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}

	fr := http2.NewFramer(nil, br)
	fr.SetReuseFrames()
	fr.SetMaxReadFrameSize(leanMaxReadFrameSize)
	fr.MaxHeaderListSize = leanMaxHeaderListSize
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if f, err := fr.ReadFrame(); err != nil {
		c.goAway(err)
		return
	} else if sf, ok := f.(*http2.SettingsFrame); !ok || sf.IsAck() {
		c.goAway(errLeanProtocol) // the preface must be followed by SETTINGS
		return
	} else if err := c.handleSettings(sf); err != nil {
		c.goAway(err)
		return
	}
	c.conn.SetReadDeadline(time.Time{})
	for {
		// The next frame's header, peeked so that a HEADERS frame the framer
		// fails to decode still counts toward the GOAWAY's last stream ID,
		// as x/net's server counts it.
		if h, err := br.Peek(9); err == nil && http2.FrameType(h[3]) == http2.FrameHeaders {
			id := binary.BigEndian.Uint32(h[5:]) & 0x7fffffff
			c.mu.Lock()
			c.peekedStreamID = max(c.peekedStreamID, id)
			c.mu.Unlock()
		}
		f, err := fr.ReadFrame()
		if err != nil {
			var se http2.StreamError
			if errors.As(err, &se) {
				if err := c.resetStream(se.StreamID, se.Code); err != nil {
					c.goAway(err)
					return
				}
				continue
			}
			c.goAway(err)
			return
		}
		if err := c.handleFrame(f); err != nil {
			if errors.Is(err, errLeanProtocol) {
				// x/net's server counts the stream of a frame that's a
				// connection error toward the GOAWAY's last stream ID.
				c.mu.Lock()
				c.peekedStreamID = max(c.peekedStreamID, f.Header().StreamID)
				c.mu.Unlock()
			}
			c.goAway(err)
			return
		}
	}
}

// queued wakes the writer. c.mu must be held.
func (c *leanConn) queued() { c.wcond.Signal() }

// queuedControlFrame notes a control frame queued in answer to the peer and wakes
// the writer. It fails once the peer has made us queue too many it isn't
// reading, which ends the connection. c.mu must be held.
func (c *leanConn) queuedControlFrame() error {
	c.queuedControl++
	return c.queuedAnswer()
}

// queuedPriorityFrame is queuedControlFrame for a frame queued in cbuf.
// c.mu must be held.
func (c *leanConn) queuedPriorityFrame() error {
	c.queuedPriority++
	return c.queuedAnswer()
}

// queuedAnswer wakes the writer and fails once the answers it hasn't taken,
// in either buffer, pass leanMaxQueuedControl. c.mu must be held.
func (c *leanConn) queuedAnswer() error {
	c.queued()
	if c.queuedControl+c.queuedPriority > leanMaxQueuedControl {
		return errLeanCalm
	}
	return nil
}

func (c *leanConn) handleFrame(f http2.Frame) error {
	switch f := f.(type) {
	case *http2.MetaHeadersFrame:
		return c.handleHeaders(f)
	case *http2.DataFrame:
		return c.handleData(f)
	case *http2.WindowUpdateFrame:
		return c.handleWindowUpdate(f)
	case *http2.SettingsFrame:
		return c.handleSettings(f)
	case *http2.PingFrame:
		if !f.IsAck() {
			c.mu.Lock()
			c.cbuf = appendFrameHeader(c.cbuf, 8, http2.FramePing, http2.FlagPingAck, 0)
			c.cbuf = append(c.cbuf, f.Data[:]...)
			err := c.queuedPriorityFrame()
			c.mu.Unlock()
			return err
		}
	case *http2.RSTStreamFrame:
		c.mu.Lock()
		if c.idleLocked(f.StreamID) {
			c.mu.Unlock()
			return errLeanProtocol
		}
		if st := c.streams[f.StreamID]; st != nil && !st.reset {
			st.markResetLocked()
			c.dropOutLocked(st)
			st.wakeLocked()
			st.cancel()
		} else if st != nil {
			// Reset here already, or finished, with frames still queued:
			// the client wants none of them.
			c.dropOutLocked(st)
		} else if st := c.closedOut[f.StreamID]; st != nil {
			c.dropOutLocked(st)
		}
		c.mu.Unlock()
	case *http2.GoAwayFrame:
		c.mu.Lock()
		c.goingAway = true
		c.mu.Unlock()
	case *http2.PushPromiseFrame:
		return errLeanProtocol
	}
	// PRIORITY and unknown frame types are ignored, as the spec requires.
	return nil
}

func (c *leanConn) handleSettings(f *http2.SettingsFrame) error {
	if f.IsAck() {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// A frame can repeat INITIAL_WINDOW_SIZE many times; the streams are
	// adjusted once, for its last value.
	oldInitWin, oldMaxFrame := c.peerInitWin, c.peerMaxFrame
	err := f.ForeachSetting(func(s http2.Setting) error {
		switch s.ID {
		case http2.SettingInitialWindowSize:
			if s.Val > 1<<31-1 {
				return errLeanProtocol
			}
			c.peerInitWin = int64(s.Val)
		case http2.SettingMaxFrameSize:
			if s.Val < 16384 || s.Val > 1<<24-1 {
				return errLeanProtocol
			}
			c.peerMaxFrame = int(s.Val)
		case http2.SettingHeaderTableSize:
			// The client's HPACK decoder keeps at most this much; our
			// response encoder must not refer past it.
			c.hpackEnc.SetMaxDynamicTableSize(s.Val)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if delta := c.peerInitWin - oldInitWin; delta != 0 {
		for _, st := range c.streams {
			if !st.reset && st.sendWin+delta > leanMaxWindow {
				return errLeanFlow
			}
		}
		for _, st := range c.streams {
			st.sendWin += delta
			st.cond.Broadcast()
		}
	}
	// The acknowledgement goes in wbuf, behind the frames queued under the
	// client's previous settings: sent ahead of them, it would tell the
	// client that frames sized or encoded for the old settings follow the
	// new ones.
	// The streams' DATA goes ahead of it too when the frames queued under
	// the old settings may break the new ones: too large for a smaller
	// maximum frame size, or past a smaller initial window.
	if c.peerMaxFrame < oldMaxFrame || c.peerInitWin < oldInitWin {
		c.flushDataLocked()
	}
	c.wbuf = appendFrameHeader(c.wbuf, 0, http2.FrameSettings, http2.FlagSettingsAck, 0)
	return c.queuedControlFrame()
}

// handleWindowUpdate adds credit. A window pushed past 2^31-1 is a
// connection error for the connection's window and a stream error for a
// stream's, as in x/net's server.
func (c *leanConn) handleWindowUpdate(f *http2.WindowUpdateFrame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	inc := int64(f.Increment)
	if f.StreamID == 0 {
		if c.connSendWin+inc > leanMaxWindow {
			return errLeanFlow
		}
		c.connSendWin += inc
		// Only the streams waiting for connection credit are woken; waking
		// every stream would also wake each one's blocked Read for nothing.
		for _, st := range c.connWaiters {
			st.waitingConn = false
			st.cond.Broadcast()
		}
		clear(c.connWaiters)
		c.connWaiters = c.connWaiters[:0]
		return nil
	}
	if c.idleLocked(f.StreamID) {
		return errLeanProtocol
	}
	st := c.streams[f.StreamID]
	if st == nil || st.reset {
		return nil
	}
	if st.sendWin+inc > leanMaxWindow {
		c.resetStreamLocked(st, http2.ErrCodeFlowControl)
		return c.queuedControlFrame()
	}
	st.sendWin += inc
	st.cond.Broadcast()
	return nil
}

// idleLocked reports whether the client hasn't opened stream id yet, so
// that a frame other than HEADERS or PRIORITY on it is a connection error.
// A HEADERS frame the framer failed to decode still opened its stream.
// c.mu must be held.
func (c *leanConn) idleLocked(id uint32) bool {
	return id%2 == 0 || id > max(c.lastStreamID, c.peekedStreamID)
}

func (c *leanConn) handleHeaders(f *http2.MetaHeadersFrame) error {
	id := f.StreamID
	c.mu.Lock()
	if id%2 == 1 && id <= c.lastStreamID {
		// HEADERS on a stream already opened: trailers, which must end the
		// stream and which x/net's server accepts, or HEADERS on a stream
		// that's closed or gone, which it rejects.
		defer c.mu.Unlock()
		st := c.streams[id]
		switch {
		case st == nil:
			// x/net's server treats HEADERS for a stream it has forgotten
			// as a connection error.
			return errLeanProtocol
		case st.reset:
			return nil // already answered with RST_STREAM, as x/net
		case st.remoteDone:
			c.resetStreamLocked(st, http2.ErrCodeStreamClosed)
			return c.queuedControlFrame()
		case !f.StreamEnded(), len(f.PseudoFields()) > 0:
			c.resetStreamLocked(st, http2.ErrCodeProtocol)
			return c.queuedControlFrame()
		}
		st.remoteDone = true
		st.cond.Broadcast()
		return nil
	}
	if id%2 == 0 {
		c.mu.Unlock()
		return errLeanProtocol
	}
	c.lastStreamID = id
	if len(c.streams) >= leanMaxHandlersFactor*c.maxStreams {
		// Too many handlers still running for streams the client reset.
		c.mu.Unlock()
		return errLeanCalm
	}
	if c.goingAway || c.active >= c.maxStreams {
		c.wbuf = appendRSTStream(c.wbuf, id, http2.ErrCodeRefusedStream)
		err := c.queuedControlFrame()
		c.mu.Unlock()
		return err
	}
	ctx, cancel := context.WithCancel(c.ctx)
	st := &leanStream{
		c:          c,
		id:         id,
		cond:       sync.NewCond(&c.mu),
		roomCond:   sync.NewCond(&c.mu),
		ctx:        ctx,
		cancel:     cancel,
		sendWin:    c.peerInitWin,
		recvAvail:  leanStreamRecvWindow,
		remoteDone: f.StreamEnded(),
	}
	c.streams[id] = st
	c.active++
	c.mu.Unlock()

	go st.run(f.PseudoValue("method"), f.PseudoValue("authority"), f.PseudoValue("scheme"), f.PseudoValue("path"), f.PseudoValue("protocol"), f.Truncated)
	return nil
}

// wakeLocked wakes everything waiting on st: reads, flow-control waits and
// room waits. c.mu must be held.
func (st *leanStream) wakeLocked() {
	st.cond.Broadcast()
	st.roomCond.Broadcast()
}

// markResetLocked records that st has been reset by either side, which
// frees its MaxConcurrentStreams slot. c.mu must be held.
func (st *leanStream) markResetLocked() {
	if !st.reset {
		st.reset = true
		if !st.removed {
			st.c.active--
		}
		// Nothing will read what's buffered; return it to the shared
		// connection window now rather than when the handler returns.
		st.dropUnreadLocked()
	}
}

func (c *leanConn) handleData(f *http2.DataFrame) error {
	// The whole frame, padding included, counts against flow control.
	n := int64(f.Length)
	data := f.Data()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.idleLocked(f.StreamID) {
		return errLeanProtocol
	}
	if n > c.connRecvAvail {
		return errLeanFlow
	}
	c.connRecvAvail -= n
	st := c.streams[f.StreamID]
	if st == nil || st.remoteDone || st.reset {
		// The client spent connection window on a stream it can't send on;
		// give it back. A stream it already ended, or one that's gone, gets
		// STREAM_CLOSED, as from x/net's server; a reset one has its answer.
		c.creditConn(n)
		// Only an answer queued in wbuf counts: one behind a finished
		// stream's frames, or none, isn't drained by the writer's take.
		switch {
		case st == nil:
			if c.rstLocked(f.StreamID, http2.ErrCodeStreamClosed) {
				return c.queuedControlFrame()
			}
		case !st.reset:
			c.resetStreamLocked(st, http2.ErrCodeStreamClosed)
			return c.queuedControlFrame()
		}
		return nil
	}
	if n > st.recvAvail {
		c.creditConn(n)
		c.resetStreamLocked(st, http2.ErrCodeFlowControl)
		return nil
	}
	st.recvAvail -= n
	// Padding is never read, and data the handler no longer reads is
	// dropped; both are returned at once so the client can finish sending.
	unread := n - int64(len(data))
	if st.closed || st.draining {
		unread = n
	} else {
		st.recv.write(data)
	}
	// Even with nothing to return: the client's window just shrank, so
	// credit held back may be due now.
	c.creditConn(unread)
	if unread > 0 {
		st.creditStream(unread)
	}
	if f.StreamEnded() {
		st.remoteDone = true
	}
	st.cond.Broadcast()
	return nil
}

// creditConn returns n consumed bytes to the client's connection window.
// WINDOW_UPDATEs are batched, but not once the client has no more window
// left than it's owed, as with x/net's server: stalled streams may be
// holding the rest, so the credit could be all that lets it send again.
// c.mu must be held.
func (c *leanConn) creditConn(n int64) {
	c.connRecvUnacked += n
	if c.connRecvUnacked == 0 {
		return
	}
	if c.connRecvUnacked >= leanConnRecvWindow/leanWindowUpdateDivisor ||
		c.connRecvUnacked >= c.connRecvAvail {
		c.cbuf = appendWindowUpdate(c.cbuf, 0, uint32(c.connRecvUnacked))
		c.connRecvAvail += c.connRecvUnacked
		c.connRecvUnacked = 0
		c.queued()
	}
}

// resetStream ends stream id with RST_STREAM. The read loop calls it for a
// peer's stream errors, so it counts as an answer to the peer.
func (c *leanConn) resetStream(id uint32, code http2.ErrCode) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var queued bool
	if st := c.streams[id]; st != nil {
		queued = c.resetStreamLocked(st, code)
	} else {
		queued = c.rstLocked(id, code)
	}
	if !queued {
		return nil
	}
	return c.queuedControlFrame()
}

// resetStreamLocked ends st with RST_STREAM, reporting whether it queued one:
// a stream already reset has its answer. c.mu must be held.
func (c *leanConn) resetStreamLocked(st *leanStream, code http2.ErrCode) bool {
	if st.reset {
		return false
	}
	st.markResetLocked()
	c.dropOutLocked(st)
	c.wbuf = appendRSTStream(c.wbuf, st.id, code)
	c.queued()
	st.wakeLocked()
	st.cancel()
	return true
}

// writeLoop sends what's queued until the connection closes: the control
// frames first, then the stream frames a chunk at a time, each round in one
// socket write.
func (c *leanConn) writeLoop() {
	// cur is what's left to send of taken, what the writer last took: wbuf,
	// or a chunk of the streams' DATA.
	var cur, taken []byte
	// takenData is set while taken is a chunk of the streams' DATA rather
	// than wbuf.
	takenData := false
	for {
		c.mu.Lock()
		if len(cur) == 0 && len(c.wbuf) == 0 && len(c.cbuf) == 0 && c.dataQueued == 0 && !c.closed {
			c.writerIdle = true
			c.scheduleTrimLocked()
			for len(c.wbuf) == 0 && len(c.cbuf) == 0 && c.dataQueued == 0 && !c.closed {
				c.wcond.Wait()
			}
			c.writerIdle = false
		}
		if len(cur) == 0 && len(c.wbuf) == 0 && len(c.cbuf) == 0 && (c.dataQueued == 0 || c.closed) {
			c.mu.Unlock()
			close(c.writerDone)
			return
		}
		var ctl []byte
		if len(c.cbuf) > 0 {
			ctl = c.cbuf
			c.cbuf, c.cspare = c.cspare[:0], nil
			c.queuedPriority = 0
		}
		if len(cur) == 0 && len(c.wbuf) > 0 {
			taken = c.takeWbufLocked()
			cur = taken
			takenData = false
		} else if len(cur) == 0 && c.dataQueued > 0 {
			taken = c.takeDataLocked()
			cur = taken
			takenData = true
			c.wakeRoomLocked(false)
			// Not kept past the wake: it would hold finished streams.
			clear(c.tookFrom)
			c.tookFrom = c.tookFrom[:0]
			c.trimDrainedLocked(time.Now())
		}
		c.mu.Unlock()

		chunk := leanChunk(cur)
		cur = cur[len(chunk):]
		write := func() error {
			if len(ctl) > 0 {
				if _, err := c.conn.Write(ctl); err != nil {
					return err
				}
			}
			if len(chunk) > 0 {
				if _, err := c.conn.Write(chunk); err != nil {
					return err
				}
			}
			return nil
		}
		var err error
		if sc, ok := c.conn.(interface{ shapingActive() bool }); ok && sc.shapingActive() {
			// See shapedConn.shapingActive.
			err = write()
		} else {
			err = c.bc.batch(write)
		}

		c.mu.Lock()
		if ctl != nil && c.cspare == nil {
			c.cspare = ctl[:0]
		}
		if len(cur) == 0 && taken != nil {
			if takenData {
				if c.dspare == nil {
					c.dspare = taken[:0]
				}
			} else if c.spare == nil {
				c.spare = taken[:0]
			}
			taken = nil
		}
		c.mu.Unlock()
		if err != nil {
			close(c.writerDone)
			c.close()
			return
		}
	}
}

// leanChunk returns the frames at the start of b, which holds whole frames,
// that the writer sends next: as few as reach leanWriteChunk.
func leanChunk(b []byte) []byte {
	n := 0
	for n < len(b) && n < leanWriteChunk {
		if len(b)-n < leanFrameHeaderLen {
			return b
		}
		n += leanFrameHeaderLen + int(b[n])<<16 + int(b[n+1])<<8 + int(b[n+2])
	}
	return b[:min(n, len(b))]
}

// goAway queues a GOAWAY carrying the HTTP/2 error code for err, as x/net's
// server sends before closing a connection on an error. close sends it.
func (c *leanConn) goAway(err error) {
	code := http2.ErrCodeProtocol
	var ce http2.ConnectionError
	switch {
	case errors.As(err, &ce):
		code = http2.ErrCode(ce)
	case errors.Is(err, errLeanFlow):
		code = http2.ErrCodeFlowControl
	case errors.Is(err, http2.ErrFrameTooLarge):
		code = http2.ErrCodeFrameSize
	case errors.Is(err, errLeanCalm):
		code = http2.ErrCodeEnhanceYourCalm
	case !errors.Is(err, errLeanProtocol):
		return // the connection itself failed; there's no one to tell
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.wbuf = appendFrameHeader(c.wbuf, 8, http2.FrameGoAway, 0, 0)
	c.wbuf = binary.BigEndian.AppendUint32(c.wbuf, max(c.lastStreamID, c.peekedStreamID)&0x7fffffff)
	c.wbuf = binary.BigEndian.AppendUint32(c.wbuf, uint32(code))
	c.queued()
}

// close ends the connection: every stream's reads and writes fail and every
// handler's context ends. The writer first gets up to leanCloseFlush to send
// what's in wbuf, such as a GOAWAY; the streams' DATA is dropped.
func (c *leanConn) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	for _, st := range c.streams {
		st.wakeLocked()
	}
	c.wcond.Broadcast()
	if c.trimTimer != nil {
		c.trimTimer.Stop()
	}
	c.mu.Unlock()
	c.cancel()
	select {
	case <-c.writerDone:
	case <-time.After(leanCloseFlush):
	}
	c.conn.Close()
}

// scheduleTrimLocked arranges for the write buffers to be trimmed if the
// writer stays idle for leanIdleTrimDelay, when there's anything to trim.
// c.mu must be held.
func (c *leanConn) scheduleTrimLocked() {
	if cap(c.wbuf) <= leanIdleBufKeep && cap(c.spare) <= leanIdleBufKeep && cap(c.dspare) <= leanIdleBufKeep &&
		cap(c.cbuf) <= leanIdleBufKeep && cap(c.cspare) <= leanIdleBufKeep && !c.bc.overKeep(leanIdleBufKeep) && !c.streamBufHeld {
		return
	}
	if c.trimTimer == nil {
		c.trimTimer = time.AfterFunc(leanIdleTrimDelay, c.trimIfIdle)
	} else {
		c.trimTimer.Reset(leanIdleTrimDelay)
	}
}

// trimDrainedLocked drops the queue buffers of streams that have sat empty
// for leanBulkIdle, which the idle trim never reaches while the connection
// stays busy. A stream refilling sooner, as a download does, keeps its
// buffer. It looks at most once per leanBulkIdle. c.mu must be held.
func (c *leanConn) trimDrainedLocked(now time.Time) {
	if !c.streamBufHeld || now.Sub(c.drainTrimmedAt) < leanBulkIdle {
		return
	}
	c.drainTrimmedAt = now
	held := false
	for _, st := range c.streams {
		if cap(st.out) <= leanIdleStreamBufKeep {
			continue
		}
		if st.outLen() == 0 && !st.drainedAt.IsZero() && now.Sub(st.drainedAt) >= leanBulkIdle {
			leanPutBuf(st.out)
			st.out, st.outOff = nil, 0
		} else {
			held = true
		}
	}
	c.streamBufHeld = held
}

// trimIfIdle drops write buffers over leanIdleBufKeep if the writer is still
// idle, so an idle connection holds little memory.
func (c *leanConn) trimIfIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.writerIdle || len(c.wbuf) > 0 || len(c.cbuf) > 0 || c.dataQueued > 0 {
		return
	}
	if cap(c.dspare) > leanIdleBufKeep {
		leanPutBuf(c.dspare)
		c.dspare = nil
	}
	for _, st := range c.streams {
		if st.outLen() == 0 && cap(st.out) > leanIdleStreamBufKeep {
			leanPutBuf(st.out)
			st.out, st.outOff = nil, 0
		}
	}
	c.streamBufHeld = false
	if cap(c.cbuf) > leanIdleBufKeep {
		c.cbuf = nil
	}
	if cap(c.cspare) > leanIdleBufKeep {
		c.cspare = nil
	}
	if cap(c.wbuf) > leanIdleBufKeep {
		c.wbuf = nil
	}
	if cap(c.spare) > leanIdleBufKeep {
		c.spare = nil
	}
	c.bc.trim(leanIdleBufKeep)
}

// waitForRoom blocks st until the write buffer can take more frames, or st
// or the connection ends. c.mu must be held.
func (st *leanStream) waitForRoom(want int) error {
	c := st.c
	for st.roomLocked() <= 0 && !c.closed && !st.reset {
		st.awaitRoomLocked(want)
	}
	if c.closed {
		return errLeanConnClosed
	}
	if st.reset {
		return errLeanStreamReset
	}
	return nil
}

// awaitRoomLocked waits until the writer takes the write buffer, or st is
// reset or closed. want is DATA payload, as roomLocked counts it, so one
// frame of that payload drained makes room for it. c.mu must be held.
func (st *leanStream) awaitRoomLocked(want int) {
	st.wantRoom = want
	if !st.waitingRoom {
		st.waitingRoom = true
		st.c.roomWaiters = append(st.c.roomWaiters, st)
	}
	st.roomCond.Wait()
}

// bulkLocked reports whether st counts as a download (see leanWakeRoom),
// first forgetting what it queued if its queue has sat empty for
// leanBulkIdle. c.mu must be held.
func (st *leanStream) bulkLocked() bool {
	if st.outLen() == 0 && st.queuedTotal > 0 && !st.drainedAt.IsZero() && time.Since(st.drainedAt) > leanBulkIdle {
		st.queuedTotal = 0
	}
	return st.outLen() >= leanWriteChunk || st.queuedTotal >= leanBulk
}

// roomLocked returns how much DATA payload st may queue now: what's left of
// both the write buffer and st's share of it, less a frame header. c.mu must
// be held.
func (st *leanStream) roomLocked() int {
	c := st.c
	return min(leanMaxWriteBuffer-len(c.wbuf)-c.dataQueued, leanMaxStreamQueue-st.outLen()) - leanFrameHeaderLen
}

// outLen returns the size of st's queued frames.
func (st *leanStream) outLen() int { return len(st.out) - st.outOff }

// beginOutLocked readies st.out for frames to be appended, reclaiming what
// the writer has taken from its front once that's at least as much as what
// remains, and returns its current length. c.mu must be held.
func (st *leanStream) beginOutLocked() int {
	if st.outOff > 0 && st.outOff >= st.outLen() {
		n := copy(st.out, st.out[st.outOff:])
		st.out = st.out[:n]
		st.outOff = 0
	}
	return len(st.out)
}

// reserveOutLocked returns st.out with room for n more bytes. A queue that
// stays within leanIdleStreamBufKeep, as an interactive stream's does,
// grows by append and stays small; past it, the queue moves to pooled
// buffers. c.mu must be held.
func (st *leanStream) reserveOutLocked(n int) []byte {
	if len(st.out)+n <= leanIdleStreamBufKeep {
		return st.out
	}
	return leanReserve(st.out, n)
}

// endOutLocked accounts for the frames appended to st.out since
// beginOutLocked returned n, and puts st in line for the writer. c.mu must be
// held.
func (st *leanStream) endOutLocked(n int) {
	c := st.c
	c.dataQueued += len(st.out) - n
	if cap(st.out) > leanIdleStreamBufKeep {
		c.streamBufHeld = true
	}
	if !st.inSched {
		st.inSched = true
		c.sched = append(c.sched, st)
	}
	c.queued()
}

// queueDataLocked queues a DATA frame carrying payload for the writer, in
// st's turn among the streams. c.mu must be held.
func (st *leanStream) queueDataLocked(flags http2.Flags, payload []byte) {
	st.bulkLocked() // lapses an idle download's class before it queues
	n := st.beginOutLocked()
	st.out = st.reserveOutLocked(leanFrameHeaderLen + len(payload))
	st.out = appendFrameHeader(st.out, len(payload), http2.FrameData, flags, st.id)
	st.out = append(st.out, payload...)
	st.queuedTotal += int64(len(payload))
	st.endOutLocked(n)
}

// appendRSTLocked queues RST_STREAM behind st's queued frames. c.mu must be
// held.
func (st *leanStream) appendRSTLocked(code http2.ErrCode) {
	st.rstQueued = true
	n := st.beginOutLocked()
	st.out = st.reserveOutLocked(leanFrameHeaderLen + 4)
	st.out = appendRSTStream(st.out, st.id, code)
	st.endOutLocked(n)
}

// rstLocked queues RST_STREAM for a stream that's gone: behind its queued
// frames if it finished with some, which the RST_STREAM would otherwise
// overtake. It reports whether it queued it in wbuf. c.mu must be held.
func (c *leanConn) rstLocked(id uint32, code http2.ErrCode) bool {
	if st := c.closedOut[id]; st != nil && st.outLen() > 0 {
		// One answers every frame the client sends it: more would pile up
		// outside the buffer's bound for as long as its frames wait.
		if !st.rstQueued {
			st.appendRSTLocked(code)
		}
		return false
	}
	c.wbuf = appendRSTStream(c.wbuf, id, code)
	return true
}

// clearOutLocked empties st's queue, once the writer has taken it all or
// it's dropped. c.mu must be held.
func (c *leanConn) clearOutLocked(st *leanStream) {
	st.out = st.out[:0]
	st.outOff = 0
	st.drainedAt = time.Now()
	if st.removed {
		delete(c.closedOut, st.id)
		// Finished, and nothing will be queued on it again.
		leanPutBuf(st.out)
		st.out = nil
	}
}

// dropOutLocked discards st's queued frames, when st is reset with an error:
// the client wants nothing more on it. The connection's send credit they
// took is returned, and the room they took. c.mu must be held.
func (c *leanConn) dropOutLocked(st *leanStream) {
	if st.outLen() == 0 {
		return
	}
	for b := st.out[st.outOff:]; len(b) >= leanFrameHeaderLen; {
		n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
		if http2.FrameType(b[3]) == http2.FrameData {
			// Capped: a WINDOW_UPDATE is checked against the credit left
			// after queued data, so the refund could pass the maximum the
			// client may grant.
			c.connSendWin = min(c.connSendWin+int64(n), leanMaxWindow)
		}
		b = b[leanFrameHeaderLen+n:]
	}
	c.dataQueued -= st.outLen()
	c.clearOutLocked(st)
	if st.inSched {
		st.inSched = false
		if i := slices.Index(c.sched, st); i >= 0 {
			c.sched = slices.Delete(c.sched, i, i+1)
		}
	}
	for _, w := range c.connWaiters {
		w.waitingConn = false
		w.cond.Broadcast()
	}
	clear(c.connWaiters)
	c.connWaiters = c.connWaiters[:0]
	c.wakeRoomLocked(true)
}

// flushDataLocked moves every stream's queued frames into wbuf, for a frame
// that must follow them. c.mu must be held.
func (c *leanConn) flushDataLocked() {
	for _, st := range c.sched {
		c.wbuf = append(c.wbuf, st.out[st.outOff:]...)
		c.clearOutLocked(st)
		st.inSched = false
	}
	clear(c.sched)
	c.sched = c.sched[:0]
	c.dataQueued = 0
	c.wakeRoomLocked(true)
}

// takeWbufLocked hands the writer wbuf, waking the streams waiting for room
// in it.
func (c *leanConn) takeWbufLocked() []byte {
	taken := c.wbuf
	c.wbuf, c.spare = c.spare[:0], nil
	// Only now: the control frames in wbuf stay queued, and counted,
	// while the writer works through the buffer it took before.
	c.queuedControl = 0
	clear(c.tookFrom)
	c.tookFrom = c.tookFrom[:0]
	c.wakeRoomLocked(false)
	for _, st := range c.hdrWaiters {
		st.roomCond.Broadcast()
	}
	clear(c.hdrWaiters)
	c.hdrWaiters = c.hdrWaiters[:0]
	return taken
}

// takeDataLocked takes the streams' next frames for one socket write: up to
// leanTurn from each in turn, so a stream that has just started waits behind
// at most that from each of the others, up to leanWriteChunk in all. A
// stream with more goes back to the end of the line. c.mu must be held.
func (c *leanConn) takeDataLocked() []byte {
	taken := c.dspare[:0]
	if taken == nil {
		// Sized by what's queued: a connection writing a little at a time
		// mustn't each hold a burst's worth.
		taken = leanGetBuf(min(c.dataQueued, leanWriteChunk+leanTurn))
	}
	c.dspare = nil
	c.tookFrom = c.tookFrom[:0]
	for len(c.sched) > 0 && len(taken) < leanWriteChunk {
		st := c.sched[0]
		c.sched[0] = nil
		c.sched = c.sched[1:]
		if st.outLen() < leanFrameHeaderLen {
			c.clearOutLocked(st)
			st.inSched = false
			continue
		}
		b := st.out[st.outOff:]
		n := 0
		for n < len(b) && n < leanTurn && len(taken)+n < leanWriteChunk {
			if len(b)-n < leanFrameHeaderLen {
				break
			}
			n += leanFrameHeaderLen + (int(b[n])<<16 | int(b[n+1])<<8 | int(b[n+2]))
		}
		n = min(n, len(b))
		// Through the pool: a spare sized for a small take grows here.
		taken = append(leanReserve(taken, n), b[:n]...)
		st.outOff += n
		c.dataQueued -= n
		c.tookFrom = append(c.tookFrom, st)
		if st.outLen() > 0 {
			c.sched = append(c.sched, st)
		} else {
			c.clearOutLocked(st)
			st.inSched = false
		}
	}
	return taken
}

// wakeRoomLocked wakes the streams waiting for room that now have what they
// need (see leanWakeRoom): every one with a little to write, those the
// writer just took frames from, whose share it freed, and the first download
// waiting on the buffer as a whole, in the order they began waiting.
// all wakes every one, when room was freed other than by the writer, or the
// queue has drained. Waking only these keeps a busy connection from waking
// every waiting stream on every write. c.mu must be held.
func (c *leanConn) wakeRoomLocked(all bool) {
	if len(c.roomWaiters) == 0 {
		return
	}
	all = all || c.dataQueued == 0
	woken := false
	keep := c.roomWaiters[:0]
	for _, st := range c.roomWaiters {
		room := st.roomLocked()
		// No more than a stream can ever have: a Write asks for room for
		// a whole frame, which the client may allow to be far larger.
		need := min(max(st.wantRoom, 1), leanWakeRoom)
		if st.bulkLocked() {
			need = leanWakeRoom
		}
		bulk := need == leanWakeRoom
		mine := room >= need && slices.Contains(c.tookFrom, st)
		if all || mine || room >= need && (!bulk || !woken) {
			if !mine && bulk {
				woken = true
			}
			st.waitingRoom = false
			st.roomCond.Broadcast()
			continue
		}
		keep = append(keep, st)
	}
	clear(c.roomWaiters[len(keep):])
	c.roomWaiters = keep
}

// awaitCreditLocked waits for send credit on st or the connection, or for st
// to be reset or closed. c.mu must be held.
func (st *leanStream) awaitCreditLocked() {
	if c := st.c; c.connSendWin <= 0 && !st.waitingConn {
		st.waitingConn = true
		c.connWaiters = append(c.connWaiters, st)
	}
	st.cond.Wait()
}

// leanStream is one CONNECT tunnel. Its fields are guarded by c.mu.
type leanStream struct {
	c    *leanConn
	id   uint32
	cond *sync.Cond // signalled on data, END_STREAM, reset, close and window updates
	// roomCond is signalled when the writer frees room the stream can use
	// (see wakeRoomLocked), and on reset and close. A Write waiting for room waits on it rather than on
	// cond, so the client's window updates and data don't wake it for
	// nothing.
	roomCond *sync.Cond
	ctx      context.Context
	cancel   context.CancelFunc

	sendWin     int64
	recvAvail   int64 // what the client may still send on the stream
	recvUnacked int64
	recv        leanRecvBuf // what the client sent and the handler hasn't read
	remoteDone  bool        // the client sent END_STREAM
	reset       bool
	// draining is set when the handler returns: what the client still sends
	// is dropped, as serveH2's drain does, but lingering writes go through
	// until closed is set.
	draining bool
	closed   bool // the handler closed the stream, or the drain ended
	removed  bool // finish took the stream out of c.streams
	// out[outOff:] holds st's DATA frames the writer hasn't taken, and a
	// RST_STREAM that must follow them; inSched is set while st is in
	// c.sched.
	out     []byte
	outOff  int
	inSched bool
	// waitingRoom is set while st is in c.roomWaiters, and wantRoom is the
	// room it's waiting for.
	waitingRoom bool
	wantRoom    int
	// rstQueued is set once RST_STREAM is queued behind its frames.
	rstQueued bool
	// queuedTotal counts the DATA payload st has queued since its queue was
	// last left empty for leanBulkIdle, to tell a download from a stream
	// with a little to send; see leanWakeRoom. drainedAt is when the writer
	// last emptied its queue.
	queuedTotal int64
	drainedAt   time.Time
	// waitingConn is set while st is in c.connWaiters.
	waitingConn bool
	// writing counts Writes in progress, so the drain doesn't end the
	// stream under one, as serverStreamConn.shutdown waits for them.
	writing int
	// wmu serializes whole Writes on the stream, as serverStreamConn's
	// mutex does: a Write releases c.mu while it waits for credit or room,
	// and another Write must not slip its bytes into the middle of it.
	wmu sync.Mutex
}

// leanRecvBuf queues the bytes a stream has received for its handler to
// read, in chunks from shared pools, as x/net's server does. One slice that
// grew with the backlog was copied each time it grew and thrown away each
// time the handler caught up, which made a bulk upload cost more CPU here
// than on x/net's server, most of it allocation and garbage collection.
type leanRecvBuf struct {
	chunks [][]byte // the first is read from off; the last may have room
	off    int
	n      int // unread bytes in all
}

// leanChunkSizes are the sizes chunks come in. A chunk is sized for the
// data that needs it, so a small request doesn't hold a large one.
var leanChunkSizes = [...]int{1 << 10, 2 << 10, 4 << 10, 8 << 10, 16 << 10}

var leanChunkPools = [...]sync.Pool{
	{New: func() any { return new([1 << 10]byte) }},
	{New: func() any { return new([2 << 10]byte) }},
	{New: func() any { return new([4 << 10]byte) }},
	{New: func() any { return new([8 << 10]byte) }},
	{New: func() any { return new([16 << 10]byte) }},
}

// getLeanChunk returns an empty chunk for up to want bytes, or the largest
// there is.
func getLeanChunk(want int) []byte {
	switch {
	case want <= 1<<10:
		return leanChunkPools[0].Get().(*[1 << 10]byte)[:0]
	case want <= 2<<10:
		return leanChunkPools[1].Get().(*[2 << 10]byte)[:0]
	case want <= 4<<10:
		return leanChunkPools[2].Get().(*[4 << 10]byte)[:0]
	case want <= 8<<10:
		return leanChunkPools[3].Get().(*[8 << 10]byte)[:0]
	}
	return leanChunkPools[4].Get().(*[16 << 10]byte)[:0]
}

func putLeanChunk(c []byte) {
	switch cap(c) {
	case 1 << 10:
		leanChunkPools[0].Put((*[1 << 10]byte)(c[:cap(c)]))
	case 2 << 10:
		leanChunkPools[1].Put((*[2 << 10]byte)(c[:cap(c)]))
	case 4 << 10:
		leanChunkPools[2].Put((*[4 << 10]byte)(c[:cap(c)]))
	case 8 << 10:
		leanChunkPools[3].Put((*[8 << 10]byte)(c[:cap(c)]))
	case 16 << 10:
		leanChunkPools[4].Put((*[16 << 10]byte)(c[:cap(c)]))
	}
}

// write queues a copy of data.
func (b *leanRecvBuf) write(data []byte) {
	b.n += len(data)
	for len(data) > 0 {
		last := len(b.chunks) - 1
		if last < 0 || len(b.chunks[last]) == cap(b.chunks[last]) {
			b.chunks = append(b.chunks, getLeanChunk(len(data)))
			last++
		}
		c := b.chunks[last]
		n := copy(c[len(c):cap(c)], data)
		b.chunks[last] = c[:len(c)+n]
		data = data[n:]
	}
}

// read moves queued bytes into p and returns how many.
func (b *leanRecvBuf) read(p []byte) int {
	total := 0
	for len(p) > 0 && b.n > 0 {
		c := b.chunks[0]
		n := copy(p, c[b.off:])
		p = p[n:]
		b.off += n
		b.n -= n
		total += n
		if b.off == len(c) {
			b.pop()
		}
	}
	return total
}

// pop returns the first chunk to its pool.
func (b *leanRecvBuf) pop() {
	putLeanChunk(b.chunks[0])
	b.chunks[0] = nil
	b.chunks = b.chunks[1:]
	b.off = 0
	if len(b.chunks) == 0 {
		b.chunks = nil
	}
}

// drop discards everything queued.
func (b *leanRecvBuf) drop() {
	for _, c := range b.chunks {
		putLeanChunk(c)
	}
	*b = leanRecvBuf{}
}

// dropUnreadLocked discards data the handler will never read and returns it
// to the client's windows, so it doesn't hold up the stream or, through the
// shared connection window, the connection's other streams. c.mu must be
// held.
func (st *leanStream) dropUnreadLocked() {
	if n := int64(st.recv.n); n > 0 {
		st.recv.drop()
		st.c.creditConn(n)
		st.creditStream(n)
	}
}

// creditStream returns n consumed bytes to the stream's window. c.mu must
// be held.
func (st *leanStream) creditStream(n int64) {
	if st.remoteDone || st.reset {
		return
	}
	st.recvUnacked += n
	if st.recvUnacked >= leanStreamRecvWindow/leanWindowUpdateDivisor {
		st.c.cbuf = appendWindowUpdate(st.c.cbuf, st.id, uint32(st.recvUnacked))
		st.recvAvail += st.recvUnacked
		st.recvUnacked = 0
		st.c.queued()
	}
}

// run answers the request and, for a CONNECT, runs the handler on the tunnel,
// as serveH2's handler does with x/net's server.
func (st *leanStream) run(method, authority, scheme, path, protocol string, truncated bool) {
	c := st.c
	defer st.finish()
	// A bug in serving one stream must not end the process and every tunnel
	// in it; the handler's own panics are handled in runHandler.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[samizdat] panic serving stream %d: %v\n%s", st.id, r, debug.Stack())
			c.mu.Lock()
			c.resetStreamLocked(st, http2.ErrCodeInternal)
			c.mu.Unlock()
		}
	}()
	// A response to HEAD has the headers a GET would get and no body.
	head := method == http.MethodHead
	if truncated {
		// The header list passed MaxHeaderListSize; x/net's server answers
		// 431 without calling the handler (handleHeaderListTooLong).
		st.reply(http.StatusRequestHeaderFieldsTooLarge, "text/html; charset=utf-8", false,
			"<h1>HTTP Error 431</h1><p>Request Header Field(s) Too Large</p>", head)
		return
	}
	// x/net's server rejects a malformed request with RST_STREAM before any
	// handler sees it: every request needs a :method, a CONNECT must have
	// :authority and neither :scheme nor :path, and any other request needs a
	// :path and an http or https :scheme. :protocol (extended CONNECT) is
	// refused, as x/net's server refuses it by default and neither server
	// advertises it.
	connect := method == http.MethodConnect
	malformed := method == "" || protocol != "" ||
		connect && (authority == "" || scheme != "" || path != "") ||
		!connect && (path == "" || scheme != "http" && scheme != "https")
	if malformed {
		if err := c.resetStream(st.id, http2.ErrCodeProtocol); err != nil {
			c.goAway(err)
			c.close()
		}
		return
	}
	if !connect {
		st.replyError(http.StatusMethodNotAllowed, "Method not allowed", head)
		return
	}
	if err := st.writeHeaders(http.StatusOK, nil, false); err != nil {
		return
	}

	st.runHandler(&leanStreamConn{st: st}, authority)

	// End the response at once, after any writes from goroutines the handler
	// left behind, so the client learns the destination closed without
	// waiting; then wait for the client's END_STREAM, so the stream closes
	// normally rather than with RST_STREAM, up to the drain timeout. Data
	// still arriving is dropped meanwhile.
	st.drainAndEnd()
}

// drainAndEnd is run's drain. It holds c.mu through a deferred unlock, as
// every path under run does, so that run's recover can take c.mu after a
// panic.
func (st *leanStream) drainAndEnd() {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()
	st.draining = true
	st.dropUnreadLocked()
	st.cond.Broadcast() // a read the handler left behind now fails
	timedOut := false
	timer := time.AfterFunc(leanDrainTimeout, func() {
		c.mu.Lock()
		timedOut = true
		st.cond.Broadcast()
		c.mu.Unlock()
	})
	for st.writing > 0 && !st.reset && !c.closed && !timedOut {
		st.cond.Wait()
	}
	st.closed = true
	st.wakeLocked()
	if !st.endBodyLocked(nil) {
		timer.Stop()
		return
	}
	// The client has its EOF now, so it ends its side promptly; one that
	// doesn't within the drain timeout gets RST_STREAM(NO_ERROR).
	for !st.remoteDone && !st.reset && !c.closed && !timedOut {
		st.cond.Wait()
	}
	timer.Stop()
	if !st.reset && !c.closed {
		st.resetIfOpenLocked()
	}
}

// runHandler runs the Handler on the stream. A handler that panics resets
// only its own stream, as x/net's server does, rather than ending the
// process and every tunnel in it.
func (st *leanStream) runHandler(conn net.Conn, destination string) {
	defer func() {
		if r := recover(); r != nil {
			// http.ErrAbortHandler aborts a handler on purpose; x/net's server
			// doesn't log it either.
			if r != http.ErrAbortHandler {
				log.Printf("[samizdat] panic in handler for stream %d: %v\n%s", st.id, r, debug.Stack())
			}
			st.c.mu.Lock()
			st.c.resetStreamLocked(st, http2.ErrCodeInternal)
			st.c.mu.Unlock()
		}
	}()
	st.c.s.config.Handler(st.ctx, conn, destination)
}

// endLocked sends body, if any, with END_STREAM, and RST_STREAM(NO_ERROR) if
// the client hasn't ended its side. c.mu must be held.
func (st *leanStream) endLocked(body []byte) {
	if st.endBodyLocked(body) {
		st.resetIfOpenLocked()
	}
}

// endBodyLocked sends body, if any, with END_STREAM, reporting whether it
// did: a stream reset meanwhile gets nothing. c.mu must be held.
func (st *leanStream) endBodyLocked(body []byte) bool {
	c := st.c
	// The body goes out in as few DATA frames as the send windows allow,
	// one for a short body as x/net sends it, with END_STREAM on the last.
	// Credit is rechecked after every wait, since c.mu is released.
	for {
		for {
			if st.reset {
				return false
			}
			if err := st.waitForRoom(min(len(body), leanWriteChunk)); err != nil {
				return false
			}
			if len(body) == 0 || st.sendWin > 0 && c.connSendWin > 0 {
				break
			}
			st.awaitCreditLocked()
		}
		// An empty body needs no credit; a window can be negative (the
		// client may shrink INITIAL_WINDOW_SIZE after data went out). The
		// loop above only lets a non-empty body through with both windows
		// open, so the clamp never fires; it stays as a guard, since a
		// negative length here panics.
		n := 0
		if len(body) > 0 {
			n = max(0, min(len(body), c.peerMaxFrame, leanWriteChunk, int(st.sendWin), int(c.connSendWin)))
		}
		last := n == len(body)
		flags := http2.Flags(0)
		if last {
			flags = http2.FlagDataEndStream
		}
		st.queueDataLocked(flags, body[:n])
		st.sendWin -= int64(n)
		c.connSendWin -= int64(n)
		body = body[n:]
		c.queued()
		if last {
			break
		}
	}
	return true
}

// resetIfOpenLocked sends RST_STREAM(NO_ERROR) once the response has ended
// if the client hasn't ended its side, as x/net's server does. c.mu must be
// held.
func (st *leanStream) resetIfOpenLocked() {
	if !st.remoteDone {
		c := st.c
		if st.outLen() > 0 {
			// Behind the end of the response, which it would otherwise
			// overtake and cut off.
			st.appendRSTLocked(http2.ErrCodeNo)
		} else {
			c.wbuf = appendRSTStream(c.wbuf, st.id, http2.ErrCodeNo)
		}
		st.markResetLocked()
		c.queued()
	}
}

// finish forgets the stream, returning anything the handler left unread to
// the client's connection window.
func (st *leanStream) finish() {
	c := st.c
	c.mu.Lock()
	delete(c.streams, st.id)
	if !st.reset {
		c.active--
	}
	st.removed = true
	if st.outLen() > 0 {
		if c.closedOut == nil {
			c.closedOut = make(map[uint32]*leanStream)
		}
		c.closedOut[st.id] = st
	} else if !st.inSched {
		leanPutBuf(st.out)
		st.out, st.outOff = nil, 0
	}
	st.closed = true
	if st.waitingRoom {
		st.waitingRoom = false
		if i := slices.Index(c.roomWaiters, st); i >= 0 {
			c.roomWaiters = slices.Delete(c.roomWaiters, i, i+1)
		}
	}
	if st.waitingConn {
		st.waitingConn = false
		if i := slices.Index(c.connWaiters, st); i >= 0 {
			c.connWaiters = slices.Delete(c.connWaiters, i, i+1)
		}
	}
	st.dropUnreadLocked()
	st.wakeLocked()
	c.mu.Unlock()
	st.cancel()
}

// replyError answers with msg as http.Error writes it.
func (st *leanStream) replyError(status int, msg string, head bool) {
	st.reply(status, "text/plain; charset=utf-8", true, msg+"\n", head)
}

// reply answers with body and the headers net/http adds for it. A HEAD
// response keeps the headers, Content-Length included, and ends with them.
func (st *leanStream) reply(status int, contentType string, nosniff bool, body string, head bool) {
	hdrs := []hpack.HeaderField{{Name: "content-type", Value: contentType}}
	if nosniff {
		hdrs = append(hdrs, hpack.HeaderField{Name: "x-content-type-options", Value: "nosniff"})
	}
	hdrs = append(hdrs, hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(body))})
	if err := st.writeHeaders(status, hdrs, head); err != nil {
		return
	}
	st.c.mu.Lock()
	defer st.c.mu.Unlock() // deferred, so run's recover can take c.mu
	if head {
		st.resetIfOpenLocked()
		return
	}
	st.endLocked([]byte(body))
}

// writeHeaders sends response HEADERS with :status, extra and date, the
// fields x/net's server sends for these responses, ending the stream if end.
func (st *leanStream) writeHeaders(status int, extra []hpack.HeaderField, end bool) error {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()
	// HEADERS don't wait for the streams' data to drain, which a new
	// stream's must not, only for wbuf, which they go out ahead of, so a
	// client that never reads can't make them pile up without bound.
	for len(c.wbuf) >= leanMaxWriteBuffer && !c.closed && !st.reset {
		c.hdrWaiters = append(c.hdrWaiters, st)
		st.roomCond.Wait()
		// Woken by a reset rather than the writer, it's still listed.
		if i := slices.Index(c.hdrWaiters, st); i >= 0 {
			c.hdrWaiters = slices.Delete(c.hdrWaiters, i, i+1)
		}
	}
	if c.closed {
		return errLeanConnClosed
	}
	if st.reset {
		return errLeanStreamReset
	}
	c.hpackBuf.Reset()
	c.hpackEnc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	for _, f := range extra {
		c.hpackEnc.WriteField(f)
	}
	c.hpackEnc.WriteField(hpack.HeaderField{Name: "date", Value: time.Now().UTC().Format(http.TimeFormat)})
	block := c.hpackBuf.Bytes()
	flags := http2.FlagHeadersEndHeaders
	if end {
		flags |= http2.FlagHeadersEndStream
	}
	c.wbuf = appendFrameHeader(c.wbuf, len(block), http2.FrameHeaders, flags, st.id)
	c.wbuf = append(c.wbuf, block...)
	c.queued()
	return nil
}

// leanStreamConn is the net.Conn a handler gets for a lean stream. As with
// serverStreamConn, Close and CloseWrite don't end the stream; that happens
// when the handler returns.
type leanStreamConn struct {
	st *leanStream
}

func (sc *leanStreamConn) Read(b []byte) (int, error) {
	st := sc.st
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()
	for st.recv.n == 0 {
		switch {
		case st.closed, st.draining:
			return 0, net.ErrClosed
		case st.reset:
			return 0, errLeanStreamReset
		case st.remoteDone:
			return 0, io.EOF
		case c.closed:
			return 0, errLeanConnClosed
		case len(b) == 0:
			return 0, nil
		}
		st.cond.Wait()
	}
	n := st.recv.read(b)
	c.creditConn(int64(n))
	st.creditStream(int64(n))
	return n, nil
}

func (sc *leanStreamConn) Write(b []byte) (int, error) {
	st := sc.st
	c := st.c
	// The Write counts as in progress while it waits for wmu too, so the
	// drain doesn't end the stream under a Write queued behind another.
	c.mu.Lock()
	st.writing++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		st.writing--
		if st.writing == 0 {
			st.cond.Broadcast()
		}
		c.mu.Unlock()
	}()
	st.wmu.Lock()
	defer st.wmu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	written := 0
	for written < len(b) {
		for {
			if st.closed {
				return written, net.ErrClosed
			}
			if st.reset {
				return written, errLeanStreamReset
			}
			if c.closed {
				return written, errLeanConnClosed
			}
			if st.roomLocked() <= 0 {
				// No more than it can queue at once, or it waits for room
				// it doesn't need while smaller writes take what's freed.
				st.awaitRoomLocked(min(len(b)-written, c.peerMaxFrame, leanWriteChunk))
				continue
			}
			if st.sendWin <= 0 || c.connSendWin <= 0 {
				st.awaitCreditLocked()
				continue
			}
			break
		}
		// Bounded by the buffer's room too, so one large frame can't carry
		// the buffer, or st's share of it, far past its limit.
		n := min(len(b)-written, c.peerMaxFrame, leanWriteChunk, int(st.sendWin), int(c.connSendWin), st.roomLocked())
		st.queueDataLocked(0, b[written:written+n])
		st.sendWin -= int64(n)
		c.connSendWin -= int64(n)
		written += n
		c.queued()
	}
	return written, nil
}

func (sc *leanStreamConn) Close() error {
	st := sc.st
	st.c.mu.Lock()
	st.closed = true
	st.dropUnreadLocked()
	st.wakeLocked()
	st.c.mu.Unlock()
	return nil
}

// CloseWrite is a no-op, as for serverStreamConn: the stream ends when the
// handler returns.
func (sc *leanStreamConn) CloseWrite() error { return nil }

func (sc *leanStreamConn) LocalAddr() net.Addr                { return sc.st.c.localAddr }
func (sc *leanStreamConn) RemoteAddr() net.Addr               { return sc.st.c.remoteAddr }
func (sc *leanStreamConn) SetDeadline(t time.Time) error      { return nil }
func (sc *leanStreamConn) SetReadDeadline(t time.Time) error  { return nil }
func (sc *leanStreamConn) SetWriteDeadline(t time.Time) error { return nil }

// batchConn sits beneath the TLS connection. Inside batch, the records TLS
// writes are collected and sent to the socket in one Write when it returns.
// Outside it, writes go straight through, so the handshake and any record TLS
// sends on its own, such as an alert or a KeyUpdate, are not held back.
//
// Records must reach the socket in the order TLS wrote them. A record TLS
// writes while a batch is being sent, which it can because it no longer holds
// its own lock by then, is queued behind the batch rather than sent ahead
// of it.
type batchConn struct {
	net.Conn
	mu sync.Mutex
	// pending is set from the start of a batch until everything it and any
	// record written meanwhile collected has been sent.
	pending bool
	buf     []byte
	spare   []byte // the previous buffer, for reuse
}

func (bc *batchConn) Write(b []byte) (int, error) {
	bc.mu.Lock()
	if bc.pending {
		if len(bc.buf)+len(b) > leanMaxBatch {
			bc.mu.Unlock()
			return 0, errLeanBatchFull
		}
		bc.buf = append(leanReserve(bc.buf, len(b)), b...)
		bc.mu.Unlock()
		return len(b), nil
	}
	bc.mu.Unlock()
	return bc.Conn.Write(b)
}

// batch runs write, which writes through TLS, then sends everything it wrote
// in one socket Write. Only the connection's writer goroutine calls it.
func (bc *batchConn) batch(write func() error) error {
	bc.mu.Lock()
	bc.pending = true
	bc.mu.Unlock()
	err := write()
	for {
		bc.mu.Lock()
		buf := bc.buf
		if len(buf) == 0 {
			bc.pending = false
			bc.mu.Unlock()
			return err
		}
		bc.buf, bc.spare = bc.spare[:0], nil
		bc.mu.Unlock()
		_, werr := bc.Conn.Write(buf)
		bc.mu.Lock()
		if bc.spare == nil {
			bc.spare = buf[:0]
		}
		if werr != nil {
			bc.pending = false
			bc.buf = bc.buf[:0]
			bc.mu.Unlock()
			return errors.Join(err, werr)
		}
		bc.mu.Unlock()
	}
}

// overKeep reports whether either buffer is larger than keep.
func (bc *batchConn) overKeep(keep int) bool {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	return cap(bc.buf) > keep || cap(bc.spare) > keep
}

// trim drops buffers over keep while no batch is being sent.
func (bc *batchConn) trim(keep int) {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	if bc.pending {
		return
	}
	if cap(bc.buf) > keep {
		leanPutBuf(bc.buf)
		bc.buf = nil
	}
	if cap(bc.spare) > keep {
		leanPutBuf(bc.spare)
		bc.spare = nil
	}
}

// The write path's buffers come from pools shared across connections, in
// classes of leanBufMin << i bytes. A stream's queue starts empty and grows
// as frames are queued, and goes when the stream ends or sits drained; with
// thousands of short-lived streams, growing each from nothing, doubling as
// it goes, was most of what the server allocated after the UDP buffers.
const (
	leanBufMin     = 8 << 10
	leanBufClasses = 7 // up to 512KiB, leanMaxWriteBuffer
)

var leanBufPools [leanBufClasses]sync.Pool

// leanBufClass returns the class of the smallest pooled buffer holding n
// bytes, or -1 if none does.
func leanBufClass(n int) int {
	for i := range leanBufClasses {
		if leanBufMin<<i >= n {
			return i
		}
	}
	return -1
}

// leanGetBuf returns an empty buffer with room for at least n bytes.
func leanGetBuf(n int) []byte {
	i := leanBufClass(n)
	if i < 0 {
		return make([]byte, 0, n)
	}
	if b, ok := leanBufPools[i].Get().([]byte); ok {
		return b[:0]
	}
	return make([]byte, 0, leanBufMin<<i)
}

// leanPoisonPut, set by tests, overwrites every buffer returned to a pool,
// so one still in use when returned shows up as corrupt frames.
var leanPoisonPut atomic.Bool

// leanPutBuf returns b to its pool, if it's one of the pooled sizes. b must
// not be used afterwards.
func leanPutBuf(b []byte) {
	if i := leanBufClass(cap(b)); i >= 0 && cap(b) == leanBufMin<<i {
		if leanPoisonPut.Load() {
			b = b[:cap(b)]
			for j := range b {
				b[j] = 0xff
			}
		}
		leanBufPools[i].Put(b[:0]) //nolint:staticcheck // a []byte, boxed: 24 bytes against a pooled buffer
	}
}

// leanReserve returns b with room for n more bytes, moving its contents to
// a pooled buffer at least twice as large when it has to grow, and
// returning the old one to its pool. Past the largest pooled size it grows
// by a quarter, as append does, rather than doubling into an unpooled one.
func leanReserve(b []byte, n int) []byte {
	if cap(b)-len(b) >= n {
		return b
	}
	want := max(len(b)+n, 2*cap(b))
	if leanBufClass(want) < 0 {
		want = max(len(b)+n, cap(b)+cap(b)/4)
	}
	nb := leanGetBuf(want)
	nb = append(nb, b...)
	leanPutBuf(b)
	return nb
}

func appendFrameHeader(b []byte, length int, t http2.FrameType, flags http2.Flags, streamID uint32) []byte {
	return append(b,
		byte(length>>16), byte(length>>8), byte(length),
		byte(t), byte(flags),
		byte(streamID>>24)&0x7f, byte(streamID>>16), byte(streamID>>8), byte(streamID))
}

func appendSettings(b []byte, settings []http2.Setting) []byte {
	b = appendFrameHeader(b, 6*len(settings), http2.FrameSettings, 0, 0)
	for _, s := range settings {
		b = binary.BigEndian.AppendUint16(b, uint16(s.ID))
		b = binary.BigEndian.AppendUint32(b, s.Val)
	}
	return b
}

func appendWindowUpdate(b []byte, streamID, incr uint32) []byte {
	b = appendFrameHeader(b, 4, http2.FrameWindowUpdate, 0, streamID)
	return binary.BigEndian.AppendUint32(b, incr&0x7fffffff)
}

func appendRSTStream(b []byte, streamID uint32, code http2.ErrCode) []byte {
	b = appendFrameHeader(b, 4, http2.FrameRSTStream, 0, streamID)
	return binary.BigEndian.AppendUint32(b, uint32(code))
}

var _ net.Conn = (*leanStreamConn)(nil)
