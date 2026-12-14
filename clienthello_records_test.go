package samizdat

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// recordSplitter reframes the client's first TLS record, the ClientHello,
// into several records cut at the given offsets of the handshake message,
// as glamour's records split or a TLS stack's own fragmenting does. Every
// later byte goes through as written.
type recordSplitter struct {
	net.Conn
	cuts []int

	mu    sync.Mutex
	done  bool
	split int // records the hello went out in
}

func (c *recordSplitter) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return c.Conn.Write(b)
	}
	c.done = true
	if len(b) < 5 || b[0] != 22 || len(b) < 5+int(binary.BigEndian.Uint16(b[3:])) {
		return c.Conn.Write(b) // not a whole first record in one write: leave it
	}
	n := int(binary.BigEndian.Uint16(b[3:]))
	msg, rest := b[5:5+n], b[5+n:]
	var out []byte
	start := 0
	for _, cut := range append(append([]int(nil), c.cuts...), len(msg)) {
		if cut <= start || cut > len(msg) {
			continue
		}
		out = append(out, 22, b[1], b[2], byte((cut-start)>>8), byte(cut-start))
		out = append(out, msg[start:cut]...)
		start = cut
		c.split++
	}
	out = append(out, rest...)
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

// A ClientHello split across records authenticates and tunnels, whatever the
// cuts: through the handshake header, through the session ID that carries
// the auth tag, and into many records.
func TestClientHelloAcrossRecords(t *testing.T) {
	_, addr, pub, id := newCloseTestServer(t, ServerConfig{})
	echo := startEcho(t)
	for _, tc := range []struct {
		name string
		cuts []int
	}{
		{"header across records", []int{2}},
		{"through the session ID", []int{50}},
		{"three records", []int{100, 300}},
		{"eight records", []int{20, 40, 60, 80, 120, 200, 400}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var splitter *recordSplitter
			client, err := NewClient(ClientConfig{
				ServerAddr:  addr,
				ServerName:  "test.example.com",
				PublicKey:   pub,
				ShortID:     id,
				Fingerprint: "chrome",
				Dialer: func(ctx context.Context, network, address string) (net.Conn, error) {
					c, err := (&net.Dialer{}).DialContext(ctx, network, address)
					if err != nil {
						return nil, err
					}
					splitter = &recordSplitter{Conn: c, cuts: tc.cuts}
					return splitter, nil
				},
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := client.DialContext(ctx, "tcp", echo)
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer conn.Close()
			msg := []byte("split hello")
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write: %v", err)
			}
			buf := make([]byte, len(msg))
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(buf, msg) {
				t.Fatalf("echo: %q, %v", buf, err)
			}
			splitter.mu.Lock()
			defer splitter.mu.Unlock()
			if splitter.split != len(tc.cuts)+1 {
				t.Errorf("the hello went out in %d records, want %d", splitter.split, len(tc.cuts)+1)
			}
		})
	}
}

// helloRecords is buildFakeTLSRecord's ClientHello split into records cut at
// the given message offsets.
func helloRecords(cuts ...int) []byte {
	rec := buildFakeTLSRecord()
	msg := rec[5:]
	var out []byte
	start := 0
	for _, cut := range append(cuts, len(msg)) {
		out = append(out, 22, rec[1], rec[2], byte((cut-start)>>8), byte(cut-start))
		out = append(out, msg[start:cut]...)
		start = cut
	}
	return out
}

// A connection whose ClientHello spans records but doesn't authenticate,
// or whose later record isn't a handshake record, or whose hello claims to
// be too large, goes to the cover site with every byte it sent.
func TestClientHelloAcrossRecordsToCoverSite(t *testing.T) {
	split := helloRecords(10, 30)
	notHandshake := append(helloRecords(10)[:5+10], 23, 3, 3, 0, 4, 1, 2, 3, 4)
	tooLarge := []byte{22, 3, 1, 0, 4, 1, 0x02, 0x00, 0x00} // a 128 KiB ClientHello
	for _, tc := range []struct {
		name  string
		bytes []byte
	}{
		{"unauthenticated split hello", split},
		{"application data mid-hello", notHandshake},
		{"ClientHello too large", tooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin, got := recordingOrigin(t)
			_, addr, _, _ := newCloseTestServer(t, ServerConfig{
				MasqueradeDomain: "cover.example",
				MasqueradeAddr:   origin,
			})
			probe, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Fatalf("probe dial: %v", err)
			}
			defer probe.Close()
			if _, err := probe.Write(tc.bytes); err != nil {
				t.Fatalf("probe write: %v", err)
			}
			probe.(*net.TCPConn).CloseWrite()
			select {
			case b := <-got:
				if !bytes.Equal(b, tc.bytes) {
					t.Errorf("cover site received %x, want every byte sent, %x", b, tc.bytes)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the connection never reached the cover site")
			}
		})
	}
}
