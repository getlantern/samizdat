//go:build go1.25

package samizdat

import (
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"

	"golang.org/x/net/http2"
)

func TestH2TunnelEmptyReadWaitsForDataOrEOF(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		h2 := newH2Server(10)
		// ConfigureServer keeps the server's channel pool within this bubble.
		if err := http2.ConfigureServer(&http.Server{}, h2); err != nil {
			t.Fatal(err)
		}
		go h2.ServeConn(server, &http2.ServeConnOpts{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				var trigger [1]byte
				if _, err := io.ReadFull(r.Body, trigger[:]); err != nil {
					return
				}
				w.Write([]byte("data"))
				w.(http.Flusher).Flush()
				io.Copy(io.Discard, r.Body)
			}),
		})

		cc, err := (&http2.Transport{}).NewClientConn(client)
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := io.Pipe()
		defer pw.Close()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, "https://example.com:443", pr)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT returned %s", resp.Status)
		}
		body := &h2StreamRWC{reader: resp.Body}
		probe := func() <-chan readResult {
			t.Helper()
			result := make(chan readResult, 1)
			go func() {
				n, err := body.Read(nil)
				result <- readResult{n: n, err: err}
			}()
			synctest.Wait()
			select {
			case res := <-result:
				t.Fatalf("empty HTTP/2 tunnel read returned (%d, %v) before DATA or EOF", res.n, res.err)
			default:
			}
			return result
		}

		ready := probe()
		if _, err := pw.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if res := <-ready; res.n != 0 || res.err != nil {
			t.Fatalf("empty tunnel read after DATA = (%d, %v), want (0, nil)", res.n, res.err)
		}
		var data [4]byte
		if _, err := io.ReadFull(body, data[:]); err != nil || string(data[:]) != "data" {
			t.Fatalf("tunnel data after empty read = (%q, %v), want (\"data\", nil)", data, err)
		}
		ready = probe()
		pw.Close()
		if res := <-ready; res.n != 0 || res.err != io.EOF {
			t.Fatalf("empty tunnel read after END_STREAM = (%d, %v), want (0, EOF)", res.n, res.err)
		}
	})
}

func TestStreamConnPausedConsumerPumpBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		body := &pumpTestBody{closed: make(chan struct{})}
		dataReady := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
		sizes := make(chan int, 2)
		chunk := 0
		body.read = func(p []byte) (int, error) {
			if chunk == len(dataReady) {
				return 0, io.EOF
			}
			select {
			case <-dataReady[chunk]:
				if len(p) == 0 {
					return 0, nil
				}
				chunk++
				sizes <- cap(p)
				return copy(p, "x"), nil
			case <-body.closed:
				return 0, io.EOF
			}
		}
		sc := newPumpTestConn(t, body)
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			var b [1]byte
			if n, err := sc.Read(b[:]); n != 1 || err != nil || b[0] != 'x' {
				t.Errorf("first read = (%d, %v, %q), want (1, nil, 'x')", n, err, b)
			}
		}()
		synctest.Wait()
		close(dataReady[0])
		<-readDone
		firstSize := <-sizes
		close(dataReady[1])
		synctest.Wait()
		if got := <-sizes; got > smallReadChunkSize {
			t.Fatalf("paused reader's pump retains %d bytes, want at most %d", got, smallReadChunkSize)
		}
		if firstSize != largeReadChunkSize {
			t.Fatalf("pump buffer for a waiting reader = %d bytes, want %d", firstSize, largeReadChunkSize)
		}
	})
}
