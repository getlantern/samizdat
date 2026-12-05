package samizdat

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/net/http2"
)

type readOnlyConn struct {
	net.Conn
	reader io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func TestUploadFrameConn(t *testing.T) {
	stream := func(sizes []uint32) []byte {
		b := appendSettings(nil, []http2.Setting{
			{ID: http2.SettingHeaderTableSize, Val: 1 << 20},
			{ID: http2.SettingMaxFrameSize, Val: sizes[0]},
			{ID: http2.SettingInitialWindowSize, Val: 0x00050005},
		})
		b = appendFrameHeader(b, 0, http2.FrameSettings, http2.FlagSettingsAck, 0)
		b = appendSettings(b, nil)
		nested := appendSettings(nil, []http2.Setting{{ID: http2.SettingMaxFrameSize, Val: 1 << 20}})
		b = appendFrameHeader(b, len(nested), http2.FrameData, 0, 1)
		b = append(b, nested...)
		// Leave malformed SETTINGS frames for x/net to reject.
		payload := nested[9:]
		b = appendFrameHeader(b, len(payload), http2.FrameSettings, http2.FlagSettingsAck, 0)
		b = append(b, payload...)
		b = appendFrameHeader(b, len(payload), http2.FrameSettings, 0, 1)
		b = append(b, payload...)
		b = appendFrameHeader(b, len(payload)+1, http2.FrameSettings, 0, 0)
		b = append(b, payload...)
		b = append(b, 0x05)
		for _, size := range sizes[1:] {
			b = appendSettings(b, []http2.Setting{{ID: http2.SettingMaxFrameSize, Val: size}})
		}
		return b
	}
	for _, limit := range []uint32{16 << 10, 32 << 10, uploadFrameLimit, 0x12345, 1<<24 - 1} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			sizes := []uint32{1 << 20, 16383, 16 << 10, limit - 1, limit, limit + 1,
				limit | 0xff, limit + 0x100, 1<<24 - 1, 1 << 24, 0xffffffff}
			clamped := make([]uint32, len(sizes))
			for i, size := range sizes {
				clamped[i] = size
				if size > limit && size >= 16384 && size < 1<<24 {
					clamped[i] = limit
				}
			}
			input, want := stream(sizes), stream(clamped)
			check := func(reader io.Reader, split int) {
				t.Helper()
				conn := &uploadFrameConn{Conn: readOnlyConn{reader: reader}, limit: limit}
				got, err := io.ReadAll(conn)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("split %d: got %x, want %x", split, got, want)
				}
			}
			for split := range len(input) + 1 {
				check(io.MultiReader(bytes.NewReader(input[:split]), bytes.NewReader(input[split:])), split)
			}
			check(iotest.OneByteReader(bytes.NewReader(input)), -1)
			check(iotest.DataErrReader(bytes.NewReader(input)), -1)
		})
	}
}

func TestTunnelUploadFrameSize(t *testing.T) {
	const upload = 512 << 10
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var clientWrites, serverWrites writeRecorder
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		newH2Server(10).ServeConn(&recordedConn{Conn: server, r: &serverWrites}, &http2.ServeConnOpts{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				io.Copy(io.Discard, r.Body)
			}),
		})
	}()

	tr, err := newH2Transport(&recordedConn{Conn: client, r: &clientWrites}, "example.com:443", 10, receiveWindows{}, keepAlive{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tr.close()
		<-serverDone
	})
	open := func() net.Conn {
		t.Helper()
		if !tr.tryReserve() {
			t.Fatal("failed to reserve a tunnel")
		}
		conn, err := tr.openReserved(t.Context(), "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	// The second tunnel starts after the first response confirms SETTINGS were processed.
	warm := open()
	if err := warm.Close(); err != nil {
		t.Fatal(err)
	}
	conn := open()
	defer conn.Close()
	if n, err := conn.Write(make([]byte, upload)); n != upload || err != nil {
		t.Fatalf("upload wrote %d of %d bytes: %v", n, upload, err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatal(err)
	}

	fr := http2.NewFramer(nil, bytes.NewReader(serverWrites.bytes()))
	frame, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	settings, ok := frame.(*http2.SettingsFrame)
	if !ok {
		t.Fatalf("server's first frame is %T, want SETTINGS", frame)
	}
	// The client clamps whatever the server advertises above
	// uploadFrameLimit, so the server must advertise more for this to test it.
	if serverMaxReadFrameSize <= uploadFrameLimit {
		t.Fatalf("serverMaxReadFrameSize %d doesn't exceed uploadFrameLimit %d", serverMaxReadFrameSize, uploadFrameLimit)
	}
	if size, ok := settings.Value(http2.SettingMaxFrameSize); !ok || size != serverMaxReadFrameSize {
		t.Fatalf("server advertised MAX_FRAME_SIZE %d (present: %v), want %d", size, ok, serverMaxReadFrameSize)
	}

	fr = http2.NewFramer(nil, bytes.NewReader(clientWrites.bytes()[len(http2.ClientPreface):]))
	var total, largest int
	for total < upload {
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("after %d upload bytes: %v", total, err)
		}
		if data, ok := frame.(*http2.DataFrame); ok {
			n := len(data.Data())
			total += n
			largest = max(largest, n)
		}
	}
	if total != upload || largest != uploadFrameLimit {
		t.Fatalf("uploaded %d bytes, largest DATA frame %d bytes; want %d and %d", total, largest, upload, uploadFrameLimit)
	}
}
