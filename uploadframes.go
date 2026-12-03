package samizdat

import (
	"cmp"
	"encoding/binary"
	"net"

	"golang.org/x/net/http2"
)

// uploadFrameLimit sizes the upload buffer x/net holds for each open tunnel.
// x/net writes each frame with its own syscall: 16 KiB frames cost up to 17%
// upload throughput and 42% CPU, while 32 KiB costs nothing measurable.
const uploadFrameLimit = 32 << 10

// uploadFrameConn clamps the peer's upload frame limit for x/net's single reader.
type uploadFrameConn struct {
	net.Conn
	header       [9]byte
	headerBytes  int
	payloadLeft  int
	settings     bool
	settingBytes int
	settingID    [2]byte
	clamp        clampState
	// limit replaces uploadFrameLimit when nonzero.
	limit uint32
}

type clampState uint8

const (
	// clampCompare: the value matches the limit's leading bytes so far.
	clampCompare clampState = iota
	clampKeep
	clampRewrite
)

func (c *uploadFrameConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.rewrite(b[:n])
	return n, err
}

func (c *uploadFrameConn) rewrite(b []byte) {
	for len(b) > 0 {
		if c.payloadLeft == 0 {
			n := copy(c.header[c.headerBytes:], b)
			b = b[n:]
			c.headerBytes += n
			if c.headerBytes < len(c.header) {
				return
			}
			c.headerBytes = 0
			h := &c.header
			c.payloadLeft = int(h[0])<<16 | int(h[1])<<8 | int(h[2])
			c.settings = h[3] == byte(http2.FrameSettings) &&
				h[4]&byte(http2.FlagSettingsAck) == 0 &&
				binary.BigEndian.Uint32(h[5:])&0x7fffffff == 0 &&
				c.payloadLeft%6 == 0
			continue
		}

		n := min(len(b), c.payloadLeft)
		if c.settings {
			c.clampSettings(b[:n])
		}
		b = b[n:]
		c.payloadLeft -= n
	}
}

func (c *uploadFrameConn) clampSettings(b []byte) {
	var limit [4]byte
	binary.BigEndian.PutUint32(limit[:], cmp.Or(c.limit, uploadFrameLimit))
	for i, value := range b {
		k := c.settingBytes
		switch {
		case k < 2:
			c.settingID[k] = value
		case k == 2:
			// A value of 2^24 or more is illegal: leave it for x/net to reject.
			c.clamp = clampKeep
			if c.settingID == [2]byte{0, byte(http2.SettingMaxFrameSize)} && value == 0 {
				c.clamp = clampCompare
			}
		case c.clamp == clampCompare && value > limit[k-2]:
			c.clamp = clampRewrite
			b[i] = limit[k-2]
		case c.clamp == clampCompare && value < limit[k-2]:
			c.clamp = clampKeep
		case c.clamp == clampRewrite:
			b[i] = limit[k-2]
		}
		c.settingBytes = (k + 1) % 6
	}
}
