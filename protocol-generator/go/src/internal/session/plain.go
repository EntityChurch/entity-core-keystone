package session

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// The `plain` channel binding (ENTITY-CHANNEL-PLAIN 1.0 §2–§4; registered by core
// §4.0a, 0.8.3.27). It provides C-0
// (a fresh binding value) and C-5 (whole transport messages) and nothing else: no
// confidentiality, no integrity, no exclusive binding value. It is never a default and
// never a fallback; a listener serves it only when its operator names it.
//
//	initiator → "ECP" 0x01 ‖ r_i     (36 bytes)
//	responder → 0x00 ‖ r_r           (33 bytes)
//	binding   = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)
//	M         = len16 ‖ type ‖ body  (as tls13's, in the clear)

// ChannelPlain is the `plain` binding's name.
const ChannelPlain = "plain"

// PlainLabel prefixes the binding value's hash input.
const PlainLabel = "entity-core-plain/1"

// MaxPlainBody is the largest DATA body: 65,535 less the type byte.
const MaxPlainBody = 65534

var plainPrefix = []byte{'E', 'C', 'P', 0x01}

// Secure reports whether a registered binding is a secure binding (C-1 to C-4). The
// core reads it in exactly three places (core §4.0, 0.8.3.27): whether an authored
// request needs its own `expires_at`, what CLOSE proves, and P-2/P-3/P-5.
func Secure(channel string) bool { return channel == ChannelECS || channel == ChannelTLS13 }

// PlainBinding is the binding value for the two random halves.
func PlainBinding(ri, rr []byte) []byte {
	h := sha256.New()
	h.Write([]byte(PlainLabel))
	h.Write(ri)
	h.Write(rr)
	return h.Sum(nil)
}

// PlainConn is an established `plain` channel.
type PlainConn struct {
	raw net.Conn
	// r counts §4.10 (g) and, while bounded, reads the socket with no read-ahead
	// (countingReader, K-02b-3); its n is the input consumed, the exchange included.
	r    *countingReader
	role Role
	h    []byte

	wmu       sync.Mutex
	sentClose bool

	recvClosed atomic.Bool
	rbuf       []byte
	frameStart bool
}

var _ Channel = (*PlainConn)(nil)

// InitiatePlain sends the initiator's 36 bytes and reads the responder's 33.
func InitiatePlain(raw net.Conn, preLimit int64) (*PlainConn, error) {
	r := newCounting(raw, preLimit)
	ri := make([]byte, 32)
	if _, err := rand.Read(ri); err != nil {
		return nil, ErrFailed
	}
	if _, err := raw.Write(append(append([]byte(nil), plainPrefix...), ri...)); err != nil {
		return nil, ErrFailed
	}
	resp := make([]byte, 33)
	if _, err := io.ReadFull(r, resp); err != nil || resp[0] != 0x00 {
		return nil, ErrFailed
	}
	return &PlainConn{raw: raw, r: r, role: Initiator, h: PlainBinding(ri, resp[1:]), frameStart: true}, nil
}

// AcceptPlain reads the initiator's 36 bytes and answers. A wrong prefix, a version
// other than 0x01 or a short read closes with no byte (the caller closes raw). The
// prefix is checked a byte at a time, so a stream that is not a plain open is closed at
// its first wrong byte rather than held until 36 bytes arrive (K-16: go's
// session_malformed_flight_closed_no_byte sends a 27-byte HTTP line).
func AcceptPlain(raw net.Conn, preLimit int64) (*PlainConn, error) {
	r := newCounting(raw, preLimit)
	first := make([]byte, 36)
	for i, b := range plainPrefix {
		got, err := readByte(r)
		if err != nil || got != b {
			return nil, ErrFailed
		}
		first[i] = got
	}
	if _, err := io.ReadFull(r, first[len(plainPrefix):]); err != nil {
		return nil, ErrFailed
	}
	rr := make([]byte, 32)
	if _, err := rand.Read(rr); err != nil {
		return nil, ErrFailed
	}
	if _, err := raw.Write(append([]byte{0x00}, rr...)); err != nil {
		return nil, ErrFailed
	}
	if preLimit >= 0 { // the exchange is counted; the first frame is judged at its end (P4)
		r.limit.Store(preLimit + PipelineSlack)
	}
	return &PlainConn{raw: raw, r: r, role: Responder, h: PlainBinding(first[4:], rr), frameStart: true}, nil
}

// ChannelName is "plain".
func (c *PlainConn) ChannelName() string { return ChannelPlain }

// Binding is the binding value (C-0 only).
func (c *PlainConn) Binding() []byte { return append([]byte(nil), c.h...) }

// Suite is the binding's own suite: plain has none.
func (c *PlainConn) Suite() string { return "plain/1" }

// Role is this end's role.
func (c *PlainConn) Role() Role { return c.role }

// Raw is the underlying transport.
func (c *PlainConn) Raw() net.Conn { return c.raw }

// Established lifts the pre-establishment byte bound.
func (c *PlainConn) Established() { c.r.limit.Store(-1) }

// InputThrough is §4.10 (g)'s count: the input through the end of the message carrying
// the last frame-stream byte Read delivered, less that message's body bytes not yet
// delivered (PROPOSAL-POST-0.8.3.42-A DRAFT 5, K-02b-2). A plain message is
// len16 ‖ type ‖ body with nothing after the body, so this is the delivered byte's own
// offset, as it was at DRAFT 3; the reader holds nothing past the message (K-02b-3).
func (c *PlainConn) InputThrough() int64 { return c.r.n - int64(len(c.rbuf)) }

// Close ends the transport.
func (c *PlainConn) Close() error { return c.raw.Close() }

// WriteData writes b as DATA messages, in one write under the one write lock.
func (c *PlainConn) WriteData(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentClose {
		return ErrClosedLocally
	}
	var out []byte
	for {
		chunk := b
		if len(chunk) > MaxPlainBody {
			chunk = chunk[:MaxPlainBody]
		}
		out = append(out, len16(1+len(chunk))...)
		out = append(out, TypeData)
		out = append(out, chunk...)
		b = b[len(chunk):]
		if len(b) == 0 {
			break
		}
	}
	_, err := c.raw.Write(out)
	return err
}

// SendClose writes CLOSE.
func (c *PlainConn) SendClose() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentClose {
		return nil
	}
	c.sentClose = true
	_, err := c.raw.Write([]byte{0x00, 0x01, TypeClose})
	return err
}

// SentClose reports whether this end has sent CLOSE.
func (c *PlainConn) SentClose() bool {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.sentClose
}

// ReadMessage reads one transport message, with tls13's rules.
func (c *PlainConn) ReadMessage() (byte, []byte, error) {
	first, err := readByte(c.r)
	if err != nil {
		if errors.Is(err, ErrBound) {
			return 0, nil, ErrBound
		}
		return 0, nil, ErrTruncated
	}
	second, err := readByte(c.r)
	if err != nil {
		return 0, nil, ErrFailed
	}
	l := int(first)<<8 | int(second)
	if l < 1 {
		return 0, nil, ErrFailed
	}
	pt := make([]byte, l)
	if _, err := io.ReadFull(c.r, pt); err != nil {
		if errors.Is(err, ErrBound) {
			return 0, nil, ErrBound
		}
		return 0, nil, ErrFailed
	}
	switch pt[0] {
	case TypeData:
		return TypeData, pt[1:], nil
	case TypeClose:
		if l != 1 {
			return 0, nil, ErrFailed
		}
		return TypeClose, nil, nil
	default:
		return 0, nil, ErrFailed
	}
}

// BeginFrame tells the reader that the next byte read starts a §1.6 frame.
func (c *PlainConn) BeginFrame() { c.frameStart = true }

// Read is the frame stream.
func (c *PlainConn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		if c.recvClosed.Load() {
			return 0, ErrPeerClosed
		}
		typ, body, err := c.ReadMessage()
		if err != nil {
			return 0, err
		}
		if typ == TypeClose {
			if !c.frameStart {
				return 0, ErrFailed
			}
			c.recvClosed.Store(true)
			return 0, ErrPeerClosed
		}
		c.rbuf = body
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	c.frameStart = false
	return n, nil
}
