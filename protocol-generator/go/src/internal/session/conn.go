package session

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// The `ecs` binding over a reliable ordered byte stream: its flights (ENTITY-CHANNEL-ECS
// §2) and its transport messages (§3), under core §4.0's channel contract.

// PrologueLabel begins every prologue: P = "entity-core-session/1" ‖ offer (‖ k).
const PrologueLabel = "entity-core-session/1"

// Responder flight-2 lead bytes.
const (
	flightContinue byte = 0x00
	flightNoSuite  byte = 0xFF
	maxRetryK      byte = 0x0F
)

var (
	// ErrPeerClosed: the other end's CLOSE arrived on a frame boundary — its direction
	// is closed (§4.0 *Close — both directions* (3)).
	ErrPeerClosed = errors.New("session: the other end sent CLOSE")
	// ErrTruncated: the transport ended without a CLOSE having been received (§4.0 (4)).
	ErrTruncated = errors.New("session: transport ended without CLOSE (truncated)")
	// ErrBound: a pre-establishment bound (§4.10 (g)) was crossed.
	ErrBound = errors.New("session: pre-establishment byte bound")
	// ErrClosedLocally: this end already sent CLOSE; nothing more may be sealed.
	ErrClosedLocally = errors.New("session: CLOSE already sent")
)

// PipelineSlack is how far past the §4.10 (g) bound a responder's reads may run once the
// binding's exchange is done: one whole transport message of any registered binding
// (len16 ‖ 65,535). PROPOSAL-POST-0.8.3.42-A P4: (g) counts the session's input up to
// the END OF THE FIRST `authenticate` FRAME, and what follows it is judged after that
// `authenticate` is decided — so the transport message carrying its tail must be read
// whole even where the bytes behind the tail cross the bound. The bound itself is then
// judged on the frame (InputThrough, read by the peer when the frame is complete); the
// slack only keeps the reads finite. BEFORE (until 2026-12-02): the reads were cut AT the
// bound, so an `authenticate` sharing a DATA message with the start of a frame past (g)
// was never read and the session ended unanswered.
const PipelineSlack = 2 + 0xFFFF

// Conn is an established session over a byte stream. One goroutine reads (Read /
// ReadMessage); any number write — every write is encrypt-and-write under one lock, in
// nonce order (§6.11 (a′)).
type Conn struct {
	raw   net.Conn
	r     *countingReader
	noise *Noise
	role  Role
	h     []byte
	suite string

	wmu       sync.Mutex
	sentClose bool

	// reader state — the single reading goroutine only
	rbuf       []byte
	frameStart bool
	recvClosed bool
}

// Binding is the session's h, the only channel-binding value (ENTITY-CHANNEL-ECS §2 *Keys*).
func (c *Conn) Binding() []byte { return append([]byte(nil), c.h...) }

// Role is this end's handshake role.
func (c *Conn) Role() Role { return c.role }

// Suite is the negotiated suite name.
func (c *Conn) Suite() string { return c.suite }

// Raw is the underlying transport.
func (c *Conn) Raw() net.Conn { return c.raw }

// Close ends the transport and wipes the keys. It sends nothing.
func (c *Conn) Close() error {
	err := c.raw.Close()
	c.noise.Free()
	return err
}

// Established marks the session established for §4.10 (g): bytes past this point are
// no longer counted against the pre-establishment bound.
func (c *Conn) Established() { c.r.limit.Store(-1) }

// InputThrough is §4.10 (g)'s count at the frame stream's read position: the session's
// input from its first byte (flights 1–2 included) through the END of the DATA message
// carrying the last body byte Read has delivered — its len16, its sealed type ‖ body and
// its 16-byte tag — less the body bytes of that message not yet delivered. At the end of
// the first frame those are exactly the later frames' bytes the message carries.
// PROPOSAL-POST-0.8.3.42-A DRAFT 5 (K-02b-2, §4.10(g)): "counting through the transport
// message that carries the last byte of the session's first `authenticate`, less the
// bytes of later frames that message carries". c.r.n is that message's end because the
// bounded reader holds nothing past it (countingReader). The single reading goroutine only.
// BEFORE (until 2026-12-02, DRAFT 3): it counted to the delivered byte, so the message's
// tag was not counted and an `authenticate` ending within 16 bytes of (g), in a message
// ending past it, was answered 200.
func (c *Conn) InputThrough() int64 { return c.r.n - int64(len(c.rbuf)) }

// countingReader enforces §4.10 (g), bytes received before establishment.
//
// While a bound is set it reads the transport DIRECTLY, never through a buffer: every
// caller asks for exactly the bytes the binding needs next (a flight field, a len16, one
// message's ciphertext), so the socket is never read past the transport message being
// read. PROPOSAL-POST-0.8.3.42-A DRAFT 5 (K-02b-3, §4.2): "until then holds no input past
// the transport message that carries the `authenticate`'s last byte" — a read-ahead
// buffer that is merely subtracted later is still holding. Once the bound is lifted
// (established, or a refused `authenticate`'s drain) reads go through a 64 KiB buffer,
// created then, so it never holds a byte read under the bound.
// BEFORE (until 2026-12-02): a bufio.Reader sat under the counter from the first byte and
// read up to 64 KiB ahead of the message the session was opening.
type countingReader struct {
	raw   io.Reader
	buf   *bufio.Reader // nil until the first unbounded read
	n     int64
	limit atomic.Int64 // < 0: unbounded
}

// Read never delivers a byte past the bound: a read is truncated at it, and the next
// read answers ErrBound with no data. (Returning the bytes WITH the error would be
// lost on io.ReadFull, which drops an error once it has its count.)
func (cr *countingReader) Read(p []byte) (int, error) {
	if lim := cr.limit.Load(); lim >= 0 {
		if cr.n >= lim {
			return 0, ErrBound
		}
		if room := lim - cr.n; int64(len(p)) > room {
			p = p[:room]
		}
		n, err := cr.raw.Read(p)
		cr.n += int64(n)
		return n, err
	}
	if cr.buf == nil {
		cr.buf = bufio.NewReaderSize(cr.raw, 64*1024)
	}
	n, err := cr.buf.Read(p)
	cr.n += int64(n)
	return n, err
}

func newCounting(raw net.Conn, limit int64) *countingReader {
	cr := &countingReader{raw: raw}
	cr.limit.Store(limit)
	return cr
}

func readByte(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

func readLen16(r io.Reader) (int, error) {
	var b [2]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return int(binary.BigEndian.Uint16(b[:])), nil
}

func len16(n int) []byte { return []byte{byte(n >> 8), byte(n)} }

func prologue(offer []byte, k int) []byte {
	p := append([]byte(PrologueLabel), offer...)
	if k > 0 {
		p = append(p, byte(k))
	}
	return p
}

// Initiate runs the initiator's half of ENTITY-CHANNEL-ECS §2 on raw: flight 1 with an offer of this
// peer's one suite, then flight 2. It aborts — returning an error, having sent nothing
// further — on any failure in M2, a second retry, a k it did not offer, 0xFF, or any
// other byte; it never narrows or reorders its offer. preLimit bounds the bytes it
// reads before establishment (§4.10 (g); < 0 disables).
func Initiate(raw net.Conn, preLimit int64) (*Conn, error) {
	offerNames := []string{Suite}
	offer, err := EncodeOffer(offerNames)
	if err != nil {
		return nil, err
	}
	r := newCounting(raw, preLimit)
	n, err := NewNoise(Initiator, prologue(offer, 0))
	if err != nil {
		return nil, err
	}
	m1, err := n.WriteHandshake()
	if err != nil {
		n.Free()
		return nil, err
	}
	flight := append(append(append([]byte(nil), offer...), len16(len(m1))...), m1...)
	if _, err := raw.Write(flight); err != nil {
		n.Free()
		return nil, err
	}
	retried := false
	for {
		lead, err := readByte(r)
		if err != nil {
			n.Free()
			return nil, err
		}
		switch {
		case lead == flightContinue:
			l, err := readLen16(r)
			if err != nil || l != M2Len {
				n.Free()
				return nil, ErrFailed
			}
			m2 := make([]byte, l)
			if _, err := io.ReadFull(r, m2); err != nil {
				n.Free()
				return nil, ErrFailed
			}
			if err := n.ReadHandshake(m2); err != nil {
				n.Free()
				return nil, ErrFailed
			}
			h, err := n.HandshakeHash()
			if err != nil {
				n.Free()
				return nil, ErrFailed
			}
			return &Conn{raw: raw, r: r, noise: n, role: Initiator, h: h, suite: offerNames[0], frameStart: true}, nil
		case lead >= 0x01 && lead <= maxRetryK:
			// A retry under offer[k]: abort on a second one and on a k not offered.
			k := int(lead)
			if retried || k >= len(offerNames) {
				n.Free()
				return nil, ErrFailed
			}
			retried = true
			n.Free()
			// Fresh ephemerals, offer[k], prologue P ‖ k.
			if n, err = NewNoise(Initiator, prologue(offer, k)); err != nil {
				return nil, err
			}
			if m1, err = n.WriteHandshake(); err != nil {
				n.Free()
				return nil, err
			}
			if _, err := raw.Write(append(len16(len(m1)), m1...)); err != nil {
				n.Free()
				return nil, err
			}
		default: // 0xFF (no offered suite is supported) and any other byte
			n.Free()
			return nil, ErrFailed
		}
	}
}

// readOffer reads flight 1's offer byte by byte, so that a stream that is not this
// protocol is refused at its first byte and nothing past a malformed field is read.
func readOffer(r io.Reader) ([]byte, []string, error) {
	want := []byte{'E', 'C', 'S', 0x01}
	offer := make([]byte, 0, 80)
	for _, w := range want {
		b, err := readByte(r)
		if err != nil || b != w {
			return nil, nil, ErrFailed
		}
		offer = append(offer, b)
	}
	cnt, err := readByte(r)
	if err != nil || cnt < 1 || cnt > 16 {
		return nil, nil, ErrFailed
	}
	offer = append(offer, cnt)
	for i := 0; i < int(cnt); i++ {
		l, err := readByte(r)
		if err != nil || l < 1 || l > 64 {
			return nil, nil, ErrFailed
		}
		name := make([]byte, l)
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, nil, ErrFailed
		}
		offer = append(append(offer, l), name...)
	}
	// Bytes in 0x21–0x7E and no duplicate: the C-ABI's parser is the authority.
	names, err := ParseOffer(offer)
	if err != nil {
		return nil, nil, err
	}
	return offer, names, nil
}

// Accept runs the responder's half of ENTITY-CHANNEL-ECS §2 on raw. Every malformed flight 1 — wrong
// prefix, n outside 1–16, a bad name, a duplicate, a truncated offer, an M1 of the
// wrong length under a supported offer[0] — is closed with no byte (the caller closes).
// Under an unsupported offer[0] it skips M1 by its len16 and answers a retry under the
// first offered suite it supports, or 0xFF. On success M2 has been written behind
// 0x00; the caller sends its first frame next.
func Accept(raw net.Conn, preLimit int64) (*Conn, error) {
	r := newCounting(raw, preLimit)
	offer, names, err := readOffer(r)
	if err != nil {
		return nil, err
	}
	sel := -1
	for i, name := range names {
		if name == Suite {
			sel = i
			break
		}
	}
	m1len, err := readLen16(r)
	if err != nil {
		return nil, ErrFailed
	}
	k := 0
	if sel != 0 {
		// Skip M1 by its len16, then retry or refuse.
		if _, err := io.CopyN(io.Discard, r, int64(m1len)); err != nil {
			return nil, ErrFailed
		}
		if sel < 0 || sel > int(maxRetryK) {
			_, _ = raw.Write([]byte{flightNoSuite})
			return nil, ErrFailed
		}
		k = sel
		if _, err := raw.Write([]byte{byte(k)}); err != nil {
			return nil, err
		}
		if m1len, err = readLen16(r); err != nil {
			return nil, ErrFailed
		}
	}
	if m1len != M1Len {
		return nil, ErrFailed
	}
	m1 := make([]byte, m1len)
	if _, err := io.ReadFull(r, m1); err != nil {
		return nil, ErrFailed
	}
	n, err := NewNoise(Responder, prologue(offer, k))
	if err != nil {
		return nil, err
	}
	if err := n.ReadHandshake(m1); err != nil {
		n.Free()
		return nil, ErrFailed
	}
	m2, err := n.WriteHandshake()
	if err != nil {
		n.Free()
		return nil, ErrFailed
	}
	h, err := n.HandshakeHash()
	if err != nil {
		n.Free()
		return nil, ErrFailed
	}
	if _, err := raw.Write(append(append([]byte{flightContinue}, len16(len(m2))...), m2...)); err != nil {
		n.Free()
		return nil, err
	}
	if preLimit >= 0 { // the exchange is counted; the first frame is judged at its end (P4)
		r.limit.Store(preLimit + PipelineSlack)
	}
	return &Conn{raw: raw, r: r, noise: n, role: Responder, h: h, suite: names[sel], frameStart: true}, nil
}

// ── transport ───────────────────────────────────────────────────────────────

// WriteData seals b — bytes of the §1.6 frame stream, normally one whole frame — as
// DATA messages of at most MaxBody bytes each, and writes them in one write, under the
// one write lock: a frame's messages are never interleaved with another's, and nonces
// are taken in the order the bytes reach the wire.
func (c *Conn) WriteData(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentClose {
		return ErrClosedLocally
	}
	var out []byte
	for {
		chunk := b
		if len(chunk) > MaxBody {
			chunk = chunk[:MaxBody]
		}
		t, err := c.noise.Seal(TypeData, chunk)
		if err != nil {
			return err
		}
		out = append(out, t...)
		b = b[len(chunk):]
		if len(b) == 0 {
			break
		}
	}
	_, err := c.raw.Write(out)
	return err
}

// SendClose seals and writes CLOSE: this end's direction is closed (§4.0 (2)).
func (c *Conn) SendClose() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentClose {
		return nil
	}
	t, err := c.noise.Seal(TypeClose, nil)
	if err != nil {
		return err
	}
	c.sentClose = true
	_, err = c.raw.Write(t)
	return err
}

// SentClose reports whether this end has sent CLOSE.
func (c *Conn) SentClose() bool {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.sentClose
}

// ReadMessage reads and opens one transport message. A length outside 17..65,535, a
// failed decryption, an unknown type, a CLOSE with a body and anything after CLOSE
// are ErrFailed; the transport ending is ErrTruncated.
func (c *Conn) ReadMessage() (byte, []byte, error) {
	l, err := readLen16(c.r)
	if err != nil {
		if err == ErrBound {
			return 0, nil, err
		}
		if err == io.EOF {
			return 0, nil, ErrTruncated
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, ErrFailed
		}
		return 0, nil, err
	}
	if l < MinCT {
		c.noise.Free()
		return 0, nil, ErrFailed
	}
	ct := make([]byte, l)
	if _, err := io.ReadFull(c.r, ct); err != nil {
		if err == ErrBound {
			return 0, nil, err
		}
		return 0, nil, ErrFailed
	}
	return c.noise.Open(ct)
}

// BeginFrame tells the reader that the next byte read starts a §1.6 frame: a CLOSE is
// well-formed only there (§4.0 "a CLOSE … not on a frame boundary" is malformed).
func (c *Conn) BeginFrame() { c.frameStart = true }

// Read is the decrypted §1.6 frame stream (DATA bodies, concatenated in order). It
// returns ErrPeerClosed on a CLOSE at a frame boundary, ErrFailed on a malformed
// message (a CLOSE mid-frame included), ErrTruncated if the transport ends.
func (c *Conn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		if c.recvClosed {
			return 0, ErrPeerClosed
		}
		typ, body, err := c.ReadMessage()
		if err != nil {
			return 0, err
		}
		if typ == TypeClose {
			if !c.frameStart {
				c.noise.Free()
				return 0, ErrFailed
			}
			c.recvClosed = true
			return 0, ErrPeerClosed
		}
		c.rbuf = body // an empty DATA body is well-formed
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	c.frameStart = false
	return n, nil
}
