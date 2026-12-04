package session

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// The `tls13` channel binding (ENTITY-CHANNEL-TLS13 1.0 §2–§4; registered by core
// §4.0a, 0.8.3.27): TLS 1.3 only, X25519MLKEM768 only, no early data, no resumption, ALPN
// "entity-core/1" required, a fresh self-signed server certificate that is never an
// input to identity, no client certificate, and the RFC 9266 exporter as the binding
// value. Inside TLS the application data carries the SAME transport messages `ecs`
// carries, in the clear to us (TLS protects them):
//
//	M         = len16 ‖ plaintext      1 ≤ plaintext length ≤ 65,535
//	plaintext = type ‖ body            0x01 DATA (frame-stream bytes) · 0x02 CLOSE (empty)
//
// Truncation is decided by CLOSE alone: a stream that ends without a received CLOSE was
// truncated, whether or not a close_notify arrived.

const (
	// ALPN is the protocol name both ends require.
	ALPN = "entity-core/1"
	// ExporterLabel is RFC 9266's tls-exporter label; the context is empty.
	ExporterLabel = "EXPORTER-Channel-Binding"
	// MaxTLSBody is the largest body one in-TLS transport message carries (65,535 − 1).
	MaxTLSBody = 0xFFFF - 1
)

// ErrNotHybrid: the handshake completed under a group other than X25519MLKEM768.
var ErrNotHybrid = errors.New("session: tls13 group is not X25519MLKEM768")

// NewTLS13Certificate is a fresh self-signed ECDSA P-256 certificate (any subject).
// Nobody verifies it: "The certificate is never read for identity" (ENTITY-CHANNEL-TLS13 §2).
func NewTLS13Certificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "entity-core"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// TLS13ServerConfig is the responder's configuration: TLS 1.3, the hybrid group only,
// no tickets (a PSK offered is then ignored: a full handshake), ALPN, no client
// certificate requested.
func TLS13ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		NextProtos:             []string{ALPN},
		ClientAuth:             tls.NoClientCert,
	}
}

// TLS13ClientConfig is the initiator's configuration: TLS 1.3, the hybrid group only,
// no session cache, ALPN, and any server certificate accepted unchecked.
func TLS13ClientConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		ClientSessionCache:     nil,
		NextProtos:             []string{ALPN},
		InsecureSkipVerify:     true, // the certificate is never read for identity
	}
}

// limitConn is the raw transport with §4.10 (g)'s bound on bytes received before
// establishment, counted from the first byte — TLS handshake records included.
type limitConn struct {
	net.Conn
	n     int64
	limit atomic.Int64 // < 0: unbounded
	// recs, on a tls13 responder only, walks the TLS record layer while the bound is set,
	// so that no read crosses a record's end (K-02b-3).
	recs *tlsRecords
}

// Read, while bounded on a responder, never reads past the end of the TLS record being
// read: crypto/tls asks for "at least" a header or a record body and fills whatever more
// the socket has ("a best effort attempt to fetch extra input"), so without this cap it
// holds the next records before the `authenticate` is decided.
// PROPOSAL-POST-0.8.3.42-A DRAFT 5 (K-02b-3, §4.2): "until then holds no input past the
// transport message that carries the `authenticate`'s last byte" — under tls13, the TLS
// record. BEFORE (until 2026-12-02, DRAFT 3): reads were cut only at the bound (plus
// PipelineSlack), and crypto/tls read ahead of the record it was opening.
func (lc *limitConn) Read(p []byte) (int, error) {
	lim := lc.limit.Load()
	if lim >= 0 {
		if lc.n >= lim {
			return 0, ErrBound
		}
		if room := lim - lc.n; int64(len(p)) > room {
			p = p[:room]
		}
		if lc.recs != nil {
			if room := lc.recs.room(); len(p) > room {
				p = p[:room]
			}
		}
	}
	n, err := lc.Conn.Read(p)
	if lim >= 0 && lc.recs != nil {
		lc.recs.observe(p[:n])
	}
	lc.n += int64(n)
	return n, err
}

// tlsRecords walks the record layer of what a tls13 responder receives (RFC 8446 §5.1:
// type ‖ legacy_version ‖ len16 in the clear) to place each record's end; nothing else
// is read out of the records.
// BEFORE (until 2026-12-02, DRAFT 3): it also kept a ledger of application records and
// their plaintext (taken as length − 17), and InputThrough mapped a plaintext byte back
// to a raw offset through it; with reads stopping at record ends (DRAFT 5) the count is
// the raw input read less the plaintext not yet delivered, padding included.
type tlsRecords struct {
	hdr  [5]byte
	fill int // header bytes held
	left int // body bytes of the current record still to come
}

// room is how many bytes may be read without crossing the current record's end: the rest
// of its header, or the rest of its body.
func (t *tlsRecords) room() int {
	if t.left > 0 {
		return t.left
	}
	return len(t.hdr) - t.fill
}

func (t *tlsRecords) observe(b []byte) {
	for len(b) > 0 {
		if t.left > 0 {
			k := t.left
			if k > len(b) {
				k = len(b)
			}
			t.left -= k
			b = b[k:]
			continue
		}
		t.hdr[t.fill] = b[0]
		t.fill++
		b = b[1:]
		if t.fill < len(t.hdr) {
			continue
		}
		t.fill = 0
		t.left = int(t.hdr[3])<<8 | int(t.hdr[4])
	}
}

// TLSConn is an established `tls13` channel.
type TLSConn struct {
	raw   net.Conn
	lc    *limitConn
	tc    *tls.Conn
	r     *bufio.Reader
	role  Role
	h     []byte
	suite string

	wmu       sync.Mutex
	sentClose bool

	recvClosed atomic.Bool
	// reader state — the single reading goroutine only
	frameStart bool
	// msgLeft is the body of the current DATA message not yet read out of the decrypted
	// stream: Read delivers a message's body as its records arrive (K-02b-3).
	msgLeft int
}

var _ Channel = (*TLSConn)(nil)

// InitiateTLS13 runs the initiator's TLS 1.3 handshake on raw and checks the result.
func InitiateTLS13(raw net.Conn, preLimit int64) (*TLSConn, error) {
	return InitiateTLS13With(raw, preLimit, TLS13ClientConfig())
}

// InitiateTLS13With is InitiateTLS13 under a given client configuration (tests offer
// what a conformant initiator never would). The post-handshake checks are not
// configurable.
func InitiateTLS13With(raw net.Conn, preLimit int64, cfg *tls.Config) (*TLSConn, error) {
	lc := &limitConn{Conn: raw}
	lc.limit.Store(preLimit)
	tc := tls.Client(lc, cfg)
	if err := tc.Handshake(); err != nil {
		return nil, ErrFailed
	}
	return establishTLS13(raw, lc, tc, Initiator)
}

// AcceptTLS13 runs the responder's TLS 1.3 handshake on raw and checks the result.
func AcceptTLS13(raw net.Conn, cert tls.Certificate, preLimit int64) (*TLSConn, error) {
	return AcceptTLS13With(raw, preLimit, TLS13ServerConfig(cert))
}

// AcceptTLS13With is AcceptTLS13 under a given server configuration (tests only).
func AcceptTLS13With(raw net.Conn, preLimit int64, cfg *tls.Config) (*TLSConn, error) {
	lc := &limitConn{Conn: raw}
	lc.limit.Store(preLimit)
	if preLimit >= 0 {
		lc.recs = &tlsRecords{}
	}
	tc := tls.Server(lc, cfg)
	if err := tc.Handshake(); err != nil {
		return nil, ErrFailed
	}
	if preLimit >= 0 { // the exchange is counted; the first frame is judged at its end (P4)
		lc.limit.Store(preLimit + PipelineSlack)
	}
	return establishTLS13(raw, lc, tc, Responder)
}

// establishTLS13 is what each end checks after the handshake, whatever its stack let
// through: TLS 1.3, the negotiated group X25519MLKEM768 (go CH-2), ALPN entity-core/1,
// no resumption. Any failure ends the connection; the caller closes raw (no
// close_notify, no byte).
func establishTLS13(raw net.Conn, lc *limitConn, tc *tls.Conn, role Role) (*TLSConn, error) {
	cs := tc.ConnectionState()
	if cs.Version != tls.VersionTLS13 || cs.DidResume || cs.NegotiatedProtocol != ALPN {
		return nil, ErrFailed
	}
	if cs.CurveID != tls.X25519MLKEM768 {
		return nil, ErrNotHybrid
	}
	h, err := cs.ExportKeyingMaterial(ExporterLabel, nil, 32)
	if err != nil {
		return nil, ErrFailed
	}
	return &TLSConn{raw: raw, lc: lc, tc: tc, r: bufio.NewReaderSize(tc, 64*1024), role: role,
		h: h, suite: tls.CipherSuiteName(cs.CipherSuite), frameStart: true}, nil
}

// ChannelName is this binding's name, "tls13".
func (c *TLSConn) ChannelName() string { return ChannelTLS13 }

// Binding is the RFC 9266 exporter value.
func (c *TLSConn) Binding() []byte { return append([]byte(nil), c.h...) }

// Suite is the negotiated TLS 1.3 cipher suite.
func (c *TLSConn) Suite() string { return c.suite }

// Role is this end's handshake role.
func (c *TLSConn) Role() Role { return c.role }

// Raw is the underlying transport.
func (c *TLSConn) Raw() net.Conn { return c.raw }

// TLS is the TLS connection (tests).
func (c *TLSConn) TLS() *tls.Conn { return c.tc }

// Established lifts the pre-establishment byte bound.
func (c *TLSConn) Established() { c.lc.limit.Store(-1) }

// InputThrough is §4.10 (g)'s count: the raw input from the first byte (the TLS
// handshake included) through the end of the TLS record carrying the last frame-stream
// byte Read delivered — its header, ciphertext, inner content type, padding and tag —
// less the plaintext of that record not yet delivered (PROPOSAL-POST-0.8.3.42-A DRAFT 5,
// K-02b-2: "less the bytes of later frames that message carries"). It is lc.n less what
// the buffer holds, because on a bounded responder nothing past that record has been read
// (limitConn, K-02b-3) and each crypto/tls Read is handed a buffer larger than a record's
// plaintext, so crypto/tls itself holds none of it. Elsewhere (an initiator, no bound) it
// is the raw input read less the buffered plaintext.
// BEFORE (until 2026-12-02, DRAFT 3): it counted to the delivered byte inside its record,
// so the record's inner type and tag (17 bytes) were not counted, and P4-c (an
// `authenticate` ending at 65,534 in a record ending at 65,551) was answered 200.
func (c *TLSConn) InputThrough() int64 { return c.lc.n - int64(c.r.Buffered()) }

// Close ends the transport. close_notify is sent only after CLOSE has been sent AND
// received (spike §3); otherwise the TCP connection is simply closed.
func (c *TLSConn) Close() error {
	c.wmu.Lock()
	clean := c.sentClose && c.recvClosed.Load()
	c.wmu.Unlock()
	if clean {
		return c.tc.Close() // close_notify, then the transport
	}
	return c.raw.Close()
}

// WriteData writes b as DATA messages of at most MaxTLSBody bytes each, in one write
// under the one write lock.
func (c *TLSConn) WriteData(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentClose {
		return ErrClosedLocally
	}
	var out []byte
	for {
		chunk := b
		if len(chunk) > MaxTLSBody {
			chunk = chunk[:MaxTLSBody]
		}
		out = append(out, len16(1+len(chunk))...)
		out = append(out, TypeData)
		out = append(out, chunk...)
		b = b[len(chunk):]
		if len(b) == 0 {
			break
		}
	}
	_, err := c.tc.Write(out)
	return err
}

// SendClose writes CLOSE (len16 = 1, type 0x02).
func (c *TLSConn) SendClose() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentClose {
		return nil
	}
	c.sentClose = true
	_, err := c.tc.Write([]byte{0x00, 0x01, TypeClose})
	return err
}

// SentClose reports whether this end has sent CLOSE.
func (c *TLSConn) SentClose() bool {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.sentClose
}

// ReadMessage reads one transport message. The stream ending at a message boundary —
// by close_notify or by the transport — is ErrTruncated; ending inside a message, a
// zero length, an unknown type and a CLOSE with a body are ErrFailed.
func (c *TLSConn) ReadMessage() (byte, []byte, error) {
	first, err := c.r.ReadByte()
	if err != nil {
		if err == ErrBound || errors.Is(err, ErrBound) {
			return 0, nil, ErrBound
		}
		return 0, nil, ErrTruncated
	}
	second, err := c.r.ReadByte()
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
func (c *TLSConn) BeginFrame() { c.frameStart = true }

// Read is the frame stream, as Conn.Read — except that a DATA message's body is
// delivered as its records arrive, not after the whole message is read: an in-TLS
// message may span several records, and a message carrying an `authenticate`'s tail and
// the head of a later frame must not pull in the records behind the one carrying the
// tail (PROPOSAL-POST-0.8.3.42-A DRAFT 5, K-02b-3). Its rules are ReadMessage's: the
// stream ending at a message boundary is ErrTruncated, inside one ErrFailed; a zero
// length, an unknown type and a CLOSE with a body are ErrFailed.
// BEFORE (until 2026-12-02): Read took whole messages from ReadMessage.
func (c *TLSConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.msgLeft == 0 {
		if c.recvClosed.Load() {
			return 0, ErrPeerClosed
		}
		typ, l, err := c.readHead()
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
		c.msgLeft = l - 1 // an empty DATA body is well-formed
	}
	if len(p) > c.msgLeft {
		p = p[:c.msgLeft]
	}
	n, err := c.r.Read(p)
	c.msgLeft -= n
	if n == 0 {
		if errors.Is(err, ErrBound) {
			return 0, ErrBound
		}
		return 0, ErrFailed // the stream ended inside a message
	}
	c.frameStart = false
	return n, nil
}

// readHead reads a message's len16 and type: DATA with its length, or a body-less CLOSE.
func (c *TLSConn) readHead() (byte, int, error) {
	first, err := c.r.ReadByte()
	if err != nil {
		if errors.Is(err, ErrBound) {
			return 0, 0, ErrBound
		}
		return 0, 0, ErrTruncated
	}
	second, err := c.r.ReadByte()
	if err != nil {
		if errors.Is(err, ErrBound) {
			return 0, 0, ErrBound
		}
		return 0, 0, ErrFailed
	}
	l := int(first)<<8 | int(second)
	if l < 1 {
		return 0, 0, ErrFailed
	}
	typ, err := c.r.ReadByte()
	if err != nil {
		if errors.Is(err, ErrBound) {
			return 0, 0, ErrBound
		}
		return 0, 0, ErrFailed
	}
	switch {
	case typ == TypeData:
		return TypeData, l, nil
	case typ == TypeClose && l == 1:
		return TypeClose, l, nil
	default:
		return 0, 0, ErrFailed
	}
}
