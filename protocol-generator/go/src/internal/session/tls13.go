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
}

func (lc *limitConn) Read(p []byte) (int, error) {
	if lim := lc.limit.Load(); lim >= 0 {
		if lc.n >= lim {
			return 0, ErrBound
		}
		if room := lim - lc.n; int64(len(p)) > room {
			p = p[:room]
		}
	}
	n, err := lc.Conn.Read(p)
	lc.n += int64(n)
	return n, err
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
	rbuf       []byte
	frameStart bool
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
	tc := tls.Server(lc, cfg)
	if err := tc.Handshake(); err != nil {
		return nil, ErrFailed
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

// Read is the frame stream, as Conn.Read.
func (c *TLSConn) Read(p []byte) (int, error) {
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
