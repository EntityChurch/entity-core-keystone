package session

// SPIKE tls13 — the binding at the channel layer, over real loopback TCP: the
// constraints of the spike file §2 (hybrid group only, ALPN required, no resumption,
// the RFC 9266 exporter), its in-band transport messages and close (§3), and the
// address naming of §4.
//
// PLANTS (each must redden a named test):
//   T1 accept any negotiated group (drop the CurveID check and offer X25519 too)
//                                                       → TestTLS13NonHybridGroupIsNoChannel
//   T2 accept a missing ALPN                            → TestTLS13ALPNRequired
//   T3 read close_notify (io.EOF) as a clean end        → TestTLS13CloseNotifyWithoutCLOSEIsTruncated
//   T4 send close_notify before CLOSE was received      → TestTLS13CloseOrder
//   T5 hand tls.Server the raw conn, not the counting one (the handshake's bytes go
//      uncounted)                                       → TestTLS13HandshakeCountsAgainstBudget
//      (executed 2026-10-16 in a scratch copy: T5 left every other test in the module
//      green — this row is the only thing that pins §4.10 (g) on tls13)

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func tlsCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, err := NewTLS13Certificate()
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// tlsPair runs the handshake under the given configurations; either result may be nil
// with its error.
func tlsPair(t *testing.T, client, server *tls.Config) (*TLSConn, error, *TLSConn, error) {
	t.Helper()
	a, b := pair(t)
	_ = a.SetDeadline(time.Now().Add(10 * time.Second))
	_ = b.SetDeadline(time.Now().Add(10 * time.Second))
	type res struct {
		c   *TLSConn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := AcceptTLS13With(b, -1, server)
		if err != nil {
			_ = b.Close()
		}
		ch <- res{c, err}
	}()
	ini, ierr := InitiateTLS13With(a, -1, client)
	if ierr != nil {
		_ = a.Close()
	}
	r := <-ch
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return ini, ierr, r.c, r.err
}

// §4.10 (g) (core 0.8.3.27): bytes received before establishment are counted "from its
// first, the channel binding's own exchange included" — on tls13 the TLS handshake
// records. AcceptTLS13 is the listener's call (peer/transport.go, PreEstablishmentBytes):
// a budget below the ClientHello fails the handshake; the 64 KiB default completes it,
// and the bytes it read were counted.
func TestTLS13HandshakeCountsAgainstBudget(t *testing.T) {
	run := func(budget int64) (bool, int64) {
		a, b := pair(t)
		_ = a.SetDeadline(time.Now().Add(10 * time.Second))
		_ = b.SetDeadline(time.Now().Add(10 * time.Second))
		type res struct {
			c   *TLSConn
			err error
		}
		ch := make(chan res, 1)
		go func() {
			c, err := AcceptTLS13(b, tlsCert(t), budget)
			if err != nil {
				_ = b.Close()
			}
			ch <- res{c, err}
		}()
		_, _ = InitiateTLS13(a, -1)
		r := <-ch
		_ = a.Close()
		_ = b.Close()
		if r.err != nil {
			return false, -1
		}
		return true, r.c.lc.n
	}
	okSmall, _ := run(512)
	okFull, n := run(64 * 1024)
	if okSmall || !okFull || n <= 512 {
		t.Fatalf("budget 512 completed=%v, budget 64 KiB completed=%v with %d bytes counted; want false, true, > 512", okSmall, okFull, n)
	}
}

func TestTLS13LoopbackBindingAndMessages(t *testing.T) {
	ini, ierr, res, rerr := tlsPair(t, TLS13ClientConfig(), TLS13ServerConfig(tlsCert(t)))
	if ierr != nil || rerr != nil {
		t.Fatalf("handshake: initiator %v, responder %v", ierr, rerr)
	}
	if ini.ChannelName() != ChannelTLS13 || res.ChannelName() != ChannelTLS13 {
		t.Fatalf("channel names %q %q", ini.ChannelName(), res.ChannelName())
	}
	if len(ini.Binding()) != 32 || !bytes.Equal(ini.Binding(), res.Binding()) {
		t.Fatalf("binding values differ or are not 32 bytes: %x / %x", ini.Binding(), res.Binding())
	}
	cs := ini.TLS().ConnectionState()
	want, _ := cs.ExportKeyingMaterial("EXPORTER-Channel-Binding", []byte{}, 32)
	if !bytes.Equal(want, ini.Binding()) {
		t.Fatal("binding is not the RFC 9266 exporter with an empty context")
	}
	if cs.CurveID != tls.X25519MLKEM768 || cs.NegotiatedProtocol != ALPN || cs.DidResume || len(cs.PeerCertificates) == 0 {
		t.Fatalf("connection state: group %v alpn %q resumed %v", cs.CurveID, cs.NegotiatedProtocol, cs.DidResume)
	}
	if rs := res.TLS().ConnectionState(); len(rs.PeerCertificates) != 0 {
		t.Fatal("the responder received a client certificate; none is requested")
	}
	// A frame larger than one message splits into DATA messages and reassembles.
	big := bytes.Repeat([]byte{0xA5}, 2*MaxTLSBody+10)
	go func() { _ = ini.WriteData(big) }()
	got := make([]byte, len(big))
	res.BeginFrame()
	if _, err := io.ReadFull(res, got); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("frame stream: %v", err)
	}
	// Close: CLOSE each way, then close_notify.
	if err := ini.SendClose(); err != nil {
		t.Fatal(err)
	}
	res.BeginFrame()
	if _, err := res.Read(make([]byte, 1)); err != ErrPeerClosed {
		t.Fatalf("after CLOSE: %v, want ErrPeerClosed", err)
	}
	if err := res.WriteData([]byte{1}); err != nil {
		t.Fatal(err)
	}
	_ = res.SendClose()
	if err := ini.WriteData([]byte{1}); err != ErrClosedLocally {
		t.Fatalf("DATA after CLOSE: %v, want ErrClosedLocally", err)
	}
	ini.BeginFrame()
	b1 := make([]byte, 1)
	if n, err := ini.Read(b1); n != 1 || err != nil {
		t.Fatalf("data before the responder's CLOSE: %d %v", n, err)
	}
	ini.BeginFrame()
	if _, err := ini.Read(b1); err != ErrPeerClosed {
		t.Fatalf("responder's CLOSE: %v", err)
	}
}

// recConn records every byte read from the transport.
type recConn struct {
	net.Conn
	got bytes.Buffer
}

func (r *recConn) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.got.Write(p[:n])
	return n, err
}

// records counts the TLS records in a recorded byte stream.
func records(b []byte) int {
	n := 0
	for len(b) >= 5 {
		l := int(b[3])<<8 | int(b[4])
		if len(b) < 5+l {
			break
		}
		b = b[5+l:]
		n++
	}
	return n
}

// closeRecords runs one connection in which the initiator sends CLOSE, optionally
// receives the responder's, then Closes; it returns the number of TLS records the
// responder received in all.
func closeRecords(t *testing.T, exchange bool) int {
	t.Helper()
	a, b := pair(t)
	defer a.Close()
	rb := &recConn{Conn: b}
	ch := make(chan *TLSConn, 1)
	go func() {
		c, _ := AcceptTLS13(rb, tlsCert(t), -1)
		ch <- c
	}()
	ini, err := InitiateTLS13(a, -1)
	res := <-ch
	if err != nil || res == nil {
		t.Fatalf("handshake: %v", err)
	}
	_ = ini.SendClose()
	if exchange {
		_ = res.SendClose()
		ini.BeginFrame()
		if _, err := ini.Read(make([]byte, 1)); err != ErrPeerClosed {
			t.Fatal(err)
		}
	}
	_ = ini.Close()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, res.TLS())
	_ = b.Close()
	return records(rb.got.Bytes())
}

// T4: close_notify follows CLOSE sent AND received; a Close before that is a bare TCP
// close. (Go's crypto/tls reports a bare TCP end at a record boundary as io.EOF, the
// same as close_notify, so the records on the wire are counted instead.)
func TestTLS13CloseOrder(t *testing.T) {
	bare := closeRecords(t, false)
	clean := closeRecords(t, true)
	if clean != bare+1 {
		t.Fatalf("records received: %d after CLOSE only, %d after the CLOSE exchange; want exactly one more (close_notify)", bare, clean)
	}
}

// A non-hybrid group offered, or accepted, is no channel — at either end.
func TestTLS13NonHybridGroupIsNoChannel(t *testing.T) {
	classical := TLS13ClientConfig()
	classical.CurvePreferences = []tls.CurveID{tls.X25519}
	if _, ierr, _, rerr := tlsPair(t, classical, TLS13ServerConfig(tlsCert(t))); ierr == nil || rerr == nil {
		t.Errorf("an X25519-only initiator got a channel: initiator %v, responder %v", ierr, rerr)
	}
	server := TLS13ServerConfig(tlsCert(t))
	server.CurvePreferences = []tls.CurveID{tls.X25519}
	if _, ierr, _, _ := tlsPair(t, TLS13ClientConfig(), server); ierr == nil {
		t.Error("the initiator accepted a responder that offers X25519 only")
	}
	// A handshake that the stacks complete under X25519 (an initiator offering both, a
	// responder accepting X25519 only): the post-handshake check (go CH-2) refuses it at
	// BOTH ends, whatever the configuration let through.
	both := TLS13ClientConfig()
	both.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	server = TLS13ServerConfig(tlsCert(t))
	server.CurvePreferences = []tls.CurveID{tls.X25519}
	_, ierr, _, rerr := tlsPair(t, both, server)
	if ierr != ErrNotHybrid || rerr != ErrNotHybrid {
		t.Errorf("a negotiated X25519: initiator %v, responder %v, want ErrNotHybrid both", ierr, rerr)
	}
}

func TestTLS13ALPNRequired(t *testing.T) {
	none := TLS13ClientConfig()
	none.NextProtos = nil
	if _, _, _, rerr := tlsPair(t, none, TLS13ServerConfig(tlsCert(t))); rerr == nil {
		t.Error("the responder accepted an initiator offering no ALPN")
	}
	other := TLS13ClientConfig()
	other.NextProtos = []string{"h2"}
	if _, ierr, _, rerr := tlsPair(t, other, TLS13ServerConfig(tlsCert(t))); ierr == nil || rerr == nil {
		t.Error("a different ALPN got a channel")
	}
	server := TLS13ServerConfig(tlsCert(t))
	server.NextProtos = nil
	if _, ierr, _, _ := tlsPair(t, TLS13ClientConfig(), server); ierr == nil {
		t.Error("the initiator accepted a responder that selected no ALPN")
	}
}

// Resumption is refused: an initiator with a session cache still gets full handshakes.
func TestTLS13NoResumption(t *testing.T) {
	cfg := TLS13ClientConfig()
	cfg.SessionTicketsDisabled = false
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	server := TLS13ServerConfig(tlsCert(t))
	for i := 0; i < 2; i++ {
		ini, ierr, res, rerr := tlsPair(t, cfg, server)
		if ierr != nil || rerr != nil {
			t.Fatalf("handshake %d: %v %v", i, ierr, rerr)
		}
		// Let any post-handshake ticket arrive before the next dial.
		_ = res.WriteData([]byte{1})
		ini.BeginFrame()
		_, _ = ini.Read(make([]byte, 1))
		if ini.TLS().ConnectionState().DidResume {
			t.Fatalf("handshake %d resumed", i)
		}
	}
}

// Truncation is decided by CLOSE alone: close_notify then the TCP end, with no CLOSE,
// is a truncated stream.
func TestTLS13CloseNotifyWithoutCLOSEIsTruncated(t *testing.T) {
	ini, ierr, res, rerr := tlsPair(t, TLS13ClientConfig(), TLS13ServerConfig(tlsCert(t)))
	if ierr != nil || rerr != nil {
		t.Fatalf("handshake: %v %v", ierr, rerr)
	}
	_ = res.WriteData([]byte("frame"))
	_ = res.TLS().CloseWrite() // close_notify
	_ = res.raw.Close()
	typ, body, err := ini.ReadMessage()
	if err != nil || typ != TypeData || string(body) != "frame" {
		t.Fatalf("DATA: %v", err)
	}
	if _, _, err := ini.ReadMessage(); err != ErrTruncated {
		t.Fatalf("close_notify without CLOSE: %v, want ErrTruncated", err)
	}
	ini.BeginFrame()
	if _, err := ini.Read(make([]byte, 1)); err != ErrTruncated {
		t.Fatalf("frame stream: %v, want ErrTruncated", err)
	}
}

// The malformed rules of 0.8.3.26 §4.0 *Transport messages*, in TLS.
func TestTLS13MalformedMessages(t *testing.T) {
	rows := []struct {
		what  string
		bytes []byte
		frame bool // read through the frame stream mid-frame
	}{
		{"zero length", []byte{0, 0}, false},
		{"unknown type", []byte{0, 1, 0x03}, false},
		{"CLOSE with a body", []byte{0, 2, 0x02, 0x00}, false},
		{"ends inside a message", []byte{0, 5, 0x01, 'a'}, false},
		{"CLOSE not on a frame boundary", []byte{0, 2, 0x01, 'a', 0, 1, 0x02}, true},
	}
	for _, r := range rows {
		ini, ierr, res, rerr := tlsPair(t, TLS13ClientConfig(), TLS13ServerConfig(tlsCert(t)))
		if ierr != nil || rerr != nil {
			t.Fatalf("handshake: %v %v", ierr, rerr)
		}
		_, _ = res.TLS().Write(r.bytes)
		_ = res.TLS().Close()
		var err error
		if r.frame {
			ini.BeginFrame()
			b := make([]byte, 1)
			if _, err = ini.Read(b); err == nil {
				_, err = ini.Read(b)
			}
		} else {
			_, _, err = ini.ReadMessage()
		}
		if err != ErrFailed {
			t.Errorf("%s: %v, want ErrFailed", r.what, err)
		}
	}
	// An empty DATA body is well-formed.
	ini, _, res, _ := tlsPair(t, TLS13ClientConfig(), TLS13ServerConfig(tlsCert(t)))
	_, _ = res.TLS().Write([]byte{0, 1, 0x01})
	if typ, body, err := ini.ReadMessage(); err != nil || typ != TypeData || len(body) != 0 {
		t.Errorf("empty DATA: %v", err)
	}
}

func TestParseAddressNamesTheBinding(t *testing.T) {
	rows := []struct{ in, ch, hp string }{
		{"tls13://127.0.0.1:9", ChannelTLS13, "127.0.0.1:9"},
		{"ecs://127.0.0.1:9", ChannelECS, "127.0.0.1:9"},
		{"127.0.0.1:9", ChannelECS, "127.0.0.1:9"},
		{"[::1]:9", ChannelECS, "[::1]:9"},
	}
	for _, r := range rows {
		ch, hp, ok := ParseAddress(r.in)
		if !ok || ch != r.ch || hp != r.hp {
			t.Errorf("%s: %q %q %v", r.in, ch, hp, ok)
		}
	}
	for _, bad := range []string{"tls://127.0.0.1:9", "tls13://", "127.0.0.1", "quic://h:1"} {
		if _, _, ok := ParseAddress(bad); ok {
			t.Errorf("%s parsed", bad)
		}
	}
}

var _ net.Conn = (*limitConn)(nil)
