package session

// §4.0 (0.8.3.26) behaviour of the flights and the transport, over real loopback TCP so
// that "closed with no byte" is observed as zero bytes on the wire.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// pair is a connected loopback TCP pair: a (dialer) and b (accepted).
func pair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func offerOf(t *testing.T, names ...string) []byte {
	t.Helper()
	b, err := EncodeOffer(names)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// established runs a real handshake and returns (initiator, responder).
func established(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	a, b := pair(t)
	type res struct {
		c   *Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := Accept(b, -1)
		ch <- res{c, err}
	}()
	ini, err := Initiate(a, -1)
	if err != nil {
		t.Fatal("initiate:", err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal("accept:", r.err)
	}
	return ini, r.c
}

// ── offer ───────────────────────────────────────────────────────────────────

func TestSessionOfferRoundTrip(t *testing.T) {
	o := offerOf(t, Suite, "Other_Suite")
	if !bytes.HasPrefix(o, []byte{'E', 'C', 'S', 0x01, 2, byte(len(Suite))}) {
		t.Fatalf("offer prefix %x", o[:6])
	}
	names, err := ParseOffer(o)
	if err != nil || len(names) != 2 || names[0] != Suite || names[1] != "Other_Suite" {
		t.Fatalf("parse: %v %v", names, err)
	}
}

func TestSessionOfferMalformedIsRefused(t *testing.T) {
	good := offerOf(t, Suite)
	cases := map[string][]byte{
		"wrong prefix":   append([]byte("ECX\x01"), good[4:]...),
		"wrong version":  append([]byte("ECS\x02"), good[4:]...),
		"n = 0":          {'E', 'C', 'S', 1, 0},
		"n = 17":         append([]byte{'E', 'C', 'S', 1, 17}, bytes.Repeat([]byte{1, 'a'}, 17)...),
		"name length 0":  {'E', 'C', 'S', 1, 1, 0},
		"name length 65": append([]byte{'E', 'C', 'S', 1, 1, 65}, bytes.Repeat([]byte{'a'}, 65)...),
		"space in name":  {'E', 'C', 'S', 1, 1, 3, 'a', ' ', 'b'},
		"0x7F in name":   {'E', 'C', 'S', 1, 1, 1, 0x7F},
		"duplicate name": {'E', 'C', 'S', 1, 2, 1, 'a', 1, 'a'},
		"truncated":      good[:len(good)-1],
	}
	for name, b := range cases {
		if _, err := ParseOffer(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := EncodeOffer([]string{"a", "a"}); err == nil {
		t.Error("encode admitted a duplicate name")
	}
}

// ── flight 1 at the responder ───────────────────────────────────────────────

// acceptGot feeds flight bytes to a responder, half-closes, and returns what the
// responder wrote and Accept's error.
func acceptGot(t *testing.T, flight []byte) ([]byte, error) {
	t.Helper()
	a, b := pair(t)
	errc := make(chan error, 1)
	go func() {
		c, err := Accept(b, -1)
		if c != nil {
			c.Close()
		} else {
			b.Close()
		}
		errc <- err
	}()
	if _, err := a.Write(flight); err != nil {
		t.Fatal(err)
	}
	_ = a.(*net.TCPConn).CloseWrite()
	_ = a.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(a)
	return got, <-errc
}

func m1Flight(t *testing.T, offer []byte, m1len int) []byte {
	t.Helper()
	n, err := NewNoise(Initiator, prologue(offer, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Free()
	m1, _ := n.WriteHandshake()
	if m1len != len(m1) {
		m1 = append(m1, make([]byte, 8)...)[:m1len]
	}
	return append(append(append([]byte(nil), offer...), len16(len(m1))...), m1...)
}

// Every malformed flight 1 is closed with NO byte (§4.0).
// PLANT: answer 0xFF to a malformed offer.
func TestSessionMalformedFlightOneClosesWithNoByte(t *testing.T) {
	good := offerOf(t, Suite)
	cases := map[string][]byte{
		"not this protocol (first byte)": []byte("GET / HTTP/1.1\r\n\r\n"),
		"wrong version byte":             append([]byte("ECS\x02"), good[4:]...),
		"n = 0":                          {'E', 'C', 'S', 1, 0},
		"n = 17":                         {'E', 'C', 'S', 1, 17},
		"name length 0":                  {'E', 'C', 'S', 1, 1, 0},
		"name length 65":                 append([]byte{'E', 'C', 'S', 1, 1, 65}, bytes.Repeat([]byte{'a'}, 65)...),
		"byte outside 0x21-0x7E":         {'E', 'C', 'S', 1, 1, 2, 'a', 0x20, 0, 0},
		"duplicate name":                 append(append([]byte{'E', 'C', 'S', 1, 2}, good[5:]...), good[5:]...),
		"truncated offer":                good[:10],
		"M1 of 1,215 bytes":              m1Flight(t, good, M1Len-1),
		"M1 of 1,217 bytes":              m1Flight(t, good, M1Len+1),
		"truncated M1":                   m1Flight(t, good, M1Len)[:len(good)+2+100],
	}
	for name, flight := range cases {
		got, err := acceptGot(t, flight)
		if err == nil || len(got) != 0 {
			t.Errorf("%s: accept err=%v, responder wrote %d byte(s), want an error and none", name, err, len(got))
		}
	}
}

// Under an unsupported offer[0] the responder skips M1 by its len16 and answers a retry
// under the first offered suite it supports, or 0xFF when there is none.
func TestSessionUnsupportedFirstSuite(t *testing.T) {
	got, err := acceptGot(t, m1Flight(t, offerOf(t, "Foo_Suite", Suite), M1Len))
	if err == nil || !bytes.Equal(got, []byte{0x01}) {
		t.Errorf("offer [Foo, ours]: wrote %x err %v, want 01 then (truncated) failure", got, err)
	}
	got, _ = acceptGot(t, m1Flight(t, offerOf(t, "Foo_Suite"), 7))
	if !bytes.Equal(got, []byte{0xFF}) {
		t.Errorf("offer [Foo]: wrote %x, want ff", got)
	}
}

// A retry is completed under P ‖ k with a fresh M1′.
func TestSessionRetryCompletesUnderPk(t *testing.T) {
	a, b := pair(t)
	offer := offerOf(t, "Foo_Suite", Suite)
	ch := make(chan *Conn, 1)
	go func() {
		c, _ := Accept(b, -1)
		ch <- c
	}()
	if _, err := a.Write(append(append(append([]byte(nil), offer...), 0, 3), 1, 2, 3)); err != nil {
		t.Fatal(err)
	}
	lead := make([]byte, 1)
	if _, err := io.ReadFull(a, lead); err != nil || lead[0] != 1 {
		t.Fatalf("retry byte %x %v", lead, err)
	}
	n, _ := NewNoise(Initiator, prologue(offer, 1))
	defer n.Free()
	m1, _ := n.WriteHandshake()
	a.Write(append(len16(len(m1)), m1...))
	hdr := make([]byte, 3)
	io.ReadFull(a, hdr)
	m2 := make([]byte, M2Len)
	io.ReadFull(a, m2)
	if hdr[0] != 0 || int(hdr[1])<<8|int(hdr[2]) != M2Len {
		t.Fatalf("flight 2 header %x", hdr)
	}
	if err := n.ReadHandshake(m2); err != nil {
		t.Fatal("initiator rejects M2′:", err)
	}
	c := <-ch
	if c == nil {
		t.Fatal("responder failed the retry")
	}
	h, _ := n.HandshakeHash()
	if !bytes.Equal(h, c.Binding()) {
		t.Error("the two ends disagree on h after a retry")
	}
}

// ── flight 2 at the initiator ───────────────────────────────────────────────

// initiateAgainst runs Initiate against a scripted responder that reads flight 1 and
// writes reply.
func initiateAgainst(t *testing.T, reply func(m1 []byte) []byte) (flight1 []byte, err error) {
	t.Helper()
	a, b := pair(t)
	got := make(chan []byte, 1)
	go func() {
		offer, _, _ := readOffer(b)
		l, _ := readLen16(b)
		m1 := make([]byte, l)
		io.ReadFull(b, m1)
		got <- append(append(offer, len16(l)...), m1...)
		b.Write(reply(m1))
		// whatever the initiator sends next is recorded
	}()
	_, err = Initiate(a, -1)
	return <-got, err
}

// The initiator aborts on 0xFF, a retry naming a k it did not offer, and any other byte;
// it never narrows or reorders its offer (it offers exactly one suite, in flight 1).
func TestSessionInitiatorAborts(t *testing.T) {
	for name, lead := range map[string]byte{"0xFF": 0xFF, "retry k=1 not offered": 0x01, "retry k=15": 0x0F, "byte 0x10": 0x10, "byte 0x7A": 0x7A} {
		flight, err := initiateAgainst(t, func([]byte) []byte { return []byte{lead} })
		if err == nil {
			t.Errorf("%s: initiator established", name)
		}
		if !bytes.HasPrefix(flight, offerOf(t, Suite)) {
			t.Errorf("%s: flight 1 does not carry the one-suite offer", name)
		}
	}
}

// Exact lengths: flight 1 is offer ‖ len16(1,216) ‖ M1; an M2 of another length, or one
// that fails any check, aborts the initiator.
func TestSessionLengthsAndTamperedM2(t *testing.T) {
	flight, _ := initiateAgainst(t, func([]byte) []byte { return []byte{0xFF} })
	o := offerOf(t, Suite)
	if len(flight) != len(o)+2+M1Len || flight[len(o)] != byte(M1Len>>8) || flight[len(o)+1] != byte(M1Len&0xFF) {
		t.Fatalf("flight 1 is %d bytes, want %d", len(flight), len(o)+2+M1Len)
	}
	respond := func(tamper func([]byte) []byte) func([]byte) []byte {
		return func(m1 []byte) []byte {
			n, _ := NewNoise(Responder, prologue(o, 0))
			defer n.Free()
			if err := n.ReadHandshake(m1); err != nil {
				return nil
			}
			m2, _ := n.WriteHandshake()
			m2 = tamper(m2)
			return append(append([]byte{0}, len16(len(m2))...), m2...)
		}
	}
	if _, err := initiateAgainst(t, respond(func(m []byte) []byte { return m })); err != nil {
		t.Fatalf("admit twin: an honest M2 is refused: %v", err)
	}
	for name, tamper := range map[string]func([]byte) []byte{
		"M2 1,151 bytes": func(m []byte) []byte { return m[:len(m)-1] },
		"M2 1,153 bytes": func(m []byte) []byte { return append(m, 0) },
		"flipped ct":     func(m []byte) []byte { m[100] ^= 1; return m },
		"flipped tag":    func(m []byte) []byte { m[len(m)-1] ^= 1; return m },
		"zero e (all-zero X25519 output)": func(m []byte) []byte {
			copy(m[:32], make([]byte, 32))
			return m
		},
	} {
		if _, err := initiateAgainst(t, respond(tamper)); err == nil {
			t.Errorf("%s: initiator established", name)
		}
	}
}

// Ephemerals are single-use: two handshakes never share M1 or M2 bytes.
func TestSessionFreshEphemerals(t *testing.T) {
	i1, r1 := established(t)
	i2, r2 := established(t)
	if bytes.Equal(i1.Binding(), i2.Binding()) || bytes.Equal(r1.Binding(), r2.Binding()) {
		t.Fatal("two handshakes produced one binding")
	}
	o := offerOf(t, Suite)
	a, _ := NewNoise(Initiator, prologue(o, 0))
	b, _ := NewNoise(Initiator, prologue(o, 0))
	ma, _ := a.WriteHandshake()
	mb, _ := b.WriteHandshake()
	if bytes.Equal(ma[:32], mb[:32]) || bytes.Equal(ma[32:], mb[32:]) {
		t.Fatal("an X25519 or ML-KEM ephemeral was reused")
	}
	a.Free()
	b.Free()
}

// ── transport ───────────────────────────────────────────────────────────────

func TestSessionTransportRoundTripAndSplit(t *testing.T) {
	ini, res := established(t)
	if !bytes.Equal(ini.Binding(), res.Binding()) {
		t.Fatal("the two ends disagree on h")
	}
	big := bytes.Repeat([]byte{0xAB}, 3*MaxBody+5)
	go func() {
		ini.WriteData([]byte("hello"))
		ini.WriteData(nil) // an empty DATA body is well-formed
		ini.WriteData(big)
		ini.SendClose()
	}()
	res.BeginFrame()
	got := make([]byte, 5+len(big))
	if _, err := io.ReadFull(res, got); err != nil {
		t.Fatal(err)
	}
	if string(got[:5]) != "hello" || !bytes.Equal(got[5:], big) {
		t.Fatal("frame stream mangled")
	}
	res.BeginFrame()
	if _, err := res.Read(make([]byte, 1)); err != ErrPeerClosed {
		t.Fatalf("CLOSE on a boundary: %v, want ErrPeerClosed", err)
	}
	// 3 DATA messages for big (each ≤ 65,518 bytes of body), 1+1 before, then CLOSE.
	if n := ini.noise.Counter(true); n != 1+1+4+1 {
		t.Errorf("sender nonce %d, want 7", n)
	}
}

func TestSessionSealAfterCloseRefused(t *testing.T) {
	ini, _ := established(t)
	if err := ini.SendClose(); err != nil {
		t.Fatal(err)
	}
	if err := ini.WriteData([]byte("x")); err != ErrClosedLocally {
		t.Fatalf("DATA after CLOSE: %v", err)
	}
}

// A transport that ends without CLOSE is truncated.
func TestSessionTransportEndIsTruncated(t *testing.T) {
	ini, res := established(t)
	ini.Raw().Close()
	res.BeginFrame()
	if _, err := res.Read(make([]byte, 1)); err != ErrTruncated {
		t.Fatalf("got %v, want ErrTruncated", err)
	}
}

// Malformed messages end the session with no byte: a short ciphertext, a flipped byte.
func TestSessionMalformedMessages(t *testing.T) {
	for name, msg := range map[string]func(*Conn) []byte{
		"ciphertext of 16 bytes": func(*Conn) []byte { return append(len16(16), make([]byte, 16)...) },
		"flipped ciphertext": func(c *Conn) []byte {
			m, _ := c.noise.Seal(TypeData, []byte("abc"))
			m[3] ^= 0x40
			return m
		},
		"replayed message": func(c *Conn) []byte {
			m, _ := c.noise.Seal(TypeData, []byte("abc"))
			return append(append([]byte(nil), m...), m...)
		},
	} {
		ini, res := established(t)
		raw := msg(ini)
		go ini.Raw().Write(raw)
		res.BeginFrame()
		var err error
		buf := make([]byte, 8)
		for err == nil {
			_, err = res.Read(buf)
		}
		if !errors.Is(err, ErrFailed) {
			t.Errorf("%s: %v, want ErrFailed", name, err)
		}
	}
}
