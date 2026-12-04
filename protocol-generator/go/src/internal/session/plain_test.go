package session

// SPIKE plain — the `plain` binding at the channel layer, over real loopback TCP (spike
// file SPIKE-2026-10-15-plain-and-signed-responses-what-the-spike-builds §2): the 36 and
// 33 bytes, the binding value, a refusal that closes with no byte, the transport
// messages in the clear, truncation decided by CLOSE alone, and address naming.
//
// PLANTS (each must redden a named test):
//   P1 drop r_r from the binding value               → TestPlainLoopbackBindingAndMessages
//   P2 accept any version byte                       → TestPlainRefusalsCloseWithNoByte
//   P3 read a transport end at a boundary as a clean close → TestPlainEndWithoutCLOSEIsTruncated

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"
)

func plainPair(t *testing.T) (*PlainConn, error, *PlainConn, error, net.Conn, net.Conn) {
	t.Helper()
	a, b := pair(t)
	_ = a.SetDeadline(time.Now().Add(10 * time.Second))
	_ = b.SetDeadline(time.Now().Add(10 * time.Second))
	type res struct {
		c   *PlainConn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := AcceptPlain(b, -1)
		ch <- res{c, err}
	}()
	ini, ierr := InitiatePlain(a, -1)
	r := <-ch
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return ini, ierr, r.c, r.err, a, b
}

func TestPlainLoopbackBindingAndMessages(t *testing.T) {
	ini, ierr, res, rerr, _, _ := plainPair(t)
	if ierr != nil || rerr != nil {
		t.Fatalf("exchange: %v %v", ierr, rerr)
	}
	if ini.ChannelName() != ChannelPlain || res.ChannelName() != ChannelPlain || Secure(ChannelPlain) {
		t.Fatalf("names %q %q, secure %v", ini.ChannelName(), res.ChannelName(), Secure(ChannelPlain))
	}
	if !Secure(ChannelECS) || !Secure(ChannelTLS13) {
		t.Fatal("ecs and tls13 are secure bindings")
	}
	if len(ini.Binding()) != 32 || !bytes.Equal(ini.Binding(), res.Binding()) {
		t.Fatalf("binding values differ: %x / %x", ini.Binding(), res.Binding())
	}
	// The value is SHA-256 of the label and both halves: a fixed vector.
	ri, rr := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	want := sha256.Sum256(append(append([]byte("entity-core-plain/1"), ri...), rr...))
	if !bytes.Equal(PlainBinding(ri, rr), want[:]) {
		t.Fatal("binding value is not SHA-256(label ‖ r_i ‖ r_r)")
	}
	// Two connections never share a value (C-0).
	ini2, _, _, _, _, _ := plainPair(t)
	if bytes.Equal(ini.Binding(), ini2.Binding()) {
		t.Fatal("two connections computed one binding value")
	}
	// A frame larger than the largest body crosses intact, split across messages.
	big := bytes.Repeat([]byte{0xAB}, 2*MaxPlainBody+10)
	if err := ini.WriteData(big); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(big))
	res.BeginFrame()
	if _, err := io.ReadFull(res, got); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("large frame: %v", err)
	}
	// Clean close: CLOSE each way.
	if err := ini.SendClose(); err != nil {
		t.Fatal(err)
	}
	res.BeginFrame()
	if _, err := res.Read(make([]byte, 1)); err != ErrPeerClosed {
		t.Fatalf("after CLOSE: %v, want ErrPeerClosed", err)
	}
}

// A wrong prefix, a version other than 0x01, or a short read closes with no byte.
func TestPlainRefusalsCloseWithNoByte(t *testing.T) {
	r32 := bytes.Repeat([]byte{7}, 32)
	for _, row := range []struct {
		what  string
		bytes []byte
	}{
		{"ecs prefix", append([]byte("ECS\x01"), r32...)},
		{"version 0x02", append([]byte("ECP\x02"), r32...)},
		{"short read", []byte("ECP\x01\x00\x01")},
		{"a TLS ClientHello", append([]byte{0x16, 0x03, 0x01, 0x00}, r32...)},
	} {
		a, b := pair(t)
		done := make(chan error, 1)
		go func() {
			_, err := AcceptPlain(b, -1)
			if err != nil {
				_ = b.Close()
			}
			done <- err
		}()
		_, _ = a.Write(row.bytes)
		if row.what == "short read" {
			_ = a.(*net.TCPConn).CloseWrite()
		}
		if err := <-done; err == nil {
			t.Errorf("%s: accepted", row.what)
		}
		_ = a.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, _ := a.Read(make([]byte, 1)); n != 0 {
			t.Errorf("%s: the responder sent a byte", row.what)
		}
		_ = a.Close()
	}
}

// Truncation is decided by CLOSE alone: a transport that ends at a message boundary
// without a received CLOSE is ErrTruncated (C-5).
func TestPlainEndWithoutCLOSEIsTruncated(t *testing.T) {
	ini, _, _, _, _, b := plainPair(t)
	_, _ = b.Write([]byte{0, 2, TypeData, 'x'})
	_ = b.Close()
	ini.BeginFrame()
	buf := make([]byte, 1)
	if n, err := ini.Read(buf); n != 1 || err != nil {
		t.Fatalf("data: %d %v", n, err)
	}
	if _, err := ini.Read(buf); err != ErrTruncated {
		t.Fatalf("end without CLOSE: %v, want ErrTruncated", err)
	}
}

func TestPlainMalformedMessages(t *testing.T) {
	for _, r := range []struct {
		what  string
		bytes []byte
		frame bool
	}{
		{"zero length", []byte{0, 0}, false},
		{"unknown type", []byte{0, 1, 0x03}, false},
		{"CLOSE with a body", []byte{0, 2, 0x02, 0x00}, false},
		{"ends inside a message", []byte{0, 5, 0x01, 'a'}, false},
		{"CLOSE not on a frame boundary", []byte{0, 2, 0x01, 'a', 0, 1, 0x02}, true},
	} {
		ini, _, _, _, _, b := plainPair(t)
		_, _ = b.Write(r.bytes)
		_ = b.Close()
		var err error
		if r.frame {
			ini.BeginFrame()
			buf := make([]byte, 1)
			if _, err = ini.Read(buf); err == nil {
				_, err = ini.Read(buf)
			}
		} else {
			_, _, err = ini.ReadMessage()
		}
		if err != ErrFailed {
			t.Errorf("%s: %v, want ErrFailed", r.what, err)
		}
	}
}

func TestParseAddressNamesPlain(t *testing.T) {
	ch, hp, ok := ParseAddress("plain://127.0.0.1:9")
	if !ok || ch != ChannelPlain || hp != "127.0.0.1:9" {
		t.Fatalf("plain://: %q %q %v", ch, hp, ok)
	}
	if ch, _, _ := ParseAddress("127.0.0.1:9"); ch != ChannelECS {
		t.Fatal("a bare address is ecs, never plain")
	}
}
