package peer

// Q-4 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — the initiator checks the
// response `hello` (the post-0.8.3.23 proposal's P-4). This peer HAS an initiator:
// `Dial` + `ClientConnection.Handshake` (transport.go) — the library dialer the S3
// smoke and these tests use. (`dispatch-outbound` does not dial: it re-enters on the
// inbound connection, §6.11.) A response hello failing §3.8's declarations — a
// missing `timestamp` is the driven case — fails the handshake: the initiator closes,
// sends no coded frame, and the dial's caller gets the failure.
//
// DRIVEN THROUGH A LOOPBACK RESPONDER: a real peer behind an in-test relay that
// rewrites the hello RESPONSE (re-minting the result entity so its content_hash stays
// valid) and then watches what the initiator sends next.
//
// BEFORE (2026-10-03, HEAD in a scratch copy): every rewritten row HANDSHOOK
// successfully — the initiator read only `peer_id` and `nonce`.
//
// PLANT I1 (no check) → TestQ4InitiatorRefusesBadResponseHello.

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// helloRelay accepts one initiator, relays it to the real responder, and rewrites the
// FIRST response (the hello response) with `edit` (nil = forward verbatim). It reports
// on `after` what the initiator did next: "closed" (EOF with nothing sent) or "frame".
func helloRelay(t *testing.T, upstream string, edit func(data cbor.Value) cbor.Value) (port int, after chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	after = make(chan string, 1)
	go func() {
		defer ln.Close()
		down, err := ln.Accept()
		if err != nil {
			return
		}
		defer down.Close()
		up, err := net.Dial("tcp", upstream)
		if err != nil {
			return
		}
		defer up.Close()
		// hello request: initiator → responder
		req, err := ReadFrame(down)
		if err != nil {
			return
		}
		_ = WriteFrame(up, req)
		resp, err := ReadFrame(up)
		if err != nil {
			return
		}
		if edit != nil {
			env, err := EnvelopeOfFrame(resp)
			if err != nil {
				return
			}
			res, _ := responseResult(env)
			rid, _ := env.Root.Text("request_id")
			status, _ := env.Root.Uint("status")
			edited := mustEntity(res.Type, edit(res.Data))
			resp, _ = FrameOfEnvelope(NewEnvelope(MakeResponse(rid, status, edited)))
		}
		_ = WriteFrame(down, resp)
		// what does the initiator do next?
		_ = down.SetReadDeadline(time.Now().Add(3 * time.Second))
		next, err := ReadFrame(down)
		switch {
		case err == io.EOF:
			after <- "closed"
			return
		case err != nil:
			after <- "error: " + err.Error()
			return
		}
		after <- "frame"
		// keep relaying so a control handshake can complete
		_ = WriteFrame(up, next)
		go func() { _, _ = io.Copy(down, up) }()
		_ = down.SetReadDeadline(time.Time{})
		_, _ = io.Copy(up, down)
	}()
	return ln.Addr().(*net.TCPAddr).Port, after
}

func without(key string) func(cbor.Value) cbor.Value {
	return func(d cbor.Value) cbor.Value {
		var ps []cbor.Pair
		for _, p := range d.Map {
			if p.Key.Text != key {
				ps = append(ps, p)
			}
		}
		return cbor.NewMap(ps...)
	}
}

func replaced(key string, v cbor.Value) func(cbor.Value) cbor.Value {
	return func(d cbor.Value) cbor.Value {
		out := without(key)(d)
		out.Map = append(out.Map, cbor.Entry(key, v))
		return out
	}
}

func TestQ4InitiatorRefusesBadResponseHello(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0x4A))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	me, _ := MakeIdentity(fixedSeed(0x4B))
	for _, r := range []struct {
		what string
		edit func(cbor.Value) cbor.Value
		ok   bool
	}{
		{"response hello verbatim (control)", nil, true},
		{"response hello re-minted unchanged (control: the relay's re-mint is sound)", func(d cbor.Value) cbor.Value { return d }, true},
		{"response hello without timestamp", without("timestamp"), false},
		{"response hello timestamp as text", replaced("timestamp", cbor.Text("1")), false},
		{"response hello without protocols", without("protocols"), false},
		{"response hello without nonce", without("nonce"), false},
	} {
		port, after := helloRelay(t, ln.Addr().String(), r.edit)
		cc, err := Dial("127.0.0.1", port)
		if err != nil {
			t.Fatal(err)
		}
		herr := cc.Handshake(me)
		next := <-after
		cc.Close()
		switch {
		case r.ok && (herr != nil || next != "frame"):
			t.Errorf("%s: handshake err=%v, initiator next=%s; want success", r.what, herr, next)
		case !r.ok && herr == nil:
			t.Errorf("%s: the dial SUCCEEDED; want the handshake failed", r.what)
		case !r.ok && next != "closed":
			t.Errorf("%s: after the bad response hello the initiator %s; want it closed with no frame", r.what, next)
		}
		t.Logf("| %-70s | err=%v | next=%s", r.what, herr, next)
	}
}
