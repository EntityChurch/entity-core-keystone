package peer

// Q-7 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — a received-nesting-depth
// bound (the post-0.8.3.23 proposal's P-7, core §4.10(d) as proposed): a finite,
// declared bound (cbor.MaxDepth, 64) enforced at or before EVERY walk of the received
// bytes; a frame exceeding it is 400 invalid_request, pre-admission (§4.11), and the
// peer keeps serving. Each array, map and tag head is one level, the outermost item is
// depth 1.
//
// PROBE ON THE UNCHANGED PEER (2026-10-03, the cmd/host binary, raw socket): the
// 20 000-deep frame (0x81 × 20 000, 0x00) answered 400 invalid_request uncorrelated
// and a following hello on the same connection was served (Go grows goroutine stacks);
// the 16 777 215-deep frame (16 MiB, admitted by MaxFrame) killed the PROCESS —
// `fatal error: stack overflow` in cbor.liberalItem, exit 2, before authentication.
//
// The 20 000 row alone cannot see the defect on this peer (it answered 400 before the
// bound existed), so the rows that carry the plants are the bound-exact pair (an
// otherwise-valid hello at depth 64 and at depth 65) and the 16 MiB row.
//
// PLANTS (each must redden a named test):
//   N1 no bound                         → TestQ7DepthBoundPlusOneIsRefused (200), TestQ7SixteenMiBNestIsRefused (crash)
//   N2 bound in the strict decoder only → TestQ7DepthBoundPlusOneIsRefused (non_canonical_ecf),
//                                         cbor.TestMaxDepthBoundsEveryWalk (DecodeSalvage walks past it)
//   N3 bound 4                          → TestQ7PeerProducedDepthIsAdmitted, TestQ7DepthBoundExactIsAdmitted

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// valueDepth is the bound's own count over an in-memory Value: arrays, maps and tags
// are one level each, a scalar adds none.
func valueDepth(v cbor.Value) int {
	inner := 0
	switch v.Kind {
	case cbor.KindArray:
		for _, e := range v.Array {
			if d := valueDepth(e); d > inner {
				inner = d
			}
		}
		return 1 + inner
	case cbor.KindMap:
		for _, p := range v.Map {
			for _, x := range []cbor.Value{p.Key, p.Val} {
				if d := valueDepth(x); d > inner {
					inner = d
				}
			}
		}
		return 1 + inner
	case cbor.KindTag:
		if v.TagItem != nil {
			inner = valueDepth(*v.TagItem)
		}
		return 1 + inner
	}
	return 0
}

// deepHello is a VALID connect:renew EXECUTE (admitted on an established session, 200) whose frame
// nests to exactly `depth`, through an unknown — MUST-ignore — params field `xdeep`
// holding single-element arrays. Only the bound can refuse it.
func deepHello(t *testing.T, rid string, depth int) []byte {
	t.Helper()
	me, _ := MakeIdentity(fixedSeed(0xC1))
	for k := 1; k < depth; k++ {
		x := cbor.Uint(0)
		for i := 0; i < k; i++ {
			x = cbor.Value{Kind: cbor.KindArray, Array: []cbor.Value{x}}
		}
		params := mustEntity("primitive/any", cbor.NewMap(
			cbor.Entry("peer_id", cbor.Text(me.PeerID())),
			cbor.Entry("xbytes", cbor.Bytes(bytes.Repeat([]byte{0x5a}, 32))),
			cbor.Entry("protocols", strList("entity-core/1.0")),
			cbor.Entry("timestamp", cbor.Uint(1_700_000_000_000)),
			cbor.Entry("xdeep", x),
		))
		env := NewEnvelope(MakeExecute(rid, "system/protocol/connect", "renew", params))
		if d := valueDepth(env.ToCbor()); d == depth {
			return frameOf(t, env)
		} else if d > depth {
			break
		}
	}
	t.Fatalf("cannot build a hello of depth %d", depth)
	return nil
}

func q7Listen(t *testing.T) (*Listener, func() net.Conn) {
	t.Helper()
	p, err := NewPeer(fixedSeed(0xD7))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	return ln, func() net.Conn {
		c, err := wireTo(t, ln)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
}

// q7Refused asserts 400 invalid_request for frame, then that a canonical hello on
// the SAME connection is served (C-1: a status-only row cannot see a crash).
func q7Refused(t *testing.T, dial func() net.Conn, what string, frame []byte) {
	t.Helper()
	c := dial()
	defer c.Close()
	a := rxSend(t, c, frame)
	if !a.got || a.status != 400 || a.code != "invalid_request" {
		t.Errorf("%s: answered %s, want 400 invalid_request", what, a)
	}
	b := rxSend(t, c, rxHello(t, "q7-after"))
	if !b.got || b.status != 200 || b.rid != "q7-after" {
		t.Errorf("%s: the following request on the same connection answered %s, want 200 rid=q7-after", what, b)
	}
	t.Logf("| %-40s | %-36s | after: %s", what, a, b)
}

// TestQ7PeerProducedDepthIsAdmitted — positive control: the deepest frames this peer
// itself produces (the authenticate response carrying the minted capability, and a
// capability/request answer) are admitted by its own bounded decoder on the client
// side, and the depth they reach is recorded. PLANT N3.
func TestQ7PeerProducedDepthIsAdmitted(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0x11))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	me, _ := MakeIdentity(fixedSeed(0x22))
	cc, err := Dial("127.0.0.1", ln.Port(), responder.LocalPeer())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	// The dialer has no handshake deadline of its own, and a response frame its
	// decoder refuses is never delivered — so bound the wait here (PLANT N3 hangs).
	done := make(chan error, 1)
	go func() { done <- cc.Handshake(me) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("handshake (the authenticate response is the peer's own capability frame): %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handshake never completed: the peer's own response frames were not admitted by its decoder")
	}
	// The token's own depth inside an envelope: envelope → included[] → entity →
	// data → grants[] → grant → dimension → include[].
	d := valueDepth(NewEnvelope(MakeResponse("x", 200, EmptyParams()), cc.capability).ToCbor())
	if d < 6 || d > cbor.MaxDepth {
		t.Errorf("a peer-produced capability frame nests %d deep; want 6..%d", d, cbor.MaxDepth)
	}
	t.Logf("peer-produced capability frame depth: %d (bound %d)", d, cbor.MaxDepth)
}

// TestQ7DepthBoundExactIsAdmitted — an otherwise-valid hello nesting to exactly the
// bound is served. PLANT N3.
func TestQ7DepthBoundExactIsAdmitted(t *testing.T) {
	ln, dial := q7Listen(t)
	defer ln.Close()
	c := dial()
	defer c.Close()
	a := rxSend(t, c, deepHello(t, "q7-64", cbor.MaxDepth))
	if !a.got || a.status != 200 || a.rid != "q7-64" {
		t.Errorf("hello at depth %d: answered %s, want 200 rid=q7-64", cbor.MaxDepth, a)
	}
}

// TestQ7DepthBoundPlusOneIsRefused — the same hello one level deeper is 400
// invalid_request (uncorrelated: the request_id follows `params` in ECF key order,
// so it is not recoverable without walking past the bound) and the connection keeps
// serving. PLANTS N1, N2.
func TestQ7DepthBoundPlusOneIsRefused(t *testing.T) {
	ln, dial := q7Listen(t)
	defer ln.Close()
	q7Refused(t, dial, "hello at depth bound+1", deepHello(t, "q7-65", cbor.MaxDepth+1))
	q7Refused(t, dial, "nested arrays 0x81×65 0x00 (bare)", append(bytes.Repeat([]byte{0x81}, cbor.MaxDepth+1), 0x00))
	// A tag head is a level too: 64 arrays then a tag is depth 65, refused on DEPTH
	// (invalid_request) before the walk reaches the tag (which would be
	// non_canonical_ecf).
	q7Refused(t, dial, "0x81×64 0xc0 0x00 (tag is level 65)", append(bytes.Repeat([]byte{0x81}, cbor.MaxDepth), 0xc0, 0x00))
}

// TestQ7TwentyThousandDeepIsRefused — the recipe's probe frame, 0x81 × 20 000 then
// 0x00: 400 invalid_request, and a following request on the same peer succeeds.
func TestQ7TwentyThousandDeepIsRefused(t *testing.T) {
	ln, dial := q7Listen(t)
	defer ln.Close()
	q7Refused(t, dial, "0x81×20000 0x00", append(bytes.Repeat([]byte{0x81}, 20000), 0x00))
}

// TestQ7SixteenMiBNestIsRefused — the frame that crashed the unchanged peer: a
// 16 MiB nest (exactly MaxFrame) is 400 invalid_request and the peer survives it.
// PLANT N1 (the test binary dies of the stack overflow).
func TestQ7SixteenMiBNestIsRefused(t *testing.T) {
	ln, dial := q7Listen(t)
	defer ln.Close()
	q7Refused(t, dial, "0x81×(16MiB-1) 0x00", append(bytes.Repeat([]byte{0x81}, MaxFrame-1), 0x00))
}
