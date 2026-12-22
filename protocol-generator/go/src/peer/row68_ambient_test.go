package peer

// row68_ambient_test.go — core PROPOSAL-POST-0.8.4-C Am. 9 row 68 (and GUIDE-CONFORMANCE 1.1
// §7a.1 step 4): "ambient" names the SENDER's gate, never the wire form. dispatch-outbound's
// ambient sub-dispatch still carries a `capability`: the grant the target delivered when
// the session was established (§4.4), with its granter and signature in `included`. A
// session whose other end delivered none sends none.
// BEFORE (until 2026-12-11): the ambient EXECUTE carried no `capability` and no chain.

import (
	"bytes"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// The responder holds the grant `authenticate` delivered: the token and the initiator's
// signature over it, when `included` carried both. Control: a grant naming a token the
// request did not carry holds nothing (nothing at authenticate resolves `token`, §4.4).
func TestRow68ResponderHoldsTheDeliveredGrant(t *testing.T) {
	for _, carried := range []bool{true, false} {
		f := newRF(t)
		tok := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("row68", cbor.Uint(1))))
		grant := mustEntity("system/capability/grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(tok.Hash))))
		a, inc := f.authWith(true, map[string]cbor.Value{"grant": grant.Data})
		sig := f.me.SignEntity(tok)
		if carried {
			inc.Add(tok)
			inc.Add(sig)
		}
		out := connectHandler{f.p}.handleOp("authenticate", &dispatchCtx{exec: MakeExecute("r68", "system/protocol/connect", "authenticate", a), conn: f.c, included: inc})
		if out.status != 200 {
			t.Fatalf("row 68 (carried %v): authenticate %d", carried, out.status)
		}
		held := f.c.heldToken.Hash != nil
		if held != carried {
			t.Fatalf("row 68: token carried %v, held %v", carried, held)
		}
		if carried && (!bytes.Equal(f.c.heldToken.Hash, tok.Hash) ||
			!bytes.Equal(f.c.heldGranter.Hash, f.me.IdentityHash()) || !bytes.Equal(f.c.heldTokenSig.Hash, sig.Hash)) {
			t.Error("row 68: the held credential is not the delivered token, its granter and its signature")
		}
	}
}

// The ambient arm presents the held grant on the wire; control: a session holding none
// sends no `capability`, as before.
func TestRow68AmbientCarriesTheHeldGrant(t *testing.T) {
	f := newO1(t)
	tok := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("row68", cbor.Uint(2))))
	sig := f.caller.SignEntity(tok)
	for _, holds := range []bool{true, false} {
		var in o1Seam
		c := in.conn(f.caller.PeerID(), session.ChannelECS)
		if holds {
			c.heldToken, c.heldGranter, c.heldTokenSig = tok, f.caller.PeerEntity(), sig
		}
		out := f.call(c, f.caller.PeerID())
		if out.status != 200 || len(in.sent) != 1 {
			t.Fatalf("row 68 (holds %v): %d %q (%d sent), want 200 and one frame", holds, out.status, outCode(out), len(in.sent))
		}
		sent := in.sent[0]
		capHash, has := sent.Root.Bytes("capability")
		if has != holds {
			t.Fatalf("row 68: session holds a grant %v, EXECUTE carries `capability` %v", holds, has)
		}
		if !holds {
			continue
		}
		if !bytes.Equal(capHash, tok.Hash) {
			t.Error("row 68: `capability` is not the held token")
		}
		for what, e := range map[string]Entity{"token": tok, "granter": f.caller.PeerEntity(), "signature": sig} {
			if _, ok := sent.Included.Get(e.Hash); !ok {
				t.Errorf("row 68: `included` does not carry the held %s", what)
			}
		}
	}
}

// The initiator holds the grant the authenticate response delivered, on the session's conn,
// so the dial road's ambient sub-dispatch presents it (GUIDE-CONFORMANCE 1.1 §7a.1 step 4).
func TestRow68InitiatorHoldsTheDeliveredGrant(t *testing.T) {
	f := newO1(t)
	b, lnB := listen(t, 0xD6)
	defer lnB.Close()
	f.profile(b.identity, "primary", tcpURL(lnB))
	cc, why := f.a.dialNamedPeer(b.localPeer)
	if cc == nil {
		t.Fatalf("row 68: dial B: %s", why)
	}
	defer cc.Abort()
	if cc.c.heldToken.Hash == nil || !bytes.Equal(cc.c.heldToken.Hash, cc.capability.Hash) ||
		!bytes.Equal(cc.c.heldGranter.Hash, cc.granterPeer.Hash) || !bytes.Equal(cc.c.heldTokenSig.Hash, cc.capSignature.Hash) {
		t.Error("row 68: the dialed session's conn does not hold the grant B delivered")
	}
}
