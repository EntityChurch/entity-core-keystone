package peer

// signature_handler.go — the Signature Handler, `system/signature:keep` (core §6.2 as
// post-0.8.3.30 proposal C DRAFT 5 §2 item 3c adds it; PROPOSAL-POST-0.8.3.30-C-A-
// SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK,
// entity-core-protocol, read 2026-10-25):
//
//	"keep stores a signature at its invariant pointer, and stores nothing that does not
//	 verify [MUST]. … identity is required, and it is that identity only when its
//	 content_hash equals signer and it is exactly {public_key, key_type} (§3.5). …
//	 It refuses 400 signature_unverified when identity is not the identity signer names,
//	 when its key_type is one the peer cannot verify, or when the bytes do not verify;
//	 and 404 target_not_held when the peer does not hold the entity target names. keep
//	 reads nothing from its envelope's included."
//
// Authority is on the operation: dispatch's check_permission admits a caller whose grant
// names handler `system/signature` and operation `keep`. The store at the pointer is the
// peer's own write (§6.8 peer-level writes), so the handler declares NO scope, receives
// no own grant (B-2) and checks no path capability (no ownPut).
//
// ADMISSION ORDER — RULED (C DRAFT 6 item 3c, "It checks in this order, and answers the
// first that fails"); it is the order this peer built provisionally at DRAFT 5:
//
//	a. params not the keep-request shape · `signature` absent / not a map / not the
//	   system/signature shape · `identity` ABSENT · `identity` missing public_key or
//	   key_type (or either of the wrong CBOR kind)            → 400 invalid_params
//	b. `identity` not EXACTLY {public_key, key_type} on the RAW map, or the content_hash of
//	   {type: system/peer, data: that map} ≠ signer             → 400 signature_unverified
//	c. key_type the peer cannot verify                         → 400 unsupported_key_type
//	   (C DRAFT 6, §1.5. BEFORE: signature_unverified, DRAFT 5's text. This peer verifies
//	   Ed25519 only; Ed448, ML-DSA-65 and every Reserved code are not verifiable here.)
//	d. strict verification of `signature` over `target` under identity's key fails
//	                                                           → 400 signature_unverified
//	e. `target` not HELD — bound at a path or retained (Store.Held), never mere
//	   content-store presence (C DRAFT 6)                      → 404 target_not_held
//	f. store at /{peer_id_of(identity)}/system/signature/{hex(target)} unless what is there
//	   already verifies (item 2: no field compared) → stored: false; in both cases
//	   `identity` goes to the content store.
//
// Lifetime: "a kept signature lasts as long as the peer holds its target". This peer has
// no garbage collection, so nothing it holds is ever collected and there is nothing to do.
//
// The peer's own handlers keep through keepVerified too (C DRAFT 7 item 3c: "a handler of
// the peer's own keeps one through keep as well"); none holds a system/signature/ grant.

import "github.com/entity-core/entity-core-protocol-go/internal/cbor"

type signatureHandler struct{ p *Peer }

func (h signatureHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	if op != "keep" {
		return op501(op)
	}
	return h.keep(ctx)
}

// keepRequest is a decoded keep-request: the signature DATA map, its three members, and
// the identity DATA map exactly as received.
type keepRequest struct {
	sigData  cbor.Value
	target   []byte
	signer   []byte
	sigBytes []byte
	identity cbor.Value
}

// decodeKeepRequest is step a. Only `included` is never consulted: the request is the
// params entity alone.
func decodeKeepRequest(exec Entity) (keepRequest, bool) {
	var kr keepRequest
	params, ok := paramsEntity(exec)
	if !ok || params.Data.Kind != cbor.KindMap {
		return kr, false
	}
	sv, ok := params.Field("signature")
	if !ok || sv.Kind != cbor.KindMap {
		return kr, false
	}
	bytesOf := func(m cbor.Value, k string) ([]byte, bool) {
		v, ok := MapField(m, k)
		if !ok || v.Kind != cbor.KindBytes {
			return nil, false
		}
		return v.Bytes, true
	}
	if kr.target, ok = bytesOf(sv, "target"); !ok {
		return kr, false
	}
	if kr.signer, ok = bytesOf(sv, "signer"); !ok {
		return kr, false
	}
	if kr.sigBytes, ok = bytesOf(sv, "signature"); !ok {
		return kr, false
	}
	kr.sigData = sv
	iv, ok := params.Field("identity")
	if !ok || iv.Kind != cbor.KindMap {
		return kr, false
	}
	if pk, ok := MapField(iv, "public_key"); !ok || pk.Kind != cbor.KindBytes {
		return kr, false
	}
	if kt, ok := MapField(iv, "key_type"); !ok || kt.Kind != cbor.KindText {
		return kr, false
	}
	kr.identity = iv
	return kr, true
}

// identityExactlyTwo is step b's shape half, judged on the RAW decoded map: exactly the
// two members public_key and key_type, nothing else (§3.5: a system/peer carries two
// fields). Step a already proved both are present.
func identityExactlyTwo(m cbor.Value) bool {
	if len(m.Map) != 2 {
		return false
	}
	for _, kv := range m.Map {
		if kv.Key.Kind != cbor.KindText || (kv.Key.Text != "public_key" && kv.Key.Text != "key_type") {
			return false
		}
	}
	return true
}

func (h signatureHandler) keep(ctx *dispatchCtx) outcome {
	kr, ok := decodeKeepRequest(ctx.exec)
	if !ok {
		return errOutcome(400, "invalid_params", "keep: params are not a keep-request (signature, identity{public_key, key_type})")
	}
	return h.p.keepVerified(kr)
}

// keepVerified is steps b–f, shared by the keep operation and the peer's own handlers
// (chainPlan.apply). `kr.identity` is the identity map AS CARRIED (C DRAFT 7).
func (p *Peer) keepVerified(kr keepRequest) outcome {
	// b. identity is the identity `signer` names.
	if !identityExactlyTwo(kr.identity) {
		return errOutcome(400, "signature_unverified", "keep: identity is not exactly {public_key, key_type}")
	}
	identity, err := MakeEntity("system/peer", kr.identity)
	if err != nil || !bytesEqual(identity.Hash, kr.signer) {
		return errOutcome(400, "signature_unverified", "keep: identity's content_hash is not signer")
	}
	// c. a key_type this peer verifies, and from which it derives a peer_id (§7.4).
	pid, ok := peerIDOf(identity)
	if !ok {
		return errOutcome(400, "unsupported_key_type", "keep: a key_type this peer cannot verify")
	}
	// d. strict verification over `target` under identity's key (§7.3).
	sig, err := MakeEntity("system/signature", kr.sigData)
	if err != nil || !verifySignatureOver(sig, identity, kr.target) {
		return errOutcome(400, "signature_unverified", "keep: the signature does not verify over target under identity's key")
	}
	// e. held: bound at a path, or retained — apart from this request.
	if !p.store.Held(kr.target) {
		return errOutcome(404, "target_not_held", "keep: "+hexOf(kr.target))
	}
	// f. the peer's own write at the invariant pointer.
	path := signerPointer(pid, kr.target)
	stored := false
	if _, already := verifiedAt(p.store, path, identity, kr.target); !already {
		p.store.Bind(path, sig)
		stored = true
	}
	p.store.PutEntity(identity)
	return okOutcome(mustEntity("system/signature/keep-result", cbor.NewMap(
		cbor.Entry("path", cbor.Text(path)),
		cbor.Entry("stored", cbor.Bool(stored)),
	)))
}

// keepRequestOf builds a keepRequest from a signature entity and the identity entity that
// signed it (the in-process form of a keep-request).
func keepRequestOf(sig, identity Entity) (keepRequest, bool) {
	kr := keepRequest{sigData: sig.Data, identity: identity.Data}
	var ok bool
	if kr.target, ok = sig.Bytes("target"); !ok {
		return kr, false
	}
	if kr.signer, ok = sig.Bytes("signer"); !ok {
		return kr, false
	}
	if kr.sigBytes, ok = sig.Bytes("signature"); !ok {
		return kr, false
	}
	return kr, identity.Data.Kind == cbor.KindMap
}
