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

// keep is a REMOTE CALLER's keep (0.8.3.32, §6.2 "The peer's own keep and a remote
// caller's differ [MUST]"). Dispatch's scope check has already applied the caller's keep
// grant to `resource`, so its 403 precedes everything here. Then, first failure answers:
//
//	a. params not a keep-request                                     → 400 invalid_params
//	b. the EFFECTIVE targets of `resource` (after the caller's excludes) are not exactly
//	   one concrete path P → 400 path_required / ambiguous_resource / malformed_resource
//	   (§3.3, as tree:put assigns them; a malformed path is invalid_path, as at put)
//	c. signature.signer is not the request's author, or P is under a
//	   system/signature/ path                                        → 400 invalid_params
//	d–f. identity · key_type · the bytes (keepAdmit, shared with the peer's own keep)
//	g. a system/tree:get of P by this caller would fail check_caller_path — the presented
//	   capability in its granter's frame, and system/tree's serve bound
//	                                                                 → 403 capability_denied
//	h. the entity bound at P is not the one `target` names           → 404 target_not_held
//
// Every check before h reads the request, the capability and the serve bound, never the
// peer's state, so h is exactly the answer `get P` already gives this caller: `keep`
// answers *held* only at a path the caller may read. A retention is never *held* for a
// remote caller, and neither is the content store. The pointer is the author's.
// BEFORE (until 2026-11-09, X-2): a remote caller's keep took the peer's own road —
// any signer, held = bound anywhere or retained, no resource — so it answered whether
// the peer held an entity the caller could not read, at any path.
func (h signatureHandler) keep(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	kr, ok := decodeKeepRequest(exec)
	if !ok {
		return errOutcome(400, "invalid_params", "keep: params are not a keep-request (signature, identity{public_key, key_type})")
	}
	eff, hasResource := effectiveTargets(p.localPeer, exec)
	switch {
	case !hasResource, len(eff) == 0:
		return errOutcome(400, "path_required", "keep: a remote caller's keep names the path P its target is bound at")
	case len(eff) > 1:
		return errOutcome(400, "ambiguous_resource", "keep: more than one effective target")
	}
	target := eff[0]
	if !pathFlexOK(target) {
		return errOutcome(400, "invalid_path", target)
	}
	if isPatternPath(target) || target == "" || target[len(target)-1] == '/' {
		return errOutcome(400, "malformed_resource", target)
	}
	path, _ := canonicalize(p.localPeer, target)
	author, ok := exec.Bytes("author")
	if !ok || !bytesEqual(author, kr.signer) {
		return errOutcome(400, "invalid_params", "keep: at a remote caller's request the signer is the author")
	}
	if underSignaturePath(path) {
		return errOutcome(400, "invalid_params", "keep: a signature pointer is never a held location for a remote caller")
	}
	identity, sig, pid, refusal, refused := keepAdmit(kr)
	if refused {
		return refusal
	}
	if !p.callerMayGet(ctx, path) {
		return errOutcome(403, "capability_denied", path)
	}
	if e, ok := p.store.GetAt(path); !ok || !bytesEqual(e.Hash, kr.target) {
		return errOutcome(404, "target_not_held", path)
	}
	return p.keepStore(sig, identity, pid, kr.target)
}

// underSignaturePath: a canonical /{peer}/system/signature or anything under it.
func underSignaturePath(canonical string) bool {
	if len(canonical) < 2 || canonical[0] != '/' {
		return false
	}
	rest := canonical[1:]
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' {
			rest = rest[i+1:]
			return rest == "system/signature" || startsWith("system/signature/", rest)
		}
	}
	return false
}

// callerMayGet is check_caller_path for a system/tree:get of path by this request's
// caller (§6.3): the presented capability, its resources in its granter's frame (a
// multi-signature root, and a capability this peer granted, in this peer's), then
// system/tree's serve bound. No capability is §6.8's peer-root row, as at the tree.
func (p *Peer) callerMayGet(ctx *dispatchCtx, path string) bool {
	if !ctx.hasCap {
		return true
	}
	bound, ok := p.serveBound("system/tree")
	if !ok {
		return false
	}
	frame, ok := linkGranterPeer(capResolve(ctx.included, p.store), p.localPeer, ctx.callerCap)
	if !ok || frame == "" {
		return false
	}
	return checkCallerPathIn(p.localPeer, frame, "get", path, ctx.callerCap, bound, "system/tree")
}

// keepAdmit is the identity, key-type and bytes checks, in that order, shared by both
// roads. `kr.identity` is the identity map AS CARRIED (C DRAFT 7).
func keepAdmit(kr keepRequest) (identity, sig Entity, pid string, refusal outcome, refused bool) {
	// identity is the identity `signer` names.
	if !identityExactlyTwo(kr.identity) {
		return identity, sig, "", errOutcome(400, "signature_unverified", "keep: identity is not exactly {public_key, key_type}"), true
	}
	identity, err := MakeEntity("system/peer", kr.identity)
	if err != nil || !bytesEqual(identity.Hash, kr.signer) {
		return identity, sig, "", errOutcome(400, "signature_unverified", "keep: identity's content_hash is not signer"), true
	}
	// a key_type this peer verifies, and from which it derives a peer_id (§7.4).
	pid, ok := peerIDOf(identity)
	if !ok {
		return identity, sig, "", errOutcome(400, "unsupported_key_type", "keep: a key_type this peer cannot verify"), true
	}
	// strict verification over `target` under identity's key (§7.3).
	sig, err = MakeEntity("system/signature", kr.sigData)
	if err != nil || !verifySignatureOver(sig, identity, kr.target) {
		return identity, sig, "", errOutcome(400, "signature_unverified", "keep: the signature does not verify over target under identity's key"), true
	}
	return identity, sig, pid, outcome{}, false
}

// keepVerified is the PEER'S OWN keep (steps b–f above), used by its own handlers
// (chainPlan.apply): any signer, and held = bound at a path or retained as a declared
// effect, apart from this request. Never reached from the wire since X-2.
func (p *Peer) keepVerified(kr keepRequest) outcome {
	identity, sig, pid, refusal, refused := keepAdmit(kr)
	if refused {
		return refusal
	}
	// e. held: bound at a path, or retained — apart from this request.
	if !p.store.Held(kr.target) {
		return errOutcome(404, "target_not_held", "keep: "+hexOf(kr.target))
	}
	return p.keepStore(sig, identity, pid, kr.target)
}

// keepStore is step f: the peer's own write at the signer's invariant pointer, unless
// what is there already verifies; identity goes to the content store either way.
func (p *Peer) keepStore(sig, identity Entity, pid string, target []byte) outcome {
	path := signerPointer(pid, target)
	stored := false
	if _, already := verifiedAt(p.store, path, identity, target); !already {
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
