package peer

import "github.com/entity-core/entity-core-protocol-go/internal/cbor"

// defaultSelfGrant is §6.8's pinned default for a handler that declares neither
// `requested_scope` nor `internal_scope` (ENTITY-CORE-PROTOCOL 0.8.2.3):
//
//	[ { handlers: {include: ["*"]}, operations: {include: ["*"]},
//	    resources: {include: ["/*/*"]} } ]   ; peers OMITTED -> local peer only
//
// `resources` spans every namespace of the LOCAL store; `peers` is what keeps it
// local, and it is deliberately absent (§3.6 default), not `["*"]`.
func defaultSelfGrant() cbor.Value {
	return valList(grantSpec{
		handlers:   []string{"*"},
		operations: []string{"*"},
		resources:  []string{"/*/*"},
	}.toCbor())
}

// serveBound is §6.3's serve_bound (0.8.3.2): the ceiling of row 1 — how far a
// caller may DIRECT this handler. The handler entity's `max_scope` when declared,
// otherwise the handler's own grant's `grants`. It is a BOUND, never an authority:
// it is only ever intersected with a principal's capability, and nothing may
// authorize on it alone. ok == false means the handler has no own grant, which
// §6.8 makes a refusal (R-d), never "no ceiling".
func (p *Peer) serveBound(pattern string) (cbor.Value, bool) {
	// The tree walk answers an ABSOLUTE pattern; the handler entity's key is built
	// from the relative one. Without this, a declared max_scope is silently skipped
	// whenever the pattern arrives absolute and the own grant answers instead.
	if prefix := "/" + p.localPeer + "/"; startsWith(prefix, pattern) {
		pattern = pattern[len(prefix):]
	}
	if h, ok := p.store.GetAt("/" + p.localPeer + "/" + pattern); ok {
		if ms, ok := h.Field("max_scope"); ok && ms.Kind == cbor.KindArray {
			return ms, true
		}
	}
	g, ok := p.store.GetAt(grantPathFor(p.localPeer, pattern))
	if !ok {
		return cbor.Value{}, false
	}
	grants, ok := g.Field("grants")
	if !ok || grants.Kind != cbor.KindArray {
		return cbor.Value{}, false
	}
	return grants, true
}

// checkCallerPath is §6.3's check_caller_path (0.8.3.1; ceiling 0.8.3.2): §6.8
// ROW 1, an access that serves a caller's request. TWO authorities, one frame —
// check_path_permission on the PRINCIPAL's capability, then on the CEILING (the
// serve bound), both with the same handlerPattern. "A single check_path_permission
// call on either set alone is not row 1": on the caller alone it omits the ceiling,
// on the handler's grant alone it is the substitution §6.8 forbids.
func checkCallerPath(localPeer, operation, path string, principal Entity, ceiling cbor.Value, handlerPattern string) bool {
	if !checkPathPermission(localPeer, operation, path, principal, handlerPattern) {
		return false
	}
	bound := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", ceiling)))
	return checkPathPermission(localPeer, operation, path, bound, handlerPattern)
}

// callerExcludes is the request's own resource.exclude (§5.4, 0.8.3.1): where a
// handler EXPANDS a subject into paths — a pattern, a prefix, a listing — a path
// one of these covers is omitted. Read raw from the EXECUTE, local frame.
func callerExcludes(exec Entity) []string {
	r, ok := exec.Field("resource")
	if !ok || r.Kind != cbor.KindMap {
		return nil
	}
	x, _ := MapField(r, "exclude")
	return textElems(x)
}

// coveredByCallerExclude is is_covered_by against the request's own excludes. The
// caller arm is fail-OPEN on an unmatchable pattern (0.8.2.21): canon answers
// neverMatch, matchesPattern answers false, and the path survives.
func coveredByCallerExclude(localPeer, path string, excl []string) bool {
	cp := canon(localPeer, path)
	for _, x := range excl {
		if matchesPattern(cp, canon(localPeer, x)) {
			return true
		}
	}
	return false
}

// validateOwnGrant is §6.8's dispatch-time handler-grant validation (0.8.3.13
// order: AFTER check_permission, BEFORE the handler step, language-native or
// entity-native alike): presence · authority (granter == local identity) ·
// signature (verifies against the local key) · temporal validity. Any failure is
// treated as a missing grant — 403 permission_denied, never a fallback to the
// caller's capability. ok == false is that refusal.
func (p *Peer) validateOwnGrant(pattern string) (Entity, bool) {
	g, ok := p.store.GetAt(grantPathFor(p.localPeer, pattern))
	if !ok || g.Type != "system/capability/token" {
		return Entity{}, false
	}
	local := p.identity.IdentityHash()
	if gr, ok := g.Bytes("granter"); !ok || !bytesEqual(gr, local) {
		return Entity{}, false
	}
	sig, ok := p.store.GetAt("/" + p.localPeer + "/system/signature/" + hexOf(g.Hash))
	if !ok {
		return Entity{}, false
	}
	if tg, ok := sig.Bytes("target"); !ok || !bytesEqual(tg, g.Hash) {
		return Entity{}, false
	}
	if sg, ok := sig.Bytes("signer"); !ok || !bytesEqual(sg, local) {
		return Entity{}, false
	}
	if !VerifySignature(sig, p.identity.PeerEntity()) {
		return Entity{}, false
	}
	// CAP-6a first: a present-but-unrepresentable temporal field is malformed, and
	// Uint() cannot tell it from absent (the chain verifier's own ordering).
	if !temporalFieldsRepresentable(g) {
		return Entity{}, false
	}
	now := nowMillis()
	if nb, ok := g.Uint("not_before"); ok && now < nb {
		return Entity{}, false
	}
	if ex, ok := g.Uint("expires_at"); ok && ex < now {
		return Entity{}, false
	}
	return g, true
}
