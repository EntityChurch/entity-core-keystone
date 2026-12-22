package peer

import "github.com/entity-core/entity-core-protocol-go/internal/cbor"

// (defaultSelfGrant — §6.8's pinned default for a handler declaring neither
// `requested_scope` nor `internal_scope`, the whole local store — is DELETED, revision 14
// S-15: `grant_scope = requested_scope or internal_scope or []`, for every handler, the
// peer's built-ins included. A built-in declares its scope in bootstrap.go.)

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
	return checkCallerPathIn(localPeer, localPeer, operation, path, principal, ceiling, handlerPattern)
}

// checkCallerPathIn is checkCallerPath with the PRINCIPAL's frame named (revision 14 §5,
// F93): the principal's grant.resources canonicalize against its capability's granter
// peer_id; the serve bound, granted by the local peer, keeps the local frame.
func checkCallerPathIn(localPeer, principalFrame, operation, path string, principal Entity, ceiling cbor.Value, handlerPattern string) bool {
	if !checkPathPermissionIn(localPeer, principalFrame, operation, path, principal, handlerPattern) {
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
// signature (verifies against the local key) · temporal validity · and (revision 14
// S-15 rule 3) the validity and revocation of its `parent`. ok == false is a refusal.
func (p *Peer) validateOwnGrant(pattern string) (Entity, bool) {
	g, code := p.validateOwnGrantCode(pattern)
	return g, code == ""
}

// validateOwnGrantCode answers the refusal code ("" = valid). §6.8 (0.8.3.26): "a grant
// that fails any check is treated identically to a missing grant" — absent, not the
// local peer's, not signed by it, out of its own validity interval, or (§6.2 *Mints at
// a caller's request* rule 3) whose `parent` walk is expired, revoked or unresolvable:
// every one is 403 permission_denied, never a fallback to the caller's capability. The
// parent walk is validity and is_revoked ONLY: §5.5 chain linkage is NOT run across
// `parent` ("not a §5.5 chain link") — the grant's granter is the local peer and its
// parent's grantee is the registrant.
//
// The ONE admitted absence (§6.8 item 1, 0.8.3.27/0.8.3.29): a compiled handler — no
// `expression_path` — with an empty grant scope and no grant (absentGrantAdmitted). Its
// absence answers the ZERO entity, which is no capability — check_path_permission and
// the outbound sub-dispatch gate deny on it, so it admits nothing of its own; its serve
// bound is its max_scope when declared (system/tree), else none. Any other missing grant
// is 403 permission_denied.
func (p *Peer) validateOwnGrantCode(pattern string) (Entity, string) {
	g, ok := p.store.GetAt(grantPathFor(p.localPeer, pattern))
	if !ok {
		if p.absentGrantAdmitted(p.stripLocal(pattern)) {
			return Entity{}, ""
		}
		return Entity{}, "permission_denied"
	}
	if g.Type != "system/capability/token" {
		return Entity{}, "permission_denied"
	}
	local := p.identity.IdentityHash()
	if gr, ok := g.Bytes("granter"); !ok || !bytesEqual(gr, local) {
		return Entity{}, "permission_denied"
	}
	// §3.5's read recipe at the local pointer (signatureAtPointer: the bytes there verify
	// over g's hash under the local key, key_type-dispatched; no field compared, C DRAFT 5
	// item 2). Not found there is refused: a
	// party granted a write over system/signature/ can replace the signature, and this
	// then fails closed; it cannot make a grant verify that the peer did not sign
	// (proposal C DRAFT 2 §2 item 5a).
	if _, ok := signatureAtPointer(p.store, p.identity.PeerEntity(), g.Hash); !ok {
		return Entity{}, "permission_denied"
	}
	if p.storedAuthorityVerdict(g) != VerdictAllow {
		return Entity{}, "permission_denied"
	}
	return g, ""
}

// ownNoScope is the dispatch side of §6.2's no_grant_scope: rel names a compiled handler
// this peer INSTALLED (a language-native body bound in p.handlers) whose grant scope
// bootstrap found empty (noGrant, recorded by declaresNoScope at install — the one
// predicate). It consults only handlers actually installed: with conformance off the
// §7a system/validate/* handlers are never bound into p.handlers nor recorded in
// noGrant, so a path there answers as an uninstalled one (permission_denied here, 404
// at dispatch, which resolves no handler first). It never reads a static table of
// every spec the peer COULD install (lean's bootstrapHandlers ++ conformanceHandlers).
func (p *Peer) ownNoScope(rel string) bool {
	_, compiled := p.boundBody(rel)
	return compiled && p.noGrant[rel]
}

// absentGrantAdmitted is §6.8 item 1's exception, keyed on the HANDLER'S OWN FIELDS (§6.1
// *No runnable body*: "except one with no `expression_path`, whose `requested_scope` and
// `internal_scope` are each absent or empty, and no grant at all … which answers 501"),
// never on whether the peer installed it (K-07f-1 K8):
//   - a handler whose body the peer bound (boundBody): its declared grant scope is the one
//     bootstrap recorded (ownNoScope — a built-in carries its scope in code, not on its
//     entity), so system/tree is dispatched and system/handler's missing grant is 403;
//   - any other resolved system/handler: no `expression_path` (absent or null) and its
//     stored `internal_scope` and `requested_scope` (this peer stores the first; the
//     second is read where a tree write put it) each absent, null or an empty array. It
//     has no body, so it answers 501 after check_permission (entityNativeDispatch). A
//     non-empty, or non-array, scope keeps the refusal: 403 permission_denied.
//
// BEFORE (until 2026-12-07): ownNoScope alone — the exception was limited to installed
// built-ins, so a compiled empty-scope handler written into the tree answered 403.
func (p *Peer) absentGrantAdmitted(rel string) bool {
	if _, bound := p.boundBody(rel); bound {
		return p.noGrant[rel]
	}
	he, ok := p.store.GetAt("/" + p.localPeer + "/" + rel)
	if !ok || he.Type != "system/handler" {
		return false
	}
	if v, has := he.Field("expression_path"); has && v.Kind != cbor.KindNull {
		return false
	}
	return scopeAbsentOrEmpty(he, "internal_scope") && scopeAbsentOrEmpty(he, "requested_scope")
}

// scopeAbsentOrEmpty: e's key is absent, null (§1.3), or an empty array. Any other value
// is a scope that is neither absent nor empty.
func scopeAbsentOrEmpty(e Entity, key string) bool {
	v, has := e.Field(key)
	return !has || v.Kind == cbor.KindNull || (v.Kind == cbor.KindArray && len(v.Array) == 0)
}

// storedHop is the next link up a stored entry's persisted chain: `minted_under` (S-15's
// link, B C-10), else `parent` (a grant stored before the 2026-10-15 rename, and every hop
// after the first, which is a §5.5 token's own `parent`). ok == false: a root.
//
// THREE STATES, NOT TWO (keystone's fail-closed reading of -F §11.3, "An entry that does
// not decode, or whose chain does not resolve, still fails the naming closed", with F6's
// one predicate): a hop field that is PRESENT but not a byte string — a text, an integer,
// a map — names no entity and is not absence. It does not decode, so bad == true and
// every reader refuses it: storedAuthorityVerdict (dispatch's validateOwnGrantCode and
// policy resolution's policyEntryLive) and the withdrawal naming (storedChainRoot →
// IssuedRootsFor, an error). A present null is absent (§1.3). The same holds for the
// legacy `parent` hop, read by the same predicate.
// BEFORE (until 2026-12-07): e.Bytes() answered false for a non-bytes value, so a stored
// grant or policy entry whose `minted_under` was `"x"` or `7` read as minted by the peer's
// own act — a ROOT — and was admitted at dispatch and resolution and skipped by naming.
func storedHop(e Entity) (h []byte, ok bool, bad bool) {
	for _, k := range []string{"minted_under", "parent"} {
		v, present := e.Field(k)
		if !present || v.Kind == cbor.KindNull {
			continue
		}
		if v.Kind != cbor.KindBytes {
			return nil, false, true
		}
		return v.Bytes, true, false
	}
	return nil, false, false
}

// storedAuthorityVerdict is S-15 rule 3's reader check over a piece of stored authority
// the peer minted at a caller's request — a handler grant or a policy entry: S-8's
// validity of it and of every link up its `parent` walk, then S-7's is_revoked over
// the same walk. It resolves from DURABLE state only (B5 persisted the chain at mint);
// an unresolvable parent is revoked. CAP-6a: an unrepresentable temporal field is
// malformed (VerdictAuthzDeny). No signature and no §5.5 linkage is asked here.
func (p *Peer) storedAuthorityVerdict(e Entity) Verdict {
	now := nowMillis()
	resolve := capResolve(nil, p.store)
	visited := map[string]bool{}
	current := e
	walk := []Entity{e}
	for {
		if visited[hexOf(current.Hash)] {
			return VerdictRevoked
		}
		visited[hexOf(current.Hash)] = true
		if !temporalFieldsRepresentable(current) {
			return VerdictAuthzDeny
		}
		// §5.5's created_at test, at every link this walk judges, the entry and the root
		// included, before the interval (core 0.8.4.11, -E Am. 3 item 1; arch -08-l §3.1).
		// BEFORE (until 2026-12-08): only the interval was judged here, so a link with a past
		// not_before and a future created_at read live.
		if cr, ok := current.Uint("created_at"); ok && cr > now+VALIDITY_SKEW_MS {
			return VerdictNotYetValid
		}
		if v := validityVerdict(current, now); v != VerdictAllow {
			return v
		}
		// The first hop is S-15's `minted_under` (B C-10; `parent` until 2026-10-15,
		// still read for a grant stored before the rename); every hop after it is the
		// presented token's own §5.5 `parent` (storedHop — shared with IssuedRootsFor).
		ph, ok, bad := storedHop(current)
		if bad {
			return VerdictAuthzDeny // a hop that does not decode: refused, as unresolvable is
		}
		if !ok {
			break
		}
		parent, ok := resolve(ph)
		if !ok {
			return VerdictRevoked
		}
		// -H H1 at stored authority (§6.5, §6.8 item 5): every link of the persisted
		// chain — the capability the entry was minted under and each `parent` above it —
		// is a system/capability/token. One that is not is refused here, so dispatch-time
		// grant validation answers 403 permission_denied and policy resolution reads the
		// entry dead. (The entry itself is not a link: a handler grant's own type is
		// validateOwnGrantCode's test; a policy entry is a policy entry.)
		// BEFORE (until 2026-12-07): no type was read on this walk.
		if parent.Type != "system/capability/token" {
			return VerdictAuthzDeny
		}
		walk = append(walk, parent)
		current = parent
	}
	// S-7 over the same walk. isRevoked follows §5.5 `parent` only, so it is asked of
	// each entity the walk reached: the stored grant, then the token it was minted under
	// (whose own chain isRevoked walks).
	for _, w := range walk {
		if isRevoked(p.localPeer, p.store, w, nil) {
			return VerdictRevoked
		}
	}
	// §5.1 (*A stored entry carrying `minted_under` does not read its root's record*), as
	// core -F Am. 1 F6 rules it (§6.8 *Dispatch-time grant validation* item 5 now ends
	// "The root's issuance record is not among them (§5.1)"): what this walk re-reads
	// after the mint is that the chain is still held (resolve, above) and every link's
	// revocation and validity (above). A dropped record ends the root's PRESENTATION at
	// this peer (§5.2 step 4b, 403 capability_denied) and nothing built under it; a
	// `revoke` ends the root and what was minted under it. Signatures and linkage were
	// verified when the chain was persisted and cannot change. This is the ONE predicate
	// for every reader of a stored `minted_under` entry — dispatch (validateOwnGrantCode)
	// and policy resolution at authenticate, renew and request (policyEntryLive) — so the
	// two cannot split (py did, at exactly those two sites).
	// Withdrawal reaches what a dropped record leaves through IssuedRootsFor, which walks
	// the same persisted chains (-F Am. 1 §10.2, F3 widened).
	// BEFORE (2026-12-01 to 2026-12-07): -41-C F9 (§6.8 item 5's "the root's issuance
	// record", struck by -F Am. 1 F6) — the root's record was re-read here, so a dropped
	// record ended every handler and policy entry built under that root.
	return VerdictAllow
}
