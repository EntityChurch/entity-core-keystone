package peer

// capability.go — Capability system (L3): the §5 verification core. Pattern
// matching (§5.4), request verification (§5.2 verify-request / check-permission),
// delegation-chain verification (§5.5), attenuation (§5.6), the §4.10(b)
// chain-depth pre-check. Derived from the §5 pseudocode (spec-first).
//
// The verdict is one of the values below (§5.10 Layer-1 determinism). The
// dispatcher maps Deny -> 403, the unresolvable-grantee carve-out -> 401, and the
// §4.10(b) over-depth structural excess -> 400 chain_depth_exceeded.

import (
	"time"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// MaxChainDepth is the §4.10(b) finite max capability-chain depth (64, the
// informative default).
const MaxChainDepth = 64

// Verdict is the §5.2 request verification result.
type Verdict int

const (
	// VerdictAllow — the request is authorized.
	VerdictAllow Verdict = iota
	// VerdictAuthnFail — authentication failed (-> 401).
	VerdictAuthnFail
	// VerdictAuthzDeny — authorization denied (-> 403).
	VerdictAuthzDeny
	// VerdictChainTooDeep — structural over-depth (-> 400 chain_depth_exceeded),
	// distinct from an authz denial (§4.10(b) arch ruling).
	VerdictChainTooDeep
	// VerdictUnresolvableGrantee — a grantee that cannot be resolved (§5.5 401
	// carve-out, distinct from a 403 authz denial).
	VerdictUnresolvableGrantee
	// The four below are DEFERRED 403s (post-0.8.3.25 rev 5/6, S-5's pinned
	// verify_request order: chain, scope and expiry → revocation of every link and key).
	// verifyRequest returns them only once the chain verified structurally; the
	// dispatcher still runs check_permission (scope) first, and a scope failure answers
	// capability_denied in their place.
	//
	// VerdictExpired — S-6/S-8: a link is expired (-> 403 capability_expired).
	VerdictExpired
	// VerdictNotYetValid — S-6/S-8: a link is not yet valid (-> 403
	// capability_not_yet_valid).
	VerdictNotYetValid
	// VerdictRevoked — S-7/S-9 (L-18): a marker on a link, a withdrawal-killed
	// multi-granter root, or a revoked key on a link (-> 403 capability_revoked).
	VerdictRevoked
	// VerdictPeerRevoked — S-9: the request's author key is revoked or denied
	// (-> 403 peer_revoked).
	VerdictPeerRevoked
)

// ── S-8: one validity predicate, on the verifier's clock ─────────────────────

// VALIDITY_SKEW_MS is S, this peer's declared skew (S-5/S-8: RECOMMENDED 30 s).
const VALIDITY_SKEW_MS uint64 = 30_000

// S_MAX_MS is the protocol constant S_MAX (S-5): S ≤ S_MAX.
const S_MAX_MS uint64 = 300_000

// A compile-time assertion that S ≤ S_MAX: a negative constant does not convert to uint64.
const _ = uint64(S_MAX_MS - VALIDITY_SKEW_MS)

// DISCARD_RECORD_MS is R, S-5's discard record, held CONSTANT at its first value — the
// build time of this revision (2026-10-08T00:00:00Z). R rises only when state is
// discarded; M1 discards nothing (no marker, withdrawal, record or floor is ever
// removed), so R never moves and D (the discard guard) is not built.
const DISCARD_RECORD_MS uint64 = 1_791_417_600_000

// validityVerdict is §5.5's predicate as S-8 restates it, for one capability or link:
// valid iff start < end ∧ start − S ≤ F ∧ max(F, R) < end + S, with start = not_before
// if present else created_at, end = expires_at (absent: no end). Below start − S is
// not yet valid; at or past end + S is expired. An empty interval (start ≥ end, e.g.
// ttl_ms 0) is valid at no instant and answers expired.
func validityVerdict(e Entity, F uint64) Verdict {
	start, hasStart := e.Uint("not_before")
	if !hasStart {
		start, hasStart = e.Uint("created_at")
	}
	end, hasEnd := e.Uint("expires_at")
	if hasStart && hasEnd && start >= end {
		return VerdictExpired
	}
	if hasStart && F+VALIDITY_SKEW_MS < start { // F < start − S, without underflow
		return VerdictNotYetValid
	}
	if hasEnd {
		m := F
		if DISCARD_RECORD_MS > m {
			m = DISCARD_RECORD_MS
		}
		if m >= end+VALIDITY_SKEW_MS {
			return VerdictExpired
		}
	}
	return VerdictAllow
}

// resolveFn resolves a content_hash to an entity (included-first, then store).
type resolveFn func(h []byte) (Entity, bool)

// ── grant / scope parse ─────────────────────────────────────────────────────

type scope struct {
	incl []string
	excl []string
	// illTyped: an include or exclude that is present and not an array, or that
	// holds a non-text entry. Such a scope satisfies NO dispatch, on every dimension
	// and at every matcher (cohort reconciliation 2026-10-02, extending §5.2's
	// "authority is never computed from a scope the verifier cannot read" from
	// `peers` to all four). parseScope used to read both sides through textElems,
	// which DROPPED a non-text entry and read a non-array side as empty — so
	// `{include:["*"], exclude:[42]}` excluded nobody (fail-open, driven).
	illTyped bool
}

// textArray reads one side of a scope: ok == false when it is not an array or
// holds a non-text entry.
func textArray(v cbor.Value) ([]string, bool) {
	if v.Kind != cbor.KindArray {
		return nil, false
	}
	out := make([]string, 0, len(v.Array))
	for _, el := range v.Array {
		if el.Kind != cbor.KindText {
			return nil, false
		}
		out = append(out, el.Text)
	}
	return out, true
}

// parseScope reads a PRESENT dimension through §5.2's scope_readable as the
// post-0.8.3.23 proposal (P-1) states it: not a map · `include` not an array
// (absent included) · `exclude` present, not null and not an array · a non-text
// element — each makes the scope unreadable (illTyped), and an unreadable scope
// satisfies nothing at every matcher and fails scope_subset on either side. A
// `null` exclude is absent. (The `peers` element test — "*" or a canonical peer-id —
// is peersScopeReadable's, applied where `peers` is matched.)
//
// BEFORE (2026-10-03): a non-map dimension and a map with no `include` read as an
// EMPTY readable scope — fail-closed at dispatch (it covers nothing), but a CHILD in
// scope_subset passed it vacuously, so `request`/`delegate` MINTED a grant whose
// `operations` was `7` (200); and `exclude: null` read as ill-typed (over-denial).
func parseScope(v cbor.Value) scope {
	if v.Kind != cbor.KindMap {
		return scope{illTyped: true}
	}
	var s scope
	inclV, ok := MapField(v, "include")
	incl, typed := textArray(inclV)
	s.incl, s.illTyped = incl, !ok || !typed
	if exclV, ok := MapField(v, "exclude"); ok && exclV.Kind != cbor.KindNull {
		excl, typed := textArray(exclV)
		s.excl, s.illTyped = excl, s.illTyped || !typed
	}
	return s
}

type grantRec struct {
	handlers   scope
	resources  scope
	operations scope
	peers      *scope // nil when absent
	// constraints / allowances (§5.5a attenuation): the raw values, read as {} when
	// absent or null. Kept raw, not pre-parsed, so a non-map survives to grantSubset
	// and is REFUSED there rather than read as empty.
	constraints cbor.Value
	allowances  cbor.Value
}

// grantMapField reads `constraints` / `allowances`: absent or null → {} (the
// pseudocode's `x or {}`); anything else is kept verbatim for the is_map check.
func grantMapField(v cbor.Value, key string) cbor.Value {
	f, ok := MapField(v, key)
	if !ok || f.Kind == cbor.KindNull {
		return cbor.NewMap()
	}
	return f
}

func parseGrant(v cbor.Value) grantRec {
	// A PRESENT dimension is read through scope_readable. An ABSENT one — handlers,
	// resources and operations are REQUIRED by the `.23` grant type (§3.6) and have
	// no default — is UNREADABLE (recipe Q-R R2, 2026-10-03): the grant satisfies
	// nothing at dispatch, fails scope_subset on either side, and is refused 400 at
	// mint. A present `null` on a required field is not absent (§1's null-as-absent
	// covers OPTIONAL fields only), so it reaches parseScope and is unreadable too.
	// A grant that is not a map has every dimension absent, so it is unreadable whole.
	//
	// BEFORE (2026-10-03, driven): an absent required dimension read as the EMPTY
	// readable scope — it covered nothing at the matchers that consult it, but a
	// missing `resources` ADMITTED a resource-less dispatch, a child grant missing a
	// dimension passed scope_subset vacuously, and configure/request/delegate
	// STORED/MINTED it 200.
	sc := func(k string) scope {
		f, ok := MapField(v, k)
		if !ok {
			return scope{illTyped: true}
		}
		return parseScope(f)
	}
	g := grantRec{handlers: sc("handlers"), resources: sc("resources"), operations: sc("operations"),
		constraints: grantMapField(v, "constraints"), allowances: grantMapField(v, "allowances")}
	// `peers` is OPTIONAL in the grant type, so a present null is absent (§1 —
	// "SHOULD treat as equivalent to absent") and takes §3.6's default, exactly as
	// grant_subset's `x or {}` reads constraints/allowances (P-1). Any other present
	// non-map is unreadable and does NOT take the default.
	if pv, ok := MapField(v, "peers"); ok && pv.Kind != cbor.KindNull {
		ps := parseScope(pv)
		g.peers = &ps
	}
	return g
}

func grantsOfToken(token Entity) []grantRec {
	gv, ok := token.Field("grants")
	if !ok {
		return nil
	}
	var out []grantRec
	for _, el := range asList(gv) {
		out = append(out, parseGrant(el))
	}
	return out
}

// ── §5.4 pattern matching ───────────────────────────────────────────────────

func startsWith(prefix, s string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

// normalizeURI (§1.4): strip the entity:// scheme to an absolute path.
func normalizeURI(uri string) string {
	if startsWith("entity://", uri) {
		return "/" + uri[len("entity://"):]
	}
	return uri
}

// neverMatch is the unmatchable value (0.8.2.20). Unreachable as a canonical path
// by CONSTRUCTION: its first segment cannot be a peer_id, since isPeerID requires
// >= 46 Base58 characters and '-' is outside the Base58 alphabet.
const neverMatch = "/never-match"

// canonicalize resolves peer-relative paths to absolute /{local}/... form.
//
// TOTAL (0.8.2.20): the string return is "a canonical path OR neverMatch", never
// empty. The bool is kept for the §1.4 address gate and the tree-path consumers,
// which want the diagnostic and are exactly the callers 0.8.2.20 says SHOULD have
// it — under the spec they would reach the same refusal through
// validate_absolute_path, which neverMatch fails by construction.
func canonicalize(localPeer, path string) (string, bool) {
	switch {
	case startsWith("./", path) || startsWith("../", path):
		return neverMatch, false
	case startsWith("*/", path):
		return neverMatch, false
	case startsWith("/", path):
		return path, true
	default:
		return "/" + localPeer + "/" + path, true
	}
}

// canon is canonicalize for the matching helpers, which have no error channel.
//
// THIS USED TO RETURN THE INPUT UNCHANGED on the reserved forms, under a comment
// saying a non-match was the desired outcome. It is the desired outcome in an
// INCLUDE and the opposite of it in an EXCLUDE: `../nope` came back as the literal
// `../nope`, matched nothing, and the grant exclude carved out nothing, so the
// grant was silently wider than its author wrote (measured on the wire
// 2026-09-14). The sentinel is what lets the exclude-reading sites tell the two
// positions apart.
func canon(localPeer, path string) string {
	c, _ := canonicalize(localPeer, path)
	return c
}

// excludeIsUnmatchable reports whether any exclude pattern canonicalizes to the
// sentinel. AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21): the sentinel is
// fail-CLOSED in an include (covers nothing -> the grant grants nothing) and
// fail-OPEN in an exclude (carves out nothing), so the reading is chosen where the
// POSITION is known and matchesPattern stays uniform over its operands.
//
// EVERY CALL SITE MUST GUARD IT ON PATH-SCOPE (0.8.2.24, N2/N3). This used to be
// asked of every dimension, transcribing §5.2's loop before that loop grew its
// type dispatch. neverMatch is a §5.4 PATH-canonicalization sentinel and has no
// meaning on an id-scope dimension, whose patterns are literal identifiers that
// §5.2's own id-scope arm forbids putting through the §5.4 transforms. Asking it
// outside the type dispatch ran an id pattern through those transforms purely to
// classify it and then DENIED THE WHOLE DIMENSION on a property unrelated to
// whether the exclude carves anything out: an `operations` exclude of `*/apply` —
// an ordinary namespaced operation name, a literal matching nothing under the
// id-scope grammar — canonicalized to the sentinel and denied every operation.
// Over-denial, and invisible on any well-formed grant.
func excludeIsUnmatchable(frame string, excl []string) bool {
	for _, p := range excl {
		if canon(frame, p) == neverMatch {
			return true
		}
	}
	return false
}

// matchesPattern reports whether (canonical, absolute) path matches pattern.
func matchesPattern(path, pattern string) bool {
	switch {
	// neverMatch never matches, in EITHER operand (0.8.2.20). FIRST, and a matcher
	// rule rather than a property of the string: the arm below returns true for a
	// bare "*", so safety must not rest on a value merely looking unmatchable.
	case path == neverMatch || pattern == neverMatch:
		return false
	case pattern == "*":
		return true
	case startsWith("/*/", pattern):
		remainder := pattern[3:]
		i := indexByteFrom(path, '/', 1)
		if i < 0 {
			return false
		}
		return matchesPattern(path[i+1:], remainder)
	case len(pattern) >= 2 && pattern[len(pattern)-2:] == "/*":
		return startsWith(pattern[:len(pattern)-1], path)
	default:
		return path == pattern
	}
}

func indexByteFrom(s string, b byte, start int) int {
	for i := start; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// scopeKind selects the §5.2 matcher for a grant dimension (0.8.1, F40). It has no
// zero-value default on purpose — every call site names its dimension, so a new one
// cannot silently inherit the wrong matcher, which is exactly the F40 defect.
type scopeKind int

const (
	kindID   scopeKind = iota // operations, peers — system/capability/id-scope
	kindPath                  // handlers, resources — system/capability/path-scope
)

// matchesIDPattern is the §5.2 id-scope match (0.8.1, F40): literal comparison with
// exactly two wildcard forms — bare "*" and a trailing "/*" segment-prefix. None of
// the §5.4 path transforms apply, so a pattern carrying path syntax ("/*/get") is
// matched as a literal string: a non-match, never a fault.
func matchesIDPattern(value, pattern string) bool {
	switch {
	case pattern == "*":
		return true
	case len(pattern) >= 2 && pattern[len(pattern)-2:] == "/*":
		return startsWith(pattern[:len(pattern)-1], value)
	default:
		return value == pattern
	}
}

func covered(localPeer, value string, pats []string, kind scopeKind) bool {
	if kind == kindID {
		for _, p := range pats {
			if matchesIDPattern(value, p) {
				return true
			}
		}
		return false
	}
	cv := canon(localPeer, value)
	for _, p := range pats {
		if matchesPattern(cv, canon(localPeer, p)) {
			return true
		}
	}
	return false
}

func matchesScope(localPeer, value string, s scope, kind scopeKind) bool {
	if s.illTyped {
		return false // an unreadable scope satisfies nothing (cohort, 2026-10-02)
	}
	// SCOPED TO PATH-SCOPE (0.8.2.24). §5.2's exclude loop tests the sentinel
	// INSIDE `if dimension_type == "system/capability/path-scope"`, and §5.4's
	// rule is likewise "a capability carrying an unmatchable PATH-SCOPE pattern
	// is INVALID ... It does NOT reach `operations` or `peers` [MUST]". The two
	// id-scope dimensions reach `covered`'s literal arm below unguarded, which is
	// correct: under the id-scope grammar every non-`*` pattern is a literal and
	// a literal is never structurally unmatchable, so there is nothing here for
	// the sentinel to detect. (§5.4 says so outright and leaves the id-scope form
	// of the carves-out-nothing hazard deliberately open rather than minting a
	// second sentinel for it — so this is a scope boundary, not an omission.)
	if kind == kindPath && excludeIsUnmatchable(localPeer, s.excl) {
		return false // 0.8.2.21 — deny, do not carve out nothing
	}
	return covered(localPeer, value, s.incl, kind) && !covered(localPeer, value, s.excl, kind)
}

// ── §5.2 check-permission ───────────────────────────────────────────────────

func firstSegment(uri string) string {
	if startsWith("/", uri) {
		uri = uri[1:]
	}
	if i := indexByte(uri, '/'); i >= 0 {
		return uri[:i]
	}
	return uri
}

func isPeerID(seg string) bool {
	if len(seg) < 46 {
		return false
	}
	for i := 0; i < len(seg); i++ {
		if !inBase58Alphabet(seg[i]) {
			return false
		}
	}
	return true
}

// nonCanonicalPeerSegment is validate_absolute_path's 0.8.3.21 arm (§5.4) as 0.8.3.24
// states it: an absolute path whose first segment DECODES (§7.4), whose key_type
// has_declared_form (§1.5's table: 0x01–0x0A and 0xFE), and which is NOT
// in_declared_form — a hash_type other than that form, OR a digest of any length other
// than the one that form fixes (0.8.3.24; until 2026-10-05 only the hash_type was
// compared, so /Base58(01 00 ‖ 33 B)/… was addressable) — names no peer: 400
// invalid_path at every call site. A key_type with NO declared form (0x00, 0x0B–0xFD, …) is left to
// is_peer_id: the universal address space addresses identities this peer cannot
// verify (§1.4), and refusing them is an agility regression.
//
// BEFORE (0.8.3.21–.23, the literal guard): `!isCanonicalPeerID(seg)` — every decoding
// segment outside ALLOCATED-and-canonical was refused, so the check set's foreign
// fixture `1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z` (0x00/0x38), any 0x0B…
// segment and the canonical 0xFE form answered 400 invalid_path. This predicate must
// NOT call isCanonicalPeerID (the two questions differ; recipe Q-3).
func nonCanonicalPeerSegment(path string) bool {
	if !startsWith("/", path) {
		return false
	}
	id, err := entitycore.ParsePeerID(firstSegment(path))
	if err != nil {
		return false
	}
	_, declared := entitycore.DeclaredHashType(id.KeyType)
	return declared && !entitycore.InDeclaredForm(id)
}

// validAbsolutePath is §5.4's validate_absolute_path in full: absolute, a first
// segment that is_peer_id, and (0.8.3.21, narrowed by P-3) not a second spelling of a
// key_type whose canonical form §1.5 declares. NEVER_MATCH fails it by construction ("never-match" is not a peer_id).
func validAbsolutePath(path string) bool {
	if !startsWith("/", path) {
		return false
	}
	return isPeerID(firstSegment(path)) && !nonCanonicalPeerSegment(path)
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func inBase58Alphabet(c byte) bool {
	for i := 0; i < len(base58Alphabet); i++ {
		if base58Alphabet[i] == c {
			return true
		}
	}
	return false
}

func extractPeer(localPeer, uri string) string {
	first := firstSegment(normalizeURI(uri))
	if isPeerID(first) {
		return first
	}
	return localPeer
}

// checkResourceScope is the concrete-target subset check. The grant's own
// resource patterns canonicalize against the GRANTER's peer_id (§PR-8 / V2(a));
// the caller-supplied targets/exclude stay on the LOCAL frame (§5.4). For the
// self-issued dominant path granter == local, so this is byte-identical to the
// pre-fix behaviour.
func checkResourceScope(localPeer, granterPeer string, resource cbor.Value, s scope) bool {
	if s.illTyped {
		return false // an unreadable grant scope satisfies nothing (cohort, 2026-10-02)
	}
	targetsV, _ := MapField(resource, "targets")
	targets := textElems(targetsV)
	exclV, _ := MapField(resource, "exclude")
	callerExcl := textElems(exclV)
	if len(targets) == 0 {
		return false
	}
	// An unmatchable GRANT exclude excludes everything (0.8.2.21). FIRST, before any
	// target: the coverage test below is correct in isolation and is simply never
	// reached on a sentinel, because matchesPattern answers false.
	//
	// UNGUARDED ON PURPOSE, unlike matchesScope's (0.8.2.24): `s` here is always
	// the RESOURCES dimension, which §5.2 fixes as path-scope, so the type test
	// this call site would perform is a constant. Naming the dimension in the
	// signature is what makes that checkable — a frame argument on an id-scope
	// call site is the defect.
	if excludeIsUnmatchable(granterPeer, s.excl) {
		return false
	}
	coveredLocal := func(pats []string, v string) bool {
		for _, p := range pats {
			if matchesPattern(v, canon(localPeer, p)) {
				return true
			}
		}
		return false
	}
	coveredGrant := func(pats []string, v string) bool {
		for _, p := range pats {
			if matchesPattern(v, canon(granterPeer, p)) {
				return true
			}
		}
		return false
	}
	for _, tgt := range targets {
		ct := canon(localPeer, tgt)
		switch {
		case coveredLocal(callerExcl, ct):
			// excluded by caller — admitted (caller narrowed it out)
		case !coveredGrant(s.incl, ct):
			return false
		case coveredGrant(s.excl, ct):
			return false
		}
	}
	return true
}

// resolveGranterPeerID (§PR-8): the frame for canonicalizing cap's grant
// resource patterns is the granter's peer_id. Single-sig granter -> derive
// peer_id from its public_key; unresolvable -> "".
func resolveGranterPeerID(resolve resolveFn, cap Entity) string {
	gh, ok := cap.Bytes("granter")
	if !ok {
		return ""
	}
	g, ok := resolve(gh)
	if !ok {
		return ""
	}
	pid, _ := peerIDOf(g) // §7.4: no peer_id -> "" -> unresolvable
	return pid
}

// grantReadable is §5.2's grant_readable (0.8.3.24) — THE one readability predicate,
// called before any dimension is matched by every loop that decides authority from a
// grant: checkPermission, checkPathPermission (and through it every listing and
// checkCallerPath), grantSubset, and the PD-2 gate with its target-minted relaxation.
// Readable: the three required dimensions present and scope_readable; `peers`, where
// present and not null, readable with its element test (`*` or a canonical peer-id);
// and `constraints` / `allowances`, where present and not null, maps. An absent `peers`
// takes the default, readable by construction. A grant failing it satisfies nothing,
// whichever dimension carries the defect.
//
// BEFORE (until 2026-10-05): no constraints/allowances clause — a non-map was refused
// at mint and in grantSubset only, so a received grant with `constraints: 7` authorized
// a dispatch; and checkPathPermission / grantSubset did not call this at all (recipe
// V-2, V-3).
func grantReadable(g grantRec) bool {
	if g.handlers.illTyped || g.resources.illTyped || g.operations.illTyped {
		return false
	}
	// grantMapField reads absent or null as {}, so a non-map here was present.
	if g.constraints.Kind != cbor.KindMap || g.allowances.Kind != cbor.KindMap {
		return false
	}
	return g.peers == nil || peersScopeReadable(*g.peers)
}

// constraintsDeclared (S-13 rev 4): every key of g's `constraints` (a map — grant_readable
// ran first) is one the target handler declares in `constraint_keys`. `constraints` is
// a restriction-bearing container, so a key the handler does not enforce makes the
// whole entry unreadable for that handler. A non-text key is never declared.
func constraintsDeclared(g grantRec, declared []string) bool {
	for _, kv := range g.constraints.Map {
		if kv.Key.Kind != cbor.KindText {
			return false
		}
		found := false
		for _, d := range declared {
			if d == kv.Key.Text {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// checkPermission gates the wire request at the dispatch authorization boundary
// (§3.2.3). granterPeer is the §PR-8 canonicalization frame for the cap's grant
// resource patterns; every other dimension stays on the local frame.
//
// declaredKeys is the TARGET handler's `constraint_keys` (S-13 rev 4): a grant entry
// carrying a `constraints` key outside it is unreadable FOR THIS HANDLER and is
// skipped — another entry may still authorize. nil = the handler declares none.
func checkPermission(localPeer, granterPeer string, exec Entity, token Entity, handlerPattern string, declaredKeys []string) bool {
	operation, _ := exec.Text("operation")
	uri, _ := exec.Text("uri")
	targetPeer := extractPeer(localPeer, uri)
	resource, hasResource := exec.Field("resource")

	for _, g := range grantsOfToken(token) {
		// §3.6 rule 2 as the post-0.8.3.23 proposal widens it (P-1): "a grant whose
		// scope in ANY dimension is unreadable satisfies no dispatch" — including a
		// dimension this dispatch never consults (`resources` on a request with no
		// `resource`), which the pseudocode's matches_scope placement would never
		// read. Readability is checked per grant UP FRONT (recipe Q-R R6: the prose
		// over the pseudocode, for all five peers).
		if !grantReadable(g) {
			continue
		}
		// S-13 (post-0.8.3.25 rev 4): skip, not deny. BEFORE (until 2026-10-07):
		// constraint keys were never read here, so an entry restricted by a key the
		// handler does not enforce authorized as if unrestricted.
		if !constraintsDeclared(g, declaredKeys) {
			continue
		}
		if !matchesScope(localPeer, operation, g.operations, kindID) {
			continue
		}
		if !matchesScope(localPeer, handlerPattern, g.handlers, kindPath) {
			continue
		}
		peers := scope{incl: []string{localPeer}}
		if g.peers != nil {
			peers = *g.peers
		}
		// §5.2 (0.8.3.21): peers_scope_readable, then is_canonical_peer_id(target),
		// then the literal id-scope match. A scope holding a value that is not a
		// peer-id, or a target that is not one, skips this grant (another may
		// still authorize).
		if !peersMatch(localPeer, targetPeer, peers) {
			continue
		}
		if hasResource && resource.Kind == cbor.KindMap {
			if !checkResourceScope(localPeer, granterPeer, resource, g.resources) {
				continue
			}
		}
		return true
	}
	return false
}

// ── §5.5 / §5.6 chain verification + attenuation ────────────────────────────

func capResolve(included Included, store *Store) resolveFn {
	return func(h []byte) (Entity, bool) {
		if e, ok := included.Get(h); ok {
			return e, true
		}
		return store.GetByHash(h)
	}
}

// findSignature finds a system/signature in included whose target == target.
func findSignature(target []byte, included Included) (Entity, bool) {
	for _, e := range included {
		if e.Type != "system/signature" {
			continue
		}
		if tg, ok := e.Bytes("target"); ok && bytesEqual(tg, target) {
			return e, true
		}
	}
	return Entity{}, false
}

// scopeSubset (§5.5a): child include patterns must be covered by parent include;
// parent exclude patterns must be covered by child exclude. childPeer/parentPeer
// are the per-link granter frames (resource dimension only).
//
// DISPATCHES ON THE DIMENSION'S SCOPE TYPE, supplied by the call site (§5.5a
// scope_subset / pattern_covers, 0.8.2.16/0.8.2.22). This used to canonicalize every
// dimension, so `operations` and `peers` — both id-scope — went through the §5.4 path
// transforms: a parent `peers` of `/*/*` covered a child `[X]` (the F40 over-grant,
// down a delegation chain, where nobody re-checks), and a parent `operations` of
// `*/x` covered nothing, not even `*/x` (NEVER_MATCH, over-denial). Driven
// 2026-10-02; see peers_subset_test.go.
func scopeSubset(childPeer, parentPeer string, child, parent scope, kind scopeKind) bool {
	// Neither side can be compared if it cannot be read: a child is never shown to
	// be within an unreadable parent (whose dropped exclude used to vanish here too).
	if child.illTyped || parent.illTyped {
		return false
	}
	for _, cp := range child.incl {
		hit := false
		for _, pp := range parent.incl {
			if patternCovers(pp, cp, kind, parentPeer, childPeer) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	for _, pe := range parent.excl {
		hit := false
		for _, ce := range child.excl {
			if patternCovers(ce, pe, kind, childPeer, parentPeer) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// patternCovers is §5.5a's pattern_covers: does `outer` authorize at least everything
// `inner` does? id-scope is the literal grammar of matchesIDPattern applied to a
// pattern (`*`, trailing `/*` as a prefix, else equality) — no path transforms;
// path-scope canonicalizes each side on its own frame and uses matchesPattern.
func patternCovers(outer, inner string, kind scopeKind, outerFrame, innerFrame string) bool {
	if kind == kindID {
		return matchesIDPattern(inner, outer)
	}
	return matchesPattern(canon(innerFrame, inner), canon(outerFrame, outer))
}

func grantSubset(localPeer, childPeer, parentPeer string, child, parent grantRec) bool {
	// §5.6 (0.8.3.24): per grant pair, grant_readable on both sides first. An unreadable
	// child is covered by nothing; an unreadable parent covers nothing, but a readable
	// sibling parent may. BEFORE (until 2026-10-05): scopeSubset tested illTyped only,
	// so a child `peers:{include:["garbage"]}` was covered by a parent `["*"]` (V-3).
	if !grantReadable(child) || !grantReadable(parent) {
		return false
	}
	if !scopeSubset(localPeer, localPeer, child.handlers, parent.handlers, kindPath) {
		return false
	}
	if !scopeSubset(localPeer, localPeer, child.operations, parent.operations, kindID) {
		return false
	}
	if !scopeSubset(childPeer, parentPeer, child.resources, parent.resources, kindPath) {
		return false
	}
	cp := scope{incl: []string{localPeer}}
	if child.peers != nil {
		cp = *child.peers
	}
	pp := scope{incl: []string{localPeer}}
	if parent.peers != nil {
		pp = *parent.peers
	}
	if !scopeSubset(localPeer, localPeer, cp, pp, kindID) {
		return false
	}
	// Constraint attenuation (§5.5a): both MUST be maps; every PARENT key is
	// retained by the child with a byte-equal value (dropped or changed → false).
	// A child may add constraints — that narrows.
	if child.constraints.Kind != cbor.KindMap || parent.constraints.Kind != cbor.KindMap {
		return false
	}
	if !mapKeysContained(parent.constraints, child.constraints) {
		return false
	}
	// Allowance attenuation (§5.5a): both MUST be maps; every CHILD key is present
	// in the parent with a byte-equal value (added or changed → false). A child may
	// drop allowances.
	if child.allowances.Kind != cbor.KindMap || parent.allowances.Kind != cbor.KindMap {
		return false
	}
	return mapKeysContained(child.allowances, parent.allowances)
}

// mapKeysContained: every key of `sub` is a key of `sup` and the two values are
// byte-equal (canonical ECF encoding). Keys are compared by encoding too, so a
// non-text key is neither dropped nor coerced. An unencodable value is not equal.
func mapKeysContained(sub, sup cbor.Value) bool {
	for _, sp := range sub.Map {
		sk, err := cbor.Encode(sp.Key)
		if err != nil {
			return false
		}
		sv, err := cbor.Encode(sp.Val)
		if err != nil {
			return false
		}
		found := false
		for _, pp := range sup.Map {
			pk, err := cbor.Encode(pp.Key)
			if err != nil || !bytesEqual(sk, pk) {
				continue
			}
			pv, err := cbor.Encode(pp.Val)
			if err != nil || !bytesEqual(sv, pv) {
				return false // value changed
			}
			found = true
			break
		}
		if !found {
			return false // key missing
		}
	}
	return true
}

func isAttenuated(localPeer, childPeer, parentPeer string, child, parent Entity) bool {
	cg := grantsOfToken(child)
	pg := grantsOfToken(parent)
	for _, c := range cg {
		hit := false
		for _, p := range pg {
			if grantSubset(localPeer, childPeer, parentPeer, c, p) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	// S-8 (post-0.8.3.25 rev 5, §5.7): a link's expires_at later than its parent's is
	// refused — two fields, compared exactly, no clock. A link with NO expires_at under a
	// parent that has one is accepted outside a max_delegation_ttl caveat (that caveat
	// refuses it, checkDelegationCaveats): an absent field is not a later value, and the
	// link is dead when its parent is, because every link is checked.
	// BEFORE (until the rev-5 fix-up, 2026-10-08): `parent finite, child absent` was
	// refused here as an attenuation failure (capability_denied).
	pe, pok := parent.Uint("expires_at")
	ce, cok := child.Uint("expires_at")
	if pok && cok {
		return ce <= pe
	}
	return true
}

func cborTrue(v cbor.Value) bool { return v.Kind == cbor.KindBool && v.Bool }

// ── §5.6 temporal ceiling (CAP-5 / CAP-6) ───────────────────────────────────

// addTTL converts a DURATION term to an absolute timestamp, reporting whether
// the term contributes a ceiling at all.
//
// §5.6 rule 3: a term whose conversion createdAt+ttl is not representable is
// treated as ABSENT, exactly as a null term is. It MUST NOT wrap and MUST NOT
// saturate to a representable maximum — saturation encodes differently from
// absence and manufactures expires_at == 2^64-1, a finite bound no reader can
// distinguish from a deliberate one.
//
// ttl == 0 is NOT a special case here and deliberately so: §5.6 rule 2 makes 0
// a DEFINED value yielding createdAt (expire immediately). The absent/null field
// is the only "no bound" spelling. Falling out of the arithmetic naturally is
// what keeps the two from ever collapsing into each other.
func addTTL(createdAt, ttl uint64) (uint64, bool) {
	sum := createdAt + ttl
	if sum < createdAt { // uint64 wrap => not representable => drop the term
		return 0, false
	}
	return sum, true
}

// minDefinedExpiry is §5.6's MIN_DEFINED construction: the minimum over the
// DEFINED terms only, with no expiry at all if no term is defined.
//
// Callers pass each term already shaped: absolute timestamps (parent.expires_at,
// caller_capability.expires_at) enter directly; durations (policy_entry.ttl_ms,
// request.ttl_ms) MUST be converted with addTTL first. Mixing a duration in
// unconverted yields a timestamp near the epoch and silently clamps every token
// to already-expired — the failure mode §5.6 calls out by name.
func minDefinedExpiry(terms ...struct {
	v  uint64
	ok bool
}) (uint64, bool) {
	out, have := uint64(0), false
	for _, t := range terms {
		if !t.ok {
			continue
		}
		if !have || t.v < out {
			out, have = t.v, true
		}
	}
	return out, have
}

func term(v uint64, ok bool) struct {
	v  uint64
	ok bool
} {
	return struct {
		v  uint64
		ok bool
	}{v, ok}
}

// durationTerm reads a DURATION field (ttl_ms) off a params/policy entity and
// converts it to an absolute timestamp relative to createdAt, per §5.6 rule 1.
// Reports ok=false when the field is absent (no term) or when the conversion
// overflows (rule 3: drop, never wrap or saturate).
//
// A present ttl_ms of 0 returns (createdAt, true) — DEFINED, expire immediately.
func durationTerm(createdAt uint64, e Entity, key string) (uint64, bool) {
	ttl, ok := e.Uint(key)
	if !ok {
		return 0, false
	}
	return addTTL(createdAt, ttl)
}

// callerCapExpiry is the absolute caller_capability.expires_at term (§5.6). A
// request presenting no capability contributes no term.
func callerCapExpiry(ctx *dispatchCtx) (uint64, bool) {
	if !ctx.hasCap {
		return 0, false
	}
	return ctx.callerCap.Uint("expires_at")
}

// parentExpiry is the absolute parent.expires_at term (§5.6), for the delegate
// path. `request` mints a ROOT token (parent nil) and contributes no term here —
// which is exactly why the caller-cap term above has to carry the ceiling.
func (p *Peer) parentExpiry(ctx *dispatchCtx, parent []byte) (uint64, bool) {
	if parent == nil {
		return 0, false
	}
	tok, ok := p.resolveToken(ctx, parent)
	if !ok {
		return 0, false
	}
	return tok.Uint("expires_at")
}

// resolveToken finds a token entity by content hash, preferring the frame's own
// included set and falling back to the local store.
func (p *Peer) resolveToken(ctx *dispatchCtx, hash []byte) (Entity, bool) {
	if ctx != nil {
		if e, ok := ctx.included.Get(hash); ok {
			return e, true
		}
	}
	if e, ok := p.store.GetAt("/" + p.localPeer + "/system/capability/tokens/" + hexOf(hash)); ok {
		return e, true
	}
	return Entity{}, false
}

// ── §6.2 CAP-6a: unrepresentable temporal fields on INGEST ──────────────────

// temporalFieldsRepresentable reports whether every CAP-6a temporal field on a
// RECEIVED token is either absent (legal) or representable as primitive/uint.
//
// This is the reader-side half of CAP-6 and it is where a peer fails OPEN. Our
// Uint() accessor returns (0,false) both when a field is ABSENT and when it is
// PRESENT but not a uint — a negative integer or a bignum — so the temporal
// checks below silently skipped a token carrying expires_at:-1 and honored it.
// §6.2 CAP-6a is explicit: such a token "is malformed. A verifier MUST refuse it
// and MUST NOT treat the unrepresentable field as absent." An absent (null)
// expires_at stays legal and is deliberately NOT rejected here.
//
// Refusal must be the §5.2 capability_denied disposition (a status-bearing
// response), never a decode-layer silent drop or a transport close.
func temporalFieldsRepresentable(tok Entity) bool {
	for _, key := range []string{"expires_at", "not_before", "created_at"} {
		v, present := tok.Field(key)
		if !present {
			continue // absent is legal
		}
		if v.Kind != cbor.KindUint {
			return false // present but undecodable as uint64 => malformed
		}
	}
	return true
}

// checkDelegationCaveats (§5.7): parent's delegation_caveats constrain its direct
// child. Returns true if the child is admissible.
// delegationCaveatsReadable is S-13's fail-closed rule for delegation_caveats: the
// block, when present, is a map whose every key is one this peer implements, each of
// its type. Landed §5.7 let an unknown field go unenforced, and a non-map or ill-typed
// value read as "no caveat"; both widened a link past what its delegator wrote.
func delegationCaveatsReadable(link Entity) bool {
	caveats, ok := link.Field("delegation_caveats")
	if !ok || caveats.Kind == cbor.KindNull {
		return true
	}
	if caveats.Kind != cbor.KindMap {
		return false
	}
	for _, pair := range caveats.Map {
		if pair.Key.Kind != cbor.KindText {
			return false
		}
		known := pair.Key.Text == "no_delegation" || pair.Key.Text == "max_delegation_depth" ||
			pair.Key.Text == "max_delegation_ttl"
		if known && pair.Val.Kind == cbor.KindNull {
			continue // §5.7's pseudocode reads a null caveat as absent
		}
		switch pair.Key.Text {
		case "no_delegation":
			if pair.Val.Kind != cbor.KindBool {
				return false
			}
		case "max_delegation_depth", "max_delegation_ttl":
			if pair.Val.Kind != cbor.KindUint {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// checkDelegationCaveats — max_delegation_ttl (S-8, rev 5): a link with no expires_at is refused, and child_ttl
// is measured from min(created_at, F + S) — F + S when created_at is absent — so a
// delegator cannot buy lifetime by writing a later created_at. BEFORE (until the rev-5
// fix-up): child_ttl = expires_at − created_at, and an absent created_at was admitted
// ("cannot bound").
func checkDelegationCaveats(parent, child Entity, depth, F uint64) bool {
	caveats, ok := parent.Field("delegation_caveats")
	if !ok || caveats.Kind != cbor.KindMap {
		return true
	}
	if nd, ok := MapField(caveats, "no_delegation"); ok && cborTrue(nd) {
		return false
	}
	if m, ok := MapField(caveats, "max_delegation_depth"); ok && m.Kind == cbor.KindUint {
		if depth >= m.Uint {
			return false
		}
	}
	if mt, ok := MapField(caveats, "max_delegation_ttl"); ok && mt.Kind == cbor.KindUint {
		ex, exok := child.Uint("expires_at")
		if !exok {
			return false // infinite child lifetime exceeds any limit
		}
		from := F + VALIDITY_SKEW_MS
		if cr, ok := child.Uint("created_at"); ok && cr < from {
			from = cr
		}
		if ex > from && ex-from > mt.Uint {
			return false
		}
	}
	return true
}

// linkGranterPeer (§5.5a) is the per-link canonicalization frame for cap's
// resource patterns = its granter's peer_id. A root with no granter hash falls
// to localPeer; an unresolvable granter returns "" + false (hard-fail / deny).
func linkGranterPeer(resolve resolveFn, localPeer string, cap Entity) (string, bool) {
	gh, ok := cap.Bytes("granter")
	if !ok {
		return localPeer, true // multi-sig root -> local frame
	}
	g, ok := resolve(gh)
	if !ok {
		return "", false
	}
	return peerIDOf(g) // §7.4
}

// collectChain walks to the root via parent hashes, returning the chain
// root-last==false (ordered child..root) and ok.
func collectChain(cap Entity, resolve resolveFn) ([]Entity, bool) {
	var chain []Entity
	current := cap
	depth := 0
	for {
		if depth > MaxChainDepth {
			return nil, false
		}
		chain = append(chain, current)
		ph, ok := current.Bytes("parent")
		if !ok {
			return chain, true
		}
		parent, ok := resolve(ph)
		if !ok {
			return nil, false
		}
		current = parent
		depth++
	}
}

// chainExceedsDepth is the §4.10(b) structural-bound pre-check: true if the
// authority chain rooted at capability exceeds MaxChainDepth. Walks parent
// pointers WITHOUT verifying signatures — depth is a purely structural property,
// gated BEFORE the per-link authz walk so over-depth -> 400 chain_depth_exceeded
// (structural excess), distinct from a 403 capability_denied authz failure (arch
// ruling, v7.75 §4.10(b)). An UNREACHABLE parent is NOT a depth problem — it
// returns false here and is left for the chain walk to deny (403).
func chainExceedsDepth(store *Store, capability Entity, included Included) bool {
	resolve := capResolve(included, store)
	current := capability
	depth := 0
	for {
		if depth > MaxChainDepth {
			return true
		}
		ph, ok := current.Bytes("parent")
		if !ok {
			return false // root reached within bound
		}
		parent, ok := resolve(ph)
		if !ok {
			return false // unreachable — not a depth problem
		}
		current = parent
		depth++
	}
}

// isMultisig reports whether cap carries a §3.6 K-of-N quorum granter (a
// {signers, threshold} map) rather than a single granter hash.
func isMultisig(cap Entity) bool {
	v, ok := cap.Field("granter")
	return ok && v.Kind == cbor.KindMap
}

// MultiGranterAudienceRev6 switches on revision 6's multi-granter `audience` rule
// (post-0.8.3.25 S-7, "A multi-granter root"; a `system/hash`, a member of `signers`, the
// local peer's `system/peer`).
//
// Held until the oracle sends rev 6's `system/hash` audience (go's revision-6 validator);
// flip it at that re-pin. Off = the pre-rev-4 shape: `audience` is not read at all.
//
// Off is the default because the pinned oracle (go 7f10079) sends revision 5's
// `system/peer-id` form on every multi-granter root, so building the rule refused every
// positive control in the `multisig.*` category (a proposal rule that contradicts a
// pinned check is HELD, not built red). §5.5 M6 — the local peer is listed in `signers`
// AND has signed — stays in force either way. A variable rather than a const only so the
// unit tests that pin the rule can run it on; nothing else assigns it.
var MultiGranterAudienceRev6 = false

// msShape is a multi-granter root's quorum after M3 (and, with MultiGranterAudienceRev6,
// rev 6's `audience` checks).
type msShape struct {
	signers   [][]byte
	threshold uint64
	// audience: the rev-6 `audience` (nil when MultiGranterAudienceRev6 is off).
	audience []byte
	// local: the constituent that is the local peer — the audience when the rev-6 rule is
	// on, else the signer whose system/peer resolves to localPeer (nil: not listed, so
	// M6 fails).
	local []byte
}

// multisigShape checks a §3.6 multi-granter root's STRUCTURE: M3 (root-only, N ≥ 2,
// [the `audience` half below runs only with MultiGranterAudienceRev6 on — off, it is skipped]
// 2 ≤ threshold ≤ N, distinct signers) and the rev-6 `audience` (post-0.8.3.25 S-7, "A
// multi-granter root"): REQUIRED, a `system/hash`, a MEMBER OF `signers`, and — §5.5
// M6 as amended — the content hash of the LOCAL peer's `system/peer` (it resolves to a
// system/peer whose peer_id is localPeer). A group that wants authority at several
// peers issues one root per peer.
//
// BEFORE (until rev 6, 2026-10-08): no audience was read; a root was valid at EVERY
// constituent that signed it, so a fully signed root naming another constituent (or
// none) was admitted here. Revision 5's peer-id form of `audience` is refused (it is
// not a system/hash) — the two forms are not both accepted.
func multisigShape(localPeer string, resolve resolveFn, root Entity) (msShape, bool) {
	gv, ok := root.Field("granter")
	if !ok || gv.Kind != cbor.KindMap {
		return msShape{}, false
	}
	sv, ok := MapField(gv, "signers")
	if !ok || sv.Kind != cbor.KindArray {
		return msShape{}, false
	}
	tv, ok := MapField(gv, "threshold")
	if !ok || tv.Kind != cbor.KindUint {
		return msShape{}, false
	}
	sh := msShape{threshold: tv.Uint}
	for _, e := range sv.Array {
		if e.Kind != cbor.KindBytes {
			return msShape{}, false
		}
		sh.signers = append(sh.signers, e.Bytes)
	}
	n := uint64(len(sh.signers))
	if _, ok := root.Bytes("parent"); ok {
		return msShape{}, false // multi-sig is root-only
	}
	if n < 2 || sh.threshold < 2 || sh.threshold > n {
		return msShape{}, false
	}
	for i := 0; i < len(sh.signers); i++ {
		for j := i + 1; j < len(sh.signers); j++ {
			if bytesEqual(sh.signers[i], sh.signers[j]) {
				return msShape{}, false // duplicate signer
			}
		}
	}
	if !MultiGranterAudienceRev6 {
		// `audience` is not read: not required, not compared. M6's "local listed" is
		// found by resolving each signer (multisigRootOK requires it AND signed).
		for _, s := range sh.signers {
			if sp, ok := resolve(s); ok {
				if pid, ok := peerIDOf(sp); ok && pid == localPeer {
					sh.local = s
					break
				}
			}
		}
		return sh, true
	}
	av, ok := MapField(gv, "audience")
	if !ok || av.Kind != cbor.KindBytes {
		return msShape{}, false // absent, or not a system/hash (rev 5's peer-id form)
	}
	member := false
	for _, s := range sh.signers {
		if bytesEqual(s, av.Bytes) {
			member = true
			break
		}
	}
	if !member {
		return msShape{}, false
	}
	ap, ok := resolve(av.Bytes)
	if !ok || ap.Type != "system/peer" {
		return msShape{}, false
	}
	if pid, ok := peerIDOf(ap); !ok || pid != localPeer {
		return msShape{}, false
	}
	sh.audience = av.Bytes
	sh.local = av.Bytes
	return sh, true
}

// multisigSigned: signer has a signature over root, in `included`, that verifies.
// Rev 6: the signatures counted are the ones §5.5 M4 verified FOR THIS REQUEST, found in
// `included` as find_signature_by_signer finds them — never only the ones already bound
// in the store, which would refuse a valid root on its first use.
func multisigSigned(resolve resolveFn, root Entity, signer []byte, included Included) bool {
	s, ok := resolve(signer)
	if !ok {
		return false
	}
	sgn, ok := findSignatureBy(root.Hash, signer, included)
	return ok && VerifySignature(sgn, s)
}

// multisigCount is M4's count: DISTINCT signers (distinct by M3) with a verifying
// signature in `included`, skipping any `excluded` reports (nil: none).
func multisigCount(resolve resolveFn, root Entity, sh msShape, included Included, excluded func(signer []byte) bool) uint64 {
	valid := uint64(0)
	for _, s := range sh.signers {
		if excluded != nil && excluded(s) {
			continue
		}
		if multisigSigned(resolve, root, s, included) {
			valid++
		}
	}
	return valid
}

// multisigRootOK verifies a §3.6 / §5.5 multi-signature quorum root: multisigShape (M3
// + audience), M6 (the local peer — the audience — HAS SIGNED), M4 (at least threshold
// verifying signatures, less any `excluded`).
//
// excluded: nil = every verifying signature counts (the chain step and the case-(b)
// "by signature and root" predicate). The live count — signatures withdrawn, or by a
// revoked key (S-9), do not count — is S-7's "revocation and key revocation are one
// count", and it is asked by isRevoked and multisigValidHere, so a withdrawal-killed
// root is capability_revoked rather than capability_denied.
func multisigRootOK(localPeer string, resolve resolveFn, root Entity, included Included, excluded func(signer []byte) bool) bool {
	sh, ok := multisigShape(localPeer, resolve, root)
	if !ok {
		return false
	}
	if sh.local == nil || !multisigSigned(resolve, root, sh.local, included) {
		return false // M6: the local peer is listed AND has signed
	}
	return multisigCount(resolve, root, sh, included, excluded) >= sh.threshold
}

// multisigLiveExcluded is the S-7 rev 4 live-count exclusion at this peer: a signature
// WITHDRAWN (system/capability/withdrawals/{root}/{signer}) or by a key revoked or
// denied (S-9) does not count toward threshold.
func multisigLiveExcluded(localPeer string, store *Store, root Entity) func(signer []byte) bool {
	return func(signer []byte) bool {
		return withdrawalExists(localPeer, store, root.Hash, signer) || keyRevokedFor(localPeer, store, signer, root)
	}
}

// multisigValidHere: the root is VALID HERE under M6 — shape, the local peer signed,
// and threshold live signatures (unwithdrawn, unrevoked keys). This, and not a bare
// signature count, decides whether a withdrawal is PRE-threshold (our reading, routed
// upstream: a root that threshold OTHER constituents signed but the local peer did not
// confers nothing here, so its withdrawal is charged to the constituent).
func multisigValidHere(localPeer string, store *Store, resolve resolveFn, root Entity, included Included) bool {
	return multisigRootOK(localPeer, resolve, root, included, multisigLiveExcluded(localPeer, store, root))
}

// MULTI_GRANTERS_DIR is rev 6's held-group directory: a peer holds a multi-granter group
// when the §3.6 `system/capability/multi-granter` entity {signers sorted bytewise
// ascending, threshold} is bound at system/capability/multi-granters/{hex(content_hash)}.
const MULTI_GRANTERS_DIR = "system/capability/multi-granters/"

// groupEntityOf builds the held-group entity of a root's quorum: its signers sorted
// bytewise ascending, and its threshold (no audience — a root names its set, and one
// group issues one root per audience).
func groupEntityOf(sh msShape) Entity {
	sorted := append([][]byte(nil), sh.signers...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && bytesLess(sorted[j], sorted[j-1]); j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	vs := make([]cbor.Value, len(sorted))
	for i, h := range sorted {
		vs[i] = cbor.Bytes(h)
	}
	return mustEntity("system/capability/multi-granter", cbor.NewMap(
		cbor.Entry("signers", cbor.Value{Kind: cbor.KindArray, Array: vs}),
		cbor.Entry("threshold", cbor.Uint(sh.threshold)),
	))
}

func bytesLess(a, b []byte) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// groupHeld: one lookup, no scan — and the BOUND hash must equal the computed one: an
// entity bound under the right key with different content is not the group.
func groupHeld(localPeer string, store *Store, sh msShape) bool {
	g := groupEntityOf(sh)
	return store.HashAt("/"+localPeer+"/"+MULTI_GRANTERS_DIR+hexOf(g.Hash)) == hexOf(g.Hash)
}

// withdrawalDecision is S-7's acceptance of a constituent's withdrawal from a
// multi-granter root (rev 5 + rev 6): `audience` is the local peer (multisigShape), the
// author is in `signers` and its own signature on the root verifies. A root VALID HERE
// is a post-validity withdrawal (charged to the root grantee). Otherwise it is
// PRE-THRESHOLD, accepted only when the local peer HOLDS THE ROOT'S GROUP, and charged
// to the withdrawing constituent (pre = true).
func withdrawalDecision(localPeer string, store *Store, root Entity, author []byte, included Included) (ok, pre bool) {
	resolve := capResolve(included, store)
	sh, ok := multisigShape(localPeer, resolve, root)
	if !ok {
		return false, false
	}
	// A revoke authored by the audience's own key with `capability` = the root is case
	// (a) (rev 5): the audience's operator revokes the whole root, never withdraws.
	// With the rev-6 rule off, `audience` is not read and this split is not made.
	if sh.audience != nil && bytesEqual(author, sh.audience) {
		return false, false
	}
	member := false
	for _, s := range sh.signers {
		if bytesEqual(s, author) {
			member = true
			break
		}
	}
	if !member || !multisigSigned(resolve, root, author, included) {
		return false, false
	}
	if multisigValidHere(localPeer, store, resolve, root, included) {
		return true, false
	}
	if !groupHeld(localPeer, store, sh) {
		return false, false
	}
	return true, true
}

// findSignatureBy returns the signature over target authored by signerHash.
// Multi-sig needs the per-signer signature, not just the first for the target.
func findSignatureBy(target, signerHash []byte, included Included) (Entity, bool) {
	for _, e := range included {
		if e.Type != "system/signature" {
			continue
		}
		if tg, ok := e.Bytes("target"); !ok || !bytesEqual(tg, target) {
			continue
		}
		if sg, ok := e.Bytes("signer"); ok && bytesEqual(sg, signerHash) {
			return e, true
		}
	}
	return Entity{}, false
}

// verifyCapabilityChain is the §5.5 authorization path (single-sig delegation
// chains + §3.6 multi-signature quorum roots). Returns VerdictAllow /
// VerdictAuthzDeny / VerdictUnresolvableGrantee.
//
// The root must be locally rooted: a single-signature root whose `granter`
// resolves to this peer, or a §3.6 quorum root this peer is a member of.
func verifyCapabilityChain(localPeer string, store *Store, capability Entity, included Included) Verdict {
	return verifyCapabilityChainRootedAt(localPeer, localPeer, store, capability, included)
}

// verifyCapabilityChainRootedAt is verifyCapabilityChain with the expected ROOT
// granter named separately from the verifying peer.
//
// §1.4's PD-2 presented-authority arm needs this: the credential it evaluates is
// minted by the TARGET peer, so root-trust is relaxed away from the local peer —
// and every other clause (per-link signatures, grantee resolution, temporal
// validity, attenuation, caveats) is unchanged. It is parameterized rather than
// forked because a second copy of a chain walk is a second copy that drifts, and
// the clauses below are where the authority decision actually lives.
//
// ⛔ A MULTI-SIGNATURE ROOT IS ONLY EVER VALID LOCALLY (§1.4, 0.8.2.19). When
// rootPeer != localPeer the quorum arm is REFUSED outright rather than verified:
// *minted by the target* means the target SOLELY minted it, and a K-of-N root is
// a GROUP's authority — its co-signers authorized it too. Verifying the quorum
// here and accepting it would let any one signer's target confer the whole
// group's grant, which is E3/F66's over-acceptance. §5.5's M6 also requires the
// LOCAL peer in the signer set, so the quorum arm has no meaning in a foreign
// frame even on its own terms.
func verifyCapabilityChainRootedAt(localPeer, rootPeer string, store *Store, capability Entity, included Included) Verdict {
	resolve := capResolve(included, store)
	chain, ok := collectChain(capability, resolve)
	if !ok {
		return VerdictAuthzDeny
	}
	root := chain[len(chain)-1]
	if isMultisig(root) {
		if rootPeer != localPeer {
			return VerdictAuthzDeny
		}
		// §3.6 / §5.5 K-of-N quorum root (M3/M4/M6 + rev-6 audience). No single granter.
		// Every verifying signature counts HERE; withdrawals and revoked keys are the
		// revocation step's (isRevoked), so a root they kill answers capability_revoked.
		if !multisigRootOK(localPeer, resolve, root, included, nil) {
			return VerdictAuthzDeny
		}
	} else {
		// root granter must resolve to rootPeer
		rootOK := false
		if gh, ok := root.Bytes("granter"); ok {
			if g, ok := resolve(gh); ok {
				if pid, ok := peerIDOf(g); ok && pid == rootPeer {
					rootOK = true
				}
			}
		}
		if !rootOK {
			return VerdictAuthzDeny
		}
	}

	now := nowMillis()
	temporal := VerdictAllow
	n := len(chain)
	for i := 0; i < n; i++ {
		current := chain[i]
		// signature: signer == granter, verify against granter identity. A §3.6
		// multi-sig root has no single granter — it is authorized by the quorum
		// verified above (root-only, so it is chain[n-1]); grantee + temporal
		// checks below still apply.
		if gh, ok := current.Bytes("granter"); ok {
			sgn, sok := findSignature(current.Hash, included)
			granter, gok := resolve(gh)
			if !sok || !gok {
				return VerdictAuthzDeny
			}
			signer, sigok := sgn.Bytes("signer")
			if !sigok || !bytesEqual(signer, gh) || !VerifySignature(sgn, granter) {
				return VerdictAuthzDeny
			}
		} else if !isMultisig(current) {
			return VerdictAuthzDeny
		}
		// grantee resolution -> 401 carve-out
		geh, ok := current.Bytes("grantee")
		if !ok {
			return VerdictUnresolvableGrantee
		}
		if _, ok := resolve(geh); !ok {
			return VerdictUnresolvableGrantee
		}
		// temporal validity
		//
		// CAP-6a FIRST: a present-but-unrepresentable expires_at/not_before/
		// created_at is MALFORMED and must be refused outright. This has to run
		// BEFORE the two range checks below, because those use Uint(), which
		// cannot tell "absent" from "present but not a uint" — so on its own it
		// would skip the check and honor the token (fail-open).
		if !temporalFieldsRepresentable(current) {
			return VerdictAuthzDeny
		}
		// S-13 (post-0.8.3.25 rev 3): a restriction this peer cannot read denies —
		// checked on every link, including the presented one, which has no child.
		if !delegationCaveatsReadable(current) {
			return VerdictAuthzDeny
		}
		// S-8's one predicate. Expiry is DEFERRED, not returned here: S-5 orders chain,
		// scope and expiry, so a later structural failure on this chain still answers
		// capability_denied. BEFORE (until rev 5): `now < not_before` and `expires_at <
		// now` denied as capability_denied, with no skew and no created_at start.
		if temporal == VerdictAllow {
			temporal = validityVerdict(current, now)
		}
		// delegation link to parent
		if i < n-1 {
			parent := chain[i+1]
			childPeer, cok := linkGranterPeer(resolve, localPeer, current)
			parentPeer, pok := linkGranterPeer(resolve, localPeer, parent)
			if !cok || !pok {
				return VerdictAuthzDeny
			}
			pg, pgok := parent.Bytes("grantee")
			cg, cgok := current.Bytes("granter")
			if !pgok || !cgok || !bytesEqual(pg, cg) ||
				!isAttenuated(localPeer, childPeer, parentPeer, current, parent) ||
				!checkDelegationCaveats(parent, current, uint64(i), now) {
				return VerdictAuthzDeny
			}
			// S-8 (rev 5, §5.7): a link whose created_at is later than F + S is refused
			// (future-dated). OUR READING: it is a §5.7 delegation refusal, answered as
			// its sibling (expires_at later than the parent's) is — capability_denied;
			// the text names no code for it. The parent's created_at is NOT compared:
			// it reads two issuers' clocks and adds no bound this rule does not.
			if cr, ok := current.Uint("created_at"); ok && cr > now+VALIDITY_SKEW_MS {
				return VerdictAuthzDeny
			}
		}
	}
	return temporal
}

// isRevoked is §5.1 is_revoked as post-0.8.3.25 rev 3 S-7 restates it: a chain is
// revoked if ANY link carries a marker, not only the presented token and the root
// (which is what this checked until K-23 measured it red). A link that does not
// resolve is revoked (fail closed), and so is a cycle. Markers are the sole
// authority — a capability's own storage path is never read.
func isRevoked(localPeer string, store *Store, capability Entity, included Included) bool {
	resolve := capResolve(included, store)
	visited := map[string]bool{}
	current := capability
	for {
		key := hexOf(current.Hash)
		if visited[key] {
			return true
		}
		visited[key] = true
		if revocationMarkerExists(localPeer, store, current.Hash) {
			return true
		}
		// S-9 any_key_revoked: every granter and the grantee of every link; for a
		// multi-granter root, fewer than `threshold` live, unwithdrawn signatures by
		// unrevoked keys (S-7 rev 4: one count). A revoked constituent does NOT kill the
		// root outright — its signature simply stops counting.
		if ge, ok := current.Bytes("grantee"); ok && keyRevokedFor(localPeer, store, ge, current) {
			return true
		}
		if gr, ok := current.Bytes("granter"); ok {
			if keyRevokedFor(localPeer, store, gr, current) {
				return true
			}
		} else if isMultisig(current) {
			if !multisigRootOK(localPeer, resolve, current, included, multisigLiveExcluded(localPeer, store, current)) {
				return true
			}
		}
		ph, ok := current.Bytes("parent")
		if !ok {
			return false
		}
		parent, ok := resolve(ph)
		if !ok {
			return true
		}
		current = parent
	}
}

// CASE_B_QUOTA_PER_REVOKER is S-7 rev 4's declared per-revoker quota (post-0.8.3.25
// proposal, "How case (b) is carried"): case-(b) markers AND withdrawals, counted per
// author across both kinds; past it a case-(b) revoke is 429 rate_limited and writes
// nothing. One holder of a delegable capability can mint links offline without limit,
// and every marker it writes is otherwise permanent.
const CASE_B_QUOTA_PER_REVOKER = 1024

// isCaseBRevoke: a `revoke` at the capability handler whose `capability` IS the
// revoke target (params.token). S-7 rev 4: that request is decided by the case-(b)
// predicate (granterMayRevoke) INSTEAD of normal capability verification when the
// predicate holds; when it does not, it is case (a) (runChain routes it), as is a
// revoke presenting any other capability.
func isCaseBRevoke(exec Entity, handlerRel string) bool {
	if op, _ := exec.Text("operation"); op != "revoke" || handlerRel != "system/capability" {
		return false
	}
	capH, ok := exec.Bytes("capability")
	if !ok {
		return false
	}
	params, _ := paramsEntity(exec)
	tokenH, ok := params.Bytes("token")
	return ok && bytesEqual(capH, tokenH)
}

// granterMayRevoke is S-7 rev 4's case-(b) predicate (§6.2 "Who may revoke" (b)): the
// target's chain verifies to this peer BY SIGNATURE AND ROOT ONLY — no expiry, no
// revocation, no withdrawals (revoking a dead link is harmless; a marker is never
// overwritten) — and the request's author is the `granter` of a SINGLE-granter link at
// or above the target.
//
// A multi-granter root target: the author must be in `signers` AND carry a verifying
// signature on the root; that revoke is a WITHDRAWAL of the author's own signature.
// OUR READING (routed upstream): a constituent is a granter only for withdrawing its
// own signature from that root — it is NOT "a granter of a link above" any descendant
// of a group root, so its case-(b) revoke of a link below one is refused.
//
// BEFORE (rev 3, until 2026-10-07): this ran as a FALLBACK after check_permission
// denied a request carrying some other capability that had passed verify_request; a
// request carrying the target itself was verified as an ordinary capability (so its
// grantee was the only one who could present it) and the granter could not.
func granterMayRevoke(localPeer string, store *Store, exec Entity, included Included) bool {
	author, ok := exec.Bytes("author")
	if !ok {
		return false
	}
	params, _ := paramsEntity(exec)
	tokenH, ok := params.Bytes("token")
	if !ok {
		return false
	}
	resolve := capResolve(included, store)
	target, ok := resolve(tokenH)
	if !ok {
		return false
	}
	// A multi-granter root target: a constituent WITHDRAWS its own signature (rev 5/6),
	// accepted before threshold too, when the local peer holds the root's group.
	// BEFORE (rev 4): the root had to pass threshold here, so no withdrawal could be
	// made during the approval window, and `audience` was not read.
	if isMultisig(target) {
		ok, _ := withdrawalDecision(localPeer, store, target, author, included)
		return ok
	}
	if !chainVerifiesBySignatureAndRoot(localPeer, store, target, included) {
		return false
	}
	chain, ok := collectChain(target, resolve)
	if !ok {
		return false
	}
	for _, link := range chain {
		if g, ok := link.Bytes("granter"); ok && bytesEqual(g, author) {
			return true
		}
	}
	return false
}

// constituentSigned: signer is in root's `signers` and has a verifying signature on it.
func constituentSigned(resolve resolveFn, root Entity, signer []byte, included Included) bool {
	gv, _ := root.Field("granter")
	sv, ok := MapField(gv, "signers")
	if !ok || sv.Kind != cbor.KindArray {
		return false
	}
	for _, e := range sv.Array {
		if e.Kind != cbor.KindBytes || !bytesEqual(e.Bytes, signer) {
			continue
		}
		s, ok := resolve(signer)
		if !ok {
			return false
		}
		sgn, ok := findSignatureBy(root.Hash, signer, included)
		return ok && VerifySignature(sgn, s)
	}
	return false
}

// chainVerifiesBySignatureAndRoot is the structural half of verifyCapabilityChain that
// case (b) asks (S-7 rev 4): every link's signature verifies against its granter, the
// links chain (parent.grantee == child.granter), and the root is this peer's — a
// single granter whose peer_id is local, or a multi-granter root passing M3/M4/M6 with
// withdrawals NOT consulted. Not asked: temporal validity, revocation, attenuation,
// caveats, grantee resolution.
func chainVerifiesBySignatureAndRoot(localPeer string, store *Store, cap Entity, included Included) bool {
	resolve := capResolve(included, store)
	chain, ok := collectChain(cap, resolve)
	if !ok {
		return false
	}
	root := chain[len(chain)-1]
	if isMultisig(root) {
		if !multisigRootOK(localPeer, resolve, root, included, nil) {
			return false
		}
	} else {
		gh, ok := root.Bytes("granter")
		if !ok {
			return false
		}
		g, ok := resolve(gh)
		if !ok {
			return false
		}
		if pid, ok := peerIDOf(g); !ok || pid != localPeer {
			return false
		}
	}
	for i, current := range chain {
		if gh, ok := current.Bytes("granter"); ok {
			sgn, sok := findSignature(current.Hash, included)
			granter, gok := resolve(gh)
			if !sok || !gok {
				return false
			}
			signer, sigok := sgn.Bytes("signer")
			if !sigok || !bytesEqual(signer, gh) || !VerifySignature(sgn, granter) {
				return false
			}
		} else if !isMultisig(current) || i != len(chain)-1 {
			return false // a multi-granter is root-only (M3)
		}
		if i < len(chain)-1 {
			pg, pok := chain[i+1].Bytes("grantee")
			cg, cok := current.Bytes("granter")
			if !pok || !cok || !bytesEqual(pg, cg) {
				return false
			}
		}
	}
	return true
}

func revocationMarkerExists(localPeer string, store *Store, h []byte) bool {
	_, ok := store.GetAt(revocationMarkerPath(localPeer, h))
	return ok
}

func revocationMarkerPath(localPeer string, h []byte) string {
	return "/" + localPeer + "/system/capability/revocations/" + hexOf(h)
}

// withdrawalPath is S-7 rev 4's withdrawal of signer's signature from a multi-granter
// root: system/capability/withdrawals/{hex(root)}/{hex(signer's system/peer)}, the
// same hex convention as revocationMarkerPath.
func withdrawalPath(localPeer string, root, signer []byte) string {
	return "/" + localPeer + "/system/capability/withdrawals/" + hexOf(root) + "/" + hexOf(signer)
}

func withdrawalExists(localPeer string, store *Store, root, signer []byte) bool {
	_, ok := store.GetAt(withdrawalPath(localPeer, root, signer))
	return ok
}

// inGrowOnlySubtree reports whether a canonical path lies under one of this peer's
// grow-only sets (S-7): the revocation markers (rev 3) and the multi-granter
// withdrawals (rev 4). Only `revoke` writes there; every other write path refuses.
// Segment-bounded: `…/withdrawalsX` is not inside.
//
// S-9 (rev 4) adds system/peer/revocations/: a bound peer revocation is never
// overwritten or unbound, by any caller or write path. (A NEW one may be bound by a
// capability-authorized tree:put, which treeHandler.put routes before this test.)
func inGrowOnlySubtree(localPeer, path string) bool {
	for _, sub := range []string{"system/capability/revocations", "system/capability/withdrawals", "system/peer/revocations"} {
		prefix := "/" + localPeer + "/" + sub + "/"
		if path == prefix[:len(prefix)-1] || startsWith(prefix, path) {
			return true
		}
	}
	return false
}

// inRevocationSubtree is inGrowOnlySubtree (kept for the rev-3 tests).
func inRevocationSubtree(localPeer, path string) bool { return inGrowOnlySubtree(localPeer, path) }

// ── §5.2 verify-request (3-way verdict + carve-outs) ────────────────────────

// verifyRequest returns the §5.2 verdict over the request envelope.
//
// caseB (S-7 rev 4): the request is a revoke carrying its target as `capability`
// (isCaseBRevoke); the chain step is then granterMayRevoke instead of the ordinary
// chain verification, and every failure of it is 403 capability_denied. The
// target is resolved from included or the content store, as the chain is.
func verifyRequest(localPeer string, store *Store, env Envelope, caseB bool) Verdict {
	exec := env.Root
	included := env.Included
	sgn, ok := findSignature(exec.Hash, included)
	if !ok {
		return VerdictAuthnFail
	}
	authorH, ok := exec.Bytes("author")
	if !ok {
		return VerdictAuthnFail
	}
	signer, ok := sgn.Bytes("signer")
	if !ok || !bytesEqual(signer, authorH) {
		return VerdictAuthnFail
	}
	author, ok := included.Get(authorH)
	if !ok {
		return VerdictAuthnFail
	}
	if !VerifySignature(sgn, author) {
		return VerdictAuthnFail
	}
	capH, ok := exec.Bytes("capability")
	if !ok {
		return VerdictAuthzDeny
	}
	if caseB {
		// §4.10(b)'s structural bound still answers first (400 chain_depth_exceeded):
		// it is a property of the chain, not of the predicate run over it.
		if t, ok := capResolve(included, store)(capH); ok && chainExceedsDepth(store, t, included) {
			return VerdictChainTooDeep
		}
		if granterMayRevoke(localPeer, store, exec, included) {
			// Case (b) checks no expiry and no revocation of the target's chain, but a
			// request authored by a revoked key is refused like any other (S-9).
			if authorRevoked(localPeer, store, exec) {
				return VerdictPeerRevoked
			}
			return VerdictAllow
		}
		return VerdictAuthzDeny
	}
	cap, ok := included.Get(capH)
	if !ok {
		return VerdictAuthzDeny
	}
	// §4.10(b): structural over-depth -> 400 chain_depth_exceeded, BEFORE the
	// per-link authz walk.
	if chainExceedsDepth(store, cap, included) {
		return VerdictChainTooDeep
	}
	// S-5's pinned order: chain, scope and expiry (403) → revocation of every link and
	// key (403). Scope is check_permission, which the dispatcher runs on every deferred
	// verdict below before answering it.
	switch v := verifyCapabilityChain(localPeer, store, cap, included); v {
	case VerdictAuthzDeny:
		return VerdictAuthzDeny
	case VerdictUnresolvableGrantee:
		return VerdictUnresolvableGrantee
	case VerdictAllow, VerdictExpired, VerdictNotYetValid:
		grantee, ok := cap.Bytes("grantee")
		if !ok || !bytesEqual(grantee, authorH) {
			return VerdictAuthzDeny
		}
		if v != VerdictAllow {
			return v // capability_expired / capability_not_yet_valid
		}
		if authorRevoked(localPeer, store, exec) {
			return VerdictPeerRevoked
		}
		if isRevoked(localPeer, store, cap, included) {
			return VerdictRevoked // L-18: capability_revoked (was capability_denied)
		}
		return VerdictAllow
	default:
		return VerdictAuthzDeny
	}
}

// nowMillis returns the current Unix time in milliseconds.
func nowMillis() uint64 { return uint64(time.Now().UnixMilli()) }

// ── §5.2 effective targets and §6.3 check_path_permission ───────────────────

// effectiveTargets derives §5.2's effective target list (0.8.2.20): the caller's
// own `resource.exclude` removes entries from the request BEFORE anything else
// looks at it.
//
// The survivors are returned in the caller's OWN SPELLING, not canonicalized —
// 0.8.2.21 is explicit that `effective_targets` yields raw survivors, and the
// distinction is load-bearing here because the value flows on to `store.GetAt`,
// which canonicalizes for itself.
//
// The second return says whether a `resource` was present at all. An ABSENT
// resource and a resource whose every target was excluded are different inputs
// to §3.3 — the first is "no resource", the second is an empty effective list —
// and for a resource-OPTIONAL operation 0.8.2.24 (N7) makes them DIFFERENT
// REQUESTS with different answers, not merely different inputs to one.
//
// THE PAIR IS THE NON-LOSSY PROJECTION §3.3 REQUIRES [MUST] (0.8.2.25, N11):
// "where an implementation projects resource.targets onto the effective set
// ahead of the handler, that projection MUST NOT be lossy about its own
// emptiness — narrow when narrowing leaves something, and retain the raw pair
// when narrowing would empty it." A function returning only a list cannot
// satisfy that: collapsing `[qA] exclude [qA]` to `[]` deletes the two-empties
// discriminator before any handler can read it, and the handler's refusal arm
// becomes dead code that only a WIRE drive can detect. Returning the flag
// beside the survivors keeps the discriminator by construction.
//
// "Every seam that narrows is exempted alike, inbound-wire and in-process
// sub-dispatch, or one request receives two different answers according to which
// door it arrived through." This peer has exactly ONE narrowing seam — this
// function, called by the handler — and §6.5's dispatch chain does not project:
// `runChain` passes `exec` through untouched and `checkPermission` reads
// `resource` for itself. So there is no second door to keep in step, and adding
// a projection at dispatch would create one.
func effectiveTargets(localPeer string, exec Entity) ([]string, bool) {
	r, ok := exec.Field("resource")
	if !ok || r.Kind != cbor.KindMap {
		return nil, false
	}
	targetsV, ok := MapField(r, "targets")
	if !ok {
		return nil, false
	}
	targets := textElems(targetsV)
	exclV, _ := MapField(r, "exclude")
	callerExcl := textElems(exclV)
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		ct := canon(localPeer, t)
		dropped := false
		for _, x := range callerExcl {
			// The caller-exclude arm is fail-OPEN on an unmatchable pattern
			// (§5.4's table rules it separately from the grant arm): canon
			// answers neverMatch and matchesPattern then answers false, so the
			// target simply survives. That asymmetry is 0.8.2.21's whole point
			// and it is inherited here rather than restated.
			if matchesPattern(ct, canon(localPeer, x)) {
				dropped = true
				break
			}
		}
		if !dropped {
			out = append(out, t)
		}
	}
	return out, true
}

// checkPathPermission is §6.3's handler-level path check.
//
// IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the enforcement wherever
// the subject is derived after dispatch, and the dispatch-level check can be
// made VACUOUS by caller-controlled input: a caller who excludes the one target
// its capability does not cover removes that target from `check_permission`'s
// view entirely, and a handler that then acts on it has authorized nothing.
//
// THREE DIMENSIONS, NOT FOUR. `peers` is not consulted here — the path is local
// by construction at this point (§1.4's inbound rule refuses a foreign namespace
// at §6.5 step 3, before any handler runs), and §6.3's signature names only
// handlers, operations and resources.
//
// THE FRAME IS `local_peer_id`, NOT THE GRANTER, AND THAT IS THE SPEC'S OWN
// SIGNATURE RATHER THAN A CHOICE. §6.3's block reads
// `matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id)`
// — there is no granter parameter to pass. The first cut of this function
// threaded the per-link granter frame in by analogy with §5.5a and was wrong:
// §5.5a governs chain ATTENUATION, where the subject is a pattern being
// compared against a parent's pattern; this call site compares a CONCRETE local
// path the handler is about to touch. The sibling `python` peer had it right
// and said so at the definition, which is what caught it.
//
// There is no caller-exclude set at this call site: the subject is a single
// concrete path, and the caller's exclusions have already been applied in
// deriving it. Every grant exclude covering the subject therefore denies —
// which `matchesScope` already implements, including 0.8.2.21's sentinel rule,
// so this function is three calls to it and nothing else.
//
// An empty `resources.include` is a legal grant shape (§5.2: handlers that touch
// no tree paths) and DENIES every path here, which is what that note says it
// should — `covered` over an empty include list is false.
func checkPathPermission(localPeer, operation, path string, token Entity, handlerPattern string) bool {
	// §6.3 (0.8.3.17): an authority that is null or not decodable as a capability
	// DENIES. A non-capability entity that happens to carry a covering `grants` array
	// is not authority. The type is the test; the field alone is not.
	if token.Type != "system/capability/token" {
		return false
	}
	// canonicalize is total and may answer NEVER_MATCH, which matches no grant
	// (§5.4) — so a malformed path falls through to DENY rather than being
	// matched against anything.
	cp := canon(localPeer, path)
	for _, g := range grantsOfToken(token) {
		// §6.3 (0.8.3.24): grant_readable before any dimension — listings inherit it.
		// BEFORE (until 2026-10-05): no readability test here, so a grant with an
		// unreadable `peers` or a non-map `constraints` made a path listable.
		if !grantReadable(g) {
			continue
		}
		// S-13 rev 4: at L2 the target handler is the tree handler, a built-in that
		// declares no constraint keys — an entry carrying any is unreadable here.
		if !constraintsDeclared(g, nil) {
			continue
		}
		if !matchesScope(localPeer, handlerPattern, g.handlers, kindPath) {
			continue
		}
		if !matchesScope(localPeer, operation, g.operations, kindID) {
			continue
		}
		if !matchesScope(localPeer, cp, g.resources, kindPath) {
			continue
		}
		return true
	}
	return false
}

// ── §1.4 PD-2: outbound sub-dispatch authorization ──────────────────────────

// checkOutboundSubDispatch is §1.4's PD-2 gate: `check_permission` run before a
// locally-originated sub-dispatch LEAVES the peer, with all four dimensions
// applied.
//
// ONE GATE AND ONE EXEMPTION, in §1.4's own words:
//
//   - The EXECUTING HANDLER'S GRANT decides all four dimensions (§6.8),
//     evaluated in the LOCAL frame. Dimension 1's pattern is the target uri's
//     PEER-RELATIVE path.
//   - A valid capability MINTED BY THE TARGET PEER naming this peer as `grantee`
//     relaxes Dimension 4 (`peers`) AND ONLY DIMENSION 4, to the peers that
//     capability covers. It is evaluated in the TARGET's frame.
//
// "The target answers WHERE; the handler's grant answers WHAT." A credential is
// NOT a grant: with no handler grant there is nothing to supply Dimensions 1-3,
// so the sub-dispatch is refused however good the credential is. That is the
// COMPOSE, and the BYPASS it is distinguished from is a peer that treats the
// credential as a standalone authorizer and steers past its own grant — §6.8's
// confused-deputy substitution. Both obvious vectors agree under either reading
// (sources agree -> allow, no source -> refuse), so the only input that separates
// them is a VALID credential presented to a handler whose own grant does NOT
// cover the request, which MUST refuse.
//
// A credential failing any verification clause relaxes NOTHING and the handler
// grant gates unrelaxed — it does not turn the verdict into an error.
//
// `targetPeer` is supplied by the caller rather than derived here: on the §6.11
// reentry seam the uri is PEER-RELATIVE and the destination is the connection's
// remote, so `extract_peer(uri, local)` would answer the LOCAL peer and
// Dimension 4 would pass vacuously on the default `{include: [local]}` — the
// exemption would then never be exercised and a bypass would read as a compose.
// The peer this dispatch is addressed to is what Dimension 4 is about.
//
// hasCred=false is the ambient arm: Dimension 4 is decided by the handler's
// grant alone.
func checkOutboundSubDispatch(
	localPeer, targetPeer, handlerPattern, operation string,
	store *Store,
	handlerGrant Entity,
	resource cbor.Value,
	cred Entity,
	hasCred bool,
	included Included,
) bool {
	// Computed FIRST and consulted LAST, so that no credential can stand in for
	// Dimensions 1-3.
	var relaxTo *scope
	if hasCred {
		if s, ok := targetMintedPeersRelaxation(localPeer, targetPeer, store, cred, included); ok {
			relaxTo = s
		}
	}

	for _, g := range grantsOfToken(handlerGrant) {
		if !grantReadable(g) { // §3.6 rule 2, up front (Q-R R6)
			continue
		}
		if !matchesScope(localPeer, handlerPattern, g.handlers, kindPath) {
			continue
		}
		if !matchesScope(localPeer, operation, g.operations, kindID) {
			continue
		}
		if !checkResourceScope(localPeer, localPeer, resource, g.resources) {
			continue
		}
		// Dimension 4. §5.2's default for an absent `peers` scope is
		// {include: [local_peer_id]}, so a foreign target fails unless this grant
		// names it or a target-minted credential relaxes it.
		peers := scope{incl: []string{localPeer}}
		if g.peers != nil {
			peers = *g.peers
		}
		// Every `peers` matcher runs the same three §5.2 steps (0.8.3.21) — the
		// grant's own scope and the credential's relaxation alike. A null
		// relaxation relaxes nothing; an unreadable one relaxes nothing either.
		if peersMatch(localPeer, targetPeer, peers) {
			return true
		}
		if relaxTo != nil && peersMatch(localPeer, targetPeer, *relaxTo) {
			return true
		}
	}
	return false
}

// targetMintedPeersRelaxation verifies a presented reentry credential against
// §1.4's clauses and, where they all hold, answers the `peers` scope Dimension 4
// relaxes to.
//
// Every clause is required and failing any relaxes nothing:
//   - the chain ROOT `granter` resolves to the TARGET peer, and is NOT a
//     multi-signature root — a K-of-N root is a GROUP's authority and never
//     relaxes Dimension 4 (verifyCapabilityChainRootedAt refuses the quorum arm
//     in a foreign frame, which is where that rule lands);
//   - the LEAF `grantee` is the local peer;
//   - valid (per-link signatures, temporal, attenuation, caveats) and not
//     revoked.
func targetMintedPeersRelaxation(localPeer, targetPeer string, store *Store, cred Entity, included Included) (*scope, bool) {
	if targetPeer == localPeer {
		// Nothing to relax — the default already covers this peer. Treating a
		// self-targeted credential as a relaxation would make the exemption
		// reachable with no foreign mint at all.
		return nil, false
	}
	if verifyCapabilityChainRootedAt(localPeer, targetPeer, store, cred, included) != VerdictAllow {
		return nil, false
	}
	if isRevoked(localPeer, store, cred, included) {
		return nil, false
	}
	geh, ok := cred.Bytes("grantee")
	if !ok {
		return nil, false
	}
	resolve := capResolve(included, store)
	ge, ok := resolve(geh)
	if !ok {
		return nil, false
	}
	if pid, pidOK := peerIDOf(ge); !pidOK || pid != localPeer {
		return nil, false
	}
	// The credential's own `peers` scope is what Dimension 4 relaxes TO. Absent
	// means the granter — the target peer — which is the ordinary reentry shape:
	// "you may dispatch back to me."
	//
	// Readability is a precondition (§3.6, 0.8.3.24): an unreadable credential grant
	// relaxes nothing — it is skipped before its `peers` is read. BEFORE (until
	// 2026-10-05): the FIRST grant was taken whatever its readability, so a grant with
	// `constraints: 7` relaxed Dimension 4 to its readable `peers` (an unreadable
	// `peers` was already refused, by peersMatch's own readability step).
	for _, g := range grantsOfToken(cred) {
		if !grantReadable(g) {
			continue
		}
		if g.peers != nil {
			return g.peers, true
		}
		s := scope{incl: []string{targetPeer}}
		return &s, true
	}
	return nil, false
}

// grantPathFor is the store key of a handler's OWN grant (§6.8:
// `system/capability/grants/{pattern}`), tolerant of the pattern arriving in
// either form.
//
// §6.6's tree walk answers an ABSOLUTE pattern (`/{local}/system/tree`) because
// store keys are absolute, while the grant path is built from the PEER-RELATIVE
// pattern. The two are one segment apart and concatenating the wrong one yields a
// doubled peer segment whose lookup misses — which fails closed as "no handler
// grant" and is indistinguishable, at the wire, from a genuine authority refusal.
func grantPathFor(localPeer, pattern string) string {
	prefix := "/" + localPeer + "/"
	if startsWith(prefix, pattern) {
		pattern = pattern[len(prefix):]
	}
	return "/" + localPeer + "/system/capability/grants/" + pattern
}

// peerRelativeOf strips the §1.4 scheme and leading peer segment from a URI,
// answering the PEER-RELATIVE path.
//
// §1.4 admits three spellings of one address — `system/tree`,
// `/{peer}/system/tree` and `entity://{peer}/system/tree` — and §1.4's PD-2 block
// requires Dimension 1's handler pattern to be the target uri's peer-relative
// path, because a grant names HANDLERS and a handler pattern never carries a peer
// segment. Matching a grant against the absolute or schemed form matches nothing,
// silently, which reads as an authority refusal.
//
// The first segment is dropped ONLY when it is a peer_id. A peer-relative
// `system/protocol/connect` must not lose `system` — the standing defect on
// `smalltalk` and `forth`, where an unconditional strip made every self-minted
// grant unusable.
func peerRelativeOf(localPeer, uri string) string {
	p := normalizeURI(uri)
	if !startsWith("/", p) {
		return p
	}
	segs := splitSlash(p) // leading "" from the absolute form
	if len(segs) >= 3 && segs[0] == "" && isPeerID(segs[1]) {
		return joinSlash(segs[2:])
	}
	if len(segs) >= 2 && segs[0] == "" {
		return joinSlash(segs[1:])
	}
	return p
}
