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
	"strings"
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
	// The three below are DEFERRED 403s (post-0.8.3.25 rev 5/6, S-5's pinned
	// verify_request order: chain, scope and expiry → revocation of every link).
	// verifyRequest returns them only once the chain verified structurally; the
	// dispatcher still runs check_permission (scope) first, and a scope failure answers
	// capability_denied in their place.
	//
	// VerdictExpired — S-6/S-8: a link is expired (-> 403 capability_expired).
	VerdictExpired
	// VerdictNotYetValid — S-6/S-8: a link is not yet valid (-> 403
	// capability_not_yet_valid).
	VerdictNotYetValid
	// VerdictRevoked — S-7 (L-18): a marker on a link, or a link that does not resolve
	// (-> 403 capability_revoked). (Revision 12 withdrew S-9: no key is revoked, so
	// VerdictPeerRevoked and its 403 peer_revoked are deleted.)
	VerdictRevoked
	// VerdictNoIssuanceRecord — §5.2 step 4b (0.8.3.34): a root this peer signed whose
	// issuance record it does not hold (-> 403 capability_denied). DEFERRED like the three
	// above and emitted after them: its own step after revocation, so no earlier step's
	// code depends on whether a record is held.
	// BEFORE (2026-11-19 → 11-26, -K DRAFT 2): VerdictRevokedInChain — the record was read
	// inside root trust (the chain step) and answered at once, capability_revoked when a
	// link carried a marker, else capability_denied, ahead of scope and validity.
	VerdictNoIssuanceRecord
	// VerdictUnsupportedFormat — -41-B G4: an address the chain step resolves (the
	// capability, the leaf grantee, a parent, a granter, an interior grantee, a listed
	// multi-granter signer) is under a hash format this peer does not run (-> 400
	// unsupported_content_hash_format, named). At the chain step: after the deadline.
	VerdictUnsupportedFormat
	// VerdictAuthorUnsupportedFormat — -41-B G4 at the signature step: the `author` is
	// under a format this peer does not run (-> the same 400, before the deadline).
	VerdictAuthorUnsupportedFormat
	// VerdictAuthorUnsupportedKeyType — core -L (0.8.4.14, §1.5 *Where this binds*, §5.2
	// step 2): the `author` resolves and its `key_type` is a string this peer does not
	// verify (§7.3) -> 400 unsupported_key_type, at the signature step, before the
	// deadline; never 401.
	VerdictAuthorUnsupportedKeyType
	// VerdictUnsupportedKeyType — core -L (§5.2 step 3 item 4, §5.5): a single-sig
	// `granter` below the root resolves and its `key_type` is a string this peer does not
	// verify -> 400 unsupported_key_type, named, at that link (the chain step). The root
	// is the exception: root trust (peer_id_of null) denies it first, 403.
	VerdictUnsupportedKeyType
)

// verifiesKeyType is §5.2's / §5.5's `verifies_key_type` (core -L, 0.8.4.14): the
// identity's `key_type` is one this peer verifies (§7.3) — Ed25519 alone. ok is false
// when `key_type` is not a text string at all (absent included): such an entity names no
// key_type, and the site keeps its earlier answer for it (401 at the author, 403 at a
// granter) — §1.5 binds the 400 to "a key_type string" (SPEC-AMBIGUITY-LOG A-GO-0815-1).
// A Reserved or unlisted string ("ed448", "secp256k1", "x") is not verified: verified
// false, ok true.
func verifiesKeyType(identity Entity) (verified, ok bool) {
	kt, isText := identity.Text("key_type")
	if !isText {
		return false, false
	}
	return kt == "ed25519", true
}

// ── S-8: one validity predicate, on the verifier's clock ─────────────────────

// VALIDITY_SKEW_MS is S, this peer's declared skew (S-5/S-8: RECOMMENDED 30 s).
const VALIDITY_SKEW_MS uint64 = 30_000

// S_MAX_MS is the protocol constant S_MAX (S-5): S ≤ S_MAX.
const S_MAX_MS uint64 = 300_000

// A compile-time assertion that S ≤ S_MAX: a negative constant does not convert to uint64.
const _ = uint64(S_MAX_MS - VALIDITY_SKEW_MS)

// DISCARD_RECORD_MS is R, S-5's discard record, held CONSTANT at its first value — the
// build time of this revision (2026-10-08T00:00:00Z). R rises only when state is
// discarded; M1 discards nothing (no marker, record or floor is ever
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
	// D-15 (post-0.8.3.29 DRAFT 2, F161): the first step is normalize (§1.4), so
	// `entity://{p}/x` is `/{p}/x` and the scheme's `//` is never a segment. normalize
	// is the identity on every input not starting with `entity://`, so dispatch_path's
	// own call is unchanged. BEFORE (2026-10-20): `entity://{p}/x` fell to the
	// peer-relative arm and became `/{local}/entity://{p}/x`.
	path = normalizeURI(path)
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

// pathRulesHold is §5.4's path_rules_hold (post-0.8.3.29 DRAFT 2 D-16, F163): §1.4's
// path rules, the one site. A path MUST NOT contain a control character — U+0000 to
// U+001F, or U+007F — and MUST NOT contain an empty segment (consecutive `/`). Called
// by validAbsolutePath (dispatch's address gate), by pathFlexOK (the tree handler's
// target, i.e. a tree write) and by §6.5's resource admission on each normalized
// entry. Each of those code points is one byte in UTF-8 and no byte below 0x80
// appears inside a multi-byte sequence, so a byte scan is exact; C1 (U+0080–U+009F,
// e.g. U+0085) and SPACE are not in the set and pass.
// BEFORE (2026-10-20): only NUL was refused, and only in pathFlexOK; `a\x01b` and
// `a\x7fb` were stored 200, and dispatch's validate_absolute_path tested neither rule.
func pathRulesHold(path string) bool {
	for i := 0; i < len(path); i++ {
		if c := path[i]; c <= 0x1F || c == 0x7F {
			return false
		}
		if path[i] == '/' && i+1 < len(path) && path[i+1] == '/' {
			return false
		}
	}
	return true
}

// validAbsolutePath is §5.4's validate_absolute_path in full: absolute, a first
// segment that is_peer_id, and (0.8.3.21, narrowed by P-3) not a second spelling of a
// key_type whose canonical form §1.5 declares. NEVER_MATCH fails it by construction ("never-match" is not a peer_id).
func validAbsolutePath(path string) bool {
	if !pathRulesHold(path) { // D-16: §1.4's path rules first (post-0.8.3.29 DRAFT 2)
		return false
	}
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

// dispatchPath is §1.4's dispatch_path: normalize, canonicalize, then CONSUME
// validate_absolute_path's verdict. The one parser the dispatch chain uses — the wire
// address gate and extractPeer both go through it. false = 400 invalid_path.
func dispatchPath(localPeer, uri string) (string, bool) {
	c, _ := canonicalize(localPeer, normalizeURI(uri))
	if !validAbsolutePath(c) {
		return "", false
	}
	return c, true
}

// noPeer is §5.2's NO_PEER (post-0.8.3.30 D DRAFT 2 item 1): what extractPeer answers
// for a uri dispatch_path refuses. It is NOT a peer-id ('<' is outside Base58, so
// isPeerID and isCanonicalPeerID both refuse it), so §3.6's "a comparand that is not
// a peer-id satisfies no grant" denies it at every peers matcher (peersMatch), `*`
// included.
const noPeer = "<no-peer>"

// extractPeer is §5.2's extract_peer as D DRAFT 2 item 1 replaces it: the first
// segment of dispatch_path(uri), or noPeer when dispatch_path refuses. A peer-relative
// uri targets the local peer because canonicalization qualifies it; a refused uri
// targets NO peer and is never read as local.
// BEFORE (until 2026-11-01, F195): `firstSegment(normalizeURI(uri))`, and LOCAL for any
// first segment that is not a peer_id — so `entity://X/system/tree` with X not a
// peer_id was read as a local target, passed the default `peers` scope, and at
// dispatch-outbound was then rewritten to the caller's peer.
func extractPeer(localPeer, uri string) string {
	canonical, ok := dispatchPath(localPeer, uri)
	if !ok {
		return noPeer
	}
	return firstSegment(canonical)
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
	// NO up-front tests on `targets` or on the grant excludes (2026-10-24, PT CRS12/13):
	// §5.2 loops over effective_targets and answers true when there is nothing to
	// check, and its NEVER_MATCH grant-exclude refusal lives INSIDE the loop, in both
	// arms — so an empty effective set is admitted even under an unmatchable grant
	// exclude. BEFORE (2026-10-24): `len(targets) == 0` returned false, and an
	// unmatchable grant exclude was refused before the loop (excludeIsUnmatchable),
	// so an all-caller-excluded request was refused where the pseudocode admits it.
	//
	// The `s` here is always the RESOURCES dimension, which §5.2 fixes as path-scope,
	// so the in-loop NEVER_MATCH tests are unguarded by a type test on purpose
	// (0.8.2.24) — unlike matchesScope's.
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
	// The subject is effective_targets (§5.2), never a second inline derivation of it.
	// BEFORE (2026-10-20, K-33 follow-up): this loop skipped caller-excluded targets
	// itself, so F156's narrowed-to-empty arm reached the handler and not this check.
	for _, tgt := range effectiveSurvivors(localPeer, targets, callerExcl) {
		ct := canon(localPeer, tgt)
		switch {
		case !isPatternPath(ct) && !validAbsolutePath(ct):
			// §5.2 check_resource_scope: "Validate concrete path targets at the protocol
			// boundary … if validate_absolute_path(ct) is error: return false" — the
			// first-segment test lives HERE, in scope, not at admission (F164,
			// post-0.8.3.29 DRAFT 2: "a concrete entry whose first segment is not a
			// peer-id is admitted and is answered by scope"), so `/not-a-peer-id/x` is
			// 403 capability_denied even under a `/*/*` grant.
			// BEFORE (2026-10-20): no such test; the target passed scope under `/*/*`
			// and the tree handler's own path guard answered 400 invalid_path.
			return false
		case !coveredGrant(s.incl, ct):
			return false
		case isPatternPath(ct):
			// §5.2's pattern arm: every grant exclude overlapping the pattern must be
			// covered by a caller exclude, or the effective target includes paths the
			// grant forbids. BEFORE (2026-10-20, K-33 follow-up): no pattern arm — a
			// pattern target was judged on include coverage and a concrete-style
			// exclude match only.
			for _, ge := range s.excl {
				cge := canon(granterPeer, ge)
				if cge == neverMatch {
					return false
				}
				if !patternsOverlap(ct, cge) {
					continue
				}
				if !coveredLocal(callerExcl, cge) {
					return false
				}
			}
		default:
			// §5.2's concrete arm: an unmatchable grant exclude excludes everything
			// (0.8.2.21), tested BEFORE matches_pattern, which answers false on it.
			for _, ge := range s.excl {
				if canon(granterPeer, ge) == neverMatch {
					return false
				}
			}
			if coveredGrant(s.excl, ct) {
				return false
			}
		}
	}
	return true
}

// patternsOverlap is §5.2 patterns_overlap (0.8.3.36, -M): true if some concrete path
// could match both. The error direction is the contract — a wrong true over-refuses, a
// wrong false skips a grant exclude — so this MAY answer true more often than the spec's
// function and MUST NOT answer false more often.
//
//  1. A concrete operand: it overlaps a pattern exactly when the pattern matches it.
//  2. A `/*/` operand on either side: compare what follows each operand's first segment
//     (afterPeer), the step matchesPattern takes, so the two cannot disagree on `/*/`.
//  3. Otherwise: one fixed prefix contains the other.
//
// BEFORE (until 2026-11-26): step 3 only. `/*/secret` against `/{P}/secret` share no
// character prefix, so the exclude was skipped (the -M hole); and `/{P}/a` against
// `/{P}/a/*` overlapped although `/*` gives a subtree no bare-prefix self-match.
func patternsOverlap(a, b string) bool {
	if !isPatternPath(a) {
		return matchesPattern(a, b)
	}
	if !isPatternPath(b) {
		return matchesPattern(b, a)
	}
	if startsWith("/*/", a) || startsWith("/*/", b) {
		return patternsOverlap(afterPeer(a), afterPeer(b))
	}
	strip := func(p string) string {
		if p == "*" {
			return ""
		}
		return strings.TrimSuffix(p, "/*")
	}
	pa, pb := strip(a), strip(b)
	return strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa)
}

// afterPeer is §5.2's after_peer: p without its first segment ("/{seg}/rest" → "rest").
// "*" and "/*" (every path of every peer) give "*"; any other one-segment path, "".
func afterPeer(p string) string {
	if p == "*" || p == "/*" {
		return "*"
	}
	if len(p) < 1 {
		return ""
	}
	i := strings.IndexByte(p[1:], '/')
	if i < 0 {
		return ""
	}
	return p[i+2:]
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
	_, ok := checkPermissionMatch(localPeer, granterPeer, exec, token, handlerPattern, declaredKeys)
	return ok
}

// checkPermissionMatch is checkPermission answering WHICH entry allowed the request (-G
// G4, §5.2): the first entry of token's `grants`, in order, that passes every test of the
// loop. `grants` is an array inside the signed token, so that order — and the entry — is
// the same at every peer. Dispatch hands it to the handler (dispatchCtx.matched).
func checkPermissionMatch(localPeer, granterPeer string, exec Entity, token Entity, handlerPattern string, declaredKeys []string) (grantRec, bool) {
	operation, _ := exec.Text("operation")
	uri, _ := exec.Text("uri")
	targetPeer := extractPeer(localPeer, uri)
	resource, hasResource := exec.Field("resource")
	return grantsCoverMatch(localPeer, granterPeer, operation, handlerPattern, targetPeer,
		resource, hasResource && resource.Kind == cbor.KindMap, token, declaredKeys)
}

// grantsCover is the scope-matching inner loop §5.2 lets check_permission and
// check_grant_covers share ("Implementations MAY share the scope-matching inner loop
// between check_grant_covers and check_permission"): ONE grant of token must pass all
// four dimensions — handler, operation, peer, and (when a resource is present) resource,
// its patterns read in granterPeer's frame. Shared so the two cannot drift: the only
// difference between them is where the target tuple comes from.
func grantsCover(localPeer, granterPeer, operation, handlerPattern, targetPeer string, resource cbor.Value, hasResource bool, token Entity, declaredKeys []string) bool {
	_, ok := grantsCoverMatch(localPeer, granterPeer, operation, handlerPattern, targetPeer, resource, hasResource, token, declaredKeys)
	return ok
}

// grantsCoverMatch is grantsCover answering the entry that passed: the FIRST, in
// `grants` order (-G G4).
func grantsCoverMatch(localPeer, granterPeer, operation, handlerPattern, targetPeer string, resource cbor.Value, hasResource bool, token Entity, declaredKeys []string) (grantRec, bool) {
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
		if hasResource {
			if !checkResourceScope(localPeer, granterPeer, resource, g.resources) {
				continue
			}
		}
		return g, true
	}
	return grantRec{}, false
}

// checkGrantCovers is §5.2's check_grant_covers(handler_path, operation,
// resource_target, capability, local_peer_id) — exposed as §9's SHOULD asks, and the
// check §6.2 names for `revoke` and `configure` ("authorized on the path they write",
// 0.8.3.42). The target tuple is supplied directly rather than extracted from an
// EXECUTE: handlerPath is both the handler pattern matched against grant.handlers and
// the URI the target peer is extracted from. resource is nil for "unchecked".
//
//   - capability absent or not a capability → DENY (0.8.3.19): nothing upstream
//     guarantees one is present (hasCap carries the three-valued state's absence).
//   - frame_of(capability) through the request's view; null → DENY (0.8.3.32).
//   - constraints_declared against the handler handlerPath resolves to on THIS peer;
//     on another peer, or at no handler here, none is declared (§5.6, 0.8.3.42).
//
// BEFORE (until 2026-12-07): this peer had no check_grant_covers; revoke and configure
// built a synthetic probe EXECUTE and ran checkPermission on it. Byte-for-byte the same
// tuple, so no input separated the two — but the text names this function, and the
// synthetic EXECUTE is the shape §5.2 says the helper exists to avoid.
func (p *Peer) checkGrantCovers(handlerPath, operation string, resource *cbor.Value, capability Entity, hasCap bool, resolve resolveFn) bool {
	if !hasCap || capability.Type != "system/capability/token" {
		return false
	}
	targetPeer := extractPeer(p.localPeer, handlerPath)
	frame, ok := linkGranterPeer(resolve, p.localPeer, capability)
	if !ok || frame == "" {
		return false
	}
	var declared []string
	if targetPeer == p.localPeer {
		if path, ok := dispatchPath(p.localPeer, handlerPath); ok {
			if pattern, ok := p.resolveHandler(path); ok {
				declared = p.declaredConstraintKeys(pattern)
			}
		}
	}
	var rv cbor.Value
	if resource != nil {
		rv = *resource
	}
	return grantsCover(p.localPeer, frame, operation, handlerPath, targetPeer,
		rv, resource != nil && rv.Kind == cbor.KindMap, capability, declared)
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
	// Landed §5.6's nil-vs-finite rule stands (revision 14 withdraws revision 12's
	// acceptance arm): a link whose expires_at is later than its parent's is refused —
	// two fields, compared exactly, no clock — and a link with NO expires_at under a
	// parent that has one is refused as infinite ("is_attenuated MUST return false").
	// The refusal is the chain walk's: 403 capability_denied.
	// BEFORE (rev-5 fix-up 2026-10-08 until 2026-10-12): the no-expiry child was
	// accepted outside a max_delegation_ttl caveat.
	pe, pok := parent.Uint("expires_at")
	ce, cok := child.Uint("expires_at")
	if pok && !cok {
		return false
	}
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

// (parentExpiry and resolveToken are DELETED, 2026-10-12. parentExpiry dropped the
// parent's expiry term when the delegate parent did not resolve at mint — not a
// fail-open, since the chain is verified at every use, but a mint under authority the
// peer could not see. Landed §6.2 `delegate` now resolves the parent through the
// request's view and refuses one it cannot read; its expiry is read there.)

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
//
// asSender (0.8.3.39, -37-A, §1.4 + §5.7): at a sender presenting a target-minted
// credential, the `now + S` bound reads the sender's clock and is the target's, so
// child_ttl is the link's own `expires_at − created_at`, which its bytes fix. A link with
// no created_at (required by the token type) fixes nothing and is refused.
func checkDelegationCaveats(parent, child Entity, depth, F uint64, asSender bool) bool {
	// §5.7 (-K K1): "check_delegation_caveats says so before it reads any caveat" — an
	// unknown key, a non-map block, or a defined caveat of the wrong type on the PARENT
	// denies this child (and so every link delegated from the parent).
	if !delegationCaveatsReadable(parent) {
		return false
	}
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
		cr, crok := child.Uint("created_at")
		if asSender {
			if !crok {
				return false
			}
			from = cr
		} else if crok && cr < from {
			from = cr
		}
		if ex > from && ex-from > mt.Uint {
			return false
		}
	}
	return true
}

// mintCarry is what core 0.8.4.18 §5.7 `mint_caveats` returns (-N, with Am. 5): whether the
// chain denies, the least `max_delegation_ttl` in force (it clamps a lifetime and is never
// carried), and the `max_delegation_depth` a token minted under it carries (hasDepth false:
// no link carries one).
type mintCarry struct {
	denied   bool
	ttl      uint64
	hasTTL   bool
	depth    uint64
	hasDepth bool
}

// mintCaveats is core 0.8.4.18 §5.7 `mint_caveats` (§6.2 *Mints at a caller's request*
// rule 4): a mint at a caller's request is judged as a delegation from the presented leaf.
// The minted authority is read as the leaf's child — created at createdAt, expiring at the
// ttl bound alone — and link j of chain ([leaf, ..., root]) is its parent at depth j. A
// denial carries depth 0 and keeps the ttl (Am. 5): a caller that does not refuse (a
// handshake; a mint whose grants are empty) takes what it carries. Admitted, the carried
// depth is the least D_j - (j + 1), which no admitted link makes negative.
// OURS: where createdAt + ttl is not representable, the child's expires_at saturates at the
// largest uint rather than dropping out, so a huge max_delegation_ttl cannot deny through
// "no expires_at under a ttl caveat"; the mint's own term drops out (§5.6 rule 3), as
// addTTL does at each caller.
// PLANTS P-N-OFF0 (D_j - j) / P-N-OFF2 (D_j - (j + 2)) / P-N-DEN0 (a denial carries no
// depth): m1_n_test.go's TestMintCaveats rows red, counts in its header.
func mintCaveats(chain []Entity, f, createdAt uint64) mintCarry {
	caveat := func(link Entity, key string) (uint64, bool) {
		c, ok := link.Field("delegation_caveats")
		if !ok || c.Kind != cbor.KindMap {
			return 0, false
		}
		v, ok := MapField(c, key)
		if !ok || v.Kind != cbor.KindUint {
			return 0, false
		}
		return v.Uint, true
	}
	var out mintCarry
	for _, link := range chain {
		if t, ok := caveat(link, "max_delegation_ttl"); ok && (!out.hasTTL || t < out.ttl) {
			out.ttl, out.hasTTL = t, true
		}
	}
	pairs := []cbor.Pair{cbor.Entry("created_at", cbor.Uint(createdAt))}
	if out.hasTTL {
		e, ok := addTTL(createdAt, out.ttl)
		if !ok {
			e = ^uint64(0)
		}
		pairs = append(pairs, cbor.Entry("expires_at", cbor.Uint(e)))
	}
	child := mustEntity("system/capability/token", cbor.NewMap(pairs...))
	for j, link := range chain {
		if !checkDelegationCaveats(link, child, uint64(j), f, false) {
			out.denied, out.depth, out.hasDepth = true, 0, true
			return out
		}
	}
	for j, link := range chain {
		if d, ok := caveat(link, "max_delegation_depth"); ok {
			left := d - uint64(j+1) // admitted: j + 1 <= d
			if !out.hasDepth || left < out.depth {
				out.depth, out.hasDepth = left, true
			}
		}
	}
	return out
}

// ttlTerm is the carried ttl as an expiry term at createdAt (request step 4's fourth term,
// register's rule-4 clamp, the handshake's): absent with no ttl in force, and dropped where
// the sum is not representable (§5.6 rule 3).
func (c mintCarry) ttlTerm(createdAt uint64) struct {
	v  uint64
	ok bool
} {
	if !c.hasTTL {
		return term(0, false)
	}
	return term(addTTL(createdAt, c.ttl))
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

// (chainExceedsDepth, §4.10(b)'s depth pre-check, walked the request's view —
// `included` ∪ the content store — ahead of the leaf's grantee. It is gone (-41-B G7,
// -41-C G11): depth is one outcome of the ONE collection over what the request carries,
// collectCarriedChain, after the leaf's tests. BEFORE (until 2026-12-01): a caller's
// leaf naming any parent P answered 400 chain_depth_exceeded exactly when this peer's
// STORE held a chain 64 or more deep under P, and 403 otherwise — one bit about the
// store, from a name (G7-b).)

// ── -41-A Z1 / -41-B G4 / -41-C G9–G11: how a hash reads at an address site ──

// hashClass is what a `system/hash` at a site that resolves it is.
type hashClass int

const (
	hashOK         hashClass = iota
	hashMalformed            // does not decode: empty, a truncated varint, an empty digest — whatever its code
	hashUnrun                // decodes, under a format this peer does not run
	hashWrongWidth           // under a format this peer runs, a digest of the wrong length
)

// runsHashFormat: the formats this peer RUNS, the ones it can name content under on the
// wire. 0x00 alone — the receive boundary (hashForm) admits content under no other code
// (0x01 included: it answers 400 unsupported_content_hash_format there), so an address
// under any other code can never name something this peer holds.
func runsHashFormat(code uint64) bool { return code == entitycore.FormatECFv1SHA256 }

// classifyHash orders the tests as §4.11 and -41-C G9 do: malformed wins over the
// format, and the format precedes the width. (ZERO_HASH is a SITE's test, made before
// this one where the site names it: -41-A Z1.)
func classifyHash(h []byte) hashClass {
	code, n, err := entitycore.DecodeHashFormat(h)
	if err != nil || n >= len(h) {
		return hashMalformed
	}
	if !runsHashFormat(code) {
		return hashUnrun
	}
	if dl, _ := entitycore.HashDigestLen(code); len(h) != n+dl {
		return hashWrongWidth
	}
	return hashOK
}

// isZeroHashValue is -41-A Z1's ZERO_HASH: exactly the 33 bytes 0x00 ‖ 0x00×32. No other
// byte string is the zero hash — not h'', not h'00', not 0x00 ‖ 0x00×31, not an all-zero
// digest under another code. (isZeroHash, any run of zero bytes, stays only where a
// site's own rule predates Z1 and Z4 moves no rule there: delegate's parent, revoke's
// token.)
func isZeroHashValue(h []byte) bool { return len(h) == 33 && isZeroHash(h) }

// carriedResolve resolves from what the request CARRIES and from nowhere else (-41-B
// G7: §6.5 "a capability that is not carried and is named only by hash is not
// presented"; §6.8 "that the content store holds it admits it for no one").
func carriedResolve(included Included) resolveFn {
	return func(h []byte) (Entity, bool) { return included.Get(h) }
}

// collectCarriedChain is -41-B G7 / -41-C G11's one collection: from the leaf, over the
// request's `included` only, the first failing link from the leaf deciding — a `parent`
// that does not decode is unreachable (403); one under a format this peer does not run
// is 400 unsupported_content_hash_format (G4); past the depth bound (a root alone is
// depth 0; more than MaxChainDepth delegations) 400 chain_depth_exceeded; one the
// request does not carry is unreachable (403), whatever the store holds.
func collectCarriedChain(capability Entity, included Included) ([]Entity, Verdict) {
	chain := []Entity{capability}
	current := capability
	for depth := 1; ; depth++ {
		pv, present := current.Field("parent")
		if !present {
			return chain, VerdictAllow
		}
		if pv.Kind != cbor.KindBytes {
			return nil, VerdictAuthzDeny
		}
		switch classifyHash(pv.Bytes) {
		case hashUnrun:
			return nil, VerdictUnsupportedFormat
		case hashMalformed, hashWrongWidth:
			return nil, VerdictAuthzDeny
		}
		if depth > MaxChainDepth {
			return nil, VerdictChainTooDeep
		}
		parent, ok := included.Get(pv.Bytes)
		if !ok {
			return nil, VerdictAuthzDeny
		}
		chain = append(chain, parent)
		current = parent
	}
}

// chainHasUnrunAddress is -41-B G4 at the chain step: every address inside the
// collection that the walk resolves — each single-sig `granter`, each interior
// `grantee` (the leaf's was tested before collection), and EVERY entry of a
// multi-granter's `signers`, whatever count the threshold has reached (DRAFT 7: §5.5's
// M4 loop stops at threshold, so a test made only where a signer is looked up would
// answer one root two ways by the order of its list). A candidate signature's `signer`
// is only compared, never resolved, so it is not tested here (signatureVerifies ignores
// a candidate that does not match).
func chainHasUnrunAddress(chain []Entity) bool {
	unrun := func(v cbor.Value) bool { return v.Kind == cbor.KindBytes && classifyHash(v.Bytes) == hashUnrun }
	for i, link := range chain {
		g, _ := link.Field("granter")
		switch g.Kind {
		case cbor.KindBytes:
			if unrun(g) {
				return true
			}
		case cbor.KindMap:
			if sv, ok := MapField(g, "signers"); ok && sv.Kind == cbor.KindArray {
				for _, s := range sv.Array {
					if unrun(s) {
						return true
					}
				}
			}
		}
		if i > 0 {
			if ge, ok := link.Field("grantee"); ok && unrun(ge) {
				return true
			}
		}
	}
	return false
}

// isMultisig reports whether cap carries a §3.6 K-of-N quorum granter (a
// {signers, threshold} map) rather than a single granter hash.
func isMultisig(cap Entity) bool {
	v, ok := cap.Field("granter")
	return ok && v.Kind == cbor.KindMap
}

// msShape is a multi-granter root's quorum after the M3 checks.
type msShape struct {
	signers   [][]byte
	threshold uint64
}

// multisigShape checks a §3.6 multi-granter root's STRUCTURE — landed §5.5 M3: root-only,
// N ≥ 2, 2 ≤ threshold ≤ N, distinct signers. Nothing else in the granter map is read.
//
// BEFORE (revision 6 → revision 11, until 2026-10-11): a REQUIRED `audience`, a
// system/hash that was a member of `signers` and the local peer's system/peer, so a
// root was valid at one constituent only. Revision 12 withdraws it; landed §5.5 stands
// (M6, multisigRootOK).
func multisigShape(root Entity) (msShape, bool) {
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
	if !bytesEqual(s.Hash, signer) {
		return false
	}
	_, ok = signatureVerifies(root.Hash, signer, s, included) // F159: any verifying one
	return ok
}

// multisigCount is M4's count: DISTINCT signers (distinct by M3) with a signature in
// `included` that verifies — nothing else (revision 12: no "unrevoked key" term).
func multisigCount(resolve resolveFn, root Entity, sh msShape, included Included) uint64 {
	valid := uint64(0)
	for _, s := range sh.signers {
		if multisigSigned(resolve, root, s, included) {
			valid++
		}
	}
	return valid
}

// multisigLocalSigned is landed §5.5 M6: some entry of `signers` resolves to a
// system/peer whose derived peer_id is the local peer AND has a verifying signature
// over the root among the ones this request carries.
func multisigLocalSigned(localPeer string, resolve resolveFn, root Entity, sh msShape, included Included) bool {
	for _, s := range sh.signers {
		sp, ok := resolve(s)
		if !ok {
			continue
		}
		if pid, ok := peerIDOf(sp); !ok || pid != localPeer {
			continue
		}
		if multisigSigned(resolve, root, s, included) {
			return true
		}
	}
	return false
}

// multisigRootOK verifies a §3.6 / §5.5 multi-signature quorum root: M3 (multisigShape),
// M6 (the local peer is listed in `signers` and its signature verifies), M4 (at least
// threshold verifying constituent signatures).
//
// BEFORE (revisions 6–11, until 2026-10-11): M6 read the `audience`, and the count run
// by isRevoked excluded signatures by keys S-9 revoked or denied here, so a root a
// revoked key took below threshold answered capability_revoked. Both are withdrawn.
func multisigRootOK(localPeer string, resolve resolveFn, root Entity, included Included) bool {
	sh, ok := multisigShape(root)
	if !ok {
		return false
	}
	if !multisigLocalSigned(localPeer, resolve, root, sh, included) {
		return false // M6: the local peer is listed AND has signed
	}
	return multisigCount(resolve, root, sh, included) >= sh.threshold
}

// signatureVerifies is §5.2's signature_verifies(target, signer_id, signer, included)
// (0.8.3.29 F159; post-0.8.3.29 DRAFT 2 F160 item 1, the rule over the class): true when
// ANY system/signature in `included` whose `target` is target and whose `signer` is
// signerID verifies against signer's key. Signatures by other signers, and ones by this
// signer that do not verify, are ignored. It never selects one candidate and then
// judges it: `included` is outside the signed root, so anyone who can add to it would
// choose what is selected. Order-independent (Included is a Go map) and fail-closed.
// signer must be the entity whose content hash is signerID; a mismatch is false.
//
// It returns the candidate that satisfied it, because F160 item 6 says a reader
// downstream of the check takes THAT candidate and never re-selects from `included`.
// Every signature check by a named signer in this peer is this function — there is
// no other helper that returns a candidate by signer (DRAFT 2 item 5 removes
// find_signature_by_signer; findSignature/findSignatureBy were deleted 2026-10-20).
//
// BEFORE (2026-10-18, as verifiedSignatureBy): the same loop, without signerID —
// it compared `signer` with signer.Hash, which is the same test when the caller
// resolved signer BY signerID, and every caller did.
func signatureVerifies(target, signerID []byte, signer Entity, included Included) (Entity, bool) {
	if !bytesEqual(signer.Hash, signerID) {
		return Entity{}, false
	}
	for _, e := range included {
		if e.Type != "system/signature" {
			continue
		}
		if tg, ok := e.Bytes("target"); !ok || !bytesEqual(tg, target) {
			continue
		}
		if sg, ok := e.Bytes("signer"); !ok || !bytesEqual(sg, signerID) {
			continue
		}
		if VerifySignature(e, signer) {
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
	return verifyCollectedChain(localPeer, rootPeer, chain, resolve, included)
}

// verifyCollectedChain is §5.5's per-link verification over a chain already collected
// (ordered leaf..root), resolving identities through resolve. The request path passes
// carriedResolve — what the request carries and nothing else (-41-B G7) — and the chain
// collectCarriedChain collected; §1.4's sender and the fixture paths pass their own.
func verifyCollectedChain(localPeer, rootPeer string, chain []Entity, resolve resolveFn, included Included) Verdict {
	// -H H1 (§5.5, the M3 loop's first test): every collected entity is a
	// system/capability/token, before the multi-granter test and before any signature.
	// Every caller of this function inherits it: verifyRequest (which also asks it ahead
	// of its format test, as §5.5 orders them), and §1.4's presented-authority arm.
	if !chainStructurallyValid(localPeer, chain) {
		return VerdictAuthzDeny
	}
	root := chain[len(chain)-1]
	if isMultisig(root) {
		if rootPeer != localPeer {
			return VerdictAuthzDeny
		}
		// §3.6 / §5.5 K-of-N quorum root (M3/M4/M6). No single granter.
		if !multisigRootOK(localPeer, resolve, root, included) {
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
	// The issuance record is NOT read here (0.8.3.34 §5.2 step 4b): it is verifyRequest's
	// own step after revocation. BEFORE (-K DRAFT 2, 2026-11-19 → 11-26) root trust read it.

	// A foreign root is reached only from §1.4's sender (targetMintedPeersRelaxation):
	// there every check that reads this peer's clock is the target's (0.8.3.39). The
	// temporal verdicts below are already deferred and relaxed by that caller; the one
	// clock read that returned a structural deny was §5.7's `now + S` bound.
	asSender := rootPeer != localPeer
	now := nowMillis()
	temporal := VerdictAllow
	n := len(chain)
	for i := 0; i < n; i++ {
		current := chain[i]
		// Core post-0.8.3.25 B C-10 (ruled): a presented capability that carries
		// `minted_under` is refused 403 capability_denied (§5.2 step 3). It marks a grant
		// minted at a caller's request — the handler's own dispatch authority, grantee
		// this peer — which is never presented. Every link: a stored grant reached as an
		// ancestor is presented as much as the leaf (go 03e8b27's reading).
		if carriesMintedUnder(current) {
			return VerdictAuthzDeny
		}
		// signature: signer == granter, verify against granter identity. A §3.6
		// multi-sig root has no single granter — it is authorized by the quorum
		// verified above (root-only, so it is chain[n-1]); grantee + temporal
		// checks below still apply.
		if gh, ok := current.Bytes("granter"); ok {
			// D-5's form at every link: a verifying signature BY THE GRANTER suffices;
			// another signature over the link (a third party's, forged or not) is
			// ignored, never the first-found one in map order.
			granter, gok := resolve(gh)
			if !gok || !bytesEqual(granter.Hash, gh) {
				return VerdictAuthzDeny
			}
			// Core -L (0.8.4.14 §5.5 per-level loop): a single-sig granter whose key_type
			// this peer does not verify is 400 unsupported_key_type, named, at this link.
			// (A root's never reaches here: root trust above denied it, peer_id_of null.)
			if verified, isKT := verifiesKeyType(granter); isKT && !verified {
				return VerdictUnsupportedKeyType
			}
			if _, sok := signatureVerifies(current.Hash, gh, granter, included); !sok { // F159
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
		// -K K1 (core 0.8.4.13 §5.7): a link's delegation_caveats are read when a link is
		// delegated FROM it — checkDelegationCaveats, at the child's delegation step below —
		// and "the carrier itself is not denied for its own caveats". An unknown key or a
		// malformed caveat denies every link delegated from its carrier, never the carrier.
		// BEFORE (S-13, post-0.8.3.25 rev 3, until 2026-12-09): delegationCaveatsReadable
		// ran here on EVERY link, the presented one included, so a carrier presented alone
		// was 403 capability_denied for a restriction on a delegation that never happened.
		// G-2 (S-8 rev 7, §5.7): a FUTURE-DATED link — created_at later than F + S — is
		// 403 capability_not_yet_valid: the predicate's not-yet-valid arm applied to
		// created_at, the link acceptable once F advances. Every link, deferred like the
		// predicate (order: chain → scope → validity → revocation). The parent's
		// created_at is NOT compared: it reads two issuers' clocks.
		// BEFORE (until 2026-10-11): a non-root link only, refused 403 capability_denied
		// at once, as a §5.7 delegation refusal.
		//
		// E6 (§5.5 *Validity*, 0.8.4): this test "is decided before the interval test",
		// so a future-dated link whose interval is also expired or empty is
		// capability_not_yet_valid, never capability_expired. Still deferred: a chain-step
		// refusal below (it outlives its parent) answers capability_denied first.
		// BEFORE (until 2026-12-08): validityVerdict ran first and this test only when it
		// allowed, so such a link answered capability_expired.
		//
		// S-8's one predicate. Expiry is DEFERRED, not returned here: S-5 orders chain,
		// scope and expiry, so a later structural failure on this chain still answers
		// capability_denied. BEFORE (until rev 5): `now < not_before` and `expires_at <
		// now` denied as capability_denied, with no skew and no created_at start.
		if temporal == VerdictAllow {
			if cr, ok := current.Uint("created_at"); ok && cr > now+VALIDITY_SKEW_MS {
				temporal = VerdictNotYetValid
			} else {
				temporal = validityVerdict(current, now)
			}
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
				!checkDelegationCaveats(parent, current, uint64(i), now, asSender) {
				return VerdictAuthzDeny
			}
		}
	}
	return temporal
}

// chainIsTokens is core -H H1 (§5.5 verify_capability_chain, the M3 loop's first test):
// every entity a chain collects — the presented capability AND every parent fetched by
// hash — is a `system/capability/token`, or the chain is refused (403
// capability_denied), before the multi-granter test and before any signature. The
// signature rule separates entities by type, which is inside the hashed bytes; read
// without its type, a signature a granter made over any entity of an open type carrying
// a token's fields would verify as a delegation. A parent is as attacker-chosen as the
// leaf, so every link is tested, not only the presented one.
// BEFORE (until 2026-12-07): no link's type was read on the chain path; a primitive/any
// carrying a token's fields, signed by its granter, passed dispatch at any link.
func chainIsTokens(chain []Entity) bool {
	for _, link := range chain {
		if link.Type != "system/capability/token" {
			return false
		}
	}
	return true
}

// chainStructurallyValid is §5.5 verify_capability_chain's per-entity structural loop
// (M3's), the part that reads no signature and resolves no address: every link is a
// system/capability/token (-H H1, chainIsTokens), and no link carries a `handlers` or
// `resources` pattern, include or exclude, that canonicalizes to NEVER_MATCH (§5.4 *a
// capability carrying an unmatchable PATH-SCOPE pattern is INVALID*, core 0.8.4.11). Both
// are 403 capability_denied. So is the multi-granter shape (root-only, N >= 2, threshold,
// no duplicates; multisigShape), asked of every link here (-K K2) and again of the root by
// multisigRootOK.
// The one predicate for both callers that order it: verifyCollectedChain (every caller of
// §5.5's walk) and verifyRequest, which asks it before the address-format test (§5.5
// runs the structural loop first).
func chainStructurallyValid(localPeer string, chain []Entity) bool {
	if !chainIsTokens(chain) {
		return false
	}
	for _, link := range chain {
		// -K K2 (core 0.8.4.13 §5.2 *The order*, pass 1; §5.5's M3 loop): a link whose
		// granter is a multi-granter is structurally tested HERE, over every link, before
		// the format pass — root-only, N >= 2, 2 <= threshold <= N, no duplicate signer.
		// A granter map that does not read as a multi-granter (signers not an array of
		// byte strings, threshold not a uint) fails the same test (multisigShape).
		// BEFORE (until 2026-12-09): M3 was asked only of the root, inside root trust
		// (multisigRootOK), after chainHasUnrunAddress — so a threshold-1 root above a
		// leaf whose granter is under an unrun format answered 400
		// unsupported_content_hash_format instead of 403 capability_denied.
		if isMultisig(link) {
			if _, ok := multisigShape(link); !ok {
				return false
			}
		}
		if linkHasUnmatchablePathScope(localPeer, link) {
			return false
		}
	}
	return true
}

// linkHasUnmatchablePathScope is §5.5's NEVER_MATCH scan over one link (K-08r-1): for
// every grant that is a map, for each of its `handlers` and `resources` dimensions that is
// a map, every text pattern in `include` and in `exclude` is canonicalized; one that comes
// back NEVER_MATCH makes the link an invalid capability. Absent or non-array `grants` is
// no grants; a non-map grant or dimension and a non-text pattern are skipped (the text's
// own `continue` arms). `operations` and `peers` are id-scope and are NEVER scanned: an
// id-scope pattern is a literal and never goes through §5.4's transforms (an `operations`
// exclude of `*/apply` is an ordinary name). Whether a pattern canonicalizes to NEVER_MATCH
// does not depend on the frame, so the local frame is used.
// BEFORE (until 2026-12-08): no chain walk read the patterns, so a presented chain whose
// grant excluded `*/secret` — an exclude that carves out nothing — was honoured, and a
// request under its OTHER grant (no matcher ever reads the pattern) answered 200.
func linkHasUnmatchablePathScope(localPeer string, link Entity) bool {
	grants, _ := link.Field("grants")
	return grantsHaveUnmatchablePathScope(localPeer, grants)
}

// grantsHaveUnmatchablePathScope is linkHasUnmatchablePathScope's scan over a grants list
// as written — a link's `grants`, or the grants a caller asks a mint for (§5.4: "At mint,
// at delegation, and at chain verification … MUST be refused", mintBounded).
func grantsHaveUnmatchablePathScope(localPeer string, grants cbor.Value) bool {
	for _, g := range asList(grants) {
		if g.Kind != cbor.KindMap {
			continue
		}
		for _, dim := range []string{"handlers", "resources"} {
			scope, ok := MapField(g, dim)
			if !ok || scope.Kind != cbor.KindMap {
				continue
			}
			for _, side := range []string{"include", "exclude"} {
				pv, _ := MapField(scope, side)
				for _, p := range textElems(pv) {
					if canon(localPeer, p) == neverMatch {
						return true
					}
				}
			}
		}
	}
	return false
}

// carriesMintedUnder is §5.2 step 3's test of a PRESENTED link: it carries `minted_under`
// when the field is present and not null. A null is absent (§1.3), so a link with
// `minted_under: null` does not carry it; any other present value — bytes, a text, an
// integer — does, and the chain is refused.
// BEFORE (until 2026-12-07): presence alone, so a null refused the chain.
func carriesMintedUnder(link Entity) bool {
	v, ok := link.Field("minted_under")
	return ok && v.Kind != cbor.KindNull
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
		// (Revision 12 withdrew S-9's any_key_revoked: no key of a link is consulted
		// here. A marker is the only revocation authority.)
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

func revocationMarkerExists(localPeer string, store *Store, h []byte) bool {
	_, ok := store.GetAt(revocationMarkerPath(localPeer, h))
	return ok
}

func revocationMarkerPath(localPeer string, h []byte) string {
	return "/" + localPeer + "/system/capability/revocations/" + hexOf(h)
}

// ── §5.2 verify-request (3-way verdict + carve-outs) ────────────────────────

// verifyRequest returns the §5.2 verdict over the request envelope.
//
// Every request — `revoke` included — is authorized by the capability it presents and
// nothing else (landed §6.2 *Authorization on `revoke`*: "no carve-out, no
// granter-identity check"). The S-7 case-(b) route, which decided a revoke carrying its
// own target by a "by signature and root" predicate and needed no capability, is
// DELETED (2026-10-11, keystone's revision-11 analysis §2).
//
// -41-B G4 / G7 and -41-C G10 / G11 (2026-12-01) settle the rest of the order:
//  1. the author: under a format this peer does not run → 400
//     unsupported_content_hash_format, named (§1.2 refuses an address "at the point
//     anything resolves it", never as a miss); not carried, or no verifying signature
//     by it over the root → 401.
//  2. the capability: under an unrun format → the named 400; not carried → 403.
//  3. the leaf's grantee, BEFORE anything is resolved: absent, not decoding or
//     ZERO_HASH → 401 unresolvable_grantee; under an unrun format → the named 400; a
//     wrong width → 401; not the author → 403.
//  4. the chain, collected ONCE over what the request carries (collectCarriedChain).
//  5. the minted_under test, over that collection.
//  6. every address the collection reached, format-tested (chainHasUnrunAddress).
//  7. every other link test (verifyCollectedChain, over carriedResolve), then validity,
//     revocation (markers, on the collection) and the root's issuance record — the
//     last three emitted after scope.
//
// BEFORE (until 2026-12-01): the chain was resolved through included ∪ the store, its
// depth tested before the leaf's grantee, and an address under an unrun format read as
// a miss (401 / 403), never named.
func verifyRequest(localPeer string, store *Store, env Envelope) Verdict {
	exec := env.Root
	included := env.Included
	// D-5 (DRAFT 2): find_signature_by_signer(root, author) — any verifying signature by
	// the author over the root suffices; other signatures over the root are ignored.
	authorH, ok := exec.Bytes("author")
	if !ok {
		return VerdictAuthnFail
	}
	if classifyHash(authorH) == hashUnrun {
		return VerdictAuthorUnsupportedFormat
	}
	author, ok := included.Get(authorH)
	if !ok {
		return VerdictAuthnFail
	}
	// Core -L (0.8.4.14 §5.2 step 2): an author whose key_type this peer does not verify
	// is 400 unsupported_key_type, after it resolves and before its signature is tried.
	// BEFORE (until 2026-12-10): it fell through to signatureVerifies, which verifies
	// nothing under a key_type it has no verifier for, and answered 401.
	if verified, isKT := verifiesKeyType(author); isKT && !verified {
		return VerdictAuthorUnsupportedKeyType
	}
	if _, ok := signatureVerifies(exec.Hash, authorH, author, included); !ok { // F159
		return VerdictAuthnFail
	}
	capH, ok := exec.Bytes("capability")
	if !ok {
		return VerdictAuthzDeny
	}
	if classifyHash(capH) == hashUnrun {
		return VerdictUnsupportedFormat
	}
	cap, ok := included.Get(capH)
	if !ok {
		return VerdictAuthzDeny
	}
	// B5 (revision 11): the LEAF link's grantee is matched to the request's author BY
	// HASH, before anything is resolved. A well-formed grantee that is not the author is
	// 403 capability_denied; 401 unresolvable_grantee is kept for a grantee that is
	// absent, zero or malformed (the author's own resolves: it authenticated above).
	// BEFORE (until 2026-10-11): the chain walk resolved every link's grantee first, so a
	// token naming a stranger who is not in `included` answered 401 unresolvable_grantee
	// to its non-holder, and the author comparison ran only after the walk.
	// -41-C G10 / G11 (with -41-A Z1 and -41-B G4): the leaf's grantee tests, in order.
	leafGrantee, ok := cap.Bytes("grantee")
	if !ok || classifyHash(leafGrantee) == hashMalformed || isZeroHashValue(leafGrantee) {
		return VerdictUnresolvableGrantee
	}
	switch classifyHash(leafGrantee) {
	case hashUnrun:
		return VerdictUnsupportedFormat
	case hashWrongWidth:
		return VerdictUnresolvableGrantee
	}
	if !bytesEqual(leafGrantee, authorH) {
		return VerdictAuthzDeny
	}
	// -41-B G7: the chain is collected ONCE, over what the request carries.
	chain, v := collectCarriedChain(cap, included)
	if v != VerdictAllow {
		return v
	}
	// §5.2 step 3's minted_under test (C-10), over that collection, before every other
	// link test (-41-C G11's order).
	for _, link := range chain {
		if carriesMintedUnder(link) {
			return VerdictAuthzDeny
		}
	}
	// -K K2 (core 0.8.4.13 §5.2): every other link test runs in §5.5's passes — (1) the
	// structural pass over every link (the type, M3, NEVER_MATCH: chainStructurallyValid),
	// (2) the format pass over every link (chainHasUnrunAddress), (3) the root's trust and
	// (4) link by link from the leaf (verifyCollectedChain). The first failing test decides.
	// -H H1: the type test is the first of verify_capability_chain's structural tests,
	// so it precedes the format test below (a non-token link is 403, never the 400 an
	// address inside it would otherwise draw). verifyCollectedChain asks it again.
	// K-08r-1: so does §5.4's unmatchable path-scope test, which §5.5 places in the
	// same structural loop — both ride chainStructurallyValid, one predicate here and
	// there.
	if !chainStructurallyValid(localPeer, chain) {
		return VerdictAuthzDeny
	}
	if chainHasUnrunAddress(chain) {
		return VerdictUnsupportedFormat
	}
	// S-5's pinned order: chain, scope, validity (403) → revocation of every link (403). Scope is check_permission, which the dispatcher runs on every deferred
	// verdict below before answering it.
	switch v := verifyCollectedChain(localPeer, localPeer, chain, carriedResolve(included), included); v {
	case VerdictAuthzDeny:
		return VerdictAuthzDeny
	case VerdictUnsupportedKeyType:
		return VerdictUnsupportedKeyType
	case VerdictUnresolvableGrantee:
		return VerdictUnresolvableGrantee
	case VerdictAllow, VerdictExpired, VerdictNotYetValid:
		if v != VerdictAllow {
			return v // capability_expired / capability_not_yet_valid
		}
		// §5.1 is_revoked over the one collection (-41-B G7): a marker on any link. The
		// markers are this peer's own facts and are still read from its tree.
		for _, link := range chain {
			if revocationMarkerExists(localPeer, store, link.Hash) {
				return VerdictRevoked // L-18: capability_revoked (was capability_denied)
			}
		}
		// §5.2 step 4b (0.8.3.34): the issuance record of the root, after revocation.
		// Step 3's root trust made the root this peer's (a single-sig root it signed, or
		// a quorum root it co-signed), so every root reaching here is one it must hold.
		if root := chain[len(chain)-1]; !holdsIssuanceRecord(localPeer, store, root.Hash) {
			return VerdictNoIssuanceRecord
		}
		return VerdictAllow
	default:
		return VerdictAuthzDeny
	}
}

// wellFormedHash: a §1.2 system/hash — a known format code whose digest length matches.
func wellFormedHash(h []byte) bool {
	code, n, err := entitycore.DecodeHashFormat(h)
	if err != nil {
		return false
	}
	digestLen, ok := entitycore.HashDigestLen(code)
	return ok && len(h) == n+digestLen
}

// nowMillis returns the current Unix time in milliseconds. It is a variable so a unit
// test can move the verifier's clock past an expiry instead of sleeping through S
// (rev-14 K-38's expired-registrant arm); nothing outside a _test.go file assigns it.
var nowMillis = func() uint64 { return uint64(time.Now().UnixMilli()) }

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
	return effectiveSurvivors(localPeer, targets, callerExcl), true
}

// effectiveSurvivors is §5.2 effective_targets' set, the ONE derivation the authorizer
// (checkResourceScope) and the handler (effectiveTargets) share — §5.2: "THE AUTHORIZER
// AND THE HANDLER MUST BOTH DERIVE THEIR SUBJECT FROM THIS ONE FUNCTION" (K-33 follow-up).
func effectiveSurvivors(localPeer string, targets, callerExcl []string) []string {
	// F156 (0.8.3.29 §5.2): AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET. FIRST,
	// before any target is tested: matchesPattern is false on NEVER_MATCH, so without
	// this arm the exclude is ignored and the operation is wider than the request. An
	// inbound request never reaches here with one (§6.5 admission refuses it, F157);
	// an in-process caller can. The set is empty — §3.3's narrowed-to-empty, so a
	// handler that requires a resource answers path_required.
	// BEFORE (2026-10-20): the caller-exclude arm was fail-OPEN on the sentinel and
	// the target survived.
	for _, x := range callerExcl {
		if canon(localPeer, x) == neverMatch {
			return []string{}
		}
	}
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		ct := canon(localPeer, t)
		dropped := false
		for _, x := range callerExcl {
			// (An unmatchable caller exclude never reaches this loop: F156's arm
			// above has already answered the empty set.)
			if matchesPattern(ct, canon(localPeer, x)) {
				dropped = true
				break
			}
		}
		if !dropped {
			// D-15: the survivor is handed on NORMALIZED, so a handler reading it
			// (pathFlexOK, canonicalize) sees `/{p}/x` for `entity://{p}/x` and
			// answers both spellings alike.
			out = append(out, normalizeURI(t))
		}
	}
	return out
}

// checkPathPermission is §6.3's handler-level path check.
//
// IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the enforcement wherever
// the subject is derived after dispatch, and the dispatch-level check can be
// made VACUOUS by caller-controlled input: a caller who excludes the one target
// its capability does not cover removes that target from `check_permission`'s
// view entirely, and a handler that then acts on it has authorized nothing.
//
// FOUR DIMENSIONS, ON ONE GRANT (core -G G1, 2026-12-07): handlers, operations, peers
// (against local_peer_id — a path check touches this peer's tree) and resources. This
// comment used to read "THREE DIMENSIONS, NOT FOUR. `peers` is not consulted here —
// the path is local by construction" — true of the path, and beside the point: a
// grant's `peers` says WHERE the grant may be exercised, and a token whose grants
// split the dimensions (A passes dispatch, B covers the path but is scoped to Q)
// assembled an authority no granter signed. EVERY path decision in this peer reaches
// this loop: checkPathPermission (row 2, ownPut), checkCallerPathIn (row 1 and the
// serve bound — the tree handler's callerPathAllowed, the listing filter's
// entryVisible and so its `count`, signature_handler's callerMayGet). There is no
// precompiled view and no second implementation of the loop.
//
// THE FRAME FOR grant.resources IS THE PRINCIPAL CAPABILITY'S GRANTER (revision 14
// §5, F93; checkPathPermissionIn). This comment used to say the frame is
// `local_peer_id` "and that is the spec's own signature rather than a choice" — §6.3's
// block did read `matches_scope(canonical_path, grant.resources, "path-scope",
// local_peer_id)`, and it disagreed with §5.5a, which canonicalizes a capability's
// patterns against its granter on every surface a target path is matched. Revision 14
// settles it for §5.5a. The PATH (the concrete local subject) is still canonicalized
// against local_peer_id; only the grant's patterns move. This wrapper is the local
// frame, for the serve bound and the handler's own grant.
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
	return checkPathPermissionIn(localPeer, localPeer, operation, path, token, handlerPattern)
}

// checkPathPermissionIn is check_path_permission with the frame for grant.resources
// named (revision 14 §5, F93, reading landed §5.5a): for a PRINCIPAL's capability the
// patterns canonicalize against the capability's granter peer_id; the target path stays
// canonicalized against local_peer_id. The serve bound and ctx.handler_grant are
// granted by the local peer and are read with grantFrame == localPeer.
// BEFORE (until 2026-10-12): local_peer_id for every authority, so a foreign-granted
// relative pattern (`app/*`, the granter's app) listed a local entry the dispatch check
// — which reads the granter's frame — refused to read.
func checkPathPermissionIn(localPeer, grantFrame, operation, path string, token Entity, handlerPattern string) bool {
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
		// core -G G1 (§6.3, after `operations`, before `resources`): `peers` is matched
		// against local_peer_id, in THIS grant. A path check touches this peer's tree, so
		// the peer under test is the local peer on every dispatch class (a path under a
		// foreign peer-id prefix is local namespace, §6.3 *Peers vs resources*). Absent is
		// the default {include: [local_peer_id]}, not a skip (§3.6); §6.8's relaxation of
		// Dimension 4 is outbound-only and never reaches here. The SAME matcher as
		// checkPermission (peersMatch: readability, canonical peer-id, id-scope match).
		// BEFORE (until 2026-12-07): `peers` unread here, so a grant scoped to another peer
		// authorized this peer's paths beside a sibling grant that passed dispatch — listed,
		// read and written with `resource` omitted (-G §1).
		peers := scope{incl: []string{localPeer}}
		if g.peers != nil {
			peers = *g.peers
		}
		if !peersMatch(localPeer, localPeer, peers) {
			continue
		}
		if !matchesScope(grantFrame, cp, g.resources, kindPath) {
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
//   - A capability MINTED BY THE TARGET PEER for this peer (its chain verifies, its
//     root is a single-signature root granted by the target, its leaf grantee is this
//     peer) relaxes Dimension 4 (`peers`) AND ONLY DIMENSION 4, to THE TARGET (-I
//     DRAFT 1). What it covers, its expiry and its revocation are the target's to
//     decide, on arrival; the sender does not read them.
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

// targetMintedPeersRelaxation decides whether a presented reentry credential is
// PRESENTED AUTHORITY (core post-0.8.3.33 -I DRAFT 1, amended 2026-11-17, §1.4 PD-2),
// and if so answers the `peers` scope Dimension 4 relaxes to: THE TARGET, and nothing
// wider (I1: "relaxes Dimension 4 — and only Dimension 4 — to the target").
//
// The sender checks the credential's ORIGIN only, three clauses, failing any relaxes
// nothing:
//   - the chain VERIFIES: per-link signatures by each granter, grantee resolution, the
//     structural attenuation walk (grantSubset — an unreadable grant on a delegated
//     CHILD link fails it, §3.6 rule 2, -I §6's last row), and §5.7's caveats;
//   - the ROOT is a single-signature root whose `granter` is the TARGET peer (a K-of-N
//     root never relaxes — verifyCapabilityChainRootedAt refuses the quorum arm in a
//     foreign frame);
//   - the LEAF `grantee` is the local peer.
//
// "The sender MUST NOT refuse a credential that passes them on its own handlers,
// operations, peers or resources, its expiry, or its revocation" (-I §5). So the
// temporal verdicts the chain walk defers (expired, not yet valid) relax, no marker is
// read, and the credential's grants are never read — an unreadable `peers` or
// `constraints` in a target-minted single grant is SENT, and the target decides.
// The root's ISSUANCE RECORD is not asked either (-K DRAFT 2 §3.2 *Who reads it*): it is
// the target's, and verifyCapabilityChainRootedAt reads it only when rootPeer is local.
//
// BEFORE (until 2026-11-19, 0.8.3.33's text): the credential additionally had to
// authorize the request on its own four dimensions — it was refused here when expired
// (any non-Allow chain verdict), revoked (isRevoked at the sender), or when its first
// readable grant's `peers` did not name the target; an unreadable grant was skipped, so
// a single unreadable grant relaxed nothing.
func targetMintedPeersRelaxation(localPeer, targetPeer string, store *Store, cred Entity, included Included) (*scope, bool) {
	if targetPeer == localPeer {
		// Nothing to relax — the default already covers this peer. Treating a
		// self-targeted credential as a relaxation would make the exemption
		// reachable with no foreign mint at all.
		return nil, false
	}
	switch verifyCapabilityChainRootedAt(localPeer, targetPeer, store, cred, included) {
	case VerdictAllow, VerdictExpired, VerdictNotYetValid:
	default:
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
	s := scope{incl: []string{targetPeer}}
	return &s, true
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
