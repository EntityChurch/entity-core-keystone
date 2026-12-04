package peer

// handlers.go — the four MUST system handlers (connect / tree / capability /
// handlers) + the §7a conformance handlers (echo / dispatch-outbound). Each
// handler implements handleOp(op, ctx) with an internal operation switch (the
// idiomatic Go single-dispatch ladder); an unknown operation falls to 501.

import (
	"crypto/ed25519"
	"time"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func op501(op string) outcome { return errOutcome(501, "unsupported_operation", op) }

// ── connect handler (§4.1, §4.6) ────────────────────────────────────────────

type connectHandler struct{ p *Peer }

func (h connectHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	switch op {
	case "hello":
		return h.hello(ctx)
	case "authenticate":
		return h.authenticate(ctx)
	case "":
		// §4.7 step 4: an operation name absent or not a text string is STRUCTURE.
		// It cannot be step 2 — there is no well-formed name to be unimplemented.
		return errOutcome(400, "invalid_request", "operation")
	default:
		// §4.7 step 2 (0.8.3.10, §3.3's 501 row): a well-formed connect operation
		// this peer does not implement is 501 unsupported_operation IN ANY STATE,
		// before state is consulted. It exists in no state, so it is not out of
		// order, and it is not malformed, so 400 named a remedy it does not have.
		// That includes `ping`: this peer implements no keepalive, and a 501 to a
		// ping is an answer, not a miss (NETWORK 1.14, register F90).
		return op501(op)
	}
}

func paramsEntity(exec Entity) (Entity, bool) { return exec.SubEntity("params") }

func strArray(exec Entity, key string) ([]string, bool) {
	params, ok := paramsEntity(exec)
	if !ok {
		return nil, false
	}
	v, ok := params.Field(key)
	if !ok {
		return nil, false
	}
	return textElems(v), true
}

// isTextArray reports whether params[key] is present AND an array of text — the
// declared type of every negotiated hello list (§4.7 step 4: "not of its declared
// type" is structure).
func isTextArray(params Entity, key string) (present, ok bool) {
	v, has := params.Field(key)
	if !has {
		return false, true
	}
	if v.Kind != cbor.KindArray {
		return true, false
	}
	for _, e := range asList(v) {
		if e.Kind != cbor.KindText {
			return true, false
		}
	}
	return true, true
}

// peerIDDecodes is §4.7 step 4's "a peer_id that decode_peer_id (§7.4) cannot
// decode": not Base58, a malformed varint, an empty digest — and nothing else. It
// does NOT check the form. A value that decodes in a form §1.5 does not admit,
// INCLUDING A WRONG DIGEST LENGTH, is step 7 (§4.6 step 3's place at authenticate),
// 400 unsupported_key_type (post-0.8.3.24 proposal rev 1, X-6).
//
// BEFORE (2026-10-05): an Ed25519 id with an allocated hash_type and a digest other
// than 32 bytes failed HERE, so hello.peer_id = Base58(01 00 ‖ 33 B) was 400
// invalid_request — §1.2's Status paragraph ("a digest of the wrong length for its
// declared types" does not decode) still says so, and the proposal does not edit
// §1.2: a known text gap, built to the proposal's ruling.
func peerIDDecodes(s string) (entitycore.PeerID, bool) {
	id, err := entitycore.ParsePeerID(s)
	return id, err == nil
}

// hello runs §4.7's refusal order (0.8.3.5, total at 0.8.3.14): step 1 is the
// pre-admission layer's and step 2 is handleOp's; here, 3 state → 4 structure →
// 5 protocols → 6 hash_formats → 7 key types. An input failing several rows is
// answered by the FIRST.
func (h connectHandler) hello(ctx *dispatchCtx) outcome {
	p, c, exec := h.p, ctx.conn, ctx.exec
	// (3) STATE. Parameters are not evaluated: no value of them makes a second
	// hello runnable. Established → already_established; not established but a
	// hello was already answered (half-open, or the nonce consumed by a refused
	// authenticate) → sequence_error. Both 409.
	if c.established {
		return errOutcome(409, "connection_already_established", "")
	}
	if c.helloDone {
		return errOutcome(409, "connection_sequence_error", "")
	}
	// (4) STRUCTURE — 400 invalid_request. §3.8's hello declaration defines the
	// membership, at every §2.11 level (0.8.3.22): `protocols` absent, empty or not
	// a text array; `peer_id`, `nonce` or `timestamp` absent or not of its type
	// (`timestamp` is a REQUIRED primitive/uint); an optional list present and not a
	// text array; a `peer_id` that decode_peer_id cannot decode. A peer_id that
	// decodes in a form §1.5 does not admit — an unallocated or unimplemented key
	// type, or a wrong digest length (post-0.8.3.24 rev 1, X-6) — is NOT structure:
	// it is step 7.
	// This peer authors and accepts only the floor format, so a supported
	// non-floor hello cannot arise here (§4.5a).
	//
	// The timestamp's VALUE is never refused — 0, far-future, any skew (§4.6,
	// 0.8.3.22): only its presence and type are structure.
	params, ok := paramsEntity(exec)
	if !ok {
		return errOutcome(400, "invalid_request", "params")
	}
	present, typed := isTextArray(params, "protocols")
	protos, _ := strArray(exec, "protocols")
	if !present || !typed || len(protos) == 0 {
		return errOutcome(400, "invalid_request", "protocols")
	}
	for _, k := range []string{"hash_formats", "key_types", "compression", "encryption"} {
		if _, typed := isTextArray(params, k); !typed {
			return errOutcome(400, "invalid_request", k)
		}
	}
	initiatorPeer, ok := params.Text("peer_id")
	if !ok {
		return errOutcome(400, "invalid_request", "peer_id")
	}
	if _, ok := params.Bytes("nonce"); !ok {
		return errOutcome(400, "invalid_request", "nonce")
	}
	if _, ok := params.Uint("timestamp"); !ok {
		return errOutcome(400, "invalid_request", "timestamp")
	}
	parsed, decodes := peerIDDecodes(initiatorPeer)
	if !decodes {
		return errOutcome(400, "invalid_request", "peer_id")
	}
	// (5) `protocols` — §8.4's identifiers; every other hello field is defined by
	// the protocol version, so it is evaluated only once a version is shared.
	if !contains(protos, "entity-core/1.0") {
		return errOutcome(400, "incompatible_protocol", "")
	}
	// (6) `hash_formats` — absent defaults to the floor (§4.5).
	if f, ok := strArray(exec, "hash_formats"); ok && !contains(f, "ecfv1-sha256") {
		return errOutcome(400, "incompatible_hash_format", "")
	}
	// (7) key types: the key type the hello's peer_id encodes, and the key_types
	// accept-set (§4.5 mutual verifiability — our own key type must be in it).
	// A peer_id's code is its key_type AND its hash_type (0.8.3.16), and a peer_id
	// in a form §1.5 does not admit — the SHA-256 form of an Ed25519 key, or (post-
	// 0.8.3.24 rev 1, X-6) a digest of the wrong length — is a key-type fact refused
	// here with the same code (§1.5 one form, 0.8.3.21).
	// THIS is where the peer must VERIFY the identity, so it asks the IMPLEMENTED
	// key_type set (Ed25519), never is_canonical_peer_id alone: a declared-form 0xFE
	// id is a peer-id (X-5) and is still 400 unsupported_key_type here (§1.5 "Where
	// this binds", post-0.8.3.24 rev 1).
	if parsed.KeyType != entitycore.KeyTypeEd25519 || !isCanonicalPeerID(initiatorPeer) {
		return errOutcome(400, "unsupported_key_type", "")
	}
	if k, ok := strArray(exec, "key_types"); ok && !contains(k, "ed25519") {
		return errOutcome(400, "unsupported_key_type", "")
	}
	nonce := randomBytes(32)
	c.helloPeerID = initiatorPeer
	c.issuedNonce = nonce
	c.helloDone = true
	return okOutcome(mustEntity("system/protocol/connect/hello", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(p.localPeer)),
		cbor.Entry("nonce", cbor.Bytes(nonce)),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(nowMillis())),
		cbor.Entry("hash_formats", strList("ecfv1-sha256")),
		cbor.Entry("key_types", strList("ed25519")),
	)))
}

// authenticate runs §4.7 steps 3 and 4, then §4.6's proof-of-possession steps
// 0–3 in §4.6's order (0.8.3.14).
func (h connectHandler) authenticate(ctx *dispatchCtx) outcome {
	p, c, exec := h.p, ctx.conn, ctx.exec
	// (3) STATE: authenticate's state is its nonce. Established (a replay), pre-
	// hello, or the nonce already consumed → 401 invalid_nonce, before §4.6 step 0,
	// whatever the params carry.
	if c.established || c.issuedNonce == nil {
		return errOutcome(401, "invalid_nonce", "")
	}
	// Every admitted authenticate holding a live nonce CONSUMES it, accepted or
	// refused at any later step (§4.6 Hardening, 0.8.3.14): one proof attempt per
	// issued challenge. A connection whose nonce is consumed without establishing
	// is dead to the handshake.
	issued := c.issuedNonce
	c.issuedNonce = nil
	// (4) STRUCTURE — every declared field of the authenticate entity present
	// and of its type; a peer_id that does not decode.
	auth, ok := paramsEntity(exec)
	if !ok {
		return errOutcome(400, "invalid_request", "params")
	}
	claimed, ok := auth.Text("peer_id")
	if !ok {
		return errOutcome(400, "invalid_request", "peer_id")
	}
	echoed, ok := auth.Bytes("nonce")
	if !ok {
		return errOutcome(400, "invalid_request", "nonce")
	}
	pub, ok := auth.Bytes("public_key")
	if !ok {
		return errOutcome(400, "invalid_request", "public_key")
	}
	kt, ok := auth.Text("key_type")
	if !ok {
		return errOutcome(400, "invalid_request", "key_type")
	}
	parsed, decodes := peerIDDecodes(claimed)
	if !decodes {
		return errOutcome(400, "invalid_request", "peer_id")
	}
	// §4.6 step 0: key-type support, before identity binding. A non-32-byte key
	// is the Hardening block's one rejection path for a malformed key.
	if kt != "ed25519" || len(pub) != ed25519.PublicKeySize || parsed.KeyType != entitycore.KeyTypeEd25519 {
		return errOutcome(400, "unsupported_key_type", "")
	}
	// §4.6 step 1: nonce-echo (the mismatch arm; the no-live-nonce arm was state).
	if !bytesEqual(echoed, issued) {
		return errOutcome(401, "invalid_nonce", "")
	}
	// §4.6 step 2: proof of possession.
	sgn, sgnOK := findSignature(auth.Hash, ctx.included)
	sigOK := false
	if sgnOK {
		if sb, ok := sgn.Bytes("signature"); ok {
			sigOK = ed25519.Verify(ed25519.PublicKey(pub), auth.Hash, sb)
		}
	}
	if !sigOK {
		return errOutcome(401, "authentication_failed", "")
	}
	// §4.6 step 3's place: a peer_id whose hash_type is unallocated (0.8.3.16), or
	// allocated but not its key_type's canonical one (§1.5 one form, 0.8.3.21), is a
	// key-type fact refused 400 unsupported_key_type, AFTER the signature — never
	// 401 identity_mismatch, never 200.
	if !isCanonicalPeerID(claimed) {
		return errOutcome(400, "unsupported_key_type", "")
	}
	// §4.6 step 3: identity binding, derived and compared in the one form.
	if !bindsPeerID(claimed, pub) {
		return errOutcome(401, "identity_mismatch", "")
	}
	// hello vs authenticate: one form per identity, so this is byte equality. The
	// stored remote id is the presented one, which is canonical by construction —
	// there is no canonicalize-on-acceptance any more (0.8.3.21).
	if c.helloPeerID != "" && c.helloPeerID != claimed {
		return errOutcome(401, "identity_mismatch", "")
	}
	// (Revision 12 withdrew S-9: no key-revocation or deny state is read here. A stolen
	// key holds what policy entries and tokens grant it, both withdrawn by `configure`
	// and `revoke`; the floor is what any fresh identity gets.)
	remotePeer := PeerEntityOfPublicKey(pub)
	// success: mint the §4.4 / §6.9a initial capability for the remote.
	token, sig := p.mintHandshakeToken(remotePeer, claimed)
	c.established = true
	return okOutcome(
		mustEntity("system/capability/grant", cbor.NewMap(
			cbor.Entry("token", cbor.Bytes(token.Hash)),
		)),
		token,
		p.identity.PeerEntity(),
		sig,
	)
}

// mintHandshakeToken mints authenticate's capability (§4.4 / §6.9a): the floor UNION
// the matched policy entry's grants, carrying — B2, revision 11 — the MATCHED entry's
// lifetime: `expires_at = created_at + ttl_ms` when that entry (exact match, else
// `default`) has `ttl_ms`; `ttl_ms: 0` → `expires_at = created_at` (landed §5.6 rule 2);
// absent → no `expires_at`; an unrepresentable sum is dropped, never saturated (rule 3).
// No entry matched (the floor only) → no `expires_at`: there is no forced floor expiry.
// A matched entry that is dead (§6.2) grants nothing, yet the floor token still takes its
// `ttl_ms` term; only the entry's own `expires_at` is dropped (§4.4, 0.8.3.26).
//
// A handshake never returns a token that is revoked (rev 10): a mint byte-identical to
// a revoked token (same grantee, grants and millisecond) steps created_at BACK until it
// is not. Note: a `ttl_ms: 0` entry yields a token valid at no instant — the entry's own
// declared lifetime, which landed §5.6 rule 2 fixes; it is minted as the entry says.
//
// BEFORE (until 2026-10-11): every handshake token carried no expires_at, whatever the
// entry said (landed §3.6 typed ttl_ms as a ceiling on the `request` path only).
func (p *Peer) mintHandshakeToken(remotePeer Entity, remotePeerID string) (Entity, Entity) {
	entry, matched := p.matchedPolicyEntry(remotePeer, remotePeerID)
	grants := p.deriveSeedGrants(remotePeer, remotePeerID)
	createdAt := nowMillis()
	for i := 0; ; i++ {
		var expiresAt *uint64
		if matched && entry.Type == "system/capability/policy-entry" {
			// §4.4 (0.8.3.26): a handshake mint carries its matched entry's ttl_ms, and
			// one under an entry carrying expires_at expires no later than the entry.
			// A dead entry still matches and grants nothing; what the floor alone
			// grants is "minted as above" — the entry's ttl_ms applies — but the
			// entry's own expires_at caps a mint only under a LIVE entry (§6.2).
			// MIN_DEFINED(created_at + ttl_ms, live entry's expires_at).
			entryExp := term(0, false)
			if p.policyEntryLive(entry) {
				entryExp = term(entry.Uint("expires_at"))
			}
			if ex, ok := minDefinedExpiry(term(durationTerm(createdAt, entry, "ttl_ms")), entryExp); ok {
				expiresAt = &ex
			}
		}
		token, sig := p.mintTokenAt(createdAt, remotePeer.Hash, grants, nil, expiresAt)
		if !revocationMarkerExists(p.localPeer, p.store, token.Hash) || i >= 1_000_000 || createdAt == 0 {
			return token, sig
		}
		createdAt--
	}
}

// ── tree handler (§6.3) ─────────────────────────────────────────────────────

type treeHandler struct{ p *Peer }

func (h treeHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	switch op {
	case "get":
		return h.get(ctx)
	case "put":
		return h.put(ctx)
	default:
		return op501(op)
	}
}

func execResourceTarget(exec Entity) (string, bool) {
	r, ok := exec.Field("resource")
	if !ok || r.Kind != cbor.KindMap {
		return "", false
	}
	targetsV, ok := MapField(r, "targets")
	if !ok {
		return "", false
	}
	targets := asList(targetsV)
	if len(targets) == 0 || targets[0].Kind != cbor.KindText {
		return "", false
	}
	return targets[0].Text, true
}

// pathFlexOK validates a caller-supplied resource target (§1.4 / §5.4).
func pathFlexOK(target string) bool {
	for i := 0; i < len(target); i++ {
		if target[i] == 0 {
			return false
		}
	}
	segs := splitSlash(target)
	var body []string
	if startsWith("/", target) {
		if len(segs) >= 2 && segs[0] == "" {
			if !isPeerID(segs[1]) || nonCanonicalPeerSegment(target) {
				return false
			}
			body = segs[1:]
		} else {
			return false
		}
	} else {
		body = segs
	}
	if len(body) > 0 && body[len(body)-1] == "" {
		body = body[:len(body)-1]
	}
	for _, s := range body {
		if s == "" || s == "." || s == ".." {
			return false
		}
	}
	return true
}

func (h treeHandler) isDeletionMarker(hexHash string) bool {
	raw, err := decodeHex(hexHash)
	if err != nil {
		return false
	}
	e, ok := h.p.store.GetByHash(raw)
	return ok && e.Type == "system/deletion-marker"
}

// buildListing renders a directory listing, FILTERED per §6.3 (0.8.2.21/.22).
//
// "When any handler returns a multi-entry result whose entries are tree paths,
// each entry MUST be individually checked using check_path_permission. Entries
// for which check_path_permission returns DENY MUST be omitted. The result's
// `count` field MUST reflect the filtered entry count, not the source tree's
// total count."
//
// This is the read path at its highest volume and it is the reason 0.8.2.21
// refused to carve reads out of the caller-specified-path rule: an unfiltered
// listing discloses the EXISTENCE of every binding under a prefix to a caller
// whose capability covers none of them.
//
// The DIRECTORY itself is deliberately not checked — §6.3 makes each ENTRY the
// subject, and testing the prefix would deny a listing to a caller whose grant
// covers children but not the node above them, which is the ordinary shape of a
// narrowed grant.
func (h treeHandler) buildListing(ctx *dispatchCtx, path string) outcome {
	rows := h.p.store.Listing(path)
	entries := make([]cbor.Pair, 0, len(rows))
	count := 0
	for _, row := range rows {
		if row.Hash != "" && !row.HasChildren && h.isDeletionMarker(row.Hash) {
			continue
		}
		if !h.entryVisible(ctx, path, row.Segment) {
			continue
		}
		var data cbor.Value
		if row.Hash != "" {
			raw, _ := decodeHex(row.Hash)
			data = cbor.NewMap(
				cbor.Entry("has_children", cbor.Bool(row.HasChildren)),
				cbor.Entry("hash", cbor.Bytes(raw)),
			)
		} else {
			data = cbor.NewMap(cbor.Entry("has_children", cbor.Bool(row.HasChildren)))
		}
		entries = append(entries, cbor.Pair{
			Key: cbor.Text(row.Segment),
			Val: mustEntity("system/tree/listing-entry", data).ToCbor(),
		})
		count++
	}
	return okOutcome(mustEntity("system/tree/listing", cbor.NewMap(
		cbor.Entry("path", cbor.Text(path)),
		cbor.Entry("entries", cbor.NewMap(entries...)),
		cbor.Entry("count", cbor.Uint(uint64(count))),
		cbor.Entry("offset", cbor.Uint(0)),
	)))
}

// entryVisible answers §6.3's per-entry listing check for one child segment.
// An unauthenticated context (no capability) is the bootstrap/internal path and
// is not filtered — the filter's subject is "the caller's verified capability",
// and where there is none there is no caller to narrow.
//
// R-a (0.8.3.1): the entry check is check_caller_path — the caller's capability AND
// the tree's serve bound — and a child the request's own resource.exclude covers is
// OMITTED, whether or not there is a capability: a listing is an expansion of a
// prefix, and §5.4 says an excluded member of an expansion is not acted on.
func (h treeHandler) entryVisible(ctx *dispatchCtx, dir, segment string) bool {
	if ctx == nil {
		return true
	}
	child := dir
	if child == "" || child[len(child)-1] != '/' {
		child += "/"
	}
	child += segment
	if coveredByCallerExclude(h.p.localPeer, child, callerExcludes(ctx.exec)) {
		return false
	}
	return h.callerPathAllowed(ctx, "get", child)
}

// callerPathAllowed is §6.8 row 1 at a tree access: check_caller_path against the
// verified caller capability and this handler's serve bound. A context with no
// capability is §6.8's peer-root row ("no check") — reachable only on the
// pre-authentication connect dispatch, never at the tree. A handler with no serve
// bound (no own grant) answers DENY: "never absent" is a refusal, not "unbounded".
func (h treeHandler) callerPathAllowed(ctx *dispatchCtx, operation, path string) bool {
	if !ctx.hasCap {
		return true
	}
	bound, ok := h.p.serveBound(ctx.pattern)
	if !ok {
		return false
	}
	// Revision 14 §5 (F93): the caller's grant.resources read in its granter's frame,
	// resolved through the request's view; a granter that does not resolve refuses
	// (S-10: never a fallback to the local frame).
	frame, ok := linkGranterPeer(capResolve(ctx.included, h.p.store), h.p.localPeer, ctx.callerCap)
	if !ok || frame == "" {
		return false
	}
	return checkCallerPathIn(h.p.localPeer, frame, operation, path, ctx.callerCap, bound, ctx.pattern)
}

// isPatternPath reports whether a resource target is a §5.4 PATTERN rather than
// a concrete path. A resource-requiring operation takes a concrete path
// (0.8.2.20), and a trailing "/" is a listing request rather than a pattern —
// only a `*` makes it one.
func isPatternPath(t string) bool {
	for i := 0; i < len(t); i++ {
		if t[i] == '*' {
			return true
		}
	}
	return false
}

func (h treeHandler) get(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	// §3.3's ladder runs on the EFFECTIVE list (0.8.2.20), never on
	// resource.targets: a handler that counts the effective list and then
	// indexes targets[0] has implemented the arithmetic completely and is still
	// reading a path no authorization covered.
	eff, hasResource := effectiveTargets(p.localPeer, exec)
	switch {
	case !hasResource:
		// THE TWO EMPTIES ARE DISTINCT HERE, AND THE OPERATION'S OWN
		// SPECIFICATION IS WHAT SAYS SO. §3.3's "an empty effective list IS the
		// absent case" is scoped "for an operation that REQUIRES a resource"
		// (0.8.2.24, N7); `get` does not. For a resource-OPTIONAL operation
		// 0.8.2.25 (N10) decides the present-but-empty case by whether the
		// absent case is WIDER than the request — BROAD-RESULT refuses it,
		// OPTIONAL-FILTER answers it empty — and requires the operation to
		// declare which it is.
		//
		// EXTENSION-TREE §2.2a (v4.11) is that declaration: `get` is
		// resource-OPTIONAL and BROAD-RESULT, absent-case answer "the root
		// listing", self-excluded case "400 path_required". So both arms below
		// are pinned by text and neither is this peer's choice. (This branch
		// previously carried an ambiguity note arguing the absent case might owe
		// path_required too; it was routed as F86 and §2.2a answers it — the
		// behaviour is unchanged and the justification is no longer ours.)
		return h.buildListing(ctx, "/"+p.localPeer+"/")
	case len(eff) == 0:
		// The self-excluded request: `resource` PRESENT, every target carved out
		// by the caller's own exclude. Serving it the absent case "answers a
		// request for one excluded path with a listing of the tree"
		// (EXTENSION-TREE §2.2a) — the root listing is wider than what was
		// asked for, which is what BROAD-RESULT means.
		return errOutcome(400, "path_required", "tree: effective target list is empty")
	case len(eff) > 1:
		return errOutcome(400, "ambiguous_resource", "tree: more than one effective target")
	}
	target := eff[0]
	switch {
	case !pathFlexOK(target):
		return errOutcome(400, "invalid_path", target)
	case target == "" || target[len(target)-1] == '/':
		c, _ := canonicalize(p.localPeer, target)
		return h.buildListing(ctx, c)
	case isPatternPath(target):
		return errOutcome(400, "malformed_resource", target)
	default:
		path, _ := canonicalize(p.localPeer, target)
		// §6.3: the handler MUST verify the CALLER's capability covers the path
		// it is about to read. Not a secondary check — the dispatch-level check
		// never saw this path if the caller excluded it.
		if !h.callerPathAllowed(ctx, "get", path) {
			return errOutcome(403, "capability_denied", path)
		}
		e, ok := p.store.GetAt(path)
		if !ok {
			return errOutcome(404, "not_found", path)
		}
		var mode string
		if params, ok := paramsEntity(exec); ok {
			mode, _ = params.Text("mode")
		}
		if mode == "hash" {
			return okOutcome(mustEntity("system/hash", cbor.NewMap(cbor.Entry("hash", cbor.Bytes(e.Hash)))))
		}
		return okOutcome(e)
	}
}

// admitPut implements §6.3's `put` admission ladder (normative, 0.8.2.11).
//
// `put` is a RECEIPT path: the submitter authors the entity, the peer validates
// what it received (§1.8 item 1) and MUST NOT author a submitted entity's
// content_hash on the submitter's behalf. Two ordered steps:
//
//  1. STRUCTURE — the value is an entity when it is a map carrying a non-empty
//     text `type`, a PRESENT `data` (any CBOR value; null is a legal payload),
//     and a `content_hash` that is a well-formed system/hash whose total byte
//     length matches its format code (§1.2). Any failure → 400 invalid_request.
//     A well-formed hash naming a format code this peer cannot verify is the
//     separate §1.2 ingest-dispatch case → 400 unsupported_content_hash_format.
//  2. HASH — carried content_hash vs content_hash({type, data}). Disagreement
//     → 400 hash_mismatch.
//
// Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step 2's
// inputs are exactly what step 1 establishes, so a submission that is both
// malformed and mis-hashed is step 1's and answers invalid_request.
//
// Structural admission is not semantic validation — `data` is never checked
// against the type named by `type`. Step 1 asks *is this an entity*, never
// *is this a well-formed instance of its type*.
func admitPut(v cbor.Value) (Entity, outcome, bool) {
	bad := func(code, msg string) (Entity, outcome, bool) {
		return Entity{}, errOutcome(400, code, msg), false
	}
	// Step 1 — structure.
	if v.Kind != cbor.KindMap {
		return bad("invalid_request", "put: entity is not a map")
	}
	typV, ok := MapField(v, "type")
	if !ok || typV.Kind != cbor.KindText || typV.Text == "" {
		return bad("invalid_request", "put: entity.type absent, empty or not a text string")
	}
	data, ok := MapField(v, "data")
	if !ok {
		return bad("invalid_request", "put: entity.data absent")
	}
	chV, ok := MapField(v, "content_hash")
	if !ok || chV.Kind != cbor.KindBytes {
		return bad("invalid_request", "put: entity.content_hash absent or not a byte string")
	}
	code, n, err := entitycore.DecodeHashFormat(chV.Bytes)
	if err != nil {
		return bad("invalid_request", "put: entity.content_hash is not a well-formed system/hash")
	}
	digestLen, supported := entitycore.HashDigestLen(code)
	if !supported {
		// §1.2 / §4.7 row 5 — well-formed, but this peer cannot interpret it.
		// Deliberately NOT invalid_request: the shape is fine, the algorithm
		// is the thing we do not have.
		return bad("unsupported_content_hash_format", "put: unsupported content_hash_format")
	}
	if len(chV.Bytes) != n+digestLen {
		return bad("invalid_request", "put: content_hash length does not match its format code")
	}
	// Step 2 — hash.
	match, err := (entitycore.Entity{Type: typV.Text, Data: data}).VerifyContentHash(chV.Bytes)
	if err != nil || !match {
		return bad("hash_mismatch", "put: content_hash does not match content_hash({type, data})")
	}
	// The carried hash is the entity's address — recomputing it here would be
	// the authoring arm §6.3 forbids. It provably equals the computed value.
	return Entity{Type: typV.Text, Data: data, Hash: append([]byte(nil), chV.Bytes...)}, outcome{}, true
}

func (h treeHandler) put(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	// Same ladder as `get`, with the two empties COLLAPSED rather than split:
	// EXTENSION-TREE §2.2a (v4.11) declares `put` resource-REQUIRED, so §3.3's
	// "an empty effective list IS the absent case" applies in its unscoped form
	// and both empties answer `path_required`. That is the same table `get`'s
	// branch cites, read one row down — the field is per-operation and neither
	// answer is derivable from the handler's source.
	//
	// Note the code change 0.8.2.20 forced: this branch answered
	// `ambiguous_resource` for a MISSING target,
	// which 0.8.2.20 names as the exact inversion it forbids ("answering
	// ambiguous_resource for an absent resource inverts them"). The remedies
	// differ — *supply a resource* is not *disambiguate your request* — and the
	// code is what selects between them.
	eff, hasResource := effectiveTargets(p.localPeer, exec)
	switch {
	case !hasResource, len(eff) == 0:
		return errOutcome(400, "path_required", "tree: put requires a resource target")
	case len(eff) > 1:
		return errOutcome(400, "ambiguous_resource", "tree: more than one effective target")
	}
	target := eff[0]
	if !pathFlexOK(target) {
		return errOutcome(400, "invalid_path", target)
	}
	if isPatternPath(target) {
		return errOutcome(400, "malformed_resource", target)
	}
	path, _ := canonicalize(p.localPeer, target)
	if !h.callerPathAllowed(ctx, "put", path) {
		return errOutcome(403, "capability_denied", path)
	}
	// D6 (2026-10-11): writes and deletes under system/capability/revocations/ (and the
	// deleted withdrawals/ and successions/), and — revision 12, S-9 withdrawn — under
	// system/peer/…, are governed by the ordinary capability check above, like every
	// path — "capabilities govern all writes; there is no mechanism to forbid raw
	// tree:put, and there should not be" (landed §6.2). BEFORE: a grow-only reservation refused every caller there,
	// a restriction no token could lift.
	params, _ := paramsEntity(exec)
	rawEntity, hasEntity := params.Field("entity")
	expected, hasExpected := params.Bytes("expected_hash")
	current := p.store.HashAt(path)

	casOK := true
	if hasExpected {
		zero33 := make([]byte, 33)
		if bytesEqual(expected, zero33) {
			casOK = current == ""
		} else {
			casOK = current != "" && current == hexOf(expected)
		}
	}
	if !casOK {
		return errOutcome(409, "hash_mismatch", path)
	}
	if !hasEntity {
		return errOutcome(400, "unexpected_params", "put: missing entity")
	}
	entity, refusal, admitted := admitPut(rawEntity)
	if !admitted {
		return refusal
	}
	// (Revision 12: a `put` under system/peer/… — the former S-9 revocations/ and deny/
	// subtrees — is an ordinary authorized write of an entity with no type-specific
	// meaning. BEFORE: a system/peer/revocation bound there only as its key's verified
	// statement, and anything else was 403 permission_denied.)
	// S-10: a signature slot binds only a signature that verifies there (the check is
	// Store.bindWhen's). The signer it names is resolved from the content store, so the
	// signer's system/peer, from the request's view, is stored first — exactly the one
	// entity the statement names; it is what re-verifying the binding needs.
	if entity.Type == "system/signature" {
		if sh, ok := entity.Bytes("signer"); ok {
			if sp, ok := capResolve(ctx.included, p.store)(sh); ok && sp.Type == "system/peer" {
				p.store.PutEntity(sp)
			}
		}
	}
	if !p.store.Bind(path, entity) {
		return errOutcome(403, "permission_denied", "tree: a signature slot binds only a signature that verifies there, and never displaces a verified one (S-10)")
	}
	// S-10 rev 9: an operation that binds an entity also binds the verified signatures
	// its `included` carries OVER THAT ENTITY. The only carried material put persists.
	p.bindCarriedSignatures(entity, ctx.included)
	return okOutcome(mustEntity("system/hash", cbor.NewMap(cbor.Entry("hash", cbor.Bytes(entity.Hash)))))
}

// ── capability handler (§6.2) ───────────────────────────────────────────────

type capabilityHandler struct{ p *Peer }

func (h capabilityHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	switch op {
	case "request":
		return h.request(ctx)
	case "delegate":
		return h.delegate(ctx)
	case "revoke":
		return h.revoke(ctx)
	case "configure":
		return h.configure(ctx)
	default:
		return op501(op)
	}
}

func isZeroHash(h []byte) bool {
	for _, b := range h {
		if b != 0 {
			return false
		}
	}
	return true
}

// reqGrants is the request's `grants` field VERBATIM — the zero Value when absent —
// so mintReadabilityRefusal sees an absent or non-array value and refuses it (Q-R
// R3). It used to substitute [] for either, and an empty token was minted.
func reqGrants(params Entity) cbor.Value {
	g, _ := params.Field("grants")
	return g
}

// mintBounded mints a token bounded as a subset of callerCap (§6.2 subset). It is
// the one mint path of `request` and `delegate`, so §3.6 rule 1's refusal of a
// `peers` value that is not `*` or a peer-id sits here, before the subset check: a
// minted capability carries only peer-ids (0.8.3.21).
// grantsWithinCapability is §6.2's `request` subset test — every requested grant is a
// subset (grantSubset, §5.6) of some grant of the caller's presented capability — and
// S-15 (revision 11) applies the SAME test to every mint at a caller's request:
// `request`/`delegate`, a handler's grant at `register`, and a policy entry's grants at
// `configure`. An empty list is trivially within. Self-issued mint: granter = local
// peer, so both frames are local.
func grantsWithinCapability(localPeer string, grantsV cbor.Value, callerCap Entity) bool {
	return grantsWithin(localPeer, grantsV, grantsOfToken(callerCap))
}

// grantsWithin: every grant of grantsV is a subset of some grant in parentGrants.
func grantsWithin(localPeer string, grantsV cbor.Value, parentGrants []grantRec) bool {
	for _, cg := range asList(grantsV) {
		c := parseGrant(cg)
		hit := false
		for _, pg := range parentGrants {
			if grantSubset(localPeer, localPeer, localPeer, c, pg) {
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

// policyCeiling is the matched policy entry `request` is bounded by (landed §6.2
// request steps 2–4): its grants (step 3's per-peer ceiling) and its ttl_ms (step 4's
// MIN_DEFINED term). nil = no entry matched, and step 3 "only enforces bounds that
// exist".
type policyCeiling struct {
	grants []grantRec
	entry  Entity
}

// mintBound is what a mint's grants must be a subset of: for `request`, the caller's
// presented capability (§6.2 step 3); for `delegate`, the PARENT LINK (§3.6/§6.2
// 0.8.3.26: "grants are a subset of parent's" — ⊆, equal admitted), whose own expiry
// is a term too.
type mintBound struct {
	within     func(cbor.Value) bool
	parentTerm struct {
		v  uint64
		ok bool
	}
}

func (h capabilityHandler) mintBounded(ctx *dispatchCtx, reqGrantsV cbor.Value, granteeHash, parent []byte, ceiling *policyCeiling, bound mintBound) outcome {
	p := h.p
	if refusal, refused := mintReadabilityRefusal(reqGrantsV); refused {
		return refusal // P-2: before the subset bound
	}
	if refusal, refused := mintPeersRefusal(reqGrantsV); refused {
		return refusal
	}
	if !ctx.hasCap || !bound.within(reqGrantsV) {
		return errOutcome(403, "scope_exceeds_authority", "")
	}
	// The matched entry's grants are the second upper bound. An EMPTY entry is the
	// ceiling of nothing: every non-empty request fails (CAP-2).
	if ceiling != nil && !grantsWithin(p.localPeer, reqGrantsV, ceiling.grants) {
		return errOutcome(403, "scope_exceeds_authority", "")
	}
	// §5.6 MIN_DEFINED temporal ceiling (CAP-5/CAP-6). Sample created_at ONCE and
	// convert the duration terms against that same instant.
	//
	// Note what this is NOT: an authorization decision. An over-long ttl_ms from a
	// bounded caller MINTS a clamped token and returns 200 — "rejecting it is
	// non-conformant" (§5.6). The bound exists because `request` mints a ROOT token
	// (parent: null), so §5.6's parent-child attenuation never reaches it; without
	// this clamp, temporal attenuation is the one dimension a requester could
	// escape, and policy withdrawal would have no bounded latency.
	createdAt := nowMillis()
	params, _ := paramsEntity(ctx.exec)
	// §6.2 `configure` (0.8.3.26): a mint under a LIVE entry is no later than the
	// entry's own expires_at (set by `configure` from its caller's token). A dead entry
	// grants nothing (its ceiling is empty, requestCeiling) and contributes no term.
	policyTTL, entryExpiry := term(0, false), term(0, false)
	if ceiling != nil && ceiling.entry.Type == "system/capability/policy-entry" && p.policyEntryLive(ceiling.entry) {
		policyTTL = term(durationTerm(createdAt, ceiling.entry, "ttl_ms")) // duration -> absolute
		entryExpiry = term(ceiling.entry.Uint("expires_at"))
	}
	expiresAt, hasExpiry := minDefinedExpiry(
		bound.parentTerm,           // absolute (delegate)
		term(callerCapExpiry(ctx)), // absolute
		policyTTL,                  // created_at + policy_entry.ttl_ms
		entryExpiry,                // absolute
		term(durationTerm(createdAt, params, "ttl_ms")), // duration -> absolute
	)
	var expiryPtr *uint64
	if hasExpiry {
		expiryPtr = &expiresAt
	}
	token, sig := p.mintTokenAt(createdAt, granteeHash, reqGrantsV, parent, expiryPtr)
	return okOutcome(
		mustEntity("system/capability/grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(token.Hash)))),
		token,
		p.identity.PeerEntity(),
		sig,
	)
}

func (h capabilityHandler) request(ctx *dispatchCtx) outcome {
	exec := ctx.exec
	params, _ := paramsEntity(exec)
	author, ok := exec.Bytes("author")
	if !ok {
		return errOutcome(403, "capability_denied", "")
	}
	within := func(g cbor.Value) bool { return grantsWithinCapability(h.p.localPeer, g, ctx.callerCap) }
	return h.mintBounded(ctx, reqGrants(params), author, nil, h.p.requestCeiling(ctx, author), mintBound{within: within})
}

// requestCeiling resolves the caller's matched policy entry with the SAME function the
// handshake uses (exact hex, then the Base58 peer-id, then `default`). The caller's
// peer-id comes from its system/peer in the request's view; an author that does not
// resolve there is matched by hex and `default` only. An entry whose grants cannot be
// read (a token-shaped entry whose signature does not verify) bounds to nothing —
// fail closed, never "no entry".
// BEFORE (until the rev-11 fix-up, 2026-10-11): `request` was bounded by the caller's
// presented capability alone; the matched entry's grants and ttl_ms were never read.
func (p *Peer) requestCeiling(ctx *dispatchCtx, author []byte) *policyCeiling {
	who := Entity{Hash: author}
	pid := ""
	if sp, ok := capResolve(ctx.included, p.store)(author); ok && sp.Type == "system/peer" {
		who = sp
		pid, _ = peerIDOf(sp)
	}
	entry, matched := p.matchedPolicyEntry(who, pid)
	if !matched {
		return nil
	}
	c := &policyCeiling{entry: entry}
	if g, ok := p.seedEntryGrants(entry); ok {
		for _, el := range g.Array {
			c.grants = append(c.grants, parseGrant(el))
		}
	}
	return c
}

func (h capabilityHandler) delegate(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	params, _ := paramsEntity(exec)
	author, _ := exec.Bytes("author")
	ph, hasParent := params.Bytes("parent")
	switch {
	case !hasParent:
		return errOutcome(400, "unexpected_params", "delegate: parent required")
	case isZeroHash(ph):
		return errOutcome(400, "unexpected_params", "delegate: zero parent")
	case !bytesEqual(author, p.identity.IdentityHash()):
		return errOutcome(501, "unsupported_operation", "delegate: same-peer-only in v1")
	}
	// Landed §6.2 `delegate`: "the caller holds the parent directly (`parent.grantee ==
	// caller's authenticated identity`), and ... grants are a subset of parent's" (⊆:
	// grantSubset is non-strict, so a child equal to its parent link is admitted).
	// The parent resolves through the request's view (S-10); one that does not resolve,
	// or is not a token, or whose granter frame does not resolve, cannot be held — 403
	// capability_denied, as is a parent whose grantee is not the caller (by hash). The
	// child's grants are bounded by the PARENT LINK's grants in the parent's granter
	// frame (§5.5a), never by the caller's presented capability; excess is 403
	// scope_exceeds_authority (the mint-excess code, after the 400 readability arms).
	// BEFORE (until 2026-10-12): parent.grantee was never compared, the child was bounded
	// by the presented capability, and a parent that did not resolve was minted under
	// with no parent expiry term (parentExpiry, deleted).
	resolve := capResolve(ctx.included, p.store)
	parent, ok := resolve(ph)
	if !ok || parent.Type != "system/capability/token" {
		return errOutcome(403, "capability_denied", "delegate: the parent does not resolve")
	}
	if pg, ok := parent.Bytes("grantee"); !ok || !bytesEqual(pg, author) {
		return errOutcome(403, "capability_denied", "delegate: the caller does not hold the parent")
	}
	parentFrame, ok := linkGranterPeer(resolve, p.localPeer, parent)
	if !ok || parentFrame == "" {
		return errOutcome(403, "capability_denied", "delegate: the parent's granter does not resolve")
	}
	pgrants := grantsOfToken(parent)
	b := mintBound{within: func(g cbor.Value) bool {
		for _, cg := range asList(g) {
			c := parseGrant(cg)
			hit := false
			for _, pgr := range pgrants {
				if grantSubset(p.localPeer, p.localPeer, parentFrame, c, pgr) {
					hit = true
					break
				}
			}
			if !hit {
				return false
			}
		}
		return true
	}}
	b.parentTerm = term(parent.Uint("expires_at"))
	return h.mintBounded(ctx, reqGrants(params), author, ph, nil, b)
}

// revoke is landed §6.2 *Authorization on `revoke`*: the caller's presented capability
// covers `system/capability:revoke` (the ordinary check, run by dispatch before this) —
// "no carve-out, no granter-identity check" — and (revisions 13/14 S-7) its RESOURCE is
// the marker it writes: one grant of the caller's capability must cover the handler,
// the operation AND `system/capability/revocations/{hex(target)}`, its resources read in
// the capability's granter frame, else 403 capability_denied. It writes one marker
// there under the capability handler's own grant and answers 200; a marker already
// bound is never overwritten (a repeat revoke is idempotent).
//
// The marker is the landed shape (revision 13 §0.4: "a marker is a write revoke's
// authority caused, and it is kept, as landed"): `token` and `revoked_at`, handler-set.
// BEFORE (revision 12, until 2026-10-12): the marker also carried `expires_at`, the
// earliest expiry on the target's chain (chainEarliestExpiry, deleted) — discarding a
// marker at that instant revives the chain if the clock is set back.
// BEFORE (until 2026-10-12): any grant covering system/capability:revoke revoked any
// token; `resources` was not consulted unless the EXECUTE carried a resource.
func (h capabilityHandler) revoke(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	params, _ := paramsEntity(exec)
	tokenH, ok := params.Bytes("token")
	switch {
	case !ok:
		return errOutcome(400, "unexpected_params", "revoke: missing token")
	case isZeroHash(tokenH):
		return errOutcome(400, "unexpected_params", "revoke: zero token")
	}
	markerRel := "system/capability/revocations/" + hexOf(tokenH)
	if ctx.hasCap {
		frame, ok := linkGranterPeer(capResolve(ctx.included, p.store), p.localPeer, ctx.callerCap)
		probe := MakeExecute("revoke", "/"+p.localPeer+"/system/capability", "revoke", EmptyParams(),
			withResource(ResourceTarget(markerRel)))
		if !ok || frame == "" ||
			!checkPermission(p.localPeer, frame, probe, ctx.callerCap, "/"+p.localPeer+"/system/capability", nil) {
			return errOutcome(403, "capability_denied", "revoke: the capability does not cover "+markerRel)
		}
	}
	path := revocationMarkerPath(p.localPeer, tokenH)
	if !p.ownPut(ctx, path) {
		return errOutcome(403, "permission_denied", "revoke: outside the capability handler's own grant")
	}
	marker := mustEntity("system/capability/revocation", cbor.NewMap(
		cbor.Entry("token", cbor.Bytes(tokenH)),
		cbor.Entry("revoked_at", cbor.Uint(nowMillis())),
	))
	p.store.BindIfAbsent(path, marker)
	return okOutcome(EmptyParams())
}

func (h capabilityHandler) configure(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	params, _ := paramsEntity(exec)
	pp, ok := params.Text("peer_pattern")
	if !ok {
		return errOutcome(400, "unexpected_params", "configure: missing peer_pattern")
	}
	// §6.2's classification order (post-0.8.3.24 proposal rev 1, X-7), verbatim; the
	// first step that applies decides:
	//   1. `default` → the default entry;
	//   2. is_canonical_peer_id(p) → the Base58 form;
	//   3. non-empty, every character a lowercase hex digit → the hex form if it is
	//      `00` + 64 hex digits (X-1: the identity hash is a FLOOR hash on every home,
	//      §4.5a item 1a, so 66 characters whatever the active format), else 400
	//      invalid_request;
	//   4. decode_peer_id(p) decodes → 400 unsupported_key_type;
	//   5. anything else → 400 invalid_request.
	// is_peer_id's 46-character floor (a §5.4 path-segment pre-filter) is NOT asked.
	// BEFORE (2026-10-05): the hex test was "66 lowercase hex" with no `00` prefix (so
	// "01"+64 hex was STORED; V-5 had sized it by the active format), the Base58 arm
	// asked is_peer_id first (Base58(01 00 ‖ 31 B), 44 chars, → invalid_request), and a
	// 98-char lowercase hex with no `0` fell to the Base58 arm (→ unsupported_key_type).
	switch {
	case pp == "default":
	case isCanonicalPeerID(pp):
	case pp != "" && allHexLower(pp):
		if !isPolicyHexForm(pp) {
			return errOutcome(400, "invalid_request", "configure: a hex peer_pattern is 00 + 64 lowercase hex")
		}
	default:
		if _, err := entitycore.ParsePeerID(pp); err == nil {
			return errOutcome(400, "unsupported_key_type", "configure: peer_pattern")
		}
		return errOutcome(400, "invalid_request", "configure: peer_pattern is none of §6.2's forms")
	}
	// §3.6 rule 1 (0.8.3.21): the entry's grants are stored policy, and stored
	// policy carries only peer-ids — `*`, or the one form §1.5 admits.
	g := reqGrants(params) // required: absent or non-array is 400 (Q-R R3)
	if refusal, refused := mintReadabilityRefusal(g); refused {
		return refusal // P-2
	}
	if refusal, refused := mintPeersRefusal(g); refused {
		return refusal
	}
	// S-15 (revision 11): the entry's grants ⊆ the caller's PRESENTED capability, by the
	// `request` subset test, else 403 scope_exceeds_authority. An empty `grants` stays
	// valid (landed CAP-2 — the withdrawal form). A configure the peer makes itself (no
	// caller capability) is its own act and is not bounded. BEFORE (until 2026-10-11):
	// no bound against the caller — a configure-only token minted any policy.
	if ctx.hasCap && !grantsWithinCapability(p.localPeer, g, ctx.callerCap) {
		return errOutcome(403, "scope_exceeds_authority", "configure: the entry grants more than the caller's capability covers")
	}
	// Revision 14 S-15 rules 2–3 (B3): the entry carries `expires_at` = the presented
	// capability's (none if it has none) and `parent` = its content hash, both set by
	// the peer — a caller-supplied value of either is discarded. An entry the peer
	// writes itself (no caller) carries neither.
	// BEFORE (until 2026-10-12): the caller's params were stored verbatim.
	var pairs []cbor.Pair
	for _, kv := range params.Data.Map {
		if kv.Key.Kind == cbor.KindText && (kv.Key.Text == "expires_at" || kv.Key.Text == "parent") {
			continue
		}
		pairs = append(pairs, kv)
	}
	if ctx.hasCap {
		if ex, ok := ctx.callerCap.Uint("expires_at"); ok {
			// §6.2 rule 2 (0.8.3.26): an entry whose expires_at is not later than the
			// mint time is refused and not written.
			if ex <= nowMillis() {
				return errOutcome(403, "capability_expired", "configure: the presented capability's expires_at is not later than the mint")
			}
			pairs = append(pairs, cbor.Entry("expires_at", cbor.Uint(ex)))
		}
		pairs = append(pairs, cbor.Entry("parent", cbor.Bytes(ctx.callerCap.Hash)))
	}
	entry := mustEntity("system/capability/policy-entry", cbor.NewMap(pairs...))
	path := "/" + p.localPeer + "/system/capability/policy/" + pp
	plan, ok := p.chainPersistPlan(ctx)
	if !ok || !p.ownPut(ctx, path) || !p.ownPutAll(ctx, plan.slots()) {
		return errOutcome(403, "permission_denied", "configure: outside the capability handler's own grant")
	}
	plan.apply(p)
	p.store.Bind(path, entry)
	return okOutcome(EmptyParams())
}

// ── handlers handler (§6.2 / §6.13(a)) — register/unregister ────────────────

type handlersHandler struct{ p *Peer }

func (h handlersHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	switch op {
	case "register":
		return h.register(ctx)
	case "unregister":
		return h.unregister(ctx)
	default:
		return op501(op)
	}
}

// registerPattern derives the install pattern from resource.targets[0].
func registerPattern(exec Entity) (string, outcome, bool) {
	target, ok := execResourceTarget(exec)
	if !ok {
		return "", errOutcome(400, "ambiguous_resource", "register/unregister require exactly one resource target"), false
	}
	prefix := "system/handler/"
	if !startsWith(prefix, target) || len(target) == len(prefix) {
		return "", errOutcome(400, "invalid_resource", "resource target MUST be system/handler/{pattern}"), false
	}
	return target[len(prefix):], outcome{}, true
}

// isReservedSystemPattern reports whether pattern falls under the reserved
// system/* namespace (§6.2: user-installed handlers MUST NOT register there).
func isReservedSystemPattern(pattern string) bool {
	return pattern == "system" || startsWith("system/", pattern)
}

func (h handlersHandler) register(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	pattern, bad, ok := registerPattern(exec)
	if !ok {
		return bad
	}
	if isReservedSystemPattern(pattern) {
		return errOutcome(403, "forbidden_pattern", "section 6.2: user-installed handlers MUST NOT register at system/* paths: "+pattern)
	}
	req, ok := paramsEntity(exec)
	if !ok {
		return errOutcome(400, "unexpected_params", "register: missing params")
	}
	if req.Type != "system/handler/register-request" {
		return errOutcome(400, "unexpected_params", "register expects register-request, got "+req.Type)
	}
	abs := func(rel string) string { return "/" + p.localPeer + "/" + rel }
	interfaceRel := "system/handler/" + pattern

	manifest, _ := req.Field("manifest")
	name := pattern
	if n, ok := MapField(manifest, "name"); ok && n.Kind == cbor.KindText {
		name = n.Text
	}
	operations := emptyMap()
	if o, ok := MapField(manifest, "operations"); ok {
		operations = o
	}
	exprPath, hasExpr := MapField(manifest, "expression_path")
	internalScope, hasInternal := MapField(manifest, "internal_scope")

	maxScope, hasMax := MapField(manifest, "max_scope")

	// §6.13 `grant_scope = requested_scope or internal_scope or []` (revision 14 S-15:
	// no default self-grant, for any registrant, the peer included): absent falls
	// through, an explicit `[]` is kept ("MAY be empty — a valid scoping"). Whatever a
	// CALLER's handler gets is ⊆ the caller's presented capability (the `request`
	// subset test), else 403 scope_exceeds_authority, before anything is written.
	// BEFORE (rev 11 until 2026-10-12): a handler the peer registered itself with no
	// scope received the default self-grant (the whole local store); before rev 11,
	// every registrant's did.
	grantScope := valList()
	if rs, ok := req.Field("requested_scope"); ok && rs.Kind == cbor.KindArray {
		grantScope = rs
	} else if hasInternal && internalScope.Kind == cbor.KindArray {
		grantScope = internalScope
	}
	if ctx.hasCap && !grantsWithinCapability(p.localPeer, grantScope, ctx.callerCap) {
		return errOutcome(403, "scope_exceeds_authority", "register: the handler's grant exceeds the caller's capability")
	}

	// (3a) the self-issued handler grant, minted (not yet bound). Revision 14 S-15
	// rules 2–3 (B2): a grant minted at a caller's request carries `expires_at` = the
	// presented capability's (none if it has none) and `parent` = its content hash, set
	// by the peer. The peer's own registration carries neither.
	var parentH []byte
	var expiry *uint64
	createdAt := nowMillis()
	if ctx.hasCap {
		parentH = ctx.callerCap.Hash
		if ex, ok := ctx.callerCap.Uint("expires_at"); ok {
			// §6.2 rule 2 (0.8.3.26): a mint whose expires_at is not later than its
			// created_at is refused — a peer never stores a grant that is already empty.
			if ex <= createdAt {
				return errOutcome(403, "capability_expired", "register: the presented capability's expires_at is not later than the mint")
			}
			expiry = &ex
		}
	}
	token, sig := p.mintTokenAt(createdAt, p.identity.IdentityHash(), grantScope, parentH, expiry)

	// Every path register binds is checked against the handlers handler's own grant
	// FIRST, so a refusal writes nothing (B1). The presented chain is persisted with it
	// (B5).
	plan, planOK := p.chainPersistPlan(ctx)
	writes := []string{abs(pattern), abs(interfaceRel), abs("system/capability/grants/" + pattern),
		abs("system/signature/" + hexOf(token.Hash))}
	if types, ok := req.Field("types"); ok && types.Kind == cbor.KindMap {
		for _, kv := range types.Map {
			if kv.Key.Kind == cbor.KindText {
				writes = append(writes, abs("system/type/"+kv.Key.Text))
			}
		}
	}
	if !planOK || !p.ownPutAll(ctx, writes) || !p.ownPutAll(ctx, plan.slots()) {
		return errOutcome(403, "permission_denied", "register: outside the handlers handler's own grant")
	}

	// (1) handler manifest at the pattern path.
	handlerPairs := []cbor.Pair{cbor.Entry("interface", cbor.Text(interfaceRel))}
	if hasExpr && exprPath.Kind == cbor.KindText {
		handlerPairs = append(handlerPairs, cbor.Entry("expression_path", exprPath))
	}
	if hasInternal {
		handlerPairs = append(handlerPairs, cbor.Entry("internal_scope", internalScope))
	}
	// max_scope is the handler's SERVE BOUND (§6.3, 0.8.3.2): it must survive onto
	// the handler entity or serveBound cannot see it. This bind dropped it until
	// 2026-10-01 — declared in the type floor and carried nowhere.
	if hasMax && maxScope.Kind == cbor.KindArray {
		handlerPairs = append(handlerPairs, cbor.Entry("max_scope", maxScope))
	}
	// constraint_keys (S-13 rev 4): the constraint keys the handler enforces, carried
	// from the manifest onto the stored system/handler where the dispatcher reads them
	// (declaredConstraintKeys). Absent = none.
	if ck, ok := MapField(manifest, "constraint_keys"); ok && ck.Kind == cbor.KindArray {
		handlerPairs = append(handlerPairs, cbor.Entry("constraint_keys", ck))
	}
	p.store.Bind(abs(pattern), mustEntity("system/handler", cbor.NewMap(handlerPairs...)))

	// (2) associated types at system/type/{type_name}.
	if types, ok := req.Field("types"); ok && types.Kind == cbor.KindMap {
		for _, kv := range types.Map {
			if kv.Key.Kind != cbor.KindText {
				continue
			}
			data := kv.Val
			if data.Kind != cbor.KindMap {
				data = cbor.NewMap(cbor.Entry("def", kv.Val))
			}
			p.store.Bind(abs("system/type/"+kv.Key.Text), mustEntity("system/type", data))
		}
	}

	// (3) the handler grant + (4) its signature at §3.5, with the chain its `parent`
	// names (B5) persisted first, so the grant's parent resolves the moment it binds.
	plan.apply(p)
	p.store.Bind(abs("system/capability/grants/"+pattern), token)
	p.store.Bind(abs("system/signature/"+hexOf(token.Hash)), sig)

	// (5) handler interface entity (discovery index).
	p.store.Bind(abs(interfaceRel), mustEntity("system/handler/interface", cbor.NewMap(
		cbor.Entry("pattern", cbor.Text(pattern)),
		cbor.Entry("name", cbor.Text(name)),
		cbor.Entry("operations", operations),
	)))

	tokenData, _ := token.Field("grants")
	_ = tokenData
	return okOutcome(mustEntity("system/handler/register-result", cbor.NewMap(
		cbor.Entry("pattern", cbor.Text(pattern)),
		cbor.Entry("grant", token.Data),
	)))
}

func (h handlersHandler) unregister(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	pattern, bad, ok := registerPattern(exec)
	if !ok {
		return bad
	}
	abs := func(rel string) string { return "/" + p.localPeer + "/" + rel }
	// §6.2 `unregister` (0.8.3.26): "a path that holds no `system/handler` entity
	// answers 404 not_registered and nothing is unbound" — so unregister never removes a
	// revocation marker or a policy entry.
	if h, ok := p.store.GetAt(abs(pattern)); !ok || h.Type != "system/handler" {
		return errOutcome(404, "not_registered", "unregister: no system/handler at "+pattern)
	}
	if !p.ownPutAll(ctx, []string{abs("system/capability/grants/" + pattern), abs(pattern), abs("system/handler/" + pattern)}) {
		return errOutcome(403, "permission_denied", "unregister: outside the handlers handler's own grant")
	}
	// D6 (2026-10-11): the unregister guard on the grow-only subtrees is removed with the
	// reservation; unregister is authorized by the capability check alone, like register.
	// Rev 5 (§6.2/§6.13(a)): unregister unbinds the manifest, the interface and the
	// grant at system/capability/grants/{pattern}, and REMOVES NO SIGNATURE — a
	// signature is not authority (markers are, S-7) and a verified binding is never
	// displaced (S-10). BEFORE (until 2026-10-08): it unbound the signature over
	// whatever token grants/{pattern} named at the time, a path anyone holding a
	// capability on it can rebind — so rebinding it to another token the peer signed,
	// then unregistering, deleted that token's verified signature.
	p.store.Unbind(abs("system/capability/grants/" + pattern))
	p.store.Unbind(abs(pattern))
	p.store.Unbind(abs("system/handler/" + pattern))
	return okOutcome(EmptyParams())
}

// ── §7a conformance handlers (system/validate namespace) ────────────────────

type echoHandler struct{ p *Peer }

func (h echoHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	if op != "echo" {
		return op501(op)
	}
	p, ok := paramsEntity(ctx.exec)
	if !ok {
		return errOutcome(400, "invalid_params", "echo requires a params entity")
	}
	return okOutcome(p)
}

type dispatchOutboundHandler struct{ p *Peer }

// maxDeadlineMs is the largest deadline_ms this peer honours (10 minutes). §7a.1b
// requires refusing what cannot be honoured, not any particular ceiling.
const maxDeadlineMs = 10 * 60 * 1000

func (h dispatchOutboundHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	if op != "dispatch" {
		return op501(op)
	}
	p := h.p
	params, ok := paramsEntity(ctx.exec)
	if !ok {
		return errOutcome(400, "invalid_params", "dispatch-outbound requires a params entity")
	}
	target, _ := params.Text("target")
	operation, _ := params.Text("operation")
	value, hasValue := params.Field("value")
	capability, hasCap := params.SubEntity("reentry_capability")
	// GUIDE-CONFORMANCE §7a.1: PLURAL carriers [0.8.2.19]. Arrays, and the
	// single-granter case is an array of ONE. They were singular, which made
	// §1.4's multi-signature-root rule ungateable on the wire: driving it needs
	// two granter identities and two signatures, and a single-credential carrier
	// cannot express that input.
	granterPeers, hasGranters := params.SubEntities("reentry_granters")
	capSigs, hasSigs := params.SubEntities("reentry_cap_signatures")
	// ⚠ TRANSITIONAL: the SINGULAR spellings are still accepted, as an array of
	// one, because THE RENAME IS NOT INDEPENDENT OF THE ORACLE PIN. The pinned
	// oracle (78db4a9, executed set 7aa6f3de…, 778 checks) is what all 46 tracked
	// reports are measured against and it sends the SINGULAR names; a plural-only
	// peer reads the triple as absent there, takes the ambient arm, and refuses —
	// measured, 2 of 778 severities moving PASS -> FAIL on `dispatch_outbound_reentry`
	// and `t1_2_concurrent_reentry`. Accepting both keeps the cohort 0-FAIL at BOTH
	// check sets, which is strictly better evidence than either alone.
	//
	// ⛔ REMOVE THIS FALLBACK AT THE ORACLE RE-PIN, and not before. The exit
	// condition is that `tools/oracle-pin.env`'s `ref` names an oracle whose
	// dispatch-outbound probe sends the plural carriers; at that point the singular
	// spelling is dead wire vocabulary and keeping it would be an untested branch.
	if !hasGranters {
		if g, ok := params.SubEntity("reentry_granter"); ok {
			granterPeers, hasGranters = []Entity{g}, true
		}
	}
	if !hasSigs {
		if s, ok := params.SubEntity("reentry_cap_signature"); ok {
			capSigs, hasSigs = []Entity{s}, true
		}
	}
	// The triple is ALL-OR-NONE (GUIDE-CONFORMANCE §7a.1): supplying all three
	// selects the PRESENTED arm, omitting all three selects the AMBIENT arm, and a
	// PARTIAL set is 400 invalid_params — a partial credential is malformed, not
	// ambient. An empty array is partial, not present: it carries no credential.
	nPresent := 0
	for _, present := range []bool{hasCap, hasGranters && len(granterPeers) > 0, hasSigs && len(capSigs) > 0} {
		if present {
			nPresent++
		}
	}
	if !hasValue {
		return errOutcome(400, "invalid_params", "dispatch-outbound requires value")
	}
	// GUIDE-CONFORMANCE §7a.1b (R-h): an optional per-request deadline for THIS
	// invocation's outbound reentry EXECUTE, independent of the triple's
	// all-or-none rule. 0 or a non-integer is 400 invalid_params; a value this peer
	// cannot honour is 400 invalid_params too — "It MUST NOT apply a different
	// value" — so a value above the ceiling is refused, never clamped.
	var deadline time.Duration
	if dv, present := params.Field("deadline_ms"); present {
		ms, isUint := params.Uint("deadline_ms")
		if dv.Kind != cbor.KindUint || !isUint || ms == 0 {
			return errOutcome(400, "invalid_params", "deadline_ms must be a positive integer")
		}
		if ms > maxDeadlineMs {
			return errOutcome(400, "invalid_params", "deadline_ms exceeds what this peer can honour")
		}
		deadline = time.Duration(ms) * time.Millisecond
	}
	if nPresent != 0 && nPresent != 3 {
		return errOutcome(400, "invalid_params", "dispatch-outbound reentry authority is all-or-none")
	}
	hasCred := nPresent == 3
	inner := mustEntity("primitive/any", value)
	// `target` arrives as any of §1.4's three spellings and the validator sends the
	// SCHEMED ABSOLUTE form (`entity://{peer}/system/validate/echo`). Both the
	// handler-pattern dimension and the resource target want the PEER-RELATIVE path
	// — §1.4's PD-2 block says so for Dimension 1, and a resource target carrying a
	// scheme is not a path at all. It was latent while nothing consulted it.
	relTarget := peerRelativeOf(p.localPeer, target)
	resource := ResourceTarget("system/handler/" + relTarget)

	// §1.4 PD-2: check_permission runs BEFORE the sub-dispatch leaves the peer,
	// all four dimensions, on THIS handler's own grant — with a target-minted
	// credential relaxing Dimension 4 and nothing else. Consulting only the
	// presented credential here is the §6.8 confused-deputy bypass.
	//
	// The target peer is the connection's remote: on the §6.11 reentry seam the
	// uri is peer-relative and the destination is decided by the connection, so
	// extract_peer of that uri would answer the LOCAL peer and Dimension 4 would
	// pass vacuously.
	// ctx.pattern is the ABSOLUTE resolved pattern (`/{local}/system/validate/...`)
	// because §6.6's tree walk works on absolute store keys, while the grant path
	// is `{local}/system/capability/grants/{PEER-RELATIVE pattern}`. Concatenating
	// the absolute form yields a doubled peer segment, the lookup misses, and the
	// handler fails closed with "no handler grant" on a peer whose grant is right
	// there — a 403 that reads as an authority verdict and is a path bug.
	//
	// R-d (0.8.3.13) SUPERSEDES the in-body absent-grant branch that stood here
	// (`403 capability_denied`, .31 recipe R5): dispatch now validates the grant
	// before this handler runs and answers 403 permission_denied, so the branch was
	// unreachable. The grant is the one dispatch VALIDATED, read from the context —
	// which is also what ".31's C7(b), carry it rather than re-read it" asked for.
	ownGrant := ctx.ownGrant
	// §7a.2a: the presented-authority arm verifies against a BUNDLE MERGED FROM THE
	// PARENT ENVELOPE'S `included`. The credential, its granters and its link
	// signatures arrive NESTED IN PARAMS (GUIDE-CONFORMANCE §7a.2a ratified shape
	// (a), in-band), so they are not in `ctx.included` and a verifier handed
	// `ctx.included` alone cannot resolve a single link — every credential then
	// reads as invalid, the relaxation never happens, and the legitimate reentry is
	// refused 403.
	bundle := make(Included, len(ctx.included)+len(granterPeers)+len(capSigs)+1)
	for k, v := range ctx.included {
		bundle[k] = v
	}
	if hasCred {
		bundle.Add(capability)
		for _, e := range granterPeers {
			bundle.Add(e)
		}
		for _, e := range capSigs {
			bundle.Add(e)
		}
	}
	// §1.4: `target_peer = extract_peer(uri, local_peer_id)`. The validator sends
	// the absolute form, so the URI names the target and this is literal. Where the
	// uri is PEER-RELATIVE there is no peer in it to extract and the §6.11 seam's
	// destination is the connection's remote, so that is the fallback — without it
	// Dimension 4 would pass vacuously on the default `{include: [local]}` and the
	// exemption would never be exercised.
	targetPeer := extractPeer(p.localPeer, target)
	if targetPeer == p.localPeer && ctx.conn.helloPeerID != "" {
		targetPeer = ctx.conn.helloPeerID
	}
	if !checkOutboundSubDispatch(p.localPeer, targetPeer, relTarget, operation,
		p.store, ownGrant, resource, capability, hasCred, bundle) {
		// §7a.1a: the surfaced code is the AUTHORIZATION domain's code. A generic
		// transport- or gateway-class code here would launder an authorization
		// verdict into a route fault, and the ambient and presented branches would
		// then disagree about what the same gate decided.
		return errOutcome(403, "capability_denied", "outbound sub-dispatch not authorized by the handler grant")
	}

	env, ok, timedOut := p.outboundDispatch(ctx.conn, target, operation, inner, capability, granterPeers, capSigs, resource, deadline)
	if timedOut {
		// §6.11(c) expiry surfaces as recv_timeout (§7a.1b).
		return errOutcome(503, "recv_timeout", "outbound reentry exceeded deadline_ms")
	}
	if !ok {
		// §3.3's 503 default (post-0.8.3.24 proposal rev 1, X-10): with no §6.11 seam on
		// this connection the 503 is generic, `service_unavailable`; a seam whose transport
		// closed before the response is §6.12's more-specific `connection_broken`.
		// BEFORE (2026-10-05): both were `no_outbound_seam`, a code no specification
		// defines.
		if ctx.conn.outbound == nil || (deadline > 0 && ctx.conn.outboundWithin == nil) {
			return errOutcome(503, "service_unavailable", "no live section 6.11 reentry connection")
		}
		return errOutcome(503, "connection_broken", "the section 6.11 reentry connection closed before the response")
	}
	status, _ := env.Root.Uint("status")
	resultCbor, hasResult := env.Root.Field("result")
	if !hasResult {
		resultCbor = emptyMap()
	}
	return okOutcome(mustEntity("primitive/any", cbor.NewMap(
		cbor.Entry("status", cbor.Uint(status)),
		cbor.Entry("result", resultCbor),
	)))
}

// ── small helpers ───────────────────────────────────────────────────────────

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// isPolicyHexForm is §6.2's hex peer_pattern form (post-0.8.3.24 proposal rev 1,
// X-1): `00` followed by 64 lowercase hex digits, 66 in all, on every home — never
// sized by the active content_hash_format.
func isPolicyHexForm(s string) bool {
	return len(s) == 66 && s[0] == '0' && s[1] == '0' && allHexLower(s)
}

func allHexLower(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
