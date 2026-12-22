package peer

// handlers.go — the four MUST system handlers (connect / tree / capability /
// handlers) + the §7a conformance handlers (echo / dispatch-outbound). Each
// handler implements handleOp(op, ctx) with an internal operation switch (the
// idiomatic Go single-dispatch ladder); an unknown operation falls to 501.

import (
	"crypto/ed25519"
	"errors"
	"time"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func op501(op string) outcome { return errOutcome(501, "unsupported_operation", op) }

// connectStructure is the part of §4.7 step 4 that judges the EXECUTE's own members on a
// connect operation (amendment DRAFT 2):
//
//	D-6  a connect EXECUTE carrying `author` or `capability` → 400 invalid_request. A
//	     connect operation is the session's own; an authored (possibly carried) `renew`
//	     served as the carrier's own operation is the seam collapse §4.2a's partition
//	     exists to prevent, and verifying it would break pre-establishment `authenticate`.
//	D-7  WITHDRAWN at 0.8.3.40 (`once` left the core): `once: true` on a connect
//	     EXECUTE is an unknown member and is ignored (§2.10), so a `renew` carrying it
//	     is served. BEFORE (until 2026-12-01): 400 invalid_request at this step.
//
//	D-13 (DRAFT 3, F155 a) `audience` or `expires_at` likewise → 400 invalid_request:
//	     each of the four binds a request to an author, and a connect operation has no
//	     author and no signature, so on one they are claims nobody signed.
//	     BEFORE (2026-10-18, DRAFT 2): author and capability only — `renew` carrying
//	     `audience` alone or `expires_at` alone was served 200.
//
// It runs AFTER handleOp's 501 and authenticate's 409, never ahead of them.
func connectStructure(exec Entity) (outcome, bool) {
	for _, k := range []string{"author", "capability", "audience", "expires_at"} {
		if _, ok := exec.Field(k); ok {
			return errOutcome(400, "invalid_request", "a connect operation carries no "+k), false
		}
	}
	return outcome{}, true
}

// ── connect handler (§4.1, §4.6) ────────────────────────────────────────────

type connectHandler struct{ p *Peer }

// handleOp is the connect handler on an established session (§4.2: before
// establishment the transport admits only `authenticate` — preEstablishment in
// transport.go — and ends the session on anything else, with no frame). §4.7's order:
// step 2 (an unimplemented operation, 501, in any state) answers before step 3 (state).
func (h connectHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	switch op {
	case "authenticate":
		return h.authenticate(ctx)
	case "renew":
		return h.renew(ctx)
	case "":
		// An operation name absent (DRAFT 2 F147: §4.7 step 1a, with "not a text string",
		// which member types refused before this handler was reached).
		return errOutcome(400, "invalid_request", "operation")
	default:
		// §4.7 step 2 (§3.3's 501 row): a well-formed connect operation this peer does
		// not implement — `ping` and `hello` included — is 501 unsupported_operation.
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
// declared type of every negotiated list (§4.7 step 4: "not of its declared type" is
// structure).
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

// peerIDDecodes is §4.7 step 4's "a peer_id that decode_peer_id (§7.4) cannot decode":
// not Base58, a malformed varint, an empty digest — and nothing else. A value that
// decodes in a form §1.5 does not admit, a wrong digest length included, is step 7
// (0.8.3.25), 400 unsupported_key_type.
func peerIDDecodes(s string) (entitycore.PeerID, bool) {
	id, err := entitycore.ParsePeerID(s)
	return id, err == nil
}

// authenticate is §4.7's refusal order for `authenticate` (steps 1 and 2 are the
// pre-admission layer's and handleOp's), then §4.6's steps 1–3 (0.8.3.26):
//
//	3 state      established → 409 connection_already_established (params not evaluated)
//	4 structure  §3.8's declaration: peer_id (decodes), public_key, key_type, protocols
//	             (a non-empty text array), timestamp (uint); hash_formats, key_types (text
//	             arrays) and grant (a system/capability/grant) where present → 400
//	             invalid_request
//	5 protocols  none in common → 400 incompatible_protocol
//	6 formats    no common hash format → 400 incompatible_hash_format
//	7 key types  key_type, the key type peer_id encodes, a peer_id in a form §1.5 does
//	             not admit, a key_types set excluding ours, a public_key of the wrong
//	             length → 400 unsupported_key_type
//	§4.6 1       the included proof: role "initiator", peer_id = authenticate.peer_id,
//	             binding = our binding value, channel = the binding this session
//	             runs (K-1) → else 401 authentication_failed
//	§4.6 2       a signature over the proof by the identity built from {public_key,
//	             key_type}, verifying → else 401 authentication_failed
//	§4.6 3       peer_id derived from public_key → else 401 identity_mismatch
//
// Success returns the grant (§4.4) and establishes the session.
func (h connectHandler) authenticate(ctx *dispatchCtx) outcome {
	p, c, exec := h.p, ctx.conn, ctx.exec
	if c.established {
		return errOutcome(409, "connection_already_established", "")
	}
	if oc, ok := connectStructure(exec); !ok { // §4.7 step 4: D-6, D-7
		return oc
	}
	auth, ok := paramsEntity(exec)
	if !ok || auth.Type != "system/protocol/connect/authenticate" {
		return errOutcome(400, "invalid_request", "params")
	}
	claimed, ok := auth.Text("peer_id")
	if !ok {
		return errOutcome(400, "invalid_request", "peer_id")
	}
	pub, ok := auth.Bytes("public_key")
	if !ok {
		return errOutcome(400, "invalid_request", "public_key")
	}
	kt, ok := auth.Text("key_type")
	if !ok {
		return errOutcome(400, "invalid_request", "key_type")
	}
	present, typed := isTextArray(auth, "protocols")
	protos, _ := strArray(exec, "protocols")
	if !present || !typed || len(protos) == 0 {
		return errOutcome(400, "invalid_request", "protocols")
	}
	if _, ok := auth.Uint("timestamp"); !ok {
		return errOutcome(400, "invalid_request", "timestamp")
	}
	for _, k := range []string{"hash_formats", "key_types"} {
		if _, typed := isTextArray(auth, k); !typed {
			return errOutcome(400, "invalid_request", k)
		}
	}
	// `grant: {type_ref: "system/capability/grant"}` names a type, not `core/entity`, so on
	// the wire it is a BARE VALUE RECORD `{token}` (NTS §2.8: implementations MUST NOT wrap a
	// named-type value as an entity envelope). An envelope `{type, data, content_hash}` has
	// no `token` member, so it is not of its declared type: §4.7 step 4.
	var grant Entity
	var grantToken []byte
	if gv, present := auth.Field("grant"); present {
		if gv.Kind != cbor.KindMap {
			return errOutcome(400, "invalid_request", "grant")
		}
		tok, ok := MapField(gv, "token")
		// -41-A Z-h / Z-i: a `token` not of its declared type (system/hash) — absent, not
		// bytes, or not well-formed (h'', a wrong width) — is §4.7 step 4's 400
		// invalid_request. ZERO_HASH is a system/hash (-41-A Z1) and nothing at
		// `authenticate` resolves `token` (§4.4), so it names nothing, confers nothing and
		// is refused nowhere: the session establishes.
		// BEFORE (2026-10-18 until 2026-12-01): ZERO_HASH (and any run of zero bytes) was
		// 400 invalid_request, read off §3.9's "never a valid content hash".
		if !ok || tok.Kind != cbor.KindBytes || (!wellFormedHash(tok.Bytes) && !isZeroHashValue(tok.Bytes)) {
			return errOutcome(400, "invalid_request", "grant")
		}
		g, err := MakeEntity("system/capability/grant", gv)
		if err != nil {
			return errOutcome(400, "invalid_request", "grant")
		}
		grant = g
		grantToken = tok.Bytes
	}
	parsed, decodes := peerIDDecodes(claimed)
	if !decodes {
		return errOutcome(400, "invalid_request", "peer_id")
	}
	// (5) protocols — §8.4's identifiers.
	if !contains(protos, "entity-core/1.0") {
		return errOutcome(400, "incompatible_protocol", "")
	}
	// (6) hash_formats — absent defaults to the floor (§4.5).
	if f, ok := strArray(exec, "hash_formats"); ok && !contains(f, "ecfv1-sha256") {
		return errOutcome(400, "incompatible_hash_format", "")
	}
	// (7) key types: the declared key_type and the one peer_id encodes must be one we
	// verify (Ed25519), the peer_id must be in the form §1.5 admits (0.8.3.21: a key-
	// type fact, never 401 identity_mismatch), our own key type must be in its
	// key_types accept-set (mutual verifiability), and — §4.6 Hardening — a public key
	// of the wrong length for its key type is refused here, up front.
	if kt != "ed25519" || parsed.KeyType != entitycore.KeyTypeEd25519 || !isCanonicalPeerID(claimed) {
		return errOutcome(400, "unsupported_key_type", "")
	}
	if k, ok := strArray(exec, "key_types"); ok && !contains(k, "ed25519") {
		return errOutcome(400, "unsupported_key_type", "")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errOutcome(400, "unsupported_key_type", "")
	}
	// §4.6 step 1: session binding.
	proof, ok := initiatorProof(ctx.included, claimed, c.channel, c.binding, auth.Hash)
	if !ok {
		return errOutcome(401, "authentication_failed", "")
	}
	// §4.6 step 2: proof of possession — signer is the identity built from
	// {public_key, key_type}; absent and invalid are one answer.
	remotePeer := PeerEntityOfPublicKey(pub)
	if _, ok := signatureVerifies(proof.Hash, remotePeer.Hash, remotePeer, ctx.included); !ok { // F160 item 1, §4.6 step 2
		return errOutcome(401, "authentication_failed", "")
	}
	// §4.6 step 3: identity binding, derived and compared in the one form.
	if !bindsPeerID(claimed, pub) {
		return errOutcome(401, "identity_mismatch", "")
	}
	token, tsig, err := p.mintHandshakeToken(remotePeer, claimed)
	if err != nil {
		return storageFailure(err) // -K K3: no record, no token, no session
	}
	c.remotePeerID = claimed
	c.remotePeer = remotePeer
	c.receivedGrant = grant
	// Row 68: hold the delivered token, with the initiator as its granter, when this
	// request carried it and its signature by that initiator. Nothing here judges it
	// (§4.4: nothing at authenticate resolves `token`); the target judges it when it is
	// presented back.
	if tokEnt, held := ctx.included.Get(grantToken); grantToken != nil && held {
		if sig, ok := signatureVerifies(tokEnt.Hash, remotePeer.Hash, remotePeer, ctx.included); ok {
			c.heldToken, c.heldGranter, c.heldTokenSig = tokEnt, remotePeer, sig
		}
	}
	c.established = true
	return okOutcome(
		mustEntity("system/capability/grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(token.Hash)))),
		token,
		p.identity.PeerEntity(),
		tsig,
	)
}

// initiatorProof finds §4.6 step 1's proof in `included`: "the included proof" (§4.6
// step 1, §4.7 0.8.3.26) is exactly one session-proof — zero or two-plus fail closed,
// even when one of several would pass — and it must have role "initiator", the claimed
// peer_id, this session's binding value as its binding and — K-1 — the binding this
// session runs as its channel (a mismatch is a failed proof). A proof is valid only
// under its own session's keys (§4.6), so a session with no binding (an in-process
// dispatch) has none.
//
// Its `declarations` is the content hash of the `authenticate` params it arrived with.
// A mismatch fails, and so does an absence of either field, on every binding (§4.6
// step 1, core 0.8.3.27; proofNamesThis).
func initiatorProof(included Included, claimed, channel string, h, declarations []byte) (Entity, bool) {
	if len(h) == 0 {
		return Entity{}, false
	}
	var proof Entity
	n := 0
	for _, e := range included {
		if e.Type == "system/protocol/connect/session-proof" {
			proof = e
			n++
		}
	}
	if n != 1 {
		return Entity{}, false
	}
	role, _ := proof.Text("role")
	pid, _ := proof.Text("peer_id")
	b, _ := proof.Bytes("binding")
	if role == "initiator" && pid == claimed && bytesEqual(b, h) && channel != "" && proofNamesThis(proof, channel, declarations) {
		return proof, true
	}
	return Entity{}, false
}

// renew is `system/protocol/connect:renew` (§4.4, 0.8.3.26): on an established session
// only, the session's own operation (no author, no capability), returning what the
// `authenticate` exchange would deliver now — minted exactly as the handshake mints —
// and counted against §4.10 (h): past it, 429 rate_limited. Its params are empty and
// not evaluated (§3.8: "takes empty params").
func (h connectHandler) renew(ctx *dispatchCtx) outcome {
	p, c := h.p, ctx.conn
	if !c.established || c.remotePeer.Hash == nil {
		// Unreachable on the wire: before establishment the transport admits only
		// `authenticate`. An in-process caller with no session gets the §4.2a answer.
		return errOutcome(401, "authentication_failed", "")
	}
	if oc, ok := connectStructure(ctx.exec); !ok { // §4.7 step 4: D-6, D-7
		return oc
	}
	if !p.takeHandshake() {
		return errOutcome(429, "rate_limited", "")
	}
	token, tsig, err := p.mintHandshakeToken(c.remotePeer, c.remotePeerID)
	if err != nil {
		return storageFailure(err) // -K K3
	}
	return okOutcome(
		mustEntity("system/capability/grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(token.Hash)))),
		token,
		p.identity.PeerEntity(),
		tsig,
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
//
// -K DRAFT 2 K3 (§4.2): the token is RECORDED before it is returned — its issuance record
// at system/capability/issued/{hex(h)} — and a failed record write is the error, with no
// token. Nothing here reuses an earlier token (every exchange mints), so §4.2's reuse
// clause ("only if ... its issuance record is held") has no reuse path to gate.
//
// -F F1 (§4.2, [MUST]): a mint revokes nothing. A token minted for an identity, at
// authenticate or renew, at either end (the dialer's reciprocal grant in transport.go
// comes through here too), leaves every earlier token of that identity as it was: no
// marker is written and no record is dropped because this mint happened. An earlier
// token ends when it expires, is revoked, or its record is dropped for the peer's own
// bound; a withdrawal names every one (IssuedRootsFor, -F F3).
// Since 0.8.3.34 every token carries a fresh `nonce`, so the created_at step-back below
// can no longer find a byte-identical revoked mint; it is kept as a no-op guard.
// BEFORE (until 2026-12-07): -P (0.8.3.38) and B1 (0.8.3.41) — a fresh mint wrote a
// marker on every live handshake token recorded for the identity (a per-identity
// handshakeLive slot under handshakeMu), so a renew on one session revoked the token in
// use on every other, and what was registered or configured under it ended with it
// (-F §1 C1–C3). Withdrawn by core -F with -E E1.
func (p *Peer) mintHandshakeToken(remotePeer Entity, remotePeerID string) (Entity, Entity, error) {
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
		// core 0.8.4.18 §4.4 (-N, Am. 5): a handshake mint is bounded by the caveats of the
		// chain its live entry was minted under, renew included — the depth mintCaveats gives
		// and the lifetime clamped within the chain's least max_delegation_ttl.
		carry := p.handshakeCarry(entry, matched, createdAt)
		if carry != nil {
			if ex, ok := minDefinedExpiry(term(derefTerm(expiresAt)), carry.ttlTerm(createdAt)); ok {
				expiresAt = &ex
			}
		}
		token, sig := p.mintTokenCarrying(createdAt, remotePeer.Hash, grants, "parent", nil, expiresAt, carryDepth(carry))
		if !revocationMarkerExists(p.localPeer, p.store, token.Hash) || i >= 1_000_000 || createdAt == 0 {
			if err := p.recordIssued(token); err != nil {
				return Entity{}, Entity{}, err
			}
			return token, sig, nil
		}
		createdAt--
	}
}

// handshakeCarry is §4.4's chain bound (core 0.8.4.18, -N): what mintCaveats gives the
// chain a LIVE matched entry was minted under, with the token in the child's place, read
// from durable state (the chain configure persisted). Where the chain denies — reachable
// only for an entry whose grants are empty, which configure does not refuse — the handshake
// does not refuse: depth 0. An entry with no `minted_under` (the peer's own configuration)
// imposes none (nil); a dead entry bounds nothing it no longer grants (nil).
// PLANTS P-N-HS (no carry) / P-N-HS0 (a denial carries no depth) -> the oracle's
// caveat_mint_handshake_* rows red.
func (p *Peer) handshakeCarry(entry Entity, matched bool, createdAt uint64) *mintCarry {
	if !matched || !p.policyEntryLive(entry) {
		return nil
	}
	mu, ok := entry.Bytes("minted_under")
	if !ok {
		return nil
	}
	tok, ok := capResolve(nil, p.store)(mu)
	if !ok {
		return nil
	}
	chain, ok := p.storedMintChain(tok)
	if !ok {
		return nil
	}
	c := mintCaveats(chain, createdAt, createdAt)
	return &c
}

// storedMintChain is the chain rule 4 reads for STORED authority (core 0.8.4.18 §6.2 *Mints at
// a caller's request* rule 4, "a hop is a holder"): head, then each hop storedHop names —
// `minted_under` where the link carries it, else §5.5's `parent` — resolved from durable state
// (rule 3 persisted it), to the link with neither. For a policy entry, head is the token its
// `minted_under` names; for a handler's own-behalf mint, head is the handler's grant.
// OURS, decided 2026-12-21 (routed to arch): the walk follows `minted_under` at EVERY hop, not
// only the first. The text: "the chain this rule reads is the grant followed by the chain its
// minted_under names", and "every mint a handler makes on its own behalf, is bounded by the
// caveats of the caller whose request created that authority"; a grant "carries no
// delegation_caveats of its own: a later mint by the handler reads them through its
// minted_under". Read as §5.5's chain of the named token alone (parent links only), a handler
// two own-behalf hops down reads [G2, G1] and the caller's caveats drop out; read transitively,
// [G2, G1, C, ...] — the caller's depth counts every holder. BEFORE (2026-12-21, first build):
// collectChain over the named token, the parent-only reading (as ocaml's first build).
// PLANT P-N-HOP (follow `parent` only) -> m1_n_test.go's TestNOwnBehalfHops deny row red.
func (p *Peer) storedMintChain(head Entity) ([]Entity, bool) {
	resolve := capResolve(nil, p.store)
	var chain []Entity
	cur := head
	for i := 0; i <= MaxChainDepth; i++ {
		chain = append(chain, cur)
		h, ok, bad := storedHop(cur)
		if bad {
			return nil, false
		}
		if !ok {
			return chain, true
		}
		next, ok := resolve(h)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return nil, false
}

// derefTerm reads an optional expiry as a term.
func derefTerm(e *uint64) (uint64, bool) {
	if e == nil {
		return 0, false
	}
	return *e, true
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
	if !pathRulesHold(target) { // D-16 (was: NUL only)
		return false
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
//
// §6.3 `limit` / `offset` (system/tree/get-request, primitive/uint, optional): the
// visible entries, ordered lexicographically by segment, `offset` skipped and at most
// `limit` returned; `count` stays the total the filter admits (system/tree/listing).
// -41-A Z6: `limit: 0` is a present value and returns no entries — never the absent
// field's default; a null is absent (§1.3, Z3); any other type is 400 invalid_params
// (§5.2: params.data is the handler's to judge). BEFORE (until 2026-12-01): neither was
// read, so `limit: 0` listed everything and `offset` was always 0.
//
// -E E3: the live tree is type-blind — a `system/deletion-marker` put at a path is an
// ordinary binding, listed like any other (live deletion is put with entity null).
// BEFORE (until 2026-12-07): a leaf bound to a deletion marker was omitted from listings,
// so get and the listing disagreed about the same path.
func (h treeHandler) buildListing(ctx *dispatchCtx, path string) outcome {
	var limit, offset uint64
	hasLimit := false
	if ctx != nil {
		if params, ok := paramsEntity(ctx.exec); ok {
			for _, k := range []string{"limit", "offset"} {
				v, present := params.Field(k)
				if !present || v.Kind == cbor.KindNull {
					continue
				}
				if v.Kind != cbor.KindUint {
					return errOutcome(400, "invalid_params", "get: "+k+" is a primitive/uint")
				}
				if k == "limit" {
					limit, hasLimit = v.Uint, true
				} else {
					offset = v.Uint
				}
			}
		}
	}
	rows := h.p.store.Listing(path)
	entries := make([]cbor.Pair, 0, len(rows))
	count := 0
	for _, row := range rows {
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
		// The rows arrive sorted by segment (sortRows); the window is over the
		// visible ones.
		idx := uint64(count)
		count++
		if idx < offset || (hasLimit && idx-offset >= limit) {
			continue
		}
		// §3.9 `entries: {map_of: {type_ref: "system/tree/listing-entry"}}` — each value
		// IS the bare listing-entry map `{hash?, has_children}`; type system §2.8: a
		// type_ref value is never wrapped as an entity (K-08r-1, core 0.8.4.11).
		// BEFORE (until 2026-12-08): each entry was wrapped `{type, data, content_hash}`.
		entries = append(entries, cbor.Pair{
			Key: cbor.Text(row.Segment),
			Val: data,
		})
	}
	return okOutcome(mustEntity("system/tree/listing", cbor.NewMap(
		cbor.Entry("path", cbor.Text(path)),
		cbor.Entry("entries", cbor.NewMap(entries...)),
		cbor.Entry("count", cbor.Uint(uint64(count))),
		cbor.Entry("offset", cbor.Uint(offset)),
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
		//
		// DRAFT 3 D-10 (F151): with `resource` absent the handler's
		// check_path_permission is "the sole enforcement" (§6.3 item 2), and the path
		// it checks is the subject the request ranges over, as dispatch would have
		// checked it had it been named — for a listing its PREFIX, here the root
		// (canon("") == "/{peer}/", what `targets: [""]` names). Denied → 403
		// capability_denied; then the listing filter judges each entry as before. A
		// grant covering the root as a named target covers it absent, so under a
		// catch-all grant this is the same 200 listing `targets: [""]` gets
		// (CORE-RESOURCE-TWO-EMPTIES-1 arm (a) unchanged). Core `get` only.
		// BEFORE (2026-10-18, DRAFT 2): no prefix check — under a grant narrowed to
		// one subtree, an absent resource was a 200 listing (filtered, often
		// `count: 0`) where `targets: [""]` was 403 at dispatch.
		root := "/" + p.localPeer + "/"
		if !h.callerPathAllowed(ctx, "get", root) {
			return errOutcome(403, "capability_denied", root)
		}
		return h.buildListing(ctx, root)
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
		// §6.3 `mode`: "entity" (default) | "hash". -41-A Z6: a field whose definition
		// enumerates its values, given a value outside that set — the empty string
		// included — holds a value the field does not define: 400 invalid_params (§5.2,
		// the handler's to judge), never the absent default. Null is absent (§1.3, Z3).
		// Judged before the read, as a fault in the caller's own bytes. BEFORE (until
		// 2026-12-01): any mode but "hash" — "" included — read as "entity".
		mode := "entity"
		if params, ok := paramsEntity(exec); ok {
			if v, present := params.Field("mode"); present && v.Kind != cbor.KindNull {
				if v.Kind != cbor.KindText || (v.Text != "entity" && v.Text != "hash") {
					return errOutcome(400, "invalid_params", "get: mode is \"entity\" or \"hash\"")
				}
				mode = v.Text
			}
		}
		e, ok := p.store.GetAt(path)
		if !ok {
			return errOutcome(404, "not_found", path)
		}
		if mode == "hash" {
			// -41-B R28: the result is an entity of type system/hash whose `data` IS the
			// bound hash, a byte string (ENTITY-NATIVE-TYPE-SYSTEM §4.5), never a map that
			// carries it. BEFORE (until 2026-12-01): data {hash: h}.
			return okOutcome(mustEntity("system/hash", cbor.Bytes(e.Hash)))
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
	// -41-C G9: a system/hash that does not decode — a truncated varint, or an EMPTY
	// digest (`h'02'`, the format byte alone) — is 400 invalid_request whatever its
	// format code: malformed wins, as at the receive boundary (§4.11). BEFORE (until
	// 2026-12-01): `h'02'` decoded its varint and answered unsupported_content_hash_format.
	if err != nil || n >= len(chV.Bytes) {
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
	// §3.3's concrete-path clause, -E E7: a single target that is a pattern, or ends in `/`
	// (which names a listing, never a binding, §1.4), is 400 malformed_resource.
	// BEFORE (until 2026-12-07): a trailing `/` was written as if it named a binding.
	if isPatternPath(target) || (target != "" && target[len(target)-1] == '/') {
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
	expectedV, hasExpected := params.Field("expected_hash")
	removal := !hasEntity || rawEntity.Kind == cbor.KindNull
	// D DRAFT 3 item 2 (post-0.8.3.30): path check (above), then, for a write, `put`
	// admission, then the expected_hash precondition, then, for a removal, the binding
	// test. A submission that is not an entity fails on every retry, so it answers 400
	// ahead of a 409 the caller could win by retrying.
	// BEFORE (until 2026-11-03): admission ran last, after the precondition, so a tampered
	// entity with a stale expected_hash answered 409 (F200).
	var entity Entity
	if !removal {
		var refusal outcome
		var admitted bool
		if entity, refusal, admitted = admitPut(rawEntity); !admitted {
			return refusal
		}
	}
	// -41-A Z2 / Z3 (§3.9): a PRESENT expected_hash is always a condition, judged here,
	// after the path check and admission.
	//  - absent: unconditional.
	//  - ZERO_HASH (exactly 0x00 ‖ 0x00×32, recognized by value before any format test)
	//    or NULL (never read as absent here: the field's definition says what null
	//    means): CAS-create — 409 hash_mismatch if a binding exists.
	//  - not a system/hash that decodes, or a wrong width under a format this peer
	//    runs (h'', h'00', 0x00 ‖ 0x00×31, a non-bytes value): 400 invalid_params.
	//  - under a format this peer does not run, whatever its length: 400
	//    unsupported_content_hash_format. Malformed wins.
	//  - otherwise: replace, 409 unless the binding has exactly this hash.
	// BEFORE (until 2026-12-01): read with params.Bytes, so a null was an UNCONDITIONAL
	// overwrite (the lost update -41-A closes), and every other value was compared as a
	// hash — h'' or h'00' at a bound path answered 409, an unrun format 409.
	current := p.store.HashAt(path)
	if hasExpected {
		create := false
		switch {
		case expectedV.Kind == cbor.KindNull:
			create = true
		case expectedV.Kind != cbor.KindBytes:
			return errOutcome(400, "invalid_params", "put: expected_hash is not a system/hash")
		case isZeroHashValue(expectedV.Bytes):
			create = true
		default:
			switch classifyHash(expectedV.Bytes) {
			case hashMalformed, hashWrongWidth:
				return errOutcome(400, "invalid_params", "put: expected_hash is not a well-formed system/hash")
			case hashUnrun:
				return errOutcome(400, "unsupported_content_hash_format", "put: expected_hash")
			}
		}
		if create && current != "" {
			return errOutcome(409, "hash_mismatch", path)
		}
		if !create && (current == "" || current != hexOf(expectedV.Bytes)) {
			return errOutcome(409, "hash_mismatch", path)
		}
	}
	// §6.3: "When `entity` is absent or null: removes the binding at the path. The entity
	// remains in the content store." The result shape and an unbound path are not stated in
	// core; this follows the reference (404 not_found; system/tree/put-result {removed: true})
	// and is logged (SPEC-AMBIGUITY-LOG, A-K41-1).
	// BEFORE (v0.8.0 → 2026-10-26): 400 unexpected_params "put: missing entity" — every
	// removal refused. Nothing measured it until go's DRAFT 6 held row asserted on a delete.
	if removal {
		if current == "" {
			return errOutcome(404, "not_found", path)
		}
		halted := p.store.UnbindReport(path)
		return haltAware(okOutcome(putResult(make([]byte, 33))), halted)
	}
	// (Revision 12: a `put` under system/peer/… — the former S-9 revocations/ and deny/
	// subtrees — is an ordinary authorized write of an entity with no type-specific
	// meaning. BEFORE: a system/peer/revocation bound there only as its key's verified
	// statement, and anything else was 403 permission_denied.)
	// Proposal C DRAFT 2 (post-0.8.3.30): a put at /{p}/system/signature/{hex(t)} is an
	// ordinary write under the caller's capability — whatever entity it is, by whoever's
	// key — and the put stores the entity it names and NOTHING from `included` (§6.5:
	// the auto-binding bullet is removed; carrying persists nothing, no exception).
	// BEFORE (0.8.3.26 S-10 … 0.8.3.30 D-17, until 2026-10-25): the store refused a slot
	// bind that did not verify there or would displace a verified one (400
	// signature_path_conflict), the signer's system/peer was copied from `included` into
	// the content store so the slot check could resolve it, and bindCarriedSignatures
	// bound every verifying signature `included` carried over the put entity.
	halted := p.store.BindReport(path, entity)
	return haltAware(okOutcome(putResult(entity.Hash)), halted)
}

// haltAware is -K DRAFT 2 K7 (§6.10): a registered Phase 1 consumer that fails after the
// commit is a HALT, never a refusal of the write — the write answers 207 (§3.3 "binding
// committed but cascade halted") with the binding present and the result it would have
// answered 200 with. The 207 body SYSTEM-COMPOSITION §2.7A names (`system/tree/partial-
// result`) is not in this peer's vendored spec set and is not invented here
// (SPEC-AMBIGUITY-LOG A-K2-3). A core-only peer registers zero consumers, so on the wire
// this is never reached; it is driven in-process (k_draft2_test.go).
func haltAware(o outcome, halted bool) outcome {
	if halted && o.status == 200 {
		o.status = 207
	}
	return o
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
// `configure`. An empty list is trivially within.
//
// FRAMES (§5.5a surface 4, 0.8.3.32): what is minted is read in THIS peer's frame —
// this peer signs it — and the presented capability in ITS granter's frame, resources
// dimension only (grantSubset keeps handlers and the peers default local). A granter
// that does not resolve in the request's view admits nothing; there is no fallback to
// the local frame (§6.5).
// BEFORE (until 2026-11-09, X-12): both sides were read locally ("self-issued mint:
// granter = local peer, so both frames are local"), which is true of the minted token
// and false of the presented leaf. A chain X→C holding /{X}/data/* minted /{P}/data/*
// from an ask of `data/*`, and refused the in-scope ask /{X}/data/sub/*.
func grantsWithinCapability(localPeer string, grantsV cbor.Value, callerCap Entity, resolve resolveFn) bool {
	parentFrame, ok := linkGranterPeer(resolve, localPeer, callerCap)
	if !ok {
		return false
	}
	return grantsWithinFramed(localPeer, parentFrame, grantsV, grantsOfToken(callerCap))
}

// grantsWithin: every grant of grantsV is a subset of some grant in parentGrants, both
// sides this peer's own (a policy ceiling).
func grantsWithin(localPeer string, grantsV cbor.Value, parentGrants []grantRec) bool {
	return grantsWithinFramed(localPeer, localPeer, grantsV, parentGrants)
}

// grantsWithinFramed: the minted side read locally, parentGrants in parentFrame.
func grantsWithinFramed(localPeer, parentFrame string, grantsV cbor.Value, parentGrants []grantRec) bool {
	for _, cg := range asList(grantsV) {
		c := parseGrant(cg)
		hit := false
		for _, pg := range parentGrants {
			if grantSubset(localPeer, localPeer, parentFrame, c, pg) {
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
	// §1.4 / §5.4 (CORE-EXCLUDE-UNMATCHABLE-1's second arm): a requested grant any of whose
	// `handlers` or `resources` patterns, include or exclude, canonicalizes to NEVER_MATCH
	// is an invalid capability, refused at this authoring surface 400 invalid_path — after
	// the request is read (readability, the `peers` form) and before the subset bound,
	// which would otherwise answer an exclude that carves out nothing as scope excess.
	// `operations` and `peers` are id-scope and never scanned (§5.4).
	// BEFORE (until 2026-12-09): `*/x` reached the subset bound, 403
	// scope_exceeds_authority; `*/x` in an exclude was minted.
	if grantsHaveUnmatchablePathScope(p.localPeer, reqGrantsV) {
		return errOutcome(400, "invalid_path", "a requested handlers or resources pattern canonicalizes to NEVER_MATCH")
	}
	createdAt := nowMillis()
	// core 0.8.4.18 §6.2 request step 2a, *Mints at a caller's request* rule 4 (-N): `request`
	// is judged as a delegation from the presented capability (mintCaveats over its chain, the
	// token in the child's place). A denial is 403 capability_denied BEFORE step 3's scope
	// bound — unless the ask's grants are empty, which pass nothing on (the token then carries
	// depth 0). `delegate` (parent != nil) is §5.5's link, bounded by its parent, and not a
	// mint under this rule. BEFORE (until 2026-12-21): the caveats bound only a delegation
	// link, so a holder under no_delegation minted a fresh root through `request`.
	// PLANT P-N-REQ: drop the refusal -> m1_n_test.go's TestNRequest deny + ORDER rows red,
	// and the oracle's caveat_mint_request_under_no_delegation_refused.
	var carry *mintCarry
	if parent == nil && ctx.hasCap {
		c := p.presentedCarry(ctx, createdAt)
		carry = &c
		if c.denied && len(asList(reqGrantsV)) > 0 {
			return errOutcome(403, "capability_denied", "request: a delegation caveat of the presented chain forbids the mint (section 6.2 rule 4)")
		}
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
		carryTTL(carry, createdAt), // core 0.8.4.18 step 4's fourth term: created_at + rule 4's ttl
	)
	// -A R8 (§6.2 *Mints at a caller's request* rule 2, which binds `request` too): a root
	// whose expires_at would not be later than its created_at — ttl_ms: 0, or a presented
	// capability already past — is refused 403 capability_expired, and nothing is stored;
	// a peer never stores a grant that is already empty. `delegate` (parent != nil) is
	// §5.5's attenuation of an unrecorded child and is not named by the rule.
	// BEFORE (until 2026-12-07): `request` minted and recorded the empty root, 200.
	if parent == nil && hasExpiry && expiresAt <= createdAt {
		return errOutcome(403, "capability_expired", "request: the minted interval is empty")
	}
	var expiryPtr *uint64
	if hasExpiry {
		expiryPtr = &expiresAt
	}
	token, sig := p.mintTokenCarrying(createdAt, granteeHash, reqGrantsV, "parent", parent, expiryPtr, carryDepth(carry))
	// -K DRAFT 2 K3 (§6.2 `request` step 4): a ROOT (`request`, parent == nil) is
	// recorded before it is returned; a failed write fails the mint and returns no token.
	// A `delegate` child is not recorded — its chain's root carries the record.
	// BEFORE (until 2026-11-19): `request` wrote nothing (0.8.3.33 *Self-namespace
	// authorization*: "request and delegate operations return tokens inline — no tree
	// writes").
	if parent == nil {
		if err := p.recordIssued(token); err != nil {
			return storageFailure(err)
		}
	}
	return okOutcome(
		mustEntity("system/capability/grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(token.Hash)))),
		token,
		p.identity.PeerEntity(),
		sig,
	)
}

// presentedCarry is what the PRESENTED capability's chain carries to a mint made at
// createdAt (core 0.8.4.18 rule 4, mintCaveats). The chain resolves through the request's
// view; it was verified there, so a link that does not resolve cannot occur, and reads as a
// denial.
func (p *Peer) presentedCarry(ctx *dispatchCtx, createdAt uint64) mintCarry {
	chain, ok := collectChain(ctx.callerCap, capResolve(ctx.included, p.store))
	if !ok {
		return mintCarry{denied: true, hasDepth: true}
	}
	return mintCaveats(chain, createdAt, createdAt)
}

// carryTTL and carryDepth read a carry that may be absent (no rule-4 mint).
func carryTTL(c *mintCarry, createdAt uint64) struct {
	v  uint64
	ok bool
} {
	if c == nil {
		return term(0, false)
	}
	return c.ttlTerm(createdAt)
}

func carryDepth(c *mintCarry) *uint64 {
	if c == nil || !c.hasDepth {
		return nil
	}
	d := c.depth
	return &d
}

func (h capabilityHandler) request(ctx *dispatchCtx) outcome {
	exec := ctx.exec
	params, _ := paramsEntity(exec)
	author, ok := exec.Bytes("author")
	if !ok {
		return errOutcome(403, "capability_denied", "")
	}
	within := func(g cbor.Value) bool {
		return grantsWithinCapability(h.p.localPeer, g, ctx.callerCap, capResolve(ctx.included, h.p.store))
	}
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
//
// -K DRAFT 2 K4: revoke unbinds nothing — the marker revokes whatever is bound, and the
// root's issuance record (system/capability/issued/) stays until the peer drops it.
func (h capabilityHandler) revoke(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	params, _ := paramsEntity(exec)
	tokenH, ok := params.Bytes("token")
	// -C Am. 5 row 59 (ruled 2026-12-09, built ahead of its fold): ZERO_HASH ITSELF — exactly
	// 0x00 ‖ 0x00×32 — is never a content hash, so it names no token: 400 invalid_params.
	// BEFORE (until 2026-12-09): ZERO_HASH answered 400 unexpected_params. Every other spelling of zero is not the zero hash (§1.2: "No other
	// byte string is the zero hash … judged as any other system/hash is at that site"),
	// and a revoke-request.token that does not decode, or is the wrong width for its
	// format, fails the operation's input type: params.data is the handler's to judge,
	// 400 invalid_params (§5.2, §6.2) — h'', h'00', 0x00 ‖ 0x00×31, 0x00 ‖ 0x00×33.
	// BEFORE (until 2026-12-09): isZeroHash (any run of zero bytes) answered all five
	// 400 unexpected_params.
	switch {
	case !ok:
		return errOutcome(400, "unexpected_params", "revoke: missing token")
	case isZeroHashValue(tokenH):
		return errOutcome(400, "invalid_params", "revoke: zero token")
	}
	switch classifyHash(tokenH) {
	case hashMalformed, hashWrongWidth:
		return errOutcome(400, "invalid_params", "revoke: token is not a well-formed system/hash")
	}
	markerRel := "system/capability/revocations/" + hexOf(tokenH)
	// §6.2 (0.8.3.42): `revoke` is authorized on the path it writes —
	// check_grant_covers("system/capability", "revoke", {targets: [P]}, caller_capability,
	// local_peer_id), whatever EXECUTE.resource carries; DENY is 403 capability_denied.
	// BEFORE (until 2026-12-07): checkPermission on a synthetic probe EXECUTE (same tuple).
	// Core -F Am. 3 F13: a NULL caller capability is no authority here — check_grant_covers
	// denies it, 403 capability_denied, nothing written. The peer's own withdrawal is a
	// peer-level write through peerAct() (§6.8), the only context carrying peerAct.
	// BEFORE (until 2026-12-07): `if ctx.hasCap { … }` — a null capability was read as the
	// peer's own act and the marker was written unchecked.
	if !ctx.peerAct {
		res := ResourceTarget(markerRel)
		if !p.checkGrantCovers("system/capability", "revoke", &res, ctx.callerCap, ctx.hasCap, capResolve(ctx.included, p.store)) {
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
	// 0.8.3.34 §5.1: a marker that did not land is 500 storage_error (507 when full), and
	// the token is then not counted as revoked. A bound marker is never overwritten.
	// BEFORE (until 2026-11-26): BindIfAbsent, whose write could not report a failure.
	if p.store.HashAt(path) == "" {
		if err := p.store.BindChecked(path, marker); err != nil {
			if errors.Is(err, ErrStorageFull) {
				return errOutcome(507, "storage_full", "revoke: the marker could not be written")
			}
			return errOutcome(500, "storage_error", "revoke: the marker could not be written")
		}
	}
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
	// -41-C F2 (a new MUST): `configure` is authorized on the path it writes,
	// P = system/capability/policy/{params.peer_pattern} AS WRITTEN (classification has
	// decided its form; configure never rewrites one form into another), by the same
	// path predicate revoke runs for its marker (check_grant_covers: one grant of the
	// presented capability covers the handler, the operation and P, its resources read in
	// the capability's granter frame), whatever EXECUTE.resource carries. DENY is 403
	// capability_denied. Order: classification's 400s above, then this, then the mint
	// rules below (readability, then 403 scope_exceeds_authority). The dispatcher's check
	// still ran; this one is not replaced by it. The write stays under the handler's own
	// grant. A configure the peer makes itself is peerAct() (F13, below).
	// BEFORE (until 2026-12-01): only the dispatcher's check on EXECUTE.resource ran, so
	// a caller authorized for policy/{X} wrote the entry at any Y.
	// BEFORE (2026-12-01 until 2026-12-07): checkPermission on a synthetic probe EXECUTE
	// carrying the same tuple; now §5.2's check_grant_covers, the function §6.2 names.
	// Core -F Am. 3 F13: a NULL caller capability is no authority — check_grant_covers
	// denies it (403 capability_denied, nothing written). Only peerAct() (§6.8 peer-level
	// write) configures with no capability. BEFORE (until 2026-12-07): `if ctx.hasCap`.
	policyRel := "system/capability/policy/" + pp
	if !ctx.peerAct {
		res := ResourceTarget(policyRel)
		if !p.checkGrantCovers("system/capability", "configure", &res, ctx.callerCap, ctx.hasCap, capResolve(ctx.included, p.store)) {
			return errOutcome(403, "capability_denied", "configure: the capability does not cover "+policyRel)
		}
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
	// valid (landed CAP-2 — the withdrawal form). A configure the peer makes itself
	// (peerAct, §6.8) is not bounded; past the check above, every other context has a cap. BEFORE (until 2026-10-11):
	// no bound against the caller — a configure-only token minted any policy.
	// core 0.8.4.18 §6.2 configure *Order* and rule 4 (-N): after the path check, before
	// scope_exceeds_authority, a configure whose presented chain denies the mint is 403
	// capability_denied, nothing written — unless its grants are empty (the withdrawal form
	// passes nothing on). The entry is NOT clamped: it is held by no one; each token minted
	// from it is, at the handshake (handshakeCarry).
	// PLANT P-N-CFG: drop this arm -> the oracle's
	// caveat_mint_configure_under_no_delegation_refused red.
	if ctx.hasCap && len(asList(g)) > 0 && p.presentedCarry(ctx, nowMillis()).denied {
		return errOutcome(403, "capability_denied", "configure: a delegation caveat of the presented chain forbids the mint (section 6.2 rule 4)")
	}
	if ctx.hasCap && !grantsWithinCapability(p.localPeer, g, ctx.callerCap, capResolve(ctx.included, p.store)) {
		return errOutcome(403, "scope_exceeds_authority", "configure: the entry grants more than the caller's capability covers")
	}
	// Revision 14 S-15 rules 2–3 (B3): the entry carries `expires_at` = the presented
	// capability's (none if it has none) and `parent` = its content hash, both set by
	// the peer — a caller-supplied value of either is discarded. An entry the peer
	// writes itself (no caller) carries neither.
	// BEFORE (until 2026-10-12): the caller's params were stored verbatim.
	var pairs []cbor.Pair
	for _, kv := range params.Data.Map {
		if kv.Key.Kind == cbor.KindText && (kv.Key.Text == "expires_at" || kv.Key.Text == "parent" || kv.Key.Text == "minted_under") {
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
		pairs = append(pairs, cbor.Entry("minted_under", cbor.Bytes(ctx.callerCap.Hash)))
	}
	entry := mustEntity("system/capability/policy-entry", cbor.NewMap(pairs...))
	path := "/" + p.localPeer + "/system/capability/policy/" + pp
	plan, ok := p.chainPersistPlan(ctx)
	if !ok || !p.ownPut(ctx, path) {
		return errOutcome(403, "permission_denied", "configure: outside the capability handler's own grant")
	}
	plan.retain(p, entry)
	p.store.Bind(path, entry)
	plan.keepSigs(p)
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

// registerPattern derives the install pattern from effective_targets(EXECUTE.resource,
// local_peer_id)[0] (§6.2: "read as effective_targets(EXECUTE.resource, local_peer_id)[0]"),
// so `system/handler/x`, `/{local}/system/handler/x` and `entity://{local}/system/handler/x`
// name one pattern. A target in another peer's namespace installs nothing here.
// BEFORE (until 2026-11-03): a raw prefix test on the target as sent, so the absolute and
// URI spellings of the local path answered 400 invalid_resource (go 06dc70d's C DRAFT 10
// register row is the first to send the absolute form).
// §6.2's cardinality, from the effective list: zero → path_required, more than one →
// ambiguous_resource, a single pattern → malformed_resource. BEFORE (until 2026-11-05):
// zero and many both answered ambiguous_resource, and a pattern target installed at 200
// (go b66e7eb's register_cardinality rows, which sit outside --profile core).
func registerPattern(localPeer string, exec Entity) (string, outcome, bool) {
	eff, hasResource := effectiveTargets(localPeer, exec)
	switch {
	case !hasResource, len(eff) == 0:
		return "", errOutcome(400, "path_required", "register/unregister require a resource target"), false
	case len(eff) > 1:
		return "", errOutcome(400, "ambiguous_resource", "register/unregister require exactly one resource target"), false
	case isPatternPath(eff[0]), eff[0] != "" && eff[0][len(eff[0])-1] == '/':
		// -E E7: a trailing `/` names a listing, never a binding (§3.3, §1.4).
		// BEFORE (until 2026-12-07): only the pattern case was refused.
		return "", errOutcome(400, "malformed_resource", eff[0]), false
	}
	prefix := "/" + localPeer + "/system/handler/"
	target, ok := canonicalize(localPeer, eff[0]) // survivors are normalized, not canonical (as in put)
	if !ok || !startsWith(prefix, target) || len(target) == len(prefix) {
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
	pattern, bad, ok := registerPattern(p.localPeer, exec)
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
	// -41-C F4 (§3.12): the pattern is the resource's (registerPattern, above); the
	// manifest's `pattern` is optional and descriptive. A present one that differs BY
	// BYTES from the derived pattern is 400 manifest_pattern_mismatch, and nothing is
	// installed (null is absent, §1.3). BEFORE (until 2026-12-01): the manifest's
	// `pattern` was never read, so a mismatching one installed at the resource's path.
	if mp, ok := MapField(manifest, "pattern"); ok && mp.Kind != cbor.KindNull {
		if mp.Kind != cbor.KindText || mp.Text != pattern {
			return errOutcome(400, "manifest_pattern_mismatch", "register: manifest.pattern is not the resource's pattern "+pattern)
		}
	}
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
	// Core -F Am. 5 F17 (§14.4, §6.2 register's `presented` line): the mint is bounded by,
	// and minted under, the AUTHORITY THIS ACCESS RUNS UNDER (accessAuthority, §6.8's
	// table) — the caller's capability when register serves a caller's request; the
	// executing handler's own grant when a handler registers on its own behalf
	// (handlerOwnBehalf). The peer's own act is the explicit state ctx.peerAct
	// (peerActHandlers), never a null: not own act and no authority is a mint at no
	// authority, 403 capability_denied, nothing written. Every later `presented is null`
	// test reads `own act`.
	// BEFORE (until 2026-12-07): `presented = caller capability; null for the peer's own
	// acts` — a register reached with no capability (any in-process caller, a handler's
	// autonomous sub-dispatch) was read as the peer's own act: unbounded, no
	// `minted_under`, so authority to install a handler at a pattern was authority to
	// grant it anything.
	authority, hasAuthority := ctx.accessAuthority()
	ownAct := ctx.peerAct
	if !ownAct && !hasAuthority {
		return errOutcome(403, "capability_denied", "register: a mint at no authority")
	}
	createdAt := nowMillis()
	// core 0.8.4.18 register (rule 4, -N): carried = mint_caveats(chain_of(presented), now()).
	// chain_of is the request's chain for a caller's capability; for a handler registering on
	// its own behalf, its grant followed by the chain its `minted_under` names (a hop is a
	// holder). A denying chain refuses a non-empty grant scope, 403 capability_denied, before
	// rule 1 and before the first write; the grant is clamped within the carried ttl (rules 2
	// and 4) and carries no depth caveat: the text's grant has none.
	// PLANT P-N-REGD: drop the refusal -> m1_n_test.go's TestNRegister deny rows red (no
	// oracle row drives it). PLANT P-N-REG: drop the ttl term -> the oracle's
	// caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry red.
	var carried *mintCarry
	if !ownAct {
		var c mintCarry
		if ctx.hasCap {
			c = p.presentedCarry(ctx, createdAt)
		} else if chain, ok := p.storedMintChain(authority); ok {
			c = mintCaveats(chain, createdAt, createdAt)
		} else {
			c = mintCarry{denied: true, hasDepth: true} // a chain that cannot be read bounds as a denial
		}
		carried = &c
		if c.denied && len(asList(grantScope)) > 0 {
			return errOutcome(403, "capability_denied", "register: a delegation caveat of the presented chain forbids the grant (section 6.2 rule 4)")
		}
	}
	if !ownAct && !grantsWithinCapability(p.localPeer, grantScope, authority, capResolve(ctx.included, p.store)) {
		return errOutcome(403, "scope_exceeds_authority", "register: the handler's grant exceeds the authority of this access")
	}

	// (3a) the self-issued handler grant, minted (not yet bound). Revision 14 S-15
	// rules 2–3 (B2): a grant minted under an authority (F17: the caller's capability, or
	// the executing handler's own grant) carries `expires_at` = that authority's (none if
	// it has none) and `minted_under` = its content hash (B C-10: the field was `parent`
	// until 2026-10-15), set by the peer. The peer's own act carries neither.
	var parentH []byte
	var expiry *uint64
	if !ownAct {
		parentH = authority.Hash
		// core 0.8.4.18: MIN_DEFINED(presented.expires_at, now + carried.ttl) (rules 2 and 4).
		if ex, ok := minDefinedExpiry(term(authority.Uint("expires_at")), carryTTL(carried, createdAt)); ok {
			// §6.2 rule 2 (0.8.3.26): a mint whose expires_at is not later than its
			// created_at is refused — a peer never stores a grant that is already empty.
			if ex <= createdAt {
				return errOutcome(403, "capability_expired", "register: the grant would be empty (expires_at not after created_at)")
			}
			expiry = &ex
		}
	}
	// K9 (§6.2 register, 0.8.3.27/0.8.3.29): `no_grant_scope` reads BOTH requested_scope
	// and internal_scope (each absent, null or empty); for the peer's OWN register (no
	// presented capability) of a COMPILED handler (no expression_path) it means NO grant:
	// writes 3 and 4 do not occur, nothing is minted or recorded, and dispatch admits the
	// absence (absentGrantAdmitted → 501, no body). A register under an authority always
	// writes all five.
	// BEFORE (until 2026-12-07): the own register minted, recorded and bound an EMPTY grant.
	// Core -F Am. 5 F17: "the peer's own register" is ctx.peerAct, never the absence of a
	// capability (a handler on its own behalf has none, and is not the peer's own act).
	// BEFORE (until 2026-12-07, F17): keyed on !ctx.hasCap.
	rsV, hasRS := req.Field("requested_scope")
	noGrantScope := (!hasRS || rsV.Kind == cbor.KindNull || (rsV.Kind == cbor.KindArray && len(rsV.Array) == 0)) &&
		(!hasInternal || internalScope.Kind == cbor.KindNull || (internalScope.Kind == cbor.KindArray && len(internalScope.Array) == 0))
	compiled := !hasExpr || exprPath.Kind == cbor.KindNull
	noGrant := ownAct && noGrantScope && compiled
	token, sig := p.mintTokenMintedUnder(createdAt, p.identity.IdentityHash(), grantScope, parentH, expiry)

	// Every path register binds is checked against the handlers handler's own grant
	// FIRST, so a refusal writes nothing (B1). The presented chain is persisted with it
	// (B5).
	plan, planOK := p.chainPersistPlan(ctx)
	// The grant's signature is NOT in this write set: it is kept through keepVerified once
	// the grant is bound (C DRAFT 7 item 3c — the peer's own handlers keep through keep).
	writes := []string{abs(pattern), abs(interfaceRel)}
	if !noGrant {
		writes = append(writes, abs("system/capability/grants/"+pattern))
	}
	if types, ok := req.Field("types"); ok && types.Kind == cbor.KindMap {
		for _, kv := range types.Map {
			if kv.Key.Kind == cbor.KindText {
				writes = append(writes, abs("system/type/"+kv.Key.Text))
			}
		}
	}
	if !planOK || !p.ownPutAll(ctx, writes) {
		return errOutcome(403, "permission_denied", "register: outside the handlers handler's own grant")
	}
	// -K DRAFT 2 K3: a handler grant the peer mints for ITSELF is a root its key signs,
	// recorded before anything is bound; a failed write fails the registration and binds
	// nothing. A grant minted at a caller's request carries `minted_under` and is never
	// honoured when presented (§5.2 step 3), so it is not a presentable root and is not
	// recorded (SPEC-AMBIGUITY-LOG A-K2-2).
	if parentH == nil && !noGrant {
		if err := p.recordIssued(token); err != nil {
			return storageFailure(err)
		}
	}

	// (1) handler manifest at the pattern path.
	handlerPairs := []cbor.Pair{cbor.Entry("interface", cbor.Text(interfaceRel))}
	if hasExpr && exprPath.Kind == cbor.KindText {
		handlerPairs = append(handlerPairs, cbor.Entry("expression_path", exprPath))
		// -J (core 0.8.4.13 §6.2 process_registration): `expression` records
		// bound_hash(expression_path) — the content hash of the entity bound there NOW,
		// read in the frame dispatch reads it in (entityNativeDispatch) — and is absent
		// when nothing is bound. Dispatch runs only the expression recorded here (§6.1).
		if exprAbs, ok := canonicalize(p.localPeer, exprPath.Text); ok {
			if bound, ok := p.store.GetAt(exprAbs); ok {
				handlerPairs = append(handlerPairs, cbor.Entry("expression", cbor.Bytes(bound.Hash)))
			}
		}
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
	if noGrant {
		// K9: no grant. An earlier registration's grant at this pattern is unbound, so the
		// absence is what dispatch reads (as bootstrap does for its own no-scope handlers).
		p.store.Unbind(abs("system/capability/grants/" + pattern))
	} else {
		plan.retain(p, token)
		p.store.Bind(abs("system/capability/grants/"+pattern), token)
		plan.keepSigs(p)
		if kr, ok := keepRequestOf(sig, p.identity.PeerEntity()); ok {
			p.keepVerified(kr) // BEFORE (DRAFT 5): bound directly at the pointer under the handler's grant
		}
	}

	// (5) handler interface entity (discovery index).
	p.store.Bind(abs(interfaceRel), mustEntity("system/handler/interface", cbor.NewMap(
		cbor.Entry("pattern", cbor.Text(pattern)),
		cbor.Entry("name", cbor.Text(name)),
		cbor.Entry("operations", operations),
	)))

	resultPairs := []cbor.Pair{cbor.Entry("pattern", cbor.Text(pattern))}
	if !noGrant {
		// K9: the peer's own no-grant register has no token to report; `grant` is omitted
		// rather than a token nobody minted (the own act is in-process; no wire reader).
		resultPairs = append(resultPairs, cbor.Entry("grant", token.Data))
	}
	return okOutcome(mustEntity("system/handler/register-result", cbor.NewMap(resultPairs...)))
}

func (h handlersHandler) unregister(ctx *dispatchCtx) outcome {
	p, exec := h.p, ctx.exec
	pattern, bad, ok := registerPattern(p.localPeer, exec)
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
	// grant at system/capability/grants/{pattern}, and "removes no signature"
	// (proposal C DRAFT 2 §2 item 5; the old justification, "a verified signature
	// binding is never displaced", is withdrawn with the permanence it cited — a
	// signature is not authority, markers are, S-7). BEFORE (until 2026-10-08): it unbound the signature over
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
	// GUIDE-CONFORMANCE §7a.1 `reentry_ancestors` (built with -37-A's wire rows, 0.8.3.39):
	// the credential's parent links, leaf's parent first up to and including the root.
	// Absent, the leaf is a root. It belongs to the presented arm, so without the triple it
	// is 400 invalid_params. The links ride in params, like the rest of the credential
	// (§7a.2a), and are forwarded in the outbound envelope's `included` so the target can
	// walk the chain it minted the root of.
	ancestors, hasAncestors := params.SubEntities("reentry_ancestors")
	if _, present := params.Field("reentry_ancestors"); present && !hasAncestors {
		return errOutcome(400, "invalid_params", "reentry_ancestors must be an array of capability entities")
	}
	if hasAncestors && !hasCred {
		return errOutcome(400, "invalid_params", "reentry_ancestors belongs to the presented arm")
	}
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
		for _, e := range ancestors {
			bundle.Add(e)
		}
	}
	// §1.4: `target_peer = extract_peer(uri, local_peer_id)`. The validator sends
	// the absolute form, so the URI names the target and this is literal. Where the
	// uri is PEER-RELATIVE there is no peer in it to extract and the §6.11 seam's
	// destination is the connection's remote, so that is the fallback — without it
	// Dimension 4 would pass vacuously on the default `{include: [local]}` and the
	// exemption would never be exercised.
	//
	// D DRAFT 2 item 1 (post-0.8.3.30, F195): a target dispatch_path refuses names NO
	// peer — 400 invalid_path, nothing dispatched, and never rewritten to the caller.
	// BEFORE (until 2026-11-01): extractPeer read such a target as LOCAL, and the
	// fallback below then rewrote it to the connection's remote.
	targetPeer := extractPeer(p.localPeer, target)
	if targetPeer == noPeer {
		return errOutcome(400, "invalid_path", target)
	}
	if targetPeer == p.localPeer && ctx.conn.remotePeerID != "" {
		targetPeer = ctx.conn.remotePeerID
	}
	if !checkOutboundSubDispatch(p.localPeer, targetPeer, relTarget, operation,
		p.store, ownGrant, resource, capability, hasCred, bundle) {
		// §7a.1a: the surfaced code is the AUTHORIZATION domain's code. A generic
		// transport- or gateway-class code here would launder an authorization
		// verdict into a route fault, and the ambient and presented branches would
		// then disagree about what the same gate decided.
		return errOutcome(403, "capability_denied", "outbound sub-dispatch not authorized by the handler grant")
	}

	// Keystone decision (2026-12-10, outbound_dial.go): a target naming a peer that is not
	// the caller is reached by DIALING it through its transport profile in this peer's
	// tree, never over the inbound connection to the caller. Decided after the
	// authorization above (an unauthorized dispatch is 403 whatever is reachable). A
	// failed establishment, or no profile, is 503 service_unavailable, nothing sent. The
	// dialed session stays open after its response (served, never pooled for reuse).
	// BEFORE (until 2026-12-10): every target rode the inbound connection, so a target
	// naming a third peer sent its EXECUTE to the caller, audience the caller.
	via := ctx.conn
	caller := ""
	if ctx.conn != nil {
		caller = ctx.conn.remotePeerID
	}
	if targetPeer != p.localPeer && targetPeer != caller {
		dialed, why := p.dialNamedPeer(targetPeer)
		if dialed == nil {
			return errOutcome(503, "service_unavailable", why)
		}
		// The dialed session stays open, served by this peer like any session it dialed
		// (§4.1), until shutdown or the remote closes it. Closing it after the response made
		// the peer it reached unable to renew down it (security.renew_served_by_the_dialing_end).
		via = dialed.c
	}
	// The ancestors travel with the granters: outboundDispatch puts both in `included`.
	// The outbound EXECUTE carries NO `resource` (2026-12-10): `operation` on `target`
	// accesses no data path this handler can name (§3.2: `resource` "identifies the data
	// paths being accessed"; absent, the resource dimension is unchecked at dispatch, §5.2).
	// `resource` above is the §1.4 gate's Dimension 2 at THIS peer, never a claim to the
	// target. BEFORE (until 2026-12-10): it was sent as the EXECUTE's `resource`
	// (`system/handler/{pattern}`), and a target-minted credential scoped to the echo path
	// itself (`/{P}/system/validate/echo`) did not cover it: P answered 403.
	env, ok, timedOut := p.outboundDispatch(via, target, operation, inner, capability, append(ancestors, granterPeers...), capSigs, cbor.Value{}, deadline)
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
		if via == nil || via.outbound == nil || (deadline > 0 && via.outboundWithin == nil) {
			return errOutcome(503, "service_unavailable", "no live section 6.11 reentry connection")
		}
		return errOutcome(503, "connection_broken", "the section 6.11 reentry connection closed before the response")
	}
	// §6.12 (core 0.8.3.27): a response "received, accepted by §3.3's tests, and
	// malformed" — a required field (§3.3: request_id, status, result) missing, or an
	// error status with no `code` — is 502 protocol_error. One that FAILS §3.3's tests
	// never reaches here: the transport discarded it and the deadline runs on.
	// BEFORE (2026-10-16): a missing status read as 0 and a missing result as {}.
	status, hasStatus := env.Root.Uint("status")
	resultCbor, hasResult := env.Root.Field("result")
	_, hasID := env.Root.Text("request_id")
	if !hasStatus || !hasResult || !hasID || (status >= 400 && !resultHasCode(resultCbor)) {
		return errOutcome(502, "protocol_error", "the reentry response is malformed")
	}
	return okOutcome(mustEntity("primitive/any", cbor.NewMap(
		cbor.Entry("status", cbor.Uint(status)),
		cbor.Entry("result", resultCbor),
	)))
}

// ── small helpers ───────────────────────────────────────────────────────────

// resultHasCode: an error response's `result` is a system/protocol/error entity
// carrying a text `code` (§3.3).
func resultHasCode(result cbor.Value) bool {
	data, ok := MapField(result, "data")
	if !ok {
		return false
	}
	c, ok := MapField(data, "code")
	return ok && c.Kind == cbor.KindText && c.Text != ""
}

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


// putResult is core 0.8.4.20 §6.3 *put's result* (-M): a `put` that succeeds answers a `system/hash`
// whose `data` IS the hash now bound at the path (a byte string, never a map carrying it): the
// written entity's content_hash, or ZERO_HASH (§1.2) after a removal. BEFORE (until 2026-12-21):
// `{hash: h}` for a write and `system/tree/put-result {removed: true}` for a removal.
func putResult(bound []byte) Entity {
	return mustEntity("system/hash", cbor.Bytes(bound))
}
