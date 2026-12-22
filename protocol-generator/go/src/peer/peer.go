package peer

// peer.go — Peer assembly: bootstrap, the four MUST system handlers (§6.2: tree,
// handler, capability, connect), the §6.5 dispatch chain, §6.6 resolution, §6.9
// bootstrap (incl. §6.9a peer-authority bootstrap), and per-connection state.
//
// Dispatch idiom: operation dispatch is a Go method table — each handler is a
// value implementing handleOp(op string, ctx *dispatchCtx) outcome, where the
// per-operation switch lives inside the handler method (the idiomatic Go
// single-dispatch ladder; contrast the Common-Lisp peer's CLOS multiple
// dispatch). Unknown operations fall to the default 501 arm. The §6.6 backward
// tree-walk resolves a request URI to a bootstrapped handler instance.

import (
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// Peer is a bootstrapped Entity Core peer.
type Peer struct {
	identity    Identity
	store       *Store
	localPeer   string
	openGrants  bool // --debug-open-grants: mint a wide admin cap
	conformance bool // --validate: §7a system/validate/* handlers

	handlers map[string]handler // pattern -> handler instance

	// handlerOps is each compiled handler's operation set, from the manifest it is
	// bootstrapped with (bootstrapSpec.ops): §6.5's operation-existence test, the last
	// refusal before the handler, reads it without running the handler's body. A pattern with no entry (a test's own handler) is tested by
	// its body alone.
	handlerOps map[string]map[string]bool

	// noGrant names the compiled handlers the peer installed itself that declare no
	// scope (close-out B, B-2): they receive NO grant, and dispatch reads the absence
	// as admitting nothing. Written at bootstrap only; every other pattern's missing
	// grant stays a refusal.
	noGrant map[string]bool

	netOnce sync.Once
	netSt   *netState // the sessions' shared bounds and records (transport.go)
}

// Identity returns the peer's identity.
func (p *Peer) Identity() Identity { return p.identity }

// Store returns the peer's store (for emit-consumer registration in tests/hosts).
func (p *Peer) Store() *Store { return p.store }

// LocalPeer returns the peer's local peer_id.
func (p *Peer) LocalPeer() string { return p.localPeer }

// conn is per-session state (§4.2: "Session state is per-session"). A conn with
// onSession == false is an in-process dispatch, which no session carries: §4.2a's
// session-author rule and §3.2's required `audience` are properties of a request on a
// session and are not asked of it.
type conn struct {
	established bool
	onSession   bool
	binding     []byte // the channel's binding value: what every session-proof must bind
	channel     string // the binding this session runs (K-1): every proof's `channel`
	suite       string // what the binding negotiated (§3.13 parameters.suite)
	// The authenticated remote (§4.6 / §4.7): its peer-id and its system/peer, whose
	// content hash is the only `author` this session carries (§4.2a).
	remotePeerID string
	remotePeer   Entity
	// receivedGrant is `authenticate.grant` — the initiator's capability for us (§4.4).
	receivedGrant Entity
	// heldToken, heldGranter and heldTokenSig are the credential the OTHER end of this
	// session delivered at establishment (§4.4: each end of a session between serving
	// peers holds a grant from the other): the token, the identity that granted it, and
	// its signature. Filled at the responder from `authenticate.grant` and the token and
	// signature its `included` carried, and at the initiator from the grant the
	// authenticate response delivered (renew's included). It is what this peer presents
	// to that end on dispatch-outbound's ambient arm (core -C Am. 9 row 68). Empty when
	// the other end delivered none, or delivered a hash it did not carry.
	heldToken, heldGranter, heldTokenSig Entity
	sessionID                            string // §3.13 {session}
	establishedAt                        uint64
	outbound                             outboundFn
	// outboundWithin is the same seam with a per-request deadline (R-h). nil on a
	// connection that cannot honour one — the caller then refuses a requested
	// deadline rather than silently waiting without it.
	outboundWithin func(req Envelope, d time.Duration) (Envelope, bool, bool)
}

// nextOutRequestID is a fresh outbound request_id (newRequestID). It was a counter on
// this connection, taken atomically (F92); F108 (carried DRAFT 4 §4.2a) retired the
// counter, because one that restarts with each connection repeats its ids.
func (c *conn) nextOutRequestID() string { return newRequestID() }

// outboundFn sends an EXECUTE envelope over the connection and awaits its
// correlated EXECUTE_RESPONSE (§6.13(b) reentry seam). nil when the request did
// not arrive over a reentrant connection.
type outboundFn func(req Envelope) (Envelope, bool)

// outcome is a handler result: a status, a result entity, and any included
// protocol entities to carry back.
type outcome struct {
	status   uint64
	result   Entity
	included []Entity
}

func okOutcome(result Entity, included ...Entity) outcome {
	return outcome{status: 200, result: result, included: included}
}

func errOutcome(status uint64, code, message string) outcome {
	return outcome{status: status, result: ErrorResult(code, message)}
}

// dispatchCtx is the §6.6 HandlerContext threaded into a handler.
type dispatchCtx struct {
	exec      Entity
	conn      *conn
	included  Included
	callerCap Entity
	hasCap    bool

	// ownGrant is the handler's OWN grant as dispatch VALIDATED it (§6.8, R-d). A
	// handler reads it from here rather than re-resolving the store, so the grant it
	// spends is the one that was validated. Zero on the pre-auth connect route.
	ownGrant Entity

	// The two values §6.3's `check_path_permission` needs and the dispatch check
	// already computed. They are carried rather than recomputed because the
	// handler-level check MUST run against the same authority the dispatch check
	// resolved — recomputing invites the two to drift.
	//
	// ⛔ THE DISCRIMINATOR IS NOT WHO NAMED THE PATH (§6.8, corrected 0.8.2.22;
	// §9.1's floor row corrected 0.8.2.31, which is where the wrong version was
	// still being published). This comment said "§6.8 is explicit that the
	// authority is selected by who named the path" — that is the superseded rule,
	// and §6.8 now says "never by who derived the path" and "derivation is not the
	// discriminator" in those words. The rule is WHETHER THE ACCESS SERVES A LIVE
	// CALLER'S REQUEST: in service of it — a path the caller named OR one the
	// handler derived within it — the caller's verified capability AND the
	// executing handler's own grant, and BOTH must pass; on the handler's own
	// behalf, the handler's own grant alone; a peer-root dispatch, no check. The
	// two are duals and flattening the intersection makes the §6.3 listing filter
	// vacuous. checkOutboundSubDispatch is where the conjunction is enforced for
	// the §6.13(b) outbound seam.
	//
	// `pattern` is the OWNING handler's pattern (§6.3, 0.8.2.23): for the tree
	// handler the owner and the runner coincide, so the distinction is not
	// observable here, but the field is named for the owner because that is what
	// the parameter means.
	pattern string

	// matched is the grant entry dispatch matched (-G G4, §5.2: "A handler decides from
	// the grant entry dispatch matched [MUST]") — the FIRST entry of callerCap's `grants`,
	// in order, that passed every test of check_permission's loop (checkPermissionMatch).
	// A handler that applies a grant's `allowances` or `constraints` applies THIS entry's
	// (matchedGrant); any further decision from the caller's grants goes through
	// checkPermission / checkGrantCovers / checkPathPermission, never by matching grant
	// fields itself. hasMatched is false on a context dispatch did not build.
	matched    grantRec
	hasMatched bool

	// peerAct is the peer's OWN administrative act (core -F Am. 3 F13, §6.2 / §6.8
	// *Peer-level writes*): the operator's withdrawal (configure the entry, then revoke
	// every root the naming names), local configuration. It is SET IN ONE PLACE ONLY,
	// peerActAt() below (behind peerAct and peerActHandlers) — the administrative entry, which builds its own context and is
	// reachable from no request: runChain, the connect route and every handler's
	// sub-dispatch build contexts that leave it false. It is NEVER inferred from a null
	// capability: a context with no capability and no peerAct is no authority, and
	// revoke and configure deny it 403 capability_denied (check_grant_covers on a null).
	// Core -F Am. 5 F17 (§14.4): `register` reads it too — own act is the one road with
	// no bound and no `minted_under`, and no other context reaches that road.
	peerAct bool

	// ownBehalf / handlerGrant: an access a handler makes on its OWN behalf (core -F Am. 5
	// F17, §14.4; §6.8's table: "the executing handler's own grant for one it makes on its
	// own behalf"). handlerGrant is that handler's own grant, and it is the authority the
	// access runs under (accessAuthority). Set in ONE place only, handlerOwnBehalf() below,
	// which no request and no wire route reaches.
	ownBehalf    bool
	handlerGrant Entity
}

// accessAuthority is §14.4's `authority_of_this_access(request, ctx)` (core -F Am. 5
// F17, reading §6.8's table at the access): the principal's capability when the access
// serves a caller's request; the executing handler's own grant when a handler acts on its
// own behalf; otherwise none (ok == false). The peer's own act is NOT an authority here —
// it is ctx.peerAct, an explicit state, never inferred from the none this answers.
func (ctx *dispatchCtx) accessAuthority() (Entity, bool) {
	switch {
	case ctx == nil:
		return Entity{}, false
	case ctx.hasCap:
		return ctx.callerCap, true
	case ctx.ownBehalf:
		return ctx.handlerGrant, true
	}
	return Entity{}, false
}

// peerAct runs a system/capability operation (`revoke`, `configure`) as the peer's own
// administrative act — §6.8 *Peer-level writes*, outside the dispatch chain: no
// capability is presented, none is checked, and nothing is minted under one (the entry
// carries neither `minted_under` nor `expires_at`). peerActAt is the one place
// dispatchCtx's peerAct is set (core -F Am. 3 F13: "an explicit state, set only at its
// administrative entry and reachable from no request and no handler's sub-dispatch").
// BEFORE (until 2026-12-07): the peer's own act was a handler call with NO capability,
// and revoke/configure read that null as the peer's own act — so any in-process caller
// reaching system/capability with no capability wrote markers and policy entries.
func (p *Peer) peerAct(op string, params Entity) outcome {
	return p.peerActAt(capabilityHandler{p}, "system/capability", op, params)
}

// peerActHandlers runs a system/handler operation (`register`, `unregister`) at target
// (system/handler/{pattern}) as the peer's own act (core -F Am. 5 F17, §14.4: "The peer's
// own act (startup, local configuration) is an explicit state, never inferred from a
// null"). The grant it mints carries neither `minted_under` nor `expires_at`. Bootstrap
// does not reach `register` (bootstrapHandlerEntities binds the five writes itself), so
// no peer-internal code calls this today; it is the road one must take.
// BEFORE (until 2026-12-07): the peer's own register was a handler call with NO
// capability, and register read that null as the peer's own act.
func (p *Peer) peerActHandlers(op, target string, params Entity) outcome {
	return p.peerActAt(handlersHandler{p}, "system/handler", op, params, withResource(ResourceTarget(target)))
}

// peerActAt builds the own-act context: the ONE place peerAct is set.
func (p *Peer) peerActAt(h handler, rel, op string, params Entity, opts ...execOpt) outcome {
	exec := MakeExecute("peer-act", "/"+p.localPeer+"/"+rel, op, params,
		append([]execOpt{withAuthor(p.identity.IdentityHash())}, opts...)...)
	return h.handleOp(op, &dispatchCtx{exec: exec, included: make(Included), peerAct: true})
}

// handlerOwnBehalf is the in-process seat for a handler that reaches system/handler on
// its OWN behalf — an autonomous sub-dispatch, no caller (core -F Am. 5 F17, §14.4; §6.8:
// "For autonomous operations (no external caller) … The handler grant is the sole
// authority"). This peer has no production road for it (no handler of ours sub-dispatches
// to system/handler); the seat exists so the rule is built and driven, and it is
// unreachable from the wire: runChain and the connect route never set ownBehalf.
//
// It first runs §5.2's check_grant_covers("system/handler", op, {targets: [target]},
// handlerGrant) — the dispatch check the sub-dispatch would face — and a grant that does
// not cover it is 403 capability_denied, nothing written. Then the operation runs with
// handlerGrant as the authority of the access (accessAuthority): `register` bounds the
// requested grant by it (403 scope_exceeds_authority), mints under its content hash and
// takes its expires_at, exactly as for a caller's capability. The handlers handler's own
// writes stay under its own grant (ownPut), validated here as dispatch validates it.
func (p *Peer) handlerOwnBehalf(handlerGrant Entity, op, target string, params Entity) outcome {
	res := ResourceTarget(target)
	exec := MakeExecute("own-behalf", "/"+p.localPeer+"/system/handler", op, params,
		withAuthor(p.identity.IdentityHash()), withResource(res))
	if !p.checkGrantCovers("system/handler", op, &res, handlerGrant, true, capResolve(nil, p.store)) {
		return errOutcome(403, "capability_denied", "own behalf: the handler's grant does not cover "+op+" at "+target)
	}
	pattern := "/" + p.localPeer + "/system/handler"
	ownGrant, code := p.validateOwnGrantCode(pattern)
	if code != "" {
		return errOutcome(403, code, "")
	}
	return handlersHandler{p}.handleOp(op, &dispatchCtx{exec: exec, included: make(Included),
		pattern: pattern, ownGrant: ownGrant, ownBehalf: true, handlerGrant: handlerGrant})
}

// matchedGrant is the entry a handler applies (-G G4): dispatch's matched entry, or ok ==
// false when this context was not built by dispatch (no entry was matched, so none is
// applied). No handler of this peer applies allowances or constraints today; this is the
// one accessor one must use.
func (ctx *dispatchCtx) matchedGrant() (grantRec, bool) {
	if ctx == nil || !ctx.hasMatched {
		return grantRec{}, false
	}
	return ctx.matched, true
}

// boundBody is the language-native body bound to the handler at rel (peer-relative) —
// K8 / AL1. §6.1: "The mechanism for associating language-native code with a handler
// manifest is implementation-defined"; keystone's choice is the INSTALLED PATTERN. A body is
// bound only when rel is a pattern the peer installed (p.handlers, filled by bootstrap — the
// system/validate/* bodies only when --validate installed them); the system/handler entity at
// rel, whoever last wrote it, is the manifest it runs under (the tree is the source of truth).
// A handler entity at a pattern the peer never installed gets no body → 501.
func (p *Peer) boundBody(rel string) (handler, bool) {
	inst, ok := p.handlers[rel]
	return inst, ok
}

// handler is a bootstrapped system handler.
type handler interface {
	handleOp(op string, ctx *dispatchCtx) outcome
}

// ── randomness (crypto/rand) ─────────────────────────────────────────────────

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// ── grant construction (§4.4 / §5.4) ────────────────────────────────────────

func scopeCbor(incl, excl []string) cbor.Value {
	if len(excl) > 0 {
		return cbor.NewMap(
			cbor.Entry("include", strList(incl...)),
			cbor.Entry("exclude", strList(excl...)),
		)
	}
	return cbor.NewMap(cbor.Entry("include", strList(incl...)))
}

type grantSpec struct {
	handlers   []string
	resources  []string
	operations []string
	peers      []string // nil = absent
}

func (gs grantSpec) toCbor() cbor.Value {
	pairs := []cbor.Pair{
		cbor.Entry("handlers", scopeCbor(gs.handlers, nil)),
		cbor.Entry("resources", scopeCbor(gs.resources, nil)),
		cbor.Entry("operations", scopeCbor(gs.operations, nil)),
	}
	if gs.peers != nil {
		pairs = append(pairs, cbor.Entry("peers", scopeCbor(gs.peers, nil)))
	}
	return cbor.NewMap(pairs...)
}

func grantsCbor(specs ...grantSpec) cbor.Value {
	vs := make([]cbor.Value, len(specs))
	for i, gs := range specs {
		vs[i] = gs.toCbor()
	}
	return valList(vs...)
}

// discoveryFloor is the §4.4 floor every authenticated identity gets.
func discoveryFloor() []grantSpec {
	return []grantSpec{
		{handlers: []string{"system/tree"}, resources: []string{"system/type/*", "system/handler/*"}, operations: []string{"get"}},
		{handlers: []string{"system/capability"}, resources: []string{}, operations: []string{"request"}},
	}
}

// openGrantsScope is the degenerate [default -> *] (= --debug-open-grants).
func openGrantsScope() []grantSpec {
	return []grantSpec{{handlers: []string{"*"}, resources: []string{"*", "/*/*"}, operations: []string{"*"}, peers: []string{"*"}}}
}

// ownerGrants is full owner authority over /{peer_id}/* (§6.9a).
func (p *Peer) ownerGrants() []grantSpec {
	return []grantSpec{{handlers: []string{"*"}, resources: []string{"*"}, operations: []string{"*"}, peers: []string{p.localPeer}}}
}

// ── token mint (§4.4 / §6.9a) ───────────────────────────────────────────────

// mintToken mints + signs a capability token granted by us to granteeHash.
//
// expiresAt carries §5.6's MIN_DEFINED ceiling: nil means no term was defined
// and the token genuinely has no expiry (the ONLY "no bound" spelling), while a
// non-nil value is emitted verbatim — including a value equal to created_at,
// which §5.6 rule 2 requires for ttl_ms == 0 and which means "already expired at
// every observable instant", not "unbounded".
//
// Note the ordering constraint this imposes on callers: created_at is sampled
// HERE, but the duration terms feeding expiresAt must be converted against that
// same created_at. mintTokenAt exists so a caller can pin the instant once and
// use it for both, rather than sampling the clock twice and skewing the two.
func (p *Peer) mintToken(granteeHash []byte, grants cbor.Value, parent []byte, expiresAt *uint64) (token, sig Entity) {
	return p.mintTokenAt(nowMillis(), granteeHash, grants, parent, expiresAt)
}

// mintTokenAt is mintToken with the created_at instant supplied by the caller,
// so a computed expires_at is guaranteed to be relative to the SAME instant that
// lands in the token. §5.10/§5.2 also require the evaluation timestamp to be
// sampled once per verdict rather than re-read per term.
func (p *Peer) mintTokenAt(createdAt uint64, granteeHash []byte, grants cbor.Value, parent []byte, expiresAt *uint64) (token, sig Entity) {
	return p.mintTokenLinked(createdAt, granteeHash, grants, "parent", parent, expiresAt)
}

// mintTokenMintedUnder mints a grant at a caller's request (S-15 rules 2–3): its link
// to the caller's presented token is `minted_under`, never §5.5's `parent` (core
// post-0.8.3.25 B C-10, ruled). Such a grant is the handler's own dispatch authority
// and is never presented: verifyCapabilityChainRootedAt refuses any link carrying it.
func (p *Peer) mintTokenMintedUnder(createdAt uint64, granteeHash []byte, grants cbor.Value, mintedUnder []byte, expiresAt *uint64) (token, sig Entity) {
	return p.mintTokenLinked(createdAt, granteeHash, grants, "minted_under", mintedUnder, expiresAt)
}

// mintNonce is §3.6's `nonce`: 16 bytes from a cryptographically secure source.
// crypto/rand.Read does not fail on any platform this peer builds for (Go ≥ 1.24).
func mintNonce() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

func (p *Peer) mintTokenLinked(createdAt uint64, granteeHash []byte, grants cbor.Value, linkKey string, link []byte, expiresAt *uint64) (token, sig Entity) {
	return p.mintTokenCarrying(createdAt, granteeHash, grants, linkKey, link, expiresAt, nil)
}

// mintTokenCarrying is mintTokenLinked with core 0.8.4.18 rule 4's carried depth (-N): a
// token minted at a caller's request, or at a handshake under a live entry's chain, carries
// the `max_delegation_depth` mintCaveats gives (nil: none). Never a ttl caveat, which
// clamps the token's own expires_at instead.
func (p *Peer) mintTokenCarrying(createdAt uint64, granteeHash []byte, grants cbor.Value, linkKey string, link []byte, expiresAt, maxDelegationDepth *uint64) (token, sig Entity) {
	parent := link
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(granteeHash)),
		cbor.Entry("grants", grants),
		cbor.Entry("created_at", cbor.Uint(createdAt)),
		// 0.8.3.34 §5.1 *Across a restart*: this peer is memory-only, so it takes the
		// second branch, and every root it mints after a start must differ from every root
		// it minted before. A `nonce` of 16 CSPRNG bytes on every runtime mint, root or
		// self-delegated child, chosen here and never taken from a request [MUST] (§3.6).
		// Configured authority MAY omit it; this peer carries it there too.
		cbor.Entry("nonce", cbor.Bytes(mintNonce())),
	}
	if expiresAt != nil {
		pairs = append(pairs, cbor.Entry("expires_at", cbor.Uint(*expiresAt)))
	}
	if parent != nil {
		pairs = append(pairs, cbor.Entry(linkKey, cbor.Bytes(parent)))
	}
	if maxDelegationDepth != nil {
		pairs = append(pairs, cbor.Entry("delegation_caveats",
			cbor.NewMap(cbor.Entry("max_delegation_depth", cbor.Uint(*maxDelegationDepth)))))
	}
	token = mustEntity("system/capability/token", cbor.NewMap(pairs...))
	sig = p.identity.SignEntity(token)
	return token, sig
}

// fixtureSigningAct is a TEST-FIXTURE seam and nil in every build of the peer. The unit
// tests sign roots with a peer's key directly — p.mintToken, or a token built by hand and
// signed with the peer's Identity — which is an act outside any operation of the peer,
// and -K DRAFT 2 K3 refuses such a root until "the act that signs it" records it
// (§3.2). main_test.go's TestMain installs a hook, run as each request enters runChain,
// that records every such root the request carries: it is that act, done by the fixture.
// The -K tests (k_draft2_test.go) switch it off to drive the unrecorded road.
// Production records only at the operations that sign (issuance.go).
var fixtureSigningAct func(p *Peer, env Envelope)

// ── §6.9a seed policy (authenticate-time grant derivation) ──────────────────

// seedEntryGrants returns the raw grants list from a seed-policy entry, handling
// both §6.9a.0 shapes: a cap token (detached-signature — §3.5's read recipe at the
// local peer's pointer: the bytes there verify over the token's hash under the local key,
// no field compared (C DRAFT 5 item 2); signatureAtPointer) or a policy-entry. A token whose signature is not found there
// grants nothing (fail closed) — the store no longer guarantees what a pointer holds
// (proposal C DRAFT 2; BEFORE 2026-10-25 this checked the math only, relying on the
// store's write rule for target and signer).
func (p *Peer) seedEntryGrants(e Entity) (cbor.Value, bool) {
	if !p.policyEntryLive(e) {
		return valList(), true // §6.2 0.8.3.26: a dead entry matches and grants nothing
	}
	switch e.Type {
	case "system/capability/token":
		if _, ok := signatureAtPointer(p.store, p.identity.PeerEntity(), e.Hash); ok {
			if g, ok := e.Field("grants"); ok && g.Kind == cbor.KindArray {
				return g, true
			}
		}
	case "system/capability/policy-entry":
		if g, ok := e.Field("grants"); ok && g.Kind == cbor.KindArray {
			return g, true
		}
	}
	return cbor.Value{}, false
}

// policyEntryLive is §6.2 *Mints at a caller's request* rule 3 at the reader (0.8.3.26):
// a policy entry is live unless it is expired or its `parent` walk is expired, revoked
// or unresolvable (storedAuthorityVerdict — validity and is_revoked, never §5.5
// linkage, and never the root's issuance record: -F Am. 1 F6, §5.1). It is the one
// predicate dispatch's validateOwnGrantCode runs too. A dead entry still matches; it grants nothing and contributes no lifetime
// term. A token-shaped seed entry is read by seedEntryGrants' own signature check — and,
// when it carries `minted_under`, by this predicate as well (below).
//
// -F Am. 3 F12: an entry at a policy path that does not decode is DEAD, never absent and
// never live — it matches (it is found by its path), grants nothing, and suppresses
// `default`. Its `minted_under` present and not a byte string (storedHop's bad hop; A2)
// is refused here, so every reader that asks this predicate — authenticate and renew
// (mintHandshakeToken → deriveSeedGrants), `request` (requestCeiling) — reads it dead;
// an entry of another type, or a policy-entry whose `grants` is not an array, grants
// nothing through seedEntryGrants. A `minted_under` that is null is absent (§1.3).
// That reading reaches a TOKEN-shaped entry too: one carrying `minted_under` (present,
// not null) is a stored entry minted under a caller, so it is asked this predicate like a
// policy-entry. BEFORE (until 2026-12-07): any token at a policy path was live here, its
// `minted_under` unread — so a text `minted_under` on a token-shaped entry was live.
func (p *Peer) policyEntryLive(e Entity) bool {
	if !policyEntryDecodes(e) {
		return false // -F F12 / AL3: matches, grants nothing, suppresses default
	}
	if e.Type == "system/capability/policy-entry" {
		return p.storedAuthorityVerdict(e) == VerdictAllow
	}
	if v, ok := e.Field("minted_under"); ok && v.Kind != cbor.KindNull {
		return p.storedAuthorityVerdict(e) == VerdictAllow
	}
	return true
}

// policyEntryDecodes is -F §12.3 F12's "does not decode as a policy entry", read as a
// type-level decode (AL3): a policy-entry whose grants is an array, peer_pattern text,
// expires_at / ttl_ms uint, null or absent, and minted_under bytes, null or absent; a
// token-shaped entry is decoded as that shape and only its minted_under is tested. Any other
// type is dead. Grant members are not judged here (§3.6: an unreadable grant grants nothing
// where it is read).
// Either shape decodes only if its `data` is a map (core 0.8.4.10 §6.2 *Withdrawal*: "one
// that does not decode (its `data` not a map included)").
// BEFORE (until 2026-12-08): a token was tested on its `minted_under` alone, which a non-map
// `data` reads as absent, so it decoded — the withdrawal naming took it for an own-act root
// and reported itself complete. At policy resolution the change is not observable: such a
// token was live and its grants unreadable (seedEntryGrants → not ok → the floor, an empty
// request ceiling), and is now dead (an empty list → the same floor, the same ceiling).
func policyEntryDecodes(e Entity) bool {
	if e.Data.Kind != cbor.KindMap {
		return false
	}
	optKind := func(name string, k cbor.Kind) bool {
		v, ok := e.Field(name)
		return !ok || v.Kind == cbor.KindNull || v.Kind == k
	}
	switch e.Type {
	case "system/capability/policy-entry":
		g, ok := e.Field("grants")
		if !ok || g.Kind != cbor.KindArray {
			return false
		}
		if pp, ok := e.Field("peer_pattern"); !ok || pp.Kind != cbor.KindText {
			return false
		}
		return optKind("expires_at", cbor.KindUint) && optKind("ttl_ms", cbor.KindUint) &&
			optKind("minted_under", cbor.KindBytes)
	case "system/capability/token":
		return optKind("minted_under", cbor.KindBytes)
	}
	return false
}

// matchedPolicyEntry is §6.2's resolution for a remote identity: exact match on its
// hex system/peer hash, then its Base58 peer-id (the pre-contact form), then `default`.
// An entry that matches suppresses the fallback even when its grants are empty.
//
// Core -F Am. 5 F15 (§14.2): a policy path BOUND to a hash whose entity this peer does
// not hold MATCHES — the binding is at the path, and resolution finds an entry by its
// path — and is DEAD: it answers unheldPolicyEntry, an entity of no type, which
// policyEntryDecodes refuses, so every reader of the matched entry reads it as F12's
// undecodable entry: authenticate and renew (deriveSeedGrants → the floor only;
// mintHandshakeToken → no ttl_ms term, it has none it can read), the dialer's reciprocal
// grant (the same mint), and `request` (requestCeiling → an empty ceiling; mintBounded →
// no entry term). `default` is suppressed. If the bytes return (sync, a fetch by hash)
// the entry is read as written.
// BEFORE (until 2026-12-07): GetAt alone, so a bound entry whose bytes were not held read
// as NO entry and fell through to `default`, which may grant more — losing state widened
// what the peer honored.
func (p *Peer) matchedPolicyEntry(remotePeer Entity, remotePeerID string) (Entity, bool) {
	base := "/" + p.localPeer + "/system/capability/policy/"
	for _, key := range []string{hexOf(remotePeer.Hash), remotePeerID, "default"} {
		if key == "" {
			continue // an unresolved peer-id form: that key does not exist
		}
		if e, ok := p.store.GetAt(base + key); ok {
			// §6.2 `configure` (0.8.3.26): an entry that is expired, or whose `parent`
			// is expired or revoked, STILL MATCHES and grants nothing — it suppresses
			// the fallback exactly as an empty entry does. Whether it is live is the
			// reader's question (policyEntryLive), never resolution's.
			return e, true
		}
		if p.store.HashAt(base+key) != "" {
			return unheldPolicyEntry(), true // F15: bound, not held — matches, dead
		}
	}
	return Entity{}, false
}

// unheldPolicyEntry stands for an entry bound at a policy path whose entity this peer does
// not hold (core -F Am. 5 F15). It has no type and no fields: policyEntryDecodes refuses
// it, so it is dead at every reader, and no reader can find a term (grants, ttl_ms,
// expires_at) in it.
func unheldPolicyEntry() Entity { return Entity{} }

// deriveSeedGrants is the §6.9a authenticate-time derivation: dual-form lookup
// (hex -> Base58 -> default), then UNION the matched scope with the §4.4
// discovery floor.
func (p *Peer) deriveSeedGrants(remotePeer Entity, remotePeerID string) cbor.Value {
	entry, found := p.matchedPolicyEntry(remotePeer, remotePeerID)
	floor := grantsCbor(discoveryFloor()...)
	if !found {
		return floor
	}
	policyGrants, ok := p.seedEntryGrants(entry)
	if !ok {
		return floor
	}
	// UNION: append the matched policy grants onto the floor.
	merged := append([]cbor.Value(nil), floor.Array...)
	merged = append(merged, policyGrants.Array...)
	return cbor.Value{Kind: cbor.KindArray, Array: merged}
}

// ── §6.13(b) handler-facing outbound dispatch ───────────────────────────────

// outboundDispatch builds, signs (as the local peer), and sends an outbound
// EXECUTE through the §6.11 reentry seam on the serving connection, returning the
// correlated EXECUTE_RESPONSE envelope, or false if no reentrant connection.
// granterPeers and capSigs are PLURAL (GUIDE-CONFORMANCE §7a.1, [0.8.2.19]) so a
// K-of-N root can present every granter identity and every link signature; the
// ordinary single-granter case is a slice of one. Every member goes into
// `included` because §5.5's chain walk resolves granters and signers BY HASH out
// of that map — a granter left out is a link the verifier cannot reach, which
// fails closed as ChainUnreachable and would read as the peer refusing the
// credential form rather than as a carrier we truncated.
// deadline > 0 applies GUIDE-CONFORMANCE §7a.1b's per-request deadline; timedOut
// reports its expiry, which the caller surfaces as recv_timeout.
func (p *Peer) outboundDispatch(c *conn, uri, operation string, params Entity, capability Entity, granterPeers, capSigs []Entity, resource cbor.Value, deadline time.Duration) (env Envelope, ok bool, timedOut bool) {
	if c == nil || c.outbound == nil {
		return Envelope{}, false, false
	}
	requestID := c.nextOutRequestID()
	// D-6's sender half (DRAFT 2): a connect EXECUTE is sent with no author and no
	// capability — bare, `{root}`.
	if isConnectPath(uri) {
		req := NewEnvelope(MakeExecute(requestID, uri, operation, params))
		if deadline > 0 {
			if c.outboundWithin == nil {
				return Envelope{}, false, false
			}
			return c.outboundWithin(req, deadline)
		}
		env, ok = c.outbound(req)
		return env, ok, false
	}
	// The AMBIENT arm presents no credential AT THIS PEER'S GATE (GUIDE-CONFORMANCE §7a.1:
	// omitting the triple selects it), but the EXECUTE still carries a `capability`, as
	// every authored EXECUTE does (§3.2): the grant the target delivered when this session
	// was established (§4.4), with its granter and signature in `included` (core -C Am. 9
	// row 68; GUIDE-CONFORMANCE 1.1 §7a.1 step 4). A session whose other end delivered
	// none sends none, and a conformant target refuses it 403 (§5.2 step 3).
	// BEFORE (until 2026-12-11): the ambient arm sent no `capability` and no chain, read
	// off "no credential is presented" as a claim about the wire.
	opts := []execOpt{
		withAuthor(p.identity.IdentityHash()),
		withAudience(c.remotePeerID), // §3.2: required with author — the session's peer
	}
	if resource.Kind == cbor.KindMap {
		opts = append(opts, withResource(resource))
	}
	ambient := len(granterPeers) == 0 && len(capSigs) == 0
	if ambient && c.heldToken.Hash != nil {
		capability = c.heldToken
		granterPeers = []Entity{c.heldGranter}
		capSigs = []Entity{c.heldTokenSig}
		ambient = false
	}
	if !ambient {
		opts = append(opts, withCapability(capability.Hash))
	}
	// K-09c-3 (core §4.2a): an authored request sent over a binding that is not secure
	// carries `expires_at` — the receiver refuses one without it (400 invalid_request, the
	// structure step). The deadline ClientConnection.BuildExecute signs in, or the
	// caller's deadline_ms when that is longer, so the request does not expire while this
	// peer still waits on it (SPEC-AMBIGUITY-LOG A-GO-0815-4).
	// BEFORE (until 2026-12-10): this sender never set it, so every reentry it made over
	// `plain` was refused at the target's structure step.
	if !session.Secure(c.channel) {
		lifetime := DefaultRequestLifetime
		if deadline > lifetime {
			lifetime = deadline
		}
		opts = append(opts, withExpiresAt(nowMillis()+uint64(lifetime/time.Millisecond)))
	}
	exec := MakeExecute(requestID, uri, operation, params, opts...)
	execSig := p.identity.SignEntity(exec)
	included := make([]Entity, 0, len(granterPeers)+len(capSigs)+3)
	if !ambient {
		included = append(included, capability)
		included = append(included, granterPeers...)
		included = append(included, capSigs...)
	}
	included = append(included, p.identity.PeerEntity())
	included = append(included, execSig)
	req := NewEnvelope(exec, included...)
	if deadline > 0 {
		if c.outboundWithin == nil {
			return Envelope{}, false, false
		}
		return c.outboundWithin(req, deadline)
	}
	env, ok = c.outbound(req)
	return env, ok, false
}

// ── carried signatures: carrying persists nothing (proposal C DRAFT 2 §2 item 3) ──
//
// An inbound request's `included` is consumed for verification within that request and
// persists NOTHING — no signature, no identity — with no exception. What it carries is
// visible through the request's view for that dispatch only (capResolve /
// signatureVerifies read `included` first). The two §6.5 bullets that remain are a
// party's own effect: a handler that stores authority for later persists what verifying
// it needs (chainPersistPlan, below), and a peer keeps what it solicited.
//
// BEFORE (0.8.3.26 S-10 rev 9 until 2026-10-25): bindCarriedSignatures — an operation
// that bound an entity also bound every verifying signature its `included` carried over
// that entity, at each signer's invariant pointer, and stored the signer's system/peer.
// Removed rather than made a MAY: the caller picks the entity and, with a fresh key per
// signature, the number of signatures and identities stored. (BEFORE that, until
// 2026-10-11: ingestSignatures bound every signature in every inbound envelope.)

// ── built-in writes under the handler's own grant (S-15 B1) ────────────────────

// ownPut is a built-in handler's write under its OWN grant (landed §6.2 "under its own
// grant"; revision 14 S-15: a handler receives exactly the scope it declares). Binding a
// path is a `system/tree:put` on it, so the check is check_path_permission on the
// handler grant dispatch validated, in the local frame. A context with no caller
// capability is the peer's own in-process act (bootstrap, a test driving a handler
// directly) and is not a dispatch; it is not checked. A handler acting on its own behalf
// (handlerOwnBehalf, core -F Am. 5 F17) carries no caller capability and IS checked: the
// seat validated the handlers handler's grant into ctx.ownGrant as dispatch does.
func (p *Peer) ownPut(ctx *dispatchCtx, path string) bool {
	if ctx == nil || (!ctx.hasCap && !ctx.ownBehalf) {
		return true
	}
	return checkPathPermission(p.localPeer, "put", path, ctx.ownGrant, "system/tree")
}

func (p *Peer) ownPutAll(ctx *dispatchCtx, paths []string) bool {
	for _, path := range paths {
		if !p.ownPut(ctx, path) {
			return false
		}
	}
	return true
}

// ── persisting stored authority (S-10, for S-15's `parent`) ───────────────────

// chainPlan is what `register` and `configure` persist so the `parent` they record
// resolves later (S-7's is_revoked treats an unresolvable parent as revoked). Companion
// item 20 (DRAFT 7): "A handler that stores a capability to wield or present after the
// request stores, as its own effect, every link, and then keeps each link's signature
// with its granter's identity (system/signature:keep, which stores the identity). The
// links are held for as long as the authority is." So: the links go to the content store
// and are RETAINED (Store.Retain — the declared retention C DRAFT 6's *held* reads), then
// each verifying signature is kept through keepVerified with the identity that signed it.
// No system/peer is stored as a separate step: keep stores the identity of each signature
// it keeps, and a carried identity that signs no link is not stored.
//
// BEFORE (2026-10-25, DRAFT 5): the plan stored every granter and grantee system/peer as a
// separate step and bound each signature at its pointer directly, under a
// /*/system/signature/* grant in the handler's own scope. C DRAFT 7 item 3c: no grant over
// any system/signature/ path, the peer's own handlers included; they keep through keep.
type chainPlan struct {
	links []Entity
	sigs  []struct{ sig, identity Entity }
}

// retain stores and retains every link against owner, the entity whose binding the chain
// serves (C DRAFT 10 item 3c): the policy entry configure binds, or the handler grant
// register binds. The handler then binds owner, and only then calls keepSigs: keep refuses
// a target that is not held, and a link retained for an owner not yet bound is not held.
// BEFORE (until 2026-11-03): one apply() retained with no owner and kept in the same pass.
func (c chainPlan) retain(p *Peer, owner Entity) {
	for _, e := range c.links {
		p.store.PutEntity(e)
		p.store.Retain(e.Hash, owner.Hash)
	}
}

func (c chainPlan) keepSigs(p *Peer) {
	for _, s := range c.sigs {
		if kr, ok := keepRequestOf(s.sig, s.identity); ok {
			p.keepVerified(kr) // verified already by chainPersistPlan; keep re-judges it
		}
	}
}

// chainPersistPlan collects the presented capability's chain through the request's view.
// ok == false: a chain that does not collect (it verified at dispatch, so this is not
// expected). No authority (the peer's own act): nothing to persist.
// Core -F Am. 5 F17: the chain is the access's authority (accessAuthority) — the caller's
// capability, or, for a handler registering on its own behalf, that handler's own grant,
// which the new grant is minted under. BEFORE (until 2026-12-07): the caller's capability
// alone.
func (p *Peer) chainPersistPlan(ctx *dispatchCtx) (chainPlan, bool) {
	var plan chainPlan
	authority, ok := ctx.accessAuthority()
	if !ok {
		return plan, true
	}
	resolve := capResolve(ctx.included, p.store)
	chain, ok := collectChain(authority, resolve)
	if !ok {
		return plan, false
	}
	for _, link := range chain {
		plan.links = append(plan.links, link)
		// The link's EXPECTED signers: its granter, or a §3.6 root's listed signers. One
		// verifying signature per expected signer — never a signature by a party the link
		// does not name, which would let the caller choose what is stored.
		var expected [][]byte
		if gh, ok := link.Bytes("granter"); ok {
			expected = append(expected, gh)
		} else if sh, ok := multisigShape(link); ok {
			expected = append(expected, sh.signers...)
		}
		for _, signerH := range expected {
			signer, ok := resolve(signerH)
			if !ok || signer.Type != "system/peer" {
				continue
			}
			e, ok := signatureVerifies(link.Hash, signerH, signer, ctx.included)
			if !ok {
				continue
			}
			plan.sigs = append(plan.sigs, struct{ sig, identity Entity }{e, signer})
		}
	}
	return plan, true
}

// ── handler resolution (§6.6) — backward tree-walk ──────────────────────────

// resolveHandler returns the longest prefix of path bound to a system/handler
// entity, plus the matched pattern, or ok=false.
func (p *Peer) resolveHandler(path string) (pattern string, ok bool) {
	segs := splitSlash(path)
	for i := len(segs); i >= 1; i-- {
		prefix := joinSlash(segs[:i])
		if e, ok := p.store.GetAt(prefix); ok && e.Type == "system/handler" {
			return prefix, true
		}
	}
	return "", false
}

// declaredConstraintKeys is the target handler's `constraint_keys` (S-13 rev 4): read
// from its stored system/handler entity, where register carries it from the manifest.
// A built-in (in-process) handler declares none, whatever its stored entity says.
// Absent, ill-typed or non-text entries declare nothing.
func (p *Peer) declaredConstraintKeys(pattern string) []string {
	if _, builtin := p.handlers[p.stripLocal(pattern)]; builtin {
		return nil
	}
	he, ok := p.store.GetAt(pattern)
	if !ok {
		return nil
	}
	v, ok := he.Field("constraint_keys")
	if !ok || v.Kind != cbor.KindArray {
		return nil
	}
	var out []string
	for _, e := range v.Array {
		if e.Kind == cbor.KindText {
			out = append(out, e.Text)
		}
	}
	return out
}

// stripLocal strips the /{local}/ prefix from a resolved pattern.
func (p *Peer) stripLocal(pattern string) string {
	prefix := "/" + p.localPeer + "/"
	if startsWith(prefix, pattern) {
		return pattern[len(prefix):]
	}
	return pattern
}

// ── entity-native dispatch (§6.13(a)) ───────────────────────────────────────
//
// A dynamically-registered handler has no in-process body; evaluate the body at
// its expression_path. The minimal compute/literal shape is supported; richer
// bodies -> 501.
//
// (0.8.3.40: the `once` parameter and its 501 once_unsupported arm are gone — `once`
// left the core, and a request carrying it is served as if it were absent.)
func (p *Peer) entityNativeDispatch(handlerPath string) outcome {
	he, ok := p.store.GetAt(handlerPath)
	if !ok {
		return errOutcome(404, "handler_not_found", handlerPath)
	}
	// §6.1 (0.8.3.6) "No runnable body": a handler that resolves but cannot be
	// executed here — no body bound and no expression_path; an expression_path that
	// names nothing; an expression this peer cannot evaluate — answers 501
	// unsupported_operation, after check_permission and the grant validation, and
	// "never 404". These were three private spellings (no_handler_body,
	// expression_not_found 404, unsupported_expression) until 2026-10-01.
	exprPath, ok := he.Text("expression_path")
	if !ok {
		return errOutcome(501, "unsupported_operation", "no runnable body: "+handlerPath)
	}
	abs, _ := canonicalize(p.localPeer, exprPath)
	expr, ok := p.store.GetAt(abs)
	if !ok {
		return errOutcome(501, "unsupported_operation", "expression_path names nothing: "+abs)
	}
	// -J (core 0.8.4.13 §6.1 entity-native dispatch step 2; §6.8 item 1): "Run the
	// expression `register` recorded [MUST]." Reached only after step 1 (the handler
	// grant, validateOwnGrantCode in runChain). A binding whose hash is not the handler's
	// recorded `expression` — or a binding where `register` recorded none (absent, or not
	// a byte string: nothing a register writes) — is 403 permission_denied WITHOUT
	// invoking the evaluator: "the code did not come through register, and the grant is
	// evidence only for code that did". An unbound expression_path stays §6.1's *No
	// runnable body* (501, above).
	// BEFORE (until 2026-12-09): whatever was bound at expression_path at dispatch time
	// ran, so tree write at that path (without `register`) replaced the handler's body.
	if recorded, ok := he.Bytes("expression"); !ok || !bytesEqual(recorded, expr.Hash) {
		return errOutcome(403, "permission_denied", "the expression bound at expression_path is not the one register recorded")
	}
	if expr.Type == "compute/literal" {
		if value, ok := expr.Field("value"); ok {
			return okOutcome(mustEntity("compute/result", cbor.NewMap(
				cbor.Entry("value", value),
				cbor.Entry("expression", cbor.Bytes(expr.Hash)),
			)))
		}
		return errOutcome(400, "unexpected_params", "compute/literal missing value")
	}
	return errOutcome(501, "unsupported_operation", "unsupported expression kind: "+expr.Type)
}

// ── dispatch chain (§6.5) ───────────────────────────────────────────────────

// dispatch runs the §6.5 dispatch chain, returning an EXECUTE_RESPONSE envelope.
// The second return is kept for the caller's write decision and is now always
// true: every inbound root reaching here is answered.
func (p *Peer) dispatch(c *conn, env Envelope) (Envelope, bool) {
	exec := env.Root
	if exec.Type != "system/protocol/execute" {
		// §6.5's "Other type?" arm, as rewritten at 0.8.2.25 (N12/N17):
		// "400 invalid_request, coded frame; MAY then close (§3.3, §4.11). NOT a
		// bare close — that is indistinguishable from a network fault."
		//
		// §3.3 read "the connection MUST be closed", assigning no code and
		// requiring no frame, and this peer did something weaker still: it
		// returned ok=false and the transport wrote NOTHING and kept the
		// connection open, which is §4.11's other non-conformant behaviour — the
		// silent drop, "the weaker of the two precisely because nothing surfaces
		// it". This is a PRE-ADMISSION refusal: the root is not an EXECUTE, so
		// nothing was ever admitted and §4.9(c) does not reach it.
		//
		// request_id is read best-effort. An arbitrary root type is under no
		// obligation to carry one, and §4.11 licenses the uncorrelated frame
		// exactly there. We do NOT close: on a multiplexed connection that would
		// cost every ADMITTED in-flight request its response, and §4.11 leaves
		// the close to us.
		requestID, _ := exec.Text("request_id")
		return NewEnvelope(MakeResponse(requestID, 400,
			ErrorResult("invalid_request", "root entity is neither EXECUTE nor EXECUTE_RESPONSE"))), true
	}
	requestID, _ := exec.Text("request_id")
	uri, _ := exec.Text("uri")
	oc := p.runChain(c, env, exec, uri)
	resp := MakeResponse(requestID, oc.status, oc.result)
	return NewEnvelope(resp, oc.included...), true
}

func (p *Peer) runChain(c *conn, env Envelope, exec Entity, uri string) outcome {
	operation, _ := exec.Text("operation")
	if fixtureSigningAct != nil {
		fixtureSigningAct(p, env)
	}

	// The connect handler is reached pre-authentication (the handshake itself).
	// (Revision 12 withdrew S-9: no envelope's `included` is read for a key's
	// self-revocation, nothing is retained, and no session is ended by one.)

	if p.isConnectURI(uri) {
		// (0.8.3.40: no `once` refusal on a connect operation at any step — D-7's
		// §4.7 step 4 refusal is withdrawn; `once` is an unknown member, §2.10.)
		h := p.handlers["system/protocol/connect"]
		return h.handleOp(operation, &dispatchCtx{exec: exec, conn: c, included: env.Included})
	}

	// (S-10 rev 9: no envelope ingestion. What `included` carries is the request's
	// view for this dispatch; nothing is written for being carried.)

	// §4.7 (0.8.2.6) — THE ADDRESS IS EVALUATED BEFORE AUTHENTICATION, and this gate used
	// to sit below the verdict switch. A pre-establishment EXECUTE naming a FOREIGN
	// namespace is 400 invalid_request, not the 401 an unauthenticated request would
	// otherwise take: §4.7's own reason is that "a 401 directs the caller to authenticate
	// and retry, and for a foreign-namespace address that retry cannot succeed at any
	// authentication state — so the 401 names a remedy that does not exist." §6.5 step 3
	// calls it "a gate, not an ordering preference" and §1.4 makes the downstream
	// permission check unreachable on this path, so evaluating authentication first can
	// only mislead.
	//
	// Guarded on the FULL validate_absolute_path so an INVALID path keeps its own
	// disposition (400 invalid_path, below, after the verdict) rather than being
	// silently re-coded here — an invalid path names no peer, foreign or local.
	//
	// AN INVALID PATH BEFORE ESTABLISHMENT (the post-0.8.3.23 proposal's P-5, accepted
	// by the operator 2026-10-03): §4.7's address table gains the row "pre-establishment
	// EXECUTE whose path fails validate_absolute_path → 400 invalid_path", ordered
	// before the foreign-namespace row, for §4.7's own reason — no authentication state
	// makes the retry a 401 names succeed. BEFORE: pre-establishment `/foo/system/tree` → 401.
	//
	// THE ADDRESS IN EVERY CONNECTION STATE (post-0.8.3.24 proposal rev 1, X-2/X-3):
	// §6.5's address block sits above the connection-state fork — canonicalize, then
	// validate_absolute_path → 400 invalid_path, then the foreign namespace → 400
	// invalid_request — and nothing in it reads the signature, the capability or the
	// connection state. BEFORE (2026-10-05): on an ESTABLISHED connection the
	// invalid-path arm ran AFTER verify_request (P-5's "established: nothing moves"),
	// so an invalid path with a bad signature answered 401 authentication_failed.
	addrPath, addrOK := dispatchPath(p.localPeer, uri)
	if !addrOK {
		return errOutcome(400, "invalid_path", uri)
	}
	if extractPeer(p.localPeer, addrPath) != p.localPeer {
		return errOutcome(400, "invalid_request", "not local peer")
	}
	// §3.2 / §6.5 (0.8.3.26): `audience` names the peer the request is for and is
	// required on every EXECUTE that carries `author`; the address gate refuses one
	// that is not the local peer — absent with an author included — 400
	// invalid_request. Present on any request, a foreign audience is refused alike.
	author, hasAuthor := exec.Bytes("author")
	audience, hasAudience := exec.Text("audience")
	if _, present := exec.Field("audience"); present && !hasAudience {
		return errOutcome(400, "invalid_request", "audience")
	}
	if (hasAudience && audience != p.localPeer) || (c.onSession && hasAuthor && !hasAudience) {
		return errOutcome(400, "invalid_request", "audience")
	}
	// §5.2's structure step (core 0.8.3.27; §4.2a): the structural refusal of a
	// mistyped `expires_at`, after the address gate. (0.8.3.40 removed `once`'s three:
	// a mistyped `once`, and `once` with no author or no expires_at.)
	expiresAt, hasExpiry, shapeOK := requestDeadlineFields(exec)
	if !shapeOK {
		return errOutcome(400, "invalid_request", "expires_at")
	}
	// An UNPROTECTED request (§4.2a, core 0.8.3.27): a carried one — its author is not
	// the session's peer — or any authored request on a session whose binding is not
	// secure. It protects itself, so it MUST carry its author's deadline.
	if c.onSession && hasAuthor && !hasExpiry &&
		(!bytesEqual(author, c.remotePeer.Hash) || !session.Secure(c.channel)) {
		return errOutcome(400, "invalid_request", "a carried request carries expires_at")
	}
	// An EXECUTE with NO `author` is admitted only to system/protocol/connect (handled
	// above); any other path is 401 authentication_failed — §5.2's signature step is what
	// an absent author fails (post-0.8.3.25 close-out B, C-14).
	// BEFORE (2026-10-15, SPIKE plain): an `author` that was not the session's peer was
	// 401 not_session_author (0.8.3.26 §4.2a), retired at 0.8.3.27 (§4.7's *Retired
	// (0.8.3.27): `not_session_author`* note): an authored EXECUTE
	// is verified on its own author, capability, audience and signature, whoever sent it.
	if c.onSession && !hasAuthor {
		return errOutcome(401, "authentication_failed", "")
	}
	// §4.2's third pre-authorization rule, pointed at from §4.7's 0.8.2.5 note: a
	// non-connect EXECUTE arriving before the handshake completes "carries no
	// verified signer, so it is auth-class and MUST be refused 401
	// authentication_failed" — WHATEVER it carries. A signature over the frame is
	// not an authenticated connection: §4.6's authenticate is what binds this
	// connection to an identity. This sits after the two address rows (Q-5's invalid
	// path and the foreign namespace answer first, §4.7 0.8.2.6) and before
	// verify_request, so it holds on a never-handshaken and a half-open connection
	// alike (recipe Q-R R8).
	//
	// BEFORE (2026-10-03, driven): a SIGNED `get` on the own namespace carrying a
	// valid capability was SERVED 200 on both — verify_request takes no connection
	// state, and only the path test above read c.established. Only an UNSIGNED one
	// was 401 (its verify failed).
	if !c.established {
		return errOutcome(401, "authentication_failed", "")
	}

	// S-5's pinned order: … → chain, scope and expiry (403) → revocation of every link
	// (403). The three deferred verdicts are answered only after the scope step
	// (check_permission, below) passes; a scope failure is capability_denied first.
	var deferred outcome
	hasDeferred := false
	verdict := verifyRequest(p.localPeer, p.store, env)
	if verdict == VerdictAuthnFail {
		return errOutcome(401, "authentication_failed", "")
	}
	// -41-B G4: an `author` under a format this peer does not run is refused named at
	// the signature step, so before the deadline.
	if verdict == VerdictAuthorUnsupportedFormat {
		return errOutcome(400, "unsupported_content_hash_format", "author")
	}
	// Core -L (0.8.4.14 §5.2 step 2): an author whose key_type this peer does not verify,
	// at the signature step — so before the deadline, and never 401.
	if verdict == VerdictAuthorUnsupportedKeyType {
		return errOutcome(400, "unsupported_key_type", "author")
	}
	// K-29-1 AL-1 (carried-request §3: "signature (401) → the author's deadline → chain
	// linkage, signatures, attenuation and caveats"): the author's deadline is judged
	// immediately after the request's own signature (an unauthenticated sender learns
	// nothing of it) and BEFORE every chain refusal — 401 unresolvable_grantee included,
	// which core §3.3 classes as authz surfacing as 401, so it is part of the chain step.
	// Expired at or past expires_at + S.
	// BEFORE (2026-10-16): unresolvable_grantee answered ahead of the deadline.
	if hasExpiry && nowMillis() >= expiresAt+VALIDITY_SKEW_MS {
		return errOutcome(403, "request_expired", "")
	}
	switch verdict {
	case VerdictUnresolvableGrantee:
		return errOutcome(401, "unresolvable_grantee", "")
	case VerdictAuthzDeny:
		return errOutcome(403, "capability_denied", "")
	case VerdictChainTooDeep:
		return errOutcome(400, "chain_depth_exceeded", "")
	case VerdictUnsupportedFormat:
		// -41-B G4: an address the chain step resolves, under a format this peer does
		// not run — named, never looked up or read as a miss.
		return errOutcome(400, "unsupported_content_hash_format", "")
	case VerdictUnsupportedKeyType:
		// Core -L (§5.2 step 3 item 4): a single-sig granter in the chain whose key_type
		// this peer does not verify — a chain-step refusal, after the deadline.
		return errOutcome(400, "unsupported_key_type", "granter")
	case VerdictExpired:
		deferred, hasDeferred = errOutcome(403, "capability_expired", ""), true
	case VerdictNotYetValid:
		deferred, hasDeferred = errOutcome(403, "capability_not_yet_valid", ""), true
	case VerdictRevoked:
		deferred, hasDeferred = errOutcome(403, "capability_revoked", ""), true
	case VerdictNoIssuanceRecord:
		// §5.2 step 4b (0.8.3.34): emitted after scope, as step 4's codes are.
		deferred, hasDeferred = errOutcome(403, "capability_denied", ""), true
	}
	// VerdictAllow:
	// §1.4 dispatch_path: the WHOLE validate_absolute_path runs on the canonicalized
	// uri path (cohort reconciliation, 2026-10-02 — until then `/foo/system/tree` read
	// as LOCAL and answered 404 handler_not_found). It used to run here, after
	// verify_request, on an established connection.
	// (X-2, post-0.8.3.24 rev 1: the invalid-path arm that sat here now runs above,
	// in every connection state, before verify_request.)
	path := addrPath
	// F128 / CORE-TREE-PATH-FLEX-1 (DRAFT 2): §5.2's order tail is "→ resource admission
	// (400 invalid_path, §5.4) → handler resolution (404) → scope (403 capability_denied)
	// → validity → revocation → the handler's grant → operation-existence → the
	// handler" (0.8.3.40 removed the `once` step that sat before the handler). §6.5's "Admit resource targets": canonicalize each entry of
	// execute.resource.targets; any yielding NEVER_MATCH → 400 invalid_path — whatever
	// the caller holds and whether or not a handler exists, because an inadmissible
	// target is a fault in the caller's own bytes. (Member types has already typed every
	// target as a string.)
	// BEFORE (2026-10-18): no admission step — a `../system/tree` target reached
	// check_permission (403 capability_denied), or handler resolution (404).
	if !resourceTargetsAdmissible(p.localPeer, exec) {
		return errOutcome(400, "invalid_path", "resource target")
	}
	// (The §1.4 / §6.5 step 3 address gate that used to sit here has moved ABOVE the
	// verdict switch — §4.7 0.8.2.6 orders it before authentication, not merely before
	// handler resolution and check_permission. Reaching it here at all now means the path
	// is local.)
	// F128 (DRAFT 2 Part C): handler resolution (404) precedes scope, and scope precedes
	// validity and revocation, so the deferred verdict (capability_expired /
	// capability_not_yet_valid / capability_revoked) never answers in place of a 404.
	// BEFORE (2026-10-18): `if hasDeferred { return deferred }` here — an expired
	// capability at a path with no handler answered 403 capability_expired.
	pattern, ok := p.resolveHandler(path)
	if !ok {
		return errOutcome(404, "handler_not_found", path)
	}
	capH, _ := exec.Bytes("capability")
	callerCap, capOK := env.Included.Get(capH)
	if !capOK {
		return errOutcome(403, "capability_denied", "")
	}
	// The frame the presented capability is evaluated in is its granter's (§5.2/§5.5a),
	// resolved through the request's view. A granter that does not resolve, or does not
	// derive a peer_id, REFUSES the request — never a fallback to the local peer (S-10
	// rev 10: every entity means every one). A multi-granter root's frame is the local
	// peer, which landed §5.5 M6 verified is listed in its signers and signed it.
	// BEFORE (until 2026-10-11): `granterPeer == "" → p.localPeer`, a fail-open frame.
	granterPeer, frameOK := linkGranterPeer(capResolve(env.Included, p.store), p.localPeer, callerCap)
	if !frameOK || granterPeer == "" {
		return errOutcome(403, "capability_denied", "")
	}
	// -G G4 (§5.2): the entry dispatch MATCHED — the first of the presented capability's
	// `grants`, in order, that passes every test of check_permission's loop — is what a
	// handler applies (its allowances, its constraints); it reaches the handler in ctx.
	matched, permitted := checkPermissionMatch(p.localPeer, granterPeer, exec, callerCap, pattern, p.declaredConstraintKeys(pattern))
	if !permitted {
		return errOutcome(403, "capability_denied", "")
	}
	if hasDeferred {
		return deferred
	}
	// §6.5 (0.8.3.13): the handler grant is validated AFTER check_permission — so a
	// caller check_permission refuses sees one answer whatever the grant's state —
	// and BEFORE the handler step, for every handler: "a missing grant is never
	// passed over" (§9.1). A request failing both the grant and the body is
	// permission_denied, never 501.
	// §6.2 rule 3 / §6.8 (0.8.3.26): a grant minted at a caller's request is read with
	// its `parent`; any failure, the parent's included, is 403 permission_denied.
	ownGrant, code := p.validateOwnGrantCode(pattern)
	if code != "" {
		return errOutcome(403, code, "")
	}
	// §5.2's order: "… → every other refusal §6.5 makes before the handler runs,
	// operation-existence (`501 unsupported_operation`, a handler with no runnable body
	// included) the last of them → the handler." 0.8.3.40 removed the `once` step that
	// followed operation-existence: a request carrying `once` is served as if it were
	// absent (§2.10). BEFORE (0.8.3.27 until 2026-12-01): `once: true` → 501
	// once_unsupported here.
	// K8 (§6.1 *No runnable body*, §6.8 item 1): the compiled body runs only for the
	// handler the peer installed (boundBody) — never for a handler entity written into
	// the tree at a pattern where the peer has a body, nor for one at a pattern it did not
	// install. Such a handler has no runnable body: entityNativeDispatch answers 501.
	// BEFORE (until 2026-12-07): p.handlers[stripped] alone, whatever entity was bound.
	stripped := p.stripLocal(pattern)
	if inst, ok := p.boundBody(stripped); ok {
		if ops, known := p.handlerOps[stripped]; known && !ops[operation] {
			return op501(operation)
		}
		return inst.handleOp(operation, &dispatchCtx{
			exec: exec, conn: c, included: env.Included,
			callerCap: callerCap, hasCap: true,
			pattern: pattern, ownGrant: ownGrant,
			matched: matched, hasMatched: true,
		})
	}
	return p.entityNativeDispatch(pattern)
}

// ── small numeric helper ────────────────────────────────────────────────────

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// splitSlash splits a path on '/' (keeping empty segments, like the spec walk).
func splitSlash(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func joinSlash(segs []string) string {
	out := ""
	for i, s := range segs {
		if i > 0 {
			out += "/"
		}
		out += s
	}
	return out
}

// BEFORE (2026-10-20, 0.8.3.28 + DRAFT 3): NEVER_MATCH only — `exclude: ["/a//secret"]`,
// `a\x01b` and `entity://{p}//x` were admitted, and `entity://{p}/x` was refused
// (canonicalize did not normalize, so the entry read as peer-relative).
//
// resourceTargetsAdmissible is §6.5's resource admission (F128): no entry of
// execute.resource.targets — and, DRAFT 3 D-14 (F155 b), no entry of
// execute.resource.exclude — canonicalizes to NEVER_MATCH (§5.4). No `resource` admits.
// An unmatchable exclude is a fault in the caller's own bytes exactly as a target is, so
// it is 400 invalid_path here, before 404 and 403; the in-predicate rule (an unmatchable
// exclude covers everything, §5.4) stays as the second layer for a path that reaches
// check_resource_scope without admission.
// BEFORE (2026-10-18, DRAFT 2): targets only — an exclude of `../system/tree` was
// admitted, carved nothing out in effectiveTargets' caller-exclude arm, and the request
// was served 200.
func resourceTargetsAdmissible(localPeer string, exec Entity) bool {
	r, ok := exec.Field("resource")
	if !ok {
		return true
	}
	for _, key := range []string{"targets", "exclude"} {
		lv, _ := MapField(r, key)
		for _, t := range lv.Array {
			if t.Kind != cbor.KindText {
				continue // member types' (already judged)
			}
			// F157 (0.8.3.29) with D-15/D-16 (post-0.8.3.29 DRAFT 2): each entry,
			// normalized (§1.4) and otherwise as written, breaking §1.4's path rules
			// (path_rules_hold) or canonicalizing to NEVER_MATCH → 400 invalid_path.
			// F164: admission does NOT call validate_absolute_path and does not test
			// the first segment — `/*/secret` and `/not-a-peer-id/x` are admitted and
			// answered by scope.
			n := normalizeURI(t.Text)
			if !pathRulesHold(n) || canon(localPeer, n) == neverMatch {
				return false
			}
		}
	}
	return true
}

// requestDeadlineFields reads the EXECUTE's `expires_at` (primitive/uint) (SPIKE plain
// §4). shapeOK=false: it is present and ill-typed. (`once` was read here too until
// 0.8.3.40, when it left the core; onceRequested went with it.)
func requestDeadlineFields(exec Entity) (expiresAt uint64, hasExpiry, shapeOK bool) {
	if v, present := exec.Field("expires_at"); present {
		if v.Kind != cbor.KindUint {
			return 0, false, false
		}
		expiresAt, hasExpiry = v.Uint, true
	}
	return expiresAt, hasExpiry, true
}

// SeedBenchListing binds k small entities under /<peer>/bench/ (SPIKE plain §6.2): the
// directory a -bench list reads. Bench servers only; a conformance run never seeds.
func (p *Peer) SeedBenchListing(k int) error {
	for i := 0; i < k; i++ {
		e, err := MakeEntity("primitive/any", cbor.NewMap(
			cbor.Entry("n", cbor.Uint(uint64(i))),
			cbor.Entry("note", cbor.Text("bench listing entry")),
		))
		if err != nil {
			return err
		}
		path := fmt.Sprintf("/%s/bench/item-%05d", p.localPeer, i)
		if !p.store.Bind(path, e) {
			return fmt.Errorf("bind %s refused", path)
		}
	}
	return nil
}
