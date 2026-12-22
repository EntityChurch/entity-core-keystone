package peer

// bootstrap.go — §6.9 bootstrap: instantiate the MUST handlers, write their tree
// entities, publish the §6.9a peer-authority owner cap + seed-policy default, and
// (under --validate) the §7a conformance handlers.

import (
	"encoding/hex"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func decodeHex(s string) ([]byte, error) { return hex.DecodeString(s) }

// Option configures peer construction.
type Option func(*Peer)

// WithOpenGrants enables the --debug-open-grants degenerate [default -> *] seed
// (the cohort's explicitly non-conformant debug wildcard; reaches write/grant-
// gated ops past the F27 owner-authority gap).
func WithOpenGrants() Option { return func(p *Peer) { p.openGrants = true } }

// WithConformance enables the §7a system/validate/* conformance handlers
// (off by default → unreachable, 404).
func WithConformance() Option { return func(p *Peer) { p.conformance = true } }

type opSpec struct {
	op         string
	inputType  string
	outputType string
}

type bootstrapSpec struct {
	pattern string
	name    string
	ops     []opSpec
	make    func(*Peer) handler

	// ownGrants is the handler's OWN grant (§6.8) — the authority it spends when
	// it dispatches onward, as distinct from any capability a caller presents.
	// nil mints the historical empty-grants token, which authorizes nothing.
	//
	// §6.8 row 1: an access in service of a caller's request needs the caller's
	// verified capability AND this grant, and BOTH must pass. A handler that
	// makes an onward dispatch and consults only the presented credential has
	// performed the confused-deputy substitution §6.8 forbids — so this field
	// must be NARROW wherever the handler dispatches onward, or compose and
	// bypass agree on every input and nothing can discriminate between them.
	ownGrants func(*Peer) cbor.Value

	// maxScope is the handler's declared SERVE BOUND (§6.3 max_scope), bound onto its
	// handler entity. nil = none: the serve bound is then the own grant.
	maxScope func() cbor.Value
}

func coreBootstrapSpecs() []bootstrapSpec {
	return []bootstrapSpec{
		{"system/tree", "Tree", []opSpec{{"get", "", ""}, {"put", "", ""}},
			func(p *Peer) handler { return treeHandler{p} }, nil, treeMaxScope},
		{"system/handler", "Handlers", []opSpec{
			{"register", "system/handler/register-request", "system/handler/register-result"},
			// -E E2b (§6.2's manifest, matching §3.12): unregister's params are primitive/any.
			// BEFORE (until 2026-12-07): system/handler/unregister-request, a type no home defines.
			{"unregister", "primitive/any", ""}},
			func(p *Peer) handler { return handlersHandler{p} },
			func(*Peer) cbor.Value { return handlersHandlerScope() }, nil},
		{"system/capability", "Capability", []opSpec{
			{"request", "system/capability/request", "system/capability/grant"},
			{"revoke", "system/capability/revoke-request", ""},
			{"configure", "system/capability/policy-entry", ""},
			{"delegate", "system/capability/delegate-request", "system/capability/grant"}},
			func(p *Peer) handler { return capabilityHandler{p} },
			func(*Peer) cbor.Value { return capabilityHandlerScope() }, nil},
		{"system/protocol/connect", "Connect", []opSpec{
			{"authenticate", "system/protocol/connect/authenticate", "system/capability/grant"},
			{"renew", "", "system/capability/grant"}},
			func(p *Peer) handler { return connectHandler{p} }, nil, nil},
		// The Signature Handler (proposal C DRAFT 5 §2 item 3c). Registered always: it is
		// reachable only through a grant naming handler system/signature and operation
		// keep. It declares NO scope — its store at the pointer is the peer's own write
		// (§6.8), never a path grant — so it receives no own grant (B-2).
		{"system/signature", "Signature", []opSpec{
			{"keep", "system/signature/keep-request", "system/signature/keep-result"}},
			func(p *Peer) handler { return signatureHandler{p} }, nil, nil},
	}
}

func conformanceBootstrapSpecs() []bootstrapSpec {
	return []bootstrapSpec{
		{"system/validate/echo", "validate-echo", []opSpec{{"echo", "", ""}},
			func(p *Peer) handler { return echoHandler{p} }, nil, nil},
		{"system/validate/dispatch-outbound", "validate-dispatch-outbound", []opSpec{{"dispatch", "", ""}},
			func(p *Peer) handler { return dispatchOutboundHandler{p} },
			// NARROW BY DESIGN, and the narrowness is what makes the §6.8
			// intersection measurable. GUIDE-CONFORMANCE §7a.1 ⛔ requires this
			// handler's own grant to cover `echo` on `system/validate/echo` and
			// NOTHING else: with a wide grant, consulting it and skipping it give
			// the same answer on every input, so the confused-deputy
			// discriminator cannot fire and a bypass reads as conformant.
			func(*Peer) cbor.Value { return dispatchOutboundScope() }, nil},
	}
}

func opSpecCbor(in, out string) cbor.Value {
	var pairs []cbor.Pair
	if in != "" {
		pairs = append(pairs, cbor.Entry("input_type", cbor.Text(in)))
	}
	if out != "" {
		pairs = append(pairs, cbor.Entry("output_type", cbor.Text(out)))
	}
	return cbor.NewMap(pairs...)
}

// bootstrapHandlerEntities writes the §6.9 tree entities for a handler: the
// handler entity at the pattern path, the interface at the discovery index, and
// a bootstrap grant.
func (p *Peer) bootstrapHandlerEntities(spec bootstrapSpec) error {
	local := p.localPeer
	if p.handlerOps == nil {
		p.handlerOps = map[string]map[string]bool{}
	}
	ops := map[string]bool{}
	for _, o := range spec.ops {
		ops[o.op] = true
	}
	p.handlerOps[spec.pattern] = ops
	opPairs := make([]cbor.Pair, len(spec.ops))
	for i, o := range spec.ops {
		opPairs[i] = cbor.Pair{Key: cbor.Text(o.op), Val: opSpecCbor(o.inputType, o.outputType)}
	}
	hpairs := []cbor.Pair{cbor.Entry("interface", cbor.Text("system/handler/"+spec.pattern))}
	if spec.maxScope != nil {
		hpairs = append(hpairs, cbor.Entry("max_scope", spec.maxScope()))
	}
	he := mustEntity("system/handler", cbor.NewMap(hpairs...))
	p.store.Bind("/"+local+"/"+spec.pattern, he)
	p.store.Bind("/"+local+"/system/handler/"+spec.pattern, mustEntity("system/handler/interface", cbor.NewMap(
		cbor.Entry("pattern", cbor.Text(spec.pattern)),
		cbor.Entry("name", cbor.Text(spec.name)),
		cbor.Entry("operations", cbor.NewMap(opPairs...)),
	)))
	// §6.8: the handler's own grant MUST exist at
	// `system/capability/grants/{pattern}` and a handler with no valid grant does
	// not run — so this bind is not optional bookkeeping.
	//
	// EXCEPT (§6.2, 0.8.3.27; the grant-scope condition 0.8.3.29): a compiled handler the
	// peer installs itself whose GRANT SCOPE is empty receives NO grant — writes 3 and 4
	// do not occur. Its grant scope is requested_scope and internal_scope (here: ownGrants);
	// `max_scope` does not count, "because it is the serve bound and confers nothing".
	// Dispatch admits that absence for this compiled handler only (validateOwnGrantCode
	// reads the noGrant this records — one predicate, install and dispatch) and reads it
	// as admitting nothing of its own; its serve bound is its max_scope when declared,
	// otherwise empty. The grant path is unbound so no earlier empty grant survives.
	// BEFORE (until 2026-12-07): "no own grant scope AND no max_scope" — so system/tree,
	// which declares max_scope alone, received an EMPTY grant (and its signature and
	// issuance record) that §6.9 names as the one that must not exist.
	// BEFORE (2026-10-12 until 2026-10-13): such a handler got an EMPTY grant, byte-
	// identical across handlers, so one revocation marker named all of them. Before
	// that (from 2026-10-01): §6.8's pinned default self-grant (the whole local store).
	grants := valList()
	if spec.ownGrants != nil {
		grants = spec.ownGrants(p)
	}
	if declaresNoScope(grants) {
		if p.noGrant == nil {
			p.noGrant = map[string]bool{}
		}
		p.noGrant[spec.pattern] = true
		p.store.Unbind("/" + local + "/system/capability/grants/" + spec.pattern)
		return nil
	}
	// The SIGNATURE is bound too (R-d, 0.8.3.13): §6.8's dispatch-time validation
	// verifies the grant against the local key, and this discarded it (`token, _`)
	// until 2026-10-01 — harmless while nothing validated, and the moment dispatch
	// did, every bootstrap handler would answer 403 permission_denied.
	token, sig := p.mintToken(p.identity.IdentityHash(), grants, nil, nil)
	// -K DRAFT 2 K3 (§3.2, §6.8): the handler grants the peer mints for itself are roots
	// of the recorded kind. (Nothing in this peer presents one — its own grant is read
	// from grants/ by validateOwnGrantCode, never through root trust — but the rule is by
	// subject.) Bootstrap runs before any fault can be installed; a failure would
	// surface from NewPeer.
	if err := p.recordIssued(token); err != nil {
		return err
	}
	p.store.Bind("/"+local+"/system/capability/grants/"+spec.pattern, token)
	p.store.Bind("/"+local+"/system/signature/"+hexOf(token.Hash), sig)
	return nil
}

// declaresNoScope is §6.2's no_grant_scope for a compiled handler the peer installs
// itself: (requested_scope is absent or empty) and (internal_scope is absent or empty).
// A built-in carries one declared grant scope (ownGrants), so the test is that value
// alone. It takes no max_scope argument ON PURPOSE: the serve bound never enters it
// (§6.2 0.8.3.27/0.8.3.29; §6.8 row 2 spends the grant, never the bound).
// BEFORE (until 2026-12-07): it also required max_scope absent or empty.
func declaresNoScope(grantScope cbor.Value) bool {
	return len(asList(grantScope)) == 0
}

// NewPeer constructs + bootstraps a peer from a 32-byte Ed25519 seed.
func NewPeer(seed []byte, opts ...Option) (*Peer, error) {
	identity, err := MakeIdentity(seed)
	if err != nil {
		return nil, err
	}
	p := &Peer{
		identity:  identity,
		store:     NewStore(),
		localPeer: identity.PeerID(),
		handlers:  make(map[string]handler),
	}
	for _, o := range opts {
		o(p)
	}
	// local identity entity in the store (root-granter resolution).
	p.store.PutEntity(identity.PeerEntity())

	// instantiate + register the MUST handlers + write their tree entities.
	for _, spec := range coreBootstrapSpecs() {
		p.handlers[spec.pattern] = spec.make(p)
		if err := p.bootstrapHandlerEntities(spec); err != nil {
			return nil, err
		}
	}

	// publish the V7 §9.5 core type-registry floor (system/type/{name}).
	p.publishCoreTypes()

	// §6.9a Peer Authority Bootstrap: the self-owner capability (root cap, full
	// scope over /{peer_id}/*, grantee = own identity; §6.9a.0 detached-sig
	// shape: cap token at the hex policy path + its self-signature at the §3.5
	// pointer) and the default scope-template entry. open-grants selects the
	// degenerate [default -> *].
	policyBase := "/" + p.localPeer + "/system/capability/policy/"
	ownerToken, ownerSig := p.mintToken(identity.IdentityHash(), grantsCbor(p.ownerGrants()...), nil, nil)
	// -K DRAFT 2 K3 (§6.9a item 4): the L0 seed capability entity, with its issuance
	// record. Re-issued under a NEW record at every start (K5: configured authority is
	// issued again by the peer's own act) — and, being byte-identical only within the same
	// millisecond, a restart's owner token is a different root.
	if err := p.recordIssued(ownerToken); err != nil {
		return nil, err
	}
	p.store.Bind(policyBase+hexOf(identity.IdentityHash()), ownerToken)
	p.store.Bind("/"+p.localPeer+"/system/signature/"+hexOf(ownerToken.Hash), ownerSig)

	var defaultGrants cbor.Value
	if p.openGrants {
		defaultGrants = grantsCbor(openGrantsScope()...)
	} else {
		defaultGrants = grantsCbor(discoveryFloor()...)
	}
	defaultEntry := mustEntity("system/capability/policy-entry", cbor.NewMap(
		cbor.Entry("peer_pattern", cbor.Text("default")),
		cbor.Entry("grants", defaultGrants),
	))
	p.store.Bind(policyBase+"default", defaultEntry)

	// §7a conformance handlers — only under --validate.
	if p.conformance {
		for _, spec := range conformanceBootstrapSpecs() {
			p.handlers[spec.pattern] = spec.make(p)
			if err := p.bootstrapHandlerEntities(spec); err != nil {
				return nil, err
			}
		}
	}

	return p, nil
}

// ── declared scopes (S-15, revision 14: no default self-grant) ───────────────
//
// Every built-in receives exactly the scope it declares. A built-in's own writes are
// expressed as `system/tree:put` on the paths it writes (that is what binding a path
// is), and ownPut checks each against the handler's own grant before the bind.

// treeMaxScope is system/tree's SERVE BOUND (§6.3 max_scope): the tree serves every
// caller-directed path of the local store, and the caller's capability narrows it.
// The tree writes nothing under its own grant, so its grant scope is empty and it
// receives NO grant (§6.9: "system/tree, which declares max_scope alone, is one").
func treeMaxScope() cbor.Value {
	return valList(grantSpec{
		handlers:   []string{"system/tree"},
		operations: []string{"get", "put"},
		resources:  []string{"*", "/*/*"},
	}.toCbor())
}

// handlersHandlerScope: register writes the handler entity at its pattern (any local
// path outside system/*, so `*`), the interface, the grant, the grant's signature, the
// associated types, and — B5 — the presented chain's link signatures at each granter's
// §3.5 slot, which may be a foreign namespace region of the local store.
// unregister unbinds the first three.
func handlersHandlerScope() cbor.Value {
	return valList(grantSpec{
		handlers:   []string{"system/tree"},
		operations: []string{"put"},
		resources:  []string{"*"},
	}.toCbor())
}

// capabilityHandlerScope: configure writes policy entries, revoke writes markers, and
// both persist the presented chain's link signatures (B5). request and delegate write
// nothing.
func capabilityHandlerScope() cbor.Value {
	return valList(grantSpec{
		handlers:   []string{"system/tree"},
		operations: []string{"put"},
		resources:  []string{"system/capability/policy/*", "system/capability/revocations/*"},
	}.toCbor())
}

// dispatchOutboundScope: GUIDE-CONFORMANCE §7a.1's narrow onward scope.
func dispatchOutboundScope() cbor.Value {
	return valList(grantSpec{
		handlers:   []string{"system/validate/echo"},
		operations: []string{"echo"},
		resources:  []string{"system/handler/system/validate/echo"},
	}.toCbor())
}
