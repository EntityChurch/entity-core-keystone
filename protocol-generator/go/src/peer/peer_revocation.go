package peer

// peer_revocation.go — post-0.8.3.25 proposal S-9 (revisions 4–6): a peer key can be
// revoked, by a `system/peer/revocation` the key itself signed, or refused locally by a
// `system/peer/deny` entry. Plus the private-state quota counts of S-7 (rev 5/6).
//
//   system/peer/revocation := {peer: system/hash, revoked_at: uint, reason?: string}
//     signed by the revoked key itself; stored at system/peer/revocations/{hex(peer)}
//   system/peer/deny := {peer: system/hash, before?: uint}
//     the operator's; stored at system/peer/deny/{hex(peer)}
//
// ACCEPTED FROM ANYWHERE: every envelope's `included` is scanned before the request is
// decided (runChain), so a revocation carried beside a request that is then refused
// still lands. RETAINED BY AUTHORITY (rev 5/6), because a revocation exists to cancel
// authority:
//   durable  — the key is named in a policy or deny entry, or holds/granted a STORED
//              capability link (bound in this peer's own tree — never mere content-store
//              presence, rev 6) with no expires_at → bound, permanent;
//   expiring — it holds/granted a stored link with expires_at, or the revocation arrives
//              beside a chain rooted here that verifies and names the key → bound. It MAY
//              be removed once D ≥ that authority's end + S_MAX; M1 discards nothing, so
//              it is permanent in practice. One bound because a presented chain names the
//              key is charged to that chain's ROOT GRANTEE's quota (private state only:
//              the revocation is the key's own signed statement and carries no
//              charged_to);
//   floor    — anything any fresh identity gets (a floor-minted capability, a session, a
//              record) → a BOUNDED CACHE (PEER_REVOCATION_CACHE_SIZE), consulted wherever
//              the subtree is, and bound if the key gains authority while cached.
// ENFORCED: authenticate → 401 peer_revoked; a request it authors → 403 peer_revoked; a
// chain with a link it granted or holds → capability_revoked (isRevoked), except a
// multi-granter root, where its signature stops counting toward threshold; and accepting
// a revocation (bound or cached), or a deny entry without `before`, ENDS EVERY LIVE
// SESSION authenticated as that key.

import (
	"sync"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// PEER_REVOCATION_CACHE_SIZE is the declared size of the floor-only revocation cache
// (S-9). Oldest-first eviction: dropping one loses nothing a fresh identity could not
// already have here.
const PEER_REVOCATION_CACHE_SIZE = 1024

// CHAIN_QUOTA_PER_ROOT_GRANTEE is S-7 rev 5's declared quota: every durable write a
// chain makes possible — a case-(b) marker, a post-validity withdrawal, a peer
// revocation bound because a presented chain names its key — counts against the chain's
// ROOT LINK'S GRANTEE (a pre-threshold withdrawal against its constituent, rev 6). Past
// it: 429 rate_limited, nothing written. CASE_B_QUOTA_PER_REVOKER is kept as the
// per-revoker sub-limit the text permits.
const CHAIN_QUOTA_PER_ROOT_GRANTEE = 2048

const (
	peerRevocationsDir = "system/peer/revocations/"
	peerDenyDir        = "system/peer/deny/"
)

func peerRevocationPath(localPeer string, h []byte) string {
	return "/" + localPeer + "/" + peerRevocationsDir + hexOf(h)
}

func peerDenyPath(localPeer string, h []byte) string {
	return "/" + localPeer + "/" + peerDenyDir + hexOf(h)
}

// inPeerRevocationSubtree: segment-bounded (`…/revocationsX` is not inside).
func inPeerRevocationSubtree(localPeer, path string) bool {
	prefix := "/" + localPeer + "/" + peerRevocationsDir
	return path == prefix[:len(prefix)-1] || startsWith(prefix, path)
}

// ── the bounded cache (kept beside the subtree, so every reader of one reads both) ──

type revCache struct {
	mu    sync.Mutex
	byKey map[string]Entity
	order []string
}

func (c *revCache) has(k string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.byKey[k]
	return ok
}

func (c *revCache) get(k string) (Entity, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byKey[k]
	return e, ok
}

func (c *revCache) add(k string, e Entity) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byKey == nil {
		c.byKey = map[string]Entity{}
	}
	if _, ok := c.byKey[k]; ok {
		return
	}
	for len(c.order) >= PEER_REVOCATION_CACHE_SIZE {
		delete(c.byKey, c.order[0])
		c.order = c.order[1:]
	}
	c.byKey[k] = e
	c.order = append(c.order, k)
}

// ── the predicates ─────────────────────────────────────────────────────────────

// peerRevocationHeld: the key's revocation is bound in the subtree or held in the cache.
func peerRevocationHeld(localPeer string, store *Store, h []byte) bool {
	if _, ok := store.GetAt(peerRevocationPath(localPeer, h)); ok {
		return true
	}
	return store.peerRevCache.has(hexOf(h))
}

// keyFullyRevoked: revoked, or denied without `before` — the authenticate test and the
// session-ending test.
func keyFullyRevoked(localPeer string, store *Store, h []byte) bool {
	if peerRevocationHeld(localPeer, store, h) {
		return true
	}
	d, ok := store.GetAt(peerDenyPath(localPeer, h))
	if !ok {
		return false
	}
	_, hasBefore := d.Uint("before")
	return !hasBefore
}

// keyRevokedFor: is key h revoked for the statement stmt (a link, or a request)? A
// revocation is TOTAL (rev 4): every statement the key signed, whatever its created_at.
// A deny entry with `before` covers statements whose created_at (or issued_at) is at or
// before it; one that carries neither is covered (fail closed — a stamp it does not
// carry cannot place it after the line).
func keyRevokedFor(localPeer string, store *Store, h []byte, stmt Entity) bool {
	if peerRevocationHeld(localPeer, store, h) {
		return true
	}
	d, ok := store.GetAt(peerDenyPath(localPeer, h))
	if !ok {
		return false
	}
	before, hasBefore := d.Uint("before")
	if !hasBefore {
		return true
	}
	at, ok := stmt.Uint("created_at")
	if !ok {
		at, ok = stmt.Uint("issued_at")
	}
	return !ok || at <= before
}

// authorRevoked: the request's author key is revoked for it (S-9: 403 peer_revoked).
func authorRevoked(localPeer string, store *Store, exec Entity) bool {
	a, ok := exec.Bytes("author")
	return ok && keyRevokedFor(localPeer, store, a, exec)
}

// peerRevocationVerifies is S-10 for a peer revocation: a `system/signature` over it
// whose signer IS its `peer`, the signer resolving to a system/peer whose key verifies
// it. Found in `included` first, then at the signer's invariant slot in the store.
func peerRevocationVerifies(rev Entity, included Included, store *Store) ([]byte, bool) {
	if rev.Type != "system/peer/revocation" {
		return nil, false
	}
	h, ok := rev.Bytes("peer")
	if !ok {
		return nil, false
	}
	signer, ok := capResolve(included, store)(h)
	if !ok || signer.Type != "system/peer" {
		return nil, false
	}
	if sgn, ok := findSignatureBy(rev.Hash, h, included); ok && VerifySignature(sgn, signer) {
		return h, true
	}
	if pid, ok := peerIDOf(signer); ok {
		if sgn, ok := store.GetAt("/" + pid + "/system/signature/" + hexOf(rev.Hash)); ok {
			if sh, ok := sgn.Bytes("signer"); ok && bytesEqual(sh, h) && VerifySignature(sgn, signer) {
				return h, true
			}
		}
	}
	return nil, false
}

// linkNames: the capability names key h as its granter, a multi-granter signer, or its
// grantee.
func linkNames(link Entity, h []byte) bool {
	if g, ok := link.Bytes("grantee"); ok && bytesEqual(g, h) {
		return true
	}
	if g, ok := link.Bytes("granter"); ok {
		return bytesEqual(g, h)
	}
	if gv, ok := link.Field("granter"); ok && gv.Kind == cbor.KindMap {
		if sv, ok := MapField(gv, "signers"); ok && sv.Kind == cbor.KindArray {
			for _, e := range sv.Array {
				if e.Kind == cbor.KindBytes && bytesEqual(e.Bytes, h) {
					return true
				}
			}
		}
	}
	return false
}

// keyHasStoredAuthority: the durable / expiring tiers decided from this peer's own tree —
// a policy entry naming the key (by its hex system/peer hash or its peer_id), a deny
// entry, or a capability link BOUND in the tree that the key granted or holds (rev 6: a
// binding, wherever it is; the content store is not storage).
func (p *Peer) keyHasStoredAuthority(h []byte, pid string) bool {
	base := "/" + p.localPeer + "/system/capability/policy/"
	for _, k := range []string{hexOf(h), pid} {
		if k == "" {
			continue
		}
		if _, ok := p.store.GetAt(base + k); ok {
			return true
		}
	}
	if _, ok := p.store.GetAt(peerDenyPath(p.localPeer, h)); ok {
		return true
	}
	for _, e := range p.store.BoundEntities("/" + p.localPeer + "/") {
		if e.Type == "system/capability/token" && linkNames(e, h) {
			return true
		}
	}
	return false
}

// chainBesideNames: the request's presented capability verifies here as a chain rooted
// at this peer (signatures, root, attenuation, validity — not revocation) and one of its
// links names h. Returns the chain's root grantee, whose quota the binding is charged to.
func (p *Peer) chainBesideNames(env Envelope, h []byte) ([]byte, bool) {
	capH, ok := env.Root.Bytes("capability")
	if !ok {
		return nil, false
	}
	cap, ok := env.Included.Get(capH)
	if !ok {
		return nil, false
	}
	if verifyCapabilityChain(p.localPeer, p.store, cap, env.Included) != VerdictAllow {
		return nil, false
	}
	chain, ok := collectChain(cap, capResolve(env.Included, p.store))
	if !ok {
		return nil, false
	}
	named := false
	for _, l := range chain {
		if linkNames(l, h) {
			named = true
			break
		}
	}
	if !named {
		return nil, false
	}
	root := chain[len(chain)-1]
	if p.isFloorMinted(root) {
		// "Only the floor … including a floor-minted capability, however it is stored":
		// a chain whose root is what any fresh identity is handed at authenticate
		// confers nothing a fresh identity lacks, so it does not make the key's
		// revocation durable (else: open a session, revoke yourself, repeat).
		return nil, false
	}
	rg, ok := root.Bytes("grantee")
	return rg, ok
}

// isFloorMinted: a root this peer granted whose grants are exactly what authenticate
// hands an identity no policy entry names (the floor ∪ the `default` entry).
func (p *Peer) isFloorMinted(root Entity) bool {
	gh, ok := root.Bytes("granter")
	if !ok || !bytesEqual(gh, p.identity.IdentityHash()) {
		return false
	}
	gv, ok := root.Field("grants")
	if !ok {
		return false
	}
	have, err1 := cbor.Encode(gv)
	want, err2 := cbor.Encode(p.freshIdentityGrants())
	return err1 == nil && err2 == nil && string(have) == string(want)
}

// freshIdentityGrants is deriveSeedGrants for an identity no policy entry names.
func (p *Peer) freshIdentityGrants() cbor.Value {
	floor := grantsCbor(discoveryFloor()...)
	e, ok := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/default")
	if !ok {
		return floor
	}
	pg, ok := p.seedEntryGrants(e)
	if !ok {
		return floor
	}
	merged := append([]cbor.Value(nil), floor.Array...)
	merged = append(merged, pg.Array...)
	return cbor.Value{Kind: cbor.KindArray, Array: merged}
}

// ingestPeerRevocations accepts every verifying `system/peer/revocation` in the
// envelope's `included`, BEFORE the request is decided (and whether or not it is then
// refused), and retains it by the authority its key holds here.
func (p *Peer) ingestPeerRevocations(env Envelope) {
	for _, e := range env.Included {
		if e.Type != "system/peer/revocation" {
			continue
		}
		h, ok := peerRevocationVerifies(e, env.Included, p.store)
		if !ok {
			continue // signed by anyone but the key it names: not its statement (S-10)
		}
		if _, bound := p.store.GetAt(peerRevocationPath(p.localPeer, h)); bound {
			continue
		}
		pid := ""
		if sp, ok := capResolve(env.Included, p.store)(h); ok {
			pid, _ = peerIDOf(sp)
		}
		switch {
		case p.keyHasStoredAuthority(h, pid):
			p.store.BindIfAbsent(peerRevocationPath(p.localPeer, h), e)
		default:
			if rg, ok := p.chainBesideNames(env, h); ok && p.chargeChain(rg) {
				if !p.store.BindIfAbsent(peerRevocationPath(p.localPeer, h), e) {
					p.unchargeChain(rg)
				}
			} else {
				// Floor only — or the root grantee's quota is spent, where the bounded
				// cache is the only non-durable place left: it is never refused outright.
				p.store.peerRevCache.add(hexOf(h), e)
			}
		}
		p.endSessionsOf(h)
	}
}

// promoteCachedRevocation binds a cached revocation when its key gains authority here
// (S-9: "bound if the key gains authority while cached"). Driven by a tree consumer on
// every binding of a capability token, a policy entry or a deny entry.
func (p *Peer) promoteCachedRevocation(ev TreeEvent) {
	if ev.NewHash == "" {
		return
	}
	raw, err := decodeHex(ev.NewHash)
	if err != nil {
		return
	}
	e, ok := p.store.GetByHash(raw)
	if !ok {
		return
	}
	var keys [][]byte
	switch e.Type {
	case "system/capability/token":
		if g, ok := e.Bytes("granter"); ok {
			keys = append(keys, g)
		}
		if g, ok := e.Bytes("grantee"); ok {
			keys = append(keys, g)
		}
	case "system/peer/deny":
		if h, ok := e.Bytes("peer"); ok {
			keys = append(keys, h)
		}
		if h, ok := e.Bytes("peer"); ok && keyFullyRevoked(p.localPeer, p.store, h) {
			p.endSessionsOf(h)
		}
	case "system/capability/policy-entry":
		// A policy entry names a key by its path segment; the cache is keyed by hash,
		// so test each cached key against the segment.
		seg := ev.Path[lastSlash(ev.Path)+1:]
		p.store.peerRevCache.mu.Lock()
		for k, rev := range p.store.peerRevCache.byKey {
			if seg == k {
				keys = append(keys, mustDecodeHex(k))
				continue
			}
			if h, ok := rev.Bytes("peer"); ok {
				if sp, ok := p.store.GetByHash(h); ok {
					if pid, ok := peerIDOf(sp); ok && pid == seg {
						keys = append(keys, h)
					}
				}
			}
		}
		p.store.peerRevCache.mu.Unlock()
	default:
		return
	}
	for _, h := range keys {
		if rev, ok := p.store.peerRevCache.get(hexOf(h)); ok {
			p.store.BindIfAbsent(peerRevocationPath(p.localPeer, h), rev)
		}
	}
}

func lastSlash(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			return i
		}
	}
	return -1
}

func mustDecodeHex(s string) []byte {
	b, _ := decodeHex(s)
	return b
}

// ── live sessions ──────────────────────────────────────────────────────────────

func (p *Peer) trackConn(c *conn) {
	p.connsMu.Lock()
	if p.conns == nil {
		p.conns = map[*conn]struct{}{}
	}
	p.conns[c] = struct{}{}
	p.connsMu.Unlock()
}

func (p *Peer) untrackConn(c *conn) {
	p.connsMu.Lock()
	delete(p.conns, c)
	p.connsMu.Unlock()
}

// endSessionsOf ends every live session authenticated as key h (S-9 rev 4): a key
// revoked mid-session authenticates nothing more on that session than on a new one.
func (p *Peer) endSessionsOf(h []byte) {
	p.connsMu.Lock()
	var victims []*conn
	for c := range p.conns {
		if bytesEqual(c.remoteHash, h) {
			victims = append(victims, c)
		}
	}
	p.connsMu.Unlock()
	for _, c := range victims {
		c.ended.Store(true)
		if c.closeFn != nil {
			c.closeFn()
		}
	}
}

// ── the S-7 quota counts (private state, never in the tree) ────────────────────

// chargeChain takes one unit of party's chain quota, or reports it spent.
func (p *Peer) chargeChain(party []byte) bool {
	p.caseBMu.Lock()
	defer p.caseBMu.Unlock()
	k := hexOf(party)
	if p.chargeCount[k] >= CHAIN_QUOTA_PER_ROOT_GRANTEE {
		return false
	}
	if p.chargeCount == nil {
		p.chargeCount = map[string]int{}
	}
	p.chargeCount[k]++
	return true
}

func (p *Peer) unchargeChain(party []byte) {
	p.caseBMu.Lock()
	p.chargeCount[hexOf(party)]--
	p.caseBMu.Unlock()
}

// rebuildQuotaCounts is the restart half of rev 6's "the count survives a restart": the
// counts are private state, so they are REBUILT from `charged_to` on the markers and
// withdrawals the quota charged (the per-revoker sub-limit from `revoked_by` / `signer`
// on the same entries). A peer revocation's charge is not in the tree — it is the key's
// own statement — so it is not rebuilt here.
func (p *Peer) rebuildQuotaCounts() {
	p.caseBMu.Lock()
	defer p.caseBMu.Unlock()
	p.chargeCount = map[string]int{}
	p.caseBCount = map[string]int{}
	for _, sub := range []struct{ dir, by string }{
		{"system/capability/revocations/", "revoked_by"},
		{"system/capability/withdrawals/", "signer"},
	} {
		for _, e := range p.store.BoundEntities("/" + p.localPeer + "/" + sub.dir) {
			ct, ok := e.Bytes("charged_to")
			if !ok {
				continue // case (a): no quota charged it
			}
			p.chargeCount[hexOf(ct)]++
			if by, ok := e.Bytes(sub.by); ok {
				p.caseBCount[hexOf(by)]++
			}
		}
	}
}

// WithStore constructs the peer over an existing store — a restart, for a peer whose
// tree outlives its process. The quota counts are then rebuilt from the tree.
func WithStore(s *Store) Option { return func(p *Peer) { p.store = s } }
