package peer

// peer_revocation.go — post-0.8.3.25 proposal S-9: a peer key can be revoked, by a
// `system/peer/revocation` the key itself signed, or refused locally by a
// `system/peer/deny` entry.
//
//   system/peer/revocation := {peer: system/hash, revoked_at: uint, reason?: string}
//     signed by the revoked key itself; stored at system/peer/revocations/{hex(peer)}
//   system/peer/deny := {peer: system/hash, before?: uint}
//     stored at system/peer/deny/{hex(peer)}, by a caller whose token covers the path
//
// AUTHORIZATION AND RETENTION ARE DIFFERENT QUESTIONS (keystone's revision-11 analysis
// §2, S-9 restated as one sentence):
//   enforcement — a verified self-revocation carried in a request's `included` DENIES
//     the key FOR THAT REQUEST: authenticate → 401 peer_revoked; a request it authors →
//     403 peer_revoked; a chain link it granted or holds → capability_revoked (a
//     multi-granter constituent's signature stops counting). Carrying persists nothing.
//   retention — the revocation is PERSISTED only while something here depends on the
//     key: a policy or deny entry naming it, a bound statement it signed (a signature
//     slot under its peer_id), a STORED capability link naming it, or a live session
//     with it. Otherwise it is
//     not kept; whoever needs it delivers it again (it is self-certifying).
//   a `tree:put` at system/peer/revocations/ is an ordinary authorized write, with
//     verify-before-bind (S-10: the signer is the revoked key).
//   binding a revocation, or a deny entry without `before`, ENDS EVERY LIVE SESSION
//     authenticated as that key (a tree consumer, so every write path is covered).
//
// DELETED 2026-10-11 (rev 5/6 machinery, every piece a bound on a token-less write):
// the three retention tiers, the bounded floor-only cache and its promotion consumers,
// the chain-beside tier with its root-grantee quota charge, isFloorMinted /
// freshIdentityGrants, and the quota counts with their startup rebuild.

import (
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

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

func inPeerDenySubtree(localPeer, path string) bool {
	prefix := "/" + localPeer + "/" + peerDenyDir
	return startsWith(prefix, path)
}

// ── the predicates ─────────────────────────────────────────────────────────────

// carriedRevocation: this request's `included` carries a self-revocation of key h that
// verifies (S-10). Request-scoped: it denies h for this request only.
func carriedRevocation(included Included, store *Store, h []byte) bool {
	for _, e := range included {
		if e.Type != "system/peer/revocation" {
			continue
		}
		if k, ok := peerRevocationVerifies(e, included, store); ok && bytesEqual(k, h) {
			return true
		}
	}
	return false
}

// peerRevocationHeld: the key's revocation is bound here, or carried (verified) in
// this request's `included` (nil: none).
func peerRevocationHeld(localPeer string, store *Store, h []byte, included Included) bool {
	if _, ok := store.GetAt(peerRevocationPath(localPeer, h)); ok {
		return true
	}
	return carriedRevocation(included, store, h)
}

// keyFullyRevoked: revoked, or denied without `before` — the authenticate test and the
// session-ending test.
func keyFullyRevoked(localPeer string, store *Store, h []byte, included Included) bool {
	if peerRevocationHeld(localPeer, store, h, included) {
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
func keyRevokedFor(localPeer string, store *Store, h []byte, stmt Entity, included Included) bool {
	if peerRevocationHeld(localPeer, store, h, included) {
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
func authorRevoked(localPeer string, store *Store, exec Entity, included Included) bool {
	a, ok := exec.Bytes("author")
	return ok && keyRevokedFor(localPeer, store, a, exec, included)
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

// keyDependedOn is S-9's retention test (revision 11, one sentence): something HERE
// depends on key h — a policy entry naming it (by its hex system/peer hash or its
// peer_id), a deny entry, a bound statement it signed (a signature slot under its
// peer_id), a STORED capability link (bound in this peer's tree; the content store is
// not storage) that it granted, holds, or co-signs, or a LIVE SESSION with it. A lookup
// by key, read from this peer's own state only — never the request's view.
// BEFORE (until the rev-11 fix-up, 2026-10-11): the live-session term was missing, so a
// revocation of a connected key that nothing durable named was not kept and its
// session stayed open.
func (p *Peer) keyDependedOn(h []byte, pid string) bool {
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
	if pid != "" && len(p.store.BoundEntities("/"+pid+"/system/signature/")) > 0 {
		return true
	}
	for _, e := range p.store.BoundEntities("/" + p.localPeer + "/") {
		if e.Type == "system/capability/token" && linkNames(e, h) {
			return true
		}
	}
	return p.hasLiveSession(h)
}

// hasLiveSession: a session authenticated as key h is open here and not yet ended —
// S-9's fifth dependency (P-11, added 2026-10-11 after the rev-11 audited round).
func (p *Peer) hasLiveSession(h []byte) bool {
	p.connsMu.Lock()
	defer p.connsMu.Unlock()
	for c := range p.conns {
		if !c.ended.Load() && bytesEqual(c.remoteHash, h) {
			return true
		}
	}
	return false
}

// retainPeerRevocations persists every verified self-revocation an envelope carries
// whose key something here depends on (keyDependedOn), and nothing else. Run before the
// request is decided, and whether or not it is then refused: the revocation is the
// key's own statement and the dependency is this peer's own state, so no caller's token
// is what authorizes the write — it is a record whose lifetime is the dependency's.
// Enforcement for the carrying request does not depend on it (carriedRevocation).
// BEFORE (until 2026-10-11): ingestPeerRevocations, with three tiers — durable, a
// chain-beside tier charged to the chain's root grantee, and a bounded cache for the
// rest — and every verified revocation ended the key's sessions, cached or not.
func (p *Peer) retainPeerRevocations(env Envelope) {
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
		if p.keyDependedOn(h, pid) {
			// Ends the key's sessions through onRevocationOrDenyBound.
			p.store.BindIfAbsent(peerRevocationPath(p.localPeer, h), e)
		}
	}
}

// onRevocationOrDenyBound is a tree consumer: a binding under system/peer/revocations/
// or system/peer/deny/ that leaves its key fully revoked ends every live session
// authenticated as that key — whichever write path bound it (tree:put, retention, a
// host writing the store).
func (p *Peer) onRevocationOrDenyBound(ev TreeEvent) {
	if ev.NewHash == "" {
		return
	}
	if !inPeerRevocationSubtree(p.localPeer, ev.Path) && !inPeerDenySubtree(p.localPeer, ev.Path) {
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
	h, ok := e.Bytes("peer")
	if !ok {
		return
	}
	if keyFullyRevoked(p.localPeer, p.store, h, nil) {
		p.endSessionsOf(h)
	}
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
