package peer

// issuance.go — the ISSUANCE RECORD (core post-0.8.3.33 -K DRAFT 2, with §11.1; built
// 2026-11-19 against output/scratch/drafts/PROPOSAL-K-DRAFT2-11.1.md).
//
//	K3  every presentable root the local key signs is recorded, BEFORE it leaves the
//	    peer, by binding system/capability/issued/{hex(h)} to the root itself (h = its
//	    content hash). If the write fails the mint fails — 500 storage_error / 507
//	    storage_full — and delivers nothing. Children (delegate) are not recorded.
//	K2  root trust, where the root's granter is the LOCAL peer, also requires the record
//	    (bound, and its content hash == h). With no record: 403 capability_revoked when a
//	    link of the chain carries a held marker, else 403 capability_denied.
//	K4  revoke unbinds nothing, and nothing revoke does touches issued/.
//	§3.2 a peer MAY drop a record at any time and SHOULD drop one past expires_at + S.
//	K5  this peer is memory-only with a persistent key: it takes the second branch by
//	    starting empty — NewPeer builds a fresh Store, and nothing in this package writes
//	    a record or a marker anywhere but that Store.
//
// The SITES THAT SIGN A ROOT, found by subject (every caller of mintTokenLinked with no
// `parent`, which is every root this peer's key signs; transport.go's SignEntity calls
// sign EXECUTEs, responses and session proofs, never a capability):
//
//	authenticate · renew   connectHandler.authenticate / .renew → mintHandshakeToken
//	reciprocal grant       ClientConnection's handshake (transport.go, cc.serve != nil)
//	                       → mintHandshakeToken, before the authenticate is sent
//	request                capabilityHandler.mintBounded (parent == nil)
//	register (own act)     handlersHandler.register, no caller capability (no minted_under)
//	L0 owner capability    NewPeer (bootstrap.go)
//	handler grants         bootstrapHandlerEntities (bootstrap.go)
//
// NOT recorded, by subject: `delegate` (a child), and a handler grant `register` mints at a
// caller's request — it carries `minted_under`, and §5.2 step 3 refuses any presented
// link carrying it, so it is not a root "the peer would honor if presented to it" (K3).

import (
	"errors"
)

// issuedPath is the record path for root hash h.
func issuedPath(localPeer string, h []byte) string {
	return "/" + localPeer + "/system/capability/issued/" + hexOf(h)
}

// recordIssued binds root's issuance record (K3). The bound entity is the root itself.
func (p *Peer) recordIssued(root Entity) error {
	return p.store.BindChecked(issuedPath(p.localPeer, root.Hash), root)
}

// holdsIssuanceRecord is -K §7's holds_issuance_record: the record is bound and what it
// binds is h. (This store's reads cannot fail — see ErrStorage — so "a store failure on
// either read is 500 storage_error, never absence" has no failed read to answer.)
func holdsIssuanceRecord(localPeer string, store *Store, h []byte) bool {
	return store.HashAt(issuedPath(localPeer, h)) == hexOf(h)
}

// storageFailure maps a failed checked write onto §3.3's answer. Nothing is delivered.
func storageFailure(err error) outcome {
	if errors.Is(err, ErrStorageFull) {
		return errOutcome(507, "storage_full", "the issuance record could not be written")
	}
	return errOutcome(500, "storage_error", "the issuance record could not be written")
}

// SweepIssuanceRecords is §3.2's SHOULD: drop every record whose root expired before
// now − S (a record past expires_at + S decides nothing). A record of a root with no
// expires_at is kept, and so is one whose bound entity cannot be read (never drop on a
// failed read) or whose expires_at is unreadable. Answers how many it dropped. Dropping
// is not revocation and writes no marker.
//
// NOT SCHEDULED in this build: nothing calls it on a timer or at mint. It is exported for
// the host to run, and pinned by TestK3SweepDropsOnlyRecordsPastExpiryPlusS.
// Since 0.8.3.34 the record is §5.2 step 4b, after validity, so dropping a record past
// expires_at + S leaves the answer 403 capability_expired: the record decides nothing.
// BEFORE (until 2026-11-26, -K DRAFT 2): the record was read at the chain step, so a drop
// moved the answer to 403 capability_denied (SPEC-AMBIGUITY-LOG A-K2-1, resolved by .34).
func (p *Peer) SweepIssuanceRecords(now uint64) int {
	prefix := "/" + p.localPeer + "/system/capability/issued/"
	dropped := 0
	for _, row := range p.store.Listing(prefix) {
		if row.Hash == "" {
			continue
		}
		path := prefix + row.Segment
		e, ok := p.store.GetAt(path)
		if !ok {
			continue
		}
		ex, ok := e.Uint("expires_at")
		if !ok {
			continue
		}
		if ex+VALIDITY_SKEW_MS < now {
			p.store.Unbind(path)
			dropped++
		}
	}
	return dropped
}

// IssuedRootsFor is -F F3 as Amendment 1 §10.2 widens it and Amendment 3 §12.1 (F10)
// corrects it (§6.2 *Withdrawal reaches live connections*, [MUST] to be able to, SHOULD
// expose): every UNREVOKED root — expired or not — whose grantee is identityHash and which
// this peer HOLDS, through either of two branches, the union deduplicated by root hash:
//
//	(a) its issuance record (§5.1) — the tokens authenticate and renew delivered and
//	    those request minted alike, since every root is recorded at mint and a mint
//	    revokes nothing (§4.2, F1);
//	(b) as the root of a chain a stored entry carrying `minted_under` persisted (§6.2
//	    *Mints at a caller's request* rule 3; §6.5 *a handler that stores authority for
//	    later*): every entry bound under /{local}/system/capability/grants/ or
//	    /{local}/system/capability/policy/ carrying `minted_under` (or the pre-rename
//	    `parent`, the reading storedAuthorityVerdict gives it), WHATEVER ITS TYPE, walked
//	    as storedAuthorityVerdict walks it (storedHop, resolved from durable state) to the
//	    link carrying neither. -F Am. 3 F11: the subject is the field, not a list of
//	    operations. The two homes are every place this peer's authority readers read a
//	    stored `minted_under` entry — register writes the first, configure the second, and
//	    a tree `put` there is read by the same readers — and nothing else this peer stores
//	    is read as authority. A null `minted_under` is absent (§1.3): a root.
//	    BEFORE (until 2026-12-07): a policy path's entry was walked only when it was a
//	    system/capability/policy-entry; a token-shaped entry there carrying `minted_under`
//	    was skipped as "minted under nothing".
//
// Branch (b) is what F6 makes necessary: a stored entry does not read its root's record
// (§5.1), so a handler R registered under T1 outlives T1's dropped record, and a naming
// through the records alone could not name T1 — a complete withdrawal of R would leave
// what R built live. A complete withdrawal is the policy write, then `revoke` of every
// root this names. Branch (b) reads NO reader's verdict (-F Am. 2 F9, §11.3: "whatever
// the state of that chain's other links"): an entry storedAuthorityVerdict refuses — an
// interior link revoked, expired or not yet valid — is still walked to its root, and only
// the root is filtered. A refusal is a reading at one moment against one clock; naming a
// root its entry no longer uses costs one `revoke` of a root of the identity being
// withdrawn. No issuer test is asked of a (b) root: §5.5 *Root trust* admitted every link
// when the chain was persisted.
//
// It FAILS CLOSED: a record or stored entry that is listed but cannot be read, a record
// that does not bind the root its path names, a root (from either branch) that names no
// grantee, or a stored entry's chain that does not resolve (or cycles) — INCLUDING one
// its readers refuse for exactly that reason — is an error, never a skip: a withdrawal
// that silently missed one would leave a token live without saying so.
// THE NAMING READS NO CLOCK (-F Am. 3 F10): its one filter on a root is a marker, which no
// clock changes. An expired root still held is named, and costs one `revoke`: a clock
// that steps back past its expires_at must not return it after a complete withdrawal.
// BEFORE (until 2026-12-07): the root was filtered on §5.5's end test (at or past
// expires_at + S, against a `now` argument), so an expired root was not named and not
// revoked, and read valid again if the clock stepped back. The `now` parameter is gone.
// BEFORE (-F DRAFT 1, 2026-12-07): branch (a) only. BEFORE (Am. 1 build, 2026-12-07): an
// entry storedAuthorityVerdict refused was skipped, its root unnamed and an unresolvable
// chain read as "nothing to name" rather than an error.
func (p *Peer) IssuedRootsFor(identityHash []byte) ([]Entity, error) {
	var roots []Entity
	seen := map[string]bool{}
	name := func(root Entity, where string) error {
		grantee, ok := root.Bytes("grantee")
		if !ok {
			return errors.New("issued roots: the root at " + where + " names no grantee")
		}
		if !bytesEqual(grantee, identityHash) || revocationMarkerExists(p.localPeer, p.store, root.Hash) {
			return nil
		}
		if k := hexOf(root.Hash); !seen[k] {
			seen[k] = true
			roots = append(roots, root)
		}
		return nil
	}

	// (a) the issuance records.
	prefix := "/" + p.localPeer + "/system/capability/issued/"
	for _, row := range p.store.Listing(prefix) {
		if row.Hash == "" {
			continue
		}
		path := prefix + row.Segment
		e, ok := p.store.GetAt(path)
		if !ok {
			return nil, errors.New("issued roots: record unreadable at " + path)
		}
		if hexOf(e.Hash) != row.Segment {
			return nil, errors.New("issued roots: record at " + path + " binds another root")
		}
		if err := name(e, path); err != nil {
			return nil, err
		}
	}

	// (b) the roots stored `minted_under` entries rest on.
	for _, base := range []string{"system/capability/grants/", "system/capability/policy/"} {
		entries, err := p.boundUnder("/" + p.localPeer + "/" + base)
		if err != nil {
			return nil, err
		}
		for _, se := range entries {
			if _, ok, bad := storedHop(se.e); !ok && !bad {
				continue // minted by the peer's own act: a root, recorded (branch a) if presentable
			}
			// -F Am. 2 F9: NO reader's verdict is read here. An entry storedAuthorityVerdict
			// refuses today (an interior link revoked, expired, not yet valid) is walked to
			// its root like any other; only the ROOT is filtered (name: grantee, unrevoked). BEFORE (2026-12-07, Am. 1 build): `if storedAuthorityVerdict(se.e)
			// != VerdictAllow { continue }` — a clock-dependent second filter, so a withdrawal
			// after a link was refused did not name the root, and two peers could return two
			// lists for one store.
			root, err := p.storedChainRoot(se.e, se.path)
			if err != nil {
				return nil, err
			}
			if err := name(root, se.path+" (its persisted chain)"); err != nil {
				return nil, err
			}
		}
	}
	return roots, nil
}

type boundEntry struct {
	path string
	e    Entity
}

// boundUnder is every entity bound under prefix at any depth (a handler grant's pattern
// has segments). A path the listing names whose entity cannot be read is an error.
func (p *Peer) boundUnder(prefix string) ([]boundEntry, error) {
	var out []boundEntry
	for _, row := range p.store.Listing(prefix) {
		path := prefix + row.Segment
		if row.Hash != "" {
			e, ok := p.store.GetAt(path)
			if !ok {
				return nil, errors.New("issued roots: stored entry unreadable at " + path)
			}
			out = append(out, boundEntry{path: path, e: e})
		}
		if row.HasChildren {
			deeper, err := p.boundUnder(path + "/")
			if err != nil {
				return nil, err
			}
			out = append(out, deeper...)
		}
	}
	return out, nil
}

// storedChainRoot walks e's persisted chain (storedHop, resolved from durable state as
// storedAuthorityVerdict resolves it) to the link carrying neither `minted_under` nor
// `parent`. An unresolvable link or a cycle is an error, whatever storedAuthorityVerdict
// says of the entry: since -F Am. 2 F9 the caller asks it of EVERY stored `minted_under`
// entry, admitted or refused, and a chain that cannot be walked is one the naming cannot
// judge, so the naming fails closed. (BEFORE, Am. 1 build: asked only of an entry
// storedAuthorityVerdict admitted, whose chain had resolved a moment ago.)
func (p *Peer) storedChainRoot(e Entity, where string) (Entity, error) {
	resolve := capResolve(nil, p.store)
	visited := map[string]bool{}
	current := e
	for {
		if visited[hexOf(current.Hash)] {
			return Entity{}, errors.New("issued roots: the chain of " + where + " cycles")
		}
		visited[hexOf(current.Hash)] = true
		h, ok, bad := storedHop(current)
		if bad {
			return Entity{}, errors.New("issued roots: the chain of " + where + " does not decode (a hop that is not a byte string)")
		}
		if !ok {
			return current, nil
		}
		next, ok := resolve(h)
		if !ok {
			return Entity{}, errors.New("issued roots: the chain of " + where + " does not resolve")
		}
		current = next
	}
}
