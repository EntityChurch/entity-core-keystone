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
