package peer

import (
	"os"
	"testing"
)

// TestMain installs the fixture's SIGNING ACT (-K DRAFT 2 K3, §3.2 *A root signed outside
// any operation of the peer's own*: "Such a root is recorded by the act that signs it …
// Until it is recorded, it is refused here"). The unit tests sign roots with a peer's
// key directly — p.mintToken, or a token built by hand (r56Token, s7Token, msBuild, …)
// and signed with the peer's Identity — and every such signing is an act outside any
// operation of the peer. The hook records, in the receiving peer's own store, every root
// a request carries that the peer's key signed, as the request enters runChain: the
// fixture doing what the signing act must. The -K tests switch it off
// (withoutFixtureRecords) to drive the unrecorded road. Nothing in a build sets it.
func TestMain(m *testing.M) {
	fixtureSigningAct = fixtureRecordSignedRoots
	os.Exit(m.Run())
}

func fixtureRecordSignedRoots(p *Peer, env Envelope) {
	local := p.identity.IdentityHash()
	resolve := capResolve(env.Included, p.store)
	for _, e := range env.Included {
		if e.Type != "system/capability/token" {
			continue
		}
		if _, child := e.Field("parent"); child {
			continue
		}
		if _, mu := e.Field("minted_under"); mu {
			continue
		}
		signed := false
		if isMultisig(e) {
			signed = multisigSigned(resolve, e, local, env.Included)
		} else if g, ok := e.Bytes("granter"); ok && bytesEqual(g, local) {
			_, signed = signatureVerifies(e.Hash, local, p.identity.PeerEntity(), env.Included)
		}
		if signed {
			p.store.Bind(issuedPath(p.localPeer, e.Hash), e)
		}
	}
}

// withoutFixtureRecords runs fn with the fixture's signing act switched off.
func withoutFixtureRecords(fn func()) {
	saved := fixtureSigningAct
	fixtureSigningAct = nil
	defer func() { fixtureSigningAct = saved }()
	fn()
}

// fixtureVerifyChain is verifyCapabilityChain for a test that asks the chain walk directly,
// outside runChain: it performs the fixture's signing act on the chain's root first —
// recording it when the local key signed it (single-signature granter, or a quorum the
// local peer signed) — and then verifies. Tests of the record itself call
// verifyCapabilityChain.
func fixtureVerifyChain(localPeer string, store *Store, capability Entity, included Included) Verdict {
	fixtureRecordRoot(localPeer, store, capability, included)
	return verifyCapabilityChain(localPeer, store, capability, included)
}

func fixtureVerifyChainRootedAt(localPeer, rootPeer string, store *Store, capability Entity, included Included) Verdict {
	if rootPeer == localPeer {
		fixtureRecordRoot(localPeer, store, capability, included)
	}
	return verifyCapabilityChainRootedAt(localPeer, rootPeer, store, capability, included)
}

func fixtureRecordRoot(localPeer string, store *Store, capability Entity, included Included) {
	resolve := capResolve(included, store)
	chain, ok := collectChain(capability, resolve)
	if !ok {
		return
	}
	root := chain[len(chain)-1]
	signedBy := func(h []byte) bool {
		s, ok := resolve(h)
		if !ok {
			return false
		}
		if pid, ok := peerIDOf(s); !ok || pid != localPeer {
			return false
		}
		_, ok = signatureVerifies(root.Hash, h, s, included)
		return ok
	}
	signed := false
	if isMultisig(root) {
		if sh, ok := multisigShape(root); ok {
			for _, h := range sh.signers {
				signed = signed || signedBy(h)
			}
		}
	} else if g, ok := root.Bytes("granter"); ok {
		signed = signedBy(g)
	}
	if signed {
		store.Bind(issuedPath(localPeer, root.Hash), root)
	}
}
