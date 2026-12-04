package peer

// R-o of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — §6.5 ingestion skips the envelope's
// OWN signature (0.8.3.18): one whose target is the root entity is neither stored
// nor bound, and a capability's signature carried in the same envelope IS bound.
// go ingests on one path only, the inbound request; it ingests nothing from a
// response, so the response arm has no site here.
//
// PLANT O1: ingest every signature (drop the root-target skip) → this test.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestRoOwnSignatureSkippedCapabilitySignatureBound(t *testing.T) {
	p, seed := rbPeer(t)
	signer := peerEntityAs(p.identity.PublicKey(), "ed25519")
	root := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("ro", cbor.Text("root"))))
	capTok := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList())))
	own, capSig := signAs(p, seed, root, signer), signAs(p, seed, capTok, signer)
	inc := make(Included)
	inc.Add(signer)
	inc.Add(own)
	inc.Add(capSig)
	p.ingestSignatures(Envelope{Root: root, Included: inc})

	if _, bound := p.store.GetAt("/" + p.localPeer + "/system/signature/" + hexOf(root.Hash)); bound {
		t.Error("the envelope's own signature was bound in the tree")
	}
	if _, stored := p.store.GetByHash(own.Hash); stored {
		t.Error("the envelope's own signature was put in the content store")
	}
	if _, bound := p.store.GetAt("/" + p.localPeer + "/system/signature/" + hexOf(capTok.Hash)); !bound {
		t.Error("antecedent: a capability signature in the same envelope was not bound")
	}
}
