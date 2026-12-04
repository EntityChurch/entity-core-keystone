package peer

// K-33-1 / K-34 / K-35-1: core 0.8.3.29 (vendored, ENTITY-CORE-PROTOCOL.md sha256
// 1804033a…) — F156, F157, F159 — and post-0.8.3.29 DRAFT 2
// (PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-
// SCHEME-IS-NOT-A-SEGMENT, entity-core-protocol dev @ d21c900) — F160 items 1/3/4/6,
// D-15, D-16, F164, D-17. One test (or group) per ruling; each names its id, and each
// refused input sits beside an admitted one (GUIDE-CONFORMANCE §2.4a, F165).
//
// ORDER. `Included` is a Go map, iterated in a random order on every range, so a check
// that commits to its first candidate passes or fails by luck. Every decoy test below
// runs orderRuns times, and asserts that it OBSERVED the decoy iterating first and last
// at least once each — so the test is not silently running one order only.
//
// PLANTS (each applied to the worktree from a backup under output/scratch/k33-go/,
// run red, restored, run green — recorded in the commit's report):
//   P-F156   effectiveTargets' NEVER_MATCH caller-exclude arm removed     → TestPost29F156…
//   P-F157   admission drops path_rules_hold (NEVER_MATCH only)          → TestPost29F157…
//   P-F159   signatureVerifies returns at the FIRST target+signer match  → TestPost29F159…, …F160Item1…, …Item4…
//   P-I3     authenticateResponder takes the first matching system/peer  → TestPost29F160Item3…
//   P-F170   authenticateResponder drops the floor-identity-hash guard   → TestPost29F160Item3… (DRAFT 3)
//   P-I1g    acceptDeliveredGrant takes the first signature over the token → TestPost29F160Item1DeliveredGrant…
//   P-D15a   admission tests the raw (un-normalized) entry               → TestPost29D15…
//   P-D15b   canonicalize does not normalize                             → TestPost29D15…
//   P-D16    path_rules_hold refuses `//` only (no control characters)   → TestPost29D16…
//   P-F164   admission calls validAbsolutePath on absolute entries       → TestPost29F164…
//   P-D17    a refused slot put answers 403 permission_denied again      → TestPost29D17…
//   P-D17t   signatureVerifiesAtSlot stops comparing the target          → TestPost29D17…

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

const orderRuns = 200

// p29Forged is a system/signature over target attributed to signer whose bytes do not
// verify: the decoy a third party can always add to `included`.
func p29Forged(target, signer []byte) Entity {
	b := bytes.Repeat([]byte{0x5a}, 64)
	return mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(target)), cbor.Entry("signer", cbor.Bytes(signer)),
		cbor.Entry("algorithm", cbor.Text("ed25519")), cbor.Entry("signature", cbor.Bytes(b))))
}

func p29Copy(in Included, extra ...Entity) Included {
	out := make(Included, len(in)+len(extra))
	for k, e := range in {
		out[k] = e
	}
	for _, e := range extra {
		out.Add(e)
	}
	return out
}

// orderSeen records, for one run, whether the decoy came before or after the honest
// entity in a range over inc; done() fails the test unless both were seen.
type orderSeen struct{ first, last bool }

func (o *orderSeen) observe(inc Included, decoy, honest []byte) {
	for _, e := range inc {
		if bytes.Equal(e.Hash, decoy) {
			o.first = true
			return
		}
		if bytes.Equal(e.Hash, honest) {
			o.last = true
			return
		}
	}
}

func (o *orderSeen) done(t *testing.T, what string) {
	t.Helper()
	if !o.first || !o.last {
		t.Errorf("%s: decoy observed first=%v last=%v over %d runs — the order was not exercised", what, o.first, o.last, orderRuns)
	}
}

// ── F159 · signature_verifies: any verifying candidate suffices ─────────────

// 0.8.3.29 §5.2: "True when ANY signature in included with this target AND this signer
// verifies; signatures by other signers, and ones by this signer that do not verify, are
// ignored." At the predicate, the request's own signature (step 2), a single-sig chain
// link, and a multi-sig root's constituents (§5.5), each with a forged decoy by the same
// signer beside the honest one; and fail-closed when only decoys remain.
func TestPost29F159SignatureVerifiesAnyCandidate(t *testing.T) {
	id, _ := MakeIdentity(fixedSeed(0x91))
	stranger, _ := MakeIdentity(fixedSeed(0x92))
	tgt := s10Target("f159")
	honest := id.SignEntity(tgt)
	decoy := p29Forged(tgt.Hash, id.IdentityHash())
	var seen orderSeen
	for i := 0; i < orderRuns; i++ {
		inc := NewEnvelope(tgt, honest, decoy, stranger.SignEntity(tgt)).Included
		seen.observe(inc, decoy.Hash, honest.Hash)
		got, ok := signatureVerifies(tgt.Hash, id.IdentityHash(), id.PeerEntity(), inc)
		if !ok || !bytes.Equal(got.Hash, honest.Hash) {
			t.Fatalf("F159 predicate, run %d: honest beside a forged decoy → %v (sig %x), want true with the honest one", i, ok, got.Hash)
		}
	}
	seen.done(t, "F159 predicate")
	if _, ok := signatureVerifies(tgt.Hash, id.IdentityHash(), id.PeerEntity(), NewEnvelope(tgt, decoy, stranger.SignEntity(tgt)).Included); ok {
		t.Error("F159 predicate: only a forged decoy and a stranger's signature → true, want false (fail-closed)")
	}
	if _, ok := signatureVerifies(tgt.Hash, stranger.IdentityHash(), id.PeerEntity(), NewEnvelope(tgt, honest).Included); ok {
		t.Error("F159 predicate: signer_id that is not the signer entity's hash → true, want false")
	}

	// A single-sig chain link (§5.5): local → X → Y → Z, a decoy by each granter.
	c := newS7(t)
	local, store := c.f.p.localPeer, c.f.p.store
	if v := verifyCapabilityChain(local, store, c.l2, c.inc); v != VerdictAllow {
		t.Fatalf("F159 chain control: %v, want allow", v)
	}
	var seenLink orderSeen
	honestL2 := c.f.y.SignEntity(c.l2)
	decoyL2 := p29Forged(c.l2.Hash, c.f.y.IdentityHash())
	for i := 0; i < orderRuns; i++ {
		inc := p29Copy(c.inc, decoyL2, p29Forged(c.l1.Hash, c.f.x.IdentityHash()), p29Forged(c.root.Hash, c.f.p.identity.IdentityHash()))
		seenLink.observe(inc, decoyL2.Hash, honestL2.Hash)
		if v := verifyCapabilityChain(local, store, c.l2, inc); v != VerdictAllow {
			t.Fatalf("F159 chain link, run %d: a forged decoy by each granter → %v, want allow", i, v)
		}
	}
	seenLink.done(t, "F159 chain link")
	only := p29Copy(c.inc)
	delete(only, hexOf(honestL2.Hash))
	only.Add(decoyL2)
	if v := verifyCapabilityChain(local, store, c.l2, only); v == VerdictAllow {
		t.Error("F159 chain link: only a forged signature by the granter → allow, want deny")
	}

	// A multi-sig root (§5.5 M4/M6): 2-of-3, signed by a (local) and b, a decoy by each.
	a, b, cc := msIdentity(t, 0x11), msIdentity(t, 0x22), msIdentity(t, 0x33)
	grantee := msIdentity(t, 0x44)
	root, inc0 := msBuild(t, []Identity{a, b, cc}, 2, grantee, []Identity{a, b})
	decoyA := p29Forged(root.Hash, a.IdentityHash())
	var seenMS orderSeen
	for i := 0; i < orderRuns; i++ {
		inc := p29Copy(inc0, decoyA, p29Forged(root.Hash, b.IdentityHash()))
		seenMS.observe(inc, decoyA.Hash, a.SignEntity(root).Hash)
		if v := verifyCapabilityChain(a.PeerID(), NewStore(), root, inc); v != VerdictAllow {
			t.Fatalf("F159 multi-sig, run %d: a decoy by each constituent → %v, want allow", i, v)
		}
	}
	seenMS.done(t, "F159 multi-sig")
	below := p29Copy(inc0, decoyA)
	delete(below, hexOf(b.SignEntity(root).Hash))
	below.Add(p29Forged(root.Hash, b.IdentityHash()))
	if v := verifyCapabilityChain(a.PeerID(), NewStore(), root, below); v == VerdictAllow {
		t.Error("F159 multi-sig: b's only signature forged (one verifying of 2) → allow, want deny")
	}

	// The request's own signature (§5.2 step 2), at verifyRequest.
	z := c.z
	exec := MakeExecute("f159", "/"+local+"/system/tree", "get", EmptyParams(),
		withAuthor(z.IdentityHash()), withCapability(c.l2.Hash))
	honestX, decoyX := z.SignEntity(exec), p29Forged(exec.Hash, z.IdentityHash())
	var seenReq orderSeen
	for i := 0; i < orderRuns; i++ {
		env := Envelope{Root: exec, Included: p29Copy(c.inc, z.PeerEntity(), honestX, decoyX)}
		seenReq.observe(env.Included, decoyX.Hash, honestX.Hash)
		if v := verifyRequest(local, store, env); v == VerdictAuthnFail {
			t.Fatalf("F159 request signature, run %d: honest beside a forged decoy → 401", i)
		}
	}
	seenReq.done(t, "F159 request signature")
	if v := verifyRequest(local, store, Envelope{Root: exec, Included: p29Copy(c.inc, z.PeerEntity(), decoyX)}); v != VerdictAuthnFail {
		t.Errorf("F159 request signature: only a forged one → %v, want authentication failure", v)
	}
}

// ── F160 item 1 · the session proof, the responder judging the initiator ────

// §4.6 step 2 gains "— signature_verifies (§5.2): any such signature that verifies
// satisfies the step." A forged proof signature by the initiator beside the honest one
// establishes; a forged one alone is 401.
func TestPost29F160Item1SessionProofResponderSide(t *testing.T) {
	var seen orderSeen
	for i := 0; i < orderRuns/4; i++ {
		f := newRF(t)
		a, inc := f.authWith(true, nil)
		var proof, sig Entity
		for _, e := range inc {
			switch e.Type {
			case "system/protocol/connect/session-proof":
				proof = e
			case "system/signature":
				sig = e
			}
		}
		decoy := p29Forged(proof.Hash, f.me.IdentityHash())
		inc.Add(decoy)
		for j := 0; j < 4; j++ {
			seen.observe(inc, decoy.Hash, sig.Hash)
		}
		s, c := f.run("authenticate", a, inc)
		f.want("F160 item 1, a forged proof signature beside the honest one (run "+itoa(i)+")", s, c, 200, "")
	}
	seen.done(t, "F160 item 1 responder side")
	f := newRF(t)
	a, inc := f.authWith(false, nil)
	for _, e := range inc {
		if e.Type == "system/protocol/connect/session-proof" {
			inc.Add(p29Forged(e.Hash, f.me.IdentityHash()))
		}
	}
	s, c := f.run("authenticate", a, inc)
	f.want("F160 item 1, only a forged proof signature", s, c, 401, "authentication_failed")
}

// ── F160 item 1 · accepting the grant `authenticate` delivers ───────────────

// The initiator's acceptance of the delivered grant is a check that a named signer (the
// token's granter) signed a target (the token) with candidates from `included`, so it is
// signature_verifies; and (item 6) the signature it keeps — what Grant() later presents —
// is the one that verified, never a decoy.
func TestPost29F160Item1DeliveredGrantAcceptance(t *testing.T) {
	g, _ := MakeIdentity(fixedSeed(0x93))
	me, _ := MakeIdentity(fixedSeed(0x94))
	stranger, _ := MakeIdentity(fixedSeed(0x95))
	token := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(g.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(me.IdentityHash())),
		cbor.Entry("grants", valList(s7Grant(g.PeerID())))))
	grant := mustEntity("system/capability/grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(token.Hash))))
	honest, decoy := g.SignEntity(token), p29Forged(token.Hash, g.IdentityHash())
	resp := func(sigs ...Entity) Envelope {
		return NewEnvelope(MakeResponse("auth", 200, grant), append([]Entity{token, g.PeerEntity()}, sigs...)...)
	}
	var seen orderSeen
	for i := 0; i < orderRuns; i++ {
		r := resp(honest, decoy, stranger.SignEntity(token))
		seen.observe(r.Included, decoy.Hash, honest.Hash)
		tok, gp, sig, code := acceptDeliveredGrant(r)
		if code != "" || !bytes.Equal(tok.Hash, token.Hash) || !bytes.Equal(gp.Hash, g.PeerEntity().Hash) {
			t.Fatalf("F160 item 1 grant, run %d: refused %q, want accepted", i, code)
		}
		if !bytes.Equal(sig.Hash, honest.Hash) {
			t.Fatalf("F160 item 6 grant, run %d: kept signature %x, want the one that verified %x", i, sig.Hash, honest.Hash)
		}
	}
	seen.done(t, "F160 item 1 grant")
	for what, r := range map[string]Envelope{
		"only a forged signature by the granter": resp(decoy),
		"only a stranger's valid signature":      resp(stranger.SignEntity(token)),
	} {
		if _, _, _, code := acceptDeliveredGrant(r); code != "missing_grant_authority" {
			t.Errorf("F160 item 1 grant, %s: %q, want missing_grant_authority", what, code)
		}
	}
}

// ── F160 items 1 and 3 and 6 · the initiator judging the responder's first frame ──

// Item 3: "some system/peer in included has peer_id_of equal to it and a key_type the
// initiator can verify, and a signature in included over the proof, whose signer is that
// entity's content hash, verifies against that entity's key. The three hold of one
// candidate; the frame passes if any candidate satisfies all three." DRAFT 3 (F170): the
// candidate is the identity entity — "whose content hash is the floor hash of its own
// {public_key, key_type} (§4.5a item 1a)".
//
// The decoy carries EVERY property but the one under test: the same public_key and
// key_type (so the same peer_id), an extra data member (so another content hash), and
// its OWN verifying signature over the proof (signer = the decoy's hash). A decoy that
// signs nothing cannot see F170 — the any-candidate loop skips it on the signature
// clause and the floor-hash guard is never asked. Item 1 (§4.7): a forged proof
// signature by the honest entity sits beside the honest one too. Item 6: the identity
// returned — what the session records as remotePeer and verifies every response
// against — is the honest derived entity in either order, and a response the honest
// identity signs is then accepted on it.
//
// PLANT P-F170: drop the isFloorIdentityEntity guard from authenticateResponder's
// decision loop → the decoy is kept whenever map order examines it first (red here),
// and the decoy alone completes the handshake (red at the paired refusal).
func TestPost29F160Item3ResponderIdentityOneCandidate(t *testing.T) {
	seed := fixedSeed(0x96)
	p, err := NewPeer(seed)
	if err != nil {
		t.Fatal(err)
	}
	h := randomBytes(32)
	honestPeer := p.identity.PeerEntity()
	pub, _ := honestPeer.Bytes("public_key")
	decoyPeer := mustEntity("system/peer", cbor.NewMap(
		cbor.Entry("public_key", cbor.Bytes(pub)),
		cbor.Entry("key_type", cbor.Text("ed25519")),
		cbor.Entry("note", cbor.Text("decoy: same key, another hash"))))
	if pid, _ := peerIDOf(decoyPeer); pid != p.localPeer || bytes.Equal(decoyPeer.Hash, honestPeer.Hash) {
		t.Fatal("fixture: the decoy must derive the same peer_id under another content hash")
	}
	if !isFloorIdentityEntity(honestPeer) || isFloorIdentityEntity(decoyPeer) {
		t.Fatal("fixture: the honest entity is the floor identity entity and the decoy is not")
	}
	proofOf := func(env Envelope) Entity {
		for _, e := range env.Included {
			if e.Type == "system/protocol/connect/session-proof" {
				return e
			}
		}
		t.Fatal("fixture: no session-proof")
		return Entity{}
	}
	// The decoy's own signature over the proof: the honest key's bytes, signer = the
	// decoy's hash. It VERIFIES against the decoy (same public_key).
	decoySig := func(proof Entity) Entity {
		sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), proof.Hash)
		e := mustEntity("system/signature", cbor.NewMap(
			cbor.Entry("target", cbor.Bytes(proof.Hash)),
			cbor.Entry("signer", cbor.Bytes(decoyPeer.Hash)),
			cbor.Entry("algorithm", cbor.Text("ed25519")),
			cbor.Entry("signature", cbor.Bytes(sig))))
		if !VerifySignature(e, decoyPeer) {
			t.Fatal("fixture: the decoy's own proof signature must verify")
		}
		return e
	}
	respRoot := MakeResponse("f170", 200, EmptyParams())
	honestResp := NewEnvelope(respRoot, p.identity.SignEntity(respRoot))
	recordedVerifies := func(rec Entity) bool {
		tio := &transportIO{c: &conn{remotePeer: rec}}
		return tio.signedBySessionPeer(honestResp)
	}

	// Admitted control: the honest first frame, no decoy → completes, records honest.
	if got, why := authenticateResponder(firstFrameWith(p, h, nil, nil), p.localPeer, session.ChannelECS, h); why != "" || !bytes.Equal(got.Hash, honestPeer.Hash) {
		t.Fatalf("F170 control: the honest first frame → %q / %x, want completion with the honest entity", why, got.Hash)
	}

	var seen orderSeen
	for i := 0; i < orderRuns; i++ {
		env := firstFrameWith(p, h, nil, nil)
		proof := proofOf(env)
		env.Included.Add(decoyPeer)
		env.Included.Add(decoySig(proof))
		env.Included.Add(p29Forged(proof.Hash, honestPeer.Hash)) // item 1 at §4.7
		seen.observe(env.Included, decoyPeer.Hash, honestPeer.Hash)
		got, why := authenticateResponder(env, p.localPeer, session.ChannelECS, h)
		if why != "" {
			t.Fatalf("F160 item 3, run %d: a signing decoy system/peer beside the honest one ended the handshake: %s", i, why)
		}
		if !bytes.Equal(got.Hash, honestPeer.Hash) {
			t.Fatalf("F170 / item 6, run %d: recorded identity %x, want the floor identity entity %x (decoy %x)", i, got.Hash, honestPeer.Hash, decoyPeer.Hash)
		}
		if !recordedVerifies(got) {
			t.Fatalf("F170 / item 6, run %d: a response signed by the honest identity is discarded on the recorded entity", i)
		}
	}
	seen.done(t, "F160 item 3 / F170")

	// Paired refusals. (a) The decoy alone, WITH its own verifying proof signature: it
	// satisfies peer_id_of, key_type and the signature, and is not the identity entity.
	env := firstFrameWith(p, h, nil, nil)
	proof := proofOf(env)
	for k, e := range env.Included {
		if bytes.Equal(e.Hash, honestPeer.Hash) || e.Type == "system/signature" {
			delete(env.Included, k)
		}
	}
	env.Included.Add(decoyPeer)
	env.Included.Add(decoySig(proof))
	if got, why := authenticateResponder(env, p.localPeer, session.ChannelECS, h); why != "proof signature" {
		t.Errorf("F170: only the decoy system/peer, signing the proof itself → %q (kept %x), want \"proof signature\"", why, got.Hash)
	}
	// (b) The honest entity with only a forged proof signature.
	env = firstFrameWith(p, h, nil, nil)
	for k, e := range env.Included {
		if e.Type == "system/signature" {
			tg, _ := e.Bytes("target")
			delete(env.Included, k)
			env.Included.Add(p29Forged(tg, honestPeer.Hash))
		}
	}
	if _, why := authenticateResponder(env, p.localPeer, session.ChannelECS, h); why != "proof signature" {
		t.Errorf("F160 item 1 at §4.7: only a forged proof signature → %q, want \"proof signature\"", why)
	}
}

// ── F160 item 4 · the EXECUTE_RESPONSE arm ──────────────────────────────────

// §6.5: "accept only if signature_verifies holds over the root for the peer asked". A
// forged signature by the session's peer beside its honest one is accepted; alone, or
// with only a stranger's valid one, it is discarded.
func TestPost29F160Item4ResponseArm(t *testing.T) {
	peerID, _ := MakeIdentity(fixedSeed(0x97))
	stranger, _ := MakeIdentity(fixedSeed(0x98))
	tio := &transportIO{c: &conn{remotePeer: peerID.PeerEntity()}}
	root := MakeResponse("r", 200, EmptyParams())
	honest, decoy := peerID.SignEntity(root), p29Forged(root.Hash, peerID.IdentityHash())
	var seen orderSeen
	for i := 0; i < orderRuns; i++ {
		env := NewEnvelope(root, honest, decoy, stranger.SignEntity(root))
		seen.observe(env.Included, decoy.Hash, honest.Hash)
		if !tio.signedBySessionPeer(env) {
			t.Fatalf("F160 item 4, run %d: an honest response beside a forged decoy was discarded", i)
		}
	}
	seen.done(t, "F160 item 4")
	if tio.signedBySessionPeer(NewEnvelope(root, decoy, stranger.SignEntity(root))) {
		t.Error("F160 item 4: only a forged signature and a stranger's → accepted, want discarded")
	}
}

// ── F160 item 5 · no core helper returns one candidate by signer ─────────────

// "find_signature_by_signer is removed." Compile-time: the names findSignature and
// findSignatureBy no longer exist in this package (a reintroduction would not break this
// file, so the grep is the enforcement: `grep -n 'func findSignature' src/peer/*.go`
// must return nothing — recorded in the report). Here: signatureVerifies is the only
// helper, and a signer it does not hold is never satisfied by a candidate that does.
func TestPost29F160Item5NoSelectThenJudgeHelper(t *testing.T) {
	a, _ := MakeIdentity(fixedSeed(0x99))
	b, _ := MakeIdentity(fixedSeed(0x9A))
	tgt := s10Target("item5")
	if _, ok := signatureVerifies(tgt.Hash, b.IdentityHash(), b.PeerEntity(), NewEnvelope(tgt, a.SignEntity(tgt)).Included); ok {
		t.Error("item 5: a's signature satisfied a check for b")
	}
	if _, ok := signatureVerifies(tgt.Hash, a.IdentityHash(), a.PeerEntity(), NewEnvelope(tgt, a.SignEntity(tgt)).Included); !ok {
		t.Error("item 5 control: a's own signature does not satisfy a check for a")
	}
}

// ── F156 · an unmatchable caller exclude covers every target ────────────────

// 0.8.3.29 §5.2 effective_targets: "before any target is tested: … if canonicalize(e,
// local_peer_id) == NEVER_MATCH: return []". In-process only — admission refuses it on
// the wire (F157) — so this is a unit test.
func TestPost29F156UnmatchableCallerExcludeEmpties(t *testing.T) {
	local := "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg"
	exec := func(excl ...string) Entity {
		return MakeExecute("f156", "/"+local+"/system/tree", "get", EmptyParams(),
			withResource(cbor.NewMap(cbor.Entry("targets", strList("app/a", "app/b")), cbor.Entry("exclude", strList(excl...)))))
	}
	for _, x := range []string{"../app/a", "./x", "*/x"} {
		got, present := effectiveTargets(local, exec("app/zzz", x))
		if !present || len(got) != 0 {
			t.Errorf("F156: exclude %q → %v (present %v), want [] (present)", x, got, present)
		}
	}
	got, present := effectiveTargets(local, exec("app/zzz"))
	if !present || len(got) != 2 {
		t.Errorf("F156 control: an admissible exclude matching nothing → %v, want both targets", got)
	}
	got, _ = effectiveTargets(local, exec("app/a"))
	if len(got) != 1 || got[0] != "app/b" {
		t.Errorf("F156 control: exclude app/a → %v, want [app/b]", got)
	}
}

// ── F157 + F164 · admission over targets AND exclude; no first-segment test ──

// 0.8.3.29 §6.5: each entry of targets and exclude, as written (after D-15's normalize),
// breaking §1.4's path rules (an empty segment, a control character) or canonicalizing to
// NEVER_MATCH → 400 invalid_path. F164: "Admission does not call validate_absolute_path
// and does not test the first segment": `/*/secret` is admitted (200 where the grant
// allows) and `/not-a-peer-id/x` is answered by scope (403 under the discovery floor).
func TestPost29F157F164ResourceAdmission(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	p := "system/handler/system/tree"
	rt := func(targets []string, excl ...string) cbor.Value {
		pairs := []cbor.Pair{cbor.Entry("targets", strList(targets...))}
		if excl != nil {
			pairs = append(pairs, cbor.Entry("exclude", strList(excl...)))
		}
		return cbor.NewMap(pairs...)
	}
	for _, row := range []struct {
		what   string
		res    cbor.Value
		status uint64
		code   string
	}{
		{"F157 control: exclude system/handler/x", rt([]string{p}, "system/handler/x"), 200, ""},
		{"F157 exclude /a//secret", rt([]string{p}, "/a//secret"), 400, "invalid_path"},
		{"F157 exclude a//b (peer-relative)", rt([]string{p}, "a//b"), 400, "invalid_path"},
		{"F157 exclude with a NUL", rt([]string{p}, "a\x00b"), 400, "invalid_path"},
		{"F157 targets a//b", rt([]string{"system//handler"}), 400, "invalid_path"},
		{"F164 exclude /*/secret admitted", rt([]string{p}, "/*/secret"), 200, ""},
		{"F164 targets //x", rt([]string{"//x"}), 400, "invalid_path"},
		{"F164 targets /not-a-peer-id/x, answered by scope", rt([]string{"/not-a-peer-id/x"}), 403, "capability_denied"},
	} {
		env := f.cc.BuildExecute(f.me, tree, "get", EmptyParams(), ExecOptions{Resource: row.res, HasResource: true})
		s, c := sendStatus(t, f, env, row.what)
		wantRow(t, row.what, s, c, row.status, row.code)
	}
	// Under a catch-all grant (`*`, `/*/*`) the first-segment test is still scope's:
	// §5.2 check_resource_scope runs validate_absolute_path on each concrete target and
	// returns false, so `/not-a-peer-id/x` is 403, never the handler's 400 invalid_path;
	// a concrete local target in the same grant is served.
	g := newRDOn(t, session.ChannelECS, WithOpenGrants())
	defer g.done()
	gtree := "/" + g.p.LocalPeer() + "/system/tree"
	for _, row := range []struct {
		what   string
		target string
		status uint64
		code   string
	}{
		{"F164 catch-all, targets /not-a-peer-id/x, answered by scope", "/not-a-peer-id/x", 403, "capability_denied"},
		{"F164 catch-all control: a local concrete target", p, 200, ""},
		{"F164 catch-all, targets //x", "//x", 400, "invalid_path"},
	} {
		env := g.cc.BuildExecute(g.me, gtree, "get", EmptyParams(), ExecOptions{Resource: ResourceTarget(row.target), HasResource: true})
		s, c := sendStatus(t, g, env, row.what)
		wantRow(t, row.what, s, c, row.status, row.code)
	}
}

// ── D-15 · the scheme is not a segment ──────────────────────────────────────

// "entity://{p}/x admitted (answered by scope); entity://{p}//x and entity:///x → 400
// invalid_path; /{p}/x and entity://{p}/x give the same answer under the same grant" —
// for the local peer and for another peer id; `entity://` alone normalizes to `/`.
func TestPost29D15SchemeIsNotASegment(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	local := f.p.LocalPeer()
	foreign, _ := MakeIdentity(fixedSeed(0x9B))
	tree := "/" + local + "/system/tree"
	get := func(target string) (uint64, string, uint64) {
		env := f.cc.BuildExecute(f.me, tree, "get", EmptyParams(), ExecOptions{Resource: ResourceTarget(target), HasResource: true})
		return listingCount(t, f, env, target)
	}
	for _, pair := range [][2]string{
		{"/" + local + "/system/handler/", "entity://" + local + "/system/handler/"},
		{"/" + local + "/system/handler/system/tree", "entity://" + local + "/system/handler/system/tree"},
		{"/" + foreign.PeerID() + "/system/handler/x", "entity://" + foreign.PeerID() + "/system/handler/x"},
		{"/", "entity://"},
	} {
		s1, c1, n1 := get(pair[0])
		s2, c2, n2 := get(pair[1])
		if s1 != s2 || c1 != c2 || n1 != n2 {
			t.Errorf("D-15: %q → %d %q (%d), %q → %d %q (%d), want one answer", pair[0], s1, c1, n1, pair[1], s2, c2, n2)
		}
		if s2 == 400 && c2 == "invalid_path" {
			t.Errorf("D-15: %q refused invalid_path — the scheme's // is not an empty segment", pair[1])
		}
	}
	if s, _, n := get("entity://" + local + "/system/handler/"); s != 200 || n == 0 {
		t.Errorf("D-15: entity:// listing of system/handler/ → %d (count %d), want 200 and non-empty", s, n)
	}
	for _, bad := range []string{"entity://" + local + "//x", "entity://" + foreign.PeerID() + "//x", "entity:///x"} {
		s, c, _ := get(bad)
		wantRow(t, "D-15 "+bad, s, c, 400, "invalid_path")
	}
	if c, _ := canonicalize(local, "entity://"+foreign.PeerID()+"/x"); c != "/"+foreign.PeerID()+"/x" {
		t.Errorf("D-15: canonicalize(entity://{p}/x) = %q, want /{p}/x", c)
	}
}

// ── D-16 · control characters: refused in one predicate, at every site ──────

// path_rules_hold refuses U+0000–U+001F, U+007F and `//`; validate_absolute_path calls it
// first; admission calls it per normalized entry — including where scope would deny (a
// target outside the grant is 400, not 403) — and a tree write refuses it. U+0085 and
// SPACE are admitted and round-trip.
func TestPost29D16ControlCharacters(t *testing.T) {
	for _, row := range []struct {
		path string
		ok   bool
	}{
		{"a\x00b", false}, {"a\x01b", false}, {"a\x1fb", false}, {"a\x7fb", false}, {"a\tb", false},
		{"a\nb", false}, {"a//b", false}, {"a\u0085b", true}, {"a b", true}, {"a/b/", true}, {"", true},
		{"日本/語", true},
	} {
		if got := pathRulesHold(row.path); got != row.ok {
			t.Errorf("D-16 path_rules_hold(%q) = %v, want %v", row.path, got, row.ok)
		}
	}
	p0 := "/2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg/app/"
	if validAbsolutePath(p0+"a\x01b") || !validAbsolutePath(p0+"a\u0085b") {
		t.Error("D-16: validate_absolute_path does not call path_rules_hold first")
	}
	if pathFlexOK("app/a\x7fb") || !pathFlexOK("app/a b") {
		t.Error("D-16: the tree handler's path check does not call path_rules_hold")
	}

	// Admission, under the discovery floor: in scope and out of scope alike.
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	ask := func(res cbor.Value) (uint64, string) {
		env := f.cc.BuildExecute(f.me, tree, "get", EmptyParams(), ExecOptions{Resource: res, HasResource: true})
		return sendStatus(t, f, env, "D-16")
	}
	clean := func(target string) (uint64, string) { return ask(ResourceTarget(target)) }
	for _, row := range []struct {
		what, refused, control string
	}{
		{"in scope, U+0001", "system/handler/a\x01b", "system/handler/ab"},
		{"in scope, U+007F", "system/handler/a\x7fb", "system/handler/ab"},
		{"out of scope, U+0001 (400 before 403)", "secret/a\x01b", "secret/ab"},
	} {
		s, c := clean(row.refused)
		wantRow(t, "D-16 "+row.what, s, c, 400, "invalid_path")
		cs, cc := clean(row.control)
		if cs == 400 && cc == "invalid_path" {
			t.Errorf("D-16 control %q: refused invalid_path", row.control)
		}
	}
	if s, c := clean("secret/ab"); s != 403 {
		t.Errorf("D-16 control: out of scope without the character → %d %q, want 403", s, c)
	}
	s, c := ask(cbor.NewMap(cbor.Entry("targets", strList("system/handler/system/tree")), cbor.Entry("exclude", strList("system/handler/a\x01b"))))
	wantRow(t, "D-16 exclude carrying U+0001", s, c, 400, "invalid_path")
	for _, ok := range []string{"system/handler/a\u0085b", "system/handler/a b"} {
		s1, c1 := clean(ok)
		s2, c2 := clean("system/handler/ab")
		if s1 != s2 || c1 != c2 {
			t.Errorf("D-16 %q → %d %q, want the same answer as the entry without it (%d %q)", ok, s1, c1, s2, c2)
		}
	}
	// The address gate.
	env := f.cc.BuildExecute(f.me, "/"+f.p.LocalPeer()+"/system/tr\x01ee", "get", EmptyParams(), ExecOptions{})
	s, c = sendStatus(t, f, env, "D-16 address")
	wantRow(t, "D-16 a control character in the uri", s, c, 400, "invalid_path")

	// A tree write under a catch-all grant: refused, beside U+0085 and SPACE stored and read back.
	g := newRDOn(t, session.ChannelECS, WithOpenGrants())
	defer g.done()
	gtree := "/" + g.p.LocalPeer() + "/system/tree"
	put := func(path string, e Entity) (uint64, string) {
		params := mustEntity("system/tree/put-request", cbor.NewMap(cbor.Entry("entity", e.ToCbor())))
		env := g.cc.BuildExecute(g.me, gtree, "put", params, ExecOptions{Resource: ResourceTarget(path), HasResource: true})
		return sendStatus(t, g, env, "D-16 put "+path)
	}
	for _, bad := range []string{"app/a\x01b", "app/a\x7fb"} {
		s, c := put(bad, s10Target(bad))
		wantRow(t, "D-16 tree write "+bad, s, c, 400, "invalid_path")
	}
	for _, okp := range []string{"app/a\u0085b", "app/a b"} {
		e := s10Target(okp)
		s, c := put(okp, e)
		wantRow(t, "D-16 tree write "+okp, s, c, 200, "")
		if b, ok := g.p.store.GetAt("/" + g.p.LocalPeer() + "/" + okp); !ok || !bytes.Equal(b.Hash, e.Hash) {
			t.Errorf("D-16 %q does not round-trip", okp)
		}
	}
}

// ── D-17 · a put at a signature slot that cannot bind there ─────────────────

// "binds a system/signature at a signature slot /{p}/system/signature/{hex(t)} only when
// the signature's target is t, its signer derives p (§7.4), and it verifies. Otherwise —
// a different signer or target, a signature that does not verify, an entity that is not
// a system/signature, or a slot already holding a different signature that verifies —
// the operation binds nothing, at that path or any other, and answers 400
// signature_path_conflict." Each refusal is paired with the admitted put; after each
// refusal nothing is bound at the named path or at the slot the signature derives.
// Ingestion is NOT changed (keystone F167): a carried signature whose slot holds a
// different verifying one is skipped and the operation is served.
func TestPost29D17SignaturePathConflict(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L, Y := p.identity, c.f.y
	capAll := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(Y.IdentityHash())),
		cbor.Entry("grants", valList(cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"/*"}, nil)),
			cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
		))),
	))
	c.inc.Add(capAll)
	c.inc.Add(L.SignEntity(capAll))
	stranger := c.z
	c.inc.Add(stranger.PeerEntity())
	t1, t2 := s10Target("d17-t"), s10Target("d17-t-prime")
	localSlot := s10Slot(L.PeerID(), t1)
	strangerSlot := s10Slot(stranger.PeerID(), t1)
	strangerSig := stranger.SignEntity(t1)
	unbound := func(why string, paths ...string) {
		t.Helper()
		for _, path := range paths {
			if _, ok := p.store.GetAt(path); ok {
				t.Errorf("D-17 %s: something is bound at %s", why, path)
			}
		}
	}
	// A stranger's verifying signature over t at the destination's slot → 400, bound
	// nowhere (never relocated to the stranger's own slot); the same at its own slot → 200.
	r4Expect(t, s10PutSig(c, capAll, localSlot, strangerSig), 400, "signature_path_conflict", "a stranger's signature at the local slot")
	unbound("after the stranger's put at the local slot", localSlot, strangerSlot)
	r4Expect(t, s10PutSig(c, capAll, strangerSlot, strangerSig), 200, "", "the stranger's signature at its own slot")
	// A signature over t′ at the slot for t → 400 (the target is COMPARED).
	r4Expect(t, s10PutSig(c, capAll, localSlot, L.SignEntity(t2)), 400, "signature_path_conflict", "a signature over t′ at t's slot")
	unbound("after the t′ put", localSlot, s10Slot(L.PeerID(), t2))
	// Not a signature at all → 400.
	r4Expect(t, s10PutSig(c, capAll, localSlot, t1), 400, "signature_path_conflict", "a non-signature at a slot")
	// One that does not verify → 400.
	r4Expect(t, s10PutSig(c, capAll, localSlot, s10Junk(L, t1)), 400, "signature_path_conflict", "a signature that does not verify")
	unbound("after the refusals", localSlot)
	// The admitted put, then a DIFFERENT verifying signature (no `algorithm`: another
	// hash, the same bytes) → 400; the same one again → 200 (not a conflict).
	genuine := L.SignEntity(t1)
	r4Expect(t, s10PutSig(c, capAll, localSlot, genuine), 200, "", "the local peer's own signature at its slot")
	variant := s10Sig(L, L.PeerEntity(), t1, "", nil)
	if bytes.Equal(variant.Hash, genuine.Hash) || !VerifySignature(variant, L.PeerEntity()) {
		t.Fatal("fixture: the variant must verify under another content hash")
	}
	r4Expect(t, s10PutSig(c, capAll, localSlot, variant), 400, "signature_path_conflict", "a different verifying signature at a held slot")
	r4Expect(t, s10PutSig(c, capAll, localSlot, genuine), 200, "", "the same signature again")
	if e, ok := p.store.GetAt(localSlot); !ok || !bytes.Equal(e.Hash, genuine.Hash) {
		t.Error("D-17: the held signature was displaced")
	}
	// Ingestion unchanged: put t1 elsewhere carrying the variant — served, the slot keeps genuine.
	inc := p29Copy(c.inc, variant)
	cc := c
	cc.inc = inc
	r4Expect(t, s10PutSig(cc, capAll, "app/d17-carried", t1), 200, "", "a put carrying a signature whose slot is held (F167: skipped, never refused)")
	if e, ok := p.store.GetAt(localSlot); !ok || !bytes.Equal(e.Hash, genuine.Hash) {
		t.Error("D-17 ingestion: a carried signature displaced the held one")
	}
}

// ── C-5 · a frame MAY span transport messages ───────────────────────────────

// §4.0 C-5: "a sender splits the frame stream to its binding's largest DATA body, and the
// split is not observable above the channel." The reader reassembles: a §1.6 frame
// written as many tiny DATA messages (3 bytes each, and one empty body) reads back
// whole through the peer's frame reader, on ecs.
func TestPost29C5FrameSpansDataMessages(t *testing.T) {
	ini, res := sessionPair(t)
	env := NewEnvelope(MakeExecute("c5", "system/protocol/connect", "renew", EmptyParams()))
	payload, err := FrameOfEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	var framed bytes.Buffer
	if err := WriteFrame(&framed, payload); err != nil {
		t.Fatal(err)
	}
	raw := framed.Bytes()
	go func() {
		_ = ini.WriteData(nil)
		for len(raw) > 0 {
			n := 3
			if n > len(raw) {
				n = len(raw)
			}
			_ = ini.WriteData(raw[:n])
			raw = raw[n:]
		}
	}()
	res.BeginFrame()
	got, err := ReadFrame(io.Reader(res))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("C-5: a frame across %d-byte DATA messages: %v (got %d bytes, want %d)", 3, err, len(got), len(payload))
	}
}

// ── check_resource_scope, §5.2's pseudocode whole (K-33 follow-up) ──

// §5.2: the subject is effective_targets ("THE AUTHORIZER AND THE HANDLER MUST BOTH DERIVE
// THEIR SUBJECT FROM THIS ONE FUNCTION"); a concrete target is validated; a pattern target's
// overlapping grant excludes must each be covered by a caller exclude.
func TestPost29CheckResourceScopeIsThePseudocode(t *testing.T) {
	local := "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg"
	rt := func(targets []string, excl ...string) cbor.Value {
		return cbor.NewMap(cbor.Entry("targets", strList(targets...)), cbor.Entry("exclude", strList(excl...)))
	}
	crs := func(r cbor.Value, incl []string, excl ...string) bool {
		return checkResourceScope(local, local, r, scope{incl: incl, excl: excl})
	}
	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"antecedent: a covered concrete target", crs(rt([]string{"app/x"}), []string{"app/*"}), true},
		{"a concrete target failing validate_absolute_path, under /*/*", crs(rt([]string{"/not-a-peer-id/x"}), []string{"/*/*"}), false},
		{"a pattern overlapping a grant exclude, no caller exclude", crs(rt([]string{"app/*"}), []string{"app/*"}, "app/secret"), false},
		{"... the caller excludes it", crs(rt([]string{"app/*"}, "app/secret"), []string{"app/*"}, "app/secret"), true},
		{"an unmatchable caller exclude empties the subject: nothing judged", crs(rt([]string{"outside"}, "../x"), []string{"app/*"}), true},
		{"... beside a well-formed exclude: the uncovered target is judged", crs(rt([]string{"outside"}, "app/y"), []string{"app/*"}), false},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("check_resource_scope: %s → %v, want %v", c.name, c.got, c.want)
		}
	}
}
