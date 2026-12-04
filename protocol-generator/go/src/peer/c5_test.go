package peer

// Proposal C DRAFT 5 (post-0.8.3.30, read 2026-10-25): the exact strict-verification set
// (§2 item 7) and the Signature Handler `system/signature:keep` (§2 item 3c), one test per
// §6 row. c_test.go's header indexes every C row.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// §2 item 7 / §6 "Strictness, the exact set": every vector of the keystone's shared
// ed25519-strict corpus through the peer's ONE verification entry point (VerifySignature
// → verifySignatureOver → entitycore.VerifyEd25519Strict), asserting `expect`. Refusing
// more is as non-conformant as refusing less, so the accepts are asserted as hard as the
// refusals. The stdlib crypto/ed25519.Verify verdict is logged beside each (diagnostic:
// what the library alone answers — it accepts small_order_R, small_order_A,
// identity_A_and_R_S0 and noncanonical_A, which is why the pre-checks exist).
// PLANT: drop the small-order pre-check, or the canonical-A check, or add a prime-order
// subgroup check (mixed_order_A_k_multiple_of_8 goes red).
func TestCStrictVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Corpus  string `json:"corpus"`
		Vectors []struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			Message   string `json:"message"`
			Signature string `json:"signature"`
			Expect    string `json:"expect"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Corpus != "ed25519-strict" || len(corpus.Vectors) != 11 {
		t.Fatalf("corpus %q with %d vectors, want ed25519-strict with 11", corpus.Corpus, len(corpus.Vectors))
	}
	accepts := 0
	for _, v := range corpus.Vectors {
		pub, e1 := hex.DecodeString(v.PublicKey)
		msg, e2 := hex.DecodeString(v.Message)
		sig, e3 := hex.DecodeString(v.Signature)
		if e1 != nil || e2 != nil || e3 != nil {
			t.Fatalf("%s: undecodable hex", v.Name)
		}
		signer := PeerEntityOfPublicKey(pub)
		sigEntity := mustEntity("system/signature", cbor.NewMap(
			cbor.Entry("target", cbor.Bytes(msg)),
			cbor.Entry("signer", cbor.Bytes(signer.Hash)),
			cbor.Entry("signature", cbor.Bytes(sig)),
		))
		got := VerifySignature(sigEntity, signer)
		lib := len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
		t.Logf("%-32s expect=%-6s peer=%-5v crypto/ed25519=%v", v.Name, v.Expect, got, lib)
		switch v.Expect {
		case "accept":
			accepts++
			if !got {
				t.Errorf("%s: refused, want accept (refusing more than the set is non-conformant)", v.Name)
			}
		case "refuse":
			if got {
				t.Errorf("%s: accepted, want refuse", v.Name)
			}
		default:
			t.Fatalf("%s: unknown expect %q", v.Name, v.Expect)
		}
	}
	if accepts != 2 {
		t.Errorf("%d accept vectors, want 2 (valid, mixed_order_A_k_multiple_of_8)", accepts)
	}
}

// ── keep fixtures ────────────────────────────────────────────────────────────

// keepFix is a peer L, a caller Y holding a root capability naming system/signature and
// keep (and no path grant), a signer S, and a target T.
type keepFix struct {
	c       s7Chain
	p       *Peer
	keepCap Entity
	S       Identity
	T       Entity
}

func keepGrantCap(c s7Chain, ops ...string) Entity {
	L, Y := c.f.p.identity, c.f.y
	return mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(Y.IdentityHash())),
		cbor.Entry("grants", valList(grantSpec{
			handlers:   []string{"system/signature"},
			operations: ops,
			resources:  []string{"system/signature"},
		}.toCbor())),
	))
}

// newKeepFix builds the fixture; met = the peer already stores S's system/peer (it has
// "met" the signer); hold = T is in its content store.
func newKeepFix(t *testing.T, met, hold bool) keepFix {
	t.Helper()
	c := newS7(t)
	p := c.f.p
	S, _ := MakeIdentity(fixedSeed(0xE5))
	T := s10Target("c-keep-target")
	kc := keepGrantCap(c, "keep")
	c.inc.Add(kc)
	c.inc.Add(p.identity.SignEntity(kc))
	if met {
		p.store.PutEntity(S.PeerEntity())
	}
	if hold {
		holdAt(p, T)
	}
	return keepFix{c: c, p: p, keepCap: kc, S: S, T: T}
}

// keepParams builds the keep-request params: both members DATA maps. identity == nil
// omits the member.
func keepParams(sig Entity, identity *cbor.Value) Entity {
	pairs := []cbor.Pair{cbor.Entry("signature", sig.Data)}
	if identity != nil {
		pairs = append(pairs, cbor.Entry("identity", *identity))
	}
	return mustEntity("system/signature/keep-request", cbor.NewMap(pairs...))
}

func idData(id Identity) *cbor.Value { d := id.PeerEntity().Data; return &d }

// keep runs system/signature:keep by Y presenting capTok, with `extra` carried in the
// envelope's included.
func (k keepFix) keep(capTok Entity, params Entity, extra ...Entity) outcome {
	p := k.p
	exec := MakeExecute("c-keep", "/"+p.localPeer+"/system/signature", "keep", params,
		withAuthor(k.c.f.y.IdentityHash()), withCapability(capTok.Hash))
	return r4Run(p, exec, p29Copy(k.c.inc, extra...), k.c.f.y)
}

// own runs the PEER'S OWN keep (keepVerified) on the same params: any signer, held =
// bound at a path or retained. Since X-2 (0.8.3.32) a remote caller's keep is a different
// road — signer = author, by path, `get P` first — and the identity, key-type and bytes
// checks "cannot fail once the session is accepted … they are exercised by the peer's own
// keep" (§6.2). So every row below that varies the signer, its identity or its key is
// asked of this road; TestX2RemoteKeep asks the remote one.
func (k keepFix) own(params Entity) outcome {
	exec := MakeExecute("c-keep-own", "/"+k.p.localPeer+"/system/signature", "keep", params,
		withAuthor(k.p.identity.IdentityHash()))
	kr, ok := decodeKeepRequest(exec)
	if !ok {
		return errOutcome(400, "invalid_params", "keep: params are not a keep-request")
	}
	return k.p.keepVerified(kr)
}

func (k keepFix) ptr() string { return s10Slot(k.S.PeerID(), k.T) }

func keepResult(t *testing.T, o outcome) (string, bool) {
	t.Helper()
	path, ok1 := o.result.Text("path")
	v, ok2 := o.result.Field("stored")
	if o.result.Type != "system/signature/keep-result" || !ok1 || !ok2 || v.Kind != cbor.KindBool {
		t.Fatalf("not a keep-result: %s %v", o.result.Type, o.result.Data)
	}
	return path, v.Bool
}

// The handler is installed like the peer's other system handlers.
func TestCKeepInstalled(t *testing.T) {
	p := newKeepFix(t, false, false).p
	if h, ok := p.store.GetAt("/" + p.localPeer + "/system/signature"); !ok || h.Type != "system/handler" {
		t.Error("no system/handler at system/signature")
	}
	iface, ok := p.store.GetAt("/" + p.localPeer + "/system/handler/system/signature")
	if !ok || iface.Type != "system/handler/interface" {
		t.Fatal("no interface at system/handler/system/signature")
	}
	ops, _ := iface.Field("operations")
	keep, ok := MapField(ops, "keep")
	if !ok {
		t.Fatal("interface declares no keep operation")
	}
	in, _ := MapField(keep, "input_type")
	out, _ := MapField(keep, "output_type")
	if in.Text != "system/signature/keep-request" || out.Text != "system/signature/keep-result" {
		t.Errorf("keep's types: %q → %q", in.Text, out.Text)
	}
	// C DRAFT 7 item 3c: a peer hosting the handler registers both keep types at
	// system/type/*; neither is in the §9.5 floor, so the published set is 54 + 2.
	// BEFORE (DRAFT 5 decision 3): not published. PLANT: drop signatureHandlerTypeDefs.
	for _, n := range []string{"system/signature/keep-request", "system/signature/keep-result"} {
		if _, ok := p.store.GetAt("/" + p.localPeer + "/system/type/" + n); !ok {
			t.Errorf("%s is not published (C DRAFT 7 item 3c)", n)
		}
	}
	if n := len(coreTypeDefs()); n != 54 {
		t.Errorf("the §9.5 floor has %d definitions, want 54", n)
	}
	if n := len(p.store.BoundEntities("/" + p.localPeer + "/system/type/")); n != 56 {
		t.Errorf("published type set has %d entries, want the floor of 54 plus the 2 keep types", n)
	}
	// No path grant is issued for it: it declares no scope and receives no own grant.
	if _, ok := p.store.GetAt(grantPathFor(p.localPeer, "system/signature")); ok {
		t.Error("the signature handler received an own grant")
	}
}

// §6 "keep stores what verifies. … → 200, stored: true, and a get at its invariant pointer
// returns it. Controls: the same signature with S + L, or over a target other than the one
// it signs → 400 signature_unverified, and the pointer is unchanged; a genuine signature
// over an entity the peer does not hold → 404 target_not_held."
// PLANT: skip verification in keep (S + L / relabelled target stored); skip the held check.
func TestCKeepStoresWhatVerifies(t *testing.T) {
	k := newKeepFix(t, false, true)
	genuine := k.S.SignEntity(k.T)

	// Controls first, so "unchanged" means still empty.
	plus := cPlusL(t, genuine)
	r4Expect(t, k.own(keepParams(plus, idData(k.S))), 400, "signature_unverified", "keep of S + L")
	other := s10Target("c-keep-other")
	holdAt(k.p, other)
	sb, _ := genuine.Bytes("signature")
	wrongTarget := mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(other.Hash)),
		cbor.Entry("signer", cbor.Bytes(k.S.IdentityHash())),
		cbor.Entry("signature", cbor.Bytes(sb)),
	))
	r4Expect(t, k.own(keepParams(wrongTarget, idData(k.S))), 400, "signature_unverified", "keep over a target other than the one it signs")
	if _, ok := k.p.store.GetAt(k.ptr()); ok {
		t.Error("a refused keep wrote the pointer")
	}
	if _, ok := k.p.store.GetAt(s10Slot(k.S.PeerID(), other)); ok {
		t.Error("a refused keep wrote the other target's pointer")
	}
	unheld := newKeepFix(t, false, false)
	r4Expect(t, unheld.own(keepParams(unheld.S.SignEntity(unheld.T), idData(unheld.S))), 404, "target_not_held", "keep over an entity the peer does not hold")
	if _, ok := unheld.p.store.GetAt(unheld.ptr()); ok {
		t.Error("keep of an unheld target wrote the pointer")
	}

	o := k.own(keepParams(genuine, idData(k.S)))
	r4Expect(t, o, 200, "", "keep of a genuine signature over a held target")
	path, stored := keepResult(t, o)
	if !stored || path != k.ptr() {
		t.Errorf("keep-result {path %q, stored %v}, want {%q, true}", path, stored, k.ptr())
	}
	if e, ok := k.p.store.GetAt(k.ptr()); !ok || !bytesEqual(e.Hash, genuine.Hash) {
		t.Error("the pointer does not hold the kept signature")
	}
	if _, ok := signatureAtPointer(k.p.store, k.S.PeerEntity(), k.T.Hash); !ok {
		t.Error("the read recipe does not find the kept signature")
	}
	if _, ok := k.p.store.GetByHash(k.S.PeerEntity().Hash); !ok {
		t.Error("keep did not store the identity")
	}
	// And through the wire's own get at the pointer.
	capAll := cCapAll(k.c)
	k.c.inc.Add(capAll)
	k.c.inc.Add(k.p.identity.SignEntity(capAll))
	get := MakeExecute("c-keep-get", "/"+k.p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(k.c.f.y.IdentityHash()), withCapability(capAll.Hash), withResource(ResourceTarget(k.ptr())))
	g := r4Run(k.p, get, k.c.inc, k.c.f.y)
	r4Expect(t, g, 200, "", "get at the invariant pointer")
	if !bytesEqual(g.result.Hash, genuine.Hash) {
		t.Errorf("get at the pointer returned %s, want the kept signature", g.result.Type)
	}
}

// §6 "keep repairs junk and leaves a genuine signature alone. Junk at the pointer, then keep
// of the genuine signature → stored: true, and the pointer verifies. A verifying signature
// already there, then keep of the same → stored: false, unchanged. Control: a relabel (its
// signer or target rewritten) → 400 signature_unverified."
// PLANT: keep answers stored:false whenever the pointer is bound (junk survives); keep
// rewrites a verifying pointer (stored:true on the second keep).
func TestCKeepRepairsJunkLeavesGenuine(t *testing.T) {
	k := newKeepFix(t, true, true)
	genuine := k.S.SignEntity(k.T)
	junk := s10Junk(k.S, k.T)
	k.p.store.Bind(k.ptr(), junk)
	o := k.own(keepParams(genuine, idData(k.S)))
	r4Expect(t, o, 200, "", "keep over junk")
	if _, stored := keepResult(t, o); !stored {
		t.Error("keep over junk: stored false")
	}
	if _, ok := signatureAtPointer(k.p.store, k.S.PeerEntity(), k.T.Hash); !ok {
		t.Error("after keep over junk the pointer does not verify")
	}
	// A verifying signature already there — a DIFFERENT entity (leftover `algorithm`) that
	// verifies: no field compared, so it stays.
	variant := s10Sig(k.S, k.S.PeerEntity(), k.T, "ed25519", nil)
	k.p.store.Bind(k.ptr(), variant)
	o = k.own(keepParams(genuine, idData(k.S)))
	r4Expect(t, o, 200, "", "keep over a verifying signature")
	if _, stored := keepResult(t, o); stored {
		t.Error("keep over a verifying signature: stored true")
	}
	if k.p.store.HashAt(k.ptr()) != hexOf(variant.Hash) {
		t.Error("keep over a verifying signature changed the pointer")
	}
	// The same signature again: stored false.
	k.p.store.Bind(k.ptr(), genuine)
	o = k.own(keepParams(genuine, idData(k.S)))
	if _, stored := keepResult(t, o); stored || k.p.store.HashAt(k.ptr()) != hexOf(genuine.Hash) {
		t.Error("keep of the same signature: stored true or pointer changed")
	}
	// Control: relabels. keep locates by the fields, so it verifies against what they name.
	X := k.c.f.x
	k.p.store.PutEntity(X.PeerEntity())
	relabelSigner := cRelabel(k.S, X.PeerEntity(), k.T)
	r4Expect(t, k.own(keepParams(relabelSigner, idData(X))), 400, "signature_unverified", "a relabel (signer rewritten, identity the one it names)")
	r4Expect(t, k.own(keepParams(relabelSigner, idData(k.S))), 400, "signature_unverified", "a relabel (signer rewritten, identity the real signer)")
	other := s10Target("c-keep-relabel")
	holdAt(k.p, other)
	sb, _ := genuine.Bytes("signature")
	relabelTarget := mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(other.Hash)),
		cbor.Entry("signer", cbor.Bytes(k.S.IdentityHash())),
		cbor.Entry("signature", cbor.Bytes(sb)),
	))
	r4Expect(t, k.own(keepParams(relabelTarget, idData(k.S))), 400, "signature_unverified", "a relabel (target rewritten)")
	if _, ok := k.p.store.GetAt(s10Slot(X.PeerID(), k.T)); ok {
		t.Error("a relabel was stored at the named signer's pointer")
	}
	if _, ok := k.p.store.GetAt(s10Slot(k.S.PeerID(), other)); ok {
		t.Error("a relabel was stored at the named target's pointer")
	}
}

// M1 DRAFT 5 decision 1 — item 2: "At a pointer no field of the entity is compared … the
// bytes verify over H under B's key or they do not." The entity's `type` is a field too: an
// entity of ANY type at /{B}/system/signature/{hex(H)} whose `signature` bytes verify over
// H under B's key IS B's signature over H — to the read recipe and to keep's step f.
// PLANT: require type == system/signature in verifiedAt (both assertions go red).
func TestCPointerComparesNoTypeField(t *testing.T) {
	k := newKeepFix(t, true, true)
	genuine := k.S.SignEntity(k.T)
	sb, _ := genuine.Bytes("signature")
	other := mustEntity("app/not-a-signature", cbor.NewMap(
		cbor.Entry("signature", cbor.Bytes(sb)),
	))
	k.p.store.Bind(k.ptr(), other)
	if _, ok := signatureAtPointer(k.p.store, k.S.PeerEntity(), k.T.Hash); !ok {
		t.Error("an entity of another type whose bytes verify was not read as S's signature")
	}
	o := k.own(keepParams(genuine, idData(k.S)))
	r4Expect(t, o, 200, "", "keep over a verifying entity of another type")
	if _, stored := keepResult(t, o); stored || k.p.store.HashAt(k.ptr()) != hexOf(other.Hash) {
		t.Error("keep displaced a verifying entity of another type")
	}
	// Control: the same type with bytes that do not verify is not found here.
	k.p.store.Bind(k.ptr(), mustEntity("app/not-a-signature", cbor.NewMap(
		cbor.Entry("signature", cbor.Bytes(make([]byte, 64))),
	)))
	if _, ok := signatureAtPointer(k.p.store, k.S.PeerEntity(), k.T.Hash); ok {
		t.Error("non-verifying bytes at the pointer read as S's signature")
	}
}

// M1 DRAFT 5 decision 2: a keep whose `signature` member is not a map, or lacks any of
// signer, target, signature (bytes), fails the input_type shape → 400 invalid_params
// (step a), never signature_unverified.
// PLANT: answer signature_unverified for a shapeless signature member.
func TestCKeepSignatureShapeIsInvalidParams(t *testing.T) {
	k := newKeepFix(t, true, true)
	genuine := k.S.SignEntity(k.T)
	without := func(drop string) cbor.Value {
		var pairs []cbor.Pair
		for _, kv := range genuine.Data.Map {
			if kv.Key.Text != drop {
				pairs = append(pairs, kv)
			}
		}
		return cbor.NewMap(pairs...)
	}
	withSig := func(sv cbor.Value) Entity {
		return mustEntity("system/signature/keep-request", cbor.NewMap(
			cbor.Entry("signature", sv), cbor.Entry("identity", *idData(k.S))))
	}
	cases := map[string]cbor.Value{
		"signature not a map":       cbor.Text("nope"),
		"signature lacks signer":    without("signer"),
		"signature lacks target":    without("target"),
		"signature lacks signature": without("signature"),
	}
	for name, sv := range cases {
		r4Expect(t, k.own(withSig(sv)), 400, "invalid_params", name)
	}
	absent := mustEntity("system/signature/keep-request", cbor.NewMap(cbor.Entry("identity", *idData(k.S))))
	r4Expect(t, k.own(absent), 400, "invalid_params", "signature absent")
	if _, ok := k.p.store.GetAt(k.ptr()); ok {
		t.Error("a shapeless keep wrote the pointer")
	}
	r4Expect(t, k.own(keepParams(genuine, idData(k.S))), 200, "", "control: the whole signature")
}

// §6 "keep is decided by the request, never by what the peer has met. A keep whose identity
// is absent → 400 invalid_params. An identity whose content_hash is not signer, or one with
// a member beyond {public_key, key_type} → 400 signature_unverified, and the pointer is
// unchanged. A genuine signature over a target carried only in the keep request's own
// included → 404 target_not_held, and afterwards neither the target nor the signature is
// stored. Control: the same target stored first, then the same keep → 200. Each row is run
// at a peer that has never met the signer and at one that has, and the two answer the same."
// PLANT: fall back to the stored system/peer when identity is absent (the met peer answers
// 200); decode identity into {public_key, key_type} and re-hash (the extra-member row is
// kept); count `included` as held.
func TestCKeepDecidedByTheRequest(t *testing.T) {
	for _, met := range []bool{false, true} {
		name := "never-met"
		if met {
			name = "met"
		}
		t.Run(name, func(t *testing.T) {
			k := newKeepFix(t, met, true)
			genuine := k.S.SignEntity(k.T)
			X := k.c.f.x
			r4Expect(t, k.own(keepParams(genuine, nil)), 400, "invalid_params", "identity absent")
			r4Expect(t, k.own(keepParams(genuine, idData(X))), 400, "signature_unverified", "identity whose content_hash is not signer")
			extra := cbor.NewMap(
				cbor.Entry("public_key", cbor.Bytes(k.S.PublicKey())),
				cbor.Entry("key_type", cbor.Text("ed25519")),
				cbor.Entry("peer_id", cbor.Text(k.S.PeerID())),
			)
			r4Expect(t, k.own(keepParams(genuine, &extra)), 400, "signature_unverified", "identity with a member beyond {public_key, key_type}")
			// The sharp form: `signer` IS the content hash of the three-member map, and the
			// bytes are S's over T — only the exact-two rule refuses it (a decoder that
			// drops unknown members and re-hashes would not even get here; one that hashes
			// the raw map and skips the shape check would keep it).
			extID := mustEntity("system/peer", extra)
			extSig := mustEntity("system/signature", cbor.NewMap(
				cbor.Entry("target", cbor.Bytes(k.T.Hash)),
				cbor.Entry("signer", cbor.Bytes(extID.Hash)),
				cbor.Entry("signature", cbor.Bytes(func() []byte { b, _ := genuine.Bytes("signature"); return b }())),
			))
			r4Expect(t, k.own(keepParams(extSig, &extra)), 400, "signature_unverified", "identity with a further member, signer its own hash")
			noKT := cbor.NewMap(cbor.Entry("public_key", cbor.Bytes(k.S.PublicKey())))
			r4Expect(t, k.own(keepParams(genuine, &noKT)), 400, "invalid_params", "identity missing key_type")
			unsupported := cbor.NewMap(
				cbor.Entry("public_key", cbor.Bytes(k.S.PublicKey())),
				cbor.Entry("key_type", cbor.Text("ed448")),
			)
			unsupID := mustEntity("system/peer", unsupported)
			sb, _ := genuine.Bytes("signature")
			unsupSig := mustEntity("system/signature", cbor.NewMap(
				cbor.Entry("target", cbor.Bytes(k.T.Hash)),
				cbor.Entry("signer", cbor.Bytes(unsupID.Hash)),
				cbor.Entry("signature", cbor.Bytes(sb)),
			))
			r4Expect(t, k.own(keepParams(unsupSig, &unsupported)), 400, "unsupported_key_type", "a key_type the peer cannot verify (C DRAFT 6, §1.5)")
			for _, kt := range []string{"ml-dsa-65", "slh-dsa-sha2-128s"} {
				m := cbor.NewMap(cbor.Entry("public_key", cbor.Bytes(k.S.PublicKey())), cbor.Entry("key_type", cbor.Text(kt)))
				id := mustEntity("system/peer", m)
				sg := mustEntity("system/signature", cbor.NewMap(
					cbor.Entry("target", cbor.Bytes(k.T.Hash)),
					cbor.Entry("signer", cbor.Bytes(id.Hash)),
					cbor.Entry("signature", cbor.Bytes(sb)),
				))
				r4Expect(t, k.own(keepParams(sg, &m)), 400, "unsupported_key_type", "key_type "+kt+" (not verifiable: C DRAFT 6 item 7)")
			}
			if _, ok := k.p.store.GetAt(k.ptr()); ok {
				t.Error("a refused keep wrote the pointer")
			}
			if !met {
				if _, ok := k.p.store.GetByHash(k.S.PeerEntity().Hash); ok {
					t.Error("a refused keep stored the identity")
				}
			}

			// The target carried only in a keep request's own included is a REMOTE row
			// (the peer's own keep is handed no envelope): TestX2RemoteKeep asks it.
			r4Expect(t, k.own(keepParams(genuine, idData(k.S))), 200, "", "control: the genuine keep")
		})
	}
}

// keep is authorized by the operation AND by `get P` (0.8.3.32, X-2). A caller whose grant
// does not name keep → 403 at dispatch. The keep grant gives no path write: a tree:put at
// the pointer under it → 403. And since X-2 the keep grant ALONE is not enough at a remote
// caller's request: "a system/tree:get of P by this caller would pass check_caller_path …
// → 403 capability_denied".
// BEFORE (C DRAFT 5 until 2026-11-09): "a grant naming system/signature and keep → 200,
// with no grant over any system/signature/ path" — the row this test used to pin, which is
// the withdrawn rule (keep answered *held* for an entity the caller could not read).
// PLANT: skip callerMayGet in keep (the keep-only row answers 200).
func TestCKeepAuthorizedByTheOperation(t *testing.T) {
	k := newKeepFix(t, false, true)
	genuine := k.S.SignEntity(k.T)
	notKeep := keepGrantCap(k.c, "get")
	k.c.inc.Add(notKeep)
	k.c.inc.Add(k.p.identity.SignEntity(notKeep))
	if o := k.keep(notKeep, keepParams(genuine, idData(k.S))); o.status != 403 {
		t.Errorf("a grant not naming keep: answered %d %q, want 403", o.status, ocCode(o))
	}
	if _, ok := k.p.store.GetAt(k.ptr()); ok {
		t.Error("a refused keep wrote the pointer")
	}
	if o := s10PutSig(k.c, k.keepCap, k.ptr(), genuine); o.status != 403 {
		t.Errorf("tree:put at the pointer under the keep grant: answered %d %q, want 403", o.status, ocCode(o))
	}
	x := newX2(t)
	keepOnly := x.cap(grantSpec{handlers: []string{"system/signature"}, operations: []string{"keep"}, resources: []string{"*"}})
	r4Expect(t, x.keep(keepOnly, x.params(x.sigY), &x.P), 403, "capability_denied", "the keep grant alone, an author-signed signature over T bound at P")
	if _, ok := x.p.store.GetAt(x.ptrY()); ok {
		t.Error("a keep refused for get P wrote the pointer")
	}
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &x.P), 200, "", "control: keep and get P")
}

// ── X-2: a remote caller's keep (0.8.3.32 §6.2) ──────────────────────────────

// x2Fix is a peer L, its caller Y (the author), a target T bound at P = /{L}/test/x2/…,
// Y's genuine signature over T, and `both` = a root L→Y naming keep (any path) and
// system/tree get over test/*.
type x2Fix struct {
	keepFix
	Y    Identity
	P    string
	sigY Entity
	both Entity
}

func newX2(t *testing.T) x2Fix {
	t.Helper()
	k := newKeepFix(t, false, false)
	x := x2Fix{keepFix: k, Y: k.c.f.y}
	x.P = "/" + k.p.localPeer + "/test/x2/" + hexOf(k.T.Hash)
	k.p.store.Bind(x.P, k.T)
	x.sigY = x.Y.SignEntity(k.T)
	x.both = x.cap(
		grantSpec{handlers: []string{"system/signature"}, operations: []string{"keep"}, resources: []string{"*"}},
		grantSpec{handlers: []string{"system/tree"}, operations: []string{"get"}, resources: []string{"test/*"}},
	)
	return x
}

func (x x2Fix) cap(gs ...grantSpec) Entity {
	var gv []cbor.Value
	for _, g := range gs {
		gv = append(gv, g.toCbor())
	}
	tok := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(x.p.identity.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(x.Y.IdentityHash())),
		cbor.Entry("grants", valList(gv...)),
	))
	x.c.inc.Add(tok)
	x.c.inc.Add(x.p.identity.SignEntity(tok))
	return tok
}

func (x x2Fix) params(sig Entity) Entity { return keepParams(sig, idData(x.Y)) }
func (x x2Fix) ptrY() string            { return s10Slot(x.Y.PeerID(), x.T) }

// keep is Y's keep naming `targets` (nil = no resource), with `extra` in included.
func (x x2Fix) keep(capTok, params Entity, target *string, extra ...Entity) outcome {
	var targets []string
	if target != nil {
		targets = []string{*target}
	}
	return x.keepAt(capTok, params, targets, extra...)
}

func (x x2Fix) keepAt(capTok, params Entity, targets []string, extra ...Entity) outcome {
	opts := []execOpt{withAuthor(x.Y.IdentityHash()), withCapability(capTok.Hash)}
	if targets != nil {
		opts = append(opts, withResource(ResourceTarget(targets...)))
	}
	exec := MakeExecute("x2-keep", "/"+x.p.localPeer+"/system/signature", "keep", params, opts...)
	return r4Run(x.p, exec, p29Copy(x.c.inc, extra...), x.Y)
}

// TestX2RemoteKeep walks §6.2's remote-caller order rung by rung, each refusal beside a
// control that differs from it in that rung only, and the pointer unwritten after every
// refusal. PLANTS: drop the signer = author test (the S-signed row answers 200); drop the
// system/signature/ refusal; answer held from Store.Held instead of the binding at P (the
// second-path, retained and other-entity rows answer 200); run the get check after the
// binding check (the unreadable-and-unbound row answers 404, leaking that nothing is there).
func TestX2RemoteKeep(t *testing.T) {
	x := newX2(t)
	L := x.p.localPeer
	unwritten := func(why string) {
		t.Helper()
		if _, ok := x.p.store.GetAt(x.ptrY()); ok {
			t.Fatalf("%s: the pointer was written", why)
		}
	}
	// 0. dispatch's scope check precedes every answer below: a request that is wrong on
	// every later rung, under a grant that does not name keep, is 403.
	getOnly := x.cap(grantSpec{handlers: []string{"system/tree"}, operations: []string{"get"}, resources: []string{"test/*"}})
	r4Expect(t, x.keepAt(getOnly, keepParams(x.sigY, nil), nil), 403, "", "no keep grant, malformed request, no resource")
	// 1. params → 400 invalid_params, before the resource ladder.
	r4Expect(t, x.keepAt(x.both, keepParams(x.sigY, nil), nil), 400, "invalid_params", "identity absent, no resource")
	// 2. the effective targets are exactly one concrete path.
	r4Expect(t, x.keepAt(x.both, x.params(x.sigY), nil), 400, "path_required", "no resource")
	r4Expect(t, x.keepAt(x.both, x.params(x.sigY), []string{x.P, "/" + L + "/test/x2/other"}), 400, "ambiguous_resource", "two targets")
	pat := "test/x2/*"
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &pat), 400, "malformed_resource", "a pattern")
	unwritten("the resource ladder")
	// 3. signer = author, and P is not under system/signature/.
	sigS := x.S.SignEntity(x.T)
	r4Expect(t, x.keep(x.both, keepParams(sigS, idData(x.S)), &x.P), 400, "invalid_params", "a genuine signature by another signer")
	if _, ok := x.p.store.GetAt(x.ptr()); ok {
		t.Error("another signer's signature was stored at its pointer")
	}
	sigPtr := "/" + L + "/system/signature/" + hexOf(x.T.Hash)
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &sigPtr), 400, "invalid_params", "P under system/signature/")
	// 4. identity · key type · bytes (the peer's own road asks the rest).
	r4Expect(t, x.keep(x.both, keepParams(x.sigY, idData(x.S)), &x.P), 400, "signature_unverified", "identity not the author's")
	sb, _ := x.sigY.Bytes("signature")
	bad := append([]byte(nil), sb...)
	bad[0] ^= 1
	forged := mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(x.T.Hash)),
		cbor.Entry("signer", cbor.Bytes(x.Y.IdentityHash())),
		cbor.Entry("signature", cbor.Bytes(bad)),
	))
	r4Expect(t, x.keep(x.both, x.params(forged), &x.P), 400, "signature_unverified", "bytes that do not verify")
	unwritten("signer, path and bytes")
	// 5. get P before held: an unreadable P answers 403 whether or not T is bound there,
	// so keep tells the caller nothing get would not.
	outside := "/" + L + "/other/x2/" + hexOf(x.T.Hash)
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &outside), 403, "capability_denied", "P outside get, nothing bound there")
	x.p.store.Bind(outside, x.T)
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &outside), 403, "capability_denied", "P outside get, T bound there")
	x.p.store.Unbind(outside)
	unwritten("get P")
	// 6. held = T bound AT P, nothing else.
	empty := "/" + L + "/test/x2/empty"
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &empty), 404, "target_not_held", "nothing bound at P")
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &empty, x.T, x.Y.PeerEntity()), 404, "target_not_held", "T carried only in included")
	second := "/" + L + "/test/x2/second"
	x.p.store.Bind(second, s10Target("x2-another"))
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &second), 404, "target_not_held", "another entity bound at P, T bound elsewhere")
	x.p.store.Retain(x.T.Hash, []byte("x2-owner"))
	r4Expect(t, x.keep(x.both, x.params(x.sigY), &empty), 404, "target_not_held", "T retained, not bound at P")
	unwritten("held")
	// Control: the request every refusal above differs from in one rung.
	o := x.keep(x.both, x.params(x.sigY), &x.P)
	r4Expect(t, o, 200, "", "control: Y's signature over T, bound at P, keep and get P")
	path, stored := keepResult(t, o)
	if !stored || path != x.ptrY() {
		t.Errorf("keep-result {%q, %v}, want {%q, true}: the pointer is the author's", path, stored, x.ptrY())
	}
	if _, ok := signatureAtPointer(x.p.store, x.Y.PeerEntity(), x.T.Hash); !ok {
		t.Error("the kept signature does not verify at the author's pointer")
	}
	o = x.keep(x.both, x.params(x.sigY), &x.P)
	if _, stored := keepResult(t, o); stored {
		t.Error("the same keep again: stored true")
	}
}

// holdAt binds e at a test path: C DRAFT 6's *held* is a binding or a declared retention,
// never content-store presence.
func holdAt(p *Peer, e Entity) {
	p.store.Bind("/"+p.localPeer+"/test/held/"+hexOf(e.Hash), e)
}

// C DRAFT 6/7 item 3c and §6 "Held is visible retention": T bound at a path, the binding
// deleted, then keep of a genuine signature over T → 404 target_not_held, though T is
// still in the content store (§6.3: removal leaves the entity there). Control: T bound
// at a second path as well → 200.
// PLANT: Store.Held reading the content store (GetByHash).
func TestCKeepHeldIsVisibleRetention(t *testing.T) {
	k := newKeepFix(t, true, false)
	p := k.p
	genuine := k.S.SignEntity(k.T)
	a := "/" + p.localPeer + "/test/held-a/" + hexOf(k.T.Hash)
	b := "/" + p.localPeer + "/test/held-b/" + hexOf(k.T.Hash)
	p.store.Bind(a, k.T)
	p.store.Unbind(a)
	if _, ok := p.store.GetByHash(k.T.Hash); !ok {
		t.Fatal("antecedent: removal left T out of the content store")
	}
	r4Expect(t, k.own(keepParams(genuine, idData(k.S))), 404, "target_not_held", "keep after T's only binding was deleted")
	p.store.Bind(a, k.T)
	p.store.Bind(b, k.T)
	p.store.Unbind(a)
	r4Expect(t, k.own(keepParams(genuine, idData(k.S))), 200, "", "control: T still bound at a second path")
}

// §6.3: "When `entity` is absent or null: removes the binding at the path. The entity
// remains in the content store." An unbound path → 404 not_found (A-K41-1, the
// reference's reading). PLANT: the v0.8.0 `400 unexpected_params "put: missing entity"`.
func TestTreePutWithoutEntityRemovesTheBinding(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	T := s10Target("tree-remove")
	path := "/" + p.localPeer + "/test/remove/" + hexOf(T.Hash)
	p.store.Bind(path, T)
	wide := s10Wide(t, c)
	for _, name := range []string{"absent", "null"} {
		pairs := []cbor.Pair{}
		if name == "null" {
			pairs = append(pairs, cbor.Entry("entity", cbor.Value{Kind: cbor.KindNull}))
		}
		r4Expect(t, s10PutParams(c, wide, path, mustEntity("system/tree/put-request", cbor.NewMap(pairs...))), 200, "", "remove with entity "+name)
		if _, ok := p.store.GetAt(path); ok {
			t.Errorf("entity %s: the binding is still there", name)
		}
		if _, ok := p.store.GetByHash(T.Hash); !ok {
			t.Errorf("entity %s: removal took T out of the content store", name)
		}
		r4Expect(t, s10PutParams(c, wide, path, mustEntity("system/tree/put-request", cbor.NewMap(pairs...))), 404, "not_found", "remove of an unbound path, entity "+name)
		p.store.Bind(path, T)
	}
}

// s10PutParams is a tree:put with the given params at `rel` by Y, presenting capTok.
func s10PutParams(c s7Chain, capTok Entity, rel string, params Entity) outcome {
	p := c.f.p
	exec := MakeExecute("s10", "/"+p.localPeer+"/system/tree", "put", params,
		withAuthor(c.f.y.IdentityHash()), withCapability(capTok.Hash), withResource(ResourceTarget(rel)))
	return r4Run(p, exec, c.inc, c.f.y)
}
