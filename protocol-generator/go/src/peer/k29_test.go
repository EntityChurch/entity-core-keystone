package peer

// K-29-2 (carried-request DRAFT 7 §3.1, §3a, put step 1; entity-core-protocol 96de1da):
// `request` names the envelope — SHA-256 over [root.content_hash, included keys…] — and
// only an envelope that passed the receive boundary is named. Every refusal at or before
// it (non-canonical, an open wrapper, `included: {}`, a root that is not a core/entity,
// a malformed or unrun hash format, a hash that does not bind) carries no `request` and
// ends nothing. Replaces DRAFT 4's k27_test.go (F117's recomputed-root naming).
//
// PLANTS (each must redden a named test; executed, see the K-29 packet):
//   P1 drop the envelope-map key count in EnvelopeOfCbor     → TestPreBoundaryRefusalsCarryNoName (F121 ①)
//   P2 drop the entity-map key count in wireEntityShape      → TestPreBoundaryRefusalsCarryNoName (F121 ②, ③)
//   P3 Name returns the root's hash (DRAFT 3–5)              → TestRequestNameKnownAnswer, TestBrokenCopyIsNamedAsTheCopy
//   P4 Name sorts keys bytewise on the raw key, not length-first → TestRequestNameOrdersKeysLengthFirst
//   P5 the id-only arm restored in routeResponse              → TestCallerDiscardsUnverifiedResponses ("a signed refusal with no request")
//   P6 the caller registers a call under its root's hash      → TestCallerDiscardsUnverifiedResponses ("names the root's hash")
//   P7 content_hash optional on the root (F119 admitted; the shape check AND the form
//      check both drop it — either alone still refuses it) → TestPreBoundaryRefusalsCarryNoName (F119)
//   P8 a reserved code at the wrong width is invalid_request  → TestPreBoundaryRefusalsCarryNoName (0x02 at 33 bytes)
//   P9 the encoder writes `included: {}`                      → TestAnEnvelopeWithNoEntriesHasNoIncluded

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// authedRaw opens a raw session on ch to a fresh peer and completes authenticate.
func authedRaw(t *testing.T, ch string, seed byte) (*Peer, *sessWire) {
	t.Helper()
	p, ln := sessPeerOn(t, ch, seed)
	me, _ := MakeIdentity(fixedSeed(seed + 1))
	w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
	auth := authEntity(authFields(me))
	exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
	f := frameOf(t, Envelope{Root: exec, Included: proofIncludedOn(ch, me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)})
	_, _ = w.Write(append(lenPrefix(f), f...))
	if st, _ := readEnvOn(t, w).Root.Uint("status"); st != 200 {
		t.Fatalf("%s: authenticate %d", ch, st)
	}
	return p, w
}

// signedAnswer reads one response and checks the responder signed it; it returns the
// status, code, request_id and `request` (nil when absent).
func signedAnswer(t *testing.T, ch string, p *Peer, w *sessWire) (uint64, string, string, []byte) {
	t.Helper()
	env := readEnvOn(t, w)
	sig, ok := findSignatureBy(env.Root.Hash, p.identity.IdentityHash(), env.Included)
	if !ok || !VerifySignature(sig, p.identity.PeerEntity()) {
		t.Errorf("%s: not signed by the responder", ch)
	}
	st, _ := env.Root.Uint("status")
	rid, _ := env.Root.Text("request_id")
	req, _ := env.Root.Bytes("request")
	return st, responseCode(env), rid, req
}

func ent(typ string, data cbor.Value, hash []byte) cbor.Value {
	return cbor.NewMap(cbor.Entry("type", cbor.Text(typ)), cbor.Entry("data", data), cbor.Entry("content_hash", cbor.Bytes(hash)))
}

// The name's known-answer vector (go ROUTING-2026-10-16-a §4), computed by this peer's
// own codec. Reproduced first by a hand-written CBOR rebuild that shares no code with go
// or with this peer; all three agree.
func TestRequestNameKnownAnswer(t *testing.T) {
	n := func(v uint64) cbor.Value { return cbor.NewMap(cbor.Entry("n", cbor.Uint(v))) }
	env := NewEnvelope(mustEntity("test/request-name", n(1)), mustEntity("test/a", n(2)), mustEntity("test/b", n(3)))
	const pre = "83582100b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9" +
		"582100223f069cbbea516891fe5e87bbf16e4d7a579dffbc02f3339cfda371e224972e" +
		"58210084f9038104a97b80e10a600e6d4fb2c25182aa0f3f1800b5ae67a860f1345e38"
	const name = "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d"
	if got := hex.EncodeToString(env.namePreimage()); got != pre {
		t.Errorf("preimage %s, want %s", got, pre)
	}
	if got := hex.EncodeToString(env.Name()); got != name {
		t.Errorf("name %s, want %s", got, name)
	}
	// The same envelope as received: decoded from its own frame, it names alike.
	f, err := FrameOfEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	back, err := EnvelopeOfFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.Name(), env.Name()) {
		t.Error("the received envelope names differently from the written one")
	}
}

// ECF §1.3 order is encoded length first, then bytewise. The pair is chosen so the two
// disagree on the RAW key bytes: a 33-byte key that starts 0x00 0xff and a 49-byte key
// that starts 0x00 0x00. (go's pair, 0x00×33 vs 0x01×49, sorts alike either way, so it
// cannot catch a raw-bytewise sort.) Name is a pure function of the hashes, so the
// synthetic 49-byte key need not be a format we run.
func TestRequestNameOrdersKeysLengthFirst(t *testing.T) {
	short := append([]byte{0x00}, bytes.Repeat([]byte{0xff}, 32)...)
	long := append([]byte{0x00}, bytes.Repeat([]byte{0x00}, 48)...)
	root := mustEntity("test/request-name", cbor.NewMap())
	env := Envelope{Root: root, Included: Included{
		hex.EncodeToString(long):  Entity{Type: "x", Data: cbor.NewMap(), Hash: long},
		hex.EncodeToString(short): Entity{Type: "y", Data: cbor.NewMap(), Hash: short},
	}}
	want, _ := cbor.Encode(cbor.Value{Kind: cbor.KindArray, Array: []cbor.Value{cbor.Bytes(root.Hash), cbor.Bytes(short), cbor.Bytes(long)}})
	if !bytes.Equal(env.namePreimage(), want) {
		t.Errorf("preimage %x, want the 33-byte key before the 49-byte one: %x", env.namePreimage(), want)
	}
}

// DRAFT 7: `included` is present only with entries, so an envelope with none is
// written {root} alone — renew, the session's own operation, carries nothing in it.
func TestAnEnvelopeWithNoEntriesHasNoIncluded(t *testing.T) {
	v := NewEnvelope(MakeExecute("r", "system/protocol/connect", "renew", EmptyParams())).ToCbor()
	if _, has := MapField(v, "included"); has || len(v.Map) != 1 {
		t.Errorf("an envelope with no entries is written with %d keys, included present: %v", len(v.Map), has)
	}
}

// §9's F114–F119 row and DRAFT 7's F121 and width rows, at the responder, on every
// binding: each shape gets a signed 400 at its code with NO `request`; the request_id
// is kept where it reads.
func TestPreBoundaryRefusalsCarryNoName(t *testing.T) {
	for _, ch := range threeChannels {
		p, w := authedRaw(t, ch, 0x75)
		data := func(rid string) cbor.Value {
			return cbor.NewMap(
				cbor.Entry("request_id", cbor.Text(rid)),
				cbor.Entry("uri", cbor.Text("system/protocol/connect")),
				cbor.Entry("operation", cbor.Text("renew")),
				cbor.Entry("params", EmptyParams().ToCbor()))
		}
		hashOf := func(d cbor.Value) []byte { return mustEntity("system/protocol/execute", d).Hash }
		root := func(rid string) cbor.Value { d := data(rid); return ent("system/protocol/execute", d, hashOf(d)) }
		sig := mustEntity("test/a", cbor.NewMap(cbor.Entry("n", cbor.Uint(2))))
		withH := func(rid string, h []byte) cbor.Value { return ent("system/protocol/execute", data(rid), h) }
		env := func(pairs ...cbor.Pair) cbor.Value { return cbor.NewMap(pairs...) }
		inc := func(k []byte, v cbor.Value) cbor.Pair {
			return cbor.Pair{Key: cbor.Text("included"), Val: cbor.NewMap(cbor.Pair{Key: cbor.Bytes(k), Val: v})}
		}
		sigC := ent(sig.Type, sig.Data, sig.Hash)
		extra := func(m cbor.Value) cbor.Value {
			return cbor.NewMap(append(append([]cbor.Pair(nil), m.Map...), cbor.Entry("zz", cbor.Uint(1)))...)
		}
		zeros := func(n int) []byte { return make([]byte, n) }
		for _, row := range []struct {
			what string
			rid  string
			v    cbor.Value
			code string
		}{
			{"F121 ①, an extra key in the envelope map", "w1", env(cbor.Entry("root", root("w1")), inc(sig.Hash, sigC), cbor.Entry("zz", cbor.Uint(1))), "invalid_request"},
			{"F121 ②, an extra key in the root's map", "w2", env(cbor.Entry("root", extra(root("w2")))), "invalid_request"},
			{"F121 ③, an extra key in an included entity's map", "w3", env(cbor.Entry("root", root("w3")), inc(sig.Hash, extra(sigC))), "invalid_request"},
			{"F121 ④, included: {}", "w4", env(cbor.Entry("root", root("w4")), cbor.Entry("included", cbor.NewMap())), "invalid_request"},
			{"included not a map", "w5", env(cbor.Entry("root", root("w5")), cbor.Entry("included", cbor.Uint(0))), "invalid_request"},
			{"F119, a root with no content_hash (renew, which would run)", "f119", env(cbor.Entry("root", cbor.NewMap(cbor.Entry("type", cbor.Text("system/protocol/execute")), cbor.Entry("data", data("f119"))))), "invalid_request"},
			{"no type", "nt", env(cbor.Entry("root", cbor.NewMap(cbor.Entry("data", data("nt")), cbor.Entry("content_hash", cbor.Bytes(hashOf(data("nt"))))))), "invalid_request"},
			{"a type that is not text", "tt", env(cbor.Entry("root", cbor.NewMap(cbor.Entry("type", cbor.Uint(7)), cbor.Entry("data", data("tt")), cbor.Entry("content_hash", cbor.Bytes(hashOf(data("tt"))))))), "invalid_request"},
			{"the width rule: 0x02 at 33 bytes", "l1", env(cbor.Entry("root", withH("l1", append([]byte{0x02}, zeros(32)...)))), "unsupported_content_hash_format"},
			{"the width rule: 0x02 at 65 bytes", "l2", env(cbor.Entry("root", withH("l2", append([]byte{0x02}, zeros(64)...)))), "unsupported_content_hash_format"},
			{"the width rule: the format byte alone", "l3", env(cbor.Entry("root", withH("l3", []byte{0x00}))), "invalid_request"},
			{"the width rule: 0x00 at 32 bytes", "l4", env(cbor.Entry("root", withH("l4", append([]byte{0x00}, zeros(31)...)))), "invalid_request"},
			{"reserved 0x7f", "l5", env(cbor.Entry("root", withH("l5", append([]byte{0x7f}, zeros(32)...)))), "unsupported_content_hash_format"},
			{"an included key under a format we do not run", "l6", env(cbor.Entry("root", root("l6")), inc(append([]byte{0x7f}, zeros(32)...), sigC)), "unsupported_content_hash_format"},
			{"a root failing its hash", "h1", env(cbor.Entry("root", withH("h1", append([]byte{0x00}, bytes.Repeat([]byte{0xab}, 32)...)))), "hash_mismatch"},
			{"a mis-keyed included entry", "h2", env(cbor.Entry("root", root("h2")), inc(append([]byte{0x00}, bytes.Repeat([]byte{0xcd}, 32)...), sigC)), "hash_mismatch"},
		} {
			f, err := cbor.Encode(row.v)
			if err != nil {
				t.Fatalf("%s: %v", row.what, err)
			}
			_, _ = w.Write(append(lenPrefix(f), f...))
			st, code, rid, req := signedAnswer(t, ch, p, w)
			if st != 400 || code != row.code || req != nil || rid != row.rid {
				t.Errorf("%s, %s: %d %s request_id=%q request=%x; want 400 %s, %q, no request", ch, row.what, st, code, rid, req, row.code, row.rid)
			}
		}
		// Non-canonical, at the byte level: a tag in data, and data's keys out of order.
		good, _ := cbor.Encode(env(cbor.Entry("root", root("nc"))))
		for _, raw := range []struct{ what, from, to string }{
			{"a tag in data", "6572656e6577", "d8186572656e6577"}, // "renew" → tag 24 over it
		} {
			f := bytes.Replace(good, mustHex(raw.from), mustHex(raw.to), 1)
			if bytes.Equal(f, good) {
				t.Fatalf("%s: the substitution did not apply", raw.what)
			}
			_, _ = w.Write(append(lenPrefix(f), f...))
			st, code, _, req := signedAnswer(t, ch, p, w)
			if st != 400 || code != "non_canonical_ecf" || req != nil {
				t.Errorf("%s, %s: %d %s request=%x; want 400 non_canonical_ecf, no request", ch, raw.what, st, code, req)
			}
		}
		_ = w.Close()
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// An EXECUTE whose operation is an integer passes the boundary — every hash binds — so
// its signed 400 names the envelope (§9: "a signed refusal naming the envelope").
func TestBoundaryPassedRefusalNamesTheEnvelope(t *testing.T) {
	for _, ch := range threeChannels {
		p, w := authedRaw(t, ch, 0x79)
		bad := mustEntity("system/protocol/execute", cbor.NewMap(
			cbor.Entry("request_id", cbor.Text("ur-1")),
			cbor.Entry("uri", cbor.Text("/"+p.LocalPeer()+"/system/tree")),
			cbor.Entry("operation", cbor.Uint(5))))
		e := NewEnvelope(bad, mustEntity("test/a", cbor.NewMap()))
		f := frameOf(t, e)
		_, _ = w.Write(append(lenPrefix(f), f...))
		st, _, rid, req := signedAnswer(t, ch, p, w)
		if st != 400 || rid != "ur-1" || !bytes.Equal(req, e.Name()) {
			t.Errorf("%s: %d %q request=%x, want 400 ur-1 naming the envelope %x", ch, st, rid, req, e.Name())
		}
		if bytes.Equal(req, bad.Hash) {
			t.Errorf("%s: names the root's hash (DRAFT 3–5)", ch)
		}
		_ = w.Close()
	}
}

// F120's broken copy, at the responder: a copy of R with the author's signature altered
// is refused 401 named as the COPY's envelope — never as R — and R's own answer names R.
func TestBrokenCopyIsNamedAsTheCopy(t *testing.T) {
	for _, ch := range threeChannels {
		f := newRDOn(t, ch)
		o := ExecOptions{Resource: ResourceTarget("system/handler/system/tree"), HasResource: true}
		r := f.cc.BuildExecute(f.me, "/"+f.p.LocalPeer()+"/system/tree", "get", EmptyParams(), o)
		cp := Envelope{Root: r.Root, Included: Included{}}
		for k, e := range r.Included {
			if e.Type == "system/signature" {
				if tg, _ := e.Bytes("target"); bytes.Equal(tg, r.Root.Hash) {
					sb, _ := e.Bytes("signature")
					sb = append([]byte(nil), sb...)
					sb[0] ^= 0x01
					e = mustEntity("system/signature", cbor.NewMap(
						cbor.Entry("target", mustField(e.Data, "target")), cbor.Entry("signer", mustField(e.Data, "signer")),
						cbor.Entry("algorithm", cbor.Text("ed25519")), cbor.Entry("signature", cbor.Bytes(sb))))
					cp.Included.Add(e)
					continue
				}
			}
			cp.Included[k] = e
		}
		if bytes.Equal(cp.Name(), r.Name()) {
			t.Fatalf("%s: the copy and R share a name; the row tests nothing", ch)
		}
		resp, ok := f.cc.Send(cp)
		req, _ := resp.Root.Bytes("request")
		if !ok || ResponseStatus(resp) != 401 || !bytes.Equal(req, cp.Name()) {
			t.Errorf("%s: the copy: ok=%v %d request=%x, want 401 naming the copy", ch, ok, ResponseStatus(resp), req)
		}
		resp, ok = f.cc.Send(r)
		req, _ = resp.Root.Bytes("request")
		if !ok || ResponseStatus(resp) != 200 || !bytes.Equal(req, r.Name()) {
			t.Errorf("%s: R: ok=%v %d, want 200 naming R", ch, ok, ResponseStatus(resp))
		}
		f.done()
	}
}
