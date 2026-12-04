package peer

// R-k and R-l of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — both conformant on go by
// source read, so these are REGRESSION PINS: they exist so neither can rot.
//
// R-k (CONFORMANCE-MATRIX fn ¹⁴(e), §4.7 0.8.2.29, ENTITY-CBOR-ENCODING §6.3): a
// CBOR tag anywhere in any entity's data, at any depth, tag 55799 included, is
// 400 non_canonical_ecf.
// R-l (fn ¹⁴(f), §6.5 0.8.2.30): 501 is reachable only AFTER check_permission —
// "a confidentiality property and not a preference".

import (
	"bytes"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// splice replaces exactly one occurrence of `find` in b with `repl`.
func splice(t *testing.T, b, find, repl []byte) []byte {
	t.Helper()
	if n := bytes.Count(b, find); n != 1 {
		t.Fatalf("splice: marker occurs %d times, want 1", n)
	}
	return bytes.Replace(b, find, repl, 1)
}

func frameOf(t *testing.T, env Envelope) []byte {
	t.Helper()
	b, err := FrameOfEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func refusedAsTag(t *testing.T, frame []byte, what string) {
	t.Helper()
	_, err := EnvelopeOfFrame(frame) // FrameOfEnvelope is the bare CBOR payload
	if err == nil {
		t.Fatalf("%s: a tagged frame was ADMITTED", what)
	}
	if st, code := preAdmissionRefusal(err); st != 400 || code != "non_canonical_ecf" {
		t.Fatalf("%s: refused as %d %q, want 400 non_canonical_ecf", what, st, code)
	}
}

// (1) tag 0 nested three deep inside an INCLUDED entity's data.
// PLANT: check tags at depth 0 only (in internal/cbor's decodeItem).
func TestRkTagThreeDeepInIncludedIsRefused(t *testing.T) {
	marker := "R-K-DEEP-MARKER"
	inner := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("a", cbor.NewMap(
		cbor.Entry("b", cbor.NewMap(cbor.Entry("c", cbor.Text(marker))))))))
	root := MakeExecute("rk1", "system/tree", "get", mustEntity("primitive/any", emptyMap()))
	frame := frameOf(t, NewEnvelope(root, inner))
	enc, _ := cbor.Encode(cbor.Text(marker))
	refusedAsTag(t, splice(t, frame, enc, append([]byte{0xc0}, enc...)), "tag 0 three deep in included")
}

// (2) tag 55799 (self-describe) wrapping a ROOT data map.
// PLANT: treat 55799 as transparent.
func TestRkSelfDescribeTagIsAMember(t *testing.T) {
	data := cbor.NewMap(cbor.Entry("r-k-55799", cbor.Uint(1)))
	root := mustEntity("primitive/any", data)
	frame := frameOf(t, NewEnvelope(root))
	enc, _ := cbor.Encode(data)
	refusedAsTag(t, splice(t, frame, enc, append([]byte{0xd9, 0xd9, 0xf7}, enc...)), "tag 55799 wrapping data")
}

// Antecedent: the same frames UNTAGGED decode (the splice is what refuses).
func TestRkUntaggedFramesDecode(t *testing.T) {
	root := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("r-k-55799", cbor.Uint(1))))
	frame := frameOf(t, NewEnvelope(root))
	if _, err := EnvelopeOfFrame(frame); err != nil {
		t.Fatalf("antecedent: the untagged frame did not decode: %v", err)
	}
}

// R-l: an operation the handler does not implement, outside the caller's grant,
// is 403 — never 501, which would disclose what the handler implements.
// PLANT: test operation existence before check_permission.
func TestRlUnimplementedOpOutsideGrantIs403(t *testing.T) {
	f := newRD(t) // default seed policy: the discovery floor covers tree get only
	defer f.done()
	if s, c := f.do("system/tree", "frobnicate"); s != 403 {
		t.Fatalf("unimplemented op outside the caller's grant answered %d %q — 501 must follow check_permission", s, c)
	}
}

// Antecedent: the same op INSIDE the grant reaches the handler and is 501.
func TestRlUnimplementedOpInsideGrantIs501(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	if s, c := f.do("system/tree", "frobnicate"); s != 501 || c != "unsupported_operation" {
		t.Fatalf("unimplemented op inside the grant answered %d %q, want 501 unsupported_operation", s, c)
	}
}
