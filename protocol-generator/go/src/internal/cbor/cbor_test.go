package cbor

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

// TestBeyondCorpusIntRange covers the [2^63, 2^64-1] uint band and the full
// nint band [-2^64, -1] that the corpus int.* vectors do NOT reach (they top
// out at i64::MAX / -256). This is the A-GO-003 watch-item and the codec-review
// heuristic blind spot (a signed-int decode would silently overflow here).
func TestBeyondCorpusIntRange(t *testing.T) {
	cases := []struct {
		name string
		v    Value
		want []byte
	}{
		{"uint 2^63", Uint(1 << 63), []byte{0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0}},
		{"uint 2^64-1", Uint(math.MaxUint64), []byte{0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
		// nint magnitude n, value = -1-n. n=2^63 => value -(2^63)-1.
		{"nint n=2^63", Value{Kind: KindNint, Nint: 1 << 63}, []byte{0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0}},
		// n=2^64-1 => value -2^64 (the extreme nint).
		{"nint n=2^64-1", Value{Kind: KindNint, Nint: math.MaxUint64}, []byte{0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Encode(c.v)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, c.want) {
				t.Fatalf("encode: got %x want %x", got, c.want)
			}
			// Round-trip: decode must recover the same Value.
			back, err := Decode(got)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if back.Kind != c.v.Kind || back.Uint != c.v.Uint || back.Nint != c.v.Nint {
				t.Fatalf("round-trip mismatch: got %+v want %+v", back, c.v)
			}
		})
	}
}

// TestEmptyMapIsA0 pins the N3 invariant: the empty CBOR map is the single byte
// 0xA0.
func TestEmptyMapIsA0(t *testing.T) {
	got, err := Encode(NewMap())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0xa0}) {
		t.Fatalf("empty map: got %x want a0", got)
	}
}

// TestRejectNonMinimalInt confirms the decoder rejects a non-minimal integer
// encoding (e.g. 0x1800 = value 0 written with a 1-byte argument) as a member of
// the non-canonical class, NAMED by the strict pass (Rule 1) — not merely caught by
// the re-encode compare behind it, which would refuse it with the same code.
func TestRejectNonMinimalInt(t *testing.T) {
	for _, b := range [][]byte{
		{0x18, 0x00},                   // uint 0 in 2 bytes
		{0x18, 0x17},                   // uint 23 in 2 bytes
		{0x19, 0x00, 0xff},             // uint 255 in 3 bytes
		{0x1a, 0x00, 0x00, 0xff, 0xff}, // uint 65535 in 5 bytes
	} {
		_, err := Decode(b)
		if err == nil {
			t.Fatalf("non-minimal %x was accepted", b)
		}
		if !errors.Is(err, ErrNonCanonical) || !errors.Is(err, errNonMinimal) {
			t.Fatalf("non-minimal %x: %v, want the non-canonical class naming Rule 1", b, err)
		}
	}
}

// TestRejectIndefinite confirms indefinite-length items are rejected (Rule 3).
func TestRejectIndefinite(t *testing.T) {
	for _, b := range [][]byte{
		{0x9f, 0xff},       // indefinite array
		{0xbf, 0xff},       // indefinite map
		{0x5f, 0x40, 0xff}, // indefinite byte string
		{0x7f, 0x60, 0xff}, // indefinite text string
	} {
		_, err := Decode(b)
		if err == nil {
			t.Fatalf("indefinite %x was accepted", b)
		}
		if !errors.Is(err, ErrNonCanonical) || !errors.Is(err, ErrIndefinite) {
			t.Fatalf("indefinite %x: %v, want the non-canonical class naming Rule 3", b, err)
		}
	}
}

// TestRejectDuplicateKeys confirms Rule 5 on both encode and decode.
func TestRejectDuplicateKeys(t *testing.T) {
	// decode: map(2) with two "a" keys.
	dup := []byte{0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02}
	if _, err := Decode(dup); !errors.Is(err, ErrDuplicateKey) || !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("decode dup keys: got %v want ErrDuplicateKey", err)
	}
	// encode: a map Value carrying two identical keys.
	m := NewMap(Entry("a", Uint(1)), Entry("a", Uint(2)))
	if _, err := Encode(m); err != ErrDuplicateKey {
		t.Fatalf("encode dup keys: got %v want ErrDuplicateKey", err)
	}
}

// TestRejectTopLevelTag confirms a bare tag is rejected (§6.3 / N2).
func TestRejectTopLevelTag(t *testing.T) {
	if _, err := Decode([]byte{0xc0, 0x60}); !errors.Is(err, ErrTagRejected) || !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("top-level tag: got %v want ErrTagRejected", err)
	}
}

// TestFloatRoundTripShortest exercises shortest-float selection across the
// f16/f32/f64 boundary and the Rule 4a specials.
func TestFloatRoundTripShortest(t *testing.T) {
	cases := []struct {
		f    float64
		want []byte
	}{
		{0.0, []byte{0xf9, 0x00, 0x00}},
		{math.Copysign(0, -1), []byte{0xf9, 0x80, 0x00}},
		{1.0, []byte{0xf9, 0x3c, 0x00}},
		{1.5, []byte{0xf9, 0x3e, 0x00}},
		{math.Inf(1), []byte{0xf9, 0x7c, 0x00}},
		{math.Inf(-1), []byte{0xf9, 0xfc, 0x00}},
		{65504.0, []byte{0xf9, 0x7b, 0xff}},                                 // max normal f16
		{65503.0, []byte{0xfa, 0x47, 0x7f, 0xdf, 0x00}},                     // f32
		{1.1, []byte{0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a}}, // f64
		{5.960464477539063e-08, []byte{0xf9, 0x00, 0x01}},                   // smallest subnormal f16
	}
	for _, c := range cases {
		got, err := Encode(Float(c.f))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, c.want) {
			t.Fatalf("float %v: got %x want %x", c.f, got, c.want)
		}
	}
	// NaN canonicalisation (compared separately — NaN != NaN).
	got, _ := Encode(Float(math.NaN()))
	if !bytes.Equal(got, []byte{0xf9, 0x7e, 0x00}) {
		t.Fatalf("NaN: got %x want f97e00", got)
	}
}

// TestMaxDepthBoundsEveryWalk — Q-7 (post-0.8.3.23 proposal P-7): MaxDepth binds
// EVERY walk of received bytes, each on its own, so no walk's recursion depth is the
// sender's choice: the well-formedness pass (Decode's first pass, and DecodeSalvage —
// the request_id salvage walk, which runs on a frame Decode already refused) and the
// strict pass (DecodeFirst). Arrays, maps and tags each count one level; a scalar
// counts none. PLANT N2 (the salvage walk unbounded) and the strict-only removal.
func TestMaxDepthBoundsEveryWalk(t *testing.T) {
	// The declared value is P-7's recommended default, pinned literally: a bound off
	// by a lot (PLANT N3) must not pass by moving the rows with it.
	if MaxDepth != 64 {
		t.Errorf("MaxDepth = %d, want the declared default 64", MaxDepth)
	}
	nest := func(head byte, n int, leaf ...byte) []byte {
		return append(bytes.Repeat([]byte{head}, n), leaf...)
	}
	// a map nest: {"": {"": … 0}}
	mapNest := func(n int) []byte {
		var b []byte
		for i := 0; i < n; i++ {
			b = append(b, 0xa1, 0x60)
		}
		return append(b, 0x00)
	}
	walks := []struct {
		name string
		f    func([]byte) error
	}{
		{"Decode", func(b []byte) error { _, err := Decode(b); return err }},
		{"DecodeSalvage", func(b []byte) error { _, err := DecodeSalvage(b); return err }},
		{"DecodeFirst", func(b []byte) error { _, _, err := DecodeFirst(b); return err }},
	}
	for _, w := range walks {
		for _, c := range []struct {
			what string
			b    []byte
			deep bool
		}{
			{"arrays ×64", nest(0x81, MaxDepth, 0x00), false},
			{"arrays ×65", nest(0x81, MaxDepth+1, 0x00), true},
			{"maps ×64", mapNest(MaxDepth), false},
			{"maps ×65", mapNest(MaxDepth + 1), true},
			{"arrays ×20000", nest(0x81, 20000, 0x00), true},
		} {
			err := w.f(c.b)
			if c.deep && !errors.Is(err, ErrTooDeep) {
				t.Errorf("%s(%s): %v, want ErrTooDeep", w.name, c.what, err)
			}
			if !c.deep && err != nil {
				t.Errorf("%s(%s): %v, want admitted", w.name, c.what, err)
			}
		}
	}
	// A tag head is a level (the two passes that read tags): 64 arrays + a tag.
	for _, w := range walks[:2] {
		if err := w.f(nest(0x81, MaxDepth, 0xc0, 0x00)); !errors.Is(err, ErrTooDeep) {
			t.Errorf("%s(arrays ×64 + tag): %v, want ErrTooDeep", w.name, err)
		}
	}
	// Decode's refusal is the framing class (400 invalid_request), never the
	// non-canonical class: the bytes are well-formed, the responder declines to walk them.
	if err := func() error { _, err := Decode(nest(0x81, MaxDepth+1, 0x00)); return err }(); errors.Is(err, ErrNonCanonical) {
		t.Errorf("Decode(arrays ×65) is in the non-canonical class: %v", err)
	}
}
