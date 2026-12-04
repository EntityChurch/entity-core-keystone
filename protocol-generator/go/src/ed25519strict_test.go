package entitycore

import (
	"math/big"
	"testing"
)

// §7.3 strict verification (proposal C DRAFT 5 item 7): the canonical-encoding refusals
// at the decoder, on points where they are NOT also small-order refusals. The shared
// corpus's noncanonical_A and noncanonical_R vectors use the identity point, which the
// small-order check refuses too, so neither pins the encoding check alone; no feasible
// signature over a large-order non-canonically encoded key exists (its discrete log is
// unknown), so this is pinned at the decoder. A point with y < 19 has a second encoding
// y + p; for every such point of large order the canonical encoding is admissible and
// the y + p one is refused.
// PLANT: drop the `y ≥ p` refusal in edDecodeCanonical.
func TestStrictNonCanonicalEncodingRefused(t *testing.T) {
	found := 0
	for y := int64(0); y < 19; y++ {
		for _, sign := range []byte{0, 1} {
			enc := make([]byte, 32)
			enc[0] = byte(y)
			enc[31] |= sign << 7
			x, yy, ok := edDecodeCanonical(enc)
			if !ok || edSmallOrder(x, yy) {
				continue
			}
			found++
			if !edPointAdmissible(enc) {
				t.Errorf("y=%d sign=%d: the canonical encoding of a large-order point refused", y, sign)
			}
			yp := new(big.Int).Add(big.NewInt(y), edP)
			be := yp.Bytes()
			nc := make([]byte, 32)
			for i := range be {
				nc[i] = be[len(be)-1-i]
			}
			nc[31] |= sign << 7
			if edPointAdmissible(nc) {
				t.Errorf("y=%d sign=%d: the y + p encoding was admitted", y, sign)
			}
		}
	}
	if found == 0 {
		t.Fatal("fixture: no large-order point with y < 19")
	}
	// x = 0 with the sign bit set: only y = 1 and y = p − 1 have x = 0.
	id := make([]byte, 32)
	id[0] = 1
	id[31] = 0x80
	if _, _, ok := edDecodeCanonical(id); ok {
		t.Error("x = 0 with the sign bit set decoded")
	}
}
