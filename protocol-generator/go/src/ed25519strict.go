package entitycore

// ed25519strict.go — §7.3 strict verification, as post-0.8.3.30 proposal C DRAFT 5
// item 7 rules it (PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-
// INVARIANT-POINTER-IS-WHERE-YOU-LOOK, entity-core-protocol, read 2026-10-25):
//
//	"Ed25519 verification is RFC 8032 §5.1.7 with exactly these refusals, at every
//	 verification of a signature this protocol defines: S ≥ L; an encoding of the public
//	 key A or of R that is not canonical (its y is not below p, or x = 0 with the sign bit
//	 set); A or R of small order ([8]P is the identity); and a signature for which the
//	 cofactorless equation [S]B = R + [k]A does not hold. … the set is exact: a verifier
//	 that refuses more or fewer is non-conformant."
//
// WHY THE PRE-CHECKS ARE EXPLICIT (measured against crypto/ed25519, Go 1.25, per vector of
// protocol-generator/shared/test-vectors/ed25519-strict, see TestCStrictVectors):
//   - S ≥ L: crypto/ed25519 refuses it (Scalar.SetCanonicalBytes). Checked here anyway so
//     the rule does not rest on a library internal.
//   - non-canonical A: crypto/ed25519 ACCEPTS it (edwards25519.Point.SetBytes "accepts all
//     non-canonical encodings of valid points"), so it is refused here.
//   - non-canonical R: crypto/ed25519 compares the canonical encoding of [S]B − [k]A with
//     R's bytes, so a non-canonical R can never match; checked here anyway.
//   - small-order A or R: crypto/ed25519 does NOT refuse them (pure cofactorless, no
//     order check) — the small_order_R, small_order_A and identity_A_and_R_S0 vectors all
//     verify under it. Refused here.
//   - mixed-order (not small-order) A or R: NOT refused here — the set does not refuse
//     them, and mixed_order_A_k_multiple_of_8 is an ACCEPT. crypto/ed25519 checks no
//     subgroup membership, so it agrees.
//
// Then the cofactorless equation is crypto/ed25519.Verify's.
//
// The arithmetic below is reference-style math/big over GF(2^255 − 19): it runs on the
// two 32-byte encodings only (decode + three doublings each), never on secret data, so
// constant time is not a concern.

import (
	"crypto/ed25519"
	"math/big"
)

var (
	edP = func() *big.Int { // 2^255 − 19
		p := new(big.Int).Lsh(big.NewInt(1), 255)
		return p.Sub(p, big.NewInt(19))
	}()
	edL = func() *big.Int { // 2^252 + 27742317777372353535851937790883648493
		l := new(big.Int).Lsh(big.NewInt(1), 252)
		v, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
		return l.Add(l, v)
	}()
	edD = func() *big.Int { // −121665 / 121666 mod p
		num := new(big.Int).Sub(edP, big.NewInt(121665))
		den := new(big.Int).ModInverse(big.NewInt(121666), edP)
		return num.Mul(num, den).Mod(num, edP)
	}()
	edSqrtM1 = func() *big.Int { // 2^((p−1)/4) mod p
		e := new(big.Int).Sub(edP, big.NewInt(1))
		e.Rsh(e, 2)
		return new(big.Int).Exp(big.NewInt(2), e, edP)
	}()
)

// leInt reads a little-endian integer.
func leInt(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

// edDecodeCanonical decodes a 32-byte point encoding under RFC 8032 §5.1.3, refusing every
// non-canonical encoding (y ≥ p; x = 0 with the sign bit set) and every non-point.
func edDecodeCanonical(enc []byte) (x, y *big.Int, ok bool) {
	if len(enc) != 32 {
		return nil, nil, false
	}
	b := append([]byte{}, enc...)
	sign := b[31] >> 7
	b[31] &= 0x7f
	y = leInt(b)
	if y.Cmp(edP) >= 0 {
		return nil, nil, false // non-canonical y
	}
	p := edP
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, p)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, p)
	v := new(big.Int).Mul(edD, y2)
	v.Add(v, big.NewInt(1)).Mod(v, p)
	// x = (u/v)^((p+3)/8)
	vinv := new(big.Int).ModInverse(v, p)
	if vinv == nil {
		return nil, nil, false
	}
	x2 := new(big.Int).Mul(u, vinv)
	x2.Mod(x2, p)
	e := new(big.Int).Add(p, big.NewInt(3))
	e.Rsh(e, 3)
	x = new(big.Int).Exp(x2, e, p)
	chk := new(big.Int).Mul(x, x)
	chk.Mod(chk, p)
	if chk.Cmp(x2) != 0 {
		x.Mul(x, edSqrtM1).Mod(x, p)
		chk.Mul(x, x).Mod(chk, p)
		if chk.Cmp(x2) != 0 {
			return nil, nil, false // not on the curve
		}
	}
	if x.Sign() == 0 {
		if sign == 1 {
			return nil, nil, false // x = 0 with the sign bit set
		}
		return x, y, true
	}
	if uint8(x.Bit(0)) != sign {
		x.Sub(p, x)
	}
	return x, y, true
}

// edAdd is the complete twisted-Edwards addition law for a = −1 (d is a non-square, so
// the denominators never vanish).
func edAdd(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	p := edP
	x1y2 := new(big.Int).Mul(x1, y2)
	y1x2 := new(big.Int).Mul(y1, x2)
	y1y2 := new(big.Int).Mul(y1, y2)
	x1x2 := new(big.Int).Mul(x1, x2)
	t := new(big.Int).Mul(x1x2, y1y2)
	t.Mul(t, edD).Mod(t, p)
	dx := new(big.Int).Add(big.NewInt(1), t)
	dy := new(big.Int).Sub(big.NewInt(1), t)
	dx.Mod(dx, p)
	dy.Mod(dy, p)
	x3 := new(big.Int).Add(x1y2, y1x2)
	x3.Mul(x3, new(big.Int).ModInverse(dx, p)).Mod(x3, p)
	y3 := new(big.Int).Add(y1y2, x1x2)
	y3.Mul(y3, new(big.Int).ModInverse(dy, p)).Mod(y3, p)
	return x3, y3
}

// edSmallOrder reports whether [8]P is the identity (0, 1).
func edSmallOrder(x, y *big.Int) bool {
	for i := 0; i < 3; i++ {
		x, y = edAdd(x, y, x, y)
	}
	return x.Sign() == 0 && y.Cmp(big.NewInt(1)) == 0
}

// edPointAdmissible: a canonical encoding of a point that is not of small order.
func edPointAdmissible(enc []byte) bool {
	x, y, ok := edDecodeCanonical(enc)
	return ok && !edSmallOrder(x, y)
}

// VerifyEd25519Strict is §7.3's strict Ed25519 verification with the exact refusal set
// (C DRAFT 5 item 7): S ≥ L, non-canonical A or R, small-order A or R, and the
// cofactorless equation. It accepts everything else. It is the ONE Ed25519 verification
// in this module and the peer built on it.
func VerifyEd25519Strict(pub, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	if leInt(sig[32:]).Cmp(edL) >= 0 {
		return false // S ≥ L
	}
	if !edPointAdmissible(pub) || !edPointAdmissible(sig[:32]) {
		return false // non-canonical or small-order A or R
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig) // the cofactorless equation
}
