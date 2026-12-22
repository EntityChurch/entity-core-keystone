package org.entitycore.protocol.crypto;

import java.math.BigInteger;

import org.entitycore.protocol.crypto.PeerId.Curve;

/**
 * Strict EdDSA verification, ENTITY-CORE-PROTOCOL §7.3 *Verification* {@code [MUST]}.
 *
 * <p>The refusal set is exact — <em>"a verifier that refuses more or fewer is
 * non-conformant"</em> — so this class decides it itself and never trusts a library's
 * leniency:
 * <ol>
 *   <li>{@code S ≥ L};</li>
 *   <li>an encoding of {@code A} or {@code R} that is not canonical ({@code y ≥ p}; {@code x = 0}
 *       with the sign bit set; for Ed448 a last octet with any of its low seven bits set) or that
 *       decodes to no point on the curve;</li>
 *   <li>{@code A} or {@code R} of small order ({@code [8]P} = identity for Ed25519,
 *       {@code [4]P} = identity for Ed448);</li>
 *   <li>the cofactorless equation {@code [S]B = R + [k]A} not holding.</li>
 * </ol>
 * Items 1–3 are computed here with plain field arithmetic. Item 4 is handed to the JDK's
 * {@code Signature} only for inputs that already passed 1–3, and the JDK's check is the
 * cofactorless one (A-JAVA-017). A mixed-order point is NOT refused for its order: no subgroup
 * test is made anywhere.
 */
public final class EdStrict {
    private EdStrict() { }

    /** The first refusal that applies, or {@link #ACCEPT}. Named as the strict corpora name them. */
    public static final String ACCEPT = "accept";

    private static final BigInteger P25519 = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger L25519 = BigInteger.TWO.pow(252)
            .add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger D25519 = BigInteger.valueOf(-121665)
            .multiply(BigInteger.valueOf(121666).modInverse(P25519)).mod(P25519);
    private static final BigInteger SQRT_M1 = BigInteger.TWO.modPow(
            P25519.subtract(BigInteger.ONE).shiftRight(2), P25519);

    private static final BigInteger P448 = BigInteger.TWO.pow(448)
            .subtract(BigInteger.TWO.pow(224)).subtract(BigInteger.ONE);
    private static final BigInteger L448 = BigInteger.TWO.pow(446).subtract(new BigInteger(
            "13818066809895115352007386748515426880336692474882178609894547503885"));
    private static final BigInteger D448 = BigInteger.valueOf(-39081).mod(P448);

    /** Verify {@code signature} over {@code message} under {@code publicKey}, strictly. */
    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature, Curve curve) {
        return ACCEPT.equals(judge(publicKey, message, signature, curve));
    }

    /** The verdict with the first failing check's name (diagnostic; the set is unordered). */
    public static String judge(byte[] publicKey, byte[] message, byte[] signature, Curve curve) {
        int n = (curve == Curve.ED25519) ? 32 : 57;
        if (publicKey == null || signature == null || message == null
                || publicKey.length != n || signature.length != 2 * n) {
            return "length";
        }
        byte[] rEnc = java.util.Arrays.copyOfRange(signature, 0, n);
        byte[] sEnc = java.util.Arrays.copyOfRange(signature, n, 2 * n);
        BigInteger s = le(sEnc);
        if (s.compareTo(curve == Curve.ED25519 ? L25519 : L448) >= 0) {
            return "S_ge_L";
        }
        BigInteger[] a = decode(publicKey, curve);
        if (a == null) {
            return "noncanonical_A";
        }
        BigInteger[] r = decode(rEnc, curve);
        if (r == null) {
            return "noncanonical_R";
        }
        if (smallOrder(a, curve)) {
            return "small_order_A";
        }
        if (smallOrder(r, curve)) {
            return "small_order_R";
        }
        try {
            return Ed.verify(publicKey, message, signature, curve) ? ACCEPT : "equation";
        } catch (EntityCryptoException e) {
            return "equation";
        }
    }

    // ── point decoding (RFC 8032 §5.1.3 / §5.2.3, with the §7.3 canonicality refusals) ──

    /** {x, y}, or null when the encoding is not canonical or names no curve point. */
    static BigInteger[] decode(byte[] enc, Curve curve) {
        int n = enc.length;
        byte[] yb = enc.clone();
        boolean sign;
        BigInteger p;
        if (curve == Curve.ED25519) {
            sign = (yb[n - 1] & 0x80) != 0;
            yb[n - 1] &= 0x7f;
            p = P25519;
        } else {
            if ((yb[n - 1] & 0x7f) != 0) {
                return null;                   // Ed448: low seven bits of the last octet set
            }
            sign = (yb[n - 1] & 0x80) != 0;
            yb[n - 1] = 0;
            p = P448;
        }
        BigInteger y = le(yb);
        if (y.compareTo(p) >= 0) {
            return null;                       // y not below p
        }
        BigInteger yy = y.multiply(y).mod(p);
        BigInteger x;
        if (curve == Curve.ED25519) {
            BigInteger u = yy.subtract(BigInteger.ONE).mod(p);
            BigInteger v = D25519.multiply(yy).add(BigInteger.ONE).mod(p);
            BigInteger xx = u.multiply(v.modInverse(p)).mod(p);
            x = xx.modPow(p.add(BigInteger.valueOf(3)).shiftRight(3), p);
            if (!x.multiply(x).mod(p).equals(xx)) {
                x = x.multiply(SQRT_M1).mod(p);
                if (!x.multiply(x).mod(p).equals(xx)) {
                    return null;               // no square root: not on the curve
                }
            }
        } else {
            BigInteger u = yy.subtract(BigInteger.ONE).mod(p);
            BigInteger v = D448.multiply(yy).subtract(BigInteger.ONE).mod(p);
            if (v.signum() == 0) {
                return null;
            }
            BigInteger xx = u.multiply(v.modInverse(p)).mod(p);
            x = xx.modPow(p.add(BigInteger.ONE).shiftRight(2), p);
            if (!x.multiply(x).mod(p).equals(xx)) {
                return null;
            }
        }
        if (x.signum() == 0 && sign) {
            return null;                       // x = 0 with the sign bit set
        }
        if (x.testBit(0) != sign) {
            x = p.subtract(x);
        }
        return new BigInteger[] {x, y};
    }

    // ── small order: [8]P (Ed25519) / [4]P (Ed448) is the identity ──────────────────

    static boolean smallOrder(BigInteger[] pt, Curve curve) {
        int doublings = (curve == Curve.ED25519) ? 3 : 2;
        BigInteger[] q = pt;
        for (int i = 0; i < doublings; i++) {
            q = add(q, q, curve);
        }
        return q[0].signum() == 0 && q[1].equals(BigInteger.ONE);
    }

    /** Affine twisted-Edwards addition: Ed25519 a = −1, Ed448 a = 1 (complete formulas). */
    private static BigInteger[] add(BigInteger[] p1, BigInteger[] p2, Curve curve) {
        BigInteger p = (curve == Curve.ED25519) ? P25519 : P448;
        BigInteger d = (curve == Curve.ED25519) ? D25519 : D448;
        BigInteger x1 = p1[0], y1 = p1[1], x2 = p2[0], y2 = p2[1];
        BigInteger t = d.multiply(x1).multiply(x2).multiply(y1).multiply(y2).mod(p);
        BigInteger x3 = x1.multiply(y2).add(y1.multiply(x2)).mod(p)
                .multiply(BigInteger.ONE.add(t).mod(p).modInverse(p)).mod(p);
        BigInteger yNum = (curve == Curve.ED25519)
                ? y1.multiply(y2).add(x1.multiply(x2))           // a = -1
                : y1.multiply(y2).subtract(x1.multiply(x2));     // a = 1
        BigInteger y3 = yNum.mod(p).multiply(BigInteger.ONE.subtract(t).mod(p).modInverse(p)).mod(p);
        return new BigInteger[] {x3, y3};
    }

    private static BigInteger le(byte[] b) {
        byte[] be = new byte[b.length];
        for (int i = 0; i < b.length; i++) {
            be[i] = b[b.length - 1 - i];
        }
        return new BigInteger(1, be);
    }
}
