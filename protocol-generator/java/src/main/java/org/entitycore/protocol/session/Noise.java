package org.entitycore.protocol.session;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

/**
 * The cryptographic primitives of the one {@code ecs} suite,
 * {@code Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256} (ENTITY-CHANNEL-ECS §2), and Noise
 * revision 34's symmetric state over them (A-JAVA-014).
 *
 * <p>X25519, ChaCha20-Poly1305, SHA-256 and HMAC are the JDK's; ML-KEM-768 is BouncyCastle's
 * (A-JAVA-012) — {@code KeyGen_internal(d, z)} and {@code Encaps_internal(ek, m)} are called
 * directly, so a seeded run replays the session corpus byte for byte.
 */
public final class Noise {
    private Noise() { }

    public static final String SUITE = "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256";
    public static final byte[] PROLOGUE_TAG = "entity-core-session/1".getBytes(StandardCharsets.US_ASCII);
    public static final int EK_LEN = 1184;
    public static final int CT_LEN = 1088;
    public static final int M1_LEN = 32 + EK_LEN;
    public static final int M2_LEN = 32 + CT_LEN + 16 + 16;

    private static final SecureRandom RNG = new SecureRandom();

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    // ── X25519 (JDK XDH) ─────────────────────────────────────────────────────────────

    private static final BigInteger P25519 = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));

    /** {@code X25519(k, u)}; null when the output is all-zero (ECS §2: abort). */
    public static byte[] x25519(byte[] scalar, byte[] u) {
        try {
            KeyFactory kf = KeyFactory.getInstance("XDH");
            PrivateKey priv = kf.generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, scalar.clone()));
            byte[] ub = u.clone();
            ub[31] &= 0x7f;                                     // RFC 7748: mask the top bit
            BigInteger uv = le(ub).mod(P25519);
            PublicKey pub = kf.generatePublic(new XECPublicKeySpec(NamedParameterSpec.X25519, uv));
            KeyAgreement ka = KeyAgreement.getInstance("XDH");
            ka.init(priv);
            ka.doPhase(pub, true);
            byte[] out = ka.generateSecret();
            boolean zero = true;
            for (byte b : out) {
                if (b != 0) {
                    zero = false;
                    break;
                }
            }
            return zero ? null : out;
        } catch (GeneralSecurityException | RuntimeException e) {
            return null;                                        // the JDK refuses a small-order result
        }
    }

    private static final byte[] BASE9 = new byte[32];
    static {
        BASE9[0] = 9;
    }

    public static byte[] x25519Public(byte[] scalar) {
        return x25519(scalar, BASE9);
    }

    private static BigInteger le(byte[] b) {
        byte[] be = new byte[b.length];
        for (int i = 0; i < b.length; i++) {
            be[i] = b[b.length - 1 - i];
        }
        return new BigInteger(1, be);
    }

    // ── ML-KEM-768 (BouncyCastle, FIPS 203) ──────────────────────────────────────────

    /** An ML-KEM-768 key pair: the encapsulation key {@code ek} and the private parameters. */
    public record KemPair(byte[] ek, MLKEMPrivateKeyParameters priv) { }

    /** {@code ML-KEM.KeyGen_internal(d, z)} from the 64-byte seed {@code d ‖ z}. */
    public static KemPair kemKeyGen(byte[] dz) {
        MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();
        g.init(new MLKEMKeyGenerationParameters(RNG, MLKEMParameters.ml_kem_768));
        AsymmetricCipherKeyPair kp = g.internalGenerateKeyPair(
                Arrays.copyOfRange(dz, 0, 32), Arrays.copyOfRange(dz, 32, 64));
        MLKEMPublicKeyParameters pub = (MLKEMPublicKeyParameters) kp.getPublic();
        return new KemPair(pub.getEncoded(), (MLKEMPrivateKeyParameters) kp.getPrivate());
    }

    /**
     * FIPS 203 §7.2's encapsulation-key check, made here (ECS §2): {@code ek} is 1,184 bytes and
     * every 12-bit coefficient of {@code ek[0:1152]} is below q = 3329, i.e. {@code
     * ByteEncode12(ByteDecode12(ek[0:1152])) = ek[0:1152]}.
     */
    public static boolean ekCheck(byte[] ek) {
        if (ek == null || ek.length != EK_LEN) {
            return false;
        }
        for (int i = 0; i < 1152; i += 3) {
            int b0 = ek[i] & 0xff;
            int b1 = ek[i + 1] & 0xff;
            int b2 = ek[i + 2] & 0xff;
            int d1 = b0 | ((b1 & 0x0f) << 8);
            int d2 = (b1 >> 4) | (b2 << 4);
            if (d1 >= 3329 || d2 >= 3329) {
                return false;
            }
        }
        return true;
    }

    /** {@code ML-KEM.Encaps_internal(ek, m)} → {ss, ct}. */
    public static byte[][] kemEncaps(byte[] ek, byte[] m) {
        MLKEMGenerator gen = new MLKEMGenerator(RNG);
        SecretWithEncapsulation swe = gen.internalGenerateEncapsulated(
                new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, ek), m);
        return new byte[][] {swe.getSecret(), swe.getEncapsulation()};
    }

    public static byte[] kemDecaps(MLKEMPrivateKeyParameters priv, byte[] ct) {
        return new MLKEMExtractor(priv).extractSecret(ct);
    }

    // ── SHA-256 / HMAC / HKDF (Noise §4.3) ────────────────────────────────────────────

    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) {
                md.update(p);
            }
            return md.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] hmac(byte[] key, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] p : parts) {
                mac.update(p);
            }
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Noise {@code HKDF(chaining_key, ikm, 2)}. */
    static byte[][] hkdf2(byte[] ck, byte[] ikm) {
        byte[] temp = hmac(ck, ikm);
        byte[] o1 = hmac(temp, new byte[] {0x01});
        byte[] o2 = hmac(temp, o1, new byte[] {0x02});
        return new byte[][] {o1, o2};
    }

    // ── ChaCha20-Poly1305 (Noise §5.1 ChaChaPoly; A-JAVA-013 nonce form) ────────────────

    /** 32 bits of zeros, then the 64-bit count little-endian. */
    static byte[] nonce(long n) {
        byte[] iv = new byte[12];
        for (int i = 0; i < 8; i++) {
            iv[4 + i] = (byte) (n >>> (8 * i));
        }
        return iv;
    }

    public static byte[] seal(byte[] key, long n, byte[] ad, byte[] plaintext) {
        try {
            Cipher c = Cipher.getInstance("ChaCha20-Poly1305");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce(n)));
            if (ad.length > 0) {
                c.updateAAD(ad);
            }
            return c.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Null when the tag does not verify. */
    public static byte[] open(byte[] key, long n, byte[] ad, byte[] ciphertext) {
        try {
            Cipher c = Cipher.getInstance("ChaCha20-Poly1305");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce(n)));
            if (ad.length > 0) {
                c.updateAAD(ad);
            }
            return c.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    // ── Noise rev 34 SymmetricState ──────────────────────────────────────────────────

    /** {@code SymmetricState} (Noise §5.2) with a single {@code CipherState}. */
    static final class Symmetric {
        byte[] ck;
        byte[] h;
        byte[] k;              // null until the first MixKey
        long n;

        Symmetric(String protocolName) {
            byte[] name = protocolName.getBytes(StandardCharsets.US_ASCII);
            if (name.length <= 32) {
                h = Arrays.copyOf(name, 32);
            } else {
                h = sha256(name);
            }
            ck = h.clone();
        }

        void mixHash(byte[] data) {
            h = sha256(h, data);
        }

        void mixKey(byte[] ikm) {
            byte[][] o = hkdf2(ck, ikm);
            ck = o[0];
            k = o[1];
            n = 0;
        }

        byte[] encryptAndHash(byte[] plaintext) {
            byte[] out = (k == null) ? plaintext.clone() : seal(k, n++, h, plaintext);
            mixHash(out);
            return out;
        }

        /** Null on a tag failure. */
        byte[] decryptAndHash(byte[] ciphertext) {
            byte[] out;
            if (k == null) {
                out = ciphertext.clone();
            } else {
                out = open(k, n, h, ciphertext);
                if (out == null) {
                    return null;
                }
                n++;
            }
            mixHash(ciphertext);
            return out;
        }

        /** {@code Split()}: (initiator→responder, responder→initiator). */
        byte[][] split() {
            return hkdf2(ck, new byte[0]);
        }
    }
}
