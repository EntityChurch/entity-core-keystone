package org.entitycore.protocol.peer;

import java.util.Map;

import org.entitycore.protocol.codec.Base58;
import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.crypto.PeerId.Curve;

/**
 * §1.5's tables and §7.4's functions, as data: the {@code key_type} seed table (status), the
 * canonical-form table (declared {@code hash_type} and public-key size), the string surface, and
 * {@code decode_peer_id} / {@code is_canonical_peer_id} / {@code in_declared_form} /
 * {@code has_declared_form} / {@code derive_peer_id} / {@code peer_id_of}.
 *
 * <p><b>Two different questions, kept apart (§5.2):</b> whether a value IS a peer-id is a function
 * of §1.5's tables only — never of which algorithms this peer implements — while whether this peer
 * VERIFIES a key type is {@link #verifies}. A declared-form {@code 0xFE} id is a peer-id here even
 * though this peer cannot verify anything under it.
 */
public final class PeerIds {
    private PeerIds() { }

    /** A row of §1.5's canonical-form table: the canonical {@code hash_type} and the pubkey size. */
    record Form(int hashType, int pubkeySize) { }

    /** §1.5 canonical-form table — allocated codes and the reserved ones whose form is fixed in advance. */
    private static final Map<Long, Form> FORMS = Map.ofEntries(
            Map.entry(0x01L, new Form(0x00, 32)),     // Ed25519
            Map.entry(0x02L, new Form(0x01, 57)),     // Ed448
            Map.entry(0x03L, new Form(0x01, 1952)),   // ML-DSA-65
            Map.entry(0x04L, new Form(0x00, 32)),     // SLH-DSA-SHA2-128s
            Map.entry(0x05L, new Form(0x01, 1312)),   // ML-DSA-44
            Map.entry(0x06L, new Form(0x01, 2592)),   // ML-DSA-87
            Map.entry(0x07L, new Form(0x01, 897)),    // FALCON-512
            Map.entry(0x08L, new Form(0x01, 48)),     // SLH-DSA-SHA2-192s
            Map.entry(0x09L, new Form(0x00, 33)),     // secp256k1
            Map.entry(0x0AL, new Form(0x00, 33)),     // P-256
            Map.entry(0xFEL, new Form(0x01, 64)));    // experimental-test

    /** §1.5's string surface: {@code system/peer.data.key_type} ↔ code. */
    private static final Map<String, Long> CODES = Map.ofEntries(
            Map.entry("ed25519", 0x01L), Map.entry("ed448", 0x02L), Map.entry("ml-dsa-65", 0x03L),
            Map.entry("slh-dsa-sha2-128s", 0x04L), Map.entry("ml-dsa-44", 0x05L),
            Map.entry("ml-dsa-87", 0x06L), Map.entry("falcon-512", 0x07L),
            Map.entry("slh-dsa-sha2-192s", 0x08L), Map.entry("secp256k1", 0x09L),
            Map.entry("p-256", 0x0AL), Map.entry("experimental-test", 0xFEL));

    /** §7.4 {@code key_type_code}: null for a string the table does not list. */
    public static Long keyTypeCode(String keyType) {
        return keyType == null ? null : CODES.get(keyType);
    }

    /**
     * §5.2 *ALLOCATED*: listed in §1.5's seed table with a status other than Reserved, so the
     * experimental codes, {@code 0xFE} included, are allocated. Production 0x01, Validated 0x02,
     * Allocated-deferred 0x03, Experimental range 0xF0–0xFD, experimental-test 0xFE.
     */
    public static boolean allocated(long kt) {
        return kt == 0x01 || kt == 0x02 || kt == 0x03 || (kt >= 0xF0 && kt <= 0xFE);
    }

    public static boolean hasDeclaredForm(long kt) {
        return FORMS.containsKey(kt);
    }

    public static boolean inDeclaredForm(long kt, long ht, byte[] digest) {
        Form f = FORMS.get(kt);
        if (f == null || ht != f.hashType()) {
            return false;
        }
        int want = (f.hashType() == 0x00) ? f.pubkeySize() : 32;
        return digest.length == want;
    }

    /** The key types this peer verifies (§7.3, A-JAVA-016). */
    public static boolean verifies(long kt) {
        return kt == 0x01 || kt == 0x02;
    }

    public static boolean verifiesKeyType(String keyType) {
        Long c = keyTypeCode(keyType);
        return c != null && verifies(c);
    }

    public static Curve curve(long kt) {
        return kt == 0x02 ? Curve.ED448 : Curve.ED25519;
    }

    /** The decoded peer-id: (key_type, hash_type, digest). */
    public record Decoded(long keyType, long hashType, byte[] digest) { }

    /** §7.4 {@code decode_peer_id}: null when it does not decode. It does NOT check the form. */
    public static Decoded decode(String p) {
        if (p == null || p.isEmpty()) {
            return null;
        }
        byte[] bytes;
        try {
            bytes = Base58.decode(p);
        } catch (RuntimeException e) {
            return null;
        }
        long[] a = new long[2];
        if (!Hashes.varint(bytes, 0, a)) {
            return null;
        }
        long[] b = new long[2];
        if (!Hashes.varint(bytes, (int) a[1], b)) {
            return null;
        }
        int off = (int) b[1];
        if (off >= bytes.length) {
            return null;                                   // empty digest
        }
        byte[] digest = java.util.Arrays.copyOfRange(bytes, off, bytes.length);
        return new Decoded(a[0], b[0], digest);
    }

    /** §5.2 {@code is_canonical_peer_id}. */
    public static boolean isCanonical(String p) {
        Decoded d = decode(p);
        if (d == null || !allocated(d.keyType())) {
            return false;
        }
        return inDeclaredForm(d.keyType(), d.hashType(), d.digest());
    }

    /** §5.4 {@code is_peer_id}: at least 46 characters, all in the Base58 alphabet. */
    public static boolean isPeerIdShape(String seg) {
        if (seg == null || seg.length() < 46) {
            return false;
        }
        String alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        for (int i = 0; i < seg.length(); i++) {
            if (alphabet.indexOf(seg.charAt(i)) < 0) {
                return false;
            }
        }
        return true;
    }

    /** §7.4 {@code derive_peer_id}, in the key type's canonical form. */
    public static String derive(byte[] publicKey, long keyType) {
        Form f = FORMS.get(keyType);
        int ht = (f == null) ? 0x01 : f.hashType();
        byte[] digest = (ht == 0x00) ? publicKey.clone() : Hashes.sha256(publicKey);
        byte[] kt = varintBytes(keyType);
        byte[] htb = varintBytes(ht);
        byte[] all = new byte[kt.length + htb.length + digest.length];
        System.arraycopy(kt, 0, all, 0, kt.length);
        System.arraycopy(htb, 0, all, kt.length, htb.length);
        System.arraycopy(digest, 0, all, kt.length + htb.length, digest.length);
        return Base58.encode(all);
    }

    /**
     * §7.4 {@code peer_id_of}: derived, never read. Null when the entity is not a {@code
     * system/peer} carrying {@code public_key} bytes and a {@code key_type} string the table lists.
     */
    public static String peerIdOf(Entity peer) {
        if (peer == null || !"system/peer".equals(peer.type())) {
            return null;
        }
        byte[] pk = peer.bytes("public_key");
        Long code = keyTypeCode(peer.text("key_type"));
        if (pk == null || code == null) {
            return null;
        }
        return derive(pk, code);
    }

    static byte[] varintBytes(long n) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(2);
        long v = n;
        do {
            int b = (int) (v & 0x7f);
            v >>>= 7;
            if (v != 0) {
                b |= 0x80;
            }
            out.write(b);
        } while (v != 0);
        return out.toByteArray();
    }

    /** {@code system/peer} for a public key — exactly {@code {public_key, key_type}} (§3.5). */
    public static Entity peerEntity(byte[] publicKey, String keyType) {
        return Entity.make("system/peer", EcfValue.Map.of(
                "public_key", new EcfValue.Bytes(publicKey), "key_type", new EcfValue.Text(keyType)));
    }
}
