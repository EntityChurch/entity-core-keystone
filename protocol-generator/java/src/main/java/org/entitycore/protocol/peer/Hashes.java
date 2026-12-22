package org.entitycore.protocol.peer;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

import org.entitycore.protocol.codec.CanonicalCbor;
import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.codec.EntityCodecException;

/**
 * {@code system/hash} (§1.2, §2.5): decoding, the formats this peer runs, the width rule,
 * {@code ZERO_HASH}, content hashing (§7.1) and the envelope's name (ENTITY-CBOR-ENCODING §5.3).
 */
public final class Hashes {
    private Hashes() { }

    /** ECFv1-SHA-256, the floor and the only format this peer runs (A-JAVA-015). */
    public static final long SHA256 = 0x00;

    /** §1.2 {@code ZERO_HASH}: {@code 0x00} followed by 32 zero bytes, recognized by value. */
    public static boolean isZero(byte[] h) {
        if (h == null || h.length != 33) {
            return false;
        }
        for (byte b : h) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    /** A decoded {@code system/hash}: its format code and where its digest starts. */
    public record Decoded(long code, int digestOffset, int digestLength) { }

    /**
     * §7.4 / §7.3 decode: a minimal multicodec varint (§7.3 *One encoding*: more than one byte
     * with a final {@code 0x00}, or more than nine bytes, is malformed) and a non-empty digest.
     * Null when it does not decode.
     */
    public static Decoded decode(byte[] h) {
        if (h == null) {
            return null;
        }
        long[] out = new long[2];
        if (!varint(h, 0, out)) {
            return null;
        }
        int off = (int) out[1];
        if (off >= h.length) {
            return null;                               // empty digest
        }
        return new Decoded(out[0], off, h.length - off);
    }

    /**
     * Strict minimal varint at {@code start}: {@code out[0]} the value, {@code out[1]} the next
     * index. False on a truncated varint, a non-minimal one, or one of more than nine bytes.
     */
    public static boolean varint(byte[] buf, int start, long[] out) {
        long v = 0;
        int shift = 0;
        int i = start;
        int count = 0;
        while (true) {
            if (i >= buf.length || count >= 9) {
                return false;
            }
            int b = buf[i++] & 0xff;
            count++;
            v |= ((long) (b & 0x7f)) << shift;
            if ((b & 0x80) == 0) {
                if (count > 1 && b == 0) {
                    return false;                      // final byte 0x00 of a multi-byte varint
                }
                out[0] = v;
                out[1] = i;
                return true;
            }
            shift += 7;
        }
    }

    public static boolean decodes(byte[] h) {
        return decode(h) != null;
    }

    /** {@code runs_format} (§7.2): a code in this peer's own set, never a negotiated one. */
    public static boolean runsFormat(long code) {
        return code == SHA256;
    }

    /** Digest width of a format this peer runs. */
    public static int width(long code) {
        return code == SHA256 ? 32 : -1;
    }

    /** §5.2 {@code unsupported_format}: decodes, is not ZERO_HASH, names a code not run. */
    public static boolean unsupportedFormat(byte[] h) {
        Decoded d = decode(h);
        return d != null && !isZero(h) && !runsFormat(d.code());
    }

    /** The three outcomes §4.11's *malformed wins* rule judges a hash into. */
    public enum Judgement { WELL_FORMED, MALFORMED, UNSUPPORTED }

    /**
     * §4.11 *Within hash format, malformed wins*: a hash that does not decode is malformed; one
     * whose format the peer does not run is unsupported, whatever its length; one whose format the
     * peer runs, at the wrong width, is malformed.
     */
    public static Judgement judge(byte[] h) {
        Decoded d = decode(h);
        if (d == null) {
            return Judgement.MALFORMED;
        }
        if (!runsFormat(d.code())) {
            return Judgement.UNSUPPORTED;
        }
        return d.digestLength() == width(d.code()) ? Judgement.WELL_FORMED : Judgement.MALFORMED;
    }

    // ── content hash (§7.1) ──────────────────────────────────────────────────────────

    /** {@code content_hash({type, data})} under {@code code} (only 0x00 is run). */
    public static byte[] contentHash(String type, EcfValue data, long code) throws EntityCodecException {
        if (!runsFormat(code)) {
            throw new IllegalArgumentException("format not run: " + code);
        }
        byte[] ecf = CanonicalCbor.encode(EcfValue.Map.of("type", new EcfValue.Text(type), "data", data));
        byte[] digest = sha256(ecf);
        byte[] out = new byte[33];
        out[0] = 0x00;
        System.arraycopy(digest, 0, out, 1, 32);
        return out;
    }

    public static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The envelope's name (ENTITY-CBOR-ENCODING §5.3): {@code 0x00 ‖ SHA-256(ECF([root.content_hash,
     * key_1, …]))}, the keys in the envelope's own canonical order (§1.3: encoded length, then
     * bytewise), under {@code 0x00} whatever format the envelope's hashes use.
     */
    public static byte[] envelopeName(byte[] rootHash, List<byte[]> includedKeys) {
        List<byte[]> keys = new ArrayList<>(includedKeys);
        keys.sort(KEY_ORDER);
        List<EcfValue> arr = new ArrayList<>(keys.size() + 1);
        arr.add(new EcfValue.Bytes(rootHash));
        for (byte[] k : keys) {
            arr.add(new EcfValue.Bytes(k));
        }
        try {
            byte[] pre = CanonicalCbor.encode(new EcfValue.Array(arr));
            byte[] d = sha256(pre);
            byte[] out = new byte[33];
            System.arraycopy(d, 0, out, 1, 32);
            return out;
        } catch (EntityCodecException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * §1.3's map-key order applied to byte-string keys: compare their ENCODED forms, length
     * first. A byte string's head grows with its length, so encoded-length order is raw-length
     * order and, at equal length, the heads are equal and the raw bytes decide.
     */
    public static final Comparator<byte[]> KEY_ORDER = (a, b) -> {
        if (a.length != b.length) {
            return Integer.compare(a.length, b.length);
        }
        return Arrays.compareUnsigned(a, b);
    };

    public static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
        }
        return sb.toString();
    }

    public static byte[] unhex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }
}
