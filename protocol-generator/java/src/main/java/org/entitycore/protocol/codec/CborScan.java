package org.entitycore.protocol.codec;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The receive boundary's reader (ENTITY-CORE-PROTOCOL §4.11, §4.10(d); ENTITY-CBOR-ENCODING
 * §9.2). One bounded walk over the received bytes classifies them into exactly the three
 * populations §4.7 partitions by remedy, and builds a LENIENT value so a refused frame can still
 * be read far enough to be answered:
 *
 * <ul>
 *   <li>{@link Verdict#MALFORMED} — not RFC 8949 §3 well-formed (truncated, reserved additional
 *       information 28–30, additional information 31 on major 0/1/6, a stray break, a two-byte
 *       simple value below 32, an indefinite string with a chunk of another kind, trailing bytes).
 *       §4.7: {@code 400 invalid_request}. <b>Malformed anywhere wins</b> over every
 *       non-canonical feature, wherever it sits (ENTITY-CBOR-ENCODING §9.2).</li>
 *   <li>{@link Verdict#TOO_DEEP} — nesting past the declared bound, judged at or before every
 *       walk (§4.10(d)): depth counts each array, map and tag head, the outermost item is depth
 *       1. {@code 400 invalid_request}. The walk stops descending at the bound, so no walk's cost
 *       is chosen by the sender.</li>
 *   <li>{@link Verdict#NON_CANONICAL} — well-formed and not ECF: a tag anywhere, an indefinite
 *       length, a non-minimal head, a non-shortest float, a non-canonical NaN, keys out of §1.3
 *       order, duplicate keys, invalid UTF-8, {@code undefined}, an unassigned simple value.
 *       {@code 400 non_canonical_ecf}. Detection is the same as re-encode-and-compare: each
 *       feature named is exactly one that a canonical re-encode would change.</li>
 *   <li>{@link Verdict#CANONICAL} — every byte is ECF, so the value re-encodes to the received
 *       bytes (§5.4 precondition (a)).</li>
 * </ul>
 */
public final class CborScan {
    private CborScan() { }

    public enum Verdict { CANONICAL, NON_CANONICAL, MALFORMED, TOO_DEEP }

    /** {@code value} is null for MALFORMED and TOO_DEEP: nothing is read from such a frame. */
    public record Result(Verdict verdict, EcfValue value) { }

    /** §4.10(d)'s recommended default, and the bound this peer declares. */
    public static final int DEFAULT_MAX_DEPTH = 64;

    private static final class Malformed extends Exception {
        private static final long serialVersionUID = 1L;
        Malformed() { super(null, null, false, false); }
    }

    private static final class TooDeep extends Exception {
        private static final long serialVersionUID = 1L;
        TooDeep() { super(null, null, false, false); }
    }

    private static final class St {
        final byte[] b;
        int i;
        boolean nonCanonical;
        final int maxDepth;
        St(byte[] b, int maxDepth) { this.b = b; this.maxDepth = maxDepth; }
    }

    public static Result scan(byte[] bytes) {
        return scan(bytes, DEFAULT_MAX_DEPTH);
    }

    public static Result scan(byte[] bytes, int maxDepth) {
        St st = new St(bytes, maxDepth);
        EcfValue v;
        try {
            v = item(st, 1);
            if (st.i != bytes.length) {
                throw new Malformed();                 // one frame is one data item
            }
        } catch (Malformed m) {
            return new Result(Verdict.MALFORMED, null);
        } catch (TooDeep d) {
            return new Result(Verdict.TOO_DEEP, null);
        }
        return new Result(st.nonCanonical ? Verdict.NON_CANONICAL : Verdict.CANONICAL, v);
    }

    // ── the walk ─────────────────────────────────────────────────────────────────

    private static int u8(St s) throws Malformed {
        if (s.i >= s.b.length) {
            throw new Malformed();
        }
        return s.b[s.i++] & 0xff;
    }

    /** Argument for additional information 0..27; flags a non-minimal head. */
    private static BigInteger arg(St s, int ai) throws Malformed {
        if (ai < 24) {
            return BigInteger.valueOf(ai);
        }
        int n = switch (ai) {
            case 24 -> 1;
            case 25 -> 2;
            case 26 -> 4;
            case 27 -> 8;
            default -> throw new Malformed();
        };
        if (s.i + n > s.b.length) {
            throw new Malformed();
        }
        BigInteger v = new BigInteger(1, Arrays.copyOfRange(s.b, s.i, s.i + n));
        s.i += n;
        // Minimal encoding (ECF Rule 1): the shortest head that holds the value.
        long minLen;
        if (v.compareTo(BigInteger.valueOf(24)) < 0) {
            minLen = 0;
        } else if (v.bitLength() <= 8) {
            minLen = 1;
        } else if (v.bitLength() <= 16) {
            minLen = 2;
        } else if (v.bitLength() <= 32) {
            minLen = 4;
        } else {
            minLen = 8;
        }
        if (minLen != n) {
            s.nonCanonical = true;
        }
        return v;
    }

    private static int len(St s, int ai) throws Malformed {
        BigInteger v = arg(s, ai);
        if (v.bitLength() > 31 || v.intValue() > s.b.length - s.i) {
            // a length the remaining bytes cannot hold: the item is truncated
            throw new Malformed();
        }
        return v.intValue();
    }

    private static EcfValue item(St s, int depth) throws Malformed, TooDeep {
        int ib = u8(s);
        int major = ib >>> 5;
        int ai = ib & 0x1f;
        if (ai >= 28 && ai <= 30) {
            throw new Malformed();                     // reserved additional information
        }
        switch (major) {
            case 0, 1 -> {
                if (ai == 31) {
                    throw new Malformed();
                }
                BigInteger a = arg(s, ai);
                return new EcfValue.Int(major == 0 ? a : a.negate().subtract(BigInteger.ONE));
            }
            case 2, 3 -> {
                byte[] raw;
                if (ai == 31) {
                    s.nonCanonical = true;             // indefinite length
                    java.io.ByteArrayOutputStream acc = new java.io.ByteArrayOutputStream();
                    while (true) {
                        int cb = u8(s);
                        if (cb == 0xff) {
                            break;
                        }
                        if ((cb >>> 5) != major || (cb & 0x1f) == 31) {
                            throw new Malformed();     // chunk of another kind, or nested indefinite
                        }
                        if ((cb & 0x1f) >= 28) {
                            throw new Malformed();
                        }
                        int n = len(s, cb & 0x1f);
                        acc.write(s.b, s.i, n);
                        s.i += n;
                    }
                    raw = acc.toByteArray();
                } else {
                    int n = len(s, ai);
                    raw = Arrays.copyOfRange(s.b, s.i, s.i + n);
                    s.i += n;
                }
                if (major == 2) {
                    return new EcfValue.Bytes(raw);
                }
                try {
                    String str = StandardCharsets.UTF_8.newDecoder()
                            .onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT)
                            .decode(ByteBuffer.wrap(raw)).toString();
                    return new EcfValue.Text(str);
                } catch (CharacterCodingException e) {
                    s.nonCanonical = true;             // invalid UTF-8: well-formed, not ECF
                    return new EcfValue.Foreign("invalid-utf8", null);
                }
            }
            case 4, 5 -> {
                if (depth > s.maxDepth) {
                    throw new TooDeep();
                }
                boolean indefinite = (ai == 31);
                int n = -1;
                if (indefinite) {
                    s.nonCanonical = true;
                } else {
                    n = len(s, ai);
                }
                if (major == 4) {
                    List<EcfValue> items = new ArrayList<>(indefinite ? 8 : Math.min(n, 1024));
                    for (int k = 0; indefinite || k < n; k++) {
                        if (indefinite && peekBreak(s)) {
                            s.i++;
                            break;
                        }
                        items.add(item(s, depth + 1));
                    }
                    return new EcfValue.Array(items);
                }
                List<EcfValue.Map.Entry> entries = new ArrayList<>(indefinite ? 8 : Math.min(n, 1024));
                byte[] prevKey = null;
                for (int k = 0; indefinite || k < n; k++) {
                    if (indefinite && peekBreak(s)) {
                        s.i++;
                        break;
                    }
                    int ks = s.i;
                    EcfValue key = item(s, depth + 1);
                    byte[] kb = Arrays.copyOfRange(s.b, ks, s.i);
                    if (prevKey != null) {
                        int c = keyOrder(prevKey, kb);
                        if (c >= 0) {
                            s.nonCanonical = true;     // out of §1.3 order, or a duplicate
                        }
                    }
                    // A duplicate anywhere implies a non-increasing adjacent pair somewhere, so the
                    // adjacent test above flags every duplicate as well as every disorder.
                    prevKey = kb;
                    EcfValue val = item(s, depth + 1);
                    entries.add(new EcfValue.Map.Entry(key, val));
                }
                return new EcfValue.Map(entries);
            }
            case 6 -> {
                if (ai == 31) {
                    throw new Malformed();
                }
                if (depth > s.maxDepth) {
                    throw new TooDeep();
                }
                BigInteger tag = arg(s, ai);
                s.nonCanonical = true;                 // a tag at any position (ECF §6.3)
                EcfValue content = item(s, depth + 1);
                return new EcfValue.Foreign("tag " + tag, content);
            }
            default -> {
                return simple(s, ai);
            }
        }
    }

    private static boolean peekBreak(St s) throws Malformed {
        if (s.i >= s.b.length) {
            throw new Malformed();
        }
        return (s.b[s.i] & 0xff) == 0xff;
    }

    private static EcfValue simple(St s, int ai) throws Malformed {
        switch (ai) {
            case 20:
                return EcfValue.Bool.FALSE;
            case 21:
                return EcfValue.Bool.TRUE;
            case 22:
                return EcfValue.Null.NULL;
            case 23:
                s.nonCanonical = true;                 // undefined
                return new EcfValue.Foreign("undefined", null);
            case 24: {
                int v = u8(s);
                if (v < 32) {
                    throw new Malformed();             // two-byte simple value below 32
                }
                s.nonCanonical = true;                 // unassigned simple value
                return new EcfValue.Foreign("simple " + v, null);
            }
            case 25: {
                int h = (u8(s) << 8) | u8(s);
                return half(s, h);
            }
            case 26: {
                int bits = (u8(s) << 24) | (u8(s) << 16) | (u8(s) << 8) | u8(s);
                float f = Float.intBitsToFloat(bits);
                if (Float.isNaN(f) || Float.isInfinite(f)) {
                    s.nonCanonical = true;             // specials are f16 only (Rule 4a)
                    return Float.isNaN(f) ? EcfValue.FloatSpecial.NAN
                            : (f > 0 ? EcfValue.FloatSpecial.POSITIVE_INFINITY
                                     : EcfValue.FloatSpecial.NEGATIVE_INFINITY);
                }
                double d = f;
                if (CanonicalCbor.doubleToF16(d) != null
                        && CanonicalCbor.f16ToDouble(CanonicalCbor.doubleToF16(d)) == d) {
                    s.nonCanonical = true;             // a shorter float holds it
                }
                if (d == 0.0 && (bits & 0x80000000) != 0) {
                    s.nonCanonical = true;
                    return EcfValue.FloatSpecial.NEGATIVE_ZERO;
                }
                return new EcfValue.Float64(d);
            }
            case 27: {
                long bits = 0;
                for (int k = 0; k < 8; k++) {
                    bits = (bits << 8) | u8(s);
                }
                double d = Double.longBitsToDouble(bits);
                if (Double.isNaN(d) || Double.isInfinite(d)) {
                    s.nonCanonical = true;
                    return Double.isNaN(d) ? EcfValue.FloatSpecial.NAN
                            : (d > 0 ? EcfValue.FloatSpecial.POSITIVE_INFINITY
                                     : EcfValue.FloatSpecial.NEGATIVE_INFINITY);
                }
                if (d == 0.0 && bits != 0L) {
                    s.nonCanonical = true;
                    return EcfValue.FloatSpecial.NEGATIVE_ZERO;
                }
                float f = (float) d;
                if ((double) f == d) {
                    s.nonCanonical = true;             // f32 (or f16) holds it
                }
                return new EcfValue.Float64(d);
            }
            case 31:
                throw new Malformed();                 // a break outside an indefinite item
            default:
                if (ai < 20) {
                    s.nonCanonical = true;             // unassigned simple value 0..19
                    return new EcfValue.Foreign("simple " + ai, null);
                }
                throw new Malformed();
        }
    }

    private static EcfValue half(St s, int h) {
        int e = (h >>> 10) & 0x1f;
        int m = h & 0x3ff;
        if (e == 0x1f) {
            if (m == 0) {
                return (h & 0x8000) != 0 ? EcfValue.FloatSpecial.NEGATIVE_INFINITY
                        : EcfValue.FloatSpecial.POSITIVE_INFINITY;
            }
            if (h != 0x7e00) {
                s.nonCanonical = true;                 // only F9 7E00 is the canonical NaN
            }
            return EcfValue.FloatSpecial.NAN;
        }
        if (e == 0 && m == 0) {
            return (h & 0x8000) != 0 ? EcfValue.FloatSpecial.NEGATIVE_ZERO : new EcfValue.Float64(0.0);
        }
        return new EcfValue.Float64(CanonicalCbor.f16ToDouble(h));
    }

    /** §1.3 order on encoded key bytes: length first, then bytewise. */
    static int keyOrder(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return Integer.compare(a.length, b.length);
        }
        for (int i = 0; i < a.length; i++) {
            int x = a[i] & 0xff;
            int y = b[i] & 0xff;
            if (x != y) {
                return Integer.compare(x, y);
            }
        }
        return 0;
    }
}
