package org.entitycore.protocol.peer;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.entitycore.protocol.codec.CanonicalCbor;
import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.codec.EntityCodecException;

/**
 * Small, total readers and builders over {@link EcfValue}. Every reader answers {@code null} for
 * "absent or not of the asked type"; a present CBOR {@code null} reads as absent wherever a
 * caller asks {@link #present} (§1.3: null is equivalent to absent for application logic).
 */
public final class V {
    private V() { }

    public static final BigInteger UINT64_MAX = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

    // ── readers ─────────────────────────────────────────────────────────────────────

    public static EcfValue.Map map(EcfValue v) {
        return (v instanceof EcfValue.Map m) ? m : null;
    }

    public static EcfValue get(EcfValue v, String key) {
        EcfValue.Map m = map(v);
        return m == null ? null : m.get(key);
    }

    /** The member, with a present {@code null} read as absent. */
    public static EcfValue present(EcfValue v, String key) {
        EcfValue x = get(v, key);
        return (x == null || x instanceof EcfValue.Null) ? null : x;
    }

    public static boolean has(EcfValue v, String key) {
        return present(v, key) != null;
    }

    public static String text(EcfValue v) {
        return (v instanceof EcfValue.Text t) ? t.value() : null;
    }

    public static String text(EcfValue v, String key) {
        return text(get(v, key));
    }

    public static byte[] bytes(EcfValue v) {
        return (v instanceof EcfValue.Bytes b) ? b.octets() : null;
    }

    public static byte[] bytes(EcfValue v, String key) {
        return bytes(get(v, key));
    }

    /** A {@code primitive/uint}: a non-negative CBOR integer within 64 bits. */
    public static BigInteger uint(EcfValue v) {
        if (v instanceof EcfValue.Int i && i.value().signum() >= 0 && i.value().compareTo(UINT64_MAX) <= 0) {
            return i.value();
        }
        return null;
    }

    public static BigInteger uint(EcfValue v, String key) {
        return uint(get(v, key));
    }

    public static boolean isUint(EcfValue v) {
        return uint(v) != null;
    }

    public static boolean isInt(EcfValue v) {
        return v instanceof EcfValue.Int;
    }

    public static Boolean bool(EcfValue v) {
        if (v == EcfValue.Bool.TRUE) {
            return Boolean.TRUE;
        }
        if (v == EcfValue.Bool.FALSE) {
            return Boolean.FALSE;
        }
        return null;
    }

    public static List<EcfValue> array(EcfValue v) {
        return (v instanceof EcfValue.Array a) ? a.items() : null;
    }

    /** A list of text strings, or null when the value is not an array of text only. */
    public static List<String> texts(EcfValue v) {
        List<EcfValue> items = array(v);
        if (items == null) {
            return null;
        }
        List<String> out = new ArrayList<>(items.size());
        for (EcfValue it : items) {
            String s = text(it);
            if (s == null) {
                return null;
            }
            out.add(s);
        }
        return out;
    }

    // ── builders ────────────────────────────────────────────────────────────────────

    public static EcfValue.Text t(String s) {
        return new EcfValue.Text(s);
    }

    public static EcfValue.Bytes b(byte[] b) {
        return new EcfValue.Bytes(b);
    }

    public static EcfValue.Int u(long n) {
        return EcfValue.Int.of(n);
    }

    public static EcfValue.Int u(BigInteger n) {
        return new EcfValue.Int(n);
    }

    public static EcfValue bool(boolean v) {
        return v ? EcfValue.Bool.TRUE : EcfValue.Bool.FALSE;
    }

    public static EcfValue.Array texts(List<String> ss) {
        List<EcfValue> items = new ArrayList<>(ss.size());
        for (String s : ss) {
            items.add(new EcfValue.Text(s));
        }
        return new EcfValue.Array(items);
    }

    public static EcfValue.Array texts(String... ss) {
        return texts(List.of(ss));
    }

    public static EcfValue.Array arr(List<? extends EcfValue> items) {
        return new EcfValue.Array(new ArrayList<>(items));
    }

    /** A map from alternating keys and values; a {@code null} value OMITS the key. */
    public static EcfValue.Map obj(Object... kvs) {
        List<EcfValue.Map.Entry> es = new ArrayList<>();
        for (int i = 0; i < kvs.length; i += 2) {
            Object v = kvs[i + 1];
            if (v == null) {
                continue;
            }
            EcfValue ev;
            if (v instanceof EcfValue e) {
                ev = e;
            } else if (v instanceof String s) {
                ev = new EcfValue.Text(s);
            } else if (v instanceof byte[] bs) {
                ev = new EcfValue.Bytes(bs);
            } else if (v instanceof Long l) {
                ev = EcfValue.Int.of(l);
            } else if (v instanceof Integer n) {
                ev = EcfValue.Int.of(n);
            } else if (v instanceof BigInteger bi) {
                ev = new EcfValue.Int(bi);
            } else if (v instanceof Boolean bo) {
                ev = bool(bo);
            } else {
                throw new IllegalArgumentException("unsupported value " + v.getClass());
            }
            es.add(new EcfValue.Map.Entry(new EcfValue.Text((String) kvs[i]), ev));
        }
        return new EcfValue.Map(es);
    }

    /** A copy of {@code m} with {@code key} set to {@code value} (or removed when null). */
    public static EcfValue.Map with(EcfValue.Map m, String key, EcfValue value) {
        List<EcfValue.Map.Entry> es = new ArrayList<>();
        for (EcfValue.Map.Entry e : m.entries()) {
            if (!(e.key() instanceof EcfValue.Text tk && tk.value().equals(key))) {
                es.add(e);
            }
        }
        if (value != null) {
            es.add(new EcfValue.Map.Entry(new EcfValue.Text(key), value));
        }
        return new EcfValue.Map(es);
    }

    public static EcfValue.Map emptyMap() {
        return new EcfValue.Map(List.of());
    }

    /** Canonical bytes of a value; for {@code bytes_equal} (§5.6). Null when it does not encode. */
    public static byte[] ecf(EcfValue v) {
        try {
            return CanonicalCbor.encode(v);
        } catch (EntityCodecException e) {
            return null;
        }
    }

    public static boolean bytesEqual(EcfValue a, EcfValue b) {
        byte[] x = ecf(a);
        byte[] y = ecf(b);
        return x != null && y != null && java.util.Arrays.equals(x, y);
    }
}
