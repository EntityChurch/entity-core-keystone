package org.entitycore.protocol.peer;

import java.math.BigInteger;
import java.util.Arrays;

import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.codec.EntityCodecException;

/**
 * A materialized entity {@code {type, data, content_hash}} (§1.1). {@code data} is ANY ECF value
 * (A-JAVA-010). An entity is either AUTHORED here ({@link #make}, under {@code 0x00}, the only
 * format run) or RECEIVED with a hash the receive boundary has already bound to its content
 * ({@link #received}); after that the hash is trusted and never recomputed (§1.8 item 2).
 */
public final class Entity {
    private final String type;
    private final EcfValue data;
    private final byte[] hash;

    private Entity(String type, EcfValue data, byte[] hash) {
        this.type = type;
        this.data = data;
        this.hash = hash;
    }

    /** Author an entity under ECFv1-SHA-256. */
    public static Entity make(String type, EcfValue data) {
        try {
            return new Entity(type, data, Hashes.contentHash(type, data, Hashes.SHA256));
        } catch (EntityCodecException e) {
            throw new IllegalArgumentException("entity data is not ECF: " + e.getMessage(), e);
        }
    }

    /** An entity whose {@code content_hash} was verified against its content by the caller. */
    static Entity received(String type, EcfValue data, byte[] verifiedHash) {
        return new Entity(type, data, verifiedHash.clone());
    }

    /**
     * Read an entity map and bind its carried hash: {@code null} unless the map is exactly an
     * entity whose {@code content_hash} is a run format and equals {@code content_hash({type,
     * data})}. Used for entities nested in {@code params} (they are not part of the frame's
     * receive boundary, and are judged where their reader reads them).
     */
    public static Entity bind(EcfValue v) {
        EcfValue.Map m = V.map(v);
        if (m == null) {
            return null;
        }
        String type = V.text(m.get("type"));
        EcfValue data = m.get("data");
        byte[] ch = V.bytes(m.get("content_hash"));
        if (type == null || data == null || ch == null || Hashes.judge(ch) != Hashes.Judgement.WELL_FORMED) {
            return null;
        }
        try {
            byte[] computed = Hashes.contentHash(type, data, Hashes.decode(ch).code());
            return Arrays.equals(computed, ch) ? new Entity(type, data, ch) : null;
        } catch (EntityCodecException | RuntimeException e) {
            return null;
        }
    }

    public String type() {
        return type;
    }

    public EcfValue data() {
        return data;
    }

    public byte[] hash() {
        return hash.clone();
    }

    byte[] rawHash() {
        return hash;
    }

    public String hex() {
        return Hashes.hex(hash);
    }

    public EcfValue field(String key) {
        return V.get(data, key);
    }

    public EcfValue present(String key) {
        return V.present(data, key);
    }

    public String text(String key) {
        return V.text(data, key);
    }

    public byte[] bytes(String key) {
        return V.bytes(data, key);
    }

    public BigInteger uint(String key) {
        return V.uint(data, key);
    }

    public EcfValue.Map toCbor() {
        return EcfValue.Map.of("type", new EcfValue.Text(type), "data", data,
                "content_hash", new EcfValue.Bytes(hash));
    }

    public boolean sameHash(byte[] h) {
        return h != null && Arrays.equals(hash, h);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Entity e && Arrays.equals(hash, e.hash);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(hash);
    }

    @Override
    public String toString() {
        return "Entity(" + type + ", " + Hashes.hex(hash) + ")";
    }
}
