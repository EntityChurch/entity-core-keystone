package org.entitycore.protocol.peer;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.entitycore.protocol.codec.CanonicalCbor;
import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.codec.EntityCodecException;

/**
 * A frame's envelope (§3.1): a root entity and the flat {@code included} pool keyed by content
 * hash. Absent and empty are one fact (§3.1): an envelope with no entries is written {@code
 * {root}}. Every key this class holds is the content hash of the entity under it — the receive
 * boundary binds them before an Envelope is ever built from received bytes.
 */
public final class Envelope {

    /** A byte-string map key with value equality. */
    public record Key(byte[] h) {
        @Override public boolean equals(Object o) {
            return o instanceof Key k && Arrays.equals(h, k.h);
        }
        @Override public int hashCode() {
            return Arrays.hashCode(h);
        }
    }

    private final Entity root;
    private final Map<Key, Entity> included;

    public Envelope(Entity root) {
        this(root, List.of());
    }

    public Envelope(Entity root, Collection<Entity> included) {
        this.root = root;
        this.included = new LinkedHashMap<>();
        for (Entity e : included) {
            if (e != null) {
                this.included.put(new Key(e.rawHash()), e);
            }
        }
    }

    public Entity root() {
        return root;
    }

    public Collection<Entity> included() {
        return included.values();
    }

    public Entity get(byte[] h) {
        return h == null ? null : included.get(new Key(h));
    }

    public List<byte[]> keys() {
        List<byte[]> out = new ArrayList<>(included.size());
        for (Key k : included.keySet()) {
            out.add(k.h());
        }
        return out;
    }

    /** ENTITY-CBOR-ENCODING §5.3: the envelope's name, over the hashes it carries. */
    public byte[] name() {
        return Hashes.envelopeName(root.rawHash(), keys());
    }

    public EcfValue.Map toCbor() {
        if (included.isEmpty()) {
            return EcfValue.Map.of("root", root.toCbor());
        }
        List<EcfValue.Map.Entry> es = new ArrayList<>(included.size());
        for (Map.Entry<Key, Entity> e : included.entrySet()) {
            es.add(new EcfValue.Map.Entry(new EcfValue.Bytes(e.getKey().h()), e.getValue().toCbor()));
        }
        return EcfValue.Map.of("root", root.toCbor(), "included", new EcfValue.Map(es));
    }

    public byte[] encode() {
        try {
            return CanonicalCbor.encode(toCbor());
        } catch (EntityCodecException e) {
            throw new IllegalStateException("envelope does not encode", e);
        }
    }

    /** A view of {@code included} as a resolver: the request's own entities. */
    public Map<Key, Entity> asMap() {
        return included;
    }
}
