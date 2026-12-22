package org.entitycore.protocol.peer;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The two storage layers (§1.7): the content store (hash → entity, deduplicated) and the location
 * index (absolute path → hash). Every method is synchronized on the store — §4.8's store-safety
 * MUST under concurrent per-request dispatch, by the simplest of the listed mechanisms.
 *
 * <p>The emit pathway (§6.10, §6.13(c)) is live: every {@code bind}/{@code unbind} that changes a
 * binding produces a tree-change event with §6.10's inventory, and every first store of a hash a
 * content-store event, delivered to the registered consumers (zero by default — produced and
 * discarded). A consumer that answers {@code false} signals a halt, which the write reports
 * ({@link #bind} returns {@link Write#HALTED}) so the caller can answer {@code 207}.
 */
public final class Store {

    /** A tree-change event (§6.10): {@code event_type} derived from the two hashes. */
    public record TreeChange(String eventType, String path, byte[] newHash, byte[] previousHash, Object context) { }

    /** A consumer of the emit pathway; answering false is a halt (§6.10). */
    public interface Consumer {
        boolean onTreeChange(TreeChange event);

        default void onContentStored(byte[] hash, Entity entity) { }
    }

    public enum Write { OK, HALTED }

    private final Map<Envelope.Key, Entity> content = new HashMap<>();
    private final TreeMap<String, byte[]> index = new TreeMap<>();
    private final List<Consumer> consumers = new CopyOnWriteArrayList<>();

    /** The consumer-registration primitive (§6.13(c)). */
    public void register(Consumer c) {
        consumers.add(c);
    }

    public synchronized Entity getByHash(byte[] h) {
        return h == null ? null : content.get(new Envelope.Key(h));
    }

    /** Store-step only (§6.10). */
    public void putEntity(Entity e) {
        boolean isNew;
        synchronized (this) {
            isNew = content.putIfAbsent(new Envelope.Key(e.rawHash()), e) == null;
        }
        if (isNew) {
            for (Consumer c : consumers) {
                c.onContentStored(e.hash(), e);
            }
        }
    }

    /** The entity bound at an absolute path, or null. A path that is not valid is absent (§5.4). */
    public synchronized Entity getAt(String path) {
        byte[] h = index.get(path);
        return h == null ? null : content.get(new Envelope.Key(h));
    }

    public synchronized byte[] hashAt(String path) {
        byte[] h = index.get(path);
        return h == null ? null : h.clone();
    }

    /** Store + Bind (§6.10). The caller has validated the path. */
    public Write bind(String path, Entity e) {
        return bind(path, e, null);
    }

    public Write bind(String path, Entity e, Object context) {
        if (path == null || path.equals(Caps.NEVER_MATCH)) {
            throw new IllegalArgumentException("not a storage path: " + path);
        }
        putEntity(e);
        byte[] previous;
        synchronized (this) {
            previous = index.put(path, e.hash());
        }
        if (previous != null && java.util.Arrays.equals(previous, e.rawHash())) {
            return Write.OK;                            // re-bind to the current hash: no event
        }
        return emit(new TreeChange(previous == null ? "created" : "modified", path, e.hash(), previous, context));
    }

    /** Unbind (§6.3 removal). Answers null when nothing was bound. */
    public Write unbind(String path) {
        return unbind(path, null);
    }

    public Write unbind(String path, Object context) {
        byte[] previous;
        synchronized (this) {
            previous = index.remove(path);
        }
        if (previous == null) {
            return null;
        }
        return emit(new TreeChange("deleted", path, null, previous, context));
    }

    private Write emit(TreeChange ev) {
        boolean halted = false;
        for (Consumer c : consumers) {
            try {
                if (!c.onTreeChange(ev)) {
                    halted = true;
                }
            } catch (RuntimeException ex) {
                halted = true;
            }
        }
        return halted ? Write.HALTED : Write.OK;
    }

    /** One listing row: a child name under a prefix, its binding (if any) and whether it has children. */
    public record Row(String name, byte[] hash, boolean hasChildren) { }

    /**
     * One level of entries under {@code prefix} (which ends in {@code /}), sorted by segment
     * (§3.9 get-request: "Entries are ordered lexicographically by path segment").
     */
    public synchronized List<Row> list(String prefix) {
        TreeMap<String, Row> rows = new TreeMap<>();
        for (Map.Entry<String, byte[]> e : index.tailMap(prefix, true).entrySet()) {
            String path = e.getKey();
            if (!path.startsWith(prefix)) {
                break;
            }
            String rest = path.substring(prefix.length());
            if (rest.isEmpty()) {
                continue;
            }
            int slash = rest.indexOf('/');
            String name = slash < 0 ? rest : rest.substring(0, slash);
            Row old = rows.get(name);
            byte[] h = old == null ? null : old.hash();
            boolean children = old != null && old.hasChildren();
            if (slash < 0) {
                h = e.getValue().clone();
            } else {
                children = true;
            }
            rows.put(name, new Row(name, h, children));
        }
        return new ArrayList<>(rows.values());
    }
}
