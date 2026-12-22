package org.entitycore.protocol.peer;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.entitycore.protocol.codec.EcfValue;

/**
 * §6.2 *Withdrawal* (normative): "an implementation MUST be able to name every unrevoked root
 * whose grantee is a given remote identity and which it holds, through its issuance record or
 * as a link of a chain a stored entry carrying {@code minted_under} persisted, whatever the
 * state of that chain's other links". The MUST is internal: no oracle row can call it, which is
 * why the withdrawal rows read INCONCLUSIVE at every peer. The same naming as the M1 peers' and
 * python's: roots deduplicated by hash, and every record or stored entry it could not judge
 * reported, so it is never read as complete when it is not.
 */
public final class Withdrawal {

    private Withdrawal() { }

    /** The roots judged, and the paths it could not judge. */
    public record Naming(List<Entity> roots, List<String> unjudged) {
        public boolean complete() {
            return unjudged.isEmpty();
        }
    }

    public static Naming rootsFor(Peer p, byte[] identityHash) {
        List<Entity> roots = new ArrayList<>();
        List<String> unjudged = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        String local = p.localPeer();
        Store store = p.store();

        java.util.function.BiConsumer<Entity, String> name = (root, where) -> {
            byte[] g = root.bytes("grantee");
            if (g == null) {
                unjudged.add(where);
                return;
            }
            if (!java.util.Arrays.equals(g, identityHash)
                    || store.getAt(Caps.revocationPath(local, root.rawHash())) != null) {
                return;
            }
            if (seen.add(Hashes.hex(root.rawHash()))) {
                roots.add(root);
            }
        };

        // (a) the issuance records
        String prefix = "/" + local + "/system/capability/issued/";
        for (Store.Row row : store.list(prefix)) {
            if (row.hash() == null) {
                continue;
            }
            String path = prefix + row.name();
            Entity e = store.getAt(path);
            if (e == null || !Hashes.hex(e.rawHash()).equals(row.name())) {
                unjudged.add(path);  // bound and not held, or a record binding another root
                continue;
            }
            name.accept(e, path);
        }

        // (b) the roots stored `minted_under` entries rest on
        for (String base : new String[] {"system/capability/grants/", "system/capability/policy/"}) {
            List<Object[]> entries = new ArrayList<>();
            boundUnder(store, "/" + local + "/" + base, entries, unjudged);
            for (Object[] pe : entries) {
                String path = (String) pe[0];
                Entity e = (Entity) pe[1];
                boolean decodes = decodes(e) && (!base.equals("system/capability/grants/")
                        || "system/capability/token".equals(e.type()));
                Hop hop = hop(e);
                if (hop.h == null && !hop.bad) {
                    if (!decodes) {
                        unjudged.add(path);
                    }
                    continue;  // minted by the peer's own act: a root, named through (a)
                }
                Entity root = chainRoot(store, e);
                if (root == null) {
                    unjudged.add(path);  // a hop that does not decode, unresolvable, cycles
                    continue;
                }
                if (!decodes) {
                    unjudged.add(path);
                }
                name.accept(root, path);
            }
        }
        return new Naming(roots, unjudged);
    }

    private static void boundUnder(Store store, String prefix, List<Object[]> out, List<String> unheld) {
        for (Store.Row row : store.list(prefix)) {
            String path = prefix + row.name();
            if (row.hash() != null) {
                Entity e = store.getAt(path);
                if (e == null) {
                    unheld.add(path);
                } else {
                    out.add(new Object[] {path, e});
                }
            }
            if (row.hasChildren()) {
                boundUnder(store, path + "/", out, unheld);
            }
        }
    }

    private record Hop(byte[] h, boolean bad) { }

    /** A stored entry's `minted_under`, else its `parent`. Present and not bytes: bad; null: absent. */
    private static Hop hop(Entity e) {
        for (String k : new String[] {"minted_under", "parent"}) {
            EcfValue v = e.field(k);
            if (v == null || v instanceof EcfValue.Null) {
                continue;
            }
            if (!(v instanceof EcfValue.Bytes b)) {
                return new Hop(null, true);
            }
            return new Hop(b.octets(), false);
        }
        return new Hop(null, false);
    }

    private static Entity chainRoot(Store store, Entity e) {
        Set<String> visited = new HashSet<>();
        Entity current = e;
        while (true) {
            if (!visited.add(Hashes.hex(current.rawHash()))) {
                return null;
            }
            Hop h = hop(current);
            if (h.bad) {
                return null;
            }
            if (h.h == null) {
                return current;
            }
            Entity next = store.getByHash(h.h);
            if (next == null) {
                return null;
            }
            current = next;
        }
    }

    /** A stored policy entry or grant decodes only if its `data` is a map with its shape. */
    private static boolean decodes(Entity e) {
        if (!(e.data() instanceof EcfValue.Map)) {
            return false;
        }
        if ("system/capability/policy-entry".equals(e.type())) {
            return e.field("grants") instanceof EcfValue.Array && e.field("peer_pattern") instanceof EcfValue.Text
                    && optUint(e.field("expires_at")) && optUint(e.field("ttl_ms")) && optBytes(e.field("minted_under"));
        }
        if ("system/capability/token".equals(e.type())) {
            return optBytes(e.field("minted_under"));
        }
        return false;
    }

    private static boolean optUint(EcfValue v) {
        return v == null || v instanceof EcfValue.Null
                || (v instanceof EcfValue.Int i && i.value().signum() >= 0);
    }

    private static boolean optBytes(EcfValue v) {
        return v == null || v instanceof EcfValue.Null || v instanceof EcfValue.Bytes;
    }
}
