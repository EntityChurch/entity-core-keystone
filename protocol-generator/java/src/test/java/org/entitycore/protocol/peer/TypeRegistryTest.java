package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.entitycore.protocol.codec.CanonicalCbor;
import org.entitycore.protocol.codec.EcfValue;
import org.junit.jupiter.api.Test;

/**
 * §9.5 type floor: every type this peer publishes, rendered from its own model
 * ({@link CoreTypeDefs}), diffed against {@code type-registry-core-vectors.cbor} — the core set
 * rendered from the 0.8.4.15 text (A-JAVA-018) — both the {@code data} bytes and the
 * {@code content_hash}. Re-expresses the old 53-type harvest diff against the new core render.
 */
final class TypeRegistryTest {

    private static Map<String, EcfValue.Map> vectors() throws Exception {
        byte[] b = Files.readAllBytes(Path.of("../shared/test-vectors/type-registry/type-registry-core-vectors.cbor"));
        Map<String, EcfValue.Map> out = new HashMap<>();
        for (EcfValue v : ((EcfValue.Array) CanonicalCbor.decode(b)).items()) {
            EcfValue.Map m = (EcfValue.Map) v;
            out.put(V.text(m.get("name")), m);
        }
        return out;
    }

    @Test
    void publishedFloorIsByteIdenticalToTheCoreRender() throws Exception {
        Map<String, EcfValue.Map> vec = vectors();
        assertEquals(59, vec.size(), "the core render: 54 + the two conditional classes");
        StringBuilder bad = new StringBuilder();
        for (Map.Entry<String, EcfValue> t : CoreTypeDefs.all().entrySet()) {
            EcfValue.Map want = vec.get(t.getKey());
            if (want == null) {
                bad.append("  ").append(t.getKey()).append(" — not in the core render\n");
                continue;
            }
            byte[] got = CanonicalCbor.encode(t.getValue());
            if (!Arrays.equals(got, V.bytes(want.get("data")))) {
                bad.append("  ").append(t.getKey()).append(" — data differs\n");
            }
            Entity e = Entity.make("system/type", t.getValue());
            String wantHash = V.text(want.get("content_hash"));
            if (wantHash != null && !wantHash.equals("ecf-sha256:" + e.hex().substring(2))) {
                bad.append("  ").append(t.getKey()).append(" — content_hash differs\n");
            }
        }
        if (bad.length() > 0) {
            fail("type floor diff:\n" + bad);
        }
        assertEquals(57, CoreTypeDefs.all().size(), "54 unconditional + system/type's three");
    }

    @Test
    void theBootstrappedPeerPublishesExactlyTheFloor() throws Exception {
        Peer p = Peer.create(new byte[32], Peer.Config.defaults());
        List<Store.Row> rows = new java.util.ArrayList<>();
        collect(p.store(), "/" + p.localPeer() + "/system/type/", "", rows);
        assertEquals(57, rows.size(), "published types");
        assertNull(p.store().getAt("/" + p.localPeer() + "/system/type/system/signature/keep-request"),
                "system/signature is not registered, so its conditional types are not published");
    }

    /** ENTITY-NATIVE-TYPE-SYSTEM §4.9: the marker's hash MUST equal the stated canonical value. */
    @Test
    void canonicalDeletionMarkerHash() {
        Entity marker = Entity.make("system/deletion-marker", V.emptyMap());
        assertEquals("00689ae4679f69f006e4bf7cb7c7a9155d0de5fb9fe31e81692dca5769eda9e0a6", marker.hex());
    }

    private static void collect(Store s, String prefix, String rel, List<Store.Row> out) {
        for (Store.Row r : s.list(prefix)) {
            if (r.hash() != null) {
                out.add(r);
            }
            if (r.hasChildren()) {
                collect(s, prefix + r.name() + "/", rel + r.name() + "/", out);
            }
        }
    }
}
