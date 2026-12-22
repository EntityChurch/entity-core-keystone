package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.entitycore.protocol.codec.CanonicalCbor;
import org.entitycore.protocol.codec.CborScan;
import org.entitycore.protocol.codec.EcfValue;
import org.junit.jupiter.api.Test;

/**
 * The receive boundary (§4.11's cause-major order, §3.1's closed wrapper, §1.8 item 1) and the
 * envelope's name (ENTITY-CBOR-ENCODING §5.3, the shared {@code envelope-name-vectors}).
 * Re-expresses the old PreAdmissionTest's decode-boundary arm (a mis-keyed {@code included}
 * entry is {@code hash_mismatch}, a tag is {@code non_canonical_ecf}, undecodable bytes are
 * {@code invalid_request}) against the new boundary.
 */
final class BoundaryTest {

    @Test
    void envelopeNameVectors() throws Exception {
        byte[] b = Files.readAllBytes(Path.of("../shared/test-vectors/ecf-conformance/envelope-name-vectors.cbor"));
        int n = 0;
        for (EcfValue v : ((EcfValue.Array) CanonicalCbor.decode(b)).items()) {
            EcfValue in = V.get(v, "input");
            Entity root = Entity.make(V.text(V.get(in, "root"), "type"), V.get(V.get(in, "root"), "data"));
            List<Entity> inc = new ArrayList<>();
            for (EcfValue e : V.array(V.get(in, "included"))) {
                inc.add(Entity.make(V.text(e, "type"), V.get(e, "data")));
            }
            Envelope env = new Envelope(root, inc);
            assertArrayEquals(V.bytes(v, "root_hash"), root.hash(), V.text(v, "id"));
            assertArrayEquals(V.bytes(v, "name"), env.name(), V.text(v, "id"));
            n++;
        }
        assertEquals(3, n);
    }

    private static Entity ent(String type, EcfValue data) {
        return Entity.make(type, data);
    }

    private static byte[] frame(EcfValue env) throws Exception {
        return CanonicalCbor.encode(env);
    }

    @Test
    void anHonestEnvelopeIsAdmittedAndNamed() throws Exception {
        Entity root = ent("system/protocol/execute", V.obj("request_id", "r1"));
        Entity a = ent("test/a", V.obj("n", 1L));
        Envelope env = new Envelope(root, List.of(a));
        Boundary.Result r = Boundary.receive(env.encode());
        assertTrue(r.admitted());
        assertArrayEquals(env.name(), r.envelope().name());
    }

    @Test
    void eachCauseAnswersItsOwnCode() throws Exception {
        Entity root = ent("system/protocol/execute", V.obj("request_id", "r1"));
        Entity a = ent("test/a", V.obj("n", 1L));
        // undecodable (truncated) → invalid_request
        assertEquals("invalid_request", Boundary.receive(new byte[] {(byte) 0xa2, 0x61}).code());
        // a tag in data → non_canonical_ecf, and the request_id it read survives
        Entity rt = ent("system/protocol/execute", V.obj("request_id", "r1", "zz", 7L));
        byte[] plain = new Envelope(rt).encode();
        String hx = HexFormat.of().formatHex(plain).replace("627a7a07", "627a7ac107");
        byte[] tagged = HexFormat.of().parseHex(hx);
        Boundary.Result t = Boundary.receive(tagged);
        assertEquals("non_canonical_ecf", t.code());
        assertEquals("r1", t.requestId());
        // the wrapper is closed: an extra envelope key → invalid_request
        EcfValue.Map extra = V.with(new Envelope(root).toCbor(), "extra", V.t("x"));
        assertEquals("invalid_request", Boundary.receive(frame(extra)).code());
        // an empty included map → invalid_request
        EcfValue.Map emptyInc = V.with(new Envelope(root).toCbor(), "included", V.emptyMap());
        assertEquals("invalid_request", Boundary.receive(frame(emptyInc)).code());
        // a mis-keyed included entry, referenced or not → hash_mismatch
        EcfValue.Map misKeyed = EcfValue.Map.of("root", root.toCbor(), "included",
                EcfValue.Map.of(V.b(root.hash()), a.toCbor()));
        assertEquals("hash_mismatch", Boundary.receive(frame(misKeyed)).code());
        assertEquals("r1", Boundary.receive(frame(misKeyed)).requestId());
        // the root's own hash does not bind → hash_mismatch
        EcfValue.Map badRoot = EcfValue.Map.of("root",
                V.with(root.toCbor(), "content_hash", V.b(a.hash())));
        assertEquals("hash_mismatch", Boundary.receive(frame(badRoot)).code());
        // a format the peer does not run → unsupported_content_hash_format
        byte[] sha384ish = new byte[49];
        sha384ish[0] = 0x01;
        EcfValue.Map unsupported = EcfValue.Map.of("root", V.with(root.toCbor(), "content_hash", V.b(sha384ish)));
        assertEquals("unsupported_content_hash_format", Boundary.receive(frame(unsupported)).code());
        // ... unless another hash in the frame is malformed: malformed wins
        EcfValue.Map both = EcfValue.Map.of("root", V.with(root.toCbor(), "content_hash", V.b(sha384ish)),
                "included", EcfValue.Map.of(V.b(new byte[] {0x00, 0x01}), a.toCbor()));
        assertEquals("invalid_request", Boundary.receive(frame(both)).code());
    }

    @Test
    void wellFormedButNotCanonical() {
        // non-minimal head for 1, indefinite array, keys out of order, undefined
        assertEquals(CborScan.Verdict.NON_CANONICAL, CborScan.scan(HexFormat.of().parseHex("1801")).verdict());
        assertEquals(CborScan.Verdict.NON_CANONICAL, CborScan.scan(HexFormat.of().parseHex("9f01ff")).verdict());
        assertEquals(CborScan.Verdict.NON_CANONICAL, CborScan.scan(HexFormat.of().parseHex("a2616202616101")).verdict());
        assertEquals(CborScan.Verdict.NON_CANONICAL, CborScan.scan(HexFormat.of().parseHex("f7")).verdict());
        assertEquals(CborScan.Verdict.NON_CANONICAL, CborScan.scan(HexFormat.of().parseHex("fa3f800000")).verdict());
        assertEquals(CborScan.Verdict.NON_CANONICAL, CborScan.scan(HexFormat.of().parseHex("62c328")).verdict());
        // not well-formed: reserved additional information, a stray break, truncation
        assertEquals(CborScan.Verdict.MALFORMED, CborScan.scan(HexFormat.of().parseHex("1c")).verdict());
        assertEquals(CborScan.Verdict.MALFORMED, CborScan.scan(HexFormat.of().parseHex("ff")).verdict());
        assertEquals(CborScan.Verdict.MALFORMED, CborScan.scan(HexFormat.of().parseHex("8201")).verdict());
        // malformed anywhere wins over a non-canonical feature earlier in the frame
        assertEquals(CborScan.Verdict.MALFORMED, CborScan.scan(HexFormat.of().parseHex("821801ff")).verdict());
        // canonical
        assertEquals(CborScan.Verdict.CANONICAL, CborScan.scan(HexFormat.of().parseHex("a2616101616202")).verdict());
    }

    @Test
    void nestingPastTheBoundIsRefused() {
        byte[] deep = new byte[70];
        java.util.Arrays.fill(deep, (byte) 0x81);
        deep[69] = 0x01;
        assertEquals(CborScan.Verdict.TOO_DEEP, CborScan.scan(deep).verdict());
        assertEquals("invalid_request", Boundary.receive(deep).code());
        byte[] ok = new byte[64];
        java.util.Arrays.fill(ok, (byte) 0x81);
        ok[63] = 0x01;
        assertEquals(CborScan.Verdict.CANONICAL, CborScan.scan(ok).verdict(), "63 arrays + a leaf is depth 64");
    }
}
