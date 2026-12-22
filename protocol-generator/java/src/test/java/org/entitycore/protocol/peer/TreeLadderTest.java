package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.entitycore.protocol.codec.EcfValue;
import org.junit.jupiter.api.Test;

/**
 * §3.3's resource ladder and §6.3's subject and listing rules, driven OVER THE WIRE through a real
 * {@code ecs} session. Re-expresses the old {@code TreeLadderTest}'s three tests; the one row the
 * 0.8.4.15 text moved (an unmatchable caller exclude) is marked where it is asserted.
 */
final class TreeLadderTest {

    @Test
    void ladderAnswersEachRowWithItsOwnCode() throws Exception {
        try (TestNet n = TestNet.start(0x51, 0x52, true, false)) {
            String tree = n.tree();
            TestNet.Reply absent = n.call(tree, "get", TestNet.empty(), null);
            assertEquals(200, absent.status());
            assertEquals("system/tree/listing", absent.result().type());

            TestNet.Reply self = n.call(tree, "get", TestNet.empty(), TestNet.resource(List.of("app/a"), List.of("app/a")));
            assertEquals(400, self.status());
            assertEquals("path_required", self.code());

            TestNet.Reply amb = n.call(tree, "get", TestNet.empty(), TestNet.resource(List.of("app/a", "app/b"), null));
            assertEquals("ambiguous_resource", amb.code());

            TestNet.Reply pat = n.call(tree, "get", TestNet.empty(), TestNet.resource(List.of("system/type/*"), null));
            assertEquals("malformed_resource", pat.code());

            // MOVED BY THE TEXT: an exclude that canonicalizes to NEVER_MATCH is refused at §6.5's
            // resource admission, 400 invalid_path (it was answered 200, carving out nothing).
            TestNet.Reply unmatchable = n.call(tree, "get", TestNet.empty(),
                    TestNet.resource(List.of("system/type/"), List.of("../nope")));
            assertEquals(400, unmatchable.status());
            assertEquals("invalid_path", unmatchable.code());

            assertEquals("path_required", n.call(tree, "put", TestNet.empty(), null).code());
            assertEquals("path_required", n.call(tree, "put", TestNet.empty(),
                    TestNet.resource(List.of("app/a"), List.of("app/a"))).code());
            assertEquals("ambiguous_resource", n.call(tree, "put", TestNet.empty(),
                    TestNet.resource(List.of("app/a", "app/b"), null)).code());
            assertEquals("malformed_resource", n.call(tree, "put", TestNet.empty(),
                    TestNet.resource(List.of("app/a/"), null)).code());

            TestNet.Reply bogus = n.call(tree, "bogusop", TestNet.empty(), null);
            assertEquals(501, bogus.status());
            assertEquals("unsupported_operation", bogus.code());
        }
    }

    @Test
    void ladderSelectsTheSubjectFromTheEffectiveSet() throws Exception {
        try (TestNet n = TestNet.start(0x53, 0x54, true, false)) {
            String remote = n.server.localPeer();
            n.server.store().bind("/" + remote + "/app/sel/a", Entity.make("test/a", V.emptyMap()));
            n.server.store().bind("/" + remote + "/app/sel/b", Entity.make("test/b", V.emptyMap()));
            TestNet.Reply r = n.call(n.tree(), "get", TestNet.empty(),
                    TestNet.resource(List.of("app/sel/a", "app/sel/b"), List.of("app/sel/a")));
            assertEquals(200, r.status());
            assertNotNull(r.result());
            assertEquals("test/b", r.result().type(), "targets[0] would have answered test/a");
        }
    }

    @Test
    void listingOmitsEntriesTheCallersCapabilityExcludes() throws Exception {
        try (TestNet n = TestNet.start(0x55, 0x56, true, false)) {
            String base = "/" + n.server.localPeer() + "/app/list";
            n.server.store().bind(base + "/a", Entity.make("test/leaf", V.emptyMap()));
            n.server.store().bind(base + "/b", Entity.make("test/leaf", V.emptyMap()));
            Entity[] wide = n.requestCap(TestNet.grant(List.of("system/tree"), List.of("app/list/*", "app/list/"), List.of("get")));
            Entity[] narrow = n.requestCap(TestNet.grant(List.of("system/tree"), List.of("app/list/a", "app/list/"), List.of("get")));
            assertEquals(List.of("a", "b"), names(n.callWith(wide, n.tree(), "get", TestNet.empty(),
                    TestNet.resource(List.of("app/list/"), null))));
            TestNet.Reply nr = n.callWith(narrow, n.tree(), "get", TestNet.empty(),
                    TestNet.resource(List.of("app/list/"), null));
            assertEquals(List.of("a"), names(nr), "an entry the capability does not cover is omitted");
            assertEquals(1, nr.result().uint("count").intValue(), "count follows the FILTERED total");
        }
    }

    @Test
    void putAdmitsWritesCasAndRemovals() throws Exception {
        try (TestNet n = TestNet.start(0x57, 0x58, true, false)) {
            Entity e = Entity.make("test/doc", V.obj("v", 1L));
            EcfValue res = TestNet.resource(List.of("app/doc"), null);
            Entity put = Entity.make("system/tree/put-request", V.obj("entity", e.toCbor()));
            TestNet.Reply w = n.call(n.tree(), "put", put, res);
            assertEquals(200, w.status());
            TestNet.Reply g = n.call(n.tree(), "get", TestNet.empty(), res);
            assertEquals(e, g.result(), "get returns the entity put, byte-identical");
            // CAS-create on a bound path → 409; ZERO_HASH on an unbound one → 200
            Entity cas = Entity.make("system/tree/put-request", V.obj("entity", e.toCbor(), "expected_hash", new byte[33]));
            assertEquals(409, n.call(n.tree(), "put", cas, res).status());
            assertEquals(200, n.call(n.tree(), "put", cas, TestNet.resource(List.of("app/doc2"), null)).status());
            // a mis-hashed entity → 400 hash_mismatch; a malformed one → invalid_request
            EcfValue bad = V.with(e.toCbor(), "content_hash", V.b(Entity.make("x/y", V.emptyMap()).hash()));
            assertEquals("hash_mismatch", n.call(n.tree(), "put",
                    Entity.make("system/tree/put-request", V.obj("entity", bad)), res).code());
            assertEquals("invalid_request", n.call(n.tree(), "put",
                    Entity.make("system/tree/put-request", V.obj("entity", V.obj("type", "x"))), res).code());
            // removal: 200 at a bound path, then 404
            Entity rm = Entity.make("system/tree/put-request", V.emptyMap());
            assertEquals(200, n.call(n.tree(), "put", rm, res).status());
            assertEquals(404, n.call(n.tree(), "put", rm, res).status());
            assertEquals(404, n.call(n.tree(), "get", TestNet.empty(), res).status());
        }
    }

    private static List<String> names(TestNet.Reply r) {
        assertEquals(200, r.status(), r.code());
        List<String> out = new ArrayList<>();
        for (EcfValue.Map.Entry e : V.map(r.result().field("entries")).entries()) {
            out.add(V.text(e.key()));
        }
        Collections.sort(out);
        return out;
    }
}
