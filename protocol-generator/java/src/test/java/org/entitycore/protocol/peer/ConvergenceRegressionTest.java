package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * The rows the oracle caught at first contact, pinned at unit level so they cannot return:
 * {@code revoke}'s token is judged as a hash (width included, §4.11); {@code authenticate}'s
 * {@code grant.token} must decode (§4.7 step 4); a mistyped {@code deliver_token} is not a
 * core member-types refusal (A-JAVA-047); the assembler reports where each frame ends, which
 * §4.10(g)'s count needs.
 */
final class ConvergenceRegressionTest {

    @Test
    void revokeJudgesTheTokenAsAHash() throws Exception {
        try (TestNet n = TestNet.start(0x71, 0x72, true, false)) {
            String cap = "/" + n.server.localPeer() + "/system/capability";
            byte[][] malformed = {new byte[0], new byte[] {0}, new byte[32], new byte[34]};
            for (byte[] t : malformed) {
                Entity p = Entity.make("system/capability/revoke-request", V.obj("token", t));
                TestNet.Reply r = n.call(cap, "revoke", p, null);
                assertEquals(400, r.status(), "token of " + t.length + " bytes");
                assertEquals("invalid_params", r.code());
            }
            byte[] wellFormed = Entity.make("test/x", V.emptyMap()).hash();
            Entity ok = Entity.make("system/capability/revoke-request", V.obj("token", wellFormed));
            assertEquals(200, n.call(cap, "revoke", ok, null).status(), "control: a token naming no capability");
        }
    }

    @Test
    void authenticateGrantTokenMustDecode() {
        Identity me = TestNet.identity(0x73);
        Entity bad = Entity.make("system/protocol/connect/authenticate", V.obj(
                "peer_id", me.peerId(), "public_key", me.publicKey(), "key_type", "ed25519",
                "protocols", V.texts("entity-core/1.0"), "timestamp", 1L,
                "grant", V.obj("token", new byte[0])));
        assertNotNull(Session.authenticateStructure(bad));
        Entity good = Entity.make("system/protocol/connect/authenticate", V.obj(
                "peer_id", me.peerId(), "public_key", me.publicKey(), "key_type", "ed25519",
                "protocols", V.texts("entity-core/1.0"), "timestamp", 1L,
                "grant", V.obj("token", Entity.make("test/x", V.emptyMap()).hash())));
        assertNull(Session.authenticateStructure(good));
    }

    /*
     * core -C Am. 9 row 66 (oracle session_amend_d9_extension_member_not_core_typed): deliver_token
     * is a §3.2 member (system/hash) since 0.8.4.11, so member types judges it -- a value that is
     * not a hash is 400 invalid_request ahead of the signature. This test asserted the opposite
     * until 2026-12-21 (A-JAVA-047: "not judged", read as EXTENSION-INBOX's member); the ruling
     * took the other reading, and the test moved with it rather than being deleted.
     */
    @Test
    void deliverTokenIsJudgedAtCoreMemberTypes() {
        Entity params = Entity.make("primitive/any", V.emptyMap());
        Entity bad = Entity.make("system/protocol/execute", V.obj("request_id", "t", "uri", "system/tree",
                "operation", "get", "params", params.toCbor(), "deliver_token", 5L));
        Members.Fault f = Members.execute(bad);
        assertNotNull(f, "deliver_token: 5 is refused at member types");
        assertEquals("invalid_request", f.code());
        Entity good = Entity.make("system/protocol/execute", V.obj("request_id", "t", "uri", "system/tree",
                "operation", "get", "params", params.toCbor(), "deliver_token", params.hash()));
        assertNull(Members.execute(good), "CONTROL: a deliver_token that is a system/hash is typed");
    }

    @Test
    void assemblerReportsWhereEachFrameEnds() {
        Session.Assembler a = new Session.Assembler(1 << 20);
        List<Session.Assembler.Event> ev = a.feed(new byte[] {0, 0, 0, 1, (byte) 0xa0, 0, 0, 0, 2, 1, 2, 9, 9});
        assertEquals(2, ev.size());
        assertEquals(5, ev.get(0).endOffset(), "first frame: 4-byte prefix + 1 byte");
        assertEquals(11, ev.get(1).endOffset(), "second frame ends before the trailing bytes");
    }
}
