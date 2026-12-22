package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * Two MUSTs the text-only build did not reach and no oracle row checks (2026-12-10): §3.13's
 * session record, and §6.2 *Withdrawal*'s naming of every root granted to an identity. Each
 * was shown red here with its code removed.
 */
final class CatchUpGapsTest {

    private static List<Store.Row> connections(Peer p, String remote) {
        return p.store().list("/" + p.localPeer() + "/system/connection/" + remote + "/");
    }

    @Test
    void aSessionRecordLivesExactlyAsLongAsItsSession() throws Exception {
        TestNet n = TestNet.start(0x51, 0x52, false, false);
        String clientId = n.client.localPeer();
        try {
            List<Store.Row> rows = connections(n.server, clientId);
            assertEquals(1, rows.size(), "the responder records the established session");
            Entity rec = n.server.store().getAt("/" + n.server.localPeer() + "/system/connection/" + clientId
                    + "/" + rows.get(0).name());
            assertNotNull(rec);
            assertEquals("ecs", V.text(V.get(rec.field("parameters"), "channel")), "parameters.channel is required");
            assertEquals(1, connections(n.client, n.server.localPeer()).size(), "and so does the dialer");
        } finally {
            n.close();
        }
        long until = System.currentTimeMillis() + 10_000;
        while (!connections(n.server, clientId).isEmpty() && System.currentTimeMillis() < until) {
            Thread.sleep(50);
        }
        assertTrue(connections(n.server, clientId).isEmpty(), "the record is removed when the session ends");
    }

    private static Set<String> named(Withdrawal.Naming n) {
        Set<String> out = new HashSet<>();
        for (Entity e : n.roots()) {
            out.add(Hashes.hex(e.rawHash()));
        }
        return out;
    }

    @Test
    void withdrawalNamesEveryUnrevokedRootOfAnIdentity() throws Exception {
        Peer p = Peer.create(TestNet.seed(0x61), Peer.Config.defaults());
        Identity y = TestNet.identity(0x62);
        Identity x = TestNet.identity(0x63);
        Entity r1 = p.handshakeGrant(y.peerEntity(), y.peerId()).token();
        Entity r2 = p.handshakeGrant(y.peerEntity(), y.peerId()).token();
        Entity rx = p.handshakeGrant(x.peerEntity(), x.peerId()).token();
        Withdrawal.Naming n = Withdrawal.rootsFor(p, y.identityHash());
        assertTrue(n.complete());
        assertTrue(named(n).containsAll(List.of(Hashes.hex(r1.rawHash()), Hashes.hex(r2.rawHash()))));
        assertFalse(named(n).contains(Hashes.hex(rx.rawHash())), "another identity's root");
        p.store().bind(Caps.revocationPath(p.localPeer(), r1.rawHash()), Entity.make("primitive/any", V.emptyMap()));
        assertFalse(named(Withdrawal.rootsFor(p, y.identityHash())).contains(Hashes.hex(r1.rawHash())),
                "a revoked root is not named");
    }

    @Test
    void withdrawalReachesARootThroughAStoredMintedUnderChain() throws Exception {
        Peer p = Peer.create(TestNet.seed(0x64), Peer.Config.defaults());
        Identity y = TestNet.identity(0x65);
        Entity root = p.handshakeGrant(y.peerEntity(), y.peerId()).token();
        p.store().unbind(Caps.issuedPath(p.localPeer(), root.rawHash()));  // the record is gone
        p.store().putEntity(root);                                           // the root stays held
        Entity grant = Entity.make("system/capability/token", V.obj(
                "granter", p.identity().identityHash(), "grantee", p.identity().identityHash(),
                "grants", V.arr(List.of()), "created_at", 1L, "minted_under", root.rawHash()));
        p.store().bind("/" + p.localPeer() + "/system/capability/grants/app/h", grant);
        assertTrue(named(Withdrawal.rootsFor(p, y.identityHash())).contains(Hashes.hex(root.rawHash())));
    }

    @Test
    void withdrawalReportsWhatItCouldNotJudge() throws Exception {
        Peer p = Peer.create(TestNet.seed(0x66), Peer.Config.defaults());
        Identity y = TestNet.identity(0x67);
        Entity bad = Entity.make("system/capability/token", V.obj("grantee", y.identityHash(), "minted_under", "x"));
        p.store().bind("/" + p.localPeer() + "/system/capability/grants/app/bad", bad);
        Withdrawal.Naming n = Withdrawal.rootsFor(p, y.identityHash());
        assertFalse(n.complete());
        assertTrue(n.unjudged().stream().anyMatch(s -> s.endsWith("/app/bad")), n.unjudged().toString());
    }
}
