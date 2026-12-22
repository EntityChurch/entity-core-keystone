package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.entitycore.protocol.codec.EcfValue;
import org.junit.jupiter.api.Test;

/**
 * core 0.8.4.18 folds -N: "a mint at a caller's request passes on no more than the capability
 * could". Read as text in protocol-generator/shared/spec-data/v0.8.4.18/ENTITY-CORE-PROTOCOL.md:
 * §5.7 mint_caveats, §6.2 rule 4, request steps 2a and 4, configure's Order, register's
 * pseudocode, §4.4's handshake paragraph. The rows rust, python and c carry (catch-up 2026-12-21).
 *
 *   U  Caps.mintCaveats itself, F372's overflow row included (ours: admitted).
 *   R  request step 2a through Peer.dispatch: 403 capability_denied before step 3 unless the ask
 *      is empty (minted, depth 0); what remains is carried; the lifetime within the ttl.
 *   G  register and configure under a denying chain; the grant carries no caveats, ttl-clamped.
 *   H  the handshake under an entry configured under a depth-2 chain carries depth 1.
 * PLANTS (src/ edit, mvn test, src/ restored): P-N-OFF0, P-N-DEN0, P-N-REQ, P-N-EMPTY, P-N-REGD,
 * P-N-HS.
 */
final class NMintCaveatsTest {

    private static EcfValue.Map scope(String v) {
        return V.obj("include", V.texts(v));
    }

    private static EcfValue grant(String h, String r) {
        return V.obj("handlers", scope(h), "resources", scope(r), "operations", scope("*"));
    }

    private static EcfValue.Map cav(Object... kvs) {
        return V.obj(kvs);
    }

    private static Entity link(EcfValue.Map caveats) {
        return Entity.make("system/capability/token", V.obj("created_at", 1L, "delegation_caveats", caveats));
    }

    private static Object[] carry(Entity... chain) {
        Caps.MintCarry c = Caps.mintCaveats(List.of(chain), 1_000_000_000_000L, 5000);
        return new Object[] {c.denied(), c.ttl(), c.depth()};
    }

    private static Object[] want(boolean denied, Long ttl, Long depth) {
        return new Object[] {denied, ttl == null ? null : BigInteger.valueOf(ttl), depth == null ? null : BigInteger.valueOf(depth)};
    }

    @Test
    void nUMintCaveats() {
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(false, null, null), carry(link(null), link(null)));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(false, null, 1L), carry(link(cav("max_delegation_depth", 2L)), link(null)));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(false, null, 0L), carry(link(cav("max_delegation_depth", 1L)), link(null)));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(true, null, 0L), carry(link(cav("max_delegation_depth", 0L))));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(false, null, 0L), carry(link(null), link(cav("max_delegation_depth", 2L)), link(null)));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(false, null, 1L), carry(link(null), link(cav("max_delegation_depth", 3L)), link(null)));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(true, null, 0L), carry(link(null), link(cav("max_delegation_depth", 1L)), link(null)));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(false, null, 0L), carry(link(cav("max_delegation_depth", 5L)), link(cav("max_delegation_depth", 2L))));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(true, null, 0L), carry(link(cav("no_delegation", Boolean.TRUE))));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(false, 30000L, null), carry(link(cav("max_delegation_ttl", 60000L)), link(cav("max_delegation_ttl", 30000L))));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(true, 5000L, 0L), carry(link(cav("no_delegation", Boolean.TRUE, "max_delegation_ttl", 5000L))));
        org.junit.jupiter.api.Assertions.assertArrayEquals(want(true, null, 0L), carry(link(cav("x_unknown", Boolean.TRUE))));
        Caps.MintCarry over = Caps.mintCaveats(List.of(link(cav("max_delegation_ttl", V.UINT64_MAX))), 1_000_000_000_000L, 5000);
        assertEquals(false, over.denied(), "F372: created_at + ttl overflows -> admitted");
    }

    /** A request by the peer itself under a self-granted, recorded root carrying {@code caveats}. */
    private static Outcome send(Peer p, EcfValue.Map caveats, List<EcfValue> held, String rel, String op,
                                Entity params, EcfValue resource) {
        Entity cap = Entity.make("system/capability/token", V.obj(
                "granter", p.identity().identityHash(), "grantee", p.identity().identityHash(),
                "grants", V.arr(held), "created_at", p.now() - 1000, "delegation_caveats", caveats));
        p.recordIssuance(cap);
        String uri = "/" + p.localPeer() + "/" + rel;
        Envelope env = p.authored(uri, op, params, resource, p.localPeer(), cap, List.of(p.identity().sign(cap)),
                BigInteger.valueOf(p.now() + 60_000));
        return p.dispatch(null, env);
    }

    private static String code(Outcome o) {
        return o.result() == null ? null : o.result().text("code");
    }

    private static Entity minted(Outcome o) {
        byte[] th = o.result() == null ? null : o.result().bytes("token");
        if (th == null || o.included() == null) {
            return null;
        }
        for (Entity e : o.included()) {
            if (e.sameHash(th)) {
                return e;
            }
        }
        return null;
    }

    private static BigInteger depth(Entity t) {
        if (t == null) {
            return null;
        }
        EcfValue.Map c = V.map(t.present("delegation_caveats"));
        return c == null ? null : V.uint(V.present(c, "max_delegation_depth"));
    }

    private static Outcome ask(Peer p, EcfValue.Map caveats, List<EcfValue> grants) {
        List<EcfValue> held = new ArrayList<>(List.of(grant("app/*", "app/*"), grant("system/capability", "*")));
        return send(p, caveats, held, "system/capability", "request",
                Entity.make("system/capability/request", V.obj("grants", V.arr(grants))), null);
    }

    @Test
    void nRRequest() throws Exception {
        Peer p = Peer.create(TestNet.seed(0x52), Peer.Config.defaults());
        EcfValue narrow = grant("app/*", "app/*");
        Outcome o = ask(p, cav("no_delegation", Boolean.TRUE), List.of(grant("other/*", "other/*")));
        assertEquals(403, o.status(), "ORDER: 2a precedes step 3");
        assertEquals("capability_denied", code(o));
        o = ask(p, cav("no_delegation", Boolean.TRUE), List.of(narrow));
        assertEquals(403, o.status());
        assertEquals("capability_denied", code(o));
        assertNull(minted(o));
        o = ask(p, cav("no_delegation", Boolean.TRUE), List.of());
        assertEquals(200, o.status(), "an empty ask is minted");
        assertEquals(BigInteger.ZERO, depth(minted(o)), "depth 0");
        o = ask(p, cav("max_delegation_depth", 2L), List.of(narrow));
        assertEquals(200, o.status());
        assertEquals(BigInteger.ONE, depth(minted(o)), "depth 2 -> 1");
        o = ask(p, cav("max_delegation_ttl", 60000L), List.of(narrow));
        Entity t = minted(o);
        assertNotNull(t);
        assertTrue(t.uint("expires_at").compareTo(t.uint("created_at").add(BigInteger.valueOf(60000))) <= 0);
        o = ask(p, cav("max_delegation_ttl", 0L), List.of(narrow));
        assertEquals(403, o.status());
        assertEquals("capability_expired", code(o));
        o = ask(p, null, List.of(narrow));
        assertEquals(200, o.status(), "CONTROL");
        assertNull(depth(minted(o)), "CONTROL: carries none");
    }

    private static Outcome reg(Peer p, EcfValue.Map caveats, String pattern, List<EcfValue> scope) {
        Entity req = Entity.make("system/handler/register-request", V.obj(
                "manifest", V.obj("name", pattern, "operations", V.obj("run", V.emptyMap())),
                "requested_scope", V.arr(scope)));
        return send(p, caveats, List.of(grant("*", "*")), "system/handler", "register", req,
                V.obj("targets", V.texts("system/handler/" + pattern)));
    }

    private static Outcome conf(Peer p, EcfValue.Map caveats, String pattern, List<EcfValue> grants) {
        return send(p, caveats, List.of(grant("*", "*")), "system/capability", "configure",
                Entity.make("system/capability/policy-entry", V.obj("peer_pattern", pattern, "grants", V.arr(grants))), null);
    }

    @Test
    void nGRegisterAndConfigure() throws Exception {
        Peer p = Peer.create(TestNet.seed(0x53), Peer.Config.defaults());
        EcfValue tget = grant("system/tree", "app/*");
        Outcome o = reg(p, cav("max_delegation_depth", 0L), "app/n/g1", List.of(tget));
        assertEquals(403, o.status(), "register under a denying chain");
        assertEquals("capability_denied", code(o));
        assertNull(p.store().getAt("/" + p.localPeer() + "/app/n/g1"), "nothing installed");
        o = reg(p, cav("max_delegation_depth", 0L), "app/n/g2", List.of());
        assertEquals(200, o.status(), "an empty grant scope: " + code(o));
        o = reg(p, cav("max_delegation_ttl", 60000L), "app/n/g3", List.of(tget));
        assertEquals(200, o.status(), "CONTROL: " + code(o));
        Entity g = p.store().getAt("/" + p.localPeer() + "/system/capability/grants/app/n/g3");
        assertNotNull(g);
        assertNull(g.present("delegation_caveats"), "the grant carries no caveats of its own");
        assertTrue(g.uint("expires_at").compareTo(g.uint("created_at").add(BigInteger.valueOf(60000))) <= 0, "ttl-clamped");
        o = conf(p, cav("max_delegation_depth", 0L), "default", List.of(tget));
        assertEquals(403, o.status(), "configure under a denying chain");
        assertEquals("capability_denied", code(o));
        o = conf(p, cav("max_delegation_depth", 0L), "default", List.of());
        assertEquals(200, o.status(), "configure: an empty entry: " + code(o));
    }

    @Test
    void nHHandshakeCarriesTheConfiguredChain() throws Exception {
        Peer p = Peer.create(TestNet.seed(0x54), Peer.Config.defaults());
        Identity y = TestNet.identity(0x55);
        Outcome o = conf(p, cav("max_delegation_depth", 2L), y.peerId(), List.of(grant("system/tree", "app/*")));
        assertEquals(200, o.status(), "configured: " + code(o));
        assertEquals(BigInteger.ONE, depth(p.handshakeGrant(y.peerEntity(), y.peerId()).token()), "depth 2 - 1");
    }
}
