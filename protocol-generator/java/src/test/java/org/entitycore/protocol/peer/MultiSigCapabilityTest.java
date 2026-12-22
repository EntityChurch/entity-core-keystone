package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.entitycore.protocol.codec.EcfValue;
import org.junit.jupiter.api.Test;

/**
 * §3.6 multi-signature roots (M3, M4, M6) through §5.5 {@code verify_capability_chain}.
 * Re-expresses the old MultiSigCapabilityTest's eight cases against {@link Caps}.
 */
final class MultiSigCapabilityTest {

    private static final long T = 1_800_000_000_000L;

    private static Entity multiSigCap(List<byte[]> signers, long threshold, byte[] grantee) {
        List<EcfValue> s = new ArrayList<>();
        for (byte[] b : signers) {
            s.add(V.b(b));
        }
        return Entity.make("system/capability/token", V.obj(
                "granter", V.obj("signers", V.arr(s), "threshold", threshold),
                "grantee", grantee,
                "grants", V.arr(List.of(TestNet.grant(List.of("system/tree"), List.of("system/type/*"), List.of("get")))),
                "created_at", T));
    }

    private static boolean allows(String local, Entity cap, Entity... inc) {
        List<Entity> all = new ArrayList<>(List.of(inc));
        all.add(cap);
        Caps.Resolver r = Caps.over(all);
        Caps.Chain c = Caps.collect(cap, r);
        if (c.error() != null) {
            return false;
        }
        return Caps.verifyChain(c.links(), r, local, T, 30_000, true, false, Identity.CRYPTO).allowed();
    }

    @Test
    void multiSigKofN() throws Exception {
        Identity id1 = Identity.ofSeed(TestNet.seed(0x11));
        Identity id2 = Identity.ofSeed(TestNet.seed(0x22));
        Identity id3 = Identity.ofSeed(TestNet.seed(0x33));
        String local = id1.peerId();
        byte[] grantee = id1.identityHash();
        List<byte[]> signers = List.of(id1.identityHash(), id2.identityHash(), id3.identityHash());
        Entity p1 = id1.peerEntity();
        Entity p2 = id2.peerEntity();
        Entity p3 = id3.peerEntity();

        Entity cap = multiSigCap(signers, 2, grantee);
        assertTrue(allows(local, cap, p1, p2, p3, id1.sign(cap), id2.sign(cap)), "2-of-3, local signed");
        assertFalse(allows(local, cap, p1, p2, p3, id1.sign(cap)), "1-of-3 below threshold");
        assertFalse(allows(local, cap, p1, p2, p3, id2.sign(cap), id3.sign(cap)),
                "the local peer listed but not signed: root trust (M6)");

        Entity noLocal = multiSigCap(List.of(id2.identityHash(), id3.identityHash()), 2, grantee);
        assertFalse(allows(local, noLocal, p2, p3, id2.sign(noLocal), id3.sign(noLocal)), "local peer not in signers (M6)");

        Entity t1 = multiSigCap(signers, 1, grantee);
        assertFalse(allows(local, t1, p1, p2, p3, id1.sign(t1), id2.sign(t1)), "threshold 1 (M3)");

        Entity dup = multiSigCap(List.of(id1.identityHash(), id1.identityHash()), 2, grantee);
        assertFalse(allows(local, dup, p1, id1.sign(dup)), "duplicate signers (M3)");

        Entity withParent = Entity.make("system/capability/token", V.obj(
                "granter", V.obj("signers", V.arr(List.of(V.b(id1.identityHash()), V.b(id2.identityHash()))), "threshold", 2L),
                "grantee", grantee, "parent", cap.hash(), "created_at", T));
        assertFalse(allows(local, withParent, p1, p2, cap, id1.sign(withParent), id2.sign(withParent)),
                "multi-sig is root-only (M3)");

        Entity single = Entity.make("system/capability/token", V.obj(
                "granter", id1.identityHash(), "grantee", id1.identityHash(), "created_at", T,
                "grants", V.arr(List.of(TestNet.grant(List.of("system/tree"), List.of("system/type/*"), List.of("get"))))));
        assertTrue(allows(local, single, p1, id1.sign(single)), "a single-sig root still verifies");

        // a signer whose key_type this peer does not verify is not counted, and nothing is refused for it (§1.5)
        Entity alien = Entity.make("system/peer", V.obj("public_key", new byte[1952], "key_type", "ml-dsa-65"));
        Entity withAlien = multiSigCap(List.of(id1.identityHash(), alien.hash()), 2, grantee);
        assertFalse(allows(local, withAlien, p1, alien, id1.sign(withAlien)), "an unverifiable signer is not counted");
        assertEquals(true, allows(local, cap, p1, p2, p3, alien, id1.sign(cap), id2.sign(cap)));
    }
}
