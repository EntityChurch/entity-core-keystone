package org.entitycore.protocol.session;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.entitycore.protocol.conformance.Json;
import org.junit.jupiter.api.Test;

/**
 * The session corpus ({@code shared/test-vectors/session/session-vectors.json}, ENTITY-CHANNEL-ECS
 * §2–§3) replayed byte for byte from BOTH ends: the prologue, M1, {@code h} after M1, M2, the
 * binding {@code h}, both {@code Split()} keys, the retry prologue's derivation, and every
 * transport message in order. The seeded ML-KEM path (A-JAVA-012) and the nonce encoding
 * (A-JAVA-013) are decided here.
 */
final class SessionVectorsTest {

    private static Map<String, Object> corpus() throws Exception {
        return Json.obj(Json.parse(Files.readString(
                Path.of("../shared/test-vectors/session/session-vectors.json"))));
    }

    private static byte[] h(Map<String, Object> m, String k) {
        return Json.hex(m.get(k));
    }

    @Test
    void handshakeReplaysFromBothEnds() throws Exception {
        Map<String, Object> c = corpus();
        Map<String, Object> in = Json.obj(c.get("inputs"));
        Map<String, Object> hs = Json.obj(c.get("handshake"));
        assertEquals(Noise.SUITE, in.get("suite"));
        byte[] offer = h(in, "offer");
        assertArrayEquals(offer, Ecs.offer(List.of(Noise.SUITE)), "the offer as this peer sends it");
        byte[] prologue = Ecs.prologue(offer, null);
        assertArrayEquals(h(hs, "prologue"), prologue);

        Ecs.InitiatorState st = Ecs.writeM1(prologue,
                new Ecs.Fixed(h(in, "initiator_x25519_private"), h(in, "initiator_mlkem768_seed_d_z"), null));
        assertArrayEquals(h(hs, "m1"), st.m1, "M1");
        assertEquals(1216, st.m1.length);
        assertArrayEquals(h(hs, "h_after_m1"), st.h(), "h after M1 (initiator)");

        Ecs.ResponderResult r = Ecs.respondM2(prologue, h(hs, "m1"),
                new Ecs.Fixed(h(in, "responder_x25519_private"), null, h(in, "responder_encaps_m")));
        assertArrayEquals(h(hs, "h_after_m1"), r.hAfterM1(), "h after M1 (responder)");
        assertArrayEquals(h(hs, "m2"), r.m2(), "M2");
        assertEquals(1152, r.m2().length);
        assertArrayEquals(h(hs, "h"), r.keys().binding(), "binding h (responder)");
        assertArrayEquals(h(hs, "k1"), r.keys().recvKey(), "k1 is initiator→responder");
        assertArrayEquals(h(hs, "k2"), r.keys().sendKey(), "k2 is responder→initiator");

        Ecs.Keys ik = Ecs.readM2(st, h(hs, "m2"));
        assertArrayEquals(h(hs, "h"), ik.binding(), "binding h (initiator)");
        assertArrayEquals(h(hs, "k1"), ik.sendKey());
        assertArrayEquals(h(hs, "k2"), ik.recvKey());
    }

    @Test
    void retryPrologueDerivation() throws Exception {
        Map<String, Object> c = corpus();
        Map<String, Object> in = Json.obj(c.get("inputs"));
        Map<String, Object> rt = Json.obj(c.get("retry_k1"));
        byte[] prologue = Ecs.prologue(h(in, "offer"), 1);
        assertArrayEquals(h(rt, "prologue"), prologue);
        Ecs.InitiatorState st = Ecs.writeM1(prologue,
                new Ecs.Fixed(h(in, "initiator_x25519_private"), h(in, "initiator_mlkem768_seed_d_z"), null));
        assertArrayEquals(h(rt, "m1"), st.m1);
        assertArrayEquals(h(rt, "h_after_m1"), st.h());
        Ecs.ResponderResult r = Ecs.respondM2(prologue, st.m1,
                new Ecs.Fixed(h(in, "responder_x25519_private"), null, h(in, "responder_encaps_m")));
        assertArrayEquals(h(rt, "m2"), r.m2());
        assertArrayEquals(h(rt, "h"), r.keys().binding());
        assertArrayEquals(h(rt, "k1"), r.keys().recvKey());
        assertArrayEquals(h(rt, "k2"), r.keys().sendKey());
    }

    @Test
    void transportMessagesReplayInBothDirections() throws Exception {
        Map<String, Object> c = corpus();
        Map<String, Object> hs = Json.obj(c.get("handshake"));
        byte[] k1 = h(hs, "k1");
        byte[] k2 = h(hs, "k2");
        ByteArrayOutputStream iOut = new ByteArrayOutputStream();
        ByteArrayOutputStream rOut = new ByteArrayOutputStream();
        Ecs.Channel initiator = new Ecs.Channel(new ByteArrayInputStream(new byte[0]), iOut, new Ecs.Keys(k1, k2, h(hs, "h")));
        Ecs.Channel responder = new Ecs.Channel(new ByteArrayInputStream(new byte[0]), rOut, new Ecs.Keys(k2, k1, h(hs, "h")));
        ByteArrayOutputStream i2r = new ByteArrayOutputStream();
        ByteArrayOutputStream r2i = new ByteArrayOutputStream();
        for (Object o : Json.arr(c.get("transport"))) {
            Map<String, Object> row = Json.obj(o);
            boolean fromInitiator = row.get("dir").equals("i2r");
            ByteArrayOutputStream sink = fromInitiator ? iOut : rOut;
            int before = sink.size();
            (fromInitiator ? initiator : responder).send(((Long) row.get("type")).intValue(), h(row, "body"));
            byte[] written = Arrays.copyOfRange(sink.toByteArray(), before, sink.size());
            assertArrayEquals(h(row, "t"), written, "transport row " + row);
            (fromInitiator ? i2r : r2i).writeBytes(written);
        }
        // and every row decrypts at the other end, in order
        Ecs.Channel rRead = new Ecs.Channel(new ByteArrayInputStream(i2r.toByteArray()), new ByteArrayOutputStream(),
                new Ecs.Keys(k2, k1, h(hs, "h")));
        Ecs.Channel iRead = new Ecs.Channel(new ByteArrayInputStream(r2i.toByteArray()), new ByteArrayOutputStream(),
                new Ecs.Keys(k1, k2, h(hs, "h")));
        for (Object o : Json.arr(c.get("transport"))) {
            Map<String, Object> row = Json.obj(o);
            Ecs.Message m = (row.get("dir").equals("i2r") ? rRead : iRead).receive();
            assertEquals(((Long) row.get("type")).intValue(), m.type());
            assertArrayEquals(h(row, "body"), m.body());
        }
        assertNull(rRead.receive(), "a clean end between messages");
    }

    @Test
    void aTamperedTransportMessageEndsTheSessionWithNoByte() throws Exception {
        Map<String, Object> c = corpus();
        Map<String, Object> hs = Json.obj(c.get("handshake"));
        byte[] t = h(Json.obj(Json.arr(c.get("transport")).get(0)), "t");
        t[t.length - 1] ^= 1;
        Ecs.Channel r = new Ecs.Channel(new ByteArrayInputStream(t), new ByteArrayOutputStream(),
                new Ecs.Keys(h(hs, "k2"), h(hs, "k1"), h(hs, "h")));
        assertThrows(Ecs.NoByte.class, r::receive);
    }

    @Test
    void encapsulationKeyCheck() throws Exception {
        Map<String, Object> c = corpus();
        byte[] m1 = h(Json.obj(c.get("handshake")), "m1");
        byte[] ek = Arrays.copyOfRange(m1, 32, 32 + Noise.EK_LEN);
        assertEquals(true, Noise.ekCheck(ek));
        byte[] bad = ek.clone();
        bad[0] = (byte) 0xff;
        bad[1] = (byte) 0x0f;           // first coefficient 4095 ≥ q
        assertEquals(false, Noise.ekCheck(bad));
        assertEquals(false, Noise.ekCheck(Arrays.copyOf(ek, 1183)));
    }
}
