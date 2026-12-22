package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.entitycore.protocol.codec.CanonicalCbor;
import org.entitycore.protocol.codec.EcfValue;
import org.junit.jupiter.api.Test;

/**
 * §4.11 pre-admission refusals, over a real session: every refused frame is ANSWERED with its
 * cause's code (never dropped, never a bare close), a refusal at the receive boundary carries no
 * {@code request}, and the session keeps serving. Re-expresses the old PreAdmissionTest (cause →
 * code; truncation vs a clean end; the decode boundary; a non-EXECUTE root answered; framing
 * refusals coded) over the channel the 0.8.4.15 text runs every frame on.
 */
final class PreAdmissionTest {

    private static Envelope next(LinkedBlockingQueue<Envelope> q) throws Exception {
        Envelope e = q.poll(10, TimeUnit.SECONDS);
        assertNotNull(e, "a coded frame, not a drop");
        return e;
    }

    private static String code(Envelope e) {
        return V.text(V.get(V.get(e.root().field("result"), "data"), "code"));
    }

    private static int status(Envelope e) {
        return V.uint(e.root().field("status")).intValue();
    }

    @Test
    void eachRefusedFrameIsAnsweredWithItsCausesCodeAndTheSessionSurvives() throws Exception {
        try (TestNet n = TestNet.start(0x61, 0x62, true, false)) {
            LinkedBlockingQueue<Envelope> q = new LinkedBlockingQueue<>();
            n.session.responseTap = q::add;

            // (a1) whole but undecodable → 400 invalid_request, no request, request_id ""
            n.session.writeRaw(new byte[] {(byte) 0xa1, 0x00});
            Envelope a1 = next(q);
            assertEquals(400, status(a1));
            assertEquals("invalid_request", code(a1));
            assertNull(a1.root().present("request"));
            assertEquals("", a1.root().text("request_id"));

            // (b) a third root type → 400 invalid_request; it passed the boundary, so it is named
            Envelope third = new Envelope(Entity.make("primitive/any", V.obj("request_id", "x-1")));
            n.session.writeRaw(third.encode());
            Envelope b = next(q);
            assertEquals("invalid_request", code(b));
            assertEquals("x-1", b.root().text("request_id"));
            assertNotNull(b.root().present("request"));

            // (d) a mis-keyed included entry → 400 hash_mismatch, no request
            Entity root = Entity.make("system/protocol/execute", V.obj("request_id", "x-2"));
            Entity other = Entity.make("test/a", V.obj("n", 1L));
            EcfValue.Map mis = EcfValue.Map.of("root", root.toCbor(), "included",
                    EcfValue.Map.of(V.b(root.hash()), other.toCbor()));
            n.session.writeRaw(CanonicalCbor.encode(mis));
            Envelope d = next(q);
            assertEquals("hash_mismatch", code(d));
            assertNull(d.root().present("request"));
            assertEquals("x-2", d.root().text("request_id"));

            // the session still serves an honest request (stream synchronized, no close)
            TestNet.Reply ok = n.call(n.tree(), "get", TestNet.empty(), null);
            assertEquals(200, ok.status());
        }
    }

    @Test
    void anOversizeFrameIs413AndTheSessionKeepsServing() throws Exception {
        Peer.Config d = Peer.Config.defaults();
        Peer server = Peer.create(TestNet.seed(0x63), new Peer.Config(true, false, d.skewMs(), 4096));
        try (Host.Listener l = Host.listen(server, 0)) {
            Peer client = Peer.create(TestNet.seed(0x64), Peer.Config.defaults());
            Session s = Session.dial(client, "127.0.0.1", l.port(), server.localPeer());
            LinkedBlockingQueue<Envelope> q = new LinkedBlockingQueue<>();
            s.responseTap = q::add;
            byte[] big = new byte[10_000];
            big[0] = (byte) 0xa0;
            s.writeRaw(big);
            Envelope r = next(q);
            assertEquals(413, status(r));
            assertEquals("payload_too_large", code(r));
            Envelope req = client.authored("/" + server.localPeer() + "/system/tree", "get",
                    TestNet.empty(), null, server.localPeer(), s.grantToken(),
                    List.of(s.grantSignature(), server.identity().peerEntity()), null);
            Envelope resp = s.request(req, 10_000);
            assertEquals(200, V.uint(resp.root().field("status")).intValue(), "the discarded frame kept the stream in step");
            s.close();
        }
    }

    @Test
    void assemblerDistinguishesACleanEndFromTruncation() {
        Session.Assembler a = new Session.Assembler(16 * 1024 * 1024);
        assertTrue(a.feed(new byte[] {0, 0}).isEmpty());
        assertTrue(a.midFrame(), "a length prefix that never completes is truncation");
        Session.Assembler b = new Session.Assembler(16 * 1024 * 1024);
        List<Session.Assembler.Event> ev = b.feed(new byte[] {0, 0, 0, 1, (byte) 0xa0, 0, 0});
        assertEquals(1, ev.size());
        assertTrue(b.midFrame());
        Session.Assembler c = new Session.Assembler(16 * 1024 * 1024);
        assertEquals(1, c.feed(new byte[] {0, 0, 0, 0}).size(), "an empty frame is a frame");
        assertFalse(c.midFrame());
        Session.Assembler o = new Session.Assembler(8);
        List<Session.Assembler.Event> big = o.feed(new byte[] {0, 0, 0, 9, 1, 2, 3});
        assertEquals(9, big.get(0).oversize());
        assertEquals(1, o.feed(new byte[] {4, 5, 6, 7, 8, 9, 0, 0, 0, 1, (byte) 0xa0}).size(),
                "the oversize frame is discarded as it arrives and the next one assembles");
    }
}
