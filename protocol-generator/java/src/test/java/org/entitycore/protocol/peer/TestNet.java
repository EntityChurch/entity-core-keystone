package org.entitycore.protocol.peer;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.entitycore.protocol.codec.EcfValue;

/**
 * A responder peer on a loopback {@code ecs} listener and an initiator peer with an established
 * session to it — real TCP, the real channel, the real handshake. The initiator presents the grant
 * {@code authenticate} delivered unless a test supplies another capability.
 */
final class TestNet implements AutoCloseable {
    final Peer server;
    final Host.Listener listener;
    final Peer client;
    final Session session;

    private TestNet(Peer server, Host.Listener listener, Peer client, Session session) {
        this.server = server;
        this.listener = listener;
        this.client = client;
        this.session = session;
    }

    static byte[] seed(int b) {
        byte[] s = new byte[32];
        java.util.Arrays.fill(s, (byte) b);
        return s;
    }

    static Identity identity(int b) {
        try {
            return Identity.ofSeed(seed(b));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static TestNet start(int serverSeed, int clientSeed, boolean openGrants, boolean validate) throws Exception {
        Peer.Config d = Peer.Config.defaults();
        Peer server = Peer.create(seed(serverSeed), new Peer.Config(openGrants, validate, d.skewMs(), d.maxFrame()));
        Host.Listener l = Host.listen(server, 0);
        Peer client = Peer.create(seed(clientSeed), new Peer.Config(false, validate, d.skewMs(), d.maxFrame()));
        Session s = Session.dial(client, "127.0.0.1", l.port(), server.localPeer());
        return new TestNet(server, l, client, s);
    }

    /** The response to one authored EXECUTE, and its decoded parts. */
    record Reply(Envelope env, int status, Entity result) {
        String code() {
            return result == null ? "" : (result.text("code") == null ? "" : result.text("code"));
        }
    }

    /** The capability the session's authenticate delivered, with what presenting it needs. */
    List<Entity> sessionCapBundle() {
        return List.of(session.grantSignature(), server.identity().peerEntity());
    }

    Reply call(String uri, String op, Entity params, EcfValue resource) throws Exception {
        return call(uri, op, params, resource, session.grantToken(), sessionCapBundle());
    }

    Reply call(String uri, String op, Entity params, EcfValue resource, Entity cap, List<Entity> extra)
            throws Exception {
        Envelope req = client.authored(uri, op, params, resource, server.localPeer(), cap, extra, null);
        return send(req);
    }

    Reply send(Envelope req) throws Exception {
        Envelope resp = session.request(req, 10_000);
        BigInteger st = V.uint(resp.root().field("status"));
        return new Reply(resp, st.intValue(), Entity.bind(resp.root().field("result")));
    }

    String tree() {
        return "/" + server.localPeer() + "/system/tree";
    }

    static EcfValue.Map resource(List<String> targets, List<String> exclude) {
        return V.obj("targets", V.texts(targets), "exclude", exclude == null ? null : V.texts(exclude));
    }

    static Entity empty() {
        return Entity.make("primitive/any", V.emptyMap());
    }

    static EcfValue grant(List<String> handlers, List<String> resources, List<String> ops) {
        return V.obj("handlers", V.obj("include", V.texts(handlers)),
                "resources", V.obj("include", V.texts(resources)),
                "operations", V.obj("include", V.texts(ops)));
    }

    /** {@code system/capability:request} a narrower capability; the token and its bundle. */
    Entity[] requestCap(EcfValue... grants) throws Exception {
        Entity params = Entity.make("system/capability/request", V.obj("grants", V.arr(List.of(grants))));
        Reply r = call("/" + server.localPeer() + "/system/capability", "request", params, null);
        if (r.status() != 200) {
            throw new IllegalStateException("request refused: " + r.status() + " " + r.code());
        }
        Entity token = r.env().get(r.result().bytes("token"));
        Entity sig = null;
        for (Entity e : r.env().included()) {
            if ("system/signature".equals(e.type()) && token.sameHash(e.bytes("target"))) {
                sig = e;
            }
        }
        return new Entity[] {token, sig};
    }

    Reply callWith(Entity[] cap, String uri, String op, Entity params, EcfValue resource) throws Exception {
        List<Entity> extra = new ArrayList<>(List.of(cap[1], server.identity().peerEntity()));
        return call(uri, op, params, resource, cap[0], extra);
    }

    @Override
    public void close() {
        session.close();
        listener.close();
    }
}
