package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.entitycore.protocol.codec.EcfValue;
import org.junit.jupiter.api.Test;

/**
 * S3: two Java peers over real loopback TCP and the {@code ecs} channel — the hybrid exchange,
 * both session proofs, {@code authenticate}, signed responses naming their requests, dispatch,
 * capability request, 8-way {@code request_id} demux (§6.11), and the extensibility hooks:
 * {@code register} (§6.13(a)), the emit pathway (§6.13(c)), {@code system/validate/echo}, and the
 * §6.13(b) outbound seam as a reentry back to the caller through {@code dispatch-outbound} under a
 * credential the caller minted (§1.4's presented arm).
 */
final class SmokeTest {

    private final List<Boolean> results = new ArrayList<>();

    private boolean check(String name, boolean ok) {
        results.add(ok);
        System.out.printf("  [%s] %s%n", ok ? "PASS" : "FAIL", name);
        return ok;
    }

    @Test
    void twoPeerLoopback() throws Exception {
        runCoreScenario();
        runExtensibilityScenario();
        long pass = results.stream().filter(Boolean::booleanValue).count();
        boolean all = pass == results.size();
        System.out.printf("%nSMOKE: %s (%d/%d)%n", all ? "PASS" : "FAIL", pass, results.size());
        assertTrue(all, "two-peer loopback must be all-PASS");
    }

    private void runCoreScenario() throws Exception {
        try (TestNet n = TestNet.start(0x11, 0x22, false, false)) {
            String remote = n.server.localPeer();
            System.out.println("Session (ecs) and authenticate:");
            check("session established, grant delivered", n.session.grantToken() != null && n.session.grantSignature() != null);
            check("the responder authenticated as the peer dialed", remote.equals(n.session.remotePeerId()));
            System.out.println("Dispatch:");
            check("unregistered path -> 404", n.call("/" + remote + "/does/not/exist", "noop", TestNet.empty(), null).status() == 404);
            TestNet.Reply get = n.call(n.tree(), "get", TestNet.empty(), TestNet.resource(List.of("system/handler/system/tree"), null));
            check("floor-granted tree get -> 200", get.status() == 200);
            check("it returns the system/handler/interface entity",
                    get.result() != null && get.result().type().equals("system/handler/interface"));
            check("the response names its request (§3.3)", get.env().root().present("request") != null);
            check("foreign namespace -> 400 invalid_request",
                    n.call("/" + n.client.localPeer() + "/system/tree", "get", TestNet.empty(), null).code().equals("invalid_request"));
            Entity req = Entity.make("system/capability/request", V.obj("grants", V.arr(List.of(
                    TestNet.grant(List.of("system/tree"), List.of("system/type/*"), List.of("get"))))));
            check("capability request -> 200", n.call("/" + remote + "/system/capability", "request", req, null).status() == 200);
            Entity tooWide = Entity.make("system/capability/request", V.obj("grants", V.arr(List.of(
                    TestNet.grant(List.of("system/tree"), List.of("*"), List.of("put"))))));
            check("a request past the caller's capability -> 403 scope_exceeds_authority",
                    n.call("/" + remote + "/system/capability", "request", tooWide, null).code().equals("scope_exceeds_authority"));
            System.out.println("Concurrency (request_id demux):");
            int k = 8;
            boolean[] oks = new boolean[k];
            Thread[] ts = new Thread[k];
            for (int i = 0; i < k; i++) {
                final int idx = i;
                ts[i] = Thread.ofVirtual().start(() -> {
                    try {
                        TestNet.Reply r = n.call(n.tree(), "get", TestNet.empty(),
                                TestNet.resource(List.of("system/handler/system/tree"), null));
                        oks[idx] = r.status() == 200 && r.result().type().equals("system/handler/interface");
                    } catch (Exception e) {
                        oks[idx] = false;
                    }
                });
            }
            int correlated = 0;
            for (int i = 0; i < k; i++) {
                ts[i].join();
                correlated += oks[i] ? 1 : 0;
            }
            check("8 interleaved requests each correlated -> " + correlated + "/8", correlated == k);
        }
    }

    private void runExtensibilityScenario() throws Exception {
        try (TestNet n = TestNet.start(0x33, 0x44, true, true)) {
            String remote = n.server.localPeer();
            AtomicInteger events = new AtomicInteger();
            n.server.store().register(ev -> {
                events.incrementAndGet();
                return true;
            });
            System.out.println("Extensibility (open grants + --validate):");
            Entity reg = Entity.make("system/handler/register-request",
                    V.obj("manifest", V.obj("name", "demo", "operations", V.obj("noop", V.emptyMap()))));
            TestNet.Reply r = n.call("/" + remote + "/system/handler", "register", reg,
                    TestNet.resource(List.of("system/handler/demo"), null));
            check("register -> 200 (live, not 501)", r.status() == 200);
            check("the emit pathway fired on register's writes", events.get() > 0);
            String base = "/" + remote + "/";
            check("five writes: handler, interface, grant, grant signature",
                    n.server.store().getAt(base + "demo") != null
                            && n.server.store().getAt(base + "system/handler/demo") != null
                            && n.server.store().getAt(base + "system/capability/grants/demo") != null
                            && n.server.store().getAt(base + "system/signature/"
                                    + n.server.store().getAt(base + "system/capability/grants/demo").hex()) != null);
            check("a registered handler with no body -> 501 after permission",
                    n.call(base + "demo", "noop", TestNet.empty(), null).status() == 501);
            TestNet.Reply un = n.call("/" + remote + "/system/handler", "unregister", TestNet.empty(),
                    TestNet.resource(List.of("system/handler/demo"), null));
            check("unregister -> 200", un.status() == 200 && n.server.store().getAt(base + "demo") == null);
            Entity payload = Entity.make("primitive/any", V.obj("value", 42L));
            TestNet.Reply echo = n.call(base + "system/validate/echo", "echo", payload, null);
            check("§7a echo returns the params entity verbatim", echo.status() == 200 && payload.equals(echo.result()));

            // §6.13(b): dispatch-outbound originates back to the caller over this session, under a
            // credential the CALLER minted for the responder (§1.4's presented arm).
            Peer c = n.client;
            Peer.Minted cred = c.mint(n.server.identity().rawIdentityHash(), List.of(
                    TestNet.grant(List.of("system/validate/echo"), List.of(), List.of("echo"))),
                    null, c.now(), null, null, true);
            c.recordIssuance(cred.token());
            Entity dispatch = Entity.make("primitive/any", V.obj(
                    "target", "/" + c.localPeer() + "/system/validate/echo",
                    "operation", "echo",
                    "value", V.obj("value", "ping"),
                    "reentry_capability", cred.token().toCbor(),
                    "reentry_granters", V.arr(List.of(c.identity().peerEntity().toCbor())),
                    "reentry_cap_signatures", V.arr(List.of(cred.signature().toCbor()))));
            TestNet.Reply out = n.call(base + "system/validate/dispatch-outbound", "dispatch", dispatch, null);
            EcfValue inner = out.result() == null ? null : out.result().field("result");
            check("reentry round-trip -> 200, inner 200, value relayed verbatim",
                    out.status() == 200 && V.uint(out.result().field("status")).intValue() == 200
                            && "ping".equals(V.text(V.get(V.get(inner, "data"), "value"))));
            Entity ambient = Entity.make("primitive/any", V.obj(
                    "target", "/" + c.localPeer() + "/system/validate/echo", "operation", "echo", "value", V.obj("value", 1L)));
            check("the ambient arm is refused at the sender: 403 capability_denied",
                    n.call(base + "system/validate/dispatch-outbound", "dispatch", ambient, null).code().equals("capability_denied"));
        }
    }

    public static void main(String[] args) throws Exception {
        SmokeTest t = new SmokeTest();
        t.runCoreScenario();
        t.runExtensibilityScenario();
        long pass = t.results.stream().filter(Boolean::booleanValue).count();
        System.out.printf("%nSMOKE: %s (%d/%d)%n", pass == t.results.size() ? "PASS" : "FAIL", pass, t.results.size());
        System.exit(pass == t.results.size() ? 0 : 1);
    }
}
