package org.entitycore.protocol.peer;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.entitycore.protocol.codec.CborScan;
import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.session.Ecs;

/**
 * One session (§4.0–§4.2): the {@code ecs} channel, the frame stream over its {@code DATA}
 * messages, the responder's first frame, {@code authenticate} (§4.6, §4.7's order), the
 * pre-establishment rules (§4.2), the receive boundary and pre-admission refusals (§4.11),
 * concurrent dispatch (§4.8), response routing (§6.11 (b), §3.3) and {@code CLOSE}.
 *
 * <p>Symmetric once established (§4.1): either end sends EXECUTEs; every frame is
 * demultiplexed by root type and, for a response, by the request it answers.
 */
public final class Session {

    // ── declared bounds (§4.10) ───────────────────────────────────────────────────────
    /** (e) concurrent sessions whose initiator is not yet authenticated. */
    static final int MAX_UNAUTHENTICATED = 256;
    /** (f) accept → the first authenticate. */
    static final long FIRST_AUTH_MS = 10_000;
    /** (g) bytes before establishment, the channel's own exchange included. */
    static final long PRE_ESTABLISHMENT_BYTES = 64 * 1024;
    /** (h) handshakes begun per second (renew counts against it). */
    static final int HANDSHAKES_PER_SECOND = 500;
    /** The drain deadline after a refused authenticate, and for a close (§4.0, §4.2). */
    static final long DRAIN_MS = 5_000;
    /** (i) a dialer's establishment. */
    static final long DIAL_MS = 10_000;

    private static final ConcurrentLinkedDeque<Session> UNAUTHENTICATED = new ConcurrentLinkedDeque<>();
    private static final Deque<Long> HANDSHAKES = new ArrayDeque<>();

    /** (h): false when this second's budget is spent. */
    static boolean handshakeAllowed() {
        synchronized (HANDSHAKES) {
            long now = System.currentTimeMillis();
            while (!HANDSHAKES.isEmpty() && now - HANDSHAKES.peekFirst() >= 1000) {
                HANDSHAKES.pollFirst();
            }
            if (HANDSHAKES.size() >= HANDSHAKES_PER_SECOND) {
                return false;
            }
            HANDSHAKES.addLast(now);
            return true;
        }
    }

    private final Peer peer;
    private final Socket socket;
    private final boolean responder;
    private CountingIn in;
    private OutputStream out;
    private Ecs.Channel ch;
    private volatile boolean established;
    private volatile boolean closing;
    private volatile boolean ended;
    private volatile boolean sentClose;
    private Entity remoteIdentity;
    private String remotePeerId;
    /** §3.13: this session's `system/connection/{peer_id}/{session}` record, while it lives. */
    private volatile String recordPath;
    private static final java.util.concurrent.atomic.AtomicLong SESSION_SEQ = new java.util.concurrent.atomic.AtomicLong();
    private final AtomicInteger admitted = new AtomicInteger();
    private final AtomicLong discarded = new AtomicLong();
    private final ConcurrentHashMap<String, Pending> pending = new ConcurrentHashMap<>();

    private Session(Peer peer, Socket socket, boolean responder) {
        this.peer = peer;
        this.socket = socket;
        this.responder = responder;
    }

    public boolean closing() {
        return closing;
    }

    /** Established, not closing, and the transport has not ended. */
    public boolean isOpen() {
        return established && !closing && !ended && !sentClose;
    }

    public Entity remoteIdentity() {
        return remoteIdentity;
    }

    public String remotePeerId() {
        return remotePeerId;
    }

    /** Responses discarded by §3.3's tests (the count §3.3 says a caller SHOULD keep). */
    public long discardedResponses() {
        return discarded.get();
    }

    /**
     * §4.2a: a request whose {@code author} is the session's peer, on a secure binding, is
     * protected by the channel. Every session here runs {@code ecs}, which is secure.
     */
    boolean isProtected(byte[] author) {
        return remoteIdentity != null && remoteIdentity.sameHash(author);
    }

    boolean renewAllowed() {
        return handshakeAllowed();
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // responder
    // ═════════════════════════════════════════════════════════════════════════════════

    public static void serve(Peer peer, Socket socket) {
        new Session(peer, socket, true).runResponder();
    }

    private void runResponder() {
        try {
            socket.setTcpNoDelay(true);
            in = new CountingIn(new BufferedInputStream(socket.getInputStream(), 65_536));
            out = new BufferedOutputStream(socket.getOutputStream(), 65_536);
            UNAUTHENTICATED.addLast(this);
            while (UNAUTHENTICATED.size() > MAX_UNAUTHENTICATED) {
                Session oldest = UNAUTHENTICATED.pollFirst();      // (e): drop the oldest
                if (oldest != null && oldest != this) {
                    oldest.endNoByte();
                }
            }
            Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(FIRST_AUTH_MS);
                } catch (InterruptedException ignored) {
                    return;
                }
                if (!established) {
                    endNoByte();                                    // (f)
                }
            });
            if (!handshakeAllowed()) {
                endNoByte();                                        // (h)
                return;
            }
            Ecs.Keys keys = Ecs.respond(in, out, Ecs.Fixed.NONE);
            ch = new Ecs.Channel(in, out, keys);
            sendFirstFrame();
            readLoop();
        } catch (IOException | RuntimeException e) {
            endNoByte();
        } finally {
            UNAUTHENTICATED.remove(this);
            teardown();
        }
    }

    /** §4.4: hello, the responder's system/peer, its session proof and the signature over it. */
    private void sendFirstFrame() throws IOException {
        Entity hello = Entity.make("system/protocol/connect/hello", V.obj(
                "peer_id", peer.localPeer(),
                "protocols", V.texts("entity-core/1.0"),
                "timestamp", peer.now(),
                "hash_formats", V.texts("ecfv1-sha256"),
                "key_types", V.texts("ed25519", "ed448"),
                "skew_ms", peer.skew()));
        Entity proof = sessionProof("responder", hello);
        Envelope env = new Envelope(hello, List.of(peer.identity().peerEntity(), proof, peer.identity().sign(proof)));
        writeFrame(env.encode());
    }

    private Entity sessionProof(String role, Entity declarations) {
        return Entity.make("system/protocol/connect/session-proof", V.obj(
                "role", role,
                "peer_id", peer.localPeer(),
                "binding", ch.binding(),
                "channel", "ecs",
                "declarations", declarations.rawHash()));
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // the read loop: transport messages → frames → dispatch
    // ═════════════════════════════════════════════════════════════════════════════════

    private void readLoop() throws IOException {
        Assembler asm = pendingAssembler != null ? pendingAssembler : new Assembler(peer.config().maxFrame());
        for (byte[] f; (f = asm.pollFrame()) != null; ) {
            onFrame(f);
        }
        while (!ended) {
            Ecs.Message m;
            long msgStart = in.count();
            try {
                m = ch.receive();
            } catch (EOFException eof) {
                m = null;                                         // transport ended mid-message
            }
            if (m == null) {
                // The transport ended without a CLOSE: truncated (§4.0 *Close* (4)).
                if (established && asm.midFrame()) {
                    refuseUnnamed(400, "invalid_request", "", "frame truncated by the end of the transport");
                }
                failPending();
                return;
            }
            if (m.type() == Ecs.CLOSE) {
                if (m.body().length != 0 || asm.midFrame()) {
                    endNoByte();                                  // a CLOSE with a body, or mid-frame
                    return;
                }
                if (!established) {
                    endNoByte();                                  // §4.2: a CLOSE before authenticate
                    return;
                }
                peerClosed();
                return;
            }
            for (Assembler.Event ev : asm.feed(m.body())) {
                if (!established) {
                    if (ev.oversize() >= 0) {
                        endNoByte();                              // §4.2: past the size bound
                        return;
                    }
                    // §4.10(g): counted from the session's first byte THROUGH the authenticate's
                    // last byte and the protection that follows it in its transport message —
                    // len16, the type byte, the body up to the frame's end, the 16-byte tag — and
                    // none of the bytes that message carries after it (A-JAVA-041, revised).
                    long through = msgStart + 2 + 1 + ev.endOffset() + 16;
                    if (through > PRE_ESTABLISHMENT_BYTES) {
                        endNoByte();
                        return;
                    }
                    if (!preEstablishment(ev.frame())) {
                        return;
                    }
                    continue;
                }
                if (ev.oversize() >= 0) {
                    refuseUnnamed(413, "payload_too_large", "", "frame exceeds the declared maximum");
                    continue;
                }
                onFrame(ev.frame());
            }
            if (!established && in.count() > PRE_ESTABLISHMENT_BYTES) {
                endNoByte();                                      // (g): no authenticate within the bound
                return;
            }
        }
    }

    /**
     * §4.2: before establishment the responder answers one frame, the session's first
     * {@code authenticate}; every other frame ends the session with no byte. Decided before any
     * byte past it is acted on (the caller holds the rest of the message unprocessed).
     * Returns false when the session ended.
     */
    private boolean preEstablishment(byte[] frame) throws IOException {
        if (!responder) {
            endNoByte();
            return false;
        }
        CborScan.Result scan = CborScan.scan(frame);
        if (scan.value() == null) {
            endNoByte();                                          // depth, or uri/operation unreadable
            return false;
        }
        EcfValue root = V.get(scan.value(), "root");
        String type = V.text(V.get(root, "type"));
        String uri = V.text(V.get(V.get(root, "data"), "uri"));
        String op = V.text(V.get(V.get(root, "data"), "operation"));
        boolean isAuth = "system/protocol/execute".equals(type) && uri != null && "authenticate".equals(op)
                && peer.connectPath().equals(Caps.dispatchPath(uri, peer.localPeer()));
        if (!isAuth) {
            endNoByte();
            return false;
        }
        Answer a = authenticate(frame);
        writeFrame(peer.response(a.requestId(), a.name(), a.outcome()).encode());
        if (a.outcome().status() == 200) {
            established = true;
            UNAUTHENTICATED.remove(this);
            record();
            return true;
        }
        // Refused: send CLOSE, then drain, assembling no frame, until a bound ends it (§4.2).
        sendClose();
        drain();
        return false;
    }

    private void drain() {
        long deadline = System.currentTimeMillis() + DRAIN_MS;
        try {
            socket.setSoTimeout((int) DRAIN_MS);
            while (System.currentTimeMillis() < deadline) {
                Ecs.Message m = ch.receive();
                if (m == null || m.type() == Ecs.CLOSE) {
                    break;
                }
            }
        } catch (IOException ignored) {
            // the drain ends at the transport's end, a malformed message, or the deadline
        }
        endNoByte();
    }

    /** An answer to the first authenticate: its outcome, the name (when established), the request_id. */
    record Answer(Outcome outcome, byte[] name, String requestId) { }

    /** §4.7's refusal order for the {@code authenticate} §4.2 answers, then §4.6 steps 1–3. */
    private Answer authenticate(byte[] frame) {
        Boundary.Result b = Boundary.receive(frame);
        if (!b.admitted()) {
            return new Answer(Outcome.err(b.status(), b.code(), b.message()), null, b.requestId());
        }
        Envelope env = b.envelope();
        byte[] name = env.name();
        Entity exec = env.root();
        String rid = b.requestId();
        // 1a. member types — every member but uri and operation (§4.7)
        Members.Fault mf = Members.execute(exec);
        if (mf != null) {
            return new Answer(Outcome.err(mf.status(), mf.code(), mf.message()), name, rid);
        }
        // 4. structure (§4.7 step 4)
        for (String k : new String[] {"author", "capability", "audience", "expires_at"}) {
            if (exec.present(k) != null) {
                return new Answer(Outcome.err(400, "invalid_request", "a connect EXECUTE carries " + k), name, rid);
            }
        }
        Entity params = Entity.bind(exec.field("params"));
        String fault = authenticateStructure(params);
        if (fault != null) {
            return new Answer(Outcome.err(400, "invalid_request", fault), name, rid);
        }
        // 5. protocols
        if (!V.texts(params.field("protocols")).contains("entity-core/1.0")) {
            return new Answer(Outcome.err(400, "incompatible_protocol"), name, rid);
        }
        // 6. hash_formats
        List<String> hf = V.texts(params.present("hash_formats"));
        if (hf == null) {
            hf = List.of("ecfv1-sha256");
        }
        if (!hf.contains("ecfv1-sha256")) {
            return new Answer(Outcome.err(400, "incompatible_hash_format"), name, rid);
        }
        // 7. key types: the one authenticate.peer_id encodes, its form, authenticate.key_type,
        //    and the accept-set (mutual verifiability, §4.5)
        String claimedId = params.text("peer_id");
        PeerIds.Decoded d = PeerIds.decode(claimedId);
        String keyType = params.text("key_type");
        List<String> kts = V.texts(params.present("key_types"));
        if (kts == null) {
            kts = List.of("ed25519");
        }
        if (!PeerIds.verifies(d.keyType()) || !PeerIds.isCanonical(claimedId)
                || !PeerIds.verifiesKeyType(keyType) || !kts.contains("ed25519")) {
            return new Answer(Outcome.err(400, "unsupported_key_type"), name, rid);
        }
        // §4.6 step 1: exactly one session proof, bound to this session and these declarations
        Entity proof = null;
        int proofs = 0;
        for (Entity e : env.included()) {
            if ("system/protocol/connect/session-proof".equals(e.type())) {
                proofs++;
                proof = e;
            }
        }
        if (proofs != 1 || !"initiator".equals(proof.text("role"))
                || !claimedId.equals(proof.text("peer_id"))
                || !Arrays.equals(proof.bytes("binding"), ch.binding())
                || !"ecs".equals(proof.text("channel"))
                || !params.sameHash(proof.bytes("declarations"))) {
            return new Answer(Outcome.err(401, "authentication_failed", "session binding"), name, rid);
        }
        // step 2: proof of possession, by the identity built from {public_key, key_type}
        Entity claimed = PeerIds.peerEntity(params.bytes("public_key"), keyType);
        if (!Identity.signatureVerifies(proof.rawHash(), claimed.rawHash(), claimed, Caps.over(env.included()))) {
            return new Answer(Outcome.err(401, "authentication_failed", "proof of possession"), name, rid);
        }
        // step 3: identity binding
        if (!claimedId.equals(PeerIds.derive(params.bytes("public_key"), PeerIds.keyTypeCode(keyType)))) {
            return new Answer(Outcome.err(401, "identity_mismatch"), name, rid);
        }
        remoteIdentity = claimed;
        remotePeerId = claimedId;
        Peer.Minted m = peer.handshakeGrant(claimed, claimedId);
        Entity grant = Entity.make("system/capability/grant", V.obj("token", m.token().rawHash()));
        return new Answer(Outcome.ok(grant, List.of(m.token(), m.signature(), peer.identity().peerEntity())), name, rid);
    }

    /** §4.7 step 4 over §3.8's {@code authenticate}: null when well-formed. */
    static String authenticateStructure(Entity p) {
        if (p == null || !"system/protocol/connect/authenticate".equals(p.type()) || V.map(p.data()) == null) {
            return "params is not an authenticate";
        }
        if (PeerIds.decode(p.text("peer_id")) == null) {
            return "peer_id absent or does not decode";
        }
        if (p.bytes("public_key") == null) {
            return "public_key absent or not bytes";
        }
        if (p.text("key_type") == null) {
            return "key_type absent or not text";
        }
        List<String> protos = V.texts(p.field("protocols"));
        if (protos == null || protos.isEmpty()) {
            return "protocols absent or empty";
        }
        if (!V.isUint(p.field("timestamp"))) {
            return "timestamp absent or not a uint";
        }
        for (String k : new String[] {"hash_formats", "key_types"}) {
            EcfValue v = p.present(k);
            if (v != null && V.texts(v) == null) {
                return k + " is not a list of text";
            }
        }
        EcfValue g = p.present("grant");
        if (g != null && (V.map(g) == null || V.bytes(g, "token") == null
                || Hashes.judge(V.bytes(g, "token")) == Hashes.Judgement.MALFORMED)) {
            return "grant is not a system/capability/grant whose token is a system/hash";
        }
        return null;
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // an established session's frames
    // ═════════════════════════════════════════════════════════════════════════════════

    private void onFrame(byte[] frame) {
        Boundary.Result b = Boundary.receive(frame);
        if (!b.admitted() && sentClose) {
            return;                                       // this direction is closed: nothing is written
        }
        if (!b.admitted()) {
            if ("system/protocol/execute/response".equals(b.rootType())) {
                discarded.incrementAndGet();                      // a response is never answered
                return;
            }
            refuseUnnamed(b.status(), b.code(), b.requestId(), b.message());
            return;
        }
        Envelope env = b.envelope();
        String type = env.root().type();
        if ("system/protocol/execute/response".equals(type)) {
            routeResponse(env);
            return;
        }
        if (sentClose) {
            return;                                       // §4.0 Close (2): read and discard, never admit
        }
        String rid = env.root().text("request_id");
        byte[] name = env.name();
        if (!"system/protocol/execute".equals(type)) {
            send(peer.response(rid == null ? "" : rid, name,
                    Outcome.err(400, "invalid_request", "root is neither EXECUTE nor EXECUTE_RESPONSE")));
            return;
        }
        admitted.incrementAndGet();
        boolean refusedAsClosing = closing;                // decided at admission, never later (§4.0 Close)
        Thread.ofVirtual().start(() -> {
            try {
                Outcome o = refusedAsClosing ? Outcome.err(503, "session_closing") : peer.dispatch(this, env);
                send(peer.response(rid == null ? "" : rid, name, o));
            } finally {
                synchronized (admitted) {
                    admitted.decrementAndGet();
                    admitted.notifyAll();
                }
            }
        });
    }

    private void refuseUnnamed(int status, String code, String requestId, String message) {
        send(peer.response(requestId == null ? "" : requestId, null, Outcome.err(status, code, message)));
    }

    private void send(Envelope env) {
        try {
            writeFrame(env.encode());
        } catch (IOException e) {
            endNoByte();
        }
    }

    private void writeFrame(byte[] payload) throws IOException {
        byte[] frame = new byte[4 + payload.length];
        frame[0] = (byte) (payload.length >>> 24);
        frame[1] = (byte) (payload.length >>> 16);
        frame[2] = (byte) (payload.length >>> 8);
        frame[3] = (byte) payload.length;
        System.arraycopy(payload, 0, frame, 4, payload.length);
        if (sentClose) {
            throw new IOException("direction closed");
        }
        ch.sendFrame(frame);
    }

    /** The other end sent CLOSE: answer what was admitted, send our CLOSE, end (§4.0). */
    private void peerClosed() {
        closing = true;
        waitAdmitted();
        failPending();
        sendClose();
        endQuietly();
    }

    private void waitAdmitted() {
        long deadline = System.currentTimeMillis() + 30_000;
        synchronized (admitted) {
            while (admitted.get() > 0 && System.currentTimeMillis() < deadline) {
                try {
                    admitted.wait(100);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }
    }

    private void sendClose() {
        try {
            if (!sentClose) {
                ch.send(Ecs.CLOSE, new byte[0]);
                sentClose = true;
            }
        } catch (IOException ignored) {
            // the transport is already gone
        }
    }

    /** Close this end: stop admitting, answer what was admitted, then CLOSE (§4.0 *Close*). */
    public void close() {
        closing = true;
        waitAdmitted();
        sendClose();
        try {
            socket.setSoTimeout((int) DRAIN_MS);
        } catch (IOException ignored) {
            // best effort
        }
        Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(DRAIN_MS);
            } catch (InterruptedException ignored) {
                // fall through
            }
            endQuietly();
        });
    }

    void endNoByte() {
        endQuietly();
    }

    /**
     * §3.13: "A record of a session lives exactly as long as its session [MUST]. It is written
     * through the emit pathway when the session is established, and removed when the session
     * closes or fails. It is never persisted"; `parameters`, with `channel`, is required.
     */
    private void record() {
        if (remotePeerId == null || recordPath != null) {
            return;
        }
        String path = "/" + peer.localPeer() + "/system/connection/" + remotePeerId + "/s" + SESSION_SEQ.incrementAndGet();
        String address = socket.getInetAddress() == null ? "" : socket.getInetAddress().getHostAddress() + ":" + socket.getPort();
        Entity rec = Entity.make("system/connection", V.obj(
                "peer_id", remotePeerId,
                "transport", "tcp",
                "address", address,
                "status", "active",
                "established_at", java.math.BigInteger.valueOf(peer.now()),
                "parameters", V.obj(
                        "channel", "ecs",
                        "suite", "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256",
                        "protocol_version", "entity-core/1.0",
                        "hash_format", "ecfv1-sha256")));
        peer.store().bind(path, rec);
        recordPath = path;
    }

    /** The path of this session's record while it lives, else null. */
    public String recordPath() {
        return recordPath;
    }

    private void endQuietly() {
        String rp = recordPath;
        if (rp != null) {
            recordPath = null;
            peer.store().unbind(rp);  // removed when the session closes or fails (§3.13)
        }
        ended = true;
        try {
            socket.close();
        } catch (IOException ignored) {
            // best effort
        }
    }

    private void teardown() {
        failPending();
        endQuietly();
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // outbound: send an authored EXECUTE, await the response it names (§3.3, §6.11, §6.12)
    // ═════════════════════════════════════════════════════════════════════════════════

    private record Pending(byte[] name, CompletableFuture<Envelope> done) { }

    /** A caller-constructed failure (§6.12): never crossed a wire, not signed. */
    public static final class Failure extends Exception {
        private static final long serialVersionUID = 1L;
        public final int status;
        public final String code;

        Failure(int status, String code) {
            super(code, null, false, false);
            this.status = status;
            this.code = code;
        }
    }

    /**
     * Send {@code request} and await the response §3.3 accepts: signed over its root by this
     * session's peer, naming this envelope. Others are discarded and the wait continues; at the
     * deadline the request fails {@code 503 recv_timeout} (§6.12), and a transport that ends first
     * fails it {@code 503 connection_broken}.
     */
    public Envelope request(Envelope request, long deadlineMs) throws Failure {
        String rid = request.root().text("request_id");
        Pending p = new Pending(request.name(), new CompletableFuture<>());
        if (ended || sentClose) {
            throw new Failure(503, "connection_broken");
        }
        pending.put(rid, p);
        try {
            writeFrame(request.encode());
            return p.done().get(deadlineMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            throw new Failure(503, "recv_timeout");
        } catch (IOException | ExecutionException e) {
            throw new Failure(503, "connection_broken");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Failure(503, "connection_broken");
        } finally {
            pending.remove(rid, p);
        }
    }

    /** Test seam: every response envelope that passed the receive boundary, before routing. */
    volatile java.util.function.Consumer<Envelope> responseTap;

    /** Test seam: write an arbitrary frame payload on this session. */
    void writeRaw(byte[] payload) throws IOException {
        writeFrame(payload);
    }

    private void routeResponse(Envelope env) {
        java.util.function.Consumer<Envelope> tap = responseTap;
        if (tap != null) {
            tap.accept(env);
        }
        Entity root = env.root();
        String rid = root.text("request_id");
        Pending p = rid == null ? null : pending.get(rid);
        byte[] req = V.bytes(root.present("request"));
        if (p == null || req == null || !Arrays.equals(req, p.name()) || remoteIdentity == null
                || !Identity.signatureVerifies(root.rawHash(), remoteIdentity.rawHash(), remoteIdentity,
                        Caps.over(env.included()))) {
            discarded.incrementAndGet();
            return;
        }
        p.done().complete(env);
    }

    private void failPending() {
        for (Pending p : pending.values()) {
            p.done().completeExceptionally(new IOException("connection_broken"));
        }
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // initiator (the dialer, §4.7, §4.6, §4.10 (i))
    // ═════════════════════════════════════════════════════════════════════════════════

    /** The token the responder granted at authenticate, with its signature, for a dialer to present. */
    private Entity grantToken;
    private Entity grantSignature;

    public Entity grantToken() {
        return grantToken;
    }

    public Entity grantSignature() {
        return grantSignature;
    }

    /**
     * Dial {@code host:port}, authenticate the responder as {@code expectPeerId} (null makes a
     * discovery dial, §4.7), send {@code authenticate}, and return the established session.
     */
    public static Session dial(Peer peer, String host, int port, String expectPeerId) throws IOException {
        Socket s = new Socket();
        s.connect(new InetSocketAddress(host, port), (int) DIAL_MS);
        Session sess = new Session(peer, s, false);
        s.setSoTimeout((int) DIAL_MS);
        try {
            sess.establishAsInitiator(expectPeerId);
        } catch (IOException | RuntimeException e) {
            sess.endQuietly();
            throw e instanceof IOException io ? io : new IOException(e);
        }
        s.setSoTimeout(0);
        Thread.ofVirtual().start(() -> {
            try {
                sess.readLoop();
            } catch (IOException | RuntimeException e) {
                sess.endNoByte();
            } finally {
                sess.teardown();
            }
        });
        return sess;
    }

    private void establishAsInitiator(String expectPeerId) throws IOException {
        socket.setTcpNoDelay(true);
        in = new CountingIn(new BufferedInputStream(socket.getInputStream(), 65_536));
        out = new BufferedOutputStream(socket.getOutputStream(), 65_536);
        ch = new Ecs.Channel(in, out, Ecs.initiate(in, out, Ecs.Fixed.NONE));
        Assembler asm = new Assembler(peer.config().maxFrame());
        byte[] first = readOneFrame(asm);
        Entity respIdentity = checkFirstFrame(first, expectPeerId);
        remoteIdentity = respIdentity;
        remotePeerId = PeerIds.peerIdOf(respIdentity);
        Identity me = peer.identity();
        // §4.4 *Both ends grant by one rule*: "A serving peer that dials sends `grant` with at
        // least its floor" — floor ∪ this peer's policy entry for the responder, recorded (§5.1).
        Peer.Minted dialerGrant = peer.handshakeGrant(respIdentity, remotePeerId);
        Entity auth = Entity.make("system/protocol/connect/authenticate", V.obj(
                "peer_id", me.peerId(),
                "public_key", me.publicKey(),
                "key_type", "ed25519",
                "protocols", V.texts("entity-core/1.0"),
                "timestamp", peer.now(),
                "hash_formats", V.texts("ecfv1-sha256"),
                "key_types", V.texts("ed25519", "ed448"),
                "grant", V.obj("token", dialerGrant.token().rawHash())));
        Entity proof = sessionProof("initiator", auth);
        Entity exec = Entity.make("system/protocol/execute", V.obj(
                "request_id", peer.nextRequestId(),
                "uri", "system/protocol/connect",
                "operation", "authenticate",
                "params", auth.toCbor()));
        Envelope env = new Envelope(exec, List.of(me.peerEntity(), proof, me.sign(proof),
                dialerGrant.token(), dialerGrant.signature()));
        writeFrame(env.encode());
        byte[] answer = readOneFrame(asm);
        Boundary.Result b = Boundary.receive(answer);
        if (!b.admitted()) {
            throw new Ecs.NoByte("authenticate answer refused at the boundary");
        }
        Entity root = b.envelope().root();
        if (!"system/protocol/execute/response".equals(root.type())
                || !Arrays.equals(V.bytes(root.present("request")), env.name())
                || !Identity.signatureVerifies(root.rawHash(), respIdentity.rawHash(), respIdentity,
                        Caps.over(b.envelope().included()))) {
            throw new Ecs.NoByte("authenticate answer is not the responder's answer to this request");
        }
        BigInteger status = V.uint(root.field("status"));
        if (status == null || status.intValue() != 200) {
            throw new IOException("authenticate refused: " + V.text(V.get(V.get(root.field("result"), "data"), "code")));
        }
        Entity grant = Entity.bind(root.field("result"));
        grantToken = grant == null ? null : b.envelope().get(grant.bytes("token"));
        if (grantToken != null) {
            for (Entity e : b.envelope().included()) {
                if ("system/signature".equals(e.type()) && grantToken.sameHash(e.bytes("target"))) {
                    grantSignature = e;
                }
            }
        }
        established = true;
        record();
        // anything already assembled past the answer is served by the read loop's assembler
        pendingAssembler = asm;
    }

    private Assembler pendingAssembler;

    private byte[] readOneFrame(Assembler asm) throws IOException {
        while (true) {
            byte[] f = asm.pollFrame();
            if (f != null) {
                return f;
            }
            Ecs.Message m = ch.receive();
            if (m == null || m.type() != Ecs.DATA) {
                throw new Ecs.NoByte("no frame");
            }
            for (Assembler.Event ev : asm.feed(m.body())) {
                if (ev.oversize() >= 0) {
                    throw new Ecs.NoByte("oversize frame before establishment");
                }
                asm.queue(ev.frame());
            }
        }
    }

    /** §4.7: the initiator authenticates the responder from its first frame; any failure, no byte. */
    private Entity checkFirstFrame(byte[] frame, String expectPeerId) throws IOException {
        Boundary.Result b = Boundary.receive(frame);
        if (!b.admitted()) {
            throw new Ecs.NoByte("first frame refused at the boundary");
        }
        Envelope env = b.envelope();
        Entity hello = env.root();
        if (!"system/protocol/connect/hello".equals(hello.type())) {
            throw new Ecs.NoByte("first frame is not a hello");
        }
        Entity proof = null;
        int proofs = 0;
        for (Entity e : env.included()) {
            if ("system/protocol/connect/session-proof".equals(e.type())) {
                proofs++;
                proof = e;
            }
        }
        if (proofs != 1) {
            throw new Ecs.NoByte("not exactly one session proof");
        }
        String pid = proof.text("peer_id");
        if (pid == null || (expectPeerId != null && !expectPeerId.equals(pid))) {
            throw new Ecs.NoByte("not the peer dialed");
        }
        Caps.Resolver inc = Caps.over(env.included());
        Entity identity = null;
        for (Entity e : env.included()) {
            if (!"system/peer".equals(e.type())) {
                continue;
            }
            Entity floor = PeerIds.peerEntity(e.bytes("public_key") == null ? new byte[0] : e.bytes("public_key"),
                    e.text("key_type") == null ? "" : e.text("key_type"));
            if (!floor.sameHash(e.rawHash()) || !pid.equals(PeerIds.peerIdOf(e))
                    || !PeerIds.verifiesKeyType(e.text("key_type"))) {
                continue;
            }
            if (Identity.signatureVerifies(proof.rawHash(), e.rawHash(), e, inc)) {
                identity = e;
                break;
            }
        }
        if (identity == null) {
            throw new Ecs.NoByte("no identity proves the session");
        }
        if (!"responder".equals(proof.text("role")) || !Arrays.equals(proof.bytes("binding"), ch.binding())
                || !"ecs".equals(proof.text("channel")) || !hello.sameHash(proof.bytes("declarations"))) {
            throw new Ecs.NoByte("session proof does not bind this session");
        }
        if (!pid.equals(hello.text("peer_id")) || !PeerIds.isCanonical(pid)
                || V.texts(hello.field("protocols")) == null || !V.isUint(hello.field("timestamp"))) {
            throw new Ecs.NoByte("hello is not well-formed");
        }
        return identity;
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // plumbing
    // ═════════════════════════════════════════════════════════════════════════════════

    /** Counts bytes CONSUMED (above the buffer), for §4.10 (g). */
    static final class CountingIn extends FilterInputStream {
        private long count;

        CountingIn(InputStream in) {
            super(in);
        }

        long count() {
            return count;
        }

        @Override public int read() throws IOException {
            int b = super.read();
            if (b >= 0) {
                count++;
            }
            return b;
        }

        @Override public int read(byte[] b, int off, int len) throws IOException {
            int n = super.read(b, off, len);
            if (n > 0) {
                count += n;
            }
            return n;
        }
    }

    /**
     * The §1.6 frame stream over DATA bodies: {@code [4-byte length][payload]}, a frame MAY span
     * messages (§4.0 C-5). A frame past the maximum is reported once and its bytes discarded as
     * they arrive, so the stream stays synchronized (§4.10 (a), §4.11).
     */
    static final class Assembler {
        /** {@code endOffset}: the index in the fed data just past this frame's last byte. */
        record Event(byte[] frame, long oversize, int endOffset) { }

        private final int max;
        private final ByteArrayOutputStream header = new ByteArrayOutputStream(4);
        private ByteArrayOutputStream body;
        private long need = -1;
        private long discard;
        private final Deque<byte[]> queued = new ArrayDeque<>();

        Assembler(int max) {
            this.max = max;
        }

        boolean midFrame() {
            return header.size() > 0 || body != null || discard > 0;
        }

        void queue(byte[] f) {
            queued.addLast(f);
        }

        byte[] pollFrame() {
            return queued.pollFirst();
        }

        List<Event> feed(byte[] data) {
            List<Event> out = new ArrayList<>();
            byte[] q;
            while ((q = queued.pollFirst()) != null) {
                out.add(new Event(q, -1, 0));
            }
            int i = 0;
            while (i < data.length) {
                if (discard > 0) {
                    int n = (int) Math.min(discard, data.length - i);
                    discard -= n;
                    i += n;
                    continue;
                }
                if (need < 0) {
                    header.write(data[i++]);
                    if (header.size() == 4) {
                        byte[] h = header.toByteArray();
                        header.reset();
                        long len = ((h[0] & 0xffL) << 24) | ((h[1] & 0xffL) << 16) | ((h[2] & 0xffL) << 8) | (h[3] & 0xffL);
                        if (len > max) {
                            out.add(new Event(null, len, i));
                            discard = len;
                            if (discard == 0) {
                                need = -1;
                            }
                            continue;
                        }
                        need = len;
                        body = new ByteArrayOutputStream((int) Math.min(len, 1 << 16));
                        if (len == 0) {
                            out.add(new Event(new byte[0], -1, i));
                            body = null;
                            need = -1;
                        }
                    }
                    continue;
                }
                int n = (int) Math.min(need - body.size(), data.length - i);
                body.write(data, i, n);
                i += n;
                if (body.size() == need) {
                    out.add(new Event(body.toByteArray(), -1, i));
                    body = null;
                    need = -1;
                }
            }
            return out;
        }
    }
}
