package org.entitycore.protocol.peer;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.crypto.EntityCryptoException;

/**
 * The peer: its identity, its store, its native handler bodies, bootstrap (§6.9, §6.9a), the §6.5
 * dispatch chain in §5.2's order, signed responses (§3.3), and the mints of §4.4 / §6.2.
 */
public final class Peer {

    /** Host configuration. {@code skewMs} is the declared S (§5.5, A-JAVA-025). */
    public record Config(boolean openGrants, boolean validate, long skewMs, int maxFrame) {
        public static Config defaults() {
            return new Config(false, false, 30_000L, 16 * 1024 * 1024);
        }
    }

    private final Identity identity;
    private final String local;
    private final Store store = new Store();
    private final Config config;
    private final Map<String, NativeHandler> natives = new ConcurrentHashMap<>();

    private Peer(Identity identity, Config config) {
        this.identity = identity;
        this.local = identity.peerId();
        this.config = config;
    }

    public Identity identity() {
        return identity;
    }

    public String localPeer() {
        return local;
    }

    public Store store() {
        return store;
    }

    public Config config() {
        return config;
    }

    public long now() {
        return System.currentTimeMillis();
    }

    public long skew() {
        return config.skewMs();
    }

    String abs(String rel) {
        return "/" + local + "/" + rel;
    }

    public String connectPath() {
        return abs("system/protocol/connect");
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // bootstrap (§6.9, §6.9a, §9.5)
    // ═════════════════════════════════════════════════════════════════════════════════

    public static Peer create(byte[] seed, Config config) throws EntityCryptoException {
        Peer p = new Peer(Identity.ofSeed(seed), config);
        p.bootstrap();
        return p;
    }

    private void bootstrap() {
        // 1. the identity entity, and system/peer/self (§3.13, SHOULD)
        store.putEntity(identity.peerEntity());
        store.bind(abs("system/peer/self"), identity.peerEntity());
        // 2. the type floor (§9.5): 54 + system/type's conditional three (A-JAVA-018)
        for (Map.Entry<String, EcfValue> t : CoreTypeDefs.all().entrySet()) {
            store.bind(abs("system/type/" + t.getKey()), Entity.make("system/type", t.getValue()));
        }
        // 3. the bootstrap handlers: compiled, peer-installed, empty grant scope → no grant (§6.2)
        installBuiltin("system/tree", "Tree", Handlers.treeOps(), Handlers.treeMaxScope(),
                new Handlers.Tree(this));
        installBuiltin("system/handler", "Handlers", Handlers.handlerOps(), null, new Handlers.HandlerHandler(this));
        installBuiltin("system/protocol/connect", "Connect", Handlers.connectOps(), null, new Handlers.Connect());
        installBuiltin("system/capability", "Capability", Handlers.capabilityOps(), null,
                new Handlers.CapabilityHandler(this));
        installBuiltin("system/type", "Types", Handlers.typeOps(), Handlers.typeMaxScope(), new Handlers.Types(this));
        // 4. the seed policy (§6.9a): the self-owner capability (detached-signature shape, hex form,
        //    with its issuance record) and the declared `default` entry (tree-as-trust-root shape).
        String policyBase = "system/capability/policy/";
        List<EcfValue> ownerGrants = List.of(V.obj(
                "handlers", V.obj("include", V.texts("*")),
                "resources", V.obj("include", V.texts("*")),
                "operations", V.obj("include", V.texts("*"))));
        Minted owner = mint(identity.rawIdentityHash(), ownerGrants, null, now(), null, null, false);
        store.bind(abs(policyBase + Hashes.hex(identity.rawIdentityHash())), owner.token());
        store.bind(abs("system/signature/" + owner.token().hex()), owner.signature());
        recordIssuance(owner.token());
        List<EcfValue> defaultGrants = config.openGrants() ? List.of(V.obj(
                "handlers", V.obj("include", V.texts("*")),
                "resources", V.obj("include", V.texts("*", "/*/*")),
                "operations", V.obj("include", V.texts("*")),
                "peers", V.obj("include", V.texts("*")))) : floor();
        store.bind(abs(policyBase + "default"), Entity.make("system/capability/policy-entry",
                V.obj("peer_pattern", "default", "grants", V.arr(defaultGrants))));
        // 5. the §7a conformance handlers, behind the --validate opt-in (GUIDE-CONFORMANCE §7a.2)
        if (config.validate()) {
            installBuiltin("system/validate/echo", "validate-echo", Handlers.echoOps(), null, new Handlers.Echo());
            installBuiltin("system/validate/dispatch-outbound", "validate-dispatch-outbound",
                    Handlers.dispatchOutboundOps(), null, new Handlers.DispatchOutbound(this));
            // dispatch-outbound's own grant is NARROW and declared (GUIDE-CONFORMANCE §7a.1 ⛔).
            List<EcfValue> narrow = List.of(V.obj(
                    "handlers", V.obj("include", V.texts("system/validate/echo")),
                    "resources", V.obj("include", V.arr(List.of())),
                    "operations", V.obj("include", V.texts("echo"))));
            Entity h = store.getAt(abs("system/validate/dispatch-outbound"));
            store.bind(abs("system/validate/dispatch-outbound"),
                    Entity.make("system/handler", V.with(V.map(h.data()), "internal_scope", V.arr(narrow))));
            Minted g = mint(identity.rawIdentityHash(), narrow, null, now(), null, null, false);
            store.bind(abs("system/capability/grants/system/validate/dispatch-outbound"), g.token());
            store.bind(abs("system/signature/" + g.token().hex()), g.signature());
            recordIssuance(g.token());
        }
    }

    /** The §4.4 SHOULD floor. */
    List<EcfValue> floor() {
        return List.of(
                V.obj("handlers", V.obj("include", V.texts("system/tree")),
                        "resources", V.obj("include", V.texts("system/type/*", "system/handler/*")),
                        "operations", V.obj("include", V.texts("get"))),
                V.obj("handlers", V.obj("include", V.texts("system/capability")),
                        "resources", V.obj("include", V.arr(List.of())),
                        "operations", V.obj("include", V.texts("request"))));
    }

    private void installBuiltin(String pattern, String name, Map<String, EcfValue> ops,
                                List<EcfValue> maxScope, NativeHandler body) {
        List<EcfValue.Map.Entry> opEntries = new ArrayList<>();
        for (Map.Entry<String, EcfValue> e : ops.entrySet()) {
            opEntries.add(new EcfValue.Map.Entry(V.t(e.getKey()), e.getValue()));
        }
        EcfValue.Map handler = V.obj("interface", "system/handler/" + pattern,
                "max_scope", maxScope == null ? null : V.arr(maxScope));
        store.bind(abs(pattern), Entity.make("system/handler", handler));
        store.bind(abs("system/handler/" + pattern), Entity.make("system/handler/interface",
                V.obj("pattern", pattern, "name", name, "operations", new EcfValue.Map(opEntries))));
        natives.put(abs(pattern), body);
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // mints and records
    // ═════════════════════════════════════════════════════════════════════════════════

    /** A minted token and the signature over it. */
    public record Minted(Entity token, Entity signature) { }

    /**
     * Mint a token granted by this peer. {@code nonce}: every runtime mint carries 16 random bytes
     * (§5.1); configuration the peer re-issues at each start MAY omit it (the seed entries do).
     */
    Minted mint(byte[] grantee, List<EcfValue> grants, byte[] parent, long createdAt, BigInteger expiresAt,
                byte[] mintedUnder, boolean nonce) {
        return mint(grantee, grants, parent, createdAt, expiresAt, mintedUnder, nonce, null);
    }

    /**
     * {@link #mint}, the token carrying {@code max_delegation_depth: carriedDepth} where given (core
     * 0.8.4.18 §6.2 rule 4: the delegation restrictions that remain, §5.7 {@code mint_caveats}).
     */
    Minted mint(byte[] grantee, List<EcfValue> grants, byte[] parent, long createdAt, BigInteger expiresAt,
                byte[] mintedUnder, boolean nonce, BigInteger carriedDepth) {
        EcfValue.Map data = V.obj(
                "delegation_caveats", carriedDepth == null ? null : V.obj("max_delegation_depth", carriedDepth),
                "grants", V.arr(grants),
                "granter", identity.rawIdentityHash(),
                "grantee", grantee,
                "created_at", createdAt,
                "parent", parent,
                "expires_at", expiresAt,
                "minted_under", mintedUnder,
                "nonce", nonce ? org.entitycore.protocol.session.Noise.random(16) : null);
        Entity token = Entity.make("system/capability/token", data);
        return new Minted(token, identity.sign(token));
    }

    /** §5.1 issuance record: bind {@code system/capability/issued/{hex(h)}} to the root itself. */
    void recordIssuance(Entity root) {
        store.bind(Caps.issuedPath(local, root.rawHash()), root);
    }

    /** §5.6 MIN_DEFINED over defined terms (null = absent). */
    static BigInteger minDefined(BigInteger... terms) {
        BigInteger out = null;
        for (BigInteger t : terms) {
            if (t != null && (out == null || t.compareTo(out) < 0)) {
                out = t;
            }
        }
        return out;
    }

    /** {@code created_at + ttl}, dropped (null) when not representable (§5.6 rule 3). */
    static BigInteger durationTerm(long createdAt, BigInteger ttl) {
        if (ttl == null) {
            return null;
        }
        BigInteger sum = BigInteger.valueOf(createdAt).add(ttl);
        return sum.compareTo(V.UINT64_MAX) > 0 ? null : sum;
    }

    // ── policy (§6.2 *baseline policy surface*, §4.4, §6.9a) ──────────────────────────────

    /** A resolved policy entry: the entity, whether it is live, its grants, its ttl, its expiry. */
    record Policy(Entity entry, String key, boolean live, List<EcfValue> grants, BigInteger ttlMs, BigInteger expiresAt) { }

    /** §6.2 *Resolution*: hex, then Base58, then {@code default}; null when no entry matches. */
    Policy policyFor(byte[] identityHash, String peerId) {
        String base = abs("system/capability/policy/");
        String key = Hashes.hex(identityHash);
        Entity e = store.getAt(base + key);
        if (e == null && peerId != null) {
            key = peerId;
            e = store.getAt(base + key);
            if (e != null) {
                // §6.9a.1 first-contact canonicalization (SHOULD): the same authority, moved to hex.
                String hexKey = Hashes.hex(identityHash);
                store.bind(base + hexKey, e);
                store.unbind(base + key);
                key = hexKey;
            }
        }
        if (e == null) {
            key = "default";
            e = store.getAt(base + key);
        }
        if (e == null) {
            return null;
        }
        return judgePolicy(e, key);
    }

    private Policy judgePolicy(Entity e, String key) {
        BigInteger ttl = V.uint(e.present("ttl_ms"));
        if ("system/capability/token".equals(e.type())) {
            // the detached-signature seed shape (§6.9a.0 shape 1)
            Entity sig = store.getAt(abs("system/signature/" + e.hex()));
            boolean live = sig != null && Identity.verifyBytes(e.rawHash(), sig.bytes("signature"), identity.peerEntity())
                    && Caps.validity(e, now(), skew()).allowed()
                    && !Caps.isRevoked(List.of(e), store::getAt, local);
            List<EcfValue> grants = V.array(e.field("grants"));
            return new Policy(e, key, live && grants != null, grants == null ? List.of() : grants, ttl,
                    V.uint(e.present("expires_at")));
        }
        if (!"system/capability/policy-entry".equals(e.type())) {
            return new Policy(e, key, false, List.of(), ttl, null);
        }
        List<EcfValue> grants = V.array(e.field("grants"));
        boolean live = grants != null;
        BigInteger exp = null;
        EcfValue expV = e.present("expires_at");
        if (expV != null) {
            exp = V.uint(expV);
            if (exp == null || BigInteger.valueOf(now()).compareTo(exp) >= 0) {
                live = false;
            }
        }
        EcfValue mu = e.present("minted_under");
        if (mu != null && !mintedUnderHolds(V.bytes(mu))) {
            live = false;
        }
        return new Policy(e, key, live, live ? grants : List.of(), ttl, live ? exp : null);
    }

    /**
     * §6.2 rule 3 / §6.8 item 5: the presented capability a stored authority was minted under is
     * still held, and every link of its chain is valid and unrevoked. The chain is the one this
     * peer persisted when it minted (content store).
     */
    boolean mintedUnderHolds(byte[] h) {
        return mintedUnderHolds(h, 0);
    }

    /*
     * OURS, decided 2026-12-21 (F370's reading at rule 3, F371): the read follows minted_under at
     * EVERY hop -- a link of the kept chain that carries its own minted_under (a handler's grant,
     * when its handler minted on its own behalf) is read the same way, so revoking the caller's
     * token ends every grant built under it. This peer has no own-behalf road today; the reader
     * holds the reading so one added later cannot reopen the parent-only gap.
     */
    private boolean mintedUnderHolds(byte[] h, int hops) {
        if (h == null || hops > Caps.MAX_CHAIN_DEPTH) {
            return false;
        }
        Entity cap = store.getByHash(h);
        if (cap == null) {
            return false;
        }
        Caps.Chain chain = Caps.collect(cap, store::getByHash);
        if (chain.error() != null) {
            return false;
        }
        for (Entity link : chain.links()) {
            if (!Caps.validity(link, now(), skew()).allowed()) {
                return false;
            }
            EcfValue mu = link.present("minted_under");
            if (mu != null && !mintedUnderHolds(V.bytes(mu), hops + 1)) {
                return false;
            }
        }
        return !Caps.isRevoked(chain.links(), store::getAt, local);
    }

    /**
     * The chain §6.2 rule 4 reads for a STORED entry (core 0.8.4.18, "a hop is a holder"): the token
     * its minted_under names, then each hop -- minted_under where a link carries it, else §5.5's
     * parent -- from the content store. Null with no minted_under, or where a hop does not decode or
     * resolve. Every hop (F370).
     */
    List<Entity> storedMintChain(Entity entry) {
        byte[] h = V.bytes(entry.present("minted_under"));
        if (h == null) {
            return null;
        }
        List<Entity> chain = new ArrayList<>();
        while (chain.size() <= Caps.MAX_CHAIN_DEPTH + 1) {
            Entity cur = store.getByHash(h);
            if (cur == null) {
                return null;
            }
            chain.add(cur);
            EcfValue hop = cur.present("minted_under");
            if (hop == null) {
                hop = cur.present("parent");
            }
            if (hop == null) {
                return chain;
            }
            h = V.bytes(hop);
            if (h == null) {
                return null;
            }
        }
        return null;
    }

    /** Persist what verifying a stored authority later needs (§6.5): links, signatures, identities. */
    void persistChain(List<Entity> links, Caps.Resolver view) {
        for (Entity link : links) {
            store.putEntity(link);
            for (String f : new String[] {"granter", "grantee"}) {
                Entity id = Caps.identity(view, link.bytes(f));
                if (id != null) {
                    store.putEntity(id);
                }
            }
            for (Entity s : view.entities()) {
                if ("system/signature".equals(s.type()) && link.sameHash(s.bytes("target"))) {
                    Entity signer = Caps.identity(view, s.bytes("signer"));
                    if (signer != null && Identity.verifyBytes(link.rawHash(), s.bytes("signature"), signer)) {
                        store.putEntity(s);
                        String spid = PeerIds.peerIdOf(signer);
                        if (spid != null) {
                            store.bind("/" + spid + "/system/signature/" + link.hex(), s);
                        }
                    }
                }
            }
        }
    }

    /**
     * The grant the handshake and {@code renew} deliver (§4.4): floor ∪ the live policy entry's
     * grants; the entry's {@code ttl_ms} sets the lifetime (dead entries too), and a live entry's
     * {@code expires_at} bounds it. Recorded before it is sent (§5.1).
     */
    Minted handshakeGrant(Entity remoteIdentity, String remotePeerId) {
        Policy p = policyFor(remoteIdentity.rawHash(), remotePeerId);
        List<EcfValue> grants = new ArrayList<>(floor());
        long created = now();
        BigInteger exp = null;
        BigInteger depth = null;
        if (p != null) {
            BigInteger caveatTerm = null;
            if (p.live()) {
                grants.addAll(p.grants());
                // core 0.8.4.18 §4.4 (-N): bounded by the caveats of the chain the live entry was
                // minted under, renew included: the depth §5.7 gives with the token in the child's
                // place, the lifetime within the least max_delegation_ttl. A denial does not
                // refuse: depth 0. No minted_under: none. A dead entry bounds nothing.
                List<Entity> chain = "system/capability/policy-entry".equals(p.entry().type())
                        ? storedMintChain(p.entry()) : null;
                if (chain != null) {
                    Caps.MintCarry c = Caps.mintCaveats(chain, created, skew());
                    caveatTerm = durationTerm(created, c.ttl());
                    depth = c.depth();
                }
            }
            exp = minDefined(durationTerm(created, p.ttlMs()), p.live() ? p.expiresAt() : null, caveatTerm);
        }
        Minted m = mint(remoteIdentity.rawHash(), grants, null, created, exp, null, true, depth);
        recordIssuance(m.token());
        return m;
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // resolution (§6.6) and handler facts
    // ═════════════════════════════════════════════════════════════════════════════════

    /** The longest prefix of {@code path} bound to a {@code system/handler}; null for none. */
    String resolveHandler(String path) {
        String p = path;
        while (true) {
            Entity e = store.getAt(p);
            if (e != null && "system/handler".equals(e.type())) {
                return p;
            }
            int slash = p.lastIndexOf('/');
            if (slash <= 0) {
                return null;
            }
            p = p.substring(0, slash);
        }
    }

    /** §5.6 {@code constraint_keys} of the handler a pattern resolves to on this peer. */
    public Caps.ConstraintKeys constraintKeys() {
        return (pattern, targetPeer) -> {
            String canonical = Caps.canonicalize(pattern, local);
            if (!Caps.validateAbsolutePath(canonical)) {
                return List.of();
            }
            String hp = resolveHandler(canonical);
            if (hp == null) {
                return List.of();
            }
            List<String> keys = V.texts(store.getAt(hp).present("constraint_keys"));
            return keys == null ? List.of() : keys;
        };
    }

    String relative(String absPattern) {
        String prefix = "/" + local + "/";
        return absPattern.startsWith(prefix) ? absPattern.substring(prefix.length()) : absPattern;
    }

    /** §6.3 {@code serve_bound}: {@code max_scope}, else the own grant, else nothing. */
    Caps.Authority serveBound(Entity handler, Entity grant) {
        EcfValue ms = handler == null ? null : handler.present("max_scope");
        if (ms != null) {
            return new Caps.Authority(ms, local);
        }
        if (grant != null) {
            return new Caps.Authority(grant.field("grants"), local);
        }
        return new Caps.Authority(V.arr(List.of()), local);
    }

    /** The request's view (§6.5): the store plus what this request carries. */
    Caps.Resolver view(Envelope env) {
        return new Caps.Resolver() {
            @Override public Entity get(byte[] h) {
                Entity e = env.get(h);
                return e != null ? e : store.getByHash(h);
            }
            @Override public Iterable<Entity> entities() {
                return env.included();
            }
        };
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // the dispatch chain (§6.5), in §5.2's order
    // ═════════════════════════════════════════════════════════════════════════════════

    /**
     * Dispatch an EXECUTE that passed the receive boundary on an ESTABLISHED session. Every
     * answer from here on names the envelope (§3.3).
     */
    public Outcome dispatch(Session s, Envelope env) {
        try {
            return dispatchInner(s, env);
        } catch (RuntimeException e) {
            if (System.getenv("PEER_DEBUG_500") != null) {
                e.printStackTrace();
            }
            return Outcome.err(500, "internal_error");
        }
    }

    private Outcome dispatchInner(Session s, Envelope env) {
        Entity exec = env.root();
        // (503 session_closing is decided by the session at admission, §4.0 Close (1).)
        // member types (§5.2's first step)
        Members.Fault mf = Members.execute(exec);
        if (mf != null) {
            return Outcome.err(mf.status(), mf.code(), mf.message());
        }
        String uri = exec.text("uri");
        String operation = exec.text("operation");
        String dpath = Caps.dispatchPath(uri, local);
        if (dpath != null && dpath.equals(connectPath())) {
            return connectEstablished(s, env, operation);
        }
        // the address gate (§6.5, §4.7), in every connection state
        if (dpath == null) {
            return Outcome.err(400, "invalid_path", "the uri does not canonicalize to a valid path");
        }
        if (!local.equals(Caps.extractPeer(uri, local))) {
            return Outcome.err(400, "invalid_request", "the uri targets another peer's namespace");
        }
        EcfValue audience = exec.present("audience");
        byte[] author = V.bytes(exec.present("author"));
        if (audience != null && !local.equals(V.text(audience))) {
            return Outcome.err(400, "invalid_request", "audience names another peer");
        }
        if (author != null && audience == null) {
            return Outcome.err(400, "invalid_request", "author present and audience absent");
        }
        // verify_request (§5.2)
        Caps.Resolver included = Caps.over(env.included());
        long now = now();
        long skew = skew();
        // 1. structure: an unprotected request carries expires_at (§4.2a)
        boolean hasExpiry = exec.present("expires_at") != null;
        if (author != null && !hasExpiry && (s == null || !s.isProtected(author))) {
            return Outcome.err(400, "invalid_request", "an unprotected request carries no expires_at");
        }
        // 2. the request's own signature, by its author
        if (author == null) {
            return Outcome.err(401, "authentication_failed", "no author");
        }
        if (Hashes.unsupportedFormat(author)) {
            return Outcome.err(400, "unsupported_content_hash_format", "author");
        }
        Entity authorId = Caps.identity(included, author);
        if (authorId == null) {
            return Outcome.err(401, "authentication_failed", "author not in included");
        }
        // §1.5 binds the 400 to "a key_type string" (the M1 reading, go A-GO-0815-1; F368): an
        // identity naming no key_type string keeps the signature step's 401.
        if (authorId.text("key_type") != null && !PeerIds.verifiesKeyType(authorId.text("key_type"))) {
            return Outcome.err(400, "unsupported_key_type", "author key_type");
        }
        if (!Identity.signatureVerifies(exec.rawHash(), author, authorId, included)) {
            return Outcome.err(401, "authentication_failed", "no verifying signature by the author");
        }
        // 2b. the author's deadline
        BigInteger expiresAt = V.uint(exec.present("expires_at"));
        if (expiresAt != null
                && BigInteger.valueOf(now).compareTo(expiresAt.add(BigInteger.valueOf(skew))) >= 0) {
            return Outcome.err(403, "request_expired");
        }
        // 3. the chain
        byte[] capH = V.bytes(exec.present("capability"));
        if (capH == null) {
            return Outcome.err(403, "capability_denied", "no capability");
        }
        if (Hashes.unsupportedFormat(capH)) {
            return Outcome.err(400, "unsupported_content_hash_format", "capability");
        }
        Entity cap = included.get(capH);
        if (cap == null) {
            return Outcome.err(403, "capability_denied", "capability not in included");
        }
        byte[] grantee = V.bytes(cap.present("grantee"));
        if (grantee == null || !Hashes.decodes(grantee) || Hashes.isZero(grantee)) {
            return Outcome.err(401, "unresolvable_grantee");
        }
        if (Hashes.unsupportedFormat(grantee)) {
            return Outcome.err(400, "unsupported_content_hash_format", "grantee");
        }
        if (Hashes.judge(grantee) != Hashes.Judgement.WELL_FORMED) {
            return Outcome.err(401, "unresolvable_grantee");
        }
        if (!Arrays.equals(grantee, author)) {
            return Outcome.err(403, "capability_denied", "grantee is not the author");
        }
        Caps.Chain chain = Caps.collect(cap, included);
        if (chain.error() == Caps.ChainError.TOO_DEEP) {
            return Outcome.err(400, "chain_depth_exceeded");
        }
        if (chain.error() == Caps.ChainError.UNSUPPORTED_FORMAT) {
            return Outcome.err(400, "unsupported_content_hash_format", "parent");
        }
        if (chain.error() != null) {
            return Outcome.err(403, "capability_denied", "chain does not resolve");
        }
        for (Entity link : chain.links()) {
            if (link.present("minted_under") != null) {
                return Outcome.err(403, "capability_denied", "a presented link carries minted_under");
            }
        }
        Caps.Verdict cv = Caps.verifyChain(chain.links(), included, local, now, skew, false, false, Identity.CRYPTO);
        if (!cv.allowed()) {
            return Outcome.err(cv.status(), cv.code());
        }
        // resource admission (§6.5)
        EcfValue resource = exec.present("resource");
        if (resource != null) {
            List<String> entries = new ArrayList<>(Caps.textsOrEmpty(V.get(resource, "targets")));
            entries.addAll(Caps.textsOrEmpty(V.present(resource, "exclude")));
            for (String entry : entries) {
                String n = Caps.normalize(entry);
                if (!Caps.pathRulesHold(n) || Caps.canonicalize(n, local).equals(Caps.NEVER_MATCH)) {
                    return Outcome.err(400, "invalid_path", "a resource entry is not an admissible path");
                }
            }
        }
        // handler resolution (§6.6)
        String pattern = resolveHandler(dpath);
        if (pattern == null) {
            return Outcome.err(404, "handler_not_found");
        }
        Caps.Resolver view = view(env);
        Caps.Authority caller = Caps.authorityOf(cap, local, view);
        // scope (check_permission)
        if (!Caps.checkPermission(operation, uri, resource, caller, pattern, local, constraintKeys())) {
            return Outcome.err(403, "capability_denied");
        }
        // validity of every link, revocation of every link, then the issuance record
        for (Entity link : chain.links()) {
            Caps.Verdict v = Caps.validity(link, now, skew);
            if (!v.allowed()) {
                return Outcome.err(v.status(), v.code());
            }
        }
        if (Caps.isRevoked(chain.links(), store::getAt, local)) {
            return Outcome.err(403, "capability_revoked");
        }
        Entity root = chain.links().get(chain.links().size() - 1);
        if (!Caps.holdsIssuanceRecord(root.rawHash(), store::getAt, local)) {
            return Outcome.err(403, "capability_denied", "no issuance record for the root");
        }
        // the handler's grant (§6.8)
        Entity handler = store.getAt(pattern);
        String rel = relative(pattern);
        Entity grant = store.getAt(abs("system/capability/grants/" + rel));
        NativeHandler body = natives.get(pattern);
        if (grant == null) {
            if (!emptyGrantScopeCompiled(handler)) {
                return Outcome.err(403, "permission_denied", "the handler's grant is absent");
            }
        } else if (!grantValid(grant)) {
            return Outcome.err(403, "permission_denied", "the handler's grant fails validation");
        }
        // operation-existence, a runnable body
        if (body == null) {
            String exprPath = V.text(handler.present("expression_path"));
            if (exprPath != null) {
                String ep = Caps.canonicalize(exprPath, local);
                Entity bound = Caps.validateAbsolutePath(ep) ? store.getAt(ep) : null;
                if (bound != null) {
                    byte[] recorded = V.bytes(handler.present("expression"));
                    if (recorded == null || !bound.sameHash(recorded)) {
                        return Outcome.err(403, "permission_denied", "the expression is not the one register recorded");
                    }
                }
            }
            return Outcome.err(501, "unsupported_operation", "no runnable body");
        }
        if (!body.implementsOperation(operation)) {
            return Outcome.err(501, "unsupported_operation");
        }
        String suffix = dpath.substring(pattern.length());
        Entity params = Entity.bind(exec.field("params"));
        Ctx ctx = new Ctx(this, s, env, exec, params, pattern, rel, suffix, resource, cap, caller,
                serveBound(handler, grant), grant, author, view);
        return body.handle(ctx);
    }

    /** §6.8 item 1's exception: compiled (no expression_path) with an empty grant scope. */
    private boolean emptyGrantScopeCompiled(Entity handler) {
        if (handler.present("expression_path") != null) {
            return false;
        }
        List<EcfValue> internal = V.array(handler.present("internal_scope"));
        List<EcfValue> requested = V.array(handler.present("requested_scope"));
        return (internal == null || internal.isEmpty()) && (requested == null || requested.isEmpty());
    }

    /** §6.8 dispatch-time grant validation, items 2–5. */
    boolean grantValid(Entity grant) {
        if (!"system/capability/token".equals(grant.type())) {
            return false;
        }
        if (!Arrays.equals(grant.bytes("granter"), identity.rawIdentityHash())) {
            return false;
        }
        Entity sig = store.getAt(abs("system/signature/" + grant.hex()));
        if (sig == null || !Identity.verifyBytes(grant.rawHash(), sig.bytes("signature"), identity.peerEntity())) {
            return false;
        }
        if (!Caps.validity(grant, now(), skew()).allowed()) {
            return false;
        }
        EcfValue mu = grant.present("minted_under");
        return mu == null || mintedUnderHolds(V.bytes(mu));
    }

    // ── connect operations on an established session (§4.7 steps 1a–4) ──────────────────

    private Outcome connectEstablished(Session s, Envelope env, String operation) {
        Entity exec = env.root();
        if (!operation.equals("authenticate") && !operation.equals("renew")) {
            return Outcome.err(501, "unsupported_operation");
        }
        if (operation.equals("authenticate")) {
            return Outcome.err(409, "connection_already_established");
        }
        for (String k : new String[] {"author", "capability", "audience", "expires_at"}) {
            if (exec.present(k) != null) {
                return Outcome.err(400, "invalid_request", "a connect EXECUTE carries " + k);
            }
        }
        if (s == null || !s.renewAllowed()) {
            return Outcome.err(429, "rate_limited");
        }
        Minted m = handshakeGrant(s.remoteIdentity(), s.remotePeerId());
        return Outcome.ok(Entity.make("system/capability/grant", V.obj("token", m.token().rawHash())),
                List.of(m.token(), m.signature(), identity.peerEntity()));
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // responses (§3.3)
    // ═════════════════════════════════════════════════════════════════════════════════

    /**
     * A signed EXECUTE_RESPONSE: {@code request} is the answered envelope's name when the
     * receive boundary established it (null otherwise). The response's own signature, whose
     * {@code target} is its root, and the responder's {@code system/peer} travel in {@code included}.
     */
    public Envelope response(String requestId, byte[] requestName, Outcome o) {
        Entity result = o.result() != null ? o.result() : Outcome.empty();
        EcfValue.Map data = V.obj("request_id", requestId == null ? "" : requestId,
                "status", (long) o.status(), "result", result.toCbor(),
                "request", requestName);
        Entity root = Entity.make("system/protocol/execute/response", data);
        Map<Envelope.Key, Entity> inc = new LinkedHashMap<>();
        for (Entity e : o.included()) {
            inc.put(new Envelope.Key(e.rawHash()), e);
        }
        inc.put(new Envelope.Key(identity.rawIdentityHash()), identity.peerEntity());
        Entity sig = identity.sign(root);
        inc.put(new Envelope.Key(sig.rawHash()), sig);
        return new Envelope(root, inc.values());
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // the §6.13(b) outbound seam: build, sign, send, await
    // ═════════════════════════════════════════════════════════════════════════════════

    private final java.util.concurrent.atomic.AtomicLong outCounter = new java.util.concurrent.atomic.AtomicLong();

    /** Sessions this peer dialed, one per peer, reused while they stay open (§6.11 (a)). */
    private final Map<String, Session> dialed = new ConcurrentHashMap<>();

    Session pooledSession(String peerId, java.util.function.Supplier<Session> dial) {
        synchronized (dialed) {
            Session existing = dialed.get(peerId);
            if (existing != null && existing.isOpen()) {
                return existing;
            }
            Session fresh = dial.get();
            if (fresh != null) {
                dialed.put(peerId, fresh);
            } else {
                dialed.remove(peerId);
            }
            return fresh;
        }
    }

    public String nextRequestId() {
        return "java-" + Long.toHexString(System.nanoTime()) + "-" + outCounter.incrementAndGet();
    }

    /**
     * Build and sign an authored EXECUTE from this peer. {@code capability} may be null (the
     * EXECUTE then carries no {@code capability}); {@code extra} goes into {@code included}.
     */
    public Envelope authored(String uri, String operation, Entity params, EcfValue resource, String audience,
                             Entity capability, List<Entity> extra, BigInteger expiresAt) {
        EcfValue.Map data = V.obj(
                "request_id", nextRequestId(),
                "uri", uri,
                "operation", operation,
                "params", params.toCbor(),
                "resource", resource,
                "author", identity.rawIdentityHash(),
                "capability", capability == null ? null : capability.rawHash(),
                "audience", audience,
                "expires_at", expiresAt);
        Entity exec = Entity.make("system/protocol/execute", data);
        List<Entity> inc = new ArrayList<>();
        if (capability != null) {
            inc.add(capability);
        }
        inc.addAll(extra);
        inc.add(identity.peerEntity());
        inc.add(identity.sign(exec));
        return new Envelope(exec, inc);
    }
}
