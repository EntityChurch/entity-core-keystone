package org.entitycore.protocol.peer;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.entitycore.protocol.codec.EcfValue;

/**
 * The native bodies of the handlers this peer installs itself: {@code system/tree} (§6.3),
 * {@code system/handler} (§6.2), {@code system/capability} (§6.2), {@code system/type} (§3.10),
 * {@code system/protocol/connect} (§4; its operations are served by the session and the
 * dispatcher, this body only answers a suffixed path), and the GUIDE-CONFORMANCE §7a pair.
 */
final class Handlers {
    private Handlers() { }

    static EcfValue opSpec(String in, String outType) {
        return V.obj("input_type", in, "output_type", outType);
    }

    static Map<String, EcfValue> ops(Object... kv) {
        Map<String, EcfValue> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], (EcfValue) kv[i + 1]);
        }
        return m;
    }

    static Map<String, EcfValue> treeOps() {
        return ops("get", opSpec("system/tree/get-request", null), "put", opSpec("system/tree/put-request", null));
    }

    static Map<String, EcfValue> handlerOps() {
        return ops("register", opSpec("system/handler/register-request", "system/handler/register-result"),
                "unregister", opSpec("primitive/any", null));
    }

    static Map<String, EcfValue> connectOps() {
        return ops("authenticate", opSpec("system/protocol/connect/authenticate", "system/capability/grant"),
                "renew", opSpec("primitive/any", "system/capability/grant"));
    }

    static Map<String, EcfValue> capabilityOps() {
        return ops("request", opSpec("system/capability/request", "system/capability/grant"),
                "revoke", opSpec("system/capability/revoke-request", null),
                "configure", opSpec("system/capability/policy-entry", null),
                "delegate", opSpec("system/capability/delegate-request", "system/capability/grant"));
    }

    static Map<String, EcfValue> typeOps() {
        return ops("validate", opSpec("system/type/validate-request", "system/type/validate-result"));
    }

    static Map<String, EcfValue> echoOps() {
        return ops("echo", opSpec("primitive/any", "primitive/any"));
    }

    static Map<String, EcfValue> dispatchOutboundOps() {
        return ops("dispatch", opSpec("primitive/any", "primitive/any"));
    }

    /** The tree handler's serve bound (A-JAVA-019). */
    static List<EcfValue> treeMaxScope() {
        return List.of(V.obj("handlers", V.obj("include", V.texts("system/tree")),
                "resources", V.obj("include", V.texts("/*/*")),
                "operations", V.obj("include", V.texts("get", "put"))));
    }

    /** The types handler's serve bound: it reads type definitions for a caller (A-JAVA-020). */
    static List<EcfValue> typeMaxScope() {
        return List.of(V.obj("handlers", V.obj("include", V.texts("system/tree")),
                "resources", V.obj("include", V.texts("system/type/*")),
                "operations", V.obj("include", V.texts("get"))));
    }

    /** The §3.3 cardinality rule for an operation that REQUIRES one concrete resource. */
    static Outcome requireOne(Ctx ctx, boolean targetsBinding) {
        List<String> eff = ctx.effectiveTargets();
        if (ctx.resource() == null || eff.isEmpty()) {
            return Outcome.err(400, "path_required");
        }
        if (eff.size() > 1) {
            return Outcome.err(400, "ambiguous_resource");
        }
        String t = eff.get(0);
        if (Caps.isPattern(t)) {
            return Outcome.err(400, "malformed_resource", "a pattern where a concrete path is required");
        }
        if (targetsBinding && (t.isEmpty() || t.endsWith("/"))) {
            return Outcome.err(400, "malformed_resource", "a listing path where a binding is required");
        }
        return null;
    }

    static EcfValue.Map paramsData(Ctx ctx) {
        return ctx.params() == null ? null : V.map(ctx.params().data());
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // system/tree (§6.3)
    // ═════════════════════════════════════════════════════════════════════════════════

    static final class Tree implements NativeHandler {
        private final Peer peer;

        Tree(Peer peer) {
            this.peer = peer;
        }

        @Override public boolean implementsOperation(String op) {
            return op.equals("get") || op.equals("put");
        }

        @Override public Outcome handle(Ctx ctx) {
            return ctx.operation().equals("get") ? get(ctx) : put(ctx);
        }

        private Outcome get(Ctx ctx) {
            EcfValue.Map p = paramsData(ctx);
            if (p == null) {
                return Outcome.err(400, "invalid_params", "get-request data is not a map");
            }
            EcfValue mode = V.present(p, "mode");
            if (mode != null && V.text(mode) == null) {
                return Outcome.err(400, "invalid_params", "mode is not text");
            }
            for (String k : new String[] {"limit", "offset"}) {
                EcfValue x = V.present(p, k);
                if (x != null && !V.isUint(x)) {
                    return Outcome.err(400, "invalid_params", k + " is not a uint");
                }
            }
            if (V.present(p, "tree_id") != null) {
                return Outcome.err(400, "invalid_params", "non-default trees are not served (A-JAVA-030)");
            }
            String local = ctx.local();
            if (ctx.resource() == null) {
                // BROAD-RESULT absent case: the root listing, and the root is checked (§6.3)
                return listing(ctx, "/" + local + "/", p);
            }
            List<String> eff = ctx.effectiveTargets();
            if (eff.isEmpty()) {
                return Outcome.err(400, "path_required");
            }
            if (eff.size() > 1) {
                return Outcome.err(400, "ambiguous_resource");
            }
            String t = eff.get(0);
            if (Caps.isPattern(t)) {
                return Outcome.err(400, "malformed_resource", "a pattern where a concrete path is required");
            }
            if (t.isEmpty() || t.endsWith("/")) {
                return listing(ctx, Caps.canonicalize(t, local), p);
            }
            String path = Caps.canonicalize(t, local);
            if (!Caps.validateAbsolutePath(path)) {
                return Outcome.err(400, "invalid_path");
            }
            if (!ctx.callerPath("get", path, "system/tree")) {
                return Outcome.err(403, "capability_denied");
            }
            Entity e = peer.store().getAt(path);
            if (e == null) {
                return Outcome.err(404, "not_found");
            }
            String m = mode == null ? "entity" : V.text(mode);
            if (m.equals("hash")) {
                return Outcome.ok(Entity.make("system/hash", V.b(e.rawHash())));
            }
            if (!m.equals("entity")) {
                return Outcome.err(400, "invalid_params", "mode is neither entity nor hash");
            }
            return Outcome.ok(e);
        }

        private Outcome listing(Ctx ctx, String prefix, EcfValue.Map p) {
            if (!prefix.equals("/")) {
                String bare = prefix.substring(0, prefix.length() - 1);
                if (!Caps.validateAbsolutePath(bare)) {
                    return Outcome.err(400, "invalid_path");
                }
            }
            if (!ctx.callerPath("get", prefix, "system/tree")) {
                return Outcome.err(403, "capability_denied");
            }
            List<Store.Row> rows = new ArrayList<>();
            for (Store.Row r : peer.store().list(prefix)) {
                if (ctx.callerPath("get", prefix + r.name(), "system/tree")) {
                    rows.add(r);
                }
            }
            int total = rows.size();
            BigInteger off = V.uint(V.present(p, "offset"));
            BigInteger lim = V.uint(V.present(p, "limit"));
            int from = off == null ? 0 : (int) Math.min(off.longValue(), total);
            int to = lim == null ? total : (int) Math.min((long) from + lim.min(BigInteger.valueOf(total)).longValue(), total);
            List<EcfValue.Map.Entry> entries = new ArrayList<>();
            for (Store.Row r : rows.subList(from, to)) {
                entries.add(new EcfValue.Map.Entry(V.t(r.name()),
                        V.obj("hash", r.hash(), "has_children", r.hasChildren())));
            }
            return Outcome.ok(Entity.make("system/tree/listing", V.obj(
                    "path", prefix,
                    "entries", new EcfValue.Map(entries),
                    "count", (long) total,
                    "offset", (long) from)));
        }

        private Outcome put(Ctx ctx) {
            Outcome bad = requireOne(ctx, true);
            if (bad != null) {
                return bad;
            }
            String path = Caps.canonicalize(ctx.effectiveTargets().get(0), ctx.local());
            if (!Caps.validateAbsolutePath(path)) {
                return Outcome.err(400, "invalid_path");
            }
            if (!ctx.callerPath("put", path, "system/tree")) {
                return Outcome.err(403, "capability_denied");
            }
            EcfValue.Map p = paramsData(ctx);
            if (p == null) {
                return Outcome.err(400, "invalid_params", "put-request data is not a map");
            }
            EcfValue entityV = V.present(p, "entity");
            Entity entity = null;
            if (entityV != null) {
                // admission: structure, then hash (§6.3)
                EcfValue.Map m = V.map(entityV);
                String type = m == null ? null : V.text(m.get("type"));
                byte[] ch = m == null ? null : V.bytes(m.get("content_hash"));
                if (m == null || type == null || type.isEmpty() || m.get("data") == null || ch == null) {
                    return Outcome.err(400, "invalid_request", "entity is not an entity");
                }
                Hashes.Judgement j = Hashes.judge(ch);
                if (j == Hashes.Judgement.MALFORMED) {
                    return Outcome.err(400, "invalid_request", "entity.content_hash is malformed");
                }
                if (j == Hashes.Judgement.UNSUPPORTED) {
                    return Outcome.err(400, "unsupported_content_hash_format");
                }
                entity = Entity.bind(m);
                if (entity == null) {
                    return Outcome.err(400, "hash_mismatch");
                }
            }
            // expected_hash: the key's presence decides (§3.9)
            EcfValue ev = V.get(p, "expected_hash");
            byte[] current = peer.store().hashAt(path);
            if (ev != null) {
                if (ev instanceof EcfValue.Null || Hashes.isZero(V.bytes(ev))) {
                    if (current != null) {
                        return Outcome.err(409, "hash_mismatch");
                    }
                } else {
                    byte[] eh = V.bytes(ev);
                    Hashes.Judgement j = eh == null ? Hashes.Judgement.MALFORMED : Hashes.judge(eh);
                    if (j == Hashes.Judgement.MALFORMED) {
                        return Outcome.err(400, "invalid_params", "expected_hash is not a system/hash");
                    }
                    if (j == Hashes.Judgement.UNSUPPORTED) {
                        return Outcome.err(400, "unsupported_content_hash_format");
                    }
                    if (current == null || !java.util.Arrays.equals(current, eh)) {
                        return Outcome.err(409, "hash_mismatch");
                    }
                }
            }
            if (entity != null) {
                Store.Write w = peer.store().bind(path, entity, ctx);
                Entity h = Entity.make("system/hash", V.b(entity.rawHash()));
                return w == Store.Write.HALTED ? Outcome.status(207, h) : Outcome.ok(h);
            }
            if (current == null) {
                return Outcome.err(404, "not_found");
            }
            Store.Write w = peer.store().unbind(path, ctx);
            // core 0.8.4.20 §6.3 *put's result* (-M): a removal answers the hash now bound there,
            // ZERO_HASH (§1.2: 0x00 then 32 bytes of 0x00), as a system/hash. BEFORE (until
            // 2026-12-21): an empty primitive/any.
            Entity zero = Entity.make("system/hash", V.b(new byte[33]));
            return w == Store.Write.HALTED ? Outcome.status(207, zero) : Outcome.ok(zero);
        }
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // system/handler (§6.2, §6.13(a))
    // ═════════════════════════════════════════════════════════════════════════════════

    static final class HandlerHandler implements NativeHandler {
        private final Peer peer;

        HandlerHandler(Peer peer) {
            this.peer = peer;
        }

        @Override public boolean implementsOperation(String op) {
            return op.equals("register") || op.equals("unregister");
        }

        @Override public Outcome handle(Ctx ctx) {
            Outcome bad = requireOne(ctx, true);
            if (bad != null) {
                return bad;
            }
            String local = ctx.local();
            String target = Caps.canonicalize(ctx.effectiveTargets().get(0), local);
            String prefix = "/" + local + "/system/handler/";
            if (!target.startsWith(prefix) || target.length() == prefix.length()) {
                return Outcome.err(400, "malformed_resource", "the install path is system/handler/{pattern}");
            }
            String pattern = target.substring(prefix.length());
            String patternPath = "/" + local + "/" + pattern;
            if (!Caps.validateAbsolutePath(patternPath)) {
                return Outcome.err(400, "invalid_path");
            }
            return ctx.operation().equals("register") ? register(ctx, pattern, patternPath) : unregister(ctx, pattern, patternPath);
        }

        private Outcome register(Ctx ctx, String pattern, String patternPath) {
            EcfValue.Map p = paramsData(ctx);
            EcfValue.Map manifest = p == null ? null : V.map(p.get("manifest"));
            if (manifest == null || V.text(manifest.get("name")) == null || V.map(manifest.get("operations")) == null) {
                return Outcome.err(400, "invalid_params", "register-request.manifest is not a manifest");
            }
            for (EcfValue.Map.Entry e : V.map(manifest.get("operations")).entries()) {
                if (V.text(e.key()) == null || V.map(e.value()) == null) {
                    return Outcome.err(400, "invalid_params", "manifest.operations is not a map of operation-specs");
                }
            }
            for (String k : new String[] {"max_scope", "internal_scope"}) {
                EcfValue x = V.present(manifest, k);
                if (x != null && V.array(x) == null) {
                    return Outcome.err(400, "invalid_params", "manifest." + k + " is not a list");
                }
            }
            EcfValue ck = V.present(manifest, "constraint_keys");
            if (ck != null && V.texts(ck) == null) {
                return Outcome.err(400, "invalid_params", "manifest.constraint_keys is not a list of text");
            }
            EcfValue ep = V.present(manifest, "expression_path");
            if (ep != null && V.text(ep) == null) {
                return Outcome.err(400, "invalid_params", "manifest.expression_path is not a path");
            }
            EcfValue mp = V.present(manifest, "pattern");
            if (mp != null && !pattern.equals(V.text(mp))) {
                return Outcome.err(400, "manifest_pattern_mismatch");
            }
            EcfValue typesV = V.present(p, "types");
            if (typesV != null) {
                EcfValue.Map tm = V.map(typesV);
                if (tm == null) {
                    return Outcome.err(400, "invalid_params", "types is not a map");
                }
                for (EcfValue.Map.Entry e : tm.entries()) {
                    if (V.text(e.key()) == null || V.map(e.value()) == null) {
                        return Outcome.err(400, "invalid_params", "types is not a map of type definitions");
                    }
                }
            }
            EcfValue rs = V.present(p, "requested_scope");
            if (rs != null && V.array(rs) == null) {
                return Outcome.err(400, "invalid_params", "requested_scope is not a list");
            }
            List<EcfValue> grantScope = rs != null ? V.array(rs)
                    : (V.present(manifest, "internal_scope") != null ? V.array(V.present(manifest, "internal_scope")) : List.of());
            for (EcfValue g : grantScope) {
                if (Caps.grantReadable(g) && Caps.hasUnmatchablePathPattern(g, ctx.local())) {
                    return Outcome.err(400, "invalid_path", "a grant pattern matches nothing");
                }
            }
            if (peer.store().getAt(patternPath) != null) {
                return Outcome.err(409, "path_exists");
            }
            // Mints at a caller's request: scope, time, revocation (§6.2 rules 1–3)
            Entity presented = ctx.callerCap();
            // core 0.8.4.18 register's pseudocode (rule 4, §5.7): judged as a delegation from the
            // authority this access runs under, before scope; an empty grant scope is never refused
            // for a caveat. The grant carries no delegation_caveats of its own.
            long now = peer.now();
            Caps.MintCarry carry = Mint.carry(presented, ctx, now, peer.skew());
            if (carry.denied() && !grantScope.isEmpty()) {
                return Outcome.err(403, "capability_denied", "the presented chain forbids the mint (rule 4)");
            }
            if (!Mint.covered(grantScope, presented, ctx)) {
                return Outcome.err(403, "scope_exceeds_authority");
            }
            // rules 2 and 4: MIN_DEFINED(presented.expires_at, now + ttl in force), overflow dropped.
            BigInteger presentedExp = Peer.minDefined(V.uint(presented.present("expires_at")),
                    Peer.durationTerm(now, carry.ttl()));
            if (presentedExp != null && presentedExp.compareTo(BigInteger.valueOf(now)) <= 0) {
                return Outcome.err(403, "capability_expired");
            }
            String exprPath = V.text(ep);
            byte[] expression = null;
            if (exprPath != null) {
                String abs = Caps.canonicalize(exprPath, ctx.local());
                Entity bound = Caps.validateAbsolutePath(abs) ? peer.store().getAt(abs) : null;
                expression = bound == null ? null : bound.rawHash();
            }
            Peer.Minted g = peer.mint(peer.identity().rawIdentityHash(), grantScope, null, now, presentedExp,
                    presented.rawHash(), true);
            Caps.Chain chain = Caps.collect(presented, ctx.view());
            peer.persistChain(chain.links(), ctx.view());
            Store st = peer.store();
            String local = ctx.local();
            st.bind("/" + local + "/system/handler/" + pattern, Entity.make("system/handler/interface", V.obj(
                    "pattern", pattern, "name", V.text(manifest.get("name")), "operations", manifest.get("operations"))));
            st.bind(patternPath, Entity.make("system/handler", V.obj(
                    "interface", "system/handler/" + pattern,
                    "max_scope", V.present(manifest, "max_scope"),
                    "internal_scope", V.present(manifest, "internal_scope"),
                    "constraint_keys", ck,
                    "expression_path", exprPath,
                    "expression", expression)));
            st.bind("/" + local + "/system/capability/grants/" + pattern, g.token());
            st.bind("/" + local + "/system/signature/" + g.token().hex(), g.signature());
            if (typesV != null) {
                for (EcfValue.Map.Entry e : V.map(typesV).entries()) {
                    st.bind("/" + local + "/system/type/" + V.text(e.key()), Entity.make("system/type", e.value()));
                }
            }
            return Outcome.ok(Entity.make("system/handler/register-result",
                    V.obj("pattern", pattern, "grant", g.token().data())), List.of(g.token(), g.signature()));
        }

        private Outcome unregister(Ctx ctx, String pattern, String patternPath) {
            Entity h = peer.store().getAt(patternPath);
            if (h == null || !"system/handler".equals(h.type())) {
                return Outcome.err(404, "not_registered");
            }
            String local = ctx.local();
            peer.store().unbind(patternPath);
            peer.store().unbind("/" + local + "/system/handler/" + pattern);
            peer.store().unbind("/" + local + "/system/capability/grants/" + pattern);
            return Outcome.ok(Outcome.empty());
        }
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // mints at a caller's request (§6.2), shared by register / request / configure / delegate
    // ═════════════════════════════════════════════════════════════════════════════════

    static final class Mint {
        private Mint() { }

        /**
         * §6.2 rule 1 / §5.5a surface 4: every grant minted (read in this peer's frame) is covered
         * by some grant of the presented capability (read in its granter's frame).
         */
        /**
         * §5.7 {@code mint_caveats} over the PRESENTED capability's chain (§5.5), from the request's
         * view (a chain that does not resolve was refused at verify; read as collected here, which
         * can only under-count a caveat).
         */
        static Caps.MintCarry carry(Entity presented, Ctx ctx, long createdAt, long skew) {
            return Caps.mintCaveats(Caps.collect(presented, ctx.view()).links(), createdAt, skew);
        }

        static boolean covered(List<EcfValue> minted, Entity presented, Ctx ctx) {
            String local = ctx.local();
            String frame = Caps.frameOf(presented, local, ctx.view());
            if (frame == null) {
                return false;
            }
            List<EcfValue> parents = new ArrayList<>();
            for (EcfValue g : Caps.grantsOf(presented.data())) {
                parents.add(Caps.absolute(g, frame));
            }
            for (EcfValue g : minted) {
                if (!Caps.grantCoveredBy(Caps.absolute(g, local), parents, local)) {
                    return false;
                }
            }
            return true;
        }

        /** Every grant covered by some grant of a list read in this peer's frame (a policy entry). */
        static boolean coveredLocal(List<EcfValue> minted, List<EcfValue> ceiling, String local) {
            List<EcfValue> parents = new ArrayList<>();
            for (EcfValue g : ceiling) {
                parents.add(Caps.absolute(g, local));
            }
            for (EcfValue g : minted) {
                if (!Caps.grantCoveredBy(Caps.absolute(g, local), parents, local)) {
                    return false;
                }
            }
            return true;
        }

        /**
         * §3.6 rule 1 at mint: {@code grants} absent / not an array / carrying an unreadable grant →
         * 400 invalid_request (unsupported_key_type when a peers value's form is the only defect);
         * then a path pattern that matches nothing → 400 invalid_path (§5.4). Null when fine.
         */
        static Outcome readable(EcfValue grantsV, String local) {
            List<EcfValue> grants = V.array(grantsV);
            if (grants == null) {
                return Outcome.err(400, "invalid_request", "grants absent or not an array");
            }
            boolean onlyPeerForm = true;
            boolean anyUnreadable = false;
            for (EcfValue g : grants) {
                if (!Caps.grantReadable(g)) {
                    anyUnreadable = true;
                    if (!Caps.unreadableOnlyByPeerForm(g)) {
                        onlyPeerForm = false;
                    }
                }
            }
            if (anyUnreadable) {
                return onlyPeerForm ? Outcome.err(400, "unsupported_key_type", "a peers value is not in its key type's form")
                        : Outcome.err(400, "invalid_request", "a grant is not readable");
            }
            for (EcfValue g : grants) {
                if (Caps.hasUnmatchablePathPattern(g, local)) {
                    return Outcome.err(400, "invalid_path", "a grant pattern matches nothing");
                }
            }
            return null;
        }
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // system/capability (§6.2)
    // ═════════════════════════════════════════════════════════════════════════════════

    static final class CapabilityHandler implements NativeHandler {
        private final Peer peer;

        CapabilityHandler(Peer peer) {
            this.peer = peer;
        }

        @Override public boolean implementsOperation(String op) {
            return Set.of("request", "revoke", "configure", "delegate").contains(op);
        }

        @Override public Outcome handle(Ctx ctx) {
            return switch (ctx.operation()) {
                case "request" -> request(ctx);
                case "revoke" -> revoke(ctx);
                case "configure" -> configure(ctx);
                default -> delegate(ctx);
            };
        }

        private Outcome grantOut(Peer.Minted m, List<Entity> extra) {
            List<Entity> inc = new ArrayList<>(List.of(m.token(), m.signature(), peer.identity().peerEntity()));
            inc.addAll(extra);
            return Outcome.ok(Entity.make("system/capability/grant", V.obj("token", m.token().rawHash())), inc);
        }

        private Outcome request(Ctx ctx) {
            EcfValue.Map p = paramsData(ctx);
            Outcome bad = Mint.readable(p == null ? null : p.get("grants"), ctx.local());
            if (bad != null) {
                return bad;
            }
            EcfValue ttlV = V.present(p, "ttl_ms");
            if (ttlV != null && !V.isUint(ttlV)) {
                return Outcome.err(400, "invalid_params", "ttl_ms is not a uint");
            }
            List<EcfValue> grants = V.array(p.get("grants"));
            Entity authorId = ctx.view().get(ctx.author());
            Peer.Policy policy = peer.policyFor(ctx.author(), PeerIds.peerIdOf(authorId));
            // core 0.8.4.18 request step 2a (§6.2 rule 4): judged as a delegation from the presented
            // capability, before step 3; a denying chain is 403 capability_denied unless the ask is
            // empty (minted, depth 0).
            long created = peer.now();
            Caps.MintCarry carry = Mint.carry(ctx.callerCap(), ctx, created, peer.skew());
            if (carry.denied() && !grants.isEmpty()) {
                return Outcome.err(403, "capability_denied", "the presented chain forbids the mint (rule 4)");
            }
            if (!Mint.covered(grants, ctx.callerCap(), ctx)) {
                return Outcome.err(403, "scope_exceeds_authority");
            }
            if (policy != null && !(policy.live() ? Mint.coveredLocal(grants, policy.grants(), ctx.local()) : grants.isEmpty())) {
                return Outcome.err(403, "scope_exceeds_authority");
            }
            BigInteger exp = Peer.minDefined(
                    V.uint(ctx.callerCap().present("expires_at")),
                    policy == null ? null : Peer.durationTerm(created, policy.ttlMs()),
                    Peer.durationTerm(created, V.uint(ttlV)),
                    policy != null && policy.live() ? policy.expiresAt() : null,
                    Peer.durationTerm(created, carry.ttl()));   // step 4's fourth term (rule 4)
            if (exp != null && exp.compareTo(BigInteger.valueOf(created)) <= 0) {
                return Outcome.err(403, "capability_expired");
            }
            Peer.Minted m = peer.mint(ctx.author(), grants, null, created, exp, null, true, carry.depth());
            peer.recordIssuance(m.token());
            return grantOut(m, List.of());
        }

        private Outcome delegate(Ctx ctx) {
            if (!java.util.Arrays.equals(ctx.author(), peer.identity().rawIdentityHash())) {
                return Outcome.err(501, "unsupported_operation", "delegate is same-peer-only in v1");
            }
            EcfValue.Map p = paramsData(ctx);
            byte[] parentH = p == null ? null : V.bytes(p.get("parent"));
            Hashes.Judgement pj = parentH == null ? Hashes.Judgement.MALFORMED : Hashes.judge(parentH);
            if (pj == Hashes.Judgement.MALFORMED || Hashes.isZero(parentH)) {
                return Outcome.err(400, "invalid_params", "parent is not a capability hash");
            }
            if (pj == Hashes.Judgement.UNSUPPORTED) {
                return Outcome.err(400, "unsupported_content_hash_format");
            }
            Outcome bad = Mint.readable(p.get("grants"), ctx.local());
            if (bad != null) {
                return bad;
            }
            EcfValue ttlV = V.present(p, "ttl_ms");
            if (ttlV != null && !V.isUint(ttlV)) {
                return Outcome.err(400, "invalid_params", "ttl_ms is not a uint");
            }
            Entity parent = ctx.view().get(parentH);
            if (parent == null || !"system/capability/token".equals(parent.type())
                    || !java.util.Arrays.equals(parent.bytes("grantee"), ctx.author())) {
                return Outcome.err(403, "capability_denied", "the caller does not hold the parent");
            }
            List<EcfValue> grants = V.array(p.get("grants"));
            if (!Mint.covered(grants, parent, ctx)) {
                return Outcome.err(403, "scope_exceeds_authority");
            }
            long created = peer.now();
            BigInteger exp = Peer.minDefined(V.uint(parent.present("expires_at")),
                    Peer.durationTerm(created, V.uint(ttlV)));
            if (exp != null && exp.compareTo(BigInteger.valueOf(created)) <= 0) {
                return Outcome.err(403, "capability_expired");
            }
            Peer.Minted m = peer.mint(ctx.author(), grants, parentH, created, exp, null, true);
            List<Entity> bundle = new ArrayList<>();
            Caps.Chain chain = Caps.collect(parent, ctx.view());
            for (Entity link : chain.links()) {
                bundle.add(link);
                for (Entity s : ctx.view().entities()) {
                    if ("system/signature".equals(s.type()) && link.sameHash(s.bytes("target"))) {
                        bundle.add(s);
                    }
                }
                Entity sig = peer.store().getAt("/" + ctx.local() + "/system/signature/" + link.hex());
                if (sig != null) {
                    bundle.add(sig);
                }
            }
            return grantOut(m, bundle);
        }

        private Outcome revoke(Ctx ctx) {
            EcfValue.Map p = paramsData(ctx);
            byte[] token = p == null ? null : V.bytes(p.get("token"));
            // malformed wins (§4.11): a token that does not decode, or is the wrong width for a
            // format this peer runs, is malformed whatever else it is (§1.2: no byte string but
            // 0x00 ‖ 0x00×32 is the zero hash, and that one names no capability either).
            Hashes.Judgement tj = token == null ? Hashes.Judgement.MALFORMED : Hashes.judge(token);
            if (tj == Hashes.Judgement.MALFORMED || Hashes.isZero(token)) {
                return Outcome.err(400, "invalid_params", "token is not a capability hash");
            }
            if (tj == Hashes.Judgement.UNSUPPORTED) {
                return Outcome.err(400, "unsupported_content_hash_format");
            }
            EcfValue reason = V.present(p, "reason");
            if (reason != null && V.text(reason) == null) {
                return Outcome.err(400, "invalid_params", "reason is not text");
            }
            String rel = "system/capability/revocations/" + Hashes.hex(token);
            if (!Caps.checkGrantCovers("system/capability", "revoke", V.obj("targets", V.texts(rel)),
                    ctx.caller(), ctx.local(), peer.constraintKeys())) {
                return Outcome.err(403, "capability_denied");
            }
            Entity marker = Entity.make("system/capability/revocation",
                    V.obj("token", token, "reason", reason, "revoked_at", peer.now()));
            peer.store().bind("/" + ctx.local() + "/" + rel, marker);
            return Outcome.ok(marker);
        }

        private Outcome configure(Ctx ctx) {
            EcfValue.Map p = paramsData(ctx);
            String pp = p == null ? null : V.text(p.get("peer_pattern"));
            if (pp == null) {
                return Outcome.err(400, "invalid_request", "peer_pattern absent or not text");
            }
            // classification order (§6.2)
            if (!pp.equals("default") && !PeerIds.isCanonical(pp)) {
                if (!pp.isEmpty() && pp.chars().allMatch(c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                    if (!(pp.length() == 66 && pp.startsWith("00"))) {
                        return Outcome.err(400, "invalid_request", "a hex peer_pattern is 00 and 64 hex digits");
                    }
                } else if (PeerIds.decode(pp) != null) {
                    return Outcome.err(400, "unsupported_key_type");
                } else {
                    return Outcome.err(400, "invalid_request", "peer_pattern is none of the three forms");
                }
            }
            Outcome bad = Mint.readable(p.get("grants"), ctx.local());
            if (bad != null) {
                return bad;
            }
            EcfValue ttlV = V.present(p, "ttl_ms");
            if (ttlV != null && !V.isUint(ttlV)) {
                return Outcome.err(400, "invalid_request", "ttl_ms is not a uint");
            }
            EcfValue notes = V.present(p, "notes");
            if (notes != null && V.text(notes) == null) {
                return Outcome.err(400, "invalid_request", "notes is not text");
            }
            String rel = "system/capability/policy/" + pp;
            if (!Caps.checkGrantCovers("system/capability", "configure", V.obj("targets", V.texts(rel)),
                    ctx.caller(), ctx.local(), peer.constraintKeys())) {
                return Outcome.err(403, "capability_denied");
            }
            List<EcfValue> grants = V.array(p.get("grants"));
            Entity presented = ctx.callerCap();
            // core 0.8.4.18 configure's Order: classification, this path's 403, then rule 4 (403
            // capability_denied, an empty entry excepted), then scope_exceeds_authority. The entry
            // carries no caveats: a token minted under it reads them through minted_under (§4.4).
            if (Mint.carry(presented, ctx, peer.now(), peer.skew()).denied() && !grants.isEmpty()) {
                return Outcome.err(403, "capability_denied", "the presented chain forbids the mint (rule 4)");
            }
            if (!Mint.covered(grants, presented, ctx)) {
                return Outcome.err(403, "scope_exceeds_authority");
            }
            BigInteger exp = V.uint(presented.present("expires_at"));
            if (exp != null && exp.compareTo(BigInteger.valueOf(peer.now())) <= 0) {
                return Outcome.err(403, "capability_expired");
            }
            Caps.Chain chain = Caps.collect(presented, ctx.view());
            peer.persistChain(chain.links(), ctx.view());
            Entity entry = Entity.make("system/capability/policy-entry", V.obj(
                    "peer_pattern", pp, "grants", V.arr(grants), "ttl_ms", ttlV,
                    "expires_at", exp, "minted_under", presented.rawHash(), "notes", notes));
            peer.store().bind("/" + ctx.local() + "/" + rel, entry);
            return Outcome.ok(entry);
        }
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // system/type (§3.10)
    // ═════════════════════════════════════════════════════════════════════════════════

    static final class Types implements NativeHandler {
        private final Peer peer;

        Types(Peer peer) {
            this.peer = peer;
        }

        @Override public boolean implementsOperation(String op) {
            return op.equals("validate");
        }

        @Override public Outcome handle(Ctx ctx) {
            EcfValue.Map p = paramsData(ctx);
            if (p == null) {
                return Outcome.err(400, "invalid_params", "validate-request data is not a map");
            }
            EcfValue entV = p.get("entity");
            EcfValue.Map ent = V.map(entV);
            EcfValue tn = V.present(p, "type_name");
            if (tn != null && V.text(tn) == null) {
                return Outcome.err(400, "invalid_params", "type_name is not a type name");
            }
            String typeName = tn != null ? V.text(tn) : (ent == null ? null : V.text(ent.get("type")));
            if (typeName == null) {
                return Outcome.err(400, "invalid_request", "type_name and entity.type are both absent");
            }
            if (ent == null || ent.get("data") == null) {
                return Outcome.err(400, "invalid_params", "entity is not an entity");
            }
            String path = "/" + ctx.local() + "/system/type/" + typeName;
            if (!Caps.validateAbsolutePath(path)) {
                return Outcome.err(400, "invalid_params", "type_name is not a type path");
            }
            if (!ctx.callerPath("get", path, "system/tree")) {
                return Outcome.err(403, "capability_denied");
            }
            Entity def = peer.store().getAt(path);
            if (def == null) {
                return Outcome.err(404, "not_found", "no such type");
            }
            List<EcfValue> violations = new ArrayList<>();
            List<String> unevaluated = new ArrayList<>();
            TypeCheck.check(peer, ctx.local(), def, ent.get("data"), "", violations, unevaluated, 0);
            boolean valid = violations.isEmpty();
            return Outcome.ok(Entity.make("system/type/validate-result", V.obj(
                    "valid", valid,
                    "violations", valid ? null : V.arr(violations),
                    "unevaluated_fields", unevaluated.isEmpty() ? null : V.texts(unevaluated))));
        }
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // system/protocol/connect: authenticate and renew are served on the connect path itself
    // (the session, and Peer#connectEstablished); a suffixed path reaches this body.
    // ═════════════════════════════════════════════════════════════════════════════════

    static final class Connect implements NativeHandler {
        @Override public boolean implementsOperation(String op) {
            return false;
        }

        @Override public Outcome handle(Ctx ctx) {
            return Outcome.err(501, "unsupported_operation");
        }
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // GUIDE-CONFORMANCE §7a
    // ═════════════════════════════════════════════════════════════════════════════════

    /** {@code system/validate/echo}: the params entity, verbatim. */
    static final class Echo implements NativeHandler {
        @Override public boolean implementsOperation(String op) {
            return op.equals("echo");
        }

        @Override public Outcome handle(Ctx ctx) {
            return Outcome.ok(ctx.params());
        }
    }

    /** {@code system/validate/dispatch-outbound}: originate one EXECUTE back to the caller (§6.13(b)). */
    static final class DispatchOutbound implements NativeHandler {
        private final Peer peer;
        /** The ceiling this handler honours for {@code deadline_ms}; above it, it refuses (§7a.1b). */
        static final long MAX_DEADLINE_MS = 120_000;
        static final long DEFAULT_DEADLINE_MS = 30_000;

        DispatchOutbound(Peer peer) {
            this.peer = peer;
        }

        @Override public boolean implementsOperation(String op) {
            return op.equals("dispatch");
        }

        @Override public Outcome handle(Ctx ctx) {
            return Outbound.dispatch(peer, ctx);
        }
    }
}
