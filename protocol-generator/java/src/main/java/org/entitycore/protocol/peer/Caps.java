package org.entitycore.protocol.peer;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

import org.entitycore.protocol.codec.EcfValue;

/**
 * The capability algebra, transcribed from the §5 pseudocode: §5.4 paths and patterns, §5.2's
 * scope matching and permission checks, §5.5's chain walk and verification, §5.6 attenuation,
 * §5.7 caveats, §5.1 revocation, and §6.3's path checks. Every function is total and fails
 * closed. Names follow the text so a reader can put the two side by side.
 */
public final class Caps {
    private Caps() { }

    /** How an entity a check needs is looked up: the request's view (§5.1 {@code resolve}). */
    public interface Resolver {
        Entity get(byte[] h);

        /** Every entity the view carries, for target-matching a signature (§5.2). */
        default Iterable<Entity> entities() {
            return List.of();
        }
    }

    /** A resolver over a list of entities (an envelope's {@code included}, or a merged bundle). */
    public static Resolver over(java.util.Collection<Entity> entities) {
        java.util.Map<Envelope.Key, Entity> m = new java.util.LinkedHashMap<>();
        for (Entity e : entities) {
            m.putIfAbsent(new Envelope.Key(e.rawHash()), e);
        }
        return new Resolver() {
            @Override public Entity get(byte[] h) {
                return h == null ? null : m.get(new Envelope.Key(h));
            }
            @Override public Iterable<Entity> entities() {
                return m.values();
            }
        };
    }

    /** {@code constraint_keys} of the handler a pattern names on a peer (§5.6); empty when none. */
    public interface ConstraintKeys {
        List<String> of(String handlerPattern, String targetPeer);
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // §1.4 / §5.4 — paths and patterns
    // ═════════════════════════════════════════════════════════════════════════════════

    public static final String NEVER_MATCH = "/never-match";

    /** §1.4 {@code normalize}. */
    public static String normalize(String uri) {
        return uri.startsWith("entity://") ? "/" + uri.substring(9) : uri;
    }

    /** §5.4 {@code canonicalize}: TOTAL — a canonical path or {@link #NEVER_MATCH}. */
    public static String canonicalize(String path, String frame) {
        String p = normalize(path);
        if (p.startsWith("./") || p.startsWith("../")) {
            return NEVER_MATCH;
        }
        if (p.startsWith("*/")) {
            return NEVER_MATCH;
        }
        if (p.startsWith("/")) {
            return p;
        }
        return "/" + frame + "/" + p;
    }

    /** §5.4 {@code path_rules_hold}: no control character, no empty segment. */
    public static boolean pathRulesHold(String path) {
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                return false;
            }
        }
        return !path.contains("//");
    }

    /** §5.4 {@code validate_absolute_path}: true when the path is valid. */
    public static boolean validateAbsolutePath(String path) {
        if (!pathRulesHold(path)) {
            return false;
        }
        if (!path.startsWith("/")) {
            return false;
        }
        String rest = path.substring(1);
        int slash = rest.indexOf('/');
        String first = (slash < 0) ? rest : rest.substring(0, slash);
        if (!PeerIds.isPeerIdShape(first)) {
            return false;
        }
        PeerIds.Decoded d = PeerIds.decode(first);
        if (d != null && PeerIds.hasDeclaredForm(d.keyType())
                && !PeerIds.inDeclaredForm(d.keyType(), d.hashType(), d.digest())) {
            return false;
        }
        return true;
    }

    /** §5.4 {@code matches_pattern}. Both operands canonical. */
    public static boolean matchesPattern(String path, String pattern) {
        if (path.equals(NEVER_MATCH) || pattern.equals(NEVER_MATCH)) {
            return false;
        }
        if (pattern.equals("*")) {
            return true;
        }
        if (pattern.startsWith("/*/")) {
            String remainder = pattern.substring(3);
            if (path.isEmpty()) {
                return false;
            }
            int second = path.substring(1).indexOf('/');
            if (second < 0) {
                return false;
            }
            String pathRest = path.substring(second + 2);
            return matchesPattern(pathRest, remainder);
        }
        if (pattern.endsWith("/*")) {
            String prefix = pattern.substring(0, pattern.length() - 1);
            return path.startsWith(prefix);
        }
        return path.equals(pattern);
    }

    public static boolean isPattern(String p) {
        return p.indexOf('*') >= 0;
    }

    /** §1.4 {@code dispatch_path}: the canonical dispatch path, or null for {@code 400 invalid_path}. */
    public static String dispatchPath(String uri, String local) {
        String canonical = canonicalize(normalize(uri), local);
        return validateAbsolutePath(canonical) ? canonical : null;
    }

    /** §5.2 {@code extract_peer}: null is NO_PEER. */
    public static String extractPeer(String uri, String local) {
        String canonical = dispatchPath(uri, local);
        if (canonical == null) {
            return null;
        }
        String rest = canonical.substring(1);
        int slash = rest.indexOf('/');
        return slash < 0 ? rest : rest.substring(0, slash);
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // §5.2 — scopes and grants
    // ═════════════════════════════════════════════════════════════════════════════════

    public enum Dim { PATH, ID }

    static boolean scopeValueMatches(String value, String pattern, Dim dim, String local, String frame) {
        if (dim == Dim.ID) {
            if (pattern.equals("*")) {
                return true;
            }
            if (pattern.endsWith("/*")) {
                return value.startsWith(pattern.substring(0, pattern.length() - 1));
            }
            return value.equals(pattern);
        }
        return matchesPattern(canonicalize(value, local), canonicalize(pattern, frame));
    }

    /** §5.2 {@code matches_scope}. The scope is readable (checked by the caller first). */
    public static boolean matchesScope(String value, EcfValue scope, Dim dim, String local, String frame) {
        List<String> include = V.texts(V.get(scope, "include"));
        if (include == null) {
            return false;
        }
        boolean matched = false;
        for (String p : include) {
            if (scopeValueMatches(value, p, dim, local, frame)) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            return false;
        }
        EcfValue ex = V.present(scope, "exclude");
        if (ex != null) {
            List<String> exclude = V.texts(ex);
            if (exclude == null) {
                return false;
            }
            for (String p : exclude) {
                if (dim == Dim.PATH && canonicalize(p, frame).equals(NEVER_MATCH)) {
                    return false;
                }
                if (scopeValueMatches(value, p, dim, local, frame)) {
                    return false;
                }
            }
        }
        return true;
    }

    /** §5.2 {@code scope_readable}. */
    public static boolean scopeReadable(EcfValue scope, boolean isPeers) {
        if (!(scope instanceof EcfValue.Map)) {
            return false;
        }
        List<String> include = V.texts(V.get(scope, "include"));
        if (include == null) {
            return false;
        }
        List<String> all = new ArrayList<>(include);
        EcfValue ex = V.present(scope, "exclude");
        if (ex != null) {
            List<String> exclude = V.texts(ex);
            if (exclude == null) {
                return false;
            }
            all.addAll(exclude);
        }
        if (isPeers) {
            for (String p : all) {
                if (!p.equals("*") && !PeerIds.isCanonical(p)) {
                    return false;
                }
            }
        }
        return true;
    }

    /** §5.2 {@code grant_readable}. */
    public static boolean grantReadable(EcfValue grant) {
        if (!(grant instanceof EcfValue.Map)) {
            return false;
        }
        for (String dim : new String[] {"handlers", "resources", "operations"}) {
            if (!scopeReadable(V.get(grant, dim), false)) {
                return false;
            }
        }
        EcfValue peers = V.present(grant, "peers");
        if (peers != null && !scopeReadable(peers, true)) {
            return false;
        }
        for (String m : new String[] {"constraints", "allowances"}) {
            EcfValue v = V.present(grant, m);
            if (v != null && !(v instanceof EcfValue.Map)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether a grant is unreadable ONLY because a {@code peers} value decodes as a peer-id in a
     * form §1.5 does not admit (§3.6 rule 1: {@code 400 unsupported_key_type} at mint).
     */
    public static boolean unreadableOnlyByPeerForm(EcfValue grant) {
        if (grantReadable(grant)) {
            return false;
        }
        EcfValue peers = V.present(grant, "peers");
        if (peers == null || !scopeReadable(peers, false)) {
            return false;
        }
        // the grant reads with `peers` ignored, and peers' strings fail only the form test
        EcfValue.Map without = V.with(V.map(grant), "peers", null);
        if (!grantReadable(without)) {
            return false;
        }
        List<String> vals = new ArrayList<>(V.texts(V.get(peers, "include")));
        EcfValue ex = V.present(peers, "exclude");
        if (ex != null) {
            vals.addAll(V.texts(ex));
        }
        for (String p : vals) {
            if (!p.equals("*") && !PeerIds.isCanonical(p) && PeerIds.decode(p) == null) {
                return false;                  // a value that is not a peer-id at all
            }
        }
        return true;
    }

    /** Any {@code handlers}/{@code resources} pattern that canonicalizes to NEVER_MATCH (§5.4). */
    public static boolean hasUnmatchablePathPattern(EcfValue grant, String frame) {
        for (String dim : new String[] {"handlers", "resources"}) {
            EcfValue scope = V.get(grant, dim);
            for (String key : new String[] {"include", "exclude"}) {
                List<EcfValue> items = V.array(V.present(scope, key));
                if (items == null) {
                    continue;
                }
                for (EcfValue it : items) {
                    String p = V.text(it);
                    if (p != null && canonicalize(p, frame).equals(NEVER_MATCH)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** §5.2 {@code constraints_declared}. */
    static boolean constraintsDeclared(EcfValue grant, String handlerPattern, String targetPeer,
                                       String local, ConstraintKeys ckeys) {
        EcfValue c = V.present(grant, "constraints");
        EcfValue.Map cm = V.map(c);
        if (cm == null || cm.entries().isEmpty()) {
            return true;
        }
        List<String> declared = (targetPeer != null && targetPeer.equals(local))
                ? ckeys.of(handlerPattern, targetPeer) : List.of();
        for (EcfValue.Map.Entry e : cm.entries()) {
            String k = V.text(e.key());
            if (k == null || !declared.contains(k)) {
                return false;
            }
        }
        return true;
    }

    static EcfValue peersScope(EcfValue grant, String local) {
        EcfValue p = V.present(grant, "peers");
        return p != null ? p : V.obj("include", V.texts(local));
    }

    static List<EcfValue> grantsOf(EcfValue capData) {
        List<EcfValue> g = V.array(V.get(capData, "grants"));
        return g == null ? List.of() : g;
    }

    /** §5.2 {@code effective_targets}: the RAW survivors. Absent resource → empty. */
    public static List<String> effectiveTargets(EcfValue resource, String local) {
        if (resource == null) {
            return List.of();
        }
        List<String> callerExclude = textsOrEmpty(V.present(resource, "exclude"));
        for (String e : callerExclude) {
            if (canonicalize(e, local).equals(NEVER_MATCH)) {
                return List.of();
            }
        }
        List<String> out = new ArrayList<>();
        for (String target : textsOrEmpty(V.present(resource, "targets"))) {
            String ct = canonicalize(target, local);
            if (isCoveredBy(ct, callerExclude, local)) {
                continue;
            }
            out.add(target);
        }
        return out;
    }

    static List<String> textsOrEmpty(EcfValue v) {
        List<String> l = V.texts(v);
        return l == null ? List.of() : l;
    }

    /** §5.2 {@code is_covered_by}. */
    public static boolean isCoveredBy(String p, List<String> set, String frame) {
        for (String x : set) {
            if (matchesPattern(p, canonicalize(x, frame))) {
                return true;
            }
        }
        return false;
    }

    /** §5.2 {@code check_resource_scope}. */
    public static boolean checkResourceScope(EcfValue resource, EcfValue grantResources, String local, String frame) {
        List<String> callerExclude = textsOrEmpty(V.present(resource, "exclude"));
        List<String> grantInclude = textsOrEmpty(V.get(grantResources, "include"));
        List<String> grantExclude = textsOrEmpty(V.present(grantResources, "exclude"));
        for (String target : effectiveTargets(resource, local)) {
            String ct = canonicalize(target, local);
            if (!isPattern(ct) && !validateAbsolutePath(ct)) {
                return false;
            }
            if (!isCoveredBy(ct, grantInclude, frame)) {
                return false;
            }
            if (isPattern(ct)) {
                for (String ge : grantExclude) {
                    String cge = canonicalize(ge, frame);
                    if (cge.equals(NEVER_MATCH)) {
                        return false;
                    }
                    if (!patternsOverlap(ct, cge)) {
                        continue;
                    }
                    if (!isCoveredBy(cge, callerExclude, local)) {
                        return false;
                    }
                }
            } else {
                for (String ge : grantExclude) {
                    String cge = canonicalize(ge, frame);
                    if (cge.equals(NEVER_MATCH)) {
                        return false;
                    }
                    if (matchesPattern(ct, cge)) {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    static String stripWildcard(String p) {
        if (p.endsWith("/*")) {
            return p.substring(0, p.length() - 2);
        }
        if (p.equals("*")) {
            return "";
        }
        return p;
    }

    /** §5.2 {@code patterns_overlap}: may answer true too often, never false too often. */
    public static boolean patternsOverlap(String a, String b) {
        if (!isPattern(a)) {
            return matchesPattern(a, b);
        }
        if (!isPattern(b)) {
            return matchesPattern(b, a);
        }
        if (a.startsWith("/*/") || b.startsWith("/*/")) {
            return patternsOverlap(afterPeer(a), afterPeer(b));
        }
        String pa = stripWildcard(a);
        String pb = stripWildcard(b);
        return pa.startsWith(pb) || pb.startsWith(pa);
    }

    static String afterPeer(String p) {
        if (p.equals("*") || p.equals("/*")) {
            return "*";
        }
        if (p.isEmpty()) {
            return "";
        }
        int second = p.substring(1).indexOf('/');
        if (second < 0) {
            return "";
        }
        return p.substring(second + 2);
    }

    // ── frames (§5.5a, §5.6) ─────────────────────────────────────────────────────────

    /** §5.6 {@code frame_of}: the granter's peer-id (multi-sig root: the local peer). */
    public static String frameOf(Entity cap, String local, Resolver view) {
        EcfValue g = cap.field("granter");
        if (!(g instanceof EcfValue.Bytes gb)) {
            return local;                              // multi-sig root: the evaluating peer
        }
        Entity peer = view.get(gb.octets());
        return PeerIds.peerIdOf(peer);
    }

    /** The authority a check runs against: a capability, or a declared bound read locally. */
    public record Authority(EcfValue grants, String frame) { }

    /** A capability token as an authority, or null (absent, not a token, frame unresolvable). */
    public static Authority authorityOf(Entity cap, String local, Resolver view) {
        if (cap == null || !"system/capability/token".equals(cap.type())) {
            return null;
        }
        String frame = frameOf(cap, local, view);
        if (frame == null) {
            return null;
        }
        return new Authority(V.get(cap.data(), "grants"), frame);
    }

    // ── §5.2 check_permission / check_grant_covers, §6.3 check_path_permission ─────────

    /** §5.2 {@code check_permission}. */
    public static boolean checkPermission(String operation, String uri, EcfValue resource, Authority authority,
                                          String handlerPattern, String local, ConstraintKeys ckeys) {
        if (authority == null) {
            return false;
        }
        String targetPeer = extractPeer(uri, local);
        return grantLoop(operation, handlerPattern, targetPeer, resource, authority, local, ckeys, false);
    }

    /** §5.2 {@code check_grant_covers}. */
    public static boolean checkGrantCovers(String handlerPath, String operation, EcfValue resource,
                                           Authority authority, String local, ConstraintKeys ckeys) {
        if (authority == null) {
            return false;
        }
        String targetPeer = extractPeer(handlerPath, local);
        return grantLoop(operation, handlerPath, targetPeer, resource, authority, local, ckeys, false);
    }

    private static boolean grantLoop(String operation, String handlerPattern, String targetPeer,
                                     EcfValue resource, Authority a, String local, ConstraintKeys ckeys,
                                     boolean unused) {
        List<EcfValue> grants = V.array(a.grants());
        if (grants == null) {
            return false;
        }
        for (EcfValue grant : grants) {
            if (!grantReadable(grant)) {
                continue;
            }
            if (!constraintsDeclared(grant, handlerPattern, targetPeer, local, ckeys)) {
                continue;
            }
            if (!matchesScope(operation, V.get(grant, "operations"), Dim.ID, local, local)) {
                continue;
            }
            if (!matchesScope(handlerPattern, V.get(grant, "handlers"), Dim.PATH, local, local)) {
                continue;
            }
            if (targetPeer == null || !PeerIds.isCanonical(targetPeer)) {
                continue;
            }
            if (!matchesScope(targetPeer, peersScope(grant, local), Dim.ID, local, local)) {
                continue;
            }
            if (resource != null && !checkResourceScope(resource, V.get(grant, "resources"), local, a.frame())) {
                continue;
            }
            return true;
        }
        return false;
    }

    /** §6.3 {@code check_path_permission}: ONE authority. */
    public static boolean checkPathPermission(String operation, String path, Authority authority,
                                              String handlerPattern, String local, ConstraintKeys ckeys) {
        if (authority == null || handlerPattern == null || handlerPattern.isEmpty()) {
            return false;
        }
        String canonicalPath = canonicalize(path, local);
        List<EcfValue> grants = V.array(authority.grants());
        if (grants == null) {
            return false;
        }
        for (EcfValue grant : grants) {
            if (!grantReadable(grant)) {
                continue;
            }
            if (!constraintsDeclared(grant, handlerPattern, local, local, ckeys)) {
                continue;
            }
            if (!matchesScope(handlerPattern, V.get(grant, "handlers"), Dim.PATH, local, local)) {
                continue;
            }
            if (!matchesScope(operation, V.get(grant, "operations"), Dim.ID, local, local)) {
                continue;
            }
            if (!matchesScope(local, peersScope(grant, local), Dim.ID, local, local)) {
                continue;
            }
            EcfValue res = V.get(grant, "resources");
            if (isPattern(canonicalPath)) {
                // §6.3 *A pattern subject*: authorized as §5.2 authorizes a pattern target, with
                // an empty caller-exclude set, so any overlapping grant exclude denies.
                if (!checkResourceScope(V.obj("targets", V.texts(canonicalPath)), res, local, authority.frame())) {
                    continue;
                }
            } else if (!matchesScope(canonicalPath, res, Dim.PATH, local, authority.frame())) {
                continue;
            }
            return true;
        }
        return false;
    }

    /** §6.3 {@code check_caller_path}: row 1 — the principal's capability AND the serve bound. */
    public static boolean checkCallerPath(String operation, String path, Authority principal, Authority ceiling,
                                          String handlerPattern, String local, ConstraintKeys ckeys) {
        return checkPathPermission(operation, path, principal, handlerPattern, local, ckeys)
                && checkPathPermission(operation, path, ceiling, handlerPattern, local, ckeys);
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // §5.5 — the chain
    // ═════════════════════════════════════════════════════════════════════════════════

    public static final int MAX_CHAIN_DEPTH = 64;

    public enum ChainError { TOO_DEEP, UNSUPPORTED_FORMAT, UNREACHABLE }

    public record Chain(List<Entity> links, ChainError error) { }

    /** §5.5 {@code collect_authority_chain}: leaf first, root last; walks to the root always. */
    public static Chain collect(Entity cap, Resolver resolve) {
        List<Entity> chain = new ArrayList<>();
        Entity current = cap;
        int depth = 0;
        while (current != null) {
            if (depth > MAX_CHAIN_DEPTH) {
                return new Chain(chain, ChainError.TOO_DEEP);
            }
            chain.add(current);
            EcfValue parent = current.present("parent");
            if (parent == null) {
                return new Chain(chain, null);
            }
            byte[] ph = V.bytes(parent);
            if (ph == null || !Hashes.decodes(ph)) {
                return new Chain(chain, ChainError.UNREACHABLE);
            }
            if (Hashes.unsupportedFormat(ph)) {
                return new Chain(chain, ChainError.UNSUPPORTED_FORMAT);
            }
            current = resolve.get(ph);
            if (current == null) {
                return new Chain(chain, ChainError.UNREACHABLE);
            }
            depth++;
        }
        return new Chain(chain, null);
    }

    /** A verdict with the code its step emits (null code = allow). */
    public record Verdict(int status, String code) {
        static final Verdict ALLOW = new Verdict(0, null);
        public boolean allowed() {
            return code == null;
        }
    }

    static Verdict deny(int status, String code) {
        return new Verdict(status, code);
    }

    static final Verdict DENY_403 = new Verdict(403, "capability_denied");

    /** A system/peer identity entity, or null (any other type is not an identity). */
    static Entity identity(Resolver view, byte[] h) {
        if (h == null) {
            return null;
        }
        Entity e = view.get(h);
        return (e != null && "system/peer".equals(e.type())) ? e : null;
    }

    /** A multi-granter map {@code {signers, threshold}}, or null when {@code granter} is not one. */
    static EcfValue.Map multiGranter(EcfValue granter) {
        EcfValue.Map m = V.map(granter);
        if (m == null) {
            return null;
        }
        return m;
    }

    /**
     * §5.5 {@code verify_capability_chain}, over a chain already collected. {@code frame} is the
     * peer the root must be granted by (the local peer, or the target on §1.4's presented arm).
     * {@code validity} false on the request path (§5.2 step 4 judges it after scope).
     * {@code senderMode}: §1.4's sender keeps only the checks the credential's bytes fix.
     */
    public static Verdict verifyChain(List<Entity> chain, Resolver included, String frame, long now, long skew,
                                      boolean validity, boolean senderMode, Crypto crypto) {
        // Pass 1 — structural: the type exactly, the granter's shape, M3, NEVER_MATCH patterns,
        // and representable temporal fields (§5.6 *Ingest*).
        for (Entity e : chain) {
            if (!"system/capability/token".equals(e.type())) {
                return DENY_403;
            }
            EcfValue granter = e.field("granter");
            if (!(granter instanceof EcfValue.Bytes)) {
                EcfValue.Map multi = multiGranter(granter);
                if (multi == null) {
                    return DENY_403;
                }
                if (e.present("parent") != null) {
                    return DENY_403;
                }
                List<EcfValue> signers = V.array(multi.get("signers"));
                BigInteger threshold = V.uint(multi.get("threshold"));
                if (signers == null || threshold == null || signers.size() < 2) {
                    return DENY_403;
                }
                Set<Envelope.Key> seen = new HashSet<>();
                for (EcfValue s : signers) {
                    byte[] sb = V.bytes(s);
                    if (sb == null || !seen.add(new Envelope.Key(sb))) {
                        return DENY_403;
                    }
                }
                if (threshold.compareTo(BigInteger.TWO) < 0
                        || threshold.compareTo(BigInteger.valueOf(signers.size())) > 0) {
                    return DENY_403;
                }
            }
            for (EcfValue grant : grantsOf(e.data())) {
                if (grant instanceof EcfValue.Map && hasUnmatchablePathPattern(grant, frame)) {
                    return DENY_403;
                }
            }
            if (V.uint(e.field("created_at")) == null) {
                return DENY_403;
            }
            for (String f : new String[] {"expires_at", "not_before"}) {
                EcfValue v = e.present(f);
                if (v != null && V.uint(v) == null) {
                    return DENY_403;
                }
            }
        }
        // Pass 2 — the format of every address each link carries.
        for (Entity e : chain) {
            EcfValue granter = e.field("granter");
            if (granter instanceof EcfValue.Bytes gb) {
                if (Hashes.unsupportedFormat(gb.octets())) {
                    return deny(400, "unsupported_content_hash_format");
                }
            } else {
                for (EcfValue s : V.array(V.get(granter, "signers"))) {
                    if (Hashes.unsupportedFormat(V.bytes(s))) {
                        return deny(400, "unsupported_content_hash_format");
                    }
                }
            }
            byte[] grantee = e.bytes("grantee");
            if (grantee != null && Hashes.unsupportedFormat(grantee)) {
                return deny(400, "unsupported_content_hash_format");
            }
        }
        // Pass 3 — root trust.
        Entity root = chain.get(chain.size() - 1);
        EcfValue rootGranter = root.field("granter");
        if (rootGranter instanceof EcfValue.Bytes rgb) {
            Entity g = identity(included, rgb.octets());
            String pid = PeerIds.peerIdOf(g);
            if (pid == null || !pid.equals(frame)) {
                return DENY_403;
            }
        } else {
            boolean localSigned = false;
            for (EcfValue s : V.array(V.get(rootGranter, "signers"))) {
                byte[] sh = V.bytes(s);
                Entity cand = identity(included, sh);
                if (cand == null || !frame.equals(PeerIds.peerIdOf(cand))) {
                    continue;
                }
                if (crypto.signatureVerifies(root.rawHash(), sh, cand, included)) {
                    localSigned = true;
                    break;
                }
            }
            if (!localSigned) {
                return DENY_403;
            }
        }
        // Pass 4 — link by link from the leaf.
        for (int i = 0; i < chain.size(); i++) {
            Entity current = chain.get(i);
            EcfValue granter = current.field("granter");
            if (granter instanceof EcfValue.Bytes gb) {
                Entity g = identity(included, gb.octets());
                if (g == null) {
                    return DENY_403;
                }
                if (g.text("key_type") != null && !PeerIds.verifiesKeyType(g.text("key_type"))) {  // F368
                    return deny(400, "unsupported_key_type");
                }
                if (!crypto.signatureVerifies(current.rawHash(), gb.octets(), g, included)) {
                    return DENY_403;
                }
            } else {
                EcfValue.Map multi = V.map(granter);
                List<EcfValue> signers = V.array(multi.get("signers"));
                int threshold = V.uint(multi.get("threshold")).intValue();
                Set<Envelope.Key> seen = new HashSet<>();
                int valid = 0;
                for (EcfValue s : signers) {
                    byte[] sh = V.bytes(s);
                    if (!seen.add(new Envelope.Key(sh))) {
                        continue;
                    }
                    Entity cand = identity(included, sh);
                    if (cand == null || !PeerIds.verifiesKeyType(cand.text("key_type"))) {
                        continue;
                    }
                    if (crypto.signatureVerifies(current.rawHash(), sh, cand, included)) {
                        valid++;
                        if (valid >= threshold) {
                            break;
                        }
                    }
                }
                if (valid < threshold) {
                    return DENY_403;
                }
            }
            if (identity(included, current.bytes("grantee")) == null) {
                return deny(401, "unresolvable_grantee");
            }
            if (validity) {
                Verdict v = validity(current, now, skew);
                if (!v.allowed()) {
                    return v;
                }
            }
            if (i < chain.size() - 1) {
                Entity parent = chain.get(i + 1);
                byte[] pg = parent.bytes("grantee");
                byte[] cg = current.bytes("granter");
                if (pg == null || cg == null || !Arrays.equals(pg, cg)) {
                    return DENY_403;
                }
                if (!isAttenuated(current, parent, frame, included)) {
                    return DENY_403;
                }
                if (!checkDelegationCaveats(parent, current, i, now, skew, senderMode)) {
                    return DENY_403;
                }
            }
        }
        return Verdict.ALLOW;
    }

    /** The signature predicate the chain needs; implemented by the peer's crypto. */
    public interface Crypto {
        boolean signatureVerifies(byte[] target, byte[] signerId, Entity signer, Resolver included);
    }

    /** §5.5 *Validity*: four tests, in order. */
    public static Verdict validity(Entity link, long now, long skew) {
        BigInteger createdAt = link.uint("created_at");
        BigInteger notBefore = V.uint(link.present("not_before"));
        BigInteger expiresAt = V.uint(link.present("expires_at"));
        if (createdAt == null) {
            return DENY_403;
        }
        BigInteger n = BigInteger.valueOf(now);
        BigInteger s = BigInteger.valueOf(skew);
        BigInteger start = notBefore != null ? notBefore : createdAt;
        if (createdAt.compareTo(n.add(s)) > 0) {
            return deny(403, "capability_not_yet_valid");
        }
        if (expiresAt != null && start.compareTo(expiresAt) >= 0) {
            return deny(403, "capability_expired");
        }
        if (n.compareTo(start.subtract(s)) < 0) {
            return deny(403, "capability_not_yet_valid");
        }
        if (expiresAt != null && n.compareTo(expiresAt.add(s)) >= 0) {
            return deny(403, "capability_expired");
        }
        return Verdict.ALLOW;
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // §5.6 attenuation, §5.7 caveats
    // ═════════════════════════════════════════════════════════════════════════════════

    /** §5.6 {@code absolute}: resources canonicalized in {@code frame}; an unreadable grant as is. */
    static EcfValue absolute(EcfValue grant, String frame) {
        if (!grantReadable(grant)) {
            return grant;
        }
        EcfValue.Map res = V.map(V.get(grant, "resources"));
        List<String> inc = new ArrayList<>();
        for (String p : V.texts(res.get("include"))) {
            inc.add(canonicalize(p, frame));
        }
        EcfValue.Map newRes = V.obj("include", V.texts(inc));
        EcfValue ex = V.present(res, "exclude");
        if (ex != null) {
            List<String> exc = new ArrayList<>();
            for (String p : V.texts(ex)) {
                exc.add(canonicalize(p, frame));
            }
            newRes = V.with(newRes, "exclude", V.texts(exc));
        }
        return V.with(V.map(grant), "resources", newRes);
    }

    /** §5.6 {@code is_attenuated}. */
    public static boolean isAttenuated(Entity child, Entity parent, String local, Resolver view) {
        String childFrame = frameOf(child, local, view);
        String parentFrame = frameOf(parent, local, view);
        if (childFrame == null || parentFrame == null) {
            return false;
        }
        List<EcfValue> parentAbs = new ArrayList<>();
        for (EcfValue g : grantsOf(parent.data())) {
            parentAbs.add(absolute(g, parentFrame));
        }
        for (EcfValue cg : grantsOf(child.data())) {
            if (!grantCoveredBy(absolute(cg, childFrame), parentAbs, local)) {
                return false;
            }
        }
        BigInteger pe = V.uint(parent.present("expires_at"));
        if (pe != null) {
            BigInteger ce = V.uint(child.present("expires_at"));
            if (ce == null || ce.compareTo(pe) > 0) {
                return false;
            }
        }
        return true;
    }

    public static boolean grantCoveredBy(EcfValue child, List<EcfValue> parents, String local) {
        for (EcfValue p : parents) {
            if (grantSubset(child, p, local)) {
                return true;
            }
        }
        return false;
    }

    /** §5.6 {@code grant_subset}. */
    public static boolean grantSubset(EcfValue child, EcfValue parent, String local) {
        if (!grantReadable(child) || !grantReadable(parent)) {
            return false;
        }
        if (!scopeSubset(V.get(child, "handlers"), V.get(parent, "handlers"), Dim.PATH, local)) {
            return false;
        }
        if (!scopeSubset(V.get(child, "operations"), V.get(parent, "operations"), Dim.ID, local)) {
            return false;
        }
        if (!scopeSubset(V.get(child, "resources"), V.get(parent, "resources"), Dim.PATH, local)) {
            return false;
        }
        if (!scopeSubset(peersScope(child, local), peersScope(parent, local), Dim.ID, local)) {
            return false;
        }
        EcfValue.Map pc = orEmpty(V.present(parent, "constraints"));
        EcfValue.Map cc = orEmpty(V.present(child, "constraints"));
        if (pc == null || cc == null) {
            return false;
        }
        for (EcfValue.Map.Entry e : pc.entries()) {
            EcfValue cv = lookup(cc, e.key());
            if (cv == null || !V.bytesEqual(e.value(), cv)) {
                return false;
            }
        }
        EcfValue.Map ca = orEmpty(V.present(child, "allowances"));
        EcfValue.Map pa = orEmpty(V.present(parent, "allowances"));
        if (ca == null || pa == null) {
            return false;
        }
        for (EcfValue.Map.Entry e : ca.entries()) {
            EcfValue pv = lookup(pa, e.key());
            if (pv == null || !V.bytesEqual(e.value(), pv)) {
                return false;
            }
        }
        return true;
    }

    private static EcfValue.Map orEmpty(EcfValue v) {
        if (v == null) {
            return V.emptyMap();
        }
        return V.map(v);
    }

    private static EcfValue lookup(EcfValue.Map m, EcfValue key) {
        for (EcfValue.Map.Entry e : m.entries()) {
            if (e.key().equals(key)) {
                return e.value();
            }
        }
        return null;
    }

    /** §5.6 {@code scope_subset}. */
    public static boolean scopeSubset(EcfValue child, EcfValue parent, Dim dim, String local) {
        List<String> ci = textsOrEmpty(V.get(child, "include"));
        List<String> pi = textsOrEmpty(V.get(parent, "include"));
        for (String c : ci) {
            boolean covered = false;
            for (String p : pi) {
                if (patternCovers(p, c, dim, local)) {
                    covered = true;
                    break;
                }
            }
            if (!covered) {
                return false;
            }
        }
        EcfValue pex = V.present(parent, "exclude");
        if (pex != null) {
            List<String> cex = textsOrEmpty(V.present(child, "exclude"));
            for (String pe : textsOrEmpty(pex)) {
                boolean has = false;
                for (String ce : cex) {
                    if (patternCovers(ce, pe, dim, local)) {
                        has = true;
                        break;
                    }
                }
                if (!has) {
                    return false;
                }
            }
        }
        return true;
    }

    /** §5.6 {@code pattern_covers}. */
    public static boolean patternCovers(String outer, String inner, Dim dim, String local) {
        if (dim == Dim.ID) {
            if (outer.equals("*")) {
                return true;
            }
            if (outer.endsWith("/*")) {
                return inner.startsWith(outer.substring(0, outer.length() - 1));
            }
            return inner.equals(outer);
        }
        return matchesPattern(canonicalize(inner, local), canonicalize(outer, local));
    }

    /** §5.7 {@code check_delegation_caveats}. */
    public static boolean checkDelegationCaveats(Entity parent, Entity child, int depth, long now, long skew,
                                                 boolean senderMode) {
        EcfValue caveats = parent.present("delegation_caveats");
        if (caveats == null) {
            return true;
        }
        EcfValue.Map m = V.map(caveats);
        if (m == null) {
            return false;
        }
        Set<String> known = Set.of("no_delegation", "max_delegation_depth", "max_delegation_ttl");
        for (EcfValue.Map.Entry e : m.entries()) {
            String k = V.text(e.key());
            if (k == null || !known.contains(k)) {
                return false;
            }
        }
        EcfValue nd = V.present(m, "no_delegation");
        if (nd != null && V.bool(nd) == null) {
            return false;
        }
        EcfValue mdd = V.present(m, "max_delegation_depth");
        if (mdd != null && V.uint(mdd) == null) {
            return false;
        }
        EcfValue mdt = V.present(m, "max_delegation_ttl");
        if (mdt != null && V.uint(mdt) == null) {
            return false;
        }
        if (nd != null && Boolean.TRUE.equals(V.bool(nd))) {
            return false;
        }
        if (mdd != null && BigInteger.valueOf(depth).compareTo(V.uint(mdd)) >= 0) {
            return false;
        }
        if (mdt != null) {
            BigInteger ce = V.uint(child.present("expires_at"));
            if (ce == null) {
                return false;
            }
            BigInteger created = child.uint("created_at");
            if (created == null) {
                return false;
            }
            BigInteger from = senderMode ? created : created.min(BigInteger.valueOf(now).add(BigInteger.valueOf(skew)));
            if (ce.subtract(from).compareTo(V.uint(mdt)) > 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * What §5.7 {@code mint_caveats} returns (core 0.8.4.18, -N): whether the chain denies a mint in
     * the presented leaf's child's place, the least {@code max_delegation_ttl} in force (clamps the
     * minted lifetime; never carried), and the {@code max_delegation_depth} a token minted under it
     * carries (0 on a denial). Null = absent.
     */
    public record MintCarry(boolean denied, BigInteger ttl, BigInteger depth) { }

    private static BigInteger caveatUint(Entity link, String k) {
        EcfValue.Map c = V.map(link.present("delegation_caveats"));
        return c == null ? null : V.uint(V.present(c, k));
    }

    /**
     * §5.7 {@code mint_caveats(chain, created_at)}, read from the 0.8.4.18 text: {@code chain} is
     * leaf first (the presented capability's, or for stored authority the chain §6.2 rule 4 reads).
     * Each link is the minted authority's parent at depth j; a caveat not understood denies
     * ({@link #checkDelegationCaveats} reads that first).
     * OURS, F372 (2026-12-21): where created_at + ttl is not representable the synthetic child's
     * expires_at saturates, so the ttl test passes ("The ttl test passes by construction"); the
     * minted token's own expires_at drops the term (rule 4). As every M1 peer and entity-core-go.
     */
    public static MintCarry mintCaveats(List<Entity> chain, long createdAt, long skew) {
        BigInteger ttl = null;
        for (Entity l : chain) {
            BigInteger t = caveatUint(l, "max_delegation_ttl");
            if (t != null && (ttl == null || t.compareTo(ttl) < 0)) {
                ttl = t;
            }
        }
        BigInteger exp = ttl == null ? null : BigInteger.valueOf(createdAt).add(ttl).min(V.UINT64_MAX);
        Entity child = Entity.make("system/capability/token", V.obj("created_at", createdAt, "expires_at", exp));
        for (int j = 0; j < chain.size(); j++) {
            if (!checkDelegationCaveats(chain.get(j), child, j, createdAt, skew, false)) {
                return new MintCarry(true, ttl, BigInteger.ZERO);
            }
        }
        // Admitted: j + 1 <= max_delegation_depth wherever present, so no term is negative.
        BigInteger depth = null;
        for (int j = 0; j < chain.size(); j++) {
            BigInteger d = caveatUint(chain.get(j), "max_delegation_depth");
            if (d != null) {
                BigInteger left = d.subtract(BigInteger.valueOf(j + 1L));
                if (depth == null || left.compareTo(depth) < 0) {
                    depth = left;
                }
            }
        }
        return new MintCarry(false, ttl, depth);
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // §5.1 revocation and issuance records
    // ═════════════════════════════════════════════════════════════════════════════════

    public static String revocationPath(String local, byte[] h) {
        return "/" + local + "/system/capability/revocations/" + Hashes.hex(h);
    }

    public static String issuedPath(String local, byte[] h) {
        return "/" + local + "/system/capability/issued/" + Hashes.hex(h);
    }

    /** §5.1 {@code is_revoked} over the links of a collected chain. */
    public static boolean isRevoked(List<Entity> links, Function<String, Entity> tree, String local) {
        for (Entity link : links) {
            if (tree.apply(revocationPath(local, link.rawHash())) != null) {
                return true;
            }
        }
        return false;
    }

    /** §5.1 {@code holds_issuance_record}. */
    public static boolean holdsIssuanceRecord(byte[] h, Function<String, Entity> tree, String local) {
        Entity record = tree.apply(issuedPath(local, h));
        return record != null && record.sameHash(h);
    }
}
