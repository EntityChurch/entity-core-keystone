package org.entitycore.protocol.peer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.entitycore.protocol.codec.EcfValue;
import org.junit.jupiter.api.Test;

/**
 * The §5.2 / §5.4 / §5.6 scope algebra, driven directly. Re-expresses the old
 * {@code ScopeAlgebraTest} (same nine rules) against {@link Caps}; where the 0.8.4.15 text moved a
 * rule, the test follows the text and says which sentence moved it.
 */
final class ScopeAlgebraTest {

    private static final String LOCAL = PeerIds.derive(new byte[32], 0x01);
    private static final List<String> NO_KEYS = List.of();
    private static final Caps.ConstraintKeys CK = (p, t) -> NO_KEYS;

    private static EcfValue.Map resource(List<String> targets, List<String> exclude) {
        return V.obj("targets", V.texts(targets), "exclude", exclude == null ? null : V.texts(exclude));
    }

    private static EcfValue grant(List<String> handlers, List<String> resources, List<String> ops) {
        return V.obj("handlers", V.obj("include", V.texts(handlers)),
                "resources", V.obj("include", V.texts(resources)),
                "operations", V.obj("include", V.texts(ops)));
    }

    private static Caps.Authority auth(EcfValue... grants) {
        return new Caps.Authority(V.arr(List.of(grants)), LOCAL);
    }

    /** §3.3: absent and present-but-narrowed-to-empty are distinct; the dispatcher keeps the pair. */
    @Test
    void effectiveTargetsSeparatesTheTwoEmpties() {
        assertTrue(Caps.effectiveTargets(null, LOCAL).isEmpty());
        assertTrue(Caps.effectiveTargets(resource(List.of("qA"), List.of("qA")), LOCAL).isEmpty());
        // the discriminator is the resource's presence, which Ctx carries beside the list
        assertNotNull(resource(List.of("qA"), List.of("qA")));
    }

    /** §5.2: the caller's own exclude narrows; survivors come back in the caller's spelling. */
    @Test
    void effectiveTargetsNarrowsAndKeepsTheCallersSpelling() {
        assertEquals(List.of("qB"), Caps.effectiveTargets(resource(List.of("qA", "qB"), List.of("qA")), LOCAL));
        assertEquals(List.of("qA", "qB"), Caps.effectiveTargets(resource(List.of("qA", "qB"), null), LOCAL));
    }

    /**
     * MOVED BY THE TEXT. The old test asserted an unmatchable caller exclude carves out NOTHING.
     * 0.8.4.15 §5.2 {@code effective_targets} rules the opposite: <em>"AN UNMATCHABLE CALLER
     * EXCLUDE COVERS EVERY TARGET … The set is empty"</em>, and §5.4's table: <em>"An unmatchable
     * caller exclude entry MUST cover every target"</em>.
     */
    @Test
    void effectiveTargetsUnmatchableCallerExcludeCoversEveryTarget() {
        assertTrue(Caps.effectiveTargets(resource(List.of("qA"), List.of("../nope")), LOCAL).isEmpty());
    }

    /**
     * MOVED BY THE TEXT. An ill-typed {@code targets} no longer reaches {@code effective_targets}:
     * §5.2 member types refuses it first — <em>"a resource with no targets is 400
     * invalid_request … targets: [] … each 400 invalid_request"</em>.
     */
    @Test
    void illTypedTargetsAreRefusedAtMemberTypes() {
        Entity params = Entity.make("primitive/any", V.emptyMap());
        for (EcfValue res : List.of(V.obj("targets", "not-an-array"), V.obj("exclude", V.texts("x")),
                V.obj("targets", V.arr(List.of())))) {
            Entity exec = Entity.make("system/protocol/execute", V.obj("request_id", "t", "uri", "system/tree",
                    "operation", "get", "params", params.toCbor(), "resource", res));
            Members.Fault f = Members.execute(exec);
            assertNotNull(f, res.toString());
            assertEquals("invalid_request", f.code());
        }
    }

    /** One accept and one deny per dimension: the accept validates the fixture. */
    @Test
    void checkPathPermissionAcceptsInGrantAndDeniesPerDimension() {
        Caps.Authority a = auth(grant(List.of("system/tree"), List.of("q/*"), List.of("get")));
        assertTrue(Caps.checkPathPermission("get", "q/a", a, "system/tree", LOCAL, CK));
        assertFalse(Caps.checkPathPermission("get", "other/a", a, "system/tree", LOCAL, CK), "resources");
        assertFalse(Caps.checkPathPermission("put", "q/a", a, "system/tree", LOCAL, CK), "operations");
        assertFalse(Caps.checkPathPermission("get", "q/a", a, "system/capability", LOCAL, CK), "handlers");
    }

    /** An empty {@code resources.include} is legal and admits no path (§5.4). */
    @Test
    void checkPathPermissionEmptyResourceIncludeDeniesEveryPath() {
        Caps.Authority a = auth(grant(List.of("system/tree"), List.of(), List.of("get")));
        assertFalse(Caps.checkPathPermission("get", "q/a", a, "system/tree", LOCAL, CK));
    }

    /** {@code canonicalize} is total; a malformed path matches no grant (§5.4). */
    @Test
    void checkPathPermissionMalformedPathDenies() {
        Caps.Authority a = auth(grant(List.of("system/tree"), List.of("*"), List.of("get")));
        assertTrue(Caps.checkPathPermission("get", "q/a", a, "system/tree", LOCAL, CK));
        assertFalse(Caps.checkPathPermission("get", "../escape", a, "system/tree", LOCAL, CK));
    }

    /** §5.2 {@code matches_scope}: the NEVER_MATCH exclude arm is path-scope only. */
    @Test
    void sentinelDeniesOnPathScopeOnly() {
        EcfValue idScope = V.obj("include", V.texts("*"), "exclude", V.texts("*/apply"));
        assertTrue(Caps.matchesScope("compute", idScope, Caps.Dim.ID, LOCAL, LOCAL));
        assertFalse(Caps.matchesScope("*/apply", idScope, Caps.Dim.ID, LOCAL, LOCAL));
        EcfValue pathScope = V.obj("include", V.texts("*"), "exclude", V.texts("../nope"));
        assertFalse(Caps.matchesScope("q/a", pathScope, Caps.Dim.PATH, LOCAL, LOCAL));
        assertTrue(Caps.matchesScope("q/a", V.obj("include", V.texts("*")), Caps.Dim.PATH, LOCAL, LOCAL));
    }

    /** §5.6 {@code scope_subset} dispatches on the dimension: operations use the literal matcher. */
    @Test
    void scopeSubsetOperationsUseTheLiteralMatcher() {
        EcfValue wideOpen = grant(List.of("*"), List.of("*"), List.of("*"));
        assertTrue(Caps.grantSubset(grant(List.of("system/tree"), List.of("q/*"), List.of("*/apply")), wideOpen, LOCAL));
        EcfValue parentEx = V.with(V.map(wideOpen), "operations", V.obj("include", V.texts("*"), "exclude", V.texts("*/apply")));
        EcfValue childEx = V.with(V.map(grant(List.of("system/tree"), List.of("q/*"), List.of("*"))),
                "operations", V.obj("include", V.texts("*"), "exclude", V.texts("*/apply")));
        assertTrue(Caps.grantSubset(childEx, parentEx, LOCAL));
        assertFalse(Caps.grantSubset(grant(List.of("system/tree"), List.of("q/*"), List.of("/x/get")),
                grant(List.of("*"), List.of("*"), List.of("/*/get")), LOCAL));
        assertFalse(Caps.grantSubset(grant(List.of("system/tree"), List.of("q/*"), List.of("put")),
                grant(List.of("*"), List.of("*"), List.of("get")), LOCAL));
        assertFalse(Caps.grantSubset(grant(List.of("system/tree"), List.of("other/*"), List.of("get")),
                grant(List.of("*"), List.of("q/*"), List.of("*")), LOCAL));
    }

    /** §5.2 {@code patterns_overlap}: the peer wildcard compares what follows the peer segment. */
    @Test
    void patternTargetsAreRefusedOverEveryOverlappingGrantExclude() {
        String p = "/" + LOCAL;
        EcfValue g = V.obj("include", V.texts("/*/*"), "exclude", V.texts("/*/secret/*"));
        assertFalse(Caps.checkResourceScope(resource(List.of(p + "/secret/*"), null), g, LOCAL, LOCAL));
        assertFalse(Caps.checkResourceScope(resource(List.of("secret/*"), null), g, LOCAL, LOCAL));
        assertFalse(Caps.checkResourceScope(resource(List.of(p + "/*"), null), g, LOCAL, LOCAL));
        assertTrue(Caps.checkResourceScope(resource(List.of(p + "/public/*"), null), g, LOCAL, LOCAL));
        assertTrue(Caps.checkResourceScope(resource(List.of("/*/public/*"), null), g, LOCAL, LOCAL));
        EcfValue g2 = V.obj("include", V.texts("/*/*"), "exclude", V.texts(p + "/secret/*"));
        assertFalse(Caps.checkResourceScope(resource(List.of("/*/secret/*"), null), g2, LOCAL, LOCAL));
        assertTrue(Caps.checkResourceScope(resource(List.of("/*/secret/*"), List.of(p + "/secret/*")), g2, LOCAL, LOCAL));
        EcfValue g3 = V.obj("include", V.texts("/*"), "exclude", V.texts("/*/secret/*"));
        assertFalse(Caps.checkResourceScope(resource(List.of("/*"), null), g3, LOCAL, LOCAL));
        assertTrue(Caps.checkResourceScope(resource(List.of("/*"), List.of("/*/secret/*")), g3, LOCAL, LOCAL));
    }
}
