package org.entitycore.protocol.peer;

import java.util.List;

import org.entitycore.protocol.codec.EcfValue;

/**
 * §5.2 *member types*: every member of {@code execute.data} that §3.2 declares, against its
 * declared type, through every type that declaration names ({@code resource},
 * {@code bounds}, {@code deliver_to}); presence and the two stated minimums ({@code targets} at
 * least one entry, {@code request_id} non-empty). It stops at {@code params.data}. A present CBOR
 * {@code null} on an optional member is absent (§1.3); on a required one it is ill-typed.
 * Members §3.2 does not declare are not judged (§5.2: an extension's member is the extension's).
 *
 * <p>Then, once every member is well-typed: a {@code params} under a format the peer does not run
 * is {@code 400 unsupported_content_hash_format}; a {@code params} whose hash does not bind is
 * {@code 400 invalid_request}. Malformed wins.
 */
public final class Members {
    private Members() { }

    /** A refusal: status and code. */
    public record Fault(int status, String code, String message) { }

    private static Fault bad(String message) {
        return new Fault(400, "invalid_request", message);
    }

    public static Fault execute(Entity exec) {
        EcfValue.Map d = V.map(exec.data());
        if (d == null) {
            return bad("execute data is not a map");
        }
        String rid = V.text(d.get("request_id"));
        if (rid == null || rid.isEmpty()) {
            return bad("request_id absent, empty or not text");
        }
        if (V.text(d.get("uri")) == null) {
            return bad("uri absent or not text");
        }
        if (V.text(d.get("operation")) == null) {
            return bad("operation absent or not text");
        }
        EcfValue res = V.present(d, "resource");
        if (res != null) {
            EcfValue.Map rm = V.map(res);
            if (rm == null) {
                return bad("resource is not a resource-target");
            }
            List<String> targets = V.texts(rm.get("targets"));
            if (targets == null || targets.isEmpty()) {
                return bad("resource.targets absent, empty or not a list of paths");
            }
            EcfValue ex = V.present(rm, "exclude");
            if (ex != null && V.texts(ex) == null) {
                return bad("resource.exclude is not a list of paths");
            }
        }
        EcfValue params = d.get("params");
        EcfValue.Map pm = V.map(params);
        if (pm == null || V.text(pm.get("type")) == null || pm.get("data") == null
                || !Hashes.decodes(V.bytes(pm.get("content_hash")))) {
            return bad("params is not an entity");
        }
        EcfValue bounds = V.present(d, "bounds");
        if (bounds != null) {
            EcfValue.Map bm = V.map(bounds);
            if (bm == null) {
                return bad("bounds is not a system/bounds");
            }
            for (String k : new String[] {"ttl", "budget", "cascade_depth", "chain_depth"}) {
                EcfValue x = V.present(bm, k);
                if (x != null && !V.isUint(x)) {
                    return bad("bounds." + k + " is not a uint");
                }
            }
            for (String k : new String[] {"chain_id", "parent_chain_id"}) {
                EcfValue x = V.present(bm, k);
                if (x != null && V.text(x) == null) {
                    return bad("bounds." + k + " is not text");
                }
            }
            EcfValue visited = V.present(bm, "visited");
            if (visited != null && V.texts(visited) == null) {
                return bad("bounds.visited is not a list of paths");
            }
        }
        EcfValue dt = V.present(d, "deliver_to");
        if (dt != null) {
            EcfValue.Map dm = V.map(dt);
            if (dm == null || V.text(dm.get("uri")) == null) {
                return bad("deliver_to is not a system/delivery-spec");
            }
            EcfValue op = V.present(dm, "operation");
            if (op != null && V.text(op) == null) {
                return bad("deliver_to.operation is not text");
            }
        }
        // deliver_token IS judged here: core -C Am. 9 row 66 rules that §3.2's members are core
        // member types', and deliver_token has been one (system/hash) since 0.8.4.11, so
        // deliver_token: 5 under a forged signature is 400 invalid_request, not 401. BEFORE (until
        // 2026-12-21, A-JAVA-047): read as EXTENSION-INBOX's member and skipped ("A peer MUST NOT
        // refuse an extension's member at core member types"); the ruling took the other reading.
        for (String k : new String[] {"author", "capability", "deliver_token"}) {
            EcfValue x = V.present(d, k);
            if (x != null && !Hashes.decodes(V.bytes(x))) {
                return bad(k + " is not a system/hash that decodes");
            }
        }
        EcfValue aud = V.present(d, "audience");
        if (aud != null && V.text(aud) == null) {
            return bad("audience is not a system/peer-id");
        }
        EcfValue exp = V.present(d, "expires_at");
        if (exp != null && !V.isUint(exp)) {
            return bad("expires_at is not a uint");
        }
        // Every member is well-typed: now params' format, then its binding.
        byte[] ph = V.bytes(pm.get("content_hash"));
        if (Hashes.unsupportedFormat(ph)) {
            return new Fault(400, "unsupported_content_hash_format", "params is under a format this peer does not run");
        }
        if (Entity.bind(params) == null) {
            return bad("params content_hash does not bind its content");
        }
        return null;
    }
}
