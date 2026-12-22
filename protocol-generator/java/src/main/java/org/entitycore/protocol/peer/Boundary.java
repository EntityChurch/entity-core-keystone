package org.entitycore.protocol.peer;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import org.entitycore.protocol.codec.CborScan;
import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.codec.EntityCodecException;

/**
 * The receive boundary (§3.1, §3.3, §4.11, §1.8 item 1): bytes of one whole frame in, either an
 * {@link Envelope} whose every hash binds (so it has a name, ENTITY-CBOR-ENCODING §5.3) or a
 * refusal with its cause's code and no {@code request}.
 *
 * <p>Causes are judged cause-major, each over every entity or hash it reaches before the next
 * (§4.11 *One frame, one code*): size (the caller's, before decode) → framing → nesting depth →
 * non-canonical ECF → the closed wrapper → the entity test → hash format (malformed wins) → the
 * root's binding → the {@code included} key bindings.
 */
public final class Boundary {
    private Boundary() { }

    /** What the boundary decided. Exactly one of {@code envelope} / {@code code} is set. */
    public record Result(Envelope envelope, int status, String code, String message,
                         String requestId, String rootType) {
        public boolean admitted() {
            return envelope != null;
        }
    }

    private static Result refuse(String code, String message, EcfValue lenient) {
        return new Result(null, 400, code, message, requestIdOf(lenient), rootTypeOf(lenient));
    }

    /** §3.3: the {@code request_id} it read if that is text, otherwise the empty string. */
    public static String requestIdOf(EcfValue lenient) {
        String rid = V.text(V.get(V.get(V.get(lenient, "root"), "data"), "request_id"));
        return rid == null ? "" : rid;
    }

    public static String rootTypeOf(EcfValue lenient) {
        return V.text(V.get(V.get(lenient, "root"), "type"));
    }

    private static final Set<String> ENVELOPE_KEYS = Set.of("root", "included");
    private static final Set<String> ENTITY_KEYS = Set.of("type", "data", "content_hash");

    public static Result receive(byte[] frame) {
        CborScan.Result scan = CborScan.scan(frame, CborScan.DEFAULT_MAX_DEPTH);
        switch (scan.verdict()) {
            case MALFORMED:
                return refuse("invalid_request", "frame does not decode as CBOR", null);
            case TOO_DEEP:
                return refuse("invalid_request", "frame nested past the declared depth bound", null);
            case NON_CANONICAL:
                return refuse("non_canonical_ecf", "frame is not canonical ECF", scan.value());
            default:
                break;
        }
        EcfValue v = scan.value();

        // ── the closed wrapper (§3.1) ─────────────────────────────────────────────────
        EcfValue.Map env = V.map(v);
        if (env == null || !onlyTextKeys(env, ENVELOPE_KEYS) || env.get("root") == null) {
            return refuse("invalid_request", "envelope wrapper is not closed", v);
        }
        EcfValue inc = env.get("included");
        EcfValue.Map incMap = null;
        if (inc != null) {
            incMap = V.map(inc);
            if (incMap == null || incMap.entries().isEmpty()) {
                return refuse("invalid_request", "included is null, empty or not a map", v);
            }
        }
        List<EcfValue> entities = new ArrayList<>();
        entities.add(env.get("root"));
        if (incMap != null) {
            for (EcfValue.Map.Entry e : incMap.entries()) {
                entities.add(e.value());
            }
        }
        for (EcfValue e : entities) {
            EcfValue.Map m = V.map(e);
            if (m != null && !onlyTextKeys(m, ENTITY_KEYS)) {
                return refuse("invalid_request", "entity wrapper is not closed", v);
            }
        }

        // ── the entity test (§6.3 put step 1): type text, data present, content_hash decodes ──
        for (EcfValue e : entities) {
            EcfValue.Map m = V.map(e);
            if (m == null || V.text(m.get("type")) == null || m.get("data") == null
                    || !Hashes.decodes(V.bytes(m.get("content_hash")))) {
                return refuse("invalid_request", "a root or included value is not an entity", v);
            }
        }
        if (incMap != null) {
            for (EcfValue.Map.Entry e : incMap.entries()) {
                if (!Hashes.decodes(V.bytes(e.key()))) {
                    return refuse("invalid_request", "an included key does not decode", v);
                }
            }
        }

        // ── hash format, over every content_hash and every included key: malformed wins ──
        List<byte[]> hashes = new ArrayList<>();
        for (EcfValue e : entities) {
            hashes.add(V.bytes(V.get(e, "content_hash")));
        }
        if (incMap != null) {
            for (EcfValue.Map.Entry e : incMap.entries()) {
                hashes.add(V.bytes(e.key()));
            }
        }
        boolean unsupported = false;
        for (byte[] h : hashes) {
            Hashes.Judgement j = Hashes.judge(h);
            if (j == Hashes.Judgement.MALFORMED) {
                return refuse("invalid_request", "a content hash is malformed", v);
            }
            if (j == Hashes.Judgement.UNSUPPORTED) {
                unsupported = true;
            }
        }
        if (unsupported) {
            return refuse("unsupported_content_hash_format",
                    "a content hash is under a format this peer does not run", v);
        }

        // ── the root's binding, then every included key's (§1.8 item 1) ─────────────────
        Entity root = bindOrNull(env.get("root"));
        if (root == null) {
            return refuse("hash_mismatch", "the root's content_hash does not bind its content", v);
        }
        List<Entity> included = new ArrayList<>();
        if (incMap != null) {
            for (EcfValue.Map.Entry e : incMap.entries()) {
                Entity ent = bindOrNull(e.value());
                if (ent == null || !Arrays.equals(ent.rawHash(), V.bytes(e.key()))) {
                    return refuse("hash_mismatch", "an included key does not bind the entity under it", v);
                }
                included.add(ent);
            }
        }
        return new Result(new Envelope(root, included), 0, null, null, requestIdOf(v), root.type());
    }

    /** The entity, when its carried content_hash equals content_hash({type, data}). */
    private static Entity bindOrNull(EcfValue v) {
        EcfValue.Map m = V.map(v);
        String type = V.text(m.get("type"));
        EcfValue data = m.get("data");
        byte[] carried = V.bytes(m.get("content_hash"));
        try {
            byte[] computed = Hashes.contentHash(type, data, Hashes.decode(carried).code());
            return Arrays.equals(computed, carried) ? Entity.received(type, data, carried) : null;
        } catch (EntityCodecException | RuntimeException e) {
            return null;
        }
    }

    private static boolean onlyTextKeys(EcfValue.Map m, Set<String> allowed) {
        for (EcfValue.Map.Entry e : m.entries()) {
            String k = V.text(e.key());
            if (k == null || !allowed.contains(k)) {
                return false;
            }
        }
        return true;
    }
}
