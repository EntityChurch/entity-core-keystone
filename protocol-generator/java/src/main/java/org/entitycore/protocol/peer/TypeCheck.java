package org.entitycore.protocol.peer;

import java.math.BigInteger;
import java.util.List;

import org.entitycore.protocol.codec.EcfValue;

/**
 * The core's structural validation for {@code system/type:validate} (§3.10, §7.6 REFERENCE):
 * a required field absent, or a field not of its declared type, is a {@code structural}
 * violation; anything the core validator cannot interpret (a type parameter, a constraint, a type
 * it does not hold) is reported in {@code unevaluated_fields}. Unknown data fields are not errors
 * (§2.10).
 */
final class TypeCheck {
    private TypeCheck() { }

    private static final int MAX_DEPTH = 64;

    static void check(Peer peer, String local, Entity typeDef, EcfValue data, String prefix,
                      List<EcfValue> violations, List<String> unevaluated, int depth) {
        if (depth > MAX_DEPTH) {
            unevaluated.add(prefix.isEmpty() ? "." : prefix);
            return;
        }
        String name = typeDef.text("name");
        String prim = primitiveOf(peer, local, name, 0);
        if (prim != null) {
            if (!primitiveOk(prim, data)) {
                violations.add(violation(prefix.isEmpty() ? "." : prefix, "not a " + prim));
            }
            return;
        }
        EcfValue.Map fields = fieldsOf(peer, local, typeDef, 0);
        if (fields == null || fields.entries().isEmpty()) {
            return;
        }
        EcfValue.Map dm = V.map(data);
        if (dm == null) {
            violations.add(violation(prefix.isEmpty() ? "." : prefix, "not a map"));
            return;
        }
        for (EcfValue.Map.Entry f : fields.entries()) {
            String fname = V.text(f.key());
            if (fname == null) {
                continue;
            }
            String path = prefix.isEmpty() ? fname : prefix + "." + fname;
            EcfValue spec = f.value();
            EcfValue v = V.present(dm, fname);
            if (v == null) {
                if (!Boolean.TRUE.equals(V.bool(V.get(spec, "optional"))) && V.get(spec, "default") == null) {
                    violations.add(violation(path, "required field absent"));
                }
                continue;
            }
            value(peer, local, v, spec, path, violations, unevaluated, depth + 1);
        }
    }

    private static void value(Peer peer, String local, EcfValue v, EcfValue spec, String path,
                              List<EcfValue> violations, List<String> unevaluated, int depth) {
        if (V.present(spec, "constraints") != null || V.present(spec, "type_param") != null) {
            unevaluated.add(path);
        }
        String ref = V.text(V.get(spec, "type_ref"));
        EcfValue arr = V.present(spec, "array_of");
        EcfValue map = V.present(spec, "map_of");
        List<EcfValue> union = V.array(V.present(spec, "union_of"));
        if (ref != null) {
            Entity def = peer.store().getAt("/" + local + "/system/type/" + ref);
            if (def == null) {
                unevaluated.add(path);
                return;
            }
            check(peer, local, def, v, path, violations, unevaluated, depth);
        } else if (arr != null) {
            List<EcfValue> items = V.array(v);
            if (items == null) {
                violations.add(violation(path, "not an array"));
                return;
            }
            for (int i = 0; i < items.size(); i++) {
                value(peer, local, items.get(i), arr, path + "[" + i + "]", violations, unevaluated, depth + 1);
            }
        } else if (map != null) {
            EcfValue.Map m = V.map(v);
            if (m == null) {
                violations.add(violation(path, "not a map"));
                return;
            }
            for (EcfValue.Map.Entry e : m.entries()) {
                value(peer, local, e.value(), map, path + "{}", violations, unevaluated, depth + 1);
            }
        } else if (union != null) {
            for (EcfValue alt : union) {
                List<EcfValue> trial = new java.util.ArrayList<>();
                value(peer, local, v, alt, path, trial, new java.util.ArrayList<>(), depth + 1);
                if (trial.isEmpty()) {
                    return;
                }
            }
            violations.add(violation(path, "matches no member of the union"));
        }
    }

    /** The primitive a type bottoms out at through {@code extends}, or null for a structured type. */
    private static String primitiveOf(Peer peer, String local, String name, int depth) {
        if (name == null || depth > MAX_DEPTH) {
            return null;
        }
        if (name.startsWith("primitive/")) {
            return name;
        }
        Entity def = peer.store().getAt("/" + local + "/system/type/" + name);
        if (def == null) {
            return null;
        }
        String ext = def.text("extends");
        return ext == null ? null : primitiveOf(peer, local, ext, depth + 1);
    }

    /** The type's own fields merged over its ancestors' (§7.5). */
    private static EcfValue.Map fieldsOf(Peer peer, String local, Entity def, int depth) {
        EcfValue.Map own = V.map(def.present("fields"));
        String ext = def.text("extends");
        if (ext == null || depth > MAX_DEPTH) {
            return own;
        }
        Entity parent = peer.store().getAt("/" + local + "/system/type/" + ext);
        EcfValue.Map inherited = parent == null ? null : fieldsOf(peer, local, parent, depth + 1);
        if (inherited == null) {
            return own;
        }
        List<EcfValue.Map.Entry> all = new java.util.ArrayList<>(inherited.entries());
        if (own != null) {
            all.addAll(own.entries());
        }
        return new EcfValue.Map(all);
    }

    static boolean primitiveOk(String prim, EcfValue v) {
        return switch (prim) {
            case "primitive/any" -> true;
            case "primitive/string" -> v instanceof EcfValue.Text;
            case "primitive/bytes" -> v instanceof EcfValue.Bytes;
            case "primitive/uint" -> v instanceof EcfValue.Int i && i.value().signum() >= 0
                    && i.value().compareTo(V.UINT64_MAX) <= 0;
            case "primitive/int" -> v instanceof EcfValue.Int i
                    && i.value().compareTo(V.UINT64_MAX) <= 0
                    && i.value().compareTo(BigInteger.ONE.shiftLeft(64).negate()) >= 0;
            case "primitive/float" -> v instanceof EcfValue.Float64 || v instanceof EcfValue.FloatSpecial;
            case "primitive/bool" -> v instanceof EcfValue.Bool;
            case "primitive/null" -> v instanceof EcfValue.Null;
            default -> true;
        };
    }

    private static EcfValue violation(String field, String reason) {
        return V.obj("field", field, "kind", "structural", "reason", reason);
    }
}
