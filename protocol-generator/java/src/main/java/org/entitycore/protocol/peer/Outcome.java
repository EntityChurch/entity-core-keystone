package org.entitycore.protocol.peer;

import java.util.ArrayList;
import java.util.List;

/** What a handler (or a dispatch step) answers: a status, its result entity, extra {@code included}. */
public record Outcome(int status, Entity result, List<Entity> included) {

    public static Outcome ok(Entity result) {
        return new Outcome(200, result, List.of());
    }

    public static Outcome ok(Entity result, List<Entity> included) {
        return new Outcome(200, result, new ArrayList<>(included));
    }

    public static Outcome status(int status, Entity result) {
        return new Outcome(status, result, List.of());
    }

    /** {@code system/protocol/error} (§3.3). */
    public static Entity error(String code, String message) {
        return Entity.make("system/protocol/error", message == null
                ? V.obj("code", code) : V.obj("code", code, "message", ascii(message)));
    }

    public static Outcome err(int status, String code) {
        return new Outcome(status, error(code, null), List.of());
    }

    public static Outcome err(int status, String code, String message) {
        return new Outcome(status, error(code, message), List.of());
    }

    /** Wire-visible messages stay ASCII and never echo caller bytes verbatim beyond printable ASCII. */
    static String ascii(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length() && sb.length() < 200; i++) {
            char c = s.charAt(i);
            sb.append(c >= 0x20 && c < 0x7f ? c : '?');
        }
        return sb.toString();
    }

    /** The empty-params shape (§3.2): {@code primitive/any} with the empty map. */
    public static Entity empty() {
        return Entity.make("primitive/any", V.emptyMap());
    }
}
