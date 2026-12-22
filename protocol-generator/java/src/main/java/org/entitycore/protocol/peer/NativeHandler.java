package org.entitycore.protocol.peer;

/**
 * A language-native handler body bound to a pattern by the peer itself (§6.1 *Native vs
 * entity-native execution*). Resolution is by the tree (§6.6); this is only the body.
 */
public interface NativeHandler {

    /** Whether the operation is implemented; {@code false} answers {@code 501} after permission. */
    boolean implementsOperation(String operation);

    Outcome handle(Ctx ctx);
}
