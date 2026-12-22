package org.entitycore.protocol.peer;

import java.util.List;

import org.entitycore.protocol.codec.EcfValue;

/**
 * The handler execution context (§6.5, §6.8): what a handler may know about the request it serves.
 * Built after verification, permission and the handler-grant step.
 *
 * @param peer           the peer
 * @param session        the session the request arrived on (the §6.13(b) outbound seam rides it)
 * @param envelope       the request's envelope (its {@code included} is the request's own view)
 * @param exec           the EXECUTE root
 * @param params         {@code params}, already bound at member types
 * @param pattern        the resolved handler pattern, absolute ({@code /{P}/system/tree})
 * @param relPattern     the same, peer-relative ({@code system/tree})
 * @param suffix         the URI suffix after the pattern
 * @param resource       {@code execute.data.resource}, or null when ABSENT (the two-empties
 *                       discriminator, §3.3: present-and-narrowed-to-empty is a non-null resource
 *                       whose {@link Caps#effectiveTargets} is empty)
 * @param callerCap      the caller's verified capability token
 * @param caller         that capability as an authority (its granter's frame)
 * @param serveBound     §6.3 {@code serve_bound}: row 1's ceiling
 * @param handlerGrant   the handler's own grant, or null (a compiled handler with no grant)
 * @param author         the request's {@code author} hash
 * @param view           the request's view: the store plus what the request carries (§6.5)
 */
public record Ctx(Peer peer, Session session, Envelope envelope, Entity exec, Entity params,
                  String pattern, String relPattern, String suffix, EcfValue resource,
                  Entity callerCap, Caps.Authority caller, Caps.Authority serveBound, Entity handlerGrant,
                  byte[] author, Caps.Resolver view) {

    public String local() {
        return peer.localPeer();
    }

    public String operation() {
        return exec.text("operation");
    }

    public List<String> effectiveTargets() {
        return Caps.effectiveTargets(resource, local());
    }

    /** §6.3 {@code check_caller_path} under a named owning handler's frame. */
    public boolean callerPath(String operation, String path, String ownerPattern) {
        return Caps.checkCallerPath(operation, path, caller, serveBound, ownerPattern, local(), peer.constraintKeys());
    }
}
