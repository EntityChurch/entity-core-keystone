package org.entitycore.protocol.peer;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.entitycore.protocol.codec.EcfValue;

/**
 * {@code system/validate/dispatch-outbound} (GUIDE-CONFORMANCE §7a.1) over the §6.13(b) seam, with
 * §1.4 PD-2's outbound gate: the executing handler's own grant is the gate on all four dimensions,
 * and a credential the TARGET minted for this peer relaxes Dimension 4 — and only it.
 */
final class Outbound {
    private Outbound() { }

    static Outcome dispatch(Peer peer, Ctx ctx) {
        EcfValue.Map p = Handlers.paramsData(ctx);
        if (p == null) {
            return Outcome.err(400, "invalid_params", "dispatch params are not a map");
        }
        String target = V.text(p.get("target"));
        String operation = V.text(p.get("operation"));
        EcfValue value = p.get("value");
        if (target == null || operation == null || value == null) {
            return Outcome.err(400, "invalid_params", "target, operation and value are required");
        }
        // the reentry credential: all-or-none (§7a.1)
        EcfValue capV = V.present(p, "reentry_capability");
        EcfValue grV = V.present(p, "reentry_granters");
        EcfValue sgV = V.present(p, "reentry_cap_signatures");
        EcfValue anV = V.present(p, "reentry_ancestors");
        int n = (capV != null ? 1 : 0) + (grV != null ? 1 : 0) + (sgV != null ? 1 : 0);
        if (n != 0 && n != 3) {
            return Outcome.err(400, "invalid_params", "the reentry credential is all-or-none");
        }
        if (n == 0 && anV != null) {
            return Outcome.err(400, "invalid_params", "reentry_ancestors without a credential");
        }
        Entity cap = null;
        List<Entity> carried = new ArrayList<>();
        if (n == 3) {
            cap = Entity.bind(capV);
            List<Entity> granters = entities(grV);
            List<Entity> sigs = entities(sgV);
            List<Entity> ancestors = anV == null ? List.of() : entities(anV);
            if (cap == null || granters == null || sigs == null || ancestors == null
                    || granters.isEmpty() || sigs.isEmpty()) {
                return Outcome.err(400, "invalid_params", "the reentry credential does not decode");
            }
            carried.addAll(ancestors);
            carried.addAll(granters);
            carried.addAll(sigs);
        }
        // the per-call deadline (§7a.1b): honoured exactly, or refused — never substituted
        long deadline = Handlers.DispatchOutbound.DEFAULT_DEADLINE_MS;
        EcfValue dl = V.present(p, "deadline_ms");
        if (dl != null) {
            BigInteger d = V.uint(dl);
            if (d == null || d.signum() == 0 || d.compareTo(BigInteger.valueOf(Handlers.DispatchOutbound.MAX_DEADLINE_MS)) > 0) {
                return Outcome.err(400, "invalid_params", "deadline_ms is zero, not a uint, or above this peer's ceiling");
            }
            deadline = d.longValue();
        }
        String local = ctx.local();
        Session s = ctx.session();
        // The target peer: the uri's, or — peer-relative — the caller this seam returns to.
        String targetPeer = explicitPeer(target);
        if (targetPeer == null && s != null) {
            targetPeer = s.remotePeerId();
        }
        String rel = peerRelative(target);
        // Is the credential PRESENTED authority (§1.4)? Chain verifies in the target's frame, a
        // single-sig root granted by the target, the leaf granted to this peer; no clock check.
        boolean presented = false;
        if (cap != null && targetPeer != null) {
            List<Entity> bundle = new ArrayList<>(ctx.envelope().included());
            bundle.add(cap);
            bundle.addAll(carried);
            Caps.Resolver r = Caps.over(bundle);
            Caps.Chain chain = Caps.collect(cap, r);
            if (chain.error() == null) {
                Entity root = chain.links().get(chain.links().size() - 1);
                boolean singleRoot = root.field("granter") instanceof EcfValue.Bytes;
                presented = singleRoot
                        && java.util.Arrays.equals(cap.bytes("grantee"), peer.identity().rawIdentityHash())
                        && Caps.verifyChain(chain.links(), r, targetPeer, peer.now(), peer.skew(), false, true,
                                Identity.CRYPTO).allowed();
            }
        }
        // The gate: the handler's own grant, all four dimensions; Dimension 4 relaxed when presented.
        if (!gate(ctx.handlerGrant(), operation, rel, targetPeer, presented, local, peer)) {
            return Outcome.err(403, "capability_denied", "the outbound sub-dispatch is not authorized");
        }
        if (targetPeer == null) {
            return Outcome.err(503, "connection_broken", "no target peer");
        }
        Entity params = Entity.make("primitive/any", value);
        List<Entity> extra = new ArrayList<>(carried);
        Envelope req = peer.authored(target, operation, params, null, targetPeer, cap, extra, null);
        // The caller's own session when the target is the caller (§7a.2a's reentry); otherwise a
        // fresh dial that NAMES the target (§4.7 *A dial names a peer*), resolved through a
        // transport profile this peer holds (§3.13; A-JAVA-055, Phase B).
        Session via = (s != null && targetPeer.equals(s.remotePeerId())) ? s : null;
        if (via == null) {
            // Pooled per peer (§6.11 (a)): a dialed session stays established after the dispatch,
            // so the other end can use it as the symmetric session it is (§4.1) — renew included.
            final String tp = targetPeer;
            via = peer.pooledSession(tp, () -> dialProfile(peer, tp));
            if (via == null) {
                return Outcome.err(503, "connection_broken", "no session to the target");
            }
        }
        try {
            Envelope resp = via.request(req, deadline);
            EcfValue status = resp.root().field("status");
            EcfValue result = resp.root().field("result");
            return Outcome.ok(Entity.make("primitive/any", V.obj(
                    "status", status == null ? V.u(0) : status,
                    "result", result == null ? V.emptyMap() : result)));
        } catch (Session.Failure f) {
            return Outcome.err(f.status, f.code);
        }
    }

    /**
     * Dial {@code targetPeer} through a profile at {@code system/peer/transport/{peer_id_hex}/*}
     * (§3.13: the hex of the target's identity entity's content hash). Each profile's
     * {@code addresses} (or {@code address}) is tried in order, over {@code ecs} only (a profile
     * naming another binding is not dialed, §4.0a); the dial authenticates the responder as
     * {@code targetPeer} or fails with no byte (§4.7). Null when nothing establishes.
     */
    static Session dialProfile(Peer peer, String targetPeer) {
        List<Entity> profiles = new ArrayList<>();
        PeerIds.Decoded d = PeerIds.decode(targetPeer);
        String base = "/" + peer.localPeer() + "/system/peer/transport/";
        if (d != null && d.keyType() == 0x01 && d.hashType() == 0x00) {
            Entity id = PeerIds.peerEntity(d.digest(), "ed25519");
            collect(peer, base + id.hex() + "/", profiles, 0);
        }
        // A profile that says whose it is (`peer_id`) is also found wherever it sits under the
        // profiles subtree (the oracle's profile entity carries it; A-JAVA-055).
        List<Entity> all = new ArrayList<>();
        collect(peer, base, all, 0);
        for (Entity e : all) {
            if (targetPeer.equals(e.text("peer_id")) && !profiles.contains(e)) {
                profiles.add(e);
            }
        }
        for (Entity profile : profiles) {
            String channel = V.text(profile.present("channel"));
            if (channel != null && !channel.equals("ecs")) {
                continue;
            }
            List<String> addrs = new ArrayList<>();
            List<String> many = V.texts(profile.present("addresses"));
            if (many != null) {
                addrs.addAll(many);
            }
            for (String k : new String[] {"address", "url"}) {
                String one = V.text(profile.present(k));
                if (one != null) {
                    addrs.add(one);
                }
            }
            String url = V.text(V.present(profile.present("endpoint"), "url"));
            if (url != null) {
                addrs.add(url);
            }
            for (String a : addrs) {
                if (a.contains("://") && !a.startsWith("tcp://")) {
                    continue;                              // only a TCP byte stream is dialed here
                }
                String hp = a.contains("://") ? a.substring(a.indexOf("://") + 3) : a;
                int slash = hp.indexOf('/');
                if (slash >= 0) {
                    hp = hp.substring(0, slash);
                }
                int colon = hp.lastIndexOf(':');
                if (colon <= 0) {
                    continue;
                }
                try {
                    String host = hp.substring(0, colon);
                    if (host.startsWith("[") && host.endsWith("]")) {
                        host = host.substring(1, host.length() - 1);
                    }
                    return Session.dial(peer, host, Integer.parseInt(hp.substring(colon + 1)), targetPeer);
                } catch (java.io.IOException | RuntimeException e) {
                    // the next address
                }
            }
        }
        return null;
    }

    private static void collect(Peer peer, String prefix, List<Entity> out, int depth) {
        if (depth > 4) {
            return;
        }
        for (Store.Row row : peer.store().list(prefix)) {
            if (row.hash() != null) {
                Entity e = peer.store().getByHash(row.hash());
                if (e != null) {
                    out.add(e);
                }
            }
            if (row.hasChildren()) {
                collect(peer, prefix + row.name() + "/", out, depth + 1);
            }
        }
    }

    /** §1.4 PD-2 on the handler's grant: D1 the peer-relative path, D2, D4 (relaxed when presented). */
    static boolean gate(Entity grant, String operation, String rel, String targetPeer, boolean relaxD4,
                        String local, Peer peer) {
        if (grant == null || targetPeer == null) {
            return false;
        }
        List<EcfValue> grants = V.array(grant.field("grants"));
        if (grants == null) {
            return false;
        }
        for (EcfValue g : grants) {
            if (!Caps.grantReadable(g)) {
                continue;
            }
            if (!Caps.constraintsDeclared(g, rel, targetPeer, local, peer.constraintKeys())) {
                continue;
            }
            if (!Caps.matchesScope(operation, V.get(g, "operations"), Caps.Dim.ID, local, local)) {
                continue;
            }
            if (!Caps.matchesScope(rel, V.get(g, "handlers"), Caps.Dim.PATH, local, local)) {
                continue;
            }
            if (!relaxD4) {
                if (!PeerIds.isCanonical(targetPeer)
                        || !Caps.matchesScope(targetPeer, Caps.peersScope(g, local), Caps.Dim.ID, local, local)) {
                    continue;
                }
            }
            return true;
        }
        return false;
    }

    static String explicitPeer(String uri) {
        String n = Caps.normalize(uri);
        if (!n.startsWith("/")) {
            return null;
        }
        String rest = n.substring(1);
        int slash = rest.indexOf('/');
        return slash < 0 ? rest : rest.substring(0, slash);
    }

    static String peerRelative(String uri) {
        String n = Caps.normalize(uri);
        if (!n.startsWith("/")) {
            return n;
        }
        String rest = n.substring(1);
        int slash = rest.indexOf('/');
        return slash < 0 ? "" : rest.substring(slash + 1);
    }

    private static List<Entity> entities(EcfValue v) {
        List<EcfValue> items = V.array(v);
        if (items == null) {
            return null;
        }
        List<Entity> out = new ArrayList<>();
        for (EcfValue it : items) {
            Entity e = Entity.bind(it);
            if (e == null) {
                return null;
            }
            out.add(e);
        }
        return out;
    }
}
