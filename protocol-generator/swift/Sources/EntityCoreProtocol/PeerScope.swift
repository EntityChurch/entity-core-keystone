// PeerScope.swift — one peer-id per identity (§1.5 "One form per key_type", 0.8.3.21).
//
// A value that decodes as a peer-id in a hash_type other than its key_type's canonical
// one is NOT a peer-id, so each identity has exactly one peer-id string and every
// comparison of peer-ids is byte equality. Nothing here needs a public key.
//
// This file used to hold §5.2's `canonical_peer_id` (0.8.3.20, R-T) and
// `resolve_peer_scope` (0.8.2.29, R-g): a SHA-256-form value was resolved through a
// RECORDED `system/peer` or an identity-form value EMBEDDED in the scope under
// evaluation, an unresolvable include was dropped and an unresolvable exclude refused the
// grant; and §4.6 step 3 bound a SHA-256-form peer_id and canonicalized it on acceptance
// (R-i). 0.8.3.21 withdrew all of it — there is no second spelling left to resolve — so
// `{include: [X SHA-256]}` against target X now DENIES where 0.8.3.20 allowed it, and a
// SHA-256-form peer_id at the handshake is 400 unsupported_key_type. `OneFormTests` is
// the gate.

extension Capability {

    /// §5.2 `is_canonical_peer_id` (0.8.3.21) — `PeerID.isCanonical`.
    public static func isCanonicalPeerID(_ p: String) -> Bool { PeerID.isCanonical(p) }

    /// §5.2 `peers_scope_readable` (0.8.3.21): every value, include AND exclude, is `*` or
    /// a peer-id (§3.6 rule 2). A grant whose scope fails it satisfies no dispatch — an
    /// unreadable exclude must not carve out nothing, and an unreadable include must not
    /// grant. A received capability is signed; it is not repaired.
    ///
    /// A value that is not a TEXT string, or an `include`/`exclude` present and not an
    /// array, is unreadable too (`Scope.wellFormed`): `Scope.from` drops a non-text entry,
    /// so without this an `exclude: [7]` read as an empty exclude and excluded nobody.
    public static func peersScopeReadable(_ s: Scope) -> Bool {
        guard s.wellFormed else { return false }
        for p in s.include + s.exclude where p != "*" && !isCanonicalPeerID(p) { return false }
        return true
    }

    /// Dimension 4 at every call site (§5.2 check_permission, the §1.4 PD-2 gate and its
    /// relaxation), per grant and in the text's order: `peers_scope_readable` →
    /// `is_canonical_peer_id(target)` → `matches_scope`, the last being the id-scope
    /// literal match. One function, so no call site can skip a step.
    static func peersMatch(_ targetPeer: String, _ scope: Scope, localPeerID: String) -> Bool {
        guard peersScopeReadable(scope) else { return false }
        guard isCanonicalPeerID(targetPeer) else { return false }
        return matchesScope(targetPeer, scope, frame: localPeerID, kind: .id)
    }

    /// §3.6 rule 1 at mint (`configure`, `request`, `delegate`): a `peers` value that is
    /// neither `*` nor a peer-id is refused — 400 `invalid_request` when it does not
    /// decode as a peer-id (or is not a text string at all), 400 `unsupported_key_type`
    /// when it decodes in a form §1.5 does not admit. Stored policy and minted
    /// capabilities therefore carry only peer-ids. `nil`: nothing to refuse.
    static func mintPeersRefusal(_ grants: [CBORValue]) -> (status: UInt64, code: String)? {
        for g in grants {
            guard let pv = g.mapValue("peers") else { continue }
            for side in ["include", "exclude"] {
                guard let vs = pv.mapValue(side) else { continue }
                guard let arr = vs.arrayValue else { return (400, "invalid_request") }
                for v in arr {
                    guard let t = v.textValue else { return (400, "invalid_request") }
                    if t == "*" || isCanonicalPeerID(t) { continue }
                    if (try? PeerID.parse(t)) == nil { return (400, "invalid_request") }
                    return (400, "unsupported_key_type")
                }
            }
        }
        return nil
    }

    /// §4.6 step 3, identity binding: `presented` is the peer-id derived from `publicKey`
    /// in its key_type's canonical form (§1.5 / §7.4). A presented id in a form §1.5 does
    /// not admit never reaches this step — the caller refuses it 400
    /// unsupported_key_type first (0.8.3.21) — so this is string equality with the one
    /// derivation, and `false` means different key material: 401 identity_mismatch. Until
    /// 0.8.3.21 this derived in whatever hash_type the presented id declared, so that a
    /// SHA-256-form spelling of the key bound and was canonicalized on acceptance.
    public static func bindsPeerID(_ presented: String, publicKey: [UInt8]) -> Bool {
        guard let derived = try? PeerID.fromEd25519(publicKey: publicKey).format() else { return false }
        return presented == derived
    }
}
