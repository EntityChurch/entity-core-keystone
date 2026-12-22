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

    /// §3.6 rule 1 at mint, READABILITY FIRST (post-0.8.3.23 proposal P-2, draft rev 1):
    /// `configure`, `request` and `delegate` refuse a requested grant any of whose
    /// dimensions is unreadable (§5.2 `scope_readable` — not a map · `include` not an
    /// array · `exclude` present, non-null, not an array · a non-text element · a `peers`
    /// element neither `*` nor a DECODING peer-id), or whose `constraints`/`allowances` is
    /// present, not null and not a map: 400 `invalid_request`. Asked of EVERY requested
    /// grant before anything else, and before the subset bound, so that `403
    /// scope_exceeds_authority` is only ever real excess. An ABSENT or null `peers` takes
    /// its default and is readable by construction; an ABSENT or null `handlers`,
    /// `operations` or `resources` is unreadable (they are required — Q-R R1/R2); a
    /// requested grant that is not a map at all is unreadable in every dimension. A `peers` element that DECODES in a form §1.5
    /// does not admit is NOT this function's: `mintPeersRefusal` answers it
    /// `unsupported_key_type`, after this.
    ///
    /// BEFORE (driven 2026-10-03, `MintReadabilityTests`): an ill-typed `operations`,
    /// `handlers` or `resources`, or a non-map `constraints`/`allowances`, at `request`
    /// failed the subset bound and answered `403 scope_exceeds_authority`; at `configure`
    /// (which runs no subset bound) it was STORED, 200.
    static func mintReadabilityRefusal(_ grants: [CBORValue]) -> (status: UInt64, code: String)? {
        for g in grants {
            guard case .map = g else { return (400, "invalid_request") }
            // The three REQUIRED dimensions (Q-R R2): absent or null is unreadable —
            // `Scope.from` reads both as such. Until 2026-10-03 an absent one was skipped
            // here ("absent: the default") and minted as an empty include.
            for dim in ["handlers", "operations", "resources"] {
                guard Scope.from(g.mapValue(dim)).wellFormed else { return (400, "invalid_request") }
            }
            // `peers` is optional (Q-R R1): absent or null takes the default.
            if let v = peersValue(of: g) {
                let scope = Scope.from(v)
                guard scope.wellFormed else { return (400, "invalid_request") }
                for p in scope.include + scope.exclude where p != "*" && (try? PeerID.parse(p)) == nil {
                    return (400, "invalid_request")
                }
            }
            for k in ["constraints", "allowances"] {
                guard let v = g.mapValue(k) else { continue }
                if case .null = v { continue }                        // a present null is absent
                guard v.mapPairs != nil else { return (400, "invalid_request") }
            }
        }
        return nil
    }

    /// §5.4's rule at an AUTHORING surface (core 0.8.4.13 §5.4: "At mint, at delegation … a
    /// capability any of whose `handlers` or `resources` scope patterns canonicalizes to
    /// `NEVER_MATCH` MUST be refused — `400 invalid_path` at an authoring surface (§6.2 `request`
    /// / `delegate`)"): a requested grant carrying such a pattern in its `handlers` or `resources`
    /// include OR exclude is `400 invalid_path`. Never `operations` or `peers` (§5.4: the sentinel
    /// has no meaning on an id-scope dimension). The same scan the chain step makes per link
    /// (`carriesUnmatchablePathPattern`), here over the requested grants. Asked after the
    /// readability and `peers` refusals (so every grant here reads) and before the subset bound,
    /// so `403 scope_exceeds_authority` stays real excess.
    /// BEFORE (until 2026-12-09): not asked at mint; `*/x` as a resources include failed the
    /// subset bound (`403 scope_exceeds_authority`), and in an exclude it was MINTED — an
    /// exclusion that excludes nothing.
    static func mintUnmatchablePatternRefusal(_ grants: [CBORValue], localPeerID: String) -> (status: UInt64, code: String)? {
        let link = Entity(type: "system/capability/token", data: .textMap([("grants", .array(grants))]))
        return carriesUnmatchablePathPattern(link, localPeerID: localPeerID) ? (400, "invalid_path") : nil
    }

    /// §3.6 rule 1 at mint (`configure`, `request`, `delegate`): a `peers` value that is
    /// neither `*` nor a peer-id is refused — 400 `invalid_request` when it does not
    /// decode as a peer-id (or is not a text string at all), 400 `unsupported_key_type`
    /// when it decodes in a form §1.5 does not admit. Stored policy and minted
    /// capabilities therefore carry only peer-ids. `nil`: nothing to refuse.
    static func mintPeersRefusal(_ grants: [CBORValue]) -> (status: UInt64, code: String)? {
        for g in grants {
            guard let pv = peersValue(of: g) else { continue }        // absent or null: the default
            for side in ["include", "exclude"] {
                guard let vs = pv.mapValue(side) else { continue }
                if side == "exclude", case .null = vs { continue }    // optional: null is absent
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

    /// §6.2 `configure`'s `peer_pattern` classification, in the ONE stated order
    /// (post-0.8.3.24 proposal rev 1, X-7 "Classification order [MUST]"); the first step
    /// that applies decides. `nil`: admitted (stored).
    ///
    ///   1. the literal `default`                         → the default entry
    ///   2. `is_canonical_peer_id(p)` (§5.2)              → the Base58 form
    ///   3. non-empty, every char a lowercase hex digit   → the hex form iff `00` + 64 hex
    ///      (X-1: the identity hash is a FLOOR hash on every home, §4.5a item 1a — 66 chars,
    ///      never derived from the active `content_hash_format`), else 400 invalid_request
    ///   4. `decode_peer_id(p)` (§7.4) decodes            → 400 unsupported_key_type
    ///   5. anything else                                 → 400 invalid_request
    ///
    /// `is_peer_id`'s 46-character floor is a path-segment pre-filter (§5.4) and is NOT
    /// asked here (X-7). BEFORE this sweep (the post-0.8.3.23 P-8 / Q-R R5 shape): hex was
    /// tested first as "any 66 lowercase hex" (so `01`+64 hex was STORED), then `is_peer_id`
    /// gated the Base58 arm — a 44-char `Base58(01 00 ‖ 31 B)` or `Base58([01,00,AA,BB])` was
    /// `invalid_request` (now step 4, `unsupported_key_type`), and `"ab"×49` (98 hex chars,
    /// valid Base58 too) decoded and was `unsupported_key_type` (now step 3, `invalid_request`).
    static func policyPeerPatternRefusal(_ p: String) -> (status: UInt64, code: String)? {
        if p == "default" { return nil }                                          // 1
        if isCanonicalPeerID(p) { return nil }                                    // 2
        if !p.isEmpty, p.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }) {
            return isFloorIdentityHex(p) ? nil : (400, "invalid_request")         // 3
        }
        if (try? PeerID.parse(p)) != nil { return (400, "unsupported_key_type") } // 4
        return (400, "invalid_request")                                           // 5
    }

    /// §6.2's hex form as amended (post-0.8.3.24 proposal rev 1, X-1): `00` (ECFv1-SHA-256,
    /// the floor) followed by 64 lowercase hex digits — 66 in all — on every home. The
    /// caller has already established every character is lowercase hex.
    static func isFloorIdentityHex(_ p: String) -> Bool {
        p.utf8.count == 66 && p.hasPrefix("00")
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
