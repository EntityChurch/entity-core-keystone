// PeerScope.swift — §1.5 FORM canonicalization of peer-ids, for the two places a
// peer-id is compared rather than merely carried:
//
//   * `resolve_peer_scope` (§5.2, 0.8.2.29 — R-g): the `peers` dimension of EVERY
//     grant match — `check_permission` and the PD-2 gate's Dimension 4, on the
//     handler's grant AND on a credential's relaxation — and, since 0.8.3.20 (R-T),
//     the TARGET peer those matches compare, through the same `canonical_peer_id`;
//   * §4.6 step 3 (0.8.2.29 — R-i): authenticate tests the BINDING of the presented
//     peer_id to the presented key, not its FORM.
//
// Both rest on the same fact: an Ed25519 peer-id has two well-formed spellings —
// identity form (`hash_type 0x00`, digest = the raw key, CANONICAL) and SHA-256 form
// (`hash_type 0x01`, digest = SHA-256(key)) — and a literal string comparison treats
// them as two peers. The key-type table is R-b's: this peer verifies Ed25519 only.

import Crypto

extension Capability {

    /// Answers the CANONICAL peer-id for one `peers` operand, or `nil` when it cannot be
    /// resolved. The second argument is `scope_values` — the raw include + exclude of the
    /// scope under evaluation. Built once per check from the keys on hand
    /// (`Peer.peerCanonicalizer`) and passed into the pure matchers — the matchers stay
    /// synchronous and the store is never re-entered mid-check.
    public typealias PeerCanonicalizer = @Sendable (String, [String]) -> String?

    /// §5.2 `canonical_peer_id` (0.8.3.20): §1.5 FORM canonicalization of ONE peer-id,
    /// used for BOTH operands of the `peers` match. Identity form is canonical and
    /// resolves to itself (re-formatted, so a non-minimal varint spelling is not a second
    /// identity). A SHA-256-form id resolves only when its public key is ON HAND, which
    /// is exactly two cases:
    ///
    /// * (a) RECORDED — one of `peers`, the `system/peer` entities in the store, carries
    ///   an Ed25519 key that hashes to its digest;
    /// * (b) EMBEDDED — an identity-form value in `scopeValues` (`*` skipped) carries a
    ///   key that hashes to it. No stored state, and not §1.5's prohibited correlation:
    ///   the SHA-256 form is a function of the value.
    ///
    /// Anything else — unparseable, a key_type outside R-b's table, a SHA-256 handle for
    /// a key on hand in neither way — is unresolvable: `nil`.
    public static func canonicalPeerID(_ p: String, peers: [Entity], scopeValues: [String] = []) -> String? {
        guard let id = try? PeerID.parse(p), id.keyType == 0x01 else { return nil }
        switch id.hashType {
        case 0x00:
            guard id.digest.count == 32 else { return nil }
            return try? PeerID.fromEd25519(publicKey: id.digest).format()
        case 0x01:
            guard id.digest.count == 32 else { return nil }
            for pe in peers where keyTypeCode(pe.data.textAt("key_type")) == 0x01 {   // (a)
                guard let pk = pe.data.bytesAt("public_key") else { continue }
                if Array(SHA256.hash(data: pk)).elementsEqual(id.digest) { return peerIDOf(pe) }
            }
            for q in scopeValues where q != "*" {                                       // (b)
                guard let qid = try? PeerID.parse(q), qid.keyType == id.keyType,
                      qid.hashType == 0x00, qid.digest.count == 32 else { continue }
                if Array(SHA256.hash(data: qid.digest)).elementsEqual(id.digest) {
                    return try? PeerID.fromEd25519(publicKey: qid.digest).format()
                }
            }
            return nil
        default:
            return nil
        }
    }

    /// A canonicalizer over a fixed set of `system/peer` entities.
    public static func peerCanonicalizer(peers: [Entity]) -> PeerCanonicalizer {
        { p, values in canonicalPeerID(p, peers: peers, scopeValues: values) }
    }

    /// `scope_values` of a raw `peers` scope: its include + exclude, the values whose
    /// embedded keys are on hand for `canonical_peer_id` (§5.2, 0.8.3.20).
    static func scopeValues(_ s: Scope) -> [String] { s.include + s.exclude }

    /// §5.2 `resolve_peer_scope` (0.8.2.29), applied before every `peers` match.
    /// FAIL-CLOSED ASYMMETRIC, and the asymmetry is the rule:
    ///
    /// * an UNRESOLVABLE INCLUDE is DROPPED — the grant is narrower than its author
    ///   wrote; with nothing left the grant has no peers and the answer is `nil`;
    /// * an UNRESOLVABLE EXCLUDE REFUSES THE GRANT (`nil`) — "cannot tell" read as "does
    ///   not match" carves out nothing and admits the excluded peer.
    ///
    /// `*` passes through on both sides. `nil` makes the caller skip THIS grant;
    /// another may still authorize.
    ///
    /// Until 2026-10-01 every `peers` matcher on this peer compared literally, so a
    /// grant naming a peer in SHA-256 form never matched it and — the fail-open half — a
    /// SHA-256-form exclude never excluded anyone. `PeerScopeTests` is the gate.
    public static func resolvePeerScope(_ s: Scope, canonical: PeerCanonicalizer) -> Scope? {
        let values = scopeValues(s)
        var inc: [String] = []
        for p in s.include {
            if p == "*" { inc.append(p); continue }
            if let c = canonical(p, values) { inc.append(c) }
        }
        guard !inc.isEmpty else { return nil }
        var exc: [String] = []
        for p in s.exclude {
            if p == "*" { exc.append(p); continue }
            guard let c = canonical(p, values) else { return nil }
            exc.append(c)
        }
        return Scope(include: inc, exclude: exc)
    }

    /// The `peers` match, resolved: `resolve_peer_scope` on the grant's scope, then
    /// `canonical_peer_id` on the TARGET against the same raw scope values (0.8.3.20,
    /// R-T), then the literal id-scope match. A null scope or a target that cannot be
    /// canonicalized does not satisfy the grant (§3.6 rule 4's third fail-closed arm).
    /// Until 2026-10-01 the target was matched raw, so `{include: ["*"], exclude: [Y]}`
    /// admitted a dispatch addressed to Y's SHA-256 form (register F91).
    /// The ONE spelling every `peers` matcher on this peer goes through, so no call site
    /// can canonicalize one operand only. `TargetCanonicalTests` is the gate.
    static func peersMatch(_ targetPeer: String, _ scope: Scope, localPeerID: String,
                           canonical: PeerCanonicalizer) -> Bool {
        guard let resolved = resolvePeerScope(scope, canonical: canonical) else { return false }
        guard let t = canonical(targetPeer, scopeValues(scope)) else { return false }
        return matchesScope(t, resolved, frame: localPeerID, kind: .id)
    }

    /// §4.6 step 3 (0.8.2.29): "This step tests the BINDING, not the FORM `[MUST]`."
    /// Derive the peer-id from `publicKey` IN THE `hash_type` THE PRESENTED ID DECLARES
    /// and compare digests. On success answer the CANONICAL form ("canonicalize on
    /// acceptance", §1.5); `nil` is different key material or an unparseable id, which
    /// the caller answers `401 identity_mismatch` exactly as before. Until 2026-10-01
    /// the presented string was compared with the canonical derivation, so a correct
    /// SHA-256-form binding was refused.
    public static func bindsPeerID(_ presented: String, publicKey: [UInt8]) -> String? {
        guard publicKey.count == 32, let id = try? PeerID.parse(presented), id.keyType == 0x01 else { return nil }
        switch id.hashType {
        case 0x00:
            guard id.digest.elementsEqual(publicKey) else { return nil }
        case 0x01:
            guard id.digest.elementsEqual(Array(SHA256.hash(data: publicKey))) else { return nil }
        default:
            return nil
        }
        return try? PeerID.fromEd25519(publicKey: publicKey).format()
    }

    /// The SHA-256-form spelling of an Ed25519 key's peer-id (tests and fixtures).
    public static func sha256FormPeerID(publicKey: [UInt8]) -> String {
        PeerID(keyType: 0x01, hashType: 0x01, digest: Array(SHA256.hash(data: publicKey))).format()
    }
}
