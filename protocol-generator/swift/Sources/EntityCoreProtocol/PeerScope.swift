// PeerScope.swift — §1.5 FORM canonicalization of peer-ids, for the two places a
// peer-id is compared rather than merely carried:
//
//   * `resolve_peer_scope` (§5.2, 0.8.2.29 — R-g): the `peers` dimension of EVERY
//     grant match — `check_permission` and the PD-2 gate's Dimension 4, on the
//     handler's grant AND on a credential's relaxation;
//   * §4.6 step 3 (0.8.2.29 — R-i): authenticate tests the BINDING of the presented
//     peer_id to the presented key, not its FORM.
//
// Both rest on the same fact: an Ed25519 peer-id has two well-formed spellings —
// identity form (`hash_type 0x00`, digest = the raw key, CANONICAL) and SHA-256 form
// (`hash_type 0x01`, digest = SHA-256(key)) — and a literal string comparison treats
// them as two peers. The key-type table is R-b's: this peer verifies Ed25519 only.

import Crypto

extension Capability {

    /// Answers the CANONICAL peer-id for a `peers` scope value, or `nil` when it cannot
    /// be resolved. Built once per check from the keys on hand (`Peer.peerCanonicalizer`)
    /// and passed into the pure matchers — the matchers stay synchronous and the store
    /// is never re-entered mid-check.
    public typealias PeerCanonicalizer = @Sendable (String) -> String?

    /// §1.5 canonical_peer_id. Identity form is canonical and resolves to itself (re-
    /// formatted, so a non-minimal varint spelling is not a second identity). A
    /// SHA-256-form id resolves ONLY when one of `peers` — the `system/peer` entities on
    /// hand — carries an Ed25519 key that hashes to its digest. Anything else —
    /// unparseable, a key_type outside R-b's table, a SHA-256 handle for a peer never
    /// contacted — is unresolvable: `nil`.
    public static func canonicalPeerID(_ p: String, peers: [Entity]) -> String? {
        guard let id = try? PeerID.parse(p), id.keyType == 0x01 else { return nil }
        switch id.hashType {
        case 0x00:
            guard id.digest.count == 32 else { return nil }
            return try? PeerID.fromEd25519(publicKey: id.digest).format()
        case 0x01:
            guard id.digest.count == 32 else { return nil }
            for pe in peers where keyTypeCode(pe.data.textAt("key_type")) == 0x01 {
                guard let pk = pe.data.bytesAt("public_key") else { continue }
                if Array(SHA256.hash(data: pk)).elementsEqual(id.digest) { return peerIDOf(pe) }
            }
            return nil
        default:
            return nil
        }
    }

    /// A canonicalizer over a fixed set of `system/peer` entities.
    public static func peerCanonicalizer(peers: [Entity]) -> PeerCanonicalizer {
        { p in canonicalPeerID(p, peers: peers) }
    }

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
        var inc: [String] = []
        for p in s.include {
            if p == "*" { inc.append(p); continue }
            if let c = canonical(p) { inc.append(c) }
        }
        guard !inc.isEmpty else { return nil }
        var exc: [String] = []
        for p in s.exclude {
            if p == "*" { exc.append(p); continue }
            guard let c = canonical(p) else { return nil }
            exc.append(c)
        }
        return Scope(include: inc, exclude: exc)
    }

    /// The `peers` match, resolved: `resolve_peer_scope`, then the literal id-scope
    /// match. The ONE spelling every `peers` matcher on this peer goes through.
    static func peersMatch(_ targetPeer: String, _ scope: Scope, localPeerID: String,
                           canonical: PeerCanonicalizer) -> Bool {
        guard let resolved = resolvePeerScope(scope, canonical: canonical) else { return false }
        return matchesScope(targetPeer, resolved, frame: localPeerID, kind: .id)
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
