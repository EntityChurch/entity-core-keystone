// PeerID.swift — peer-id construction + parse (V7 §1.5 / §7.4, NORMATIVE).
//
//   PeerID := Base58(varint(key_type) || varint(hash_type) || digest)
//
// For Ed25519 (key_type=0x01, hash_type=0x00 identity-multihash), the digest IS
// the raw 32-byte public key (v7.64). For SHA-256-form key types (hash_type=0x01),
// the digest = SHA-256(canonical_pubkey_encoding). This module operates at the
// component level: it formats/parses the abstract (key_type, hash_type, digest)
// triple — the digest is supplied by the caller (derivePeerID, at the identity
// layer, computes it from the pubkey per the §1.5 canonical-form table).
//
// The peer-id string round-trips: parse(format(components)) == components.

public struct PeerID: Sendable, Equatable {
    public let keyType: UInt64
    public let hashType: UInt64
    public let digest: [UInt8]

    public init(keyType: UInt64, hashType: UInt64, digest: [UInt8]) {
        self.keyType = keyType
        self.hashType = hashType
        self.digest = digest
    }

    /// Format the components to the Base58 peer-id string (N1: varints via the
    /// LEB128 primitive — the synthetic key_type=128 vector proves the multi-byte
    /// prefix path).
    public func format() -> String {
        var data: [UInt8] = []
        data.append(contentsOf: Varint.encode(keyType))
        data.append(contentsOf: Varint.encode(hashType))
        data.append(contentsOf: digest)
        return Base58.encode(data)
    }

    /// §7.4 `decode_peer_id`: Base58 → varint key_type → varint hash_type → the rest as
    /// the digest, which MUST be non-empty (0.8.3.21). Throws on invalid Base58, a
    /// malformed or truncated varint, or an empty digest. It does NOT check the form;
    /// `isCanonical` does.
    public static func parse(_ string: String) throws(CodecError) -> PeerID {
        let bytes = try Base58.decode(string)
        let (keyType, afterKey) = try Varint.decode(bytes, at: 0)
        let (hashType, afterHash) = try Varint.decode(bytes, at: afterKey)
        let digest = Array(bytes[afterHash...])
        guard !digest.isEmpty else { throw .malformed("peer-id with an empty digest") }
        return PeerID(keyType: keyType, hashType: hashType, digest: digest)
    }

    /// §1.5's canonical-form table for the ALLOCATED key types — Production (Ed25519),
    /// Validated (Ed448) and Allocated-validation-deferred (ML-DSA-65), §1.2's Status
    /// column. Reserved codes have a canonical form fixed in advance but are not usable,
    /// and the experimental range (0xF0–0xFE) is deployment-local; neither names a peer-id
    /// this peer recognizes. `nil`: not allocated. (Same cut as the go vanguard.)
    public static func canonicalHashType(_ keyType: UInt64) -> UInt64? {
        switch keyType {
        case 0x01: return 0x00          // Ed25519 → identity-multihash
        case 0x02, 0x03: return 0x01    // Ed448, ML-DSA-65 → SHA-256 form
        default: return nil
        }
    }

    /// §1.5's canonical-form TABLE, whole — every code it DECLARES a form for: the
    /// allocated ones and the Reserved `0x04`–`0x0A`, whose form is "fixed in advance for
    /// reserved ones so that allocation needs no second decision", and the experimental
    /// `0xFE`. `nil`: the table declares no form for this key_type (`0x00`, `0x0B`–`0xFD`,
    /// `0xFF`, anything wider). A fact about the protocol version this peer implements,
    /// NOT about which algorithms it can verify (post-0.8.3.23 proposal P-3, rev 1).
    ///
    /// Read by §5.4's path guard ONLY (`Capability.nonCanonicalPeerSegment`). It is a
    /// different question from `canonicalHashType` (what this peer counts as a peer-id at
    /// a `peer_id` field, a `peers` value, mint) and the two MUST stay separate functions:
    /// the path guard asks whether a segment is a second spelling of a key whose form is
    /// known, which is decidable for every declared code and for no other.
    public static func declaredCanonicalHashType(_ keyType: UInt64) -> UInt64? {
        switch keyType {
        case 0x01, 0x04, 0x09, 0x0A: return 0x00                       // identity-multihash
        case 0x02, 0x03, 0x05, 0x06, 0x07, 0x08, 0xFE: return 0x01     // SHA-256 form
        default: return nil
        }
    }

    /// `has_declared_form(key_type)` (P-3): §1.5's canonical-form table lists it.
    public static func hasDeclaredForm(_ keyType: UInt64) -> Bool { declaredCanonicalHashType(keyType) != nil }

    /// §5.2 `is_canonical_peer_id` (0.8.3.21): `s` decodes, its key_type is allocated,
    /// and its hash_type is that key_type's canonical one. One form per key_type (§1.5):
    /// a value that decodes in any other form — the SHA-256 form of an Ed25519 key — is
    /// NOT a peer-id, so equal identities are equal strings and no comparison of peer-ids
    /// needs a public key.
    public static func isCanonical(_ s: String) -> Bool {
        guard let id = try? parse(s), let h = canonicalHashType(id.keyType) else { return false }
        return id.hashType == h
    }

    /// Derive a peer-id directly from an Ed25519 public key (key_type 0x01) — §7.4
    /// `derive_peer_id` for the one key type this peer verifies. The hash_type is
    /// `canonical_hash_type(0x01)` = 0x00 from the §1.5 TABLE, never chosen by key size:
    /// digest = raw pubkey. A key that is not 32 bytes is not an Ed25519 key and derives
    /// nothing (throws) — this peer never constructs a non-canonical id (§1.5, 0.8.3.21).
    public static func fromEd25519(publicKey: [UInt8]) throws(CodecError) -> PeerID {
        guard publicKey.count == 32 else { throw .unsupportedKeyType(0x01) }
        return PeerID(keyType: 0x01, hashType: 0x00, digest: publicKey)
    }
}
