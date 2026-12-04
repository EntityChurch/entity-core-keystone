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

    /// ALLOCATED (§5.2 `is_canonical_peer_id`, 0.8.3.24; post-0.8.3.24 proposal rev 1, X-5):
    /// listed in §1.5's `key_type` seed table with a status other than Reserved — `0x01`
    /// Production, `0x02` Validated, `0x03` Allocated-validation-deferred, the Experimental
    /// range `0xF0`–`0xFD` and `0xFE` experimental-test. A function of the PROTOCOL'S TABLE,
    /// never of what this peer implements: it verifies Ed25519 only, and still answers
    /// `true` for `0xFE` here. Where the peer must VERIFY an identity — a `peer_id` field at
    /// `hello`/`authenticate` (§4.7 step 7) — it asks `PeerHandlers`' implemented set
    /// (`keyType == 0x01`) as well, and refuses `400 unsupported_key_type` there and nowhere
    /// else (proposal X-5, §1.5 "Where this binds"). Until this sweep the set was
    /// `0x01`–`0x03` only ("the experimental range is deployment-local") and a declared-form
    /// `0xFE` id was not a peer-id here: a received grant whose `peers.exclude` named one
    /// was unreadable on this peer and honoured on a peer reading the table.
    public static func isAllocatedKeyType(_ keyType: UInt64) -> Bool {
        switch keyType {
        case 0x01, 0x02, 0x03: return true
        case 0xF0...0xFE: return true
        default: return false
        }
    }

    /// §1.5's canonical-form TABLE, whole, AS DATA (0.8.3.24): every code it DECLARES a
    /// form for — the allocated ones, the Reserved `0x04`–`0x0A` (whose form is "fixed in
    /// advance for reserved ones so that allocation needs no second decision") and the
    /// experimental `0xFE` — mapped to its ONE form: the canonical hash_type AND the
    /// digest length that hash_type fixes (identity-multihash `0x00` → the public-key
    /// size; SHA-256-form `0x01` → 32). Codes absent here (`0x00`, `0x0B`–`0xFD`, `0xFF`,
    /// anything wider) have no declared form. Declared once; every form question reads it.
    public static let canonicalFormTable: [UInt64: (hashType: UInt64, digestLength: Int)] = [
        0x01: (0x00, 32),   // Ed25519            identity, 32 B pubkey
        0x02: (0x01, 32),   // Ed448              SHA-256-form
        0x03: (0x01, 32),   // ML-DSA-65          SHA-256-form
        0x04: (0x00, 32),   // SLH-DSA-SHA2-128s  identity, 32 B pubkey
        0x05: (0x01, 32),   // ML-DSA-44          SHA-256-form
        0x06: (0x01, 32),   // ML-DSA-87          SHA-256-form
        0x07: (0x01, 32),   // FALCON-512         SHA-256-form
        0x08: (0x01, 32),   // SLH-DSA-SHA2-192s  SHA-256-form
        0x09: (0x00, 33),   // secp256k1          identity, 33 B compressed
        0x0A: (0x00, 33),   // P-256              identity, 33 B compressed
        0xFE: (0x01, 32),   // experimental-test  SHA-256-form
    ]

    /// `has_declared_form(key_type)` (§5.2, 0.8.3.24): §1.5's canonical-form table lists
    /// it. A fact about the protocol version, NOT about which algorithms this peer can
    /// verify. Read by §5.4's path guard (`Capability.nonCanonicalPeerSegment`).
    public static func hasDeclaredForm(_ keyType: UInt64) -> Bool { canonicalFormTable[keyType] != nil }

    /// `in_declared_form(key_type, hash_type, digest)` (§5.2, 0.8.3.24): the hash_type is
    /// the table's canonical one AND the digest has the length that hash_type fixes. A
    /// digest of any other length names no key (§1.5 "One form per key_type"). `false`
    /// for a key_type with no declared form.
    public static func inDeclaredForm(keyType: UInt64, hashType: UInt64, digest: [UInt8]) -> Bool {
        guard let f = canonicalFormTable[keyType] else { return false }
        return hashType == f.hashType && digest.count == f.digestLength
    }

    /// §5.2 `is_canonical_peer_id` (0.8.3.24; post-0.8.3.24 proposal rev 1, X-5): `s`
    /// decodes, its key_type is ALLOCATED (`isAllocatedKeyType` — §1.5's table, `0xFE`
    /// included, `0xF0`–`0xFD` allocated but with no declared form so never canonical), and
    /// it is `in_declared_form` — canonical hash_type AND declared digest length. One form
    /// per key_type (§1.5): the SHA-256 form of an Ed25519 key, or an Ed25519 id with a
    /// 33-byte digest, is NOT a peer-id. (Until 0.8.3.24 this compared hash_type only, so
    /// `01 00 ‖ 33 B` was canonical at mint, in a received `peers` and at the path guard.)
    public static func isCanonical(_ s: String) -> Bool {
        guard let id = try? parse(s), isAllocatedKeyType(id.keyType) else { return false }
        return inDeclaredForm(keyType: id.keyType, hashType: id.hashType, digest: id.digest)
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
