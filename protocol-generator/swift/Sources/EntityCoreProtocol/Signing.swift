// Signing.swift — deterministic Ed25519 sign, STRICT verify (§7.3, NORMATIVE).
//
// Via swift-crypto `Curve25519.Signing` (the audited, BoringSSL-backed Linux
// CryptoKit-API impl; A-SW-003). RFC 8032 deterministic signing: `signature(for:)`
// needs no RNG, so a fixed seed + fixed message → a fixed signature (the property
// the `signature` conformance vectors rely on). Seed / public key = 32-byte
// rawRepresentation.
//
// Signatures are computed over the FULL content_hash bytes (format code + digest),
// per §7.3 — the caller passes the message bytes (the content_hash) to sign.

import Crypto
// swift-crypto's signing API takes `Data`/`DataProtocol`. We keep the codec in
// [UInt8] (profile [memory].bytes_type) and convert only at this crypto edge.
import struct Foundation.Data

public enum Signing {

    /// Derive the 32-byte Ed25519 public key from a 32-byte seed.
    public static func publicKey(fromSeed seed: [UInt8]) throws(CodecError) -> [UInt8] {
        guard seed.count == 32 else { throw .badSeed }
        do {
            let sk = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            return Array(sk.publicKey.rawRepresentation)
        } catch {
            throw .badSeed
        }
    }

    /// Sign `message` (the full content_hash bytes) with the Ed25519 seed.
    /// Returns the 64-byte signature. Deterministic per RFC 8032.
    public static func sign(seed: [UInt8], message: [UInt8]) throws(CodecError) -> [UInt8] {
        guard seed.count == 32 else { throw .badSeed }
        do {
            let sk = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            let sig = try sk.signature(for: Data(message))
            return Array(sig)
        } catch {
            throw .badSeed
        }
    }

    /// THE ONE Ed25519 verification entry point — every signature this protocol defines is
    /// verified here (request, response, capability link, seed, pointer read, `keep`).
    ///
    /// §7.3 STRICT VERIFICATION, exactly (post-0.8.3.30 C DRAFT 5 item 7, `[MUST]`): RFC 8032
    /// §5.1.7 with exactly these refusals —
    ///   1. `S ≥ L`;
    ///   2. an encoding of `A` or of `R` that is not canonical (`y ≥ p`, or `x = 0` with the sign
    ///      bit set);
    ///   3. `A` or `R` of small order (`[8]P` is the identity);
    ///   4. the cofactorless equation `[S]B = R + [k]A` does not hold.
    /// Everything else is accepted — refusing MORE is non-conformant too (a mixed-order `A` whose
    /// `k` is a multiple of 8 is an ACCEPT).
    ///
    /// Checks 1–3 are explicit pre-checks HERE, not assumed of the library. Check 4 is swift-crypto
    /// 3.14.0's `isValidSignature`, which on Linux is BoringSSL's `ED25519_verify`: it recomputes
    /// `R' = [S]B − [k]A` and compares its canonical encoding to `R` (cofactorless; no subgroup
    /// check). Measured per vector against `shared/test-vectors/ed25519-strict` by
    /// `Ed25519StrictVectorTests`. BEFORE (DRAFT 2): the library alone, which refuses S ≥ L but
    /// was never measured on non-canonical or small-order encodings.
    ///
    /// Ed448 is not verified by this peer (no `key_type` other than `ed25519` has a verifier).
    public static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        guard publicKey.count == 32, signature.count == 64 else { return false }
        let r = Array(signature[0..<32]), s = Array(signature[32..<64])
        guard Ed25519Strict.scalarBelowOrder(s) else { return false }                       // 1
        guard Ed25519Strict.isCanonical(publicKey), Ed25519Strict.isCanonical(r) else { return false }  // 2
        guard !Ed25519Strict.isSmallOrder(publicKey), !Ed25519Strict.isSmallOrder(r) else { return false } // 3
        guard let pk = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else {
            return false
        }
        return pk.isValidSignature(Data(signature), for: Data(message))                     // 4
    }
}

/// The byte-level pre-checks of §7.3's exact strict set. No field arithmetic is needed:
///
/// * canonical: `y` (the low 255 bits, little-endian) is below `p = 2^255 − 19`, and `x = 0` does
///   not carry the sign bit. `x = 0` exactly when `y² = 1` (the curve equation gives
///   `x² = (y² − 1)/(d·y² + 1)`), i.e. `y ∈ {1, p − 1}`.
/// * small order: the eight points of order dividing 8 have `y ∈ {1 (identity), p − 1 (order 2),
///   0 (order 4, x = ±√−1), y₈, p − y₈ (order 8)}`, where `y₈` is a root of `d·y⁴ + 2y² − 1`
///   (the condition that doubling lands on `y = 0`). Among CANONICAL encodings those five `y`
///   values, either sign bit, are exactly the small-order points.
enum Ed25519Strict {
    /// RFC 8032's group order L, little-endian.
    static let order: [UInt8] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ]
    /// p = 2^255 − 19, little-endian.
    static let p: [UInt8] = [0xed] + [UInt8](repeating: 0xff, count: 30) + [0x7f]
    /// p − 1.
    static let pMinus1: [UInt8] = [0xec] + [UInt8](repeating: 0xff, count: 30) + [0x7f]
    static let one: [UInt8] = [0x01] + [UInt8](repeating: 0, count: 31)
    static let zero: [UInt8] = [UInt8](repeating: 0, count: 32)
    /// y₈ and p − y₈ (order-8 points), little-endian.
    static let y8a: [UInt8] = [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
        0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
    ]
    static let y8b: [UInt8] = [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
        0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
    ]

    /// Little-endian `a < b` over equal-length byte strings.
    static func lessThan(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        for i in stride(from: a.count - 1, through: 0, by: -1) where a[i] != b[i] { return a[i] < b[i] }
        return false
    }

    /// `y` of a point encoding: the low 255 bits.
    static func y(_ enc: [UInt8]) -> [UInt8] { var v = enc; v[31] &= 0x7f; return v }
    static func signBit(_ enc: [UInt8]) -> Bool { enc[31] & 0x80 != 0 }

    static func scalarBelowOrder(_ s: [UInt8]) -> Bool { s.count == 32 && lessThan(s, order) }

    static func isCanonical(_ enc: [UInt8]) -> Bool {
        guard enc.count == 32 else { return false }
        let yv = y(enc)
        guard lessThan(yv, p) else { return false }                 // y ≥ p
        if signBit(enc) && (yv == one || yv == pMinus1) { return false }  // x = 0, sign bit set
        return true
    }

    /// For a canonical encoding: is the point of small order (`[8]P` is the identity)?
    static func isSmallOrder(_ enc: [UInt8]) -> Bool {
        guard enc.count == 32 else { return false }
        let yv = y(enc)
        return yv == zero || yv == one || yv == pMinus1 || yv == y8a || yv == y8b
    }
}
