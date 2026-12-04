// NoiseSession.swift — the `ecs` binding's cryptography (ENTITY-CHANNEL-ECS.md §2–§3, registered
// in core §4.0a 0.8.3.27; formerly core §4.0 0.8.3.26): the one registered
// suite `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`, i.e. Noise (revision 34) `NN` with the
// KEM tokens `e1` / `ekem1`:
//
//     -> e, e1
//     <- e, ee, ekem1
//
// X25519, ChaCha20-Poly1305, SHA-256, HMAC and Noise's HKDF come from swift-crypto (pinned
// 3.14.0); ML-KEM-768 (FIPS 203) from the BoringSSL that same package links, through the
// `CSessionKEM` C binding. This file is the state machine — `MixHash`, `MixKey`,
// `EncryptAndHash`, `DecryptAndHash`, `Split` — plus the offer, and nothing that touches a socket
// (`SessionChannel.swift` is the wire).

import Crypto
import CSessionKEM

/// The session layer's constants (§4.0).
public enum SessionSuite {
    /// The one suite every peer MUST offer and support. Its 44 ASCII bytes are the Noise
    /// protocol name.
    public static let name = "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"
    /// `"ECS" 0x01` — this protocol and session-layer version; never negotiated.
    static let offerMagic: [UInt8] = [0x45, 0x43, 0x53, 0x01]
    /// `P = "entity-core-session/1" ‖ offer` (after a retry, `P ‖ k`).
    static let prologueLabel: [UInt8] = Array("entity-core-session/1".utf8)
    /// `M1` = 32 + 1,184; `M2` = 32 + 1,088 + 16 + 16.
    public static let m1Length = 1216
    public static let m2Length = 1152
    /// Transport ciphertext bounds, tag included (§4.0).
    public static let minCiphertext = 17
    public static let maxCiphertext = 65_535
    /// Transport message types (§4.0).
    public static let typeData: UInt8 = 0x01
    public static let typeClose: UInt8 = 0x02
    /// Flight-2 bytes (§4.0): continue under offer[0], or no offered suite is supported.
    static let continueByte: UInt8 = 0x00
    static let refuseByte: UInt8 = 0xFF

    /// `"ECS" 0x01 ‖ n ‖ n × (len ‖ name)` (§4.0). The caller passes 1–16 names of 1–64 bytes
    /// in 0x21–0x7E; nothing here narrows or reorders them.
    public static func encodeOffer(_ names: [String]) -> [UInt8] {
        var out = offerMagic
        out.append(UInt8(names.count))
        for n in names {
            let b = Array(n.utf8)
            out.append(UInt8(b.count))
            out += b
        }
        return out
    }

    /// A name is 1–64 bytes, each in 0x21–0x7E (§4.0's malformed-flight-1 list).
    static func nameIsWellFormed(_ b: [UInt8]) -> Bool {
        !b.isEmpty && b.count <= 64 && b.allSatisfy { $0 >= 0x21 && $0 <= 0x7E }
    }

    /// Parse a complete offer held in `bytes` (§4.0). `nil` = malformed: a wrong prefix, `n`
    /// outside 1–16, a name of length 0 or over 64 or with a byte outside 0x21–0x7E, a
    /// duplicate name, or a truncated offer. Trailing bytes are the caller's (they are `M1`).
    public static func parseOffer(_ bytes: [UInt8]) -> (names: [String], consumed: Int)? {
        guard bytes.count >= 5, Array(bytes[0..<4]) == offerMagic else { return nil }
        let n = Int(bytes[4])
        guard n >= 1, n <= 16 else { return nil }
        var i = 5
        var names: [String] = []
        var seen = Set<[UInt8]>()
        for _ in 0..<n {
            guard i < bytes.count else { return nil }
            let len = Int(bytes[i]); i += 1
            guard len >= 1, len <= 64, i + len <= bytes.count else { return nil }
            let name = Array(bytes[i..<(i + len)]); i += len
            guard nameIsWellFormed(name), seen.insert(name).inserted else { return nil }
            names.append(String(decoding: name, as: UTF8.self))
        }
        return (names, i)
    }

    /// The handshake prologue for `offer` as sent, and after a retry under `k`.
    static func prologue(offer: [UInt8], retry k: UInt8? = nil) -> [UInt8] {
        var p = prologueLabel + offer
        if let k { p.append(k) }
        return p
    }
}

/// A session-layer failure. Every one ends the session with no byte sent (§4.0).
public enum SessionError: Error, Equatable, Sendable {
    case malformedFlight(String)
    case handshakeFailed(String)
    case refusedByResponder          // 0xFF, a retry byte, or any other byte the initiator aborts on
    case decryptFailed
    case malformedMessage(String)
    case nonceExhausted
    case transportClosed
    case boundExceeded(String)
}

/// One Noise CipherState (rev 34 §5.1): key `k` and 64-bit nonce `n`. ChaCha20-Poly1305 with
/// the 96-bit nonce `0x00000000 ‖ LE64(n)`. A nonce of 2⁶⁴ − 1 is never used (§4.0: "sealing
/// or opening at nonce 2⁶⁴ − 1 fails").
struct NoiseCipher {
    private(set) var key: SymmetricKey?
    private(set) var n: UInt64 = 0

    init(key: [UInt8]? = nil) { self.key = key.map { SymmetricKey(data: $0) } }

    var hasKey: Bool { key != nil }

    static func nonce(_ n: UInt64) throws -> ChaChaPoly.Nonce {
        var b = [UInt8](repeating: 0, count: 12)
        for i in 0..<8 { b[4 + i] = UInt8(truncatingIfNeeded: n >> (8 * UInt64(i))) }
        return try ChaChaPoly.Nonce(data: b)
    }

    mutating func encrypt(ad: [UInt8], _ plaintext: [UInt8]) throws -> [UInt8] {
        guard let key else { return plaintext }
        guard n != UInt64.max else { throw SessionError.nonceExhausted }
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: try NoiseCipher.nonce(n), authenticating: ad)
        n += 1
        return Array(box.ciphertext) + Array(box.tag)
    }

    mutating func decrypt(ad: [UInt8], _ ciphertext: [UInt8]) throws -> [UInt8] {
        guard let key else { return ciphertext }
        guard n != UInt64.max else { throw SessionError.nonceExhausted }
        guard ciphertext.count >= 16 else { throw SessionError.decryptFailed }
        let body = Array(ciphertext[0..<(ciphertext.count - 16)])
        let tag = Array(ciphertext[(ciphertext.count - 16)...])
        let pt: [UInt8]
        do {
            let box = try ChaChaPoly.SealedBox(nonce: try NoiseCipher.nonce(n), ciphertext: body, tag: tag)
            pt = Array(try ChaChaPoly.open(box, using: key, authenticating: ad))
        } catch {
            throw SessionError.decryptFailed
        }
        n += 1
        return pt
    }

    #if DEBUG
    /// Test-only: put the nonce where a test needs it (the 2⁶⁴ − 1 refusal row).
    mutating func setNonceForTesting(_ v: UInt64) { n = v }
    #endif
}

/// Noise SymmetricState (rev 34 §5.2) over SHA-256.
struct NoiseSymmetric {
    private(set) var h: [UInt8]
    private var ck: [UInt8]
    private(set) var cipher = NoiseCipher()

    init(protocolName: String) {
        let name = Array(protocolName.utf8)
        // HASHLEN = 32: a name longer than 32 bytes (this one is 44) is hashed.
        h = name.count <= 32 ? name + [UInt8](repeating: 0, count: 32 - name.count) : NoiseSymmetric.sha256(name)
        ck = h
    }

    static func sha256(_ b: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: b)) }

    static func hmac(_ key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        Array(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    /// Noise's HKDF with two outputs (rev 34 §4.3).
    static func hkdf2(_ chainingKey: [UInt8], _ ikm: [UInt8]) -> ([UInt8], [UInt8]) {
        let temp = hmac(chainingKey, ikm)
        let o1 = hmac(temp, [0x01])
        let o2 = hmac(temp, o1 + [0x02])
        return (o1, o2)
    }

    mutating func mixHash(_ data: [UInt8]) { h = NoiseSymmetric.sha256(h + data) }

    mutating func mixKey(_ ikm: [UInt8]) {
        let (c, k) = NoiseSymmetric.hkdf2(ck, ikm)
        ck = c
        cipher = NoiseCipher(key: k)
    }

    mutating func encryptAndHash(_ plaintext: [UInt8]) throws -> [UInt8] {
        let ct = try cipher.encrypt(ad: h, plaintext)
        mixHash(ct)
        return ct
    }

    mutating func decryptAndHash(_ ciphertext: [UInt8]) throws -> [UInt8] {
        let pt = try cipher.decrypt(ad: h, ciphertext)
        mixHash(ciphertext)
        return pt
    }

    /// `Split()`: the two transport keys, k1 initiator→responder, k2 responder→initiator.
    func split() -> ([UInt8], [UInt8]) { NoiseSymmetric.hkdf2(ck, []) }
}

/// Where a handshake's ephemerals come from. The peer uses `.system` only: a fresh X25519 key
/// and a fresh ML-KEM-768 key pair (and fresh encapsulation randomness) for every handshake,
/// never cached or reused (§4.0 "Ephemerals are single-use").
struct SessionEntropy: Sendable {
    var x25519: @Sendable () -> Curve25519.KeyAgreement.PrivateKey
    /// KeyGen: `(ek, seed)` with seed = d ‖ z.
    var mlkemKeyGen: @Sendable () -> (ek: [UInt8], seed: [UInt8])
    /// Encaps(ek) → `(ct, ss)`, `nil` when `ek` fails FIPS 203 §7.2's check.
    var mlkemEncaps: @Sendable (_ ek: [UInt8]) -> (ct: [UInt8], ss: [UInt8])?

    static let system = SessionEntropy(
        x25519: { Curve25519.KeyAgreement.PrivateKey() },
        mlkemKeyGen: {
            var ek = [UInt8](repeating: 0, count: Int(EC_MLKEM768_EK_LEN))
            var seed = [UInt8](repeating: 0, count: Int(EC_MLKEM768_SEED_LEN))
            ec_mlkem768_generate(&ek, &seed)
            return (ek, seed)
        },
        mlkemEncaps: { ek in
            var ct = [UInt8](repeating: 0, count: Int(EC_MLKEM768_CT_LEN))
            var ss = [UInt8](repeating: 0, count: Int(EC_MLKEM_SS_LEN))
            guard ec_mlkem768_encap(ek, ek.count, &ct, &ss) == 1 else { return nil }
            return (ct, ss)
        })
}

/// One side of the `NNhfs` handshake (§4.0). Single-use: one handshake, then `split()`.
final class NoiseHandshake: @unchecked Sendable {
    enum Role { case initiator, responder }

    let role: Role
    private var sym: NoiseSymmetric
    private let entropy: SessionEntropy
    private var e: Curve25519.KeyAgreement.PrivateKey?
    private var re: [UInt8] = []
    private var kemSeed: [UInt8] = []    // initiator: d ‖ z of its ephemeral ML-KEM key pair
    private var rek: [UInt8] = []         // responder: the initiator's encapsulation key
    /// `h` right after `M1` (a known-answer value).
    private(set) var hAfterM1: [UInt8] = []
    private(set) var finished = false

    init(role: Role, prologue: [UInt8], entropy: SessionEntropy = .system) {
        self.role = role
        self.entropy = entropy
        sym = NoiseSymmetric(protocolName: SessionSuite.name)
        sym.mixHash(prologue)
    }

    /// The handshake hash — after the last message, the session's binding (§4.0 *Keys*).
    var h: [UInt8] { sym.h }

    /// X25519 with §4.0's abort on an all-zero output.
    private static func dh(_ priv: Curve25519.KeyAgreement.PrivateKey, _ pub: [UInt8]) throws -> [UInt8] {
        guard pub.count == 32 else { throw SessionError.handshakeFailed("X25519 public key length") }
        let shared: [UInt8]
        do {
            let pk = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub)
            let s = try priv.sharedSecretFromKeyAgreement(with: pk)
            shared = s.withUnsafeBytes { Array($0) }
        } catch {
            throw SessionError.handshakeFailed("X25519 failed")
        }
        guard shared.contains(where: { $0 != 0 }) else { throw SessionError.handshakeFailed("all-zero X25519 output") }
        return shared
    }

    // MARK: initiator

    /// `-> e, e1`: M1 = e.pub ‖ ek (ek in the clear: no key yet), then the empty payload.
    func writeM1() throws -> [UInt8] {
        precondition(role == .initiator)
        let ep = entropy.x25519()
        e = ep
        let epub = Array(ep.publicKey.rawRepresentation)
        sym.mixHash(epub)
        let (ek, seed) = entropy.mlkemKeyGen()
        kemSeed = seed
        let ekWire = try sym.encryptAndHash(ek)
        let payload = try sym.encryptAndHash([])
        hAfterM1 = sym.h
        let m1 = epub + ekWire + payload
        guard m1.count == SessionSuite.m1Length else { throw SessionError.handshakeFailed("M1 length") }
        return m1
    }

    /// `<- e, ee, ekem1` at the initiator: processes ALL of M2 and aborts on any failure.
    func readM2(_ m2: [UInt8]) throws {
        precondition(role == .initiator)
        guard m2.count == SessionSuite.m2Length, let e else { throw SessionError.handshakeFailed("M2 length") }
        re = Array(m2[0..<32])
        sym.mixHash(re)
        sym.mixKey(try NoiseHandshake.dh(e, re))
        let ct = try sym.decryptAndHash(Array(m2[32..<(32 + 1088 + 16)]))
        var ss = [UInt8](repeating: 0, count: Int(EC_MLKEM_SS_LEN))
        guard ec_mlkem768_decap(kemSeed, ct, ct.count, &ss) == 1 else { throw SessionError.handshakeFailed("ML-KEM decaps") }
        sym.mixKey(ss)
        let payload = try sym.decryptAndHash(Array(m2[(32 + 1088 + 16)...]))
        guard payload.isEmpty else { throw SessionError.handshakeFailed("M2 payload not empty") }
        kemSeed = []
        self.e = nil
        finished = true
    }

    // MARK: responder

    /// `-> e, e1` at the responder. M1 must be exactly 1,216 bytes.
    func readM1(_ m1: [UInt8]) throws {
        precondition(role == .responder)
        guard m1.count == SessionSuite.m1Length else { throw SessionError.handshakeFailed("M1 length") }
        re = Array(m1[0..<32])
        sym.mixHash(re)
        rek = try sym.decryptAndHash(Array(m1[32..<SessionSuite.m1Length]))
        _ = try sym.decryptAndHash([])
        hAfterM1 = sym.h
    }

    /// `<- e, ee, ekem1`: FIPS 203 §7.2's encapsulation-key check first (a failure closes with
    /// no byte), Encaps, `EncryptAndHash(ct)`, `MixKey(ss)`, then the empty payload.
    func writeM2() throws -> [UInt8] {
        precondition(role == .responder)
        guard ec_mlkem768_check_ek(rek, rek.count) == 1 else { throw SessionError.handshakeFailed("encapsulation-key check") }
        let ep = entropy.x25519()
        let epub = Array(ep.publicKey.rawRepresentation)
        sym.mixHash(epub)
        sym.mixKey(try NoiseHandshake.dh(ep, re))
        guard let (ct, ss) = entropy.mlkemEncaps(rek) else { throw SessionError.handshakeFailed("encapsulation-key check") }
        let ctWire = try sym.encryptAndHash(ct)
        sym.mixKey(ss)
        let tag = try sym.encryptAndHash([])
        let m2 = epub + ctWire + tag
        guard m2.count == SessionSuite.m2Length else { throw SessionError.handshakeFailed("M2 length") }
        rek = []
        finished = true
        return m2
    }

    /// The two cipher states after the handshake, as (send, receive) for this role, plus `h`.
    func split() -> (send: NoiseCipher, recv: NoiseCipher, binding: [UInt8]) {
        let (k1, k2) = sym.split()
        switch role {
        case .initiator: return (NoiseCipher(key: k1), NoiseCipher(key: k2), sym.h)
        case .responder: return (NoiseCipher(key: k2), NoiseCipher(key: k1), sym.h)
        }
    }

    #if DEBUG
    /// Test-only: the raw Split() keys (k1 initiator→responder, k2), for the known-answer test.
    func splitKeysForTesting() -> ([UInt8], [UInt8]) { sym.split() }
    #endif
}
