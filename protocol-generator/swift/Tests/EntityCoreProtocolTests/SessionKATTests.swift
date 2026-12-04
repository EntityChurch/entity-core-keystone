// SessionKATTests.swift — the session layer's known-answer test (§4.0 0.8.3.26): replay
// `protocol-generator/shared/test-vectors/session/session-vectors.json` from BOTH roles, byte
// for byte — the offer and prologue, `M1`, `M2`, `h` after `M1`, the binding `h`, the two
// `Split()` keys, the retry-prologue set (`P ‖ 0x01`), and all seven transport messages, each
// sealed through this peer's own write path and opened by its read path.
//
// The seeded ephemerals come from the TEST-ONLY `CSessionKEMSeeds` module (FIPS 203
// KeyGen_internal(d, z) / Encaps_internal(ek, m)) and `SessionEntropy`'s injection point; the
// library and the host link neither.
//
// PLANTS (each must redden this file): drop the empty-payload EncryptAndHash from M1 or M2;
// MixKey(ss) before EncryptAndHash(ct); the nonce in the first four bytes instead of the last
// eight; a non-empty AD on transport messages.

import XCTest
import Foundation
import Crypto
import CSessionKEMSeeds
@testable import EntityCoreProtocol

final class SessionKATTests: XCTestCase {

    static let vectorPath: String = {
        let here = URL(fileURLWithPath: #filePath)
        return here.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("shared/test-vectors/session/session-vectors.json").path
    }()

    struct V {
        let inputs: [String: String]
        let handshake: [String: String]
        let retry: [String: String]
        let transport: [[String: Any]]
    }

    func load() throws -> V {
        let data = try Data(contentsOf: URL(fileURLWithPath: Self.vectorPath))
        let j = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        return V(inputs: try XCTUnwrap(j["inputs"] as? [String: String]),
                 handshake: try XCTUnwrap(j["handshake"] as? [String: String]),
                 retry: try XCTUnwrap(j["retry_k1"] as? [String: String]),
                 transport: try XCTUnwrap(j["transport"] as? [[String: Any]]))
    }

    static func hex(_ s: String) -> [UInt8] {
        var out: [UInt8] = []
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            out.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return out
    }

    /// The seeded entropy for one role: its X25519 private key, and (initiator) the ML-KEM
    /// seed d ‖ z or (responder) the encapsulation randomness m.
    static func seeded(x25519: [UInt8], mlkemSeed: [UInt8]? = nil, encapsM: [UInt8]? = nil) -> SessionEntropy {
        SessionEntropy(
            x25519: { try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: x25519) },
            mlkemKeyGen: {
                let seed = mlkemSeed!
                var ek = [UInt8](repeating: 0, count: 1184)
                ec_test_mlkem768_keygen_seeded(seed, &ek)
                return (ek, seed)
            },
            mlkemEncaps: { ek in
                var ct = [UInt8](repeating: 0, count: 1088)
                var ss = [UInt8](repeating: 0, count: 32)
                guard ec_test_mlkem768_encap_seeded(ek, ek.count, encapsM!, &ct, &ss) == 1 else { return nil }
                return (ct, ss)
            })
    }

    /// Fields matched / asked, across the file (printed by the last test).
    nonisolated(unsafe) static var matched = 0
    nonisolated(unsafe) static var asked = 0

    func field(_ name: String, _ got: [UInt8], _ want: [UInt8], file: StaticString = #filePath, line: UInt = #line) {
        Self.asked += 1
        if got == want { Self.matched += 1 }
        XCTAssertEqual(Hex.encode(got), Hex.encode(want), name, file: file, line: line)
    }

    func testKATOfferAndPrologue() throws {
        let v = try load()
        XCTAssertEqual(v.inputs["suite"], SessionSuite.name)
        XCTAssertEqual(Array(SessionSuite.name.utf8).count, 44, "the protocol name is 44 ASCII bytes")
        let offer = SessionSuite.encodeOffer([SessionSuite.name])
        field("offer", offer, Self.hex(v.inputs["offer"]!))
        field("prologue", SessionSuite.prologue(offer: offer), Self.hex(v.handshake["prologue"]!))
        field("retry prologue (P ‖ 0x01)", SessionSuite.prologue(offer: offer, retry: 0x01), Self.hex(v.retry["prologue"]!))
        let parsed = try XCTUnwrap(SessionSuite.parseOffer(offer))
        XCTAssertEqual(parsed.names, [SessionSuite.name])
        XCTAssertEqual(parsed.consumed, offer.count)
    }

    /// Replay one vector set from both roles.
    func replay(_ set: [String: String], _ inputs: [String: String], what: String) throws {
        let prologue = Self.hex(set["prologue"]!)
        let iEnt = Self.seeded(x25519: Self.hex(inputs["initiator_x25519_private"]!),
                               mlkemSeed: Self.hex(inputs["initiator_mlkem768_seed_d_z"]!))
        let rEnt = Self.seeded(x25519: Self.hex(inputs["responder_x25519_private"]!),
                               encapsM: Self.hex(inputs["responder_encaps_m"]!))
        // Initiator: writes M1, reads the vector's M2.
        let ini = NoiseHandshake(role: .initiator, prologue: prologue, entropy: iEnt)
        let m1 = try ini.writeM1()
        XCTAssertEqual(m1.count, SessionSuite.m1Length)
        field("\(what) initiator M1", m1, Self.hex(set["m1"]!))
        field("\(what) initiator h_after_m1", ini.hAfterM1, Self.hex(set["h_after_m1"]!))
        try ini.readM2(Self.hex(set["m2"]!))
        field("\(what) initiator h", ini.h, Self.hex(set["h"]!))
        let (ik1, ik2) = ini.splitKeysForTesting()
        field("\(what) initiator k1", ik1, Self.hex(set["k1"]!))
        field("\(what) initiator k2", ik2, Self.hex(set["k2"]!))
        // Responder: reads the vector's M1, writes M2.
        let resp = NoiseHandshake(role: .responder, prologue: prologue, entropy: rEnt)
        try resp.readM1(Self.hex(set["m1"]!))
        field("\(what) responder h_after_m1", resp.hAfterM1, Self.hex(set["h_after_m1"]!))
        let m2 = try resp.writeM2()
        XCTAssertEqual(m2.count, SessionSuite.m2Length)
        field("\(what) responder M2", m2, Self.hex(set["m2"]!))
        field("\(what) responder h", resp.h, Self.hex(set["h"]!))
        let (rk1, rk2) = resp.splitKeysForTesting()
        field("\(what) responder k1", rk1, Self.hex(set["k1"]!))
        field("\(what) responder k2", rk2, Self.hex(set["k2"]!))
    }

    func testKATHandshakeBothRoles() throws {
        let v = try load()
        try replay(v.handshake, v.inputs, what: "handshake")
    }

    func testKATRetryPrologueBothRoles() throws {
        let v = try load()
        try replay(v.retry, v.inputs, what: "retry_k1")
    }

    /// The seven transport rows, through the real write path (a session channel's sealed
    /// message, read off the raw socket) and opened by the other end's cipher.
    func testKATTransportRows() async throws {
        let v = try load()
        let k1 = Self.hex(v.handshake["k1"]!), k2 = Self.hex(v.handshake["k2"]!)
        let h = Self.hex(v.handshake["h"]!)
        let (a, b) = socketPair()
        defer { a.close(); b.close() }
        // The initiator's channel writes i2r under k1; the responder's writes r2i under k2.
        let iChan = SessionChannel(socket: a, send: NoiseCipher(key: k1), recv: NoiseCipher(key: k2), binding: h, budget: ByteBudget(armed: false))
        let rChan = SessionChannel(socket: b, send: NoiseCipher(key: k2), recv: NoiseCipher(key: k1), binding: h, budget: ByteBudget(armed: false))
        var iOpen = NoiseCipher(key: k1), rOpen = NoiseCipher(key: k2)
        for (n, row) in v.transport.enumerated() {
            let dir = row["dir"] as! String
            let type = UInt8(row["type"] as! Int)
            let body = Self.hex(row["body"] as! String)
            let want = Self.hex(row["t"] as! String)
            let (w, r) = dir == "i2r" ? (iChan, b) : (rChan, a)
            XCTAssertTrue(w.writeMessageForTesting(type: type, body: body))
            let (got, _) = r.readExact(want.count)
            field("transport[\(n)] \(dir) sealed", got ?? [], want)
            // Open it as the receiver does: len16, then type ‖ body under the per-direction nonce.
            let ct = Array(want.dropFirst(2))
            XCTAssertEqual((Int(want[0]) << 8) | Int(want[1]), ct.count, "transport[\(n)] len16")
            let pt = dir == "i2r" ? try iOpen.decrypt(ad: [], ct) : try rOpen.decrypt(ad: [], ct)
            field("transport[\(n)] \(dir) opened", pt, [type] + body)
        }
    }

    // Runs last (alphabetical): the tally across the file.
    func testZZKATTally() throws {
        print("SESSION-KAT | \(Self.matched)/\(Self.asked) fields matched")
    }
}
