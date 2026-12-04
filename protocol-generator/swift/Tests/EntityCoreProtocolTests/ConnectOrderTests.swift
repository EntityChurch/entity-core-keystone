// ConnectOrderTests.swift — R-f′ of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19: §4.7's total
// refusal order (0.8.3.5, total at 0.8.3.14) and §4.6 Hardening's nonce consumption.
// One single-failure input per step, one double failure per adjacent pair (the FIRST
// step answers), and the consumed-nonce sequence. Driven through `Peer.dispatch` on one
// connection id, so the dispatcher's routing of connect ops in every state is in scope.
// The candidate oracle asks only the two unknown-operation rows; the rest is here.
// Mirrors go's connect_order_test.go, scenario for scenario.
//
// PLANTS (each must redden a named test):
//   F1 unknown connect op back to 400 invalid_request   → testUnknownOpIs501InEveryState
//   F2 hello: structure before state                    → testStateBeforeStructure
//   F3 hello: hash_formats before protocols (swap 5/6)  → testProtocolsBeforeHashFormats
//   F4 hello: key types before hash_formats (swap 6/7)  → testHashFormatsBeforeKeyTypes
//   F4b hello: ONLY the peer_id key-type arm of step 7 ahead of hash_formats
//                                                       → testHashFormatsBeforeKeyTypes (2nd input)
//   F5 hello: protocols before structure (swap 4/5)     → testStructureBeforeProtocols
//   F6 a refused authenticate leaves the nonce live     → testRefusedAuthenticateConsumesTheNonce
//   F7 authenticate: structure before state             → testAuthenticateStateBeforeEverything
//
// R-m (0.8.3.16) rows are at the end — a peer_id's code is its key_type AND its hash_type:
//   M1 accept any hash_type that parses                 → testRmUnallocatedHashType{AtHello,AtAuthenticate}
//   M2 refuse the hash_type at authenticate step 0      → testRmAuthenticateHashTypeAfterSignature
//   M3 drop the digest-length check                     → testRmWrongDigestLengthIsStructure
//      (now step 7 unsupported_key_type — post-0.8.3.24 rev 1 X-6; see AddressFloorTests X6p)

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class ConnectOrderTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0xA1), count: 32))
    static let unallocatedKeyPeer = PeerID(keyType: 0x7F, hashType: 0x00, digest: [UInt8](repeating: 0, count: 32)).format()

    final class Fixture {
        let peer: Peer
        let me: Identity
        let connID = 11
        /// The nonce the last successful hello issued (the "live" nonce from the test's side).
        var issued: [UInt8] = []
        init(peer: Peer, me: Identity) { self.peer = peer; self.me = me }
    }

    func fixture() async throws -> Fixture {
        Fixture(peer: try await Peer(seed: Array(repeating: 0xA0, count: 32)), me: me)
    }

    /// A valid hello with `set` overriding fields and `drop` removing them.
    func helloWith(_ f: Fixture, set: [String: CBORValue] = [:], drop: [String] = []) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("peer_id", .text(f.me.peerID)),
            ("nonce", .bytes([UInt8](repeating: 3, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("timestamp", .uint(1)),
            ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])),
        ]
        fields = fields.map { (k, v) in (k, set[k] ?? v) }.filter { !drop.contains($0.0) }
        return try Model.make(type: "system/protocol/connect/hello", fields: fields)
    }

    /// A valid authenticate against the live nonce, signed or not, same override/drop shape.
    func authWith(_ f: Fixture, sign: Bool, set: [String: CBORValue] = [:], drop: [String] = []) throws -> (BuiltEntity, [BuiltEntity]) {
        var fields: [(String, CBORValue)] = [
            ("peer_id", .text(f.me.peerID)),
            ("public_key", .bytes(f.me.publicKey)),
            ("key_type", .text("ed25519")),
            ("nonce", .bytes(f.issued)),
        ]
        fields = fields.map { (k, v) in (k, set[k] ?? v) }.filter { !drop.contains($0.0) }
        let auth = try Model.make(type: "system/protocol/connect/authenticate", fields: fields)
        var inc: [BuiltEntity] = []
        if sign { inc.append(try f.me.signatureEntity(target: auth.hash)) }
        inc.append(f.me.peerEntity)
        return (auth, inc)
    }

    /// Dispatch one connect EXECUTE; `op == nil` omits the operation field entirely.
    func run(_ f: Fixture, _ op: CBORValue?, _ params: BuiltEntity, included: [BuiltEntity] = []) async throws -> (UInt64?, String?) {
        var fields: [(String, CBORValue)] = [("request_id", .text("rf")), ("uri", .text("system/protocol/connect"))]
        if let op { fields.append(("operation", op)) }
        fields.append(("params", try Wire.decodedValue(params.bytes)))
        let exec = try Model.make(type: Wire.executeType, fields: fields)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: included))
        let r = await f.peer.dispatch(env, connID: f.connID, outbound: nil).response
        let st = r.entity.data.uintAt("status")
        if st == 200, let n = r.entity.data.mapValue("result")?.mapValue("data")?.bytesAt("nonce") { f.issued = n }
        return (st, st == 200 ? nil : r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func run(_ f: Fixture, _ op: String, _ params: BuiltEntity, included: [BuiltEntity] = []) async throws -> (UInt64?, String?) {
        try await run(f, .text(op), params, included: included)
    }

    func want(_ what: String, _ got: (UInt64?, String?), _ status: UInt64, _ code: String,
              file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(got.0, status, "\(what): got \(got.0.map(String.init) ?? "nil") \(got.1 ?? "")", file: file, line: line)
        XCTAssertEqual(got.1, code, "\(what)", file: file, line: line)
    }

    func hello(_ f: Fixture) async throws {
        let r = try await run(f, "hello", try helloWith(f))
        guard r.0 == 200 else { return XCTFail("antecedent hello refused: \(r)") }
    }

    func establish(_ f: Fixture) async throws {
        try await hello(f)
        let (a, inc) = try authWith(f, sign: true)
        let r = try await run(f, "authenticate", a, included: inc)
        guard r.0 == 200 else { return XCTFail("antecedent authenticate refused: \(r)") }
    }

    // Step 2, in every state, including a ping (no keepalive here; NETWORK 1.14).
    func testUnknownOpIs501InEveryState() async throws {
        let f = try await fixture()
        want("unknown op, fresh", try await run(f, "frobnicate", try helloWith(f)), 501, "unsupported_operation")
        try await hello(f)
        want("ping, half-open", try await run(f, "ping", try helloWith(f)), 501, "unsupported_operation")
        let g = try await fixture()
        try await establish(g)
        want("unknown op, established", try await run(g, "frobnicate", try helloWith(g)), 501, "unsupported_operation")
    }

    // Step 4 for an absent (or non-text) operation name — not step 2.
    func testAbsentOperationIsStructure() async throws {
        let f = try await fixture()
        want("absent operation", try await run(f, nil, try helloWith(f)), 400, "invalid_request")
        want("non-text operation", try await run(f, .uint(7), try helloWith(f)), 400, "invalid_request")
    }

    // Step 3: both 409s, and parameters are not evaluated (3+4).
    func testStateBeforeStructure() async throws {
        let f = try await fixture()
        try await hello(f)
        want("second hello on half-open, protocols absent",
             try await run(f, "hello", try helloWith(f, drop: ["protocols"])), 409, "connection_sequence_error")
        let g = try await fixture()
        try await establish(g)
        want("second hello on established, protocols absent",
             try await run(g, "hello", try helloWith(g, drop: ["protocols"])), 409, "connection_already_established")
    }

    // Step 4 single failures.
    func testHelloStructure() async throws {
        let cases: [(String, [String: CBORValue], [String])] = [
            ("protocols absent", [:], ["protocols"]),
            ("protocols empty", ["protocols": .array([])], []),
            ("protocols not array", ["protocols": .text("entity-core/1.0")], []),
            ("peer_id absent", [:], ["peer_id"]),
            ("nonce absent", [:], ["nonce"]),
            ("peer_id undecodable", ["peer_id": .text("0OIl")], []),
        ]
        for (name, set, drop) in cases {
            let f = try await fixture()
            want(name, try await run(f, "hello", try helloWith(f, set: set, drop: drop)), 400, "invalid_request")
        }
    }

    // A peer_id that DECODES and names an unallocated key type is step 7, not 4.
    func testUnallocatedKeyTypeIsNotStructure() async throws {
        let f = try await fixture()
        want("peer_id with unallocated key type",
             try await run(f, "hello", try helloWith(f, set: ["peer_id": .text(Self.unallocatedKeyPeer)])),
             400, "unsupported_key_type")
    }

    // Steps 5, 6, 7 single failures.
    func testNegotiationSingles() async throws {
        var f = try await fixture()
        want("protocols disjoint",
             try await run(f, "hello", try helloWith(f, set: ["protocols": .array([.text("entity-core/9")])])),
             400, "incompatible_protocol")
        f = try await fixture()
        want("hash_formats disjoint",
             try await run(f, "hello", try helloWith(f, set: ["hash_formats": .array([.text("x")])])),
             400, "incompatible_hash_format")
        f = try await fixture()
        want("key_types excludes ours",
             try await run(f, "hello", try helloWith(f, set: ["key_types": .array([.text("x")])])),
             400, "unsupported_key_type")
    }

    // 4+5.
    func testStructureBeforeProtocols() async throws {
        let f = try await fixture()
        want("peer_id absent AND protocols disjoint",
             try await run(f, "hello", try helloWith(f, set: ["protocols": .array([.text("entity-core/9")])], drop: ["peer_id"])),
             400, "invalid_request")
    }

    // 5+6.
    func testProtocolsBeforeHashFormats() async throws {
        let f = try await fixture()
        want("protocols AND hash_formats disjoint",
             try await run(f, "hello", try helloWith(f, set: [
                "protocols": .array([.text("entity-core/9")]), "hash_formats": .array([.text("x")])])),
             400, "incompatible_protocol")
    }

    // 6+7. Step 7 has TWO arms — the key_types accept-set AND the key type the hello's
    // peer_id encodes — and the double drives BOTH: a plant moving only the peer_id arm
    // ahead of hash_formats (F4b) survives an input that fails only the accept-set.
    func testHashFormatsBeforeKeyTypes() async throws {
        let f = try await fixture()
        want("hash_formats disjoint AND key_types excludes ours",
             try await run(f, "hello", try helloWith(f, set: [
                "hash_formats": .array([.text("x")]), "key_types": .array([.text("x")])])),
             400, "incompatible_hash_format")
        let g = try await fixture()
        want("hash_formats disjoint AND peer_id names an unallocated key type",
             try await run(g, "hello", try helloWith(g, set: [
                "hash_formats": .array([.text("x")]), "peer_id": .text(Self.unallocatedKeyPeer)])),
             400, "incompatible_hash_format")
    }

    // authenticate: state precedes step 4 and §4.6 step 0.
    func testAuthenticateStateBeforeEverything() async throws {
        let f = try await fixture()
        let (a, inc) = try authWith(f, sign: true, set: ["key_type": .text("x")], drop: ["public_key"])
        want("pre-hello authenticate, malformed and unsupported key type",
             try await run(f, "authenticate", a, included: inc), 401, "invalid_nonce")
    }

    // authenticate step 4: an absent field AND a bad (absent) signature is 400, not 401.
    func testAuthenticateStructure() async throws {
        for field in ["nonce", "peer_id", "public_key", "key_type"] {
            let f = try await fixture()
            try await hello(f)
            let (a, inc) = try authWith(f, sign: false, drop: [field])
            want("authenticate \(field) absent, unsigned", try await run(f, "authenticate", a, included: inc), 400, "invalid_request")
        }
    }

    // §4.6 Hardening (0.8.3.14): a refused authenticate consumes the nonce. Refused at
    // step 2, then the right nonce is invalid_nonce, then a hello is out of order.
    func testRefusedAuthenticateConsumesTheNonce() async throws {
        let f = try await fixture()
        try await hello(f)
        let (a, inc) = try authWith(f, sign: false)
        want("unsigned authenticate", try await run(f, "authenticate", a, included: inc), 401, "authentication_failed")
        let (a2, inc2) = try authWith(f, sign: true)   // f.issued is unchanged: the same nonce
        want("second authenticate, correct nonce", try await run(f, "authenticate", a2, included: inc2), 401, "invalid_nonce")
        want("hello after the nonce was consumed", try await run(f, "hello", try helloWith(f)), 409, "connection_sequence_error")
    }

    // MARK: - R-m (0.8.3.16): a peer_id's hash_type is an address code

    /// This fixture's own key, spelled with hash_type `h` and the raw key as digest.
    func hashTypeForm(_ f: Fixture, _ h: UInt64) -> String {
        PeerID(keyType: 0x01, hashType: h, digest: f.me.publicKey).format()
    }

    // hello: an unallocated hash_type decodes (32 bytes is not a length it declares) and
    // is refused at step 7. PLANT M1: accept any hash_type that parses.
    func testRmUnallocatedHashTypeAtHello() async throws {
        let f = try await fixture()
        want("hello peer_id hash_type 0x7f",
             try await run(f, "hello", try helloWith(f, set: ["peer_id": .text(hashTypeForm(f, 0x7F))])),
             400, "unsupported_key_type")
    }

    // authenticate, SIGNED: refused at §4.6 step 3's place. PLANT M1 (it then reaches
    // the binding and answers 401 identity_mismatch).
    func testRmUnallocatedHashTypeAtAuthenticate() async throws {
        let f = try await fixture()
        try await hello(f)
        let (a, inc) = try authWith(f, sign: true, set: ["peer_id": .text(hashTypeForm(f, 0x7F))])
        want("signed authenticate, peer_id hash_type 0x7f", try await run(f, "authenticate", a, included: inc),
             400, "unsupported_key_type")
    }

    // The hash_type fact sits AFTER the signature: an UNSIGNED authenticate carrying it
    // is refused at step 2. PLANT M2: refuse the hash_type at §4.6 step 0.
    func testRmAuthenticateHashTypeAfterSignature() async throws {
        let f = try await fixture()
        try await hello(f)
        let (a, inc) = try authWith(f, sign: false, set: ["peer_id": .text(hashTypeForm(f, 0x7F))])
        want("unsigned authenticate, peer_id hash_type 0x7f", try await run(f, "authenticate", a, included: inc),
             401, "authentication_failed")
    }

    // A digest of the wrong length DECODES (§7.4) and is a form §1.5 does not admit: step 7,
    // 400 unsupported_key_type (post-0.8.3.24 proposal rev 1, X-6 — this row asserted step 4's
    // invalid_request, §1.2's Status reading, until then; the name is kept for history).
    // PLANT M3: drop the digest-length check from in_declared_form (the hello is then accepted, 200).
    func testRmWrongDigestLengthIsStructure() async throws {
        let f = try await fixture()
        let short = PeerID(keyType: 0x01, hashType: 0x00, digest: [UInt8](repeating: 0x11, count: 31)).format()
        want("hello peer_id with a 31-byte identity digest",
             try await run(f, "hello", try helloWith(f, set: ["peer_id": .text(short)])), 400, "unsupported_key_type")
    }
}
