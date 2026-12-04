// HelloTimestampTests.swift — R-v of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23: `hello.timestamp`
// is REQUIRED and its value is never refused (§4.6, §4.7 step 4, 0.8.3.22). §3.8
// declares `timestamp` primitive/uint without `optional: true`, and step 4 owes every
// such field at every §2.11 level: absent or not an unsigned integer → 400
// invalid_request, after step 3's state refusal and before step 5's protocols. 0, a
// far-future value and any skew are admitted. No oracle has 0.8.3.22; this file is the
// gate. Mirrors go's hello_timestamp_test.go. Driven through `Peer.dispatch` on one
// connection id (ConnectOrderTests' fixture shape), plus a real loopback handshake.
//
// PLANTS (each must redden a named test):
//   V1 make timestamp optional (absent → 200)          → testRvTimestampAbsentIsStructure
//   V2 refuse a timestamp of 0 or skewed               → testRvTimestampValueIsNeverRefused
//   V3 check it after protocols (step 5)               → testRvTimestampIsStepFour

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class HelloTimestampTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0xA1), count: 32))

    /// One connection id on one peer; `issued` is the live nonce from the test's side.
    final class Fixture {
        let peer: Peer
        let me: Identity
        let connID = 12
        var issued: [UInt8] = []
        init(peer: Peer, me: Identity) { self.peer = peer; self.me = me }
    }

    /// ConnectOrderTests' helpers, carried rather than shared (an XCTestCase is not a
    /// fixture library).
    struct Helpers {
        func fixture(_ me: Identity) async throws -> Fixture {
            Fixture(peer: try await Peer(seed: Array(repeating: 0xA0, count: 32)), me: me)
        }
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
            // A `set` key the default hello does not carry (compression, encryption) is ADDED.
            for (k, v) in set.sorted(by: { $0.key < $1.key }) where !fields.contains(where: { $0.0 == k }) {
                fields.append((k, v))
            }
            return try Model.make(type: "system/protocol/connect/hello", fields: fields)
        }
        func run(_ f: Fixture, _ op: String, _ params: BuiltEntity, included: [BuiltEntity] = []) async throws -> (UInt64?, String?) {
            let exec = try Wire.buildExecute(requestID: "rv", uri: "system/protocol/connect", operation: op, params: params)
            let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: included))
            let r = await f.peer.dispatch(env, connID: f.connID, outbound: nil).response
            let st = r.entity.data.uintAt("status")
            if st == 200, let n = r.entity.data.mapValue("result")?.mapValue("data")?.bytesAt("nonce") { f.issued = n }
            return (st, st == 200 ? nil : r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
        }
        func want(_ what: String, _ got: (UInt64?, String?), _ status: UInt64, _ code: String,
                  file: StaticString = #filePath, line: UInt = #line) {
            XCTAssertEqual(got.0, status, "\(what): got \(got.0.map(String.init) ?? "nil") \(got.1 ?? "")", file: file, line: line)
            XCTAssertEqual(got.1, code, what, file: file, line: line)
        }
        func hello(_ f: Fixture) async throws {
            let r = try await run(f, "hello", try helloWith(f))
            guard r.0 == 200 else { return XCTFail("antecedent hello refused: \(r)") }
        }
        func establish(_ f: Fixture) async throws {
            try await hello(f)
            let auth = try Model.make(type: "system/protocol/connect/authenticate", fields: [
                ("peer_id", .text(f.me.peerID)), ("public_key", .bytes(f.me.publicKey)),
                ("key_type", .text("ed25519")), ("nonce", .bytes(f.issued)),
            ])
            let r = try await run(f, "authenticate", auth, included: [try f.me.signatureEntity(target: auth.hash), f.me.peerEntity])
            guard r.0 == 200 else { return XCTFail("antecedent authenticate refused: \(r)") }
        }
    }

    let co = Helpers()

    func fixture() async throws -> Fixture { try await co.fixture(me) }

    func testRvTimestampAbsentIsStructure() async throws {
        let f = try await fixture()
        co.want("hello with no timestamp", try await co.run(f, "hello", try co.helloWith(f, drop: ["timestamp"])),
                400, "invalid_request")
    }

    func testRvTimestampWrongTypeIsStructure() async throws {
        let rows: [(String, CBORValue)] = [
            ("text \"1\"", .text("1")), ("negative int", .nint(0)), ("float 1.5", .float(1.5)),
            ("null", .null), ("bytes", .bytes([1])),
        ]
        for (what, v) in rows {
            let f = try await fixture()
            co.want("hello timestamp \(what)", try await co.run(f, "hello", try co.helloWith(f, set: ["timestamp": v])),
                    400, "invalid_request")
        }
    }

    // PLANT V2: the value is never a refusal reason.
    func testRvTimestampValueIsNeverRefused() async throws {
        let now = nowMillis()
        let year: UInt64 = 365 * 24 * 3600 * 1000
        let rows: [(String, UInt64)] = [
            ("0", 0), ("2^63", 1 << 63), ("2^64-1", UInt64.max),
            ("a year ago", now - year), ("a year ahead", now + year),
        ]
        for (what, v) in rows {
            let f = try await fixture()
            let r = try await co.run(f, "hello", try co.helloWith(f, set: ["timestamp": .uint(v)]))
            XCTAssertEqual(r.0, 200, "hello timestamp \(what): \(r.1 ?? "")")
        }
    }

    // Step 4 is both members: no timestamp AND empty protocols is one 400 invalid_request;
    // and no timestamp with a NON-intersecting protocols set answers step 4, not step 5's
    // incompatible_protocol. PLANT V3.
    func testRvTimestampIsStepFour() async throws {
        let f = try await fixture()
        co.want("no timestamp AND empty protocols",
                try await co.run(f, "hello", try co.helloWith(f, set: ["protocols": .array([])], drop: ["timestamp"])),
                400, "invalid_request")
        let g = try await fixture()
        co.want("no timestamp AND non-intersecting protocols",
                try await co.run(g, "hello", try co.helloWith(g, set: ["protocols": .array([.text("entity-core/9.9")])],
                                                              drop: ["timestamp"])),
                400, "invalid_request")
    }

    // State before structure: a second hello with no timestamp on an ESTABLISHED
    // connection is 409, its parameters not evaluated.
    func testRvStateBeforeTimestamp() async throws {
        let f = try await fixture()
        try await co.establish(f)
        co.want("second hello, no timestamp, established",
                try await co.run(f, "hello", try co.helloWith(f, drop: ["timestamp"])), 409, "connection_already_established")
    }

    // Every other §3.8-declared optional list is typed too (0.8.3.22: §3.8's declarations
    // define membership).
    func testRvOptionalListsAreTyped() async throws {
        for k in ["compression", "encryption", "hash_formats", "key_types"] {
            let f = try await fixture()
            co.want("hello \(k) not a text array",
                    try await co.run(f, "hello", try co.helloWith(f, set: [k: .text("x")])), 400, "invalid_request")
        }
        // ...and present as text arrays they are admitted (compression/encryption are
        // added to the hello, which `helloWith` does not carry by default).
        let f = try await fixture()
        var fields: [(String, CBORValue)] = [
            ("peer_id", .text(f.me.peerID)), ("nonce", .bytes([UInt8](repeating: 3, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])), ("timestamp", .uint(1)),
        ]
        fields.append(("compression", .array([.text("none")])))
        fields.append(("encryption", .array([])))
        let r = try await co.run(f, "hello", try Model.make(type: "system/protocol/connect/hello", fields: fields))
        XCTAssertEqual(r.0, 200, "typed compression/encryption lists refused: \(r.1 ?? "")")
    }

    // Our hello carries it both ways: the response leg, and the dialer's outbound hello (a
    // loopback handshake against this peer, which now refuses a hello without one).
    func testRvOwnHelloCarriesTimestamp() async throws {
        let p = try await Peer(seed: Array(repeating: 0xB0, count: 32))
        let f = try await fixture()
        let exec = try Wire.buildExecute(requestID: "rv", uri: "system/protocol/connect", operation: "hello",
                                         params: try co.helloWith(f))
        let r = await p.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec)), connID: 3, outbound: nil)
        XCTAssertNotNil(r.response.entity.data.mapValue("result")?.mapValue("data")?.uintAt("timestamp"),
                        "the hello response carries no unsigned timestamp")
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let me = try Identity(seed: Array(repeating: 0xB1, count: 32))
        do {
            let c = try await bounded(10, "loopback handshake") { try await PeerClient.connect(to: port, identity: me) }
            await c.close()
        } catch {
            XCTFail("our own outbound hello was refused: \(error)")
        }
        await server.stop()
    }

    // Half-open `ping` (0.8.3.22): 409 only from a responder that implements ping. This one
    // does not, so it is 501 unsupported_operation — step 2 precedes step 3. Verified, not
    // changed.
    func testRvHalfOpenPingIs501() async throws {
        let f = try await fixture()
        try await co.hello(f)
        co.want("ping on a half-open connection", try await co.run(f, "ping", try co.helloWith(f)), 501, "unsupported_operation")
    }
}
