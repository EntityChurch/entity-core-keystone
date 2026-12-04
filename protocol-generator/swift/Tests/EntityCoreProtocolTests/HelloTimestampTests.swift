// HelloTimestampTests.swift — the declarations' `timestamp` is REQUIRED and its value is
// never refused (§3.8, §4.6 Hardening, §4.7 step 4). At 0.8.3.26 the two declarations are the
// responder's `hello` — the root of its first frame, which also declares `skew_ms` (§5.5) —
// and the initiator's `authenticate`. Absent or not an unsigned integer → 400
// invalid_request at step 4, after step 3's state refusal and before step 5's protocols; any
// value is admitted.
//
// REWRITTEN for 0.8.3.26. There is no `hello` request any more, and no half-open state:
// DELETED with them — testRvOptionalListsAreTyped (the `compression` / `encryption` fields are
// gone; the remaining lists' typing is ConnectOrderTests.testAuthenticateStructure) and
// testRvHalfOpenPingIs501 (ConnectOrderTests.testUnknownOpIs501AfterEstablishment). The
// absent / wrong-type / never-refused rows are asked of `authenticate` here.
//
// PLANTS (each must redden a named test):
//   V1 make timestamp optional (absent → 200)          → testRvTimestampAbsentIsStructure
//   V2 refuse a timestamp of 0 or skewed               → testRvTimestampValueIsNeverRefused
//   V3 check it after protocols (step 5)               → testRvTimestampIsStepFour
//   V4 drop timestamp or skew_ms from our own hello    → testRvOwnHelloCarriesTimestamp

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class HelloTimestampTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0xA1), count: 32))

    func session() async throws -> (Peer, [UInt8]) {
        let p = try await Peer(seed: Array(repeating: 0xA0, count: 32))
        let h = [UInt8](repeating: 0x12, count: 32)
        await p.openSession(12, binding: h, role: .responder)
        return (p, h)
    }

    func auth(set: [(String, CBORValue)] = [], drop: Set<String> = [], on s: (Peer, [UInt8])? = nil) async throws -> (UInt64?, String?) {
        var sess = s
        if sess == nil { sess = try await session() }
        let (p, h) = sess!
        let params = try authenticateParams(me, extra: set, drop: drop)
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(me, binding: h, requestID: "rv", params: params))
        let d = await p.dispatch(env, connID: 12, outbound: nil).response.entity.data
        let st = d.uintAt("status")
        return (st, st == 200 ? nil : d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func want(_ what: String, _ got: (UInt64?, String?), _ status: UInt64, _ code: String?,
              file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(got.0, status, "\(what): got \(got.0.map(String.init) ?? "nil") \(got.1 ?? "")", file: file, line: line)
        XCTAssertEqual(got.1, code, what, file: file, line: line)
    }

    func testRvTimestampAbsentIsStructure() async throws {
        want("authenticate with no timestamp", try await auth(drop: ["timestamp"]), 400, "invalid_request")
    }

    func testRvTimestampWrongTypeIsStructure() async throws {
        let rows: [(String, CBORValue)] = [
            ("text \"1\"", .text("1")), ("negative int", .nint(0)), ("float 1.5", .float(1.5)),
            ("null", .null), ("bytes", .bytes([1])),
        ]
        for (what, v) in rows {
            want("authenticate timestamp \(what)", try await auth(set: [("timestamp", v)]), 400, "invalid_request")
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
            let r = try await auth(set: [("timestamp", .uint(v))])
            XCTAssertEqual(r.0, 200, "authenticate timestamp \(what): \(r.1 ?? "")")
        }
    }

    // Step 4 is both members: no timestamp AND empty protocols is one 400 invalid_request; no
    // timestamp with a NON-intersecting protocols set answers step 4, not step 5. PLANT V3.
    func testRvTimestampIsStepFour() async throws {
        want("no timestamp AND empty protocols",
             try await auth(set: [("protocols", .array([]))], drop: ["timestamp"]), 400, "invalid_request")
        want("no timestamp AND non-intersecting protocols",
             try await auth(set: [("protocols", .array([.text("entity-core/9.9")]))], drop: ["timestamp"]),
             400, "invalid_request")
    }

    // State before structure: a second authenticate with no timestamp on an ESTABLISHED
    // session is 409, its parameters not evaluated.
    func testRvStateBeforeTimestamp() async throws {
        let s = try await session()
        want("authenticate (antecedent)", try await auth(on: s), 200, nil)
        want("second authenticate, no timestamp", try await auth(drop: ["timestamp"], on: s), 409, "connection_already_established")
    }

    // PLANT V4. Our own declarations carry it both ways: the first frame's hello (with
    // `skew_ms`, §5.5) and the dialer's `authenticate` (a loopback session against this
    // peer, which refuses an authenticate without one).
    func testRvOwnHelloCarriesTimestamp() async throws {
        let p = try await Peer(seed: Array(repeating: 0xB0, count: 32))
        let frame = try await p.responderFirstFrame(binding: [UInt8](repeating: 1, count: 32))
        let hello = try Wire.decodeEnvelope(frame).root
        XCTAssertEqual(hello.type, "system/protocol/connect/hello")
        XCTAssertNotNil(hello.data.uintAt("timestamp"), "our hello carries no unsigned timestamp")
        XCTAssertEqual(hello.data.uintAt("skew_ms"), Capability.SKEW_S_MS, "our hello does not declare skew_ms")
        for gone in ["nonce", "compression", "encryption"] {
            XCTAssertNil(hello.data.mapValue(gone), "our hello still carries \(gone)")
        }
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let me = try Identity(seed: Array(repeating: 0xB1, count: 32))
        do {
            let c = try await bounded(10, "loopback session") { try await PeerClient.connect(to: port, expecting: await p.localPeerID, identity: me) }
            await c.close()
        } catch {
            XCTFail("our own authenticate was refused: \(error)")
        }
        await server.stop()
    }
}
