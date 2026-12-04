// InitiatorHelloTests.swift — Q-4 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md
// (post-0.8.3.23 proposal P-4, draft rev 1): the initiator checks the RESPONSE `hello`.
// A response hello failing §3.8's declarations — `timestamp` absent is the driven case — is
// a failed handshake: the initiator closes, sends no coded frame, and surfaces the failure
// to the caller of the dial.
//
// This peer's initiator is `PeerClient` (the library's dial path; `Smoke` drives it, the
// host binary has no other dial — `dispatch-outbound` originates over the INBOUND
// connection and runs no handshake). Driven against a loopback RESPONDER played raw by the
// test: it reads the hello, answers with a crafted hello response, then reads again — the
// next thing on the wire must be the close (no authenticate, no coded frame).
//
// PLANTS (each must redden a named row):
//   I1 no check → testQ4ResponseHelloWithoutTimestampFailsTheDial (the omit row succeeds)

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class InitiatorHelloTests: XCTestCase {

    let responderID = try! Identity(seed: Array(repeating: UInt8(0x4A), count: 32))
    let me = try! Identity(seed: Array(repeating: UInt8(0x4B), count: 32))

    /// What the raw responder saw after it answered the hello.
    enum After: Equatable { case closed, frame(String), timeout }

    /// One loopback responder: answer the hello with `data` (and status 200), then report
    /// what the initiator sent next. Returns (dial outcome, what followed).
    func dialAgainst(_ data: [(String, CBORValue)], answerAuthenticate: Bool = false) async throws -> (Result<Void, Error>, After) {
        let listener = try Listener(port: 0)
        let port = listener.port
        let responder = Task.detached { () -> After in
            guard let s = await onBlockingThread({ listener.accept() }) else { return .timeout }
            defer { s.close() }
            guard case let .frame(hb) = await onBlockingThread({ s.readFrame() }),
                  let hello = try? Wire.decodeEnvelope(hb) else { return .timeout }
            let reqID = hello.root.data.textAt("request_id") ?? ""
            guard let result = try? Model.make(type: "system/protocol/connect/hello", fields: data),
                  let resp = try? Wire.buildResponse(requestID: reqID, status: 200, result: result),
                  let bytes = try? Wire.encodeEnvelope(root: resp) else { return .timeout }
            _ = await onBlockingThread { s.writeFrame(bytes) }
            let next = await onBlockingThread { s.readFrame() }
            switch next {
            case .closed, .refused: return .closed
            case let .frame(f):
                let op = (try? Wire.decodeEnvelope(f))?.root.data.textAt("operation") ?? "?"
                return .frame(op)
            }
        }
        let id = me
        let dial: Result<Void, Error>
        do {
            let c = try await bounded(10, "dial") { try await PeerClient.connect(to: port, identity: id) }
            dial = .success(())
            await c.close()
        } catch {
            dial = .failure(error)
        }
        let after = try await bounded(10, "responder") { await responder.value }
        listener.close()
        return (dial, after)
    }

    func helloData(timestamp: CBORValue?) -> [(String, CBORValue)] {
        var f: [(String, CBORValue)] = [
            ("peer_id", .text(responderID.peerID)),
            ("nonce", .bytes([UInt8](repeating: 0x11, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])),
        ]
        if let timestamp { f.append(("timestamp", timestamp)) }
        return f
    }

    // PLANT I1. The driven case: `timestamp` absent → the dial fails, the connection closes,
    // and nothing (no authenticate, no coded frame) is sent.
    func testQ4ResponseHelloWithoutTimestampFailsTheDial() async throws {
        let (dial, after) = try await dialAgainst(helloData(timestamp: nil))
        switch dial {
        case .success: XCTFail("the dial SUCCEEDED against a response hello with no timestamp")
        case let .failure(e):
            XCTAssertEqual(e as? HandshakeError, .helloResponseRejected("timestamp absent or not a uint"), "\(e)")
        }
        XCTAssertEqual(after, .closed, "after a failed response hello the initiator must close and send nothing")
        // A wrong-typed timestamp is the same declaration failing.
        let (d2, a2) = try await dialAgainst(helloData(timestamp: .text("1700000000000")))
        if case .success = d2 { XCTFail("the dial SUCCEEDED against a text timestamp") }
        XCTAssertEqual(a2, .closed)
    }

    // Control: the same responder WITH `timestamp` → the initiator proceeds to authenticate
    // (the next frame it sends is `authenticate`). The raw responder then closes, so the dial
    // itself fails later — what this row asserts is that the hello leg was ACCEPTED.
    func testQ4ResponseHelloWithTimestampIsAccepted() async throws {
        let (_, after) = try await dialAgainst(helloData(timestamp: .uint(0)))
        XCTAssertEqual(after, .frame("authenticate"), "a conformant response hello was not accepted")
    }

    // Control over a real responder: a full handshake against this peer's own Server
    // succeeds (its response hello carries timestamp).
    func testQ4RealResponderHandshakeSucceeds() async throws {
        let p = try await Peer(seed: Array(repeating: 0x4A, count: 32))
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let id = me
        let c = try await bounded(10, "dial") { try await PeerClient.connect(to: port, identity: id) }
        XCTAssertNotNil(c.capabilityHash)
        await c.close()
        await server.stop()
    }

    // The predicate itself, row by row.
    func testQ4HelloResponseDefectRows() throws {
        func result(_ d: [(String, CBORValue)]) throws -> CBORValue {
            let b = try Model.make(type: "system/protocol/connect/hello", fields: d)
            return .textMap([("type", .text(b.type)), ("data", b.data)])
        }
        XCTAssertNil(PeerClient.helloResponseDefect(try result(helloData(timestamp: .uint(1)))))
        XCTAssertNotNil(PeerClient.helloResponseDefect(try result(helloData(timestamp: nil))))
        XCTAssertNotNil(PeerClient.helloResponseDefect(try result(helloData(timestamp: .uint(1)).filter { $0.0 != "nonce" })))
        XCTAssertNotNil(PeerClient.helloResponseDefect(try result(helloData(timestamp: .uint(1)).filter { $0.0 != "protocols" })))
        XCTAssertNotNil(PeerClient.helloResponseDefect(try result(helloData(timestamp: .uint(1)) + [("compression", .text("x"))])))
    }
}
