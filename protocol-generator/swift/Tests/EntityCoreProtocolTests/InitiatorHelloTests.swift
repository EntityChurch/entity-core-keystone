// InitiatorHelloTests.swift — the INITIATOR authenticates the responder before it identifies
// itself (§4.7 0.8.3.26). On the responder's first frame it checks, in order: the root is a
// `hello`; the proof's `peer_id` is the peer it dialed; `peer_id_of` the included
// `system/peer` equals it; its `key_type` is one the initiator can verify; the proof's `role`
// is "responder" and `binding` the initiator's own `h`; the signature's `signer` is that
// `system/peer`'s content hash and verifies under its key; the hello's `peer_id` equals the
// proof's and is canonical; the hello carries every member §3.8 declares without `optional`.
// Any failure ends the session with no frame.
//
// REWRITTEN for 0.8.3.26: the hello is no longer a response to the initiator's hello request
// (there is none) but the root of the responder's first frame, read right after `M2`. The
// rows that checked a response hello's `nonce`, `compression` and `encryption` are deleted
// with those fields; the timestamp row (Q-4) and the canonical-peer_id rows (X-4) carry over.
//
// Driven against a loopback RESPONDER played raw by the test: it runs the key exchange, writes
// a crafted first frame, then reads — the next thing must be `authenticate` (accepted) or the
// end of the transport with no frame (refused).
//
// PLANTS (each must redden a named row):
//   I1 drop check 8's timestamp member  → testQ4FirstFrameWithoutTimestampFailsTheDial
//   X4p drop check 7's canonical test   → testX4NonCanonicalHelloPeerIDFailsTheDial
//   I2 drop check 2 (the dialed peer)   → testADialNamesAPeer
//   I3 drop check 5's binding           → testFirstFrameDefectRows (binding row), testProofOfAnotherSessionFailsTheDial

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class InitiatorHelloTests: XCTestCase {

    let responderID = try! Identity(seed: Array(repeating: UInt8(0x4A), count: 32))
    let impostor = try! Identity(seed: Array(repeating: UInt8(0x4C), count: 32))
    let me = try! Identity(seed: Array(repeating: UInt8(0x4B), count: 32))

    /// What the raw responder saw after it sent its first frame.
    enum After: Equatable { case ended, frame(String), timeout }

    /// The parts of a crafted first frame.
    struct Spec: @unchecked Sendable {
        var hello: [(String, CBORValue)]
        var rootType = "system/protocol/connect/hello"
        var proofRole = "responder"
        var proofPeerID: String?
        var proofBinding: [UInt8]?        // nil = the session's own h
        var peerEntityOf: Identity?       // nil = the responder
        var signer: Identity?             // nil = the responder
    }

    func helloData(timestamp: CBORValue? = .uint(0), peerID: String? = nil) -> [(String, CBORValue)] {
        var f: [(String, CBORValue)] = [
            ("peer_id", .text(peerID ?? responderID.peerID)),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])),
            ("skew_ms", .uint(30_000)),
        ]
        if let timestamp { f.append(("timestamp", timestamp)) }
        return f
    }

    func firstFrame(_ s: Spec, binding h: [UInt8]) throws -> [UInt8] {
        try Self.firstFrame(s, binding: h, responder: responderID)
    }

    static func firstFrame(_ s: Spec, binding h: [UInt8], responder responderID: Identity) throws -> [UInt8] {
        let root = try Model.make(type: s.rootType, fields: s.hello)
        // §4.7 (0.8.3.27): the proof names the dialed binding and covers this hello.
        let proof = try Peer.sessionProof(role: s.proofRole, peerID: s.proofPeerID ?? responderID.peerID,
                                          binding: s.proofBinding ?? h, declarations: root.hash)
        let signer = s.signer ?? responderID
        let pe = (s.peerEntityOf ?? responderID).peerEntity
        var inc: [BuiltEntity] = [pe, proof, try signer.signatureEntity(target: proof.hash)]
        if s.signer != nil, !signer.peerEntity.hash.elementsEqual(pe.hash) { inc.append(signer.peerEntity) }
        return try Wire.encodeEnvelope(root: root, included: inc)
    }

    /// One loopback responder: the key exchange, then `spec` as its first frame, then report
    /// what the initiator sent next. Returns (dial outcome, what followed).
    func dialAgainst(_ spec: Spec, expecting: String? = nil) async throws -> (Result<Void, Error>, After) {
        let listener = try Listener(port: 0)
        let port = listener.port
        let responderIdentity = responderID
        let responder = Task.detached { () -> After in
            guard let s = await onBlockingThread({ listener.accept() }) else { return .timeout }
            guard let ch = await onBlockingThread({ SessionChannel.respond(s, budget: ByteBudget()) }) else { return .timeout }
            defer { ch.close() }
            guard let bytes = try? InitiatorHelloTests.firstFrame(spec, binding: ch.binding, responder: responderIdentity) else { return .timeout }
            _ = await onBlockingThread { ch.writeFrame(bytes) }
            switch await onBlockingThread({ ch.readFrame() }) {
            case let .frame(f):
                return .frame((try? Wire.decodeEnvelope(f))?.root.data.textAt("operation") ?? "?")
            case .ended: return .ended
            default: return .timeout
            }
        }
        let id = me
        let target = expecting ?? responderID.peerID
        let dial: Result<Void, Error>
        do {
            let c = try await bounded(10, "dial") { try await PeerClient.connect(to: port, expecting: target, identity: id) }
            dial = .success(())
            await c.connection.abort()
        } catch {
            dial = .failure(error)
        }
        let after = try await bounded(10, "responder") { await responder.value }
        listener.close()
        return (dial, after)
    }

    func refused(_ d: Result<Void, Error>, _ defect: String, file: StaticString = #filePath, line: UInt = #line) {
        switch d {
        case .success: XCTFail("the dial SUCCEEDED; want refused: \(defect)", file: file, line: line)
        case let .failure(e):
            XCTAssertEqual(e as? HandshakeError, .responderRejected(defect), "\(e)", file: file, line: line)
        }
    }

    // PLANT I1. Check 8: `timestamp` absent → the dial fails and nothing is sent (no
    // authenticate, no frame). A wrong-typed timestamp is the same failure.
    func testQ4FirstFrameWithoutTimestampFailsTheDial() async throws {
        let (dial, after) = try await dialAgainst(Spec(hello: helloData(timestamp: nil)))
        refused(dial, "timestamp absent or not a uint")
        XCTAssertEqual(after, .ended, "after a refused first frame the initiator must end the session and send nothing")
        let (d2, a2) = try await dialAgainst(Spec(hello: helloData(timestamp: .text("1700000000000"))))
        refused(d2, "timestamp absent or not a uint")
        XCTAssertEqual(a2, .ended)
    }

    // Control: a conformant first frame → the next frame is `authenticate`.
    func testQ4ConformantFirstFrameIsAccepted() async throws {
        let (_, after) = try await dialAgainst(Spec(hello: helloData()))
        XCTAssertEqual(after, .frame("authenticate"), "a conformant first frame was not accepted")
    }

    // Control over a real responder: a full session against this peer's own Server.
    func testQ4RealResponderHandshakeSucceeds() async throws {
        let p = try await Peer(seed: Array(repeating: 0x4A, count: 32))
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let id = me
        let c = try await bounded(10, "dial") { try await PeerClient.connect(to: port, expecting: await p.localPeerID, identity: id) }
        XCTAssertNotNil(c.capabilityHash)
        XCTAssertEqual(c.remoteHello.uintAt("skew_ms"), Capability.SKEW_S_MS, "the responder declares its skew in its hello")
        await c.close()
        await server.stop()
    }

    // The predicate itself, one row per check, in order.
    func testFirstFrameDefectRows() throws {
        let h = [UInt8](repeating: 0x77, count: 32)
        func defect(_ s: Spec, expecting: String? = nil) throws -> String? {
            PeerClient.firstFrameDefect(try Wire.decodeEnvelope(try firstFrame(s, binding: h)),
                                        expecting: expecting ?? responderID.peerID, binding: h)
        }
        XCTAssertNil(try defect(Spec(hello: helloData())), "antecedent")
        var s = Spec(hello: helloData()); s.rootType = "system/protocol/connect/authenticate"
        XCTAssertEqual(try defect(s), "root is not a hello")
        XCTAssertEqual(try defect(Spec(hello: helloData()), expecting: impostor.peerID), "proof peer_id is not the dialed peer")
        s = Spec(hello: helloData()); s.peerEntityOf = impostor
        XCTAssertEqual(try defect(s), "no system/peer whose peer_id_of is the dialed peer")
        s = Spec(hello: helloData()); s.proofRole = "initiator"
        XCTAssertEqual(try defect(s), "proof role is not responder")
        s = Spec(hello: helloData()); s.proofBinding = [UInt8](repeating: 0x78, count: 32)
        XCTAssertEqual(try defect(s), "proof binding is not this session's h")
        s = Spec(hello: helloData()); s.signer = impostor
        XCTAssertEqual(try defect(s), "no signature by the responder over its proof")
        XCTAssertEqual(try defect(Spec(hello: helloData(peerID: impostor.peerID))), "hello peer_id is not the proof's")
        XCTAssertEqual(try defect(Spec(hello: helloData().filter { $0.0 != "protocols" })), "protocols absent or not a text array")
        let badKeyTypes = helloData().map { $0.0 == "key_types" ? ($0.0, CBORValue.text("x")) : $0 }
        XCTAssertEqual(try defect(Spec(hello: badKeyTypes)), "key_types present and not a text array")
        let badSkew = helloData().map { $0.0 == "skew_ms" ? ($0.0, CBORValue.text("30s")) : $0 }
        XCTAssertEqual(try defect(Spec(hello: badSkew)), "skew_ms present and not a uint")
    }

    // PLANT I2. A dial names a peer (§4.7): a responder that proves ANOTHER identity than the
    // one dialed is refused — the session ends with no frame.
    func testADialNamesAPeer() async throws {
        let (dial, after) = try await dialAgainst(Spec(hello: helloData()), expecting: impostor.peerID)
        refused(dial, "proof peer_id is not the dialed peer")
        XCTAssertEqual(after, .ended)
    }

    // PLANT I3. A proof bound to another session's `h` (a replayed first frame) is refused.
    func testProofOfAnotherSessionFailsTheDial() async throws {
        var s = Spec(hello: helloData()); s.proofBinding = [UInt8](repeating: 0x01, count: 32)
        let (dial, after) = try await dialAgainst(s)
        refused(dial, "proof binding is not this session's h")
        XCTAssertEqual(after, .ended)
    }

    // MARK: - X-4 — the initiator refuses a hello whose peer_id is not canonical

    // PLANT X4p (X4a, X4b). The proof and the system/peer are the responder's own; only the
    // hello's peer_id is spelled in a form §1.5 does not admit.
    func testX4NonCanonicalHelloPeerIDFailsTheDial() async throws {
        let long = PeerID(keyType: 0x01, hashType: 0x00, digest: [UInt8](repeating: 0x5c, count: 33)).format()
        let sha = PeerID(keyType: 0x01, hashType: 0x01, digest: Array(SHA256.hash(data: responderID.publicKey))).format()
        var failures: [String] = []
        for (id, what, p) in [("X4a", "Base58(01 00 ‖ 33 B)", long), ("X4b", "Ed25519 SHA-256-form", sha)] {
            let (dial, after) = try await dialAgainst(Spec(hello: helloData(peerID: p)))
            var dialed = "failed"
            if case .success = dial { dialed = "SUCCEEDED" }
            print("X-ROW | \(id) | first-frame hello peer_id \(what) | dial \(dialed), after \(after)")
            if dialed != "failed" || after != .ended { failures.append("\(id) \(what): dial \(dialed), after \(after) — want failed, ended") }
        }
        XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
    }

    // X4c control: a canonical hello peer_id → the initiator proceeds to authenticate.
    func testX4cCanonicalHelloPeerIDProceeds() async throws {
        let (_, after) = try await dialAgainst(Spec(hello: helloData(peerID: responderID.peerID)))
        XCTAssertEqual(after, .frame("authenticate"))
    }
}
