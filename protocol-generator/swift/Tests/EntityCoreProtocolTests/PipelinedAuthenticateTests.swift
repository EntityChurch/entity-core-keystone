// PipelinedAuthenticateTests.swift — PROPOSAL-POST-0.8.3.42-A DRAFT 3, P4: what is pipelined
// behind an `authenticate` is judged AFTER it. §4.2's new sentence: "the responder decides the
// first `authenticate` before it acts on, or counts toward §4.10(g), any byte past it. If the
// `authenticate` is accepted, what follows is a frame on the established session; if it is
// refused, what follows is discarded unanswered, never admitted." And §4.10(g) amended: the
// input is counted from its first byte, the binding's own exchange included, "up to the end of
// the session's first `authenticate` frame, what follows it being judged after that
// `authenticate` is decided".
//
// DRIVEN OVER A SOCKET, per binding (ecs, plain, tls13): a real `Server`, the test the initiator.
// The `authenticate` (~2 KiB) and the START of an ~80 KiB non-canonical frame go in ONE `DATA`
// message, so the session's input passes the 64 KiB bound inside the message that carries the
// `authenticate`'s tail.
//
//   PA  accepted → its 200, then `400 non_canonical_ecf` on the established session (P4-a)
//   PB  refused (a proof signed by another key) → its 401, then the close; the pipelined
//       frame is never answered (P4-b)
//   PC  CONTROL: an `authenticate` whose OWN end lies past (g) ends the session with no byte
//       (no frame, no CLOSE)
//   PD  CONTROL: a first frame that is not an `authenticate` ends it with no byte
//
// BEFORE (until 2026-12-02): (g) was charged per whole transport message (ecs, plain) and per
// raw socket read (tls13), so PA and PB closed with no answer at all.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class PipelinedAuthenticateTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0xC1), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xC2), count: 32))

    /// A `connect:renew` EXECUTE of about `size` bytes whose `xint` is 5 under a NON-MINIMAL
    /// head (`0x18 0x05`): it decodes, and it is not canonical (§1.11) — `400 non_canonical_ecf`.
    func nonCanonical(_ rid: String, size: Int) throws -> [UInt8] {
        let params = try Model.make(type: "primitive/any", fields: [
            ("xbytes", .bytes([UInt8](repeating: 0x5a, count: size))),
            ("xint", .uint(5)),
        ])
        let b = try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: rid, uri: "system/protocol/connect", operation: "renew", params: params))
        let needle = try CBOR.encode(.text("xint")) + [0x05]
        for i in 0...(b.count - needle.count) where Array(b[i..<i + needle.count]) == needle {
            return Array(b[..<i]) + needle.dropLast() + [0x18, 0x05] + Array(b[(i + needle.count)...])
        }
        throw SessionError.malformedMessage("splice: xint not found")
    }

    /// A served peer on `binding`, and an initiator channel to it with the first frame read
    /// (§4.7) — nothing has authenticated yet.
    func dial(_ binding: ChannelBinding) async throws -> (Server, SessionChannel) {
        let peer = try await Peer(seed: Array(repeating: 0x11, count: 32), seedPolicy: .debugOpen())
        let server = try Server(peer: peer, port: 0, bindings: [binding])
        await server.start()
        let port = await server.port
        let sock = try Listener.tcpConnect(port: port)
        let ch = try await onBlockingThread { () -> Result<SessionChannel, Error> in
            Result { try SessionChannel.initiate(sock, binding: binding) }
        }.get()
        guard case .frame = try await readFrameBounded(ch, "\(binding): the responder's first frame") else {
            throw SessionError.handshakeFailed("no first frame")
        }
        return (server, ch)
    }

    /// Write `stream` (concatenated §1.6 frames) as `DATA` messages of the binding's LARGEST
    /// body, so the first message carries the `authenticate` AND what is pipelined behind it.
    /// Off the reader's thread: a responder that stops reading must not hang the test.
    func writePipelined(_ ch: SessionChannel, _ stream: [UInt8]) {
        let maxBody = ch.channel.maxDataBody
        Thread {
            var i = 0
            while i < stream.count {
                let end = min(i + maxBody, stream.count)
                if !ch.writeMessageForTesting(type: SessionSuite.typeData, body: Array(stream[i..<end])) { return }
                i = end
            }
        }.start()
    }

    /// PA / PB on one binding.
    func pipelined(_ binding: ChannelBinding, refused: Bool) async throws {
        let (server, ch) = try await dial(binding)
        defer { ch.close() }
        let auth = try authenticateEnvelope(me, binding: ch.binding, requestID: "p4-auth",
                                            signer: refused ? other : nil, proofChannel: binding.rawValue)
        let big = try nonCanonical("p4-big", size: 80 * 1024)
        let stream = Wire.frame(auth) + Wire.frame(big)
        XCTAssertLessThan(Wire.frame(auth).count, ch.channel.maxDataBody,
                          "precondition: the authenticate ends inside the first DATA message")
        writePipelined(ch, stream)

        let a = try await readRemote(ch, within: 10, "\(binding): the authenticate's answer")
        if refused {
            XCTAssertEqual(a?.status, 401, "\(binding): the refused authenticate is answered first (P4-b)")
            XCTAssertEqual(a?.requestID, "p4-auth", "\(binding)")
            let next = try await readFrameBounded(ch, "\(binding): after the refusal")
            switch next {
            case .closeReceived, .ended: break
            case .frame(let f):
                XCTFail("\(binding): the pipelined frame behind a refused authenticate was answered: \((try? Wire.decodeEnvelope(f))?.root.data.textAt("request_id") ?? "?")")
            default: XCTFail("\(binding): after the refusal, \(next)")
            }
        } else {
            XCTAssertEqual(a?.status, 200, "\(binding): the authenticate is answered (P4-a)")
            XCTAssertEqual(a?.requestID, "p4-auth", "\(binding)")
            let b = try await readRemote(ch, within: 10, "\(binding): the pipelined frame's answer")
            XCTAssertEqual(b?.status, 400, "\(binding): the pipelined frame is a frame on the established session")
            XCTAssertEqual(b?.code, "non_canonical_ecf", "\(binding)")
        }
        await server.stop()
    }

    func testPAAcceptedAuthenticateThenThePipelinedFrameIsServed() async throws {
        for b in ChannelBinding.allCases { try await pipelined(b, refused: false) }
    }

    func testPBRefusedAuthenticateIsAnsweredBeforeTheClose() async throws {
        for b in ChannelBinding.allCases { try await pipelined(b, refused: true) }
    }

    /// The session ends with NO byte: not a frame, not a CLOSE — the transport just ends.
    func assertEndsWithNoByte(_ ch: SessionChannel, _ what: String) async throws {
        let r = try await readFrameBounded(ch, what)
        guard case .ended = r else { return XCTFail("\(what): want the transport's end with no byte, got \(r)") }
    }

    func testPCAnAuthenticateEndingPastTheBoundEndsWithNoByte() async throws {
        for b in ChannelBinding.allCases {
            let (server, ch) = try await dial(b)
            let params = try authenticateParams(me, extra: [("pad", .bytes([UInt8](repeating: 0x33, count: 70 * 1024)))])
            let auth = try authenticateEnvelope(me, binding: ch.binding, requestID: "p4-huge",
                                                params: params, proofChannel: b.rawValue)
            writePipelined(ch, Wire.frame(auth))
            try await assertEndsWithNoByte(ch, "\(b): an authenticate past §4.10(g)")
            ch.close()
            await server.stop()
        }
    }

    func testPDAFirstFrameThatIsNotAuthenticateEndsWithNoByte() async throws {
        for b in ChannelBinding.allCases {
            let (server, ch) = try await dial(b)
            writePipelined(ch, Wire.frame(try bareExecute("p4-not-auth")))
            try await assertEndsWithNoByte(ch, "\(b): a first frame that is not authenticate")
            ch.close()
            await server.stop()
        }
    }
}
