// Draft6Tests.swift — PROPOSAL-POST-0.8.3.42-A DRAFT 6: what §4.10(g) counts in the unit the binding
// reads whole, and a `CLOSE` received before the `authenticate` (P7).
//
// §4.10(g) (DRAFT 6): "counting through the last byte of the session's first `authenticate` and the
// protection that follows it in the unit its binding reads whole (§4.0), and none of the bytes that
// unit carries after it (§4.2)" · TLS13 §1 *Read whole*: "Each TLS record … Its header, inner content
// type, padding and tag are its protection" · §1: "every byte it carries after the `authenticate` does
// not [count], a later message's `len16` and type, or a whole `CLOSE`, included" (K-02c-2).
// §4.2 (DRAFT 6): "Every other frame before establishment, and a `CLOSE` received before the
// `authenticate`, ends the session with no byte (§4.0)" · §4.0: "**No byte** … means no transport
// message is sent, neither a `CLOSE` nor a frame" (P7-a).
//
//   K1 (K-02c-2)  tls13: the record carrying the first frame's last byte also carries the next
//                 message's `len16 ‖ type` (arm a) or a whole `CLOSE` (arm b). The records are laid
//                 so the count through the frame's end and the record's protection is EXACTLY the
//                 bound: given back, the frame is read; counted, it is 3 bytes past. CONTROL: the
//                 same with one more frame byte in that record → past the bound by one, refused.
//   P7a           ecs, plain, tls13 through a `Server`: after the responder's first frame, the
//                 initiator's `CLOSE` and nothing else → the transport ends with NO byte, never a
//                 CLOSE in reply. And a CLOSE sent before the responder's first frame was read:
//                 that first frame, then the same end.
//   D3 (K-02c-3 (i))  a refused `authenticate`'s drain ends AT the initiator's CLOSE, not at the
//                 drain deadline — not observable on the wire (go's P4-b sees a clean end within
//                 its 10 s either way), so the deadline is held far off (30 s) and the end must come
//                 within 5 s of the CLOSE, the transport ending cleanly (EOF, after our CLOSE).
//
// RED BEFORE (2026-12-02): P7a, every arm — the CLOSE was answered with our CLOSE (`remoteClosed` →
// `maybeSendClose`), which go's DRAFT 6 oracle saw as 19 bytes on ecs, 3 on tls13. K1 and D3 held
// (see the SPEC-AMBIGUITY-LOG entry). PLANTS: K1 — `inputCount(throughPlain:)` returns the whole
// record (`r.rawStart + r.rawLen`) → arm a and arm b red (frame refused, 3 bytes past). D3 — the drain
// steps over the initiator's CLOSE (`case .close: closeSeen = false; continue`) → red (the session
// outlives the CLOSE until the 30 s drain deadline). P7a — the fix reverted → red.

import XCTest
import Foundation
#if canImport(Glibc)
import Glibc
#endif
@testable import EntityCoreProtocol

final class Draft6Tests: XCTestCase {

    let client = try! Identity(seed: Array(repeating: UInt8(0xE6), count: 32))

    // MARK: - K1 (K-02c-2)

    /// A tls13 responder (budget armed, as `Server.serve` runs it) and its initiator, over a
    /// socketpair; nothing sent after the handshake.
    func tlsPair() async throws -> (resp: SessionChannel, ini: SessionChannel) {
        let (a, b) = socketPair()
        let tls = try TLSContext.make(server: true)
        async let r: SessionChannel? = onBlockingThread {
            let c = SessionChannel.respond(a, budget: ByteBudget(), serving: [.tls13], tls: tls)
            if c == nil { a.close() }
            return c
        }
        async let i: Result<SessionChannel, Error> = onBlockingThread {
            let r = Result { try SessionChannel.initiate(b, binding: .tls13) }
            if case .failure = r { b.close() }
            return r
        }
        let (resp, ini) = await (r, i)
        return (try XCTUnwrap(resp, "tls13: the responder's exchange"), try ini.get())
    }

    /// One K1 arm. The first frame is written in `DATA` messages, ONE message per TLS record (each
    /// `writeStreamForTesting` call is one record: 5-byte header ‖ plaintext ‖ inner type ‖ 16-byte
    /// tag). The last of them also carries `trailer`. Sizes are chosen so that the input through the
    /// frame's last byte and the carrying record's protection is `bound + extra`.
    func k1(trailer: [UInt8], after: [UInt8], extra: Int, _ what: String) async throws -> (ChannelRead, SessionChannel, SessionChannel) {
        let (resp, ini) = try await tlsPair()
        let tls = try XCTUnwrap(resp.stream as? TLSStream)
        let h = tls.rawInForTesting
        let bound = SessionBounds.maxPreEstablishmentBytes
        let overhead = 5 + 1 + 16
        let chunkR = 8000
        // Everything before the carrying record, in records of at most 16,384 plaintext bytes.
        let before = bound - h - overhead - 3 - chunkR
        let k = (before + (16_384 + overhead) - 1) / (16_384 + overhead)
        var sizes = [Int](repeating: before / k, count: k)
        for j in 0..<(before % k) { sizes[j] += 1 }
        let chunks = sizes.map { $0 - overhead - 3 } + [chunkR + extra]
        let total = chunks.reduce(0, +)
        var frame = [UInt8(((total - 4) >> 24) & 0xFF), UInt8(((total - 4) >> 16) & 0xFF),
                     UInt8(((total - 4) >> 8) & 0xFF), UInt8((total - 4) & 0xFF)]
        frame += [UInt8](repeating: 0x5A, count: total - 4)
        var records: [[UInt8]] = []
        var at = 0
        for c in chunks {
            records.append(SessionChannel.len16(1 + c) + [SessionSuite.typeData] + frame[at..<(at + c)])
            at += c
        }
        records[records.count - 1] += trailer
        if !after.isEmpty { records.append(after) }
        XCTAssertTrue(records.allSatisfy { $0.count <= 16_384 }, "\(what): precondition: each fits one record")
        let writes = records
        Thread { for r in writes where !ini.writeStreamForTesting(r) { return } }.start()
        let r = try await readFrameBounded(resp, what)
        // The layout is what the arithmetic says: the TLS bytes read for the first frame are those
        // through the carrying record, whole — `bound + extra` plus the trailer it carries.
        XCTAssertEqual(tls.rawInForTesting, bound + extra + trailer.count,
                       "\(what): precondition: the records are laid as computed (one write, one record, \(overhead) bytes of protection)")
        return (r, resp, ini)
    }

    func testK1ALaterMessagesFramingInTheCarryingRecordIsGivenBack() async throws {
        let dataHeader = SessionChannel.len16(1 + 10) + [SessionSuite.typeData]
        let closeMessage = SessionChannel.len16(1) + [SessionSuite.typeClose]
        let arms: [(String, [UInt8], [UInt8])] = [
            ("a later DATA message's len16 ‖ type", dataHeader, [UInt8](repeating: 0x00, count: 10)),
            ("a whole CLOSE", closeMessage, []),
        ]
        for (what, trailer, after) in arms {
            let (r, resp, ini) = try await k1(trailer: trailer, after: after, extra: 0, what)
            defer { ini.close(); resp.close() }
            guard case .frame = r else {
                XCTFail("\(what): the first frame ends exactly at §4.10(g)'s bound counted through its record's protection, and was refused (\(r)) — the 3 bytes behind it were counted")
                continue
            }
            XCTAssertEqual(resp.budget.usedBytes, SessionBounds.maxPreEstablishmentBytes,
                           "\(what): (g)'s count through the frame's end and the record's protection")
            if after.isEmpty {
                let next = try await readFrameBounded(resp, "\(what): the CLOSE behind the frame")
                guard case .closeReceived = next else { XCTFail("\(what): want the CLOSE, got \(next)"); continue }
            }
        }
    }

    /// CONTROL for K1: one more frame byte in the carrying record — past the bound by one.
    func testK1BOneByteMoreIsPastTheBound() async throws {
        let (r, resp, ini) = try await k1(trailer: SessionChannel.len16(1) + [SessionSuite.typeClose], after: [],
                                          extra: 1, "one byte past")
        defer { ini.close(); resp.close() }
        guard case .failed(.boundExceeded) = r else { return XCTFail("one byte past §4.10(g): want the bound, got \(r)") }
    }

    // MARK: - P7a

    /// A served peer on `binding`, and an initiator channel to it; the first frame NOT yet read.
    func connect(_ binding: ChannelBinding) async throws -> (Server, SessionChannel) {
        let peer = try await Peer(seed: Array(repeating: 0x16, count: 32), seedPolicy: .debugOpen())
        let server = try Server(peer: peer, port: 0, bindings: [binding])
        await server.start()
        let port = await server.port
        let sock = try Listener.tcpConnect(port: port)
        let ch = try await onBlockingThread { () -> Result<SessionChannel, Error> in
            Result { try SessionChannel.initiate(sock, binding: binding) }
        }.get()
        return (server, ch)
    }

    func testP7aACloseBeforeTheAuthenticateEndsWithNoByte() async throws {
        for b in ChannelBinding.allCases {
            for beforeFirst in [false, true] {
                let what = "\(b), CLOSE sent \(beforeFirst ? "before" : "after") the initiator read the responder's first frame"
                let (server, ch) = try await connect(b)
                if beforeFirst { XCTAssertTrue(ch.writeClose(), what) }
                guard case .frame = try await readFrameBounded(ch, "\(what): the responder's first frame") else {
                    XCTFail("\(what): no first frame"); ch.close(); await server.stop(); continue
                }
                if !beforeFirst { XCTAssertTrue(ch.writeClose(), what) }
                let r = try await readFrameBounded(ch, "\(what): after our CLOSE")
                if case .ended = r {} else { XCTFail("\(what): want the transport's end with no byte, got \(r)") }
                XCTAssertFalse(ch.sawCloseForTesting, "\(what): the responder answered a CLOSE with a CLOSE (P7-a)")
                ch.close()
                await server.stop()
            }
        }
    }

    // MARK: - D3 (K-02c-3 (i))

    func testD3TheDrainEndsAtTheInitiatorsClose() async throws {
        XCTAssertGreaterThanOrEqual(SessionBounds.drainDeadlineMs, 20_000, "precondition: the drain deadline is far off")
        for b in ChannelBinding.allCases {
            let (server, ch) = try await connect(b)
            defer { ch.close() }
            guard case .frame = try await readFrameBounded(ch, "\(b): the first frame") else { XCTFail("\(b)"); continue }
            let refused = try authenticateEnvelope(client, binding: [UInt8](repeating: 0, count: 32),
                                                   requestID: "d3-auth", proofChannel: b.rawValue)
            let behind = try bareExecute("d3-behind")
            let sent = await onBlockingThread { ch.writeFrame(refused) && ch.writeFrame(behind) }
            XCTAssertTrue(sent, "\(b)")
            let a = try await readRemote(ch, within: 10, "\(b): the refusal")
            XCTAssertEqual(a?.status, 401, "\(b)"); XCTAssertEqual(a?.requestID, "d3-auth", "\(b)")
            let next = try await readFrameBounded(ch, "\(b): the responder's CLOSE")
            guard case .closeReceived = next else { XCTFail("\(b): want the responder's CLOSE after the refusal, got \(next)"); continue }
            let start = Date()
            XCTAssertTrue(ch.writeClose(), "\(b)")
            let end = try await bounded(5, "\(b): the drain ends at the initiator's CLOSE, not at the drain deadline") {
                await onBlockingThread { ch.stream.readExact(1) }
            }
            XCTAssertNil(end.bytes, "\(b): a message byte after the responder's CLOSE")
            XCTAssertLessThan(Date().timeIntervalSince(start), 5, "\(b)")
            await server.stop()
        }
    }
}
