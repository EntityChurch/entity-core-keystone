// HoldAndDrainTests.swift — PROPOSAL-POST-0.8.3.42-A DRAFT 5, §4.2: what a responder HOLDS before it
// decides the `authenticate`, what ends a refused `authenticate`'s DRAIN, and that only the session's
// first `authenticate` is answered.
//
// §4.2 (DRAFT 5): "the responder decides the `authenticate` before it acts on any byte past it, and
// until then holds no input past the transport message that carries the `authenticate`'s last byte,
// which it reads whole, as its binding requires" (K-02b-3) · "the drain discards what it reads and
// holds none of it, so §4.10(g) does not end it: it ends at the initiator's `CLOSE`, at the
// transport's end, or at the drain deadline (§4.0)" (K-02b-4) · "Before establishment the responder
// answers one frame: the session's first `authenticate`".
//
//   H1 (K-02b-3)  the first frame read, the responder's socket still holds everything past the
//                 transport message carrying its end — ecs and plain: the next message; tls13: the
//                 next RECORD (a 65,537-byte `len16 ‖ message` spans five records). Not observable on
//                 the wire, so it is read off the responder's socket (FIONREAD; tls13: the stream's
//                 own count of TLS bytes read).
//   D1 (K-02b-4)  behind a refused `authenticate`, 1 MiB (well past (g)) of a frame declaring more
//                 than §4.10(a)'s maximum, then of undecodable frames: the drain reads it all, and
//                 ends only at the initiator's CLOSE.
//   D2 (K-02b-4)  §4.10(f)'s authenticate deadline does not cut a drain.
//   O4            the §4.10(f) deadline, a transport error and a mid-frame end send no byte.
//   O5            behind an `authenticate` refused at the receive boundary (non-canonical), a valid
//                 one and a mis-bound one: one answer, then CLOSE; the session never establishes.
//
// RED BEFORE (2026-12-02): H1 on tls13 (the whole 65,537-byte message was read — 65,647 TLS bytes,
// four records past the 16,406-byte one carrying the frame's end; ecs and plain held); D1 both arms
// (the drain ended at the oversize prefix and at the first undecodable frame, input unread); D2 (the
// (f) deadline closed the socket mid-drain). O4 and O5 held already. PLANTS: H1 — skip
// `readCountedTLSMessage` → red (65,647 ≠ 16,406). O5 — read the drain as frames and drop
// `handleRaw`'s closing guard → red (the pipelined authenticate establishes the session; nothing
// reaches the wire, since no frame is written after our CLOSE). O4 — `finish` sends CLOSE → red
// (the transport error and the mid-frame end answer CLOSE).

import XCTest
import Foundation
#if canImport(Glibc)
import Glibc
#endif
@testable import EntityCoreProtocol

final class HoldAndDrainTests: XCTestCase {

    let client = try! Identity(seed: Array(repeating: UInt8(0xD5), count: 32))

    /// Bytes waiting unread on `s`'s receive queue.
    func unread(_ s: Socket) -> Int {
        var n: Int32 = 0
        _ = ioctl(s.fd, UInt(FIONREAD), &n)
        return Int(n)
    }

    /// A responder (budget armed, as `Server.serve` runs it) and an initiator on `binding`, over a
    /// socketpair; nothing has been sent on either.
    func channelPair(_ binding: ChannelBinding) async throws -> (resp: SessionChannel, ini: SessionChannel, respSocket: Socket) {
        let (a, b) = socketPair()
        let tls: TLSContext? = binding == .tls13 ? try TLSContext.make(server: true) : nil
        async let r: SessionChannel? = onBlockingThread {
            let c = SessionChannel.respond(a, budget: ByteBudget(), serving: [binding], tls: tls)
            if c == nil { a.close() }
            return c
        }
        async let i: Result<SessionChannel, Error> = onBlockingThread {
            let r = Result { try SessionChannel.initiate(b, binding: binding) }
            if case .failure = r { b.close() }
            return r
        }
        let (resp, ini) = await (r, i)
        return (try XCTUnwrap(resp, "\(binding): the responder's exchange"), try ini.get(), a)
    }

    /// H1. Two full `DATA` messages; the first frame (small) ends at the start of the first.
    func testH1TheResponderHoldsNothingPastTheMessageCarryingTheFirstFrameEnd() async throws {
        for binding in ChannelBinding.allCases {
            let (resp, ini, sock) = try await channelPair(binding)
            defer { ini.close(); resp.close() }
            let first = Wire.frame(try bareExecute("h1-first"))
            let maxBody = binding.maxDataBody
            let m1 = first + [UInt8](repeating: 0x00, count: maxBody - first.count)
            let m2 = [UInt8](repeating: 0x00, count: maxBody)
            let wrote = await onBlockingThread {
                ini.writeMessageForTesting(type: SessionSuite.typeData, body: m1)
                    && ini.writeMessageForTesting(type: SessionSuite.typeData, body: m2)
            }
            XCTAssertTrue(wrote, "\(binding): precondition: both messages written")
            // Before the responder reads: everything sent, and the size of the unit carrying the
            // first frame's end — the first transport message (ecs, plain: `len16 ‖ X`) or the
            // first TLS record (`5-byte header ‖ body`), read off the socket with MSG_PEEK.
            let rawBefore = (resp.stream as? TLSStream)?.rawInForTesting ?? 0
            var total = unread(sock)
            for _ in 0..<40 where total < 2 * (2 + maxBody) {
                try await Task.sleep(nanoseconds: 50_000_000)
                total = unread(sock)
            }
            var head = [UInt8](repeating: 0, count: 5)
            let peeked = head.withUnsafeMutableBytes { recv(sock.fd, $0.baseAddress, 5, Int32(MSG_PEEK)) }
            XCTAssertEqual(peeked, 5, "\(binding): precondition: peek")
            let carrying = binding == .tls13 ? 5 + ((Int(head[3]) << 8) | Int(head[4]))
                                             : 2 + ((Int(head[0]) << 8) | Int(head[1]))
            if binding == .tls13 {
                XCTAssertEqual(head[0], 23, "precondition: the first record after the handshake is application data")
                XCTAssertLessThan(carrying, 2 + maxBody, "precondition: the len16 message spans more than one record")
            }
            guard case .frame(let f) = try await readFrameBounded(resp, "\(binding): the first frame") else {
                XCTFail("\(binding): no first frame"); continue
            }
            XCTAssertEqual(f.count, first.count - 4, "\(binding): the first frame")
            if binding == .tls13 {
                // FIONREAD cannot measure this one: the initiator's TLS output reaches the socket in
                // 16 KiB writes that do not align with its records, and a partly read socket buffer
                // is reported whole. So the stream's own count of TLS bytes read off the socket.
                let read = ((resp.stream as? TLSStream)?.rawInForTesting ?? 0) - rawBefore
                XCTAssertEqual(read, carrying,
                               "tls13: TLS bytes read off the socket for the first frame (K-02b-3: the record carrying its end, and nothing past it)")
                continue
            }
            let expected = total - carrying
            var seen = unread(sock)
            for _ in 0..<40 where seen != expected {
                try await Task.sleep(nanoseconds: 50_000_000)
                seen = unread(sock)
            }
            XCTAssertEqual(seen, expected,
                           "\(binding): bytes left unread on the responder's socket after the first frame (K-02b-3: hold nothing past the carrying message)")
        }
    }

    /// Write `chunks` as `DATA` messages off the test's thread; `true` once every one is on the
    /// socket — which, for 1 MiB through a socketpair, means the responder has READ nearly all of it.
    func writeAll(_ ch: SessionChannel, _ stream: [UInt8]) async throws -> Bool {
        let maxBody = ch.channel.maxDataBody
        return try await bounded(20, "writing the pipelined stream") {
            await onBlockingThread {
                var i = 0
                while i < stream.count {
                    let end = min(i + maxBody, stream.count)
                    if !ch.writeMessageForTesting(type: SessionSuite.typeData, body: Array(stream[i..<end])) { return false }
                    i = end
                }
                return true
            }
        }
    }

    /// D1, one arm: a refused `authenticate`, then `pipelined`; the drain must read all of it and
    /// end only at our CLOSE.
    func drain(_ pipelined: [UInt8], _ what: String) async throws {
        let peer = try await Peer(seed: Array(repeating: UInt8(0xD6), count: 32))
        let (conn, ini) = try await responderSession(peer: peer, connID: 1)
        defer { ini.close() }
        let refused = try authenticateEnvelope(client, binding: [UInt8](repeating: 0, count: 32), requestID: "d1-auth")
        let sent = await onBlockingThread { ini.writeFrame(refused) }
        XCTAssertTrue(sent)
        let a = try await readRemote(ini, within: 10, "\(what): the refusal")
        XCTAssertEqual(a?.status, 401, what); XCTAssertEqual(a?.requestID, "d1-auth", what)
        let next = try await readRemote(ini, within: 10, "\(what): the CLOSE")
        XCTAssertNil(next, "\(what): something answered the pipeline")
        XCTAssertTrue(ini.sawCloseForTesting, "\(what): no CLOSE after the refusal")
        let all = try await writeAll(ini, pipelined)
        XCTAssertTrue(all, "\(what): the drain stopped reading before the initiator's CLOSE")
        try await Task.sleep(nanoseconds: 200_000_000)
        let reason = await conn.endReason
        XCTAssertTrue(conn.readerActive, "\(what): the drain ended before the initiator's CLOSE (\(reason))")
        XCTAssertTrue(ini.writeClose())
        try await bounded(10, "\(what): the session ends at our CLOSE") { await conn.wait() }
        XCTAssertFalse(conn.readerActive, what)
        let established = await conn.isEstablished
        XCTAssertFalse(established, what)
    }

    func testD1TheDrainOutlivesGAndASizeCapAndEndsAtTheInitiatorsClose() async throws {
        let mib = 1024 * 1024
        // A frame declaring 4 GiB − 1 (past §4.10(a)), then 1 MiB of its "body".
        try await drain([0xFF, 0xFF, 0xFF, 0xFF] + [UInt8](repeating: 0x00, count: mib), "an oversize prefix")
        // Frames that do not decode, 1 MiB of them.
        var junk: [UInt8] = []
        while junk.count < mib { junk += Wire.frame([UInt8](repeating: 0xFF, count: 1000)) }
        try await drain(junk, "undecodable frames")
    }

    /// D2. §4.10(f) ends a session that has not authenticated in time; a refused `authenticate`
    /// was decided, and its drain is bounded by the drain deadline, never by (f).
    func testD2TheAuthenticateDeadlineDoesNotCutTheDrain() async throws {
        let peer = try await Peer(seed: Array(repeating: UInt8(0xD7), count: 32))
        let server = try Server(peer: peer, port: 0)
        await server.setAuthenticateDeadlineForTesting(300)
        await server.start()
        let s = try await dialUnauthenticated(port: await server.port, expecting: await peer.localPeerID)
        defer { s.close() }
        let refused = try authenticateEnvelope(client, binding: [UInt8](repeating: 0, count: 32), requestID: "d2-auth")
        let sent = await onBlockingThread { s.writeFrame(refused) }
        XCTAssertTrue(sent)
        let a = try await readRemote(s, within: 10, "the refusal")
        XCTAssertEqual(a?.status, 401)
        _ = try await readRemote(s, within: 10, "the CLOSE")
        XCTAssertTrue(s.sawCloseForTesting)
        try await Task.sleep(nanoseconds: 1_000_000_000)   // past (f), well inside the drain deadline
        var p = pollfd(fd: s.socket.fd, events: Int16(POLLIN), revents: 0)
        XCTAssertEqual(poll(&p, 1, 0), 0, "the transport ended during the drain, before the drain deadline (revents \(p.revents))")
        XCTAssertTrue(s.writeClose())
        let ended = try await bounded(10, "the transport's end") { await onBlockingThread { s.socket.readExact(1) } }
        XCTAssertNil(ended.bytes)
        await server.stop()
    }

    /// O5. Only the session's first `authenticate` is answered (§4.2), whatever refused it.
    func testO5OnlyTheFirstAuthenticateIsAnswered() async throws {
        let peer = try await Peer(seed: Array(repeating: UInt8(0xD8), count: 32))
        let (conn, ini) = try await responderSession(peer: peer, connID: 1)
        defer { ini.close() }
        // Refused at the receive boundary: the request_id's text head is non-minimal (§1.11).
        let good = try authenticateEnvelope(client, binding: ini.binding, requestID: "o5-first")
        let needle: [UInt8] = [0x68] + Array("o5-first".utf8)
        guard let at = (0...(good.count - needle.count)).first(where: { Array(good[$0..<$0 + needle.count]) == needle }) else {
            return XCTFail("splice: request_id not found")
        }
        let nonCanonical = Array(good[..<at]) + [0x78, 0x08] + Array(good[(at + 1)...])
        let second = try authenticateEnvelope(client, binding: ini.binding, requestID: "o5-second")
        let third = try authenticateEnvelope(client, binding: [UInt8](repeating: 0, count: 32), requestID: "o5-third")
        let sent = await onBlockingThread { ini.writeFrame(nonCanonical) && ini.writeFrame(second) && ini.writeFrame(third) }
        XCTAssertTrue(sent)
        let a = try await readRemote(ini, within: 10, "the first authenticate's refusal")
        XCTAssertEqual(a?.status, 400); XCTAssertEqual(a?.code, "non_canonical_ecf")
        let next = try await readRemote(ini, within: 10, "after the refusal")
        XCTAssertNil(next, "a second authenticate was answered: \(String(describing: next))")
        XCTAssertTrue(ini.sawCloseForTesting)
        try await Task.sleep(nanoseconds: 200_000_000)
        let established = await conn.isEstablished
        XCTAssertFalse(established, "a pipelined authenticate behind a refused one established the session")
        XCTAssertTrue(ini.writeClose())
        try await bounded(10, "the session ends at our CLOSE") { await conn.wait() }
    }

    /// O4. Every pre-establishment exit other than a refused `authenticate`'s ends the session with
    /// NO byte (§4.2; §4.10(e)–(h)): the §4.10(f) deadline, a message that fails to open (a
    /// transport error), and the transport ending mid-frame. (§4.10(g), size, depth and a first
    /// frame that is not `authenticate` are PipelinedAuthenticateTests' PC/PD and DepthBoundTests.)
    func testO4PreEstablishmentExitsSendNoByte() async throws {
        let peer = try await Peer(seed: Array(repeating: UInt8(0xD9), count: 32))
        let server = try Server(peer: peer, port: 0)
        await server.setAuthenticateDeadlineForTesting(300)
        await server.start()
        let port = await server.port, pid = await peer.localPeerID
        func endsWithNoByte(_ s: SessionChannel, _ what: String) async throws {
            let r = try await readFrameBounded(s, what)
            guard case .ended = r else { return XCTFail("\(what): want the transport's end with no byte, got \(r)") }
            XCTAssertFalse(s.sawCloseForTesting, what)
        }
        // §4.10(f): nothing sent; the deadline passes.
        let f = try await dialUnauthenticated(port: port, expecting: pid)
        try await endsWithNoByte(f, "the §4.10(f) deadline")
        f.close()
        // A transport error: a message whose tag does not verify.
        let e = try await dialUnauthenticated(port: port, expecting: pid)
        _ = e.writeRawForTesting([0x00, 0x20] + [UInt8](repeating: 0xAB, count: 32))
        try await endsWithNoByte(e, "a message that fails to open")
        e.close()
        // The transport ends mid-frame (our write side shut, after half a frame).
        let m = try await dialUnauthenticated(port: port, expecting: pid)
        _ = m.writeMessageForTesting(type: SessionSuite.typeData, body: [0x00, 0x00, 0x01, 0x00, 0xA1])
        shutdown(m.socket.fd, Int32(SHUT_WR))
        try await endsWithNoByte(m, "the transport ending mid-frame")
        m.close()
        await server.stop()
    }
}
