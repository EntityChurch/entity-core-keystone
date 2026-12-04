// SessionLayerTests.swift — S1 of the 0.8.3.26 session round: the session layer (§4.0) with no
// protocol on top. The offer and its malformed cases; the flights (`0x00 ‖ M2`, retry `k`,
// `0xFF`); a malformed flight 1 closed with no byte; the initiator's abort rules; exact
// lengths; fresh ephemerals; transport `len16 ‖ ciphertext`, `DATA` / `CLOSE`, 17 ≤ length ≤
// 65,535, per-direction nonce, empty AD; every malformed message ends the session with no
// byte; nonce 2⁶⁴ − 1 refused. Driven over socketpairs with the peer's own `SessionChannel`.
//
// PLANTS (each must redden a named test):
//   S1 accept a duplicate suite name in the offer           → testOfferMalformedCases
//   S2 read the 4-byte magic at once (not byte by byte)      → testNotThisProtocolIsRefusedAtItsFirstByte
//   S3 accept an M1 of another length under offer[0]         → testWrongLengthM1IsClosedWithNoByte
//   S4 initiator accepts a retry byte                        → testInitiatorAbortsOnAnythingButContinue
//   S5 accept a ciphertext shorter than 17                   → testMalformedMessagesEndTheSession
//   S6 let a nonce reach 2⁶⁴ − 1                             → testNonceMaxIsRefused
//   S7 cache the ephemeral X25519 / ML-KEM key pair           → testEphemeralsAreFreshPerHandshake

import XCTest
import Foundation
#if canImport(Glibc)
import Glibc
#endif
@testable import EntityCoreProtocol

final class SessionLayerTests: XCTestCase {

    let suite = Array(SessionSuite.name.utf8)

    func offer(_ names: [[UInt8]]) -> [UInt8] {
        var o: [UInt8] = [0x45, 0x43, 0x53, 0x01, UInt8(names.count)]
        for n in names { o.append(UInt8(n.count)); o += n }
        return o
    }

    /// Run the RESPONDER on one end of a socketpair against `bytes` written by the test on the
    /// other end (`thenShutdown` ends the test's direction after them). Returns whether a
    /// session came up and every byte the responder wrote back.
    func respondTo(_ bytes: [UInt8], thenShutdown: Bool = true) async throws -> (SessionChannel?, [UInt8]) {
        let (a, b) = socketPair()
        defer { b.close() }
        _ = b.writeAll(bytes)
        if thenShutdown { shutdown(b.fd, Int32(SHUT_WR)) }
        let ch = try await bounded(10, "respond") { await onBlockingThread { SessionChannel.respond(a, budget: ByteBudget()) } }
        if ch == nil { a.close() }
        // Everything the responder wrote, up to the close.
        var out: [UInt8] = []
        let got = await onBlockingThread { () -> [UInt8] in
            var acc: [UInt8] = []
            var buf = [UInt8](repeating: 0, count: 4096)
            while true {
                let r = buf.withUnsafeMutableBytes { read(b.fd, $0.baseAddress!, 4096) }
                if r <= 0 { break }
                acc += buf[0..<r]
                if ch != nil && acc.count >= 1 + 2 + SessionSuite.m2Length { break }
            }
            return acc
        }
        out = got
        return (ch, out)
    }

    func testOfferEncodeParse() {
        let o = SessionSuite.encodeOffer([SessionSuite.name, "Other_suite"])
        let p = SessionSuite.parseOffer(o)
        XCTAssertEqual(p?.names, [SessionSuite.name, "Other_suite"])
        XCTAssertEqual(p?.consumed, o.count)
        XCTAssertEqual(SessionSuite.parseOffer(o + [9, 9])?.consumed, o.count, "trailing bytes are M1's, not the offer's")
    }

    func testOfferMalformedCases() {
        let rows: [(String, [UInt8])] = [
            ("wrong prefix", [0x45, 0x43, 0x54, 0x01, 1, 1, 0x41]),
            ("wrong version", [0x45, 0x43, 0x53, 0x02, 1, 1, 0x41]),
            ("n = 0", [0x45, 0x43, 0x53, 0x01, 0]),
            ("n = 17", offer(Array(repeating: [0x41], count: 17))),
            ("name of length 0", offer([[]])),
            ("name of length 65", offer([[UInt8](repeating: 0x41, count: 65)])),
            ("name byte 0x20", offer([[0x41, 0x20]])),
            ("name byte 0x7F", offer([[0x41, 0x7F]])),
            ("duplicate name", offer([suite, suite])),
            ("truncated offer", Array(offer([suite]).dropLast(3))),
        ]
        for (what, b) in rows { XCTAssertNil(SessionSuite.parseOffer(b), what) }
        XCTAssertNotNil(SessionSuite.parseOffer(offer([[UInt8](repeating: 0x41, count: 64)])), "a 64-byte name is admitted")
        XCTAssertNotNil(SessionSuite.parseOffer(offer((0..<16).map { [0x41, UInt8(0x41 + $0)] })), "16 names are admitted")
    }

    /// A malformed flight 1 is closed with NO byte (§4.0).
    func testMalformedFlightOneIsClosedWithNoByte() async throws {
        let m1 = [UInt8](repeating: 0x09, count: SessionSuite.m1Length)
        let rows: [(String, [UInt8])] = [
            ("n = 0", [0x45, 0x43, 0x53, 0x01, 0]),
            ("duplicate name", offer([suite, suite]) + [0x04, 0xC0] + m1),
            ("name byte 0x20", offer([[0x41, 0x20]])),
            ("truncated offer", Array(offer([suite]).dropLast(3))),
        ]
        for (what, b) in rows {
            let (ch, out) = try await respondTo(b)
            XCTAssertNil(ch, what)
            XCTAssertEqual(out, [], "\(what): the responder wrote a byte")
        }
    }

    /// PLANT S2. A stream that is not this protocol is refused at its FIRST byte: one byte
    /// suffices, without waiting for more (the test does not end its direction).
    func testNotThisProtocolIsRefusedAtItsFirstByte() async throws {
        let (ch, out) = try await respondTo([0x47], thenShutdown: false)
        XCTAssertNil(ch)
        XCTAssertEqual(out, [])
    }

    /// PLANT S3. Under a supported offer[0], an M1 of the wrong length is malformed.
    func testWrongLengthM1IsClosedWithNoByte() async throws {
        for n in [SessionSuite.m1Length - 1, SessionSuite.m1Length + 1] {
            let (ch, out) = try await respondTo(offer([suite]) + SessionChannel.len16(n) + [UInt8](repeating: 1, count: n))
            XCTAssertNil(ch, "M1 of \(n) bytes")
            XCTAssertEqual(out, [], "M1 of \(n) bytes: the responder wrote a byte")
        }
    }

    /// Under an unsupported offer[0] the responder skips M1 by its len16 and answers a retry
    /// `k` naming the first offered suite it supports — or 0xFF and close if there is none.
    func testUnsupportedFirstSuiteGetsRetryOrRefusal() async throws {
        let junk = [UInt8](repeating: 2, count: 10)
        let (ch, out) = try await respondTo(offer([Array("X_suite".utf8), suite]) + SessionChannel.len16(10) + junk)
        XCTAssertNil(ch, "the retry's M1′ never came")
        XCTAssertEqual(out, [0x01], "retry under offer[1]")
        let (ch2, out2) = try await respondTo(offer([Array("X_suite".utf8)]) + SessionChannel.len16(10) + junk)
        XCTAssertNil(ch2)
        XCTAssertEqual(out2, [0xFF], "no offered suite is supported")
    }

    /// A retry, end to end: the responder's `k`, then M1′ under `P ‖ k` with fresh ephemerals
    /// — the session comes up with both ends agreeing on `h`.
    func testRetryCompletesUnderTheRetryPrologue() async throws {
        let (a, b) = socketPair()
        defer { a.close(); b.close() }
        let o = offer([Array("X_suite".utf8), suite])
        async let r: SessionChannel? = onBlockingThread { SessionChannel.respond(a, budget: ByteBudget()) }
        let k: UInt8 = 0x01
        let first = await onBlockingThread { () -> [UInt8]? in
            guard b.writeAll(o + SessionChannel.len16(5) + [1, 2, 3, 4, 5]) else { return nil }
            return b.readExact(1).bytes
        }
        XCTAssertEqual(first, [k])
        let hs = NoiseHandshake(role: .initiator, prologue: SessionSuite.prologue(offer: o, retry: k))
        let m1 = try hs.writeM1()
        let reply = await onBlockingThread { () -> [UInt8]? in
            guard b.writeAll(SessionChannel.len16(m1.count) + m1) else { return nil }
            return b.readExact(1 + 2 + SessionSuite.m2Length).bytes
        }
        let rb = try XCTUnwrap(reply)
        XCTAssertEqual(rb[0], 0x00)
        try hs.readM2(Array(rb[3...]))
        let resp = await r
        XCTAssertEqual(resp?.binding, hs.h, "both ends hold the same binding after a retry")
    }

    /// PLANT S4. The initiator aborts on a retry byte (a one-suite offer has no offer[k]),
    /// on 0xFF and on any other byte; its offer is exactly the one suite, never narrowed.
    func testInitiatorAbortsOnAnythingButContinue() async throws {
        for byte: UInt8 in [0x01, 0x0F, 0xFF, 0x7A] {
            let (a, b) = socketPair()
            async let res: Result<SessionChannel, Error> = onBlockingThread { Result { try SessionChannel.initiate(a) } }
            let sent = await onBlockingThread { b.readExact(SessionSuite.encodeOffer([SessionSuite.name]).count + 2 + SessionSuite.m1Length).bytes }
            let o = SessionSuite.encodeOffer([SessionSuite.name])
            XCTAssertEqual(Array((sent ?? []).prefix(o.count)), o, "the offer is the one suite")
            _ = b.writeAll([byte])
            if case .success = await res { XCTFail("the initiator continued after 0x\(String(byte, radix: 16))") }
            a.close(); b.close()
        }
    }

    /// The initiator processes ALL of M2: a tampered M2 (any byte) aborts.
    func testInitiatorAbortsOnATamperedM2() async throws {
        let (a, b) = socketPair()
        defer { a.close(); b.close() }
        async let res: Result<SessionChannel, Error> = onBlockingThread { Result { try SessionChannel.initiate(a) } }
        let o = SessionSuite.encodeOffer([SessionSuite.name])
        let flight = await onBlockingThread { b.readExact(o.count + 2 + SessionSuite.m1Length).bytes }
        let m1 = Array(try XCTUnwrap(flight)[(o.count + 2)...])
        let hs = NoiseHandshake(role: .responder, prologue: SessionSuite.prologue(offer: o))
        try hs.readM1(m1)
        var m2 = try hs.writeM2()
        m2[SessionSuite.m2Length - 1] ^= 0x01
        _ = b.writeAll([0x00] + SessionChannel.len16(m2.count) + m2)
        if case .success = await res { XCTFail("the initiator accepted a tampered M2") }
    }

    /// Exact lengths, and a full session over a socketpair agrees on `h`.
    func testLengthsAndAgreement() async throws {
        let (resp, ini) = try await sessionPair()
        defer { resp.close(); ini.close() }
        XCTAssertEqual(resp.binding, ini.binding)
        XCTAssertEqual(resp.binding.count, 32)
        let hs = NoiseHandshake(role: .initiator, prologue: [])
        XCTAssertEqual(try hs.writeM1().count, 1216)
    }

    /// PLANT S7. Every handshake generates fresh ephemerals: two M1s never share `e` or `ek`.
    func testEphemeralsAreFreshPerHandshake() throws {
        let a = try NoiseHandshake(role: .initiator, prologue: []).writeM1()
        let b = try NoiseHandshake(role: .initiator, prologue: []).writeM1()
        XCTAssertNotEqual(Array(a[0..<32]), Array(b[0..<32]), "the X25519 ephemeral was reused")
        XCTAssertNotEqual(Array(a[32...]), Array(b[32...]), "the ML-KEM encapsulation key was reused")
    }

    /// The FIPS 203 §7.2 encapsulation-key check: a coefficient ≥ q fails, and the responder
    /// closes with no byte.
    func testEncapsulationKeyCheck() async throws {
        let hs = NoiseHandshake(role: .initiator, prologue: SessionSuite.prologue(offer: SessionSuite.encodeOffer([SessionSuite.name])))
        var m1 = try hs.writeM1()
        // ek starts at byte 32; its first 12-bit coefficient = b0 | (b1 & 0x0F) << 8. 0xFFF ≥ 3329.
        m1[32] = 0xFF; m1[33] |= 0x0F
        let (ch, out) = try await respondTo(SessionSuite.encodeOffer([SessionSuite.name]) + SessionChannel.len16(m1.count) + m1)
        XCTAssertNil(ch, "an encapsulation key failing §7.2 was encapsulated to")
        XCTAssertEqual(out, [], "the responder wrote a byte")
    }

    // MARK: - transport messages

    /// A DATA with an empty body is well-formed (17 bytes of ciphertext); frames cross split
    /// across messages and several to a message; CLOSE at a boundary is the direction closing.
    func testTransportCarriesTheFrameStream() async throws {
        let (resp, ini) = try await sessionPair()
        defer { resp.close(); ini.close() }
        resp.budget.disarm()   // as establishment does: past §4.10(g)'s pre-establishment bound
        let big = [UInt8](repeating: 0x33, count: 200_000)        // spans four DATA messages
        let two = Wire.frame([0xA0]) + Wire.frame([0xA1])           // two frames, one message
        async let wrote: Bool = onBlockingThread {
            ini.writeMessageForTesting(type: SessionSuite.typeData, body: []) && ini.writeFrame(big)
                && ini.writeMessageForTesting(type: SessionSuite.typeData, body: two) && ini.writeClose()
        }
        guard case let .frame(f1) = try await readFrameBounded(resp, "read") else { return XCTFail("big frame") }
        XCTAssertEqual(f1, big)
        guard case let .frame(f2) = try await readFrameBounded(resp, "read"), f2 == [0xA0] else { return XCTFail("frame 2") }
        guard case let .frame(f3) = try await readFrameBounded(resp, "read"), f3 == [0xA1] else { return XCTFail("frame 3") }
        guard case .closeReceived = try await readFrameBounded(resp, "read") else { return XCTFail("CLOSE") }
        let w = await wrote
        XCTAssertTrue(w)
        XCTAssertFalse(ini.writeFrame([0xA0]), "a frame was written after CLOSE in that direction")
    }

    /// PLANT S5. Every malformed message ends the session with no byte: a failed tag, a
    /// ciphertext shorter than 17, an unknown type, a CLOSE with a body, anything after CLOSE.
    func testMalformedMessagesEndTheSession() async throws {
        let rows: [(String, (SessionChannel) -> Void)] = [
            ("tampered ciphertext", { ini in
                _ = ini.writeRawForTesting(SessionChannel.len16(20) + [UInt8](repeating: 0x5A, count: 20)) }),
            ("ciphertext of 16 bytes", { ini in
                _ = ini.writeRawForTesting(SessionChannel.len16(16) + [UInt8](repeating: 0x5A, count: 16)) }),
            ("unknown type 0x03", { ini in _ = ini.writeMessageForTesting(type: 0x03, body: []) }),
            ("CLOSE with a body", { ini in _ = ini.writeMessageForTesting(type: SessionSuite.typeClose, body: [0]) }),
        ]
        for (what, plant) in rows {
            let (resp, ini) = try await sessionPair()
            plant(ini)
            guard case .failed = try await readFrameBounded(resp, "read") else { XCTFail(what); continue }
            resp.close(); ini.close()
        }
        // Anything after CLOSE in that direction.
        let (resp, ini) = try await sessionPair()
        defer { resp.close(); ini.close() }
        _ = ini.writeMessageForTesting(type: SessionSuite.typeClose, body: [])
        _ = ini.writeMessageForTesting(type: SessionSuite.typeData, body: [1])
        guard case .closeReceived = try await readFrameBounded(resp, "read") else { return XCTFail("CLOSE") }
        guard case .failed = try await readFrameBounded(resp, "read") else { return XCTFail("data after CLOSE was read") }
    }

    /// PLANT S6. Sealing or opening at nonce 2⁶⁴ − 1 fails.
    func testNonceMaxIsRefused() throws {
        var c = NoiseCipher(key: [UInt8](repeating: 7, count: 32))
        c.setNonceForTesting(UInt64.max - 1)
        let ct = try c.encrypt(ad: [], [1])
        XCTAssertEqual(c.n, UInt64.max)
        XCTAssertThrowsError(try c.encrypt(ad: [], [1])) { XCTAssertEqual($0 as? SessionError, .nonceExhausted) }
        var d = NoiseCipher(key: [UInt8](repeating: 7, count: 32))
        d.setNonceForTesting(UInt64.max)
        XCTAssertThrowsError(try d.decrypt(ad: [], ct)) { XCTAssertEqual($0 as? SessionError, .nonceExhausted) }
    }

    /// The per-direction nonce counts messages: a message replayed (sealed again at an old
    /// nonce) fails at the receiver.
    func testReplayedMessageFails() async throws {
        let (resp, ini) = try await sessionPair()
        defer { resp.close(); ini.close() }
        XCTAssertTrue(ini.writeFrame([0xA0]))
        guard case .frame = try await readFrameBounded(resp, "read") else { return XCTFail("first") }
        ini.setSendNonceForTesting(0)
        XCTAssertTrue(ini.writeFrame([0xA0]))
        guard case .failed = try await readFrameBounded(resp, "read") else { return XCTFail("a replayed message was accepted") }
    }

    /// §4.10(g): bytes before establishment are bounded; past the bound the session ends.
    func testPreEstablishmentByteBound() async throws {
        let (resp, ini) = try await sessionPair()
        defer { resp.close(); ini.close() }
        let chunk = [UInt8](repeating: 1, count: SessionBounds.maxDataBody)
        async let ok: Bool = onBlockingThread { () -> Bool in
            for _ in 0..<2 { if !ini.writeMessageForTesting(type: SessionSuite.typeData, body: chunk) { return false } }
            return true
        }
        let r = try await readFrameBounded(resp, "read")
        resp.close()
        _ = await ok
        guard case .failed(let e) = r else { return XCTFail("the bound did not end the session") }
        XCTAssertEqual(e, .boundExceeded("pre-establishment bytes"))
    }
}
