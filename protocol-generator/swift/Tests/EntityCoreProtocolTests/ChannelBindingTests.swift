// ChannelBindingTests.swift — the `plain` and `tls13` channel bindings (ENTITY-CHANNEL-PLAIN.md
// 1.0, ENTITY-CHANNEL-TLS13.md 1.0, vendored at spec-data/v0.8.3.28/channels/), each row from
// its document's rules and its §7 / §6 conformance list. `ecs` keeps SessionLayerTests and
// SessionKATTests.
//
//   PLAIN  P1 the known-answer vector (§2) · P2 the opening, the binding value at both ends,
//          frames split at 65,534 (§1, §2) · P3 "ECP" at a responder that has not enabled
//          plain → closed with no byte (§4 rule 3, §7) · P4 a foreign opening closed at the
//          FIRST byte that fits no served binding, and "ECP" at an `ecs` responder at the third
//          (§2, core §4.0a) · P5 an `ecs` dialer whose connection fails never redials plain
//          (§4 rule 2, §7) · P6 a responder proof from an earlier plain connection fails (C-0)
//   TLS13  T1 the handshake, the exporter at both ends, the hybrid group, frames split at
//          65,534 · T2 a classical-only responder → no channel · T3 a completed classical
//          handshake → ended by the post-handshake check, at either end (§2) · T4 ALPN absent
//          or different → no channel (§2) · T5 no resumption and no early data (§2) · T6 the
//          exporter is RFC 8446 §7.5's WITH Hash("") (F104), recomputed independently from the
//          stack's own key log · T7 the shared vector's exporter (two independent stacks, F104)
//          reproduced with this stack's KDF and independently
//   both   B1 the interop check's 24 rows (CHECKS.md) against this peer's own host, per binding,
//          every row PASS (not only the exit status)
//   TLS13  T8 §4.10 (g) / TLS13 §1: every byte the responder reads before establishment is
//          charged, from the handshake's FIRST byte — the budget equals a relay's count

import XCTest
import Foundation
import Crypto
import CTLS13
#if canImport(Glibc)
import Glibc
#endif
@testable import EntityCoreProtocol

/// A kept TLS session pointer, carried into a handshake's prepare hook.
final class SessionBox: @unchecked Sendable {
    let p: UnsafeMutableRawPointer?
    init(_ p: UnsafeMutableRawPointer?) { self.p = p }
}

final class ChannelBindingTests: XCTestCase {

    func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
    func unhex(_ s: String) -> [UInt8] {
        var out: [UInt8] = []; var i = s.startIndex
        while i < s.endIndex { let j = s.index(i, offsetBy: 2); out.append(UInt8(s[i..<j], radix: 16)!); i = j }
        return out
    }

    // MARK: - plain

    func testP1KnownAnswerVector() {
        let v = PlainChannel.bindingValue(ri: [UInt8](repeating: 0x00, count: 32), rr: [UInt8](repeating: 0x01, count: 32))
        XCTAssertEqual(hex(v), "917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5")
    }

    /// Both ends of a socketpair; a failed end closes its socket so the other never hangs.
    func pair(serving: Set<ChannelBinding>, tls: TLSContext? = nil, dial: @escaping @Sendable (Socket) throws -> SessionChannel)
        async -> (SessionChannel?, Result<SessionChannel, Error>) {
        let (a, b) = socketPair()
        async let r: SessionChannel? = onBlockingThread {
            let c = SessionChannel.respond(a, budget: ByteBudget(), serving: serving, tls: tls)
            if c == nil { a.close() }
            return c
        }
        async let i: Result<SessionChannel, Error> = onBlockingThread {
            let r = Result { try dial(b) }
            if case .failure = r { b.close() }
            return r
        }
        return await (r, i)
    }

    func roundTrip(_ x: SessionChannel, _ y: SessionChannel, size: Int) async throws {
        let payload = [UInt8]((0..<size).map { UInt8($0 & 0xFF) })
        let body = try Wire.encodeEnvelope(root: try Model.make(type: "primitive/any", fields: [("p", .bytes(payload))]))
        XCTAssertTrue(x.writeFrame(body))
        guard case let .frame(got) = try await readFrameBounded(y, "a \(size)-byte frame") else { return XCTFail("no frame") }
        XCTAssertEqual(got, body)
    }

    func testP2OpeningBindingValueAndFrames() async throws {
        let (r, i) = await pair(serving: [.plain]) { try SessionChannel.initiatePlain($0) }
        let resp = try XCTUnwrap(r), ini = try i.get()
        XCTAssertEqual(resp.channel, .plain); XCTAssertEqual(ini.channel, .plain)
        XCTAssertEqual(resp.binding, ini.binding, "both ends compute one binding value")
        XCTAssertEqual(resp.binding.count, 32)
        XCTAssertNil(resp.suite, "plain has no suite")
        XCTAssertEqual(ChannelBinding.plain.maxDataBody, 65_534)
        // §4.10 (g)'s pre-establishment budget is armed on the responder until the session
        // establishes; this row is about the channel, so disarm it as establishment would.
        resp.budget.disarm()
        try await roundTrip(ini, resp, size: 70_000)   // spans two DATA messages
        try await roundTrip(resp, ini, size: 10)
        resp.close(); ini.close()
    }

    func testP3PlainIsAcceptedOnlyByConfiguration() async throws {
        let (r, i) = await pair(serving: [.ecs, .tls13], tls: try TLSContext.make(server: true)) {
            try SessionChannel.initiatePlain($0)
        }
        XCTAssertNil(r, "a responder that has not enabled plain refuses \"ECP\"")
        guard case .failure(let e) = i else { return XCTFail("the dial succeeded") }
        XCTAssertEqual(e as? SessionError, .refusedByResponder, "closed with no byte: \(e)")
    }

    /// The responder decides at the first byte that fits nothing it serves — it does not wait.
    func refusedAfter(_ bytes: [UInt8], serving: Set<ChannelBinding>) async throws -> Bool {
        let (a, b) = socketPair()
        defer { b.close() }
        XCTAssertTrue(b.writeAll(bytes))
        let tls = serving.contains(.tls13) ? try TLSContext.make(server: true) : nil
        let r = try await bounded(5, "the responder decides on \(bytes)") {
            await onBlockingThread { SessionChannel.respond(a, budget: ByteBudget(), serving: serving, tls: tls) == nil }
        }
        a.close()
        return r
    }

    func testP4AForeignOpeningIsClosedAtTheFirstByteThatFitsNoBinding() async throws {
        let all: Set<ChannelBinding> = [.ecs, .tls13, .plain]
        let get = try await refusedAfter(Array("G".utf8), serving: all)
        XCTAssertTrue(get, "an HTTP request line: closed at its first byte")
        let ex = try await refusedAfter(Array("ECX".utf8), serving: all)
        XCTAssertTrue(ex, "\"EC\" then a third byte that is neither S nor P")
        let ecp = try await refusedAfter(Array("ECP".utf8), serving: [.ecs])
        XCTAssertTrue(ecp, "an ecs responder refuses \"ECP\" at its third byte")
        let tls = try await refusedAfter([0x16], serving: [.ecs, .plain])
        XCTAssertTrue(tls, "a TLS ClientHello at a listener that serves no tls13")
    }

    func testP5AnECSDialerNeverRedialsPlain() async throws {
        let listener = try Listener(port: 0)
        let port = listener.port
        let seen = Task.detached { () -> [[UInt8]] in
            var openings: [[UInt8]] = []
            // Accept every connection the dialer makes within the window; record its opening.
            while true {
                guard let s = try? await bounded(1.5, "accept", { await onBlockingThread { listener.accept() } }) else { break }
                openings.append(await onBlockingThread { s.readSome(3) } ?? [])
                s.close()   // the ecs connection fails: closed with no byte
            }
            return openings
        }
        let me = try Identity(seed: Array(repeating: 0x71, count: 32))
        do {
            _ = try await PeerClient.connect(to: port, binding: .ecs, expecting: me.peerID, identity: me)
            XCTFail("the dial succeeded against a closing listener")
        } catch {}
        let openings = await seen.value
        listener.close()
        XCTAssertEqual(openings.count, 1, "exactly one connection: no redial")
        XCTAssertEqual(openings.first, Array("ECS".utf8), "and it was ecs")
    }

    func testP6AResponderProofFromAnEarlierPlainConnectionFails() async throws {
        let (r1, i1) = await pair(serving: [.plain]) { try SessionChannel.initiatePlain($0) }
        let (r2, i2) = await pair(serving: [.plain]) { try SessionChannel.initiatePlain($0) }
        let c1 = try i1.get(), c2 = try i2.get()
        XCTAssertNotEqual(c1.binding, c2.binding, "each connection's binding value is fresh (C-0)")
        let p = try await Peer(seed: Array(repeating: 0x72, count: 32))
        let pid = await p.localPeerID
        let first1 = try Wire.decodeEnvelope(try await p.responderFirstFrame(binding: c1.binding, channel: .plain))
        XCTAssertNil(PeerClient.firstFrameDefect(first1, expecting: pid, binding: c1.binding, channel: .plain), "antecedent")
        XCTAssertNotNil(PeerClient.firstFrameDefect(first1, expecting: pid, binding: c2.binding, channel: .plain),
                        "the proof replayed onto a later connection fails the initiator's check")
        XCTAssertNotNil(PeerClient.firstFrameDefect(first1, expecting: pid, binding: c1.binding, channel: .ecs),
                        "and a proof naming plain fails a dialer that dialed ecs")
        for c in [r1, r2, c1, c2] { c?.close() }
    }

    // MARK: - tls13

    func testT1HandshakeExporterAndFrames() async throws {
        let server = try TLSContext.make(server: true)
        let (r, i) = await pair(serving: [.tls13], tls: server) { try SessionChannel.initiateTLS($0) }
        let resp = try XCTUnwrap(r, "the responder's handshake"), ini = try i.get()
        XCTAssertEqual(resp.channel, .tls13)
        XCTAssertEqual(resp.binding, ini.binding, "both ends export one binding value")
        XCTAssertEqual(resp.binding.count, 32)
        let rs = try XCTUnwrap(resp.stream as? TLSStream), cs = try XCTUnwrap(ini.stream as? TLSStream)
        XCTAssertEqual(rs.groupName, "X25519MLKEM768"); XCTAssertEqual(cs.groupName, "X25519MLKEM768")
        XCTAssertEqual(resp.suite, cs.cipherName)
        XCTAssertEqual(ChannelBinding.tls13.maxDataBody, 65_534)
        resp.budget.disarm()   // as establishment would (§4.10 (g))
        try await roundTrip(ini, resp, size: 70_000)
        try await roundTrip(resp, ini, size: 70_000)
        resp.close(); ini.close()
    }

    func testT2AClassicalOnlyResponderGivesNoChannel() async throws {
        let classical = try TLSContext.custom(server: true, groups: "X25519", alpn: ["entity-core/1"])
        let (r, i) = await pair(serving: [.tls13], tls: classical) { try SessionChannel.initiateTLS($0) }
        XCTAssertNil(r)
        guard case .failure = i else { return XCTFail("a channel with a classical-only responder") }
    }

    /// Two raw TLS ends (no listener in between), for rows whose configurations depart from the
    /// binding at one end.
    func rawTLS(server: TLSContext, client: TLSContext, clientPrepare: (@Sendable (OpaquePointer) -> Void)? = nil)
        async -> (Result<TLSStream, Error>, Result<TLSStream, Error>) {
        let (a, b) = socketPair()
        async let s: Result<TLSStream, Error> = onBlockingThread {
            let r = Result { try TLSStream.handshake(a, context: server, budget: ByteBudget(armed: false)) }
            if case .failure = r { a.close() }
            return r
        }
        async let c: Result<TLSStream, Error> = onBlockingThread {
            let r = Result { try TLSStream.handshake(b, context: client, budget: ByteBudget(armed: false), prepare: clientPrepare) }
            if case .failure = r { b.close() }
            return r
        }
        return await (s, c)
    }

    func checkCode(_ r: Result<TLSStream, Error>) -> Int32? {
        if case .failure(let e) = r, case let TLSChannelError.check(c) = e { return c }
        return nil
    }

    func testT3AClassicalOutcomeIsEndedAtEitherEnd() async throws {
        // Initiator: a looser server that prefers classical, a client that also offers it.
        let classicalServer = try TLSContext.custom(server: true, groups: "X25519", alpn: ["entity-core/1"])
        let looseClient = try TLSContext.custom(server: false, groups: "X25519MLKEM768:X25519", alpn: ["entity-core/1"])
        var (s, c) = await rawTLS(server: classicalServer, client: looseClient)
        XCTAssertEqual(checkCode(c), 2, "the initiator reads the negotiated group and ends the connection")
        // Responder: a server that would accept classical, a client that offers only classical.
        let looseServer = try TLSContext.custom(server: true, groups: "X25519MLKEM768:X25519", alpn: ["entity-core/1"])
        let classicalClient = try TLSContext.custom(server: false, groups: "X25519", alpn: ["entity-core/1"])
        (s, c) = await rawTLS(server: looseServer, client: classicalClient)
        XCTAssertEqual(checkCode(s), 2, "the responder reads the negotiated group and ends the connection")
        // Antecedent: both loose ends with the hybrid first agree on the hybrid.
        (s, c) = await rawTLS(server: looseServer, client: looseClient)
        XCTAssertEqual((try? s.get())?.groupName, "X25519MLKEM768", "antecedent")
    }

    func testT4ALPNAbsentOrDifferentGivesNoChannel() async throws {
        let server = try TLSContext.make(server: true)
        for (what, alpn) in [("absent", [String]?.none), ("different", ["h2"])] {
            let client = try TLSContext.custom(server: false, groups: "X25519MLKEM768", alpn: alpn)
            let (r, i) = await pair(serving: [.tls13], tls: server) { try SessionChannel.initiateTLS($0, context: client) }
            XCTAssertNil(r, "ALPN \(what): the responder gives no channel")
            if case .success = i { XCTFail("ALPN \(what): the client got a channel") }
        }
        let noALPNServer = try TLSContext.custom(server: true, groups: "X25519MLKEM768", alpn: nil)
        let (_, c) = await rawTLS(server: noALPNServer, client: try TLSContext.make(server: false))
        XCTAssertEqual(checkCode(c), 3, "a server that selects no protocol: the initiator ends the connection")
    }

    func testT5NoResumptionAndNoEarlyData() async throws {
        // Our responder: a client that keeps tickets gets none it can redeem, and a second
        // handshake offering its session is a full one.
        let server = try TLSContext.make(server: true)
        let keeper = try TLSContext.custom(server: false, groups: "X25519MLKEM768", alpn: ["entity-core/1"],
                                           tickets: true, earlyData: true)
        let (s1, c1) = await rawTLS(server: server, client: keeper)
        let first = try c1.get()
        let firstServer = try s1.get()
        // One byte of application data, read: a NewSessionTicket the server sent precedes it,
        // so the client has processed any ticket before its session is inspected.
        XCTAssertTrue(firstServer.writeAll([0x42]))
        let got = try await bounded(5, "a byte after the handshake") { await onBlockingThread { first.readExact(1).bytes } }
        XCTAssertEqual(got, [0x42])
        let session = first.engineSessionForTesting()
        let kept = SessionBox(session)
        XCTAssertEqual(ec_tls_session_resumable(session), 0, "the responder issued no ticket that could resume")
        let (s2, c2) = await rawTLS(server: server, client: keeper, clientPrepare: { t in _ = ec_tls_set_session(t, kept.p) })
        XCTAssertNoThrow(try s2.get(), "a PSK offered → a full handshake, never refused, never resumed")
        XCTAssertNoThrow(try c2.get())
        ec_tls_session_free(session)
        // Our initiator: against a responder that issues tickets and takes early data, it offers
        // no PSK on the second connection (it keeps no ticket), so nothing resumes.
        let ticketing = try TLSContext.custom(server: true, groups: "X25519MLKEM768", alpn: ["entity-core/1"],
                                              tickets: true, earlyData: true)
        let ours = try TLSContext.make(server: false)
        for n in 1...2 {
            let (s, c) = await rawTLS(server: ticketing, client: ours)
            XCTAssertNoThrow(try s.get(), "connection \(n): not resumed (the check refuses a resumed handshake)")
            XCTAssertNoThrow(try c.get(), "connection \(n)")
        }
    }

    // RFC 8446 §7.1 HKDF-Expand-Label and §7.5's exporter, written here from the RFC with
    // swift-crypto's HKDF/HMAC — an implementation that shares no code with the TLS stack.
    func expandLabel<H: HashFunction>(_ h: H.Type, _ secret: [UInt8], _ label: String, _ ctx: [UInt8], _ n: Int) -> [UInt8] {
        let full = Array("tls13 ".utf8) + Array(label.utf8)
        let info = [UInt8(n >> 8), UInt8(n & 0xFF), UInt8(full.count)] + full + [UInt8(ctx.count)] + ctx
        let out = HKDF<H>.expand(pseudoRandomKey: SymmetricKey(data: secret), info: info, outputByteCount: n)
        return out.withUnsafeBytes { Array($0) }
    }
    func exporter<H: HashFunction>(_ h: H.Type, ems: [UInt8], hashEmptyInDeriveSecret: Bool = true) -> [UInt8] {
        let empty = Array(H.hash(data: [UInt8]()))
        let secret = expandLabel(h, ems, "EXPORTER-Channel-Binding", hashEmptyInDeriveSecret ? empty : [], H.Digest.byteCount)
        return expandLabel(h, secret, "exporter", empty, 32)
    }
    func exporter(hash: String, ems: [UInt8], hashEmptyInDeriveSecret: Bool = true) -> [UInt8] {
        hash == "SHA384" ? exporter(SHA384.self, ems: ems, hashEmptyInDeriveSecret: hashEmptyInDeriveSecret)
                         : exporter(SHA256.self, ems: ems, hashEmptyInDeriveSecret: hashEmptyInDeriveSecret)
    }

    func testT6TheExporterIsRFC8446WithHashEmpty() async throws {
        let server = try TLSContext.make(server: true)
        let logging = try TLSContext.custom(server: false, groups: "X25519MLKEM768", alpn: ["entity-core/1"], keylog: true)
        let (s, c) = await rawTLS(server: server, client: logging)
        let ss = try s.get(), cs = try c.get()
        let ems = unhex(cs.exporterSecretHexForTesting)
        XCTAssertFalse(ems.isEmpty, "precondition: the key log carried EXPORTER_SECRET")
        XCTAssertEqual(ss.exporter, cs.exporter)
        XCTAssertEqual(cs.exporter, exporter(hash: cs.hashName, ems: ems),
                       "the stack's exporter is RFC 8446 §7.5's, recomputed independently (\(cs.cipherName))")
        XCTAssertNotEqual(cs.exporter, exporter(hash: cs.hashName, ems: ems, hashEmptyInDeriveSecret: false),
                          "and is NOT F104's formula (the empty string where §7.5 has Hash(\"\"))")
    }

    func testT7TheSharedVectorsExporter() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let url = root.appendingPathComponent("tools/spike/tls13-vector/tls13-exporter-vector.json")
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let keyLog = try XCTUnwrap((json["key_log"] as? [String: Any])?["responder_haskell"] as? [String: Any])
        let ems = unhex(try XCTUnwrap(keyLog["EXPORTER_SECRET"] as? String))
        let exp = try XCTUnwrap(json["exporter"] as? [String: Any])
        let want = try XCTUnwrap(exp["value_hex"] as? String)
        let stock = try XCTUnwrap(exp["stock_tls_2_4_3_value_hex"] as? String)
        XCTAssertEqual((json["negotiated"] as? [String: Any])?["cipher_suite"] as? String, "TLS_AES_256_GCM_SHA384")
        // (1) independently, from the RFC.
        XCTAssertEqual(hex(exporter(SHA384.self, ems: ems)), want, "RFC 8446 §7.5 over the vector's exporter_master_secret")
        XCTAssertEqual(hex(exporter(SHA384.self, ems: ems, hashEmptyInDeriveSecret: false)), stock, "F104's stock value")
        // (2) with THIS stack's own TLS 1.3 KDF (OpenSSL's TLS13-KDF, as its exporter uses it).
        func label(_ secret: [UInt8], _ l: String, _ ctx: [UInt8], _ n: Int) -> [UInt8] {
            var out = [UInt8](repeating: 0, count: n)
            let ok = out.withUnsafeMutableBufferPointer { o in
                ctx.withUnsafeBufferPointer { c in
                    ec_tls13_expand_label("SHA384", secret, secret.count, l, c.baseAddress, c.count, o.baseAddress, n) }
            }
            XCTAssertEqual(ok, 1)
            return out
        }
        let empty = Array(SHA384.hash(data: [UInt8]()))
        let viaStack = label(label(ems, "EXPORTER-Channel-Binding", empty, 48), "exporter", empty, 32)
        XCTAssertEqual(hex(viaStack), want, "OpenSSL's TLS 1.3 KDF reproduces the vector two independent stacks agree on")
    }

    // MARK: - T8, §4.10 (g) on the tls13 responder

    /// Bytes the relay carried from the initiator to the responder.
    final class ByteCount: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        func add(_ k: Int) { lock.lock(); n += k; lock.unlock() }
        var value: Int { lock.lock(); defer { lock.unlock() }; return n }
    }

    /// §4.10 (g) counts "every byte of the session's input from its first, the channel binding's
    /// own exchange included", and TLS13 §1 says the handshake is counted from its first byte.
    /// A relay between the initiator and the responder counts what the responder was sent; the
    /// responder's budget must equal it after the handshake (so the first byte, which chose the
    /// binding, is in it) AND after a pre-establishment frame (so each record's header and tag
    /// are in it, not only its plaintext). A budget below one handshake ends it with no channel.
    func testT8TheTLSResponderChargesEveryInputByteFromTheFirst() async throws {
        let server = try TLSContext.make(server: true)
        let (a, b) = socketPair()   // responder a  <->  relay b
        let (c, d) = socketPair()   // relay c      <->  initiator d
        let count = ByteCount()
        Thread { while let x = c.readSome(16 * 1024) { count.add(x.count); if !b.writeAll(x) { break } } }.start()
        Thread { while let x = b.readSome(16 * 1024) { if !c.writeAll(x) { break } } }.start()
        defer { for s in [a, b, c, d] { shutdown(s.fd, Int32(SHUT_RDWR)); s.close() } }
        let budget = ByteBudget()
        async let r: SessionChannel? = onBlockingThread { SessionChannel.respond(a, budget: budget, serving: [.tls13], tls: server) }
        async let i: Result<SessionChannel, Error> = onBlockingThread { Result { try SessionChannel.initiateTLS(d) } }
        let (resp, ini) = await (r, i)
        let rs = try XCTUnwrap(resp, "the handshake completed"), cs = try ini.get()
        XCTAssertGreaterThan(budget.usedBytes, 1184, "a hybrid ClientHello alone carries the 1,184-byte ML-KEM share")
        XCTAssertEqual(budget.usedBytes, count.value, "the handshake is charged from its FIRST byte")
        let body = try Wire.encodeEnvelope(root: try Model.make(type: "primitive/any", fields: [("p", .uint(1))]))
        XCTAssertTrue(cs.writeFrame(body))
        guard case .frame = try await readFrameBounded(rs, "a pre-establishment frame") else { return XCTFail("no frame") }
        XCTAssertEqual(budget.usedBytes, count.value, "and every TLS byte after it, record headers and tags included")

        // The bound: a budget smaller than one handshake ends it, with no channel.
        let (e, f) = socketPair()
        defer { e.close(); f.close() }
        async let small: SessionChannel? = onBlockingThread {
            let ch = SessionChannel.respond(e, budget: ByteBudget(limit: 1000), serving: [.tls13], tls: server)
            if ch == nil { shutdown(e.fd, Int32(SHUT_RDWR)) }
            return ch
        }
        async let dial: Result<SessionChannel, Error> = onBlockingThread { Result { try SessionChannel.initiateTLS(f) } }
        let (sr, dr) = await (small, dial)
        XCTAssertNil(sr, "past §4.10 (g)'s bound the handshake ends")
        if case .success = dr { XCTFail("the initiator got a channel from a responder over its budget") }
    }

    // MARK: - B1, the interop check against this peer's own host

    func testB1TheInteropCheckPassesAgainstThisHostOnEveryBinding() async throws {
        let rows = 24   // CHECKS.md §2
        for b in ChannelBinding.allCases {
            let peer = try await Peer(seed: Array(repeating: 0x11, count: 32), seedPolicy: .debugOpen())
            let server = try Server(peer: peer, port: 0, bindings: [b])
            await server.start()
            let port = await server.port
            let addr = b == .ecs ? "127.0.0.1:\(port)" : "\(b.rawValue)://127.0.0.1:\(port)"
            let r = try await bounded(90, "-check \(addr)") { await InteropCheck.runCounted(address: addr) }
            XCTAssertEqual(r.status, 0, "\(b): every check row passes against this host")
            XCTAssertEqual(r.pass, rows, "\(b): all \(rows) rows ran and passed")
            XCTAssertEqual(r.fail, 0, "\(b)")
            await server.stop()
        }
    }
}
