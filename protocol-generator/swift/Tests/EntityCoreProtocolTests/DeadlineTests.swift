// DeadlineTests.swift — R-h of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: GUIDE-CONFORMANCE
// §7a.1b's `deadline_ms` on dispatch-outbound, enforced at the REQUEST layer (core
// §6.11(c); CONFORMANCE-MATRIX fn ¹⁴(b), at 0 of 46 before this). This peer had no
// outbound per-request deadline at all: every outbound waited for a reply or the close.
//
// Three layers, each with its own rows:
//   - transport: `Connection.originate(_:deadlineMs:)` over a socketpair, the test
//     playing a remote that answers late or never;
//   - handler: parameter validation, the deadline reaching the seam, expiry → 503;
//   - end to end: a signed dispatch-outbound whose reentry the remote never answers.
// Every call that could hang is BOUNDED, so a regression fails by name.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class DeadlineTests: XCTestCase {

    // MARK: - transport

    /// A Connection on one end of a socketpair; the remote end answers each EXECUTE it
    /// reads after `delay(requestID, arrivalIndex)` milliseconds, or never on `nil`.
    final class Remote: @unchecked Sendable {
        let conn: Connection
        let raw: SessionChannel
        let peer: Peer
        init(delay: @escaping @Sendable (String, Int) -> UInt32?) async throws {
            peer = try await Peer(seed: Array(repeating: 0xB1, count: 32))
            let (a, b) = try await sessionPair()
            conn = Connection(channel: a, peer: peer, connID: 800, role: .responder)
            raw = b
            await conn.markEstablishedForTesting(remote: testRemote)
            await conn.start()
            let raw = self.raw
            Thread.detachNewThread {
                var n = 0
                while case let .frame(bytes) = raw.readFrame() {
                    guard let env = try? Wire.decodeEnvelope(bytes), env.root.type == Wire.executeType else { continue }
                    let id = env.root.data.textAt("request_id") ?? ""
                    let i = n; n += 1
                    guard let ms = delay(id, i), let resp = try? responseBytes(id, name: env.name) else { continue }
                    Thread.detachNewThread { usleep(ms * 1000); _ = raw.writeFrame(resp) }
                }
            }
        }
        func close() async { await conn.abort(); raw.close() }

        /// originate with a deadline, bounded; answers (outcome, elapsed seconds).
        func call(_ id: String, deadlineMs: UInt64?, within: Double) async throws -> (Result<UInt64?, Error>, Double) {
            let conn = self.conn
            let start = Date()
            let bytes = try bareExecute(id)
            let r: Result<UInt64?, Error>
            do {
                let env = try await bounded(within, "originate \(id)") {
                    try await conn.originate(bytes, deadlineMs: deadlineMs)
                }
                r = .success(env.root.data.uintAt("status"))
            } catch { r = .failure(error) }
            return (r, Date().timeIntervalSince(start))
        }
    }

    func isTimeout(_ r: Result<UInt64?, Error>) -> Bool {
        if case .failure(let e) = r, let o = e as? OutboundError, o == .recvTimeout { return true }
        return false
    }

    // (1) the anti-vacuity control: a call at D to a target that never answers times
    // out NEAR D with recvTimeout, and leaves no pending entry behind.
    // PLANT H1: ignore `deadlineMs` in `awaitReply` (the call then hangs; the bound fails it).
    // PLANT H2: `expire` removes the entry but never resumes it (same hang).
    func testDeadlineExpiresNearD() async throws {
        let rm = try await Remote(delay: { _, _ in nil })
        defer { Task { await rm.close() } }
        let (r, el) = try await rm.call("rh-1", deadlineMs: 150, within: 3)
        XCTAssertTrue(isTimeout(r), "want recvTimeout, got \(r)")
        XCTAssertGreaterThanOrEqual(el, 0.15, "expired before its deadline")
        XCTAssertLessThan(el, 1.15, "expired long after its deadline")
        let left = await rm.conn.pendingCount
        XCTAssertEqual(left, 0, "an expired call left its pending entry — a late reply would be mis-routed")
    }

    // R-h′ (SWEEP-RECIPE-0.8.3.13-to-0.8.3.19): THE REGISTRATION RACE. The pending entry
    // is registered on the actor, inside the continuation body, before the call can
    // suspend — so a deadline that fires at once still finds it. Every other row here
    // uses ≥ 50 ms, which an async registration hop always beats, so a plant moving the
    // registration into one SURVIVED them all. A 0 ms timer (reachable in-process; the
    // wire's parse refuses 0) and a 1 ms timer, many times each, against a remote that
    // never answers: each must expire, and leave no pending entry.
    // PLANT H1′ (R-h′; not the H1 above): register via `Task { await self.register(...) }`
    // from the continuation body — the 0 ms timer then expires an absent entry and the
    // call hangs; the per-call bound fails it by name (caught at call 0, 3 runs of 3).
    // The 0 ms arm is what discriminates, and only because the timer is actor-isolated
    // and skips its sleep at 0: with the earlier `[weak self]` (non-isolated) timer this
    // row SURVIVED the plant — the hop's job reached the actor before the expiry's.
    func testImmediateDeadlineStillFindsItsEntry() async throws {
        let rm = try await Remote(delay: { _, _ in nil })
        defer { Task { await rm.close() } }
        for i in 0..<40 {
            let ms: UInt64 = i % 2 == 0 ? 0 : 1
            let (r, _) = try await rm.call("rh-imm-\(i)", deadlineMs: ms, within: 2)
            XCTAssertTrue(isTimeout(r), "call \(i), deadline \(ms) ms: want recvTimeout, got \(r)")
            let left = await rm.conn.pendingCount
            XCTAssertEqual(left, 0, "call \(i), deadline \(ms) ms left a pending entry")
            if !isTimeout(r) || left != 0 { break }
        }
    }

    // The ms → ns conversion SATURATES: above ~1.8e13 ms the product overflows UInt64,
    // and `&*` wrapped it to a SHORT sleep. Unreachable from the wire (600 000 ms ceiling
    // at the parse); `originate` takes any UInt64 in-process.
    // PLANT HS (R-h′): restore `ms &* 1_000_000` in `deadlineNanoseconds`.
    func testDeadlineConversionSaturates() {
        XCTAssertEqual(Connection.deadlineNanoseconds(250), 250_000_000)
        XCTAssertEqual(Connection.deadlineNanoseconds(Peer.maxDeadlineMs), Peer.maxDeadlineMs * 1_000_000)
        let firstOverflow = UInt64.max / 1_000_000 + 1
        XCTAssertEqual(Connection.deadlineNanoseconds(firstOverflow), UInt64.max, "an overflowing deadline wrapped")
        XCTAssertEqual(Connection.deadlineNanoseconds(UInt64.max), UInt64.max, "an overflowing deadline wrapped")
    }

    // (2) THE DISCRIMINATOR: two staggered deadlines on ONE connection, the second
    // answered BETWEEN them — the first expires near its own deadline, the second
    // succeeds. PLANT H3: one connection-wide deadline (a single timer, re-armed by each
    // new call, that expires every pending call) — the first then expires at the
    // SECOND's deadline, or the second is killed by the first's.
    func testStaggeredDeadlinesAreIndependent() async throws {
        let rm = try await Remote(delay: { id, _ in id == "rh-late" ? 600 : nil })
        defer { Task { await rm.close() } }
        async let short = rm.call("rh-short", deadlineMs: 200, within: 5)
        try await Task.sleep(nanoseconds: 30_000_000)
        async let late = rm.call("rh-late", deadlineMs: 3000, within: 5)
        let (s, sEl) = try await short
        let (l, _) = try await late
        XCTAssertTrue(isTimeout(s), "the short-deadline call did not expire: \(s)")
        XCTAssertLessThan(sEl, 1.5, "the short-deadline call expired at \(sEl)s — its deadline is not its own")
        guard case .success(let st) = l else { return XCTFail("the answered call failed: \(l) — the first call's deadline killed it") }
        XCTAssertEqual(st, 200)
    }

    // A late reply to an expired call is DROPPED, and the connection keeps working.
    // PLANT H4 (double resume): `expire` resumes WITHOUT removing the entry — the late
    // reply then resumes the same continuation a second time (a trap, which reddens the
    // whole run).
    func testLateReplyIsDroppedAndTheConnectionServes() async throws {
        let rm = try await Remote(delay: { id, _ in id == "rh-gone" ? 300 : (id == "rh-next" ? 10 : nil) })
        defer { Task { await rm.close() } }
        let (r, _) = try await rm.call("rh-gone", deadlineMs: 50, within: 3)
        XCTAssertTrue(isTimeout(r), "precondition: the 50ms call must expire, got \(r)")
        try await Task.sleep(nanoseconds: 450_000_000)   // the late reply lands
        let left = await rm.conn.pendingCount
        XCTAssertEqual(left, 0, "the pending table holds an entry after a late reply")
        let (next, _) = try await rm.call("rh-next", deadlineMs: nil, within: 3)
        guard case .success(let st) = next else { return XCTFail("the connection stopped serving: \(next)") }
        XCTAssertEqual(st, 200)
    }

    // The timer is the CALL's: a completed call's timer cannot expire a later call that
    // reuses its request_id. PLANT H5: drop the token check and the cancel-on-return
    // (a timer keyed by request_id alone that outlives its call).
    func testACompletedCallsTimerDoesNotExpireALaterCall() async throws {
        let rm = try await Remote(delay: { _, i in i == 0 ? 20 : 500 })
        defer { Task { await rm.close() } }
        let (a, _) = try await rm.call("rh-reuse", deadlineMs: 250, within: 3)
        guard case .success = a else { return XCTFail("precondition: the first call is answered at 20ms: \(a)") }
        let (b, _) = try await rm.call("rh-reuse", deadlineMs: nil, within: 3)
        guard case .success(let st) = b else { return XCTFail("a finished call's deadline expired a later call: \(b)") }
        XCTAssertEqual(st, 200)
    }

    // MARK: - handler

    final class SeamRecorder: @unchecked Sendable {
        var calls: [UInt64?] = []
        var expire = false
        var broken = false
    }

    /// Call dispatch-outbound's body directly with `deadline_ms = deadline` (absent on
    /// nil) and a recording seam.
    func handlerCall(_ deadline: CBORValue?, _ seam: SeamRecorder) async throws -> (UInt64?, String?) {
        let p = try await Peer(seed: Array(repeating: 0xB2, count: 32), conformanceHandlers: true)
        let own = await p.validateOwnGrant(pattern: "system/validate/dispatch-outbound")
        let grant = try XCTUnwrap(own, "precondition: dispatch-outbound's own grant validates")
        var fields: [(String, CBORValue)] = [
            ("target", .text("system/validate/echo")), ("operation", .text("echo")),
            ("value", .textMap([("x", .uint(1))])),
        ]
        if let deadline { fields.append(("deadline_ms", deadline)) }
        let exec = try Wire.buildExecute(requestID: "rh", uri: "system/validate/dispatch-outbound", operation: "dispatch",
                                         params: try Model.make(type: "primitive/any", data: .textMap(fields)))
        let outbound: OutboundDispatch = { _, d in
            seam.calls.append(d)
            if seam.expire { throw OutboundError.recvTimeout }
            if seam.broken { throw SocketError.cannotConnect }
            return try Wire.decodeEnvelope(try responseBytes("rh-reentry"))
        }
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/validate/dispatch-outbound",
                                 suffix: "", resourceTarget: nil, callerIdentityHash: nil, callerCapability: nil,
                                 handlerGrant: grant, serveBound: nil, outbound: outbound)
        let r = try await p.dispatchOutboundHandler(operation: "dispatch", requestID: "rh", ctx: ctx)
        return (r.entity.data.uintAt("status"), r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    // (3)+(4) 0, a non-integer, a negative, and a value above the ceiling are 400
    // invalid_params, and NOTHING is sent. The ceiling itself is honoured.
    // PLANT H6: clamp an over-ceiling value to the ceiling instead of refusing it.
    func testInvalidDeadlinesAreRefused() async throws {
        let bad: [(String, CBORValue)] = [
            ("zero", .uint(0)), ("text", .text("250")), ("negative", .nint(0)),
            ("float", .float(250.0)), ("over-ceiling", .uint(Peer.maxDeadlineMs + 1)),
        ]
        for (name, v) in bad {
            let seam = SeamRecorder()
            let r = try await handlerCall(v, seam)
            XCTAssertEqual(r.0, 400, "deadline_ms \(name): \(r.1 ?? "")")
            XCTAssertEqual(r.1, "invalid_params", "deadline_ms \(name)")
            XCTAssertTrue(seam.calls.isEmpty, "deadline_ms \(name): the request was SENT")
        }
        let seam = SeamRecorder()
        let ok = try await handlerCall(.uint(Peer.maxDeadlineMs), seam)
        XCTAssertEqual(ok.0, 200, "the ceiling itself must be honoured: \(ok.1 ?? "")")
        XCTAssertEqual(seam.calls, [Peer.maxDeadlineMs])
    }

    // The deadline reaches the seam UNCHANGED; absent, the seam gets none.
    // PLANT H7: ignore `deadline_ms` (pass nil to the seam).
    func testDeadlineReachesTheSeam() async throws {
        let seam = SeamRecorder()
        let r = try await handlerCall(.uint(250), seam)
        XCTAssertEqual(r.0, 200, "\(r.1 ?? "")")
        XCTAssertEqual(seam.calls, [250])
        let none = SeamRecorder()
        let r2 = try await handlerCall(nil, none)
        XCTAssertEqual(r2.0, 200, "absent deadline_ms changed behaviour: \(r2.1 ?? "")")
        XCTAssertEqual(none.calls, [nil])
    }

    // Expiry surfaces as 503 recv_timeout. PLANT H8: drop the `recvTimeout` catch (the
    // error then reaches `invokeHandler`'s generic 500).
    func testExpirySurfacesAsRecvTimeout() async throws {
        let seam = SeamRecorder(); seam.expire = true
        let r = try await handlerCall(.uint(250), seam)
        XCTAssertEqual(r.0, 503); XCTAssertEqual(r.1, "recv_timeout")
    }

    // §6.12: the reentry connection closing before the response is 503
    // connection_broken (2026-10-05). PLANT: drop the `cannotConnect` catch (the error
    // then reaches `invokeHandler`'s generic 500 internal_error, as it did before).
    func testClosedSeamSurfacesAsConnectionBroken() async throws {
        let seam = SeamRecorder(); seam.broken = true
        let r = try await handlerCall(.uint(250), seam)
        XCTAssertEqual(r.0, 503); XCTAssertEqual(r.1, "connection_broken")
    }

    // MARK: - end to end

    // A signed dispatch-outbound with deadline_ms, whose reentry the remote never
    // answers, comes back 503 recv_timeout near the deadline — through the real
    // transport seam. PLANT H9: `makeOutbound` drops the deadline (passes nil).
    func testDispatchOutboundWithDeadlineTimesOutEndToEnd() async throws {
        let f = try await ReentryFixture()
        defer { Task { await f.close() } }
        try await f.send(try f.requestDispatchOutbound("rh-e2e", deadlineMs: .uint(200)), "send dispatch-outbound")
        let reentry = try await readRemote(f.remote, within: 5, "the reentry EXECUTE")
        XCTAssertEqual(reentry?.type, Wire.executeType, "precondition: the peer originated the reentry (got \(String(describing: reentry)))")
        let resp = try await readRemote(f.remote, within: 3, "the dispatch-outbound response")
        XCTAssertEqual(resp?.requestID, "rh-e2e")
        XCTAssertEqual(resp?.status, 503, "\(resp?.code ?? "")")
        XCTAssertEqual(resp?.code, "recv_timeout")
    }
}
