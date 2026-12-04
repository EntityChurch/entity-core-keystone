// BoundedCloseTests.swift — R-j of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: §4.11 (0.8.2.29;
// CONFORMANCE-MATRIX fn ¹⁴(d)) — "where the close is a choice, it is bounded by what it
// costs". With an ADMITTED request in flight, an OVERSIZE refusal MUST NOT close the
// connection: the 413 goes out, the declared body is discarded, the connection keeps
// serving. Idle, the close stays this peer's choice and it takes it (the coordinator's
// option (b): count in-flight requests, drain only when the count is non-zero).
//
// Driven on a live Connection over a socketpair. The in-flight request is a real
// dispatch-outbound whose reentry the test (playing the remote) holds unanswered —
// the "never-answering target" the recipe names. Every read is bounded.
//
// Not driven: the TRUNCATED arm, unchanged and still always closing; its classification
// at the read is ScopeAlgebraTests' socketpair rows.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class BoundedCloseTests: XCTestCase {

    /// Write an oversize frame's prefix and (optionally) its whole declared body into the
    /// session's frame stream, as DATA messages, on a blocking thread.
    func sendOversize(_ s: SessionChannel, withBody: Bool) async throws {
        let n = Wire.maxFrame + 1   // the smallest refused length: the bound is `len <= maxFrame`
        let prefix: [UInt8] = [UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)]
        let ok = try await bounded(60, "write the oversize frame") {
            await onBlockingThread {
                guard s.writeMessageForTesting(type: SessionSuite.typeData, body: prefix) else { return false }
                guard withBody else { return true }
                let chunk = [UInt8](repeating: 0x5A, count: SessionBounds.maxDataBody)
                var left = n
                while left > 0 {
                    let c = min(left, chunk.count)
                    guard s.writeMessageForTesting(type: SessionSuite.typeData,
                                                   body: c == chunk.count ? chunk : Array(chunk[..<c])) else { return false }
                    left -= c
                }
                return true
            }
        }
        XCTAssertTrue(ok, "precondition: the oversize frame was written")
    }

    // An oversize frame arriving WHILE a request is in flight: the 413 arrives, the
    // in-flight request still gets its response, and the connection keeps serving.
    // PLANT J1: restore the unconditional close after the 413 (drop the drain arm).
    func testOversizeWithRequestInFlightDoesNotClose() async throws {
        let f = try await ReentryFixture()
        defer { Task { await f.close() } }
        try await f.send(try f.requestDispatchOutbound("rj-1"), "send dispatch-outbound")
        let reentry = try await readRemote(f.remote, within: 5, "the reentry EXECUTE")
        let reentryID = try XCTUnwrap(reentry?.requestID, "precondition: the peer originated the reentry")
        XCTAssertEqual(reentry?.type, Wire.executeType)
        let inflight = await f.conn.inflightCount
        XCTAssertEqual(inflight, 1, "precondition: exactly one admitted request in flight")

        try await sendOversize(f.remote, withBody: true)
        let refusal = try await readRemote(f.remote, within: 10, "the 413")
        XCTAssertEqual(refusal?.status, 413, "\(String(describing: refusal))")
        XCTAssertEqual(refusal?.code, "payload_too_large")

        // Answer the held reentry; the in-flight request must now complete.
        try await f.send(try responseBytes(reentryID, name: reentry?.name, signer: f.client), "answer the reentry")
        let resp = try await readRemote(f.remote, within: 10, "the in-flight request's response")
        XCTAssertEqual(resp?.requestID, "rj-1", "the in-flight request lost its response — the oversize refusal closed the connection")
        XCTAssertEqual(resp?.status, 200, "\(resp?.code ?? "")")

        // And the connection still serves a new request.
        try await f.send(try bareExecute("rj-after"), "send a follow-up")
        let after = try await readRemote(f.remote, within: 10, "the follow-up's response")
        XCTAssertEqual(after?.requestID, "rj-after", "the connection did not keep serving after the drained refusal")
    }

    // ANTECEDENT: with NOTHING in flight the close is a choice, and this peer takes it —
    // even after a request has come and gone (the count went back to zero).
    // PLANT J2: always drain-and-continue (the counter is then dead code) — the peer
    // waits for a body that never comes and the close never arrives.
    // PLANT J3: never decrement the counter — the same, via the completed request.
    func testOversizeOnIdleConnectionCloses() async throws {
        let f = try await ReentryFixture()
        defer { Task { await f.close() } }
        try await f.send(try bareExecute("rj-idle-0"), "send a request that completes")
        let first = try await readRemote(f.remote, within: 10, "the completed request's response")
        XCTAssertEqual(first?.requestID, "rj-idle-0", "precondition")
        try await Task.sleep(nanoseconds: 100_000_000)
        let inflight = await f.conn.inflightCount
        XCTAssertEqual(inflight, 0, "an answered request is still counted in flight")

        try await sendOversize(f.remote, withBody: false)
        let refusal = try await readRemote(f.remote, within: 10, "the 413")
        XCTAssertEqual(refusal?.status, 413, "the coded frame is owed on the idle arm too")
        let next = try await readRemote(f.remote, within: 5, "the close")
        XCTAssertNil(next, "the idle session stayed open after an oversize prefix")
        // The close is the session's: CLOSE, not a bare end of the transport (§4.0).
        XCTAssertTrue(f.remote.sawCloseForTesting, "the peer ended the transport without CLOSE")
    }
}
