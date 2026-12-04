// DepthBoundTests.swift — Q-7 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md
// (post-0.8.3.23 proposal P-7, draft rev 1): a finite, declared bound on the nesting
// depth of a RECEIVED frame, default 64 (`CBOR.maxReceivedDepth`), enforced at or before
// every walk of the received bytes. Each array, map and tag head is one level; the
// frame's outermost item is depth 1. Over the bound → 400 invalid_request, a
// pre-admission refusal (§4.11), and the peer keeps serving (C-1: a status-only row
// cannot see a crash, so every refusal row sends a following request on the SAME
// connection and requires it served).
//
// PROBE on the unchanged peer (2026-10-03, scratch copy): the 20 000-deep and the ~16 MiB
// (16 777 215 × 0x81, then 0x00) nests were each answered 400 invalid_request,
// uncorrelated, and a following hello on the same connection and on a new one was
// served 200 — no crash, no drop. What was wrong was the COUNT: every item counted, the
// outermost at 0, against `> 64`, so a 65-container frame was admitted when its innermost
// container was empty and refused when it held a scalar.
//
// The deep value rides at two positions: an unknown ENVELOPE key `xdeep` (outside every
// content hash, so the unbounded peer would ADMIT it — the discriminating position) and an
// unknown hello `params` field.
//
// PLANTS (each must redden a named test):
//   N1 no bound (both walks' checks removed)  → testQ7BoundPlusOneIsInvalidRequest,
//                                               testQ7EveryWalkIsBounded, the 20 000 / 16 MiB rows
//   N2 bound only in the strict decoder, not in pass 1 (`Liberal`, the walk that runs
//      first and serves the salvage)          → testQ7EveryWalkIsBounded (Liberal + salvage rows),
//                                               testQ7SixteenMiBNestIsRefusedAndThePeerSurvives
//   N3 bound 4                                → testQ7PositiveControlAtTheBound

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class DepthBoundTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0xD1), count: 32))

    /// The probe request: `connect:renew` on the established session (§4.4) — the session's own
    /// operation, served without author or capability — with an optional deep `xdeep` member in
    /// its params (renew reads no params).
    func hello(_ rid: String, deep: CBORValue? = nil) throws -> [UInt8] {
        var fields: [(String, CBORValue)] = []
        if let deep { fields.append(("xdeep", deep)) }
        let params = try Model.make(type: "primitive/any", fields: fields)
        return try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: rid, uri: "system/protocol/connect", operation: "renew", params: params))
    }

    /// `k` nested arrays, innermost holding a scalar (`leaf`) or empty.
    func nest(_ k: Int, leaf: Bool) -> [UInt8] {
        leaf ? [UInt8](repeating: 0x81, count: k) + [0x00] : [UInt8](repeating: 0x81, count: k - 1) + [0x80]
    }

    func nestValue(_ k: Int, leaf: Bool) -> CBORValue {
        var v: CBORValue = leaf ? .array([.uint(0)]) : .array([])
        for _ in 1..<k { v = .array([v]) }
        return v
    }

    /// A probe envelope `{root, xdeep}` — the envelope is level 1, so `xdeep` of `k`
    /// containers makes a frame of total depth `k + 1`. Keys in ECF order (root < xdeep).
    func envelopeDeep(_ rid: String, _ deepBytes: [UInt8]) throws -> [UInt8] {
        let env = try hello(rid)
        XCTAssertEqual(env[0], 0xa1, "a probe envelope is a one-key map")
        let rootKey = try CBOR.encode(.text("root"))
        XCTAssertEqual(Array(env[1..<1 + rootKey.count]), rootKey)
        return [0xa2] + env.dropFirst() + (try CBOR.encode(.text("xdeep"))) + deepBytes
    }

    /// The deep value in an `included` entity's `data` — env(1) included(2) entity(3), so a
    /// value of `k` containers makes total depth `k + 3`. An open position in a CLOSED wrapper
    /// (carried-request DRAFT 7, F121): since the wrapper closed, an unknown envelope key such
    /// as `envelopeDeep`'s `xdeep` is itself `400 invalid_request`, so it can no longer carry a
    /// frame AT the bound that must be admitted; this position can.
    func includedDeep(_ rid: String, total: Int, leaf: Bool) throws -> [UInt8] {
        let carried = try Model.make(type: "primitive/any", data: nestValue(total - 3, leaf: leaf))
        return try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: rid, uri: "system/protocol/connect", operation: "renew", params: try Model.emptyParams()),
            included: [carried])
    }

    /// Hello params: env(1) root(2) data(3) params(4) params.data(5), so `xdeep` of `k`
    /// containers makes total depth `k + 5`.
    func paramsDeep(_ rid: String, total: Int, leaf: Bool) throws -> [UInt8] {
        try hello(rid, deep: nestValue(total - 5, leaf: leaf))
    }

    func show(_ f: RemoteFrame?) -> String {
        guard let f else { return "NO FRAME" }
        return "\(f.status.map(String.init) ?? "-") \(f.code ?? "") rid=\(f.requestID)"
    }

    /// Write `frame` on a fresh established session, read the answer, then (when refused) send
    /// a canonical probe on the SAME session and require it served 200.
    func drive(_ port: UInt16, _ pid: String, _ what: String, _ frame: [UInt8], wantCode: String?, rid: String,
               failures: inout [String]) async throws {
        let s = try await dialSession(port: port, as: me, expecting: pid)
        defer { s.close() }
        let wrote = await onBlockingThread { s.writeFrame(frame) }
        let a = try? await readRemote(s, within: 30, what)
        var ok = wrote && a != nil
        if let wantCode {
            ok = ok && a?.status == 400 && a?.code == wantCode
            let next = try hello("q7-after")
            _ = await onBlockingThread { s.writeFrame(next) }
            let b = try? await readRemote(s, within: 10, "after \(what)")
            if b?.status != 200 || b?.requestID != "q7-after" { ok = false }
            print("Q7-ROW | \(what) | \(frame.count) B | \(show(a)) | same connection after: \(show(b))")
        } else {
            ok = ok && a?.status == 200 && a?.requestID == rid
            print("Q7-ROW | \(what) | \(frame.count) B | \(show(a))")
        }
        if !ok { failures.append("\(what): \(show(a)) — want \(wantCode.map { "400 " + $0 } ?? "200 rid=" + rid)") }
    }

    func withServer(_ body: (UInt16, String) async throws -> Void) async throws {
        let p = try await Peer(seed: Array(repeating: 0xD0, count: 32))
        let server = try Server(peer: p, port: 0)
        await server.start()
        try await body(await server.port, await p.localPeerID)
        await server.stop()
    }

    // PLANT N3. A frame AT the bound is admitted, at both positions, with a scalar and
    // with an empty innermost container; and the peer's own deepest frames — a
    // handshake and a capability `request` whose response carries a token with nested
    // grant scopes in `included` — round-trip over the wire.
    func testQ7PositiveControlAtTheBound() async throws {
        XCTAssertEqual(CBOR.maxReceivedDepth, 64, "the declared default")
        var failures: [String] = []
        try await withServer { port, pid in
            for leaf in [true, false] {
                // CHANGED IN PLACE (K-29-1, F121): the envelope-level position moved from an
                // unknown envelope key (now refused by the closed wrapper) into `included`.
                try await drive(port, pid, "included depth 64 (leaf \(leaf))",
                                try includedDeep("q7-e64-\(leaf)", total: 64, leaf: leaf),
                                wantCode: nil, rid: "q7-e64-\(leaf)", failures: &failures)
                try await drive(port, pid, "params depth 64 (leaf \(leaf))",
                                try paramsDeep("q7-p64-\(leaf)", total: 64, leaf: leaf),
                                wantCode: nil, rid: "q7-p64-\(leaf)", failures: &failures)
            }
        }
        XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
        // The peer's own frames, both directions.
        let responder = try await Peer(seed: Array(repeating: 0xD0, count: 32), seedPolicy: .debugOpen())
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let id = me
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: id) }
        let grant: CBORValue = .textMap([
            ("handlers", .textMap([("include", .array([.text("system/tree")])), ("exclude", .array([.text("system/tree/x")]))])),
            ("operations", .textMap([("include", .array([.text("get")]))])),
            ("resources", .textMap([("include", .array([.text("app/*")]))])),
            ("peers", .textMap([("include", .array([.text("*")]))])),
            ("constraints", .textMap([("c", .textMap([("d", .array([.array([.uint(1)])]))]))])),
        ])
        let params = try Model.make(type: "system/capability/request", fields: [("grants", .array([grant]))])
        let r = try await bounded(10, "request") {
            try await client.execute(uri: "system/capability", operation: "request", params: params)
        }
        XCTAssertEqual(r.root.data.uintAt("status"), 200, "the peer's own mint response round-trips")
        XCTAssertFalse(r.included.isEmpty, "the minted token rides in included")
        await client.close()
        await server.stop()
    }

    // PLANT N1. One past the bound → 400 invalid_request, and the connection is kept.
    func testQ7BoundPlusOneIsInvalidRequest() async throws {
        var failures: [String] = []
        try await withServer { port, pid in
            for leaf in [true, false] {
                try await drive(port, pid, "included depth 65 (leaf \(leaf))",
                                try includedDeep("q7-i65-\(leaf)", total: 65, leaf: leaf),
                                wantCode: "invalid_request", rid: "", failures: &failures)
                // (Since F121 an unknown envelope key is invalid_request on its own; this row
                // still holds, and the `included` and params rows are the ones that
                // discriminate the bound.)
                try await drive(port, pid, "envelope depth 65 (leaf \(leaf))",
                                try envelopeDeep("q7-e65-\(leaf)", nest(64, leaf: leaf)),
                                wantCode: "invalid_request", rid: "", failures: &failures)
                try await drive(port, pid, "params depth 65 (leaf \(leaf))",
                                try paramsDeep("q7-p65-\(leaf)", total: 65, leaf: leaf),
                                wantCode: "invalid_request", rid: "", failures: &failures)
            }
            // 65 TAG heads: a tag is a level too; the depth bound answers before the tag
            // policy, because pass 1 (well-formedness) runs first.
            try await drive(port, pid, "envelope: 64 tags around 0",
                            try envelopeDeep("q7-t", [UInt8](repeating: 0xc0, count: 64) + [0x00]),
                            wantCode: "invalid_request", rid: "", failures: &failures)
        }
        XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
    }

    // PLANT N1. The 20 000-deep nest (C-1).
    func testQ7TwentyThousandDeepNestIsRefusedAndThePeerSurvives() async throws {
        var failures: [String] = []
        try await withServer { port, pid in
            try await drive(port, pid, "bare 20 000-deep nest", nest(20_000, leaf: true),
                            wantCode: "invalid_request", rid: "", failures: &failures)
            try await drive(port, pid, "envelope xdeep 20 000-deep", try envelopeDeep("q7-20k", nest(20_000, leaf: true)),
                            wantCode: "invalid_request", rid: "", failures: &failures)
        }
        XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
    }

    // PLANTS N1, N2. A ~16 MiB nest — admitted by the 16 MiB frame limit (512 bytes under it) — reaches every walk.
    func testQ7SixteenMiBNestIsRefusedAndThePeerSurvives() async throws {
        var failures: [String] = []
        try await withServer { port, pid in
            try await drive(port, pid, "envelope xdeep ~16 MiB nest",
                            try envelopeDeep("q7-16m", nest(16 * 1024 * 1024 - 512, leaf: true)),
                            wantCode: "invalid_request", rid: "", failures: &failures)
        }
        XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
    }

    // PLANTS N1, N2. Each walk of received bytes, asked alone: pass 1 (`Liberal`, also the
    // salvage), pass 2 (the strict `Decoder`), and `decode` as a whole.
    func testQ7EveryWalkIsBounded() {
        func limit(_ what: String, _ f: () throws -> Any) {
            XCTAssertThrowsError(try f(), what) {
                guard case .limitExceeded = $0 as? CodecError else { return XCTFail("\(what): \($0)") }
            }
        }
        for leaf in [true, false] {
            let at = nest(64, leaf: leaf), over = nest(65, leaf: leaf)
            XCTAssertNoThrow(try CBOR.decodeAllowingTags(at), "pass 1 at 64 (leaf \(leaf))")
            var d64 = CBOR.Decoder(bytes: at)
            XCTAssertNoThrow(try d64.decodeItem(depth: 0), "pass 2 at 64 (leaf \(leaf))")
            XCTAssertNoThrow(try CBOR.decode(at), "decode at 64 (leaf \(leaf))")
            limit("pass 1 at 65 (leaf \(leaf))") { try CBOR.decodeAllowingTags(over) }
            limit("pass 2 at 65 (leaf \(leaf))") { var d = CBOR.Decoder(bytes: over); return try d.decodeItem(depth: 0) }
            limit("decode at 65 (leaf \(leaf))") { try CBOR.decode(over) }
            XCTAssertEqual(Wire.preAdmissionRefusal(.limitExceeded("nesting depth")).code, "invalid_request")
        }
        // Maps count, tags count (pass 1 looks through tags).
        func maps(_ k: Int) -> [UInt8] {   // {0: {0: ... {}}} — k maps, innermost empty
            [UInt8](repeating: 0xa1, count: k - 1).flatMap { [$0, 0x00] } + [0xa0]
        }
        XCTAssertNoThrow(try CBOR.decodeAllowingTags(maps(64)), "64 maps")
        limit("65 maps") { try CBOR.decodeAllowingTags(maps(65)) }
        XCTAssertNoThrow(try CBOR.decodeAllowingTags([UInt8](repeating: 0xc0, count: 64) + [0x00]), "64 tags")
        limit("65 tags") { try CBOR.decodeAllowingTags([UInt8](repeating: 0xc0, count: 65) + [0x00]) }
        // The salvage walk is pass 1: bounded, so a deep frame yields no id and no crash.
        XCTAssertNil(Wire.salvageRequestID([0xa2, 0x64, 0x72, 0x6f, 0x6f, 0x74] + nest(20_000, leaf: true)))
        limit("pass 1, 20 000 deep") { try CBOR.decodeAllowingTags(nest(20_000, leaf: true)) }
        limit("pass 2, 20 000 deep") { var d = CBOR.Decoder(bytes: nest(20_000, leaf: true)); return try d.decodeItem(depth: 0) }
    }
}
