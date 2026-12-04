// WellFormednessLineTests.swift — Q-6 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md
// (post-0.8.3.23 proposal P-6, draft rev 1): the `invalid_request` / `non_canonical_ecf`
// line is RFC 8949 WELL-FORMEDNESS.
//
//   NOT well-formed → 400 invalid_request: truncated (including after a tag head),
//   additional information 28–30, a two-byte simple value below 32 (f8 00 … f8 1f), a stray
//   break 0xff.
//   Well-formed, not ECF → 400 non_canonical_ecf, CORRELATED by request_id: a tag, an
//   indefinite length, a non-minimal head, a non-shortest float, a non-canonical NaN, keys
//   out of order, duplicate keys, invalid UTF-8 in a text string, `undefined` (f7), an
//   unassigned simple value (e0–f3, f8 20–f8 ff).
//
// One frame per member, over a socket to a real Server, the defect inside a valid hello's
// `params.data` (an unknown, MUST-ignore field, so the defect is the only thing wrong).
// After each refusal the SAME connection is sent a canonical hello, which must be served.
//
// The one member that moved here: invalid UTF-8 (was invalid_request, uncorrelated).
// REPORT for arch: this decoder CAN tell invalid UTF-8 from a malformed frame with no
// second pass — pass 1 has already settled the string's length against the bytes
// remaining before it looks at them, so validity is a local predicate on bytes in hand.
//
// PLANTS (each must redden a named row):
//   E1 invalid UTF-8 → invalid_request (pass 1 refuses it again)   → the invalid-UTF-8 rows
//   E2 `undefined` admitted: pass 2 reads f7 as null               → SURVIVES by design: pass 3's
//      re-encode compare refuses it (null re-encodes f6); E2a (E2 + the compare dropped) → the f7 row
//   E3 a two-byte simple below 32 → non_canonical_ecf              → the f8 00 / f8 1f rows

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class WellFormednessLineTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0xF1), count: 32))

    /// The base frame: `connect:renew` on the established session (§4.4; it reads no params),
    /// its params carrying the splice sites.
    func hello(_ rid: String) throws -> [UInt8] {
        let params = try Model.make(type: "primitive/any", fields: [
            ("xbytes", .bytes([UInt8](repeating: 0x5a, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("xint", .uint(5)),
            ("xnan", .float(.nan)),
            ("xfloat", .float(1.5)),
        ])
        return try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: rid, uri: "system/protocol/connect", operation: "renew", params: params))
    }

    func enc(_ v: CBORValue) -> [UInt8] { try! CBOR.encode(v) }

    func splice(_ b: [UInt8], _ needle: [UInt8], _ with: [UInt8], truncateAfter: Bool = false) -> [UInt8] {
        for i in 0...(b.count - needle.count) where Array(b[i..<i + needle.count]) == needle {
            return Array(b[..<i]) + with + (truncateAfter ? [] : Array(b[(i + needle.count)...]))
        }
        XCTFail("splice: needle not found")
        return b
    }

    struct Row { let member: String; let frame: [UInt8]; let code: String; let rid: String }

    func rows() throws -> [Row] {
        var rs: [Row] = []
        let xint = enc(.text("xint")) + [0x05]
        let xnan = enc(.text("xnan")) + [0xf9, 0x7e, 0x00]
        let proto = enc(.text("entity-core/1.0"))
        func atXint(_ rid: String, _ value: [UInt8], truncate: Bool = false) throws -> [UInt8] {
            splice(try hello(rid), xint, enc(.text("xint")) + value, truncateAfter: truncate)
        }
        func ir(_ m: String, _ f: [UInt8]) { rs.append(Row(member: m, frame: f, code: "invalid_request", rid: "")) }
        func nc(_ m: String, _ rid: String, _ f: [UInt8]) { rs.append(Row(member: m, frame: f, code: "non_canonical_ecf", rid: rid)) }

        // NOT well-formed → invalid_request.
        ir("truncated", Array(try hello("wf-tr").dropLast(3)))
        ir("truncated after a tag head", try atXint("wf-trt", [0xc0], truncate: true))
        ir("additional information 28 (uint)", try atXint("wf-ai28", [0x1c]))
        ir("additional information 29 (text)", try atXint("wf-ai29", [0x7d]))
        ir("additional information 30 (array)", try atXint("wf-ai30", [0x9e]))
        ir("two-byte simple f8 00", try atXint("wf-f800", [0xf8, 0x00]))
        ir("two-byte simple f8 1f", try atXint("wf-f81f", [0xf8, 0x1f]))
        ir("stray break 0xff", try atXint("wf-brk", [0xff]))
        // post-0.8.3.24 proposal rev 1 X-9 (ECF §9.2 as amended): additional information 31 on
        // major types 0, 1, 6 is not well-formed (RFC 8949 §3) — X9b, driven on the wire.
        ir("X9b ai 31 on major 0 (1f)", try atXint("wf-1f", [0x1f]))
        ir("X9b ai 31 on major 1 (3f)", try atXint("wf-3f", [0x3f]))
        ir("X9b ai 31 on major 6 (df)", try atXint("wf-df", [0xdf, 0x05]))

        // Well-formed, not ECF → non_canonical_ecf, correlated.
        nc("tag", "wf-tag", try atXint("wf-tag", [0xc0, 0x05]))
        nc("indefinite length", "wf-ind", splice(try hello("wf-ind"), [0x81] + proto, [0x9f] + proto + [0xff]))
        nc("non-minimal head", "wf-nm", try atXint("wf-nm", [0x18, 0x05]))
        nc("non-shortest float", "wf-flt", splice(try hello("wf-flt"), [0xf9, 0x3e, 0x00], [0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]))
        nc("non-canonical NaN", "wf-nan", splice(try hello("wf-nan"), [0xf9, 0x7e, 0x00], [0xf9, 0x7e, 0x01]))
        nc("keys out of order", "wf-ord", splice(try hello("wf-ord"), xint + xnan, xnan + xint))
        nc("duplicate keys", "wf-dup", splice(try hello("wf-dup"), xint + xnan, xint + xint))
        var bad = proto
        bad[bad.count - 1] = 0xff
        nc("invalid UTF-8 in a text string", "wf-utf", splice(try hello("wf-utf"), proto, bad))
        var lone = proto
        lone[1] = 0xc3          // a lead byte followed by an ASCII byte
        nc("invalid UTF-8 (truncated sequence)", "wf-utf2", splice(try hello("wf-utf2"), proto, lone))
        nc("undefined f7", "wf-und", try atXint("wf-und", [0xf7]))
        nc("unassigned simple e0", "wf-e0", try atXint("wf-e0", [0xe0]))
        nc("unassigned simple f3", "wf-f3", try atXint("wf-f3", [0xf3]))
        nc("unassigned simple f8 20", "wf-f820", try atXint("wf-f820", [0xf8, 0x20]))
        nc("unassigned simple f8 ff", "wf-f8ff", try atXint("wf-f8ff", [0xf8, 0xff]))
        return rs
    }

    func show(_ f: RemoteFrame?) -> String {
        guard let f else { return "NO FRAME" }
        return "\(f.status.map(String.init) ?? "-") \(f.code ?? "") rid=\(f.requestID)"
    }

    // PLANTS E1, E2a, E3.
    func testQ6WireOneFramePerMember() async throws {
        let p = try await Peer(seed: Array(repeating: 0xF0, count: 32))
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        var failures: [String] = []
        // Control: the base frame is admitted.
        let pid = await p.localPeerID
        do {
            let s = try await dialSession(port: port, as: me, expecting: pid)
            let f = try hello("wf-ok")
            _ = await onBlockingThread { s.writeFrame(f) }
            let a = try? await readRemote(s, within: 5, "control")
            if a?.status != 200 || a?.requestID != "wf-ok" { failures.append("control: \(show(a))") }
            s.close()
        }
        for r in try rows() {
            let s = try await dialSession(port: port, as: me, expecting: pid)
            defer { s.close() }
            _ = await onBlockingThread { s.writeFrame(r.frame) }
            let a = try? await readRemote(s, within: 5, r.member)
            var ok = a?.status == 400 && a?.code == r.code
            if !r.rid.isEmpty { ok = ok && a?.requestID == r.rid }
            let next = try hello("wf-after")
            _ = await onBlockingThread { s.writeFrame(next) }
            let b = try? await readRemote(s, within: 5, "after \(r.member)")
            if b?.status != 200 || b?.requestID != "wf-after" { ok = false }
            print("Q6-ROW | \(r.member) | \(show(a)) | after: \(show(b))")
            if !ok { failures.append("\(r.member): \(show(a)), after \(show(b)) — want 400 \(r.code)\(r.rid.isEmpty ? "" : " rid=" + r.rid)") }
        }
        await server.stop()
        XCTAssertTrue(failures.isEmpty, "rows answered wrong:\n" + failures.joined(separator: "\n"))
    }

    // The codec alone, the same line. PLANTS E1, E2a, E3.
    func testQ6CodecLine() {
        let notWellFormed: [(String, [UInt8])] = [
            ("truncated after a tag head", [0xc0]), ("ai 28", [0x1c]), ("ai 29", [0x3d]), ("ai 30", [0x5e]),
            ("f8 00", [0xf8, 0x00]), ("f8 1f", [0xf8, 0x1f]), ("stray break", [0xff]),
            ("text, truncated", [0x63, 0x61]),
        ]
        let notECF: [(String, [UInt8])] = [
            ("invalid UTF-8", [0x62, 0xc3, 0x28]), ("invalid UTF-8 (lone continuation)", [0x61, 0x80]),
            ("invalid UTF-8 inside an indefinite text", [0x7f, 0x61, 0xff, 0xff]),
            ("undefined", [0xf7]), ("simple e0", [0xe0]), ("simple f3", [0xf3]),
            ("f8 20", [0xf8, 0x20]), ("f8 ff", [0xf8, 0xff]), ("duplicate keys", [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]),
        ]
        for (what, b) in notWellFormed {
            XCTAssertThrowsError(try CBOR.decode(b), what) {
                XCTAssertEqual(Wire.preAdmissionRefusal($0 as! CodecError).code, "invalid_request", "\(what): \($0)")
            }
        }
        for (what, b) in notECF {
            XCTAssertThrowsError(try CBOR.decode(b), what) {
                XCTAssertEqual(Wire.preAdmissionRefusal($0 as! CodecError).code, "non_canonical_ecf", "\(what): \($0)")
            }
        }
        // The salvage walk reads past invalid UTF-8 elsewhere in the frame, and never hands
        // back a lossy re-spelling of an id that is itself not UTF-8.
        let ridBad: [UInt8] = [0xa1, 0x64, 0x72, 0x6f, 0x6f, 0x74, 0xa1, 0x64, 0x64, 0x61, 0x74, 0x61,
                               0xa1, 0x6a] + Array("request_id".utf8) + [0x62, 0xc3, 0x28]
        XCTAssertNil(Wire.salvageRequestID(ridBad), "a non-UTF-8 request_id salvaged as text")
        // Antecedent: valid multi-byte UTF-8 decodes.
        XCTAssertNoThrow(try CBOR.decode([0x62, 0xc3, 0xa9]))
    }
}
