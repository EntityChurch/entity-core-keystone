// NonCanonicalECFTests.swift — R-x of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23: every
// non-canonical ECF frame is 400 non_canonical_ecf (§1.11, §4.7, §4.11; ENTITY-CBOR-
// ENCODING §6.3, §9.2 — required since 0.8.2.27, tag positions widened to the whole
// frame at 0.8.3.23). Bytes that DECODE as CBOR and are not canonical take that code
// wherever the defect sits; bytes that do NOT decode stay 400 invalid_request; the
// answer is correlated wherever the request_id survives, and the stream stays
// synchronized.
//
// DRIVEN OVER A SOCKET: a real `Server` on an ephemeral loopback port, each frame written
// into an established session (key exchange + authenticate), the coded response read back — so the transport's own
// admission path (`Connection.readLoop` → `Wire.decodeEnvelope` → `preAdmissionRefusal`
// / `salvageRequestID`) is what answers, not the decoder alone. The base frame is a valid
// `connect:renew` EXECUTE (the control row answers 200). After each refusal the SAME session
// is sent a canonical one, which must be served. Mirrors
// go's non_canonical_ecf_test.go row for row.
//
// PLANTS (each must redden a named test):
//   X1 map one member back to invalid_request (indefinite)  → testRxWireNonCanonicalMembers,
//                                                             testRxDecoderClassifies
//   X2 let a non-minimal integer decode                      → testRxDecoderClassifies (the
//                                                             compare still refuses it on the
//                                                             wire; with the compare ALSO
//                                                             removed → the wire table)
//   X3 check tags in `data` only (tag outside data decodes)  → testRxDecoderClassifies,
//                                                             testRxWireNonCanonicalMembers
//   X4 drop the re-encode compare                            → testRxWireNonCanonicalMembers
//   X5 drop the remaining-length guard in pass 1             → testRxDecoderClassifies,
//                                                             testRxWireNonCanonicalMembers (crash)

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class NonCanonicalECFTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0xC1), count: 32))

    /// Encode `v` with minimal heads but every map's pairs IN THE GIVEN ORDER, duplicates
    /// kept — the one thing `CBOR.encode` refuses to do. Scalars go through `CBOR.encode`.
    func rawEnc(_ v: CBORValue) throws -> [UInt8] {
        var out: [UInt8] = []
        switch v {
        case let .array(items):
            CBOR.encodeHead(major: 4, arg: UInt64(items.count), into: &out)
            for i in items { out += try rawEnc(i) }
        case let .map(pairs):
            CBOR.encodeHead(major: 5, arg: UInt64(pairs.count), into: &out)
            for p in pairs { out += try rawEnc(p.key); out += try rawEnc(p.value) }
        default:
            out = try CBOR.encode(v)
        }
        return out
    }

    /// The base frame: a valid `connect:renew` EXECUTE on the established session (§4.4 — the
    /// session's own operation, served without author or capability; it reads no params).
    /// Its params carry `protocols`, `xbytes`, `xfloat` (1.5), `xint` (5) and `xnan` (NaN),
    /// giving the text, float, NaN and small-integer members a unique splice site inside
    /// `data`. The NaN row swaps one NaN for another, so the content_hash still verifies and
    /// the only defect left is the encoding.
    func hello(_ rid: String) throws -> [UInt8] {
        let params = try Model.make(type: "primitive/any", fields: [
            ("xbytes", .bytes([UInt8](repeating: 0x5a, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("xfloat", .float(1.5)),
            ("xint", .uint(5)),
            ("xnan", .float(.nan)),
        ])
        return try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: rid, uri: "system/protocol/connect", operation: "renew", params: params))
    }

    func splice(_ b: [UInt8], _ needle: [UInt8], _ with: [UInt8]) -> [UInt8] {
        for i in 0...(b.count - needle.count) where Array(b[i..<i + needle.count]) == needle {
            return Array(b[..<i]) + with + Array(b[(i + needle.count)...])
        }
        XCTFail("splice: needle \(needle) not found")
        return b
    }

    func enc(_ v: CBORValue) -> [UInt8] { try! CBOR.encode(v) }

    /// Index of `key` in a decoded map's pairs.
    func idx(_ pairs: [(key: CBORValue, value: CBORValue)], _ key: String) -> Int {
        pairs.firstIndex { $0.key == .text(key) }!
    }

    func mapPairs(_ v: CBORValue) -> [(key: CBORValue, value: CBORValue)] {
        guard case let .map(p) = v else { XCTFail("not a map"); return [] }
        return p
    }

    struct Case {
        let member: String, position: String, frame: [UInt8]
        let code: String   // "" = admitted (200)
        let rid: String    // "" = uncorrelated allowed
    }

    func cases() throws -> [Case] {
        var cs: [Case] = []
        func add(_ m: String, _ p: String, _ rid: String, _ f: [UInt8], _ c: String) {
            cs.append(Case(member: m, position: p, frame: f, code: c, rid: rid))
        }
        /// Decode the canonical base frame, apply `f` to the root's data map (`at:
        /// "root"` applies it to the root wrapper, `"params"` to params.data), re-encode raw.
        func mutate(_ rid: String, at: String, _ f: (inout [(key: CBORValue, value: CBORValue)]) -> Void) throws -> [UInt8] {
            var env = mapPairs(try CBOR.decode(try hello(rid)))
            let ri = idx(env, "root")
            var root = mapPairs(env[ri].value)
            if at == "root" {
                f(&root)
            } else {
                let di = idx(root, "data")
                var data = mapPairs(root[di].value)
                if at == "params" {
                    let pi = idx(data, "params")
                    var params = mapPairs(data[pi].value)
                    let pdi = idx(params, "data")
                    var pdata = mapPairs(params[pdi].value)
                    f(&pdata)
                    params[pdi].value = .map(pdata)
                    data[pi].value = .map(params)
                } else {
                    f(&data)
                }
                root[di].value = .map(data)
            }
            env[ri].value = .map(root)
            return try rawEnc(.map(env))
        }
        let proto = enc(.text("entity-core/1.0"))
        let uri = enc(.text("system/protocol/connect"))
        func ridText(_ r: String) -> [UInt8] { enc(.text(r)) }
        let xint = enc(.text("xint")) + [0x05]

        add("canonical (control)", "-", "rx-ok", try hello("rx-ok"), "")
        XCTAssertEqual(try mutate("rx-self", at: "data") { _ in }, try hello("rx-self"),
                       "rawEnc does not reproduce the canonical frame — every key-order row would be meaningless")
        let trunc = try hello("rx-trunc")
        add("truncated item (does not decode)", "whole frame", "", Array(trunc.dropLast(3)), "invalid_request")
        add("trailing bytes (does not decode)", "whole frame", "", try hello("rx-trail") + [0x00], "invalid_request")
        // A declared length near 2^64 is a truncation. On HEAD this frame CRASHED the peer
        // (`Int(len)` trapped in the strict decoder: one 13-byte frame, remote DoS). X5.
        add("byte string length 2^64-1 (does not decode)", "whole frame", "",
            [0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], "invalid_request")

        // tag (major type 6)
        add("tag", "data (params.protocols[0])", "rx-tag-d", splice(try hello("rx-tag-d"), proto, [0xc0] + proto), "non_canonical_ecf")
        add("tag", "envelope (tag 32 on uri)", "rx-tag-e", splice(try hello("rx-tag-e"), uri, [0xd8, 0x20] + uri), "non_canonical_ecf")
        add("tag", "envelope (tag on request_id)", "rx-tag-e2",
            splice(try hello("rx-tag-e2"), ridText("rx-tag-e2"), [0xc0] + ridText("rx-tag-e2")), "non_canonical_ecf")
        add("tag 55799", "whole frame", "rx-tag-f", [0xd9, 0xd9, 0xf7] + (try hello("rx-tag-f")), "non_canonical_ecf")

        // non-minimal integer / length
        add("non-minimal integer", "data (xint 5 as 18 05)", "rx-nmi-d",
            splice(try hello("rx-nmi-d"), xint, enc(.text("xint")) + [0x18, 0x05]), "non_canonical_ecf")
        add("non-minimal length", "data (protocols array 98 01)", "rx-nml-d",
            splice(try hello("rx-nml-d"), [0x81] + proto, [0x98, 0x01] + proto), "non_canonical_ecf")
        add("non-minimal length", "envelope (request_id text 78 len)", "rx-nml-e",
            splice(try hello("rx-nml-e"), ridText("rx-nml-e"), [0x78, 8] + Array("rx-nml-e".utf8)), "non_canonical_ecf")
        let nmlf = try hello("rx-nml-f")
        add("non-minimal length", "whole frame (top map b8 n)", "rx-nml-f", [0xb8, nmlf[0] & 0x1f] + nmlf.dropFirst(), "non_canonical_ecf")

        // indefinite length
        add("indefinite length", "data (protocols 9f..ff)", "rx-ind-d",
            splice(try hello("rx-ind-d"), [0x81] + proto, [0x9f] + proto + [0xff]), "non_canonical_ecf")
        add("indefinite length", "envelope (request_id 7f..ff)", "rx-ind-e",
            splice(try hello("rx-ind-e"), ridText("rx-ind-e"), [0x7f] + ridText("rx-ind-e") + [0xff]), "non_canonical_ecf")
        let indf = try hello("rx-ind-f")
        add("indefinite length", "whole frame (top map bf..ff)", "rx-ind-f", [0xbf] + indf.dropFirst() + [0xff], "non_canonical_ecf")

        // keys out of ECF order
        add("keys out of order", "data (params.data reversed)", "rx-ord-d",
            try mutate("rx-ord-d", at: "params") { $0.reverse() }, "non_canonical_ecf")
        add("keys out of order", "envelope (execute data reversed)", "rx-ord-e",
            try mutate("rx-ord-e", at: "data") { $0.reverse() }, "non_canonical_ecf")
        add("keys out of order", "entity wrapper (root reversed)", "rx-ord-w",
            try mutate("rx-ord-w", at: "root") { $0.reverse() }, "non_canonical_ecf")

        // duplicate map key
        add("duplicate key", "data (params.data xbytes twice)", "rx-dup-d",
            try mutate("rx-dup-d", at: "params") { $0.append((.text("xbytes"), $0[self.idx($0, "xbytes")].value)) },
            "non_canonical_ecf")
        add("duplicate key", "envelope (request_id twice)", "rx-dup-e",
            try mutate("rx-dup-e", at: "data") { $0.append((.text("request_id"), .text("rx-dup-e"))) },
            "non_canonical_ecf")

        // non-shortest float, non-canonical NaN
        add("non-shortest float", "data (1.5 as fb)", "rx-flt-d",
            splice(try hello("rx-flt-d"), [0xf9, 0x3e, 0x00], [0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]), "non_canonical_ecf")
        add("non-canonical NaN", "data (xnan f9 7e00 -> f9 7e01)", "rx-nan-d",
            splice(try hello("rx-nan-d"), [0xf9, 0x7e, 0x00], [0xf9, 0x7e, 0x01]), "non_canonical_ecf")

        // UNSURE members (the text names neither; go's classification, kept for the cohort).
        var bad = proto
        bad[bad.count - 1] = 0xff
        // Post-0.8.3.23 proposal P-6: invalid UTF-8 is a VALIDITY failure of well-formed
        // CBOR → non_canonical_ecf, correlated (was invalid_request, go's call). WellFormednessLineTests.
        add("invalid UTF-8 (P-6: well-formed, not ECF)", "data (protocols[0])", "rx-utf-d",
            splice(try hello("rx-utf-d"), proto, bad), "non_canonical_ecf")
        add("undefined f7 (unsure: non-canonical)", "data (xint -> f7)", "rx-und-d",
            splice(try hello("rx-und-d"), xint, enc(.text("xint")) + [0xf7]), "non_canonical_ecf")
        add("simple(16) f0 (unsure: non-canonical)", "data (xint -> f0)", "rx-smp-d",
            splice(try hello("rx-smp-d"), xint, enc(.text("xint")) + [0xf0]), "non_canonical_ecf")
        add("f8 simple < 32 (does not decode)", "data (xint -> f8 10)", "",
            splice(try hello("rx-f8-d"), xint, enc(.text("xint")) + [0xf8, 0x10]), "invalid_request")
        return cs
    }

    func show(_ f: RemoteFrame?) -> String {
        guard let f else { return "NO FRAME" }
        return "\(f.status.map(String.init) ?? "-") \(f.code ?? "") rid=\(f.requestID)"
    }

    /// Every member at every position, through a real listening peer. Prints the table
    /// (the R-x BEFORE/AFTER deliverable). PLANTS X1, X3, X4.
    func testRxWireNonCanonicalMembers() async throws {
        let p = try await Peer(seed: Array(repeating: 0xC0, count: 32))
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        var failures: [String] = []
        let pid = await p.localPeerID
        for c in try cases() {
            let s = try await dialSession(port: port, as: me, expecting: pid)
            defer { s.close() }
            let wrote = await onBlockingThread { s.writeFrame(c.frame) }
            XCTAssertTrue(wrote)
            let a = try? await readRemote(s, within: 5, "\(c.member) @ \(c.position)")
            var ok = a != nil
            var want = "200"
            if c.code.isEmpty {
                ok = ok && a?.status == 200
            } else {
                want = "400 " + c.code
                ok = ok && a?.status == 400 && a?.code == c.code
            }
            if !c.rid.isEmpty {
                want += " rid=" + c.rid
                ok = ok && a?.requestID == c.rid
            }
            var after = "-"
            if !c.code.isEmpty {
                let next = try hello("rx-after")
                _ = await onBlockingThread { s.writeFrame(next) }
                let b = try? await readRemote(s, within: 5, "after \(c.member)")
                after = show(b)
                if b?.status != 200 || b?.requestID != "rx-after" { ok = false }
            }
            let row = "| \(c.member) | \(c.position) | \(show(a)) | after: \(after)"
            print("RX-TABLE " + row)
            if !ok { failures.append("\(row) — want \(want)") }
        }
        await server.stop()
        XCTAssertTrue(failures.isEmpty, "R-x rows answered wrong:\n" + failures.joined(separator: "\n"))
    }

    /// The partition at the codec: does-not-decode is NOT the non-canonical class; every
    /// member IS. PLANTS X1, X2, X3.
    func testRxDecoderClassifies() {
        let rows: [(String, [UInt8], Bool)] = [
            ("non-minimal uint 18 05", [0x18, 0x05], true),
            ("non-minimal nint 38 05", [0x38, 0x05], true),
            ("non-minimal length 78 01 61", [0x78, 0x01, 0x61], true),
            ("indefinite array 9f 01 ff", [0x9f, 0x01, 0xff], true),
            ("indefinite text 7f 61 61 ff", [0x7f, 0x61, 0x61, 0xff], true),
            ("keys out of order {bb, a}", [0xa2, 0x62, 0x62, 0x62, 0x01, 0x61, 0x61, 0x02], true),
            ("duplicate key", [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02], true),
            ("tag 0", [0xc0, 0x60], true),
            ("tag 55799 around a map", [0xd9, 0xd9, 0xf7, 0xa0], true),
            ("float 1.0 as fa", [0xfa, 0x3f, 0x80, 0, 0], true),
            ("float 1.5 as fb", [0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0], true),
            ("NaN payload f9 7e01", [0xf9, 0x7e, 0x01], true),
            ("NaN as fa 7fc00000", [0xfa, 0x7f, 0xc0, 0, 0], true),
            ("unassigned simple value 0xf0 (simple 16)", [0xf0], true),
            ("undefined 0xf7", [0xf7], true),
            ("simple 32 in f8", [0xf8, 0x20], true),
            ("truncated text", [0x62, 0x61], false),
            ("reserved additional info 0x1c", [0x1c], false),
            ("lone break 0xff", [0xff], false),
            ("simple value < 32 in f8", [0xf8, 0x10], false),
            ("invalid UTF-8 (P-6: well-formed, not ECF)", [0x61, 0xff], true),
            ("trailing bytes", [0x01, 0x01], false),
            ("indefinite text with a byte-string chunk", [0x7f, 0x41, 0x61, 0xff], false),
            ("indefinite uint 1f", [0x1f], false),
            ("tag then truncation", [0xc0, 0x62, 0x61], false),
            ("non-minimal int then truncation", [0x82, 0x18, 0x05], false),
            ("byte string longer than the input (2^63)", [0x5b, 0x80, 0, 0, 0, 0, 0, 0, 0], false),
            ("byte string of length 2^64-1", [0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], false),
        ]
        for (what, b, nc) in rows {
            do {
                _ = try CBOR.decode(b)
                XCTFail("\(what): ACCEPTED")
            } catch {
                let code = Wire.preAdmissionRefusal(error).code
                XCTAssertEqual(code, nc ? "non_canonical_ecf" : "invalid_request", "\(what): \(error)")
            }
        }
        // Antecedent: canonical bytes decode — 1.0 as f9 3c00, a sorted map, null, a
        // text string starting with a byte-order mark (kept byte for byte).
        for b: [UInt8] in [[0xf9, 0x3c, 0x00], [0xa2, 0x61, 0x61, 0x02, 0x62, 0x62, 0x62, 0x01], [0xf6],
                           [0xf9, 0x7e, 0x00], [0x63, 0xef, 0xbb, 0xbf]] {
            XCTAssertNoThrow(try CBOR.decode(b), "canonical \(b) refused")
        }
        // The named member survives the classification (diagnostics).
        XCTAssertThrowsError(try CBOR.decode([0x18, 0x05])) {
            XCTAssertEqual($0 as? CodecError, .nonCanonicalECF("non-minimal 1-byte arg"))
        }
        XCTAssertThrowsError(try CBOR.decode([0xd9, 0xd9, 0xf7, 0xa0])) {
            XCTAssertEqual($0 as? CodecError, .tagRejected)
        }
    }

    /// Salvage looks through a tag at every step of the path to the request_id.
    func testRxSalvageLooksThroughTags() throws {
        let h = try hello("rx-salv")
        XCTAssertEqual(Wire.salvageRequestID([0xd9, 0xd9, 0xf7] + h), "rx-salv")
        let rid = enc(.text("rx-salv"))
        XCTAssertEqual(Wire.salvageRequestID(splice(h, rid, [0xc0] + rid)), "rx-salv")
        XCTAssertEqual(Wire.salvageRequestID(splice(h, rid, [0x78, 7] + Array("rx-salv".utf8))), "rx-salv")
        XCTAssertNil(Wire.salvageRequestID(Array(h.dropLast(3))), "a truncated frame has no id to salvage")
    }
}
