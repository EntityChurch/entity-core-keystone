// TagAndOrderTests.swift — two rules of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 that this
// peer already met BY SOURCE READ, pinned so a change cannot undo them. Neither needed
// a source change; these rows are the whole of the work, and the plants are what show
// the rows ask something.
//
//   R-k (§4.7, 0.8.2.29; ENTITY-CBOR-ENCODING §6.3; fn ¹⁴(e)): a major-type-6 item
//       ANYWHERE in an entity's `data`, at ANY depth, including `included` entities and
//       tag 55799 wrapping a whole `data`, is `400 non_canonical_ecf`. One recursive
//       decoder (`CBOR.Decoder.decodeItem`) rejects every tag number at every depth.
//   R-l (§6.5, 0.8.2.30; fn ¹⁴(f)): `501` is reachable only AFTER `check_permission` —
//       an operation outside the caller's grant answers `403` whether or not the handler
//       implements it. The recipe's swift caveat (S-1: a store-held capability skipped
//       check_permission) is discharged — StoreHeldCapabilityTests gates that fix.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class TagAndOrderTests: XCTestCase {

    // MARK: - R-k: tag policy at any nesting depth

    let mark = "rk-mark-value"

    /// An otherwise-valid envelope: an EXECUTE root, and one `included` entity whose
    /// `data` nests `mark` three maps deep.
    func envelope() throws -> (bytes: [UInt8], rootData: [UInt8], markBytes: [UInt8]) {
        let inner = try Model.make(type: "primitive/any", data: .textMap([
            ("a", .textMap([("b", .textMap([("c", .text(mark))]))])),
        ]))
        let root = try Wire.buildExecute(requestID: "rk-1", uri: "system/validate/echo", operation: "echo",
                                         params: try Model.make(type: "primitive/any", fields: [("v", .uint(1))]))
        let bytes = try Wire.encodeEnvelope(root: root, included: [inner])
        return (bytes, try CBOR.encode(root.data), try CBOR.encode(.text(mark)))
    }

    /// Insert `tag` immediately before the first occurrence of `needle`.
    func splice(_ bytes: [UInt8], before needle: [UInt8], tag: [UInt8]) -> [UInt8]? {
        guard needle.count <= bytes.count else { return nil }
        for i in 0...(bytes.count - needle.count) where Array(bytes[i..<i + needle.count]) == needle {
            return Array(bytes[..<i]) + tag + Array(bytes[i...])
        }
        return nil
    }

    func refusal(_ bytes: [UInt8]) -> (UInt64, String)? {
        do { _ = try Wire.decodeEnvelope(bytes); return nil } catch {
            let r = Wire.preAdmissionRefusal(error); return (r.status, r.code)
        }
    }

    // Antecedent of both rows: the untagged envelope is admitted, so a refusal of the
    // spliced one is the tag's and nothing else's.
    func testUntaggedEnvelopeIsAdmitted() throws {
        let e = try envelope()
        XCTAssertNil(refusal(e.bytes))
    }

    // (1) tag 0 three deep inside an `included` entity's data.
    // PLANT K1: reject a tag only at depth 0 (skip it below).
    func testTagThreeDeepInIncludedIsNonCanonical() throws {
        let e = try envelope()
        let spliced = try XCTUnwrap(splice(e.bytes, before: e.markBytes, tag: [0xC0]))
        let r = refusal(spliced)
        XCTAssertEqual(r?.0, 400, "tag 0 three deep in an included entity's data was admitted")
        XCTAssertEqual(r?.1, "non_canonical_ecf")
    }

    // (2) tag 55799 (self-described CBOR) wrapping the ROOT's whole `data`.
    // PLANT K2: treat 55799 as transparent (decode the wrapped item in its place).
    func testTag55799WrappingRootDataIsNonCanonical() throws {
        let e = try envelope()
        let spliced = try XCTUnwrap(splice(e.bytes, before: e.rootData, tag: [0xD9, 0xD9, 0xF7]))
        let r = refusal(spliced)
        XCTAssertEqual(r?.0, 400, "tag 55799 wrapping a root's data was admitted")
        XCTAssertEqual(r?.1, "non_canonical_ecf")
    }

    // MARK: - R-l: 501 only after check_permission

    let local = try! Identity(seed: Array(repeating: UInt8(0xA1), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0xA2), count: 32))

    /// `op` on `system/tree` under a capability covering `granted` operations.
    func treeCall(_ p: Peer, op: String, granted: [String]) async throws -> (UInt64?, String?) {
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([SeedGrant(handlers: ["system/tree"], resources: [], operations: granted).toValue()])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
        let exec = try Wire.buildExecute(requestID: "rl-\(op)-\(granted)", uri: "/" + local.peerID + "/system/tree",
                                         operation: op, params: try Model.make(type: "primitive/any", fields: [("v", .uint(1))]),
                                         author: client.identityHash, capability: cap.hash,
                                         audience: local.peerID)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: [
            try client.signatureEntity(target: exec.hash), client.peerEntity, cap,
            try local.signatureEntity(target: cap.hash), local.peerEntity]))
        let resp = try await p.dispatchEstablished(env, as: client).response
        return (resp.entity.data.uintAt("status"), resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    // An operation the tree does NOT implement, OUTSIDE the caller's grant → 403.
    // PLANT L1: test operation existence before check_permission (501 first).
    func testUnimplementedOperationOutsideTheGrantIs403() async throws {
        let p = try await Peer(seed: Array(repeating: 0xA1, count: 32))
        let r = try await treeCall(p, op: "frobnicate", granted: ["get"])
        XCTAssertEqual(r.0, 403, "an op outside the grant disclosed its existence: \(r.1 ?? "")")
        XCTAssertEqual(r.1, "capability_denied")
    }

    // ANTECEDENT: the same operation INSIDE the grant → 501 (so the 403 above is the
    // permission check's, not a handler refusing everything).
    func testUnimplementedOperationInsideTheGrantIs501() async throws {
        let p = try await Peer(seed: Array(repeating: 0xA1, count: 32))
        let r = try await treeCall(p, op: "frobnicate", granted: ["frobnicate"])
        XCTAssertEqual(r.0, 501, "\(r.1 ?? "")")
        XCTAssertEqual(r.1, "unsupported_operation")
    }
}
