// OwnSignatureTests.swift — R-o of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 (§6.5: the
// envelope's OWN signature is neither stored nor bound), as the rev-11 M1 round (D8,
// 2026-10-11) restates carriage: NOTHING an envelope's `included` carries is written —
// not its own signature, not a capability's signature, not a signer's `system/peer`. It
// is the request's view for that dispatch only. (Until 2026-10-11 the capability's
// signature here was asserted BOUND — the §6.5 ingestion path, now deleted.)
//
// PLANT O1: ingest every signature (drop the root-target skip) → this test.
// PLANT D8a: restore `ingestSignatures` in `dispatchInner` → this test (capability row).

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class OwnSignatureTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x71), count: 32)
    let client = try! Identity(seed: Array(repeating: 0x72, count: 32))
    let local = try! Identity(seed: Array(repeating: UInt8(0x71), count: 32))

    func testRoOwnSignatureAndCarriedCapabilitySignatureNotPersisted() async throws {
        let p = try await Peer(seed: seed, conformanceHandlers: true)
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([SeedGrant(handlers: ["system/validate/echo"], resources: [], operations: ["echo"]).toValue()])),
            ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
        let exec = try Wire.buildExecute(requestID: "ro", uri: "/" + local.peerID + "/system/validate/echo",
                                         operation: "echo",
                                         params: try Model.make(type: "primitive/any", fields: [("ro", .uint(1))]),
                                         author: client.identityHash, capability: cap.hash,
                                         audience: local.peerID)
        let own = try client.signatureEntity(target: exec.hash)
        let capSig = try local.signatureEntity(target: cap.hash)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(
            root: exec, included: [own, client.peerEntity, cap, capSig, local.peerEntity]))
        let resp = try await p.dispatchEstablished(env, as: client).response
        XCTAssertEqual(resp.entity.data.uintAt("status"), 200, "ANTECEDENT: the signed EXECUTE is served")

        let ownPath = "/" + client.peerID + "/system/signature/" + Hex.encode(exec.hash)
        let bound = await p.store.isBound(path: ownPath)
        XCTAssertFalse(bound, "the envelope's own signature was bound in the tree")
        let stored = await p.store.getByHash(own.hash)
        XCTAssertNil(stored, "the envelope's own signature was put in the content store")
        let capBound = await p.store.isBound(path: "/" + local.peerID + "/system/signature/" + Hex.encode(cap.hash))
        XCTAssertFalse(capBound, "D8: a carried capability signature was bound in the tree")
        let capStored = await p.store.getByHash(capSig.hash)
        XCTAssertNil(capStored, "D8: a carried capability signature was put in the content store")
        let capTokStored = await p.store.getByHash(cap.hash)
        XCTAssertNil(capTokStored, "D8: the carried capability itself was put in the content store")
    }
}
