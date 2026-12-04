// OwnSignatureTests.swift — R-o of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19: §6.5 ingestion
// skips the envelope's OWN signature (0.8.3.18). One whose `target` is the root's
// content_hash is neither stored nor bound; a capability's signature carried in the
// SAME envelope is still bound.
//
// This peer ingests on ONE path, `Peer.ingestSignatures` from `dispatchInner` (the
// inbound request). Nothing is ingested from a response — the outbound client and the
// dispatch-outbound reentry leg read the EXECUTE_RESPONSE and store none of it — so the
// response arm has no site here. Driven through the whole dispatch chain.
//
// PLANT O1: ingest every signature (drop the root-target skip) → this test.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class OwnSignatureTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x71), count: 32)
    let client = try! Identity(seed: Array(repeating: 0x72, count: 32))
    let local = try! Identity(seed: Array(repeating: UInt8(0x71), count: 32))

    func testRoOwnSignatureSkippedCapabilitySignatureBound() async throws {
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
                                         author: client.identityHash, capability: cap.hash)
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
        XCTAssertTrue(capBound, "ANTECEDENT: a capability signature in the same envelope was not bound")
    }
}
