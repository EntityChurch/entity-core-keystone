// StoreHeldCapabilityTests.swift — §5.2's check_permission runs on EVERY authorized
// request, whichever route the presented capability arrived by.
//
// `verifyRequest` resolves the presented capability from `included` OR, failing that,
// from the content store. `dispatchInner` then ran `check_permission` only
// `if let cap = env.included(...)` — so a capability resolved from the STORE passed
// authentication and authorization-chain verification and then skipped the
// four-dimension check entirely, and the handler saw `callerCapability == nil`, which
// `pathPermitted` reads as the peer-root row. Recorded as S-1 in
// SWEEP-RECIPE-0.8.2.31-to-0.8.3.13.md §6 from a source read; this file is what drives it.
//
// The two INCLUDED cases are the antecedent: they pin that the fixture capability is
// valid (in-scope read allowed) and genuinely narrow (out-of-scope read refused), so a
// verdict on the STORE-HELD route is attributable to the route and nothing else.
// The store-held in-scope case pins that the store route is accepted at all — without
// it, a 403 on the out-of-scope store case could be verifyRequest refusing the route.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class StoreHeldCapabilityTests: XCTestCase {

    let client = try! Identity(seed: Array(repeating: 0x09, count: 32))

    struct Fixture {
        let peer: Peer
        let localPeerID: String
        let cap: BuiltEntity
        let capSig: BuiltEntity
        let localPeer: BuiltEntity
    }

    /// A peer, plus a capability IT grants to `client` that reads `public/*` only.
    func fixture() async throws -> Fixture {
        let seed = Array(repeating: UInt8(0x01), count: 32)
        let peer = try await Peer(seed: seed)
        let local = try Identity(seed: seed)
        let grant = SeedGrant(handlers: ["system/tree"], resources: ["public/*"], operations: ["get"])
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([grant.toValue()])),
            ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
        let capSig = try local.signatureEntity(target: cap.hash)
        // Something to disclose: a bound secret makes a skipped check answer 200 with the
        // entity rather than a 404 that could be read as "the path is empty".
        let secret = try Model.make(type: "primitive/string", data: .text("s1-secret"))
        await peer.store.bind(path: "/" + local.peerID + "/private/secret", secret.entity)
        return Fixture(peer: peer, localPeerID: local.peerID, cap: cap, capSig: capSig, localPeer: local.peerEntity)
    }

    /// Send a signed tree `get` of `path`, authorized by the fixture capability.
    /// `includeCap == false` presents it BY HASH ONLY — it must then come from the store.
    func get(_ f: Fixture, path: String, includeCap: Bool) async throws -> (UInt64?, String?) {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        let exec = try Wire.buildExecute(
            requestID: "s1-\(path)-\(includeCap)", uri: "/" + f.localPeerID + "/system/tree",
            operation: "get", params: params,
            author: client.identityHash, capability: f.cap.hash, resourceTargets: [path])
        let sig = try client.signatureEntity(target: exec.hash)
        var included: [BuiltEntity] = [sig, client.peerEntity]
        // The chain verifier reads a link's SIGNATURE from `included` only, so the store
        // route that verifies is: token omitted, its signature and granter carried. (A
        // first version also omitted the signature; the store-route antecedent then went
        // 403 and showed the out-of-scope verdict was meaningless.)
        included += includeCap ? [f.cap, f.capSig, f.localPeer] : [f.capSig, f.localPeer]
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: included))
        let resp = try await f.peer.dispatchEstablished(env, as: client).response
        let status = resp.entity.data.uintAt("status")
        let code = resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code")
        return (status, code)
    }

    /// Put the capability (and its signature) in the peer's content store — the state a
    /// tree `put` by any writer, or the peer's own policy bindings, leave behind.
    func storeCap(_ f: Fixture) async {
        await f.peer.store.putEntity(f.cap.entity)
        await f.peer.store.putEntity(f.capSig.entity)
    }

    // --- antecedent: the fixture is valid and narrow --------------------------------

    func testIncludedNarrowCapReadsInScope() async throws {
        let f = try await fixture()
        let (status, code) = try await get(f, path: "public/x", includeCap: true)
        XCTAssertNotEqual(status, 401, "fixture capability failed authentication: \(code ?? "")")
        XCTAssertNotEqual(status, 403, "fixture capability does not cover its own scope: \(code ?? "")")
    }

    func testIncludedNarrowCapRefusedOutOfScope() async throws {
        let f = try await fixture()
        let (status, _) = try await get(f, path: "private/secret", includeCap: true)
        XCTAssertEqual(status, 403, "fixture capability is not narrow — the store case below would prove nothing")
    }

    // --- the route: a store-held capability is accepted at all ----------------------

    func testStoreHeldNarrowCapReadsInScope() async throws {
        let f = try await fixture()
        await storeCap(f)
        let (status, code) = try await get(f, path: "public/x", includeCap: false)
        XCTAssertNotEqual(status, 401, "the store route is refused at authentication: \(code ?? "")")
        XCTAssertNotEqual(status, 403, "the store route is refused at authorization: \(code ?? "")")
    }

    // --- S-1: the same capability, by the store route, may not exceed its scope ----

    func testStoreHeldNarrowCapRefusedOutOfScope() async throws {
        let f = try await fixture()
        await storeCap(f)
        let (status, code) = try await get(f, path: "private/secret", includeCap: false)
        XCTAssertEqual(status, 403,
                       "S-1: a store-held capability skipped check_permission — answered \(status.map(String.init) ?? "nil") \(code ?? "")")
    }
}
