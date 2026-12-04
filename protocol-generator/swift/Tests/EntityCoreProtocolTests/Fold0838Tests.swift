// Fold0838Tests.swift — the core folds 0.8.3.34–.38 (spec-data v0.8.3.38), where this build changed
// what the peer does: -K's record step moved after revocation (.34, §5.2 step 4b), the token `nonce`
// (.34, §3.6), a marker that does not land is 500 (.34, §5.1), -M's patterns_overlap (.36, §5.2), and
// -P's revoke-on-replace (.38, §4.2). -L (.35) and -I (.37) changed no code here: see the report.
// Mirrors go's fold_0838_test.go.
//
// Every request goes through `Peer.dispatch` (never `dispatchRecorded`, which records the roots a
// fixture signs), as KDraft2Tests does, so a record exists only where a row writes one.
//
//   row                                                                  test
//   expired root, unrecorded → 403 capability_expired (validity first)   testFold34RecordStepFollowsValidity
//   out of scope + revoked + unrecorded → 403 capability_denied (scope)  testFold34RecordStepFollowsScope
//   in scope + revoked + unrecorded → 403 capability_revoked             testFold34RecordStepFollowsScope
//   in scope, valid, unrevoked, unrecorded → 403 capability_denied last  testFold34RecordStepAnswersDeniedLast
//   every runtime mint carries a fresh 16-byte nonce                     testFold34EveryMintCarriesAFreshNonce
//   a revoke whose marker does not land → 500 storage_error, not revoked testFold34FailedMarkerIsStorageError
//   a fresh authenticate / renew mint revokes the token it replaces      testFold38FreshHandshakeRevokesTheTokenItReplaces
//   a replacement marker that does not land fails the mint               testFold38FailedReplacementMarkerFailsTheMint
//   patterns_overlap with after_peer                                     testFold36PatternsOverlap
//   .41 B1: a failed replacement marker unbinds the fresh record         testFold41FailedReplacementMarkerUnbindsTheFreshRecord
//
// PLANTS (2026-11-27), each restored byte-for-byte and checked with `git diff`; full suite each time:
//   P1 the record read back at the chain step (Peer.verifyRequestBody: `return .authzDeny(code:
//      "capability_denied")` on an unrecorded root before `verifyChainDetailed`) →
//      testFold34RecordStepFollowsValidity (denied for expired), testFold34RecordStepFollowsScope
//      (denied for revoked), and KDraft2Tests' two K4 marker rows red.
//   P2 revoke-on-replace removed (`mintGrant` reads no `prev`) →
//      testFold38FreshHandshakeRevokesTheTokenItReplaces and
//      testFold38FailedReplacementMarkerFailsTheMint red.
//   P3 `nonce` dropped from `selfGrant` → testFold34EveryMintCarriesAFreshNonce red.
//   P4 patternsOverlap back to the prefix test alone → testFold36PatternsOverlap red (4 rows).
//   P5 (2026-12-01, .41 B1) the fresh record's unbind removed from `mintGrant`'s failed-marker arm →
//      testFold41FailedReplacementMarkerUnbindsTheFreshRecord red (both arms), and nothing else:
//      612 executed, 2 failures, both in that test.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Fold0838Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xE1), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xE1), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0xE2), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xE3), count: 32))

    var lp: String { "/" + local.peerID + "/" }

    func peer() async throws -> Peer { try await Peer(seed: localSeed, seedPolicy: .debugOpen()) }

    struct Answer { let status: UInt64?; let code: String?; let included: [BuiltEntity] }

    func answer(_ r: Peer.DispatchResult) -> Answer {
        Answer(status: r.response.entity.data.uintAt("status"),
               code: r.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"),
               included: r.included)
    }

    func authenticate(_ p: Peer, conn: Int, as id: Identity? = nil) async throws -> (Answer, BuiltEntity?) {
        let a = answer(try await p.authenticateSession(conn, as: id ?? client))
        return (a, a.included.first { $0.type == "system/capability/token" })
    }

    func send(_ p: Peer, conn: Int, uri: String, op: String, params: BuiltEntity, cap: BuiltEntity,
              chain: [BuiltEntity], targets: [String]? = nil, rid: String) async throws -> Answer {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: client.identityHash, capability: cap.hash,
                                         resourceTargets: targets, audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try client.signatureEntity(target: exec.hash), client.peerEntity, cap, local.peerEntity] + chain)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        return answer(await p.dispatch(env, connID: conn, outbound: nil))
    }

    /// A read the debug-open grant covers: `system/tree:get` of `system/type/system/peer`.
    func present(_ p: Peer, conn: Int, _ cap: BuiltEntity, chain: [BuiltEntity] = [], rid: String) async throws -> Answer {
        try await send(p, conn: conn, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []), cap: cap,
                       chain: chain, targets: ["system/type/system/peer"], rid: rid)
    }

    func revoke(_ p: Peer, conn: Int, _ target: BuiltEntity, presenting cap: BuiltEntity,
                chain: [BuiltEntity], rid: String) async throws -> Answer {
        try await send(p, conn: conn, uri: lp + "system/capability", op: "revoke",
                       params: try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target.hash))]),
                       cap: cap, chain: chain, rid: rid)
    }

    func expect(_ a: Answer, _ status: UInt64, _ code: String?, _ what: String,
                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(a.status, status, "\(what): status (code \(a.code ?? "-"))", file: file, line: line)
        if let code { XCTAssertEqual(a.code, code, "\(what): code", file: file, line: line) }
    }

    /// A root signed with the PEER's key outside any operation (so unrecorded), to `client`.
    func root(resources: String, createdAt: UInt64 = 7, expiresAt: UInt64? = nil) throws -> (BuiltEntity, [BuiltEntity]) {
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        var f: [(String, CBORValue)] = [
            ("grants", .array([.textMap([("handlers", any), ("operations", any),
                                         ("resources", .textMap([("include", .array([.text(resources)]))]))])])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(createdAt)),
        ]
        if let expiresAt { f.append(("expires_at", .uint(expiresAt))) }
        let r = try Model.make(type: "system/capability/token", data: .textMap(f))
        return (r, [try local.signatureEntity(target: r.hash)])
    }

    func mark(_ p: Peer, _ h: [UInt8]) async throws {
        let marker = try Model.make(type: "system/capability/revocation",
                                    data: .textMap([("token", .bytes(h)), ("revoked_at", .uint(11))]))
        await p.store.bind(path: p.revocationMarkerPath(h), marker.entity)
    }

    // MARK: - .34 §5.2 step 4b: the record is its own step, after scope, validity and revocation

    func testFold34RecordStepFollowsValidity() async throws {
        let p = try await peer()
        _ = try await authenticate(p, conn: 1)
        let past = nowMillis() - 10 * Capability.SKEW_S_MS
        let (r, sig) = try root(resources: lp + "*", createdAt: past - 1000, expiresAt: past)
        expect(try await present(p, conn: 1, r, chain: sig, rid: "f34v"), 403, "capability_expired",
               "an expired root, unrecorded: validity first")
    }

    func testFold34RecordStepFollowsScope() async throws {
        let p = try await peer()
        _ = try await authenticate(p, conn: 1)
        let (out, outSig) = try root(resources: lp + "other/*")
        try await mark(p, out.hash)
        expect(try await present(p, conn: 1, out, chain: outSig, rid: "f34s-a"), 403, "capability_denied",
               "out of scope, revoked, unrecorded: scope first")
        await p.store.bind(path: p.issuanceRecordPath(out.hash), out.entity)
        expect(try await present(p, conn: 1, out, chain: outSig, rid: "f34s-b"), 403, "capability_denied",
               "out of scope, revoked, recorded: scope first")
        // In scope, revoked, unrecorded: revocation precedes the record step.
        let (inScope, inSig) = try root(resources: lp + "*", createdAt: 8)
        try await mark(p, inScope.hash)
        expect(try await present(p, conn: 1, inScope, chain: inSig, rid: "f34s-c"), 403, "capability_revoked",
               "in scope, revoked, unrecorded: revocation before the record")
    }

    func testFold34RecordStepAnswersDeniedLast() async throws {
        let p = try await peer()
        _ = try await authenticate(p, conn: 1)
        let (r, sig) = try root(resources: lp + "*", createdAt: 9)
        expect(try await present(p, conn: 1, r, chain: sig, rid: "f34d-a"), 403, "capability_denied",
               "in scope, valid, unrevoked, unrecorded")
        await p.store.bind(path: p.issuanceRecordPath(r.hash), r.entity)
        expect(try await present(p, conn: 1, r, chain: sig, rid: "f34d-b"), 200, nil, "control: recorded")
    }

    // MARK: - .34 §3.6 / §5.1: every runtime mint carries a fresh 16-byte nonce

    func testFold34EveryMintCarriesAFreshNonce() async throws {
        let p = try await peer()
        func nonce(_ e: BuiltEntity?) -> [UInt8]? { e?.entity.data.bytesAt("nonce") }
        let g: [CBORValue] = [SeedGrant(handlers: ["system/tree"], resources: ["app/*"], operations: ["get"]).toValue()]
        let a = try await p.mintDistinctSelfGrant(grants: g)
        let b = try await p.mintDistinctSelfGrant(grants: g)
        XCTAssertEqual(nonce(a)?.count, 16, "a self-issued root carries a 16-byte nonce")
        XCTAssertEqual(nonce(b)?.count, 16)
        XCTAssertNotEqual(nonce(a), nonce(b), "two mints of one grant carry different nonces")
        XCTAssertNotEqual(a.hash, b.hash, "two mints of one grant are two roots")
        let (ans, tok) = try await authenticate(p, conn: 1)
        expect(ans, 200, nil, "authenticate")
        XCTAssertEqual(nonce(tok)?.count, 16, "the handshake token carries a nonce")
        let grant = try await p.registerHandler(pattern: "app/f34n")
        XCTAssertEqual(nonce(grant)?.count, 16, "the handler grant `register` mints carries a nonce")
        let token = try XCTUnwrap(tok)
        let r = try await send(p, conn: 1, uri: lp + "system/capability", op: "request",
                               params: try Model.make(type: "system/capability/request", fields: [("grants", .array(g))]),
                               cap: token, chain: ans.included, rid: "f34n-req")
        expect(r, 200, nil, "request")
        XCTAssertEqual(nonce(r.included.first { $0.type == "system/capability/token" })?.count, 16,
                       "the token `request` mints carries a nonce")
    }

    // MARK: - .34 §5.1: a marker that did not land is 500, and the token is not revoked

    func testFold34FailedMarkerIsStorageError() async throws {
        let p = try await peer()
        let (a, t) = try await authenticate(p, conn: 1)
        let token = try XCTUnwrap(t)
        await p.store.injectWriteFault(prefix: lp + "system/capability/revocations/")
        expect(try await revoke(p, conn: 1, token, presenting: token, chain: a.included, rid: "f34m-a"), 500, "storage_error",
               "the marker write fails")
        await p.store.clearWriteFaults()
        expect(try await present(p, conn: 1, token, chain: a.included, rid: "f34m-b"), 200, nil,
               "the token a failed revoke named is not revoked")
    }

    // MARK: - .38 §4.2 (-P): a fresh handshake mint revokes the token it replaces

    func testFold38FreshHandshakeRevokesTheTokenItReplaces() async throws {
        let p = try await peer()
        let (a, t1) = try await authenticate(p, conn: 1)
        let old = try XCTUnwrap(t1)
        let (b, t2) = try await authenticate(p, conn: 2)
        let fresh = try XCTUnwrap(t2)
        XCTAssertNotEqual(old.hash, fresh.hash, "the second handshake returned the first token")
        let marked = await p.revocationMarkerExists(old.hash)
        XCTAssertTrue(marked, "the replaced token carries a marker")
        expect(try await present(p, conn: 2, old, chain: a.included, rid: "f38-a"), 403, "capability_revoked",
               "the replaced handshake token")
        expect(try await present(p, conn: 2, fresh, chain: b.included, rid: "f38-b"), 200, nil, "the fresh handshake token")

        // Another remote's handshake does not revoke this remote's token.
        let (o, _) = try await authenticate(p, conn: 3, as: other)
        expect(o, 200, nil, "another remote's authenticate")
        let freshMarked = await p.revocationMarkerExists(fresh.hash)
        XCTAssertFalse(freshMarked, "a handshake with a different remote revoked this remote's token")

        // `renew` is a fresh mint too (§4.4): it revokes the token it replaces.
        let renew = try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: "f38-renew", uri: "system/protocol/connect", operation: "renew", params: try Model.emptyParams()))
        let rn = answer(await p.dispatch(try Wire.decodeEnvelope(renew), connID: 2, outbound: nil))
        expect(rn, 200, nil, "renew")
        let renewed = try XCTUnwrap(rn.included.first { $0.type == "system/capability/token" })
        XCTAssertNotEqual(renewed.hash, fresh.hash)
        expect(try await present(p, conn: 2, fresh, chain: b.included, rid: "f38-c"), 403, "capability_revoked",
               "the token `renew` replaced")
        expect(try await present(p, conn: 2, renewed, chain: rn.included, rid: "f38-d"), 200, nil, "the renewed token")
    }

    func testFold38FailedReplacementMarkerFailsTheMint() async throws {
        let p = try await peer()
        let (a, t1) = try await authenticate(p, conn: 1)
        let first = try XCTUnwrap(t1)
        await p.store.injectWriteFault(prefix: lp + "system/capability/revocations/")
        let (b, t2) = try await authenticate(p, conn: 2)
        expect(b, 500, "storage_error", "the replaced token's marker does not land")
        XCTAssertNil(t2, "no token delivered")
        do {
            _ = try await p.mintGrant(remoteIdentityHash: client.identityHash, remotePeerID: client.peerID)
            XCTFail("the dialer's mint (`mintGrant`) delivered a token whose replacement marker failed")
        } catch {}
        await p.store.clearWriteFaults()
        expect(try await present(p, conn: 1, first, chain: a.included, rid: "f38f"), 200, nil,
               "the token a failed replacement named is still live")
    }

    // MARK: - .41 §4.2 (B1): record and revocation are one step

    /// 0.8.3.41 §4.2: the granter revokes the tokens a fresh handshake token replaces "when it
    /// records" it, "in the same step". So a replacement marker that does not land leaves NO
    /// fresh record bound: the set of issuance records after the failed mint (authenticate, and
    /// the dialer's `mintGrant`) is the set before it. BEFORE (until 2026-12-01): the fresh token's
    /// record stayed bound — a recorded, undelivered root beside the one it should have replaced.
    func testFold41FailedReplacementMarkerUnbindsTheFreshRecord() async throws {
        let p = try await peer()
        let (_, t1) = try await authenticate(p, conn: 1)
        let first = try XCTUnwrap(t1)
        func records() async -> Set<String> {
            Set(await p.store.listing(prefix: lp + "system/capability/issued/").map { $0.segment })
        }
        let before = await records()
        XCTAssertTrue(before.contains(Hex.encode(first.hash)), "antecedent: the first token is recorded")
        await p.store.injectWriteFault(prefix: lp + "system/capability/revocations/")
        let (b, t2) = try await authenticate(p, conn: 2)
        expect(b, 500, "storage_error", "the replaced token's marker does not land")
        XCTAssertNil(t2, "no token delivered")
        var after = await records()
        XCTAssertEqual(after, before, "authenticate: a failed replacement left its fresh record bound")
        do {
            _ = try await p.mintGrant(remoteIdentityHash: client.identityHash, remotePeerID: client.peerID)
            XCTFail("the dialer's mint delivered a token whose replacement marker failed")
        } catch {}
        after = await records()
        XCTAssertEqual(after, before, "mintGrant: a failed replacement left its fresh record bound")
        await p.store.clearWriteFaults()
    }

    // MARK: - .36 §5.2 (-M): patterns_overlap

    func testFold36PatternsOverlap() {
        let P = "/12D3KooWPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        let rows: [(String, String, Bool, String)] = [
            ("/*/secret", P + "/secret", true, "the -M hole: a peer wildcard against its peer"),
            ("/*/secret/*", P + "/secret/*", true, "both subtrees"),
            (P + "/secret", "/*/secret", true, "either side"),
            (P + "/secret/*", "/*/secret", false, "no path is both the leaf and under it"),
            ("/*/a/*", P + "/b/*", false, "after the peer, disjoint"),
            (P + "/a", P + "/a/*", false, "concrete: `/*` gives no bare-prefix self-match"),
            (P + "/a/x", P + "/a/*", true, "concrete, matched"),
            ("/*", P + "/x", true, "every path of every peer"),
            ("/*", "/*/x/*", true, "after_peer(\"/*\") is \"*\""),
            (P + "/sec/*", P + "/secret/*", true, "character-prefix siblings: the permitted direction"),
            ("*", P + "/anything/*", true, "bare `*`"),
        ]
        for (a, b, want, why) in rows {
            XCTAssertEqual(Capability.patternsOverlap(a, b), want, "patternsOverlap(\(a), \(b)): \(why)")
        }
    }
}
