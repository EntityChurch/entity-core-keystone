// RevocationRev4Tests.swift — post-0.8.3.25 REVISION 4, the S-7 and S-13 moves on work
// already built at rev 3. Every row here is driven through `dispatch` (the wire's own
// entry, on an established connection) except the store-level concurrency row, which is
// stated as such.
//
//   S-7 "How case (b) is carried (rev 4)": a `revoke` whose `capability` IS the target
//       (`params.token`) is decided by the case-(b) predicate INSTEAD of normal capability
//       verification — the target's chain verifies to this peer by signature and root
//       only (no expiry, no revocation), and the author is the granter of a link at or
//       above the target. A revoke carrying any OTHER capability is case (a) and gets no
//       case-(b) fallback. A target-carried revoke the predicate REFUSES is case (a) too
//       (go 9695805, Q-31): a holder revokes its own token iff that token covers revoke.
//   S-7 "A multi-granter root (rev 4)": a constituent's case-(b) revoke of the group root
//       writes a WITHDRAWAL at withdrawals/{hex(root)}/{hex(signer)}, never a marker; the
//       root counts only unwithdrawn verifying signatures against `threshold`.
//   S-7 per-revoker quota: case-(b) markers and withdrawals together, 429 rate_limited.
//   S-7 grow-only: the tree refuses a put under withdrawals/ as under revocations/.
//   S-13 "Revision 4 makes this decidable": a `constraints` key the target handler does
//       not declare makes THAT grant entry unreadable for that handler — skipped, the next
//       entry tried; only when none authorizes is it 403.
//
// BEFORE (red against the rev-3 code, 2026-10-07, `swift test --filter RevocationRev4Tests`:
// 12 tests, 29 failures; green rows then were the case-(a) antecedent and the two refusal
// guards): recorded per test below.
//
// REV-11 M1 ROUND (2026-10-11): case (b), withdrawals, the per-revoker quota and the
// grow-only reservation are DELETED (D1, D2, D3, D6), and their rows with them:
// testCaseBIsDecidedByTheTargetPredicate, testCaseBIgnoresExpiryAndRevocation,
// testCaseBRefusesAnUnverifiedChain, testConstituentWithdrawsItsSignature,
// testUnsignedConstituentCannotWithdraw, testWithdrawalCountsAgainstThreshold,
// testUnregisterCannotUnbindGrowOnly, testCaseBQuotaPerRevokerAcrossMarkersAndWithdrawals,
// testCaseBQuotaHoldsUnderConcurrentWrites, testTreePutUnderWithdrawalsIsRefused. What
// stays is `revoke` as the ordinary check (landed §6.2), M6, and S-13.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class RevocationRev4Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xC0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xC0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xC1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xC2), count: 32))
    let z = try! Identity(seed: Array(repeating: UInt8(0xC3), count: 32))
    let a = try! Identity(seed: Array(repeating: UInt8(0xC4), count: 32))
    let b = try! Identity(seed: Array(repeating: UInt8(0xC5), count: 32))
    let w = try! Identity(seed: Array(repeating: UInt8(0xC6), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    /// Every dimension wide, resources bounded to the local peer's namespace.
    func wideGrant() -> CBORValue {
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        return .textMap([
            ("handlers", any), ("operations", any),
            ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
            ("peers", any),
        ])
    }

    func narrowGrant(handler: String, op: String, constraints: CBORValue? = nil) -> CBORValue {
        var f: [(String, CBORValue)] = [
            ("handlers", .textMap([("include", .array([.text(handler)]))])),
            ("operations", .textMap([("include", .array([.text(op)]))])),
            ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
        ]
        if let c = constraints { f.append(("constraints", c)) }
        return .textMap(f)
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?, grants: [CBORValue]? = nil,
               expiresAt: UInt64? = nil, nonce: UInt64 = 0) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)),
            ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array(grants ?? [wideGrant()])),
            ("created_at", .uint(now - 10_000 + nonce)),
        ]
        if let p = parent { fields.append(("parent", .bytes(p))) }
        if let e = expiresAt { fields.append(("expires_at", .uint(e))) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    func groupRoot(signers: [Identity], threshold: UInt64, grantee: Identity) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", fields: [
            ("granter", .textMap([("signers", .array(signers.map { .bytes($0.identityHash) })),
                                  ("threshold", .uint(threshold))])),   // landed shape (rev 12)
            ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array([wideGrant()])),
            ("created_at", .uint(now - 10_000)),
        ])
    }

    func connID(_ id: Identity) -> Int { Int(id.seed[0]) }

    /// Dispatch a signed EXECUTE as `by` on its own established connection.
    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity,
              capability: [UInt8], included: [BuiltEntity], targets: [String]? = nil,
              rid: String = "r4") async throws -> (UInt64?, String?) {
        let aud = await peer.localPeerID
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: capability, resourceTargets: targets,
                                         audience: aud)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: connID(by), as: by).response
        return (resp.entity.data.uintAt("status"),
                resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func revoke(_ peer: Peer, by: Identity, target: [UInt8], presenting cap: [UInt8],
                included: [BuiltEntity], rid: String = "r4-revoke") async throws -> (UInt64?, String?) {
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target))])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/capability", op: "revoke",
                              params: params, capability: cap, included: included, rid: rid)
    }

    func markerPath(_ h: [UInt8]) -> String { "/" + local.peerID + "/system/capability/revocations/" + Hex.encode(h) }

    struct Chain {
        let root: BuiltEntity, l1: BuiltEntity, l2: BuiltEntity
        let all: [BuiltEntity]
    }

    /// local → X (root) → Y (l1) → Z (l2), every link signed by its granter.
    func chain(l2ExpiresAt: UInt64? = nil, dropL1Sig: Bool = false, rootGranter: Identity? = nil) throws -> Chain {
        let rg = rootGranter ?? local
        let root = try token(rg, x, parent: nil)
        let l1 = try token(x, y, parent: root.hash)
        let l2 = try token(y, z, parent: l1.hash, expiresAt: l2ExpiresAt)
        var all = [local.peerEntity, rg.peerEntity, x.peerEntity, y.peerEntity, z.peerEntity, root, l1, l2,
                   try rg.signatureEntity(target: root.hash), try y.signatureEntity(target: l2.hash)]
        if !dropL1Sig { all.append(try x.signatureEntity(target: l1.hash)) }
        return Chain(root: root, l1: l1, l2: l2, all: all)
    }

    // MARK: - 1. revoke is the ordinary check (landed §6.2)

    // A holder revoking its OWN token while presenting it is authorized iff that token
    // covers `system/capability:revoke` on itself — the ordinary check, nothing more.
    // BEFORE (2026-10-07, `swift test --filter RevocationRev4Tests`): the revoke-capable row
    // answered 403 capability_denied — every target-carried revoke was case (b) only.
    func testSelfHeldRevokeIsCaseA() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        var (s, code) = try await revoke(peer, by: z, target: c.l2.hash, presenting: c.l2.hash, included: c.all)
        XCTAssertEqual(s, 200, "Z holds l2, whose scope covers system/capability:revoke on it: case (a) (got \(code ?? ""))")
        let m = await peer.store.getAt(path: markerPath(c.l2.hash))
        XCTAssertEqual(m?.data.bytesAt("token"), c.l2.hash, "case (a) writes the marker (rev 12: no revoked_by)")

        let peer2 = try await Peer(seed: localSeed)
        let narrow = try token(y, z, parent: c.l1.hash, grants: [narrowGrant(handler: "system/tree", op: "get")])
        let inc = c.all + [narrow, try y.signatureEntity(target: narrow.hash)]
        (s, code) = try await revoke(peer2, by: z, target: narrow.hash, presenting: narrow.hash, included: inc)
        XCTAssertEqual(s, 403, "Z's own token without revoke scope: case (a) check_permission refuses")
        XCTAssertEqual(code, "capability_denied")
        let bound = await peer2.store.isBound(path: markerPath(narrow.hash))
        XCTAssertFalse(bound, "a refused revoke writes nothing")
    }

    // A revoke carrying a capability that does not cover revoke is refused, whoever
    // granted the target (no granter-identity check — landed §6.2).
    func testNoCaseBFallbackForANonTargetCapability() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        let narrow = try token(local, y, parent: nil, grants: [narrowGrant(handler: "system/tree", op: "get")])
        let inc = c.all + [narrow, try local.signatureEntity(target: narrow.hash)]
        let (s, code) = try await revoke(peer, by: y, target: c.l2.hash, presenting: narrow.hash, included: inc)
        XCTAssertEqual(s, 403, "a capability that does not cover revoke: refused, though Y granted the target")
        XCTAssertEqual(code, "capability_denied")
    }

    func testCaseAStillDecidedAsBefore() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        let (s, code) = try await revoke(peer, by: x, target: c.l2.hash, presenting: c.root.hash, included: c.all)
        XCTAssertEqual(s, 200, "X's root covers system/capability:revoke: case (a) (got \(code ?? ""))")
        let bound = await peer.store.isBound(path: markerPath(c.l2.hash))
        XCTAssertTrue(bound, "case (a) writes the marker")
    }

    // MARK: - 2/3. multi-granter root: withdrawal, and the count

    struct Group { let root: BuiltEntity; let child: BuiltEntity; let all: [BuiltEntity] }

    /// M = {local, A, B} threshold 2, granted to Z, signed by `signedBy`; child M → Y by Z.
    func group(signedBy: [Identity]) throws -> Group {
        let m = try groupRoot(signers: [local, a, b], threshold: 2, grantee: z)
        let child = try token(z, y, parent: m.hash)
        var all = [local.peerEntity, a.peerEntity, b.peerEntity, z.peerEntity, y.peerEntity, m, child,
                   try z.signatureEntity(target: child.hash)]
        for s in signedBy { all.append(try s.signatureEntity(target: m.hash)) }
        return Group(root: m, child: child, all: all)
    }

    func readEcho(_ peer: Peer, _ g: Group) async throws -> UInt64? {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        return try await send(peer, by: z, uri: "/" + local.peerID + "/system/tree", op: "get", params: params,
                              capability: g.root.hash, included: g.all, targets: ["public/x"], rid: "r4-get").0
    }

    // Landed §5.5 M6 root trust, on the NORMAL verification path (not only case (b)):
    // "the local peer MUST be in the cap's `signers` set AND MUST have signed". A 2-of-3
    // root the local peer is in, carrying the other two constituents' signatures, must
    // not verify.
    // BEFORE (2026-10-07): the M6 "has signed" half ran only under signatureAndRootOnly,
    // so this root authorized (the read answered 404, not 403).
    func testM6LocalInSignersButUnsignedIsDenied() async throws {
        let peer = try await Peer(seed: localSeed)
        let signed = try group(signedBy: [local, a])
        let ok = try await readEcho(peer, signed)
        XCTAssertNotEqual(ok, 403, "antecedent: the local peer signed, threshold met")
        let unsignedLocal = try group(signedBy: [a, b])
        let st = try await readEcho(peer, unsignedLocal)
        XCTAssertEqual(st, 403, "M6: the local peer is in signers but did not sign: the root must not verify")
    }

    // MARK: - 7. S-13: an undeclared constraint key skips the entry

    func echo(_ peer: Peer, grants: [CBORValue]) async throws -> (UInt64?, String?) {
        let cap = try token(local, y, parent: nil, grants: grants)
        let params = try Model.make(type: "system/validate/echo-request", fields: [("value", .text("v"))])
        return try await send(peer, by: y, uri: "/" + local.peerID + "/system/validate/echo", op: "echo",
                              params: params, capability: cap.hash,
                              included: [local.peerEntity, cap, try local.signatureEntity(target: cap.hash)], rid: "r4-echo")
    }

    // BEFORE: the constrained-only grant answered 200 at a handler declaring no keys.
    func testUndeclaredConstraintKeySkipsTheEntry() async throws {
        let peer = try await Peer(seed: localSeed, conformanceHandlers: true)
        let constrained = narrowGrant(handler: "system/validate/echo", op: "echo",
                                      constraints: .textMap([("max_bytes", .uint(10))]))
        let plain = narrowGrant(handler: "system/validate/echo", op: "echo")
        var (s, code) = try await echo(peer, grants: [plain])
        XCTAssertEqual(s, 200, "antecedent: the unconstrained entry authorizes echo (got \(code ?? ""))")
        (s, code) = try await echo(peer, grants: [constrained])
        XCTAssertEqual(s, 403, "echo declares no constraint keys: the only entry is unreadable for it")
        XCTAssertEqual(code, "capability_denied")
        (s, code) = try await echo(peer, grants: [constrained, plain])
        XCTAssertEqual(s, 200, "the unreadable entry is SKIPPED, not a deny: the next entry authorizes (got \(code ?? ""))")
        // A handler that declares the key reads the entry.
        let path = "/" + local.peerID + "/system/validate/echo"
        guard let manifest = await peer.store.getAt(path: path), case .map(var pairs) = manifest.data else {
            return XCTFail("precondition: the echo manifest is bound")
        }
        pairs.append((.text("constraint_keys"), .array([.text("max_bytes")])))
        // K8 (2026-12-07): the peer's own re-declaration (`installManifest`), so the echo body stays
        // bound; a tree WRITE at this path now has no runnable body (501).
        await peer.installManifest(pattern: "system/validate/echo",
                                   try Model.make(type: "system/handler", data: .map(pairs)).entity)
        (s, code) = try await echo(peer, grants: [constrained])
        XCTAssertEqual(s, 200, "echo now declares max_bytes: the entry is readable (got \(code ?? ""))")
    }

    // A constrained entry never authorizes a path at the tree (built-in: declares none).
    // BEFORE: 200/404 (the entry was read).
    func testConstrainedEntryAtTheTreeIsSkipped() async throws {
        let peer = try await Peer(seed: localSeed)
        let cap = try token(local, y, parent: nil, grants: [
            narrowGrant(handler: "system/tree", op: "get", constraints: .textMap([("k", .text("v"))]))])
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        let (s, code) = try await send(peer, by: y, uri: "/" + local.peerID + "/system/tree", op: "get", params: params,
                                       capability: cap.hash,
                                       included: [local.peerEntity, cap, try local.signatureEntity(target: cap.hash)],
                                       targets: ["public/x"], rid: "r4-tree")
        XCTAssertEqual(s, 403, "the tree declares no constraint keys")
        XCTAssertEqual(code, "capability_denied")
    }
}
