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
                                  ("threshold", .uint(threshold)),
                                  ("audience", .bytes(local.identityHash))])),   // rev 6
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
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: capability, resourceTargets: targets)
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
    func withdrawalPath(_ root: [UInt8], _ signer: Identity) -> String {
        "/" + local.peerID + "/system/capability/withdrawals/" + Hex.encode(root) + "/" + Hex.encode(signer.identityHash)
    }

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

    // MARK: - 1. case (b) is carried as the target

    // BEFORE: X/l2 and Y/l2 → 403 (grantee ≠ author, normal verification); Z/l2 → 200 (Z's
    // own capability covers revoke: case (a)); expired → 403; already-revoked chain → 403.
    func testCaseBIsDecidedByTheTargetPredicate() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        var (s, code) = try await revoke(peer, by: x, target: c.l2.hash, presenting: c.l2.hash, included: c.all)
        XCTAssertEqual(s, 200, "X granted l1, above l2: case (b) must accept (got \(code ?? ""))")
        let m = await peer.store.getAt(path: markerPath(c.l2.hash))
        XCTAssertEqual(m?.data.bytesAt("revoked_by"), x.identityHash, "the marker records X as the revoker")
        (s, code) = try await revoke(peer, by: y, target: c.l2.hash, presenting: c.l2.hash, included: c.all)
        XCTAssertEqual(s, 200, "Y granted l2 itself: case (b) must accept (got \(code ?? ""))")
        // Z (l2's grantee, a granter of nothing) presenting l2 used to be asserted 403 here as
        // "case (b) must refuse". It is case (a) now — see testSelfHeldRevokeIsCaseA.
    }

    // A holder revoking its OWN token while presenting it (`capability` == target, author ==
    // the target's grantee, a granter of nothing at or above it) fails the case-(b) predicate
    // and is decided as CASE (A): ordinary verification + check_permission on that same
    // token. Aligned with go (9695805) and our Q-31 recommendation.
    // BEFORE (2026-10-07, `swift test --filter RevocationRev4Tests`): the revoke-capable row
    // answered 403 capability_denied — every target-carried revoke was case (b) only.
    func testSelfHeldRevokeIsCaseA() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        var (s, code) = try await revoke(peer, by: z, target: c.l2.hash, presenting: c.l2.hash, included: c.all)
        XCTAssertEqual(s, 200, "Z holds l2, whose scope covers system/capability:revoke on it: case (a) (got \(code ?? ""))")
        let m = await peer.store.getAt(path: markerPath(c.l2.hash))
        XCTAssertEqual(m?.data.bytesAt("revoked_by"), z.identityHash, "case (a) writes the marker, Z as the revoker")

        let peer2 = try await Peer(seed: localSeed)
        let narrow = try token(y, z, parent: c.l1.hash, grants: [narrowGrant(handler: "system/tree", op: "get")])
        let inc = c.all + [narrow, try y.signatureEntity(target: narrow.hash)]
        (s, code) = try await revoke(peer2, by: z, target: narrow.hash, presenting: narrow.hash, included: inc)
        XCTAssertEqual(s, 403, "Z's own token without revoke scope: case (a) check_permission refuses")
        XCTAssertEqual(code, "capability_denied")
        let bound = await peer2.store.isBound(path: markerPath(narrow.hash))
        XCTAssertFalse(bound, "a refused revoke writes nothing")
    }

    func testCaseBIgnoresExpiryAndRevocation() async throws {
        let peer = try await Peer(seed: localSeed)
        let dead = try chain(l2ExpiresAt: now - 5_000)
        var (s, code) = try await revoke(peer, by: y, target: dead.l2.hash, presenting: dead.l2.hash, included: dead.all)
        XCTAssertEqual(s, 200, "an EXPIRED target is still revocable by its granter (got \(code ?? ""))")
        let exp = await peer.store.getAt(path: markerPath(dead.l2.hash))?.data.uintAt("expires_at")
        XCTAssertEqual(exp, dead.l2.entity.data.uintAt("expires_at"), "the marker copies the target's expires_at")

        let c = try chain()
        (s, code) = try await revoke(peer, by: x, target: c.l1.hash, presenting: c.l1.hash, included: c.all)
        XCTAssertEqual(s, 200, "antecedent: X revokes l1 (got \(code ?? ""))")
        (s, code) = try await revoke(peer, by: y, target: c.l2.hash, presenting: c.l2.hash, included: c.all)
        XCTAssertEqual(s, 200, "a target whose chain is already revoked is still revocable (got \(code ?? ""))")
    }

    func testCaseBRefusesAnUnverifiedChain() async throws {
        let peer = try await Peer(seed: localSeed)
        let noSig = try chain(dropL1Sig: true)
        var (s, code) = try await revoke(peer, by: y, target: noSig.l2.hash, presenting: noSig.l2.hash, included: noSig.all)
        XCTAssertEqual(s, 403, "l1 carries no signature: the target chain does not verify")
        XCTAssertEqual(code, "capability_denied")
        let foreign = try chain(rootGranter: w)
        (s, code) = try await revoke(peer, by: x, target: foreign.l1.hash, presenting: foreign.l1.hash, included: foreign.all)
        XCTAssertEqual(s, 403, "a chain rooted at another peer does not verify HERE")
        XCTAssertEqual(code, "capability_denied")
    }

    // BEFORE: 200 — check_permission refused Y's narrow capability, and the rev-3 fallback
    // then accepted it because Y granted l2.
    func testNoCaseBFallbackForANonTargetCapability() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        let narrow = try token(local, y, parent: nil, grants: [narrowGrant(handler: "system/tree", op: "get")])
        let inc = c.all + [narrow, try local.signatureEntity(target: narrow.hash)]
        let (s, code) = try await revoke(peer, by: y, target: c.l2.hash, presenting: narrow.hash, included: inc)
        XCTAssertEqual(s, 403, "a revoke carrying a NON-target capability is case (a) only — no case-(b) fallback")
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

    // BEFORE: A/M → 403 (A is not M's grantee).
    func testConstituentWithdrawsItsSignature() async throws {
        let peer = try await Peer(seed: localSeed)
        let g = try group(signedBy: [local, a, b])
        var (s, code) = try await revoke(peer, by: a, target: g.root.hash, presenting: g.root.hash, included: g.all)
        XCTAssertEqual(s, 200, "A signed M: its case-(b) revoke withdraws its signature (got \(code ?? ""))")
        let wd = await peer.store.getAt(path: withdrawalPath(g.root.hash, a))
        XCTAssertNotNil(wd, "a withdrawal is bound at withdrawals/{hex(M)}/{hex(A)}")
        XCTAssertEqual(wd?.data.bytesAt("token"), g.root.hash)
        XCTAssertEqual(wd?.data.bytesAt("signer"), a.identityHash)
        XCTAssertNotNil(wd?.data.uintAt("revoked_at"))
        var marked = await peer.store.isBound(path: markerPath(g.root.hash))
        XCTAssertFalse(marked, "a withdrawal is not a revocation marker")

        (s, code) = try await revoke(peer, by: w, target: g.root.hash, presenting: g.root.hash, included: g.all + [w.peerEntity])
        XCTAssertEqual(s, 403, "W is not in signers")
        // A constituent is a granter only of its own signature: not of a link below the group.
        (s, code) = try await revoke(peer, by: b, target: g.child.hash, presenting: g.child.hash, included: g.all)
        XCTAssertEqual(s, 403, "B (a constituent) is not a granter of a link below the group root")
        XCTAssertEqual(code, "capability_denied")
        marked = await peer.store.isBound(path: markerPath(g.child.hash))
        XCTAssertFalse(marked)
        (s, code) = try await revoke(peer, by: z, target: g.child.hash, presenting: g.child.hash, included: g.all)
        XCTAssertEqual(s, 200, "Z granted the child under the group root: case (b) (got \(code ?? ""))")
    }

    func testUnsignedConstituentCannotWithdraw() async throws {
        let peer = try await Peer(seed: localSeed)
        let g = try group(signedBy: [local, b])
        let (s, code) = try await revoke(peer, by: a, target: g.root.hash, presenting: g.root.hash, included: g.all)
        XCTAssertEqual(s, 403, "A is in signers but did not sign M: nothing to withdraw")
        XCTAssertEqual(code, "capability_denied")
    }

    func readEcho(_ peer: Peer, _ g: Group) async throws -> UInt64? {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        return try await send(peer, by: z, uri: "/" + local.peerID + "/system/tree", op: "get", params: params,
                              capability: g.root.hash, included: g.all, targets: ["public/x"], rid: "r4-get").0
    }

    // BEFORE: a withdrawal bound in the store changed nothing — the exact-threshold root
    // still authorized (200/404, not 403).
    func testWithdrawalCountsAgainstThreshold() async throws {
        let exact = try group(signedBy: [local, a])
        let p1 = try await Peer(seed: localSeed)
        var st = try await readEcho(p1, exact)
        XCTAssertNotEqual(st, 403, "antecedent: a 2-of-3 root signed by two verifies")
        let wd = try Model.make(type: "system/capability/withdrawal", fields: [
            ("token", .bytes(exact.root.hash)), ("signer", .bytes(a.identityHash)), ("revoked_at", .uint(now))])
        await p1.store.bind(path: withdrawalPath(exact.root.hash, a), wd.entity)
        st = try await readEcho(p1, exact)
        XCTAssertEqual(st, 403, "signed by exactly threshold, one withdrawn: below threshold, the root dies")

        let slack = try group(signedBy: [local, a, b])
        let p2 = try await Peer(seed: localSeed)
        var (s, _) = try await revoke(p2, by: a, target: slack.root.hash, presenting: slack.root.hash, included: slack.all)
        XCTAssertEqual(s, 200)
        st = try await readEcho(p2, slack)
        XCTAssertNotEqual(st, 403, "signed by three, one withdrawn: still at threshold, the root survives")
        (s, _) = try await revoke(p2, by: b, target: slack.root.hash, presenting: slack.root.hash, included: slack.all)
        XCTAssertEqual(s, 200)
        st = try await readEcho(p2, slack)
        XCTAssertEqual(st, 403, "two of three withdrawn: below threshold")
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

    // S-7 rev 4 "the reservation binds every write path": `system/handler` unregister
    // unbinds paths derived from the request's pattern. A pattern naming a grow-only
    // entry must not delete it (a deleted marker revives a revoked chain).
    // BEFORE (2026-10-07): both unregisters answered 200 and unbound the marker / withdrawal.
    func testUnregisterCannotUnbindGrowOnly() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        var (s, code) = try await revoke(peer, by: x, target: c.l1.hash, presenting: c.l1.hash, included: c.all)
        XCTAssertEqual(s, 200, "antecedent: X revokes l1 (got \(code ?? ""))")
        let g = try group(signedBy: [local, a, b])
        (s, code) = try await revoke(peer, by: a, target: g.root.hash, presenting: g.root.hash, included: g.all)
        XCTAssertEqual(s, 200, "antecedent: A withdraws (got \(code ?? ""))")
        let wide = try token(local, y, parent: nil)
        let inc = c.all + g.all + [wide, try local.signatureEntity(target: wide.hash)]
        let prefix = "/" + local.peerID + "/"
        for abs in [markerPath(c.l1.hash), withdrawalPath(g.root.hash, a)] {
            let rel = String(abs.dropFirst(prefix.count))
            let params = try Model.emptyParams()
            (s, code) = try await send(peer, by: y, uri: "/" + local.peerID + "/system/handler", op: "unregister",
                                       params: params, capability: wide.hash, included: inc,
                                       targets: ["system/handler/" + rel], rid: "r4-unreg")
            XCTAssertEqual(s, 403, "unregister at \(rel) must be refused")
            XCTAssertEqual(code, "permission_denied")
            let still = await peer.store.isBound(path: abs)
            XCTAssertTrue(still, "unregister unbound the grow-only entry at \(rel)")
        }
    }

    // MARK: - 5. per-revoker quota

    // BEFORE: the first case-(b) revoke answered 403 (grantee ≠ author).
    func testCaseBQuotaPerRevokerAcrossMarkersAndWithdrawals() async throws {
        XCTAssertEqual(Peer.CASE_B_QUOTA_PER_REVOKER, 1024, "S-7 rev 4's declared quota")
        let peer = try await Peer(seed: localSeed)
        // A is the grantee of a local root, so A is the granter of every link it mints below it.
        let root = try token(local, a, parent: nil)
        let base: [BuiltEntity] = [local.peerEntity, a.peerEntity, y.peerEntity, root,
                                   try local.signatureEntity(target: root.hash)]
        func link(_ i: Int) throws -> [BuiltEntity] {
            let l = try token(a, y, parent: root.hash, nonce: UInt64(i))
            return [l, try a.signatureEntity(target: l.hash)]
        }
        for i in 0..<1023 {
            let l = try link(i)
            let (s, code) = try await revoke(peer, by: a, target: l[0].hash, presenting: l[0].hash,
                                             included: base + l, rid: "q\(i)")
            if s != 200 { return XCTFail("case-(b) revoke #\(i) must be accepted (got \(s ?? 0) \(code ?? ""))") }
        }
        // The 1024th write by A is a WITHDRAWAL: both kinds count against one quota.
        let g = try group(signedBy: [local, a, b])
        var (s, code) = try await revoke(peer, by: a, target: g.root.hash, presenting: g.root.hash, included: g.all)
        XCTAssertEqual(s, 200, "the 1024th case-(b) write is within the quota (got \(code ?? ""))")
        let over = try link(5000)
        (s, code) = try await revoke(peer, by: a, target: over[0].hash, presenting: over[0].hash, included: base + over)
        XCTAssertEqual(s, 429, "the 1025th case-(b) write by A is past the quota")
        XCTAssertEqual(code, "rate_limited")
        let bound = await peer.store.isBound(path: markerPath(over[0].hash))
        XCTAssertFalse(bound, "past the quota nothing is written")
        // Per revoker: B still has its whole quota.
        (s, code) = try await revoke(peer, by: b, target: g.root.hash, presenting: g.root.hash, included: g.all)
        XCTAssertEqual(s, 200, "the quota is per revoker: B is unaffected by A (got \(code ?? ""))")
    }

    // The quota under concurrency, at the store (no RED run: the API is new with the fix).
    // 64 racing writes by one revoker against a limit of 10: exactly 10 bind, never more —
    // the check, the bind and the charge are one actor step.
    func testCaseBQuotaHoldsUnderConcurrentWrites() async throws {
        let store = Store()
        let revoker = a.identityHash
        let outcomes = await withTaskGroup(of: Store.CountedBind.self) { group -> [Store.CountedBind] in
            for i in 0..<64 {
                group.addTask {
                    let e = try! Model.make(type: "system/capability/revocation",
                                            data: .textMap([("token", .bytes([UInt8(i)])), ("revoked_at", .uint(1))]))
                    return await store.bindIfAbsentCounted(path: "/p/system/capability/revocations/\(i)", e.entity,
                                                           revoker: revoker, limit: 10)
                }
            }
            var out: [Store.CountedBind] = []
            for await o in group { out.append(o) }
            return out
        }
        XCTAssertEqual(outcomes.filter { $0 == .bound }.count, 10, "exactly the quota binds")
        XCTAssertEqual(outcomes.filter { $0 == .overQuota }.count, 54, "every other write is refused")
        let other = try Model.make(type: "system/capability/revocation", data: .textMap([("token", .bytes([0xFF]))]))
        let o = await store.bindIfAbsentCounted(path: "/p/x", other.entity, revoker: b.identityHash, limit: 10)
        XCTAssertEqual(o, .bound, "another revoker has its own quota")
    }

    // MARK: - 6. grow-only covers withdrawals

    // BEFORE: the put under withdrawals/ answered 200.
    func testTreePutUnderWithdrawalsIsRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        let entity = try Model.make(type: "primitive/string", data: .text("w"))
        let params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(entity.bytes))])
        let into = "system/capability/withdrawals/aa/bb"
        var (s, code) = try await send(peer, by: x, uri: "/" + local.peerID + "/system/tree", op: "put", params: params,
                                       capability: c.root.hash, included: c.all, targets: [into], rid: "r4-put1")
        XCTAssertEqual(s, 403, "a tree put under withdrawals/ is refused for every caller")
        XCTAssertEqual(code, "permission_denied")
        (s, code) = try await send(peer, by: x, uri: "/" + local.peerID + "/system/tree", op: "put", params: params,
                                   capability: c.root.hash, included: c.all,
                                   targets: ["system/capability/withdrawalsX/aa"], rid: "r4-put2")
        XCTAssertEqual(s, 200, "a sibling that only shares the prefix is not in the subtree (got \(code ?? ""))")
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
        await peer.store.bind(path: path, try Model.make(type: "system/handler", data: .map(pairs)).entity)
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
