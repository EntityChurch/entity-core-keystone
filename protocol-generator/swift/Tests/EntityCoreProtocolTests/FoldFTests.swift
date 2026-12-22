// FoldFTests.swift — core PROPOSAL-POST-0.8.4-F DRAFT 1 + Amendment 1 (2026-12-07), and the
// -E DRAFT 2 (Amendment 2) behaviour rows, as a generated peer owes them. Ported from the pilot
// (go fold_f_test.go and round_e_test.go), plus Amendment 1's rows, which the pilot predates.
//
//   row                                                                       test
//   F1 (§4.2 [MUST]) a mint revokes nothing: authenticate, renew and the      testF1AFreshHandshakeRevokesNothing,
//      dialer's mint leave every earlier token live and recorded              testF1AMintWritesNoMarkerAndKeepsEveryRecord
//      (the inversions of Fold0838Tests' .38 and .41 rows)
//   F3 (§6.2 *Withdrawal*) name every unrevoked root (expired too, F10) whose   testF3IssuedRootsForNamesEveryRoot
//      is the identity; fail closed on what cannot be judged                  testF3IssuedRootsForFailsClosed
//   F3 widened (Am. 1 §10.2) … or which a stored `minted_under` entry's        testF3WidenedNamesTheRootsStoredAuthorityRestsOn
//      persisted chain rests on, the record dropped or not
//   F6 (Am. 1 §10.1) ONE reading at both `minted_under` readers: a dropped     testF6BothMintedUnderReadersAgreeOnADroppedRootRecord
//      root record ends neither; a revoke ends both
//   F-7 (§10.3) a dropped record ends nothing built under its token           testF7ADroppedRecordEndsNothingBuiltUnderItsToken
//   F-8 (§10.3) a withdrawal reaches what a dropped record leaves             testF8AWithdrawalReachesWhatADroppedRecordLeaves
//   -E E3 (§6.3) a listing shows a marker-bound path                          testE3ListingShowsAMarkerBinding
//   -E E7 (§3.3) put / register / unregister at a trailing `/` → 400          testE7TrailingSlashIsMalformed
//      malformed_resource; tree:get at a trailing `/` still lists
//
// F-7 and F-8 are driven through `Peer.dispatch` with the real handlers (register, configure,
// revoke, authenticate); the record drop is the operator's act (an unbind at the record path), and
// F-8's naming is `Peer.issuedRootsFor`, this peer's in-process exposure of F3. "Served" for the
// body-less registered handler is 501 unsupported_operation (its grant validated, no body to run);
// a grant that fails dispatch-time validation is 403 permission_denied.
//
// PLANTS (2026-12-07), each applied to the committed tree, the full suite run (640), then restored:
//   P1 the root's record re-read put back at ONE reader (`validateOwnGrant`, after
//      `storedAuthorityHolds`: walk to the root, refuse without `holdsIssuanceRecord`) →
//      testF6BothMintedUnderReadersAgree…, testF7ADroppedRecord…, Release41Tests.testF9… red.
//   P2 the stored-entry walk removed from `issuedRootsFor` (issuance records only) →
//      testF3IssuedRootsForFailsClosed, testF3WidenedNames…, testF8AWithdrawal… red. (The same run
//      also reddened ChannelBindingTests.testB1… — one interop row, `included_unsupported_format`,
//      "no response" — and PseudocodeTranscriptionTests.testPT_SV6…, the known hash-seed flake;
//      neither reaches `issuedRootsFor`, and both ran green 3/3 on the restored tree.)
//   P3 the -P marker put back in `mintGrant` (a marker on the token the last handshake delivered
//      to the same remote) → testF1AFreshHandshakeRevokesNothing, testF1AMintWritesNoMarker…,
//      testF3IssuedRootsForNamesEveryRoot red.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class FoldFTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xF1), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xF1), count: 32))
    let r = try! Identity(seed: Array(repeating: UInt8(0xF2), count: 32))       // R, the registrant
    let q = try! Identity(seed: Array(repeating: UInt8(0xF3), count: 32))       // Q, whose entry R writes
    let opr = try! Identity(seed: Array(repeating: UInt8(0xF4), count: 32))     // the operator's harness
    let caller = try! Identity(seed: Array(repeating: UInt8(0xF5), count: 32))  // dispatches the handler
    let other = try! Identity(seed: Array(repeating: UInt8(0xF6), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    func grant(_ handler: String, _ op: String) -> CBORValue {
        .textMap([("handlers", scope([handler])), ("operations", scope([op])), ("resources", scope([lp + "*"]))])
    }

    var reg: CBORValue { grant("system/handler", "*") }
    var cfg: CBORValue { grant("system/capability", "configure") }
    var tget: CBORValue { grant("system/tree", "get") }
    var tput: CBORValue { grant("system/tree", "put") }

    /// A root from the local peer to `to`, signed in-process, with what verifying it needs. A
    /// recorded send (`dispatchEstablished`) records it; an unrecorded one does not.
    func rootCap(_ to: Identity, grants: [CBORValue], parent: BuiltEntity? = nil,
                 from: Identity? = nil) throws -> (BuiltEntity, [BuiltEntity]) {
        let granter = from ?? local
        var f: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(to.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 60_000)),
            ("nonce", .bytes((0..<16).map { _ in UInt8.random(in: 0...255) })),
        ]
        if let parent { f.append(("parent", .bytes(parent.hash))) }
        let t = try Model.make(type: "system/capability/token", fields: f)
        return (t, [local.peerEntity, granter.peerEntity, to.peerEntity, t, try granter.signatureEntity(target: t.hash)])
    }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue?; let included: [BuiltEntity] }

    func connID(_ id: Identity) -> Int { Int(id.seed[0]) }

    /// One EXECUTE as `by`. `record`: through `dispatchEstablished` (the fixture's signing act
    /// records the roots it signed); otherwise through `dispatch` on an established session, so a
    /// root whose record the operator dropped stays dropped.
    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity, cap: [UInt8],
              included: [BuiltEntity], targets: [String]? = nil, rid: String, record: Bool = true) async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: cap, resourceTargets: targets,
                                         audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d: Peer.DispatchResult
        if record {
            d = try await peer.dispatchEstablished(env, connID: connID(by), as: by)
        } else {
            let conn = connID(by) + 1000
            if !(await peer.session(conn).established) { _ = try await peer.authenticateSession(conn, as: by) }
            d = await peer.dispatch(env, connID: conn, outbound: nil)
        }
        let result = d.response.entity.data.mapValue("result")
        return Resp(status: d.response.entity.data.uintAt("status"),
                    code: result?.mapValue("data")?.textAt("code"), result: result, included: d.included)
    }

    func expect(_ a: Resp, _ status: UInt64, _ code: String?, _ what: String,
                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(a.status, status, "\(what): status (code \(a.code ?? "-"))", file: file, line: line)
        if let code { XCTAssertEqual(a.code, code, "\(what): code", file: file, line: line) }
    }

    func register(_ peer: Peer, by: Identity, cap: BuiltEntity, _ inc: [BuiltEntity], pattern: String,
                  rid: String) async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/handler", op: "register",
                       params: try Model.make(type: "system/handler/register-request",
                                              fields: [("requested_scope", .array([tget]))]),
                       cap: cap.hash, included: inc, targets: ["system/handler/" + pattern], rid: rid)
    }

    func configure(_ peer: Peer, by: Identity, cap: BuiltEntity, _ inc: [BuiltEntity], for who: Identity,
                   grants: [CBORValue], rid: String) async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/capability", op: "configure",
                       params: try Model.make(type: "system/capability/policy-entry", fields: [
                           ("grants", .array(grants)), ("peer_pattern", .text(who.peerID))]),
                       cap: cap.hash, included: inc, rid: rid)
    }

    /// Dispatch the registered (body-less) handler at `pattern` as `caller`, under the caller's
    /// own root: 501 while its grant holds, 403 permission_denied once §6.8 refuses it.
    func run(_ peer: Peer, _ pattern: String, rid: String) async throws -> Resp {
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        let (c, cinc) = try rootCap(caller, grants: [.textMap([("handlers", any), ("operations", any),
                                                               ("resources", scope([lp + "*"]))])])
        return try await send(peer, by: caller, uri: lp + pattern, op: "run",
                              params: try Model.make(type: "primitive/any", fields: []),
                              cap: c.hash, included: cinc, rid: rid)
    }

    /// The operator's `revoke` of `token`, on the wire path, under the operator's own root.
    func revoke(_ peer: Peer, _ token: [UInt8], rid: String) async throws -> Resp {
        let (c, cinc) = try rootCap(opr, grants: [grant("system/capability", "revoke")])
        return try await send(peer, by: opr, uri: lp + "system/capability", op: "revoke",
                              params: try Model.make(type: "system/capability/revoke-request",
                                                     fields: [("token", .bytes(token))]),
                              cap: c.hash, included: cinc, rid: rid)
    }

    /// `tree:get` of `system/type/system/peer` presenting `cap` (a read `tget` covers).
    func present(_ peer: Peer, by: Identity, _ cap: BuiltEntity, _ inc: [BuiltEntity], rid: String,
                 record: Bool = true) async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []), cap: cap.hash,
                       included: inc, targets: ["system/type/system/peer"], rid: rid, record: record)
    }

    /// Q authenticates on a fresh session: the grants of the token it receives.
    func authenticateQ(_ peer: Peer, conn: Int) async throws -> [CBORValue] {
        let d = try await peer.authenticateSession(conn, as: q)
        XCTAssertEqual(d.response.entity.data.uintAt("status"), 200, "Q's authenticate")
        let t = try XCTUnwrap(d.included.first { $0.type == "system/capability/token" }, "Q received no token")
        return t.data.arrayAt("grants") ?? []
    }

    func dropRecord(_ peer: Peer, _ h: [UInt8]) async {
        await peer.store.unbind(path: peer.issuanceRecordPath(h))
        let held = await peer.holdsIssuanceRecord(h)
        XCTAssertFalse(held, "antecedent: the record is dropped")
    }

    func mark(_ peer: Peer, _ h: [UInt8]) async throws {
        let m = try Model.make(type: "system/capability/revocation",
                               data: .textMap([("token", .bytes(h)), ("revoked_at", .uint(now))]))
        await peer.store.bind(path: peer.revocationMarkerPath(h), m.entity)
    }

    func names(_ roots: [Entity]) -> Set<String> { Set(roots.compactMap { $0.contentHash.map(Hex.encode) }) }

    var floorCount: Int { SeedPolicy.discoveryFloor.count }

    /// Whether a delivered grant set carries the entry's grant (`tget`: `system/tree` `get` over
    /// `/{local}/*`, which no floor grant names).
    func hasEntryGrant(_ g: [CBORValue]) -> Bool {
        g.contains { e in
            e.mapValue("handlers")?.mapValue("include")?.arrayValue?.contains(.text("system/tree")) == true &&
            e.mapValue("operations")?.mapValue("include")?.arrayValue?.contains(.text("get")) == true &&
            e.mapValue("resources")?.mapValue("include")?.arrayValue?.contains(.text(lp + "*")) == true
        }
    }

    // MARK: - F1: a mint revokes nothing

    /// A second authenticate, a renew, and another remote's authenticate leave every earlier
    /// token unmarked, recorded and served. (Inverts testFold38FreshHandshakeRevokesTheTokenItReplaces.)
    func testF1AFreshHandshakeRevokesNothing() async throws {
        let p = try await Peer(seed: localSeed, seedPolicy: .debugOpen())
        func auth(_ conn: Int, _ id: Identity) async throws -> (BuiltEntity, [BuiltEntity]) {
            let d = try await p.authenticateSession(conn, as: id)
            XCTAssertEqual(d.response.entity.data.uintAt("status"), 200)
            return (try XCTUnwrap(d.included.first { $0.type == "system/capability/token" }), d.included)
        }
        let (t1, i1) = try await auth(1, r)
        let (t2, i2) = try await auth(2, r)
        XCTAssertNotEqual(t1.hash, t2.hash, "the second handshake returned the first token: the mint was not fresh")
        let renew = try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: "f1-renew", uri: "system/protocol/connect", operation: "renew", params: try Model.emptyParams()))
        let rn = await p.dispatch(try Wire.decodeEnvelope(renew), connID: 2, outbound: nil)
        XCTAssertEqual(rn.response.entity.data.uintAt("status"), 200, "renew")
        let t3 = try XCTUnwrap(rn.included.first { $0.type == "system/capability/token" })
        XCTAssertNotEqual(t3.hash, t2.hash, "renew minted fresh")
        _ = try await auth(3, other)
        for (name, t) in [("T1 (authenticate)", t1), ("T2 (a second authenticate)", t2), ("T3 (renew)", t3)] {
            let marked = await p.revocationMarkerExists(t.hash)
            XCTAssertFalse(marked, "F1: a later mint wrote a marker on \(name)")
            let held = await p.holdsIssuanceRecord(t.hash)
            XCTAssertTrue(held, "F1: a later mint dropped \(name)'s record")
        }
        expect(try await present(p, by: r, t1, i1, rid: "f1-a", record: false), 200, nil, "T1, after two fresh mints")
        expect(try await present(p, by: r, t2, i2, rid: "f1-b", record: false), 200, nil, "T2, after renew")
        expect(try await present(p, by: r, t3, rn.included, rid: "f1-c", record: false), 200, nil, "T3")
    }

    /// The mint writes nothing under revocations/: with every marker write failing, authenticate
    /// and the dialer's mint still land, and every earlier record stays. (Inverts
    /// testFold38FailedReplacementMarkerFailsTheMint and
    /// testFold41FailedReplacementMarkerUnbindsTheFreshRecord.)
    func testF1AMintWritesNoMarkerAndKeepsEveryRecord() async throws {
        let p = try await Peer(seed: localSeed, seedPolicy: .debugOpen())
        let first = try await p.authenticateSession(1, as: r)
        let t1 = try XCTUnwrap(first.included.first { $0.type == "system/capability/token" })
        func records() async -> Set<String> {
            Set(await p.store.listing(prefix: lp + "system/capability/issued/").map { $0.segment })
        }
        let before = await records()
        await p.store.injectWriteFault(prefix: lp + "system/capability/revocations/")
        let second = try await p.authenticateSession(2, as: r)
        XCTAssertEqual(second.response.entity.data.uintAt("status"), 200, "F1: authenticate with marker writes faulted")
        do {
            let m = try await p.mintGrant(remoteIdentityHash: r.identityHash, remotePeerID: r.peerID)
            XCTAssertNotNil(m, "F1: the dialer's mint delivered nothing")
        } catch {
            XCTFail("F1: the dialer's mint failed with marker writes faulted (\(error)): the mint wrote a marker")
        }
        await p.store.clearWriteFaults()
        let after = await records()
        XCTAssertEqual(after.count, before.count + 2, "F1: two mints, two new records")
        XCTAssertTrue(before.isSubset(of: after), "F1: a mint dropped an earlier record")
        expect(try await present(p, by: r, t1, first.included, rid: "f1m", record: false), 200, nil,
               "the first token, after two fresh mints")
    }

    // MARK: - F3: every root issued to an identity

    /// Every root for the identity — both handshakes' and request's, and an EXPIRED one (-F F10,
    /// Amendment 3 §12.1: the naming reads no clock) — and nothing else: not another identity's,
    /// not a revoked one. REWRITTEN 2026-12-07 (K07f K2): this row pinned the expired root as NOT
    /// named, and 3 roots; it is named, and 4.
    func testF3IssuedRootsForNamesEveryRoot() async throws {
        let p = try await Peer(seed: localSeed, seedPolicy: .debugOpen())
        let d1 = try await p.authenticateSession(1, as: r)
        let t1 = try XCTUnwrap(d1.included.first { $0.type == "system/capability/token" })
        let d2 = try await p.authenticateSession(2, as: r)
        let t2 = try XCTUnwrap(d2.included.first { $0.type == "system/capability/token" })
        func recorded(_ to: Identity, expiresAt: UInt64? = nil) async throws -> BuiltEntity {
            var f: [(String, CBORValue)] = [
                ("granter", .bytes(local.identityHash)), ("grantee", .bytes(to.identityHash)),
                ("grants", .array([tget])), ("created_at", .uint(now - 120_000)), ("nonce", Peer.mintNonce())]
            if let expiresAt { f.append(("expires_at", .uint(expiresAt))) }
            let t = try Model.make(type: "system/capability/token", fields: f)
            let ok = await p.recordIssuance(t)
            XCTAssertTrue(ok)
            return t
        }
        let t3 = try await recorded(r)                                         // as `request` records
        let expired = try await recorded(r, expiresAt: now - 10 * 30_000)
        let revoked = try await recorded(r)
        try await mark(p, revoked.hash)
        let others = try await recorded(other)
        let got = names(completeNaming(await p.issuedRootsFor(r.identityHash, now: now)))
        for (name, t) in [("T1 (authenticate)", t1), ("T2 (a second authenticate)", t2), ("T3 (request)", t3),
                          ("an expired root (F10)", expired)] {
            XCTAssertTrue(got.contains(Hex.encode(t.hash)), "F3: \(name) is not named")
        }
        for (name, t) in [("a revoked root", revoked), ("another identity's root", others)] {
            XCTAssertFalse(got.contains(Hex.encode(t.hash)), "F3: \(name) is named")
        }
        XCTAssertEqual(got.count, 4, "F3: \(got.count) roots named, want 4")
    }

    /// F3 fails closed: a record or a stored chain it cannot judge is reported, never a skip.
    /// -F F14 (Amendment 5 §14.1, 2026-12-07): it is UNJUDGED — the naming names every root it can
    /// judge (here `a` and `b`, through their records) and reports itself incomplete, listing the
    /// path. BEFORE: each case below THREW and the naming named nothing (`do { … XCTFail } catch {}`).
    func testF3IssuedRootsForFailsClosed() async throws {
        let p = try await Peer(seed: localSeed)
        func token(_ fields: [(String, CBORValue)]) throws -> BuiltEntity {
            try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(local.identityHash)), ("grants", .array([tget])),
                ("created_at", .uint(now - 60_000)), ("nonce", Peer.mintNonce())] + fields)
        }
        let a = try token([("grantee", .bytes(r.identityHash))])
        let b = try token([("grantee", .bytes(r.identityHash))])
        _ = await p.recordIssuance(a)
        _ = await p.recordIssuance(b)
        var names0 = completeNaming(await p.issuedRootsFor(r.identityHash, now: now))
        XCTAssertEqual(names0.count, 2, "antecedent: both named")
        // A record whose path names one root and whose binding is another.
        await p.store.bind(path: p.issuanceRecordPath(a.hash), b.entity)
        var n = await p.issuedRootsFor(r.identityHash, now: now)
        XCTAssertFalse(n.complete, "F3: a record binding another root was skipped")
        XCTAssertEqual(n.unjudged.map(\.path), [p.issuanceRecordPath(a.hash)], "F14: the record is listed unjudged")
        XCTAssertEqual(names(n.roots), [Hex.encode(b.hash)], "F14: b, judged through its own record, is still named")
        await p.store.bind(path: p.issuanceRecordPath(a.hash), a.entity)
        // A record that names no grantee.
        let odd = try token([])
        await p.store.bind(path: p.issuanceRecordPath(odd.hash), odd.entity)
        n = await p.issuedRootsFor(r.identityHash, now: now)
        XCTAssertFalse(n.complete, "F3: a record naming no grantee was skipped")
        XCTAssertEqual(n.unjudged.map(\.path), [p.issuanceRecordPath(odd.hash)], "F14: the record is listed unjudged")
        XCTAssertEqual(n.roots.count, 2, "F14: a and b are still named")
        await p.store.unbind(path: p.issuanceRecordPath(odd.hash))
        names0 = completeNaming(await p.issuedRootsFor(r.identityHash, now: now))
        XCTAssertEqual(names0.count, 2, "control: the records judge again")
        // F3 widened: a stored entry carrying `minted_under` whose persisted chain's root names no
        // grantee (and has no record) — an error, never a skip.
        await p.store.putEntity(odd.entity)
        let entry = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([])), ("peer_pattern", .text(q.peerID)), ("minted_under", .bytes(odd.hash))])
        await p.store.bind(path: lp + "system/capability/policy/" + q.peerID, entry.entity)
        let qPath = lp + "system/capability/policy/" + q.peerID
        n = await p.issuedRootsFor(r.identityHash, now: now)
        XCTAssertFalse(n.complete, "F3: a stored chain whose root names no grantee was skipped")
        XCTAssertEqual(n.unjudged.map(\.path), [qPath], "F14: the entry is listed unjudged")
        XCTAssertEqual(n.roots.count, 2, "F14: a and b are still named")
        // -F F9 (Am. 2 §11.3): the naming reads no reader's verdict. BEFORE (Amendment 1 build):
        // this entry, once its root was revoked, was one `storedAuthorityHolds` refuses, and the
        // naming SKIPPED it ("a refused stored entry is skipped", names0.count == 2). INVERTED:
        // the entry is walked to its root whatever its readers say, and a root naming no grantee
        // cannot be judged — an error, revoked or not.
        try await mark(p, odd.hash)
        n = await p.issuedRootsFor(r.identityHash, now: now)
        XCTAssertFalse(n.complete, "F9: a refused entry whose root names no grantee was skipped")
        XCTAssertEqual(n.unjudged.map(\.path), [qPath], "F14: the entry is listed unjudged")
        // …and an entry whose chain does not resolve (its readers refuse it too) fails closed.
        // BEFORE: skipped, by the same reader-verdict gate.
        let dangling = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([])), ("peer_pattern", .text(q.peerID)),
            ("minted_under", .bytes(Array(repeating: UInt8(0xAB), count: 32)))])
        await p.store.bind(path: lp + "system/capability/policy/" + q.peerID, dangling.entity)
        let refused = await p.entryIsLive(dangling.entity)
        XCTAssertFalse(refused, "antecedent: the readers refuse an entry whose chain does not resolve")
        n = await p.issuedRootsFor(r.identityHash, now: now)
        XCTAssertFalse(n.complete, "F9: an entry whose chain does not resolve was skipped")
        XCTAssertEqual(n.unjudged.map(\.path), [qPath], "F14: the entry is listed unjudged")
        XCTAssertEqual(n.roots.count, 2, "F14: a and b are still named")
        // Control: a well-formed revoked root, under a refused entry, is judged and not named.
        let gone = try token([("grantee", .bytes(r.identityHash))])
        await p.store.putEntity(gone.entity)
        try await mark(p, gone.hash)
        let onGone = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([])), ("peer_pattern", .text(q.peerID)), ("minted_under", .bytes(gone.hash))])
        await p.store.bind(path: lp + "system/capability/policy/" + q.peerID, onGone.entity)
        names0 = completeNaming(await p.issuedRootsFor(r.identityHash, now: now))
        XCTAssertEqual(names0.count, 2, "control: a revoked root is judged, and not named")
    }

    /// Amendment 1 §10.2: R registers a handler under T1 and configures an entry under T2; the
    /// operator drops both records. F3 still names T1 and T2 — through the stored entries'
    /// persisted chains — once each. A chain through a delegated link is walked to its root, and
    /// the root is named for ITS grantee. A stored entry whose root is revoked names nothing.
    func testF3WidenedNamesTheRootsStoredAuthorityRestsOn() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t1, i1) = try rootCap(r, grants: [reg, cfg, tget])
        let (t2, i2) = try rootCap(r, grants: [reg, cfg, tget])
        expect(try await register(peer, by: r, cap: t1, i1, pattern: "app/f3w", rid: "f3w-reg"), 200, nil, "register under T1")
        expect(try await configure(peer, by: r, cap: t2, i2, for: q, grants: [tget], rid: "f3w-cfg"), 200, nil,
               "configure under T2")
        var got = names(completeNaming(await peer.issuedRootsFor(r.identityHash, now: now)))
        XCTAssertTrue(got.contains(Hex.encode(t1.hash)) && got.contains(Hex.encode(t2.hash)), "antecedent: both named")
        let withRecords = got.count
        await dropRecord(peer, t1.hash)
        await dropRecord(peer, t2.hash)
        let roots = completeNaming(await peer.issuedRootsFor(r.identityHash, now: now))
        got = names(roots)
        XCTAssertTrue(got.contains(Hex.encode(t1.hash)), "F3 widened: T1, which the handler grant rests on, is not named")
        XCTAssertTrue(got.contains(Hex.encode(t2.hash)), "F3 widened: T2, which the policy entry rests on, is not named")
        XCTAssertEqual(roots.count, got.count, "F3 widened: a root named twice")
        XCTAssertEqual(got.count, withRecords, "F3 widened: the drop changed what is named")

        // A delegated chain: local → other (root) → R (L). R registers under L; the root's record
        // is dropped. The root is named for `other`, its grantee; L is no root and is named for no one.
        let (root, _) = try rootCap(other, grants: [reg, cfg, tget])
        let (l, _) = try rootCap(r, grants: [reg, cfg, tget], parent: root, from: other)
        let linc = [local.peerEntity, other.peerEntity, r.peerEntity, root, l,
                    try local.signatureEntity(target: root.hash), try other.signatureEntity(target: l.hash)]
        expect(try await register(peer, by: r, cap: l, linc, pattern: "app/f3d", rid: "f3w-reg2"), 200, nil, "register under L")
        await dropRecord(peer, root.hash)
        let forOther = names(completeNaming(await peer.issuedRootsFor(other.identityHash, now: now)))
        XCTAssertTrue(forOther.contains(Hex.encode(root.hash)), "F3 widened: the delegated chain's root is not named for its grantee")
        got = names(completeNaming(await peer.issuedRootsFor(r.identityHash, now: now)))
        XCTAssertFalse(got.contains(Hex.encode(l.hash)), "F3: a delegated link is named as a root")

        // A revoked root: what rests on it is refused, and it is named no more.
        try await mark(peer, t1.hash)
        got = names(completeNaming(await peer.issuedRootsFor(r.identityHash, now: now)))
        XCTAssertFalse(got.contains(Hex.encode(t1.hash)), "F3: a revoked root is named")
        XCTAssertTrue(got.contains(Hex.encode(t2.hash)), "control: T2 still named")
    }

    // MARK: - F6: one reading at both `minted_under` readers

    /// The handler-grant reader (`validateOwnGrant`) and the policy-entry reader (`entryIsLive`)
    /// agree: a dropped root record ends neither; a revoke of the root ends both.
    func testF6BothMintedUnderReadersAgreeOnADroppedRootRecord() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t1, i1) = try rootCap(r, grants: [reg, cfg, tget])
        expect(try await register(peer, by: r, cap: t1, i1, pattern: "app/f6", rid: "f6-reg"), 200, nil, "register")
        expect(try await configure(peer, by: r, cap: t1, i1, for: q, grants: [tget], rid: "f6-cfg"), 200, nil, "configure")
        let entry = try await XCTUnwrapAsync(await peer.store.getAt(path: lp + "system/capability/policy/" + q.peerID))
        XCTAssertNotNil(entry.data.bytesAt("minted_under"), "antecedent: the entry carries minted_under")
        await dropRecord(peer, t1.hash)
        let grantLive = await peer.validateOwnGrant(pattern: "app/f6") != nil
        let entryLive = await peer.entryIsLive(entry)
        XCTAssertTrue(grantLive, "F6: the handler-grant reader read the dropped root record")
        XCTAssertTrue(entryLive, "F6: the policy-entry reader read the dropped root record")
        XCTAssertEqual(grantLive, entryLive, "F6: the two minted_under readers disagree on a dropped record")
        try await mark(peer, t1.hash)
        let grantAfter = await peer.validateOwnGrant(pattern: "app/f6") != nil
        let entryAfter = await peer.entryIsLive(entry)
        XCTAssertFalse(grantAfter, "control: a revoked root still validates the handler grant")
        XCTAssertFalse(entryAfter, "control: a revoked root still leaves the entry live")
    }

    // MARK: - F-7 and F-8 (§10.3)

    /// The F-7 / F-8 setup: under T1, R registers `app/f7` and configures Q's entry; antecedents
    /// that the handler is served and Q receives the entry's grants.
    func f7Setup(_ peer: Peer, pattern: String) async throws -> (BuiltEntity, [BuiltEntity]) {
        let (t1, i1) = try rootCap(r, grants: [reg, cfg, tget])
        expect(try await register(peer, by: r, cap: t1, i1, pattern: pattern, rid: "f7-reg"), 200, nil, "R registers under T1")
        expect(try await configure(peer, by: r, cap: t1, i1, for: q, grants: [tget], rid: "f7-cfg"), 200, nil,
               "R configures Q's entry under T1")
        expect(try await run(peer, pattern, rid: "f7-run0"), 501, "unsupported_operation", "antecedent: the handler is served")
        let g = try await authenticateQ(peer, conn: 700)
        XCTAssertEqual(g.count, floorCount + 1, "antecedent: Q receives the floor and the entry's grant")
        XCTAssertTrue(hasEntryGrant(g), "antecedent: Q receives the entry's grant (\(g))")
        expect(try await present(peer, by: r, t1, i1, rid: "f7-t1a", record: false), 200, nil, "antecedent: T1 presented")
        return (t1, i1)
    }

    func testF7ADroppedRecordEndsNothingBuiltUnderItsToken() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t1, i1) = try await f7Setup(peer, pattern: "app/f7")
        await dropRecord(peer, t1.hash)
        expect(try await run(peer, "app/f7", rid: "f7-run1"), 501, "unsupported_operation",
               "F-7: the handler, its registrant's root record dropped, is served")
        var g = try await authenticateQ(peer, conn: 701)
        XCTAssertEqual(g.count, floorCount + 1, "F-7: Q's entry, its root record dropped, still grants")
        XCTAssertTrue(hasEntryGrant(g), "F-7: Q receives the entry's grant")
        expect(try await present(peer, by: r, t1, i1, rid: "f7-t1b", record: false), 403, "capability_denied",
               "F-7: T1 itself presented, its record dropped (§5.2 step 4b)")
        // Control: the operator revokes T1.
        expect(try await revoke(peer, t1.hash, rid: "f7-rev"), 200, nil, "the operator revokes T1")
        expect(try await run(peer, "app/f7", rid: "f7-run2"), 403, "permission_denied", "F-7 control: T1 revoked")
        g = try await authenticateQ(peer, conn: 702)
        XCTAssertEqual(g.count, floorCount, "F-7 control: Q receives the floor only")
        XCTAssertFalse(hasEntryGrant(g), "F-7 control: Q still receives the entry's grant")
    }

    func testF8AWithdrawalReachesWhatADroppedRecordLeaves() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t1, _) = try await f7Setup(peer, pattern: "app/f8")
        await dropRecord(peer, t1.hash)
        // The withdrawal of R: the policy write first (R's entry, empty), then `revoke` of every
        // root the peer names for R.
        let empty = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([])), ("peer_pattern", .text(r.peerID))])
        await peer.store.bind(path: lp + "system/capability/policy/" + r.peerID, empty.entity)
        let roots = completeNaming(await peer.issuedRootsFor(r.identityHash, now: now))
        XCTAssertTrue(names(roots).contains(Hex.encode(t1.hash)), "F-8: the naming does not reach T1, whose record is dropped")
        for (i, root) in roots.enumerated() {
            let h = try XCTUnwrap(root.contentHash)
            expect(try await revoke(peer, h, rid: "f8-rev-\(i)"), 200, nil, "revoke a named root")
        }
        expect(try await run(peer, "app/f8", rid: "f8-run"), 403, "permission_denied",
               "F-8: the handler R registered survives R's withdrawal")
        let g = try await authenticateQ(peer, conn: 801)
        XCTAssertEqual(g.count, floorCount, "F-8: Q receives more than the floor after R's withdrawal")
        XCTAssertFalse(hasEntryGrant(g), "F-8: Q still receives R's entry's grant")
        let left = completeNaming(await peer.issuedRootsFor(r.identityHash, now: now))
        XCTAssertTrue(left.isEmpty, "F-8: a root is still named after the withdrawal")
    }

    // MARK: - -E E3, E7

    func listed(_ a: Resp) -> Set<String> {
        guard case let .map(pairs)? = a.result?.mapValue("data")?.mapValue("entries") else { return [] }
        return Set(pairs.compactMap { $0.key.textValue })
    }

    func put(_ peer: Peer, cap: BuiltEntity, _ inc: [BuiltEntity], _ target: String, _ e: BuiltEntity,
             rid: String) async throws -> Resp {
        try await send(peer, by: r, uri: lp + "system/tree", op: "put",
                       params: try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(e.bytes))]),
                       cap: cap.hash, included: inc + [e], targets: [target], rid: rid)
    }

    func list(_ peer: Peer, cap: BuiltEntity, _ inc: [BuiltEntity], _ target: String, rid: String) async throws -> Resp {
        try await send(peer, by: r, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []),
                       cap: cap.hash, included: inc, targets: [target], rid: rid)
    }

    /// E3: the live tree is type-blind — a `system/deletion-marker` put at a path is an ordinary
    /// binding, and a listing shows it.
    func testE3ListingShowsAMarkerBinding() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t, inc) = try rootCap(r, grants: [tget, tput])
        let marker = try Model.make(type: "system/deletion-marker", data: .textMap([]))
        let note = try Model.make(type: "app/note", data: .textMap([("n", .uint(1))]))
        expect(try await put(peer, cap: t, inc, "app/e3/gone", marker, rid: "e3-a"), 200, nil, "put a deletion marker")
        expect(try await put(peer, cap: t, inc, "app/e3/here", note, rid: "e3-b"), 200, nil, "put a control")
        let seen = listed(try await list(peer, cap: t, inc, "app/e3/", rid: "e3-c"))
        XCTAssertTrue(seen.contains("gone"), "E3: the listing omits the marker-bound path (listed \(seen))")
        XCTAssertTrue(seen.contains("here"), "control: the listing omits an ordinary binding (listed \(seen))")
    }

    /// E7: put, register and unregister on a single target ending in `/` → 400 malformed_resource,
    /// nothing written; tree:get at a trailing `/` still lists.
    func testE7TrailingSlashIsMalformed() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t, inc) = try rootCap(r, grants: [tget, tput, reg])
        let note = try Model.make(type: "app/note", data: .textMap([("n", .uint(7))]))
        expect(try await put(peer, cap: t, inc, "app/e7/", note, rid: "e7-a"), 400, "malformed_resource", "put at a trailing /")
        for path in [lp + "app/e7/", lp + "app/e7"] {
            let bound = await peer.store.isBound(path: path)
            XCTAssertFalse(bound, "E7: a refused put bound \(path)")
        }
        expect(try await put(peer, cap: t, inc, "app/e7", note, rid: "e7-b"), 200, nil, "control: the concrete path")
        let l = try await list(peer, cap: t, inc, "app/", rid: "e7-c")
        expect(l, 200, nil, "tree:get at a trailing / is a listing")
        expect(try await register(peer, by: r, cap: t, inc, pattern: "app/e7h/", rid: "e7-d"), 400, "malformed_resource",
               "register at a trailing /")
        let installed = await peer.store.isBound(path: lp + "system/handler/app/e7h/")
        XCTAssertFalse(installed, "E7: a refused register installed an interface")
        expect(try await send(peer, by: r, uri: lp + "system/handler", op: "unregister", params: try Model.emptyParams(),
                              cap: t.hash, included: inc, targets: ["system/handler/app/e7h/"], rid: "e7-e"),
               400, "malformed_resource", "unregister at a trailing /")
        expect(try await register(peer, by: r, cap: t, inc, pattern: "app/e7h", rid: "e7-f"), 200, nil,
               "control: register at the concrete pattern")
    }
}

/// `XCTUnwrap` over an async autoclosure's value.
func XCTUnwrapAsync<T>(_ v: T?, _ message: String = "", file: StaticString = #filePath, line: UInt = #line) async throws -> T {
    try XCTUnwrap(v, message, file: file, line: line)
}
