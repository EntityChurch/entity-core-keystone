// FoldGTests.swift — core PROPOSAL-POST-0.8.4-G DRAFT 1 (G1: `check_path_permission` reads `peers`)
// and PROPOSAL-POST-0.8.4-F Amendment 2 (F7's scope, F9's naming), in process, as a generated peer
// owes them (2026-12-07).
//
//   row                                                                        test
//   G-4 row 2: a handler grant whose only grant covering the path is scoped    testG4RowTwoHandlerGrantScopedAwayDenies
//       to Q denies; `peers` absent and `{include: ["*"]}` allow
//   G-1 a listing omits an entry only a grant scoped away covers, and `count`  testG1ListingOmitsAnEntryOnlyAGrantScopedAwayCovers
//       excludes it (through `Peer.dispatch`)
//   G-2 a `get` of `app/secret` the path check alone decides → 403             testG2GetThePathCheckAloneDecidesIsDenied
//   G-3 a `put` of `app/secret` the path check alone decides → 403, unchanged  testG3PutThePathCheckAloneDecidesIsDenied
//   F-9 (Am. 2 §11.4) a withdrawal of a delegate leaves what the delegator's   testF9AWithdrawalOfADelegateLeavesTheDelegatorsChain
//       link carries; `revoke` of L, or a withdrawal of S, ends it
//   F-10 (Am. 2 §11.4) the naming counts an entry its readers refuse           testF10TheNamingCountsAnEntryItsReadersRefuse
//
// Every G row uses §1's token, BUILT BY DELEGATION: a root from this peer to S whose `peers` is
// `{include: ["*"]}`, and S's link L to R carrying A (`app/*` minus `app/secret`, `peers` absent)
// and B (`app/secret` only, `peers: {include: [Q]}`), so the chain verifies and dispatch passes on
// A. Each row's control is the same token with B's `peers` absent (and, for G-1, `["*"]`).
//
// WHERE THE WIRE SHAPE DOES NOT EXIST HERE (G-2, G-3). The proposal drives `get` / `put` of
// `app/secret` with `resource` OMITTED. This peer's tree handler reads no path from anywhere but
// `resource`: an omitted-`resource` `get` is the ROOT listing (EXTENSION-TREE §2.2a BROAD-RESULT,
// the root checked by `check_caller_path` first), and an omitted-`resource` `put` is
// `400 path_required` (resource-REQUIRED). So no dispatched request at this peer reaches
// `app/secret` with only the path check deciding, and the dispatch drive cannot discriminate
// (token and control answer alike — asserted below as what the route does). G-2 and G-3 are
// therefore driven at the tree handler directly with a context dispatch would build (the §1
// token as the caller's capability, system/tree's serve bound), naming `app/secret`: the
// condition the omitted-`resource` row exists to create — the handler's `check_caller_path` is
// the sole enforcement. G-1 needs no such step: the listing filter is the discrimination, and it
// is driven through `Peer.dispatch`.
//
// PLANTS (2026-12-07), each applied to the green tree, `swift test --filter "FoldGTests|FoldFTests"`
// run (16 cases), then restored from a copy of the green file (the change was not yet committed,
// so `git checkout` would have reverted it too):
//   P1 the G1 condition deleted from `Capability.checkPathPermission` (the `peers` match) →
//      testG1… (secret listed, count 2), testG2… (200), testG3… (200, binding changed),
//      testG4… (ALLOW at the function and at `ownGrantPermits`) red: 9 failures, 4 cases.
//   P2 the F9 skip restored in `Peer.issuedRootsFor` (`guard await storedAuthorityHolds(e,
//      mintedUnder: head, now: now) else { continue }`) → testF10… (T1 not named) and
//      FoldFTests.testF3IssuedRootsForFailsClosed (both inverted arms skipped) red: 3 failures.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class FoldGTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0x61), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x61), count: 32))
    let r = try! Identity(seed: Array(repeating: UInt8(0x62), count: 32))       // R, the caller / delegate
    let s = try! Identity(seed: Array(repeating: UInt8(0x63), count: 32))       // S, the delegator
    let q = try! Identity(seed: Array(repeating: UInt8(0x64), count: 32))       // Q, the peer B is scoped to
    let opr = try! Identity(seed: Array(repeating: UInt8(0x65), count: 32))     // the operator's harness
    let caller = try! Identity(seed: Array(repeating: UInt8(0x66), count: 32))  // dispatches a registered handler
    let z = try! Identity(seed: Array(repeating: UInt8(0x67), count: 32))       // Z, R's delegate (F-10)

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    func scope(_ v: [String], exclude: [String] = []) -> CBORValue {
        var m: [(String, CBORValue)] = [("include", .array(v.map { .text($0) }))]
        if !exclude.isEmpty { m.append(("exclude", .array(exclude.map { .text($0) }))) }
        return .textMap(m)
    }

    func grant(_ handler: String, _ ops: [String], _ res: CBORValue, peers: [String]? = nil) -> CBORValue {
        var m: [(String, CBORValue)] = [("handlers", scope([handler])), ("operations", scope(ops)), ("resources", res)]
        if let peers { m.append(("peers", scope(peers))) }
        return .textMap(m)
    }

    func grant(_ handler: String, _ op: String) -> CBORValue { grant(handler, [op], scope([lp + "*"])) }

    var reg: CBORValue { grant("system/handler", "*") }
    var cfg: CBORValue { grant("system/capability", "configure") }
    var tget: CBORValue { grant("system/tree", "get") }

    /// A token from `from` (default: this peer) to `to`, signed in-process.
    func token(_ to: Identity, grants: [CBORValue], parent: BuiltEntity? = nil, from: Identity? = nil) throws -> BuiltEntity {
        let granter = from ?? local
        var f: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(to.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 60_000)),
            ("nonce", .bytes((0..<16).map { _ in UInt8.random(in: 0...255) })),
        ]
        if let parent { f.append(("parent", .bytes(parent.hash))) }
        return try Model.make(type: "system/capability/token", fields: f)
    }

    /// A root from this peer to `to` and what verifying it needs.
    func rootCap(_ to: Identity, grants: [CBORValue]) throws -> (BuiltEntity, [BuiltEntity]) {
        let t = try token(to, grants: grants)
        return (t, [local.peerEntity, to.peerEntity, t, try local.signatureEntity(target: t.hash)])
    }

    /// A one-hop delegated chain: this peer → `mid` (root, `rootGrants`) → `to` (link, `grants`).
    func chain(_ mid: Identity, _ to: Identity, rootGrants: [CBORValue], grants: [CBORValue]) throws
        -> (root: BuiltEntity, link: BuiltEntity, inc: [BuiltEntity]) {
        let root = try token(mid, grants: rootGrants)
        let link = try token(to, grants: grants, parent: root, from: mid)
        return (root, link, [local.peerEntity, mid.peerEntity, to.peerEntity, root, link,
                             try local.signatureEntity(target: root.hash), try mid.signatureEntity(target: link.hash)])
    }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue? }

    func connID(_ id: Identity) -> Int { Int(id.seed[0]) }

    /// One EXECUTE as `by` through `dispatchEstablished` (the fixture's signing act records the
    /// roots it signed). `targets: nil` omits `resource`.
    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity, cap: [UInt8],
              included: [BuiltEntity], targets: [String]?, rid: String) async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: cap, resourceTargets: targets,
                                         audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d = try await peer.dispatchEstablished(env, connID: connID(by), as: by)
        let result = d.response.entity.data.mapValue("result")
        return Resp(status: d.response.entity.data.uintAt("status"),
                    code: result?.mapValue("data")?.textAt("code"), result: result)
    }

    func expect(_ a: Resp, _ status: UInt64, _ code: String?, _ what: String,
                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(a.status, status, "\(what): status (code \(a.code ?? "-"))", file: file, line: line)
        if let code { XCTAssertEqual(a.code, code, "\(what): code", file: file, line: line) }
    }

    // MARK: - §1's token

    /// A: `app/*` minus `app/secret`, `peers` absent. B: `app/secret` only, `peers` = `bPeers`
    /// (nil: absent — the control). Both with `get` and `put`.
    func section1Token(bPeers: [String]?) throws -> (link: BuiltEntity, inc: [BuiltEntity]) {
        let ops = ["get", "put"]
        let a = grant("system/tree", ops, scope([lp + "app/*"], exclude: [lp + "app/secret"]))
        let b = grant("system/tree", ops, scope([lp + "app/secret"]), peers: bPeers)
        let rootGrant = grant("system/tree", ops, scope([lp + "app/*"]), peers: ["*"])
        let c = try chain(s, r, rootGrants: [rootGrant], grants: [a, b])
        return (c.link, c.inc)
    }

    func seededPeer() async throws -> Peer {
        let peer = try await Peer(seed: localSeed)
        for (path, n) in [("app/x", 1), ("app/secret", 2)] {
            let e = try Model.make(type: "app/note", data: .textMap([("n", .uint(UInt64(n)))]))
            await peer.store.bind(path: lp + path, e.entity)
        }
        return peer
    }

    func listed(_ a: Resp) -> Set<String> {
        guard case let .map(pairs)? = a.result?.mapValue("data")?.mapValue("entries") else { return [] }
        return Set(pairs.compactMap { $0.key.textValue })
    }

    func get(_ peer: Peer, _ link: BuiltEntity, _ inc: [BuiltEntity], targets: [String]?, rid: String) async throws -> Resp {
        try await send(peer, by: r, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []),
                       cap: link.hash, included: inc, targets: targets, rid: rid)
    }

    // MARK: - G-4: row 2

    /// `check_path_permission` on a HANDLER GRANT (row 2, `ctx.handler_grant`): its only grant
    /// covering the path is scoped to Q → DENY; `peers` absent → ALLOW; `{include: ["*"]}` →
    /// ALLOW. Driven at the function and at this peer's row-2 site (`ownGrantPermits`, which
    /// reads `ctx.handlerGrant`). A second grant, local but over another path, rides along.
    func testG4RowTwoHandlerGrantScopedAwayDenies() async throws {
        let peer = try await Peer(seed: localSeed)
        let path = lp + "app/g4/x"
        func handlerGrant(_ peers: [String]?) throws -> BuiltEntity {
            try token(local, grants: [grant("system/tree", ["put"], scope([lp + "app/g4/*"]), peers: peers),
                                      grant("system/tree", ["put"], scope([lp + "elsewhere/*"]))])
        }
        let exec = try Wire.buildExecute(requestID: "g4", uri: lp + "app/g4", operation: "run",
                                         params: try Model.emptyParams())
        for (peers, want, what) in [([q.peerID], false, "peers {include: [Q]}"),
                                    (nil, true, "control: peers absent"),
                                    (["*"], true, "control: peers {include: [*]}")] as [([String]?, Bool, String)] {
            let g = try handlerGrant(peers)
            XCTAssertEqual(Capability.checkPathPermission(operation: "put", path: path, handlerPattern: "system/tree",
                                                          authority: g.entity, localPeerID: local.peerID),
                           want, "G-4 check_path_permission, \(what)")
            let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "app/g4", suffix: "",
                                     resourceTarget: nil, callerIdentityHash: nil, callerCapability: nil,
                                     handlerGrant: g.entity, serveBound: nil, outbound: nil)
            let ok = await peer.ownGrantPermits(ctx, paths: [path])
            XCTAssertEqual(ok, want, "G-4 row 2 (ownGrantPermits, ctx.handler_grant), \(what)")
        }
    }

    // MARK: - G-1: the listing filter, through dispatch

    func testG1ListingOmitsAnEntryOnlyAGrantScopedAwayCovers() async throws {
        let peer = try await seededPeer()
        let (t, inc) = try section1Token(bPeers: [q.peerID])
        // §1's first row, the antecedent: naming the path is refused at dispatch (A fails
        // `resources`, B fails `peers`), and the token is otherwise good (`app/x` is served).
        expect(try await get(peer, t, inc, targets: ["app/secret"], rid: "g1-0"), 403, "capability_denied",
               "antecedent: get naming app/secret")
        expect(try await get(peer, t, inc, targets: ["app/x"], rid: "g1-1"), 200, nil, "antecedent: get of app/x")
        let l = try await get(peer, t, inc, targets: ["app/"], rid: "g1-2")
        expect(l, 200, nil, "G-1: the listing of app")
        XCTAssertEqual(listed(l), ["x"], "G-1: the listing shows an entry only a grant scoped to Q covers")
        XCTAssertEqual(l.result?.mapValue("data")?.uintAt("count"), 1, "G-1: count includes the entry scoped away")
        // Controls: B's `peers` absent, and `{include: ["*"]}` → listed, and counted.
        for (bPeers, what) in [(nil, "absent"), (["*"], "{include: [*]}")] as [([String]?, String)] {
            let (tc, incc) = try section1Token(bPeers: bPeers)
            let lc = try await get(peer, tc, incc, targets: ["app/"], rid: "g1-c-\(what)")
            expect(lc, 200, nil, "control (B's peers \(what)): the listing")
            XCTAssertEqual(listed(lc), ["x", "secret"], "control (B's peers \(what)): secret is not listed")
            XCTAssertEqual(lc.result?.mapValue("data")?.uintAt("count"), 2, "control (B's peers \(what)): count")
        }
    }

    // MARK: - G-2, G-3: the path check alone decides

    /// The context dispatch builds for R's tree request under `link` naming `target`, with
    /// system/tree's serve bound: the handler's `check_caller_path` is then the only check that
    /// sees `target`, as it is when `resource` is omitted.
    func soleCheckContext(_ peer: Peer, _ link: BuiltEntity, op: String, target: String,
                          params: BuiltEntity) async throws -> HandlerContext {
        let exec = try Wire.buildExecute(requestID: "g-sole", uri: lp + "system/tree", operation: op, params: params,
                                         author: r.identityHash, capability: link.hash, resourceTargets: [target],
                                         audience: local.peerID)
        let bound = await peer.serveBound(pattern: "system/tree",
                                          handlerGrant: await peer.validateOwnGrant(pattern: "system/tree"))
        XCTAssertNotNil(bound, "antecedent: system/tree has a serve bound")
        return HandlerContext(execute: exec.entity, included: [:], pattern: "system/tree", suffix: "",
                              resourceTarget: Capability.ResourceTarget(targets: [target], exclude: []),
                              callerIdentityHash: r.identityHash, callerCapability: link.entity,
                              serveBound: bound, callerFrame: local.peerID, outbound: nil)
    }

    func testG2GetThePathCheckAloneDecidesIsDenied() async throws {
        let peer = try await seededPeer()
        let getParams = try Model.make(type: "system/tree/get-request", fields: [])
        for (bPeers, wantStatus, what) in [([q.peerID], UInt64(403), "B scoped to Q"),
                                           (nil, UInt64(200), "control: B's peers absent")] as [([String]?, UInt64, String)] {
            let (t, inc) = try section1Token(bPeers: bPeers)
            let ctx = try await soleCheckContext(peer, t, op: "get", target: "app/secret", params: getParams)
            let resp = try await peer.treeHandler(operation: "get", requestID: "g2", ctx: ctx)
            XCTAssertEqual(resp.entity.data.uintAt("status"), wantStatus, "G-2 get of app/secret, \(what)")
            let res = resp.entity.data.mapValue("result")
            if wantStatus == 403 {
                XCTAssertEqual(res?.mapValue("data")?.textAt("code"), "capability_denied", "G-2: code")
            } else {
                XCTAssertEqual(res?.mapValue("data")?.uintAt("n"), 2, "control: the content is served")
            }
            // The dispatched omitted-`resource` get at this peer is the root listing, refused at
            // the root (A and B cover `app` only) for token and control alike: it never reaches
            // app/secret, and cannot discriminate (see the header).
            expect(try await get(peer, t, inc, targets: nil, rid: "g2-omit"), 403, "capability_denied",
                   "the omitted-resource get, \(what)")
        }
    }

    func testG3PutThePathCheckAloneDecidesIsDenied() async throws {
        let peer = try await seededPeer()
        let before = await peer.store.hashAt(path: lp + "app/secret")
        for (bPeers, wantStatus, what) in [([q.peerID], UInt64(403), "B scoped to Q"),
                                           (nil, UInt64(200), "control: B's peers absent")] as [([String]?, UInt64, String)] {
            let (t, inc) = try section1Token(bPeers: bPeers)
            let note = try Model.make(type: "app/note", data: .textMap([("n", .uint(bPeers == nil ? 30 : 3))]))
            let putParams = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(note.bytes))])
            // The dispatched omitted-`resource` put: 400 path_required (resource-REQUIRED) for
            // token and control alike, nothing written.
            expect(try await send(peer, by: r, uri: lp + "system/tree", op: "put", params: putParams, cap: t.hash,
                                  included: inc + [note], targets: nil, rid: "g3-omit"),
                   400, "path_required", "the omitted-resource put, \(what)")
            let ctx = try await soleCheckContext(peer, t, op: "put", target: "app/secret", params: putParams)
            let resp = try await peer.treeHandler(operation: "put", requestID: "g3", ctx: ctx)
            XCTAssertEqual(resp.entity.data.uintAt("status"), wantStatus, "G-3 put of app/secret, \(what)")
            let after = await peer.store.hashAt(path: lp + "app/secret")
            if wantStatus == 403 {
                XCTAssertEqual(resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"), "capability_denied",
                               "G-3: code")
                XCTAssertEqual(after, before, "G-3: the binding changed")
            } else {
                XCTAssertEqual(after, note.hash, "control: the write did not land")
            }
        }
    }

    // MARK: - F-9, F-10 (-F Amendment 2 §11.4)

    func register(_ peer: Peer, by: Identity, cap: BuiltEntity, _ inc: [BuiltEntity], pattern: String,
                  rid: String) async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/handler", op: "register",
                       params: try Model.make(type: "system/handler/register-request",
                                              fields: [("requested_scope", .array([tget]))]),
                       cap: cap.hash, included: inc, targets: ["system/handler/" + pattern], rid: rid)
    }

    /// Dispatch the registered (body-less) handler at `pattern` as `caller`: 501 while its grant
    /// holds, 403 permission_denied once §6.8 refuses it.
    func run(_ peer: Peer, _ pattern: String, rid: String) async throws -> Resp {
        let (c, cinc) = try rootCap(caller, grants: [grant("*", ["*"], scope([lp + "*"]))])
        return try await send(peer, by: caller, uri: lp + pattern, op: "run",
                              params: try Model.make(type: "primitive/any", fields: []),
                              cap: c.hash, included: cinc, targets: nil, rid: rid)
    }

    func revoke(_ peer: Peer, _ h: [UInt8], rid: String) async throws -> Resp {
        let (c, cinc) = try rootCap(opr, grants: [grant("system/capability", "revoke")])
        return try await send(peer, by: opr, uri: lp + "system/capability", op: "revoke",
                              params: try Model.make(type: "system/capability/revoke-request",
                                                     fields: [("token", .bytes(h))]),
                              cap: c.hash, included: cinc, targets: nil, rid: rid)
    }

    /// F3's withdrawal of `who`: the policy write (its entry, empty), then `revoke` of every root
    /// the peer names for it.
    func withdraw(_ peer: Peer, _ who: Identity, rid: String) async throws -> Set<String> {
        let empty = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([])), ("peer_pattern", .text(who.peerID))])
        await peer.store.bind(path: lp + "system/capability/policy/" + who.peerID, empty.entity)
        let roots = completeNaming(await peer.issuedRootsFor(who.identityHash, now: now))
        for (i, root) in roots.enumerated() {
            let h = try XCTUnwrap(root.contentHash)
            expect(try await revoke(peer, h, rid: "\(rid)-\(i)"), 200, nil, "withdraw \(who.peerID): revoke a named root")
        }
        return names(roots)
    }

    func names(_ roots: [Entity]) -> Set<String> { Set(roots.compactMap { $0.contentHash.map(Hex.encode) }) }

    /// S holds T_S and delegates L to R; R registers under L. A withdrawal of R ends what this peer
    /// issued to R and leaves the handler served (§11.1: authority S delegated rests on S's root).
    func f9Setup(_ peer: Peer, pattern: String) async throws -> (ts: BuiltEntity, l: BuiltEntity) {
        let c = try chain(s, r, rootGrants: [reg, tget], grants: [reg, tget])
        expect(try await register(peer, by: r, cap: c.link, c.inc, pattern: pattern, rid: "f9-reg"), 200, nil,
               "R registers under L")
        expect(try await run(peer, pattern, rid: "f9-run0"), 501, "unsupported_operation", "antecedent: the handler is served")
        return (c.root, c.link)
    }

    func testF9AWithdrawalOfADelegateLeavesTheDelegatorsChain() async throws {
        let peer = try await Peer(seed: localSeed)
        let (ts, l) = try await f9Setup(peer, pattern: "app/f9")
        let namedForR = try await withdraw(peer, r, rid: "f9-wr")
        XCTAssertFalse(namedForR.contains(Hex.encode(ts.hash)), "F-9: T_S, whose grantee is S, is named for R")
        XCTAssertFalse(namedForR.contains(Hex.encode(l.hash)), "F-9: the link L is named for R as a root")
        expect(try await run(peer, "app/f9", rid: "f9-run1"), 501, "unsupported_operation",
               "F-9: the handler R registered under S's link, after R's withdrawal")
        // Control 1: `revoke` of L ends it.
        expect(try await revoke(peer, l.hash, rid: "f9-revL"), 200, nil, "the operator revokes L")
        expect(try await run(peer, "app/f9", rid: "f9-run2"), 403, "permission_denied", "F-9 control: L revoked")

        // Control 2, separately: a withdrawal of S ends it.
        let peer2 = try await Peer(seed: localSeed)
        let (ts2, _) = try await f9Setup(peer2, pattern: "app/f9s")
        let namedForS = try await withdraw(peer2, s, rid: "f9-ws")
        XCTAssertTrue(namedForS.contains(Hex.encode(ts2.hash)), "F-9 control: T_S is not named for S")
        expect(try await run(peer2, "app/f9s", rid: "f9-run3"), 403, "permission_denied", "F-9 control: S withdrawn")
    }

    /// F-10: R holds T1; R delegates L from T1 to Z; Z registers under L, so the stored chain is
    /// grant → L → T1. `revoke` L (the readers now refuse the entry), drop T1's record: the naming
    /// for R still includes T1. Control: named before the revoke of L; not named after a `revoke`
    /// of T1 itself.
    func testF10TheNamingCountsAnEntryItsReadersRefuse() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain(r, z, rootGrants: [reg, tget], grants: [reg, tget])
        let t1 = c.root, l = c.link
        expect(try await register(peer, by: z, cap: l, c.inc, pattern: "app/f10", rid: "f10-reg"), 200, nil,
               "Z registers under L (from T1)")
        await peer.store.unbind(path: peer.issuanceRecordPath(t1.hash))
        let held = await peer.holdsIssuanceRecord(t1.hash)
        XCTAssertFalse(held, "antecedent: T1's record is dropped")
        var got = names(completeNaming(await peer.issuedRootsFor(r.identityHash, now: now)))
        XCTAssertTrue(got.contains(Hex.encode(t1.hash)), "control: before the revoke of L, T1 is not named")
        expect(try await revoke(peer, l.hash, rid: "f10-revL"), 200, nil, "the operator revokes L")
        let live = await peer.validateOwnGrant(pattern: "app/f10") != nil
        XCTAssertFalse(live, "antecedent: the stored grant's readers refuse it once L is revoked")
        expect(try await run(peer, "app/f10", rid: "f10-run"), 403, "permission_denied", "antecedent: dispatch refuses it")
        got = names(completeNaming(await peer.issuedRootsFor(r.identityHash, now: now)))
        XCTAssertTrue(got.contains(Hex.encode(t1.hash)), "F-10: the naming skipped an entry its readers refuse; T1 is not named")
        // Control: a `revoke` of T1 itself — it is named no more.
        expect(try await revoke(peer, t1.hash, rid: "f10-revT1"), 200, nil, "the operator revokes T1")
        got = names(completeNaming(await peer.issuedRootsFor(r.identityHash, now: now)))
        XCTAssertFalse(got.contains(Hex.encode(t1.hash)), "F-10 control: a revoked T1 is named")
    }
}
