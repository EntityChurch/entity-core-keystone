// K08lTests.swift — core 0.8.4.11's three lines (arch -08-l §3, K-08l-1) on swift.
//
//   1  §5.5 *Validity*: "every link, the root included, is decided by four tests in this order
//      [MUST]: the `created_at` test (`capability_not_yet_valid`: `created_at > now + S`, whatever
//      `not_before`), an empty interval, below `start − S`, at or past `end + S`" — at the request
//      path's ROOT (single-signer and multi-signer) and at every stored-authority walker (§6.2 rule
//      3, §6.8 item 5): the peer's own handler grant, a handler grant minted under a caller's
//      token, a seed entry in the detached-signature shape, and every link of a persisted chain.
//      Every created_at row is `created_at = now + 1 h, not_before = now − 1 h, expires_at =
//      now + 2 h`, so ONLY the created_at test can refuse it (without `not_before` the interval's
//      start IS `created_at`, and "below start − S" already refuses — a vacuous row).
//   2  §3.10's three types, the §9.5 conditional class of `system/type`, published at
//      `system/type/<name>` as §9.5 renders a block; `validate` answers 501 unsupported_operation
//      after check_permission (it answered `valid: true` without checking anything).
//   3  §5.2 *The order*: validity link by link from the leaf, the first failing test decides.
//      swift never combined (`verifyChainDetailed`'s `note` keeps the first non-valid verdict,
//      leaf first): these rows are green before and after, the evidence that it does not.
//
// RED FIRST (2026-12-08, against the tree before this change): 14 rows, 11 red — every 1a/1b
// created_at row, ThreeTypes and Validate; green: the two controls (OwnGrantEmptyInterval,
// ResultAndViolationMatchTheCorpus) and both group-3 rows. After: 694 · 0 failures · 0 skips.
//
// PLANTS (2026-12-08, each applied alone, the full suite run, restored from a green copy):
//   P1 the root (single + K-of-N) gets the interval only in `verifyChainDetailed` → the three 1a rows.
//   P2 `validateOwnGrant`'s `.absent` back to `now < not_before` / `expires_at < now` → OwnGrant…
//   P3 `storedAuthorityHolds` judges a token entry from `not_before` only → MintedUnderGrantEntry…
//   P4 `mintedUnderHolds` judges each link by its interval only → PersistedChainRoot…, PolicyEntryOver…
//   P5 `entryIsLive`'s `.absent` back to `expires_at` only → SeedEntry…
//   P6 publish without `typeHandlerTypes` → ThreeTypes…, SignatureKeepTests.testKeepTypes… (count)
//   P7 `validate` listed and answering `valid: true` again → ValidateIsUnsupported…
//   P8 combining ("expired if any link is, else not-yet-valid") → LeafNotYetValidOverExpiredRoot
//   P9 root first (the deepest failing link decides) → both group-3 rows
// Each reddened exactly the rows named and nothing else.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class K08lTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0x81), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x81), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0x82), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0x83), count: 32))
    let a = try! Identity(seed: Array(repeating: UInt8(0x84), count: 32))
    let b = try! Identity(seed: Array(repeating: UInt8(0x85), count: 32))
    let z = try! Identity(seed: Array(repeating: UInt8(0x86), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }
    let hour: UInt64 = 3_600_000

    // MARK: - fixtures

    func wideGrant() -> CBORValue {
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        return .textMap([("handlers", any), ("operations", any),
                         ("resources", .textMap([("include", .array([.text(lp + "*")]))]))])
    }

    /// The created_at row's times (future `created_at`, an interval valid now) or the control's
    /// (the same interval, `created_at` an hour ago).
    struct Times { let createdAt: UInt64; let notBefore: UInt64?; let expiresAt: UInt64? }
    func future(_ t: UInt64) -> Times { Times(createdAt: t + hour, notBefore: t - hour, expiresAt: t + 2 * hour) }
    func past(_ t: UInt64) -> Times { Times(createdAt: t - hour, notBefore: t - hour, expiresAt: t + 2 * hour) }

    func fields(_ tm: Times) -> [(String, CBORValue)] {
        var f: [(String, CBORValue)] = [("created_at", .uint(tm.createdAt))]
        if let n = tm.notBefore { f.append(("not_before", .uint(n))) }
        if let e = tm.expiresAt { f.append(("expires_at", .uint(e))) }
        return f
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]? = nil, _ tm: Times,
               extra: [(String, CBORValue)] = []) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [("granter", .bytes(granter.identityHash)),
                                        ("grantee", .bytes(grantee.identityHash)),
                                        ("grants", .array([wideGrant()]))] + fields(tm) + extra
        if let p = parent { f.append(("parent", .bytes(p))) }
        return try Model.make(type: "system/capability/token", fields: f)
    }

    func connID(_ id: Identity) -> Int { Int(id.seed[0]) }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue? }

    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity, cap: [UInt8],
              included: [BuiltEntity], targets: [String]?, rid: String) async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: cap, resourceTargets: targets,
                                         audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: connID(by), as: by).response
        let result = resp.entity.data.mapValue("result")
        return Resp(status: resp.entity.data.uintAt("status"), code: result?.mapValue("data")?.textAt("code"),
                    result: result)
    }

    func get(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String = "public/x",
             rid: String) async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []), cap: cap,
                       included: included, targets: [path], rid: rid)
    }

    // MARK: - 1a. the request path: the ROOT's created_at test

    /// A single-signer ROOT presented as the capability: future `created_at`, interval valid now →
    /// 403 capability_not_yet_valid. RED before: only delegated links ran the created_at test, so
    /// the root's past `not_before` admitted it. Control: `created_at` an hour ago → admitted.
    func testK08l1aSingleSignerRootFutureCreatedAtIsNotYetValid() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = now
        let root = try token(local, y, future(t))
        var r = try await get(peer, by: y, cap: root.hash,
                              included: [local.peerEntity, y.peerEntity, root, try local.signatureEntity(target: root.hash)],
                              rid: "k08l-1a-root")
        XCTAssertEqual(r.status, 403, "§5.5: the root's created_at test (code \(r.code ?? "-"))")
        XCTAssertEqual(r.code, "capability_not_yet_valid", "§5.5: every link, the root included")
        let ok = try token(local, y, past(t))
        r = try await get(peer, by: y, cap: ok.hash,
                          included: [local.peerEntity, y.peerEntity, ok, try local.signatureEntity(target: ok.hash)],
                          rid: "k08l-1a-root-c")
        XCTAssertNotEqual(r.status, 403, "control: a root created an hour ago is admitted (code \(r.code ?? "-"))")
    }

    /// The ROOT of a two-link chain is future-dated, the leaf is not → 403 capability_not_yet_valid.
    /// RED before (the root got only the interval test). Control: the root created an hour ago.
    func testK08l1aChainRootFutureCreatedAtIsNotYetValid() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = now
        for (tm, want, rid) in [(future(t), "capability_not_yet_valid", "k08l-1a-chain"), (past(t), nil, "k08l-1a-chain-c")] {
            let root = try token(local, x, tm)
            let leaf = try token(x, y, parent: root.hash, past(t))
            let r = try await get(peer, by: y, cap: leaf.hash, included: [
                local.peerEntity, x.peerEntity, y.peerEntity, root, leaf,
                try local.signatureEntity(target: root.hash), try x.signatureEntity(target: leaf.hash)], rid: rid)
            if let want {
                XCTAssertEqual(r.status, 403, "§5.5: the chain's root's created_at test (code \(r.code ?? "-"))")
                XCTAssertEqual(r.code, want)
            } else {
                XCTAssertNotEqual(r.status, 403, "control: the chain is admitted (code \(r.code ?? "-"))")
            }
        }
    }

    /// A MULTI-SIGNER (K-of-N) root, future-dated → 403 capability_not_yet_valid. RED before.
    /// Control: the same root created an hour ago is admitted.
    func testK08l1aMultiSignerRootFutureCreatedAtIsNotYetValid() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = now
        for (tm, notYet, rid) in [(future(t), true, "k08l-1a-ms"), (past(t), false, "k08l-1a-ms-c")] {
            let mg: CBORValue = .textMap([("signers", .array([local, a, b].map { .bytes($0.identityHash) })),
                                          ("threshold", .uint(2))])
            let root = try Model.make(type: "system/capability/token", fields: [
                ("granter", mg), ("grantee", .bytes(z.identityHash)), ("grants", .array([wideGrant()]))] + fields(tm))
            let inc = [local.peerEntity, a.peerEntity, b.peerEntity, z.peerEntity, root,
                       try local.signatureEntity(target: root.hash), try a.signatureEntity(target: root.hash)]
            let r = try await get(peer, by: z, cap: root.hash, included: inc, rid: rid)
            if notYet {
                XCTAssertEqual(r.status, 403, "§5.5: the multi-signer root's created_at test (code \(r.code ?? "-"))")
                XCTAssertEqual(r.code, "capability_not_yet_valid")
            } else {
                XCTAssertNotEqual(r.status, 403, "control: the K-of-N root is admitted (code \(r.code ?? "-"))")
            }
        }
    }

    // MARK: - 1b. the stored-authority walkers

    /// Rebind the peer's OWN grant at `rel` (no `minted_under`) with `tm` and `extra`, signed by the
    /// local key at its pointer.
    func rebindOwnGrant(_ p: Peer, _ rel: String, _ tm: Times, extra: [(String, CBORValue)] = []) async throws {
        let path = Capability.grantPath(localPeerID: local.peerID, pattern: rel)
        let old = await p.store.getAt(path: path)
        let g = try Model.make(type: "system/capability/token", fields: [
            ("grants", old?.data.mapValue("grants") ?? .array([])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash))] + fields(tm) + extra)
        await p.store.bind(path: path, g.entity)
        await p.store.bind(path: lp + "system/signature/" + Hex.encode(g.hash), try local.signatureEntity(target: g.hash).entity)
    }

    /// A persisted chain `root (local → x) ← leaf (x → local)` held in the content store, as
    /// `register`/`configure` persist one; `rootTimes` on the root. Returns the leaf's hash — what
    /// a stored entry's `minted_under` names.
    func persistChain(_ p: Peer, rootTimes: Times) async throws -> [UInt8] {
        let t = now
        let root = try token(local, x, rootTimes)
        let leaf = try token(x, local, parent: root.hash, past(t))
        await p.store.putEntity(root.entity)
        await p.store.putEntity(leaf.entity)
        return leaf.hash
    }

    /// §6.8 item 4 / §5.5: the peer's OWN handler grant (`minted_under` absent), future-dated →
    /// `validateOwnGrant` refuses it. RED before (it read only `not_before` and `expires_at`, with
    /// no skew and no created_at). Control: created an hour ago → admitted.
    func testK08l1bOwnGrantFutureCreatedAtIsRefused() async throws {
        let p = try await Peer(seed: localSeed)
        let t = now
        try await rebindOwnGrant(p, "system/capability", future(t))
        var g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNil(g, "§5.5: the own grant's created_at test")
        try await rebindOwnGrant(p, "system/capability", past(t))
        g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNotNil(g, "control: an own grant created an hour ago is admitted")
    }

    /// CONTROL (green before and after): the own grant with an EMPTY interval (`not_before ==
    /// expires_at`, ten minutes ago, past `end + S`) is refused — before by `expires_at < now`,
    /// after by §5.5's predicate.
    func testK08l1bOwnGrantEmptyIntervalIsRefusedControl() async throws {
        let p = try await Peer(seed: localSeed)
        let t = now
        try await rebindOwnGrant(p, "system/capability",
                                 Times(createdAt: t - hour, notBefore: t - 600_000, expiresAt: t - 600_000))
        let g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNil(g, "control: an empty interval is valid at no instant")
    }

    /// §6.2 rule 3 / §6.8 item 5: a handler grant minted under a caller's token — the ENTRY itself
    /// future-dated (its persisted chain valid) → refused. RED before (`storedAuthorityHolds`
    /// judged the entry on `not_before`/`expires_at` only). Control: the entry created an hour ago.
    func testK08l1bMintedUnderGrantEntryFutureCreatedAtIsRefused() async throws {
        let p = try await Peer(seed: localSeed)
        let t = now
        let head = try await persistChain(p, rootTimes: past(t))
        try await rebindOwnGrant(p, "system/capability", future(t), extra: [("minted_under", .bytes(head))])
        var g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNil(g, "§5.5 at stored authority: the entry's own created_at test")
        try await rebindOwnGrant(p, "system/capability", past(t), extra: [("minted_under", .bytes(head))])
        g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNotNil(g, "control: the entry and its chain valid → admitted")
    }

    /// §6.2 rule 3: the persisted chain's ROOT future-dated → the handler grant built on it is
    /// refused (`mintedUnderHolds`, every link). RED before. Control: the root created an hour ago.
    func testK08l1bPersistedChainRootFutureCreatedAtRefusesTheGrant() async throws {
        let p = try await Peer(seed: localSeed)
        let t = now
        var head = try await persistChain(p, rootTimes: future(t))
        try await rebindOwnGrant(p, "system/capability", past(t), extra: [("minted_under", .bytes(head))])
        var g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNil(g, "§6.2 rule 3: every link of the persisted chain, the root included")
        head = try await persistChain(p, rootTimes: past(t))
        try await rebindOwnGrant(p, "system/capability", past(t), extra: [("minted_under", .bytes(head))])
        g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNotNil(g, "control: the persisted root valid → admitted")
    }

    /// §6.9a.1's detached-signature seed entry (a `system/capability/token` at a policy path, no
    /// `minted_under`), future-dated → `entryIsLive` is false. RED before (`.absent` read
    /// `expires_at` only). Control: created an hour ago → live.
    func testK08l1bSeedEntryFutureCreatedAtIsNotLive() async throws {
        let p = try await Peer(seed: localSeed)
        let t = now
        for (tm, live) in [(future(t), false), (past(t), true)] {
            let e = try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(local.identityHash)), ("grantee", .bytes(y.identityHash)),
                ("grants", .array([wideGrant()]))] + fields(tm))
            await p.store.bind(path: lp + "system/signature/" + Hex.encode(e.hash), try local.signatureEntity(target: e.hash).entity)
            let got = await p.entryIsLive(e.entity)
            XCTAssertEqual(got, live, live ? "control: a seed entry created an hour ago is live"
                                           : "§5.5: the seed entry's created_at test")
        }
    }

    /// A `system/capability/policy-entry` `configure` wrote (`minted_under` → a persisted chain)
    /// whose ROOT is future-dated → not live. RED before. Control: the root created an hour ago.
    func testK08l1bPolicyEntryOverFutureDatedRootIsNotLive() async throws {
        let p = try await Peer(seed: localSeed)
        let t = now
        for (tm, live) in [(future(t), false), (past(t), true)] {
            let head = try await persistChain(p, rootTimes: tm)
            let e = try Model.make(type: "system/capability/policy-entry", fields: [
                ("grants", .array([])), ("peer_pattern", .text(y.peerID)), ("minted_under", .bytes(head))])
            let got = await p.entryIsLive(e.entity)
            XCTAssertEqual(got, live, live ? "control: the persisted chain valid → live"
                                           : "§6.2 rule 3: the persisted root's created_at test")
        }
    }

    // MARK: - 2. §3.10's three types and `validate`

    /// §3.10's blocks, rendered as §9.5 says a block is published — written out here as data,
    /// independently of `TypeRegistry`'s builder.
    func blockRendering() throws -> [(String, BuiltEntity)] {
        func tr(_ t: String, optional: Bool = false) -> CBORValue {
            optional ? .textMap([("type_ref", .text(t)), ("optional", .bool(true))]) : .textMap([("type_ref", .text(t))])
        }
        func arr(_ t: String) -> CBORValue {
            .textMap([("array_of", .textMap([("type_ref", .text(t))])), ("optional", .bool(true))])
        }
        func block(_ name: String, _ f: [(String, CBORValue)]) throws -> (String, BuiltEntity) {
            (name, try Model.make(type: "system/type", data: .textMap([("name", .text(name)), ("fields", .textMap(f))])))
        }
        return [
            try block("system/type/validate-request", [
                ("entity", tr("core/entity")), ("type_name", tr("system/type/name", optional: true))]),
            try block("system/type/validate-result", [
                ("valid", tr("primitive/bool")), ("violations", arr("system/type/violation")),
                ("unevaluated_fields", arr("primitive/string"))]),
            try block("system/type/violation", [
                ("field", tr("primitive/string")), ("kind", tr("primitive/string")),
                ("constraint", tr("system/type/name", optional: true)), ("reason", tr("primitive/string"))]),
        ]
    }

    /// §9.5's conditional class: `system/type` is registered, so its three types are bound at
    /// `system/type/<name>`, byte-equal to the block rendering, and fetchable by `tree:get`; the
    /// floor stays 54, and 54 + 2 (keep) + 3 (type handler) are bound. RED before: none was bound.
    func testK08l2ThreeTypesArePublishedAsTheBlocksRender() async throws {
        let peer = try await Peer(seed: localSeed)
        let pfx = lp + "system/type/"
        let root = try token(local, y, past(now))
        let inc = [local.peerEntity, y.peerEntity, root, try local.signatureEntity(target: root.hash)]
        for (name, want) in try blockRendering() {
            let e = await peer.store.getAt(path: pfx + name)
            XCTAssertEqual(e?.contentHash.map(Hex.encode), Hex.encode(want.hash), "\(name): not bound as §9.5 renders §3.10's block")
            let r = try await get(peer, by: y, cap: root.hash, included: inc, path: "system/type/" + name, rid: "k08l-2-\(name)")
            XCTAssertEqual(r.status, 200, "\(name): tree:get (code \(r.code ?? "-"))")
            if let res = r.result, let ty = res.textAt("type"), let data = res.mapValue("data") {
                XCTAssertEqual(Hex.encode(try ContentHash.contentHash(type: ty, data: data)), Hex.encode(want.hash),
                               "\(name): the fetched entity is not the block rendering")
            } else {
                XCTFail("\(name): tree:get returned no entity")
            }
        }
        XCTAssertEqual(TypeRegistry.coreTypeCount, 54, "the §9.5 floor does not move")
        let published = await peer.store.allBindings().filter { $0.path.hasPrefix(pfx) }.count
        XCTAssertEqual(published, 59, "the floor of 54, the 2 keep types, the 3 type-handler types")
    }

    /// Two of the three are in the harvested type-registry corpus with the shape §3.10 gives them
    /// (a second witness); `validate-request` is not (the corpus carries an older `type_path`).
    func testK08l2ResultAndViolationMatchTheCorpusControl() throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: TypeRegistryTests.vectorPath))
        guard case let .array(vectors) = try CBOR.decode([UInt8](data)) else { return XCTFail("corpus") }
        var want: [String: String] = [:]
        for v in vectors {
            if let n = v.textAt("name"), let ch = v.textAt("content_hash") { want[n] = String(ch.dropFirst("ecf-sha256:".count)) }
        }
        for (name, e) in try blockRendering() where name != "system/type/validate-request" {
            XCTAssertEqual(Hex.encode(Array(e.hash.dropFirst())), want[name], "\(name): block rendering vs corpus")
        }
    }

    /// §3.10 + §9.3: the core does not implement `validate` — 501 unsupported_operation, after
    /// check_permission. RED before: 200 `valid: true` without a check (§3.10: "Two validators
    /// agree on `valid` for every check both evaluate"). Control: a caller whose capability does
    /// not cover `system/type` is refused 403 first.
    func testK08l2ValidateIsUnsupportedAfterCheckPermission() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = now
        let params = try Model.make(type: "system/type/validate-request", fields: [
            ("entity", .textMap([("type", .text("primitive/any")), ("data", .textMap([]))]))])
        let root = try token(local, y, past(t))
        var r = try await send(peer, by: y, uri: lp + "system/type", op: "validate", params: params, cap: root.hash,
                               included: [local.peerEntity, y.peerEntity, root, try local.signatureEntity(target: root.hash)],
                               targets: ["system/type/primitive/any"], rid: "k08l-2-v")
        XCTAssertEqual(r.status, 501, "validate is not implemented (code \(r.code ?? "-"))")
        XCTAssertEqual(r.code, "unsupported_operation")
        let narrow: CBORValue = .textMap([
            ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
            ("operations", .textMap([("include", .array([.text("get")]))])),
            ("resources", .textMap([("include", .array([.text(lp + "*")]))]))])
        let other = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(y.identityHash)),
            ("grants", .array([narrow]))] + fields(past(t)) + [("nonce", .bytes([1]))])
        r = try await send(peer, by: y, uri: lp + "system/type", op: "validate", params: params, cap: other.hash,
                           included: [local.peerEntity, y.peerEntity, other, try local.signatureEntity(target: other.hash)],
                           targets: ["system/type/primitive/any"], rid: "k08l-2-v-c")
        XCTAssertEqual(r.status, 403, "control: check_permission answers before the 501 (code \(r.code ?? "-"))")
    }

    // MARK: - 3. leaf first, the first failing test decides (green before and after: no combining)

    /// Leaf not yet valid (its created_at test) + root expired → capability_not_yet_valid, the
    /// leaf's. The leaf's `expires_at` does not outlive its parent's, so no chain-step refusal.
    func testK08l3LeafNotYetValidOverExpiredRootIsNotYetValid() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = now
        let root = try token(local, x, Times(createdAt: t - 5 * hour, notBefore: nil, expiresAt: t - hour))
        let leaf = try token(x, y, parent: root.hash, Times(createdAt: t + hour, notBefore: t - 3 * hour, expiresAt: t - 2 * hour))
        let r = try await get(peer, by: y, cap: leaf.hash, included: [
            local.peerEntity, x.peerEntity, y.peerEntity, root, leaf,
            try local.signatureEntity(target: root.hash), try x.signatureEntity(target: leaf.hash)], rid: "k08l-3a")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_not_yet_valid", "§5.2: from the leaf, the first failing test decides")
    }

    /// Leaf expired + root not yet valid (its interval) → capability_expired, the leaf's.
    func testK08l3LeafExpiredOverNotYetValidRootIsExpired() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = now
        let root = try token(local, x, Times(createdAt: t - hour, notBefore: t + hour, expiresAt: t + 3 * hour))
        let leaf = try token(x, y, parent: root.hash, Times(createdAt: t - 2 * hour, notBefore: nil, expiresAt: t - hour))
        let r = try await get(peer, by: y, cap: leaf.hash, included: [
            local.peerEntity, x.peerEntity, y.peerEntity, root, leaf,
            try local.signatureEntity(target: root.hash), try x.signatureEntity(target: leaf.hash)], rid: "k08l-3b")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_expired", "§5.2: from the leaf, the first failing test decides")
    }
}
