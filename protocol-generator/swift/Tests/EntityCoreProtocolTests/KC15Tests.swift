// KC15Tests.swift — K-C-15: post-0.8.3.30 C DRAFT 10 item 3c and D DRAFT 3 item 2 (core
// entity-core-protocol @ eed0a1d, not yet folded), and §6.2's register pattern.
//
// C DRAFT 10 item 3c: "A retention ends when the authority it serves is no longer bound [MUST]
// … the operation that ends it (unregister, a policy entry's removal), a plain removal of the
// binding, or a write that replaces it (a register at the same pattern, a configure at the same
// key …). The release follows the write that ends the binding … It is decided per target: a
// target that an authority still bound relies on stays held." Here the authority is the grant
// `register` binds and the entry `configure` binds; each stored link is retained against it
// (`Store.retain(_:owner:)`), and `persistAuthority` retains → binds the owner → keeps.
//
// D DRAFT 3 item 2: `put` checks the path, then (for a write) admission, then the expected_hash
// precondition, then (for a removal) the binding test. This peer already ran that order; the
// rows below pin it.
//
// §6.2: register/unregister read the pattern from effective_targets(EXECUTE.resource,
// local_peer_id)[0], canonicalized.
//
// PLANTS (2026-11-03, a scratch copy of the tree under output/scratch/, each a full `swift test`,
// 576 executed; the unplanted copy ran 576 · 0 failures, shared vectors included). Each reddened
// the named tests and nothing else:
//   P1 Store.held ignores whether an owner is bound (any owner → held)
//        → testRegisterRetentionEnds, testConfigureRetentionEnds (4 assertions, the three ending rows
//          and the replacement rows; both controls stay green)
//   P2 Store.retain prunes the owner it is recording
//        → testRegisterRetentionEnds, testConfigureRetentionEnds (L not held after the write), AND
//          the keep-through-persistAuthority rows that already existed — Rev14Tests
//          .testB5RegisterPersistsTheChainAndNothingElse, PseudocodeTranscriptionTests.testPT_PA1/PA3,
//          PeerIDOfTests.testUnsupportedKeyTypeSignerIsNotBound — because a link not held is a link
//          keep refuses, so no signature is kept (13 assertions in all)
//   P3 tree put admits after the precondition                → testPutAdmissionBeforePrecondition
//                                                              (wire and handler arms: 409 for 400)
//   P4 tree put admits before the path check                 → testPutPathBeforeAdmission (400 for 403)
//   P5 handlerPattern back to a raw `system/handler/` prefix test on the target as sent
//        → testRegisterPatternIsTheEffectiveTarget (absolute and entity:// → 400 invalid_resource).
//          The first run also reddened PseudocodeTranscriptionTests.testPT_SV6_orderIndependent, the
//          known hash-seed flake (signature-set iteration order); re-run once, it did not recur.
//   P6 handlerPattern back to this peer's own BEFORE (`patternFromHandlerResource`: cut after the
//      first `system/handler/` anywhere in targets[0]) → testRegisterPatternIsTheEffectiveTarget
//      (the foreign row at the handler seam: 200, and it wrote all three local paths; on the wire
//      the dispatch check refuses the foreign target first, so that row stays green)

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class KC15Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xC5), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xC5), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xC6), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xC7), count: 32))
    let w = try! Identity(seed: Array(repeating: UInt8(0xC8), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xC9), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    // MARK: - fixtures (Rev14Tests' shapes)

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    func grant(_ handler: String, _ op: String, resources: [String]? = nil) -> CBORValue {
        .textMap([("handlers", scope([handler])), ("operations", scope([op])),
                  ("resources", scope(resources ?? [lp + "*"]))])
    }

    var reg: CBORValue { grant("system/handler", "*") }
    var cfg: CBORValue { grant("system/capability", "configure") }
    var tget: CBORValue { grant("system/tree", "get") }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?, grants: [CBORValue]) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 60_000)),
        ]
        if let p = parent { fields.append(("parent", .bytes(p))) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    /// Two chains Y may present. `viaL`: local → X (root) → Y (L), so L is a delegated link that
    /// nothing else holds. `direct`: local → Y, whose chain does not contain L.
    struct Chains {
        let L: BuiltEntity, viaLInc: [BuiltEntity]
        let direct: BuiltEntity, directInc: [BuiltEntity]
    }

    func chains() throws -> Chains {
        let gs = [reg, cfg, tget]
        let root = try token(local, x, parent: nil, grants: gs)
        let L = try token(x, y, parent: root.hash, grants: gs)
        let direct = try token(local, y, parent: nil, grants: gs)
        return Chains(
            L: L,
            viaLInc: [local.peerEntity, x.peerEntity, y.peerEntity, root, L,
                      try local.signatureEntity(target: root.hash), try x.signatureEntity(target: L.hash)],
            direct: direct,
            directInc: [local.peerEntity, y.peerEntity, direct, try local.signatureEntity(target: direct.hash)])
    }

    struct Resp { let status: UInt64?; let code: String? }

    func send(_ peer: Peer, uri: String, op: String, params: BuiltEntity, capability: [UInt8],
              included: [BuiltEntity], targets: [String]? = nil, rid: String) async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: y.identityHash, capability: capability, resourceTargets: targets,
                                         audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try y.signatureEntity(target: exec.hash), y.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d = try await peer.dispatchEstablished(env, connID: Int(y.seed[0]), as: y)
        return Resp(status: d.response.entity.data.uintAt("status"),
                    code: d.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func register(_ peer: Peer, cap: BuiltEntity, _ inc: [BuiltEntity], scope: [CBORValue]?,
                  target: String = "system/handler/app/h", rid: String) async throws -> Resp {
        var fields: [(String, CBORValue)] = []
        if let scope { fields.append(("requested_scope", .array(scope))) }
        return try await send(peer, uri: lp + "system/handler", op: "register",
                              params: try Model.make(type: "system/handler/register-request", fields: fields),
                              capability: cap.hash, included: inc, targets: [target], rid: rid)
    }

    func unregister(_ peer: Peer, cap: BuiltEntity, _ inc: [BuiltEntity], rid: String) async throws -> Resp {
        try await send(peer, uri: lp + "system/handler", op: "unregister", params: try Model.emptyParams(),
                       capability: cap.hash, included: inc, targets: ["system/handler/app/h"], rid: rid)
    }

    func configure(_ peer: Peer, cap: BuiltEntity, _ inc: [BuiltEntity], grants: [CBORValue],
                   rid: String) async throws -> Resp {
        let params = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array(grants)), ("peer_pattern", .text(w.peerID))])
        return try await send(peer, uri: lp + "system/capability", op: "configure", params: params,
                              capability: cap.hash, included: inc, rid: rid)
    }

    func expect(_ r: Resp, _ status: UInt64, _ what: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(r.status, status, "\(what) (got \(r.code ?? ""))", file: file, line: line)
    }

    func assertHeld(_ peer: Peer, _ e: BuiltEntity, _ want: Bool, _ what: String,
                    file: StaticString = #filePath, line: UInt = #line) async {
        let got = await peer.store.held(e.hash)
        XCTAssertEqual(got, want, "\(what): L held", file: file, line: line)
    }

    /// -K DRAFT 2 (post-0.8.3.33) K3: the grant `register` mints is a presentable root, so it is
    /// RECORDED, and "a record holds its token, as every binding does … §6.2's held test needs no
    /// exception for `issued/`". After `unregister` (or a replacement) the grant is still bound —
    /// at its record — so the authority the retention serves is still bound and L stays held
    /// until the peer drops that record. This drops every record of a grant minted under `cap`.
    func dropGrantRecords(_ peer: Peer, mintedUnder cap: BuiltEntity) async {
        let issued = lp + "system/capability/issued/"
        for b in await peer.store.allBindings() where b.path.hasPrefix(issued)
            && (b.entity.data.bytesAt("minted_under")?.elementsEqual(cap.hash) ?? false) {
            await peer.store.unbind(path: b.path)
        }
    }

    // MARK: - C DRAFT 10 item 3c: register

    /// -K DRAFT 2: the ending rows now read "held while the grant's issuance record is held, not
    /// held once it is dropped". BEFORE (0.8.3.33): not held immediately after the unbinding
    /// write.
    func testRegisterRetentionEnds() async throws {
        let c = try chains()
        // unregister ends it.
        var peer = try await Peer(seed: localSeed)
        expect(try await register(peer, cap: c.L, c.viaLInc, scope: [tget], rid: "a1"), 200, "register under a chain containing L")
        await assertHeld(peer, c.L, true, "after register")
        expect(try await unregister(peer, cap: c.L, c.viaLInc, rid: "a2"), 200, "unregister")
        await assertHeld(peer, c.L, true, "after unregister, the grant's issuance record still held")
        await dropGrantRecords(peer, mintedUnder: c.L)
        await assertHeld(peer, c.L, false, "after unregister and the grant's record dropped")

        // A replacement at the same pattern whose chain does not contain L ends it.
        peer = try await Peer(seed: localSeed)
        expect(try await register(peer, cap: c.L, c.viaLInc, scope: [tget], rid: "b1"), 200, "register under a chain containing L")
        expect(try await register(peer, cap: c.direct, c.directInc, scope: [tget], rid: "b2"), 200,
               "re-register at the same pattern under a chain without L")
        await assertHeld(peer, c.L, true, "after a replacement without L, the old grant's record still held")
        await dropGrantRecords(peer, mintedUnder: c.L)
        await assertHeld(peer, c.L, false, "after a replacement without L and the old grant's record dropped")

        // Control, per target: a replacement whose chain contains L releases nothing of it. A
        // different requested_scope, so the replacement grant is a different entity (a new owner).
        peer = try await Peer(seed: localSeed)
        expect(try await register(peer, cap: c.L, c.viaLInc, scope: [tget], rid: "c1"), 200, "register under a chain containing L")
        expect(try await register(peer, cap: c.L, c.viaLInc, scope: [], rid: "c2"), 200,
               "re-register at the same pattern under the same chain")
        await assertHeld(peer, c.L, true, "control: after a replacement with L")
    }

    // MARK: - C DRAFT 10 item 3c: configure

    func testConfigureRetentionEnds() async throws {
        let c = try chains()
        let entryPath = lp + "system/capability/policy/" + w.peerID
        // The entry's removal (CAP-3, a plain removal of the binding) ends it.
        var peer = try await Peer(seed: localSeed)
        expect(try await configure(peer, cap: c.L, c.viaLInc, grants: [tget], rid: "d1"), 200, "configure under a chain containing L")
        await assertHeld(peer, c.L, true, "after configure")
        await peer.store.unbind(path: entryPath)
        await assertHeld(peer, c.L, false, "after the entry's removal")

        // A configure at the same key whose chain does not contain L ends it.
        peer = try await Peer(seed: localSeed)
        expect(try await configure(peer, cap: c.L, c.viaLInc, grants: [tget], rid: "e1"), 200, "configure under a chain containing L")
        expect(try await configure(peer, cap: c.direct, c.directInc, grants: [tget], rid: "e2"), 200,
               "configure at the same key under a chain without L")
        await assertHeld(peer, c.L, false, "after a replacement without L")

        // Control, per target: the same key re-configured under the same chain keeps L. Different
        // grants, so the replacement entry is a different entity (a new owner).
        peer = try await Peer(seed: localSeed)
        expect(try await configure(peer, cap: c.L, c.viaLInc, grants: [tget], rid: "f1"), 200, "configure under a chain containing L")
        expect(try await configure(peer, cap: c.L, c.viaLInc, grants: [], rid: "f2"), 200,
               "configure at the same key under the same chain")
        await assertHeld(peer, c.L, true, "control: after a replacement with L")
    }

    // MARK: - D DRAFT 3 item 2: put's order (DDraft2Tests' fixtures)

    func path(_ tag: String) -> String { lp + "test/kc15/" + tag }

    func entity(_ tag: String) throws -> BuiltEntity {
        try Model.make(type: "primitive/any", fields: [("kc15", .text(tag))])
    }

    func putCap(_ resources: [String]) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array([grant("system/tree", "put", resources: resources)])), ("created_at", .uint(now - 10_000)),
        ])
    }

    /// A write whose entity does not hash to its content_hash (`e`'s type and data, another hash).
    func tampered(_ e: BuiltEntity, expected: [UInt8]?) throws -> BuiltEntity {
        var bad = e.hash; bad[bad.count - 1] ^= 0xFF
        var f: [(String, CBORValue)] = [("entity", .textMap([
            ("type", .text(e.entity.type)), ("data", e.entity.data), ("content_hash", .bytes(bad))]))]
        if let h = expected { f.append(("expected_hash", .bytes(h))) }
        return try Model.make(type: "system/tree/put-request", data: .textMap(f))
    }

    func wellFormed(_ e: BuiltEntity, expected: [UInt8]?) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [("entity", try CBOR.decode(e.bytes))]
        if let h = expected { f.append(("expected_hash", .bytes(h))) }
        return try Model.make(type: "system/tree/put-request", data: .textMap(f))
    }

    func putExecute(_ target: String, _ params: BuiltEntity, _ c: BuiltEntity, rid: String) throws -> BuiltEntity {
        try Wire.buildExecute(requestID: rid, uri: lp + "system/tree", operation: "put", params: params,
                              author: x.identityHash, capability: c.hash, resourceTargets: [target], audience: local.peerID)
    }

    func putWire(_ peer: Peer, _ target: String, _ params: BuiltEntity, _ c: BuiltEntity, rid: String) async throws -> Resp {
        let exec = try putExecute(target, params, c, rid: rid)
        let inc = [try x.signatureEntity(target: exec.hash), x.peerEntity, local.peerEntity, c,
                   try local.signatureEntity(target: c.hash)]
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d = try await peer.dispatchEstablished(env, connID: 15, as: x).response
        return Resp(status: d.entity.data.uintAt("status"), code: d.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// On the tree handler directly, with the caller's capability and the default serve bound.
    func putHandler(_ peer: Peer, _ target: String, _ params: BuiltEntity, _ c: BuiltEntity, rid: String) async throws -> Resp {
        let exec = try putExecute(target, params, c, rid: rid)
        let bound = (Peer.builtinMaxScope(for: "system/tree") ?? []).map { Capability.GrantEntry.from($0) }
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/tree", suffix: "",
                                 resourceTarget: Capability.ResourceTarget(targets: [target], exclude: []),
                                 callerIdentityHash: x.identityHash, callerCapability: c.entity,
                                 serveBound: bound, outbound: nil)
        let r = try await peer.treeHandler(operation: "put", requestID: rid, ctx: ctx)
        return Resp(status: r.entity.data.uintAt("status"), code: r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// D DRAFT 3 §4: a caller that may write a bound P sends a write whose entity does not hash to
    /// its content_hash, with a stale expected_hash → 400 hash_mismatch, not 409.
    func testPutAdmissionBeforePrecondition() async throws {
        let p = path("adm"), t = try entity("bound"), wr = try entity("write")
        let c = try putCap([p])
        var stale = t.hash; stale[stale.count - 1] ^= 0x0F
        for via in ["wire", "handler"] {
            let peer = try await Peer(seed: localSeed)
            await peer.store.bind(path: p, t.entity)
            let run = { (params: BuiltEntity) async throws -> Resp in
                via == "wire" ? try await self.putWire(peer, p, params, c, rid: "adm")
                              : try await self.putHandler(peer, p, params, c, rid: "adm")
            }
            var r = try await run(try tampered(wr, expected: stale))
            XCTAssertEqual(r.status, 400, "via \(via): tampered entity, stale expected_hash (got \(r.code ?? ""))")
            XCTAssertEqual(r.code, "hash_mismatch", "via \(via)")
            let h = await peer.store.hashAt(path: p)
            XCTAssertEqual(h, t.hash, "via \(via): a refused write changed the binding")
            // Control: a well-formed entity with the same stale expected_hash → 409.
            r = try await run(try wellFormed(wr, expected: stale))
            XCTAssertEqual(r.status, 409, "control via \(via): well-formed entity, stale expected_hash (got \(r.code ?? ""))")
            XCTAssertEqual(r.code, "hash_mismatch", "control via \(via)")
        }
    }

    /// D DRAFT 3 §4: a caller that may not write P sends a tampered write → 403, at the handler seam
    /// (on the wire the dispatch check refuses first). Control: a caller that may → 400.
    func testPutPathBeforeAdmission() async throws {
        let p = path("pth"), t = try entity("bound"), wr = try entity("write")
        let peer = try await Peer(seed: localSeed)
        await peer.store.bind(path: p, t.entity)
        var r = try await putHandler(peer, p, try tampered(wr, expected: nil), try putCap([path("elsewhere")]), rid: "pth-a")
        XCTAssertEqual(r.status, 403, "handler: unwritable caller, tampered entity (got \(r.code ?? ""))")
        r = try await putHandler(peer, p, try tampered(wr, expected: nil), try putCap([p]), rid: "pth-b")
        XCTAssertEqual(r.status, 400, "control: writable caller, tampered entity (got \(r.code ?? ""))")
        XCTAssertEqual(r.code, "hash_mismatch", "control")
    }

    // MARK: - §6.2: register's pattern is the effective target

    /// The relative, absolute and entity:// spellings of one local path install one pattern;
    /// another peer's namespace installs nothing — on the wire (the dispatch check may refuse it
    /// first) and at the handler seam, where only `handlerPattern` can.
    func testRegisterPatternIsTheEffectiveTarget() async throws {
        let c = try chains()
        let peer = try await Peer(seed: localSeed)
        for target in ["system/handler/app/kc15a",
                       lp + "system/handler/app/kc15b",
                       "entity://" + local.peerID + "/system/handler/app/kc15c"] {
            expect(try await register(peer, cap: c.L, c.viaLInc, scope: [tget], target: target, rid: "reg-" + target),
                   200, "register at \(target)")
        }
        for rel in ["app/kc15a", "app/kc15b", "app/kc15c"] {
            let installed = await peer.store.getAt(path: lp + "system/handler/" + rel)
            XCTAssertNotNil(installed, "no handler installed at system/handler/\(rel)")
        }
        let foreign = "/" + other.peerID + "/system/handler/app/kc15d"
        let r = try await register(peer, cap: c.L, c.viaLInc, scope: [tget], target: foreign, rid: "reg-foreign")
        XCTAssertNotEqual(r.status, 200, "wire: a target in another peer's namespace installed a handler here")

        // The handler seam: the same foreign target, past dispatch.
        let params = try Model.make(type: "system/handler/register-request", fields: [("requested_scope", .array([tget]))])
        let exec = try Wire.buildExecute(requestID: "seam", uri: lp + "system/handler", operation: "register", params: params,
                                         author: y.identityHash, capability: c.L.hash, resourceTargets: [foreign],
                                         audience: local.peerID)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/handler", suffix: "",
                                 resourceTarget: Capability.ResourceTarget(targets: [foreign], exclude: []),
                                 callerIdentityHash: y.identityHash, callerCapability: c.L.entity,
                                 serveBound: nil, outbound: nil)
        let s = try await peer.handlersHandler(operation: "register", requestID: "seam", ctx: ctx).entity.data
        XCTAssertEqual(s.uintAt("status"), 400, "handler seam: a foreign target")
        XCTAssertEqual(s.mapValue("result")?.mapValue("data")?.textAt("code"), "invalid_resource", "handler seam")
        for path in [lp + "system/handler/app/kc15d", lp + "app/kc15d", lp + "system/capability/grants/app/kc15d"] {
            let bound = await peer.store.isBound(path: path)
            XCTAssertFalse(bound, "handler seam: a foreign target wrote \(path)")
        }
    }
}

extension Peer {
    /// Test seam for the rows that drive `persistAuthority` directly: a stand-in owner bound at a
    /// test path, so the links are held while it is (C DRAFT 10 item 3c). BEFORE (until
    /// 2026-11-03): those rows called `persistAuthority(_:view:)`, which retained with no owner.
    func persistAuthorityOwned(_ cap: Entity, view: [HashKey: Entity]) async {
        let owner = try! Model.make(type: "primitive/any", fields: [("test-owner", .bytes(cap.contentHash ?? []))])
        await persistAuthority(cap, view: view, owner: owner.entity, at: "/" + localPeerID + "/test/authority-owner")
    }
}
