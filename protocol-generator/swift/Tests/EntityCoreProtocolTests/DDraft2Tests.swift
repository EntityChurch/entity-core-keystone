// DDraft2Tests.swift — post-0.8.3.30 D DRAFT 2 (core @ 16cf700, not yet folded), K-C-13.
//
//   item 1  §5.2 extract_peer = dispatch_path, then the first segment; a uri dispatch_path
//           refuses is NO_PEER, which no grant covers:
//             E1 entity://{local}/system/tree → local        E2 system/tree (peer-relative) → local
//             E3 entity://{other}/x and /{other}/x → other   E4 entity://X/..., /system/tree → NO_PEER
//             E5 check_grant_covers(E4) → DENY under a grant with no `peers` (control: E1 → ALLOW)
//             E6 dispatch-outbound target E4 → 400 invalid_path, nothing dispatched
//                (control: entity://{local}/system/validate/echo → dispatched, 200)
//   item 2  §6.3 put: path check (403) → expected_hash (409) → removal binding test (404):
//             P1 removal of nothing → 404 (control: bound → 200, then get → 404)
//             P2 unwritable removal → 403, bound and unbound alike
//             P3 zero-hash: an unwritable caller's write and removal, P bound and unbound → 403 ×4
//             P4 guessed-hash: same caller, P bound, the bound hash and another → 403 ×4
//             P5 a writable caller's removal with a non-zero expected_hash on unbound P → 409
//             P6 the zero hash never removes: a writable caller, bound → 409, unbound → 404
//           P2–P4 run twice: through `dispatchEstablished` (the wire; check_permission refuses
//           first) and on `treeHandler` directly (the handler's own order is observable only
//           there, because the dispatch check covers the same single target).
//
// No row here depends on admitPut running before the CAS (D DRAFT 3 rules it; KC15Tests pins it):
// every write carries an admissible entity.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class DDraft2Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xD2), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xD2), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xD3), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xD4), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    // MARK: - item 1

    func testExtractPeerRunsDispatchPath() {
        let l = local.peerID, o = other.peerID
        XCTAssertEqual(Capability.extractPeer("entity://\(l)/system/tree", localPeerID: l), l, "E1")
        XCTAssertEqual(Capability.extractPeer("/\(l)/system/tree", localPeerID: l), l, "E1 absolute")
        // E2: peer-relative is the form with NO leading `/` (§1.4). `/system/tree` is ABSOLUTE
        // with first segment `system`, which dispatch_path refuses (the wire answers it 400
        // invalid_path), so it is an E4 row below, not an E2 one.
        XCTAssertEqual(Capability.extractPeer("system/tree", localPeerID: l), l, "E2 system/tree")
        // E3, schemed: swift's old extract_peer split the RAW uri, read "entity:" and answered local.
        XCTAssertEqual(Capability.extractPeer("entity://\(o)/x", localPeerID: l), o, "E3 schemed")
        XCTAssertEqual(Capability.extractPeer("/\(o)/x", localPeerID: l), o, "E3 absolute")
        for bad in ["entity://notapeer/system/tree", "/notapeer/system/tree", "/system/tree", "entity://\(l)//x", "../x"] {
            let p = Capability.extractPeer(bad, localPeerID: l)
            XCTAssertEqual(p, Capability.noPeer, "E4 \(bad)")
            XCTAssertNotEqual(p, l, "E4 \(bad) read as local")
            XCTAssertFalse(Capability.isCanonicalPeerID(p), "NO_PEER is a peer-id")
        }
    }

    func testCheckGrantCoversDeniesNoPeer() throws {
        let l = local.peerID
        // `/*/system/tree` covers the handler in every peer's namespace, so only Dimension 4
        // separates the two rows. No `peers` scope → the default {include: [local]}.
        let cap = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("/*/system/tree")]))])),
                ("operations", .textMap([("include", .array([.text("get")]))])),
                ("resources", .textMap([("include", .array([]))])),
            ])])),
            ("created_at", .uint(now - 10_000)),
        ])
        XCTAssertTrue(Capability.checkGrantCovers(handlerPath: "entity://\(l)/system/tree", operation: "get",
                                                  resourceTarget: nil, capability: cap.entity, localPeerID: l, frame: l),
                      "E5 control: the local uri is covered")
        XCTAssertFalse(Capability.checkGrantCovers(handlerPath: "entity://notapeer/system/tree", operation: "get",
                                                   resourceTarget: nil, capability: cap.entity, localPeerID: l, frame: l),
                       "E5: a uri dispatch_path refuses is NO_PEER, which the local default does not cover")
        XCTAssertFalse(Capability.checkGrantCovers(handlerPath: "entity://\(l)/system/tree", operation: "get",
                                                   resourceTarget: nil, capability: nil, localPeerID: l, frame: l),
                       "an absent capability is DENY")
    }

    final class Seam: @unchecked Sendable { var calls = 0 }

    func outbound(target: String, _ seam: Seam) async throws -> (UInt64?, String?) {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        let own = await p.validateOwnGrant(pattern: "system/validate/dispatch-outbound")
        let grant = try XCTUnwrap(own, "precondition: dispatch-outbound's own grant validates")
        let fields: [(String, CBORValue)] = [
            ("target", .text(target)), ("operation", .text("echo")), ("value", .textMap([("x", .uint(1))])),
        ]
        let exec = try Wire.buildExecute(requestID: "dd2", uri: "system/validate/dispatch-outbound", operation: "dispatch",
                                         params: try Model.make(type: "primitive/any", data: .textMap(fields)))
        let out: OutboundDispatch = { _, _ in
            seam.calls += 1
            return try Wire.decodeEnvelope(try responseBytes("dd2-reentry"))
        }
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/validate/dispatch-outbound",
                                 suffix: "", resourceTarget: nil, callerIdentityHash: nil, callerCapability: nil,
                                 handlerGrant: grant, serveBound: nil, outbound: out)
        let r = try await p.dispatchOutboundHandler(operation: "dispatch", requestID: "dd2", ctx: ctx)
        return (r.entity.data.uintAt("status"), r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func testDispatchOutboundRefusesATargetDispatchPathRefuses() async throws {
        let ok = Seam()
        let c = try await outbound(target: "entity://\(local.peerID)/system/validate/echo", ok)
        XCTAssertEqual(c.0, 200, "E6 control: the local target is dispatched (\(c.1 ?? ""))")
        XCTAssertEqual(ok.calls, 1, "E6 control: nothing was sent")
        for bad in ["entity://notapeer/system/validate/echo", "/notapeer/system/validate/echo"] {
            let seam = Seam()
            let r = try await outbound(target: bad, seam)
            XCTAssertEqual(r.0, 400, "E6 \(bad) (got \(r.1 ?? ""))")
            XCTAssertEqual(r.1, "invalid_path", "E6 \(bad)")
            XCTAssertEqual(seam.calls, 0, "E6 \(bad): the reentry was SENT")
        }
    }

    // MARK: - item 2

    func path(_ tag: String) -> String { "/" + local.peerID + "/test/dd2/" + tag }

    func entity(_ tag: String) throws -> BuiltEntity {
        try Model.make(type: "primitive/any", fields: [("dd2", .text(tag))])
    }

    func cap(put resources: [String], get: Bool = false) throws -> BuiltEntity {
        var grants: [CBORValue] = [.textMap([
            ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
            ("operations", .textMap([("include", .array([.text("put")]))])),
            ("resources", .textMap([("include", .array(resources.map { .text($0) }))])),
        ])]
        if get {
            grants.append(.textMap([
                ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                ("operations", .textMap([("include", .array([.text("get")]))])),
                ("resources", .textMap([("include", .array(resources.map { .text($0) }))])),
            ]))
        }
        return try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 10_000)),
        ])
    }

    /// A put-request: `write` binds `e`, else a removal (entity absent); `expected` optional.
    func putParams(write e: BuiltEntity?, expected: [UInt8]?) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = []
        if let e { f.append(("entity", try CBOR.decode(e.bytes))) }
        if let h = expected { f.append(("expected_hash", .bytes(h))) }
        return try Model.make(type: "system/tree/put-request", data: .textMap(f))
    }

    func execute(_ op: String, _ target: String, _ params: BuiltEntity, _ c: BuiltEntity, rid: String) throws -> BuiltEntity {
        try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/system/tree", operation: op,
                              params: params, author: x.identityHash, capability: c.hash,
                              resourceTargets: [target], audience: local.peerID)
    }

    /// Through dispatch, on an established session (the wire).
    func wire(_ peer: Peer, _ op: String, _ target: String, _ params: BuiltEntity, _ c: BuiltEntity,
              rid: String) async throws -> (UInt64?, String?) {
        let exec = try execute(op, target, params, c, rid: rid)
        let inc = [try x.signatureEntity(target: exec.hash), x.peerEntity, local.peerEntity, c,
                   try local.signatureEntity(target: c.hash)]
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: 13, as: x).response
        return (resp.entity.data.uintAt("status"), resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// On the tree handler directly, with the caller's capability and the default serve bound.
    func handler(_ peer: Peer, _ target: String, _ params: BuiltEntity, _ c: BuiltEntity,
                 rid: String) async throws -> (UInt64?, String?) {
        let exec = try execute("put", target, params, c, rid: rid)
        let bound = (Peer.builtinMaxScope(for: "system/tree") ?? []).map { Capability.GrantEntry.from($0) }
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/tree", suffix: "",
                                 resourceTarget: Capability.ResourceTarget(targets: [target], exclude: []),
                                 callerIdentityHash: x.identityHash, callerCapability: c.entity,
                                 serveBound: bound, outbound: nil)
        let r = try await peer.treeHandler(operation: "put", requestID: rid, ctx: ctx)
        return (r.entity.data.uintAt("status"), r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func testRemovalOfNothingIs404() async throws {
        let peer = try await Peer(seed: localSeed)
        let p = path("p1"), t = try entity("p1")
        let c = try cap(put: [p], get: true)
        let unbound = try await wire(peer, "put", p, try putParams(write: nil, expected: nil), c, rid: "p1-a")
        XCTAssertEqual(unbound.0, 404, "P1: removal of an unbound path (got \(unbound.1 ?? ""))")
        XCTAssertEqual(unbound.1, "not_found", "P1")
        let still = await peer.store.isBound(path: p); XCTAssertFalse(still, "P1: the 404 bound something")
        await peer.store.bind(path: p, t.entity)
        let bound = try await wire(peer, "put", p, try putParams(write: nil, expected: nil), c, rid: "p1-b")
        XCTAssertEqual(bound.0, 200, "P1 control: removal of a bound path (got \(bound.1 ?? ""))")
        let get = try await wire(peer, "get", p, try Model.make(type: "system/tree/get-request", fields: []), c, rid: "p1-c")
        XCTAssertEqual(get.0, 404, "P1 control: get after the removal (got \(get.1 ?? ""))")
    }

    /// P2–P4: a caller whose put covers only `elsewhere`, against P.
    func testUnwritableCallerIs403WhateverTheHash() async throws {
        let p = path("p"), t = try entity("bound"), w = try entity("write")
        let c = try cap(put: [path("elsewhere")])
        let zero = [UInt8](repeating: 0, count: t.hash.count)
        var guess = t.hash; guess[guess.count - 1] ^= 0xFF
        // (row, bound?, write?, expected_hash)
        let rows: [(String, Bool, Bool, [UInt8]?)] = [
            ("P2 removal, bound", true, false, nil), ("P2 removal, unbound", false, false, nil),
            ("P3 zero-hash write, bound", true, true, zero), ("P3 zero-hash write, unbound", false, true, zero),
            ("P3 zero-hash removal, bound", true, false, zero), ("P3 zero-hash removal, unbound", false, false, zero),
            ("P4 bound-hash write", true, true, t.hash), ("P4 other-hash write", true, true, guess),
            ("P4 bound-hash removal", true, false, t.hash), ("P4 other-hash removal", true, false, guess),
        ]
        for (i, row) in rows.enumerated() {
            let (name, isBound, write, expected) = row
            for via in ["wire", "handler"] {
                let peer = try await Peer(seed: localSeed)
                if isBound { await peer.store.bind(path: p, t.entity) }
                let params = try putParams(write: write ? w : nil, expected: expected)
                let r = via == "wire"
                    ? try await wire(peer, "put", p, params, c, rid: "u\(i)")
                    : try await handler(peer, p, params, c, rid: "u\(i)")
                XCTAssertEqual(r.0, 403, "\(name) via \(via) (got \(r.1 ?? ""))")
                let h = await peer.store.hashAt(path: p)
                XCTAssertEqual(h, isBound ? t.hash : nil, "\(name) via \(via): P changed")
            }
        }
    }

    func testPreconditionBeforeTheBindingTest() async throws {
        let p = path("p5"), t = try entity("p5")
        let c = try cap(put: [p])
        for via in ["wire", "handler"] {
            let peer = try await Peer(seed: localSeed)
            let r = via == "wire"
                ? try await wire(peer, "put", p, try putParams(write: nil, expected: t.hash), c, rid: "p5")
                : try await handler(peer, p, try putParams(write: nil, expected: t.hash), c, rid: "p5")
            XCTAssertEqual(r.0, 409, "P5 via \(via): a non-zero expected_hash on unbound P (got \(r.1 ?? ""))")
            XCTAssertEqual(r.1, "hash_mismatch", "P5 via \(via)")
        }
    }

    /// P6: the zero hash never removes — a writable caller's zero-hash removal, P bound → 409
    /// and P stays bound; P unbound → 404 (the precondition holds, then the binding test).
    func testZeroHashNeverRemoves() async throws {
        let p = path("p6"), t = try entity("p6")
        let c = try cap(put: [p])
        let zero = [UInt8](repeating: 0, count: t.hash.count)
        for via in ["wire", "handler"] {
            for isBound in [true, false] {
                let peer = try await Peer(seed: localSeed)
                if isBound { await peer.store.bind(path: p, t.entity) }
                let params = try putParams(write: nil, expected: zero)
                let r = via == "wire"
                    ? try await wire(peer, "put", p, params, c, rid: "p6")
                    : try await handler(peer, p, params, c, rid: "p6")
                XCTAssertEqual(r.0, isBound ? 409 : 404, "P6 via \(via), bound \(isBound) (got \(r.1 ?? ""))")
                let h = await peer.store.hashAt(path: p)
                XCTAssertEqual(h, isBound ? t.hash : nil, "P6 via \(via), bound \(isBound): P changed")
            }
        }
    }
}
