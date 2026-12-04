// X2RemoteKeepTests.swift — X-2, core 0.8.3.32 §6.2 "The peer's own `keep` and a remote caller's
// differ `[MUST]`": "When a remote caller asks, the dispatcher's scope check (§6.1) runs first and
// applies the `keep` grant to P … the handler then checks in this order, and answers the first
// that fails": params → 400 invalid_params; the effective targets are exactly one concrete path P
// → 400 path_required / ambiguous_resource / malformed_resource; `signature.signer` is the
// request's `author`, and P is not under a `system/signature/` path → 400 invalid_params;
// identity → 400 signature_unverified; key_type → 400 unsupported_key_type; the bytes → 400
// signature_unverified; a `system/tree:get` of P by this caller would pass `check_caller_path` →
// 403 capability_denied; the entity bound at P is the one `target` names → 404 target_not_held.
// "For a remote caller, a target is held only when it is bound at P."
//
// One fixture: the local peer L, its caller Y (the author), a target T bound at P =
// /{L}/test/x2/{hex(T)}, Y's genuine signature over T, and `both` = a root L→Y naming keep (any
// path) and system/tree get over test/*. Each refusal sits beside a control that differs from it
// in that rung only, and the pointer is unwritten after every refusal.
//
// PLANTS (2026-11-09, a scratch copy of the source mounted over the real one, a full `swift test`
// each, 581 executed). Each reddened these rows and nothing else:
//   no get-P check          → both "P outside get" rows (404 / 200), and
//                             SignatureKeepTests.testKeepIsAuthorizedByTheOperation (keep alone → 200)
//   no signer = author      → "a genuine signature by another signer" (200)
//   no system/signature/ refusal → all three "P under system/signature" rows
//   held = Store.held (bound anywhere or retained) → "nothing bound at P", "T carried only in
//                             included", "another entity bound at P", "T retained, bound nowhere"
//
// NOT DRIVEN HERE: a `resource` whose only target the caller's own exclude carves out (the second
// `path_required` arm) — `Wire.buildExecute` sends no `exclude`; `effectiveTargets` is shared with
// tree:put, whose rows drive it.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class X2RemoteKeepTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0x2A), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x2A), count: 32))
    /// Y — the caller and author.
    let y = try! Identity(seed: Array(repeating: UInt8(0x2B), count: 32))
    /// S — another signer.
    let s = try! Identity(seed: Array(repeating: UInt8(0x2C), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var L: String { local.peerID }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    func grant(_ handler: String, _ op: String, _ res: [String]) -> CBORValue {
        .textMap([("handlers", scope([handler])), ("operations", scope([op])), ("resources", scope(res))])
    }

    func cap(_ grants: [CBORValue]) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(y.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 10_000)),
        ])
    }

    func idData(_ i: Identity) -> CBORValue {
        .textMap([("public_key", .bytes(i.publicKey)), ("key_type", .text("ed25519"))])
    }

    func sigData(_ t: [UInt8], by signer: Identity, bytes: [UInt8]? = nil) throws -> CBORValue {
        .textMap([("target", .bytes(t)), ("signer", .bytes(signer.identityHash)),
                  ("signature", .bytes(try bytes ?? signer.sign(contentHash: t)))])
    }

    struct Answer { let status: UInt64?; let code: String?; let result: CBORValue? }

    /// Y's keep with `data` as params, naming `targets` (nil = no resource), `extra` in included.
    func keep(_ peer: Peer, _ data: CBORValue, cap c: BuiltEntity, targets: [String]?,
              extra: [BuiltEntity] = [], rid: String) async throws -> Answer {
        let params = try Model.make(type: "system/signature/keep-request", data: data)
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + L + "/system/signature", operation: "keep",
                                         params: params, author: y.identityHash, capability: c.hash,
                                         resourceTargets: targets, audience: L)
        let inc = [try y.signatureEntity(target: exec.hash), y.peerEntity, local.peerEntity, c,
                   try local.signatureEntity(target: c.hash)] + extra
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: 0x2B, as: y).response
        let r = resp.entity.data.mapValue("result")
        return Answer(status: resp.entity.data.uintAt("status"), code: r?.mapValue("data")?.textAt("code"), result: r)
    }

    func params(_ sig: CBORValue, _ id: CBORValue?) -> CBORValue {
        var f: [(String, CBORValue)] = [("signature", sig)]
        if let id { f.append(("identity", id)) }
        return .textMap(f)
    }

    func expect(_ a: Answer, _ st: UInt64, _ code: String?, _ row: String, line: UInt = #line) {
        XCTAssertEqual(a.status, st, "\(row) (got \(a.status ?? 0) \(a.code ?? ""))", line: line)
        if let code { XCTAssertEqual(a.code, code, row, line: line) }
    }

    func testX2RemoteKeepOrder() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try Model.make(type: "primitive/any", fields: [("x2", .text("target"))])
        let hex = Hex.encode(t.hash)
        let P = "/" + L + "/test/x2/" + hex
        await peer.store.bind(path: P, t.entity)
        let sigY = try sigData(t.hash, by: y)
        let good = params(sigY, idData(y))
        let both = try cap([grant("system/signature", "keep", ["*"]), grant("system/tree", "get", ["test/*"])])
        let ptrY = "/" + y.peerID + "/system/signature/" + hex
        func unwritten(_ why: String, line: UInt = #line) async {
            let b = await peer.store.isBound(path: ptrY)
            XCTAssertFalse(b, "\(why): the pointer was written", line: line)
        }

        // 0. dispatch's scope check precedes every answer below: a request wrong on every later
        //    rung, under a grant that does not name keep, is 403.
        let getOnly = try cap([grant("system/tree", "get", ["test/*"])])
        expect(try await keep(peer, params(sigY, nil), cap: getOnly, targets: nil, rid: "x2-0"), 403, nil,
               "no keep grant, malformed request, no resource")
        // 1. params → 400 invalid_params, before the resource ladder.
        expect(try await keep(peer, params(sigY, nil), cap: both, targets: nil, rid: "x2-1"), 400, "invalid_params",
               "identity absent, no resource")
        // 2. the effective targets are exactly one concrete path.
        expect(try await keep(peer, good, cap: both, targets: nil, rid: "x2-2a"), 400, "path_required", "no resource")
        expect(try await keep(peer, good, cap: both, targets: [P, "/" + L + "/test/x2/other"], rid: "x2-2b"),
               400, "ambiguous_resource", "two targets")
        expect(try await keep(peer, good, cap: both, targets: ["test/x2/*"], rid: "x2-2c"), 400, "malformed_resource",
               "a pattern")
        expect(try await keep(peer, good, cap: both, targets: ["/" + L + "/test/x2/"], rid: "x2-2d"), 400,
               "malformed_resource", "a trailing-slash listing")
        await unwritten("the resource ladder")
        // 3. signer = author, and P is not under system/signature/.
        let sigS = try sigData(t.hash, by: s)
        expect(try await keep(peer, params(sigS, idData(s)), cap: both, targets: [P], rid: "x2-3a"), 400,
               "invalid_params", "a genuine signature by another signer")
        do {
            let b = await peer.store.isBound(path: "/" + s.peerID + "/system/signature/" + hex)
            XCTAssertFalse(b, "another signer's signature was stored at its pointer")
        }
        // The foreign pointer needs a keep grant naming other namespaces (`*` is this peer's),
        // or dispatch's 403 answers first.
        let anyNS = try cap([grant("system/signature", "keep", ["*", "/*/*"]), grant("system/tree", "get", ["test/*"])])
        for (i, sp) in ["/" + L + "/system/signature/" + hex, "/" + L + "/system/signature",
                        "/" + y.peerID + "/system/signature/" + hex].enumerated() {
            expect(try await keep(peer, good, cap: anyNS, targets: [sp], rid: "x2-3b\(i)"), 400, "invalid_params",
                   "P under system/signature: \(sp)")
        }
        // 4. identity · bytes (key_type has its rows on the peer's own road, SignatureKeepTests).
        expect(try await keep(peer, params(sigY, idData(s)), cap: both, targets: [P], rid: "x2-4a"), 400,
               "signature_unverified", "identity not the author's")
        var bad = try y.sign(contentHash: t.hash); bad[0] ^= 1
        expect(try await keep(peer, params(try sigData(t.hash, by: y, bytes: bad), idData(y)), cap: both,
                              targets: [P], rid: "x2-4b"), 400, "signature_unverified", "bytes that do not verify")
        await unwritten("signer, path and bytes")
        // 5. get P before held: an unreadable P answers 403 whether or not T is bound there.
        let outside = "/" + L + "/other/x2/" + hex
        expect(try await keep(peer, good, cap: both, targets: [outside], rid: "x2-5a"), 403, "capability_denied",
               "P outside get, nothing bound there")
        await peer.store.bind(path: outside, t.entity)
        expect(try await keep(peer, good, cap: both, targets: [outside], rid: "x2-5b"), 403, "capability_denied",
               "P outside get, T bound there")
        await peer.store.unbind(path: outside)
        await unwritten("get P")
        // 6. held = T bound AT P, nothing else.
        let empty = "/" + L + "/test/x2/empty"
        expect(try await keep(peer, good, cap: both, targets: [empty], rid: "x2-6a"), 404, "target_not_held",
               "nothing bound at P (T bound elsewhere)")
        expect(try await keep(peer, good, cap: both, targets: [empty], extra: [t], rid: "x2-6b"), 404,
               "target_not_held", "T carried only in included")
        let second = "/" + L + "/test/x2/second"
        await peer.store.bind(path: second, try Model.make(type: "primitive/any", fields: [("x2", .text("another"))]).entity)
        expect(try await keep(peer, good, cap: both, targets: [second], rid: "x2-6c"), 404, "target_not_held",
               "another entity bound at P, T bound elsewhere")
        // T bound nowhere, retained by a bound owner — held for the peer's own road, not for this.
        await peer.store.unbind(path: P)
        let owner = try Model.make(type: "primitive/any", fields: [("x2", .text("owner"))])
        await peer.store.bind(path: "/" + L + "/test/x2-owner", owner.entity)
        await peer.store.retain(t.hash, owner: owner.hash)
        let retainedHeld = await peer.store.held(t.hash)
        XCTAssertTrue(retainedHeld, "ANTECEDENT: T is held by retention")
        expect(try await keep(peer, good, cap: both, targets: [empty], rid: "x2-6d"), 404, "target_not_held",
               "T retained, bound nowhere")
        await unwritten("held")
        await peer.store.bind(path: P, t.entity)

        // Control: the request every refusal above differs from in one rung.
        let ok = try await keep(peer, good, cap: both, targets: [P], rid: "x2-ok")
        expect(ok, 200, nil, "control: Y's signature over T, bound at P, keep and get P")
        XCTAssertEqual(ok.result?.mapValue("type")?.textValue, "system/signature/keep-result")
        XCTAssertEqual(ok.result?.mapValue("data")?.textAt("path"), ptrY, "the pointer is the author's")
        XCTAssertEqual(ok.result?.mapValue("data")?.mapValue("stored"), .bool(true))
        let found = await peer.store.signatureFoundAtPointer(signer: y.peerEntity.entity, target: t.hash)
        XCTAssertTrue(found, "the kept signature verifies at the author's pointer")
        // A peer-relative P names the same path.
        let again = try await keep(peer, good, cap: both, targets: ["test/x2/" + hex], rid: "x2-ok2")
        expect(again, 200, nil, "the same keep again, P peer-relative")
        XCTAssertEqual(again.result?.mapValue("data")?.mapValue("stored"), .bool(false), "already there")
    }

    /// §4.4 (0.8.3.32): "`system/signature:keep` is not in the floor, and a `default` entry a
    /// specification recommends MUST NOT grant it." The default seed's floor names neither the
    /// handler nor the operation, and a floor-only caller's keep is refused by dispatch.
    func testKeepIsNotInTheDiscoveryFloor() async throws {
        for g in SeedPolicy.discoveryFloor {
            XCTAssertFalse(g.handlers.contains("system/signature") || g.handlers.contains("*"), "floor handlers \(g.handlers)")
            XCTAssertFalse(g.operations.contains("keep") || g.operations.contains("*"), "floor operations \(g.operations)")
        }
        let std = SeedPolicy.standard()
        XCTAssertEqual(std.entries.count, 1)
        XCTAssertEqual(std.entries.first?.grantee, "default")
        for g in std.entries.first?.grants ?? [] {
            XCTAssertFalse(g.handlers.contains("system/signature") || g.handlers.contains("*"))
            XCTAssertFalse(g.operations.contains("keep") || g.operations.contains("*"))
        }
    }
}
