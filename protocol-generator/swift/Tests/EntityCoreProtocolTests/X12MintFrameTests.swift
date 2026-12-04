// X12MintFrameTests.swift — X-12, core 0.8.3.32 §5.5a surface 4 ("A mint at a caller's request"):
// "the subset check reads what is minted in the minting peer's frame and the presented capability
// in its granter's frame: canon(new, local_peer_id) ⊆ canon(presented, granter(presented)),
// resources dimension only". `request`, `configure` and `register`, each driven through dispatch
// on an established session; `delegate` (surface 2: the parent link in its granter's frame, the
// child in this peer's) beside them.
//
//   R : P → X   grants [data(R_res), mint]   (root, signed by P)
//   L : X → C   grants [data(L_res), mint]   (parent R, signed by X)
//   C presents L and asks P to mint.
//
// L's relative `data/*` is /{X}/data/* in X's frame. Asking for `data/*` (= /{P}/data/*) is
// outside L: 403. Asking for /{X}/data/sub/* is inside L: 200.
//
// PLANTS (2026-11-09, a scratch copy of the source mounted over the real one, a full `swift test`
// each, 581 executed; the unplanted copy 581 · 0). Each reddened these tests and nothing else:
//   local-both (the presented side read locally — the pre-fix shape)
//     → testX12RequestMintFrame arms A, A′, B, B′, B″; testX12ConfigureRegisterMintFrame both
//       refusals AND both controls, in both postures
//   caller-both (the mint read in the presented capability's granter's frame)
//     → testX12RequestMintFrame arms A, B″, C; testX12ConfigureRegisterMintFrame both refusals,
//       in both postures

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class X12MintFrameTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0x5C), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x5C), count: 32))
    /// X — the intermediate granter, another peer.
    let x = try! Identity(seed: Array(repeating: UInt8(0x5D), count: 32))
    /// C — the caller, presenting L.
    let c = try! Identity(seed: Array(repeating: UInt8(0x5E), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var P: String { local.peerID }
    var X: String { x.peerID }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    func gData(_ res: [String]) -> CBORValue {
        .textMap([("handlers", scope(["*"])), ("operations", scope(["*"])),
                  ("resources", scope(res)), ("peers", scope(["*"]))])
    }

    var gMint: CBORValue {
        .textMap([("handlers", scope(["system/capability", "system/handler", "system/tree"])),
                  ("operations", scope(["request", "configure", "register", "delegate"])),
                  ("resources", scope(["/" + P + "/system/*"])), ("peers", scope(["*"]))])
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?, _ grants: [CBORValue]) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 60_000)),
        ]
        if let parent { f.append(("parent", .bytes(parent))) }
        return try Model.make(type: "system/capability/token", fields: f)
    }

    /// R (P→X, rRes) and L (X→C, lRes): L plus everything verifying it needs.
    func chain(_ rRes: [String], _ lRes: [String]) throws -> (BuiltEntity, [BuiltEntity]) {
        let r = try token(local, x, parent: nil, [gData(rRes), gMint])
        let l = try token(x, c, parent: r.hash, [gData(lRes), gMint])
        return (l, [l, try x.signatureEntity(target: l.hash), r, try local.signatureEntity(target: r.hash),
                    x.peerEntity, local.peerEntity])
    }

    struct Resp { let status: UInt64?; let code: String? }

    func send(_ peer: Peer, by: Identity, rel: String, op: String, params: BuiltEntity, cap: BuiltEntity,
              included: [BuiltEntity], targets: [String]? = nil, rid: String) async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + P + "/" + rel, operation: op, params: params,
                                         author: by.identityHash, capability: cap.hash, resourceTargets: targets,
                                         audience: P)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d = try await peer.dispatchEstablished(env, connID: Int(by.seed[0]), as: by)
        let result = d.response.entity.data.mapValue("result")
        return Resp(status: d.response.entity.data.uintAt("status"), code: result?.mapValue("data")?.textAt("code"))
    }

    func request(_ peer: Peer, _ l: BuiltEntity, _ inc: [BuiltEntity], ask: String, rid: String) async throws -> Resp {
        let params = try Model.make(type: "system/capability/request", fields: [("grants", .array([gData([ask])]))])
        return try await send(peer, by: c, rel: "system/capability", op: "request", params: params, cap: l,
                              included: inc, rid: rid)
    }

    func want(_ r: Resp, _ st: UInt64, _ code: String?, _ arm: String) {
        XCTAssertEqual(r.status, st, "\(arm) (got \(r.status ?? 0) \(r.code ?? ""))")
        if let code { XCTAssertEqual(r.code, code, arm) }
    }

    /// `request`, under open grants so no policy ceiling masks the frame (under the default seed
    /// the discovery floor refuses every arm by the ceiling, controls included).
    func testX12RequestMintFrame() async throws {
        let peer = try await Peer(seed: localSeed, seedPolicy: .debugOpen())
        let (l, inc) = try chain(["/" + X + "/data/*"], ["data/*"])
        let arms: [(String, String, UInt64, String?)] = [
            ("A  data/* (= /P/data/*, outside L)", "data/*", 403, "scope_exceeds_authority"),
            ("A′ /P/data/* (absolute, outside L)", "/" + P + "/data/*", 403, "scope_exceeds_authority"),
            ("B  /X/data/sub/* (inside L)", "/" + X + "/data/sub/*", 200, nil),
            ("B′ /X/data/* (equal to L)", "/" + X + "/data/*", 200, nil),
            ("B″ data/sub/* (= /P/data/sub/*)", "data/sub/*", 403, "scope_exceeds_authority"),
        ]
        for (i, (arm, ask, st, code)) in arms.enumerated() {
            want(try await request(peer, l, inc, ask: ask, rid: "x12-r\(i)"), st, code, arm)
        }
        // C: L's leaf names /P/data/* absolutely, and R covers it → inside, in either frame.
        let (lc, incC) = try chain(["/" + X + "/data/*", "/" + P + "/data/*"], ["/" + P + "/data/*"])
        want(try await request(peer, lc, incC, ask: "data/*", rid: "x12-rc"), 200, nil, "C  leaf /P/data/*, ask data/*")
        // D: a capability P granted itself reads in P's frame (the same-peer control).
        let rd = try token(local, c, parent: nil, [gData(["data/*"]), gMint])
        want(try await request(peer, rd, [rd, try local.signatureEntity(target: rd.hash), local.peerEntity],
                               ask: "data/*", rid: "x12-rd"), 200, nil, "D  P→C data/*, ask data/*")
    }

    /// `configure` and `register` take the same subset test, in both postures (no ceiling masks
    /// either). A refused configure writes no entry; a refused register binds no grant.
    func testX12ConfigureRegisterMintFrame() async throws {
        for (posture, policy, seed) in [("open grants", SeedPolicy.debugOpen(), UInt8(0x60)),
                                        ("discovery floor", SeedPolicy.standard(), UInt8(0x70))] {
            let peer = try await Peer(seed: localSeed, seedPolicy: policy)
            let (l, inc) = try chain(["/" + X + "/data/*"], ["data/*"])
            func configure(_ s: UInt8, _ res: String) async throws -> (Resp, Bool) {
                let d = try Identity(seed: Array(repeating: s, count: 32))
                let params = try Model.make(type: "system/capability/policy-entry", fields: [
                    ("grants", .array([gData([res])])), ("peer_pattern", .text(d.peerID))])
                let r = try await send(peer, by: c, rel: "system/capability", op: "configure", params: params,
                                       cap: l, included: inc, rid: "x12-cf-\(s)")
                let bound = await peer.store.isBound(path: "/" + P + "/system/capability/policy/" + d.peerID)
                return (r, bound)
            }
            var (r, bound) = try await configure(seed + 1, "data/*")
            want(r, 403, "scope_exceeds_authority", "\(posture): configure data/* (= /P/data/*)")
            XCTAssertFalse(bound, "\(posture): a refused configure wrote its entry")
            (r, bound) = try await configure(seed + 2, "/" + X + "/data/*")
            want(r, 200, nil, "\(posture): control: configure /X/data/*")
            XCTAssertTrue(bound, "\(posture): an admitted configure wrote no entry")
            func register(_ name: String, _ res: String) async throws -> (Resp, Bool) {
                let params = try Model.make(type: "system/handler/register-request", fields: [
                    ("requested_scope", .array([gData([res])]))])
                let r = try await send(peer, by: c, rel: "system/handler", op: "register", params: params,
                                       cap: l, included: inc, targets: ["system/handler/" + name],
                                       rid: "x12-rg-\(name)")
                let gb = await peer.store.isBound(path: "/" + P + "/system/capability/grants/" + name)
                return (r, gb)
            }
            (r, bound) = try await register("app/x12-refused", "data/*")
            want(r, 403, "scope_exceeds_authority", "\(posture): register scope data/* (= /P/data/*)")
            XCTAssertFalse(bound, "\(posture): a refused register bound its grant")
            (r, bound) = try await register("app/x12-admitted", "/" + X + "/data/*")
            want(r, 200, nil, "\(posture): control: register scope /X/data/*")
            XCTAssertTrue(bound, "\(posture): an admitted register bound no grant")
        }
    }

    /// `delegate` (§5.5a surface 2, `is_attenuated` with `frame_of`): the child is read in this
    /// peer's frame — it signs the child — and the PARENT link in its granter's. A parent X→P
    /// holding `data/*` (= /X/data/*) bounds a child asking `data/*` (= /P/data/*) out, and one
    /// asking /X/data/sub/* in. This peer already read it so (measured 2026-11-09, unchanged).
    func testX12DelegateParentFrame() async throws {
        let peer = try await Peer(seed: localSeed)
        let pres = try token(local, local, parent: nil, [gMint])
        let parent = try token(x, local, parent: nil, [gData(["data/*"])])
        let inc = [pres, try local.signatureEntity(target: pres.hash), parent, try x.signatureEntity(target: parent.hash),
                   x.peerEntity, local.peerEntity]
        func delegate(_ ask: String, _ rid: String) async throws -> Resp {
            let params = try Model.make(type: "system/capability/delegate-request", fields: [
                ("parent", .bytes(parent.hash)), ("grants", .array([gData([ask])]))])
            return try await send(peer, by: local, rel: "system/capability", op: "delegate", params: params,
                                  cap: pres, included: inc, rid: rid)
        }
        want(try await delegate("data/*", "x12-d1"), 403, "scope_exceeds_authority", "delegate data/* (= /P/data/*)")
        want(try await delegate("/" + X + "/data/sub/*", "x12-d2"), 200, nil, "delegate /X/data/sub/* (inside the parent)")
    }
}
