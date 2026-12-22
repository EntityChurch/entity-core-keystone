// M1NTests.swift — core 0.8.4.18 folds -N (2026-12-21): "a mint at a caller's request passes on
// no more than the capability could". Read as text in protocol-generator/shared/spec-data/
// v0.8.4.18/ENTITY-CORE-PROTOCOL.md: §5.7 `mint_caveats`, §6.2 *Mints at a caller's request*
// rule 4, `request` steps 2a and 4, `configure`'s Order, `register`'s pseudocode, §4.4's
// handshake paragraph. Ported from ocaml's test/m1_n.ml, row for row.
//
//   U  `Capability.mintCaveats` itself: the depth a minted token carries is the least, over the
//      chain, of D_j - (j + 1); the ttl bound is the least max_delegation_ttl; a denial
//      (no_delegation, a depth exhausted at any link, a caveat not understood on the leaf)
//      carries depth 0 and keeps the ttl (Am. 5).
//   R  `request` (step 2a), through dispatch: a denying chain is 403 capability_denied with no
//      token, unless the ask's grants are empty, which mint and carry depth 0; an admitted
//      chain's token carries the depth that remains. No oracle row drives the empty ask.
//   G  `register` under a denying chain: no oracle row drives its refusal (K-21a-1).
//   H  a handler's own-behalf mints two hops down (decided 2026-12-21): rule 4's stored chain
//      follows `minted_under` at every hop (`storedMintChain`). No oracle row: no wire road.
//   V  rule 3's provenance read through the same hops (decided 2026-12-21): revoking the caller's
//      C ends every grant built under it, however many own-behalf hops down (`mintedUnderHolds`).
//
// PLANTS (each one Sources/ edit, the suite run, Sources/ restored; counts in the commit):
//   P-N-OFF0 / P-N-OFF2 (the depth term) -> U depth rows; P-N-DEN0 (a denial carries no depth)
//   -> U denial rows + R empty ask; P-N-REQ -> R deny + ORDER; P-N-EMPTY -> R empty ask;
//   P-N-REGD -> G deny rows (no oracle row); P-N-HOP (parent only) -> H deny row; P-V-HOP (rule 3's
//   read stops at the named token's chain) -> V H2 and H3 rows (no oracle row). The oracle's caveat_mint_* rows hold P-N-CFG,
//   P-N-REG, P-N-HS and P-N-HS0.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class M1NTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xE0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xE0), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0xE1), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    func grant(_ handler: String, _ op: String) -> CBORValue {
        .textMap([("handlers", scope([handler])), ("operations", scope([op])), ("resources", scope([lp + "*"]))])
    }

    // MARK: - U: mintCaveats

    func link(_ caveats: [(String, CBORValue)] = []) -> Entity {
        var f: [(String, CBORValue)] = [("created_at", .uint(1))]
        if !caveats.isEmpty { f.append(("delegation_caveats", .textMap(caveats))) }
        return Entity(type: "system/capability/token", data: .textMap(f))
    }

    func d(_ n: UInt64) -> (String, CBORValue) { ("max_delegation_depth", .uint(n)) }
    func t(_ n: UInt64) -> (String, CBORValue) { ("max_delegation_ttl", .uint(n)) }
    let nd: (String, CBORValue) = ("no_delegation", .bool(true))

    func testNUMintCaveats() {
        func carry(_ chain: [Entity]) -> Capability.MintCarry {
            Capability.mintCaveats(chain, now: now, createdAt: now)
        }
        func c(_ denied: Bool, _ ttl: UInt64?, _ depth: UInt64?) -> Capability.MintCarry {
            Capability.MintCarry(denied: denied, ttl: ttl, depth: depth)
        }
        let rows: [(String, [Entity], Capability.MintCarry)] = [
            ("no caveats on any link -> admitted, no ttl, no depth", [link(), link()], c(false, nil, nil)),
            ("leaf max_delegation_depth 2 -> the token carries 1", [link([d(2)]), link()], c(false, nil, 1)),
            ("leaf max_delegation_depth 1 -> the token carries 0", [link([d(1)]), link()], c(false, nil, 0)),
            ("leaf max_delegation_depth 0 -> denied, depth 0", [link([d(0)])], c(true, nil, 0)),
            ("a link one hop above the leaf at depth 2 -> the token carries 0 (2 - 2)", [link(), link([d(2)]), link()], c(false, nil, 0)),
            ("... at depth 3 -> the token carries 1 (3 - 2, CAVEAT-MINT-5b)", [link(), link([d(3)]), link()], c(false, nil, 1)),
            ("... at depth 1 -> denied (the mint would stand two hops below it)", [link(), link([d(1)]), link()], c(true, nil, 0)),
            ("the least term over the chain: leaf 5, the link above it 2 -> 0", [link([d(5)]), link([d(2)])], c(false, nil, 0)),
            ("leaf no_delegation -> denied, depth 0", [link([nd])], c(true, nil, 0)),
            ("the ttl bound is the least max_delegation_ttl over the chain, and is not a depth", [link([t(60000)]), link([t(30000)])], c(false, 30000, nil)),
            ("a denial keeps the ttl (Am. 5): no_delegation with max_delegation_ttl 5000", [link([nd, t(5000)])], c(true, 5000, 0)),
            ("a caveat not understood on the leaf (an unknown key) -> denied", [link([("x_unknown", .bool(true))])], c(true, nil, 0)),
        ]
        for (name, chain, want) in rows {
            XCTAssertEqual(carry(chain), want, "N U " + name)
        }
    }

    // MARK: - R / G: through dispatch

    /// A root from the local peer to the client carrying `depth` (nil: no caveats).
    func root(_ grants: [CBORValue], depth: UInt64?) throws -> (BuiltEntity, [BuiltEntity]) {
        var f: [(String, CBORValue)] = [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(client.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 60_000)),
        ]
        if let depth { f.append(("delegation_caveats", .textMap([("max_delegation_depth", .uint(depth))]))) }
        let tok = try Model.make(type: "system/capability/token", fields: f)
        return (tok, [local.peerEntity, client.peerEntity, tok, try local.signatureEntity(target: tok.hash)])
    }

    struct Resp { let status: UInt64?; let code: String?; let carried: UInt64??; var capHash: [UInt8] = [] }  // nil: no token; .some(nil): absent

    func send(_ peer: Peer, op: String, uri: String, params: BuiltEntity, grants: [CBORValue], depth: UInt64?,
              targets: [String]? = nil) async throws -> Resp {
        let (cap, inc0) = try root(grants, depth: depth)
        let exec = try Wire.buildExecute(requestID: "m1n", uri: uri, operation: op, params: params,
                                         author: client.identityHash, capability: cap.hash, resourceTargets: targets,
                                         audience: await peer.localPeerID)
        var seen = Set<HashKey>()
        let inc = ([try client.signatureEntity(target: exec.hash), client.peerEntity] + inc0)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let r = try await peer.dispatchEstablished(env, connID: Int(client.seed[0]), as: client)
        let result = r.response.entity.data.mapValue("result")
        let th = result?.mapValue("data")?.bytesAt("token")
        let minted = th.flatMap { h in r.included.first(where: { $0.hash == h }) }
        let carried: UInt64?? = minted.map { $0.entity.data.mapValue("delegation_caveats")?.uintAt("max_delegation_depth") }
        return Resp(status: r.response.entity.data.uintAt("status"), code: result?.mapValue("data")?.textAt("code"),
                    carried: carried, capHash: cap.hash)
    }

    func testNRRequest() async throws {
        let peer = try await Peer(seed: localSeed)
        let held = [grant("system/capability", "request"), grant("system/tree", "get")]
        func ask(_ depth: UInt64?, _ asks: [CBORValue]) async throws -> Resp {
            try await send(peer, op: "request", uri: lp + "system/capability",
                           params: try Model.make(type: "system/capability/request", fields: [("grants", .array(asks))]),
                           grants: held, depth: depth)
        }
        let outside = grant("system/other", "get")   // not within the presented root
        // ORDER: step 2a precedes step 3.
        var r = try await ask(nil, [outside])
        XCTAssertEqual(r.status, 403); XCTAssertEqual(r.code, "scope_exceeds_authority",
            "N R ORDER antecedent: an ask outside the capability, an admitted chain -> 403 scope_exceeds_authority")
        r = try await ask(0, [outside])
        XCTAssertEqual(r.code, "capability_denied", "N R ORDER: the same ask, a denying chain -> 403 capability_denied (step 2a before step 3)")
        // from here no policy entry matches, so the caller's capability is the only scope bound
        await peer.store.unbind(path: lp + "system/capability/policy/default")
        r = try await ask(0, [grant("system/tree", "get")])
        XCTAssertEqual(r.status, 403); XCTAssertEqual(r.code, "capability_denied",
            "N R a presented root carrying max_delegation_depth 0: request [tree:get] -> 403 capability_denied")
        XCTAssertTrue(r.carried == nil, "N R ... no token")
        r = try await ask(0, [])
        XCTAssertEqual(r.status, 200, "N R ... the same chain, an EMPTY ask -> 200")
        XCTAssertEqual(r.carried, .some(.some(0)), "N R ... the token carries max_delegation_depth 0")
        r = try await ask(2, [grant("system/tree", "get")])
        XCTAssertEqual(r.status, 200, "N R a presented root at max_delegation_depth 2 -> 200")
        XCTAssertEqual(r.carried, .some(.some(1)), "N R ... the token carries 1")
        r = try await ask(nil, [grant("system/tree", "get")])
        XCTAssertEqual(r.status, 200, "N R CONTROL: a presented root with no caveats -> 200")
        XCTAssertEqual(r.carried, .some(.none), "N R CONTROL: ... the token carries no delegation_caveats")
    }

    func testNGRegister() async throws {
        let peer = try await Peer(seed: localSeed)
        let held = [grant("system/handler", "register"), grant("system/tree", "get")]
        func reg(_ pattern: String, _ scope: [CBORValue], _ depth: UInt64?) async throws -> Resp {
            try await send(peer, op: "register", uri: lp + "system/handler",
                           params: try Model.make(type: "system/handler/register-request", fields: [("requested_scope", .array(scope))]),
                           grants: held, depth: depth, targets: ["system/handler/" + pattern])
        }
        func installed(_ pattern: String) async -> Bool { await peer.store.getAt(path: lp + pattern) != nil }
        var r = try await reg("app/n/g1", [grant("system/tree", "get")], 0)
        XCTAssertEqual(r.status, 403); XCTAssertEqual(r.code, "capability_denied",
            "N G a denying chain (max_delegation_depth 0), requested_scope [tree:get] -> 403 capability_denied")
        let g1 = await installed("app/n/g1")
        XCTAssertFalse(g1, "N G ... nothing installed")
        r = try await reg("app/n/g2", [], 0)
        XCTAssertEqual(r.status, 200, "N G ... the same chain, an EMPTY requested_scope -> 200")
        r = try await reg("app/n/g3", [grant("system/tree", "get")], nil)
        XCTAssertEqual(r.status, 200, "N G CONTROL: an admitted chain (no caveats), requested_scope [tree:get] -> 200")
        let g3 = await installed("app/n/g3")
        XCTAssertTrue(g3, "N G CONTROL: ... installed")
    }

    func testNHOwnBehalfHops() async throws {
        let peer = try await Peer(seed: localSeed)
        let regAny: CBORValue = .textMap([("handlers", scope(["system/handler"])), ("operations", scope(["register"])),
                                          ("resources", scope([lp + "system/handler/app/*"]))])
        // the caller holds C (max_delegation_depth 2) and registers H1, minted under C
        let r = try await send(peer, op: "register", uri: lp + "system/handler",
                               params: try Model.make(type: "system/handler/register-request", fields: [("requested_scope", .array([regAny]))]),
                               grants: [grant("system/handler", "register")], depth: 2, targets: ["system/handler/app/n/h1"])
        XCTAssertEqual(r.status, 200, "N H antecedent: the caller registers H1 under C (depth 2)")
        func ownReg(_ handler: String, _ pattern: String, _ scope: [CBORValue]) async throws -> (UInt64?, String?) {
            let resp = try await peer.registerOnOwnBehalf(handler: handler, resource: "system/handler/" + pattern,
                                                          request: .textMap([("requested_scope", .array(scope))]))
            let result = resp.entity.data.mapValue("result")
            return (resp.entity.data.uintAt("status"), result?.mapValue("data")?.textAt("code"))
        }
        var o = try await ownReg("app/n/h1", "app/n/h2", [regAny])
        XCTAssertEqual(o.0, 200, "N H H1 on its own behalf registers H2 (chain [G1, C], C at depth 1)")
        o = try await ownReg("app/n/h2", "app/n/h3", [regAny])
        XCTAssertEqual(o.0, 403, "N H H2 on its own behalf, a non-empty grant: chain [G2, G1, C], C at depth 2 -> 403")
        XCTAssertEqual(o.1, "capability_denied", "N H ... capability_denied")
        o = try await ownReg("app/n/h2", "app/n/h4", [])
        XCTAssertEqual(o.0, 200, "N H CONTROL: an EMPTY grant scope -> 200")
    }

    /// V: a caller holding C registers H1 (G1, minted under C); H1 on its own behalf registers H2
    /// (G2, minted under G1); H2 registers H3 (G3, minted under G2). C is revoked. Read
    /// transitively, G2 and G3 are dead: their chains reach C. Read as the named token's §5.5
    /// chain alone, G2's chain is [G1], which is neither revoked nor expired, and H2 still runs on
    /// authority its caller has lost.
    func testNVProvenanceThroughOwnBehalfHops() async throws {
        let peer = try await Peer(seed: localSeed)
        let regAny: CBORValue = .textMap([("handlers", scope(["system/handler"])), ("operations", scope(["register"])),
                                          ("resources", scope([lp + "system/handler/app/*"]))])
        let r = try await send(peer, op: "register", uri: lp + "system/handler",
                               params: try Model.make(type: "system/handler/register-request", fields: [("requested_scope", .array([regAny]))]),
                               grants: [grant("system/handler", "register")], depth: nil, targets: ["system/handler/app/v/h1"])
        XCTAssertEqual(r.status, 200, "N V antecedent: the caller registers H1 under C")
        func ownReg(_ handler: String, _ pattern: String) async throws -> UInt64? {
            let resp = try await peer.registerOnOwnBehalf(handler: handler, resource: "system/handler/" + pattern,
                                                          request: .textMap([("requested_scope", .array([regAny]))]))
            return resp.entity.data.uintAt("status")
        }
        var s = try await ownReg("app/v/h1", "app/v/h2")
        XCTAssertEqual(s, 200, "N V antecedent: H1 on its own behalf registers H2")
        s = try await ownReg("app/v/h2", "app/v/h3")
        XCTAssertEqual(s, 200, "N V antecedent: H2 on its own behalf registers H3")
        let before = await peer.validateOwnGrant(pattern: "app/v/h3")
        XCTAssertNotNil(before, "N V CONTROL: before the revocation H3's grant is live")
        let marker = try Model.make(type: "system/capability/revocation",
                                    data: .textMap([("token", .bytes(r.capHash)), ("revoked_at", .uint(5))]))
        await peer.store.bind(path: peer.revocationMarkerPath(r.capHash), marker.entity)
        let h1 = await peer.validateOwnGrant(pattern: "app/v/h1")
        XCTAssertNil(h1, "N V C revoked: H1's grant (minted under C) -> refused")
        let h2 = await peer.validateOwnGrant(pattern: "app/v/h2")
        XCTAssertNil(h2, "N V C revoked: H2's grant (minted under G1, under C) -> refused")
        let h3 = await peer.validateOwnGrant(pattern: "app/v/h3")
        XCTAssertNil(h3, "N V C revoked: H3's grant (three hops below C) -> refused")
    }
}
