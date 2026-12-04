// MintReadabilityTests.swift — Q-2 (and the Q-1 re-confirmation) of
// SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md (post-0.8.3.23 proposal P-1/P-2,
// draft rev 1).
//
// P-2: `configure`, `request` and `delegate` refuse a requested grant any of whose
// dimensions is unreadable (`scope_readable`), or whose `constraints`/`allowances` is
// present, not null and not a map: 400 invalid_request, BEFORE the subset bound, so 403
// scope_exceeds_authority is only real excess. A `peers` element that decodes but is not
// canonical stays 400 unsupported_key_type. `delegate` is 501 on this peer (v1
// self-attenuation only), so there is no delegate mint to refuse — pinned by a 501 row.
//
// Every mint row is driven OVER THE WIRE: a real Server whose seed policy grants the
// caller `request` + `configure` on `system/capability`, a handshaken PeerClient.
//
// P-1 (built in the 0.8.3.23 sweep) re-confirmed: a present null `constraints` /
// `allowances` is ABSENT in grant_subset (ConstraintAllowanceTests' null antecedents); an
// ABSENT dimension takes its default; a PRESENT non-map dimension is unreadable and does
// not take the default (AttenuationTests' `scope 7` rows). Rows added here for the two
// `scope_readable` clauses this peer read differently until this sweep: `exclude: null`
// is readable (it read as unreadable), and a map with no `include` is unreadable (it read
// as an empty include).
//
// PLANTS (each must redden named rows):
//   M1 readability after the subset bound      → the ill-typed `request` rows go 403
//   M2 readability skipped for `operations`    → its rows go 403 (request) / 200 (configure)
//   M3 null treated as ill-typed               → the `constraints: null` rows go 400

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class MintReadabilityTests: XCTestCase {

    let seed = Array(repeating: UInt8(0xB2), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xB2), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xB3), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xB4), count: 32))

    /// The caller's authority: `request`, `configure`, `delegate` on system/capability, every
    /// resource, every peer.
    var policy: SeedPolicy {
        .of([SeedEntry(grantee: "default", grants: [
            SeedGrant(handlers: ["system/capability"], resources: ["*", "/*/*"],
                      operations: ["request", "configure", "delegate"], peers: ["*"]),
        ])])
    }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    /// A well-typed grant inside the caller's authority, `dim` replaced (or added) by `v`.
    func grant(_ dim: String? = nil, _ v: CBORValue? = nil) -> CBORValue {
        var fields: [(String, CBORValue)] = [
            ("handlers", scope(["system/capability"])),
            ("operations", scope(["request"])),
            ("resources", scope(["*"])),
            ("peers", scope(["*"])),
        ]
        if let dim {
            if let i = fields.firstIndex(where: { $0.0 == dim }) { fields[i].1 = v! } else { fields.append((dim, v!)) }
        }
        return .textMap(fields)
    }

    var sha256FormPeer: String {
        // The SHA-256 spelling of an Ed25519 key: decodes, not canonical.
        PeerID(keyType: 0x01, hashType: 0x01, digest: [UInt8](repeating: 0x33, count: 32)).format()
    }

    /// (row, requested grant, expected status, expected code (nil = 200))
    var rows: [(String, CBORValue, UInt64, String?)] {
        let star = CBORValue.array([.text("*")])
        return [
            ("non-map operations", grant("operations", .uint(7)), 400, "invalid_request"),
            ("operations.exclude \"delete\"", grant("operations", .textMap([("include", star), ("exclude", .text("delete"))])), 400, "invalid_request"),
            ("operations.include [7]", grant("operations", .textMap([("include", .array([.uint(7)]))])), 400, "invalid_request"),
            ("non-map handlers", grant("handlers", .text("system/capability")), 400, "invalid_request"),
            ("non-map resources", grant("resources", .array([.text("*")])), 400, "invalid_request"),
            ("non-map peers", grant("peers", .text("*")), 400, "invalid_request"),
            ("peers.include [\"foo/*\"]", grant("peers", scope(["foo/*"])), 400, "invalid_request"),
            ("non-map constraints", grant("constraints", .text("x")), 400, "invalid_request"),
            ("non-map allowances", grant("allowances", .uint(1)), 400, "invalid_request"),
            ("grant not a map", .uint(7), 400, "invalid_request"),
            ("present null dimension (operations: null)", grant("operations", .null), 400, "invalid_request"),
            ("scope with no include", grant("operations", .textMap([("exclude", .array([.text("delete")]))])), 400, "invalid_request"),
            ("constraints: null (null is absent)", grant("constraints", .null), 200, nil),
            ("allowances: null (null is absent)", grant("allowances", .null), 200, nil),
            ("operations.exclude null (readable)", grant("operations", .textMap([("include", .array([.text("request")])), ("exclude", .null)])), 200, nil),
            ("well-typed (control)", grant(), 200, nil),
            ("SHA-256-form peers", grant("peers", scope([sha256FormPeer])), 400, "unsupported_key_type"),
        ]
    }

    func withClient(_ body: (PeerClient) async throws -> Void) async throws {
        let responder = try await Peer(seed: seed, seedPolicy: policy)
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: me) }
        try await body(client)
        await client.close()
        await server.stop()
    }

    func mint(_ client: PeerClient, _ op: String, _ grants: [CBORValue]) async throws -> (UInt64?, String?) {
        let params: BuiltEntity
        switch op {
        case "configure":
            // A hex identity-hash pattern for an unrelated identity: never the caller's own
            // entry, never `default`.
            params = try Model.make(type: "system/capability/policy-entry", fields: [
                ("peer_pattern", .text(Hex.encode(other.identityHash))), ("grants", .array(grants))])
        case "request":
            params = try Model.make(type: "system/capability/request", fields: [("grants", .array(grants))])
        default:
            params = try Model.make(type: "system/capability/delegate-request", fields: [("grants", .array(grants))])
        }
        let r = try await bounded(10, "\(op)") {
            try await client.execute(uri: "system/capability", operation: op, params: params)
        }
        return (r.root.data.uintAt("status"), r.root.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    // PLANTS M1, M2, M3 — configure and request, every row.
    func testQ2MintRefusesUnreadableGrantsBeforeTheBound() async throws {
        var failures: [String] = []
        try await withClient { client in
            for op in ["configure", "request"] {
                for (what, g, st, code) in rows {
                    let r = try await mint(client, op, [g])
                    print("Q2-ROW | \(op) | \(what) | \(r.0 ?? 0) \(r.1 ?? "")")
                    if r.0 != st || (code != nil && r.1 != code) {
                        failures.append("\(op) \(what): \(r.0 ?? 0) \(r.1 ?? "") — want \(st) \(code ?? "")")
                    }
                }
                // An unreadable grant AFTER a readable one is still refused (every grant read).
                let r = try await mint(client, op, [grant(), grant("operations", .uint(7))])
                if r.0 != 400 || r.1 != "invalid_request" { failures.append("\(op) second grant unreadable: \(r.0 ?? 0) \(r.1 ?? "")") }
            }
        }
        XCTAssertTrue(failures.isEmpty, "mint rows answered wrong:\n" + failures.joined(separator: "\n"))
    }

    // Control: the subset bound still runs — a WELL-TYPED grant exceeding the caller is 403
    // at `request`. (`configure` runs no subset bound on this peer; unchanged.) And an
    // ill-typed grant that ALSO exceeds is 400: readability is asked first. PLANT M1.
    func testQ2SubsetBoundStillRunsAndReadabilityComesFirst() async throws {
        try await withClient { client in
            let exceed = grant("operations", scope(["delete"]))
            let r = try await mint(client, "request", [exceed])
            XCTAssertEqual(r.0, 403, "well-typed excess")
            XCTAssertEqual(r.1, "scope_exceeds_authority", "well-typed excess")
            let both = grant("handlers", .textMap([("include", .array([.text("system/tree")])), ("exclude", .text("x"))]))
            let b = try await mint(client, "request", [both])
            XCTAssertEqual(b.0, 400, "ill-typed AND exceeding")
            XCTAssertEqual(b.1, "invalid_request", "ill-typed AND exceeding")
        }
    }

    // `delegate` is 501 here — there is no delegate mint to refuse.
    func testQ2DelegateIsNotImplementedHere() async throws {
        try await withClient { client in
            let r = try await mint(client, "delegate", [grant("operations", .uint(7))])
            XCTAssertEqual(r.0, 501)
            XCTAssertEqual(r.1, "unsupported_operation")
        }
    }

    // P-1 rows at dispatch and at scope_subset for the two `scope_readable` clauses read
    // differently until this sweep.
    func testQ1ScopeReadableClauses() {
        let nullExclude = Capability.Scope.from(.textMap([("include", .array([.text("*")])), ("exclude", .null)]))
        XCTAssertTrue(nullExclude.wellFormed, "exclude: null is readable")
        XCTAssertEqual(nullExclude.exclude, [])
        let noInclude = Capability.Scope.from(.textMap([("exclude", .array([.text("delete")]))]))
        XCTAssertFalse(noInclude.wellFormed, "a scope with no include is unreadable")
        // RE-POINTED by Q-R R2 (2026-10-03): `Scope.from(nil)` is the absent REQUIRED
        // dimension, which is unreadable; this row used to assert it readable ("its
        // default"), which is true of `peers` only — and `peers` never reaches it.
        XCTAssertFalse(Capability.Scope.from(nil).wellFormed, "an ABSENT required dimension is unreadable")
        XCTAssertFalse(Capability.Scope.from(.null).wellFormed, "a PRESENT null dimension is not a map")
        func allow(_ ops: CBORValue) -> Bool {
            let g: CBORValue = .textMap([
                ("handlers", scope(["*"])), ("operations", ops), ("resources", scope(["*"])), ("peers", scope(["*"])),
            ])
            return Capability.checkPermission(operation: "get", handlerPattern: "system/tree", targetPeer: local.peerID,
                                              resourceTarget: nil, grants: [Capability.GrantEntry.from(g)],
                                              localPeerID: local.peerID, granterFrame: local.peerID)
        }
        XCTAssertTrue(allow(.textMap([("include", .array([.text("*")])), ("exclude", .null)])), "dispatch: exclude null admits")
        XCTAssertFalse(allow(.textMap([("exclude", .array([.text("delete")]))])), "dispatch: no include admits nothing")
        // scope_subset: an unreadable side fails; exclude null on the parent imposes nothing.
        let parentNull = Capability.Scope.from(.textMap([("include", .array([.text("*")])), ("exclude", .null)]))
        XCTAssertTrue(Capability.scopeSubset(Capability.Scope(include: ["get"]), parentNull,
                                             childFrame: local.peerID, parentFrame: local.peerID, kind: .id))
        XCTAssertFalse(Capability.scopeSubset(noInclude, Capability.Scope(include: ["*"]),
                                              childFrame: local.peerID, parentFrame: local.peerID, kind: .id))
    }
}
