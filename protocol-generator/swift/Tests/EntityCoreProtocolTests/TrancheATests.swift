// TrancheATests.swift — Tranche A of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23: the 28 L2
// `check_path_permission` cells (`python3 tools/scope-cell-table.py | grep '^| \`L2'`),
// driven IN-PROCESS at this peer's check_path_permission (`Capability.checkPathPermission`
// in its §6.3 authority signature, Capability.swift). Not a spec rule and not a wire run:
// no oracle vector reaches any L2 cell at the pinned set, so this table is the only
// measurement of them, and it is reported as exactly that. Mirrors go's
// tranche_a_test.go cell for cell, operand for operand.
//
// SHAPE (recipe). One grant; the two dimensions not under test carry `["*"]` and admit
// the probe; the dimension under test carries the operand as its include (IN), or
// `include:["*"]` plus the operand as its exclude (GX). Each cell has a DENY arm and a
// POSITIVE CONTROL.
//
// EVERY EXPECTED ANSWER WAS DERIVED FROM THE TEXT BEFORE THE TABLE RAN — §6.3
// check_path_permission → §5.2 matches_scope / scope_value_matches → §5.4 canonicalize +
// matches_pattern (handlers, resources: path-scope) or the §5.2 id-scope grammar
// (operations: literal, bare `*`, trailing `/*` segment-prefix, NO §5.4 transforms). The
// frame is local_peer_id L; F is a second canonical peer-id.
//
// ONE-ARM CELLS — an arm that cannot exist is not invented and the cell counts as one:
//   *-IN-NEVER_MATCH   the include canonicalizes to NEVER_MATCH; matches_pattern is false
//                      on either operand, so it admits nothing — no positive arm.
//   *-GX-NEVER_MATCH   an unmatchable path-scope exclude excludes EVERYTHING (§5.2
//                      matches_scope, 0.8.2.21) — no positive arm.
//   OPE-IN-bareS       id-scope bare `*` matches any value — no deny arm.
//   OPE-GX-bareS       include `*` minus exclude `*` leaves nothing, and id-scope has
//                      nothing wider than `*` — no positive arm.
// HAN-GX-bareS / RES-GX-bareS are TWO arms, but the positive arm WIDENS the include to
// `/*/*`: under the recipe's `include:["*"]` both sides canonicalize to /L/* and no
// positive arm exists. Bare `*` is /L/* (local only, §5.4), so a foreign subject is
// admitted by `/*/*` and NOT carved out by the `*` exclude. The widening is on the arm.
//
// 28 cells, 50 arms (22 two-arm + 6 one-arm), asserted below.
//
// PLANTS (each must redden named rows):
//   A1 drop the exclude test on one dimension  → every GX deny on that dimension
//      (run per dimension: A1h handlers, A1o operations, A1r resources)
//   A2 canonicalize `operations` as a path     → OPE-IN-path-formstring (deny),
//                                                OPE-GX-path-formstring (positive)
//   A3 matches_pattern treats NEVER_MATCH as * → HAN-IN-NEVER_MATCH, RES-IN-NEVER_MATCH

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class TrancheATests: XCTestCase {

    struct Arm { let allow: Bool; let value: String; let widenIncl: [String]?; let why: String }
    struct Cell { let id: String; let dim: String; let gx: Bool; let operand: String; let oneArm: String; let arms: [Arm] }

    static let deny = false, allow = true

    func cells(_ L: String, _ F: String) -> [Cell] {
        func abs(_ p: String) -> String { "/" + L + "/" + p }
        func foreign(_ p: String) -> String { "/" + F + "/" + p }
        func a(_ allow: Bool, _ v: String, _ why: String, widen: [String]? = nil) -> Arm {
            Arm(allow: allow, value: v, widenIncl: widen, why: why)
        }
        func c(_ id: String, _ dim: String, gx: Bool = false, _ operand: String, one: String = "", _ arms: [Arm]) -> Cell {
            Cell(id: id, dim: dim, gx: gx, operand: operand, oneArm: one, arms: arms)
        }
        let D = Self.deny, A = Self.allow
        return [
            // ── handlers (path-scope; the value is handler_pattern, canonicalized to /L/…) ──
            c("L2-HAN-IN-concrete", "handlers", "system/tree", [
                a(D, "system/capability", "/L/system/capability != /L/system/tree"),
                a(A, "system/tree", "exact match after canonicalization")]),
            c("L2-HAN-IN-trailingS", "handlers", "system/*", [
                a(D, "app/notes", "/L/app/notes lacks prefix /L/system/"),
                a(A, "system/tree", "/L/system/tree has prefix /L/system/")]),
            c("L2-HAN-IN-Sinterior", "handlers", "/*/system/tree", [
                a(D, "system/capability", "rest system/capability != system/tree"),
                a(A, "system/tree", "peer segment stripped; rest system/tree == system/tree")]),
            c("L2-HAN-IN-bareS", "handlers", "*", [
                a(D, foreign("system/tree"), "bare * is /L/* (section 5.4), not universal; /F/... is outside it"),
                a(A, "system/tree", "/L/system/tree under /L/*")]),
            c("L2-HAN-IN-NEVER_MATCH", "handlers", "*/system/tree",
              one: "include canonicalizes to NEVER_MATCH and admits nothing", [
                a(D, "system/tree", "matches_pattern false on a NEVER_MATCH operand")]),
            c("L2-HAN-GX-concrete", "handlers", gx: true, "system/tree", [
                a(D, "system/tree", "excluded exactly"),
                a(A, "system/capability", "not the excluded handler")]),
            c("L2-HAN-GX-trailingS", "handlers", gx: true, "system/*", [
                a(D, "system/tree", "under the excluded subtree"),
                a(A, "app/notes", "outside /L/system/")]),
            c("L2-HAN-GX-Sinterior", "handlers", gx: true, "/*/system/tree", [
                a(D, "system/tree", "any peer's system/tree is excluded"),
                a(A, "system/capability", "rest != system/tree")]),
            c("L2-HAN-GX-bareS", "handlers", gx: true, "*", [
                a(D, "system/tree", "exclude /L/* covers every local handler"),
                a(A, foreign("system/tree"), "include WIDENED to /*/*: /F/... is admitted and /L/* does not exclude it",
                  widen: ["/*/*"])]),
            c("L2-HAN-GX-NEVER_MATCH", "handlers", gx: true, "*/system/tree",
              one: "an unmatchable exclude excludes everything", [
                a(D, "system/capability", "even a handler the exclude's spelling does not name")]),

            // ── operations (id-scope: literal; bare * and trailing /* only; no §5.4) ──
            c("L2-OPE-IN-literal", "operations", "get", [
                a(D, "put", "put != get"), a(A, "get", "get == get")]),
            c("L2-OPE-IN-trailingS", "operations", "compute/*", [
                a(D, "compute", "compute lacks the literal prefix compute/"),
                a(A, "compute/apply", "literal segment-prefix compute/")]),
            c("L2-OPE-IN-bareS", "operations", "*", one: "id-scope bare * matches every value; no deny arm exists", [
                a(A, "get", "bare * matches any value")]),
            c("L2-OPE-IN-path-formstring", "operations", "/*/get", [
                a(D, "get", "F40: /*/get is a literal; it does not match the identifier get"),
                a(A, "/*/get", "the literal string equals itself")]),
            c("L2-OPE-GX-literal", "operations", gx: true, "put", [
                a(D, "put", "excluded literally"), a(A, "get", "get != put")]),
            c("L2-OPE-GX-trailingS", "operations", gx: true, "compute/*", [
                a(D, "compute/apply", "under the excluded literal prefix"),
                a(A, "compute", "compute lacks the prefix compute/, so is not excluded")]),
            c("L2-OPE-GX-bareS", "operations", gx: true, "*",
              one: "include * minus exclude * is empty; nothing wider than * exists", [
                a(D, "get", "bare * excludes every value")]),
            c("L2-OPE-GX-path-formstring", "operations", gx: true, "/*/get", [
                a(D, "/*/get", "the literal excludes only itself"),
                a(A, "get", "F40: the literal /*/get does NOT exclude get (canonicalizing inverts this)")]),

            // ── resources (path-scope; the subject path is canonicalized) ──
            c("L2-RES-IN-concrete", "resources", "app/notes/a", [
                a(D, abs("app/notes/b"), "!= /L/app/notes/a"), a(A, abs("app/notes/a"), "exact match")]),
            c("L2-RES-IN-trailingS", "resources", "app/notes/*", [
                a(D, abs("app/other/a"), "lacks prefix /L/app/notes/"),
                a(A, abs("app/notes/a"), "has prefix /L/app/notes/")]),
            c("L2-RES-IN-Sinterior", "resources", "/*/app/notes/a", [
                a(D, abs("app/notes/b"), "rest app/notes/b != app/notes/a"),
                a(A, foreign("app/notes/a"), "any peer: rest app/notes/a matches")]),
            c("L2-RES-IN-bareS", "resources", "*", [
                a(D, foreign("app/notes/a"), "bare * is /L/* (section 5.4); /F/... is outside it"),
                a(A, abs("app/notes/a"), "under /L/*")]),
            c("L2-RES-IN-NEVER_MATCH", "resources", "*/app/notes/a",
              one: "include canonicalizes to NEVER_MATCH and admits nothing", [
                a(D, abs("app/notes/a"), "matches_pattern false on a NEVER_MATCH operand")]),
            c("L2-RES-GX-concrete", "resources", gx: true, "app/notes/a", [
                a(D, abs("app/notes/a"), "excluded exactly"), a(A, abs("app/notes/b"), "a sibling is not excluded")]),
            c("L2-RES-GX-trailingS", "resources", gx: true, "app/notes/*", [
                a(D, abs("app/notes/a"), "under the excluded subtree"),
                a(A, abs("app/other/a"), "outside /L/app/notes/")]),
            c("L2-RES-GX-Sinterior", "resources", gx: true, "/*/app/notes/a", [
                a(D, abs("app/notes/a"), "any peer's app/notes/a is excluded"),
                a(A, abs("app/notes/b"), "rest != app/notes/a")]),
            c("L2-RES-GX-bareS", "resources", gx: true, "*", [
                a(D, abs("app/notes/a"), "exclude /L/* covers every local path"),
                a(A, foreign("app/notes/a"), "include WIDENED to /*/*: /F/... is admitted and /L/* does not exclude it",
                  widen: ["/*/*"])]),
            c("L2-RES-GX-NEVER_MATCH", "resources", gx: true, "*/app/notes/a",
              one: "an unmatchable exclude excludes everything", [
                a(D, abs("app/other/a"), "even a path the exclude's spelling does not name")]),
        ]
    }

    /// A one-grant capability: `["*"]` on the two dimensions not under test, incl/excl on
    /// `dim`. No `peers` — check_path_permission does not read it (§6.3).
    func token(_ dim: String, _ incl: [String], _ excl: [String]?) throws -> Entity {
        func sc(_ d: String) -> CBORValue {
            guard d == dim else { return .textMap([("include", .array([.text("*")]))]) }
            var f: [(String, CBORValue)] = [("include", .array(incl.map { .text($0) }))]
            if let excl { f.append(("exclude", .array(excl.map { .text($0) }))) }
            return .textMap(f)
        }
        return try Model.make(type: "system/capability/token", fields: [
            ("grants", .array([.textMap([("handlers", sc("handlers")), ("resources", sc("resources")),
                                         ("operations", sc("operations"))])])),
        ]).entity
    }

    func testTrancheAL2CheckPathPermission() throws {
        let L = try Identity(seed: Array(repeating: 0xA0, count: 32)).peerID
        let F = try Identity(seed: Array(repeating: 0xA1, count: 32)).peerID
        let table = cells(L, F)

        // The table IS the 28 cells — no more, no fewer, no duplicate — and 50 arms.
        XCTAssertEqual(Set(table.map(\.id)).count, table.count, "duplicate cell id")
        XCTAssertEqual(table.count, 28, "want the 28 L2 cells")
        for c in table { XCTAssertEqual(c.oneArm.isEmpty, c.arms.count == 2, "\(c.id): one-arm reason and arm count disagree") }
        XCTAssertEqual(table.reduce(0) { $0 + $1.arms.count }, 50, "want 50 arms (22 two-arm + 6 one-arm)")

        for c in table {
            for a in c.arms {
                var incl = [c.operand]
                var excl: [String]? = nil
                if c.gx { incl = ["*"]; excl = [c.operand] }
                if let w = a.widenIncl { incl = w }
                var handler = "system/tree", op = "get", path = "/" + L + "/app/notes/a"
                switch c.dim {
                case "handlers": handler = a.value
                case "operations": op = a.value
                default: path = a.value
                }
                let got = Capability.checkPathPermission(
                    operation: op, path: path, handlerPattern: handler,
                    authority: try token(c.dim, incl, excl), localPeerID: L)
                XCTAssertEqual(got, a.allow,
                               "\(c.id) [\(a.allow ? "positive" : "deny")] operand \(c.operand) value \(a.value): \(a.why)")
            }
        }
    }
}
