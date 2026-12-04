// TypeRegistryTests.swift — A-SW-009 byte-diff gate.
//
// Every §9.5 core type's content_hash must be byte-identical to the Go-rendered
// `type-registry-vectors.cbor` set (the S8 drift target). This is the offline
// gate that de-risks the live `type_system` conformance category: the codec is
// byte-green at S2, so the only remaining risk is the field-shape DATA, which the
// per-type digest diff catches exactly. Mirrors Zig A-ZIG-008 / TS type-registry.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class TypeRegistryTests: XCTestCase {

    static let vectorPath: String = {
        let here = URL(fileURLWithPath: #filePath)
        let swiftDir = here
            .deletingLastPathComponent()  // EntityCoreProtocolTests
            .deletingLastPathComponent()  // Tests
            .deletingLastPathComponent()  // swift
        return swiftDir
            .deletingLastPathComponent()  // protocol-generator
            .appendingPathComponent("shared/test-vectors/type-registry/type-registry-vectors.cbor")
            .path
    }()

    /// name -> 64-char digest hex (after the "ecf-sha256:" prefix).
    func loadWant() throws -> [String: String] {
        let data = try Data(contentsOf: URL(fileURLWithPath: Self.vectorPath))
        let decoded = try CBOR.decode([UInt8](data))
        guard case let .array(vectors) = decoded else {
            XCTFail("vector file is not a CBOR array"); return [:]
        }
        var want: [String: String] = [:]
        let prefix = "ecf-sha256:"
        for v in vectors {
            guard let name = v.textAt("name"), let ch = v.textAt("content_hash"),
                  ch.hasPrefix(prefix) else { continue }
            want[name] = String(ch.dropFirst(prefix.count))
        }
        return want
    }

    /// DECLARED DIVERGENCES from the harvested drift target, each AHEAD of it on purpose.
    /// `system/capability/policy-entry` carries proposal rev 14 S-15's optional `expires_at`
    /// and `parent` (rev-14 M1 round, 2026-10-12); the corpus carries the landed 0.8.3.25
    /// shape. The row asserts the digest still DIFFERS, so the day the corpus is re-harvested
    /// with it this test goes red and the entry must be removed. (`system/capability/revocation`
    /// left this set in the same round: rev 13 withdraws rev 12's marker `expires_at`, and the
    /// type is the landed shape again, byte-identical to the corpus.)
    static let aheadOfCorpus: Set<String> = ["system/capability/policy-entry"]

    func testCoreTypeFloorRendersByteIdentical() throws {
        let want = try loadWant()
        XCTAssertEqual(TypeRegistry.coreTypeCount, 53, "core floor must be exactly 53 types")

        var matched = 0
        var mismatches: [String] = []
        for (name, digest) in try TypeRegistry.renderedDigests() {
            let got = Hex.encode(digest)
            guard let expect = want[name] else {
                mismatches.append("MISSING from vectors: \(name)")
                continue
            }
            if Self.aheadOfCorpus.contains(name) {
                if got == expect { mismatches.append("STALE DIVERGENCE \(name): now matches the corpus — remove it from aheadOfCorpus") }
                continue
            }
            if got == expect { matched += 1 }
            else { mismatches.append("MISMATCH \(name)\n    want \(expect)\n    got  \(got)") }
        }
        if !mismatches.isEmpty {
            XCTFail("type-registry byte-diff: \(matched)/\(53 - Self.aheadOfCorpus.count) identical\n" + mismatches.joined(separator: "\n"))
        }
        XCTAssertEqual(matched, 53 - Self.aheadOfCorpus.count)
    }

    /// Rev 12 (X3): the multi-granter is the LANDED shape again — `{signers, threshold}`,
    /// no `audience` — and its digest is the landed 0.8.3.25 one, which is also the corpus's.
    func testMultiGranterIsTheLandedShape() throws {
        guard let def = TypeRegistry.allTypes.first(where: { $0.name == "system/capability/multi-granter" }) else {
            return XCTFail("system/capability/multi-granter is not in the core floor")
        }
        XCTAssertEqual(def.fields.map { $0.0 }, ["signers", "threshold"])
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        XCTAssertEqual(digests["system/capability/multi-granter"],
                       "3b9cd006790e7ed5d8188c4382855e7e02712c7354afcc7da84f1a90c8304079")
    }

    /// Rev 13 §0.4 (rev-14 M1 round, X1): the revocation marker is the LANDED
    /// `{token, reason?, revoked_at}` and its digest is the corpus vector again.
    /// BEFORE (rev-12 tree): rev 12's optional `expires_at`, digest `7eabc485…`.
    func testRevocationIsTheLandedShape() throws {
        guard let def = TypeRegistry.allTypes.first(where: { $0.name == "system/capability/revocation" }) else {
            return XCTFail("system/capability/revocation is not in the core floor")
        }
        XCTAssertEqual(Set(def.fields.map { $0.0 }), ["token", "revoked_at", "reason"])
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        XCTAssertEqual(digests["system/capability/revocation"],
                       "959ece5551c92f303fda84e8cf9025030eb0f9229e5f107e9d350fa898945584")
        XCTAssertEqual(digests["system/capability/revocation"], try loadWant()["system/capability/revocation"],
                       "and it is the corpus vector")
    }

    /// Rev 14 S-15 (B3): `system/capability/policy-entry` gains `expires_at` (timestamp,
    /// optional) and `parent` (`system/hash`, optional). The digest pinned here is THIS PEER'S
    /// RENDER of revision 14's shape, NOT a corpus vector (the corpus carries the landed shape).
    func testPolicyEntryIsTheRev14Shape() throws {
        guard let def = TypeRegistry.allTypes.first(where: { $0.name == "system/capability/policy-entry" }) else {
            return XCTFail("system/capability/policy-entry is not in the core floor")
        }
        XCTAssertEqual(Set(def.fields.map { $0.0 }), ["peer_pattern", "grants", "notes", "ttl_ms", "expires_at", "parent"])
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        XCTAssertEqual(digests["system/capability/policy-entry"], Self.policyEntryRev14Render)
    }

    /// This peer's render of revision 14's `system/capability/policy-entry` (NOT a corpus vector).
    static let policyEntryRev14Render = "fd7e1f50136b82b22b6e56365ccd23564d5109ce27b77ff6dcf1282db1300482"
}
