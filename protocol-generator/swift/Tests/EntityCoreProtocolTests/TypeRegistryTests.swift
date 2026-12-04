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
    ///
    /// The three connect types are core 0.8.3.26's (ENTITY-NATIVE-TYPE-SYSTEM 4.7 §9.2–§9.3,
    /// Appendix B): `hello` and `authenticate` without the retired `nonce` (and `hello` without
    /// `compression` / `encryption`, with `skew_ms`; `authenticate` with its declarations and
    /// `grant`), and `session-proof`, which the corpus does not carry at all. Their digests are
    /// THIS PEER'S OWN RENDER of 4.7 (`connectRenders` below), diffed against the oracle's at the
    /// re-pin.
    static let aheadOfCorpus: Set<String> = [
        "system/capability/policy-entry", "system/capability/token",
        "system/protocol/connect/hello", "system/protocol/connect/authenticate",
        "system/protocol/connect/session-proof",
    ]

    /// This peer's render of the three 0.8.3.26 connect types (NOT corpus vectors).
    static let connectRenders: [String: String] = [
        "system/protocol/connect/authenticate": "c3b51a031e0221a47f27c2152021b67f89a86f8a44cd8f030d413e9f35094371",
        "system/protocol/connect/hello": "71cc75da358929728f72d1dd1b36e5e330e63075e23e853bf15034efcb7979f3",
        "system/protocol/connect/session-proof": "251c1e50ccbda894ac3b04cea09390c6f1feff90c0383bf41dc4e3b214594335",
    ]

    func testCoreTypeFloorRendersByteIdentical() throws {
        let want = try loadWant()
        XCTAssertEqual(TypeRegistry.coreTypeCount, 54, "core floor must be exactly 54 types (§9.5, 0.8.3.26)")

        var matched = 0
        var mismatches: [String] = []
        for (name, digest) in try TypeRegistry.renderedDigests() {
            let got = Hex.encode(digest)
            guard let expect = want[name] else {
                if !Self.aheadOfCorpus.contains(name) { mismatches.append("MISSING from vectors: \(name)") }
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
            XCTFail("type-registry byte-diff: \(matched)/\(54 - Self.aheadOfCorpus.count) identical\n" + mismatches.joined(separator: "\n"))
        }
        XCTAssertEqual(matched, 54 - Self.aheadOfCorpus.count)
    }

    /// The 0.8.3.26 connect types (S6): the field sets 4.7 declares — the nonce gone from both
    /// declarations, `session-proof` added — and this peer's render of each pinned.
    func testConnectTypesAreThe0_8_3_26Shapes() throws {
        func fields(_ n: String) -> Set<String>? {
            TypeRegistry.allTypes.first(where: { $0.name == n }).map { Set($0.fields.map { $0.0 }) }
        }
        XCTAssertEqual(fields("system/protocol/connect/hello"),
                       ["peer_id", "protocols", "timestamp", "hash_formats", "key_types", "skew_ms"])
        XCTAssertEqual(fields("system/protocol/connect/authenticate"),
                       ["peer_id", "public_key", "key_type", "protocols", "timestamp", "hash_formats", "key_types", "grant"])
        XCTAssertEqual(fields("system/protocol/connect/session-proof"), ["role", "peer_id", "channel", "declarations", "binding"])
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        for (n, d) in Self.connectRenders {
            XCTAssertEqual(digests[n], d, "\(n): this peer's render moved")
        }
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
        XCTAssertEqual(Set(def.fields.map { $0.0 }), ["peer_pattern", "grants", "notes", "ttl_ms", "expires_at", "minted_under"])
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        XCTAssertEqual(digests["system/capability/policy-entry"], Self.policyEntryRev14Render)
    }

    /// This peer's render of revision 14's `system/capability/policy-entry` (NOT a corpus vector).
    static let policyEntryRev14Render = "37895a0df581ee2058eb3e5343376e1cb3894c1d397891c4f95a90290e97516c"  // B C-10: `parent` → `minted_under`

    /// B C-10: `system/capability/token` gains `minted_under` (`system/hash`, optional), S-15
    /// rule 3's link, beside §5.5's `parent`. AHEAD of the corpus; this peer's render is pinned.
    func testTokenIsTheC10Shape() throws {
        guard let def = TypeRegistry.allTypes.first(where: { $0.name == "system/capability/token" }) else {
            return XCTFail("system/capability/token is not in the core floor")
        }
        XCTAssertTrue(def.fields.contains { $0.0 == "minted_under" } && def.fields.contains { $0.0 == "parent" })
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        XCTAssertEqual(digests["system/capability/token"], Self.tokenC10Render)
    }
    static let tokenC10Render = "f0f4b7e7d42f80d065d7a1ee568c347717fda592f30864a641605cef24495326"
}
