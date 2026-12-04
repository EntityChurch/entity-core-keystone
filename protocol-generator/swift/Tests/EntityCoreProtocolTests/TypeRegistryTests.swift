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
    /// `system/capability/revocation` carries proposal rev 12 S-7's optional `expires_at`
    /// (rev-12 M1 round, 2026-10-11); the corpus carries the landed 0.8.3.25 shape. The row
    /// asserts the digest still DIFFERS, so the day the corpus is re-harvested with it this
    /// test goes red and the entry must be removed. (`system/capability/multi-granter` left
    /// this set in the same round: rev 6's `audience` is withdrawn and the type is the
    /// landed shape again, byte-identical to the corpus.)
    static let aheadOfCorpus: Set<String> = ["system/capability/revocation"]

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

    /// Rev 12 S-7 (X2): the revocation marker is `{token, revoked_at, reason?, expires_at?}`
    /// — no `revoked_by`. The digest pinned here is THIS PEER'S RENDER of the rev-12 shape,
    /// not a shared corpus vector (the corpus still carries the landed shape).
    func testRevocationIsTheRev12Shape() throws {
        guard let def = TypeRegistry.allTypes.first(where: { $0.name == "system/capability/revocation" }) else {
            return XCTFail("system/capability/revocation is not in the core floor")
        }
        XCTAssertEqual(def.fields.map { $0.0 }, ["token", "revoked_at", "reason", "expires_at"])
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        XCTAssertEqual(digests["system/capability/revocation"], Self.revocationRev12Render)
    }

    /// This peer's render of rev 12's `system/capability/revocation` (NOT a corpus vector).
    static let revocationRev12Render = "7eabc4850332617303e3bf0bd2bc53d2b0d58474502d40465c571b14d357cf5b"
}
