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
    ///
    /// `system/signature` drops `algorithm` (post-0.8.3.30 C DRAFT 5 item 7a, 2026-10-25): three
    /// fields, `signature`, `signer`, `target`. The corpus carries the four-field shape.
    ///
    /// `system/protocol/execute` and `system/protocol/execute/response` carry the carried-request
    /// proposal's fields (post-0.8.3.26 proposal A, DRAFT 7 — K-29-1): EXECUTE's optional
    /// `expires_at` and `once`, EXECUTE_RESPONSE's optional `request`. Pinned in `carriedRenders`.
    ///
    /// arch -27-a §3.2's ruled core rows (2026-11-27), each pinned in `coreBlockRenders` at the
    /// oracle's render of the spec's block: `system/peer` without `peer_id` (NATIVE §10.1),
    /// `system/delivery-spec` with `operation` optional (core §3.11, NATIVE §10.7), and
    /// `system/protocol/error` as core §3.3's `{code, message?}`. The corpus carries the old shapes.
    static let aheadOfCorpus: Set<String> = [
        "system/capability/policy-entry", "system/capability/token",
        "system/protocol/connect/hello", "system/protocol/connect/authenticate",
        "system/protocol/connect/session-proof",
        "system/protocol/execute", "system/protocol/execute/response",
        "system/signature",
        "system/peer", "system/delivery-spec", "system/protocol/error",
        "system/handler", "system/handler/manifest",
        "system/bounds", "system/deletion-marker",
    ]

    /// arch -27-a §3.2 (2026-11-27): the three core blocks this peer used to publish wrong, each
    /// equal to the oracle's render of the spec's block (go 14ac2151's type_system_*_match
    /// "local" hash, and go's own type_registry_test.go).
    static let coreBlockRenders: [String: String] = [
        // no `peer_id` (NATIVE §10.1 [MUST]); with it, 47772b56…f322 (the corpus vector).
        "system/peer": "fea300f94cf967a54bbabec15a7c3484c2de197f4df7944acb1494c729a4c553",
        // `operation` optional (core §3.11, NATIVE §10.7); required, dd3caa62…a70c (corpus).
        "system/delivery-spec": "dd6866ff29054b5cb22e4f39e705f6a60d0a4002cc0c379373659b2a99714e1e",
        // core §3.3's `{code, message?}`; with EXTENSION-CONTINUATION's `rejected_marker` it was
        // 5b20c13a…9e5e (corpus).
        "system/protocol/error": "9d4fd215bfd959da470a072326125e9ce90211a39ecaf4c0adfdf63349c1d5a7",
        // -E E2a (2026-12-07, §3.7's blocks are the home): + `constraint_keys` on system/handler,
        // and the manifest as its block states it (no `extends`, `pattern` optional,
        // + `constraint_keys`); each equal to the oracle's render of the spec's block at go
        // 92d8350d and to the pilot's (go 7f51b4f3). Was dd2302c2…9935 (the corpus) and f52dfc24…7fd1.
        // core 0.8.4.13 -J (2026-12-09): + `expression` (system/hash, optional) — the type floor
        // rendered from the 0.8.4.13 text (output/scratch/type-floor-0.8.4.13). Was ff85b74c…1719.
        "system/handler": "580b25a301788f341c39355fe73bc437b75f6969aca52271f622cbc4e12c7c25",
        "system/handler/manifest": "c4b837b77021974766bf7b96b554a553919816ecc431b71914927df577e971e9",
        // K-08r-1 (0.8.4.11, 2026-12-08): + `chain_depth` (primitive/uint, optional) between
        // `cascade_depth` and `visited`, as the block writes it; the oracle's render of the spec's
        // block at go f87c55c8 (type_system_bounds_match `local:`). Without it, cd0b0a87…422d.
        "system/bounds": "af53b40263acc7eb6ec66237cc7bfc3a82da24ba18e11443e1a43fba836af05e",
        // F354 / -C Am. 5 row 57 (2026-12-09): `"fields": {}` as NTS §4.9 writes it, equal to the
        // type floor rendered from the text (type-registry-core-vectors). The harvest corpus omits
        // `fields` (2a887a7e…), which arch ruled wrong.
        "system/deletion-marker": "e165826008b460b1dc812e3a592621df068490aa8edf4a4cfb104e721c7e342f",
    ]

    func testCoreBlocksAreTheSpecBlocks() throws {
        func fields(_ n: String) -> [String: Bool]? {
            TypeRegistry.allTypes.first(where: { $0.name == n }).map {
                Dictionary(uniqueKeysWithValues: $0.fields.map { ($0.0, $0.1.optional) }) }
        }
        XCTAssertNil(try XCTUnwrap(fields("system/peer"))["peer_id"], "NATIVE §10.1: peer_id is NOT a field")
        XCTAssertEqual(try XCTUnwrap(fields("system/delivery-spec"))["operation"], true)
        XCTAssertEqual(Set(try XCTUnwrap(fields("system/protocol/error")).keys), ["code", "message"])
        XCTAssertEqual(try XCTUnwrap(fields("system/protocol/execute/response"))["budget_consumed"], true)
        XCTAssertEqual(try XCTUnwrap(fields("system/bounds"))["chain_depth"], true)
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        for (n, d) in Self.coreBlockRenders {
            XCTAssertEqual(digests[n], d, "\(n): not the oracle's render of the spec's block")
        }
    }

    /// This peer's render of the two carried-request types (NOT corpus vectors). K-29-1 AL-7:
    /// EXECUTE's digest is the CANDIDATE ORACLE'S render (go 8dab8b9, the census's
    /// type_system_protocol_execute_match `local:` digest) — `audience` declared,
    /// `system/peer-id`, optional. BEFORE: 19c7f122… (no `audience`), which the census
    /// reported as WARN.
    ///
    /// EXTENSION-DURABILITY RETIRED (architecture, 2026-11-17: deprecated and archived): neither
    /// type declares its field any more — EXECUTE drops `durability_request`, EXECUTE_RESPONSE
    /// drops `durability` — so a received `durability_request` is an undeclared member and is
    /// ignored (MUST-ignore). Both digests below are the candidate oracle's renders (its
    /// type_system_protocol_execute{,_response}_match `local:` digests, which WARNed on the extra
    /// field). BEFORE: 43e08459… and 10774ace….
    ///
    /// 0.8.3.40 (`once` leaves the core): EXECUTE loses `once`; the digest is the oracle's own
    /// render at go 934d066e (type_system_protocol_execute_match). BEFORE: 0168a521….
    static let carriedRenders: [String: String] = [
        "system/protocol/execute": "002dedb60f351934055a460a9983f262ab6e53036bd45196b683d4a77775f7a3",
        // arch -27-a §3.2 (2026-11-27): + `budget_consumed` (primitive/uint, optional, core §3.3),
        // the oracle's render of the spec's block; without it, 5dc73695…15c2.
        "system/protocol/execute/response": "defe1d0dc4513a61c6d23e8a42bdcfb73cadda556a4613d10adac1f864fd7a3c",
    ]

    /// K-29-1: the EXECUTE and EXECUTE_RESPONSE field sets DRAFT 7 declares, and the render pinned.
    func testCarriedRequestTypesAreTheDraft7Shapes() throws {
        func fields(_ n: String) -> [String: Bool]? {
            TypeRegistry.allTypes.first(where: { $0.name == n }).map {
                Dictionary(uniqueKeysWithValues: $0.fields.map { ($0.0, $0.1.optional) }) }
        }
        let x = try XCTUnwrap(fields("system/protocol/execute"))
        XCTAssertEqual(x["expires_at"], true)
        XCTAssertNil(x["once"], "0.8.3.40: `once` is not an EXECUTE member")
        XCTAssertEqual(x["audience"], true, "K-29-1 AL-7: audience declared, optional")
        XCTAssertEqual(try XCTUnwrap(fields("system/protocol/execute/response"))["request"], true)
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        for (n, d) in Self.carriedRenders {
            XCTAssertEqual(digests[n], d, "\(n): this peer's render moved")
        }
    }

    /// This peer's render of the three 0.8.3.26 connect types (NOT corpus vectors). K-29-1
    /// AL-7: `hello` and `authenticate` declare `once_max_ms` (primitive/uint, optional;
    /// carried-request §4.2b item 7), and both digests are the candidate oracle's render
    /// (go 8dab8b9). BEFORE: c3b51a03… / 71cc75da…, each a census WARN. K-30 reconciliation
    /// (R-1): session-proof's `channel` and `declarations` REQUIRED, as §3.8 declares and go's
    /// type_registry_test.go pins (was 251c1e50…4335, both optional).
    /// 0.8.3.40 (`once` leaves the core): `hello` and `authenticate` lose `once_max_ms`, and both
    /// digests return to their pre-AL-7 values, each the oracle's own render at go 934d066e.
    /// BEFORE (AL-7 until 2026-12-01): 5fc0a6a1… / 83872d91….
    static let connectRenders: [String: String] = [
        "system/protocol/connect/authenticate": "c3b51a031e0221a47f27c2152021b67f89a86f8a44cd8f030d413e9f35094371",
        "system/protocol/connect/hello": "71cc75da358929728f72d1dd1b36e5e330e63075e23e853bf15034efcb7979f3",
        "system/protocol/connect/session-proof": "2a6b5a26086c55074ee63727b1232a29305f4e728ae5afa816223a33ebf922cd",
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
    /// 0.8.3.34 (§3.6, §5.1): + `nonce` (primitive/bytes, optional) — go's render. Without it
    /// (B C-10 shape), f0f4b7e7d42f80d065d7a1ee568c347717fda592f30864a641605cef24495326.
    static let tokenC10Render = "a2e9d1c469303a0e8feab99971dee3287e1ca3d2b87401702798aa873a4fd960"
}
