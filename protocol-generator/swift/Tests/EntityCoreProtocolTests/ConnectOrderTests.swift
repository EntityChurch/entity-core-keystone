// ConnectOrderTests.swift — §4.7's refusal order for `authenticate` and the connect
// operations (0.8.3.26): 1 pre-admission (the transport's) → 2 operation (501 in any state)
// → 3 session state (409, parameters not evaluated) → 4 structure → 5 protocols → 6
// hash_formats → 7 key types → §4.6 step 1 session binding → step 2 proof of possession →
// step 3 identity binding. One single-failure input per step, one double failure per
// adjacent pair (the FIRST step answers). Driven through `Peer.dispatch` on one session with
// a binding, so the dispatcher's routing of connect ops in both states is in scope.
//
// REWRITTEN for 0.8.3.26 (the session): `hello` is no longer a request (the responder's
// first frame carries it), the nonce is gone (the binding `h` replaces it), and
// two connect codes are retired (§4.7). The rows that asserted a hello
// request, a nonce's consumption or those two codes are deleted with them.
//
// PLANTS (each must redden a named test):
//   F1 unknown connect op back to 400 invalid_request   → testUnknownOpIs501AfterEstablishment
//   F2 authenticate: structure before state             → testStateBeforeStructure
//   F3 hash_formats before protocols (swap 5/6)         → testProtocolsBeforeHashFormats
//   F4 key types before hash_formats (swap 6/7)         → testHashFormatsBeforeKeyTypes
//   F5 protocols before structure (swap 4/5)            → testStructureBeforeProtocols
//   F6 proof steps before the key types                 → testKeyTypesBeforeSessionBinding
//   F7 skip the proof's binding comparison              → testSessionBinding
//   F8 accept a signature whose signer is not the presented identity → testProofOfPossession
//   F9 skip the identity binding                        → testIdentityBinding

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class ConnectOrderTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0xA1), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xA2), count: 32))
    static let unallocatedKeyPeer = PeerID(keyType: 0x7F, hashType: 0x00, digest: [UInt8](repeating: 0, count: 32)).format()

    final class Fixture {
        let peer: Peer
        let connID = 11
        let binding = [UInt8](repeating: 0x3C, count: 32)
        init(peer: Peer) { self.peer = peer }
    }

    func fixture() async throws -> Fixture {
        let f = Fixture(peer: try await Peer(seed: Array(repeating: 0xA0, count: 32)))
        await f.peer.openSession(f.connID, binding: f.binding, role: .responder)
        return f
    }

    /// Dispatch one connect EXECUTE; `op == nil` omits the operation field entirely.
    /// `(0, "no frame")` is the session ending with no frame.
    func run(_ f: Fixture, _ op: CBORValue?, _ params: BuiltEntity, included: [BuiltEntity] = []) async throws -> (UInt64?, String?) {
        var fields: [(String, CBORValue)] = [("request_id", .text("rf")), ("uri", .text("system/protocol/connect"))]
        if let op { fields.append(("operation", op)) }
        fields.append(("params", try Wire.decodedValue(params.bytes)))
        let exec = try Model.make(type: Wire.executeType, fields: fields)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: included))
        let res = await f.peer.dispatch(env, connID: f.connID, outbound: nil)
        if res.endSession { return (0, "no frame") }
        let r = res.response
        let st = r.entity.data.uintAt("status")
        return (st, st == 200 ? nil : r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// `authenticate` with `set` / `drop` applied to its params; the proof (naming `proofID`,
    /// role `role`, bound to `binding`) and its signature by `signer` carried as asked.
    func auth(_ f: Fixture, set: [(String, CBORValue)] = [], drop: Set<String> = [], sign: Bool = true,
              proof: Bool = true, role: String = "initiator", proofID: String? = nil,
              binding: [UInt8]? = nil, signer: Identity? = nil) async throws -> (UInt64?, String?) {
        let params = try authenticateParams(me, extra: set, drop: drop)
        let bytes = try authenticateEnvelope(me, binding: binding ?? f.binding, requestID: "rf", params: params,
                                             role: role, proofPeerID: proofID, signer: signer,
                                             includeSignature: sign, includeProof: proof)
        let res = await f.peer.dispatch(try Wire.decodeEnvelope(bytes), connID: f.connID, outbound: nil)
        if res.endSession { return (0, "no frame") }
        let d = res.response.entity.data
        let st = d.uintAt("status")
        return (st, st == 200 ? nil : d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func want(_ what: String, _ got: (UInt64?, String?), _ status: UInt64, _ code: String?,
              file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(got.0, status, "\(what): got \(got.0.map(String.init) ?? "nil") \(got.1 ?? "")", file: file, line: line)
        XCTAssertEqual(got.1, code, "\(what)", file: file, line: line)
    }

    func establish(_ f: Fixture) async throws {
        let r = try await auth(f)
        guard r.0 == 200 else { return XCTFail("antecedent authenticate refused: \(r)") }
    }

    // Step 2 after establishment — `hello` (no longer an operation) and `ping` (not core,
    // §4.2) included. Before establishment anything but `authenticate` ends the session with
    // no frame (§4.2), so the 501 is unobservable there.
    func testUnknownOpIs501AfterEstablishment() async throws {
        let f = try await fixture()
        want("unknown op before establishment", try await run(f, .text("frobnicate"), try Model.emptyParams()), 0, "no frame")
        let g = try await fixture()
        try await establish(g)
        for op in ["frobnicate", "ping", "hello"] {
            want("\(op), established", try await run(g, .text(op), try Model.emptyParams()), 501, "unsupported_operation")
        }
    }

    // Step 4 for an absent (or non-text) operation name — not step 2.
    func testAbsentOperationIsStructure() async throws {
        let f = try await fixture()
        try await establish(f)
        want("absent operation", try await run(f, nil, try Model.emptyParams()), 400, "invalid_request")
        want("non-text operation", try await run(f, .uint(7), try Model.emptyParams()), 400, "invalid_request")
    }

    // Step 3: a second authenticate is 409, its parameters not evaluated (3+4).
    func testStateBeforeStructure() async throws {
        let f = try await fixture()
        try await establish(f)
        want("second authenticate, protocols absent", try await auth(f, drop: ["protocols"]),
             409, "connection_already_established")
        want("second authenticate, well-formed", try await auth(f), 409, "connection_already_established")
    }

    // Step 4 single failures — §3.8's declarations define membership.
    func testAuthenticateStructure() async throws {
        let cases: [(String, [(String, CBORValue)], Set<String>)] = [
            ("protocols absent", [], ["protocols"]),
            ("protocols empty", [("protocols", .array([]))], []),
            ("protocols not array", [("protocols", .text("entity-core/1.0"))], []),
            ("peer_id absent", [], ["peer_id"]),
            ("peer_id undecodable", [("peer_id", .text("0OIl"))], []),
            ("public_key absent", [], ["public_key"]),
            ("key_type absent", [], ["key_type"]),
            ("timestamp absent", [], ["timestamp"]),
            ("timestamp not a uint", [("timestamp", .text("now"))], []),
            ("hash_formats not a text array", [("hash_formats", .text("ecfv1-sha256"))], []),
            ("key_types not a text array", [("key_types", .array([.uint(1)]))], []),
            ("grant not a system/capability/grant", [("grant", .text("x"))], []),
            // NTS §2.8: `grant` names a type, not core/entity — a bare record `{token}`. An
            // entity envelope wrapping one has no `token` and is not of the declared type.
            ("grant as an entity envelope", [("grant", .textMap([
                ("type", .text("system/capability/grant")),
                ("data", .textMap([("token", .bytes([0x00] + [UInt8](repeating: 0x11, count: 32)))])),
                ("content_hash", .bytes([0x00] + [UInt8](repeating: 0x22, count: 32))),
            ]))], []),
            ("grant.token not a system/hash", [("grant", .textMap([("token", .bytes([0x00, 0x01]))]))], []),
        ]
        for (name, set, drop) in cases {
            let f = try await fixture()
            want(name, try await auth(f, set: set, drop: drop), 400, "invalid_request")
            let g = try await fixture()
            want(name + ", unsigned (structure precedes the proof)", try await auth(g, set: set, drop: drop, sign: false, proof: false),
                 400, "invalid_request")
        }
    }

    // A peer_id that DECODES and names an unallocated key type is step 7, not 4.
    func testUnallocatedKeyTypeIsNotStructure() async throws {
        let f = try await fixture()
        want("peer_id with unallocated key type", try await auth(f, set: [("peer_id", .text(Self.unallocatedKeyPeer))]),
             400, "unsupported_key_type")
    }

    // Steps 5, 6, 7 single failures.
    func testNegotiationSingles() async throws {
        let rows: [(String, [(String, CBORValue)], String)] = [
            ("protocols disjoint", [("protocols", .array([.text("entity-core/9")]))], "incompatible_protocol"),
            ("hash_formats disjoint", [("hash_formats", .array([.text("x")]))], "incompatible_hash_format"),
            ("key_types excludes ours", [("key_types", .array([.text("x")]))], "unsupported_key_type"),
            ("authenticate.key_type unsupported", [("key_type", .text("x"))], "unsupported_key_type"),
            ("public_key not 32 bytes", [("public_key", .bytes([UInt8](repeating: 1, count: 31)))], "unsupported_key_type"),
        ]
        for (name, set, code) in rows {
            let f = try await fixture()
            want(name, try await auth(f, set: set), 400, code)
        }
    }

    // 4+5.
    func testStructureBeforeProtocols() async throws {
        let f = try await fixture()
        want("peer_id absent AND protocols disjoint",
             try await auth(f, set: [("protocols", .array([.text("entity-core/9")]))], drop: ["peer_id"]),
             400, "invalid_request")
    }

    // 5+6.
    func testProtocolsBeforeHashFormats() async throws {
        let f = try await fixture()
        want("protocols AND hash_formats disjoint",
             try await auth(f, set: [("protocols", .array([.text("entity-core/9")])), ("hash_formats", .array([.text("x")]))]),
             400, "incompatible_protocol")
    }

    // 6+7, both arms of step 7: the accept-set, and the key type the peer_id encodes.
    func testHashFormatsBeforeKeyTypes() async throws {
        let f = try await fixture()
        want("hash_formats disjoint AND key_types excludes ours",
             try await auth(f, set: [("hash_formats", .array([.text("x")])), ("key_types", .array([.text("x")]))]),
             400, "incompatible_hash_format")
        let g = try await fixture()
        want("hash_formats disjoint AND peer_id names an unallocated key type",
             try await auth(g, set: [("hash_formats", .array([.text("x")])), ("peer_id", .text(Self.unallocatedKeyPeer))]),
             400, "incompatible_hash_format")
    }

    // 7 + §4.6 step 1: the declarations are evaluated before the proof.
    func testKeyTypesBeforeSessionBinding() async throws {
        let f = try await fixture()
        want("key_types excludes ours AND no proof", try await auth(f, set: [("key_types", .array([.text("x")]))], sign: false, proof: false),
             400, "unsupported_key_type")
    }

    // §4.6 step 1 — the session binding: role, peer_id, binding = this end's h.
    func testSessionBinding() async throws {
        let rows: [(String, (Fixture) async throws -> (UInt64?, String?))] = [
            ("proof absent", { f in try await self.auth(f, sign: false, proof: false) }),
            ("role responder (a reflected proof)", { f in try await self.auth(f, role: "responder") }),
            ("binding of another session", { f in try await self.auth(f, binding: [UInt8](repeating: 0x3D, count: 32)) }),
            ("proof names another peer_id", { f in try await self.auth(f, proofID: self.other.peerID) }),
        ]
        for (name, run) in rows {
            let f = try await fixture()
            want(name, try await run(f), 401, "authentication_failed")
            let est = await f.peer.session(f.connID).established
            XCTAssertFalse(est, "\(name): the session was established")
        }
    }

    // §4.6 step 2 — proof of possession: absent and invalid are both 401 authentication_failed.
    func testProofOfPossession() async throws {
        let f = try await fixture()
        want("signature absent", try await auth(f, sign: false), 401, "authentication_failed")
        let g = try await fixture()
        want("signature by another key", try await auth(g, signer: other), 401, "authentication_failed")
        let h = try await fixture()
        want("antecedent: signed by the presented key", try await auth(h), 200, nil)
    }

    // §4.6 step 3 — the identity binding, after step 2.
    func testIdentityBinding() async throws {
        let f = try await fixture()
        want("peer_id of another key, proof naming it, signed by the presented key",
             try await auth(f, set: [("peer_id", .text(other.peerID))], proofID: other.peerID), 401, "identity_mismatch")
        let g = try await fixture()
        want("the same, unsigned: step 2 first",
             try await auth(g, set: [("peer_id", .text(other.peerID))], sign: false, proofID: other.peerID),
             401, "authentication_failed")
    }

    // `timestamp` is required and informational (§4.6 Hardening): no value of it is refused.
    func testTimestampValueIsNeverRefused() async throws {
        for ts: UInt64 in [0, 1, UInt64.max] {
            let f = try await fixture()
            want("timestamp \(ts)", try await auth(f, set: [("timestamp", .uint(ts))]), 200, nil)
        }
    }

    // MARK: - R-m (0.8.3.16): a peer_id's hash_type is an address code

    func hashTypeForm(_ h: UInt64) -> String {
        PeerID(keyType: 0x01, hashType: h, digest: me.publicKey).format()
    }

    // An unallocated hash_type decodes and is refused at step 7. PLANT M1.
    func testRmUnallocatedHashTypeAtAuthenticate() async throws {
        let f = try await fixture()
        want("signed authenticate, peer_id hash_type 0x7f",
             try await auth(f, set: [("peer_id", .text(hashTypeForm(0x7F)))], proofID: hashTypeForm(0x7F)),
             400, "unsupported_key_type")
    }

    // INVERTED by 0.8.3.26: the form fact is ordered with the key types, AHEAD of the proof
    // steps — an UNSIGNED authenticate carrying it is 400 unsupported_key_type (it was 401
    // authentication_failed while the fact sat after the signature). PLANT M2.
    func testRmAuthenticateHashTypeBeforeProof() async throws {
        let f = try await fixture()
        want("unsigned authenticate, peer_id hash_type 0x7f",
             try await auth(f, set: [("peer_id", .text(hashTypeForm(0x7F)))], sign: false, proof: false),
             400, "unsupported_key_type")
    }

    // A digest of the wrong length DECODES (§7.4) and is a form §1.5 does not admit: step 7.
    // PLANT M3: drop the digest-length check from in_declared_form.
    func testRmWrongDigestLengthIsStepSeven() async throws {
        let f = try await fixture()
        let short = PeerID(keyType: 0x01, hashType: 0x00, digest: [UInt8](repeating: 0x11, count: 31)).format()
        want("authenticate peer_id with a 31-byte identity digest", try await auth(f, set: [("peer_id", .text(short))]),
             400, "unsupported_key_type")
    }
}
