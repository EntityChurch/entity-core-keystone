// Capability.swift — L3 capability system (§5). CONFORMANCE algorithms (§7):
// different logic is fine, identical ALLOW/DENY is required (N8 verdict
// determinism). Derived spec-first from the §5.2/§5.4/§5.5/§5.6/§5.7 pseudocode.
//
// The verdict shape encodes the §5.2a auth(401)/authz(403) boundary explicitly:
//   .allow                       → proceed
//   .authDeny                    → 401 authentication_failed (envelope unauthenticated)
//   .authzDeny(code)             → 403 <code> (authenticated but unauthorized)
//   .unresolvableGrantee         → 401 unresolvable_grantee (PR-3 carve-out)
// MANY peers found §5.2's flat "DENY→403" under-specifies this; §5.2a now
// enumerates it — we build to the enumeration (corroborates OCaml A-OC-008,
// Zig A-ZIG-006, arch F20).

/// A request-time verification verdict mapped to (status, code) by the dispatcher.
public enum Verdict: Sendable, Equatable {
    case allow
    case authDeny                       // 401 authentication_failed
    case authzDeny(code: String)        // 403 <code>
    case unresolvableGrantee            // 401 unresolvable_grantee
    case chainTooDeep                   // 400 chain_depth_exceeded (§4.10b)
    /// -41-B G4 (DRAFT 7): an ADDRESS (§1.2: a hash a protocol algorithm resolves) under a
    /// format this peer does not run, refused named at the step that resolves it.
    case unsupportedFormat              // 400 unsupported_content_hash_format
    /// core -L (0.8.4.14, §1.5 *Where this binds*): an identity a verdict rests on verifying
    /// alone — the request's `author` (§5.2 step 2), a single-sig `granter` in the chain (§5.5) —
    /// whose `key_type` this peer does not verify (§7.3), Reserved and unlisted strings included.
    case unsupportedKeyType             // 400 unsupported_key_type

    public var capabilityDenied: Verdict { .authzDeny(code: "capability_denied") }
}

public enum Capability {

    // ── §5.6 temporal ceiling (CAP-5 / CAP-6) ───────────────────────────────

    /// Convert a DURATION term to an absolute timestamp; `nil` when the term
    /// contributes no ceiling.
    ///
    /// §5.6 rule 3: an overflowing conversion is treated as ABSENT exactly as a
    /// null term is -- never wrapped, never saturated (saturating manufactures
    /// `expires_at == 2^64-1`, a finite bound indistinguishable from a deliberate
    /// one). `addingReportingOverflow` makes the drop explicit; a bare `+` traps.
    ///
    /// `ttl == 0` is deliberately NOT special-cased: §5.6 rule 2 makes it DEFINED
    /// and equal to `created_at` (expire immediately), and letting it fall out of
    /// the arithmetic is what keeps it from collapsing into the "no bound" spelling.
    public static func addTTL(_ createdAt: UInt64, _ ttl: UInt64?) -> UInt64? {
        guard let ttl else { return nil }
        let (sum, overflow) = createdAt.addingReportingOverflow(ttl)
        return overflow ? nil : sum
    }

    /// §5.6 MIN_DEFINED: minimum over the DEFINED terms only; `nil` when none is
    /// defined. Absolute terms enter directly; durations go through `addTTL` first.
    public static func minDefined(_ terms: [UInt64?]) -> UInt64? {
        terms.compactMap { $0 }.min()
    }

    // ── S-8 (post-0.8.3.25 rev 5): one validity predicate, on the verifier's clock ──

    /// `S`, this peer's declared skew (S-5 *The declared bounds*): 30 s, the RECOMMENDED
    /// value. `S ≤ S_MAX` is a protocol constant.
    public static let SKEW_S_MS: UInt64 = 30_000
    /// `S_MAX` = 300 s (S-5), the protocol's ceiling on any declared `S`.
    public static let S_MAX_MS: UInt64 = 300_000
    /// `R`, the discard record (S-5 *The clocks*). R rises only when state is discarded;
    /// M1 discards nothing, so R is a constant: its first value, the implementation's
    /// build time — fixed here at this revision's authoring date, 2026-10-08T00:00:00Z
    /// (never 0). `D`, the discard guard, gates discards only and is not built.
    public static let R_DISCARD_RECORD_MS: UInt64 = 1_791_417_600_000

    /// The verdict of §5.5's validity predicate (S-8). `notYetValid` → 403
    /// `capability_not_yet_valid`; `expired` → 403 `capability_expired` (S-6).
    public enum Validity: Sendable, Equatable {
        case valid, notYetValid, expired
        public var code: String? {
            switch self {
            case .valid: return nil
            case .notYetValid: return "capability_not_yet_valid"
            case .expired: return "capability_expired"
            }
        }
    }

    /// S-8: a statement with interval `[start, end)` is valid iff
    /// `start < end ∧ start − S ≤ F ∧ max(F, R) < end + S`. Absent `start` is no lower
    /// bound, absent `end` no upper. An empty interval (`start ≥ end`, CAP-6 rule 2's
    /// `ttl_ms: 0`) is valid at no instant and reads as expired.
    public static func validity(start: UInt64?, end: UInt64?, f: UInt64,
                                r: UInt64 = R_DISCARD_RECORD_MS, s: UInt64 = SKEW_S_MS) -> Validity {
        if let st = start, let e = end, st >= e { return .expired }
        if let st = start {
            let (fs, of) = f.addingReportingOverflow(s)
            if !of && fs < st { return .notYetValid }                       // F < start − S
        }
        if let e = end {
            let (es, of) = e.addingReportingOverflow(s)
            if !of && max(f, r) >= es { return .expired }                    // max(F, R) ≥ end + S
        }
        return .valid
    }

    /// The predicate for a capability or link: `start = not_before` if present else
    /// `created_at`, `end = expires_at` (S-8) — §5.5 *Validity*'s FOUR tests, in its order: "every
    /// link, the root included, is decided by four tests in this order [MUST]: the `created_at`
    /// test (`capability_not_yet_valid`), an empty interval (`capability_expired`), below
    /// `start − S` (`capability_not_yet_valid`), at or past `end + S` (`capability_expired`)".
    /// ONE function, so every site that judges a link or a piece of stored authority — the
    /// request path's every link (`verifyChainDetailed`), a persisted chain (`Peer.mintedUnderHolds`),
    /// a stored token entry (`storedEntryValidity`) — applies the same four.
    /// BEFORE (until 2026-12-08, K-08l-1, core 0.8.4.11): the interval only; the `created_at` test
    /// ran at `verifyChainDetailed`'s delegated links alone, so a future-dated ROOT (single- or
    /// multi-signer) and every stored-authority walker admitted a `created_at` later than `now + S`
    /// whenever `not_before` was in the past.
    public static func linkValidity(_ link: Entity, now f: UInt64, r: UInt64 = R_DISCARD_RECORD_MS) -> Validity {
        if futureDated(link, now: f) { return .notYetValid }
        return validity(start: link.data.uintAt("not_before") ?? link.data.uintAt("created_at"),
                        end: link.data.uintAt("expires_at"), f: f, r: r)
    }

    /// §5.5 *Validity* over a piece of STORED authority (§6.2 rule 3, §6.8 items 4–5): a
    /// `system/capability/token` — the peer's own handler grant, one minted at a caller's request,
    /// a seed entry in §6.9a.1's detached-signature shape — is a capability, judged by
    /// `linkValidity`'s four tests; a `system/capability/policy-entry` declares no `created_at` and
    /// no `not_before` (§3.6), so its interval is `[−∞, expires_at)`.
    public static func storedEntryValidity(_ e: Entity, now f: UInt64) -> Validity {
        if e.type == "system/capability/token" { return linkValidity(e, now: f) }
        return validity(start: nil, end: e.data.uintAt("expires_at"), f: f)
    }

    // ── §6.2 CAP-6a: unrepresentable temporal fields on INGEST ──────────────

    /// True when every CAP-6a temporal field on a RECEIVED token is ABSENT (legal)
    /// or a representable uint.
    ///
    /// `uintAt` returns nil for BOTH an absent field and a present non-uint one, so
    /// a token carrying `expires_at: -1` slips past the range checks and is honored.
    /// §6.2 CAP-6a: such a token "is malformed. A verifier MUST refuse it and MUST
    /// NOT treat the unrepresentable field as absent."
    public static func temporalFieldsRepresentable(_ tok: Entity) -> Bool {
        for key in ["expires_at", "not_before", "created_at"] {
            guard let v = tok.data.mapValue(key) else { continue }
            if case .uint = v { continue }
            return false
        }
        return true
    }

    /// Post-0.8.3.25 rev 3 S-13, the `delegation_caveats` half of "a restriction a
    /// verifier does not understand denies" (K-29): the block, when present and not
    /// null, is a map whose every key is one this peer implements, each of its type —
    /// `no_delegation` a bool, `max_delegation_depth` / `max_delegation_ttl` a uint; a
    /// known caveat that is null reads as absent (§5.7's pseudocode). Any other key, an
    /// ill-typed value, or a non-map block is unreadable and denies every link delegated
    /// from this one. Landed §5.7 let an unknown field go unenforced and
    /// `checkDelegationCaveats` read a malformed one as "no caveat": both widened a link past
    /// what its delegator wrote. Asked by `checkDelegationCaveats` of the PARENT (core
    /// 0.8.4.13 §5.7, -K K1: "The carrier itself is not denied for its own caveats").
    /// BEFORE (until 2026-12-09): asked of every link by `verifyChain`, the presented token —
    /// which has no child — included.
    public static func delegationCaveatsReadable(_ link: Entity) -> Bool {
        guard let caveats = link.data.mapValue("delegation_caveats") else { return true }
        if case .null = caveats { return true }
        guard case .map(let pairs) = caveats else { return false }
        for (k, v) in pairs {
            guard case .text(let key) = k else { return false }
            switch (key, v) {
            case ("no_delegation", .null), ("max_delegation_depth", .null), ("max_delegation_ttl", .null):
                continue
            case ("no_delegation", .bool):
                continue
            case ("max_delegation_depth", .uint), ("max_delegation_ttl", .uint):
                continue
            default:
                return false
            }
        }
        return true
    }

    // MARK: §1.4 / §5.4 pattern matching

    /// §5.4 canonicalize: resolve peer-relative paths to absolute. Reject
    /// directory-relative and bare peer-wildcard forms. NOTE the granter frame:
    /// cap resource patterns canonicalize against the *granter's* peer_id (§5.5a),
    /// request paths against local (§5.4); the caller supplies the right frame.
    /// The unmatchable value (0.8.2.20). Unreachable as a canonical path by
    /// CONSTRUCTION: its first segment cannot be a peer_id, since a peer_id needs
    /// >= 46 Base58 characters and `-` is outside the Base58 alphabet.
    public static let neverMatch = "/never-match"

    public static func canonicalize(_ path: String, frame peerID: String) -> String {
        let path = normalizeURI(path)                                    // strip entity:// scheme (§1.4)
        // TOTAL (0.8.2.20): the return domain is "a canonical path OR neverMatch".
        // These two arms used to PASS THE INPUT THROUGH under a comment saying it was
        // rejected upstream. A pass-through matched nothing, which is the desired
        // outcome in an INCLUDE and the opposite of it in an EXCLUDE: a grant exclude
        // carrying "../x" carved out nothing and the grant was silently wider than its
        // author wrote (measured on the wire 2026-09-14).
        if path.hasPrefix("./") || path.hasPrefix("../") { return neverMatch }
        if path.hasPrefix("*/") { return neverMatch }                    // use /*/rest
        if path.hasPrefix("/") { return path }                           // already absolute
        return "/" + peerID + "/" + path                                 // peer-relative incl. bare "*"
    }

    /// AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21). The sentinel is
    /// fail-CLOSED in an include (covers nothing -> the grant grants nothing) and
    /// fail-OPEN in an exclude (carves out nothing), so the reading is chosen where the
    /// POSITION is known and `matchesPattern` stays uniform over its operands.
    ///
    /// EVERY CALL SITE MUST GUARD IT ON PATH-SCOPE (0.8.2.24, N2/N3). This used to be
    /// asked of every dimension, transcribing §5.2's loop before that loop grew its type
    /// dispatch. `neverMatch` is a §5.4 PATH-canonicalization sentinel and has no meaning
    /// on an id-scope dimension, whose patterns are literal identifiers that §5.2's own
    /// id-scope arm forbids putting through the §5.4 transforms. Asking it outside the
    /// type dispatch ran an id pattern through those transforms purely to classify it and
    /// then DENIED THE WHOLE DIMENSION on a property unrelated to whether the exclude
    /// carves anything out: an `operations` exclude of `*/apply` — an ordinary namespaced
    /// operation name, a literal matching nothing under the id-scope grammar —
    /// canonicalized to the sentinel and denied every operation. Over-denial, and
    /// invisible on any well-formed grant.
    static func excludeIsUnmatchable(_ excl: [String], frame: String) -> Bool {
        for p in excl where canonicalize(p, frame: frame) == neverMatch { return true }
        return false
    }

    /// §1.4 universal address space: an `entity://{peer_id}/rest` URI is the
    /// scheme-qualified form of the absolute path `/{peer_id}/rest`. The validator
    /// addresses every EXECUTE `uri` and resource target in this form. Strip the
    /// scheme to the bare absolute path (mirrors OCaml `normalize_uri`).
    public static func normalizeURI(_ uri: String) -> String {
        if uri.hasPrefix("entity://") { return "/" + String(uri.dropFirst("entity://".count)) }
        return uri
    }

    /// §5.4 matches_pattern. Both inputs MUST already be canonical (absolute).
    public static func matchesPattern(_ path: String, _ pattern: String) -> Bool {
        // neverMatch never matches, in EITHER operand (0.8.2.20). FIRST, and a matcher
        // rule rather than a property of the string: the line below returns true for a
        // bare "*", so safety must not rest on a value merely looking unmatchable.
        if path == neverMatch || pattern == neverMatch { return false }
        if pattern == "*" { return true }
        // Peer wildcard /*/rest — match any peer's subtree.
        if pattern.hasPrefix("/*/") {
            let remainder = String(pattern.dropFirst(3))
            // path is /{peer}/rest — strip the peer segment.
            let afterLead = path.dropFirst() // drop leading "/"
            guard let slash = afterLead.firstIndex(of: "/") else { return false }
            let pathRest = String(afterLead[afterLead.index(after: slash)...])
            return matchesPattern(pathRest, remainder)
        }
        // Subtree pattern/* — prefix match.
        if pattern.hasSuffix("/*") {
            let prefix = String(pattern.dropLast(1)) // keep trailing "/"
            return path.hasPrefix(prefix)
        }
        return path == pattern
    }

    static func isPattern(_ path: String) -> Bool { path.contains("*") }

    /// §5.4 is_peer_id: Base58, ≥46 chars (the informative floor).
    static func isPeerID(_ segment: String) -> Bool {
        guard segment.count >= 46 else { return false }
        return segment.utf8.allSatisfy { Base58.alphabetContains($0) }
    }

    /// §5.4 `path_rules_hold` (post-0.8.3.29 DRAFT 2 D-16, F163): §1.4's path rules, the ONE
    /// site. A path MUST NOT contain a control character — U+0000…U+001F or U+007F — and MUST NOT
    /// contain an empty segment (`//`). Every other character is valid: C1 (U+0080…U+009F, two
    /// UTF-8 bytes ≥ 0x80) and SPACE are admitted. Called by `validateAbsolutePath` first and by
    /// §6.5 resource admission on each NORMALIZED entry (`Peer.resourceAdmissible`).
    /// BEFORE: admission tested nothing of §1.4 (only `NEVER_MATCH` and the whole of
    /// `validate_absolute_path`), and storage refused NUL alone — `a\u{1}b` was stored.
    public static func pathRulesHold(_ path: String) -> Bool {
        for u in path.unicodeScalars where u.value <= 0x1F || u.value == 0x7F { return false }
        return !path.contains("//")
    }

    /// §5.4 validate_absolute_path: first segment after "/" must be a peer_id.
    /// Called on concrete (non-pattern) targets only.
    ///
    /// post-0.8.3.29 DRAFT 2 D-16 / F163: `path_rules_hold` is called FIRST, so every caller —
    /// dispatch's address gate, storage (`pathFlexOK`), entity-data path fields
    /// (`checkResourceScope`) — refuses §1.4's control characters and empty segments.
    static func validateAbsolutePath(_ path: String) -> Bool {
        guard pathRulesHold(path) else { return false }
        guard path.hasPrefix("/") else { return false }
        let segs = path.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
        guard let first = segs.first else { return false }
        return isPeerID(String(first)) && !nonCanonicalPeerSegment(path)
    }

    /// `validate_absolute_path`'s 0.8.3.21 arm (§5.4), READ AS THE DECLARED FORM
    /// (post-0.8.3.23 proposal P-3, rev 1): the path is invalid — 400 `invalid_path` at
    /// every call site (`pathFlexOK`, dispatch) — only when the first segment decodes
    /// (§7.4) AND its key_type has a DECLARED canonical form (§1.5's table: `0x01`–`0x0A`,
    /// `0xFE`) AND it carries any other hash_type. That is a second spelling of a key
    /// whose form is known. A key_type with no declared form is left to `is_peer_id`
    /// (Base58, ≥ 46): the universal address space addresses identities this peer cannot
    /// verify (§1.4), and refusing them would make an older peer refuse every path rooted
    /// at a future algorithm's peer-ids (§1.5 agility). 0.8.3.24: "any other hash_type"
    /// is now `!in_declared_form` — a wrong DIGEST LENGTH for a declared key_type is the
    /// same second spelling (`01 00 ‖ 33 B`, `02 01 ‖ 31 B` → 400 invalid_path).
    ///
    /// THIS DOES NOT CALL `isCanonicalPeerID`, on purpose. Until this sweep it did (the
    /// LITERAL guard, `!is_canonical_peer_id`), so the check set's synthetic foreign id
    /// `1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z` (`0x00`/`0x38`) and any `0x0B`+ or
    /// `0xFE`/`0x01` first segment answered 400 invalid_path instead of the foreign
    /// namespace's 400 invalid_request. `is_canonical_peer_id` answers a different,
    /// stricter question (allocated AND in declared form; since post-0.8.3.24 rev 1 X-5,
    /// allocated includes `0xF0`–`0xFE`, so a declared-form `0xFE` id passes both).
    static func nonCanonicalPeerSegment(_ path: String) -> Bool {
        guard path.hasPrefix("/") else { return false }
        let first = String(path.dropFirst().split(separator: "/", omittingEmptySubsequences: false).first ?? "")
        guard let id = try? PeerID.parse(first), PeerID.hasDeclaredForm(id.keyType) else { return false }
        return !PeerID.inDeclaredForm(keyType: id.keyType, hashType: id.hashType, digest: id.digest)
    }

    // MARK: §5.2 matches_scope (typed by scope kind — 0.8.1, F40)

    /// A grant scope `{include, exclude?}`.
    public struct Scope: Sendable {
        public let include: [String]
        public let exclude: [String]
        /// False when the received scope carried something `from` could not keep: a
        /// non-map scope, an `include`/`exclude` that is not an array, or a non-text
        /// entry (dropped by `compactMap`). Read by `peersScopeReadable` (§3.6 rule 2,
        /// 0.8.3.21), where a dropped exclude entry would otherwise carve out nothing.
        public let wellFormed: Bool
        public init(include: [String], exclude: [String] = [], wellFormed: Bool = true) {
            self.include = include; self.exclude = exclude; self.wellFormed = wellFormed
        }
        /// Read a scope off a CBORValue map `{include:[...], exclude?:[...]}`.
        ///
        /// `wellFormed` is the proposal's `scope_readable` (post-0.8.3.23 P-1/P-2, rev 1)
        /// minus its `peers` arm (`peersScopeReadable` adds that): the scope is a map, its
        /// `include` IS an array (an absent `include` is unreadable — the pseudocode's
        /// "scope.include is not an array"), its `exclude` is absent, a present `null`, or
        /// an array, and every element of both is a text string. An ABSENT dimension
        /// (`v == nil`) is not this function's question — the caller supplies its default.
        /// Until this sweep a present `exclude: null` read as unreadable and an absent
        /// `include` as an empty one (both measured 2026-10-03; neither fails open — an
        /// empty include grants nothing).
        ///
        /// `v == nil` IS UNREADABLE (Q-R R2, 2026-10-03). The only callers that pass an
        /// absent value are the three REQUIRED grant-entry dimensions (`handlers`,
        /// `resources`, `operations` — §3.6's `.23` type; `peers` is optional and is read
        /// through `peersValue(of:)`, never through an absent here). A missing required
        /// dimension used to read as an empty include, which is ⊆ every parent: driven
        /// 2026-10-03, a requested grant missing `operations` MINTED (200) at `configure`
        /// and `request`, a capability missing `resources` served an EXECUTE with no
        /// resource target (200), and a chain child carrying one verified.
        public static func from(_ v: CBORValue?) -> Scope {
            guard let v else { return Scope(include: [], wellFormed: false) }
            guard case .map = v else { return Scope(include: [], wellFormed: false) }
            var ok = true
            func texts(_ key: String, required: Bool) -> [String] {
                guard let raw = v.mapValue(key) else { if required { ok = false }; return [] }
                if !required, case .null = raw { return [] }
                guard let arr = raw.arrayValue else { ok = false; return [] }
                let t = arr.compactMap { $0.textValue }
                if t.count != arr.count { ok = false }
                return t
            }
            let inc = texts("include", required: true), exc = texts("exclude", required: false)
            return Scope(include: inc, exclude: exc, wellFormed: ok)
        }
    }

    /// Which §5.2 matcher a grant dimension uses (0.8.1, F40). Passed explicitly at
    /// every call site — no default — so a new one cannot inherit the wrong matcher
    /// silently, which is exactly the F40 defect.
    public enum ScopeKind: Sendable {
        /// `operations`, `peers` — `system/capability/id-scope`.
        case id
        /// `handlers`, `resources` — `system/capability/path-scope`.
        case path
    }

    /// §5.2 id-scope match (0.8.1, F40): literal comparison with exactly two wildcard
    /// forms — bare `*` and a trailing slash-star segment-prefix. None of the §5.4 path
    /// transforms apply, so a pattern carrying path syntax is matched as a literal
    /// string: a non-match, never a fault.
    public static func matchesIDPattern(_ value: String, _ pattern: String) -> Bool {
        if pattern == "*" { return true }
        if pattern.count >= 2, pattern.hasSuffix("/*") {
            return value.hasPrefix(String(pattern.dropLast()))
        }
        return value == pattern
    }

    /// §5.2 matches_scope: value is included and not excluded. `kind` selects the
    /// matcher by scope type — `.path` canonicalizes both sides against `frame`, `.id`
    /// compares literally. The two MUST NOT be interchanged.
    public static func matchesScope(_ value: String, _ scope: Scope, frame: String, kind: ScopeKind) -> Bool {
        // SCOPED TO PATH-SCOPE (0.8.2.24). §5.2's exclude loop tests the sentinel INSIDE
        // `if dimension_type == "system/capability/path-scope"`, and §5.4's rule is
        // likewise "a capability carrying an unmatchable PATH-SCOPE pattern is INVALID
        // ... It does NOT reach `operations` or `peers` [MUST]". The two id-scope
        // dimensions reach the literal arm below unguarded, which is correct: under the
        // id-scope grammar every non-`*` pattern is a literal and a literal is never
        // structurally unmatchable, so there is nothing here for the sentinel to detect.
        // (§5.4 says so outright and leaves the id-scope form of the carves-out-nothing
        // hazard deliberately open rather than minting a second sentinel for it — so this
        // is a scope boundary, not an omission.)
        if kind == .path && excludeIsUnmatchable(scope.exclude, frame: frame) { return false }  // 0.8.2.21
        if kind == .id {
            var matchedID = false
            for p in scope.include where matchesIDPattern(value, p) { matchedID = true; break }
            guard matchedID else { return false }
            for p in scope.exclude where matchesIDPattern(value, p) { return false }
            return true
        }
        let cv = canonicalize(value, frame: frame)
        var matched = false
        for p in scope.include where matchesPattern(cv, canonicalize(p, frame: frame)) { matched = true; break }
        guard matched else { return false }
        for p in scope.exclude where matchesPattern(cv, canonicalize(p, frame: frame)) { return false }
        return true
    }

    // MARK: §3.6 grant-entry model

    /// A grant-entry (§3.6): the four scope dimensions + opaque constraints/allowances.
    public struct GrantEntry: Sendable {
        public let handlers: Scope
        public let resources: Scope
        public let operations: Scope
        public let peers: Scope?               // absent ⇒ local peer only
        public let constraints: [(key: CBORValue, value: CBORValue)]
        public let allowances: [(key: CBORValue, value: CBORValue)]
        /// `constraints` and `allowances` are each absent or a map (§5.6 `grant_subset`:
        /// "Reject non-map values defensively"). A present non-map used to read as `{}` —
        /// `mapPairs ?? []` — which is the fail-open reading on whichever side is ITERATED:
        /// a parent whose `constraints` was `"x"` imposed nothing on its child, and a child
        /// whose `allowances` was `"x"` claimed nothing to check (driven: allow at the chain
        /// walk, 200 at the `request` mint check). 0.8.3.24 (§5.2 `grant_readable`, §3.6):
        /// readability is a property of the GRANT, so this clause is part of `wellFormed`
        /// and every authority check refuses it — dispatch, listing, PD-2, `grantSubset` —
        /// not only the subset test. (Until 0.8.3.24 it was asked by `grantSubset` only, on
        /// the reading that dispatch does not read either field; a received grant with
        /// `constraints: 7` then authorized dispatch.)
        public let extrasWellTyped: Bool

        /// ILL-TYPED IN ANY DIMENSION FAILS CLOSED (M1 cohort reconciliation, 2026-10-02).
        /// A received grant whose `handlers`, `operations`, `resources` or `peers` scope is
        /// not a map, has an `include`/`exclude` that is not an array, or holds a non-text
        /// entry satisfies NO dispatch — every authorization site asks this first and
        /// `continue`s. `Scope.from` reads such a scope by dropping what it cannot keep,
        /// which NARROWS an include but WIDENS through an exclude: `exclude: [7]` used to
        /// exclude nobody and `include: ["*", 7]` read as `*` (driven: ALLOW at all four
        /// sites). The text says it for `peers` only (§3.6 rule 2); the other three
        /// dimensions are a fail-closed extension the cohort reports as a spec gap. A
        /// signed capability is never repaired.
        ///
        /// READ PER GRANT, UP FRONT, AT EVERY SITE — including sites that never consult the
        /// dimension (Q-R R6, 2026-10-03: the proposal's prose, *"a grant whose scope in any
        /// dimension is unreadable satisfies no dispatch"*, over its pseudocode, which asks
        /// only inside `matches_scope`). So `peers` is judged by the WHOLE §5.2
        /// `peers_scope_readable` here (every value `*` or a peer-id), not only by shape:
        /// BEFORE (driven 2026-10-03) a grant whose `peers` held `"notapeer"` or a SHA-256
        /// form satisfied `check_path_permission`, which never asks `peers`, and passed
        /// `scope_subset` as a chain child.
        ///
        /// THIS IS §5.2 `grant_readable` (0.8.3.24), the ONE predicate every grant loop
        /// calls (`checkPermission`, `checkPathPermission`, `grantSubset`,
        /// `checkOutboundSubDispatch`, `targetMintedPeersRelaxation`): the three required
        /// scopes readable, `peers` (if present, non-null) readable with only `*` and
        /// canonical peer-ids, and `constraints`/`allowances` absent, null or maps.
        public var wellFormed: Bool {
            handlers.wellFormed && resources.wellFormed && operations.wellFormed
                && (peers.map { Capability.peersScopeReadable($0) } ?? true)
                && extrasWellTyped
        }

        /// Post-0.8.3.25 rev 4 S-13: `constraints` is a restriction-bearing container, so
        /// every key in it restricts, and an entry carrying a key the TARGET handler does
        /// not declare (its `constraint_keys`) is unreadable FOR THAT HANDLER — skipped, as
        /// an entry failing `wellFormed` is skipped; it takes nothing from its siblings. A
        /// non-text key is never declared. Built-in handlers declare none.
        public func constraintKeysDeclared(by declared: Set<String>) -> Bool {
            for (k, _) in constraints {
                guard case .text(let key) = k, declared.contains(key) else { return false }
            }
            return true
        }

        public static func from(_ v: CBORValue) -> GrantEntry {
            // A present `null` is read as absent (§5.5a's `or {}`; cohort rule 2026-10-02).
            let absentIfNull: (CBORValue?) -> CBORValue? = { if case .null? = $0 { return nil }; return $0 }
            let c = absentIfNull(v.mapValue("constraints")), a = absentIfNull(v.mapValue("allowances"))
            return GrantEntry(
                handlers: Scope.from(v.mapValue("handlers")),
                resources: Scope.from(v.mapValue("resources")),
                operations: Scope.from(v.mapValue("operations")),
                peers: Capability.peersValue(of: v).map { Scope.from($0) },
                constraints: c?.mapPairs ?? [],
                allowances: a?.mapPairs ?? [],
                extrasWellTyped: (c == nil || c?.mapPairs != nil) && (a == nil || a?.mapPairs != nil))
        }
    }

    /// A grant-entry's `peers` value, or `nil` when it takes the default (Q-R R1,
    /// 2026-10-03): `peers` is OPTIONAL on `system/capability/grant-entry` (§3.6, `.23`),
    /// and §1 makes a present `null` on an optional field ABSENT — so `peers: null` reads
    /// `{include: [local_peer_id]}`, at mint and at dispatch alike (both read through
    /// here). A non-map grant has no `peers`. BEFORE (driven): `peers: null` was a present
    /// non-map, unreadable — mint 400 invalid_request, dispatch 403. The REQUIRED
    /// dimensions get no such reading: their `null` stays a present non-map (`Scope.from`).
    static func peersValue(of grant: CBORValue) -> CBORValue? {
        guard let v = grant.mapValue("peers") else { return nil }
        if case .null = v { return nil }
        return v
    }

    /// All grant-entries on a `system/capability/token` entity.
    public static func grants(of cap: Entity) -> [GrantEntry] {
        (cap.data.arrayAt("grants") ?? []).map { GrantEntry.from($0) }
    }

    /// §5.2 check_permission. Called AFTER handler resolution. Checks handler +
    /// operation + peer + (when present) resource — all four from ONE grant entry.
    /// `frame` is local_peer_id for the *check* (request paths canonicalize local);
    /// cap resource patterns within `check_resource_scope` canonicalize against the
    /// granter (§5.5a) — supplied via `granterFrame`.
    public static func checkPermission(
        operation: String, handlerPattern: String, targetPeer: String,
        resourceTarget: ResourceTarget?, grants: [GrantEntry],
        localPeerID: String, granterFrame: String, declaredConstraintKeys: Set<String> = []
    ) -> Bool {
        matchedGrant(operation: operation, handlerPattern: handlerPattern, targetPeer: targetPeer,
                     resourceTarget: resourceTarget, grants: grants, localPeerID: localPeerID,
                     granterFrame: granterFrame, declaredConstraintKeys: declaredConstraintKeys) != nil
    }

    /// core -G G4 (Amendment 1 §10.2, `[MUST]`): THE ENTRY `check_permission` MATCHED — the first
    /// entry of the presented capability's `grants`, in order, that passes every test of its loop
    /// (all four dimensions on that one entry), or `nil` (DENY). `checkPermission` is this
    /// function's `!= nil`, so the verdict and the matched entry cannot come apart. Dispatch
    /// carries the entry in `HandlerContext.matchedGrant`; a handler that applies a grant's
    /// `allowances` or `constraints` applies THIS entry's, and any further decision from the
    /// caller's grants goes through `checkPermission` / `checkGrantCovers` /
    /// `checkPathPermission`, never through matching grant fields itself. (No handler on this
    /// peer applies `allowances` or `constraints` today; the entry is exposed so none ever
    /// re-selects one.) BEFORE (until 2026-12-07): `checkPermission` answered a Bool and the
    /// matched entry was not exposed.
    public static func matchedGrant(
        operation: String, handlerPattern: String, targetPeer: String,
        resourceTarget: ResourceTarget?, grants: [GrantEntry],
        localPeerID: String, granterFrame: String, declaredConstraintKeys: Set<String> = []
    ) -> GrantEntry? {
        for g in grants {
            if !g.wellFormed { continue }   // ill-typed in any dimension: satisfies nothing
            // S-13 (rev 4): a `constraints` key the target handler does not declare makes
            // this entry unreadable for it — skip it and try the next, never deny outright.
            if !g.constraintKeysDeclared(by: declaredConstraintKeys) { continue }
            if !matchesScope(operation, g.operations, frame: localPeerID, kind: .id) { continue }
            if !matchesScope(handlerPattern, g.handlers, frame: localPeerID, kind: .path) { continue }
            // §5.2 (0.8.3.21): peers_scope_readable, then is_canonical_peer_id(target),
            // then the literal id-scope match. A scope holding a value that is not a
            // peer-id, or a target that is not one, skips this grant (another may still
            // authorize). No key lookup: one form per identity.
            let peersScope = g.peers ?? Scope(include: [localPeerID])
            if !peersMatch(targetPeer, peersScope, localPeerID: localPeerID) { continue }
            if let rt = resourceTarget {
                if !checkResourceScope(rt, g.resources, localPeerID: localPeerID, granterFrame: granterFrame) { continue }
            }
            return g
        }
        return nil
    }

    /// §3.2 resource-target `{targets, exclude?}`.
    ///
    /// FAIL-CLOSED ON WHAT IT CANNOT READ (D-2, amendment DRAFT 2). `from` answers `nil` ONLY for
    /// an ABSENT `resource` (no resource check at dispatch, §3.2). A PRESENT one it cannot read
    /// — not a map, `targets` absent or not a list, any target or exclude that is not text — is
    /// an `unreadable` target, which `checkResourceScope` REFUSES. BEFORE (keystone's own
    /// defect): `from` answered `nil` for a non-list `targets` and `compactMap`-dropped non-text
    /// elements, so `checkPermission` SKIPPED the resource dimension (`resource: {targets: 5}`
    /// and `targets: [5]` were both "no resource") and only the tree handler's own
    /// `pathPermitted` stood behind it. Member types now refuses such a request before
    /// `check_permission` runs (`Wire.isResourceTarget`); this is the second wall, for a caller
    /// that reaches the permission path without it.
    public struct ResourceTarget: Sendable {
        public let targets: [String]
        public let exclude: [String]
        /// False for a present `resource` this peer could not read: it authorizes nothing.
        public let readable: Bool
        public init(targets: [String], exclude: [String], readable: Bool = true) {
            self.targets = targets
            self.exclude = exclude
            self.readable = readable
        }
        public static func from(_ v: CBORValue?) -> ResourceTarget? {
            guard let v else { return nil }
            guard Wire.isResourceTarget(v), let t = v.arrayAt("targets") else {
                return ResourceTarget(targets: [], exclude: [], readable: false)
            }
            return ResourceTarget(
                targets: t.compactMap { $0.textValue },
                exclude: (v.arrayAt("exclude") ?? []).compactMap { $0.textValue })
        }
    }

    /// §5.2 check_resource_scope. The effective target scope (targets minus caller
    /// excludes) must be within the effective grant scope (includes minus grant
    /// excludes). Request targets canonicalize against `localPeerID`; the grant's
    /// resource patterns canonicalize against `granterFrame` (§5.5a granter frame).
    public static func checkResourceScope(
        _ rt: ResourceTarget, _ grantResources: Scope, localPeerID: String, granterFrame: String
    ) -> Bool {
        // A resource the caller sent and this peer could not read authorizes NOTHING (D-2):
        // refused here, never skipped. FIRST, before any grant is consulted.
        guard rt.readable else { return false }
        let callerExclude = rt.exclude
        // An unmatchable GRANT exclude excludes everything (0.8.2.21) — but ONLY inside the
        // per-target loop, at both arms, exactly as §5.2's pseudocode places it (v0.8.3.29).
        // BEFORE (2026-10-24, found by PT): this test ran once, up front, before any target,
        // reading the spec's "THIS ARM IS FIRST" as first-in-the-function. It means first
        // inside the pattern arm's grant-exclude loop (before patterns_overlap). Hoisted, it
        // refused an EMPTY effective set (every target caller-excluded) that §5.2 admits:
        // there is nothing to check, so the loop returns true (PT CRS12).
        //
        // UNGUARDED ON PURPOSE, unlike `matchesScope`'s (0.8.2.24): `grantResources` is
        // always the RESOURCES dimension, which §5.2 fixes as path-scope, so the type
        // test this call site would perform is a constant. Do NOT copy the `kind == .path`
        // guard across.
        //
        // No empty-`targets` refusal here, deliberately (PT CRS13): §5.2 loops over the
        // effective set and answers true when it is empty. An empty `targets` on the WIRE is
        // malformed (§3.2) and is refused before this, as unreadable (`rt.readable`, above).
        // §5.2: "THE AUTHORIZER AND THE HANDLER MUST BOTH DERIVE THEIR SUBJECT FROM THIS ONE
        // FUNCTION" — the loop runs over `effectiveTargets`, never over a second, inline
        // derivation (keystone K-33 follow-up: this loop used to skip caller-excluded targets
        // itself, so F156's narrowed-to-empty arm reached the handler and not the authorizer).
        for target in effectiveTargets(targets: rt.targets, exclude: callerExclude, localPeerID: localPeerID) {
            let ct = canonicalize(target, frame: localPeerID)
            if !isPattern(ct) && !validateAbsolutePath(ct) { return false }
            // grant include/exclude canonicalize against the GRANTER (§5.5a).
            if !isCoveredBy(ct, grantResources.include, frame: granterFrame) { return false }
            if isPattern(ct) {
                for ge in grantResources.exclude {
                    let cge = canonicalize(ge, frame: granterFrame)
                    if cge == neverMatch { return false }   // FIRST: overlap CONTINUEs on it
                    if !patternsOverlap(ct, cge) { continue }
                    if !isCoveredBy(cge, callerExclude, frame: localPeerID) { return false }
                }
            } else {
                for ge in grantResources.exclude {
                    let cge = canonicalize(ge, frame: granterFrame)
                    if cge == neverMatch { return false }   // matchesPattern answers false on it
                    if matchesPattern(ct, cge) { return false }
                }
            }
        }
        return true
    }

    static func isCoveredBy(_ pathOrPattern: String, _ patternSet: [String], frame: String) -> Bool {
        for p in patternSet where matchesPattern(pathOrPattern, canonicalize(p, frame: frame)) { return true }
        return false
    }

    static func stripWildcard(_ pattern: String) -> String {
        if pattern.hasSuffix("/*") { return String(pattern.dropLast(2)) }
        if pattern == "*" { return "" }
        return pattern
    }

    /// §5.2 `patterns_overlap` (0.8.3.36, -M): true if some concrete path could match both.
    /// The error direction is the contract — a wrong `true` over-refuses, a wrong `false` skips
    /// a grant exclude — so this MAY answer `true` more often than §5.2's function and MUST NOT
    /// answer `false` more often.
    ///
    ///  1. A concrete operand: it overlaps a pattern exactly when the pattern matches it (§5.4).
    ///  2. A `/*/` operand on either side: compare what follows each operand's first segment
    ///     (`afterPeer`), the step `matchesPattern` takes, so the two cannot disagree on `/*/`.
    ///  3. Otherwise: one fixed prefix contains the other.
    ///
    /// BEFORE (until 2026-11-27): step 3 only. `/*/secret` against `/{P}/secret` share no
    /// character prefix, so the exclude was skipped (the -M hole); and `/{P}/a` against
    /// `/{P}/a/*` overlapped although `/*` gives a subtree no bare-prefix self-match.
    static func patternsOverlap(_ a: String, _ b: String) -> Bool {
        if !isPattern(a) { return matchesPattern(a, b) }
        if !isPattern(b) { return matchesPattern(b, a) }
        if a.hasPrefix("/*/") || b.hasPrefix("/*/") { return patternsOverlap(afterPeer(a), afterPeer(b)) }
        let pa = stripWildcard(a), pb = stripWildcard(b)
        return pa.hasPrefix(pb) || pb.hasPrefix(pa)
    }

    /// §5.2 `after_peer`: `p` without its first segment (`/{seg}/rest` → `rest`). `*` and `/*`
    /// (every path of every peer) give `*`; any other one-segment path, `""`.
    static func afterPeer(_ p: String) -> String {
        if p == "*" || p == "/*" { return "*" }
        let tail = p.dropFirst()
        guard let slash = tail.firstIndex(of: "/") else { return "" }
        return String(tail[tail.index(after: slash)...])
    }

    // MARK: §5.2 effective targets and §6.3 check_path_permission

    /// §5.2's effective target list (0.8.2.20): the caller's OWN `resource.exclude`
    /// removes entries from the request BEFORE anything else looks at it.
    ///
    /// The survivors come back in the caller's OWN SPELLING, not canonicalized —
    /// 0.8.2.21 is explicit that `effective_targets` yields raw survivors, and the
    /// distinction is load-bearing here because the value flows on to `store.getAt`,
    /// which canonicalizes for itself.
    ///
    /// `nil` means the EXECUTE carries NO `resource` at all, which is a different input
    /// from "a resource whose every target was excluded" — and for a resource-OPTIONAL
    /// operation 0.8.2.24 (N7) makes them DIFFERENT REQUESTS with different answers, not
    /// merely different inputs to one disposition.
    ///
    /// `nil`-vs-`[]` IS THE NON-LOSSY PROJECTION §3.3 REQUIRES `[MUST]` (0.8.2.25, N11):
    /// *"where an implementation projects `resource.targets` onto the effective set ahead
    /// of the handler, that projection MUST NOT be lossy about its own emptiness — narrow
    /// when narrowing leaves something, and retain the raw pair when narrowing would
    /// empty it."*  A function returning only a list cannot satisfy that: collapsing
    /// `[qA] exclude [qA]` to `[]` deletes the two-empties discriminator before any
    /// handler can read it, and the handler's refusal arm becomes dead code that only a
    /// WIRE drive can detect. Swift carries the discriminator as the `?`, which is the
    /// same property spelled the way this substrate spells "absent".
    ///
    /// This peer has exactly ONE narrowing seam — this function, called by the tree
    /// handler — and §6.5's dispatch chain does not project: `dispatchInner` passes the
    /// EXECUTE through untouched and `checkPermission` reads `resource` for itself. So
    /// there is no second door to keep in step, and adding a projection at dispatch would
    /// create one.
    ///
    /// PRESENT-BUT-ILL-TYPED `targets` IS **PRESENT** and only the KEY's absence is
    /// absent — the cell the two vanguards disagreed on until 0.8.2.25, corrected toward
    /// `go`. Reading `{"targets": 42}` as absent serves a PRESENT resource the wider
    /// absent-case answer §3.3 forbids: N11's own defect one field over.
    ///
    /// OPEN, AND ALL THREE PEERS ANSWER IT THE SAME WAY WITH NO TEXT BEHIND THEM: a
    /// `resource` map carrying no `targets` KEY at all is reported absent, so `get` serves
    /// it the root listing. §3.2 says *"`targets` — Array of paths or patterns this
    /// operation accesses. MUST contain at least one entry"*, which makes that shape a
    /// MALFORMED resource rather than an absent one. Left as shipped rather than decided
    /// in a sweep (the F86 precedent): the disposition a malformed `resource` earns is not
    /// pinned anywhere and nothing in the 778-check set drives the shape.
    public static func effectiveTargets(_ execute: Entity, localPeerID: String) -> [String]? {
        guard let r = execute.data.mapValue("resource"), case .map = r else { return nil }
        guard let targetsValue = r.mapValue("targets") else { return nil }
        let targets = (targetsValue.arrayValue ?? []).compactMap { $0.textValue }
        let callerExclude = (r.arrayAt("exclude") ?? []).compactMap { $0.textValue }
        return effectiveTargets(targets: targets, exclude: callerExclude, localPeerID: localPeerID)
    }

    /// The one derivation of the effective set, shared by the handler (above) and the
    /// authorizer (`checkResourceScope`), as §5.2 requires.
    public static func effectiveTargets(targets: [String], exclude callerExclude: [String], localPeerID: String) -> [String] {
        // 0.8.3.29 F156: AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET — FIRST, before any
        // target is tested. `matchesPattern` is false on `neverMatch`, so without this arm the
        // exclude was ignored and the operation was WIDER than the request. An inbound request
        // never reaches here with one (§6.5 admission refuses it, F157); in-process callers can.
        // The set is empty: §3.3's narrowed-to-empty. BEFORE: fail-OPEN (the target survived).
        for e in callerExclude where canonicalize(e, frame: localPeerID) == neverMatch { return [] }
        return targets.filter { t in
            let ct = canonicalize(t, frame: localPeerID)
            return !callerExclude.contains { matchesPattern(ct, canonicalize($0, frame: localPeerID)) }
        }
    }

    /// §6.3's handler-level path check.
    ///
    /// IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the enforcement wherever the
    /// subject is derived after dispatch, and the dispatch-level check can be made
    /// VACUOUS by caller-controlled input: a caller who excludes the one target its
    /// capability does not cover removes that target from `checkPermission`'s view
    /// entirely, and a handler that then acts on it has authorized nothing.
    ///
    /// FOUR DIMENSIONS, ONE GRANT (core -G G1, DRAFT 1, 2026-12-07). Each grant must also
    /// match `peers` (absent: `{include: [local_peer_id]}`) against `local_peer_id`, after
    /// `operations` and before `resources`, by the SAME matcher `checkPermission` uses
    /// (`peersMatch`: readability → canonical peer-id → id-scope match). A path check touches
    /// THIS peer's tree, so the peer under test is the local peer on every dispatch class (a
    /// path under a foreign peer-id prefix is still local namespace); §6.8's Dimension-4
    /// relaxation is outbound-only and never reaches here. BEFORE (until 2026-12-07): three
    /// dimensions — `peers` unread — so a grant scoped to another peer authorized this peer's
    /// paths whenever a sibling grant passed dispatch: a listing showed the entry, and every
    /// row-1 / row-2 caller of this function (`checkCallerPath`, the listing filter,
    /// `ownGrantPermits`, revoke's and configure's path checks, signature keep's
    /// `callerMayGet`) inherited the gap. They inherit G1 through the call: this is the one
    /// path-check loop in the peer.
    ///
    /// THE SUBJECT'S FRAME IS `localPeerID`: §6.3's block reads
    /// `matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id)`, and
    /// the path the handler is about to touch is a CONCRETE LOCAL PATH. The GRANTS'
    /// resource patterns, though, are a capability's, and landed §5.5a's third surface
    /// ("handler-internal re-check") canonicalizes them in that capability's GRANTER frame
    /// when the authority is the caller's capability — `resourceFrame` below. (Until the
    /// rev-12 M1 round this comment read §6.3's signature as excluding the granter frame
    /// everywhere; for this peer's own grant the two coincide, for a foreign-granted
    /// caller capability they do not — see `resourceFrame`. The §6.3 / §5.5a tension is a
    /// spec finding.)
    ///
    /// There is no caller-exclude set here: the subject is a single concrete path, and the
    /// caller's exclusions have already been applied in deriving it. Every grant exclude
    /// covering the subject therefore denies — which `matchesScope` already implements,
    /// including 0.8.2.21's sentinel rule, so this is three calls to it and nothing else.
    ///
    /// An empty `resources.include` is a legal grant shape (§5.2: handlers that touch no
    /// tree paths) and DENIES every path here, which is what that note says it should. And
    /// a malformed path canonicalizes to `neverMatch`, which matches no grant (§5.4), so
    /// it falls through to DENY rather than being matched against anything.
    ///
    /// `resourceFrame` (rev-12 M1 round, C4): the frame the GRANTS' resource patterns
    /// canonicalize in. Landed §5.5a's third surface — "when a handler re-authorizes a
    /// params-derived path … against the caller's capability, the resource pattern MUST
    /// canonicalize against the capability's granter `peer_id`" — so the caller's half of
    /// `check_caller_path` passes its capability's granter frame; the serve bound (this
    /// peer's own grant) and every own-authority check pass none, which is the local frame.
    /// The subject path is always local. BEFORE (2026-10-11): always local, so a listing
    /// showed a foreign granter's bare-path entry the dispatch check refused.
    public static func checkPathPermission(
        operation: String, path: String, handlerPattern: String,
        grants: [GrantEntry], localPeerID: String, resourceFrame: String? = nil
    ) -> Bool {
        let canonicalPath = canonicalize(path, frame: localPeerID)
        for g in grants {
            if !g.wellFormed { continue }   // ill-typed in any dimension: satisfies nothing
            // S-13 (rev 4): every path check on this peer is made by a BUILT-IN handler
            // (the tree, the capability handler — there is no entity-native evaluator),
            // and a built-in declares no constraint keys, so an entry carrying any
            // constraint key is unreadable here and skipped.
            if !g.constraintKeysDeclared(by: []) { continue }
            if !matchesScope(handlerPattern, g.handlers, frame: localPeerID, kind: .path) { continue }
            if !matchesScope(operation, g.operations, frame: localPeerID, kind: .id) { continue }
            // -G G1: `peers` against the local peer, in the same grant (absent is the default,
            // not a skip, §3.6).
            let peersScope = g.peers ?? Scope(include: [localPeerID])
            if !peersMatch(localPeerID, peersScope, localPeerID: localPeerID) { continue }
            if !matchesScope(canonicalPath, g.resources, frame: resourceFrame ?? localPeerID, kind: .path) { continue }
            return true
        }
        return false
    }

    /// §6.3 `check_path_permission`'s AUTHORITY arm (0.8.3.17, R-n): *"if authority is
    /// null or not decodable as a capability: return DENY"* — an absent authority has no
    /// grants. `nil`, an entity that is not a `system/capability/token`, or one whose
    /// `grants` is not an array all yield NO grants, so every path check over them
    /// DENIES. Never the peer-root reading: that row is §6.8's "no check", decided by the
    /// caller of this function (`pathPermitted`), not by an absent authority here.
    /// (`grants(of:)` reads any entity's `grants` field; until 2026-10-01 the path check
    /// used it, so a non-capability carrying a `grants` array would have authorized —
    /// unreachable from the wire, since the caller capability is a verified token.)
    public static func authorityGrants(_ authority: Entity?) -> [GrantEntry] {
        guard let a = authority, isCapabilityToken(a),   // -H H2: the type test is "decodable as a capability"
              let gs = a.data.arrayAt("grants") else { return [] }
        return gs.map { GrantEntry.from($0) }
    }

    /// §6.3 `check_path_permission(operation, path, authority, handler_pattern)` in the
    /// spec's own signature: one AUTHORITY, null or undecodable → DENY.
    public static func checkPathPermission(
        operation: String, path: String, handlerPattern: String,
        authority: Entity?, localPeerID: String
    ) -> Bool {
        checkPathPermission(operation: operation, path: path, handlerPattern: handlerPattern,
                            grants: authorityGrants(authority), localPeerID: localPeerID)
    }

    // MARK: §6.3 serve_bound and check_caller_path (0.8.3.1 / 0.8.3.2)

    // (Rev-14 M1 round, X3: §6.8's DEFAULT SELF-GRANT `{*, *, /*/*}` is DELETED with its
    // tests — revision 14 S-15: "`grant_scope = requested_scope or internal_scope or []`";
    // every handler, the built-ins included, receives exactly the scope it declares.)

    /// §6.3 `serve_bound(handler, handler_grant)` (0.8.3.2): §6.8 ROW 1's CEILING —
    /// how far a caller may DIRECT this handler. The handler entity's `max_scope` when
    /// declared, otherwise the handler's own grant's `grants`.
    ///
    /// A BOUND, NEVER AN AUTHORITY: it is only ever the ceiling half of
    /// `checkCallerPath`, never a substitute for the principal. `nil` means there is
    /// no own grant and no declared reach — §6.8 makes that a REFUSAL, never "no
    /// ceiling" (the EXTENSION-TREE §8.5 reduction §6.8 names as the misreading).
    ///
    /// A `max_scope` that is PRESENT but not an array is a declaration this peer cannot
    /// read; it fails CLOSED (an empty bound, which denies every path) rather than
    /// falling through to the own grant, because "present" is the text's test.
    public static func serveBound(handler: Entity?, handlerGrant: Entity?) -> [GrantEntry]? {
        if let ms = handler?.data.mapValue("max_scope") {
            return (ms.arrayValue ?? []).map { GrantEntry.from($0) }
        }
        guard let g = handlerGrant, let gs = g.data.arrayAt("grants") else { return nil }
        return gs.map { GrantEntry.from($0) }
    }

    /// §6.3 `check_caller_path` (0.8.3.1; ceiling 0.8.3.2) — §6.8 ROW 1, an access
    /// that serves a caller's request. TWO authorities, ONE frame: check_path_permission
    /// on the PRINCIPAL's capability, then on the CEILING (the serve bound), both with
    /// the same `handlerPattern` (the handler that OWNS the operation). *"A single
    /// `check_path_permission` call on either set alone is not row 1"* — on the caller
    /// alone it omits the ceiling; on the handler's grant alone it is the substitution
    /// §6.8 forbids. `checkPathPermission` itself stays single-authority (row 2).
    /// `principalFrame`: the granter frame of the principal's capability (§5.5a).
    public static func checkCallerPath(
        operation: String, path: String, principal: [GrantEntry], ceiling: [GrantEntry],
        handlerPattern: String, localPeerID: String, principalFrame: String
    ) -> Bool {
        guard checkPathPermission(operation: operation, path: path, handlerPattern: handlerPattern,
                                  grants: principal, localPeerID: localPeerID,
                                  resourceFrame: principalFrame) else { return false }
        return checkPathPermission(operation: operation, path: path, handlerPattern: handlerPattern,
                                   grants: ceiling, localPeerID: localPeerID)
    }

    /// §5.4 (0.8.3.1): where a handler EXPANDS a subject into paths — a pattern, a
    /// prefix, a directory listing — a path the request's OWN `resource.exclude` covers
    /// (`is_covered_by`) MUST NOT be acted on; it is omitted, as the listing filter
    /// omits, with no code added. Local frame. The caller arm is fail-OPEN on an
    /// unmatchable pattern (0.8.2.21): `canonicalize` answers `neverMatch`,
    /// `matchesPattern` answers false, and the path survives.
    public static func coveredByCallerExclude(_ path: String, execute: Entity, localPeerID: String) -> Bool {
        guard let r = execute.data.mapValue("resource"), case .map = r else { return false }
        let excl = (r.arrayAt("exclude") ?? []).compactMap { $0.textValue }
        guard !excl.isEmpty else { return false }
        return isCoveredBy(canonicalize(path, frame: localPeerID), excl, frame: localPeerID)
    }

    /// §1.4 `dispatch_path`: normalize (strip `entity://`), canonicalize against the local
    /// peer (§5.4, total — may yield `neverMatch`), and CONSUME `validate_absolute_path`'s
    /// verdict. `nil` is the `error(400, "invalid_path")` arm. The ONE parser the wire
    /// address gate (`Peer.dispatch`), `extractPeer` and dispatch-outbound's target all use.
    public static func dispatchPath(_ uri: String, localPeerID: String) -> String? {
        let canonical = canonicalize(uri, frame: localPeerID)    // canonicalize normalizes first
        return validateAbsolutePath(canonical) ? canonical : nil
    }

    /// `extract_peer`'s NO_PEER (post-0.8.3.30 D DRAFT 2 item 1): the answer for a uri
    /// `dispatchPath` refuses. NOT a peer-id by construction (it carries `/`, outside
    /// Base58), so `peersMatch` — §3.6 rule 2, "a comparand that is not a peer-id satisfies
    /// no grant" — refuses it in every grant and every relaxation, and it is never equal to
    /// `localPeerID`, so no caller can read it as local.
    public static let noPeer = "/no-peer"

    /// §5.2 extract_peer, as post-0.8.3.30 D DRAFT 2 item 1 replaces it:
    ///
    ///     canonical = dispatch_path(uri, local_peer_id)
    ///     if canonical is error: return NO_PEER
    ///     return split(canonical[1:], "/")[0]
    ///
    /// A peer-relative uri targets the local peer because canonicalization qualifies it; a
    /// uri `dispatch_path` refuses (`entity://X/...`, X not a peer_id) targets NO peer.
    /// BEFORE (K-C-13, F195): first segment of the RAW uri if it looked like a peer_id, else
    /// LOCAL — so a refused uri read as local, and because nothing normalized, a schemed
    /// `entity://P/...` had first segment `entity:` and ALSO read as local (P ignored; on
    /// dispatch-outbound the target then became the caller).
    public static func extractPeer(_ uri: String, localPeerID: String) -> String {
        guard let canonical = dispatchPath(uri, localPeerID: localPeerID) else { return noPeer }
        return String(canonical.dropFirst().split(separator: "/", omittingEmptySubsequences: false).first ?? "")
    }

    /// §5.2 `check_grant_covers(handler_path, operation, resource_target, capability,
    /// local_peer_id)`: the grant probe for a caller that holds a target tuple rather than an
    /// EXECUTE. An absent or non-capability `capability` is DENY (0.8.3.19). Same scope
    /// matching as `checkPermission`, with `target_peer = extract_peer(handler_path)` — so a
    /// `handler_path` `dispatch_path` refuses is NO_PEER, which no `peers` scope covers.
    ///
    /// `frame` is §5.2's `frame_of(capability, local_peer_id, ctx)` (0.8.3.32) — the frame the
    /// capability's RESOURCES are read in — which the caller resolves (this function has no
    /// request view); `nil` = the granter did not resolve, and §5.2 answers DENY, never the
    /// local frame. `declaredConstraintKeys` is `constraints_declared`'s set (0.8.3.42) for the
    /// handler `handler_path` names on this peer — `[]` on another peer or where it resolves to
    /// no handler. `Peer.checkGrantCovers` supplies both from a handler context.
    /// BEFORE (M1 alignment, 2026-12-07): the frame was always `localPeerID`, so a foreign
    /// granter's bare resource patterns read as THIS peer's namespace, and constraint keys were
    /// never looked up.
    public static func checkGrantCovers(
        handlerPath: String, operation: String, resourceTarget: ResourceTarget?,
        capability: Entity?, localPeerID: String, frame: String?,
        declaredConstraintKeys: Set<String> = []
    ) -> Bool {
        // -H H2: "not decodable as a capability" includes its type: system/capability/token (§5.5).
        guard let cap = capability, isCapabilityToken(cap) else { return false }
        guard let frame else { return false }
        return checkPermission(
            operation: operation, handlerPattern: handlerPath,
            targetPeer: extractPeer(handlerPath, localPeerID: localPeerID),
            resourceTarget: resourceTarget, grants: grants(of: cap),
            localPeerID: localPeerID, granterFrame: frame, declaredConstraintKeys: declaredConstraintKeys)
    }

    // MARK: §3.6 multi-signature granter (K-of-N quorum root)

    /// A multi-signature granter descriptor (§3.6). The `granter` field of a
    /// `system/capability/token` is a UNION: a single `system/hash` (bytes) for the
    /// single-sig path, or this `{signers: [system/hash], threshold: uint}` map for a
    /// K-of-N quorum root. Multi-sig is ROOT-ONLY (M3).
    ///
    /// The landed 0.8.3.25 shape. (Rev-12 M1 round: rev 6's required `audience` is
    /// WITHDRAWN by proposal revision 12 and removed; a field beside `signers` and
    /// `threshold` is MUST-ignore and is not read.)
    public struct MultiSigGranter: Sendable {
        public let signers: [[UInt8]]
        public let threshold: UInt64
    }

    /// Parse the `granter` field as a multi-sig descriptor. Returns nil when the
    /// granter is a single `system/hash` (bytes) or absent — i.e. when this is the
    /// single-sig path. Recognition is purely structural: granter is a `.map` ⇒
    /// multi-sig (signers array + threshold uint).
    public static func multiGranter(of cap: Entity) -> MultiSigGranter? {
        guard let g = cap.data.mapValue("granter"), case .map = g else { return nil }
        let signers = (g.arrayAt("signers") ?? []).compactMap { $0.bytesValue }
        let threshold = g.uintAt("threshold") ?? 0
        return MultiSigGranter(signers: signers, threshold: threshold)
    }

    /// True iff this cap's `granter` is a multi-sig descriptor (a map, not bytes).
    public static func isMultiSig(_ cap: Entity) -> Bool { multiGranter(of: cap) != nil }

    /// True iff `signers` contains a duplicate hash (byte-wise).
    static func hasDuplicateSigners(_ signers: [[UInt8]]) -> Bool {
        var seen = Set<HashKey>()
        for s in signers where !seen.insert(HashKey(s)).inserted { return true }
        return false
    }

    /// All `system/signature` entities in `included` whose `target` == `targetHash`.
    static func signaturesTargeting(_ targetHash: [UInt8], in included: [HashKey: Entity]) -> [Entity] {
        included.values.filter {
            $0.type == "system/signature" && ($0.data.bytesAt("target")?.elementsEqual(targetHash) ?? false)
        }
    }

    /// §3.6 M3 structure: not off-root; a real quorum (n ≥ 2); 2 ≤ threshold ≤ n;
    /// distinct signers.
    public static func multiSigStructure(_ cap: Entity, granter mg: MultiSigGranter) -> Bool {
        if cap.data.bytesAt("parent") != nil { return false }
        let n = mg.signers.count
        if n < 2 { return false }
        if mg.threshold < 2 || mg.threshold > UInt64(n) { return false }
        if hasDuplicateSigners(mg.signers) { return false }
        return true
    }

    /// The outcome of a K-of-N root at this peer.
    public enum RootOutcome: Sendable, Equatable {
        /// Fails M3 / M6 / M4 on its own signatures — 403 `capability_denied`.
        case invalid
        /// -41-B G4: a listed signer (or the grantee) under a format this peer does not run.
        case unsupportedFormat
        case valid
    }

    /// §3.6 M3 / §5.5 M4·M6 (landed 0.8.3.25) — evaluate a multi-signature ROOT
    /// capability. Structural validation (M3) precedes signature counting (§3.6
    /// precedence 25). M4 counts DISTINCT signers with a verifying signature over the
    /// root's hash, FOUND IN `included` — the request's view (a count of bound signatures
    /// would refuse a valid root on first use). M6: the local peer is listed in `signers`
    /// (a constituent whose `system/peer` resolves and whose derived peer_id is the local
    /// one) AND its signature is among the verified ones. Temporal validity is NOT judged
    /// here — the chain walk applies S-8's predicate to every link, this one included.
    ///
    /// The count is of constituent signatures that verify, and nothing else (rev-12 M1
    /// round: S-9's "belongs to an unrevoked key" term and the `.killed` outcome are
    /// DELETED with S-9; rev 6's `audience` is DELETED with its withdrawal).
    public static func evaluateMultiSigRoot(
        _ cap: Entity, granter mg: MultiSigGranter, included: [HashKey: Entity],
        localPeerID: String, resolve: Resolver
    ) -> RootOutcome {
        guard multiSigStructure(cap, granter: mg) else { return .invalid }
        if !temporalFieldsRepresentable(cap) { return .invalid }   // CAP-6a
        if let g = cap.data.bytesAt("grantee"), hashRead(g) == .unrun { return .unsupportedFormat }
        guard let granteeHash = cap.data.bytesAt("grantee"), resolve(granteeHash) != nil else { return .invalid }
        guard let target = cap.contentHash else { return .invalid }
        // -41-B G4 (DRAFT 7): EVERY listed signer is tested before the count, whatever count the
        // threshold reaches — the loop below stops at nothing, but a test made only where a
        // signer is looked up would answer one root two ways by the order of its list. A signer
        // under a format this peer does not run is refused named, even when the others meet
        // the threshold. BEFORE (until 2026-12-01): an unrun signer was a lookup miss, skipped.
        if mg.signers.contains(where: { hashRead($0) == .unrun }) { return .unsupportedFormat }
        var verified: [[UInt8]] = []
        var seen = Set<HashKey>()
        for signerHash in mg.signers where seen.insert(HashKey(signerHash)).inserted {
            guard let signerPeer = resolve(signerHash) else { continue }
            // core -L (0.8.4.14, §1.5, §5.5): a signer whose `key_type` this peer does not verify
            // is NOT COUNTED, and nothing is refused for it — the threshold decides.
            guard verifiesKeyType(signerPeer.data.textAt("key_type")) else { continue }
            // 0.8.3.29 §5.5 M4: `signature_verifies(root.content_hash, candidate, identity,
            // included)` per constituent (F159) — the count is of constituents for which ANY
            // candidate verifies.
            if signatureVerifies(target: target, signerID: signerHash, signer: signerPeer, included: included) {
                verified.append(signerHash)
            }
        }
        // §5.5 M6 (landed): "the local peer MUST be in the signer set AND have signed" —
        // a VERIFIED constituent whose identity's derived peer_id is the local one.
        let localSigned = verified.contains { h in resolve(h).flatMap { peerIDOf($0) } == localPeerID }
        guard localSigned else { return .invalid }
        return UInt64(verified.count) >= mg.threshold ? .valid : .invalid
    }

    // MARK: §5.5 chain walk

    /// resolve_fn lookups go through `included` first, then the content store
    /// (caller supplies the merged resolver).
    public typealias Resolver = (_ hash: [UInt8]) -> Entity?

    /// §5.5 collect_authority_chain: cap → root (parent == null). Returns the
    /// ordered chain, or nil on unreachable / too-deep (both fail closed).
    public static func collectChain(_ cap: Entity, resolve: Resolver, maxDepth: Int = 64) -> [Entity]? {
        var chain: [Entity] = []
        var current: Entity? = cap
        var depth = 0
        while let c = current {
            if depth > maxDepth { return nil }
            chain.append(c)
            guard let parentHash = c.data.bytesAt("parent") else { return chain } // root reached
            current = resolve(parentHash)
            if current == nil { return nil }                                       // unreachable
            depth += 1
        }
        return chain
    }

    /// core -H H1/H2: an entity is a capability only if it says so — its `type` is
    /// `system/capability/token`. The ONE type test the chain step (`verifyChainDetailed`), the
    /// stored-authority walk (`Peer.mintedUnderHolds`), `checkGrantCovers` and
    /// `authorityGrants` (§6.3's "not decodable as a capability") share.
    public static func isCapabilityToken(_ e: Entity) -> Bool { e.type == "system/capability/token" }

    /// What collecting a request's chain found (-41-B G7, -41-C G11).
    public enum Collection: Sendable {
        case chain([Entity])
        /// `ChainTooDeep` — 400 chain_depth_exceeded (§4.10(b)).
        case tooDeep
        /// `ChainUnreachable` — the chain step's linkage refusal, 403 capability_denied: a `parent`
        /// the request does not carry, or one that does not decode.
        case unreachable
        /// A `parent` under a format this peer does not run — 400 unsupported_content_hash_format.
        case unsupportedFormat
    }

    /// -41-B G7 (DRAFT 5/6) and -41-C G11 (DRAFT 5): a request's chain is collected ONCE, from
    /// the leaf, over what the request CARRIES (`included`) and from nowhere else — "a capability
    /// that is not carried and is named only by hash is not presented" (§6.5), and "that the
    /// content store holds it admits it for no one" (§6.8). The first failing link from the leaf
    /// decides: past the depth bound (`depth` counts delegations, a root alone being 0) →
    /// `.tooDeep`; a `parent` under an unrun format → `.unsupportedFormat` (G4: an address, never
    /// read as a miss); one that does not decode, or is not carried → `.unreachable`.
    /// BEFORE (until 2026-12-01): `chainExceedsDepth` / `collectChain` walked a snapshot of
    /// `included` ∪ the content store, so a leaf naming any held P answered 400 when the store
    /// held a chain 64 deep under P and 403 otherwise — one bit about the store, from a name.
    public static func collectCarried(_ cap: Entity, included: [HashKey: Entity], maxDepth: Int = 64) -> Collection {
        var chain: [Entity] = [cap]
        var current = cap
        var depth = 0
        while let parentHash = current.data.bytesAt("parent") {
            depth += 1
            if depth > maxDepth { return .tooDeep }
            switch hashRead(parentHash) {
            case .unrun: return .unsupportedFormat
            case .malformed, .zero, .wrongWidth: return .unreachable
            case .ok: break
            }
            guard let next = included[HashKey(parentHash)] else { return .unreachable }
            chain.append(next)
            current = next
        }
        return .chain(chain)
    }

    /// What `verifyChainDetailed` found. `verdict` is the STRUCTURAL answer (signatures,
    /// root, grantees, attenuation, caveats, M3/M4/M6): anything but `.allow` is final.
    /// `validity` (S-8) is reported, not applied, because S-5 pins the order: chain →
    /// scope and expiry → revocation. The caller applies it after its scope check.
    public struct ChainOutcome: Sendable, Equatable {
        public let verdict: Verdict
        /// The first link (leaf → root) S-8's predicate refuses, else `.valid`.
        public let validity: Validity
    }

    /// §5.5's M3-loop pass over one link's grants (0.8.4.11, K-08r-1): true iff some grant entry
    /// that is a map carries, in its `handlers` or `resources` scope (a map), an `include` or
    /// `exclude` text pattern that §5.4 `canonicalize` answers `neverMatch` for. `operations` and
    /// `peers` are id-scope and are NOT scanned (§5.4: the sentinel has no meaning there). A
    /// `grants` that is absent or not an array is no grants; a non-map entry or scope, a
    /// non-array `include`/`exclude`, and a non-text element are skipped (the text's
    /// `continue` / `or []` / `is a text string`) — each is refused elsewhere as unreadable.
    static func carriesUnmatchablePathPattern(_ link: Entity, localPeerID: String) -> Bool {
        guard let gs = link.data.arrayAt("grants") else { return false }
        for g in gs {
            guard case .map = g else { continue }
            for dim in ["handlers", "resources"] {
                guard let scope = g.mapValue(dim), case .map = scope else { continue }
                for key in ["include", "exclude"] {
                    for p in scope.mapValue(key)?.arrayValue ?? [] {
                        if let t = p.textValue, canonicalize(t, frame: localPeerID) == neverMatch { return true }
                    }
                }
            }
        }
        return false
    }

    /// §5.5 verify_capability_chain, with the post-0.8.3.25 rev 5/6 split of the answer
    /// (see `ChainOutcome`).
    /// `granterFrameFor` maps a cap to its granter's peer_id (§5.5a per-link frame).
    ///
    /// `rootPeerID` names the expected ROOT granter separately from the verifying
    /// peer, defaulting to `localPeerID`. §1.4's PD-2 presented-authority arm needs
    /// it: the credential it evaluates is minted by the TARGET peer, so root-trust is
    /// relaxed away from the local peer — and every other clause (per-link
    /// signatures, grantee resolution, temporal validity, attenuation, caveats) is
    /// unchanged. Parameterized rather than forked because a second copy of a chain
    /// walk is a second copy that drifts.
    ///
    /// A MULTI-SIGNATURE ROOT IS ONLY EVER VALID LOCALLY (§1.4, 0.8.2.19). When
    /// `rootPeerID != localPeerID` the quorum arm is REFUSED outright rather than
    /// verified: *minted by the target* means the target SOLELY minted it, and a
    /// K-of-N root is a GROUP's authority — its co-signers authorized it too.
    /// Verifying the quorum here and accepting it would let any one signer's target
    /// confer the whole group's grant, which is E3/F66's over-acceptance. §5.5's M6
    /// also requires the LOCAL peer to be a signer that has signed, so the quorum arm
    /// has no meaning in a foreign frame even on its own terms.
    ///
    /// THE ISSUER'S RECORD IS NOT READ HERE (0.8.3.34, §5.2 step 4b): it is `verify_request`'s
    /// own step, after scope, validity and revocation (`Peer.Deferred.noRecord`), so no earlier
    /// step's code depends on whether a record is held.
    /// BEFORE (2026-11-19 → 11-26, -K DRAFT 2 K2): root trust read it here, through
    /// `issuanceRecordHeld` / `chainMarked`, and answered at once — `capability_revoked` when a
    /// link carried a held marker, else `capability_denied` — ahead of scope and validity.
    ///
    /// AT A SENDER (`rootPeerID != localPeerID`, §1.4 PD-2 — reached only from
    /// `targetMintedPeersRelaxation`), every check that reads this peer's clock is the TARGET's
    /// (0.8.3.39, -37-A). The temporal verdicts are already reported, not applied, and that caller
    /// reads `verdict` alone; the one clock read that returned a structural deny was §5.7's
    /// `now + S` bound on `child_ttl`, which `checkDelegationCaveats(asSender:)` drops there.
    public static func verifyChainDetailed(
        _ cap: Entity, included: [HashKey: Entity], localPeerID: String, now: UInt64,
        resolve: Resolver, granterPeerID: (Entity) -> String?, rootPeerID: String? = nil,
        discardRecord: UInt64 = R_DISCARD_RECORD_MS
    ) -> ChainOutcome {
        let deny = ChainOutcome(verdict: .authzDeny(code: "capability_denied"), validity: .valid)
        let unrun = ChainOutcome(verdict: .unsupportedFormat, validity: .valid)
        let rootPeer = rootPeerID ?? localPeerID
        guard let chain = collectChain(cap, resolve: resolve) else { return deny }
        // core -H H1 (DRAFT 1, §5.5's M3 loop, its FIRST test): every collected entity — the
        // presented capability AND every parent fetched by hash — is a `system/capability/token`
        // `[MUST]`, or the chain is refused `403 capability_denied`, before the multi-granter
        // test, before any address is tested for its format, and before any signature. The
        // signature rule separates entities by type, inside the hashed bytes; this is where a
        // link's type is read. Every caller inherits it: `verify_request`'s chain step, §1.4's
        // presented-authority arm (`targetMintedPeersRelaxation`). (Stored authority, §6.5, is
        // re-read by `Peer.mintedUnderHolds`, which carries the same test per link.)
        // BEFORE (until 2026-12-07): no link's type was read here — a `primitive/any` carrying a
        // token's fields, signed by its "granter", verified as a delegation from that granter.
        if chain.contains(where: { !isCapabilityToken($0) }) { return deny }
        // core 0.8.4.13 §5.2 *The order* / §5.5's passes (-K K2): pass 1, over EVERY link, is the
        // structural tests — the type (above), M3 (here), a path-scope pattern canonicalizing to
        // `neverMatch` (below) — all `403 capability_denied`, before pass 2's format test of any
        // address. M3 is asked of every link that carries a multi-granter: root-only (no
        // `parent`), ≥ 2 signers, distinct, 2 ≤ threshold ≤ n (`multiSigStructure`).
        // BEFORE (until 2026-12-09): M3 ran inside the root check (`evaluateMultiSigRoot`) and the
        // per-link loop (off-root), both AFTER the format pass — so a leaf whose single granter is
        // under `0x02`, beneath a threshold-1 multi-granter root, answered 400
        // unsupported_content_hash_format where the structural pass answers 403.
        for link in chain {
            if let mg = multiGranter(of: link), !multiSigStructure(link, granter: mg) { return deny }
        }
        // K-08r-1 (0.8.4.11 §5.5's M3 loop, §5.4's rule): a link any of whose `handlers` or
        // `resources` patterns, include OR exclude, canonicalizes to `neverMatch` is an INVALID
        // capability, 403 `capability_denied` — with M3's structural checks, before any address
        // is tested for its format and before any signature, so every caller of this walk gets
        // it. Read in the LOCAL frame: whether a pattern canonicalizes to the sentinel does not
        // depend on the frame (`canonicalize` reaches it only on `./`, `../`, `*/`).
        // BEFORE (until 2026-12-08): the sentinel was read only by the matchers — an include
        // matched nothing and an exclude denied the dimension (`excludeIsUnmatchable`) — so a
        // grant entry whose dimensions no matcher read (the request asked for ANOTHER entry)
        // passed with an unmatchable `*/secret` exclude on it.
        if chain.contains(where: { carriesUnmatchablePathPattern($0, localPeerID: localPeerID) }) {
            return deny
        }
        // -41-B G4 (DRAFT 5–7): EVERY ADDRESS INSIDE THE CHAIN — each single-sig `granter`, each
        // `grantee`, and every listed signer of a multi-granter — under a format this peer does
        // not run is refused NAMED at the chain step, before anything in the chain is looked up,
        // COMPARED (a parent's `grantee` with its child's `granter`) or used for a frame (§5.5a
        // reads a link's granter). A test made where each happens to be read would answer by
        // the position of the defect: the leaf's attenuation reads its parent's granter, and
        // its linkage compares its parent's grantee, before the parent's own turn.
        // BEFORE (until 2026-12-01): an unrun address was a lookup miss or a mismatch, 403.
        for link in chain {
            if let mg = multiGranter(of: link) {
                if mg.signers.contains(where: { hashRead($0) == .unrun }) { return unrun }
            } else if let g = link.data.bytesAt("granter"), hashRead(g) == .unrun {
                return unrun
            }
            if let g = link.data.bytesAt("grantee"), hashRead(g) == .unrun { return unrun }
        }
        var validity = Validity.valid
        func note(_ link: Entity) {
            if validity == .valid { validity = linkValidity(link, now: now, r: discardRecord) }
        }

        // Root check (§5.5): a single-sig root's granter must resolve to a present
        // peer entity AND its peer_id must equal `rootPeer` (sole root authority);
        // a §3.6 M3 multi-sig root (root-only) instead passes K-of-N quorum
        // verification (M3 structure → grantee → M4 → M6), and only in the LOCAL frame.
        guard let root = chain.last else { return deny }
        if let mg = multiGranter(of: root) {
            guard rootPeer == localPeerID else { return deny }
            switch evaluateMultiSigRoot(root, granter: mg, included: included, localPeerID: localPeerID,
                                        resolve: resolve) {
            case .invalid: return deny
            case .unsupportedFormat: return unrun
            case .valid: break
            }
        } else {
            guard let rootGranter = root.data.bytesAt("granter"), resolve(rootGranter) != nil,
                  granterPeerID(root) == rootPeer else { return deny }
        }
        // The issuance record is NOT read here (0.8.3.34 §5.2 step 4b): `verifyRequestBody` reads
        // it after revocation. BEFORE (-K DRAFT 2, 2026-11-19 → 11-26) root trust read it, here.

        // 0.8.3.39 (-37-A): a foreign root is reached only from §1.4's sender.
        let asSender = rootPeer != localPeerID

        for i in 0..<chain.count {
            let current = chain[i]
            // §3.6 M3 multi-sig is ROOT-ONLY and is fully verified above (structure,
            // quorum signatures, grantee). A multi-sig token at the root is skipped here
            // but for S-13 and S-8 (per LINK); one anywhere but the chain root is rejected.
            if isMultiSig(current) {
                if i == chain.count - 1 {
                    // (Its caveats are read when a link is delegated from it — the child's turn,
                    // `checkDelegationCaveats` — never for its own use: core 0.8.4.13 §5.7 K1.)
                    note(current)
                    continue
                }
                return deny
            }
            // Signature (single-sig): find by target, verify signer == granter.
            // D-5's principle on every link (amendment DRAFT 2): ANY signature over the link by
            // its granter that verifies; other signatures over it are ignored, so the verdict
            // does not depend on `included`'s hash-table order. BEFORE: the first signature
            // over the link was taken and required to be the granter's.
            guard let granterHash = current.data.bytesAt("granter"),
                  let granter = resolve(granterHash) else { return deny }
            // core -L (0.8.4.14, §1.5 *Where this binds*, §5.5 `verify_capability_chain`): a
            // single-sig granter whose `key_type` this peer does not verify (§7.3) is `400
            // unsupported_key_type`, named at that link, before its signature is asked. (A chain
            // ROOT never reaches here with one: root trust denied it first, `peer_id_of` null.)
            // BEFORE (until 2026-12-10): the signature did not verify, `403 capability_denied`.
            // core -C Am. 9 row 69: a granter naming no `key_type` STRING verifies nothing — its
            // signature fails below, 403 capability_denied, never the named 400. PLANT P-69G: drop
            // `namesKeyType(granter) &&` -> KeyTypeTests row-69 granter rows red.
            if namesKeyType(granter), !verifiesKeyType(granter.data.textAt("key_type")) {
                return ChainOutcome(verdict: .unsupportedKeyType, validity: .valid)
            }
            // 0.8.3.29 §5.5: `signature_verifies(current.content_hash, current.granter, granter,
            // included)` (F159 — the single-sig link).
            guard signatureVerifies(target: current.contentHash ?? [], signerID: granterHash,
                                    signer: granter, included: included) else { return deny }

            // Grantee resolution (PR-3): per-link, MUST resolve to a present peer.
            guard let granteeHash = current.data.bytesAt("grantee"), resolve(granteeHash) != nil else {
                return ChainOutcome(verdict: .unresolvableGrantee, validity: .valid)
            }

            // CAP-6a FIRST — the range checks use `uintAt`, which cannot tell "absent"
            // from "present but not a uint"; that ambiguity is exactly the fail-open.
            if !temporalFieldsRepresentable(current) { return deny }
            // core 0.8.4.13 §5.7 (-K K1): an unknown key, or a malformed caveat, in a link's
            // `delegation_caveats` denies EVERY LINK DELEGATED FROM IT; "the carrier itself is not
            // denied for its own caveats. They are read when a link is delegated from it
            // (`check_delegation_caveats`)." So readability is asked of the PARENT at the child's
            // delegation step below (`checkDelegationCaveats`), never of a link for its own use.
            // BEFORE (S-13, post-0.8.3.25 rev 3 → 2026-12-09): asked of every link, the presented
            // one included, so a leaf carrying `{x: 1}` or `no_delegation: 1` was refused 403
            // although nothing was delegated from it.
            // S-8: the one validity predicate, recorded (S-5 orders it after scope) — §5.5's four
            // tests, the `created_at` test first (`linkValidity`), at EVERY link, the root included
            // (K-08l-1, core 0.8.4.11). The verdict is only RECORDED: a chain-step refusal on the
            // same link below (§5.7 outlives its parent) answers `capability_denied` first, and
            // scope answers before validity (§5.2's order governs the code emitted). `note` keeps
            // the first non-valid verdict, leaf first (§5.2 *The order*: the first failing test
            // decides; verdicts are never combined across links).
            // BEFORE (E6, 2026-12-08 → K-08l-1 the same day): the `created_at` test ran here for
            // delegated links only (`i < chain.count - 1`); the root — this arm and the multi-sig
            // arm above — got the interval alone. Before E6 it ran after attenuation, only when the
            // interval verdict was `.valid`.
            note(current)

            // Delegation (not for root).
            if i < chain.count - 1 {
                let parent = chain[i + 1]
                guard let parentGrantee = parent.data.bytesAt("grantee"),
                      parentGrantee.elementsEqual(granterHash) else { return deny }
                // §5.5a per-link frames. A single-granter link whose granter does not yield
                // a peer_id (§7.4: a key_type this peer does not verify) has NO frame, and
                // that is a refusal — never the local frame by default (D8 trace,
                // 2026-10-11: `?? localPeerID` here read an unresolvable granter's bare `*`
                // as THIS peer's namespace). A K-of-N root's frame is the local peer: M6
                // accepts it only at a listed signer that has signed (landed §5.5).
                func frame(_ link: Entity) -> String? {
                    isMultiSig(link) ? localPeerID : granterPeerID(link)
                }
                guard let childFrame = frame(current), let parentFrame = frame(parent) else { return deny }
                if !isAttenuated(child: current, parent: parent, childFrame: childFrame,
                                 parentFrame: parentFrame, localPeerID: localPeerID) {
                    return deny
                }
                // S-8 rev 7 (G-2): a FUTURE-DATED link — `created_at` later than `F + S` — is
                // the predicate's not-yet-valid arm applied to `created_at`: 403
                // `capability_not_yet_valid`, answered at the validity step (after scope),
                // never a structural `capability_denied`. BEFORE (2026-10-11): `return deny`.
                // Decided above by `note` (`linkValidity`'s first test), at every link (K-08l-1).
                if !checkDelegationCaveats(parent: parent, child: current, depth: i, now: now, asSender: asSender) { return deny }
            }
        }
        return ChainOutcome(verdict: .allow, validity: validity)
    }

    /// `verifyChainDetailed` folded to one verdict for callers that have no scope step
    /// between the chain and its validity (unit tests, PD-2's credential): structure,
    /// then S-8's code.
    public static func verifyChain(
        _ cap: Entity, included: [HashKey: Entity], localPeerID: String, now: UInt64,
        resolve: Resolver, granterPeerID: (Entity) -> String?, rootPeerID: String? = nil,
        discardRecord: UInt64 = R_DISCARD_RECORD_MS
    ) -> Verdict {
        let o = verifyChainDetailed(cap, included: included, localPeerID: localPeerID, now: now, resolve: resolve,
                                    granterPeerID: granterPeerID, rootPeerID: rootPeerID,
                                    discardRecord: discardRecord)
        guard o.verdict == .allow else { return o.verdict }
        if let code = o.validity.code { return .authzDeny(code: code) }
        return .allow
    }

    // MARK: §5.6 attenuation (per-side granter frame, §5.5a Amendment 1)

    public static func isAttenuated(child: Entity, parent: Entity, childFrame: String, parentFrame: String, localPeerID: String) -> Bool {
        let childGrants = grants(of: child), parentGrants = grants(of: parent)
        for cg in childGrants {
            if !grantCoveredBy(cg, parentGrants, childFrame: childFrame, parentFrame: parentFrame, localPeerID: localPeerID) { return false }
        }
        // §5.6 / S-8 (§5.7): a link whose `expires_at` is later than its parent's is refused
        // — compared exactly, two fields, no clock — and so is a link with NO `expires_at`
        // under a parent that has one: landed §5.6's nil-vs-finite rule ("the child is treated
        // as infinite … `is_attenuated` MUST return `false`"), which revision 14 S-8 states
        // stands unchanged. The chain walk answers it 403 capability_denied. BEFORE (rev-12
        // tree, revision 5's arm): an absent child expiry under a finite parent was ACCEPTED.
        // The parent's `created_at` is not compared (rev 5).
        if let pe = parent.data.uintAt("expires_at") {
            guard let ce = child.data.uintAt("expires_at"), ce <= pe else { return false }
        }
        return true
    }

    static func grantCoveredBy(_ child: GrantEntry, _ parents: [GrantEntry], childFrame: String, parentFrame: String, localPeerID: String) -> Bool {
        for p in parents where grantSubset(child, p, childFrame: childFrame, parentFrame: parentFrame, localPeerID: localPeerID) { return true }
        return false
    }

    /// §5.6 grant subset.
    ///
    /// §5.5a Amendment 1's per-link granter frames (`childFrame` / `parentFrame`)
    /// scope the **resource dimension ONLY**. handlers, operations and peers are
    /// compared in the LOCAL frame on both sides.
    ///
    /// Getting that wrong is invisible until the frames differ. This used to pass
    /// the granter frames to all four dimensions and default `peers` to them, which
    /// is identical behaviour whenever child and parent share a granter — every
    /// self-issued path — and wrong for exactly one case: a DELEGATED child cap,
    /// whose granter is the caller rather than this peer. There, a parent handler
    /// scope of `["*"]` canonicalized to `/<thisPeer>/*` while the child's
    /// `["system/capability"]` canonicalized to `/<callerPeer>/system/capability`,
    /// so a universal parent grant could not cover ANY child grant and every
    /// request presenting a delegated cap came back 403. It surfaced as three
    /// unrelated-looking capability failures (CAP-5, CAP-6, and CAP-6a's control
    /// losing its teeth), none of which is where the defect was.
    static func grantSubset(_ child: GrantEntry, _ parent: GrantEntry, childFrame: String, parentFrame: String, localPeerID: String) -> Bool {
        // Q-R R7 (2026-10-03): an unreadable scope on EITHER side fails the subset test, in
        // every dimension, `peers` by the whole `peers_scope_readable` — asked of the pair
        // before any dimension is compared. Never dropped and continued: an unreadable
        // CHILD grant is covered by no parent, so the link fails.
        guard child.wellFormed && parent.wellFormed else { return false }
        // `kind` follows §5.2's dimension table, not the frame: handlers/resources are
        // path-scope, operations/peers id-scope (F50, 0.8.2.16).
        if !scopeSubset(child.handlers, parent.handlers, childFrame: localPeerID, parentFrame: localPeerID, kind: .path) { return false }
        if !scopeSubset(child.operations, parent.operations, childFrame: localPeerID, parentFrame: localPeerID, kind: .id) { return false }
        if !scopeSubset(child.resources, parent.resources, childFrame: childFrame, parentFrame: parentFrame, kind: .path) { return false }
        let cp = child.peers ?? Scope(include: [localPeerID])
        let pp = parent.peers ?? Scope(include: [localPeerID])
        if !scopeSubset(cp, pp, childFrame: localPeerID, parentFrame: localPeerID, kind: .id) { return false }
        // Constraints and allowances default to {} and MUST be maps: a present non-map on
        // EITHER side fails the link, never reads as empty (§5.6, 0.8.3.23). Since 0.8.3.24
        // `wellFormed` (grant_readable) above already refuses it; this is §5.6's net.
        if !child.extrasWellTyped || !parent.extrasWellTyped { return false }
        // Constraint key retention + byte equality.
        for (k, v) in parent.constraints {
            guard let cv = child.constraints.first(where: { cborEqual($0.key, k) })?.value, cborEqual(cv, v) else { return false }
        }
        // Allowance key containment + byte equality.
        for (k, v) in child.allowances {
            guard let pv = parent.allowances.first(where: { cborEqual($0.key, k) })?.value, cborEqual(pv, v) else { return false }
        }
        return true
    }

    /// §5.6 scope_subset: each child include covered by some parent include; child
    /// inherits all parent excludes.
    ///
    /// TYPED BY SCOPE KIND, EXACTLY AS ITS SIBLING `matchesScope` IS (F50, ruled
    /// 0.8.2.16). §3.6's grammar binds the SCOPE TYPE, not one function: *"an
    /// implementation on the canonicalizing reading is non-conformant and MUST adopt the
    /// literal matcher."* F40 fixed `matchesScope` and left this one behind, and the two
    /// readings AGREE on every well-formed grant — which is why no hand-tried example
    /// found it. `entity-core-formalization` measured the disagreement on `lean`: 2 of 64
    /// include pairs and 2 of 64 exclude pairs, fail-CLOSED (`/tree/get` vs `*`,
    /// `*/apply` vs `*`), against 0 over a 16-pair control alphabet. Fail-closed here
    /// means an over-narrow delegation refusal rather than an over-grant — but the
    /// direction is not the point, the matcher is.
    ///
    /// `kind` is passed at EVERY call site with no default, because a default is how the
    /// next dimension inherits the wrong matcher silently, which is the original F40
    /// defect.
    ///
    /// On the PATH arm each side canonicalizes against ITS OWN granter frame (§5.5a). The
    /// ID arm takes no frame at all: an id pattern is a literal, and there is nothing to
    /// canonicalize it against.
    ///
    /// AN ILL-TYPED SCOPE ON EITHER SIDE FAILS THE LINK (M1 cohort rule, 2026-10-02; go and
    /// ocaml the same). `Scope.from` drops what it cannot keep, and a dropped parent EXCLUDE
    /// carves out nothing — so a parent `exclude: "delete"` used to admit a child
    /// `include: ["*"]` as a subset, fail-open across a delegation chain (driven: `.allow`
    /// in all four dimensions, at the chain walk and at the §6.2 mint check, both sides).
    /// Neither side is compared if it cannot be read. `AttenuationTests` is the gate.
    static func scopeSubset(_ child: Scope, _ parent: Scope, childFrame: String, parentFrame: String, kind: ScopeKind) -> Bool {
        guard child.wellFormed && parent.wellFormed else { return false }
        if kind == .id {
            for cp in child.include {
                if !parent.include.contains(where: { matchesIDPattern(cp, $0) }) { return false }
            }
            for pe in parent.exclude {
                if !child.exclude.contains(where: { matchesIDPattern(pe, $0) }) { return false }
            }
            return true
        }
        for cp in child.include {
            let cc = canonicalize(cp, frame: childFrame)
            if !parent.include.contains(where: { matchesPattern(cc, canonicalize($0, frame: parentFrame)) }) { return false }
        }
        for pe in parent.exclude {
            let cpe = canonicalize(pe, frame: parentFrame)
            let inherited = child.exclude.contains { matchesPattern(cpe, canonicalize($0, frame: childFrame)) }
            if !inherited { return false }
        }
        return true
    }

    // MARK: §5.7 delegation caveats

    /// S-8 (rev 5): under `max_delegation_ttl` a link with no `expires_at` is refused, and
    /// `child_ttl` is measured from `min(created_at, F + S)` — the delegator cannot buy
    /// lifetime by future-dating `created_at`.
    ///
    /// `asSender` (0.8.3.39, -37-A, §1.4 + §5.7): at a sender presenting a target-minted
    /// credential the `now + S` bound reads the sender's clock and is the TARGET's, so
    /// `child_ttl` is the link's own `expires_at − created_at`, which its bytes fix. A link with
    /// no `created_at` (required by the token type) fixes nothing and is refused, as before.
    /// BEFORE (until 2026-11-27): `min(created_at, F + S)` at the sender too, so a forward-dated
    /// link whose own lifetime is under the cap was refused there although the target admits it.
    static func checkDelegationCaveats(parent: Entity, child: Entity, depth: Int,
                                       now f: UInt64, s: UInt64 = SKEW_S_MS, asSender: Bool = false) -> Bool {
        // §5.7: "`check_delegation_caveats` says so before it reads any caveat" — an unknown key,
        // a non-map block or an ill-typed caveat in the PARENT's caveats denies this delegation
        // (the parent's own use is never judged by them: core 0.8.4.13, -K K1).
        if !delegationCaveatsReadable(parent) { return false }
        guard let caveats = parent.data.mapValue("delegation_caveats") else { return true }
        if case .some(true) = caveats.mapValue("no_delegation").flatMap(boolValue) { return false }
        if let maxDepth = caveats.uintAt("max_delegation_depth"), UInt64(depth) >= maxDepth { return false }
        if let maxTTL = caveats.uintAt("max_delegation_ttl") {
            guard let ea = child.data.uintAt("expires_at"), let ca = child.data.uintAt("created_at") else { return false }
            let (fs, of) = f.addingReportingOverflow(s)
            let from = (asSender || of) ? ca : min(ca, fs)
            if ea > from && ea - from > maxTTL { return false }
        }
        return true
    }

    /// What core 0.8.4.18 §5.7 `mint_caveats` returns (-N, with Am. 5): whether the chain denies,
    /// the least `max_delegation_ttl` in force (it clamps a lifetime and is never carried), and the
    /// `max_delegation_depth` a token minted under it carries (`nil`: no link carries one).
    public struct MintCarry: Sendable, Equatable {
        public var denied: Bool
        public var ttl: UInt64?
        public var depth: UInt64?

        /// The carried ttl as an expiry term at `createdAt` (request step 4's fourth term,
        /// register's rule-4 clamp, the handshake's): `nil` with no ttl in force, and dropped
        /// where the sum is not representable (§5.6 rule 3).
        public func ttlTerm(_ createdAt: UInt64) -> UInt64? { Capability.addTTL(createdAt, ttl) }
    }

    /// core 0.8.4.18 §5.7 `mint_caveats` (§6.2 *Mints at a caller's request* rule 4): a mint at a
    /// caller's request is judged as a delegation from the presented leaf. The minted authority is
    /// read as the leaf's child — created at `createdAt`, expiring at the ttl bound alone — and link
    /// `j` of `chain` (`[leaf, ..., root]`) is its parent at depth `j`, judged by
    /// `checkDelegationCaveats` (readability first). A denial carries depth 0 and keeps the ttl
    /// (Am. 5): a caller that does not refuse (a handshake; a mint whose grants are empty) takes
    /// what it carries. Admitted, the carried depth is the least `D_j - (j + 1)`, which no admitted
    /// link makes negative.
    /// OURS: where `createdAt + ttl` is not representable, the child's `expires_at` saturates at
    /// the largest uint rather than dropping out, so a huge `max_delegation_ttl` cannot deny through
    /// "no expires_at under a ttl caveat"; the mint's own term drops out (§5.6 rule 3), as `addTTL`
    /// does at each caller (`MintCarry.ttlTerm`).
    /// PLANTS P-N-OFF0 (D_j - j) / P-N-OFF2 (D_j - (j + 2)) / P-N-DEN0 (a denial carries no
    /// depth): `M1NTests`' "N U" rows red, counts in its header.
    public static func mintCaveats(_ chain: [Entity], now f: UInt64, createdAt: UInt64) -> MintCarry {
        func caveat(_ link: Entity, _ k: String) -> UInt64? {
            guard let c = link.data.mapValue("delegation_caveats"), case .map = c else { return nil }
            return c.uintAt(k)
        }
        let ttl = minDefined(chain.map { caveat($0, "max_delegation_ttl") })
        var fields: [(String, CBORValue)] = [("created_at", .uint(createdAt))]
        if let t = ttl { fields.append(("expires_at", .uint(addTTL(createdAt, t) ?? UInt64.max))) }
        let child = Entity(type: "system/capability/token", data: .textMap(fields))
        for (j, link) in chain.enumerated() where !checkDelegationCaveats(parent: link, child: child, depth: j, now: f) {
            return MintCarry(denied: true, ttl: ttl, depth: 0)
        }
        // admitted: j + 1 <= D_j at every link carrying one, so no term is negative
        let depth = minDefined(chain.enumerated().map { j, link in
            caveat(link, "max_delegation_depth").map { $0 - UInt64(j + 1) }
        })
        return MintCarry(denied: false, ttl: ttl, depth: depth)
    }

    /// S-8 (rev 5, §5.7; §5.5 *Validity*'s first test): a link — the root included — is not yet
    /// valid when its `created_at` is later than `F + S` (future-dated), whatever its `not_before`
    /// says. Read by `linkValidity` alone.
    static func futureDated(_ link: Entity, now f: UInt64, s: UInt64 = SKEW_S_MS) -> Bool {
        guard let ca = link.data.uintAt("created_at") else { return false }
        let (fs, of) = f.addingReportingOverflow(s)
        return !of && ca > fs
    }

    /// -41-A Z1 (DRAFT 6, §1.2): `ZERO_HASH` is the 33 bytes `0x00 ‖ 0x00×32`, recognized BY VALUE
    /// wherever the text names it, before any format test. No other byte string is the zero hash.
    public static let zeroHash: [UInt8] = [0x00] + [UInt8](repeating: 0, count: 32)

    /// How a `system/hash` value reads at a site that judges it (-41-A Z1/Z2, -41-B G4, -41-C
    /// G9–G11), in the one order every such site applies — `ZERO_HASH` by value first, then
    /// malformed wins over the format (§4.11): `.malformed` does not decode (empty, a truncated or
    /// non-minimal varint, a code with an empty digest); `.unrun` decodes under a code this peer
    /// does not run (it runs `0x00` only — `Wire.hashForm`, `supportedHashFormats`), whatever its
    /// length; `.wrongWidth` is `0x00` at a length other than 33; `.ok` a well-formed `0x00` hash.
    public enum HashRead: Sendable, Equatable { case ok, zero, malformed, unrun, wrongWidth }

    public static func hashRead(_ h: [UInt8]) -> HashRead {
        if h == zeroHash { return .zero }
        guard let (code, next) = try? Varint.decode(h, at: 0), next < h.count else { return .malformed }
        guard code == 0x00 else { return .unrun }
        return h.count == 33 ? .ok : .wrongWidth
    }

    /// A grantee/author field that is a WELL-FORMED, non-zero `system/hash`: a varint
    /// format code this peer verifies (§1.2: `0x00` → 32-byte digest, `0x01` → 48), the
    /// total length matching it, and not all zero. Used by B5 (post-0.8.3.25 rev 8, the
    /// leaf grantee matched before it is resolved): anything else is "absent, zero or not
    /// a well-formed hash" and answers 401 `unresolvable_grantee`.
    static func isWellFormedHash(_ h: [UInt8]) -> Bool {
        guard !h.isEmpty, !h.allSatisfy({ $0 == 0 }),
              let (code, next) = try? Varint.decode(h, at: 0) else { return false }
        let digest: Int
        switch code {
        case 0x00: digest = 32
        case 0x01: digest = 48
        default: return false
        }
        return h.count == next + digest
    }

    // MARK: signature verification

    /// §7.4 `peer_id_of(peer)` (0.8.3.1): the peer_id of a resolved `system/peer`,
    /// DERIVED from `(public_key, key_type)` and never read from a field. §3.5's type is
    /// `{public_key, key_type}` and carries no peer_id.
    ///
    /// `key_type` maps through §1.5's string → code table — and through the SAME table
    /// this peer verifies signatures with (§7.4: "a recovery narrower than that table
    /// does not fail — it binds a signature at a different path"). This peer verifies
    /// Ed25519 only, so the table is `{"ed25519" → 0x01}`; every other key_type,
    /// ABSENT included, has no peer_id here and answers `nil`. Each call site treats
    /// `nil` as an unresolvable entity: a root check DENIES, ingestion does NOT BIND.
    ///
    /// Until 2026-10-01 this read `public_key` alone and derived Ed25519 regardless of
    /// `key_type`, so the LOCAL key filed under `key_type: "ed448"` resolved as the
    /// local peer. `PeerIDOfTests` is the gate.
    public static func peerIDOf(_ peer: Entity) -> String? {
        guard let code = keyTypeCode(peer.data.textAt("key_type")) else { return nil }
        guard let pk = peer.data.bytesAt("public_key") else { return nil }
        switch code {
        case 0x01: return try? PeerID.fromEd25519(publicKey: pk).format()
        default: return nil
        }
    }

    /// §7.3 `verifies_key_type` (core -L, 0.8.4.14): this peer verifies the `key_type` — one
    /// §1.5's table lists, not Reserved, with a verifier here. Ed25519 only; an absent, unlisted
    /// or Reserved string, and every other allocated one, is not verified.
    static func verifiesKeyType(_ keyType: String?) -> Bool { keyTypeCode(keyType) != nil }

    /// core -C Am. 9 row 69 (§1.5 *Where this binds*, §5.2 step 2, §5.5's single-sig signature):
    /// "An identity entity that names no `key_type` string is not refused for its key type. It
    /// verifies nothing: `401` as an `author`, `403 capability_denied` as a granter." The named
    /// `400 unsupported_key_type` is asked only of an identity naming a `key_type` STRING.
    static func namesKeyType(_ peer: Entity) -> Bool { peer.data.textAt("key_type") != nil }

    /// §1.5's `key_type` string → code table, restricted to what this peer VERIFIES.
    static func keyTypeCode(_ keyType: String?) -> UInt64? {
        switch keyType {
        case "ed25519": return 0x01
        default: return nil
        }
    }

    /// Verify signature BYTES over `target` under the key of the EXPECTED signer `peer` (its
    /// `system/peer`), the verifier dispatched from its `key_type` (§7.3). post-0.8.3.30 C DRAFT 5
    /// §2 items 2 and 2a: "the fields locate; the math judges" and "the key is the expected
    /// signer's" — so this takes the hash being ASKED ABOUT and the bytes, and reads no field of
    /// any signature entity (`target`, `signer` and `algorithm` are outside what the bytes
    /// cover). A `key_type` this peer does not verify (absent included) verifies nothing. Strict
    /// (§7.3 item 7) through `Signing.verify`.
    ///
    /// BEFORE (DRAFT 2): `verifySignature(_ sig: Entity, by peer: Entity)`, which verified over
    /// the entity's own `target` field — a field a third party controls. Removed.
    public static func verifySignatureBytes(_ signature: [UInt8], over target: [UInt8], by peer: Entity) -> Bool {
        guard let pubkey = peer.data.bytesAt("public_key") else { return false }
        switch keyTypeCode(peer.data.textAt("key_type")) {
        case 0x01: return Signing.verify(publicKey: pubkey, message: target, signature: signature)
        default: return false
        }
    }

    /// §5.2 `signature_verifies(target, signer_id, signer, included)` (0.8.3.29 F159; post-0.8.3.29
    /// DRAFT 2 F160 item 1, the class rule `[MUST]`). EVERY check in this peer that a named signer
    /// signed a target, with the candidate signatures drawn from an envelope's `included`, IS this
    /// predicate: true when ANY `system/signature` in `included` whose `target` is `target` and
    /// whose `signer` is `signerID` verifies under `publicKey`. A candidate by another signer, over
    /// another target, or by this signer that does not verify is ignored; none verifying is false
    /// (fail-closed). Order-independent by construction — `included` is outside the signed root,
    /// so a check that SELECTED one candidate (by target, by signer, by position) and then judged
    /// it would let anyone who can add to `included` choose what is judged.
    ///
    /// post-0.8.3.30 C DRAFT 5 §2 item 2: in `included` "a reader finds candidates by `target` and
    /// `signer` and verifies each … over the hash it is asking about under the key of the signer it
    /// is asking about" — which is what this does (the `target`/`signer` equalities LOCATE; the
    /// bytes are verified over `target`, the asked hash, under `publicKey`, the expected key).
    ///
    /// A candidate's `algorithm` member is never read (`algorithm` is removed from
    /// `system/signature`, DRAFT 5 item 7a; a leftover member is MUST-ignored; F174). BEFORE: an `algorithm:` parameter made it a further condition on the
    /// candidate, which the session proof (§4.6 step 2) passed as its `key_type` — a third
    /// party could rewrite the unsigned field and turn a verifying proof into a refusal.
    ///
    /// The sites (F160 sweep, 2026-10-20): the request's own signature (§5.2 step 2,
    /// `Peer.verifyRequestBody`), every single-sig chain link (`verifyChainDetailed`), each
    /// multi-sig constituent counted at the root (`evaluateMultiSigRoot`), the session proof in
    /// both directions (§4.6 step 2 `PeerHandlers` connect handler; §4.7 `PeerClient`), and the
    /// response signature (§6.5's EXECUTE_RESPONSE arm, `Wire.responseSigned`, which the transport
    /// and the interop validator both call). This peer has no writer check (§5.5) and no
    /// `authenticate.grant` acceptance check (an offered grant is recorded, never verified here).
    public static func signatureVerifies(target: [UInt8], signerID: [UInt8], publicKey: [UInt8],
                                         included: [HashKey: Entity]) -> Bool {
        included.values.contains { e in
            guard e.type == "system/signature",
                  let t = e.data.bytesAt("target"), t.elementsEqual(target),
                  let s = e.data.bytesAt("signer"), s.elementsEqual(signerID),
                  let sb = e.data.bytesAt("signature") else { return false }
            return Signing.verify(publicKey: publicKey, message: target, signature: sb)
        }
    }

    /// `signatureVerifies` with the signer given as its `system/peer` entity (its `public_key`).
    public static func signatureVerifies(target: [UInt8], signerID: [UInt8], signer: Entity,
                                         included: [HashKey: Entity]) -> Bool {
        guard let pk = signer.data.bytesAt("public_key") else { return false }
        return signatureVerifies(target: target, signerID: signerID, publicKey: pk, included: included)
    }

    // MARK: helpers

    static func boolValue(_ v: CBORValue) -> Bool? { if case let .bool(b) = v { return b } else { return nil } }

    /// Byte-equality of two CBOR values via canonical re-encode (§5.6 bytes_equal).
    static func cborEqual(_ a: CBORValue, _ b: CBORValue) -> Bool {
        guard let ea = try? CBOR.encode(a), let eb = try? CBOR.encode(b) else { return a == b }
        return ea.elementsEqual(eb)
    }

    // ── §1.4 PD-2: outbound sub-dispatch authorization ───────────────────────

    /// Strip the §1.4 scheme and leading peer segment, answering the PEER-RELATIVE
    /// path.
    ///
    /// §1.4 admits three spellings of one address — `system/tree`,
    /// `/{peer}/system/tree` and `entity://{peer}/system/tree` — and §1.4's PD-2
    /// block requires Dimension 1's handler pattern to be the target uri's
    /// peer-relative path, because a grant names HANDLERS and a handler pattern never
    /// carries a peer segment. Matching a grant against the absolute or schemed form
    /// matches nothing, silently, which reads at the wire as an authority refusal.
    ///
    /// The first segment is dropped ONLY when it is a peer_id. A peer-relative
    /// `system/protocol/connect` must not lose `system` — the standing defect on
    /// `smalltalk` and `forth`, where an unconditional strip made every self-minted
    /// grant unusable while the handshake stayed green.
    public static func peerRelativeOf(_ uri: String) -> String {
        let p = normalizeURI(uri)
        guard p.hasPrefix("/") else { return p }
        var segs = p.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard segs.count >= 2, segs[0].isEmpty else { return p }
        segs.removeFirst()                       // the leading ""
        if let first = segs.first, isPeerID(first) { segs.removeFirst() }
        return segs.joined(separator: "/")
    }

    /// Store key of a handler's OWN grant (§6.8:
    /// `system/capability/grants/{pattern}`), tolerant of the pattern arriving
    /// absolute or peer-relative.
    ///
    /// §6.6's tree walk answers an ABSOLUTE pattern because store keys are absolute,
    /// while the grant path is built from the PEER-RELATIVE one. The two are one
    /// segment apart and concatenating the wrong one yields a doubled peer segment
    /// whose lookup misses — which fails closed as "no handler grant" and is
    /// indistinguishable, at the wire, from a genuine authority refusal.
    public static func grantPath(localPeerID: String, pattern: String) -> String {
        let prefix = "/" + localPeerID + "/"
        let rel = pattern.hasPrefix(prefix) ? String(pattern.dropFirst(prefix.count)) : pattern
        return "/" + localPeerID + "/system/capability/grants/" + rel
    }

    /// Decide whether a presented credential is PRESENTED AUTHORITY (§1.4 PD-2 as amended by
    /// post-0.8.3.33 -I DRAFT 1, I1) and, if it is, answer the scope Dimension 4 relaxes to:
    /// THE TARGET, and only the target. `nil` relaxes nothing.
    ///
    /// -I keeps exactly three clauses, all of them about the credential's ORIGIN, which the
    /// sender can decide alone:
    ///
    /// * the CHAIN VERIFIES (§5.5's signature and attenuation walk): every link's signature
    ///   by its granter, grantee resolution, parent linkage, and `grant_subset` between links
    ///   — so an UNREADABLE grant on a delegated CHILD link still fails attenuation (§3.6
    ///   rule 2 inside `grantSubset`) and the credential is not presented authority;
    /// * the ROOT is a SINGLE-signature root whose `granter` is the TARGET (`verifyChain`
    ///   refuses the K-of-N arm in a foreign frame — 0.8.2.19's multi-signature rule stands);
    /// * the LEAF `grantee` is this peer.
    ///
    /// "The sender MUST NOT refuse a credential that passes them on its own `handlers`,
    /// `operations`, `peers` or `resources`, its expiry, or its revocation." So, against the
    /// code this replaces: the chain's VALIDITY (S-8: expired / not yet valid) is no longer
    /// read — `verifyChainDetailed`'s structural verdict alone; REVOCATION is no longer read
    /// (the `isRevoked` input is deleted); and the credential's own GRANTS are no longer read
    /// at all — not their coverage, and not their readability (`wellFormed`), so a single
    /// target-minted grant whose `peers` or `constraints` is unreadable is SENT, and the target
    /// decides. BEFORE (0.8.3.33): valid + not revoked + `grants.first.wellFormed`, relaxing to
    /// the credential's own `peers` scope (default: the target).
    public static func targetMintedPeersRelaxation(
        _ cred: Entity, included: [HashKey: Entity], localPeerID: String, targetPeerID: String,
        now: UInt64, resolve: Resolver, granterPeerID: (Entity) -> String?
    ) -> Scope? {
        // Nothing to relax — the default already covers this peer. Treating a
        // self-targeted credential as a relaxation would make the exemption reachable
        // with no foreign mint at all.
        guard targetPeerID != localPeerID else { return nil }
        // -I §6: "the root-trust rule, in the target's frame" — the issuance record (§5.2 step
        // 4b) is the target's to check on arrival; `verifyChainDetailed` never reads it. The
        // walk runs its byte-fixed half only here (0.8.3.39, -37-A): `rootPeerID` = the target
        // makes it the sender's, and only `verdict` is read, never `validity`.
        guard verifyChainDetailed(cred, included: included, localPeerID: localPeerID, now: now,
                                  resolve: resolve, granterPeerID: granterPeerID,
                                  rootPeerID: targetPeerID).verdict == .allow else { return nil }
        guard let granteeHash = cred.data.bytesAt("grantee"), let grantee = resolve(granteeHash),
              peerIDOf(grantee) == localPeerID else { return nil }
        return Scope(include: [targetPeerID])
    }

    /// §1.4's PD-2 gate: `check_permission` run before a locally-originated
    /// sub-dispatch LEAVES the peer, with all four dimensions applied.
    ///
    /// ONE GATE AND ONE EXEMPTION, in §1.4's own words:
    ///
    /// * the EXECUTING HANDLER'S GRANT decides all four dimensions (§6.8), evaluated
    ///   in the LOCAL frame, with Dimension 1's pattern the target uri's
    ///   PEER-RELATIVE path;
    /// * a valid capability MINTED BY THE TARGET PEER naming this peer as `grantee`
    ///   relaxes Dimension 4 (`peers`) AND ONLY DIMENSION 4, to the TARGET (-I I1: "What the
    ///   credential covers is the target's to decide, on arrival").
    ///
    /// *"The target answers WHERE; the handler's grant answers WHAT."* A credential
    /// is NOT a grant: with no handler grant there is nothing to supply Dimensions
    /// 1-3, so the sub-dispatch is refused however good the credential is. That is the
    /// COMPOSE, and the BYPASS it is distinguished from is a peer that treats the
    /// credential as a standalone authorizer and steers past its own grant — §6.8's
    /// confused-deputy substitution. Both obvious vectors agree under either reading
    /// (sources agree -> allow, no source -> refuse), so the only input that separates
    /// them is a VALID credential presented to a handler whose own grant does NOT
    /// cover the request, which MUST refuse.
    ///
    /// A credential failing any verification clause relaxes NOTHING and the handler
    /// grant gates unrelaxed — it does not turn the verdict into an error.
    ///
    /// `targetPeerID` is supplied by the caller rather than derived here: on the §6.11
    /// reentry seam the uri may be PEER-RELATIVE and the destination is the
    /// connection's remote, so `extractPeer(uri, local)` would answer the LOCAL peer
    /// and Dimension 4 would pass vacuously on the default `{include: [local]}` — the
    /// exemption would then never be exercised and a bypass would read as a compose.
    ///
    /// `cred == nil` is the ambient arm: Dimension 4 is decided by the handler's grant
    /// alone.
    public static func checkOutboundSubDispatch(
        localPeerID: String, targetPeerID: String, handlerPattern: String, operation: String,
        handlerGrant: Entity, resource: ResourceTarget, cred: Entity?,
        included: [HashKey: Entity], now: UInt64, resolve: Resolver,
        granterPeerID: (Entity) -> String?
    ) -> Bool {
        // Computed FIRST and consulted LAST, so no credential can stand in for 1-3.
        let relaxTo: Scope? = cred.flatMap {
            targetMintedPeersRelaxation($0, included: included, localPeerID: localPeerID,
                                        targetPeerID: targetPeerID, now: now, resolve: resolve,
                                        granterPeerID: granterPeerID)
        }
        for g in grants(of: handlerGrant) {
            guard g.wellFormed else { continue }   // ill-typed in any dimension: satisfies nothing
            guard matchesScope(handlerPattern, g.handlers, frame: localPeerID, kind: .path) else { continue }
            guard matchesScope(operation, g.operations, frame: localPeerID, kind: .id) else { continue }
            guard checkResourceScope(resource, g.resources, localPeerID: localPeerID,
                                     granterFrame: localPeerID) else { continue }
            // Dimension 4. §5.2's default for an absent `peers` scope is
            // {include: [local_peer_id]}, so a foreign target fails unless this grant
            // names it or a target-minted credential relaxes it.
            //
            // Every `peers` matcher runs the same three §5.2 steps (0.8.3.21) — the
            // grant's own scope and the credential's relaxation alike. A null relaxation
            // relaxes nothing; an unreadable one relaxes nothing either.
            let peers = g.peers ?? Scope(include: [localPeerID])
            if peersMatch(targetPeerID, peers, localPeerID: localPeerID) { return true }
            if let r = relaxTo, peersMatch(targetPeerID, r, localPeerID: localPeerID) { return true }
        }
        return false
    }
}
