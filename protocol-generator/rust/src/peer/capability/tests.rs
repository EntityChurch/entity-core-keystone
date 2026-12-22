//! Unit checks on the §5 core that the wire cannot isolate. The wire behaviour is
//! measured by the oracle census; these pin the pieces a refactor could silently move.

use super::*;
use crate::peer::model;

fn token(fields: Vec<(&str, Value)>) -> Entity {
    Entity::make("system/capability/token", model::map(fields))
}

#[test]
fn validity_is_one_predicate_on_the_verifiers_clock() {
    let now = 1_800_000_000_000u64;
    let t = |nb: Option<u64>, cr: Option<u64>, ex: Option<u64>| {
        let mut f = vec![];
        if let Some(v) = nb {
            f.push(("not_before", Value::UInt(v)));
        }
        if let Some(v) = cr {
            f.push(("created_at", Value::UInt(v)));
        }
        if let Some(v) = ex {
            f.push(("expires_at", Value::UInt(v)));
        }
        validity_verdict(&token(f), now)
    };
    assert_eq!(t(None, Some(now), None), V::Allow);
    assert_eq!(t(None, Some(now + VALIDITY_SKEW_MS + 1), None), V::NotYetValid);
    assert_eq!(t(None, Some(now + VALIDITY_SKEW_MS), None), V::Allow, "start - S <= F");
    assert_eq!(t(None, Some(now - 100_000), Some(now - VALIDITY_SKEW_MS)), V::Expired, "F >= end + S");
    assert_eq!(t(None, Some(now - 100_000), Some(now - VALIDITY_SKEW_MS + 1)), V::Allow);
    assert_eq!(t(Some(now + 5), Some(now - 10), Some(now + 5)), V::Expired, "an empty interval");
    assert_eq!(t(Some(now + 3_600_000), Some(now - 10), None), V::NotYetValid, "not_before wins over created_at");
}

#[test]
fn patterns_and_scopes() {
    assert!(matches_pattern("/p/system/type/x", "/p/system/type/*"));
    assert!(!matches_pattern("/p/system/typex", "/p/system/type/*"));
    assert!(matches_pattern("/p/system/type/x", "/*/system/type/*"));
    assert!(matches_pattern("/p/a", "*"));
    assert!(!matches_pattern(NEVER_MATCH, "*"));
    assert_eq!(canonicalize("L", "a/b").as_deref(), Some("/L/a/b"));
    assert_eq!(canonicalize("L", "entity://P/a").as_deref(), Some("/P/a"));
    assert_eq!(canonicalize("L", "../a"), None);
    assert_eq!(canonicalize("L", "*/a"), None);
    let s = parse_scope(&model::map(vec![("include", model::text_array(&["a/*"])), ("exclude", model::text_array(&["a/x"]))]));
    assert!(matches_scope("L", "a/y", &s, Kind::Path));
    assert!(!matches_scope("L", "a/x", &s, Kind::Path));
    let ill = parse_scope(&model::map(vec![("include", Value::UInt(1))]));
    assert!(ill.ill);
    let unmatchable = parse_scope(&model::map(vec![("include", model::text_array(&["*"])), ("exclude", model::text_array(&["../x"]))]));
    assert!(!matches_scope("L", "a/y", &unmatchable, Kind::Path), "an unmatchable exclude voids the scope");
}

#[test]
fn effective_targets_keep_the_two_empties_apart() {
    let exec = |r: Option<Value>| {
        let mut f = vec![("uri", model::text("system/tree"))];
        if let Some(r) = r {
            f.push(("resource", r));
        }
        Entity::make("system/protocol/execute", model::map(f))
    };
    assert_eq!(effective_targets("L", &exec(None)), None);
    let excluded = model::map(vec![("targets", model::text_array(&["a/x"])), ("exclude", model::text_array(&["a/*"]))]);
    assert_eq!(effective_targets("L", &exec(Some(excluded))), Some(vec![]));
    let kept = model::map(vec![("targets", model::text_array(&["entity://P/a", "b"]))]);
    assert_eq!(effective_targets("L", &exec(Some(kept))), Some(vec!["/P/a".to_string(), "b".to_string()]));
}

#[test]
fn path_rules_and_peer_id_forms() {
    assert!(!path_rules_hold("/a//b"));
    assert!(!path_rules_hold("/a/\u{1}b"));
    assert!(!path_rules_hold("/a/\u{7f}b"));
    assert!(path_rules_hold("/a/\u{85}b"));
    let pid = crate::peer::identity::peer_id_of_pubkey(&[7u8; 32]);
    assert!(is_canonical_peer_id(&pid));
    let wrong_len = crate::peer_id::format(0x01, 0x00, &[7u8; 33]);
    assert!(!is_canonical_peer_id(&wrong_len) && peer_id_decodes(&wrong_len));
    assert!(valid_absolute_path(&format!("/{pid}/a")));
    assert!(!valid_absolute_path(&format!("/{wrong_len}/a")));
}

#[test]
fn caveats_must_be_a_map_of_known_typed_keys() {
    let l = |c: Value| token(vec![("delegation_caveats", c)]);
    assert!(delegation_caveats_readable(&l(Value::Null)));
    assert!(delegation_caveats_readable(&l(model::map(vec![("no_delegation", Value::Bool(true))]))));
    assert!(!delegation_caveats_readable(&l(model::map(vec![("no_delegation", Value::UInt(1))]))));
    assert!(!delegation_caveats_readable(&l(model::map(vec![("unknown", Value::UInt(1))]))));
    assert!(!delegation_caveats_readable(&l(Value::UInt(7))));
}

// ════════════════════════════════════════════════════════════════════════════
// RESTORED at 0.8.4.11 — unit tests the `0.8.2.31 → 0.8.4.11` rewrite of this module
// deleted. Each rule was re-read in `spec-data/v0.8.4.11/ENTITY-CORE-PROTOCOL.md` and
// still holds; each test is re-expressed against the CURRENT API and asserts the SAME
// behaviour it did, with no change to `capability.rs`. Arms whose rule changed or is not
// in the 0.8.4.11 text were NOT restored, and are named where they used to stand.
// ════════════════════════════════════════════════════════════════════════════

use crate::peer::identity::Identity;

fn included_of(cap: &Entity, extra: &[Entity]) -> Included {
    let mut inc = Included::new();
    for e in std::iter::once(cap).chain(extra.iter()) {
        inc.insert(e.hash.clone(), e.clone());
    }
    inc
}

// ── §3.6 multi-signature K-of-N — ACCEPT path + invariant deny flips ─────────
//
// The oracle's `multisig` category is rejection-heavy (a malformed quorum is 403), which
// a fail-closed peer passes vacuously. The direction it does NOT cover: a real 2-of-3
// root (one signer = the local peer) with a threshold of valid signatures over the cap's
// content_hash MUST be ALLOWed — and each M3/M4/M6 flip MUST deny (§3.6 M3; §5.5's root
// check and M4 signature branch).

/// A `system/capability/token` with a multi-sig granter descriptor.
fn mk_multi_cap(grantee_hash: &[u8], signers: &[Vec<u8>], threshold: u64, parent: Option<&[u8]>) -> Entity {
    let mut f = vec![
        ("granter", multi_granter_value(signers, threshold)),
        ("grantee", model::bytes(grantee_hash)),
        ("grants", Value::Array(vec![])),
    ];
    if let Some(p) = parent {
        f.push(("parent", model::bytes(p)));
    }
    token(f)
}

/// §5.5 `verify_capability_chain` in the LOCAL frame over the cap + `extra`.
fn verify_local(local_peer: &str, cap: &Entity, extra: &[Entity]) -> V {
    verify_capability_chain(local_peer, &Store::new(), cap, &included_of(cap, extra))
}

#[test]
fn multisig_k_of_n_accept_and_deny_flips() {
    let id1 = Identity::of_seed([1u8; 32]);
    let id2 = Identity::of_seed([2u8; 32]);
    let id3 = Identity::of_seed([3u8; 32]);
    let local = id1.peer_id.clone();
    let signers = vec![id1.identity_hash.clone(), id2.identity_hash.clone(), id3.identity_hash.clone()];
    let peers = || vec![id1.peer_entity.clone(), id2.peer_entity.clone(), id3.peer_entity.clone()];

    // valid 2-of-3, local in quorum, 2 valid sigs → Allow
    {
        let cap = mk_multi_cap(&id1.identity_hash, &signers, 2, None);
        let mut extra = peers();
        extra.extend([id1.sign_entity(&cap), id2.sign_entity(&cap)]);
        assert_eq!(verify_local(&local, &cap, &extra), V::Allow);
    }

    // only 1 valid sig (< threshold) → Deny (M4)
    {
        let cap = mk_multi_cap(&id1.identity_hash, &signers, 2, None);
        let mut extra = peers();
        extra.push(id1.sign_entity(&cap));
        assert_eq!(verify_local(&local, &cap, &extra), V::AuthzDeny);
    }

    // a duplicate signature from one signer does NOT inflate the count → Deny (M4). The
    // two copies are byte-identical (Ed25519 is deterministic), so `included` keyed on
    // content_hash holds ONE — the count is per SIGNER either way.
    {
        let cap = mk_multi_cap(&id1.identity_hash, &signers, 2, None);
        let s1 = id1.sign_entity(&cap);
        let mut extra = peers();
        extra.extend([s1.clone(), s1]);
        assert_eq!(verify_local(&local, &cap, &extra), V::AuthzDeny);
    }

    // local peer not among the signers → Deny (M6)
    {
        let two = vec![id2.identity_hash.clone(), id3.identity_hash.clone()];
        let cap = mk_multi_cap(&id1.identity_hash, &two, 2, None);
        let extra = vec![
            id1.peer_entity.clone(),
            id2.peer_entity.clone(),
            id3.peer_entity.clone(),
            id2.sign_entity(&cap),
            id3.sign_entity(&cap),
        ];
        assert_eq!(verify_local(&local, &cap, &extra), V::AuthzDeny);
    }

    // threshold = 1 (M3 structure) → Deny even with valid sigs (precedence)
    {
        let cap = mk_multi_cap(&id1.identity_hash, &signers, 1, None);
        let mut extra = peers();
        extra.extend([id1.sign_entity(&cap), id2.sign_entity(&cap)]);
        assert_eq!(verify_local(&local, &cap, &extra), V::AuthzDeny);
    }

    // duplicate signers (M3 structure) → Deny
    {
        let dup = vec![id1.identity_hash.clone(), id1.identity_hash.clone()];
        let cap = mk_multi_cap(&id1.identity_hash, &dup, 2, None);
        let extra = vec![id1.peer_entity.clone(), id1.sign_entity(&cap)];
        assert_eq!(verify_local(&local, &cap, &extra), V::AuthzDeny);
    }

    // multi-sig off-root → Deny (M3 root-only): a multi-sig child of a multi-sig root.
    {
        let parent = mk_multi_cap(&id1.identity_hash, &signers, 2, None);
        let child = mk_multi_cap(&id1.identity_hash, &signers, 2, Some(&parent.hash));
        let mut extra = peers();
        extra.extend([
            id1.sign_entity(&parent),
            id2.sign_entity(&parent),
            id1.sign_entity(&child),
            id2.sign_entity(&child),
            parent,
        ]);
        assert_eq!(verify_local(&local, &child, &extra), V::AuthzDeny);
    }
}

/// §3.6: *"Single-sig caps verify identically to before — this is a strict superset."*
#[test]
fn single_sig_root_is_strict_superset() {
    let id1 = Identity::of_seed([1u8; 32]);
    let local = id1.peer_id.clone();
    let cap = token(vec![
        ("granter", model::bytes(&id1.identity_hash)),
        ("grantee", model::bytes(&id1.identity_hash)),
        ("grants", Value::Array(vec![])),
    ]);
    let extra = vec![id1.peer_entity.clone(), id1.sign_entity(&cap)];
    assert_eq!(verify_local(&local, &cap, &extra), V::Allow);
}

// ── §5.4 matches_pattern / canonicalize ──────────────────────────────────────

#[test]
fn pattern_matching_5_4() {
    assert!(matches_pattern("/p/system/tree", "*"));
    assert!(matches_pattern("/p/system/tree/x", "/p/system/tree/*"));
    assert!(matches_pattern("/p/a/b", "/*/a/b"));
    assert!(!matches_pattern("/p/a/b", "/p/a/c"));
}

#[test]
fn canonicalize_peer_relative() {
    assert_eq!(canonicalize("peerX", "system/tree").as_deref(), Some("/peerX/system/tree"));
    assert_eq!(canonicalize("peerX", "/peerX/system/tree").as_deref(), Some("/peerX/system/tree"));
}

// ── §5.2 typed scope matching (F40) — ACCEPT path ─────────────────────────────
//
// A rejection-only probe lets a uniformly-canonicalizing peer pass, so the accept
// direction is the peer's own to cover (§5.2 *id-scope pattern grammar*). Case ids mirror
// `protocol-generator/shared/scope-matching/id-scope-vectors.json` — this crate is
// dep-minimized (no JSON parser), so the cases are transcribed rather than loaded; keep
// the ids greppable so drift against the shared file is findable.

const F40_LOCAL: &str = "12D3KooWLocalPeerIdExampleAAAAAAAAAAAAAAAAAAAA";
const F40_REMOTE: &str = "12D3KooWRemotePeerIdExampleBBBBBBBBBBBBBBBBBBB";

fn f40_scope(incl: &[&str], excl: &[&str]) -> Scope {
    Scope {
        incl: incl.iter().map(|s| s.to_string()).collect(),
        excl: excl.iter().map(|s| s.to_string()).collect(),
        ill: false,
    }
}

#[test]
fn f40_id_scope_cases() {
    let qualified = format!("/{F40_LOCAL}/get");
    let peer_qualified = format!("/*/{F40_REMOTE}");
    // (case id, value, include, exclude, expect)
    let cases: &[(&str, &str, &[&str], &[&str], bool)] = &[
        ("id.exact.hit", "get", &["get"], &[], true),
        ("id.exact.miss", "put", &["get"], &[], false),
        ("id.star", "get", &["*"], &[], true),
        ("id.prefix.hit", "compute/apply", &["compute/*"], &[], true),
        ("id.prefix.miss", "computex/apply", &["compute/*"], &[], false),
        ("id.prefix.no_bare_parent", "compute", &["compute/*"], &[], false),
        ("id.pathform.universal_prefix", "get", &["/*/get"], &[], false),
        ("id.pathform.local_qualified", "get", &[&qualified], &[], false),
        ("id.pathform.absolute", "get", &["/get"], &[], false),
        ("id.peers.exact", F40_REMOTE, &[F40_REMOTE], &[], true),
        ("id.peers.star", F40_REMOTE, &["*"], &[], true),
        ("id.peers.other", F40_REMOTE, &[F40_LOCAL], &[], false),
        ("id.peers.pathform.all", F40_REMOTE, &["/*/*"], &[], false),
        ("id.peers.pathform.qualified", F40_REMOTE, &[&peer_qualified], &[], false),
        ("id.literal.pathform.self", "/*/get", &["/*/get"], &[], true),
        ("id.exclude.exact", "get", &["*"], &["get"], false),
        // The discriminator: DENIES on the canonicalizing reading, ALLOWS here.
        ("id.exclude.pathform", "get", &["*"], &["/*/get"], true),
        ("id.exclude.peers.pathform", F40_REMOTE, &["*"], &["/*/*"], true),
        ("id.exclude.prefix", "compute/apply", &["*"], &["compute/*"], false),
    ];
    for (id, value, incl, excl, expect) in cases {
        let got = matches_scope(F40_LOCAL, value, &f40_scope(incl, excl), Kind::Id);
        assert_eq!(got, *expect, "{id}: expected {expect}, got {got}");
    }
}

#[test]
fn f40_path_scope_still_canonicalizes() {
    // The control half: without these, "the fix" would read as a blanket removal of
    // canonicalization rather than a split.
    let cases: &[(&str, &str, &[&str], &[&str], bool)] = &[
        ("path.relative.include", "system/tree", &["system/tree"], &[], true),
        ("path.universal.include", "system/tree", &["/*/system/tree"], &[], true),
        ("path.subtree.include", "system/type/a", &["system/type/*"], &[], true),
        ("path.exclude.universal", "system/tree", &["*"], &["/*/system/tree"], false),
    ];
    for (id, value, incl, excl, expect) in cases {
        let got = matches_scope(F40_LOCAL, value, &f40_scope(incl, excl), Kind::Path);
        assert_eq!(got, *expect, "{id}: expected {expect}, got {got}");
    }
}

// ── §5.2 / §5.4 — the NEVER_MATCH sentinel is scoped to PATH-SCOPE ────────────

/// §5.4: *"It does NOT reach `operations` or `peers` `[MUST]`."* §5.2 `matches_scope`:
/// the unmatchable-exclude arm is `if dimension_type == "system/capability/path-scope"`.
/// `*/apply` is an ordinary namespaced operation name that PATH-canonicalizes to the
/// sentinel, so on an unscoped reading it denies the whole dimension. The path-scope
/// cases prove a SPLIT, not a removal.
#[test]
fn sentinel_is_path_scope_only() {
    assert!(
        matches_scope(F40_LOCAL, "get", &f40_scope(&["*"], &["*/apply"]), Kind::Id),
        "id-scope: a path-unmatchable exclude must not deny the dimension"
    );
    assert!(
        matches_scope(F40_LOCAL, F40_LOCAL, &f40_scope(&["*"], &["../nope"]), Kind::Id),
        "id-scope peers: a path-unmatchable exclude must not deny the dimension"
    );
    assert!(
        !matches_scope(F40_LOCAL, "system/tree", &f40_scope(&["*"], &["../nope"]), Kind::Path),
        "path-scope: an unmatchable exclude must still deny"
    );
    assert!(
        matches_scope(F40_LOCAL, "system/tree", &f40_scope(&["*"], &["system/secret"]), Kind::Path),
        "path-scope: an ordinary exclude must not deny an unrelated value"
    );
}

// ── §5.6 — `scope_subset` is typed by scope kind ──────────────────────────────

/// §5.6 `scope_subset`: *"DISPATCHES ON SCOPE TYPE, exactly as matches_scope does …
/// Canonicalizing an id dimension here widens authority DOWN A DELEGATION CHAIN."*
#[test]
fn scope_subset_is_typed_by_scope_kind() {
    let child = f40_scope(&["*"], &["*/apply"]);
    let parent = f40_scope(&["*"], &["*/apply"]);
    // ID: `*/apply` is a literal on both sides and inherits itself.
    assert!(
        scope_subset(F40_LOCAL, F40_LOCAL, &child, &parent, Kind::Id),
        "id-scope: a literal parent exclude is inherited by the identical child exclude"
    );
    // PATH: the same pair canonicalizes to NEVER_MATCH on both sides, and NEVER_MATCH
    // matches nothing in EITHER operand (§5.4) — so the parent exclude is NOT inherited.
    assert!(
        !scope_subset(F40_LOCAL, F40_LOCAL, &child, &parent, Kind::Path),
        "path-scope: an unmatchable pattern is not inherited by itself (§5.4)"
    );
    let narrow = f40_scope(&["compute/apply"], &[]);
    let wide = f40_scope(&["compute/*"], &[]);
    assert!(
        scope_subset(F40_LOCAL, F40_LOCAL, &narrow, &wide, Kind::Id),
        "id-scope: a segment-prefix parent include covers a concrete child include"
    );
    let child_bare = f40_scope(&["get"], &[]);
    let parent_pathform = f40_scope(&["/*/get"], &[]);
    assert!(
        !scope_subset(F40_LOCAL, F40_LOCAL, &child_bare, &parent_pathform, Kind::Id),
        "id-scope: `/*/get` is a LITERAL parent include and does not cover the bare `get`"
    );
    assert!(
        scope_subset(F40_LOCAL, F40_LOCAL, &child_bare, &parent_pathform, Kind::Path),
        "path-scope control: the same pair IS a subset once both sides canonicalize"
    );
}

// ── §5.2 effective_targets / §3.3's two empties ───────────────────────────────

/// NOT restored from the pre-rewrite test of this name:
/// - *an unmatchable caller exclude is fail-OPEN* — RULE CHANGED: §5.2 `effective_targets`
///   and §5.4's consumer table now read *"An unmatchable caller exclude entry MUST cover
///   every target — the effective set is empty"*.
/// - *a `resource` with no `targets` key is ABSENT* — not a rule of the 0.8.4.11 text:
///   §3.3 reads a present `resource` as present, and `resource-target.targets` is
///   required (§9.5), so §5.2's member-type step refuses it before any handler.
#[test]
fn effective_targets_narrows_and_keeps_the_two_empties_apart() {
    let exec = |r: Option<Value>| {
        let mut f = vec![("uri", model::text("system/tree")), ("operation", model::text("get"))];
        if let Some(r) = r {
            f.push(("resource", r));
        }
        Entity::make("system/protocol/execute", model::map(f))
    };
    let res = |t: Value, x: &[&str]| model::map(vec![("targets", t), ("exclude", model::text_array(x))]);

    // ABSENT resource.
    assert_eq!(effective_targets(F40_LOCAL, &exec(None)), None, "absent resource must report ABSENT");
    // A survivor is returned in the CALLER'S OWN SPELLING, not canonicalized (§5.2:
    // *"out.append(target) ; the RAW survivor, not ct"*).
    assert_eq!(
        effective_targets(F40_LOCAL, &exec(Some(res(model::text_array(&["app/a"]), &[])))),
        Some(vec!["app/a".to_string()]),
        "survivors keep the caller's spelling"
    );
    // PRESENT and SELF-EXCLUDED: empty, and still PRESENT (§3.3).
    assert_eq!(
        effective_targets(F40_LOCAL, &exec(Some(res(model::text_array(&["app/a"]), &["app/a"])))),
        Some(vec![]),
        "a self-excluded resource is PRESENT, not absent"
    );
    // A PRESENT-BUT-ILL-TYPED `targets` is PRESENT with no survivors, never absent:
    // reporting ABSENT serves the wider absent-case answer to a request that named one.
    assert_eq!(
        effective_targets(F40_LOCAL, &exec(Some(res(Value::UInt(42), &[])))),
        Some(vec![]),
        "an ill-typed `targets` is PRESENT"
    );
    // More than one target — the survivor is SELECTED, never targets[0].
    assert_eq!(
        effective_targets(F40_LOCAL, &exec(Some(res(model::text_array(&["app/a", "app/b"]), &["app/a"])))),
        Some(vec!["app/b".to_string()]),
        "the survivor is SELECTED, never targets[0]"
    );
}

// ── §1.4 PD-2, and THE ONE RULE THE WIRE CANNOT MEASURE ─────────────────────
//
// The oracle's `dispatch_outbound_multisig_root_refused` is green on a peer that never
// implemented §1.4's multi-signature clause: its K-of-2 root is not co-signed by the
// local peer, so §5.5's M6 refuses it first, for a reason unrelated to §1.4. The
// discriminating input is a quorum THE LOCAL PEER IS A MEMBER OF, minted at the target.
// The ANTECEDENT assertion is load-bearing: the same quorum DOES verify in the local
// frame, so the foreign-frame refusal is attributable to §1.4.

/// A single-signature token.
fn mk_cap(granter_hash: &[u8], grantee_hash: &[u8], grants: Vec<Value>) -> Entity {
    token(vec![
        ("granter", model::bytes(granter_hash)),
        ("grantee", model::bytes(grantee_hash)),
        ("grants", Value::Array(grants)),
    ])
}

#[test]
fn pd2_multisig_root_never_relaxes_dimension_four() {
    let local = Identity::of_seed([1u8; 32]);
    let target = Identity::of_seed([2u8; 32]);
    let st = Store::new();
    // A quorum the LOCAL peer IS a member of, with a NON-EMPTY grants list, so a refusal
    // below cannot be an empty grant list answering first.
    let signers = vec![local.identity_hash.clone(), target.identity_hash.clone()];
    let cap = token(vec![
        ("granter", multi_granter_value(&signers, 2)),
        ("grantee", model::bytes(&local.identity_hash)),
        ("grants", Value::Array(vec![Value::Map(vec![])])),
    ]);
    let inc = included_of(
        &cap,
        &[
            local.peer_entity.clone(),
            target.peer_entity.clone(),
            local.sign_entity(&cap),
            target.sign_entity(&cap),
        ],
    );
    // ANTECEDENT. If this fails the refusal below proves nothing.
    assert_eq!(
        verify_capability_chain_rooted_at(&local.peer_id, &local.peer_id, &st, &cap, &inc),
        V::Allow,
        "ANTECEDENT: the quorum must verify in the LOCAL frame"
    );
    // THE RULE (§1.4 *Root granter under multi-signature*).
    assert_eq!(
        verify_capability_chain_rooted_at(&local.peer_id, &target.peer_id, &st, &cap, &inc),
        V::AuthzDeny,
        "a multi-signature root is only ever valid LOCALLY"
    );
    assert!(
        target_minted_peers_relaxation(&local.peer_id, &target.peer_id, &st, &cap, &inc).is_none(),
        "and so it relaxes nothing"
    );
}

#[test]
fn pd2_single_sig_target_minted_credential_does_relax() {
    // CONTRAST: the granter FORM is the only variable against the test above.
    let local = Identity::of_seed([1u8; 32]);
    let target = Identity::of_seed([2u8; 32]);
    let st = Store::new();
    let cap = mk_cap(&target.identity_hash, &local.identity_hash, vec![Value::Map(vec![])]);
    let inc = included_of(&cap, &[local.peer_entity.clone(), target.peer_entity.clone(), target.sign_entity(&cap)]);
    let relax = target_minted_peers_relaxation(&local.peer_id, &target.peer_id, &st, &cap, &inc).unwrap();
    assert_eq!(relax.incl, vec![target.peer_id.clone()]);
}

#[test]
fn pd2_one_gate_and_one_exemption() {
    let local = Identity::of_seed([1u8; 32]);
    let target = Identity::of_seed([2u8; 32]);
    let st = Store::new();
    let cap = mk_cap(&target.identity_hash, &local.identity_hash, vec![Value::Map(vec![])]);
    let inc = included_of(&cap, &[local.peer_entity.clone(), target.peer_entity.clone(), target.sign_entity(&cap)]);
    // The narrow scaffold grant GUIDE-CONFORMANCE §7a.1 requires of `dispatch-outbound`:
    // the NARROWNESS is what lets the discriminator fire at all.
    let handler_grant = mk_cap(
        &local.identity_hash,
        &local.identity_hash,
        crate::peer::core::own_grants_for("system/validate/dispatch-outbound"),
    );
    let resource = model::map(vec![("targets", model::text_array(&["system/handler/system/validate/echo"]))]);
    let gate = |op: &str, cred: Option<&Entity>| {
        check_outbound_sub_dispatch(
            &local.peer_id,
            &target.peer_id,
            "system/validate/echo",
            op,
            &st,
            &handler_grant,
            &resource,
            cred,
            &inc,
        )
    };
    assert!(gate("echo", Some(&cap)), "COMPOSE: the grant covers it");
    // The ONLY input that separates the two readings.
    assert!(!gate("put", Some(&cap)), "BYPASS: a credential is not a grant — it may not supply Dimensions 1-3");
    assert!(!gate("echo", None), "AMBIENT: §5.2's default peers scope is {{include: [local]}}");
}

#[test]
fn pd2_peer_relative_of_and_grant_path() {
    let local = Identity::of_seed([1u8; 32]);
    let p = &local.peer_id;
    assert_eq!(peer_relative_of("system/validate/echo"), "system/validate/echo");
    assert_eq!(peer_relative_of(&format!("/{p}/system/validate/echo")), "system/validate/echo");
    assert_eq!(peer_relative_of(&format!("entity://{p}/system/validate/echo")), "system/validate/echo");
    // An unconditional strip turns system/protocol/connect into protocol/connect.
    assert_eq!(peer_relative_of("/system/protocol/connect"), "system/protocol/connect");
    assert_eq!(
        grant_path_for(p, &format!("/{p}/system/validate/echo")),
        grant_path_for(p, "system/validate/echo")
    );
}

// ════════════════════════════════════════════════════════════════════════════
// 0.8.4.12 – 0.8.4.15 (2026-12-10): core -L key types, -K K1 / K2. Each rule was shown red
// here with its fix removed (a plant) before it was kept; every case has a positive control.
// ════════════════════════════════════════════════════════════════════════════

/// A `system/peer` DECLARING `key_type` over `id`'s real Ed25519 key, and a signer for it
/// whose signatures VERIFY under Ed25519 — so only the key-type test refuses them.
fn as_key_type<'a>(id: &'a Identity, key_type: &str) -> (Entity, impl Fn(&Entity) -> Entity + 'a) {
    let pe = Entity::make(
        "system/peer",
        model::map(vec![("public_key", model::bytes(&id.public_key)), ("key_type", model::text(key_type))]),
    );
    let h = pe.hash.clone();
    let sign = move |target: &Entity| {
        let real = id.sign_entity(target);
        Entity::make(
            "system/signature",
            model::map(vec![
                ("target", model::bytes(&target.hash)),
                ("signer", model::bytes(&h)),
                ("signature", real.field("signature").cloned().unwrap()),
            ]),
        )
    };
    (pe, sign)
}

fn all_grants() -> Vec<Value> {
    let s = |v: &str| model::map(vec![("include", model::text_array(&[v]))]);
    vec![model::map(vec![("handlers", s("*")), ("resources", s("*")), ("operations", s("*"))])]
}

#[test]
fn verifies_key_type_reads_the_entitys_key_type() {
    let i = Identity::of_seed([0x61; 32]);
    assert!(verifies_key_type(&i.peer_entity), "control: ed25519");
    assert!(!verifies_key_type(&as_key_type(&i, "ml-dsa-65").0));
    assert!(!verifies_key_type(&as_key_type(&i, "ed448").0));
    let no_key_type = Entity::make("system/peer", model::map(vec![("public_key", model::bytes(&i.public_key))]));
    assert!(verifies_key_type(&no_key_type), "no key_type string: not a key-type question (A-GO-0815-1), the site's earlier answer stands");
}

/// core -L (§1.5, §5.5 multi-granter): a signer whose key_type this peer does not verify
/// is NOT COUNTED toward the threshold, and nothing is refused for it.
#[test]
fn multigranter_signer_of_an_unverified_key_type_is_not_counted() {
    let local = Identity::of_seed([0x01; 32]);
    let s2 = Identity::of_seed([0x02; 32]);
    let s3 = Identity::of_seed([0x03; 32]);
    let grantee = Identity::of_seed([0x04; 32]);
    let (fake, fake_sign) = as_key_type(&s2, "ml-dsa-65");
    let run = |second: &Entity, sign_second: &dyn Fn(&Entity) -> Entity, threshold: u64| {
        let signers = vec![local.identity_hash.clone(), second.hash.clone(), s3.identity_hash.clone()];
        let mut cap = mk_multi_cap(&grantee.identity_hash, &signers, threshold, None);
        if let Value::Map(kvs) = &mut cap.data {
            kvs.retain(|(k, _)| !matches!(k, Key::Text(t) if t == "grants"));
            kvs.push((Key::Text("grants".into()), Value::Array(all_grants())));
        }
        let cap = Entity::make(&cap.typ, cap.data.clone());
        let extra = vec![
            local.peer_entity.clone(),
            second.clone(),
            s3.peer_entity.clone(),
            grantee.peer_entity.clone(),
            local.sign_entity(&cap),
            sign_second(&cap),
        ];
        verify_local(&local.peer_id, &cap, &extra)
    };
    let real_sign = |e: &Entity| s2.sign_entity(e);
    assert_eq!(run(&s2.peer_entity, &real_sign, 2), V::Allow, "control: both signers ed25519");
    assert_eq!(run(&fake, &fake_sign, 2), V::AuthzDeny, "the ml-dsa-65 signer does not count: 1 of 2");
    // ... and NOTHING is refused for it: no unsupported_key_type, the threshold decides.
    assert_ne!(run(&fake, &fake_sign, 2), V::UnsupportedKeyType);
}

/// root (local → mid) and leaf (mid → leaf_grantee): `(chain leaf..root, included)`.
fn two_link(
    local: &Identity,
    mid_pe: &Entity,
    mid_sign: &dyn Fn(&Entity) -> Entity,
    leaf_grantee: &Identity,
    caveats: Option<Value>,
) -> (Vec<Entity>, Included) {
    // Absolute patterns: a link's scope is framed at its granter's peer.
    let here = format!("/{}/*", local.peer_id);
    let s = |v: &str| model::map(vec![("include", model::text_array(&[v]))]);
    let grants = vec![model::map(vec![("handlers", s(&here)), ("resources", s(&here)), ("operations", s("*"))])];
    let mut root_f = vec![
        ("granter", model::bytes(&local.identity_hash)),
        ("grantee", model::bytes(&mid_pe.hash)),
        ("grants", Value::Array(grants.clone())),
        ("created_at", Value::UInt(1_000)),
    ];
    if let Some(c) = caveats {
        root_f.push(("delegation_caveats", c));
    }
    let root = token(root_f);
    let leaf = token(vec![
        ("granter", model::bytes(&mid_pe.hash)),
        ("grantee", model::bytes(&leaf_grantee.identity_hash)),
        ("grants", Value::Array(grants)),
        ("created_at", Value::UInt(1_000)),
        ("parent", model::bytes(&root.hash)),
    ]);
    let inc = included_of(
        &leaf,
        &[
            local.peer_entity.clone(),
            mid_pe.clone(),
            leaf_grantee.peer_entity.clone(),
            root.clone(),
            local.sign_entity(&root),
            mid_sign(&leaf),
        ],
    );
    (vec![leaf, root], inc)
}

/// core -L (§1.5, §5.5 pass 4): a single-sig granter whose key_type this peer does not
/// verify is `400 unsupported_key_type`, named at its link.
#[test]
fn single_sig_granter_of_an_unverified_key_type_is_named_at_its_link() {
    let (local, mid, leafg) = (Identity::of_seed([0x11; 32]), Identity::of_seed([0x12; 32]), Identity::of_seed([0x13; 32]));
    let sign_mid = |e: &Entity| mid.sign_entity(e);
    let (chain, inc) = two_link(&local, &mid.peer_entity, &sign_mid, &leafg, None);
    assert_eq!(verify_collected_chain(&local.peer_id, &local.peer_id, &chain, &carried(&inc), &inc), V::Allow, "control");
    let (pe, sign) = as_key_type(&mid, "ml-dsa-65");
    let (chain, inc) = two_link(&local, &pe, &sign, &leafg, None);
    assert_eq!(
        verify_collected_chain(&local.peer_id, &local.peer_id, &chain, &carried(&inc), &inc),
        V::UnsupportedKeyType
    );
}

/// core -L (§1.5, §5.2 step 2): a request whose `author` is of a key type this peer does
/// not verify is `400 unsupported_key_type` at the signature step — never `401`.
#[test]
fn author_of_an_unverified_key_type_is_400_before_the_signature() {
    let local = Identity::of_seed([0x14; 32]);
    let author = Identity::of_seed([0x15; 32]);
    let req = |author_pe: &Entity, sign: &dyn Fn(&Entity) -> Entity| {
        let exec = Entity::make(
            "system/protocol/execute",
            model::map(vec![
                ("request_id", model::text("r")),
                ("uri", model::text("system/tree")),
                ("operation", model::text("get")),
                ("author", model::bytes(&author_pe.hash)),
            ]),
        );
        let sig = sign(&exec);
        verify_request(&local.peer_id, &Store::new(), &Envelope::with_included(exec, vec![author_pe.clone(), sig]))
    };
    let real = |e: &Entity| author.sign_entity(e);
    // Control: an ed25519 author gets past the signature (and is denied later, for want
    // of a capability) — not 400 unsupported_key_type, not 401.
    assert_eq!(req(&author.peer_entity, &real), V::AuthzDeny);
    let (pe, sign) = as_key_type(&author, "ed448");
    assert_eq!(req(&pe, &sign), V::AuthorUnsupportedKeyType);
}

/// core -K K1 (§5.7): an unreadable `delegation_caveats` denies every link delegated FROM
/// its carrier; the carrier itself is admitted.
#[test]
fn k1_an_unreadable_caveat_denies_the_child_not_the_carrier() {
    let (local, mid, leafg) = (Identity::of_seed([0x21; 32]), Identity::of_seed([0x22; 32]), Identity::of_seed([0x23; 32]));
    let sign_mid = |e: &Entity| mid.sign_entity(e);
    for caveats in [
        model::map(vec![("unknown", Value::UInt(1))]),
        Value::UInt(5),
        model::map(vec![("no_delegation", Value::UInt(1))]),
    ] {
        let (chain, inc) = two_link(&local, &mid.peer_entity, &sign_mid, &leafg, Some(caveats.clone()));
        let root = chain[1].clone();
        assert_eq!(
            verify_collected_chain(&local.peer_id, &local.peer_id, &[root], &carried(&inc), &inc),
            V::Allow,
            "the carrier presented alone is admitted ({caveats:?})"
        );
        assert_eq!(
            verify_collected_chain(&local.peer_id, &local.peer_id, &chain, &carried(&inc), &inc),
            V::AuthzDeny,
            "a link delegated from it is denied ({caveats:?})"
        );
    }
    // Control: no caveats, the two-link chain is allowed.
    let (chain, inc) = two_link(&local, &mid.peer_entity, &sign_mid, &leafg, None);
    assert_eq!(verify_collected_chain(&local.peer_id, &local.peer_id, &chain, &carried(&inc), &inc), V::Allow);
}

/// core -K K2 (§5.2 *The order*): M3 is part of the structural pass over every link, so a
/// malformed multi-granter is `403` even when another link's address is under a format this
/// peer does not run (pass 2 would answer `400`).
#[test]
fn k2_m3_is_structural_and_precedes_the_format_pass() {
    let local = Identity::of_seed([0x31; 32]);
    let s2 = Identity::of_seed([0x32; 32]);
    let signers = vec![local.identity_hash.clone(), s2.identity_hash.clone()];
    let m3_bad = mk_multi_cap(&s2.identity_hash, &signers, 1, None);
    let m3_ok = mk_multi_cap(&s2.identity_hash, &signers, 2, None);
    assert!(!chain_structurally_valid(&local.peer_id, &[m3_bad.clone()]));
    assert!(chain_structurally_valid(&local.peer_id, &[m3_ok.clone()]), "control");

    // Over the wire's order: a leaf whose GRANTER is under an unrun format (pass 2), its
    // parent a threshold-1 root (pass 1). The structural pass answers first: 403.
    let unrun = {
        let mut h = vec![0x11];
        h.extend_from_slice(&[0xAB; 32]);
        h
    };
    let chain_of = |root: &Entity| {
        let leaf = token(vec![
            ("granter", model::bytes(&unrun)),
            ("grantee", model::bytes(&s2.identity_hash)),
            ("grants", Value::Array(vec![])),
            ("parent", model::bytes(&root.hash)),
        ]);
        vec![leaf, root.clone()]
    };
    assert!(!chain_structurally_valid(&local.peer_id, &chain_of(&m3_bad)), "pass 1 refuses (403)");
    assert!(chain_structurally_valid(&local.peer_id, &chain_of(&m3_ok)), "control: pass 1 passes ...");
    assert!(chain_has_unrun_address(&chain_of(&m3_ok)), "... and pass 2 would refuse (400)");
}
