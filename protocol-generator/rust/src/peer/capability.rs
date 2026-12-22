//! Capability system (L3): the §5 verification core, ENTITY-CORE-PROTOCOL 0.8.4.11.
//!
//! Pattern matching (§5.4), request verification (§5.2 `verify_request` /
//! `check_permission`), delegation-chain verification (§5.5), attenuation (§5.6),
//! delegation caveats (§5.7), §3.6 K-of-N multi-sig roots, and §1.4's PD-2 outbound gate.
//!
//! Rewritten whole at the `0.8.2.31 → 0.8.4.11` catch-up, from the text, with the
//! keystone `python` peer's `capability.py` as the translation reference for what the
//! text left to the reader (logged in `status/SPEC-AMBIGUITY-LOG.md`).
//!
//! The dispatcher maps a [`V`]erdict:
//!
//! ```text
//! AuthnFail                -> 401 authentication_failed
//! AuthorUnsupportedFormat  -> 400 unsupported_content_hash_format (before the deadline)
//! AuthorUnsupportedKeyType -> 400 unsupported_key_type (before the deadline)
//! UnsupportedKeyType       -> 400 unsupported_key_type (a granter, at its link)
//! UnresolvableGrantee      -> 401 unresolvable_grantee
//! AuthzDeny                -> 403 capability_denied
//! ChainTooDeep             -> 400 chain_depth_exceeded
//! UnsupportedFormat        -> 400 unsupported_content_hash_format
//! Expired / NotYetValid / Revoked / NoIssuanceRecord
//!                          -> DEFERRED 403s, answered only after scope passes
//! ```

use std::collections::{BTreeMap, HashSet};

use crate::value::{Key, Value};

use super::identity;
use super::model::{self, classify_hash, Entity, Envelope, HashClass};
use super::store::Store;

/// §4.10(b) max capability-chain depth (recommended default 64).
pub const MAX_CHAIN_DEPTH: usize = 64;

/// §5.5: S, this verifier's declared clock skew (RECOMMENDED 30 s), published as the
/// responder's `hello.skew_ms`; at most the protocol's S_MAX.
pub const VALIDITY_SKEW_MS: u64 = 30_000;
pub const S_MAX_MS: u64 = 300_000;
const _: () = assert!(VALIDITY_SKEW_MS <= S_MAX_MS);

pub type Included = BTreeMap<Vec<u8>, Entity>;

/// A §5.2 / §5.10 verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V {
    Allow,
    AuthnFail,
    AuthzDeny,
    ChainTooDeep,
    UnresolvableGrantee,
    Expired,
    NotYetValid,
    Revoked,
    NoIssuanceRecord,
    UnsupportedFormat,
    AuthorUnsupportedFormat,
    /// core `-L` (0.8.4.14, §1.5 *Where this binds*): a single-sig granter in the chain whose
    /// `key_type` this peer does not verify, named at its link → `400 unsupported_key_type`.
    UnsupportedKeyType,
    /// The same for the request's `author`, judged at the signature step (§5.2 step 2),
    /// before the author's deadline.
    AuthorUnsupportedKeyType,
}

/// The key types this peer VERIFIES (§7.3).
pub const VERIFIED_KEY_TYPES: &[&str] = &["ed25519"];

/// §5.2 / §5.5 `verifies_key_type(entity.data.key_type)`, read as the M1 peers read it (go's
/// A-GO-0815-1): §1.5 binds the `400 unsupported_key_type` to *"a key_type string"*, so only a
/// `key_type` that is TEXT and not one this peer verifies is refused. An entity naming no
/// `key_type` string keeps the site's earlier answer (`401` at the author, `403` at a granter).
/// BEFORE (2026-12-10, same day): absent was refused 400, the pseudocode's literal reading
/// (A-RUST-019); the split between the two readings is routed as F368.
pub fn verifies_key_type(e: &Entity) -> bool {
    match e.field("key_type") {
        Some(Value::Text(k)) => VERIFIED_KEY_TYPES.contains(&k.as_str()),
        _ => true,
    }
}

pub fn now_millis() -> u64 {
    super::core::now_ms()
}


/// §5.5's validity predicate, on the verifier's clock `f`: valid iff
/// `start < end ∧ start − S ≤ f ∧ f < end + S`, with `start = not_before` if present,
/// else `created_at`, and `end = expires_at` (absent: none). An empty interval is valid
/// at no instant and answers expired.
pub fn validity_verdict(e: &Entity, f: u64) -> V {
    let start = e.uint_field("not_before").or_else(|| e.uint_field("created_at"));
    let end = e.uint_field("expires_at");
    if let (Some(s), Some(en)) = (start, end) {
        if s >= en {
            return V::Expired;
        }
    }
    if let Some(s) = start {
        if f.saturating_add(VALIDITY_SKEW_MS) < s {
            return V::NotYetValid;
        }
    }
    if let Some(en) = end {
        if (f as u128) >= en as u128 + VALIDITY_SKEW_MS as u128 {
            return V::Expired;
        }
    }
    V::Allow
}

// ── scope / grant parse (§5.2 scope_readable, grant_readable) ─────────────────

fn text_elems(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| match x {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

fn text_array(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|x| match x {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

/// One grant dimension. `ill`: not a map, `include` absent or not a text array, or
/// `exclude` present, not null and not a text array — such a scope satisfies nothing.
#[derive(Clone, Debug, Default)]
pub struct Scope {
    pub incl: Vec<String>,
    pub excl: Vec<String>,
    pub ill: bool,
}

impl Scope {
    pub fn of(incl: Vec<String>) -> Scope {
        Scope { incl, excl: vec![], ill: false }
    }
}

pub fn parse_scope(v: &Value) -> Scope {
    if !matches!(v, Value::Map(_)) {
        return Scope { ill: true, ..Scope::default() };
    }
    let incl = model::map_get(v, "include").and_then(text_array);
    let mut s = Scope { ill: incl.is_none(), incl: incl.unwrap_or_default(), excl: vec![] };
    match model::map_get(v, "exclude") {
        None | Some(Value::Null) => {}
        Some(x) => match text_array(x) {
            Some(e) => s.excl = e,
            None => s.ill = true,
        },
    }
    s
}

/// A grant entry. The three required dimensions absent → unreadable; `peers` optional
/// (null is absent); `constraints` / `allowances` kept raw (absent or null → `{}`) so a
/// non-map survives to be refused.
#[derive(Clone, Debug)]
pub struct GrantRec {
    pub handlers: Scope,
    pub resources: Scope,
    pub operations: Scope,
    pub peers: Option<Scope>,
    pub constraints: Value,
    pub allowances: Value,
}

impl GrantRec {
    pub fn of(v: &Value) -> GrantRec {
        let sc = |k: &str| match model::map_get(v, k) {
            Some(x) => parse_scope(x),
            None => Scope { ill: true, ..Scope::default() },
        };
        let raw = |k: &str| match model::map_get(v, k) {
            None | Some(Value::Null) => Value::Map(vec![]),
            Some(x) => x.clone(),
        };
        GrantRec {
            handlers: sc("handlers"),
            resources: sc("resources"),
            operations: sc("operations"),
            peers: match model::map_get(v, "peers") {
                None | Some(Value::Null) => None,
                Some(x) => Some(parse_scope(x)),
            },
            constraints: raw("constraints"),
            allowances: raw("allowances"),
        }
    }
}

pub fn grants_of_token(token: &Entity) -> Vec<GrantRec> {
    grants_of_value(token.field("grants"))
}

pub fn grants_of_value(v: Option<&Value>) -> Vec<GrantRec> {
    match v {
        Some(Value::Array(a)) => a.iter().map(GrantRec::of).collect(),
        _ => vec![],
    }
}

// ── §1.4 / §5.4 paths and pattern matching ────────────────────────────────────

/// §1.4: strip the `entity://` scheme to an absolute path.
pub fn normalize_uri(uri: &str) -> String {
    match uri.strip_prefix("entity://") {
        Some(rest) => format!("/{rest}"),
        None => uri.to_string(),
    }
}

/// The unmatchable value: its first segment cannot be a peer_id.
pub const NEVER_MATCH: &str = "/never-match";

/// §5.4 `canonicalize` (after §1.4 normalize): a peer-relative path is qualified to
/// `/{local}/…`; the reserved directory-relative and bare-wildcard forms answer `None`.
pub fn canonicalize(local_peer: &str, path: &str) -> Option<String> {
    let path = normalize_uri(path);
    if path.starts_with("./") || path.starts_with("../") || path.starts_with("*/") {
        return None;
    }
    if path.starts_with('/') {
        return Some(path);
    }
    Some(format!("/{local_peer}/{path}"))
}

/// [`canonicalize`], with `None` read as [`NEVER_MATCH`].
pub fn canon(local_peer: &str, path: &str) -> String {
    canonicalize(local_peer, path).unwrap_or_else(|| NEVER_MATCH.to_string())
}

fn exclude_is_unmatchable(frame: &str, excl: &[String]) -> bool {
    excl.iter().any(|p| canon(frame, p) == NEVER_MATCH)
}

/// Whether (canonical, absolute) `path` matches `pattern` (§5.4).
pub fn matches_pattern(path: &str, pattern: &str) -> bool {
    if path == NEVER_MATCH || pattern == NEVER_MATCH {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix("/*/") {
        return match path[1.min(path.len())..].find('/') {
            Some(i) => matches_pattern(&path[i + 2..], rest),
            None => false,
        };
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if prefix.ends_with('/') {
            return path.starts_with(prefix);
        }
    }
    path == pattern
}

/// §5.2 id-scope match: bare `*`, a trailing `/*` prefix, else equality.
pub fn matches_id_pattern(value: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if prefix.ends_with('/') {
            return value.starts_with(prefix);
        }
    }
    value == pattern
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Id,
    Path,
}

fn covered(frame: &str, value: &str, pats: &[String], kind: Kind) -> bool {
    match kind {
        Kind::Id => pats.iter().any(|p| matches_id_pattern(value, p)),
        Kind::Path => {
            let cv = canon(frame, value);
            pats.iter().any(|p| matches_pattern(&cv, &canon(frame, p)))
        }
    }
}

/// §5.2 typed scope match.
pub fn matches_scope(frame: &str, value: &str, s: &Scope, kind: Kind) -> bool {
    if s.ill {
        return false;
    }
    if kind == Kind::Path && exclude_is_unmatchable(frame, &s.excl) {
        return false;
    }
    covered(frame, value, &s.incl, kind) && !covered(frame, value, &s.excl, kind)
}

// ── peer-id form (§1.5 canonical-form table; §5.2 is_canonical_peer_id) ───────

const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const HT_IDENTITY: u64 = 0x00;
const HT_SHA256: u64 = 0x01;

/// key_type → (canonical hash_type, public-key size, allocated)
fn canonical_form(key_type: u64) -> Option<(u64, usize, bool)> {
    Some(match key_type {
        0x01 => (HT_IDENTITY, 32, true),
        0x02 => (HT_SHA256, 57, true),
        0x03 => (HT_SHA256, 1952, true),
        0x04 => (HT_IDENTITY, 32, false),
        0x05 => (HT_SHA256, 1312, false),
        0x06 => (HT_SHA256, 2592, false),
        0x07 => (HT_SHA256, 897, false),
        0x08 => (HT_SHA256, 48, false),
        0x09 => (HT_IDENTITY, 33, false),
        0x0A => (HT_IDENTITY, 33, false),
        0xFE => (HT_SHA256, 64, true),
        _ => return None,
    })
}

fn parse_pid(s: &str) -> Option<crate::peer_id::PeerId> {
    crate::peer_id::parse(s).ok().filter(|p| !p.digest.is_empty())
}

fn allocated(key_type: u64) -> bool {
    match canonical_form(key_type) {
        Some(f) => f.2,
        None => (0xF0..=0xFD).contains(&key_type),
    }
}

fn in_declared_form(p: &crate::peer_id::PeerId) -> bool {
    match canonical_form(p.key_type) {
        Some((ht, size, _)) if p.hash_type == ht => {
            p.digest.len() == if ht == HT_IDENTITY { size } else { 32 }
        }
        _ => false,
    }
}

/// §5.2 `is_canonical_peer_id`: decodes, key_type allocated, in its declared form.
pub fn is_canonical_peer_id(s: &str) -> bool {
    parse_pid(s).is_some_and(|p| allocated(p.key_type) && in_declared_form(&p))
}

pub fn peer_id_decodes(s: &str) -> bool {
    parse_pid(s).is_some()
}

pub fn is_peer_id(seg: &str) -> bool {
    seg.len() >= 46 && seg.chars().all(|c| BASE58.contains(c))
}

pub fn first_segment(uri: &str) -> &str {
    let u = uri.strip_prefix('/').unwrap_or(uri);
    match u.find('/') {
        Some(i) => &u[..i],
        None => u,
    }
}

pub fn non_canonical_peer_segment(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    match parse_pid(first_segment(path)) {
        Some(p) => canonical_form(p.key_type).is_some() && !in_declared_form(&p),
        None => false,
    }
}

/// §5.4 `path_rules_hold` (§1.4): no control character (U+0000–U+001F, U+007F) and no
/// empty segment.
pub fn path_rules_hold(path: &str) -> bool {
    !path.chars().any(|c| (c as u32) <= 0x1F || c as u32 == 0x7F) && !path.contains("//")
}

/// §5.4 `validate_absolute_path`.
pub fn valid_absolute_path(path: &str) -> bool {
    path_rules_hold(path)
        && path.starts_with('/')
        && is_peer_id(first_segment(path))
        && !non_canonical_peer_segment(path)
}

/// §1.4 `dispatch_path`: normalize, canonicalize, validate_absolute_path. `None` is
/// `400 invalid_path`.
pub fn dispatch_path(local_peer: &str, uri: &str) -> Option<String> {
    let c = canon(local_peer, &normalize_uri(uri));
    valid_absolute_path(&c).then_some(c)
}

/// §5.2 NO_PEER: what `extract_peer` answers for a uri `dispatch_path` refuses.
pub const NO_PEER: &str = "<no-peer>";

pub fn extract_peer(local_peer: &str, uri: &str) -> String {
    match dispatch_path(local_peer, uri) {
        Some(c) => first_segment(&c).to_string(),
        None => NO_PEER.to_string(),
    }
}

pub fn peers_scope_readable(s: &Scope) -> bool {
    !s.ill
        && s.incl
            .iter()
            .chain(s.excl.iter())
            .all(|p| p == "*" || is_canonical_peer_id(p))
}

/// Dimension 4: `peers_scope_readable` → `is_canonical_peer_id(target)` → id match.
pub fn peers_match(local_peer: &str, target_peer: &str, s: &Scope) -> bool {
    peers_scope_readable(s)
        && is_canonical_peer_id(target_peer)
        && matches_scope(local_peer, target_peer, s, Kind::Id)
}

// ── §5.2 effective targets, check_resource_scope ──────────────────────────────

pub fn is_pattern_path(t: &str) -> bool {
    t.contains('*')
}

/// §5.2 `effective_targets`' set — the ONE derivation the authorizer and the handler
/// share. An unmatchable caller exclude covers every target. Survivors are returned
/// normalized, otherwise as written.
pub fn effective_survivors(local_peer: &str, targets: &[String], caller_excl: &[String]) -> Vec<String> {
    if caller_excl.iter().any(|x| canon(local_peer, x) == NEVER_MATCH) {
        return vec![];
    }
    targets
        .iter()
        .filter(|t| {
            let ct = canon(local_peer, t);
            !caller_excl
                .iter()
                .any(|x| matches_pattern(&ct, &canon(local_peer, x)))
        })
        .map(|t| normalize_uri(t))
        .collect()
}

/// §5.2 effective targets; `None` when no `resource` (or no `targets`) is present — the
/// absent case, kept distinct from an empty list (§3.3's two empties).
pub fn effective_targets(local_peer: &str, exec: &Entity) -> Option<Vec<String>> {
    let r = exec.field("resource")?;
    if !matches!(r, Value::Map(_)) {
        return None;
    }
    let t = model::map_get(r, "targets")?;
    Some(effective_survivors(
        local_peer,
        &text_elems(Some(t)),
        &text_elems(model::map_get(r, "exclude")),
    ))
}

fn after_peer(p: &str) -> &str {
    if p == "*" || p == "/*" {
        return "*";
    }
    if p.is_empty() {
        return "";
    }
    match p[1..].find('/') {
        Some(i) => &p[i + 2..],
        None => "",
    }
}

/// §5.2 `patterns_overlap` — may answer true more often than the spec's, never false.
pub fn patterns_overlap(a: &str, b: &str) -> bool {
    if !is_pattern_path(a) {
        return matches_pattern(a, b);
    }
    if !is_pattern_path(b) {
        return matches_pattern(b, a);
    }
    if a.starts_with("/*/") || b.starts_with("/*/") {
        return patterns_overlap(after_peer(a), after_peer(b));
    }
    let strip = |p: &str| -> String {
        if p == "*" {
            String::new()
        } else {
            p.strip_suffix("/*").map(|x| x.to_string()).unwrap_or_else(|| p.to_string())
        }
    };
    let (pa, pb) = (strip(a), strip(b));
    pa.starts_with(&pb) || pb.starts_with(&pa)
}

/// §5.2 `check_resource_scope` over `effective_targets`. Grant patterns read in the
/// granter's frame; the caller's targets and excludes in the local frame.
fn check_resource_scope(local_peer: &str, granter_peer: &str, resource: Option<&Value>, s: &Scope) -> bool {
    if s.ill {
        return false;
    }
    let targets = text_elems(resource.and_then(|r| model::map_get(r, "targets")));
    let caller_excl = text_elems(resource.and_then(|r| model::map_get(r, "exclude")));
    let covered_grant = |pats: &[String], v: &str| pats.iter().any(|p| matches_pattern(v, &canon(granter_peer, p)));
    let covered_local = |pats: &[String], v: &str| pats.iter().any(|p| matches_pattern(v, &canon(local_peer, p)));
    for tgt in effective_survivors(local_peer, &targets, &caller_excl) {
        let ct = canon(local_peer, &tgt);
        if !is_pattern_path(&ct) && !valid_absolute_path(&ct) {
            return false;
        }
        if !covered_grant(&s.incl, &ct) {
            return false;
        }
        if is_pattern_path(&ct) {
            for ge in &s.excl {
                let cge = canon(granter_peer, ge);
                if cge == NEVER_MATCH {
                    return false;
                }
                if !patterns_overlap(&ct, &cge) {
                    continue;
                }
                if !covered_local(&caller_excl, &cge) {
                    return false;
                }
            }
        } else {
            if s.excl.iter().any(|ge| canon(granter_peer, ge) == NEVER_MATCH) {
                return false;
            }
            if covered_grant(&s.excl, &ct) {
                return false;
            }
        }
    }
    true
}

/// §5.2 `grant_readable` — called before any dimension is matched.
pub fn grant_readable(g: &GrantRec) -> bool {
    !g.handlers.ill
        && !g.resources.ill
        && !g.operations.ill
        && matches!(g.constraints, Value::Map(_))
        && matches!(g.allowances, Value::Map(_))
        && g.peers.as_ref().is_none_or(peers_scope_readable)
}

/// Every `constraints` key is one the target handler declares (§5.6).
pub fn constraints_declared(g: &GrantRec, declared: &[String]) -> bool {
    match &g.constraints {
        Value::Map(kvs) => kvs
            .iter()
            .all(|(k, _)| matches!(k, Key::Text(t) if declared.contains(t))),
        _ => false,
    }
}

fn default_peers(local_peer: &str, g: &GrantRec) -> Scope {
    g.peers.clone().unwrap_or_else(|| Scope::of(vec![local_peer.to_string()]))
}

/// The scope-matching inner loop `check_permission` and `check_grant_covers` share: the
/// FIRST entry of `grants` passing all four dimensions.
#[allow(clippy::too_many_arguments)]
pub fn grants_cover_match(
    local_peer: &str,
    granter_peer: &str,
    operation: &str,
    handler_pattern: &str,
    target_peer: &str,
    resource: Option<&Value>,
    token: &Entity,
    declared: &[String],
) -> Option<GrantRec> {
    let has_resource = matches!(resource, Some(Value::Map(_)));
    grants_of_token(token).into_iter().find(|g| {
        grant_readable(g)
            && constraints_declared(g, declared)
            && matches_scope(local_peer, operation, &g.operations, Kind::Id)
            && matches_scope(local_peer, handler_pattern, &g.handlers, Kind::Path)
            && peers_match(local_peer, target_peer, &default_peers(local_peer, g))
            && (!has_resource || check_resource_scope(local_peer, granter_peer, resource, &g.resources))
    })
}

/// §5.2 dispatch-time authorization gate.
pub fn check_permission_match(
    local_peer: &str,
    granter_peer: &str,
    exec: &Entity,
    token: &Entity,
    handler_pattern: &str,
    declared: &[String],
) -> Option<GrantRec> {
    let uri = exec.text_field("uri").unwrap_or("");
    grants_cover_match(
        local_peer,
        granter_peer,
        exec.text_field("operation").unwrap_or(""),
        handler_pattern,
        &extract_peer(local_peer, uri),
        exec.field("resource"),
        token,
        declared,
    )
}

// ── resolution ────────────────────────────────────────────────────────────────

/// Resolve a content_hash to an entity (included first, then store).
pub fn resolver<'a>(included: &'a Included, store: &'a Store) -> impl Fn(&[u8]) -> Option<Entity> + 'a {
    move |h: &[u8]| included.get(h).cloned().or_else(|| store.get_by_hash(h))
}

/// Resolve from what the request CARRIES and nowhere else (§6.5, §6.8).
pub fn carried<'a>(included: &'a Included) -> impl Fn(&[u8]) -> Option<Entity> + 'a {
    move |h: &[u8]| included.get(h).cloned()
}

/// A `system/signature` in `included` whose target is `target` (no verification).
pub fn find_signature(target: &[u8], included: &Included) -> Option<Entity> {
    included
        .values()
        .find(|e| e.typ == "system/signature" && e.bytes_field("target") == Some(target))
        .cloned()
}

/// §7.4 `peer_id_of`: DERIVED from `(public_key, key_type)` — `ed25519` with a 32-byte
/// key, nothing else.
pub fn peer_id_of(peer: Option<&Entity>) -> Option<String> {
    let p = peer?;
    if p.text_field("key_type") != Some("ed25519") {
        return None;
    }
    let pk = p.bytes_field("public_key").filter(|k| k.len() == 32)?;
    Some(identity::peer_id_of_pubkey(pk))
}

/// §5.2 `signature_verifies`: ANY `system/signature` in `included` whose `target` is
/// `target` and `signer` is `signer_id` that verifies under `signer`'s key. Never
/// selects one candidate and then judges it.
pub fn signature_verifies(target: &[u8], signer_id: &[u8], signer: Option<&Entity>, included: &Included) -> bool {
    let Some(signer) = signer else { return false };
    if signer.hash != signer_id || signer.text_field("key_type") != Some("ed25519") {
        return false;
    }
    included.values().any(|e| {
        e.typ == "system/signature"
            && e.bytes_field("target") == Some(target)
            && e.bytes_field("signer") == Some(signer_id)
            && identity::verify_signature(e, signer)
    })
}

/// §5.5a per-link frame = the granter's peer_id; a multi-sig root (no granter hash) is
/// the local frame; an unresolvable granter fails (`None`).
pub fn link_granter_peer(resolve: &dyn Fn(&[u8]) -> Option<Entity>, local_peer: &str, cap: &Entity) -> Option<String> {
    match cap.bytes_field("granter") {
        None => Some(local_peer.to_string()),
        Some(gh) => peer_id_of(resolve(gh).as_ref()),
    }
}

// ── §5.6 attenuation ──────────────────────────────────────────────────────────

fn pattern_covers(outer: &str, inner: &str, kind: Kind, outer_frame: &str, inner_frame: &str) -> bool {
    match kind {
        Kind::Id => matches_id_pattern(inner, outer),
        Kind::Path => matches_pattern(&canon(inner_frame, inner), &canon(outer_frame, outer)),
    }
}

fn scope_subset(child_peer: &str, parent_peer: &str, child: &Scope, parent: &Scope, kind: Kind) -> bool {
    if child.ill || parent.ill {
        return false;
    }
    child.incl.iter().all(|cp| {
        parent
            .incl
            .iter()
            .any(|pp| pattern_covers(pp, cp, kind, parent_peer, child_peer))
    }) && parent.excl.iter().all(|pe| {
        child
            .excl
            .iter()
            .any(|ce| pattern_covers(ce, pe, kind, child_peer, parent_peer))
    })
}

/// Every key of `sub` is a key of `sup` with a byte-equal (ECF) value.
fn map_keys_contained(sub: &Value, sup: &Value) -> bool {
    let (Value::Map(sub), Value::Map(sup)) = (sub, sup) else { return false };
    sub.iter().all(|(k, v)| {
        sup.iter()
            .any(|(k2, v2)| k.encoded() == k2.encoded() && crate::cbor::encode(v) == crate::cbor::encode(v2))
    })
}

pub fn grant_subset(local_peer: &str, child_peer: &str, parent_peer: &str, child: &GrantRec, parent: &GrantRec) -> bool {
    grant_readable(child)
        && grant_readable(parent)
        && scope_subset(local_peer, local_peer, &child.handlers, &parent.handlers, Kind::Path)
        && scope_subset(local_peer, local_peer, &child.operations, &parent.operations, Kind::Id)
        && scope_subset(child_peer, parent_peer, &child.resources, &parent.resources, Kind::Path)
        && scope_subset(
            local_peer,
            local_peer,
            &default_peers(local_peer, child),
            &default_peers(local_peer, parent),
            Kind::Id,
        )
        && map_keys_contained(&parent.constraints, &child.constraints)
        && map_keys_contained(&child.allowances, &parent.allowances)
}

fn is_attenuated(local_peer: &str, child_peer: &str, parent_peer: &str, child: &Entity, parent: &Entity) -> bool {
    let pg = grants_of_token(parent);
    let all_within = grants_of_token(child)
        .iter()
        .all(|c| pg.iter().any(|p| grant_subset(local_peer, child_peer, parent_peer, c, p)));
    if !all_within {
        return false;
    }
    match (parent.uint_field("expires_at"), child.uint_field("expires_at")) {
        (Some(_), None) => false,
        (Some(pe), Some(ce)) => ce <= pe,
        _ => true,
    }
}

/// §6.2 CAP-6a: every temporal field present is a `primitive/uint`.
pub fn temporal_fields_representable(cap: &Entity) -> bool {
    ["expires_at", "not_before", "created_at"]
        .iter()
        .all(|k| cap.field(k).is_none_or(|v| matches!(v, Value::UInt(_))))
}

/// §5.7: `delegation_caveats`, when present and not null, is a map whose every key is
/// one this peer implements, each of its type (null reads as absent).
pub fn delegation_caveats_readable(link: &Entity) -> bool {
    match link.field("delegation_caveats") {
        None | Some(Value::Null) => true,
        Some(Value::Map(kvs)) => kvs.iter().all(|(k, v)| {
            let Key::Text(k) = k else { return false };
            match (k.as_str(), v) {
                (_, Value::Null) => matches!(
                    k.as_str(),
                    "no_delegation" | "max_delegation_depth" | "max_delegation_ttl"
                ),
                ("no_delegation", Value::Bool(_)) => true,
                ("max_delegation_depth" | "max_delegation_ttl", Value::UInt(_)) => true,
                _ => false,
            }
        }),
        Some(_) => false,
    }
}

fn check_delegation_caveats(parent: &Entity, child: &Entity, depth: usize, f: u64, as_sender: bool) -> bool {
    let Some(cav @ Value::Map(_)) = parent.field("delegation_caveats") else {
        return true;
    };
    if matches!(model::map_get(cav, "no_delegation"), Some(Value::Bool(true))) {
        return false;
    }
    if let Some(Value::UInt(m)) = model::map_get(cav, "max_delegation_depth") {
        if depth as u64 >= *m {
            return false;
        }
    }
    if let Some(Value::UInt(mt)) = model::map_get(cav, "max_delegation_ttl") {
        let Some(ex) = child.uint_field("expires_at") else { return false };
        let cr = child.uint_field("created_at");
        let from = if as_sender {
            match cr {
                Some(c) => c,
                None => return false,
            }
        } else {
            let now_s = f.saturating_add(VALIDITY_SKEW_MS);
            match cr {
                Some(c) if c < now_s => c,
                _ => now_s,
            }
        };
        if ex > from && ex - from > *mt {
            return false;
        }
    }
    true
}

/// What §5.7's `mint_caveats` returns (core 0.8.4.18, `-N`): whether the chain denies a
/// mint in the presented leaf's child's place, the least `max_delegation_ttl` in force
/// (clamps the minted lifetime; never carried), and the `max_delegation_depth` a token
/// minted under the chain carries (`Some(0)` on a denial: "nothing more than 0").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintCarry {
    pub denied: bool,
    pub ttl: Option<u64>,
    pub depth: Option<u64>,
}

fn caveat_uint(link: &Entity, k: &str) -> Option<u64> {
    match link.field("delegation_caveats") {
        Some(c @ Value::Map(_)) => match model::map_get(c, k) {
            Some(Value::UInt(v)) => Some(*v),
            _ => None,
        },
        _ => None,
    }
}

/// §5.7 `mint_caveats(chain, created_at)`, read from the 0.8.4.18 text: `chain` is
/// `[leaf, ..., root]` (the presented capability's, or for stored authority the chain §6.2
/// rule 4 reads). The minted authority stands as a child of the leaf; each link is its
/// parent at depth `j`. A caveat not understood denies (`delegation_caveats_readable`, the
/// pseudocode's first block of `check_delegation_caveats`).
///
/// OURS, F372 (2026-12-21): where `created_at + ttl` is not representable the synthetic
/// child's `expires_at` saturates, so the ttl test passes ("The ttl test passes by
/// construction"). §5.6 rule 3 forbids saturating a MINIMUM's term, and the child is not
/// a token anyone encodes; read literally (term dropped → no `expires_at`) the child would
/// be refused under any `max_delegation_ttl`. The minted token's own `expires_at` drops the
/// term, as rule 4 says. Every M1 peer and `entity-core-go` saturate here too.
pub fn mint_caveats(chain: &[Entity], created_at: u64, f: u64) -> MintCarry {
    let ttl = chain.iter().filter_map(|l| caveat_uint(l, "max_delegation_ttl")).min();
    let mut fields = vec![("created_at", Value::UInt(created_at))];
    if let Some(t) = ttl {
        fields.push(("expires_at", Value::UInt(created_at.saturating_add(t))));
    }
    let child = Entity::make("system/capability/token", model::map(fields));
    let admitted = chain
        .iter()
        .enumerate()
        .all(|(j, l)| delegation_caveats_readable(l) && check_delegation_caveats(l, &child, j, f, false));
    if !admitted {
        return MintCarry { denied: true, ttl, depth: Some(0) };
    }
    // Admitted: j + 1 <= max_delegation_depth wherever present, so no term is negative.
    let depth = chain
        .iter()
        .enumerate()
        .filter_map(|(j, l)| caveat_uint(l, "max_delegation_depth").map(|d| d - (j as u64 + 1)))
        .min();
    MintCarry { denied: false, ttl, depth }
}

// ── §5.5 chain collection ─────────────────────────────────────────────────────

/// Walk to the root via `parent` hashes over `resolve`; `None` on over-depth or an
/// unreachable parent.
pub fn collect_chain(cap: &Entity, resolve: &dyn Fn(&[u8]) -> Option<Entity>) -> Option<Vec<Entity>> {
    let mut chain = vec![cap.clone()];
    let mut depth = 0;
    loop {
        let current = chain.last().unwrap();
        let Some(ph) = current.bytes_field("parent") else {
            return Some(chain);
        };
        depth += 1;
        if depth > MAX_CHAIN_DEPTH {
            return None;
        }
        let parent = resolve(ph)?;
        chain.push(parent);
    }
}

/// The ONE collection over what the request carries: a `parent` that does not decode →
/// deny; under an unrun format → 400 unsupported; past the depth bound → 400
/// `chain_depth_exceeded`; not carried → deny, whatever the store holds.
pub fn collect_carried_chain(cap: &Entity, included: &Included) -> Result<Vec<Entity>, V> {
    let mut chain = vec![cap.clone()];
    let mut depth = 1;
    loop {
        let current = chain.last().unwrap();
        let Some(pv) = current.field("parent") else {
            return Ok(chain);
        };
        let Value::Bytes(pv) = pv else { return Err(V::AuthzDeny) };
        match classify_hash(pv) {
            HashClass::Unrun => return Err(V::UnsupportedFormat),
            HashClass::Malformed | HashClass::WrongWidth => return Err(V::AuthzDeny),
            HashClass::Ok => {}
        }
        if depth > MAX_CHAIN_DEPTH {
            return Err(V::ChainTooDeep);
        }
        let Some(parent) = included.get(pv.as_slice()) else {
            return Err(V::AuthzDeny);
        };
        chain.push(parent.clone());
        depth += 1;
    }
}

fn chain_has_unrun_address(chain: &[Entity]) -> bool {
    let unrun = |v: Option<&Value>| matches!(v, Some(Value::Bytes(b)) if classify_hash(b) == HashClass::Unrun);
    chain.iter().enumerate().any(|(i, link)| {
        let g = link.field("granter");
        let granter_unrun = match g {
            Some(Value::Bytes(_)) => unrun(g),
            Some(m @ Value::Map(_)) => match model::map_get(m, "signers") {
                Some(Value::Array(sv)) => sv.iter().any(|s| unrun(Some(s))),
                _ => false,
            },
            _ => false,
        };
        granter_unrun || (i > 0 && unrun(link.field("grantee")))
    })
}

pub fn is_zero_hash(h: &[u8]) -> bool {
    h.len() == 33 && h.iter().all(|b| *b == 0)
}

// ── §3.6 multi-granter roots (M3/M4/M6) ───────────────────────────────────────

fn granter_is_multi(cap: &Entity) -> bool {
    matches!(cap.field("granter"), Some(Value::Map(_)))
}

fn multisig_shape(root: &Entity) -> Option<(Vec<Vec<u8>>, u64)> {
    let g = root.field("granter")?;
    if !matches!(g, Value::Map(_)) {
        return None;
    }
    let (Some(Value::Array(sv)), Some(Value::UInt(t))) = (model::map_get(g, "signers"), model::map_get(g, "threshold")) else {
        return None;
    };
    let signers: Option<Vec<Vec<u8>>> = sv
        .iter()
        .map(|s| match s {
            Value::Bytes(b) => Some(b.clone()),
            _ => None,
        })
        .collect();
    let signers = signers?;
    if matches!(root.field("parent"), Some(Value::Bytes(_))) {
        return None;
    }
    let n = signers.len() as u64;
    let distinct: HashSet<&Vec<u8>> = signers.iter().collect();
    if n < 2 || *t < 2 || *t > n || distinct.len() as u64 != n {
        return None;
    }
    Some((signers, *t))
}

/// §3.6 M3: the multi-signature root's structure.
pub fn m3_valid(token: &Entity) -> bool {
    multisig_shape(token).is_some()
}

fn multisig_root_ok(local_peer: &str, resolve: &dyn Fn(&[u8]) -> Option<Entity>, root: &Entity, included: &Included) -> bool {
    let Some((signers, threshold)) = multisig_shape(root) else { return false };
    let signed = |s: &[u8]| signature_verifies(&root.hash, s, resolve(s).as_ref(), included);
    let local_signed = signers
        .iter()
        .any(|s| peer_id_of(resolve(s).as_ref()).as_deref() == Some(local_peer) && signed(s));
    local_signed && signers.iter().filter(|s| signed(s)).count() as u64 >= threshold
}

// ── §5.5 per-link verification ────────────────────────────────────────────────

fn carries_minted_under(link: &Entity) -> bool {
    !matches!(link.field("minted_under"), None | Some(Value::Null))
}

fn link_has_unmatchable_path_scope(local_peer: &str, link: &Entity) -> bool {
    let Some(Value::Array(grants)) = link.field("grants") else { return false };
    grants.iter().any(|g| {
        ["handlers", "resources"].iter().any(|dim| {
            let Some(sc @ Value::Map(_)) = model::map_get(g, dim) else { return false };
            ["include", "exclude"].iter().any(|side| {
                text_elems(model::map_get(sc, side))
                    .iter()
                    .any(|p| canon(local_peer, p) == NEVER_MATCH)
            })
        })
    })
}

/// §5.2's FIRST pass over every link (core `-K` K2, 0.8.4.13, *The order*): the type
/// (`-H` H1), M3 (a multi-granter link's shape, §3.6), and a path-scope pattern that
/// canonicalizes to NEVER_MATCH (§5.4) — all before the format pass. BEFORE (until
/// 2026-12-10): M3 was judged in the link walk, after the format pass, so a threshold-1
/// root over a link under an unrun format answered 400 where 403 is owed.
pub fn chain_structurally_valid(local_peer: &str, chain: &[Entity]) -> bool {
    chain.iter().all(|l| l.typ == "system/capability/token")
        && !chain.iter().any(|l| granter_is_multi(l) && !m3_valid(l))
        && !chain.iter().any(|l| link_has_unmatchable_path_scope(local_peer, l))
}

/// §5.5 per-link verification over a collected chain (leaf..root). Returns `Allow`,
/// `AuthzDeny`, `UnresolvableGrantee`, or a deferred `Expired` / `NotYetValid`.
pub fn verify_collected_chain(
    local_peer: &str,
    root_peer: &str,
    chain: &[Entity],
    resolve: &dyn Fn(&[u8]) -> Option<Entity>,
    included: &Included,
) -> V {
    if !chain_structurally_valid(local_peer, chain) {
        return V::AuthzDeny;
    }
    let root = chain.last().unwrap();
    if granter_is_multi(root) {
        if root_peer != local_peer || !multisig_root_ok(local_peer, resolve, root, included) {
            return V::AuthzDeny;
        }
    } else {
        match root.bytes_field("granter") {
            Some(gh) if peer_id_of(resolve(gh).as_ref()).as_deref() == Some(root_peer) => {}
            _ => return V::AuthzDeny,
        }
    }
    let as_sender = root_peer != local_peer;
    let now = now_millis();
    let mut temporal = V::Allow;
    let n = chain.len();
    for (i, current) in chain.iter().enumerate() {
        if carries_minted_under(current) {
            return V::AuthzDeny;
        }
        if let Some(gh) = current.bytes_field("granter") {
            let granter = resolve(gh);
            match &granter {
                Some(g) if g.hash == gh => {}
                _ => return V::AuthzDeny,
            }
            // core -L (§1.5, §5.5 pass 4): named at that link, before its signature.
            if !granter.as_ref().is_some_and(verifies_key_type) {
                return V::UnsupportedKeyType;
            }
            if !signature_verifies(&current.hash, gh, granter.as_ref(), included) {
                return V::AuthzDeny;
            }
        } else if !granter_is_multi(current) {
            return V::AuthzDeny;
        }
        match current.bytes_field("grantee") {
            Some(geh) if resolve(geh).is_some() => {}
            _ => return V::UnresolvableGrantee,
        }
        // core -K K1 (§5.7, 0.8.4.13): a link's own unreadable caveats do not deny it; they
        // are read when a link is delegated FROM it (below). BEFORE (until 2026-12-10): the
        // carrier itself was denied.
        if !temporal_fields_representable(current) {
            return V::AuthzDeny;
        }
        if temporal == V::Allow {
            temporal = match current.uint_field("created_at") {
                Some(cr) if cr > now.saturating_add(VALIDITY_SKEW_MS) => V::NotYetValid,
                _ => validity_verdict(current, now),
            };
        }
        if i + 1 < n {
            let parent = &chain[i + 1];
            let (Some(child_peer), Some(parent_peer)) = (
                link_granter_peer(resolve, local_peer, current),
                link_granter_peer(resolve, local_peer, parent),
            ) else {
                return V::AuthzDeny;
            };
            let (pg, cg) = (parent.bytes_field("grantee"), current.bytes_field("granter"));
            if pg.is_none()
                || cg.is_none()
                || pg != cg
                || !delegation_caveats_readable(parent)
                || !is_attenuated(local_peer, &child_peer, &parent_peer, current, parent)
                || !check_delegation_caveats(parent, current, i, now, as_sender)
            {
                return V::AuthzDeny;
            }
        }
    }
    temporal
}

/// §5.5 with the expected ROOT granter named separately (§1.4 PD-2's target-minted arm);
/// a multi-signature root is only ever valid locally.
pub fn verify_capability_chain_rooted_at(
    local_peer: &str,
    root_peer: &str,
    store: &Store,
    capability: &Entity,
    included: &Included,
) -> V {
    let resolve = resolver(included, store);
    match collect_chain(capability, &resolve) {
        Some(chain) => verify_collected_chain(local_peer, root_peer, &chain, &resolve, included),
        None => V::AuthzDeny,
    }
}

pub fn verify_capability_chain(local_peer: &str, store: &Store, capability: &Entity, included: &Included) -> V {
    verify_capability_chain_rooted_at(local_peer, local_peer, store, capability, included)
}

// ── revocation and issuance records ───────────────────────────────────────────

pub fn revocation_marker_path(local_peer: &str, h: &[u8]) -> String {
    format!("/{local_peer}/system/capability/revocations/{}", model::hex(h))
}

pub fn revocation_marker_exists(local_peer: &str, store: &Store, h: &[u8]) -> bool {
    store.get_at(&revocation_marker_path(local_peer, h)).is_some()
}

pub fn issued_path(local_peer: &str, h: &[u8]) -> String {
    format!("/{local_peer}/system/capability/issued/{}", model::hex(h))
}

pub fn holds_issuance_record(local_peer: &str, store: &Store, h: &[u8]) -> bool {
    store.hash_at(&issued_path(local_peer, h)).as_deref() == Some(h)
}

/// §5.1 `is_revoked`: a marker on ANY link; an unresolvable link or a cycle is revoked.
pub fn is_revoked(local_peer: &str, store: &Store, capability: &Entity, included: &Included) -> bool {
    let resolve = resolver(included, store);
    let mut visited: HashSet<Vec<u8>> = HashSet::new();
    let mut current = capability.clone();
    loop {
        if !visited.insert(current.hash.clone()) {
            return true;
        }
        if revocation_marker_exists(local_peer, store, &current.hash) {
            return true;
        }
        let Some(ph) = current.bytes_field("parent") else { return false };
        match resolve(ph) {
            Some(p) => current = p,
            None => return true,
        }
    }
}

// ── §5.2 verify_request ───────────────────────────────────────────────────────

/// §5.2 verdict over the request envelope, in the text's order: the author and its
/// signature, the capability, the leaf's grantee (before anything resolves), the ONE
/// carried collection, `minted_under`, the structural loop, unrun addresses, every other
/// link test, then (deferred) validity, revocation and the root's issuance record.
pub fn verify_request(local_peer: &str, store: &Store, env: &Envelope) -> V {
    let exec = &env.root;
    let included = &env.included;
    let Some(author_h) = exec.bytes_field("author") else { return V::AuthnFail };
    if classify_hash(author_h) == HashClass::Unrun {
        return V::AuthorUnsupportedFormat;
    }
    let Some(author) = included.get(author_h) else { return V::AuthnFail };
    // core -L (§1.5, §5.2 step 2): an author whose key_type this peer does not verify is
    // `400 unsupported_key_type`, before its signature. BEFORE (until 2026-12-10): `401`.
    if !verifies_key_type(author) {
        return V::AuthorUnsupportedKeyType;
    }
    if !signature_verifies(&exec.hash, author_h, Some(author), included) {
        return V::AuthnFail;
    }
    let Some(cap_h) = exec.bytes_field("capability") else { return V::AuthzDeny };
    if classify_hash(cap_h) == HashClass::Unrun {
        return V::UnsupportedFormat;
    }
    let Some(cap) = included.get(cap_h) else { return V::AuthzDeny };
    let leaf_grantee = match cap.bytes_field("grantee") {
        Some(g) if !is_zero_hash(g) => g,
        _ => return V::UnresolvableGrantee,
    };
    match classify_hash(leaf_grantee) {
        HashClass::Malformed | HashClass::WrongWidth => return V::UnresolvableGrantee,
        HashClass::Unrun => return V::UnsupportedFormat,
        HashClass::Ok => {}
    }
    if leaf_grantee != author_h {
        return V::AuthzDeny;
    }
    let chain = match collect_carried_chain(cap, included) {
        Ok(c) => c,
        Err(v) => return v,
    };
    if chain.iter().any(carries_minted_under) || !chain_structurally_valid(local_peer, &chain) {
        return V::AuthzDeny;
    }
    if chain_has_unrun_address(&chain) {
        return V::UnsupportedFormat;
    }
    match verify_collected_chain(local_peer, local_peer, &chain, &carried(included), included) {
        V::Allow => {}
        v @ (V::AuthzDeny | V::UnresolvableGrantee | V::UnsupportedKeyType | V::Expired | V::NotYetValid) => return v,
        _ => return V::AuthzDeny,
    }
    if chain.iter().any(|l| revocation_marker_exists(local_peer, store, &l.hash)) {
        return V::Revoked;
    }
    if !holds_issuance_record(local_peer, store, &chain.last().unwrap().hash) {
        return V::NoIssuanceRecord;
    }
    V::Allow
}

// ── §6.3 check_path_permission ────────────────────────────────────────────────

/// §6.3's path check: handlers, operations, peers (against the local peer) and
/// resources, on ONE grant. `grant_frame` is the frame for `grant.resources` — a
/// principal capability's granter; the local peer for the serve bound and a handler's own
/// grant.
pub fn check_path_permission(
    operation: &str,
    path: &str,
    token: &Entity,
    handler_pattern: &str,
    local_peer: &str,
    grant_frame: Option<&str>,
) -> bool {
    if token.typ != "system/capability/token" {
        return false;
    }
    check_path_permission_grants(operation, path, &grants_of_token(token), handler_pattern, local_peer, grant_frame)
}

pub fn check_path_permission_grants(
    operation: &str,
    path: &str,
    grants: &[GrantRec],
    handler_pattern: &str,
    local_peer: &str,
    grant_frame: Option<&str>,
) -> bool {
    let frame = grant_frame.unwrap_or(local_peer);
    let cp = canon(local_peer, path);
    grants.iter().any(|g| {
        grant_readable(g)
            && constraints_declared(g, &[])
            && matches_scope(local_peer, handler_pattern, &g.handlers, Kind::Path)
            && matches_scope(local_peer, operation, &g.operations, Kind::Id)
            && peers_match(local_peer, local_peer, &default_peers(local_peer, g))
            && matches_scope(frame, &cp, &g.resources, Kind::Path)
    })
}

/// `SDK-OPERATIONS` §11.3 SEC-3: is `identity_hash` a GRANTER in the VERIFIED authority
/// chain of the capability `cap_hash`?
pub fn identity_in_authority_chain(
    env: &Envelope,
    store: &Store,
    local_peer: &str,
    cap_hash: &[u8],
    identity_hash: &[u8],
) -> bool {
    let resolve = resolver(&env.included, store);
    let Some(cap) = resolve(cap_hash).filter(|c| c.typ == "system/capability/token") else {
        return false;
    };
    if verify_capability_chain(local_peer, store, &cap, &env.included) != V::Allow {
        return false;
    }
    collect_chain(&cap, &resolve)
        .is_some_and(|chain| chain.iter().any(|l| l.bytes_field("granter") == Some(identity_hash)))
}

// ── §1.4 PD-2: outbound sub-dispatch authorization ────────────────────────────

/// Strip the scheme and a leading peer_id segment, answering the peer-relative path.
pub fn peer_relative_of(uri: &str) -> String {
    let p = normalize_uri(uri);
    let Some(rest) = p.strip_prefix('/') else { return p };
    match rest.find('/') {
        Some(i) if is_peer_id(&rest[..i]) => rest[i + 1..].to_string(),
        _ => rest.to_string(),
    }
}

/// Store key of a handler's OWN grant (§6.8), tolerant of either pattern form.
pub fn grant_path_for(local_peer: &str, pattern: &str) -> String {
    let prefix = format!("/{local_peer}/");
    let rel = pattern.strip_prefix(&prefix).unwrap_or(pattern);
    format!("/{local_peer}/system/capability/grants/{rel}")
}

/// §1.4 presented authority: the chain verifies (temporal verdicts relax), its root is a
/// single-signature root granted by the TARGET, its leaf grantee is the local peer — then
/// Dimension 4 relaxes to THE TARGET and nothing wider. Grants, expiry and revocation are
/// the target's to decide on arrival.
fn target_minted_peers_relaxation(
    local_peer: &str,
    target_peer: &str,
    store: &Store,
    cred: &Entity,
    included: &Included,
) -> Option<Scope> {
    if target_peer == local_peer {
        return None;
    }
    match verify_capability_chain_rooted_at(local_peer, target_peer, store, cred, included) {
        V::Allow | V::Expired | V::NotYetValid => {}
        _ => return None,
    }
    let geh = cred.bytes_field("grantee")?;
    let resolve = resolver(included, store);
    (peer_id_of(resolve(geh).as_ref()).as_deref() == Some(local_peer)).then(|| Scope::of(vec![target_peer.to_string()]))
}

/// §1.4's PD-2 gate: the executing handler's grant decides all four dimensions in the
/// local frame; a target-minted credential relaxes Dimension 4 and only that.
#[allow(clippy::too_many_arguments)]
pub fn check_outbound_sub_dispatch(
    local_peer: &str,
    target_peer: &str,
    handler_pattern: &str,
    operation: &str,
    store: &Store,
    handler_grant: &Entity,
    resource: &Value,
    cred: Option<&Entity>,
    included: &Included,
) -> bool {
    let relax_to = cred.and_then(|c| target_minted_peers_relaxation(local_peer, target_peer, store, c, included));
    grants_of_token(handler_grant).iter().any(|g| {
        grant_readable(g)
            && matches_scope(local_peer, handler_pattern, &g.handlers, Kind::Path)
            && matches_scope(local_peer, operation, &g.operations, Kind::Id)
            && check_resource_scope(local_peer, local_peer, Some(resource), &g.resources)
            && (peers_match(local_peer, target_peer, &default_peers(local_peer, g))
                || relax_to.as_ref().is_some_and(|r| peers_match(local_peer, target_peer, r)))
    })
}

/// A K-of-N `granter` value (§3.6): `{signers, threshold}`.
pub fn multi_granter_value(signers: &[Vec<u8>], threshold: u64) -> Value {
    model::map(vec![
        ("signers", Value::Array(signers.iter().map(|s| Value::Bytes(s.clone())).collect())),
        ("threshold", Value::UInt(threshold)),
    ])
}

#[cfg(test)]
mod tests;
