//! The built-in handlers' bodies (core 0.8.4.11 §6.2, §6.3; GUIDE-CONFORMANCE §7a):
//! `system/tree`, `system/capability`, `system/handler`, and the opt-in
//! `system/validate/{echo, dispatch-outbound}`. Dispatch (§6.5) has already run the
//! chain — address, structure, `verify_request`, resolution, scope, the deferred
//! verdicts and the handler's own grant — before any of these is reached.
//!
//! Rewritten at the `0.8.2.31 → 0.8.4.11` catch-up from the text, with the keystone
//! `python` peer's `handlers.py` as the translation reference for what the text left to
//! the reader (logged in `status/SPEC-AMBIGUITY-LOG.md`).

use crate::value::{Key, Value};

use super::capability::{self as cap, GrantRec};
use super::core::{err_out, now_ms, ok, ok_inc, Conn, Minted, Outcome, Peer};
use super::model::{self, classify_hash, hex, Entity, Envelope, HashClass};
use super::store::ExecContext;
use super::wire;

/// What a built-in body is handed (§6.6's context, the built-in subset).
pub(crate) struct Ctx<'a> {
    pub exec: &'a Entity,
    pub env: &'a Envelope,
    pub conn: &'a Conn,
    pub caller_cap: Option<&'a Entity>,
    /// Peer-relative pattern the request resolved to.
    pub pattern: String,
    pub handler_grant: Option<Entity>,
}

impl<'a> Ctx<'a> {
    fn params(&self) -> Option<Entity> {
        self.exec.entity_field("params")
    }

    fn exec_context(&self, peer: &Peer) -> Option<ExecContext> {
        let mut c = peer.exec_context(self.exec, &self.pattern);
        c.handler_grant = self.handler_grant.as_ref().map(|g| g.hash.clone());
        Some(c)
    }
}

fn op501(op: &str) -> Outcome {
    err_out(501, "unsupported_operation", Some(op))
}

fn resource_target(rel: &str) -> Value {
    model::map(vec![("targets", model::text_array(&[rel]))])
}

fn params_map(p: &Option<Entity>) -> Value {
    match p {
        Some(e) if matches!(e.data, Value::Map(_)) => e.data.clone(),
        _ => Value::Map(vec![]),
    }
}

fn all_hex_lower(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// Validate a caller-supplied resource target (§1.4 / §5.4): §1.4's path rules (no
/// control character, no empty segment), a peer-id first segment in its declared form
/// when absolute, and no `.`/`..` segment.
fn path_flex_ok(target: &str) -> bool {
    if !cap::path_rules_hold(target) {
        return false;
    }
    let segs: Vec<&str> = target.split('/').collect();
    let mut body: Vec<&str> = if target.starts_with('/') {
        if segs.len() >= 2 && segs[0].is_empty() {
            if !cap::is_peer_id(segs[1]) || cap::non_canonical_peer_segment(target) {
                return false;
            }
            segs[1..].to_vec()
        } else {
            return false;
        }
    } else {
        segs
    };
    if body.last() == Some(&"") {
        body.pop();
    }
    body.iter().all(|s| !s.is_empty() && *s != "." && *s != "..")
}

// ── §6.3 put admission ────────────────────────────────────────────────────────

/// §6.3's `put` admission ladder. `put` is a RECEIPT path: the submitter authors the
/// entity, the peer validates what it received (§1.8 item 1) and never authors a
/// submitted entity's `content_hash` on the submitter's behalf. 1 STRUCTURE (→ 400
/// `invalid_request`; a well-formed hash under a format this peer cannot verify → 400
/// `unsupported_content_hash_format`), 2 HASH (→ 400 `hash_mismatch`).
fn admit_put(v: &Value) -> Result<Entity, Outcome> {
    let refuse = |code: &str, msg: &str| Err(err_out(400, code, Some(msg)));
    if !matches!(v, Value::Map(_)) {
        return refuse("invalid_request", "put: entity is not a map");
    }
    let typ = match model::map_get(v, "type") {
        Some(Value::Text(t)) if !t.is_empty() => t.clone(),
        _ => return refuse("invalid_request", "put: entity.type absent, empty or not a text string"),
    };
    let Some(data) = model::map_get(v, "data").cloned() else {
        return refuse("invalid_request", "put: entity.data absent");
    };
    let carried = match model::map_get(v, "content_hash") {
        Some(Value::Bytes(b)) if !b.is_empty() => b.clone(),
        _ => return refuse("invalid_request", "put: entity.content_hash absent or not a byte string"),
    };
    match classify_hash(&carried) {
        HashClass::Malformed => {
            return refuse("invalid_request", "put: entity.content_hash is not a well-formed system/hash")
        }
        HashClass::Unrun => {
            return refuse("unsupported_content_hash_format", "put: unsupported content_hash_format")
        }
        HashClass::WrongWidth => {
            return refuse("invalid_request", "put: content_hash length does not match its format code")
        }
        HashClass::Ok => {}
    }
    if crate::content_hash::content_hash(&typ, data.clone(), 0x00) != carried {
        return refuse("hash_mismatch", "put: content_hash does not match content_hash({type, data})");
    }
    Ok(Entity { typ, data, hash: carried })
}

/// core 0.8.4.20 §6.3 *`put`'s result* (`-M`): a `put` that succeeds answers a `system/hash` whose
/// `data` IS the hash now bound at the path (a byte string, never a map carrying it): the written
/// entity's `content_hash`, or `ZERO_HASH` (§1.2) after a removal. It is the value a following
/// conditional `put` names in `expected_hash`. BEFORE (until 2026-12-21): `{hash: h}` for a write and
/// `system/tree/put-result {removed: true}` for a removal.
fn put_result(bound: &[u8]) -> Entity {
    Entity::make("system/hash", Value::Bytes(bound.to_vec()))
}

// ── §6.3 the tree handler ─────────────────────────────────────────────────────

/// §6.3 `check_caller_path`: the principal's capability (its patterns in its granter's
/// frame) AND the handler's serve bound (local frame) both cover `path`.
fn check_caller_path(
    local: &str,
    principal_frame: &str,
    operation: &str,
    path: &str,
    principal: &Entity,
    ceiling: &[GrantRec],
    handler_pattern: &str,
) -> bool {
    cap::check_path_permission(operation, path, principal, handler_pattern, local, Some(principal_frame))
        && cap::check_path_permission_grants(operation, path, ceiling, handler_pattern, local, None)
}

fn caller_excludes(exec: &Entity) -> Vec<String> {
    match exec.field("resource").and_then(|r| model::map_get(r, "exclude")) {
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

impl Peer {
    pub(crate) fn builtin(&self, ctx: &Ctx<'_>) -> Option<Outcome> {
        let op = ctx.exec.text_field("operation").unwrap_or("");
        Some(match ctx.pattern.as_str() {
            "system/tree" => match op {
                "get" => self.tree_get(ctx),
                "put" => self.tree_put(ctx),
                _ => op501(op),
            },
            "system/capability" => match op {
                "request" => self.cap_request(ctx),
                "delegate" => self.cap_delegate(ctx),
                "revoke" => self.cap_revoke(ctx),
                "configure" => self.cap_configure(ctx),
                _ => op501(op),
            },
            "system/handler" => match op {
                "register" => self.handlers_register(ctx),
                "unregister" => self.handlers_unregister(ctx),
                _ => op501(op),
            },
            "system/validate/echo" if self.conformance => match op {
                "echo" => match ctx.params() {
                    Some(p) => ok(p),
                    None => err_out(400, "invalid_params", Some("echo requires a params entity")),
                },
                _ => op501(op),
            },
            "system/validate/dispatch-outbound" if self.conformance => match op {
                "dispatch" => self.dispatch_outbound(ctx),
                _ => op501(op),
            },
            _ => return None,
        })
    }

    /// §6.3 / §6.8 row 1: the caller's capability and the serve bound.
    fn caller_path_allowed(&self, ctx: &Ctx<'_>, operation: &str, path: &str) -> bool {
        let Some(caller) = ctx.caller_cap else { return true };
        let Some(bound) = self.serve_bound(&ctx.pattern) else { return false };
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        let Some(frame) = cap::link_granter_peer(&resolve, &self.local_peer, caller).filter(|f| !f.is_empty()) else {
            return false;
        };
        check_caller_path(&self.local_peer, &frame, operation, path, caller, &bound, &ctx.pattern)
    }

    fn entry_visible(&self, ctx: &Ctx<'_>, dir_path: &str, segment: &str) -> bool {
        let child = if dir_path.ends_with('/') {
            format!("{dir_path}{segment}")
        } else {
            format!("{dir_path}/{segment}")
        };
        let cp = cap::canon(&self.local_peer, &child);
        if caller_excludes(ctx.exec)
            .iter()
            .any(|x| cap::matches_pattern(&cp, &cap::canon(&self.local_peer, x)))
        {
            return false;
        }
        self.caller_path_allowed(ctx, "get", &child)
    }

    /// A directory listing FILTERED per §6.3 (each entry checked; `count` is the
    /// filtered count), paged by `limit`/`offset`. An entry is the bare
    /// `system/tree/listing-entry` map, never wrapped as an entity (NTS §2.8).
    fn build_listing(&self, path: &str, ctx: &Ctx<'_>) -> Outcome {
        let params = params_map(&ctx.params());
        let mut limit: Option<u64> = None;
        let mut offset = 0u64;
        for k in ["limit", "offset"] {
            match model::map_get(&params, k) {
                None | Some(Value::Null) => {}
                Some(Value::UInt(n)) => {
                    if k == "limit" {
                        limit = Some(*n)
                    } else {
                        offset = *n
                    }
                }
                Some(_) => return err_out(400, "invalid_params", Some("get: limit and offset are primitive/uint")),
            }
        }
        let mut entries: Vec<(Key, Value)> = Vec::new();
        let mut count = 0u64;
        for row in self.store.listing(path) {
            if !self.entry_visible(ctx, path, &row.seg) {
                continue;
            }
            let mut data = vec![(Key::Text("has_children".into()), Value::Bool(row.has_children))];
            if let Some(h) = &row.hash {
                data.push((Key::Text("hash".into()), Value::Bytes(h.clone())));
            }
            let idx = count;
            count += 1;
            if idx < offset || limit.is_some_and(|l| idx - offset >= l) {
                continue;
            }
            entries.push((Key::Text(row.seg.clone()), Value::Map(data)));
        }
        ok(Entity::make(
            "system/tree/listing",
            model::map(vec![
                ("path", model::text(path)),
                ("entries", Value::Map(entries)),
                ("count", Value::UInt(count)),
                ("offset", Value::UInt(offset)),
            ]),
        ))
    }

    fn tree_get(&self, ctx: &Ctx<'_>) -> Outcome {
        let local = &self.local_peer;
        let Some(eff) = cap::effective_targets(local, ctx.exec) else {
            // BROAD-RESULT: the absent case is the root listing, checked on its prefix,
            // the root, as naming it is.
            let root = format!("/{local}/");
            if !self.caller_path_allowed(ctx, "get", &root) {
                return err_out(403, "capability_denied", Some(&root));
            }
            return self.build_listing(&root, ctx);
        };
        match eff.len() {
            0 => return err_out(400, "path_required", Some("tree: effective target list is empty")),
            1 => {}
            _ => return err_out(400, "ambiguous_resource", Some("tree: more than one effective target")),
        }
        let target = &eff[0];
        if !path_flex_ok(target) {
            return err_out(400, "invalid_path", Some(target));
        }
        if target.is_empty() || target.ends_with('/') {
            let c = cap::canonicalize(local, target).unwrap_or_else(|| target.clone());
            return self.build_listing(&c, ctx);
        }
        if cap::is_pattern_path(target) {
            return err_out(400, "malformed_resource", Some(target));
        }
        let path = cap::canonicalize(local, target).unwrap_or_else(|| target.clone());
        if !self.caller_path_allowed(ctx, "get", &path) {
            return err_out(403, "capability_denied", Some(&path));
        }
        let params = params_map(&ctx.params());
        let mode = match model::map_get(&params, "mode") {
            None | Some(Value::Null) => "entity",
            Some(Value::Text(m)) if m == "entity" || m == "hash" => m.as_str(),
            Some(_) => return err_out(400, "invalid_params", Some("get: mode is \"entity\" or \"hash\"")),
        };
        match self.store.get_at(&path) {
            None => err_out(404, "not_found", Some(&path)),
            Some(e) if mode == "hash" => ok(Entity::make("system/hash", Value::Bytes(e.hash))),
            Some(e) => ok(e),
        }
    }

    fn tree_put(&self, ctx: &Ctx<'_>) -> Outcome {
        let local = &self.local_peer;
        let eff = cap::effective_targets(local, ctx.exec).unwrap_or_default();
        match eff.len() {
            0 => return err_out(400, "path_required", Some("tree: put requires a resource target")),
            1 => {}
            _ => return err_out(400, "ambiguous_resource", Some("tree: more than one effective target")),
        }
        let target = &eff[0];
        if !path_flex_ok(target) {
            return err_out(400, "invalid_path", Some(target));
        }
        if cap::is_pattern_path(target) || target.ends_with('/') {
            return err_out(400, "malformed_resource", Some(target));
        }
        let path = cap::canonicalize(local, target).unwrap_or_else(|| target.clone());
        if !self.caller_path_allowed(ctx, "put", &path) {
            return err_out(403, "capability_denied", Some(&path));
        }
        let params = params_map(&ctx.params());
        let entity = match model::map_get(&params, "entity") {
            None | Some(Value::Null) => None,
            Some(raw) => match admit_put(raw) {
                Ok(e) => Some(e),
                Err(o) => return o,
            },
        };
        let current = self.store.hash_at(&path);
        if let Some(ev) = model::map_get(&params, "expected_hash") {
            let create = match ev {
                Value::Null => true,
                Value::Bytes(b) if b.len() == 33 && b.iter().all(|x| *x == 0) => true,
                Value::Bytes(b) => match classify_hash(b) {
                    HashClass::Malformed | HashClass::WrongWidth => {
                        return err_out(400, "invalid_params", Some("put: expected_hash is not a well-formed system/hash"))
                    }
                    HashClass::Unrun => {
                        return err_out(400, "unsupported_content_hash_format", Some("put: expected_hash"))
                    }
                    HashClass::Ok => false,
                },
                _ => return err_out(400, "invalid_params", Some("put: expected_hash is not a system/hash")),
            };
            let holds = match (ev, &current) {
                (Value::Bytes(b), Some(c)) => !create && c == b,
                _ => false,
            };
            if (create && current.is_some()) || (!create && !holds) {
                return err_out(409, "hash_mismatch", Some(&path));
            }
        }
        let ec = ctx.exec_context(self);
        match entity {
            None => {
                if current.is_none() {
                    return err_out(404, "not_found", Some(&path));
                }
                self.store.unbind_with_context(&path, ec);
                ok(put_result(&[0u8; 33]))
            }
            Some(e) => {
                self.store.bind_with_context(&path, &e, ec);
                ok(put_result(&e.hash))
            }
        }
    }

    // ── §6.2 the capability handler ───────────────────────────────────────────

    /// §6.8 row 2: a write the handler makes on its own behalf is covered by its own
    /// grant (a handler with no grant covers nothing).
    fn own_put(&self, ctx: &Ctx<'_>, path: &str) -> bool {
        if ctx.caller_cap.is_none() {
            return true;
        }
        ctx.handler_grant
            .as_ref()
            .is_some_and(|g| cap::check_path_permission("put", path, g, "system/tree", &self.local_peer, None))
    }

    /// Persist the presented authority's chain links, so an entry minted under it
    /// resolves its authority later (§6.2 rule 3). False when the chain does not collect.
    fn retain_chain(&self, ctx: &Ctx<'_>) -> bool {
        let Some(caller) = ctx.caller_cap else { return true };
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        match cap::collect_chain(caller, &resolve) {
            Some(chain) => {
                for l in &chain {
                    self.store.put_entity(l);
                }
                true
            }
            None => false,
        }
    }

    fn mint_bounded(
        &self,
        ctx: &Ctx<'_>,
        req_grants: Option<&Value>,
        grantee: &[u8],
        parent: Option<&[u8]>,
        ceiling: Option<(Vec<GrantRec>, Option<Entity>)>,
        within: &dyn Fn(&Value) -> bool,
        parent_term: Option<u64>,
    ) -> Outcome {
        let Some(grants) = req_grants else {
            return err_out(400, "invalid_request", Some("grants: absent or not an array"));
        };
        if let Some(bad) = mint_readability_refusal(grants)
            .or_else(|| mint_peers_refusal(grants))
            .or_else(|| mint_never_match_refusal(&self.local_peer, grants))
        {
            return bad;
        }
        // core 0.8.4.18 `request` step 2a (§6.2 *Mints at a caller's request* rule 4): the
        // mint is judged as a delegation from the presented capability, before step 3. A
        // denying chain refuses 403 capability_denied, unless the ask's grants are empty,
        // which mint and carry depth 0. `delegate` (parent = Some) is bounded by its parent
        // link and needs no further rule.
        let created_at = now_ms();
        let carry = match (parent, ctx.caller_cap) {
            (None, Some(c)) => Some(self.presented_carry(ctx, c, created_at)),
            _ => None,
        };
        if let Some(c) = &carry {
            if c.denied && matches!(grants, Value::Array(g) if !g.is_empty()) {
                return err_out(403, "capability_denied", Some("request: the presented chain forbids the mint (rule 4)"));
            }
        }
        if ctx.caller_cap.is_none() || !within(grants) {
            return err_out(403, "scope_exceeds_authority", None);
        }
        if let Some((ceil, _)) = &ceiling {
            if !grants_within_framed(&self.local_peer, &self.local_peer, grants, ceil) {
                return err_out(403, "scope_exceeds_authority", None);
            }
        }
        let params = ctx.params();
        let mut terms = vec![parent_term, ctx.caller_cap.and_then(|c| c.uint_field("expires_at"))];
        // step 4's fourth term: created_at + ttl_in_force (rule 4), dropped where not representable.
        terms.push(carry.as_ref().and_then(|c| super::core::duration_term(created_at, c.ttl)));
        if let Some((_, Some(entry))) = &ceiling {
            if entry.typ == "system/capability/policy-entry" && self.policy_entry_live(Some(entry)) {
                terms.push(super::core::duration_term(created_at, entry.uint_field("ttl_ms")));
                terms.push(entry.uint_field("expires_at"));
            }
        }
        terms.push(super::core::duration_term(
            created_at,
            params.as_ref().and_then(|p| p.uint_field("ttl_ms")),
        ));
        let expires_at = terms.into_iter().flatten().min();
        if parent.is_none() && expires_at.is_some_and(|e| e <= created_at) {
            return err_out(403, "capability_expired", Some("request: the minted interval is empty"));
        }
        let Value::Array(g) = grants else { unreachable!() };
        let minted = self.mint_carrying(
            grantee,
            g.clone(),
            parent.map(|p| ("parent", p)),
            created_at,
            expires_at,
            parent.is_none(),
            carry.and_then(|c| c.depth),
        );
        self.grant_outcome(minted)
    }

    /// §5.7 `mint_caveats` over the PRESENTED capability's chain (§5.5), resolved through the
    /// request's view. A chain that does not resolve was already refused at verify; read as
    /// the leaf alone here, which can only under-count a caveat, never invent one.
    fn presented_carry(&self, ctx: &Ctx<'_>, presented: &Entity, created_at: u64) -> cap::MintCarry {
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        let chain = cap::collect_chain(presented, &resolve).unwrap_or_else(|| vec![presented.clone()]);
        cap::mint_caveats(&chain, created_at, created_at)
    }

    pub(crate) fn grant_outcome(&self, minted: Minted) -> Outcome {
        let grant = Entity::make(
            "system/capability/grant",
            model::map(vec![("token", model::bytes(&minted.token.hash))]),
        );
        ok_inc(grant, vec![minted.token, self.identity.peer_entity.clone(), minted.signature])
    }

    fn request_ceiling(&self, ctx: &Ctx<'_>, author: &[u8]) -> Option<(Vec<GrantRec>, Option<Entity>)> {
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        let sp = resolve(author).filter(|e| e.typ == "system/peer");
        let pid = cap::peer_id_of(sp.as_ref()).unwrap_or_default();
        let (entry, matched) = self.matched_policy_entry(author, &pid);
        if !matched {
            return None;
        }
        let grants = match self.seed_entry_grants(entry.as_ref()) {
            Some(g) => g.iter().map(GrantRec::of).collect(),
            None => vec![],
        };
        Some((grants, entry))
    }

    fn cap_request(&self, ctx: &Ctx<'_>) -> Outcome {
        let Some(author) = ctx.exec.bytes_field("author") else {
            return err_out(403, "capability_denied", None);
        };
        let params = ctx.params();
        let grants = params.as_ref().and_then(|p| p.field("grants")).cloned();
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        let within = |g: &Value| grants_within_capability(&self.local_peer, g, ctx.caller_cap, &resolve);
        let ceiling = self.request_ceiling(ctx, author);
        self.mint_bounded(ctx, grants.as_ref(), author, None, ceiling, &within, None)
    }

    fn cap_delegate(&self, ctx: &Ctx<'_>) -> Outcome {
        let params = ctx.params();
        let author = ctx.exec.bytes_field("author");
        let Some(ph) = params.as_ref().and_then(|p| p.bytes_field("parent")).map(|b| b.to_vec()) else {
            return err_out(400, "unexpected_params", Some("delegate: parent required"));
        };
        if ph.iter().all(|b| *b == 0) {
            return err_out(400, "unexpected_params", Some("delegate: zero parent"));
        }
        if author != Some(self.identity.identity_hash.as_slice()) {
            return err_out(501, "unsupported_operation", Some("delegate: same-peer-only in v1"));
        }
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        let parent = match resolve(&ph) {
            Some(p) if p.typ == "system/capability/token" => p,
            _ => return err_out(403, "capability_denied", Some("delegate: the parent does not resolve")),
        };
        if parent.bytes_field("grantee") != author {
            return err_out(403, "capability_denied", Some("delegate: the caller does not hold the parent"));
        }
        let Some(frame) = cap::link_granter_peer(&resolve, &self.local_peer, &parent).filter(|f| !f.is_empty()) else {
            return err_out(403, "capability_denied", Some("delegate: the parent's granter does not resolve"));
        };
        let pgrants = cap::grants_of_token(&parent);
        let within = |g: &Value| grants_within_framed(&self.local_peer, &frame, g, &pgrants);
        let grants = params.as_ref().and_then(|p| p.field("grants")).cloned();
        self.mint_bounded(
            ctx,
            grants.as_ref(),
            author.unwrap(),
            Some(&ph),
            None,
            &within,
            parent.uint_field("expires_at"),
        )
    }

    /// Authorized on the marker it writes (§6.2): `check_grant_covers` over
    /// `system/capability/revocations/{hex}`; written under the handler's own grant.
    fn cap_revoke(&self, ctx: &Ctx<'_>) -> Outcome {
        let params = ctx.params();
        let Some(token_h) = params.as_ref().and_then(|p| p.bytes_field("token")).map(|b| b.to_vec()) else {
            return err_out(400, "unexpected_params", Some("revoke: missing token"));
        };
        if token_h.iter().all(|b| *b == 0) {
            return err_out(400, "invalid_params", Some("revoke: zero token"));
        }
        let marker_rel = format!("system/capability/revocations/{}", hex(&token_h));
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        if !self.check_grant_covers("system/capability", "revoke", &resource_target(&marker_rel), ctx.caller_cap, &resolve) {
            return err_out(403, "capability_denied", Some(&format!("revoke: the capability does not cover {marker_rel}")));
        }
        let path = format!("/{}/{marker_rel}", self.local_peer);
        if !self.own_put(ctx, &path) {
            return err_out(403, "permission_denied", Some("revoke: outside the capability handler's own grant"));
        }
        if self.store.hash_at(&path).is_none() {
            let marker = Entity::make(
                "system/capability/revocation",
                model::map(vec![("token", Value::Bytes(token_h)), ("revoked_at", Value::UInt(now_ms()))]),
            );
            self.store.bind_with_context(&path, &marker, ctx.exec_context(self));
        }
        ok(wire::empty_params())
    }

    /// §6.2 `configure`: a `peer_pattern` of one of §6.2's forms; authorized on the
    /// policy path it writes; the entry grants no more than the caller's capability,
    /// carries its expiry and `minted_under` (rule 3); written under the handler's own
    /// grant, the presented chain persisted.
    fn cap_configure(&self, ctx: &Ctx<'_>) -> Outcome {
        let params = ctx.params();
        let Some(pp) = params.as_ref().and_then(|p| p.text_field("peer_pattern")).map(str::to_string) else {
            return err_out(400, "unexpected_params", Some("configure: missing peer_pattern"));
        };
        if pp == "default" || cap::is_canonical_peer_id(&pp) {
        } else if !pp.is_empty() && all_hex_lower(&pp) {
            if !(pp.len() == 66 && pp.starts_with("00")) {
                return err_out(400, "invalid_request", Some("configure: a hex peer_pattern is 00 + 64 lowercase hex"));
            }
        } else if cap::peer_id_decodes(&pp) {
            return err_out(400, "unsupported_key_type", Some("configure: peer_pattern"));
        } else {
            return err_out(400, "invalid_request", Some("configure: peer_pattern is none of section 6.2's forms"));
        }
        let policy_rel = format!("system/capability/policy/{pp}");
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        if !self.check_grant_covers("system/capability", "configure", &resource_target(&policy_rel), ctx.caller_cap, &resolve) {
            return err_out(403, "capability_denied", Some(&format!("configure: the capability does not cover {policy_rel}")));
        }
        let grants = params.as_ref().and_then(|p| p.field("grants")).cloned().unwrap_or(Value::Null);
        if let Some(bad) = mint_readability_refusal(&grants).or_else(|| mint_peers_refusal(&grants)) {
            return bad;
        }
        // core 0.8.4.18 configure's Order: classification, this path's 403, then rule 4
        // (403 capability_denied, an empty entry excepted), then scope_exceeds_authority. The
        // entry carries no caveats of its own: a token minted under it reads them through its
        // `minted_under` (§4.4).
        if let Some(c) = ctx.caller_cap {
            let carry = self.presented_carry(ctx, c, now_ms());
            if carry.denied && matches!(&grants, Value::Array(g) if !g.is_empty()) {
                return err_out(403, "capability_denied", Some("configure: the presented chain forbids the mint (rule 4)"));
            }
        }
        if ctx.caller_cap.is_some() && !grants_within_capability(&self.local_peer, &grants, ctx.caller_cap, &resolve) {
            return err_out(403, "scope_exceeds_authority", Some("configure: the entry grants more than the caller's capability covers"));
        }
        let Value::Map(kvs) = params_map(&params) else { unreachable!() };
        let mut data: Vec<(Key, Value)> = kvs
            .into_iter()
            .filter(|(k, _)| !matches!(k, Key::Text(t) if t == "expires_at" || t == "parent" || t == "minted_under"))
            .collect();
        if let Some(c) = ctx.caller_cap {
            if let Some(ex) = c.uint_field("expires_at") {
                if ex <= now_ms() {
                    return err_out(403, "capability_expired", Some("configure: the presented capability's expires_at is not later than the mint"));
                }
                data.push((Key::Text("expires_at".into()), Value::UInt(ex)));
            }
            data.push((Key::Text("minted_under".into()), Value::Bytes(c.hash.clone())));
        }
        let entry = Entity::make("system/capability/policy-entry", Value::Map(data));
        let path = format!("/{}/{policy_rel}", self.local_peer);
        if !self.retain_chain(ctx) || !self.own_put(ctx, &path) {
            return err_out(403, "permission_denied", Some("configure: outside the capability handler's own grant"));
        }
        self.store.bind_with_context(&path, &entry, ctx.exec_context(self));
        ok(wire::empty_params())
    }

    // ── §6.2 the handlers handler ─────────────────────────────────────────────

    /// The install pattern is the resource's: one effective target, concrete,
    /// `system/handler/{pattern}` (§6.2).
    fn register_pattern(&self, exec: &Entity) -> Result<String, Outcome> {
        let eff = cap::effective_targets(&self.local_peer, exec).unwrap_or_default();
        match eff.len() {
            0 => return Err(err_out(400, "path_required", Some("register/unregister require a resource target"))),
            1 => {}
            _ => return Err(err_out(400, "ambiguous_resource", Some("register/unregister require exactly one resource target"))),
        }
        if cap::is_pattern_path(&eff[0]) || eff[0].ends_with('/') {
            return Err(err_out(400, "malformed_resource", Some(&eff[0])));
        }
        let prefix = format!("/{}/system/handler/", self.local_peer);
        match cap::canonicalize(&self.local_peer, &eff[0]) {
            Some(t) if t.starts_with(&prefix) && t.len() > prefix.len() => Ok(t[prefix.len()..].to_string()),
            // §3.3: a target that is present and not a usable path for this operation.
            _ => Err(err_out(400, "malformed_resource", Some("the resource target is system/handler/{pattern}"))),
        }
    }

    fn handlers_register(&self, ctx: &Ctx<'_>) -> Outcome {
        let local = &self.local_peer;
        let pattern = match self.register_pattern(ctx.exec) {
            Ok(p) => p,
            Err(o) => return o,
        };
        let Some(req) = ctx.params() else {
            return err_out(400, "unexpected_params", Some("register: missing params"));
        };
        if req.typ != "system/handler/register-request" {
            return err_out(400, "unexpected_params", Some(&format!("register expects register-request, got {}", req.typ)));
        }
        let absp = |rel: &str| format!("/{local}/{rel}");
        let interface_rel = format!("system/handler/{pattern}");
        let manifest = req.field("manifest").filter(|m| matches!(m, Value::Map(_))).cloned().unwrap_or(Value::Map(vec![]));
        let mget = |k: &str| model::map_get(&manifest, k);
        if let Some(mp) = mget("pattern") {
            if mp != &Value::Text(pattern.clone()) {
                return err_out(400, "manifest_pattern_mismatch", Some(&format!("register: manifest.pattern is not the resource's pattern {pattern}")));
            }
        }
        let name = match mget("name") {
            Some(Value::Text(n)) => n.clone(),
            _ => pattern.clone(),
        };
        let operations = mget("operations").cloned().unwrap_or(Value::Map(vec![]));
        let grant_scope: Vec<Value> = match (req.field("requested_scope"), mget("internal_scope")) {
            (Some(Value::Array(rs)), _) => rs.clone(),
            (_, Some(Value::Array(is))) => is.clone(),
            _ => vec![],
        };
        let Some(authority) = ctx.caller_cap else {
            return err_out(403, "capability_denied", Some("register: a mint at no authority"));
        };
        let resolve = cap::resolver(&ctx.env.included, &self.store);
        // core 0.8.4.18 register's pseudocode (rule 4, §5.7): judged as a delegation from the
        // authority this access runs under, before scope; an empty grant scope passes nothing
        // on and is never refused for a caveat. The grant carries no delegation_caveats: a
        // later mint by the handler reads them through its `minted_under`.
        let created_at = now_ms();
        let carry = self.presented_carry(ctx, authority, created_at);
        if carry.denied && !grant_scope.is_empty() {
            return err_out(403, "capability_denied", Some("register: the presented chain forbids the mint (rule 4)"));
        }
        if !grants_within_capability(local, &Value::Array(grant_scope.clone()), Some(authority), &resolve) {
            return err_out(403, "scope_exceeds_authority", Some("register: the handler's grant exceeds the authority of this access"));
        }
        // rules 2 and 4: MIN_DEFINED(presented.expires_at, now + ttl in force), overflow dropped.
        let expiry = [authority.uint_field("expires_at"), super::core::duration_term(created_at, carry.ttl)]
            .into_iter()
            .flatten()
            .min();
        if expiry.is_some_and(|e| e <= created_at) {
            return err_out(403, "capability_expired", Some("register: the presented capability's expires_at is not later than the mint"));
        }
        // A `register` at a caller's request performs all five writes (§6.2): the grant's
        // `minted_under` is the link back to the token that authorized it.
        let minted = self.mint(
            &self.identity.identity_hash,
            grant_scope,
            Some(("minted_under", &authority.hash)),
            created_at,
            expiry,
            false,
        );
        let types = req.field("types").filter(|t| matches!(t, Value::Map(_))).cloned();
        let mut writes = vec![absp(&pattern), absp(&interface_rel), absp(&format!("system/capability/grants/{pattern}"))];
        if let Some(Value::Map(kvs)) = &types {
            for (k, _) in kvs {
                if let Key::Text(t) = k {
                    writes.push(absp(&format!("system/type/{t}")));
                }
            }
        }
        if !self.retain_chain(ctx) || !writes.iter().all(|w| self.own_put(ctx, w)) {
            return err_out(403, "permission_denied", Some("register: outside the handlers handler's own grant"));
        }
        let ec = ctx.exec_context(self);
        let mut hdata = vec![("interface", model::text(&interface_rel))];
        if let Some(Value::Text(ep)) = mget("expression_path") {
            hdata.push(("expression_path", model::text(ep)));
            // core -J (0.8.4.13, §6.2 process_registration): the hash of the expression bound
            // at expression_path WHEN register ran; absent when nothing is bound there.
            let at = cap::canonicalize(local, ep).unwrap_or_else(|| ep.clone());
            if let Some(h) = self.store.hash_at(&at) {
                hdata.push(("expression", Value::Bytes(h)));
            }
        }
        if let Some(is) = mget("internal_scope") {
            hdata.push(("internal_scope", is.clone()));
        }
        if let Some(ms @ Value::Array(_)) = mget("max_scope") {
            hdata.push(("max_scope", ms.clone()));
        }
        if let Some(ck @ Value::Array(_)) = mget("constraint_keys") {
            hdata.push(("constraint_keys", ck.clone()));
        }
        self.store.bind_with_context(&absp(&pattern), &Entity::make("system/handler", model::map(hdata)), ec.clone());
        if let Some(Value::Map(kvs)) = &types {
            for (k, v) in kvs {
                if let Key::Text(t) = k {
                    let data = if matches!(v, Value::Map(_)) { v.clone() } else { model::map(vec![("def", v.clone())]) };
                    self.store.bind_with_context(&absp(&format!("system/type/{t}")), &Entity::make("system/type", data), ec.clone());
                }
            }
        }
        self.store.bind_with_context(&absp(&format!("system/capability/grants/{pattern}")), &minted.token, ec.clone());
        self.store.bind_with_context(&absp(&format!("system/signature/{}", hex(&minted.token.hash))), &minted.signature, ec.clone());
        self.store.bind_with_context(
            &absp(&interface_rel),
            &Entity::make(
                "system/handler/interface",
                model::map(vec![
                    ("pattern", model::text(&pattern)),
                    ("name", model::text(&name)),
                    ("operations", operations),
                ]),
            ),
            ec,
        );
        ok(Entity::make(
            "system/handler/register-result",
            model::map(vec![("pattern", model::text(&pattern)), ("grant", minted.token.data.clone())]),
        ))
    }

    /// Removes the handler, its interface and its grant; NOT the grant's signature
    /// (unregister removes no signature).
    fn handlers_unregister(&self, ctx: &Ctx<'_>) -> Outcome {
        let pattern = match self.register_pattern(ctx.exec) {
            Ok(p) => p,
            Err(o) => return o,
        };
        let absp = |rel: &str| format!("/{}/{rel}", self.local_peer);
        match self.store.get_at(&absp(&pattern)) {
            Some(h) if h.typ == "system/handler" => {}
            _ => return err_out(404, "not_registered", Some(&format!("unregister: no system/handler at {pattern}"))),
        }
        let paths = [
            absp(&format!("system/capability/grants/{pattern}")),
            absp(&pattern),
            absp(&format!("system/handler/{pattern}")),
        ];
        if !paths.iter().all(|w| self.own_put(ctx, w)) {
            return err_out(403, "permission_denied", Some("unregister: outside the handlers handler's own grant"));
        }
        let ec = ctx.exec_context(self);
        self.drop_native(&pattern);
        for w in &paths {
            self.store.unbind_with_context(w, ec.clone());
        }
        ok(wire::empty_params())
    }

    // ── §7a dispatch-outbound ─────────────────────────────────────────────────

    fn dispatch_outbound(&self, ctx: &Ctx<'_>) -> Outcome {
        let Some(params) = ctx.params() else {
            return err_out(400, "invalid_params", Some("dispatch-outbound requires params"));
        };
        let target = params.text_field("target").unwrap_or("").to_string();
        let operation = params.text_field("operation").unwrap_or("").to_string();
        let capability = params.entity_field("reentry_capability");
        let plural = |k: &str| sub_entities(&params, k);
        let mut granters = plural("reentry_granters");
        let mut cap_sigs = plural("reentry_cap_signatures");
        // Transitional: the singular spellings, as a list of one (the pinned oracle sends
        // them).
        if granters.is_none() {
            granters = params.entity_field("reentry_granter").map(|e| vec![e]);
        }
        if cap_sigs.is_none() {
            cap_sigs = params.entity_field("reentry_cap_signature").map(|e| vec![e]);
        }
        let Some(value) = params.field("value").cloned() else {
            return err_out(400, "invalid_params", Some("dispatch-outbound requires value"));
        };
        // The triple is ALL-OR-NONE (§7a.1); an empty array is partial, not present.
        let present = [
            capability.is_some(),
            granters.as_ref().is_some_and(|g| !g.is_empty()),
            cap_sigs.as_ref().is_some_and(|g| !g.is_empty()),
        ]
        .iter()
        .filter(|x| **x)
        .count();
        if present != 0 && present != 3 {
            return err_out(400, "invalid_params", Some("dispatch-outbound reentry authority is all-or-none"));
        }
        let has_cred = present == 3;
        // §7a.1: `reentry_ancestors` carries the credential's chain above the leaf;
        // presented arm only.
        let ancestors = plural("reentry_ancestors");
        if params.field("reentry_ancestors").is_some_and(|v| !matches!(v, Value::Null)) && ancestors.is_none() {
            return err_out(400, "invalid_params", Some("reentry_ancestors must be an array of capability entities"));
        }
        let ancestors = ancestors.unwrap_or_default();
        if !ancestors.is_empty() && !has_cred {
            return err_out(400, "invalid_params", Some("reentry_ancestors belongs to the presented arm"));
        }
        let inner = Entity::make("primitive/any", value);
        let rel_target = cap::peer_relative_of(&target);
        let resource = resource_target(&format!("system/handler/{rel_target}"));
        let own_grant = ctx
            .handler_grant
            .clone()
            .or_else(|| self.store.get_at(&cap::grant_path_for(&self.local_peer, &ctx.pattern)));
        let Some(own_grant) = own_grant else {
            return err_out(403, "capability_denied", Some("no handler grant"));
        };
        // §7a.2a: the presented arm verifies against a bundle merged from the parent
        // envelope's `included` and the credential carried in params.
        let mut bundle = ctx.env.included.clone();
        let (granters, cap_sigs) = (granters.unwrap_or_default(), cap_sigs.unwrap_or_default());
        if has_cred {
            for e in capability.iter().chain(granters.iter()).chain(cap_sigs.iter()).chain(ancestors.iter()) {
                bundle.insert(e.hash.clone(), e.clone());
            }
        }
        let mut target_peer = cap::extract_peer(&self.local_peer, &target);
        if target_peer == cap::NO_PEER {
            return err_out(400, "invalid_path", Some(&target));
        }
        if target_peer == self.local_peer && !ctx.conn.remote_peer_id.is_empty() {
            target_peer = ctx.conn.remote_peer_id.clone();
        }
        if !cap::check_outbound_sub_dispatch(
            &self.local_peer,
            &target_peer,
            &rel_target,
            &operation,
            &self.store,
            &own_grant,
            &resource,
            if has_cred { capability.as_ref() } else { None },
            &bundle,
        ) {
            return err_out(403, "capability_denied", Some("outbound sub-dispatch not authorized by the handler grant"));
        }
        // §4.7 (0.8.4.15): a target naming a peer that is neither this peer nor the caller is
        // reached by DIALING it (`Peer::dial_named_peer`), never over the caller's session.
        // Decided after the gate: an unauthorized dispatch is 403 whatever is reachable.
        // BEFORE (until 2026-12-10): every target went down the caller's session.
        let dialed = if target_peer != self.local_peer && target_peer != ctx.conn.remote_peer_id {
            match self.dial_named_peer(&target_peer) {
                Ok(c) => Some(c),
                Err(why) => return err_out(503, "service_unavailable", Some(&why)),
            }
        } else {
            None
        };
        let via: &Conn = dialed.as_deref().unwrap_or(ctx.conn);
        let Some(out_fn) = via.outbound.clone() else {
            return err_out(503, "service_unavailable", Some("no live section 6.11 reentry connection"));
        };
        let rid = format!("out-{}", via.out_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1);
        let audience = (!via.remote_peer_id.is_empty()).then(|| via.remote_peer_id.clone());
        let cap_hash = if has_cred { capability.as_ref().map(|c| c.hash.clone()) } else { None };
        // The outbound EXECUTE carries NO `resource` (as at the M1 peers, 2026-12-10): §3.2
        // makes it optional and `operation` on `target` names no data path; `resource` above
        // is this peer's §1.4 gate input, never a claim to the target, whose credential
        // (scoped to the handler it names) would not cover `system/handler/...`. BEFORE
        // (until 2026-12-10): the gate's resource was sent.
        let exec = wire::make_execute(wire::ExecuteFields {
            request_id: &rid,
            uri: &target,
            operation: &operation,
            params: inner,
            resource: None,
            author: Some(&self.identity.identity_hash),
            capability: cap_hash.as_deref(),
            audience: audience.as_deref(),
            expires_at: None,
        });
        let exec_sig = self.identity.sign_entity(&exec);
        let mut carried: Vec<Entity> = Vec::new();
        if has_cred {
            carried.extend(capability);
            carried.extend(ancestors);
            carried.extend(granters);
            carried.extend(cap_sigs);
        }
        carried.push(self.identity.peer_entity.clone());
        carried.push(exec_sig);
        let Some(resp) = out_fn(Envelope::with_included(exec, carried)) else {
            return err_out(503, "connection_broken", Some("the section 6.11 reentry connection closed before the response"));
        };
        let status = resp.root.uint_field("status");
        let result = resp.root.field("result").cloned();
        let code_ok = result
            .as_ref()
            .and_then(|r| model::map_get(r, "data"))
            .is_some_and(|d| matches!(model::map_get(d, "code"), Some(Value::Text(_))));
        let well_formed = matches!(result, Some(Value::Map(_))) && resp.root.text_field("request_id").is_some();
        match status {
            Some(s) if well_formed && (s < 400 || code_ok) => ok(Entity::make(
                "primitive/any",
                model::map(vec![("status", Value::UInt(s)), ("result", result.unwrap())]),
            )),
            _ => err_out(502, "protocol_error", Some("the reentry response is malformed")),
        }
    }
}

/// An ARRAY of nested entities at `key`; `None` when absent, not a list, or any member
/// does not decode (never a silently shorter list).
fn sub_entities(e: &Entity, key: &str) -> Option<Vec<Entity>> {
    match e.field(key)? {
        Value::Array(a) => a.iter().map(|x| model::entity_of_cbor(x).ok()).collect(),
        _ => None,
    }
}

/// §3.6 rule 1 at mint: a requested grant any of whose dimensions is unreadable, or whose
/// `constraints`/`allowances` is present, not null and not a map → 400.
fn mint_readability_refusal(grants: &Value) -> Option<Outcome> {
    let bad = |why: &str| Some(err_out(400, "invalid_request", Some(why)));
    let Value::Array(gs) = grants else { return bad("grants: absent or not an array") };
    for g in gs {
        if !matches!(g, Value::Map(_)) {
            return bad("grant is not a map");
        }
        let r = GrantRec::of(g);
        if r.handlers.ill {
            return bad("handlers: unreadable scope");
        }
        if r.resources.ill {
            return bad("resources: unreadable scope");
        }
        if r.operations.ill {
            return bad("operations: unreadable scope");
        }
        if r.peers.as_ref().is_some_and(|p| p.ill) {
            return bad("peers: unreadable scope");
        }
        for k in ["constraints", "allowances"] {
            if let Some(v) = model::map_get(g, k) {
                if !matches!(v, Value::Null | Value::Map(_)) {
                    return bad("constraints and allowances are maps");
                }
            }
        }
    }
    None
}

/// §5.4 (0.8.4.11): a requested grant any of whose `handlers` or `resources` patterns,
/// include or exclude, canonicalizes to NEVER_MATCH is INVALID, refused `400 invalid_path`
/// at an authoring surface (§6.2 `request` / `delegate`), before the scope test. BEFORE
/// (until 2026-12-10): such a grant reached the scope test and answered `403
/// scope_exceeds_authority`, or was minted.
fn mint_never_match_refusal(local: &str, grants: &Value) -> Option<Outcome> {
    let Value::Array(gs) = grants else { return None };
    for g in gs {
        for dim in ["handlers", "resources"] {
            let Some(sc @ Value::Map(_)) = model::map_get(g, dim) else { continue };
            for side in ["include", "exclude"] {
                let Some(Value::Array(vs)) = model::map_get(sc, side) else { continue };
                for v in vs {
                    if let Value::Text(p) = v {
                        if cap::canon(local, p) == cap::NEVER_MATCH {
                            return Some(err_out(400, "invalid_path", Some(&format!("{dim}: {p} canonicalizes to NEVER_MATCH"))));
                        }
                    }
                }
            }
        }
    }
    None
}

/// A `peers` value that is not `*` and not a canonical peer-id: 400
/// `unsupported_key_type` when it decodes in a form §1.5 does not admit, else 400
/// `invalid_request`.
fn mint_peers_refusal(grants: &Value) -> Option<Outcome> {
    let Value::Array(gs) = grants else { return None };
    for g in gs {
        let Some(pv @ Value::Map(_)) = model::map_get(g, "peers") else { continue };
        for side in ["include", "exclude"] {
            let vs = match model::map_get(pv, side) {
                None => continue,
                Some(Value::Null) if side == "exclude" => continue,
                Some(Value::Array(a)) => a,
                Some(_) => return Some(err_out(400, "invalid_request", Some("peers: not an array"))),
            };
            for v in vs {
                let Value::Text(v) = v else {
                    return Some(err_out(400, "invalid_request", Some("peers: not a text value")));
                };
                if v == "*" || cap::is_canonical_peer_id(v) {
                    continue;
                }
                if !cap::peer_id_decodes(v) {
                    return Some(err_out(400, "invalid_request", Some(&format!("peers: {v}"))));
                }
                return Some(err_out(400, "unsupported_key_type", Some(&format!("peers: {v}"))));
            }
        }
    }
    None
}

fn grants_within_framed(local: &str, parent_frame: &str, grants: &Value, parent_grants: &[GrantRec]) -> bool {
    match grants {
        Value::Array(gs) => gs.iter().all(|cg| {
            let c = GrantRec::of(cg);
            parent_grants.iter().any(|pg| cap::grant_subset(local, local, parent_frame, &c, pg))
        }),
        _ => true,
    }
}

fn grants_within_capability(
    local: &str,
    grants: &Value,
    caller_cap: Option<&Entity>,
    resolve: &dyn Fn(&[u8]) -> Option<Entity>,
) -> bool {
    let Some(c) = caller_cap else { return false };
    match cap::link_granter_peer(resolve, local, c) {
        Some(frame) => grants_within_framed(local, &frame, grants, &cap::grants_of_token(c)),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    //! §5.4 at an authoring surface (0.8.4.11): a requested grant pattern that canonicalizes
    //! to NEVER_MATCH is `400 invalid_path`, before the scope test. Shown red with the fix
    //! removed.
    use super::*;
    use crate::peer::core::CreateOptions;

    fn scope(v: &str) -> Value {
        model::map(vec![("include", model::text_array(&[v]))])
    }

    fn grant(handlers: Value, resources: Value) -> Value {
        model::map(vec![("handlers", handlers), ("resources", resources), ("operations", scope("*"))])
    }

    /// `request` of `grants`, by the local peer under a token granting everything.
    fn request(p: &Peer, grants: Vec<Value>) -> Outcome {
        let all = model::map(vec![("handlers", scope("*")), ("resources", scope("*")), ("operations", scope("*"))]);
        let caller = p.mint(&p.identity.identity_hash, vec![all], None, now_ms(), None, true).token;
        let params = Entity::make("system/capability/request", model::map(vec![("grants", Value::Array(grants))]));
        let exec = wire::make_execute(wire::ExecuteFields {
            request_id: "nm",
            uri: "system/capability",
            operation: "request",
            params,
            resource: None,
            author: Some(&p.identity.identity_hash),
            capability: Some(&caller.hash),
            audience: None,
            expires_at: None,
        });
        let env = Envelope::new(exec.clone());
        let conn = Conn::new();
        let ctx = Ctx { exec: &exec, env: &env, conn: &conn, caller_cap: Some(&caller), pattern: "system/capability".into(), handler_grant: None };
        p.builtin(&ctx).unwrap()
    }

    fn code(o: &Outcome) -> Option<&str> {
        o.result.text_field("code")
    }

    #[test]
    fn a_never_match_pattern_is_400_invalid_path_at_request() {
        let p = Peer::create(CreateOptions { seed: [0x51; 32], ..Default::default() });
        // Control: matchable patterns are minted.
        let ok = request(&p, vec![grant(scope("app/*"), scope("app/*"))]);
        assert_eq!(ok.status, 200, "control: {:?}", ok.result);
        for (dim, side) in [("handlers", "include"), ("handlers", "exclude"), ("resources", "include"), ("resources", "exclude")] {
            let bad = |s: &str| model::map(vec![("include", model::text_array(&["app/*"])), (s, model::text_array(&["../x"]))]);
            let sc = if side == "include" { scope("*/x") } else { bad("exclude") };
            let g = if dim == "handlers" { grant(sc, scope("app/*")) } else { grant(scope("app/*"), sc) };
            let out = request(&p, vec![g]);
            assert_eq!((out.status, code(&out)), (400, Some("invalid_path")), "{dim}.{side}");
        }
    }

    // ── core 0.8.4.18 -N, read from the text (catch-up 2026-12-21) ─────────────────────
    //
    //   U  cap::mint_caveats itself (§5.7): the least D_j - (j + 1); the least ttl; a denial
    //      (no_delegation, a depth exhausted at any link, a caveat not understood) carries 0
    //      and keeps the ttl; F372's overflow row (ours: admitted).
    //   R  `request` step 2a: a denying chain is 403 capability_denied before step 3, unless the
    //      ask is empty (minted, depth 0); an admitted chain's token carries what remains, and
    //      its lifetime is within the ttl.
    //   G  `register` and `configure` under a denying chain: 403 capability_denied; an empty
    //      grant passes nothing on; the grant carries no caveats and is clamped by the ttl.
    //   H  the handshake under an entry configured under a depth-2 chain carries depth 1.
    // PLANTS (src/ edit, this module run, src/ restored): P-N-OFF0 (D_j - j), P-N-DEN0 (a denial
    // carries no depth), P-N-REQ (request's refusal dropped), P-N-EMPTY (empty ask refused too),
    // P-N-REGD (register's refusal dropped), P-N-HS (the handshake carries nothing).

    fn caveated(p: &Peer, caveats: Vec<(&str, Value)>, grants: Vec<Value>) -> Entity {
        let mut f = vec![
            ("granter", model::bytes(&p.identity.identity_hash)),
            ("grantee", model::bytes(&p.identity.identity_hash)),
            ("grants", Value::Array(grants)),
            ("created_at", Value::UInt(now_ms() - 1000)),
        ];
        if !caveats.is_empty() {
            f.push(("delegation_caveats", model::map(caveats)));
        }
        Entity::make("system/capability/token", model::map(f))
    }

    fn everything() -> Value {
        model::map(vec![("handlers", scope("*")), ("resources", scope("*")), ("operations", scope("*"))])
    }

    fn run_op(p: &Peer, caller: &Entity, uri: &str, op: &str, params: Entity, resource: Option<Value>) -> Outcome {
        let exec = wire::make_execute(wire::ExecuteFields {
            request_id: "n",
            uri,
            operation: op,
            params,
            resource,
            author: Some(&p.identity.identity_hash),
            capability: Some(&caller.hash),
            audience: None,
            expires_at: None,
        });
        let env = Envelope::new(exec.clone());
        let conn = Conn::new();
        let pattern = if uri == "system/handler" { "system/handler" } else { "system/capability" };
        let handler_grant = p.validate_own_grant(pattern).ok().flatten();
        let ctx = Ctx { exec: &exec, env: &env, conn: &conn, caller_cap: Some(caller), pattern: pattern.into(), handler_grant };
        p.builtin(&ctx).unwrap()
    }

    fn ask(p: &Peer, caller: &Entity, grants: Vec<Value>) -> Outcome {
        let params = Entity::make("system/capability/request", model::map(vec![("grants", Value::Array(grants))]));
        run_op(p, caller, "system/capability", "request", params, None)
    }

    fn minted(o: &Outcome) -> Option<Entity> {
        let th = o.result.bytes_field("token")?;
        o.included.iter().find(|e| e.hash == th).cloned()
    }

    fn carried_depth(t: &Entity) -> Option<u64> {
        match t.field("delegation_caveats") {
            Some(c @ Value::Map(_)) => match model::map_get(c, "max_delegation_depth") {
                Some(Value::UInt(d)) => Some(*d),
                _ => None,
            },
            _ => None,
        }
    }

    fn link(caveats: Vec<(&str, Value)>) -> Entity {
        let mut f = vec![("created_at", Value::UInt(1))];
        if !caveats.is_empty() {
            f.push(("delegation_caveats", model::map(caveats)));
        }
        Entity::make("system/capability/token", model::map(f))
    }

    fn d(n: u64) -> (&'static str, Value) {
        ("max_delegation_depth", Value::UInt(n))
    }
    fn t(n: u64) -> (&'static str, Value) {
        ("max_delegation_ttl", Value::UInt(n))
    }
    fn nd() -> (&'static str, Value) {
        ("no_delegation", Value::Bool(true))
    }

    #[test]
    fn n_u_mint_caveats() {
        let now = now_ms();
        let carry = |chain: Vec<Entity>| {
            let c = cap::mint_caveats(&chain, now, now);
            (c.denied, c.ttl, c.depth)
        };
        assert_eq!(carry(vec![link(vec![]), link(vec![])]), (false, None, None), "no caveats");
        assert_eq!(carry(vec![link(vec![d(2)]), link(vec![])]), (false, None, Some(1)), "leaf depth 2 -> 1");
        assert_eq!(carry(vec![link(vec![d(1)]), link(vec![])]), (false, None, Some(0)), "leaf depth 1 -> 0");
        assert_eq!(carry(vec![link(vec![d(0)])]), (true, None, Some(0)), "leaf depth 0 -> denied");
        assert_eq!(carry(vec![link(vec![]), link(vec![d(2)]), link(vec![])]), (false, None, Some(0)), "one hop above at 2 -> 0");
        assert_eq!(carry(vec![link(vec![]), link(vec![d(3)]), link(vec![])]), (false, None, Some(1)), "one hop above at 3 -> 1");
        assert_eq!(carry(vec![link(vec![]), link(vec![d(1)]), link(vec![])]), (true, None, Some(0)), "one hop above at 1 -> denied");
        assert_eq!(carry(vec![link(vec![d(5)]), link(vec![d(2)])]), (false, None, Some(0)), "least term");
        assert_eq!(carry(vec![link(vec![nd()])]), (true, None, Some(0)), "no_delegation");
        assert_eq!(carry(vec![link(vec![t(60000)]), link(vec![t(30000)])]), (false, Some(30000), None), "least ttl");
        assert_eq!(carry(vec![link(vec![nd(), t(5000)])]), (true, Some(5000), Some(0)), "a denial keeps the ttl");
        assert_eq!(carry(vec![link(vec![("x_unknown", Value::Bool(true))])]), (true, None, Some(0)), "unknown caveat");
        // F372 (ours): created_at + ttl not representable -> the ttl test passes; admitted.
        assert_eq!(carry(vec![link(vec![t(u64::MAX)])]), (false, Some(u64::MAX), None), "F372 overflow admitted");
    }

    #[test]
    fn n_r_request() {
        let p = Peer::create(CreateOptions { seed: [0x52; 32], ..Default::default() });
        let narrow = grant(scope("app/*"), scope("app/*"));
        // ORDER: 2a before step 3 -- an ask outside the presented root under no_delegation.
        let outside = grant(scope("other/*"), scope("other/*"));
        let held = vec![grant(scope("app/*"), scope("app/*"))];
        let o = ask(&p, &caveated(&p, vec![nd()], held.clone()), vec![outside]);
        assert_eq!((o.status, code(&o)), (403, Some("capability_denied")), "ORDER: 2a precedes step 3");
        let o = ask(&p, &caveated(&p, vec![nd()], held.clone()), vec![narrow.clone()]);
        assert_eq!((o.status, code(&o)), (403, Some("capability_denied")), "no_delegation, non-empty ask");
        assert!(minted(&o).is_none(), "no token on a refusal");
        let o = ask(&p, &caveated(&p, vec![nd()], held.clone()), vec![]);
        assert_eq!(o.status, 200, "an empty ask is minted: {:?}", o.result);
        assert_eq!(minted(&o).and_then(|t| carried_depth(&t)), Some(0), "and carries depth 0");
        let o = ask(&p, &caveated(&p, vec![d(2)], held.clone()), vec![narrow.clone()]);
        assert_eq!(o.status, 200);
        assert_eq!(minted(&o).and_then(|t| carried_depth(&t)), Some(1), "depth 2 -> the token carries 1");
        let o = ask(&p, &caveated(&p, vec![t(60_000)], held.clone()), vec![narrow.clone()]);
        let tok = minted(&o).expect("minted under a ttl");
        let (cr, ex) = (tok.uint_field("created_at").unwrap(), tok.uint_field("expires_at").expect("clamped"));
        assert!(ex <= cr + 60_000, "lifetime within the ttl");
        let o = ask(&p, &caveated(&p, vec![t(0)], held.clone()), vec![narrow.clone()]);
        assert_eq!((o.status, code(&o)), (403, Some("capability_expired")), "a ttl of 0 leaves no lifetime");
        let o = ask(&p, &caveated(&p, vec![], held), vec![narrow]);
        assert_eq!(o.status, 200, "CONTROL: no caveats");
        assert_eq!(minted(&o).and_then(|t| carried_depth(&t)), None, "CONTROL: carries none");
    }

    fn register_req(pattern: &str, scope_: Vec<Value>) -> (Entity, Value) {
        let req = Entity::make(
            "system/handler/register-request",
            model::map(vec![
                ("manifest", model::map(vec![("name", model::text(pattern)), ("operations", model::map(vec![("run", model::map(vec![]))]))])),
                ("requested_scope", Value::Array(scope_)),
            ]),
        );
        let res = model::map(vec![("targets", model::text_array(&[&format!("system/handler/{pattern}")]))]);
        (req, res)
    }

    #[test]
    fn n_g_register_and_configure() {
        let p = Peer::create(CreateOptions { seed: [0x53; 32], ..Default::default() });
        let tget = grant(scope("system/tree"), scope("app/*"));
        let reg = |caller: &Entity, pat: &str, sc: Vec<Value>| {
            let (req, res) = register_req(pat, sc);
            run_op(&p, caller, "system/handler", "register", req, Some(res))
        };
        let denying = caveated(&p, vec![d(0)], vec![everything()]);
        let o = reg(&denying, "app/n/g1", vec![tget.clone()]);
        assert_eq!((o.status, code(&o)), (403, Some("capability_denied")), "register under a denying chain");
        assert!(p.store.get_at(&format!("/{}/system/handler/app/n/g1", p.local_peer)).is_none(), "nothing installed");
        let o = reg(&denying, "app/n/g2", vec![]);
        assert_eq!(o.status, 200, "an empty grant scope passes nothing on: {:?}", o.result);
        let ttl = caveated(&p, vec![t(60_000)], vec![everything()]);
        let o = reg(&ttl, "app/n/g3", vec![tget.clone()]);
        assert_eq!(o.status, 200, "CONTROL: {:?}", o.result);
        let g = p.store.get_at(&format!("/{}/system/capability/grants/app/n/g3", p.local_peer)).expect("granted");
        assert!(g.field("delegation_caveats").is_none(), "the grant carries no caveats of its own");
        assert!(g.uint_field("expires_at").is_some_and(|e| e <= g.uint_field("created_at").unwrap() + 60_000), "clamped by the ttl");
        // configure under a denying chain
        let conf = |caller: &Entity, grants: Vec<Value>| {
            let params = Entity::make(
                "system/capability/policy-entry",
                model::map(vec![("peer_pattern", model::text("default")), ("grants", Value::Array(grants))]),
            );
            run_op(&p, caller, "system/capability", "configure", params, None)
        };
        let o = conf(&denying, vec![tget]);
        assert_eq!((o.status, code(&o)), (403, Some("capability_denied")), "configure under a denying chain");
        let o = conf(&denying, vec![]);
        assert_eq!(o.status, 200, "configure: an empty entry passes nothing on: {:?}", o.result);
    }

    #[test]
    fn n_h_handshake_carries_the_configured_chain() {
        let p = Peer::create(CreateOptions { seed: [0x54; 32], ..Default::default() });
        let y = crate::peer::identity::Identity::of_seed([0x55; 32]);
        let caller = caveated(&p, vec![d(2)], vec![everything()]);
        p.store.put_entity(&caller);
        let params = Entity::make(
            "system/capability/policy-entry",
            model::map(vec![("peer_pattern", model::text(&y.peer_id)), ("grants", Value::Array(vec![grant(scope("system/tree"), scope("app/*"))]))]),
        );
        let o = run_op(&p, &caller, "system/capability", "configure", params, None);
        assert_eq!(o.status, 200, "configured: {:?}", o.result);
        let tok = p.mint_handshake_token(&y.peer_entity, &y.peer_id).token;
        assert_eq!(carried_depth(&tok), Some(1), "the handshake token carries depth 1 (2 - 1)");
    }
}

