//! Peer assembly (L1–L4 + foundation) — bootstrap, the four MUST system handlers
//! (§6.2: tree, handler, capability, connect), the dispatch chain (§6.5/§6.6), and
//! the §6.9a peer-authority seed bootstrap.
//!
//! This module is the pure protocol brain: a function from an inbound envelope to
//! an outbound response envelope, plus per-connection state. Transport (TCP, the
//! reader-demux) lives in [`super::transport`]. The store is the only shared
//! mutable state and is `RwLock`-guarded (§4.8); `Peer` is `Send + Sync` so it can
//! be shared by `Arc` across connection threads.
//!
//! Outbound reentry (§6.11 / §6.13(b)) is exposed via an [`OutboundFn`] hook bound
//! into [`Conn`] by the transport for the duration of a dispatch — the §7a
//! dispatch-outbound handler originates back over the inbound connection through it.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::value::{Key, Value};

use super::capability as cap;
use super::handler::{
    ExpressionEvaluator, ExpressionRequest, Handler, HandlerContext, HandlerHandle, HandlerResult,
    HandlerSpec, LocalExecute, OperationSpec, RegisterError, SpecHandler, MAX_LOCAL_DISPATCH_DEPTH,
};
use super::identity::{self, Identity};
use super::model::{self, hex, Entity, Envelope};
use super::seed_policy::{discovery_floor, owner_grants, SeedPolicy};
use super::store::{ExecContext, Store};
use super::type_defs;
use super::wire;

/// An outbound-reentry hook (§6.11): given a request envelope, originate it over
/// the live inbound connection and return the correlated response.
pub type OutboundFn = dyn Fn(Envelope) -> Option<Envelope> + Send + Sync;

/// Per-connection state (§4.2). Mutated only before establishment (by
/// [`Peer::authenticate`]); afterwards the transport shares it read-only across the
/// connection's dispatch threads.
pub struct Conn {
    pub established: bool,
    /// The channel's binding value (§4.0 C-0) and the binding's registered name (§4.0a),
    /// stamped by the transport; every session proof is checked against them.
    pub binding: Vec<u8>,
    pub channel: String,
    /// The session's peer, recorded when `authenticate` is accepted (§4.6).
    pub remote_peer_id: String,
    /// Its identity entity (§4.6 step 3 / §4.7).
    pub remote_peer: Option<Entity>,
    /// True for a connection served over a channel binding (§4.0); false for an
    /// in-process sub-dispatch.
    pub on_session: bool,
    /// §6.11 reentry seam, bound by the transport for the life of the session.
    pub outbound: Option<Arc<OutboundFn>>,
    pub out_counter: AtomicU64,
    /// H6 — the inbound frame budget this connection enforces (§1.6 / §4.10(a)).
    pub max_frame_bytes: usize,
}

impl Default for Conn {
    fn default() -> Self {
        Conn {
            established: false,
            binding: Vec::new(),
            channel: String::new(),
            remote_peer_id: String::new(),
            remote_peer: None,
            on_session: false,
            outbound: None,
            out_counter: AtomicU64::new(0),
            max_frame_bytes: wire::MAX_FRAME,
        }
    }
}

impl Conn {
    pub fn new() -> Conn {
        Conn::default()
    }
}

/// A handler outcome: status, the result entity, and protocol entities to bundle.
/// The public spelling is [`HandlerResult`]; core handlers and installed ones return
/// the same type.
pub(crate) type Outcome = HandlerResult;

pub(crate) fn ok(result: Entity) -> Outcome {
    Outcome {
        status: 200,
        result,
        included: vec![],
    }
}
pub(crate) fn ok_inc(result: Entity, included: Vec<Entity>) -> Outcome {
    Outcome {
        status: 200,
        result,
        included,
    }
}
pub(crate) fn err_out(status: u64, code: &str, message: Option<&str>) -> Outcome {
    Outcome {
        status,
        result: wire::error_result(code, message),
        included: vec![],
    }
}

pub(crate) fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A 32-byte handshake nonce (§4.6 SHOULD ≥32-byte CSPRNG). We read the OS CSPRNG
/// directly from `/dev/urandom` rather than pulling a `rand`/`getrandom` crate
/// (dep-minimization, A-RUST-003-adjacent). On the (unexpected) read failure we
/// fall back to a SHA-256 of high-resolution time ‖ a process-global counter ‖ a
/// stack address — non-cryptographic, but the nonce only needs uniqueness for a
/// single handshake and the urandom path is the live one on every supported host.
fn random_nonce() -> [u8; 32] {
    use std::io::Read;
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    // fallback (best-effort uniqueness; not for production crypto).
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stack_marker = &buf as *const _ as usize as u64;
    let mut h = Sha256::new();
    h.update(n.to_le_bytes());
    h.update(t.to_le_bytes());
    h.update(stack_marker.to_le_bytes());
    buf.copy_from_slice(&h.finalize());
    buf
}

/// The peer (§6.9). Shared across connection threads by `Arc`.
pub struct Peer {
    pub identity: Identity,
    pub store: Store,
    pub local_peer: String,
    /// Whether the peer was built with the deprecated `open_grants` switch. The
    /// policy actually in force is [`Peer::seed_policy`].
    pub open_grants: bool,
    pub conformance: bool,
    seed_policy: SeedPolicy,
    max_frame_bytes: usize,
    /// H1 — language-native handler bodies, keyed by peer-relative pattern. Private
    /// (H3): the only writers are `register_handler` / `unregister_handler` and the
    /// wire register/unregister ops, and the only reader is `route`.
    native_handlers: RwLock<HashMap<String, (u64, Arc<dyn Handler>)>>,
    /// Monotonic registration generation, so a stale [`HandlerHandle`] closes nothing.
    registration_generation: AtomicU64,
    /// H7 — the fallback evaluator for entity-native bodies.
    evaluator: RwLock<Option<Arc<dyn ExpressionEvaluator>>>,
    local_dispatch_counter: AtomicU64,
    /// This peer's own `Arc`, recorded by the transport the first time it serves or dials
    /// (a dial needs one: the dialed session is SERVED by this peer, §4.1).
    pub(crate) self_ref: RwLock<std::sync::Weak<Peer>>,
    /// Sessions this peer dialed for `dispatch-outbound` (§4.7), kept open and served after
    /// the answer; never pooled for reuse.
    pub(crate) dialed: std::sync::Mutex<Vec<super::transport::Session>>,
}

/// Builder options for [`Peer::create`].
#[derive(Default)]
pub struct CreateOptions {
    pub seed: [u8; 32],
    /// DEPRECATED — selects [`SeedPolicy::debug_open`] when no
    /// [`PeerConfig::seed_policy`] is supplied, and is ignored when one is.
    pub open_grants: bool,
    pub conformance: bool,
}

/// Host-contract configuration for [`Peer::create_with`]. Separate from
/// [`CreateOptions`] so that adding a knob never breaks a caller's struct literal;
/// construct it with `PeerConfig::default()` and the builder methods.
#[derive(Clone, Debug, Default)]
pub struct PeerConfig {
    /// The §6.9a seed policy. `None` = the standard policy, or the degenerate
    /// `default → *` when `CreateOptions::open_grants` is set.
    pub seed_policy: Option<SeedPolicy>,
    /// The inbound frame budget in bytes (§1.6 / §4.10(a)). `None` = 16 MiB.
    pub max_frame_bytes: Option<usize>,
}

impl PeerConfig {
    pub fn seed_policy(mut self, policy: SeedPolicy) -> PeerConfig {
        self.seed_policy = Some(policy);
        self
    }

    pub fn max_frame_bytes(mut self, bytes: usize) -> PeerConfig {
        self.max_frame_bytes = Some(bytes);
        self
    }
}

// ── token minting (§4.4 / §5.4) ────────────────────────────────────────────────

pub(crate) struct Minted {
    pub token: Entity,
    pub signature: Entity,
}

/// Mint and sign a capability token granted by `id` (§4.4 / §5.4). Every token carries
/// a fresh `nonce`. `link` is `("parent", h)` for a delegation or `("minted_under", h)`
/// for a grant minted at a caller's request (§6.2 rule 3).
fn mint_token_at(
    id: &Identity,
    grantee_hash: &[u8],
    link: Option<(&str, &[u8])>,
    grants: Vec<Value>,
    created_at: u64,
    expires_at: Option<u64>,
    carried_depth: Option<u64>,
) -> Minted {
    let mut pairs = vec![
        (Key::Text("granter".into()), model::bytes(&id.identity_hash)),
        (Key::Text("grantee".into()), model::bytes(grantee_hash)),
        (Key::Text("grants".into()), Value::Array(grants)),
        (Key::Text("created_at".into()), Value::UInt(created_at)),
        (Key::Text("nonce".into()), model::bytes(&random_nonce()[..16])),
    ];
    if let Some(ex) = expires_at {
        pairs.push((Key::Text("expires_at".into()), Value::UInt(ex)));
    }
    if let Some((k, h)) = link {
        pairs.push((Key::Text(k.into()), model::bytes(h)));
    }
    // core 0.8.4.18 §6.2 rule 4: a token minted at a caller's request carries the delegation
    // restrictions that remain, `max_delegation_depth` alone (§5.7 `mint_caveats`).
    if let Some(d) = carried_depth {
        pairs.push((
            Key::Text("delegation_caveats".into()),
            model::map(vec![("max_delegation_depth", Value::UInt(d))]),
        ));
    }
    let token = Entity::make("system/capability/token", Value::Map(pairs));
    let signature = id.sign_entity(&token);
    Minted { token, signature }
}

/// Convert a DURATION term (`ttl_ms`) to an absolute timestamp, reporting whether it
/// contributes a ceiling at all (§5.6 MIN_DEFINED rule 1 + rule 3).
///
/// Overflow DROPS the term — treated as absent, exactly as a null term is. It MUST NOT
/// wrap and MUST NOT saturate: saturation encodes differently from absence and
/// manufactures `expires_at == u64::MAX`, a finite bound no reader can distinguish from
/// a deliberate one.
///
/// `ttl == 0` is NOT special-cased, deliberately: rule 2 makes 0 a DEFINED value
/// yielding `created_at` (expire immediately). Letting it fall out of the arithmetic is
/// what keeps it from collapsing into the absent/null "no bound" spelling — and that
/// collapse is exactly what `ttl_zero_and_overflow` caught here.
pub(crate) fn duration_term(created_at: u64, ttl: Option<u64>) -> Option<u64> {
    created_at.checked_add(ttl?)
}

impl Peer {
    /// Build and bootstrap a peer (§6.9 + §6.9a). The peer owns its store + identity.
    pub fn create(opts: CreateOptions) -> Peer {
        Peer::create_with(opts, PeerConfig::default())
    }

    /// [`Peer::create`] with host-contract configuration: a declared seed policy
    /// (§6.9a) and the inbound frame budget (H6).
    pub fn create_with(opts: CreateOptions, config: PeerConfig) -> Peer {
        let identity = Identity::of_seed(opts.seed);
        let store = Store::new();
        let local_peer = identity.peer_id.clone();
        let seed_policy = config.seed_policy.unwrap_or_else(|| {
            if opts.open_grants {
                SeedPolicy::debug_open()
            } else {
                SeedPolicy::standard()
            }
        });
        // A zero budget would refuse every frame, including the handshake; the length
        // prefix is a u32, so nothing past u32::MAX can be expressed on the wire.
        let max_frame_bytes = config
            .max_frame_bytes
            .unwrap_or(wire::MAX_FRAME)
            .clamp(1, u32::MAX as usize);

        let peer = Peer {
            identity,
            store,
            local_peer,
            open_grants: opts.open_grants,
            conformance: opts.conformance,
            seed_policy,
            max_frame_bytes,
            native_handlers: RwLock::new(HashMap::new()),
            registration_generation: AtomicU64::new(0),
            evaluator: RwLock::new(None),
            local_dispatch_counter: AtomicU64::new(0),
            self_ref: RwLock::new(std::sync::Weak::new()),
            dialed: std::sync::Mutex::new(Vec::new()),
        };

        // local identity entity in the store (root-granter resolution + §3.13 self).
        peer.store.put_entity(&peer.identity.peer_entity);
        peer.store.bind(
            &format!("/{}/system/peer/self", peer.local_peer),
            &peer.identity.peer_entity,
        );

        // the four MUST handlers (§6.2), plus §7a scaffolding when conformance=true.
        for bh in BOOTSTRAP_HANDLERS {
            peer.bootstrap_handler(bh);
        }
        if peer.conformance {
            for bh in CONFORMANCE_HANDLERS {
                peer.bootstrap_handler(bh);
            }
        }

        // §9.5 core type floor.
        type_defs::publish(&peer.store, &peer.local_peer);

        // §6.9a peer-authority bootstrap: the self-owner capability, recorded.
        let policy_base = format!("/{}/system/capability/policy/", peer.local_peer);
        let owner = peer.mint(
            &peer.identity.identity_hash,
            owner_grants(&peer.local_peer),
            None,
            now_ms(),
            None,
            true,
        );
        peer.store
            .bind(&format!("{policy_base}{}", hex(&peer.identity.identity_hash)), &owner.token);
        peer.store.bind(
            &format!("/{}/system/signature/{}", peer.local_peer, hex(&owner.token.hash)),
            &owner.signature,
        );

        // the declared policy: `default` plus every named entry, as policy-entries.
        let entry = |key: &str, grants: &[Value]| {
            Entity::make(
                "system/capability/policy-entry",
                Value::Map(vec![
                    (Key::Text("peer_pattern".into()), model::text(key)),
                    (Key::Text("grants".into()), Value::Array(grants.to_vec())),
                ]),
            )
        };
        peer.store.bind(
            &format!("{policy_base}default"),
            &entry("default", peer.seed_policy.default_grants()),
        );
        for named in peer.seed_policy.named_entries() {
            peer.store.bind(
                &format!("{policy_base}{}", named.key),
                &entry(&named.key, &named.grants),
            );
        }

        peer
    }

    // ── host contract surface (H1, H3, H6, H7) ─────────────────────────────────

    /// Record this peer's own `Arc` (idempotent). The transport calls it on every serve and
    /// dial, so a handler holding only `&Peer` can dial a third peer (§4.7).
    pub fn remember_self(self: &Arc<Self>) {
        let mut w = self.self_ref.write().unwrap();
        if w.upgrade().is_none() {
            *w = Arc::downgrade(self);
        }
    }

    /// The §6.9a seed policy this peer materialized at init.
    pub fn seed_policy(&self) -> &SeedPolicy {
        &self.seed_policy
    }

    /// H6 — the peer's configured inbound frame budget, in bytes. A handler body reads
    /// the budget for its own request with `HandlerContext::frame_budget`.
    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// H1 / `SDK-OPERATIONS` §11.6 — install a language-native handler body at a pattern
    /// the peer was not compiled with, and get back the handle that removes it.
    ///
    /// Does the same work the wire `system/handler:register` op does — the spec's types
    /// at `system/type/*`, the `system/handler` entity at the pattern, the handler's
    /// self-issued signed grant (scope = `internal_scope`, EMPTY when `None`) and that
    /// grant's signature at the §3.5 pointer, the interface entity — so §6.6 resolution
    /// finds it, and then puts the body in the container `route` reads. Install at
    /// composition time, before the peer begins listening.
    ///
    /// Refuses (H3, §11.6.1, §12.5) an invalid spec with `400 invalid_handler_spec` and a
    /// pattern at which a handler — built-in, native or wire-registered — is already bound
    /// with `409 pattern_collision`, before writing anything. It does NOT refuse
    /// `system/*` (§11.6 v1.13; see the module note in `handler.rs`).
    ///
    /// **The returned handle unregisters on drop.** Keep it, or `detach()` it.
    pub fn register_handler<B>(
        self: &Arc<Self>,
        spec: HandlerSpec,
        body: B,
    ) -> Result<HandlerHandle, RegisterError>
    where
        B: Fn(&HandlerContext<'_>) -> HandlerResult + Send + Sync + 'static,
    {
        let pattern = spec.pattern.clone();
        let generation = self.register_spec(spec, Arc::new(body))?;
        Ok(HandlerHandle {
            peer: Arc::downgrade(self),
            pattern,
            generation,
            closed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// [`Peer::register_handler`] for a body that carries its own spec as a [`Handler`], installed
    /// for the life of the peer — no handle, so it needs only `&Peer`. Remove it with
    /// [`Peer::unregister_handler`]. This is the pre-handle surface, renamed.
    ///
    /// **Not a keystone peer contract binding, and not certified.** `install.handler` measures
    /// [`Peer::register_handler`]; no contract case reaches this function. It shares the install
    /// (the same private `register_spec` writes and refusals) and differs in what it can express: a
    /// [`Handler`] carries no types, and its `internal_scope` is `None` when `grants()` is empty.
    /// Build on `register_handler(spec, body)`, and `.detach()` the handle for a peer-lifetime
    /// install.
    pub fn install_handler(&self, handler: Arc<dyn Handler>) -> Result<(), RegisterError> {
        let spec = HandlerSpec {
            pattern: handler.pattern().to_string(),
            name: handler.name().to_string(),
            description: None,
            operations: handler.operations(),
            internal_scope: Some(handler.grants()).filter(|g| !g.is_empty()),
            types: vec![],
        };
        let body = move |ctx: &HandlerContext<'_>| handler.handle(ctx);
        self.register_spec(spec, Arc::new(body)).map(|_| ())
    }

    /// The §11.6.1 install both surfaces share. Returns the registration's generation.
    fn register_spec(
        &self,
        spec: HandlerSpec,
        body: Arc<super::handler::BodyFn>,
    ) -> Result<u64, RegisterError> {
        let pattern = spec.pattern.clone();
        if !is_concrete_pattern(&pattern) {
            return Err(RegisterError::InvalidHandlerSpec(format!(
                "pattern '{pattern}' is not a concrete peer-relative path"
            )));
        }
        if spec.operations.is_empty() {
            return Err(RegisterError::InvalidHandlerSpec(format!(
                "'{pattern}' declares no operations"
            )));
        }
        let name = spec.name.clone();
        let operations = OperationSpec::operations_value(&spec.operations);
        let grants = spec.internal_scope.clone().unwrap_or_default();
        let internal_scope = spec.internal_scope.clone().map(Value::Array);
        let types = if spec.types.is_empty() {
            None
        } else {
            Some(Value::Map(
                spec.types
                    .iter()
                    .map(|(k, v)| (Key::Text(k.clone()), v.clone()))
                    .collect(),
            ))
        };
        let generation = self.registration_generation.fetch_add(1, Ordering::SeqCst) + 1;
        {
            // Check and claim under the lock; bind after releasing it, because a bind
            // fires emit consumers and a consumer may itself ask about handlers. Until
            // the entities are bound the pattern does not resolve, so the claimed body
            // is unreachable rather than half-installed.
            let mut container = self.native_handlers.write().unwrap();
            let bound = self.store.get_at(&format!("/{}/{pattern}", self.local_peer));
            if container.contains_key(&pattern)
                || bound.is_some_and(|e| e.typ == "system/handler")
            {
                return Err(RegisterError::PatternCollision(pattern));
            }
            let handler: Arc<dyn Handler> = Arc::new(SpecHandler { spec, body });
            container.insert(pattern.clone(), (generation, handler));
        }
        self.bind_handler_entities(
            &pattern,
            &name,
            operations,
            None,
            internal_scope.as_ref(),
            types.as_ref(),
            grants,
        );
        Ok(generation)
    }

    /// §11.6.2 close: dispatch index first, tree second — only if the live registration
    /// at `pattern` is still the one `generation` names.
    pub(crate) fn close_registration(&self, pattern: &str, generation: u64) -> bool {
        let removed = {
            let mut container = self.native_handlers.write().unwrap();
            match container.get(pattern) {
                Some((g, _)) if *g == generation => container.remove(pattern).is_some(),
                _ => false,
            }
        };
        if removed {
            self.unbind_handler_entities(pattern);
        }
        removed
    }

    /// Remove whatever native handler is installed at `pattern`, unbinding the entities it
    /// bound, regardless of which handle installed it. Prefer [`HandlerHandle::close`].
    /// Returns `false` when no native handler was installed there (a wire-registered
    /// handler is left to the wire `unregister` op).
    pub fn unregister_handler(&self, pattern: &str) -> bool {
        let removed = self.native_handlers.write().unwrap().remove(pattern).is_some();
        if removed {
            self.unbind_handler_entities(pattern);
        }
        removed
    }

    /// The wire `unregister` reaches a native body too: drop it from the dispatch index.
    pub(crate) fn drop_native(&self, pattern: &str) {
        self.native_handlers.write().unwrap().remove(pattern);
    }

    /// Whether a native handler body is installed at `pattern`.
    pub fn has_native_handler(&self, pattern: &str) -> bool {
        self.native_handlers.read().unwrap().contains_key(pattern)
    }

    /// H7 — install (or clear, with `None`) the evaluator for entity-native handler
    /// bodies. The built-in `compute/literal` path still answers first; the evaluator
    /// receives only bodies the peer would otherwise refuse with
    /// `501 unsupported_operation`. Install once, before listening.
    pub fn set_expression_evaluator(&self, evaluator: Option<Arc<dyn ExpressionEvaluator>>) {
        *self.evaluator.write().unwrap() = evaluator;
    }

    /// The installed entity-native evaluator, if any.
    pub fn expression_evaluator(&self) -> Option<Arc<dyn ExpressionEvaluator>> {
        self.evaluator.read().unwrap().clone()
    }

    /// The §11.6.1 dispatch entities, bound identically by the wire register op and
    /// by [`Peer::register_handler`], in the same order so the two emit the same
    /// tree-change sequence.
    fn bind_handler_entities(
        &self,
        pattern: &str,
        name: &str,
        operations: Value,
        expression_path: Option<&str>,
        internal_scope: Option<&Value>,
        types: Option<&Value>,
        grant_scope: Vec<Value>,
    ) -> Entity {
        let interface_rel = format!("system/handler/{pattern}");
        // (1) handler manifest at the pattern path.
        let mut hpairs = vec![("interface", model::text(&interface_rel))];
        if let Some(ep) = expression_path {
            hpairs.push(("expression_path", model::text(ep)));
        }
        if let Some(is) = internal_scope {
            hpairs.push(("internal_scope", is.clone()));
        }
        let handler_e = Entity::make("system/handler", model::map(hpairs));
        self.store
            .bind(&format!("/{}/{pattern}", self.local_peer), &handler_e);

        // (2) associated types.
        if let Some(Value::Map(kvs)) = types {
            for (k, v) in kvs {
                if let Key::Text(tn) = k {
                    let te = Entity::make("system/type", v.clone());
                    self.store
                        .bind(&format!("/{}/system/type/{tn}", self.local_peer), &te);
                }
            }
        }

        // (3)+(4) self-issued signed handler grant + grant-signature at the §3.5 pointer.
        let minted = self.mint(&self.identity.identity_hash, grant_scope, None, now_ms(), None, false);
        self.store.bind(
            &format!("/{}/system/capability/grants/{pattern}", self.local_peer),
            &minted.token,
        );
        let thex = hex(&minted.token.hash);
        self.store.bind(
            &format!("/{}/system/signature/{thex}", self.local_peer),
            &minted.signature,
        );

        // (5) handler interface entity (discovery index).
        let iface_e = Entity::make(
            "system/handler/interface",
            model::map(vec![
                ("pattern", model::text(pattern)),
                ("name", model::text(name)),
                ("operations", operations),
            ]),
        );
        self.store
            .bind(&format!("/{}/{interface_rel}", self.local_peer), &iface_e);
        minted.token
    }

    /// The handler, its interface and its grant; NOT the grant's signature, as the wire
    /// `unregister` (core §6.13(a): *"removes no signature"*) and the peer contract's
    /// `install.remove` say. Two grants of identical content share one hash and so one
    /// signature path; removing it at one close left the other grant unsigned (its dispatch
    /// 403 permission_denied). BEFORE (until 2026-12-21): the signature was unbound here.
    fn unbind_handler_entities(&self, pattern: &str) {
        let grant_path = format!("/{}/system/capability/grants/{pattern}", self.local_peer);
        if self.store.get_at(&grant_path).is_some() {
            self.store.unbind(&grant_path);
        }
        self.store
            .unbind(&format!("/{}/{pattern}", self.local_peer));
        self.store
            .unbind(&format!("/{}/system/handler/{pattern}", self.local_peer));
    }

    // ── bootstrap helper (§6.2) ─────────────────────────────────────────────────

    fn bootstrap_handler(&self, bh: &BootHandler) {
        let local = &self.local_peer;
        let mut hdata = vec![(
            "interface",
            model::text(&format!("system/handler/{}", bh.pattern)),
        )];
        if bh.pattern == "system/tree" {
            hdata.push(("max_scope", Value::Array(tree_max_scope())));
        }
        self.store
            .bind(&format!("/{local}/{}", bh.pattern), &Entity::make("system/handler", model::map(hdata)));
        let ops_map = Value::Map(
            bh.operations
                .iter()
                .map(|(op, input, output)| {
                    let mut spec = vec![];
                    if !input.is_empty() {
                        spec.push(("input_type", model::text(input)));
                    }
                    if !output.is_empty() {
                        spec.push(("output_type", model::text(output)));
                    }
                    (Key::Text(op.to_string()), model::map(spec))
                })
                .collect(),
        );
        let iface_e = Entity::make(
            "system/handler/interface",
            model::map(vec![
                ("pattern", model::text(bh.pattern)),
                ("name", model::text(bh.name)),
                ("operations", ops_map),
            ]),
        );
        self.store
            .bind(&format!("/{local}/system/handler/{}", bh.pattern), &iface_e);
        // §6.8: a handler declaring no own scope runs with none — no grant is bound.
        let grants = own_grants_for(bh.pattern);
        if grants.is_empty() {
            self.store
                .unbind(&format!("/{local}/system/capability/grants/{}", bh.pattern));
            return;
        }
        let minted = self.mint(&self.identity.identity_hash, grants, None, now_ms(), None, true);
        self.store
            .bind(&format!("/{local}/system/capability/grants/{}", bh.pattern), &minted.token);
        self.store.bind(
            &format!("/{local}/system/signature/{}", hex(&minted.token.hash)),
            &minted.signature,
        );
    }

    /// Mint and sign a token granted by this peer; `record` writes the root's issuance
    /// record (§5.1) before the token is returned.
    pub(crate) fn mint(
        &self,
        grantee: &[u8],
        grants: Vec<Value>,
        link: Option<(&str, &[u8])>,
        created_at: u64,
        expires_at: Option<u64>,
        record: bool,
    ) -> Minted {
        self.mint_carrying(grantee, grants, link, created_at, expires_at, record, None)
    }

    /// [`Self::mint`], the token carrying `max_delegation_depth: carried_depth` where given
    /// (core 0.8.4.18 §6.2 rule 4, `-N`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mint_carrying(
        &self,
        grantee: &[u8],
        grants: Vec<Value>,
        link: Option<(&str, &[u8])>,
        created_at: u64,
        expires_at: Option<u64>,
        record: bool,
        carried_depth: Option<u64>,
    ) -> Minted {
        let minted = mint_token_at(&self.identity, grantee, link, grants, created_at, expires_at, carried_depth);
        if record {
            self.record_issued(&minted.token);
        }
        minted
    }

    // ── dispatch (§6.5) ─────────────────────────────────────────────────────────

    /// Materialize the inbound envelope into an outbound response envelope. Never panics
    /// on a protocol error — every failure is a status, the connection stays alive.
    ///
    /// The `None` in the return type is now UNREACHABLE and is kept only so the
    /// transport's write decision does not have to change shape: every inbound root
    /// reaching here is answered.
    pub fn dispatch(&self, conn: &Conn, env: &Envelope) -> Envelope {
        let request_id = env.root.text_field("request_id").unwrap_or("").to_string();
        if env.root.typ != "system/protocol/execute" {
            let result = wire::error_result(
                "invalid_request",
                Some("root entity is neither EXECUTE nor EXECUTE_RESPONSE"),
            );
            return wire::response_envelope(&request_id, 400, &result);
        }
        let outcome = self.dispatch_outcome(conn, env);
        Self::response_of(&request_id, outcome)
    }

    fn response_of(request_id: &str, outcome: Outcome) -> Envelope {
        let mut response = Envelope::new(wire::make_response(
            request_id,
            outcome.status,
            &outcome.result,
        ));
        for e in outcome.included {
            response.included.insert(e.hash.clone(), e);
        }
        response
    }

    /// The session's first `authenticate` (§4.2, §4.6), before establishment: on
    /// success the connection is established and records its peer.
    pub fn authenticate(&self, conn: &mut Conn, env: &Envelope) -> Envelope {
        let request_id = env.root.text_field("request_id").unwrap_or("").to_string();
        let outcome = self.authenticate_op(conn, &env.root, env);
        Self::response_of(&request_id, outcome)
    }

    pub fn is_connect_uri(&self, uri: &str) -> bool {
        super::transport::is_connect_uri(&self.local_peer, uri)
    }

    /// §6.5 / §5.2's order: the address (`invalid_path`, foreign namespace,
    /// `audience`) → structure (`expires_at`) → the session rules (§4.2a) → the signature
    /// (401) → the author's deadline (403 `request_expired`) → the chain → resource
    /// admission (400 `invalid_path`) → handler resolution (404) → scope (403) → the
    /// deferred validity / revocation / issuance verdicts → the handler's grant (403
    /// `permission_denied`) → operation existence (501) → the handler.
    fn dispatch_outcome(&self, conn: &Conn, env: &Envelope) -> Outcome {
        let exec = &env.root;
        let local = &self.local_peer;
        let uri = exec.text_field("uri").unwrap_or("").to_string();
        if self.is_connect_uri(&uri) {
            return self.connect_op(conn, exec);
        }
        let Some(addr) = cap::dispatch_path(local, &uri) else {
            return err_out(400, "invalid_path", Some(&uri));
        };
        if cap::extract_peer(local, &addr) != *local {
            return err_out(400, "invalid_request", Some("not local peer"));
        }
        let author = exec.bytes_field("author");
        let audience = exec.field("audience");
        let has_aud = matches!(audience, Some(Value::Text(_)));
        if audience.is_some() && !has_aud {
            return err_out(400, "invalid_request", Some("audience"));
        }
        if (has_aud && exec.text_field("audience") != Some(local.as_str()))
            || (conn.on_session && author.is_some() && !has_aud)
        {
            return err_out(400, "invalid_request", Some("audience"));
        }
        let expires_at = match exec.field("expires_at") {
            None => None,
            Some(Value::UInt(v)) => Some(*v),
            Some(_) => return err_out(400, "invalid_request", Some("expires_at")),
        };
        if conn.on_session
            && author.is_some()
            && expires_at.is_none()
            && conn.remote_peer.as_ref().map(|r| r.hash.as_slice()) != author
        {
            return err_out(400, "invalid_request", Some("a carried request carries expires_at"));
        }
        if (conn.on_session && author.is_none()) || !conn.established {
            return err_out(401, "authentication_failed", None);
        }
        let verdict = cap::verify_request(local, &self.store, env);
        match verdict {
            cap::V::AuthnFail => return err_out(401, "authentication_failed", None),
            cap::V::AuthorUnsupportedFormat => {
                return err_out(400, "unsupported_content_hash_format", Some("author"))
            }
            cap::V::AuthorUnsupportedKeyType => return err_out(400, "unsupported_key_type", Some("author")),
            _ => {}
        }
        if expires_at.is_some_and(|x| (now_ms() as u128) >= x as u128 + cap::VALIDITY_SKEW_MS as u128) {
            return err_out(403, "request_expired", None);
        }
        let deferred = match verdict {
            cap::V::UnresolvableGrantee => return err_out(401, "unresolvable_grantee", None),
            cap::V::AuthzDeny => return err_out(403, "capability_denied", None),
            cap::V::ChainTooDeep => return err_out(400, "chain_depth_exceeded", None),
            cap::V::UnsupportedFormat => return err_out(400, "unsupported_content_hash_format", None),
            cap::V::UnsupportedKeyType => {
                return err_out(400, "unsupported_key_type", Some("a granter in the chain"))
            }
            cap::V::Expired => Some(err_out(403, "capability_expired", None)),
            cap::V::NotYetValid => Some(err_out(403, "capability_not_yet_valid", None)),
            cap::V::Revoked => Some(err_out(403, "capability_revoked", None)),
            cap::V::NoIssuanceRecord => Some(err_out(403, "capability_denied", None)),
            cap::V::Allow => None,
            _ => return err_out(403, "capability_denied", None),
        };
        if !resource_targets_admissible(local, exec) {
            return err_out(400, "invalid_path", Some("resource target"));
        }
        let caller_cap = exec
            .bytes_field("capability")
            .and_then(|ch| env.included_get(ch).cloned());
        self.route(conn, env, exec, &addr, caller_cap, 0, deferred)
    }

    /// §6.6 resolution → §5.2 `check_permission` → the deferred verdicts → the handler's
    /// grant → operation existence → body selection. The wire chain and
    /// `HandlerContext::dispatch_execute` share it.
    #[allow(clippy::too_many_arguments)]
    fn route(
        &self,
        conn: &Conn,
        env: &Envelope,
        exec: &Entity,
        path: &str,
        caller_cap: Option<Entity>,
        depth: u32,
        deferred: Option<Outcome>,
    ) -> Outcome {
        let operation = exec.text_field("operation").unwrap_or("");
        let Some(pattern) = self.resolve_handler(path) else {
            return err_out(404, "handler_not_found", Some(path));
        };
        let Some(caller_cap) = caller_cap else {
            return err_out(403, "capability_denied", None);
        };
        let resolve = cap::resolver(&env.included, &self.store);
        let Some(granter_peer) =
            cap::link_granter_peer(&resolve, &self.local_peer, &caller_cap).filter(|g| !g.is_empty())
        else {
            return err_out(403, "capability_denied", None);
        };
        let declared = self.declared_constraint_keys(&pattern);
        if cap::check_permission_match(&self.local_peer, &granter_peer, exec, &caller_cap, &pattern, &declared)
            .is_none()
        {
            return err_out(403, "capability_denied", None);
        }
        if let Some(d) = deferred {
            return d;
        }
        let handler_grant = match self.validate_own_grant(&pattern) {
            Ok(g) => g,
            Err(code) => return err_out(403, code, None),
        };
        let stripped = self.strip_local(&pattern);
        // H1 — THE READ SITE. A language-native body installed for the resolved pattern.
        let native = self
            .native_handlers
            .read()
            .unwrap()
            .get(&stripped)
            .map(|(_, h)| h.clone());
        if let Some(h) = native {
            if !h.operations().iter().any(|o| o.name == operation) {
                return err_out(501, "unsupported_operation", Some(operation));
            }
            let ctx = self.handler_context(conn, env, exec, path, &pattern, &stripped, Some(&caller_cap), handler_grant, depth);
            return guarded(|| h.handle(&ctx));
        }
        let bctx = super::builtins::Ctx {
            exec,
            env,
            conn,
            caller_cap: Some(&caller_cap),
            pattern: stripped.clone(),
            handler_grant: handler_grant.clone(),
        };
        if let Some(out) = guarded_opt(|| self.builtin(&bctx)) {
            return out;
        }
        let ctx = self.handler_context(conn, env, exec, path, &pattern, &stripped, Some(&caller_cap), handler_grant, depth);
        self.entity_native_dispatch(&pattern, &ctx)
    }

    #[allow(clippy::too_many_arguments)]
    fn handler_context<'a>(
        &'a self,
        conn: &'a Conn,
        env: &'a Envelope,
        exec: &'a Entity,
        path: &str,
        pattern: &str,
        stripped: &str,
        caller_cap: Option<&'a Entity>,
        handler_grant: Option<Entity>,
        depth: u32,
    ) -> HandlerContext<'a> {
        HandlerContext {
            peer: self,
            envelope: env,
            execute: exec,
            pattern: stripped.to_string(),
            suffix: path.get(pattern.len()..).unwrap_or("").trim_start_matches('/').to_string(),
            caller_capability: caller_cap,
            handler_grant,
            conn,
            depth,
        }
    }

    /// The target handler's `constraint_keys` (§5.6): a built-in declares none.
    fn declared_constraint_keys(&self, pattern: &str) -> Vec<String> {
        let rel = self.strip_local(pattern);
        if builtin_spec(&rel, self.conformance).is_some() {
            return vec![];
        }
        match self.store.get_at(pattern).and_then(|h| h.field("constraint_keys").cloned()) {
            Some(Value::Array(a)) => a
                .into_iter()
                .filter_map(|v| match v {
                    Value::Text(t) => Some(t),
                    _ => None,
                })
                .collect(),
            _ => vec![],
        }
    }

    /// §6.8: a built-in declaring no own scope, or a wire-registered handler with no
    /// expression body and no scope, runs with no grant.
    fn absent_grant_admitted(&self, rel: &str) -> bool {
        if let Some(bh) = builtin_spec(rel, self.conformance) {
            return own_grants_for(bh.pattern).is_empty();
        }
        if self.native_handlers.read().unwrap().contains_key(rel) {
            return false;
        }
        let Some(he) = self.store.get_at(&format!("/{}/{rel}", self.local_peer)) else { return false };
        if he.typ != "system/handler" || he.field("expression_path").is_some() {
            return false;
        }
        let absent_or_empty = |k: &str| matches!(he.field(k), None | Some(Value::Null)) || matches!(he.field(k), Some(Value::Array(a)) if a.is_empty());
        absent_or_empty("internal_scope") && absent_or_empty("requested_scope")
    }

    /// §6.8: the handler's grant exists at its path, is a token this peer granted, is
    /// signed at its §3.5 pointer, and its stored authority holds — else
    /// `403 permission_denied`. A built-in declaring no scope runs with none.
    pub(crate) fn validate_own_grant(&self, pattern: &str) -> Result<Option<Entity>, &'static str> {
        let rel = self.strip_local(pattern);
        let Some(g) = self.store.get_at(&cap::grant_path_for(&self.local_peer, &rel)) else {
            return if self.absent_grant_admitted(&rel) { Ok(None) } else { Err("permission_denied") };
        };
        if g.typ != "system/capability/token"
            || g.bytes_field("granter") != Some(self.identity.identity_hash.as_slice())
            || !self.signature_at_pointer(&g.hash)
            || self.stored_authority_verdict(&g) != cap::V::Allow
        {
            return Err("permission_denied");
        }
        Ok(Some(g))
    }

    /// §3.5: this peer's signature over `target` at its pointer, verifying.
    pub(crate) fn signature_at_pointer(&self, target: &[u8]) -> bool {
        self.store
            .get_at(&format!("/{}/system/signature/{}", self.local_peer, hex(target)))
            .is_some_and(|sig| {
                sig.bytes_field("target") == Some(target)
                    && identity::verify_signature(&sig, &self.identity.peer_entity)
            })
    }

    /// The `minted_under` or `parent` a stored grant rests on: `Err` when it is not a
    /// byte string.
    fn stored_hop(e: &Entity) -> Result<Option<Vec<u8>>, ()> {
        for k in ["minted_under", "parent"] {
            match e.field(k) {
                None | Some(Value::Null) => continue,
                Some(Value::Bytes(b)) => return Ok(Some(b.clone())),
                Some(_) => return Err(()),
            }
        }
        Ok(None)
    }

    /// The verdict over a stored authority (a handler's grant, a policy entry, a seed
    /// token): every hop of its `minted_under`/`parent` chain is representable, valid on
    /// the verifier's clock and unrevoked; a hop that does not resolve, or a cycle, is
    /// revoked.
    pub(crate) fn stored_authority_verdict(&self, e: &Entity) -> cap::V {
        let now = now_ms();
        let empty = cap::Included::new();
        let resolve = cap::resolver(&empty, &self.store);
        let mut visited = std::collections::HashSet::new();
        let mut walk = vec![e.clone()];
        let mut current = e.clone();
        loop {
            if !visited.insert(current.hash.clone()) {
                return cap::V::Revoked;
            }
            if !cap::temporal_fields_representable(&current) {
                return cap::V::AuthzDeny;
            }
            if current
                .uint_field("created_at")
                .is_some_and(|cr| cr > now.saturating_add(cap::VALIDITY_SKEW_MS))
            {
                return cap::V::NotYetValid;
            }
            let v = cap::validity_verdict(&current, now);
            if v != cap::V::Allow {
                return v;
            }
            let hop = match Self::stored_hop(&current) {
                Ok(h) => h,
                Err(()) => return cap::V::AuthzDeny,
            };
            let Some(hop) = hop else { break };
            let Some(parent) = resolve(&hop) else { return cap::V::Revoked };
            if parent.typ != "system/capability/token" {
                return cap::V::AuthzDeny;
            }
            walk.push(parent.clone());
            current = parent;
        }
        if walk.iter().any(|w| cap::is_revoked(&self.local_peer, &self.store, w, &empty)) {
            return cap::V::Revoked;
        }
        cap::V::Allow
    }

    /// §5.2 `check_grant_covers` — the check §6.2 names for `revoke` and `configure`
    /// (authorized on the path they write). A capability absent or not a token denies;
    /// its frame is its granter's.
    pub(crate) fn check_grant_covers(
        &self,
        handler_path: &str,
        operation: &str,
        resource: &Value,
        capability: Option<&Entity>,
        resolve: &dyn Fn(&[u8]) -> Option<Entity>,
    ) -> bool {
        let Some(c) = capability.filter(|c| c.typ == "system/capability/token") else { return false };
        let local = &self.local_peer;
        let target_peer = cap::extract_peer(local, handler_path);
        let Some(frame) = cap::link_granter_peer(resolve, local, c).filter(|f| !f.is_empty()) else {
            return false;
        };
        let declared = if target_peer == *local {
            cap::dispatch_path(local, handler_path)
                .and_then(|p| self.resolve_handler(&p))
                .map(|pat| self.declared_constraint_keys(&pat))
                .unwrap_or_default()
        } else {
            vec![]
        };
        cap::grants_cover_match(local, &frame, operation, handler_path, &target_peer, Some(resource), c, &declared)
            .is_some()
    }

    /// §6.1: a handler whose body is an expression the peer evaluates — its entity names an
    /// `expression_path` and no language-native body is installed for it.
    fn is_entity_native(&self, pattern: &str) -> bool {
        let rel = self.strip_local(pattern);
        !self.native_handlers.read().unwrap().contains_key(&rel)
            && self
                .store
                .get_at(&format!("/{}/{rel}", self.local_peer))
                .is_some_and(|h| h.text_field("expression_path").is_some())
    }

    /// §6.3's serve bound: the handler entity's `max_scope`, else its own grant's
    /// `grants`; `None` when neither exists.
    pub(crate) fn serve_bound(&self, pattern: &str) -> Option<Vec<cap::GrantRec>> {
        let rel = self.strip_local(pattern);
        if let Some(Value::Array(ms)) = self
            .store
            .get_at(&format!("/{}/{rel}", self.local_peer))
            .and_then(|h| h.field("max_scope").cloned())
        {
            return Some(ms.iter().map(cap::GrantRec::of).collect());
        }
        let g = self.store.get_at(&cap::grant_path_for(&self.local_peer, &rel))?;
        match g.field("grants") {
            Some(Value::Array(gs)) => Some(gs.iter().map(cap::GrantRec::of).collect()),
            _ => None,
        }
    }

    /// K-5 — `HandlerContext::dispatch_execute`. The authority and bounds rules are
    /// documented there; this is their implementation.
    pub(crate) fn dispatch_local(&self, parent: &HandlerContext<'_>, req: LocalExecute) -> Outcome {
        let depth = parent.depth + 1;
        if depth > MAX_LOCAL_DISPATCH_DEPTH {
            return err_out(
                429,
                "bounds_exceeded",
                Some("local dispatch depth exceeds the peer's bound"),
            );
        }
        // core 0.8.4.20 §6.2 / §5.2 state (b) / §6.8 (-C row 64): the sub-dispatch's authority is
        // the capability the dispatching handler supplied, else its own grant — never the
        // propagated caller capability. No grant and nothing supplied is state (c): 403.
        // BEFORE (until 2026-12-21): nothing supplied fell back to the caller's capability.
        let capability = match req.capability.or_else(|| parent.handler_grant.clone()) {
            Some(c) => c,
            None => {
                return err_out(403, "capability_denied", Some("no capability for local dispatch"))
            }
        };
        if !self.local_capability_admissible(parent, &capability) {
            return err_out(
                403,
                "capability_denied",
                Some("local dispatch capability is not the caller's, the handler's grant, or a valid token this peer issued"),
            );
        }

        let Some(path) = cap::canonicalize(&self.local_peer, &cap::normalize_uri(&req.uri)) else {
            return err_out(400, "invalid_path", Some(&req.uri));
        };
        if cap::extract_peer(&self.local_peer, &path) != self.local_peer {
            return err_out(
                400,
                "invalid_request",
                Some("local dispatch targets the local peer only; a foreign namespace is the outbound seam"),
            );
        }
        if self.strip_local(&path) == "system/protocol/connect" {
            return err_out(
                400,
                "invalid_request",
                Some("the connect handler serves a connection, not a local dispatch"),
            );
        }

        // core 0.8.4.20 §6.1, §6.8 row 1 (-C row 70): an entity-native handler acting on its
        // caller's behalf (it supplied the caller's capability) is ceilinged by ITS serve bound —
        // `max_scope` when declared, else its own grant — on every path the act names, in the
        // local frame, never type-tested (row 65). The caller's capability is checked by the
        // dispatch itself. BEFORE (until 2026-12-21): only the caller's capability bounded it.
        if parent.caller_capability.is_some_and(|cc| cc.hash == capability.hash)
            && self.is_entity_native(&parent.pattern)
        {
            let Some(bound) = self.serve_bound(&parent.pattern) else {
                return err_out(403, "capability_denied", Some("the handler has no serve bound"));
            };
            let target_pattern = self.resolve_handler(&path).map(|p| self.strip_local(&p)).unwrap_or_default();
            let mut paths: Vec<String> = match req.resource.as_ref().and_then(|r| model::map_get(r, "targets")) {
                Some(Value::Array(a)) => a
                    .iter()
                    .filter_map(|t| match t {
                        Value::Text(t) => Some(t.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => vec![],
            };
            if paths.is_empty() {
                paths.push(path.clone());
            }
            if !paths.iter().all(|t| {
                cap::check_path_permission_grants(&req.operation, t, &bound, &target_pattern, &self.local_peer, None)
            }) {
                return err_out(403, "capability_denied", Some("outside the handler's serve bound"));
            }
        }

        let n = self.local_dispatch_counter.fetch_add(1, Ordering::Relaxed);
        let request_id = format!("{}/local-{n}", parent.request_id());
        let author = parent
            .author()
            .map(|a| a.to_vec())
            .unwrap_or_else(|| self.identity.identity_hash.clone());
        let exec = wire::make_execute(wire::ExecuteFields {
            request_id: &request_id,
            uri: &req.uri,
            operation: &req.operation,
            params: req.params,
            resource: req.resource,
            author: Some(&author),
            capability: Some(&capability.hash),
            audience: None,
            expires_at: None,
        });
        let sub_conn = Conn {
            established: true,
            outbound: parent.conn.outbound.clone(),
            max_frame_bytes: parent.conn.max_frame_bytes,
            remote_peer_id: parent.conn.remote_peer_id.clone(),
            ..Conn::default()
        };
        self.route(&sub_conn, parent.envelope, &exec, &path, Some(capability), depth, None)
    }

    /// Which capabilities an in-process dispatch may run under. The caller's verified
    /// capability and the handler's own grant are admissible by identity; any other
    /// token must be one THIS peer issued, with its signature verifiable at the §3.5
    /// pointer, inside its temporal bounds, and unrevoked.
    fn local_capability_admissible(&self, parent: &HandlerContext<'_>, c: &Entity) -> bool {
        if parent.caller_capability.is_some_and(|cc| cc.hash == c.hash)
            || parent.handler_grant.as_ref().is_some_and(|g| g.hash == c.hash)
        {
            return true;
        }
        if c.typ != "system/capability/token"
            || c.bytes_field("granter") != Some(self.identity.identity_hash.as_slice())
        {
            return false;
        }
        let sig_path = format!("/{}/system/signature/{}", self.local_peer, hex(&c.hash));
        let signed = self
            .store
            .get_at(&sig_path)
            .is_some_and(|sig| identity::verify_signature(&sig, &self.identity.peer_entity));
        if !signed {
            return false;
        }
        // CAP-6a: a present-but-unrepresentable temporal field is refused, never read
        // as absent.
        let now = now_ms();
        for (field, in_bounds) in [
            ("expires_at", (|v: u64, now: u64| now <= v) as fn(u64, u64) -> bool),
            ("not_before", |v, now| v <= now),
        ] {
            if c.field(field).is_some() && !c.uint_field(field).is_some_and(|v| in_bounds(v, now)) {
                return false;
            }
        }
        let revoked = format!(
            "/{}/system/capability/revocations/{}",
            self.local_peer,
            hex(&c.hash)
        );
        self.store.get_at(&revoked).is_none()
    }

    /// §6.6 handler resolution — backward tree-walk over successively shorter
    /// prefixes; the first bound `system/handler` wins.
    fn resolve_handler(&self, path: &str) -> Option<String> {
        let mut end = path.len();
        loop {
            let prefix = &path[..end];
            if let Some(e) = self.store.get_at(prefix) {
                if e.typ == "system/handler" {
                    return Some(prefix.to_string());
                }
            }
            match path[..end].rfind('/') {
                Some(i) => end = i,
                None => return None,
            }
        }
    }

    fn strip_local(&self, pattern: &str) -> String {
        let prefix = format!("/{}/", self.local_peer);
        pattern
            .strip_prefix(&prefix)
            .map(|s| s.to_string())
            .unwrap_or_else(|| pattern.to_string())
    }

    // ── connect handler (§4.1, §4.6) ────────────────────────────────────────────

    /// `system/protocol/connect` on a session (§4.7's order; member types, step 1a, ran
    /// at the transport): an absent operation name → 400; an operation this peer does
    /// not implement → 501; a second `authenticate` → 409; `renew` (§4.4).
    fn connect_op(&self, conn: &Conn, exec: &Entity) -> Outcome {
        let op = exec.text_field("operation").unwrap_or("");
        match op {
            "" => err_out(400, "invalid_request", Some("connect: operation absent")),
            "authenticate" => {
                if conn.established {
                    err_out(409, "connection_already_established", None)
                } else {
                    err_out(401, "authentication_failed", Some("not on a session"))
                }
            }
            "renew" => {
                let Some(remote) = conn.remote_peer.as_ref().filter(|_| conn.established) else {
                    return err_out(401, "authentication_failed", None);
                };
                if let Some(bad) = connect_structure(exec) {
                    return bad;
                }
                let minted = self.mint_handshake_token(remote, &conn.remote_peer_id);
                grant_outcome(&self.identity, minted)
            }
            _ => err_out(501, "unsupported_operation", Some(op)),
        }
    }

    /// §4.6 `authenticate`, in §4.7's refusal order: 3 session state → 4 structure →
    /// 5 protocols → 6 hash formats → 7 key types → §4.6 steps 1 (session binding), 2
    /// (proof of possession), 3 (identity binding). Success mints the §4.4 grant and
    /// establishes the session.
    fn authenticate_op(&self, conn: &mut Conn, exec: &Entity, env: &Envelope) -> Outcome {
        use super::session::{proof_signed_by_key, proofs_in, AUTH_TYPE};
        match exec.text_field("operation") {
            Some("authenticate") => {}
            Some("") | None => return err_out(400, "invalid_request", Some("connect: operation absent")),
            Some(op) => return err_out(501, "unsupported_operation", Some(op)),
        }
        if conn.established {
            return err_out(409, "connection_already_established", None);
        }
        if let Some(bad) = connect_structure(exec) {
            return bad;
        }
        let auth = match exec.entity_field("params") {
            Some(a) if a.typ == AUTH_TYPE => a,
            _ => return err_out(400, "invalid_request", Some("authenticate: params is not an authenticate")),
        };
        let is_text_list = |v: &Value| matches!(v, Value::Array(a) if a.iter().all(|x| matches!(x, Value::Text(_))));
        let text_list = |k: &str| -> Option<Vec<String>> {
            match auth.field(k) {
                Some(Value::Array(a)) => Some(
                    a.iter()
                        .filter_map(|x| match x {
                            Value::Text(t) => Some(t.clone()),
                            _ => None,
                        })
                        .collect(),
                ),
                _ => None,
            }
        };
        let (Some(pid), Some(public_key), Some(kt)) = (
            auth.text_field("peer_id"),
            auth.bytes_field("public_key"),
            auth.text_field("key_type"),
        ) else {
            return err_out(400, "invalid_request", Some("authenticate: a required member is absent or mistyped"));
        };
        let protos_ok = auth.field("protocols").is_some_and(|v| is_text_list(v))
            && text_list("protocols").is_some_and(|l| !l.is_empty());
        if !protos_ok {
            return err_out(400, "invalid_request", Some("authenticate: protocols absent or empty"));
        }
        if auth.uint_field("timestamp").is_none() {
            return err_out(400, "invalid_request", Some("authenticate: timestamp absent or not a uint"));
        }
        for k in ["hash_formats", "key_types"] {
            if auth.field(k).is_some_and(|v| !is_text_list(v)) {
                return err_out(400, "invalid_request", Some("authenticate: a negotiation list is not a text array"));
            }
        }
        if let Some(g) = auth.field("grant") {
            // §3.8: a system/capability/grant RECORD, {token: system/hash}.
            let tok_ok = matches!(model::map_get(g, "token"), Some(Value::Bytes(t))
                if model::classify_hash(t) == model::HashClass::Ok);
            if !tok_ok {
                return err_out(400, "invalid_request", Some("authenticate: grant is not a system/capability/grant"));
            }
        }
        if auth.hash.first() != Some(&0x00) {
            // §4.5a item 1b: authored under a supported format other than the floor.
            return err_out(400, "invalid_request", Some("authenticate: not authored under the floor format"));
        }
        let Ok(parts) = crate::peer_id::parse(pid) else {
            return err_out(400, "invalid_request", Some("authenticate: peer_id does not decode"));
        };
        // 5 — protocols.
        if !text_list("protocols").unwrap_or_default().iter().any(|p| p == "entity-core/1.0") {
            return err_out(400, "incompatible_protocol", None);
        }
        // 6 — hash_formats (absent: the floor).
        if let Some(hf) = text_list("hash_formats") {
            if !hf.iter().any(|h| h == "ecfv1-sha256") {
                return err_out(400, "incompatible_hash_format", None);
            }
        }
        // 7 — key types: the key type the peer_id encodes and its form (§1.5), the
        // accept-set (mutual verifiability), and authenticate.key_type itself.
        let canonical = crate::peer_id::format(parts.key_type, parts.hash_type, &parts.digest) == pid;
        if parts.key_type != 0x01 || parts.hash_type != 0x00 || parts.digest.len() != 32 || !canonical {
            return err_out(400, "unsupported_key_type", None);
        }
        if let Some(kts) = text_list("key_types") {
            if !kts.iter().any(|k| k == "ed25519") {
                return err_out(400, "unsupported_key_type", None);
            }
        }
        if kt != "ed25519" || public_key.len() != 32 {
            return err_out(400, "unsupported_key_type", None);
        }
        // §4.6 step 1 — session binding: exactly one session-proof, bound to this session.
        let proofs = proofs_in(env);
        if proofs.len() != 1 {
            return err_out(401, "authentication_failed", Some("not exactly one session-proof"));
        }
        let proof = proofs[0];
        if proof.text_field("role") != Some("initiator")
            || proof.text_field("peer_id") != Some(pid)
            || conn.binding.is_empty()
            || proof.bytes_field("binding") != Some(conn.binding.as_slice())
            || proof.text_field("channel") != Some(conn.channel.as_str())
            || proof.bytes_field("declarations") != Some(auth.hash.as_slice())
        {
            return err_out(401, "authentication_failed", Some("session-proof does not bind this session"));
        }
        // step 2 — proof of possession.
        if !proof_signed_by_key(proof, public_key, env) {
            return err_out(401, "authentication_failed", None);
        }
        // step 3 — identity binding.
        if pid != identity::peer_id_of_pubkey(public_key) {
            return err_out(401, "identity_mismatch", None);
        }
        let remote_peer = identity::peer_entity_of_pubkey(public_key);
        let minted = self.mint_handshake_token(&remote_peer, pid);
        conn.established = true;
        conn.remote_peer_id = pid.to_string();
        conn.remote_peer = Some(remote_peer);
        grant_outcome(&self.identity, minted)
    }

    /// authenticate's / renew's capability (§4.4 / §6.9a): the floor UNION the matched
    /// entry's grants, carrying the matched entry's lifetime
    /// (`MIN_DEFINED(created_at + ttl_ms, a live entry's expires_at)`), recorded before it
    /// is returned (§5.1). A mint revokes nothing.
    pub(crate) fn mint_handshake_token(&self, remote_peer: &Entity, remote_peer_id: &str) -> Minted {
        let (entry, matched) = self.matched_policy_entry(&remote_peer.hash, remote_peer_id);
        let grants = self.derive_seed_grants(&remote_peer.hash, remote_peer_id);
        let created_at = now_ms();
        let mut expires_at = None;
        let mut carried_depth = None;
        if let Some(e) = entry.as_ref().filter(|e| matched && e.typ == "system/capability/policy-entry") {
            let mut terms = vec![duration_term(created_at, e.uint_field("ttl_ms"))];
            if self.policy_entry_live(Some(e)) {
                terms.push(e.uint_field("expires_at"));
                // core 0.8.4.18 §4.4 (-N): a handshake mint under a live entry is bounded by
                // the caveats of the chain the entry was minted under, `renew` included: the
                // depth §5.7 gives it with the token in the child's place, the lifetime within
                // the chain's least max_delegation_ttl. Where the chain denies (an entry with
                // empty grants, which configure does not refuse) the handshake does not
                // refuse: depth 0. An entry with no `minted_under` imposes none; a dead entry
                // bounds nothing it no longer grants.
                if let Some(chain) = self.stored_mint_chain_of(e) {
                    let carry = cap::mint_caveats(&chain, created_at, created_at);
                    terms.push(carry.ttl.and_then(|t| duration_term(created_at, Some(t))));
                    carried_depth = carry.depth;
                }
            }
            expires_at = terms.into_iter().flatten().min();
        }
        self.mint_carrying(&remote_peer.hash, grants, None, created_at, expires_at, true, carried_depth)
    }

    /// The chain §6.2 rule 4 reads for a STORED entry (core 0.8.4.18, "a hop is a holder"):
    /// the token the entry's `minted_under` names, then each hop -- `minted_under` where a
    /// link carries it, else §5.5's `parent` ([`Self::stored_hop`]) -- resolved from durable
    /// state (rule 3 persisted it). `None` for an entry with no `minted_under`, or where a
    /// hop does not decode or resolve. Every hop, not the named token's §5.5 chain alone
    /// (F370, confirmed by arch 2026-12-21).
    pub(crate) fn stored_mint_chain_of(&self, entry: &Entity) -> Option<Vec<Entity>> {
        let empty = cap::Included::new();
        let resolve = cap::resolver(&empty, &self.store);
        let head = match entry.field("minted_under") {
            Some(Value::Bytes(h)) => resolve(h)?,
            _ => return None,
        };
        let mut chain = vec![head];
        loop {
            if chain.len() > cap::MAX_CHAIN_DEPTH + 1 {
                return None;
            }
            match Self::stored_hop(chain.last().unwrap()) {
                Ok(None) => return Some(chain),
                Ok(Some(h)) => chain.push(resolve(&h)?),
                Err(()) => return None,
            }
        }
    }

    // ── §6.2 *Withdrawal*: naming every root granted to an identity ─────────────

    /// §6.2 *Withdrawal* (normative): *"an implementation MUST be able to name every
    /// unrevoked root whose grantee is a given remote identity and which it holds, through its
    /// issuance record or as a link of a chain a stored entry carrying `minted_under`
    /// persisted, whatever the state of that chain's other links."* Ported from the keystone
    /// `python` peer (itself from the M1 peers' naming): roots deduplicated by hash, and every
    /// record or stored entry it could not judge reported, so the naming is never read as
    /// complete when it is not. Only the ROOT is judged (its grantee, unrevoked).
    pub fn issued_roots_for(&self, identity_hash: &[u8]) -> RootsNaming {
        let mut n = RootsNaming::default();
        let mut seen = std::collections::HashSet::new();
        let mut name = |n: &mut RootsNaming, root: Entity, at: &str| {
            let Some(g) = root.bytes_field("grantee") else {
                n.unjudged.push(at.to_string());
                return;
            };
            if g != identity_hash || cap::revocation_marker_exists(&self.local_peer, &self.store, &root.hash) {
                return;
            }
            if seen.insert(root.hash.clone()) {
                n.roots.push(root);
            }
        };
        // (a) the issuance records.
        let prefix = format!("/{}/system/capability/issued/", self.local_peer);
        for row in self.store.listing(&prefix) {
            if row.hash.is_none() {
                continue;
            }
            let path = format!("{prefix}{}", row.seg);
            match self.store.get_at(&path) {
                // bound and not held, or a record binding another root
                Some(e) if hex(&e.hash) == row.seg => name(&mut n, e, &path),
                _ => n.unjudged.push(path),
            }
        }
        // (b) the roots stored `minted_under` entries rest on.
        let empty = cap::Included::new();
        let resolve = cap::resolver(&empty, &self.store);
        for base in ["system/capability/grants/", "system/capability/policy/"] {
            let (entries, unheld) = self.bound_under(&format!("/{}/{base}", self.local_peer));
            n.unjudged.extend(unheld);
            for (path, e) in entries {
                let decodes = Self::policy_entry_decodes(Some(&e))
                    && (base != "system/capability/grants/" || e.typ == "system/capability/token");
                match Self::stored_hop(&e) {
                    Ok(None) => {
                        // minted by the peer's own act: a root, named through (a)
                        if !decodes {
                            n.unjudged.push(path);
                        }
                        continue;
                    }
                    Ok(Some(_)) | Err(()) => {}
                }
                let Some(root) = Self::stored_chain_root(&e, &resolve) else {
                    n.unjudged.push(path); // a hop that does not decode, unresolvable, cycles
                    continue;
                };
                if !decodes {
                    n.unjudged.push(path.clone());
                }
                name(&mut n, root, &path);
            }
        }
        n
    }

    /// Every entity bound under `prefix`, at any depth, and the paths bound and not held.
    fn bound_under(&self, prefix: &str) -> (Vec<(String, Entity)>, Vec<String>) {
        let (mut out, mut unheld) = (vec![], vec![]);
        for row in self.store.listing(prefix) {
            let path = format!("{}{}", prefix, row.seg);
            if row.hash.is_some() {
                match self.store.get_at(&path) {
                    Some(e) => out.push((path.clone(), e)),
                    None => unheld.push(path.clone()),
                }
            }
            if row.has_children {
                let (o, u) = self.bound_under(&format!("{path}/"));
                out.extend(o);
                unheld.extend(u);
            }
        }
        (out, unheld)
    }

    /// The root a stored entry's `minted_under`/`parent` chain rests on; `None` when a hop
    /// does not decode, does not resolve, or cycles.
    fn stored_chain_root(e: &Entity, resolve: &dyn Fn(&[u8]) -> Option<Entity>) -> Option<Entity> {
        let mut visited = std::collections::HashSet::new();
        let mut current = e.clone();
        loop {
            if !visited.insert(current.hash.clone()) {
                return None;
            }
            match Self::stored_hop(&current) {
                Err(()) => return None,
                Ok(None) => return Some(current),
                Ok(Some(h)) => current = resolve(&h)?,
            }
        }
    }

    /// §5.1: the issuance record of a root this peer granted, at
    /// `system/capability/issued/{hex(h)}`.
    fn record_issued(&self, root: &Entity) {
        self.store.bind(
            &format!("/{}/system/capability/issued/{}", self.local_peer, hex(&root.hash)),
            root,
        );
    }

    // ── §6.9a seed policy (authenticate-time grant derivation) ────────────────

    fn policy_entry_decodes(e: Option<&Entity>) -> bool {
        let Some(e) = e else { return false };
        if !matches!(e.data, Value::Map(_)) {
            return false;
        }
        let opt = |k: &str, pred: fn(&Value) -> bool| match e.field(k) {
            None | Some(Value::Null) => true,
            Some(v) => pred(v),
        };
        let is_uint = |v: &Value| matches!(v, Value::UInt(_));
        let is_bytes = |v: &Value| matches!(v, Value::Bytes(_));
        match e.typ.as_str() {
            "system/capability/policy-entry" => {
                matches!(e.field("grants"), Some(Value::Array(_)))
                    && matches!(e.field("peer_pattern"), Some(Value::Text(_)))
                    && opt("expires_at", is_uint)
                    && opt("ttl_ms", is_uint)
                    && opt("minted_under", is_bytes)
            }
            "system/capability/token" => opt("minted_under", is_bytes),
            _ => false,
        }
    }

    /// A policy entry is LIVE when it decodes and its stored authority holds (§6.2): a
    /// dead entry still matches, and grants nothing.
    pub(crate) fn policy_entry_live(&self, e: Option<&Entity>) -> bool {
        if !Self::policy_entry_decodes(e) {
            return false;
        }
        let e = e.unwrap();
        if e.typ == "system/capability/policy-entry" || !matches!(e.field("minted_under"), None | Some(Value::Null)) {
            return self.stored_authority_verdict(e) == cap::V::Allow;
        }
        true
    }

    /// An entry's grants: `Some(vec![])` for a dead entry (it matches and grants
    /// nothing); `None` when the entry carries no grants this peer will honour (an
    /// unverifiable seed token).
    pub(crate) fn seed_entry_grants(&self, e: Option<&Entity>) -> Option<Vec<Value>> {
        if !self.policy_entry_live(e) {
            return Some(vec![]);
        }
        let e = e.unwrap();
        let grants = || match e.field("grants") {
            Some(Value::Array(a)) => Some(a.clone()),
            _ => None,
        };
        match e.typ.as_str() {
            "system/capability/token" if self.signature_at_pointer(&e.hash) => grants(),
            "system/capability/policy-entry" => grants(),
            _ => None,
        }
    }

    /// The §6.9a dual-form lookup (hex → Base58 → `default`): `(entry, matched)`. A path
    /// that is bound and whose entity is not held matches, dead.
    pub(crate) fn matched_policy_entry(&self, who_hash: &[u8], who_peer_id: &str) -> (Option<Entity>, bool) {
        let base = format!("/{}/system/capability/policy/", self.local_peer);
        for key in [hex(who_hash), who_peer_id.to_string(), "default".to_string()] {
            if key.is_empty() {
                continue;
            }
            let path = format!("{base}{key}");
            if let Some(e) = self.store.get_at(&path) {
                return (Some(e), true);
            }
            if self.store.hash_at(&path).is_some() {
                return (None, true);
            }
        }
        (None, false)
    }

    /// §6.9a dual-form lookup, UNION'd with the §4.4 discovery floor.
    fn derive_seed_grants(&self, who_hash: &[u8], who_peer_id: &str) -> Vec<Value> {
        let (entry, found) = self.matched_policy_entry(who_hash, who_peer_id);
        let mut floor = discovery_floor();
        if found {
            if let Some(g) = self.seed_entry_grants(entry.as_ref()) {
                floor.extend(g);
            }
        }
        floor
    }

    /// The §6.8a execution context for a §6.10 tree-change event, built from what this
    /// dispatch holds (SYSTEM-COMPOSITION §1.4 inventory). Slots a core request does not
    /// carry are read from the wire and left `None`, never invented.
    pub(crate) fn exec_context(&self, exec: &Entity, handler_pattern: &str) -> ExecContext {
        // The handler's own grant — the second authority a write runs under, distinct
        // from the caller's. Bound at bootstrap/registration.
        let handler_grant = self
            .store
            .get_at(&format!(
                "/{}/system/capability/grants/{}",
                self.local_peer, handler_pattern
            ))
            .map(|e| e.hash.clone());
        ExecContext {
            request_id: exec.text_field("request_id").unwrap_or("").to_string(),
            handler_pattern: handler_pattern.to_string(),
            operation: exec.text_field("operation").unwrap_or("").to_string(),
            author: exec.bytes_field("author").map(|b| b.to_vec()),
            caller_capability: exec.bytes_field("capability").map(|b| b.to_vec()),
            handler_grant,
            chain_id: exec.text_field("chain_id").map(str::to_string),
            parent_chain_id: exec.text_field("parent_chain_id").map(str::to_string),
            cascade_depth: exec.uint_field("cascade_depth"),
        }
    }

    /// §6.1 *No runnable body*: no `expression_path`, one naming nothing, or an
    /// expression this peer cannot evaluate answers `501 unsupported_operation`.
    fn entity_native_dispatch(&self, handler_path: &str, ctx: &HandlerContext<'_>) -> Outcome {
        let Some(he) = self.store.get_at(handler_path) else {
            return err_out(404, "handler_not_found", Some(handler_path));
        };
        let Some(expr_rel) = he.text_field("expression_path") else {
            return err_out(501, "unsupported_operation", Some("no runnable body"));
        };
        let expr_path = cap::canonicalize(&self.local_peer, expr_rel).unwrap_or_else(|| expr_rel.to_string());
        let Some(expr) = self.store.get_at(&expr_path) else {
            return err_out(501, "unsupported_operation", Some("expression_path names nothing"));
        };
        // core -J (0.8.4.13, §6.1 step 2): run only the expression `register` recorded. A
        // binding with another hash, or one where `register` recorded none, is `403
        // permission_denied`, the evaluator not invoked. BEFORE (until 2026-12-10): whatever
        // was bound at expression_path ran.
        if he.bytes_field("expression") != Some(expr.hash.as_slice()) {
            return err_out(403, "permission_denied", Some("the expression bound is not the one register recorded"));
        }
        if expr.typ == "compute/literal" {
            let Some(value) = expr.field("value").cloned() else {
                return err_out(400, "unexpected_params", Some("compute/literal missing value"));
            };
            return ok(Entity::make(
                "compute/result",
                model::map(vec![("value", value), ("expression", model::bytes(&expr.hash))]),
            ));
        }
        // H7 — the installed evaluator takes the fallback arm, AFTER the built-in floor.
        // It discriminates on the body, never on a status: `None` is "not mine".
        if let Some(evaluator) = self.expression_evaluator() {
            let request = ExpressionRequest {
                expression_path: &expr_path,
                expression: &expr,
                handler_entity: &he,
            };
            match catch_unwind(AssertUnwindSafe(|| evaluator.evaluate(&request, ctx))) {
                Ok(Some(result)) => return result,
                Ok(None) => {}
                Err(_) => return err_out(500, "internal_error", Some("expression evaluator panicked")),
            }
        }
        err_out(501, "unsupported_operation", Some(&format!("unsupported expression kind: {}", expr.typ)))
    }
}

// ── free helpers ────────────────────────────────────────────────────────────────

/// §6.2 *Withdrawal*'s answer ([`Peer::issued_roots_for`]): the roots judged, and the paths
/// it could not judge. A withdrawal is complete only when [`RootsNaming::complete`] and every
/// root is revoked.
#[derive(Clone, Debug, Default)]
pub struct RootsNaming {
    pub roots: Vec<Entity>,
    pub unjudged: Vec<String>,
}

impl RootsNaming {
    pub fn complete(&self) -> bool {
        self.unjudged.is_empty()
    }
}

/// §4.7 step 4 on the EXECUTE's own members: a connect operation is the session's own
/// and carries no `author`, `capability`, `audience` or `expires_at`.
fn connect_structure(exec: &Entity) -> Option<Outcome> {
    for k in ["author", "capability", "audience", "expires_at"] {
        if exec.field(k).is_some() {
            return Some(err_out(400, "invalid_request", Some("a connect operation carries no author, capability, audience or expires_at")));
        }
    }
    None
}

fn grant_outcome(id: &Identity, minted: Minted) -> Outcome {
    let grant = Entity::make(
        "system/capability/grant",
        model::map(vec![("token", model::bytes(&minted.token.hash))]),
    );
    ok_inc(grant, vec![minted.token, id.peer_entity.clone(), minted.signature])
}

pub(crate) struct BootHandler {
    pub pattern: &'static str,
    name: &'static str,
    /// (operation, input_type, output_type) — `""` for none.
    operations: &'static [(&'static str, &'static str, &'static str)],
}

const BOOTSTRAP_HANDLERS: &[BootHandler] = &[
    BootHandler {
        pattern: "system/tree",
        name: "Tree",
        operations: &[("get", "", ""), ("put", "", "")],
    },
    BootHandler {
        pattern: "system/handler",
        name: "Handlers",
        operations: &[
            ("register", "system/handler/register-request", "system/handler/register-result"),
            ("unregister", "primitive/any", ""),
        ],
    },
    BootHandler {
        pattern: "system/capability",
        name: "Capability",
        operations: &[
            ("request", "system/capability/request", "system/capability/grant"),
            ("revoke", "system/capability/revoke-request", ""),
            ("configure", "system/capability/policy-entry", ""),
            ("delegate", "system/capability/delegate-request", "system/capability/grant"),
        ],
    },
    BootHandler {
        pattern: "system/protocol/connect",
        name: "Connect",
        operations: &[
            ("authenticate", "system/protocol/connect/authenticate", "system/capability/grant"),
            ("renew", "", "system/capability/grant"),
        ],
    },
];

const CONFORMANCE_HANDLERS: &[BootHandler] = &[
    BootHandler {
        pattern: "system/validate/echo",
        name: "validate-echo",
        operations: &[("echo", "", "")],
    },
    BootHandler {
        pattern: "system/validate/dispatch-outbound",
        name: "validate-dispatch-outbound",
        operations: &[("dispatch", "", "")],
    },
];

/// The built-in at a peer-relative pattern, if any.
pub(crate) fn builtin_spec(rel: &str, conformance: bool) -> Option<&'static BootHandler> {
    BOOTSTRAP_HANDLERS
        .iter()
        .chain(CONFORMANCE_HANDLERS.iter().filter(|_| conformance))
        .find(|b| b.pattern == rel)
}

fn grant_entry(handlers: &[&str], operations: &[&str], resources: &[&str]) -> Value {
    let scope = |v: &[&str]| model::map(vec![("include", model::text_array(v))]);
    model::map(vec![
        ("handlers", scope(handlers)),
        ("operations", scope(operations)),
        ("resources", scope(resources)),
    ])
}

/// A handler's OWN grant (§6.8): the authority it spends when it acts onward. A handler
/// declaring none runs with none. NARROW BY DESIGN for `dispatch-outbound`
/// (GUIDE-CONFORMANCE §7a.1): with a wide grant the confused-deputy discriminator cannot
/// fire.
pub(crate) fn own_grants_for(pattern: &str) -> Vec<Value> {
    match pattern {
        "system/handler" => vec![grant_entry(&["system/tree"], &["put"], &["*"])],
        "system/capability" => vec![grant_entry(
            &["system/tree"],
            &["put"],
            &["system/capability/policy/*", "system/capability/revocations/*"],
        )],
        "system/validate/dispatch-outbound" => vec![grant_entry(
            &["system/validate/echo"],
            &["echo"],
            &["system/handler/system/validate/echo"],
        )],
        _ => vec![],
    }
}

/// The serve bound `system/tree`'s entity declares (§6.3 `max_scope`).
fn tree_max_scope() -> Vec<Value> {
    vec![grant_entry(&["system/tree"], &["get", "put"], &["*", "/*/*"])]
}

/// §6.5 resource admission: no entry of `resource.targets` or `resource.exclude`,
/// normalized, breaks §1.4's path rules or canonicalizes to NEVER_MATCH → 400
/// `invalid_path`, before 404 and 403. The first segment is NOT tested here (scope).
fn resource_targets_admissible(local_peer: &str, exec: &Entity) -> bool {
    let Some(r @ Value::Map(_)) = exec.field("resource") else { return true };
    ["targets", "exclude"].iter().all(|k| match model::map_get(r, k) {
        Some(Value::Array(a)) => a.iter().all(|t| match t {
            Value::Text(t) => {
                let n = cap::normalize_uri(t);
                cap::path_rules_hold(&n) && cap::canonicalize(local_peer, &n).is_some()
            }
            _ => true,
        }),
        _ => true,
    })
}

fn guarded<F: FnOnce() -> Outcome>(f: F) -> Outcome {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| err_out(500, "internal_error", Some("handler panicked")))
}

fn guarded_opt<F: FnOnce() -> Option<Outcome>>(f: F) -> Option<Outcome> {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| Some(err_out(500, "internal_error", Some("handler panicked"))))
}

/// A concrete peer-relative handler pattern: non-empty segments, no `.`/`..`, no
/// wildcard, no NUL, not absolute.
fn is_concrete_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.starts_with('/')
        && !pattern.contains('\0')
        && pattern
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.contains('*'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_bootstrap_seeds_types_and_handlers() {
        let p = Peer::create(CreateOptions {
            seed: [3u8; 32],
            ..Default::default()
        });
        let type_path = format!("/{}/system/type/system/peer", p.local_peer);
        assert!(p.store.get_at(&type_path).is_some());
        let connect_path = format!("/{}/system/protocol/connect", p.local_peer);
        assert!(p.store.get_at(&connect_path).is_some());
    }

    /// §4.7 step 2: an unimplemented connect operation is `501 unsupported_operation`
    /// on an established session; step 3: a second `authenticate` is `409`.
    #[test]
    fn connect_unknown_operation_is_501_and_second_authenticate_409() {
        let p = Peer::create(CreateOptions {
            seed: [7u8; 32],
            ..Default::default()
        });
        let op = |name: &str| {
            wire::make_execute(wire::ExecuteFields {
                request_id: "r1",
                uri: "system/protocol/connect",
                operation: name,
                params: wire::empty_params(),
                resource: None,
                author: None,
                capability: None,
                audience: None,
                expires_at: None,
            })
        };
        let code = |o: &Outcome| o.result.text_field("code").map(String::from);
        let conn = Conn { established: true, ..Conn::new() };
        let out = p.connect_op(&conn, &op("no_such_operation"));
        assert_eq!((out.status, code(&out)), (501, Some("unsupported_operation".into())));
        let out = p.connect_op(&conn, &op("hello"));
        assert_eq!(out.status, 501, "hello is not an operation since 0.8.4");
        let out = p.connect_op(&conn, &op("authenticate"));
        assert_eq!((out.status, code(&out)), (409, Some("connection_already_established".into())));
    }

    #[test]
    fn builtins_publish_their_operations_and_own_grants() {
        let p = Peer::create(CreateOptions { seed: [9u8; 32], open_grants: true, conformance: true });
        let local = p.local_peer.clone();
        let iface = p.store.get_at(&format!("/{local}/system/handler/system/protocol/connect")).unwrap();
        let ops = iface.field("operations").unwrap();
        assert!(model::map_get(ops, "renew").is_some() && model::map_get(ops, "hello").is_none());
        // §6.8: a built-in declaring no scope has no grant; one that does has a recorded,
        // signed grant whose stored authority holds.
        assert!(p.store.get_at(&format!("/{local}/system/capability/grants/system/tree")).is_none());
        assert_eq!(p.validate_own_grant(&format!("/{local}/system/tree")), Ok(None));
        let g = p.validate_own_grant(&format!("/{local}/system/capability")).unwrap().unwrap();
        assert!(cap::holds_issuance_record(&local, &p.store, &g.hash));
        assert!(p.store.get_at(&format!("/{local}/system/tree")).unwrap().field("max_scope").is_some());
    }

    // ════════════════════════════════════════════════════════════════════════
    // RESTORED at 0.8.4.11 — the built-in tests the `0.8.2.31 → 0.8.4.11` rewrite
    // deleted. Each rule was re-read in the 0.8.4.11 text and still holds; each is
    // re-expressed against `Peer::builtin` (the built-ins moved to `builtins.rs`) and
    // asserts the same behaviour. NOT restored: `deletion_marker_omitted_from_listing` —
    // §9.5 now reads *"The tree layer interprets no entity type: a marker put at a path is
    // an ordinary binding."*
    // ════════════════════════════════════════════════════════════════════════

    /// Run one built-in body directly, as `route` does after dispatch has passed.
    fn run_builtin(p: &Peer, pattern: &str, exec: &Entity, caller_cap: Option<&Entity>) -> Outcome {
        let env = Envelope::new(exec.clone());
        let conn = Conn::new();
        let ctx = super::super::builtins::Ctx {
            exec,
            env: &env,
            conn: &conn,
            caller_cap,
            pattern: pattern.to_string(),
            handler_grant: None,
        };
        p.builtin(&ctx).expect("a built-in is installed at this pattern")
    }

    /// GUIDE-CONFORMANCE §7a.1: `echo` returns the params ENTITY.
    #[test]
    fn echo_handler_round_trips_params() {
        let p = Peer::create(CreateOptions { seed: [9u8; 32], open_grants: true, conformance: true });
        let iface = format!("/{}/system/handler/system/validate/echo", p.local_peer);
        assert!(p.store.get_at(&iface).is_some());
        let exec = wire::make_execute(wire::ExecuteFields {
            request_id: "e1",
            uri: "system/validate/echo",
            operation: "echo",
            params: Entity::make("primitive/any", model::map(vec![("ping", Value::UInt(42))])),
            resource: None,
            author: None,
            capability: None,
            audience: None,
            expires_at: None,
        });
        let out = run_builtin(&p, "system/validate/echo", &exec, None);
        assert_eq!(out.status, 200);
        assert_eq!(out.result.uint_field("ping"), Some(42));
    }

    // ── §3.3's effective-targets ladder + §6.3's listing filter ────────────────

    fn out_code(o: &Outcome) -> Option<&str> {
        o.result.text_field("code")
    }

    fn tree_exec(op: &str, resource: Option<Value>) -> Entity {
        let mut f = vec![
            ("request_id", model::text("t1")),
            ("uri", model::text("system/tree")),
            ("operation", model::text(op)),
        ];
        if let Some(r) = resource {
            f.push(("resource", r));
        }
        Entity::make("system/protocol/execute", model::map(f))
    }

    fn resource(targets: &[&str], exclude: &[&str]) -> Value {
        let mut f = vec![("targets", model::text_array(targets))];
        if !exclude.is_empty() {
            f.push(("exclude", model::text_array(exclude)));
        }
        model::map(f)
    }

    /// A token granting `get`/`put` on `system/tree` for exactly `resources`.
    fn narrow_token(resources: &[&str]) -> Entity {
        let scope = |v: &[&str]| model::map(vec![("include", model::text_array(v))]);
        Entity::make(
            "system/capability/token",
            model::map(vec![(
                "grants",
                Value::Array(vec![model::map(vec![
                    ("handlers", scope(&["system/tree"])),
                    ("operations", scope(&["get", "put"])),
                    ("resources", scope(resources)),
                ])]),
            )]),
        )
    }

    /// §3.3's ladder runs on the EFFECTIVE list, never on `resource.targets`. The two
    /// EMPTIES are different for `get` (BROAD-RESULT: §3.3 names `system/tree:get`) and the
    /// same for `put` (resource-REQUIRED). The operation resolves before the resource.
    #[test]
    fn tree_ladder_dispositions() {
        let p = Peer::create(CreateOptions { seed: [11u8; 32], open_grants: true, ..Default::default() });
        let run = |op: &str, r: Option<Value>| run_builtin(&p, "system/tree", &tree_exec(op, r), None);

        // get, ABSENT resource -> the root listing (the absent-case answer).
        let out = run("get", None);
        assert_eq!(out.status, 200);
        assert_eq!(out.result.typ, "system/tree/listing");
        // get, PRESENT and self-excluded -> 400 path_required (BROAD-RESULT).
        let out = run("get", Some(resource(&["app/a"], &["app/a"])));
        assert_eq!((out.status, out_code(&out)), (400, Some("path_required")));
        // get, two survivors -> 400 ambiguous_resource.
        let out = run("get", Some(resource(&["app/a", "app/b"], &[])));
        assert_eq!((out.status, out_code(&out)), (400, Some("ambiguous_resource")));
        // get, a PATTERN subject -> 400 malformed_resource.
        let out = run("get", Some(resource(&["system/type/*"], &[])));
        assert_eq!((out.status, out_code(&out)), (400, Some("malformed_resource")));
        // put, ABSENT resource -> 400 path_required, NOT ambiguous_resource.
        let out = run("put", None);
        assert_eq!((out.status, out_code(&out)), (400, Some("path_required")));
        // put, self-excluded: the same answer — an empty effective list IS the absent
        // case for an operation that requires a resource.
        let out = run("put", Some(resource(&["app/a"], &["app/a"])));
        assert_eq!((out.status, out_code(&out)), (400, Some("path_required")));
        let out = run("put", Some(resource(&["app/a", "app/b"], &[])));
        assert_eq!((out.status, out_code(&out)), (400, Some("ambiguous_resource")));
        // The OPERATION resolves first: an unknown op with no resource answers the
        // operation fault, never the resource one.
        let out = run("bogusop", None);
        assert_eq!((out.status, out_code(&out)), (501, Some("unsupported_operation")));
    }

    /// THE SELECTION: with `targets:[a,b] exclude:[a]` the effective set is `{b}`, so the
    /// count rule says proceed — and a raw `targets[0]` selector proceeds on `a`.
    #[test]
    fn tree_get_selects_from_the_effective_set_never_targets_0() {
        let p = Peer::create(CreateOptions { seed: [12u8; 32], open_grants: true, ..Default::default() });
        let a = Entity::make("system/test-a", Value::Map(vec![]));
        let b = Entity::make("system/test-b", Value::Map(vec![]));
        p.store.bind(&format!("/{}/app/a", p.local_peer), &a);
        p.store.bind(&format!("/{}/app/b", p.local_peer), &b);
        let out = run_builtin(&p, "system/tree", &tree_exec("get", Some(resource(&["app/a", "app/b"], &["app/a"]))), None);
        assert_eq!(out.status, 200);
        assert_eq!(
            out.result.typ, "system/test-b",
            "the subject is SELECTED from the effective set; targets[0] would answer test-a"
        );
    }

    /// §6.3: the handler-level path check *"is not a secondary check `[MUST]`"*. A caller
    /// whose capability does not cover the path is refused HERE.
    #[test]
    fn tree_get_refuses_a_path_the_callers_capability_does_not_cover() {
        let p = Peer::create(CreateOptions { seed: [13u8; 32], open_grants: true, ..Default::default() });
        let a = Entity::make("system/test-a", Value::Map(vec![]));
        p.store.bind(&format!("/{}/app/a", p.local_peer), &a);
        p.store.bind(&format!("/{}/app/b", p.local_peer), &a);
        let cap = narrow_token(&["app/a"]);
        // CONTROL: the covered path is served, so the refusal below is about coverage.
        let out = run_builtin(&p, "system/tree", &tree_exec("get", Some(resource(&["app/a"], &[]))), Some(&cap));
        assert_eq!(out.status, 200, "the covered path must still be served");
        let out = run_builtin(&p, "system/tree", &tree_exec("get", Some(resource(&["app/b"], &[]))), Some(&cap));
        assert_eq!((out.status, out_code(&out)), (403, Some("capability_denied")));
    }

    /// §6.3 *Listing filter*: each entry MUST be individually checked; denied entries MUST
    /// be omitted; `count` MUST reflect the filtered count.
    #[test]
    fn listing_omits_entries_the_callers_capability_excludes() {
        let p = Peer::create(CreateOptions { seed: [14u8; 32], open_grants: true, ..Default::default() });
        let e = Entity::make("system/test", Value::Map(vec![]));
        let base = format!("/{}/app", p.local_peer);
        p.store.bind(&format!("{base}/a"), &e);
        p.store.bind(&format!("{base}/b"), &e);
        let list = |cap: Option<&Entity>| {
            run_builtin(&p, "system/tree", &tree_exec("get", Some(resource(&[&format!("{base}/")], &[]))), cap)
        };
        // CONTROL: unfiltered, the listing names BOTH.
        let out = list(None);
        assert_eq!(out.result.uint_field("count"), Some(2));
        let cap = narrow_token(&["app/a"]);
        let out = list(Some(&cap));
        assert_eq!(out.result.uint_field("count"), Some(1), "`count` MUST follow the FILTERED total");
        let entries = out.result.field("entries").expect("entries");
        assert!(model::map_get(entries, "a").is_some(), "the covered entry survives");
        assert!(model::map_get(entries, "b").is_none(), "an entry the caller's capability excludes MUST be omitted");
    }
    // ════════════════════════════════════════════════════════════════════════
    // core -J (0.8.4.13): `register` records the hash of the expression bound at
    // `expression_path` when it ran; entity-native dispatch runs only that one, else `403
    // permission_denied` (§6.1 step 2). Each half shown red with its fix removed.
    // ════════════════════════════════════════════════════════════════════════

    fn all_grants() -> Vec<Value> {
        let s = |v: &str| model::map(vec![("include", model::text_array(&[v]))]);
        vec![model::map(vec![("handlers", s("*")), ("resources", s("*")), ("operations", s("*"))])]
    }

    /// Wire `register` of an entity-native handler at `pattern` whose body is at `body_rel`.
    fn register_entity_native(p: &Peer, pattern: &str, body_rel: &str) -> Outcome {
        let caller = p.mint(&p.identity.identity_hash, all_grants(), None, now_ms(), None, true).token;
        let req = Entity::make(
            "system/handler/register-request",
            model::map(vec![(
                "manifest",
                model::map(vec![("name", model::text(pattern)), ("expression_path", model::text(body_rel))]),
            )]),
        );
        let exec = wire::make_execute(wire::ExecuteFields {
            request_id: "reg",
            uri: "system/handler",
            operation: "register",
            params: req,
            resource: Some(model::map(vec![("targets", model::text_array(&[&format!("system/handler/{pattern}")]))])),
            author: Some(&p.identity.identity_hash),
            capability: Some(&caller.hash),
            audience: None,
            expires_at: None,
        });
        let env = Envelope::new(exec.clone());
        let conn = Conn::new();
        let handler_grant = p.validate_own_grant(&format!("/{}/system/handler", p.local_peer)).unwrap();
        let ctx = super::super::builtins::Ctx {
            exec: &exec,
            env: &env,
            conn: &conn,
            caller_cap: Some(&caller),
            pattern: "system/handler".into(),
            handler_grant,
        };
        p.builtin(&ctx).unwrap()
    }

    fn run_entity_native(p: &Peer, pattern: &str) -> Outcome {
        let path = format!("/{}/{pattern}", p.local_peer);
        let exec = tree_exec("run", None);
        let env = Envelope::new(exec.clone());
        let conn = Conn::new();
        let ctx = p.handler_context(&conn, &env, &exec, &path, &path, pattern, None, None, 0);
        p.entity_native_dispatch(&path, &ctx)
    }

    #[test]
    fn j_register_records_the_bound_expression_and_dispatch_runs_only_it() {
        let p = Peer::create(CreateOptions { seed: [0x41; 32], ..Default::default() });
        let at = |rel: &str| format!("/{}/{rel}", p.local_peer);
        let expr = Entity::make("compute/literal", model::map(vec![("value", Value::UInt(7))]));
        let other = Entity::make("compute/literal", model::map(vec![("value", Value::UInt(8))]));
        p.store.bind(&at("app/expr"), &expr);
        let out = register_entity_native(&p, "app/h", "app/expr");
        assert_eq!(out.status, 200, "{:?}", out.result);
        let he = p.store.get_at(&at("app/h")).unwrap();
        assert_eq!(he.bytes_field("expression"), Some(expr.hash.as_slice()), "register recorded the bound hash");
        // Control: the recorded expression runs.
        let ran = run_entity_native(&p, "app/h");
        assert_eq!((ran.status, ran.result.field("value")), (200, Some(&Value::UInt(7))));
        // Another expression rebound at the path is refused, the evaluator not invoked.
        p.store.bind(&at("app/expr"), &other);
        let out = run_entity_native(&p, "app/h");
        assert_eq!((out.status, out_code(&out)), (403, Some("permission_denied")));
    }

    #[test]
    fn j_nothing_bound_at_register_records_nothing_and_a_later_binding_is_refused() {
        let p = Peer::create(CreateOptions { seed: [0x42; 32], ..Default::default() });
        let at = |rel: &str| format!("/{}/{rel}", p.local_peer);
        assert_eq!(register_entity_native(&p, "app/h", "app/expr").status, 200);
        assert!(p.store.get_at(&at("app/h")).unwrap().field("expression").is_none(), "absent when none is bound");
        // Unbound: section 6.1's No runnable body, unchanged.
        assert_eq!(run_entity_native(&p, "app/h").status, 501);
        // Bound after register: register recorded none, so 403.
        p.store.bind(&at("app/expr"), &Entity::make("compute/literal", model::map(vec![("value", Value::UInt(1))])));
        let out = run_entity_native(&p, "app/h");
        assert_eq!((out.status, out_code(&out)), (403, Some("permission_denied")));
    }
    // ════════════════════════════════════════════════════════════════════════
    // §6.2 *Withdrawal* (2026-12-10): naming every unrevoked root granted to an identity.
    // Ported from python (040e01a8); each rule shown red with its fix removed.
    // ════════════════════════════════════════════════════════════════════════

    fn hashes(n: &RootsNaming) -> Vec<Vec<u8>> {
        n.roots.iter().map(|e| e.hash.clone()).collect()
    }

    #[test]
    fn withdrawal_names_every_unrevoked_root_of_an_identity() {
        let p = Peer::create(CreateOptions { seed: [0x71; 32], ..Default::default() });
        let (y, x) = (Identity::of_seed([0x72; 32]), Identity::of_seed([0x73; 32]));
        let r1 = p.mint_handshake_token(&y.peer_entity, &y.peer_id).token;
        let r2 = p.mint_handshake_token(&y.peer_entity, &y.peer_id).token;
        let rx = p.mint_handshake_token(&x.peer_entity, &x.peer_id).token;
        let n = p.issued_roots_for(&y.identity_hash);
        assert!(n.complete(), "{:?}", n.unjudged);
        assert!(hashes(&n).contains(&r1.hash) && hashes(&n).contains(&r2.hash));
        assert!(!hashes(&n).contains(&rx.hash), "another identity's root");
        // A revoked root is not named.
        p.store.bind(&cap::revocation_marker_path(&p.local_peer, &r1.hash), &Entity::make("primitive/any", Value::Map(vec![])));
        assert!(!hashes(&p.issued_roots_for(&y.identity_hash)).contains(&r1.hash));
    }

    #[test]
    fn withdrawal_reaches_a_root_through_a_stored_minted_under_chain() {
        let p = Peer::create(CreateOptions { seed: [0x74; 32], ..Default::default() });
        let y = Identity::of_seed([0x75; 32]);
        let root = p.mint_handshake_token(&y.peer_entity, &y.peer_id).token;
        // The issuance record is gone; a stored grant still rests on the root.
        p.store.unbind(&format!("/{}/system/capability/issued/{}", p.local_peer, hex(&root.hash)));
        p.store.put_entity(&root);
        let grant = Entity::make(
            "system/capability/token",
            model::map(vec![
                ("granter", model::bytes(&p.identity.identity_hash)),
                ("grantee", model::bytes(&p.identity.identity_hash)),
                ("grants", Value::Array(vec![])),
                ("created_at", Value::UInt(1)),
                ("minted_under", model::bytes(&root.hash)),
            ]),
        );
        p.store.bind(&format!("/{}/system/capability/grants/app/h", p.local_peer), &grant);
        assert!(hashes(&p.issued_roots_for(&y.identity_hash)).contains(&root.hash));
    }

    #[test]
    fn withdrawal_reports_what_it_could_not_judge() {
        let p = Peer::create(CreateOptions { seed: [0x76; 32], ..Default::default() });
        let y = Identity::of_seed([0x77; 32]);
        assert!(p.issued_roots_for(&y.identity_hash).complete(), "control: a fresh peer judges everything");
        let bad = Entity::make(
            "system/capability/token",
            model::map(vec![("grantee", model::bytes(&y.identity_hash)), ("minted_under", model::text("x"))]),
        );
        p.store.bind(&format!("/{}/system/capability/grants/app/bad", p.local_peer), &bad);
        let n = p.issued_roots_for(&y.identity_hash);
        assert!(!n.complete() && n.unjudged.iter().any(|u| u.ends_with("/app/bad")), "{:?}", n.unjudged);
    }
}


