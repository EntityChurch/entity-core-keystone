//! dispatch.rs — the STATEFUL-SEQUENTIAL half the profile expects to leak host-side
//! (`[authored] leaks_to_host`): §6.5 op-switch + dispatch sequencing, the §4
//! handshake connection-lifecycle state machine, and the §6.9a peer-authority seed
//! bootstrap. Datalog has no sequencing and no mutable connection state, so this is
//! Rust — and its being here IS part of the seam-split finding (A-DL-013).
//!
//! CRUCIALLY, this module does NOT decide authorization. It ESTABLISHES FACTS — it
//! runs the crypto (via the C-ABI), decides the string-glob scope match, reads the
//! clock, walks the parent chain — and hands the DECISION to `authority::authorize`
//! (the §5.5 closure + §3.6 count + §5.5a conjunction + §5.2 fail-closed verdict) and
//! `authority::resolve_handler` (§6.6 longest-prefix). The host establishes; the
//! logic derives (profile `[authored] fact_flow`).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::authority::{self, AuthFacts};
use crate::cbor_host::{self, Key, Value};
use crate::codec_ffi;
use crate::identity::{self, Identity};
use crate::model::{hex, Entity, Envelope};
use crate::store::Store;

/// §4.10(b) max capability-chain depth (recommended default 64).
pub const MAX_CHAIN_DEPTH: usize = 64;

/// §4.5 negotiation — the content_hash_format families this peer accepts (the §9.1
/// SHA-256 floor + the validated SHA-384 agility name). A hello advertising a
/// non-empty `hash_formats` set disjoint from these is rejected.
const SUPPORTED_HASH_FORMATS: &[&str] = &["ecfv1-sha256", "ecfv1-sha384"];
/// §1.5 / §9.1 — this peer's own signing key_type (the Ed25519 floor). A hello
/// whose `key_types` accept-set excludes it cannot verify our signatures → reject.
const LOCAL_KEY_TYPE: &str = "ed25519";

/// An outbound-reentry hook (§6.11): originate a request over the live inbound
/// connection, return the correlated response.
pub type OutboundFn = dyn Fn(Envelope) -> Option<Envelope> + Send + Sync;

/// Per-connection state (§4.2) — the host's §4 handshake state machine.
#[derive(Default)]
pub struct Conn {
    pub established: bool,
    pub issued_nonce: Option<[u8; 32]>,
    pub hello_peer_id: Option<String>,
    pub outbound: Option<Arc<OutboundFn>>,
    pub out_counter: u32,
}

impl Conn {
    pub fn new() -> Conn {
        Conn::default()
    }
}

/// content-addressed mint timestamp — MILLISECONDS (A-PD-016: second-truncation
/// aliases same-scope same-second mints → the revoke/session-floor probe cascade).
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_nonce() -> [u8; 32] {
    use std::io::Read;
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    let t = now_ms();
    let d = crate::codec_ffi::sha256(&t.to_le_bytes()).unwrap_or([0u8; 32]);
    buf.copy_from_slice(&d);
    buf
}

// ── the peer ─────────────────────────────────────────────────────────────────

pub struct Peer {
    pub identity: Identity,
    pub store: Store,
    pub local_peer: String,
    pub open_grants: bool,
    pub conformance: bool,
}

#[derive(Default)]
pub struct CreateOptions {
    pub seed: [u8; 32],
    pub open_grants: bool,
    pub conformance: bool,
}

struct Outcome {
    status: u64,
    result: Entity,
    included: Vec<Entity>,
}

/// The §6.6 HandlerContext threaded into a handler.
///
/// `caller_cap` and `pattern` are the two values §6.3's `check_path_permission` needs and
/// the dispatch-level check ALREADY COMPUTED. They are CARRIED rather than recomputed,
/// because the handler-level check MUST run against the same authority the dispatch check
/// resolved — recomputing invites the two to drift, and §6.8 is explicit that the
/// authority is selected by who named the path.
///
/// `pattern` is the OWNING handler's pattern (§6.3, 0.8.2.23). For the tree handler the
/// owner and the runner coincide, so the distinction is not observable on the wire here,
/// but the field is named for the OWNER because that is what the parameter means.
struct DispatchCtx<'a> {
    exec: &'a Entity,
    caller_cap: Option<&'a Entity>,
    pattern: &'a str,
}
fn ok(result: Entity) -> Outcome {
    Outcome {
        status: 200,
        result,
        included: vec![],
    }
}
fn ok_inc(result: Entity, included: Vec<Entity>) -> Outcome {
    Outcome {
        status: 200,
        result,
        included,
    }
}
/// Digest byte length for a `content_hash_format` code per the §1.2 seed table,
/// or `None` when this peer cannot VERIFY that code. The total wire length is
/// this plus the varint prefix, which is not a constant of the code (§7.3):
/// codes >= 0x80 occupy more than one byte.
fn hash_digest_len(format_code: u64) -> Option<usize> {
    match format_code {
        0x00 => Some(32),
        0x01 => Some(48),
        _ => None,
    }
}

/// §6.3's `put` admission ladder (normative, 0.8.2.11).
///
/// `put` is a RECEIPT path: the submitter authors the entity, the peer validates
/// what it received (§1.8 item 1) and MUST NOT author a submitted entity's
/// `content_hash` on the submitter's behalf. Two ordered steps:
///
/// 1. STRUCTURE — a map carrying a non-empty text `type`, a PRESENT `data` (any
///    CBOR value; null is a legal payload), and a `content_hash` that is a
///    well-formed `system/hash` whose total byte length matches its format code
///    (§1.2). Any failure -> 400 `invalid_request`. A well-formed hash naming a
///    format code this peer cannot verify is the separate §1.2 ingest-dispatch
///    case -> 400 `unsupported_content_hash_format`.
/// 2. HASH — carried `content_hash` vs `content_hash({type, data})`.
///    Disagreement -> 400 `hash_mismatch`.
///
/// Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step 2's
/// inputs are exactly what step 1 establishes, so a submission that is both
/// malformed and mis-hashed is step 1's and answers `invalid_request`.
///
/// Structural admission is not semantic validation: `data` is never checked
/// against the type named by `type`.
fn admit_put(v: &Value) -> Result<Entity, Outcome> {
    if !matches!(v, Value::Map(_)) {
        return Err(err_out(400, "invalid_request"));
    }
    let typ = match cbor_host::map_get(v, "type") {
        Some(Value::Text(t)) if !t.is_empty() => t.clone(),
        _ => return Err(err_out(400, "invalid_request")),
    };
    // Presence, not truthiness: a CBOR null is a legal `data` payload and map_get
    // returns the null NODE for it, which is exactly the test §6.3 wants.
    let data = match cbor_host::map_get(v, "data") {
        Some(d) => d.clone(),
        None => return Err(err_out(400, "invalid_request")),
    };
    let carried = match cbor_host::map_get(v, "content_hash") {
        Some(Value::Bytes(b)) if !b.is_empty() => b.clone(),
        _ => return Err(err_out(400, "invalid_request")),
    };
    // Leading multicodec LEB128 format-code varint (§7.3).
    let (format_code, consumed) = {
        let (mut acc, mut shift, mut n, mut done) = (0u64, 0u32, 0usize, false);
        for &b in &carried {
            acc |= u64::from(b & 0x7f) << shift;
            n += 1;
            if b & 0x80 == 0 {
                done = true;
                break;
            }
            shift += 7;
            if shift >= 64 {
                break;
            }
        }
        if !done {
            return Err(err_out(400, "invalid_request"));
        }
        (acc, n)
    };
    let digest_len = match hash_digest_len(format_code) {
        Some(n) => n,
        // §1.2 / §4.7 row 5 — well-formed, but this peer cannot interpret it. NOT
        // invalid_request: the shape is fine, the algorithm is what we lack.
        None => return Err(err_out(400, "unsupported_content_hash_format")),
    };
    if carried.len() != consumed + digest_len {
        return Err(err_out(400, "invalid_request"));
    }
    let canonical = match codec_ffi::encode_bare_value(&cbor_host::encode(&data)) {
        Ok(b) => b,
        Err(_) => return Err(err_out(400, "invalid_request")),
    };
    let computed = codec_ffi::content_hash_with_format(typ.as_bytes(), &canonical, format_code);
    match computed {
        Ok(h) if h == carried => {
            // The carried hash IS the entity's address; recomputing it into the
            // store would be the authoring arm §6.3 forbids.
            Ok(Entity {
                typ,
                data,
                hash: carried,
            })
        }
        _ => Err(err_out(400, "hash_mismatch")),
    }
}

fn err_out(status: u64, code: &str) -> Outcome {
    Outcome {
        status,
        result: error_result(code),
        included: vec![],
    }
}

/// §6.2: `"system"` itself or any `"system/..."` prefix is reserved for system
/// handlers; user-installed handlers MUST NOT register there.
fn is_reserved_system_pattern(pattern: &str) -> bool {
    pattern == "system" || pattern.starts_with("system/")
}

fn error_result(code: &str) -> Entity {
    Entity::make(
        "system/protocol/error",
        cbor_host::map(vec![("code", cbor_host::text(code))]),
    )
}
pub fn empty_params() -> Entity {
    Entity::make("primitive/any", Value::Map(vec![]))
}
fn make_response(request_id: &str, status: u64, result: &Entity) -> Entity {
    Entity::make(
        "system/protocol/execute/response",
        Value::Map(vec![
            (Key::Text("request_id".into()), cbor_host::text(request_id)),
            (Key::Text("status".into()), Value::UInt(status)),
            (Key::Text("result".into()), result.to_cbor()),
        ]),
    )
}

// ── grant construction (§4.4 / §5.4 / §6.9a) ───────────────────────────────────

fn scope_val(incl: &[&str]) -> Value {
    cbor_host::map(vec![("include", cbor_host::text_array(incl))])
}
fn grant_val(
    handlers: &[&str],
    resources: &[&str],
    operations: &[&str],
    peers: Option<&[&str]>,
) -> Value {
    let mut pairs = vec![
        ("handlers", scope_val(handlers)),
        ("resources", scope_val(resources)),
        ("operations", scope_val(operations)),
    ];
    if let Some(p) = peers {
        pairs.push(("peers", scope_val(p)));
    }
    cbor_host::map(pairs)
}
fn discovery_floor() -> Vec<Value> {
    vec![
        grant_val(
            &["system/tree"],
            &["system/type/*", "system/handler/*"],
            &["get"],
            None,
        ),
        grant_val(&["system/capability"], &[], &["request"], None),
    ]
}
/// A-PD-017: the open/debug seed needs the DUAL resource form `["*", "/*/*"]` —
/// bare-star is granter-local (§5.5a), never universal.
fn open_grants_scope() -> Vec<Value> {
    vec![grant_val(&["*"], &["*", "/*/*"], &["*"], Some(&["*"]))]
}
fn owner_grants(local_peer: &str) -> Vec<Value> {
    vec![grant_val(&["*"], &["*"], &["*"], Some(&[local_peer]))]
}

/// R14 / §6.8 — A HANDLER'S OWN GRANT, AS A TABLE RATHER THAN A SPECIAL CASE.
///
/// The authority a handler spends when it dispatches ONWARD, distinct from any capability
/// a caller presents. §6.8 (`0.8.2.24`): *"Row 1's ceiling is the executing handler's OWN
/// GRANT, and it is never absent `[MUST]`… treats a missing or invalid one as
/// `permission_denied`, and forbids falling back to the caller's capability. **A handler
/// with no valid grant does not run**."*
///
/// EMPTY is the right default — for every handler that never dispatches onward — and the
/// WRONG default for one that does. `system/validate/dispatch-outbound` therefore gets a
/// NARROW and SPECIFIC grant, and the reason is a MEASUREMENT property rather than a
/// security one (`GUIDE-CONFORMANCE.md` §7a.1's scaffold contract):
///
/// > With a **wide** grant, consulting it and skipping it give the same answer on every
/// > input, so the confused-deputy discriminator cannot fire and a **bypass reads as
/// > conformant.**
///
/// ⚠ THE TWO WRONG GRANTS FAIL IN OPPOSITE DIRECTIONS AND BOTH LOOK FINE. Empty → the
/// gate refuses the legitimate probe and the smoke goes red immediately (loud, easy).
/// Wide → the gate accepts everything, the smoke goes green, and the BYPASS case cannot
/// fire. The second is the one that ships.
///
/// `peers` is ABSENT on purpose: §5.2's default for an absent `peers` scope is
/// `{include: [local_peer_id]}` and it IS STILL CHECKED, so Dimension 4 fails for a
/// foreign target unless a target-minted credential relaxes it — which is exactly the arm
/// under test.
fn own_grants_for(pattern: &str) -> Vec<Value> {
    if pattern == "system/validate/dispatch-outbound" {
        return vec![grant_val(
            &["system/validate/echo"],
            &["system/handler/system/validate/echo"],
            &["echo"],
            None,
        )];
    }
    vec![]
}

struct Minted {
    token: Entity,
    signature: Entity,
}
/// `mint_token_at` at the current instant with no §5.6 ceiling. Used by the paths that
/// mint a self-issued grant from local authority (bootstrap, handler registration, the
/// §4.4 handshake), where no MIN_DEFINED term is in play.
fn mint_token(
    id: &Identity,
    grantee_hash: &[u8],
    parent: Option<&[u8]>,
    grants: Vec<Value>,
) -> Minted {
    mint_token_at(id, now_ms(), grantee_hash, parent, grants, None)
}

/// Mint at a caller-supplied instant, carrying §5.6's MIN_DEFINED ceiling.
///
/// `expires_at = None` means no term was defined and the token genuinely has no expiry
/// (the ONLY "no bound" spelling). A present value is emitted verbatim — including one
/// equal to `created_at`, which §5.6 rule 2 requires for `ttl_ms == 0` and which means
/// "already expired at every observable instant", not "unbounded".
///
/// `created_at` is supplied rather than sampled here so a computed expiry is guaranteed to
/// be relative to the SAME instant that lands in the token; sampling the clock twice skews
/// the two.
fn mint_token_at(
    id: &Identity,
    created_at: u64,
    grantee_hash: &[u8],
    parent: Option<&[u8]>,
    grants: Vec<Value>,
    expires_at: Option<u64>,
) -> Minted {
    let mut pairs = vec![
        (
            Key::Text("granter".into()),
            cbor_host::bytes(&id.identity_hash),
        ),
        (Key::Text("grantee".into()), cbor_host::bytes(grantee_hash)),
        (Key::Text("grants".into()), Value::Array(grants)),
        (Key::Text("created_at".into()), Value::UInt(created_at)),
    ];
    if let Some(ex) = expires_at {
        pairs.push((Key::Text("expires_at".into()), Value::UInt(ex)));
    }
    if let Some(ph) = parent {
        pairs.push((Key::Text("parent".into()), cbor_host::bytes(ph)));
    }
    let token = Entity::make("system/capability/token", Value::Map(pairs));
    let signature = id.sign_entity(&token);
    Minted { token, signature }
}

/// §5.6 rule 1: convert a DURATION term (ttl_ms) to an absolute timestamp relative to
/// `created_at`. Rule 3: a conversion that is not representable is treated as ABSENT
/// (`None`) exactly as a null term is — it MUST NOT wrap and MUST NOT saturate to a
/// representable maximum, since saturation manufactures expires_at == 2^64-1, a finite
/// bound no reader can distinguish from a deliberate one.
///
/// `ttl == 0` is NOT a special case and deliberately so: rule 2 makes 0 a DEFINED value
/// yielding `created_at` (expire immediately). The absent field is the only "no bound"
/// spelling, and falling out of the arithmetic is what keeps the two from collapsing.
fn add_ttl(created_at: u64, ttl: u64) -> Option<u64> {
    created_at.checked_add(ttl)
}

/// §6.2 CAP-6a: every temporal field on a RECEIVED token is either absent (legal) or
/// representable as a `u64`.
///
/// This is the reader-side half of CAP-6 and it is where a peer fails OPEN. `uint_field`
/// answers `None` BOTH when a field is ABSENT and when it is PRESENT but not a `Value::UInt`
/// — a negative integer or a bignum — so a token carrying `expires_at: -1` silently skipped
/// the expiry check and was honored with 200. §6.2 CAP-6a is explicit: such a token "is
/// malformed. A verifier MUST refuse it and MUST NOT treat the unrepresentable field as
/// absent." An absent expires_at stays legal and is NOT rejected here.
///
/// The guard reads `field` (which distinguishes absent from present) rather than
/// `uint_field` (which does not) — that disagreement IS the check. `u64` is the wire's
/// domain, so a `Value::UInt` is representable by construction and needs no range test.
fn temporal_fields_representable(tok: &Entity) -> bool {
    ["expires_at", "not_before", "created_at"]
        .iter()
        .all(|k| match tok.field(k) {
            None => true,
            Some(Value::UInt(_)) => true,
            Some(_) => false,
        })
}

struct BootHandler {
    pattern: &'static str,
    name: &'static str,
    operations: &'static [&'static str],
}
const BOOTSTRAP_HANDLERS: &[BootHandler] = &[
    BootHandler {
        pattern: "system/tree",
        name: "Tree",
        operations: &["get", "put"],
    },
    BootHandler {
        pattern: "system/handler",
        name: "Handlers",
        operations: &["register", "unregister"],
    },
    BootHandler {
        pattern: "system/type",
        name: "Types",
        operations: &[],
    },
    BootHandler {
        pattern: "system/capability",
        name: "Capability",
        operations: &["request", "delegate", "revoke"],
    },
    BootHandler {
        pattern: "system/protocol/connect",
        name: "Connect",
        operations: &["hello", "authenticate"],
    },
];
const CONFORMANCE_HANDLERS: &[BootHandler] = &[
    BootHandler {
        pattern: "system/validate/echo",
        name: "validate-echo",
        operations: &["echo"],
    },
    BootHandler {
        pattern: "system/validate/dispatch-outbound",
        name: "validate-dispatch-outbound",
        operations: &["dispatch"],
    },
];

impl Peer {
    pub fn create(opts: CreateOptions) -> Peer {
        let identity = Identity::of_seed(opts.seed);
        let local_peer = identity.peer_id.clone();
        let peer = Peer {
            identity,
            store: Store::new(),
            local_peer,
            open_grants: opts.open_grants,
            conformance: opts.conformance,
        };
        peer.store.put_entity(&peer.identity.peer_entity);
        peer.store.bind(
            &format!("/{}/system/peer/self", peer.local_peer),
            &peer.identity.peer_entity,
        );
        for bh in BOOTSTRAP_HANDLERS {
            peer.bootstrap_handler(bh);
        }
        // §9.5 Core Type Floor: publish the 53 core type definitions at
        // `system/type/<name>`, rendered natively (crate::types) — the type floor a
        // `--profile core` peer must serve via tree get (durable keystone lesson).
        for def in crate::types::all_core_types() {
            peer.store.bind(
                &format!("/{}/{}", peer.local_peer, def.tree_path()),
                &def.to_entity(),
            );
        }
        if peer.conformance {
            for bh in CONFORMANCE_HANDLERS {
                peer.bootstrap_handler(bh);
            }
        }
        // §6.9a seed bootstrap: owner cap + default policy entry.
        let policy_base = format!("/{}/system/capability/policy/", peer.local_peer);
        let owner = mint_token(
            &peer.identity,
            &peer.identity.identity_hash,
            None,
            owner_grants(&peer.local_peer),
        );
        peer.store.bind(
            &format!("{policy_base}{}", hex(&peer.identity.identity_hash)),
            &owner.token,
        );
        peer.store.bind(
            &format!(
                "/{}/system/signature/{}",
                peer.local_peer,
                hex(&owner.token.hash)
            ),
            &owner.signature,
        );
        let default_grants = if peer.open_grants {
            open_grants_scope()
        } else {
            discovery_floor()
        };
        let default_entry = Entity::make(
            "system/capability/policy-entry",
            Value::Map(vec![
                (Key::Text("peer_pattern".into()), cbor_host::text("default")),
                (Key::Text("grants".into()), Value::Array(default_grants)),
            ]),
        );
        peer.store
            .bind(&format!("{policy_base}default"), &default_entry);
        peer
    }

    fn bootstrap_handler(&self, bh: &BootHandler) {
        let handler_e = Entity::make(
            "system/handler",
            cbor_host::map(vec![(
                "interface",
                cbor_host::text(&format!("system/handler/{}", bh.pattern)),
            )]),
        );
        self.store
            .bind(&format!("/{}/{}", self.local_peer, bh.pattern), &handler_e);
        let ops_map = Value::Map(
            bh.operations
                .iter()
                .map(|op| (Key::Text(op.to_string()), Value::Map(vec![])))
                .collect(),
        );
        let iface_e = Entity::make(
            "system/handler/interface",
            cbor_host::map(vec![
                ("pattern", cbor_host::text(bh.pattern)),
                ("name", cbor_host::text(bh.name)),
                ("operations", ops_map),
            ]),
        );
        self.store.bind(
            &format!("/{}/system/handler/{}", self.local_peer, bh.pattern),
            &iface_e,
        );
        // R14 / §6.8 — THE HANDLER'S OWN GRANT. Before this existed, NO seeded handler had
        // a grant entity at `system/capability/grants/{pattern}` at all, so R5's
        // fail-closed read would have refused every outbound sub-dispatch, including the
        // legitimate §6.11 reentry probe. §6.8: the grant "is never absent [MUST]" and is
        // the ceiling row 1 intersects against — not bookkeeping. `own_grants_for` decides
        // narrow-versus-empty; `handler_register` mints the runtime-installed ones the
        // same way, from `requested_scope`.
        let minted = mint_token(
            &self.identity,
            &self.identity.identity_hash,
            None,
            own_grants_for(bh.pattern),
        );
        self.store
            .bind(&grant_path_for(&self.local_peer, bh.pattern), &minted.token);
        // §3.5's invariant pointer, alongside the grant exactly as `handler_register`
        // writes it — a self-issued token in the store whose signature is nowhere is a
        // shape no other write of this peer produces.
        self.store.bind(
            &format!(
                "/{}/system/signature/{}",
                self.local_peer,
                hex(&minted.token.hash)
            ),
            &minted.signature,
        );
    }

    // ── dispatch (§6.5) ─────────────────────────────────────────────────────────

    /// Materialize an inbound envelope into a response envelope (§3.3). `None` for a
    /// non-EXECUTE root (server ignores it). Never panics on a protocol error — every
    /// failure is a status, the connection stays alive (§4.9 deliver-or-signal).
    pub fn dispatch(&self, conn: &mut Conn, env: &Envelope) -> Option<Envelope> {
        if env.root.typ != "system/protocol/execute" {
            return None;
        }
        let request_id = env.root.text_field("request_id").unwrap_or("").to_string();
        let outcome = self.dispatch_outcome(conn, env);
        let mut response =
            Envelope::new(make_response(&request_id, outcome.status, &outcome.result));
        for e in outcome.included {
            response.included.insert(e.hash.clone(), e);
        }
        Some(response)
    }

    fn dispatch_outcome(&self, conn: &mut Conn, env: &Envelope) -> Outcome {
        let exec = &env.root;
        let uri = exec.text_field("uri").unwrap_or("").to_string();
        if uri == "system/protocol/connect" {
            return self.connect_handler(conn, exec, env);
        }
        self.ingest_signatures(env);

        // §4.7 (0.8.2.6) — THE ADDRESS IS EVALUATED BEFORE AUTHENTICATION. This gate used to
        // sit below the §5.2 verdict, so a pre-establishment EXECUTE naming a FOREIGN namespace
        // took the 401 an unauthenticated request takes. §4.7's own reason: "a 401 directs the
        // caller to authenticate and retry, and for a foreign-namespace address that retry
        // cannot succeed at any authentication state — so the 401 names a remedy that does not
        // exist." §6.5 step 3 calls it "a gate, not an ordering preference".
        {
            let apath = canonicalize(&self.local_peer, &normalize_uri(&uri));
            if extract_peer(&self.local_peer, &apath) != self.local_peer {
                return err_out(400, "invalid_request");
            }
        }

        // §5.2 authn (host crypto → 401) + §4.10(b) chain-depth (→ 400) + the
        // ascent-derived authz verdict (→ 403). The authz DECISION is Datalog's.
        match self.verify_request(env) {
            ReqVerdict::AuthnFail => return err_out(401, "authentication_failed"),
            ReqVerdict::UnresolvableGrantee => return err_out(401, "unresolvable_grantee"),
            ReqVerdict::ChainTooDeep => return err_out(400, "chain_depth_exceeded"),
            ReqVerdict::AuthzDeny => return err_out(403, "capability_denied"),
            ReqVerdict::Allow => {}
        }

        // §6.6 handler resolution as the Datalog longest-prefix selection.
        let path = canonicalize(&self.local_peer, &normalize_uri(&uri));
        // (The address gate that used to sit here has moved ABOVE the verdict — §4.7 0.8.2.6
        // orders it before authentication. Kept as a cheap restatement so the two cannot drift.)
        if extract_peer(&self.local_peer, &path) != self.local_peer {
            return err_out(400, "invalid_request");
        }
        let pattern = match self.resolve_handler(&path) {
            Some(p) => p,
            None => return err_out(404, "handler_not_found"),
        };
        let stripped = self.strip_local(&pattern);
        let caller_cap = exec
            .bytes_field("capability")
            .and_then(|ch| env.included_get(ch).cloned());
        let ctx = DispatchCtx {
            exec,
            caller_cap: caller_cap.as_ref(),
            pattern: &pattern,
        };
        match stripped.as_str() {
            "system/tree" => self.tree_handler(&ctx),
            "system/capability" => self.capability_handler(exec, caller_cap.as_ref()),
            "system/handler" => self.handlers_handler(exec),
            "system/type" => err_out(501, "unsupported_operation"),
            _ => {
                if self.conformance && stripped.starts_with("system/validate/") {
                    // `env` rides in because §7a.2a's credential bundle merges the parent
                    // envelope's `included` with the in-band triple (R6); `ctx.pattern` is
                    // the §6.6-resolved OWNING pattern and is CARRIED rather than
                    // recomputed, because §6.8's ceiling is *that* handler's grant.
                    return self.conformance_handler(conn, env, &ctx, &stripped);
                }
                err_out(501, "no_handler_body")
            }
        }
    }

    /// §6.5 signature ingestion — persist cap/identity/handshake signatures + signer
    /// peers so the chain-walk resolves them. SCOPING (A-IO-022 / A-RX-014, memory-
    /// primary): the transient per-request EXECUTE signature (target == the root
    /// EXECUTE hash) is consumed inline by `verify_request` and never looked up
    /// post-dispatch — binding one unique entity per request grows the store
    /// unboundedly. Ingest reused sigs (cap/identity/handshake), skip the request sig.
    fn ingest_signatures(&self, env: &Envelope) {
        let exec_hash = env.root.hash.as_slice();
        for e in env.included.values() {
            if e.typ != "system/signature" {
                continue;
            }
            // skip the transient request signature (target == this EXECUTE).
            if e.bytes_field("target") == Some(exec_hash) {
                continue;
            }
            self.store.put_entity(e);
            let signer_h = match e.bytes_field("signer") {
                Some(s) => s.to_vec(),
                None => continue,
            };
            if let Some(sp) = env.included_get(&signer_h) {
                self.store.put_entity(sp);
                if let (Some(t), Some(pk)) = (e.bytes_field("target"), sp.bytes_field("public_key"))
                {
                    let pid = identity::peer_id_of_pubkey(pk);
                    self.store
                        .bind(&format!("/{pid}/system/signature/{}", hex(t)), e);
                }
            }
        }
    }

    fn strip_local(&self, pattern: &str) -> String {
        pattern
            .strip_prefix(&format!("/{}/", self.local_peer))
            .map(|s| s.to_string())
            .unwrap_or_else(|| pattern.to_string())
    }

    /// §6.6 — gather bound `system/handler` patterns that are prefixes of `path`,
    /// then let Datalog pick the longest (the tree-walk as a rule, not a host loop).
    fn resolve_handler(&self, path: &str) -> Option<String> {
        // Enumerate handler-bearing ancestor prefixes; the host provides MEMBERSHIP,
        // the Datalog `Resolver` provides the longest-prefix SELECTION.
        let mut patterns = Vec::new();
        let mut end = path.len();
        loop {
            let prefix = &path[..end];
            if let Some(e) = self.store.get_at(prefix) {
                if e.typ == "system/handler" {
                    patterns.push(prefix.to_string());
                }
            }
            match path[..end].rfind('/') {
                Some(i) => end = i,
                None => break,
            }
        }
        authority::resolve_handler(&patterns, path)
    }

    // ── §5.2 verify_request — host authn + ascent-derived authz ─────────────────

    fn verify_request(&self, env: &Envelope) -> ReqVerdict {
        let exec = &env.root;
        // 1. authn (host crypto): a signature over the EXECUTE by its author.
        let sgn = match find_signature(env, &exec.hash) {
            Some(s) => s,
            None => return ReqVerdict::AuthnFail,
        };
        let author_h = match exec.bytes_field("author") {
            Some(a) => a.to_vec(),
            None => return ReqVerdict::AuthnFail,
        };
        if sgn.bytes_field("signer") != Some(author_h.as_slice()) {
            return ReqVerdict::AuthnFail;
        }
        let author = match env.included_get(&author_h) {
            Some(a) => a.clone(),
            None => return ReqVerdict::AuthnFail,
        };
        if !identity::verify_signature(&sgn, &author) {
            return ReqVerdict::AuthnFail;
        }
        // 2. capability present.
        let cap_h = match exec.bytes_field("capability") {
            Some(c) => c.to_vec(),
            None => return ReqVerdict::AuthzDeny,
        };
        let leaf = match env.included_get(&cap_h) {
            Some(c) => c.clone(),
            None => return ReqVerdict::AuthzDeny,
        };
        // 3. §4.10(b) structural chain-depth pre-check BEFORE the authz walk.
        if self.chain_exceeds_depth(env, &leaf) {
            return ReqVerdict::ChainTooDeep;
        }
        // 4. build FACTS (host: crypto/glob/clock/structure) → authorize (ascent).
        match self.build_auth_facts(env, exec, &leaf, &author_h) {
            FactResult::Unresolvable => ReqVerdict::UnresolvableGrantee,
            FactResult::Facts(facts) => {
                if authority::authorize(*facts) {
                    ReqVerdict::Allow
                } else {
                    ReqVerdict::AuthzDeny
                }
            }
        }
    }

    /// §4.10(b) structural pre-check: walk parent pointers counting depth WITHOUT
    /// verifying signatures. An over-deep chain → `400 chain_depth_exceeded`
    /// (structural excess, NOT 403). An unreachable parent is NOT a depth problem.
    fn chain_exceeds_depth(&self, env: &Envelope, leaf: &Entity) -> bool {
        let mut current = leaf.clone();
        let mut depth = 0usize;
        loop {
            if depth > MAX_CHAIN_DEPTH {
                return true;
            }
            let ph = match current.bytes_field("parent") {
                Some(p) => p.to_vec(),
                None => return false,
            };
            match self.resolve(env, &ph) {
                Some(p) => current = p,
                None => return false,
            }
            depth += 1;
        }
    }

    fn resolve(&self, env: &Envelope, h: &[u8]) -> Option<Entity> {
        env.included_get(h)
            .cloned()
            .or_else(|| self.store.get_by_hash(h))
    }

    /// Establish the per-request EDB from the presented chain (the SEAM half). The
    /// host does ALL the crypto (via C-ABI), glob (string), clock, and structural
    /// checks here; the returned [`AuthFacts`] is pure readable facts the engine
    /// combines. Returns `Unresolvable` for the §5.5 grantee carve-out (→ 401).
    fn build_auth_facts(
        &self,
        env: &Envelope,
        exec: &Entity,
        leaf: &Entity,
        author_h: &[u8],
    ) -> FactResult {
        let mut f = AuthFacts::default();
        let leaf_id = hex(&leaf.hash);
        f.request_cap.push(leaf_id.clone());

        // grantee binding (§5.2): leaf.grantee == author.
        if leaf.bytes_field("grantee") == Some(author_h) {
            f.grantee_is_author.push(leaf_id.clone());
        }
        // revocation (§5.1): leaf + root.
        if !self.is_revoked(env, leaf) {
            f.not_revoked.push(leaf_id.clone());
        }
        // §5.5a scope facts on the LEAF cap (the host decides the glob per dimension).
        self.push_scope_facts(exec, leaf, &leaf_id, &mut f);

        // R7 — the chain walk, in the LOCAL frame. This is the DELEGATING call: the
        // inbound path's root-trust rule is §5.5's original one ("the single-sig root's
        // granter must be the local peer") and passing `local_peer` here is what keeps it
        // that, with no edit at this site.
        if !self.push_chain_facts(env, leaf, &self.local_peer, now_ms(), &mut f) {
            return FactResult::Unresolvable;
        }
        FactResult::Facts(Box::new(f))
    }

    /// R7 — §5.5's chain walk with the EXPECTED ROOT GRANTER AS A PARAMETER, asserting
    /// `verified_root` / `verified_link` / `multisig_root` / `multisig_signer` /
    /// `threshold` into the EDB. Returns `false` for the §5.5 grantee carve-out
    /// (→ 401 `unresolvable_grantee`).
    ///
    /// **PARAMETERIZED, NOT FORKED.** §1.4 `[MUST]` (`0.8.2.18`): *"The presented
    /// capability is evaluated end to end in the granter's — the target's — frame
    /// `[MUST]`… §5.5's root-trust rule, `the single-sig root's granter must be the local
    /// peer`, rejects every target-minted root outright."* Everything else — per-link
    /// signatures, grantee resolution, temporal validity, attenuation, caveats — is
    /// unchanged and is unchanged *because there is only one copy of it*. A second copy
    /// of a chain walk is a second copy that drifts.
    ///
    /// TWO CALLERS, AND THE SECOND ONE IS WHY THE PARAMETER IS REAL:
    /// [`Peer::build_auth_facts`] binds `root_peer = local_peer` (the inbound §5.2 path,
    /// unchanged behaviour) and [`Peer::verify_chain_rooted_at`] binds it to the TARGET
    /// (§1.4's presented-credential arm). A guard on a parameter with one caller is a
    /// guard nothing can plant away.
    ///
    /// §1.4 also names the tell for getting R7 wrong: *"An implementation that passes its
    /// own peer id on this path has an arm that **looks implemented and denies
    /// everything**: it satisfies the refusal case and fails the acceptance case, which is
    /// why a check set MUST discriminate both (§9.1)."* Hence `spec0831` drives the
    /// ACCEPTANCE case — a genuinely target-minted single-sig root DOES relax — alongside
    /// every refusal.
    fn push_chain_facts(
        &self,
        env: &Envelope,
        leaf: &Entity,
        root_peer: &str,
        now: u64,
        f: &mut AuthFacts,
    ) -> bool {
        let mut current = leaf.clone();
        loop {
            let cur_id = hex(&current.hash);
            // grantee resolvability (§5.5) → 401 carve-out.
            match current.bytes_field("grantee") {
                Some(g) => {
                    if self.resolve(env, g).is_none() {
                        return false;
                    }
                }
                None => return false,
            }
            match granter_of(&current) {
                Granter::Multi { signers, threshold } => {
                    // ⛔ R8 — A MULTI-SIGNATURE (K-of-N) ROOT NEVER RELAXES DIMENSION 4
                    // (§1.4 [MUST], 0.8.2.19): "*Minted by the target* means the target
                    // SOLELY minted it — a single-signature chain root whose `granter`
                    // resolves to the target. A K-of-N root is a GROUP's authority: its
                    // co-signers authorized it too, so it is not the target's sole
                    // decision, and treating a constituent as the granter would let any
                    // one signer's target confer the group's grant."
                    //
                    // `root_peer == self.local_peer` IS that rule, and it is a COMPOSITION
                    // bug rather than a coding error: §5.5's multi-signature branch accepts
                    // a root when "the frame peer is among the signers AND has signed" —
                    // correct for its ORIGINAL purpose, a peer verifying its OWN group root
                    // in the LOCAL frame (that is `multisig_root_ok`'s `local_in` test). R7
                    // repurposes the frame parameter, and "changing what a shared parameter
                    // MEANS re-scopes every check that reads it, and those readers are
                    // listed nowhere." Without this guard a K-of-2 credential merely
                    // INCLUDING the target passes the root check and relaxes Dimension 4 —
                    // a live over-acceptance in every implementation.
                    //
                    // ⚠ IT IS VERIFIED BY PLANTING IT AWAY, not by the three cases passing:
                    // `multisig_root_ok` already requires the LOCAL peer in the quorum, so a
                    // fixture whose quorum does not include us is refused by §5.5's M6
                    // anyway and proves nothing. `spec0831`'s fixture has BOTH the local and
                    // the target peer as signers, and deleting this conjunct must turn
                    // `pd2_quorum_root_is_refused_in_the_target_frame` RED.
                    if root_peer == self.local_peer
                        && self.multisig_root_ok(env, &current, &signers, threshold, now)
                    {
                        f.multisig_root.push(cur_id.clone());
                        f.threshold.push((cur_id.clone(), threshold));
                        for s in &signers {
                            if self.signer_signed(env, &current, s) {
                                f.multisig_signer.push((cur_id.clone(), hex(s)));
                            }
                        }
                    }
                    break; // multi-sig is root-only.
                }
                Granter::Single(gh) => {
                    let granter = match self.resolve(env, &gh) {
                        Some(g) => g,
                        None => break, // unreachable granter → not a root, no fact → deny
                    };
                    let sig_ok = find_signature(env, &current.hash)
                        .map(|s| {
                            s.bytes_field("signer") == Some(gh.as_slice())
                                && identity::verify_signature(&s, &granter)
                        })
                        .unwrap_or(false);
                    let temporal_ok = temporal_valid(&current, now);
                    match current.bytes_field("parent").map(|b| b.to_vec()) {
                        None => {
                            // R7 — ROOT: the granter must resolve to `root_peer`. On the
                            // inbound §5.2 path that IS the local peer (the delegating
                            // caller binds it so); on §1.4's presented arm it is the TARGET,
                            // because "the presented capability is evaluated end to end in
                            // the granter's — the target's — frame [MUST]".
                            //
                            // `granter` is read at the chain ROOT and `grantee` at the LEAF
                            // (§1.4, 0.8.2.18): "Reading `granter` at the leaf accepts only
                            // the unattenuated grant and refuses every narrowing of it,
                            // inverting every other attenuation rule here." This arm is the
                            // root arm — the parent-bearing arm below never reads it.
                            let root_granter_ok = granter
                                .bytes_field("public_key")
                                .map(|pk| identity::peer_id_of_pubkey(pk) == root_peer)
                                .unwrap_or(false);
                            if sig_ok && temporal_ok && root_granter_ok {
                                f.verified_root.push(cur_id.clone());
                            }
                            break;
                        }
                        Some(ph) => {
                            let parent = match self.resolve(env, &ph) {
                                Some(p) => p,
                                None => break,
                            };
                            // §5.6 attenuation + §5.7 caveats (host structural check).
                            // §5.5a surface 2: each side canonicalizes against THAT
                            // LINK'S OWN granter, not the verifier's.
                            let child_frame = self.granter_frame(&current);
                            let parent_frame = self.granter_frame(&parent);
                            let atten = is_attenuated(
                                &self.local_peer,
                                &child_frame,
                                &parent_frame,
                                &current,
                                &parent,
                            ) && check_caveats(&parent, &current);
                            let link_grantee_ok =
                                parent.bytes_field("grantee") == current.bytes_field("granter");
                            if sig_ok && temporal_ok && atten && link_grantee_ok {
                                f.verified_link.push((cur_id.clone(), hex(&ph)));
                            }
                            current = parent;
                        }
                    }
                }
            }
        }
        true
    }

    fn push_scope_facts(&self, exec: &Entity, leaf: &Entity, leaf_id: &str, f: &mut AuthFacts) {
        let operation = exec.text_field("operation").unwrap_or("");
        let uri = exec.text_field("uri").unwrap_or("");
        let target_peer = extract_peer(&self.local_peer, uri);
        let resource = exec.field("resource");
        let granter_peer = self.granter_frame(leaf);
        let grants = match leaf.field("grants") {
            Some(Value::Array(arr)) => arr.clone(),
            _ => vec![],
        };
        for (i, g) in grants.iter().enumerate() {
            let gi = i as u32;
            f.scope_grant.push((leaf_id.to_string(), gi));
            let sc = |key: &str| scope_of(cbor_host::map_get(g, key));
            if matches_scope(
                &self.local_peer,
                operation,
                &sc("operations"),
                ScopeKind::Id,
            ) {
                f.g_op.push((leaf_id.to_string(), gi));
            }
            // handler pattern: for the wire request the "handler" dimension is the
            // canonicalized uri's handler (§5.4). Use the target path — R3's helper, the
            // one place that knows §1.4's three spellings.
            let handler_pattern = peer_relative_of(uri);
            if matches_scope(
                &self.local_peer,
                &handler_pattern,
                &sc("handlers"),
                ScopeKind::Path,
            ) {
                f.g_handler.push((leaf_id.to_string(), gi));
            }
            let peers = match cbor_host::map_get(g, "peers") {
                Some(pv) => scope_of(Some(pv)),
                None => Scope {
                    incl: vec![self.local_peer.clone()],
                    excl: vec![],
                },
            };
            if matches_scope(&self.local_peer, target_peer, &peers, ScopeKind::Id) {
                f.g_peer.push((leaf_id.to_string(), gi));
            }
            let r_ok = match resource {
                Some(r) => {
                    check_resource_scope(&self.local_peer, &granter_peer, r, &sc("resources"))
                }
                None => true,
            };
            if r_ok {
                f.g_resource.push((leaf_id.to_string(), gi));
            }
        }
    }

    fn granter_frame(&self, cap: &Entity) -> String {
        match cap.field("granter") {
            Some(Value::Bytes(gh)) => self
                .store
                .get_by_hash(gh)
                .and_then(|g| g.bytes_field("public_key").map(identity::peer_id_of_pubkey))
                .unwrap_or_else(|| self.local_peer.clone()),
            _ => self.local_peer.clone(),
        }
    }

    fn multisig_root_ok(
        &self,
        env: &Envelope,
        cap: &Entity,
        signers: &[Vec<u8>],
        threshold: u64,
        now: u64,
    ) -> bool {
        let n = signers.len();
        if cap.bytes_field("parent").is_some() || n < 2 || threshold < 2 || threshold > n as u64 {
            return false;
        }
        if has_dupes(signers) {
            return false;
        }
        let local_in = signers.iter().any(|s| {
            self.resolve(env, s)
                .and_then(|p| p.bytes_field("public_key").map(identity::peer_id_of_pubkey))
                .as_deref()
                == Some(&self.local_peer)
        });
        local_in && temporal_valid(cap, now)
    }

    fn signer_signed(&self, env: &Envelope, cap: &Entity, signer: &[u8]) -> bool {
        let signer_peer = match self.resolve(env, signer) {
            Some(p) => p,
            None => return false,
        };
        env.included.values().any(|s| {
            s.typ == "system/signature"
                && s.bytes_field("target") == Some(cap.hash.as_slice())
                && s.bytes_field("signer") == Some(signer)
                && identity::verify_signature(s, &signer_peer)
        })
    }

    fn is_revoked(&self, env: &Envelope, cap: &Entity) -> bool {
        // root hash (walk parents) + leaf hash.
        let mut current = cap.clone();
        let mut depth = 0;
        let root_hash = loop {
            match current.bytes_field("parent").map(|b| b.to_vec()) {
                Some(ph) if depth <= MAX_CHAIN_DEPTH => match self.resolve(env, &ph) {
                    Some(p) => {
                        current = p;
                        depth += 1;
                    }
                    None => break current.hash.clone(),
                },
                _ => break current.hash.clone(),
            }
        };
        let check = |h: &[u8]| {
            self.store
                .get_at(&format!(
                    "/{}/system/capability/revocations/{}",
                    self.local_peer,
                    hex(h)
                ))
                .is_some()
        };
        check(&cap.hash) || check(&root_hash)
    }

    // ── §1.4 PD-2: the outbound sub-dispatch seam's authority ───────────────────
    //
    // Everything to the end of this block exists to satisfy ONE rule: §1.4's enforcement
    // point, which MUSTs `check_permission` on the EXECUTING HANDLER'S OWN GRANT, all four
    // dimensions, before a locally-originated sub-dispatch leaves the peer — with a
    // target-minted credential relaxing Dimension 4 and nothing else. The DECISION is the
    // Ascent `OutboundGate` program; this host code establishes the facts (crypto via the
    // C-ABI, the string-glob per dimension, the clock, the store reads) exactly as it does
    // for §5.2.

    /// R7 — does this credential's chain verify **rooted at `root_peer`**? The frame rides
    /// into the EDB through [`Peer::push_chain_facts`] and the RULES are the same ones
    /// §5.2 uses, so this is a second binding of one verifier rather than a second
    /// verifier.
    ///
    /// The §5.5 grantee carve-out answers `false` here rather than a 401: on this path a
    /// credential that fails any clause **relaxes nothing** and is not an error (§1.4: *"A
    /// credential failing any of these is not presented authority, and the sub-dispatch is
    /// decided on the handler's grant alone, unrelaxed."*). Turning it into a fault would
    /// make a forged credential MORE powerful than no credential at all.
    fn verify_chain_rooted_at(&self, env: &Envelope, cred: &Entity, root_peer: &str) -> bool {
        let mut f = AuthFacts {
            request_cap: vec![hex(&cred.hash)],
            ..Default::default()
        };
        if !self.push_chain_facts(env, cred, root_peer, now_ms(), &mut f) {
            return false;
        }
        authority::verify_chain(f)
    }

    /// R9 — what Dimension-4 relaxation a TARGET-MINTED credential earns.
    ///
    /// **EVERY CLAUSE IS REQUIRED AND FAILING ANY ONE RELAXES *NOTHING*** — it is not an
    /// error and does not refuse the dispatch. §1.4: *"The presented credential MUST be
    /// verified as follows, or it is forgeable… The capability **chain's ROOT** `granter`
    /// resolves to the **target peer's** identity (§3.6); the **leaf's** `grantee` resolves
    /// to the **local peer's** identity; it is **valid** — not expired, not revoked,
    /// chain-verified (§5.5…)… **A credential failing any of these is not presented
    /// authority**, and the sub-dispatch is decided on the handler's grant alone,
    /// unrelaxed."*
    ///
    /// ⛔ RETURNS A **PAIR**, NEVER A LONE SCOPE. A single nullable scope collapses
    /// *"relaxes to the target"* — the legitimate result for the ordinary reentry
    /// credential, which carries no `peers` field at all — into *"relaxes nothing"*. That
    /// is the absent-vs-present conflation in the direction that **refuses a valid
    /// reentry**, which is the failure §1.4 spends a paragraph on.
    ///
    /// The absent-`peers` default is the GRANTER (the target), and §1.4 (`0.8.2.18`) says
    /// why it cannot be the dispatcher's: evaluated in the dispatcher's frame, *"§5.2's
    /// Dimension 4 default for an absent `peers` field resolves to `{include: [the
    /// dispatcher]}` and is tested against a target that is not the dispatcher — **so the
    /// arm refuses every credential it exists to accept**, a target-minted grant ordinarily
    /// carrying no `peers` field at all."*
    ///
    /// ⚠ §1.4 carries one further `[MUST]` on this ladder — that a relaxing credential
    /// *"must additionally authorize the request on its own four dimensions"* — which **no
    /// peer in the cohort implements** and which is therefore deliberately absent here.
    /// Adding it unilaterally would refuse an input the other 25 peers accept, partitioning
    /// the cohort. Registered upstream as `F86`.
    fn target_minted_peers_relaxation(
        &self,
        env: &Envelope,
        target_peer: &str,
        cred: &Entity,
    ) -> (bool, Scope) {
        let nothing = (false, Scope::default());
        // Clause 1 — nothing to relax when the target IS us. ⚠ AND IT IS OBSERVABLE ONLY
        // WITH A **SELF-MINTED** CREDENTIAL: with a foreign-minted fixture the root frame
        // would be local too, so §5.5's ordinary root-trust rule already refuses the chain
        // and clause 2 fires first. Treating a self-targeted credential as a relaxation
        // makes the exemption reachable with no foreign mint at all.
        if target_peer.is_empty() || target_peer == self.local_peer {
            return nothing;
        }
        // Clause 2 — the chain verifies, rooted at the TARGET (R7), and its root is not a
        // multi-signature quorum (R8, inside the walk).
        if !self.verify_chain_rooted_at(env, cred, target_peer) {
            return nothing;
        }
        // Clause 3 — not revoked (§5.1, at /{local}/system/capability/revocations/{hex}).
        if self.is_revoked(env, cred) {
            return nothing;
        }
        // Clause 4 — the LEAF `grantee` resolves to an identity whose peer-id is the LOCAL
        // peer. §1.4's Presented arm is "a capability minted BY THE TARGET PEER, naming
        // THIS PEER as `grantee`": a credential granted to someone else relaxes nothing.
        let grantee_is_local = cred
            .bytes_field("grantee")
            .and_then(|g| self.resolve(env, g))
            .and_then(|ge| {
                ge.bytes_field("public_key")
                    .map(identity::peer_id_of_pubkey)
            })
            .map(|pid| pid == self.local_peer)
            .unwrap_or(false);
        if !grantee_is_local {
            return nothing;
        }
        // Clause 5 — it carries at least one grant entry (else there is no scope to relax
        // TO, and `{}` would read as "relax to everything").
        let grants = grants_of(cred);
        let Some(g0) = grants.first() else {
            return nothing;
        };
        let scope = match cbor_host::map_get(g0, "peers") {
            Some(pv) => scope_of(Some(pv)),
            // Absent => the granter => the target: the ordinary reentry shape, "you may
            // dispatch back to me."
            None => Scope {
                incl: vec![target_peer.to_string()],
                excl: vec![],
            },
        };
        (true, scope)
    }

    /// R10 — §1.4's four-dimension gate, run BEFORE the sub-dispatch leaves the peer.
    ///
    /// This function establishes the per-dimension FACTS and `authority::OutboundGate`
    /// derives the verdict; read that program's header for the intersection property. The
    /// frame is the LOCAL peer on every dimension: the handler's own grant is SELF-ISSUED
    /// (granter == this peer), so §5.5a's granter frame and the verifier frame coincide.
    ///
    /// `relaxation` is `None` on the ambient arm AND whenever R9's ladder failed — the
    /// caller computes it FIRST and this function feeds it to the ONE relation that can
    /// discharge Dimension 4, so *"the target answers where; the handler's grant answers
    /// what."*
    fn check_outbound_sub_dispatch(
        &self,
        target_peer: &str,
        handler_pattern: &str,
        operation: &str,
        handler_grant: &Entity,
        resource: &Value,
        relaxation: Option<&Scope>,
    ) -> bool {
        let local = &self.local_peer;
        let mut f = authority::GateFacts::default();
        let entries = grants_of(handler_grant);
        for (i, g) in entries.iter().enumerate() {
            let gi = i as u32;
            f.own_grant_entry.push(gi);
            let sc = |key: &str| scope_of(cbor_host::map_get(g, key));
            // Dimension 1 — `handlers`, PATH-kind, against the PEER-RELATIVE target
            // pattern (R3). §1.4 pins this as the substitute for the §6.6 tree walk,
            // which has no defined input for a remote handler table.
            if matches_scope(local, handler_pattern, &sc("handlers"), ScopeKind::Path) {
                f.d_handlers.push(gi);
            }
            // Dimension 2 — `operations`, ID-kind (never the path matcher: F50 / 0.8.2.16).
            if matches_scope(local, operation, &sc("operations"), ScopeKind::Id) {
                f.d_operations.push(gi);
            }
            // Dimension 3 — `resources` over the concrete target
            // `system/handler/{relTarget}`, BOTH frames local (§5.2's concrete-target arm).
            if check_resource_scope(local, local, resource, &sc("resources")) {
                f.d_resources.push(gi);
            }
            // Dimension 4 — `peers`, ID-kind, against `target_peer`. An ABSENT scope
            // defaults to {include: [local_peer_id]} and IS STILL CHECKED (§1.4: doing
            // otherwise "authorizes a foreign namespace under a grant nobody scoped for
            // one"), which is what makes the exemption below the only way a foreign target
            // is ever reached.
            let peers = match cbor_host::map_get(g, "peers") {
                Some(pv) => scope_of(Some(pv)),
                None => Scope {
                    incl: vec![local.clone()],
                    excl: vec![],
                },
            };
            if matches_scope(local, target_peer, &peers, ScopeKind::Id) {
                f.d_peers.push(gi);
            }
        }
        // THE EXEMPTION, asserted as the one credential-derived fact. It reaches Dimension
        // 4 and nothing else, because that is the only rule body it appears in.
        if let Some(s) = relaxation {
            if matches_scope(local, target_peer, s, ScopeKind::Id) {
                f.relaxation_covers_target.push("relaxation".to_string());
            }
        }
        authority::check_outbound_sub_dispatch(f)
    }

    // ── connect handler (§4.1, §4.6) — the host state machine ───────────────────

    fn connect_handler(&self, conn: &mut Conn, exec: &Entity, env: &Envelope) -> Outcome {
        match exec.text_field("operation").unwrap_or("") {
            "hello" => {
                if conn.established {
                    return err_out(409, "connection_already_established");
                }
                // §4.7 out-of-order row + the 0.8.2.8 half-open note: a second hello on
                // a HALF-OPEN connection (hello done, authenticate not yet) is an
                // operation we implement arriving in a state that forbids it — the same
                // class as connection_already_established above, taking the same 409. A
                // half-open connection is NOT established, so the guard above cannot
                // reach it; §4.7 names this gap explicitly because two adjacent rules
                // each look like they cover it and neither does.
                if conn.issued_nonce.is_some() {
                    return err_out(409, "connection_sequence_error");
                }
                let params = exec.entity_field("params");
                let mut hello_pid: Option<String> = None;
                if let Some(params) = &params {
                    hello_pid = params.text_field("peer_id").map(str::to_string);
                    // §4.5 negotiation: a non-empty advertisement with no overlap is a
                    // hard reject. hash_formats must overlap our supported set; the
                    // key_types accept-set must include our own signing key_type.
                    let fmts = text_list(params.field("hash_formats"));
                    if !fmts.is_empty()
                        && !fmts
                            .iter()
                            .any(|f| SUPPORTED_HASH_FORMATS.contains(&f.as_str()))
                    {
                        return err_out(400, "incompatible_hash_format");
                    }
                    let kts = text_list(params.field("key_types"));
                    if !kts.is_empty() && !kts.iter().any(|k| k == LOCAL_KEY_TYPE) {
                        return err_out(400, "unsupported_key_type");
                    }
                    // §4.5 mutual verifiability, the direction that is NOT the array.
                    // `key_types` is an ACCEPT-SET; the initiator's OWN key_type is not
                    // in it — it rides in its `peer_id` — so a hello may advertise a
                    // perfectly good accept-set and still name an identity we cannot
                    // verify. Checking only the array leaves that MUST unenforced at
                    // hello, which is where §4.5 wants it; authenticate catches it one
                    // leg later, which is conformant but non-canonical.
                    //
                    // An UNPARSEABLE peer_id is deliberately left alone: that is a
                    // malformed field, not a key_type we lack, and authenticate already
                    // refuses it.
                    if let Some(pid) = &hello_pid {
                        if let Ok((kt, _ht, _d)) = crate::codec_ffi::peerid_parse(pid) {
                            if kt != 1 {
                                return err_out(400, "unsupported_key_type");
                            }
                        }
                    }
                }
                // §4.5 `protocols` — the one negotiated field Required with NO default,
                // so there is no floor to fall back to, and its two failure modes carry
                // different codes on purpose (§4.5 table row / §4.7 row 1):
                //
                //   absent or empty     -> 400 invalid_request       (a malformed hello)
                //   non-empty, disjoint -> 400 incompatible_protocol (we compared)
                //
                // "a caller that named no version cannot be told the comparison failed"
                // — the remedies differ (send the field vs change the version) and §4.7
                // exists so the code selects the remedy. The vocabulary is §8.4's
                // protocol version identifiers, today the single entity-core/1.0.
                //
                // ORDERED LAST AMONG THE NEGOTIATED FIELDS, DELIBERATELY. §4.5 states no
                // precedence between the three, so a hello disjoint in more than one
                // dimension may be refused on any of them — but the choice is
                // OBSERVABLE, and the reference peer refuses key_types first. Checking
                // protocols first is equally spec-legal and makes AGILITY-UNKNOWN-1
                // answer incompatible_protocol, because that probe's own hello carries
                // protocols ["entity-core/v7"] — a spec-line name, not a §8.4
                // identifier (F56).
                let protos = params
                    .as_ref()
                    .map(|p| text_list(p.field("protocols")))
                    .unwrap_or_default();
                if protos.is_empty() {
                    return err_out(400, "invalid_request");
                }
                if !protos.iter().any(|p| p == "entity-core/1.0") {
                    return err_out(400, "incompatible_protocol");
                }
                conn.hello_peer_id = hello_pid;
                let nonce = random_nonce();
                conn.issued_nonce = Some(nonce);
                ok(Entity::make(
                    "system/protocol/connect/hello",
                    cbor_host::map(vec![
                        ("peer_id", cbor_host::text(&self.local_peer)),
                        ("nonce", cbor_host::bytes(&nonce)),
                        ("protocols", cbor_host::text_array(&["entity-core/1.0"])),
                        ("timestamp", Value::UInt(now_ms())),
                        ("hash_formats", cbor_host::text_array(&["ecfv1-sha256"])),
                        ("key_types", cbor_host::text_array(&["ed25519"])),
                    ]),
                ))
            }
            "authenticate" => {
                if conn.established {
                    // RT-6 (§4.6, 0.8.1): a replayed authenticate re-presents the
                    // consumed single-use nonce — pinned to 401 invalid_nonce, not a
                    // 409 state-conflict which under-signals the replay.
                    return err_out(401, "invalid_nonce");
                }
                let issued = match conn.issued_nonce {
                    Some(n) => n,
                    None => return err_out(401, "invalid_nonce"),
                };
                let auth = match exec.entity_field("params") {
                    Some(a) => a,
                    None => return err_out(401, "authentication_failed"),
                };
                if auth.bytes_field("nonce") != Some(issued.as_slice()) {
                    return err_out(401, "invalid_nonce");
                }
                // §4.7 / v7.66 §4.4 surface 6: reject an unsupported key_type at the
                // handshake boundary. The claimed peer_id encodes its key_type family
                // (§1.5); anything but the Ed25519 floor (0x01) is unnegotiable → 400
                // (NOT an identity_mismatch), before the peer_id-binding check.
                if let Some(claimed) = auth.text_field("peer_id") {
                    if let Ok((kt, _ht, _d)) = crate::codec_ffi::peerid_parse(claimed) {
                        if kt != 1 {
                            return err_out(400, "unsupported_key_type");
                        }
                    }
                }
                let public_key = match auth.bytes_field("public_key") {
                    Some(pk) if pk.len() == 32 => pk.to_vec(),
                    _ => return err_out(400, "unsupported_key_type"),
                };
                // proof of possession: the auth signature over auth.hash.
                let sig_ok = find_signature(env, &auth.hash)
                    .map(|s| {
                        identity::verify_signature(
                            &s,
                            &identity::peer_entity_of_pubkey(&public_key),
                        )
                    })
                    .unwrap_or(false);
                if !sig_ok {
                    return err_out(401, "authentication_failed");
                }
                let derived = identity::peer_id_of_pubkey(&public_key);
                if auth.text_field("peer_id") != Some(&derived) {
                    return err_out(401, "identity_mismatch");
                }
                if let Some(hp) = &conn.hello_peer_id {
                    if hp != &derived {
                        return err_out(401, "identity_mismatch");
                    }
                }
                // mint the seed capability (§4.4 / §6.9a).
                let remote_peer = identity::peer_entity_of_pubkey(&public_key);
                let grants = self.derive_seed_grants(&remote_peer);
                let minted = mint_token(&self.identity, &remote_peer.hash, None, grants);
                conn.established = true;
                let grant_result = Entity::make(
                    "system/capability/grant",
                    cbor_host::map(vec![("token", cbor_host::bytes(&minted.token.hash))]),
                );
                ok_inc(
                    grant_result,
                    vec![
                        minted.token,
                        self.identity.peer_entity.clone(),
                        minted.signature,
                    ],
                )
            }
            op => {
                let _ = op;
                // §4.7 row 10 (0.8.2.4): on the CONNECT handler an unknown operation is
                // 400 invalid_request, not the 501 every other handler answers. The
                // table separates a STATE conflict from an UNKNOWN operation because
                // they select different remedies — "an unknown connect operation is not
                // out of order at all; it exists in no state", so
                // connection_sequence_error would point the caller at its ORDERING when
                // the defect is its OPERATION NAME. Row 10 is scoped "in any state", so
                // this arm covers pre-handshake AND established; the genuine sequence
                // cases are refused in the two arms above, with 409.
                //
                // SCOPED TO THIS MATCH DELIBERATELY. The generic registered-handler rule
                // (§3.3's 501 row, §6.2) is a different contract and is separately
                // gated; moving the other handlers' 501 would trade one green check for
                // another.
                err_out(400, "invalid_request")
            }
        }
    }

    fn derive_seed_grants(&self, remote_peer: &Entity) -> Vec<Value> {
        let base = format!("/{}/system/capability/policy/", self.local_peer);
        let entry = self
            .store
            .get_at(&format!("{base}{}", hex(&remote_peer.hash)))
            .or_else(|| self.store.get_at(&format!("{base}default")));
        let mut out = discovery_floor();
        if let Some(e) = entry {
            if let Some(Value::Array(arr)) = e.field("grants") {
                out.extend(arr.clone());
            }
        }
        out
    }

    // ── tree handler (§6.3) — minimal get/put ───────────────────────────────────

    /// RULE G — THE OPERATION IS RESOLVED FIRST AND THE §3.3 RESOURCE LADDER IS REACHED
    /// ONLY FOR A KNOWN OPERATION. `match op` selects before either arm reads `resource`,
    /// so `system/tree:bogusop` answers `501 unsupported_operation` whether or not a
    /// resource is present. A handler that validates the resource first answers a
    /// RESOURCE fault for an OPERATION fault, for every unknown operation
    /// (`entity-system-conformance` X9/F52; `ocaml` carried exactly that shape).
    fn tree_handler(&self, ctx: &DispatchCtx) -> Outcome {
        let exec = ctx.exec;
        let op = exec.text_field("operation").unwrap_or("");
        match op {
            "get" => {
                // §3.3's ladder runs on the EFFECTIVE list (0.8.2.20), never on
                // `resource.targets`: a handler that counts the effective list and then
                // indexes targets[0] has implemented the arithmetic completely and is
                // still reading a path no authorization covered.
                let (eff, had_resource) = effective_targets(&self.local_peer, exec);
                if !had_resource {
                    // THE TWO EMPTIES ARE DISTINCT HERE AND THE OPERATION'S OWN
                    // SPECIFICATION IS WHAT SAYS SO. §3.3's "an empty effective list IS
                    // the absent case" is scoped "for an operation that REQUIRES a
                    // resource" (0.8.2.24, N7); `get` does not. For a resource-OPTIONAL
                    // operation 0.8.2.25 (N10) decides the present-but-empty case by
                    // whether the absent case is WIDER than the request — BROAD-RESULT
                    // refuses it, OPTIONAL-FILTER answers it empty — and requires the
                    // operation to declare which it is. EXTENSION-TREE §2.2a (v4.11) is
                    // that declaration: `get` is resource-OPTIONAL and BROAD-RESULT,
                    // absent-case answer "the root listing", self-excluded case
                    // "400 path_required". Both arms are pinned by text.
                    return self.build_listing(ctx, &format!("/{}/", self.local_peer));
                }
                if eff.is_empty() {
                    // `resource` PRESENT, every target carved out by the caller's own
                    // exclude. Serving it the absent case "answers a request for one
                    // excluded path with a listing of the tree" (EXTENSION-TREE §2.2a).
                    return err_out(400, "path_required");
                }
                if eff.len() > 1 {
                    return err_out(400, "ambiguous_resource");
                }
                let target = eff[0].clone();
                // §1.4 / v7.72 §9.5a CORE-TREE-PATH-FLEX-1 path validity.
                if !valid_caller_target(&target) {
                    return err_out(400, "invalid_path");
                }
                if target.is_empty() || target.ends_with('/') {
                    return self.build_listing(ctx, &canonicalize(&self.local_peer, &target));
                }
                if is_pattern_path(&target) {
                    return err_out(400, "malformed_resource");
                }
                let path = canonicalize(&self.local_peer, &target);
                // §6.3: the handler MUST verify the CALLER's capability covers the path
                // it is about to read. Not a secondary check — the dispatch-level check
                // never saw this path if the caller excluded it.
                if let Some(cap) = ctx.caller_cap {
                    if !check_path_permission(&self.local_peer, "get", &path, cap, ctx.pattern) {
                        return err_out(403, "capability_denied");
                    }
                }
                match self.store.get_at(&path) {
                    Some(e) => ok(e),
                    None => err_out(404, "not_found"),
                }
            }
            "put" => {
                // The same ladder with the two empties COLLAPSED rather than split:
                // EXTENSION-TREE §2.2a (v4.11) declares `put` resource-REQUIRED, so
                // §3.3's "an empty effective list IS the absent case" applies in its
                // unscoped form and both empties answer `path_required`.
                //
                // NOTE THE CODE CHANGE 0.8.2.20 FORCED: this arm answered
                // `ambiguous_resource` for a MISSING target, which 0.8.2.20 names as the
                // exact inversion it forbids. The remedies differ — *supply a resource*
                // is not *disambiguate your request* — and the code selects between them.
                let (eff, had_resource) = effective_targets(&self.local_peer, exec);
                if !had_resource || eff.is_empty() {
                    return err_out(400, "path_required");
                }
                if eff.len() > 1 {
                    return err_out(400, "ambiguous_resource");
                }
                let target = eff[0].clone();
                // §1.4 path validity — reject before the write reaches the store.
                if !valid_caller_target(&target) {
                    return err_out(400, "invalid_path");
                }
                if is_pattern_path(&target) {
                    return err_out(400, "malformed_resource");
                }
                let path = canonicalize(&self.local_peer, &target);
                if let Some(cap) = ctx.caller_cap {
                    if !check_path_permission(&self.local_peer, "put", &path, cap, ctx.pattern) {
                        return err_out(403, "capability_denied");
                    }
                }
                let params = exec.entity_field("params");
                let expected = params
                    .as_ref()
                    .and_then(|p| p.bytes_field("expected_hash").map(|b| b.to_vec()));
                let raw_entity = params.as_ref().and_then(|p| p.field("entity")).cloned();
                match raw_entity {
                    Some(raw) => {
                        let e = match admit_put(&raw) {
                            Ok(e) => e,
                            Err(refusal) => return refusal,
                        };
                        // §3.9 CAS: a present expected_hash is a conditional write —
                        // zero hash = create-only (must be absent), non-zero = must
                        // equal the current binding, else 409 hash_mismatch.
                        if let Some(exp) = &expected {
                            if !self.cas_ok(&path, exp) {
                                return err_out(409, "hash_mismatch");
                            }
                        }
                        // A deletion-marker binds normally; the LISTING omits it
                        // (§6.3 / CORE-TREE-DELETE-1) — the marked leaf reads as absent.
                        self.store.bind(&path, &e);
                        ok(identity::hash_entity(&e.hash))
                    }
                    None => {
                        // Remove binding (§6.3). CAS-checked when a non-zero
                        // expected_hash is present.
                        if let Some(exp) = &expected {
                            if !is_zero_hash(exp) && !self.cas_ok(&path, exp) {
                                return err_out(409, "hash_mismatch");
                            }
                        }
                        self.store.unbind(&path);
                        ok(empty_params())
                    }
                }
            }
            _ => err_out(501, "unsupported_operation"),
        }
    }

    /// §3.9 conditional-write predicate. Zero `expected` = create-only (succeeds iff
    /// nothing is bound at `path`); a non-zero `expected` must equal the current
    /// binding hash. Mirrors the reference `compareAndPut`.
    fn cas_ok(&self, path: &str, expected: &[u8]) -> bool {
        let current = self.store.hash_at(path);
        if is_zero_hash(expected) {
            current.is_none()
        } else {
            current.as_deref() == Some(expected)
        }
    }

    /// §6.3 (0.8.2.21/.22): "When any handler returns a multi-entry result whose entries
    /// are tree paths, each entry MUST be individually checked using
    /// `check_path_permission`. Entries for which it returns DENY MUST be omitted. The
    /// result's `count` field MUST reflect the FILTERED entry count, not the source
    /// tree's total count." A `count` that still reports the source total is exactly the
    /// disclosure the rule exists to prevent, so `shown` is incremented only where an
    /// entry survives.
    ///
    /// THE DIRECTORY ITSELF IS DELIBERATELY NOT CHECKED — §6.3 makes each ENTRY the
    /// subject, and testing the prefix would deny a listing to a caller whose grant
    /// covers children but not the node above them, which is the ordinary shape of a
    /// narrowed grant.
    fn build_listing(&self, ctx: &DispatchCtx, path: &str) -> Outcome {
        let entries = self.store.listing(path);
        let mut entry_pairs: Vec<(Key, Value)> = vec![];
        let mut shown = 0u64;
        for le in &entries {
            if !self.entry_visible(ctx, path, &le.seg) {
                continue;
            }
            // §6.3 / v7.72 §9.5a CORE-TREE-DELETE-1: a leaf bound to a
            // system/deletion-marker reads as absent → omit it from the listing. A
            // marker that still prefixes deeper live paths survives as a pure prefix
            // (has_children) with a null hash.
            if let Some(h) = &le.hash {
                if self.store.get_by_hash(h).map(|e| e.typ) == Some("system/deletion-marker".into())
                {
                    if !le.has_children {
                        continue;
                    }
                    let e = Entity::make(
                        "system/tree/listing-entry",
                        cbor_host::map(vec![("has_children", Value::Bool(true))]),
                    );
                    entry_pairs.push((Key::Text(le.seg.clone()), e.to_cbor()));
                    shown += 1;
                    continue;
                }
            }
            let mut fields = vec![("has_children", Value::Bool(le.has_children))];
            if let Some(h) = &le.hash {
                fields.push(("hash", cbor_host::bytes(h)));
            }
            let e = Entity::make("system/tree/listing-entry", cbor_host::map(fields));
            entry_pairs.push((Key::Text(le.seg.clone()), e.to_cbor()));
            shown += 1;
        }
        ok(Entity::make(
            "system/tree/listing",
            Value::Map(vec![
                (Key::Text("path".into()), cbor_host::text(path)),
                (Key::Text("entries".into()), Value::Map(entry_pairs)),
                (Key::Text("count".into()), Value::UInt(shown)),
            ]),
        ))
    }

    /// §6.3's per-entry listing check for one child segment.
    ///
    /// AN UNAUTHENTICATED CONTEXT IS NOT FILTERED — the filter's subject is "the caller's
    /// verified capability", and where there is none there is no caller to narrow. That
    /// is the bootstrap path.
    fn entry_visible(&self, ctx: &DispatchCtx, dir: &str, segment: &str) -> bool {
        let Some(cap) = ctx.caller_cap else {
            return true;
        };
        let mut child = dir.to_string();
        if !child.ends_with('/') {
            child.push('/');
        }
        child.push_str(segment);
        check_path_permission(&self.local_peer, "get", &child, cap, ctx.pattern)
    }

    // ── capability handler (§6.2) — request/delegate/revoke ─────────────────────

    fn capability_handler(&self, exec: &Entity, caller_cap: Option<&Entity>) -> Outcome {
        let op = exec.text_field("operation").unwrap_or("");
        let params = exec.entity_field("params");
        let author = exec.bytes_field("author").map(|b| b.to_vec());
        match op {
            "request" => {
                let grantee = match author {
                    Some(a) => a,
                    None => return err_out(403, "capability_denied"),
                };
                let req = req_grants(params.as_ref());
                let within = caller_cap
                    .map(|cc| requested_grants_within(&self.local_peer, &req, cc))
                    .unwrap_or(false);
                if !within {
                    return err_out(403, "scope_exceeds_authority");
                }
                // §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). Sample created_at
                // ONCE and convert the duration term against that same instant.
                //
                // Note what this is NOT: an authorization decision. An over-long ttl_ms
                // from a bounded caller MINTS a clamped token and returns 200 —
                // "rejecting it is non-conformant" (§5.6). The bound exists because
                // `request` mints a ROOT token (parent: null), so §5.6's parent-child
                // attenuation never reaches it; without this clamp, temporal attenuation
                // is the one dimension a requester could escape.
                let created_at = now_ms();
                let ceiling = [
                    caller_cap.and_then(|cc| cc.uint_field("expires_at")), // absolute
                    params
                        .as_ref()
                        .and_then(|p| p.uint_field("ttl_ms"))
                        .and_then(|t| add_ttl(created_at, t)), // duration
                ]
                .into_iter()
                .flatten()
                .min();
                let minted =
                    mint_token_at(&self.identity, created_at, &grantee, None, req, ceiling);
                let grant = Entity::make(
                    "system/capability/grant",
                    cbor_host::map(vec![("token", cbor_host::bytes(&minted.token.hash))]),
                );
                ok_inc(
                    grant,
                    vec![
                        minted.token,
                        self.identity.peer_entity.clone(),
                        minted.signature,
                    ],
                )
            }
            "configure" => {
                // v7.62 §4 / §6.2: bind a policy-entry at
                // system/capability/policy/{peer_pattern}. A MUST op on the handler.
                let entry = match &params {
                    Some(p) if p.typ == "system/capability/policy-entry" => p,
                    _ => return err_out(400, "invalid_params"),
                };
                let peer_pattern = match entry.text_field("peer_pattern") {
                    Some(p) => p.to_string(),
                    None => return err_out(400, "invalid_params"),
                };
                if !valid_policy_pattern(&peer_pattern) {
                    return err_out(400, "invalid_params");
                }
                // CAP-2 (§6.2): `grants: []` is the WITHDRAWAL form and MUST be accepted
                // -- it writes a present policy entry carrying an empty grants array,
                // which is how an operator revokes a seed policy without deleting the
                // entry. The `!a.is_empty()` guard conflated "no grants" with
                // "malformed"; the ABSENT field is malformed, the EMPTY array deliberate.
                match entry.field("grants") {
                    Some(Value::Array(_)) => {}
                    _ => return err_out(400, "invalid_params"),
                }
                self.store.bind(
                    &format!(
                        "/{}/system/capability/policy/{}",
                        self.local_peer, peer_pattern
                    ),
                    entry,
                );
                ok(empty_params())
            }
            "revoke" => {
                let token_h = params
                    .as_ref()
                    .and_then(|p| p.bytes_field("token"))
                    .map(|b| b.to_vec());
                // v7.62 §10: revoke-request.token MUST be present and non-zero.
                let token_h = match token_h {
                    Some(t) if !is_zero_hash(&t) => t,
                    _ => return err_out(400, "invalid_params"),
                };
                let marker = Entity::make(
                    "system/capability/revocation",
                    cbor_host::map(vec![
                        ("token", cbor_host::bytes(&token_h)),
                        ("revoked_at", Value::UInt(now_ms())),
                    ]),
                );
                self.store.bind(
                    &format!(
                        "/{}/system/capability/revocations/{}",
                        self.local_peer,
                        hex(&token_h)
                    ),
                    &marker,
                );
                ok(empty_params())
            }
            _ => err_out(501, "unsupported_operation"),
        }
    }

    // ── handlers handler (§6.2 / §6.13(a)) — register / unregister ──────────────

    fn handlers_handler(&self, exec: &Entity) -> Outcome {
        match exec.text_field("operation").unwrap_or("") {
            "register" => self.handler_register(exec),
            "unregister" => self.handler_unregister(exec),
            _ => err_out(501, "unsupported_operation"),
        }
    }

    /// §6.2 register: the five normative writes for the handler whose install path is
    /// `EXECUTE.resource.targets[0]` (`system/handler/{pattern}`). Behavioral presence
    /// is a v7.74 §6.13(a) MUST — a 501 from a core peer is non-conformant.
    fn handler_register(&self, exec: &Entity) -> Outcome {
        let pattern = match self.pattern_from_resource(exec) {
            Ok(p) => p,
            Err(o) => return o,
        };
        // §6.2: user-installed handlers MUST NOT register at reserved "system/*"
        // paths. Refused before any of the five normative writes below.
        if is_reserved_system_pattern(&pattern) {
            return err_out(403, "forbidden_pattern");
        }
        let params = match exec.entity_field("params") {
            Some(p) if p.typ == "system/handler/register-request" => p,
            _ => return err_out(400, "invalid_params"),
        };
        let manifest = params
            .field("manifest")
            .cloned()
            .unwrap_or(Value::Map(vec![]));
        let name = cbor_host::map_get(&manifest, "name")
            .and_then(|v| match v {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| pattern.clone());
        let operations = cbor_host::map_get(&manifest, "operations")
            .cloned()
            .unwrap_or(Value::Map(vec![]));
        // Grant scope = requested_scope ?? manifest.internal_scope ?? [] (§6.2).
        let grant_scope = match params.field("requested_scope") {
            Some(Value::Array(a)) => a.clone(),
            _ => match cbor_host::map_get(&manifest, "internal_scope") {
                Some(Value::Array(a)) => a.clone(),
                _ => vec![],
            },
        };
        let iface_rel = format!("system/handler/{pattern}");

        // (1) handler manifest (dispatch target) at {pattern}.
        let mut mpairs = vec![(Key::Text("interface".into()), cbor_host::text(&iface_rel))];
        for k in ["max_scope", "internal_scope", "expression_path"] {
            if let Some(v) = cbor_host::map_get(&manifest, k) {
                mpairs.push((Key::Text(k.into()), v.clone()));
            }
        }
        let handler_e = Entity::make("system/handler", Value::Map(mpairs));
        self.store
            .bind(&format!("/{}/{}", self.local_peer, pattern), &handler_e);

        // (2) install associated types at system/type/{type_name} (register.types).
        if let Some(Value::Map(types)) = params.field("types") {
            for (k, v) in types {
                if let Key::Text(type_name) = k {
                    if let Ok(te) = crate::model::entity_of_cbor(&Value::Map(vec![
                        (Key::Text("type".into()), cbor_host::text("system/type")),
                        (Key::Text("data".into()), v.clone()),
                    ])) {
                        self.store.bind(
                            &format!("/{}/system/type/{}", self.local_peer, type_name),
                            &te,
                        );
                    }
                }
            }
        }

        // (3) self-issued, signed handler grant at system/capability/grants/{pattern}.
        let minted = mint_token(
            &self.identity,
            &self.identity.identity_hash,
            None,
            grant_scope,
        );
        self.store
            .bind(&grant_path_for(&self.local_peer, &pattern), &minted.token);
        // (4) grant signature at the §3.5 invariant path system/signature/{grant_hash}.
        self.store.bind(
            &format!(
                "/{}/system/signature/{}",
                self.local_peer,
                hex(&minted.token.hash)
            ),
            &minted.signature,
        );

        // (5) handler interface (discovery index) at system/handler/{pattern}.
        let iface_e = Entity::make(
            "system/handler/interface",
            Value::Map(vec![
                (Key::Text("pattern".into()), cbor_host::text(&pattern)),
                (Key::Text("name".into()), cbor_host::text(&name)),
                (Key::Text("operations".into()), operations),
            ]),
        );
        self.store
            .bind(&format!("/{}/{}", self.local_peer, iface_rel), &iface_e);

        let result = Entity::make(
            "system/handler/register-result",
            Value::Map(vec![
                (Key::Text("pattern".into()), cbor_host::text(&pattern)),
                (Key::Text("grant".into()), minted.token.data.clone()),
            ]),
        );
        ok(result)
    }

    /// §6.2 unregister: reverse all five register writes (the grant-signature at the
    /// §3.5 invariant path is removed alongside the grant — writer/unregister symmetry).
    fn handler_unregister(&self, exec: &Entity) -> Outcome {
        let pattern = match self.pattern_from_resource(exec) {
            Ok(p) => p,
            Err(o) => return o,
        };
        let grant_path = grant_path_for(&self.local_peer, &pattern);
        if let Some(grant) = self.store.get_at(&grant_path) {
            self.store.unbind(&format!(
                "/{}/system/signature/{}",
                self.local_peer,
                hex(&grant.hash)
            ));
            self.store.unbind(&grant_path);
        }
        self.store
            .unbind(&format!("/{}/{}", self.local_peer, pattern));
        self.store
            .unbind(&format!("/{}/system/handler/{}", self.local_peer, pattern));
        ok(empty_params())
    }

    /// Derive the install pattern from `EXECUTE.resource.targets[0]`
    /// (`system/handler/{pattern}`). Exactly one target — else 400.
    fn pattern_from_resource(&self, exec: &Entity) -> Result<String, Outcome> {
        let targets = resource_targets(exec);
        if targets.len() != 1 {
            return Err(err_out(400, "ambiguous_resource"));
        }
        let prefix = "system/handler/";
        let target = &targets[0];
        if !target.starts_with(prefix) || target.len() == prefix.len() {
            return Err(err_out(400, "invalid_resource"));
        }
        Ok(target[prefix.len()..].to_string())
    }

    // ── §7a conformance handlers ────────────────────────────────────────────────

    fn conformance_handler(
        &self,
        conn: &mut Conn,
        env: &Envelope,
        ctx: &DispatchCtx,
        stripped: &str,
    ) -> Outcome {
        match stripped {
            "system/validate/echo" => match ctx.exec.entity_field("params") {
                Some(p) => ok(p),
                None => ok(empty_params()),
            },
            "system/validate/dispatch-outbound" => {
                self.dispatch_outbound(conn, env, ctx.exec, ctx.pattern)
            }
            _ => err_out(501, "no_handler_body"),
        }
    }

    /// §7a `system/validate/dispatch-outbound` — originate exactly one outbound
    /// EXECUTE back to the calling peer over the live §6.11 reentry connection
    /// (`conn.outbound`, set by the host per request), invoking `operation` on the
    /// caller's `target` handler with the carried `value`, and return that downstream
    /// response. Proves the peer can *originate*, not just respond (closes A-013).
    ///
    /// The reentry direction (this peer → caller) is authorized by the caller, so the
    /// caller carries the capability it minted for this peer in the params (the three
    /// authority entities embedded as nested entities).
    ///
    /// ⛔ AND THAT CREDENTIAL IS NOT A GRANT. §1.4's PD-2 gate runs on the EXECUTING
    /// HANDLER'S OWN GRANT, all four dimensions, before anything leaves the peer; the
    /// credential relaxes Dimension 4 and nothing else. Everything between the params read
    /// and `outbound(env)` below is that gate — see `authority::OutboundGate`.
    fn dispatch_outbound(
        &self,
        conn: &mut Conn,
        env_in: &Envelope,
        exec: &Entity,
        handler_pattern: &str,
    ) -> Outcome {
        let outbound = match &conn.outbound {
            Some(o) => o.clone(),
            None => return err_out(503, "no_outbound_seam"),
        };
        let params = match exec.entity_field("params") {
            Some(p) => p,
            None => return err_out(400, "invalid_params"),
        };
        let target = match params.text_field("target") {
            Some(t) => t.to_string(),
            None => return err_out(400, "invalid_params"),
        };
        let operation = params.text_field("operation").unwrap_or("").to_string();
        // `value` missing is its OWN 400 (§7a.1), separate from the all-or-none arm below.
        let value = match params.field("value") {
            Some(v) => v.clone(),
            None => return err_out(400, "invalid_params"),
        };

        // R1 — THE THREE CARRIERS, READ AS ARRAYS. The credential itself stays singular
        // (§7a.1 names only the granters and the signatures as plural).
        let cred = params.entity_field("reentry_capability");
        let granters = entity_list(&params, "reentry_granters", "reentry_granter");
        let cap_sigs = entity_list(&params, "reentry_cap_signatures", "reentry_cap_signature");

        // R2 — THE CREDENTIAL TRIPLE IS ALL-OR-NONE (`GUIDE-CONFORMANCE.md` §7a.1).
        // 3 → the PRESENTED arm; 0 → the AMBIENT arm (§1.4: "no credential is presented,
        // and the handler's grant decides on all four dimensions"); 1 or 2 →
        // 400 invalid_params. A PARTIAL credential is MALFORMED, not ambient — reading it
        // as ambient would silently downgrade the caller's intent. An EMPTY array counts
        // as absent, and `entity_list` reports a malformed one as absent too, so a broken
        // carrier lands here as a partial set rather than as a shorter list.
        let n_present = usize::from(cred.is_some())
            + usize::from(!granters.is_empty())
            + usize::from(!cap_sigs.is_empty());
        if n_present != 0 && n_present != 3 {
            return err_out(400, "invalid_params");
        }
        let cred = if n_present == 3 { cred } else { None };

        // R3 — Dimension 1's input, and the Dimension 3 subject derived from it. The
        // validator sends the SCHEMED ABSOLUTE spelling; a resource target carrying a
        // scheme is not a path at all.
        let rel_target = peer_relative_of(&target);
        let res_rel = format!("system/handler/{rel_target}");
        let gate_resource = cbor_host::map(vec![(
            "targets",
            cbor_host::text_array(&[res_rel.as_str()]),
        )]);

        // R4 + R5 — THE EXECUTING HANDLER'S OWN GRANT, AND REFUSE WHEN IT IS ABSENT.
        // §6.8 (0.8.2.24): the grant "is never absent [MUST]", a missing or invalid one is
        // permission_denied, and falling back to the caller's capability is FORBIDDEN —
        // "a handler with no valid grant does not run". `handler_pattern` arrives as the
        // ABSOLUTE §6.6-resolved pattern and `grant_path_for` is tolerant of that, which is
        // the half a grep cannot see: concatenating it naively doubles the peer segment and
        // the miss is indistinguishable at the wire from a genuine authority refusal.
        //
        // ⚠ THE GRANT'S SIGNATURE IS NOT VERIFIED HERE, and no peer in the cohort verifies
        // it: this is an ABSENCE check, which is what R5's references actually implement.
        // The token is self-issued and read back out of our own store.
        let own_grant_path = grant_path_for(&self.local_peer, handler_pattern);
        let own_grant = match self.store.get_at(&own_grant_path) {
            Some(g) if g.typ == "system/capability/token" => g,
            _ => return err_out(403, "capability_denied"),
        };

        // R6 — MERGE THE IN-BAND CREDENTIAL BUNDLE INTO `included` BEFORE VERIFYING.
        // §7a.2a (ratified shape (a), in-band): the credential, its granters and its
        // signatures arrive NESTED IN `params`, not in `envelope.included`. §5.5's
        // verification resolves chain links out of `included` BY HASH and §5.8 has the
        // authority chain travelling there, so a verifier handed the envelope alone cannot
        // resolve a single link and EVERY credential reads as invalid — the legitimate
        // reentry refused.
        //
        // ⚠ THE WIRE CANNOT CHECK THIS. The validator ALSO carries the credential in the
        // parent envelope, so a peer that builds the bundle with the wrong keys still
        // passes the probe — working off a copy nobody put there (how the `python` vanguard
        // passed with a mis-keyed bundle). The key discipline is structural here rather
        // than a convention to remember: this peer implements §1.8 MECHANISM (b) — every
        // nested entity is re-materialized through `Entity::make`, which RECOMPUTES the
        // content hash from {type, data} and rejects a carried one that disagrees — so
        // `e.hash` is the only key there is and a mis-keyed entry is unrepresentable.
        let mut bundle = env_in.clone();
        if let Some(c) = &cred {
            for e in std::iter::once(c)
                .chain(granters.iter())
                .chain(cap_sigs.iter())
            {
                bundle.included.insert(e.hash.clone(), e.clone());
            }
        }

        // R11 — `target_peer = extract_peer(uri, local_peer_id)`, WITH the §6.11 fallback.
        // Where the uri arrived PEER-RELATIVE it names no peer, so `extract_peer` answers
        // the LOCAL peer and Dimension 4 would pass VACUOUSLY on the default
        // {include: [local]} — "the exemption would then never be exercised and a bypass
        // would read as a compose." The seam's actual destination is the connection's
        // remote, the identity it greeted as. Derived HERE, at the call site: the gate
        // predicate has no business knowing about connections.
        let mut target_peer = extract_peer(&self.local_peer, &target).to_string();
        if target_peer == self.local_peer {
            if let Some(hp) = &conn.hello_peer_id {
                target_peer = hp.clone();
            }
        }

        // R9 — COMPUTED FIRST AND CONSULTED LAST, so no credential can stand in for
        // Dimensions 1-3. The pair, not a lone scope.
        let (relaxed, relax_scope) = match &cred {
            Some(c) => self.target_minted_peers_relaxation(&bundle, &target_peer, c),
            None => (false, Scope::default()),
        };

        // R10 + R13 — THE GATE, and its refusal is an AUTHORIZATION verdict.
        // `GUIDE-CONFORMANCE.md` §7a.1a: a transport- or gateway-class code (the 503
        // no_outbound_seam above) would launder an authorization verdict into a route
        // fault, and the ambient and presented branches would then disagree about what the
        // same gate decided. 503 stays for a genuinely absent seam.
        if !self.check_outbound_sub_dispatch(
            &target_peer,
            &rel_target,
            &operation,
            &own_grant,
            &gate_resource,
            if relaxed { Some(&relax_scope) } else { None },
        ) {
            return err_out(403, "capability_denied");
        }

        conn.out_counter += 1;
        let rid = format!("reentry-{}", conn.out_counter);
        // §7a.1: the `value` field IS the outbound params data — pass it through.
        let inner = Entity::make("primitive/any", value);
        // THE RESOURCE THE GATE CHECKED IS THE RESOURCE THAT GOES ON THE WIRE — the same
        // value, not a second derivation. This used to be `system/handler/{target}` with
        // `target` the FULL uri, yielding `system/handler/entity://{peer}/system/validate/
        // echo`: not a path at all, coverable only by a wildcard resources scope, and
        // silently refused by any target whose reentry credential is NARROW (which R15 says
        // it must be). Re-deriving it here would also let the gate check one subject while
        // the wire carried another.
        let resource = gate_resource;
        // R12 — ON THE AMBIENT ARM THE `capability` FIELD IS OMITTED ENTIRELY. An empty
        // hash will NOT do: §5.2 makes a PRESENT field resolving to nothing an
        // UNRESOLVABLE capability, which takes 401 unresolvable_grantee — a different
        // verdict from the absent-capability path. (Key ORDER is not a concern here: every
        // entity is canonicalized by the codec seam, which sorts.)
        let mut out_pairs = vec![
            (Key::Text("request_id".into()), cbor_host::text(&rid)),
            (Key::Text("uri".into()), cbor_host::text(&target)),
            (Key::Text("operation".into()), cbor_host::text(&operation)),
            (Key::Text("params".into()), inner.to_cbor()),
            (
                Key::Text("author".into()),
                cbor_host::bytes(&self.identity.identity_hash),
            ),
            (Key::Text("resource".into()), resource),
        ];
        if let Some(c) = &cred {
            out_pairs.push((Key::Text("capability".into()), cbor_host::bytes(&c.hash)));
        }
        let exec_out = Entity::make("system/protocol/execute", Value::Map(out_pairs));
        let exec_sig = self.identity.sign_entity(&exec_out);
        // §5.8 chain re-inclusion: on the PRESENTED arm the credential, EVERY granter and
        // EVERY cap signature travel with the request, each keyed by its recomputed hash.
        let mut included = vec![self.identity.peer_entity.clone(), exec_sig];
        if let Some(c) = cred {
            included.push(c);
            included.extend(granters);
            included.extend(cap_sigs);
        }
        let env = Envelope::with_included(exec_out, included);
        let resp = match outbound(env) {
            Some(r) => r,
            None => return err_out(504, "outbound_no_response"),
        };
        let status = resp.root.uint_field("status").unwrap_or(0);
        let inner_result = resp
            .root
            .field("result")
            .cloned()
            .unwrap_or(Value::Map(vec![]));
        ok(Entity::make(
            "primitive/any",
            Value::Map(vec![
                (Key::Text("status".into()), Value::UInt(status)),
                (Key::Text("result".into()), inner_result),
            ]),
        ))
    }
}

// ── request verdict ────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqVerdict {
    Allow,
    AuthnFail,
    AuthzDeny,
    ChainTooDeep,
    UnresolvableGrantee,
}

enum FactResult {
    /// Boxed: [`AuthFacts`] is large relative to the unit `Unresolvable` variant.
    Facts(Box<AuthFacts>),
    Unresolvable,
}

// ── host-side fact helpers (crypto is via C-ABI in identity; here: structure) ──

enum Granter {
    Single(Vec<u8>),
    Multi {
        signers: Vec<Vec<u8>>,
        threshold: u64,
    },
}
fn granter_of(cap: &Entity) -> Granter {
    match cap.field("granter") {
        Some(Value::Map(_)) => {
            let g = cap.field("granter").unwrap();
            let signers = match cbor_host::map_get(g, "signers") {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(|it| match it {
                        Value::Bytes(b) => Some(b.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => vec![],
            };
            let threshold = match cbor_host::map_get(g, "threshold") {
                Some(Value::UInt(t)) => *t,
                _ => 0,
            };
            Granter::Multi { signers, threshold }
        }
        Some(Value::Bytes(b)) => Granter::Single(b.clone()),
        _ => Granter::Single(vec![]),
    }
}

fn has_dupes(signers: &[Vec<u8>]) -> bool {
    for (i, s) in signers.iter().enumerate() {
        if signers[i + 1..].iter().any(|o| o == s) {
            return true;
        }
    }
    false
}

fn temporal_valid(cap: &Entity, now: u64) -> bool {
    // CAP-6a FIRST: the two range checks below use uint_field, which cannot tell "absent"
    // from "present but not a u64" — so on their own they skip and honor the token.
    if !temporal_fields_representable(cap) {
        return false;
    }
    if let Some(nb) = cap.uint_field("not_before") {
        if now < nb {
            return false;
        }
    }
    if let Some(ex) = cap.uint_field("expires_at") {
        if ex < now {
            return false;
        }
    }
    true
}

fn find_signature(env: &Envelope, target: &[u8]) -> Option<Entity> {
    env.included.values().find_map(|e| {
        if e.typ == "system/signature" && e.bytes_field("target") == Some(target) {
            Some(e.clone())
        } else {
            None
        }
    })
}

// ── §5.4 pattern matching + scope (host string-glob; the DECISION, per A-DL-011) ─

const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
pub fn is_peer_id(seg: &str) -> bool {
    seg.len() >= 46 && seg.bytes().all(|c| B58.contains(&c))
}
pub fn normalize_uri(uri: &str) -> String {
    uri.strip_prefix("entity://")
        .map(|r| format!("/{r}"))
        .unwrap_or_else(|| uri.to_string())
}
/// The unmatchable value (0.8.2.20). Unreachable as a canonical path by CONSTRUCTION:
/// its first segment cannot be a peer_id, since a peer_id needs >= 46 Base58 characters
/// and `-` is outside the Base58 alphabet.
pub const NEVER_MATCH: &str = "/never-match";

/// TOTAL (0.8.2.20): the return domain is "a canonical path OR [`NEVER_MATCH`]". The two
/// reserved arms were ABSENT here — `../x` came back as `/{local}/../x`, which matched
/// nothing, so a grant exclude carrying it carved out nothing and the grant was silently
/// wider than its author wrote (measured on the wire 2026-09-14). A non-match is the
/// desired outcome in an INCLUDE and the opposite of it in an EXCLUDE.
pub fn canonicalize(local_peer: &str, path: &str) -> String {
    if path.starts_with("./") || path.starts_with("../") {
        return NEVER_MATCH.to_string(); // reserved: directory-relative (§1.4)
    }
    if path.starts_with("*/") {
        return NEVER_MATCH.to_string(); // ambiguous bare peer wildcard: use /*/rest
    }
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{local_peer}/{path}")
    }
}

/// AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21). The sentinel is fail-CLOSED in
/// an include (covers nothing -> the grant grants nothing) and fail-OPEN in an exclude
/// (carves out nothing), so the reading is chosen where the POSITION is known and
/// `matches_pattern` stays uniform over its operands. The guard sits outside the
/// scope-type dispatch, transcribing §5.2's loop literally.
fn exclude_is_unmatchable(frame: &str, excl: &[String]) -> bool {
    excl.iter().any(|p| canonicalize(frame, p) == NEVER_MATCH)
}
fn first_segment(uri: &str) -> &str {
    let u = uri.strip_prefix('/').unwrap_or(uri);
    match u.find('/') {
        Some(i) => &u[..i],
        None => u,
    }
}
fn extract_peer<'a>(local_peer: &'a str, uri: &'a str) -> &'a str {
    let body = uri.strip_prefix("entity://").unwrap_or(uri);
    let first = first_segment(body);
    if is_peer_id(first) {
        first
    } else {
        local_peer
    }
}
/// R3 — §1.4's THREE SPELLINGS OF ONE ADDRESS, mapped onto the PEER-RELATIVE path:
/// `system/tree` · `/{peer}/system/tree` · `entity://{peer}/system/tree`. Drop the
/// scheme, then drop the first path segment **only if that segment is a peer-id**.
///
/// §1.4 `[MUST]` (`0.8.2.18`): *"On an outbound sub-dispatch, Dimension 1's handler
/// pattern is the peer-relative path component of the target uri `[MUST]`… A remote
/// peer's handler table is not resolvable from the dispatching peer… so the resolved
/// pattern the §6.6 tree walk supplies on a local sub-dispatch does not exist here, and
/// the check §5.2 obliges would otherwise have no defined input."* The failure class is
/// named too: *"Leaving the substitute to the implementation is a silent-ALLOW
/// divergence: one that is too permissive passes every probe, because a sub-dispatch
/// that succeeds cannot report that the grant was read too loosely."*
///
/// ⛔ THE STRIP IS CONDITIONAL AND THAT IS THE WHOLE FUNCTION. An UNCONDITIONAL strip
/// turns a peer-relative `system/protocol/connect` into `protocol/connect` and makes
/// every self-minted grant unusable WHILE THE HANDSHAKE STAYS GREEN — the standing
/// defect on `smalltalk` and `forth`.
///
/// ⚠ AND THE DISCRIMINATING INPUT IS AN **ABSOLUTE** PATH WHOSE FIRST SEGMENT IS NOT A
/// PEER-ID, never the bare relative form. `f("system/protocol/connect")` returns at the
/// leading-slash guard one line in and never reaches the peer-id test at all, so a test
/// built on it certifies nothing — it stays green with the strip made unconditional.
/// `f("/system/protocol/connect")` is the input that reaches the test.
///
/// THE LEADING SLASH GOES WITH THE PEER SEGMENT, whether or not there was one to strip.
/// This function used to answer `/system/protocol/connect` for that input — an absolute
/// path, which `canonicalize` then leaves alone, so it was compared against a grant
/// pattern canonicalized to `/{local}/system/protocol/connect` and matched NOTHING. That
/// is over-denial on a legal spelling, invisible to every probe that sends either of the
/// other two.
///
/// HISTORY (the other half of the same function): the `entity://` form has no leading
/// slash after the scheme, so an implementation that reached for `strip_prefix('/')`
/// first never removed the peer segment from it. The resulting "handler pattern" was
/// `{peer}/system/capability`, canonicalizing to `/{local}/{peer}/system/capability`,
/// which no concrete `handlers` scope naming `system/capability` can cover. A bare `*`
/// covers it, which is why it stayed invisible: every self-issued and open-grants
/// capability carries `handlers: ["*"]`. It surfaced only for a CONCRETE handlers scope —
/// exactly the bounded cap the CAP-5 probe presents — and read as a mint bug rather than
/// as URI parsing.
pub fn peer_relative_of(uri: &str) -> String {
    // ⛔ NORMALIZE THE SCHEME FIRST, BEFORE THE "already relative" TEST. `entity://{peer}/rest`
    // leaves NO leading slash behind, so reaching for `strip_prefix('/')` on the raw uri
    // classifies the schemed form as ALREADY PEER-RELATIVE and never strips the peer segment
    // — which is exactly the defect recorded below. `normalize_uri` turns it into the
    // absolute spelling, leaving one shape to reason about.
    let normalized = normalize_uri(uri);
    if !normalized.starts_with('/') {
        // Genuinely peer-relative: nothing to strip, and no first-segment test to run — a
        // relative path's first segment is a handler namespace, never a peer.
        return normalized;
    }
    let rest = &normalized[1..];
    match rest.find('/') {
        Some(i) if is_peer_id(&rest[..i]) => rest[i + 1..].to_string(),
        // A single-segment absolute path that IS a peer id addresses the peer root.
        None if is_peer_id(rest) => String::new(),
        _ => rest.to_string(),
    }
}

/// R4 — the store key of a handler's OWN grant (§6.8:
/// `system/capability/grants/{pattern}`), **tolerant of `pattern` arriving absolute or
/// peer-relative**.
///
/// The tolerance is the point and a grep cannot see it: §6.6's tree walk answers an
/// ABSOLUTE pattern because store keys are absolute (`resolve_handler` returns
/// `/{local}/system/validate/dispatch-outbound`), while the grant path is built from the
/// peer-relative one. Concatenating the wrong one yields a DOUBLED peer segment whose
/// lookup **misses, fails closed as "no handler grant", and is indistinguishable at the
/// wire from a genuine authority refusal.**
pub fn grant_path_for(local_peer: &str, pattern: &str) -> String {
    let prefix = format!("/{local_peer}/");
    let rel = pattern.strip_prefix(&prefix).unwrap_or(pattern);
    format!("/{local_peer}/system/capability/grants/{rel}")
}

/// R1 — read a reentry credential carrier as an **ARRAY of nested entities**, the plural
/// key first, the SINGULAR spelling accepted as an array of ONE
/// (`GUIDE-CONFORMANCE.md` §7a.1, `0.8.2.19`).
///
/// The plural is what makes §1.4's multi-signature-root rule drivable at all: *"a K-of-N
/// root is a **group's** authority: its co-signers authorized it too"*, and driving that
/// input needs TWO granter identities and TWO signatures, which a single-credential
/// carrier cannot express.
///
/// AN ARRAY WHOSE MEMBERS DO NOT ALL DECODE IS REPORTED AS **ABSENT** (empty), never as a
/// silently shorter list — a short list would quietly change which authority the gate is
/// asked about, and the all-or-none count in the caller would then read a broken carrier
/// as a deliberate ambient dispatch. (⚠ The discriminator for that rule is one GOOD member
/// plus one BAD one: with a single malformed member both readings answer the empty list.)
///
/// ⛔ THE SINGULAR FALLBACK IS TRANSITIONAL AND ITS EXIT CONDITION IS NAMED. The pinned
/// oracle sends the **singular** names; a plural-only peer reads the triple as absent
/// there, takes the ambient arm and refuses — measured on the `go` vanguard as 2 of 778
/// severities moving PASS → FAIL. Remove the fallback when `tools/oracle-pin.env`'s `ref`
/// names an oracle whose `dispatch-outbound` probe sends the plural carriers, and NOT
/// BEFORE.
fn entity_list(params: &Entity, plural: &str, singular: &str) -> Vec<Entity> {
    if let Some(v) = params.field(plural) {
        let Value::Array(items) = v else {
            return vec![]; // not an array → absent
        };
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            match crate::model::entity_of_cbor(it) {
                Ok(e) => out.push(e),
                // ONE member that does not decode makes the WHOLE carrier absent.
                Err(_) => return vec![],
            }
        }
        return out;
    }
    // TRANSITIONAL — see above.
    match params.entity_field(singular) {
        Some(e) => vec![e],
        None => vec![],
    }
}

fn matches_pattern(path: &str, pattern: &str) -> bool {
    // NEVER_MATCH never matches, in EITHER operand (0.8.2.20). FIRST, and a matcher rule
    // rather than a property of the string: the arm below returns true for a bare "*",
    // so safety must not rest on a value merely looking unmatchable.
    if path == NEVER_MATCH || pattern == NEVER_MATCH {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    if let Some(remainder) = pattern.strip_prefix("/*/") {
        let after = match path.get(1..).and_then(|p| p.find('/')) {
            Some(i) => &path[1 + i + 1..],
            None => return false,
        };
        return matches_pattern(after, remainder);
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if prefix.ends_with('/') {
            return path.starts_with(prefix);
        }
    }
    path == pattern
}

#[derive(Default, Clone)]
struct Scope {
    incl: Vec<String>,
    excl: Vec<String>,
}
fn text_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|it| match it {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}
fn scope_of(c: Option<&Value>) -> Scope {
    match c {
        Some(v) => Scope {
            incl: text_list(cbor_host::map_get(v, "include")),
            excl: text_list(cbor_host::map_get(v, "exclude")),
        },
        None => Scope::default(),
    }
}
fn covered(frame: &str, value: &str, pats: &[String]) -> bool {
    pats.iter()
        .any(|p| matches_pattern(value, &canonicalize(frame, p)))
}
/// Which §5.2 matcher a grant dimension uses (0.8.1, F40). No `Default` impl on purpose
/// — every call site names its dimension, so a new one cannot silently inherit the wrong
/// matcher, which is exactly the F40 defect.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    /// `operations`, `peers` — `system/capability/id-scope`.
    Id,
    /// `handlers`, `resources` — `system/capability/path-scope`.
    Path,
}

/// §5.2 id-scope match (0.8.1, F40): literal comparison with exactly two wildcard forms
/// — bare `*` and a trailing `/*` segment-prefix. None of the §5.4 path transforms
/// apply, so a pattern carrying path syntax is matched as a literal string: a non-match,
/// never a fault.
fn matches_id_pattern(value: &str, pattern: &str) -> bool {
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

fn covered_id(value: &str, pats: &[String]) -> bool {
    pats.iter().any(|p| matches_id_pattern(value, p))
}

fn matches_scope(local_peer: &str, value: &str, s: &Scope, kind: ScopeKind) -> bool {
    if kind == ScopeKind::Id {
        // NO SENTINEL TEST ON THIS ARM (0.8.2.24, N2/N3). The guard used to sit above
        // the type dispatch, transcribing §5.2's loop before that loop grew one — and
        // NEVER_MATCH is a §5.4 PATH-canonicalization sentinel with no meaning on an
        // id-scope dimension, whose patterns are literal identifiers §5.2's own id arm
        // forbids putting through the §5.4 transforms. Asking it here ran an id pattern
        // through those transforms purely to classify it and then DENIED THE WHOLE
        // DIMENSION on a property unrelated to whether the exclude carves anything out:
        // an `operations` exclude of `*/apply` — an ordinary namespaced operation name,
        // a literal matching nothing under the id grammar — canonicalized to the
        // sentinel and denied every operation. Over-denial, invisible on well-formed
        // grants. §5.4: "a capability carrying an unmatchable PATH-SCOPE pattern is
        // INVALID … It does NOT reach `operations` or `peers` [MUST]".
        return covered_id(value, &s.incl) && !covered_id(value, &s.excl);
    }
    if exclude_is_unmatchable(local_peer, &s.excl) {
        return false; // 0.8.2.21 — deny, do not carve out nothing (path-scope only)
    }
    let cv = canonicalize(local_peer, value);
    covered(local_peer, &cv, &s.incl) && !covered(local_peer, &cv, &s.excl)
}
fn check_resource_scope(local_peer: &str, granter_peer: &str, resource: &Value, s: &Scope) -> bool {
    let targets = text_list(cbor_host::map_get(resource, "targets"));
    if targets.is_empty() {
        return false;
    }
    let caller_excl = text_list(cbor_host::map_get(resource, "exclude"));
    // An unmatchable GRANT exclude excludes everything (0.8.2.21). FIRST, before any
    // target: the coverage test below is correct in isolation and is simply never
    // reached on a sentinel, because matches_pattern answers false.
    if exclude_is_unmatchable(granter_peer, &s.excl) {
        return false;
    }
    for tgt in &targets {
        let ct = canonicalize(local_peer, tgt);
        if covered(local_peer, &ct, &caller_excl) {
            continue;
        }
        if !covered(granter_peer, &ct, &s.incl) || covered(granter_peer, &ct, &s.excl) {
            return false;
        }
    }
    true
}

// ── §5.2 effective targets and §6.3 check_path_permission ──────────────────────

/// §5.2's effective target list (0.8.2.20): the caller's own `resource.exclude` removes
/// entries from `resource.targets` BEFORE anything else looks at the request.
///
/// The survivors are returned in the caller's OWN SPELLING, not canonicalized — 0.8.2.21
/// is explicit that `effective_targets` yields raw survivors, and the distinction is
/// load-bearing here because the value flows on to `store.get_at`, which canonicalizes
/// for itself.
///
/// The second return says whether a `resource` was present AT ALL. An ABSENT resource and
/// a resource whose every target was excluded are different REQUESTS for a
/// resource-OPTIONAL operation (0.8.2.24, N7), not merely different inputs to one answer.
///
/// THE PAIR IS THE NON-LOSSY PROJECTION §3.3 REQUIRES [MUST] (0.8.2.25, N11): "where an
/// implementation projects resource.targets onto the effective set ahead of the handler,
/// that projection MUST NOT be lossy about its own emptiness". A function returning only
/// a list cannot satisfy that — collapsing `[qA] exclude [qA]` to `[]` deletes the
/// two-empties discriminator before any handler can read it. This peer has exactly ONE
/// narrowing seam (this function, called by the handler); §6.5's dispatch chain passes
/// `exec` through untouched and `check_resource_scope` reads `resource` for itself, so
/// there is no second door to keep in step.
fn effective_targets(local_peer: &str, exec: &Entity) -> (Vec<String>, bool) {
    let Some(r) = exec.field("resource") else {
        return (vec![], false);
    };
    let Some(targets_v) = cbor_host::map_get(r, "targets") else {
        return (vec![], false);
    };
    let targets = text_list(Some(targets_v));
    let caller_excl = text_list(cbor_host::map_get(r, "exclude"));
    let mut out = Vec::with_capacity(targets.len());
    for t in targets {
        let ct = canonicalize(local_peer, &t);
        // THE CALLER-EXCLUDE ARM IS FAIL-OPEN ON AN UNMATCHABLE PATTERN — §5.4's table
        // rules it separately from the GRANT arm: `canonicalize` answers NEVER_MATCH,
        // `matches_pattern` then answers false, and the target simply survives. That
        // asymmetry is 0.8.2.21's whole point and it is INHERITED from the primitives
        // here rather than restated.
        let dropped = caller_excl
            .iter()
            .any(|x| matches_pattern(&ct, &canonicalize(local_peer, x)));
        if !dropped {
            out.push(t);
        }
    }
    (out, true)
}

/// §6.3's handler-level path check.
///
/// IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the SOLE enforcement wherever the
/// subject is derived after dispatch, because the dispatch-level check can be made
/// VACUOUS by caller-controlled input: a caller who excludes the one target its
/// capability does not cover removes that target from `check_resource_scope`'s view
/// entirely, and a handler that then acts on it has authorized nothing.
///
/// THREE DIMENSIONS, NOT FOUR. `peers` is not consulted — the path is local by
/// construction at this point (§1.4's inbound rule refuses a foreign namespace at §6.5
/// step 3, before any handler runs), and §6.3's signature names only handlers, operations
/// and resources.
///
/// THE FRAME IS `local_peer`, NOT THE GRANTER, and that is the spec's own signature
/// rather than a choice: §6.3's block reads
/// `matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id)` — there
/// is no granter parameter to pass. §5.5a governs chain ATTENUATION, where the subject is
/// a PATTERN compared against a parent's pattern; this call site compares a CONCRETE
/// LOCAL PATH the handler is about to touch.
///
/// There is no caller-exclude set at this call site: the subject is a single concrete
/// path and the caller's own exclusions were already applied in deriving it. An empty
/// `resources.include` is a legal grant shape (§5.2) and DENIES every path here, which is
/// what that note says it should — `covered` over an empty include list is false.
fn check_path_permission(
    local_peer: &str,
    operation: &str,
    path: &str,
    token: &Entity,
    handler_pattern: &str,
) -> bool {
    // `canonicalize` is total and may answer NEVER_MATCH, which matches no grant (§5.4),
    // so a malformed path falls through to DENY rather than being matched at all.
    let cp = canonicalize(local_peer, path);
    grants_of(token).iter().any(|g| {
        let sc = |k: &str| scope_of(cbor_host::map_get(g, k));
        matches_scope(
            local_peer,
            handler_pattern,
            &sc("handlers"),
            ScopeKind::Path,
        ) && matches_scope(local_peer, operation, &sc("operations"), ScopeKind::Id)
            && matches_scope(local_peer, &cp, &sc("resources"), ScopeKind::Path)
    })
}

/// A resource target is a §5.4 PATTERN rather than a concrete path iff it carries a `*`.
/// A resource-requiring operation takes a concrete path (0.8.2.20); a trailing `/` is a
/// LISTING request rather than a pattern — only a `*` makes it one.
fn is_pattern_path(t: &str) -> bool {
    t.contains('*')
}

// ── §5.6 attenuation (host structural check; gates the verified_link fact) ──────

fn grants_of(token: &Entity) -> Vec<Value> {
    match token.field("grants") {
        Some(Value::Array(arr)) => arr.clone(),
        _ => vec![],
    }
}
/// §5.5a subset check: every child include must be covered by some parent include.
///
/// TYPED BY SCOPE KIND (F50, ruled YES at 0.8.2.16; `entity-core-formalization` K-7).
/// §3.6's id-scope grammar binds the scope TYPE, not one function — "An implementation
/// on the canonicalizing reading is non-conformant and MUST adopt the literal matcher" —
/// so the rule F40 landed on `matches_scope` reaches here too, with delegation-chain
/// WIDENING named as the reason: on the canonicalizing reading `/tree/get` is covered by
/// `*` in one direction and `*/apply` is not, and a child grant can come out wider than
/// its parent. `lean`'s differential put it at 2 of 64 include pairs, fail-closed, with
/// a 16-pair control alphabet reporting 0 — which is why every hand-tried example missed
/// it.
///
/// `kind` has NO DEFAULT and is named at every call site, because a default is how the
/// next dimension inherits the wrong matcher silently — the original F40 defect.
/// `handlers`/`resources` -> Path; `operations`/`peers` -> Id. The per-link granter
/// frames are meaningless on the Id arm (an id pattern is never canonicalized) and are
/// simply unread there rather than being a second parameter to get wrong.
fn scope_subset(
    child_peer: &str,
    parent_peer: &str,
    child: &Scope,
    parent: &Scope,
    kind: ScopeKind,
) -> bool {
    for cp in &child.incl {
        let hit = match kind {
            ScopeKind::Path => {
                let cc = canonicalize(child_peer, cp);
                parent
                    .incl
                    .iter()
                    .any(|pp| matches_pattern(&cc, &canonicalize(parent_peer, pp)))
            }
            ScopeKind::Id => parent.incl.iter().any(|pp| matches_id_pattern(cp, pp)),
        };
        if !hit {
            return false;
        }
    }
    true
}
/// Child ⊆ parent on every dimension, with the RESOURCES comparison canonicalized on the
/// two sides' own §5.5a frames.
///
/// `child_frame` / `parent_frame` are the granter peer_ids of the two links. They reach
/// only the RESOURCES comparison: §5.5a names its three surfaces and all three are
/// resource-pattern surfaces. handlers and operations stay on the LOCAL frame — passing
/// the granter frames to them is the swift over-scoping bug (ded3e07), which is invisible
/// until a delegated cap arrives and then refuses every one of them.
///
/// For the §6.2 MINT-time subset the caller passes `local` for both frames, because that
/// mint is self-issued and the granter is this peer on both sides.
fn grant_subset(
    local: &str,
    child_frame: &str,
    parent_frame: &str,
    child: &Value,
    parent: &Value,
) -> bool {
    // The scope KIND is a property of the DIMENSION, named here and never defaulted
    // (F50 / 0.8.2.16). Only RESOURCES takes the §5.5a per-link granter frames;
    // handlers stays local, and `operations` does not canonicalize at all.
    let cs = |v: &Value, k: &str| scope_of(cbor_host::map_get(v, k));
    scope_subset(
        local,
        local,
        &cs(child, "handlers"),
        &cs(parent, "handlers"),
        ScopeKind::Path,
    ) && scope_subset(
        local,
        local,
        &cs(child, "operations"),
        &cs(parent, "operations"),
        ScopeKind::Id,
    ) && scope_subset(
        child_frame,
        parent_frame,
        &cs(child, "resources"),
        &cs(parent, "resources"),
        ScopeKind::Path,
    )
}

/// §5.5 / §5.5a SURFACE 2 — per-link attenuation with FRAME ISOLATION.
///
/// This used to pass `local` as both frames. On every same-granter chain that is
/// byte-identical to the correct answer, which is why it survived: a foreign-granted bare
/// `*` canonicalized to the VERIFIER's `/{local}/*` instead of the granter's
/// `/{granter}/*`, and so falsely covered a leaf naming the verifier's namespace. §5.5a
/// calls that out by name as "canon-against-wrong-frame" and pins three vectors at it
/// (AUTHZ-ATTENUATION-FOREIGN-GRANTER-1 / -DEEP / -WILDCARD-LEAF).
///
/// All three were reported as PASSING before 2026-08-28, and not because this was right:
/// `peer_relative_of` (then named `strip_peer`) mishandled the `entity://` form, so the
/// handlers dimension never matched a
/// concrete scope and the requests were denied one rung earlier for an unrelated reason.
/// Fixing that exposed these. A wrong denial had been standing in for a missing check.
fn is_attenuated(
    local: &str,
    child_frame: &str,
    parent_frame: &str,
    child: &Entity,
    parent: &Entity,
) -> bool {
    let cg = grants_of(child);
    let pg = grants_of(parent);
    cg.iter().all(|c| {
        pg.iter()
            .any(|p| grant_subset(local, child_frame, parent_frame, c, p))
    })
}
fn check_caveats(parent: &Entity, _child: &Entity) -> bool {
    match parent.field("delegation_caveats") {
        Some(c) => !matches!(
            cbor_host::map_get(c, "no_delegation"),
            Some(Value::Bool(true))
        ),
        None => true,
    }
}

/// §6.2 mint-bound. BOTH frames are LOCAL: the mint is self-issued, so the granter is this
/// peer on both sides. Passing the caller's granter frame here is the swift bug at the mint
/// site rather than the dispatch site, in the direction that refuses legitimate requests.
fn requested_grants_within(local: &str, req: &[Value], caller_cap: &Entity) -> bool {
    let pg = grants_of(caller_cap);
    req.iter()
        .all(|c| pg.iter().any(|p| grant_subset(local, local, local, c, p)))
}
fn req_grants(params: Option<&Entity>) -> Vec<Value> {
    match params.and_then(|p| p.field("grants")) {
        Some(Value::Array(arr)) => arr.clone(),
        _ => vec![],
    }
}

/// All `resource.targets` entries (§6.2 register/unregister require exactly one).
fn resource_targets(exec: &Entity) -> Vec<String> {
    match exec
        .field("resource")
        .and_then(|r| cbor_host::map_get(r, "targets"))
    {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|it| match it {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

/// A full-zero hash (any length) — the §3.9 CAS create-only sentinel + the v7.62 §10
/// zero-token reject.
fn is_zero_hash(h: &[u8]) -> bool {
    h.iter().all(|&b| b == 0)
}

/// §1.4 / v7.72 §9.5a CORE-TREE-PATH-FLEX-1 validity for a caller-supplied tree
/// target: reject C0 control bytes (NUL) + DEL; the empty-segment (`//`),
/// directory-relative (`./`, `../`), and bare peer-wildcard (`*/`) forms; and a
/// leading-slash (absolute) form whose first segment is not a valid peer_id.
fn valid_caller_target(target: &str) -> bool {
    if target
        .chars()
        .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7f)
    {
        return false;
    }
    if target.contains("//") || target.starts_with("./") || target.starts_with("../") {
        return false;
    }
    if target.starts_with("*/") {
        return false;
    }
    if let Some(rest) = target.strip_prefix('/') {
        let first = rest.split('/').next().unwrap_or("");
        if !is_peer_id(first) {
            return false;
        }
    }
    true
}

/// A valid policy `peer_pattern` (v7.62 §4 + v7.65 §3.6 rule 3): the literal
/// `"default"` fallback; a canonical hex content hash (66 SHA-256 / 98 SHA-384
/// chars); or a decodable Base58 wire-form peer_id. Glob/partial-prefix patterns are
/// rejected.
fn valid_policy_pattern(p: &str) -> bool {
    if p == "default" {
        return true;
    }
    if p.contains('*') {
        return false;
    }
    if p.len() == 66 || p.len() == 98 {
        return p.chars().all(|c| c.is_ascii_hexdigit());
    }
    is_peer_id(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_and_hello() {
        let p = Peer::create(CreateOptions {
            seed: [5u8; 32],
            ..Default::default()
        });
        assert!(p
            .store
            .get_at(&format!("/{}/system/protocol/connect", p.local_peer))
            .is_some());
        let hello = |protocols: Option<&str>| {
            let params = match protocols {
                None => empty_params(),
                Some(v) => Entity::make(
                    "primitive/any",
                    cbor_host::map(vec![("protocols", cbor_host::text_array(&[v]))]),
                ),
            };
            crate::host::make_execute(crate::host::ExecuteFields {
                request_id: "r1",
                uri: "system/protocol/connect",
                operation: "hello",
                params,
                resource: None,
                author: None,
                capability: None,
            })
        };
        let code = |r: &Envelope| {
            r.root
                .entity_field("result")
                .and_then(|x| x.text_field("code").map(String::from))
        };

        // The ACCEPT direction, and it is the one that validates the FIXTURE: §4.5
        // makes `protocols` Required with NO default, so this is what a well-formed
        // hello looks like and every deny case below differs in exactly one field.
        let mut conn = Conn::new();
        let resp = p
            .dispatch(&mut conn, &Envelope::new(hello(Some("entity-core/1.0"))))
            .unwrap();
        assert_eq!(resp.root.uint_field("status"), Some(200));
        assert!(conn.issued_nonce.is_some());

        // §4.7 out-of-order / 0.8.2.8 half-open: the connection is now half-open
        // (nonce issued, not established), so a SECOND hello is 409 — the guard
        // `established` alone cannot reach.
        let resp = p
            .dispatch(&mut conn, &Envelope::new(hello(Some("entity-core/1.0"))))
            .unwrap();
        assert_eq!(resp.root.uint_field("status"), Some(409));

        // §4.5 / §4.7 row 1: absent `protocols` is a MALFORMED hello
        // (invalid_request), not a failed comparison (incompatible_protocol). The two
        // select different remedies, so the CODE is asserted — 400 alone cannot tell
        // them apart.
        let mut conn = Conn::new();
        let resp = p.dispatch(&mut conn, &Envelope::new(hello(None))).unwrap();
        assert_eq!(resp.root.uint_field("status"), Some(400));
        assert_eq!(code(&resp), Some("invalid_request".to_string()));
        assert!(conn.issued_nonce.is_none());

        let mut conn = Conn::new();
        let resp = p
            .dispatch(&mut conn, &Envelope::new(hello(Some("entity-core/9.9"))))
            .unwrap();
        assert_eq!(resp.root.uint_field("status"), Some(400));
        assert_eq!(code(&resp), Some("incompatible_protocol".to_string()));

        // §4.7 row 10 and its DIFFERENTIAL, in one instrument: an unknown operation on
        // the CONNECT handler is 400 invalid_request, and the same unknown operation on
        // any other registered handler stays 501 unsupported_operation (§3.3's 501 row).
        // A peer can satisfy row 10 by making every unknown operation 400, which trades
        // one contract for another and looks exactly like a fix.
        let unknown = |uri: &str| {
            crate::host::make_execute(crate::host::ExecuteFields {
                request_id: "r2",
                uri,
                operation: "no_such_operation",
                params: empty_params(),
                resource: None,
                author: None,
                capability: None,
            })
        };
        let mut conn = Conn::new();
        let env = Envelope::new(unknown("system/protocol/connect"));
        let out = p.connect_handler(&mut conn, &env.root, &env);
        assert_eq!(out.status, 400);
        assert_eq!(out.result.text_field("code"), Some("invalid_request"));
        let ex = unknown("system/tree");
        let out = p.tree_handler(&DispatchCtx {
            exec: &ex,
            caller_cap: None,
            pattern: "system/tree",
        });
        assert_eq!(out.status, 501);
        assert_eq!(out.result.text_field("code"), Some("unsupported_operation"));
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 0.8.2.25 — the §3.3 effective-targets ladder, §6.3 `check_path_permission`, the
// listing filter, the §5.4 sentinel's scope-type scoping, and operation-before-
// resource resolution. Driven through the peer's own handler, never through a
// re-implementation of it.
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod spec0825 {
    use super::*;

    fn peer() -> Peer {
        Peer::create(CreateOptions {
            seed: [7u8; 32],
            ..Default::default()
        })
    }

    fn sc(incl: &[&str], excl: &[&str]) -> Value {
        let mut kv: Vec<(&str, Value)> = vec![("include", cbor_host::text_array(incl))];
        if !excl.is_empty() {
            kv.push(("exclude", cbor_host::text_array(excl)));
        }
        cbor_host::map(kv)
    }

    /// A capability entity carrying one grant. Only the `grants` field is read by
    /// `check_path_permission`, which is the whole subject here.
    fn cap(handlers: Value, operations: Value, resources: Value) -> Entity {
        Entity::make(
            "system/capability",
            cbor_host::map(vec![(
                "grants",
                Value::Array(vec![cbor_host::map(vec![
                    ("handlers", handlers),
                    ("operations", operations),
                    ("resources", resources),
                ])]),
            )]),
        )
    }

    fn tree_exec(op: &str, resource: Option<Value>) -> Entity {
        crate::host::make_execute(crate::host::ExecuteFields {
            request_id: "t1",
            uri: "system/tree",
            operation: op,
            params: empty_params(),
            resource,
            author: None,
            capability: None,
        })
    }

    fn resource(targets: &[&str], exclude: &[&str]) -> Value {
        let mut kv: Vec<(&str, Value)> = vec![("targets", cbor_host::text_array(targets))];
        if !exclude.is_empty() {
            kv.push(("exclude", cbor_host::text_array(exclude)));
        }
        cbor_host::map(kv)
    }

    fn run(p: &Peer, exec: &Entity, caller_cap: Option<&Entity>) -> (u64, String) {
        let out = p.tree_handler(&DispatchCtx {
            exec,
            caller_cap,
            pattern: &format!("/{}/system/tree", p.local_peer),
        });
        (
            out.status,
            out.result.text_field("code").unwrap_or("").to_string(),
        )
    }

    // ── §3.3 effective-targets ladder (RULE A) ────────────────────────────────

    #[test]
    fn effective_targets_applies_the_callers_own_exclude() {
        let p = peer();
        let ex = tree_exec("get", Some(resource(&["a", "b"], &["b"])));
        let (eff, had) = effective_targets(&p.local_peer, &ex);
        assert!(had, "a resource WAS present");
        assert_eq!(eff, vec!["a".to_string()], "b is carved out by the caller");
    }

    #[test]
    fn effective_targets_returns_raw_survivors_not_canonical_forms() {
        // 0.8.2.21: the survivors are the CALLER'S OWN SPELLING. The value flows on to
        // the store lookup, which canonicalizes for itself.
        let p = peer();
        let ex = tree_exec("get", Some(resource(&["x/y"], &[])));
        let (eff, _) = effective_targets(&p.local_peer, &ex);
        assert_eq!(eff, vec!["x/y".to_string()]);
    }

    #[test]
    fn effective_targets_is_non_lossy_about_its_own_emptiness() {
        // 0.8.2.25 N11 [MUST]: the pair keeps the two-empties discriminator. A function
        // returning only a list collapses them and the handler's refusal arm becomes
        // dead code that only a WIRE drive can detect.
        let p = peer();
        let absent = tree_exec("get", None);
        assert_eq!(effective_targets(&p.local_peer, &absent), (vec![], false));
        let self_excluded = tree_exec("get", Some(resource(&["a"], &["a"])));
        let (eff, had) = effective_targets(&p.local_peer, &self_excluded);
        assert!(eff.is_empty());
        assert!(had, "PRESENT-but-empty is not the absent case");
    }

    #[test]
    fn caller_exclude_arm_is_fail_open_on_an_unmatchable_pattern() {
        // §5.4 rules the CALLER arm separately from the GRANT arm: canonicalize answers
        // NEVER_MATCH, matches_pattern answers false, and the target SURVIVES. The
        // opposite reading (deny) is what the grant arm does, and conflating them
        // silently narrows every request carrying a malformed exclude.
        let p = peer();
        let ex = tree_exec("get", Some(resource(&["a"], &["../nope"])));
        let (eff, had) = effective_targets(&p.local_peer, &ex);
        assert!(had);
        assert_eq!(eff, vec!["a".to_string()]);
    }

    #[test]
    fn get_absent_resource_is_the_root_listing_and_present_but_empty_is_path_required() {
        // EXTENSION-TREE §2.2a (v4.11): `get` is resource-OPTIONAL and BROAD-RESULT, so
        // the two empties are DISTINCT (0.8.2.24 N7 / 0.8.2.25 N10).
        let p = peer();
        let (st, _) = run(&p, &tree_exec("get", None), None);
        assert_eq!(st, 200, "absent resource -> the root listing");
        let (st, code) = run(&p, &tree_exec("get", Some(resource(&["a"], &["a"]))), None);
        assert_eq!((st, code.as_str()), (400, "path_required"));
    }

    #[test]
    fn get_more_than_one_effective_target_is_ambiguous_resource() {
        let p = peer();
        let (st, code) = run(
            &p,
            &tree_exec("get", Some(resource(&["a", "b"], &[]))),
            None,
        );
        assert_eq!((st, code.as_str()), (400, "ambiguous_resource"));
        // ... and the SAME two targets with one excluded resolve to a single survivor,
        // which is what says the count is taken over the EFFECTIVE list and not over
        // `resource.targets`.
        let (st, _) = run(
            &p,
            &tree_exec("get", Some(resource(&["a", "b"], &["b"]))),
            None,
        );
        assert_eq!(
            st, 404,
            "one survivor -> an ordinary miss, not a count fault"
        );
    }

    #[test]
    fn put_collapses_the_two_empties_onto_path_required_not_ambiguous_resource() {
        // 0.8.2.20 names `ambiguous_resource` for a MISSING target as the exact inversion
        // it forbids: *supply a resource* is not *disambiguate your request*, and the
        // code is what selects the remedy. This arm answered `ambiguous_resource`.
        let p = peer();
        let (st, code) = run(&p, &tree_exec("put", None), None);
        assert_eq!((st, code.as_str()), (400, "path_required"));
        let (st, code) = run(&p, &tree_exec("put", Some(resource(&["a"], &["a"]))), None);
        assert_eq!((st, code.as_str()), (400, "path_required"));
        let (st, code) = run(
            &p,
            &tree_exec("put", Some(resource(&["a", "b"], &[]))),
            None,
        );
        assert_eq!((st, code.as_str()), (400, "ambiguous_resource"));
    }

    #[test]
    fn a_pattern_subject_is_malformed_resource_on_both_operations() {
        // 0.8.2.20: a resource-requiring operation takes a CONCRETE path. A trailing "/"
        // is a listing request rather than a pattern — only a `*` makes it one.
        let p = peer();
        for op in ["get", "put"] {
            let (st, code) = run(&p, &tree_exec(op, Some(resource(&["a/*"], &[]))), None);
            assert_eq!((st, code.as_str()), (400, "malformed_resource"), "op={op}");
        }
        let (st, _) = run(&p, &tree_exec("get", Some(resource(&["a/"], &[]))), None);
        assert_eq!(st, 200, "a trailing slash is a LISTING, not a pattern");
    }

    // ── §6.3 check_path_permission (RULE A) ───────────────────────────────────

    #[test]
    fn check_path_permission_accepts_a_covering_grant() {
        // THE ACCEPT CASE IS WHAT VALIDATES THE FIXTURE. Without it a grant that parsed
        // as empty would make every deny assertion below pass for free.
        let p = peer();
        let c = cap(sc(&["*"], &[]), sc(&["*"], &[]), sc(&["*"], &[]));
        assert!(check_path_permission(
            &p.local_peer,
            "get",
            &format!("/{}/q/a", p.local_peer),
            &c,
            &format!("/{}/system/tree", p.local_peer)
        ));
    }

    #[test]
    fn check_path_permission_denies_per_dimension() {
        // ONE DENY PER DIMENSION: a single deny cannot distinguish "the predicate checks
        // the dimension I care about" from "the predicate denies".
        let p = peer();
        let path = format!("/{}/q/a", p.local_peer);
        let pat = format!("/{}/system/tree", p.local_peer);
        let star = || sc(&["*"], &[]);
        // resources
        let c = cap(star(), star(), sc(&["q/b"], &[]));
        assert!(!check_path_permission(
            &p.local_peer,
            "get",
            &path,
            &c,
            &pat
        ));
        // operations (id-scope: a literal)
        let c = cap(star(), sc(&["put"], &[]), star());
        assert!(!check_path_permission(
            &p.local_peer,
            "get",
            &path,
            &c,
            &pat
        ));
        // handlers
        let c = cap(sc(&["system/capability"], &[]), star(), star());
        assert!(!check_path_permission(
            &p.local_peer,
            "get",
            &path,
            &c,
            &pat
        ));
    }

    #[test]
    fn an_empty_resources_include_denies_every_path() {
        // §5.2's note: an empty include is a LEGAL grant shape (handlers that touch no
        // tree paths) and `covered` over an empty list is false.
        let p = peer();
        let c = cap(sc(&["*"], &[]), sc(&["*"], &[]), sc(&[], &[]));
        assert!(!check_path_permission(
            &p.local_peer,
            "get",
            &format!("/{}/q/a", p.local_peer),
            &c,
            &format!("/{}/system/tree", p.local_peer)
        ));
    }

    #[test]
    fn a_malformed_path_falls_through_to_deny_rather_than_matching() {
        // canonicalize is TOTAL and answers NEVER_MATCH, which matches no grant (§5.4).
        //
        // THE GRANT PATTERN HERE IS `/*`, NOT `*`, AND THAT IS THE WHOLE TEST. A bare `*`
        // canonicalizes to `/{granter}/*`, whose prefix test `/never-match`.starts_with
        // fails ANYWAY — so a `*` fixture passes with the sentinel arm REMOVED and
        // measures nothing. `/*` is already absolute, so it survives canonicalization
        // unchanged, and its own prefix test is `starts_with("/")`, which `/never-match`
        // satisfies. The matcher's FIRST arm is the only thing that refuses it. Measured:
        // deleting that arm leaves a `*` fixture green and reddens this one.
        let p = peer();
        let pat = format!("/{}/system/tree", p.local_peer);
        let c = cap(sc(&["*"], &[]), sc(&["*"], &[]), sc(&["/*"], &[]));
        // CONTROL — an ordinary local path IS covered by `/*`, so the denial below is
        // about the sentinel and not about the grant being empty.
        assert!(check_path_permission(
            &p.local_peer,
            "get",
            &format!("/{}/q/a", p.local_peer),
            &c,
            &pat
        ));
        assert!(!check_path_permission(
            &p.local_peer,
            "get",
            "../escape",
            &c,
            &pat
        ));
    }

    #[test]
    fn the_handler_refuses_a_path_the_dispatch_check_never_saw() {
        // §6.3 IS NOT A SECONDARY CHECK. The caller excludes qB from its own request, so
        // the dispatch-level resource match never evaluates qB — and the handler then
        // acts on qA. Here the capability covers only qB, so the surviving target qA is
        // outside it and the handler must refuse.
        let p = peer();
        let c = cap(sc(&["*"], &[]), sc(&["*"], &[]), sc(&["q/b"], &[]));
        let ex = tree_exec("get", Some(resource(&["q/a", "q/b"], &["q/b"])));
        let (st, code) = run(&p, &ex, Some(&c));
        assert_eq!((st, code.as_str()), (403, "capability_denied"));
        // CONTROL: the same request under a capability that DOES cover qA reaches the
        // store (404, an ordinary miss) rather than the authorization refusal.
        let c = cap(sc(&["*"], &[]), sc(&["*"], &[]), sc(&["q/a"], &[]));
        let (st, _) = run(&p, &ex, Some(&c));
        assert_eq!(st, 404);
    }

    #[test]
    fn an_unauthenticated_context_is_not_path_checked() {
        // The filter's subject is "the caller's VERIFIED capability"; where there is none
        // there is no caller to narrow. This is the bootstrap path.
        let p = peer();
        let ex = tree_exec("get", Some(resource(&["q/a"], &[])));
        let (st, _) = run(&p, &ex, None);
        assert_eq!(st, 404, "reached the store, was not refused");
    }

    // ── §6.3 listing filter (RULE A piece 5) ──────────────────────────────────

    #[test]
    fn a_listing_omits_excluded_entries_and_the_count_follows_the_filter() {
        let p = peer();
        let leaf = |n: &str| {
            Entity::make(
                "primitive/any",
                cbor_host::map(vec![("n", cbor_host::text(n))]),
            )
        };
        p.store.bind(&format!("/{}/q/a", p.local_peer), &leaf("a"));
        p.store.bind(&format!("/{}/q/b", p.local_peer), &leaf("b"));
        let dir = resource(&["q/"], &[]);

        // CONTROL — no capability: both entries, count 2. Without it a filter that
        // omitted EVERYTHING would satisfy the assertion below.
        let (st, _) = run(&p, &tree_exec("get", Some(dir.clone())), None);
        assert_eq!(st, 200);
        let full = p.tree_handler(&DispatchCtx {
            exec: &tree_exec("get", Some(dir.clone())),
            caller_cap: None,
            pattern: &format!("/{}/system/tree", p.local_peer),
        });
        assert_eq!(full.result.uint_field("count"), Some(2));

        // A capability covering only q/a: q/b is omitted AND the count agrees with the
        // entries returned. A `count` that still reports the SOURCE total is exactly the
        // disclosure §6.3 exists to prevent.
        let c = cap(sc(&["*"], &[]), sc(&["*"], &[]), sc(&["q/a"], &[]));
        let filtered = p.tree_handler(&DispatchCtx {
            exec: &tree_exec("get", Some(dir)),
            caller_cap: Some(&c),
            pattern: &format!("/{}/system/tree", p.local_peer),
        });
        assert_eq!(filtered.result.uint_field("count"), Some(1));
        let entries = filtered.result.field("entries").cloned().unwrap();
        assert!(cbor_host::map_get(&entries, "a").is_some(), "q/a survives");
        assert!(
            cbor_host::map_get(&entries, "b").is_none(),
            "q/b is the entry the caller's own capability excludes"
        );
    }

    // ── RULE B — the §5.4 sentinel is scoped to PATH-SCOPE (0.8.2.24 N2/N3) ───

    #[test]
    fn an_unmatchable_exclude_denies_on_path_scope() {
        // 0.8.2.21, unchanged: an unmatchable exclude in a PATH-scope dimension excludes
        // everything. This is the half that must NOT regress while the id half is scoped
        // out.
        let p = peer();
        let s = Scope {
            incl: vec!["*".into()],
            excl: vec!["../nope".into()],
        };
        assert!(!matches_scope(&p.local_peer, "q/a", &s, ScopeKind::Path));
    }

    #[test]
    fn an_unmatchable_looking_exclude_does_not_reach_id_scope() {
        // §5.4 [MUST] at 0.8.2.24: "It does NOT reach `operations` or `peers`." `*/apply`
        // is an ordinary NAMESPACED OPERATION NAME; under the id grammar it is a literal
        // that matches nothing. Running it through the §5.4 PATH transforms purely to
        // classify it answered NEVER_MATCH and DENIED THE WHOLE DIMENSION — over-denial,
        // invisible on any well-formed grant.
        let p = peer();
        let s = Scope {
            incl: vec!["*".into()],
            excl: vec!["*/apply".into()],
        };
        assert!(
            matches_scope(&p.local_peer, "get", &s, ScopeKind::Id),
            "an operations exclude of `*/apply` must not deny `get`"
        );
        // ... and the exclude still WORKS as a literal in its own dimension.
        assert!(!matches_scope(&p.local_peer, "*/apply", &s, ScopeKind::Id));
    }

    // ── RULE E — `scope_subset` is typed by scope kind (F50 / 0.8.2.16) ───────

    #[test]
    fn scope_subset_is_typed_by_scope_kind() {
        // The formalization differential (K-7): 2 of 64 include pairs disagree between
        // the two readings, fail-closed, and a 16-pair control alphabet reports 0 — which
        // is why every hand-tried example missed it.
        let p = peer();
        let child = Scope {
            incl: vec!["*/apply".into()],
            excl: vec![],
        };
        let parent = Scope {
            incl: vec!["*".into()],
            excl: vec![],
        };
        // Id: `*` covers any literal, so the child IS a subset.
        assert!(scope_subset(
            &p.local_peer,
            &p.local_peer,
            &child,
            &parent,
            ScopeKind::Id
        ));
        // Path: `*/apply` canonicalizes to NEVER_MATCH, which matches nothing in EITHER
        // operand — so the same pair is NOT a subset on the path reading. The two arms
        // must therefore be distinguishable, which they are only if the kind is read.
        assert!(!scope_subset(
            &p.local_peer,
            &p.local_peer,
            &child,
            &parent,
            ScopeKind::Path
        ));
        // The control alphabet: an ordinary concrete-under-star pair agrees on both
        // readings, which is why a coarse survey reports no disagreement.
        let child = Scope {
            incl: vec!["tree/get".into()],
            excl: vec![],
        };
        assert!(scope_subset(
            &p.local_peer,
            &p.local_peer,
            &child,
            &parent,
            ScopeKind::Id
        ));
        assert!(scope_subset(
            &p.local_peer,
            &p.local_peer,
            &child,
            &parent,
            ScopeKind::Path
        ));
    }

    // ── RULE F — the sentinel guard sits on every path reaching the decision ──

    #[test]
    fn the_sentinel_guard_reaches_every_path_match_decision() {
        // 0.8.2.22: "a sentinel arm is a control-flow obligation, not a line … the guard
        // MUST sit on every path that reaches the decision it protects."
        //
        // ON THIS PEER IT IS SATISFIED BY CONSTRUCTION AND THAT IS THE EVIDENCE, NOT AN
        // ASSUMPTION: the guard is the FIRST ARM OF `matches_pattern` ITSELF, over BOTH
        // operands, and there is no unguarded variant to call. Every path-match decision
        // in the peer goes through it — four call sites, enumerated: the `/*/` recursion,
        // `covered` (which `matches_scope` and `check_resource_scope` reach),
        // `effective_targets`' caller-exclude arm, and `scope_subset`'s Path arm. That is
        // the opposite of `lean`, where the guard lives in a WRAPPER and the raw matcher
        // stays callable — which is exactly how `scopeSubset` bypassed it, permissively.
        //
        // The ATTENUATION path is the one that was bypassed there, so it is asserted here
        // in both operands rather than left to the construction argument.
        //
        // EACH ARM'S FIXTURE IS CHOSEN SO THE ARM DECIDES IT. A pattern that fails the
        // ordinary matcher anyway measures the ordinary matcher, not the guard — which is
        // what the first draft of this test did, and deleting the guard left it green.
        let p = peer();
        let sub = |c: &[&str], pp: &[&str]| {
            scope_subset(
                &p.local_peer,
                &p.local_peer,
                &Scope {
                    incl: c.iter().map(|s| s.to_string()).collect(),
                    excl: vec![],
                },
                &Scope {
                    incl: pp.iter().map(|s| s.to_string()).collect(),
                    excl: vec![],
                },
                ScopeKind::Path,
            )
        };
        // CHILD side unmatchable, against a parent `/*` — which is ALREADY ABSOLUTE, so
        // it survives canonicalization and its prefix test is `starts_with("/")`, which
        // `/never-match` satisfies. Without the guard this is a SUBSET: a child grant
        // nobody can use is admitted as an attenuation of everything.
        assert!(!sub(&["../nope"], &["/*"]));
        // PARENT side unmatchable, against a child that is ALSO unmatchable by a
        // DIFFERENT malformed spelling. Without the guard both canonicalize to the same
        // sentinel string, the default arm compares them EQUAL, and two unrelated broken
        // patterns certify each other as an attenuation.
        assert!(!sub(&["../other"], &["../nope"]));
        // CONTROLS — the same parents cover an ordinary concrete child, so the two
        // denials above are about the sentinel and not about `scope_subset` denying.
        assert!(sub(&["q/a"], &["/*"]));
        assert!(sub(&["q/a"], &["*"]));
    }

    // ── RULE G — operation resolution precedes resource validation ────────────

    #[test]
    fn an_unknown_operation_answers_an_operation_fault_with_or_without_a_resource() {
        // THE DIFFERENTIAL, because "501 to everything" satisfies the first two rows
        // vacuously: a KNOWN operation must still route. `ocaml` put the
        // any-operation-no-resource arm ABOVE the unknown-operation arm, so
        // `system/tree:bogusop` with no resource answered a RESOURCE fault
        // (`ambiguous_resource`) for an OPERATION fault, while the same call WITH a
        // resource correctly answered 501 — which is why only the pair can see it.
        let p = peer();
        let (st, code) = run(&p, &tree_exec("bogusop", None), None);
        assert_eq!((st, code.as_str()), (501, "unsupported_operation"));
        let (st, code) = run(
            &p,
            &tree_exec("bogusop", Some(resource(&["q/a"], &[]))),
            None,
        );
        assert_eq!((st, code.as_str()), (501, "unsupported_operation"));
        // The known operation still routes to the §3.3 ladder rather than to 501.
        let (st, code) = run(
            &p,
            &tree_exec("get", Some(resource(&["a", "b"], &[]))),
            None,
        );
        assert_eq!((st, code.as_str()), (400, "ambiguous_resource"));
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 0.8.2.31 — §1.4's PD-2 GATE on the outbound sub-dispatch seam, plus the two things
// that make it non-vacuous (§6.8's narrow scaffold grant) and drivable (§7a.1's plural
// carriers).
//
// ⛔ THIS MODULE IS THE ONLY THING THAT MEASURES ANY OF IT. §6.8: *"the defect is
// wire-invisible, because both readings produce a well-formed response and differ only in
// which authority was consulted."* The oracle's `dispatch_outbound_reentry` and
// `t1_2_concurrent_reentry` checks going green is NOT evidence — `tools/arc-probe` files
// the PD-2 arm under `notDriven` because driving it needs a second peer. Deleting a test
// here does not turn a number red; it **silently stops measuring a security rule**, which
// is why `run-s3.sh` asserts the COUNT as well as the exit code.
//
// Every test name is prefixed `pd2_` so `run-s3.sh`'s step can select exactly this set.
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod spec0831 {
    use super::*;

    const OUTBOUND_PATTERN: &str = "system/validate/dispatch-outbound";

    /// A conformance-enabled peer (the §7a `system/validate/*` handlers, and with them the
    /// narrow scaffold grant R14 installs).
    fn local(seed: u8) -> Peer {
        Peer::create(CreateOptions {
            seed: [seed; 32],
            conformance: true,
            ..Default::default()
        })
    }

    /// Another peer's identity — the TARGET of the sub-dispatch. Only its keypair and its
    /// `system/peer` entity are needed: the target is never running in these tests, which
    /// is the point (§1.4's gate is evaluated entirely locally, before anything leaves).
    fn remote(seed: u8) -> Identity {
        Identity::of_seed([seed; 32])
    }

    fn one_grant(
        handlers: &[&str],
        resources: &[&str],
        operations: &[&str],
        peers: Option<&[&str]>,
    ) -> Vec<Value> {
        vec![grant_val(handlers, resources, operations, peers)]
    }

    /// The ORDINARY reentry credential: minted BY the target, naming the local peer as
    /// `grantee`, narrow, and with **no `peers` scope** — so R9's absent-`peers` default
    /// resolves to the granter and means "you may dispatch back to me."
    ///
    /// ⛔ THE SESSION CAPABILITY IS THE WRONG CREDENTIAL (R15): its `granter` is the
    /// responder rather than the target, so under R9 it relaxes nothing and the gate
    /// refuses. Two peers' smokes in the cohort had been passing it all along.
    fn target_minted(target: &Identity, local_peer: &Peer) -> (Entity, Entity) {
        let m = mint_token(
            target,
            &local_peer.identity.identity_hash,
            None,
            one_grant(
                &["system/validate/echo"],
                &["system/handler/system/validate/echo"],
                &["echo"],
                None,
            ),
        );
        (m.token, m.signature)
    }

    /// An envelope whose `included` carries exactly these entities, keyed by content hash
    /// — the shape R6's merged bundle must produce.
    fn bundle(entities: Vec<Entity>) -> Envelope {
        Envelope::with_included(empty_params(), entities)
    }

    /// The params entity a `dispatch-outbound` EXECUTE carries. The triple rides as NESTED
    /// entities (§7a.2a shape (a), in-band) and the two lists use the PLURAL spellings, so
    /// driving through here exercises R1 and R6 together.
    fn params(
        target: &str,
        operation: &str,
        triple: Option<(&Entity, &Entity, &Entity)>,
    ) -> Entity {
        let mut kv: Vec<(&str, Value)> = vec![
            ("target", cbor_host::text(target)),
            ("operation", cbor_host::text(operation)),
            ("value", Value::Map(vec![])),
        ];
        if let Some((cred, granter, sig)) = triple {
            kv.push(("reentry_capability", cred.to_cbor()));
            kv.push(("reentry_granters", Value::Array(vec![granter.to_cbor()])));
            kv.push(("reentry_cap_signatures", Value::Array(vec![sig.to_cbor()])));
        }
        Entity::make("primitive/any", cbor_host::map(kv))
    }

    /// A connection with a live §6.11 seam that answers NOTHING. Reaching the seam is
    /// therefore observable as `504 outbound_no_response`, which is how these tests say
    /// "the gate ALLOWED" without a second peer on the wire.
    fn conn_with_seam(remote_peer: &str) -> Conn {
        let seam: Arc<OutboundFn> = Arc::new(|_req: Envelope| -> Option<Envelope> { None });
        Conn {
            hello_peer_id: Some(remote_peer.to_string()),
            outbound: Some(seam),
            ..Default::default()
        }
    }

    /// Drive the handler body the way §6.5 does, with the ABSOLUTE §6.6-resolved pattern
    /// (which is what makes R4's tolerance load-bearing rather than decorative).
    fn drive(p: &Peer, conn: &mut Conn, pr: Entity) -> (u64, String) {
        let exec = crate::host::make_execute(crate::host::ExecuteFields {
            request_id: "d1",
            uri: OUTBOUND_PATTERN,
            operation: "dispatch",
            params: pr,
            resource: None,
            author: None,
            capability: None,
        });
        let env = Envelope::new(exec);
        let abs_pattern = format!("/{}/{}", p.local_peer, OUTBOUND_PATTERN);
        let out = p.dispatch_outbound(conn, &env, &env.root, &abs_pattern);
        (
            out.status,
            out.result.text_field("code").unwrap_or("").to_string(),
        )
    }

    /// Re-mint and re-bind the scaffold handler's OWN grant, so a BYPASS row can narrow one
    /// dimension without touching the others.
    fn rebind_own_grant(p: &Peer, grants: Vec<Value>) {
        let m = mint_token(&p.identity, &p.identity.identity_hash, None, grants);
        p.store
            .bind(&grant_path_for(&p.local_peer, OUTBOUND_PATTERN), &m.token);
    }

    /// Run the gate against the peer's CURRENTLY BOUND own grant, exactly as
    /// `dispatch_outbound` does — same resource derivation, same frames.
    fn gate(
        p: &Peer,
        target_peer: &str,
        rel_target: &str,
        operation: &str,
        relax: Option<&Scope>,
    ) -> bool {
        let own = p
            .store
            .get_at(&grant_path_for(&p.local_peer, OUTBOUND_PATTERN))
            .expect("§6.8: the executing handler's own grant is never absent [MUST]");
        let res_rel = format!("system/handler/{rel_target}");
        let resource = cbor_host::map(vec![(
            "targets",
            cbor_host::text_array(&[res_rel.as_str()]),
        )]);
        p.check_outbound_sub_dispatch(target_peer, rel_target, operation, &own, &resource, relax)
    }

    fn id_scope(peers: &[&str]) -> Scope {
        Scope {
            incl: peers.iter().map(|s| s.to_string()).collect(),
            excl: vec![],
        }
    }

    // ── R3 — the peer-relative normalization, and its CONDITIONAL strip ────────

    #[test]
    fn pd2_peer_relative_of_strips_only_a_peer_id_first_segment() {
        let pid = remote(3).peer_id;
        // §1.4's THREE SPELLINGS OF ONE ADDRESS all map onto the peer-relative form.
        assert_eq!(peer_relative_of("system/tree"), "system/tree");
        assert_eq!(
            peer_relative_of(&format!("/{pid}/system/tree")),
            "system/tree"
        );
        assert_eq!(
            peer_relative_of(&format!("entity://{pid}/system/tree")),
            "system/tree"
        );

        // ⭐ THE DISCRIMINATING INPUT IS AN **ABSOLUTE** PATH WHOSE FIRST SEGMENT IS NOT A
        // PEER-ID. The bare relative form (`system/protocol/connect`) returns at the
        // leading-slash guard and NEVER REACHES the peer-id test, so a test built on it
        // certifies nothing: plant the strip unconditional and it stays green.
        assert_eq!(
            peer_relative_of("/system/protocol/connect"),
            "system/protocol/connect",
            "an unconditional strip yields `protocol/connect` and makes every self-minted \
             grant unusable while the handshake stays green"
        );
        assert_eq!(peer_relative_of("/system/tree"), "system/tree");
        // The relative spelling is untouched (the `smalltalk`/`forth` defect's own input).
        assert_eq!(
            peer_relative_of("system/protocol/connect"),
            "system/protocol/connect"
        );
        // A peer-id-only absolute path addresses the peer root: nothing is left.
        assert_eq!(peer_relative_of(&format!("/{pid}")), "");
    }

    // ── R4 — the own-grant key, tolerant of either pattern spelling ────────────

    #[test]
    fn pd2_grant_path_for_accepts_both_pattern_spellings() {
        let p = local(7);
        let abs = format!("/{}/{}", p.local_peer, OUTBOUND_PATTERN);
        let expected = format!(
            "/{}/system/capability/grants/{}",
            p.local_peer, OUTBOUND_PATTERN
        );
        assert_eq!(grant_path_for(&p.local_peer, OUTBOUND_PATTERN), expected);
        // The ABSOLUTE spelling is what §6.6's tree walk answers, because store keys are
        // absolute. Concatenating it naively DOUBLES the peer segment; the lookup then
        // misses, fails closed as "no handler grant", and is indistinguishable at the wire
        // from a genuine authority refusal.
        assert_eq!(grant_path_for(&p.local_peer, &abs), expected);
        assert!(!grant_path_for(&p.local_peer, &abs)
            .contains(&format!("/{}/{}/", p.local_peer, p.local_peer)));
        // And the key it answers is the one the peer actually bound.
        assert!(p.store.get_at(&expected).is_some());
    }

    // ── R14 — the scaffold grant exists and is NARROW ──────────────────────────

    #[test]
    fn pd2_scaffold_grant_is_present_and_narrow() {
        let p = local(7);
        let g = p
            .store
            .get_at(&grant_path_for(&p.local_peer, OUTBOUND_PATTERN))
            .expect("§6.8: 'a handler with no valid grant does not run' — it is never absent");
        let grants = grants_of(&g);
        assert_eq!(grants.len(), 1);
        // ⚠ AN EMPTY GRANT AND A WIDE GRANT FAIL IN OPPOSITE DIRECTIONS AND BOTH LOOK FINE.
        // Empty -> the gate refuses the legitimate probe and the smoke goes red immediately.
        // Wide -> the gate accepts everything, the smoke goes green, and the BYPASS rows
        // below cannot fire. The second is the one that ships, so the NARROWNESS is
        // asserted rather than the mere existence.
        let ops = scope_of(cbor_host::map_get(&grants[0], "operations"));
        assert_eq!(ops.incl, vec!["echo".to_string()]);
        let handlers = scope_of(cbor_host::map_get(&grants[0], "handlers"));
        assert_eq!(handlers.incl, vec!["system/validate/echo".to_string()]);
        // `peers` ABSENT is what makes Dimension 4 bite: §5.2's default is
        // {include: [local_peer_id]} and it IS STILL CHECKED, so a foreign target is
        // reachable ONLY through the exemption.
        assert!(cbor_host::map_get(&grants[0], "peers").is_none());
        // Every OTHER handler has a grant too, and EMPTY is the right default for one that
        // never dispatches onward.
        let echo = p
            .store
            .get_at(&grant_path_for(&p.local_peer, "system/validate/echo"))
            .expect("every seeded handler gets a grant entity (§6.8)");
        assert!(grants_of(&echo).is_empty());
    }

    // ── R10 — the four-dimension gate: ONE BYPASS ROW PER DIMENSION ────────────
    //
    // §1.4: *"A check set MUST discriminate a COMPOSE from a BYPASS: the two obvious
    // vectors — both sources agree → allow, no source → refuse — are exactly the two that
    // pass a peer whose credential path bypasses the grant. The discriminating vector is a
    // **valid credential presented to a handler whose own grant does not cover the request
    // → MUST refuse**."*
    //
    // ⛔ AND ONE SUCH ROW IS NOT ENOUGH. The Dimension-3 resource target is DERIVED from
    // the same peer-relative target Dimension 1 uses, so a single bypass row can be
    // answered by a dimension it does not name — measured twice in the cohort, where
    // deleting a whole dimension reddened NOTHING. Hence four rows, with the grant's
    // `handlers` and `resources` decoupled.

    #[test]
    fn pd2_compose_allows_and_the_ambient_local_target_also_allows() {
        let p = local(7);
        let b = remote(9);
        // COMPOSE — both sources agree: the handler's grant covers the request on 1-3, and
        // a valid target-minted credential relaxes Dimension 4 to the target.
        assert!(gate(
            &p,
            &b.peer_id,
            "system/validate/echo",
            "echo",
            Some(&id_scope(&[b.peer_id.as_str()]))
        ));
        // THE ANTECEDENT THAT KEEPS EVERY REFUSAL BELOW HONEST: with no credential at all
        // and the LOCAL peer as target, Dimension 4's absent-scope default
        // {include: [local]} is satisfied and the gate ALLOWS. Without this row a gate that
        // simply denied everything would pass the whole rest of this module.
        assert!(gate(
            &p,
            &p.local_peer,
            "system/validate/echo",
            "echo",
            None
        ));
    }

    #[test]
    fn pd2_bypass_dimension_1_handlers_refuses() {
        let p = local(7);
        let b = remote(9);
        // The grant's `handlers` names a DIFFERENT handler while its `resources` still
        // covers the one asked for — so Dimension 3 cannot answer for Dimension 1.
        rebind_own_grant(
            &p,
            one_grant(
                &["system/validate/other"],
                &["system/handler/system/validate/echo"],
                &["echo"],
                None,
            ),
        );
        assert!(!gate(
            &p,
            &b.peer_id,
            "system/validate/echo",
            "echo",
            Some(&id_scope(&[b.peer_id.as_str()]))
        ));
    }

    #[test]
    fn pd2_bypass_dimension_2_operations_refuses() {
        let p = local(7);
        let b = remote(9);
        // The SAME valid credential, an operation the handler's grant does not cover.
        assert!(!gate(
            &p,
            &b.peer_id,
            "system/validate/echo",
            "put",
            Some(&id_scope(&[b.peer_id.as_str()]))
        ));
    }

    #[test]
    fn pd2_bypass_dimension_3_resources_refuses() {
        let p = local(7);
        let b = remote(9);
        // Mirror of the Dimension-1 row: `handlers` covers the target, `resources` does
        // not. Decoupling the two is what makes both rows measure their own dimension.
        rebind_own_grant(
            &p,
            one_grant(
                &["system/validate/echo"],
                &["system/handler/system/validate/other"],
                &["echo"],
                None,
            ),
        );
        assert!(!gate(
            &p,
            &b.peer_id,
            "system/validate/echo",
            "echo",
            Some(&id_scope(&[b.peer_id.as_str()]))
        ));
    }

    #[test]
    fn pd2_bypass_dimension_4_peers_refuses() {
        let p = local(7);
        let b = remote(9);
        let c = remote(11);
        // A credential that VERIFIES but whose `peers` scope covers a THIRD peer: the
        // relaxation is real and still does not reach this target. "The target answers
        // WHERE; the handler's grant answers WHAT" — and here neither answers this peer.
        assert!(!gate(
            &p,
            &b.peer_id,
            "system/validate/echo",
            "echo",
            Some(&id_scope(&[c.peer_id.as_str()]))
        ));
    }

    #[test]
    fn pd2_ambient_arm_refuses_a_foreign_target() {
        let p = local(7);
        let b = remote(9);
        // No credential, a foreign target, and a grant naming no peers: §1.4's Ambient arm
        // decides on the handler's grant alone and Dimension 4's default refuses.
        assert!(!gate(&p, &b.peer_id, "system/validate/echo", "echo", None));
    }

    // ── R7 + R8 — the rooted-at chain verifier, and the quorum it must refuse ───

    /// A §3.6 K-of-2 multi-granter ROOT whose signers are the LOCAL peer **and** the
    /// target, both having signed.
    ///
    /// ⛔ BOTH SIGNERS ARE REQUIRED FOR THE FIXTURE TO PROVE ANYTHING. §5.5's M6 refuses a
    /// quorum the local peer is not a member of, so a root co-signed by the target but NOT
    /// including us is refused anyway and says nothing about R8. And the signature must be
    /// real: a quorum that is merely *listed but not signed* is refused by the K-of-N count.
    fn quorum_root(p: &Peer, b: &Identity) -> (Entity, Vec<Entity>) {
        let granter = cbor_host::map(vec![
            (
                "signers",
                Value::Array(vec![
                    cbor_host::bytes(&p.identity.identity_hash),
                    cbor_host::bytes(&b.identity_hash),
                ]),
            ),
            ("threshold", Value::UInt(2)),
        ]);
        let token = Entity::make(
            "system/capability/token",
            Value::Map(vec![
                (Key::Text("granter".into()), granter),
                (
                    Key::Text("grantee".into()),
                    cbor_host::bytes(&p.identity.identity_hash),
                ),
                (
                    Key::Text("grants".into()),
                    Value::Array(one_grant(
                        &["system/validate/echo"],
                        &["system/handler/system/validate/echo"],
                        &["echo"],
                        None,
                    )),
                ),
                (Key::Text("created_at".into()), Value::UInt(0)),
            ]),
        );
        let sig_local = p.identity.sign_entity(&token);
        let sig_b = b.sign_entity(&token);
        let inc = vec![
            p.identity.peer_entity.clone(),
            b.peer_entity.clone(),
            sig_local,
            sig_b,
        ];
        (token, inc)
    }

    #[test]
    fn pd2_quorum_root_is_refused_in_the_target_frame() {
        let p = local(7);
        let b = remote(9);
        let (token, inc) = quorum_root(&p, &b);
        let env = bundle(inc);

        // (a) THE ANTECEDENT — the SAME quorum DOES verify in the LOCAL frame. Without it
        // the refusal below is indistinguishable from "refuses everything", and a blanket
        // "refuse any multi-sig" would pass. Measured twice in the cohort: with the guard
        // subsumed by something else, PLANTING IT AWAY REDDENED NOTHING.
        assert!(
            p.verify_chain_rooted_at(&env, &token, &p.local_peer),
            "§5.5's multi-signature branch accepts a root when the frame peer is among the \
             signers and has signed — that is its original, LOCAL-frame purpose"
        );

        // (b) THE RULE — the same quorum rooted at the TARGET is refused OUTRIGHT, and the
        // quorum validation is not run at all. §1.4 (0.8.2.19): "*Minted by the target*
        // means the target SOLELY minted it… A K-of-N root is a GROUP's authority: its
        // co-signers authorized it too."
        //
        // ⛔ DELETE `root_peer == self.local_peer` IN `push_chain_facts` AND THIS LINE MUST
        // GO RED. That is the only verification this rule has.
        assert!(
            !p.verify_chain_rooted_at(&env, &token, &b.peer_id),
            "a K-of-2 root merely INCLUDING the target must not pass the root check"
        );

        // …and therefore it relaxes NOTHING — the pair's first element, which is the half a
        // single boolean verdict cannot report.
        let (relaxed, _) = p.target_minted_peers_relaxation(&env, &b.peer_id, &token);
        assert!(!relaxed, "relaxTo == none for a quorum-rooted credential");

        // The gate's own verdict on that input: refused.
        assert!(!gate(&p, &b.peer_id, "system/validate/echo", "echo", None));
    }

    #[test]
    fn pd2_single_sig_target_minted_credential_does_relax() {
        // (c) THE ACCEPTANCE CASE. §1.4 names the failure this catches: "An implementation
        // that passes its own peer id on this path has an arm that LOOKS IMPLEMENTED AND
        // DENIES EVERYTHING: it satisfies the refusal case and fails the acceptance case,
        // which is why a check set MUST discriminate both (§9.1)."
        let p = local(7);
        let b = remote(9);
        let (cred, sig) = target_minted(&b, &p);
        let env = bundle(vec![cred.clone(), b.peer_entity.clone(), sig]);
        assert!(p.verify_chain_rooted_at(&env, &cred, &b.peer_id));
        let (relaxed, scope) = p.target_minted_peers_relaxation(&env, &b.peer_id, &cred);
        assert!(relaxed);
        // ABSENT `peers` resolves to the GRANTER — the target — not to the dispatcher.
        // §1.4 (0.8.2.18): read in the dispatcher's frame instead, "the arm refuses every
        // credential it exists to accept, a target-minted grant ordinarily carrying no
        // `peers` field at all."
        assert_eq!(scope.incl, vec![b.peer_id.clone()]);
        assert!(gate(
            &p,
            &b.peer_id,
            "system/validate/echo",
            "echo",
            Some(&scope)
        ));
    }

    #[test]
    fn pd2_a_credential_minted_by_a_third_peer_relaxes_nothing() {
        // (d) THE ROOT-GRANTER REFUSAL — R7's root-trust test itself. A credential minted
        // by a THIRD peer C, naming us as grantee, with no `peers` scope, presented for a
        // sub-dispatch to B. Clause 5's absent-`peers` default reads as "the target", so
        // nothing downstream of clause 2 stops it: if the root's granter is not checked
        // against the frame peer, ANY peer can mint a reentry credential FOR ANY TARGET.
        //
        // ⛔ PLANTED 2026-10-25: with the `root_granter_ok` conjunct dropped from
        // `push_chain_facts`, all 26 earlier `pd2_` cases and all 83 lib tests stayed
        // green — the acceptance case (c) passes, the quorum case (b) never reaches the
        // single-sig arm, and every other fixture is target-minted. This case is the one
        // that reddens.
        let p = local(7);
        let b = remote(9);
        let c = remote(11);
        let m = mint_token(
            &c,
            &p.identity.identity_hash,
            None,
            one_grant(
                &["system/validate/echo"],
                &["system/handler/system/validate/echo"],
                &["echo"],
                None,
            ),
        );
        let env = bundle(vec![
            m.token.clone(),
            c.peer_entity.clone(),
            b.peer_entity.clone(),
            m.signature,
        ]);
        // THE ANTECEDENT — the chain is otherwise sound: rooted at its real minter it
        // verifies, so the refusal below is the root-granter test and nothing else.
        assert!(p.verify_chain_rooted_at(&env, &m.token, &c.peer_id));
        assert!(
            !p.verify_chain_rooted_at(&env, &m.token, &b.peer_id),
            "a root minted by C must not verify in the target B's frame"
        );
        let (relaxed, _) = p.target_minted_peers_relaxation(&env, &b.peer_id, &m.token);
        assert!(!relaxed, "a third-party mint relaxes nothing");
        assert!(!gate(&p, &b.peer_id, "system/validate/echo", "echo", None));
    }

    // ── R9 — the relaxation ladder, fail-closed on every clause ────────────────

    #[test]
    fn pd2_a_self_targeted_credential_relaxes_nothing() {
        // ⭐ CLAUSE 1 IS OBSERVABLE ONLY WITH A **SELF-MINTED** CREDENTIAL. With a
        // foreign-minted fixture and target == local, the root frame is local too, so
        // §5.5's ordinary root-trust rule already refuses the chain and clause 2 fires —
        // the test would pass with clause 1 deleted.
        let p = local(7);
        let m = mint_token(
            &p.identity,
            &p.identity.identity_hash,
            None,
            one_grant(&["*"], &["*"], &["*"], None),
        );
        let env = bundle(vec![
            m.token.clone(),
            p.identity.peer_entity.clone(),
            m.signature,
        ]);
        // The chain genuinely verifies in this frame, so the refusal below is clause 1's
        // and nothing else's.
        assert!(p.verify_chain_rooted_at(&env, &m.token, &p.local_peer));
        let (relaxed, _) = p.target_minted_peers_relaxation(&env, &p.local_peer, &m.token);
        assert!(
            !relaxed,
            "nothing to relax when the target IS us — treating a self-targeted credential \
             as a relaxation makes the exemption reachable with no foreign mint at all"
        );
    }

    #[test]
    fn pd2_a_credential_granted_to_someone_else_relaxes_nothing() {
        // Clause 4: §1.4's Presented arm is "a capability minted BY THE TARGET PEER, naming
        // THIS PEER as `grantee`".
        let p = local(7);
        let b = remote(9);
        let c = remote(11);
        let m = mint_token(
            &b,
            &c.identity_hash,
            None,
            one_grant(&["system/validate/echo"], &["*"], &["echo"], None),
        );
        let env = bundle(vec![
            m.token.clone(),
            b.peer_entity.clone(),
            c.peer_entity.clone(),
            m.signature,
        ]);
        // The chain itself is fine — only the grantee is wrong.
        assert!(p.verify_chain_rooted_at(&env, &m.token, &b.peer_id));
        let (relaxed, _) = p.target_minted_peers_relaxation(&env, &b.peer_id, &m.token);
        assert!(!relaxed);
    }

    #[test]
    fn pd2_a_credential_whose_signature_does_not_verify_relaxes_nothing() {
        // …and it is NOT an error. §1.4: "A credential failing any of these is not presented
        // authority, and the sub-dispatch is decided on the handler's grant alone,
        // unrelaxed." An arm that turned a bad credential into a refusal would make a
        // FORGED credential more powerful than no credential at all.
        let p = local(7);
        let b = remote(9);
        let c = remote(11);
        let (cred, _good_sig) = target_minted(&b, &p);
        // A signature over the right target by the WRONG signer.
        let bad_sig = c.sign_entity(&cred);
        let env = bundle(vec![
            cred.clone(),
            b.peer_entity.clone(),
            c.peer_entity.clone(),
            bad_sig,
        ]);
        let (relaxed, _) = p.target_minted_peers_relaxation(&env, &b.peer_id, &cred);
        assert!(!relaxed);
        // The ambient verdict stands unchanged: refused by the handler's grant, not faulted.
        assert!(!gate(&p, &b.peer_id, "system/validate/echo", "echo", None));
    }

    // ── R6 — the merged bundle, and the negative a grep cannot substitute for ──

    #[test]
    fn pd2_bundle_without_the_cap_signature_relaxes_nothing() {
        // §5.5 resolves chain links out of `included` BY HASH. A verifier handed the bare
        // envelope cannot resolve a single link, so every credential reads as invalid and
        // the LEGITIMATE reentry is refused — which is why the bundle must be merged, and
        // why the only sound check is the pair: it resolves out of the merged map, and it
        // stops resolving when a member is removed.
        let p = local(7);
        let b = remote(9);
        let (cred, sig) = target_minted(&b, &p);
        let complete = bundle(vec![cred.clone(), b.peer_entity.clone(), sig]);
        assert!(
            p.target_minted_peers_relaxation(&complete, &b.peer_id, &cred)
                .0
        );
        let no_sig = bundle(vec![cred.clone(), b.peer_entity.clone()]);
        assert!(
            !p.target_minted_peers_relaxation(&no_sig, &b.peer_id, &cred)
                .0,
            "drop the cap signature and the chain MUST become unverifiable"
        );
        let no_granter = bundle(vec![cred.clone()]);
        assert!(
            !p.target_minted_peers_relaxation(&no_granter, &b.peer_id, &cred)
                .0,
            "drop the granter identity and the root granter cannot be resolved"
        );
    }

    // ── R1 + R2 + R5 + R11 + R12 + R13 — the handler body, end to end ──────────

    #[test]
    fn pd2_presented_arm_reaches_the_seam_through_the_plural_carriers() {
        // One test for the whole in-band path: the PLURAL carriers parsed (R1), the triple
        // counted as complete (R2), the bundle merged out of `params` (R6), the own grant
        // resolved from the ABSOLUTE pattern (R4/R5), `target_peer` read off the uri (R11),
        // and the gate ALLOWED — observable as the stub seam's 504 rather than a 403.
        let p = local(7);
        let b = remote(9);
        let (cred, sig) = target_minted(&b, &p);
        let mut conn = conn_with_seam(&b.peer_id);
        let target = format!("entity://{}/system/validate/echo", b.peer_id);
        let pr = params(&target, "echo", Some((&cred, &b.peer_entity, &sig)));
        let (status, code) = drive(&p, &mut conn, pr);
        assert_eq!(
            (status, code.as_str()),
            (504, "outbound_no_response"),
            "the gate must ALLOW the legitimate target-minted reentry — a 403 here is R14's \
             empty-grant failure mode and a 400 is R1 failing to read the plural carriers"
        );
    }

    #[test]
    fn pd2_bypass_on_the_wire_is_403_capability_denied() {
        // R13: the SAME valid credential, an operation the handler's own grant does not
        // cover. The refusal is an AUTHORIZATION verdict — never 503 `no_outbound_seam`,
        // which would launder it into a route fault and make the ambient and presented
        // branches disagree about what the same gate decided.
        let p = local(7);
        let b = remote(9);
        let (cred, sig) = target_minted(&b, &p);
        let mut conn = conn_with_seam(&b.peer_id);
        let target = format!("entity://{}/system/validate/echo", b.peer_id);
        let pr = params(&target, "put", Some((&cred, &b.peer_entity, &sig)));
        assert_eq!(drive(&p, &mut conn, pr), (403, "capability_denied".into()));
    }

    #[test]
    fn pd2_peer_relative_target_falls_back_to_the_connection_remote() {
        // R11: on a PEER-RELATIVE uri there is no peer in the string, so
        // `extract_peer` answers the LOCAL peer and Dimension 4 would pass VACUOUSLY on the
        // default {include: [local]} — "the exemption would then never be exercised and a
        // BYPASS WOULD READ AS A COMPOSE." With the fallback, the refusal arms still fire.
        let p = local(7);
        let b = remote(9);
        let (cred, sig) = target_minted(&b, &p);
        let mut conn = conn_with_seam(&b.peer_id);
        // Peer-relative target + an operation the grant does not cover: must still refuse.
        let pr = params(
            "system/validate/echo",
            "put",
            Some((&cred, &b.peer_entity, &sig)),
        );
        assert_eq!(
            drive(&p, &mut conn, pr),
            (403, "capability_denied".into()),
            "without the connection-remote fallback this input allows everything"
        );
        // And the covered operation on the same peer-relative target still ALLOWS, so the
        // fallback is not simply denying the whole spelling.
        let pr = params(
            "system/validate/echo",
            "echo",
            Some((&cred, &b.peer_entity, &sig)),
        );
        assert_eq!(
            drive(&p, &mut conn, pr),
            (504, "outbound_no_response".into())
        );
    }

    #[test]
    fn pd2_absent_own_grant_refuses_with_403_not_503() {
        // R5: §6.8 "a handler with no valid grant does not run" — and it MUST NOT fall back
        // to the caller's capability, which is the substitution §6.8 forbids. A 503 here
        // would say "no route" about an authority decision.
        let p = local(7);
        let b = remote(9);
        let (cred, sig) = target_minted(&b, &p);
        p.store
            .unbind(&grant_path_for(&p.local_peer, OUTBOUND_PATTERN));
        let mut conn = conn_with_seam(&b.peer_id);
        let target = format!("entity://{}/system/validate/echo", b.peer_id);
        let pr = params(&target, "echo", Some((&cred, &b.peer_entity, &sig)));
        assert_eq!(drive(&p, &mut conn, pr), (403, "capability_denied".into()));
    }

    #[test]
    fn pd2_partial_credential_triple_is_400_invalid_params() {
        // R2: 3 -> presented, 0 -> ambient, 1 or 2 -> 400. A PARTIAL credential is
        // MALFORMED, not ambient: reading it as ambient would silently downgrade the
        // caller's intent, and reading it as presented would verify a chain with no
        // signature. Nothing in the pinned 778-check set drives this input.
        let p = local(7);
        let b = remote(9);
        let (cred, _sig) = target_minted(&b, &p);
        let mut conn = conn_with_seam(&b.peer_id);
        let target = format!("entity://{}/system/validate/echo", b.peer_id);

        // credential alone (1 of 3)
        let mut kv: Vec<(&str, Value)> = vec![
            ("target", cbor_host::text(&target)),
            ("operation", cbor_host::text("echo")),
            ("value", Value::Map(vec![])),
            ("reentry_capability", cred.to_cbor()),
        ];
        let pr = Entity::make("primitive/any", cbor_host::map(kv.clone()));
        assert_eq!(drive(&p, &mut conn, pr), (400, "invalid_params".into()));

        // credential + granters, no signatures (2 of 3)
        kv.push((
            "reentry_granters",
            Value::Array(vec![b.peer_entity.to_cbor()]),
        ));
        let pr = Entity::make("primitive/any", cbor_host::map(kv));
        assert_eq!(drive(&p, &mut conn, pr), (400, "invalid_params".into()));

        // AN EMPTY ARRAY COUNTS AS ABSENT, so an empty granters list is partial, not
        // present — and not a chain verified against nothing.
        let pr = Entity::make(
            "primitive/any",
            cbor_host::map(vec![
                ("target", cbor_host::text(&target)),
                ("operation", cbor_host::text("echo")),
                ("value", Value::Map(vec![])),
                ("reentry_capability", cred.to_cbor()),
                ("reentry_granters", Value::Array(vec![])),
                ("reentry_cap_signatures", Value::Array(vec![])),
            ]),
        );
        assert_eq!(drive(&p, &mut conn, pr), (400, "invalid_params".into()));
    }

    #[test]
    fn pd2_a_malformed_member_makes_the_whole_carrier_absent() {
        // R1: "an array whose members do not all decode is reported as ABSENT, never as a
        // silently shorter list."
        //
        // ⭐ THE DISCRIMINATOR IS ONE GOOD MEMBER PLUS ONE BAD ONE. With a single malformed
        // member both readings answer the empty list and the test says nothing; with
        // [good, bad] the shorter-list reading answers [good] — a complete triple, which
        // would verify a chain against a granter set the caller did not send.
        let p = local(7);
        let b = remote(9);
        let (cred, sig) = target_minted(&b, &p);
        let bad = Value::Map(vec![
            (Key::Text("type".into()), cbor_host::text("system/peer")),
            (Key::Text("data".into()), Value::Map(vec![])),
            (
                Key::Text("content_hash".into()),
                cbor_host::bytes(&[0xffu8; 33]),
            ),
        ]);
        let pr = Entity::make(
            "primitive/any",
            cbor_host::map(vec![
                (
                    "target",
                    cbor_host::text(&format!("entity://{}/system/validate/echo", b.peer_id)),
                ),
                ("operation", cbor_host::text("echo")),
                ("value", Value::Map(vec![])),
                ("reentry_capability", cred.to_cbor()),
                (
                    "reentry_granters",
                    Value::Array(vec![b.peer_entity.to_cbor(), bad]),
                ),
                ("reentry_cap_signatures", Value::Array(vec![sig.to_cbor()])),
            ]),
        );
        let mut conn = conn_with_seam(&b.peer_id);
        assert_eq!(
            drive(&p, &mut conn, pr),
            (400, "invalid_params".into()),
            "a shorter-list reading would make this a COMPLETE triple and take the \
             presented arm"
        );
    }

    #[test]
    fn pd2_value_missing_is_its_own_400() {
        // §7a.1: `value` missing is a separate 400 from the all-or-none arm.
        let p = local(7);
        let b = remote(9);
        let mut conn = conn_with_seam(&b.peer_id);
        let pr = Entity::make(
            "primitive/any",
            cbor_host::map(vec![
                ("target", cbor_host::text("system/validate/echo")),
                ("operation", cbor_host::text("echo")),
            ]),
        );
        assert_eq!(drive(&p, &mut conn, pr), (400, "invalid_params".into()));
    }
}
