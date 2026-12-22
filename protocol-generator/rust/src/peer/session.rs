//! The session above the channel (core 0.8.4.11 §3.8, §4.1, §4.6, §4.7): the responder's
//! first frame, the initiator's `authenticate`, and the session proofs both carry.
//!
//! A session proof is a `system/protocol/connect/session-proof` entity
//! `{role, peer_id, binding, channel, declarations}` signed by its peer's identity key
//! over its content hash; it travels in `included` beside the signer's `system/peer` and
//! the `system/signature` (§4.6). `declarations` is the content hash of the declaration
//! it is sent with — the responder's `hello` or the initiator's `authenticate` params.

use crate::value::Value;

use super::capability::VALIDITY_SKEW_MS;
use super::core::now_ms;
use super::identity::{self, Identity};
use super::model::{self, Entity, Envelope};

pub const PROOF_TYPE: &str = "system/protocol/connect/session-proof";
pub const HELLO_TYPE: &str = "system/protocol/connect/hello";
pub const AUTH_TYPE: &str = "system/protocol/connect/authenticate";
pub const PROTOCOL: &str = "entity-core/1.0";
pub const HASH_FORMAT: &str = "ecfv1-sha256";
pub const KEY_TYPE: &str = "ed25519";

/// The proof and its signature (§4.6).
pub fn session_proof(
    id: &Identity,
    role: &str,
    binding: &[u8],
    channel: &str,
    declarations: &Entity,
) -> (Entity, Entity) {
    let proof = Entity::make(
        PROOF_TYPE,
        model::map(vec![
            ("role", model::text(role)),
            ("peer_id", model::text(&id.peer_id)),
            ("binding", model::bytes(binding)),
            ("channel", model::text(channel)),
            ("declarations", model::bytes(&declarations.hash)),
        ]),
    );
    let sig = id.sign_entity(&proof);
    (proof, sig)
}

/// §4.1: the responder's first frame — root its `hello`, `included` its `system/peer`,
/// its `session-proof` (role `responder`) and the signature. The hello publishes this
/// verifier's skew `S` (§5.5, `skew_ms`).
pub fn responder_first_frame(id: &Identity, binding: &[u8], channel: &str) -> Envelope {
    let hello = Entity::make(
        HELLO_TYPE,
        model::map(vec![
            ("peer_id", model::text(&id.peer_id)),
            ("protocols", model::text_array(&[PROTOCOL])),
            ("timestamp", Value::UInt(now_ms())),
            ("hash_formats", model::text_array(&[HASH_FORMAT])),
            ("key_types", model::text_array(&[KEY_TYPE])),
            ("skew_ms", Value::UInt(VALIDITY_SKEW_MS)),
        ]),
    );
    let (proof, sig) = session_proof(id, "responder", binding, channel, &hello);
    Envelope::with_included(hello, vec![id.peer_entity.clone(), proof, sig])
}

/// The initiator's `authenticate` params (§3.8).
pub fn authenticate_params(id: &Identity) -> Entity {
    authenticate_params_granting(id, None)
}

/// [`authenticate_params`] carrying `grant` (§3.8, §4.4 *"A serving peer that dials sends
/// `grant`"*): the hash of the token the dialer minted for the responder; the token and its
/// signature ride in `included`.
pub fn authenticate_params_granting(id: &Identity, grant_token: Option<&[u8]>) -> Entity {
    let mut fields = vec![
        ("peer_id", model::text(&id.peer_id)),
        ("public_key", model::bytes(&id.public_key)),
        ("key_type", model::text(KEY_TYPE)),
        ("protocols", model::text_array(&[PROTOCOL])),
        ("timestamp", Value::UInt(now_ms())),
        ("hash_formats", model::text_array(&[HASH_FORMAT])),
        ("key_types", model::text_array(&[KEY_TYPE])),
    ];
    if let Some(t) = grant_token {
        fields.push(("grant", model::map(vec![("token", model::bytes(t))])));
    }
    Entity::make(AUTH_TYPE, model::map(fields))
}

pub fn proofs_in(env: &Envelope) -> Vec<&Entity> {
    env.included.values().filter(|e| e.typ == PROOF_TYPE).collect()
}

/// Some `system/signature` in `included` targets the proof, names `peer_entity` as
/// `signer`, and verifies against its key (`signature_verifies`, §5.2).
fn signature_verifies(proof: &Entity, peer_entity: &Entity, env: &Envelope) -> bool {
    env.included.values().any(|e| {
        e.typ == "system/signature"
            && e.bytes_field("target") == Some(proof.hash.as_slice())
            && e.bytes_field("signer") == Some(peer_entity.hash.as_slice())
            && identity::verify_signature(e, peer_entity)
    })
}

/// §4.6 step 2 against `authenticate.public_key`: the signer is the content hash of the
/// identity built from `{public_key, key_type}`.
pub fn proof_signed_by_key(proof: &Entity, public_key: &[u8], env: &Envelope) -> bool {
    signature_verifies(proof, &identity::peer_entity_of_pubkey(public_key), env)
}

/// Whether `pid` is a peer-id in its canonical form (`is_canonical_peer_id`, §5.2).
pub fn is_canonical_peer_id(pid: &str) -> bool {
    match crate::peer_id::parse(pid) {
        Ok(p) => crate::peer_id::format(p.key_type, p.hash_type, &p.digest) == pid,
        Err(_) => false,
    }
}

/// §4.7 — the initiator authenticates the responder from its first frame before it
/// identifies itself. Returns the identity entity the session records as its peer.
/// `dialed` `None` is a discovery dial: the caller accepts the received `peer_id`.
/// Any failure ends the session with no byte.
pub fn check_responder_first_frame(
    env: &Envelope,
    binding: &[u8],
    channel: &str,
    dialed: Option<&str>,
) -> Result<Entity, &'static str> {
    let hello = &env.root;
    if hello.typ != HELLO_TYPE {
        return Err("root is not a hello");
    }
    let proofs = proofs_in(env);
    if proofs.len() != 1 {
        return Err("not exactly one session-proof");
    }
    let proof = proofs[0];
    let pid = match proof.text_field("peer_id") {
        Some(p) if !p.is_empty() && dialed.is_none_or(|d| d == p) => p,
        _ => return Err("proof names another peer"),
    };
    // One candidate must satisfy all three: the floor-hash identity entity that derives
    // pid with a key type we verify, and a signature over the proof by THAT entity.
    let candidate = env.included.values().find(|e| {
        if e.typ != "system/peer" || e.text_field("key_type") != Some(KEY_TYPE) {
            return false;
        }
        let Some(pk) = e.bytes_field("public_key") else { return false };
        identity::peer_entity_of_pubkey(pk).hash == e.hash
            && identity::peer_id_of_pubkey(pk) == pid
            && signature_verifies(proof, e, env)
    });
    let Some(candidate) = candidate else {
        return Err("no identity entity both derives the peer and signs the proof");
    };
    if proof.text_field("role") != Some("responder")
        || proof.bytes_field("binding") != Some(binding)
        || proof.text_field("channel") != Some(channel)
        || proof.bytes_field("declarations") != Some(hello.hash.as_slice())
    {
        return Err("proof does not bind this session");
    }
    if hello.text_field("peer_id") != Some(pid) || !is_canonical_peer_id(pid) {
        return Err("hello names another peer, or not canonically");
    }
    let protos_ok = matches!(hello.field("protocols"), Some(Value::Array(a))
        if a.iter().all(|v| matches!(v, Value::Text(_))));
    if !protos_ok || hello.uint_field("timestamp").is_none() {
        return Err("hello lacks a required member");
    }
    Ok(candidate.clone())
}
