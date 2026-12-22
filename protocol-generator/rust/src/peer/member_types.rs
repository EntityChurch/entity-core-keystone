//! §5.2's member-types step (core 0.8.4.11): every member §3.2 declares for
//! `system/protocol/execute`, where present, has its declared type — judged through
//! every type the declaration names (`resource`, `bounds`, `deliver_to`), stopping at
//! `params.data`, which is the handler's. `params` is a `core/entity` whose
//! `content_hash` binds it. A member §3.2 does not declare is open content (§2.10).
//!
//! It runs on every EXECUTE before signature and authority (§4.7 step 1a on a connect
//! operation too). A failure is `400 invalid_request`, naming the envelope (§3.3); a
//! well-typed `params` under a format this peer does not run is then `400
//! unsupported_content_hash_format` (core `-L`, 0.8.4.14).

use crate::value::Value;

use super::model::{self, classify_hash, Entity, HashClass};

fn is_text(v: &Value) -> bool {
    matches!(v, Value::Text(_))
}

fn is_non_empty_text(v: &Value) -> bool {
    matches!(v, Value::Text(s) if !s.is_empty())
}

fn is_uint(v: &Value) -> bool {
    matches!(v, Value::UInt(_))
}

fn hash_decodes(v: &Value) -> bool {
    matches!(v, Value::Bytes(b) if classify_hash(b) != HashClass::Malformed)
}

/// A `system/hash` that decodes, at its format's width where this peer runs the format.
fn hash_decodes_at_width(v: &Value) -> bool {
    matches!(v, Value::Bytes(b) if matches!(classify_hash(b), HashClass::Ok | HashClass::Unrun))
}

fn is_text_list(v: &Value) -> bool {
    matches!(v, Value::Array(a) if a.iter().all(is_text))
}

type Check = fn(&Value) -> bool;

fn record_typed(v: &Value, fields: &[(&str, Check)], required: &[&str]) -> bool {
    if !matches!(v, Value::Map(_)) {
        return false;
    }
    if required.iter().any(|r| model::map_get(v, r).is_none()) {
        return false;
    }
    fields
        .iter()
        .all(|(k, typed)| model::map_get(v, k).is_none_or(typed))
}

fn resource_target_typed(v: &Value) -> bool {
    record_typed(v, &[("targets", is_text_list), ("exclude", is_text_list)], &["targets"])
        // §3.2: "MUST contain at least one entry"
        && matches!(model::map_get(v, "targets"), Some(Value::Array(a)) if !a.is_empty())
}

fn bounds_typed(v: &Value) -> bool {
    record_typed(
        v,
        &[
            ("ttl", is_uint),
            ("budget", is_uint),
            ("chain_id", is_text),
            ("parent_chain_id", is_text),
            ("cascade_depth", is_uint),
            ("chain_depth", is_uint),
            ("visited", is_text_list),
        ],
        &[],
    )
}

fn delivery_spec_typed(v: &Value) -> bool {
    record_typed(v, &[("uri", is_text), ("operation", is_text)], &["uri"])
}

/// `params` is a `core/entity` whose `content_hash` DECODES (§5.2: "a `content_hash` that
/// does not decode"; a format this peer runs at the wrong width is malformed, §4.11).
/// Whether it BINDS is [`params_binding_refusal`]'s, after every member is typed.
fn params_entity_typed(v: &Value) -> bool {
    record_typed(
        v,
        &[("type", is_text), ("content_hash", hash_decodes_at_width)],
        &["type", "data", "content_hash"],
    )
}

/// §5.2 *How deep member types goes* (core `-L`, 0.8.4.14): a typed `params` under a format
/// this peer does not run is `unsupported_content_hash_format`, never a hash that does not
/// bind; under one it runs, a hash that does not bind is `invalid_request`. BEFORE (until
/// 2026-12-10): the binding was part of the type test, so an unrun format answered
/// `invalid_request`.
fn params_binding_refusal(v: &Value) -> Option<&'static str> {
    if matches!(model::map_get(v, "content_hash"), Some(Value::Bytes(b)) if classify_hash(b) == HashClass::Unrun) {
        return Some("unsupported_content_hash_format");
    }
    match model::entity_of_cbor(v) {
        Ok(_) => None,
        Err(_) => Some("invalid_request"),
    }
}

/// §3.2 (0.8.4.11): `request_id`, `uri`, `operation` and `params` are not optional on any
/// EXECUTE, a connect operation's included; member types judges presence first.
pub const EXECUTE_REQUIRED_MEMBERS: &[&str] = &["request_id", "uri", "operation", "params"];

const EXECUTE_MEMBER_TYPES: &[(&str, Check)] = &[
    ("request_id", is_non_empty_text), // primitive/string, "any non-empty string"
    ("uri", is_text),                  // system/tree/path
    ("operation", is_text),            // primitive/string
    ("resource", resource_target_typed), // system/protocol/resource-target
    ("params", params_entity_typed),   // core/entity, its content_hash binding
    ("bounds", bounds_typed),          // system/bounds
    ("deliver_to", delivery_spec_typed), // system/delivery-spec
    ("author", hash_decodes),          // system/hash
    ("capability", hash_decodes),      // system/hash
    ("audience", is_text),             // system/peer-id
    ("expires_at", is_uint),           // primitive/uint
    // core 0.8.4.11 §3.2 declares `deliver_token: system/hash` (EXTENSION-INBOX's meaning); a
    // §3.2 member, so member types judges it ahead of the signature (-C Am. 9 row 66, oracle
    // `session_amend_d9_extension_member_not_core_typed`). BEFORE (until 2026-12-21): absent
    // from this table, so `deliver_token: 5` under a forged signature answered 401.
    ("deliver_token", hash_decodes),   // system/hash
];

pub fn execute_fields_typed(exec: &Entity) -> bool {
    if !matches!(exec.data, Value::Map(_)) {
        return false;
    }
    // §3.2 / §5.2 (0.8.4.11): an absent required member is `400 invalid_request`. BEFORE
    // (until 2026-12-10): absent members were not judged here, and an EXECUTE with no
    // `params` reached dispatch.
    if EXECUTE_REQUIRED_MEMBERS.iter().any(|k| exec.field(k).is_none()) {
        return false;
    }
    EXECUTE_MEMBER_TYPES
        .iter()
        .all(|(k, typed)| exec.field(k).is_none_or(typed))
}

/// The code member types answers (`400`), or `None`: every member typed first (malformed
/// wins: `invalid_request`), then `params`' binding ([`params_binding_refusal`]).
pub fn member_types_refusal(exec: &Entity) -> Option<&'static str> {
    if !execute_fields_typed(exec) {
        return Some("invalid_request");
    }
    params_binding_refusal(exec.field("params")?)
}

#[cfg(test)]
mod tests {
    //! §3.2 / §5.2 member types at 0.8.4.11 (required members) and 0.8.4.14 (core `-L`:
    //! `params` under an unrun format). Each rule shown red with its fix removed.
    use super::*;
    use crate::value::Key;

    fn exec_with(fields: Vec<(&str, Value)>) -> Entity {
        Entity::make("system/protocol/execute", model::map(fields))
    }

    fn params_any() -> Value {
        Entity::make("primitive/any", Value::Map(vec![])).to_cbor()
    }

    fn all_present() -> Vec<(&'static str, Value)> {
        vec![
            ("request_id", model::text("r1")),
            ("uri", model::text("system/tree")),
            ("operation", model::text("get")),
            ("params", params_any()),
        ]
    }

    /// `params` whose content_hash is `hash` (the entity otherwise well-formed).
    fn params_hashed(hash: Vec<u8>) -> Value {
        let e = Entity::make("primitive/any", Value::Map(vec![]));
        Value::Map(vec![
            (Key::Text("type".into()), model::text(&e.typ)),
            (Key::Text("data".into()), e.data.clone()),
            (Key::Text("content_hash".into()), Value::Bytes(hash)),
        ])
    }

    fn with(mut f: Vec<(&'static str, Value)>, k: &'static str, v: Value) -> Vec<(&'static str, Value)> {
        f.retain(|(n, _)| *n != k);
        f.push((k, v));
        f
    }

    #[test]
    fn control_all_required_members_present() {
        assert_eq!(member_types_refusal(&exec_with(all_present())), None);
    }

    /// §3.2 (0.8.4.11): `request_id`, `uri`, `operation` and `params` are not optional.
    #[test]
    fn an_absent_required_member_fails_member_types() {
        for m in EXECUTE_REQUIRED_MEMBERS {
            let mut f = all_present();
            f.retain(|(n, _)| n != m);
            assert_eq!(member_types_refusal(&exec_with(f)), Some("invalid_request"), "absent {m}");
        }
    }

    /// core -L (§5.2 *How deep member types goes*): a typed `params` under a format this
    /// peer does not run is `unsupported_content_hash_format`, never `invalid_request`.
    #[test]
    fn params_under_an_unrun_format_is_unsupported_content_hash_format() {
        let mut unrun = vec![0x11];
        unrun.extend_from_slice(&[0xAB; 32]);
        let f = with(all_present(), "params", params_hashed(unrun.clone()));
        assert_eq!(member_types_refusal(&exec_with(f)), Some("unsupported_content_hash_format"));
        // Malformed WINS: another member mistyped, the same params, is invalid_request.
        let f = with(with(all_present(), "params", params_hashed(unrun)), "uri", Value::UInt(7));
        assert_eq!(member_types_refusal(&exec_with(f)), Some("invalid_request"));
    }

    /// The other arms of `params`' hash, each `invalid_request`: under the format this peer
    /// runs and not binding; at the wrong width; not decoding; a ten-byte varint (§7.3).
    #[test]
    fn params_hash_malformed_or_not_binding_is_invalid_request() {
        let mut wrong = vec![0x00];
        wrong.extend_from_slice(&[0x01; 32]);
        let mut ten = vec![0x80; 9];
        ten.push(0x01);
        ten.extend_from_slice(&[0xAB; 32]);
        for (why, h) in [
            ("does not bind", wrong),
            ("wrong width", vec![0x00; 20]),
            ("does not decode", vec![0x80]),
            ("ten-byte varint format code", ten),
        ] {
            let f = with(all_present(), "params", params_hashed(h));
            assert_eq!(member_types_refusal(&exec_with(f)), Some("invalid_request"), "{why}");
        }
    }
}
