//! §5.2's member-types step (core 0.8.4.11): every member §3.2 declares for
//! `system/protocol/execute`, where present, has its declared type — judged through
//! every type the declaration names (`resource`, `bounds`, `deliver_to`), stopping at
//! `params.data`, which is the handler's. `params` is a `core/entity` whose
//! `content_hash` binds it. A member §3.2 does not declare is open content (§2.10).
//!
//! It runs on every EXECUTE before signature and authority (§4.7 step 1a on a connect
//! operation too). A failure is `400 invalid_request`, naming the envelope (§3.3).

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

fn params_entity_typed(v: &Value) -> bool {
    record_typed(
        v,
        &[("type", is_text), ("content_hash", |x| matches!(x, Value::Bytes(_)))],
        &["type", "data", "content_hash"],
    ) && model::entity_of_cbor(v).is_ok()
}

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
];

pub fn execute_fields_typed(exec: &Entity) -> bool {
    if !matches!(exec.data, Value::Map(_)) {
        return false;
    }
    EXECUTE_MEMBER_TYPES
        .iter()
        .all(|(k, typed)| exec.field(k).is_none_or(typed))
}
