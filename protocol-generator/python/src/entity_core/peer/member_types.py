"""§5.2's member-types step (ENTITY-CORE-PROTOCOL 0.8.4.11): every member §3.2 declares
for ``system/protocol/execute``, where present, has its declared type — judged through
every type the declaration names (``resource``, ``bounds``, ``deliver_to``), stopping at
``params.data``, which is the handler's. ``params`` is a ``core/entity`` whose
``content_hash`` binds it. A member §3.2 does not declare is open content (§2.10).

It runs on every EXECUTE before signature and authority (§4.7 step 1a on a connect
operation too). A failure is ``400 invalid_request``, naming the envelope (§3.3).

Translated from the M1 ``go`` peer's ``member_types.go``.
"""

from __future__ import annotations

from typing import Any, Callable

from .model import HASH_MALFORMED, HASH_OK, HASH_UNRUN, BadEntityError, Entity, classify_hash, entity_of_cbor

UINT64_MAX = (1 << 64) - 1


def _is_text(v: Any) -> bool:
    return isinstance(v, str)


def _is_non_empty_text(v: Any) -> bool:
    return isinstance(v, str) and v != ""


def _is_uint(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= UINT64_MAX


def _hash_decodes(v: Any) -> bool:
    return isinstance(v, (bytes, bytearray)) and classify_hash(v) != HASH_MALFORMED


def _is_text_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _record_typed(v: Any, fields: dict[str, Callable[[Any], bool]], *required: str) -> bool:
    if not isinstance(v, dict):
        return False
    if any(r not in v for r in required):
        return False
    return all(typed(v[k]) for k, typed in fields.items() if k in v)


def _resource_target_typed(v: Any) -> bool:
    if not _record_typed(v, {"targets": _is_text_list, "exclude": _is_text_list}, "targets"):
        return False
    return len(v["targets"]) > 0  # §3.2: "MUST contain at least one entry"


def _bounds_typed(v: Any) -> bool:
    return _record_typed(v, {
        "ttl": _is_uint, "budget": _is_uint, "chain_id": _is_text, "parent_chain_id": _is_text,
        "cascade_depth": _is_uint, "chain_depth": _is_uint, "visited": _is_text_list,
    })


def _delivery_spec_typed(v: Any) -> bool:
    return _record_typed(v, {"uri": _is_text, "operation": _is_text}, "uri")


def _params_entity_typed(v: Any) -> bool:
    """`params` is a core/entity whose `content_hash` DECODES (§5.2: "a `content_hash` that
    does not decode included"; a format this peer runs at the wrong width is malformed,
    §4.11). Whether it BINDS is :func:`params_binding_refusal`'s, after every member typed."""
    return _record_typed(v, {"type": _is_text,
                             "content_hash": lambda x: classify_hash(x) in (HASH_OK, HASH_UNRUN)},
                         "type", "data", "content_hash")


def params_binding_refusal(v: Any) -> str | None:
    """§5.2 *How deep member types goes* (core -L L1, 0.8.4.14): a typed `params` under a
    format this peer does not run is `unsupported_content_hash_format`, never a hash that
    does not bind; under one it runs, a hash that does not bind is `invalid_request`."""
    if classify_hash(v["content_hash"]) == HASH_UNRUN:
        return "unsupported_content_hash_format"
    try:
        entity_of_cbor(v)
    except BadEntityError:
        return "invalid_request"
    return None


EXECUTE_REQUIRED_MEMBERS = ("request_id", "uri", "operation", "params")

EXECUTE_MEMBER_TYPES: dict[str, Callable[[Any], bool]] = {
    "request_id": _is_non_empty_text,      # primitive/string, "any non-empty string"
    "uri": _is_text,                       # system/tree/path
    "operation": _is_text,                 # primitive/string
    "resource": _resource_target_typed,    # system/protocol/resource-target
    "params": _params_entity_typed,        # core/entity, its content_hash binding
    "bounds": _bounds_typed,               # system/bounds
    "deliver_to": _delivery_spec_typed,    # system/delivery-spec
    "author": _hash_decodes,               # system/hash
    "capability": _hash_decodes,           # system/hash
    # core 0.8.4.11 §3.2 declares `deliver_token: system/hash`: a §3.2 member, judged ahead of
    # the signature (-C Am. 9 row 66). BEFORE (until 2026-12-21): absent here, so
    # `deliver_token: 5` under a forged signature answered 401.
    "deliver_token": _hash_decodes,        # system/hash
    "audience": _is_text,                  # system/peer-id
    "expires_at": _is_uint,                # primitive/uint
}


def execute_fields_typed(exec_e: Entity) -> bool:
    d = exec_e.data
    if not isinstance(d, dict):
        return False
    # §3.2 (0.8.4.11): request_id, uri, operation and params are not optional; member types
    # judges presence first (§5.2, the order's first step). An absent one is 400 invalid_request.
    if any(k not in d for k in EXECUTE_REQUIRED_MEMBERS):
        return False
    return all(typed(d[k]) for k, typed in EXECUTE_MEMBER_TYPES.items() if k in d)


def member_types_refusal(exec_e: Entity) -> str | None:
    """The code member types answers, or ``None``: every member typed first (malformed
    wins, `invalid_request`), then `params`' binding (:func:`params_binding_refusal`)."""
    if not execute_fields_typed(exec_e):
        return "invalid_request"
    return params_binding_refusal(exec_e.data["params"])
