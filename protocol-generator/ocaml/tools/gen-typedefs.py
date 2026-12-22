"""Generate protocol-generator/ocaml/src/type_defs_data.ml -- the 54-type core floor (§9.5).

Each type is rendered from the shared shapes (test-vectors/type-registry/type-registry-shapes.json,
a harvest of go's registry) UNLESS it is in OVERRIDES, which replaces it WHOLE with this peer's
render of the specification's block. The corpus is a drift target, not the spec (its CHANGELOG,
2026-11-27): every type that has moved to the spec's block, or that the corpus predates, lives in
OVERRIDES, and test/type_registry.ml pins each override's digest. The output's header is HEADER.

    python3 protocol-generator/ocaml/tools/gen-typedefs.py [OUT]

OUT defaults to src/type_defs_data.ml. A regeneration reproduces the committed file byte for
byte; a diff after running it is a hand edit to the output that was never brought here.

BEFORE (until 2026-12-08): no OVERRIDES and a four-line header, so a re-run silently reverted
every hand edit in the output (12 types to the stale corpus, session-proof dropped).
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
PEER = os.path.dirname(HERE)
SHAPES = os.path.join(PEER, "..", "shared", "test-vectors", "type-registry", "type-registry-shapes.json")
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(PEER, "src", "type_defs_data.ml")

import json
shapes = json.load(open(SHAPES))
core_order = """primitive/any primitive/bool primitive/bytes primitive/float primitive/int primitive/null primitive/string primitive/uint
entity core/entity core/envelope system/envelope system/protocol/envelope
system/hash system/peer system/peer-id system/signature
system/protocol/connect/authenticate system/protocol/connect/hello system/protocol/connect/session-proof system/protocol/error system/protocol/execute system/protocol/execute/response system/protocol/resource-target
system/capability/grant system/capability/grant-entry system/capability/id-scope system/capability/path-scope system/capability/request system/capability/revocation system/capability/revoke-request system/capability/delegate-request system/capability/delegation-caveats system/capability/policy-entry system/capability/token system/capability/multi-granter
system/handler system/handler/interface system/handler/manifest system/handler/operation-spec system/handler/register-request system/handler/register-result
system/tree/get-request system/tree/put-request system/tree/listing system/tree/listing-entry system/tree/path
system/type system/type/field-spec system/type/name
system/bounds system/resource-limits system/delivery-spec system/deletion-marker""".split()

# THIS PEER'S RENDER of each type the shared shapes do not carry as the spec now writes it -- a
# WHOLE replacement, in the shapes' own model. Why each moved, when, and the digest it is pinned
# to: HEADER below and test/type_registry.ml's `overrides` (keep the two lists the same set).
OVERRIDES = {
    'system/peer': {'Name': 'system/peer',
         'Fields': {'key_type': {'TypeRef': 'primitive/string'}, 'public_key': {'TypeRef': 'primitive/bytes'}}},
    'system/signature': {'Name': 'system/signature',
         'Fields': {'signature': {'TypeRef': 'primitive/bytes'},
                    'signer': {'TypeRef': 'system/hash'},
                    'target': {'TypeRef': 'system/hash'}}},
    'system/protocol/connect/authenticate': {'Name': 'system/protocol/connect/authenticate',
         'Fields': {'grant': {'Optional': True, 'TypeRef': 'system/capability/grant'},
                    'hash_formats': {'Optional': True, 'ArrayOf': {'TypeRef': 'primitive/string'}},
                    'key_type': {'TypeRef': 'primitive/string'},
                    'key_types': {'Optional': True, 'ArrayOf': {'TypeRef': 'primitive/string'}},
                    'peer_id': {'TypeRef': 'system/peer-id'},
                    'protocols': {'ArrayOf': {'TypeRef': 'primitive/string'}},
                    'public_key': {'TypeRef': 'primitive/bytes'},
                    'timestamp': {'TypeRef': 'primitive/uint'}}},
    'system/protocol/connect/hello': {'Name': 'system/protocol/connect/hello',
         'Fields': {'hash_formats': {'Optional': True, 'ArrayOf': {'TypeRef': 'primitive/string'}},
                    'key_types': {'Optional': True, 'ArrayOf': {'TypeRef': 'primitive/string'}},
                    'peer_id': {'TypeRef': 'system/peer-id'},
                    'protocols': {'ArrayOf': {'TypeRef': 'primitive/string'}},
                    'skew_ms': {'Optional': True, 'TypeRef': 'primitive/uint'},
                    'timestamp': {'TypeRef': 'primitive/uint'}}},
    'system/protocol/connect/session-proof': {'Name': 'system/protocol/connect/session-proof',
         'Fields': {'binding': {'TypeRef': 'primitive/bytes'},
                    'channel': {'TypeRef': 'primitive/string'},
                    'declarations': {'TypeRef': 'system/hash'},
                    'peer_id': {'TypeRef': 'system/peer-id'},
                    'role': {'TypeRef': 'primitive/string'}}},
    'system/protocol/error': {'Name': 'system/protocol/error',
         'Fields': {'code': {'TypeRef': 'primitive/string'},
                    'message': {'TypeRef': 'primitive/string', 'Optional': True}}},
    'system/protocol/execute': {'Name': 'system/protocol/execute',
         'Fields': {'audience': {'TypeRef': 'system/peer-id', 'Optional': True},
                    'author': {'TypeRef': 'system/hash', 'Optional': True},
                    'bounds': {'TypeRef': 'system/bounds', 'Optional': True},
                    'capability': {'TypeRef': 'system/hash', 'Optional': True},
                    'deliver_to': {'TypeRef': 'system/delivery-spec', 'Optional': True},
                    'deliver_token': {'TypeRef': 'system/hash', 'Optional': True},
                    'expires_at': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'operation': {'TypeRef': 'primitive/string'},
                    'params': {'TypeRef': 'core/entity'},
                    'request_id': {'TypeRef': 'primitive/string'},
                    'resource': {'TypeRef': 'system/protocol/resource-target', 'Optional': True},
                    'uri': {'TypeRef': 'system/tree/path'}}},
    'system/protocol/execute/response': {'Name': 'system/protocol/execute/response',
         'Fields': {'budget_consumed': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'request': {'TypeRef': 'system/hash', 'Optional': True},
                    'request_id': {'TypeRef': 'primitive/string'},
                    'result': {'TypeRef': 'core/entity'},
                    'status': {'TypeRef': 'primitive/uint'}}},
    'system/capability/policy-entry': {'Name': 'system/capability/policy-entry',
         'Fields': {'expires_at': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'grants': {'ArrayOf': {'TypeRef': 'system/capability/grant-entry'}},
                    'minted_under': {'TypeRef': 'system/hash', 'Optional': True},
                    'notes': {'TypeRef': 'primitive/string', 'Optional': True},
                    'peer_pattern': {'TypeRef': 'primitive/string'},
                    'ttl_ms': {'TypeRef': 'primitive/uint', 'Optional': True}}},
    'system/capability/token': {'Name': 'system/capability/token',
         'Fields': {'created_at': {'TypeRef': 'primitive/uint'},
                    'delegation_caveats': {'TypeRef': 'system/capability/delegation-caveats', 'Optional': True},
                    'expires_at': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'grantee': {'TypeRef': 'system/hash'},
                    'granter': {'UnionOf': [{'TypeRef': 'system/hash'},
                                            {'TypeRef': 'system/capability/multi-granter'}]},
                    'grants': {'ArrayOf': {'TypeRef': 'system/capability/grant-entry'}},
                    'minted_under': {'TypeRef': 'system/hash', 'Optional': True},
                    'nonce': {'TypeRef': 'primitive/bytes', 'Optional': True},
                    'not_before': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'parent': {'TypeRef': 'system/hash', 'Optional': True},
                    'resource_limits': {'TypeRef': 'system/resource-limits', 'Optional': True}}},
    'system/handler': {'Name': 'system/handler',
         'Fields': {'constraint_keys': {'Optional': True, 'ArrayOf': {'TypeRef': 'primitive/string'}},
                    'expression': {'TypeRef': 'system/hash', 'Optional': True},
                    'expression_path': {'TypeRef': 'system/tree/path', 'Optional': True},
                    'interface': {'TypeRef': 'system/tree/path'},
                    'internal_scope': {'Optional': True, 'ArrayOf': {'TypeRef': 'system/capability/grant-entry'}},
                    'max_scope': {'Optional': True, 'ArrayOf': {'TypeRef': 'system/capability/grant-entry'}}}},
    'system/handler/manifest': {'Name': 'system/handler/manifest',
         'Fields': {'constraint_keys': {'Optional': True, 'ArrayOf': {'TypeRef': 'primitive/string'}},
                    'expression_path': {'TypeRef': 'system/tree/path', 'Optional': True},
                    'internal_scope': {'Optional': True, 'ArrayOf': {'TypeRef': 'system/capability/grant-entry'}},
                    'max_scope': {'Optional': True, 'ArrayOf': {'TypeRef': 'system/capability/grant-entry'}},
                    'name': {'TypeRef': 'primitive/string'},
                    'operations': {'MapOf': {'TypeRef': 'system/handler/operation-spec'}},
                    'pattern': {'TypeRef': 'system/tree/path', 'Optional': True}}},
    'system/delivery-spec': {'Name': 'system/delivery-spec',
         'Fields': {'operation': {'TypeRef': 'primitive/string', 'Optional': True},
                    'uri': {'TypeRef': 'system/tree/path'}}},
    # core 0.8.4.11 §3.11's block (2026-12-08, K-08r-1 R4): + `chain_depth`, between
    # `cascade_depth` and `visited` in the text. The corpus (cd0b0a87...422d) predates it.
    'system/bounds': {'Name': 'system/bounds',
         'Fields': {'budget': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'cascade_depth': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'chain_depth': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'chain_id': {'TypeRef': 'primitive/string', 'Optional': True},
                    'parent_chain_id': {'TypeRef': 'primitive/string', 'Optional': True},
                    'ttl': {'TypeRef': 'primitive/uint', 'Optional': True},
                    'visited': {'Optional': True, 'ArrayOf': {'TypeRef': 'system/tree/path'}}}},
}

HEADER = r'''(* GENERATED from test-vectors type-registry-shapes.json (the cross-impl Go-rendered
   type model) — the in-code core-type override table (render-from-model design).
   54 core types per core §9.5 (0.8.3.26).
   THE THREE CONNECT TYPES ARE THIS PEER'S OWN RENDER of ENTITY-NATIVE-TYPE-SYSTEM 4.7
   §9.2/§9.3 (system/protocol/connect/hello, /authenticate, /session-proof): the
   shared shapes predate the session (0.8.3.26), so these three are hand-written from
   the text into tools/gen-typedefs.py's OVERRIDES, and test/type_registry.ml pins them to this render. They
   are diffed against the oracle's render at the next re-pin. Regenerate with tools/gen-typedefs.py on a V7 bump;
   diffed byte-for-byte against type-registry-vectors in test/type_registry.ml.
   ONE HAND EDIT (2026-10-12, M1 to proposal revision 14 S-15): system/capability/policy-entry
   carries `expires_at: {type_ref: "primitive/uint", optional: true}` and
   `parent: {type_ref: "system/hash", optional: true}`, set by `configure` from the caller's
   presented capability and absent on an entry the peer writes itself. The shared vectors
   predate them; test/type_registry.ml pins that one type to THIS PEER'S render of revision
   14 and says so. Carried in tools/gen-typedefs.py's OVERRIDES. system/capability/revocation
   is the landed 0.8.3.25 shape {token, reason?, revoked_at} again (revision 13 section 0.4
   withdrew the marker's expires_at) and matches the corpus.
   TWO MORE HAND EDITS (2026-10-16, M1 to carried-request DRAFT 7, §3 / §6 / §3a):
   system/protocol/execute gains `expires_at: {type_ref: "primitive/uint", optional: true}`
   and `once: {type_ref: "primitive/bool", optional: true}`; system/protocol/execute/response
   gains `request: {type_ref: "system/hash", optional: true}`. Pinned in
   test/type_registry.ml as this peer's render; carried in the generator's OVERRIDES.
   THREE MORE (2026-10-16, K-29-1 alignment AL-7, oracle go 8dab8b9's type render):
   system/protocol/execute gains `audience: {type_ref: "system/peer-id", optional: true}`
   (the render's type_ref; the alignment brief wrote primitive/string), and
   system/protocol/connect/hello and /authenticate gain
   `once_max_ms: {type_ref: "primitive/uint", optional: true}` (proposal §4.2b item 7;
   declared in the type, never sent: this peer does not offer once).
   ONE REMOVAL (2026-10-25, core proposal C DRAFT 5 item 7a): system/signature loses its
   `algorithm` field ("removed, from the type definition"); the shared corpus predates it.
   Pinned in test/type_registry.ml as this peer's render.
   TWO MORE REMOVALS (2026-11-19, EXTENSION-DURABILITY retired -- deprecated and archived
   by architecture 2026-11-17): system/protocol/execute loses `durability_request` and
   system/protocol/execute/response loses `durability`. The shared corpus still carries
   both; a received `durability_request` is now an unknown EXECUTE member and is ignored
   (MUST-ignore, ADR-0002). Pinned in test/type_registry.ml.
   ONE ADDITION (2026-11-27, core 0.8.3.34 §3.6 / §5.1): system/capability/token gains
   `nonce: {type_ref: "primitive/bytes", optional: true}` -- 16 CSPRNG bytes on every
   runtime mint (Peer.mint_token).
   FOUR MORE (2026-11-27, core 0.8.3.39 and arch -27-a §3.2, each now equal to the
   oracle's render of the spec's block):
     - system/peer loses `peer_id` (NATIVE §10.1: "`peer_id` is NOT a field on this type
       [MUST]"). BEFORE (until 2026-11-27): it carried `peer_id: system/peer-id`, which no
       identity entity of this peer ever carried;
     - system/delivery-spec: `operation` is optional (core §3.11, NATIVE §10.7; defaults
       to `receive`). BEFORE (until 2026-11-27): required;
     - system/protocol/execute/response gains `budget_consumed: {type_ref:
       "primitive/uint", optional: true}` (core §3.3; this peer emits none). BEFORE (until
       2026-11-27): absent;
     - system/protocol/error loses `rejected_marker` -- an EXTENSION-CONTINUATION
       instance field, not core; core §3.3's block is {code, message?}. BEFORE (initial
       release until 2026-11-27): it carried `rejected_marker: system/hash` (optional),
       which this peer never emitted.
   All five pinned in test/type_registry.ml; carried in the generator's OVERRIDES.
   THREE REMOVALS (2026-12-01, core 0.8.3.40, `once` leaves the core; TYPE-SYSTEM 4.12):
   system/protocol/execute loses `once`, and system/protocol/connect/hello and /authenticate
   lose `once_max_ms` -- the K-29-1 additions above are withdrawn. A received `once` or
   `once_max_ms` is an unknown member and is ignored (§2.10).
   TWO MORE (2026-12-07, core -E DRAFT 2 Am. 2 E2a; §3.7's blocks are the home, and a block
   determines its published entity): system/handler gains `constraint_keys: {array_of:
   primitive/string, optional: true}`; system/handler/manifest is its block -- no `extends`,
   `pattern` optional, + `constraint_keys`. BEFORE (until 2026-12-07): neither carried
   `constraint_keys`, and the manifest extended system/handler/interface with a required
   `pattern`. Pinned in test/type_registry.ml to the go pilot's (oracle-equal) digests.
   ONE ADDITION (2026-12-08, core 0.8.4.11 §3.11, K-08r-1 R4): system/bounds is the spec's
   block -- + `chain_depth: {type_ref: "primitive/uint", optional: true}` (the shared corpus
   cd0b0a87...422d -> the block af53b402...f05e, pinned in test/type_registry.ml).
   ONE ADDITION (2026-12-09, core 0.8.4.13 §3.7, -J): system/handler gains `expression:
   {type_ref: "system/hash", optional: true}` -- the hash of the expression bound at
   `expression_path` when `register` ran (ff85b74c...1719 -> 580b25a3...7c25, the type floor
   rendered from the 0.8.4.13 text; pinned in test/type_registry.ml).
   THE HAND EDITS ARE NOW THE GENERATOR'S (2026-12-08): every type above that differs from
   the shared shapes is a full replacement in tools/gen-typedefs.py's OVERRIDES table, and
   the connect session-proof is in its order, so `python3 protocol-generator/ocaml/tools/gen-typedefs.py`
   reproduces THIS FILE byte for byte, this header included (the header is the generator's
   HEADER constant -- edit it there). BEFORE (until 2026-12-08): the generator had no
   override table and wrote a four-line header, so a regeneration silently reverted all 13
   overridden types (12 to the stale corpus, session-proof dropped: 53 types) and this
   history; each hand edit was made to this output alone. *)'''

by = {s["Name"]: s for s in shapes}
by.update(OVERRIDES)
missing = [n for n in core_order if n not in by]
if missing:
    sys.exit(f"gen-typedefs: no shape and no override for {missing}")
assert len(core_order) == len(set(core_order)) == 54, len(core_order)
unused = sorted(set(OVERRIDES) - set(core_order))
if unused:
    sys.exit(f"gen-typedefs: overrides outside the floor: {unused}")

def esc(s): return s.replace("\\","\\\\").replace('"','\\"')

def fspec_to_ocaml(fs):
    parts = []
    tr = fs.get("TypeRef") or ""
    if tr: parts.append(f'(Cbor.Text "type_ref", Cbor.Text "{esc(tr)}")')
    if fs.get("Optional"): parts.append('(Cbor.Text "optional", Cbor.Bool true)')
    if fs.get("ArrayOf"): parts.append(f'(Cbor.Text "array_of", {fspec_to_ocaml(fs["ArrayOf"])})')
    if fs.get("MapOf"): parts.append(f'(Cbor.Text "map_of", {fspec_to_ocaml(fs["MapOf"])})')
    if fs.get("UnionOf"):
        elems = "; ".join(fspec_to_ocaml(x) for x in fs["UnionOf"])
        parts.append(f'(Cbor.Text "union_of", Cbor.Array [{elems}])')
    kt = fs.get("KeyType") or ""
    if kt: parts.append(f'(Cbor.Text "key_type", Cbor.Text "{esc(kt)}")')
    bs = fs.get("ByteSize")
    if bs not in (None, 0): parts.append(f'(Cbor.Text "byte_size", Cbor.Uint {bs}L)')
    return "Cbor.Map [" + "; ".join(parts) + "]"

def type_to_ocaml(s):
    parts = [f'(Cbor.Text "name", Cbor.Text "{esc(s["Name"])}")']
    flds = s.get("Fields") or {}
    if flds:
        fparts = [f'(Cbor.Text "{esc(fn)}", {fspec_to_ocaml(fs)})' for fn,fs in flds.items()]
        parts.append(f'(Cbor.Text "fields", Cbor.Map [{"; ".join(fparts)}])')
    ext = s.get("Extends") or ""
    if ext: parts.append(f'(Cbor.Text "extends", Cbor.Text "{esc(ext)}")')
    lay = s.get("Layout") or []
    if lay:
        lparts = "; ".join(f'Cbor.Text "{esc(x)}"' for x in lay)
        parts.append(f'(Cbor.Text "layout", Cbor.Array [{lparts}])')
    return "Cbor.Map [" + "; ".join(parts) + "]"

out = [HEADER, ""]
out.append("let core_types : (string * Cbor.t) list = [")
for name in core_order:
    out.append(f'  ("{esc(name)}", {type_to_ocaml(by[name])});')
out.append("]")
open(OUT, "w").write("\n".join(out) + "\n")
print(f"wrote {len(core_order)} core types ({len(OVERRIDES)} overridden) to {OUT}")
