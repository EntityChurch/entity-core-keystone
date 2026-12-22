/-
  Core type floor (§9.5) — the 54 core type models, transcribed verbatim from
  the cohort cross-impl Go-rendered type shapes (the OCaml `type_defs_data.ml`
  override table; same source the whole cohort renders). Render-from-model: each
  is materialized to a `system/type` entity whose content_hash is computed by our
  own S2 codec, published at `/{peer}/system/type/{name}` at bootstrap. A core
  peer publishes these 54, plus §9.5's conditional class for each handler it registers
  (`signatureHandlerTypes`, `typeHandlerTypes`, below); matched-if-present for anything else.
-/
import EntityCore.Codec.Value

namespace EntityCore.TypeDefs

open EntityCore (Value)

/-- (type_name, type-model data) for all 54 core types.

Revision 12 of the core proposal (2026-10-11): `system/capability/multi-granter` is landed
0.8.3.25's `{signers, threshold}` again (the `audience` field is withdrawn; type hash
`3b9cd006…`, the shared corpus's).

Revisions 13/14 (2026-10-12): `system/capability/revocation` is landed `{token, reason?,
revoked_at}` again — the marker's `expires_at` is withdrawn (rev 13 §0.4) — so its hash is
the shared corpus's `959ece…`. `system/capability/policy-entry` gains revision 14 S-15's
optional `expires_at` (`primitive/uint`) and `parent` (`system/hash`) beside landed
`{peer_pattern, grants, ttl_ms?, notes?}` — THIS PEER'S RENDER of a shape no shared corpus
carries yet (selftest `r14Cases` pins its hash; the corpus's landed render is `35b8798e…`).

Post-0.8.3.30 C DRAFT 5 §2 item 7a (2026-10-25): `system/signature` loses its `algorithm`
field — `{signature, signer, target}`. THIS PEER'S RENDER of a shape the pinned oracle does
not carry yet, so its type hash moved and the oracle's type check reports it until re-pin.

0.8.3.34 (§3.6, §5.1, 2026-11-27): `system/capability/token` gains the optional `nonce`
(`primitive/bytes`), 16 random bytes on every token minted at runtime (`Peer.mintNonce`).

Core 0.8.3.39 and arch -27-a §3.2's ruled core rows (2026-11-27), each now equal to the
oracle's render of the spec's block (selftest `f39TypeRows` pins all five hashes):
* `system/peer` — no `peer_id` (NATIVE §10.1: "`peer_id` is NOT a field on this type [MUST]",
  core §3.5). BEFORE: `peer_id: system/peer-id`, which no identity entity of ours carried.
* `system/delivery-spec` — `operation` optional (core §3.11, NATIVE §10.7: defaults to
  `receive`). BEFORE: required in the descriptor.
* `system/protocol/execute/response` — + the optional `budget_consumed: primitive/uint` (core
  §3.3: the type carries it and a peer MAY emit it; this peer emits none). BEFORE: absent.
* `system/protocol/error` — core §3.3's `{code, message?}`. BEFORE (initial release until
  2026-11-27): + `rejected_marker` (`system/hash`, optional), an EXTENSION-CONTINUATION §3.10
  instance field this peer never emitted.

Core 0.8.4.11 (§3.11's `system/bounds` block, K-08r-1, 2026-12-08): `system/bounds` gains the
optional `chain_depth` (`primitive/uint`) between `cascade_depth` and `visited`, so it is the
spec's block as written (selftest `F39-Y` pins its hash). BEFORE: the harvest's shape, without
`chain_depth`. -/
def coreTypes : List (String × Value) := [

  ("primitive/any", .map [(.text "name", .text "primitive/any")]),
  ("primitive/bool", .map [(.text "name", .text "primitive/bool")]),
  ("primitive/bytes", .map [(.text "name", .text "primitive/bytes")]),
  ("primitive/float", .map [(.text "name", .text "primitive/float")]),
  ("primitive/int", .map [(.text "name", .text "primitive/int")]),
  ("primitive/null", .map [(.text "name", .text "primitive/null")]),
  ("primitive/string", .map [(.text "name", .text "primitive/string")]),
  ("primitive/uint", .map [(.text "name", .text "primitive/uint")]),
  ("entity", .map [(.text "name", .text "entity"), (.text "fields", .map [(.text "data", .map [(.text "type_ref", .text "primitive/any")]), (.text "type", .map [(.text "type_ref", .text "primitive/string")])])]),
  ("core/entity", .map [(.text "name", .text "core/entity"), (.text "fields", .map [(.text "content_hash", .map [(.text "type_ref", .text "system/hash")]), (.text "data", .map [(.text "type_ref", .text "primitive/any")]), (.text "type", .map [(.text "type_ref", .text "primitive/string")])])]),
  ("core/envelope", .map [(.text "name", .text "core/envelope"), (.text "fields", .map [(.text "included", .map [(.text "optional", .bool true), (.text "map_of", .map [(.text "type_ref", .text "core/entity")]), (.text "key_type", .text "system/hash")]), (.text "root", .map [(.text "type_ref", .text "core/entity")])])]),
  ("system/envelope", .map [(.text "name", .text "system/envelope"), (.text "extends", .text "core/envelope")]),
  ("system/protocol/envelope", .map [(.text "name", .text "system/protocol/envelope"), (.text "extends", .text "core/envelope")]),
  ("system/hash", .map [(.text "name", .text "system/hash"), (.text "fields", .map [(.text "digest", .map [(.text "type_ref", .text "primitive/bytes")]), (.text "format_code", .map [(.text "type_ref", .text "primitive/uint"), (.text "byte_size", .uint 1)])]), (.text "extends", .text "primitive/bytes"), (.text "layout", .array [.text "format_code", .text "digest"])]),
  ("system/peer", .map [(.text "name", .text "system/peer"), (.text "fields", .map [(.text "key_type", .map [(.text "type_ref", .text "primitive/string")]), (.text "public_key", .map [(.text "type_ref", .text "primitive/bytes")])])]),
  ("system/peer-id", .map [(.text "name", .text "system/peer-id"), (.text "extends", .text "primitive/string")]),
  ("system/signature", .map [(.text "name", .text "system/signature"), (.text "fields", .map [(.text "signature", .map [(.text "type_ref", .text "primitive/bytes")]), (.text "signer", .map [(.text "type_ref", .text "system/hash")]), (.text "target", .map [(.text "type_ref", .text "system/hash")])])]),
  -- ENTITY-NATIVE-TYPE-SYSTEM 4.7 (core 0.8.3.26): the connect types — `authenticate`,
  -- `hello` and `session-proof` as declared there. THIS PEER'S RENDER of 4.7; no shared corpus carries these
  -- hashes yet (selftest `s6Cases` pins them), and they are diffed against the oracle's at
  -- the re-pin.
  -- 0.8.3.40 (`once` leaves the core; ENTITY-NATIVE-TYPE-SYSTEM 4.12 §9.2, §9.3): hello and
  -- authenticate no longer declare `once_max_ms`, so both type hashes moved. K-29-1's AL-7 had
  -- added it (carried-request §4.2b item 7, DRAFT 2 F103); this peer never sent a value.
  ("system/protocol/connect/authenticate", .map [(.text "name", .text "system/protocol/connect/authenticate"), (.text "fields", .map [(.text "peer_id", .map [(.text "type_ref", .text "system/peer-id")]), (.text "public_key", .map [(.text "type_ref", .text "primitive/bytes")]), (.text "key_type", .map [(.text "type_ref", .text "primitive/string")]), (.text "protocols", .map [(.text "array_of", .map [(.text "type_ref", .text "primitive/string")])]), (.text "timestamp", .map [(.text "type_ref", .text "primitive/uint")]), (.text "hash_formats", .map [(.text "array_of", .map [(.text "type_ref", .text "primitive/string")]), (.text "optional", .bool true)]), (.text "key_types", .map [(.text "array_of", .map [(.text "type_ref", .text "primitive/string")]), (.text "optional", .bool true)]), (.text "grant", .map [(.text "type_ref", .text "system/capability/grant"), (.text "optional", .bool true)])])]),
  ("system/protocol/connect/hello", .map [(.text "name", .text "system/protocol/connect/hello"), (.text "fields", .map [(.text "peer_id", .map [(.text "type_ref", .text "system/peer-id")]), (.text "protocols", .map [(.text "array_of", .map [(.text "type_ref", .text "primitive/string")])]), (.text "timestamp", .map [(.text "type_ref", .text "primitive/uint")]), (.text "hash_formats", .map [(.text "array_of", .map [(.text "type_ref", .text "primitive/string")]), (.text "optional", .bool true)]), (.text "key_types", .map [(.text "array_of", .map [(.text "type_ref", .text "primitive/string")]), (.text "optional", .bool true)]), (.text "skew_ms", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)])])]),
  -- `channel` and `declarations` are REQUIRED (ENTITY-NATIVE-TYPE-SYSTEM §3.8 as vendored at
  -- 0.8.3.28): the type hash moved 251c1e50… → 2a6b5a26…, the hash go, haskell and ocaml serve.
  ("system/protocol/connect/session-proof", .map [(.text "name", .text "system/protocol/connect/session-proof"), (.text "fields", .map [(.text "role", .map [(.text "type_ref", .text "primitive/string")]), (.text "peer_id", .map [(.text "type_ref", .text "system/peer-id")]), (.text "channel", .map [(.text "type_ref", .text "primitive/string")]), (.text "declarations", .map [(.text "type_ref", .text "system/hash")]), (.text "binding", .map [(.text "type_ref", .text "primitive/bytes")])])]),
  ("system/protocol/error", .map [(.text "name", .text "system/protocol/error"), (.text "fields", .map [(.text "code", .map [(.text "type_ref", .text "primitive/string")]), (.text "message", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)])])]),
  -- Carried-request DRAFT 7 (post-0.8.3.26 A; K-29-1 carry): EXECUTE gains the author's
  -- deadline `expires_at` (primitive/uint, optional) and `once` (primitive/bool, optional; DELETED
  -- at 0.8.3.40, when `once` left the core, and the EXECUTE type hash moved with it);
  -- EXECUTE_RESPONSE gains `request` (system/hash, optional), the name of the envelope it
  -- answers. THIS PEER'S RENDER; selftest `k29Cases` pins both hashes. `audience`
  -- (system/peer-id, optional; 0.8.3.26 §3.2) was missing from this render until the carry:
  -- the oracle's type_system_protocol_execute_match warned on it.
  -- EXTENSION-DURABILITY RETIRED (deprecated and archived by architecture, 2026-11-17): EXECUTE's
  -- `durability_request` and EXECUTE_RESPONSE's `durability` are DELETED from both renders, so a
  -- received `durability_request` is an unknown EXECUTE member and is ignored (MUST-ignore). Until
  -- 2026-11-19 both were declared and the oracle warned on both `*_match` checks.
  ("system/protocol/execute", .map [(.text "name", .text "system/protocol/execute"), (.text "fields", .map [(.text "audience", .map [(.text "type_ref", .text "system/peer-id"), (.text "optional", .bool true)]), (.text "author", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "bounds", .map [(.text "type_ref", .text "system/bounds"), (.text "optional", .bool true)]), (.text "capability", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "deliver_to", .map [(.text "type_ref", .text "system/delivery-spec"), (.text "optional", .bool true)]), (.text "deliver_token", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "expires_at", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "operation", .map [(.text "type_ref", .text "primitive/string")]), (.text "params", .map [(.text "type_ref", .text "core/entity")]), (.text "request_id", .map [(.text "type_ref", .text "primitive/string")]), (.text "resource", .map [(.text "type_ref", .text "system/protocol/resource-target"), (.text "optional", .bool true)]), (.text "uri", .map [(.text "type_ref", .text "system/tree/path")])])]),
  ("system/protocol/execute/response", .map [(.text "name", .text "system/protocol/execute/response"), (.text "fields", .map [(.text "budget_consumed", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "request", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "request_id", .map [(.text "type_ref", .text "primitive/string")]), (.text "result", .map [(.text "type_ref", .text "core/entity")]), (.text "status", .map [(.text "type_ref", .text "primitive/uint")])])]),
  ("system/protocol/resource-target", .map [(.text "name", .text "system/protocol/resource-target"), (.text "fields", .map [(.text "exclude", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/tree/path")])]), (.text "targets", .map [(.text "array_of", .map [(.text "type_ref", .text "system/tree/path")])])])]),
  ("system/capability/grant", .map [(.text "name", .text "system/capability/grant"), (.text "fields", .map [(.text "token", .map [(.text "type_ref", .text "system/hash")])])]),
  ("system/capability/grant-entry", .map [(.text "name", .text "system/capability/grant-entry"), (.text "fields", .map [(.text "allowances", .map [(.text "optional", .bool true), (.text "map_of", .map [(.text "type_ref", .text "primitive/any")])]), (.text "constraints", .map [(.text "optional", .bool true), (.text "map_of", .map [(.text "type_ref", .text "primitive/any")])]), (.text "handlers", .map [(.text "type_ref", .text "system/capability/path-scope")]), (.text "operations", .map [(.text "type_ref", .text "system/capability/id-scope")]), (.text "peers", .map [(.text "type_ref", .text "system/capability/id-scope"), (.text "optional", .bool true)]), (.text "resources", .map [(.text "type_ref", .text "system/capability/path-scope")])])]),
  ("system/capability/id-scope", .map [(.text "name", .text "system/capability/id-scope"), (.text "fields", .map [(.text "exclude", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "primitive/string")])]), (.text "include", .map [(.text "array_of", .map [(.text "type_ref", .text "primitive/string")])])])]),
  ("system/capability/path-scope", .map [(.text "name", .text "system/capability/path-scope"), (.text "fields", .map [(.text "exclude", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/tree/path")])]), (.text "include", .map [(.text "array_of", .map [(.text "type_ref", .text "system/tree/path")])])])]),
  ("system/capability/request", .map [(.text "name", .text "system/capability/request"), (.text "fields", .map [(.text "grants", .map [(.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "ttl_ms", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)])])]),
  ("system/capability/revocation", .map [(.text "name", .text "system/capability/revocation"), (.text "fields", .map [(.text "reason", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]), (.text "revoked_at", .map [(.text "type_ref", .text "primitive/uint")]), (.text "token", .map [(.text "type_ref", .text "system/hash")])])]),
  ("system/capability/revoke-request", .map [(.text "name", .text "system/capability/revoke-request"), (.text "fields", .map [(.text "reason", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]), (.text "token", .map [(.text "type_ref", .text "system/hash")])])]),
  ("system/capability/delegate-request", .map [(.text "name", .text "system/capability/delegate-request"), (.text "fields", .map [(.text "grants", .map [(.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "parent", .map [(.text "type_ref", .text "system/hash")]), (.text "ttl_ms", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)])])]),
  ("system/capability/delegation-caveats", .map [(.text "name", .text "system/capability/delegation-caveats"), (.text "fields", .map [(.text "max_delegation_depth", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "max_delegation_ttl", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "no_delegation", .map [(.text "type_ref", .text "primitive/bool"), (.text "optional", .bool true)])])]),
  ("system/capability/policy-entry", .map [(.text "name", .text "system/capability/policy-entry"), (.text "fields", .map [(.text "expires_at", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "minted_under", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "grants", .map [(.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "notes", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]), (.text "peer_pattern", .map [(.text "type_ref", .text "primitive/string")]), (.text "ttl_ms", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)])])]),
  ("system/capability/token", .map [(.text "name", .text "system/capability/token"), (.text "fields", .map [(.text "created_at", .map [(.text "type_ref", .text "primitive/uint")]), (.text "delegation_caveats", .map [(.text "type_ref", .text "system/capability/delegation-caveats"), (.text "optional", .bool true)]), (.text "expires_at", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "grantee", .map [(.text "type_ref", .text "system/hash")]), (.text "granter", .map [(.text "union_of", .array [.map [(.text "type_ref", .text "system/hash")], .map [(.text "type_ref", .text "system/capability/multi-granter")]])]), (.text "grants", .map [(.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "not_before", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "parent", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "minted_under", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "nonce", .map [(.text "type_ref", .text "primitive/bytes"), (.text "optional", .bool true)]), (.text "resource_limits", .map [(.text "type_ref", .text "system/resource-limits"), (.text "optional", .bool true)])])]),
  ("system/capability/multi-granter", .map [(.text "name", .text "system/capability/multi-granter"), (.text "fields", .map [(.text "signers", .map [(.text "array_of", .map [(.text "type_ref", .text "system/hash")])]), (.text "threshold", .map [(.text "type_ref", .text "primitive/uint")])])]),
  -- -E E2a: §3.7's blocks are the home, and a block determines its published entity:
  -- `system/handler` + `constraint_keys`; the manifest without `extends`, `pattern` optional,
  -- + `constraint_keys` (type hashes ff85b74c… and c4b837b7…, pinned in Selftest `fCases`).
  -- BEFORE (until 2026-12-07): both omitted constraint_keys, and the manifest extended
  -- system/handler/interface with a required pattern (dd2302c2… and cae7ff32…).
  -- -J (core 0.8.4.13 §3.7): `system/handler` gains the optional `expression` (`system/hash`),
  -- ff85b74c… → 580b25a3… (pinned in Selftest `fCases`); the manifest does not move.
  ("system/handler", .map [(.text "name", .text "system/handler"), (.text "fields", .map [(.text "expression_path", .map [(.text "type_ref", .text "system/tree/path"), (.text "optional", .bool true)]), (.text "expression", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "interface", .map [(.text "type_ref", .text "system/tree/path")]), (.text "internal_scope", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "max_scope", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "constraint_keys", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "primitive/string")])])])]),
  ("system/handler/interface", .map [(.text "name", .text "system/handler/interface"), (.text "fields", .map [(.text "name", .map [(.text "type_ref", .text "primitive/string")]), (.text "operations", .map [(.text "map_of", .map [(.text "type_ref", .text "system/handler/operation-spec")])]), (.text "pattern", .map [(.text "type_ref", .text "system/tree/path")])])]),
  ("system/handler/manifest", .map [(.text "name", .text "system/handler/manifest"), (.text "fields", .map [(.text "pattern", .map [(.text "type_ref", .text "system/tree/path"), (.text "optional", .bool true)]), (.text "name", .map [(.text "type_ref", .text "primitive/string")]), (.text "operations", .map [(.text "map_of", .map [(.text "type_ref", .text "system/handler/operation-spec")])]), (.text "max_scope", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "internal_scope", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "constraint_keys", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "primitive/string")])]), (.text "expression_path", .map [(.text "type_ref", .text "system/tree/path"), (.text "optional", .bool true)])])]),
  ("system/handler/operation-spec", .map [(.text "name", .text "system/handler/operation-spec"), (.text "fields", .map [(.text "input_type", .map [(.text "type_ref", .text "system/type/name"), (.text "optional", .bool true)]), (.text "output_type", .map [(.text "type_ref", .text "system/type/name"), (.text "optional", .bool true)])])]),
  ("system/handler/register-request", .map [(.text "name", .text "system/handler/register-request"), (.text "fields", .map [(.text "manifest", .map [(.text "type_ref", .text "system/handler/manifest")]), (.text "requested_scope", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/capability/grant-entry")])]), (.text "types", .map [(.text "optional", .bool true), (.text "map_of", .map [(.text "type_ref", .text "system/type")])])])]),
  ("system/handler/register-result", .map [(.text "name", .text "system/handler/register-result"), (.text "fields", .map [(.text "grant", .map [(.text "type_ref", .text "system/capability/token")]), (.text "pattern", .map [(.text "type_ref", .text "system/tree/path")])])]),
  ("system/tree/get-request", .map [(.text "name", .text "system/tree/get-request"), (.text "fields", .map [(.text "limit", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "mode", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]), (.text "offset", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "tree_id", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)])])]),
  ("system/tree/put-request", .map [(.text "name", .text "system/tree/put-request"), (.text "fields", .map [(.text "entity", .map [(.text "type_ref", .text "core/entity"), (.text "optional", .bool true)]), (.text "expected_hash", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "tree_id", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)])])]),
  ("system/tree/listing", .map [(.text "name", .text "system/tree/listing"), (.text "fields", .map [(.text "count", .map [(.text "type_ref", .text "primitive/uint")]), (.text "entries", .map [(.text "map_of", .map [(.text "type_ref", .text "system/tree/listing-entry")])]), (.text "next_page", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)]), (.text "offset", .map [(.text "type_ref", .text "primitive/uint")]), (.text "path", .map [(.text "type_ref", .text "system/tree/path")])])]),
  ("system/tree/listing-entry", .map [(.text "name", .text "system/tree/listing-entry"), (.text "fields", .map [(.text "has_children", .map [(.text "type_ref", .text "primitive/bool")]), (.text "hash", .map [(.text "type_ref", .text "system/hash"), (.text "optional", .bool true)])])]),
  ("system/tree/path", .map [(.text "name", .text "system/tree/path"), (.text "extends", .text "primitive/string")]),
  ("system/type", .map [(.text "name", .text "system/type"), (.text "fields", .map [(.text "extends", .map [(.text "type_ref", .text "system/type/name"), (.text "optional", .bool true)]), (.text "fields", .map [(.text "optional", .bool true), (.text "map_of", .map [(.text "type_ref", .text "system/type/field-spec")])]), (.text "layout", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "primitive/string")])]), (.text "name", .map [(.text "type_ref", .text "system/type/name")]), (.text "type_args", .map [(.text "optional", .bool true), (.text "map_of", .map [(.text "type_ref", .text "system/type/name")])]), (.text "type_params", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "primitive/string")])])])]),
  ("system/type/field-spec", .map [(.text "name", .text "system/type/field-spec"), (.text "fields", .map [(.text "array_of", .map [(.text "type_ref", .text "system/type/field-spec"), (.text "optional", .bool true)]), (.text "byte_size", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "constraints", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "core/entity")])]), (.text "default", .map [(.text "type_ref", .text "primitive/any"), (.text "optional", .bool true)]), (.text "key_type", .map [(.text "type_ref", .text "system/type/name"), (.text "optional", .bool true)]), (.text "map_of", .map [(.text "type_ref", .text "system/type/field-spec"), (.text "optional", .bool true)]), (.text "optional", .map [(.text "type_ref", .text "primitive/bool"), (.text "optional", .bool true)]), (.text "type_args", .map [(.text "optional", .bool true), (.text "map_of", .map [(.text "type_ref", .text "system/type/name")])]), (.text "type_param", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]), (.text "type_ref", .map [(.text "type_ref", .text "system/type/name"), (.text "optional", .bool true)]), (.text "union_of", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/type/field-spec")])])])]),
  ("system/type/name", .map [(.text "name", .text "system/type/name"), (.text "extends", .text "primitive/string")]),
  ("system/bounds", .map [(.text "name", .text "system/bounds"), (.text "fields", .map [(.text "budget", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "cascade_depth", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "chain_depth", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "chain_id", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]), (.text "parent_chain_id", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]), (.text "ttl", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "visited", .map [(.text "optional", .bool true), (.text "array_of", .map [(.text "type_ref", .text "system/tree/path")])])])]),
  ("system/resource-limits", .map [(.text "name", .text "system/resource-limits"), (.text "fields", .map [(.text "max_budget", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "max_ttl", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)]), (.text "max_visited_length", .map [(.text "type_ref", .text "primitive/uint"), (.text "optional", .bool true)])])]),
  ("system/delivery-spec", .map [(.text "name", .text "system/delivery-spec"), (.text "fields", .map [(.text "operation", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]), (.text "uri", .map [(.text "type_ref", .text "system/tree/path")])])]),
  ("system/deletion-marker", .map [(.text "name", .text "system/deletion-marker"), (.text "fields", .map [])])  -- F354 / -C Am. 5 row 57: `"fields": {}` as NTS §4.9 writes it
]

/-- The Signature Handler's op types (post-0.8.3.30 C DRAFT 7 item 3c: *"A peer that hosts the
handler at `system/signature` registers `system/signature/keep-request` and
`system/signature/keep-result` at `system/type/*` … Neither is in the §9.5 floor, which does
not move."*). Published BESIDE `coreTypes` (56 bound; the floor stays 54).
BEFORE (2026-10-25, DRAFT 5 decision 3): not published — the M1 peers agreed not to while the
text was silent (A-K40-8). -/
def signatureHandlerTypes : List (String × Value) := [
  ("system/signature/keep-request", .map [(.text "name", .text "system/signature/keep-request"), (.text "fields", .map [(.text "signature", .map [(.text "type_ref", .text "system/signature")]), (.text "identity", .map [(.text "type_ref", .text "system/peer")])])]),
  ("system/signature/keep-result", .map [(.text "name", .text "system/signature/keep-result"), (.text "fields", .map [(.text "path", .map [(.text "type_ref", .text "primitive/string")]), (.text "stored", .map [(.text "type_ref", .text "primitive/bool")])])])
]

/-- §3.10's three types, §9.5's conditional class: *"Type handler (3), when `system/type` is
registered"* — required at a peer that registers it, matched-if-present at one that does not.
This peer registers `system/type` (its `validate` answers `501 unsupported_operation`, §9.3
Level 2), so it publishes them BESIDE `coreTypes` (59 bound with the Signature Handler's 2; the
floor stays 54). Each field-spec is §3.10's block as written (core 0.8.4.11, arch -08-l §3
item 2). BEFORE (until 2026-12-08, K-08l-1): not published. -/
def typeHandlerTypes : List (String × Value) := [
  ("system/type/validate-request", .map [(.text "name", .text "system/type/validate-request"), (.text "fields", .map [(.text "entity", .map [(.text "type_ref", .text "core/entity")]), (.text "type_name", .map [(.text "type_ref", .text "system/type/name"), (.text "optional", .bool true)])])]),
  ("system/type/validate-result", .map [(.text "name", .text "system/type/validate-result"), (.text "fields", .map [(.text "valid", .map [(.text "type_ref", .text "primitive/bool")]), (.text "violations", .map [(.text "array_of", .map [(.text "type_ref", .text "system/type/violation")]), (.text "optional", .bool true)]), (.text "unevaluated_fields", .map [(.text "array_of", .map [(.text "type_ref", .text "primitive/string")]), (.text "optional", .bool true)])])]),
  ("system/type/violation", .map [(.text "name", .text "system/type/violation"), (.text "fields", .map [(.text "field", .map [(.text "type_ref", .text "primitive/string")]), (.text "kind", .map [(.text "type_ref", .text "primitive/string")]), (.text "constraint", .map [(.text "type_ref", .text "system/type/name"), (.text "optional", .bool true)]), (.text "reason", .map [(.text "type_ref", .text "primitive/string")])])])
]

end EntityCore.TypeDefs
