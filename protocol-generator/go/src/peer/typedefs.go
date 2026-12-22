package peer

// typedefs.go — the §9.5 core type-registry floor (54 types, core 0.8.3.26).
//
// CLEAN-ROOM: the type definitions below are an in-code MODEL rendered through
// the peer's own S2 codec; the served entity's content_hash is computed by our
// own encoder over the model, not ingested from oracle bytes. The shapes follow
// the V7 §9.5 floor + the cross-peer render-from-model ruling (single source of
// truth in code, omit-empty so the canonical ECF map is byte-stable regardless
// of field declaration order — the codec re-sorts map keys length-then-lex).
//
// A *core* peer publishes EXACTLY the §9.5 floor (core + operational + the
// type-system bootstrap). Extension vocabularies (compute/*, content/*, …) are
// NOT pre-published by a core peer (refined G4 / F17): the oracle's type_system
// category matches the floor as a hard FAIL gate and WARNs (matched-if-present)
// on the non-floor types it also probes.

import "github.com/entity-core/entity-core-protocol-go/internal/cbor"

// fspec is a field spec inside a typeDef (the system/type/field-spec shape).
// Exactly one structural carrier is normally set: a typeRef, an arrayOf, a
// mapOf, or a unionOf. Rendered omit-empty into the field-spec ECF map.
type fspec struct {
	typeRef  string
	optional bool
	arrayOf  *fspec
	mapOf    *fspec
	unionOf  []fspec
	keyType  string
	byteSize uint64
	hasSize  bool
}

// fref → a type_ref to a named type.
func fref(t string) fspec { return fspec{typeRef: t} }

// opt marks a field-spec optional.
func opt(s fspec) fspec { s.optional = true; return s }

// sized adds a byte_size carrier.
func sized(n uint64, s fspec) fspec { s.byteSize = n; s.hasSize = true; return s }

// farray → an array_of the given element spec.
func farray(elem fspec) fspec { e := elem; return fspec{arrayOf: &e} }

// fmapOf → a map_of the given value spec, with an optional key_type ("" = none).
func fmapOf(keyType string, val fspec) fspec {
	v := val
	return fspec{mapOf: &v, keyType: keyType}
}

// funion → a union_of the given variant specs.
func funion(vs ...fspec) fspec { return fspec{unionOf: vs} }

// data renders a field-spec to its ECF data map (omit-empty). The codec sorts
// keys canonically; only the present key/value set affects the bytes.
func (s fspec) data() cbor.Value {
	var p []cbor.Pair
	if s.typeRef != "" {
		p = append(p, cbor.Entry("type_ref", cbor.Text(s.typeRef)))
	}
	if s.optional {
		p = append(p, cbor.Entry("optional", cbor.Bool(true)))
	}
	if s.arrayOf != nil {
		p = append(p, cbor.Entry("array_of", s.arrayOf.data()))
	}
	if s.mapOf != nil {
		p = append(p, cbor.Entry("map_of", s.mapOf.data()))
	}
	if s.unionOf != nil {
		variants := make([]cbor.Value, len(s.unionOf))
		for i, v := range s.unionOf {
			variants[i] = v.data()
		}
		p = append(p, cbor.Entry("union_of", valList(variants...)))
	}
	if s.keyType != "" {
		p = append(p, cbor.Entry("key_type", cbor.Text(s.keyType)))
	}
	if s.hasSize {
		p = append(p, cbor.Entry("byte_size", cbor.Uint(s.byteSize)))
	}
	return cbor.NewMap(p...)
}

// field is one named field of a typeDef (declaration order preserved within the
// fields sub-map; the codec re-sorts it canonically on encode).
type field struct {
	name string
	spec fspec
}

func f(name string, spec fspec) field { return field{name, spec} }

// typeDef is a core type definition (the system/type entity data).
type typeDef struct {
	name    string
	extends string
	fields  []field
	layout  []string
	// writesFields: the block writes `fields`, even when it is empty — the type publishes
	// `fields` exactly as its block writes it (-C Am. 5 row 57; F354: deletion-marker's
	// `"fields": {}`). BEFORE (until 2026-12-09): an empty fields map was omitted.
	writesFields bool
}

func def(name string) typeDef { return typeDef{name: name} }

func (t typeDef) withExtends(e string) typeDef { t.extends = e; return t }
func (t typeDef) withFields(fs ...field) typeDef {
	t.fields = fs
	t.writesFields = true
	return t
}
func (t typeDef) withLayout(ls ...string) typeDef { t.layout = ls; return t }

// data renders the system/type data map (omit-empty).
func (t typeDef) data() cbor.Value {
	var p []cbor.Pair
	p = append(p, cbor.Entry("name", cbor.Text(t.name)))
	if t.extends != "" {
		p = append(p, cbor.Entry("extends", cbor.Text(t.extends)))
	}
	if t.writesFields || len(t.fields) > 0 {
		fp := make([]cbor.Pair, len(t.fields))
		for i, fl := range t.fields {
			fp[i] = cbor.Pair{Key: cbor.Text(fl.name), Val: fl.spec.data()}
		}
		p = append(p, cbor.Entry("fields", cbor.NewMap(fp...)))
	}
	if len(t.layout) > 0 {
		p = append(p, cbor.Entry("layout", strList(t.layout...)))
	}
	return cbor.NewMap(p...)
}

// entity materializes the type as a system/type entity (content_hash computed by
// our own encoder over the model).
func (t typeDef) entity() Entity { return mustEntity("system/type", t.data()) }

// reused nested specs.
var (
	spString       = fref("primitive/string")
	spAny          = fref("primitive/any")
	spHash         = fref("system/hash")
	spCoreEntity   = fref("core/entity")
	spTreePath     = fref("system/tree/path")
	spGrantEntry   = fref("system/capability/grant-entry")
	spMultiGranter = fref("system/capability/multi-granter")
	spFieldSpec    = fref("system/type/field-spec")
	spOpSpec       = fref("system/handler/operation-spec")
	spListingEntry = fref("system/tree/listing-entry")
	spType         = fref("system/type")
	spTypeName     = fref("system/type/name")
)

// coreTypeDefs is the §9.5 core type floor (54 definitions, core 0.8.3.26).
func coreTypeDefs() []typeDef {
	return []typeDef{
		// primitives (8)
		def("primitive/any"),
		def("primitive/bool"),
		def("primitive/bytes"),
		def("primitive/float"),
		def("primitive/int"),
		def("primitive/null"),
		def("primitive/string"),
		def("primitive/uint"),

		// structural roots + envelopes (5)
		def("entity").withFields(
			f("type", fref("primitive/string")),
			f("data", fref("primitive/any")),
		),
		def("core/entity").withFields(
			f("type", fref("primitive/string")),
			f("data", fref("primitive/any")),
			f("content_hash", fref("system/hash")),
		),
		def("core/envelope").withFields(
			f("root", fref("core/entity")),
			f("included", opt(fmapOf("system/hash", spCoreEntity))),
		),
		def("system/envelope").withExtends("core/envelope"),
		def("system/protocol/envelope").withExtends("core/envelope"),

		// identity / hash / signature (4)
		def("system/hash").withExtends("primitive/bytes").withFields(
			f("format_code", sized(1, fref("primitive/uint"))),
			f("digest", fref("primitive/bytes")),
		).withLayout("format_code", "digest"),
		// NATIVE §10.1: "`peer_id` is NOT a field on this type [MUST]" (core §3.5); ruled
		// cohort-wrong in arch -27-a §3.2. BEFORE (until 2026-11-27): the descriptor published
		// `peer_id: system/peer-id`, which no identity entity of ours ever carried.
		def("system/peer").withFields(
			f("key_type", fref("primitive/string")),
			f("public_key", fref("primitive/bytes")),
		),
		def("system/peer-id").withExtends("primitive/string"),
		// Proposal C DRAFT 5 item 7a: `algorithm` REMOVED (was a primitive/string field).
		def("system/signature").withFields(
			f("signature", fref("primitive/bytes")),
			f("signer", fref("system/hash")),
			f("target", fref("system/hash")),
		),

		// protocol surface (7)
		// The three connect types, rendered from ENTITY-NATIVE-TYPE-SYSTEM 4.7 §9.2,
		// §9.3 and its session-proof paragraph (core 0.8.3.26 §3.8): the challenge field,
		// `compression` and `encryption` are gone; `hello` gains `skew_ms`;
		// `authenticate` carries the declarations and `grant`.
		def("system/protocol/connect/authenticate").withFields(
			f("peer_id", fref("system/peer-id")),
			f("public_key", fref("primitive/bytes")),
			f("key_type", fref("primitive/string")),
			f("protocols", farray(spString)),
			f("timestamp", fref("primitive/uint")),
			f("hash_formats", opt(farray(spString))),
			f("key_types", opt(farray(spString))),
			f("grant", opt(fref("system/capability/grant"))),
			// 0.8.3.40 (`once` leaves the core; TYPE-SYSTEM 4.12 §9.2, §9.3): no
			// `once_max_ms`. It was declared here from K-29-1 AL-7 until 2026-12-01.
		),
		def("system/protocol/connect/hello").withFields(
			f("peer_id", fref("system/peer-id")),
			f("protocols", farray(spString)),
			f("timestamp", fref("primitive/uint")),
			f("hash_formats", opt(farray(spString))),
			f("key_types", opt(farray(spString))),
			f("skew_ms", opt(fref("primitive/uint"))),
			// 0.8.3.40: `once_max_ms` removed, as on authenticate.
		),
		def("system/protocol/connect/session-proof").withFields(
			f("role", fref("primitive/string")),
			f("peer_id", fref("system/peer-id")),
			f("binding", fref("primitive/bytes")),
			// `channel`: the binding the value came from (§4.0a); `declarations`: the
			// content hash of the declaration the proof is sent with (§4.6). REQUIRED at
			// the fold (core 0.8.3.27 §3.8; ENTITY-NATIVE-TYPE-SYSTEM 4.8 types both without
			// `optional`). BEFORE (2026-10-16): optional while absence was accepted (A-79),
			// as go 03e8b27 typed them.
			f("channel", fref("primitive/string")),
			f("declarations", fref("system/hash")),
		),
		// Core §3.3's block is `{code, message?}` (arch -26-i R2: an extension's additive
		// fields belong in an instance, not in the core definition). BEFORE (initial release
		// until 2026-11-27): + `rejected_marker` (system/hash, optional), an
		// EXTENSION-CONTINUATION §3.10 instance field this peer never emitted.
		def("system/protocol/error").withFields(
			f("code", fref("primitive/string")),
			f("message", opt(fref("primitive/string"))),
		),
		def("system/protocol/execute").withFields(
			f("operation", fref("primitive/string")),
			f("params", fref("core/entity")),
			f("request_id", fref("primitive/string")),
			f("uri", fref("system/tree/path")),
			f("author", opt(fref("system/hash"))),
			// K-29-1 AL-7: §3.2's `audience`, the peer the request is for.
			f("audience", opt(fref("system/peer-id"))),
			f("bounds", opt(fref("system/bounds"))),
			f("capability", opt(fref("system/hash"))),
			f("deliver_to", opt(fref("system/delivery-spec"))),
			f("deliver_token", opt(fref("system/hash"))),
			f("resource", opt(fref("system/protocol/resource-target"))),
			// SPIKE plain (carried-request DRAFT 2 §3, §6): the author's signed deadline.
			// `once` (primitive/bool, optional) was DELETED at 0.8.3.40, when it left the
			// core, and the EXECUTE type hash moved with it.
			f("expires_at", opt(fref("primitive/uint"))),
		),
		def("system/protocol/execute/response").withFields(
			f("request_id", fref("primitive/string")),
			f("result", fref("core/entity")),
			f("status", fref("primitive/uint")),
			// EXTENSION-DURABILITY is retired (deprecated and archived by architecture,
			// 2026-11-17): neither execute nor its response declares a durability member
			// any more, so a received `durability_request` is an unknown EXECUTE member and
			// is ignored (MUST-ignore). BEFORE: `durability_request` here and `durability`
			// on the response, optional, typed system/durability-{request,result}.
			// SPIKE plain (carried-request DRAFT 2 §3a): the content hash of the EXECUTE
			// answered. Optional in the type: §4.11's uncorrelated refusal has none.
			f("request", opt(fref("system/hash"))),
			// Core §3.3: the type carries the optional field and a peer MAY emit it. This
			// peer emits none, and still publishes the field (arch -27-a §3.2: a published
			// type without it is a different type). BEFORE (until 2026-11-27): absent.
			f("budget_consumed", opt(fref("primitive/uint"))),
		),
		def("system/protocol/resource-target").withFields(
			f("targets", farray(spTreePath)),
			f("exclude", opt(farray(spTreePath))),
		),

		// capability (12)
		def("system/capability/grant").withFields(
			f("token", fref("system/hash")),
		),
		def("system/capability/grant-entry").withFields(
			f("handlers", fref("system/capability/path-scope")),
			f("operations", fref("system/capability/id-scope")),
			f("resources", fref("system/capability/path-scope")),
			f("allowances", opt(fmapOf("", spAny))),
			f("constraints", opt(fmapOf("", spAny))),
			f("peers", opt(fref("system/capability/id-scope"))),
		),
		def("system/capability/id-scope").withFields(
			f("include", farray(spString)),
			f("exclude", opt(farray(spString))),
		),
		def("system/capability/path-scope").withFields(
			f("include", farray(spTreePath)),
			f("exclude", opt(farray(spTreePath))),
		),
		def("system/capability/request").withFields(
			f("grants", farray(spGrantEntry)),
			f("ttl_ms", opt(fref("primitive/uint"))),
		),
		// The landed 0.8.3.25 shape again (revision 13 §0.4 withdraws revision 12's
		// `expires_at`: a marker is kept).
		def("system/capability/revocation").withFields(
			f("token", fref("system/hash")),
			f("revoked_at", fref("primitive/uint")),
			f("reason", opt(fref("primitive/string"))),
		),
		def("system/capability/revoke-request").withFields(
			f("token", fref("system/hash")),
			f("reason", opt(fref("primitive/string"))),
		),
		def("system/capability/delegate-request").withFields(
			f("grants", farray(spGrantEntry)),
			f("parent", fref("system/hash")),
			f("ttl_ms", opt(fref("primitive/uint"))),
		),
		def("system/capability/delegation-caveats").withFields(
			f("max_delegation_depth", opt(fref("primitive/uint"))),
			f("max_delegation_ttl", opt(fref("primitive/uint"))),
			f("no_delegation", opt(fref("primitive/bool"))),
		),
		// Revision 14 S-15: + `expires_at` and `minted_under` (B C-10; `parent` until
		// 2026-10-15) (both optional), set by
		// `configure` from its caller's presented capability; absent on an entry the peer
		// writes itself.
		def("system/capability/policy-entry").withFields(
			f("grants", farray(spGrantEntry)),
			f("peer_pattern", fref("primitive/string")),
			f("expires_at", opt(fref("primitive/uint"))),
			f("notes", opt(fref("primitive/string"))),
			// B C-10 (ruled): S-15 rule 3's link is `minted_under` (was `parent`).
			f("minted_under", opt(fref("system/hash"))),
			f("ttl_ms", opt(fref("primitive/uint"))),
		),
		def("system/capability/token").withFields(
			f("created_at", fref("primitive/uint")),
			f("grantee", fref("system/hash")),
			f("granter", funion(spHash, spMultiGranter)),
			f("grants", farray(spGrantEntry)),
			f("delegation_caveats", opt(fref("system/capability/delegation-caveats"))),
			f("expires_at", opt(fref("primitive/uint"))),
			f("not_before", opt(fref("primitive/uint"))),
			f("parent", opt(fref("system/hash"))),
			// B C-10 (ruled): on a grant minted at a caller's request, the caller's token
			// that authorized it. Not a §5.5 chain link; a presented capability carrying
			// it is refused 403 capability_denied.
			f("minted_under", opt(fref("system/hash"))),
			// 0.8.3.34 (§3.6, §5.1): 16 random bytes on every token minted at runtime.
			f("nonce", opt(fref("primitive/bytes"))),
			f("resource_limits", opt(fref("system/resource-limits"))),
		),
		// Landed 0.8.3.25 shape. (Revision 12 withdrew the rev-6…rev-11 required
		// `audience`.)
		def("system/capability/multi-granter").withFields(
			f("signers", farray(spHash)),
			f("threshold", fref("primitive/uint")),
		),

		// handler machinery (6)
		// -E E2a: §3.7's blocks are the home, and a block determines its published entity.
		// BEFORE (until 2026-12-07): both omitted constraint_keys, and the manifest extended
		// system/handler/interface with a required pattern (two type_system WARNs).
		// -J (core 0.8.4.13 §3.7): + `expression` (system/hash, optional) — the hash of the
		// expression bound at expression_path when `register` ran (§6.2); dispatch runs
		// only that expression (§6.1). Without it, ff85b74c…1719.
		def("system/handler").withFields(
			f("interface", fref("system/tree/path")),
			f("expression_path", opt(fref("system/tree/path"))),
			f("expression", opt(fref("system/hash"))),
			f("internal_scope", opt(farray(spGrantEntry))),
			f("max_scope", opt(farray(spGrantEntry))),
			f("constraint_keys", opt(farray(fref("primitive/string")))),
		),
		def("system/handler/interface").withFields(
			f("name", fref("primitive/string")),
			f("operations", fmapOf("", spOpSpec)),
			f("pattern", fref("system/tree/path")),
		),
		def("system/handler/manifest").withFields(
			f("pattern", opt(fref("system/tree/path"))),
			f("name", fref("primitive/string")),
			f("operations", fmapOf("", spOpSpec)),
			f("max_scope", opt(farray(spGrantEntry))),
			f("internal_scope", opt(farray(spGrantEntry))),
			f("constraint_keys", opt(farray(fref("primitive/string")))),
			f("expression_path", opt(fref("system/tree/path"))),
		),
		def("system/handler/operation-spec").withFields(
			f("input_type", opt(fref("system/type/name"))),
			f("output_type", opt(fref("system/type/name"))),
		),
		def("system/handler/register-request").withFields(
			f("manifest", fref("system/handler/manifest")),
			f("requested_scope", opt(farray(spGrantEntry))),
			f("types", opt(fmapOf("", spType))),
		),
		def("system/handler/register-result").withFields(
			f("grant", fref("system/capability/token")),
			f("pattern", fref("system/tree/path")),
		),

		// tree (5)
		def("system/tree/get-request").withFields(
			f("limit", opt(fref("primitive/uint"))),
			f("mode", opt(fref("primitive/string"))),
			f("offset", opt(fref("primitive/uint"))),
			f("tree_id", opt(fref("primitive/string"))),
		),
		def("system/tree/put-request").withFields(
			f("entity", opt(fref("core/entity"))),
			f("expected_hash", opt(fref("system/hash"))),
			f("tree_id", opt(fref("primitive/string"))),
		),
		def("system/tree/listing").withFields(
			f("count", fref("primitive/uint")),
			f("entries", fmapOf("", spListingEntry)),
			f("offset", fref("primitive/uint")),
			f("path", fref("system/tree/path")),
			f("next_page", opt(fref("system/hash"))),
		),
		def("system/tree/listing-entry").withFields(
			f("has_children", fref("primitive/bool")),
			f("hash", opt(fref("system/hash"))),
		),
		def("system/tree/path").withExtends("primitive/string"),

		// type-system bootstrap (3)
		def("system/type").withFields(
			f("name", fref("system/type/name")),
			f("extends", opt(fref("system/type/name"))),
			f("fields", opt(fmapOf("", spFieldSpec))),
			f("layout", opt(farray(spString))),
			f("type_args", opt(fmapOf("", spTypeName))),
			f("type_params", opt(farray(spString))),
		),
		def("system/type/field-spec").withFields(
			f("type_ref", opt(fref("system/type/name"))),
			f("optional", opt(fref("primitive/bool"))),
			f("array_of", opt(fref("system/type/field-spec"))),
			f("map_of", opt(fref("system/type/field-spec"))),
			f("union_of", opt(farray(spFieldSpec))),
			f("key_type", opt(fref("system/type/name"))),
			f("byte_size", opt(fref("primitive/uint"))),
			f("type_param", opt(fref("primitive/string"))),
			f("type_args", opt(fmapOf("", spTypeName))),
			f("default", opt(fref("primitive/any"))),
			f("constraints", opt(farray(spCoreEntity))),
		),
		def("system/type/name").withExtends("primitive/string"),

		// operational (4)
		// Core 0.8.4.11 §3.11's block: + `chain_depth` (primitive/uint, optional), the
		// causal continuation-advancement depth (K-08r-1). BEFORE (until 2026-12-08): not
		// published, so the render was the corpus vector cd0b0a87…422d.
		def("system/bounds").withFields(
			f("budget", opt(fref("primitive/uint"))),
			f("cascade_depth", opt(fref("primitive/uint"))),
			f("chain_depth", opt(fref("primitive/uint"))),
			f("chain_id", opt(fref("primitive/string"))),
			f("parent_chain_id", opt(fref("primitive/string"))),
			f("ttl", opt(fref("primitive/uint"))),
			f("visited", opt(farray(spTreePath))),
		),
		def("system/resource-limits").withFields(
			f("max_budget", opt(fref("primitive/uint"))),
			f("max_ttl", opt(fref("primitive/uint"))),
			f("max_visited_length", opt(fref("primitive/uint"))),
		),
		// Core §3.11 / NATIVE §10.7: `operation` is optional and defaults to `receive`
		// (arch -27-a §3.2). BEFORE (until 2026-11-27): required in the descriptor;
		// deliverySpecTyped already admitted its absence.
		def("system/delivery-spec").withFields(
			f("operation", opt(fref("primitive/string"))),
			f("uri", fref("system/tree/path")),
		),
		def("system/deletion-marker").withFields(),
	}
}

// signatureHandlerTypeDefs are the Signature Handler's op types (C DRAFT 7 item 3c: "A peer
// that hosts the handler at system/signature registers system/signature/keep-request and
// system/signature/keep-result at system/type/*, as §3's handler-op type convention says of
// every handler it installs. Neither is in the §9.5 floor, which does not move.")
func signatureHandlerTypeDefs() []typeDef {
	return []typeDef{
		def("system/signature/keep-request").withFields(
			f("signature", fref("system/signature")),
			f("identity", fref("system/peer")),
		),
		def("system/signature/keep-result").withFields(
			f("path", fref("primitive/string")),
			f("stored", fref("primitive/bool")),
		),
	}
}

// publishCoreTypes writes the §9.5 floor (exactly 54) at /{peer}/system/type/{name}, and
// beside it the Signature Handler's two op types (C DRAFT 7 item 3c; not floor types).
//
// BEFORE (2026-10-25, DRAFT 5 build): the keep types were NOT published — the M1 peers
// agreed not to while the text was silent (A-K40-8). DRAFT 7 rules: publish them.
func (p *Peer) publishCoreTypes() {
	for _, td := range append(coreTypeDefs(), signatureHandlerTypeDefs()...) {
		p.store.Bind("/"+p.localPeer+"/system/type/"+td.name, td.entity())
	}
}
