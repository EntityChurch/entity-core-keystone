package peer

// member_types.go — §5.2's member-types step, as amendment DRAFT 2
// (PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF) rules it:
// D-2 (how deep), D-9 (only §3.2's members), and D-1 (it runs on a connect operation
// too, as §4.7 step 1a — before establishment on an `authenticate`, after it in
// readLoop).

import "github.com/entity-core/entity-core-protocol-go/internal/cbor"

// executeFieldsTyped is §5.2's member-types step: every member §3.2 declares for
// system/protocol/execute, where present, has its declared type — judged THROUGH EVERY
// TYPE THE DECLARATION NAMES (D-2): `resource` is a system/protocol/resource-target whose
// `targets` and `exclude` are lists of system/tree/path (strings); `bounds`
// (system/bounds, §3.11) and `deliver_to` (system/delivery-spec) likewise; `audience` is
// a system/peer-id (a string). It stops at `params.data`, which is the operation's
// `input_type` and the handler's to judge (400 invalid_params). `params` is a core/entity
// whose `content_hash` BINDS it (§1.8 "MUST at member types", D-2): `{}`, or an entity
// whose carried hash is false, is not of its type.
//
// Typing a path checks string-ness only — validate_absolute_path is never called here,
// so the `invalid_path` arms (§6.5's address gate, F128's resource admission) stay
// reachable. A field §3.2 does not declare is open content (§2.10; D-9). `deliver_token`
// IS declared (§3.2 since 0.8.4.11, core -E), so a mistyped one is 400 invalid_request here
// (core -C Am. 9 row 66). BEFORE (until 2026-12-11): it was left untyped as an extension's
// member, the reading D-9's oracle row asserted from before it joined §3.2.
//
// A REQUIRED member that is absent is not of its declared type either (§3.2: `request_id`,
// `uri`, `operation` and `params` are not optional; §5.2 member types judges presence), so
// it is 400 invalid_request here, the order's first step (executeRequiredMembers).
// BEFORE (until 2026-12-09): "absence of a required top-level member is the dispatch's to
// judge" — a request with no `request_id` or no `params` was served 200, one with no
// `uri` answered 404 handler_not_found, one with no `operation` 501.
//
// BEFORE (2026-10-18, DRAFT 2): the top level only, by CBOR kind — `resource: {targets:
// 5}` reached check_permission (403 capability_denied), `params` was not typed at all
// (`params = {}` was served 200), and before establishment nothing typed an
// `authenticate` (`audience: 1` established the session).
func executeFieldsTyped(exec Entity) bool { return executeMemberTypesCode(exec) == "" }

// executeMemberTypesCode is the member-types step with its code: "" when every member has
// its declared type and `params` binds; "invalid_request" when a member does not have its
// declared type (a `params` whose content_hash does not decode, or under a format this
// peer runs and does not bind, included); "unsupported_content_hash_format" when every
// member is well-typed and `params.content_hash` is under a format this peer does not run
// (core -L, 0.8.4.14 §5.2 *How deep member types goes*: "never as a hash that does not
// bind", and MALFORMED WINS — the test runs only once every member is typed, so its code
// does not depend on the peer's format set). The format set is this peer's own
// (runsHashFormat), never one a session advertised (§4.5, §4.5a).
// BEFORE (until 2026-12-10): EntityOfCbor refused the unrun format inside paramsEntityTyped,
// so such a params was 400 invalid_request, as a hash that does not bind.
func executeMemberTypesCode(exec Entity) string {
	for _, k := range executeRequiredMembers {
		if _, ok := exec.Field(k); !ok {
			return "invalid_request"
		}
	}
	for k, typed := range executeMemberTypes {
		if v, ok := exec.Field(k); ok && !typed(v) {
			return "invalid_request"
		}
	}
	if pv, ok := exec.Field("params"); ok && paramsUnderUnrunFormat(pv) {
		return "unsupported_content_hash_format"
	}
	return ""
}

// paramsUnderUnrunFormat: params' carried content_hash decodes, under a format this peer
// does not run (classifyHash's hashUnrun). Read only after paramsEntityTyped passed.
func paramsUnderUnrunFormat(v cbor.Value) bool {
	h, ok := MapField(v, "content_hash")
	return ok && h.Kind == cbor.KindBytes && classifyHash(h.Bytes) == hashUnrun
}

// executeRequiredMembers are the members §3.2 declares without `optional: true`. (`author`
// and `capability` are optional in the block; their absence is the signature step's 401
// and the chain step's 403, §5.2.)
var executeRequiredMembers = []string{"request_id", "uri", "operation", "params"}

// executeMemberTypes is §3.2's declaration of system/protocol/execute, one predicate per
// member. Order-independent by construction: each predicate is total and the step's
// answer is the conjunction.
var executeMemberTypes = map[string]func(cbor.Value) bool{
	"request_id":    isNonEmptyText,      // primitive/string, "any non-empty string" (D-11)
	"uri":           isText,              // system/tree/path
	"operation":     isText,              // primitive/string
	"resource":      resourceTargetTyped, // system/protocol/resource-target
	"params":        paramsEntityTyped,   // core/entity, its content_hash binding
	"bounds":        boundsTyped,         // system/bounds
	"deliver_to":    deliverySpecTyped,   // system/delivery-spec
	"deliver_token": hashDecodes,         // system/hash (meaning: EXTENSION-INBOX; -C Am. 9 row 66)
	"author":        hashDecodes,         // system/hash
	"capability":    hashDecodes,         // system/hash
	"audience":      isText,              // system/peer-id
	"expires_at":    isUint,              // primitive/uint
	// (`once`, typed primitive/bool here until 0.8.3.40, is no longer a member: `once`
	// left the core, so `once: 5` is an unknown member and is ignored, §2.10.)
}

func isText(v cbor.Value) bool { return v.Kind == cbor.KindText }

// hashDecodes is member types' test of a `system/hash` (-41-B G4, §5.2's first step):
// a byte string that DECODES — a format varint that is not truncated and a non-empty
// digest — whatever its format code. `h'02'` (a code with no digest) is 400
// invalid_request here; a hash under a format this peer does not run decodes, and is
// refused named where it is resolved (verifyRequest). BEFORE (until 2026-12-01): isBytes,
// so h'02' as `author` read as a miss, 401.
func hashDecodes(v cbor.Value) bool {
	return v.Kind == cbor.KindBytes && classifyHash(v.Bytes) != hashMalformed
}
func isBytes(v cbor.Value) bool { return v.Kind == cbor.KindBytes }
func isUint(v cbor.Value) bool  { return v.Kind == cbor.KindUint }

// isNonEmptyText is §3.2's `request_id`: "any non-empty string". DRAFT 3 D-11 (F152): a
// stated minimum is member types — `request_id: ""` is 400 invalid_request here, before
// signature and authority. The refusal carries the `""` it read, which is the value D-8
// reserves for a refusal that read none: either way a refusal no request matches.
// BEFORE (2026-10-18, DRAFT 2): isText — `request_id: ""` was admitted and served.
func isNonEmptyText(v cbor.Value) bool { return v.Kind == cbor.KindText && v.Text != "" }

// isTextList: an array_of a string-typed ref (system/tree/path, primitive/string).
func isTextList(v cbor.Value) bool {
	if v.Kind != cbor.KindArray {
		return false
	}
	for _, e := range v.Array {
		if e.Kind != cbor.KindText {
			return false
		}
	}
	return true
}

// recordTyped judges a flat named-type record (NTS §2.8: a named type is a bare value
// record, never an entity envelope): a map; each `required` member present; each declared
// member, where present, of its type. Undeclared members are open (§2.10).
func recordTyped(v cbor.Value, fields map[string]func(cbor.Value) bool, required ...string) bool {
	if v.Kind != cbor.KindMap {
		return false
	}
	for _, r := range required {
		if _, ok := MapField(v, r); !ok {
			return false
		}
	}
	for k, typed := range fields {
		if f, ok := MapField(v, k); ok && !typed(f) {
			return false
		}
	}
	return true
}

// resourceTargetTyped is §3.2's system/protocol/resource-target: `targets` (required) and
// `exclude`, each an array_of system/tree/path; `targets` "MUST contain at least one
// entry" (§3.2, NTS §9.4a). DRAFT 3 D-11 (F152): that minimum is member types, so
// `resource: {targets: []}` is 400 invalid_request before authority — over an empty list
// check_resource_scope evaluates nothing, and caller input making an authority check
// vacuous is §6.3 item 2's F68 shape. `exclude` states no minimum, and `targets: [P],
// exclude: [P]` is well-typed and stays the handler's 400 path_required (§3.3's two
// empties).
// BEFORE (2026-10-18, DRAFT 2): `targets: []` was typed and reached check_permission
// (403 capability_denied on a narrowed grant).
func resourceTargetTyped(v cbor.Value) bool {
	if !recordTyped(v, map[string]func(cbor.Value) bool{
		"targets": isTextList, "exclude": isTextList,
	}, "targets") {
		return false
	}
	tv, _ := MapField(v, "targets")
	return len(tv.Array) > 0
}

// boundsTyped is §3.11's system/bounds.
func boundsTyped(v cbor.Value) bool {
	return recordTyped(v, map[string]func(cbor.Value) bool{
		"ttl": isUint, "budget": isUint, "chain_id": isText, "parent_chain_id": isText,
		"cascade_depth": isUint, "chain_depth": isUint, "visited": isTextList,
	})
}

// deliverySpecTyped is §3.11's system/delivery-spec: `uri` (required), `operation`.
func deliverySpecTyped(v cbor.Value) bool {
	return recordTyped(v, map[string]func(cbor.Value) bool{
		"uri": isText, "operation": isText,
	}, "uri")
}

// paramsEntityTyped is core/entity's test (NTS §8.1: `type`, `data` and `content_hash`,
// all three required) plus §1.8's binding (D-2): the carried `content_hash` is
// content_hash({type, data}) under a format this peer runs. A false hash is the caller's
// fault and is 400 at member types, never a store's 500. Members beside the three are
// content (a core/entity held inside `data` is open as content is, §3.1).
//
// Core -L (0.8.4.14): a `content_hash` that does not decode is not of its type
// (system/hash) and fails here; one under a format this peer does not RUN is well-typed
// here and is refused after every member is typed (executeMemberTypesCode), never as a
// hash that does not bind — it cannot be bound by a peer that does not run its format.
func paramsEntityTyped(v cbor.Value) bool {
	if !recordTyped(v, map[string]func(cbor.Value) bool{
		"type": isText, "content_hash": isBytes,
	}, "type", "data", "content_hash") {
		return false
	}
	h, _ := MapField(v, "content_hash")
	switch classifyHash(h.Bytes) {
	case hashMalformed:
		return false
	case hashUnrun:
		// The type and data still have to type (core/entity); the binding is not judged.
		t, _ := MapField(v, "type")
		d, _ := MapField(v, "data")
		_, err := MakeEntity(t.Text, d)
		return err == nil
	}
	_, err := EntityOfCbor(v)
	return err == nil
}
