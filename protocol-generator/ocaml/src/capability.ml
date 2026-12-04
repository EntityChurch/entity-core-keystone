(* Capability system (L3) — the §5 verification core: pattern matching (§5.4),
   request verification (§5.2 verify_request / check_permission), delegation-chain
   verification (§5.5), and attenuation (§5.6).

   Spec-first stance: derived from the §5 pseudocode directly. Verdict is a bare
   ALLOW/DENY (§5.10 Layer 1 determinism) — the dispatcher maps DENY→403 (with the
   unresolvable_grantee→401 carve-out surfaced via [Unresolvable_grantee]).

   Scopes/grants are parsed out of the token entity's CBOR on demand. *)

type verdict = Allow | Deny

(* unresolvable_grantee is the one §5.5 carve-out that maps to 401, not 403.
   Raised out of chain verification so the dispatcher can pick the status. *)
exception Unresolvable_grantee

type scope = { incl : string list; excl : string list }

type grant = {
  handlers : scope;
  resources : scope;
  operations : scope;
  peers : scope option;
  (* §5.5a's two domain-specific dimensions, carried RAW: [grant_subset] owns their
     shape test (MUST be maps) and their byte-equality, so nothing is normalised here.
     [None] = absent. *)
  constraints : Cbor.t option;
  allowances : Cbor.t option;
}

(* ── parse helpers ────────────────────────────────────────────────────────── *)

let text_list = function
  | Cbor.Array l ->
      List.filter_map (function Cbor.Text s -> Some s | _ -> None) l
  | _ -> []

let parse_scope (c : Cbor.t) : scope =
  let incl = match Model.map_get c "include" with Some a -> text_list a | None -> [] in
  let excl = match Model.map_get c "exclude" with Some a -> text_list a | None -> [] in
  { incl; excl }

(* A `peers` scope is parsed WITHOUT dropping what it cannot read: §5.2's
   peers_scope_readable (0.8.3.21) asks that EVERY value be "*" or a peer-id, and a
   member that is not a text string -- or a side that is present and not an array --
   is neither. [text_list] would drop it, and a dropped EXCLUDE member is an exclude
   that carves out nothing: the grant silently WIDER than its author wrote. Such a
   value is kept as [unreadable_peer], which no peer-id equals, so
   [peers_scope_readable] refuses the grant. *)
let unreadable_peer = ""

let parse_peers_scope (c : Cbor.t) : scope =
  let side key =
    match Model.map_get c key with
    | None -> []
    | Some (Cbor.Array l) -> List.map (function Cbor.Text s -> s | _ -> unreadable_peer) l
    (* P-1: a present `null` exclude is absent. (A null include never gets here:
       [grant_readable] has already dropped the grant.) *)
    | Some Cbor.Null -> []
    | Some _ -> [ unreadable_peer ]
  in
  { incl = side "include"; excl = side "exclude" }

let parse_grant (c : Cbor.t) : grant =
  let sc key = match Model.map_get c key with Some s -> parse_scope s | None -> { incl = []; excl = [] } in
  { handlers = sc "handlers";
    resources = sc "resources";
    operations = sc "operations";
    (* Q-R R1: `peers` is OPTIONAL (§3.6), so a present `null` is ABSENT (§1) and takes
       the default {include:[local_peer]}. PLANT R1p (Some Null -> unreadable). *)
    peers = (match Model.map_get c "peers" with Some Cbor.Null | None -> None | Some s -> Some (parse_peers_scope s));
    constraints = Model.map_get c "constraints";
    allowances = Model.map_get c "allowances" }

(* ILL-TYPED SCOPES FAIL CLOSED, EVERY DIMENSION (cohort reconciliation R2,
   2026-10-02). [text_list] reads a non-text member, or a non-array side, as if it were
   not there -- fail-CLOSED in an include (covers less) and fail-OPEN in an exclude
   (carves out nothing: {include:["*"], exclude:[7]} on operations admitted every
   operation). §5.2 refuses such a value only for `peers` (peers_scope_readable); the
   cohort extends the same disposition to handlers, operations and resources: a
   received grant with ANY dimension present and not a map, or with an include/exclude
   present and not an array of text, satisfies NO dispatch. It is dropped here, at the
   one reader every dispatch site (check_permission, the PD-2 gate and its relaxation,
   check_path_permission) and the attenuation/mint subset checks go through -- dropping
   a grant only ever narrows what a token confers. A signed grant is not repaired.
   PLANT WF (return [List.map parse_grant l] unfiltered) -> the "R2 ..." rows. *)
(* [scope_readable ~peer_value_ok sc] is the post-0.8.3.23 proposal's (rev 1, P-1)
   dimension-general §5.2 predicate, as written:
     not a map                                   -> unreadable
     `include` not an array (absent included)    -> unreadable
     `exclude` present, not null, not an array   -> unreadable
     an include/exclude element not a text string -> unreadable
     [peer_value_ok] false for a `peers` element other than "*" -> unreadable
   [peer_value_ok] is [fun _ -> true] for handlers / operations / resources. On a
   RECEIVED grant [grant_readable] passes [Peer_id.is_canonical] (0.8.3.24, V-3: one
   predicate at every grant loop; [peers_scope_readable] below stays as a net inside
   [peers_match]); at MINT (P-2) the caller passes "decodes as a peer-id", because a
   value that decodes in a form §1.5 does not admit is 400 unsupported_key_type there,
   not invalid_request.

   TWO READINGS MOVED WITH IT (P-1 re-confirmation, 2026-10-03): an `exclude: null`
   was UNREADABLE here (fail-closed over-refusal; the proposal reads it as absent), and
   a scope map with NO `include` was READABLE as an empty include (it granted nothing
   at dispatch, but passed scope_subset as a child). Both now follow the text. *)
let scope_readable ?(peer_value_ok : (string -> bool) option) (sc : Cbor.t) : bool =
  let elems_ok l =
    List.for_all
      (function
        | Cbor.Text p -> ( match peer_value_ok with None -> true | Some ok -> String.equal p "*" || ok p)
        | _ -> false)
      l
  in
  match sc with
  | Cbor.Map _ ->
      (match Model.map_get sc "include" with Some (Cbor.Array l) -> elems_ok l | _ -> false)
      && (match Model.map_get sc "exclude" with
          | None | Some Cbor.Null -> true
          | Some (Cbor.Array l) -> elems_ok l
          | Some _ -> false)
  | _ -> false

(* Q-R (SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1, 2026-10-03) -- the .23 grant
   type (§3.6) decides which dimension may be absent: `handlers`, `resources` and
   `operations` are REQUIRED, `peers` is OPTIONAL. §1 makes a present `null` on an
   OPTIONAL field absent, and on nothing required.
     R1: `peers: null` is ABSENT -> the default. It was UNREADABLE here (the grant
         satisfied nothing; mint answered 400).
     R2: a REQUIRED dimension MISSING (or null) is UNREADABLE. A missing one was read
         as an empty include -- which refused wherever the dimension was consulted,
         but a missing `resources` on an EXECUTE carrying no `resource` was never
         consulted, so the grant ADMITTED (driven: echo -> 200), and a missing
         dimension passed the mint subset bound vacuously (200).
   PLANT R2p (a missing required dimension -> true) -> the R2 "MISSING" rows. *)
let required_dims = [ "handlers"; "operations"; "resources" ]

(* [grant_readable g] is §5.2's grant_readable (0.8.3.24), whole, and the ONE
   predicate every grant loop calls -- dispatch (check_permission), the listing path
   (check_path_permission), the PD-2 gate and its relaxation, the chain walk's
   [grant_subset] (via [grants_of_token] and [all_grants_readable]) and the mint-time
   subset bound's parent side. A grant that fails it satisfies nothing, whichever
   dimension and position carries the defect:
     - not a map;
     - a REQUIRED dimension (handlers / operations / resources) missing, null or not
       scope_readable;
     - `peers` present, not null, and not scope_readable WITH the peers-value test --
       every value "*" or is_canonical_peer_id (V-3);
     - `constraints` / `allowances` present, not null, and not a map (V-2).
   UNTIL 0.8.3.24 (this was [grant_well_formed]) the peers-value test ran only inside
   [peers_match], so the LISTING path -- which matches no peers dimension -- and
   [grant_subset] (a child `peers:{include:["garbage"]}` under a parent ["*"] passed
   scope_subset's id match) honoured a grant the text says satisfies nothing; and a
   non-map constraints / allowances was refused only at mint and in grant_subset, so
   it granted at dispatch, at listing and at the PD-2 gate.
   PLANTS V2p (drop the constraints/allowances clause), V3p (skip the peers-value test
   at the listing site only). *)
let grant_readable (c : Cbor.t) : bool =
  let is_map_or_absent k = match Model.map_get c k with None | Some Cbor.Null | Some (Cbor.Map _) -> true | Some _ -> false in
  match c with
  | Cbor.Map _ ->
      List.for_all
        (fun dim -> match Model.map_get c dim with None -> false | Some sc -> scope_readable sc)
        required_dims
      && (match Model.map_get c "peers" with
          | None | Some Cbor.Null -> true
          | Some sc -> scope_readable ~peer_value_ok:Peer_id.is_canonical sc)
      && is_map_or_absent "constraints"
      && is_map_or_absent "allowances"
  | _ -> false

let grants_of_token (token : Model.entity) : grant list =
  match Model.field token "grants" with
  | Some (Cbor.Array l) -> List.filter_map (fun g -> if grant_readable g then Some (parse_grant g) else None) l
  | _ -> []

(* ── §6.2 CAP-6a: unrepresentable temporal fields on INGEST ────────────────── *)

(* [temporal_fields_representable tok] is [true] when every CAP-6a temporal field
   on a RECEIVED token is either ABSENT (legal) or a [Cbor.Uint].

   This is the reader-side half of CAP-6 and it is where a peer fails OPEN.
   [Model.uint_field] collapses "absent" and "present but not a uint" into
   [None], so a token carrying [expires_at: -1] slipped past the expiry check and
   was honoured. §6.2 CAP-6a: such a token "is malformed. A verifier MUST refuse
   it and MUST NOT treat the unrepresentable field as absent."

   Refusal is the §5.2 capability_denied disposition — never a decode-layer
   silent drop, and never a transport close. *)
let temporal_fields_representable (tok : Model.entity) : bool =
  List.for_all
    (fun key ->
      match Model.field tok key with
      | None -> true                (* absent is legal *)
      | Some (Cbor.Uint _) -> true  (* representable *)
      | Some _ -> false)            (* present but undecodable as uint64 *)
    [ "expires_at"; "not_before"; "created_at" ]

(* ── §5.6 temporal ceiling (CAP-5 / CAP-6) ─────────────────────────────────── *)

(* [add_ttl created_at ttl] converts a DURATION term to an absolute timestamp,
   reporting [None] when the term contributes no ceiling.

   §5.6 rule 3: a term whose conversion overflows is treated as ABSENT, exactly
   as a null term is. It MUST NOT wrap and MUST NOT saturate — saturating encodes
   differently from absence and manufactures [expires_at = 2^64-1], a finite
   bound no reader can distinguish from a deliberate one.

   [ttl = 0] is deliberately NOT special-cased: §5.6 rule 2 makes it a DEFINED
   value yielding [created_at] (expire immediately), and letting it fall out of
   the arithmetic is what keeps it from ever collapsing into the absent/"no
   bound" spelling. Values are unsigned 64-bit carried in [int64]. *)
let add_ttl (created_at : int64) (ttl : int64) : int64 option =
  let sum = Int64.add created_at ttl in
  if Int64.unsigned_compare sum created_at < 0 then None (* wrapped => drop *)
  else Some sum

(* [min_defined terms] is §5.6's MIN_DEFINED: the minimum over the DEFINED terms
   only, and [None] when no term is defined (the token genuinely has no expiry).

   Callers pass terms already shaped: absolute timestamps (parent.expires_at,
   caller_capability.expires_at) enter directly; durations (ttl_ms) are converted
   with [add_ttl] first. Mixing a duration in unconverted yields a near-epoch
   timestamp and silently clamps every token to already-expired. *)
let min_defined (terms : int64 option list) : int64 option =
  List.fold_left
    (fun acc t ->
      match acc, t with
      | None, x -> x
      | x, None -> x
      | Some a, Some b -> Some (if Int64.unsigned_compare b a < 0 then b else a))
    None terms

(* ── §5.4 pattern matching ────────────────────────────────────────────────── *)

let starts_with ~prefix s =
  String.length s >= String.length prefix && String.sub s 0 (String.length prefix) = prefix

(* URI normalization (§1.4): strip the entity:// scheme and prepend "/" to
   produce an absolute path; peer-relative paths pass through to canonicalize. *)
let normalize_uri (uri : string) : string =
  if starts_with ~prefix:"entity://" uri then "/" ^ String.sub uri 9 (String.length uri - 9)
  else uri

(* The unmatchable value (0.8.2.20). Unreachable as a canonical path by
   CONSTRUCTION: its first segment cannot be a peer_id, since is_peer_id requires
   >= 46 Base58 characters and '-' is outside the Base58 alphabet. *)
let never_match = "/never-match"

(* Resolve peer-relative paths to absolute "/{local}/..." form.

   TOTAL (0.8.2.20): the return domain is "a canonical path OR never_match". This
   used to raise Invalid_argument, and the raise was reachable from the wire —
   every normative call site is a matcher with no error channel to consume one, so
   the exception escaped the matcher, the resilience frame caught it, and "../x" in
   a resource exclude answered 500 (measured 2026-09-14). The diagnostic belongs at
   admission (§6.5), which has a caller to answer. *)
let canonicalize ~local_peer (path : string) : string =
  if starts_with ~prefix:"./" path || starts_with ~prefix:"../" path then never_match
  else if starts_with ~prefix:"*/" path then never_match
  else if starts_with ~prefix:"/" path then path
  else "/" ^ local_peer ^ "/" ^ path

(* Both path and pattern MUST already be canonical (absolute). *)
let rec matches_pattern (path : string) (pattern : string) : bool =
  (* never_match never matches, in EITHER operand (0.8.2.20). FIRST, and a matcher
     rule rather than a property of the string: the arm below returns true for a
     bare "*", so safety must not rest on a value merely looking unmatchable. *)
  if String.equal path never_match || String.equal pattern never_match then false
  else if String.equal pattern "*" then true
  else if starts_with ~prefix:"/*/" pattern then begin
    let remainder = String.sub pattern 3 (String.length pattern - 3) in
    (* path is /{peer}/rest — strip the peer segment *)
    if String.length path < 1 then false
    else
      match String.index_from_opt path 1 '/' with
      | None -> false
      | Some i -> matches_pattern (String.sub path (i + 1) (String.length path - i - 1)) remainder
  end
  else if starts_with ~prefix:"" pattern && String.length pattern >= 2
          && String.sub pattern (String.length pattern - 2) 2 = "/*" then
    let prefix = String.sub pattern 0 (String.length pattern - 1) in (* keep trailing / *)
    starts_with ~prefix path
  else String.equal path pattern

(* Which §5.2 matcher a grant dimension uses (0.8.1, F40). Named at every call site --
   there is no default -- so a new one cannot inherit the wrong matcher silently, which
   is exactly the F40 defect. *)
type scope_kind =
  | Id_scope    (* operations, peers  -- system/capability/id-scope *)
  | Path_scope  (* handlers, resources -- system/capability/path-scope *)

(* §5.2 id-scope match (0.8.1, F40): literal comparison with exactly two wildcard forms
   -- bare "*" and a trailing slash-star segment-prefix. None of the §5.4 path
   transforms apply, so a pattern carrying path syntax is matched as a literal string:
   a non-match, never a fault. *)
let matches_id_pattern (value : string) (pattern : string) : bool =
  if String.equal pattern "*" then true
  else
    let plen = String.length pattern in
    if plen >= 2 && String.equal (String.sub pattern (plen - 2) 2) "/*" then
      let prefix = String.sub pattern 0 (plen - 1) in
      String.length value >= plen - 1
      && String.equal (String.sub value 0 (plen - 1)) prefix
    else String.equal value pattern

(* AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21). The sentinel is
   fail-CLOSED in an include (covers nothing -> the grant grants nothing) and
   fail-OPEN in an exclude (carves out nothing -> the grant is SILENTLY WIDER than
   its author wrote): same value, same matcher, opposite safety direction, so the
   reading is chosen where the POSITION is known and matches_pattern stays uniform
   over its operands.

   EVERY CALL SITE MUST GUARD IT ON PATH-SCOPE (0.8.2.24, N2/N3). This used to be
   asked of every dimension, transcribing §5.2's loop before that loop grew its
   type dispatch. [never_match] is a §5.4 PATH-canonicalization sentinel and has
   no meaning on an id-scope dimension, whose patterns are literal identifiers
   that §5.2's own id-scope arm forbids putting through the §5.4 transforms.
   Asking it outside the type dispatch ran an id pattern through those transforms
   purely to classify it and then DENIED THE WHOLE DIMENSION on a property
   unrelated to whether the exclude carves anything out: an [operations] exclude
   of "*/apply" -- an ordinary namespaced operation name, a literal matching
   nothing under the id-scope grammar -- canonicalized to the sentinel and denied
   every operation. Over-denial, and invisible on any well-formed grant. *)
let exclude_is_unmatchable ~frame (excl : string list) : bool =
  List.exists (fun p -> String.equal (canonicalize ~local_peer:frame p) never_match) excl

let matches_scope ~local_peer ~(kind : scope_kind) (value : string) (s : scope) : bool =
  (* SCOPED TO PATH-SCOPE (0.8.2.24). §5.2's exclude loop tests the sentinel INSIDE
     [if dimension_type == "system/capability/path-scope"], and §5.4's rule is
     likewise "a capability carrying an unmatchable PATH-SCOPE pattern is INVALID
     ... It does NOT reach `operations` or `peers` [MUST]". The two id-scope
     dimensions reach the literal arm below unguarded, which is correct: under the
     id-scope grammar every non-"*" pattern is a literal, and a literal is never
     structurally unmatchable, so there is nothing here for the sentinel to detect.
     (§5.4 says so outright and leaves the id-scope form of the carves-out-nothing
     hazard deliberately open rather than minting a second sentinel for it -- so
     this is a scope boundary, not an omission.) *)
  if kind = Path_scope && exclude_is_unmatchable ~frame:local_peer s.excl then false
  else
  let covered =
    match kind with
    | Id_scope -> fun pats -> List.exists (fun p -> matches_id_pattern value p) pats
    | Path_scope ->
      let cv = canonicalize ~local_peer value in
      fun pats -> List.exists (fun p -> matches_pattern cv (canonicalize ~local_peer p)) pats
  in
  if not (covered s.incl) then false
  else not (covered s.excl)

(* ── §5.2 check_permission ────────────────────────────────────────────────── *)

let first_segment (uri : string) : string =
  let uri = if starts_with ~prefix:"/" uri then String.sub uri 1 (String.length uri - 1) else uri in
  match String.index_opt uri '/' with Some i -> String.sub uri 0 i | None -> uri

let is_peer_id seg =
  String.length seg >= 46
  && String.for_all (fun c -> String.contains Base58.alphabet c) seg

let extract_peer ~local_peer (uri : string) : string =
  let first = first_segment (normalize_uri uri) in
  if is_peer_id first then first else local_peer

(* check_resource_scope — concrete-target subset only (the core surface the
   oracle exercises: tree get/put carry concrete resource targets). Pattern
   targets fall back to include-coverage.

   §PR-8 frame discipline (v7.73): the GRANT's resource patterns (s.incl/s.excl)
   canonicalize against the GRANTER's peer_id [~granter_peer], NOT the verifier's.
   A bare "*" on a foreign-granted cap means "/{granter}/*" — the granter's own
   namespace — not the local peer's. The request TARGET and the caller's resource
   EXCLUDE stay on the local/request frame (§5.4). For the self-issued dominant
   path granter = local, so this is byte-identical to the pre-fix behavior; only
   the foreign-granter cross-peer case (V2(a)) flips from admit to deny. *)
let check_resource_scope ~local_peer ~granter_peer (resource : Cbor.t) (s : scope) : bool =
  let targets = match Model.map_get resource "targets" with Some a -> text_list a | None -> [] in
  let caller_excl = match Model.map_get resource "exclude" with Some a -> text_list a | None -> [] in
  (* local/request frame: request target + caller-supplied exclude (§5.4) *)
  let covered_local pats v = List.exists (fun p -> matches_pattern v (canonicalize ~local_peer p)) pats in
  (* granter frame: the grant's own resource patterns (§PR-8) *)
  let covered_grant pats v = List.exists (fun p -> matches_pattern v (canonicalize ~local_peer:granter_peer p)) pats in
  targets <> [] &&
  (* An unmatchable GRANT exclude excludes everything (0.8.2.21). FIRST, before any
     target: the coverage test below is correct in isolation and is simply never
     reached on a sentinel, because matches_pattern answers false.

     UNGUARDED ON PURPOSE, unlike [matches_scope]'s (0.8.2.24): [s] here is always
     the RESOURCES dimension, which §5.2 fixes as path-scope, so the type test this
     call site would perform is a constant. Naming the dimension in the signature is
     what makes that checkable -- a frame argument on an id-scope call site is the
     defect. Do NOT "fix" this by copying the [kind = Path_scope &&] guard across. *)
  not (exclude_is_unmatchable ~frame:granter_peer s.excl) &&
  List.for_all
    (fun tgt ->
      let ct = canonicalize ~local_peer tgt in
      if covered_local caller_excl ct then true          (* caller excluded it (local frame) *)
      else if not (covered_grant s.incl ct) then false   (* not in grant include (granter frame) *)
      else not (covered_grant s.excl ct))                (* in grant exclude → deny (granter frame) *)
    targets

(* resolve_granter_peer_id (§PR-8) — the frame for canonicalizing a cap's grant
   resource patterns is the GRANTER's peer_id. Resolve it from the leaf cap's
   granter identity: single-sig granter → derive peer_id from its public_key;
   multi-sig granter (a {signers, threshold} descriptor with no single public_key,
   or an unresolvable granter) → None, and the caller falls back to the local peer
   (M3 root-only — the local peer is the canonicalization frame for a root multisig
   granter). [resolve_fn] is the same included-then-store lookup the chain walk uses. *)
let resolve_granter_peer_id ~resolve_fn (cap : Model.entity) : string option =
  match Model.bytes_field cap "granter" with
  | None -> None
  | Some gh ->
      (match resolve_fn gh with
       (* §7.4 peer_id_of (0.8.3.1): derived through key_type; an unsupported or
          absent key_type is unresolvable, which here is the local frame. *)
       | Some g -> Identity.peer_id_of g                   (* multisig / no single key → local *)
       | None -> None)                                     (* unresolvable granter → local *)

(* ── §5.2 `peers`: one form per key_type (0.8.3.21) ────────────────────────── *)

(* §1.5 "One form per key_type" (0.8.3.21): a value that decodes as a peer-id in a
   hash_type other than its key_type's canonical one is NOT a peer-id. Each identity
   has exactly one peer-id string, every comparison of peer-ids is byte equality, and
   NOTHING HERE NEEDS A PUBLIC KEY.

   This section used to hold §5.2's canonical_peer_id (0.8.3.20) and
   resolve_peer_scope (0.8.2.29): a SHA-256-form value resolved through a RECORDED
   system/peer or an identity-form value EMBEDDED in the scope under evaluation, an
   unresolvable include was dropped and an unresolvable exclude refused the grant.
   0.8.3.21 withdrew all of it, with Store.peer_entities, which only it read -- and
   so `{include:[X SHA-256]}` against target X now DENIES where 0.8.3.20 allowed it. *)

(* §5.2 is_canonical_peer_id. *)
let is_canonical_peer_id (p : string) : bool = Peer_id.is_canonical p

(* §5.2 peers_scope_readable: every value, include AND exclude, is "*" or a peer-id
   (§3.6 rule 2). A grant whose scope fails it satisfies no dispatch, whichever
   position the value sits in -- an unreadable exclude must not carve out nothing, and
   an unreadable include must not grant. A received capability is signed; it is not
   repaired. *)
let peers_scope_readable (s : scope) : bool =
  List.for_all (fun p -> String.equal p "*" || is_canonical_peer_id p) (s.incl @ s.excl)

(* Dimension 4 at EVERY call site (§5.2 check_permission, the §1.4 PD-2 gate and its
   relaxation), per grant and in the text's order: peers_scope_readable ->
   is_canonical_peer_id(target) -> matches_scope, the last being the id-scope literal
   match. One function, so no call site can skip a step. *)
let peers_match ~local_peer (target_peer : string) (s : scope) : bool =
  peers_scope_readable s
  && is_canonical_peer_id target_peer
  && matches_scope ~local_peer ~kind:Id_scope target_peer s

(* §5.4 validate_absolute_path's 0.8.3.21 arm, NARROWED by the post-0.8.3.23 proposal
   rev 1 (P-3): an absolute path whose first segment DECODES (§7.4) as (kt, ht, _)
   names no peer -- "400 invalid_path" at every call site -- only when kt HAS A
   DECLARED canonical form (§1.5's canonical-form table: 0x01-0x0A and 0xFE, Reserved
   included) and ht is not that form. A key_type with no declared form (0x00,
   0x0B-0xFD, ...) is left to [is_peer_id]: the universal address space addresses
   identities this peer cannot verify (§1.4), and §1.5's agility path requires it.

   UNTIL P-3 this was the LITERAL guard -- [not (is_canonical_peer_id seg)] -- which
   refused every path rooted at a key_type this peer does not allocate, go's fixture
   1HtVq...oooo2z (0x00/0x38) included. It deliberately does NOT call
   [is_canonical_peer_id]: that predicate's "allocated" excludes Reserved codes (it
   INCLUDES 0xF0-0xFE since post-0.8.3.24 rev 1 X-5, Peer_id.is_allocated), and a
   Reserved code in its declared form must still pass here.
   PLANTS: Q3a the literal guard back; Q3b no guard; Q3c declared = allocated only. *)
let non_canonical_peer_segment (path : string) : bool =
  starts_with ~prefix:"/" path
  &&
  let seg = first_segment path in
  match Peer_id.parse seg with
  | exception _ -> false
  | { Peer_id.key_type; hash_type; digest } ->
      (* 0.8.3.24: has_declared_form(kt) and not in_declared_form(kt, ht, digest) --
         the declared digest LENGTH too, not the hash_type alone (V-1). *)
      Peer_id.has_declared_form key_type && not (Peer_id.in_declared_form ~key_type ~hash_type digest)

(* §5.4 validate_absolute_path, whole: absolute, a peer-id-shaped first segment, and
   not a non-canonical spelling of one. NEVER_MATCH fails by construction. *)
let validate_absolute_path (path : string) : bool =
  starts_with ~prefix:"/" path && is_peer_id (first_segment path) && not (non_canonical_peer_segment path)

(* check_permission gates the wire request at the dispatch authorization boundary.
   [~granter_peer] is the §PR-8 canonicalization frame for the cap's grant resource
   patterns (resolved at the dispatch site via [resolve_granter_peer_id]); every
   other dimension — operation, handler, target peer scope — stays on the local
   frame. Per §3.2.3 the v7.73 gate is this dispatch boundary only.

   The `peers` dimension is §5.2's three steps (0.8.3.21) -- peers_scope_readable,
   is_canonical_peer_id(target), the literal id-scope match -- and needs no store:
   there is no second spelling of an identity to resolve. *)
(* S-13 (post-0.8.3.25 rev 4, "Revision 4 makes this decidable"): `constraints` is a
   restriction-bearing container, so a key in it that the TARGET handler does not
   declare (its `constraint_keys`) makes that grant entry UNREADABLE for that handler.
   The entry is SKIPPED and the next one tried -- exactly as [grant_readable] already
   drops an entry -- never a denial of the whole request: a grant entry is a union
   term, and one that cannot be enforced contributes nothing and takes nothing from its
   siblings. Absent / null / an empty map carries no key. A non-text key is never
   declared. (An ill-typed, non-map `constraints` is [grant_readable]'s already.) *)
let constraints_declared ~(constraint_keys : string list) (g : grant) : bool =
  match g.constraints with
  | None | Some Cbor.Null -> true
  | Some (Cbor.Map kvs) ->
      List.for_all (fun (k, _) -> match k with Cbor.Text k -> List.mem k constraint_keys | _ -> false) kvs
  | Some _ -> false

(* [constraint_keys] -- the keys the target handler declares (S-13 rev 4), read by the
   dispatcher from its stored system/handler; [] (the default) = declares none, which
   is every built-in handler's declaration. *)
let check_permission ?(constraint_keys = []) ~local_peer ~granter_peer (exec : Model.entity) (token : Model.entity)
    ~(handler_pattern : string) : verdict =
  let operation = Option.value ~default:"" (Model.text_field exec "operation") in
  let uri = Option.value ~default:"" (Model.text_field exec "uri") in
  let target_peer = extract_peer ~local_peer uri in
  let resource = Model.field exec "resource" in
  let grant_ok g =
    matches_scope ~local_peer ~kind:Id_scope operation g.operations
    && matches_scope ~local_peer ~kind:Path_scope handler_pattern g.handlers
    && (let peers = Option.value ~default:{ incl = [ local_peer ]; excl = [] } g.peers in
        peers_match ~local_peer target_peer peers)
    && (match resource with
        | None -> true
        | Some r -> check_resource_scope ~local_peer ~granter_peer r g.resources)
  in
  let grant_ok g = constraints_declared ~constraint_keys g && grant_ok g in
  if List.exists grant_ok (grants_of_token token) then Allow else Deny

(* ── §5.2 effective targets and §6.3 check_path_permission ─────────────────── *)

(* [effective_targets ~local_peer exec] derives §5.2's effective target list
   (0.8.2.20): the caller's OWN [resource.exclude] removes entries from the
   request BEFORE anything else looks at it.

   The survivors come back in the caller's OWN SPELLING, not canonicalized --
   0.8.2.21 is explicit that [effective_targets] yields raw survivors, and the
   distinction is load-bearing here because the value flows on to
   [Store.get_at], which canonicalizes for itself.

   The second component says whether a [resource] was present AT ALL. An ABSENT
   resource and a resource whose every target was excluded are different inputs
   to §3.3 -- the first is "no resource", the second is an empty effective list --
   and for a resource-OPTIONAL operation 0.8.2.24 (N7) makes them DIFFERENT
   REQUESTS with different answers, not merely different inputs to one.

   THE PAIR IS THE NON-LOSSY PROJECTION §3.3 REQUIRES [MUST] (0.8.2.25, N11):
   "where an implementation projects resource.targets onto the effective set ahead
   of the handler, that projection MUST NOT be lossy about its own emptiness --
   narrow when narrowing leaves something, and retain the raw pair when narrowing
   would empty it." A function returning only a list cannot satisfy that:
   collapsing [qA] exclude [qA] to [] deletes the two-empties discriminator before
   any handler can read it, and the handler's refusal arm becomes dead code that
   only a WIRE drive can detect. Returning the flag beside the survivors keeps the
   discriminator by construction.

   This peer has exactly ONE narrowing seam -- this function, called by the tree
   handler -- and §6.5's dispatch chain does not project: [dispatch] passes [exec]
   through untouched and [check_permission] reads [resource] for itself. So there
   is no second door to keep in step, and adding a projection at dispatch would
   create one.

   PRESENT-BUT-ILL-TYPED [targets] IS **PRESENT**. [text_list] answers [] for a
   non-array, so [{targets: 42}] yields an EMPTY EFFECTIVE LIST rather than the
   absent case -- which on [get] is 400 path_required rather than the root listing.
   Reading it as absent would serve a PRESENT resource the wider absent-case
   answer §3.3 forbids: N11's own defect ("a projection lossy about its own
   emptiness") one field over. It is what separates the [None] arm below, which
   tests for the KEY, from the value's type. The two vanguards were on opposite
   sides of this cell until 0.8.2.25 and were corrected toward [go].

   OPEN, AND ALL THREE PEERS ANSWER IT THE SAME WAY WITH NO TEXT BEHIND THEM: a
   [resource] map carrying NO [targets] key at all is reported ABSENT here, so
   [get] serves it the root listing. §3.2 says "targets — Array of paths or
   patterns this operation accesses. MUST contain at least one entry", which makes
   that shape a MALFORMED resource rather than an absent one. Left as shipped
   rather than decided in a sweep (the F86 precedent): the disposition a malformed
   [resource] earns is not pinned anywhere and nothing in the 778-check set drives
   the shape. *)
let effective_targets ~local_peer (exec : Model.entity) : string list * bool =
  match Model.field exec "resource" with
  | Some (Cbor.Map _ as r) -> (
      match Model.map_get r "targets" with
      | None -> ([], false)
      | Some tv ->
          let targets = text_list tv in
          let caller_excl =
            match Model.map_get r "exclude" with Some a -> text_list a | None -> []
          in
          let survivors =
            List.filter
              (fun t ->
                let ct = canonicalize ~local_peer t in
                (* The caller-exclude arm is fail-OPEN on an unmatchable pattern
                   (§5.4's table rules it separately from the grant arm):
                   [canonicalize] answers [never_match] and [matches_pattern] then
                   answers false, so the target simply survives. That asymmetry is
                   0.8.2.21's whole point and it is INHERITED here rather than
                   restated. *)
                not (List.exists (fun x -> matches_pattern ct (canonicalize ~local_peer x)) caller_excl))
              targets
          in
          (survivors, true))
  | _ -> ([], false)

(* [check_path_permission] is §6.3's handler-level path check.

   IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the enforcement wherever the
   subject is derived after dispatch, and the dispatch-level check can be made
   VACUOUS by caller-controlled input: a caller who excludes the one target its
   capability does not cover removes that target from [check_permission]'s view
   entirely, and a handler that then acts on it has authorized nothing.

   THREE DIMENSIONS, NOT FOUR. [peers] is not consulted here -- the path is local
   by construction at this point (§1.4's inbound rule refuses a foreign namespace
   at §6.5 step 3, before any handler runs), and §6.3's signature names only
   handlers, operations and resources.

   THE FRAME IS [local_peer], NOT THE GRANTER, AND THAT IS THE SPEC'S OWN SIGNATURE
   RATHER THAN A CHOICE. §6.3's block reads
   [matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id)] --
   there is no granter parameter to pass. §5.5a governs chain ATTENUATION, where
   the subject is a pattern being compared against a parent's pattern; this call
   site compares a CONCRETE LOCAL PATH the handler is about to touch. The first
   [go] cut threaded the per-link granter frame in by analogy with §5.5a and was
   wrong; the sibling [python] peer had it right and said so at the definition,
   which is what caught it.

   There is no caller-exclude set at this call site: the subject is a single
   concrete path, and the caller's exclusions have already been applied in deriving
   it. Every grant exclude covering the subject therefore denies -- which
   [matches_scope] already implements, including 0.8.2.21's sentinel rule, so this
   function is three calls to it and nothing else.

   An empty [resources.include] is a legal grant shape (§5.2: handlers that touch
   no tree paths) and DENIES every path here, which is what that note says it
   should -- coverage over an empty include list is false. And a MALFORMED path
   canonicalizes to [never_match], which matches no grant (§5.4), so it falls
   through to DENY rather than being matched against anything. *)
let check_path_permission ~local_peer ~(operation : string) ~(path : string)
    ~(token : Model.entity) ~(handler_pattern : string) : bool =
  (* §6.3 (0.8.3.17): an authority that is null or not decodable as a capability
     DENIES. A non-capability entity carrying a covering [grants] array is not
     authority -- the type is the test, the field alone is not. *)
  token.Model.typ = "system/capability/token"
  &&
  let cp = canonicalize ~local_peer path in
  (* S-13 rev 4: the target handler here is the tree handler, a built-in -- it
     declares no constraint key, so an entry carrying any is skipped. *)
  List.exists
    (fun g ->
      constraints_declared ~constraint_keys:[] g
      && matches_scope ~local_peer ~kind:Path_scope handler_pattern g.handlers
      && matches_scope ~local_peer ~kind:Id_scope operation g.operations
      && matches_scope ~local_peer ~kind:Path_scope cp g.resources)
    (grants_of_token token)

(* ── §6.3 serve_bound and check_caller_path (0.8.3.1 / 0.8.3.2) ──────────────── *)

(* [serve_bound] is §6.3's serve_bound (0.8.3.2), the CEILING of §6.8 row 1 -- how
   far a caller may DIRECT this handler:

     serve_bound(handler, handler_grant):
       if handler.data.max_scope is present:
         return {data: {grants: handler.data.max_scope}}
       return handler_grant

   The handler entity's [max_scope] when declared, otherwise the handler's OWN
   grant's [grants]. It is a BOUND, never an authority: "it is only ever intersected
   with a principal's capability, so it is not signed and confers nothing".

   [None] means the handler has no own grant. §6.8 says the bound is "never absent",
   and a missing grant is a refusal (R-d), NEVER "no ceiling" -- the EXTENSION-TREE
   §8.5 reduction §6.8 names as the misreading.

   THE PATTERN MAY ARRIVE ABSOLUTE. §6.6's tree walk answers [/{local}/system/tree]
   because store keys are absolute; the handler entity is keyed by the same absolute
   path but must be built from the RELATIVE pattern or the lookup doubles the peer
   segment. Without the strip a declared max_scope is silently skipped and the own
   grant answers instead -- the bound then "works" for the wrong reason (found on the
   [go] vanguard by its plant A3). *)
let serve_bound ~(local_peer : string) ~store (pattern : string) : Cbor.t list option =
  let prefix = "/" ^ local_peer ^ "/" in
  let rel =
    if starts_with ~prefix pattern then
      String.sub pattern (String.length prefix) (String.length pattern - String.length prefix)
    else pattern
  in
  let declared =
    match Store.get_at store ~path:(prefix ^ rel) with
    | Some h -> ( match Model.field h "max_scope" with Some (Cbor.Array l) -> Some l | _ -> None)
    | None -> None
  in
  match declared with
  | Some l -> Some l
  | None -> (
      match Store.get_at store ~path:(prefix ^ "system/capability/grants/" ^ rel) with
      | Some g -> ( match Model.field g "grants" with Some (Cbor.Array l) -> Some l | _ -> None)
      | None -> None)

(* [check_caller_path] is §6.3's check_caller_path (0.8.3.1; ceiling 0.8.3.2), §6.8
   ROW 1 -- an access that serves a caller's request:

     check_caller_path(operation, path, principal_capability, ceiling, handler_pattern, local_peer_id):
       if check_path_permission(operation, path, principal_capability, handler_pattern, local_peer_id) != ALLOW:
         return DENY
       return check_path_permission(operation, path, ceiling, handler_pattern, local_peer_id)

   TWO authorities, ONE frame: both calls take the same [handler_pattern], the
   handler that OWNS the operation. "A single check_path_permission call on either
   set alone is not row 1: on the principal's capability alone it omits the ceiling,
   and on the handler's grant alone it is the substitution §6.8 forbids."
   [check_path_permission] itself stays single-authority. *)
let check_caller_path ~local_peer ~(operation : string) ~(path : string)
    ~(principal : Model.entity) ~(ceiling : Cbor.t list) ~(handler_pattern : string) : bool =
  check_path_permission ~local_peer ~operation ~path ~token:principal ~handler_pattern
  && (let bound =
        Model.make ~typ:"system/capability/token" (Cbor.Map [ (Cbor.Text "grants", Cbor.Array ceiling) ])
      in
      check_path_permission ~local_peer ~operation ~path ~token:bound ~handler_pattern)

(* [covered_by_caller_exclude] -- §5.4 (0.8.3.1): "where a handler expands a subject
   into paths -- a pattern target, a prefix -- ... a path the request's own
   resource.exclude covers (is_covered_by) MUST NOT be acted on [MUST]. ... An
   excluded member is omitted, as the listing filter omits; no code is added."
   The caller-exclude arm is fail-OPEN on an unmatchable pattern (0.8.2.21):
   [canonicalize] answers [never_match], [matches_pattern] answers false, and the
   path survives. Read raw from the EXECUTE, on the local frame. *)
let caller_excludes (exec : Model.entity) : string list =
  match Model.field exec "resource" with
  | Some (Cbor.Map _ as r) -> ( match Model.map_get r "exclude" with Some a -> text_list a | None -> [])
  | _ -> []

let covered_by_caller_exclude ~local_peer (path : string) (excl : string list) : bool =
  let cp = canonicalize ~local_peer path in
  List.exists (fun x -> matches_pattern cp (canonicalize ~local_peer x)) excl

(* ── §5.5 / §5.6 chain verification + attenuation ─────────────────────────── *)

let hash_equals = String.equal
let now_ms () = Int64.of_float (Unix.gettimeofday () *. 1000.)

(* ── S-8: one validity predicate, on the verifier's clock (post-0.8.3.25 rev 5) ──

   A time-bounded statement with interval [start, end) is valid at this verifier iff
     start < end  /\  start - S <= F  /\  max(F, R) < end + S
   with F the validity clock (the wall clock, [now_ms]), R the discard record and S this
   peer's declared skew. Below start - S it is NOT YET VALID (403
   capability_not_yet_valid); at or past end + S it is EXPIRED (403 capability_expired,
   S-6). For a capability link start = not_before if present else created_at, and
   end = expires_at (absent: no end). An empty interval (start >= end -- CAP-6 rule 2's
   ttl_ms 0) is valid at no instant, and is answered as expired.

   [skew_ms] is S, declared here and bounded by the protocol constant [s_max_ms]
   (S <= S_MAX = 300 s). [r_initial_ms] is R. R rises only when state is discarded
   (S-5: "the highest end + S_MAX of every record, marker, withdrawal and floor the peer
   has actually discarded"); M1 discards nothing, so R is a constant -- its initial
   value, which the text requires to be the build time or later, never 0: 2026-10-08
   00:00 UTC, the day this was built. D (the discard guard) is not built: it gates
   discards only and decides nothing about validity. *)
let skew_ms = 30_000L
let s_max_ms = 300_000L
let r_initial_ms = 1791417600000L
let () = assert (Int64.compare skew_ms s_max_ms <= 0)

type temporal = [ `Valid | `Expired | `Not_yet_valid ]

(* [temporal_at ~f ~r link] is the predicate on explicit clocks. Unsigned throughout (the
   fields are uint64); an [end + S] or [F + S] that overflows is no bound. EXPIRED is
   asked first: where a link is both, waiting cannot help, and the remedy (renew) is
   the expiry's. *)
let temporal_at ?(s = skew_ms) ~(f : int64) ~(r : int64) (link : Model.entity) : temporal =
  let start = match Model.uint_field link "not_before" with Some nb -> Some nb | None -> Model.uint_field link "created_at" in
  let end_ = Model.uint_field link "expires_at" in
  let fr = if Int64.unsigned_compare f r >= 0 then f else r in
  let plus a b = let x = Int64.add a b in if Int64.unsigned_compare x a < 0 then None else Some x in
  let empty = match start, end_ with Some st, Some en -> Int64.unsigned_compare st en >= 0 | _ -> false in
  let expired =
    empty
    || match end_ with
       | None -> false
       | Some en -> ( match plus en s with Some lim -> Int64.unsigned_compare fr lim >= 0 | None -> false)
  in
  if expired then `Expired
  else
    let not_yet =
      match start with
      | None -> false
      | Some st -> ( match plus f s with Some fs -> Int64.unsigned_compare fs st < 0 | None -> false)
    in
    if not_yet then `Not_yet_valid else `Valid

let temporal_now (link : Model.entity) : temporal = temporal_at ~f:(now_ms ()) ~r:r_initial_ms link

let find_signature ~(target : string) (included : (string * Model.entity) list) : Model.entity option =
  List.find_map
    (fun (_, e) ->
      if String.equal e.Model.typ "system/signature"
         && (match Model.bytes_field e "target" with Some t -> hash_equals t target | None -> false)
      then Some e else None)
    included

let resolve included store h =
  match List.assoc_opt h (List.map (fun (k, e) -> (k, e)) included) with
  | Some e -> Some e
  | None -> Store.get_by_hash store h

(* link_granter_peer (§5.5a) — the per-link canonicalization frame for a chain
   link's resource patterns is its granter's peer_id.
     - single-sig granter (a system/hash) → derive peer_id from the resolved
       granter identity's public_key. Per the Amendment-1 §4 scrutiny item we
       adopt the PREFERRED HARD-FAIL shape: an unresolvable granter identity, or a
       resolved entity that yields no public_key, returns None and the caller
       DENIES the chain walk — never a silent fallback to the local frame (which
       would re-admit the V1' bug class for an attacker-crafted granter).
     - multi-sig granter (no single hash; root-only per M3) → Some local_peer:
       the M3 root canonicalizes against the local peer. *)
let link_granter_peer ~resolve_fn ~local_peer (cap : Model.entity) : string option =
  match Model.bytes_field cap "granter" with
  | None -> Some local_peer                          (* multi-sig root (M3) → local frame *)
  | Some gh ->
      (match resolve_fn gh with
       (* §7.4 peer_id_of (0.8.3.1): no key, or a key_type outside the table this
          peer verifies with, is no peer_id → deny. *)
       | Some g -> Identity.peer_id_of g             (* present identity, no peer_id → deny *)
       | None -> None)                                (* unresolvable granter → deny *)

(* scope_subset (§5.6): every child include covered by parent include; child
   inherits all parent excludes.

   TYPED BY SCOPE KIND, EXACTLY AS ITS SIBLING [matches_scope] IS (F50, ruled
   0.8.2.16). §3.6's grammar binds the SCOPE TYPE, not one function: "an
   implementation on the canonicalizing reading is non-conformant and MUST adopt
   the literal matcher." F40 fixed [matches_scope] and left this one behind, and
   the two readings AGREE on every well-formed grant -- which is why no hand-tried
   example found it. [entity-core-formalization] measured the disagreement on
   [lean]: 2 of 64 include pairs and 2 of 64 exclude pairs, fail-CLOSED
   ("/tree/get" vs "*", "*/apply" vs "*"), against 0 over a 16-pair control
   alphabet. Fail-closed here means an over-narrow delegation refusal, not an
   over-grant -- but the direction is not the point, the matcher is.

   [~kind] is named at every call site with NO DEFAULT, because a default is how
   the next dimension inherits the wrong matcher silently, which is the original
   F40 defect.

   §PR-8 / §5.5a (Amendment 1): on the PATH arm each side's patterns canonicalize
   against THAT side's granter peer_id -- [~child_peer] for the child grant's
   patterns, [~parent_peer] for the parent grant's. For the resource dimension
   these are the per-link granter frames; for handler/operation/peer dimensions
   both are the local frame (no §PR-8 there). The ID arm takes no frame at all:
   an id pattern is a literal, and there is nothing to canonicalize it against. *)
let scope_subset ~child_peer ~parent_peer ~(kind : scope_kind) (child : scope) (parent : scope) : bool =
  (match kind with
   | Id_scope ->
       List.for_all
         (fun cp -> List.exists (fun pp -> matches_id_pattern cp pp) parent.incl)
         child.incl
       && List.for_all
            (fun pe -> List.exists (fun ce -> matches_id_pattern pe ce) child.excl)
            parent.excl
   | Path_scope ->
       List.for_all
         (fun cp ->
           let cc = canonicalize ~local_peer:child_peer cp in
           List.exists (fun pp -> matches_pattern cc (canonicalize ~local_peer:parent_peer pp)) parent.incl)
         child.incl
       && List.for_all
            (fun pe ->
              let cpe = canonicalize ~local_peer:parent_peer pe in
              List.exists (fun ce -> matches_pattern cpe (canonicalize ~local_peer:child_peer ce)) child.excl)
            parent.excl)

(* [~child_peer]/[~parent_peer] are the §5.5a per-link granter frames applied to
   the RESOURCE dimension only; handlers/operations/peers stay on [~local_peer].
   [~kind] follows §5.2's dimension table, not the frame: handlers/resources are
   path-scope, operations/peers id-scope. *)
(* §5.5a constraint/allowance attenuation (grant_subset, after the four scope
   dimensions). [domain_map v] is [v or {}] then is_map: an absent field -- or a present
   NULL, which §1 says to treat as absent for application logic -- is {}; any other
   non-map is [None], and [grant_subset] answers false (NOT read as {} -- that would let a
   malformed parent constraint vanish). [entries_retained ~sub ~sup]: every key of [sub]
   is in [sup] with a byte-equal value (canonical encodings compared; an unencodable
   value fails closed). Constraints: sub = parent, sup = child (a key dropped or changed
   escalates). Allowances: sub = child, sup = parent (a key added or changed escalates).
   PLANTS CA1 (constraints -> true), CA2 (allowances -> true), CA3 (non-map -> Some []):
   the R-CA rows of test/m1_sweep23.ml. *)
let domain_map = function
  | None | Some Cbor.Null -> Some []
  | Some (Cbor.Map kvs) -> Some kvs
  | Some _ -> None

let entries_retained ~(sub : (Cbor.t * Cbor.t) list) ~(sup : (Cbor.t * Cbor.t) list) : bool =
  let enc v = try Some (Cbor.encode v) with _ -> None in
  let bytes_equal a b = match enc a, enc b with Some x, Some y -> String.equal x y | _ -> false in
  List.for_all
    (fun (k, v) ->
      match List.find_opt (fun (k', _) -> bytes_equal k k') sup with
      | Some (_, v') -> bytes_equal v v'
      | None -> false)
    sub

let domain_attenuated (child : grant) (parent : grant) : bool =
  match domain_map parent.constraints, domain_map child.constraints,
        domain_map child.allowances, domain_map parent.allowances with
  | Some pc, Some cc, Some ca, Some pa ->
      entries_retained ~sub:pc ~sup:cc && entries_retained ~sub:ca ~sup:pa
  | _ -> false

let grant_subset ~local_peer ~child_peer ~parent_peer (child : grant) (parent : grant) : bool =
  scope_subset ~child_peer:local_peer ~parent_peer:local_peer ~kind:Path_scope child.handlers parent.handlers
  && scope_subset ~child_peer:local_peer ~parent_peer:local_peer ~kind:Id_scope child.operations parent.operations
  && scope_subset ~child_peer ~parent_peer ~kind:Path_scope child.resources parent.resources
  && (let cp = Option.value ~default:{ incl = [ local_peer ]; excl = [] } child.peers in
      let pp = Option.value ~default:{ incl = [ local_peer ]; excl = [] } parent.peers in
      scope_subset ~child_peer:local_peer ~parent_peer:local_peer ~kind:Id_scope cp pp)
  && domain_attenuated child parent

(* Q-R R7: "an unreadable scope on either side fails the subset test" (the proposal,
   P-1). [grants_of_token] DROPS an unreadable grant, which is right at dispatch (a
   dropped grant only narrows) and WRONG here: dropped from the CHILD it is a grant
   the chain never tested, and the chain verified with the defect still signed into
   it (driven: a leaf whose child link carried a readable echo grant plus
   `operations: 7` -> echo 200). So a CHILD token carrying ANY unreadable grant is
   not attenuated, whatever else it carries -- not dropped and continued.
   PER GRANT PAIR, as §5.6's grant_subset is (corrected 2026-10-03; this site first
   applied it to the WHOLE link, failing a parent that carried any unreadable grant):
   an unreadable CHILD grant is covered by no parent grant, so the link fails; an
   unreadable PARENT grant covers nothing -- [grants_of_token] drops it from [pg] --
   but another, readable parent grant may still cover the child. A parent whose ONLY
   grant is unreadable leaves [pg] empty and covers no child grant.
   PLANTS R7p (child readability not checked: drop and continue) -> the R7 child rows;
   R7w (whole link: also fail on any unreadable PARENT grant) -> the R7 per-grant
   parent ALLOW rows. *)
let all_grants_readable (token : Model.entity) : bool =
  match Model.field token "grants" with
  | Some (Cbor.Array l) -> List.for_all grant_readable l
  | _ -> true

let is_attenuated ~local_peer ~child_peer ~parent_peer (child : Model.entity) (parent : Model.entity) : bool =
  let cg = grants_of_token child and pg = grants_of_token parent in
  all_grants_readable child
  && List.for_all
    (fun c -> List.exists (fun p -> grant_subset ~local_peer ~child_peer ~parent_peer c p) pg)
    cg
  (* S-8 (rev 5, section 5.7): a link's expires_at no later than its parent's,
     compared exactly. "Outside that caveat, a link with no expires_at under a parent
     that has one is accepted": an absent field is not a later value, and the link
     dies with its parent because every link is checked. No other window comparison
     is made -- not created_at, not not_before ("the comparison with the parent's
     created_at is not made"). *)
  && (match Model.uint_field parent "expires_at", Model.uint_field child "expires_at" with
      | Some pe, Some ce -> Int64.unsigned_compare ce pe <= 0
      | _ -> true)

(* S-8 (rev 5, section 5.7): "a link is refused when its created_at is later than
   F + S". Asked of DELEGATED links (the section 5.7 rule); a root's future created_at
   is section 5.5's not-yet-valid. An F + S that overflows is no bound. *)
let created_at_not_future ?(f = now_ms ()) (link : Model.entity) : bool =
  match Model.uint_field link "created_at" with
  | None -> true
  | Some cr ->
      let fs = Int64.add f skew_ms in
      Int64.unsigned_compare fs f < 0 || Int64.unsigned_compare cr fs <= 0

(* [delegation_caveats_readable link] is post-0.8.3.25 rev 3 S-13's fail-closed rule
   for delegation_caveats: the block, when present (and not null), is a map whose
   every key is one this peer implements, each of its type. Landed §5.7 let an unknown
   field go unenforced, and a non-map or ill-typed value read as "no caveat"; both
   widened a link past what its delegator wrote. A null value for a known key reads as
   absent (§5.7's pseudocode). *)
let delegation_caveats_readable (link : Model.entity) : bool =
  match Model.field link "delegation_caveats" with
  | None | Some Cbor.Null -> true
  | Some (Cbor.Map kvs) ->
      List.for_all
        (function
          | Cbor.Text ("no_delegation" | "max_delegation_depth" | "max_delegation_ttl"), Cbor.Null -> true
          | Cbor.Text "no_delegation", Cbor.Bool _ -> true
          | Cbor.Text ("max_delegation_depth" | "max_delegation_ttl"), Cbor.Uint _ -> true
          | _ -> false)
        kvs
  | Some _ -> false

(* check_delegation_caveats (§5.7) — parent's caveats constrain its direct child. *)
let check_delegation_caveats ~(f : int64) ~(parent : Model.entity) ~(child : Model.entity) ~(depth : int) : bool =
  match Model.field parent "delegation_caveats" with
  | None -> true
  | Some caveats ->
      let no_deleg = match Model.map_get caveats "no_delegation" with Some (Cbor.Bool b) -> b | _ -> false in
      if no_deleg then false
      else begin
        let depth_ok =
          match Model.map_get caveats "max_delegation_depth" with
          | Some (Cbor.Uint m) -> Int64.compare (Int64.of_int depth) m < 0
          | _ -> true
        in
        let ttl_ok =
          match Model.map_get caveats "max_delegation_ttl" with
          | Some (Cbor.Uint maxttl) -> (
              (* S-8 (rev 5): child_ttl is measured from min(created_at, F + S) -- the
                 verifier's clock bounds a delegator-written created_at; an absent
                 created_at leaves F + S. No expires_at under this caveat is refused. *)
              let fs = let x = Int64.add f skew_ms in if Int64.unsigned_compare x f < 0 then -1L else x in
              match Model.uint_field child "expires_at" with
              | None -> false
              | Some ex ->
                  let start =
                    match Model.uint_field child "created_at" with
                    | Some cr when Int64.unsigned_compare cr fs < 0 -> cr
                    | _ -> fs
                  in
                  Int64.unsigned_compare ex start <= 0
                  || Int64.unsigned_compare (Int64.sub ex start) maxttl <= 0)
          | _ -> true
        in
        depth_ok && ttl_ok
      end

(* collect_authority_chain (§5.5) — walk to root via parent hashes. *)
let collect_chain (cap : Model.entity) ~resolve_fn : (Model.entity list, string) result =
  let rec go current depth acc =
    if depth > 64 then Error "ChainTooDeep"
    else
      let acc = current :: acc in
      match Model.bytes_field current "parent" with
      | None -> Ok (List.rev acc)             (* root reached *)
      | Some ph ->
          (match resolve_fn ph with
           | Some parent -> go parent (depth + 1) acc
           | None -> Error "ChainUnreachable")
  in
  go cap 0 []

(* §4.10(b) structural-bound pre-check: true if the authority chain rooted at
   [capability] exceeds the max depth (64). Walks parent pointers without verifying
   signatures — depth is a purely structural property, gated BEFORE the per-link
   authz walk so an over-deep chain is reported as 400 chain_depth_exceeded
   (structural excess), distinct from a 403 capability_denied authz failure (arch
   ruling, v7.75 §4.10(b)). An unreachable parent is NOT a depth problem — it
   returns false here and is left for [verify_capability_chain] to deny (403). *)
let chain_exceeds_depth ~store (capability : Model.entity)
    (included : (string * Model.entity) list) : bool =
  let resolve_fn = resolve included store in
  let rec go current depth =
    if depth > 64 then true
    else
      match Model.bytes_field current "parent" with
      | None -> false                          (* root reached within bound *)
      | Some ph ->
          (match resolve_fn ph with
           | Some parent -> go parent (depth + 1)
           | None -> false)                    (* unreachable — not a depth problem *)
  in
  go capability 0

(* ── §3.6 M3 multi-signature granter ───────────────────────────────────────
   The capability `granter` field is a union (§3.6): a single system/hash
   (single-sig) or a {signers: [system/hash], threshold: uint, audience: system/hash}
   descriptor (multi-sig, root-only). A multi-sig root is verified by
   [verify_multisig_root] -- M3 structure first, then §5.5 M6 (the audience and the
   local signature) + M4 k-of-n quorum. *)
type multi_granter = { signers : string list; threshold : int64; audience : string option }

let multi_granter_of_entity (cap : Model.entity) : multi_granter option =
  match Model.field cap "granter" with
  | Some (Cbor.Map _ as g) ->
      let signers =
        match Model.map_get g "signers" with
        | Some (Cbor.Array xs) ->
            List.filter_map (function Cbor.Bytes b -> Some b | _ -> None) xs
        | _ -> []
      in
      let threshold =
        match Model.map_get g "threshold" with Some (Cbor.Uint t) -> t | _ -> 0L
      in
      (* rev 6: `audience` is a system/hash. Revision 5's system/peer-id (a text string)
         is NOT read as one -- one form, so it is absent here and the root is refused. *)
      let audience = match Model.map_get g "audience" with Some (Cbor.Bytes b) -> Some b | _ -> None in
      Some { signers; threshold; audience }
  | _ -> None

let is_multisig (cap : Model.entity) : bool = multi_granter_of_entity cap <> None

let has_duplicate_signers (signers : string list) : bool =
  let rec go seen = function
    | [] -> false
    | s :: rest -> List.mem s seen || go (s :: seen) rest
  in
  go [] signers

let find_signatures_targeting ~(target : string) (included : (string * Model.entity) list) :
    Model.entity list =
  List.filter_map
    (fun (_, e) ->
      if String.equal e.Model.typ "system/signature"
         && (match Model.bytes_field e "target" with Some t -> hash_equals t target | None -> false)
      then Some e
      else None)
    included

(* [verifying_signers] -- the DISTINCT members of [mg.signers] with a signature over
   the cap's content hash that verifies against the signer's own system/peer.

   THE COUNT IS OVER `included` (rev 6, S-7: "the signatures counted are the ones §5.5
   M4 verified for this request, located as landed find_signature_by_signer locates
   them, in included"). It never reads a signature bound in the store, so a valid root
   on its FIRST use -- its signatures only in the envelope, bound after verify_request --
   is admitted (test/m1_rev56.ml N1). *)
let verifying_signers ~resolve_fn (cap : Model.entity) (mg : multi_granter)
    (included : (string * Model.entity) list) : string list =
  let sigs = find_signatures_targeting ~target:cap.Model.hash included in
  List.rev
    (List.fold_left
       (fun acc s ->
         if List.mem s acc then acc
         else
           match resolve_fn s with
           | None -> acc
           | Some signer_peer ->
               let signed =
                 List.exists
                   (fun sgn ->
                     (match Model.bytes_field sgn "signer" with
                      | Some sg -> hash_equals sg s
                      | None -> false)
                     && Identity.verify_signature sgn signer_peer)
                   sigs
               in
               if signed then s :: acc else acc)
       [] mg.signers)

(* MULTI_GRANTER_AUDIENCE_REV6 -- held until the oracle sends rev 6's `system/hash`
   audience (go's revision-6 validator); flip it at that re-pin. Off = the pre-rev-4
   shape: `audience` is not read at all -- not required, not compared, not a condition
   of the pre-threshold withdrawal (never "checked if present"). Landed M6's "the local
   peer is listed in `signers` AND has signed" binds either way. A ref, not a let, so
   the unit tests of the rev-6 rule can run with it on ([with_audience_rev6]). *)
let multi_granter_audience_rev6 : bool ref = ref false

let with_audience_rev6 (f : unit -> 'a) : 'a =
  let saved = !multi_granter_audience_rev6 in
  multi_granter_audience_rev6 := true;
  Fun.protect ~finally:(fun () -> multi_granter_audience_rev6 := saved) f

(* §5.5 M6 as revision 6 rewrites it: "the root is valid only where `audience` is the
   content hash of the local peer's system/peer, and the local peer has signed". The
   audience MUST be a member of `signers`. [?local_hash] is the local system/peer's
   content hash where the caller holds it (the peer always does); the audience must
   also RESOLVE to a system/peer whose derived peer_id (§7.4) is [local_peer], which is
   the whole test where no hash is supplied (the in-process fixtures). *)
let audience_is_local ?local_hash ~local_peer ~resolve_fn (mg : multi_granter) : bool =
  match mg.audience with
  | None -> false
  | Some au ->
      List.exists (hash_equals au) mg.signers
      && (match local_hash with Some lh -> hash_equals au lh | None -> true)
      && (match resolve_fn au with
          | Some e -> String.equal e.Model.typ "system/peer" && Identity.peer_id_of e = Some local_peer
          | None -> false)

(* [local_member] -- the member of [mg.signers] that IS the local peer, or None (M6
   fails). Switch on: the `audience`, when [audience_is_local]. Switch off: the signer
   whose system/peer derives (§7.4) to [local_peer]; `audience` is never read. *)
let local_member ?local_hash ~local_peer ~resolve_fn (mg : multi_granter) : string option =
  if !multi_granter_audience_rev6 then
    if audience_is_local ?local_hash ~local_peer ~resolve_fn mg then mg.audience else None
  else
    List.find_opt
      (fun s -> Option.bind (resolve_fn s) Identity.peer_id_of = Some local_peer)
      mg.signers

(* The M3 structure: root-only; a real quorum (n >= 2); a usable threshold
   (2 <= threshold <= n); distinct signers. *)
let multisig_structure_ok (cap : Model.entity) (mg : multi_granter) : bool =
  let n = List.length mg.signers in
  Model.bytes_field cap "parent" = None
  && n >= 2
  && Int64.compare mg.threshold 2L >= 0
  && Int64.compare mg.threshold (Int64.of_int n) <= 0
  && not (has_duplicate_signers mg.signers)

(* verify_multisig_root (§3.6 M3 / §5.5 M4·M6). ALLOW only if the quorum is
   well-formed, addressed to this peer, signed by it, AND a threshold of DISTINCT
   signers signed the cap's content hash. Structural validation (M3) precedes signature
   counting (§3.6 precedence 25). Every path returns a bool -> 403 capability_denied.

   WHAT IS NOT HERE (rev 5/6): temporal validity (the chain walk asks S-8's predicate
   of every link, the root included, so expiry answers its own code) and the
   withdrawn / revoked-key count (S-7: "revocation and key revocation are one count";
   [is_revoked] asks it, so a withdrawal-killed root answers capability_revoked).

   [~case_b:true] is the case-(b) revoke's reading of "verifies to this peer by
   signature and root" (S-7): NOT grantee resolution either. *)
let verify_multisig_root ?(case_b = false) ?local_hash ~local_peer ~resolve_fn
    (cap : Model.entity) (mg : multi_granter) (included : (string * Model.entity) list) : bool =
  multisig_structure_ok cap mg
  && (match local_member ?local_hash ~local_peer ~resolve_fn mg with
      | None -> false
      | Some lm ->
  (case_b
      || (match Model.bytes_field cap "grantee" with Some gh -> resolve_fn gh <> None | None -> false))
  && (let valid = verifying_signers ~resolve_fn cap mg included in
      (* "and the local peer has signed" ([lm] is the audience when the switch is on). *)
      List.exists (hash_equals lm) valid
      && Int64.compare (Int64.of_int (List.length valid)) mg.threshold >= 0))

(* Withdrawals (post-0.8.3.25 rev 4, S-7 "A multi-granter root"): a constituent of a
   multi-granter root withdraws its OWN signature at
   withdrawals/{hex root}/{hex signer's system/peer}, under this peer -- the same hex
   convention as the revocation markers. Grow-only, written only by [revoke]. *)
let withdrawal_path ~local_peer ~(root : string) ~(signer : string) : string =
  "/" ^ local_peer ^ "/system/capability/withdrawals/" ^ Model.hex root ^ "/" ^ Model.hex signer

let withdrawal_exists ~local_peer ~store ~root ~signer : bool =
  Store.get_at store ~path:(withdrawal_path ~local_peer ~root ~signer) <> None

(* ── S-9: the key-revocation state the chain checks read ────────────────────────
   system/peer/revocations/{hex(peer)} (a bound revocation; grow-only) and
   system/peer/deny/{hex(peer)} (the operator's deny entry). The peer's bounded cache of
   floor-only revocations is NOT here -- it is the peer's private state, and the peer
   passes a [key_revoked] that consults it too (Peer.key_revoked_for). *)
let peer_revocation_path ~local_peer (peer_h : string) : string =
  "/" ^ local_peer ^ "/system/peer/revocations/" ^ Model.hex peer_h

let peer_deny_path ~local_peer (peer_h : string) : string =
  "/" ^ local_peer ^ "/system/peer/deny/" ^ Model.hex peer_h

(* [`Revoked]: a revocation bound, or a deny entry without `before`. [`Denied_before b]:
   a deny entry with `before`. A binding at the deny path that is not a system/peer/deny
   naming that key is not a deny entry. *)
let key_status_in_store ~local_peer ~store (peer_h : string) : [ `Revoked | `Denied_before of int64 | `Clear ] =
  if Store.get_at store ~path:(peer_revocation_path ~local_peer peer_h) <> None then `Revoked
  else
    match Store.get_at store ~path:(peer_deny_path ~local_peer peer_h) with
    | Some d when String.equal d.Model.typ "system/peer/deny" && Model.bytes_field d "peer" = Some peer_h -> (
        match Model.uint_field d "before" with None -> `Revoked | Some b -> `Denied_before b)
    | _ -> `Clear

(* Does a key's state revoke a LINK (or statement) stamped [stamp] (its created_at)? A
   deny entry with `before` "applies to links and statements whose created_at is at or
   before it"; a link with NO created_at is read as covered (fail closed: it claims no
   time, so nothing places it after `before`). *)
let revokes_stamp (st : [ `Revoked | `Denied_before of int64 | `Clear ]) ~(stamp : int64 option) : bool =
  match st with
  | `Revoked -> true
  | `Clear -> false
  | `Denied_before b -> ( match stamp with None -> true | Some c -> Int64.unsigned_compare c b <= 0)

let default_key_revoked ~local_peer ~store (peer_h : string) ~(stamp : int64 option) : bool =
  revokes_stamp (key_status_in_store ~local_peer ~store peer_h) ~stamp

(* [live_signers]: the verifying signers of a multi-granter root whose signature still
   COUNTS -- not withdrawn (S-7) and not by a revoked key (S-9: "the key's signature is
   one count against threshold"). *)
let live_signers ~key_revoked ~local_peer ~store ~resolve_fn (cap : Model.entity) (mg : multi_granter) included =
  let stamp = Model.uint_field cap "created_at" in
  List.filter
    (fun s ->
      (not (withdrawal_exists ~local_peer ~store ~root:cap.Model.hash ~signer:s))
      && not (key_revoked s ~stamp))
    (verifying_signers ~resolve_fn cap mg included)

(* ── §5.5 verify_capability_chain, with S-8's codes ─────────────────────────────
   [chain_verdict] is the chain walk WITHOUT revocation, answering which 403 a failure
   is: a structural failure anywhere (signature, linkage, root, attenuation, caveats,
   CAP-6a, M3/M6) is [Chain_denied]; otherwise any link EXPIRED is [Chain_expired];
   otherwise any link NOT YET VALID is [Chain_not_yet_valid]. The structural failure
   wins because no remedy of time cures it. [verify_capability_chain] is
   [chain_verdict = Chain_ok], kept for every caller that needs only allow/deny. *)
type chain_verdict = Chain_ok | Chain_denied | Chain_expired | Chain_not_yet_valid

(* verify_capability_chain (§5.5). Single-sig root roots at the local peer; a
   §3.6 M3 multi-sig root (root-only) passes k-of-n quorum via
   [verify_multisig_root]. Raises Unresolvable_grantee for the §5.5 401 carve-out.

   [?root_peer] names the expected ROOT granter separately from the verifying peer,
   defaulting to [local_peer]. §1.4's PD-2 presented-authority arm needs it: the
   credential it evaluates is minted by the TARGET peer, so root-trust is relaxed
   away from the local peer — and every other clause (per-link signatures, grantee
   resolution, temporal validity, attenuation, caveats) is unchanged.

   A MULTI-SIGNATURE ROOT IS ONLY EVER VALID LOCALLY (§1.4, 0.8.2.19; rev 6 M6 says so
   by construction: valid only where `audience` is the local peer). When
   [root_peer <> local_peer] the quorum arm is REFUSED outright. *)
let chain_verdict ?root_peer ?local_hash ~local_peer ~store (capability : Model.entity)
    (included : (string * Model.entity) list) : chain_verdict =
  let root_peer = Option.value ~default:local_peer root_peer in
  let resolve_fn = resolve included store in
  let f = now_ms () in
  match collect_chain capability ~resolve_fn with
  | Error _ -> Chain_denied
  | Ok chain ->
      let root = List.nth chain (List.length chain - 1) in
      let root_ok =
        match multi_granter_of_entity root with
        | Some mg ->
            String.equal root_peer local_peer
            && verify_multisig_root ?local_hash ~local_peer ~resolve_fn root mg included
        | None ->
            (match Model.bytes_field root "granter" with
             | Some gh ->
                 (match resolve_fn gh with
                  (* §7.4 peer_id_of (0.8.3.1): a key_type outside the table this peer
                     verifies with has no peer_id, and the root check DENIES. *)
                  | Some g -> Identity.peer_id_of g = Some root_peer
                  | None -> false)
             | None -> false)
      in
      if not root_ok then Chain_denied
      else begin
        let n = List.length chain in
        let ok = ref true in
        List.iteri
          (fun i current ->
            if !ok then begin
             if is_multisig current then begin
               (* root-only, verified above; anywhere else it is rejected. CAP-6a still
                  applies to its temporal fields. *)
               if i <> n - 1 then ok := false;
               if not (temporal_fields_representable current) then ok := false
             end else begin
              (match Model.bytes_field current "granter" with
               | Some gh ->
                   (match find_signature ~target:current.Model.hash included, resolve_fn gh with
                    | Some sgn, Some granter ->
                        let signer_ok = match Model.bytes_field sgn "signer" with
                          | Some s -> hash_equals s gh | None -> false in
                        if not (signer_ok && Identity.verify_signature sgn granter) then ok := false
                    | _ -> ok := false)
               | None -> ok := false);
              (match Model.bytes_field current "grantee" with
               | Some gh -> if resolve_fn gh = None then raise Unresolvable_grantee
               | None -> raise Unresolvable_grantee);
              (* CAP-6a FIRST (§6.2, 0.8.1): a PRESENT but unrepresentable temporal
                 field is malformed -- [Model.uint_field] would read it as absent. *)
              if not (temporal_fields_representable current) then ok := false;
              (* S-13 (rev 3): a restriction this peer cannot read denies. *)
              if not (delegation_caveats_readable current) then ok := false;
              if i < n - 1 then begin
                let parent = List.nth chain (i + 1) in
                match link_granter_peer ~resolve_fn ~local_peer current,
                      link_granter_peer ~resolve_fn ~local_peer parent with
                | Some child_peer, Some parent_peer ->
                    let link_ok =
                      (match Model.bytes_field parent "grantee", Model.bytes_field current "granter" with
                       | Some pg, Some cg -> hash_equals pg cg | _ -> false)
                      && is_attenuated ~local_peer ~child_peer ~parent_peer current parent
                      && created_at_not_future ~f current
                      && check_delegation_caveats ~f ~parent ~child:current ~depth:i in
                    if not link_ok then ok := false
                | _ -> ok := false
              end
             end
            end)
          chain;
        if not !ok then Chain_denied
        else
          (* S-8 on every link, the root included. *)
          let ts = List.map temporal_now chain in
          if List.mem `Expired ts then Chain_expired
          else if List.mem `Not_yet_valid ts then Chain_not_yet_valid
          else Chain_ok
      end

let verify_capability_chain ?root_peer ?local_hash ~local_peer ~store (capability : Model.entity)
    (included : (string * Model.entity) list) : verdict =
  if chain_verdict ?root_peer ?local_hash ~local_peer ~store capability included = Chain_ok then Allow else Deny

(* The revocation set (§5.1, post-0.8.3.25 rev 3 S-7): one marker per revoked
   capability, at [revocations/<hex hash>] under this peer. Markers are the SOLE
   revocation authority -- a capability's own storage path is an index, never read
   as evidence either way. *)
let revocation_marker_path ~local_peer (h : string) : string =
  "/" ^ local_peer ^ "/system/capability/revocations/" ^ Model.hex h

let revocation_marker_exists ~local_peer ~store (h : string) : bool =
  Store.get_at store ~path:(revocation_marker_path ~local_peer h) <> None

(* [in_revocation_subtree] -- does a canonical path lie in a GROW-ONLY set? The subtree
   itself or anything below it; a sibling that merely shares the prefix
   ([.../revocationsX]) is NOT inside. Rev 4/5/6 reserve, through this ONE predicate:
   system/capability/revocations/ and withdrawals/ (written only by revoke) and
   system/peer/revocations/ and successions/ (S-9 / S-14). The tree handler's guard and
   unregister's both ask it. A NEW verified peer revocation is the one bind the tree
   handler admits under it ([in_peer_revocation_subtree], peer.ml). *)
let under_dir ~(dir : string) (path : string) = String.equal path dir || starts_with ~prefix:(dir ^ "/") path

let in_peer_revocation_subtree ~local_peer (path : string) : bool =
  under_dir ~dir:("/" ^ local_peer ^ "/system/peer/revocations") path

let in_revocation_subtree ~local_peer (path : string) : bool =
  under_dir ~dir:("/" ^ local_peer ^ "/system/capability/revocations") path
  || under_dir ~dir:("/" ^ local_peer ^ "/system/capability/withdrawals") path
  || in_peer_revocation_subtree ~local_peer path
  || under_dir ~dir:("/" ^ local_peer ^ "/system/peer/successions") path

(* is_revoked (§5.1) as post-0.8.3.25 rev 3-6 S-7 / S-9 restate it: a chain is revoked
   if ANY link carries a marker, or any_key_revoked(link): every granter and the grantee
   (S-9), and for a multi-granter root fewer than `threshold` live, unwithdrawn
   signatures by unrevoked keys (rev 4). A link that does not resolve is revoked (fail
   closed), and so is a cycle. [key_revoked] answers whether a key's state revokes a
   link stamped with its created_at; the default reads the tree only, the peer adds its
   bounded cache. *)
let is_revoked ?key_revoked ~local_peer ~store (capability : Model.entity)
    (included : (string * Model.entity) list) : bool =
  let key_revoked = match key_revoked with Some f -> f | None -> default_key_revoked ~local_peer ~store in
  let resolve_fn = resolve included store in
  let any_key_revoked (link : Model.entity) =
    let stamp = Model.uint_field link "created_at" in
    let kr h = key_revoked h ~stamp in
    (match Model.bytes_field link "grantee" with Some g -> kr g | None -> false)
    ||
    match multi_granter_of_entity link with
    | Some mg ->
        Int64.compare
          (Int64.of_int (List.length (live_signers ~key_revoked ~local_peer ~store ~resolve_fn link mg included)))
          mg.threshold
        < 0
    | None -> ( match Model.bytes_field link "granter" with Some g -> kr g | None -> false)
  in
  let rec walk visited (current : Model.entity) =
    if List.mem current.Model.hash visited then true             (* cycle (defensive) *)
    else if revocation_marker_exists ~local_peer ~store current.Model.hash then true
    else if any_key_revoked current then true
    else
      match Model.bytes_field current "parent" with
      | None -> false                                            (* root reached, none revoked *)
      | Some ph -> (
          match resolve_fn ph with
          | None -> true                                         (* unresolvable link *)
          | Some parent -> walk (current.Model.hash :: visited) parent)
  in
  walk [] capability

(* ── S-7 rev 6: a group the local peer holds ─────────────────────────────────────
   A `system/capability/multi-granter` entity {signers sorted bytewise ascending,
   threshold}, bound at system/capability/multi-granters/{hex(content_hash)}. A root's
   group is found by sorting its signers, hashing {signers, threshold} as that entity,
   and one lookup -- and the hash BOUND there must equal the computed one (a binding
   under the right key with different content is not the group). *)
let group_entity_of (mg : multi_granter) : Model.entity =
  Model.make ~typ:"system/capability/multi-granter"
    (Cbor.Map
       [ (Cbor.Text "signers", Cbor.Array (List.map (fun s -> Cbor.Bytes s) (List.sort String.compare mg.signers)));
         (Cbor.Text "threshold", Cbor.Uint mg.threshold) ])

let group_path ~local_peer (group_hash : string) : string =
  "/" ^ local_peer ^ "/system/capability/multi-granters/" ^ Model.hex group_hash

let group_held ~local_peer ~store (mg : multi_granter) : bool =
  let e = group_entity_of mg in
  match Store.hash_at store ~path:(group_path ~local_peer e.Model.hash) with
  | Some bound -> hash_equals bound e.Model.hash
  | None -> false

(* ── S-7 case (b), carried as the target (post-0.8.3.25 rev 4-6) ──────────────────

   §3.2 requires `capability` on every non-connect EXECUTE. In a case-(b) revoke it IS
   the target ([params.token]), and the chain step checks a different predicate for it:

     (i)  the target's chain verifies to this peer BY SIGNATURE AND ROOT
          ([case_b_chain_verifies]) -- every link signed by its granter, each link's
          granter its parent's grantee, the root rooted here. NOT expiry and NOT
          revocation; attenuation and caveats are not read either.
     (ii) the author is the granter of a link at or above the target, giving
          [Case_b_marker] (charged to the chain's ROOT GRANTEE, rev 5); or the target IS
          a multi-granter root and the author is one of its signers with a verifying
          signature on it, giving [Case_b_withdraw].

   A WITHDRAWAL (rev 5/6) is accepted when the root's `audience` is the local peer, the
   author is in `signers`, and the author's own signature on the root verifies; then
     - the root VALID HERE (M6: the local peer signed, and `threshold` live --
       unwithdrawn, unrevoked-key -- signatures verify): charged to the root grantee;
     - otherwise PRE-THRESHOLD: accepted only when the local peer HOLDS the root's group,
       and charged to the withdrawing constituent.
   READING (reported upstream): "pre-threshold" is decided by whether the root is valid
   HERE, never by a bare signature count -- a root `threshold` OTHER constituents signed
   and the local peer did not is not valid here, so its withdrawal needs the held group
   and is charged to the constituent.
   A revoke authored by the root's `audience` (the local peer's own key) with
   `capability` = the root is case (a) (rev 5). A constituent's revoke of a link BELOW
   the root is [Case_b_deny] (rev 5: a constituent is a granter only to withdraw).

   A request for which this answers [Case_b_deny] is case (a) on that same capability
   (Q-31, rev 5). *)
type case_b = Case_b_marker | Case_b_withdraw | Case_b_deny

let revoke_target_is_capability (exec : Model.entity) : bool =
  let params = try Option.map Model.of_cbor (Model.field exec "params") with _ -> None in
  match Model.bytes_field exec "capability", Option.bind params (fun p -> Model.bytes_field p "token") with
  | Some c, Some t -> hash_equals c t
  | _ -> false

let case_b_chain_verifies ?local_hash ~local_peer ~resolve_fn (target : Model.entity)
    (included : (string * Model.entity) list) : Model.entity list option =
  match collect_chain target ~resolve_fn with
  | Error _ -> None
  | Ok chain ->
      let n = List.length chain in
      let root = List.nth chain (n - 1) in
      let root_ok =
        match multi_granter_of_entity root with
        | Some mg -> verify_multisig_root ~case_b:true ?local_hash ~local_peer ~resolve_fn root mg included
        | None -> (
            match Model.bytes_field root "granter" with
            | Some gh -> (match resolve_fn gh with Some g -> Identity.peer_id_of g = Some local_peer | None -> false)
            | None -> false)
      in
      let link_ok i (current : Model.entity) =
        if is_multisig current then i = n - 1
        else
          (match Model.bytes_field current "granter" with
           | Some gh -> (
               match find_signature ~target:current.Model.hash included, resolve_fn gh with
               | Some sgn, Some granter ->
                   (match Model.bytes_field sgn "signer" with Some s -> hash_equals s gh | None -> false)
                   && Identity.verify_signature sgn granter
               | _ -> false)
           | None -> false)
          && (i = n - 1
              ||
              let parent = List.nth chain (i + 1) in
              match Model.bytes_field parent "grantee", Model.bytes_field current "granter" with
              | Some pg, Some cg -> hash_equals pg cg
              | _ -> false)
      in
      if root_ok && List.for_all Fun.id (List.mapi link_ok chain) then Some chain else None

(* [case_b_classify] answers the case and the CHARGED PARTY (rev 5/6 quota): the chain's
   root grantee for a marker and for a withdrawal from a root valid here; the
   withdrawing constituent for a pre-threshold withdrawal. *)
let case_b_classify ?local_hash ?key_revoked ~local_peer ~store (exec : Model.entity)
    (included : (string * Model.entity) list) : case_b * string option =
  let key_revoked = match key_revoked with Some f -> f | None -> default_key_revoked ~local_peer ~store in
  let params = try Option.map Model.of_cbor (Model.field exec "params") with _ -> None in
  match Model.bytes_field exec "author", Option.bind params (fun p -> Model.bytes_field p "token") with
  | Some author, Some token_h -> (
      let resolve_fn = resolve included store in
      match resolve_fn token_h with
      | None -> (Case_b_deny, None)
      | Some target -> (
          match multi_granter_of_entity target with
          | Some mg ->
              (* The target is a multi-granter root: a constituent's withdrawal. *)
              let lm = local_member ?local_hash ~local_peer ~resolve_fn mg in
              let structural =
                multisig_structure_ok target mg
                && (match lm with Some m -> not (hash_equals m author) | None -> false)
                && List.exists (hash_equals author) mg.signers
                && List.exists (hash_equals author) (verifying_signers ~resolve_fn target mg included)
              in
              if not structural then (Case_b_deny, None)
              else
                let valid_here =
                  (match lm with
                   | Some m -> List.exists (hash_equals m) (verifying_signers ~resolve_fn target mg included)
                   | None -> false)
                  && Int64.compare
                       (Int64.of_int (List.length (live_signers ~key_revoked ~local_peer ~store ~resolve_fn target mg included)))
                       mg.threshold
                     >= 0
                in
                (* A withdrawal the author already made changes nothing (grow-only, 200,
                   no charge): it is answered as one, whatever the count now says --
                   otherwise the author's own withdrawal would turn its repeat into a
                   pre-threshold request. *)
                if withdrawal_exists ~local_peer ~store ~root:target.Model.hash ~signer:author then
                  (Case_b_withdraw, None)
                else if valid_here then (Case_b_withdraw, Model.bytes_field target "grantee")
                else if group_held ~local_peer ~store mg then (Case_b_withdraw, Some author)
                else (Case_b_deny, None)
          | None -> (
              match case_b_chain_verifies ?local_hash ~local_peer ~resolve_fn target included with
              | None -> (Case_b_deny, None)
              | Some chain ->
                  if List.exists
                       (fun link ->
                         match Model.bytes_field link "granter" with
                         | Some g -> hash_equals g author
                         | None -> false)       (* a multi-granter root's signers are not granters of links below it *)
                       chain
                  then (Case_b_marker, Model.bytes_field (List.nth chain (List.length chain - 1)) "grantee")
                  else (Case_b_deny, None))))
  | _ -> (Case_b_deny, None)

let case_b_decide ?local_hash ?key_revoked ~local_peer ~store (exec : Model.entity)
    (included : (string * Model.entity) list) : case_b =
  fst (case_b_classify ?local_hash ?key_revoked ~local_peer ~store exec included)

(* [chain_earliest_expiry] -- S-7 rev 5: "a marker's expires_at is the earliest
   expires_at on the target's chain (absent only if no link has one)". Walks what
   resolves, from the target to the root. *)
let chain_earliest_expiry ~resolve_fn (target : Model.entity) : int64 option =
  let rec go acc depth (cur : Model.entity) =
    let acc = min_defined [ acc; Model.uint_field cur "expires_at" ] in
    if depth > 64 then acc
    else
      match Model.bytes_field cur "parent" with
      | None -> acc
      | Some ph -> ( match resolve_fn ph with Some p -> go acc (depth + 1) p | None -> acc)
  in
  go None 0 target

(* verify_request (§5.2) returns the verdict the dispatcher maps:
     - authentication-class failures -> 401;
     - [Req_authz_deny] -> 403 capability_denied (the chain);
     - [Req_expired] / [Req_not_yet_valid] -> the chain verified and the time did not:
       the dispatcher answers 403 capability_expired / capability_not_yet_valid AFTER
       check_permission, so S-5's pinned order (chain, scope and expiry, then
       revocation) holds;
     - REVOCATION IS NOT DECIDED HERE (rev 5/6): the dispatcher asks it after scope and
       expiry, so an out-of-scope AND revoked capability answers capability_denied.
   [Unresolvable_grantee] is raised through (-> 401 per §5.5 carve-out). *)
type req_verdict = Req_allow | Req_authn_fail | Req_authz_deny | Req_chain_too_deep | Req_expired | Req_not_yet_valid

let verify_request ?(case_b = false) ?local_hash ?key_revoked ~local_peer ~store (env : Model.envelope) : req_verdict =
  let exec = env.root in
  let included = env.included in
  match find_signature ~target:exec.hash included with
  | None -> Req_authn_fail
  | Some sgn ->
      let author_h = Model.bytes_field exec "author" in
      let signer_ok = match Model.bytes_field sgn "signer", author_h with
        | Some s, Some a -> hash_equals s a | _ -> false in
      if not signer_ok then Req_authn_fail
      else
        match Option.bind author_h (fun a -> Model.included_get env a) with
        | None -> Req_authn_fail
        | Some author ->
            if not (Identity.verify_signature sgn author) then Req_authn_fail
            else
              match Option.bind (Model.bytes_field exec "capability")
                      (fun c -> Model.included_get env c) with
              | None -> Req_authz_deny
              | Some capability ->
                  if chain_exceeds_depth ~store capability included then Req_chain_too_deep
                  else if case_b then
                    (if case_b_decide ?local_hash ?key_revoked ~local_peer ~store exec included = Case_b_deny then Req_authz_deny
                     else Req_allow)
                  else
                  (match chain_verdict ?local_hash ~local_peer ~store capability included with
                   | Chain_denied -> Req_authz_deny
                   | v ->
                       let grantee_ok = match Model.bytes_field capability "grantee", author_h with
                         | Some g, Some a -> hash_equals g a | _ -> false in
                       if not grantee_ok then Req_authz_deny
                       else match v with
                         | Chain_expired -> Req_expired
                         | Chain_not_yet_valid -> Req_not_yet_valid
                         | _ -> Req_allow)

(* ── §1.4 PD-2: outbound sub-dispatch authorization ───────────────────────── *)

(* Strip the §1.4 scheme and leading peer segment, answering the PEER-RELATIVE path.

   §1.4 admits three spellings of one address -- "system/tree", "/{peer}/system/tree"
   and "entity://{peer}/system/tree" -- and §1.4's PD-2 block requires Dimension 1's
   handler pattern to be the target uri's peer-relative path, because a grant names
   HANDLERS and a handler pattern never carries a peer segment. Matching a grant
   against the absolute or schemed form matches nothing, silently, which reads at the
   wire as an authority refusal.

   The first segment is dropped ONLY when it is a peer_id. A peer-relative
   "system/protocol/connect" must not lose "system" -- the standing defect on
   [smalltalk] and [forth], where an unconditional strip made every self-minted grant
   unusable while the handshake stayed green. *)
let peer_relative_of (uri : string) : string =
  let p = normalize_uri uri in
  if String.length p = 0 || p.[0] <> '/' then p
  else
    match String.split_on_char '/' p with
    | "" :: seg :: rest when is_peer_id seg -> String.concat "/" rest
    | "" :: rest -> String.concat "/" rest
    | _ -> p

(* Store key of a handler's OWN grant (§6.8: system/capability/grants/{pattern}),
   tolerant of the pattern arriving absolute or peer-relative.

   §6.6's tree walk answers an ABSOLUTE pattern because store keys are absolute, while
   the grant path is built from the PEER-RELATIVE one. The two are one segment apart
   and concatenating the wrong one yields a doubled peer segment whose lookup misses --
   which fails closed as "no handler grant" and is indistinguishable, at the wire, from
   a genuine authority refusal. *)
let grant_path_for ~(local_peer : string) (pattern : string) : string =
  let prefix = "/" ^ local_peer ^ "/" in
  let n = String.length prefix in
  let rel =
    if String.length pattern >= n && String.sub pattern 0 n = prefix
    then String.sub pattern n (String.length pattern - n)
    else pattern
  in
  "/" ^ local_peer ^ "/system/capability/grants/" ^ rel

(* Verify a presented reentry credential against §1.4's clauses and, where they all
   hold, answer the [peers] scope Dimension 4 relaxes to. [None] relaxes nothing.

   Every clause is required and failing any relaxes nothing:
     - the chain ROOT granter resolves to the TARGET peer, and is NOT a multi-signature
       root -- a K-of-N root is a GROUP's authority and never relaxes Dimension 4
       ([verify_capability_chain] refuses the quorum arm in a foreign frame, which is
       where that rule lands);
     - the LEAF grantee is the local peer;
     - valid (per-link signatures, temporal, attenuation, caveats) and not revoked. *)
let target_minted_peers_relaxation ~(local_peer : string) ~(target_peer : string) ~store
    (cred : Model.entity) (included : (string * Model.entity) list) : scope option =
  (* Nothing to relax -- the default already covers this peer. Treating a
     self-targeted credential as a relaxation would make the exemption reachable with
     no foreign mint at all. *)
  if String.equal target_peer local_peer then None
  else
    let verdict =
      (* An unresolvable grantee inside the credential raises rather than denying; a
         credential we cannot fully verify relaxes NOTHING, and it must not turn the
         sub-dispatch into a 401 about someone else's chain. *)
      try verify_capability_chain ~root_peer:target_peer ~local_peer ~store cred included
      with _ -> Deny
    in
    if verdict <> Allow then None
    else if is_revoked ~local_peer ~store cred included then None
    else
      let resolve_fn = resolve included store in
      let grantee_is_local =
        match Model.bytes_field cred "grantee" with
        | Some gh -> (
            match resolve_fn gh with
            | Some ge -> Identity.peer_id_of ge = Some local_peer   (* §7.4 peer_id_of *)
            | None -> false)
        | None -> false
      in
      if not grantee_is_local then None
      else
        (* The credential's own [peers] scope is what Dimension 4 relaxes TO. Absent
           means the granter -- the target peer -- which is the ordinary reentry
           shape: "you may dispatch back to me". *)
        match grants_of_token cred with
        | g :: _ -> Some (Option.value ~default:{ incl = [ target_peer ]; excl = [] } g.peers)
        | [] -> None

(* §1.4's PD-2 gate: check_permission run BEFORE a locally-originated sub-dispatch
   LEAVES the peer, with all four dimensions applied.

   ONE GATE AND ONE EXEMPTION, in §1.4's own words:
     - the EXECUTING HANDLER'S GRANT decides all four dimensions (§6.8), evaluated in
       the LOCAL frame, with Dimension 1's pattern the target uri's PEER-RELATIVE path;
     - a valid capability MINTED BY THE TARGET PEER naming this peer as grantee relaxes
       Dimension 4 (peers) AND ONLY DIMENSION 4, to the peers that capability covers,
       evaluated in the TARGET's frame.

   "The target answers WHERE; the handler's grant answers WHAT." A credential is NOT a
   grant: with no handler grant there is nothing to supply Dimensions 1-3, so the
   sub-dispatch is refused however good the credential is. That is the COMPOSE, and the
   BYPASS it is distinguished from is a peer that treats the credential as a standalone
   authorizer and steers past its own grant -- §6.8's confused-deputy substitution. Both
   obvious vectors agree under either reading (sources agree -> allow, no source ->
   refuse), so the only input that separates them is a VALID credential presented to a
   handler whose own grant does NOT cover the request, which MUST refuse.

   A credential failing any verification clause relaxes NOTHING and the handler grant
   gates unrelaxed -- it does not turn the verdict into an error.

   [target_peer] is supplied by the caller rather than derived here: on the §6.11
   reentry seam the uri may be PEER-RELATIVE and the destination is the connection's
   remote, so [extract_peer uri local] would answer the LOCAL peer and Dimension 4 would
   pass vacuously on the default {include: [local]} -- the exemption would then never be
   exercised and a bypass would read as a compose.

   [cred = None] is the ambient arm: Dimension 4 is decided by the handler's grant
   alone. *)
let check_outbound_sub_dispatch ~(local_peer : string) ~(target_peer : string)
    ~(handler_pattern : string) ~(operation : string) ~store ~(handler_grant : Model.entity)
    ~(resource : Cbor.t) ~(cred : Model.entity option)
    (included : (string * Model.entity) list) : bool =
  (* Computed FIRST and consulted LAST, so no credential can stand in for 1-3. *)
  let relax_to =
    match cred with
    | None -> None
    | Some c -> target_minted_peers_relaxation ~local_peer ~target_peer ~store c included
  in
  (* V-4 (0.8.3.24): readability is a PRECONDITION, checked before any relaxation.
     [grants_of_token] runs [grant_readable] -- the peers-value test included -- over
     the handler grant, so a grant with an unreadable `peers` never reaches the
     [|| relax_to] below and no credential rescues it; the credential's own grant goes
     through the same [grants_of_token] in [target_minted_peers_relaxation]. *)
  let grant_ok (g : grant) =
    matches_scope ~local_peer ~kind:Path_scope handler_pattern g.handlers
    && matches_scope ~local_peer ~kind:Id_scope operation g.operations
    && check_resource_scope ~local_peer ~granter_peer:local_peer resource g.resources
    (* Dimension 4. §5.2's default for an absent [peers] scope is
       {include: [local_peer_id]}, so a foreign target fails unless this grant names it
       or a target-minted credential relaxes it. *)
    (* Every `peers` matcher runs §5.2's three steps (0.8.3.21) -- the grant's own
       scope and the credential's relaxation alike. An unreadable relaxation relaxes
       nothing. *)
    && (peers_match ~local_peer target_peer
          (Option.value ~default:{ incl = [ local_peer ]; excl = [] } g.peers)
        || (match relax_to with
            | Some s -> peers_match ~local_peer target_peer s
            | None -> false))
  in
  List.exists grant_ok (grants_of_token handler_grant)
