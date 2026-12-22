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
(* Post-0.8.3.29 DRAFT 2 D-15 (F161): canonicalize's FIRST step is §1.4's normalize, so
   `entity://{p}/x` canonicalizes as `/{p}/x` -- the scheme's `//` is URI syntax, not an
   empty segment. Still total. normalize is the identity on every input that does not
   start with `entity://`, so a caller that normalized first (dispatch_path) is unchanged.
   Until D-15 `entity://{p}/x` fell to the peer-relative arm below and became
   `/{local}/entity://{p}/x`: unmatchable, and refused at admission for its `//`.
   PLANT P-D15: drop the normalize -> m1_post29 "D15" rows red. *)
let canonicalize ~local_peer (path : string) : string =
  let path = normalize_uri path in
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

(* Post-0.8.3.29 DRAFT 2 D-16 (F162, F163): §1.4's path rules, at their ONE site.
   A path holds no control character -- U+0000..U+001F or U+007F -- and no empty segment
   (`//`). Every other character is valid: C1 (U+0080..U+009F) is two UTF-8 bytes, both
   >= 0x80, and SPACE is a naming character. A byte test is exact here: in UTF-8 a byte
   <= 0x1F or = 0x7F is always that code point, never part of a multi-byte sequence.
   Called by [validate_absolute_path] first (dispatch, storage) and by §6.5 admission on
   each normalized resource entry (Peer.resource_inadmissible). Until D-16 only NUL was
   refused, and only at the tree handler; `a\x01b` was stored.
   PLANT P-D16: test NUL only -> m1_post29 "D16" rows red. *)
let path_rules_hold (path : string) : bool =
  let n = String.length path in
  let rec go i =
    if i >= n then true
    else
      let c = Char.code path.[i] in
      if c <= 0x1F || c = 0x7F then false
      else if c = Char.code '/' && i + 1 < n && path.[i + 1] = '/' then false
      else go (i + 1)
  in
  go 0

(* §5.4 validate_absolute_path, whole: §1.4's path rules FIRST (D-16), absolute, a
   peer-id-shaped first segment, and not a non-canonical spelling of one. NEVER_MATCH
   fails by construction. *)
let validate_absolute_path (path : string) : bool =
  path_rules_hold path
  && starts_with ~prefix:"/" path && is_peer_id (first_segment path) && not (non_canonical_peer_segment path)

(* §1.4 dispatch_path, as ONE function: normalize -> canonicalize (total; may yield
   NEVER_MATCH) -> validate_absolute_path, the verdict CONSUMED. [None] is §1.4's
   `error(400, "invalid_path")`. The wire address gate (Peer.dispatch), the
   dispatch-outbound target and [extract_peer] all call THIS, so the parser that decides
   what a uri names is the same parser everywhere (post-0.8.3.30 D DRAFT 2 item 1).
   [canonicalize] normalizes first itself (D-15); the explicit [normalize_uri] is the
   pseudocode's first line and the identity on its own output. *)
let dispatch_path ~local_peer (uri : string) : string option =
  let canonical = canonicalize ~local_peer (normalize_uri uri) in
  if validate_absolute_path canonical then Some canonical else None

(* NO_PEER (D DRAFT 2 item 1): what [extract_peer] answers for a uri [dispatch_path]
   refuses. It is NOT a peer-id -- the empty string fails [is_peer_id] and
   [Peer_id.is_canonical] by length -- so §3.6's "a comparand that is not a peer-id
   satisfies no grant" refuses it at every `peers` matcher ([peers_match] tests
   [is_canonical_peer_id target] before any pattern, so not even "*" covers it), and it
   never equals [local_peer], so no caller reads it as local. *)
let no_peer = ""

(* §5.2 extract_peer, REPLACED by post-0.8.3.30 D DRAFT 2 item 1 (core @ 16cf700, not
   yet folded):
     canonical = dispatch_path(uri, local_peer_id)
     if canonical is error: return NO_PEER
     return split(canonical[1:], "/")[0]
   A peer-relative uri targets the local peer because canonicalization qualifies it; a
   uri dispatch_path refuses (`entity://X/...` with X not a peer_id, an absolute
   `/system/tree`, a non-canonical peer segment, NEVER_MATCH) targets NO peer and is
   never read as local.
   BEFORE (v0.8.0 -> 2026-11-01): the first segment of the normalized uri if it was
   peer-id-SHAPED, else LOCAL -- so `entity://not-a-peer/system/tree` was the local peer,
   satisfied the absent-`peers` default {include: [local]}, and on dispatch-outbound was
   then rewritten to the connection's remote (the caller). F195.
   PLANT P-K13-EP: restore that fallback -> m1_k13 "EP" rows red. *)
let extract_peer ~local_peer (uri : string) : string =
  match dispatch_path ~local_peer uri with
  | None -> no_peer
  | Some canonical -> first_segment canonical

(* The survivors of a [resource]'s targets after the caller's own excludes -- §5.2
   [effective_targets], the ONE derivation the authorizer (below) and the handler
   ([effective_targets]) share (§5.2: "THE AUTHORIZER AND THE HANDLER MUST BOTH DERIVE
   THEIR SUBJECT FROM THIS ONE FUNCTION"). F156's arm is first: an unmatchable caller
   exclude covers every target. *)
let effective_survivors ~local_peer (targets : string list) (caller_excl : string list) : string list =
  if List.exists (fun x -> String.equal (canonicalize ~local_peer x) never_match) caller_excl then []
  else
    List.filter
      (fun t ->
        let ct = canonicalize ~local_peer t in
        not (List.exists (fun x -> matches_pattern ct (canonicalize ~local_peer x)) caller_excl))
      targets

let is_pattern_target (ct : string) : bool =
  String.length ct > 0 && ct.[String.length ct - 1] = '*'

let strip_wildcard (p : string) : string =
  if String.equal p "*" then ""
  else if String.length p >= 2 && String.sub p (String.length p - 2) 2 = "/*" then String.sub p 0 (String.length p - 2)
  else p

(* §5.2's after_peer (0.8.3.36, -M): [p] without its first segment ("/{seg}/rest" ->
   "rest"). "*" and "/*" (every path of every peer) give "*"; any other one-segment path,
   "". *)
let after_peer (p : string) : string =
  if String.equal p "*" || String.equal p "/*" then "*"
  else if String.length p < 1 then ""
  else
    match String.index_from_opt p 1 '/' with
    | None -> ""
    | Some i -> String.sub p (i + 1) (String.length p - i - 1)

(* §5.2's is_pattern: the path contains "*". *)
let is_pattern_path (p : string) : bool = String.contains p '*'

(* §5.2 patterns_overlap (0.8.3.36, -M): true if some concrete path could match both. The
   error direction is the contract -- a wrong true over-refuses, a wrong false skips a
   grant exclude -- so this MAY answer true more often than the spec's function and MUST
   NOT answer false more often.
     1. A concrete operand: it overlaps a pattern exactly when the pattern matches it.
     2. A `/*/` operand on either side: compare what follows each operand's first segment
        ([after_peer]), the step [matches_pattern] takes, so the two cannot disagree.
     3. Otherwise: one fixed prefix contains the other.
   BEFORE (until 2026-11-27): step 3 only. `/*/secret` against `/{P}/secret` share no
   character prefix, so the grant exclude was skipped (the -M hole); and `/{P}/a` against
   `/{P}/a/*` overlapped although `/*` gives a subtree no bare-prefix self-match.
   PLANT (measured 2026-11-27): drop step 2 -> 2 red (m1_fold39 "M overlap /*/secret/*
   /{P}/secret/*" and its check_resource_scope row). *)
let rec patterns_overlap (a : string) (b : string) : bool =
  if not (is_pattern_path a) then matches_pattern a b
  else if not (is_pattern_path b) then matches_pattern b a
  else if starts_with ~prefix:"/*/" a || starts_with ~prefix:"/*/" b then
    patterns_overlap (after_peer a) (after_peer b)
  else
    let pa = strip_wildcard a and pb = strip_wildcard b in
    starts_with ~prefix:pb pa || starts_with ~prefix:pa pb

(* check_resource_scope -- §5.2's pseudocode, whole (K-33 follow-up, 2026-10-20). Until
   then this was "concrete-target subset only": it skipped caller-excluded targets inline
   (a second derivation of the effective set), never ran [validate_absolute_path] on a
   concrete target -- so F164's `/not-a-peer-id/x` passed scope here and reached the store
   as 404, where the text and the reference answer 403 -- and had no pattern arm, so a
   pattern target was judged only on include coverage and a grant exclude overlapping it
   was never required to be covered by a caller exclude.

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
  (* PT follow-up (2026-10-24): §5.2's loop, nothing before it. Two departures removed,
     both shared by the five M1 peers and by neither the text nor the reference
     CheckResourceScope: (a) an up-front `not (exclude_is_unmatchable s.excl)` that ran
     once, before any target -- so an EMPTY effective set (every target caller-excluded)
     under a grant carrying a NEVER_MATCH exclude refused, where the text loops over
     nothing and answers true; (b) a leading `targets <> [] &&` -- an empty list is
     §3.2's 400 invalid_request at admission (D-11), not a scope refusal here. The
     sentinel refusal now lives ONLY in the per-target loop, in both arms, first.
     UNGUARDED by dimension on purpose, unlike [matches_scope]'s: [s] here is always the
     RESOURCES dimension (§5.2 fixes it as path-scope). PLANTS: re-hoist (a) -> PT CRS12
     red; re-add (b) -> PT CRS13 red. *)
  List.for_all
    (fun tgt ->
      let ct = canonicalize ~local_peer tgt in
      (* Concrete targets are validated at the protocol boundary, verdict consumed. *)
      if (not (is_pattern_target ct)) && not (validate_absolute_path ct) then false
      else if not (covered_grant s.incl ct) then false   (* not in grant include (granter frame) *)
      else if is_pattern_target ct then
        (* every grant exclude overlapping the pattern must be covered by a caller exclude *)
        List.for_all
          (fun ge ->
            let cge = canonicalize ~local_peer:granter_peer ge in
            (not (String.equal cge never_match))
            && ((not (patterns_overlap ct cge)) || covered_local caller_excl cge))
          s.excl
      else
        (* concrete: must not be in grant exclude; the sentinel is tested first (granter frame) *)
        List.for_all
          (fun ge ->
            let cge = canonicalize ~local_peer:granter_peer ge in
            (not (String.equal cge never_match)) && not (matches_pattern ct cge))
          s.excl)
    (effective_survivors ~local_peer targets caller_excl)

(* granter_frame (§PR-8 / §5.5a) — the frame a presented capability's resource patterns
   are evaluated in: its GRANTER's peer_id. A multi-signature root (M3: root-only; its
   `granter` is a {signers, threshold} map) is valid only where the local peer is a
   signer and has signed (landed section 5.5 M6), so its frame is the local peer. A single-signature granter is resolved
   through the REQUEST'S VIEW ([resolve_fn]: `included`, then durable state) and its
   peer_id derived (§7.4 peer_id_of). [None] -- an unresolvable granter, one with no
   peer_id, or no granter at all -- is a REFUSAL at the call site, NEVER the local frame
   (post-0.8.3.25 rev 10, kept by revision 11: "a resolution that fails is a refusal,
   never a fallback"). Until 2026-10-11 this answered None for an unresolvable granter
   and the dispatcher framed the capability at the local peer -- fail-open the day the
   store stopped holding every identity a caller ever carried. *)
let granter_frame ~local_peer ~resolve_fn (cap : Model.entity) : string option =
  match Model.field cap "granter" with
  | Some (Cbor.Map _) -> Some local_peer
  | Some (Cbor.Bytes gh) -> Option.bind (resolve_fn gh) Identity.peer_id_of
  | _ -> None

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


(* check_permission gates the wire request at the dispatch authorization boundary.
   [~granter_peer] is the §PR-8 canonicalization frame for the cap's grant resource
   patterns (resolved at the dispatch site via [granter_frame]); every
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

(* The per-grant scope test both of them share (§5.2: "Implementations MAY share the
   scope-matching inner loop between check_grant_covers and check_permission"). *)
let grant_covers ~local_peer ~granter_peer ~operation ~handler_pattern ~target_peer ~resource (g : grant) : bool =
  matches_scope ~local_peer ~kind:Id_scope operation g.operations
  && matches_scope ~local_peer ~kind:Path_scope handler_pattern g.handlers
  && (let peers = Option.value ~default:{ incl = [ local_peer ]; excl = [] } g.peers in
      peers_match ~local_peer target_peer peers)
  && (match resource with
      | None -> true
      | Some r -> check_resource_scope ~local_peer ~granter_peer r g.resources)

(* [constraint_keys] -- the keys the target handler declares (S-13 rev 4), read by the
   dispatcher from its stored system/handler; [] (the default) = declares none, which
   is every built-in handler's declaration. *)
(* core -G G4 (PROPOSAL-POST-0.8.4-G-A Amendment 1 §10.2, a [MUST]): "When
   `check_permission` allows a request, the entry it matched is the first entry of the
   presented capability's `grants`, in order, that passes every test of its loop. A handler
   that applies a grant's `allowances` or `constraints` to the request applies that
   entry's." [matched_grant] IS check_permission's loop, answering that entry (or [None] =
   DENY); [check_permission] is [matched_grant <> None], so the two cannot disagree about
   which entry allowed. The dispatcher calls [matched_grant] and holds the entry it answers
   (Peer.dispatch); a handler that needs a grant's allowances or constraints reads THAT
   entry, never a re-selection over the caller's `grants` (no handler on this peer applies
   either today: it hosts no EXTENSION-QUERY / -SUBSTITUTE).
   PLANT P-G4 (select the first entry by `operations` / `handlers` alone) -> m1_k07f "G-5"
   row red. *)
let matched_grant ?(constraint_keys = []) ~local_peer ~granter_peer (exec : Model.entity) (token : Model.entity)
    ~(handler_pattern : string) : grant option =
  let operation = Option.value ~default:"" (Model.text_field exec "operation") in
  let uri = Option.value ~default:"" (Model.text_field exec "uri") in
  let target_peer = extract_peer ~local_peer uri in
  let resource = Model.field exec "resource" in
  let grant_ok g =
    constraints_declared ~constraint_keys g
    && grant_covers ~local_peer ~granter_peer ~operation ~handler_pattern ~target_peer ~resource g
  in
  List.find_opt grant_ok (grants_of_token token)

let check_permission ?(constraint_keys = []) ~local_peer ~granter_peer (exec : Model.entity) (token : Model.entity)
    ~(handler_pattern : string) : verdict =
  match matched_grant ~constraint_keys ~local_peer ~granter_peer exec token ~handler_pattern with
  | Some _ -> Allow
  | None -> Deny

(* §5.2 check_grant_covers: the grant-probe helper -- check_permission's scope loop with
   the target tuple supplied directly. [handler_path] is the uri the dispatch WOULD
   target and serves both as the handler pattern and, through [extract_peer], as the
   source of the target peer -- so a [handler_path] dispatch_path refuses yields NO_PEER
   and DENIES under every grant (D DRAFT 2 item 1; §3.6 rule 2), the absent-`peers`
   default {include: [local]} included. An absent capability, or one that is not a
   capability token, has no grants: DENY (0.8.3.19). Added 2026-11-01 (K-C-13): §5.2 says implementations SHOULD expose it, and this peer had
   none.
   ALIGNED 2026-12-07 (M1 alignment A1) to §5.2's pseudocode line by line, because `revoke`
   and `configure` now CALL it (§6.2 *`revoke` and `configure` are authorized on the path
   they write*, 0.8.3.42) and it had drifted from the text in two places:
     - FRAME. `frame = frame_of(capability, local_peer_id, ctx)` / `if frame is null: return
       DENY` (0.8.3.32): the resources dimension is read in the capability's GRANTER's frame
       ([granter_frame] through [resolve_fn], the request's view), and an unresolvable
       granter DENIES. BEFORE: "The resource dimension is judged in the local frame (the
       pseudocode's `local_peer_id`)" -- so a foreign-granted relative pattern
       (`system/capability/revocations/*`, the GRANTER's tree) covered a LOCAL marker path.
     - CONSTRAINTS. `if not constraints_declared(grant, handler_pattern, target_peer,
       local_peer_id): continue` (0.8.3.42): [constraint_keys] is the declaration of the
       handler [handler_path] names on THIS peer, supplied by the caller (default: none,
       every built-in's); a handler on another peer declares none, so it is forced to []
       when the target peer is not the local one. BEFORE: no constraints skip at all -- an
       entry carrying an undeclared `constraints` key covered.
   PLANT P-A1 (drop the `peers` match inside [grant_covers], which this and
   [check_permission] share) -> m1_align5 "A1" rows red; P-A1F / P-A1C (the local frame /
   no constraints skip back) -> m1_align5 "A1 frame" / "A1 constraints" rows red. *)
let check_grant_covers ?(constraint_keys = []) ~local_peer ~(resolve_fn : string -> Model.entity option)
    ~(handler_path : string) ~(operation : string) ~(resource_target : Cbor.t option)
    (capability : Model.entity option) : verdict =
  match capability with
  | Some token when String.equal token.Model.typ "system/capability/token" -> (
      let target_peer = extract_peer ~local_peer handler_path in
      match granter_frame ~local_peer ~resolve_fn token with
      | None -> Deny
      | Some frame ->
          let constraint_keys = if String.equal target_peer local_peer then constraint_keys else [] in
          if List.exists
               (fun g ->
                 constraints_declared ~constraint_keys g
                 && grant_covers ~local_peer ~granter_peer:frame ~operation ~handler_pattern:handler_path ~target_peer
                      ~resource:resource_target g)
               (grants_of_token token)
          then Allow
          else Deny)
  | _ -> Deny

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
          (* 0.8.3.29 F156: AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET. FIRST, before
             any target is tested: matches_pattern is false on NEVER_MATCH, so the loop
             below cannot see it, the exclude is ignored and the operation is wider than
             the request. An inbound request never reaches here with one (§6.5 admission
             refuses it, Peer.resource_inadmissible); in-process sub-dispatch can. The set
             is empty: §3.3's narrowed-to-empty, with `resource` PRESENT.
             The arm lives in [effective_survivors], shared with [check_resource_scope].
             PLANT P-F156: drop that arm -> m1_post29 "F156" rows red. *)
          (effective_survivors ~local_peer targets caller_excl, true))
  | _ -> ([], false)

(* [check_path_permission] is §6.3's handler-level path check.

   IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the enforcement wherever the
   subject is derived after dispatch, and the dispatch-level check can be made
   VACUOUS by caller-controlled input: a caller who excludes the one target its
   capability does not cover removes that target from [check_permission]'s view
   entirely, and a handler that then acts on it has authorized nothing.

   FOUR DIMENSIONS, ON ONE GRANT (core -G G1, PROPOSAL-POST-0.8.4-G-A DRAFT 1 §4). After
   `operations` and before `resources`, each grant's `peers` (absent: {include:
   [local_peer_id]}) is matched against [local_peer] by [peers_match] -- the SAME matcher
   [check_permission] runs (readability -> canonical peer-id -> id-scope match). A path
   check touches THIS peer's tree, so the peer under test is the local peer on every
   dispatch class (a path under a foreign peer-id prefix is still local namespace, §6.3
   "Peers vs resources"); §6.8's Dimension-4 relaxation is outbound-only and never reaches
   here. Every site that decides a path from a grant calls this function --
   [check_path_permission], [check_caller_path] (both of its calls), Peer.caller_path_allowed
   (tree get/put/listing filter, entries AND count, and signature keep's step g),
   Peer.own_tree_access (row 2) -- so G1 reaches all of them through this one conjunct. The
   capability handler's revoke / configure path tests called it too until 2026-12-07 (M1
   alignment A1); they now call [check_grant_covers], as §6.2 names it.
   BEFORE (until 2026-12-07): "THREE DIMENSIONS, NOT FOUR. [peers] is not consulted here
   -- the path is local by construction ..." -- so a grant scoped to another peer Q,
   beside a sibling grant that passed dispatch, listed, served and wrote a local path when
   `resource` was omitted (-G §1). PLANT P-G1 (drop the conjunct) -> m1_roundg "G-4" and
   "G-1".."G-3" rows red.

   THE FRAME (superseded 2026-10-12 by revision 14 section 5, F93). This used to read the
   grant's resources in [local_peer] for every authority, citing section 6.3's block
   [matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id)], and to
   call the granter frame a mistaken analogy with section 5.5a. Revision 14 rules the
   other way for a PRINCIPAL's capability: section 5.5a's "on every surface a target path
   is matched" reaches here, so [check_path_permission_in] takes the granter's frame; the
   serve bound and a handler's own grant keep the local one ([check_path_permission]).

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
(* REVISION 14 section 5 (F93): for a PRINCIPAL's capability, [grant.resources] is matched
   in the frame of the capability's GRANTER ([~frame]); the path stays canonicalized
   against [local_peer]. The serve bound and a handler's own grant, granted by the local
   peer, keep the local frame -- [check_path_permission] below. A foreign-granted relative
   pattern (`app/*`, the granter's app) read in the local frame made a listing show a
   local entry the dispatch check refuses. Handlers stay on the local frame: a handler
   pattern carries no peer segment (section 1.4 PD-2). *)
let check_path_permission_in ~local_peer ~(frame : string) ~(operation : string) ~(path : string)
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
      (* -G G1: `peers` against the local peer, absent = {include: [local_peer_id]} *)
      && peers_match ~local_peer local_peer (Option.value ~default:{ incl = [ local_peer ]; excl = [] } g.peers)
      && matches_scope ~local_peer:frame ~kind:Path_scope cp g.resources)
    (grants_of_token token)

let check_path_permission ~local_peer ~(operation : string) ~(path : string)
    ~(token : Model.entity) ~(handler_pattern : string) : bool =
  check_path_permission_in ~local_peer ~frame:local_peer ~operation ~path ~token ~handler_pattern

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
let check_caller_path ~local_peer ~(principal_frame : string) ~(operation : string) ~(path : string)
    ~(principal : Model.entity) ~(ceiling : Cbor.t list) ~(handler_pattern : string) : bool =
  check_path_permission_in ~local_peer ~frame:principal_frame ~operation ~path ~token:principal ~handler_pattern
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
   (S-5: "the highest end + S_MAX of every record, marker and floor the peer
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

(* 0.8.3.29 F159 / post-0.8.3.29 DRAFT 2 F160 item 1: §5.2 signature_verifies(target,
   signer_id, signer, included). EVERY check in this peer that a named signer signed a
   target, with candidates drawn from an envelope's `included`, IS this predicate: it holds
   when ANY candidate whose `target` is [target] and whose `signer` is [signer_id] verifies
   under [signer] (the signer's system/peer). Signatures by other signers, and ones by this
   signer that do not verify, are ignored -- wherever they sort. Nothing here selects one
   candidate and then judges it: `included` is outside the signed root and whoever adds to
   it would choose what is selected. Order-independent and fail-closed.
   Sites (the F160 sweep): the request's own signature (verify_request), each single-sig
   chain link (chain_verdict), each multi-sig constituent and the count of them
   (verifying_signers, so M4 and M6), the session proof in both directions
   (Peer.proof_signed: §4.6 step 2 and §4.7), a response's signature
   (Peer.response_signed_by: §3.3/§6.5's EXECUTE_RESPONSE arm), and the validator's
   dispatch-outbound gate (through chain_verdict).
   [verifying_signature] is the same test answering the candidate that satisfied it, for
   a reader downstream of the check (F160 item 6) -- it never re-selects by signer.
   History: until amendment DRAFT 2 (D-5) the request's root and every chain link took the
   FIRST signature over the target; `find_signatures_targeting` (a target-only lookup)
   was removed with DRAFT 2 F160 item 5.
   PLANTS P-F159R / P-F159L / P-F159M (the request, a chain link, a multi-sig constituent):
   take the first signature by the signer and judge it -> m1_amend2 "D5" / m1_post29 "F159"
   rows red.
   Core proposal C DRAFT 5 items 2 / 2a: "In `included`, a reader finds candidates by
   `target` and `signer` and verifies each the same way, over the hash it is asking about
   under the key of the signer it is asking about" -- so the math is
   [Identity.verify_over ~target] (the asked hash) under [signer] (the expected identity). *)
let verifying_signature ~(target : string) ~(signer_id : string) ~(signer : Model.entity)
    (included : (string * Model.entity) list) : Model.entity option =
  List.find_map
    (fun (_, e) ->
      if String.equal e.Model.typ "system/signature"
         && (match Model.bytes_field e "target" with Some t -> hash_equals t target | None -> false)
         && (match Model.bytes_field e "signer" with Some s -> hash_equals s signer_id | None -> false)
         && Identity.verify_over ~target e signer
      then Some e
      else None)
    included

let signature_verifies ~(target : string) ~(signer_id : string) ~(signer : Model.entity)
    (included : (string * Model.entity) list) : bool =
  verifying_signature ~target ~signer_id ~signer included <> None

(* §3.5's read recipe (core proposal C DRAFT 5 item 2): "construct path
   bob_id/system/signature/{hex(H)}, get the entity at the path, and verify its `signature`
   bytes over H under B's key, dispatched from B's `key_type` (§7.3). The fields locate; the
   math judges. At a pointer no field of the entity is compared: the path already names B
   and H, and the bytes verify over H under B's key or they do not. ... If the path is
   empty, or the bytes do not verify, B's signature was not found there. That is not a
   finding that B did not sign."
   So [signature_found_at] is [Identity.verify_over ~target] on whatever the pointer holds:
   true when its `signature` bytes verify over [target] under [signer] (the identity the
   caller expects -- C item 2a), whatever its `target`, `signer` (or leftover `algorithm`)
   fields say. A relabel of B's genuine signature at B's pointer IS B's signature over H.
   [signer_id] is unused at a pointer (the path named it); it stays in the signature so a
   caller states whose pointer it is reading. Until DRAFT 5 (DRAFT 2) this also required
   `target` = H and `signer` = [signer_id], which could only refuse a genuine signature.
   In `included` the fields DO locate candidates ([verifying_signature]). *)
let signature_found_at ~store ~(path : string) ~(target : string) ~(signer_id : string)
    ~(signer : Model.entity) : bool =
  ignore signer_id;
  match Store.get_at store ~path with
  | Some sgn -> Identity.verify_over ~target sgn signer
  | None -> false

let resolve included store h =
  match List.assoc_opt h (List.map (fun (k, e) -> (k, e)) included) with
  | Some e -> Some e
  | None -> Store.get_by_hash store h

(* -41-B G7 (DRAFT 5/6): a REQUEST's chain -- its links, the system/peer of every granter,
   signer and grantee, and the signatures over its links -- is read from what the request
   CARRIES and from nowhere else. §6.5: "A capability that is not carried and is named only
   by hash is not presented"; §6.8: that the content store holds it "admits it for no one".
   [resolve] (included, then the store) stays for authority this peer persisted and
   re-checks on its own behalf (§6.8 row 2), which hands the verifier what it persisted. *)
let resolve_carried (included : (string * Model.entity) list) (h : string) : Model.entity option =
  List.find_map (fun (k, e) -> if String.equal k h then Some e else None) included

let resolver ~carried included store = if carried then resolve_carried included else resolve included store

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
  (* Landed section 5.6 step 2, with S-8's section 5.7 edit (revision 14): a link's
     expires_at no later than its parent's, compared exactly, AND the nil-vs-finite rule:
     a child with no expires_at under a parent that has one is infinite, exceeds any
     finite parent, and is refused ("Landed section 5.6's nil-vs-finite rule stands
     unchanged"). Revision 12 had accepted it; revision 14 removes that arm. No other
     window comparison is made -- not created_at, not not_before. *)
  && (match Model.uint_field parent "expires_at", Model.uint_field child "expires_at" with
      | Some pe, Some ce -> Int64.unsigned_compare ce pe <= 0
      | Some _, None -> false
      | None, _ -> true)

(* S-8 (rev 5, section 5.7): "a link is refused when its created_at is later than
   F + S". An F + S that overflows is no bound. Asked of EVERY link, the root included
   ([link_validity_at], core 0.8.4.11 §5.5). BEFORE (until 2026-12-08): asked of delegated
   links only; a root whose created_at was ahead and whose not_before was not passed. *)
let created_at_not_future ?(f = now_ms ()) (link : Model.entity) : bool =
  match Model.uint_field link "created_at" with
  | None -> true
  | Some cr ->
      let fs = Int64.add f skew_ms in
      Int64.unsigned_compare fs f < 0 || Int64.unsigned_compare cr fs <= 0

(* core 0.8.4.11 §5.5 *Validity* [MUST]: "every link, the root included, is decided by four
   tests in this order: the `created_at` test (`capability_not_yet_valid`), an empty interval
   (`capability_expired`), below `start - S` (`capability_not_yet_valid`), at or past `end + S`
   (`capability_expired`)". THE one per-link validity predicate: the chain step's validity
   ([chain_verdict]) and every stored-authority walker (arch -08-l §3.1: "a stored-authority
   walker judges every link for validity (§6.2 rule 3), so the `created_at` test applies there
   too") -- Peer.minted_under_live over the persisted chain, Peer.entry_usable over the entry,
   Peer.own_grant_verdict over the handler grant. The created_at test first, then the interval
   test ([temporal_at]). [f] is one clock sample per verdict, never per link.
   BEFORE (until 2026-12-08): the stored walkers asked [temporal_now] (the interval test
   alone), and the request path asked created_at of delegated links only, so a ROOT, an entry
   or a handler grant whose created_at was ahead with not_before passed was valid.
   PLANTS P-V1r / P-V1s: test/m1_k08l.ml's header. *)
let link_validity_at ?(f = now_ms ()) (link : Model.entity) : temporal =
  if not (created_at_not_future ~f link) then `Not_yet_valid else temporal_at ~f ~r:r_initial_ms link

let link_validity_now (link : Model.entity) : temporal = link_validity_at ~f:(now_ms ()) link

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

(* check_delegation_caveats (§5.7) — parent's caveats constrain its direct child.
   [?as_sender] (core 0.8.3.39, -37-A, §1.4 + §5.7): at a SENDER presenting a target-minted
   credential, the `now + S` bound reads the sender's clock and is the target's, so
   child_ttl is the link's own `expires_at - created_at`, which its bytes fix. A link with
   no created_at (required by the token type) fixes nothing and is refused.
   BEFORE (until 2026-11-27): the sender measured from min(created_at, F + S) like the
   target, so a forward-dated link within its cap was refused at the sender.
   PLANT (measured 2026-11-27): ignore [as_sender] -> 4 red (m1_fold39 "37A A-b" and the
   three "RA A-b" rows). *)
(* core 0.8.4.13 §5.7 (-K K1): "an unknown key in a link's caveats denies every link
   delegated from it, 403 capability_denied ... The carrier itself is not denied for its own
   caveats. They are read when a link is delegated from it (`check_delegation_caveats`)" --
   and so is a non-map block and an ill-typed defined caveat, which "check_delegation_caveats
   says so before it reads any caveat". So the readability test is HERE, on the PARENT, and
   nowhere on a link's own caveats.
   BEFORE (until 2026-12-09, S-13 rev 3): [chain_verdict] asked [delegation_caveats_readable]
   of EVERY link, the leaf included, so the carrier of an unknown key, presented alone with
   grants covering the request, was 403 (oracle d5f4d5cb,
   security/restriction_caveat_carrier_admitted).
   PLANT P-K1 (the per-link carrier test put back in [chain_verdict]): test/m1_r13.ml's
   header. *)
let check_delegation_caveats ?(as_sender = false) ~(f : int64) ~(parent : Model.entity) ~(child : Model.entity) ~(depth : int) () : bool =
  if not (delegation_caveats_readable parent) then false
  else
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
                    | Some cr when as_sender -> Some cr
                    | None when as_sender -> None
                    | Some cr when Int64.unsigned_compare cr fs < 0 -> Some cr
                    | _ -> Some fs
                  in
                  (match start with
                   | None -> false
                   | Some start ->
                       Int64.unsigned_compare ex start <= 0
                       || Int64.unsigned_compare (Int64.sub ex start) maxttl <= 0))
          | _ -> true
        in
        depth_ok && ttl_ok
      end

(* core 0.8.4.18 §5.7 `mint_caveats` (-N, folded with Am. 1-5; §6.2 *Mints at a caller's request*
   rule 4): a mint at a caller's request is judged as a delegation from the presented leaf, the
   minted authority read as its child -- created at [created_at], expiring at the ttl bound alone
   -- with each link [j] of [chain] ([leaf; ...; root]) its parent at depth [j]. Returns
   whether the chain DENIES, the least `max_delegation_ttl` in force (clamps the lifetime, never
   carried), and the `max_delegation_depth` the minted token carries: min over j of D_j - (j + 1),
   [None] where no link carries one. A denial carries depth 0 and the ttl (Am. 5): a caller that
   does not refuse (a handshake; a mint whose grants are empty) takes what it carries.
   The ttl test passes by construction (the peer sets the lifetime); what this refuses is the
   chain's: `no_delegation` on the leaf, a depth exhausted at any link, a caveat not understood
   on the leaf ([check_delegation_caveats]' readability test).
   OURS: where created_at + ttl is not representable, the child's expires_at saturates at the
   largest uint rather than dropping out, so a huge `max_delegation_ttl` cannot deny through
   "no expires_at under a ttl caveat"; the mint's own term drops out as §5.6 rule 3 says.
   PLANTS P-N-OFF0 (D_j - j) / P-N-OFF2 (D_j - (j + 2), saturating) / P-N-DEN0 (a denial carries
   no depth): test/m1_n.ml "N U" rows red, counts in its header. *)
type mint_carry = { denied : bool; ttl : int64 option; depth : int64 option }

let mint_caveats ~(f : int64) ~(created_at : int64) (chain : Model.entity list) : mint_carry =
  let caveat link k =
    match Model.field link "delegation_caveats" with
    | Some (Cbor.Map _ as c) -> (match Model.map_get c k with Some (Cbor.Uint v) -> Some v | _ -> None)
    | _ -> None
  in
  let ttl = min_defined (List.map (fun l -> caveat l "max_delegation_ttl") chain) in
  let child_expiry =
    match ttl with
    | None -> []
    | Some t -> [ (Cbor.Text "expires_at", Cbor.Uint (match add_ttl created_at t with Some e -> e | None -> -1L)) ]
  in
  let child = Model.make ~typ:"system/capability/token"
      (Cbor.Map ((Cbor.Text "created_at", Cbor.Uint created_at) :: child_expiry)) in
  let admitted = List.for_all Fun.id
      (List.mapi (fun j link -> check_delegation_caveats ~f ~parent:link ~child ~depth:j ()) chain) in
  if not admitted then { denied = true; ttl; depth = Some 0L }
  else
    (* admitted: j + 1 <= D_j at every link carrying one, so no term is negative *)
    let depth = min_defined (List.mapi (fun j link ->
        Option.map (fun d -> Int64.sub d (Int64.of_int (j + 1))) (caveat link "max_delegation_depth")) chain) in
    { denied = false; ttl; depth }

(* core -H H1: a link is a capability only if its type says so (§7.3: domain separation
   between entities is by type, which is inside the hashed bytes). The one predicate the
   chain step ([chain_verdict]) and the stored-authority reader (Peer.minted_under_live)
   share.
   core -H H1 exact (PROPOSAL-POST-0.8.4-H-A Amendment 1 §10): "That type exactly: a type that
   `extends` it (§2.9) is not one, and type conformance (§2.11) is not this test." A STRING
   compare of the entity's own `type`, never a resolution of a declared `extends`: this peer
   has no type-conformance reader, and every link-type test in it (this predicate at the
   chain step, verify_request's M3 arm and the stored-authority reader; check_grant_covers'
   and check_path_permission_in's own `typ` compares; own_grant_verdict's and delegate's
   parent test in peer.ml) compares the string.
   PLANT P-H4 (accept a link whose type is declared at system/type/{name} to extend
   system/capability/token) -> m1_k07i "H-4" row red. *)
let is_capability_link (e : Model.entity) : bool = String.equal e.Model.typ "system/capability/token"

(* A link CARRIES `minted_under` when the member is present and not null (§1.3: null is
   equivalent to absent). Any other present value -- bytes or not -- carries it. *)
let carries_minted_under (e : Model.entity) : bool =
  match Model.field e "minted_under" with None | Some Cbor.Null -> false | Some _ -> true

(* §5.4's rule at the chain step (core 0.8.4.11 §5.5, "with M3's structural checks and
   before any signature"): a link ANY of whose `handlers` or `resources` patterns, include
   OR exclude, canonicalizes to NEVER_MATCH is an invalid capability, 403
   capability_denied. Read off the raw grant CBOR exactly as §5.5's loop does: `grants`
   absent or not an array is no grants; a grant that is not a map, a scope that is not a
   map, and a pattern that is not a text string are passed over (each is some other
   check's to refuse, never this one's). `operations` / `peers` are id-scope and NOT
   scanned (§5.4: "It does NOT reach `operations` or `peers`"). The frame is the local
   peer's; whether a pattern canonicalizes to NEVER_MATCH does not depend on it.
   BEFORE (until 2026-12-08): no link's patterns were read here, so a chain whose grant
   excluded ["*/secret"] -- an exclude no matcher reads -- verified, and a request for a
   scope the grant's OTHER entry covered was answered 200 (oracle f87c55c8,
   security/chain_resources_never_match_exclude_no_resource_denied). *)
(* [grants_have_never_match ~local_peer grants]: the same reading over a raw `grants` list,
   shared with the authoring surfaces (core 0.8.4.13 §5.4: "At mint, at delegation, and at
   chain verification ... 400 invalid_path at an authoring surface (§6.2 request /
   delegate)"; [Peer.mint_bounded]). *)
let grants_have_never_match ~local_peer (grants : Cbor.t list) : bool =
  let patterns_of scope =
    match scope with
    | Some (Cbor.Map _ as s) ->
        let arr k = match Model.map_get s k with Some (Cbor.Array l) -> l | _ -> [] in
        arr "include" @ arr "exclude"
    | _ -> []
  in
  List.exists
    (fun g ->
      match g with
      | Cbor.Map _ ->
          List.exists
            (function
              | Cbor.Text p -> String.equal (canonicalize ~local_peer p) never_match
              | _ -> false)
            (patterns_of (Model.map_get g "handlers") @ patterns_of (Model.map_get g "resources"))
      | _ -> false)
    grants

let link_has_never_match_pattern ~local_peer (e : Model.entity) : bool =
  match Model.field e "grants" with
  | Some (Cbor.Array grants) -> grants_have_never_match ~local_peer grants
  | _ -> false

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

(* (§4.10(b)'s depth pre-check, [chain_exceeds_depth], walked the request's view --
   included, then the store -- AHEAD of the leaf's grantee. It is gone: depth is one outcome
   of [collect_carried], the one collection over what the request carries, after the leaf
   tests (-41-B G7, -41-C G11). It disclosed whether the store held a chain 64 or more deep
   under any hash a caller named (G7-b).) *)

(* ── §3.6 M3 multi-signature granter ───────────────────────────────────────
   The capability `granter` field is a union (§3.6): a single system/hash
   (single-sig) or a {signers: [system/hash], threshold: uint} descriptor (multi-sig,
   root-only) -- the landed 0.8.3.25 shape. A multi-sig root is verified by
   [verify_multisig_root] -- M3 structure first, then §5.5 M6 (the local peer is a
   signer AND has signed) + M4 k-of-n quorum. Revision 12 withdrew revision 6's
   addressee field; a map carrying one is read by its landed fields only (MUST-ignore). *)
type multi_granter = { signers : string list; threshold : int64 }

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
      Some { signers; threshold }
  | _ -> None

let is_multisig (cap : Model.entity) : bool = multi_granter_of_entity cap <> None

let has_duplicate_signers (signers : string list) : bool =
  let rec go seen = function
    | [] -> false
    | s :: rest -> List.mem s seen || go (s :: seen) rest
  in
  go [] signers

(* [verifying_signers] -- the DISTINCT members of [mg.signers] with a signature over
   the cap's content hash that verifies against the signer's own system/peer.

   THE COUNT IS OVER `included` (rev 6, S-7: "the signatures counted are the ones §5.5
   M4 verified for this request, located as landed find_signature_by_signer locates
   them, in included"). It never reads a signature bound in the store, so a valid root
   whose signatures are only in the envelope -- carriage persists nothing (D8), so that
   is every use -- is admitted (test/m1_rev56.ml N1). Each signer's system/peer is
   resolved through the request's view ([resolve_fn]); one that resolves nowhere does
   not count (test/m1_rev11.ml D8). Each constituent is [signature_verifies] (0.8.3.29
   F159, DRAFT 2 F160 item 1): ANY verifying signature by that signer counts it, never
   the first one by that signer. *)
let verifying_signers ~resolve_fn (cap : Model.entity) (mg : multi_granter)
    (included : (string * Model.entity) list) : string list =
  List.rev
    (List.fold_left
       (fun acc s ->
         if List.mem s acc then acc
         else
           match resolve_fn s with
           | None -> acc
           (* core 0.8.4.14 §5.5 (-L): "if not verifies_key_type(candidate_identity.data.key_type):
              continue ; not counted (§1.5)" -- and nothing is refused for it.
              PLANT P-L3 (refuse the chain instead): test/m1_r15.ml "L3" rows red. *)
           | Some signer_peer when not (Identity.verifies_key_type signer_peer) -> acc
           | Some signer_peer ->
               if signature_verifies ~target:cap.Model.hash ~signer_id:s ~signer:signer_peer included then s :: acc
               else acc)
       [] mg.signers)

(* The M3 structure: root-only; a real quorum (n >= 2); a usable threshold
   (2 <= threshold <= n); distinct signers. *)
let multisig_structure_ok (cap : Model.entity) (mg : multi_granter) : bool =
  let n = List.length mg.signers in
  Model.bytes_field cap "parent" = None
  && n >= 2
  && Int64.compare mg.threshold 2L >= 0
  && Int64.compare mg.threshold (Int64.of_int n) <= 0
  && not (has_duplicate_signers mg.signers)

(* M3 as a STRUCTURAL test of one collected link (§3.6, §5.5's first pass): its granter is a
   multi-granter whose structure fails [multisig_structure_ok] -- not root-only, fewer than
   two signers, a duplicate signer, or a threshold outside [2, n]. A single-signature link
   has no M3 test.
   core 0.8.4.13 §5.2 *The order* (-K K2): "every other link test, in §5.5's passes: 1. over
   every link, the structural tests: the type, M3, and a path-scope pattern that
   canonicalizes to NEVER_MATCH (403 capability_denied); 2. over every link, the format of
   every address it carries (400 unsupported_content_hash_format); 3. the root's trust; 4.
   link by link from the leaf ...". So M3 is asked of every link BEFORE the format pass.
   BEFORE (until 2026-12-09): M3 was asked only inside [verify_multisig_root] (root trust,
   pass 3) and the per-link walk (pass 4), so a root with threshold 1 above a leaf whose
   granter is under 0x02 answered the format pass's 400 (oracle d5f4d5cb,
   security/chain_structural_pass_precedes_format_pass). PLANT P-K2: test/m1_r13.ml. *)
let m3_violation (e : Model.entity) : bool =
  match multi_granter_of_entity e with
  | Some mg -> not (multisig_structure_ok e mg)
  | None -> false

(* verify_multisig_root (§3.6 M3 / §5.5 M4·M6). ALLOW only if the quorum is
   well-formed, the LOCAL PEER is among the signers and has signed (landed M6: a
   candidate whose system/peer resolves, whose derived peer_id (§7.4) is the local
   peer, and whose signature over the cap verifies), AND a threshold of DISTINCT
   signers signed the cap's content hash (M4: the constituent signatures that verify).
   Structural validation (M3) precedes signature counting (§3.6 precedence 25). Every
   path returns a bool -> 403 capability_denied. Temporal validity is not here: the
   chain walk asks S-8's predicate of every link, the root included. *)
let verify_multisig_root ~local_peer ~resolve_fn
    (cap : Model.entity) (mg : multi_granter) (included : (string * Model.entity) list) : bool =
  multisig_structure_ok cap mg
  && (match Model.bytes_field cap "grantee" with Some gh -> resolve_fn gh <> None | None -> false)
  && (let valid = verifying_signers ~resolve_fn cap mg included in
      List.exists
        (fun s ->
          match resolve_fn s with
          | Some e -> Identity.peer_id_of e = Some local_peer
          | None -> false)
        valid
      && Int64.compare (Int64.of_int (List.length valid)) mg.threshold >= 0)

(* The revocation set (§5.1, post-0.8.3.25 rev 3 S-7): one marker per revoked
   capability, at [revocations/<hex hash>] under this peer. Markers are the SOLE
   revocation authority -- a capability's own storage path is an index, never read
   as evidence either way. *)
let revocation_marker_path ~local_peer (h : string) : string =
  "/" ^ local_peer ^ "/system/capability/revocations/" ^ Model.hex h

(* A MARKER is a system/capability/revocation naming that token. Anything else bound at
   the path -- a deletion marker a covering token wrote, say -- is not one: revision 11
   deletes the reservation, so writes there are governed by the ordinary capability
   check, and un-revoking is what a token covering that path grants. *)
let revocation_marker_exists ~local_peer ~store (h : string) : bool =
  match Store.get_at store ~path:(revocation_marker_path ~local_peer h) with
  | Some m -> String.equal m.Model.typ "system/capability/revocation" && Model.bytes_field m "token" = Some h
  | None -> false

(* ── core -K DRAFT 2 (post-0.8.3.33): the issuance record ──────────────────────
   K3 / §5.1: every presentable root the local key signs is bound at
   system/capability/issued/{hex(h)} -> the root itself (content hash h) BEFORE it leaves
   the peer ([Peer.mint_token] is the one signing site and writes it). K2 / §5.5 root
   trust: a chain whose root's granter is the LOCAL peer is honoured only while that
   record is held -- bound, and the bound entity's content hash is h:

     holds_issuance_record(h, ctx):
       record = ctx.entity_tree.get("system/capability/issued/" || hex(h))
       return record is not null and record.content_hash == h

   A store read failure is [Store.Storage_error] raised through (500 storage_error at
   dispatch), never an absent record. A record is NOT authority: it is read only after
   the granter test, and the signature and chain walk still run. *)
let issuance_record_path ~local_peer (h : string) : string =
  "/" ^ local_peer ^ "/system/capability/issued/" ^ Model.hex h

let holds_issuance_record ~local_peer ~store (h : string) : bool =
  match Store.get_at store ~path:(issuance_record_path ~local_peer h) with
  | Some r -> String.equal r.Model.hash h
  | None -> false

(* ── §5.5 verify_capability_chain, with S-8's codes ─────────────────────────────
   [chain_verdict] is the chain walk WITHOUT revocation, answering which 403 a failure
   is: a structural failure anywhere (signature, linkage, root, attenuation, caveats,
   CAP-6a, M3/M6) is [Chain_denied]; otherwise the FIRST link from the leaf that is not
   valid answers its own verdict, [Chain_expired] or [Chain_not_yet_valid] (core 0.8.4.11
   §5.2 *The order*; until 2026-12-08 any EXPIRED link won, then any NOT YET VALID). The structural failure
   wins because no remedy of time cures it. [verify_capability_chain] is
   [chain_verdict = Chain_ok], kept for every caller that needs only allow/deny. *)
(* The issuance record is NOT a chain step (core 0.8.3.34 §5.2 step 4b): it is
   [holds_root_record], read by the dispatcher after scope, validity and revocation.
   BEFORE (2026-11-19 -> 11-27, -K DRAFT 2): a [Chain_revoked] verdict -- no record and a
   held marker on a link -- answered 403 capability_revoked in the chain step, and no
   record without a marker [Chain_denied], both ahead of scope and validity. *)
type chain_verdict = Chain_ok | Chain_denied | Chain_expired | Chain_not_yet_valid
  (* core 0.8.4.14 §5.5 (-L): a single-sig `granter` on a non-root link whose key_type this
     peer does not verify -- 400 unsupported_key_type, named, at that link (§1.5). A ROOT's
     is root trust's 403 first (peer_id_of is null, §7.4). *)
  | Chain_unsupported_key_type

(* A WELL-FORMED system/hash (B5): a minimal varint format code this peer knows the
   digest length of (0x00 SHA-256, 0x01 SHA-384), exactly that many digest bytes, and
   not all zero. Anything else is "absent, zero or not a well-formed hash" -- the 401
   unresolvable_grantee arm. *)
let well_formed_hash (h : string) : bool =
  match Varint.decode h 0 with
  | exception _ -> false
  | code, n -> (
      let digest = match code with 0x00 -> Some 32 | 0x01 -> Some 48 | _ -> None in
      match digest with
      | Some d -> String.length h = n + d && not (String.for_all (fun c -> c = '\000') h)
      | None -> false)

(* -41-A Z1: ZERO_HASH, the 33 bytes 0x00 || 0x00x32. Recognized BY VALUE, before any
   format test; no other byte string is the zero hash. *)
let zero_hash = String.make 33 '\000'

(* How a system/hash reads at a site that resolves or judges it (§1.2, §4.11; -41-A Z1,
   -41-B G4, -41-C G9/G10), in this order: the zero hash first (by value); then whether it
   DECODES at all -- a format varint that is not truncated or non-minimal, and a non-empty
   digest (malformed wins, §4.11); then whether its format is one this peer RUNS (0x00
   only, as [Model.hash_form] at the receive boundary); then whether the digest has that
   format's width. *)
type hash_class = H_zero | H_malformed | H_unrun | H_wrong_width | H_ok

let classify_hash (h : string) : hash_class =
  if String.equal h zero_hash then H_zero
  else
    match Varint.decode h 0 with
    | exception _ -> H_malformed
    | _, n when String.length h - n = 0 -> H_malformed
    | code, _ when code <> 0 -> H_unrun
    | _, n when String.length h - n <> 32 -> H_wrong_width
    | _ -> H_ok

let unrun_format (h : string) : bool = classify_hash h = H_unrun

(* verify_capability_chain (§5.5). Single-sig root roots at the local peer; a
   §3.6 M3 multi-sig root (root-only) passes k-of-n quorum via
   [verify_multisig_root]. Raises Unresolvable_grantee for the §5.5 401 carve-out.

   [?root_peer] names the expected ROOT granter separately from the verifying peer,
   defaulting to [local_peer]. §1.4's PD-2 presented-authority arm needs it: the
   credential it evaluates is minted by the TARGET peer, so root-trust is relaxed
   away from the local peer — and every other clause (per-link signatures, grantee
   resolution, temporal validity, attenuation, caveats) is unchanged.

   A MULTI-SIGNATURE ROOT IS ONLY EVER VALID LOCALLY (§1.4, 0.8.2.19; landed M6: the
   local peer is a signer and has signed). When
   [root_peer <> local_peer] the quorum arm is REFUSED outright. *)
let chain_verdict ?root_peer ?(carried = false) ~local_peer ~store (capability : Model.entity)
    (included : (string * Model.entity) list) : chain_verdict =
  let root_peer = Option.value ~default:local_peer root_peer in
  (* A foreign root is reached only from §1.4's sender ([target_minted_presented]): there
     every check that reads this peer's clock is the target's (0.8.3.39, -37-A). The
     temporal verdicts below -- expiry, not_before, a created_at later than F + S (B6) --
     are already relaxed by that caller (Chain_expired / Chain_not_yet_valid are presented
     authority); the one clock read that returned a structural deny was §5.7's `now + S`
     bound on child_ttl. *)
  let as_sender = not (String.equal root_peer local_peer) in
  let resolve_fn = resolver ~carried included store in
  let f = now_ms () in
  match collect_chain capability ~resolve_fn with
  | Error _ -> Chain_denied
  (* core -H H1 (PROPOSAL-POST-0.8.4-H-A DRAFT 1 §4, a [MUST]): "Every entity a chain
     collects is a `system/capability/token`. One that is not is refused at the chain step,
     `403 capability_denied`, with M3's structural checks and before any signature, at every
     caller of this function." The FIRST structural test, over EVERY collected entity --
     the presented capability and each parent reached by hash -- ahead of the `minted_under`
     test, the multi-granter (quorum) test and every signature. Every caller inherits it:
     verify_request's chain step ([~carried:true]), §1.4's presented-authority arm
     ([target_minted_presented]) and [verify_capability_chain]. Stored authority at this
     peer is not re-verified through here; its reader ([Peer.minted_under_live]) runs
     [is_capability_link] over the persisted chain itself.
     BEFORE (until 2026-12-07): no link's type was read here, so a `primitive/any` carrying
     a token's fields and signed by its granter for any other purpose verified as a
     delegation (-H §1).
     PLANTS: P-H1a (drop the arm) -> m1_k07f "H-1", "H-2" rows red; P-H1b (test the
     presented capability only) -> m1_k07f "H-2" rows red. *)
  | Ok chain when not (List.for_all is_capability_link chain) -> Chain_denied
  (* §5.4's rule at the chain step (core 0.8.4.11 §5.5): with M3's structural checks and
     before any signature, over EVERY collected link, so every caller of this walk inherits
     it ([link_has_never_match_pattern]). PLANT P-R1 (drop this arm) -> the oracle's
     security/chain_resources_never_match_exclude_no_resource_denied answers 200 again. *)
  | Ok chain when List.exists (link_has_never_match_pattern ~local_peer) chain -> Chain_denied
  (* M3 over every link, the same structural pass (core 0.8.4.13 §5.2, [m3_violation]). *)
  | Ok chain when List.exists m3_violation chain -> Chain_denied
  (* B C-10 (§5.2 step 3, one row in §5.2a): a presented capability that carries
     `minted_under` is refused 403 capability_denied -- at ANY link of the presented
     chain, not the leaf alone (a stored grant reached as an ancestor is presented too).
     `minted_under` marks a grant minted at a caller's request, which is the handler's
     dispatch authority and never a credential. Without this, the renamed grant would
     verify as a root token: the rename alone fails open.
     core §1.3 (null is equivalent to absent): a link whose `minted_under` is null does
     NOT carry it. BEFORE (until 2026-12-07): any present value, null included, refused.
     PLANT P-K5p (null carries again) -> m1_k07f "K5 presented ... null" row red. *)
  | Ok chain when List.exists carries_minted_under chain -> Chain_denied
  | Ok chain ->
      let root = List.nth chain (List.length chain - 1) in
      let root_ok =
        match multi_granter_of_entity root with
        | Some mg ->
            String.equal root_peer local_peer
            && verify_multisig_root ~local_peer ~resolve_fn root mg included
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
      (* The issuance record is NOT read here (core 0.8.3.34 §5.2 step 4b): it is its own
         step after revocation ([holds_root_record], at the dispatcher).
         BEFORE (2026-11-19 -> 11-27, -K DRAFT 2 K2): root trust read it, after the granter
         test -- no record and a held marker on any link was [Chain_revoked] (403
         capability_revoked), no record and no marker [Chain_denied] -- so an unrecorded root
         that was also out of scope or expired answered by its record, not by its scope or
         validity. *)
      else begin
        let n = List.length chain in
        let ok = ref true in
        let key_type_refused = ref false in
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
                   (match resolve_fn gh with
                    (* core 0.8.4.14 §5.5 (-L): "if not verifies_key_type(granter.data.key_type):
                       return DENY ; 400 unsupported_key_type, named (§1.5)" -- after the
                       granter resolves, before its signature; the link's later tests are
                       not asked (the first failing test decides, §5.2).
                       BEFORE (until 2026-12-10): the signature simply did not verify (no
                       verifier for the key type), 403 capability_denied.
                       PLANT P-L2: drop this arm -> test/m1_r15.ml "L2" rows red. *)
                    (* core -C Am. 9 row 69: a single-sig granter that names no key_type
                       string verifies nothing, 403 capability_denied, never the named 400.
                       PLANT P-69G: drop this arm -> test/m1_r15.ml "69" granter row red. *)
                    | Some granter when not (Identity.names_key_type granter) -> ok := false
                    | Some granter when not (Identity.verifies_key_type granter) ->
                        ok := false; key_type_refused := true
                    | Some granter ->
                        if not (signature_verifies ~target:current.Model.hash ~signer_id:gh ~signer:granter included) then
                          ok := false
                    | None -> ok := false)
               | None -> ok := false);
              if not !key_type_refused then begin
              (* B5 (rev 8, kept): an absent, zero or malformed grantee is 401
                 unresolvable_grantee; a WELL-FORMED one that does not resolve through the
                 request's view denies the link (the leaf's was already matched with the
                 author, by hash, in [verify_request]; a non-leaf grantee is its child's
                 granter, which the child's signature needs anyway). *)
              (match Model.bytes_field current "grantee" with
               | Some gh when well_formed_hash gh -> if resolve_fn gh = None then ok := false
               | _ -> raise Unresolvable_grantee);
              (* CAP-6a FIRST (§6.2, 0.8.1): a PRESENT but unrepresentable temporal
                 field is malformed -- [Model.uint_field] would read it as absent. *)
              if not (temporal_fields_representable current) then ok := false;
              (* S-13 (rev 3): a restriction this peer cannot read denies -- since core
                 0.8.4.13 §5.7 (-K K1), the PARENT's, when this link is delegated from it,
                 inside [check_delegation_caveats] below; a link's own caveats deny nothing
                 of the link itself. *)
              if i < n - 1 then begin
                let parent = List.nth chain (i + 1) in
                match link_granter_peer ~resolve_fn ~local_peer current,
                      link_granter_peer ~resolve_fn ~local_peer parent with
                | Some child_peer, Some parent_peer ->
                    let link_ok =
                      (match Model.bytes_field parent "grantee", Model.bytes_field current "granter" with
                       | Some pg, Some cg -> hash_equals pg cg | _ -> false)
                      && is_attenuated ~local_peer ~child_peer ~parent_peer current parent
                      && check_delegation_caveats ~as_sender ~f ~parent ~child:current ~depth:i () in
                    if not link_ok then ok := false
                    (* B6 (rev 7 G-2): a FUTURE-DATED link is the predicate's not-yet-valid
                       arm, answered at the validity step -- not a chain failure. Asked below,
                       of every link ([link_validity_at]); until 2026-12-08 it was asked HERE,
                       of delegated links only. *)
                | _ -> ok := false
              end
              end
             end
            end)
          chain;
        if not !ok then (if !key_type_refused then Chain_unsupported_key_type else Chain_denied)
        else
          (* S-8 on every link, the root included: §5.5's four tests ([link_validity_at], the
             created_at test first -- E6), each link on the one clock sample [f].
             core 0.8.4.11 §5.2 *The order* [MUST]: "every other link test, link by link from
             the leaf, each link's tests in §5.5's order ...: the first failing test decides."
             [chain] is leaf first, so the FIRST link that is not valid answers, with its own
             verdict. The code is still emitted at validity's step (the dispatcher, after scope).
             BEFORE (until 2026-12-08): verdicts were combined across links -- any link EXPIRED
             answered capability_expired, then any NOT YET VALID -- so a not-yet-valid leaf over
             an expired root answered capability_expired; and the created_at test was asked of
             delegated links only (a per-link array set in the walk above).
             RED FIRST (measured 2026-12-08, the BEFORE tree with test/m1_k08l.ml): V1a 3, O3 2
             of "selftest: 24 of 3325 FAILED".
             PLANTS P-V1r / P-O3: test/m1_k08l.ml's header. *)
          let rec first = function
            | [] -> Chain_ok
            | l :: rest -> (
                match link_validity_at ~f l with
                | `Valid -> first rest
                | `Expired -> Chain_expired
                | `Not_yet_valid -> Chain_not_yet_valid)
          in
          first chain
      end

(* §5.2 step 4b (core 0.8.3.34): the issuance record of the root, its own step AFTER
   scope, validity and revocation, so no earlier step's code depends on whether a record
   is held. Asked only once [chain_verdict] in the LOCAL frame has made the root this
   peer's (a single-signature root it signed, or a quorum root it co-signed), so every root
   reaching it is one this peer must hold the record of; false -> 403 capability_denied. A
   store read failure raises (500 storage_error), never reads as absent. Not read on the
   §1.4 PD-2 presented arm ([target_minted_presented]): that record is the target's.
   PLANT (measured 2026-11-27): ask it ahead of the validity and revocation arms at the
   dispatcher -> 7 red (m1_fold39 K4b "EXPIRED root, unrecorded" and "revoked, in scope,
   unrecorded"; m1_k2's K-REV-DROP x3 and K-READ marker x2). *)
let holds_root_record ?(carried = false) ~local_peer ~store (capability : Model.entity)
    (included : (string * Model.entity) list) : bool =
  match collect_chain capability ~resolve_fn:(resolver ~carried included store) with
  | Ok chain -> holds_issuance_record ~local_peer ~store (List.nth chain (List.length chain - 1)).Model.hash
  | Error _ -> false

let verify_capability_chain ?root_peer ~local_peer ~store (capability : Model.entity)
    (included : (string * Model.entity) list) : verdict =
  if chain_verdict ?root_peer ~local_peer ~store capability included = Chain_ok then Allow else Deny

(* is_revoked (§5.1) as revision 12 S-7 restates it: a chain is revoked if ANY link
   carries a marker. A link that does not resolve through the request's view is revoked
   (fail closed), and so is a cycle. Markers are the only revocation authority: no key
   state is read (S-9 is withdrawn), and there is no ancestor short-circuit or cache --
   every link is checked on every call. *)
(* -41-B G7 (DRAFT 6): for a REQUEST ([~carried:true]) it walks the links the request
   carries -- verify_request's one collection; its marker reads ([revocation_marker_exists],
   the peer's own facts about the chain) do not move. For authority a handler stored, what
   was persisted ([~carried:false], the default). *)
let is_revoked ?(carried = false) ~local_peer ~store (capability : Model.entity)
    (included : (string * Model.entity) list) : bool =
  let resolve_fn = resolver ~carried included store in
  let rec walk visited (current : Model.entity) =
    if List.mem current.Model.hash visited then true             (* cycle (defensive) *)
    else if revocation_marker_exists ~local_peer ~store current.Model.hash then true
    else
      match Model.bytes_field current "parent" with
      | None -> false                                            (* root reached, none revoked *)
      | Some ph -> (
          match resolve_fn ph with
          | None -> true                                         (* unresolvable link *)
          | Some parent -> walk (current.Model.hash :: visited) parent)
  in
  walk [] capability

(* verify_request (§5.2) returns the verdict the dispatcher maps:
     - authentication-class failures -> 401;
     - [Req_authz_deny] -> 403 capability_denied (the chain);
     - [Req_expired] / [Req_not_yet_valid] -> the chain verified and the time did not:
       the dispatcher answers 403 capability_expired / capability_not_yet_valid AFTER
       check_permission, so S-5's pinned order (chain, scope and expiry, then
       revocation) holds;
     - REVOCATION IS NOT DECIDED HERE (rev 5/6): the dispatcher asks it after scope and
       expiry, so an out-of-scope AND revoked capability answers capability_denied.
   [Unresolvable_grantee] is raised through (-> 401 per §5.5 carve-out).
     - [Req_request_expired] (carried-request DRAFT 3+, §3 / §5.2's order, F110): the
       AUTHOR'S DEADLINE -- `expires_at` -- has passed. Judged HERE, immediately after
       the signature verifies and before anything about the capability is read:
       `expires_at` is the author's only once the signature says the author wrote it (a
       forged-and-expired request is a forgery first, 401), and "the order is of checks,
       not of functions" (DRAFT 5): judging it on this routine's RESULT would place it
       after the chain, which is wrong. [request_expired] is the dispatcher's predicate. *)
type req_verdict =
  | Req_allow | Req_authn_fail | Req_authz_deny | Req_chain_too_deep | Req_expired | Req_not_yet_valid
  | Req_request_expired
  (* -41-B G4: an address the request path resolves is under a hash format this peer does
     not run: 400 unsupported_content_hash_format, named. *)
  | Req_unsupported_format
  (* core 0.8.4.14 §5.2 steps 2 and 3 (-L): the author's, or a single-sig granter's,
     key_type is one this peer does not verify: 400 unsupported_key_type (§1.5). *)
  | Req_unsupported_key_type
  (* BEFORE (2026-11-19 -> 11-27): [Req_revoked], -K DRAFT 2's chain-step
     capability_revoked. Gone with [Chain_revoked] (0.8.3.34 §5.2 step 4b). *)

(* §5.5's one validity predicate on the author's deadline: expired at or past
   `expires_at + S`. Unsigned arithmetic ([Cbor.Uint] carries the unsigned bits), and a
   deadline within S of 2^64 saturates: it never expires. *)
let request_expired ~(now : int64) (expires_at : int64) : bool =
  let max_u = -1L in
  if Int64.unsigned_compare expires_at (Int64.sub max_u skew_ms) > 0 then false
  else Int64.unsigned_compare now (Int64.add expires_at skew_ms) >= 0

(* -41-B G7 / -41-C G11: a request's chain collected ONCE, from the leaf, over what the
   request CARRIES ([resolve_carried]), the first failing link from the leaf deciding: past
   the depth bound (a root alone is depth 0; more than 64 delegations) [`Too_deep] (400
   chain_depth_exceeded); a `parent` under a format this peer does not run [`Unrun] (G4, 400
   unsupported_content_hash_format); one that does not decode, has a wrong width, is
   ZERO_HASH, or is not carried [`Unreachable] (403 capability_denied). *)
let collect_carried (cap : Model.entity) (included : (string * Model.entity) list) =
  let rec go current depth acc =
    if depth > 64 then `Too_deep
    else
      let acc = current :: acc in
      match Model.bytes_field current "parent" with
      | None -> (
          match Model.field current "parent" with
          | None | Some Cbor.Null -> `Ok (List.rev acc)
          | Some _ -> `Unreachable)
      | Some ph -> (
          match classify_hash ph with
          | H_unrun -> `Unrun
          | H_ok -> (
              match resolve_carried included ph with
              | Some parent -> go parent (depth + 1) acc
              | None -> `Unreachable)
          | H_zero | H_malformed | H_wrong_width -> `Unreachable)
  in
  go cap 0 []

(* -41-B G4 at the chain step: every ADDRESS inside the collected chain that the walk
   resolves (§1.2's definition: a hash a protocol algorithm resolves) -- each single-sig
   `granter`, each interior `grantee` (the leaf's was tested before collection), and EVERY
   entry of a multi-granter's `signers`, whatever count the threshold has reached (DRAFT 7:
   §5.5's M4 loop stops early, so a test made only where a signer is looked up would answer
   one root two ways by its place in the list). A candidate signature's `signer` is only
   compared, never resolved, and is never tested here (§1.2 as G4 amends it). *)
let chain_has_unrun_address (chain : Model.entity list) : bool =
  List.exists Fun.id
    (List.mapi
       (fun i (l : Model.entity) ->
         (match Model.bytes_field l "granter" with Some g -> unrun_format g | None -> false)
         || (i > 0 && match Model.bytes_field l "grantee" with Some g -> unrun_format g | None -> false)
         || match multi_granter_of_entity l with Some mg -> List.exists unrun_format mg.signers | None -> false)
       chain)

(* §5.2 verify_request, in the order -41-B G4 / G7 and -41-C G10 / G11 settle:
     1. the author: under a format this peer does not run -> 400
        unsupported_content_hash_format, named (G4: §1.2 refuses an address "at the point
        anything resolves it", never as a miss); not carried, or no signature by it over
        the root verifies -> 401 (D-5: ANY verifying signature by the author suffices).
     2. the author's deadline (403 request_expired), right after the signature.
     3. the capability: under an unrun format -> the named 400; not carried -> 403.
     4. the leaf's `grantee`, BEFORE anything is resolved (G10, G11): absent, not decoding,
        or ZERO_HASH (recognized by value before any format test, -41-A Z1) -> 401
        unresolvable_grantee; under an unrun format -> the named 400; any other not
        well-formed (a wrong width) -> 401; not the author -> 403 capability_denied.
     5. the chain, collected ONCE over what the request carries ([collect_carried]):
        too deep 400 chain_depth_exceeded, a parent under an unrun format the named 400,
        unreachable 403.
     6. every address the collection reached, format-tested ([chain_has_unrun_address]),
        before any threshold count.
     7. every other link test ([chain_verdict ~carried:true]); validity, revocation and the
        issuance record are emitted after scope by the dispatcher, over the same carried
        links (markers and records are still read from the store).
   BEFORE (until 2026-12-01): the chain was collected through included + the content store,
   and its depth was tested BEFORE the leaf's grantee -- so a caller's unsigned leaf with
   `parent` = any P answered 400 chain_depth_exceeded exactly when this peer's store held a
   chain 64 or more deep under P (G7-b), a leaf with no grantee in a too-deep chain answered
   400 (G11 picks 401), and an address under an unrun format was read as a miss (401 / 403)
   rather than named. PLANT P-G7 (the store-walked depth probe put back ahead of
   [collect_carried]) -> test/m1_d41.ml "G7 ... held" red; the G11 order and G4's
   every-signer arm are the candidate oracle's rows (the chain_collection_order and
   chain_multisig_listed_signer checks). *)
let verify_request ?(deadline_passed = false) ~local_peer ~store (env : Model.envelope) : req_verdict =
  let exec = env.root in
  let included = env.included in
  let author_h = Model.bytes_field exec "author" in
  match author_h with
  | Some a when unrun_format a -> Req_unsupported_format
  | _ -> (
  match author_h, Option.bind author_h (fun a -> Model.included_get env a) with
  | None, _ | _, None -> Req_authn_fail
  (* core 0.8.4.14 §5.2 step 2 (-L): "if not verifies_key_type(author.data.key_type): return
     INVALID(unsupported_key_type) ; 400, §1.5" -- once the author resolves, before its
     signature: a key the peer cannot verify is never read as a bad signature (401).
     BEFORE (until 2026-12-10): no verifier for the key type, so 401 authentication_failed.
     PLANT P-L1: drop this arm -> test/m1_r15.ml "L1" rows red. *)
  (* core -C Am. 9 row 69: an author that names no key_type string verifies nothing, so the
     request has no verified signer: 401, never the named 400 (which tells a caller which
     algorithm to change). PLANT P-69A: drop this arm -> test/m1_r15.ml "69" author row red. *)
  | Some _, Some author when not (Identity.names_key_type author) -> Req_authn_fail
  | Some _, Some author when not (Identity.verifies_key_type author) -> Req_unsupported_key_type
  | Some author_hash, Some author ->
      if not (signature_verifies ~target:exec.hash ~signer_id:author_hash ~signer:author included) then Req_authn_fail
      else if deadline_passed then Req_request_expired
      else
        let cap_h = Model.bytes_field exec "capability" in
        match cap_h with
        | Some c when unrun_format c -> Req_unsupported_format
        | _ -> (
        match Option.bind cap_h (fun c -> Model.included_get env c) with
        | None -> Req_authz_deny
        | Some capability -> (
            match Option.map classify_hash (Model.bytes_field capability "grantee") with
            | None | Some (H_zero | H_malformed | H_wrong_width) -> raise Unresolvable_grantee
            | Some H_unrun -> Req_unsupported_format
            | Some H_ok when not (Option.equal hash_equals (Model.bytes_field capability "grantee") author_h) ->
                Req_authz_deny
            | Some H_ok -> (
                match collect_carried capability included with
                | `Too_deep -> Req_chain_too_deep
                | `Unrun -> Req_unsupported_format
                | `Unreachable -> Req_authz_deny
                (* core 0.8.4.13 §5.2 (-K K2): "Then the `minted_under` test, over that
                   collection; then every other link test, in §5.5's passes" -- so a link
                   carrying `minted_under` is 403 ahead of the format pass's named 400 too.
                   BEFORE (until 2026-12-09): asked only inside [chain_verdict], after the
                   format pass. *)
                | `Ok chain when List.exists carries_minted_under chain -> Req_authz_deny
                (* AL4: -H H1 is the M3 loop's FIRST test, and §5.5 runs the M3 loop before the
                   format loop: a non-token link answers 403 capability_denied even when it also
                   carries an address under an unrun format. BEFORE: the named 400 won. *)
                | `Ok chain when not (List.for_all is_capability_link chain) -> Req_authz_deny
                (* §5.4's NEVER_MATCH rule is in the same M3 loop (core 0.8.4.11 §5.5), so it too
                   answers 403 ahead of the format loop's named 400 -- the ORDER only; the rule
                   is [chain_verdict]'s, where every other caller gets it. *)
                | `Ok chain when List.exists (link_has_never_match_pattern ~local_peer) chain -> Req_authz_deny
                (* core 0.8.4.13 §5.2 (-K K2): M3 is in the same structural pass, over every
                   link, ahead of the format pass ([m3_violation]). *)
                | `Ok chain when List.exists m3_violation chain -> Req_authz_deny
                | `Ok chain when chain_has_unrun_address chain -> Req_unsupported_format
                | `Ok _ -> (
                    match chain_verdict ~carried:true ~local_peer ~store capability included with
                    | Chain_denied -> Req_authz_deny
                    | Chain_unsupported_key_type -> Req_unsupported_key_type
                    | Chain_expired -> Req_expired
                    | Chain_not_yet_valid -> Req_not_yet_valid
                    | Chain_ok -> Req_allow)))))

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

(* §1.4 PD-2 as core -I DRAFT 1 (amended 2026-11-17) leaves it: is [cred] PRESENTED
   AUTHORITY, i.e. did the TARGET mint it for this peer? Exactly three clauses, each the
   sender can decide alone, and failing any relaxes nothing:
     - the chain VERIFIES (§5.5's signature and attenuation walk): [chain_verdict] in
       the target's frame is not [Chain_denied]. An unreadable grant on a delegated CHILD
       link fails attenuation ([is_attenuated] -> [all_grants_readable], §3.6 rule 2),
       so it is denied here, unchanged (-I §6's last row);
     - its ROOT is a SINGLE-signature root whose granter is the TARGET
       ([chain_verdict] refuses the quorum arm in a foreign frame);
     - its LEAF grantee is the LOCAL peer.
   REMOVED by -I I1 ("The sender MUST NOT refuse a credential that passes them on its own
   handlers, operations, peers or resources, its expiry, or its revocation"):
     - expiry / not-yet-valid: [Chain_expired] and [Chain_not_yet_valid] are presented
       authority -- the target's clock decides;
     - revocation: [is_revoked] is no longer read here -- the target's markers decide;
     - the credential's own grants: neither their coverage nor their readability (an
       unreadable `peers` or `constraints` in a target-minted single grant) is read --
       the target applies §3.6 rule 2 on arrival.
   The issuance record (core -K K2) is NOT read either: root trust is relaxed on this arm
   and the record is the target's ([chain_verdict]'s [root_peer <> local_peer]).
   BEFORE (until 2026-11-19, E1 / 0.8.2.19's coverage clause): verified, not revoked, and
   the relaxation was the credential's first readable grant's `peers` -- so an expired,
   revoked, non-covering or unreadable-peers/constraints credential was refused HERE.
   PLANT P-I1 (measured 2026-11-19): refuse [Chain_expired] here -> 1 m1_k2 row red,
   "I a target-minted credential that is EXPIRED -> sent". *)
let target_minted_presented ~(local_peer : string) ~(target_peer : string) ~store
    (cred : Model.entity) (included : (string * Model.entity) list) : bool =
  (* Nothing to relax -- the default already covers this peer. Treating a
     self-targeted credential as a relaxation would make the exemption reachable with
     no foreign mint at all. *)
  if String.equal target_peer local_peer then false
  else
    let verifies =
      (* An unresolvable grantee inside the credential raises rather than denying; a
         credential we cannot fully verify relaxes NOTHING, and it must not turn the
         sub-dispatch into a 401 about someone else's chain. A STORE failure is not
         that, and is raised through (500 storage_error). *)
      try
        match chain_verdict ~root_peer:target_peer ~local_peer ~store cred included with
        | Chain_ok | Chain_expired | Chain_not_yet_valid -> true
        | Chain_denied | Chain_unsupported_key_type -> false
      with
      | (Store.Storage_error _ | Store.Storage_full _) as e -> raise e
      | _ -> false
    in
    verifies
    &&
    let resolve_fn = resolve included store in
    match Model.bytes_field cred "grantee" with
    | Some gh -> (
        match resolve_fn gh with
        | Some ge -> Identity.peer_id_of ge = Some local_peer   (* §7.4 peer_id_of *)
        | None -> false)
    | None -> false

(* §1.4's PD-2 gate: check_permission run BEFORE a locally-originated sub-dispatch
   LEAVES the peer, with all four dimensions applied.

   ONE GATE AND ONE EXEMPTION, in §1.4's own words:
     - the EXECUTING HANDLER'S GRANT decides all four dimensions (§6.8), evaluated in
       the LOCAL frame, with Dimension 1's pattern the target uri's PEER-RELATIVE path;
     - a capability MINTED BY THE TARGET PEER naming this peer as grantee
       ([target_minted_presented]) relaxes Dimension 4 (peers) AND ONLY DIMENSION 4, to
       the target (core -I I1); what it covers is the target's.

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
  (* COMPOSE / BYPASS unchanged (-I §5's §9 row): a credential the target minted, presented
     to a handler whose own grant does not cover Dimensions 1-3, is refused. *)
  let presented =
    match cred with
    | None -> false
    | Some c -> target_minted_presented ~local_peer ~target_peer ~store c included
  in
  (* V-4 (0.8.3.24): readability is a PRECONDITION, checked before any relaxation.
     [grants_of_token] runs [grant_readable] -- the peers-value test included -- over
     the handler grant, so a grant with an unreadable `peers` never reaches the
     [|| presented] below and no credential rescues it. The CREDENTIAL's grants are no
     longer read at all (core -I I1). *)
  let grant_ok (g : grant) =
    matches_scope ~local_peer ~kind:Path_scope handler_pattern g.handlers
    && matches_scope ~local_peer ~kind:Id_scope operation g.operations
    && check_resource_scope ~local_peer ~granter_peer:local_peer resource g.resources
    (* Dimension 4. §5.2's default for an absent [peers] scope is
       {include: [local_peer_id]}, so a foreign target fails unless this grant names it
       or a target-minted credential relaxes it. *)
    (* Every `peers` matcher runs §5.2's three steps (0.8.3.21). -I I1: a credential
       the target minted for this peer relaxes Dimension 4 -- and only Dimension 4 -- TO
       THE TARGET; what it covers is the target's to decide, on arrival. *)
    && (peers_match ~local_peer target_peer
          (Option.value ~default:{ incl = [ local_peer ]; excl = [] } g.peers)
        || presented)
  in
  List.exists grant_ok (grants_of_token handler_grant)
