(* Peer assembly — bootstrap, the four MUST system handlers (§6.2: tree, handler,
   capability, connect), the dispatch chain (§6.5), and per-connection state.

   Spec-first: the handshake (§4.1/§4.6 three-check proof-of-possession), the
   dispatch chain order (verify → resolve → check_permission → handler), and the
   §4.4 initial-grant delivery are derived directly from V7. Transport lives in
   [Transport]; this module is the pure protocol brain (one connection's state +
   a function from inbound envelope to outbound response envelope). *)

(* Per-session state (§4.2: session state is per-session). [binding] is the session's
   binding value (core §4.0 C-0; per binding: ECS §2 "Keys" h, TLS13 §4 the exporter,
   PLAIN §2 SHA-256 of the openings); the remote fields are the peer the session
   authenticated (§4.6 at the responder, §4.7 at the initiator). *)
type conn = {
  mutable established : bool;
  binding : string;
  (* The channel binding the session runs on (core §4.0a): its registered name, which
     each session proof names (§4.6) and system/connection.parameters.channel records
     (§3.13); whether it is secure, which decides what a session carries (§4.2a); and the
     binding's own suite, where it has one. *)
  channel : string;
  secure : bool;
  suite : string option;
  mutable remote_peer_id : string option;
  mutable remote_peer : Model.entity option;     (* its system/peer: content_hash = identity *)
  (* The capability the other end granted us (§4.4 "Both ends grant by one rule"): the
     initiator's `authenticate.grant` at the responder, the authenticate response at
     the initiator. Kept with what was carried beside it. *)
  mutable remote_grant : (Model.entity * (string * Model.entity) list) option;
  (* §6.13(b) handler-facing outbound seam: send an EXECUTE envelope on this session
     and await its correlated EXECUTE_RESPONSE (§6.11 reentry). Set by the transport;
     None when the request did not arrive on a session. *)
  mutable outbound : (Model.envelope -> Model.envelope option) option;
  (* The same seam with a PER-REQUEST deadline in seconds (GUIDE-CONFORMANCE §7a.1b /
     §6.11(c)): the timer belongs to the CALL, never to the session. *)
  mutable outbound_within :
    (Model.envelope -> float -> [ `Reply of Model.envelope | `Closed | `Timeout ]) option;
  (* Close-out B C-2: set once the session closed or failed and its system/connection
     entry was unbound, so a late `active` write cannot resurrect it. *)
  mutable ended : bool;
}

(* §4.10(h): handshakes begun per second, a finite declared bound. [renew] counts
   against it too (§4.4). *)
type limiter = { lock : Mutex.t; mutable window : float; mutable count : int; per_second : int }

let handshakes_per_second = 1000

let admit (l : limiter) : bool =
  Mutex.lock l.lock;
  let now = Unix.gettimeofday () in
  if now -. l.window >= 1.0 then (l.window <- now; l.count <- 0);
  let ok = l.count < l.per_second in
  if ok then l.count <- l.count + 1;
  Mutex.unlock l.lock;
  ok

type t = {
  identity : Identity.t;
  store : Store.t;
  local_peer : string;
  open_grants : bool;      (* --debug-open-grants: mint a wide admin cap (§ test harness) *)
  conformance : bool;      (* --validate: register the system/validate/* conformance handlers (§7a) *)
  handshakes : limiter;    (* §4.10(h) *)
  conn_lock : Mutex.t;     (* §3.13 / C-2: serializes a session's connection-entry write and unbind *)
  mutable last_sweep : float;  (* core -K DRAFT 2: when [sweep_issued] last ran (Unix time, s) *)
  (* BEFORE (until 2026-12-07): [hs_lock] / [hs_live], §4.2's "at most one live handshake
     token per remote identity" (0.8.3.38, -P). Withdrawn by core -F F1: a mint revokes
     nothing, so there is no per-identity slot to keep. *)
}

(* An in-process session has no key exchange; its binding is a fixed test value. The
   transport always constructs a session's conn with the real h. *)
let new_conn ?(binding = String.make 32 '\000') ?(channel = "ecs") ?(secure = true) ?(suite = Some Session.suite) () =
  { established = false; binding; channel; secure; suite; remote_peer_id = None; remote_peer = None;
    remote_grant = None; outbound = None; outbound_within = None; ended = false }

(* The conn of a live session: its binding value, name, security and suite. *)
let conn_of_session (s : Session.t) =
  new_conn ~binding:(Session.binding s) ~channel:(Session.channel s) ~secure:(Session.secure s)
    ~suite:s.Session.suite ()

let remote_hash (conn : conn) = Option.map (fun (e : Model.entity) -> e.Model.hash) conn.remote_peer

(* A fresh outbound request_id: 16 random bytes, hex (carried-request DRAFT 3, F108: a
   resend is a new request, so an id never repeats). It was "out-<n>" from a counter on
   the CONNECTION, and a counter that restarts with each connection gives a resend after
   a reconnect its first send's id -- and, with no expires_at, its first send's bytes, so
   a kept answer to the first verifies on the second. [conn] is kept in the signature so
   every caller names the session the id is for. Defined after [random_bytes] below. *)

(* A handler outcome: status, result entity, and any protocol entities to bundle. *)
type outcome = { status : int; result : Model.entity; included : (string * Model.entity) list }

let ok ?(included = []) result = { status = 200; result; included }
let err ?message status code = { status; result = Wire.error_result ?message code; included = [] }

(* ── randomness ───────────────────────────────────────────────────────────── *)

let random_bytes (n : int) : string =
  let fd = Unix.openfile "/dev/urandom" [ Unix.O_RDONLY ] 0 in
  Fun.protect ~finally:(fun () -> Unix.close fd) (fun () -> Session.read_raw fd n)

(* F108: the one request_id allocator every send path takes (outbound sub-dispatch, the
   initiator's authenticate). *)
let random_request_id () = Model.hex (random_bytes 16)
let next_out_request_id (_ : conn) = random_request_id ()

(* ── §3a: every response is signed and names its request (carried-request DRAFT 7) ──

   [sign_response t ?request env] is the ONE place a response leaves this peer as a
   responder: `request` (the envelope's NAME, [Model.envelope_name]) is set when the
   envelope answered passed the whole receive boundary, and is ABSENT on every refusal
   at or before it (such a refusal names nothing and ends nothing at the caller; it MAY
   carry a salvaged request_id). Then a system/signature by our identity over the root's
   content hash goes in `included`: target = the response root's content hash, signer =
   our identity hash, and no `algorithm` (C DRAFT 5 item 7a). Every response: authenticate's, renew's,
   every refusal, 503 session_closing, every handler result. The transport calls it on
   every write of a response; [dispatch] itself stays a pure function of the request. *)
let sign_response (t : t) ?(request : string option) (env : Model.envelope) : Model.envelope =
  let root =
    match request, env.Model.root.Model.data with
    | Some name, Cbor.Map kvs ->
        Model.make ~typ:env.Model.root.Model.typ
          (Cbor.Map (List.filter (fun (k, _) -> k <> Cbor.Text "request") kvs @ [ (Cbor.Text "request", Cbor.Bytes name) ]))
    | _ -> env.Model.root
  in
  let sgn = Identity.sign_entity t.identity root in
  let inc = List.filter (fun (k, _) -> not (String.equal k sgn.Model.hash)) env.Model.included in
  { Model.root; included = inc @ [ (sgn.Model.hash, sgn) ] }

(* §3a, the caller's signature half: a system/signature in [env.included] over the
   response root's content hash, by [responder] (its system/peer: signer = its content
   hash), that verifies under its key. Post-0.8.3.29 DRAFT 2 F160 item 4 (§6.5's
   EXECUTE_RESPONSE arm): accept only if signature_verifies holds over the root for the
   peer asked -- any verifying candidate, never the first by that signer. [responder] is
   the identity the session's check verified (F160 item 6), not one re-read from this
   frame. *)
let response_signed_by ~(responder : Model.entity) (env : Model.envelope) : bool =
  Capability.signature_verifies ~target:env.Model.root.Model.hash ~signer_id:responder.Model.hash ~signer:responder
    env.Model.included

(* ── grant construction (§4.4 / §5.4) ─────────────────────────────────────── *)

let scope incl excl =
  Cbor.Map
    ((Cbor.Text "include", Cbor.Array (List.map (fun s -> Cbor.Text s) incl))
     :: (match excl with [] -> [] | _ -> [ (Cbor.Text "exclude", Cbor.Array (List.map (fun s -> Cbor.Text s) excl)) ]))

let grant ~handlers ~resources ~operations ?peers () =
  Cbor.Map
    ([ (Cbor.Text "handlers", scope handlers []);
       (Cbor.Text "resources", scope resources []);
       (Cbor.Text "operations", scope operations []) ]
     @ (match peers with Some p -> [ (Cbor.Text "peers", scope p []) ] | None -> []))

(* NO DEFAULT SELF-GRANT (proposal revision 14 S-15, 2026-10-12). Every handler, the
   built-ins included, receives exactly the scope it declares:

     grant_scope = manifest.data.requested_scope or manifest.data.internal_scope or []

   landed 0.8.2.3's pinned default ({handlers *, operations *, resources /*/*}) and its
   three rationale paragraphs are deleted. Its reason -- "a bootstrap handler that
   declares no scope cannot function" -- is a reason for that handler to DECLARE its
   scope, which [own_grants_for] below does for each built-in. Until 2026-10-12 every
   bootstrap handler, echo, and every handler the peer registered itself without a scope
   held the whole local store.

   [own_grants_for pattern] is each built-in's DECLARED internal_scope, written as its
   own grant at bootstrap and carried on its system/handler entity. The built-ins' tree
   writes go through [own_tree_access], so the declaration is what they can reach:
     system/tree             nothing: its own grant is []. Its get + put over /*/* is its
                             SERVE BOUND, declared as max_scope on its handler entity
                             ([max_scope_for]; landed section 6.8 row 1: "the manifest's
                             max_scope when declared, else the own grant") -- the whole
                             LOCAL store a caller may direct, foreign-namespace regions
                             included. A bound is only ever intersected with a caller's
                             capability and confers nothing, so the tree holds no
                             whole-store authority in its own name (until 2026-10-12 it
                             declared /*/* as its own grant, which is what S-15 deletes).
     system/capability       get + put on system/capability/policy/* (configure) and
                             system/capability/revocations/* (revoke's marker).
     system/handler          get + put on * (register writes at ANY non-system {pattern},
                             its interface, its grant and its types; unregister unbinds
                             three of them).
     Neither holds a grant over any system/signature/ path (core proposal C DRAFT 7 item
     3c: "a handler of the peer's own keeps one through keep as well"): the signatures
     they store go through [keep_verified]. BEFORE (DRAFT 5): both declared
     /*/system/signature/* and bound each signature at its pointer directly. Residue:
     system/handler's `*` (local) still covers system/signature/... in the local
     namespace; nothing writes there through it.
     system/protocol/connect get on system/capability/policy/* and system/signature/* (the
                             handshake reads the matched entry and a seed token's
                             signature); it writes nothing.
     system/type, system/validate/echo -- nothing impure: none, and (B-2) no grant at all.
     system/validate/dispatch-outbound -- its NARROW sub-dispatch grant (GUIDE-CONFORMANCE
                             section 7a.1), unchanged.
   Only the WRITES are routed through [own_tree_access]; the reads named above are
   declared and not checked (the built-ins read the store directly). *)
let tree_get_put resources = [ grant ~handlers:[ "system/tree" ] ~resources ~operations:[ "get"; "put" ] () ]

let own_grants_for (pattern : string) : Cbor.t list =
  match pattern with
  | "system/capability" ->
      tree_get_put [ "system/capability/policy/*"; "system/capability/revocations/*" ]
  | "system/handler" -> tree_get_put [ "*" ]
  | "system/protocol/connect" ->
      [ grant ~handlers:[ "system/tree" ] ~resources:[ "system/capability/policy/*"; "system/signature/*" ] ~operations:[ "get" ] () ]
  | "system/validate/dispatch-outbound" ->
      [ Cbor.Map
          [ (Cbor.Text "handlers", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "system/validate/echo" ]) ]);
            (Cbor.Text "operations", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "echo" ]) ]);
            (Cbor.Text "resources", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "system/handler/system/validate/echo" ]) ]) ] ]
  | _ -> []

(* [max_scope_for pattern] is a built-in's declared max_scope (its serve bound), carried on
   its system/handler entity. Only the tree declares one. *)
let max_scope_for (pattern : string) : Cbor.t list option =
  match pattern with "system/tree" -> Some (tree_get_put [ "/*/*" ]) | _ -> None

(* Close-out B B-2: "a handler that declares no scope receives no grant." The handlers
   THIS PEER INSTALLS ITSELF -- the compiled built-ins, and the two §7a conformance
   handlers under --validate -- whose declared internal_scope is empty and which declare
   no max_scope are minted nothing and hold no system/capability/grants/{pattern} entry
   (until 2026-10-13 each held a byte-identical empty grant, so one revocation marker
   named all of them). Today: system/type, system/signature (C DRAFT 5), and system/validate/echo under --validate.
   Decided from what is COMPILED, never from the store: a missing grant at any other
   pattern -- including a handler registered at a caller's request, whose grant is always
   written because its `parent` is the revocation link -- stays 403 permission_denied.
   The absence ADMITS NOTHING: an empty serve bound, and every sub-dispatch under its own
   authority refused ([own_tree_access]). It is never read as "no ceiling". *)
let bootstrap_handlers =
  [ ("system/tree", "Tree", [ ("get", (None, None)); ("put", (None, None)) ]);
    ("system/handler", "Handlers",
     [ ("register", (Some "system/handler/register-request", Some "system/handler/register-result"));
       (* -E E2b (§6.2's manifest, matching §3.12): unregister's params are primitive/any.
          BEFORE (until 2026-12-07): system/handler/unregister-request, a type no home defines. *)
       ("unregister", (Some "primitive/any", None)) ]);
    ("system/type", "Types",
     [ ("validate", (Some "system/type/validate-request", Some "system/type/validate-result")) ]);
    ("system/capability", "Capability",
     [ ("request", (Some "system/capability/request", Some "system/capability/grant"));
       ("revoke", (Some "system/capability/revoke-request", None));
       ("configure", (Some "system/capability/policy-entry", None));
       ("delegate", (Some "system/capability/delegate-request", Some "system/capability/grant")) ]);
    ("system/protocol/connect", "Connect",
     [ ("authenticate", (Some "system/protocol/connect/authenticate", Some "system/capability/grant"));
       ("renew", (None, Some "system/capability/grant")) ]);
    (* Core proposal C DRAFT 5 item 3c: registered always. It declares no scope, so it is
       minted no grant (B-2): its pointer write is the peer's own (§6.8), and no grant over
       any system/signature/ path is issued for it. *)
    ("system/signature", "Signature",
     [ ("keep", (Some "system/signature/keep-request", Some "system/signature/keep-result")) ]) ]

(* The two §7a conformance handlers, installed only under --validate. *)
let conformance_handlers =
  [ ("system/validate/echo", "validate-echo", [ ("echo", (None, None)) ]);
    ("system/validate/dispatch-outbound", "validate-dispatch-outbound", [ ("dispatch", (None, None)) ]) ]

(* §6.2 (0.8.3.27): "A compiled handler the peer installs itself with an empty grant scope
   receives no grant, so writes 3 and 4 do not occur for it [MUST] ... Its grant scope is
   requested_scope and internal_scope; max_scope does not count, because it is the serve
   bound and confers nothing (§6.8)." Post-merge review (2026-10-16): until then this also
   required no max_scope, so system/tree (an empty internal_scope and a whole-store
   max_scope) was minted an empty grant and its signature. Its serve bound is still its
   max_scope ([serve_bound]). *)
let declares_no_scope (pattern : string) : bool = own_grants_for pattern = []

let strip_local (t : t) (pattern : string) : string =
  let prefix = "/" ^ t.local_peer ^ "/" in
  if Capability.starts_with ~prefix pattern then
    String.sub pattern (String.length prefix) (String.length pattern - String.length prefix)
  else pattern

(* [own_no_scope t pattern]: [pattern] (peer-relative or absolute) is a handler this peer installs
   itself, compiled, that declares no scope -- the one case whose absent grant dispatch
   accepts, read as admitting nothing. *)
let own_no_scope (t : t) (pattern : string) : bool =
  let pattern = strip_local t pattern in
  let installed l = List.exists (fun (p, _, _) -> String.equal p pattern) l in
  declares_no_scope pattern && (installed bootstrap_handlers || (t.conformance && installed conformance_handlers))

(* [body_bound t pattern]: a LANGUAGE-NATIVE body is bound to [pattern] (peer-relative or
   absolute) only when THIS PEER INSTALLED the handler there itself -- every built-in at
   bootstrap, and the two §7a conformance handlers only when --validate installed them.
   §6.1 *No runnable body* / §6.8 item 1 (0.8.3.27): "a compiled handler with an empty
   grant scope written into the tree directly has no body bound to it and answers `501`".
   A handler entity written into the tree at a pattern where this peer has compiled code
   does NOT get that code: what binds a body is the peer's install, never the pattern.
   BEFORE (until 2026-12-07, our drift 1): the dispatcher selected the body by PATTERN, so
   with --validate off a tree-written system/handler at system/validate/echo ran the echo
   body. PLANT P-K8b (bind by pattern regardless of installation) -> m1_k07f "K8 ... echo"
   rows red. *)
let body_bound (t : t) (pattern : string) : bool =
  let pattern = strip_local t pattern in
  let installed l = List.exists (fun (p, _, _) -> String.equal p pattern) l in
  installed bootstrap_handlers || (t.conformance && installed conformance_handlers)

(* [tree_no_grant_scope t pattern]: §6.1's / §6.8 item 1's exception, keyed on the RESOLVED
   handler's OWN FIELDS, not on who installed it: no `expression_path`, its `requested_scope`
   and `internal_scope` each absent or empty, and NO grant at all at
   system/capability/grants/{pattern} -- "whose absent grant admits nothing (§6.8) and which
   answers `501`". (This peer's register never writes `requested_scope` onto the handler
   entity -- it is a member of the request -- so a stored one exists only if written into the
   tree; it is read here all the same.) Absent includes null (§1.3). A handler that has a
   grant scope, or an `expression_path`, with its grant absent stays 403 permission_denied.
   BEFORE (until 2026-12-07, our drift 1): only the peer's own installed built-ins
   ([own_no_scope]) took the exception; every other compiled no-scope handler answered 403.
   PLANT P-K8a (the exception restricted to installed built-ins again) -> m1_k07f "K8" 501
   rows red. *)
let tree_no_grant_scope (t : t) (pattern : string) : bool =
  let empty = function None | Some Cbor.Null | Some (Cbor.Array []) -> true | Some _ -> false in
  let abs_pattern = "/" ^ t.local_peer ^ "/" ^ strip_local t pattern in
  match Store.get_at t.store ~path:abs_pattern with
  | Some he when String.equal he.Model.typ "system/handler" ->
      (match Model.field he "expression_path" with None | Some Cbor.Null -> true | Some _ -> false)
      && empty (Model.field he "requested_scope")
      && empty (Model.field he "internal_scope")
      && Store.get_at t.store ~path:(Capability.grant_path_for ~local_peer:t.local_peer abs_pattern) = None
  | _ -> false

(* ── §6.9a seed policy ─────────────────────────────────────────────────────

   The declared identity → capability seed policy. Materialized into the tree at
   [system/capability/policy/{key}] at bootstrap (L0); §4.6 authenticate reads it
   back via the v7.64 dual-form lookup (hex → Base58 → default) and UNIONs the
   matched scope with the §4.4 discovery floor. Replaces the hardcoded
   initialGrants/openGrants fork that §6.9a declares non-conformant. *)

(* The §4.4 discovery floor: every authenticated identity gets at least this. *)
let discovery_floor () : Cbor.t list =
  [ grant ~handlers:[ "system/tree" ] ~resources:[ "system/type/*"; "system/handler/*" ] ~operations:[ "get" ] ();
    grant ~handlers:[ "system/capability" ] ~resources:[] ~operations:[ "request" ] () ]

(* A wide-open admin scope — the degenerate [default → *] (= retired --debug-open-grants). *)
let open_grants_scope () : Cbor.t list =
  [ grant ~handlers:[ "*" ] ~resources:[ "*"; "/*/*" ] ~operations:[ "*" ] ~peers:[ "*" ] () ]

(* Full owner authority over the local namespace [/{peer_id}/*] (§6.9a). *)
let owner_grants (t : t) : Cbor.t list =
  [ grant ~handlers:[ "*" ] ~resources:[ "*" ] ~operations:[ "*" ] ~peers:[ t.local_peer ] () ]

(* Raw grants Cbor list from a seed-policy entry, handling both §6.9a.0 shapes: a
   capability token (detached-signature shape — verify the sig at the §3.5 pointer
   before trusting) or a policy-entry (scope template).

   The token arm is §3.5's read recipe (core proposal C DRAFT 2 item 2), in full: the
   entity at /{local}/system/signature/{hex(token)} must be a system/signature whose
   `target` IS this token and whose `signer` IS the local identity hash, and it must
   verify under the local key ([Capability.signature_found_at]). Until C this arm checked
   only the math -- a signature by the local key over ANOTHER entity, bound here, was
   accepted -- and leaned on the store's slot check for target and signer; C deletes
   that check, so the reader makes it. Not found here is no authority: fail closed. *)
let seed_entry_grants (t : t) (e : Model.entity) : Cbor.t list =
  let grants_of () = match Model.field e "grants" with Some (Cbor.Array l) -> l | _ -> [] in
  if String.equal e.typ "system/capability/token" then begin
    let sig_path = "/" ^ t.local_peer ^ "/system/signature/" ^ Model.hex e.hash in
    if Capability.signature_found_at ~store:t.store ~path:sig_path ~target:e.Model.hash
         ~signer_id:t.identity.identity_hash ~signer:t.identity.peer_entity
    then grants_of ()
    else []   (* not found here → no authority *)
  end
  else if String.equal e.typ "system/capability/policy-entry" then grants_of ()
  else []

(* The link a piece of stored authority rests on: its `minted_under` (B C-10: S-15's link,
   renamed from `parent`, which keeps §5.5's meaning only), or -- on a stored HANDLER GRANT
   only ([~legacy_parent]) -- the `parent` S-15 wrote there before the rename. A policy
   entry is never read through `parent` (configure strips it; a seed-shaped token at
   policy/ is §6.9a.0's, not stored authority). A present link that is not bytes is
   [`Malformed]: the entry is refused, never read as unlinked.
   core §1.3 (null is equivalent to absent), at every stored reader: `minted_under: null` is
   NO `minted_under` -- the entry reads as unlinked (on a handler grant, the legacy `parent`
   is then read as before). A non-bytes, NON-null value still does not decode (-F F12).
   BEFORE (until 2026-12-07): null was [`Malformed], so the entry was refused at dispatch and
   at resolution and the naming errored. PLANT P-K5s (null -> [`Malformed] again) ->
   m1_k07f "K5 ... null" stored-reader rows red. *)
let stored_link ?(legacy_parent = false) (e : Model.entity) : [ `None | `Link of string | `Malformed ] =
  match Model.field e "minted_under" with
  | Some (Cbor.Bytes mh) -> `Link mh
  | Some Cbor.Null | None -> (
      if not legacy_parent then `None
      else
        match Model.field e "parent" with
        | Some (Cbor.Bytes ph) -> `Link ph
        | Some _ -> `Malformed
        | None -> `None)
  | Some _ -> `Malformed

(* [minted_under_live] is THE stored-authority predicate (§6.2 "Mints at a caller's
   request" rule 3 at the reader, 0.8.3.26), the ONE function every reader of a stored
   entry carrying `minted_under` calls: the handler-grant dispatch ([own_grant_verdict],
   with [~legacy_parent:true]) and policy-entry resolution ([entry_usable]: configure's
   entries, read at authenticate, renew and request). -F F9 (Amendment 2 §11.3): -F F3's
   naming ([issued_roots_for]) does NOT call it -- it reads no reader's verdict (until
   2026-12-07 it called this to skip what dispatch refuses). An entry with no link is
   live here (its own validity is its reader's). An entry with a link is LIVE when the link
   resolves from DURABLE state (register and configure persisted every link,
   [retain_authority]), and the chain it heads -- the one the minting peer KEPT -- is re-read
   for the facts that can change after the mint: that it is still HELD (every link resolves),
   every link's VALIDITY interval now, and §5.1's is_revoked clean over the entry AND over the
   token it names (the rename takes the link out of is_revoked's `parent` walk, so the token
   is walked explicitly). Signatures and linkage were verified when it was persisted and
   cannot change. An unresolvable link is revoked. Any failure: 403 permission_denied at
   dispatch; at resolution, the entry "still matches and grants nothing".
   -F F6 (Amendment 1 §10.1; §5.1 *A stored entry carrying `minted_under` does not read its
   root's record*; §6.8 item 5 as amended): the ROOT'S ISSUANCE RECORD IS NOT READ here. A
   dropped record ends the root's presentation at this peer (403 capability_denied, §5.2 step
   4b), and nothing built under it; `revoke` ends both.
   BEFORE (2026-12-01 to 2026-12-07): -41-C F9 -- the root's record was re-read here
   ([Capability.holds_root_record]), so a dropped record ended every handler and policy entry
   built under that root. PLANT (measured 2026-12-07): the record read put back at either
   reader alone -> m1_roundf's "F6 ... they agree" and an F-7 row red (m1_roundf's header).
   PLANT P-F9 (per-link validity back to the named token's own interval) -> m1_d41's
   "F9 ... PARENT expired" row red. *)
(* OURS, decided 2026-12-21 (F370's reading, at rule 3): the read follows `minted_under` at EVERY
   hop. A link of the kept chain that itself carries `minted_under` -- a handler's grant, when the
   grant's handler minted on its own behalf -- is read the same way, so revoking the caller's token
   ends every grant built under it, however many own-behalf hops down ("Revoking the caller's
   token revokes what it minted"). BEFORE (until 2026-12-21): the named token's §5.5 chain alone;
   a grant two own-behalf hops below a revoked C stayed live. PLANT P-V-HOP (drop the [hop] term)
   -> test/m1_n.ml "N V" H2 and H3 rows red. Content addressing rules out a cycle; [depth] bounds
   the walk as [stored_mint_chain]'s does. *)
let rec minted_under_live ?(legacy_parent = false) ?(depth = 0) (t : t) (e : Model.entity) : bool =
  match stored_link ~legacy_parent e with
  | `None -> true
  | `Malformed -> false
  | `Link _ when depth > 64 -> false
  | `Link mh -> (
      match Store.get_by_hash t.store mh with
      | None -> false
      | Some under -> (
          match Capability.collect_chain under ~resolve_fn:(Capability.resolve [] t.store) with
          | Error _ -> false
          | Ok chain ->
              let hop l = minted_under_live ~depth:(depth + 1) t l in
              (* core -H H1 at stored authority (§6.5's dispatch-time grant validation and
                 policy resolution): every link of the persisted chain is a
                 system/capability/token, or the entry is refused / dead.
                 PLANT P-H3 (drop this conjunct) -> m1_k07f "H-3" rows red. *)
              List.for_all Capability.is_capability_link chain
              (* core 0.8.4.11 §5.5's four tests on EVERY link of the persisted chain, the root
                 included ([Capability.link_validity_now]: created_at first). BEFORE (until
                 2026-12-08): [temporal_now], the interval test alone -- a root created after
                 now + S whose not_before had passed was live. PLANT P-V1s: m1_k08l's header. *)
              && List.for_all (fun l -> Capability.link_validity_now l = `Valid) chain
              && not (Capability.is_revoked ~local_peer:t.local_peer ~store:t.store e [])
              && not (Capability.is_revoked ~local_peer:t.local_peer ~store:t.store under [])
              && List.for_all hop chain))

(* core -F F12 (PROPOSAL-POST-0.8.4-F-A Amendment 3 §12.3): does the entity stored at a
   policy path DECODE as a policy entry? A `system/capability/policy-entry` decodes when
   every member its type declares has its declared type: `grants` an array, `peer_pattern`
   text, `ttl_ms` / `expires_at` uints, `notes` text, `minted_under` bytes (a system/hash;
   A2: a non-bytes value does not decode) -- the optional ones absent or null (§1.3).
   §6.9a.0's seed-shaped token decodes by its own reader ([seed_entry_grants], the
   signature at the §3.5 pointer). Any other type at a policy path is no policy entry.
   One that does not decode is DEAD at every reader: it MATCHES ([matched_policy_entry]
   finds it by its path), GRANTS NOTHING, and so SUPPRESSES `default` -- never read as
   absent, never as live. *)
(* core 0.8.4.10 §6.2 *Withdrawal* ("one that does not decode (its `data` not a map
   included)"): a system/capability/token decodes only when its `data` is a map. The test the
   grants home is read with ([issued_roots_for]: a handler grant there is a token, nothing else)
   and the token arm of [policy_entry_decodes]. *)
let token_decodes (e : Model.entity) : bool =
  String.equal e.Model.typ "system/capability/token" && (match e.Model.data with Cbor.Map _ -> true | _ -> false)

let policy_entry_decodes (e : Model.entity) : bool =
  let opt ok k = match Model.field e k with None | Some Cbor.Null -> true | Some v -> ok v in
  let uint = function Cbor.Uint _ -> true | _ -> false in
  let text = function Cbor.Text _ -> true | _ -> false in
  match e.Model.typ with
  (* BEFORE (until 2026-12-08): `-> true` -- any system/capability/token decoded, its `data` a
     uint, text or array included, so the naming read such an entry as judged (complete). At
     [entry_usable]'s readers nothing moves: such a token's [seed_entry_grants] is [] and it
     carries no `ttl_ms` / `expires_at` to read, live or dead. *)
  | "system/capability/token" -> token_decodes e
  | "system/capability/policy-entry" ->
      (match Model.field e "grants" with Some (Cbor.Array _) -> true | _ -> false)
      && (match Model.field e "peer_pattern" with Some (Cbor.Text _) -> true | _ -> false)
      && opt uint "ttl_ms" && opt uint "expires_at" && opt text "notes"
      && opt (function Cbor.Bytes _ -> true | _ -> false) "minted_under"
  | _ -> false

(* The ONE live-entry predicate every policy reader calls ([policy_entry_bound]: `request`'s
   ceiling and `renew` / authenticate through [handshake_entry_bound]). -F F12: an entry
   that does not decode is not usable -- dead, not absent.
   PLANT P-F12 (read an undecodable entry as absent: [matched_policy_entry] skips it) ->
   m1_k07f "F-12" row red. *)
let entry_usable (t : t) (e : Model.entity) : bool =
  (* The entry itself takes §5.5's four tests (core 0.8.4.11; a seed-shaped token carries a
     created_at, a policy-entry none). BEFORE (until 2026-12-08): [temporal_now]. *)
  policy_entry_decodes e && Capability.link_validity_now e = `Valid && minted_under_live t e

(* §6.2's resolution: exact-match-or-default -- hex, then Base58, then `default`. The ONE
   matcher: the handshake (§6.9a) and `capability:request` (§6.2 steps 2-4) both call it.
   An entry MATCHES by being bound, live or not: §6.2 configure (0.8.3.26) "An entry that
   is expired, or whose parent is expired or revoked, still matches and grants nothing:
   it suppresses the fallback ... exactly as an entry with empty grants does".
   [policy_entry_bound] is where a dead entry grants nothing.
   core -F F15 (PROPOSAL-POST-0.8.4-F-A Amendment 5 §14.2): "A path can also be bound while
   the entity its hash names is not held ... Resolution finds an entry by its path, and the
   binding is at the path, so the entry matches. What it holds cannot be read, so it grants
   nothing." A bound path whose entity this peer does not hold is [Unheld]: it MATCHES (the
   fallback to `default` is suppressed) and is DEAD at every reader of the matched entry
   ([matched_entry_bound], `request`'s ceiling; [matched_handshake_bound], authenticate and
   renew): no grants, no `ttl_ms`, no `expires_at` -- the floor alone.
   BEFORE (until 2026-12-07): the path was read through [Store.get_at], which answers [None]
   for a bound-but-unheld path exactly as for an unbound one, so it fell through to the next
   key and to `default` -- losing an entry's bytes widened to `default` (§1.12 P-12).
   PLANT P-F15 (an [`Unheld] binding read as unbound) -> m1_k07i "F-15" row red. *)
type policy_match = Entry of Model.entity | Unheld of string (* the bound path *)

let matched_policy_entry (t : t) ~(remote_hash : string) ~(remote_peer_id : string option) : policy_match option =
  let base = "/" ^ t.local_peer ^ "/system/capability/policy/" in
  let bound path =
    match Store.binding_at t.store ~path with
    | `Unbound -> None
    | `Held e -> Some (Entry e)
    | `Unheld _ -> Some (Unheld path)
  in
  match bound (base ^ Model.hex remote_hash) with
  | Some e -> Some e
  | None -> (
      match Option.bind remote_peer_id (fun pid -> bound (base ^ pid)) with
      | Some e -> Some e
      | None -> bound (base ^ "default"))

(* The matched entry's (grants, ttl_ms, expires_at): a policy-entry's scope template, its
   duration and the absolute bound configure set from its caller's token (§6.2 "Mints at a
   caller's request" rule 2); or a (signature-verified) seed token's grants with no
   duration and no bound. A matched entry that is not [entry_usable] grants nothing:
   ([], None, None) -- §6.2 configure (0.8.3.26), "still matches and grants nothing". This
   is [capability:request]'s ceiling; the handshake's lifetime is [handshake_entry_bound]. *)
let policy_entry_bound (t : t) (e : Model.entity) : Cbor.t list * int64 option * int64 option =
  let is_entry = String.equal e.Model.typ "system/capability/policy-entry" in
  if not (entry_usable t e) then ([], None, None)
  else
    ( seed_entry_grants t e,
      (if is_entry then Model.uint_field e "ttl_ms" else None),
      if is_entry then Model.uint_field e "expires_at" else None )

(* The handshake mint's (grants, ttl_ms, expires_at) under a matched entry -- §4.4
   (0.8.3.26): "A handshake mint's lifetime is its policy entry's": the token carries the
   entry's `ttl_ms` whenever an entry matched, live or dead ("What the floor alone grants
   is minted as above"); the entry's `expires_at` caps it only under a LIVE entry (§6.2
   configure, "A mint under a LIVE entry ... no later than the entry's"). A dead entry
   grants nothing. *)
let handshake_entry_bound (t : t) (e : Model.entity) : Cbor.t list * int64 option * int64 option =
  if entry_usable t e then policy_entry_bound t e
  else
    ( [],
      (if String.equal e.Model.typ "system/capability/policy-entry" then Model.uint_field e "ttl_ms" else None),
      None )

(* -F F15: the two readers of a MATCHED entry, whatever it is. An [Unheld] match is dead:
   it grants nothing and contributes no `ttl_ms` and no `expires_at` (its bytes are not
   held, so no field of it has a value; -F F16's reading of a field that does not decode). *)
let matched_entry_bound (t : t) : policy_match -> Cbor.t list * int64 option * int64 option = function
  | Entry e -> policy_entry_bound t e
  | Unheld _ -> ([], None, None)

let matched_handshake_bound (t : t) : policy_match -> Cbor.t list * int64 option * int64 option = function
  | Entry e -> handshake_entry_bound t e
  | Unheld _ -> ([], None, None)

(* §6.9a authenticate-time derivation: the matched entry's scope UNIONed with the §4.4
   discovery floor (v7.62 §8), and -- B2 (S-7, restated by revision 11) -- the LIFETIME
   of what the handshake mints: the matched entry's `ttl_ms` (landed §3.6's ceiling on
   tokens minted under the entry, now reaching the handshake too), converted against the
   token's own created_at (§5.6 rule 1; rule 2: 0 is expire-immediately; rule 3: an
   unrepresentable sum contributes no bound). No `ttl_ms`, or no entry matched (the floor
   alone) -> no expires_at: the floor's forced expiry is NOT built. A dead matched entry
   still gives its `ttl_ms`, never its `expires_at` ([handshake_entry_bound], §4.4 0.8.3.26). *)
let derive_seed_grants (t : t) ~(remote_peer : Model.entity) ~(remote_peer_id : string)
    : Cbor.t list * int64 option * int64 option =
  let entry = matched_policy_entry t ~remote_hash:remote_peer.Model.hash ~remote_peer_id:(Some remote_peer_id) in
  let floor = discovery_floor () in
  let policy_grants, ttl, entry_exp = match entry with None -> ([], None, None) | Some e -> matched_handshake_bound t e in
  ((if policy_grants = [] then floor else floor @ policy_grants), ttl, entry_exp)

let now_ms () = Int64.of_float (Unix.gettimeofday () *. 1000.)

(* core -K DRAFT 2 §3.2 / §5.1 (SHOULD): a record whose root expired past
   [expires_at + S] decides nothing more and is dropped. [S] is this peer's clock-skew
   constant, [Capability.skew_ms] (30 s), and the predicate is §5.5's one validity
   predicate ([Capability.request_expired]: at or past [expires_at + S], saturating). A
   root with NO expires_at keeps its record (the cost of issuing one). A FAILED READ
   NEVER DROPS: a listing or a get that raises leaves every record in place. Returns how
   many records it dropped. *)
let issued_prefix (t : t) = "/" ^ t.local_peer ^ "/system/capability/issued/"

let sweep_issued ?now (t : t) : int =
  let now = match now with Some n -> n | None -> now_ms () in
  let failed = function Store.Storage_error _ | Store.Storage_full _ -> true | _ -> false in
  match Store.listing t.store ~prefix:(issued_prefix t) with
  | exception e when failed e -> 0
  | entries ->
      List.fold_left
        (fun n (seg, hash, _) ->
          match hash with
          | None -> n
          | Some _ -> (
              let path = issued_prefix t ^ seg in
              match Store.get_at t.store ~path with
              | exception e when failed e -> n
              | None -> n
              | Some r -> (
                  match Model.uint_field r "expires_at" with
                  | Some e when Capability.request_expired ~now e -> (
                      match Store.unbind t.store ~path with
                      | () -> n + 1
                      | exception e when failed e -> n)
                  | _ -> n)))
        0 entries

(* Run the sweep from the mint path at most once a minute. *)
let maybe_sweep_issued (t : t) : unit =
  let now = Unix.gettimeofday () in
  if now -. t.last_sweep >= 60. then begin
    t.last_sweep <- now;
    ignore (sweep_issued t)
  end

(* ── -F F3, §6.2 *Withdrawal reaches live connections*, widened by Amendment 1 §10.2 ──

   [issued_roots_for t ~identity ()] names every unrevoked root, expired or not (-F F10), whose grantee is
   [identity] (a system/peer content hash) and which this peer holds, "through its issuance
   record or as a link of a chain a stored entry carrying `minted_under` persisted" ([MUST]
   be able to; exposed here, SHOULD). A complete withdrawal is the policy write, then
   `revoke` of every root this names. Since F1 a mint revokes nothing, so an identity holds
   several: the tokens authenticate and renew delivered and those request minted alike.

   The union, deduplicated by root hash, of
     (a) every record under system/capability/issued/ whose root names [identity];
     (b) for every stored handler grant (under system/capability/grants/, at any depth) and every stored
         policy entry (under system/capability/policy/) carrying `minted_under` (or, on a grant,
         the legacy `parent`): the persisted chain walked from that link through each
         token's `parent` to its root (the link with neither), named when its grantee is
         [identity] and it is unrevoked. This is what reaches a root whose
         record was DROPPED (F6: what was built under it outlives the record).
   -F F9 (Amendment 2 §11.3, "whatever the state of that chain's other links"): the walk
   reads NO reader's verdict. An entry its readers refuse -- an interior link revoked,
   expired or not yet valid -- is still walked to its root, and the filter is on the ROOT
   alone (grantee, unrevoked). A refusal is a reading at one moment against one
   clock; a second, clock-dependent filter on the links between would let two peers name
   two lists for one store. The hops walked are exactly the readers' ([stored_link]:
   `minted_under`, or the legacy `parent` on a handler grant only; then each token's
   `parent`, [Capability.collect_chain]).
   BEFORE (2026-12-07, Amendment 1 build): "An entry the shared stored-authority predicate
   ([minted_under_live]) refuses -- expired, revoked, an unresolvable or malformed link --
   is skipped: dispatch already refuses it." So revoking an interior link L, then dropping
   the root's record, hid the root from a withdrawal (-F F-10). PLANT P-F9 (the skip
   restored) -> m1_roundg "F-10" row red.
   No issuer check (§5.5 *Root trust* admitted every stored root at its mint). No clock is
   read ([?now] is kept for the callers that pass one, and is unused since F10).
   -F F14 (Amendment 5 §14.1, replacing F11's subject): the naming reads "the authority this
   peer stores: an entry a reader at this peer honors by its `minted_under` -- a handler's
   grant (§6.8 item 5), a policy entry, and each grant an extension stores for later use
   (§6.5) ... An entity elsewhere that carries a field of that name is not authority, and the
   naming does not read it". At this peer those homes are exactly two, both in its OWN
   namespace: /{local}/system/capability/grants/ (a handler grant, read at dispatch by
   [own_grant_verdict]) and /{local}/system/capability/policy/ (a policy entry, read at
   resolution by [entry_usable]); it hosts no extension that stores authority (no
   EXTENSION-IDENTITY `peer_config`, and [mint_token]'s ?minted_under has one caller,
   register). Plus (a)'s issuance-record branch, /{local}/system/capability/issued/. NOTHING
   else is listed or read: no app/ path, no other peer's namespace (this peer holds no synced
   copies, so F-14 (a) is driven in its app/ form).
   BEFORE (until 2026-12-07): F11's "every entry this peer stores that carries
   `minted_under`" -- read here as the same two homes, so the read set did not move; only its
   statement did.

   -F F14 (§14.1, F9's last sentence replaced): "An entry of that authority the naming cannot
   judge -- one that does not decode, whose chain does not resolve, or whose bound entity
   this peer does not hold -- does not stop it: the naming names every root it can judge and
   reports that it is incomplete, and a withdrawal is not complete while such an entry is
   stored." The answer is a [naming]: [roots], every root judged, and [unjudged], the PATH of
   every entry (or listing) it could not judge; it is complete iff [unjudged] is empty
   ([naming_complete]). Unjudged: a listing that cannot be read (the prefix); a path that is
   listed and whose entity cannot be read or is NOT HELD (-F F15); an issuance record that
   binds another root or names no grantee; a stored entry that does not decode (at a policy
   path: [policy_entry_decodes], whether or not it carries a link -- see below; at the grants
   home: [token_decodes], 2026-12-08), whose link
   is not bytes, whose link or chain does not resolve (or cycles: [Capability.collect_chain]
   errs), whose chain ends at a link carrying `minted_under`, or whose root names no grantee.
   Each is skipped as ONE entry and the walk goes on; the roots judged elsewhere are named.
   A policy-path entity that does not decode is unjudged even when it carries no
   `minted_under`: "one that does not decode" is unqualified in §14.1, and an entry whose
   members do not have their declared types cannot be read as having none (fail-closed: the
   withdrawal reads incomplete until it is repaired or removed).
   BEFORE (until 2026-12-07, -F F9 §11.3): "FAILS CLOSED" -- every such entry made the whole
   naming an [Error] and named NOTHING, so one undecodable entry anywhere the naming read left
   the identity every root it held (§14.1); an undecodable policy entry with no link was
   skipped as judged.
   PLANTS: P-F14a (an unjudged entry empties the roots, the old fail-closed shape) -> m1_k07i
   "F-14 (b) ... includes T1" red; P-F14b (an unjudged entry is skipped silently, reported
   complete) -> m1_k07i "F-14 (b) ... incomplete" red.
   PLANT (measured 2026-12-07): drop (b) -> 9 m1_roundf rows red (F3W, F-8; its header). *)
type naming = { roots : Model.entity list; unjudged : string list }

let naming_complete (n : naming) : bool = n.unjudged = []

let issued_roots_for ?now (t : t) ~(identity : string) () : naming =
  let failed = function Store.Storage_error _ | Store.Storage_full _ -> true | _ -> false in
  let unjudged = ref [] in
  let unjudge path = if not (List.mem path !unjudged) then unjudged := path :: !unjudged in
  let listing prefix =
    match Store.listing t.store ~prefix with
    | exception e when failed e -> unjudge prefix; []
    | l -> l
  in
  (* every bound path under [prefix], at any depth, with its entity; a bound path whose
     entity cannot be read, or is not held, is unjudged here *)
  let rec walk ?(deep = true) prefix acc =
    List.fold_left
      (fun acc (seg, hash, deeper) ->
        let path = prefix ^ seg in
        let acc =
          match hash with
          | None -> acc
          | Some _ -> (
              match Store.get_at t.store ~path with
              | exception e when failed e -> unjudge path; acc
              | None -> unjudge path; acc
              | Some e -> (path, e) :: acc)
        in
        if deep && deeper then walk (path ^ "/") acc else acc)
      acc (listing prefix)
  in
  (* -F F10 (Amendment 3 §12.1): the filter on the root is ONE thing, a marker on it, which no
     clock changes. An EXPIRED root is named too: its expiry is a reading against one clock,
     and a clock that steps back would make it valid again after a complete withdrawal.
     BEFORE (until 2026-12-07): `unexpired and unrevoked` -- a root at or past expires_at + S
     was not named. PLANT P-F10 (the expiry filter restored) -> m1_k07f "F-11" row red. *)
  ignore now;
  let live_root (r : Model.entity) =
    not (Capability.revocation_marker_exists ~local_peer:t.local_peer ~store:t.store r.Model.hash)
  in
  let exception Unjudged in
  let grantee_of (r : Model.entity) = match Model.bytes_field r "grantee" with Some g -> g | None -> raise Unjudged in
  let named = Hashtbl.create 16 in
  let out = ref [] in
  let name (r : Model.entity) =
    if not (Hashtbl.mem named r.Model.hash) then begin
      Hashtbl.replace named r.Model.hash ();
      out := r :: !out
    end
  in
  (* judge ONE entry; what it cannot judge is recorded against its path and the walk goes on *)
  let judge path f = match f () with () -> () | exception Unjudged -> unjudge path | exception e when failed e -> unjudge path in
  (* (a) through the issuance records *)
  List.iter
    (fun (path, (r : Model.entity)) ->
      judge path (fun () ->
          let seg = String.sub path (String.length (issued_prefix t)) (String.length path - String.length (issued_prefix t)) in
          (* a record that binds another root than its path names *)
          if not (String.equal (Model.hex r.Model.hash) seg) then raise Unjudged;
          if String.equal (grantee_of r) identity && live_root r then name r))
    (* a record is bound at issued/{hex(h)}, one segment; a deeper path is no record *)
    (walk ~deep:false (issued_prefix t) []);
  (* (b) through the chains stored entries carrying `minted_under` persisted *)
  let stored ?(decodes = fun _ -> true) ~legacy_parent prefix =
    List.iter
      (fun (path, (e : Model.entity)) ->
        judge path (fun () ->
            (* -F F12 / F14: an entry that does not decode cannot be judged, and is listed; a
               `minted_under` it still carries as bytes is walked and its root named all the same
               ("names every root it can judge"; fail closed toward the revoke). Aligned at the five
               2026-12-07 (go, swift, lean read it so). BEFORE (K-07i-1 build): listed and not walked. *)
            let undecodable = not (decodes e) in
            (match stored_link ~legacy_parent e with
            | `None -> ()
            (* -F F9: no reader's verdict is read; a link that does not decode is unjudged *)
            | `Malformed -> raise Unjudged
            | `Link lh -> (
                let under = match Store.get_by_hash t.store lh with None -> raise Unjudged | Some u -> u in
                match Capability.collect_chain under ~resolve_fn:(Capability.resolve [] t.store) with
                | Error _ -> raise Unjudged
                | Ok chain ->
                    let root = List.nth chain (List.length chain - 1) in
                    (* a present null is absent (§1.3, K5): such a root is a root. BEFORE (until
                       2026-12-07, K-07i-1 alignment): any present `minted_under`, null included,
                       made the entry unjudged. *)
                    (match Model.field root "minted_under" with
                     | None | Some Cbor.Null -> ()
                     | Some _ -> raise Unjudged);
                    if String.equal (grantee_of root) identity && live_root root then name root));
            if undecodable then raise Unjudged))
      (walk prefix [])
  in
  (* core 0.8.4.10 §6.2: an entity at the grants home that does not decode as a handler grant
     -- not a system/capability/token, or one whose `data` is not a map -- is unjudged
     ([token_decodes]). BEFORE (until 2026-12-08): no decode test here; such an entity was read
     as judged and the naming reported itself complete (F-14 (d) in m1_k07i). *)
  stored ~decodes:token_decodes ~legacy_parent:true ("/" ^ t.local_peer ^ "/system/capability/grants/");
  stored ~decodes:policy_entry_decodes ~legacy_parent:false ("/" ^ t.local_peer ^ "/system/capability/policy/");
  { roots = List.rev !out; unjudged = List.rev !unjudged }

(* Mint a root capability token granted by us to [grantee_hash]. Signs it and
   returns (token, signature). *)
(* [mint_token] mints + signs a capability token granted by us to [grantee_hash].

   [?created_at] lets the caller pin the instant so a computed [?expires_at] is
   guaranteed relative to the SAME created_at that lands in the token (§5.10 also
   wants the evaluation timestamp sampled once, not re-read per term).

   [?expires_at] carries §5.6's MIN_DEFINED ceiling: [None] means no term was
   defined and the token genuinely has no expiry (the ONLY "no bound" spelling),
   while [Some v] is emitted verbatim — including [v = created_at], which §5.6
   rule 2 requires for [ttl_ms = 0] and which means "already expired at every
   observable instant", not "unbounded". *)
let mint_token (t : t) ~grantee_hash ?parent ?minted_under ?created_at ?expires_at ?max_delegation_depth
    ~(grants : Cbor.t list) () : Model.entity * Model.entity =
  let created = match created_at with Some c -> c | None -> now_ms () in
  let data =
    (Cbor.Text "granter", Cbor.Bytes t.identity.identity_hash)
    :: (Cbor.Text "grantee", Cbor.Bytes grantee_hash)
    :: (Cbor.Text "grants", Cbor.Array grants)
    :: (Cbor.Text "created_at", Cbor.Uint created)
    (* core 0.8.3.34 §5.1 *Across a restart* / §3.6: this peer is memory-only, so it takes
       the second branch, and every root it mints after a start must differ from every root
       it minted before. A `nonce` of 16 CSPRNG bytes ([random_bytes], /dev/urandom) on
       EVERY runtime mint -- root or self-delegated child -- chosen here and never taken
       from a request [MUST]. Configured authority MAY omit it; this peer carries it there
       too (the bootstrap grants and the L0 self-owner capability mint through here).
       BEFORE (until 2026-11-27): no nonce; two mints of equal fields in one millisecond
       were ONE token with one record (§3.2), which the K5 restart row had to step around. *)
    :: (Cbor.Text "nonce", Cbor.Bytes (random_bytes 16))
    :: (match expires_at with Some e -> [ (Cbor.Text "expires_at", Cbor.Uint e) ] | None -> [])
    @ (match parent with Some p -> [ (Cbor.Text "parent", Cbor.Bytes p) ] | None -> [])
    @ (match minted_under with Some m -> [ (Cbor.Text "minted_under", Cbor.Bytes m) ] | None -> [])
    (* core 0.8.4.18 rule 4 (-N): what a mint at a caller's request carries of the presented
       chain's depth ([Capability.mint_caveats]); never a ttl caveat, which clamps instead. *)
    @ (match max_delegation_depth with
       | Some d -> [ (Cbor.Text "delegation_caveats", Cbor.Map [ (Cbor.Text "max_delegation_depth", Cbor.Uint d) ]) ]
       | None -> [])
  in
  let token = Model.make ~typ:"system/capability/token" (Cbor.Map data) in
  let sgn = Identity.sign_entity t.identity token in
  (* core -K DRAFT 2 K3 (§5.1 Issuance records [MUST]): a PRESENTABLE ROOT this key signs
     is recorded at system/capability/issued/{hex(h)} -> the token, here, BEFORE any
     caller can deliver it. [mint_token] is the ONE site in this peer that signs a
     capability token (the by-subject sweep: every other [Identity.sign_entity] signs an
     EXECUTE, a response or a session proof), so every root mint passes this bind:
     authenticate / renew ([mint_session_grant]), the initiator's reciprocal `grant`
     (transport.ml [dial]), `request` ([mint_bounded], no parent), `register`'s handler
     grant when the peer registers for itself (no minted_under), the bootstrap handler
     grants and the §6.9a L0 self-owner capability ([create]).
     NOT recorded:
       - a `delegate` child ([?parent]): its chain's root carries the record (§5.1);
       - a grant minted at a caller's request ([?minted_under], `register` under a
         caller): it is never honoured if presented -- [Capability.chain_verdict] refuses
         a chain with `minted_under` on any link -- so it is not a presentable root, and
         §3.2 says a stored minted_under entry does not read its root's record.
     A failed bind raises [Store.Storage_error] / [Store.Storage_full] out of here, so
     the mint fails (500 storage_error / 507 storage_full at dispatch) and NOTHING is
     delivered: every caller hands the token out only after this returns.
     Two mints are DISTINCT by their `nonce` (core 0.8.3.34, below); equal fields would be
     one token with one record (§3.2), as they always were one marker.
     BEFORE (until 2026-11-27): distinct only by [created_at], so two mints of equal grants
     in one millisecond were one token.
     PLANT P-K3 (measured 2026-11-19): drop this bind -> 38 m1_k2 rows red and the run
     short of its floor (every K3 row, and every row whose antecedent is a minted token). *)
  if parent = None && minted_under = None then begin
    maybe_sweep_issued t;
    Store.bind t.store ~path:(Capability.issuance_record_path ~local_peer:t.local_peer token.Model.hash) token
  end;
  (token, sgn)

(* ── §6.13(b) handler-facing outbound dispatch ─────────────────────────────────

   Build, sign (as the local peer), and send an outbound EXECUTE through the §6.11
   reentry seam on the serving connection ([conn.outbound], set by the transport),
   returning the correlated EXECUTE_RESPONSE envelope. Present on every peer even
   though no core handler originates — a handler registered at runtime (§6.13(a))
   may. The handler dispatches under its own authority (§6.8): it supplies the
   capability the target accepts plus the §5.8 chain bundle. *)
(* [granter_peers] and [capability_signatures] are PLURAL (GUIDE-CONFORMANCE §7a.1,
   0.8.2.19) so a K-of-N root can present every granter identity and every link
   signature; the ordinary single-granter case is a list of one. Every member goes
   into [included] because §5.5's chain walk resolves granters and signers BY HASH out
   of that map -- a granter left out is a link the verifier cannot reach, which fails
   closed and reads as the peer refusing the credential form rather than as a carrier
   we truncated.

   The AMBIENT arm carries no credential ([capability = None] selects it), so the
   EXECUTE carries no [capability] field and the bundle carries no cap, granter or
   cap-signature. It still authenticates as this peer -- §5.2a's auth class is a
   separate question from whether any capability covers the request. *)
(* [?deadline_ms] applies GUIDE-CONFORMANCE §7a.1b's per-request deadline through
   [conn.outbound_within] (R-h); absent, the plain seam is used exactly as before.
   Answers [`Reply env], [`No_seam] (no reentrant connection: 503 service_unavailable),
   [`Closed] (it closed before the response: 503 connection_broken, §6.12) or
   [`Timeout] (the deadline expired; the caller surfaces 503 recv_timeout). *)
(* BEFORE (2026-12-09 -> 12-10): core 0.8.4.12's -I, an open-connection-only mark on the
   execution context this send was made under, with its own 503 code when the target was
   not the session's peer. Core -O (folded at 0.8.4.15) removed the mode, the code and
   dispatch-outbound's field from the core; this peer removed all three. KEPT, as
   general plumbing every path uses: the audience derivation below (the peer the uri names;
   a peer-relative uri names the session's other end) and the transport's table of live
   sessions in either direction ([Transport.sessions_with], from §4.1, not from -I). *)

(* ── the third-peer dial (keystone decision 2026-12-10; GUIDE-CONFORMANCE §7a.1 extended) ──

   §7a.1 sends dispatch-outbound's EXECUTE back to the caller over the session it arrived
   on. Core §4.7's row "a dial that names a peer refuses a listener answering as another"
   needs the target to reach a peer P that is NOT the caller, by dialing P. The contract:
   P's transport profiles are read from THIS peer's tree under
   system/peer/transport/{h}/ (core §4.0a; {h} the lowercase hex of P's system/peer
   identity entity's content hash), each a `system/peer/transport/tcp` profile
   (EXTENSION-NETWORK §6.5.1 / §6.5.1a / §6.5.2a), tried in (priority asc, profile-id lex)
   order until one connects; the dial names P (§4.7: the responder's first frame is its
   hello and its proof's peer_id is P, or the session ends with no frame); the one EXECUTE
   is sent as the reentry path sends it; the dialed session stays open after the response
   (one held per named peer, a newer dial closing the older) and is never reused. The dialer is the transport's own ([Transport.dial]), installed into
   [third_peer_dial] by transport.ml, which depends on this module. *)
type dialed = {
  d_send : float option -> Model.envelope -> [ `Reply of Model.envelope | `Closed | `Timeout ];
  d_secure : bool;          (* whether the dialed session's binding is secure (§4.2a) *)
  d_close : unit -> unit;   (* close the dialed session (when a newer dial replaces it) *)
}

(* Third-peer sessions held open after their response, keyed by (this peer, the peer named). *)
let dialed_held : (string * string, dialed) Hashtbl.t = Hashtbl.create 4

(* How long this peer's own unprotected request stays valid (K-09c-3, below): 60 s, or the
   invocation's deadline_ms when that is longer, so the deadline never outlives the request. *)
let outbound_expiry_ms = 60_000L

let third_peer_dial :
    (t -> expect:string -> binding:Session.binding -> host:string -> port:int -> (dialed, string) result) ref =
  ref (fun _ ~expect:_ ~binding:_ ~host:_ ~port:_ -> Error "this process has no dialer")

(* P's system/peer identity entity, recovered from its peer_id: only an identity-form id
   carries its key (§1.5, §3.5); for this peer that is Ed25519 (key_type 0x01, hash_type
   0x00, the digest IS the public key). Any other id recovers nothing here, so it has no
   profile path and is answered as having no profile. *)
let peer_entity_of_peer_id (pid : string) : Model.entity option =
  match Peer_id.parse pid with
  | exception _ -> None
  | { Peer_id.key_type = 0x01; hash_type = 0x00; digest } when String.length digest = 32 ->
      Some (Identity.peer_entity_of_pubkey digest)
  | _ -> None

(* "tcp://host:port" -> (host, port); anything else is not a tcp endpoint. *)
let parse_tcp_url (url : string) : (string * int) option =
  let pre = "tcp://" in
  let n = String.length pre in
  if String.length url <= n || String.sub url 0 n <> pre then None
  else
    let rest = String.sub url n (String.length url - n) in
    match String.rindex_opt rest ':' with
    | None -> None
    | Some i -> (
        let host = String.sub rest 0 i and port = String.sub rest (i + 1) (String.length rest - i - 1) in
        let host =
          if String.length host >= 2 && host.[0] = '[' && host.[String.length host - 1] = ']' then
            String.sub host 1 (String.length host - 2)
          else host
        in
        match int_of_string_opt port with
        | Some p when p > 0 && p < 65536 && host <> "" && String.for_all (fun c -> c >= '0' && c <= '9') port ->
            Some (host, p)
        | _ -> None)

(* One profile read as EXTENSION-NETWORK §6.5.1 states it, fail closed: the entity type is
   `system/peer/transport/tcp` (the one family this peer dials); every required field is
   present with its type (peer_id, transport_type, endpoint, supported_ops, freshness,
   nonce_required, cap_flow); `transport_type` equals the type suffix (§6.5.1a D5: "Decoders
   MUST reject a mismatch"); `endpoint` is {url: "tcp://host:port"} (D4); the optional
   `channel` names a binding this peer speaks, absent = ecs (§6.5.1: "A dialer speaks only
   the binding a profile names, and never falls back"); the optional `priority` is a uint,
   unset = 100, and 0 for the reserved id `primary` (§6.5.1a D1). The inner `peer_id` is
   self-description, never evidence (§6.5.1a D7): it is typed and not compared -- the dial
   names P and the session proof decides. Answers (priority, profile-id, host, port, binding). *)
let read_tcp_profile ~(profile_id : string) (e : Model.entity) : (int64 * string * string * int * Session.binding) option =
  let suffix = "system/peer/transport/" in
  let n = String.length suffix in
  let typ_suffix =
    if String.length e.Model.typ > n && String.sub e.Model.typ 0 n = suffix then
      Some (String.sub e.Model.typ n (String.length e.Model.typ - n))
    else None
  in
  let text k = match Model.field e k with Some (Cbor.Text s) -> Some s | _ -> None in
  let texts k = match Model.field e k with
    | Some (Cbor.Array l) -> List.for_all (function Cbor.Text _ -> true | _ -> false) l
    | _ -> false
  in
  let url =
    match Model.field e "endpoint" with
    | Some (Cbor.Map _ as ep) -> (match Model.map_get ep "url" with Some (Cbor.Text u) -> Some u | _ -> None)
    | _ -> None
  in
  let binding =
    match Model.field e "channel" with
    | None -> Some Session.Ecs
    | Some (Cbor.Text c) -> Session.binding_of_name c
    | Some _ -> None
  in
  let priority =
    match Model.field e "priority" with
    | None -> Some (if String.equal profile_id "primary" then 0L else 100L)
    | Some (Cbor.Uint p) -> Some p
    | Some _ -> None
  in
  match typ_suffix, text "transport_type" with
  | Some "tcp", Some "tcp"
    when text "peer_id" <> None && texts "supported_ops" && text "freshness" <> None
         && (match Model.field e "nonce_required" with Some (Cbor.Bool _) -> true | _ -> false)
         && text "cap_flow" <> None -> (
      match Option.bind url parse_tcp_url, binding, priority with
      | Some (host, port), Some b, Some p -> Some (p, profile_id, host, port, b)
      | _ -> None)
  | _ -> None

(* P's usable profiles in the order §6.5.1a D1 tries them. *)
let tcp_profiles_of (t : t) (pid : string) : (int64 * string * string * int * Session.binding) list =
  match peer_entity_of_peer_id pid with
  | None -> []
  | Some pe ->
      let prefix = "/" ^ t.local_peer ^ "/system/peer/transport/" ^ Model.hex pe.Model.hash ^ "/" in
      Store.listing t.store ~prefix
      |> List.filter_map (fun (seg, h, _) ->
             match h with
             | None -> None
             | Some _ -> Option.bind (Store.get_at t.store ~path:(prefix ^ seg)) (read_tcp_profile ~profile_id:seg))
      |> List.sort (fun (p1, id1, _, _, _) (p2, id2, _, _, _) ->
             match Int64.unsigned_compare p1 p2 with 0 -> String.compare id1 id2 | c -> c)

(* §6.13(b) handler-facing outbound dispatch. Answers [`Reply env]; [`No_seam] (the
   reentry seam is absent: 503 service_unavailable); [`Closed] (503 connection_broken,
   §6.12); [`Timeout] (503 recv_timeout); [`No_route why] (a third peer with no usable
   profile, or every establishment failed: 503 service_unavailable, naming which). *)
let outbound_dispatch (t : t) (conn : conn) ~(uri : string) ~(operation : string)
    ~(params : Model.entity) ?(resource : Cbor.t option) ?(deadline_ms : int64 option)
    ~(capability : Model.entity option)
    ~(granter_peers : Model.entity list) ~(capability_signatures : Model.entity list) ()
    : [ `Reply of Model.envelope | `No_seam | `Closed | `Timeout | `No_route of string ] =
  (* The audience is the peer the uri names; a peer-relative uri names the
     session's other end, where the request is sent. *)
  (* [uri] has passed dispatch_path at the one caller (dispatch-outbound refuses a
     NO_PEER target with 400 invalid_path before it gets here), so [named] is a
     peer-id. *)
  let named = Capability.extract_peer ~local_peer:t.local_peer uri in
  let audience =
    if String.equal named t.local_peer then Option.value ~default:named conn.remote_peer_id else named
  in
  (* The one EXECUTE, built as every send builds it, for a session whose binding is or is
     not secure. K-09c-3 (core §4.2a): "any authored request on a session whose binding is
     not secure" is unprotected and "MUST carry `expires_at`" -- this peer's own request
     included. The value is ours: now + 60 s (haskell's), or + deadline_ms when longer.
     BEFORE (until 2026-12-10): never set, so on a `plain` session the reentry EXECUTE was
     refused 400 invalid_request by a conformant target. PLANT P-EXP: test/m1_r15.ml. *)
  let build ~request_id ~secure : Model.envelope =
    if Wire.names_connect_path uri then
      (* Amendment DRAFT 2 D-6, the sender's half (§4.2a MUST): a connect EXECUTE is SENT
         with no `author` and no `capability` -- and so no signature, no audience and
         nothing carried: {root}. Until DRAFT 2 this general path authored every
         EXECUTE it built, a connect operation included.
         PLANT P-D6S: author it as below -> m1_amend2 "D6 sender" rows red. *)
      { Model.root = Wire.make_connect_execute ~request_id ~operation ~params (); included = [] }
    else
      let life = match deadline_ms with Some d when Int64.compare d outbound_expiry_ms > 0 -> d | _ -> outbound_expiry_ms in
      let expires_at = if secure then None else Some (Int64.add (now_ms ()) life) in
      let exec =
        Wire.make_execute ~request_id ~uri ~operation ~params ?resource ?expires_at
          ~author:t.identity.identity_hash ~audience
          ?capability:(Option.map (fun (c : Model.entity) -> c.Model.hash) capability) ()
      in
      let exec_sig = Identity.sign_entity t.identity exec in
      let cred_carried =
        match capability with
        | None -> []
        | Some cap ->
            (cap.Model.hash, cap)
            :: List.map (fun (e : Model.entity) -> (e.Model.hash, e))
                 (granter_peers @ capability_signatures)
      in
      let included =
        cred_carried
        @ [ (t.identity.identity_hash, t.identity.peer_entity);   (* grantee + author (us) *)
            (exec_sig.hash, exec_sig) ]
      in
      { Model.root = exec; included }
  in
  let third_peer =
    (not (String.equal named t.local_peer))
    && not (match conn.remote_peer_id with Some r -> String.equal r named | None -> false)
  in
  if third_peer then
    (* The target names a peer that is not the caller: dial it (above). A profile that
       does not connect -- refused, past the bound, the wrong peer answering, any §4.7
       check -- ends that session with no frame and the next is tried. *)
    match tcp_profiles_of t named with
    | [] -> `No_route ("no transport profile for " ^ named)
    | profiles ->
        let rec try_each last = function
          | [] -> `No_route ("no establishment with " ^ named ^ " succeeded: " ^ last)
          | (_, _, host, port, binding) :: rest -> (
              match !third_peer_dial t ~expect:named ~binding ~host ~port with
              | Error why -> try_each why rest
              | Ok d ->
                  let deadline = Option.map (fun ms -> Int64.to_float ms /. 1000.) deadline_ms in
                  let req = build ~request_id:(random_request_id ()) ~secure:d.d_secure in
                  let r = try d.d_send deadline req with _ -> `Closed in
                  (* The dialed session stays open after the response (lead, 2026-12-10), served
                     by this peer like any it dialed, so the peer it reached can use it (a renew
                     down it, RENEW-DIALER-1). One per named peer: a newer dial replaces the
                     older, which is closed, so what is held is bounded by the peers named. *)
                  let key = (t.local_peer, named) in
                  (match Hashtbl.find_opt dialed_held key with
                   | Some old -> (try old.d_close () with _ -> ())
                   | None -> ());
                  Hashtbl.replace dialed_held key d;
                  (r :> [ `Reply of Model.envelope | `No_seam | `Closed | `Timeout | `No_route of string ]))
        in
        try_each "" profiles
  else
  let send : (Model.envelope -> [ `Reply of Model.envelope | `Closed | `Timeout ]) option =
    match deadline_ms, conn.outbound, conn.outbound_within with
    | None, Some send, _ ->
        Some (fun req -> match send req with Some e -> `Reply e | None -> `Closed)
    | Some ms, _, Some within ->
        let d = Int64.to_float ms /. 1000. in
        Some (fun req -> match within req d with `Reply e -> `Reply e | `Closed -> `Closed | `Timeout -> `Timeout)
    | _ -> None
  in
  match send with
  | None -> `No_seam   (* no reentrant connection → seam unavailable *)
  | Some send ->
      (send (build ~request_id:(next_out_request_id conn) ~secure:conn.secure)
        :> [ `Reply of Model.envelope | `No_seam | `Closed | `Timeout | `No_route of string ])

(* S-9 (peer-key revocation) is WITHDRAWN by revision 12 (§0.4): a stolen key is that
   identity, and what it holds is withdrawn by `configure` / `tree:put` on its policy entry
   and `revoke` on its tokens. No revocation type, deny entry, key-revoked check, retention
   rule or session termination remains (2026-10-11). A `tree:put` under system/peer/ is an
   ordinary authorized write with no type-specific meaning. *)

(* ── connect handler and the session's two frames (§4.1, §4.4, §4.6, §4.7) ── *)

let entity_field (e : Model.entity) (key : string) : Model.entity option =
  Option.map Model.of_cbor (Model.field e key)

(* A field of [params] read as §4.7 step 4 reads a negotiated list: absent, an array
   of text (its declared type), or present but not of its declared type. *)
let text_array (params : Model.entity) (key : string) =
  match Model.field params key with
  | None -> `Absent
  | Some (Cbor.Array l) when List.for_all (function Cbor.Text _ -> true | _ -> false) l ->
      `List (List.filter_map (function Cbor.Text s -> Some s | _ -> None) l)
  | Some _ -> `Mistyped

(* §7.4's decode_peer_id: Base58, two well-formed varints, a non-empty digest. It does
   not check the form; a peer_id that decodes in a form §1.5 does not admit is §4.7
   step 7, never step 4. *)
let decode_peer_id (s : string) : Peer_id.components option =
  match Peer_id.parse s with
  | exception _ -> None
  | c -> Some c

let params_of (exec : Model.entity) : Model.entity option =
  try entity_field exec "params" with _ -> None

let protocol_version = "entity-core/1.0"
let floor_format = "ecfv1-sha256"

(* §4.6 (0.8.3.27): a session proof, signed by its peer's identity key over its content
   hash. It names the binding its value came from (`channel`, §4.0a) and carries
   `declarations`, the content hash of the declaration entity it is sent with -- the
   responder's hello, the initiator's authenticate params -- both under the floor format
   (§4.5a item 1b). Both are optional ARGUMENTS only so a test can build a bad proof:
   this peer always emits both, and REFUSES a proof that lacks either or names the wrong
   one, on every binding. (Until the fold, 0.8.3.26 + DRAFT 7 behind one switch, an
   ABSENT field was accepted: A-79, emit first, enforce later.) *)
let session_proof ?channel ?declarations ~(role : string) ~(peer_id : string) ~(binding : string) () : Model.entity =
  Model.make ~typ:"system/protocol/connect/session-proof"
    (Cbor.Map
       ([ (Cbor.Text "role", Cbor.Text role); (Cbor.Text "peer_id", Cbor.Text peer_id);
          (Cbor.Text "binding", Cbor.Bytes binding) ]
       @ (match channel with Some c -> [ (Cbor.Text "channel", Cbor.Text c) ] | None -> [])
       @ match declarations with Some d -> [ (Cbor.Text "declarations", Cbor.Bytes d) ] | None -> []))

(* K-1/K-2 at the verifier (§4.6 step 1, §4.7): `channel` names THIS session's binding
   and `declarations` the declaration entity the proof arrived with. Both are required.
   PLANT P-K1: accept an absent field again -> "K-1/K-2 absence is refused" rows red. *)
let proof_names_its_session (proof : Model.entity) ~(channel : string) ~(declared : Model.entity) : bool =
  (match Model.field proof "channel" with
   | Some (Cbor.Text c) -> String.equal c channel
   | _ -> false)
  &&
  match Model.field proof "declarations" with
  | Some (Cbor.Bytes d) -> String.equal d declared.Model.hash
  | _ -> false

let proof_bundle (identity : Identity.t) ~channel ~role ~binding ~(declared : Model.entity) : (string * Model.entity) list =
  let proof =
    session_proof ~channel ~declarations:declared.Model.hash ~role ~peer_id:identity.Identity.peer_id ~binding ()
  in
  let sgn = Identity.sign_entity identity proof in
  [ (identity.Identity.identity_hash, identity.Identity.peer_entity); (proof.Model.hash, proof); (sgn.Model.hash, sgn) ]

let of_type typ (included : (string * Model.entity) list) =
  List.filter_map (fun (_, (e : Model.entity)) -> if String.equal e.Model.typ typ then Some e else None) included

(* "The included proof": exactly one session-proof in [included]. Two are refused --
   the text names one, and choosing between them is a choice the sender did not
   sign. *)
let the_proof included =
  match of_type "system/protocol/connect/session-proof" included with [ p ] -> Some p | _ -> None

(* The session proof's signature, both directions (§4.6 step 2, §4.7): signature_verifies
   (§5.2; post-0.8.3.29 DRAFT 2 F160 items 1-2) over [target] by [signer] (a system/peer:
   its content hash is the `signer`, its key verifies) -- any verifying candidate in
   [included] satisfies it. *)
let proof_signed ~(target : string) ~(signer : Model.entity) included : bool =
  Capability.signature_verifies ~target ~signer_id:signer.Model.hash ~signer included

(* What either handshake end grants the other (§4.4, 0.8.3.26): "floor ∪ the granter's
   policy entry for that identity", with the matched entry's lifetime. One mint for
   authenticate, renew and the initiator's `grant`. Returns the
   system/capability/grant result and what is carried beside it. *)
(* -F F1 (§4.2, [MUST]): a mint revokes nothing. A token minted for an identity, at
   authenticate or renew, at either end (the dialer's reciprocal `grant` in transport.ml
   [dial] comes through here too), leaves every earlier token of that identity as it was:
   no marker is written and no record is dropped because this mint happened. An earlier
   token ends when it expires, is revoked, or its record is dropped for the peer's own
   bound; a withdrawal names every one ([issued_roots_for], -F F3). Every exchange mints
   fresh (the token's `nonce`, [mint_token]); nothing here reuses an earlier token.
   BEFORE (until 2026-12-07): -P (0.8.3.38) and B1 (0.8.3.41) -- a fresh mint wrote a marker
   on the last live handshake token recorded for the identity (a per-identity [hs_live] slot
   under [hs_lock]), and a marker that did not land unbound the fresh record and failed the
   mint; so a renew on one session revoked the token in use on every other, and what was
   registered or configured under it ended with it (-F §1 C1-C3). Withdrawn by core -F.
   PLANT (measured 2026-12-07): put the marker back -> m1_fold39's "F1" rows and m1_roundf's
   F3 / F-7 rows red (m1_roundf's header). *)
(* core 0.8.4.18 §4.4 (-N, Am. 5): "A handshake mint is bounded by the caveats of the chain its
   live policy entry was minted under [MUST]", renew included: the token carries the depth
   [Capability.mint_caveats] gives that chain with the token in the child's place, and its
   lifetime is clamped within the chain's least max_delegation_ttl. Where the chain denies
   (reachable only for an entry whose grants are empty, which configure does not refuse), the
   handshake does not refuse: depth 0. An entry with no `minted_under` (the peer's own
   configuration) imposes none; a dead entry bounds nothing it no longer grants. The chain is
   the one configure persisted ([retain_authority]), read from durable state.
   PLANTS P-N-HS (no carry) / P-N-HS0 (a denial carries no depth) -> the oracle's
   caveat_mint_handshake_* rows red (measured 2026-12-21; test/m1_n.ml's header). *)
(* The chain rule 4 reads for STORED authority (core 0.8.4.18 §6.2 *Mints at a caller's request*
   rule 4, "a hop is a holder"): [head], then each hop -- `minted_under` where the link carries
   it, else §5.5's `parent` -- resolved from durable state (rule 3 persisted it), to the link
   with neither. For a policy entry, [head] is the token its `minted_under` names; for a
   handler's own-behalf mint, the handler's grant. [None] where a hop does not decode or
   resolve, or past the depth bound.
   OURS, decided 2026-12-21 (routed to arch): the walk follows `minted_under` at EVERY hop. The
   text: "the chain this rule reads is the grant followed by the chain its minted_under names",
   and "every mint a handler makes on its own behalf, is bounded by the caveats of the caller
   whose request created that authority"; a grant "carries no delegation_caveats of its own: a
   later mint by the handler reads them through its minted_under". Read as §5.5's chain of the
   named token alone, a handler two own-behalf hops down reads [G2; G1] and the caller's caveats
   drop out; read transitively, [G2; G1; C; ...].
   BEFORE (2026-12-21, first build): [Capability.collect_chain] over the named token (parent
   links only). PLANT P-N-HOP (follow `parent` only) -> test/m1_n.ml "N H" deny row red. *)
let stored_mint_chain (t : t) (head : Model.entity) : Model.entity list option =
  let rec go n acc (cur : Model.entity) =
    if n > 64 then None
    else
      let acc = cur :: acc in
      match stored_link ~legacy_parent:true cur with
      | `None -> Some (List.rev acc)
      | `Malformed -> None
      | `Link h -> (match Capability.resolve [] t.store h with Some nx -> go (n + 1) acc nx | None -> None)
  in
  go 0 [] head

let handshake_carry (t : t) ~(remote_peer : Model.entity) ~(remote_peer_id : string) ~(created : int64)
    : Capability.mint_carry option =
  match matched_policy_entry t ~remote_hash:remote_peer.Model.hash ~remote_peer_id:(Some remote_peer_id) with
  | Some (Entry e) when entry_usable t e -> (
      match stored_link e with
      | `Link h -> (
          match Option.bind (Capability.resolve [] t.store h) (stored_mint_chain t) with
          | Some chain -> Some (Capability.mint_caveats ~f:created ~created_at:created chain)
          | None -> None)
      | `None | `Malformed -> None)
  | _ -> None

let mint_session_grant (t : t) ~(remote_peer : Model.entity) ~(remote_peer_id : string)
    : Model.entity * (string * Model.entity) list =
  let grants, ttl, entry_exp = derive_seed_grants t ~remote_peer ~remote_peer_id in
  let created = now_ms () in
  let carry = handshake_carry t ~remote_peer ~remote_peer_id ~created in
  let caveat_expiry = Option.bind (Option.bind carry (fun c -> c.Capability.ttl)) (Capability.add_ttl created) in
  let expires_at = Capability.min_defined [ Option.bind ttl (Capability.add_ttl created); entry_exp; caveat_expiry ] in
  let max_delegation_depth = Option.bind carry (fun c -> c.Capability.depth) in
  let token, sgn = mint_token t ~grantee_hash:remote_peer.Model.hash ~created_at:created ?expires_at ?max_delegation_depth ~grants () in
  ( Model.make ~typ:"system/capability/grant" (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes token.Model.hash) ]),
    [ (token.Model.hash, token); (t.identity.identity_hash, t.identity.peer_entity); (sgn.Model.hash, sgn) ] )

(* ── the responder's first frame (§4.1, §4.4) ─────────────────────────────

   Not an EXECUTE and not a response: its root is the responder's `hello`, and its
   `included` carries its system/peer, its session-proof (role "responder", binding h)
   and the signature over the proof. Authored under the floor format (§4.5a 1b). *)
(* [timestamp] is given only by a known-answer test (the tls13 vector's fixed hello). *)
let hello_entity ?timestamp (t : t) : Model.entity =
  Model.make ~typ:"system/protocol/connect/hello"
    (Cbor.Map
       [ (Cbor.Text "peer_id", Cbor.Text t.local_peer);
         (Cbor.Text "protocols", Cbor.Array [ Cbor.Text protocol_version ]);
         (Cbor.Text "timestamp", Cbor.Uint (match timestamp with Some ts -> ts | None -> now_ms ()));
         (Cbor.Text "hash_formats", Cbor.Array [ Cbor.Text floor_format ]);
         (Cbor.Text "key_types", Cbor.Array [ Cbor.Text "ed25519" ]);
         (Cbor.Text "skew_ms", Cbor.Uint Capability.skew_ms) ])

let first_frame ?timestamp (t : t) (conn : conn) : Model.envelope =
  let hello = hello_entity ?timestamp t in
  { Model.root = hello;
    included = proof_bundle t.identity ~channel:conn.channel ~role:"responder" ~binding:conn.binding ~declared:hello }

(* ── the initiator authenticates the responder (§4.7, 0.8.3.26) ───────────

   The eight checks, in order, on the responder's first frame. Any failure ends the
   session with no frame. [expect] is the peer the initiator dialed: there is no
   discovery dial here, so a dial always names a peer. Answers the responder's
   system/peer. *)
let verify_first_frame ?(channel = "ecs") ~(expect : string) ~(binding : string) (env : Model.envelope) : (Model.entity, string) result =
  let hello = env.Model.root in
  let ( let* ) = Result.bind in
  let req b why = if b then Ok () else Error why in
  let* () = req (String.equal hello.Model.typ "system/protocol/connect/hello") "the root is not a hello" in
  let* proof = Option.to_result ~none:"no single session-proof" (the_proof env.Model.included) in
  let* () = req (Model.text_field proof "peer_id" = Some expect) "the proof does not name the dialed peer" in
  let* () =
    req (Model.text_field proof "role" = Some "responder" && Model.bytes_field proof "binding" = Some binding)
      "the proof's role or binding"
  in
  let* () = req (proof_names_its_session proof ~channel ~declared:hello) "the proof's channel or declarations (K-1/K-2)" in
  (* Post-0.8.3.29 DRAFT 2 F160 item 3: the identity clause and the signature clause are
     ONE condition on ONE candidate -- some system/peer in `included` has peer_id_of equal
     to the dialed peer and a key_type this peer can verify, and a signature over the proof
     whose `signer` is THAT entity's content hash verifies against THAT entity's key. Any
     candidate satisfying all three passes the frame. Until DRAFT 2 the frame had to carry
     exactly one system/peer and that one was judged: a decoy (same key, an extra data
     member, so the same peer_id under another hash) ended the handshake. Two system/peer
     entities are NOT refused -- §4.4's "exactly one" is the session-proof's.
     F160 item 6: the candidate that satisfied the check is the identity answered (and so
     recorded by the transport); nothing downstream re-selects from `included`.
     DRAFT 3 (F170): the candidate is THE IDENTITY ENTITY -- a system/peer "whose content
     hash is the floor hash of its own {public_key, key_type} (§4.5a item 1a)". Until
     DRAFT 3 this peer kept the FIRST satisfying system/peer in `included` order, so a
     decoy (same key, an extra data member, its own verifying signature over the proof)
     listed first was kept, and every later response -- signed under the honest hash --
     was then discarded. Now at most one candidate per key satisfies, so there is no
     tie-break to choose; `find_opt` meets at most one match for the dialed key.
     PLANT P-F160-3: the single-system/peer selection back -> m1_post29 "F160-3" rows red.
     PLANT P-F170: drop the is_identity_entity guard -> m1_post29 "F170" rows red. *)
  let satisfies (peer : Model.entity) =
    Identity.is_identity_entity peer
    && Identity.peer_id_of peer = Some expect
    && Model.text_field peer "key_type" = Some "ed25519"
    && proof_signed ~target:proof.Model.hash ~signer:peer env.Model.included
  in
  let* peer =
    Option.to_result
      ~none:"no system/peer naming the dialed peer, with a verifiable key_type, whose signature over the proof verifies"
      (List.find_opt satisfies (of_type "system/peer" env.Model.included))
  in
  let* () =
    req
      (match Model.text_field hello "peer_id" with
       | Some h -> String.equal h expect && Capability.is_canonical_peer_id h
       | None -> false)
      "the hello's peer_id is not the proof's, or not canonical"
  in
  let* () =
    req
      ((match text_array hello "protocols" with `List _ -> true | _ -> false)
       && Model.uint_field hello "timestamp" <> None)
      "the hello lacks a required member"
  in
  Ok peer

(* The initiator's `authenticate` EXECUTE (§4.6): no author, no capability; params the
   authenticate entity; `included` its system/peer, its session-proof (role
   "initiator", binding h) and the signature, plus [grant]'s carried entities. *)
(* F108: [request_id] defaults to the one random allocator, never a constant. *)
let authenticate_envelope ?(channel = "ecs") ~(identity : Identity.t) ~(binding : string) ?(request_id = random_request_id ())
    ?(grant : (Model.entity * (string * Model.entity) list) option) () : Model.envelope =
  let auth =
    Model.make ~typ:"system/protocol/connect/authenticate"
      (Cbor.Map
         ([ (Cbor.Text "peer_id", Cbor.Text identity.Identity.peer_id);
            (Cbor.Text "public_key", Cbor.Bytes identity.Identity.public_key);
            (Cbor.Text "key_type", Cbor.Text "ed25519");
            (Cbor.Text "protocols", Cbor.Array [ Cbor.Text protocol_version ]);
            (Cbor.Text "timestamp", Cbor.Uint (now_ms ()));
            (Cbor.Text "hash_formats", Cbor.Array [ Cbor.Text floor_format ]);
            (Cbor.Text "key_types", Cbor.Array [ Cbor.Text "ed25519" ]) ]
         (* a bare record, never an envelope (NTS §2.8) *)
         @ match grant with Some (g, _) -> [ (Cbor.Text "grant", g.Model.data) ] | None -> []))
  in
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "request_id", Cbor.Text request_id);
           (Cbor.Text "uri", Cbor.Text "system/protocol/connect");
           (Cbor.Text "operation", Cbor.Text "authenticate");
           (Cbor.Text "params", Model.to_cbor auth) ])
  in
  let carried = match grant with Some (_, inc) -> inc | None -> [] in
  let included =
    List.fold_left
      (fun acc (k, e) -> if List.mem_assoc k acc then acc else acc @ [ (k, e) ])
      [] (proof_bundle identity ~channel ~role:"initiator" ~binding ~declared:auth @ carried)
  in
  { Model.root = exec; included }

(* §4.7 step 4 for `authenticate`: every member §3.8 declares without optional present
   and of its type; an optional member present and of its type. *)
let authenticate_structure (auth : Model.entity) =
  (* `grant: {type_ref: "system/capability/grant"}` names a type, not `core/entity`: on the
     wire it is a BARE VALUE RECORD `{token}` (NTS §2.8 -- implementations MUST NOT wrap a
     named-type value as an entity envelope). An envelope has no `token` member, so it is
     not of its declared type. *)
  let grant_ok =
    match Model.field auth "grant" with
    | None -> true
    | Some (Cbor.Map _ as g) -> (
        match Model.bytes_field (Model.make ~typ:"system/capability/grant" g) "token" with
        (* -41-A Z-h / CSF-14: nothing at authenticate resolves `token`, so a system/hash
           that DECODES is of its declared type -- ZERO_HASH (Z1) and a hash naming
           nothing establish, and the grant confers nothing. Only one that does not
           decode (`h''`, Z-i) or has a wrong width under a format this peer runs is not
           of its type, 400 invalid_request (§4.7 step 4). BEFORE (until 2026-12-01):
           [Capability.well_formed_hash], which refused the zero hash with 400. *)
        | Some t -> (
            match Capability.classify_hash t with
            | Capability.H_malformed | Capability.H_wrong_width -> false
            | Capability.H_zero | Capability.H_unrun | Capability.H_ok -> true)
        | None -> false)
    | Some _ -> false
  in
  if not (String.equal auth.Model.typ "system/protocol/connect/authenticate") then Error "params are not an authenticate"
  else
    match text_array auth "protocols", Model.text_field auth "peer_id", Model.bytes_field auth "public_key",
          Model.text_field auth "key_type" with
    | (`Absent | `Mistyped | `List []), _, _, _ -> Error "protocols absent, empty or not a text array"
    | _, None, _, _ -> Error "peer_id absent or not text"
    | _, _, None, _ -> Error "public_key absent or not bytes"
    | _, _, _, None -> Error "key_type absent or not text"
    | `List protos, Some pid, Some pk, Some kt ->
        if Model.uint_field auth "timestamp" = None then Error "timestamp absent or not an unsigned integer"
        else if text_array auth "hash_formats" = `Mistyped then Error "hash_formats not a text array"
        else if text_array auth "key_types" = `Mistyped then Error "key_types not a text array"
        else if not grant_ok then Error "grant not a system/capability/grant"
        else (
          match decode_peer_id pid with
          | None -> Error "peer_id does not decode"
          | Some parsed -> Ok (protos, pid, parsed, pk, kt))

(* §4.6 `authenticate`, in §4.7's refusal order: (4) structure -> (5) protocols -> (6)
   hash_formats -> (7) key types -> §4.6 (1) session binding -> (2) proof of possession
   -> (3) identity binding. Success returns the grant (§4.4) and establishes. *)
let authenticate (t : t) (conn : conn) (exec : Model.entity) ~(included : (string * Model.entity) list) : outcome =
  match Option.to_result ~none:"params absent" (params_of exec) |> Result.map (fun a -> (a, authenticate_structure a)) with
  | Error why | Ok (_, Error why) -> err 400 "invalid_request" ~message:("authenticate: " ^ why)
  | Ok (auth, Ok (protos, claimed_peer, parsed, public_key, kt)) ->
      if not (List.mem protocol_version protos) then err 400 "incompatible_protocol"
      else if (match text_array auth "hash_formats" with `List l -> not (List.mem floor_format l) | _ -> false) then
        err 400 "incompatible_hash_format"
      (* (7) the key type the peer_id encodes, in a form §1.5 admits; the declared
         key_type and its key length; and the accept-set must hold ours. *)
      else if parsed.Peer_id.key_type <> 0x01 || not (Capability.is_canonical_peer_id claimed_peer)
              || kt <> "ed25519" || String.length public_key <> 32
              || (match text_array auth "key_types" with `List l -> not (List.mem "ed25519" l) | _ -> false)
      then err 400 "unsupported_key_type"
      else begin
        let remote_peer = Identity.peer_entity_of_pubkey public_key in
        (* §4.6 step 1: role "initiator", peer_id = authenticate.peer_id, binding = our h. *)
        match the_proof included with
        | Some proof
          when Model.text_field proof "role" = Some "initiator"
               && Model.text_field proof "peer_id" = Some claimed_peer
               && Model.bytes_field proof "binding" = Some conn.binding
               && proof_names_its_session proof ~channel:conn.channel ~declared:auth ->
            (* step 2: a signature over the proof by the identity built from
               {public_key, key_type}, verifying against public_key. *)
            (* signature_verifies (F160 items 1-2): any verifying candidate by that
               identity satisfies the step. The identity is ONE value, built from
               authenticate's own {public_key, key_type}; nothing is selected from
               `included`, and it is what the session records (item 6). *)
            if not (proof_signed ~target:proof.Model.hash ~signer:remote_peer included) then
              err 401 "authentication_failed" ~message:"session proof signature absent or invalid"
            (* step 3: the peer_id names this key material. *)
            else if not (Identity.binds_peer_id claimed_peer public_key) then err 401 "identity_mismatch"
            else begin
              let result, carried = mint_session_grant t ~remote_peer ~remote_peer_id:claimed_peer in
              conn.established <- true;
              conn.remote_peer_id <- Some claimed_peer;
              conn.remote_peer <- Some remote_peer;
              (match Model.field auth "grant" with
               | Some g -> conn.remote_grant <- Some (Model.make ~typ:"system/capability/grant" g, included)
               | None -> ());
              ok result ~included:carried
            end
        | _ -> err 401 "authentication_failed" ~message:"session binding (section 4.6 step 1)"
      end

(* The session's own path: `system/protocol/connect`, in any §1.4 spelling that names
   this peer's (peer-relative, absolute, or entity://). *)
let is_connect_uri (t : t) (uri : string) : bool =
  String.equal uri "system/protocol/connect"
  || String.equal
       (Capability.canonicalize ~local_peer:t.local_peer (Capability.normalize_uri uri))
       ("/" ^ t.local_peer ^ "/system/protocol/connect")

(* §4.7's refusal order for connect operations: (2) an operation this peer does not
   implement is 501 in any state; (3) state; then the operation's own steps. Step 1
   (pre-admission) is the frame layer's. *)
(* Amendment DRAFT 2, §4.7's order on a connect EXECUTE (member types, step 1a, ran in
   [dispatch] before this):
     2  operation  -- not implemented: 501 unsupported_operation (with `author` or
                      `once: true` too: nothing about the request is judged first)
     3  state      -- a second `authenticate`: 409, its parameters not evaluated
     4  structure  -- D-6: an `author` or a `capability` (a connect EXECUTE is sent bare,
                      §4.2a): 400 invalid_request. D-7: `once: true` (a connect operation
                      has no author, so §4.2b item 1 refuses it): 400 invalid_request.
                      Then the operation's own params (authenticate's §4.7 step 4).
   PLANT P-D6: drop the author/capability arm -> m1_amend2 "D6 renew + author" red.
   0.8.3.40 (`once` leaves the core): D-7 is WITHDRAWN. `once` is an unknown member and is
   ignored (§2.10), so a connect operation carrying `once: true` is served as if it were
   absent. BEFORE (until 2026-12-01): `once: true` was 400 invalid_request at step 4. *)
(* Amendment DRAFT 3 D-13 (F155 a): D-6's two become four -- `author`, `capability`,
   `audience` or `expires_at` on a connect EXECUTE is 400 invalid_request at step 4 (each
   binds a request to an author; on a connect operation nobody signed it). Step 4 follows
   steps 2 and 3, so 501 and 409 still answer first whatever these hold.
   PLANT P-D13: judge author/capability only -> m1_amend3 "D13" receiver rows red. *)
let authoring_members = [ "author"; "capability"; "audience"; "expires_at" ]

let connect_structure_refusal (exec : Model.entity) : outcome option =
  if List.exists (fun k -> Model.field exec k <> None) authoring_members then
    Some (err 400 "invalid_request" ~message:"connect: a connect EXECUTE carries none of author, capability, audience, expires_at")
  else None

let connect_handler (t : t) (conn : conn) (exec : Model.entity) ~(included : (string * Model.entity) list) : outcome =
  match Model.text_field exec "operation" with
  | None | Some "" -> err 400 "invalid_request" ~message:"connect: operation absent or not text"
  | Some "authenticate" when conn.established -> err 409 "connection_already_established"
  | Some ("authenticate" | "renew") when connect_structure_refusal exec <> None ->
      Option.get (connect_structure_refusal exec)
  | Some "authenticate" -> authenticate t conn exec ~included
  | Some "renew" -> (
      (* §4.4: on an established session only; returns what authenticate would deliver
         now; counts against §4.10(h). Before establishment the transport admits only
         authenticate, so this arm is reached only in-process. *)
      match conn.remote_peer, conn.remote_peer_id with
      | Some remote_peer, Some remote_peer_id when conn.established ->
          if not (admit t.handshakes) then err 429 "rate_limited"
          else
            let result, carried = mint_session_grant t ~remote_peer ~remote_peer_id in
            ok result ~included:carried
      | _ -> err 401 "authentication_failed" ~message:"renew: the session is not established")
  | Some other -> err 501 "unsupported_operation" ~message:("connect: " ^ other)

(* §3.13 as close-out B C-2 rules it: system/connection/{peer_id}/{session} lives
   EXACTLY as long as its session. It is written on establishment and REMOVED (unbound)
   at close or failure; no closed entry is kept, so the count is bounded by §4.10 (e)'s
   session bounds and nothing a stranger's handshake causes outlives the handshake.
   [session] is this peer's local identifier for the session. Never persisted: the store
   is in-memory only, so a peer holds no system/connection entry at boot -- [create]
   builds a fresh store and writes none. (Until 2026-10-13 a closed entry was updated to
   `closed` and the newest 64 were kept.) [status] is "active" (write) or anything else
   (close or failure: unbind). Once a session has ended, a late "active" write -- the
   dialer's, racing its reader's close -- is dropped, so the entry cannot outlive it. *)
let record_connection (t : t) (conn : conn) ~(session : string) ~(address : string) ~(status : string) : unit =
  match conn.remote_peer_id with
  | None -> ()
  | Some pid ->
      let path = "/" ^ t.local_peer ^ "/system/connection/" ^ pid ^ "/" ^ session in
      Mutex.lock t.conn_lock;
      Fun.protect ~finally:(fun () -> Mutex.unlock t.conn_lock) (fun () ->
          if not (String.equal status "active") then begin
            conn.ended <- true;
            Store.unbind t.store ~path
          end
          else if not conn.ended then begin
            let established_at =
              match Option.bind (Store.get_at t.store ~path) (fun e -> Model.uint_field e "established_at") with
              | Some at -> at
              | None -> now_ms ()
            in
            let e =
              Model.make ~typ:"system/connection"
                (Cbor.Map
                   [ (Cbor.Text "peer_id", Cbor.Text pid);
                     (Cbor.Text "transport", Cbor.Text "tcp");
                     (Cbor.Text "address", Cbor.Text address);
                     (Cbor.Text "status", Cbor.Text status);
                     (Cbor.Text "established_at", Cbor.Uint established_at);
                     (Cbor.Text "parameters",
                      (* §3.13 (0.8.3.27): `channel` is required on every record of a
                         session; `suite` is the binding's own suite or cipher suite (none
                         for plain). Until the post-merge review this record carried no
                         `channel` and always wrote the ecs suite. *)
                      Cbor.Map
                        ([ (Cbor.Text "protocol_version", Cbor.Text protocol_version);
                           (Cbor.Text "hash_format", Cbor.Text floor_format);
                           (Cbor.Text "channel", Cbor.Text conn.channel) ]
                        @ match conn.suite with Some s -> [ (Cbor.Text "suite", Cbor.Text s) ] | None -> [])) ])
            in
            Store.bind t.store ~path e
          end)

(* ── tree handler (§6.3) ──────────────────────────────────────────────────── *)

let resource_target (exec : Model.entity) : string option =
  match Model.field exec "resource" with
  | Some r -> ( match Model.map_get r "targets" with
      | Some (Cbor.Array (Cbor.Text t :: _)) -> Some t | _ -> None )
  | None -> None

(* §1.4 / §5.4 / CORE-TREE-PATH-FLEX-1: validate a caller-supplied resource
   target before canonicalize. Reject null byte, caller leading slash, ./ ../ and
   interior empty segments (// ). A single trailing "/" is the listing marker.
   And §5.4 validate_absolute_path's 0.8.3.21 arm: an absolute target whose first
   segment decodes as a peer-id in a form §1.5 does not admit names no peer. *)
(* Post-0.8.3.29 DRAFT 2: D-15 -- the target is normalized first (`entity://{p}/x` is
   `/{p}/x`); D-16 -- §1.4's path rules are Capability.path_rules_hold, the one site (a
   control character U+0000..U+001F or U+007F, or `//`). Until D-16 only NUL was refused
   here and `a\x01b` was stored.
   [~first_segment:false] (a tree GET's target, post-0.8.3.29 DRAFT 2 F164): the first
   segment of an absolute target is NOT tested -- neither that it is peer-id-shaped nor
   its form. F164: "A concrete entry whose first segment is not a peer-id is admitted and
   is answered by scope"; a read of a path no peer's namespace can hold answers from scope
   and the store (403 / 404), never 400 invalid_path. A PUT keeps the whole test: storage
   calls validate_absolute_path (D-16), and nothing is stored outside a peer's namespace.
   Until DRAFT 2 a get of /not-a-peer-id/x under a scope covering it was 400 invalid_path.
   PLANT P-F164G: test the first segment on get again -> m1_post29 "F164 get" rows red. *)
let path_flex_ok ?(first_segment = true) (target : string) : bool =
  let target = Capability.normalize_uri target in
  if not (Capability.path_rules_hold target) then false
  else
    (* An absolute path "/{peer_id}/rest" is valid (universal address space, §1.4);
       a leading slash whose first segment is NOT a peer_id is rejected. *)
    let segs0 = String.split_on_char '/' target in
    let abs_ok, body =
      if Capability.starts_with ~prefix:"/" target then
        (match segs0 with
         | "" :: first :: _ when not first_segment -> (not (String.equal first ""), List.tl segs0)
         | "" :: first :: _ ->
             (Capability.is_peer_id first && not (Capability.non_canonical_peer_segment target), List.tl segs0)
         | _ -> (false, segs0))
      else (true, segs0)
    in
    if not abs_ok then false
    else
      let body = match List.rev body with "" :: rest -> List.rev rest | _ -> body in
      List.for_all (fun s -> not (String.equal s "") && not (String.equal s ".") && not (String.equal s "..")) body

(* [caller_path_allowed] is §6.8 ROW 1 at a tree access: §6.3's check_caller_path
   (0.8.3.1; ceiling 0.8.3.2) against the verified caller capability AND this
   handler's serve bound, one frame.

   A context with NO capability is §6.8's peer-root row ("A peer-root dispatch -> no
   check"), not row 1, and keeps its early [true]. A handler with no serve bound (no
   own grant) answers DENY: "never absent" is a refusal, not "unbounded". *)
(* Revision 14 section 5 (F93): the principal's resources are read in its GRANTER's frame,
   resolved through the request's view ([included], then durable state); the ceiling keeps
   the local frame. A granter that does not resolve has no frame and DENIES (S-10: "a
   resolution that fails there is a refusal, never a fallback"), as at dispatch. *)
let caller_path_allowed (t : t) ?(included = []) ~(caller_cap : Model.entity option) ~(pattern : string)
    ~(operation : string) (path : string) : bool =
  match caller_cap with
  | None -> true
  (* B-2 / §6.8 item 1 (0.8.3.27): an own handler with no grant serves up to its max_scope
     when declared (the tree), and otherwise its serve bound admits NOTHING. Its absent
     grant is never read as "no ceiling". *)
  | Some _ when own_no_scope t pattern && max_scope_for (strip_local t pattern) = None -> false
  | Some cap -> (
      match Capability.serve_bound ~local_peer:t.local_peer ~store:t.store pattern,
            Capability.granter_frame ~local_peer:t.local_peer ~resolve_fn:(Capability.resolve included t.store) cap with
      | None, _ | _, None -> false
      | Some ceiling, Some principal_frame ->
          Capability.check_caller_path ~local_peer:t.local_peer ~principal_frame ~operation ~path ~principal:cap
            ~ceiling ~handler_pattern:pattern)

(* [entry_visible] answers §6.3's per-entry listing check for ONE child segment.

   The check is check_caller_path, never one check_path_permission call (§6.3
   Listing filter, 0.8.3.1/.2): "the caller's verified capability, with the
   handler's serve bound as a ceiling; both MUST pass".

   And a listing is an EXPANSION OF A PREFIX: §5.4 (0.8.3.1) says a path the
   request's own [resource.exclude] covers MUST NOT be acted on, and "an excluded
   member is omitted, as the listing filter omits; no code is added". That test
   runs whether or not there is a capability -- it is the caller's own narrowing.

   An UNAUTHENTICATED context ([~caller_cap = None]) is the bootstrap / internal
   path and is NOT authority-filtered -- the filter's subject is "the caller's
   verified capability", and where there is none there is no caller to narrow. *)
let entry_visible (t : t) ~(included : (string * Model.entity) list) ~(caller_cap : Model.entity option) ~(pattern : string)
    ~(exclude : string list) ~(dir : string) ~(segment : string) : bool =
  let dir = if String.length dir > 0 && dir.[String.length dir - 1] = '/' then dir else dir ^ "/" in
  let child = dir ^ segment in
  if Capability.covered_by_caller_exclude ~local_peer:t.local_peer child exclude then false
  else caller_path_allowed t ~included ~caller_cap ~pattern ~operation:"get" child

(* Build a system/tree/listing (§3.9), FILTERED PER-ENTRY against the caller's own
   capability (§6.3, 0.8.2.21/.22). -E E3: the live tree is type-blind -- a
   `system/deletion-marker` put at a path is an ordinary binding, listed like any other
   (live deletion is put with entity null). BEFORE (until 2026-12-07): a leaf bound to a
   deletion marker was omitted (CORE-TREE-DELETE-1), so get and the listing disagreed about
   the same path. PLANT: restore the filter -> m1_roundf "E3" row red.


     "When any handler returns a multi-entry result whose entries are tree paths,
      each entry MUST be individually checked using check_path_permission. Entries
      for which check_path_permission returns DENY MUST be omitted. The result's
      `count` field MUST reflect the filtered entry count, not the source tree's
      total count."

   This is the read path at its highest volume and it is the reason 0.8.2.21
   refused to carve reads out of the caller-specified-path rule: an unfiltered
   listing discloses the EXISTENCE of every binding under a prefix to a caller
   whose capability covers none of them. [count] follows the FILTERED total below
   -- a count that still reports the source total is the disclosure the rule
   exists to prevent.

   THE DIRECTORY ITSELF IS DELIBERATELY NOT CHECKED. §6.3 makes each ENTRY the
   subject, and testing the prefix would deny a listing to a caller whose grant
   covers children but not the node above them, which is the ordinary shape of a
   narrowed grant. *)
(* §3.9 get-request `limit` / `offset` (primitive/uint, optional), applied to the FILTERED
   entries in lexicographic segment order (§6.3 *Listing filter*: "first filter ..., then
   apply offset and limit"). -41-A Z6: `limit: 0` is a value and returns no entries; only an
   absent (or null, §1.3) limit takes the default, which here is every entry. `count` stays
   the in-scope filtered total under the prefix (§3.9: "Total entries under prefix (in-scope
   filtered)"); `offset` echoes the offset applied. BEFORE (until 2026-12-01): neither was
   read, so `limit: 0` listed everything and `offset` was always 0. *)
let build_listing (t : t) ?(included = []) ~(caller_cap : Model.entity option) ~(pattern : string)
    ?(exclude = []) ?limit ?(offset = 0L) ~(path : string) () : outcome =
  let entries = Store.listing t.store ~prefix:path in
  let entries =
    List.filter (fun (seg, _, _) -> entry_visible t ~included ~caller_cap ~pattern ~exclude ~dir:path ~segment:seg) entries
  in
  let entries = List.sort (fun (a, _, _) (b, _, _) -> String.compare a b) entries in
  let total = List.length entries in
  let page =
    let rec drop n l = if Int64.compare n 0L <= 0 then l else match l with [] -> [] | _ :: tl -> drop (Int64.pred n) tl in
    let rec take n l = if Int64.compare n 0L <= 0 then [] else match l with [] -> [] | x :: tl -> x :: take (Int64.pred n) tl in
    let after = if Int64.compare offset 0L < 0 then [] else drop offset entries in
    match limit with Some n when Int64.compare n 0L >= 0 -> take n after | _ -> after
  in
  let entry_map =
    List.map
      (fun (seg, hash, has_children) ->
        (* §3.9 `entries: {map_of: {type_ref: "system/tree/listing-entry"}}`: each value is
           the BARE listing-entry map {hash?, has_children} -- type system §2.8: a type_ref
           value is never wrapped as an entity. BEFORE (until 2026-12-08): each value was
           wrapped as {type: "system/tree/listing-entry", data: {...}, content_hash} (oracle
           f87c55c8, tree_operations/listing_get_roundtrip_fetch). *)
        ( Cbor.Text seg,
          Cbor.Map
            ((Cbor.Text "has_children", Cbor.Bool has_children)
             :: (match hash with Some h -> [ (Cbor.Text "hash", Cbor.Bytes h) ] | None -> [])) ))
      page
  in
  ok (Model.make ~typ:"system/tree/listing"
        (Cbor.Map
           [ (Cbor.Text "path", Cbor.Text path);
             (Cbor.Text "entries", Cbor.Map entry_map);
             (Cbor.Text "count", Cbor.Uint (Int64.of_int total));
             (Cbor.Text "offset", Cbor.Uint offset) ]))

(* Digest byte length for a content_hash_format code per the §1.2 seed table,
   or None when this peer cannot VERIFY that code. The total wire length is
   this plus the varint prefix, which is not a constant of the code (§7.3):
   codes >= 0x80 occupy more than one byte. This peer computes sha256 and
   sha384 only, so 0x02 is honestly unsupported. *)
let hash_digest_len (code : int) : int option =
  match code with 0x00 -> Some 32 | 0x01 -> Some 48 | _ -> None

(* §6.3's [put] admission ladder (normative, 0.8.2.11).

   [put] is a RECEIPT path: the submitter authors the entity, the peer
   validates what it received (§1.8 item 1) and MUST NOT author a submitted
   entity's content_hash on the submitter's behalf. Two ordered steps:

   1. STRUCTURE — a map carrying a non-empty text [type], a PRESENT [data]
      (any CBOR value; null is a legal payload), and a [content_hash] that is a
      well-formed system/hash whose total byte length matches its format code
      (§1.2). Any failure -> 400 invalid_request. A well-formed hash naming a
      format code this peer cannot verify is the separate §1.2 ingest-dispatch
      case -> 400 unsupported_content_hash_format.
   2. HASH — carried content_hash vs content_hash({type, data}). Disagreement
      -> 400 hash_mismatch.

   Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step 2's
   inputs are exactly what step 1 establishes, so a submission that is both
   malformed and mis-hashed is step 1's and answers invalid_request.

   Structural admission is not semantic validation: [data] is never checked
   against the type named by [type]. *)
let admit_put (v : Cbor.t) : (Model.entity, outcome) result =
  let refuse code message = Error (err 400 code ~message) in
  match v with
  | Cbor.Map _ -> (
      let get key = Model.map_get v key in
      match get "type" with
      | Some (Cbor.Text typ) when String.length typ > 0 -> (
          match get "data" with
          | None -> refuse "invalid_request" "put: entity.data absent"
          | Some data -> (
              match get "content_hash" with
              | Some (Cbor.Bytes carried) when String.length carried > 0 -> (
                  match Varint.decode carried 0 with
                  | exception _ ->
                      refuse "invalid_request"
                        "put: entity.content_hash is not a well-formed system/hash"
                  (* -41-C G9: a code with an EMPTY digest (`h'02'`, the format byte alone)
                     does not decode, whatever its code: malformed wins, as at the receive
                     boundary (§4.11). BEFORE (until 2026-12-01): an unrun code alone reached
                     the format test, 400 unsupported_content_hash_format. *)
                  | _, n when String.length carried - n = 0 ->
                      refuse "invalid_request" "put: entity.content_hash has no digest"
                  | code, n -> (
                      match hash_digest_len code with
                      (* §1.2 / §4.7 row 5 — well-formed, but this peer cannot
                         interpret it. NOT invalid_request: the shape is fine,
                         the algorithm is what we lack. *)
                      | None ->
                          refuse "unsupported_content_hash_format"
                            "put: unsupported content_hash_format"
                      | Some digest_len ->
                          if String.length carried <> n + digest_len then
                            refuse "invalid_request"
                              "put: content_hash length does not match its format code"
                          else if
                            String.equal carried
                              (Hash.content_hash ~format_code:code ~typ ~data ())
                          then
                            (* The carried hash IS the entity's address;
                               recomputing it into the store would be the
                               authoring arm §6.3 forbids. *)
                            Ok { Model.typ; data; hash = carried }
                          else
                            refuse "hash_mismatch"
                              "put: content_hash does not match content_hash({type, data})"))
              | _ ->
                  refuse "invalid_request"
                    "put: entity.content_hash absent or not a byte string"))
      | _ ->
          refuse "invalid_request"
            "put: entity.type absent, empty or not a text string")
  | _ -> refuse "invalid_request" "put: entity is not a map"

(* [is_pattern_path] reports whether a resource target is a §5.4 PATTERN rather
   than a concrete path. A resource-requiring operation takes a concrete path
   (0.8.2.20), and a trailing "/" is a LISTING request rather than a pattern --
   only a "*" makes it one. *)
let is_pattern_path (target : string) : bool = String.contains target '*'

(* THE OPERATION IS RESOLVED FIRST, AND THE §3.3 RESOURCE LADDER IS REACHABLE ONLY
   FROM A KNOWN OPERATION (RULE G / F52).

   This match used to dispatch on the PAIR [op, resource_target exec], with an
   [| _, None -> 400 ambiguous_resource] arm sitting ABOVE [| other, _ -> 501].
   OCaml's match is first-fit, so the any-operation/no-resource arm captured every
   UNKNOWN operation that arrived without a resource, and the peer answered a
   RESOURCE fault for an OPERATION fault. Measured on the wire before the change:

     system/tree:bogusop, no resource   -> 400 ambiguous_resource   (wrong)
     system/tree:bogusop, WITH resource -> 501 unsupported_operation (right)

   -- the same operation, two answers, decided by a field that has nothing to do
   with whether the operation exists. The second row is the control that makes the
   first attributable to ORDERING rather than to a missing 501 arm.

   §4.7's reasoning for the connect handler's row 10 is the general principle and
   it applies here: the code selects the caller's REMEDY. "Disambiguate your
   request" is useless advice about an operation this handler does not implement.
   [entity-system-conformance] measured the same defect independently (X9/F52) and
   names [elixir] and [haskell] as carrying the same shape. *)
(* §6.5 "carrying persists nothing" holds WITHOUT EXCEPTION (core proposal C DRAFT 2
   item 3). What an envelope's `included` carries -- signatures, system/peer entities,
   capability links -- is visible through the request's view for that request's dispatch
   only. The bullet "an operation that binds an entity binds the verified signatures
   `included` carries over it" is REMOVED (a caller with a fresh key per signature would
   choose unbounded storage), and with it [bind_carried_signatures], which tree put called
   after every bind. A signature persists only as the effect of a party that needs it
   later: the peer's own grant and seed signatures (register, bootstrap), and the
   authority a handler stores for later ([authority_to_persist], which checks target,
   signer and the math before it writes). PLANT P-C3: put back a bind of the put's carried
   signatures -> test/m1_c.ml "C-CARRY" rows red. *)
(* A get-request's uint params (`limit`, `offset`): absent or null (§1.3) -> None; a uint
   -> Some; anything else is a value the field does not define -> 400 invalid_params (§5.2:
   params.data is the handler's to judge; -41-A Z6). *)
let get_uint_param (exec : Model.entity) (k : string) : (int64 option, outcome) result =
  match Option.bind (entity_field exec "params") (fun p -> Model.field p k) with
  | None | Some Cbor.Null -> Ok None
  | Some (Cbor.Uint n) -> Ok (Some n)
  | Some _ -> Error (err 400 "invalid_params" ~message:("get: " ^ k ^ " is not an unsigned integer"))

let tree_handler (t : t) ?(included = []) ~(caller_cap : Model.entity option) ~(pattern : string)
    (exec : Model.entity) : outcome =
  let op = Option.value ~default:"" (Model.text_field exec "operation") in
  (* §3.3's ladder runs on the EFFECTIVE list (0.8.2.20), never on
     [resource.targets]: a handler that counts the effective list and then takes
     targets[0] has implemented the arithmetic completely and is still reading a
     path no authorization covered. *)
  let eff, has_resource = Capability.effective_targets ~local_peer:t.local_peer exec in
  (* §6.3: the handler MUST verify the CALLER's capability covers the path it is
     about to touch. NOT a secondary check -- the dispatch-level check never saw
     this path if the caller excluded it. Since 0.8.3.1/.2 that check is §6.8 ROW 1,
     check_caller_path: the caller's capability AND the tree's serve bound, both
     with the owning handler's pattern ([caller_path_allowed]). An unauthenticated
     context (bootstrap / internal) is the peer-root row and is not filtered. *)
  let path_permitted operation path = caller_path_allowed t ~included ~caller_cap ~pattern ~operation path in
  let exclude = Capability.caller_excludes exec in
  let listing ~path =
    match get_uint_param exec "limit", get_uint_param exec "offset" with
    | Error o, _ | _, Error o -> o
    | Ok limit, Ok offset -> build_listing t ~included ~caller_cap ~pattern ~exclude ?limit ?offset ~path ()
  in
  match op with
  | "get" -> (
      if not has_resource then
        (* THE TWO EMPTIES ARE DISTINCT HERE, AND THE OPERATION'S OWN SPECIFICATION
           IS WHAT SAYS SO. §3.3's "an empty effective list IS the absent case" is
           scoped "for an operation that REQUIRES a resource" (0.8.2.24, N7); [get]
           does not. For a resource-OPTIONAL operation 0.8.2.25 (N10) decides the
           present-but-empty case by whether the absent case is WIDER than the
           request -- BROAD-RESULT refuses it, OPTIONAL-FILTER answers it empty --
           and requires the operation to declare which it is.

           EXTENSION-TREE §2.2a (v4.11) is that declaration: [get] is
           resource-OPTIONAL and BROAD-RESULT, absent-case answer "the root
           listing", self-excluded case "400 path_required". Both arms are pinned
           by text and neither is this peer's choice. *)
        (* Amendment DRAFT 3 D-10 (F151): with `resource` absent this check is "the sole
           enforcement" (§6.3 item 2), and it is made on the subject the request ranges
           over, as dispatch would have checked it had it been named -- for a listing its
           PREFIX, here the root. Denied -> 403 capability_denied; then the listing filter
           judges each entry as before. A grant covering the root named covers it absent,
           so under a catch-all grant the absent case still equals `targets: [""]`.
           Until DRAFT 3 the absent case skipped the prefix and answered a narrowed
           caller 200 with count 0 where naming the root is refused at dispatch.
           PLANT P-D10: drop the prefix check -> m1_amend3 "D10" rows red. *)
        let root = "/" ^ t.local_peer ^ "/" in
        if not (path_permitted "get" root) then err 403 "capability_denied" ~message:root
        else listing ~path:root
      else if eff = [] then
        (* The self-excluded request: [resource] PRESENT, every target carved out by
           the caller's own exclude. Serving it the absent case "answers a request
           for one excluded path with a listing of the tree" (EXTENSION-TREE §2.2a)
           -- the root listing is wider than what was asked for, which is what
           BROAD-RESULT means. *)
        err 400 "path_required" ~message:"tree: effective target list is empty"
      else if List.length eff > 1 then
        err 400 "ambiguous_resource" ~message:"tree: more than one effective target"
      else
        let target = List.hd eff in
        if not (path_flex_ok ~first_segment:false target) then err 400 "invalid_path" ~message:target
        else if target = "" || target.[String.length target - 1] = '/' then
          listing ~path:(Capability.canonicalize ~local_peer:t.local_peer target)
        else if is_pattern_path target then err 400 "malformed_resource" ~message:target
        else
          let path = Capability.canonicalize ~local_peer:t.local_peer target in
          if not (path_permitted "get" path) then err 403 "capability_denied" ~message:path
          else
            (* §3.9 `mode`: "entity" (default) | "hash". -41-A Z6: a value outside that set
               (`""` included, or not text) is a value the field does not define, 400
               invalid_params (§5.2: params.data is the handler's to judge) -- never the
               absent default. Absent or null (§1.3) is the default. Judged before the
               lookup: it is the caller's own bytes. BEFORE (until 2026-12-01): anything but
               "hash" read as the default. PLANT P-Z6M: read "" as the default -> m1_d41
               "Z6 get mode \"\"" red. *)
            match Option.bind (entity_field exec "params") (fun p -> Model.field p "mode") with
            | Some m when m <> Cbor.Null && m <> Cbor.Text "entity" && m <> Cbor.Text "hash" ->
                err 400 "invalid_params" ~message:"get: mode is \"entity\" or \"hash\""
            | mode -> (
                match Store.get_at t.store ~path with
                | Some e ->
                    (* R28 (-41-B DRAFT 9): the result is a system/hash whose `data` IS the
                       bound hash, a byte string (NATIVE §4.5), never a map carrying it. *)
                    if mode = Some (Cbor.Text "hash") then ok (Model.make ~typ:"system/hash" (Cbor.Bytes e.hash))
                    else ok e
                | None -> err 404 "not_found" ~message:path))
  | "put" ->
      (* Same ladder as [get], with the two empties COLLAPSED rather than split:
         EXTENSION-TREE §2.2a (v4.11) declares [put] resource-REQUIRED, so §3.3's
         "an empty effective list IS the absent case" applies in its unscoped form
         and both empties answer [path_required]. That is the same table [get]'s
         branch cites, read one row down -- the field is per-operation and neither
         answer is derivable from the handler's source.

         NOTE THE CODE CHANGE 0.8.2.20 FORCED: this arm answered [ambiguous_resource]
         for a MISSING target, which 0.8.2.20 names as the exact inversion it forbids
         ("answering ambiguous_resource for an absent resource inverts them"). The
         remedies differ -- *supply a resource* is not *disambiguate your request* --
         and the code is what selects between them. Measured on the wire before the
         change: put with no resource answered 400 ambiguous_resource. *)
      if (not has_resource) || eff = [] then
        err 400 "path_required" ~message:"tree: put requires a resource target"
      else if List.length eff > 1 then
        err 400 "ambiguous_resource" ~message:"tree: more than one effective target"
      else
        let target = List.hd eff in
        if not (path_flex_ok target) then err 400 "invalid_path" ~message:target
        (* §3.3's concrete-path clause, -E E7: a single target that is a pattern, or ends in
           `/` (which names a listing, never a binding, §1.4), is 400 malformed_resource.
           BEFORE (until 2026-12-07): a trailing `/` was written as if it named a binding.
           PLANT: drop the trailing-/ arm -> m1_roundf "E7 put" rows red. *)
        else if is_pattern_path target || (target <> "" && target.[String.length target - 1] = '/') then
          err 400 "malformed_resource" ~message:target
        else
          let path = Capability.canonicalize ~local_peer:t.local_peer target in
          if not (path_permitted "put" path) then err 403 "capability_denied" ~message:path
          (* D6 (2026-10-11): system/capability/revocations/, withdrawals/ and
             successions/ are no longer reserved -- writes and
             deletes there are governed by the caller-path check above, like every path
             ("capabilities govern all writes; there is no mechanism to forbid raw
             tree:put, and there should not be", landed section 6.2). *)
          else
            let params = entity_field exec "params" in
            let entity = Option.bind params (fun p -> Model.field p "entity") in
            let expected = Option.bind params (fun p -> Model.field p "expected_hash") in
            (* D DRAFT 3 item 2 (post-0.8.3.30): the path check (above), then, for a write,
               `put` admission (structure, then hash), then the expected_hash precondition,
               then, for a removal, the binding test. A submission that is not an entity
               fails on every retry, so it answers 400 ahead of a 409 the caller could win
               by retrying; the path check reads no part of `entity`, so it stays first.
               BEFORE (until 2026-11-03): admission ran last, after the precondition, so a
               tampered entity with a stale expected_hash answered 409 (F200).
               PLANTS: P3 admission after the precondition, P4 admission before the path
               check -> test/m1_kc15.ml "KC15 PUT" rows red. *)
            let admitted =
              match entity with
              | None | Some Cbor.Null -> Ok None
              | Some raw -> Result.map Option.some (admit_put raw)
            in
            begin match admitted with
            | Error refusal -> refusal
            | Ok admitted ->
            (* §3.9 CAS as -41-A Z2 / Z3 amend it: the key's PRESENCE decides whether the
               put is conditional. Absent: unconditional. ZERO_HASH (Z1, by value, before
               any format test) or a present null (Z3: the field's definition says what
               null means): CAS-create, 409 at a bound path. Any other well-formed
               system/hash: replace, 409 unless it is the current binding. Not bytes, not
               decoding (h'', a truncated varint, an empty digest -- malformed wins) or a
               wrong width under a format this peer runs: 400 invalid_params; a format
               this peer does not run: 400 unsupported_content_hash_format. Judged here,
               after the path check and admission (§6.3).
               BEFORE (until 2026-12-01): read with bytes_field, so a present null or a
               non-bytes value was the ABSENT case -- an unconditional overwrite, the lost
               update -41-A closes -- and h'' / h'00' / an unrun format were compared as
               hashes (409). PLANT P-Z2: read null as absent -> m1_d41 "Z-c" rows red. *)
            match
              (match expected with
               | None -> Ok `Unconditional
               | Some Cbor.Null -> Ok `Create
               | Some (Cbor.Bytes h) -> (
                   match Capability.classify_hash h with
                   | Capability.H_zero -> Ok `Create
                   | Capability.H_ok -> Ok (`Replace h)
                   | Capability.H_unrun ->
                       Error (err 400 "unsupported_content_hash_format" ~message:"put: expected_hash names a format this peer does not run")
                   | Capability.H_malformed | Capability.H_wrong_width ->
                       Error (err 400 "invalid_params" ~message:"put: expected_hash is not a well-formed system/hash"))
               | Some _ -> Error (err 400 "invalid_params" ~message:"put: expected_hash is not a system/hash"))
            with
            | Error refusal -> refusal
            | Ok cond ->
            let current = Store.hash_at t.store ~path in
            let cas_ok =
              match cond with
              | `Unconditional -> true
              | `Create -> current = None
              | `Replace h -> current = Some h
            in
            if not cas_ok then err 409 "hash_mismatch" ~message:path
            else (
              match admitted with
              (* §6.3: "When `entity` is absent or null: removes the binding at the path. The
                 entity remains in the content store." An unbound path is 404 not_found and the
                 result is core 0.8.4.20 §6.3's *put's result* (-M): the hash now bound there,
                 ZERO_HASH (§1.2), as a system/hash. BEFORE (until 2026-12-22): the reference's
                 system/tree/put-result {removed: true}, logged (SPEC-AMBIGUITY-LOG, A-K41-1)
                 while core did not state it. [Store.unbind] fires the tree "deleted" event.
                 BEFORE (v0.8.0 -> 2026-10-26): 400 unexpected_params "put: missing entity"
                 -- every removal refused. *)
              | None ->
                  if current = None then err 404 "not_found" ~message:path
                  else (
                    Store.unbind t.store ~path;
                    ok (Model.make ~typ:"system/hash" (Cbor.Bytes (String.make 33 '\x00'))))
              | Some e ->
                  (* Core proposal C DRAFT 2 items 1 and 6: a write under
                     system/signature/ is an ordinary write, governed by the caller's
                     capability (the caller-path check above) like any other path. The
                     D-17 slot predicate and its 400 signature_path_conflict (no
                     condition raises that code now), and S-10's verify-before-bind /
                     never-displaced store rule, are deleted. Nothing carried in
                     `included` is persisted (§6.5, C item 3). PLANT P-C1: refuse a
                     non-verifying entity at a signature pointer -> test/m1_c.ml
                     "C-NOWRITE" rows red. *)
                  Store.bind t.store ~path e;
                  ok (Model.make ~typ:"system/hash" (Cbor.Bytes e.hash)))
            end
  | other -> err 501 "unsupported_operation" ~message:("tree: " ^ other)

(* ── a handler's OWN grant (§6.8), and what it may reach ───────────────────────

   [own_grant_verdict] is §6.8's handler-grant validation, run by [dispatch] AFTER
   check_permission ALLOWs and BEFORE any handler step, language-native or entity-native
   (§6.5, 0.8.3.13), and by [own_tree_access] for every tree access a handler makes under
   its own authority. In order:

     1. Presence.  system/capability/grants/{pattern} resolves to a capability token.
     2. Authority. "The granter field equals the local peer's identity hash."
     3. Signature. The signature at the §3.5 pointer system/signature/{hex(hash)} names
                   this grant and the local signer, and verifies.
        (CAP-6a: a present but unrepresentable temporal field is malformed.)
     4. Validity. §5.6's predicate over the grant (start = not_before if present else
        created_at; end = expires_at): "not_before and expires_at (if present) are within
        range".
     5. Its `minted_under` (B C-10; S-15's link was `parent` until the rename). §6.2 "Mints
        at a caller's request" rule 3 (0.8.3.26): a grant minted at a caller's request
        carries the caller's presented capability, and
        "whatever reads it -- dispatch reading a handler's grant -- checks that link's
        validity and revocation (§5.1, §5.5)": the link resolves from DURABLE state
        (register persisted it; an unresolvable link is revoked), the token it names is
        valid now, and §5.1's is_revoked is clean over the grant and over that token
        ([minted_under_live]). It is not a §5.5 chain link: no linkage is checked across it.
   §6.8: "A grant that fails any check is treated identically to a missing grant:
   dispatch MUST return 403 permission_denied" -- every arm above, 1 to 5, answers that one
   code. There is NO fallback to the caller's capability -- the substitution §6.8 forbids. *)
let own_grant_verdict (t : t) (pattern : string) : (Model.entity, outcome) result =
  let pd () = Error (err 403 "permission_denied" ~message:("handler grant missing or invalid: " ^ pattern)) in
  match Store.get_at t.store ~path:(Capability.grant_path_for ~local_peer:t.local_peer pattern) with
  | None -> pd ()
  | Some g when not (String.equal g.Model.typ "system/capability/token") -> pd ()
  | Some g ->
      let authority = Model.bytes_field g "granter" = Some t.identity.identity_hash in
      (* Check 3 is §3.5's read recipe at the local pointer (core proposal C DRAFT 2
         item 2): target, signer and the math, judged HERE -- the store no longer
         guarantees anything about what the pointer holds. A party granted a write there
         can replace it, and the handler then fails closed (C item 5a); it cannot make a
         grant verify that the peer did not sign. *)
      let signature =
        Capability.signature_found_at ~store:t.store
          ~path:("/" ^ t.local_peer ^ "/system/signature/" ^ Model.hex g.Model.hash)
          ~target:g.Model.hash ~signer_id:t.identity.identity_hash ~signer:t.identity.peer_entity
      in
      let parent_ok () = minted_under_live ~legacy_parent:true t g in
      if authority && signature && Capability.temporal_fields_representable g
         (* §5.5's four tests on the grant itself (core 0.8.4.11, created_at first). BEFORE
            (until 2026-12-08): [temporal_now], the interval test alone. *)
         && Capability.link_validity_now g = `Valid && parent_ok ()
      then Ok g
      else pd ()

(* The validated grant, or none -- the shape the conformance handlers' tests read. *)
let validate_own_grant (t : t) (pattern : string) : Model.entity option =
  Result.to_option (own_grant_verdict t pattern)

(* [own_tree_access t ~pattern ~operation path] is a tree access a handler makes under its
   OWN authority (§6.8 row 2, an in-process sub-dispatch to system/tree): the handler's
   grant is validated as dispatch validates it ([own_grant_verdict]) and must cover
   (system/tree, operation, path) in the LOCAL frame -- the grant is the local peer's. A
   valid grant that does not cover it is 403 capability_denied (§3.3: a coverage check
   ran). Every built-in write goes through it; a registered handler on this peer has no
   evaluator that sub-dispatches (compute/literal only), so for those it is the seam K-37's
   row is asked of in-process. [path] is absolute. *)
let own_tree_access (t : t) ~(pattern : string) ~(operation : string) (path : string) : (unit, outcome) result =
  (* B-2: an own no-scope handler holds no grant, and its absence admits nothing -- the
     sub-dispatch is refused as an empty grant's coverage check refuses it, and a grant
     planted at its path is never consulted. *)
  (* our drift 1: so does ANY compiled handler with no grant scope and no grant
     ([tree_no_grant_scope]) -- its absent grant admits nothing, exactly as dispatch reads it. *)
  if own_no_scope t pattern || tree_no_grant_scope t pattern then
    Error (err 403 "capability_denied" ~message:("handler " ^ pattern ^ " declares no scope and holds no grant: tree:" ^ operation ^ " " ^ path))
  else
  match own_grant_verdict t pattern with
  | Error o -> Error o
  | Ok g ->
      if Capability.check_path_permission ~local_peer:t.local_peer ~operation ~path ~token:g ~handler_pattern:"system/tree"
      then Ok ()
      else Error (err 403 "capability_denied" ~message:("own grant of " ^ pattern ^ " does not cover tree:" ^ operation ^ " " ^ path))

(* Every path a built-in is about to write, checked BEFORE the first write, so a refusal
   leaves nothing half-written. *)
let own_writes (t : t) ~(pattern : string) (paths : string list) : outcome option =
  List.find_map
    (fun path -> match own_tree_access t ~pattern ~operation:"put" path with Ok () -> None | Error o -> Some o)
    paths

(* [keep_admit ~sigm ~idm] is keep's identity, key-type and bytes checks, in that order,
   shared by both roads (the peer's own [keep_verified] and a remote caller's
   [signature_keep]), over a system/signature DATA map [sigm] and the identity map AS
   CARRIED [idm]. [Ok (identity, signature, signer_peer_id, target)] or the refusal. *)
let keep_admit ~(sigm : Cbor.t) ~(idm : Cbor.t) : (Model.entity * Model.entity * string * string, outcome) result =
  let unverified why = Error (err 400 "signature_unverified" ~message:("keep: " ^ why)) in
  match Model.map_get sigm "signer", Model.map_get sigm "target", idm with
  | Some (Cbor.Bytes signer), Some (Cbor.Bytes target), Cbor.Map id_kvs -> (
      (* (b) EXACTLY {public_key, key_type}, read off the RAW map -- never a decode that
         drops a further member and re-hashes -- and the system/peer it makes hashes (ECF,
         the floor ECFv1-SHA-256, §4.5a item 1a) to `signer`. *)
      let identity_e = Model.make ~typ:"system/peer" idm in
      let exactly_two =
        List.length id_kvs = 2
        && List.for_all (fun (k, _) -> k = Cbor.Text "public_key" || k = Cbor.Text "key_type") id_kvs
      in
      if not (exactly_two && String.equal identity_e.Model.hash signer) then
        unverified "identity is not the identity signer names"
      else
        (* (c) a key_type this peer verifies and derives a peer_id from (§7.4): Ed25519
           only. Ed448, ML-DSA-65, SLH-DSA and every unknown key_type -> 400
           unsupported_key_type (C DRAFT 6, §1.5). BEFORE (DRAFT 5): signature_unverified,
           the DRAFT 5 text. *)
        match Option.bind (Model.text_field identity_e "key_type") Identity.key_type_code,
              Identity.peer_id_of identity_e with
        | Some _, Some signer_peer_id ->
            let sig_e = Model.make ~typ:"system/signature" sigm in
            (* (d) strict verification over `target` under identity's key *)
            if not (Identity.verify_over ~target sig_e identity_e) then
              unverified "signature does not verify over target under identity's key"
            else Ok (identity_e, sig_e, signer_peer_id, target)
        | _ -> Error (err 400 "unsupported_key_type" ~message:"keep: identity's key_type is one this peer cannot verify"))
  | _ -> Error (err 400 "invalid_params" ~message:"keep: signature lacks signer/target, or identity is not a map")

(* [keep_store] is step f: the signer's invariant pointer; an entity there that verifies
   (item 2: no field compared) is left alone -- the test and the write are one store step
   ([Store.bind_unless]). The identity goes to the content store either way. *)
let keep_store (t : t) (identity_e, sig_e, signer_peer_id, target) : outcome =
  let path = "/" ^ signer_peer_id ^ "/system/signature/" ^ Model.hex target in
  let stored =
    Store.bind_unless t.store ~path sig_e ~keep:(fun cur -> Identity.verify_over ~target cur identity_e)
  in
  Store.put_entity t.store identity_e;
  ok
    (Model.make ~typ:"system/signature/keep-result"
       (Cbor.Map [ (Cbor.Text "path", Cbor.Text path); (Cbor.Text "stored", Cbor.Bool stored) ]))

(* [keep_verified t ~sigm ~idm] is the PEER'S OWN keep (0.8.3.32 §6.2: "When the peer
   keeps a signature as its own effect ... it checks the request, the identity, the key
   type and the bytes in the order below, and then that it holds T -- bound at a path or
   retained as a declared effect"; the pointer is the signer's): steps b-f, used by the
   peer's own handlers ([keep_authority_sigs], register's grant signature) -- "a handler
   of the peer's own keeps one through keep as well" (C DRAFT 7). Any signer. Never
   reached from the wire since X-2 (2026-11-09): [signature_keep] is the remote road. *)
let keep_verified (t : t) ~(sigm : Cbor.t) ~(idm : Cbor.t) : outcome =
  match keep_admit ~sigm ~idm with
  | Error refusal -> refusal
  | Ok ((_, _, _, target) as admitted) ->
      (* (e) held: bound at a path or retained ([Store.held]) -- never mere
         content-store presence, and never this envelope's `included`.
         BEFORE (DRAFT 5): [Store.get_by_hash], content-store presence. *)
      if not (Store.held t.store target) then err 404 "target_not_held" ~message:"keep: target is not held"
      else keep_store t admitted

(* ── S-10: what a handler that stores authority for later persists (revision 14 B5) ──

   `register` and `configure` store authority for later: the grant or entry records the
   caller's presented capability as `parent`/`minted_under`, and S-7's walk and S-8's check
   over it run long after the request's view is gone. Companion item 20 (DRAFT 7): "A
   handler that stores a capability to wield or present after the request stores, as its
   own effect, every link, and then keeps each link's signature with its granter's identity
   (system/signature:keep, which stores the identity). The links are held for as long as
   the authority is."

   [authority_to_persist] walks the presented capability's chain through the request's
   view and answers (links, (signature, identity) pairs):
     - each LINK -- [retain_authority] puts it in the content store and RETAINS it
       against the grant or entry it serves ([Store.retain ~owner], the declared retention
       C DRAFT 6's *held* reads, ended when that owner is no longer bound, C DRAFT 10
       item 3c);
     - for each link, one verifying signature per EXPECTED signer (its granter, or each of
       a K-of-N root's signers) with that signer's identity as carried -- the signature
       that SATISFIES the check (Capability.verifying_signature, post-0.8.3.29 DRAFT 2
       F160 item 6), never a signature by a party the link does not name, which would let
       the caller choose what is stored. [keep_authority_sigs] keeps each through
       [keep_verified] (steps b-f), which stores the signer's identity.
   No system/peer is stored as a separate step: a carried identity that signs no link (the
   leaf grantee) is not stored.
   BEFORE (DRAFT 5): every granter's and grantee's system/peer was stored as a separate
   step and each signature bound at its pointer directly, under a /*/system/signature/*
   grant in the handler's own scope. C DRAFT 7 item 3c: no grant over any
   system/signature/ path, the peer's own handlers included; they keep through keep. *)
let authority_to_persist (t : t) ~(included : (string * Model.entity) list) (cap : Model.entity)
    : Model.entity list * (Model.entity * Model.entity) list =
  let resolve_fn = Capability.resolve included t.store in
  let chain = match Capability.collect_chain cap ~resolve_fn with Ok c -> c | Error _ -> [ cap ] in
  let peer_of h = match resolve_fn h with Some e when String.equal e.Model.typ "system/peer" -> Some e | _ -> None in
  let to_keep (link : Model.entity) signer_h =
    match peer_of signer_h with
    | None -> None
    | Some signer ->
        Option.map (fun sg -> (sg, signer))
          (Capability.verifying_signature ~target:link.Model.hash ~signer_id:signer_h ~signer included)
  in
  let per_link (link : Model.entity) =
    let signers =
      match Model.field link "granter" with
      | Some (Cbor.Bytes gh) -> [ gh ]
      | Some (Cbor.Map _) -> (
          match Capability.multi_granter_of_entity link with Some mg -> mg.Capability.signers | None -> [])
      | _ -> []
    in
    List.filter_map (to_keep link) signers
  in
  let uniq l = List.sort_uniq (fun (a : Model.entity) (b : Model.entity) -> compare a.Model.hash b.Model.hash) l in
  (uniq chain, List.concat_map per_link chain)

(* [retain_authority t (links, _) ~owner] stores and retains every link against [owner],
   the entity whose binding the chain serves (C DRAFT 10 item 3c): the policy entry
   `configure` binds, or the handler grant `register` binds. The handler then binds
   [owner], and only then calls [keep_authority_sigs]: keep refuses a target that is not
   held, and a link retained for an owner not yet bound is not held.
   BEFORE (until 2026-11-03): one [persist_authority] retained with no owner and kept the
   signatures in the same pass. *)
let retain_authority (t : t) (links, _) ~(owner : Model.entity) : unit =
  List.iter (fun (l : Model.entity) -> Store.put_entity t.store l; Store.retain t.store l.Model.hash ~owner:owner.Model.hash) links

let keep_authority_sigs (t : t) (_, sigs) : unit =
  List.iter
    (fun ((sg : Model.entity), (id : Model.entity)) ->
      (* verified already by [authority_to_persist]; keep re-judges it *)
      ignore (keep_verified t ~sigm:sg.Model.data ~idm:id.Model.data))
    sigs

(* ── capability handler (§6.2) ────────────────────────────────────────────── *)

let is_zero_hash (h : string) : bool = String.for_all (fun c -> c = '\000') h

(* [mint_peers_refusal grants] is §3.6 rule 1 at mint (`configure`, `request`,
   `delegate`; 0.8.3.21): a `peers` value that is neither "*" nor a peer-id is
   refused -- 400 invalid_request when it does not decode as a peer-id (or is not a
   text string at all), 400 unsupported_key_type when it decodes in a form §1.5 does
   not admit. Stored policy and minted capabilities therefore carry only peer-ids.
   [None]: nothing to refuse. *)
let mint_peers_refusal (grants : Cbor.t list) : outcome option =
  let value = function
    | Cbor.Text "*" -> None
    | Cbor.Text v when Capability.is_canonical_peer_id v -> None
    | Cbor.Text v -> (
        match Peer_id.parse v with
        | exception _ -> Some (err 400 "invalid_request" ~message:("peers: " ^ v))
        | _ -> Some (err 400 "unsupported_key_type" ~message:("peers: " ^ v)))
    | _ -> Some (err 400 "invalid_request" ~message:"peers: not a text value")
  in
  let side scope key =
    match Model.map_get scope key with
    (* Q-R R1: a present null `exclude` is absent (it is optional). *)
    | None | Some Cbor.Null -> None
    | Some (Cbor.Array l) -> List.find_map value l
    | Some _ -> Some (err 400 "invalid_request" ~message:("peers." ^ key ^ ": not an array"))
  in
  List.find_map
    (fun g ->
      match Model.map_get g "peers" with
      | None -> None
      | Some sc -> ( match side sc "include" with Some o -> Some o | None -> side sc "exclude"))
    grants

(* [mint_readability_refusal grants] is §3.6 rule 1 as the post-0.8.3.23 proposal rev
   1 (P-2) widens it: `configure`, `request` and `delegate` refuse a requested grant
   any of whose dimensions is unreadable (§5.2 scope_readable -- not a map, include
   not an array, exclude present/non-null/non-array, a non-text element, a `peers`
   element neither "*" nor a DECODING peer-id), or whose `constraints` / `allowances`
   is present, not null and not a map: 400 invalid_request, BEFORE the subset bound,
   so 403 scope_exceeds_authority is only ever real excess. A `peers` element that
   decodes in a form §1.5 does not admit passes here and is [mint_peers_refusal]'s
   400 unsupported_key_type. A grant entry that is not a map at all is unreadable in
   every dimension and refused the same way (the text names dimensions only; see the
   recipe's ocaml SITES).
   UNTIL P-2 an ill-typed operations / handlers / resources or a non-map constraints
   answered 403 scope_exceeds_authority (it failed the subset bound), and a `peers`
   that was not a map MINTED 200 (it satisfied nothing afterwards).
   PLANTS: M1 run it after the subset bound; M2 skip one dimension; M3 read a null
   constraints as ill-typed. *)
(* Q-R (2026-10-03): R1 -- `peers` is OPTIONAL, so a present `null` is absent (it
   was 400 here); R2 -- `handlers`/`operations`/`resources` are REQUIRED, so a MISSING
   one is unreadable (it was read as empty and MINTED 200). A null required dimension
   was already 400 (null is not a map). *)
let mint_readability_refusal (grants : Cbor.t list) : outcome option =
  let decodes v = match Peer_id.parse v with exception _ -> false | _ -> true in
  let dims = [ ("handlers", false); ("operations", false); ("resources", false); ("peers", true) ] in
  List.find_map
    (fun g ->
      match g with
      | Cbor.Map _ -> (
          let bad_dim =
            List.find_opt
              (fun (d, is_peers) ->
                match Model.map_get g d with
                | None -> not is_peers
                | Some Cbor.Null when is_peers -> false
                | Some sc ->
                    not (if is_peers then Capability.scope_readable ~peer_value_ok:decodes sc else Capability.scope_readable sc))
              dims
          in
          match bad_dim with
          | Some (d, _) -> Some (err 400 "invalid_request" ~message:("grant." ^ d ^ ": unreadable scope"))
          | None ->
              List.find_map
                (fun k ->
                  match Model.map_get g k with
                  | None | Some Cbor.Null | Some (Cbor.Map _) -> None
                  | Some _ -> Some (err 400 "invalid_request" ~message:("grant." ^ k ^ ": not a map")))
                [ "constraints"; "allowances" ])
      | _ -> Some (err 400 "invalid_request" ~message:"grant: not a map"))
    grants

(* [within_caller t ~included cap grants] -- every grant in [grants] is a subset of some
   grant [cap] (the caller's PRESENTED capability; for `delegate`, the PARENT link)
   carries: §6.2's subset-validation, the one test `request`, `delegate` and -- S-15
   (revision 11) -- `register` and `configure` apply. An empty [grants] is trivially
   within.
   FRAMES (§5.5a surface 4, 0.8.3.32): what is minted is read in THIS peer's frame --
   this peer signs it -- and [cap] in ITS granter's frame (§5.6 frame_of: the granter
   resolved through the request's view, [included] then durable state, its peer_id
   derived; a multi-signature root, which has no granter hash, in this peer's frame).
   Resources dimension only: [Capability.grant_subset] keeps handlers, operations and the
   `peers` default local. A granter that does not resolve admits nothing -- no fallback
   to the local frame (§6.5). Each side's excludes are canonicalized with their own
   side's patterns inside [scope_subset], so the reversed exclude test never sees a frame
   swapped with its pattern. `delegate`'s parent is read the same way (§5.5a surface 2,
   is_attenuated's frame_of(parent)); its child is this peer's mint, so local.
   BEFORE (until 2026-11-09, X-12): both sides local ("the capability-handler surface,
   not the dispatch chain walk: kept on the local frame"), true of the mint and false of
   a foreign-granted presented leaf: a chain X -> C holding /{X}/data/* (its `data/*` in
   X's frame) minted /{P}/data/* from an ask of `data/*`, and refused /{X}/data/sub/*.
   PLANTS P-X12-LL (parent_frame := local), P-X12-CC (the minted side in the parent's
   frame), P-X12-DL (delegate's parent bypasses the frame) and P-X12-FB (an unresolvable
   granter falls back to local) -> test/m1_v32.ml "V32 X12" / "V32 X12D" rows red. *)
let within_grants_framed (t : t) ~(parent_frame : string) (parent_grants : Capability.grant list) (grants : Cbor.t list) : bool =
  List.for_all
    (fun cg ->
      let c = Capability.parse_grant cg in
      List.exists
        (fun pg -> Capability.grant_subset ~local_peer:t.local_peer ~child_peer:t.local_peer ~parent_peer:parent_frame c pg)
        parent_grants)
    grants

(* A policy ceiling: the entry is this peer's own, so both sides are local. *)
let within_grants (t : t) (parent_grants : Capability.grant list) (grants : Cbor.t list) : bool =
  within_grants_framed t ~parent_frame:t.local_peer parent_grants grants

let within_caller (t : t) ~(included : (string * Model.entity) list) (cap : Model.entity) (grants : Cbor.t list) : bool =
  match Capability.link_granter_peer ~resolve_fn:(Capability.resolve included t.store) ~local_peer:t.local_peer cap with
  | None -> false
  | Some parent_frame -> within_grants_framed t ~parent_frame (Capability.grants_of_token cap) grants

(* core 0.8.4.18 §6.2 *Mints at a caller's request* rule 4 (-N): what the PRESENTED capability's
   chain carries to a mint made at [created] ([Capability.mint_caveats], the minted authority
   in the leaf's child's place). The chain resolves through the request's view; it was
   verified there, so a link that does not resolve cannot occur, and reads as a denial. *)
let presented_carry (t : t) ~(included : (string * Model.entity) list) (cap : Model.entity) ~(created : int64) : Capability.mint_carry =
  match Capability.collect_chain cap ~resolve_fn:(Capability.resolve included t.store) with
  | Ok chain -> Capability.mint_caveats ~f:created ~created_at:created chain
  | Error _ -> { Capability.denied = true; ttl = None; depth = Some 0L }

(* mint a token for [grantee_hash], bounded as a subset of the caller's
   authenticated cap (§6.2 subset-validation), returning the grant result. It is the
   one mint path of `request` and `delegate`, so §3.6 rule 1's `peers` refusal sits
   here, BEFORE the subset check: a minted capability carries only peer-ids. *)
(* [?policy] is §6.2 request step 3's second bound and step 4's `policy_entry.ttl_ms`
   term: the MATCHED entry's (grants, ttl_ms) when an entry matched, absent when none
   did ("step 3 only enforces bounds that exist"). An entry with grants [] refuses every
   non-empty request (CAP-2's ceiling reading). `delegate` passes none. *)
(* [?holder] is `delegate` (landed section 6.2): the handler "validates ... that the caller
   holds the parent directly (`parent.grantee == caller's authenticated identity`), and
   that grants are a subset of parent's" (non-strict: equal is admitted). With [~holder:caller] the [?parent] link
   is resolved through the request's view and must name the caller as grantee -- else 403
   capability_denied (the default authorization code; landed text names none) -- and the
   PARENT LINK, not the caller's presented capability, is the bound the child's grants and
   expires_at are measured against. Run AFTER the 400 readability refusals and BEFORE the
   subset bound. UNTIL 2026-10-12 delegate checked neither: it bounded the child by the
   presented capability and minted under a parent that resolved nowhere (m1_rev12 C4). *)
let mint_bounded (t : t) ?(included = []) ?(policy : (Cbor.t list * int64 option * int64 option) option)
    ~(caller_cap : Model.entity option) ~(req_grants : (Cbor.t list, outcome) result)
    ?(req_ttl_ms : int64 option) ~(grantee_hash : string) ?parent ?holder () : outcome =
  match req_grants with
  | Error refusal -> refusal
  | Ok req_grants ->
  match mint_readability_refusal req_grants with
  | Some refusal -> refusal
  | None ->
  match mint_peers_refusal req_grants with
  | Some refusal -> refusal
  | None ->
  (* core §5.4 (driven at 0.8.4.13): "a capability any of whose `handlers` or `resources`
     scope patterns canonicalizes to NEVER_MATCH MUST be refused -- 400 invalid_path at an
     authoring surface (§6.2 request / delegate)". Include OR exclude, as §5.5's pass reads
     it; never `operations` or `peers`. After the readability 400s (a scope must read before
     a pattern in it can be canonicalized) and BEFORE the subset bound's 403, which is an
     authority answer to a capability that cannot exist.
     BEFORE (until 2026-12-09): a requested `*/x` reached the subset bound and answered 403
     scope_exceeds_authority -- or minted, where the caller's grant covered it (oracle
     d5f4d5cb, capability/request_never_match_pattern_400_invalid_path).
     PLANT P-NM: test/m1_r13.ml. *)
  if Capability.grants_have_never_match ~local_peer:t.local_peer req_grants then
    err 400 "invalid_path" ~message:"a requested handlers or resources pattern canonicalizes to NEVER_MATCH (section 5.4)"
  else
  let bound_cap =
    match holder, parent with
    | None, _ -> Ok caller_cap
    | Some _, None -> Error (err 403 "capability_denied" ~message:"delegate: no parent")
    | Some who, Some ph -> (
        match Capability.resolve included t.store ph with
        | None -> Error (err 403 "capability_denied" ~message:"delegate: the parent does not resolve")
        | Some par when not (String.equal par.Model.typ "system/capability/token" && Model.bytes_field par "grantee" = Some who) ->
            Error (err 403 "capability_denied" ~message:"delegate: the caller does not hold the parent")
        | Some par -> Ok (Some par))
  in
  match bound_cap with
  | Error refusal -> refusal
  | Ok caller_cap ->
  let created = now_ms () in
  (* core 0.8.4.18 §6.2 request step 2a, *Mints at a caller's request* rule 4 (-N): `request`
     is judged as a delegation from the presented capability ([Capability.mint_caveats] over
     its chain, the token in the child's place). A denial is 403 capability_denied BEFORE step
     3's scope bound -- unless the ask's grants are empty, which pass nothing on (the token
     then carries depth 0). `delegate` ([?holder]) is §5.5's link, bounded by its parent, and
     not a mint under this rule. BEFORE (until 2026-12-21): the caveats bound only a
     delegation link, so a holder under no_delegation minted a fresh root through `request`.
     PLANT P-N-REQ: drop the refusal -> test/m1_n.ml "N R" deny + ORDER rows red (2), and the
     oracle's caveat_mint_request_under_no_delegation_refused. *)
  let carry =
    match holder, caller_cap with
    | None, Some cap -> Some (presented_carry t ~included cap ~created)
    | _ -> None
  in
  match carry with
  | Some c when c.Capability.denied && req_grants <> [] ->
      err 403 "capability_denied" ~message:"request: a delegation caveat of the presented chain forbids the mint (section 6.2 rule 4)"
  | _ ->
  let bounded =
    (match caller_cap with None -> false | Some cap -> within_caller t ~included cap req_grants)
    && (match policy with None -> true | Some (entry_grants, _, _) ->
        (* an unreadable stored grant bounds nothing (it covers no request), as on a token *)
        within_grants t (List.filter_map (fun g -> if Capability.grant_readable g then Some (Capability.parse_grant g) else None) entry_grants) req_grants)
  in
  if not bounded then err 403 "scope_exceeds_authority"
  else begin
    (* §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). Sample created_at ONCE
       and convert the duration terms against that same instant.

       This is NOT an authorization decision: an over-long ttl_ms from a bounded
       caller MINTS a clamped token and returns 200 — "rejecting it is
       non-conformant" (§5.6). The bound exists because [request] mints a ROOT
       token (parent: null), so §5.6's parent-child attenuation never reaches it;
       without the clamp, temporal attenuation is the one dimension a requester
       could escape and policy withdrawal would have no bounded latency. *)
    let parent_expiry =
      match parent with
      | None -> None
      (* D8: the parent resolves through the REQUEST'S VIEW (`included`, then durable
         state) -- carriage persists nothing, so the store alone no longer holds it. *)
      | Some ph -> Option.bind (Capability.resolve included t.store ph) (fun pe -> Model.uint_field pe "expires_at")
    in
    let caller_expiry = Option.bind caller_cap (fun c -> Model.uint_field c "expires_at") in
    let req_expiry = Option.bind req_ttl_ms (fun ttl -> Capability.add_ttl created ttl) in
    let entry_expiry = Option.bind (Option.bind policy (fun (_, ttl, _) -> ttl)) (fun ttl -> Capability.add_ttl created ttl) in
    (* Revision 14 S-15: "its token's expires_at is no later than the entry's" -- the
       absolute bound configure set from the entry's caller. *)
    let entry_bound = Option.bind policy (fun (_, _, e) -> e) in
    (* core 0.8.4.18 request step 4's fourth term: created_at + rule 4's least
       max_delegation_ttl in force; one that is not representable drops out (§5.6 rule 3). *)
    let caveat_expiry = Option.bind (Option.bind carry (fun c -> c.Capability.ttl)) (Capability.add_ttl created) in
    let expires_at = Capability.min_defined [ parent_expiry; caller_expiry; entry_expiry; entry_bound; req_expiry; caveat_expiry ] in
    (* -A R8 (§6.2 *Mints at a caller's request* rule 2, which binds `request` too): a root
       whose expires_at would not be later than its created_at -- ttl_ms 0, or a presented
       capability already past -- is refused 403 capability_expired, and nothing is stored;
       a peer never stores a grant that is already empty. `delegate` (a [?parent]) is
       §5.5's attenuation of an unrecorded child and is not named by the rule.
       BEFORE (until 2026-12-07): `request` minted and recorded the empty root, 200.
       PLANT: drop this arm -> m1_roundf "R8" rows red. *)
    match expires_at with
    | Some e when parent = None && Int64.unsigned_compare e created <= 0 ->
        err 403 "capability_expired" ~message:"request: the minted interval is empty"
    | _ ->
    let max_delegation_depth = Option.bind carry (fun c -> c.Capability.depth) in
    let token, sgn = mint_token t ~grantee_hash ?parent ~created_at:created ?expires_at ?max_delegation_depth ~grants:req_grants () in
    let grant_result =
      Model.make ~typ:"system/capability/grant" (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes token.hash) ])
    in
    ok grant_result
      ~included:[ (token.hash, token); (t.identity.identity_hash, t.identity.peer_entity); (sgn.hash, sgn) ]
  end

(* Q-R R3 (2026-10-03): `grants` is required and is an array. Absent, or present and
   not an array, is 400 invalid_request at configure / request / delegate -- it was
   read as [] and MINTED an empty token (request, delegate) or STORED an empty policy
   entry (configure), 200. (A grant ELEMENT that is not a map is
   [mint_readability_refusal]'s.) *)
let req_grants_of params : (Cbor.t list, outcome) result =
  match Option.bind params (fun p -> Model.field p "grants") with
  | Some (Cbor.Array l) -> Ok l
  | None -> Error (err 400 "invalid_request" ~message:"grants: absent")
  | Some _ -> Error (err 400 "invalid_request" ~message:"grants: not an array")

(* §5.6: request.ttl_ms is a DURATION term. Absent => no term. A present but
   non-uint value is likewise no term (and the frame carrying it is rejected at
   decode by §6.3 long before here). *)
let req_ttl_of (params : Model.entity option) : int64 option =
  Option.bind params (fun p -> Model.uint_field p "ttl_ms")

(* The constraint keys the handler at [path] (absolute) declares: its stored system/handler's
   `constraint_keys`, text members only; absent or no handler -- none (every built-in's).
   S-13 rev 4 / §5.6 (0.8.3.42): the dispatcher's [check_permission] and the capability
   handler's [check_grant_covers] read the target handler's declaration through this ONE
   function. *)
let handler_constraint_keys (t : t) (path : string) : string list =
  match Option.bind (Store.get_at t.store ~path) (fun he -> Model.field he "constraint_keys") with
  | Some (Cbor.Array l) -> List.filter_map (function Cbor.Text k -> Some k | _ -> None) l
  | _ -> []

(* §6.2 *`revoke` and `configure` are authorized on the path they write* [MUST] (0.8.3.42):
   "the capability handler runs check_grant_covers (§5.2) for the operation on P --
   check_grant_covers("system/capability", operation, {targets: [P]}, caller_capability,
   local_peer_id) -- ... whatever EXECUTE.resource carries; DENY is 403 capability_denied".
   [rel] is P as the text writes it (peer-relative). The granter of the presented
   capability resolves through the request's view ([included], then durable state), as it
   did at these sites before.
   BEFORE (until 2026-12-07, M1 alignment A1): both sites called the near-twin
   [Capability.check_path_permission_in] in the granter's frame, which read no `peers`
   until G1 (core -G, 2026-12-07). After G1 the two agree on every input these concrete
   paths can take (m1_align5's header); the text names this function, so this is it.
   PLANT P-A1: drop the `peers` match in [Capability.grant_covers] -> m1_align5 "A1" rows
   red. *)
let covers_capability_path (t : t) ~included ~(operation : string) ~(rel : string) (cap : Model.entity) : bool =
  Capability.check_grant_covers ~local_peer:t.local_peer ~resolve_fn:(Capability.resolve included t.store)
    ~constraint_keys:(handler_constraint_keys t ("/" ^ t.local_peer ^ "/system/capability"))
    ~handler_path:"system/capability" ~operation
    ~resource_target:(Some (Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text rel ]) ]))
    (Some cap)
  = Capability.Allow

(* core -F F13 (Amendment 3 §12.4, arch's ruling on our F335): "A null caller capability is
   no authority here, as at §5.2: the peer's own withdrawal is a peer-level write (§6.8) or a
   dispatch presenting an authority that covers P." The capability handler runs under ONE
   of two authorities, and which one is decided by WHO CALLED, never by a value:
     - [`Presented cap] -- every dispatch ([capability_handler], the dispatcher's only door):
       [cap] is the caller's presented capability. At `revoke` / `configure` a [None] is NO
       authority: check_grant_covers DENIES a null capability (§5.2), so 403
       capability_denied and nothing is written.
     - [`Own_act] -- the peer's own act (the operator's withdrawal, local configuration,
       seeding), set ONLY by [own_capability_act] below: an administrative entry point no
       request reaches (the dispatcher never calls it) and no handler sub-dispatches through
       (no handler on this peer calls it). It is §12.4's "explicit state, set only at its
       administrative entry", i.e. ROAD (a), the peer-level write, by another name. It writes
       what the peer's own act writes (an entry carrying neither `expires_at` nor
       `minted_under`), still bounded by the capability handler's OWN grant ([own_writes]).
   BEFORE (until 2026-12-07): [~caller_cap:None] at `revoke` / `configure` WAS the peer's own
   act -- "No caller (the peer's own act) is not bounded" -- inferred from the null, so any
   in-process caller reaching the handler with no capability wrote markers and policy.
   PLANT P-F13 (read [`Presented None] as [`Own_act] again) -> m1_k07f "F13" rows red. *)
let rec capability_handler (t : t) ?(included = []) (exec : Model.entity)
    ~(caller_cap : Model.entity option) : outcome =
  capability_handler_as t ~included exec ~authority:(`Presented caller_cap)

(* The peer's own revoke / configure (road (a), above). Never reached from [dispatch]. *)
and own_capability_act (t : t) ?(included = []) (exec : Model.entity) : outcome =
  capability_handler_as t ~included exec ~authority:`Own_act

and capability_handler_as (t : t) ~included (exec : Model.entity)
    ~(authority : [ `Presented of Model.entity option | `Own_act ]) : outcome =
  (* what `request` / `delegate` read, unchanged: the presented capability, or none *)
  let caller_cap = match authority with `Presented c -> c | `Own_act -> None in
  let own_act = (match authority with `Own_act -> true | `Presented _ -> false) in
  let op = Option.value ~default:"" (Model.text_field exec "operation") in
  let params = entity_field exec "params" in
  let author = Model.bytes_field exec "author" in
  match op with
  | "request" -> (
      match author with
      | None -> err 403 "capability_denied"
      | Some grantee_hash ->
          (* F1: the entry matched for the caller's identity -- the handshake's matcher.
             The Base58 form is read off the author's system/peer through the request's
             view (verify_request already resolved it to check the signature). *)
          let remote_peer_id = Option.bind (Capability.resolve included t.store grantee_hash) Identity.peer_id_of in
          let policy =
            Option.map (matched_entry_bound t) (matched_policy_entry t ~remote_hash:grantee_hash ~remote_peer_id)
          in
          mint_bounded t ~included ?policy ~caller_cap ~req_grants:(req_grants_of params)
            ?req_ttl_ms:(req_ttl_of params) ~grantee_hash ())
  | "delegate" -> (
      (* parent MUST be present and non-zero (v7.62 §9), checked before the
         same-peer gate so a malformed delegate is a 400 not a 501. *)
      match Option.bind params (fun p -> Model.bytes_field p "parent") with
      | None -> err 400 "unexpected_params" ~message:"delegate: parent required"
      | Some ph when is_zero_hash ph -> err 400 "unexpected_params" ~message:"delegate: zero parent"
      | Some ph ->
          (* delegate is same-peer-only in v1 (closeout F1) — a remote caller
             (author != local identity) MUST receive 501, not 403. *)
          if author <> Some t.identity.identity_hash then
            err 501 "unsupported_operation" ~message:"delegate: same-peer-only in v1"
          else (
            match author with
            | None -> err 403 "capability_denied"
            | Some grantee_hash ->
                mint_bounded t ~included ~caller_cap ~req_grants:(req_grants_of params)
                  ?req_ttl_ms:(req_ttl_of params) ~grantee_hash ~parent:ph ~holder:grantee_hash ()))
  | "revoke" -> (
      match Option.bind params (fun p -> Model.bytes_field p "token") with
      | None -> err 400 "unexpected_params" ~message:"revoke: missing token"
      (* -C Am. 5 row 59 (ruled 2026-12-09, built ahead of its fold): ZERO_HASH is never a
         content hash, so it names no token: 400 invalid_params.
         BEFORE (until 2026-12-09): ZERO_HASH answered 400 unexpected_params. *)
      | Some token_h when String.equal token_h Capability.zero_hash -> err 400 "invalid_params" ~message:"revoke: zero token"
      (* core §1.2 ZERO_HASH ("no other byte string is the zero hash; judged as any other
         system/hash at that site") and §5.2 (`params.data` is the handler's to judge):
         `h''`, `h'00'`, 32 and 34 zero bytes are not the zero hash, and a `token` that does
         not decode -- or decodes under the format this peer runs at the wrong width -- fails
         revoke-request's input type: 400 invalid_params. A well-formed hash no token has
         still writes its marker, 200; one under a format this peer does not run is not
         judged here (it names nothing this peer can hold).
         BEFORE (until 2026-12-09): [is_zero_hash] read EVERY all-zero byte string as the
         zero hash, 400 unexpected_params (oracle d5f4d5cb,
         capability/revoke_token_other_zero_spellings_400_invalid_params).
         PLANT P-RZ: test/m1_r13.ml. *)
      | Some token_h
        when (match Capability.classify_hash token_h with
              | Capability.H_malformed | Capability.H_wrong_width -> true
              | _ -> false) ->
          err 400 "invalid_params" ~message:"revoke: the token does not decode as a system/hash"
      (* Authorization is the ordinary check, already run by the dispatcher: the
         caller's presented capability covers system/capability:revoke on the target
         (landed section 6.2: "no carve-out, no granter-identity check"). D2 deletes case
         (b) -- a granter on the chain revoking with no such capability.
         KEPT: a marker already bound is never overwritten (a repeat revoke answers 200
         and changes nothing); the check and the write are ONE store step
         ([Store.bind_unless]), so two racing revokes cannot both pass an exists-check. *)
      (* Revision 13/14 S-7: "revoke's resource is the marker it writes,
         system/capability/revocations/{hex(target)}, so a grant's resources bound what it
         may revoke as they bound every other write" -- the caller's grant entry covering
         system/capability:revoke must also cover that path, read in its granter's frame
         (section 5.5a); else 403 capability_denied. 0.8.3.42 names the function:
         check_grant_covers ([covers_capability_path]). The peer's own act ([`Own_act]) is not
         bounded; a NULL presented capability is no authority (-F F13). The marker is the landed {token, reason?, revoked_at}: revision 13
         section 0.4 withdrew its expires_at ("a marker is a write revoke's authority
         caused, and it is kept, as landed"), so nothing discards one by age. *)
      | Some token_h -> (
          let mpath = Capability.revocation_marker_path ~local_peer:t.local_peer token_h in
          let covered =
            own_act
            || match caller_cap with
               | None -> false   (* -F F13: a null capability is no authority *)
               | Some cap ->
                   covers_capability_path t ~included ~operation:"revoke"
                     ~rel:("system/capability/revocations/" ^ Model.hex token_h) cap
          in
          if not covered then err 403 "capability_denied" ~message:"revoke: the grant does not cover the marker path"
          else
            match own_writes t ~pattern:"system/capability" [ mpath ] with
            | Some refusal -> refusal
            | None ->
                let marker =
                  Model.make ~typ:"system/capability/revocation"
                    (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes token_h); (Cbor.Text "revoked_at", Cbor.Uint (now_ms ())) ])
                in
                let is_marker (e : Model.entity) =
                  String.equal e.Model.typ "system/capability/revocation" && Model.bytes_field e "token" = Some token_h
                in
                ignore (Store.bind_unless t.store ~keep:is_marker ~path:mpath marker);
                ok Wire.empty_params))
  | "configure" -> (
      let configure_covers pp =
        own_act
        || match caller_cap with
           | None -> false   (* -F F13: a null capability is no authority *)
           | Some cap -> covers_capability_path t ~included ~operation:"configure" ~rel:("system/capability/policy/" ^ pp) cap
      in
      let configure_entry pp =
        match params with
        (* §3.6 rule 1 (0.8.3.21; P-2 of the post-0.8.3.23 proposal): the entry's grants
           are stored policy -- readable in every dimension, and carrying only peer-ids. *)
        (* Q-R R3: `grants` absent or not an array is refused first. *)
        | Some p -> (
            match req_grants_of (Some p) with
            | Error refusal -> refusal
            | Ok gs -> (
                match mint_readability_refusal gs with
                | Some refusal -> refusal
                | None -> (
                    match mint_peers_refusal gs with
                    | Some refusal -> refusal
                    (* -41-C F2 (DRAFT 3, a NEW MUST): `configure` is authorized on the path
                       it writes, policy/{peer_pattern} AS WRITTEN once classification
                       (below, the caller) has decided its form, whatever `resource` names --
                       by the same predicate `revoke` applies to its marker path
                       ([covers_capability_path]: §5.2 check_grant_covers, as §6.2 names it).
                       After classification's 400s, before scope_exceeds_authority. The peer's
                       own act ([`Own_act]) is not bounded; a NULL presented capability is no
                       authority (-F F13): 403 capability_denied, nothing written. BEFORE (until 2026-12-01): only
                       the operation was checked (by the dispatcher, on `resource`), so a
                       grant for one entry could write any peer's, `default` included.
                       PLANT P-F2: drop this arm -> m1_d41 "F2" rows red. *)
                    | None when not (configure_covers pp) ->
                        err 403 "capability_denied" ~message:"configure: the grant does not cover the policy entry it writes"
                    (* core 0.8.4.18 §6.2 configure *Order* and rule 4 (-N): after the path
                       check, before scope_exceeds_authority, a configure whose presented
                       chain denies the mint is 403 capability_denied, nothing written --
                       unless its grants are empty (the withdrawal form passes nothing on).
                       The entry is NOT clamped: it is held by no one; each token minted from
                       it is, at the handshake ([handshake_carry]).
                       PLANT P-N-CFG: drop this arm -> the oracle's
                       caveat_mint_configure_under_no_delegation_refused red (measured 2026-12-21). *)
                    | None when gs <> [] && (match caller_cap with
                                             | Some cap -> (presented_carry t ~included cap ~created:(now_ms ())).Capability.denied
                                             | None -> false) ->
                        err 403 "capability_denied" ~message:"configure: a delegation caveat of the presented chain forbids the mint (section 6.2 rule 4)"
                    (* S-15 (revision 11): the entry's grants are a subset of the caller's
                       PRESENTED capability, by request's subset test -- else 403
                       scope_exceeds_authority. Empty grants stay valid (CAP-2). No caller
                       (the peer's own act -- bootstrap, local configuration) is not
                       bounded. Raw tree:put on policy/ is NOT bounded this way: write
                       authority over that subtree is authority over everything an entry
                       there can grant (the analysis, section 3). *)
                    | None when (match caller_cap with Some cap -> not (within_caller t ~included cap gs) | None -> false) ->
                        err 403 "scope_exceeds_authority"
                    (* §6.2 "Mints at a caller's request" rule 2 (0.8.3.26): the entry
                       carries the caller's expires_at; one not later than the mint time is
                       an entry already empty -- refused 403 capability_expired, nothing
                       written. *)
                    | None when (match Option.bind caller_cap (fun cap -> Model.uint_field cap "expires_at") with
                                 | Some e -> Int64.unsigned_compare e (now_ms ()) <= 0
                                 | None -> false) ->
                        err 403 "capability_expired" ~message:"configure: the entry would be empty (expires_at not after the mint time)"
                    | None -> (
                        (* Revision 14 S-15 rules 2 and 3: the entry carries the caller's
                           token's expires_at (none if it has none) and the token's content
                           hash as `minted_under` (B C-10; was `parent`), both set HERE -- whatever the caller supplied for
                           either is dropped. An entry the peer writes itself (no caller)
                           carries neither. B5: the token's chain is persisted (S-10) so the
                           reader can resolve `parent` later. *)
                        let path = "/" ^ t.local_peer ^ "/system/capability/policy/" ^ pp in
                        let kept = match p.Model.data with
                          | Cbor.Map kvs ->
                              List.filter (fun (k, _) -> k <> Cbor.Text "expires_at" && k <> Cbor.Text "parent" && k <> Cbor.Text "minted_under") kvs
                          | _ -> []
                        in
                        let bound =
                          match caller_cap with
                          | None -> []
                          | Some cap ->
                              (match Model.uint_field cap "expires_at" with Some e -> [ (Cbor.Text "expires_at", Cbor.Uint e) ] | None -> [])
                              @ [ (Cbor.Text "minted_under", Cbor.Bytes cap.Model.hash) ]
                        in
                        let entry = Model.make ~typ:p.Model.typ (Cbor.Map (kept @ bound)) in
                        let persist = match caller_cap with Some cap -> authority_to_persist t ~included cap | None -> ([], []) in
                        match own_writes t ~pattern:"system/capability" [ path ] with
                        | Some refusal -> refusal
                        | None ->
                            retain_authority t persist ~owner:entry;
                            Store.bind t.store ~path entry;
                            keep_authority_sigs t persist;
                            ok Wire.empty_params))))
        | None -> err 400 "unexpected_params"
      in
      (* §6.2 configure, CLASSIFICATION ORDER (post-0.8.3.24 proposal rev 1, X-7 -- the
         first that applies decides):
           1. the literal `default`                         -> the default entry;
           2. is_canonical_peer_id(p) (§5.2)                -> the Base58 form;
           3. non-empty, every char a lowercase hex digit   -> the hex form if it is `00`
              followed by 64 hex digits, else 400 invalid_request;
           4. decode_peer_id(p) (§7.4) decodes              -> 400 unsupported_key_type;
           5. anything else                                 -> 400 invalid_request.
         The hex form is `00` + 64 lowercase hex -- 66 chars on EVERY home, whatever
         the active content_hash_format, because the identity entity is authored under
         the floor on every connection (§4.5a item 1a; X-1). §5.4's is_peer_id 46-char
         path-segment floor is NOT used here (X-7): a 44-char Base58(01 00 || 31 B)
         decodes and is step 4.
         UNTIL X-7 this asked is_peer_id first and the hex test was "66 lowercase hex
         chars" with no `00` prefix (V-5 sized it by the active format), so "01"+64 hex
         was stored, a 44-char decoding value was invalid_request, and "1"x46 (all hex
         digits, and it decodes) was unsupported_key_type.
         PLANTS: X1p any 66-char lowercase hex; X7p1 step 4 before step 3; X7p2 the
         is_peer_id floor back ahead of step 4. *)
      match Option.bind params (fun p -> Model.text_field p "peer_pattern") with
      | None -> err 400 "unexpected_params" ~message:"configure: missing peer_pattern"
      | Some pp ->
          let lower_hex =
            pp <> "" && String.for_all (fun c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) pp
          in
          let floor_hex = lower_hex && String.length pp = 66 && String.sub pp 0 2 = "00" in
          if String.equal pp "default" then configure_entry pp
          else if Capability.is_canonical_peer_id pp then configure_entry pp
          else if lower_hex then
            (if floor_hex then configure_entry pp
             else err 400 "invalid_request" ~message:("peer_pattern: a hex form is 00 + 64 lowercase hex digits: " ^ pp))
          else if decode_peer_id pp <> None then
            err 400 "unsupported_key_type" ~message:("peer_pattern: " ^ pp)
          else err 400 "invalid_request" ~message:("peer_pattern is none of section 6.2's three forms: " ^ pp))
  | other -> err 501 "unsupported_operation" ~message:("capability: " ^ other)

(* ── handlers handler (§6.2 / §6.13(a)) — register/unregister ──────────────── *)

(* Derive the install pattern from effective_targets(EXECUTE.resource, local_peer_id)[0]
   (§6.2: "read as `effective_targets(EXECUTE.resource, local_peer_id)[0]`", and "never
   from `EXECUTE.resource.targets[0]`"), canonicalized, so `system/handler/x`,
   `/{local}/system/handler/x` and `entity://{local}/system/handler/x` name one pattern. A
   target in another peer's namespace installs nothing here. §6.2's cardinality, from the
   effective list: zero -> 400 path_required, more than one -> 400 ambiguous_resource, a
   single pattern target -> 400 malformed_resource. BEFORE (until 2026-11-05): zero and many
   both answered ambiguous_resource and a pattern target installed at 200 (go b66e7eb's
   register_cardinality rows, which run outside --profile core).
   PLANT P6: back to one [| _ -> ambiguous_resource] arm -> test/m1_kc15.ml "KC19" rows red.
   BEFORE (until 2026-11-03): a raw `system/handler/` prefix test on targets[0] as sent,
   so the absolute and URI spellings of the local path answered 400 invalid_resource, and
   a caller-excluded first target was still read (go 06dc70d's C DRAFT 10 register row is
   the first to send the absolute form).
   PLANT P5: back to the raw prefix test -> test/m1_kc15.ml "KC15 PATTERN" rows red. *)
let register_pattern ~(local_peer : string) (exec : Model.entity) : (string, outcome) result =
  match Capability.effective_targets ~local_peer exec with
  | [], _ | _, false -> Error (err 400 "path_required" ~message:"register/unregister require a resource target")
  | [ target ], true when is_pattern_path target || (target <> "" && target.[String.length target - 1] = '/') ->
      (* -E E7: a trailing `/` names a listing, never a binding (§3.3, §1.4).
         BEFORE (until 2026-12-07): only the pattern case was refused. *)
      Error (err 400 "malformed_resource" ~message:target)
  | [ target ], true ->
      let prefix = "/" ^ local_peer ^ "/system/handler/" in
      let target = Capability.canonicalize ~local_peer target in
      if not (Capability.starts_with ~prefix target) || String.length target = String.length prefix then
        Error (err 400 "invalid_resource" ~message:"resource target MUST be system/handler/{pattern}")
      else Ok (String.sub target (String.length prefix) (String.length target - String.length prefix))
  | _ -> Error (err 400 "ambiguous_resource" ~message:"register/unregister require exactly one resource target")

(* §6.2: user-installed handlers MUST NOT register at system/* paths. *)
let is_reserved_system_pattern (pattern : string) : bool =
  String.equal pattern "system" || Capability.starts_with ~prefix:"system/" pattern

(* register (§6.2 / §6.13(a)): the five normative writes. A 501 stub is non-conformant.

   core -F F17 (PROPOSAL-POST-0.8.4-F-A Amendment 5 §14.4): "a `register` mints under the
   authority its access runs under, never under a null read as the peer's own".
     presented = authority_of_this_access(request, ctx)
     own_act   = ctx.peer_own_act
     if not own_act and presented is null: return error(403, "capability_denied")
   [~authority] is WHO CALLED, never a value:
     - [`Presented cap] -- a register serving a caller's request ([handlers_handler], the
       dispatcher's door): [cap] is the principal's capability, which bounds the grant
       (rule 1, else 403 scope_exceeds_authority), sets its `expires_at` (rule 2) and is its
       `minted_under` (rule 3). [`Presented None] is NO authority: 403 capability_denied,
       nothing written.
     - [`Handler_grant g] -- a handler registering on its OWN behalf ([handler_own_act]): §6.8's
       table names "the executing handler's own grant" as the authority of such an access, so
       [g] (its validated grant) is [presented]: the requested grant must be within it, its
       `expires_at` and content hash are the grant's `expires_at` and `minted_under`, by the
       same rules as a caller's capability.
     - [`Own_act] -- the peer's own act (startup, local configuration; [own_handler_act]): no
       bound, no `minted_under`, no `expires_at`. "They are an explicit state of the dispatch,
       never a null capability (§5.2)." No bootstrap or peer-internal code reaches register
       today ([create] binds its built-ins directly); one that does goes through
       [own_handler_act].
   BEFORE (until 2026-12-07): [?caller_cap] = [None] WAS the peer's own act, inferred from the
   null -- any in-process caller reaching register with no capability installed a handler with
   whatever unbounded, unlinked grant it asked for (§14.4: "authority to install a handler at
   a pattern becomes authority to grant anything").
   PLANTS: P-F17n ([`Presented None] read as the own act again) -> m1_k07i "F-17 null" rows
   red; P-F17h ([`Handler_grant] read as the own act: unbounded, unlinked) -> m1_k07i "F-17"
   rows red; P-F17o (the own act refused as no authority: the null test keyed on the value,
   not the state) -> m1_k07i "F-17 control" rows and m1_k07f K9 rows red. *)
let register (t : t) ~(authority : [ `Presented of Model.entity option | `Handler_grant of Model.entity | `Own_act ])
    ?(included = []) (exec : Model.entity) : outcome =
  let presented, own_act, included =
    match authority with
    | `Presented c -> (c, false, included)
    (* the handler's grant is the local peer's, resolved from durable state, never [included] *)
    | `Handler_grant g -> (Some g, false, [])
    | `Own_act -> (None, true, [])
  in
  match register_pattern ~local_peer:t.local_peer exec with
  | Error e -> e
  | Ok pattern when is_reserved_system_pattern pattern ->
      err 403 "forbidden_pattern"
        (* ASCII-ONLY IN A WIRE-VISIBLE STRING (AGENTS.md, ratified on two
           independent crashes). A "§" in an error `message` is CBOR-text-encoded
           and sent; Oz's compiled string constant was corrupted by one and Io's
           own UTF-8 validator rejected byte-correct UTF-8, killing the process
           and cascading 104 FAILs. The citation stays, spelled "section", and
           "§" stays in comments, which are never encoded. *)
        ~message:("section 6.2: user-installed handlers MUST NOT register at system/* paths: " ^ pattern)
  | Ok pattern -> (
      match entity_field exec "params" with
      | None -> err 400 "unexpected_params" ~message:"register: missing params"
      | Some req when not (String.equal req.typ "system/handler/register-request") ->
          err 400 "unexpected_params" ~message:("register expects register-request, got " ^ req.typ)
      (* -41-C F4 (§3.12, "Resource carries the install path"): the pattern is the
         resource's ([register_pattern]); a PRESENT `manifest.pattern` that differs from it
         by BYTE inequality (DRAFT 2: a descriptive copy compared with the value it copies)
         is 400 manifest_pattern_mismatch, and nothing is installed. Absent or null (§1.3)
         is not compared. BEFORE (until 2026-12-01): a differing manifest.pattern was
         ignored. PLANT P-F4: drop this arm -> m1_d41 "F4" rows red. *)
      | Some req
        when (match Option.bind (Model.field req "manifest") (fun m -> Model.map_get m "pattern") with
              | None | Some Cbor.Null -> false
              | Some v -> v <> Cbor.Text pattern) ->
          err 400 "manifest_pattern_mismatch" ~message:"register: manifest.pattern differs from the resource's pattern"
      | Some req ->
          let manifest = match Model.field req "manifest" with Some m -> m | None -> Cbor.Map [] in
          let name = match Model.map_get manifest "name" with Some (Cbor.Text s) -> s | _ -> pattern in
          let operations = match Model.map_get manifest "operations" with Some o -> o | None -> Cbor.Map [] in
          let expression_path = match Model.map_get manifest "expression_path" with Some (Cbor.Text s) -> Some s | _ -> None in
          let internal_scope = Model.map_get manifest "internal_scope" in
          let max_scope =
            match Model.map_get manifest "max_scope" with Some (Cbor.Array _ as m) -> Some m | _ -> None
          in
          (* Grant scope = requested_scope ?? internal_scope ?? [] (revision 14 S-15: the
             default self-grant is DELETED, for every handler, the peer's own included).
             ABSENT falls through; an explicit [] is KEPT ("MAY be empty -- a valid
             scoping"); a handler declaring nothing is the landed pure-functional handler.
             S-15 rule 1: the grant a caller's registration mints is a subset of the
             caller's PRESENTED capability, by request's subset test -- else 403
             scope_exceeds_authority, with nothing written. *)
          let grant_scope =
            match Model.field req "requested_scope", internal_scope with
            | Some (Cbor.Array l), _ -> l
            | _, Some (Cbor.Array l) -> l
            | _ -> []
          in
          (* §6.2 "Mints at a caller's request" rule 2 (0.8.3.26): the grant's expires_at
             is the presented capability's; a mint whose expires_at would not be later
             than its created_at (the mint time, sampled once here) is refused 403
             capability_expired -- "a peer never stores a grant that is already empty". *)
          let created = now_ms () in
          (* core 0.8.4.18 register (rule 4, -N): carried = mint_caveats(chain_of(presented),
             now()). chain_of is the request's chain for a caller's capability; for a handler
             registering on its own behalf, its grant followed by the chain its `minted_under`
             names (a hop is a holder). The grant is clamped within the carried ttl (rules 2
             and 4) and carries no depth caveat: the text's grant has none.
             PLANT P-N-REG: drop the ttl term -> the oracle's
             caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry red (measured 2026-12-21). *)
          let carried =
            match authority with
            | `Presented (Some cap) -> Some (presented_carry t ~included cap ~created)
            | `Handler_grant g -> (
                (* [stored_mint_chain]: the grant, then every hop, `minted_under` at each. A chain
                   that cannot be read bounds as a denial. *)
                match stored_mint_chain t g with
                | Some chain -> Some (Capability.mint_caveats ~f:created ~created_at:created chain)
                | None -> Some { Capability.denied = true; ttl = None; depth = Some 0L })
            | _ -> None
          in
          let clamp =
            Capability.min_defined
              [ Option.bind presented (fun c -> Model.uint_field c "expires_at");
                Option.bind (Option.bind carried (fun c -> c.Capability.ttl)) (Capability.add_ttl created) ]
          in
          match presented with
          (* -F F17: a mint at no authority -- neither the peer's own act nor a principal *)
          | None when not own_act ->
              err 403 "capability_denied" ~message:("register: no authority (a null capability is not the peer's own act): " ^ pattern)
          (* core 0.8.4.18 rule 4 (-N): a denying chain refuses the grant unless its scope is
             empty, 403 capability_denied, before rule 1 and before the first write.
             PLANT P-N-REGD: drop this arm -> test/m1_n.ml "N G" deny rows red (no oracle row drives it). *)
          | Some _ when grant_scope <> [] && (match carried with Some c -> c.Capability.denied | None -> false) ->
              err 403 "capability_denied" ~message:("register: a delegation caveat of the presented chain forbids the grant (section 6.2 rule 4): " ^ pattern)
          | Some cap when not (within_caller t ~included cap grant_scope) ->
              err 403 "scope_exceeds_authority" ~message:("register: the handler's grant exceeds the caller's capability: " ^ pattern)
          | Some _ when (match clamp with Some e -> Int64.unsigned_compare e created <= 0 | None -> false) ->
              err 403 "capability_expired" ~message:("register: the grant would be empty (expires_at not after created_at): " ^ pattern)
          | _ ->
          let interface_rel = "system/handler/" ^ pattern in
          let abs rel = "/" ^ t.local_peer ^ "/" ^ rel in
          (* core 0.8.4.13 §3.7 / §6.2 process_registration (-J): `expression` is
             bound_hash(manifest.data.expression_path) -- the content hash of the expression
             bound at `expression_path` WHEN REGISTER RAN, read at the path dispatch reads
             ([entity_native_dispatch]: [Capability.canonicalize] in the local frame);
             "absent when expression_path is absent or was unbound". Dispatch runs only
             that expression (§6.1 step 2). BEFORE (until 2026-12-09): not recorded, and
             dispatch evaluated whatever the path held at dispatch time. *)
          let expression =
            Option.bind expression_path (fun ep ->
                Store.hash_at t.store ~path:(Capability.canonicalize ~local_peer:t.local_peer ep))
          in
          (* (1) handler manifest (dispatch target) at the pattern path. *)
          let handler_e =
            Model.make ~typ:"system/handler"
              (Cbor.Map
                 ((Cbor.Text "interface", Cbor.Text interface_rel)
                  :: (match expression_path with Some p -> [ (Cbor.Text "expression_path", Cbor.Text p) ] | None -> [])
                  @ (match expression with Some e -> [ (Cbor.Text "expression", Cbor.Bytes e) ] | None -> [])
                  @ (match internal_scope with Some s -> [ (Cbor.Text "internal_scope", s) ] | None -> [])
                  (* max_scope is the handler's SERVE BOUND (§6.3, 0.8.3.2): it must
                     survive onto the handler entity or serve_bound cannot see it. It
                     was declared in the type floor and carried nowhere until
                     2026-10-01. *)
                  @ (match max_scope with Some m -> [ (Cbor.Text "max_scope", m) ] | None -> [])
                  (* constraint_keys (S-13 rev 4): the constraint keys the handler
                     enforces, read by the dispatcher from THIS entity. Carried as
                     declared; the dispatcher reads only its text members. *)
                  @ (match Model.map_get manifest "constraint_keys" with
                     | Some (Cbor.Array _ as k) -> [ (Cbor.Text "constraint_keys", k) ]
                     | _ -> [])))
          in
          (* (3) the self-issued, signed handler grant. Revision 14 S-15 rules 2 and 3: a
             grant minted because a caller asked carries the caller's token's expires_at
             (none if it has none) and the token's content hash as `minted_under` (B C-10:
             the rename, so `parent` keeps §5.5's meaning only), both set by the peer; the
             peer's own registrations carry neither. *)
          let expires_at = if own_act then None else clamp in
          let minted_under = Option.map (fun (c : Model.entity) -> c.Model.hash) presented in
          (* §6.2 register, step 3 (0.8.3.27; the grant-scope condition 0.8.3.29):
               no_grant_scope = (requested_scope is absent or empty)
                                and (internal_scope is absent or empty)
               if presented is null and no_grant_scope and expression_path is absent:
                 grant = absent      ; writes 3 and 4 do not occur [MUST]
             "Absent" includes null (§1.3). A register at a caller's request always writes
             the grant (its `minted_under` is the only link back to the authorizing token),
             and so does a handler with an `expression_path`.
             BEFORE (until 2026-12-07, our drift 3): the peer's own register of a compiled,
             no-scope handler minted, stored and signed an EMPTY grant.
             PLANT P-K9 (always mint) -> m1_k07f "K9" rows red.
             -F F17: `presented is null` reads `own_act` -- the rule keys on the peer's own
             act, never on the absence of a capability (a handler's own register always has
             its grant as [presented], and a null that is not the own act was refused above).
             BEFORE (until 2026-12-07): keyed on [caller_cap = None]. *)
          let empty_or_absent = function None | Some Cbor.Null | Some (Cbor.Array []) -> true | Some _ -> false in
          let no_grant_scope = empty_or_absent (Model.field req "requested_scope") && empty_or_absent internal_scope in
          let grant_absent =
            own_act && no_grant_scope
            && (match Model.map_get manifest "expression_path" with None | Some Cbor.Null -> true | Some _ -> false)
          in
          let minted =
            if grant_absent then None
            else Some (mint_token t ~grantee_hash:t.identity.identity_hash ?minted_under ~created_at:created ?expires_at ~grants:grant_scope ())
          in
          let types =
            match Model.field req "types" with
            | Some (Cbor.Map kvs) -> List.filter_map (fun (k, v) -> match k with Cbor.Text tn -> Some (tn, v) | _ -> None) kvs
            | _ -> []
          in
          (* B5 (S-10): the presented capability's chain (retained) and each link's verified
             signature kept with its granter's identity, so `minted_under` resolves when the
             grant is read later. The grant's own signature is NOT in this write set: it is
             kept through [keep_verified] once the grant is bound (C DRAFT 7 item 3c). *)
          let persist = match presented with Some cap -> authority_to_persist t ~included cap | None -> ([], []) in
          let paths =
            [ abs pattern; abs interface_rel ]
            @ (if minted = None then [] else [ abs ("system/capability/grants/" ^ pattern) ])
            @ List.map (fun (tn, _) -> abs ("system/type/" ^ tn)) types
          in
          match own_writes t ~pattern:"system/handler" paths with
          | Some refusal -> refusal
          | None ->
          (* C DRAFT 10 item 3c: the chain is retained against the grant (3), whose binding is
             the authority it serves; its signatures are kept once the grant is bound. *)
          Option.iter (fun (token, _) -> retain_authority t persist ~owner:token) minted;
          Store.bind t.store ~path:(abs pattern) handler_e;
          (* (2) associated types at system/type/{type_name}. *)
          List.iter (fun (tn, v) -> Store.bind t.store ~path:(abs ("system/type/" ^ tn)) (Model.make ~typ:"system/type" v)) types;
          (* (3) the grant + (4) its signature at the §3.5 pointer, kept through keep once
             the grant is bound (held). BEFORE (DRAFT 5): bound directly at the pointer
             under the handler's /*/system/signature/* grant. *)
          (match minted with
           | Some (token, sgn) ->
               Store.bind t.store ~path:(abs ("system/capability/grants/" ^ pattern)) token;
               keep_authority_sigs t persist;
               ignore (keep_verified t ~sigm:sgn.Model.data ~idm:t.identity.Identity.peer_entity.Model.data)
           | None -> ());
          (* (5) handler interface entity (discovery index). *)
          let iface_e =
            Model.make ~typ:"system/handler/interface"
              (Cbor.Map [ (Cbor.Text "pattern", Cbor.Text pattern); (Cbor.Text "name", Cbor.Text name); (Cbor.Text "operations", operations) ])
          in
          Store.bind t.store ~path:(abs interface_rel) iface_e;
          let result =
            Model.make ~typ:"system/handler/register-result"
              (Cbor.Map
                 ((Cbor.Text "pattern", Cbor.Text pattern)
                  :: match minted with Some (token, _) -> [ (Cbor.Text "grant", token.data) ] | None -> []))
          in
          ok result)

(* unregister (§6.2 / §6.13(a) as rev 5 amends them): unbinds the manifest, the
   interface and the grant at system/capability/grants/{pattern}. It "removes no
   signature" (§6.2 as core proposal C DRAFT 2 item 5 words it). Installed types are left
   in place (A-OC-009).
   §6.2 (0.8.3.26): "A path that holds no system/handler entity answers 404
   not_registered and nothing is unbound: unregister never removes a revocation marker
   or a policy entry." The pattern path is read first; anything but a system/handler
   there -- nothing, a marker, a policy entry -- is 404 and no path is touched. *)
let unregister (t : t) (exec : Model.entity) : outcome =
  match register_pattern ~local_peer:t.local_peer exec with
  | Error e -> e
  | Ok pattern ->
      let abs rel = "/" ^ t.local_peer ^ "/" ^ rel in
      match Store.get_at t.store ~path:(abs pattern) with
      | Some e when String.equal e.Model.typ "system/handler" -> (
      let paths = [ abs ("system/capability/grants/" ^ pattern); abs pattern; abs ("system/handler/" ^ pattern) ] in
      match own_writes t ~pattern:"system/handler" paths with
      | Some refusal -> refusal
      | None ->
          List.iter (fun path -> Store.unbind t.store ~path) paths;
          ok Wire.empty_params)
      | _ -> err 404 "not_registered" ~message:("unregister: no system/handler at " ^ pattern)

let handlers_handler_as (t : t) ~authority ?included (exec : Model.entity) : outcome =
  let op = Option.value ~default:"" (Model.text_field exec "operation") in
  match op with
  | "register" -> register t ~authority ?included exec
  (* -F F17 §14.4: "`unregister` mints nothing, and its authority is §5.2's install-path
     check" -- unchanged, whoever called. *)
  | "unregister" -> unregister t exec
  | other -> err 501 "unsupported_operation" ~message:("handler: " ^ other)

(* The dispatcher's door (and every in-process caller presenting a capability): the
   handlers handler serving a caller's request. [?caller_cap] absent is a NULL capability,
   which is no authority at `register` (-F F17), never the peer's own act. *)
let handlers_handler (t : t) ?caller_cap ?included (exec : Model.entity) : outcome =
  handlers_handler_as t ~authority:(`Presented caller_cap) ?included exec

(* -F F17: the peer's own register / unregister (startup, local configuration) -- the
   explicit own-act state, shaped like [own_capability_act]: an administrative entry point no
   request reaches (the dispatcher never calls it) and no handler sub-dispatches through. *)
let own_handler_act (t : t) (exec : Model.entity) : outcome = handlers_handler_as t ~authority:`Own_act exec

(* -F F17 §14.4: a handler [handler_pattern] registering on its OWN behalf (an autonomous
   in-process sub-dispatch to system/handler, no caller). This peer has no production road
   for it -- no handler body sub-dispatches to system/handler -- so this is that road's ONE
   seat, in-process only, unreachable from the wire (the dispatcher never calls it). §6.8
   names the authority of such an access: "the executing handler's own grant". In order:
     1. the handler HAS a grant: a compiled handler with no grant scope holds none, and its
        absence admits nothing (as [own_tree_access]) -> 403 capability_denied;
     2. that grant is valid, as dispatch validates it ([own_grant_verdict]) -> else 403
        permission_denied (§6.8: a failing grant is a missing grant);
     3. it covers system/handler [operation] at the request's resource -- check_permission's
        loop, the one dispatch runs, in the local frame (the grant is the local peer's) ->
        else 403 capability_denied, nothing written;
     4. register (or unregister) runs under [`Handler_grant g]: bounded by [g], minted under
        it, expiring with it.
   PLANT P-F17h (step 4 run as the own act) -> m1_k07i "F-17" rows red. *)
let handler_own_act (t : t) ~(handler_pattern : string) (exec : Model.entity) : outcome =
  let pattern = strip_local t handler_pattern in
  if own_no_scope t pattern || tree_no_grant_scope t pattern then
    err 403 "capability_denied" ~message:("handler " ^ pattern ^ " declares no scope and holds no grant")
  else
    match own_grant_verdict t pattern with
    | Error refusal -> refusal
    | Ok g ->
        if Capability.check_permission ~local_peer:t.local_peer ~granter_peer:t.local_peer exec g
             ~handler_pattern:"system/handler"
           <> Capability.Allow
        then err 403 "capability_denied" ~message:("own grant of " ^ pattern ^ " does not cover system/handler at the resource")
        else handlers_handler_as t ~authority:(`Handler_grant g) exec

(* ── system/signature:keep (core proposal C DRAFT 5 item 3c, §6.2) ──────────────

   "`keep` stores a signature at its invariant pointer, and stores nothing that does not
   verify [MUST] (0.8.3.31). The fields locate: the pointer and the key are the ones
   `signer` and `target` name. ... `identity` is required, and it is that identity only
   when its `content_hash` equals `signer` and it is exactly {public_key, key_type}
   (§3.5). The handler derives signer_peer_id from `identity` (§7.4) and verifies
   `signature` over `target` under its key (§7.3, strict). It refuses 400
   signature_unverified when `identity` is not the identity `signer` names, when its
   key_type is one the peer cannot verify, or when the bytes do not verify; and 404
   target_not_held when the peer does not hold the entity `target` names. `keep` reads
   nothing from its envelope's `included` ... Otherwise it stores the entity at
   /{signer_peer_id}/system/signature/{hex(target)}, unless that pointer already holds an
   entity that verifies, in which case it changes nothing and answers `stored: false`; in
   both cases it stores `identity` in its content store."

   Wire shape (the reference's type-registry shape): params is a
   system/signature/keep-request entity whose data is {signature: <system/signature DATA
   map>, identity: <system/peer DATA map>} -- both DATA maps, not wrapped entities; the
   result is a system/signature/keep-result {path: text, stored: bool}.

   ADMISSION ORDER -- RULED (C DRAFT 6 item 3c, "It checks in this order, and answers the
   first that fails"); it is the order this peer built provisionally at DRAFT 5: (a) shape
   -> 400 invalid_params; (b) identity is the identity `signer` names -> 400
   signature_unverified; (c) key_type verifiable -> 400 unsupported_key_type; (d) the bytes
   verify -> 400 signature_unverified; then (e) held -> 404 target_not_held. Steps b-f are
   [keep_verified], shared with the peer's own handlers ([keep_authority_sigs], register).

   Authority is on the OPERATION (dispatch's check_permission over handler
   system/signature + operation keep, applied to `resource` = P since 0.8.3.32), and for a
   remote caller ALSO on a system/tree:get of P ([signature_keep] step g, X-2; BEFORE
   (until 2026-11-09): on the operation alone); the pointer write below is the peer's own write
   (§6.8), made under keep's contract, so it goes to the store directly and is gated by
   no path capability -- the handler declares no scope and holds no grant
   ([declares_no_scope]). Lifetime ("a kept signature lasts as long as the peer holds its
   target"): this peer has no garbage collection and removes nothing, so there is nothing
   to do. *)
(* (a) params against keep-request: [Ok (sigm, idm)] -- a system/signature DATA map that
   reads as one (signer, target and signature bytes; any further member -- a leftover
   `algorithm` -- is MUST-ignored) and an identity carrying public_key (bytes) and key_type
   (text) -- or 400 invalid_params. Shared by both roads. *)
let keep_request_of (exec : Model.entity) : (Cbor.t * Cbor.t, outcome) result =
  let invalid why = Error (err 400 "invalid_params" ~message:("keep: " ^ why)) in
  let bytes_member m k = match Model.map_get m k with Some (Cbor.Bytes b) -> Some b | _ -> None in
  match params_of exec with
  | None -> invalid "params is not an entity"
  | Some params when not (String.equal params.Model.typ "system/signature/keep-request") ->
      invalid "params is not a system/signature/keep-request"
  | Some params -> (
      match Model.field params "signature", Model.field params "identity" with
      | None, _ | Some _, None -> invalid "signature and identity are required"
      | Some (Cbor.Map _ as sigm), Some (Cbor.Map _ as idm) -> (
          match bytes_member sigm "signer", bytes_member sigm "target", bytes_member sigm "signature",
                Model.map_get idm "public_key", Model.map_get idm "key_type" with
          | Some _, Some _, Some _, Some (Cbor.Bytes _), Some (Cbor.Text _) -> Ok (sigm, idm)
          | _ -> invalid "signature lacks signer/target/signature bytes, or identity lacks public_key/key_type")
      | _ -> invalid "signature and identity must be maps")

(* The peer's own keep from a keep-request EXECUTE (no dispatch, no caller): step a, then
   [keep_verified]. The in-process seam test/m1_c5.ml and m1_c6.ml drive the own road
   through. *)
let signature_keep_own (t : t) (exec : Model.entity) : outcome =
  match keep_request_of exec with Error refusal -> refusal | Ok (sigm, idm) -> keep_verified t ~sigm ~idm

(* [under_signature_path] -- a canonical /{peer}/system/signature or anything under it. *)
let under_signature_path (canonical : string) : bool =
  match String.index_from_opt canonical 1 '/' with
  | Some i when String.length canonical > 0 && canonical.[0] = '/' ->
      let rest = String.sub canonical (i + 1) (String.length canonical - i - 1) in
      String.equal rest "system/signature" || Capability.starts_with ~prefix:"system/signature/" rest
  | _ -> false

(* [signature_keep] is a REMOTE CALLER's keep (0.8.3.32 §6.2: "The peer's own keep and a
   remote caller's differ [MUST]"). Dispatch's scope check has already applied the caller's
   keep grant to `resource`, so its 403 precedes everything here. Then, first failure
   answers:
     a. params not a keep-request                                  -> 400 invalid_params
     b. the EFFECTIVE targets of `resource` (§5.2, after the caller's excludes) are not
        exactly one concrete path P -> 400 path_required (absent, or every target
        excluded) / ambiguous_resource (more than one) / malformed_resource (a pattern,
        or a listing: "" or a trailing `/`), as §3.3 assigns them and tree:put does; a
        path put refuses as invalid_path is invalid_path here too
     c. signature.signer is not the request's `author`, or P is /{any}/system/signature
        or under it                                                -> 400 invalid_params
     d-f. identity, key_type, the bytes ([keep_admit], shared with the own road)
     g. a system/tree:get of P by this caller would fail check_caller_path (§6.3) -- the
        presented capability, its resources in its granter's frame, AND system/tree's
        serve bound, handler pattern system/tree ([caller_path_allowed], the tree's own
        check)                                                     -> 403 capability_denied
     h. the entity BOUND AT P is not the one `target` names         -> 404 target_not_held
   "keep answers *held* only at a path the caller may read [MUST]": every check before h
   reads the request, the capability and the serve bound, never the peer's state, so h is
   exactly the answer `get P` already gives this caller. A retention is never *held* for a
   remote caller, nor is the content store, nor `included`. The pointer is the author's
   (c makes the signer the author). [included] is read only to resolve the presented
   capability's granter (the request's view, §6.5), never for the target or identity.
   BEFORE (until 2026-11-09, X-2): a remote caller's keep took the peer's own road --
   any signer, no resource, held = bound anywhere or retained -- so it answered whether
   the peer held an entity the caller could not read, at any path, and kept a signature
   by any party at that party's pointer.
   PLANTS P-X2-GET (drop g), P-X2-SIGNER (drop c's signer test), P-X2-SIGPATH (drop c's
   path test), P-X2-HELD (h := Store.held) -> test/m1_v32.ml "V32 X2" rows red. *)
let signature_keep (t : t) ?(included = []) ~(caller_cap : Model.entity option) (exec : Model.entity) : outcome =
  match keep_request_of exec with
  | Error refusal -> refusal
  | Ok (sigm, idm) -> (
      let eff, has_resource = Capability.effective_targets ~local_peer:t.local_peer exec in
      if (not has_resource) || eff = [] then
        err 400 "path_required" ~message:"keep: a remote caller's keep names the path P its target is bound at"
      else if List.length eff > 1 then err 400 "ambiguous_resource" ~message:"keep: more than one effective target"
      else
        let target = List.hd eff in
        if not (path_flex_ok target) then err 400 "invalid_path" ~message:target
        else if is_pattern_path target || target = "" || target.[String.length target - 1] = '/' then
          err 400 "malformed_resource" ~message:target
        else
          let path = Capability.canonicalize ~local_peer:t.local_peer target in
          let signer = match Model.map_get sigm "signer" with Some (Cbor.Bytes b) -> Some b | _ -> None in
          if signer = None || Model.bytes_field exec "author" <> signer then
            err 400 "invalid_params" ~message:"keep: at a remote caller's request the signer is the author"
          else if under_signature_path path then
            err 400 "invalid_params" ~message:"keep: a signature pointer is never a held location for a remote caller"
          else
            match keep_admit ~sigm ~idm with
            | Error refusal -> refusal
            | Ok ((_, _, _, kept_target) as admitted) ->
                if not (caller_path_allowed t ~included ~caller_cap ~pattern:("/" ^ t.local_peer ^ "/system/tree")
                          ~operation:"get" path)
                then err 403 "capability_denied" ~message:path
                else if Store.hash_at t.store ~path <> Some kept_target then
                  err 404 "target_not_held" ~message:path
                else keep_store t admitted)

let signature_handler (t : t) ?included ~(caller_cap : Model.entity option) (exec : Model.entity) : outcome =
  match Option.value ~default:"" (Model.text_field exec "operation") with
  | "keep" -> signature_keep t ?included ~caller_cap exec
  | other -> err 501 "unsupported_operation" ~message:("signature: " ^ other)

(* Entity-native dispatch (v7.74 §6.13(a)): a dynamically-registered handler has no
   in-process body; evaluate the body at its expression_path. The core peer's
   body-binding seam (impl-private §9.4) evaluates the minimal compute/literal shape and
   returns a compute/result — the §10.1 register round-trip shape. Richer bodies → 501.
   See A-OC-010. [handler_path] is the absolute handler-entity path.

   §6.1 (0.8.3.6): "**No runnable body [MUST].** A handler that resolves but cannot be
   executed here — no language-native body is bound to it and it has no
   expression_path; its expression_path names no entity; or its expression is of a
   kind this peer cannot evaluate — answers **501 unsupported_operation** (§3.3), after
   check_permission and the handler-grant validation (§6.5) ... It is never 404
   handler_not_found". All three arms answered private spellings until 2026-10-01
   (501 no_handler_body, 404 expression_not_found, 501 unsupported_expression). Only
   reached after [dispatch] validated the handler's own grant. *)
(* core 0.8.4.13 §6.1 step 2 (-J): "Run the expression `register` recorded [MUST]. The
   binding at `expression_path` MUST have the hash the handler's `expression` records. A
   binding with another hash, or a binding where `register` recorded none, is refused 403
   permission_denied (§3.3) without invoking the evaluator ... An unbound `expression_path`
   is §6.1's *No runnable body*, unchanged." Asked after the grant check (step 1, which
   [dispatch] ran before calling here) and before the expression is even read for its kind,
   so an unevaluable kind under a mismatched hash is the 403, not a 501 (§6.8 item 1: "a
   dispatch runs only the expression `register` recorded", the grant step). A recorded
   `expression` that is present and not bytes records no hash, and is refused as none.
   BEFORE (until 2026-12-09): no hash was recorded or compared, so a party with tree write
   at `expression_path` -- and not `register` -- changed the code a registered handler ran.
   PLANT P-J: test/m1_r13.ml. *)
let entity_native_dispatch (t : t) (handler_path : string) : outcome =
  match Store.get_at t.store ~path:handler_path with
  | None -> err 404 "handler_not_found" ~message:handler_path
  | Some he -> (
      match Model.text_field he "expression_path" with
      | None -> err 501 "unsupported_operation" ~message:("no runnable body: " ^ handler_path)
      | Some expr_path -> (
          let abs = Capability.canonicalize ~local_peer:t.local_peer expr_path in
          match Store.get_at t.store ~path:abs with
          | None -> err 501 "unsupported_operation" ~message:("expression_path names nothing: " ^ abs)
          | Some expr when Model.bytes_field he "expression" <> Some expr.Model.hash ->
              err 403 "permission_denied" ~message:("the expression bound is not the one register recorded: " ^ abs)
          | Some expr when String.equal expr.typ "compute/literal" -> (
              match Model.field expr "value" with
              | Some value ->
                  ok (Model.make ~typ:"compute/result"
                        (Cbor.Map [ (Cbor.Text "value", value); (Cbor.Text "expression", Cbor.Bytes expr.hash) ]))
              | None -> err 400 "unexpected_params" ~message:"compute/literal missing value")
          | Some expr -> err 501 "unsupported_operation" ~message:("unsupported expression: " ^ expr.typ)))

let types_handler (_t : t) (exec : Model.entity) : outcome =
  let op = Option.value ~default:"" (Model.text_field exec "operation") in
  err 501 "unsupported_operation" ~message:("type: " ^ op)

(* ── handler resolution (§6.6) — backward tree-walk ───────────────────────── *)

let resolve_handler (t : t) (path : string) : (string * string) option =
  let segs = String.split_on_char '/' path in
  let n = List.length segs in
  let rec try_len i =
    if i < 1 then None
    else
      let prefix = String.concat "/" (List.filteri (fun j _ -> j < i) segs) in
      match Store.get_at t.store ~path:prefix with
      | Some e when String.equal e.Model.typ "system/handler" ->
          Some (prefix, String.sub path (String.length prefix) (String.length path - String.length prefix))
      | _ -> try_len (i - 1)
  in
  try_len n

(* ── §7a conformance test-handlers (the system/validate namespace) ────────────
   NOT core protocol — conformance scaffolding (GUIDE-CONFORMANCE §7a), present only
   under the [conformance] opt-in (--validate), off by default. They give a black-box
   validator a native, compute-free way to drive the two extensibility hooks with no
   other wire-reachable trigger in a core peer: echo (the §6.13(a) resolve→dispatch
   half, closes A-011) and dispatch-outbound (the §6.13(b)/§6.11 outbound seam via
   reentry, closes A-013). *)

(* system/validate/echo — return the params entity verbatim (no compute). *)
let echo_handler (_t : t) (exec : Model.entity) : outcome =
  match entity_field exec "params" with
  | Some p -> ok p
  | None -> err 400 "invalid_params" ~message:"echo requires a params entity"

(* system/validate/dispatch-outbound — originate exactly one outbound EXECUTE via the
   §6.11 reentry seam back to the caller (target/operation/value in params), return the
   downstream response. The reentry direction can only be authorized by the caller, so
   the caller carries the cap it minted for this peer in-band (three nested entities). *)
(* The largest deadline_ms this peer honours: 10 minutes. §7a.1b requires refusing
   what cannot be honoured, not any particular ceiling. *)
let max_deadline_ms = 600_000L

let dispatch_outbound_handler (t : t) (conn : conn) (exec : Model.entity)
    ~(own_grant : Model.entity)
    ~(included : (string * Model.entity) list) : outcome =
  match entity_field exec "params" with
  | None -> err 400 "invalid_params" ~message:"dispatch-outbound requires a params entity"
  | Some p -> (
      let target = Option.value ~default:"" (Model.text_field p "target") in
      let operation = Option.value ~default:"" (Model.text_field p "operation") in
      (* GUIDE-CONFORMANCE §7a.1: PLURAL carriers [0.8.2.19]. Arrays, and the
         single-granter case is an array of ONE. They were singular, which made §1.4's
         multi-signature-root rule ungateable on the wire: driving it needs two granter
         identities and two signatures, and a single-credential carrier cannot express
         that input.

         TRANSITIONAL: the SINGULAR spellings are still accepted, as a list of one,
         because THE RENAME IS NOT INDEPENDENT OF THE ORACLE PIN. The pinned oracle is
         what all 46 tracked reports are measured against and it sends the SINGULAR
         names; a plural-only peer reads the triple as absent there, takes the ambient
         arm and refuses -- measured on the [go] vanguard as 2 of 778 severities moving
         PASS -> FAIL. Accepting both keeps the cohort 0-FAIL at BOTH check sets.
         REMOVE THIS FALLBACK AT THE ORACLE RE-PIN, and not before: the exit condition
         is that tools/oracle-pin.env's [ref] names an oracle whose dispatch-outbound
         probe sends the plural carriers. *)
      let entity_list key =
        match Model.field p key with
        | Some (Cbor.Array l) -> (
            (* An array whose members do not all decode is a MALFORMED carrier and is
               [None], never a silently shorter list -- the all-or-none test below
               would otherwise read a partial credential as a complete one. *)
            try Some (List.map Model.of_cbor l) with _ -> None)
        | _ -> None
      in
      let capability = entity_field p "reentry_capability" in
      let granter_peers =
        match entity_list "reentry_granters" with
        | Some gs -> Some gs
        | None -> Option.map (fun g -> [ g ]) (entity_field p "reentry_granter")
      in
      let cap_signatures =
        match entity_list "reentry_cap_signatures" with
        | Some ss -> Some ss
        | None -> Option.map (fun s -> [ s ]) (entity_field p "reentry_cap_signature")
      in
      (* The triple is ALL-OR-NONE (§7a.1): all three present selects the PRESENTED arm,
         all three absent selects the AMBIENT arm, and a PARTIAL set is 400
         invalid_params -- a partial credential is malformed, not ambient. An empty
         array is partial, not present: it carries no credential. *)
      let non_empty = function Some (_ :: _) -> true | _ -> false in
      let n_present =
        List.length (List.filter (fun b -> b)
          [ capability <> None; non_empty granter_peers; non_empty cap_signatures ])
      in
      (* GUIDE-CONFORMANCE §7a.1b (R-h): an optional per-request deadline for THIS
         invocation's outbound reentry EXECUTE, independent of the triple's
         all-or-none rule. "A value of 0, or a non-integer, is 400 invalid_params",
         and "A peer that cannot honour the requested deadline_ms MUST refuse the
         invocation with 400 invalid_params. It MUST NOT apply a different value" --
         so a value above [max_deadline_ms] is REFUSED, never clamped. [Cbor.Uint]
         carries an unsigned int64, so the comparisons are unsigned. *)
      let deadline =
        match Model.field p "deadline_ms" with
        | None -> Ok None
        | Some (Cbor.Uint ms) when Int64.equal ms 0L ->
            Error "deadline_ms must be a positive integer"
        | Some (Cbor.Uint ms) when Int64.unsigned_compare ms max_deadline_ms > 0 ->
            Error "deadline_ms exceeds what this peer can honour"
        | Some (Cbor.Uint ms) -> Ok (Some ms)
        | Some _ -> Error "deadline_ms must be a positive integer"
      in
      (* GUIDE-CONFORMANCE §7a.1 `reentry_ancestors` (built with -37-A's wire rows, core
         0.8.3.39, 2026-11-27): the credential's parent links, the leaf's parent first, up to
         and including the root. Absent, the leaf is a root. It belongs to the PRESENTED arm,
         so without the triple it is 400 invalid_params, and so is a value that is not an
         array of entities. The links ride in params like the rest of the credential
         (§7a.2a), join the verification bundle, and are forwarded in the outbound
         envelope's `included`, so the target can walk the chain it minted the root of.
         BEFORE (until 2026-11-27): not read; a two-link credential could not be carried and
         its leaf's parent resolved nowhere (403 at the gate).
         PLANTS (measured 2026-11-27): ignore it without the triple -> m1_fold39 "RA no
         triple" red; keep it out of the bundle -> the 3 "RA A-b" rows red; keep it out of
         the outbound [included] -> "RA ... the parent link travels" red. *)
      let ancestors =
        match Model.field p "reentry_ancestors" with
        | None -> `Absent
        | Some (Cbor.Array l) -> (try `List (List.map Model.of_cbor l) with _ -> `Bad)
        | Some _ -> `Bad
      in
      match Model.field p "value", deadline with
      | None, _ -> err 400 "invalid_params" ~message:"dispatch-outbound requires value"
      | Some _, Error m -> err 400 "invalid_params" ~message:m
      | Some value, Ok _ when n_present <> 0 && n_present <> 3 ->
          ignore value;
          err 400 "invalid_params" ~message:"dispatch-outbound reentry authority is all-or-none"
      | Some _, Ok _ when (match ancestors with `Bad -> true | _ -> false) ->
          err 400 "invalid_params" ~message:"reentry_ancestors must be an array of capability entities"
      | Some _, Ok _ when (match ancestors with `Absent -> false | _ -> true) && n_present <> 3 ->
          err 400 "invalid_params" ~message:"reentry_ancestors belongs to the presented arm"
      | Some value, Ok deadline_ms -> (
          let ancestors = match ancestors with `List l -> l | `Absent | `Bad -> [] in
          let has_cred = n_present = 3 in
          let granter_peers = if has_cred then Option.value ~default:[] granter_peers else [] in
          let cap_signatures = if has_cred then Option.value ~default:[] cap_signatures else [] in
          let cred = if has_cred then capability else None in
          (* §7a.1: the [value] field IS the outbound params entity data — pass it
             through (the reference uses it directly). Re-wrapping as {value: value}
             double-wraps, so the echo's result.value returns a map (keystone §7b t1_2). *)
          let inner = Model.make ~typ:"primitive/any" value in
          (* [target] arrives as any of §1.4's three spellings and the validator sends
             the SCHEMED ABSOLUTE form. Both the handler-pattern dimension and the
             resource target want the PEER-RELATIVE path — §1.4's PD-2 block says so
             for Dimension 1, and a resource target carrying a scheme is not a path at
             all. Latent while nothing consulted it. *)
          let rel_target = Capability.peer_relative_of target in
          let resource =
            Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text ("system/handler/" ^ rel_target) ]) ]
          in
          (* §7a.2a: the presented arm verifies against a BUNDLE MERGED FROM THE PARENT
             ENVELOPE'S [included]. The credential, its granters and its signatures
             arrive NESTED IN PARAMS (ratified shape (a), in-band), so they are not in
             the parent's included and a verifier handed that alone cannot resolve a
             single link — every credential then reads as invalid and the legitimate
             reentry is refused. *)
          let bundle =
            (if has_cred then
               List.map (fun (e : Model.entity) -> (e.Model.hash, e))
                 (Option.to_list capability @ granter_peers @ cap_signatures @ ancestors)
             else [])
            @ included
          in
          (* §1.4: target_peer = extract_peer(uri, local_peer_id). The validator sends
             the absolute form, so the URI names the target. Where the uri is
             PEER-RELATIVE there is no peer in it and the §6.11 seam's destination is
             the connection's remote, so that is the fallback — without it Dimension 4
             passes vacuously. *)
          (* D DRAFT 2 item 1 (post-0.8.3.30, K-C-13): extract_peer goes THROUGH
             dispatch_path, and a [target] dispatch_path refuses -- `entity://X/...` with X
             not a peer_id -- names NO peer. It is 400 invalid_path here and NOTHING is
             dispatched; it is never read as local, so it is never rewritten to the
             connection's remote (the caller) below. UNTIL K-C-13 extract_peer fell back to
             LOCAL for a non-peer-id first segment, and the fallback just below then
             replaced that with the caller: a malformed target was sent to whoever asked.
             PLANT P-K13-DO: drop this arm -> m1_k13 "EP-DO" rows red. *)
          let uri_peer = Capability.extract_peer ~local_peer:t.local_peer target in
          if String.equal uri_peer Capability.no_peer then
            err 400 "invalid_path" ~message:"dispatch-outbound target fails dispatch_path"
          else
          let target_peer =
            if String.equal uri_peer t.local_peer then
              Option.value ~default:uri_peer conn.remote_peer_id
            else uri_peer
          in
          (* §1.4 PD-2: check_permission runs BEFORE the sub-dispatch leaves the peer,
             all four dimensions, on THIS handler's own grant — with a target-minted
             credential relaxing Dimension 4 and nothing else. Consulting only the
             presented credential here is the §6.8 confused-deputy bypass. *)
          (* [own_grant] is the grant [dispatch] VALIDATED before this handler ran
             (§6.5/§6.8, 0.8.3.13) and CARRIED here. The in-body absent-grant branch
             that stood here (403 capability_denied, the .31 recipe's R5) is
             unreachable now -- a missing or invalid grant is 403 permission_denied at
             the dispatch layer -- and was deleted rather than left as dead code that
             re-reads the store. R13 stands: a VALID grant that does not cover the
             onward dispatch is capability_denied (§3.3, 0.8.3.13). *)
              if not (Capability.check_outbound_sub_dispatch ~local_peer:t.local_peer ~target_peer
                        ~handler_pattern:rel_target ~operation ~store:t.store ~handler_grant:own_grant
                        ~resource ~cred bundle)
              then
                (* §7a.1a: the surfaced code is the AUTHORIZATION domain's code. A
                   generic transport- or gateway-class code would launder an
                   authorization verdict into a route fault, and the ambient and
                   presented branches would then disagree about what the same gate
                   decided. *)
                err 403 "capability_denied"
                  ~message:"outbound sub-dispatch not authorized by the handler grant"
              else
                (* [resource] (system/handler/<target>) is the LOCAL gate's input above, never
                   the sent request's: the EXECUTE names no resource, so the target reads its
                   own effective_targets from the uri (§5.2; "a sub-dispatch that names NO
                   resource has NO resource", §6.5). BEFORE (until 2026-12-10): it was placed
                   in the EXECUTE, so a target whose credential covers the echo's own path but
                   not system/handler/<target> refused it 403 capability_denied -- unseen while
                   the only target was the validator; the third-peer dial's control (a harness
                   peer B, a credential covering /B/system/validate/echo) answered inner 403.
                   PLANT P-RES: pass ~resource again -> test/m1_r15.ml "D ... no resource" red. *)
                match
                  outbound_dispatch t conn ~uri:target ~operation ~params:inner
                    ?deadline_ms ~capability:cred
                    (* The ancestors travel with the granters: [outbound_dispatch] puts both
                       in the envelope's [included]. *)
                    ~granter_peers:(ancestors @ granter_peers) ~capability_signatures:cap_signatures ()
                with
                (* ASCII-only wire message (AGENTS.md) — see the forbidden_pattern arm. *)
                (* X-10 (post-0.8.3.24 rev 1, §3.3): 503's default code is
                   service_unavailable; the more specific connection_broken (§6.12) is a
                   transport that closed before the response. UNTIL X-10 both were
                   `no_outbound_seam`, a code no spec defines. PLANT X10p. *)
                | `No_seam -> err 503 "service_unavailable" ~message:"no live section 6.11 reentry connection"
                (* The third-peer dial (keystone decision 2026-12-10, [outbound_dispatch]): no
                   usable profile for the target, or no establishment with it succeeded --
                   refused, past the bound, the wrong peer answering, any §4.7 check. The
                   text names no code for a failed establishment; 503 service_unavailable is
                   ours, the message says which. Never 200 for a dial that reached the wrong
                   peer: nothing was sent to it. *)
                | `No_route why -> err 503 "service_unavailable" ~message:why
                | `Closed -> err 503 "connection_broken" ~message:"the reentry connection closed before the response"
                (* §6.11(c) expiry surfaces as recv_timeout (§7a.1b). *)
                | `Timeout -> err 503 "recv_timeout" ~message:"outbound reentry exceeded deadline_ms"
                | `Reply env -> (
                    (* §6.12 protocol_error (502): a response ACCEPTED by §3.3's tests and
                       malformed -- a required §3.3 member absent or mistyped, or an error
                       status whose result carries no text `code`. Post-merge review
                       (2026-10-16): until then such a response was passed through. *)
                    let malformed =
                      match Model.uint_field env.Model.root "status", Model.field env.Model.root "result",
                            Model.text_field env.Model.root "request_id" with
                      | Some st, Some r, Some _ ->
                          st >= 400L
                          && (match Model.of_cbor r with
                              | e -> Model.text_field e "code" = None
                              | exception _ -> true)
                      | _ -> true
                    in
                    if malformed then err 502 "protocol_error" ~message:"the reentry response is malformed (section 6.12)"
                    else
                    let status = Option.value ~default:0L (Model.uint_field env.Model.root "status") in
                    let result_cbor = Option.value ~default:(Cbor.Map []) (Model.field env.Model.root "result") in
                    ok
                      (Model.make ~typ:"primitive/any"
                         (Cbor.Map [ (Cbor.Text "status", Cbor.Uint status); (Cbor.Text "result", result_cbor) ])))))

(* ── dispatch chain (§6.5) ────────────────────────────────────────────────── *)

(* A 500 response for an envelope whose dispatch raised unexpectedly — keeps the
   connection alive (§3.3 every EXECUTE gets a response) instead of closing it. *)
let internal_error_response (env : Model.envelope) : Model.envelope option =
  let request_id = Option.value ~default:"" (Model.text_field env.root "request_id") in
  Some
    { Model.root = Wire.make_response ~request_id ~status:500 ~result:(Wire.error_result "internal_error");
      included = [] }

(* core 0.8.4.20 §3.3 *The responder's identity* (-M): a response that carries [request] and
   answers a request whose [author] is not the session's peer carries the responder's identity
   entity (system/peer) in [included] -- the answer, the 500 fallback, and every refusal from
   member types on. The transport applies it to what [dispatch] returns, which is everything
   from member types on: the drain's 503 session_closing is the transport's own, judged before
   member types, and is not given it. The responder decides from its own state: a request with
   no readable [author], or a session with no peer yet, is not another author's. *)
let with_responder_identity (t : t) (conn : conn) (exec : Model.entity) (env : Model.envelope) : Model.envelope =
  let me = t.identity.Identity.peer_entity in
  match Model.bytes_field exec "author", conn.remote_peer with
  | Some a, Some r
    when (not (String.equal a r.Model.hash))
         && not (List.exists (fun (h, _) -> String.equal h me.Model.hash) env.Model.included) ->
      { env with Model.included = env.Model.included @ [ (me.Model.hash, me) ] }
  | _ -> env

(* Amendment DRAFT 2 F128: §6.5's "Admit resource targets (§5.4): canonicalize each entry
   of execute.resource.targets; any yielding NEVER_MATCH -> 400 invalid_path". Member types
   has already typed `targets` as an array of strings. *)
(* Amendment DRAFT 3 D-14 (F155 b): admission admits EVERY path the caller writes in
   `resource` -- each entry of `targets` AND of `exclude`. An exclude entry yielding
   NEVER_MATCH is a fault in the caller's own bytes too, so 400 invalid_path here, before
   404 and 403. The in-predicate rule (an unmatchable exclude covers everything, §5.4)
   stays as the second layer for a path that reaches a predicate without admission.
   Until DRAFT 3 only `targets` was admitted, and an unmatchable exclude emptied the
   effective set (get: 400 path_required) or was ignored (200).
   PLANT P-D14: admit `targets` only -> m1_amend3 "D14" rows red. *)
(* 0.8.3.29 F157 + post-0.8.3.29 DRAFT 2 (D-15, D-16, F164): each entry of `targets` AND
   `exclude`, NORMALIZED (§1.4; `entity://{p}/x` is `/{p}/x`, D-15) and otherwise as
   written, that breaks §1.4's path rules (Capability.path_rules_hold: a control
   character, an empty segment -- D-16) or canonicalizes to NEVER_MATCH is 400
   invalid_path. Admission does NOT call validate_absolute_path and does not test the first
   segment (F164): `exclude: ["/*/secret"]` and `targets: ["/not-a-peer-id/x"]` are
   admitted and answered by scope. Admission runs before scope, so `a\x01b` is 400 even
   under a grant that would deny it.
   Until 0.8.3.29 an entry with an empty segment (`/a//secret`) or a control character
   was admitted; `entity://{p}/x` was refused (its `//`).
   PLANTS: P-F157 drop path_rules_hold here; P-D15A test the entry before normalize. *)
let entry_inadmissible ~local_peer (p : string) : bool =
  let n = Capability.normalize_uri p in
  (not (Capability.path_rules_hold n)) || String.equal (Capability.canonicalize ~local_peer n) Capability.never_match

let resource_inadmissible (t : t) (exec : Model.entity) : bool =
  let unmatchable key =
    match Option.bind (Model.field exec "resource") (fun r -> Model.map_get r key) with
    | Some (Cbor.Array l) ->
        List.exists
          (function
            | Cbor.Text p -> entry_inadmissible ~local_peer:t.local_peer p
            | _ -> true)
          l
    | _ -> false
  in
  unmatchable "targets" || unmatchable "exclude"

(* Carried-request DRAFT 4+ §3 / §3a (F110, F114, F117): an EXECUTE whose fields do not
   type as an EXECUTE -- a member the type declares, PRESENT with another type (an
   integer `operation`, a text `expires_at`, a non-bool `once` ...). It decoded as an
   entity and every hash bound, so it passed the receive boundary: it is refused at the
   STRUCTURE step (400 invalid_request, before the signature's 401) and the refusal is
   NAMED. An ABSENT member is not judged here; what its absence breaks is refused where
   it breaks, as before. (Until K-29-1 an integer `operation` reached verify_request
   and answered 401 -- go's oracle at 8dab8b9,
   session_preadmission_refusal_names_only_an_established_envelope.) *)
(* §5.2's member-types step (0.8.3.27) covers EVERY member §3.2 declares, "`uri`,
   `operation`, `audience` and `deliver_to` included". Shallow: the CBOR major type of
   each declared type -- text (primitive/string, path, peer-id), bytes (system/hash),
   uint, bool, and a map for the structured members (resource-target, core/entity,
   system/bounds, system/delivery-spec); what is inside a structured member is judged
   where it is used. A field §3.2 does not declare is open (§2.10) and never judged here.
   Post-merge review (2026-10-16): until then this typed `deliver_token` (a SUBSCRIPTION
   field, not an EXECUTE's -- F126's note) and did not type `deliver_to`, `resource`,
   `bounds` or `params`. *)
(* Amendment DRAFT 2 D-2: member types judges every member against its declared type
   THROUGH EVERY TYPE THAT DECLARATION NAMES, and stops at `params.data`:
     resource    system/protocol/resource-target: `targets` (required) and `exclude`
                 (optional) arrays of system/tree/path -- strings. Typing a path checks
                 string-ness only (§2.6), so the invalid_path arms stay reachable.
     params      core/entity, and its content_hash BINDS it (§1.8): `{}` or a false
                 content hash is 400 invalid_request here, never a later 500.
     bounds      system/bounds: ttl, budget, cascade_depth, chain_depth uint; chain_id,
                 parent_chain_id text; visited an array of paths -- each optional.
     deliver_to  system/delivery-spec: `uri` (required) a path, `operation` text.
   A member none of these types declares is open (§2.10) and never judged (D-9);
   `deliver_token` is declared, and typed (core -C Am. 9 row 66).
   Until DRAFT 2 the structured members were typed by their CBOR major type only, so
   `params = {}` reached the handler's params read and answered 500, and
   `resource: {targets: 5}` reached check_permission and answered 403.
   PLANT P-D2: type the structured members as maps only -> m1_amend2 "D2" rows red. *)
(* core 0.8.4.14 §5.2 *How deep member types goes* (-L): "A `params` whose `content_hash` is
   under a format the peer does not run cannot be bound, and is refused here, 400
   unsupported_content_hash_format (§1.2), never as a hash that does not bind. Malformed
   wins: member types judges every member's type first, a `content_hash` that does not
   decode included, and only a request whose members all have their declared types reaches
   this test." A format the peer runs is its OWN set ([Model.hash_form]: 0x00 only), never
   one a session advertised (§4.5a). [params_under_unrun_format c]: [c] is an entity (a
   non-empty text `type`, `data`, a byte-string `content_hash`) whose hash DECODES under a
   format this peer does not run. *)
let params_under_unrun_format (c : Cbor.t) : bool =
  match c with
  | Cbor.Map _ -> (
      match Model.wire_entity c with
      | _ -> false
      | exception Model.Unsupported_hash_format _ -> true
      | exception _ -> false)
  | _ -> false

let params_unrun_format (exec : Model.entity) : bool =
  match Model.field exec "params" with Some c -> params_under_unrun_format c | None -> false

let execute_mistyped (exec : Model.entity) : bool =
  let is_text = function Cbor.Text _ -> true | _ -> false
  and is_uint = function Cbor.Uint _ -> true | _ -> false in
  let is_hash = function
    | Cbor.Bytes h -> Capability.classify_hash h <> Capability.H_malformed
    | _ -> false
  in
  let texts = function Cbor.Array l -> List.for_all is_text l | _ -> false in
  (* a record of [spec] = (key, required, test) *)
  let record spec = function
    | Cbor.Map _ as m ->
        List.for_all
          (fun (k, required, ok) -> match Model.map_get m k with None -> not required | Some v -> ok v)
          spec
    | _ -> false
  in
  (* Amendment DRAFT 3 D-11 (F152): a stated minimum is member types -- presence and
     cardinality are structure. §3.2's two: `resource.targets` "MUST contain at least one
     entry" and `request_id` is "any non-empty string". `targets: []` would make
     check_resource_scope vacuous (it loops over nothing); `request_id: ""` is the value
     D-8 reserves for a refusal that read none. Both 400 invalid_request here, before the
     signature. `targets: [P], exclude: [P]` is well typed and stays 400 path_required.
     PLANT P-D11: accept an empty targets list and an empty request_id -> m1_amend3 "D11"
     rows red. *)
  let nonempty_texts = function Cbor.Array (_ :: _) as a -> texts a | _ -> false in
  let nonempty_text = function Cbor.Text s -> s <> "" | _ -> false in
  let resource_target = record [ ("targets", true, nonempty_texts); ("exclude", false, texts) ] in
  let bounds =
    record
      [ ("ttl", false, is_uint); ("budget", false, is_uint); ("chain_id", false, is_text);
        ("parent_chain_id", false, is_text); ("cascade_depth", false, is_uint); ("chain_depth", false, is_uint);
        ("visited", false, texts) ]
  in
  let delivery_spec = record [ ("uri", true, is_text); ("operation", false, is_text) ] in
  let present_not ok k = match Model.field exec k with None -> false | Some v -> not (ok v) in
  (* core 0.8.4.13 §5.2 *Member types judges presence*: "An absent required member is
     refused here". §3.2 declares four required members of an EXECUTE -- `request_id`,
     `uri`, `operation`, `params` -- so each, ABSENT, is 400 invalid_request at this step,
     ahead of every later one (the address gate, the signature, handler resolution).
     BEFORE (until 2026-12-09): "An ABSENT member is not judged here", so an EXECUTE with
     no `uri` reached handler resolution (404), no `operation` the handler (501), and no
     `request_id` or no `params` was served 200 (oracle d5f4d5cb,
     session_layer/session_member_types_absent_required_member_invalid_request).
     PLANT P-MT: test/m1_r13.ml. *)
  let absent k = Model.field exec k = None in
  List.exists absent [ "request_id"; "uri"; "operation"; "params" ]
  || present_not nonempty_text "request_id"
  || List.exists (present_not is_text) [ "uri"; "operation"; "audience" ]
  (* -41-B G4 (DRAFT 6): member types judges a system/hash by whether it DECODES (a format
     varint and a non-empty digest; §4.11's "does not decode" row) -- `h''` or `h'02'` is
     400 invalid_request here. One under a format this peer does not run DECODES and passes:
     it is refused named, 400 unsupported_content_hash_format, where it is resolved
     ([Capability.verify_request]). BEFORE (until 2026-12-01): any byte string passed, and a
     non-decoding author answered 401 at the signature step. *)
  || List.exists (present_not is_hash) [ "author"; "capability" ]
  (* core -C Am. 9 row 66: `deliver_token` is a member §3.2 DECLARES (system/hash, its meaning
     an extension's; since 0.8.4.11, -E), so §5.2 types it like `deliver_to`: a mistyped one
     is 400 invalid_request here, ahead of the signature. §5.2's "MUST NOT refuse an
     extension's member" is about members §3.2 does NOT declare. BEFORE (until 2026-12-14):
     left untyped as an extension's member, the reading D-9's oracle row asserted from before
     it joined §3.2 (session_amend_d9_extension_member_not_core_typed answered 401). *)
  || present_not is_hash "deliver_token"
  || present_not resource_target "resource"
  (* core 0.8.4.14 §5.2 *How deep member types goes* (-L): a `params` under a format this
     peer does not run is WELL-TYPED here (its hash decodes) and is refused after every
     member is typed, 400 unsupported_content_hash_format ([params_unrun_format], at the
     caller) -- never as a hash that does not bind. *)
  || present_not (fun c -> Model.binds_as_entity c || params_under_unrun_format c) "params"
  || present_not bounds "bounds"
  || present_not delivery_spec "deliver_to"
  || present_not is_uint "expires_at"
  (* `once` (primitive/bool here until 0.8.3.40) is no longer an EXECUTE member: `once: 5`
     is an unknown member and is ignored (§2.10). *)

(* The request is the session peer's own (`author` = the identity the session
   authenticated): protected by the channel on a secure binding (§4.2a replaced). *)
let authored_by_session_peer (conn : conn) (exec : Model.entity) : bool =
  match Model.field exec "author", remote_hash conn with
  | Some (Cbor.Bytes a), Some r -> String.equal a r
  | _ -> false

(* Operation-existence (§6.5, §3.3's 501 row) for the handler at [pattern], judged
   WITHOUT running it: the `once` step comes after it (§5.2), so it must be decidable
   before the body. The sets are the operation arms of each built-in handler above
   ([tree_handler], [capability_handler], [handlers_handler]; [types_handler] implements
   none); echo and dispatch-outbound serve any operation name; a registered handler
   implements its operations only if it has a runnable body ([entity_native_dispatch]).
   A new arm in a handler must be added here too: test/m1_fold.ml's O rows drive one
   implemented and one unimplemented operation per built-in. *)
let operation_implemented (t : t) (pattern : string) (exec : Model.entity) : bool =
  let op = Option.value ~default:"" (Model.text_field exec "operation") in
  match strip_local t pattern with
  | "system/tree" -> List.mem op [ "get"; "put" ]
  | "system/capability" -> List.mem op [ "request"; "delegate"; "revoke"; "configure" ]
  | "system/handler" -> List.mem op [ "register"; "unregister" ]
  | "system/signature" -> List.mem op [ "keep" ]
  | "system/type" -> false
  | "system/validate/echo" | "system/validate/dispatch-outbound" -> true
  | _ -> (
      match Store.get_at t.store ~path:pattern with
      | None -> false
      | Some he -> (
          match Model.text_field he "expression_path" with
          | None -> false
          | Some ep -> (
              match Store.get_at t.store ~path:(Capability.canonicalize ~local_peer:t.local_peer ep) with
              | Some expr -> String.equal expr.Model.typ "compute/literal"
              | None -> false)))

(* [dispatch] runs the §6.5 dispatch chain. The [option] is kept for the caller's
   write decision and is now always [Some]: every inbound root reaching here is
   ANSWERED. *)
let dispatch (t : t) (conn : conn) (env : Model.envelope) : Model.envelope option =
  let exec = env.root in
  if not (String.equal exec.typ "system/protocol/execute") then begin
    (* §6.5's "Other type?" arm, as rewritten at 0.8.2.25 (N12/N17): "400
       invalid_request, coded frame; MAY then close (§3.3, §4.11). NOT a bare
       close -- that is indistinguishable from a network fault."

       §3.3 used to read "the connection MUST be closed", assigning no code and
       requiring no frame, and §9.1's floor row MANDATED it; N18 replaced that
       row. This peer did something weaker still: it returned [None], the
       transport wrote NOTHING and the connection stayed open -- §4.11's OTHER
       non-conformant behaviour, the silent drop, "the weaker of the two
       precisely because nothing surfaces it".

       This is a PRE-ADMISSION refusal: the root is not an EXECUTE, so nothing was
       ever admitted and §4.9(c) -- scoped to "every request the peer ADMITS" --
       does not reach it. That is why §4.11 exists.

       [request_id] is read BEST-EFFORT. An arbitrary root type is under no
       obligation to carry one, and §4.11 licenses the uncorrelated frame exactly
       there. We do NOT close: on a multiplexed connection that would cost every
       ADMITTED in-flight request its response, and §4.11 leaves the close to us. *)
    let request_id = Option.value ~default:"" (Model.text_field exec "request_id") in
    Some
      { Model.root =
          Wire.make_response ~request_id ~status:400
            ~result:
              (Wire.error_result "invalid_request"
                 ~message:"root entity is neither EXECUTE nor EXECUTE_RESPONSE");
        included = [] }
  end
  else begin
    ignore (Store.take_halts t.store);
    let request_id = Option.value ~default:"" (Model.text_field exec "request_id") in
    let uri = Option.value ~default:"" (Model.text_field exec "uri") in
    let outcome =
      try
      (* K-29-1 alignment AL-6: an EXECUTE whose members do not type is refused at the
         STRUCTURE step, judged FIRST here -- after 503 session_closing (the transport's,
         before dispatch) and BEFORE the address gate, so a mistyped `operation` whose
         `uri` also fails the address gate answers 400 invalid_request, not the gate's
         code. It reads no state, so the connect path is judged by it too. (Until the
         alignment it sat after the address gate and the not-established 401.)
         PLANT P-AL6: move it back below the address gate -> AL6b red. *)
      if execute_mistyped exec then
        err 400 "invalid_request" ~message:"a member the EXECUTE type declares, present with another type"
      (* core 0.8.4.14 §5.2 / §4.7 step 1a (-L): still member types, once every member is
         well-typed -- on every EXECUTE path, the connect path (authenticate, renew)
         included, ahead of the address gate and of connect's 501 / 409.
         BEFORE (until 2026-12-10): read as a params that does not bind, 400 invalid_request.
         PLANT P-L4: drop this arm -> test/m1_r15.ml "L4" rows red. *)
      else if params_unrun_format exec then
        err 400 "unsupported_content_hash_format" ~message:"params: a content_hash format this peer does not run"
      else if is_connect_uri t uri then
        (* Amendment DRAFT 2 D-6 / D-7: a connect operation is judged in §4.7's order,
           which is the connect handler's (operation -> state -> structure, where an
           `author`, a `capability`, `audience` or `expires_at` is refused; `once` left the
           core at 0.8.3.40). Until DRAFT 2 the
           `once` arms sat here, ahead of operation-existence, and an authored connect
           EXECUTE was served. *)
        connect_handler t conn exec ~included:env.included
      else begin
        (* §4.7 (0.8.2.6) — THE ADDRESS IS EVALUATED BEFORE AUTHENTICATION. This gate used
           to sit inside the Req_allow arm, so a pre-establishment EXECUTE naming a FOREIGN
           namespace took the 401 an unauthenticated request takes. §4.7's own reason: "a
           401 directs the caller to authenticate and retry, and for a foreign-namespace
           address that retry cannot succeed at any authentication state — so the 401 names
           a remedy that does not exist." §6.5 step 3 calls it "a gate, not an ordering
           preference" and §1.4 makes the downstream permission check unreachable here. *)
        (* §1.4 dispatch_path is ONE function (Capability.dispatch_path), shared with
           extract_peer and the dispatch-outbound target since D DRAFT 2 item 1
           (K-C-13): the parser that decides what a uri names is the one this gate runs.
           [None] = validate_absolute_path refused the canonical form. *)
        let dispatched = Capability.dispatch_path ~local_peer:t.local_peer uri in
        let addr_path = Option.value ~default:Capability.never_match dispatched in
        (* §1.4 dispatch_path: "if validate_absolute_path(canonical) is error: return
           error(400, "invalid_path")" -- the WHOLE validator, consumed (0.8.2.20).
           Its 0.8.3.21 arm refuses a first segment in a form §1.5 does not admit,
           which would otherwise read as a foreign namespace (invalid_request); and
           a first segment that is not a peer-id at all ("/foo/...", NEVER_MATCH)
           used to fall through as LOCAL and reach handler resolution.

           ORDER: superseded twice -- the cohort reconciliation (2026-10-02) put this
           refusal AFTER verify_request in every state; P-5 (post-0.8.3.23 rev 1) moved
           it ahead of authentication before the handshake only; X-2 (below) moves it
           ahead of verification in every state. A malformed path is still not a
           foreign namespace: invalid_path answers first. *)
        let path_valid = Option.is_some dispatched in
        (* THE ADDRESS IS READ BEFORE THE SIGNATURE IN EVERY STATE (post-0.8.3.24
           proposal rev 1, X-2; §6.5's chain redrawn: canonicalize -> validate_absolute_path
           -> the local-peer test, ABOVE the connection-state fork, then verify_request on
           an established connection). Nothing here reads the signature, the capability
           or the connection state, so no value of them changes these answers: a path
           failing validate_absolute_path is 400 invalid_path and a foreign namespace is
           400 invalid_request, established or not, signed well, badly or not at all.
           UNTIL X-2 the invalid_path arm ran before verification only on a connection
           NOT established (P-5) and AFTER verify_request on an established one, so an
           established bad-signature request to /foo/app/x answered 401. X-3: the
           canonicalize step above sits ahead of both states, so a RELATIVE own-namespace
           EXECUTE before the handshake is local and takes the 401 below.
           PLANTS: X2p the foreign-namespace gate after verification (X2a, X2b red);
           P5a the invalid-path arm below the verdict. *)
        if not path_valid then
          err 400 "invalid_path" ~message:"dispatch path fails validate_absolute_path"
        else if not (String.equal (Capability.extract_peer ~local_peer:t.local_peer addr_path) t.local_peer) then
          err 400 "invalid_request" ~message:"not local peer"
        (* §3.2 / §6.5 (0.8.3.26): `audience` names the peer the request is for and is
           required with `author`; one that is not this peer -- or absent beside an
           author -- is refused at the address gate. *)
        else if (match Model.field exec "audience", Model.field exec "author" with
                 | Some (Cbor.Text a), _ -> not (String.equal a t.local_peer)
                 | Some _, _ -> true
                 | None, Some _ -> true
                 | None, None -> false) then
          err 400 "invalid_request" ~message:"audience is not this peer"
        (* Q-R R8 (2026-10-03; §4.2's third pre-authorization rule, §4.7's 0.8.2.5 note --
           `.23` text, not the proposal): a non-connect EXECUTE on a connection that has
           not completed the handshake "carries no verified signer, so it is auth-class
           and MUST be refused 401 authentication_failed" -- SIGNED OR NOT. A frame
           signature is not the handshake. Until R8 this read [conn.established] only
           for Q-5's path test, so a SIGNED request on a never-handshaken connection was
           verified and SERVED (driven: echo 200; a capability `request` minted 200; a
           local uri with no handler 404). Q-5's invalid-path row and the
           foreign-namespace row above still answer first (address before
           authentication). The reentry seam is untouched: an inbound EXECUTE on the
           connection dispatch-outbound re-enters is on an ESTABLISHED connection, and
           responses to our outbound requests are routed by the transport and never
           reach [dispatch]. PLANT R8p (drop this arm) -> the R8 rows. *)
        else if not conn.established then
          err 401 "authentication_failed" ~message:"connection not established (section 4.2)"
        (* §5.2's order (0.8.3.27): STRUCTURE, before the signature. It needs no
           signature to judge:
             - a member present with another type: judged at the top of this function,
               ahead of the address gate (AL-6);
             - an UNPROTECTED request with no `expires_at` (§4.2a): a CARRIED request
               (`author` is not the session's peer), and ANY authored request on a
               session whose binding is not secure (plain). The receiver knows its own
               binding, so this needs no field.
           0.8.3.40 (`once` leaves the core) removed `once`'s two arms here (no `author`,
           no `expires_at`): `once` is an unknown member, ignored (§2.10). (Placed AFTER the not-established 401 above: before
           the handshake there is no session peer to read `unprotected` against, and
           §4.2's pre-authorization rule refuses every non-connect EXECUTE.)
           PLANT P-PL: drop the [not conn.secure] arm -> "plain: own request, no
           expires_at" rows red. *)
        else if Model.field exec "author" <> None
                && ((not conn.secure) || not (authored_by_session_peer conn exec))
                && Model.field exec "expires_at" = None then
          err 400 "invalid_request" ~message:"an unprotected request (carried, or on a binding that is not secure) carries expires_at"
        (* A non-connect EXECUTE with NO `author` is 401 authentication_failed: §5.2's
           signature step is what an absent author fails (close-out B C-14). The
           connect path never reaches here.

           DELETED: 0.8.3.26's 401 not_session_author, RETIRED at the fold (core §4.7
           "Retired (0.8.3.27): not_session_author"; MUST NOT be emitted; an EXECUTE with
           no author outside the connect path is the 401 above, at the signature step,
           §5.2a). An authored EXECUTE on a session is verified on its own
           author, capability, audience and signature, whoever sent it, and a CARRIED
           one runs under its OWN `capability` and nothing else: the caller's capability
           below is the request's `capability` resolved in its own `included`, and
           verify_request's leaf grantee == author refuses a carrier's grant. Nothing on
           this path reads the session's grant, the floor or the session peer's policy
           entry. *)
        else if Model.field exec "author" = None then
          err 401 "authentication_failed" ~message:"no author on a non-connect EXECUTE"
        else
        (* S-5's pinned order: chain, scope and expiry (403) -> revocation of every link
           (403). verify_request decides the chain and reports the time; the
           expiry codes are answered AFTER check_permission, and revocation after them. *)
        let temporal_refusal = ref None in
        let deadline_passed =
          match Model.uint_field exec "expires_at" with
          | Some e -> Capability.request_expired ~now:(now_ms ()) e
          | None -> false
        in
        match Capability.verify_request ~deadline_passed ~local_peer:t.local_peer ~store:t.store env with
        | exception Capability.Unresolvable_grantee -> err 401 "unresolvable_grantee"
        (* -41-B G4: an address under a format this peer does not run, named by `request`
           (§3.3 names the envelope; the boundary has no reason to withhold it). *)
        | Capability.Req_unsupported_format -> err 400 "unsupported_content_hash_format"
        (* core 0.8.4.14 §5.2a (-L): an author or a single-sig granter whose key_type this
           peer does not verify, at the signature / chain step it belongs to. *)
        | Capability.Req_unsupported_key_type -> err 400 "unsupported_key_type"
        | Capability.Req_authn_fail -> err 401 "authentication_failed"
        (* §5.2's order: the author's deadline, immediately after the signature. *)
        | Capability.Req_request_expired -> err 403 "request_expired"
        | Capability.Req_authz_deny -> err 403 "capability_denied"
        (* BEFORE (2026-11-19 -> 11-27, -K DRAFT 2): Req_revoked -- no issuance record AND
           a held marker on a link -- answered capability_revoked here, in the chain step.
           0.8.3.34 moves the record to §5.2 step 4b, below revocation. *)
        | Capability.Req_chain_too_deep -> err 400 "chain_depth_exceeded"
        | (Capability.Req_allow | Capability.Req_expired | Capability.Req_not_yet_valid) as verdict -> (
            (* S-6: an expired link is 403 capability_expired, a not-yet-valid one 403
               capability_not_yet_valid -- remedies differ from a scope denial. *)
            (match verdict with
             | Capability.Req_expired -> temporal_refusal := Some "capability_expired"
             | Capability.Req_not_yet_valid -> temporal_refusal := Some "capability_not_yet_valid"
             | _ -> ());
            (* The §1.4 address gate that used to sit here has moved ABOVE the verdict —
               §4.7 0.8.2.6 orders it before authentication. Reaching this arm at all now
               means the path is local. *)
            let path = addr_path in
              (* Amendment DRAFT 2 F128 (CORE-TREE-PATH-FLEX-1): RESOURCE ADMISSION, after
                 the chain and before handler resolution (§5.2's order tail, §6.5's
                 diagram): an entry of `resource.targets` that canonicalizes to NEVER_MATCH
                 (`./`, `../`, `*/`) is 400 invalid_path whatever the caller holds and
                 whether or not a handler exists -- it is a fault in the caller's own
                 bytes. Until DRAFT 2 it reached check_permission (403 capability_denied)
                 or handler resolution (404).
                 PLANT P-F128: drop this arm -> m1_amend2 "F128" rows red. *)
              if resource_inadmissible t exec then
                err 400 "invalid_path" ~message:"a resource target is not admissible (section 5.4)"
              else
              match resolve_handler t path with
              | None -> err 404 "handler_not_found" ~message:path
              | Some (pattern, _suffix) -> (
                  let caller_cap =
                    Option.bind (Model.bytes_field exec "capability") (fun c -> Model.included_get env c)
                  in
                  match caller_cap with
                  | None -> err 403 "capability_denied"
                  | Some cap -> (
                      (* §PR-8: resolve the cap's granter once at the dispatch
                         site, THROUGH THE REQUEST'S VIEW; the grant resource patterns
                         canonicalize against it. A multi-signature root frames at the
                         local peer (landed M6: valid only locally); a single-signature granter that does
                         not resolve has NO frame and the request is refused below --
                         never framed at the local peer (D8: until 2026-10-11 it was). *)
                      (* -41-B G7: through what the request carries; the granter was
                         already resolved from `included` at the chain step. *)
                      let granter_peer =
                        Capability.granter_frame ~local_peer:t.local_peer
                          ~resolve_fn:(Capability.resolve_carried env.included) cap
                      in
                      (* S-13 rev 4: the target handler's declared constraint keys, read
                         from its stored system/handler; absent = none (every built-in). *)
                      let constraint_keys = handler_constraint_keys t pattern in
                      (* core -G G4: check_permission's loop, answering the entry it MATCHED
                         -- the first of the presented capability's `grants`, in order, that
                         passes every test ([Capability.matched_grant]). This is the entry a
                         handler applying a grant's `allowances` / `constraints` applies; no
                         handler on this peer applies either (it hosts no EXTENSION-QUERY /
                         -SUBSTITUTE), so it is held here and not threaded further, and no
                         handler re-selects an entry from the caller's `grants`. *)
                      let matched =
                        match granter_peer with
                        | None -> None
                        | Some granter_peer ->
                            Capability.matched_grant ~constraint_keys ~local_peer:t.local_peer ~granter_peer exec cap
                              ~handler_pattern:pattern
                      in
                      let permitted = matched <> None in
                      match permitted with
                      | false -> err 403 "capability_denied"
                      | true when !temporal_refusal <> None -> err 403 (Option.get !temporal_refusal)
                      (* Revocation, after chain, scope and expiry: a chain with a marker on
                         any link, or a link that does not resolve, is 403
                         capability_revoked (L-18, S-7). *)
                      | true
                        when Capability.is_revoked ~carried:true ~local_peer:t.local_peer ~store:t.store cap
                               env.Model.included ->
                          err 403 "capability_revoked"
                      (* §5.2 step 4b (core 0.8.3.34): the issuance record of the root, its
                         own step after revocation -- a root this peer signed whose record it
                         does not hold is 403 capability_denied. A failed read raises (500). *)
                      | true
                        when not (Capability.holds_root_record ~carried:true ~local_peer:t.local_peer ~store:t.store cap
                                    env.Model.included) ->
                          err 403 "capability_denied" ~message:"no issuance record of the root (section 5.2 step 4b)"
                      | true -> (
                          (* §6.5 (0.8.3.13): "The handler grant is validated AFTER
                             check_permission, and before the handler step [MUST]."
                             Order: 404 handler_not_found (resolution) -> 403
                             capability_denied (check_permission) -> 403
                             permission_denied (the grant) -> 501 (no body) -> the
                             handler. §9.1: "This applies to every handler,
                             language-native or entity-native: a missing grant is never
                             passed over." The pre-auth connect route above has no
                             check_permission and no grant step (§6.5's chart). *)
                          (* Close-out B B-2: a handler this peer installs itself
                             that declares no scope holds NO grant, and only for it
                             is the absence accepted -- read as admitting nothing
                             ([own_no_scope]). Any other missing grant is 403
                             permission_denied. *)
                          (* our drift 1 (§6.1 *No runnable body*, §6.8 item 1's exception):
                             ANY resolved compiled handler with no grant scope and no grant is
                             admitted with no authority of its own ([tree_no_grant_scope]); it
                             has a runnable body only if this peer installed it
                             ([body_bound]), so one written into the tree answers 501 below. *)
                          let own_grant =
                            if own_no_scope t (strip_local t pattern) then Ok None
                            else if tree_no_grant_scope t pattern then Ok None
                            else Result.map Option.some (own_grant_verdict t (strip_local t pattern))
                          in
                          match own_grant with
                          | Error refusal -> refusal
                          (* 0.8.3.40 (`once` leaves the core): §5.2's `once` step, which
                             followed operation-existence here (501 once_unsupported), is
                             removed. A request carrying `once` is served as if it were
                             absent (§2.10). BEFORE (until 2026-12-01): `once: true` was 501
                             once_unsupported, after a 501 unsupported_operation arm. *)
                          | Ok own_grant ->
                          (* a language-native body only where this peer installed it
                             ([body_bound]); anything else is the entity-native arm, which
                             answers 501 for a handler with no expression_path. *)
                          match (if body_bound t pattern then strip_local t pattern else "") with
                          (* §6.3 needs the caller's capability and the OWNING
                             handler's pattern, and BOTH are CARRIED from here
                             rather than recomputed: the handler-level check MUST
                             run against the same authority the dispatch check
                             resolved, and recomputing invites the two to drift
                             (§6.8 -- the authority is selected by who named the
                             path). [pattern] is the owner's (§6.3, 0.8.2.23); for
                             the tree handler owner and runner coincide, so the
                             distinction is not observable here, but the argument
                             is named for the owner because that is what the
                             parameter means. *)
                          | "system/tree" -> tree_handler t ~included:env.Model.included ~caller_cap ~pattern exec
                          | "system/capability" ->
                              capability_handler t ~included:env.Model.included exec ~caller_cap
                          | "system/handler" -> handlers_handler t ~caller_cap:cap ~included:env.Model.included exec
                          | "system/type" -> types_handler t exec
                          (* Core proposal C DRAFT 5 item 3c; 0.8.3.32 X-2: a remote
                             caller's keep. `included` is handed over ONLY to resolve the
                             presented capability's granter for the get-P check; `keep`
                             reads no target and no identity from it. *)
                          | "system/signature" ->
                              signature_handler t ~included:env.Model.included ~caller_cap:(Some cap) exec
                          (* §7a conformance handlers — only resolvable when bootstrapped
                             under --validate (off by default → resolve_handler 404s). *)
                          | "system/validate/echo" -> echo_handler t exec
                          (* §1.4 PD-2 needs the handler's VALIDATED own grant (§6.8,
                             carried from the step above, never re-read) and the parent
                             [included] (the §7a.2a bundle base). Both were computed
                             above, so they are CARRIED rather than recomputed. *)
                          | "system/validate/dispatch-outbound" -> (
                              match own_grant with
                              | Some own_grant ->
                                  dispatch_outbound_handler t conn exec ~own_grant ~included:env.Model.included
                              | None -> err 403 "permission_denied" ~message:"handler grant missing")
                          (* A dynamically-registered handler (§6.13(a)): no in-process
                             body — dispatch its entity-native body at [pattern]. *)
                          | _ -> entity_native_dispatch t pattern))))
      end
      with
      | Capability.Unresolvable_grantee -> err 401 "unresolvable_grantee"
      (* Amendment DRAFT 2 D-2: a caller's bad bytes are never a 500. An entity the
         CALLER sent that is not one, or whose hash lies, reaching a read below member
         types (a `params.data` member a handler reads as an entity, say) is the
         caller's fault and is answered as the boundary answers it. Nothing this peer
         builds raises these: [Model.make] computes its hash. *)
      | Model.Bad_entity _ -> err 400 "invalid_request"
      | Model.Hash_mismatch _ -> err 400 "hash_mismatch"
      | Model.Unsupported_hash_format _ -> err 400 "unsupported_content_hash_format"
      (* core -K DRAFT 2 §3.3's `500` row (and §11.1): a store bind, unbind or read that
         failed is 500 storage_error -- never an answer of absence (404), never a shorter
         listing -- and a full store is 507 storage_full. This store cannot fail (see
         Store's header); these arms are what its test seam raises. *)
      | Store.Storage_error m -> err 500 "storage_error" ~message:m
      | Store.Storage_full m -> err 507 "storage_full" ~message:m
      | _ -> err 500 "internal_error"
    in
    (* core -K DRAFT 2 K7 (§6.10): a registered Phase 1 consumer that failed AFTER the
       commit HALTED; the write stands and answers 207 (§3.3 "binding committed but
       cascade halted"). A refusal is not turned into a 207: only a 200 is. The draft's
       "naming the consumer that halted" has no carrier in the core text this peer is
       built to (§3.3 points at SYSTEM-COMPOSITION §2.7A's system/tree/partial-result,
       which is not vendored), so the result is the write's own and the halted names are
       not put on the wire (SPEC-AMBIGUITY-LOG A-K2-3). Halts were cleared when this
       EXECUTE began, so only its own writes count. *)
    let halts = Store.take_halts t.store in
    (* NOT on the connect path: authenticate's own write is its token's issuance record,
       and a 207 there would read to the initiator as a refused handshake while this end
       has established the session. The halt is recorded and dropped (A-K2-3). *)
    let outcome =
      if outcome.status = 200 && halts <> [] && not (is_connect_uri t uri) then { outcome with status = 207 } else outcome
    in
    let response = Wire.make_response ~request_id ~status:outcome.status ~result:outcome.result in
    Some { Model.root = response; included = outcome.included }
  end

(* ── bootstrap (§6.9) ─────────────────────────────────────────────────────── *)

let op_spec input output =
  let f k v = match v with Some s -> [ (Cbor.Text k, Cbor.Text s) ] | None -> [] in
  Cbor.Map (f "input_type" input @ f "output_type" output)

let create ~(seed : string) ~(open_grants : bool) ?(conformance = false) () : t =
  let identity = Identity.of_seed seed in
  let store = Store.create () in
  let local_peer = identity.peer_id in
  let t =
    { identity; store; local_peer; open_grants; conformance;
      handshakes = { lock = Mutex.create (); window = 0.; count = 0; per_second = handshakes_per_second };
      conn_lock = Mutex.create (); last_sweep = Unix.gettimeofday ();
      }
  in
  (* local identity entity is in the store (root-granter resolution) *)
  Store.put_entity store identity.peer_entity;
  (* publish the 54 core types (§9.5), the type handler's 3 (§9.5's conditional class; system/type
     is registered below) and the 2 keep types: 59 ([Type_defs.publish]) *)
  Type_defs.publish store ~local_peer;
  (* bootstrap handlers: handler entity at pattern, interface at index, grant *)
  List.iter
    (fun (pattern, name, ops) ->
      let operations = Cbor.Map (List.map (fun (o, (i, ou)) -> (Cbor.Text o, op_spec i ou)) ops) in
      (* Revision 14 S-15: each built-in DECLARES its scope ([own_grants_for]) as the
         internal_scope on its system/handler entity, and its grant is exactly that. The
         tree declares NOTHING as its own (internal_scope []) and get + put over /*/* as
         its max_scope -- its serve bound (§6.3/§6.8 row 1), never its authority. *)
      let handler_e =
        Model.make ~typ:"system/handler"
          (Cbor.Map
             ([ (Cbor.Text "interface", Cbor.Text ("system/handler/" ^ pattern));
                (Cbor.Text "internal_scope", Cbor.Array (own_grants_for pattern)) ]
             @ match max_scope_for pattern with Some m -> [ (Cbor.Text "max_scope", Cbor.Array m) ] | None -> []))
      in
      Store.bind store ~path:("/" ^ local_peer ^ "/" ^ pattern) handler_e;
      let interface_e =
        Model.make ~typ:"system/handler/interface"
          (Cbor.Map
             [ (Cbor.Text "pattern", Cbor.Text pattern);
               (Cbor.Text "name", Cbor.Text name);
               (Cbor.Text "operations", operations) ])
      in
      Store.bind store ~path:("/" ^ local_peer ^ "/system/handler/" ^ pattern) interface_e;
      (* §6.8 step 3 validates the grant's SIGNATURE at dispatch (0.8.3.13), so it is
         bound at the §3.5 pointer beside the grant. It was minted and DISCARDED
         ([let token, _]) until 2026-10-01; with validation in place that would
         answer 403 permission_denied to every request to every bootstrap handler. *)
      (* B-2: a built-in that declares no scope is minted nothing ([declares_no_scope]). *)
      if not (declares_no_scope pattern) then begin
        let token, sgn = mint_token t ~grantee_hash:identity.identity_hash ~grants:(own_grants_for pattern) () in
        Store.bind store ~path:("/" ^ local_peer ^ "/system/capability/grants/" ^ pattern) token;
        Store.bind store ~path:("/" ^ local_peer ^ "/system/signature/" ^ Model.hex token.hash) sgn
      end)
    bootstrap_handlers;
  (* §6.9a Peer Authority Bootstrap (L0 write-set): the self-owner capability (a root
     cap, full scope over /{peer_id}/*, grantee = own identity, §6.9a.0 detached-sig
     shape: cap token at the hex policy path + its self-signature at the §3.5 pointer)
     and the default scope-template entry. Read back by authenticate (dual-form lookup).
     [open_grants] selects the degenerate [default → *] (= retired --debug-open-grants). *)
  let policy_base = "/" ^ local_peer ^ "/system/capability/policy/" in
  let owner_token, owner_sig =
    mint_token t ~grantee_hash:identity.identity_hash ~grants:(owner_grants t) ()
  in
  Store.bind store ~path:(policy_base ^ Model.hex identity.identity_hash) owner_token;
  Store.bind store ~path:("/" ^ local_peer ^ "/system/signature/" ^ Model.hex owner_token.hash) owner_sig;
  let default_grants = if open_grants then open_grants_scope () else discovery_floor () in
  let default_entry =
    Model.make ~typ:"system/capability/policy-entry"
      (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text "default"); (Cbor.Text "grants", Cbor.Array default_grants) ])
  in
  Store.bind store ~path:(policy_base ^ "default") default_entry;
  (* §7a conformance handlers — bootstrap the two test-handlers' tree entities (handler
     entity at pattern, interface at index, grant) ONLY under --validate, so resolve_handler
     finds them. Off by default: not bootstrapped → unreachable (404). dispatch-outbound is a
     standing outbound originator and must never ship live in a production peer. *)
  if conformance then
    List.iter
      (fun (pattern, name, ops) ->
        let operations = Cbor.Map (List.map (fun (o, (i, ou)) -> (Cbor.Text o, op_spec i ou)) ops) in
        let handler_e =
          Model.make ~typ:"system/handler"
            (Cbor.Map
               [ (Cbor.Text "interface", Cbor.Text ("system/handler/" ^ pattern));
                 (Cbor.Text "internal_scope", Cbor.Array (own_grants_for pattern)) ])
        in
        Store.bind store ~path:("/" ^ local_peer ^ "/" ^ pattern) handler_e;
        let interface_e =
          Model.make ~typ:"system/handler/interface"
            (Cbor.Map
               [ (Cbor.Text "pattern", Cbor.Text pattern);
                 (Cbor.Text "name", Cbor.Text name);
                 (Cbor.Text "operations", operations) ])
        in
        Store.bind store ~path:("/" ^ local_peer ^ "/system/handler/" ^ pattern) interface_e;
        (* §6.8: the grant MUST exist at system/capability/grants/{pattern} and a
           handler with no valid grant does not run — so this bind is the ceiling row 1
           intersects against, not bookkeeping. echo declares nothing and (B-2, 2026-10-13) holds NO grant (it
           took the deleted default self-grant 2026-10-01 to 2026-10-12, then []). dispatch-outbound
           declares a NARROW one, because it dispatches onward: with a
           wide grant, consulting it and skipping it give the same answer on every
           input, so the confused-deputy discriminator cannot fire and a bypass reads as
           conformant (GUIDE-CONFORMANCE §7a.1 makes the narrowness a scaffold-contract
           requirement). *)
        (* B-2: echo declares nothing and is minted nothing ([declares_no_scope]). *)
        if not (declares_no_scope pattern) then begin
          let token, sgn = mint_token t ~grantee_hash:identity.identity_hash ~grants:(own_grants_for pattern) () in
          Store.bind store ~path:("/" ^ local_peer ^ "/system/capability/grants/" ^ pattern) token;
          (* §6.8 step 3: the signature is validated at dispatch -- bound, not discarded. *)
          Store.bind store ~path:("/" ^ local_peer ^ "/system/signature/" ^ Model.hex token.hash) sgn
        end)
      conformance_handlers;

  t
