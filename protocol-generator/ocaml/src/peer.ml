(* Peer assembly — bootstrap, the four MUST system handlers (§6.2: tree, handler,
   capability, connect), the dispatch chain (§6.5), and per-connection state.

   Spec-first: the handshake (§4.1/§4.6 three-check proof-of-possession), the
   dispatch chain order (verify → resolve → check_permission → handler), and the
   §4.4 initial-grant delivery are derived directly from V7. Transport lives in
   [Transport]; this module is the pure protocol brain (one connection's state +
   a function from inbound envelope to outbound response envelope). *)

(* Per-connection state (§4.2 connection state is per-connection). *)
type conn = {
  mutable established : bool;
  mutable issued_nonce : string option;     (* nonce we issued in our hello response *)
  mutable hello_peer_id : string option;    (* initiator's claimed peer_id from hello *)
  mutable hello_done : bool;   (* a hello was answered here (§4.7 step 3: a second one is out of order) *)
  (* §6.13(b) handler-facing outbound seam: send an EXECUTE envelope over this
     connection and await its correlated EXECUTE_RESPONSE (§6.11 reentry). Set by the
     transport; None when the request did not arrive over a reentrant connection. *)
  mutable outbound : (Model.envelope -> Model.envelope option) option;
  (* The same seam with a PER-REQUEST deadline in seconds (R-h, GUIDE-CONFORMANCE
     §7a.1b / §6.11(c)): the timer belongs to the CALL, never to the connection. None
     on a connection that cannot honour one -- the caller then answers as for a
     missing seam rather than silently waiting without the deadline. *)
  mutable outbound_within :
    (Model.envelope -> float -> [ `Reply of Model.envelope | `Closed | `Timeout ]) option;
  out_counter : int Atomic.t;               (* connection-scoped outbound request_id counter; next_out_request_id only *)
  (* S-9: the transport's hook that ends this session (it shuts the socket down), and the
     remote key it authenticated as. *)
  mutable close_session : (unit -> unit) option;
  mutable remote_identity : string option;
}

type t = {
  identity : Identity.t;
  store : Store.t;
  local_peer : string;
  open_grants : bool;      (* --debug-open-grants: mint a wide admin cap (§ test harness) *)
  conformance : bool;      (* --validate: register the system/validate/* conformance handlers (§7a) *)
  (* S-9: live sessions by the remote key's system/peer hash, so binding a revocation (or
     a deny entry without `before`) can end every session with that key. *)
  sessions : (string, conn list) Hashtbl.t;
  sess_mu : Mutex.t;
  (* S-9: the BOUNDED CACHE of floor-only peer revocations (private state, FIFO,
     [peer_revocation_cache_size]): key hash -> [revocation; its signature; the key's
     system/peer], kept whole so the entry can be bound if the key gains authority. *)
  rev_cache : (string, Model.entity list) Hashtbl.t;
  rev_order : string Queue.t;
  rev_mu : Mutex.t;
}

let new_conn () =
  { established = false; issued_nonce = None; hello_peer_id = None; hello_done = false;
    outbound = None; outbound_within = None; out_counter = Atomic.make 0; close_session = None;
    remote_identity = None }

(* A fresh outbound request_id for this connection, taken ATOMICALLY. It was an
   increment and a separate read. Under OCaml 5.2 systhreads on one domain no poll
   point sits between them, so it did not race here. go, haskell and lean had the same
   shape, and there it DID race: two sub-dispatches sent one request_id, and one reply
   reached the wrong caller (§6.11(b) cross-talk, 2026-10-01). Hardened, not fixed. *)
let next_out_request_id conn = "out-" ^ string_of_int (Atomic.fetch_and_add conn.out_counter 1 + 1)

(* A handler outcome: status, result entity, and any protocol entities to bundle. *)
type outcome = { status : int; result : Model.entity; included : (string * Model.entity) list }

let ok ?(included = []) result = { status = 200; result; included }
let err ?message status code = { status; result = Wire.error_result ?message code; included = [] }

(* ── randomness (nonce; §4.6 SHOULD ≥32-byte CSPRNG) ──────────────────────── *)

let random_bytes (n : int) : string =
  let fd = Unix.openfile "/dev/urandom" [ Unix.O_RDONLY ] 0 in
  Fun.protect ~finally:(fun () -> Unix.close fd) (fun () -> Wire.read_exact fd n)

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

(* §6.8's pinned DEFAULT SELF-GRANT (ENTITY-CORE-PROTOCOL 0.8.2.3) for a handler
   that declares neither [requested_scope] nor [internal_scope]:

     grant_scope = manifest.data.requested_scope
                or manifest.data.internal_scope
                or [ { handlers:   {include: ["*"]}
                     , operations: {include: ["*"]}
                     , resources:  {include: ["/*/*"]}
                     ; peers: OMITTED -- defaults to {include: [local_peer_id]} (§3.6)
                     } ]

   "...an implementation that reads `[]` literally produces handlers that cannot
   function." [resources] spans every namespace of the LOCAL store; [peers] is what
   keeps it local, and it is deliberately ABSENT (§3.6 default), not ["*"].

   This peer bound [] for every bootstrap handler and defaulted register to [] until
   2026-10-01. Harmless while nothing read the grant as a ceiling; under 0.8.3.2 the
   own grant IS the serve bound of every handler without max_scope, and [] on
   system/tree refuses every row-1 tree access. *)
let default_self_grant () : Cbor.t list =
  [ grant ~handlers:[ "*" ] ~resources:[ "/*/*" ] ~operations:[ "*" ] () ]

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
   before trusting) or a policy-entry (scope template). *)
let seed_entry_grants (t : t) (e : Model.entity) : Cbor.t list =
  let grants_of () = match Model.field e "grants" with Some (Cbor.Array l) -> l | _ -> [] in
  if String.equal e.typ "system/capability/token" then begin
    let sig_path = "/" ^ t.local_peer ^ "/system/signature/" ^ Model.hex e.hash in
    match Store.get_at t.store ~path:sig_path with
    | Some sgn when Identity.verify_signature sgn t.identity.peer_entity -> grants_of ()
    | _ -> []   (* unverifiable seed cap → no authority *)
  end
  else if String.equal e.typ "system/capability/policy-entry" then grants_of ()
  else []

(* §6.9a authenticate-time derivation: dual-form lookup (hex → Base58 → default),
   then UNION the matched scope with the §4.4 discovery floor (v7.62 §8). *)
let derive_seed_grants (t : t) ~(remote_peer : Model.entity) ~(remote_peer_id : string) : Cbor.t list =
  let base = "/" ^ t.local_peer ^ "/system/capability/policy/" in
  let entry =
    match Store.get_at t.store ~path:(base ^ Model.hex remote_peer.hash) with
    | Some e -> Some e
    | None -> (
        match Store.get_at t.store ~path:(base ^ remote_peer_id) with
        | Some e -> Some e
        | None -> Store.get_at t.store ~path:(base ^ "default"))
  in
  let floor = discovery_floor () in
  let policy_grants = match entry with None -> [] | Some e -> seed_entry_grants t e in
  if policy_grants = [] then floor else floor @ policy_grants

let now_ms () = Int64.of_float (Unix.gettimeofday () *. 1000.)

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
let mint_token (t : t) ~grantee_hash ?parent ?created_at ?expires_at
    ~(grants : Cbor.t list) () : Model.entity * Model.entity =
  let created = match created_at with Some c -> c | None -> now_ms () in
  let data =
    (Cbor.Text "granter", Cbor.Bytes t.identity.identity_hash)
    :: (Cbor.Text "grantee", Cbor.Bytes grantee_hash)
    :: (Cbor.Text "grants", Cbor.Array grants)
    :: (Cbor.Text "created_at", Cbor.Uint created)
    :: (match expires_at with Some e -> [ (Cbor.Text "expires_at", Cbor.Uint e) ] | None -> [])
    @ (match parent with Some p -> [ (Cbor.Text "parent", Cbor.Bytes p) ] | None -> [])
  in
  let token = Model.make ~typ:"system/capability/token" (Cbor.Map data) in
  (token, Identity.sign_entity t.identity token)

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
let outbound_dispatch (t : t) (conn : conn) ~(uri : string) ~(operation : string)
    ~(params : Model.entity) ?(resource : Cbor.t option) ?(deadline_ms : int64 option)
    ~(capability : Model.entity option)
    ~(granter_peers : Model.entity list) ~(capability_signatures : Model.entity list) ()
    : [ `Reply of Model.envelope | `No_seam | `Closed | `Timeout ] =
  let send : (Model.envelope -> [ `Reply of Model.envelope | `No_seam | `Closed | `Timeout ]) option =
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
      let request_id = next_out_request_id conn in
      let exec =
        Wire.make_execute ~request_id ~uri ~operation ~params ?resource
          ~author:t.identity.identity_hash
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
      send { Model.root = exec; included }

(* ── S-9: peer key revocation (post-0.8.3.25 rev 4-6) ────────────────────────────

   A `system/peer/revocation {peer, revoked_at, reason?}` signed by the revoked key itself
   is accepted from the `included` of ANY envelope -- including one whose request is
   then refused -- when its signature's signer is `peer` and verifies against that key.
   What is kept is decided by the authority the key holds HERE:
     - DURABLE / EXPIRING -- the key is named in a policy or deny entry, holds or granted
       a STORED capability link (bound in this peer's own tree; content-store presence is
       not storage, rev 6), or the revocation arrives beside a chain rooted here that
       verifies here and names the key: BOUND at system/peer/revocations/{hex(peer)}
       (grow-only; this peer never discards, so "MAY be removed once D >= ..." never
       happens and the expiring tier is permanent in practice). The chain case is
       charged to that chain's root grantee, in private state only.
     - FLOOR ONLY: held in a BOUNDED CACHE of [peer_revocation_cache_size] entries
       (FIFO), consulted wherever the subtree is, and bound if the key gains authority
       while cached.
   Enforcement: a revoked key (or one denied without `before`) -- authenticate 401
   peer_revoked; a request it authors 403 peer_revoked; a chain with a link it granted or
   holds capability_revoked, except a multi-granter root, where its signature stops
   counting toward `threshold` (Capability.is_revoked); and binding it (or caching it, or
   a deny entry without `before`) ends every live session authenticated as that key. *)
let peer_revocation_cache_size = 1024

(* S-7 rev 5: every durable write a chain makes possible counts against a declared quota
   of the chain's ROOT GRANTEE. Counter names are private-state keys, never paths. *)
let case_b_quota_per_root_grantee = 1024
let quota_counter_grantee (h : string) = "quota-grantee:" ^ Model.hex h
let quota_counter_revoker (h : string) = "quota-revoker:" ^ Model.hex h

let cache_mem (t : t) (h : string) : bool = Mutex.protect t.rev_mu (fun () -> Hashtbl.mem t.rev_cache h)

let cache_find (t : t) (h : string) : Model.entity list option =
  Mutex.protect t.rev_mu (fun () -> Hashtbl.find_opt t.rev_cache h)

let cache_add (t : t) (h : string) (stmt : Model.entity list) : unit =
  Mutex.protect t.rev_mu (fun () ->
    if not (Hashtbl.mem t.rev_cache h) then begin
      Hashtbl.replace t.rev_cache h stmt;
      Queue.push h t.rev_order;
      while Queue.length t.rev_order > peer_revocation_cache_size do
        Hashtbl.remove t.rev_cache (Queue.pop t.rev_order)
      done
    end)

(* A key's state: the tree (bound revocation, deny entry) and then the cache. *)
let key_status (t : t) (h : string) : [ `Revoked | `Denied_before of int64 | `Clear ] =
  match Capability.key_status_in_store ~local_peer:t.local_peer ~store:t.store h with
  | `Clear when cache_mem t h -> `Revoked
  | st -> st

(* "A key that is revoked, or denied without `before`" -- the authenticate and author test. *)
let key_totally_revoked (t : t) (h : string) : bool = key_status t h = `Revoked

(* The [key_revoked] the chain checks take: does the key's state revoke a link stamped
   [stamp] (its created_at)? *)
let key_revoked_for (t : t) (h : string) ~(stamp : int64 option) : bool = Capability.revokes_stamp (key_status t h) ~stamp

let register_session (t : t) (h : string) (conn : conn) : unit =
  conn.remote_identity <- Some h;
  Mutex.protect t.sess_mu (fun () ->
    let l = Option.value ~default:[] (Hashtbl.find_opt t.sessions h) in
    Hashtbl.replace t.sessions h (conn :: l))

(* The transport calls this when a connection ends, so the registry does not grow. *)
let session_closed (t : t) (conn : conn) : unit =
  match conn.remote_identity with
  | None -> ()
  | Some h ->
      Mutex.protect t.sess_mu (fun () ->
        match List.filter (fun c -> c != conn) (Option.value ~default:[] (Hashtbl.find_opt t.sessions h)) with
        | [] -> Hashtbl.remove t.sessions h
        | l -> Hashtbl.replace t.sessions h l)

(* "Binding a revocation, or a deny entry without `before`, ends every session with that
   key": its sessions close as truncated (the transport shuts the socket down). *)
let end_sessions (t : t) (h : string) : unit =
  let conns =
    Mutex.protect t.sess_mu (fun () ->
      let l = Option.value ~default:[] (Hashtbl.find_opt t.sessions h) in
      Hashtbl.remove t.sessions h;
      l)
  in
  List.iter (fun c -> match c.close_session with Some f -> (try f () with _ -> ()) | None -> ()) conns

(* [verified_peer_revocation] -- a system/peer/revocation whose `peer` resolves to a
   system/peer of exactly that hash, with a signature in [sigs] whose target is the
   revocation, whose signer IS `peer`, and that verifies against that key. *)
let verified_peer_revocation ~(lookup : string -> Model.entity option) ~(sigs : Model.entity list) (e : Model.entity)
    : (string * Model.entity * Model.entity) option =
  if not (String.equal e.Model.typ "system/peer/revocation") then None
  else
    match Model.bytes_field e "peer" with
    | None -> None
    | Some ph -> (
        match lookup ph with
        | Some pe when String.equal pe.Model.typ "system/peer" && String.equal pe.Model.hash ph ->
            Option.map (fun s -> (ph, pe, s))
              (List.find_opt
                 (fun s ->
                   String.equal s.Model.typ "system/signature"
                   && Model.bytes_field s "target" = Some e.Model.hash
                   && Model.bytes_field s "signer" = Some ph
                   && Identity.verify_signature s pe)
                 sigs)
        | _ -> None)

(* Does a capability link NAME the key -- as granter, grantee, or a multi-granter root's
   signer? *)
let link_names_key (link : Model.entity) (ph : string) : bool =
  Model.bytes_field link "granter" = Some ph
  || Model.bytes_field link "grantee" = Some ph
  || (match Capability.multi_granter_of_entity link with Some mg -> List.mem ph mg.Capability.signers | None -> false)

(* DURABLE authority here: named in a policy entry (either key form) or a deny entry,
   or holds / granted a STORED capability link -- one bound in this peer's own tree. *)
let holds_durable_authority (t : t) (ph : string) (pe : Model.entity) : bool =
  let base = "/" ^ t.local_peer ^ "/system/capability/policy/" in
  Store.get_at t.store ~path:(base ^ Model.hex ph) <> None
  || (match Identity.peer_id_of pe with Some pid -> Store.get_at t.store ~path:(base ^ pid) <> None | None -> false)
  || Store.get_at t.store ~path:(Capability.peer_deny_path ~local_peer:t.local_peer ph) <> None
  || List.exists
       (fun (_, (e : Model.entity)) -> String.equal e.Model.typ "system/capability/token" && link_names_key e ph)
       (Store.all_bindings t.store)

let cached_keys_with_peer_id (t : t) (pid : string) : string list =
  Mutex.protect t.rev_mu (fun () ->
    Hashtbl.fold
      (fun h stmt acc -> match stmt with [ _; _; pe ] when Identity.peer_id_of pe = Some pid -> h :: acc | _ -> acc)
      t.rev_cache [])

let bind_peer_revocation (t : t) ((ph, pe, s) : string * Model.entity * Model.entity) (e : Model.entity) : unit =
  (* The key's system/peer and the signature go into the content store with it, so the
     bound statement stays verifiable from this peer's own state. *)
  Store.put_entity t.store pe;
  Store.put_entity t.store s;
  ignore (Store.bind_if_absent t.store ~path:(Capability.peer_revocation_path ~local_peer:t.local_peer ph) e)

(* A cached revocation whose key has GAINED durable authority is bound. Called with the
   keys a write may have given authority to. *)
let promote_cached (t : t) (keys : string list) : unit =
  List.iter
    (fun ph ->
      match cache_find t ph with
      | Some [ e; s; pe ] when holds_durable_authority t ph pe -> bind_peer_revocation t (ph, pe, s) e
      | _ -> ())
    keys

(* ── connect handler (§4.1, §4.6) ─────────────────────────────────────────── *)

let entity_field (e : Model.entity) (key : string) : Model.entity option =
  Option.map Model.of_cbor (Model.field e key)

(* A field of [params] read as §4.7 step 4 reads a negotiated hello list: absent, an
   array of text (its declared type), or present but not of its declared type. *)
let text_array (params : Model.entity) (key : string) =
  match Model.field params key with
  | None -> `Absent
  | Some (Cbor.Array l) when List.for_all (function Cbor.Text _ -> true | _ -> false) l ->
      `List (List.filter_map (function Cbor.Text s -> Some s | _ -> None) l)
  | Some _ -> `Mistyped

(* A peer_id DECODES when it is §7.4's decode_peer_id: Base58, two well-formed
   varints, a non-empty digest -- and nothing else. "It does NOT check the form:
   is_canonical_peer_id (§5.2) does that." A decoding peer_id in a form §1.5 does not
   admit -- an unallocated key_type or hash_type, the SHA-256 form of an Ed25519 key, or
   a digest of the WRONG LENGTH -- is §4.7 step 7 at hello (§4.6 step 3's place at
   authenticate), 400 unsupported_key_type, never step 4's invalid_request.
   UNTIL post-0.8.3.24 rev 1 X-6 this also refused an Ed25519 (0x01, hash_type 0x00 /
   0x01) digest other than 32 bytes as "does not decode", reading §1.2's length rule
   (which governs content_hash values, not peer-ids) and §1.2's Status paragraph, which
   still says invalid_request is kept for "a digest of the wrong length for its declared
   types". The proposal does not edit §1.2; X-6 is the ruling built here, and the §1.2
   sentence is a known text gap (recipe SITES). PLANT X6p: restore the length test. *)
let decode_peer_id (s : string) : Peer_id.components option =
  match Peer_id.parse s with
  | exception _ -> None
  | c -> Some c

let params_of (exec : Model.entity) : Model.entity option =
  try entity_field exec "params" with _ -> None

(* §4.7 "Refusal order across rows" (0.8.3.5, TOTAL at 0.8.3.14) — R-f′ of
   SWEEP-RECIPE-0.8.3.13-to-0.8.3.19. Step 1 (pre-admission) is the frame layer's.
   Here: 2 operation → 3 state → 4 structure → 5 protocols → 6 hash_formats → 7 key
   types; an input failing several rows is answered by the FIRST. *)
let connect_handler (t : t) (conn : conn) (exec : Model.entity) ~(included : (string * Model.entity) list) : outcome =
  match Model.text_field exec "operation" with
  | None | Some "" ->
      (* §4.7 step 4: an operation name absent or not a text string is STRUCTURE. It
         cannot be step 2 — there is no well-formed name to be unimplemented. *)
      err 400 "invalid_request" ~message:"connect: operation absent or not text"
  | Some "hello" ->
      (* (3) STATE. Parameters are NOT evaluated: no value of them makes a second hello
         runnable. Established → already_established; not established but a hello
         was already answered (half-open, OR the nonce consumed by a refused
         authenticate) → sequence_error. Both 409. *)
      if conn.established then err 409 "connection_already_established"
      else if conn.hello_done then err 409 "connection_sequence_error"
      else begin
        match params_of exec with
        | None -> err 400 "invalid_request" ~message:"hello: params absent"
        | Some params ->
            (* (4) STRUCTURE — 400 invalid_request. §3.8's hello declaration DEFINES the
               membership, at every §2.11 level (0.8.3.22): `protocols` absent, empty
               or not a text array; an optional list (hash_formats, key_types,
               compression, encryption) present and not a text array; `peer_id`,
               `nonce` or `timestamp` absent or not of its type -- `timestamp` is a
               REQUIRED primitive/uint; a `peer_id` that does not decode. This peer
               authors and accepts only the floor format (§4.5a).
               The timestamp's VALUE is never refused -- 0, far-future, any skew
               (§4.6 Hardening, 0.8.3.22): only its presence and type are structure.
               Until R-v this step did not look at timestamp at all (absent -> 200). *)
            let protos = text_array params "protocols" in
            let hfs = text_array params "hash_formats" in
            let kts = text_array params "key_types" in
            let initiator_peer = Model.text_field params "peer_id" in
            let structure =
              match protos with
              | `Absent | `Mistyped | `List [] -> Some "protocols absent, empty or not a text array"
              | `List _ ->
                  if hfs = `Mistyped then Some "hash_formats not a text array"
                  else if kts = `Mistyped then Some "key_types not a text array"
                  else if text_array params "compression" = `Mistyped then Some "compression not a text array"
                  else if text_array params "encryption" = `Mistyped then Some "encryption not a text array"
                  else if initiator_peer = None then Some "peer_id absent"
                  else if Model.bytes_field params "nonce" = None then Some "nonce absent"
                  else if Model.uint_field params "timestamp" = None then Some "timestamp absent or not an unsigned integer"
                  else if Option.bind initiator_peer decode_peer_id = None then Some "peer_id does not decode"
                  else None
            in
            match structure with
            | Some why -> err 400 "invalid_request" ~message:("hello: " ^ why)
            | None ->
                let protos = match protos with `List l -> l | _ -> [] in
                let parsed = Option.get (Option.bind initiator_peer decode_peer_id) in
                (* (5) `protocols` — §8.4's identifiers; every other hello field is
                   defined by the protocol version, so it is evaluated only once a
                   version is shared. *)
                if not (List.mem "entity-core/1.0" protos) then err 400 "incompatible_protocol"
                (* (6) `hash_formats` — absent defaults to the floor (§4.5). *)
                else if (match hfs with `List l -> not (List.mem "ecfv1-sha256" l) | _ -> false) then
                  err 400 "incompatible_hash_format"
                (* (7) key types: the key type the peer_id encodes (§4.5 mutual
                   verifiability, the direction that is NOT the array), then the
                   key_types accept-set (our own key type must be in it).
                   A peer_id's code is its key_type AND its hash_type (0.8.3.16), and a
                   peer_id in a form §1.5 does not admit -- the SHA-256 form of an
                   Ed25519 key -- is a key-type fact refused here with the same code
                   (§1.5 one form per key_type, 0.8.3.21) -- a WRONG-LENGTH digest
                   included: it decodes, so it is this step, not step 4 (post-0.8.3.24
                   rev 1 X-6). The first test reads the key type this peer IMPLEMENTS
                   (Ed25519), never [is_canonical_peer_id]'s allocated set: a
                   declared-form 0xFE id is a peer-id everywhere (X-5) and is still
                   refused HERE, where the peer must verify it (§1.5 "Where this binds").
                   PLANT X5p2: drop the key-type test (consult is_canonical only). *)
                else if parsed.Peer_id.key_type <> 0x01
                        || not (Capability.is_canonical_peer_id (Option.get initiator_peer)) then
                  err 400 "unsupported_key_type"
                else if (match kts with `List l -> not (List.mem "ed25519" l) | _ -> false) then
                  err 400 "unsupported_key_type"
                else begin
                  conn.hello_peer_id <- initiator_peer;
                  let nonce = random_bytes 32 in
                  conn.issued_nonce <- Some nonce;
                  conn.hello_done <- true;
                  let hello =
                    Model.make ~typ:"system/protocol/connect/hello"
                      (Cbor.Map
                         [ (Cbor.Text "peer_id", Cbor.Text t.local_peer);
                           (Cbor.Text "nonce", Cbor.Bytes nonce);
                           (Cbor.Text "protocols", Cbor.Array [ Cbor.Text "entity-core/1.0" ]);
                           (Cbor.Text "timestamp", Cbor.Uint (now_ms ()));
                           (Cbor.Text "hash_formats", Cbor.Array [ Cbor.Text "ecfv1-sha256" ]);
                           (Cbor.Text "key_types", Cbor.Array [ Cbor.Text "ed25519" ]) ])
                  in
                  ok hello
                end
      end
  | Some "authenticate" -> (
      (* (3) STATE: authenticate's state is its nonce. Established (a replay — RT-6),
         pre-hello, or the nonce already consumed → 401 invalid_nonce, before §4.6
         step 0, whatever the params carry. *)
      match conn.issued_nonce with
      | _ when conn.established -> err 401 "invalid_nonce"
      | None -> err 401 "invalid_nonce"
      | Some issued -> (
          (* Every admitted authenticate holding a live nonce CONSUMES it, accepted or
             refused at any later step (§4.6 Hardening, 0.8.3.14): one proof attempt
             per issued challenge. A connection whose nonce is consumed without
             establishing is dead to the handshake. *)
          conn.issued_nonce <- None;
          (* (4) STRUCTURE — every declared field present and of its type; a peer_id
             that does not decode. *)
          let structure =
            match params_of exec with
            | None -> Error "params absent"
            | Some auth -> (
                match Model.text_field auth "peer_id", Model.bytes_field auth "nonce",
                      Model.bytes_field auth "public_key", Model.text_field auth "key_type" with
                | None, _, _, _ -> Error "peer_id absent"
                | _, None, _, _ -> Error "nonce absent"
                | _, _, None, _ -> Error "public_key absent"
                | _, _, _, None -> Error "key_type absent"
                | Some pid, Some echoed, Some pub, Some kt -> (
                    match decode_peer_id pid with
                    | None -> Error "peer_id does not decode"
                    | Some parsed -> Ok (auth, pid, parsed, echoed, pub, kt)))
          in
          match structure with
          | Error why -> err 400 "invalid_request" ~message:("authenticate: " ^ why)
          | Ok (auth, claimed_peer, parsed, echoed, public_key, kt) ->
              (* §4.6 step 0: key-type support, before identity binding. The
                 unsupported code can ride in key_type, in a non-32-byte public_key,
                 or in the claimed peer_id's key_type (AGILITY-UNKNOWN-1). *)
              if kt <> "ed25519" || String.length public_key <> 32 || parsed.Peer_id.key_type <> 0x01 then
                err 400 "unsupported_key_type"
              (* §4.6 step 1: nonce-echo (the mismatch arm; no-live-nonce was state). *)
              else if not (String.equal echoed issued) then err 401 "invalid_nonce"
              else begin
                (* §4.6 step 2: proof of possession *)
                let sig_ok =
                  match Capability.find_signature ~target:auth.hash included with
                  | Some sgn -> (
                      match Model.bytes_field sgn "signature" with
                      | Some sb -> Sign.verify ~pub:public_key ~signature:sb ~msg:auth.hash
                      | None -> false)
                  | None -> false
                in
                if not sig_ok then err 401 "authentication_failed"
                (* §4.6 step 3's place: a peer_id whose hash_type is unallocated
                   (0.8.3.16), or allocated but not its key_type's canonical one (§1.5
                   one form, 0.8.3.21), is a key-type fact refused 400
                   unsupported_key_type, AFTER the signature -- never 401
                   identity_mismatch, never 200. An unsigned authenticate carrying it
                   is 401 above. *)
                else if not (Capability.is_canonical_peer_id claimed_peer) then err 400 "unsupported_key_type"
                (* §4.6 step 3: identity binding, derived and compared in the one form. *)
                else if not (Identity.binds_peer_id claimed_peer public_key) then err 401 "identity_mismatch"
                (* hello vs authenticate: one form per identity, so this is byte
                   equality. The stored remote id is the PRESENTED one, canonical by
                   construction -- canonicalize-on-acceptance is deleted (0.8.3.21). *)
                else if (match conn.hello_peer_id with
                         | Some h -> not (String.equal h claimed_peer)
                         | None -> false) then
                  err 401 "identity_mismatch"
                (* S-9: a key that is revoked, or denied without `before`, does not
                   authenticate -- 401 peer_revoked, once the proof says WHICH key this is. *)
                else if key_totally_revoked t (Identity.peer_entity_of_pubkey public_key).Model.hash then
                  err 401 "peer_revoked" ~message:"authenticate: this key is revoked here"
                else begin
                  (* success: mint the initial capability for the remote (§4.4 /
                     §6.9a). Scope derived from the declared seed policy read from the
                     tree — NOT a hardcoded initialGrants/openGrants fork (§6.9a
                     declares that non-conformant) — UNION'd with the §4.4 discovery
                     floor (v7.62 §8). *)
                  let remote_peer = Identity.peer_entity_of_pubkey public_key in
                  let grants =
                    derive_seed_grants t ~remote_peer ~remote_peer_id:claimed_peer
                  in
                  let token, sgn = mint_token t ~grantee_hash:remote_peer.hash ~grants () in
                  conn.established <- true;
                  register_session t remote_peer.hash conn;
                  let grant_result =
                    Model.make ~typ:"system/capability/grant"
                      (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes token.hash) ])
                  in
                  ok grant_result
                    ~included:
                      [ (token.hash, token);
                        (t.identity.identity_hash, t.identity.peer_entity);
                        (sgn.hash, sgn) ]
                end
              end))
  (* §4.7 step 2 (0.8.3.10, §3.3's 501 row): a well-formed connect operation this
     peer does not implement is 501 unsupported_operation IN ANY STATE, before state
     is consulted. It exists in no state, so it is not out of order, and it is not
     malformed, so the 400 this arm answered until 0.8.3.14 named a remedy it does
     not have. That includes `ping`: this peer implements no keepalive, and a 501 to
     a ping is an answer, not a miss (NETWORK 1.14, register F90). *)
  | Some other -> err 501 "unsupported_operation" ~message:("connect: " ^ other)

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
let path_flex_ok (target : string) : bool =
  if String.contains target '\000' then false
  else
    (* An absolute path "/{peer_id}/rest" is valid (universal address space, §1.4);
       a leading slash whose first segment is NOT a peer_id is rejected. *)
    let segs0 = String.split_on_char '/' target in
    let abs_ok, body =
      if Capability.starts_with ~prefix:"/" target then
        (match segs0 with
         | "" :: first :: _ ->
             (Capability.is_peer_id first && not (Capability.non_canonical_peer_segment target), List.tl segs0)
         | _ -> (false, segs0))
      else (true, segs0)
    in
    if not abs_ok then false
    else
      let body = match List.rev body with "" :: rest -> List.rev rest | _ -> body in
      List.for_all (fun s -> not (String.equal s "") && not (String.equal s ".") && not (String.equal s "..")) body

(* [resolve_token t h] finds a token entity by content hash in the local store.
   Used for the §5.6 parent.expires_at term on the delegate path; an unresolvable
   parent simply contributes no term (MIN_DEFINED is over DEFINED terms only). *)
let resolve_token (t : t) (h : string) : Model.entity option = Store.get_by_hash t.store h

let is_deletion_marker (t : t) (h : string) : bool =
  match Store.get_by_hash t.store h with
  | Some e -> String.equal e.Model.typ "system/deletion-marker"
  | None -> false

(* [caller_path_allowed] is §6.8 ROW 1 at a tree access: §6.3's check_caller_path
   (0.8.3.1; ceiling 0.8.3.2) against the verified caller capability AND this
   handler's serve bound, one frame.

   A context with NO capability is §6.8's peer-root row ("A peer-root dispatch -> no
   check"), not row 1, and keeps its early [true]. A handler with no serve bound (no
   own grant) answers DENY: "never absent" is a refusal, not "unbounded". *)
let caller_path_allowed (t : t) ~(caller_cap : Model.entity option) ~(pattern : string)
    ~(operation : string) (path : string) : bool =
  match caller_cap with
  | None -> true
  | Some cap -> (
      match Capability.serve_bound ~local_peer:t.local_peer ~store:t.store pattern with
      | None -> false
      | Some ceiling ->
          Capability.check_caller_path ~local_peer:t.local_peer ~operation ~path ~principal:cap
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
let entry_visible (t : t) ~(caller_cap : Model.entity option) ~(pattern : string)
    ~(exclude : string list) ~(dir : string) ~(segment : string) : bool =
  let dir = if String.length dir > 0 && dir.[String.length dir - 1] = '/' then dir else dir ^ "/" in
  let child = dir ^ segment in
  if Capability.covered_by_caller_exclude ~local_peer:t.local_peer child exclude then false
  else caller_path_allowed t ~caller_cap ~pattern ~operation:"get" child

(* Build a system/tree/listing (§3.9), omitting deletion-marker-bound leaves
   (CORE-TREE-DELETE-1 / §6.3 filter), and FILTERED PER-ENTRY against the caller's
   own capability (§6.3, 0.8.2.21/.22):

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
let build_listing (t : t) ~(caller_cap : Model.entity option) ~(pattern : string)
    ?(exclude = []) ~(path : string) () : outcome =
  let entries = Store.listing t.store ~prefix:path in
  let entries =
    List.filter
      (fun (_, hash, has_children) ->
        match hash with Some h when (not has_children) && is_deletion_marker t h -> false | _ -> true)
      entries
  in
  let entries =
    List.filter (fun (seg, _, _) -> entry_visible t ~caller_cap ~pattern ~exclude ~dir:path ~segment:seg) entries
  in
  let entry_map =
    List.map
      (fun (seg, hash, has_children) ->
        ( Cbor.Text seg,
          Model.to_cbor
            (Model.make ~typ:"system/tree/listing-entry"
               (Cbor.Map
                  ((Cbor.Text "has_children", Cbor.Bool has_children)
                   :: (match hash with Some h -> [ (Cbor.Text "hash", Cbor.Bytes h) ] | None -> []))))))
      entries
  in
  ok (Model.make ~typ:"system/tree/listing"
        (Cbor.Map
           [ (Cbor.Text "path", Cbor.Text path);
             (Cbor.Text "entries", Cbor.Map entry_map);
             (Cbor.Text "count", Cbor.Uint (Int64.of_int (List.length entries)));
             (Cbor.Text "offset", Cbor.Uint 0L) ]))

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
  let path_permitted operation path = caller_path_allowed t ~caller_cap ~pattern ~operation path in
  let exclude = Capability.caller_excludes exec in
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
        build_listing t ~caller_cap ~pattern ~exclude ~path:("/" ^ t.local_peer ^ "/") ()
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
        if not (path_flex_ok target) then err 400 "invalid_path" ~message:target
        else if target = "" || target.[String.length target - 1] = '/' then
          build_listing t ~caller_cap ~pattern ~exclude
            ~path:(Capability.canonicalize ~local_peer:t.local_peer target) ()
        else if is_pattern_path target then err 400 "malformed_resource" ~message:target
        else
          let path = Capability.canonicalize ~local_peer:t.local_peer target in
          if not (path_permitted "get" path) then err 403 "capability_denied" ~message:path
          else
            match Store.get_at t.store ~path with
            | Some e ->
                let mode = Option.bind (entity_field exec "params") (fun p -> Model.text_field p "mode") in
                if mode = Some "hash" then ok (Model.make ~typ:"system/hash" (Cbor.Bytes e.hash))
                else ok e
            | None -> err 404 "not_found" ~message:path)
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
        else if is_pattern_path target then err 400 "malformed_resource" ~message:target
        else
          let path = Capability.canonicalize ~local_peer:t.local_peer target in
          if not (path_permitted "put" path) then err 403 "capability_denied" ~message:path
          (* S-7 (post-0.8.3.25 rev 3): the revocation set is grow-only and written only
             by [revoke], so a tree put there -- bind, overwrite or delete -- is refused
             for EVERY caller, after the caller-path check. *)
          (* S-9: system/peer/revocations/ is grow-only too, but "a tree:put at
             system/peer/revocations/ is authorized like any other tree:put" -- so the
             one bind admitted under it is a NEW entry: the key's own verified
             revocation at revocations/{hex(peer)}. Overwrite, an unverified entity or
             a wrong path -> 403 permission_denied. *)
          else if Capability.in_peer_revocation_subtree ~local_peer:t.local_peer path then begin
            let entity = Option.bind (entity_field exec "params") (fun p -> Model.field p "entity") in
            let lookup h = match List.assoc_opt h included with Some e -> Some e | None -> Store.get_by_hash t.store h in
            let sigs = List.filter_map (fun (_, (e : Model.entity)) -> if String.equal e.Model.typ "system/signature" then Some e else None) included in
            let refuse why = err 403 "permission_denied" ~message:("tree: system/peer/revocations is grow-only: " ^ why) in
            match Option.map admit_put entity with
            | None -> err 400 "unexpected_params" ~message:"put: missing entity"
            | Some (Error refusal) -> refusal
            | Some (Ok e) -> (
                if Store.hash_at t.store ~path <> None then refuse "an entry is never overwritten"
                else
                  match verified_peer_revocation ~lookup ~sigs e with
                  | Some ((ph, _, _) as v)
                    when String.equal path (Capability.peer_revocation_path ~local_peer:t.local_peer ph) ->
                      bind_peer_revocation t v e;
                      end_sessions t ph;
                      ok (Model.make ~typ:"system/hash" (Cbor.Bytes e.hash))
                  | _ -> refuse "only the key's own verified revocation binds, at revocations/{hex(peer)}")
          end
          else if Capability.in_revocation_subtree ~local_peer:t.local_peer path then
            err 403 "permission_denied" ~message:"tree: the revocation set is written only by revoke"
          else
            let params = entity_field exec "params" in
            let entity = Option.bind params (fun p -> Model.field p "entity") in
            let expected = Option.bind params (fun p -> Model.bytes_field p "expected_hash") in
            (* §3.9 CAS: zero-hash = create-only; non-zero must match current binding. *)
            let current = Store.hash_at t.store ~path in
            let zero33 = String.make 33 '\000' in
            let cas_ok =
              match expected with
              | None -> true
              | Some h when String.equal h zero33 -> current = None
              | Some h -> current = Some h
            in
            if not cas_ok then err 409 "hash_mismatch" ~message:path
            else (
              match entity with
              | Some raw -> (
                  match admit_put raw with
                  | Error refusal -> refusal
                  | Ok e -> (
                      (* S-10 (post-0.8.3.25 rev 4): a signature slot binds only a
                         signature that verifies for the slot's signer and target, and a
                         verified binding is never displaced -- decided at the store's one
                         choke point, with the envelope's [included] offered for signer
                         resolution. A refused bind answers 403 permission_denied. *)
                      let resolve h = List.assoc_opt h included in
                      match Store.bind_checked t.store ~resolve ~path e with
                      | Ok () ->
                          (* S-9 after a bind: a deny entry without `before` ends the key's
                             sessions; a deny entry or a stored capability link gives a
                             cached revocation's key authority here, so it is bound. *)
                          (if String.equal e.Model.typ "system/peer/deny"
                              && Capability.starts_with ~prefix:("/" ^ t.local_peer ^ "/system/peer/deny/") path
                           then
                             match Model.bytes_field e "peer" with
                             | Some ph ->
                                 if Model.field e "before" = None then end_sessions t ph;
                                 promote_cached t [ ph ]
                             | None -> ()
                           else if String.equal e.Model.typ "system/capability/token" then
                             promote_cached t
                               (List.filter_map (fun k -> Model.bytes_field e k) [ "granter"; "grantee" ]
                                @ match Capability.multi_granter_of_entity e with Some mg -> mg.Capability.signers | None -> []));
                          ok (Model.make ~typ:"system/hash" (Cbor.Bytes e.hash))
                      | Error `Unverified ->
                          err 403 "permission_denied"
                            ~message:"tree: a signature slot binds only a signature that verifies for its signer and target"
                      | Error `Slot_taken ->
                          err 403 "permission_denied"
                            ~message:"tree: the signature slot already holds a verified signature"))
              | None -> err 400 "unexpected_params" ~message:"put: missing entity")
  | other -> err 501 "unsupported_operation" ~message:("tree: " ^ other)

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

(* mint a token for [grantee_hash], bounded as a subset of the caller's
   authenticated cap (§6.2 subset-validation), returning the grant result. It is the
   one mint path of `request` and `delegate`, so §3.6 rule 1's `peers` refusal sits
   here, BEFORE the subset check: a minted capability carries only peer-ids. *)
let mint_bounded (t : t) ~(caller_cap : Model.entity option) ~(req_grants : (Cbor.t list, outcome) result)
    ?(req_ttl_ms : int64 option) ~(grantee_hash : string) ?parent () : outcome =
  match req_grants with
  | Error refusal -> refusal
  | Ok req_grants ->
  match mint_readability_refusal req_grants with
  | Some refusal -> refusal
  | None ->
  match mint_peers_refusal req_grants with
  | Some refusal -> refusal
  | None ->
  let bounded =
    match caller_cap with
    | None -> false
    | Some cap ->
        let parent_grants = Capability.grants_of_token cap in
        List.for_all
          (fun cg ->
            let c = Capability.parse_grant cg in
            (* §6.2 mint-time subset check — the capability-handler surface, not the
               dispatch chain walk. No V1'-family vector gates it; kept on the local
               frame (child=parent=local) to preserve current behavior. *)
            List.exists (fun pg -> Capability.grant_subset ~local_peer:t.local_peer ~child_peer:t.local_peer ~parent_peer:t.local_peer c pg) parent_grants)
          req_grants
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
    let created = now_ms () in
    let parent_expiry =
      match parent with
      | None -> None
      | Some ph -> Option.bind (resolve_token t ph) (fun pe -> Model.uint_field pe "expires_at")
    in
    let caller_expiry = Option.bind caller_cap (fun c -> Model.uint_field c "expires_at") in
    let req_expiry = Option.bind req_ttl_ms (fun ttl -> Capability.add_ttl created ttl) in
    let expires_at = Capability.min_defined [ parent_expiry; caller_expiry; req_expiry ] in
    let token, sgn = mint_token t ~grantee_hash ?parent ~created_at:created ?expires_at ~grants:req_grants () in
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

(* CASE_B_QUOTA_PER_REVOKER (post-0.8.3.25 rev 4, S-7): a per-revoker quota on case-(b)
   markers and withdrawals. Rev 5 moves the BOUND to the chain's root grantee
   ([case_b_quota_per_root_grantee]) -- one holder of a delegable capability mints links
   to fresh keys offline without limit, so a per-revoker quota bounds nothing -- and
   allows "a per-revoker sub-limit". This is that sub-limit, kept: every case-(b) write
   is charged to BOTH counters, in one store critical section. *)
let case_b_quota_per_revoker = 1024

let capability_handler (t : t) ?(included = []) ?(case_b = false) ?(charge : string option) (exec : Model.entity)
    ~(caller_cap : Model.entity option) : outcome =
  let op = Option.value ~default:"" (Model.text_field exec "operation") in
  let params = entity_field exec "params" in
  let author = Model.bytes_field exec "author" in
  match op with
  | "request" -> (
      match author with
      | None -> err 403 "capability_denied"
      | Some grantee_hash ->
          mint_bounded t ~caller_cap ~req_grants:(req_grants_of params)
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
                mint_bounded t ~caller_cap ~req_grants:(req_grants_of params)
                  ?req_ttl_ms:(req_ttl_of params) ~grantee_hash ~parent:ph ()))
  | "revoke" -> (
      match Option.bind params (fun p -> Model.bytes_field p "token") with
      | None -> err 400 "unexpected_params" ~message:"revoke: missing token"
      | Some token_h when is_zero_hash token_h -> err 400 "unexpected_params" ~message:"revoke: zero token"
      (* S-7 (post-0.8.3.25 rev 3): grow-only -- a marker already bound is never
         overwritten (a second revoke answers 200 and changes nothing). The check and
         the write are ONE store step ([Store.bind_if_absent]): a separate
         exists-then-bind lets two racing revokes both pass the check. *)
      | Some token_h -> (
          let resolve_fn = Capability.resolve included t.store in
          let target = resolve_fn token_h in
          (* S-7 rev 4: a case-(b) revoke of a multi-granter root (the dispatcher has
             already decided the author is a signer that signed it) is a WITHDRAWAL of
             the author's own signature, never a marker on the root. *)
          let withdraw = case_b && (match target with Some tok -> Capability.is_multisig tok | None -> false) in
          let charged_to = if case_b then charge else None in
          let opt k v = match v with Some x -> [ (Cbor.Text k, x) ] | None -> [] in
          let path, entity =
            if withdraw then
              let signer = Option.value ~default:"" author in
              (* rev 5/6 §3.6: system/capability/withdrawal {token, signer, revoked_at,
                 expires_at? (the root's, copied by the handler), charged_to?}. *)
              ( Capability.withdrawal_path ~local_peer:t.local_peer ~root:token_h ~signer,
                Model.make ~typ:"system/capability/withdrawal"
                  (Cbor.Map
                     ([ (Cbor.Text "token", Cbor.Bytes token_h); (Cbor.Text "signer", Cbor.Bytes signer);
                        (Cbor.Text "revoked_at", Cbor.Uint (now_ms ())) ]
                      @ opt "expires_at" (Option.map (fun e -> Cbor.Uint e) (Option.bind target (fun tok -> Model.uint_field tok "expires_at")))
                      @ opt "charged_to" (Option.map (fun c -> Cbor.Bytes c) charged_to))) )
            else
              (* The marker records who revoked ([revoked_by]); its [expires_at] is the
                 EARLIEST expires_at on the target's chain (rev 5: the chain dies when
                 its first link does), absent only if no link has one; a case-(b)
                 marker records [charged_to], the chain's root grantee (rev 6). *)
              let expires_at = Option.bind target (Capability.chain_earliest_expiry ~resolve_fn) in
              ( Capability.revocation_marker_path ~local_peer:t.local_peer token_h,
                Model.make ~typ:"system/capability/revocation"
                  (Cbor.Map
                     ([ (Cbor.Text "token", Cbor.Bytes token_h); (Cbor.Text "revoked_at", Cbor.Uint (now_ms ())) ]
                      @ opt "revoked_by" (Option.map (fun a -> Cbor.Bytes a) author)
                      @ opt "expires_at" (Option.map (fun e -> Cbor.Uint e) expires_at)
                      @ opt "charged_to" (Option.map (fun c -> Cbor.Bytes c) charged_to))) )
          in
          if not case_b then begin
            ignore (Store.bind_if_absent t.store ~path entity);
            ok Wire.empty_params
          end
          else
            (* S-7 rev 5/6: a case-(b) marker or withdrawal is charged to the CHARGED
               PARTY (the chain's root grantee; a pre-threshold withdrawal's
               constituent) AND to the revoker's sub-limit; presence, both quota checks,
               the bind and both increments are one store critical section. A target
               already marked / withdrawn answers 200 and charges nothing. *)
            let quotas =
              (match charged_to with Some c -> [ (quota_counter_grantee c, case_b_quota_per_root_grantee) ] | None -> [])
              @ [ (quota_counter_revoker (Option.value ~default:"" author), case_b_quota_per_revoker) ]
            in
            match Store.bind_if_absent_charged t.store ~quotas ~path entity with
            | `Bound | `Present -> ok Wire.empty_params
            | `Over_limit -> err 429 "rate_limited" ~message:"revoke: the case-(b) quota is exhausted"
            | `Refused _ -> err 403 "permission_denied" ~message:"revoke: refused at the store"))
  | "configure" -> (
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
                    | None ->
                        Store.bind t.store ~path:("/" ^ t.local_peer ^ "/system/capability/policy/" ^ pp) p;
                        (* S-9: a key named in a policy entry holds durable authority, so a
                           cached revocation of it is bound now. *)
                        promote_cached t
                          ((match Store.unhex pp with Some hb when String.length pp = 66 -> [ hb ] | _ -> [])
                           @ cached_keys_with_peer_id t pp);
                        ok Wire.empty_params)))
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

(* Derive the install pattern from EXECUTE.resource.targets[0] (system/handler/{pattern}).
   Exactly one target is required — else 400 ambiguous_resource (§6.2). *)
let register_pattern (exec : Model.entity) : (string, outcome) result =
  match resource_target exec with
  | None -> Error (err 400 "ambiguous_resource" ~message:"register/unregister require exactly one resource target")
  | Some target ->
      let prefix = "system/handler/" in
      if not (Capability.starts_with ~prefix target) || String.length target = String.length prefix then
        Error (err 400 "invalid_resource" ~message:"resource target MUST be system/handler/{pattern}")
      else Ok (String.sub target (String.length prefix) (String.length target - String.length prefix))

(* §6.2: user-installed handlers MUST NOT register at system/* paths. *)
let is_reserved_system_pattern (pattern : string) : bool =
  String.equal pattern "system" || Capability.starts_with ~prefix:"system/" pattern

(* register (§6.2 / §6.13(a)): the five normative writes. A 501 stub is non-conformant. *)
let register (t : t) (exec : Model.entity) : outcome =
  match register_pattern exec with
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
      | Some req ->
          let manifest = match Model.field req "manifest" with Some m -> m | None -> Cbor.Map [] in
          let name = match Model.map_get manifest "name" with Some (Cbor.Text s) -> s | _ -> pattern in
          let operations = match Model.map_get manifest "operations" with Some o -> o | None -> Cbor.Map [] in
          let expression_path = match Model.map_get manifest "expression_path" with Some (Cbor.Text s) -> Some s | _ -> None in
          let internal_scope = Model.map_get manifest "internal_scope" in
          let max_scope =
            match Model.map_get manifest "max_scope" with Some (Cbor.Array _ as m) -> Some m | _ -> None
          in
          (* Grant scope = requested_scope ?? internal_scope ?? §6.8's DEFAULT SELF-GRANT
             (0.8.2.3), never []. ABSENT falls through; an explicit [] is KEPT ("MAY be
             empty -- a valid scoping"). This defaulted to [] until 2026-10-01. *)
          let grant_scope =
            match Model.field req "requested_scope", internal_scope with
            | Some (Cbor.Array l), _ -> l
            | _, Some (Cbor.Array l) -> l
            | _ -> default_self_grant ()
          in
          let interface_rel = "system/handler/" ^ pattern in
          let abs rel = "/" ^ t.local_peer ^ "/" ^ rel in
          (* (1) handler manifest (dispatch target) at the pattern path. *)
          let handler_e =
            Model.make ~typ:"system/handler"
              (Cbor.Map
                 ((Cbor.Text "interface", Cbor.Text interface_rel)
                  :: (match expression_path with Some p -> [ (Cbor.Text "expression_path", Cbor.Text p) ] | None -> [])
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
          Store.bind t.store ~path:(abs pattern) handler_e;
          (* (2) associated types at system/type/{type_name}. *)
          (match Model.field req "types" with
           | Some (Cbor.Map kvs) ->
               List.iter
                 (fun (k, v) -> match k with
                   | Cbor.Text tn -> Store.bind t.store ~path:(abs ("system/type/" ^ tn)) (Model.make ~typ:"system/type" v)
                   | _ -> ())
                 kvs
           | _ -> ());
          (* (3) self-issued, signed handler grant + (4) grant-signature at the §3.5 pointer. *)
          let token, sgn = mint_token t ~grantee_hash:t.identity.identity_hash ~grants:grant_scope () in
          Store.bind t.store ~path:(abs ("system/capability/grants/" ^ pattern)) token;
          Store.bind t.store ~path:(abs ("system/signature/" ^ Model.hex token.hash)) sgn;
          (* (5) handler interface entity (discovery index). *)
          let iface_e =
            Model.make ~typ:"system/handler/interface"
              (Cbor.Map [ (Cbor.Text "pattern", Cbor.Text pattern); (Cbor.Text "name", Cbor.Text name); (Cbor.Text "operations", operations) ])
          in
          Store.bind t.store ~path:(abs interface_rel) iface_e;
          let result =
            Model.make ~typ:"system/handler/register-result"
              (Cbor.Map [ (Cbor.Text "pattern", Cbor.Text pattern); (Cbor.Text "grant", token.data) ])
          in
          ok result)

(* unregister (§6.2 / §6.13(a) as rev 5 amends them): unbinds the manifest, the
   interface and the grant at system/capability/grants/{pattern}. IT REMOVES NO
   SIGNATURE: a signature is not authority (markers are, S-7), and a verified signature
   binding is never displaced (S-10). The landed form removed the signature over
   whatever token grants/{pattern} named at the time -- a path anyone holding a
   capability on it can rebind -- so rebinding it to another token the peer signed, then
   unregistering, deleted that token's verified signature (keystone Q-33). Until
   2026-10-08 this unbound system/signature/{hex(grant)} here. Installed types are left
   in place (A-OC-009). *)
let unregister (t : t) (exec : Model.entity) : outcome =
  match register_pattern exec with
  | Error e -> e
  | Ok pattern when
      (let abs rel = "/" ^ t.local_peer ^ "/" ^ rel in
       List.exists (Capability.in_revocation_subtree ~local_peer:t.local_peer)
         [ abs pattern; abs ("system/capability/grants/" ^ pattern); abs ("system/handler/" ^ pattern) ]) ->
      (* S-7 rev 4: "the reservation binds every write path", not one handler. unregister
         unbinds paths derived from the pattern, so before 2026-10-07 a pattern naming a
         revocation marker or a withdrawal DELETED it and revived a revoked chain (same
         shape as go). Same predicate as the tree put guard (revocations/ + withdrawals/). *)
      err 403 "permission_denied" ~message:"unregister: a grow-only set (revocations, withdrawals, peer revocations) is never unbound"
  | Ok pattern ->
      let abs rel = "/" ^ t.local_peer ^ "/" ^ rel in
      Store.unbind t.store ~path:(abs ("system/capability/grants/" ^ pattern));
      Store.unbind t.store ~path:(abs pattern);
      Store.unbind t.store ~path:(abs ("system/handler/" ^ pattern));
      ok Wire.empty_params

let handlers_handler (t : t) (exec : Model.entity) : outcome =
  let op = Option.value ~default:"" (Model.text_field exec "operation") in
  match op with
  | "register" -> register t exec
  | "unregister" -> unregister t exec
  | other -> err 501 "unsupported_operation" ~message:("handler: " ^ other)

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

(* ── dispatcher-level signature ingestion (§6.5) ──────────────────────────── *)

(* Scoped to HANDLER-DISCOVERABLE signatures. The EXECUTE's own request signature — the one
   whose `target` is the root EXECUTE's content hash — is consumed inline by verify_request and
   is never looked up after dispatch, so binding one per request grows this peer's in-memory
   store by a unique entity PER REQUEST. Third occurrence of the class in this cohort (Io
   A-IO-022, Rexx A-RX-014; the rule is in AGENTS.md).

   HERE IT IS A CORRECTNESS DEFECT AND NOT ONLY GROWTH, which is why the scoping is load-bearing
   rather than tidiness. `Store` is a plain `Hashtbl` with no mutex and `transport.ml` spawns a
   thread per inbound EXECUTE. OCaml 5.2.1's `Hashtbl.resize` assigns the new, EMPTY bucket array
   into `h.data` BEFORE repopulating it (verified in the pinned toolchain, not inferred from
   another version), and `insert_all_buckets`' first act is another large allocation — a poll
   point, i.e. a preemption opportunity at the instant the table reads as empty. A concurrent
   `find_opt` in that window misses a key that is present, and a `tree get` answers 404. Unscoped
   ingestion is what drove the table across those thresholds: t2_1 alone inserts 10 000 unique
   keys. Measured: 2 of 40 `--profile core` runs failed concurrency/t2_1_sustained_load before
   this change.

   Cap / identity / handshake signatures are still ingested — they are reused, so their insertion
   is idempotent and does not track request volume. Signatures that are legitimately PUBLISHED
   still arrive via tree.put. *)
let ingest_signatures (t : t) (env : Model.envelope) : unit =
  let exec_hash = env.Model.root.Model.hash in
  List.iter
    (fun (_, e) ->
      (* target == the root EXECUTE hash ⇒ the transient per-request signature *)
      let transient_request_sig =
        match Model.bytes_field e "target" with
        | Some target -> String.equal target exec_hash
        | None -> false
      in
      if String.equal e.Model.typ "system/signature" && not transient_request_sig then begin
        Store.put_entity t.store e;
        match Model.bytes_field e "signer" with
        | Some signer_h ->
            (match Model.included_get env signer_h with
             | Some signer_peer ->
                 Store.put_entity t.store signer_peer;
                 (* The signer's peer_id is DERIVED (§7.4 peer_id_of, 0.8.3.1) through
                    its key_type -- "a system/peer's peer_id is derived, never read" --
                    and a key_type outside the table this peer verifies with yields
                    none, so ingestion does NOT bind. This read a [peer_id] text field
                    here and discarded it (v7.65's system/peer has no such field), and
                    derived Ed25519 whatever the key_type said. *)
                 (match Identity.peer_id_of signer_peer, Model.bytes_field e "target" with
                  | Some pid, Some target ->
                      Store.bind t.store
                        ~path:("/" ^ pid ^ "/system/signature/" ^ Model.hex target) e
                  | _ -> ())
             | None -> ())
        | None -> ()
      end)
    env.included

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

let strip_local (t : t) (pattern : string) : string =
  let prefix = "/" ^ t.local_peer ^ "/" in
  if Capability.starts_with ~prefix pattern then
    String.sub pattern (String.length prefix) (String.length pattern - String.length prefix)
  else pattern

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
      match Model.field p "value", deadline with
      | None, _ -> err 400 "invalid_params" ~message:"dispatch-outbound requires value"
      | Some _, Error m -> err 400 "invalid_params" ~message:m
      | Some value, Ok _ when n_present <> 0 && n_present <> 3 ->
          ignore value;
          err 400 "invalid_params" ~message:"dispatch-outbound reentry authority is all-or-none"
      | Some value, Ok deadline_ms -> (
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
                 (Option.to_list capability @ granter_peers @ cap_signatures)
             else [])
            @ included
          in
          (* §1.4: target_peer = extract_peer(uri, local_peer_id). The validator sends
             the absolute form, so the URI names the target. Where the uri is
             PEER-RELATIVE there is no peer in it and the §6.11 seam's destination is
             the connection's remote, so that is the fallback — without it Dimension 4
             passes vacuously. *)
          let uri_peer = Capability.extract_peer ~local_peer:t.local_peer target in
          let target_peer =
            if String.equal uri_peer t.local_peer then
              Option.value ~default:uri_peer conn.hello_peer_id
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
                match
                  outbound_dispatch t conn ~uri:target ~operation ~params:inner ~resource
                    ?deadline_ms ~capability:cred ~granter_peers ~capability_signatures:cap_signatures ()
                with
                (* ASCII-only wire message (AGENTS.md) — see the forbidden_pattern arm. *)
                (* X-10 (post-0.8.3.24 rev 1, §3.3): 503's default code is
                   service_unavailable; the more specific connection_broken (§6.12) is a
                   transport that closed before the response. UNTIL X-10 both were
                   `no_outbound_seam`, a code no spec defines. PLANT X10p. *)
                | `No_seam -> err 503 "service_unavailable" ~message:"no live section 6.11 reentry connection"
                | `Closed -> err 503 "connection_broken" ~message:"the reentry connection closed before the response"
                (* §6.11(c) expiry surfaces as recv_timeout (§7a.1b). *)
                | `Timeout -> err 503 "recv_timeout" ~message:"outbound reentry exceeded deadline_ms"
                | `Reply env ->
                    let status = Option.value ~default:0L (Model.uint_field env.Model.root "status") in
                    let result_cbor = Option.value ~default:(Cbor.Map []) (Model.field env.Model.root "result") in
                    ok
                      (Model.make ~typ:"primitive/any"
                         (Cbor.Map [ (Cbor.Text "status", Cbor.Uint status); (Cbor.Text "result", result_cbor) ]))))

(* ── dispatch chain (§6.5) ────────────────────────────────────────────────── *)

(* A 500 response for an envelope whose dispatch raised unexpectedly — keeps the
   connection alive (§3.3 every EXECUTE gets a response) instead of closing it. *)
let internal_error_response (env : Model.envelope) : Model.envelope option =
  let request_id = Option.value ~default:"" (Model.text_field env.root "request_id") in
  Some
    { Model.root = Wire.make_response ~request_id ~status:500 ~result:(Wire.error_result "internal_error");
      included = [] }

(* [dispatch] runs the §6.5 dispatch chain. The [option] is kept for the caller's
   write decision and is now always [Some]: every inbound root reaching here is
   ANSWERED. *)
(* A handler's OWN grant (§6.8) — the authority it spends when it dispatches onward,
   as distinct from any capability a caller presents. §6.8 row 1: an access in service
   of a caller's request needs the caller's verified capability AND this grant, and
   BOTH must pass. Narrow for dispatch-outbound; §6.8's default self-grant for
   everything else (0.8.2.3 -- this answered [] until 2026-10-01). *)
let own_grants_for (pattern : string) : Cbor.t list =
  if String.equal pattern "system/validate/dispatch-outbound" then
    [ Cbor.Map
        [ (Cbor.Text "handlers", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "system/validate/echo" ]) ]);
          (Cbor.Text "operations", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "echo" ]) ]);
          (Cbor.Text "resources", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "system/handler/system/validate/echo" ]) ]) ] ]
  else default_self_grant ()

(* [validate_own_grant] is §6.8's handler-grant validation, run by [dispatch] AFTER
   check_permission ALLOWs and BEFORE any handler step, language-native or
   entity-native (§6.5, 0.8.3.13). The four checks, in §6.8's words:

     1. Presence.  system/capability/grants/{pattern} resolves.
                   "If absent -> 403 permission_denied (§3.3)."
     2. Authority. "The granter field equals the local peer's identity hash."
     3. Signature. "The signature verifies against the local peer's public key" --
                   the signature at the §3.5 pointer system/signature/{hex(hash)},
                   naming this grant as its target and the local identity as signer.
     4. Temporal validity. CAP-6a first (a present but unrepresentable field is
                   malformed, never absent), then not_before / expires_at.

   "A grant that fails any check is treated identically to a missing grant: dispatch
   MUST return 403 permission_denied (§3.3)." There is NO fallback to the caller's
   capability -- that is the substitution §6.8 forbids. [Some g] is the validated
   grant, carried into the handler context. *)
let validate_own_grant (t : t) (pattern : string) : Model.entity option =
  match Store.get_at t.store ~path:(Capability.grant_path_for ~local_peer:t.local_peer pattern) with
  | None -> None
  | Some g when not (String.equal g.Model.typ "system/capability/token") -> None
  | Some g ->
      let authority = Model.bytes_field g "granter" = Some t.identity.identity_hash in
      let signature =
        match Store.get_at t.store ~path:("/" ^ t.local_peer ^ "/system/signature/" ^ Model.hex g.Model.hash) with
        | Some sgn ->
            String.equal sgn.Model.typ "system/signature"
            && Model.bytes_field sgn "target" = Some g.Model.hash
            && Model.bytes_field sgn "signer" = Some t.identity.identity_hash
            && Identity.verify_signature sgn t.identity.peer_entity
        | None -> false
      in
      let temporal =
        Capability.temporal_fields_representable g
        &&
        let now = now_ms () in
        (match Model.uint_field g "not_before" with
         | Some nb -> Int64.unsigned_compare now nb >= 0
         | None -> true)
        && (match Model.uint_field g "expires_at" with
            | Some ex -> Int64.unsigned_compare ex now >= 0
            | None -> true)
      in
      if authority && signature && temporal then Some g else None

(* S-9: accept every `system/peer/revocation` in an envelope's `included`, before the
   request is decided -- "including one whose request is then refused". Retention is by
   the authority the key holds here (see the S-9 block above). A revocation arriving
   beside a chain rooted here that verifies here and NAMES the key is bound and charged
   to that chain's ROOT GRANTEE, in private state (it carries no charged_to: it is the
   key's own signed statement). READING: past that quota the revocation is held in the
   bounded cache instead -- still enforced -- rather than refusing the carrying request. *)
let chain_naming_key_root_grantee (t : t) (env : Model.envelope) (ph : string) : string option =
  match Option.bind (Model.bytes_field env.Model.root "capability") (fun c -> Model.included_get env c) with
  | None -> None
  | Some cap -> (
      let resolve_fn = Capability.resolve env.Model.included t.store in
      match Capability.collect_chain cap ~resolve_fn with
      | Error _ -> None
      | Ok chain ->
          if List.exists (fun l -> link_names_key l ph) chain
             && (try
                   Capability.chain_verdict ~local_hash:t.identity.identity_hash ~local_peer:t.local_peer ~store:t.store cap
                     env.Model.included
                   = Capability.Chain_ok
                 with _ -> false)
          then Model.bytes_field (List.nth chain (List.length chain - 1)) "grantee"
          else None)

let accept_peer_revocations (t : t) (env : Model.envelope) : unit =
  let lookup h = match Model.included_get env h with Some e -> Some e | None -> Store.get_by_hash t.store h in
  let sigs =
    List.filter_map (fun (_, (e : Model.entity)) -> if String.equal e.Model.typ "system/signature" then Some e else None) env.Model.included
  in
  List.iter
    (fun (_, (e : Model.entity)) ->
      if String.equal e.Model.typ "system/peer/revocation" then
        match verified_peer_revocation ~lookup ~sigs e with
        | None -> ()   (* not the key's own statement: ignored *)
        | Some ((ph, pe, s) as v) ->
            if Store.get_at t.store ~path:(Capability.peer_revocation_path ~local_peer:t.local_peer ph) = None then begin
              (if holds_durable_authority t ph pe then bind_peer_revocation t v e
               else
                 match chain_naming_key_root_grantee t env ph with
                 | Some g when Store.charge_private t.store ~counter:(quota_counter_grantee g) ~limit:case_b_quota_per_root_grantee ->
                     bind_peer_revocation t v e
                 | _ -> cache_add t ph [ e; s; pe ]);
              end_sessions t ph
            end)
    env.Model.included

(* S-7 rev 6: the quota counts are private state, rebuilt at start from `charged_to` in
   the revocations/ and withdrawals/ subtrees (and the per-revoker sub-limit from the
   same charged entries' revoked_by / signer), plus the durable private log of charges
   the tree cannot re-derive (peer revocations bound because a chain named the key). *)
let rebuild_quota_counts (t : t) : unit =
  let counts = Hashtbl.create 64 in
  let bump k = Hashtbl.replace counts k (1 + Option.value ~default:0 (Hashtbl.find_opt counts k)) in
  let scan dir revoker_field =
    List.iter
      (fun (_, (e : Model.entity)) ->
        match Model.bytes_field e "charged_to" with
        | Some c ->
            bump (quota_counter_grantee c);
            Option.iter (fun r -> bump (quota_counter_revoker r)) (Model.bytes_field e revoker_field)
        | None -> ())
      (Store.bindings_under t.store ~prefix:("/" ^ t.local_peer ^ "/system/capability/" ^ dir))
  in
  scan "revocations" "revoked_by";
  scan "withdrawals" "signer";
  List.iter
    (fun (k, n) -> Hashtbl.replace counts k (n + Option.value ~default:0 (Hashtbl.find_opt counts k)))
    (Store.private_log_counts t.store);
  Store.set_counters t.store (Hashtbl.fold (fun k n acc -> (k, n) :: acc) counts [])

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
    let request_id = Option.value ~default:"" (Model.text_field exec "request_id") in
    let uri = Option.value ~default:"" (Model.text_field exec "uri") in
    let outcome =
      try
      (* S-9: a peer revocation is accepted from ANY envelope, before its request is
         decided -- the connect exchange included. *)
      (try accept_peer_revocations t env with _ -> ());
      if String.equal uri "system/protocol/connect" then
        connect_handler t conn exec ~included:env.included
      else begin
        ingest_signatures t env;
        (* §4.7 (0.8.2.6) — THE ADDRESS IS EVALUATED BEFORE AUTHENTICATION. This gate used
           to sit inside the Req_allow arm, so a pre-establishment EXECUTE naming a FOREIGN
           namespace took the 401 an unauthenticated request takes. §4.7's own reason: "a
           401 directs the caller to authenticate and retry, and for a foreign-namespace
           address that retry cannot succeed at any authentication state — so the 401 names
           a remedy that does not exist." §6.5 step 3 calls it "a gate, not an ordering
           preference" and §1.4 makes the downstream permission check unreachable here. *)
        let addr_path = Capability.canonicalize ~local_peer:t.local_peer (Capability.normalize_uri uri) in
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
        let path_valid = Capability.validate_absolute_path addr_path in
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
        else
        (* S-7 case (b), carried as the target (post-0.8.3.25 rev 4): a revoke at
           system/capability whose `capability` IS [params.token] is decided by the
           case-(b) predicate inside verify_request's chain step, and check_permission
           is not asked -- there is no covering capability in that request to ask about.
           ROUTING (go-the-reference alignment, Q-31, 2026-10-07): the SHAPE alone no
           longer decides (b). Only when the case-(b) predicate HOLDS (target chain
           verifies by signature + linkage + root, author a granter at or above it) is
           the request case (b). Otherwise -- e.g. a grantee presenting its own token as
           the target -- it is case (a): ordinary verify_request + check_permission on
           that same capability, a marker if it covers revoke, 403 if not, no quota. *)
        let local_hash = t.identity.identity_hash in
        let key_revoked = key_revoked_for t in
        let case_b_class =
          if Model.text_field exec "operation" = Some "revoke"
             && Capability.revoke_target_is_capability exec
             && (match resolve_handler t addr_path with
                 | Some (pat, _) -> String.equal (strip_local t pat) "system/capability"
                 | None -> false)
          then Capability.case_b_classify ~local_hash ~key_revoked ~local_peer:t.local_peer ~store:t.store exec env.Model.included
          else (Capability.Case_b_deny, None)
        in
        let case_b = fst case_b_class <> Capability.Case_b_deny in
        (* S-5's pinned order: chain, scope and expiry (403) -> revocation of every link
           and key (403). verify_request decides the chain and reports the time; the
           expiry codes are answered AFTER check_permission, and revocation after them. *)
        let temporal_refusal = ref None in
        match Capability.verify_request ~case_b ~local_hash ~key_revoked ~local_peer:t.local_peer ~store:t.store env with
        | exception Capability.Unresolvable_grantee -> err 401 "unresolvable_grantee"
        | Capability.Req_authn_fail -> err 401 "authentication_failed"
        | Capability.Req_authz_deny -> err 403 "capability_denied"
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
                         site; the grant resource patterns canonicalize against
                         it. Unresolvable / multisig granter → local frame. *)
                      let granter_peer =
                        let resolve_fn = Capability.resolve env.included t.store in
                        match Capability.resolve_granter_peer_id ~resolve_fn cap with
                        | Some p -> p
                        | None -> t.local_peer
                      in
                      (* S-13 rev 4: the target handler's declared constraint keys, read
                         from its stored system/handler; absent = none (every built-in). *)
                      let constraint_keys =
                        match Option.bind (Store.get_at t.store ~path:pattern) (fun he -> Model.field he "constraint_keys") with
                        | Some (Cbor.Array l) -> List.filter_map (function Cbor.Text k -> Some k | _ -> None) l
                        | _ -> []
                      in
                      let permitted =
                        case_b
                        || Capability.check_permission ~constraint_keys ~local_peer:t.local_peer ~granter_peer exec cap
                             ~handler_pattern:pattern
                           = Capability.Allow
                      in
                      let author_h = Option.value ~default:"" (Model.bytes_field exec "author") in
                      match permitted with
                      | false -> err 403 "capability_denied"
                      | true when !temporal_refusal <> None -> err 403 (Option.get !temporal_refusal)
                      (* Revocation, after chain, scope and expiry. A request the revoked
                         key AUTHORS is 403 peer_revoked (S-9); otherwise a chain with a
                         marker on any link, a revoked key on any link, or a multi-granter
                         root below threshold is 403 capability_revoked (L-18, S-7). A
                         case-(b) revoke reads no revocation of its target (revoking a dead
                         link is harmless) -- its author is still asked. *)
                      | true when key_totally_revoked t author_h -> err 403 "peer_revoked"
                      | true
                        when (not case_b)
                             && Capability.is_revoked ~key_revoked ~local_peer:t.local_peer ~store:t.store cap
                                  env.Model.included ->
                          err 403 "capability_revoked"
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
                          match validate_own_grant t pattern with
                          | None ->
                              err 403 "permission_denied"
                                ~message:("handler grant missing or invalid: " ^ strip_local t pattern)
                          | Some own_grant ->
                          match strip_local t pattern with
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
                              capability_handler t ~included:env.Model.included ~case_b ?charge:(snd case_b_class) exec ~caller_cap
                          | "system/handler" -> handlers_handler t exec
                          | "system/type" -> types_handler t exec
                          (* §7a conformance handlers — only resolvable when bootstrapped
                             under --validate (off by default → resolve_handler 404s). *)
                          | "system/validate/echo" -> echo_handler t exec
                          (* §1.4 PD-2 needs the handler's VALIDATED own grant (§6.8,
                             carried from the step above, never re-read) and the parent
                             [included] (the §7a.2a bundle base). Both were computed
                             above, so they are CARRIED rather than recomputed. *)
                          | "system/validate/dispatch-outbound" ->
                              dispatch_outbound_handler t conn exec
                                ~own_grant
                                ~included:env.Model.included
                          (* A dynamically-registered handler (§6.13(a)): no in-process
                             body — dispatch its entity-native body at [pattern]. *)
                          | _ -> entity_native_dispatch t pattern))))
      end
      with
      | Capability.Unresolvable_grantee -> err 401 "unresolvable_grantee"
      | _ -> err 500 "internal_error"
    in
    let response = Wire.make_response ~request_id ~status:outcome.status ~result:outcome.result in
    Some { Model.root = response; included = outcome.included }
  end

(* ── bootstrap (§6.9) ─────────────────────────────────────────────────────── *)

let op_spec input output =
  let f k v = match v with Some s -> [ (Cbor.Text k, Cbor.Text s) ] | None -> [] in
  Cbor.Map (f "input_type" input @ f "output_type" output)

let bootstrap_handlers =
  [ ("system/tree", "Tree", [ ("get", (None, None)); ("put", (None, None)) ]);
    ("system/handler", "Handlers",
     [ ("register", (Some "system/handler/register-request", Some "system/handler/register-result"));
       ("unregister", (Some "system/handler/unregister-request", None)) ]);
    ("system/type", "Types",
     [ ("validate", (Some "system/type/validate-request", Some "system/type/validate-result")) ]);
    ("system/capability", "Capability",
     [ ("request", (Some "system/capability/request", Some "system/capability/grant"));
       ("revoke", (Some "system/capability/revoke-request", None));
       ("configure", (Some "system/capability/policy-entry", None));
       ("delegate", (Some "system/capability/delegate-request", Some "system/capability/grant")) ]);
    ("system/protocol/connect", "Connect", [ ("hello", (None, None)); ("authenticate", (None, None)) ]) ]

let create ~(seed : string) ~(open_grants : bool) ?(conformance = false) () : t =
  let identity = Identity.of_seed seed in
  let store = Store.create () in
  let local_peer = identity.peer_id in
  let t =
    { identity; store; local_peer; open_grants; conformance; sessions = Hashtbl.create 16; sess_mu = Mutex.create ();
      rev_cache = Hashtbl.create 64; rev_order = Queue.create (); rev_mu = Mutex.create () }
  in
  (* local identity entity is in the store (root-granter resolution) *)
  Store.put_entity store identity.peer_entity;
  (* publish the 53 core types (§9.5) *)
  Type_defs.publish store ~local_peer;
  (* bootstrap handlers: handler entity at pattern, interface at index, grant *)
  List.iter
    (fun (pattern, name, ops) ->
      let operations = Cbor.Map (List.map (fun (o, (i, ou)) -> (Cbor.Text o, op_spec i ou)) ops) in
      let handler_e =
        Model.make ~typ:"system/handler"
          (Cbor.Map [ (Cbor.Text "interface", Cbor.Text ("system/handler/" ^ pattern)) ])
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
      (* §6.8: a handler that declares no scope takes the pinned DEFAULT SELF-GRANT
         (0.8.2.3), never []. Under 0.8.3.2 the own grant is the serve bound of every
         handler without max_scope, so [] on system/tree would refuse every row-1 tree
         access. No max_scope is declared for the tree: with the default grant its
         bound is /*/*, and EXTENSION-TREE §8.5 says the same ("a handler whose own
         grant is a wildcard pays no practical cost for the second check"). *)
      (* §6.8 step 3 validates the grant's SIGNATURE at dispatch (0.8.3.13), so it is
         bound at the §3.5 pointer beside the grant. It was minted and DISCARDED
         ([let token, _]) until 2026-10-01; with validation in place that would
         answer 403 permission_denied to every request to every bootstrap handler. *)
      let token, sgn = mint_token t ~grantee_hash:identity.identity_hash ~grants:(default_self_grant ()) () in
      Store.bind store ~path:("/" ^ local_peer ^ "/system/capability/grants/" ^ pattern) token;
      Store.bind store ~path:("/" ^ local_peer ^ "/system/signature/" ^ Model.hex token.hash) sgn)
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
            (Cbor.Map [ (Cbor.Text "interface", Cbor.Text ("system/handler/" ^ pattern)) ])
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
           intersects against, not bookkeeping. echo takes §6.8's default self-grant
           (0.8.2.3; this bound [] until 2026-10-01). dispatch-outbound gets a NARROW
           one, because it dispatches onward: with a
           wide grant, consulting it and skipping it give the same answer on every
           input, so the confused-deputy discriminator cannot fire and a bypass reads as
           conformant (GUIDE-CONFORMANCE §7a.1 makes the narrowness a scaffold-contract
           requirement). *)
        let token, sgn = mint_token t ~grantee_hash:identity.identity_hash ~grants:(own_grants_for pattern) () in
        Store.bind store ~path:("/" ^ local_peer ^ "/system/capability/grants/" ^ pattern) token;
        (* §6.8 step 3: the signature is validated at dispatch -- bound, not discarded. *)
        Store.bind store ~path:("/" ^ local_peer ^ "/system/signature/" ^ Model.hex token.hash) sgn)
      [ ("system/validate/echo", "validate-echo", [ ("echo", (None, None)) ]);
        ("system/validate/dispatch-outbound", "validate-dispatch-outbound", [ ("dispatch", (None, None)) ]) ];

  rebuild_quota_counts t;
  t

(* [restart] -- what a process restart keeps: the content store, the entity tree and the
   durable private log ([Store.reload]); process memory (sessions, the bounded cache,
   the quota counters) starts empty, and the counts are REBUILT (S-7 rev 6). *)
let restart (t : t) : t =
  let t' =
    { t with store = Store.reload t.store; sessions = Hashtbl.create 16; sess_mu = Mutex.create ();
             rev_cache = Hashtbl.create 64; rev_order = Queue.create (); rev_mu = Mutex.create () }
  in
  rebuild_quota_counts t';
  t'
