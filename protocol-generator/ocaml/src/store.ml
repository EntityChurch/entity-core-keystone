(* Storage — the two layers of §1.7:

     Content Store: hash  → entity   (immutable, content-addressed, dedup)
     Entity Tree:   path  → hash      (mutable location index)

   In-memory minimal impl (the S3 foundation surface). A path may be both bound
   to an entity AND a prefix for child paths (§1.7) — listing reports the two
   dimensions independently. Paths here are the canonical absolute form
   "/{peer_id}/rest" (§1.4); the peer canonicalizes before calling in. *)

(* ── emit pathway (§6.10 / v7.74 §6.13(c)) ────────────────────────────────────

   Tree writes produce events; the bus delivers them to registered consumers. The
   hook is LIVE even with zero consumers (events are produced and discarded) so a
   future extension can register a consumer without the peer being rebuilt — the
   §6.13(c) MUST. A core-only peer registers zero consumers. Field names are the
   §6.10 normative inventory; [event_type] derives from the null-hash rule. A bind
   to a [system/deletion-marker] fires "modified", NOT "deleted" — classification
   keys on a null [new_hash] only (bind always has a new_hash), never on type. *)

(* Content-store event (§6.10 Store step): carries (hash, entity) ONLY — no context. *)
type content_store_event = { hash : string; entity : Model.entity }

(* Tree-change event (§6.10 Bind step). [context] is impl-defined (§6.8a); inert in core. *)
type tree_change_event = {
  event_type : string;                 (* "created" | "modified" | "deleted" *)
  path : string;
  new_hash : string option;
  previous_hash : string option;
}

(* ── thread safety ────────────────────────────────────────────────────────────

   `transport.ml` spawns a THREAD PER CONNECTION and another per inbound EXECUTE, and
   both tables below are shared by all of them. `Hashtbl` is not safe under concurrent
   mutation, and the failure is not an exception — it is a WRONG ANSWER. OCaml 5.2.1's
   `Hashtbl.resize` assigns the new, EMPTY bucket array into `h.data` before repopulating
   it, and `insert_all_buckets` opens with another large allocation, i.e. a poll point at
   which the table is observable as empty (read in the pinned toolchain, not inferred from
   another release). A concurrent `find_opt` there misses a key that is present, so a
   `tree get` answers 404 for an entity the peer holds.

   That was live: `concurrency/t2_1_sustained_load` failed 2 of 40 `--profile core` runs
   with "4/10000 sustained requests dropped (first error: tree get status 404)". Scoping
   §6.5 signature ingestion (peer.ml) removed the driver that pushed the table across
   resize thresholds — 0 of 80 after — but that is the driver and this is the defect: any
   concurrent `tree.put` can still grow the table, and `listing` iterates one table while
   another thread may be writing it. One mutex over both tables closes the class.

   EVENTS FIRE AFTER THE LOCK IS RELEASED. §6.10 delivery is sync-inline and a consumer is
   third-party code that may call back into the store; holding the lock across it would
   deadlock on a non-recursive mutex. Each operation therefore computes its events under
   the lock and emits them outside it. Internal `*_locked` helpers exist because `bind`
   performs the Store step and the Bind step as ONE critical section — a reader must never
   see a path bound to an entity the content store does not yet hold. *)
type t = {
  mu : Mutex.t;                                (* guards `content` and `tree` *)
  content : (string, Model.entity) Hashtbl.t;  (* content_hash bytes → entity *)
  tree : (string, string) Hashtbl.t;           (* path → content_hash bytes *)
  mutable content_consumers : (content_store_event -> unit) list;
  mutable tree_consumers : (tree_change_event -> unit) list;
  counters : (string, int) Hashtbl.t;          (* [bind_if_absent_counted]'s quotas; guarded by `mu` *)
  (* PRIVATE STATE (S-5 rev 6): quota counts are never bound in the entity tree and no
     operation serves them. [counters] is rebuilt at start (Peer.rebuild_quota_counts)
     from `charged_to` in the revocations/ and withdrawals/ subtrees; [private_log] is
     the share of a count the tree cannot rebuild -- a peer revocation bound because a
     chain names its key carries no charged_to (it is the key's own signed statement) --
     and is the durable private record [reload] carries across a restart. *)
  private_log : (string, int) Hashtbl.t;
}

let create () : t =
  { mu = Mutex.create (); content = Hashtbl.create 512; tree = Hashtbl.create 512;
    content_consumers = []; tree_consumers = []; counters = Hashtbl.create 16; private_log = Hashtbl.create 16 }

(* Run [f] under the store lock, releasing it on the exception path too. *)
let with_lock (t : t) (f : unit -> 'a) : 'a =
  Mutex.lock t.mu;
  match f () with
  | v -> Mutex.unlock t.mu; v
  | exception e -> Mutex.unlock t.mu; raise e

(* Register an emit consumer (§6.10 consumer-registration primitive). Reachable any
   time, incl. post-bootstrap. Delivery is sync-inline (impl-defined per §9.4). *)
let register_content_consumer (t : t) (f : content_store_event -> unit) : unit =
  t.content_consumers <- f :: t.content_consumers

let register_tree_consumer (t : t) (f : tree_change_event -> unit) : unit =
  t.tree_consumers <- f :: t.tree_consumers

let derive_event_type previous_hash new_hash =
  match previous_hash, new_hash with
  | None, _ -> "created"
  | _, None -> "deleted"
  | _ -> "modified"

(* ── content store ────────────────────────────────────────────────────────── *)

(* §6.10 Store step: a content-store event fires only when the entity is new to the
   store (a re-put of an existing hash fires nothing). A direct put executes only this. *)
(* Caller holds t.mu. Returns the events to fire once it is released. *)
let put_entity_locked (t : t) (e : Model.entity) : content_store_event list =
  if not (Hashtbl.mem t.content e.hash) then begin
    Hashtbl.replace t.content e.hash e;
    [ { hash = e.hash; entity = e } ]
  end else []

let fire_content (t : t) (evs : content_store_event list) : unit =
  List.iter (fun ev -> List.iter (fun f -> f ev) t.content_consumers) evs

let put_entity (t : t) (e : Model.entity) : unit =
  fire_content t (with_lock t (fun () -> put_entity_locked t e))

let get_by_hash (t : t) (h : string) : Model.entity option =
  with_lock t (fun () -> Hashtbl.find_opt t.content h)

(* ── entity tree (location index) ─────────────────────────────────────────── *)

(* §6.10 Bind step: a tree-change event fires when the binding at the path changes
   (no event on a re-bind to the current hash). [bind] runs Store then Bind. *)
(* [bind_core] (below) is the one body of every bind: the absence check, the S-10 slot
   check, the Store step and the Bind step are ONE critical section; events fire
   outside the lock. *)
(* Caller holds t.mu: the Store step and the Bind step, returning the events to fire. *)
let bind_locked (t : t) ~(path : string) ~previous (e : Model.entity) =
  let cevs = put_entity_locked t e in
  let changed =
    match previous with None -> true | Some h -> not (String.equal h e.hash) in
  Hashtbl.replace t.tree path e.hash;
  let tevs =
    if changed then
      [ { event_type = derive_event_type previous (Some e.hash);
          path; new_hash = Some e.hash; previous_hash = previous } ]
    else [] in
  (cevs, tevs)

let fire_bound (t : t) (cevs, tevs) =
  fire_content t cevs;
  List.iter (fun ev -> List.iter (fun f -> f ev) t.tree_consumers) tevs

(* ── S-10: verify before bind, at the ONE choke point (post-0.8.3.25 rev 4) ────

   "A signature is bound at its invariant pointer only after it verifies. A slot
   holding a signature that does not verify is reclaimed by one that does; a verified
   binding is never displaced." The invariant pointer is §3.5's
   /{signer}/system/signature/{hex(target)}, keyed by SIGNER. Every bind in src/ --
   envelope ingest of `included` signatures, tree put, register's grant signature, the
   bootstrap -- goes through [bind_core] below, so the rule holds at every write path
   and not only where a handler remembers it (go put it at HandlerContext.TreeSet).

   Before 2026-10-07 this store bound whatever it was handed: a junk signature put first
   at a signer's slot (right signer, zero bytes) was bound, the genuine one then
   overwrote it, and junk put again displaced the genuine one (candidate oracle
   go@6e786f7, signature_junk_does_not_suppress_genuine: "the junk signature displaced
   the verified one").

   NOT routed through it: [unbind]. Rev 5 answered Q-33: unregister removes NO
   signature (peer.ml), so no unbind of a signature slot remains in src/. *)
type refusal = [ `Unverified | `Slot_taken ]

let unhex (h : string) : string option =
  let n = String.length h in
  let v c =
    match c with
    | '0' .. '9' -> Some (Char.code c - 48)
    | 'a' .. 'f' -> Some (Char.code c - 87)
    | 'A' .. 'F' -> Some (Char.code c - 55)
    | _ -> None
  in
  if n = 0 || n mod 2 <> 0 then None
  else
    try
      Some
        (String.init (n / 2) (fun i ->
             match v h.[2 * i], v h.[2 * i + 1] with
             | Some a, Some b -> Char.chr ((a lsl 4) lor b)
             | _ -> raise Exit))
    with Exit -> None

(* [signature_slot path] parses §3.5's invariant pointer into (signer peer_id, target
   hash bytes). Paths in this store are canonical absolute (§1.4), so the signer is the
   first segment. Any other path -- including malformed hex -- is not a slot (go's
   capability.SignatureSlot is the same). *)
let signature_slot (path : string) : (string * string) option =
  match String.split_on_char '/' path with
  | [ ""; signer; "system"; "signature"; hx ] when signer <> "" -> Option.map (fun t -> (signer, t)) (unhex hx)
  | _ -> None

(* [verifies_at_slot ~lookup e ~signer ~target] is the test a signature passes before it
   is bound at /{signer}/system/signature/{hex(target)}: [e] is a system/signature whose
   `target` IS the slot's target; whose `signer` resolves (through [lookup]) to a
   system/peer whose DERIVED peer_id (§7.4 peer_id_of) IS the slot's {signer} -- the F-1
   shape, a party's signature at another peer's slot, fails here; whose `algorithm`, when
   present and non-empty, is that peer's key_type (never an entity type name such as
   "system/peer"); and whose bytes verify. Returns the signer's system/peer so the caller
   can hold it beside the binding. *)
let verifies_at_slot ~(lookup : string -> Model.entity option) (e : Model.entity) ~(signer : string)
    ~(target : string) : Model.entity option =
  if not (String.equal e.Model.typ "system/signature") then None
  else
    match Model.bytes_field e "target", Model.bytes_field e "signer" with
    | Some tg, Some sh when String.equal tg target -> (
        match lookup sh with
        | Some peer when String.equal peer.Model.typ "system/peer" && String.equal peer.Model.hash sh -> (
            match Identity.peer_id_of peer with
            | Some pid when String.equal pid signer ->
                let alg_ok =
                  match Model.field e "algorithm" with
                  | None | Some (Cbor.Text "") -> true
                  | Some (Cbor.Text a) -> Model.text_field peer "key_type" = Some a
                  | Some _ -> false
                in
                if alg_ok && Identity.verify_signature e peer then Some peer else None
            | _ -> None)
        | _ -> None)
    | _ -> None

(* [bind_core] is the one body of every bind. [?quotas] are charged all-or-none
   ([bind_if_absent_counted] / [bind_if_absent_charged]); [?resolve] lets a caller offer entities the content store does not hold (the
   envelope's `included`) for signer resolution. The new signature is verified OUTSIDE
   the lock (it does not depend on what the slot holds); the slot's current binding is
   read and, when it must be, re-verified INSIDE it, so a racing junk / genuine pair
   cannot interleave between the check and the write. A verified binding stores its
   signer's system/peer in the same critical section, so it stays verifiable from the
   content store alone. *)
let bind_core (t : t) ~(only_if_absent : bool) ?(quotas = []) ?resolve ~(path : string) (e : Model.entity)
    : [ `Bound | `Present | `Over_limit | `Refused of refusal ] =
  let verdict =
    match signature_slot path with
    | None -> None
    | Some (signer, target) ->
        let lookup h =
          match get_by_hash t h with
          | Some x -> Some x
          | None -> Option.bind resolve (fun r -> r h)
        in
        Some (signer, target, verifies_at_slot ~lookup e ~signer ~target)
  in
  let r =
    with_lock t (fun () ->
      let previous = Hashtbl.find_opt t.tree path in
      (* Every quota must have room; then every one is charged -- all or none. *)
      let charge () =
        let cur (counter, _) = Option.value ~default:0 (Hashtbl.find_opt t.counters counter) in
        if List.exists (fun ((_, limit) as q) -> cur q >= limit) quotas then false
        else (List.iter (fun ((counter, _) as q) -> Hashtbl.replace t.counters counter (cur q + 1)) quotas; true)
      in
      let write extra =
        if not (charge ()) then `Over_limit
        else
          let cevs, tevs = bind_locked t ~path ~previous e in
          `Bound (extra @ cevs, tevs)
      in
      if only_if_absent && previous <> None then `Present
      else
        match verdict with
        | None -> write []
        | Some _ when previous = Some e.Model.hash -> write []   (* re-bind of the same hash: no change *)
        | Some (_, _, None) -> `Refused `Unverified
        | Some (signer, target, Some peer) ->
            let previous_verifies =
              match Option.bind previous (Hashtbl.find_opt t.content) with
              | Some cur -> verifies_at_slot ~lookup:(Hashtbl.find_opt t.content) cur ~signer ~target <> None
              | None -> false
            in
            if previous_verifies then `Refused `Slot_taken else write (put_entity_locked t peer))
  in
  match r with
  | `Present -> `Present
  | `Over_limit -> `Over_limit
  | `Refused why -> `Refused why
  | `Bound evs -> fire_bound t evs; `Bound

(* [bind_if_absent_counted] is [bind_if_absent] charged to a named counter with a
   ceiling -- the absence check, the quota check, the bind and the increment are ONE
   critical section, so N racing writers cannot together exceed [limit] (post-0.8.3.25
   rev 4 S-7: the per-revoker quota on case-(b) markers and withdrawals). A path already
   bound answers [`Present] and charges nothing. The counter lives with the tree it
   guards; this store is in-memory, so both start empty together. *)
let bind_if_absent_counted (t : t) ~(counter : string) ~(limit : int) ~(path : string) (e : Model.entity)
    : [ `Bound | `Present | `Over_limit | `Refused of refusal ] =
  bind_core t ~only_if_absent:true ~quotas:[ (counter, limit) ] ~path e

(* [bind_if_absent_charged] charges SEVERAL counters in the same critical section (rev 5:
   the chain's root grantee AND the per-revoker sub-limit). *)
let bind_if_absent_charged (t : t) ~(quotas : (string * int) list) ~(path : string) (e : Model.entity)
    : [ `Bound | `Present | `Over_limit | `Refused of refusal ] =
  bind_core t ~only_if_absent:true ~quotas ~path e

(* [bind_checked] answers why a bind was refused (S-10), for a handler that must answer
   the caller: tree put maps a refusal to 403 permission_denied. *)
let bind_checked (t : t) ?resolve ~(path : string) (e : Model.entity) : (unit, refusal) result =
  match bind_core t ~only_if_absent:false ?resolve ~path e with
  | `Refused why -> Error why
  | _ -> Ok ()

(* [bind] is [bind_checked] with the refusal dropped -- right for ingestion ("does not
   bind" is the whole answer) and for writes whose signature is the local peer's own. *)
let bind (t : t) ~(path : string) (e : Model.entity) : unit = ignore (bind_checked t ~path e)

(* [bind_if_absent] binds [path] only when nothing is bound there, and reports whether
   it bound -- check and write under ONE lock acquisition. The grow-only revocation set
   (S-7) needs this: two revokes racing through a separate check-then-[bind] could each
   pass the check and the second overwrite the first marker. *)
let bind_if_absent (t : t) ~(path : string) (e : Model.entity) : bool =
  bind_core t ~only_if_absent:true ~path e = `Bound

(* [bind_raw] BYPASSES S-10. It exists for one reason: a test staging a slot that holds
   an unverifiable signature -- a state no checked bind can produce -- to show it is
   reclaimed, and that dispatch's read-side signature check still refuses it. No file
   in src/ other than this one may call it (test/m1_s10.ml S10m greps for it). *)
let bind_raw (t : t) ~(path : string) (e : Model.entity) : unit =
  fire_bound t (with_lock t (fun () -> bind_locked t ~path ~previous:(Hashtbl.find_opt t.tree path) e))

let unbind (t : t) ~(path : string) : unit =
  let tevs =
    with_lock t (fun () ->
      let previous = Hashtbl.find_opt t.tree path in
      Hashtbl.remove t.tree path;
      match previous with
      | None -> []
      | Some _ ->
          [ { event_type = "deleted"; path; new_hash = None; previous_hash = previous } ])
  in
  List.iter (fun ev -> List.iter (fun f -> f ev) t.tree_consumers) tevs

let hash_at (t : t) ~(path : string) : string option =
  with_lock t (fun () -> Hashtbl.find_opt t.tree path)

let get_at (t : t) ~(path : string) : Model.entity option =
  (* One critical section, not `hash_at` then `get_by_hash`: two separately-locked
     lookups can straddle a concurrent unbind/rebind and answer from a torn view. *)
  with_lock t (fun () ->
    match Hashtbl.find_opt t.tree path with
    | Some h -> Hashtbl.find_opt t.content h
    | None -> None)

(* One-level listing under [prefix] (a path ending in "/", or the empty key after
   the peer segment). Returns (segment, hash option, has_children) per
   system/tree/listing-entry (§3.9). A bound path contributes a hash; a path that
   is also a prefix of deeper paths contributes has_children. *)
let listing (t : t) ~(prefix : string) : (string * string option * bool) list =
  let prefix = if String.length prefix > 0 && prefix.[String.length prefix - 1] = '/'
    then prefix else prefix ^ "/" in
  let plen = String.length prefix in
  (* child-segment → (bound hash option, has deeper children) *)
  let acc : (string, string option ref * bool ref) Hashtbl.t = Hashtbl.create 64 in
  let note seg hash_opt deeper =
    match Hashtbl.find_opt acc seg with
    | Some (h, c) ->
        (match hash_opt with Some _ -> h := hash_opt | None -> ());
        if deeper then c := true
    | None -> Hashtbl.replace acc seg (ref hash_opt, ref deeper) in
  (* The iteration is inside the lock: `Hashtbl.iter` over a table another thread is
     writing can traverse a bucket array that is being replaced. `acc` is local, so it
     needs none. No consumer is invoked here, so there is nothing to defer. *)
  with_lock t (fun () ->
    Hashtbl.iter
      (fun path hash ->
        if String.length path > plen && String.sub path 0 plen = prefix then begin
          let rest = String.sub path plen (String.length path - plen) in
          match String.index_opt rest '/' with
          | None -> note rest (Some hash) false        (* direct child, bound *)
          | Some i -> note (String.sub rest 0 i) None true  (* deeper child path *)
        end)
      t.tree);
  Hashtbl.fold (fun seg (h, c) acc -> (seg, !h, !c) :: acc) acc []
  |> List.sort (fun (a, _, _) (b, _, _) -> String.compare a b)


(* ── private quota state (S-5 / S-7 rev 6) ──────────────────────────────────────── *)

let counter (t : t) (name : string) : int =
  with_lock t (fun () -> Option.value ~default:0 (Hashtbl.find_opt t.counters name))

(* [charge_private] charges [counter] (under [limit]) for a write the tree cannot
   re-derive, and records it in [private_log] so a restart rebuilds it. *)
let charge_private (t : t) ~(counter : string) ~(limit : int) : bool =
  with_lock t (fun () ->
    let n = Option.value ~default:0 (Hashtbl.find_opt t.counters counter) in
    if n >= limit then false
    else begin
      Hashtbl.replace t.counters counter (n + 1);
      Hashtbl.replace t.private_log counter (Option.value ~default:0 (Hashtbl.find_opt t.private_log counter) + 1);
      true
    end)

(* [set_counters] replaces every count (the rebuild at start). *)
let set_counters (t : t) (counts : (string * int) list) : unit =
  with_lock t (fun () ->
    Hashtbl.reset t.counters;
    List.iter (fun (k, n) -> Hashtbl.replace t.counters k n) counts)

let private_log_counts (t : t) : (string * int) list =
  with_lock t (fun () -> Hashtbl.fold (fun k n acc -> (k, n) :: acc) t.private_log [])

(* [bindings_under] -- every (path, entity) bound at or below [prefix] (a directory). *)
let bindings_under (t : t) ~(prefix : string) : (string * Model.entity) list =
  let dir = if String.length prefix > 0 && prefix.[String.length prefix - 1] = '/' then prefix else prefix ^ "/" in
  let n = String.length dir in
  with_lock t (fun () ->
    Hashtbl.fold
      (fun path h acc ->
        if String.length path > n && String.sub path 0 n = dir then
          match Hashtbl.find_opt t.content h with Some e -> (path, e) :: acc | None -> acc
        else acc)
      t.tree [])

(* [all_bindings] -- every bound (path, entity): the S-9 "stored capability link" test
   reads the peer's own tree (bindings), never the content store. *)
let all_bindings (t : t) : (string * Model.entity) list =
  with_lock t (fun () ->
    Hashtbl.fold (fun path h acc -> match Hashtbl.find_opt t.content h with Some e -> (path, e) :: acc | None -> acc) t.tree [])

(* [reload] -- what a restart keeps: the content store, the entity tree and the durable
   private log. The counters (process memory) start EMPTY and are rebuilt by the peer. *)
let reload (t : t) : t =
  with_lock t (fun () ->
    { mu = Mutex.create (); content = Hashtbl.copy t.content; tree = Hashtbl.copy t.tree;
      content_consumers = []; tree_consumers = []; counters = Hashtbl.create 16;
      private_log = Hashtbl.copy t.private_log })
