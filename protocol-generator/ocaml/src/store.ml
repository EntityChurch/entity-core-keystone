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
  retained : (string, (string, unit) Hashtbl.t) Hashtbl.t;
    (* content hashes held by an effect a specification declares (core proposal C DRAFTs
       6/7 item 3c: "retained as an effect a specification declares (an extension's stored
       authority ...)"). Here: the links of a chain a built-in handler stores for later,
       each recorded against the OWNER it serves (the policy entry `configure` binds, the
       handler grant `register` binds): target hash -> owner hash -> (). C DRAFT 10 item
       3c: "A retention ends when the authority it serves is no longer bound", decided per
       target, so a target is retained while ANY of its owners is bound at some path. *)
  mutable content_consumers : (content_store_event -> unit) list;
  mutable tree_consumers : (tree_change_event -> unit) list;
}

let create () : t =
  { mu = Mutex.create (); content = Hashtbl.create 512; tree = Hashtbl.create 512;
    retained = Hashtbl.create 64; content_consumers = []; tree_consumers = []; }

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
(* [bind_core] (below) is the one body of every bind: the keep check, the Store step
   and the Bind step are ONE critical section; events fire outside the lock. *)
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

(* ── a signature pointer is an ordinary path (core proposal C DRAFT 2) ──────────

   Core proposal C (post-0.8.3.30) §2 items 1, 6 and 8: "What a signature means is
   decided by verifying it, never by where it is stored [MUST] (0.8.3.31). ... What sits
   there is governed like any other path ... Nothing is permanent at a pointer." The
   S-10 choke point that lived here (verify before bind, a verified binding never
   displaced, an unverifiable one reclaimed) and D-17's slot predicate behind
   `400 signature_path_conflict` are DELETED: the store binds what it is handed at any
   path, /{p}/system/signature/{hex(t)} included. A write by another party is governed
   by the caller's capability (Peer.tree_handler's caller-path check), and every READER
   of a pointer applies §3.5's read recipe itself (Capability.signature_found_at): an
   entity there that fails it is "not found here", never "did not sign".

   [bind_unless ~keep] remains the one conditional bind: `revoke` writes its marker
   through it. *)

(* [bind_core ?keep ~path e]: [`Present] when the current binding satisfies [keep]
   (then nothing is written); otherwise the Store and Bind steps, one critical section. *)
let bind_core (t : t) ?keep ~(path : string) (e : Model.entity) : [ `Bound | `Present ] =
  let r =
    with_lock t (fun () ->
      let previous = Hashtbl.find_opt t.tree path in
      let kept =
        match keep, previous with
        | Some k, Some h -> ( match Hashtbl.find_opt t.content h with Some cur -> k cur | None -> true)
        | _ -> false
      in
      if kept then `Present else `Bound (bind_locked t ~path ~previous e))
  in
  match r with
  | `Present -> `Present
  | `Bound evs -> fire_bound t evs; `Bound

let bind (t : t) ~(path : string) (e : Model.entity) : unit = ignore (bind_core t ~path e)

(* [bind_unless ~keep] binds [path] unless its current entity satisfies [keep] -- one
   critical section. `revoke` writes its marker through it: a repeat revoke never
   overwrites an existing marker (two racing revokes cannot both pass a separate
   exists-check), while a path a covering token unbound, or bound to a deletion
   marker, takes a new one. *)
let bind_unless (t : t) ~(keep : Model.entity -> bool) ~(path : string) (e : Model.entity) : bool =
  bind_core t ~keep ~path e = `Bound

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

(* Caller holds t.mu: the set of content hashes bound at some path. *)
let bound_set_locked (t : t) : (string, unit) Hashtbl.t =
  let b = Hashtbl.create (Hashtbl.length t.tree) in
  Hashtbl.iter (fun _ v -> Hashtbl.replace b v ()) t.tree;
  b

(* [retain t h ~owner] records [h] as held by a declared effect (see [retained]) on behalf
   of [owner], the entity whose binding is the authority the retention serves. The
   retention ends when [owner] is bound at no path: unregister, a policy entry's removal,
   a replacing register/configure (a new grant or entry, so a new owner), all without a
   hook -- the release follows the write that unbinds the owner, never precedes it. A
   replacement whose chain contains the same link retains it again under the new owner,
   so it releases nothing of it (per target).
   Owners no longer bound are dropped here, so the record does not grow with
   re-registrations -- never [owner] itself, which its handler binds only AFTER every
   link is retained.
   BEFORE (until 2026-11-03, C DRAFTs 6-9): [retained] was a flat set with no release
   ("nothing removes one"), so every re-registration grew what the peer held and what
   keep accepted over it (F199). *)
let retain (t : t) (h : string) ~(owner : string) : unit =
  with_lock t (fun () ->
    let bound = bound_set_locked t in
    let emptied = ref [] in
    Hashtbl.iter
      (fun target owners ->
        let stale = Hashtbl.fold (fun o () acc -> if Hashtbl.mem bound o || String.equal o owner then acc else o :: acc) owners [] in
        List.iter (Hashtbl.remove owners) stale;
        if Hashtbl.length owners = 0 then emptied := target :: !emptied)
      t.retained;
    List.iter (Hashtbl.remove t.retained) !emptied;
    let owners =
      match Hashtbl.find_opt t.retained h with
      | Some o -> o
      | None -> let o = Hashtbl.create 2 in Hashtbl.replace t.retained h o; o
    in
    Hashtbl.replace owners owner ())

(* [held t h] is C DRAFTs 6/7's *held*: [h] is bound at some path in the tree, or retained
   by a declared effect whose owner is still bound (C DRAFT 10 item 3c). Content-store
   presence alone is NOT held -- "Content in the content store for no declared reason is
   not held ... keep never reads it."
   BEFORE (DRAFT 5): keep read [get_by_hash], content-store presence, which DRAFT 6 removes
   because collection is implementation-defined (§6.3) and two peers split after a delete.
   BEFORE (until 2026-11-03, DRAFTs 6-9): any retention held [h], whether or not the
   authority it was stored for was still bound. *)
let held (t : t) (h : string) : bool =
  with_lock t (fun () ->
    let bound = bound_set_locked t in
    Hashtbl.mem bound h
    || (match Hashtbl.find_opt t.retained h with
        | None -> false
        | Some owners -> Hashtbl.fold (fun o () acc -> acc || Hashtbl.mem bound o) owners false))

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
