(* core -K DRAFT 2 with §11.1 and core -I DRAFT 1 (amended 2026-11-17), both post-0.8.3.33
   and not folded. Written FROM THE CONTRACT -- -K's §8 table and -I's §6 table -- against
   injected failures (Store.fault, the store's test seam) and an injected restart (a new
   Peer.create under the same seed), never from a kernel's observed behaviour.

   THIS FILE DOES NOT USE test/keyholder.ml's shadows: it drives the real Peer.dispatch and
   the real Capability, and every off-protocol root here is built UNRECORDED on purpose.
   (It opens no M1_* module for the same reason: their [Peer] is the shadow.)

     K3     every presentable root this key signs is recorded before it leaves: the
            authenticate token, a `request` token, the L0 self-owner capability, the
            bootstrap handler grants. A failed record write at authenticate and at
            request is 500 storage_error (507 storage_full) and delivers no token.
     K2     a root with no record is 403 capability_denied; a root with a marker is 403
            capability_revoked with its record re-bound AND with it dropped (the DRAFT 2
            two-condition row, also on a delegated chain whose CHILD carries the marker);
            a failed read of the record or of a marker is 500 storage_error.
     K4     revoke unbinds nothing: the record survives revoke.
     K-OFF  a root signed with the peer's key outside any of its operations is refused
            until a writer authorized over system/capability/issued/ tree:puts its record,
            then admitted.
     K5     a restart under the same key with fresh memory honours nothing issued before:
            the previous token (revoked or not) is 403 capability_denied.
     SWEEP  a record whose root expired past expires_at + S is dropped; a root with no
            expires_at keeps it; a failed read drops nothing.
     K7     a registered Phase 1 consumer that fails after the commit: 207, binding
            present. K8: a failed unbind is 500 storage_error, never 404.
     §11.1  a listing whose store read fails is 500 storage_error, never a 200.
     I      the -I rows: a target-minted credential that is expired, revoked, not
            covering, or carries an unreadable peers / constraints is SENT; a foreign
            root, a wrong grantee, an unreadable CHILD link and COMPOSE/BYPASS are not
            relaxed.

   PLANTS (2026-11-19, each applied in this tree, run, and restored; the unplanted suite
   ran 2662 green before and after):
     P-K2PIN  chain_verdict answers Chain_denied with no record whatever the markers
              -> 5 red: the three K-REV-DROP rows (handshake, request, CHAIN) and both
              K-READ marker rows. On the candidate oracle the same plant moved exactly one
              verdict, authz_revoked_record_dropped_still_revoked PASS -> FAIL.
     P-K2     drop the record arm -> 9 red (K-DROP x2, K-OFF x2, K5 x2, K-READ record,
              CHAIN x2).
     P-K3     drop mint_token's record bind -> 38 red, and the run short of its floor.
     P-I1     the sender refuses Chain_expired -> 1 red ("I ... EXPIRED -> sent").
   SINCE 2026-11-27 (core 0.8.3.34 §5.2 step 4b): the record is NOT read in chain_verdict
   any more, so P-K2PIN and P-K2 above name an arm that no longer exists; the record is
   Capability.holds_root_record, asked by the dispatcher after revocation, and its plant
   is in test/m1_fold39.ml. The K-REV-DROP rows keep their answers (revocation now runs
   first); CHAIN's two verdict rows are re-pointed (see k_chain).
   NOTE: the pre-K fixtures (test/keyholder.ml) record what they present, so they are
   blind to K3 by construction; this file is K's gate. *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "K2 %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("K2 " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let revoked = (403, "capability_revoked")
let storage_error = (500, "storage_error")

let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l)
let text_arr l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)
let scope incl = m [ ("include", text_arr incl) ]
let grant ?(extra = []) ~handlers ~operations ~resources () =
  m ([ ("handlers", scope handlers); ("operations", scope operations); ("resources", scope resources) ] @ extra)
let wide = [ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "/*/*" ] () ]
let inc l = List.map (fun (e : Model.entity) -> (e.Model.hash, e)) l
let h (i : Identity.t) = i.Identity.identity_hash

let fresh c = Peer.create ~seed:(String.make 32 c) ~open_grants:true ~conformance:true ()
let record_path (p : Peer.t) (tok : Model.entity) = Capability.issuance_record_path ~local_peer:p.Peer.local_peer tok.Model.hash
let recorded (p : Peer.t) (tok : Model.entity) = Store.hash_at p.Peer.store ~path:(record_path p tok) = Some tok.Model.hash
let issued_count (p : Peer.t) =
  List.length (Store.listing p.Peer.store ~prefix:("/" ^ p.Peer.local_peer ^ "/system/capability/issued/"))
let drop_record (p : Peer.t) tok = Store.unbind p.Peer.store ~path:(record_path p tok)
let rebind_record (p : Peer.t) tok = Store.bind p.Peer.store ~path:(record_path p tok) tok

(* Inject: [op] at any path containing [sub] raises [e]. *)
let fail_at (p : Peer.t) ops sub e =
  p.Peer.store.Store.fault <-
    Some (fun op path ->
      let rec has i = i + String.length sub <= String.length path && (String.sub path i (String.length sub) = sub || has (i + 1)) in
      if List.mem op ops && has 0 then Some e else None)
let heal (p : Peer.t) = p.Peer.store.Store.fault <- None

(* The token an authenticate / request outcome delivered, and what it carried. *)
let delivered (result : Model.entity) (included : (string * Model.entity) list) =
  match Model.bytes_field result "token" with
  | Some th -> Option.map (fun t -> (t, List.map snd included)) (List.assoc_opt th included)
  | None -> None

let rid = let n = ref 0 in fun () -> incr n; Printf.sprintf "k2-%d" !n

let dedupe l =
  List.fold_left (fun acc (e : Model.entity) -> if List.exists (fun (x : Model.entity) -> x.Model.hash = e.Model.hash) acc then acc else acc @ [ e ]) [] l

(* One signed EXECUTE by [by] on [conn], through the REAL dispatcher. *)
let send (p : Peer.t) conn ~(by : Identity.t) ?(uri = "system/validate/echo") ?(op = "echo") ?params ?target
    ~(cap : Model.entity) (bundle : Model.entity list) =
  let params = match params with Some e -> e | None -> Model.make ~typ:"primitive/any" (m [ ("v", Cbor.Uint 1L) ]) in
  let resource = Option.map (fun t -> m [ ("targets", text_arr [ t ]) ]) target in
  let exec =
    Wire.make_execute ~request_id:(rid ()) ~uri ~operation:op ~params ?resource ~author:(h by)
      ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let esig = Identity.sign_entity by exec in
  Peer.dispatch p conn
    { Model.root = exec; included = inc (dedupe (cap :: by.Identity.peer_entity :: esig :: p.Peer.identity.Identity.peer_entity :: bundle)) }

let echo p conn ~by (cap, bundle) = status_code (send p conn ~by ~cap bundle)

(* A connection established as [c], and the token the handshake delivered. *)
let handshake (p : Peer.t) (c : Identity.t) =
  let conn = Peer.new_conn () in
  let o = Sess.authenticate p conn c in
  if o.Peer.status <> 200 then failwith "K2 handshake refused";
  match delivered o.Peer.result o.Peer.included with
  | Some tb -> (conn, tb)
  | None -> failwith "K2 handshake delivered no token"

let revoke (p : Peer.t) conn ~by (cap, bundle) (target : Model.entity) =
  status_code
    (send p conn ~by ~uri:"system/capability" ~op:"revoke"
       ~params:(Model.make ~typ:"primitive/any" (m [ ("token", Cbor.Bytes target.Model.hash) ]))
       ~target:("system/capability/revocations/" ^ Model.hex target.Model.hash) ~cap bundle)

let put (p : Peer.t) conn ~by (cap, bundle) path (e : Model.entity option) =
  let params =
    Model.make ~typ:"primitive/any" (m (match e with Some e -> [ ("entity", Model.to_cbor e) ] | None -> []))
  in
  status_code (send p conn ~by ~uri:"system/tree" ~op:"put" ~params ~target:path ~cap bundle)

let get (p : Peer.t) conn ~by (cap, bundle) path =
  status_code (send p conn ~by ~uri:"system/tree" ~op:"get" ~params:(Model.make ~typ:"primitive/any" (m [])) ~target:path ~cap bundle)

(* A root signed with [p]'s OWN key outside any operation of [p] (the embedding
   application's act): granter p, grantee [c]. Unrecorded. *)
let off_protocol_root (p : Peer.t) (c : Identity.t) ?(extra = []) grants =
  let t =
    Model.make ~typ:"system/capability/token"
      (m ([ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grantee", Cbor.Bytes (h c)); ("grants", Cbor.Array grants);
            ("created_at", Cbor.Uint (Peer.now_ms ())) ] @ extra))
  in
  (t, [ Identity.sign_entity p.Peer.identity t ])

(* ── K3 and K2 over the handshake token ─────────────────────────────────────── *)
let k_handshake ~check =
  let p = fresh '\xe1' in
  let c = Identity.of_seed (String.make 32 '\xe2') in
  let conn, (t, tb) = handshake p c in
  rowb ~check "K3 authenticate: the token's issuance record is bound -> the token" (recorded p t);
  row ~check "ANTECEDENT: the handshake token serves echo" (echo p conn ~by:c (t, tb)) ok200;
  (* the record dropped (a peer MAY drop one at any time), no marker *)
  drop_record p t;
  row ~check "K-DROP a root whose record was dropped" (echo p conn ~by:c (t, tb)) denied;
  rebind_record p t;
  row ~check "K-DROP control: the record re-bound, the same root serves again" (echo p conn ~by:c (t, tb)) ok200;
  (* a record is not authority: a record bound for a root the peer never signed *)
  let x = Identity.of_seed (String.make 32 '\xe3') in
  let forged = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grantee", Cbor.Bytes (h c)); ("grants", Cbor.Array wide);
           ("created_at", Cbor.Uint (Peer.now_ms ())) ]) in
  rebind_record p forged;
  row ~check "K-NOT-AUTHORITY a recorded root signed by another key" (echo p conn ~by:c (forged, [ Identity.sign_entity x forged ])) denied;
  (* revoke: K4 and the two-condition row *)
  let conn2, (t2, tb2) = handshake p (Identity.of_seed (String.make 32 '\xe4')) in
  let c2 = Identity.of_seed (String.make 32 '\xe4') in
  row ~check "ANTECEDENT 2: a second token serves" (echo p conn2 ~by:c2 (t2, tb2)) ok200;
  row ~check "revoke the second token under itself" (revoke p conn2 ~by:c2 (t2, tb2) t2) ok200;
  rowb ~check "K4 revoke unbinds nothing: the record is still bound after revoke" (recorded p t2);
  row ~check "K-REV a revoked root, its record held" (echo p conn2 ~by:c2 (t2, tb2)) revoked;
  drop_record p t2;
  row ~check "K-REV-DROP a revoked root whose record was DROPPED (DRAFT 2: never capability_denied)"
    (echo p conn2 ~by:c2 (t2, tb2)) revoked;
  rebind_record p t2;
  row ~check "K-REV-REBIND a revoked root whose record was re-bound (a record never un-revokes)"
    (echo p conn2 ~by:c2 (t2, tb2)) revoked;
  (* store failure on either read is 500, never absence *)
  fail_at p [ `Read ] "/system/capability/issued/" (Store.Storage_error "injected");
  row ~check "K-READ a failed read of the record" (echo p conn ~by:c (t, tb)) storage_error;
  heal p;
  drop_record p t2;
  fail_at p [ `Read ] "/system/capability/revocations/" (Store.Storage_error "injected");
  row ~check "K-READ a failed read of a marker (no record)" (echo p conn2 ~by:c2 (t2, tb2)) storage_error;
  heal p;
  row ~check "K-READ control: healed, the same row answers revoked" (echo p conn2 ~by:c2 (t2, tb2)) revoked;
  (* K3 at authenticate: a failed record write fails the mint and delivers nothing *)
  List.iter
    (fun (e, want, what) ->
      let c3 = Identity.of_seed (String.make 32 '\xe5') in
      let before = issued_count p in
      fail_at p [ `Bind ] "/system/capability/issued/" e;
      let conn3 = Peer.new_conn () in
      let params = Sess.auth_params c3 in
      let r =
        Peer.dispatch p conn3
          { Model.root = Sess.connect_exec "authenticate" params;
            included = Sess.proof_inc ~channel:conn3.Peer.channel c3 ~declared:params ~binding:conn3.Peer.binding }
      in
      heal p;
      row ~check ("K3 authenticate when the record write fails (" ^ what ^ ")") (status_code r) want;
      rowb ~check ("K3 ... and no token is delivered, no session established, nothing recorded (" ^ what ^ ")")
        ((match r with
          | Some env -> not (List.exists (fun (_, (e : Model.entity)) -> e.Model.typ = "system/capability/token") env.Model.included)
          | None -> false)
         && (not conn3.Peer.established) && issued_count p = before))
    [ (Store.Storage_error "injected", storage_error, "storage_error"); (Store.Storage_full "injected", (507, "storage_full"), "storage_full") ];
  (* an own-root self-presentation: the L0 self-owner capability (§6.9a, recorded at
     boot), presented by the peer to itself over a session it established as itself *)
  let owner =
    Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/" ^ Model.hex (h p.Peer.identity))
  in
  (match owner with
   | Some owner ->
       rowb ~check "K3 L0: the self-owner capability is recorded" (recorded p owner);
       let self_conn, _ = handshake p p.Peer.identity in
       let osig =
         Option.to_list (Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/signature/" ^ Model.hex owner.Model.hash))
       in
       row ~check "K-SELF the peer presents its own L0 root to itself" (get p self_conn ~by:p.Peer.identity (owner, osig) "system/type/system/hash") ok200
   | None -> rowb ~check "K3 L0: the self-owner capability is bound" false);
  (* the bootstrap handler grants (§6.8) the peer mints for itself *)
  List.iter
    (fun pat ->
      match Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer pat) with
      | Some g -> rowb ~check ("K3 boot: the handler grant of " ^ pat ^ " is recorded") (recorded p g)
      | None -> rowb ~check ("K3 boot: " ^ pat ^ " holds a grant") false)
    [ "system/capability"; "system/handler"; "system/validate/dispatch-outbound" ]

(* ── K3 and K2 over `request` ───────────────────────────────────────────────── *)
let k_request ~check =
  let p = fresh '\xe6' in
  let c = Identity.of_seed (String.make 32 '\xe7') in
  let conn, tb = handshake p c in
  let request ?ttl () =
    send p conn ~by:c ~uri:"system/capability" ~op:"request"
      ~params:(Model.make ~typ:"primitive/any"
                 (m ([ ("grants", Cbor.Array [ grant ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "*" ] () ]) ]
                     @ match ttl with Some t -> [ ("ttl_ms", Cbor.Uint t) ] | None -> [])))
      ~target:"system/capability" ~cap:(fst tb) (snd tb)
  in
  let r = request () in
  row ~check "ANTECEDENT: request mints" (status_code r) ok200;
  (match Option.bind r (fun env -> Option.bind (Model.field env.Model.root "result") (fun res -> delivered (Model.of_cbor res) env.Model.included)) with
   | Some (rt, rb) ->
       rowb ~check "K3 request: the minted token's record is bound before it is returned" (recorded p rt);
       row ~check "ANTECEDENT: the request token serves echo" (echo p conn ~by:c (rt, rb)) ok200;
       drop_record p rt;
       row ~check "K-DROP a request token whose record was dropped" (echo p conn ~by:c (rt, rb)) denied;
       rebind_record p rt;
       row ~check "revoke the request token under the session token" (revoke p conn ~by:c tb rt) ok200;
       rowb ~check "K4 revoke left the request token's record bound" (recorded p rt);
       drop_record p rt;
       row ~check "K-REV-DROP a revoked request token whose record was dropped" (echo p conn ~by:c (rt, rb)) revoked
   | None -> rowb ~check "request delivered a token" false);
  List.iter
    (fun (e, want, what) ->
      let before = issued_count p in
      fail_at p [ `Bind ] "/system/capability/issued/" e;
      let r = request () in
      heal p;
      row ~check ("K3 request when the record write fails (" ^ what ^ ")") (status_code r) want;
      rowb ~check ("K3 ... and no token is delivered and nothing recorded (" ^ what ^ ")")
        ((match r with Some env -> env.Model.included = [] | None -> false) && issued_count p = before))
    [ (Store.Storage_error "injected", storage_error, "storage_error"); (Store.Storage_full "injected", (507, "storage_full"), "storage_full") ];
  (* SWEEP: a ttl_ms 1 root (expires_at = created_at + 1) is dropped once past expires_at + S;
     (ttl_ms 0 until 2026-12-07: -A R8 now refuses `request`'s empty interval, 403
     capability_expired, and records nothing -- m1_fix11 F1 and m1_roundf R8);
     the session token (open grants: no expires_at) is kept; a failed read drops nothing *)
  (match Option.bind (request ~ttl:1L ()) (fun env -> Option.bind (Model.field env.Model.root "result") (fun res -> delivered (Model.of_cbor res) env.Model.included)) with
   | Some (et, _) ->
       let e = Option.get (Model.uint_field et "expires_at") in
       rowb ~check "SWEEP antecedent: the expired root is recorded and the session token has no expires_at"
         (recorded p et && Model.uint_field (fst tb) "expires_at" = None && recorded p (fst tb));
       ignore (Peer.sweep_issued ~now:(Int64.add e (Int64.sub Capability.skew_ms 1L)) p);
       rowb ~check "SWEEP within expires_at + S: kept" (recorded p et);
       fail_at p [ `Read; `List ] "/system/capability/issued/" (Store.Storage_error "injected");
       let n = Peer.sweep_issued ~now:(Int64.add e (Int64.add Capability.skew_ms 1L)) p in
       heal p;
       rowb ~check "SWEEP a failed read drops nothing" (n = 0 && recorded p et);
       ignore (Peer.sweep_issued ~now:(Int64.add e (Int64.add Capability.skew_ms 1L)) p);
       rowb ~check "SWEEP past expires_at + S: dropped" (not (recorded p et));
       rowb ~check "SWEEP a root with no expires_at keeps its record" (recorded p (fst tb))
   | None -> rowb ~check "SWEEP request ttl 1 delivered a token" false)

(* ── K-OFF: a root signed outside any operation of the peer ─────────────────── *)
let k_off ~check =
  let p = fresh '\xe8' in
  let c = Identity.of_seed (String.make 32 '\xe9') in
  let conn, tb = handshake p c in
  let root = off_protocol_root p c wide in
  row ~check "K-OFF an off-protocol root, no record written" (echo p conn ~by:c root) denied;
  row ~check "K-OFF the key holder tree:puts its record under administration authority"
    (put p conn ~by:c tb (record_path p (fst root)) (Some (fst root))) ok200;
  row ~check "K-OFF the same root, recorded" (echo p conn ~by:c root) ok200;
  (* a writer NOT authorized over issued/ cannot re-admit it *)
  let narrow_c = Identity.of_seed (String.make 32 '\xea') in
  let nconn, _ = handshake p narrow_c in
  let narrow = off_protocol_root p narrow_c [ grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "app/*" ] () ] in
  let other = off_protocol_root p c wide ~extra:[ ("not_before", Cbor.Uint 0L) ] in
  ignore (put p conn ~by:c tb (record_path p (fst narrow)) (Some (fst narrow)));
  row ~check "K-OFF a writer whose grant does not cover issued/ is refused the record write"
    (put p nconn ~by:narrow_c narrow (record_path p (fst other)) (Some (fst other))) denied;
  row ~check "K-OFF ... and the root it tried to record stays refused" (echo p conn ~by:c other) denied

(* ── K5: a restart under the same key with fresh memory ─────────────────────── *)
let k_restart ~check =
  let seed = '\xeb' in
  let p1 = fresh seed in
  let c = Identity.of_seed (String.make 32 '\xec') in
  let conn1, t1 = handshake p1 c in
  let conn1b, t1b = handshake p1 (Identity.of_seed (String.make 32 '\xed')) in
  let cb = Identity.of_seed (String.make 32 '\xed') in
  row ~check "K5 ANTECEDENT: before the restart the token serves" (echo p1 conn1 ~by:c t1) ok200;
  row ~check "K5 revoke the second token before the restart" (revoke p1 conn1b ~by:cb t1b (fst t1b)) ok200;
  let p2 = fresh seed in
  rowb ~check "K5 the restarted peer has the same identity" (String.equal p1.Peer.local_peer p2.Peer.local_peer);
  rowb ~check "K5 the restarted peer holds no record and no marker of what it issued before"
    ((not (recorded p2 (fst t1))) && (not (recorded p2 (fst t1b)))
     && Store.get_at p2.Peer.store ~path:(Capability.revocation_marker_path ~local_peer:p2.Peer.local_peer (fst t1b).Model.hash) = None);
  (* §3.2: equal fields are ONE token with one record. A handshake token is {granter,
     grantee, grants, created_at (ms)}, so a re-handshake by the same identity within the
     same millisecond re-mints THE SAME BYTES, and the restarted peer's fresh record then
     admits the old token -- correctly: it is that token. Measured: this row went red under
     an unrelated plant on timing alone. So the re-handshake is taken a few ms later and
     the distinctness is asserted, never assumed. *)
  Unix.sleepf 0.005;
  let conn2, t2 = handshake p2 c in
  rowb ~check "K5 precondition: the re-established token is not the old token's bytes"
    (not (String.equal (fst t1).Model.hash (fst t2).Model.hash));
  row ~check "K5 an UNREVOKED token issued before the restart" (echo p2 conn2 ~by:c t1) denied;
  let conn2b, t2b = handshake p2 cb in
  rowb ~check "K5 precondition: the second identity's new token is not its old token's bytes"
    (not (String.equal (fst t1b).Model.hash (fst t2b).Model.hash));
  row ~check "K5 a REVOKED token issued before the restart (F271: was 200)" (echo p2 conn2b ~by:cb t1b) denied;
  row ~check "K5 control: the token re-established after the restart serves" (echo p2 conn2 ~by:c t2) ok200

(* ── K2 on a delegated chain: the marker on the CHILD, the root's record dropped ── *)
let k_chain ~check =
  let p = fresh '\xee' in
  let local = p.Peer.identity in
  let c1 = Identity.of_seed (String.make 32 '\xef') in
  let c = Identity.of_seed (String.make 32 '\xf0') in
  let root = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h local)); ("grantee", Cbor.Bytes (h c1)); ("grants", Cbor.Array wide);
           ("created_at", Cbor.Uint (Peer.now_ms ())) ]) in
  let child = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h c1)); ("grantee", Cbor.Bytes (h c)); ("grants", Cbor.Array wide);
           ("parent", Cbor.Bytes root.Model.hash); ("created_at", Cbor.Uint (Peer.now_ms ())) ]) in
  let i = inc [ root; child; local.Identity.peer_entity; c1.Identity.peer_entity; c.Identity.peer_entity;
                Identity.sign_entity local root; Identity.sign_entity c1 child ] in
  let v () = Capability.chain_verdict ~local_peer:p.Peer.local_peer ~store:p.Peer.store child i in
  (* core 0.8.3.34 §5.2 step 4b: the record is not a chain step, so the chain verdict no
     longer reads it; the dispatcher asks it after revocation.
     BEFORE (2026-11-19 -> 11-27, -K DRAFT 2): "CHAIN unrecorded root, no marker ->
     Chain_denied" and "K-REV-DROP CHAIN ... -> Chain_revoked", both in the chain step. *)
  rowb ~check "CHAIN unrecorded root, no marker -> Chain_ok (0.8.3.34: the record is step 4b, not the chain)"
    (v () = Capability.Chain_ok);
  rebind_record p root;
  rowb ~check "CHAIN ANTECEDENT: recorded root -> Chain_ok" (v () = Capability.Chain_ok);
  let marker = Model.make ~typ:"system/capability/revocation"
      (m [ ("token", Cbor.Bytes child.Model.hash); ("revoked_at", Cbor.Uint (Peer.now_ms ())) ]) in
  Store.bind p.Peer.store ~path:(Capability.revocation_marker_path ~local_peer:p.Peer.local_peer child.Model.hash) marker;
  drop_record p root;
  let conn, _ = handshake p c in
  row ~check "K-REV-DROP CHAIN the CHILD carries a marker and the root's record is dropped (revocation before step 4b)"
    (echo p conn ~by:c (child, List.map snd i)) revoked

(* ── K7, K8, §11.1 ──────────────────────────────────────────────────────────── *)
let k_store ~check =
  let p = fresh '\xf1' in
  let c = Identity.of_seed (String.make 32 '\xf2') in
  let conn, tb = handshake p c in
  let ent = Model.make ~typ:"primitive/any" (m [ ("v", Cbor.Uint 7L) ]) in
  let path = "app/k7/x" in
  let abs = "/" ^ p.Peer.local_peer ^ "/" ^ path in
  row ~check "K7 ANTECEDENT: tree:put with no consumer" (put p conn ~by:c tb path (Some ent)) ok200;
  let fired = ref false in
  Store.register_tree_consumer ~name:"k7-halting" p.Peer.store (fun ev ->
    if String.equal ev.Store.path abs then (fired := true; failwith "consumer halted"));
  let ent2 = Model.make ~typ:"primitive/any" (m [ ("v", Cbor.Uint 8L) ]) in
  row ~check "K7 a Phase 1 consumer that fails after the commit" (put p conn ~by:c tb path (Some ent2)) (207, "");
  rowb ~check "K7 ... the consumer ran and the binding is present"
    (!fired && Store.hash_at p.Peer.store ~path:abs = Some ent2.Model.hash);
  row ~check "K7 control: a write the consumer does not halt" (put p conn ~by:c tb "app/k7/y" (Some ent)) ok200;
  (* K8: a failed unbind *)
  fail_at p [ `Unbind ] "/app/k7/" (Store.Storage_error "injected");
  row ~check "K8 tree:put removal whose unbind fails (never 404)" (put p conn ~by:c tb "app/k7/y" None) storage_error;
  heal p;
  rowb ~check "K8 ... the binding is still present" (Store.hash_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/app/k7/y") <> None);
  (* §11.1: a listing whose store read fails *)
  row ~check "§11.1 ANTECEDENT: the listing of app/k7/" (get p conn ~by:c tb "app/k7/") ok200;
  fail_at p [ `List ] "/app/k7/" (Store.Storage_error "injected");
  row ~check "§11.1 a listing whose store read fails (never a shorter 200)" (get p conn ~by:c tb "app/k7/") storage_error;
  heal p;
  (* K7 where the halted write is an issuance record: `request` commits its record and
     answers 207 with its token; the connect path keeps its 200 (A-K2-3) *)
  Store.register_tree_consumer ~name:"k7-issued" p.Peer.store (fun ev ->
    if String.length ev.Store.path > 0
       && (try ignore (Str.search_forward (Str.regexp_string "/system/capability/issued/") ev.Store.path 0); true with Not_found -> false)
    then failwith "consumer halted");
  let r =
    send p conn ~by:c ~uri:"system/capability" ~op:"request"
      ~params:(Model.make ~typ:"primitive/any"
                 (m [ ("grants", Cbor.Array [ grant ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "*" ] () ]) ]))
      ~target:"system/capability" ~cap:(fst tb) (snd tb)
  in
  row ~check "K7 request whose record write halts a consumer" (status_code r) (207, "");
  rowb ~check "K7 ... the token is delivered and its record is bound"
    (match Option.bind r (fun env -> Option.bind (Model.field env.Model.root "result") (fun res -> delivered (Model.of_cbor res) env.Model.included)) with
     | Some (rt, _) -> recorded p rt
     | None -> false);
  let c9 = Identity.of_seed (String.make 32 '\xf6') in
  let conn9 = Peer.new_conn () in
  let params = Sess.auth_params c9 in
  let a =
    Peer.dispatch p conn9
      { Model.root = Sess.connect_exec "authenticate" params;
        included = Sess.proof_inc ~channel:conn9.Peer.channel c9 ~declared:params ~binding:conn9.Peer.binding }
  in
  row ~check "K7 the connect path: authenticate whose record write halts a consumer keeps its 200" (status_code a) ok200;
  rowb ~check "K7 ... and the session is established" conn9.Peer.established

(* ── -I: the sender side of an outbound sub-dispatch that presents a credential ── *)
let i_rows ~check =
  let p = fresh '\xf3' in
  let me = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\xf4') in   (* the TARGET *)
  let y = Identity.of_seed (String.make 32 '\xf5') in   (* a third peer *)
  let xi = x.Identity.peer_id in
  let echo_res = m [ ("targets", text_arr [ "system/handler/system/validate/echo" ]) ] in
  let handler_grant ?(ops = [ "echo" ]) () =
    Model.make ~typ:"system/capability/token"
      (m [ ("grants", Cbor.Array [ grant ~handlers:[ "system/validate/echo" ] ~operations:ops ~resources:[ "system/handler/system/validate/echo" ] () ]) ])
  in
  let cred ?(granter = x) ?(grantee = me) ?(extra = []) ?(grants = wide) () =
    Model.make ~typ:"system/capability/token"
      (m ([ ("granter", Cbor.Bytes (h granter)); ("grantee", Cbor.Bytes (h grantee)); ("grants", Cbor.Array grants);
            ("created_at", Cbor.Uint (Peer.now_ms ())) ] @ extra))
  in
  let carried ?(signer = x) c more = inc ([ me.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; Identity.sign_entity signer c ] @ more) in
  let gate ?(hg = handler_grant ()) ?signer ?(more = []) c =
    Capability.check_outbound_sub_dispatch ~local_peer:p.Peer.local_peer ~target_peer:xi
      ~handler_pattern:"system/validate/echo" ~operation:"echo" ~store:p.Peer.store ~handler_grant:hg
      ~resource:echo_res ~cred:(Some c) (carried ?signer c more)
  in
  let sent = rowb ~check in
  sent "I ANTECEDENT: no credential, the handler grant's peers default (local) -> refused"
    (not (Capability.check_outbound_sub_dispatch ~local_peer:p.Peer.local_peer ~target_peer:xi
            ~handler_pattern:"system/validate/echo" ~operation:"echo" ~store:p.Peer.store ~handler_grant:(handler_grant ())
            ~resource:echo_res ~cred:None []));
  sent "I ANTECEDENT: a valid credential the target minted for this peer -> sent" (gate (cred ()));
  let now = Peer.now_ms () in
  sent "I a target-minted credential that is EXPIRED -> sent"
    (gate (cred ~extra:[ ("expires_at", Cbor.Uint (Int64.sub now 3_600_000L)) ] ()));
  sent "I a target-minted credential NOT YET VALID -> sent"
    (gate (cred ~extra:[ ("not_before", Cbor.Uint (Int64.add now 3_600_000L)) ] ()));
  let rc = cred ~extra:[ ("expires_at", Cbor.Uint (Int64.add now 3_600_000L)) ] () in
  Store.bind p.Peer.store ~path:(Capability.revocation_marker_path ~local_peer:p.Peer.local_peer rc.Model.hash)
    (Model.make ~typ:"system/capability/revocation" (m [ ("token", Cbor.Bytes rc.Model.hash); ("revoked_at", Cbor.Uint now) ]));
  sent "I a target-minted credential with a REVOCATION MARKER held here -> sent" (gate rc);
  sent "I a target-minted credential NOT COVERING the request -> sent"
    (gate (cred ~grants:[ grant ~handlers:[ "system/other" ] ~operations:[ "nope" ] ~resources:[ "elsewhere/*" ] () ] ()));
  sent "I a target-minted single grant whose PEERS is unreadable -> sent"
    (gate (cred ~grants:[ grant ~extra:[ ("peers", scope [ "garbage" ]) ] ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] () ] ()));
  sent "I a target-minted single grant whose CONSTRAINTS is unreadable -> sent"
    (gate (cred ~grants:[ grant ~extra:[ ("constraints", Cbor.Uint 7L) ] ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] () ] ()));
  sent "I the sender reads no issuance record of the target's root (none held here) -> sent"
    (let c = cred () in gate c && Store.hash_at p.Peer.store ~path:(Capability.issuance_record_path ~local_peer:p.Peer.local_peer c.Model.hash) = None);
  sent "I a credential rooted at a peer OTHER than the target -> not relaxed"
    (not (gate ~signer:y (cred ~granter:y ())));
  sent "I a credential whose leaf grantee is NOT this peer -> not relaxed" (not (gate (cred ~grantee:y ())));
  sent "I a credential signed by someone other than its granter -> not relaxed" (not (gate ~signer:y (cred ())));
  (* a delegated credential: root X -> Y, child Y -> me *)
  let droot = cred ~grantee:y () in
  let dchild gs = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h y)); ("grantee", Cbor.Bytes (h me)); ("grants", Cbor.Array gs);
           ("parent", Cbor.Bytes droot.Model.hash); ("created_at", Cbor.Uint (Peer.now_ms ())) ]) in
  let dgate gs = let ch = dchild gs in gate ~signer:y ~more:[ droot; Identity.sign_entity x droot ] ch in
  sent "I ANTECEDENT: a readable delegated credential rooted at the target -> sent" (dgate wide);
  sent "I a delegated credential whose CHILD link carries an unreadable grant -> not relaxed (attenuation)"
    (not (dgate [ grant ~extra:[ ("constraints", Cbor.Uint 7L) ] ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "/*/*" ] () ]));
  sent "I COMPOSE/BYPASS: a valid target-minted credential, the handler grant does not cover the operation -> refused"
    (not (gate ~hg:(handler_grant ~ops:[ "other" ] ()) (cred ())))

let k2 ~check =
  k_handshake ~check;
  k_request ~check;
  k_off ~check;
  k_restart ~check;
  k_chain ~check;
  k_store ~check;
  i_rows ~check
