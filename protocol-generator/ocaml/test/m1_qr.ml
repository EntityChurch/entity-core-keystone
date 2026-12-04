(* SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1, Q-R -- the reconciliation after the
   first port (2026-10-03). One reading for all five M1 peers, row by row (R1-R8). The
   basis is the .23 grant type (§3.6): `handlers`, `resources`, `operations` REQUIRED;
   `peers`, `constraints`, `allowances` OPTIONAL; on a scope `include` required and
   `exclude` optional; §1 makes a present `null` on an OPTIONAL field absent.

   NO ORACLE CHECK SEES ANY OF THIS (the pinned 797-check set predates the proposal).
   Where the answer is a wire answer the row is driven over a REAL SOCKET: [serve] is
   [Transport.listen] + [Transport.accept_loop] -- the listener bin/host.ml runs -- and
   the client below runs the session and a real authenticate, then sends a signed EXECUTE with
   its capability bundle. `delegate` is same-peer-only (author = the local identity),
   so its rows drive [Peer.capability_handler] in-process, as Q-2's do. Every refusal
   row has its ANTECEDENT (the same request with the defect removed is admitted).

   QR_TABLE=1 prints what each row observed (the BEFORE column in the recipe SITES was
   measured with it against the unchanged peer).

   PLANTS (each run in a per-run scratch copy, recipe SITES):
     R1p a null `peers` read as unreadable          -> the R1 rows
     R2p a missing required dimension read as empty -> the R2 "missing" rows
     R6p readability checked only inside matching   -> the R6 rows (and R2's resources rows)
     R7p drop-and-continue in the chain             -> the R7 child rows
     R7w whole link: fail on ANY unreadable parent  -> the R7 per-grant parent ALLOW rows
     R8p serve a signed pre-handshake EXECUTE       -> the R8 rows *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let table = Sys.getenv_opt "QR_TABLE" = Some "1"
let show (s, c) = if s = 200 then "200" else Printf.sprintf "%d %s" s c

let row ~check name got want =
  if table then Printf.printf "QR | %-110s | got %s\n%!" name (show got);
  check (Printf.sprintf "%s -> %s" name (show want)) (got = want)

let rowv ~check name got want =
  if table then Printf.printf "QR | %-110s | got %s\n%!" name got;
  check (Printf.sprintf "%s -> %s" name want) (String.equal got want)

let verdict = function Capability.Allow -> "ALLOW" | Capability.Deny -> "DENY"
let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l)

(* A grant from the three required dimensions (wide), with [set] overriding and [drop]
   removing fields. *)
let base_dims = [ ("handlers", scope [ "*" ]); ("operations", scope [ "*" ]); ("resources", scope [ "*"; "/*/*" ]) ]

let gr ?(base = base_dims) ?(set = []) ?(drop = []) () =
  m (List.filter (fun (k, _) -> not (List.mem k drop) && not (List.mem_assoc k set)) base @ set)

(* ── the wire client ─────────────────────────────────────────────────────── *)

let serve () = M1_rx.serve ~conformance:true ()

let result_of (env : Model.envelope) = Option.map Model.of_cbor (Model.field env.Model.root "result")

let connect_exec rid op params =
  Model.make ~typ:"system/protocol/execute"
    (m [ ("request_id", Cbor.Text rid); ("uri", Cbor.Text "system/protocol/connect"); ("operation", Cbor.Text op);
         ("params", Model.to_cbor params) ])

let who = Identity.of_seed (String.make 32 '\xc8')

let dedupe (l : Model.entity list) =
  List.fold_left (fun acc (e : Model.entity) -> if List.exists (fun (x : Model.entity) -> x.Model.hash = e.Model.hash) acc then acc else acc @ [ e ]) [] l

(* A signed EXECUTE by [who] presenting [cap] with [bundle]. *)
let signed ?resource ~(cap : Model.entity) ~(bundle : Model.entity list) (p : Peer.t) uri op params =
  let exec =
    Wire.make_execute ~request_id:"qr" ~uri ~operation:op ~params ?resource ~author:who.Identity.identity_hash
      ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  { Model.root = exec;
    included = inc (dedupe ((cap :: bundle) @ [ p.Peer.identity.Identity.peer_entity; who.Identity.peer_entity; Identity.sign_entity who exec ])) }

(* Drive [env] on a NEW session taken to [hs]: `Full (authenticated as [who]), `Refused
   (an authenticate refused first: the responder drains and closes), `None (the session
   is up, never authenticated). (-1, "NO FRAME") when the session ends with no answer. *)
let wire ?(hs = `Full) port env =
  let a =
    match hs with
    | `Full ->
        let c = M1_rx.dial ~who port in
        let a = Sess.rpc c env in
        Sess.close c; a
    | `None | `Refused ->
        let c = Sess.connect ~port ~expect:(Hashtbl.find M1_rx.served_peers port) in
        let ready =
          hs = `None
          || fst (fst (Sess.authenticate_wire ~set:[ ("protocols", text_arr [ "entity-core/9" ]) ] c who)) = 400
        in
        let a = if ready then Sess.rpc c env else (-2, "AUTHENTICATE NOT REFUSED") in
        Sess.close c; a
  in
  a

let cap_for (p : Peer.t) grants = Peer.mint_token p ~grantee_hash:who.Identity.identity_hash ~grants ()

let echo_env (p : Peer.t) grants =
  let cap, sg = cap_for p grants in
  signed ~cap ~bundle:[ sg ] p "system/validate/echo" "echo" Wire.empty_params

(* The caller's authority for mint over the wire: covers request/configure on every
   handler, operations get/put for the requested grants. *)
let mint_caller_grants = [ peers_grant ~operations:[ "get"; "put"; "request"; "configure" ] [ "*" ] ]

(* A requested grant: well-typed, inside the caller's authority. *)
let req_base = [ ("handlers", scope [ "system/tree" ]); ("operations", scope [ "get" ]); ("resources", scope [ "app/*" ]) ]
let rg ?(set = []) ?(drop = []) () = gr ~base:req_base ~set ~drop ()

let params_for op ?(pp = "default") (grants_field : Cbor.t option) =
  let g = match grants_field with Some v -> [ ("grants", v) ] | None -> [] in
  match op with
  | "configure" -> Model.make ~typ:"system/capability/policy-entry" (m (("peer_pattern", Cbor.Text pp) :: g))
  | _ -> Model.make ~typ:"system/capability/request" (m g)

(* request / configure over the wire on [p]; (status, code) and whether the policy
   entry for [pp] is stored afterwards (configure). *)
let mint_wire (p : Peer.t) port op ?pp grants_field =
  if op = "request" then no_policy p;
  let cap, sg = cap_for p mint_caller_grants in
  wire port (signed ~cap ~bundle:[ sg ] p "system/capability" op (params_for op ?pp grants_field))

(* delegate in-process (same-peer only: author = the local identity), as Q-2 *)
let delegate_inproc grants_field =
  let p = Peer.create ~seed ~open_grants:false () in
  let caller_cap = token_of mint_caller_grants in
  let g = match grants_field with Some v -> [ ("grants", v) ] | None -> [] in
  let params = Model.make ~typ:"system/capability/delegate-request" (m (("parent", Cbor.Bytes (held_parent p caller_cap).Model.hash) :: g)) in
  let exec =
    Wire.make_execute ~request_id:"qr" ~uri:"system/capability" ~operation:"delegate" ~params
      ~author:p.Peer.identity.Identity.identity_hash ()
  in
  let o = Peer.capability_handler p ~included:(inc [ held_parent p caller_cap ]) exec ~caller_cap:(Some caller_cap) in
  (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))

let ops_at p port = [ ("request", fun gf -> mint_wire p port "request" gf); ("configure", fun gf -> mint_wire p port "configure" gf);
                      ("delegate", delegate_inproc) ]

(* check_permission in-process on a fresh peer; [target] local or foreign, an
   optional resource. *)
let permits ?(target = `Local) ?(with_resource = false) g =
  let p = Peer.create ~seed ~open_grants:false () in
  let tgt = match target with `Local -> p.Peer.local_peer | `Foreign -> (Identity.of_seed (String.make 32 '\xc9')).Identity.peer_id in
  let resource = if with_resource then Some (Cbor.Map [ (Cbor.Text "targets", text_arr [ "/" ^ tgt ^ "/app/x" ]) ]) else None in
  let exec =
    Wire.make_execute ~request_id:"qr" ~uri:("/" ^ tgt ^ "/app/x") ~operation:"get" ~params:Wire.empty_params ?resource
      ~author:caller.Identity.identity_hash ()
  in
  verdict (Capability.check_permission ~local_peer:p.Peer.local_peer ~granter_peer:p.Peer.local_peer exec (token_of [ g ])
             ~handler_pattern:(abs p "system/tree"))

(* An in-process delegation chain, Q-1's shape: root granted by [local] to X, child
   by X back to [local]; each link carries the given grant list. *)
let chain_verdict child_gs parent_gs =
  let local = Identity.of_seed (String.make 32 '\x93') and other = Identity.of_seed (String.make 32 '\x94') in
  let x_e = peer_entity_as ~key_type:"ed25519" other in
  let tok ~granter ~grantee ?parent gs =
    Model.make ~typ:"system/capability/token"
      (m ([ ("granter", Cbor.Bytes granter); ("grantee", Cbor.Bytes grantee); ("grants", Cbor.Array gs) ]
          @ match parent with Some p -> [ ("parent", Cbor.Bytes p) ] | None -> []))
  in
  let root = tok ~granter:local.Identity.identity_hash ~grantee:x_e.Model.hash parent_gs in
  let child = tok ~granter:x_e.Model.hash ~grantee:local.Identity.identity_hash ~parent:root.Model.hash child_gs in
  let i = inc [ root; x_e; local.Identity.peer_entity; Identity.sign_entity local root; sign_as other x_e child ] in
  verdict (Capability.verify_capability_chain ~local_peer:local.Identity.peer_id ~store:(Store.create ()) child i)

(* The same chain over the wire: root granted by the SERVING peer [p] to X, child by
   X to the wire caller [who]; the leaf is presented on an echo EXECUTE. *)
let chain_echo_env (p : Peer.t) child_gs parent_gs =
  let other = Identity.of_seed (String.make 32 '\xca') in
  let x_e = peer_entity_as ~key_type:"ed25519" other in
  let tok ~granter ~grantee ?parent gs =
    Model.make ~typ:"system/capability/token"
      (m ([ ("granter", Cbor.Bytes granter); ("grantee", Cbor.Bytes grantee); ("grants", Cbor.Array gs);
            ("created_at", Cbor.Uint (Peer.now_ms ())) ]
          @ match parent with Some p -> [ ("parent", Cbor.Bytes p) ] | None -> []))
  in
  let root = tok ~granter:p.Peer.identity.Identity.identity_hash ~grantee:x_e.Model.hash parent_gs in
  let child = tok ~granter:x_e.Model.hash ~grantee:who.Identity.identity_hash ~parent:root.Model.hash child_gs in
  (* core -K DRAFT 2: the key holder records the root it signed (test/keyholder.ml); this
     envelope goes over the wire, past the in-process dispatch shadow. *)
  Keyholder.record p [ root ];
  signed ~cap:child ~bundle:[ root; Identity.sign_entity p.Peer.identity root; x_e; sign_as other x_e child ] p
    "system/validate/echo" "echo" Wire.empty_params

let unreadable_ops = gr ~set:[ ("operations", Cbor.Uint 7L) ] ()
let wide_chain = gr ~set:[ ("resources", scope [ "/*/*" ]) ] ()

let qr ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let p, port = serve () in
  (* ── R1 -- a present null on an OPTIONAL field is absent ── *)
  rowv ~check "R1 check_permission: peers: null, target local -> the default admits" (permits (gr ~set:[ ("peers", Cbor.Null) ] ())) "ALLOW";
  rowv ~check "R1 check_permission: peers: null, target foreign -> the default {include:[local]} refuses"
    (permits ~target:`Foreign (gr ~set:[ ("peers", Cbor.Null) ] ())) "DENY";
  rowv ~check "R1 check_permission: handlers {include:[*], exclude: null} -> admits"
    (permits (gr ~set:[ ("handlers", m [ ("include", text_arr [ "*" ]); ("exclude", Cbor.Null) ]) ] ())) "ALLOW";
  rowv ~check "R1 check_permission: resources {include:[*, /*/*], exclude: null}, resource present -> admits"
    (permits ~with_resource:true (gr ~set:[ ("resources", m [ ("include", text_arr [ "*"; "/*/*" ]); ("exclude", Cbor.Null) ]) ] ())) "ALLOW";
  row ~check "R1 wire ANTECEDENT: echo with a cap whose peers is ABSENT" (wire port (echo_env p [ gr () ])) (200, "");
  row ~check "R1 wire: echo with a cap whose peers is null (absent -> default local)"
    (wire port (echo_env p [ gr ~set:[ ("peers", Cbor.Null) ] () ])) (200, "");
  row ~check "R1 wire control: echo with a cap whose peers is 7 (present, not a map: does not take the default)"
    (wire port (echo_env p [ gr ~set:[ ("peers", Cbor.Uint 7L) ] () ])) (403, "capability_denied");
  List.iter
    (fun (op, f) ->
      row ~check (Printf.sprintf "R1 %s: requested grant with peers: null (absent)" op) (f (Some (Cbor.Array [ rg ~set:[ ("peers", Cbor.Null) ] () ]))) (200, "");
      row ~check (Printf.sprintf "R1 %s: requested grant with peers {include:[*], exclude: null}" op)
        (f (Some (Cbor.Array [ rg ~set:[ ("peers", m [ ("include", text_arr [ "*" ]); ("exclude", Cbor.Null) ]) ] () ]))) (200, ""))
    (ops_at p port);
  rowv ~check "R1 chain: child peers: null under a parent with peers absent (both the default) -> verifies"
    (chain_verdict [ gr ~base:[] ~set:[ ("handlers", scope [ "*" ]); ("operations", scope [ "*" ]); ("resources", scope [ "/*/*" ]); ("peers", Cbor.Null) ] () ] [ wide_chain ])
    "ALLOW";
  (* ── R2 -- a REQUIRED dimension null or missing is unreadable ── *)
  List.iter
    (fun (op, f) ->
      List.iter
        (fun d ->
          row ~check (Printf.sprintf "R2 %s: requested grant with %s MISSING" op d) (f (Some (Cbor.Array [ rg ~drop:[ d ] () ]))) (400, "invalid_request");
          row ~check (Printf.sprintf "R2 %s: requested grant with %s: null" op d) (f (Some (Cbor.Array [ rg ~set:[ (d, Cbor.Null) ] () ]))) (400, "invalid_request"))
        [ "handlers"; "operations"; "resources" ];
      row ~check (Printf.sprintf "R2 %s ANTECEDENT: the well-typed requested grant" op) (f (Some (Cbor.Array [ rg () ]))) (200, ""))
    (ops_at p port);
  rowv ~check "R2 check_permission ANTECEDENT: all three dimensions, no resource on the EXECUTE" (permits (gr ())) "ALLOW";
  List.iter
    (fun d ->
      rowv ~check (Printf.sprintf "R2 check_permission: %s MISSING, no resource on the EXECUTE -> satisfies nothing" d) (permits (gr ~drop:[ d ] ())) "DENY";
      rowv ~check (Printf.sprintf "R2 check_permission: %s: null -> satisfies nothing" d) (permits (gr ~set:[ (d, Cbor.Null) ] ())) "DENY")
    [ "handlers"; "operations"; "resources" ];
  row ~check "R2 wire: echo with a cap whose grant has NO resources (echo never consults it)"
    (wire port (echo_env p [ gr ~drop:[ "resources" ] () ])) (403, "capability_denied");
  row ~check "R2 wire: echo with a cap whose grant has resources: null" (wire port (echo_env p [ gr ~set:[ ("resources", Cbor.Null) ] () ]))
    (403, "capability_denied");
  (* ── R3 -- `grants` itself, and a grant element, must be readable ── *)
  List.iter
    (fun (op, f) ->
      row ~check (Printf.sprintf "R3 %s: grants [7] (an element that is not a map)" op) (f (Some (Cbor.Array [ Cbor.Uint 7L ]))) (400, "invalid_request");
      row ~check (Printf.sprintf "R3 %s: grants ABSENT" op) (f None) (400, "invalid_request");
      row ~check (Printf.sprintf "R3 %s: grants 7 (not an array)" op) (f (Some (Cbor.Uint 7L))) (400, "invalid_request");
      row ~check (Printf.sprintf "R3 %s: grants {} (a map, not an array)" op) (f (Some (Cbor.Map []))) (400, "invalid_request");
      row ~check (Printf.sprintf "R3 %s ANTECEDENT: grants [] (an array)" op) (f (Some (Cbor.Array []))) (200, ""))
    (ops_at p port);
  (* ── R4 -- readability first, then the peers form test, then the subset bound ── *)
  let sha_peers = ("peers", scope [ sha256_form (Identity.of_seed (String.make 32 '\xcb')) ]) in
  List.iter
    (fun (op, f) ->
      row ~check (Printf.sprintf "R4 %s: ONE grant with operations 7 AND a SHA-256-form peers" op)
        (f (Some (Cbor.Array [ rg ~set:[ ("operations", Cbor.Uint 7L); sha_peers ] () ]))) (400, "invalid_request");
      row ~check (Printf.sprintf "R4 %s: grant 1 SHA-256-form peers, grant 2 operations 7 (readability over every grant first)" op)
        (f (Some (Cbor.Array [ rg ~set:[ sha_peers ] (); rg ~set:[ ("operations", Cbor.Uint 7L) ] () ]))) (400, "invalid_request");
      row ~check (Printf.sprintf "R4 %s control: the SHA-256-form peers alone" op) (f (Some (Cbor.Array [ rg ~set:[ sha_peers ] () ])))
        (400, "unsupported_key_type"))
    (ops_at p port);
  (* ── R5 -- configure's peer_pattern: hex first, then a Base58 PEER-ID ── *)
  let stored pp = Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/" ^ pp) <> None in
  let conf pp = mint_wire p port "configure" ~pp (Some (Cbor.Array [])) in
  let short = Peer_id.format { Peer_id.key_type = 0x01; hash_type = 0x00; digest = "ab" } in
  (* RE-POINTED 2026-10-05 (post-0.8.3.24 proposal rev 1, X-7 / X-1; count unchanged):
     configure classifies default -> canonical -> lowercase hex -> decodes -> else, and
     is_peer_id's 46-char floor is not used; the hex form is `00` + 64 hex. So the short
     decoding value is step 4 (was invalid_request), "1"x66 is hex but not `00`-led
     (was stored), and "1"x46 is all hex digits, step 3 (was unsupported_key_type --
     the row called it "Base58 only"; '1' is a hex digit). *)
  row ~check "R5 wire configure: a Base58 peer_pattern that decodes but is < 46 chars (X-7 step 4)" (conf short) (400, "unsupported_key_type");
  check "R5 ... and nothing is stored for it" (not (stored short));
  let ones = String.make 66 '1' in
  row ~check "R5 wire configure: \"1\"x66 -- lowercase hex AND a decoding Base58: the hex test runs first, and it is not 00-led (X-1)" (conf ones) (400, "invalid_request");
  check "R5 ... and nothing is stored for it" (not (stored ones));
  row ~check "R5 wire configure: \"1\"x46 (all hex digits, also decodes): step 3 before step 4" (conf (String.make 46 '1')) (400, "invalid_request");
  (* ── R6 -- a grant with ANY unreadable dimension satisfies nothing, even where the
        dispatch never consults that dimension (go's input) ── *)
  let go_r6 = gr ~set:[ ("resources", Cbor.Uint 7L) ] () in
  rowv ~check "R6 check_permission ANTECEDENT: {handlers *, operations *, resources {include:[*]}}, no resource" (permits (gr ())) "ALLOW";
  rowv ~check "R6 check_permission: {handlers *, operations *, resources: 7}, EXECUTE with no resource -> satisfies nothing" (permits go_r6) "DENY";
  rowv ~check "R6 check_permission: resources {include:[*], exclude:\"x\"}, no resource -> satisfies nothing"
    (permits (gr ~set:[ ("resources", m [ ("include", text_arr [ "*" ]); ("exclude", Cbor.Text "x") ]) ] ())) "DENY";
  row ~check "R6 wire: echo (no resource) with go's grant {handlers *, operations *, resources: 7}" (wire port (echo_env p [ go_r6 ])) (403, "capability_denied");
  (* ── R7 -- per grant pair: an unreadable child grant fails the link; an unreadable
        parent grant covers nothing, a readable sibling still may ── *)
  let child_ok = gr ~set:[ ("resources", scope [ "/*/*" ]) ] () in
  rowv ~check "R7 chain ANTECEDENT: readable parent and child" (chain_verdict [ child_ok ] [ wide_chain ]) "ALLOW";
  rowv ~check "R7 chain: child carries ONLY an unreadable grant (operations 7)" (chain_verdict [ unreadable_ops ] [ wide_chain ]) "DENY";
  rowv ~check "R7 chain: child carries a readable grant AND an unreadable one" (chain_verdict [ child_ok; unreadable_ops ] [ wide_chain ]) "DENY";
  rowv ~check "R7 chain: child carries a readable grant AND one with operations MISSING"
    (chain_verdict [ child_ok; gr ~drop:[ "operations" ] () ] [ wide_chain ]) "DENY";
  (* PER GRANT PAIR (corrected 2026-10-03): an unreadable PARENT grant covers nothing,
     but a readable sibling may still cover the child. The parent row below asserted
     DENY (the whole-link reading) and is re-pointed to ALLOW. *)
  rowv ~check "R7 chain: parent carries a wide readable grant AND an unreadable one (per grant pair: the readable one covers)"
    (chain_verdict [ child_ok ] [ wide_chain; unreadable_ops ]) "ALLOW";
  rowv ~check "R7 chain: parent carries ONLY an unreadable grant" (chain_verdict [ child_ok ] [ unreadable_ops ]) "DENY";
  let echo_g = gr ~base:[] ~set:[ ("handlers", scope [ "*" ]); ("operations", scope [ "echo" ]); ("resources", scope [ "/*/*" ]) ] () in
  let unreadable_wide = gr ~set:[ ("operations", Cbor.Uint 7L); ("resources", scope [ "/*/*" ]) ] () in
  rowv ~check "R7 chain: parent [{h *, o *, r /*/*}, {h *, o: 7, r /*/*}], child [{h *, o echo, r /*/*}] -> verifies"
    (chain_verdict [ echo_g ] [ wide_chain; unreadable_wide ]) "ALLOW";
  rowv ~check "R7 chain: parent [{h *, o: 7, r /*/*}] ONLY, child [{h *, o echo, r /*/*}] -> does not verify"
    (chain_verdict [ echo_g ] [ unreadable_wide ]) "DENY";
  row ~check "R7 wire ANTECEDENT: the leaf of a readable two-link chain, presented on echo" (wire port (chain_echo_env p [ echo_g ] [ wide_chain ])) (200, "");
  row ~check "R7 wire: the child link carries the echo grant AND an unreadable grant"
    (wire port (chain_echo_env p [ echo_g; unreadable_ops ] [ wide_chain ])) (403, "capability_denied");
  row ~check "R7 wire: the parent link carries a wide grant AND an unreadable grant (per grant pair: served)"
    (wire port (chain_echo_env p [ echo_g ] [ wide_chain; unreadable_ops ])) (200, "");
  row ~check "R7 wire: parent [{h *, o *, r /*/*}, {h *, o: 7, r /*/*}], child [{h *, o echo, r /*/*}] -> echo served"
    (wire port (chain_echo_env p [ echo_g ] [ wide_chain; unreadable_wide ])) (200, "");
  row ~check "R7 wire: parent [{h *, o: 7, r /*/*}] ONLY, child [{h *, o echo, r /*/*}] -> refused"
    (wire port (chain_echo_env p [ echo_g ] [ unreadable_wide ])) (403, "capability_denied");
  (* ── R8 -- a SIGNED non-connect EXECUTE before the handshake completes is 401 ── *)
  row ~check "R8 wire ANTECEDENT: signed echo with a valid cap, after authenticate" (wire port (echo_env p [ gr () ])) (200, "");
  (* Before establishment only `authenticate` is admitted; anything else ends the session
     with no frame (§4.2, 0.8.3.26) -- the address gate is not reached. *)
  row ~check "R8 wire: the same signed echo before authenticate -> the session ends, no frame"
    (wire ~hs:`None port (echo_env p [ gr () ])) (-1, "NO FRAME");
  row ~check "R8 wire: the same signed echo after a REFUSED authenticate -> discarded, no frame"
    (wire ~hs:`Refused port (echo_env p [ gr () ])) (-1, "NO FRAME");
  row ~check "R8 wire: a signed capability request before authenticate (nothing is minted) -> no frame"
    (let cap, sg = cap_for p mint_caller_grants in
     wire ~hs:`None port (signed ~cap ~bundle:[ sg ] p "system/capability" "request" (params_for "request" (Some (Cbor.Array [ rg () ])))))
    (-1, "NO FRAME");
  row ~check "R8 wire: signed, before authenticate, uri /foo/app/x -> no frame (the address gate is not reached)"
    (let cap, sg = cap_for p [ gr () ] in wire ~hs:`None port (signed ~cap ~bundle:[ sg ] p "/foo/app/x" "get" Wire.empty_params))
    (-1, "NO FRAME");
  row ~check "R8 wire: signed, before authenticate, a FOREIGN canonical namespace -> no frame"
    (let cap, sg = cap_for p [ gr () ] in
     wire ~hs:`None port
       (signed ~cap ~bundle:[ sg ] p ("/" ^ (Identity.of_seed (String.make 32 '\xcc')).Identity.peer_id ^ "/app/x") "get" Wire.empty_params))
    (-1, "NO FRAME");
  let rp = rd_peer () in
  row ~check "R8 in-process ANTECEDENT: M1_rules.drive on an ESTABLISHED connection, echo"
    (drive rp ~handlers:[ "*" ] ~ops:[ "echo" ] "system/validate/echo" "echo") (200, "");
  row ~check "R8 in-process: M1_rules.drive on a FRESH (never-handshaken) connection, echo"
    (drive ~conn:(Peer.new_conn ()) rp ~handlers:[ "*" ] ~ops:[ "echo" ] "system/validate/echo" "echo") (401, "authentication_failed");
  row ~check "R8 in-process: FRESH connection, canonical local uri with no handler (was r_recon's 404 antecedent)"
    (drive ~conn:(Peer.new_conn ()) rp ~handlers:[ "*" ] ~ops:[ "get" ] ("/" ^ rp.Peer.local_peer ^ "/app/r8-none") "get")
    (401, "authentication_failed")
