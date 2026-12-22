(* K-C-13 (2026-11-01): core proposal D DRAFT 2 (post-0.8.3.30, entity-core-protocol @
   16cf700, not yet folded), items 1 and 2. Read off the ruled text, never off the oracle
   or another peer.

     EP     item 1, §5.2 extract_peer REPLACED: canonical = dispatch_path(uri, local); an
            error is NO_PEER; else the first segment of the canonical path. NO_PEER is not
            a peer-id, so §3.6 rule 2 refuses it at every `peers` matcher:
            check_grant_covers / check_permission DENY even under the absent-`peers`
            default {include: [local]}. Rows (i)-(v) of the brief, check_permission's own
            use of it, and §4 row (a) through system/validate/dispatch-outbound: a refused
            target is 400 invalid_path and NOTHING is dispatched (never rewritten to the
            caller); control: the local target is dispatched.
            NOTE: the brief writes row (ii) as "peer-relative `/system/tree`". §1.4 says a
            path with a leading `/` is NOT peer-relative, and under the ruled pseudocode
            `/system/tree` canonicalizes to itself and fails validate_absolute_path. So (ii)
            is driven as `system/tree` (local) and `/system/tree` is its own NO_PEER row.
     PUT    item 2, §6.3's put order for a write and a removal alike: path check (403) ->
            expected_hash (409 hash_mismatch) -> for a removal the binding test (bound 200,
            unbound 404). The order was ALREADY built (test/m1_c6.ml C6-REMOVE); these are
            the §4 rows it lacked: removal of nothing with a get afterwards, an unwritable
            UNBOUND removal, the zero-hash x4 and guessed-hash x4 rows for a caller that may
            not write P, the zero hash never removing for one that may, and the
            precondition judged before the binding test.

     PUT-H  the PUT rows through the tree handler directly: on the wire a caller who may not
            write P is refused at dispatch, so only here is the handler's own order observable.

   Plants P-K13-{EP,DO,CAS,BIND,PATH,NOOP,HASHAUTH} and the rows each turned red are in
   status/SPEC-AMBIGUITY-LOG.md (F195, A-K41-1). Controls and antecedents keep a refusal
   from passing vacuously. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let row = M1_c5.row

(* One EXECUTE at system/tree by C under [cap]: [op] at [path], params [members]. *)
let tree_req (p : Peer.t) (c : Identity.t) conn (cap, capsig) op path members =
  let params =
    if op = "put" then
      Model.make ~typ:"system/tree/put-request" (Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) members))
    else Wire.empty_params
  in
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "request_id", Cbor.Text "k13"); (Cbor.Text "uri", Cbor.Text "system/tree");
           (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "author", Cbor.Bytes c.Identity.identity_hash);
           (Cbor.Text "audience", Cbor.Text p.Peer.local_peer);
           (Cbor.Text "capability", Cbor.Bytes cap.Model.hash);
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ path ]) ]);
           (Cbor.Text "params", Model.to_cbor params) ])
  in
  let esig = Identity.sign_entity c exec in
  M1_rev4.status_code
    (Peer.dispatch p conn
       { Model.root = exec;
         included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; c.Identity.peer_entity; esig ] })

(* ── EP: §5.2 extract_peer through dispatch_path ─────────────────────────────── *)
let ep ~check =
  let p = Peer.create ~seed:(String.make 32 '\xa1') ~open_grants:false ~conformance:true () in
  let local = p.Peer.local_peer in
  let other = (Identity.of_seed (String.make 32 '\xa2')).Identity.peer_id in
  let x = "not-a-peer" in
  let ext u = Capability.extract_peer ~local_peer:local u in
  check "EP ANTECEDENT: the other peer is a canonical peer-id and not the local one"
    (Capability.is_canonical_peer_id other && other <> local);
  check "EP (i) extract_peer entity://{local}/system/tree -> local" (ext ("entity://" ^ local ^ "/system/tree") = local);
  check "EP (ii) extract_peer system/tree (peer-relative) -> local" (ext "system/tree" = local);
  check "EP (ii') extract_peer /{local}/system/tree -> local" (ext ("/" ^ local ^ "/system/tree") = local);
  check "EP (iii) extract_peer entity://{other}/x -> other" (ext ("entity://" ^ other ^ "/x") = other);
  let refused = "entity://" ^ x ^ "/system/tree" in
  check "EP (iv) dispatch_path refuses entity://X/system/tree (X not a peer_id)"
    (Capability.dispatch_path ~local_peer:local refused = None);
  check "EP (iv) extract_peer entity://X/system/tree -> NO_PEER (not local, not a peer-id)"
    (ext refused = Capability.no_peer && ext refused <> local && not (Capability.is_canonical_peer_id (ext refused)));
  check "EP (iv') extract_peer /system/tree (absolute, first segment not a peer_id) -> NO_PEER"
    (ext "/system/tree" = Capability.no_peer);
  check "EP (iv'') extract_peer ../x (canonicalizes to NEVER_MATCH) -> NO_PEER" (ext "../x" = Capability.no_peer);
  (* (v) check_grant_covers: a grant covering every handler and operation, NO `peers`
     scope (default {include: [local]}).
     handlers "/*/*", not "*", in both tokens: §5.2 check_grant_covers matches the handler
     dimension on handler_path itself, and a bare "*" canonicalizes into the LOCAL
     namespace, so `/X/system/tree` would fail the HANDLER dimension and the DENY would
     not be the peers dimension's at all (measured: under plant P-K13-EP the "no peers
     scope" row stayed green with handlers "*"). With "/*/*" every dimension but `peers`
     covers the refused uri, so the row isolates NO_PEER. *)
  (* RE-POINTED 2026-12-07 (M1 alignment A1, count unchanged): check_grant_covers now runs
     §5.2's `frame = frame_of(capability, ...)` / `if frame is null: return DENY`, so a
     fixture with no `granter` denies before any dimension and the controls below would go
     red for the wrong reason (and the DENY rows pass vacuously). The tokens carry the local
     peer as granter, resolved through [lres]. *)
  let me = p.Peer.identity in
  let lres hh = if String.equal hh me.Identity.identity_hash then Some me.Identity.peer_entity else None in
  let with_granter grants =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map [ (Cbor.Text "granter", Cbor.Bytes me.Identity.identity_hash); (Cbor.Text "grants", Cbor.Array grants) ])
  in
  let unscoped = with_granter [ grant ~handlers:[ "/*/*" ] ~operations:[ "*" ] ~resources:[ "/*/*" ] ] in
  let star_peers =
    with_granter
      [ Cbor.Map
          [ (Cbor.Text "handlers", scope [ "/*/*" ]); (Cbor.Text "operations", scope [ "*" ]);
            (Cbor.Text "resources", scope [ "/*/*" ]); (Cbor.Text "peers", scope [ "*" ]) ] ]
  in
  let covers tok u =
    Capability.check_grant_covers ~local_peer:local ~resolve_fn:lres ~handler_path:u ~operation:"get" ~resource_target:None
      (Some tok)
  in
  check "EP (v) check_grant_covers entity://X/system/tree, no peers scope -> DENY" (covers unscoped refused = Capability.Deny);
  check "EP (v) control: check_grant_covers entity://{local}/system/tree, same grant -> ALLOW"
    (covers unscoped ("entity://" ^ local ^ "/system/tree") = Capability.Allow);
  check "EP (v) check_grant_covers entity://X/system/tree under peers [\"*\"] -> DENY (NO_PEER satisfies no grant)"
    (covers star_peers refused = Capability.Deny);
  check "EP (v) control: peers [\"*\"] covers entity://{other}/system/tree -> ALLOW"
    (covers star_peers ("entity://" ^ other ^ "/system/tree") = Capability.Allow);
  check "EP (v) check_grant_covers with no capability -> DENY"
    (Capability.check_grant_covers ~local_peer:local ~resolve_fn:lres ~handler_path:("entity://" ^ local ^ "/system/tree")
       ~operation:"get" ~resource_target:None None = Capability.Deny);
  (* check_permission reads the same extract_peer: an in-process EXECUTE at the refused uri. *)
  let exec_at u =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map [ (Cbor.Text "uri", Cbor.Text u); (Cbor.Text "operation", Cbor.Text "get") ])
  in
  let perm u =
    Capability.check_permission ~local_peer:local ~granter_peer:local (exec_at u) unscoped ~handler_pattern:"system/tree"
  in
  check "EP check_permission at entity://X/system/tree, no peers scope -> DENY" (perm refused = Capability.Deny);
  check "EP check_permission control: entity://{local}/system/tree -> ALLOW"
    (perm ("entity://" ^ local ^ "/system/tree") = Capability.Allow);
  (* §4 row (a): an internal sub-dispatch at the refused uri, through dispatch-outbound. *)
  let cp = Peer.create ~seed:(String.make 32 '\xa3') ~open_grants:false ~conformance:true () in
  let sent = ref 0 in
  let call target =
    sent := 0;
    let conn = Peer.new_conn () in
    conn.Peer.outbound <-
      Some (fun _ -> incr sent;
                     Some { Model.root = Wire.make_response ~request_id:"x" ~status:200 ~result:Wire.empty_params; included = [] });
    let params =
      Model.make ~typ:"primitive/any"
        (Cbor.Map
           [ (Cbor.Text "target", Cbor.Text target); (Cbor.Text "operation", Cbor.Text "echo");
             (Cbor.Text "value", Cbor.Map [ (Cbor.Text "x", Cbor.Uint 1L) ]) ])
    in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map [ (Cbor.Text "operation", Cbor.Text "dispatch"); (Cbor.Text "params", Model.to_cbor params) ])
    in
    match Peer.validate_own_grant cp "system/validate/dispatch-outbound" with
    | None -> (-1, "own grant did not validate")
    | Some own_grant ->
        let o = Peer.dispatch_outbound_handler cp conn exec ~own_grant ~included:[] in
        (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  row ~check "EP-DO (a) dispatch-outbound target entity://X/system/validate/echo"
    (call ("entity://" ^ x ^ "/system/validate/echo")) (400, "invalid_path");
  check "EP-DO (a) ... nothing was dispatched" (!sent = 0);
  row ~check "EP-DO (a) control: target entity://{local}/system/validate/echo"
    (call ("entity://" ^ cp.Peer.local_peer ^ "/system/validate/echo")) (200, "");
  check "EP-DO (a) control: ... dispatched once" (!sent = 1)

(* ── PUT: §6.3's order, the §4 rows ──────────────────────────────────────────── *)
let put ~check =
  let p, c, conn, cap, capsig = M1_c.setup '\xa5' M1_c.all in
  let st = p.Peer.store in
  let t = Model.make ~typ:"test/k13-put" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let t2 = Model.make ~typ:"test/k13-put" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
  let path = "/" ^ p.Peer.local_peer ^ "/test/k13/" ^ Model.hex t.Model.hash in
  let zero = Cbor.Bytes (String.make 33 '\000') in
  (* Re-pointed 2026-12-01 (-41-A Z2): a well-formed 0x00 hash naming nothing. It was 33 x 0x01 -- format code 1 (not run here) -- which Z2 makes 400 unsupported_content_hash_format, not the 409 the row is about. *)
  let other = Cbor.Bytes ("\x00" ^ String.make 32 '\x01') in
  let full = (cap, capsig) in
  let narrow =
    Peer.mint_token p ~grantee_hash:c.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "put"; "get" ] ~resources:[ "app/*" ] ] ()
  in
  let put_as who members = tree_req p c conn who "put" path members in
  let write h = [ ("entity", Model.to_cbor t2); ("expected_hash", h) ] in
  let remove h = [ ("expected_hash", h) ] in
  let bound () = Store.bind st ~path t in
  let unbound () = Store.unbind st ~path in
  let unchanged_bound () = Store.hash_at st ~path = Some t.Model.hash in
  let unchanged_unbound () = Store.hash_at st ~path = None in
  (* removal of nothing, with its control *)
  bound ();
  row ~check "PUT removal of a bound P (control)" (put_as full []) (200, "");
  row ~check "PUT control: ... then get P" (tree_req p c conn full "get" path []) (404, "not_found");
  row ~check "PUT removal of nothing (P unbound)" (put_as full []) (404, "not_found");
  check "PUT ... nothing changes" (unchanged_unbound ());
  (* unwritable: the path check first, bound and unbound alike *)
  row ~check "PUT unwritable removal, P unbound" (put_as narrow []) (403, "capability_denied");
  check "PUT ... nothing changes" (unchanged_unbound ());
  bound ();
  row ~check "PUT unwritable removal, P bound (same answer)" (put_as narrow []) (403, "capability_denied");
  check "PUT ... the binding stays" (unchanged_bound ());
  (* zero-hash row: a caller that may NOT write P, x4 *)
  List.iter
    (fun (bname, setup, still) ->
      List.iter
        (fun (oname, members) ->
          setup ();
          row ~check (Printf.sprintf "PUT zero-hash, unwritable %s, P %s" oname bname) (put_as narrow members)
            (403, "capability_denied");
          check (Printf.sprintf "PUT zero-hash ... nothing changes (%s, P %s)" oname bname) (still ()))
        [ ("write", write zero); ("removal", remove zero) ])
    [ ("bound", bound, unchanged_bound); ("unbound", unbound, unchanged_unbound) ];
  (* guessed-hash row: same caller, P bound, x4 *)
  List.iter
    (fun (hname, h) ->
      List.iter
        (fun (oname, members) ->
          bound ();
          row ~check (Printf.sprintf "PUT guessed-hash (%s), unwritable %s, P bound" hname oname) (put_as narrow members)
            (403, "capability_denied");
          check (Printf.sprintf "PUT guessed-hash ... the binding stays (%s, %s)" hname oname) (unchanged_bound ()))
        [ ("write", write h); ("removal", remove h) ])
    [ ("the bound entity's hash", Cbor.Bytes t.Model.hash); ("a different non-zero hash", other) ];
  (* the zero hash never removes, for a caller that MAY write P *)
  bound ();
  row ~check "PUT zero-hash removal, writable, P bound" (put_as full (remove zero)) (409, "hash_mismatch");
  check "PUT ... the binding stays" (unchanged_bound ());
  unbound ();
  row ~check "PUT zero-hash removal, writable, P unbound" (put_as full (remove zero)) (404, "not_found");
  (* the precondition before the binding test *)
  unbound ();
  row ~check "PUT removal with a non-zero expected_hash, writable, P unbound (precondition first)"
    (put_as full (remove other)) (409, "hash_mismatch");
  check "PUT ... nothing changes" (unchanged_unbound ());
  (* THE HANDLER'S OWN ORDER. On the wire the narrow caller above is refused at DISPATCH
     (check_permission's resource dimension), before the tree handler runs, so those rows
     cannot see §6.3's path-check-before-CAS order: measured, plant P-K13-CAS (CAS moved
     above the path check) left every wire row green. These drive the same inputs through
     the tree handler directly (the in-process seam the dispatcher calls), with the narrow
     caller's capability as the verified caller capability, so the 403 is the handler's
     check_caller_path. *)
  let narrow_cap =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes p.Peer.identity.Identity.identity_hash);
           (Cbor.Text "grants", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:[ "app/*" ] ]) ])
  in
  let wide_cap =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes p.Peer.identity.Identity.identity_hash);
           (Cbor.Text "grants", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:[ "/*/*" ] ]) ])
  in
  let th cap members =
    let params =
      Model.make ~typ:"system/tree/put-request" (Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) members))
    in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map
           [ (Cbor.Text "operation", Cbor.Text "put");
             (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ path ]) ]);
             (Cbor.Text "params", Model.to_cbor params) ])
    in
    let o = Peer.tree_handler p ~caller_cap:(Some cap) ~pattern:("/" ^ p.Peer.local_peer ^ "/system/tree") exec in
    (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  bound ();
  row ~check "PUT-H ANTECEDENT: the handler seam removes a bound P for a caller that may write it"
    (th wide_cap []) (200, "");
  row ~check "PUT-H unwritable removal, P unbound" (th narrow_cap []) (403, "capability_denied");
  List.iter
    (fun (bname, setup, still) ->
      List.iter
        (fun (oname, members) ->
          setup ();
          row ~check (Printf.sprintf "PUT-H zero-hash, unwritable %s, P %s" oname bname) (th narrow_cap members)
            (403, "capability_denied");
          check (Printf.sprintf "PUT-H zero-hash ... nothing changes (%s, P %s)" oname bname) (still ()))
        [ ("write", write zero); ("removal", remove zero) ])
    [ ("bound", bound, unchanged_bound); ("unbound", unbound, unchanged_unbound) ];
  List.iter
    (fun (hname, h) ->
      List.iter
        (fun (oname, members) ->
          bound ();
          row ~check (Printf.sprintf "PUT-H guessed-hash (%s), unwritable %s, P bound" hname oname) (th narrow_cap members)
            (403, "capability_denied");
          check (Printf.sprintf "PUT-H guessed-hash ... the binding stays (%s, %s)" hname oname) (unchanged_bound ()))
        [ ("write", write h); ("removal", remove h) ])
    [ ("the bound entity's hash", Cbor.Bytes t.Model.hash); ("a different non-zero hash", other) ];
  unbound ();
  row ~check "PUT-H removal with a non-zero expected_hash, writable, P unbound (precondition first)"
    (th wide_cap (remove other)) (409, "hash_mismatch");
  bound ();
  row ~check "PUT-H zero-hash removal, writable, P bound" (th wide_cap (remove zero)) (409, "hash_mismatch")

let k13 ~check =
  ep ~check;
  put ~check
