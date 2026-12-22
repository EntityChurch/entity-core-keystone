(* SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 (tier M1) — the local gate for R-c, R-a, R-d,
   R-e, R-b, R-g, R-i, R-k, R-l, R-j and R-h on this peer (R-f is HELD;
   R-f′, its successor in SWEEP-RECIPE-0.8.3.13-to-0.8.3.19, is [r_f] at the end of this file).

   NO ORACLE CHECK SEES ANY OF THIS: the pinned oracle implements no 0.8.3.x rule.
   These checks are the gate. Every refusal row has a POSITIVE ANTECEDENT through the
   same call, and every check names the PLANT that must turn it red (each was planted
   in a scratch copy and seen to redden; see the sweep report). Called from
   selftest.ml, which counts every check against its floor. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k

let text_arr l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)
let scope incl = Cbor.Map [ (Cbor.Text "include", text_arr incl) ]
let grant ~handlers ~operations ~resources =
  Cbor.Map
    [ (Cbor.Text "handlers", scope handlers);
      (Cbor.Text "operations", scope operations);
      (Cbor.Text "resources", scope resources) ]
let token_of grants =
  Model.make ~typ:"system/capability/token" (Cbor.Map [ (Cbor.Text "grants", Cbor.Array grants) ])

(* RE-POINT 2026-10-12 (proposal revision 14 B9, landed section 6.2 delegate): the handler
   "validates ... that the caller holds the parent directly (parent.grantee == caller's
   authenticated identity)", so a delegate fixture's parent must RESOLVE and name the
   caller -- the local peer, delegate being same-peer-only. Every in-process delegate
   fixture used its bare caller capability (no grantee, carried nowhere) as the parent;
   this is that capability's grants as a link held by the local peer, carried in
   `included`. *)
let held_parent (p : Peer.t) (cap : Model.entity) =
  Model.make ~typ:"system/capability/token"
    (Cbor.Map
       [ (Cbor.Text "grantee", Cbor.Bytes p.Peer.identity.Identity.identity_hash);
         (Cbor.Text "grants", Option.value ~default:(Cbor.Array []) (Model.field cap "grants")) ])

let seed = String.make 32 '\x2a'

(* -41-C F2 (2026-12-01): `configure` is authorized on policy/{peer_pattern} in the
   presented capability's GRANTER frame, so an in-process configure fixture's caller
   capability names its granter -- the [seed] peer, whose system/peer the store holds. A
   granter-less [token_of] has no frame and is refused, as on the wire. *)
let granted_token_of grants =
  Model.make ~typ:"system/capability/token"
    (Cbor.Map
       [ (Cbor.Text "granter", Cbor.Bytes (Identity.of_seed seed).Identity.identity_hash);
         (Cbor.Text "grants", Cbor.Array grants) ])
let abs (p : Peer.t) rel = "/" ^ p.Peer.local_peer ^ "/" ^ rel

(* Unbind every policy entry (the self-owner token at the local hex path and `default`
   included), so `capability:request` has NO matched entry and the caller's capability
   is its only bound (landed section 6.2 step 3: "only enforces bounds that exist").
   Fixtures that measure the caller's-capability bound or mint-time readability call it
   (re-pointed 2026-10-11, F1: until then request read no policy entry at all). *)
let no_policy (p : Peer.t) =
  let pre = abs p "system/capability/policy/" in
  List.iter
    (fun (seg, h, _) -> if h <> None then Store.unbind p.Peer.store ~path:(pre ^ seg))
    (Store.listing p.Peer.store ~prefix:pre)
let grants_at (p : Peer.t) pattern =
  match Store.get_at p.Peer.store ~path:(abs p ("system/capability/grants/" ^ pattern)) with
  | Some g -> ( match Model.field g "grants" with Some (Cbor.Array l) -> Some l | _ -> None)
  | None -> None

let register_demo (p : Peer.t) pattern extra =
  let manifest =
    Cbor.Map
      ([ (Cbor.Text "name", Cbor.Text pattern); (Cbor.Text "operations", Cbor.Map []) ] @ extra)
  in
  let req = Model.make ~typ:"system/handler/register-request" (Cbor.Map [ (Cbor.Text "manifest", manifest) ]) in
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "operation", Cbor.Text "register");
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ "system/handler/" ^ pattern ]) ]);
           (Cbor.Text "params", Model.to_cbor req) ])
  in
  (* RE-POINTED 2026-12-07 (-F F17): the peer's own act is [Peer.own_handler_act], never a
     null capability ([handlers_handler] with none is refused 403 capability_denied). *)
  (Peer.own_handler_act p exec).Peer.status

(* ── R-c — the serve bound (§6.3 serve_bound, 0.8.3.2) and §6.8's default self-grant ── *)

let r_c ~check =
  let p = Peer.create ~seed ~open_grants:false () in
  let enc l = Cbor.encode (Cbor.Array l) in
  (* DELETED 2026-10-12 (proposal revision 14 S-15: the default self-grant is gone): RC1
     "bootstrap system/tree own grant IS the default self-grant", RC2 its pinned shape,
     RC3 "register with neither requested_scope nor internal_scope takes the default".
     test/m1_rev14.ml X3 / B1 assert the replacements: an EMPTY grant, and each built-in's
     declared scope. *)
  (* An EXPLICIT [] is kept ("MAY be empty").
     PLANT RC4: treat an empty internal_scope as absent. *)
  (* RE-POINTED 2026-12-07 (our drift 3, §6.2 register step 3): the peer's own register of a
     COMPILED handler with an empty grant scope writes no grant at all (m1_k07f "K9"), so
     "an explicit [] is kept" is asked of a handler with an expression_path, which always
     receives its grant. *)
  check "R-c register with an explicit internal_scope [] keeps it"
    (register_demo p "app/rc-empty" [ (Cbor.Text "internal_scope", Cbor.Array []); (Cbor.Text "expression_path", Cbor.Text "app/rc-empty-expr") ] = 200
     && grants_at p "app/rc-empty" = Some []);
  (* Proposal §7 case (1): a declared reach is the bound, not the own grant.
     PLANT RC5a: drop the max_scope arm from Capability.serve_bound.
     PLANT RC5b: stop carrying max_scope onto the handler entity in register. *)
  let reach = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/rc/*" ] ] in
  check "R-c serve bound IS the declared max_scope"
    (register_demo p "app/rc-reach"
       [ (Cbor.Text "internal_scope", Cbor.Array []); (Cbor.Text "max_scope", Cbor.Array reach) ] = 200
     && (match Capability.serve_bound ~local_peer:p.Peer.local_peer ~store:p.Peer.store "app/rc-reach" with
         | Some l -> String.equal (enc l) (enc reach)
         | None -> false));
  (* Proposal §7 case (2), the antecedent of (1): no max_scope -> the own grant.
     PLANT RC6: answer "no ceiling" (None, or a wildcard) when max_scope is absent --
     the EXTENSION-TREE §8.5 reduction §6.8 names. *)
  check "R-c serve bound without max_scope IS the (empty) own grant"
    (Capability.serve_bound ~local_peer:p.Peer.local_peer ~store:p.Peer.store "app/rc-empty" = Some []);
  (* §6.8: never absent. A handler with no own grant has NO bound, which is a refusal
     (R-d), never "unbounded". PLANT RC7: answer a wildcard when the grant is missing. *)
  Store.unbind p.Peer.store ~path:(abs p "system/capability/grants/app/rc-empty");
  check "R-c serve bound of a handler with no own grant is None, not unbounded"
    (Capability.serve_bound ~local_peer:p.Peer.local_peer ~store:p.Peer.store "app/rc-empty" = None)
  (* Case (3), "reach never authorizes", needs check_caller_path and lands in r_a.
     Case (4), standing authority (a continuation's dispatch_capability), is N/A on
     this peer: it has no continuation extension, and none is invented here. *)

(* ── R-a — row 1 is TWO authorities: check_caller_path (§6.3, 0.8.3.1/.2) ──────── *)

type ra = { rp : Peer.t; cap : Model.entity }

(* Entities at app/{a,c}/{x,y}; a caller capability covering [caller_res] for tree
   get+put. The tree's own grant is empty (revision 14 S-15) and it declares max_scope
   /*/*; these rows narrow that serve bound by re-declaring max_scope on its handler entity. *)
let new_ra caller_res =
  let rp = Peer.create ~seed ~open_grants:false () in
  List.iter
    (fun path ->
      Store.bind rp.Peer.store ~path:(abs rp path)
        (Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text path) ])))
    [ "app/a/x"; "app/a/y"; "app/c/x"; "app/c/y" ];
  (* Re-pointed 2026-10-12 (revision 14 section 5): section 6.3 reads a principal's resources
     in its GRANTER's frame, so the caller capability names one -- the local peer, the frame
     these rows always assumed. A capability with no granter has no frame and is refused. *)
  { rp;
    cap =
      Model.make ~typ:"system/capability/token"
        (Cbor.Map
           [ (Cbor.Text "granter", Cbor.Bytes rp.Peer.identity.Identity.identity_hash);
             (Cbor.Text "grants", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:caller_res ]) ]) }

let declare_tree_reach f resources =
  Store.bind f.rp.Peer.store ~path:(abs f.rp "system/tree")
    (Model.make ~typ:"system/handler"
       (Cbor.Map
          [ (Cbor.Text "interface", Cbor.Text "system/handler/system/tree");
            (Cbor.Text "max_scope",
             Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources ]) ]))

let tree f ?(exclude = []) ?params op target =
  let res =
    (Cbor.Text "targets", text_arr [ target ])
    :: (if exclude = [] then [] else [ (Cbor.Text "exclude", text_arr exclude) ])
  in
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         ([ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "resource", Cbor.Map res) ]
          @ match params with Some pe -> [ (Cbor.Text "params", Model.to_cbor pe) ] | None -> []))
  in
  (* The tree walk hands the handler an ABSOLUTE pattern; so does this. *)
  Peer.tree_handler f.rp ~caller_cap:(Some f.cap) ~pattern:(abs f.rp "system/tree") exec

let listed (o : Peer.outcome) =
  if o.Peer.status <> 200 then None
  else
    match Model.field o.Peer.result "entries", Model.field o.Peer.result "count" with
    | Some (Cbor.Map kvs), Some (Cbor.Uint n) ->
        let names = List.sort compare (List.filter_map (function Cbor.Text s, _ -> Some s | _ -> None) kvs) in
        if Int64.to_int n = List.length names then Some names else None
    | _ -> None

let r_a ~check =
  (* (1') antecedent: the caller covers P and the bound (the default) covers P. *)
  let f = new_ra [ "app/a/*" ] in
  check "R-a ANTECEDENT: caller and serve bound both cover the path -> 200"
    ((tree f "get" "app/a/x").Peer.status = 200);
  (* (1) the ceiling binds. PLANT RA2: make check_caller_path return after the first
     (caller) check_path_permission. *)
  let f = new_ra [ "app/a/*" ] in
  declare_tree_reach f [ "app/c/*" ];
  check "R-a the serve bound binds the caller: caller covers, bound does not -> 403"
    (let o = tree f "get" "app/a/x" in
     o.Peer.status = 403
     && Model.text_field o.Peer.result "code" = Some "capability_denied");
  (* R-c case (3): reach never authorizes. PLANT RA3: authorize on the serve bound
     alone (skip the caller check). *)
  let f = new_ra [ "app/c/*" ] in
  declare_tree_reach f [ "app/a/*" ];
  check "R-a reach never authorizes: bound covers, caller does not -> 403"
    ((tree f "get" "app/a/x").Peer.status = 403);
  (* The absolute-pattern hazard. PLANT RA4: drop the prefix strip in serve_bound --
     the declared reach is then silently ignored and the default answers, so the
     row above goes green for the wrong reason (caught here directly). *)
  let f = new_ra [ "app/a/*" ] in
  declare_tree_reach f [ "app/c/*" ];
  check "R-a serve_bound reads max_scope through an ABSOLUTE pattern"
    (match Capability.serve_bound ~local_peer:f.rp.Peer.local_peer ~store:f.rp.Peer.store (abs f.rp "system/tree") with
     | Some [ g ] -> (Capability.parse_grant g).Capability.resources.Capability.incl = [ "app/c/*" ]
     | _ -> false);
  (* put is a row-1 site too, with its own antecedent. PLANT RA5: put calls
     Capability.check_path_permission on the caller capability alone. *)
  let entity = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text "z") ]) in
  let put_params = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "entity", Model.to_cbor entity) ]) in
  let f = new_ra [ "app/a/*" ] in
  check "R-a ANTECEDENT: put under caller + default bound -> 200"
    ((tree f ~params:put_params "put" "app/a/z").Peer.status = 200);
  declare_tree_reach f [ "app/c/*" ];
  check "R-a put: the serve bound binds -> 403"
    ((tree f ~params:put_params "put" "app/a/w").Peer.status = 403);
  (* (2) the listing filter takes BOTH sets, with its antecedent.
     PLANT RA6: filter listing entries on the caller capability only. *)
  let f = new_ra [ "app/a/*" ] in
  check "R-a ANTECEDENT: listing under the default bound shows both entries"
    (listed (tree f "get" "app/a/") = Some [ "x"; "y" ]);
  declare_tree_reach f [ "app/a/y" ];
  check "R-a listing omits an entry the serve bound does not cover (count follows)"
    (listed (tree f "get" "app/a/") = Some [ "y" ]);
  (* (3) the caller's own exclude binds the expansion, with its antecedent.
     PLANT RA7: delete the covered_by_caller_exclude test from entry_visible. *)
  let f = new_ra [ "app/c/*" ] in
  check "R-a ANTECEDENT: listing with no exclude shows both entries"
    (listed (tree f "get" "app/c/") = Some [ "x"; "y" ]);
  check "R-a listing omits an entry the request's own resource.exclude covers"
    (listed (tree f ~exclude:[ "app/c/x" ] "get" "app/c/") = Some [ "y" ])

(* ── R-d — the handler's own grant is validated at DISPATCH (§6.5/§6.8, 0.8.3.13);
      a resolved handler with no runnable body is 501 unsupported_operation (§6.1,
      0.8.3.6) ────────────────────────────────────────────────────────────────────
   Every row drives the real §6.5 chain through [Peer.dispatch] with a signed EXECUTE
   and a capability chain the peer verifies -- no row calls a handler directly, so the
   ORDER (check_permission -> grant -> body -> handler) is what is being measured. *)

let caller = Identity.of_seed (String.make 32 '\x05')

(* A peer with a registered entity-native handler [app/rd/*] family, the --validate
   test-handlers, and a caller capability covering [handlers]/[ops]. *)
let rd_peer () = Peer.create ~seed ~open_grants:false ~conformance:true ()

(* A connection taken through a REAL hello + authenticate as [who], in-process (the
   calls the transport makes). Q-R R8 (2026-10-03): a signed non-connect EXECUTE on a
   connection that never completed the handshake is 401 authentication_failed (§4.2's
   third pre-authorization rule; §4.7's 0.8.2.5 note). [drive] used to dispatch on a
   FRESH [Peer.new_conn ()], so every row through it -- R-d, R-e, r_recon's R1
   "authenticated" rows, Tranche A -- asserted serving a never-handshaken request,
   which is the defect R8 removes. It now drives an ESTABLISHED connection unless the
   row passes [~conn]. *)
let establish (p : Peer.t) (who : Identity.t) : Peer.conn = Sess.establish p who

let drive ?conn (p : Peer.t) ~(handlers : string list) ~(ops : string list) ?params uri op =
  let conn = match conn with Some c -> c | None -> establish p caller in
  let cap, capsig =
    Peer.mint_token p ~grantee_hash:caller.Identity.identity_hash
      ~grants:[ grant ~handlers ~operations:ops ~resources:[ "*" ] ] ()
  in
  let params = match params with Some e -> e | None -> Wire.empty_params in
  let exec =
    Wire.make_execute ~request_id:"rd" ~uri ~operation:op ~params ~author:caller.Identity.identity_hash ~audience:p.Peer.local_peer
      ~capability:cap.Model.hash ()
  in
  let esig = Identity.sign_entity caller exec in
  let inc =
    List.map (fun (e : Model.entity) -> (e.Model.hash, e))
      [ cap; capsig; p.Peer.identity.Identity.peer_entity; caller.Identity.peer_entity; esig ]
  in
  match Peer.dispatch p conn { Model.root = exec; included = inc } with
  | Some env ->
      let status = match Model.uint_field env.Model.root "status" with Some s -> Int64.to_int s | None -> -1 in
      let code =
        match Model.field env.Model.root "result" with
        | Some r -> Option.value ~default:"" (Model.text_field (Model.of_cbor r) "code")
        | None -> ""
      in
      (status, code)
  | None -> (-1, "")

let grant_path (p : Peer.t) pattern = abs p ("system/capability/grants/" ^ pattern)
let sig_path (p : Peer.t) (g : Model.entity) = abs p ("system/signature/" ^ Model.hex g.Model.hash)
let unbind_grant (p : Peer.t) pattern = Store.unbind p.Peer.store ~path:(grant_path p pattern)

(* Rebind [pattern]'s own grant as [g], signed by [signer] (default: the local peer). *)
let rebind_grant (p : Peer.t) pattern ?(signer = p.Peer.identity) (g : Model.entity) =
  Store.bind p.Peer.store ~path:(grant_path p pattern) g;
  Store.bind p.Peer.store ~path:(sig_path p g) (Identity.sign_entity signer g)

let register_body (p : Peer.t) pattern ?expr () =
  ignore
    (register_demo p pattern
       (match expr with Some e -> [ (Cbor.Text "expression_path", Cbor.Text e) ] | None -> []))

let r_d ~check =
  let p = rd_peer () in
  let cover = [ "app/rd/*" ] and ops = [ "compute" ] in
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
  Store.bind p.Peer.store ~path:(abs p "app/rd/ok-expr")
    (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 7L) ]));
  register_body p "app/rd/ok" ~expr:"app/rd/ok-expr" ();
  (* Row A, the antecedent: grant valid, body present, caller covered. It must stay
     green under every plant below. *)
  check "R-d ANTECEDENT: valid grant + body + covered caller -> 200"
    (drive p ~handlers:cover ~ops "app/rd/ok" "compute" = (200, ""));
  (* THE TRAP (C19/C32): bootstrap grants were minted and their signature discarded.
     PLANT DT: discard the bootstrap signature again ([let token, _]) -- every bootstrap
     handler then answers 403 permission_denied, and these antecedents redden. *)
  check "R-d ANTECEDENT: a bootstrap handler (system/tree) still serves -> 200"
    (fst (drive p ~handlers:[ "system/tree" ] ~ops:[ "get" ] "system/tree" "get") = 200);
  (* ...and on a peer WITHOUT --validate. Needed, not redundant: every default-scoped
     bootstrap grant minted in the same millisecond is the SAME entity (same granter,
     grantee, grants, created_at), so under --validate echo's signature bind covers
     system/tree's pointer too and plant DT survived the row above. Found by DT. *)
  check "R-d ANTECEDENT: system/tree serves on a peer without --validate -> 200"
    (fst (drive (Peer.create ~seed ~open_grants:false ()) ~handlers:[ "system/tree" ] ~ops:[ "get" ]
            "system/tree" "get") = 200);
  check "R-d ANTECEDENT: a --validate native handler (system/validate/echo) still serves -> 200"
    (fst (drive p ~handlers:[ "system/validate/echo" ] ~ops:[ "echo" ] "system/validate/echo" "echo") = 200);
  (* Row 2: grant valid, caller NOT covered -> capability_denied (pairs with row 1:
     one code for both would pass either alone). *)
  check "R-d row 2: valid grant, caller not covered -> 403 capability_denied"
    (drive p ~handlers:cover ~ops:[ "other" ] "app/rd/ok" "compute" = (403, "capability_denied"));
  (* Row 7 and its two siblings: the grant is valid and the body is not runnable.
     PLANT D7a/b/c: restore 501 no_handler_body / 404 expression_not_found /
     501 unsupported_expression in entity_native_dispatch. *)
  (* RE-POINTED 2026-12-07 (our drift 3): the peer's own register of a compiled handler with
     an empty grant scope writes no grant, so "valid grant" is a declared internal_scope. *)
  ignore (register_demo p "app/rd/nobody" [ (Cbor.Text "internal_scope", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/rd/*" ] ]) ]);
  check "R-d row 7a: valid grant, NO body and no expression_path -> 501 unsupported_operation"
    (drive p ~handlers:cover ~ops "app/rd/nobody" "compute" = (501, "unsupported_operation"));
  register_body p "app/rd/dangling" ~expr:"app/rd/nothing-here" ();
  check "R-d row 7b: valid grant, expression_path names nothing -> 501 unsupported_operation"
    (drive p ~handlers:cover ~ops "app/rd/dangling" "compute" = (501, "unsupported_operation"));
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
  Store.bind p.Peer.store ~path:(abs p "app/rd/exotic-expr")
    (Model.make ~typ:"compute/lambda" (Cbor.Map []));
  register_body p "app/rd/exotic" ~expr:"app/rd/exotic-expr" ();
  check "R-d row 7c: valid grant, an expression kind this peer cannot evaluate -> 501 unsupported_operation"
    (drive p ~handlers:cover ~ops "app/rd/exotic" "compute" = (501, "unsupported_operation"));
  (* Row 1: grant ABSENT, caller covered. PLANT D1: skip validation (pass through). *)
  let p = rd_peer () in
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
  Store.bind p.Peer.store ~path:(abs p "app/rd/ok-expr")
    (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 7L) ]));
  register_body p "app/rd/ok" ~expr:"app/rd/ok-expr" ();
  unbind_grant p "app/rd/ok";
  check "R-d row 1: grant absent, caller covered -> 403 permission_denied"
    (drive p ~handlers:cover ~ops "app/rd/ok" "compute" = (403, "permission_denied"));
  (* Row 3: caller not covered AND grant missing -> capability_denied: §6.5 "MUST NOT
     answer 403 permission_denied to a request check_permission would refuse".
     PLANT D3: validate the grant BEFORE check_permission. *)
  check "R-d row 3: caller not covered AND grant missing -> 403 capability_denied"
    (drive p ~handlers:cover ~ops:[ "other" ] "app/rd/ok" "compute" = (403, "capability_denied"));
  (* Row 4: covered caller, NO grant and NO body -> permission_denied, never 501.
     PLANT D4: test the body before the grant. *)
  (* RE-POINTED 2026-12-07 (our drift 1, §6.1 *No runnable body* / §6.8 item 1): a compiled
     handler with NO grant scope and no grant answers 501 (m1_k07f "K8"); this row's subject
     -- the grant step before the body step -- is a compiled handler WITH a grant scope. *)
  ignore (register_demo p "app/rd/nobody" [ (Cbor.Text "internal_scope", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/rd/*" ] ]) ]);
  unbind_grant p "app/rd/nobody";
  check "R-d row 4: a grant scope, no grant AND no body -> 403 permission_denied, not 501"
    (drive p ~handlers:cover ~ops "app/rd/nobody" "compute" = (403, "permission_denied"));
  (* Row 5: a LANGUAGE-NATIVE handler with its grant unbound. PLANT D5: exempt native
     handlers (validate only on the entity-native arm). *)
  (* echo declares no scope and holds no grant by design (close-out B B-2), so the native
     handler whose grant is unbound here is dispatch-outbound, which declares one. *)
  unbind_grant p "system/validate/dispatch-outbound";
  check "R-d row 5: native handler (system/validate/dispatch-outbound), grant unbound -> 403 permission_denied"
    (drive p ~handlers:[ "system/validate/dispatch-outbound" ] ~ops:[ "dispatch" ] "system/validate/dispatch-outbound" "dispatch"
     = (403, "permission_denied"));
  (* Row 6, four ways the grant is present and still invalid. Each starts from the
     handler's real grant re-minted, so the ONLY variable is the defect named. *)
  let fresh () =
    let p = rd_peer () in
    (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
    Store.bind p.Peer.store ~path:(abs p "app/rd/ok-expr")
      (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 7L) ]));
    register_body p "app/rd/ok" ~expr:"app/rd/ok-expr" ();
    p
  in
  let local_grant (p : Peer.t) ?created_at ?expires_at () =
    (* re-pointed 2026-10-12: the handler's real grant is now [] (revision 14 S-15: a
       handler the peer registers with no scope holds an empty grant). *)
    fst (Peer.mint_token p ~grantee_hash:p.Peer.identity.Identity.identity_hash ?created_at ?expires_at
           ~grants:[] ())
  in
  (* 6a ANTECEDENT for the re-mint fixture: a freshly minted, locally signed grant
     validates -- so 6b..6e refuse for their defect, not for the re-mint. *)
  let p = fresh () in
  rebind_grant p "app/rd/ok" (local_grant p ());
  check "R-d row 6 ANTECEDENT: a re-minted, locally signed grant validates -> 200"
    (drive p ~handlers:cover ~ops "app/rd/ok" "compute" = (200, ""));
  (* 6b: the signature NAMES this grant and the local signer, but its bytes do not
     verify. The go vanguard's lesson: without this row, dropping ONLY the
     cryptographic verify survived every other row. PLANT D6: drop the verify. *)
  let p = fresh () in
  let g = local_grant p () in
  Store.bind p.Peer.store ~path:(grant_path p "app/rd/ok") g;
  let good = Identity.sign_entity p.Peer.identity g in
  let bad_bytes =
    match Model.bytes_field good "signature" with
    | Some b -> String.mapi (fun i c -> if i = 0 then Char.chr (Char.code c lxor 1) else c) b
    | None -> ""
  in
  (* The row asserts the pointer really holds the unverifiable signature (S-10 2026-10-07
     made it stage with a test-only [Store.bind_raw]; core proposal C DRAFT 2 deletes the
     store's slot check, so an ordinary [Store.bind] stages it and bind_raw is gone). *)
  let bad =
    Model.make ~typ:"system/signature"
      (Cbor.Map
         [ (Cbor.Text "target", Cbor.Bytes g.Model.hash);
           (Cbor.Text "signer", Cbor.Bytes p.Peer.identity.Identity.identity_hash);
           (Cbor.Text "signature", Cbor.Bytes bad_bytes) ])
  in
  Store.bind p.Peer.store ~path:(sig_path p g) bad;
  check "R-d row 6b fixture: the slot holds the unverifiable signature"
    (Store.hash_at p.Peer.store ~path:(sig_path p g) = Some bad.Model.hash);
  check "R-d row 6b: signature names the grant and the local signer, bytes do not verify -> 403 permission_denied"
    (drive p ~handlers:cover ~ops "app/rd/ok" "compute" = (403, "permission_denied"));
  (* 6c: no signature bound at the pointer. PLANT DS: treat a missing signature as valid. *)
  let p = fresh () in
  Store.unbind p.Peer.store
    ~path:(sig_path p (Option.get (Store.get_at p.Peer.store ~path:(grant_path p "app/rd/ok"))));
  check "R-d row 6c: grant present, signature unbound -> 403 permission_denied"
    (drive p ~handlers:cover ~ops "app/rd/ok" "compute" = (403, "permission_denied"));
  (* 6d: granter is NOT the local peer (a grant minted and correctly signed by someone
     else). PLANT DG: drop the granter == local check. *)
  let p = fresh () in
  let other = Identity.of_seed (String.make 32 '\x09') in
  let foreign =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes other.Identity.identity_hash);
           (Cbor.Text "grantee", Cbor.Bytes p.Peer.identity.Identity.identity_hash);
           (Cbor.Text "grants", Cbor.Array []);
           (Cbor.Text "created_at", Cbor.Uint 0L) ])
  in
  rebind_grant p "app/rd/ok" foreign;   (* signed by the LOCAL key: only authority fails *)
  check "R-d row 6d: granter is not the local peer -> 403 permission_denied"
    (drive p ~handlers:cover ~ops "app/rd/ok" "compute" = (403, "permission_denied"));
  (* 6e: expired. PLANT DX: drop the temporal check. Landed section 6.8 (0.8.3.26): a
     handler grant that fails any check, its temporal validity included, is a missing
     grant -- 403 permission_denied (see Peer.own_grant_verdict). *)
  let p = fresh () in
  rebind_grant p "app/rd/ok" (local_grant p ~created_at:1L ~expires_at:2L ());
  check "R-d row 6e: grant expired -> 403 permission_denied"
    (drive p ~handlers:cover ~ops "app/rd/ok" "compute" = (403, "permission_denied"))

(* ── R-e — a Reserved / unsupported code IN AN ADDRESS is refused as a code (§1.2,
      0.8.3.8/.12); an offer list just does not intersect ─────────────────────── *)

let r_e ~check =
  let e = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text "re") ]) in
  let wire_with h =
    Cbor.Map [ (Cbor.Text "type", Cbor.Text e.Model.typ); (Cbor.Text "data", e.Model.data); (Cbor.Text "content_hash", Cbor.Bytes h) ]
  in
  let outcome_of h =
    match Model.of_cbor (wire_with h) with
    | _ -> "ok"
    | exception Model.Unsupported_hash_format _ -> "unsupported_content_hash_format"
    | exception Model.Hash_mismatch _ -> "hash_mismatch"
    | exception _ -> "other"
  in
  let digest = String.sub e.Model.hash 1 32 in
  let flip s = String.mapi (fun i c -> if i = String.length s - 1 then Char.chr (Char.code c lxor 1) else c) s in
  (* ANTECEDENTS: the real 0x00 hash ingests, and a 0x00 hash with one DIGEST byte
     flipped stays hash_mismatch -- the supported format, the wrong digest. *)
  check "R-e ANTECEDENT: a correct 0x00 content_hash ingests" (outcome_of e.Model.hash = "ok");
  check "R-e ANTECEDENT: 0x00 with a wrong digest stays hash_mismatch"
    (outcome_of (flip e.Model.hash) = "hash_mismatch");
  (* PLANT E1: drop the pre-recompute format test -> these read hash_mismatch. *)
  check "R-e ingest of a Reserved 0x02 hash -> unsupported_content_hash_format, not hash_mismatch"
    (outcome_of ("\x02" ^ digest ^ digest) = "unsupported_content_hash_format");
  check "R-e ingest of a correct Validated 0x01 (sha384) hash -> unsupported_content_hash_format"
    (outcome_of (Hash.content_hash ~format_code:1 ~typ:e.Model.typ ~data:e.Model.data ())
     = "unsupported_content_hash_format");
  (* The format is a VARINT. PLANT E2: read the first byte instead of decoding -- a
     truncated varint (0x80, continuation bit set, nothing follows) then reads as
     "unsupported" rather than keeping the malformed answer. And 0x80 0x00 is a
     (non-minimal) varint for 0, so the first byte alone misreads it as format 0x80. *)
  check "R-e a truncated format varint is NOT read as an unsupported format"
    (outcome_of "\x80" = "hash_mismatch");
  check "R-e a two-byte varint decoding to 0x00 is format 0x00 (digest compared, not refused)"
    (outcome_of ("\x80\x00" ^ digest) = "hash_mismatch");
  (* Through the envelope, as an `included` entity, and mapped to its wire code.
     PLANT E3: drop the Unsupported_hash_format arm from Wire.pre_admission_refusal. *)
  let env_with h =
    Cbor.Map
      [ (Cbor.Text "root", Model.to_cbor (Model.make ~typ:"system/protocol/execute" (Cbor.Map [])));
        (Cbor.Text "included", Cbor.Map [ (Cbor.Bytes h, wire_with h) ]) ]
  in
  check "R-e an `included` entity under 0x02 -> 400 unsupported_content_hash_format at pre-admission"
    (match Model.envelope_of_cbor (env_with ("\x02" ^ digest ^ digest)) with
     | _ -> false
     | exception ex -> Wire.pre_admission_refusal ex = (400, "unsupported_content_hash_format"));
  check "R-e ANTECEDENT: the same envelope under a correct 0x00 hash decodes"
    (match Model.envelope_of_cbor (env_with e.Model.hash) with _ -> true | exception _ -> false);
  (* Regression rows (already conformant by source read; kept so they stay so). *)
  let p = Peer.create ~seed ~open_grants:false () in
  let put h =
    let params = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "entity", wire_with h) ]) in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map
           [ (Cbor.Text "operation", Cbor.Text "put");
             (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ "app/re/x" ]) ]);
             (Cbor.Text "params", Model.to_cbor params) ])
    in
    let o = Peer.tree_handler p ~caller_cap:None ~pattern:(abs p "system/tree") exec in
    (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  (* PLANT E6: answer invalid_request for a well-formed unsupported format at put. *)
  check "R-e regression: put under 0x00 -> 200" (fst (put e.Model.hash) = 200);
  check "R-e regression: put under Reserved 0x02 -> 400 unsupported_content_hash_format"
    (put ("\x02" ^ digest ^ digest) = (400, "unsupported_content_hash_format"));
  (* The negotiated lists are read at `authenticate` (§4.5, §4.7 steps 5-7). *)
  let auth ?set () =
    Sess.code_of (Sess.authenticate ?set p (Peer.new_conn ()) (Identity.of_seed (String.make 32 '\x06')))
  in
  (* An offer list naming a reserved algorithm does not intersect; it is not refused.
     PLANT E4: refuse an authenticate whose hash_formats names any unknown identifier. *)
  check "R-e regression: authenticate offering ecfv1-sha512 + ecfv1-sha256 is accepted"
    (fst (auth ~set:[ ("hash_formats", text_arr [ "ecfv1-sha512"; "ecfv1-sha256" ]) ] ()) = 200);
  (* A Reserved key type IN AN ADDRESS (a peer_id) is refused with the table's code.
     PLANT E5: answer any other code for a non-0x01 authenticate peer_id. *)
  let reserved_pid = Peer_id.format { Peer_id.key_type = 0x04; hash_type = 0x00; digest = String.make 32 '\x01' } in
  check "R-e regression: authenticate peer_id under Reserved key type 0x04 -> 400 unsupported_key_type"
    (auth ~set:[ ("peer_id", Cbor.Text reserved_pid) ] () = (400, "unsupported_key_type"))
  (* NOT written, on purpose (proposal §5 case 3): no row requires an Allocated 0x03
     to be refused or accepted. *)

(* ── R-b — a system/peer's peer_id is DERIVED through its key_type (§7.4 peer_id_of,
      0.8.3.1), with the table this peer verifies with: {"ed25519"} ──────────────
   The discriminating fixture is a REAL Ed25519 key filed under key_type "ed448": every
   signature it makes still verifies, so only the key-type rule can refuse it.

   NOT APPLICABLE HERE, AND SAID SO RATHER THAN FAKED: the proposal's discriminator
   ("a chain whose signer's key_type is not Ed25519 has its signature bound at and
   found at ...") needs a peer that VERIFIES a second key type. This one verifies
   Ed25519 only, so a non-Ed25519 key_type has no peer_id by construction. *)

let peer_entity_as ?key_type (id : Identity.t) =
  Model.make ~typ:"system/peer"
    (Cbor.Map
       ((Cbor.Text "public_key", Cbor.Bytes id.Identity.public_key)
        :: (match key_type with Some k -> [ (Cbor.Text "key_type", Cbor.Text k) ] | None -> [])))

(* A signature over [target] made with [id]'s key, naming [signer_entity] as signer. *)
let sign_as (id : Identity.t) (signer_entity : Model.entity) (target : Model.entity) =
  Model.make ~typ:"system/signature"
    (Cbor.Map
       [ (Cbor.Text "target", Cbor.Bytes target.Model.hash);
         (Cbor.Text "signer", Cbor.Bytes signer_entity.Model.hash);
         (Cbor.Text "signature", Cbor.Bytes (Sign.sign ~seed:id.Identity.seed target.Model.hash)) ])

let inc l = List.map (fun (e : Model.entity) -> (e.Model.hash, e)) l
(* resources "/*/*", not "*": a bare "*" canonicalizes against each LINK's granter
   frame (§5.5a), so a delegated link would fail attenuation for a reason unrelated
   to R-b. *)
let all_grants = [ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "/*/*" ] ]

let cap_token ~granter ~grantee ?parent () =
  Model.make ~typ:"system/capability/token"
    (Cbor.Map
       ([ (Cbor.Text "granter", Cbor.Bytes granter); (Cbor.Text "grantee", Cbor.Bytes grantee);
          (Cbor.Text "grants", Cbor.Array all_grants) ]
        @ match parent with Some p -> [ (Cbor.Text "parent", Cbor.Bytes p) ] | None -> []))

let r_b ~check =
  let local = Identity.of_seed (String.make 32 '\x31') in
  let lp = local.Identity.peer_id in
  let other = Identity.of_seed (String.make 32 '\x32') in
  let store = Store.create () in
  let verify cap included =
    Capability.verify_capability_chain ~local_peer:lp ~store cap included = Capability.Allow
  in
  (* (a) ROOT GRANTER. A root cap whose granter is the LOCAL key, filed as [granter_e]. *)
  let root_by granter_e =
    let cap = cap_token ~granter:granter_e.Model.hash ~grantee:local.Identity.identity_hash () in
    (cap, inc [ granter_e; local.Identity.peer_entity; sign_as local granter_e cap ])
  in
  let cap, i = root_by (peer_entity_as ~key_type:"ed25519" local) in
  check "R-b ANTECEDENT: root granter = local key under key_type ed25519 -> Allow" (verify cap i);
  (* PLANT B1: derive Ed25519 from public_key whatever key_type says (in
     verify_capability_chain's root check). *)
  let cap, i = root_by (peer_entity_as ~key_type:"ed448" local) in
  check "R-b root granter = local key under key_type ed448 -> Deny (no peer_id)" (not (verify cap i));
  (* PLANT B2: read an ABSENT key_type as ed25519 (in Identity.peer_id_of). *)
  let cap, i = root_by (peer_entity_as local) in
  check "R-b root granter with NO key_type -> Deny (no peer_id)" (not (verify cap i));
  (* (a') PER-LINK GRANTER FRAME (§5.5a link_granter_peer). A two-link chain whose
     middle identity X is [other]'s key, filed as [x_e]. PLANT B3: derive Ed25519 in
     link_granter_peer. *)
  let chain_via x_e =
    let root = cap_token ~granter:local.Identity.identity_hash ~grantee:x_e.Model.hash () in
    let child = cap_token ~granter:x_e.Model.hash ~grantee:local.Identity.identity_hash ~parent:root.Model.hash () in
    (child,
     inc [ root; x_e; local.Identity.peer_entity;
           Identity.sign_entity local root; sign_as other x_e child ])
  in
  let child, i = chain_via (peer_entity_as ~key_type:"ed25519" other) in
  check "R-b ANTECEDENT: delegated link through an ed25519 identity -> Allow" (verify child i);
  let child, i = chain_via (peer_entity_as ~key_type:"ed448" other) in
  check "R-b delegated link whose granter is under key_type ed448 -> Deny" (not (verify child i));
  (* (a'') §5.5 M6 MEMBERSHIP. A 2-of-3 quorum whose "local" member is the local key
     filed under ed448: both member signatures verify, so only M6 can refuse it. The
     antecedent (the same quorum with the local member as ed25519) is selftest's
     "multisig 2-of-3 valid quorum -> Allow". PLANT B4: derive Ed25519 in
     verify_multisig_root. *)
  let l448 = peer_entity_as ~key_type:"ed448" local in
  let id3 = Identity.of_seed (String.make 32 '\x33') in
  let ms =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter",
            Cbor.Map
              [ (Cbor.Text "signers",
                 Cbor.Array (List.map (fun h -> Cbor.Bytes h)
                               [ l448.Model.hash; other.Identity.identity_hash; id3.Identity.identity_hash ]));
                (Cbor.Text "threshold", Cbor.Uint 2L) ]);
           (Cbor.Text "grantee", Cbor.Bytes local.Identity.identity_hash);
           (Cbor.Text "grants", Cbor.Array all_grants) ])
  in
  check "R-b multisig: the local member filed under ed448 is not the local peer (M6) -> Deny"
    (not (verify ms (inc [ l448; other.Identity.peer_entity; id3.Identity.peer_entity; local.Identity.peer_entity;
                           sign_as local l448 ms; Identity.sign_entity other ms ])));
  (* (a''') §1.4's grantee-is-local clause. A target-minted credential whose grantee is
     the local key under ed448 relaxes NOTHING. The antecedent is selftest's "PD-2
     CONTRAST" row. PLANT B5: derive Ed25519 in target_minted_presented. *)
  let tcap = cap_token ~granter:other.Identity.identity_hash ~grantee:l448.Model.hash () in
  check "R-b a target-minted credential whose grantee is the local key under ed448 relaxes nothing"
    (not (Capability.target_minted_presented ~local_peer:lp ~target_peer:other.Identity.peer_id ~store tcap
       (inc [ l448; other.Identity.peer_entity; Identity.sign_entity other tcap ])));
  (* (a4) §PR-8's dispatch frame (granter_frame; resolve_granter_peer_id until
     2026-10-11). Unobservable on the wire -- a granter with no peer_id fails the root
     check before check_permission reads the frame -- so it is asserted at the function,
     with its antecedent. Plant B7 (derive Ed25519 here) SURVIVED every row above; this
     pair was added for it. *)
  let frame granter_e =
    Capability.granter_frame ~local_peer:lp
      ~resolve_fn:(fun h -> if String.equal h granter_e.Model.hash then Some granter_e else None)
      (cap_token ~granter:granter_e.Model.hash ~grantee:local.Identity.identity_hash ())
  in
  check "R-b ANTECEDENT: an ed25519 granter's dispatch frame is its derived peer_id"
    (frame (peer_entity_as ~key_type:"ed25519" other) = Some other.Identity.peer_id);
  check "R-b an ed448 granter has no dispatch frame (None -> the request is refused, never the local frame)"
    (frame (peer_entity_as ~key_type:"ed448" other) = None);
  (* (b) a signer under ed448 has no verifier. Re-pointed 2026-10-25 (core proposal C
     DRAFT 2 item 3 removes the last bind of a carried signature,
     [Peer.bind_carried_signatures]; item 7 dispatches the verifier from the signer's
     key_type): the same bytes, by the same key, verify under an ed25519 system/peer and
     not under one claiming ed448 -- this peer has no ed448 verifier. Count unchanged.
     PLANT B6: verify as Ed25519 whatever the key_type. *)
  let verifies signer_e =
    let target = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text "rb") ]) in
    Identity.verify_signature (sign_as other signer_e target) signer_e
  in
  check "R-b ANTECEDENT: an ed25519 signer's signature verifies (verifier from key_type)"
    (verifies (peer_entity_as ~key_type:"ed25519" other));
  check "R-b a signer under key_type ed448 has no verifier here: the same bytes do not verify"
    (not (verifies (peer_entity_as ~key_type:"ed448" other)))

(* ══ Second tranche: R-g, R-i, R-k, R-l, R-j, R-h ══════════════════════════════
   Same discipline as above: every refusal row has a positive antecedent through the
   same call, every check names its PLANT. Every call that could hang -- a socket
   read, a wait on a handler, an outbound EXECUTE -- runs under [bounded], so a
   regression is a named red check, never a hung suite. *)

(* Run [f] on its own thread; [Some (Ok v)] / [Some (Error e)] if it finishes within
   [secs], [None] if it does not (the thread is abandoned -- process exit reaps it). *)
let bounded ~secs f =
  let cell = Atomic.make None in
  let _ : Thread.t = Thread.create (fun () -> Atomic.set cell (Some (try Ok (f ()) with e -> Error e))) () in
  let until = Unix.gettimeofday () +. secs in
  let rec poll () =
    match Atomic.get cell with
    | Some r -> Some r
    | None -> if Unix.gettimeofday () > until then None else (Thread.delay 0.005; poll ())
  in
  poll ()

let bounded_ok ~secs f = match bounded ~secs f with Some (Ok v) -> Some v | _ -> None

(* The SHA-256-form spelling of an Ed25519 identity's peer-id (§1.5: well-formed,
   not canonical -- the canonical Ed25519 form is the identity form). *)
let sha256_form (id : Identity.t) =
  Peer_id.format { Peer_id.key_type = 0x01; hash_type = 0x01; digest = Hash.sha256 id.Identity.public_key }

(* R-g (§5.2 resolve_peer_scope, 0.8.2.29) was DELETED here by R-u of
   SWEEP-RECIPE-0.8.3.20-to-0.8.3.23: 0.8.3.21 withdrew resolve_peer_scope with the
   second spelling it resolved, and five of its twelve rows asserted ALLOW on a
   SHA-256-form `peers` value (an include of X with X stored; an exclude of Y read as
   excluding only Y; the PD-2 grant and its relaxation spelled SHA-256). Their
   successors, now DENY, are R-u's rows (test/m1_sweep23.ml). [peers_grant] stays: R-u
   builds on it. *)

let peers_grant ?(handlers = [ "*" ]) ?(operations = [ "*" ]) ?(resources = [ "*"; "/*/*" ]) ?excl incl =
  Cbor.Map
    [ (Cbor.Text "handlers", scope handlers);
      (Cbor.Text "operations", scope operations);
      (Cbor.Text "resources", scope resources);
      (Cbor.Text "peers",
       Cbor.Map
         ((Cbor.Text "include", text_arr incl)
          :: (match excl with Some e -> [ (Cbor.Text "exclude", text_arr e) ] | None -> []))) ]

(* ── R-i — §4.6 step 3 tests the BINDING, not the FORM (0.8.2.29) ──────────────
   Driven through the connect handler in-process, so the STORED remote id -- the half
   the wire cannot see -- is asserted directly. *)

let handshake_as (signer : Identity.t) ?proof_id auth_id =
  let p = Peer.create ~seed:(String.make 32 '\x90') ~open_grants:false () in
  let conn = Peer.new_conn () in
  let proof_peer_id = Option.value ~default:auth_id proof_id in
  let o = Sess.authenticate ~set:[ ("peer_id", Cbor.Text auth_id) ] ~proof_peer_id p conn signer in
  let st, code = Sess.code_of o in
  (st, code, conn.Peer.remote_peer_id)

(* R-i: a SHA-256-form peer_id never reaches §4.6 step 3 -- 400 unsupported_key_type at
   §4.7 step 7 -- and nothing is canonicalized on acceptance. The responder reads the
   initiator's identity from `authenticate` and its session-proof (0.8.3.26); there is
   no hello from the initiator.
   PLANTS: U1 (accept the SHA-256 form) -> row 1; I3 (test only the key_type) -> row 3. *)
let r_i ~check =
  let me = Identity.of_seed (String.make 32 '\x91') and other = Identity.of_seed (String.make 32 '\x92') in
  let s = sha256_form me in
  check "R-i/R-u a SHA-256-form peer_id at authenticate -> 400 unsupported_key_type, nothing stored"
    (handshake_as me s = (400, "unsupported_key_type", None));
  check "R-i the proof names the SHA-256 form, authenticate the canonical -> 401 authentication_failed (step 1)"
    (let st, c, _ = handshake_as me ~proof_id:s me.Identity.peer_id in (st, c) = (401, "authentication_failed"));
  check "R-i a peer_id for ANOTHER key (identity form) -> 401 identity_mismatch"
    (let st, c, _ = handshake_as me other.Identity.peer_id in (st, c) = (401, "identity_mismatch"));
  check "R-i/R-u a peer_id for ANOTHER key (SHA-256 form) -> 400 unsupported_key_type"
    (let st, c, _ = handshake_as me (sha256_form other) in (st, c) = (400, "unsupported_key_type"));
  check "R-i/R-u authenticate SHA-256 form, proof canonical, same key -> 400 unsupported_key_type (step 7 first)"
    (let st, c, _ = handshake_as me ~proof_id:me.Identity.peer_id s in (st, c) = (400, "unsupported_key_type"));
  check "R-i the proof naming ANOTHER key, authenticate own -> 401 authentication_failed (step 1)"
    (let st, c, _ = handshake_as me ~proof_id:other.Identity.peer_id me.Identity.peer_id in
     (st, c) = (401, "authentication_failed"));
  check "R-i an unparseable authenticate peer_id -> 400 invalid_request (step 4)"
    (let st, c, _ = handshake_as me "0OIl-not-base58" in (st, c) = (400, "invalid_request"))

(* ── R-k — tag policy at ANY nesting depth, tag 55799 a member (§4.7 0.8.2.29;
      ENTITY-CBOR-ENCODING §6.3) — a regression pin: conformant by source read ── *)

(* Replace the ONE occurrence of [find] in [s] with [repl]; [None] if it is not unique. *)
let splice s find repl =
  let n = String.length find and occ = ref [] in
  for i = 0 to String.length s - n do
    if String.sub s i n = find then occ := i :: !occ
  done;
  match !occ with
  | [ i ] -> Some (String.sub s 0 i ^ repl ^ String.sub s (i + n) (String.length s - i - n))
  | _ -> None

let r_k ~check =
  let refused_as_tag = function
    | None -> false
    | Some frame -> (
        match Wire.envelope_of_frame frame with
        | _ -> false
        | exception e -> Wire.pre_admission_refusal e = (400, "non_canonical_ecf"))
  in
  let marker = "R-K-DEEP-MARKER" in
  let inner =
    Model.make ~typ:"primitive/any"
      (Cbor.Map [ (Cbor.Text "a", Cbor.Map [ (Cbor.Text "b", Cbor.Map [ (Cbor.Text "c", Cbor.Text marker) ]) ]) ])
  in
  let root = Model.make ~typ:"system/protocol/execute" (Cbor.Map [ (Cbor.Text "request_id", Cbor.Text "rk1") ]) in
  let f1 = Wire.frame_of_envelope { Model.root; included = inc [ inner ] } in
  let enc = Cbor.encode (Cbor.Text marker) in
  (* PLANT K1: reject tags at depth 0 only (in Cbor.decode). *)
  check "R-k tag 0 three deep inside an INCLUDED entity's data -> 400 non_canonical_ecf"
    (refused_as_tag (splice f1 enc ("\xc0" ^ enc)));
  let data = Cbor.Map [ (Cbor.Text "r-k-55799", Cbor.Uint 1L) ] in
  let root2 = Model.make ~typ:"system/protocol/execute" data in
  let f2 = Wire.frame_of_envelope { Model.root = root2; included = [] } in
  let enc2 = Cbor.encode data in
  (* PLANT K2: treat tag 55799 (self-describe) as transparent. *)
  check "R-k tag 55799 wrapping a ROOT's data -> 400 non_canonical_ecf"
    (refused_as_tag (splice f2 enc2 ("\xd9\xd9\xf7" ^ enc2)));
  (* Antecedent: the same frames UNTAGGED decode -- the splice is what refuses. *)
  check "R-k ANTECEDENT: both frames decode untagged"
    ((match Wire.envelope_of_frame f1 with _ -> true | exception _ -> false)
     && (match Wire.envelope_of_frame f2 with _ -> true | exception _ -> false))

(* ── R-l — 501 is reachable only AFTER check_permission (§6.5 0.8.2.30): "a
      confidentiality property and not a preference". Through [Peer.dispatch]. ── *)

let r_l ~check =
  let p = rd_peer () in
  (* PLANT L1: test operation existence (501) before check_permission in dispatch. *)
  check "R-l an op system/tree does not implement, OUTSIDE the caller's grant -> 403 capability_denied"
    (drive p ~handlers:[ "system/tree" ] ~ops:[ "get" ] "system/tree" "frobnicate" = (403, "capability_denied"));
  check "R-l ANTECEDENT: the same op INSIDE the grant reaches the handler -> 501 unsupported_operation"
    (drive p ~handlers:[ "system/tree" ] ~ops:[ "frobnicate" ] "system/tree" "frobnicate"
     = (501, "unsupported_operation"))

(* ── R-j — §4.11 (0.8.2.29): where the close is a choice, it is BOUNDED by what is
      in flight. Driven on a real socketpair through [Transport.read_loop]. ──────
   Not driven: the TRUNCATED arm, which is unchanged and still always closes. *)

let zero33 = String.make 33 '\000'
(* The WIRE bytes of an EXECUTE: the 4-byte big-endian length prefix and the CBOR
   payload ([Wire.frame_of_envelope] is the payload alone). *)
let exec_frame rid =
  let payload =
    Wire.frame_of_envelope
      { Model.root =
          Wire.make_execute ~request_id:rid ~uri:"system/validate/echo" ~operation:"echo"
            ~params:Wire.empty_params ~author:zero33 ();
        included = [] }
  in
  let n = String.length payload in
  String.init 4 (fun i -> Char.chr ((n lsr (8 * (3 - i))) land 0xff)) ^ payload

(* A served connection whose handler for request_id "slow" blocks until released.
   Returns (client fd, io, started, release). *)
let rj_serve () =
  let b, a = Sess.pair () in
  let io = Transport.make_io a in
  let started = Atomic.make false and release = Atomic.make false in
  let on_execute (env : Model.envelope) =
    let rid = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
    if rid = "slow" then begin
      Atomic.set started true;
      let until = Unix.gettimeofday () +. 10. in
      while not (Atomic.get release) && Unix.gettimeofday () < until do Thread.delay 0.005 done
    end;
    let resp = Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params in
    Transport.write_framed io { Model.root = resp; included = [] }
  in
  let _ : Thread.t =
    Thread.create
      (fun () ->
        Transport.finish io (Transport.read_loop io ~on_execute))
      ()
  in
  (b, io, started, release)

(* Raw frame-stream bytes, sent as DATA on the client's session. *)
let write_all (c : Session.t) s = Session.send_data c s
let oversize_prefix = "\x01\x00\x00\x01"   (* 16 MiB + 1: one byte over Wire.max_frame *)

(* Read frames off [fd] until [stop] holds for one or the stream ends; the list of
   (request_id, status) seen, and whether the stream ended. *)
let read_until (c : Session.t) stop =
  let rec go acc =
    match Session.read_frame c with
    | exception _ -> (List.rev acc, true)
    | `Close | `Oversize _ -> (List.rev acc, true)
    | `Frame payload ->
        let env = Wire.envelope_of_frame payload in
        let rid = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
        let st = Option.value ~default:0L (Model.uint_field env.Model.root "status") in
        let acc = (rid, Int64.to_int st) :: acc in
        if stop (rid, Int64.to_int st) then (List.rev acc, false) else go acc
  in
  go []

let wait_for ~secs f =
  let until = Unix.gettimeofday () +. secs in
  let rec go () = f () || (Unix.gettimeofday () < until && (Thread.delay 0.005; go ())) in
  go ()

let r_j ~check =
  (* A peer's write to a socket the other side closed must be an EPIPE, not a
     process-killing SIGPIPE -- the plants below provoke exactly that. *)
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  (* (1) PLANT J1: restore the unconditional close after the 413 (drop the drain arm). *)
  let b, _io, started, release = rj_serve () in
  let ok =
    bounded_ok ~secs:20. (fun () ->
      write_all b (exec_frame "slow");
      if not (wait_for ~secs:5. (fun () -> Atomic.get started)) then failwith "slow never started";
      (* The 413 is written BEFORE the drain, so read it first; then the body. *)
      write_all b oversize_prefix;
      let first, _ = read_until b (fun _ -> true) in
      (try
         let chunk = String.make 65536 '\000' in
         let left = ref (16 * 1024 * 1024 + 1) in
         while !left > 0 do
           let n = min !left 65536 in
           Session.send_data b (String.sub chunk 0 n);
           left := !left - n
         done
       with _ -> ());
      Atomic.set release true;
      let got_slow, _ = read_until b (fun (rid, _) -> rid = "slow") in
      write_all b (exec_frame "next");
      let got_next, _ = read_until b (fun (rid, _) -> rid = "next") in
      (first, got_slow, got_next))
  in
  check "R-j an oversize frame with a request IN FLIGHT: 413, the in-flight request answered, connection keeps serving"
    (match ok with
     | Some ([ ("", 413) ], slow, next) -> List.mem ("slow", 200) slow && List.mem ("next", 200) next
     | _ -> false);
  (Session.close_transport b);
  (* (2) and (3) REWRITTEN 2026-12-09 (core §4.10(a) / §4.11, SUITE §7 (f) arm (c), driven at
     0.8.4.13 by oracle d5f4d5cb's session_layer/core_preadmission_multiplex_inflight_survives):
     on an established session the declared body is skipped and the session CONTINUES, idle
     or not -- "Continuing is therefore the only disposition that is conformant on every
     connection". They asserted the opposite: (2) "an oversize prefix on an IDLE connection
     -> 413, then the connection closes"; (3) "after its request is answered the connection
     is idle again (counter back to 0) -> oversize closes". The closing arm was what the
     oracle met: a request the caller still awaited was already answered here, so the count
     read idle and the session ended under it.
     PLANT P-OV (the idle close restored: close when [inflight_count] is 0) -> (2) and (3)
     red; (1) stays green. *)
  let body b =
    (try
       let chunk = String.make 65536 '\000' in
       let left = ref (16 * 1024 * 1024 + 1) in
       while !left > 0 do
         let n = min !left 65536 in
         Session.send_data b (String.sub chunk 0 n);
         left := !left - n
       done
     with _ -> ())
  in
  let b, _, _, _ = rj_serve () in
  check "R-j an oversize frame on an IDLE established connection -> 413, its body skipped, the connection keeps serving"
    (bounded_ok ~secs:20. (fun () ->
       write_all b oversize_prefix;
       let first, ended = read_until b (fun _ -> true) in
       body b;
       write_all b (exec_frame "next");
       (first, ended, read_until b (fun (rid, _) -> rid = "next")))
     = Some ([ ("", 413) ], false, ([ ("next", 200) ], false)));
  (Session.close_transport b);
  (* (3) a request answered just before the oversize frame: the in-flight count is back to
     0, and the session still continues. *)
  let b, io, _, _ = rj_serve () in
  check "R-j after its request is answered (counter back to 0) an oversize frame -> 413, skipped, the connection keeps serving"
    (bounded_ok ~secs:20. (fun () ->
       write_all b (exec_frame "quick");
       let got, _ = read_until b (fun (rid, _) -> rid = "quick") in
       let idle = wait_for ~secs:2. (fun () -> Transport.inflight_count io = 0) in
       write_all b oversize_prefix;
       let first, _ = read_until b (fun _ -> true) in
       body b;
       write_all b (exec_frame "after");
       (got, idle, first, read_until b (fun (rid, _) -> rid = "after")))
     = Some ([ ("quick", 200) ], true, [ ("", 413) ], ([ ("after", 200) ], false)));
  (Session.close_transport b)

(* ── R-h — deadline_ms on dispatch-outbound, at the REQUEST layer
      (GUIDE-CONFORMANCE §7a.1b; core §6.11(c)) ───────────────────────────────
   Two layers: the transport's per-call timer ([Transport.outbound_within]) over a
   socketpair, and the handler's validation + mapping. *)

let rh_request rid =
  { Model.root =
      Wire.make_execute ~request_id:rid ~uri:"system/validate/echo" ~operation:"echo"
        ~params:Wire.empty_params ~author:zero33 ();
    included = [] }

(* An io over one end of a socketpair with its read loop running; [remote] plays the
   other end: it is handed each request_id it receives and the fd to answer on. *)
(* Since the fold (§3.3 on every binding) the other end SIGNS and NAMES its answer, as
   [rh_signer]; the caller verifies it under that peer's key. Until then [answer] wrote an
   unsigned response, which the caller now discards. *)
let rh_signer = lazy (Peer.create ~seed:(String.make 32 '\x5d') ~open_grants:false ())

let rh_pipe remote =
  let a, b = Sess.pair () in
  let io = Transport.make_io a in
  io.Transport.remote_of <- (fun () -> Some (Lazy.force rh_signer).Peer.identity.Identity.peer_entity);
  let _ : Thread.t = Thread.create (fun () -> ignore (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
  let _ : Thread.t =
    Thread.create
      (fun () ->
        let rec go () =
          match Session.read_frame b with
          | exception _ -> ()
          | `Close | `Oversize _ -> ()
          | `Frame payload ->
              (match Wire.envelope_of_frame payload with
               | env -> remote (Option.value ~default:"" (Model.text_field env.Model.root "request_id")) (b, env)
               | exception _ -> ());
              go ()
        in
        go ())
      ()
  in
  let close () = Transport.close_io io; Session.close_transport a; Session.close_transport b in
  (io, close)

let answer ((b : Session.t), (req : Model.envelope)) rid =
  Session.write_frame b
    (Wire.frame_of_envelope
       (Peer.sign_response (Lazy.force rh_signer) ~request:(Model.envelope_name req)
          { Model.root = Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params; included = [] }))

let pending_count (io : Transport.io) =
  Mutex.lock io.Transport.pending_mutex;
  let n = List.length io.Transport.pending in
  Mutex.unlock io.Transport.pending_mutex;
  n

let r_h ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  (* (1) the anti-vacuity control: a target that never answers times out NEAR d.
     PLANT H1: ignore the deadline (wait as [outbound] does) -- the call hangs and the
     bound fails it. *)
  let io, close = rh_pipe (fun _ _ -> ()) in
  let t0 = Unix.gettimeofday () in
  let r = bounded_ok ~secs:3. (fun () -> Transport.outbound_within io (rh_request "rh-1") ~deadline_s:0.15) in
  let el = Unix.gettimeofday () -. t0 in
  check "R-h a 150ms deadline to a silent target expires near 150ms as a timeout"
    (r = Some `Timeout && el >= 0.15 && el < 1.15);
  (* PLANT H2: leave the pending entry in place on expiry. *)
  check "R-h an expired request leaves no pending entry (a late reply is not mis-routed)"
    (pending_count io = 0);
  close ();
  (* (2) THE DISCRIMINATOR: two staggered deadlines on ONE connection, the second
     answered BETWEEN them (at ~400ms; deadlines 250ms and 2s). PLANT H3: a
     connection-wide deadline (SO_RCVTIMEO on the shared socket, or one timer per
     connection) -- the first then does not expire on its own, or takes the second
     down with it. *)
  let io, close =
    rh_pipe (fun rid fd -> if rid = "rh-late" then (Thread.delay 0.38; answer fd rid))
  in
  let short = Atomic.make None and late = Atomic.make None in
  let _ : Thread.t =
    Thread.create (fun () -> Atomic.set short (Some (Transport.outbound_within io (rh_request "rh-short") ~deadline_s:0.25))) ()
  in
  Thread.delay 0.02;
  let _ : Thread.t =
    Thread.create (fun () -> Atomic.set late (Some (Transport.outbound_within io (rh_request "rh-late") ~deadline_s:2.0))) ()
  in
  let both = wait_for ~secs:4. (fun () -> Atomic.get short <> None && Atomic.get late <> None) in
  check "R-h two staggered deadlines on one connection resolve independently (first expires, second answered)"
    (both
     && Atomic.get short = Some `Timeout
     && (match Atomic.get late with Some (`Reply _) -> true | _ -> false));
  close ();
  (* (3) a late reply to an expired request is dropped, and the connection still
     serves the next request. *)
  let io, close =
    rh_pipe (fun rid fd -> if rid = "rh-gone" then (Thread.delay 0.15; answer fd rid) else answer fd rid)
  in
  check "R-h a late reply to an expired request is dropped; the next request on the connection is answered"
    (bounded_ok ~secs:4. (fun () ->
       let first = Transport.outbound_within io (rh_request "rh-gone") ~deadline_s:0.05 in
       Thread.delay 0.25;
       let second = Transport.outbound_within io (rh_request "rh-next") ~deadline_s:2.0 in
       (first, (match second with `Reply e -> Model.text_field e.Model.root "request_id" | _ -> None)))
     = Some (`Timeout, Some "rh-next")
     && pending_count io = 0);
  close ();
  (* ── the handler layer: validation, the value reaching the seam, expiry ── *)
  let cp = Peer.create ~seed ~open_grants:false ~conformance:true () in
  let seen = ref None and plain_used = ref false in
  let call ?(expire = false) deadline =
    seen := None;
    plain_used := false;
    let conn = Peer.new_conn () in
    conn.Peer.outbound <-
      Some (fun _ -> plain_used := true;
                     Some { Model.root = Wire.make_response ~request_id:"x" ~status:200 ~result:Wire.empty_params; included = [] });
    conn.Peer.outbound_within <-
      Some (fun _ d -> seen := Some d;
                       if expire then `Timeout
                       else `Reply { Model.root = Wire.make_response ~request_id:"x" ~status:200 ~result:Wire.empty_params; included = [] });
    let params =
      Model.make ~typ:"primitive/any"
        (Cbor.Map
           ([ (Cbor.Text "target", Cbor.Text "system/validate/echo");
              (Cbor.Text "operation", Cbor.Text "echo");
              (Cbor.Text "value", Cbor.Map [ (Cbor.Text "x", Cbor.Uint 1L) ]) ]
            @ match deadline with Some d -> [ (Cbor.Text "deadline_ms", d) ] | None -> []))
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
  let refused d = call (Some d) = (400, "invalid_params") && !seen = None && not !plain_used in
  check "R-h deadline_ms 0 -> 400 invalid_params, nothing sent" (refused (Cbor.Uint 0L));
  check "R-h deadline_ms non-integer (text, negative) -> 400 invalid_params, nothing sent"
    (refused (Cbor.Text "250") && refused (Cbor.Nint 0L));
  (* PLANT H4: clamp an over-ceiling value to the ceiling instead of refusing it. *)
  check "R-h deadline_ms above the 10-minute ceiling -> 400 invalid_params, never clamped"
    (refused (Cbor.Uint 600_001L));
  check "R-h ANTECEDENT: deadline_ms AT the ceiling is honoured as given"
    (call (Some (Cbor.Uint 600_000L)) = (200, "") && !seen = Some 600.0);
  (* PLANT H5: ignore deadline_ms (send through the plain seam). *)
  check "R-h deadline_ms 250 reaches the seam unchanged (0.25s, the deadline seam)"
    (call (Some (Cbor.Uint 250L)) = (200, "") && !seen = Some 0.25 && not !plain_used);
  check "R-h ANTECEDENT: absent deadline_ms -> today's behaviour (the plain seam)"
    (call None = (200, "") && !plain_used && !seen = None);
  (* PLANT H6: map expiry to the no-seam code (503 service_unavailable since X-10). *)
  check "R-h expiry surfaces as 503 recv_timeout"
    (call ~expire:true (Some (Cbor.Uint 250L)) = (503, "recv_timeout"))

(* SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 R-S1 -- a peer survives a client that hangs up
   while it still owes a frame. Not a spec rule; a crash. SIGPIPE is put back to its
   DEFAULT first: r_j above sets it to ignore for the whole process, which is exactly
   how a suite stops being able to see this. Under the default, a write path that does
   not neutralize the signal kills this executable, and the floor check fails with it.
   PLANT S1: delete the [no_sigpipe ()] call in [Session.write_raw], the one write
   path every session byte takes. *)
let r_s1 ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_default;
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  Unix.close b;
  let epipe () =
    match Session.write_raw a "\xa0" with
    | () -> false
    | exception Unix.Unix_error (Unix.EPIPE, _, _) -> true
  in
  let first = epipe () in
  let second = epipe () in
  Unix.close a;
  check "R-S1 a write to a hung-up client is EPIPE and the host survives"
    (first || second)

(* R-T (SWEEP-RECIPE-0.8.3.13-to-0.8.3.19, §5.2 canonical_peer_id on the TARGET,
   0.8.3.20) was DELETED here by R-u of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23: 0.8.3.21
   withdrew canonical_peer_id. Its 14 rows: case 6 (include [X identity], target X
   SHA-256 -> ALLOW) and case 5's antecedent (include *, a stored key's SHA-256 handle
   -> ALLOW) asserted withdrawn behaviour and now DENY (R-u case 4 and case 2'); cases
   1-3 and 5 still DENY, now for the target's FORM; case 4 (target Z canonical ->
   ALLOW) is R-u's case 3'. All are re-asserted in test/m1_sweep23.ml. *)

(* ── R-f′ — §4.7's TOTAL refusal order for `authenticate` (0.8.3.26) ──────────
   One single-failure input per step, one double failure per adjacent pair (the FIRST
   step answers), §4.6 steps 1-3 after §4.7 step 7. Driven through the connect handler
   in-process against the conn's binding.
   PLANTS (each planted in a scratch copy and seen to redden the named rows):
     F1 unknown connect op back to 400 invalid_request   -> "unknown op ... 501" (4)
     F2 authenticate: structure before state             -> "state before structure"
     F3 hash_formats before protocols (swap 5/6)         -> "5+6"
     F4 key types before hash_formats (swap 6/7)         -> "6+7" (both rows)
     F5 protocols before structure (swap 4/5)            -> "4+5"
     F8 the session proof before the key types           -> "7+1" *)

let rf_unallocated_pid =
  Peer_id.format { Peer_id.key_type = 0x7f; hash_type = 0x00; digest = String.make 32 '\000' }

let r_f ~check =
  let me = Identity.of_seed (String.make 32 '\xa1') and other = Identity.of_seed (String.make 32 '\xa2') in
  let p = Peer.create ~seed:(String.make 32 '\xa0') ~open_grants:false () in
  let auth ?conn ?set ?drop ?role ?proof_peer_id ?sign ?binding () =
    let conn = match conn with Some c -> c | None -> Peer.new_conn () in
    Sess.code_of (Sess.authenticate ?set ?drop ?role ?proof_peer_id ?sign ?binding p conn me)
  in
  let raw ?(conn = Peer.new_conn ()) ?op () =
    let params = Sess.auth_params me in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map
           ((match op with Some o -> [ (Cbor.Text "operation", o) ] | None -> [])
            @ [ (Cbor.Text "params", Model.to_cbor params) ]))
    in
    Sess.code_of (Peer.connect_handler p conn exec ~included:(Sess.proof_inc me ~declared:params ~binding:conn.Peer.binding))
  in
  let established () = let c = Peer.new_conn () in (auth ~conn:c () = (200, ""), c) in
  (* Step 2, in every state, including a ping (no keepalive here; NETWORK 1.14) and the
     retired hello request. PLANT F1. *)
  check "R-f′ unknown op on a fresh session -> 501 unsupported_operation"
    (raw ~op:(Cbor.Text "frobnicate") () = (501, "unsupported_operation"));
  check "R-f′ unknown op `ping` -> 501 unsupported_operation"
    (raw ~op:(Cbor.Text "ping") () = (501, "unsupported_operation"));
  check "R-f′ the retired `hello` request -> 501 unsupported_operation"
    (raw ~op:(Cbor.Text "hello") () = (501, "unsupported_operation"));
  check "R-f′ unknown op on an established session -> 501 unsupported_operation"
    (let ok, conn = established () in ok && raw ~conn ~op:(Cbor.Text "frobnicate") () = (501, "unsupported_operation"));
  (* Step 4 for an absent / non-text operation name -- not step 2. *)
  check "R-f′ operation absent -> 400 invalid_request" (raw () = (400, "invalid_request"));
  check "R-f′ operation not a text string -> 400 invalid_request" (raw ~op:(Cbor.Uint 7L) () = (400, "invalid_request"));
  (* Step 3: parameters are not evaluated (3+4). PLANT F2. *)
  check "R-f′ state before structure: authenticate on established, protocols absent -> 409 connection_already_established"
    (let ok, conn = established () in ok && auth ~conn ~drop:[ "protocols" ] () = (409, "connection_already_established"));
  (* Step 4 single failures. *)
  List.iter
    (fun (what, set, drop) ->
      check ("R-f′ authenticate structure: " ^ what ^ " -> 400 invalid_request")
        (auth ~set ~drop () = (400, "invalid_request")))
    [ ("protocols absent", [], [ "protocols" ]);
      ("protocols empty", [ ("protocols", text_arr []) ], []);
      ("protocols not an array", [ ("protocols", Cbor.Text "entity-core/1.0") ], []);
      ("peer_id absent", [], [ "peer_id" ]);
      ("public_key absent", [], [ "public_key" ]);
      ("key_type absent", [], [ "key_type" ]);
      ("timestamp absent", [], [ "timestamp" ]);
      ("timestamp not an unsigned integer", [ ("timestamp", Cbor.Text "now") ], []);
      ("peer_id undecodable", [ ("peer_id", Cbor.Text "0OIl") ], []);
      ("hash_formats not a text array", [ ("hash_formats", Cbor.Text "ecfv1-sha256") ], []);
      ("grant not a system/capability/grant", [ ("grant", Cbor.Text "x") ], []);
      (* NTS §2.8: `grant` names a type, not core/entity -- a bare record {token}. An entity
         envelope wrapping one has no `token` and is not of the declared type. *)
      ( "grant as an entity envelope",
        [ ( "grant",
            Model.to_cbor
              (Model.make ~typ:"system/capability/grant"
                 (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes ("\x00" ^ String.make 32 '\x11')) ])) ) ],
        [] );
      ("grant with no token", [ ("grant", Cbor.Map []) ], []);
      ("grant.token not a system/hash", [ ("grant", Cbor.Map [ (Cbor.Text "token", Cbor.Bytes "\x00\x01") ]) ], []) ];
  check "R-f′ authenticate.grant as the bare record {token} (NTS §2.8) -> 200"
    (fst (auth ~set:[ ("grant", Cbor.Map [ (Cbor.Text "token", Cbor.Bytes ("\x00" ^ String.make 32 '\x11')) ]) ] ())
     = 200);
  (* A peer_id that DECODES and names an unallocated key type is step 7, not 4. *)
  check "R-f′ peer_id naming an unallocated key type -> 400 unsupported_key_type (step 7, not structure)"
    (auth ~set:[ ("peer_id", Cbor.Text rf_unallocated_pid) ] () = (400, "unsupported_key_type"));
  (* Steps 5, 6, 7 single failures. *)
  check "R-f′ protocols disjoint -> 400 incompatible_protocol"
    (auth ~set:[ ("protocols", text_arr [ "entity-core/9" ]) ] () = (400, "incompatible_protocol"));
  check "R-f′ hash_formats disjoint -> 400 incompatible_hash_format"
    (auth ~set:[ ("hash_formats", text_arr [ "x" ]) ] () = (400, "incompatible_hash_format"));
  check "R-f′ key_types excludes ours -> 400 unsupported_key_type"
    (auth ~set:[ ("key_types", text_arr [ "x" ]) ] () = (400, "unsupported_key_type"));
  check "R-f′ key_type not one this peer verifies -> 400 unsupported_key_type"
    (auth ~set:[ ("key_type", Cbor.Text "ed448") ] () = (400, "unsupported_key_type"));
  (* Adjacent doubles: the FIRST step answers. PLANTS F5, F3, F4. *)
  check "R-f′ 4+5: peer_id absent AND protocols disjoint -> 400 invalid_request"
    (auth ~set:[ ("protocols", text_arr [ "entity-core/9" ]) ] ~drop:[ "peer_id" ] () = (400, "invalid_request"));
  check "R-f′ 5+6: protocols AND hash_formats disjoint -> 400 incompatible_protocol"
    (auth ~set:[ ("protocols", text_arr [ "entity-core/9" ]); ("hash_formats", text_arr [ "x" ]) ] ()
     = (400, "incompatible_protocol"));
  check "R-f′ 6+7: hash_formats disjoint AND key_types excludes ours -> 400 incompatible_hash_format"
    (auth ~set:[ ("hash_formats", text_arr [ "x" ]); ("key_types", text_arr [ "x" ]) ] ()
     = (400, "incompatible_hash_format"));
  check "R-f′ 6+7: hash_formats disjoint AND peer_id key type unallocated -> 400 incompatible_hash_format"
    (auth ~set:[ ("hash_formats", text_arr [ "x" ]); ("peer_id", Cbor.Text rf_unallocated_pid) ] ()
     = (400, "incompatible_hash_format"));
  (* §4.6 steps 1-3 follow §4.7 step 7. PLANT F8. *)
  check "R-f′ 7+1: key_types excludes ours AND the proof's binding is another session's -> 400 unsupported_key_type"
    (auth ~set:[ ("key_types", text_arr [ "x" ]) ] ~binding:(String.make 32 'x') () = (400, "unsupported_key_type"));
  (* Step 1, session binding; step 2, proof of possession; step 3 identity. *)
  check "R-f′ step 1: the proof's binding is another session's -> 401 authentication_failed"
    (auth ~binding:(String.make 32 'x') () = (401, "authentication_failed"));
  check "R-f′ step 1: the proof's role is responder (a reflected proof) -> 401 authentication_failed"
    (auth ~role:"responder" () = (401, "authentication_failed"));
  check "R-f′ step 1: the proof names another peer -> 401 authentication_failed"
    (auth ~proof_peer_id:other.Identity.peer_id () = (401, "authentication_failed"));
  check "R-f′ step 1: no session-proof in included -> 401 authentication_failed"
    (Sess.code_of
       (Peer.connect_handler p (Peer.new_conn ()) (Sess.connect_exec "authenticate" (Sess.auth_params me))
          ~included:[ (me.Identity.identity_hash, me.Identity.peer_entity) ])
     = (401, "authentication_failed"));
  check "R-f′ step 1: two session-proofs in included -> 401 authentication_failed"
    (let conn = Peer.new_conn () in
     let extra = Peer.session_proof ~role:"initiator" ~peer_id:me.Identity.peer_id ~binding:(String.make 32 'y') () in
     let params = Sess.auth_params me in
     Sess.code_of
       (Peer.connect_handler p conn (Sess.connect_exec "authenticate" params)
          ~included:(Sess.proof_inc me ~declared:params ~binding:conn.Peer.binding @ [ (extra.Model.hash, extra) ]))
     = (401, "authentication_failed"));
  check "R-f′ step 2: an unsigned proof -> 401 authentication_failed"
    (auth ~sign:false () = (401, "authentication_failed"));
  check "R-f′ 2+3: unsigned AND the peer_id names another key -> 401 authentication_failed"
    (auth ~sign:false ~set:[ ("peer_id", Cbor.Text other.Identity.peer_id) ] ~proof_peer_id:other.Identity.peer_id ()
     = (401, "authentication_failed"));
  (* ── R-m (0.8.3.16): a peer_id's code is its key_type AND its hash_type; §1.5
     allocates hash_type 0x00 and 0x01 only -- a key-type fact, §4.7 step 7, ahead of
     the proof. PLANTS: M1 accept any hash_type that parses; M3's successor X6p
     (restore the length test in decode_peer_id). *)
  let ht7f = Peer_id.format { Peer_id.key_type = 0x01; hash_type = 0x7f; digest = me.Identity.public_key } in
  check "R-m signed authenticate, peer_id hash_type 0x7f -> 400 unsupported_key_type (step 7)"
    (auth ~set:[ ("peer_id", Cbor.Text ht7f) ] () = (400, "unsupported_key_type"));
  check "R-m UNSIGNED authenticate, peer_id hash_type 0x7f -> 400 unsupported_key_type (step 7 before the proof)"
    (auth ~sign:false ~set:[ ("peer_id", Cbor.Text ht7f) ] () = (400, "unsupported_key_type"));
  check "R-m peer_id with a 31-byte identity digest -> 400 unsupported_key_type (decodes; step 7, X-6)"
    (let short = Peer_id.format { Peer_id.key_type = 0x01; hash_type = 0x00; digest = String.make 31 '\x07' } in
     auth ~set:[ ("peer_id", Cbor.Text short) ] () = (400, "unsupported_key_type"))

(* ── R-n, R-o, R-l′ (SWEEP-RECIPE-0.8.3.13-to-0.8.3.19) ─────────────────────────
   R-n (0.8.3.17) is an AUDIT: §6.3 check_path_permission over a null or
   non-capability authority iterates no grants and DENIES, and tree get runs
   check_caller_path before it resolves the path. No code changed; these pin it.
     PLANT N1 a null authority covers everything      -> "R-n null authority"
     PLANT N2 resolve existence before the caller check -> "R-n no existence oracle"
   R-o (0.8.3.18): §6.5 ingestion skips the envelope's OWN signature (target = the
   root's content_hash). SUPERSEDED 2026-10-11 (D8, post-0.8.3.25 S-10 "carrying
   persists nothing", kept by revision 11): envelope ingestion is deleted, so NO carried
   signature is stored or bound -- the row now asserts that, on a served request. The
   one remaining bind of a carried signature is a put's own entity's (test/m1_rev11.ml
   D8). PLANT O1 bind every carried signature -> "R-o".
   R-l′: the row R-l never listed -- an uncovered caller at a bodiless handler with a
   VALID own grant is 403 capability_denied, never 501. An independent early-501 plant
   SURVIVED here without it. PLANT L1 501 for a bodiless handler before
   check_permission -> "R-l′". *)

let r_nol ~check =
  (* R-n (a): a null authority, and one that is not a capability, DENY -- and a real
     grant over the same path ALLOWS, so the denial is the authority's. *)
  let lp = (Peer.create ~seed ~open_grants:false ()).Peer.local_peer in
  let pat = "/" ^ lp ^ "/system/tree" and path = "/" ^ lp ^ "/app/a/x" in
  let cpp token = Capability.check_path_permission ~local_peer:lp ~operation:"get" ~path ~token ~handler_pattern:pat in
  check "R-n null authority and a non-capability authority DENY; a covering grant ALLOWS (antecedent)"
    (not (cpp (Model.make ~typ:"primitive/any" Cbor.Null))
     (* a COVERING grants array, so only the type can refuse it (PLANT N1b) *)
     && not (cpp (Model.make ~typ:"primitive/any"
                    (Cbor.Map [ (Cbor.Text "grants",
                                 Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/a/*" ] ]) ])))
     && cpp (token_of [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/a/*" ] ]));
  (* R-n (b): same caller, no authority over app/a/: an EXISTING path and an ABSENT
     one answer byte-identical (status, code), and that answer is the 403. *)
  let f = new_ra [ "app/c/*" ] in
  let sc (o : Peer.outcome) = (o.Peer.status, Model.text_field o.Peer.result "code") in
  check "R-n no existence oracle: uncovered existing and absent paths -> identical 403 capability_denied"
    (let present = sc (tree f "get" "app/a/x") and absent = sc (tree f "get" "app/a/never-bound") in
     present = absent && present = (403, Some "capability_denied"));
  (* R-o, re-pointed 2026-10-11 (D8, "carrying persists nothing"): one real request
     carrying its own signature AND a capability's signature -- NEITHER is stored or
     bound. (Until D8 the capability signature was bound by envelope ingestion.) *)
  let p = Peer.create ~seed ~open_grants:false ~conformance:true () in
  let me = caller in
  let conn = establish p me in
  let cap, capsig =
    Peer.mint_token p ~grantee_hash:me.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "*" ] ] ()
  in
  let exec =
    Wire.make_execute ~request_id:"ro" ~uri:"system/validate/echo" ~operation:"echo" ~params:Wire.empty_params
      ~author:me.Identity.identity_hash ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let cap_tok = token_of [] in
  let own = Identity.sign_entity me exec and cap_sig = Identity.sign_entity me cap_tok in
  let served =
    match Peer.dispatch p conn
            { Model.root = exec; included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; me.Identity.peer_entity; own; cap_sig ] } with
    | Some env -> Model.uint_field env.Model.root "status" = Some 200L
    | None -> false
  in
  let slot (target : Model.entity) = "/" ^ me.Identity.peer_id ^ "/system/signature/" ^ Model.hex target.Model.hash in
  check "R-o (D8) a served request: neither its own signature nor a carried capability signature is stored or bound"
    (served
     && Store.get_at p.Peer.store ~path:(slot exec) = None && Store.get_by_hash p.Peer.store own.Model.hash = None
     && Store.get_at p.Peer.store ~path:(slot cap_tok) = None && Store.get_by_hash p.Peer.store cap_sig.Model.hash = None);
  (* R-l′: R-d row 7a is the covered antecedent (same handler shape -> 501). *)
  let p = rd_peer () in
  (* RE-POINTED 2026-12-07 (our drift 3): "a valid own grant" is a declared internal_scope;
     the peer's own compiled no-scope register writes no grant. *)
  ignore (register_demo p "app/rd/nobody" [ (Cbor.Text "internal_scope", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/rd/*" ] ]) ]);
  check "R-l′ uncovered caller at a bodiless handler with a valid own grant -> 403 capability_denied, never 501"
    (drive p ~handlers:[ "app/rd/*" ] ~ops:[ "other" ] "app/rd/nobody" "compute" = (403, "capability_denied"))

(* §6.11(b): concurrent outbound request_ids on one connection are distinct. 32
   threads x 500. PLANT C1 (put back the increment-then-read) is EXPECTED TO SURVIVE
   on this runtime (OCaml 5.2 systhreads, one domain, no poll point between the two
   statements). The row pins the property, and the hardening is for a multi-domain
   future. *)
let r_outid ~check =
  let conn = Peer.new_conn () in
  let m = Mutex.create () and all = ref [] in
  let worker () =
    let local = List.init 500 (fun _ -> Peer.next_out_request_id conn) in
    Mutex.lock m; all := local @ !all; Mutex.unlock m
  in
  List.iter Thread.join (List.init 32 (fun _ -> Thread.create worker ()));
  let sorted = List.sort_uniq compare !all in
  check "§6.11(b) 32 threads x 500 concurrent outbound request_ids are all distinct"
    (List.length !all = 16000 && List.length sorted = 16000)
