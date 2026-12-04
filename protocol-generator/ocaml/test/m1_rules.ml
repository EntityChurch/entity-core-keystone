(* SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 (tier M1) — the local gate for R-c, R-a, R-d,
   R-e and R-b on this peer.

   NO ORACLE CHECK SEES ANY OF THIS: the pinned oracle implements no 0.8.3.x rule.
   These checks are the gate. Every refusal row has a POSITIVE ANTECEDENT through the
   same call, and every check names the PLANT that must turn it red (each was planted
   in a scratch copy and seen to redden; see the sweep report). Called from
   selftest.ml, which counts every check against its floor. *)

open Entitycore_codec

let text_arr l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)
let scope incl = Cbor.Map [ (Cbor.Text "include", text_arr incl) ]
let grant ~handlers ~operations ~resources =
  Cbor.Map
    [ (Cbor.Text "handlers", scope handlers);
      (Cbor.Text "operations", scope operations);
      (Cbor.Text "resources", scope resources) ]
let token_of grants =
  Model.make ~typ:"system/capability/token" (Cbor.Map [ (Cbor.Text "grants", Cbor.Array grants) ])

let seed = String.make 32 '\x2a'
let abs (p : Peer.t) rel = "/" ^ p.Peer.local_peer ^ "/" ^ rel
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
  (Peer.handlers_handler p exec).Peer.status

(* ── R-c — the serve bound (§6.3 serve_bound, 0.8.3.2) and §6.8's default self-grant ── *)

let r_c ~check =
  let p = Peer.create ~seed ~open_grants:false () in
  let enc l = Cbor.encode (Cbor.Array l) in
  (* PLANT RC1: bind [] again for the bootstrap handlers in Peer.create. *)
  check "R-c bootstrap system/tree own grant IS the default self-grant"
    (match grants_at p "system/tree" with
     | Some l -> String.equal (enc l) (enc (Peer.default_self_grant ()))
     | None -> false);
  (* The default is pinned, so its shape is too: peers OMITTED (local only), not "*".
     PLANT RC2: add ~peers:["*"] in Peer.default_self_grant. *)
  check "R-c default self-grant shape: handlers *, operations *, resources /*/*, peers OMITTED"
    (match Peer.default_self_grant () with
     | [ g ] ->
         let pg = Capability.parse_grant g in
         pg.Capability.peers = None
         && pg.Capability.handlers.Capability.incl = [ "*" ]
         && pg.Capability.operations.Capability.incl = [ "*" ]
         && pg.Capability.resources.Capability.incl = [ "/*/*" ]
     | _ -> false);
  (* PLANT RC3: make register's final arm [| _ -> []]. *)
  check "R-c register with neither requested_scope nor internal_scope takes the default"
    (register_demo p "app/rc-default" [] = 200
     && (match grants_at p "app/rc-default" with
         | Some l -> String.equal (enc l) (enc (Peer.default_self_grant ()))
         | None -> false));
  (* Antecedent of the row above: an EXPLICIT [] is kept ("MAY be empty").
     PLANT RC4: treat an empty internal_scope as absent. *)
  check "R-c register with an explicit internal_scope [] keeps it"
    (register_demo p "app/rc-empty" [ (Cbor.Text "internal_scope", Cbor.Array []) ] = 200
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
   get+put. The tree ships with the default self-grant, which covers every local
   path, so the serve bound is narrowed by declaring max_scope on its handler entity. *)
let new_ra caller_res =
  let rp = Peer.create ~seed ~open_grants:false () in
  List.iter
    (fun path ->
      Store.bind rp.Peer.store ~path:(abs rp path)
        (Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text path) ])))
    [ "app/a/x"; "app/a/y"; "app/c/x"; "app/c/y" ];
  { rp; cap = token_of [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:caller_res ] }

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

let drive (p : Peer.t) ~(handlers : string list) ~(ops : string list) ?params uri op =
  let cap, capsig =
    Peer.mint_token p ~grantee_hash:caller.Identity.identity_hash
      ~grants:[ grant ~handlers ~operations:ops ~resources:[ "*" ] ] ()
  in
  let params = match params with Some e -> e | None -> Wire.empty_params in
  let exec =
    Wire.make_execute ~request_id:"rd" ~uri ~operation:op ~params ~author:caller.Identity.identity_hash
      ~capability:cap.Model.hash ()
  in
  let esig = Identity.sign_entity caller exec in
  let inc =
    List.map (fun (e : Model.entity) -> (e.Model.hash, e))
      [ cap; capsig; p.Peer.identity.Identity.peer_entity; caller.Identity.peer_entity; esig ]
  in
  match Peer.dispatch p (Peer.new_conn ()) { Model.root = exec; included = inc } with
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
  register_body p "app/rd/ok" ~expr:"app/rd/ok-expr" ();
  Store.bind p.Peer.store ~path:(abs p "app/rd/ok-expr")
    (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 7L) ]));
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
  register_body p "app/rd/nobody" ();
  check "R-d row 7a: valid grant, NO body and no expression_path -> 501 unsupported_operation"
    (drive p ~handlers:cover ~ops "app/rd/nobody" "compute" = (501, "unsupported_operation"));
  register_body p "app/rd/dangling" ~expr:"app/rd/nothing-here" ();
  check "R-d row 7b: valid grant, expression_path names nothing -> 501 unsupported_operation"
    (drive p ~handlers:cover ~ops "app/rd/dangling" "compute" = (501, "unsupported_operation"));
  register_body p "app/rd/exotic" ~expr:"app/rd/exotic-expr" ();
  Store.bind p.Peer.store ~path:(abs p "app/rd/exotic-expr")
    (Model.make ~typ:"compute/lambda" (Cbor.Map []));
  check "R-d row 7c: valid grant, an expression kind this peer cannot evaluate -> 501 unsupported_operation"
    (drive p ~handlers:cover ~ops "app/rd/exotic" "compute" = (501, "unsupported_operation"));
  (* Row 1: grant ABSENT, caller covered. PLANT D1: skip validation (pass through). *)
  let p = rd_peer () in
  register_body p "app/rd/ok" ~expr:"app/rd/ok-expr" ();
  Store.bind p.Peer.store ~path:(abs p "app/rd/ok-expr")
    (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 7L) ]));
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
  register_body p "app/rd/nobody" ();
  unbind_grant p "app/rd/nobody";
  check "R-d row 4: no grant AND no body -> 403 permission_denied, not 501"
    (drive p ~handlers:cover ~ops "app/rd/nobody" "compute" = (403, "permission_denied"));
  (* Row 5: a LANGUAGE-NATIVE handler with its grant unbound. PLANT D5: exempt native
     handlers (validate only on the entity-native arm). *)
  unbind_grant p "system/validate/echo";
  check "R-d row 5: native handler (system/validate/echo), grant unbound -> 403 permission_denied"
    (drive p ~handlers:[ "system/validate/echo" ] ~ops:[ "echo" ] "system/validate/echo" "echo"
     = (403, "permission_denied"));
  (* Row 6, four ways the grant is present and still invalid. Each starts from the
     handler's real grant re-minted, so the ONLY variable is the defect named. *)
  let fresh () =
    let p = rd_peer () in
    register_body p "app/rd/ok" ~expr:"app/rd/ok-expr" ();
    Store.bind p.Peer.store ~path:(abs p "app/rd/ok-expr")
      (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 7L) ]));
    p
  in
  let local_grant (p : Peer.t) ?created_at ?expires_at () =
    fst (Peer.mint_token p ~grantee_hash:p.Peer.identity.Identity.identity_hash ?created_at ?expires_at
           ~grants:(Peer.default_self_grant ()) ())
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
  Store.bind p.Peer.store ~path:(sig_path p g)
    (Model.make ~typ:"system/signature"
       (Cbor.Map
          [ (Cbor.Text "target", Cbor.Bytes g.Model.hash);
            (Cbor.Text "signer", Cbor.Bytes p.Peer.identity.Identity.identity_hash);
            (Cbor.Text "algorithm", Cbor.Text "ed25519");
            (Cbor.Text "signature", Cbor.Bytes bad_bytes) ]));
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
           (Cbor.Text "grants", Cbor.Array (Peer.default_self_grant ()));
           (Cbor.Text "created_at", Cbor.Uint 0L) ])
  in
  rebind_grant p "app/rd/ok" foreign;   (* signed by the LOCAL key: only authority fails *)
  check "R-d row 6d: granter is not the local peer -> 403 permission_denied"
    (drive p ~handlers:cover ~ops "app/rd/ok" "compute" = (403, "permission_denied"));
  (* 6e: expired. PLANT DX: drop the temporal check. *)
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
  let hello params =
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map
           [ (Cbor.Text "operation", Cbor.Text "hello");
             (Cbor.Text "params", Model.to_cbor (Model.make ~typ:"system/protocol/connect/hello" (Cbor.Map params))) ])
    in
    let o = Peer.connect_handler p (Peer.new_conn ()) exec ~included:[] in
    (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  let protos = (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]) in
  (* An offer list naming a reserved algorithm does not intersect; it is not refused.
     PLANT E4: refuse a hello whose hash_formats names any unknown identifier. *)
  check "R-e regression: hello offering ecfv1-sha512 + ecfv1-sha256 is accepted"
    (fst (hello [ protos; (Cbor.Text "hash_formats", text_arr [ "ecfv1-sha512"; "ecfv1-sha256" ]) ]) = 200);
  (* A Reserved key type IN AN ADDRESS (a peer_id) is refused with the table's code.
     PLANT E5: answer any other code for a non-0x01 hello peer_id. *)
  let reserved_pid = Peer_id.format { Peer_id.key_type = 0x04; hash_type = 0x00; digest = String.make 32 '\x01' } in
  check "R-e regression: hello peer_id under Reserved key type 0x04 -> 400 unsupported_key_type"
    (hello [ protos; (Cbor.Text "peer_id", Cbor.Text reserved_pid) ] = (400, "unsupported_key_type"))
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
         (Cbor.Text "algorithm", Cbor.Text "ed25519");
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
     CONTRAST" row. PLANT B5: derive Ed25519 in target_minted_peers_relaxation. *)
  let tcap = cap_token ~granter:other.Identity.identity_hash ~grantee:l448.Model.hash () in
  check "R-b a target-minted credential whose grantee is the local key under ed448 relaxes nothing"
    (Capability.target_minted_peers_relaxation ~local_peer:lp ~target_peer:other.Identity.peer_id ~store tcap
       (inc [ l448; other.Identity.peer_entity; Identity.sign_entity other tcap ])
     = None);
  (* (a4) §PR-8's dispatch frame (resolve_granter_peer_id). Unobservable on the wire
     -- a granter with no peer_id fails the root check before check_permission reads
     the frame -- so it is asserted at the function, with its antecedent. Plant B7
     (derive Ed25519 here) SURVIVED every row above; this pair was added for it. *)
  let frame granter_e =
    Capability.resolve_granter_peer_id
      ~resolve_fn:(fun h -> if String.equal h granter_e.Model.hash then Some granter_e else None)
      (cap_token ~granter:granter_e.Model.hash ~grantee:local.Identity.identity_hash ())
  in
  check "R-b ANTECEDENT: an ed25519 granter's dispatch frame is its derived peer_id"
    (frame (peer_entity_as ~key_type:"ed25519" other) = Some other.Identity.peer_id);
  check "R-b an ed448 granter has no dispatch frame (None -> the local frame)"
    (frame (peer_entity_as ~key_type:"ed448" other) = None);
  (* (b) INGESTION does not bind. PLANT B6: derive Ed25519 in ingest_signatures. *)
  let ingest signer_e =
    let p = Peer.create ~seed ~open_grants:false () in
    let target = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text "rb") ]) in
    let s = sign_as other signer_e target in
    let root = Model.make ~typ:"system/protocol/execute" (Cbor.Map []) in
    Peer.ingest_signatures p { Model.root; included = inc [ s; signer_e ] };
    Store.get_at p.Peer.store
      ~path:("/" ^ other.Identity.peer_id ^ "/system/signature/" ^ Model.hex target.Model.hash)
    <> None
  in
  check "R-b ANTECEDENT: an ed25519 signer's signature is bound under its derived peer_id"
    (ingest (peer_entity_as ~key_type:"ed25519" other));
  check "R-b a signer under key_type ed448 is NOT bound (ingestion does not bind)"
    (not (ingest (peer_entity_as ~key_type:"ed448" other)))
