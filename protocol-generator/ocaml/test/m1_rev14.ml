(* M1 to the core proposal at REVISIONS 13 and 14 (2026-10-12): the authority items.

   Authority, in order: proposal revision 14 (section 0.4, S-7, S-8, S-10, S-13, S-15,
   section 5's section-6.3 item, section 8 rows K-23, K-24, K-37, K-38); landed core 0.8.3.25
   where revision 14 has no Edit (section 6.2 delegate, process_registration and the grant
   issuance contract, configure, section 5.6 nil-vs-finite, section 3.6 revocation and
   policy-entry). The rule behind all of it: a token grants what it grants, and nothing a
   peer creates on a caller's behalf grants more or lives longer.

   DELETED, asserted gone here:
     X1 the revocation marker's expires_at (rev 13 section 0.4): the marker is the landed
        {token, reason?, revoked_at}, kept as long as the store keeps it.
     X2 revision 12's S-8 acceptance arm: a link with no expires_at under a parent that has
        one is refused again (landed section 5.6, is_attenuated step 2).
     X3 the default self-grant: grant_scope = requested_scope or internal_scope or [].
   BUILT:
     B1 every built-in declares its scope, and its tree writes are checked against it;
        system/tree's own grant is [] and its /*/* get+put is its max_scope (serve bound).
     B2 S-15 at register: scope within the caller's token, expires_at = the token's,
        parent = the token; the peer's own registrations carry neither.
     B3 S-15 at configure: the same three on the policy entry (type registry: this peer's
        render of revision 14's policy-entry).
     B4 the readers check `parent`: dispatch reading a handler's grant (S-8 validity, S-7
        is_revoked over it); a mint under a policy entry treats an expired or revoked
        entry as no entry and caps the token at the entry's expires_at.
     B5 register and configure persist exactly what verifying `parent` later needs.
     B6 K-37 / K-38 with their admit twins (B2..B5 rows carry most of them).
     B7 revoke's resource is the marker path.
     B8 section 6.3 reads a principal capability's resources in its granter's frame.
     B9 delegate: parent.grantee is the caller, and the child is bounded by the PARENT.
   CONFIRMED: raw tree:put on policy/, grants/, revocations/; unbinding a marker restores.

   RED first: every row was run against the revision-12 tree with the two new seams
   stubbed to their pre-change answers -- [Peer.own_tree_access] checking nothing and
   [Capability.check_path_permission_in] ignoring its frame: "selftest: 61 of 1429
   FAILED". See run-s2.sh's floor note. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules
open M1_rev4

let u64 k v = (Cbor.Text k, Cbor.Uint v)
let wire = M1_rev11.wire
let sea = M1_rev11.sea
let revoked = M1_rev11.revoked
let expired = (403, "capability_expired")
let now () = Peer.now_ms ()
let enc l = Cbor.encode (Cbor.Array l)
let same a b = String.equal (enc a) (enc b)

let fresh c = Peer.create ~seed:(String.make 32 c) ~open_grants:false ~conformance:true ()
let lpe (p : Peer.t) = p.Peer.identity.Identity.peer_entity

(* One signed EXECUTE by [by], answering the whole response envelope. *)
let wire_env (p : Peer.t) conn ~(by : Identity.t) ~uri ~op ?params ?target ~cap_h (inc_l : Model.entity list) =
  let params = match params with Some e -> e | None -> Wire.empty_params in
  let resource = Option.map (fun t -> Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text t ]) ]) target in
  let exec = Wire.make_execute ~request_id:"r14" ~uri ~operation:op ~params ?resource ~author:(h by) ~audience:p.Peer.local_peer ~capability:cap_h () in
  let esig = Identity.sign_entity by exec in
  Peer.dispatch p conn { Model.root = exec; included = inc (by.Identity.peer_entity :: esig :: inc_l) }

let result_of (env : Model.envelope option) =
  Option.bind env (fun e -> Option.map Model.of_cbor (Model.field e.Model.root "result"))

let reg_req ?(manifest = []) ?(extra = []) pattern =
  Model.make ~typ:"system/handler/register-request"
    (Cbor.Map
       ([ (Cbor.Text "manifest",
           Cbor.Map ([ (Cbor.Text "name", Cbor.Text pattern); (Cbor.Text "operations", Cbor.Map []) ] @ manifest)) ]
        @ extra))

(* register over the wire as [by], presenting [cap]; [carry] is the rest of the bundle. *)
let register (p : Peer.t) conn ~(by : Identity.t) ~cap:((k : Model.entity), ks) ?manifest ?extra ?(carry = []) pattern =
  wire p conn ~by ~uri:"system/handler" ~op:"register" ~params:(reg_req ?manifest ?extra pattern)
    ~target:("system/handler/" ^ pattern) ~cap_h:k.Model.hash ([ k; ks; lpe p ] @ carry)

let rs g = [ (Cbor.Text "requested_scope", Cbor.Array g) ]
let grant_entity (p : Peer.t) pattern = Store.get_at p.Peer.store ~path:(abs p ("system/capability/grants/" ^ pattern))

(* A runnable body: expression_path names a compute/literal the test binds itself. *)
let body pattern = [ (Cbor.Text "expression_path", Cbor.Text (pattern ^ "-expr")) ]
let bind_body (p : Peer.t) pattern =
  Store.bind p.Peer.store ~path:(abs p (pattern ^ "-expr"))
    (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 7L) ]))

(* Dispatch the registered handler at [pattern] as [by], under a caller token that covers it. *)
let call (p : Peer.t) conn ~(by : Identity.t) pattern =
  let k, ks = Peer.mint_token p ~grantee_hash:(h by) ~grants:[ grant ~handlers:[ pattern ] ~operations:[ "*" ] ~resources:[ "*" ] ] () in
  wire p conn ~by ~uri:pattern ~op:"compute" ~cap_h:k.Model.hash [ k; ks; lpe p ]

(* An operator O revokes [token_h] at [p] with a token covering exactly the marker subtree. *)
let revoker = Identity.of_seed (String.make 32 '\xee')
let revoke ?(carry = []) (p : Peer.t) token_h =
  let k, ks =
    Peer.mint_token p ~grantee_hash:(h revoker)
      ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "system/capability/revocations/*" ] ] ()
  in
  send p (establish p revoker) ~by:revoker ~cap_h:k.Model.hash ~token_h ([ k; ks; lpe p ] @ carry)

let code_of (r : (unit, Peer.outcome) result) =
  match r with
  | Ok () -> ok200
  | Error o -> (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))

let fields_of name =
  match List.assoc_opt name Type_defs_data.core_types with
  | Some d -> ( match Model.map_get d "fields" with Some (Cbor.Map kvs) -> List.map fst kvs | _ -> [])
  | None -> []

let field_def name f =
  match List.assoc_opt name Type_defs_data.core_types with
  | Some d -> Option.bind (Model.map_get d "fields") (fun fs -> Model.map_get fs f)
  | None -> None

(* ── X1 -- the marker's expires_at is deleted ──────────────────────────────────── *)
let x1 ~check =
  List.iter
    (fun needle ->
      let hits = M1_rev11.src_mentions needle in
      check (Printf.sprintf "X1 no src/ file mentions %S (%s)" needle (String.concat "," hits)) (hits = []))
    [ "chain_earliest_expiry" ];
  check "X1 the registry's system/capability/revocation is the landed {token, reason?, revoked_at}"
    (List.sort compare (fields_of "system/capability/revocation")
     = List.sort compare [ Cbor.Text "token"; Cbor.Text "reason"; Cbor.Text "revoked_at" ]);
  let p = fresh '\xb0' in
  let l = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\xb1') in
  let e1 = Int64.add (now ()) 3_600_000L in
  let t, ts = M1_rev11.tok ~extra:[ u64 "created_at" (now ()); u64 "expires_at" e1 ] l (h x) in
  row ~check "X1 ANTECEDENT: revoke of an expiring T whose chain resolves -> 200" (revoke ~carry:[ t; ts; x.Identity.peer_entity ] p t.Model.hash) ok200;
  check "X1 the marker carries NO expires_at, whatever T's chain carries"
    (match at p (marker_path p t.Model.hash) with
     | Some m -> Model.field m "expires_at" = None && no_revoker m && Model.uint_field m "revoked_at" <> None
     | None -> false)

(* ── X2 -- landed section 5.6: no expires_at under a finite parent is refused ───── *)
let x2 ~check =
  let p = fresh '\xb2' in
  let l = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\xb3') and y = Identity.of_seed (String.make 32 '\xb4') in
  let n = now () in
  let root, rts = M1_rev11.tok ~extra:[ u64 "created_at" n; u64 "expires_at" (Int64.add n 3_600_000L) ] l (h x) in
  let yc = establish p y in
  let use extra =
    let lf, lfs = M1_rev11.tok ~parent:root ~extra:(u64 "created_at" n :: extra) x (h y) in
    wire p yc ~by:y ~cap_h:lf.Model.hash [ root; rts; lf; lfs; lpe p; x.Identity.peer_entity ]
  in
  row ~check "X2 ANTECEDENT: a link expiring with its parent -> 200" (use [ u64 "expires_at" (Int64.add n 3_600_000L) ]) ok200;
  row ~check "X2 ANTECEDENT: a link expiring before its parent -> 200" (use [ u64 "expires_at" (Int64.add n 60_000L) ]) ok200;
  row ~check "X2 a link with NO expires_at under a parent that has one -> 403 capability_denied" (use []) denied;
  row ~check "X2 a link expiring after its parent -> 403 capability_denied" (use [ u64 "expires_at" (Int64.add n 3_600_001L) ]) denied;
  let lf, _ = M1_rev11.tok ~parent:root ~extra:[ u64 "created_at" n ] x (h y) in
  check "X2 is_attenuated: child expires_at absent, parent finite -> false"
    (not (Capability.is_attenuated ~local_peer:p.Peer.local_peer ~child_peer:x.Identity.peer_id ~parent_peer:p.Peer.local_peer lf root));
  let root2, _ = M1_rev11.tok ~extra:[ u64 "created_at" n ] l (h x) in
  let lf2, _ = M1_rev11.tok ~parent:root2 ~extra:[ u64 "created_at" n ] x (h y) in
  check "X2 ANTECEDENT is_attenuated: both absent -> true"
    (Capability.is_attenuated ~local_peer:p.Peer.local_peer ~child_peer:x.Identity.peer_id ~parent_peer:p.Peer.local_peer lf2 root2)

(* ── X3 -- no default self-grant, anywhere ───────────────────────────────────── *)
let x3 ~check =
  List.iter
    (fun needle ->
      let hits = M1_rev11.src_mentions needle in
      check (Printf.sprintf "X3 no src/ file mentions %S (%s)" needle (String.concat "," hits)) (hits = []))
    [ "default_self_grant" ];
  let p = fresh '\xb5' in
  (* REWRITTEN 2026-12-07 (our drift 3; §6.2 register step 3, "writes 3 and 4 do not
     occur"): this row pinned "an EMPTY grant" for the peer's own register of a compiled
     handler declaring no scope. It receives NO grant. *)
  check "X3 a handler the PEER registers (compiled) with no scope -> NO grant"
    (register_demo p "app/x3/self" [] = 200 && grants_at p "app/x3/self" = None);
  check "X3 ... an explicit internal_scope is kept"
    (register_demo p "app/x3/int" [ (Cbor.Text "internal_scope", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/x3/*" ] ]) ] = 200
     && grants_at p "app/x3/int" = Some [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/x3/*" ] ]);
  (* close-out B B-2 (2026-10-13): a handler the peer installs itself that declares no
     scope receives NO grant -- until then it held an empty one. *)
  check "X3 system/validate/echo (declares nothing) holds NO grant" (grants_at p "system/validate/echo" = None);
  check "X3 no bootstrap grant carries a whole-store /*/* resource outside system/tree"
    (List.for_all
       (fun pat ->
         match grants_at p pat with
         | Some gs ->
             List.for_all
               (fun g -> not (List.mem "/*/*" (Capability.parse_grant g).Capability.resources.Capability.incl))
               gs
         | None -> false)
       (* system/type and echo declare nothing and hold no grant (B-2). *)
       [ "system/capability"; "system/handler"; "system/protocol/connect" ])

(* ── B1 -- every built-in declares its scope, and its writes are held to it ───── *)
let tree_scope = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:[ "/*/*" ] ]
let cap_scope =
  [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ]
      ~resources:[ "system/capability/policy/*"; "system/capability/revocations/*" ] ]
(* C DRAFT 7 item 3c: neither holds /*/system/signature/* -- they keep through keep.
   BEFORE (DRAFT 5): both declared it. *)
let handler_scope = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:[ "*" ] ]
let connect_scope = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "system/capability/policy/*"; "system/signature/*" ] ]

let b1 ~check =
  let p = fresh '\xb6' in
  List.iter
    (fun (pat, want) ->
      check (Printf.sprintf "B1 %s's own grant is exactly its declared scope" pat)
        (* B-2 (0.8.3.27 §6.2): a built-in whose GRANT scope is empty holds NO grant,
           never an empty one -- system/type, echo, and system/tree, whose max_scope is its
           serve bound and "does not count". Until the post-merge review (2026-10-16)
           system/tree kept an empty grant because it declares a max_scope. *)
        (let no_scope = List.mem pat [ "system/tree"; "system/type"; "system/validate/echo" ] in
         match grants_at p pat with Some g -> (not no_scope) && same g want | None -> no_scope);
      check (Printf.sprintf "B1 %s's system/handler entity declares it as internal_scope" pat)
        (match Option.bind (at p (abs p pat)) (fun e -> Model.field e "internal_scope") with
         | Some (Cbor.Array l) -> same l want
         | _ -> false))
    [ ("system/tree", []); ("system/capability", cap_scope); ("system/handler", handler_scope);
      ("system/protocol/connect", connect_scope); ("system/type", []); ("system/validate/echo", []) ];
  (* The tree's /*/* get+put is its SERVE BOUND, never its own authority (revision 14
     S-15; landed section 6.8 row 1: "the manifest's max_scope when declared, else the own
     grant"). It is declared as max_scope on its handler entity and its own grant is []. *)
  check "B1 system/tree's handler entity declares /*/* get+put as its max_scope"
    (match Option.bind (at p (abs p "system/tree")) (fun e -> Model.field e "max_scope") with
     | Some (Cbor.Array l) -> same l tree_scope
     | _ -> false);
  check "B1 system/tree's serve bound is that max_scope"
    (match Capability.serve_bound ~local_peer:p.Peer.local_peer ~store:p.Peer.store "system/tree" with
     | Some l -> same l tree_scope
     | None -> false);
  row ~check "B1 system/tree's OWN grant check of a tree:put -> 403 capability_denied"
    (code_of (Peer.own_tree_access p ~pattern:"system/tree" ~operation:"put" (abs p "app/b1/own"))) denied;
  row ~check "B1 system/tree's OWN grant check of a tree:get -> 403 capability_denied"
    (code_of (Peer.own_tree_access p ~pattern:"system/tree" ~operation:"get" (abs p "app/b1/own"))) denied;
  (let c = Identity.of_seed (String.make 32 '\xb9') in
   let cc = establish p c in
   let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:[ "app/b1/*" ] ] () in
   let e = Model.make ~typ:"primitive/any" (Cbor.Map [ u64 "v" 1L ]) in
   row ~check "B1 a caller-directed tree:put under the serve bound -> 200"
     (wire p cc ~by:c ~uri:"system/tree" ~op:"put" ~params:(M1_rev11.put_params e) ~target:"app/b1/c" ~cap_h:tk.Model.hash [ tk; tks; lpe p ]) ok200;
   row ~check "B1 a caller-directed tree:get under the serve bound -> 200"
     (wire p cc ~by:c ~uri:"system/tree" ~op:"get" ~target:"app/b1/c" ~cap_h:tk.Model.hash [ tk; tks; lpe p ]) ok200);
  (* The declaration is load-bearing: with the capability handler's grant narrowed to
     nothing, its own write is refused. *)
  let entry pp = Model.make ~typ:"system/capability/policy-entry" (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array []) ]) in
  let configure_in (p : Peer.t) pp =
    let exec = Wire.make_execute ~request_id:"b1" ~uri:"system/capability" ~operation:"configure" ~params:(entry pp) ~author:(h p.Peer.identity) () in
    (* RE-POINTED 2026-12-07 (-F F13): the peer's own act, through its administrative entry. *)
    let o = Peer.own_capability_act p exec in
    (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  let pk = Identity.of_seed (String.make 32 '\xb7') in
  row ~check "B1 ANTECEDENT: configure under the declared capability grant -> 200" (configure_in p pk.Identity.peer_id) ok200;
  let q = fresh '\xb8' in
  rebind_grant q "system/capability" (fst (Peer.mint_token q ~grantee_hash:(h q.Peer.identity) ~grants:[] ()));
  row ~check "B1 configure with the capability handler's own grant narrowed to [] -> 403 capability_denied" (configure_in q pk.Identity.peer_id) denied;
  check "B1 ... and nothing is written" (at q (abs q ("system/capability/policy/" ^ pk.Identity.peer_id)) = None);
  rebind_grant q "system/handler" (fst (Peer.mint_token q ~grantee_hash:(h q.Peer.identity) ~grants:[] ()));
  check "B1 register with the handlers handler's own grant narrowed to [] -> 403, nothing bound"
    (register_demo q "app/b1/narrow" [] = 403 && at q (abs q "app/b1/narrow") = None && grants_at q "app/b1/narrow" = None);
  (* The tree still serves the whole local store, foreign regions included (its bound). *)
  row ~check "B1 ANTECEDENT: system/tree still serves a caller-directed get under its declared scope"
    (drive p ~handlers:[ "system/tree" ] ~ops:[ "get" ] "system/tree" "get") ok200

(* ── B2 -- S-15 at register ───────────────────────────────────────────────────── *)
let reg_grants = [ grant ~handlers:[ "system/handler" ] ~operations:[ "register" ] ~resources:[ "*" ];
                   grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] ]

let b2 ~check =
  let p = fresh '\xb9' in
  let c = Identity.of_seed (String.make 32 '\xba') in
  let cc = establish p c in
  let e = Int64.add (now ()) 3_600_000L in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~expires_at:e ~grants:reg_grants () in
  let within = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/b2/*" ] ] in
  row ~check "B2 register within the caller's expiring token -> 200" (register p cc ~by:c ~cap:(tk, tks) "app/b2/in" ~extra:(rs within)) ok200;
  let g = grant_entity p "app/b2/in" in
  check "B2 ... the grant is exactly what was asked" (match g with Some g -> Model.field g "grants" = Some (Cbor.Array within) | None -> false);
  check "B2 ... its expires_at is the token's" (Option.bind g (fun g -> Model.uint_field g "expires_at") = Some e);
  check "B2 ... its parent is the token's content hash" (Option.bind g (fun g -> Model.bytes_field g "minted_under") = Some tk.Model.hash);
  let tn, tns = Peer.mint_token p ~grantee_hash:(h c) ~grants:reg_grants () in
  row ~check "B2 register under a token with NO expires_at -> 200" (register p cc ~by:c ~cap:(tn, tns) "app/b2/inf" ~extra:(rs within)) ok200;
  let g = grant_entity p "app/b2/inf" in
  check "B2 ... the grant has no expires_at" (match g with Some g -> Model.field g "expires_at" = None | None -> false);
  check "B2 ... and its parent is that token" (Option.bind g (fun g -> Model.bytes_field g "minted_under") = Some tn.Model.hash);
  row ~check "B2 register beyond the caller's token (tree put) -> 403 scope_exceeds_authority"
    (register p cc ~by:c ~cap:(tk, tks) "app/b2/out" ~extra:(rs [ grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "app/b2/*" ] ])) sea;
  check "B2 ... nothing is registered" (at p (abs p "app/b2/out") = None && grant_entity p "app/b2/out" = None);
  check "B2 a handler the PEER registers carries no parent and no expires_at"
    (* RE-POINTED 2026-12-07 (our drift 3): an expression_path handler, which always receives
       a grant; the peer's own compiled no-scope register writes none. *)
    (register_demo p "app/b2/self" [ (Cbor.Text "expression_path", Cbor.Text "app/b2/self-expr") ] = 200
     && match grant_entity p "app/b2/self" with
        | Some g -> Model.field g "minted_under" = None && Model.field g "expires_at" = None
        | None -> false)

(* ── B3 -- S-15 at configure ──────────────────────────────────────────────────── *)
let cfg_grants = [ grant ~handlers:[ "system/capability" ] ~operations:[ "configure" ] ~resources:[ "*" ];
                   grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] ]
let entry_with ?(extra = []) pp grants =
  Model.make ~typ:"system/capability/policy-entry"
    (Cbor.Map ([ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array grants) ] @ extra))
let configure (p : Peer.t) conn ~(by : Identity.t) ~cap:((k : Model.entity), ks) ?extra pp grants =
  wire p conn ~by ~uri:"system/capability" ~op:"configure" ~params:(entry_with ?extra pp grants) ~cap_h:k.Model.hash [ k; ks; lpe p ]
let policy_at (p : Peer.t) pp = at p (abs p ("system/capability/policy/" ^ pp))

let b3 ~check =
  check "B3 the registry's policy-entry carries expires_at (optional primitive/uint)"
    (match field_def "system/capability/policy-entry" "expires_at" with
     | Some d -> Model.map_get d "type_ref" = Some (Cbor.Text "primitive/uint") && Model.map_get d "optional" = Some (Cbor.Bool true)
     | None -> false);
  check "B3 ... and parent (optional system/hash)"
    (match field_def "system/capability/policy-entry" "minted_under" with
     | Some d -> Model.map_get d "type_ref" = Some (Cbor.Text "system/hash") && Model.map_get d "optional" = Some (Cbor.Bool true)
     | None -> false);
  let p = fresh '\xbb' in
  let c = Identity.of_seed (String.make 32 '\xbc') in
  let cc = establish p c in
  let e = Int64.add (now ()) 3_600_000L in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~expires_at:e ~grants:cfg_grants () in
  let x = Identity.of_seed (String.make 32 '\xbd') in
  let gx = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/x/*" ] ] in
  row ~check "B3 configure within an expiring token, the caller supplying its own expires_at and parent -> 200"
    (configure p cc ~by:c ~cap:(tk, tks) ~extra:[ u64 "expires_at" 1L; (Cbor.Text "minted_under", Cbor.Bytes (String.make 33 '\x11')) ] x.Identity.peer_id gx) ok200;
  let en = policy_at p x.Identity.peer_id in
  check "B3 ... the stored entry's expires_at is the TOKEN's (the peer sets it)" (Option.bind en (fun e -> Model.uint_field e "expires_at") = Some e);
  check "B3 ... its parent is the token's content hash" (Option.bind en (fun e -> Model.bytes_field e "minted_under") = Some tk.Model.hash);
  check "B3 ... its grants are what was configured" (match en with Some en -> Model.field en "grants" = Some (Cbor.Array gx) | None -> false);
  let tn, tns = Peer.mint_token p ~grantee_hash:(h c) ~grants:cfg_grants () in
  let y = Identity.of_seed (String.make 32 '\xbe') in
  row ~check "B3 configure under a token with no expires_at -> 200" (configure p cc ~by:c ~cap:(tn, tns) y.Identity.peer_id gx) ok200;
  let en = policy_at p y.Identity.peer_id in
  check "B3 ... the entry has no expires_at, and its parent is that token"
    (match en with Some en -> Model.field en "expires_at" = None && Model.bytes_field en "minted_under" = Some tn.Model.hash | None -> false);
  row ~check "B3 configure beyond the caller's token -> 403 scope_exceeds_authority"
    (configure p cc ~by:c ~cap:(tk, tks) "default" [ grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "app/*" ] ]) sea;
  (* The peer's own act (no caller): neither field, whatever the input carried. *)
  let z = Identity.of_seed (String.make 32 '\xbf') in
  let exec =
    Wire.make_execute ~request_id:"b3" ~uri:"system/capability" ~operation:"configure"
      ~params:(entry_with ~extra:[ u64 "expires_at" 5L; (Cbor.Text "minted_under", Cbor.Bytes (String.make 33 '\x12')) ] z.Identity.peer_id gx)
      ~author:(h p.Peer.identity) ()
  in
  check "B3 an entry the PEER writes itself -> 200, carrying neither expires_at nor parent"
    ((Peer.own_capability_act p exec).Peer.status = 200 (* -F F13: the administrative entry *)
     && match policy_at p z.Identity.peer_id with
        | Some en -> Model.field en "expires_at" = None && Model.field en "minted_under" = None
        | None -> false)

(* ── B4 -- the readers check parent ─────────────────────────────────────────── *)
let b4a ~check =
  let p = fresh '\xc0' in
  let c = Identity.of_seed (String.make 32 '\xc1') in
  let cc = establish p c in
  let reg ?expires_at ?created_at pattern =
    let k, ks = Peer.mint_token p ~grantee_hash:(h c) ?created_at ?expires_at ~grants:reg_grants () in
    (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
    bind_body p pattern;
    let s = register p cc ~by:c ~cap:(k, ks) ~manifest:(body pattern) pattern in
    (s, k)
  in
  let s, tk = reg "app/b4/h" in
  row ~check "B4 ANTECEDENT: register under T -> 200" s ok200;
  row ~check "B4 ANTECEDENT: the handler runs while T stands -> 200" (call p cc ~by:c "app/b4/h") ok200;
  row ~check "B4 revoke T -> 200" (revoke p tk.Model.hash) ok200;
  (* Landed section 6.8 (0.8.3.26): a handler grant failing any check -- its parent's
     revocation or validity included -- is a missing grant, 403 permission_denied. *)
  row ~check "B4 (K-38) the handler's next run after T is revoked -> 403 permission_denied" (call p cc ~by:c "app/b4/h") M1_rev11.pd;
  let n = now () in
  let s, _ = reg ~created_at:(Int64.sub n 60_000L) ~expires_at:(Int64.sub n (Int64.sub Capability.skew_ms 2_000L)) "app/b4/e" in
  (* Landed section 6.2 rule 2 (0.8.3.26): an expires_at not later than the mint time is
     an empty grant, refused and never stored. *)
  row ~check "B4 register under a token inside its skew window (expires_at <= now) -> 403 capability_expired" s expired;
  check "B4 ... no grant is stored at app/b4/e" (grant_entity p "app/b4/e" = None);
  let s, _ = reg ~expires_at:(Int64.add n 3_600_000L) "app/b4/long" in
  row ~check "B4 ANTECEDENT: register under a token valid for an hour -> 200" s ok200;
  row ~check "B4 ANTECEDENT: ... its handler runs -> 200" (call p cc ~by:c "app/b4/long") ok200;
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
  bind_body p "app/b4/self";
  ignore (register_demo p "app/b4/self" (body "app/b4/self"));
  row ~check "B4 ANTECEDENT: a handler the peer registered itself (no parent) runs -> 200" (call p cc ~by:c "app/b4/self") ok200;
  (* A grant whose parent resolves nowhere in durable state: S-7 reads it as revoked. *)
  let orphan, _ =
    Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~minted_under:(String.make 1 '\x00' ^ String.make 32 '\x5a') ~grants:[] ()
  in
  rebind_grant p "app/b4/self" orphan;
  row ~check "B4 a handler grant whose parent does not resolve -> 403 permission_denied" (call p cc ~by:c "app/b4/self") M1_rev11.pd

let token_grants (t : Model.entity option) =
  match Option.bind t (fun t -> Model.field t "grants") with Some (Cbor.Array l) -> l | _ -> []
let has_grant t g = List.exists (fun x -> same [ x ] [ g ]) (token_grants t)

(* request as [by], presenting [k], asking [grants]; answers (status, code) and the minted token. *)
let request (p : Peer.t) conn ~(by : Identity.t) ~cap:((k : Model.entity), ks) grants =
  let params = Model.make ~typ:"system/capability/request" (Cbor.Map [ (Cbor.Text "grants", Cbor.Array grants) ]) in
  let env = wire_env p conn ~by ~uri:"system/capability" ~op:"request" ~params ~cap_h:k.Model.hash [ k; ks; lpe p ] in
  let tok =
    match env with
    | Some env -> Option.bind (Option.bind (result_of (Some env)) (fun r -> Model.bytes_field r "token")) (fun th -> List.assoc_opt th env.Model.included)
    | None -> None
  in
  (status_code env, tok)

let b4b ~check =
  let p = fresh '\xc2' in
  let c = Identity.of_seed (String.make 32 '\xc3') in
  let cc = establish p c in
  let gx = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/b4/*" ] in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:cfg_grants () in
  let x = Identity.of_seed (String.make 32 '\xc4') in
  row ~check "B4 ANTECEDENT: configure X's entry under T -> 200" (configure p cc ~by:c ~cap:(tk, tks) (Model.hex (h x)) [ gx ]) ok200;
  check "B4 ANTECEDENT: X's handshake token carries the entry's grant" (has_grant (snd (M1_rev11.auth p x)) gx);
  let xc = establish p x in
  let xk, xks =
    Peer.mint_token p ~grantee_hash:(h x)
      ~grants:[ gx; grant ~handlers:[ "system/capability" ] ~operations:[ "request" ] ~resources:[ "*" ] ] ()
  in
  row ~check "B4 ANTECEDENT: X requests the entry's grant -> 200" (fst (request p xc ~by:x ~cap:(xk, xks) [ gx ])) ok200;
  row ~check "B4 revoke T (the configuring token) -> 200" (revoke p tk.Model.hash) ok200;
  check "B4 (K-38) X's handshake token no longer carries the entry's grant" (not (has_grant (snd (M1_rev11.auth p x)) gx));
  row ~check "B4 (K-38) request under the revoked entry mints nothing from it -> 403 scope_exceeds_authority (default's floor bounds it)"
    (fst (request p xc ~by:x ~cap:(xk, xks) [ gx ])) sea;
  (* The token's expires_at is capped at the entry's. *)
  let e = Int64.add (now ()) 3_600_000L in
  let te, tes = Peer.mint_token p ~grantee_hash:(h c) ~expires_at:e ~grants:cfg_grants () in
  let y = Identity.of_seed (String.make 32 '\xc5') in
  row ~check "B4 ANTECEDENT: configure Y's entry under an expiring token -> 200" (configure p cc ~by:c ~cap:(te, tes) (Model.hex (h y)) [ gx ]) ok200;
  let st, ytok = M1_rev11.auth p y in
  check "B4 Y's handshake token expires with the entry (the token's expires_at = the entry's)"
    (st = ok200 && Option.bind ytok (fun t -> Model.uint_field t "expires_at") = Some e);
  let yc = establish p y in
  let yk, yks =
    Peer.mint_token p ~grantee_hash:(h y)
      ~grants:[ gx; grant ~handlers:[ "system/capability" ] ~operations:[ "request" ] ~resources:[ "*" ] ] ()
  in
  let st, rtok = request p yc ~by:y ~cap:(yk, yks) [ gx ] in
  check "B4 a request under Y's entry (caller token unbounded) mints a token expiring with the entry"
    (st = ok200 && Option.bind rtok (fun t -> Model.uint_field t "expires_at") = Some e);
  (* An entry that has expired is no entry. *)
  let n = now () in
  let ts, tss =
    Peer.mint_token p ~grantee_hash:(h c) ~created_at:(Int64.sub n 60_000L)
      ~expires_at:(Int64.sub n (Int64.sub Capability.skew_ms 1_000L)) ~grants:cfg_grants ()
  in
  let z = Identity.of_seed (String.make 32 '\xc6') in
  (* Landed section 6.2 rule 2 (0.8.3.26): no entry already empty is written; an expired
     entry that IS bound is test/m1_rev15.ml R1's. *)
  row ~check "B4 configure Z's entry under a token inside its skew window -> 403 capability_expired" (configure p cc ~by:c ~cap:(ts, tss) (Model.hex (h z)) [ gx ]) expired;
  check "B4 ... nothing written: Z's handshake token lacks the grant" (not (has_grant (snd (M1_rev11.auth p z)) gx))

(* ── B5 -- register and configure persist what verifying parent needs ─────────── *)
let b5 ~check =
  let p = fresh '\xc7' in
  let l = p.Peer.identity in
  let c1 = Identity.of_seed (String.make 32 '\xc8') and c = Identity.of_seed (String.make 32 '\xc9') in
  let root, rts = link l c1 in
  let leaf, lfs = link ~parent:root c1 c in
  let junk = Model.make ~typ:"primitive/any" (Cbor.Map [ u64 "b5" 1L ]) in
  let junk_sig = Identity.sign_entity c junk in
  let held h = Store.get_by_hash p.Peer.store h <> None in
  check "B5 ANTECEDENT: before register, the store holds neither link nor C1's or C's system/peer"
    (not (held root.Model.hash || held leaf.Model.hash || held c1.Identity.peer_entity.Model.hash || held c.Identity.peer_entity.Model.hash));
  let cc = establish p c in
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
  bind_body p "app/b5/h";
  row ~check "B5 register under a delegated chain (L -> C1 -> C) -> 200"
    (wire p cc ~by:c ~uri:"system/handler" ~op:"register" ~params:(reg_req ~manifest:(body "app/b5/h") "app/b5/h")
       ~target:"system/handler/app/b5/h" ~cap_h:leaf.Model.hash
       [ root; rts; leaf; lfs; lpe p; c1.Identity.peer_entity; junk; junk_sig ]) ok200;
  check "B5 both links are durable" (held root.Model.hash && held leaf.Model.hash);
  let slot (who : Identity.t) (target : Model.entity) = "/" ^ who.Identity.peer_id ^ "/system/signature/" ^ Model.hex target.Model.hash in
  check "B5 each link's verified signature is bound at its granter's slot"
    (Store.hash_at p.Peer.store ~path:(slot l root) = Some rts.Model.hash && Store.hash_at p.Peer.store ~path:(slot c1 leaf) = Some lfs.Model.hash);
  (* Companion item 20 (DRAFT 7): each link's signature is kept WITH ITS GRANTER'S identity
     and keep stores that identity; nothing else carried is stored. So the granters are
     persisted and the leaf grantee C, who signs no link, is not.
     BEFORE (DRAFT 5): every granter AND grantee system/peer was stored as a separate step. *)
  check "B5 the system/peer of every granter is durable"
    (List.for_all (fun (i : Identity.t) -> held i.Identity.peer_entity.Model.hash) [ l; c1 ]);
  check "B5 ... and the leaf grantee's (C signs no link) is not stored (item 20)" (not (held c.Identity.peer_entity.Model.hash));
  check "B5 both links are HELD (retained: the declared effect C DRAFT 6 reads)"
    (Store.held p.Peer.store root.Model.hash && Store.held p.Peer.store leaf.Model.hash);
  check "B5 nothing else carried is persisted (an unrelated entity and its signature)" (not (held junk.Model.hash || held junk_sig.Model.hash));
  let g = grant_entity p "app/b5/h" in
  check "B5 the handler grant's parent is the leaf, and S-7 resolves it from durable state alone (not revoked)"
    (match g with
     | Some g -> Model.bytes_field g "minted_under" = Some leaf.Model.hash && Peer.minted_under_live p g
     | None -> false);
  row ~check "B5 ANTECEDENT: the handler runs -> 200" (call p cc ~by:c "app/b5/h") ok200;
  row ~check "B5 revoke the ROOT (two links above the grant) -> 200" (revoke p root.Model.hash) ok200;
  row ~check "B5 the handler's next run -> 403 permission_denied (the walk crosses the persisted chain)" (call p cc ~by:c "app/b5/h") M1_rev11.pd;
  (* configure persists the same. *)
  let q = fresh '\xca' in
  let lq = q.Peer.identity in
  let r2, r2s = link lq c1 in
  let l2, l2s = link ~parent:r2 c1 c in
  let qc = establish q c in
  let x = Identity.of_seed (String.make 32 '\xcb') in
  row ~check "B5 configure under a delegated chain -> 200"
    (wire q qc ~by:c ~uri:"system/capability" ~op:"configure" ~params:(entry_with (Model.hex (h x)) [])
       ~cap_h:l2.Model.hash [ r2; r2s; l2; l2s; lpe q; c1.Identity.peer_entity ]) ok200;
  check "B5 ... the chain, its signatures and every system/peer are durable"
    (Store.get_by_hash q.Peer.store r2.Model.hash <> None && Store.get_by_hash q.Peer.store l2.Model.hash <> None
     && Store.hash_at q.Peer.store ~path:(slot lq r2) = Some r2s.Model.hash
     && Store.hash_at q.Peer.store ~path:(slot c1 l2) = Some l2s.Model.hash
     && Store.get_by_hash q.Peer.store c1.Identity.peer_entity.Model.hash <> None)

(* ── B6 -- K-37: a handler declaring no scope reaches nothing ─────────────────── *)
let b6 ~check =
  let p = fresh '\xcc' in
  let c = Identity.of_seed (String.make 32 '\xcd') in
  let cc = establish p c in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:reg_grants () in
  Store.bind p.Peer.store ~path:(abs p "app/b6/x") (Model.make ~typ:"primitive/any" (Cbor.Map [ u64 "v" 1L ]));
  let access pat op path = code_of (Peer.own_tree_access p ~pattern:pat ~operation:op (abs p path)) in
  row ~check "B6 ANTECEDENT: register a caller's handler declaring no scope -> 200" (register p cc ~by:c ~cap:(tk, tks) "app/b6/none") ok200;
  check "B6 ... its grant is EMPTY" (grants_at p "app/b6/none" = Some []);
  row ~check "B6 (K-37) its sub-dispatched tree:get -> 403 capability_denied" (access "app/b6/none" "get" "app/b6/x") denied;
  ignore (register_demo p "app/b6/self" []);
  row ~check "B6 (K-37) a handler the PEER registered with no scope: its tree:get -> 403 capability_denied" (access "app/b6/self" "get" "app/b6/x") denied;
  row ~check "B6 (K-37) system/type (a built-in declaring none): its tree:get -> 403 capability_denied" (access "system/type" "get" "app/b6/x") denied;
  row ~check "B6 (K-37) system/validate/echo (declares none): its tree:get -> 403 capability_denied" (access "system/validate/echo" "get" "app/b6/x") denied;
  row ~check "B6 ANTECEDENT: register with requested_scope tree get app/b6/* -> 200"
    (register p cc ~by:c ~cap:(tk, tks) "app/b6/some" ~extra:(rs [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/b6/*" ] ])) ok200;
  row ~check "B6 (K-37 twin) its tree:get inside the declared scope -> allowed" (access "app/b6/some" "get" "app/b6/x") ok200;
  row ~check "B6 ... its tree:put (not declared) -> 403 capability_denied" (access "app/b6/some" "put" "app/b6/x") denied;
  row ~check "B6 ... its tree:get outside the declared scope -> 403 capability_denied" (access "app/b6/some" "get" "app/other/x") denied

(* ── B7 -- revoke's resource is the marker path ──────────────────────────────── *)
let b7 ~check =
  let p = fresh '\xce' in
  let l = p.Peer.identity in
  let o = Identity.of_seed (String.make 32 '\xcf') and x = Identity.of_seed (String.make 32 '\xd0') in
  let oc = establish p o in
  let t, _ = M1_rev11.tok ~extra:[ u64 "created_at" (now ()) ] l (h x) in
  let with_res res =
    Peer.mint_token p ~grantee_hash:(h o) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:res ] ()
  in
  let k, ks = with_res [ "app/*" ] in
  row ~check "B7 a revoke grant whose resources do not cover the target's marker path -> 403 capability_denied"
    (send p oc ~by:o ~cap_h:k.Model.hash ~token_h:t.Model.hash [ k; ks; lpe p ]) denied;
  check "B7 ... and no marker is written" (at p (marker_path p t.Model.hash) = None);
  let k, ks = with_res [ "system/capability/revocations/" ^ Model.hex (h x) ] in
  row ~check "B7 a revoke grant covering ANOTHER token's marker path only -> 403 capability_denied"
    (send p oc ~by:o ~cap_h:k.Model.hash ~token_h:t.Model.hash [ k; ks; lpe p ]) denied;
  let k, ks = with_res [ "system/capability/revocations/" ^ Model.hex t.Model.hash ] in
  row ~check "B7 a revoke grant covering exactly this marker path -> 200"
    (send p oc ~by:o ~cap_h:k.Model.hash ~token_h:t.Model.hash [ k; ks; lpe p ]) ok200;
  check "B7 ... the marker is written" (at p (marker_path p t.Model.hash) <> None)

(* ── B8 -- section 6.3 reads a principal's resources in its granter's frame ───── *)
let listing_count env =
  match result_of env with
  | Some r -> ( match Model.uint_field r "count" with Some n -> Int64.to_int n | None -> -1)
  | None -> -1

let b8 ~check =
  let p = fresh '\xd1' in
  let l = p.Peer.identity in
  let lp = p.Peer.local_peer in
  let f = Identity.of_seed (String.make 32 '\xd2') and c = Identity.of_seed (String.make 32 '\xd3') in
  Store.bind p.Peer.store ~path:(abs p "app/r14/x") (Model.make ~typ:"primitive/any" (Cbor.Map [ u64 "v" 1L ]));
  let leaf_grants = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "/" ^ lp ^ "/app/r14/"; "app/*" ] ] in
  let root, rts = link l f in
  let leaf, lfs = M1_rev11.tok ~parent:root ~grants:leaf_grants f (h c) in
  let cc = establish p c in
  let bundle = [ root; rts; leaf; lfs; lpe p; f.Identity.peer_entity ] in
  let get target = wire_env p cc ~by:c ~uri:"system/tree" ~op:"get" ~target ~cap_h:leaf.Model.hash bundle in
  row ~check "B8 ANTECEDENT: F's relative app/* is F's app -- the dispatch check refuses local app/r14/x -> 403 capability_denied"
    (status_code (get "app/r14/x")) denied;
  let lst = get "app/r14/" in
  row ~check "B8 ANTECEDENT: the listing of app/r14/ (covered absolutely) -> 200" (status_code lst) ok200;
  check "B8 the listing does NOT show the entry the dispatch check refuses (count 0)" (listing_count lst = 0);
  (* The local-granted twin: the same relative pattern IS the local app. *)
  let lk, lks = M1_rev11.tok ~grants:leaf_grants l (h c) in
  let lst = wire_env p cc ~by:c ~uri:"system/tree" ~op:"get" ~target:"app/r14/" ~cap_h:lk.Model.hash [ lk; lks; lpe p ] in
  check "B8 ANTECEDENT: under a LOCAL-granted app/* the same listing shows it (count 1)" (status_code lst = ok200 && listing_count lst = 1);
  check "B8 ... and check_path_permission agrees in each frame"
    (Capability.check_path_permission_in ~local_peer:lp ~frame:lp ~operation:"get" ~path:(abs p "app/r14/x") ~token:lk ~handler_pattern:"system/tree"
     && not (Capability.check_path_permission_in ~local_peer:lp ~frame:f.Identity.peer_id ~operation:"get" ~path:(abs p "app/r14/x") ~token:leaf ~handler_pattern:"system/tree"))

(* ── B9 -- delegate per landed section 6.2 ─────────────────────────────────── *)
let b9 ~check =
  let p = fresh '\xd4' in
  let l = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\xd5') in
  let ga = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/a/*" ] in
  let gb = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/b/*" ] in
  let deleg_cap = grant ~handlers:[ "system/capability" ] ~operations:[ "delegate" ] ~resources:[ "*" ] in
  (* The presented capability covers delegate and app/a only. *)
  let caller_cap, _ = Peer.mint_token p ~grantee_hash:(h l) ~grants:[ deleg_cap; ga ] () in
  let parent_to (who : Identity.t) grants = fst (Peer.mint_token p ~grantee_hash:(h who) ~grants ()) in
  let wide_cap, _ = Peer.mint_token p ~grantee_hash:(h l) ~grants:[ deleg_cap; ga; gb ] () in
  let delegate ?(caller = caller_cap) ?(carry = []) parent_h child =
    let params =
      Model.make ~typ:"system/capability/delegate-request"
        (Cbor.Map [ (Cbor.Text "parent", Cbor.Bytes parent_h); (Cbor.Text "grants", Cbor.Array child) ])
    in
    let exec = Wire.make_execute ~request_id:"b9" ~uri:"system/capability" ~operation:"delegate" ~params ~author:(h l) () in
    let o = Peer.capability_handler p ~included:(inc (caller :: carry)) exec ~caller_cap:(Some caller) in
    (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  let pab = parent_to l [ ga; gb ] in
  row ~check "B9 ANTECEDENT: parent held by the caller, child within parent AND caller -> 200" (delegate ~carry:[ pab ] pab.Model.hash [ ga ]) ok200;
  row ~check "B9 child within the PARENT but beyond the presented capability -> 200 (bounded by the parent link)"
    (delegate ~carry:[ pab ] pab.Model.hash [ gb ]) ok200;
  let pa = parent_to l [ ga ] in
  row ~check "B9 child within the presented capability but beyond the PARENT -> 403 scope_exceeds_authority"
    (delegate ~caller:wide_cap ~carry:[ pa ] pa.Model.hash [ ga; gb ]) sea;
  let px = parent_to x [ ga; gb ] in
  row ~check "B9 parent.grantee is NOT the caller -> 403 capability_denied" (delegate ~carry:[ px ] px.Model.hash [ ga ]) denied;
  row ~check "B9 a parent that resolves nowhere -> 403 capability_denied" (delegate (String.make 1 '\x00' ^ String.make 32 '\x6b') [ ga ]) denied

(* ── confirms ────────────────────────────────────────────────────────────────── *)
let confirms ~check =
  let p = fresh '\xd6' in
  let l = p.Peer.identity in
  let o = Identity.of_seed (String.make 32 '\xd7') and x = Identity.of_seed (String.make 32 '\xd8') in
  let oc = establish p o in
  let ok, oks = Peer.mint_token p ~grantee_hash:(h o) ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "system/capability/*" ] ] () in
  let put target e = wire p oc ~by:o ~uri:"system/tree" ~op:"put" ~params:(M1_rev11.put_params e) ~target ~cap_h:ok.Model.hash [ ok; oks; lpe p ] in
  let junk = Model.make ~typ:"primitive/any" (Cbor.Map [ u64 "c" 1L ]) in
  row ~check "CONFIRM raw tree:put at system/capability/policy/{x} under a covering grant -> 200 (no content check)" (put ("system/capability/policy/" ^ x.Identity.peer_id) junk) ok200;
  row ~check "CONFIRM raw tree:put at system/capability/grants/{x} -> 200" (put "system/capability/grants/app/c" junk) ok200;
  let t, ts = M1_rev11.tok ~extra:[ u64 "created_at" (now ()) ] l (h x) in
  row ~check "CONFIRM raw tree:put at system/capability/revocations/{hex} -> 200" (put ("system/capability/revocations/" ^ Model.hex (h o)) junk) ok200;
  let xc = establish p x in
  let use () = wire p xc ~by:x ~cap_h:t.Model.hash [ t; ts; lpe p ] in
  row ~check "CONFIRM ANTECEDENT: T serves" (use ()) ok200;
  row ~check "CONFIRM revoke T" (revoke p t.Model.hash) ok200;
  row ~check "CONFIRM T revoked -> 403 capability_revoked" (use ()) revoked;
  row ~check "CONFIRM unbinding the marker (a deletion marker over it, by raw tree:put) -> 200"
    (put ("system/capability/revocations/" ^ Model.hex t.Model.hash) M1_rev11.deletion) ok200;
  row ~check "CONFIRM ... restores what it revoked: T serves again" (use ()) ok200;
  check "CONFIRM no revocation opt-out (no src/ file mentions supports_revocation)" (M1_rev11.src_mentions "supports_revocation" = [])

let rev14 ~check =
  List.iter (fun (n, f) -> M1_rev11.guard ~check n f)
    [ ("X1", x1); ("X2", x2); ("X3", x3); ("B1", b1); ("B2", b2); ("B3", b3); ("B4a", b4a); ("B4b", b4b);
      ("B5", b5); ("B6", b6); ("B7", b7); ("B8", b8); ("B9", b9); ("CONFIRM", confirms) ]
