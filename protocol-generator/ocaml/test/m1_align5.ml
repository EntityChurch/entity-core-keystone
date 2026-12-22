(* M1 alignment round (2026-12-07): four items the five M1 peers align on, read as text in
   v0.8.4 ENTITY-CORE-PROTOCOL.md and the -F / -G drafts. Each row drives the real code;
   each refusal has a control that proves the input reached the code.

     A1   §6.2 *`revoke` and `configure` are authorized on the path they write* (0.8.3.42):
          the capability handler runs check_grant_covers("system/capability", op,
          {targets:[P]}, caller_capability, local_peer_id), P =
          system/capability/revocations/{hex(params.token)} / policy/{params.peer_pattern};
          DENY -> 403 capability_denied, nothing written. Over the REAL Peer.dispatch: grant 1
          passes dispatch (handlers system/capability, the op, EXECUTE.resource absent) but
          does not cover P; grant 2 covers P with `peers: {include:[Q]}` -> 403, nothing
          written, for revoke AND configure. Controls: grant 2's `peers` absent -> 200.
          Then the two places this peer's check_grant_covers had drifted from §5.2 (the
          FRAME, and the CONSTRAINTS skip), and an AGREEMENT table: on every input below,
          check_grant_covers and the function these sites called before
          (check_path_permission_in in the granter's frame) answer alike -- after G1 there is
          no input on these concrete paths on which they differ.
     A2   -F §11.3 ("An entry that does not decode ... still fails the naming closed") and
          F6's one `minted_under` predicate; OUR fail-closed reading: a `minted_under` that is
          present but not a byte string DOES NOT DECODE. Every reader refuses the entry --
          the handler-grant dispatch (Peer.own_grant_verdict) and policy resolution
          (Peer.entry_usable, through the real handshake) -- and the withdrawal naming
          (Peer.issued_roots_for) ERRORS. Controls: absent -> admitted / named; valid bytes
          -> the existing behaviour.
     A3   §6.2 "A compiled handler the peer installs itself with an empty grant scope
          receives no grant" -- grant scope = requested_scope and internal_scope; "max_scope
          does not count". system/tree is that handler (internal_scope [], max_scope
          get+put over every local path): no grant at install, and at dispatch with its grant absent it
          is served (§6.8 item 1's exception), not 403 permission_denied. One predicate
          (Peer.declares_no_scope) at install and dispatch. Control: system/capability
          (compiled, non-empty internal_scope), grant unbound -> 403 permission_denied.
     A4   With --validate OFF the §7a conformance handlers are not consulted by the
          no-scope test (Peer.own_no_scope): a handler entity written into the tree at
          system/validate/echo answers exactly as the same entity at an uninstalled app path
          (not served). Control: --validate on -> echo is the peer's own no-scope handler,
          served.

   GREEN FROM THE START (evidence, not failure): A1's wire rows (after G1 the old site,
   check_path_permission_in, already read `peers` and skipped constraints), A2, A3, A4. RED
   BEFORE: the frame and constraints rows on check_grant_covers itself (plants P-A1F / P-A1C
   restore exactly the old code).

   PLANTS (measured 2026-12-07, each a scratch edit of a src/ file, the suite run, the file
   restored from a saved copy; the unplanted suite ran 3135 green):
     P-A1   check_grant_covers reads every grant as `peers` absent ({g with peers = None})
                                 -> 9 red: A1 revoke/configure "peers {include:[Q]}" 4, the
            agreement rows for {include:[Q]} and {include:[*], exclude:[local]} 4, and
            m1_k13 "EP (v) control: peers [*] covers entity://{other}/..."
     P-A1F  check_grant_covers' resources read in the LOCAL frame (the code before this round)
                                 -> 3 red: "A1 frame: granter X ... relative -> DENY" and the
            two "foreign granter, relative resources" agreement rows
     P-A1C  check_grant_covers' constraints skip dropped (the code before this round)
                                 -> 6 red: the four "A1 constraints" rows and the two
            "an undeclared constraints key" agreement rows
     P-A2   Peer.stored_link reads a present non-bytes `minted_under` as absent
                                 -> 12 red: every "A2 handler grant ..." and "A2 policy entry
            ..." refusal row (dispatch, validate_own_grant, entry_usable, the handshake, the
            naming), text string and integer
     P-A3   Peer.declares_no_scope counts max_scope (`&& max_scope_for pattern = None`)
                                 -> 6 red: A3 install, one-predicate, dispatch (403
            permission_denied), and m1_session S0 / SA B2, m1_rev14 B1
     P-A4   Peer.own_no_scope consults the conformance handlers with --validate off
                                 -> 3 red: "A4 --validate off: own_no_scope ... false", "...
            answers as the same entity at an uninstalled path" and "... is not served" (the
            planted peer SERVED the tree-written echo entity: its compiled body ran) *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "AL5 %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("AL5 " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let pd = (403, "permission_denied")

let m = M1_k2.m
let h = M1_k2.h
let fresh = M1_k2.fresh
let send = M1_k2.send
let abs = M1_roundf.abs
let any = M1_roundf.any

let text_arr l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)
let sc incl = m [ ("include", text_arr incl) ]
let gr ?peers ?(extra = []) ~handlers ~operations ~resources () =
  m ([ ("handlers", sc handlers); ("operations", sc operations); ("resources", sc resources) ]
     @ (match peers with Some p -> [ ("peers", sc p) ] | None -> [])
     @ extra)

(* Q: a canonical peer-id other than the local peer's *)
let q_id = (Identity.of_seed (String.make 32 '\x5e')).Identity.peer_id

(* ── A1 ──────────────────────────────────────────────────────────────────────── *)

(* A caller Y on a fresh peer, under a peer-minted token whose grants are
   [grant 1 (passes dispatch, does not cover P); grant 2 (covers P, [g2_peers] / [g2_extra])]. *)
let a1_drive c ~op ?g2_peers ?(g2_extra = []) ~(p_sub : string) (k : Peer.t -> Peer.conn -> Identity.t -> Model.entity * Model.entity -> 'a) =
  let p = fresh c in
  let y = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let g1 = gr ~handlers:[ "system/capability" ] ~operations:[ op ] ~resources:[ "app/al5/none/*" ] () in
  let g2 = gr ?peers:g2_peers ~extra:g2_extra ~handlers:[ "system/capability" ] ~operations:[ op ] ~resources:[ p_sub ] () in
  let tok = Peer.mint_token p ~grantee_hash:(h y) ~grants:[ g1; g2 ] () in
  let conn = Sess.establish p y in
  k p conn y tok

let a1_revoke ?g2_peers ?g2_extra c =
  let target = "\x00" ^ String.make 32 '\x71' in
  a1_drive c ~op:"revoke" ?g2_peers ?g2_extra ~p_sub:"system/capability/revocations/*" (fun p conn y (k, ks) ->
      let st =
        status_code
          (send p conn ~by:y ~uri:"system/capability" ~op:"revoke" ~params:(any [ ("token", Cbor.Bytes target) ]) ~cap:k [ ks ])
      in
      (st, Capability.revocation_marker_exists ~local_peer:p.Peer.local_peer ~store:p.Peer.store target))

let a1_configure ?g2_peers ?g2_extra c =
  let z = (Identity.of_seed (String.make 32 '\x72')).Identity.peer_id in
  a1_drive c ~op:"configure" ?g2_peers ?g2_extra ~p_sub:"system/capability/policy/*" (fun p conn y (k, ks) ->
      let entry =
        Model.make ~typ:"system/capability/policy-entry" (m [ ("peer_pattern", Cbor.Text z); ("grants", Cbor.Array []) ])
      in
      let st = status_code (send p conn ~by:y ~uri:"system/capability" ~op:"configure" ~params:entry ~cap:k [ ks ]) in
      (st, M1_roundf.policy_at p z <> None))

let a1 ~check =
  (* revoke *)
  let st, written = a1_revoke ~g2_peers:[ q_id ] '\x40' in
  row ~check "A1 revoke: grant 2 covers the marker path with peers {include:[Q]}" st denied;
  rowb ~check "A1 revoke ... no marker written" (not written);
  let st, written = a1_revoke '\x42' in
  row ~check "A1 revoke control: grant 2's peers absent" st ok200;
  rowb ~check "A1 revoke control ... the marker is written" written;
  (* configure *)
  let st, written = a1_configure ~g2_peers:[ q_id ] '\x44' in
  row ~check "A1 configure: grant 2 covers policy/{peer_pattern} with peers {include:[Q]}" st denied;
  rowb ~check "A1 configure ... no policy entry written" (not written);
  let st, written = a1_configure '\x46' in
  row ~check "A1 configure control: grant 2's peers absent" st ok200;
  rowb ~check "A1 configure control ... the entry is written" written;
  (* §5.6 / §5.2 constraints_declared (0.8.3.42): an entry carrying a `constraints` key
     system/capability does not declare is unreadable for it at check_grant_covers. *)
  let k1 = [ ("constraints", m [ ("al5_key", Cbor.Uint 1L) ]) ] in
  let st, written = a1_revoke ~g2_extra:k1 '\x48' in
  row ~check "A1 constraints: revoke, grant 2 covers P and carries an undeclared constraints key" st denied;
  rowb ~check "A1 constraints: ... no marker written" (not written);
  let st, written = a1_configure ~g2_extra:k1 '\x4a' in
  row ~check "A1 constraints: configure, grant 2 covers P and carries an undeclared constraints key" st denied;
  rowb ~check "A1 constraints: ... no policy entry written" (not written);
  (* §5.2 `frame = frame_of(capability, ...)`, in process: a token granted by X (foreign),
     resources RELATIVE -- read in X's frame they name X's tree, not this peer's. *)
  let p = fresh '\x4c' in
  let lp = p.Peer.local_peer in
  let x = Identity.of_seed (String.make 32 '\x4d') in
  let me = p.Peer.identity in
  let res hh =
    if String.equal hh (h x) then Some x.Identity.peer_entity
    else if String.equal hh me.Identity.identity_hash then Some me.Identity.peer_entity
    else None
  in
  let tok_by (g : Identity.t) grants =
    Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h g)); ("grantee", Cbor.Bytes (h x)); ("grants", Cbor.Array grants) ])
  in
  let marker = "system/capability/revocations/" ^ Model.hex ("\x00" ^ String.make 32 '\x71') in
  let covers ?(resolve_fn = res) tok =
    Capability.check_grant_covers ~local_peer:lp ~resolve_fn ~handler_path:"system/capability" ~operation:"revoke"
      ~resource_target:(Some (m [ ("targets", text_arr [ marker ]) ])) (Some tok)
  in
  let rv resources = [ gr ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources () ] in
  rowb ~check "A1 frame: granter X (foreign), resources relative `system/capability/revocations/*` -> DENY (X's tree)"
    (covers (tok_by x (rv [ "system/capability/revocations/*" ])) = Capability.Deny);
  rowb ~check "A1 frame control: granter X, resources ABSOLUTE under the local peer -> ALLOW"
    (covers (tok_by x (rv [ "/" ^ lp ^ "/system/capability/revocations/*" ])) = Capability.Allow);
  rowb ~check "A1 frame control: granter the local peer, resources relative -> ALLOW"
    (covers (tok_by me (rv [ "system/capability/revocations/*" ])) = Capability.Allow);
  rowb ~check "A1 frame: the granter does not resolve (frame null) -> DENY"
    (covers ~resolve_fn:(fun _ -> None) (tok_by me (rv [ "system/capability/revocations/*" ])) = Capability.Deny);
  (* AGREEMENT: check_grant_covers vs the function these sites called before, on P. *)
  let old_site ~operation ~path tok =
    match Capability.granter_frame ~local_peer:lp ~resolve_fn:res tok with
    | None -> false
    | Some frame ->
        Capability.check_path_permission_in ~local_peer:lp ~frame ~operation ~path:("/" ^ lp ^ "/" ^ path) ~token:tok
          ~handler_pattern:"system/capability"
  in
  let new_site ~operation ~path tok =
    Capability.check_grant_covers ~local_peer:lp ~resolve_fn:res ~handler_path:"system/capability" ~operation
      ~resource_target:(Some (m [ ("targets", text_arr [ path ]) ])) (Some tok)
    = Capability.Allow
  in
  let pol = "system/capability/policy/default" in
  let g ?peers ?extra ?(h = [ "system/capability" ]) ?(o = [ "revoke"; "configure" ]) r = gr ?peers ?extra ~handlers:h ~operations:o ~resources:r () in
  let gx incl excl =
    m [ ("handlers", sc [ "system/capability" ]); ("operations", sc [ "revoke"; "configure" ]);
        ("resources", m [ ("include", text_arr incl); ("exclude", text_arr excl) ]) ]
  in
  let cases =
    [ ("covering, peers absent", tok_by me [ g [ "system/capability/*" ] ]);
      ("peers {include:[Q]}", tok_by me [ g ~peers:[ q_id ] [ "system/capability/*" ] ]);
      ("peers {include:[*]}", tok_by me [ g ~peers:[ "*" ] [ "system/capability/*" ] ]);
      ("peers {include:[local]}", tok_by me [ g ~peers:[ lp ] [ "system/capability/*" ] ]);
      ("peers {include:[*], exclude:[local]}",
        tok_by me [ gr ~extra:[ ("peers", m [ ("include", text_arr [ "*" ]); ("exclude", text_arr [ lp ]) ]) ]
                      ~handlers:[ "system/capability" ] ~operations:[ "revoke"; "configure" ] ~resources:[ "system/capability/*" ] () ]);
      ("peers holding a non-peer-id (unreadable)", tok_by me [ g ~peers:[ "nope" ] [ "system/capability/*" ] ]);
      ("an undeclared constraints key", tok_by me [ g ~extra:[ ("constraints", m [ ("k", Cbor.Uint 1L) ]) ] [ "system/capability/*" ] ]);
      ("an empty constraints map", tok_by me [ g ~extra:[ ("constraints", m []) ] [ "system/capability/*" ] ]);
      ("handlers *", tok_by me [ g ~h:[ "*" ] [ "system/capability/*" ] ]);
      ("handlers system/tree only", tok_by me [ g ~h:[ "system/tree" ] [ "system/capability/*" ] ]);
      ("operations * ", tok_by me [ g ~o:[ "*" ] [ "system/capability/*" ] ]);
      ("operations get only", tok_by me [ g ~o:[ "get" ] [ "system/capability/*" ] ]);
      ("resources exclude covering P", tok_by me [ gx [ "system/capability/*" ] [ marker; pol ] ]);
      ("resources absolute /*/system/capability/*", tok_by me [ g [ "/*/system/capability/*" ] ]);
      ("foreign granter, relative resources", tok_by x [ g [ "system/capability/*" ] ]);
      ("foreign granter, absolute local resources", tok_by x [ g [ "/" ^ lp ^ "/system/capability/*" ] ]);
      ("granter absent", Model.make ~typ:"system/capability/token" (m [ ("grants", Cbor.Array [ g [ "system/capability/*" ] ]) ]));
      ("not a token type", Model.make ~typ:"primitive/any" (m [ ("granter", Cbor.Bytes (h me)); ("grants", Cbor.Array [ g [ "system/capability/*" ] ]) ]));
      ("grants absent", Model.make ~typ:"system/capability/token" (m [ ("granter", Cbor.Bytes (h me)) ]));
      ("a grant missing `operations` (unreadable)",
        tok_by me [ m [ ("handlers", sc [ "system/capability" ]); ("resources", sc [ "system/capability/*" ]) ] ]);
      ("an unmatchable resources exclude", tok_by me [ gx [ "system/capability/*" ] [ "../x" ] ]) ]
  in
  let antecedent_allow = ref 0 and antecedent_deny = ref 0 in
  List.iter
    (fun (what, tok) ->
      List.iter
        (fun (operation, path) ->
          let o = old_site ~operation ~path tok and n = new_site ~operation ~path tok in
          if n then incr antecedent_allow else incr antecedent_deny;
          rowb ~check (Printf.sprintf "A1 agree (%s on %s): %s -- old %b, check_grant_covers %b" operation path what o n) (o = n))
        [ ("revoke", marker); ("configure", pol) ])
    cases;
  (* the table is not vacuous: it holds both verdicts *)
  rowb ~check "A1 agree ANTECEDENT: the table holds ALLOW and DENY cases" (!antecedent_allow > 0 && !antecedent_deny > 0)

(* ── A2 ──────────────────────────────────────────────────────────────────────── *)

let with_minted_under (e : Model.entity) (mu : Cbor.t option) : Model.entity =
  let kvs = match e.Model.data with Cbor.Map kvs -> List.filter (fun (k, _) -> k <> Cbor.Text "minted_under") kvs | _ -> [] in
  Model.make ~typ:e.Model.typ (Cbor.Map (kvs @ match mu with Some v -> [ (Cbor.Text "minted_under", v) ] | None -> []))

(* a handler R registered at its request on a fresh peer, its stored grant re-signed with
   [mu] as `minted_under` ([`Keep] = as register wrote it). Answers (dispatch through it,
   validate_own_grant, the naming for R). *)
let a2_grant c (mu : [ `Keep | `Set of Cbor.t option ]) =
  let p = fresh c in
  let r = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let w = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 2) land 0xff))) in
  let rconn, t1 = M1_k2.handshake p r in
  let pat = "app/al5/a2g" in
  let reg = M1_roundf.register p rconn ~by:r t1 pat in
  let gpath = Capability.grant_path_for ~local_peer:p.Peer.local_peer pat in
  let stored = Store.get_at p.Peer.store ~path:gpath in
  (match mu, stored with
   | `Set v, Some g ->
       let g' = with_minted_under g v in
       Store.bind p.Peer.store ~path:gpath g';
       Store.bind p.Peer.store ~path:(abs p ("system/signature/" ^ Model.hex g'.Model.hash)) (Identity.sign_entity p.Peer.identity g')
   | _ -> ());
  let wconn = Sess.establish p w in
  (reg, stored <> None, M1_roundf.call p w wconn pat, Peer.validate_own_grant p pat <> None, M1_roundf.named p r)

(* a policy entry for R2 at policy/{hex(R2)}, `minted_under` [mu] (a [`Live] = the hash of a
   live root the peer minted). Answers (entry_usable, the handshake's token mentions the
   entry's grant, the naming for R2). *)
let a2_policy c (mu : [ `Absent | `Live | `V of Cbor.t ]) =
  let p = fresh c in
  let r2 = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let ga = gr ~handlers:[ "app/al5p" ] ~operations:[ "get" ] ~resources:[ "app/al5p/*" ] () in
  let link =
    match mu with
    | `Absent -> None
    | `V v -> Some v
    | `Live -> Some (Cbor.Bytes (fst (Peer.mint_token p ~grantee_hash:(h r2) ~grants:[ ga ] ())).Model.hash)
  in
  let entry =
    Model.make ~typ:"system/capability/policy-entry"
      (m ([ ("peer_pattern", Cbor.Text (Model.hex (h r2))); ("grants", Cbor.Array [ ga ]) ]
          @ match link with Some v -> [ ("minted_under", v) ] | None -> []))
  in
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h r2))) entry;
  let usable = Peer.entry_usable p entry in
  let _, (tok, _) = M1_k2.handshake p r2 in
  let delivered = match Model.field tok "grants" with Some (Cbor.Array l) -> l | _ -> [] in
  (usable, List.mem ga delivered, M1_roundf.named p r2)

let a2 ~check =
  (* handler-grant reader *)
  let reg, held, call, valid, named = a2_grant '\x50' `Keep in
  row ~check "A2 ANTECEDENT: R registers a handler at its request" reg ok200;
  rowb ~check "A2 ANTECEDENT: its grant is stored" held;
  row ~check "A2 control: minted_under as register wrote it (bytes) -> the dispatch is served" call ok200;
  rowb ~check "A2 control: ... validate_own_grant admits it, and the naming answers" (valid && named <> None);
  List.iter
    (fun (what, v, c) ->
      let _, _, call, valid, named = a2_grant c (`Set (Some v)) in
      row ~check ("A2 handler grant, minted_under a " ^ what ^ " -> the dispatch through it") call pd;
      rowb ~check ("A2 handler grant, minted_under a " ^ what ^ " -> validate_own_grant refuses") (not valid);
      rowb ~check ("A2 handler grant, minted_under a " ^ what ^ " -> the withdrawal naming is INCOMPLETE (-F F14)") (named = None))
    [ ("text string", Cbor.Text "not-a-hash", '\x53'); ("integer", Cbor.Uint 7L, '\x56') ];
  let _, _, call, valid, named = a2_grant '\x59' (`Set None) in
  row ~check "A2 control: handler grant, minted_under ABSENT -> the dispatch is served" call ok200;
  rowb ~check "A2 control: ... validate_own_grant admits it, and the naming answers" (valid && named <> None);
  (* policy-entry reader *)
  List.iter
    (fun (what, v, c) ->
      let usable, mentioned, named = a2_policy c (`V v) in
      rowb ~check ("A2 policy entry, minted_under a " ^ what ^ " -> entry_usable refuses") (not usable);
      rowb ~check ("A2 policy entry, minted_under a " ^ what ^ " -> the handshake's token carries none of its grants")
        (not mentioned);
      rowb ~check ("A2 policy entry, minted_under a " ^ what ^ " -> the withdrawal naming is INCOMPLETE (-F F14)") (named = None))
    [ ("text string", Cbor.Text "not-a-hash", '\x60'); ("integer", Cbor.Uint 7L, '\x62') ];
  let usable, mentioned, named = a2_policy '\x64' `Absent in
  rowb ~check "A2 control: policy entry, minted_under ABSENT -> usable, its grant delivered, the naming answers"
    (usable && mentioned && named <> None);
  let usable, mentioned, named = a2_policy '\x66' `Live in
  rowb ~check "A2 control: policy entry, minted_under a live root's hash -> usable, its grant delivered, the naming answers"
    (usable && mentioned && named <> None)

(* ── A3 ──────────────────────────────────────────────────────────────────────── *)

let a3 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x68') ~open_grants:false () in
  let tree_entity = Store.get_at p.Peer.store ~path:(abs p "system/tree") in
  rowb ~check "A3 ANTECEDENT: system/tree is compiled (no expression_path), internal_scope [], max_scope non-empty"
    (match tree_entity with
     | Some e ->
         Model.field e "expression_path" = None
         && Model.field e "internal_scope" = Some (Cbor.Array [])
         && (match Model.field e "max_scope" with Some (Cbor.Array (_ :: _)) -> true | _ -> false)
     | None -> false);
  rowb ~check "A3 install: system/tree receives NO grant (max_scope does not count)"
    (Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer "system/tree") = None);
  rowb ~check "A3 one predicate: declares_no_scope system/tree (install) and own_no_scope (dispatch) agree"
    (Peer.declares_no_scope "system/tree" && Peer.own_no_scope p "system/tree");
  (* dispatch with the grant absent (unbound, in case install wrote one) *)
  M1_rules.unbind_grant p "system/tree";
  row ~check "A3 dispatch: system/tree, its grant absent -> served (the no-grant-scope exception), not 403 permission_denied"
    (M1_rules.drive p ~handlers:[ "system/tree" ] ~ops:[ "get" ] "system/tree" "get") ok200;
  (* control: a compiled handler WITH a grant scope, its grant absent *)
  rowb ~check "A3 control ANTECEDENT: system/capability declares a grant scope, and holds a grant"
    ((not (Peer.declares_no_scope "system/capability"))
     && Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer "system/capability") <> None);
  M1_rules.unbind_grant p "system/capability";
  row ~check "A3 control: system/capability (non-empty internal_scope), its grant absent"
    (M1_rules.drive p ~handlers:[ "system/capability" ] ~ops:[ "revoke" ] "system/capability" "revoke") pd

(* ── A4 ──────────────────────────────────────────────────────────────────────── *)

let a4 ~check =
  let off = Peer.create ~seed:(String.make 32 '\x6a') ~open_grants:false ~conformance:false () in
  let on = Peer.create ~seed:(String.make 32 '\x6c') ~open_grants:false ~conformance:true () in
  rowb ~check "A4 --validate off: own_no_scope system/validate/echo is false (not consulted)"
    (not (Peer.own_no_scope off "system/validate/echo"));
  rowb ~check "A4 control: --validate on: own_no_scope system/validate/echo is true"
    (Peer.own_no_scope on "system/validate/echo");
  let echo off_or_on = M1_rules.drive off_or_on ~handlers:[ "system/validate/echo" ] ~ops:[ "echo" ] "system/validate/echo" "echo" in
  row ~check "A4 --validate off: a dispatch to system/validate/echo (not installed)" (echo off) (404, "handler_not_found");
  row ~check "A4 control: --validate on: the dispatch to system/validate/echo is served" (echo on) ok200;
  (* the same compiled, no-scope handler entity written into the tree at echo's path and at
     an uninstalled app path: with --validate off they answer alike, and neither is served *)
  let write (p : Peer.t) pattern =
    Store.bind p.Peer.store ~path:(abs p pattern)
      (Model.make ~typ:"system/handler"
         (m [ ("interface", Cbor.Text ("system/handler/" ^ pattern)); ("internal_scope", Cbor.Array []) ]))
  in
  write off "system/validate/echo";
  write off "app/al5/a4";
  let at_echo = echo off in
  let at_app = M1_rules.drive off ~handlers:[ "app/al5/a4" ] ~ops:[ "echo" ] "app/al5/a4" "echo" in
  rowb ~check "A4 ANTECEDENT: --validate off, the written entity at echo's path resolves (not 404)"
    (at_echo <> (404, "handler_not_found"));
  row ~check "A4 --validate off: tree-written echo answers as the same entity at an uninstalled path" at_echo at_app;
  rowb ~check "A4 --validate off: ... and is not served" (fst at_echo <> 200)

let align5 ~check =
  a1 ~check;
  a2 ~check;
  a3 ~check;
  a4 ~check
