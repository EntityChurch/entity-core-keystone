(* Core 0.8.3.32 (2026-11-09): its two behaviour changes. Read off the vendored text
   (shared/spec-data/v0.8.3.32/ENTITY-CORE-PROTOCOL.md), never off the oracle or another
   peer; go's port (keystone go M1) was read for the arm table only.

     X12   §5.5a surface 4, "A mint at a caller's request": the subset check reads what is
           MINTED in this peer's frame and the PRESENTED capability in its granter's --
           canon(new, local) <= canon(presented, granter(presented)), resources only. A
           chain R : P -> X (grants /{X}/data/* ), L : X -> C (parent R, grants `data/*`,
           which in X's frame is /{X}/data/* ); C presents L. Driven over an established
           connection through Peer.dispatch, so the whole section 6.5 chain runs.
             request (open grants, so no policy ceiling masks the frame):
               A  data/*          -> 403 scope_exceeds_authority  (= /{P}/data/* )
               A' /{P}/data/*     -> 403
               B  /{X}/data/sub/* -> 200
               B' /{X}/data/*     -> 200
               B2 data/sub/*      -> 403  (= /{P}/data/sub/* )
               C  L naming /{P}/data/* (R covers it), ask data/* -> 200
               D  a root P -> C data/*, ask data/* -> 200 (the same-peer control)
             configure / register, in both postures: data/* -> 403 and nothing written;
             /{X}/data/* -> 200 and written.
     X12D  delegate, in process (same-peer-only on the wire: 501): its bound is the PARENT
           link read in the parent's granter's frame (§5.5a surfaces 2/4, is_attenuated's
           frame_of), the child -- this peer's mint -- locally. Excludes travel with their
           own pattern's frame. An unresolvable parent granter admits nothing.
     X2    §6.2 "The peer's own keep and a remote caller's differ [MUST] (0.8.3.32)": the
           remote order rung by rung, each refusal beside a control that differs in that
           rung only, and the author's pointer unwritten after every refusal; and §4.4,
           system/signature:keep is not in the discovery floor.

   Every row is named "V32 ..." (m1_rev12 already owns bare "X2" names).
   PLANTS (2026-11-09, each in a scratch copy of this peer under /tmp mounted over
   protocol-generator/ocaml in the toolchain image, never this tree; every plant compiled,
   and the unplanted copy ran 2579 green). Red rows, measured:
     P-X12-LL   within_caller reads the presented side locally (local-both, the pre-.32
                shape)          -> 26: V32 X12 request A, A', B, B', B2; configure and
                                   register, both arms, both postures (16); X12D the four
                                   frame rows and the exclude ALLOW row
     P-X12-CC   the minted side read in the presented capability's granter's frame
                (caller-both)   -> 13: V32 X12 request A, B2, C; configure / register
                                   data/* and their nothing-written rows, both postures
                                   (8); X12D child data/*, child exclude data/secret/*
     P-X12-DL   delegate's parent read locally (mint_bounded's holder arm bypasses the
                frame; request is unaffected) -> 5: the X12D frame rows and exclude ALLOW
     P-X12-FB   an unresolvable granter falls back to the local frame -> 1: X12D "the
                parent's granter does not resolve"
     P-X2-GET   drop the get-P check -> 7: V32 X2 "P outside get" (2), "keep over every
                path but no get of P", two pointer-unwritten rows, the control's stored
                row; and C5-AUTH "keep over every path, no system/tree get of P"
     P-X2-SIGNER drop signer = author -> 2: V32 X2 "another signer" and its S-pointer row
     P-X2-SIGPATH drop the system/signature/ refusal -> 1: V32 X2 "P under
                system/signature/"
     P-X2-HELD  held := Store.held (bound anywhere or retained) -> 6: V32 X2 the four held
                rows, the held pointer-unwritten row, the control's stored row *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let h (i : Identity.t) = i.Identity.identity_hash
let lpe (p : Peer.t) = p.Peer.identity.Identity.peer_entity
let row = M1_rev4.row
let ok200 = M1_rev4.ok200
let sea = (403, "scope_exceeds_authority")
let denied = (403, "capability_denied")

let scope_ex incl excl =
  Cbor.Map ([ (Cbor.Text "include", text_arr incl) ] @ if excl = [] then [] else [ (Cbor.Text "exclude", text_arr excl) ])

(* A data grant over [res] (every handler, operation and peer), and the mint grant L
   needs to reach request / configure / register. *)
let g_data ?(excl = []) res =
  Cbor.Map
    [ (Cbor.Text "handlers", scope_ex [ "*" ] []); (Cbor.Text "operations", scope_ex [ "*" ] []);
      (Cbor.Text "resources", scope_ex res excl); (Cbor.Text "peers", scope_ex [ "*" ] []) ]

let g_mint (pp : string) =
  Cbor.Map
    [ (Cbor.Text "handlers", scope_ex [ "system/capability"; "system/handler"; "system/tree" ] []);
      (Cbor.Text "operations", scope_ex [ "request"; "configure"; "register"; "delegate" ] []);
      (Cbor.Text "resources", scope_ex [ "/" ^ pp ^ "/system/*" ] []); (Cbor.Text "peers", scope_ex [ "*" ] []) ]

let tok = M1_rev11.tok

(* ── X12 ────────────────────────────────────────────────────────────────────── *)

type env = { p : Peer.t; x : Identity.t; c : Identity.t; pp : string; xp : string; conn : Peer.conn }

let env ~open_grants seed =
  let p = Peer.create ~seed:(String.make 32 seed) ~open_grants ~conformance:true () in
  let x = Identity.of_seed (String.make 32 (Char.chr ((Char.code seed + 1) land 0xff))) in
  let c = Identity.of_seed (String.make 32 (Char.chr ((Char.code seed + 2) land 0xff))) in
  { p; x; c; pp = p.Peer.local_peer; xp = x.Identity.peer_id; conn = establish p c }

(* R (P -> X, [r_res]) and L (X -> C under R, [l_res]): L and everything to carry. *)
let chain e r_res l_res =
  let r, rs = tok ~grants:[ g_data r_res; g_mint e.pp ] e.p.Peer.identity (h e.x) in
  let l, ls = tok ~parent:r ~grants:[ g_data l_res; g_mint e.pp ] e.x (h e.c) in
  (l, [ l; ls; r; rs; e.x.Identity.peer_entity; lpe e.p ])

let send e ~uri ~op ?target params ((cap : Model.entity), carry) =
  M1_rev11.wire e.p e.conn ~by:e.c ~uri ~op ~params ?target ~cap_h:cap.Model.hash carry

let request e lc ask =
  send e ~uri:"system/capability" ~op:"request"
    (Model.make ~typ:"system/capability/request" (Cbor.Map [ (Cbor.Text "grants", Cbor.Array [ g_data [ ask ] ]) ]))
    lc

let x12_request ~check =
  let e = env ~open_grants:true '\x31' in
  let lc = chain e [ "/" ^ e.xp ^ "/data/*" ] [ "data/*" ] in
  List.iter
    (fun (arm, ask, want) -> row ~check ("V32 X12 request " ^ arm) (request e lc ask) want)
    [ ("A  data/* (= /P/data/*, outside L)", "data/*", sea);
      ("A' /P/data/* (absolute, outside L)", "/" ^ e.pp ^ "/data/*", sea);
      ("B  /X/data/sub/* (inside L)", "/" ^ e.xp ^ "/data/sub/*", ok200);
      ("B' /X/data/* (equal to L)", "/" ^ e.xp ^ "/data/*", ok200);
      ("B2 data/sub/* (= /P/data/sub/*)", "data/sub/*", sea) ];
  let lc_c = chain e [ "/" ^ e.xp ^ "/data/*"; "/" ^ e.pp ^ "/data/*" ] [ "/" ^ e.pp ^ "/data/*" ] in
  row ~check "V32 X12 request C  L's leaf names /P/data/* (R covers it), ask data/*" (request e lc_c "data/*") ok200;
  let rd, rds = tok ~grants:[ g_data [ "data/*" ]; g_mint e.pp ] e.p.Peer.identity (h e.c) in
  row ~check "V32 X12 request D  a root P -> C data/*, ask data/*" (request e (rd, [ rd; rds; lpe e.p ]) "data/*") ok200

let x12_configure_register ~check =
  List.iter
    (fun (posture, open_grants, seed) ->
      let e = env ~open_grants seed in
      let lc = chain e [ "/" ^ e.xp ^ "/data/*" ] [ "data/*" ] in
      let configure dseed res =
        let d = Identity.of_seed (String.make 32 dseed) in
        let pp = Model.hex (h d) in
        let a = send e ~uri:"system/capability" ~op:"configure" (M1_rev14.entry_with pp [ g_data [ res ] ]) lc in
        (a, Store.get_at e.p.Peer.store ~path:(abs e.p ("system/capability/policy/" ^ pp)) <> None)
      in
      let register name res =
        let a =
          send e ~uri:"system/handler" ~op:"register" ~target:("system/handler/" ^ name)
            (M1_rev14.reg_req ~extra:(M1_rev14.rs [ g_data [ res ] ]) name) lc
        in
        (a, M1_rev14.grant_entity e.p name <> None)
      in
      let tag s = "V32 X12 " ^ posture ^ ": " ^ s in
      let a, bound = configure (Char.chr (Char.code seed + 3)) "data/*" in
      row ~check (tag "configure grants data/* (= /P/data/*)") a sea;
      check (tag "... a refused configure wrote no entry") (not bound);
      let a, bound = configure (Char.chr (Char.code seed + 4)) ("/" ^ e.xp ^ "/data/*") in
      row ~check (tag "control: configure grants /X/data/*") a ok200;
      check (tag "control: ... the admitted entry is written") bound;
      let a, bound = register "app/x12/refused" "data/*" in
      row ~check (tag "register requested_scope data/* (= /P/data/*)") a sea;
      check (tag "... a refused register bound no grant") (not bound);
      let a, bound = register "app/x12/admitted" ("/" ^ e.xp ^ "/data/*") in
      row ~check (tag "control: register requested_scope /X/data/*") a ok200;
      check (tag "control: ... the admitted grant is bound") bound)
    [ ("open grants", true, '\x35'); ("discovery floor", false, '\x3a') ]

(* ── X12D: delegate, in process ─────────────────────────────────────────────── *)
let x12_delegate ~check =
  let p = Peer.create ~seed:(String.make 32 '\x41') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\x42') in
  let lp = p.Peer.local_peer and xp = x.Identity.peer_id in
  let deleg = grant ~handlers:[ "system/capability" ] ~operations:[ "delegate" ] ~resources:[ "*" ] in
  let caller_cap, _ = Peer.mint_token p ~grantee_hash:(h l) ~grants:[ deleg; g_data [ "*" ] ] () in
  let delegate ?(carry = []) (parent : Model.entity) child =
    let params =
      Model.make ~typ:"system/capability/delegate-request"
        (Cbor.Map [ (Cbor.Text "parent", Cbor.Bytes parent.Model.hash); (Cbor.Text "grants", Cbor.Array child) ])
    in
    let exec = Wire.make_execute ~request_id:"x12d" ~uri:"system/capability" ~operation:"delegate" ~params ~author:(h l) () in
    let o = Peer.capability_handler p ~included:(inc (caller_cap :: parent :: carry)) exec ~caller_cap:(Some caller_cap) in
    (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  (* the parent X -> L (held by the caller, L), `data/*` = /{X}/data/* in X's frame *)
  let par, _ = tok ~grants:[ g_data [ "data/*" ] ] x (h l) in
  let carry = [ x.Identity.peer_entity ] in
  row ~check "V32 X12D child data/* (= /L/data/*) under a parent X -> L data/* (= /X/data/*)"
    (delegate ~carry par [ g_data [ "data/*" ] ]) sea;
  row ~check "V32 X12D child /X/data/sub/* under the same parent" (delegate ~carry par [ g_data [ "/" ^ xp ^ "/data/sub/*" ] ]) ok200;
  row ~check "V32 X12D child /X/data/* (equal to the parent)" (delegate ~carry par [ g_data [ "/" ^ xp ^ "/data/*" ] ]) ok200;
  row ~check "V32 X12D child /L/data/* (absolute, outside the parent)" (delegate ~carry par [ g_data [ "/" ^ lp ^ "/data/*" ] ]) sea;
  (* excludes travel with their own pattern's frame: the parent's `data/secret/*` is
     /{X}/data/secret/*, and only a child exclude naming THAT covers it *)
  let par_ex, _ = tok ~grants:[ g_data ~excl:[ "data/secret/*" ] [ "data/*" ] ] x (h l) in
  row ~check "V32 X12D parent excludes data/secret/* (= /X/...); child /X/data/* excluding /X/data/secret/*"
    (delegate ~carry par_ex [ g_data ~excl:[ "/" ^ xp ^ "/data/secret/*" ] [ "/" ^ xp ^ "/data/*" ] ]) ok200;
  row ~check "V32 X12D ... child /X/data/* excluding data/secret/* (= /L/data/secret/*: does not cover the parent's)"
    (delegate ~carry par_ex [ g_data ~excl:[ "data/secret/*" ] [ "/" ^ xp ^ "/data/*" ] ]) sea;
  (* an unresolvable parent granter admits nothing: X's identity not carried, not stored *)
  (* the child data/* is what a fallback to the local frame would admit *)
  row ~check "V32 X12D the parent's granter does not resolve (X not carried), child data/*" (delegate par [ g_data [ "data/*" ] ]) sea;
  (* control: a parent the local peer granted itself reads in the local frame *)
  let par_l, _ = Peer.mint_token p ~grantee_hash:(h l) ~grants:[ g_data [ "data/*" ] ] () in
  row ~check "V32 X12D control: a parent L -> L data/*, child data/*" (delegate par_l [ g_data [ "data/*" ] ]) ok200;
  row ~check "V32 X12D control: ... child /X/data/* is outside it" (delegate par_l [ g_data [ "/" ^ xp ^ "/data/*" ] ]) sea

(* ── X2: a remote caller's keep ─────────────────────────────────────────────── *)
let n = ref 0

let x2 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x51') ~open_grants:false ~conformance:true () in
  let st = p.Peer.store and lp = p.Peer.local_peer in
  let y = Identity.of_seed (String.make 32 '\x52') and s = Identity.of_seed (String.make 32 '\x53') in
  let conn = establish p y in
  let t = Model.make ~typ:"test/x2" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let pth = "/" ^ lp ^ "/test/x2/" ^ Model.hex t.Model.hash in
  Store.bind st ~path:pth t;
  let sig_y = Identity.sign_entity y t in
  let ptr_y = "/" ^ y.Identity.peer_id ^ "/system/signature/" ^ Model.hex t.Model.hash in
  let mint grants = Peer.mint_token p ~grantee_hash:(h y) ~grants () in
  let keep_g = grant ~handlers:[ "system/signature" ] ~operations:[ "keep" ] ~resources:[ "*" ] in
  let get_g = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "test/*" ] in
  let both = mint [ keep_g; get_g ] in
  let params ?(identity = Some y.Identity.peer_entity.Model.data) (sg : Model.entity) =
    M1_c5.keep_params ~signature:(Some sg.Model.data) ~identity ()
  in
  (* Y's keep naming [targets] ([None] = no resource; [excl] the caller's own exclude) *)
  let keep ?targets ?(excl = []) ?(extra = []) ((cap : Model.entity), capsig) prm =
    incr n;
    let resource =
      Option.map
        (fun ts -> Cbor.Map ([ (Cbor.Text "targets", text_arr ts) ] @ if excl = [] then [] else [ (Cbor.Text "exclude", text_arr excl) ]))
        targets
    in
    let exec =
      Wire.make_execute ~request_id:(Printf.sprintf "x2-%d" !n) ~uri:"system/signature" ~operation:"keep" ~params:prm ?resource
        ~author:(h y) ~audience:lp ~capability:cap.Model.hash ()
    in
    let esig = Identity.sign_entity y exec in
    let env = Peer.dispatch p conn { Model.root = exec; included = inc ([ cap; capsig; lpe p; y.Identity.peer_entity; esig ] @ extra) } in
    (M1_rev4.status_code env, M1_c5.result_of_env env)
  in
  let k ?targets ?excl ?extra cap prm = fst (keep ?targets ?excl ?extra cap prm) in
  let unwritten why = check ("V32 X2 ... the author's pointer is unwritten (" ^ why ^ ")") (Store.hash_at st ~path:ptr_y = None) in
  (* 0. dispatch's scope check first: wrong on every later rung, under no keep grant *)
  row ~check "V32 X2 no keep grant, malformed request, no resource" (k (mint [ get_g ]) (params ~identity:None sig_y)) denied;
  (* 1. params *)
  row ~check "V32 X2 identity absent, no resource" (k both (params ~identity:None sig_y)) (400, "invalid_params");
  (* 2. exactly one concrete effective target *)
  row ~check "V32 X2 no resource" (k both (params sig_y)) (400, "path_required");
  row ~check "V32 X2 every target excluded by the caller" (k ~targets:[ pth ] ~excl:[ pth ] both (params sig_y)) (400, "path_required");
  row ~check "V32 X2 two targets" (k ~targets:[ pth; "/" ^ lp ^ "/test/x2/other" ] both (params sig_y)) (400, "ambiguous_resource");
  row ~check "V32 X2 a pattern" (k ~targets:[ "test/x2/*" ] both (params sig_y)) (400, "malformed_resource");
  row ~check "V32 X2 a listing (trailing /)" (k ~targets:[ "test/x2/" ] both (params sig_y)) (400, "malformed_resource");
  row ~check "V32 X2 control for the ladder: two targets, one excluded by the caller"
    (k ~targets:[ pth; "/" ^ lp ^ "/test/x2/other" ] ~excl:[ "/" ^ lp ^ "/test/x2/other" ] both (params sig_y)) ok200;
  Store.unbind st ~path:ptr_y;
  unwritten "the resource ladder";
  (* 3. signer = author, P not under system/signature/ *)
  let sig_s = Identity.sign_entity s t in
  row ~check "V32 X2 a genuine signature by another signer (S), S's identity"
    (k ~targets:[ pth ] both (params ~identity:(Some s.Identity.peer_entity.Model.data) sig_s)) (400, "invalid_params");
  check "V32 X2 ... nothing at S's pointer"
    (Store.hash_at st ~path:("/" ^ s.Identity.peer_id ^ "/system/signature/" ^ Model.hex t.Model.hash) = None);
  let sigp = "/" ^ lp ^ "/system/signature/" ^ Model.hex t.Model.hash in
  Store.bind st ~path:sigp t;
  row ~check "V32 X2 P under system/signature/ (T bound there)" (k ~targets:[ sigp ] both (params sig_y)) (400, "invalid_params");
  Store.unbind st ~path:sigp;
  (* 4. identity, bytes *)
  row ~check "V32 X2 identity not the author's (S's identity, Y's signature)"
    (k ~targets:[ pth ] both (params ~identity:(Some s.Identity.peer_entity.Model.data) sig_y)) (400, "signature_unverified");
  let forged =
    match Model.bytes_field sig_y "signature" with
    | Some b -> M1_c.with_signature_bytes (String.mapi (fun i ch -> if i = 0 then Char.chr (Char.code ch lxor 1) else ch) b) sig_y
    | None -> sig_y
  in
  row ~check "V32 X2 bytes that do not verify" (k ~targets:[ pth ] both (params forged)) (400, "signature_unverified");
  unwritten "signer, path and bytes";
  (* 5. get P before held: an unreadable P is 403 whether or not T is bound there *)
  let outside = "/" ^ lp ^ "/other/x2/" ^ Model.hex t.Model.hash in
  row ~check "V32 X2 P outside get, nothing bound there" (k ~targets:[ outside ] both (params sig_y)) denied;
  Store.bind st ~path:outside t;
  row ~check "V32 X2 P outside get, T bound there" (k ~targets:[ outside ] both (params sig_y)) denied;
  Store.unbind st ~path:outside;
  row ~check "V32 X2 keep over every path but no get of P" (k ~targets:[ pth ] (mint [ keep_g ]) (params sig_y)) denied;
  unwritten "get P";
  (* 6. held = T bound AT P, nothing else *)
  let empty = "/" ^ lp ^ "/test/x2/empty" in
  row ~check "V32 X2 nothing bound at P (T bound elsewhere)" (k ~targets:[ empty ] both (params sig_y)) (404, "target_not_held");
  row ~check "V32 X2 T carried only in included, nothing at P"
    (k ~targets:[ empty ] ~extra:[ t ] both (params sig_y)) (404, "target_not_held");
  let second = "/" ^ lp ^ "/test/x2/second" in
  Store.bind st ~path:second (Model.make ~typ:"test/x2" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]));
  row ~check "V32 X2 another entity bound at P, T bound elsewhere" (k ~targets:[ second ] both (params sig_y)) (404, "target_not_held");
  let t2 = Model.make ~typ:"test/x2" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 3L) ]) in
  let owner = Model.make ~typ:"test/x2-owner" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 4L) ]) in
  Store.bind st ~path:("/" ^ lp ^ "/test/x2-owner") owner;
  Store.put_entity st t2;
  Store.retain st t2.Model.hash ~owner:owner.Model.hash;
  check "V32 X2 ANTECEDENT: T2 is held by retention alone (the own road's held)" (Store.held st t2.Model.hash);
  row ~check "V32 X2 T2 retained, bound nowhere, P empty" (k ~targets:[ empty ] both (params (Identity.sign_entity y t2))) (404, "target_not_held");
  unwritten "held";
  (* control: the request every refusal above differs from in one rung *)
  let ans, res = keep ~targets:[ pth ] both (params sig_y) in
  row ~check "V32 X2 control: Y's signature over T, bound at P, keep and get P" ans ok200;
  check "V32 X2 control: ... stored: true at the AUTHOR's pointer"
    (M1_c5.stored_flag res = Some true && M1_c5.result_path res = Some ptr_y && Store.hash_at st ~path:ptr_y = Some sig_y.Model.hash);
  let ans, res = keep ~targets:[ "test/x2/" ^ Model.hex t.Model.hash ] both (params sig_y) in
  row ~check "V32 X2 control: the same keep naming P peer-relative" ans ok200;
  check "V32 X2 control: ... stored: false (already there)" (M1_c5.stored_flag res = Some false);
  (* §4.4 (0.8.3.32): keep is not in the discovery floor *)
  let names_keep g =
    match Model.map_get g "operations" with
    | Some sc -> (match Model.map_get sc "include" with
        | Some (Cbor.Array l) -> List.exists (fun v -> v = Cbor.Text "keep" || v = Cbor.Text "*") l
        | _ -> false)
    | None -> false
  in
  check "V32 X2 section 4.4: no discovery-floor grant names keep (or every operation)"
    (not (List.exists names_keep (Peer.discovery_floor ())));
  let dp = Peer.create ~seed:(String.make 32 '\x55') ~open_grants:false ~conformance:true () in
  check "V32 X2 section 4.4: the bootstrapped default entry grants no keep"
    (match Store.get_at dp.Peer.store ~path:(abs dp "system/capability/policy/default") with
     | Some e -> (match Model.field e "grants" with Some (Cbor.Array l) -> not (List.exists names_keep l) | _ -> false)
     | None -> false)

let v32 ~check =
  x12_request ~check;
  x12_configure_register ~check;
  x12_delegate ~check;
  x2 ~check
