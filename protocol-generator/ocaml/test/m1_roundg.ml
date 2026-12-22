(* The round of 2026-12-07, second half: core -G G1 and core -F Amendment 2 (F8 verified, F9),
   read as text in
     PROPOSAL-POST-0.8.4-G-A-GRANT-SCOPED-AWAY-FROM-THIS-PEER-AUTHORIZES-NONE-OF-ITS-PATHS
       DRAFT 1 (§1 the token, §4 G1, §6 rows G-1..G-4), and
     PROPOSAL-POST-0.8.4-F-A-MINT-REVOKES-NOTHING-AND-A-WITHDRAWAL-REVOKES-EVERY-ROOT-ISSUED-TO-THE-IDENTITY
       §11 (Amendment 2: F7's scope, F8, F9; rows F-9 and F-10).

     G-4    row 2, in process: Capability.check_path_permission over a handler grant whose only
            grant covering the path has `peers: {include: [Q]}` -> DENY; `peers` absent and
            `{include: ["*"]}` -> ALLOW. And through Peer.own_tree_access (the §6.8 row-2 seam
            every built-in write goes through) -> 403 capability_denied / Ok.
     G-1    §1's two-grant token, BUILT BY DELEGATION from a root the peer minted whose `peers`
            is ["*"] (so the chain verifies and dispatch passes on A), presented over the REAL
            Peer.dispatch: a listing of app/g/ omits `secret`, and `count` excludes it.
            Controls: B's `peers` absent -> listed; `{include: ["*"]}` -> listed.
     G-2/3  NOT DRIVABLE ON THIS PEER'S WIRE AS WRITTEN. This peer's tree handler takes the path
            only from `resource` (it reads no URI suffix and no params path), so `get` with
            `resource` omitted is the ROOT listing (refused here: A does not cover the root,
            D-10) and `put` with `resource` omitted is 400 path_required -- neither touches
            app/g/secret, which the shape rows below pin. The decision §1's last two rows
            make is driven IN PROCESS at Peer.caller_path_allowed -- the one function the
            tree handler's get and put call (check_caller_path: the principal capability in
            its granter's frame, then the serve bound) -- with the same delegated token and
            the peer's real serve bound: get / put of app/g/secret -> false (403
            capability_denied at the handler); control B's `peers` absent -> true.
     F-10   Amendment 2 §11.4 / F9: R holds T1; R delegates L from T1 to Z; Z registers a
            handler under L (stored chain: grant -> L -> T1); T1's record dropped; `revoke` L
            (the readers now refuse the entry -- asserted); the naming for R STILL names T1.
            Controls: before the revoke of L, named; after a `revoke` of T1, not named.
            (The record is dropped FIRST so that the before-L control is itself through the
            stored chain, not the record.)
     F-9    Amendment 2 §11.1 / F7, in process: S holds T_S; S delegates L to R; R registers a
            handler under L; a complete withdrawal of R (policy write, then `revoke` of every
            root named for R) -> the dispatch through R's handler is SERVED. Controls:
            `revoke` of L -> 403 permission_denied; a withdrawal of S -> 403 permission_denied.

   PLANTS (measured 2026-12-07, before the commit: each a scratch edit of a src/ file, the
   suite run, then the file restored from a saved copy -- the work was uncommitted, so a git
   checkout would have restored the pre-round text; the unplanted suite ran 3043 green):
     P-G1   the `peers` conjunct deleted from Capability.check_path_permission_in
                                 -> 8 red: G-4 "check_path_permission ... DENY" and both
            "own_tree_access ... scoped to Q", G-1 "`secret` is ABSENT" and "`count`
            excludes it", G-2 and G-3 "in process ... DENY", and m1_v24 "V3a ... [X
            canonical, foreign]" (its re-pointed row)
     P-F9   the stored-authority skip restored in Peer.issued_roots_for (the readers'
            verdict read, a refused or malformed entry skipped)
                                 -> 2 red: "F-10 the naming for R INCLUDES T1" and m1_roundf
            "F3W (F9) ... fails the naming closed" (its inverted row) *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "RG %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("RG " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let pd = (403, "permission_denied")

let m = M1_k2.m
let h = M1_k2.h
let fresh = M1_k2.fresh
let handshake = M1_k2.handshake
let send = M1_k2.send
let drop_record = M1_k2.drop_record
let abs = M1_roundf.abs
let any = M1_roundf.any
let named = M1_roundf.named
let names = M1_roundf.names
let register = M1_roundf.register
let call = M1_roundf.call
let revoke_as_operator = M1_roundf.revoke_as_operator

let text_arr l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)
let sc ?(excl = []) incl =
  m (("include", text_arr incl) :: (match excl with [] -> [] | _ -> [ ("exclude", text_arr excl) ]))
let gr ?peers ?(excl = []) ~handlers ~operations ~resources () =
  m ([ ("handlers", sc handlers); ("operations", sc operations); ("resources", sc ~excl resources) ]
     @ match peers with Some p -> [ ("peers", sc p) ] | None -> [])
let token_of grants = Model.make ~typ:"system/capability/token" (m [ ("grants", Cbor.Array grants) ])

(* [child] granted by [by] (the parent's grantee) to [to_], under [parent], signed by [by] *)
let delegate (by : Identity.t) ~(to_ : Identity.t) (parent : Model.entity) grants =
  let c =
    Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h by)); ("grantee", Cbor.Bytes (h to_)); ("grants", Cbor.Array grants);
           ("parent", Cbor.Bytes parent.Model.hash); ("created_at", Cbor.Uint (Peer.now_ms ())) ])
  in
  (c, Identity.sign_entity by c)

(* Q: a canonical peer-id other than the local peer's *)
let q_id = (Identity.of_seed (String.make 32 '\x9e')).Identity.peer_id

(* ── G-4: row 2, check_path_permission over a handler grant ─────────────────── *)
let g4 ~check =
  let p = fresh '\x90' in
  let lp = p.Peer.local_peer in
  let path = abs p "app/g4/x" in
  let g ?peers () = gr ?peers ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:[ "app/g4/*" ] () in
  let cpp tok = Capability.check_path_permission ~local_peer:lp ~operation:"get" ~path ~token:tok ~handler_pattern:"system/tree" in
  rowb ~check "G-4 check_path_permission, the only covering grant has peers {include:[Q]} -> DENY"
    (not (cpp (token_of [ g ~peers:[ q_id ] () ])));
  rowb ~check "G-4 control: peers absent (the default {include:[local]}) -> ALLOW" (cpp (token_of [ g () ]));
  rowb ~check "G-4 control: peers {include:[\"*\"]} -> ALLOW" (cpp (token_of [ g ~peers:[ "*" ] () ]));
  rowb ~check "G-4 control: peers {include:[local]} -> ALLOW" (cpp (token_of [ g ~peers:[ lp ] () ]));
  (* the same grant as a handler's OWN grant, through Peer.own_tree_access (§6.8 row 2) *)
  let install pattern grants =
    let k, ks = Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~grants () in
    Store.bind p.Peer.store ~path:(Capability.grant_path_for ~local_peer:lp pattern) k;
    Store.bind p.Peer.store ~path:(abs p ("system/signature/" ^ Model.hex k.Model.hash)) ks
  in
  install "app/g4/hq" [ g ~peers:[ q_id ] () ];
  install "app/g4/ha" [ g () ];
  let code (r : (unit, Peer.outcome) result) =
    match r with
    | Ok () -> ok200
    | Error o -> (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  row ~check "G-4 own_tree_access get, the handler's own grant scoped to Q"
    (code (Peer.own_tree_access p ~pattern:"app/g4/hq" ~operation:"get" path)) denied;
  row ~check "G-4 own_tree_access put, the handler's own grant scoped to Q"
    (code (Peer.own_tree_access p ~pattern:"app/g4/hq" ~operation:"put" path)) denied;
  row ~check "G-4 control: own_tree_access get, the own grant's peers absent"
    (code (Peer.own_tree_access p ~pattern:"app/g4/ha" ~operation:"get" path)) ok200

(* ── G-1 / G-2 / G-3: §1's two-grant token, by delegation ─────────────────── *)
type gtok = { p : Peer.t; y : Identity.t; yconn : Peer.conn; leaf : Model.entity; bundle : Model.entity list;
              included : (string * Model.entity) list }

(* [b_peers]: B's `peers` -- [Some [Q]] (§1), [None] (absent, the control), [Some ["*"]] *)
let g_token c ~(b_peers : string list option) =
  let p = fresh c in
  let lp = p.Peer.local_peer in
  let x = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let y = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 2) land 0xff))) in
  (* resources are ABSOLUTE: the leaf's granter is X, and a principal's resources are read in
     its granter's frame (rev 14 F93), so a relative pattern would name X's tree *)
  let res s = "/" ^ lp ^ "/" ^ s in
  let ops = [ "get"; "put" ] in
  let root, rs =
    Peer.mint_token p ~grantee_hash:(h x)
      ~grants:[ gr ~peers:[ "*" ] ~handlers:[ "system/tree" ] ~operations:ops ~resources:[ res "app/g/*" ] () ] ()
  in
  let a = gr ~handlers:[ "system/tree" ] ~operations:ops ~resources:[ res "app/g/*" ] ~excl:[ res "app/g/secret" ] () in
  let b = gr ?peers:b_peers ~handlers:[ "system/tree" ] ~operations:ops ~resources:[ res "app/g/secret" ] () in
  let leaf, ls = delegate x ~to_:y root [ a; b ] in
  let bundle = [ root; rs; ls; x.Identity.peer_entity ] in
  Store.bind p.Peer.store ~path:(abs p "app/g/x") (Model.make ~typ:"app/note" (m [ ("v", Cbor.Text "x") ]));
  Store.bind p.Peer.store ~path:(abs p "app/g/secret") (Model.make ~typ:"app/note" (m [ ("v", Cbor.Text "secret") ]));
  let yconn = Sess.establish p y in
  { p; y; yconn; leaf; bundle; included = M1_k2.inc (leaf :: y.Identity.peer_entity :: bundle) }

let list_g (g : gtok) =
  send g.p g.yconn ~by:g.y ~uri:"system/tree" ~op:"get" ~params:(any []) ~target:"app/g/" ~cap:g.leaf g.bundle

let count_of (env : Model.envelope option) =
  match Option.bind env (fun e -> Model.field e.Model.root "result") with
  | Some r -> ( match Model.field (Model.of_cbor r) "count" with Some (Cbor.Uint n) -> Some n | _ -> None)
  | None -> None

let g1 ~check =
  let g = g_token '\x94' ~b_peers:(Some [ q_id ]) in
  let env = list_g g in
  row ~check "G-1 the listing of app/g/ under §1's token (dispatch passes on A)" (status_code env) ok200;
  let l = M1_roundf.listed env in
  rowb ~check "G-1 `secret` is ABSENT (only B, scoped to Q, covers it)" (not (List.mem "secret" l));
  rowb ~check "G-1 ... and `count` excludes it (1: x only)" (count_of env = Some 1L);
  rowb ~check "G-1 ANTECEDENT: `x` (A covers it) is listed" (List.mem "x" l);
  let g = g_token '\x98' ~b_peers:None in
  let env = list_g g in
  let l = M1_roundf.listed env in
  rowb ~check "G-1 control: B's peers absent -> `secret` listed, count 2"
    (status_code env = ok200 && List.mem "secret" l && count_of env = Some 2L);
  let g = g_token '\x9c' ~b_peers:(Some [ "*" ]) in
  let env = list_g g in
  let l = M1_roundf.listed env in
  rowb ~check "G-1 control: B's peers {include:[\"*\"]} -> `secret` listed, count 2"
    (status_code env = ok200 && List.mem "secret" l && count_of env = Some 2L)

let g23 ~check =
  let allowed (g : gtok) op =
    Peer.caller_path_allowed g.p ~included:g.included ~caller_cap:(Some g.leaf)
      ~pattern:("/" ^ g.p.Peer.local_peer ^ "/system/tree") ~operation:op (abs g.p "app/g/secret")
  in
  let g = g_token '\xa0' ~b_peers:(Some [ q_id ]) in
  rowb ~check "G-2 in process: the tree's get check on app/g/secret under §1's token -> DENY (403 capability_denied)"
    (not (allowed g "get"));
  rowb ~check "G-3 in process: the tree's put check on app/g/secret under §1's token -> DENY (403 capability_denied)"
    (not (allowed g "put"));
  (* shape rows: at this peer `resource` omitted never reaches app/g/secret (not G1-discriminating) *)
  let before = Store.hash_at g.p.Peer.store ~path:(abs g.p "app/g/secret") in
  row ~check "G-2 shape: get with resource omitted is the root listing, refused (A does not cover the root, D-10)"
    (status_code (send g.p g.yconn ~by:g.y ~uri:"system/tree" ~op:"get" ~params:(any []) ~cap:g.leaf g.bundle)) denied;
  row ~check "G-3 shape: put with resource omitted"
    (status_code
       (send g.p g.yconn ~by:g.y ~uri:"system/tree" ~op:"put"
          ~params:(any [ ("entity", Model.to_cbor (Model.make ~typ:"app/note" (m [ ("v", Cbor.Text "w") ]))) ])
          ~cap:g.leaf g.bundle))
    (400, "path_required");
  rowb ~check "G-3 ... the binding at app/g/secret is unchanged"
    (Store.hash_at g.p.Peer.store ~path:(abs g.p "app/g/secret") = before && before <> None);
  let g = g_token '\xa4' ~b_peers:None in
  rowb ~check "G-2 control: B's peers absent -> the get check ALLOWS (served)" (allowed g "get");
  rowb ~check "G-3 control: B's peers absent -> the put check ALLOWS (written)" (allowed g "put")

(* ── F-10 (F9): the naming counts an entry its readers refuse ─────────────── *)
let f10 ~check =
  let p = fresh '\xa8' in
  let r = Identity.of_seed (String.make 32 '\xa9') in
  let z = Identity.of_seed (String.make 32 '\xaa') in
  let w = Identity.of_seed (String.make 32 '\xab') in
  let _, t1 = handshake p r in
  let t1tok = fst t1 in
  let t1grants = match Model.field t1tok "grants" with Some (Cbor.Array l) -> l | _ -> [] in
  let l, lsig = delegate r ~to_:z t1tok t1grants in
  let zconn = Sess.establish p z in
  let pat = "app/rg/f10" in
  row ~check "F-10 ANTECEDENT: Z registers a handler under L (L delegated by R from T1)"
    (register p zconn ~by:z (l, snd t1 @ [ t1tok; lsig; r.Identity.peer_entity ]) pat) ok200;
  rowb ~check "F-10 ANTECEDENT: the handler's grant carries minted_under L"
    (match Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer pat) with
     | Some g -> Model.bytes_field g "minted_under" = Some l.Model.hash
     | None -> false);
  let wconn = Sess.establish p w in
  row ~check "F-10 ANTECEDENT: the dispatch through the handler is served" (call p w wconn pat) ok200;
  drop_record p t1tok;
  rowb ~check "F-10 control: T1's record dropped, L live -> T1 named for R (through the stored chain)" (names p r t1tok);
  row ~check "F-10 revoke L" (revoke_as_operator p l) ok200;
  row ~check "F-10 ANTECEDENT: the readers refuse the entry (dispatch through the handler)" (call p w wconn pat) pd;
  rowb ~check "F-10 ANTECEDENT: ... and the handler-grant reader refuses it in process"
    (Peer.validate_own_grant p pat = None);
  rowb ~check "F-10 the naming for R INCLUDES T1 (record dropped, the entry refused by its readers)" (names p r t1tok);
  row ~check "F-10 control: revoke T1" (revoke_as_operator p t1tok) ok200;
  rowb ~check "F-10 control: ... T1 is no longer named for R"
    (match named p r with Some l -> not (List.mem t1tok.Model.hash l) | None -> false)

(* ── F-9 (F7): a withdrawal of a delegate ─────────────────────────────────── *)
type deleg = { dp : Peer.t; s : Identity.t; r : Identity.t; l : Model.entity; ts : Model.entity; w : Identity.t; wconn : Peer.conn; pat : string }

let deleg_handler ~check c tag =
  let p = fresh c in
  let s = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let r = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 2) land 0xff))) in
  let w = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 3) land 0xff))) in
  let _, ts = handshake p s in
  let tstok = fst ts in
  let tsgrants = match Model.field tstok "grants" with Some (Cbor.Array l) -> l | _ -> [] in
  let l, lsig = delegate s ~to_:r tstok tsgrants in
  let rconn = Sess.establish p r in
  let pat = "app/rg/" ^ tag in
  row ~check (tag ^ " ANTECEDENT: R registers a handler under L (L delegated by S from T_S)")
    (register p rconn ~by:r (l, snd ts @ [ tstok; lsig; s.Identity.peer_entity ]) pat) ok200;
  let wconn = Sess.establish p w in
  row ~check (tag ^ " ANTECEDENT: the dispatch through the handler is served") (call p w wconn pat) ok200;
  { dp = p; s; r; l; ts = tstok; w; wconn; pat }

(* a complete withdrawal of [who]: the policy write (its entry empty), then `revoke` of every
   root the peer names for it *)
let withdraw (p : Peer.t) (who : Identity.t) =
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h who)))
    (Model.make ~typ:"system/capability/policy-entry"
       (m [ ("peer_pattern", Cbor.Text (Model.hex (h who))); ("grants", Cbor.Array []) ]));
  match named p who with
  | None -> None
  | Some roots ->
      Some
        (List.map
           (fun hsh ->
             match Store.get_by_hash p.Peer.store hsh with
             | Some e -> (hsh, revoke_as_operator p e = ok200)
             | None -> (hsh, false))
           roots)

let f9 ~check =
  let d = deleg_handler ~check '\xb0' "F-9" in
  (match withdraw d.dp d.r with
   | None -> rowb ~check "F-9 the withdrawal of R names its roots" false
   | Some revoked ->
       rowb ~check "F-9 the withdrawal of R: every named root revoked, and T_S is not among them"
         (List.for_all snd revoked && not (List.mem_assoc d.ts.Model.hash revoked)));
  row ~check "F-9 after a complete withdrawal of R, the dispatch through R's handler is SERVED"
    (call d.dp d.w d.wconn d.pat) ok200;
  let d = deleg_handler ~check '\xb8' "F-9c1" in
  row ~check "F-9 control: revoke L" (revoke_as_operator d.dp d.l) ok200;
  row ~check "F-9 control: ... the dispatch through R's handler" (call d.dp d.w d.wconn d.pat) pd;
  let d = deleg_handler ~check '\xc0' "F-9c2" in
  rowb ~check "F-9 control: a withdrawal of S names T_S and revokes every named root"
    (match withdraw d.dp d.s with Some l -> List.mem_assoc d.ts.Model.hash l && List.for_all snd l | None -> false);
  row ~check "F-9 control: ... the dispatch through R's handler" (call d.dp d.w d.wconn d.pat) pd

let roundg ~check =
  g4 ~check;
  g1 ~check;
  g23 ~check;
  f10 ~check;
  f9 ~check
