(* K-07f-1 (2026-12-07): arch's rulings, built at the five M1 peers. Read as text in
   v0.8.4 ENTITY-CORE-PROTOCOL.md and the post-0.8.4 drafts -F Amendment 3 (§12: F10-F13),
   -G Amendment 1 (§10: G4) and -H DRAFT 1 (H1, H2), plus two drifts of ours. Each row
   drives the real code; each refusal has a control that proves the input reached it.

     H     -H H1/H2: every link a chain collects is a system/capability/token, else 403
           capability_denied, as the first structural test of [Capability.chain_verdict] --
           H-1 a presented `primitive/any` carrying a token's fields, signed by the grantee
           of a root R, within R; H-2 that entity as the MIDDLE link of a three-link chain
           whose leaf is a token (both over the real dispatcher, echo: a handler that reads
           no path, so nothing downstream re-tests the type); H-3 a handler grant whose
           persisted chain has a non-token link -> 403 permission_denied at dispatch-time
           grant validation (and the same chain under a policy entry is dead). H2:
           check_grant_covers and check_path_permission DENY a non-token with token fields.
     F-11  -F F10: the naming counts an EXPIRED root (the clock set past expires_at + S);
           control: after `revoke` of it, not named.
     F-12  -F F12: a policy entry that does not decode is DEAD: R's entry with `minted_under`
           a text string (and one with `ttl_ms` text, one with `grants` not an array) ->
           R's authenticate receives the FLOOR ONLY; control: R's entry removed -> `default`'s
           (open) grants. The naming fails closed on it, as a value, never an exception
           (since -F F14, 2026-12-07: reports itself incomplete, test/m1_k07i.ml).
     K5    §1.3: `minted_under: null` is absent at every stored reader (handler grant at
           dispatch, validate_own_grant; policy entry at entry_usable and the handshake;
           the naming) and on the presented chain. Controls: a text value (refused / dead)
           and absent.
     F13   -F F13: in-process `revoke` and `configure` with NO capability -> 403
           capability_denied, nothing written. Controls: the administrative entry
           ([Peer.own_capability_act], road (a)) and the owner capability presented -> written.
     G-5   -G G4: the entry dispatch matched is the FIRST of `grants`, in order, that passes
           every test ([Capability.matched_grant]); no handler on this peer applies
           allowances / constraints, so the row is written against that API. B (first,
           `peers: {include:[Q]}`, carrying `allowances`) is scoped away -> A (none) is
           matched; control: B's `peers` absent -> B is matched, with its allowances.
     K8    our drift 1: a COMPILED handler written into the tree with an empty grant scope
           and no grant answers 501 unsupported_operation (§6.1 *No runnable body*, §6.8
           item 1), at an app path and at system/validate/echo with --validate off (the
           echo body does not run). Controls: a non-empty internal_scope, or requested_scope,
           -> 403 permission_denied; the installed echo under --validate -> served.
     K9    our drift 3: the peer's own `register` of a compiled handler with an empty grant
           scope writes NO grant (no grant, no signature, no issuance record). Controls: an
           expression_path, a non-empty internal_scope, or a `register` at a caller's
           request -> the grant is written.

   GREEN FROM THE START (evidence, not failure; read from the old code, which this file
   cannot compile against -- it calls the new [Peer.own_capability_act] and
   [Capability.matched_grant]): H2's two rows (check_grant_covers and check_path_permission
   already tested the type, 0.8.3.17 / 0.8.3.19); F-12 with `minted_under` text (A2 already
   read it dead); F-12's `grants`-not-an-array row (the seed reader read a non-array as no
   grants); G-5 (check_permission already took the first passing entry; it did not answer
   it). Every other refusal row is the old code's behaviour inverted, and each plant below
   restores the old code at one site.

   PLANTS (measured 2026-12-07; each a scratch COPY of the green tree with ONE src/ edit and
   the whole suite run against it; the unplanted suite ran 3211 green, 0 skipped):
     P-H1a  chain_verdict's type arm dropped              -> 2 red: H-1, H-2
     P-H1b  the type tested on the presented capability only -> 1 red: H-2
     P-H3   minted_under_live's is_capability_link conjunct dropped -> 2 red: H-3 dispatch,
            H-3 policy entry
     P-F10  the naming's root expiry filter restored      -> 4 red: F-11, m1_roundf F3 x2, F3W-X
     P-F12  matched_policy_entry skips an entry that does not decode (read as absent)
                                                          -> 3 red: the three F-12 FLOOR ONLY rows
     P-K5s  stored_link reads null as [`Malformed]        -> 6 red: the K5 handler-grant and
            policy-entry null rows (dispatch, validate_own_grant, entry_usable, handshake, naming x2)
     P-K5p  a null `minted_under` carries it on the presented chain -> 1 red: K5 presented null
     P-F13  [`Presented None] read as the peer's own act  -> 4 red: F13's two refusals and
            their two "nothing written" rows
     P-G4   matched_grant selects by `operations` / `handlers` alone -> 19 red: G-5 and 18
            check_permission rows elsewhere (R-u, Q-1, R1, X5d, C3, C7, E1, D6, D10, F164 x3,
            D15 x3, EP)
     P-K8a  the no-grant-scope exception restricted to installed built-ins -> 5 red: K8 x4
            (app path, internal_scope absent, echo with --validate off, own tree access),
            m1_rev14 B6 "a handler the PEER registered with no scope"
     P-K8b  bodies bound by pattern regardless of installation -> 3 red: K8 echo, m1_align5
            A4 x2 (the planted peer ran the echo body)
     P-K9   the peer's own register always mints          -> 4 red: K9 x3, m1_rev14 X3 *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "K07F %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("K07F " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let pd = (403, "permission_denied")
let unsupported = (501, "unsupported_operation")

let m = M1_k2.m
let h = M1_k2.h
let fresh = M1_k2.fresh
let send = M1_k2.send
let wide = M1_k2.wide
let abs = M1_roundf.abs
let any = M1_roundf.any
let id c = Identity.of_seed (String.make 32 c)
let now = Peer.now_ms

(* an entity of type [typ] carrying a capability token's fields *)
let link ~typ ?parent ?(extra = []) ~(granter : Identity.t) ~(grantee : Identity.t) grants =
  Model.make ~typ
    (m ([ ("granter", Cbor.Bytes (h granter)); ("grantee", Cbor.Bytes (h grantee)); ("grants", Cbor.Array grants);
          ("created_at", Cbor.Uint (now ())) ]
        @ (match parent with Some (p : Model.entity) -> [ ("parent", Cbor.Bytes p.Model.hash) ] | None -> [])
        @ extra))

let token = "system/capability/token"
let other = "primitive/any"

(* ── H: -H H1 / H2 ──────────────────────────────────────────────────────────── *)

(* H-1: root R (peer -> X, recorded, within which everything lies); C (X -> Y, parent R, R's
   grants) of type [typ], signed by X; Y's echo under C. *)
let h1 typ c =
  let p = fresh c in
  let x = id (Char.chr (Char.code c + 1)) and y = id (Char.chr (Char.code c + 2)) in
  let r, rs = Peer.mint_token p ~grantee_hash:(h x) ~grants:wide () in
  let leaf = link ~typ ~parent:r ~granter:x ~grantee:y wide in
  status_code (send p (Sess.establish p y) ~by:y ~cap:leaf [ r; rs; x.Identity.peer_entity; Identity.sign_entity x leaf ])

(* H-2: R (peer -> X); M (X -> Y, parent R) of type [typ]; L (Y -> Z, parent M), a token. *)
let h2 typ c =
  let p = fresh c in
  let x = id (Char.chr (Char.code c + 1)) and y = id (Char.chr (Char.code c + 2)) and z = id (Char.chr (Char.code c + 3)) in
  let r, rs = Peer.mint_token p ~grantee_hash:(h x) ~grants:wide () in
  let mid = link ~typ ~parent:r ~granter:x ~grantee:y wide in
  let leaf = link ~typ:token ~parent:mid ~granter:y ~grantee:z wide in
  status_code
    (send p (Sess.establish p z) ~by:z ~cap:leaf
       [ r; rs; mid; Identity.sign_entity x mid; x.Identity.peer_entity; y.Identity.peer_entity; Identity.sign_entity y leaf ])

(* H-3: a handler at [pat] (entity-native, a compute/literal body) whose grant, signed by the
   peer, carries `minted_under` = M; M (X -> W, parent R) of type [typ], R a token root (peer
   -> X). Answers (Z's dispatch through the handler, a policy entry minted under M usable). *)
let h3 typ c =
  let p = fresh c in
  let x = id (Char.chr (Char.code c + 1)) and w = id (Char.chr (Char.code c + 2)) and z = id (Char.chr (Char.code c + 3)) in
  let r, _ = Peer.mint_token p ~grantee_hash:(h x) ~grants:wide () in
  let mid = link ~typ ~parent:r ~granter:x ~grantee:w wide in
  Store.put_entity p.Peer.store mid;
  let pat = "app/k07f/h3" in
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the handler entity written here
     stands in for register's write, so it carries the `expression` register records (the
     hash of the bound body); without it dispatch is 403 permission_denied. *)
  let body = Model.make ~typ:"compute/literal" (m [ ("value", Cbor.Uint 7L) ]) in
  Store.bind p.Peer.store ~path:(abs p pat)
    (Model.make ~typ:"system/handler"
       (m [ ("interface", Cbor.Text ("system/handler/" ^ pat)); ("expression_path", Cbor.Text (pat ^ "-expr"));
            ("expression", Cbor.Bytes body.Model.hash) ]));
  Store.bind p.Peer.store ~path:(abs p (pat ^ "-expr")) body;
  let g, gs = Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~minted_under:mid.Model.hash ~grants:[] () in
  Store.bind p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer pat) g;
  Store.bind p.Peer.store ~path:(abs p ("system/signature/" ^ Model.hex g.Model.hash)) gs;
  let call = M1_roundf.call p z (Sess.establish p z) pat in
  let entry =
    Model.make ~typ:"system/capability/policy-entry"
      (m [ ("peer_pattern", Cbor.Text "default"); ("grants", Cbor.Array []); ("minted_under", Cbor.Bytes mid.Model.hash) ])
  in
  (call, Peer.entry_usable p entry)

(* AL4: H-2's shape with the MIDDLE link's grantee under a hash format this peer does not run.
   -H puts H1 first in the M3 loop, which §5.5 runs before the format loop: a non-token middle
   link answers 403 capability_denied; the control (the middle link a token) still answers the
   named 400. PLANT: test chain_has_unrun_address before the type -> the 403 row RED (400). *)
let h2u typ c =
  let p = fresh c in
  let x = id (Char.chr (Char.code c + 1)) and y = id (Char.chr (Char.code c + 2)) and z = id (Char.chr (Char.code c + 3)) in
  let r, rs = Peer.mint_token p ~grantee_hash:(h x) ~grants:wide () in
  let mid =
    Model.make ~typ
      (m [ ("granter", Cbor.Bytes (h x)); ("grantee", Cbor.Bytes ("\x01" ^ String.make 32 'u')); ("grants", Cbor.Array wide);
           ("created_at", Cbor.Uint (now ())); ("parent", Cbor.Bytes r.Model.hash) ])
  in
  let leaf = link ~typ:token ~parent:mid ~granter:y ~grantee:z wide in
  status_code
    (send p (Sess.establish p z) ~by:z ~cap:leaf
       [ r; rs; mid; Identity.sign_entity x mid; x.Identity.peer_entity; y.Identity.peer_entity; Identity.sign_entity y leaf ])

let h_rows ~check =
  row ~check "H-1 a presented primitive/any with a token's fields, signed by R's grantee, within R" (h1 other '\x10') denied;
  row ~check "H-1 control: the same fields as a system/capability/token -> served" (h1 token '\x14') ok200;
  row ~check "H-2 the primitive/any as the MIDDLE link of a three-link chain, the leaf a token" (h2 other '\x18') denied;
  row ~check "H-2 control: every link a system/capability/token -> served" (h2 token '\x1c') ok200;
  row ~check "AL4 a primitive/any middle link carrying an unrun-format address -> 403, the type first" (h2u other '\x30') denied;
  row ~check "AL4 control: the same middle link as a token -> the named 400" (h2u token '\x34') (400, "unsupported_content_hash_format");
  let call, usable = h3 other '\x20' in
  row ~check "H-3 a handler grant whose persisted chain has a primitive/any link: dispatch-time grant validation" call pd;
  rowb ~check "H-3 ... a policy entry minted under that chain is dead (entry_usable false)" (not usable);
  let call, usable = h3 token '\x24' in
  row ~check "H-3 control: the link a token -> dispatched" call ok200;
  rowb ~check "H-3 control: ... and the policy entry is usable" usable;
  (* H2: "not decodable as a capability" includes the type *)
  let p = fresh '\x28' in
  let lp = p.Peer.local_peer in
  let me = p.Peer.identity in
  let rv = [ M1_k2.grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "system/capability/revocations/*" ] () ] in
  let marker = "system/capability/revocations/" ^ Model.hex ("\x00" ^ String.make 32 '\x29') in
  let covers typ =
    Capability.check_grant_covers ~local_peer:lp ~resolve_fn:(Capability.resolve [] p.Peer.store) ~handler_path:"system/capability"
      ~operation:"revoke" ~resource_target:(Some (m [ ("targets", M1_k2.text_arr [ marker ]) ]))
      (Some (link ~typ ~granter:me ~grantee:me rv))
  in
  rowb ~check "H2 check_grant_covers: a primitive/any with a token's fields, covering P -> DENY" (covers other = Capability.Deny);
  rowb ~check "H2 check_grant_covers control: the same fields as a token -> ALLOW" (covers token = Capability.Allow);
  let tg = [ M1_k2.grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] () ] in
  let path_ok typ =
    Capability.check_path_permission ~local_peer:lp ~operation:"get" ~path:(abs p "app/x")
      ~token:(link ~typ ~granter:me ~grantee:me tg) ~handler_pattern:"system/tree"
  in
  rowb ~check "H2 check_path_permission: a primitive/any with a token's fields, covering the path -> DENY" (not (path_ok other));
  rowb ~check "H2 check_path_permission control: the same fields as a token -> ALLOW" (path_ok token)

(* ── F-11: -F F10 ───────────────────────────────────────────────────────────── *)
let f11 ~check =
  let p = fresh '\x30' in
  let r = id '\x31' in
  let ex = Int64.add (now ()) 60_000L in
  let t1 = M1_roundf.recorded_root p r ~expires_at:ex () in
  let past = Int64.add ex (Int64.mul 10L Capability.skew_ms) in
  let names_at () =
    (* -F F14: a complete naming's roots (an incomplete one reads as None, as an Error did) *)
    let n = Peer.issued_roots_for p ~now:past ~identity:(h r) () in
    if Peer.naming_complete n then Some (List.exists (fun (e : Model.entity) -> String.equal e.Model.hash t1.Model.hash) n.Peer.roots)
    else None
  in
  rowb ~check "F-11 ANTECEDENT: T1 is expired at the clock the naming is given (past expires_at + S)"
    (Capability.request_expired ~now:past ex);
  rowb ~check "F-11 the naming for R at that clock INCLUDES the expired T1" (names_at () = Some true);
  row ~check "F-11 control: revoke T1" (M1_roundf.revoke_as_operator p t1) ok200;
  rowb ~check "F-11 control: after revoke of T1, the naming does not include it" (names_at () = Some false)

(* ── F-12: -F F12 ───────────────────────────────────────────────────────────── *)
let f12 ~check =
  let floor = Peer.discovery_floor () in
  let ga = M1_k2.grant ~handlers:[ "app/k07f" ] ~operations:[ "get" ] ~resources:[ "app/k07f/*" ] () in
  (* a fresh peer: `default` is the open scope, above the floor *)
  let drive c (entry : (string * Cbor.t) list option) =
    let p = fresh c in
    let r = id (Char.chr (Char.code c + 1)) in
    let path = abs p ("system/capability/policy/" ^ Model.hex (h r)) in
    (match entry with
     | Some kvs -> Store.bind p.Peer.store ~path (Model.make ~typ:"system/capability/policy-entry" (m kvs))
     | None -> ());
    let _, (tok, _) = M1_k2.handshake p r in
    let grants = match Model.field tok "grants" with Some (Cbor.Array l) -> l | _ -> [] in
    (p, r, path, grants)
  in
  let base = [ ("peer_pattern", Cbor.Text "x"); ("grants", Cbor.Array [ ga ]) ] in
  let p, r, path, g = drive '\x34' (Some (base @ [ ("minted_under", Cbor.Text "not-a-hash") ])) in
  rowb ~check "F-12 ANTECEDENT: default grants above the floor (open)"
    (match Store.get_at p.Peer.store ~path:(abs p "system/capability/policy/default") with
     | Some d -> (match Model.field d "grants" with Some (Cbor.Array l) -> l <> floor && l <> [] | _ -> false)
     | None -> false);
  rowb ~check "F-12 R's entry, minted_under a text string: R's authenticate receives the FLOOR ONLY" (g = floor);
  (match Store.get_at p.Peer.store ~path with
   | Some e ->
       rowb ~check "F-12 ... entry_usable refuses it, and request's ceiling is nothing"
         ((not (Peer.entry_usable p e)) && Peer.policy_entry_bound p e = ([], None, None))
   | None -> rowb ~check "F-12 ... entry_usable refuses it, and request's ceiling is nothing" false);
  (* REWRITTEN 2026-12-07 (-F F14): "fails closed on it" -> reports itself incomplete, the
     entry's path listed. *)
  rowb ~check "F-12 ... the naming for R reports itself INCOMPLETE on it, as a value (no exception)"
    (match Peer.issued_roots_for p ~identity:(h r) () with
     | n -> (not (Peer.naming_complete n)) && List.mem path n.Peer.unjudged
     | exception _ -> false);
  Store.unbind p.Peer.store ~path;
  let _, (tok, _) = M1_k2.handshake p r in
  let g2 = match Model.field tok "grants" with Some (Cbor.Array l) -> l | _ -> [] in
  rowb ~check "F-12 control: R's entry removed -> default's grants (above the floor)"
    (List.length g2 > List.length floor && List.for_all (fun x -> List.mem x g2) (Peer.open_grants_scope ()));
  let _, _, _, g = drive '\x36' (Some (base @ [ ("ttl_ms", Cbor.Text "1000") ])) in
  rowb ~check "F-12 R's entry, ttl_ms a text string (does not decode): the FLOOR ONLY" (g = floor);
  let _, _, _, g = drive '\x38' (Some [ ("peer_pattern", Cbor.Text "x"); ("grants", Cbor.Text "no") ]) in
  rowb ~check "F-12 R's entry, grants not an array (does not decode): the FLOOR ONLY" (g = floor);
  let _, _, _, g = drive '\x3a' (Some base) in
  rowb ~check "F-12 control: R's entry decoding, its grant delivered beside the floor" (List.mem ga g && List.length g = List.length floor + 1);
  (* the naming fails closed on an entry carrying a link whose other members do not decode *)
  let p = fresh '\x3c' in
  let r = id '\x3d' in
  let live = fst (Peer.mint_token p ~grantee_hash:(h r) ~grants:[ ga ] ()) in
  let put kvs = Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h r))) (Model.make ~typ:"system/capability/policy-entry" (m kvs)) in
  put (base @ [ ("minted_under", Cbor.Bytes live.Model.hash); ("ttl_ms", Cbor.Text "1000") ]);
  rowb ~check "F-12 an entry with a live link and ttl_ms text: the naming reports itself INCOMPLETE (-F F14)"
    (not (Peer.naming_complete (Peer.issued_roots_for p ~identity:(h r) ())));
  put (base @ [ ("minted_under", Cbor.Bytes live.Model.hash) ]);
  rowb ~check "F-12 control: the same entry decoding: the naming answers and names the root"
    (let n = Peer.issued_roots_for p ~identity:(h r) () in
     Peer.naming_complete n && List.exists (fun (e : Model.entity) -> String.equal e.Model.hash live.Model.hash) n.Peer.roots)

(* ── K5: minted_under null is absent ────────────────────────────────────────── *)
let k5 ~check =
  (* handler grant (dispatch, validate_own_grant, the naming) *)
  let _, held, call, valid, named = M1_align5.a2_grant '\x40' (`Set (Some Cbor.Null)) in
  rowb ~check "K5 ANTECEDENT: the handler grant is stored" held;
  row ~check "K5 handler grant, minted_under null -> the dispatch through it is served (absent)" call ok200;
  rowb ~check "K5 handler grant, minted_under null -> validate_own_grant admits it" valid;
  rowb ~check "K5 handler grant, minted_under null -> the naming answers (treats it as absent)" (named <> None);
  let _, _, call, valid, named = M1_align5.a2_grant '\x43' (`Set (Some (Cbor.Text "x"))) in
  row ~check "K5 control: handler grant, minted_under text -> refused" call pd;
  rowb ~check "K5 control: ... validate_own_grant refuses, the naming is incomplete (-F F14)" ((not valid) && named = None);
  (* policy entry (entry_usable, the handshake, the naming) *)
  let usable, mentioned, named = M1_align5.a2_policy '\x46' (`V Cbor.Null) in
  rowb ~check "K5 policy entry, minted_under null -> entry_usable admits it" usable;
  rowb ~check "K5 policy entry, minted_under null -> the handshake delivers its grant" mentioned;
  rowb ~check "K5 policy entry, minted_under null -> the naming answers" (named <> None);
  let usable, mentioned, _ = M1_align5.a2_policy '\x49' (`V (Cbor.Uint 3L)) in
  rowb ~check "K5 control: policy entry, minted_under an integer -> dead" ((not usable) && not mentioned);
  let usable, mentioned, named = M1_align5.a2_policy '\x4c' `Absent in
  rowb ~check "K5 control: policy entry, minted_under absent -> usable, delivered, named" (usable && mentioned && named <> None);
  (* the presented chain: a recorded root whose minted_under is [v] *)
  let presented c v =
    let p = fresh c in
    let y = id (Char.chr (Char.code c + 1)) in
    let extra = match v with Some v -> [ ("minted_under", v) ] | None -> [] in
    let r = link ~typ:token ~extra ~granter:p.Peer.identity ~grantee:y wide in
    Store.bind p.Peer.store ~path:(Capability.issuance_record_path ~local_peer:p.Peer.local_peer r.Model.hash) r;
    status_code (send p (Sess.establish p y) ~by:y ~cap:r [ Identity.sign_entity p.Peer.identity r ])
  in
  row ~check "K5 presented: a recorded root with minted_under null does not carry it -> served" (presented '\x50' (Some Cbor.Null)) ok200;
  row ~check "K5 control: presented, minted_under a text string -> refused" (presented '\x52' (Some (Cbor.Text "x"))) denied;
  row ~check "K5 control: presented, minted_under absent -> served" (presented '\x54' None) ok200

(* ── F13: a null caller capability at revoke / configure is no authority ─────── *)
let f13 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x58') ~open_grants:false () in
  let me = p.Peer.identity in
  let target = "\x00" ^ String.make 32 '\x59' in
  let mpath = Capability.revocation_marker_path ~local_peer:p.Peer.local_peer target in
  let revoke_exec () =
    Wire.make_execute ~request_id:"k07f-r" ~uri:"system/capability" ~operation:"revoke"
      ~params:(any [ ("token", Cbor.Bytes target) ]) ~author:(h me) ()
  in
  let pp = (id '\x5a').Identity.peer_id in
  let ppath = abs p ("system/capability/policy/" ^ pp) in
  let configure_exec () =
    Wire.make_execute ~request_id:"k07f-c" ~uri:"system/capability" ~operation:"configure"
      ~params:(Model.make ~typ:"system/capability/policy-entry" (m [ ("peer_pattern", Cbor.Text pp); ("grants", Cbor.Array []) ]))
      ~author:(h me) ()
  in
  let at path = Store.get_at p.Peer.store ~path <> None in
  row ~check "F13 revoke, caller capability null" (Sess.code_of (Peer.capability_handler p (revoke_exec ()) ~caller_cap:None)) denied;
  rowb ~check "F13 ... no marker written" (not (at mpath));
  row ~check "F13 configure, caller capability null" (Sess.code_of (Peer.capability_handler p (configure_exec ()) ~caller_cap:None)) denied;
  rowb ~check "F13 ... no policy entry written" (not (at ppath));
  (* road (a): the administrative entry *)
  row ~check "F13 control: revoke through the administrative entry (own_capability_act)" (Sess.code_of (Peer.own_capability_act p (revoke_exec ()))) ok200;
  rowb ~check "F13 control: ... the marker is written" (at mpath);
  row ~check "F13 control: configure through the administrative entry (own_capability_act)" (Sess.code_of (Peer.own_capability_act p (configure_exec ()))) ok200;
  rowb ~check "F13 control: ... the entry is written, carrying neither expires_at nor minted_under"
    (match Store.get_at p.Peer.store ~path:ppath with
     | Some e -> Model.field e "expires_at" = None && Model.field e "minted_under" = None
     | None -> false);
  (* road (b): the owner capability presented *)
  let q = Peer.create ~seed:(String.make 32 '\x5c') ~open_grants:false () in
  let owner = Store.get_at q.Peer.store ~path:(abs q ("system/capability/policy/" ^ Model.hex (h q.Peer.identity))) in
  let qm = Capability.revocation_marker_path ~local_peer:q.Peer.local_peer target in
  let qp = abs q ("system/capability/policy/" ^ pp) in
  row ~check "F13 control: revoke presenting the peer's owner capability"
    (Sess.code_of (Peer.capability_handler q (revoke_exec ()) ~caller_cap:owner)) ok200;
  rowb ~check "F13 control: ... the marker is written" (Store.get_at q.Peer.store ~path:qm <> None);
  row ~check "F13 control: configure presenting the peer's owner capability"
    (Sess.code_of (Peer.capability_handler q (configure_exec ()) ~caller_cap:owner)) ok200;
  rowb ~check "F13 control: ... the entry is written" (Store.get_at q.Peer.store ~path:qp <> None)

(* ── G-5: -G G4, the entry dispatch matched ─────────────────────────────────── *)
let g5 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x60') ~open_grants:false () in
  let lp = p.Peer.local_peer in
  let q = (id '\x61').Identity.peer_id in
  let sc l = m [ ("include", M1_k2.text_arr l) ] in
  let entry ?peers ?(extra = []) () =
    m ([ ("handlers", sc [ "system/query" ]); ("operations", sc [ "query" ]); ("resources", sc [ "*" ]) ]
       @ (match peers with Some l -> [ ("peers", sc l) ] | None -> []) @ extra)
  in
  let allow = m [ ("scope", Cbor.Text "content_store") ] in
  let a = entry () and b peers = entry ?peers ~extra:[ ("allowances", allow) ] () in
  let tok grants = Model.make ~typ:token (m [ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grants", Cbor.Array grants) ]) in
  let exec = Wire.make_execute ~request_id:"k07f-g5" ~uri:"system/query" ~operation:"query" ~params:Wire.empty_params ~author:(h p.Peer.identity) () in
  let matched grants = Capability.matched_grant ~local_peer:lp ~granter_peer:lp exec (tok grants) ~handler_pattern:"system/query" in
  let allows grants =
    Capability.check_permission ~local_peer:lp ~granter_peer:lp exec (tok grants) ~handler_pattern:"system/query" = Capability.Allow
  in
  rowb ~check "G-5 ANTECEDENT: [B (peers {include:[Q]}, allowances); A] passes dispatch" (allows [ b (Some [ q ]); a ]);
  rowb ~check "G-5 the matched entry is A (B is scoped away): its allowances apply -- none, the most restricted mode"
    (match matched [ b (Some [ q ]); a ] with Some g -> g.Capability.allowances = None | None -> false);
  rowb ~check "G-5 control: B's peers absent and B first -> B is matched, its allowances apply"
    (match matched [ b None; a ] with Some g -> g.Capability.allowances = Some allow | None -> false);
  rowb ~check "G-5 control: A first -> A is matched (order, not specificity)"
    (match matched [ a; b None ] with Some g -> g.Capability.allowances = None | None -> false)

(* ── K8: a tree-written compiled no-scope handler has no runnable body ──────── *)
let k8 ~check =
  let off = Peer.create ~seed:(String.make 32 '\x64') ~open_grants:false ~conformance:false () in
  let write (p : Peer.t) pattern extra =
    Store.bind p.Peer.store ~path:(abs p pattern)
      (Model.make ~typ:"system/handler" (m ([ ("interface", Cbor.Text ("system/handler/" ^ pattern)) ] @ extra)))
  in
  let drive p pattern op = M1_rules.drive p ~handlers:[ pattern ] ~ops:[ op ] pattern op in
  write off "app/k07f/k8" [ ("internal_scope", Cbor.Array []) ];
  rowb ~check "K8 ANTECEDENT: no grant at app/k07f/k8"
    (Store.get_at off.Peer.store ~path:(Capability.grant_path_for ~local_peer:off.Peer.local_peer "app/k07f/k8") = None);
  row ~check "K8 a tree-written compiled handler, empty internal_scope, no grant, at an app path" (drive off "app/k07f/k8" "compute") unsupported;
  write off "app/k07f/k8n" [];
  row ~check "K8 ... internal_scope ABSENT likewise" (drive off "app/k07f/k8n" "compute") unsupported;
  write off "system/validate/echo" [ ("internal_scope", Cbor.Array []) ];
  row ~check "K8 the same entity at system/validate/echo, --validate OFF: no body bound (the echo body does not run)"
    (drive off "system/validate/echo" "echo") unsupported;
  write off "app/k07f/k8s" [ ("internal_scope", Cbor.Array [ M1_k2.grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] () ]) ];
  row ~check "K8 control: a non-empty internal_scope, no grant" (drive off "app/k07f/k8s" "compute") pd;
  write off "app/k07f/k8r" [ ("requested_scope", Cbor.Array [ M1_k2.grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] () ]) ];
  row ~check "K8 control: a stored non-empty requested_scope, no grant" (drive off "app/k07f/k8r" "compute") pd;
  let on = Peer.create ~seed:(String.make 32 '\x66') ~open_grants:false ~conformance:true () in
  row ~check "K8 control: --validate ON, the echo the peer installed -> served" (drive on "system/validate/echo" "echo") ok200;
  row ~check "K8 control: a built-in no-scope handler the peer bound (system/tree) -> served"
    (fst (drive on "system/tree" "get"), "") ok200;
  row ~check "K8 order: an uncovered caller at the tree-written handler -> 403 capability_denied, never 501"
    (M1_rules.drive off ~handlers:[ "app/k07f/k8" ] ~ops:[ "other" ] "app/k07f/k8" "compute") denied;
  row ~check "K8 its own tree access (absent grant admits nothing) -> 403 capability_denied"
    (Sess.code_of
       (match Peer.own_tree_access off ~pattern:"app/k07f/k8" ~operation:"get" (abs off "app/k07f/x") with
        | Ok () -> Peer.ok Wire.empty_params
        | Error o -> o))
    denied

(* ── K9: the peer's own register of a compiled no-scope handler writes no grant ── *)
let k9 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x68') ~open_grants:false () in
  let gpath pat = Capability.grant_path_for ~local_peer:p.Peer.local_peer pat in
  let issued () = M1_k2.issued_count p in
  let sigs () = List.length (Store.listing p.Peer.store ~prefix:(abs p "system/signature/")) in
  let gr = M1_k2.grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] () in
  let reg pat extra =
    let i0 = issued () and s0 = sigs () in
    let st = M1_rules.register_demo p pat extra in
    (st, Store.get_at p.Peer.store ~path:(gpath pat), issued () - i0, sigs () - s0)
  in
  let st, g, di, ds = reg "app/k07f/k9" [] in
  rowb ~check "K9 the peer's own register, compiled, no scope -> 200" (st = 200);
  rowb ~check "K9 ... NO grant at system/capability/grants/{pattern}" (g = None);
  rowb ~check "K9 ... no grant signature and no issuance record written" (di = 0 && ds = 0);
  rowb ~check "K9 ... the handler and its interface are written"
    (Store.get_at p.Peer.store ~path:(abs p "app/k07f/k9") <> None && Store.get_at p.Peer.store ~path:(abs p "system/handler/app/k07f/k9") <> None);
  let st, g, _, _ = reg "app/k07f/k9e" [ (Cbor.Text "internal_scope", Cbor.Array []) ] in
  rowb ~check "K9 ... an explicit internal_scope [] likewise: NO grant" (st = 200 && g = None);
  let _, g, _, _ = reg "app/k07f/k9x" [ (Cbor.Text "expression_path", Cbor.Text "app/k07f/k9x-expr") ] in
  rowb ~check "K9 control: an expression_path -> the grant is written (empty)"
    (match g with Some g -> Model.field g "grants" = Some (Cbor.Array []) | None -> false);
  let _, g, di, _ = reg "app/k07f/k9s" [ (Cbor.Text "internal_scope", Cbor.Array [ gr ]) ] in
  rowb ~check "K9 control: a non-empty internal_scope -> the grant is written (and recorded)"
    (di = 1 && match g with Some g -> Model.field g "grants" = Some (Cbor.Array [ gr ]) | None -> false);
  (* a register at a caller's request: all five writes, empty grant scope or not *)
  let q = fresh '\x6a' in
  let r = id '\x6b' in
  let rconn, (tok, bundle) = M1_k2.handshake q r in
  let req =
    Model.make ~typ:"system/handler/register-request"
      (m [ ("manifest", m [ ("name", Cbor.Text "k9w"); ("operations", m []) ]) ])
  in
  row ~check "K9 control: a register at a caller's request, compiled, no scope"
    (status_code (send q rconn ~by:r ~uri:"system/handler" ~op:"register" ~params:req ~target:"system/handler/app/k07f/k9w" ~cap:tok bundle))
    ok200;
  rowb ~check "K9 control: ... its grant IS written, carrying minted_under"
    (match Store.get_at q.Peer.store ~path:(Capability.grant_path_for ~local_peer:q.Peer.local_peer "app/k07f/k9w") with
     | Some g -> Model.bytes_field g "minted_under" = Some tok.Model.hash
     | None -> false)

let k07f ~check =
  h_rows ~check;
  f11 ~check;
  f12 ~check;
  k5 ~check;
  f13 ~check;
  g5 ~check;
  k8 ~check;
  k9 ~check
