(* Core draft PROPOSAL-POST-0.8.3.33-A DRAFT 1 (2026-11-11), items 1 and 2. Read off the
   draft's text and the landed 0.8.3.32 §5.2 / §6.2 rule 3 / §4.4 it amends, never off the
   oracle or another peer.

     K     item 1, §5.2 step 3: a presented link carrying `minted_under` is judged, not
           refused outright. 1 its grantee is the local identity -> 403 capability_denied;
           2 its granter is not -> 403 capability_denied; 3 what it names is not HELD in the
           durable store -> 403 capability_denied; 4 otherwise that capability's chain is
           walked (recursively), counted against §4.10(b) (400 chain_depth_exceeded), and
           every walked link JOINS the validity pass and then the revocation pass. Every
           row drives Peer.dispatch on an ESTABLISHED connection (system/validate/echo),
           with links signed by the LOCAL peer's key, unless it names a function.
             K-1  T (O -> B, minted_under C_A, C_A held)                    -> 200
             K-2  a marker on C_A                                           -> 403 capability_revoked
             K-3  C_A a delegation whose PARENT carries a marker            -> 403 capability_revoked
             K-4  D (O -> C, minted_under T, T held), marker on C_A         -> 403 capability_revoked
             K-5  shape: the minted_under link's granter is not this peer   -> 403 capability_denied
             K-6  shape: an ancestor whose grantee is this peer (stored authority) -> 403 capability_denied
             K-7  C_A only in `included`, or only in the content store      -> 403 capability_denied
             K-10 presented + walked links past 65                          -> 400 chain_depth_exceeded
             JOIN a revoked presented link AND an expired walked link       -> 403 capability_expired
             ORDER a chain-step refusal beats handler resolution (404)
     R     the retention rule 3 gains: register's presented capability stays HELD while its
           grant is bound, and after that grant is revoked (Peer.retain_authority, owner =
           the grant; Store.held).
     H     item 2, §4.4: `held` on authenticate and renew -- absent (this peer holds no
           third-party mint), the bound of 64, and the type's digest (the oracle's render).

   Every row is named "33A ...".
   PLANTS (2026-11-12, each in a scratch copy of this peer under /tmp mounted over
   protocol-generator/ocaml in the toolchain image, never this tree; each compiled, and the
   unplanted copy ran 2618 green). Red rows, measured:
     P-33A-GRANTER  drop clause 2 (granter = local) -> 2: K-5, ORDER granter
     P-33A-HELD     clause 3 reads the content store (Store.get_by_hash) -> 2: K-7 content
                    store, ORDER not-held
     P-33A-HELD'    an unheld minted_under is skipped, not refused -> 5: K-7 included, K-7
                    content store, ORDER not-held, m1_repin C-10 leaf and ancestor
     P-33A-REV      drop the walked links from is_revoked -> 4: K-2 (wire and in-process),
                    K-3, K-4
     P-33A-NEST     the walked links judged nested: out of chain_verdict's validity pass,
                    their time answered only after revocation -> 3: JOIN revoked+expired,
                    JOIN not-yet-valid, JOIN revoked+not-yet-valid
                    (its first run also reddened m1_fold "P7 ... re-hashed ... discarded", a
                    0.8 s socket-deadline row this plant does not touch; the rerun had
                    exactly the three rows above -- a timing flake, not this plant) *)

open Entitycore_codec
open M1_rules

let h (i : Identity.t) = i.Identity.identity_hash
let lpe (p : Peer.t) = p.Peer.identity.Identity.peer_entity
let row = M1_rev4.row
let ok200 = M1_rev4.ok200
let denied = (403, "capability_denied")
let revoked = (403, "capability_revoked")
let expired = (403, "capability_expired")
let nyv = (403, "capability_not_yet_valid")
let too_deep = (400, "chain_depth_exceeded")
let u64 k v = (Cbor.Text k, Cbor.Uint v)

type env = { p : Peer.t; lp : string; a : Identity.t; b : Identity.t; c : Identity.t; bc : Peer.conn; cc : Peer.conn }

let env seed =
  let p = Peer.create ~seed:(String.make 32 seed) ~open_grants:false ~conformance:true () in
  let id k = Identity.of_seed (String.make 32 (Char.chr ((Char.code seed + k) land 0xff))) in
  let a = id 1 and b = id 2 and c = id 3 in
  { p; lp = p.Peer.local_peer; a; b; c; bc = establish p b; cc = establish p c }

(* Bind [e] at an application path: durable, HELD. *)
let hold e (x : Model.entity) = Store.bind e.p.Peer.store ~path:(abs e.p ("app/p33a/" ^ Model.hex x.Model.hash)) x

let mark e (x : Model.entity) =
  Store.bind e.p.Peer.store
    ~path:(Capability.revocation_marker_path ~local_peer:e.lp x.Model.hash)
    (Model.make ~typ:"system/capability/revocation" (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes x.Model.hash); u64 "revoked_at" 1L ]))

let mint e ?parent ?minted_under ?created_at ?expires_at grantee = Peer.mint_token e.p ~grantee_hash:grantee ?parent ?minted_under ?created_at ?expires_at ~grants:all_grants ()

let echo ?(uri = "system/validate/echo") e ~(by : Identity.t) conn ((cap : Model.entity), carry) =
  M1_rev11.wire e.p conn ~by ~uri ~cap_h:cap.Model.hash (carry @ [ lpe e.p ])

(* C_A: O -> A, held. T: O -> B minted under C_A. *)
let k1 e =
  let ca, _ = mint e (h e.a) in
  hold e ca;
  let t, ts = mint e ~minted_under:ca.Model.hash (h e.b) in
  (ca, t, ts)

let item1 ~check =
  (* K-1 / K-2 *)
  let e = env '\x51' in
  let ca, t, ts = k1 e in
  row ~check "33A K-1 a third-party mint at its granter, minted_under held" (echo e ~by:e.b e.bc (t, [ t; ts ])) ok200;
  row ~check "33A ORDER control: the same chain on an unknown handler -> 404"
    (echo ~uri:"app/p33a/nothing" e ~by:e.b e.bc (t, [ t; ts ])) (404, "handler_not_found");
  mark e ca;
  row ~check "33A K-2 a marker on the minted_under capability" (echo e ~by:e.b e.bc (t, [ t; ts ])) revoked;
  check "33A K-2 ... the in-process revocation pass agrees (is_revoked with the local identity)"
    (Capability.is_revoked ~local_identity:(h e.p.Peer.identity) ~local_peer:e.lp ~store:e.p.Peer.store t (inc [ t; ts ]));
  (* K-3: C_A a delegation A -> A under R (O -> A); the marker is on R *)
  let e = env '\x61' in
  let r, _ = mint e (h e.a) in
  let ca, _ = M1_rev11.tok ~parent:r e.a (h e.a) in
  hold e r;
  hold e ca;
  let t, ts = mint e ~minted_under:ca.Model.hash (h e.b) in
  row ~check "33A K-3 control: C_A a delegation, nothing revoked" (echo e ~by:e.b e.bc (t, [ t; ts ])) ok200;
  mark e r;
  row ~check "33A K-3 the PARENT of the minted_under capability carries a marker" (echo e ~by:e.b e.bc (t, [ t; ts ])) revoked;
  (* K-3 durable: C_A's parent not held -> the walk does not complete *)
  let e = env '\x65' in
  let r, _ = mint e (h e.a) in
  let ca, _ = M1_rev11.tok ~parent:r e.a (h e.a) in
  hold e ca;
  let t, ts = mint e ~minted_under:ca.Model.hash (h e.b) in
  row ~check "33A K-3 C_A held but its parent is not (only in included)" (echo e ~by:e.b e.bc (t, [ t; ts; r ])) denied;
  (* K-4: D (O -> C) minted under T (held), T minted under C_A *)
  let e = env '\x71' in
  let ca, t, _ = k1 e in
  hold e t;
  let d, ds = mint e ~minted_under:t.Model.hash (h e.c) in
  row ~check "33A K-4 control: two-level recursion, nothing revoked" (echo e ~by:e.c e.cc (d, [ d; ds ])) ok200;
  mark e ca;
  row ~check "33A K-4 two-level recursion, a marker at the bottom (C_A)" (echo e ~by:e.c e.cc (d, [ d; ds ])) revoked;
  (* K-5 shape: R (O -> X), L (X -> B, parent R, minted_under C_A held): the root is this
     peer's, so only clause 2 refuses *)
  let e = env '\x81' in
  let ca, _ = mint e (h e.a) in
  hold e ca;
  let x = e.c in
  let r, rs = mint e (h x) in
  let l, ls = M1_rev11.tok ~parent:r ~extra:[ (Cbor.Text "minted_under", Cbor.Bytes ca.Model.hash) ] x (h e.b) in
  row ~check "33A K-5 control: the same delegation without minted_under" (
    let l0, l0s = M1_rev11.tok ~parent:r x (h e.b) in
    echo e ~by:e.b e.bc (l0, [ l0; l0s; r; rs; x.Identity.peer_entity ])) ok200;
  row ~check "33A K-5 the minted_under link's granter is not this peer"
    (echo e ~by:e.b e.bc (l, [ l; ls; r; rs; x.Identity.peer_entity ])) denied;
  row ~check "33A ORDER the granter refusal on an unknown handler stays 403 (the chain step, before 404)"
    (echo ~uri:"app/p33a/nothing" e ~by:e.b e.bc (l, [ l; ls; r; rs; x.Identity.peer_entity ])) denied;
  (* K-6 shape: S (O -> O, minted_under C_A held) as an ANCESTOR, child (O -> B, parent S) *)
  let e = env '\x91' in
  let ca, _ = mint e (h e.a) in
  hold e ca;
  let s, ss = mint e ~minted_under:ca.Model.hash (h e.p.Peer.identity) in
  let child, childs = mint e ~parent:s.Model.hash (h e.b) in
  row ~check "33A K-6 an ancestor whose grantee is this peer (stored authority)"
    (echo e ~by:e.b e.bc (child, [ child; childs; s; ss ])) denied;
  let k6, k6s = mint e ~minted_under:ca.Model.hash (h e.b) in
  row ~check "33A K-6 control: a sibling minted for B under the same C_A" (echo e ~by:e.b e.bc (k6, [ k6; k6s ])) ok200;
  (* K-7 *)
  let e = env '\xa1' in
  let ca, cas = mint e (h e.a) in
  let t, ts = mint e ~minted_under:ca.Model.hash (h e.b) in
  row ~check "33A K-7 minted_under only in included (not durable)" (echo e ~by:e.b e.bc (t, [ t; ts; ca; cas ])) denied;
  Store.put_entity e.p.Peer.store ca;
  row ~check "33A K-7 minted_under in the content store, neither bound nor retained"
    (echo e ~by:e.b e.bc (t, [ t; ts; ca; cas ])) denied;
  row ~check "33A ORDER the not-held refusal on an unknown handler stays 403"
    (echo ~uri:"app/p33a/nothing" e ~by:e.b e.bc (t, [ t; ts ])) denied;
  hold e ca;
  row ~check "33A K-7 control: the same C_A once bound" (echo e ~by:e.b e.bc (t, [ t; ts ])) ok200;
  check "33A K-7 in-process: verify_capability_chain with NO local identity refuses it (fail closed)"
    (Capability.verify_capability_chain ~local_peer:e.lp ~store:e.p.Peer.store t
       (inc [ t; ts; lpe e.p; e.b.Identity.peer_entity ]) <> Capability.Allow);
  check "33A K-7 in-process: ... and with the local identity allows it"
    (Capability.verify_capability_chain ~local_identity:(h e.p.Peer.identity) ~local_peer:e.lp ~store:e.p.Peer.store t
       (inc [ t; ts; lpe e.p; e.b.Identity.peer_entity ]) = Capability.Allow);
  (* K-10: C_A's chain of n held links; the presented T is one more *)
  let deep n =
    let e = env (Char.chr (0xb0 + n - 63)) in
    let rec go parent i =
      let l, _ = mint e ?parent (h e.a) in
      hold e l;
      if i = 1 then l else go (Some l.Model.hash) (i - 1)
    in
    let leaf = go None n in
    let t, ts = mint e ~minted_under:leaf.Model.hash (h e.b) in
    echo e ~by:e.b e.bc (t, [ t; ts ])
  in
  row ~check "33A K-10 control: 1 presented + 64 walked = 65 links" (deep 64) ok200;
  row ~check "33A K-10 1 presented + 65 walked = 66 links" (deep 65) too_deep;
  (* JOIN: validity of every link, presented and walked, before revocation of any *)
  let e = env '\xc1' in
  let now = Peer.now_ms () in
  let ca, _ = mint e ~created_at:(Int64.sub now 400_000L) ~expires_at:(Int64.sub now 200_000L) (h e.a) in
  hold e ca;
  let t, ts = mint e ~minted_under:ca.Model.hash (h e.b) in
  row ~check "33A JOIN a walked link expired" (echo e ~by:e.b e.bc (t, [ t; ts ])) expired;
  mark e t;
  row ~check "33A JOIN the presented link revoked AND a walked link expired" (echo e ~by:e.b e.bc (t, [ t; ts ])) expired;
  let e = env '\xd1' in
  let ca, _ = M1_rev11.tok ~extra:[ u64 "not_before" (Int64.add (Peer.now_ms ()) 3_600_000L) ] e.p.Peer.identity (h e.a) in
  hold e ca;
  let t, ts = mint e ~minted_under:ca.Model.hash (h e.b) in
  row ~check "33A JOIN a walked link not yet valid" (echo e ~by:e.b e.bc (t, [ t; ts ])) nyv;
  mark e t;
  row ~check "33A JOIN the presented link revoked AND a walked link not yet valid" (echo e ~by:e.b e.bc (t, [ t; ts ])) nyv

(* R: register retains the presented capability against the grant it mints, and a
   revoked grant does not end that. *)
let retention ~check =
  let p = M1_rev14.fresh '\xe1' in
  let c = Identity.of_seed (String.make 32 '\xe2') in
  let cc = establish p c in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:M1_rev14.reg_grants () in
  check "33A R register at a caller's request -> 200" (M1_rev14.register p cc ~by:c ~cap:(tk, tks) "app/p33a/r" = (200, ""));
  check "33A R ... the presented capability is HELD (retained against the grant)" (Store.held p.Peer.store tk.Model.hash);
  match M1_rev14.grant_entity p "app/p33a/r" with
  | None -> check "33A R ... the grant is bound" false
  | Some g ->
      Store.bind p.Peer.store
        ~path:(Capability.revocation_marker_path ~local_peer:p.Peer.local_peer g.Model.hash)
        (Model.make ~typ:"system/capability/revocation" (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes g.Model.hash); u64 "revoked_at" 1L ]));
      check "33A R ... still HELD after the grant minted under it is revoked" (Store.held p.Peer.store tk.Model.hash)

(* H: item 2. *)
let item2 ~check =
  let p = M1_rev14.fresh '\xf1' in
  let who = Identity.of_seed (String.make 32 '\xf2') in
  let conn = Peer.new_conn () in
  let o = Sess.authenticate p conn who in
  check "33A H authenticate -> 200 with a token" (o.Peer.status = 200 && Model.bytes_field o.Peer.result "token" <> None);
  check "33A H authenticate's grant writes no `held` (none held: absent, never empty)" (Model.field o.Peer.result "held" = None);
  let r = Peer.connect_handler p conn (Sess.connect_exec ~rid:"rn" "renew" Wire.empty_params) ~included:[] in
  check "33A H renew -> 200 with a token" (r.Peer.status = 200 && Model.bytes_field r.Peer.result "token" <> None);
  check "33A H renew's grant writes no `held`" (Model.field r.Peer.result "held" = None);
  check "33A H the enumeration is empty for the authenticated identity" (Peer.held_grants_for p ~grantee_hash:(h who) = []);
  let g, carried = Peer.mint_session_grant p ~remote_peer:who.Identity.peer_entity ~remote_peer_id:who.Identity.peer_id in
  let g0, c0 = Peer.with_held p ~held:[] (g, carried) in
  check "33A H with_held of none leaves the grant and its carriage unchanged" (g0 == g && c0 == carried);
  let fake =
    List.init 70 (fun i -> Peer.mint_token p ~grantee_hash:(h who) ~created_at:(Int64.of_int (1000 + i)) ~grants:[] ())
  in
  let g1, c1 = Peer.with_held p ~held:fake (g, carried) in
  check "33A H with_held lists at most max_held (64) of 70, the first given (newest)"
    (match Model.field g1 "held" with
     | Some (Cbor.Array l) ->
         List.length l = 64 && Peer.max_held = 64
         && List.hd l = Cbor.Bytes (fst (List.hd fake)).Model.hash
     | _ -> false);
  check "33A H ... and carries each listed token and its signature in included"
    (List.for_all (fun ((k : Model.entity), (s : Model.entity)) -> List.mem_assoc k.Model.hash c1 && List.mem_assoc s.Model.hash c1)
       (List.filteri (fun i _ -> i < 64) fake));
  let gt = List.assoc_opt "system/capability/grant" Type_defs.all in
  check "33A H system/capability/grant's digest is the oracle's 83ebcd41..."
    (match gt with
     | Some e ->
         String.equal (Model.hex (String.sub e.Model.hash 1 (String.length e.Model.hash - 1)))
           "83ebcd4122542ae9f17fe448b4c2f0134a958b5b05142cac1d3c0e2e077eae78"
     | None -> false);
  check "33A H ... `held` is array_of system/hash, optional"
    (match Option.bind gt (fun e -> Option.bind (Model.field e "fields") (fun fs -> Model.map_get fs "held")) with
     | Some f ->
         Model.map_get f "optional" = Some (Cbor.Bool true)
         && Model.map_get f "array_of" = Some (Cbor.Map [ (Cbor.Text "type_ref", Cbor.Text "system/hash") ])
     | None -> false)

let post33a ~check =
  item1 ~check;
  retention ~check;
  item2 ~check
