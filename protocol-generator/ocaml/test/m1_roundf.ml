(* The round of 2026-12-07, ported from the go pilot (keystone 7f51b4f3: fold_f_test.go,
   round_e_test.go, kc15_test.go's trailing-/ row, rev11_fixup_test.go's R8 row) plus core -F
   Amendment 1 (F6, F3 widened, rows F-7 and F-8), read as text in
   PROPOSAL-POST-0.8.4-F-A-MINT-REVOKES-NOTHING-AND-A-WITHDRAWAL-REVOKES-EVERY-ROOT-ISSUED-TO-THE-IDENTITY
   (§4 F3, §10) and PROPOSAL-POST-0.8.4-E DRAFT 2 Am. 2, through the REAL Peer.dispatch (no
   test/keyholder.ml shadow: the key holder's dispatch would re-record a root a row drops).

     F3     §6.2 *Withdrawal reaches live connections*: [Peer.issued_roots_for] names every
            unexpired, unrevoked root whose grantee is the identity -- both authenticates'
            and request's -- and nothing else; it fails closed on what it cannot judge.
            (F1, a mint revokes nothing, is m1_fold39's inverted "F1" rows.)
     F3W    Amendment 1 §10.2: the naming also walks the chains stored entries carrying
            `minted_under` persisted, so a root whose RECORD WAS DROPPED is still named when
            a handler or a policy entry rests on it; a listed path it cannot read is an error.
            (Until -F Amendment 2 F9, 2026-12-07, an entry the stored-authority predicate
            refused was skipped; F9 walks it, and an unresolvable one is now an error --
            the inverted row; F9's own rows are in test/m1_roundg.ml.)
     F6     Amendment 1 §10.1: both readers of a stored `minted_under` entry -- the
            handler-grant dispatch and policy-entry resolution -- ignore the root's record,
            and agree.
     F-7    §10.3: a dropped record ends nothing built under its token.
     F-8    §10.3: a withdrawal (the policy write, then `revoke` of every root the peer names)
            reaches what a dropped record leaves.
     E2     -E E2a / E2b: the handler types' fields, and unregister's input_type.
     E3     -E E3: a listing shows a path bound to a `system/deletion-marker`.
     E7     -E E7: put / register / unregister at a single target ending in `/` -> 400
            malformed_resource; tree:get there still lists.
     R8     -A R8: `request` whose minted interval is empty -> 403 capability_expired, nothing
            recorded.

   PLANTS (measured 2026-12-07; each a scratch edit of src/peer.ml after the commit, the
   suite run, then restored with git checkout; the unplanted suite ran 3000 green):
     P-F6G  the root-record re-read put back at the handler-grant reader only
            (own_grant_verdict)  -> 4 red: m1_d41 "F9->F6 ... still served", "F6 ... they
            agree", "F-7 T1's record dropped: ... served", "F-8 antecedent"
     P-F6E  the same re-read at the policy-entry reader only (entry_usable)
                                 -> 2 red: "F6 ... they agree", "F-7 ... Q receives the
            entry's grants"
     P-F3W  the stored-entry walk (b) removed from issued_roots_for
                                 -> 9 red: F3W-H, F3W-E, F3W-X "named within", the three
            "F3W CLOSED" error rows, and F-8's naming, dispatch and Q rows
     P-F1   -P's marker put back in mint_session_grant (a last-token slot per remote)
                                 -> 13 red: the 8 m1_fold39 "F1" revocation/fault rows, "F3
            names T1 ..." and "F3 ... exactly three", "F-7 ... T1 itself presented" (it
            answered capability_revoked: R's second handshake revoked T1), and 2 m1_k2 K5
            restart rows (an artefact: the plant's slot was global, so it outlived the
            restarted peer)
     P-E3   the deletion-marker listing filter restored      -> "E3 the listing shows ..."
     P-E7   the trailing-/ arm dropped from put               -> the 2 "E7 put" rows
     P-R8   the empty-interval arm disabled                   -> the 4 R8 rows and m1_fix11
                                                                 "F1 entry ttl_ms 0" *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "RF %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("RF " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let pd = (403, "permission_denied")
let malformed = (400, "malformed_resource")

let m = M1_k2.m
let grant = M1_k2.grant
let h = M1_k2.h
let fresh = M1_k2.fresh
let handshake = M1_k2.handshake
let send = M1_k2.send
let echo = M1_k2.echo
let recorded = M1_k2.recorded
let drop_record = M1_k2.drop_record
let fail_at = M1_k2.fail_at
let heal = M1_k2.heal
let abs (p : Peer.t) rel = "/" ^ p.Peer.local_peer ^ "/" ^ rel
let any l = Model.make ~typ:"primitive/any" (m l)

let marker (tok : Model.entity) =
  Model.make ~typ:"system/capability/revocation"
    (m [ ("token", Cbor.Bytes tok.Model.hash); ("revoked_at", Cbor.Uint (Peer.now_ms ())) ])
let bind_marker (p : Peer.t) (tok : Model.entity) =
  Store.bind p.Peer.store ~path:(Capability.revocation_marker_path ~local_peer:p.Peer.local_peer tok.Model.hash) (marker tok)

(* RE-POINTED 2026-12-07 (-F F14, Amendment 5 §14.1): the naming answers a [Peer.naming] --
   the roots it judged and the paths it could not judge. [named] is [Some roots] only when the
   naming is COMPLETE; [fails_closed] now reads "reports itself incomplete" (until 2026-12-07
   the naming was an [Error] naming nothing). The partial roots of an incomplete naming are
   asserted in m1_k07i's F-14 rows. *)
let named (p : Peer.t) (who : Identity.t) =
  let n = Peer.issued_roots_for p ~identity:(h who) () in
  if Peer.naming_complete n then Some (List.map (fun (r : Model.entity) -> r.Model.hash) n.Peer.roots) else None
let names p who (tok : Model.entity) = match named p who with Some l -> List.mem tok.Model.hash l | None -> false
let fails_closed p who = named p who = None

(* A root minted and recorded as `request` mints it (§6.2 step 4), grantee [who]. *)
let recorded_root (p : Peer.t) (who : Identity.t) ?expires_at () =
  let created = match expires_at with Some e -> Int64.sub e 60_000L | None -> Peer.now_ms () in
  fst (Peer.mint_token p ~grantee_hash:(h who) ~created_at:created ?expires_at
         ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] () ] ())

(* register / configure as R over the wire, presenting [t1] (a handshake token and its bundle) *)
let reg_req pattern =
  Model.make ~typ:"system/handler/register-request"
    (Cbor.Map
       [ (Cbor.Text "manifest",
          Cbor.Map [ (Cbor.Text "name", Cbor.Text pattern); (Cbor.Text "operations", Cbor.Map []);
                     (Cbor.Text "expression_path", Cbor.Text (pattern ^ "-expr")) ]) ])
let register (p : Peer.t) conn ~by (cap, bundle) pattern =
  Store.bind p.Peer.store ~path:(abs p (pattern ^ "-expr"))
    (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 7L) ]));
  status_code (send p conn ~by ~uri:"system/handler" ~op:"register" ~params:(reg_req pattern)
                 ~target:("system/handler/" ^ pattern) ~cap bundle)
let configure (p : Peer.t) conn ~by (cap, bundle) pp grants =
  let entry =
    Model.make ~typ:"system/capability/policy-entry"
      (m [ ("peer_pattern", Cbor.Text pp); ("grants", Cbor.Array grants) ])
  in
  status_code (send p conn ~by ~uri:"system/capability" ~op:"configure" ~params:entry ~cap bundle)
let policy_at (p : Peer.t) pp = Store.get_at p.Peer.store ~path:(abs p ("system/capability/policy/" ^ pp))

(* A dispatch through the handler at [pattern], by a caller Z that is NOT R (so a withdrawal
   of R names none of Z's tokens), under a token the peer mints for Z covering the handler. *)
let call (p : Peer.t) (z : Identity.t) zconn pattern =
  let k, ks = Peer.mint_token p ~grantee_hash:(h z) ~grants:[ grant ~handlers:[ pattern ] ~operations:[ "*" ] ~resources:[ "*" ] () ] () in
  status_code (send p zconn ~by:z ~uri:pattern ~op:"compute" ~params:Wire.empty_params ~cap:k [ ks ])

(* An operator O revokes [tok] with a token covering exactly the marker subtree. *)
let revoke_as_operator (p : Peer.t) (tok : Model.entity) =
  let o = Identity.of_seed (String.make 32 '\xef') in
  let k, ks =
    Peer.mint_token p ~grantee_hash:(h o)
      ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "system/capability/revocations/*" ] () ] ()
  in
  M1_k2.revoke p (Sess.establish p o) ~by:o (k, [ ks ]) tok

(* What Q's authenticate delivers: the token's grants, against the floor. *)
let q_grants (p : Peer.t) (q : Identity.t) =
  let _, (tok, _) = handshake p q in
  match Model.field tok "grants" with Some (Cbor.Array l) -> l | _ -> []
let floor = Peer.discovery_floor ()

(* ── F3: every root for the identity, and nothing else ─────────────────────── *)
let f3 ~check =
  let p = fresh '\xf1' in
  let x = Identity.of_seed (String.make 32 '\xf2') in
  let _, (t1, _) = handshake p x in
  let _, (t2, _) = handshake p x in
  let t3 = recorded_root p x () in
  let past = Int64.sub (Peer.now_ms ()) (Int64.mul 10L Capability.skew_ms) in
  let expired = recorded_root p x ~expires_at:past () in
  let revoked = recorded_root p x () in
  bind_marker p revoked;
  let y = Identity.of_seed (String.make 32 '\xf3') in
  let other = recorded_root p y () in
  rowb ~check "F3 names T1 (authenticate), T2 (a second authenticate) and T3 (request)"
    (names p x t1 && names p x t2 && names p x t3);
  (* REWRITTEN 2026-12-07 (-F F10, Amendment 3 §12.1: F3 names "every unrevoked root"): these
     rows pinned "not an expired root" and "exactly three". An expired root is named. *)
  rowb ~check "F3 ... and not a revoked root or another identity's"
    (not (names p x revoked) && not (names p x other));
  rowb ~check "F3 ... and an EXPIRED root IS named (-F F10)" (names p x expired);
  rowb ~check "F3 ... exactly four" (match named p x with Some l -> List.length l = 4 | None -> false);
  rowb ~check "F3 the other identity's root is named for it" (names p y other);
  (* within expires_at + S the root is still live (§5.5's end test) *)
  let in_skew = recorded_root p x ~expires_at:(Int64.sub (Peer.now_ms ()) 1_000L) () in
  rowb ~check "F3 a root past expires_at but within S is named" (names p x in_skew)

(* F3 fails closed: a record it cannot judge leaves the naming INCOMPLETE, never a silent skip
   (-F F14; until 2026-12-07 an error naming nothing). *)
let f3_closed ~check =
  let p = fresh '\xf4' in
  let x = Identity.of_seed (String.make 32 '\xf5') in
  let a = recorded_root p x () and b = recorded_root p x () in
  rowb ~check "F3 CLOSED antecedent: two records, named" (names p x a && names p x b);
  Store.bind p.Peer.store ~path:(Capability.issuance_record_path ~local_peer:p.Peer.local_peer a.Model.hash) b;
  rowb ~check "F3 CLOSED a record binding another root leaves the naming incomplete" (fails_closed p x);
  Store.bind p.Peer.store ~path:(Capability.issuance_record_path ~local_peer:p.Peer.local_peer a.Model.hash) a;
  let odd = Model.make ~typ:"system/capability/revocation" (m [ ("token", Cbor.Bytes a.Model.hash) ]) in
  Store.bind p.Peer.store ~path:(Capability.issuance_record_path ~local_peer:p.Peer.local_peer odd.Model.hash) odd;
  rowb ~check "F3 CLOSED a record naming no grantee leaves the naming incomplete" (fails_closed p x);
  Store.unbind p.Peer.store ~path:(Capability.issuance_record_path ~local_peer:p.Peer.local_peer odd.Model.hash);
  rowb ~check "F3 CLOSED control: healed, named again" (names p x a);
  fail_at p [ `Read ] "/system/capability/issued/" (Store.Storage_error "injected");
  let r = fails_closed p x in
  heal p;
  rowb ~check "F3 CLOSED a listed record whose read fails leaves the naming incomplete" r

(* ── F3W / F6 / F-7 / F-8 fixture: R holds T1 and builds under it ──────────── *)
type built = { p : Peer.t; r : Identity.t; q : Identity.t; z : Identity.t; zconn : Peer.conn; t1 : Model.entity * Model.entity list; pat : string }

let gq = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/rf-q/*" ] () ]

(* Under T1 (R's handshake token: open grants, so it covers register and configure), R
   registers a handler and configures a policy entry for Q; each stored entry carries
   `minted_under` T1. [handler] / [entry] select which. *)
let build ~check ?(handler = true) ?(entry = true) c tag =
  let p = fresh c in
  let r = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let q = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 2) land 0xff))) in
  let z = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 3) land 0xff))) in
  let rconn, t1 = handshake p r in
  let zconn = Sess.establish p z in
  let pat = "app/rf/" ^ tag in
  if handler then row ~check (tag ^ " ANTECEDENT: R registers a handler under T1") (register p rconn ~by:r t1 pat) ok200;
  if entry then row ~check (tag ^ " ANTECEDENT: R configures a policy entry for Q under T1") (configure p rconn ~by:r t1 q.Identity.peer_id gq) ok200;
  let b = { p; r; q; z; zconn; t1; pat } in
  if handler then
    rowb ~check (tag ^ " ANTECEDENT: the handler's grant carries minted_under T1")
      (match Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer pat) with
       | Some g -> Model.bytes_field g "minted_under" = Some (fst t1).Model.hash
       | None -> false);
  if entry then
    rowb ~check (tag ^ " ANTECEDENT: the entry carries minted_under T1")
      (match policy_at p q.Identity.peer_id with Some e -> Model.bytes_field e "minted_under" = Some (fst t1).Model.hash | None -> false);
  b

let f3w ~check =
  (* through a stored handler grant only *)
  let b = build ~check ~entry:false '\xa0' "F3W-H" in
  rowb ~check "F3W-H T1 named while its record is held" (names b.p b.r (fst b.t1));
  drop_record b.p (fst b.t1);
  rowb ~check "F3W-H T1's record dropped: T1 is still named, through the handler's persisted chain"
    (names b.p b.r (fst b.t1));
  bind_marker b.p (fst b.t1);
  rowb ~check "F3W-H T1 revoked: no longer named (the predicate refuses the grant, and the root is revoked)"
    (match named b.p b.r with Some l -> not (List.mem (fst b.t1).Model.hash l) | None -> false);
  (* through a stored policy entry only *)
  let b = build ~check ~handler:false '\xa4' "F3W-E" in
  drop_record b.p (fst b.t1);
  rowb ~check "F3W-E T1's record dropped: T1 is still named, through the policy entry's persisted chain"
    (names b.p b.r (fst b.t1));
  rowb ~check "F3W-E ... and only for R (Q, the entry's subject, is not T1's grantee)" (not (names b.p b.q (fst b.t1)));
  (* an expiring root a stored entry rests on, its record dropped: named while unexpired,
     not at or past expires_at + S (the entry itself is judged by the predicate at the real
     now, so only the root's own end decides) *)
  let b = build ~check ~entry:false '\xa8' "F3W-X" in
  let ex = Int64.add (Peer.now_ms ()) 60_000L in
  let root = fst (Peer.mint_token b.p ~grantee_hash:(h b.r) ~expires_at:ex ~grants:[] ()) in
  drop_record b.p root;
  Store.put_entity b.p.Peer.store root;
  Store.bind b.p.Peer.store ~path:(abs b.p "system/capability/policy/rf-exp")
    (Model.make ~typ:"system/capability/policy-entry"
       (m [ ("peer_pattern", Cbor.Text "rf-exp"); ("grants", Cbor.Array []); ("minted_under", Cbor.Bytes root.Model.hash) ]));
  let names_at now =
    let n = Peer.issued_roots_for b.p ~now ~identity:(h b.r) () in
    Peer.naming_complete n && List.exists (fun (e : Model.entity) -> String.equal e.Model.hash root.Model.hash) n.Peer.roots in
  rowb ~check "F3W-X an expiring root, record dropped, a stored entry resting on it: named within expires_at + S"
    (names_at (Int64.add ex (Int64.sub Capability.skew_ms 1L)));
  (* REWRITTEN 2026-12-07 (-F F10): this row pinned "not named at expires_at + S". The naming
     reads no clock; the root is still named. *)
  rowb ~check "F3W-X ... and still named at expires_at + S (-F F10: no clock)"
    (names_at (Int64.add ex Capability.skew_ms));
  (* -F F9 (Amendment 2 §11.3): an entry whose chain does not resolve FAILS THE NAMING
     CLOSED, though its readers refuse it too. BEFORE (Amendment 1 build, until 2026-12-07):
     "F3W an entry the stored-authority predicate refuses (unresolvable link) is skipped, not
     an error" -- the naming read the readers' verdict and skipped the entry. Inverted. *)
  let p = b.p in
  let orphan, sg =
    Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~minted_under:(String.make 1 '\x00' ^ String.make 32 '\x5c') ~grants:[] ()
  in
  Store.bind p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer "app/rf/orphan") orphan;
  Store.bind p.Peer.store ~path:(abs p ("system/signature/" ^ Model.hex orphan.Model.hash)) sg;
  rowb ~check "F3W (F9) an entry whose link resolves nowhere (its readers refuse it) leaves the naming incomplete, never a silent skip"
    (fails_closed p b.r);
  Store.unbind p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer "app/rf/orphan");
  (* fail closed: a listed stored entry whose read fails *)
  fail_at p [ `Read ] "/system/capability/grants/app/rf/" (Store.Storage_error "injected");
  let r = fails_closed p b.r in
  heal p;
  rowb ~check "F3W CLOSED a listed handler grant whose read fails leaves the naming incomplete" r;
  fail_at p [ `List ] "/system/capability/policy/" (Store.Storage_error "injected");
  let r = fails_closed p b.r in
  heal p;
  rowb ~check "F3W CLOSED a policy listing that fails leaves the naming incomplete" r;
  (* fail closed: a live entry whose chain's root names no grantee *)
  let nog = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grants", Cbor.Array []); ("created_at", Cbor.Uint (Peer.now_ms ())) ]) in
  Store.put_entity p.Peer.store nog;
  let e = Model.make ~typ:"system/capability/policy-entry"
      (m [ ("peer_pattern", Cbor.Text "rf-nog"); ("grants", Cbor.Array []); ("minted_under", Cbor.Bytes nog.Model.hash) ]) in
  Store.bind p.Peer.store ~path:(abs p "system/capability/policy/rf-nog") e;
  rowb ~check "F3W CLOSED a live stored entry whose root names no grantee leaves the naming incomplete" (fails_closed p b.r);
  Store.unbind p.Peer.store ~path:(abs p "system/capability/policy/rf-nog");
  rowb ~check "F3W CLOSED control: healed, T1 named again" (names p b.r (fst b.t1))

(* ── F6: the two `minted_under` readers agree on a dropped root record ─────── *)
let f6 ~check =
  let b = build ~check '\xac' "F6" in
  let p = b.p in
  let with_entry f = match policy_at p b.q.Identity.peer_id with Some e -> f e | None -> false in
  let usable () = with_entry (Peer.entry_usable p) in
  let grant_ok () = Peer.validate_own_grant p b.pat <> None in
  rowb ~check "F6 antecedent: both readers admit (record held)" (grant_ok () && usable ());
  drop_record p (fst b.t1);
  rowb ~check "F6 T1's record dropped: the handler grant validates AND the policy entry is usable (they agree)"
    (grant_ok () && usable ());
  rowb ~check "F6 ... the one predicate both call admits both"
    ((match Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer b.pat) with
      | Some g -> Peer.minted_under_live ~legacy_parent:true p g
      | None -> false)
     && with_entry (Peer.minted_under_live p));
  bind_marker p (fst b.t1);
  rowb ~check "F6 T1 revoked: neither reader admits (they agree)" ((not (grant_ok ())) && not (usable ()))

(* ── F-7 (§10.3): a dropped record ends nothing built under its token ──────── *)
let f7 ~check =
  let b = build ~check '\xb0' "F-7" in
  let p = b.p in
  row ~check "F-7 antecedent: the dispatch through the handler is served" (call p b.z b.zconn b.pat) ok200;
  rowb ~check "F-7 antecedent: Q receives the floor and the entry's grants" (q_grants p b.q = floor @ gq);
  drop_record p (fst b.t1);
  row ~check "F-7 T1's record dropped: the dispatch through the handler is served" (call p b.z b.zconn b.pat) ok200;
  rowb ~check "F-7 ... Q receives the entry's grants" (q_grants p b.q = floor @ gq);
  let rconn = Sess.establish p b.r in
  row ~check "F-7 ... T1 itself presented (§5.2 step 4b)" (echo p rconn ~by:b.r b.t1) denied;
  row ~check "F-7 control: revoke T1" (revoke_as_operator p (fst b.t1)) ok200;
  row ~check "F-7 control: ... the dispatch through the handler" (call p b.z b.zconn b.pat) pd;
  rowb ~check "F-7 control: ... Q receives the floor only" (q_grants p b.q = floor)

(* ── F-8 (§10.3): a withdrawal reaches what a dropped record leaves ───────── *)
let f8 ~check =
  let b = build ~check '\xb4' "F-8" in
  let p = b.p in
  drop_record p (fst b.t1);
  row ~check "F-8 antecedent: T1's record dropped, the handler is served" (call p b.z b.zconn b.pat) ok200;
  (* the withdrawal: the policy write first (R's entry empty), then revoke every root named *)
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h b.r)))
    (Model.make ~typ:"system/capability/policy-entry"
       (m [ ("peer_pattern", Cbor.Text (Model.hex (h b.r))); ("grants", Cbor.Array []) ]));
  (match named p b.r with
   | None -> rowb ~check "F-8 the peer names R's roots" false
   | Some roots ->
       rowb ~check "F-8 the peer names T1 among R's roots, its record gone" (List.mem (fst b.t1).Model.hash roots);
       let tok_of hsh =
         match Store.get_by_hash p.Peer.store hsh with Some e -> e | None -> failwith "F-8: a named root is not held"
       in
       rowb ~check "F-8 every named root is revoked -> 200"
         (List.for_all (fun hsh -> revoke_as_operator p (tok_of hsh) = ok200) roots));
  row ~check "F-8 the dispatch through the handler" (call p b.z b.zconn b.pat) pd;
  rowb ~check "F-8 Q receives the floor only" (q_grants p b.q = floor);
  rowb ~check "F-8 nothing is named for R any more" (named p b.r = Some [])

(* ── E2a / E2b ───────────────────────────────────────────────────────────── *)
let e2 ~check =
  let def name = List.assoc_opt name Type_defs_data.core_types in
  let field name f = Option.bind (def name) (fun d -> Option.bind (Model.map_get d "fields") (fun fs -> Model.map_get fs f)) in
  let ck = Cbor.Map [ (Cbor.Text "optional", Cbor.Bool true); (Cbor.Text "array_of", Cbor.Map [ (Cbor.Text "type_ref", Cbor.Text "primitive/string") ]) ] in
  let enc v = Option.map Cbor.encode v in
  rowb ~check "E2a system/handler carries constraint_keys: optional array of primitive/string"
    (enc (field "system/handler" "constraint_keys") = Some (Cbor.encode ck));
  rowb ~check "E2a system/handler/manifest carries constraint_keys"
    (enc (field "system/handler/manifest" "constraint_keys") = Some (Cbor.encode ck));
  rowb ~check "E2a system/handler/manifest has no extends"
    (Option.bind (def "system/handler/manifest") (fun d -> Model.map_get d "extends") = None);
  rowb ~check "E2a system/handler/manifest's pattern is optional"
    (Option.bind (field "system/handler/manifest" "pattern") (fun f -> Model.map_get f "optional") = Some (Cbor.Bool true));
  let p = fresh '\xb8' in
  rowb ~check "E2b the system/handler interface declares unregister's input_type primitive/any"
    (match Store.get_at p.Peer.store ~path:(abs p "system/handler/system/handler") with
     | Some i ->
         Option.bind (Model.field i "operations") (fun ops -> Option.bind (Model.map_get ops "unregister") (fun o -> Model.map_get o "input_type"))
         = Some (Cbor.Text "primitive/any")
     | None -> false)

(* ── E3: a listing shows a marker-bound path ─────────────────────────────── *)
let listed (env : Model.envelope option) =
  match Option.bind env (fun e -> Model.field e.Model.root "result") with
  | Some r -> (
      match Model.field (Model.of_cbor r) "entries" with
      | Some (Cbor.Map kvs) -> List.filter_map (function Cbor.Text s, _ -> Some s | _ -> None) kvs
      | _ -> [])
  | None -> []

let e3 ~check =
  let p = fresh '\xbc' in
  let x = Identity.of_seed (String.make 32 '\xbd') in
  let conn, tb = handshake p x in
  row ~check "E3 put a deletion marker" (M1_k2.put p conn ~by:x tb "app/e3/gone" (Some (Model.make ~typ:"system/deletion-marker" (Cbor.Map [])))) ok200;
  row ~check "E3 put a control" (M1_k2.put p conn ~by:x tb "app/e3/here" (Some (Model.make ~typ:"app/note" (Cbor.Map [])))) ok200;
  let l = listed (send p conn ~by:x ~uri:"system/tree" ~op:"get" ~params:(any []) ~target:"app/e3/" ~cap:(fst tb) (snd tb)) in
  rowb ~check "E3 the listing shows the marker-bound path" (List.mem "gone" l);
  rowb ~check "E3 control: ... and the ordinary binding" (List.mem "here" l)

(* ── E7: a single target ending in `/` ─────────────────────────────────────── *)
let e7 ~check =
  let p = fresh '\xc0' in
  let x = Identity.of_seed (String.make 32 '\xc1') in
  let conn, tb = handshake p x in
  let e = Model.make ~typ:"app/note" (Cbor.Map []) in
  row ~check "E7 put at a trailing /" (M1_k2.put p conn ~by:x tb "app/e7/" (Some e)) malformed;
  rowb ~check "E7 ... nothing bound" (Store.get_at p.Peer.store ~path:(abs p "app/e7") = None && Store.get_at p.Peer.store ~path:(abs p "app/e7/") = None);
  row ~check "E7 control: put at the concrete path" (M1_k2.put p conn ~by:x tb "app/e7" (Some e)) ok200;
  row ~check "E7 tree:get at a trailing / is a listing"
    (status_code (send p conn ~by:x ~uri:"system/tree" ~op:"get" ~params:(any []) ~target:"app/" ~cap:(fst tb) (snd tb))) ok200;
  List.iter
    (fun op ->
      row ~check ("E7 " ^ op ^ " at a trailing /")
        (status_code (send p conn ~by:x ~uri:"system/handler" ~op ~params:(reg_req "app/e7h") ~target:"system/handler/app/e7h/" ~cap:(fst tb) (snd tb)))
        malformed)
    [ "register"; "unregister" ];
  rowb ~check "E7 ... no handler installed"
    (Store.get_at p.Peer.store ~path:(abs p "system/handler/app/e7h/") = None
     && Store.get_at p.Peer.store ~path:(abs p "system/handler/app/e7h") = None)

(* ── R8: request's empty interval ─────────────────────────────────────────── *)
let r8 ~check =
  let p = fresh '\xc4' in
  let x = Identity.of_seed (String.make 32 '\xc5') in
  let conn, tb = handshake p x in
  let req ?ttl (cap, bundle) =
    status_code
      (send p conn ~by:x ~uri:"system/capability" ~op:"request"
         ~params:(any ([ ("grants", Cbor.Array [ grant ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "*" ] () ]) ]
                       @ match ttl with Some t -> [ ("ttl_ms", Cbor.Uint t) ] | None -> []))
         ~target:"system/capability" ~cap bundle)
  in
  let before = M1_k2.issued_count p in
  row ~check "R8 request ttl_ms 0" (req ~ttl:0L tb) (403, "capability_expired");
  rowb ~check "R8 ... nothing recorded" (M1_k2.issued_count p = before);
  (* a presented capability already past its expires_at, inside S (so dispatch admits it) *)
  let n = Peer.now_ms () in
  let stale, ss =
    Peer.mint_token p ~grantee_hash:(h x) ~created_at:(Int64.sub n 60_000L) ~expires_at:(Int64.sub n 1_000L)
      ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] () ] ()
  in
  let before = M1_k2.issued_count p in
  row ~check "R8 request under a capability whose expires_at has passed (within S)" (req (stale, [ ss ])) (403, "capability_expired");
  rowb ~check "R8 ... nothing recorded" (M1_k2.issued_count p = before);
  row ~check "R8 control: request ttl_ms 1" (req ~ttl:1L tb) ok200

let roundf ~check =
  f3 ~check;
  f3_closed ~check;
  f3w ~check;
  f6 ~check;
  f7 ~check;
  f8 ~check;
  e2 ~check;
  e3 ~check;
  e7 ~check;
  r8 ~check
