(* K-07g-1 / -F Amendments 4 and 5 (2026-12-07), built at this peer. Read as text in the
   post-0.8.4 drafts -F (§13 Amendment 4: F-13; §14 Amendment 5: F14-F17, rows §14.5) and -H
   (§10 Amendment 1: H-4). Each row drives the real code; each refusal has a control that
   proves the input reached it.

     F-17  -F F17: a `register` mints under the authority its access runs under. A handler H
           whose grant covers system/handler `register` at P and nothing else, registering on
           its OWN behalf ([Peer.handler_own_act], the one in-process seat) at P a handler
           requesting system/tree `get` on app/* -> 403 scope_exceeds_authority, nothing
           installed. Controls: the peer's own act ([Peer.own_handler_act]) registers the same
           -> installed, its grant carrying no `minted_under`; H registering a compiled no-scope
           handler at P -> installed WITH a grant (K9 keys on the own act, not on a null),
           empty, `minted_under` = H's grant; a handler grant carrying `expires_at` -> the
           minted grant carries it. The seat: H at a pattern its grant does not cover -> 403
           capability_denied, nothing installed. And a NULL capability that is not the own act
           ([Peer.handlers_handler] with none) -> 403 capability_denied, nothing installed.
     F-14  -F F14: the naming reads stored authority only, and names what it can. R holds T1,
           recorded. (a) an entity carrying `minted_under` as a text string at an app/ path
           (and, extra, under another peer's namespace) -> T1 named, COMPLETE; (b) the same
           entity at a policy path -> T1 named, INCOMPLETE, the path listed; (c) a policy
           path bound to a hash the peer does not hold -> T1 named, INCOMPLETE, the path
           listed. Control: (b) removed -> complete.
     F-15  -F F15: `default` grants above the floor; R's policy path bound to a hash the peer
           does not hold; R authenticates -> the FLOOR ONLY (it matches and is dead), and
           `request`'s ceiling under it is nothing (403 scope_exceeds_authority for a grant
           `default` covers). Control: the binding removed -> `default`'s grants, and the
           request is served.
     F-16  -F F16: R's entry with `ttl_ms` a text string -> the floor only, the token with NO
           `expires_at`. Control: `ttl_ms` 60000 and `grants` not an array -> the floor,
           `expires_at` = `created_at` + 60000. (GREEN FROM THE START: the behaviour predates
           F16 -- [handshake_entry_bound] reads `ttl_ms` with [Model.uint_field], which is
           [None] for a text value; no earlier row asserted the token's `expires_at`.)
     H-4   -H H1 exact: a link C of a type DECLARED (a system/type bound at
           system/type/{name}, the home this peer's `register` writes a type to) to `extend`
           system/capability/token, with a token's fields, signed by R's grantee, within R
           -> 403 capability_denied. Control: C as a system/capability/token -> served.
           (GREEN FROM THE START: [Capability.is_capability_link] is a string compare.)
     F-13  -F F13 (Amendment 4): a marker outlives its token's expiry. R holds T1 (recorded,
           expires_at E), T1 revoked; this peer has NO marker housekeeping (no runtime code
           unbinds under system/capability/revocations/; the one clock-reading housekeeping,
           [Peer.sweep_issued], drops issuance RECORDS) -- it is run at a clock past E and
           within E + S, where the record is kept; there is no clock seam on the verifier, so
           "the clock set back before E" is the presentation at the real clock, which is
           before E. T1 presented -> 403 capability_revoked (see below). Controls: the sweep at
           E + 2S drops the record and keeps the marker; then the marker unbound (an
           un-revocation by authority, done as a direct unbind) -> 403 capability_denied at
           root trust. (GREEN FROM THE START: nothing drops a marker.)
           TEXT: §13.1's row names `403 capability_denied` (revoked) and its control "whether
           or not the marker stays"; §3.3 / §5.2a (v0.8.4) name revocation `403
           capability_revoked` "everywhere" and order it BEFORE the issuance record. The row
           asserts what §5.2a orders: capability_revoked while a marker is held, and
           capability_denied at root trust once it is not. Reported, not built.
     G-6   n/a: no handler on this peer applies a grant's terms (allowances / constraints)
           to a path in its own frame (it hosts no EXTENSION-QUERY / -SUBSTITUTE; the only
           reads of either member are mint-time readability tests). G-6's input cannot occur
           here (-G §11.1: "not applicable, not a skip"). No row.

   PLANTS (measured 2026-12-07; each ONE src/ edit in place, the whole suite run, the green
   file restored from a scratch copy; counts in this file's report):
     P-F17n  [`Presented None] read as the own act        -> "F-17 null" rows red
     P-F17h  [`Handler_grant] run as the own act           -> "F-17" refusal + minted_under rows red
     P-F17o  the null test keyed on the value, not the state (own act refused)
                                                           -> "F-17 control" own-act rows, K9 rows red
     P-F14a  an unjudged entry empties the roots (F9's shape) -> "F-14 (b)/(c) ... includes T1" red
     P-F14b  an unjudged entry skipped silently (complete) -> "F-14 (b)/(c) ... INCOMPLETE" red
     P-F15   an [`Unheld] binding read as unbound          -> "F-15" rows red
     P-H4    a link whose declared type extends the token type accepted -> "H-4" row red *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "K07I %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("K07I " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let sea = (403, "scope_exceeds_authority")

let m = M1_k2.m
let h = M1_k2.h
let fresh = M1_k2.fresh
let send = M1_k2.send
let abs = M1_roundf.abs
let id c = Identity.of_seed (String.make 32 c)
let gr = M1_k2.grant

(* ── F-17: -F F17 ────────────────────────────────────────────────────────────── *)

let reg_exec ?(rid = "k07i-reg") ?requested ?(extra = []) (p : Peer.t) pattern =
  let manifest = m ([ ("name", Cbor.Text pattern); ("operations", m []) ] @ extra) in
  let req =
    Model.make ~typ:"system/handler/register-request"
      (m ((("manifest", manifest)) :: (match requested with Some l -> [ ("requested_scope", Cbor.Array l) ] | None -> [])))
  in
  Wire.make_execute ~request_id:rid ~uri:"system/handler" ~operation:"register" ~params:req
    ~resource:(m [ ("targets", M1_k2.text_arr [ "system/handler/" ^ pattern ]) ])
    ~author:(h p.Peer.identity) ()

let installed (p : Peer.t) pattern =
  Store.get_at p.Peer.store ~path:(abs p pattern) <> None
  || Store.get_at p.Peer.store ~path:(abs p ("system/handler/" ^ pattern)) <> None
  || Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer pattern) <> None

let grant_at (p : Peer.t) pattern = Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer pattern)

let tree_get_app = gr ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] ()
let reg_at pat = gr ~handlers:[ "system/handler" ] ~operations:[ "register" ] ~resources:[ "system/handler/" ^ pat ] ()

let f17 ~check =
  let hp = "app/k07i/h" and pp = "app/k07i/p" in
  let p = Peer.create ~seed:(String.make 32 '\x70') ~open_grants:false () in
  (* H: installed by the peer's own act, its grant exactly "register at P" *)
  row ~check "F-17 ANTECEDENT: the peer's own act installs H, internal_scope = register at P"
    (Sess.code_of (Peer.own_handler_act p (reg_exec p hp ~extra:[ ("internal_scope", Cbor.Array [ reg_at pp ]) ])))
    ok200;
  let hg = Peer.validate_own_grant p hp in
  rowb ~check "F-17 ANTECEDENT: H's grant is valid and covers register at P and nothing else"
    (match hg with Some g -> Model.field g "grants" = Some (Cbor.Array [ reg_at pp ]) | None -> false);
  row ~check "F-17 H, on its own behalf, registers at P a handler requesting system/tree get on app/*"
    (Sess.code_of (Peer.handler_own_act p ~handler_pattern:hp (reg_exec p pp ~requested:[ tree_get_app ])))
    sea;
  rowb ~check "F-17 ... nothing installed (no handler, no interface, no grant at P)" (not (installed p pp));
  (* the seat: H at a pattern its grant does not cover *)
  row ~check "F-17 seat: H registers at Q (its grant covers register at P only)"
    (Sess.code_of (Peer.handler_own_act p ~handler_pattern:hp (reg_exec p "app/k07i/q")))
    denied;
  rowb ~check "F-17 seat: ... nothing installed at Q" (not (installed p "app/k07i/q"));
  (* reach: H registers WITHIN its grant -- a compiled handler with no grant scope *)
  row ~check "F-17 control: H registers at P a compiled handler with no grant scope"
    (Sess.code_of (Peer.handler_own_act p ~handler_pattern:hp (reg_exec p pp)))
    ok200;
  rowb ~check "F-17 control: ... its grant IS written (K9 keys on the own act), empty, minted_under = H's grant, no expires_at"
    (match grant_at p pp, hg with
     | Some g, Some hg ->
         Model.field g "grants" = Some (Cbor.Array []) && Model.bytes_field g "minted_under" = Some hg.Model.hash
         && Model.field g "expires_at" = None
     | _ -> false);
  (* the peer's own act registers the same handler H was refused *)
  let q = Peer.create ~seed:(String.make 32 '\x72') ~open_grants:false () in
  row ~check "F-17 control: the peer's own act registers the same handler at P"
    (Sess.code_of (Peer.own_handler_act q (reg_exec q pp ~requested:[ tree_get_app ])))
    ok200;
  rowb ~check "F-17 control: ... installed, its grant the requested scope, carrying no minted_under and no expires_at"
    (installed q pp
     && match grant_at q pp with
        | Some g ->
            Model.field g "grants" = Some (Cbor.Array [ tree_get_app ]) && Model.field g "minted_under" = None
            && Model.field g "expires_at" = None
        | None -> false);
  (* a handler grant carrying expires_at: the minted grant carries it *)
  let x = Peer.create ~seed:(String.make 32 '\x74') ~open_grants:false () in
  let h2 = "app/k07i/h2" and p2 = "app/k07i/p2" in
  let ex = Int64.add (Peer.now_ms ()) 600_000L in
  Store.bind x.Peer.store ~path:(abs x h2)
    (Model.make ~typ:"system/handler"
       (m [ ("interface", Cbor.Text ("system/handler/" ^ h2)); ("internal_scope", Cbor.Array [ reg_at p2 ]) ]));
  let g2, g2s = Peer.mint_token x ~grantee_hash:(h x.Peer.identity) ~expires_at:ex ~grants:[ reg_at p2 ] () in
  Store.bind x.Peer.store ~path:(Capability.grant_path_for ~local_peer:x.Peer.local_peer h2) g2;
  Store.bind x.Peer.store ~path:(abs x ("system/signature/" ^ Model.hex g2.Model.hash)) g2s;
  row ~check "F-17 control: a handler whose grant carries expires_at registers within it"
    (Sess.code_of (Peer.handler_own_act x ~handler_pattern:h2 (reg_exec x p2 ~requested:[])))
    ok200;
  rowb ~check "F-17 control: ... the minted grant's expires_at is the handler grant's, minted_under its hash"
    (match grant_at x p2 with
     | Some g -> Model.uint_field g "expires_at" = Some ex && Model.bytes_field g "minted_under" = Some g2.Model.hash
     | None -> false);
  (* a null capability that is not the own act *)
  let n = Peer.create ~seed:(String.make 32 '\x76') ~open_grants:false () in
  row ~check "F-17 null: register with a null capability, not the own act"
    (Sess.code_of (Peer.handlers_handler n (reg_exec n "app/k07i/n" ~requested:[])))
    denied;
  rowb ~check "F-17 null: ... nothing installed" (not (installed n "app/k07i/n"));
  row ~check "F-17 null: ... a compiled no-scope handler likewise (no K9 road through a null)"
    (Sess.code_of (Peer.handlers_handler n (reg_exec n "app/k07i/n2")))
    denied;
  rowb ~check "F-17 null: ... nothing installed" (not (installed n "app/k07i/n2"))

(* ── F-14: -F F14 ────────────────────────────────────────────────────────────── *)

let f14 ~check =
  let p = fresh '\x78' in
  let r = id '\x79' in
  let t1 = M1_roundf.recorded_root p r () in
  let naming () = Peer.issued_roots_for p ~identity:(h r) () in
  let includes n = List.exists (fun (e : Model.entity) -> String.equal e.Model.hash t1.Model.hash) n.Peer.roots in
  let ent = Model.make ~typ:"system/capability/policy-entry"
      (m [ ("peer_pattern", Cbor.Text "k07i"); ("grants", Cbor.Array []); ("minted_under", Cbor.Text "not-a-hash") ]) in
  let n0 = naming () in
  rowb ~check "F-14 ANTECEDENT: the naming for R includes T1 and is complete" (includes n0 && Peer.naming_complete n0);
  (* (a) the entity at an app/ path *)
  let apath = abs p "app/k07i/x" in
  Store.bind p.Peer.store ~path:apath ent;
  let n = naming () in
  rowb ~check "F-14 (a) minted_under a text string at an app/ path: the naming includes T1" (includes n);
  rowb ~check "F-14 (a) ... and is COMPLETE (an app/ path is not stored authority; not read)" (Peer.naming_complete n);
  (* (a') under another peer's namespace (this peer holds no synced copies; driven all the same) *)
  let other = (id '\x7a').Identity.peer_id in
  let opath = "/" ^ other ^ "/system/capability/policy/k07i" in
  Store.bind p.Peer.store ~path:opath ent;
  let n = naming () in
  rowb ~check "F-14 (a) ... the same entity at ANOTHER peer's policy path: T1 named, COMPLETE"
    (includes n && Peer.naming_complete n);
  Store.unbind p.Peer.store ~path:opath;
  Store.unbind p.Peer.store ~path:apath;
  (* (b) at a policy path *)
  let bpath = abs p "system/capability/policy/k07i-b" in
  Store.bind p.Peer.store ~path:bpath ent;
  let n = naming () in
  rowb ~check "F-14 (b) the same entity at a policy path: the naming includes T1" (includes n);
  rowb ~check "F-14 (b) ... and reports itself INCOMPLETE, listing that path" ((not (Peer.naming_complete n)) && n.Peer.unjudged = [ bpath ]);
  Store.unbind p.Peer.store ~path:bpath;
  let n = naming () in
  rowb ~check "F-14 (b) control: the entry removed -> T1 named, complete" (includes n && Peer.naming_complete n);
  (* (c) a policy path bound to a hash this peer does not hold *)
  let cpath = abs p "system/capability/policy/k07i-c" in
  let unheld = "\x00" ^ String.make 32 '\x7b' in
  Store.with_lock p.Peer.store (fun () -> Hashtbl.replace p.Peer.store.Store.tree cpath unheld);
  rowb ~check "F-14 (c) ANTECEDENT: the path is bound and its entity is not held"
    (Store.hash_at p.Peer.store ~path:cpath = Some unheld && Store.get_at p.Peer.store ~path:cpath = None);
  let n = naming () in
  rowb ~check "F-14 (c) a policy path bound to a hash the peer does not hold: the naming includes T1" (includes n);
  rowb ~check "F-14 (c) ... and reports itself INCOMPLETE, listing that path" ((not (Peer.naming_complete n)) && n.Peer.unjudged = [ cpath ])

(* F-14 (c) as entity-core-formalization's FM-07d-1 states it (`WithdrawalJudgeRenamed`): a
   withdrawal is complete only after a naming that REPORTS ITSELF COMPLETE; an entry whose bytes
   return is judged by naming again. R registers app/rf/F14C under T1 (the one entry on T1); T1's
   record is dropped; the grant's bytes are not held -> the naming does not include T1 and is
   incomplete (control: that result alone is not complete). The bytes return -> naming again
   includes T1 and is complete; after its revokes the handler's grant no longer validates.
   RED BEFORE (2026-12-07): the first naming was an Error naming nothing (F9's fail-closed). *)
let f14c ~check =
  let b = M1_roundf.build ~check ~entry:false '\xb4' "F14C" in
  let p = b.M1_roundf.p and r = b.M1_roundf.r and t1 = fst b.M1_roundf.t1 in
  let gpath = Capability.grant_path_for ~local_peer:p.Peer.local_peer b.M1_roundf.pat in
  M1_roundf.drop_record p t1;
  let g = match Store.get_at p.Peer.store ~path:gpath with Some g -> g | None -> failwith "F-14 (c): no grant" in
  rowb ~check "F-14 (c) formalization ANTECEDENT: the handler's grant validates"
    (Peer.validate_own_grant p b.M1_roundf.pat <> None);
  Store.with_lock p.Peer.store (fun () -> Hashtbl.remove p.Peer.store.Store.content g.Model.hash);
  rowb ~check "F-14 (c) formalization ANTECEDENT: the grant's path is bound and its bytes are not held"
    (Store.get_at p.Peer.store ~path:gpath = None);
  let includes (n : Peer.naming) = List.exists (fun (e : Model.entity) -> String.equal e.Model.hash t1.Model.hash) n.Peer.roots in
  let n1 = Peer.issued_roots_for p ~identity:(h r) () in
  rowb ~check "F-14 (c) formalization: record dropped, grant unheld -> the naming does not include T1" (not (includes n1));
  rowb ~check "F-14 (c) formalization control: ... and that naming is INCOMPLETE, listing the grant's path"
    ((not (Peer.naming_complete n1)) && List.mem gpath n1.Peer.unjudged);
  Store.put_entity p.Peer.store g;
  let n2 = Peer.issued_roots_for p ~identity:(h r) () in
  rowb ~check "F-14 (c) formalization: the bytes return; naming again includes T1 and is COMPLETE"
    (includes n2 && Peer.naming_complete n2);
  List.iter (fun tok -> M1_roundf.bind_marker p tok) n2.Peer.roots;
  rowb ~check "F-14 (c) formalization: after its revokes the handler's grant no longer validates"
    (Peer.validate_own_grant p b.M1_roundf.pat = None)

(* K-07i-1 alignment (ocaml, 2026-12-07): a root whose `minted_under` is a present NULL is a
   root (§1.3: a present null is absent; K5), and the naming names it, complete -- as go's
   storedHop reads it. RED BEFORE: the entry resting on it was reported unjudged. *)
let f14_null_root ~check =
  let p = fresh '\xb8' in
  let r = id '\xb9' in
  let root = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grantee", Cbor.Bytes (h r)); ("grants", Cbor.Array []);
           ("created_at", Cbor.Uint (Peer.now_ms ())); ("minted_under", Cbor.Null) ]) in
  Store.put_entity p.Peer.store root;
  let leaf = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grantee", Cbor.Bytes (h p.Peer.identity)); ("grants", Cbor.Array []);
           ("created_at", Cbor.Uint (Peer.now_ms ())); ("minted_under", Cbor.Bytes root.Model.hash) ]) in
  Store.bind p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer "app/k07i/nr") leaf;
  let n = Peer.issued_roots_for p ~identity:(h r) () in
  rowb ~check "K07I-AL a root carrying minted_under: null is a root: named, and the naming is COMPLETE"
    (List.exists (fun (e : Model.entity) -> String.equal e.Model.hash root.Model.hash) n.Peer.roots && Peer.naming_complete n)

(* K-07i-1 alignment AL-D (2026-12-07): an entry at an authority home that does not decode, whose
   `minted_under` is bytes, is LISTED unjudged and its root still NAMED (F14: "names every root it
   can judge"). RED BEFORE (ocaml's K-07i-1 build): listed, not walked -- T1 unnamed. *)
let f14_al_d ~check =
  let p = fresh '\xbc' in
  let r = id '\xbd' in
  let t1 = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grantee", Cbor.Bytes (h r)); ("grants", Cbor.Array []);
           ("created_at", Cbor.Uint (Peer.now_ms ())) ]) in
  Store.put_entity p.Peer.store t1;
  let path = abs p "system/capability/policy/k07i-ald" in
  Store.bind p.Peer.store ~path
    (Model.make ~typ:"system/capability/policy-entry"
       (m [ ("peer_pattern", Cbor.Text "k07i-ald"); ("grants", Cbor.Text "not-an-array"); ("minted_under", Cbor.Bytes t1.Model.hash) ]));
  let n = Peer.issued_roots_for p ~identity:(h r) () in
  rowb ~check "K07I-AL-D an undecodable policy entry minted under T1: T1 NAMED"
    (List.exists (fun (e : Model.entity) -> String.equal e.Model.hash t1.Model.hash) n.Peer.roots);
  rowb ~check "K07I-AL-D ... and the naming is INCOMPLETE, that path listed"
    ((not (Peer.naming_complete n)) && n.Peer.unjudged = [ path ])

(* F-14 (d) (2026-12-08, core 0.8.4.10 §6.2 *Withdrawal*: "one that does not decode (its `data`
   not a map included)"): an entity at an authority home that does not decode as what that home
   holds is LISTED unjudged, and the roots judged elsewhere are still named. R holds T1,
   recorded. (d1) a system/capability/token whose `data` is a uint / text / array at the grants
   home; (d2) an entity of another type at the grants home; (d3) a system/capability/token whose
   `data` is a uint / text / array at a policy path. Each -> T1 named, INCOMPLETE, that path
   listed. Control (d4): a well-formed own-act token (a map, no `minted_under`) at the grants
   home -> T1 named, COMPLETE, nothing listed.
   RED BEFORE: the grants home had no decode test at all (d1, d2 read complete), and the
   policy-path decoder admitted any system/capability/token (d3 read complete). *)
let f14d ~check =
  let p = fresh '\xc0' in
  let r = id '\xc1' in
  let t1 = M1_roundf.recorded_root p r () in
  let naming () = Peer.issued_roots_for p ~identity:(h r) () in
  let includes n = List.exists (fun (e : Model.entity) -> String.equal e.Model.hash t1.Model.hash) n.Peer.roots in
  let n0 = naming () in
  rowb ~check "F-14 (d) ANTECEDENT: the naming for R includes T1 and is complete" (includes n0 && Peer.naming_complete n0);
  let listed_alone name path e =
    Store.bind p.Peer.store ~path e;
    let n = naming () in
    rowb ~check ("F-14 (d) " ^ name ^ ": T1 named, INCOMPLETE, that path listed")
      (includes n && (not (Peer.naming_complete n)) && n.Peer.unjudged = [ path ]);
    Store.unbind p.Peer.store ~path
  in
  let shapes = [ ("uint", Cbor.Uint 7L); ("text", Cbor.Text "not-a-map"); ("array", Cbor.Array [ Cbor.Uint 1L ]) ] in
  let gpath pat = Capability.grant_path_for ~local_peer:p.Peer.local_peer pat in
  List.iter
    (fun (what, data) ->
      listed_alone ("(d1) a system/capability/token with " ^ what ^ " data at the grants home")
        (gpath ("app/k07i/d1-" ^ what)) (Model.make ~typ:"system/capability/token" data))
    shapes;
  listed_alone "(d2) a non-token entity at the grants home" (gpath "app/k07i/d2")
    (Model.make ~typ:"primitive/any" (m [ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grants", Cbor.Array []) ]));
  List.iter
    (fun (what, data) ->
      listed_alone ("(d3) a system/capability/token with " ^ what ^ " data at a policy path")
        (abs p ("system/capability/policy/k07i-d3-" ^ what)) (Model.make ~typ:"system/capability/token" data))
    shapes;
  let own = Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grantee", Cbor.Bytes (h p.Peer.identity)); ("grants", Cbor.Array []);
           ("created_at", Cbor.Uint (Peer.now_ms ())) ]) in
  Store.bind p.Peer.store ~path:(gpath "app/k07i/d4") own;
  let n = naming () in
  rowb ~check "F-14 (d) (d4) control: a well-formed own-act token at the grants home is NOT unjudged; T1 named, COMPLETE"
    (includes n && Peer.naming_complete n)

(* ── F-15 / F-16 ─────────────────────────────────────────────────────────────── *)

let token_grants (tok : Model.entity) = match Model.field tok "grants" with Some (Cbor.Array l) -> l | _ -> []

let f15 ~check =
  let floor = Peer.discovery_floor () in
  let p = fresh '\x80' in
  let r = id '\x81' in
  let path = abs p ("system/capability/policy/" ^ Model.hex (h r)) in
  rowb ~check "F-15 ANTECEDENT: default grants above the floor (open)"
    (match Store.get_at p.Peer.store ~path:(abs p "system/capability/policy/default") with
     | Some d -> (match Model.field d "grants" with Some (Cbor.Array l) -> l <> floor && l <> [] | _ -> false)
     | None -> false);
  let unheld = "\x00" ^ String.make 32 '\x82' in
  Store.with_lock p.Peer.store (fun () -> Hashtbl.replace p.Peer.store.Store.tree path unheld);
  let _, (tok, _) = M1_k2.handshake p r in
  rowb ~check "F-15 R's policy path bound to a hash the peer does not hold: R's authenticate receives the FLOOR ONLY"
    (token_grants tok = floor);
  rowb ~check "F-15 ... and its token carries no expires_at (a dead entry's unread ttl_ms is absent)" (Model.field tok "expires_at" = None);
  (* request's ceiling: a grant `default` covers, asked by R presenting a token that covers it *)
  let rconn = Sess.establish p r in
  let cap = Peer.mint_token p ~grantee_hash:(h r) ~grants:M1_rules.all_grants () in
  let tget = gr ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "/*/*" ] () in
  row ~check "F-15 ... request's ceiling under it is nothing: request system/tree get (default covers it)"
    (fst (M1_fix11.request p rconn ~by:r ~cap [ tget ])) sea;
  Store.unbind p.Peer.store ~path;
  let _, (tok, _) = M1_k2.handshake p r in
  let g2 = token_grants tok in
  rowb ~check "F-15 control: the binding removed -> default's grants (above the floor)"
    (List.length g2 > List.length floor && List.for_all (fun x -> List.mem x g2) (Peer.open_grants_scope ()));
  row ~check "F-15 control: ... and the same request is served" (fst (M1_fix11.request p rconn ~by:r ~cap [ tget ])) ok200

let f16 ~check =
  let floor = Peer.discovery_floor () in
  let drive c kvs =
    let p = fresh c in
    let r = id (Char.chr (Char.code c + 1)) in
    Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h r)))
      (Model.make ~typ:"system/capability/policy-entry" (m kvs));
    snd (M1_k2.handshake p r) |> fst
  in
  let ga = gr ~handlers:[ "app/k07i" ] ~operations:[ "get" ] ~resources:[ "app/k07i/*" ] () in
  let tok = drive '\x84' [ ("peer_pattern", Cbor.Text "x"); ("grants", Cbor.Array [ ga ]); ("ttl_ms", Cbor.Text "60000") ] in
  rowb ~check "F-16 R's entry with ttl_ms a text string: the FLOOR ONLY" (token_grants tok = floor);
  rowb ~check "F-16 ... its token carries NO expires_at" (Model.field tok "expires_at" = None);
  let tok = drive '\x86' [ ("peer_pattern", Cbor.Text "x"); ("grants", Cbor.Text "no"); ("ttl_ms", Cbor.Uint 60_000L) ] in
  rowb ~check "F-16 control: ttl_ms 60000 and grants not an array: the FLOOR" (token_grants tok = floor);
  rowb ~check "F-16 control: ... expires_at = created_at + 60000"
    (match Model.uint_field tok "created_at", Model.uint_field tok "expires_at" with
     | Some c, Some e -> Int64.sub e c = 60_000L
     | _ -> false)

(* ── H-4: -H H1 exact ────────────────────────────────────────────────────────── *)

let h4 ~check =
  let ext = "app/k07i/token-ext" in
  (* H-1's shape (M1_k07f.h1) with the type declared to extend system/capability/token on
     the peer that verifies; the declaration is bound before the request. *)
  let p_decl c =
    let p = fresh c in
    Store.bind p.Peer.store ~path:(abs p ("system/type/" ^ ext))
      (Model.make ~typ:"system/type" (m [ ("name", Cbor.Text ext); ("extends", Cbor.Text "system/capability/token") ]));
    p
  in
  let h1_on typ c =
    let p = p_decl c in
    let x = id (Char.chr (Char.code c + 1)) and y = id (Char.chr (Char.code c + 2)) in
    let r, rs = Peer.mint_token p ~grantee_hash:(h x) ~grants:M1_k2.wide () in
    let leaf = M1_k07f.link ~typ ~parent:r ~granter:x ~grantee:y M1_k2.wide in
    let st = status_code (send p (Sess.establish p y) ~by:y ~cap:leaf [ r; rs; x.Identity.peer_entity; Identity.sign_entity x leaf ]) in
    (p, st)
  in
  let p, st = h1_on ext '\x88' in
  rowb ~check "H-4 ANTECEDENT: the type is declared at system/type/{name}, extending system/capability/token"
    (match Store.get_at p.Peer.store ~path:(abs p ("system/type/" ^ ext)) with
     | Some t -> Model.text_field t "extends" = Some "system/capability/token"
     | None -> false);
  row ~check "H-4 a link C whose declared type extends system/capability/token, a token's fields, within R" st denied;
  row ~check "H-4 control: C as a system/capability/token -> served" (snd (h1_on "system/capability/token" '\x8c')) ok200

(* ── F-13: a marker outlives its token's expiry ─────────────────────────────── *)

let f13 ~check =
  let p = fresh '\x90' in
  let r = id '\x91' in
  let s = Capability.skew_ms in
  let ex = Int64.add (Peer.now_ms ()) 60_000L in
  let t1, t1s = Peer.mint_token p ~grantee_hash:(h r) ~expires_at:ex ~grants:M1_k2.wide () in
  let present () = status_code (send p (Sess.establish p r) ~by:r ~cap:t1 [ t1s ]) in
  let marker () = Capability.revocation_marker_exists ~local_peer:p.Peer.local_peer ~store:p.Peer.store t1.Model.hash in
  row ~check "F-13 ANTECEDENT: T1 (recorded, expires_at E) presented -> served" (present ()) ok200;
  row ~check "F-13 ANTECEDENT: revoke T1" (M1_roundf.revoke_as_operator p t1) ok200;
  (* every clock-reading housekeeping this peer has, at a clock past E (and within E + S) *)
  let dropped = Peer.sweep_issued ~now:(Int64.add ex (Int64.div s 2L)) p in
  rowb ~check "F-13 the housekeeping at a clock past E: the marker is held, and so is T1's record"
    (dropped = 0 && marker () && M1_k2.recorded p t1);
  row ~check "F-13 the clock back before E (the real clock): T1 presented -> refused, revoked" (present ()) M1_k2.revoked;
  (* control: the record dropped (the sweep past E + S), the marker kept, then unbound *)
  let dropped = Peer.sweep_issued ~now:(Int64.add ex (Int64.mul 2L s)) p in
  rowb ~check "F-13 control: the sweep at E + 2S drops T1's record and keeps its marker"
    (dropped = 1 && (not (M1_k2.recorded p t1)) && marker ());
  row ~check "F-13 control: ... T1 presented, marker held -> revoked (revocation precedes the record, 5.2a)" (present ())
    M1_k2.revoked;
  Store.unbind p.Peer.store ~path:(Capability.revocation_marker_path ~local_peer:p.Peer.local_peer t1.Model.hash);
  row ~check "F-13 control: ... the marker unbound by authority, no record, nothing resting on T1 -> refused at root trust"
    (present ()) denied

let k07i ~check =
  f17 ~check;
  f14 ~check;
  f14c ~check;
  f14_null_root ~check;
  f14_al_d ~check;
  f14d ~check;
  f15 ~check;
  f16 ~check;
  h4 ~check;
  f13 ~check
