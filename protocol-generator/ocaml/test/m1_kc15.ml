(* K-C-15 (2026-11-03): post-0.8.3.30 core proposals C DRAFT 10 item 3c and D DRAFT 3
   item 2 (core entity-core-protocol @ eed0a1d, not yet folded), and §6.2's register
   pattern. Read off the ruled text, never off the oracle or another peer.

     REG     C DRAFT 10 item 3c: "A retention ends when the authority it serves is no
     CFG     longer bound [MUST] ... the operation that ends it (unregister, a policy
             entry's removal), a plain removal of the binding, or a write that replaces it
             (a register at the same pattern, a configure at the same key ...). The release
             follows the write that ends the binding ... It is decided per target: a target
             that an authority still bound relies on stays held." Here the authority is the
             grant `register` binds and the entry `configure` binds; each stored link is
             retained against it (Store.retain's [~owner]). L is the delegated leaf of a
             local -> C1 -> C chain, bound at no path, so it is held only by retention.
             Each control re-writes under a chain WITH L and DIFFERENT content (another
             requested_scope / grants), so the owner is a new entity and L stays held only
             because the new owner relies on it.
     PUT     D DRAFT 3 item 2 and its §4 rows: put checks the path, then (for a write)
             admission, then the expected_hash precondition, then (for a removal) the
             binding test. A tampered entity with a stale expected_hash is 400
             hash_mismatch, not 409; control: a well-formed entity is 409.
     PUT-H   the path check before admission, at the tree handler seam: on the wire a caller
             that may not write P is refused at dispatch, so only here is the handler's own
             order observable. Unwritable caller + tampered entity -> 403; control: a
             writable caller -> 400 hash_mismatch.
     PATTERN §6.2: register reads its pattern from effective_targets(EXECUTE.resource,
             local)[0], canonicalized: the relative, absolute and entity:// spellings of one
             local path install; another peer's namespace installs nothing. Found by go
             06dc70d's C DRAFT 10 register row, the first to send the absolute form.

   PLANTS (2026-11-03, each in a scratch copy under output/scratch/, never this tree; the
   unplanted copy fails only m1_fold's L4 vector row, which reads a file by a path outside
   the copy, so that row is disregarded in every plant):
     P1 Store.held ignores whether an owner is bound (any owner -> held)
          -> 4 red: "KC15 REG after unregister", "... after a replacement without L",
             "KC15 CFG after the entry's removal", "... after a replacement without L"
     P2 Store.retain prunes the owner it is recording
          -> 6 red: every KC15 REG / CFG held-after-the-write row and both controls; also
             the four m1_rev14 B5 retention rows (links held, their signatures and
             granters kept), which read the same retention and are expected to
     P3 put admits after the precondition (the old order)
          -> 1 red: "KC15 PUT admission: ... tampered entity, stale expected_hash" (409)
     P4 put admits before the path check
          -> 1 red: "KC15 PUT-H unwritable caller, tampered entity" (400)
     P5 register_pattern back to the raw `system/handler/` prefix on targets[0]
          -> 4 red: "KC15 PATTERN" absolute and entity:// spellings, and their installs *)

open Entitycore_codec
open M1_rules
open M1_rev4

let wire = M1_rev11.wire
let lpe (p : Peer.t) = p.Peer.identity.Identity.peer_entity
let fresh c = Peer.create ~seed:(String.make 32 c) ~open_grants:false ~conformance:true ()

(* A peer P, C1 and C; the chain root (P -> C1) and L (C1 -> C, under root); and [direct],
   a root P -> C whose chain contains neither. *)
let chains seed =
  let p = fresh seed in
  let c1 = Identity.of_seed (String.make 32 (Char.chr ((Char.code seed + 1) land 0xff))) in
  let c = Identity.of_seed (String.make 32 (Char.chr ((Char.code seed + 2) land 0xff))) in
  let root, rts = link p.Peer.identity c1 in
  let l, ls = link ~parent:root c1 c in
  let direct, ds = link p.Peer.identity c in
  (p, c, establish p c, (l, [ root; rts; l; ls; c1.Identity.peer_entity ]), (direct, [ direct; ds ]), [ root; l ])

(* Both stored links (root and L) are asserted, never L alone: a defect that drops the
   owner of every link but the last retained (P2) is then visible whatever order the
   links are retained in. *)
(* core -K DRAFT 2 §3.2: "A record holds its token ... A root stays held for as long as it
   is issued here, whatever else releases it. That is intended, and §6.2's held test needs
   no exception for issued/." The ROOT here is P's own, recorded by the key holder when it
   is first presented, so once recorded it stays held whatever the retention does; the
   retention rows ask the question of L, and of the root only until its record is written.
   BEFORE (until 2026-11-19): both links read [want], the root's release included. *)
let held_row ~check (p : Peer.t) (links : Model.entity list) want what =
  let recorded (e : Model.entity) =
    Store.hash_at p.Peer.store ~path:(Capability.issuance_record_path ~local_peer:p.Peer.local_peer e.Model.hash)
    = Some e.Model.hash
  in
  check (Printf.sprintf "%s: root and L held = %b" what want)
    (List.for_all (fun (e : Model.entity) -> Store.held p.Peer.store e.Model.hash = (want || recorded e)) links)

let register (p : Peer.t) conn ~(by : Identity.t) ((cap : Model.entity), carry) ?extra ?(target = "system/handler/app/kc15/h") () =
  wire p conn ~by ~uri:"system/handler" ~op:"register" ~params:(M1_rev14.reg_req ?extra "app/kc15/h") ~target
    ~cap_h:cap.Model.hash (carry @ [ lpe p ])

let unregister (p : Peer.t) conn ~(by : Identity.t) ((cap : Model.entity), carry) =
  wire p conn ~by ~uri:"system/handler" ~op:"unregister" ~params:Wire.empty_params ~target:"system/handler/app/kc15/h"
    ~cap_h:cap.Model.hash (carry @ [ lpe p ])

(* ── REG: register's retention ends with the grant ───────────────────────────── *)
let reg ~check =
  (* unregister ends it *)
  let p, c, cc, viaL, _, l = chains '\xd0' in
  held_row ~check p l false "KC15 REG ANTECEDENT: before register";
  row ~check "KC15 REG register under a chain containing L" (register p cc ~by:c viaL ()) ok200;
  held_row ~check p l true "KC15 REG after register";
  row ~check "KC15 REG unregister" (unregister p cc ~by:c viaL) ok200;
  held_row ~check p l false "KC15 REG after unregister";
  (* a replacement at the same pattern under a chain without L ends it *)
  let p, c, cc, viaL, direct, l = chains '\xd4' in
  row ~check "KC15 REG register under a chain containing L (replacement)" (register p cc ~by:c viaL ()) ok200;
  held_row ~check p l true "KC15 REG before the replacement";
  row ~check "KC15 REG re-register at the same pattern under a chain without L" (register p cc ~by:c direct ()) ok200;
  held_row ~check p l false "KC15 REG after a replacement without L";
  (* control, per target: a replacement whose chain contains L releases nothing of it *)
  let p, c, cc, viaL, _, l = chains '\xd8' in
  row ~check "KC15 REG register under a chain containing L (control)" (register p cc ~by:c viaL ()) ok200;
  let g1 = M1_rev14.grant_entity p "app/kc15/h" in
  row ~check "KC15 REG control: re-register at the same pattern under the same chain, another requested_scope"
    (register p cc ~by:c viaL ~extra:(M1_rev14.rs [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] ]) ())
    ok200;
  check "KC15 REG control ANTECEDENT: the replacement grant is a different entity (a new owner)"
    (match g1, M1_rev14.grant_entity p "app/kc15/h" with
     | Some a, Some b -> not (String.equal a.Model.hash b.Model.hash)
     | _ -> false);
  held_row ~check p l true "KC15 REG control: after a replacement with L"

(* ── CFG: configure's retention ends with the entry ──────────────────────────── *)
let cfg ~check =
  let k = Identity.of_seed (String.make 32 '\xdf') in
  let pp = Model.hex (h k) in
  let configure (p : Peer.t) conn ~by ((cap : Model.entity), carry) grants =
    wire p conn ~by ~uri:"system/capability" ~op:"configure" ~params:(M1_rev14.entry_with pp grants)
      ~cap_h:cap.Model.hash (carry @ [ lpe p ])
  in
  let entry_path p = abs p ("system/capability/policy/" ^ pp) in
  (* the entry's removal (a plain removal of the binding) ends it *)
  let p, c, cc, viaL, _, l = chains '\xe0' in
  row ~check "KC15 CFG configure under a chain containing L" (configure p cc ~by:c viaL []) ok200;
  held_row ~check p l true "KC15 CFG after configure";
  Store.unbind p.Peer.store ~path:(entry_path p);
  held_row ~check p l false "KC15 CFG after the entry's removal";
  (* a configure at the same key under a chain without L ends it *)
  let p, c, cc, viaL, direct, l = chains '\xe4' in
  row ~check "KC15 CFG configure under a chain containing L (replacement)" (configure p cc ~by:c viaL []) ok200;
  held_row ~check p l true "KC15 CFG before the replacement";
  row ~check "KC15 CFG configure at the same key under a chain without L" (configure p cc ~by:c direct []) ok200;
  held_row ~check p l false "KC15 CFG after a replacement without L";
  (* control, per target: the same key re-configured under the same chain keeps L *)
  let p, c, cc, viaL, _, l = chains '\xe8' in
  row ~check "KC15 CFG configure under a chain containing L (control)" (configure p cc ~by:c viaL []) ok200;
  let e1 = Store.hash_at p.Peer.store ~path:(entry_path p) in
  row ~check "KC15 CFG control: configure at the same key under the same chain, other grants"
    (configure p cc ~by:c viaL [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] ]) ok200;
  check "KC15 CFG control ANTECEDENT: the replacement entry is a different entity (a new owner)"
    (match e1, Store.hash_at p.Peer.store ~path:(entry_path p) with Some a, Some b -> a <> b | _ -> false);
  held_row ~check p l true "KC15 CFG control: after a replacement with L"

(* ── PUT / PUT-H: D DRAFT 3 item 2's order ───────────────────────────────────── *)
let put ~check =
  let p, c, conn, cap, capsig = M1_c.setup '\xf0' M1_c.all in
  let t = Model.make ~typ:"test/kc15-put" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let t2 = Model.make ~typ:"test/kc15-put" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
  let path = "/" ^ p.Peer.local_peer ^ "/test/kc15/p" in
  (* a write whose entity does not hash to its content_hash (t2's data, t's hash) *)
  let tampered =
    Cbor.Map [ (Cbor.Text "type", Cbor.Text t2.Model.typ); (Cbor.Text "data", t2.Model.data); (Cbor.Text "content_hash", Cbor.Bytes t.Model.hash) ]
  in
  (* Re-pointed 2026-12-01 (-41-A Z2): a well-formed 0x00 hash naming nothing. It was 33 x 0x01 -- format code 1 (not run here) -- which Z2 makes 400 unsupported_content_hash_format, not the 409 the row is about. *)
  let stale = Cbor.Bytes ("\x00" ^ String.make 32 '\x01') in
  Store.bind p.Peer.store ~path t;
  row ~check "KC15 PUT admission: writable, P bound, tampered entity, stale expected_hash"
    (M1_k13.tree_req p c conn (cap, capsig) "put" path [ ("entity", tampered); ("expected_hash", stale) ]) (400, "hash_mismatch");
  check "KC15 PUT admission ... the binding stays" (Store.hash_at p.Peer.store ~path = Some t.Model.hash);
  row ~check "KC15 PUT admission control: a well-formed entity, same stale expected_hash"
    (M1_k13.tree_req p c conn (cap, capsig) "put" path [ ("entity", Model.to_cbor t2); ("expected_hash", stale) ]) (409, "hash_mismatch");
  (* the handler seam: the caller's capability is the verified caller capability *)
  let cap_over resources =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes p.Peer.identity.Identity.identity_hash);
           (Cbor.Text "grants", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources ]) ])
  in
  let th cap =
    let params = Model.make ~typ:"system/tree/put-request" (Cbor.Map [ (Cbor.Text "entity", tampered) ]) in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map
           [ (Cbor.Text "operation", Cbor.Text "put");
             (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ path ]) ]);
             (Cbor.Text "params", Model.to_cbor params) ])
    in
    let o = Peer.tree_handler p ~caller_cap:(Some cap) ~pattern:("/" ^ p.Peer.local_peer ^ "/system/tree") exec in
    (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  row ~check "KC15 PUT-H unwritable caller, tampered entity (path check first)" (th (cap_over [ "app/*" ])) (403, "capability_denied");
  row ~check "KC15 PUT-H control: writable caller, tampered entity" (th (cap_over [ "/*/*" ])) (400, "hash_mismatch");
  check "KC15 PUT-H ... the binding stays" (Store.hash_at p.Peer.store ~path = Some t.Model.hash)

(* ── PATTERN: §6.2's effective target, canonicalized ─────────────────────────── *)
let pattern ~check =
  let p = fresh '\xf4' in
  let c = Identity.of_seed (String.make 32 '\xf5') in
  let cc = establish p c in
  let k, ks = Peer.mint_token p ~grantee_hash:(h c) ~grants:all_grants () in
  let reg target pat =
    wire p cc ~by:c ~uri:"system/handler" ~op:"register" ~params:(M1_rev14.reg_req pat) ~target ~cap_h:k.Model.hash
      [ k; ks; lpe p ]
  in
  let local = p.Peer.local_peer in
  List.iter
    (fun (spelling, target, pat) ->
      row ~check (Printf.sprintf "KC15 PATTERN register at the %s spelling" spelling) (reg target pat) ok200;
      check (Printf.sprintf "KC15 PATTERN ... a handler is installed at %s" pat)
        (match at p (abs p pat) with Some e -> String.equal e.Model.typ "system/handler" | None -> false))
    [ ("relative", "system/handler/app/kc15a", "app/kc15a");
      ("absolute", "/" ^ local ^ "/system/handler/app/kc15b", "app/kc15b");
      ("entity://", "entity://" ^ local ^ "/system/handler/app/kc15c", "app/kc15c") ];
  let other = (Identity.of_seed (String.make 32 '\xf6')).Identity.peer_id in
  check "KC15 PATTERN another peer's namespace installs nothing"
    (fst (reg ("/" ^ other ^ "/system/handler/app/kc15d") "app/kc15d") <> 200
     && at p (abs p "app/kc15d") = None && at p ("/" ^ other ^ "/app/kc15d") = None)

let kc15 ~check =
  reg ~check;
  cfg ~check;
  put ~check;
  pattern ~check
