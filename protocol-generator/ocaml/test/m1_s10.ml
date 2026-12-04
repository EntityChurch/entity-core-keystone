(* Post-0.8.3.25 rev 4 S-10 -- "a signed statement counts only when its signature does" --
   and core proposal Y-2 "one encoding per varint".

     S10  A signature is bound at its invariant pointer /{signer}/system/signature/{hex(target)}
          (§3.5, keyed by SIGNER) only after it verifies: the entity is a system/signature, its
          `target` is the slot's target, its `signer` resolves to a system/peer whose DERIVED
          peer_id is the slot's {signer} segment, its `algorithm` (when present) is that peer's
          key_type, and the bytes verify. A slot holding a signature that does not verify is
          reclaimed by one that does; a verified binding is never displaced. ONE choke point:
          [Store.bind] / [Store.bind_checked] (every bind in src/ goes through it), so envelope
          tree put (and a put's carried signatures over its entity), register and the
          bootstrap are all covered. A refused tree put
          answers 400 signature_path_conflict (post-0.8.3.29 DRAFT 2 D-17; it was 403
          permission_denied until then -- S10w/S10x re-pointed, count unchanged).
     F1   go found a party's signature written at ANOTHER peer's slot in four places; the slot
          check refuses that shape (S10f) and this file asserts the peer's own writes land at
          the signer's slot (S10r).
     Y2   a non-minimal varint (key_type 0x81 0x00 for 0x01) is refused wherever it is decoded:
          Varint.decode itself, so Peer_id.parse, hello / authenticate's peer_id and the
          content_hash format code all inherit it. Candidate oracle go@6e786f7's
          connect_hello_non_minimal_varint_peer_id_invalid_request: (400 invalid_request).

   RED first (2026-10-07, this file against the tree before the change, with the Store API
   stubbed to bind unchecked): "selftest: 29 of 1155 FAILED" -- every S10 refusal row
   (S10a/c/d/e/f/g/h/i/j, the wire S10w/x and ingest S10y) and every Y2 refusal row; the
   antecedents passed. AFTER: "selftest: all 1156 uncovered-range checks PASS" (+1: R-d 6b's
   fixture row). PLANTS (each reverted): drop the slot-signer equality -> S10f, S10x red;
   allow displacement -> S10d red; ignore `algorithm` -> S10i red. *)

open Entitycore_codec
open M1_rules

let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "%s -> %s" name (show want)) (got = want)

let slot (signer : Identity.t) (target : Model.entity) =
  "/" ^ signer.Identity.peer_id ^ "/system/signature/" ^ Model.hex target.Model.hash

(* A system/signature over [target] naming [signer_h], with [bytes] and an optional algorithm. *)
let sig_entity ?(algorithm = Some "ed25519") ~signer_h ~(target : Model.entity) bytes =
  Model.make ~typ:"system/signature"
    (Cbor.Map
       ([ (Cbor.Text "target", Cbor.Bytes target.Model.hash); (Cbor.Text "signer", Cbor.Bytes signer_h) ]
        @ (match algorithm with Some a -> [ (Cbor.Text "algorithm", Cbor.Text a) ] | None -> [])
        @ [ (Cbor.Text "signature", Cbor.Bytes bytes) ]))

let genuine ?algorithm (who : Identity.t) target =
  sig_entity ?algorithm ~signer_h:who.Identity.identity_hash ~target (Sign.sign ~seed:who.Identity.seed target.Model.hash)

let junk (who : Identity.t) target = sig_entity ~signer_h:who.Identity.identity_hash ~target (String.make 64 '\000')

let is_ok = function Ok () -> true | Error _ -> false
let refused_unverified = function Error `Unverified -> true | _ -> false
let refused_taken = function Error `Slot_taken -> true | _ -> false

(* ── S10: the choke point, at the store ─────────────────────────────────────── *)
let s10_store ~check =
  let x = Identity.of_seed (String.make 32 '\xa1') and y = Identity.of_seed (String.make 32 '\xa2') in
  let target = Model.make ~typ:"test/s10-target" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let st = Store.create () in
  Store.put_entity st x.Identity.peer_entity;
  Store.put_entity st y.Identity.peer_entity;
  let path = slot x target in
  let g = genuine x target and j = junk x target in
  let at () = Store.hash_at st ~path in
  check "S10a junk (right signer, zero bytes) at an empty slot is refused Unverified"
    (refused_unverified (Store.bind_checked st ~path j));
  check "S10a ... and nothing is bound" (at () = None);
  check "S10b ANTECEDENT: the genuine signature then binds (no suppression)" (is_ok (Store.bind_checked st ~path g));
  check "S10b ... and is what the slot holds" (at () = Some g.Model.hash);
  check "S10c junk again is refused (a verified binding is never displaced)" (not (is_ok (Store.bind_checked st ~path j)));
  check "S10c ... the genuine one is still bound" (at () = Some g.Model.hash);
  let g2 = genuine ~algorithm:None x target in
  check "S10d ANTECEDENT: a second, differently-shaped signature by X over target verifies (another slot)"
    (is_ok (Store.bind_checked st ~path:(path ^ "-not-a-slot") g2));
  check "S10d ... but it does not displace the verified binding (Slot_taken)" (refused_taken (Store.bind_checked st ~path g2));
  check "S10d ... the genuine one is still bound" (at () = Some g.Model.hash);
  check "S10e re-binding the SAME verified signature is a no-op Ok" (is_ok (Store.bind_checked st ~path g));
  (* plain [bind] goes through the same check (it is the same function) *)
  Store.bind st ~path j;
  check "S10e plain Store.bind of junk over it changes nothing" (at () = Some g.Model.hash);
  (* F-1's shape: Y's genuine signature over target, written at X's slot *)
  let st2 = Store.create () in
  Store.put_entity st2 x.Identity.peer_entity;
  Store.put_entity st2 y.Identity.peer_entity;
  check "S10f F-1: Y's GENUINE signature at X's slot is refused (slot signer != signature signer)"
    (refused_unverified (Store.bind_checked st2 ~path:(slot x target) (genuine y target)));
  check "S10f ANTECEDENT: the same signature at Y's own slot binds"
    (is_ok (Store.bind_checked st2 ~path:(slot y target) (genuine y target)));
  let other = Model.make ~typ:"test/s10-target" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
  check "S10g X's genuine signature over ANOTHER target at this target's slot is refused"
    (refused_unverified (Store.bind_checked st2 ~path:(slot x target) (genuine x other)));
  check "S10h a non-signature entity at a slot is refused"
    (refused_unverified (Store.bind_checked st2 ~path:(slot x target) target));
  check "S10i algorithm written as an entity type name (\"system/peer\") is refused"
    (refused_unverified (Store.bind_checked st2 ~path:(slot x target) (genuine ~algorithm:(Some "system/peer") x target)));
  check "S10i ANTECEDENT: no algorithm field at all verifies under the signer's key_type"
    (is_ok (Store.bind_checked st2 ~path:(slot x target) (genuine ~algorithm:None x target)));
  (* signer resolution: content store, then the caller's resolver (the envelope's included) *)
  let st3 = Store.create () in
  check "S10j a signer that resolves nowhere is refused" (refused_unverified (Store.bind_checked st3 ~path:(slot x target) (genuine x target)));
  let resolve h = if String.equal h x.Identity.identity_hash then Some x.Identity.peer_entity else None in
  check "S10j ANTECEDENT: resolved through the caller's resolver, it binds"
    (is_ok (Store.bind_checked st3 ~resolve ~path:(slot x target) (genuine x target)));
  check "S10j ... and the signer's system/peer is now held, so the binding stays verifiable"
    (Store.get_by_hash st3 x.Identity.identity_hash <> None);
  (* reclaim: a slot already holding junk (a state no checked bind produces -- staged with
     the test-only [bind_raw]) is reclaimed by a signature that verifies *)
  let st4 = Store.create () in
  Store.put_entity st4 x.Identity.peer_entity;
  Store.bind_raw st4 ~path:(slot x target) (junk x target);
  check "S10k a slot holding an unverifiable signature is RECLAIMED by one that verifies"
    (is_ok (Store.bind_checked st4 ~path:(slot x target) (genuine x target))
     && Store.hash_at st4 ~path:(slot x target) = Some (genuine x target).Model.hash);
  check "S10l ANTECEDENT: a non-slot path binds an unverifiable signature unchecked"
    (is_ok (Store.bind_checked st4 ~path:("/" ^ x.Identity.peer_id ^ "/app/s10/j") (junk x target)));
  check "S10l malformed hex in the slot is not a slot (go SignatureSlot parity)"
    (Store.signature_slot ("/" ^ x.Identity.peer_id ^ "/system/signature/zz") = None);
  check "S10l ANTECEDENT: a well-formed slot parses to (signer, target)"
    (Store.signature_slot (slot x target) = Some (x.Identity.peer_id, target.Model.hash));
  (* bind_raw is a test seam: no file under src/ may call it outside store.ml *)
  let src_dir = "src" in
  let offenders =
    match Sys.readdir src_dir with
    | exception _ -> [ "<src/ not readable from the test cwd>" ]
    | files ->
        Array.to_list files
        |> List.filter (fun f -> Filename.check_suffix f ".ml" && f <> "store.ml")
        |> List.filter (fun f ->
               let ic = open_in_bin (Filename.concat src_dir f) in
               let s = really_input_string ic (in_channel_length ic) in
               close_in ic;
               let re = Str.regexp_string "bind_raw" in
               match Str.search_forward re s 0 with exception Not_found -> false | _ -> true)
  in
  check ("S10m no src/ file other than store.ml calls Store.bind_raw (" ^ String.concat "," offenders ^ ")") (offenders = [])

(* ── S10 through the peer: tree put, a put's carried signatures, register, bootstrap ───────────── *)
let tree_put_exec ?(audience = "") ~(by : Identity.t) ~cap_h target_path (e : Model.entity) =
  let params = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "entity", Model.to_cbor e) ]) in
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "request_id", Cbor.Text "s10"); (Cbor.Text "uri", Cbor.Text "system/tree");
           (Cbor.Text "operation", Cbor.Text "put"); (Cbor.Text "author", Cbor.Bytes by.Identity.identity_hash);
           (Cbor.Text "audience", Cbor.Text audience);
           (Cbor.Text "capability", Cbor.Bytes cap_h);
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ target_path ]) ]);
           (Cbor.Text "params", Model.to_cbor params) ])
  in
  exec

let s10_peer ~check =
  let p = Peer.create ~seed:(String.make 32 '\xa3') ~open_grants:false ~conformance:true () in
  let c = Identity.of_seed (String.make 32 '\xa4') in
  let conn = establish p c in
  let cap, capsig =
    Peer.mint_token p ~grantee_hash:c.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "/*/*" ] ] ()
  in
  let put ?(extra = []) path e =
    let exec = tree_put_exec ~audience:p.Peer.local_peer ~by:c ~cap_h:cap.Model.hash path e in
    let esig = Identity.sign_entity c exec in
    M1_rev4.status_code
      (Peer.dispatch p conn
         { Model.root = exec; included = inc ([ cap; capsig; p.Peer.identity.Identity.peer_entity; c.Identity.peer_entity; esig ] @ extra) })
  in
  let target = Model.make ~typ:"test/k28-target" (Cbor.Map [ (Cbor.Text "at", Cbor.Uint (Peer.now_ms ())) ]) in
  let path = slot c target in
  let at () = Store.hash_at p.Peer.store ~path in
  let g = genuine c target and j = junk c target in
  (* the oracle's sequence: junk, genuine, junk -- at the caller's own slot *)
  row ~check "S10w junk signature put at the caller's own slot" (put path j) (400, "signature_path_conflict");
  check "S10w ... nothing is bound" (at () = None);
  row ~check "S10w ANTECEDENT: the genuine signature put after it" (put path g) (200, "");
  check "S10w ... is bound" (at () = Some g.Model.hash);
  row ~check "S10w junk again" (put path j) (400, "signature_path_conflict");
  check "S10w ... the genuine one is still bound (never displaced)" (at () = Some g.Model.hash);
  (* F-1 over the wire: the caller's genuine signature written at the PEER's slot *)
  let tgt2 = Model.make ~typ:"test/k28-target" (Cbor.Map [ (Cbor.Text "at", Cbor.Uint 2L) ]) in
  row ~check "S10x the caller's genuine signature at the LOCAL peer's slot (F-1 shape)"
    (put (slot p.Peer.identity tgt2) (genuine c tgt2)) (400, "signature_path_conflict");
  row ~check "S10x ANTECEDENT: an ordinary tree put through the same cap" (put ("/" ^ p.Peer.local_peer ^ "/app/s10/x") target) (200, "");
  (* A put's carried signatures over ITS entity go through the same check (re-pointed
     2026-10-11 from envelope ingestion, which D8 deletes): junk does not bind, nor
     displace; a genuine one binds at the SIGNER's slot. *)
  let tgt3 = Model.make ~typ:"test/k28-target" (Cbor.Map [ (Cbor.Text "at", Cbor.Uint 3L) ]) in
  let tpath = "/" ^ p.Peer.local_peer ^ "/app/s10/y" in
  ignore (put ~extra:[ junk c tgt3 ] tpath tgt3);
  check "S10y a put carrying a junk signature over its entity binds nothing at the slot" (Store.hash_at p.Peer.store ~path:(slot c tgt3) = None);
  ignore (put ~extra:[ genuine c tgt3 ] tpath tgt3);
  check "S10y ANTECEDENT: a put carrying the genuine one binds it at the signer's slot"
    (Store.hash_at p.Peer.store ~path:(slot c tgt3) = Some (genuine c tgt3).Model.hash);
  ignore (put ~extra:[ junk c tgt3 ] tpath tgt3);
  check "S10y a put carrying junk afterwards does not displace it"
    (Store.hash_at p.Peer.store ~path:(slot c tgt3) = Some (genuine c tgt3).Model.hash);
  (* S10r: the peer's own signature writes land at the SIGNER's (local) slot and verify *)
  let lp = p.Peer.local_peer in
  let own_sig_ok pattern =
    match Store.get_at p.Peer.store ~path:("/" ^ lp ^ "/system/capability/grants/" ^ pattern) with
    | None -> false
    | Some gtok -> (
        match Store.signature_slot ("/" ^ lp ^ "/system/signature/" ^ Model.hex gtok.Model.hash),
              Store.get_at p.Peer.store ~path:("/" ^ lp ^ "/system/signature/" ^ Model.hex gtok.Model.hash) with
        | Some (signer, _), Some sgn ->
            String.equal signer lp && Model.bytes_field sgn "signer" = Some p.Peer.identity.Identity.identity_hash
            && Model.text_field sgn "algorithm" = Some "ed25519"
            && Identity.verify_signature sgn p.Peer.identity.Identity.peer_entity
        | _ -> false)
  in
  (* Re-pointed at the post-merge review (2026-10-16): this row read system/tree's grant
     signature, and the tree is minted no grant at 0.8.3.27 (§6.2 B-2: max_scope does not
     count). system/capability keeps a grant, so its signature carries the same row. *)
  check "S10r bootstrap: system/capability's grant signature is the local peer's, at the local slot"
    (own_sig_ok "system/capability");
  (* echo declares nothing and holds no grant (close-out B B-2); dispatch-outbound does. *)
  check "S10r bootstrap (--validate): system/validate/dispatch-outbound's grant signature likewise"
    (own_sig_ok "system/validate/dispatch-outbound");
  let owner_slot = "/" ^ lp ^ "/system/signature/" ^ Model.hex
                     (Option.get (Store.get_at p.Peer.store ~path:("/" ^ lp ^ "/system/capability/policy/" ^ Model.hex p.Peer.identity.Identity.identity_hash))).Model.hash in
  check "S10r bootstrap: the owner capability's self-signature is bound at the local slot"
    (Store.get_at p.Peer.store ~path:owner_slot <> None);
  ignore (register_demo p "app/s10/reg" []);
  check "S10r register: the handler grant's signature is the local peer's, at the local slot" (own_sig_ok "app/s10/reg")

(* ── Y2: one encoding per varint ───────────────────────────────────────────── *)
let y2 ~check =
  let raises f = match f () with exception _ -> true | _ -> false in
  check "Y2a Varint.decode 81 00 (a non-minimal 1) is refused" (raises (fun () -> Varint.decode "\x81\x00" 0));
  check "Y2a Varint.decode 80 80 00 (a non-minimal 0) is refused" (raises (fun () -> Varint.decode "\x80\x80\x00" 0));
  check "Y2a ANTECEDENT: 80 01 decodes to 128 in 2 bytes" (Varint.decode "\x80\x01" 0 = (128, 2));
  check "Y2a ANTECEDENT: 00 decodes to 0 in 1 byte" (Varint.decode "\x00" 0 = (0, 1));
  check "Y2a ANTECEDENT: ff 01 decodes to 255" (Varint.decode "\xff\x01" 0 = (255, 2));
  let x = Identity.of_seed (String.make 32 '\xa5') in
  let pk = x.Identity.public_key in
  let kt_nm = Base58.encode ("\x81\x00" ^ "\x00" ^ pk) in
  let ht_nm = Base58.encode ("\x01" ^ "\x80\x00" ^ pk) in
  check "Y2b Peer_id.parse refuses key_type 81 00" (raises (fun () -> Peer_id.parse kt_nm));
  check "Y2b Peer_id.parse refuses hash_type 80 00" (raises (fun () -> Peer_id.parse ht_nm));
  check "Y2b ANTECEDENT: the canonical spelling parses" (not (raises (fun () -> Peer_id.parse x.Identity.peer_id)));
  check "Y2b is_canonical is false for key_type 81 00" (not (Peer_id.is_canonical kt_nm));
  row ~check "Y2c authenticate.peer_id with key_type 81 00 (structure, step 4)"
    (M1_post24.decl_answer kt_nm) (400, "invalid_request");
  row ~check "Y2c authenticate.peer_id with hash_type 80 00" (M1_post24.decl_answer ht_nm) (400, "invalid_request");
  row ~check "Y2c ANTECEDENT: authenticate with the canonical spelling" (M1_post24.decl_answer M1_post24.auth_me.Identity.peer_id) (200, "");
  row ~check "Y2d authenticate claiming key_type 81 00 (structure, step 4)"
    (M1_post24.auth_answer ~sign:true kt_nm) (400, "invalid_request");
  (* the content_hash format code is a varint too (§7.3): 80 00 is a non-minimal 0 *)
  let e = Model.make ~typ:"test/y2" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ]) in
  let nm_hash = "\x80\x00" ^ String.sub e.Model.hash 1 32 in
  let wire h = Cbor.Map [ (Cbor.Text "type", Cbor.Text e.Model.typ); (Cbor.Text "data", e.Model.data); (Cbor.Text "content_hash", Cbor.Bytes h) ] in
  let admit h = match Peer.admit_put (wire h) with Ok _ -> (200, "") | Error o -> M1_post24.code_of o in
  row ~check "Y2e tree put entity.content_hash with format code 80 00 is not a well-formed system/hash" (admit nm_hash) (400, "invalid_request");
  row ~check "Y2e ANTECEDENT: the minimal content_hash is admitted" (admit e.Model.hash) (200, "")

let s10 ~check =
  s10_store ~check;
  s10_peer ~check;
  y2 ~check
