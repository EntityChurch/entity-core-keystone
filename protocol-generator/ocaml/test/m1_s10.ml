(* RETIRED 2026-10-25 by core proposal C DRAFT 2 (post-0.8.3.30): every S10 store row
   (S10a-S10m: verify-before-bind, never displaced, reclaim, the slot predicate, the
   bind_raw seam) and the wire rows S10w / S10x (400 signature_path_conflict) and S10y
   (a put's carried signatures bound at the signer's slot) assert rules C deletes -- C §6
   "Retired: every row asserting 400 signature_path_conflict, a held pointer, or that a
   carried signature is bound by the operation that carries it". Their replacements are
   test/m1_c.ml. What stays here: the helpers m1_post29 / m1_c use, S10r (the peer's own
   grant and seed signatures land at its own pointer and pass §3.5's read recipe -- C
   item 3a keeps them), and Y2. The text below is the file's history.

   Post-0.8.3.25 rev 4 S-10 -- "a signed statement counts only when its signature does" --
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
let sig_entity ?(algorithm = None) ~signer_h ~(target : Model.entity) bytes =
  Model.make ~typ:"system/signature"
    (Cbor.Map
       ([ (Cbor.Text "target", Cbor.Bytes target.Model.hash); (Cbor.Text "signer", Cbor.Bytes signer_h) ]
        @ (match algorithm with Some a -> [ (Cbor.Text "algorithm", Cbor.Text a) ] | None -> [])
        @ [ (Cbor.Text "signature", Cbor.Bytes bytes) ]))

let genuine ?algorithm (who : Identity.t) target =
  sig_entity ?algorithm ~signer_h:who.Identity.identity_hash ~target (Sign.sign ~seed:who.Identity.seed target.Model.hash)

let junk (who : Identity.t) target = sig_entity ~signer_h:who.Identity.identity_hash ~target (String.make 64 '\000')

(* ── tree put EXECUTE builder (m1_post29, m1_c) and S10r: register, bootstrap ── *)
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
  (* S10r: the peer's own signature writes land at the SIGNER's (local) slot and verify *)
  let lp = p.Peer.local_peer in
  let own_sig_ok pattern =
    match Store.get_at p.Peer.store ~path:("/" ^ lp ^ "/system/capability/grants/" ^ pattern) with
    | None -> false
    | Some gtok ->
        (* C (2026-10-25): §3.5's read recipe at the local pointer, the reader's own check *)
        Capability.signature_found_at ~store:p.Peer.store
          ~path:("/" ^ lp ^ "/system/signature/" ^ Model.hex gtok.Model.hash)
          ~target:gtok.Model.hash ~signer_id:p.Peer.identity.Identity.identity_hash
          ~signer:p.Peer.identity.Identity.peer_entity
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
  (* RE-POINTED 2026-12-07 (our drift 3): an expression_path handler, which always receives a
     grant; the peer's own compiled no-scope register writes none. *)
  ignore (register_demo p "app/s10/reg" [ (Cbor.Text "expression_path", Cbor.Text "app/s10/reg-expr") ]);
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
  s10_peer ~check;
  y2 ~check
