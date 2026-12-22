(* Core proposal C DRAFT 5 (post-0.8.3.30, 2026-10-25), the deltas from DRAFT 2 that
   test/m1_c.ml does not already drive. Read off the proposal's §2 and §6 text, never off
   the oracle or another peer.

     C5-STRICT  §2 item 7 (strict verification, the EXACT set): every vector of
                shared/test-vectors/ed25519-strict through the peer's one verification
                entry point (Identity.verify_over -> Sign.verify), asserting `expect`.
                Refusing more is as wrong as refusing less: mixed_order_A_k_multiple_of_8
                is an ACCEPT.
     C5-KEEP    §2 item 3c / §6 "keep stores what verifies": a verifying signature over a
                held entity -> 200 stored:true, and the pointer holds it. Controls: S + L,
                a relabelled target -> 400 signature_unverified, pointer unchanged; a
                genuine signature over an unheld entity -> 404 target_not_held.
     C5-REPAIR  §6 "keep repairs junk and leaves a genuine signature alone": junk at the
                pointer -> stored:true and the pointer verifies; the same again ->
                stored:false; a verifying relabel already there -> stored:false, left
                alone (item 2: no field compared). Control: keep OF a relabel -> 400.
     C5-REQ     §6 "keep is decided by the request, never by what the peer has met": absent
                identity -> 400 invalid_params; wrong-hash and extra-member identity -> 400
                signature_unverified, pointer unchanged; a target carried only in the keep
                request's own `included` -> 404 and nothing stored; control: target stored
                first -> 200. Each row at a peer that holds the signer's identity and one
                that does not, and the two answers are asserted equal.
     C5-AUTH    §6 "keep is authorized by the operation": a grant naming system/signature +
                keep and no path -> 200; a grant naming another operation, or only a tree
                path grant over system/signature/, -> 403. The handler is installed like
                the other system handlers and holds no grant.
                RE-POINTED 2026-11-09 (0.8.3.32 X-2): a remote caller's keep is
                authorized by keep over P AND a system/tree get of P -- keep alone (with
                resources [] or "*") -> 403, keep + get P -> 200. Every other C5 row now
                asks the peer's OWN road ([keep_call]); the remote order is
                test/m1_v32.ml's X2.
     C5-SHAPE   the remaining admission arms (the order C DRAFT 6 rules, see
                Peer.keep_verified): a params of another type, an identity missing
                key_type -> 400 invalid_params; a key_type the peer cannot verify -> 400
                unsupported_key_type (C DRAFT 6; was signature_unverified at DRAFT 5);
                a leftover `algorithm` member in the kept signature -> ignored, 200.
     M1 DRAFT 5 agreement (decisions 1-3, SPEC-AMBIGUITY-LOG): C5-REPAIR's other-typed
                entity at the pointer (no `type` compared), C5-SHAPE's signature-lacking-a-
                member rows (invalid_params). C5-AUTH's not-published / exactly-54 rows
                (decision 3) are INVERTED in place by C DRAFT 7: published, 56 bound.
     C5-KEPT    §2 item 3a: the peer keeps its own grant signatures; unregister removes none.

   (No write rule, carrying persists nothing and the leftover `algorithm` on a request are
   test/m1_c.ml's C-NOWRITE, C-CARRY and C-ALG -- unchanged by DRAFT 5.) *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want =
  check (Printf.sprintf "%s -> %s%s" name (show want) (if got = want then "" else " (got " ^ show got ^ ")")) (got = want)

let unhex h = String.init (String.length h / 2) (fun i -> Char.chr (int_of_string ("0x" ^ String.sub h (2 * i) 2)))
let ptr (signer_peer_id : string) (target : Model.entity) =
  "/" ^ signer_peer_id ^ "/system/signature/" ^ Model.hex target.Model.hash

(* ── C5-STRICT ──────────────────────────────────────────────────────────────── *)
let vectors_path = "../shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json"

(* (name, public_key, message, signature, expect) in file order. The corpus is flat JSON
   whose string members never contain a quote, so a field-by-field scan reads it. *)
let read_vectors () : (string * string * string * string * string) list =
  let ic = open_in_bin vectors_path in
  let s = really_input_string ic (in_channel_length ic) in
  close_in ic;
  let field k pos =
    let re = Str.regexp ("\"" ^ k ^ "\": *\"\\([^\"]*\\)\"") in
    let _ = Str.search_forward re s pos in
    (Str.matched_group 1 s, Str.match_end ())
  in
  let rec go pos acc =
    match field "name" pos with
    | exception Not_found -> List.rev acc
    | name, p ->
        let pk, p = field "public_key" p in
        let m, p = field "message" p in
        let sg, p = field "signature" p in
        let ex, p = field "expect" p in
        go p ((name, pk, m, sg, ex) :: acc)
  in
  (* skip the header's "corpus"/"rule" members: vectors start at the "vectors" key *)
  go (Str.search_forward (Str.regexp_string "\"vectors\"") s 0) []

let c5_strict ~check =
  match read_vectors () with
  | exception e -> check ("C5-STRICT the corpus is readable at " ^ vectors_path ^ " (" ^ Printexc.to_string e ^ ")") false
  | vs ->
      check (Printf.sprintf "C5-STRICT the corpus carries its 11 vectors (read %d)" (List.length vs)) (List.length vs = 11);
      check "C5-STRICT the corpus includes the mixed-order ACCEPT"
        (List.exists (fun (n, _, _, _, e) -> n = "mixed_order_A_k_multiple_of_8" && e = "accept") vs);
      List.iter
        (fun (name, pk, m, sg, expect) ->
          let pub = unhex pk and msg = unhex m and sigb = unhex sg in
          (* the one entry point: an identity built from the vector's key, a signature entity
             carrying its bytes, verified over the message as the asked hash *)
          let signer = Model.make ~typ:"system/peer"
              (Cbor.Map [ (Cbor.Text "public_key", Cbor.Bytes pub); (Cbor.Text "key_type", Cbor.Text "ed25519") ]) in
          let sig_e = Model.make ~typ:"system/signature"
              (Cbor.Map [ (Cbor.Text "target", Cbor.Bytes msg); (Cbor.Text "signer", Cbor.Bytes signer.Model.hash);
                          (Cbor.Text "signature", Cbor.Bytes sigb) ]) in
          let got = if Identity.verify_over ~target:msg sig_e signer then "accept" else "refuse" in
          check (Printf.sprintf "C5-STRICT %s -> %s%s" name expect (if got = expect then "" else " (got " ^ got ^ ")"))
            (got = expect))
        vs;
  (* The corpus does not isolate the encoding refusal: noncanonical_A also has a
     small-order R, and both non-canonical R vectors are refused by the library's own
     re-encode-and-compare. So the pre-check is asked directly (planted: dropping it from
     Sign.verify left every corpus row green). *)
  let e h = unhex h in
  check "C5-STRICT encoding: y = p + 1 (the identity, non-canonical) is not canonical"
    (not (Sign.canonical_point (e "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")));
  check "C5-STRICT encoding: x = 0 with the sign bit set (y = 1) is not canonical"
    (not (Sign.canonical_point (e "0100000000000000000000000000000000000000000000000000000000000080")));
  check "C5-STRICT encoding: x = 0 with the sign bit set (y = p - 1) is not canonical"
    (not (Sign.canonical_point (e "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")));
  (* ... and through the entry point, with vectors that ONLY the encoding refusal refuses:
     A = a non-canonical spelling of the identity (so it matches no canonical small-order
     encoding), R = [1]B (the base point: canonical, prime order), S = 1. Then
     [S]B = R + [k]A holds for every k, so a lenient decoder accepts. *)
  let via_entry pub sigb msg =
    let signer = Model.make ~typ:"system/peer"
        (Cbor.Map [ (Cbor.Text "public_key", Cbor.Bytes pub); (Cbor.Text "key_type", Cbor.Text "ed25519") ]) in
    let sig_e = Model.make ~typ:"system/signature" (Cbor.Map [ (Cbor.Text "signature", Cbor.Bytes sigb) ]) in
    Identity.verify_over ~target:msg sig_e signer
  in
  let b_s1 = e "5866666666666666666666666666666666666666666666666666666666666666" ^ "\x01" ^ String.make 31 '\000' in
  let msg = "entity-core ed25519-strict" in
  check "C5-STRICT encoding: A = the identity spelt y = p + 1, R = B, S = 1 -> refuse"
    (not (via_entry (e "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f") b_s1 msg));
  check "C5-STRICT encoding: A = the identity spelt with x = 0 and the sign bit, R = B, S = 1 -> refuse"
    (not (via_entry (e "0100000000000000000000000000000000000000000000000000000000000080") b_s1 msg));
  check "C5-STRICT encoding ANTECEDENT: a genuine key and y = p - 1 unsigned are canonical"
    (Sign.canonical_point (e "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
     && Sign.canonical_point (e "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))

(* ── keep fixtures ──────────────────────────────────────────────────────────── *)

let keep_grant = grant ~handlers:[ "system/signature" ] ~operations:[ "keep" ] ~resources:[]

(* A peer and a caller on an established connection holding [grants]. [meets] also puts
   the signer's identity in the peer's content store (a peer that has "met" it). *)
let setup ?(grants = [ keep_grant ]) ?meets seed_byte =
  let p = Peer.create ~seed:(String.make 32 seed_byte) ~open_grants:false ~conformance:true () in
  let c = Identity.of_seed (String.make 32 (Char.chr ((Char.code seed_byte + 1) land 0xff))) in
  let conn = establish p c in
  let cap, capsig = Peer.mint_token p ~grantee_hash:c.Identity.identity_hash ~grants () in
  Option.iter (fun (s : Identity.t) -> Store.put_entity p.Peer.store s.Identity.peer_entity) meets;
  (p, c, conn, cap, capsig)

let pmap l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l)

(* keep-request params: data = {signature: <DATA map>, identity: <DATA map>}; either
   member may be dropped ([None]) or replaced. *)
let keep_params ?(typ = "system/signature/keep-request") ~(signature : Cbor.t option) ~(identity : Cbor.t option) () =
  Model.make ~typ
    (pmap (List.filter_map (fun (k, v) -> Option.map (fun v -> (k, v)) v) [ ("signature", signature); ("identity", identity) ]))

let result_of_env (env : Model.envelope option) =
  match env with
  | Some e -> (
      match Model.field e.Model.root "result" with
      | Some r -> ( try Some (Model.of_cbor r) with _ -> None)
      | None -> None)
  | None -> None

(* One system/signature:keep by C OVER THE WIRE (the remote road, 0.8.3.32 X-2), naming
   [resource] when given; answers (status, code) and the keep-result, if any. *)
let keep_wire ?(extra = []) ?resource (p, (c : Identity.t), conn, cap, capsig) params =
  let resource = Option.map (fun r -> Cbor.Map [ (Cbor.Text "targets", text_arr [ r ]) ]) resource in
  let exec =
    Wire.make_execute ~request_id:"c5keep" ~uri:"system/signature" ~operation:"keep" ~params ?resource
      ~author:c.Identity.identity_hash ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let esig = Identity.sign_entity c exec in
  let env =
    Peer.dispatch p conn
      { Model.root = exec; included = inc ([ cap; capsig; p.Peer.identity.Identity.peer_entity; c.Identity.peer_entity; esig ] @ extra) }
  in
  (M1_rev4.status_code env, result_of_env env)

(* One keep on the PEER'S OWN road ([Peer.signature_keep_own]: step a, then
   [Peer.keep_verified] -- any signer; held = bound anywhere or retained), from the same
   keep-request EXECUTE. RE-POINTED 2026-11-09 (0.8.3.32 X-2): every C5 / C6 keep row
   below asks the signer S's signature, kept by a caller C who is not S, with no
   `resource` -- the shape of the peer's own keep (§6.5 "Who keeps a signature"), which
   0.8.3.32 leaves unchanged. BEFORE (until 2026-11-09, X-2): driven over the wire by C,
   where 0.8.3.32 now refuses each as 400 path_required / invalid_params (signer is not
   the author); the remote road's own order is test/m1_v32.ml's X2 rows. [extra] is
   ignored: the own road has no envelope, so a target "carried only in included" is
   simply held nowhere. *)
let keep_call ?extra:_ (p, (c : Identity.t), _conn, cap, _capsig) params =
  let exec =
    Wire.make_execute ~request_id:"c5keep" ~uri:"system/signature" ~operation:"keep" ~params
      ~author:c.Identity.identity_hash ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let o = Peer.signature_keep_own p exec in
  ((o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code")),
   if o.Peer.status = 200 then Some o.Peer.result else None)

let keep_of ?extra fx (sg : Model.entity) (id : Model.entity) =
  keep_call ?extra fx (keep_params ~signature:(Some sg.Model.data) ~identity:(Some id.Model.data) ())

let stored_flag = function
  | Some r when r.Model.typ = "system/signature/keep-result" -> (
      match Model.field r "stored" with Some (Cbor.Bool b) -> Some b | _ -> None)
  | _ -> None

let result_path = function Some r -> Model.text_field r "path" | None -> None

let relabel_field (k : string) (v : string) (sg : Model.entity) =
  match sg.Model.data with
  | Cbor.Map kvs -> Model.make ~typ:sg.Model.typ (Cbor.Map (List.map (fun (k', v') -> if k' = Cbor.Text k then (k', Cbor.Bytes v) else (k', v')) kvs))
  | _ -> sg

let p_of (p, _, _, _, _) = p

(* [hold p e] binds [e] at a test path: C DRAFT 6's *held* is a binding or a declared
   retention, never content-store presence. BEFORE (DRAFT 5): the fixtures put the target
   in the content store only ([Store.put_entity]). *)
let hold (p : Peer.t) (e : Model.entity) =
  Store.bind p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/test/held/" ^ Model.hex e.Model.hash) e

(* ── C5-KEEP ────────────────────────────────────────────────────────────────── *)
let c5_keep ~check =
  let fx = setup '\xe1' in
  let p = p_of fx in
  let st = p.Peer.store in
  let s = Identity.of_seed (String.make 32 '\xe3') in
  let t = Model.make ~typ:"test/c5-keep" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  hold p t;
  let g = Identity.sign_entity s t in
  let at path = Store.hash_at st ~path in
  (* control S + L first, so the pointer is provably empty before and after *)
  let spl = match Model.bytes_field g "signature" with Some b -> M1_c.with_signature_bytes (M1_c.s_plus_l b) g | None -> g in
  row ~check "C5-KEEP control: keep of the same signature with S + L" (fst (keep_of fx spl s.Identity.peer_entity)) (400, "signature_unverified");
  check "C5-KEEP control: ... the pointer is unchanged (empty)" (at (ptr s.Identity.peer_id t) = None);
  let t2 = Model.make ~typ:"test/c5-keep" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
  hold p t2;
  row ~check "C5-KEEP control: the genuine signature over T with `target` relabelled to T2 (held)"
    (fst (keep_of fx (relabel_field "target" t2.Model.hash g) s.Identity.peer_entity)) (400, "signature_unverified");
  check "C5-KEEP control: ... T2's pointer is unchanged (empty)" (at (ptr s.Identity.peer_id t2) = None);
  let ans, res = keep_of fx g s.Identity.peer_entity in
  row ~check "C5-KEEP keep of a genuine signature over a held entity" ans (200, "");
  check "C5-KEEP ... stored: true" (stored_flag res = Some true);
  check "C5-KEEP ... path is /{signer_peer_id}/system/signature/{hex(target)}" (result_path res = Some (ptr s.Identity.peer_id t));
  check "C5-KEEP ... a get at the pointer returns it" (at (ptr s.Identity.peer_id t) = Some g.Model.hash);
  check "C5-KEEP ... and the identity is stored in the content store"
    (Store.get_by_hash st s.Identity.identity_hash <> None);
  let u = Model.make ~typ:"test/c5-keep" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 3L) ]) in
  row ~check "C5-KEEP control: a genuine signature over an entity the peer does NOT hold"
    (fst (keep_of fx (Identity.sign_entity s u) s.Identity.peer_entity)) (404, "target_not_held");
  check "C5-KEEP control: ... nothing at its pointer" (at (ptr s.Identity.peer_id u) = None)

(* ── C5-REPAIR ──────────────────────────────────────────────────────────────── *)
let c5_repair ~check =
  let fx = setup '\xe5' in
  let p = p_of fx in
  let st = p.Peer.store in
  let s = Identity.of_seed (String.make 32 '\xe7') and x = Identity.of_seed (String.make 32 '\xe8') in
  let t = Model.make ~typ:"test/c5-repair" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  hold p t;
  let path = ptr s.Identity.peer_id t in
  let g = Identity.sign_entity s t in
  let verifies () =
    Capability.signature_found_at ~store:st ~path ~target:t.Model.hash ~signer_id:s.Identity.identity_hash
      ~signer:s.Identity.peer_entity
  in
  Store.bind st ~path (M1_s10.junk s t);
  check "C5-REPAIR ANTECEDENT: junk at the pointer does not verify" (not (verifies ()));
  let ans, res = keep_of fx g s.Identity.peer_entity in
  row ~check "C5-REPAIR keep of the genuine signature over junk" ans (200, "");
  check "C5-REPAIR ... stored: true, and the pointer verifies" (stored_flag res = Some true && verifies ());
  let ans, res = keep_of fx g s.Identity.peer_entity in
  row ~check "C5-REPAIR keep of the same genuine signature again" ans (200, "");
  check "C5-REPAIR ... stored: false, the pointer unchanged" (stored_flag res = Some false && Store.hash_at st ~path = Some g.Model.hash);
  (* a relabel (signer rewritten) at the pointer verifies there (item 2) and is left alone *)
  let rl = relabel_field "signer" x.Identity.identity_hash g in
  Store.bind st ~path rl;
  let ans, res = keep_of fx g s.Identity.peer_entity in
  row ~check "C5-REPAIR a verifying relabel already at the pointer; keep of the genuine one" ans (200, "");
  check "C5-REPAIR ... stored: false, the relabel left in place (no field compared)"
    (stored_flag res = Some false && Store.hash_at st ~path = Some rl.Model.hash);
  (* M1 DRAFT 5 decision 1: the entity's `type` is a field too and is not compared at a
     pointer -- an entity of another type whose `signature` bytes verify over T under S's
     key IS S's signature there, to the read recipe and to keep's step f. *)
  let other_type =
    Model.make ~typ:"test/not-a-signature"
      (Cbor.Map [ (Cbor.Text "signature", Option.get (Model.field g "signature")) ])
  in
  Store.bind st ~path other_type;
  check "C5-REPAIR an entity of ANOTHER type whose bytes verify, at the pointer, verifies (no type compared)" (verifies ());
  let ans, res = keep_of fx g s.Identity.peer_entity in
  row ~check "C5-REPAIR ... keep of the genuine one over it" ans (200, "");
  check "C5-REPAIR ... stored: false, the other-typed entity left in place"
    (stored_flag res = Some false && Store.hash_at st ~path = Some other_type.Model.hash);
  Store.bind st ~path
    (Model.make ~typ:"test/not-a-signature" (Cbor.Map [ (Cbor.Text "signature", Cbor.Bytes (String.make 64 '\000')) ]));
  check "C5-REPAIR control: the same type with bytes that do not verify does not" (not (verifies ()));
  (* control: keep OF a relabel -- located by its fields, verified against what they name *)
  let t3 = Model.make ~typ:"test/c5-repair" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 3L) ]) in
  hold p t3;
  let g3 = Identity.sign_entity s t3 in
  row ~check "C5-REPAIR control: keep of a relabel (`signer` -> X, identity X)"
    (fst (keep_of fx (relabel_field "signer" x.Identity.identity_hash g3) x.Identity.peer_entity)) (400, "signature_unverified");
  check "C5-REPAIR control: ... nothing at X's pointer nor S's" (Store.hash_at st ~path:(ptr x.Identity.peer_id t3) = None && Store.hash_at st ~path:(ptr s.Identity.peer_id t3) = None);
  row ~check "C5-REPAIR control: keep of a relabel (`signer` -> X, identity S)"
    (fst (keep_of fx (relabel_field "signer" x.Identity.identity_hash g3) s.Identity.peer_entity)) (400, "signature_unverified");
  check "C5-REPAIR control: ... nothing at S's pointer" (Store.hash_at st ~path:(ptr s.Identity.peer_id t3) = None)

(* ── C5-REQ ─────────────────────────────────────────────────────────────────── *)
let c5_req ~check =
  let s = Identity.of_seed (String.make 32 '\xeb') and x = Identity.of_seed (String.make 32 '\xec') in
  let t = Model.make ~typ:"test/c5-req" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let g = Identity.sign_entity s t in
  let extra_member =
    Cbor.Map [ (Cbor.Text "public_key", Cbor.Bytes s.Identity.public_key); (Cbor.Text "key_type", Cbor.Text "ed25519");
               (Cbor.Text "peer_id", Cbor.Text s.Identity.peer_id) ]
  in
  (* the extra-member identity is a DIFFERENT entity whose hash is not `signer`; a signature
     naming THAT hash is also refused (exactly two members) *)
  let extra_e = Model.make ~typ:"system/peer" extra_member in
  let g_extra = relabel_field "signer" extra_e.Model.hash g in
  (* the rows, each run at [fx] (target held) -- answers and pointer-unchanged facts *)
  let run (fx : Peer.t * Identity.t * Peer.conn * Model.entity * Model.entity) =
    let p = p_of fx in
    let st = p.Peer.store in
    let path = ptr s.Identity.peer_id t in
    let unchanged () = Store.hash_at st ~path = None in
    let a1 = fst (keep_call fx (keep_params ~signature:(Some g.Model.data) ~identity:None ())) in
    let a2 = fst (keep_of fx g x.Identity.peer_entity) in
    let u2 = unchanged () in
    let a3 = fst (keep_call fx (keep_params ~signature:(Some g.Model.data) ~identity:(Some extra_member) ())) in
    let a3b = fst (keep_call fx (keep_params ~signature:(Some g_extra.Model.data) ~identity:(Some extra_member) ())) in
    let u3 = unchanged () in
    (* target only in the keep request's own included *)
    let a4 = fst (keep_of ~extra:[ t; s.Identity.peer_entity ] fx g s.Identity.peer_entity) in
    let u4 = unchanged () && Store.get_by_hash st t.Model.hash = None && Store.get_by_hash st g.Model.hash = None in
    (* control: the target held (bound) first, the same keep *)
    hold p t;
    let a5 = fst (keep_of fx g s.Identity.peer_entity) in
    let u5 = Store.hash_at st ~path = Some g.Model.hash in
    (a1, a2, u2, a3, a3b, u3, a4, u4, a5, u5)
  in
  let met = run (setup ~meets:s '\xed') and fresh = run (setup '\xef') in
  List.iter
    (fun (where, (a1, a2, u2, a3, a3b, u3, a4, u4, a5, u5)) ->
      row ~check ("C5-REQ " ^ where ^ ": identity ABSENT") a1 (400, "invalid_params");
      row ~check ("C5-REQ " ^ where ^ ": identity whose content_hash is not `signer` (another identity)") a2 (400, "signature_unverified");
      check ("C5-REQ " ^ where ^ ": ... the pointer is unchanged") u2;
      row ~check ("C5-REQ " ^ where ^ ": identity with a member beyond {public_key, key_type}") a3 (400, "signature_unverified");
      row ~check ("C5-REQ " ^ where ^ ": ... even when `signer` names that extended entity's hash") a3b (400, "signature_unverified");
      check ("C5-REQ " ^ where ^ ": ... the pointer is unchanged") u3;
      row ~check ("C5-REQ " ^ where ^ ": the target carried only in the keep request's own included") a4 (404, "target_not_held");
      check ("C5-REQ " ^ where ^ ": ... neither the target nor the signature is stored afterwards") u4;
      row ~check ("C5-REQ " ^ where ^ ": control: the same target stored first, the same keep") a5 (200, "");
      check ("C5-REQ " ^ where ^ ": control: ... the pointer holds it") u5)
    [ ("peer that has met the signer", met); ("peer that has never met the signer", fresh) ];
  let strip (a1, a2, _, a3, a3b, _, a4, _, a5, _) = (a1, a2, a3, a3b, a4, a5) in
  check "C5-REQ the two peers answer every row the same" (strip met = strip fresh)

(* ── C5-AUTH ────────────────────────────────────────────────────────────────── *)
let c5_auth ~check =
  (* RE-POINTED 2026-11-09 (0.8.3.32 X-2): C keeps ITS OWN signature over T, T bound at P,
     naming P -- the one shape a remote caller's keep admits -- so the grant is the only
     thing these rows vary. *)
  let try_with grants seed =
    let fx = setup ~grants seed in
    let p, c, _, _, _ = fx in
    let t = Model.make ~typ:"test/c5-auth" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
    hold p t;
    let pth = "/" ^ p.Peer.local_peer ^ "/test/held/" ^ Model.hex t.Model.hash in
    let g = Identity.sign_entity c t in
    (fst (keep_wire ~resource:pth fx (keep_params ~signature:(Some g.Model.data) ~identity:(Some c.Identity.peer_entity.Model.data) ())), fx)
  in
  (* BEFORE (until 2026-11-09, X-2): "a grant naming system/signature + keep, resources []
     (no path grant) -> 200" -- keep was authorized by the operation alone. 0.8.3.32: the
     dispatcher applies the keep grant to P, and the handler asks a get of P. *)
  let a, _ = try_with [ keep_grant ] '\xf2' in
  row ~check "C5-AUTH a grant naming system/signature + keep, resources [] (no path grant), naming P" a (403, "capability_denied");
  let keep_any = grant ~handlers:[ "system/signature" ] ~operations:[ "keep" ] ~resources:[ "*" ] in
  let a, _ = try_with [ keep_any ] '\xf4' in
  row ~check "C5-AUTH keep over every path, no system/tree get of P" a (403, "capability_denied");
  let a, fx = try_with [ keep_any; grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "test/*" ] ] '\xf3' in
  row ~check "C5-AUTH keep AND system/tree get of P" a (200, "");
  let p = p_of fx in
  let lp = p.Peer.local_peer in
  check "C5-AUTH the handler is installed: system/signature is a system/handler"
    (match Store.get_at p.Peer.store ~path:("/" ^ lp ^ "/system/signature") with Some e -> e.Model.typ = "system/handler" | None -> false);
  check "C5-AUTH ... and system/handler/system/signature is its interface, naming keep"
    (match Store.get_at p.Peer.store ~path:("/" ^ lp ^ "/system/handler/system/signature") with
     | Some e -> e.Model.typ = "system/handler/interface"
                 && (match Model.field e "operations" with Some ops -> Model.map_get ops "keep" <> None | None -> false)
     | None -> false);
  check "C5-AUTH ... holding no grant (no grant over any system/signature/ path is issued for it)"
    (Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:lp "system/signature") = None);
  (* C DRAFT 7 item 3c: a peer hosting the handler registers both keep types at
     system/type/*; neither is in the §9.5 floor, so the published set is 54 + 2.
     BEFORE (DRAFT 5 decision 3): NOT published, the published set exactly 54.
     PLANT: drop Type_defs.signature_handler_types from Type_defs.publish. *)
  let tp = "/" ^ lp ^ "/system/type/" in
  check "C5-AUTH keep-request and keep-result ARE published (C DRAFT 7 item 3c)"
    (List.for_all (fun n -> match Store.get_at p.Peer.store ~path:(tp ^ n) with Some e -> e.Model.typ = "system/type" | None -> false)
       [ "system/signature/keep-request"; "system/signature/keep-result" ]);
  check "C5-AUTH ... the §9.5 floor stays 54 definitions" (List.length Type_defs.all = 54);
  (* RE-POINTED 2026-12-08 (core 0.8.4.11 §9.5's conditional class, K-08l-1): system/type is
     registered here, so §3.10's three types are published too -- 54 + 3 + 2 = 59.
     BEFORE: 56 (54 + the 2 keep types). *)
  check "C5-AUTH ... the published type set is the floor of 54 plus the 3 type-handler types plus the 2 keep types"
    (Hashtbl.fold
       (fun path _ n -> if String.length path > String.length tp && String.sub path 0 (String.length tp) = tp then n + 1 else n)
       p.Peer.store.Store.tree 0 = 59);
  let a, _ = try_with [ grant ~handlers:[ "system/signature" ] ~operations:[ "get" ] ~resources:[] ] '\xf5' in
  row ~check "C5-AUTH control: a grant naming system/signature but not keep" a (403, "capability_denied");
  let a, _ =
    try_with [ grant ~handlers:[ "system/tree" ] ~operations:[ "get"; "put" ] ~resources:[ "/*/system/signature/*" ] ] '\xf7'
  in
  row ~check "C5-AUTH control: only a tree path grant over /*/system/signature/*" a (403, "capability_denied")

(* ── C5-SHAPE ───────────────────────────────────────────────────────────────── *)
let c5_shape ~check =
  let fx = setup '\xf9' in
  let p = p_of fx in
  let st = p.Peer.store in
  let s = Identity.of_seed (String.make 32 '\xfb') in
  let t = Model.make ~typ:"test/c5-shape" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  hold p t;
  let g = Identity.sign_entity s t in
  row ~check "C5-SHAPE params of another type (primitive/any)"
    (fst (keep_call fx (keep_params ~typ:"primitive/any" ~signature:(Some g.Model.data) ~identity:(Some s.Identity.peer_entity.Model.data) ())))
    (400, "invalid_params");
  row ~check "C5-SHAPE signature ABSENT"
    (fst (keep_call fx (keep_params ~signature:None ~identity:(Some s.Identity.peer_entity.Model.data) ()))) (400, "invalid_params");
  row ~check "C5-SHAPE signature not a map"
    (fst (keep_call fx (keep_params ~signature:(Some (Cbor.Bytes g.Model.hash)) ~identity:(Some s.Identity.peer_entity.Model.data) ())))
    (400, "invalid_params");
  (* M1 DRAFT 5 decision 2: a signature map lacking any of signer / target / signature
     (bytes) fails the input_type shape -> invalid_params, never signature_unverified. *)
  let drop k = match g.Model.data with
    | Cbor.Map kvs -> Cbor.Map (List.filter (fun (k', _) -> k' <> Cbor.Text k) kvs) | d -> d in
  List.iter
    (fun k ->
      row ~check ("C5-SHAPE signature lacking `" ^ k ^ "`")
        (fst (keep_call fx (keep_params ~signature:(Some (drop k)) ~identity:(Some s.Identity.peer_entity.Model.data) ())))
        (400, "invalid_params"))
    [ "signer"; "target"; "signature" ];
  row ~check "C5-SHAPE identity missing key_type"
    (fst (keep_call fx (keep_params ~signature:(Some g.Model.data)
                          ~identity:(Some (Cbor.Map [ (Cbor.Text "public_key", Cbor.Bytes s.Identity.public_key) ])) ())))
    (400, "invalid_params");
  (* a key_type the peer cannot verify, identity hashing to `signer` *)
  let ed448 = Model.make ~typ:"system/peer"
      (Cbor.Map [ (Cbor.Text "public_key", Cbor.Bytes (String.make 57 '\x01')); (Cbor.Text "key_type", Cbor.Text "ed448") ]) in
  (* C DRAFT 6 (§1.5): 400 unsupported_key_type. BEFORE (DRAFT 5): signature_unverified. *)
  row ~check "C5-SHAPE an identity whose key_type this peer cannot verify (ed448)"
    (fst (keep_of fx (relabel_field "signer" ed448.Model.hash g) ed448)) (400, "unsupported_key_type");
  check "C5-SHAPE ... nothing stored for it" (Store.get_by_hash st ed448.Model.hash = None);
  (* a leftover `algorithm` member is ignored *)
  let ga = M1_c.with_algorithm (Some "ed448") g in
  let ans, res = keep_of fx ga s.Identity.peer_entity in
  row ~check "C5-SHAPE a kept signature carrying a leftover `algorithm` (\"ed448\")" ans (200, "");
  check "C5-SHAPE ... stored: true" (stored_flag res = Some true);
  check "C5-SHAPE the peer's own signatures carry no `algorithm` (item 7a)" (Model.field g "algorithm" = None)

(* ── C5-KEPT ────────────────────────────────────────────────────────────────── *)
let c5_kept ~check =
  let p = Peer.create ~seed:(String.make 32 '\xfd') ~open_grants:false ~conformance:true () in
  let lp = p.Peer.local_peer in
  let pattern = "app/c5/kept" in
  (* RE-POINTED 2026-12-07 (our drift 3): an expression_path handler, which always receives a
     grant; the peer's own compiled no-scope register writes none. *)
  check "C5-KEPT ANTECEDENT: register a handler" (register_demo p pattern [ (Cbor.Text "expression_path", Cbor.Text "app/c5/kept-expr") ] = 200);
  let gtok = Option.get (Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:lp pattern)) in
  let sp = "/" ^ lp ^ "/system/signature/" ^ Model.hex gtok.Model.hash in
  let before = Store.hash_at p.Peer.store ~path:sp in
  check "C5-KEPT ANTECEDENT: its grant's signature is at the peer's own pointer" (before <> None);
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "operation", Cbor.Text "unregister");
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ "system/handler/" ^ pattern ]) ]);
           (Cbor.Text "params", Model.to_cbor Wire.empty_params) ])
  in
  check "C5-KEPT unregister it -> 200" ((Peer.handlers_handler p exec).Peer.status = 200);
  check "C5-KEPT ... the grant is unbound" (Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:lp pattern) = None);
  check "C5-KEPT ... and the grant's signature is NOT removed (item 3a)" (Store.hash_at p.Peer.store ~path:sp = before)

let c5 ~check =
  c5_strict ~check;
  c5_keep ~check;
  c5_repair ~check;
  c5_req ~check;
  c5_auth ~check;
  c5_shape ~check;
  c5_kept ~check
