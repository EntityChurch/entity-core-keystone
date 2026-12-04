(* Core proposal C DRAFT 2 (post-0.8.3.30, 2026-10-25): "a signature means what its math
   says, and the invariant pointer is where you look". One group per §6 row this peer can
   observe in-process, read off the proposal's §2 text, never off the oracle. Every refusal
   row carries its admitted control.

     C-NOWRITE  §2 items 1 / 6 (no write rule): a tree:put of ANY entity at
                /{p}/system/signature/{hex(t)} under a capability covering the path -> 200
                and it is what the path holds (junk, a non-signature, another signer's
                signature, a replacement of a verifying one: nothing is permanent).
                Control: a capability that does not cover the path -> 403.
                Item 5a's consequence: a covering write over the peer's own grant
                signature makes the handler fail closed, never verify.
     C-CARRY    §2 item 3 (carrying persists nothing): a put carrying N verifying
                signatures over the put entity, each by a fresh key, -> 200, and none of
                them, nor any carried identity, is stored. Control: the caller's own
                signature written at its pointer under a covering capability is stored.
     C-READ     §2 item 2 (the read recipe; not found is not unsigned): what a pointer
                holds counts when its bytes verify over the asked hash under the expected
                key -- DRAFT 5 compares NO field there, so a relabel is FOUND (the three
                relabel rows were re-pointed from DRAFT 2's "not found", count unchanged);
                the peer's own readers (§6.2 own grant, §6.9a seed capability) fail closed
                on a signature over another target and on junk; and an operation that
                needs a signature still succeeds when the genuine one is carried while the
                pointer holds a relabel.
     C-ALG      §2 item 7 (`algorithm` is ignored): rewritten to another value and present
                (DRAFT 5 item 7a: the peer no longer emits it, so the third variant ADDS it
                where DRAFT 2's removed it -- re-pointed, count unchanged),
                a capability's carried signature, a signed response, a request's own
                signature and the own-grant pointer all verify the same as the original.
     C-STRICT   §2 item 7 (strict verification, RFC 8032 §5.1.7): S + L is refused at the
                primitive and on a request (401); control S admitted.

   PLANTS (each executed against the worktree and reverted):
     P-C1  tree put refuses a non-signature entity at a signature pointer (400) -> C-NOWRITE row
     P-C3  tree put binds the carried signatures over its entity           -> C-CARRY rows, m1_rev11 D8
     P-C2  (DRAFT 2 plant, retired by DRAFT 5: checking only the math IS the reader now)
     P-C7  Identity.verify_signature refuses a present `algorithm` <> key_type -> C-ALG rows *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want =
  check (Printf.sprintf "%s -> %s%s" name (show want) (if got = want then "" else " (got " ^ show got ^ ")")) (got = want)

let ptr (signer_peer_id : string) (target : Model.entity) =
  "/" ^ signer_peer_id ^ "/system/signature/" ^ Model.hex target.Model.hash

(* [sg] with its `algorithm` member replaced ([Some a]) or removed ([None]); the signed
   bytes, target and signer unchanged -- what anyone holding the entity can do (F174). *)
let with_algorithm (alg : string option) (sg : Model.entity) =
  let keep k = Option.map (fun v -> (Cbor.Text k, v)) (Model.field sg k) in
  Model.make ~typ:sg.Model.typ
    (Cbor.Map
       (List.filter_map keep [ "target"; "signer" ]
        @ (match alg with Some a -> [ (Cbor.Text "algorithm", Cbor.Text a) ] | None -> [])
        @ Option.to_list (keep "signature")))

(* [sg] with its unsigned `signer` field relabelled to [h] -- F173's shape. *)
let relabel (h : string) (sg : Model.entity) =
  match sg.Model.data with
  | Cbor.Map kvs ->
      Model.make ~typ:sg.Model.typ
        (Cbor.Map (List.map (fun (k, v) -> if k = Cbor.Text "signer" then (k, Cbor.Bytes h) else (k, v)) kvs))
  | _ -> sg

(* The Ed25519 group order L, little-endian (RFC 8032 §5.1). *)
let l_le =
  "\xed\xd3\xf5\x5c\x1a\x63\x12\x58\xd6\x9c\xf7\xa2\xde\xf9\xde\x14"
  ^ String.make 15 '\000' ^ "\x10"

(* A 64-byte Ed25519 signature R || S with S replaced by S + L (S < L < 2^253, so the sum
   fits 32 bytes): the same point equation holds, only the scalar is out of range. *)
let s_plus_l (sig64 : string) =
  let r = String.sub sig64 0 32 and s = String.sub sig64 32 32 in
  let out = Bytes.create 32 in
  let carry = ref 0 in
  for i = 0 to 31 do
    let v = Char.code s.[i] + Char.code l_le.[i] + !carry in
    Bytes.set out i (Char.chr (v land 0xff));
    carry := v lsr 8
  done;
  r ^ Bytes.to_string out

let with_signature_bytes (b : string) (sg : Model.entity) =
  match sg.Model.data with
  | Cbor.Map kvs ->
      Model.make ~typ:sg.Model.typ
        (Cbor.Map (List.map (fun (k, v) -> if k = Cbor.Text "signature" then (k, Cbor.Bytes b) else (k, v)) kvs))
  | _ -> sg

(* A peer, a caller C on an established connection, and a capability by the peer to C. *)
let setup seed_byte grants =
  let p = Peer.create ~seed:(String.make 32 seed_byte) ~open_grants:false ~conformance:true () in
  let c = Identity.of_seed (String.make 32 (Char.chr ((Char.code seed_byte + 1) land 0xff))) in
  let conn = establish p c in
  let cap, capsig = Peer.mint_token p ~grantee_hash:c.Identity.identity_hash ~grants () in
  (p, c, conn, cap, capsig)

(* One tree:put of [e] at [path] by C under [cap]; [capsig] carried; [extra] appended.
   [resign] rewrites the request's own signature before it is carried. *)
let put_as ?(extra = []) ?(resign = fun s -> s) ?capsig_override (p : Peer.t) (c : Identity.t) conn
    (cap, capsig) path e =
  let exec = M1_s10.tree_put_exec ~audience:p.Peer.local_peer ~by:c ~cap_h:cap.Model.hash path e in
  let esig = resign (Identity.sign_entity c exec) in
  let cs = Option.value ~default:capsig capsig_override in
  M1_rev4.status_code
    (Peer.dispatch p conn
       { Model.root = exec;
         included = inc ([ cap; cs; p.Peer.identity.Identity.peer_entity; c.Identity.peer_entity; esig ] @ extra) })

let all = [ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "/*/*" ] ]

(* ── C-NOWRITE ──────────────────────────────────────────────────────────────── *)
let c_nowrite ~check =
  let p, c, conn, cap, capsig = setup '\xd1' all in
  let lp = p.Peer.local_peer in
  let put = put_as p c conn (cap, capsig) in
  let at path = Store.hash_at p.Peer.store ~path in
  let t = Model.make ~typ:"test/c-nowrite" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let g = M1_s10.genuine c t and j = M1_s10.junk c t in
  let mine = ptr c.Identity.peer_id t in
  row ~check "C-NOWRITE a junk signature (right signer, zero bytes) at the caller's pointer, covering cap" (put mine j) (200, "");
  check "C-NOWRITE ... it is what the pointer holds" (at mine = Some j.Model.hash);
  row ~check "C-NOWRITE the genuine signature over it" (put mine g) (200, "");
  check "C-NOWRITE ... replaces it" (at mine = Some g.Model.hash);
  row ~check "C-NOWRITE junk again over the VERIFYING one (nothing is permanent)" (put mine j) (200, "");
  check "C-NOWRITE ... the verifying one is displaced" (at mine = Some j.Model.hash);
  let theirs = ptr lp t in
  row ~check "C-NOWRITE the caller's genuine signature at the LOCAL peer's pointer" (put theirs g) (200, "");
  check "C-NOWRITE ... stored there, never relocated (nothing at the caller's own pointer changed)"
    (at theirs = Some g.Model.hash && at mine = Some j.Model.hash);
  let t' = Model.make ~typ:"test/c-nowrite" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
  row ~check "C-NOWRITE a non-signature entity at a signature pointer" (put (ptr c.Identity.peer_id t') t) (200, "");
  row ~check "C-NOWRITE a signature over t at the pointer for t'" (put (ptr c.Identity.peer_id t') g) (200, "");
  check "C-NOWRITE ... it is what the pointer for t' holds" (at (ptr c.Identity.peer_id t') = Some g.Model.hash);
  (* control: a capability that does not cover the path *)
  let narrow, narrows =
    Peer.mint_token p ~grantee_hash:c.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "app/*" ] ] ()
  in
  let t2 = Model.make ~typ:"test/c-nowrite" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 3L) ]) in
  row ~check "C-NOWRITE control: the genuine signature at its pointer under a cap NOT covering it"
    (put_as p c conn (narrow, narrows) (ptr c.Identity.peer_id t2) (M1_s10.genuine c t2)) (403, "capability_denied");
  check "C-NOWRITE control: ... nothing stored" (at (ptr c.Identity.peer_id t2) = None);
  row ~check "C-NOWRITE control ANTECEDENT: the same narrow cap at a path it covers"
    (put_as p c conn (narrow, narrows) ("/" ^ lp ^ "/app/c") t2) (200, "");
  (* §2 item 5a: a covering write over the peer's own grant signature -> the handler fails closed *)
  let gtok = Option.get (Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:lp "system/capability")) in
  check "C-NOWRITE 5a ANTECEDENT: system/capability's own grant validates" (Peer.validate_own_grant p "system/capability" <> None);
  row ~check "C-NOWRITE 5a a covering cap writes junk over the peer's own grant signature"
    (put (ptr lp gtok) (M1_s10.junk p.Peer.identity gtok)) (200, "");
  check "C-NOWRITE 5a ... the grant then fails closed (not found here)" (Peer.validate_own_grant p "system/capability" = None)

(* ── C-CARRY ────────────────────────────────────────────────────────────────── *)
let c_carry ~check =
  let p, c, conn, cap, capsig = setup '\xd3' all in
  let lp = p.Peer.local_peer in
  let e = Model.make ~typ:"test/c-carry" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let fresh = List.init 3 (fun i -> Identity.of_seed (String.make 32 (Char.chr (0xe0 + i)))) in
  let sigs = List.map (fun k -> Identity.sign_entity k e) fresh in
  check "C-CARRY fixture: each fresh key's signature over the put entity verifies"
    (List.for_all2
       (fun (k : Identity.t) s ->
         Capability.signature_verifies ~target:e.Model.hash ~signer_id:k.Identity.identity_hash
           ~signer:k.Identity.peer_entity [ (s.Model.hash, s) ])
       fresh sigs);
  let own = Identity.sign_entity c e in
  let extra = sigs @ List.map (fun (k : Identity.t) -> k.Identity.peer_entity) fresh @ [ own ] in
  row ~check "C-CARRY a put of E carrying 3 fresh-key signatures over E (+ the caller's own)"
    (put_as ~extra p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/e") e) (200, "");
  check "C-CARRY ... E itself is stored" (Store.hash_at p.Peer.store ~path:("/" ^ lp ^ "/app/c/e") = Some e.Model.hash);
  check "C-CARRY ... no fresh key's signature is bound at its pointer"
    (List.for_all (fun (k : Identity.t) -> Store.hash_at p.Peer.store ~path:(ptr k.Identity.peer_id e) = None) fresh);
  check "C-CARRY ... nor in the content store"
    (List.for_all (fun (s : Model.entity) -> Store.get_by_hash p.Peer.store s.Model.hash = None) sigs);
  check "C-CARRY ... and no fresh identity (system/peer) is stored"
    (List.for_all (fun (k : Identity.t) -> Store.get_by_hash p.Peer.store k.Identity.identity_hash = None) fresh);
  check "C-CARRY ... nor the caller's own carried signature over E"
    (Store.hash_at p.Peer.store ~path:(ptr c.Identity.peer_id e) = None && Store.get_by_hash p.Peer.store own.Model.hash = None);
  row ~check "C-CARRY control: the caller writes its own signature over E at its pointer"
    (put_as p c conn (cap, capsig) (ptr c.Identity.peer_id e) own) (200, "");
  check "C-CARRY control: ... it is stored there" (Store.hash_at p.Peer.store ~path:(ptr c.Identity.peer_id e) = Some own.Model.hash)

(* ── C-READ ─────────────────────────────────────────────────────────────────── *)
let c_read ~check =
  let p, c, conn, cap, capsig = setup '\xd5' all in
  let lp = p.Peer.local_peer in
  let me = p.Peer.identity in
  let st = p.Peer.store in
  let stranger = Identity.of_seed (String.make 32 '\xd7') in
  let t = Model.make ~typ:"test/c-read" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let other = Model.make ~typ:"test/c-read" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
  let found path =
    Capability.signature_found_at ~store:st ~path ~target:t.Model.hash ~signer_id:me.Identity.identity_hash
      ~signer:me.Identity.peer_entity
  in
  let path = ptr lp t in
  let g = Identity.sign_entity me t in
  check "C-READ an empty pointer: not found" (not (found path));
  Store.bind st ~path g;
  check "C-READ ANTECEDENT: the genuine signature at the pointer: found" (found path);
  Store.bind st ~path (relabel stranger.Identity.identity_hash g);
  (* C DRAFT 5 item 2 (re-pointed from DRAFT 2's "not found"): at a pointer no field is
     compared, so a relabel of the genuine signature IS the signer's signature over t. *)
  check "C-READ a relabel of it (signer field -> another identity, same bytes): FOUND (DRAFT 5 item 2)" (found path);
  Store.bind st ~path (Identity.sign_entity me other);
  check "C-READ the signer's genuine signature over ANOTHER target: not found" (not (found path));
  Store.bind st ~path (M1_s10.junk me t);
  check "C-READ right target and signer, bytes do not verify: not found" (not (found path));
  Store.bind st ~path t;
  check "C-READ a non-signature entity: not found" (not (found path));
  (* §6.9a's seed-capability reader *)
  let tok, toksig = Peer.mint_token p ~grantee_hash:c.Identity.identity_hash ~grants:all () in
  let tptr = ptr lp tok in
  let seed_ok () = Peer.seed_entry_grants p tok <> [] in
  check "C-READ seed: no signature at the token's pointer -> no authority" (not (seed_ok ()));
  Store.bind st ~path:tptr toksig;
  check "C-READ seed ANTECEDENT: the genuine signature -> the token's grants" (seed_ok ());
  Store.bind st ~path:tptr (Identity.sign_entity me other);
  check "C-READ seed: the local key's signature over ANOTHER entity at the pointer -> no authority" (not (seed_ok ()));
  Store.bind st ~path:tptr (relabel stranger.Identity.identity_hash toksig);
  check "C-READ seed: a relabel -> the token's grants (DRAFT 5 item 2: no field compared)" (seed_ok ());
  (* §6.2's own-grant reader *)
  let gtok = Option.get (Store.get_at st ~path:(Capability.grant_path_for ~local_peer:lp "system/capability")) in
  let gsig = Option.get (Store.get_at st ~path:(ptr lp gtok)) in
  Store.bind st ~path:(ptr lp gtok) (Identity.sign_entity me other);
  check "C-READ own grant: the local key's signature over ANOTHER entity at the pointer -> refused"
    (Peer.validate_own_grant p "system/capability" = None);
  Store.bind st ~path:(ptr lp gtok) (relabel stranger.Identity.identity_hash gsig);
  check "C-READ own grant: a relabel -> valid (DRAFT 5 item 2: no field compared)" (Peer.validate_own_grant p "system/capability" <> None);
  Store.bind st ~path:(ptr lp gtok) gsig;
  check "C-READ own grant ANTECEDENT: the genuine one restored -> valid" (Peer.validate_own_grant p "system/capability" <> None);
  (* the operation that needs a signature still succeeds when the genuine one is carried *)
  Store.bind st ~path:(ptr lp cap) (relabel stranger.Identity.identity_hash capsig);
  let e = Model.make ~typ:"test/c-read" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 3L) ]) in
  row ~check "C-READ the cap's pointer holds a relabel; a put carrying the GENUINE cap signature"
    (put_as p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/r") e) (200, "");
  row ~check "C-READ ... carrying only the relabel -> refused (the pointer is not consulted as authority)"
    (put_as ~capsig_override:(relabel stranger.Identity.identity_hash capsig) p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/r") e)
    (403, "capability_denied")

(* ── C-ALG ──────────────────────────────────────────────────────────────────── *)
let c_alg ~check =
  let p, c, conn, cap, capsig = setup '\xd9' all in
  let lp = p.Peer.local_peer in
  let me = p.Peer.identity in
  let variants = [ ("rewritten to \"system/peer\"", Some "system/peer"); ("rewritten to \"ed448\"", Some "ed448"); ("present as \"ed25519\"", Some "ed25519") ] in
  List.iteri
    (fun i (name, alg) ->
      let e = Model.make ~typ:"test/c-alg" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint (Int64.of_int i)) ]) in
      let cs = with_algorithm alg capsig in
      check ("C-ALG fixture (" ^ name ^ "): the rewritten capability signature is another entity") (cs.Model.hash <> capsig.Model.hash);
      row ~check ("C-ALG a request whose capability's carried signature has `algorithm` " ^ name)
        (put_as ~capsig_override:cs p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/alg" ^ string_of_int i) e) (200, "");
      row ~check ("C-ALG a request whose OWN signature has `algorithm` " ^ name)
        (put_as ~resign:(with_algorithm alg) p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/algr" ^ string_of_int i) e) (200, "");
      (* a signed response: the client-side check (Peer.response_signed_by) *)
      let root = Model.make ~typ:"system/protocol/execute-response" (Cbor.Map [ (Cbor.Text "status", Cbor.Uint 200L) ]) in
      let rs = with_algorithm alg (Identity.sign_entity me root) in
      check ("C-ALG a signed response whose signature has `algorithm` " ^ name ^ " -> verified")
        (Peer.response_signed_by ~responder:me.Identity.peer_entity { Model.root; included = [ (rs.Model.hash, rs) ] });
      (* the own-grant pointer *)
      let gtok = Option.get (Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:lp "system/capability")) in
      Store.bind p.Peer.store ~path:(ptr lp gtok) (with_algorithm alg (Identity.sign_entity me gtok));
      check ("C-ALG the own grant's signature at its pointer with `algorithm` " ^ name ^ " -> valid")
        (Peer.validate_own_grant p "system/capability" <> None))
    variants;
  (* control: the original, unmodified *)
  let e = Model.make ~typ:"test/c-alg" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 99L) ]) in
  row ~check "C-ALG control: the original capability signature" (put_as p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/alg-orig") e) (200, "")

(* ── C-STRICT ───────────────────────────────────────────────────────────────── *)
let c_strict ~check =
  let p, c, conn, cap, capsig = setup '\xdb' all in
  let lp = p.Peer.local_peer in
  let t = Model.make ~typ:"test/c-strict" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let sg = Sign.sign ~seed:c.Identity.seed t.Model.hash in
  let pub = c.Identity.public_key in
  check "C-STRICT ANTECEDENT: S verifies at the primitive" (Sign.verify ~pub ~signature:sg ~msg:t.Model.hash);
  check "C-STRICT fixture: S + L differs from S in the scalar half only"
    (String.sub (s_plus_l sg) 0 32 = String.sub sg 0 32 && s_plus_l sg <> sg);
  check "C-STRICT S + L is refused at the primitive (RFC 8032 §5.1.7)" (not (Sign.verify ~pub ~signature:(s_plus_l sg) ~msg:t.Model.hash));
  check "C-STRICT S + L is refused by Identity.verify_signature"
    (not (Identity.verify_signature (with_signature_bytes (s_plus_l sg) (Identity.sign_entity c t)) c.Identity.peer_entity));
  let bump s = match Model.bytes_field s "signature" with Some b -> with_signature_bytes (s_plus_l b) s | None -> s in
  row ~check "C-STRICT a request signed with S + L"
    (put_as ~resign:bump p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/s") t) (401, "authentication_failed");
  row ~check "C-STRICT control: the same request with S" (put_as p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/s") t) (200, "");
  (* a chain link whose signature does not verify is the peer's chain refusal, 403 (§5.2) *)
  row ~check "C-STRICT a request whose capability's carried signature is S + L"
    (put_as ~capsig_override:(bump capsig) p c conn (cap, capsig) ("/" ^ lp ^ "/app/c/s2") t) (403, "capability_denied")

let c ~check =
  c_nowrite ~check;
  c_carry ~check;
  c_read ~check;
  c_alg ~check;
  c_strict ~check
