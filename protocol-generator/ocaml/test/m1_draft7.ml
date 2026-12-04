(* K-29-1: M1 carried onto carried-request DRAFT 7 (entity-core-protocol proposals,
   PROPOSAL-POST-0.8.3.26-A-REQUEST-CARRIED-BY-ANOTHER-IS-VERIFIED-ON-ITS-OWN-AND-THE-
   CORE-KEEPS-NO-REQUEST-STATE, DRAFT 7), `ecs` only.

     N   the name: KAT (go -16-a §4), length-first key order, one function both sides
     E   the encoder writes {root} when `included` is empty (F122)
     W   the closed wrapper (F121), on receive -> 400 invalid_request, no `request`
     H   F119 and the width rule (§6.3 put step 1 at DRAFT 7)
     B   the receive boundary over the wire: refusals at or before it carry no
         `request`, are signed, and keep a salvaged request_id; after it every
         response is signed and named
     O   §5.2's order: structure -> signature -> the author's deadline -> chain ->
         ... -> `once` last (501 once_unsupported)
     C   the carried request (§4.2a replaced): verified on its own, runs under its own
         capability only
     T   the caller (§3.3 at 0.8.3.27): only a signed, named response is accepted.
         (Until the fold: the trigger F113, enforce_signed_responses OFF / ON; removed.)
     F   F108: every request_id allocator mints 16 random bytes, hex
     A   (a2): the transport ending mid-frame -> best-effort 400, signed, no `request`

   PLANTS (each executed against a scratch copy, see the K-29-1 report):
     P-W  drop [Model.wrapper_shape]'s checks                -> W1..W4 rows red
     P-H  [Model.hash_form] accepts any format code          -> H width rows red
     P-N  the name sorts keys bytewise on CONTENT           -> N2 red
     P-E  the encoder writes `included: {}` again            -> E1 red
     P-T  RETIRED at the fold (it planted "the check unconditional", which is now the
          code); its successor is P-SW in test/m1_fold.ml (the off arm restored -> T1 red)
     P-O  the deadline judged on verify_request's RESULT      -> O3 red
     P-1  `once` refused before check_permission              -> O7 red
     P-F  request_ids from a per-connection counter           -> F1/F2 red
     P-C  not_session_author restored                         -> C1 red
     P-S  responses unsigned                                  -> B rows red *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let row ~check name got want = check (name ^ " -> " ^ want) (String.equal got want)
let sc (st, code) = if st = 200 then "200" else Printf.sprintf "%d %s" st code
let hexs = Model.hex

let with_fields (e : Model.entity) extra =
  match e.Model.data with
  | Cbor.Map kvs ->
      let keys = List.map fst extra in
      Model.make ~typ:e.Model.typ (Cbor.Map (List.filter (fun (k, _) -> not (List.mem k keys)) kvs @ extra))
  | _ -> e

let mk typ n = Model.make ~typ (Cbor.Map [ (Cbor.Text "n", Cbor.Uint n) ])

(* ── N: the name ───────────────────────────────────────────────────────────── *)

let n_rows ~check =
  let root = mk "test/request-name" 1L and a = mk "test/a" 2L and b = mk "test/b" 3L in
  let env = { Model.root; included = inc [ a; b ] } in
  let pre = Model.envelope_name_preimage env in
  check "N1 KAT: the preimage is 106 bytes" (String.length pre = 106);
  row ~check "N1 KAT: the preimage (go -16-a §4)" (hexs pre)
    ("83582100b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9"
     ^ "582100223f069cbbea516891fe5e87bbf16e4d7a579dffbc02f3339cfda371e224972e"
     ^ "58210084f9038104a97b80e10a600e6d4fb2c25182aa0f3f1800b5ae67a860f1345e38");
  row ~check "N1 KAT: the name" (hexs (Model.envelope_name env))
    "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d";
  check "N1 ... and the included order as written does not move it"
    (Model.envelope_name { env with Model.included = inc [ b; a ] } = Model.envelope_name env);
  (* go's pair: 0x00 0xff.. (33 B) vs 0x00 0x00.. (49 B). Length-first puts the 33-byte
     key first; a content-bytewise sort would put the 49-byte one (00 00 ..) first. *)
  let k33 = "\x00" ^ String.make 32 '\xff' and k49 = "\x00" ^ String.make 48 '\x00' in
  let env2 = { Model.root; included = [ (k49, a); (k33, b) ] } in
  let want = Cbor.encode (Cbor.Array [ Cbor.Bytes root.Model.hash; Cbor.Bytes k33; Cbor.Bytes k49 ]) in
  check "N2 length-first: the 33-byte key sorts before the 49-byte key"
    (Model.envelope_name_preimage env2 = want);
  check "N3 no included entries: a one-element array"
    (Model.envelope_name_preimage { Model.root; included = [] } = Cbor.encode (Cbor.Array [ Cbor.Bytes root.Model.hash ]));
  check "N4 the name is under format 0x00, 33 bytes"
    (let n = Model.envelope_name env in String.length n = 33 && n.[0] = '\x00')

(* ── E: the encoder ─────────────────────────────────────────────────────────── *)

let e_rows ~check =
  let env = { Model.root = Sess.connect_exec ~rid:"r" "renew" Wire.empty_params; included = [] } in
  let f = Wire.frame_of_envelope env in
  check "E1 an envelope with no included entries encodes as a one-entry map {root}"
    (match Cbor.decode f with Cbor.Map [ (Cbor.Text "root", _) ] -> f.[0] = '\xa1' | _ -> false);
  let env2 = { env with Model.included = inc [ mk "test/a" 2L ] } in
  check "E2 ANTECEDENT: with entries, {root, included}"
    (match Cbor.decode (Wire.frame_of_envelope env2) with Cbor.Map [ _; _ ] -> true | _ -> false);
  check "E3 what the encoder writes, the boundary accepts (round trip, both shapes)"
    ((Wire.envelope_of_frame f).Model.included = [] && List.length (Wire.envelope_of_frame (Wire.frame_of_envelope env2)).Model.included = 1)

(* ── W / H: the boundary, at the codec ──────────────────────────────────────── *)

let refusal payload =
  match Wire.envelope_of_frame payload with
  | _ -> "ADMITTED"
  | exception e -> sc (Wire.pre_admission_refusal e)

let entity_cbor ?(extra = []) ?(drop = []) ?hash (e : Model.entity) =
  let base =
    [ (Cbor.Text "type", Cbor.Text e.Model.typ); (Cbor.Text "data", e.Model.data);
      (Cbor.Text "content_hash", Cbor.Bytes (Option.value ~default:e.Model.hash hash)) ]
  in
  Cbor.Map (List.filter (fun (k, _) -> not (List.mem k drop)) base @ extra)

let w_h_rows ~check =
  let root = mk "test/root" 1L and a = mk "test/a" 2L in
  let env_c ?(extra = []) ?root_c ?inc_c () =
    Cbor.Map
      ([ (Cbor.Text "root", Option.value ~default:(entity_cbor root) root_c) ]
       @ (match inc_c with Some i -> [ (Cbor.Text "included", i) ] | None -> [ (Cbor.Text "included", Cbor.Map [ (Cbor.Bytes a.Model.hash, entity_cbor a) ]) ])
       @ extra)
  in
  let enc c = Cbor.encode c in
  row ~check "W0 ANTECEDENT: the honest envelope" (refusal (enc (env_c ()))) "ADMITTED";
  row ~check "W1 a text key beside root/included in the envelope map" (refusal (enc (env_c ~extra:[ (Cbor.Text "x", Cbor.Uint 1L) ] ()))) "400 invalid_request";
  row ~check "W1 an integer key in the envelope map" (refusal (enc (env_c ~extra:[ (Cbor.Uint 1L, Cbor.Uint 1L) ] ()))) "400 invalid_request";
  row ~check "W1 a byte-string key spelling root (it is not root)"
    (refusal (enc (Cbor.Map [ (Cbor.Bytes "root", entity_cbor root) ]))) "400 invalid_request";
  row ~check "W2 an extra key in the root entity map"
    (refusal (enc (env_c ~root_c:(entity_cbor ~extra:[ (Cbor.Text "x", Cbor.Uint 1L) ] root) ()))) "400 invalid_request";
  row ~check "W3 an extra key in one included entity map"
    (refusal (enc (env_c ~inc_c:(Cbor.Map [ (Cbor.Bytes a.Model.hash, entity_cbor ~extra:[ (Cbor.Text "x", Cbor.Uint 1L) ] a) ]) ())))
    "400 invalid_request";
  row ~check "W4 included: {} (the root alone, which has the root-only name)"
    (refusal (enc (env_c ~inc_c:(Cbor.Map []) ()))) "400 invalid_request";
  row ~check "W5 ANTECEDENT: {root} alone" (refusal (enc (Cbor.Map [ (Cbor.Text "root", entity_cbor root) ]))) "ADMITTED";
  row ~check "W6 included not a map" (refusal (enc (env_c ~inc_c:(Cbor.Array []) ()))) "400 invalid_request";
  row ~check "W7 ANTECEDENT: an envelope held in data stays open (content)"
    (let inner = Model.make ~typ:"test/holder" (Cbor.Map [ (Cbor.Text "env", env_c ~extra:[ (Cbor.Text "x", Cbor.Uint 1L) ] ()) ]) in
     refusal (enc (Cbor.Map [ (Cbor.Text "root", entity_cbor inner) ])))
    "ADMITTED";
  (* F119: the root a core/entity *)
  row ~check "H1 F119 a root with no content_hash" (refusal (enc (env_c ~root_c:(entity_cbor ~drop:[ Cbor.Text "content_hash" ] root) ()))) "400 invalid_request";
  row ~check "H1 a root content_hash that is not a byte string"
    (refusal (enc (env_c ~root_c:(Cbor.Map [ (Cbor.Text "type", Cbor.Text "test/root"); (Cbor.Text "data", root.Model.data); (Cbor.Text "content_hash", Cbor.Text "x") ]) ())))
    "400 invalid_request";
  let typed t = Cbor.Map [ (Cbor.Text "type", t); (Cbor.Text "data", root.Model.data); (Cbor.Text "content_hash", Cbor.Bytes root.Model.hash) ] in
  row ~check "H2 a root type that is empty" (refusal (enc (env_c ~root_c:(typed (Cbor.Text "")) ()))) "400 invalid_request";
  row ~check "H2 a root type that is not text" (refusal (enc (env_c ~root_c:(typed (Cbor.Uint 7L)) ()))) "400 invalid_request";
  row ~check "H3 a root with no data" (refusal (enc (env_c ~root_c:(entity_cbor ~drop:[ Cbor.Text "data" ] root) ()))) "400 invalid_request";
  (* the width rule, on the root's content_hash *)
  let d32 = String.make 32 '\x5a' in
  let with_hash h = refusal (enc (env_c ~root_c:(entity_cbor ~hash:h root) ())) in
  row ~check "H4 0x02 at 33 bytes (a reserved code at the table's... any width) is unsupported" (with_hash ("\x02" ^ d32)) "400 unsupported_content_hash_format";
  row ~check "H4 0x02 at 65 bytes is unsupported" (with_hash ("\x02" ^ d32 ^ d32)) "400 unsupported_content_hash_format";
  row ~check "H4 0x01 (sha384, not run at the wire) is unsupported" (with_hash ("\x01" ^ String.make 48 'a')) "400 unsupported_content_hash_format";
  row ~check "H4 an unallocated multi-byte code 0x80 0x01 is unsupported" (with_hash ("\x80\x01" ^ d32)) "400 unsupported_content_hash_format";
  row ~check "H5 the format byte alone" (with_hash "\x00") "400 invalid_request";
  row ~check "H5 an unsupported format byte alone (empty digest first)" (with_hash "\x02") "400 invalid_request";
  row ~check "H5 an empty content_hash" (with_hash "") "400 invalid_request";
  row ~check "H5 a truncated varint" (with_hash "\x80") "400 invalid_request";
  row ~check "H5 a NON-MINIMAL varint 0x80 0x00" (with_hash ("\x80\x00" ^ d32)) "400 invalid_request";
  row ~check "H6 0x00 at 32 bytes (wrong length for a code we run)" (with_hash ("\x00" ^ String.make 31 'a')) "400 invalid_request";
  row ~check "H6 0x00 at 34 bytes" (with_hash ("\x00" ^ d32 ^ "a")) "400 invalid_request";
  row ~check "H7 0x00 at 33 bytes that does not bind -> hash_mismatch" (with_hash ("\x00" ^ d32)) "400 hash_mismatch";
  (* the same rule on an included KEY *)
  let with_key k = refusal (enc (env_c ~inc_c:(Cbor.Map [ (Cbor.Bytes k, entity_cbor a) ]) ())) in
  row ~check "H8 an included key under 0x02 (33 B)" (with_key ("\x02" ^ d32)) "400 unsupported_content_hash_format";
  row ~check "H8 an included key that is the format byte alone" (with_key "\x00") "400 invalid_request";
  row ~check "H8 an included key with a non-minimal varint" (with_key ("\x80\x00" ^ d32)) "400 invalid_request";
  row ~check "H8 an included key mis-keyed (0x00, 33 B, another entity's)" (with_key root.Model.hash) "400 hash_mismatch";
  row ~check "H8 an included key that is not a byte string"
    (refusal (enc (env_c ~inc_c:(Cbor.Map [ (Cbor.Text "k", entity_cbor a) ]) ()))) "400 invalid_request";
  row ~check "H9 an included entity with no content_hash"
    (refusal (enc (env_c ~inc_c:(Cbor.Map [ (Cbor.Bytes a.Model.hash, entity_cbor ~drop:[ Cbor.Text "content_hash" ] a) ]) ())))
    "400 invalid_request"

(* ── the live peer ──────────────────────────────────────────────────────────── *)

let other = Identity.of_seed (String.make 32 '\x7c')
let third = Identity.of_seed (String.make 32 '\x7d')

let response_signed (p : Peer.t) (env : Model.envelope) =
  Peer.response_signed_by ~responder:p.Peer.identity.Identity.peer_entity env

let named (env : Model.envelope) = Model.bytes_field env.Model.root "request"

(* An echo authored by [by] under a token [p] grants [grantee] (default [by]). *)
let echo (p : Peer.t) ?(rid = "d7") ?(uri = "system/validate/echo") ?(grantee : Identity.t option) ?(ops = [ "*" ]) ?(extra = []) ?(bad = false)
    ?(no_cap = false) (by : Identity.t) =
  let g = Option.value ~default:by grantee in
  let cap, capsig =
    Peer.mint_token p ~grantee_hash:g.Identity.identity_hash
      ~grants:[ Peer.grant ~handlers:[ "*" ] ~operations:ops ~resources:[ "*" ] () ] ()
  in
  let exec =
    Wire.make_execute ~request_id:rid ~uri ~operation:"echo"
      ~params:(Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ]))
      ~author:by.Identity.identity_hash ~audience:p.Peer.local_peer
      ?capability:(if no_cap then None else Some cap.Model.hash) ()
  in
  let exec = with_fields exec extra in
  let sg = if bad then sign_as third by.Identity.peer_entity exec else Identity.sign_entity by exec in
  { Model.root = exec;
    included = inc ((if no_cap then [] else [ cap; capsig ]) @ [ p.Peer.identity.Identity.peer_entity; by.Identity.peer_entity; sg ]) }

let exp_in ms = [ (Cbor.Text "expires_at", Cbor.Uint (Int64.add (Peer.now_ms ()) ms)) ]
let once = [ (Cbor.Text "once", Cbor.Bool true) ]

(* ── O / C: §5.2's order and the carried request, in-process ─────────────────── *)

let o_c_rows ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x7b') in
  let conn = Sess.establish p who in
  let d env = match Peer.dispatch p conn env with Some r -> Sess.answer_of r | None -> (-1, "NONE") in
  let s = Capability.skew_ms in
  row ~check "C0 ANTECEDENT: the session peer's own request, no expires_at" (sc (d (echo p who))) "200";
  row ~check "C1 a carried request (author is not the session peer) with a live expires_at runs"
    (sc (d (echo p ~extra:(exp_in 60_000L) other))) "200";
  row ~check "C2 a carried request with no expires_at" (sc (d (echo p other))) "400 invalid_request";
  row ~check "C3 a carried request presenting the SESSION PEER's grant (the carrier's authority is never lent)"
    (sc (d (echo p ~grantee:who ~extra:(exp_in 60_000L) other))) "403 capability_denied";
  row ~check "C4 a carried request with no capability" (sc (d (echo p ~no_cap:true ~extra:(exp_in 60_000L) other))) "403 capability_denied";
  row ~check "C5 a replayed carried request without once, within its expiry, executes again (Not provided)"
    (let e = echo p ~extra:(exp_in 60_000L) other in sc (d e) ^ "/" ^ sc (d e)) "200/200";
  row ~check "O1 structure: expires_at not a uint" (sc (d (echo p ~extra:[ (Cbor.Text "expires_at", Cbor.Text "x") ] who))) "400 invalid_request";
  (* 0.8.3.40 (`once` leaves the core): `once` is an unknown member, ignored (§2.10), in
     every shape. Re-derived, count unchanged. BEFORE (until 2026-12-01): `once: 1` and
     `once` with no expires_at were 400 invalid_request at the structure step, an authorless
     `once` 400 before the 401, and O6's two 501 once_unsupported. *)
  row ~check "O1 once: 1 is an unknown member, ignored (0.8.3.40, §2.10)" (sc (d (echo p ~extra:(exp_in 60_000L @ [ (Cbor.Text "once", Cbor.Uint 1L) ]) who))) "200";
  row ~check "O1 structure: an integer operation (before the signature)" (sc (d (echo p ~bad:true ~extra:[ (Cbor.Text "operation", Cbor.Uint 7L) ] who))) "400 invalid_request";
  row ~check "O1 structure: a capability that is not bytes" (sc (d (echo p ~extra:[ (Cbor.Text "capability", Cbor.Text "c") ] who))) "400 invalid_request";
  row ~check "O1 once: true with no expires_at on the session peer's own request: ignored (0.8.3.40)" (sc (d (echo p ~extra:once who))) "200";
  row ~check "O1 structure before the signature: a carried request, no expires_at, bad signature"
    (sc (d (echo p ~bad:true other))) "400 invalid_request";
  row ~check "O1 once on a non-connect EXECUTE with no author: ignored, the 401 an absent author takes (0.8.3.40)"
    (sc (d { Model.root =
                Model.make ~typ:"system/protocol/execute"
                  (Cbor.Map [ (Cbor.Text "request_id", Cbor.Text "na"); (Cbor.Text "uri", Cbor.Text "system/validate/echo");
                              (Cbor.Text "operation", Cbor.Text "echo"); (Cbor.Text "params", Model.to_cbor Wire.empty_params);
                              (Cbor.Text "once", Cbor.Bool true); (Cbor.Text "expires_at", Cbor.Uint (Peer.now_ms ())) ]);
              included = [] }))
    "401 authentication_failed";
  row ~check "O1 ANTECEDENT: the same with no once is the 401 an absent author takes"
    (sc (d { Model.root =
               Model.make ~typ:"system/protocol/execute"
                 (Cbor.Map [ (Cbor.Text "request_id", Cbor.Text "na"); (Cbor.Text "uri", Cbor.Text "system/validate/echo");
                             (Cbor.Text "operation", Cbor.Text "echo"); (Cbor.Text "params", Model.to_cbor Wire.empty_params) ]);
             included = [] }))
    "401 authentication_failed";
  row ~check "O2 an expired request with a bad signature is a forgery first"
    (sc (d (echo p ~bad:true ~extra:(exp_in (Int64.neg (Int64.add s 5_000L))) other))) "401 authentication_failed";
  row ~check "O3 an expired, validly signed request OUTSIDE its capability: the deadline before the chain"
    (sc (d (echo p ~ops:[ "nope" ] ~extra:(exp_in (Int64.neg (Int64.add s 5_000L))) other))) "403 request_expired";
  row ~check "O3 an expired request presenting another's grant: the deadline before the chain"
    (sc (d (echo p ~grantee:who ~extra:(exp_in (Int64.neg (Int64.add s 5_000L))) other))) "403 request_expired";
  row ~check "O4 the session peer's own request is judged by the same rule when it carries one"
    (sc (d (echo p ~extra:(exp_in (Int64.neg (Int64.add s 5_000L))) who))) "403 request_expired";
  row ~check "O5 within the skew S past expires_at it still runs"
    (sc (d (echo p ~extra:(exp_in (Int64.neg (Int64.div s 2L))) other))) "200";
  row ~check "O5 a deadline near 2^64 saturates (never expires)"
    (sc (d (echo p ~extra:[ (Cbor.Text "expires_at", Cbor.Uint (-1L)) ] other))) "200";
  check "O5 the predicate: expired exactly at expires_at + S"
    (Capability.request_expired ~now:(Int64.add 1000L s) 1000L && not (Capability.request_expired ~now:(Int64.add 999L s) 1000L));
  row ~check "O6 once: true is served as if absent (0.8.3.40, §2.10)" (sc (d (echo p ~extra:(exp_in 60_000L @ once) who))) "200";
  row ~check "O6 ... carried, the same" (sc (d (echo p ~extra:(exp_in 60_000L @ once) other))) "200";
  row ~check "O7 a once request OUTSIDE its capability: 403, never 501"
    (sc (d (echo p ~ops:[ "nope" ] ~extra:(exp_in 60_000L @ once) who))) "403 capability_denied";
  row ~check "O7 ANTECEDENT: once: false asks for nothing" (sc (d (echo p ~extra:[ (Cbor.Text "once", Cbor.Bool false) ] who))) "200";
  row ~check "O8 an expired once request: request_expired before the once step"
    (sc (d (echo p ~extra:(exp_in (Int64.neg (Int64.add s 5_000L)) @ once) who))) "403 request_expired";
  check "O9 hello declares no once_max_ms (once is not offered)" (Model.field (Peer.hello_entity p) "once_max_ms" = None);
  (* K-1/K-2 absence. Until the fold: "T0 OFF arm: an ecs session proof with neither
     channel nor declarations is accepted -> 200". The fold refuses it on every binding. *)
  let conn2 = Peer.new_conn () in
  let params = Sess.auth_params other in
  let bare = Peer.session_proof ~role:"initiator" ~peer_id:other.Identity.peer_id ~binding:conn2.Peer.binding () in
  row ~check "T0 an ecs session proof with neither channel nor declarations is refused (the fold)"
    (sc (Sess.code_of
           (Peer.connect_handler p conn2 (Sess.connect_exec "authenticate" params)
              ~included:(inc [ other.Identity.peer_entity; bare; Identity.sign_entity other bare ]))))
    "401 authentication_failed";
  (* the type table *)
  let fields name = Option.bind (List.assoc_opt name Type_defs.all) (fun e -> Model.field e "fields") in
  (* 0.8.3.40: the EXECUTE type no longer declares `once` (TYPE-SYSTEM 4.12). BEFORE (until
     2026-12-01): "... and once (bool), optional". *)
  check "O10 the served EXECUTE type declares expires_at (uint), optional, and no once (0.8.3.40)"
    (match fields "system/protocol/execute" with
     | Some f ->
         Option.bind (Model.map_get f "expires_at") (fun m -> Model.map_get m "type_ref") = Some (Cbor.Text "primitive/uint")
         && Model.map_get f "once" = None
     | None -> false);
  check "O10 the served EXECUTE_RESPONSE type declares request (system/hash), optional"
    (match fields "system/protocol/execute/response" with
     | Some f ->
         Option.bind (Model.map_get f "request") (fun m -> Model.map_get m "type_ref") = Some (Cbor.Text "system/hash")
         && Option.bind (Model.map_get f "request") (fun m -> Model.map_get m "optional") = Some (Cbor.Bool true)
     | None -> false)

(* ── B / A: the responder over the wire ─────────────────────────────────────── *)

let b_rows ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let p, port = Sess.serve ~seed:(String.make 32 '\x7e') ~conformance:true () in
  let who = Identity.of_seed (String.make 32 '\x7b') in
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  let params = Sess.auth_params who in
  let auth = { Model.root = Sess.connect_exec ~rid:"a1" "authenticate" params;
               included = Sess.proof_inc who ~declared:params ~binding:(Session.binding c.Sess.s) } in
  let ar = Sess.rpc_env c auth in
  check "B1 authenticate's response is signed by the responder and names the authenticate envelope"
    (match ar with Some e -> response_signed p e && named e = Some (Model.envelope_name auth) | None -> false);
  check "B1 ... its signature carries no `algorithm` (C DRAFT 5 item 7a), signer our identity hash"
    (match ar with
     | Some e ->
         List.exists
           (fun (_, (sg : Model.entity)) ->
             sg.Model.typ = "system/signature" && Model.field sg "algorithm" = None
             && Model.bytes_field sg "signer" = Some p.Peer.identity.Identity.identity_hash
             && Model.bytes_field sg "target" = Some e.Model.root.Model.hash)
           e.Model.included
     | None -> false);
  let ok_named env r = match r with Some e -> response_signed p e && named e = Some (Model.envelope_name env) | None -> false in
  let e1 = echo p ~rid:"b2" who in
  let r1 = Sess.rpc_env c e1 in
  check "B2 a handler result: 200, signed, named" (ok_named e1 r1 && (match r1 with Some e -> Sess.answer_of e = (200, "") | None -> false));
  let renew = { Model.root = Sess.connect_exec ~rid:"rn" "renew" Wire.empty_params; included = [] } in
  check "B3 renew (a session operation sent as {root}): signed, named" (ok_named renew (Sess.rpc_env c renew));
  let nf = echo p ~rid:"b4" ~uri:"app/none" who in
  let r = Sess.rpc_env c nf in
  check "B4 a refusal after the boundary (404): signed, named"
    (ok_named nf r && (match r with Some e -> fst (Sess.answer_of e) = 404 | None -> false));
  let carried_bad = echo p ~rid:"b5" other in
  let r = Sess.rpc_env c carried_bad in
  check "B5 a structural 400 after the boundary (carried, no expires_at): signed, named"
    (ok_named carried_bad r && (match r with Some e -> Sess.answer_of e = (400, "invalid_request") | None -> false));
  let int_op = echo p ~rid:"b9" ~extra:[ (Cbor.Text "operation", Cbor.Uint 7L) ] who in
  let r = Sess.rpc_env c int_op in
  check "B9 an integer operation (every hash binds): a structural 400, signed, NAMED"
    (ok_named int_op r && (match r with Some e -> Sess.answer_of e = (400, "invalid_request") | None -> false));
  (* refusals AT or BEFORE the boundary: no request, signed, salvaged request_id *)
  let raw_rows =
    let frame = Wire.frame_of_envelope e1 in
    let c0 = Cbor.decode frame in
    let add_env_key c k = match c with Cbor.Map kvs -> Cbor.Map (kvs @ [ (k, Cbor.Uint 1L) ]) | _ -> c in
    let root_extra c =
      match c with
      | Cbor.Map kvs ->
          Cbor.Map (List.map (fun (k, v) -> if k = Cbor.Text "root" then (k, (match v with Cbor.Map r -> Cbor.Map (r @ [ (Cbor.Text "x", Cbor.Uint 1L) ]) | v -> v)) else (k, v)) kvs)
      | c -> c
    in
    let inc_extra c =
      match c with
      | Cbor.Map kvs ->
          Cbor.Map
            (List.map
               (fun (k, v) ->
                 if k = Cbor.Text "included" then
                   (k, match v with
                       | Cbor.Map ((ik, Cbor.Map ent) :: rest) -> Cbor.Map ((ik, Cbor.Map (ent @ [ (Cbor.Text "x", Cbor.Uint 1L) ])) :: rest)
                       | v -> v)
                 else (k, v))
               kvs)
      | c -> c
    in
    let root_only c = match c with Cbor.Map kvs -> Cbor.Map (List.filter (fun (k, _) -> k = Cbor.Text "root") kvs @ [ (Cbor.Text "included", Cbor.Map []) ]) | c -> c in
    let no_hash c =
      match c with
      | Cbor.Map kvs ->
          Cbor.Map (List.map (fun (k, v) -> if k = Cbor.Text "root" then (k, (match v with Cbor.Map r -> Cbor.Map (List.filter (fun (rk, _) -> rk <> Cbor.Text "content_hash") r) | v -> v)) else (k, v)) kvs)
      | c -> c
    in
    let root_hash h c =
      match c with
      | Cbor.Map kvs ->
          Cbor.Map (List.map (fun (k, v) -> if k = Cbor.Text "root" then (k, (match v with Cbor.Map r -> Cbor.Map (List.map (fun (rk, rv) -> if rk = Cbor.Text "content_hash" then (rk, Cbor.Bytes h) else (rk, rv)) r) | v -> v)) else (k, v)) kvs)
      | c -> c
    in
    [ ("W1 wire: a text key in the envelope map", Cbor.encode (add_env_key c0 (Cbor.Text "x")), "400 invalid_request");
      ("W1 wire: an integer key in the envelope map", Cbor.encode (add_env_key c0 (Cbor.Uint 9L)), "400 invalid_request");
      ("W2 wire: an extra key in the root entity", Cbor.encode (root_extra c0), "400 invalid_request");
      ("W3 wire: an extra key in an included entity", Cbor.encode (inc_extra c0), "400 invalid_request");
      ("W4 wire: R's root alone with included: {}", Cbor.encode (root_only c0), "400 invalid_request");
      ("H1 wire: F119 a root with no content_hash (never run)", Cbor.encode (no_hash c0), "400 invalid_request");
      ("H4 wire: 0x02 at 33 bytes", Cbor.encode (root_hash ("\x02" ^ String.make 32 'z') c0), "400 unsupported_content_hash_format");
      ("H5 wire: the format byte alone", Cbor.encode (root_hash "\x00" c0), "400 invalid_request");
      ("H7 wire: a root failing its hash", Cbor.encode (root_hash ("\x00" ^ String.make 32 'z') c0), "400 hash_mismatch");
      ("B6 wire: non-canonical (a non-minimal head)", M1_rx.splice (M1_rx.raw_enc c0) "\x62b2" "\x78\x02b2", "400 non_canonical_ecf") ]
  in
  List.iter
    (fun (name, payload, want) ->
      Sess.send_payload c payload;
      match Sess.next c with
      | `Env e ->
          row ~check (name ^ " [code]") (sc (Sess.answer_of e)) want;
          check (name ^ " ... no request, signed, the salvaged request_id kept")
            (named e = None && response_signed p e && Model.text_field e.Model.root "request_id" = Some "b2")
      | _ -> check (name ^ " -> a frame") false)
    raw_rows;
  check "B7 ANTECEDENT: the stream stayed synchronized; R itself is answered and named"
    (ok_named e1 (Sess.rpc_env c e1));
  Sess.close c;
  (* (a2): the transport ends mid-frame with our write side open *)
  let c = Sess.connect_as ~port ~expect:p.Peer.local_peer who in
  Session.send_data c.Sess.s "\x00\x00\x00\x64ab";
  (try Unix.shutdown c.Sess.s.Session.fd Unix.SHUTDOWN_SEND with _ -> ());
  (match Sess.next c with
   | `Env e ->
       row ~check "A1 (a2) EOF mid-frame: best-effort refusal" (sc (Sess.answer_of e)) "400 invalid_request";
       check "A1 ... signed, no request" (named e = None && response_signed p e)
   | _ -> check "A1 (a2) EOF mid-frame: best-effort refusal -> 400 invalid_request" false);
  Sess.close c;
  let c = Sess.connect_as ~port ~expect:p.Peer.local_peer who in
  Session.send_data c.Sess.s "\x00\x00\x00\x64ab";
  Session.send_close c.Sess.s;
  check "A2 a CLOSE off a frame boundary: the session ends with NO byte (§4.0)" (Sess.next c = `Gone);
  Sess.close c;
  (* 503 session_closing is named *)
  let i, r = Sess.pair () in
  let io = Transport.make_io ~peer:p r in
  io.Transport.closing <- true;
  let _ : Thread.t = Thread.create (fun () -> ignore (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
  let req = echo p ~rid:"cl" who in
  Session.write_frame i (Wire.frame_of_envelope req);
  (match Session.read_frame i with
   | `Frame f ->
       let e = Wire.envelope_of_frame f in
       row ~check "B8 503 session_closing" (sc (Sess.answer_of e)) "503 session_closing";
       check "B8 ... signed and named (it passed the boundary)" (response_signed p e && named e = Some (Model.envelope_name req))
   | _ -> check "B8 503 session_closing -> a frame" false);
  Session.close_transport i

(* ── T: the caller and the fold trigger ─────────────────────────────────────── *)

let t_rows ~check =
  let responder = Identity.of_seed (String.make 32 '\x6f') in
  let probe (answer : Model.envelope -> string) =
    let i, r = Sess.pair () in
    let io = Transport.make_io i in
    io.Transport.remote_of <- (fun () -> Some responder.Identity.peer_entity);
    let _ : Thread.t = Thread.create (fun () -> Transport.finish io (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
    let _ : Thread.t =
      Thread.create
        (fun () ->
          match Session.read_frame r with
          | `Frame f -> (try Session.write_frame r (answer (Wire.envelope_of_frame f)) with _ -> ())
          | _ -> ())
        ()
    in
    let req = echo (rd_peer ()) ~rid:(Peer.random_request_id ()) responder in
    let out = Transport.request ~deadline_s:0.6 io req in
    Session.close_transport i; Session.close_transport r;
    match out with `Reply _ -> "accepted" | `Timeout -> "discarded" | `Closed -> "closed" | `Not_admitted -> "not admitted"
  in
  let resp ?(rid : string option) (req : Model.envelope) =
    let rid = Option.value ~default:(Option.value ~default:"" (Model.text_field req.Model.root "request_id")) rid in
    { Model.root = Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params; included = [] }
  in
  let sign_named ?(by = responder) ?(name : string option) ?rid req =
    let base = resp ?rid req in
    let root =
      match name with
      | Some n -> with_fields base.Model.root [ (Cbor.Text "request", Cbor.Bytes n) ]
      | None -> base.Model.root
    in
    let sg = Identity.sign_entity by root in
    { Model.root; included = inc [ sg ] }
  in
  let fr env = Wire.frame_of_envelope env in
  (* T1 was "OFF arm: an unsigned, unnamed ecs response is heard" until the fold removed
     the switch (0.8.3.27 §3.3: discarded on every binding). Re-pointed, not deleted. *)
  row ~check "T1 an unsigned, unnamed ecs response is discarded (the fold: no off arm)"
    (probe (fun q -> fr (resp q))) "discarded";
  row ~check "T2 a signed response naming the envelope we sent is accepted"
    (probe (fun q -> fr (sign_named ~name:(Model.envelope_name q) q))) "accepted";
  row ~check "T3 a signed response with a WRONG request is discarded"
    (probe (fun q -> fr (sign_named ~name:("\x00" ^ String.make 32 'q') q))) "discarded";
  row ~check "T3 a signed response naming the ROOT hash (not the envelope) is discarded"
    (probe (fun q -> fr (sign_named ~name:q.Model.root.Model.hash q))) "discarded";
  row ~check "T4 a named response with a BAD signature (another key) is discarded"
    (probe (fun q -> fr (sign_named ~by:third ~name:(Model.envelope_name q) q))) "discarded";
  row ~check "T5 a signed response with no request ends nothing"
    (probe (fun q -> fr (sign_named q))) "discarded";
  row ~check "T6 a named but unsigned response is discarded"
    (probe (fun q -> fr { (resp q) with Model.root = with_fields (resp q).Model.root [ (Cbor.Text "request", Cbor.Bytes (Model.envelope_name q)) ] }))
    "discarded";
  row ~check "T7 a signed, named response under another request_id is discarded"
    (probe (fun q -> fr (sign_named ~rid:"other" ~name:(Model.envelope_name q) q))) "discarded";
  row ~check "T8 a response with an extra key in its wrapper is discarded"
    (probe (fun q ->
         match Cbor.decode (fr (sign_named ~name:(Model.envelope_name q) q)) with
         | Cbor.Map kvs -> Cbor.encode (Cbor.Map (kvs @ [ (Cbor.Text "x", Cbor.Uint 1L) ]))
         | _ -> ""))
    "discarded";
  (* T9 (the ON arm) is T1 now that the switch is gone: retired, not duplicated. *)
  let before = Atomic.get Transport.discarded_responses in
  ignore (probe (fun q -> fr (sign_named q)));
  check "T10 a discarded response is counted" (Atomic.get Transport.discarded_responses > before)

(* ── F: F108 ─────────────────────────────────────────────────────────────────── *)

let f_rows ~check =
  let p = rd_peer () in
  let sent conn =
    let got = ref "" in
    conn.Peer.outbound <- Some (fun (req : Model.envelope) -> got := Option.value ~default:"" (Model.text_field req.Model.root "request_id"); None);
    ignore
      (Peer.outbound_dispatch p conn ~uri:"system/validate/echo" ~operation:"echo" ~params:Wire.empty_params ~capability:None
         ~granter_peers:[] ~capability_signatures:[] ());
    !got
  in
  let a = sent (Peer.new_conn ()) and b = sent (Peer.new_conn ()) in
  let is_hex32 s = String.length s = 32 && String.for_all (fun ch -> (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) s in
  check "F1 an outbound request_id is 16 random bytes, hex" (is_hex32 a && is_hex32 b);
  check "F2 a resend on a NEW connection gets a new request_id" (a <> b);
  let conn = Peer.new_conn () in
  check "F3 ... and on the same connection too" (sent conn <> sent conn)

let draft7 ~check =
  n_rows ~check;
  e_rows ~check;
  w_h_rows ~check;
  o_c_rows ~check;
  b_rows ~check;
  t_rows ~check;
  f_rows ~check
