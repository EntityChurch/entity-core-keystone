(* K-32-1 (2026-10-18): M1 to amendment DRAFT 3,
   PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF (entity-core-protocol
   dev @ 31ee818, sha256 a2c03690...), Part D's D-10..D-14, over the vendored v0.8.3.28. One
   group per ruling; every row derived from the amendment's text and the vendored spec, never
   from the oracle.

     D10  a core `get` with no `resource` is checked on its prefix (the root) -> 403; a
          catch-all grant: absent == `targets: [""]` (same 200, same count)
     D11  a stated minimum is member types: `targets: []`, `request_id: ""` -> 400
          invalid_request, before the signature; the two empties untouched
     D12  inside D-4's hash-format cause, malformed wins whatever the order
     D13  a connect EXECUTE carrying author, capability, audience or expires_at -> 400 at
          §4.7 step 4, after 501 and 409; sent with none of the four (sender MUST)
     D14  resource admission canonicalizes `exclude` too: NEVER_MATCH -> 400 invalid_path,
          before 404 and 403

   PLANTS (each executed against the worktree, reverted; see the K-32-1 report):
     P-D10  drop the prefix check in tree_handler's absent arm   -> D10 rows
     P-D11  accept targets: [] and request_id: ""                -> D11 rows
     P-D12  the first failing hash in walk order decides         -> D12 rows
     P-D13  connect_structure_refusal judges author/capability   -> D13 receiver rows
     P-D13S Transport.check_outbound tests author/capability     -> D13 sender rows
     P-D14  resource_inadmissible admits targets only            -> D14 rows *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let row = M1_draft7.row
let sc = M1_draft7.sc
let with_fields = M1_draft7.with_fields
let echo = M1_draft7.echo
let other = M1_draft7.other
let exp_in = M1_draft7.exp_in
let once = M1_draft7.once

let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l)
let texts l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)
let resource ?exclude targets =
  [ (Cbor.Text "resource",
     m (("targets", texts targets) :: (match exclude with Some x -> [ ("exclude", texts x) ] | None -> []))) ]

let connect ?(rid = "c") ?(extra = []) op =
  { Model.root = with_fields (Sess.connect_exec ~rid op Wire.empty_params) extra; included = [] }

let fixture () =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x6a') in
  let conn = Sess.establish p who in
  let raw env = match Peer.dispatch p conn env with Some r -> r | None -> failwith "no answer" in
  let d env = Sess.answer_of (raw env) in
  (p, who, conn, raw, d)

(* A tree request by [who] under a token minted for it with [resources]. *)
let tree (p : Peer.t) ?(rid = "t") ?(uri = "system/tree") ?(op = "get") ?(ops = [ "*" ]) ~resources ?(extra = [])
    (who : Identity.t) =
  let cap, capsig =
    Peer.mint_token p ~grantee_hash:who.Identity.identity_hash
      ~grants:[ Peer.grant ~handlers:[ "*" ] ~operations:ops ~resources () ] ()
  in
  let exec =
    Wire.make_execute ~request_id:rid ~uri ~operation:op ~params:Wire.empty_params ~author:who.Identity.identity_hash
      ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let exec = with_fields exec extra in
  { Model.root = exec;
    included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; who.Identity.peer_entity; Identity.sign_entity who exec ] }

let count_of (env : Model.envelope) : int64 option =
  match Model.field env.Model.root "result" with
  | Some r -> ( try Model.uint_field (Model.of_cbor r) "count" with _ -> None)
  | None -> None

(* ── D10 ─────────────────────────────────────────────────────────────────── *)

let d10 ~check =
  let p, who, _, raw, d = fixture () in
  Store.bind p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/app/x") (Model.make ~typ:"test/d10" (Cbor.Map []));
  (* a narrowed caller: covers app/* only *)
  let narrow ?extra () = tree p ~resources:[ "app/*" ] ?extra who in
  row ~check "D10 ANTECEDENT: narrowed to app/*, targets [\"app/\"] -> 200" (sc (d (narrow ~extra:(resource [ "app/" ]) ()))) "200";
  row ~check "D10 ANTECEDENT: narrowed to app/*, targets [\"\"] (the root, named) -> 403 at dispatch"
    (sc (d (narrow ~extra:(resource [ "" ]) ()))) "403 capability_denied";
  row ~check "D10 narrowed to app/*, NO resource -> checked on its prefix (the root) -> 403"
    (sc (d (narrow ()))) "403 capability_denied";
  (* catch-all: the absent case equals targets [""] -- same status, same count *)
  let wide ?extra () = tree p ~resources:[ "*" ] ?extra who in
  let a = raw (wide ()) and n = raw (wide ~extra:(resource [ "" ]) ()) in
  row ~check "D10 catch-all, NO resource -> 200 (a grant covering the root named covers it absent)" (sc (Sess.answer_of a)) "200";
  row ~check "D10 catch-all, targets [\"\"] -> 200" (sc (Sess.answer_of n)) "200";
  check "D10 catch-all: absent and targets [\"\"] list the same count (CORE-RESOURCE-TWO-EMPTIES-1 arm (a))"
    (count_of a <> None && count_of a = count_of n);
  check "D10 ... and the count is not zero (the row is not vacuous)"
    (match count_of a with Some c -> Int64.compare c 0L > 0 | None -> false);
  (* with `resource` present nothing changes: a narrowed caller's listing of app/ still filters *)
  row ~check "D10 scope: put is untouched (no resource -> 400 path_required)"
    (sc (d (tree p ~op:"put" ~resources:[ "app/*" ] who))) "400 path_required"

(* ── D11 ─────────────────────────────────────────────────────────────────── *)

let d11 ~check =
  let p, who, _, raw, d = fixture () in
  let rt v = [ (Cbor.Text "resource", v) ] in
  row ~check "D11 ANTECEDENT: resource {targets: [\"app/x\"]} at echo -> 200" (sc (d (echo p ~extra:(resource [ "app/x" ]) who))) "200";
  row ~check "D11 resource {targets: []} -> 400 invalid_request (a stated minimum is member types)"
    (sc (d (echo p ~extra:(rt (m [ ("targets", Cbor.Array []) ])) who))) "400 invalid_request";
  row ~check "D11 resource {targets: []} with a capability for nothing -> 400 (before authority)"
    (sc (d (echo p ~ops:[ "nothing" ] ~extra:(rt (m [ ("targets", Cbor.Array []) ])) who))) "400 invalid_request";
  row ~check "D11 resource {targets: []} with a bad signature -> 400 (before the signature)"
    (sc (d (echo p ~bad:true ~extra:(rt (m [ ("targets", Cbor.Array []) ])) who))) "400 invalid_request";
  row ~check "D11 resource {targets: [], exclude: []} -> 400 invalid_request"
    (sc (d (echo p ~extra:(rt (m [ ("targets", Cbor.Array []); ("exclude", Cbor.Array []) ])) who))) "400 invalid_request";
  row ~check "D11 order guard: resource {exclude: []} (no targets key) -> 400 invalid_request"
    (sc (d (echo p ~extra:(rt (m [ ("exclude", Cbor.Array []) ])) who))) "400 invalid_request";
  row ~check "D11 the two empties untouched: tree get targets [P], exclude [P] -> 400 path_required"
    (sc (d (tree p ~resources:[ "*" ] ~extra:(resource ~exclude:[ "app/x" ] [ "app/x" ]) who))) "400 path_required";
  let no_id = [ (Cbor.Text "request_id", Cbor.Text "") ] in
  let empty_rid = echo p ~extra:no_id who in
  let r = raw empty_rid in
  row ~check "D11 request_id \"\" -> 400 invalid_request" (sc (Sess.answer_of r)) "400 invalid_request";
  check "D11 ... and the refusal carries request_id \"\" (D-8's value: nothing else was read)"
    (Model.field r.Model.root "request_id" = Some (Cbor.Text ""));
  row ~check "D11 request_id \"\" with a bad signature -> 400 (before the signature)"
    (sc (d (echo p ~extra:no_id ~bad:true who))) "400 invalid_request";
  row ~check "D11 request_id \"\" on a connect EXECUTE (renew) -> 400 (member types, step 1a)"
    (sc (d (connect ~rid:"" "renew"))) "400 invalid_request";
  row ~check "D11 ANTECEDENT: request_id \"x\" on renew -> 200" (sc (d (connect ~rid:"x" "renew"))) "200"

(* ── D12 ─────────────────────────────────────────────────────────────────── *)

let d12 ~check =
  let good = Model.make ~typ:"test/d12" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 12L) ]) in
  let root ?hash () =
    let r = Wire.make_execute ~request_id:"d12" ~uri:"system/validate/echo" ~operation:"echo" ~params:Wire.empty_params
        ~author:other.Identity.identity_hash () in
    match hash with
    | None -> Model.to_cbor r
    | Some h ->
        (match Model.to_cbor r with
         | Cbor.Map kvs -> Cbor.Map (List.map (function (Cbor.Text "content_hash", _) -> (Cbor.Text "content_hash", Cbor.Bytes h) | kv -> kv) kvs)
         | c -> c)
  in
  let refusal ?hash inc =
    let payload =
      Cbor.encode
        (Cbor.Map ((Cbor.Text "root", root ?hash ()) :: (if inc = [] then [] else [ (Cbor.Text "included", Cbor.Map inc) ])))
    in
    match Wire.envelope_of_frame payload with
    | _ -> "admitted"
    | exception e -> let st, code = Wire.pre_admission_refusal e in Printf.sprintf "%d %s" st code
  in
  (* ECF key order is encoded length first: a SHORT key sorts before a long one *)
  let uns_short = "\x01" ^ String.make 10 '\x11'      (* unsupported format, 11 bytes *)
  and uns_long = "\x01" ^ String.make 48 '\x11'       (* unsupported format, 49 bytes *)
  and bad_short = "\x00" ^ String.make 5 '\x22'       (* supported format, wrong width, 6 bytes *)
  and bad_mid = "\x00" ^ String.make 31 '\x22'        (* supported format, wrong width, 32 bytes *)
  and undecodable = "\x80" in                          (* a truncated varint *)
  let e = Model.to_cbor good in
  row ~check "D12 ANTECEDENT: an unsupported-format key alone -> unsupported_content_hash_format"
    (refusal [ (Cbor.Bytes uns_short, e) ]) "400 unsupported_content_hash_format";
  row ~check "D12 ANTECEDENT: a wrong-width key alone -> invalid_request" (refusal [ (Cbor.Bytes bad_mid, e) ]) "400 invalid_request";
  row ~check "D12 unsupported sorting FIRST + malformed -> invalid_request"
    (refusal [ (Cbor.Bytes uns_short, e); (Cbor.Bytes bad_mid, e) ]) "400 invalid_request";
  row ~check "D12 malformed sorting FIRST + unsupported -> invalid_request"
    (refusal [ (Cbor.Bytes bad_short, e); (Cbor.Bytes uns_long, e) ]) "400 invalid_request";
  row ~check "D12 an undecodable key + unsupported sorting first -> invalid_request"
    (refusal [ (Cbor.Bytes undecodable, e); (Cbor.Bytes uns_short, e) ]) "400 invalid_request";
  row ~check "D12 the ROOT's content_hash unsupported (walked first) + a malformed included key -> invalid_request"
    (refusal ~hash:uns_long [ (Cbor.Bytes bad_mid, e) ]) "400 invalid_request";
  row ~check "D12 an unsupported format at the WRONG width counts as unsupported (two of them) -> unsupported"
    (refusal [ (Cbor.Bytes uns_short, e); (Cbor.Bytes uns_long, e) ]) "400 unsupported_content_hash_format";
  (* the order does not move it: 16 runs each way, as the row is driven *)
  let stable =
    List.for_all
      (fun _ ->
        refusal [ (Cbor.Bytes uns_short, e); (Cbor.Bytes bad_mid, e) ] = "400 invalid_request"
        && refusal [ (Cbor.Bytes bad_short, e); (Cbor.Bytes uns_long, e) ] = "400 invalid_request")
      (List.init 16 Fun.id)
  in
  check "D12 both orders x16 -> invalid_request every run" stable

(* ── D13 ─────────────────────────────────────────────────────────────────── *)

let d13 ~check =
  let p, who, conn, _, d = fixture () in
  let audience = [ (Cbor.Text "audience", Cbor.Text p.Peer.local_peer) ] in
  let author = [ (Cbor.Text "author", Cbor.Bytes who.Identity.identity_hash) ] in
  row ~check "D13 ANTECEDENT: a bare renew -> 200" (sc (d (connect "renew"))) "200";
  row ~check "D13 renew + audience alone -> 400 invalid_request" (sc (d (connect ~extra:audience "renew"))) "400 invalid_request";
  row ~check "D13 renew + expires_at alone -> 400 invalid_request" (sc (d (connect ~extra:(exp_in 60_000L) "renew")))
    "400 invalid_request";
  row ~check "D13 renew + an EXPIRED expires_at alone -> 400 invalid_request (not 403: nobody signed it)"
    (sc (d (connect ~extra:[ (Cbor.Text "expires_at", Cbor.Uint 1L) ] "renew"))) "400 invalid_request";
  row ~check "D13 renew + audience + expires_at -> 400" (sc (d (connect ~extra:(audience @ exp_in 60_000L) "renew")))
    "400 invalid_request";
  row ~check "D13 an unimplemented connect op + audience -> 501 (step 2 first)" (sc (d (connect ~extra:audience "ping")))
    "501 unsupported_operation";
  row ~check "D13 an unimplemented connect op + expires_at -> 501" (sc (d (connect ~extra:(exp_in 60_000L) "ping")))
    "501 unsupported_operation";
  row ~check "D13 order guard: once + author + expires_at on an unimplemented op -> 501"
    (sc (d (connect ~extra:(once @ author @ exp_in 60_000L) "ping"))) "501 unsupported_operation";
  let params = Sess.auth_params who in
  let auth_on c extra =
    { Model.root = with_fields (Sess.connect_exec "authenticate" params) extra;
      included = Sess.proof_inc ~channel:c.Peer.channel who ~declared:params ~binding:c.Peer.binding }
  in
  row ~check "D13 a second authenticate + audience -> 409 (step 3 first)" (sc (d (auth_on conn audience)))
    "409 connection_already_established";
  row ~check "D13 order guard: a second authenticate + once + author + expires_at -> 409"
    (sc (d (auth_on conn (once @ author @ exp_in 60_000L)))) "409 connection_already_established";
  let c0 = Peer.new_conn () in
  let o = Peer.dispatch p c0 (auth_on c0 (exp_in 60_000L)) in
  row ~check "D13 an authenticate carrying expires_at (not established) -> 400"
    (sc (match o with Some r -> Sess.answer_of r | None -> (-1, "NONE"))) "400 invalid_request";
  check "D13 ... and it did not establish" (not c0.Peer.established);
  let c1 = Peer.new_conn () in
  let o = Peer.dispatch p c1 (auth_on c1 [ (Cbor.Text "audience", Cbor.Text p.Peer.local_peer) ]) in
  row ~check "D13 an authenticate carrying audience (not established) -> 400"
    (sc (match o with Some r -> Sess.answer_of r | None -> (-1, "NONE"))) "400 invalid_request";
  (* the sender's half: the general execute path and the one send point *)
  let sent = ref [] in
  let c = Peer.new_conn () in
  c.Peer.remote_peer_id <- Some other.Identity.peer_id;
  c.Peer.outbound <- Some (fun env -> sent := env :: !sent; None);
  (match
     Peer.outbound_dispatch p c ~uri:"system/protocol/connect" ~operation:"renew" ~params:Wire.empty_params
       ~capability:None ~granter_peers:[] ~capability_signatures:[] ()
   with _ -> () | exception _ -> ());
  check "D13 sender: outbound_dispatch sends a connect EXECUTE with none of author, capability, audience, expires_at"
    (match !sent with
     | [ env ] -> List.for_all (fun k -> Model.field env.Model.root k = None) [ "author"; "capability"; "audience"; "expires_at" ]
     | _ -> false);
  let io = Transport.make_io (fst (Sess.pair ())) in
  let refuses extra =
    let env = connect ~rid:"s13" ~extra "renew" in
    match Transport.request ~deadline_s:0.1 io env with _ -> false | exception Invalid_argument _ -> true
  in
  check "D13 sender: Transport.request refuses a connect EXECUTE carrying audience" (refuses audience);
  check "D13 sender: Transport.request refuses a connect EXECUTE carrying expires_at" (refuses (exp_in 60_000L))

(* ── D14 ─────────────────────────────────────────────────────────────────── *)

let d14 ~check =
  let p, who, _, _, d = fixture () in
  row ~check "D14 ANTECEDENT: tree get, targets [\"app/\"], a well-formed exclude -> 200"
    (sc (d (tree p ~resources:[ "*" ] ~extra:(resource ~exclude:[ "app/x" ] [ "app/" ]) who))) "200";
  List.iter
    (fun x ->
      row ~check (Printf.sprintf "D14 tree get, exclude [%S] -> 400 invalid_path" x)
        (sc (d (tree p ~resources:[ "*" ] ~extra:(resource ~exclude:[ x ] [ "app/" ]) who))) "400 invalid_path")
    [ "../system/tree"; "./x"; "*/x" ];
  row ~check "D14 tree get, the target itself excluded by an unmatchable exclude -> invalid_path, not path_required"
    (sc (d (tree p ~resources:[ "*" ] ~extra:(resource ~exclude:[ "../system/tree" ] [ "app/x" ]) who))) "400 invalid_path";
  row ~check "D14 an unmatchable SECOND exclude entry is refused too"
    (sc (d (echo p ~extra:(resource ~exclude:[ "app/y"; "../z" ] [ "app/x" ]) who))) "400 invalid_path";
  row ~check "D14 ANTECEDENT: a capability for nothing, admissible exclude -> 403"
    (sc (d (echo p ~ops:[ "nothing" ] ~extra:(resource ~exclude:[ "app/y" ] [ "app/x" ]) who))) "403 capability_denied";
  row ~check "D14 a capability for nothing, exclude ../system/tree -> 400 invalid_path (before 403)"
    (sc (d (echo p ~ops:[ "nothing" ] ~extra:(resource ~exclude:[ "../system/tree" ] [ "app/x" ]) who))) "400 invalid_path";
  row ~check "D14 a path with no handler, exclude ../system/tree -> 400 invalid_path (before 404)"
    (sc (d (echo p ~uri:"app/nothing" ~extra:(resource ~exclude:[ "../system/tree" ] [ "app/x" ]) who))) "400 invalid_path";
  row ~check "D14 after the signature: a bad signature with an unmatchable exclude -> 401"
    (sc (d (echo p ~bad:true ~extra:(resource ~exclude:[ "../system/tree" ] [ "app/x" ]) who))) "401 authentication_failed";
  check "D14 the in-predicate layer stays: check_resource_scope reads an unmatchable GRANT exclude as covering everything"
    (not
       (Capability.check_resource_scope ~local_peer:p.Peer.local_peer ~granter_peer:p.Peer.local_peer
          (m [ ("targets", texts [ "app/x" ]) ])
          { Capability.incl = [ "*" ]; excl = [ "*/x" ] }))

let amend3 ~check =
  d10 ~check;
  d11 ~check;
  d12 ~check;
  d13 ~check;
  d14 ~check
