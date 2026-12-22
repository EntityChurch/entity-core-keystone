(* K-31-1 (2026-10-18): M1 to amendment DRAFT 2,
   PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF (entity-core-protocol
   dev @ 2afb584), over the vendored v0.8.3.28. One group per ruling; every row derived
   from the amendment's text and the vendored spec, never from the oracle.

     F128  resource admission (400 invalid_path) after the chain, before handler resolution
     D1    member types on a connect EXECUTE (step 1a); before establishment
     D2    member types through every declared type; `params` binds; never a 500
     D4    receive-boundary causes, cause-major (key order does not decide the code)
     D5    any verifying author signature suffices (find_signature_by_signer)
     D6    a connect EXECUTE carrying author or capability -> 400; sent bare (sender MUST)
     D7    once: true on a connect operation judged at §4.7 step 4
     D8    a refusal that read no request_id carries ""; the sender never writes ""
     D9    core member types judges only §3.2's members
     F135  a zero-hash leaf grantee -> 401
     PB    Part B: a compiled handler's grant scope empty iff requested+internal empty
     ZT    a zero authenticate grant.token -> 400 invalid_request (§3.9)

   PLANTS (each executed against the worktree, reverted; see the K-31-1 report):
     P-F128 drop [resource_inadmissible]              -> F128 rows
     P-D1   member types after the connect branch     -> D1 "second authenticate" row
     P-D2   structured members typed as maps only     -> D2 rows
     P-D2S  drop the Bad_entity -> 400 mapping        -> D2 "never a 500" row
     P-D4   the per-entry boundary walk               -> D4 "not-entity sorting last" row
     P-D5   the first signature over the target       -> D5 rows
     P-D6   drop the author/capability arm            -> D6 receiver rows
     P-D6S  outbound_dispatch authors connect         -> D6 sender rows
     P-D7   once judged ahead of the operation        -> D7 "unimplemented" row
     P-D8S  drop Transport.check_outbound's id test   -> D8 sender row
     P-D9   deliver_token left untyped (the pre--C Am. 9
            reading)                                  -> D9 deliver_token rows (2), m1_fold D2b row 66 (1); measured 2026-12-14
     P-ZH   well_formed_hash accepts the zero hash    -> F135 and ZT rows
     P-PB2  an absent grant dispatched for EVERY compiled handler (0.8.3.28's
            wide item 1)                              -> PB "absent" row, R-d rows 1, 4 *)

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
let third = M1_draft7.third
let exp_in = M1_draft7.exp_in
let once = M1_draft7.once

let all_grant () = [ Peer.grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] () ]

let connect ?(rid = "c") ?(extra = []) op =
  { Model.root = with_fields (Sess.connect_exec ~rid op Wire.empty_params) extra; included = [] }

let fixture () =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x5a') in
  let conn = Sess.establish p who in
  let d ?(c = conn) env = match Peer.dispatch p c env with Some r -> Sess.answer_of r | None -> (-1, "NONE") in
  (p, who, conn, d)

(* ── F128 ────────────────────────────────────────────────────────────────── *)

let f128 ~check =
  let p, who, _, d = fixture () in
  let res t = [ (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text t ]) ]) ] in
  row ~check "F128 ANTECEDENT: an admissible target at echo" (sc (d (echo p ~extra:(res "app/x") who))) "200";
  List.iter
    (fun t ->
      row ~check (Printf.sprintf "F128 target %S under an all-grant -> resource admission" t)
        (sc (d (echo p ~extra:(res t) who))) "400 invalid_path")
    [ "../system/tree"; "./x"; "*/x" ];
  row ~check "F128 target ../system/tree with a capability for nothing here -> still invalid_path (not 403)"
    (sc (d (echo p ~ops:[ "nothing" ] ~extra:(res "../system/tree") who))) "400 invalid_path";
  row ~check "F128 ANTECEDENT: the same capability, admissible target -> scope"
    (sc (d (echo p ~ops:[ "nothing" ] ~extra:(res "app/x") who))) "403 capability_denied";
  row ~check "F128 ANTECEDENT: a path with no handler -> 404"
    (sc (d (echo p ~uri:"app/nothing" ~extra:(res "app/x") who))) "404 handler_not_found";
  row ~check "F128 target ../system/tree at a path with no handler -> invalid_path (not 404)"
    (sc (d (echo p ~uri:"app/nothing" ~extra:(res "../system/tree") who))) "400 invalid_path";
  row ~check "F128 an inadmissible SECOND target is refused too"
    (sc (d (echo p ~extra:[ (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text "app/x"; Cbor.Text "../y" ]) ]) ] who)))
    "400 invalid_path";
  row ~check "F128 after the signature: a bad signature with an inadmissible target is 401"
    (sc (d (echo p ~bad:true ~extra:(res "../system/tree") who))) "401 authentication_failed"

(* ── D1 ──────────────────────────────────────────────────────────────────── *)

let d1 ~check =
  let p, who, conn, d = fixture () in
  let auth_with extra =
    let params = Sess.auth_params who in
    { Model.root = with_fields (Sess.connect_exec "authenticate" params) extra;
      included = Sess.proof_inc ~channel:conn.Peer.channel who ~declared:params ~binding:conn.Peer.binding }
  in
  row ~check "D1 ANTECEDENT: a second authenticate -> 409" (sc (d (auth_with []))) "409 connection_already_established";
  row ~check "D1 a second authenticate with a mistyped audience -> member types (step 1a) before state"
    (sc (d (auth_with [ (Cbor.Text "audience", Cbor.Uint 5L) ]))) "400 invalid_request";
  (* 0.8.3.40: `once` is no longer a member, so `once: 5` is not typed; the state step
     answers. BEFORE (until 2026-12-01): 400 invalid_request (member types). *)
  row ~check "D1 a second authenticate with once: 5 -> an unknown member, the state step (0.8.3.40)" (sc (d (auth_with [ (Cbor.Text "once", Cbor.Uint 5L) ])))
    "409 connection_already_established";
  row ~check "D1 an unimplemented connect operation with a mistyped member -> member types before 501"
    (sc (d (connect ~extra:[ (Cbor.Text "bounds", Cbor.Text "b") ] "ping"))) "400 invalid_request";
  (* before establishment, over the wire *)
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let sp, port = Sess.serve ~seed:(String.make 32 '\x5b') ~conformance:true () in
  let c = Sess.connect ~port ~expect:sp.Peer.local_peer in
  let params = Sess.auth_params who in
  let env =
    { Model.root = with_fields (Sess.connect_exec "authenticate" params) [ (Cbor.Text "audience", Cbor.Uint 5L) ];
      included = Sess.proof_inc ~channel:(Session.channel c.Sess.s) who ~declared:params ~binding:(Session.binding c.Sess.s) }
  in
  row ~check "D1 wire: an authenticate (by uri and operation) refused at member types -> 400 invalid_request"
    (sc (Sess.rpc c env)) "400 invalid_request";
  check "D1 wire ... and the session ends" (match Sess.next c with `Env _ -> false | `Close | `Gone -> true);
  Sess.close c;
  let c = Sess.connect ~port ~expect:sp.Peer.local_peer in
  let env =
    { Model.root = with_fields (Sess.connect_exec "authenticate" params) [ (Cbor.Text "operation", Cbor.Uint 1L) ];
      included = Sess.proof_inc ~channel:(Session.channel c.Sess.s) who ~declared:params ~binding:(Session.binding c.Sess.s) }
  in
  row ~check "D1 wire: an operation that is not text is not an authenticate -> the session ends, no frame"
    (sc (Sess.rpc c env)) "-1 NO FRAME";
  Sess.close c

(* ── D2 ──────────────────────────────────────────────────────────────────── *)

let d2 ~check =
  let p, who, _, d = fixture () in
  let mt k v = sc (d (echo p ~extra:[ (Cbor.Text k, v) ] who)) in
  let good = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ]) in
  let lie = match Model.to_cbor good with
    | Cbor.Map kvs -> Cbor.Map (List.map (function (Cbor.Text "content_hash", _) -> (Cbor.Text "content_hash", Cbor.Bytes ("\x00" ^ String.make 32 '\x44')) | kv -> kv) kvs)
    | c -> c
  in
  let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l) in
  row ~check "D2 ANTECEDENT: params a bound entity" (mt "params" (Model.to_cbor good)) "200";
  row ~check "D2 params = {} -> 400 invalid_request (never 500)" (mt "params" (Cbor.Map [])) "400 invalid_request";
  row ~check "D2 params with a false content hash -> 400 invalid_request (never 500)" (mt "params" lie) "400 invalid_request";
  row ~check "D2 params with no content_hash -> 400"
    (mt "params" (m [ ("type", Cbor.Text "primitive/any"); ("data", Cbor.Map []) ])) "400 invalid_request";
  row ~check "D2 ANTECEDENT: resource {targets: [path]}" (mt "resource" (m [ ("targets", Cbor.Array [ Cbor.Text "app/x" ]) ])) "200";
  List.iter
    (fun (name, v) -> row ~check ("D2 resource " ^ name ^ " -> 400 invalid_request") (mt "resource" v) "400 invalid_request")
    [ ("{targets: 5}", m [ ("targets", Cbor.Uint 5L) ]); ("{targets: [5]}", m [ ("targets", Cbor.Array [ Cbor.Uint 5L ]) ]);
      ("{} (targets absent)", Cbor.Map []); ("{targets: [p], exclude: \"x\"}", m [ ("targets", Cbor.Array [ Cbor.Text "a" ]); ("exclude", Cbor.Text "x") ]);
      ("{targets: [p], exclude: [7]}", m [ ("targets", Cbor.Array [ Cbor.Text "a" ]); ("exclude", Cbor.Array [ Cbor.Uint 7L ]) ]) ];
  row ~check "D2 ANTECEDENT: bounds well typed" (mt "bounds" (m [ ("ttl", Cbor.Uint 5L); ("chain_id", Cbor.Text "c") ])) "200";
  List.iter
    (fun (name, v) -> row ~check ("D2 bounds " ^ name ^ " -> 400 invalid_request") (mt "bounds" v) "400 invalid_request")
    [ ("{ttl: \"x\"}", m [ ("ttl", Cbor.Text "x") ]); ("{chain_id: 1}", m [ ("chain_id", Cbor.Uint 1L) ]);
      ("{visited: [1]}", m [ ("visited", Cbor.Array [ Cbor.Uint 1L ]) ]) ];
  row ~check "D2 ANTECEDENT: deliver_to {uri}" (mt "deliver_to" (m [ ("uri", Cbor.Text "app/inbox") ])) "200";
  List.iter
    (fun (name, v) -> row ~check ("D2 deliver_to " ^ name ^ " -> 400 invalid_request") (mt "deliver_to" v) "400 invalid_request")
    [ ("{} (uri absent)", Cbor.Map []); ("{uri: 5}", m [ ("uri", Cbor.Uint 5L) ]);
      ("{uri, operation: 1}", m [ ("uri", Cbor.Text "a"); ("operation", Cbor.Uint 1L) ]) ];
  row ~check "D2 typing a path is string-ness only: an invalid uri path stays the address gate's"
    (sc (d (echo p ~uri:"/foo/app/x" who))) "400 invalid_path";
  row ~check "D2 params mistyped AND a bad signature -> member types first"
    (sc (d (echo p ~bad:true ~extra:[ (Cbor.Text "params", Cbor.Map []) ] who))) "400 invalid_request";
  (* a caller's entity read below member types (a params.data member a handler reads as an
     entity) is the caller's fault: 400, never 500 *)
  let cap, capsig = Peer.mint_token p ~grantee_hash:who.Identity.identity_hash ~grants:(all_grant ()) () in
  let exec =
    Wire.make_execute ~request_id:"d2s" ~uri:"system/validate/dispatch-outbound" ~operation:"dispatch"
      ~params:
        (Model.make ~typ:"primitive/any"
           (m [ ("target", Cbor.Text "system/validate/echo"); ("operation", Cbor.Text "echo"); ("reentry_capability", Cbor.Map []) ]))
      ~author:who.Identity.identity_hash ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  (* Re-pointed 2026-12-01 (-41-B G7): the chain's granter (this peer's system/peer) is
     carried -- identities are read from `included` only. Count unchanged. *)
  let env = { Model.root = exec; included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; who.Identity.peer_entity; Identity.sign_entity who exec ] } in
  row ~check "D2 a params.data member read as an entity that is not one -> 400, never 500" (sc (d env)) "400 invalid_request"

(* ── D4 ──────────────────────────────────────────────────────────────────── *)

let d4 ~check =
  let root = Wire.make_execute ~request_id:"d4" ~uri:"system/validate/echo" ~operation:"echo" ~params:Wire.empty_params
      ~author:other.Identity.identity_hash () in
  let good = Model.make ~typ:"test/d4" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 4L) ]) in
  let not_entity =
    Cbor.Map [ (Cbor.Text "type", Cbor.Text ""); (Cbor.Text "data", Cbor.Map []); (Cbor.Text "content_hash", Cbor.Bytes ("\x00" ^ String.make 32 '\x09')) ]
  in
  let lo = "\x00" ^ String.make 32 '\x01' and hi = "\x00" ^ String.make 32 '\xfe' in
  let refusal inc =
    let payload = Cbor.encode (Cbor.Map [ (Cbor.Text "root", Model.to_cbor root); (Cbor.Text "included", Cbor.Map inc) ]) in
    match Wire.envelope_of_frame payload with
    | _ -> "admitted"
    | exception e -> let st, code = Wire.pre_admission_refusal e in Printf.sprintf "%d %s" st code
  in
  row ~check "D4 ANTECEDENT: a mis-keyed entry alone -> hash_mismatch" (refusal [ (Cbor.Bytes lo, Model.to_cbor good) ]) "400 hash_mismatch";
  row ~check "D4 ANTECEDENT: a not-entity entry alone -> invalid_request" (refusal [ (Cbor.Bytes lo, not_entity) ]) "400 invalid_request";
  row ~check "D4 not-entity sorting FIRST + a mis-keyed entry -> invalid_request (cause-major)"
    (refusal [ (Cbor.Bytes lo, not_entity); (Cbor.Bytes hi, Model.to_cbor good) ]) "400 invalid_request";
  row ~check "D4 not-entity sorting LAST + a mis-keyed entry -> invalid_request (cause-major)"
    (refusal [ (Cbor.Bytes lo, Model.to_cbor good); (Cbor.Bytes hi, not_entity) ]) "400 invalid_request";
  row ~check "D4 a bad hash FORMAT sorting last + a mis-keyed entry -> the format's code (before binding)"
    (refusal [ (Cbor.Bytes lo, Model.to_cbor good); (Cbor.Bytes ("\x00" ^ String.make 31 '\xfe'), Model.to_cbor good) ])
    "400 invalid_request"

(* ── D5 ──────────────────────────────────────────────────────────────────── *)

let d5 ~check =
  let p, who, _, d = fixture () in
  let honest = echo p ~rid:"d5" who in
  let root = honest.Model.root in
  let forged_author = sign_as third who.Identity.peer_entity root in   (* signer = author, bytes wrong *)
  let by_other = Identity.sign_entity other root in                    (* a valid signature by someone else *)
  let first extra = { honest with Model.included = inc extra @ honest.Model.included } in
  row ~check "D5 ANTECEDENT: the honest request" (sc (d honest)) "200";
  row ~check "D5 an author-forged signature listed FIRST, beside the author's valid one -> 200"
    (sc (d (first [ forged_author ]))) "200";
  row ~check "D5 another signer's valid signature listed FIRST -> 200" (sc (d (first [ by_other ]))) "200";
  row ~check "D5 ... both, listed first -> 200" (sc (d (first [ by_other; forged_author ]))) "200";
  row ~check "D5 an author-forged signature listed LAST -> 200"
    (sc (d { honest with Model.included = honest.Model.included @ inc [ forged_author ] })) "200";
  let without_valid =
    { honest with Model.included = List.filter (fun (_, (e : Model.entity)) -> not (String.equal e.Model.typ "system/signature")) honest.Model.included @ inc [ forged_author; by_other ] }
  in
  row ~check "D5 no verifying signature by the author (forged + another's only) -> 401" (sc (d without_valid))
    "401 authentication_failed"

(* ── D6 ──────────────────────────────────────────────────────────────────── *)

let d6 ~check =
  let p, who, _, d = fixture () in
  let author = [ (Cbor.Text "author", Cbor.Bytes who.Identity.identity_hash) ] in
  let capability = [ (Cbor.Text "capability", Cbor.Bytes ("\x00" ^ String.make 32 '\x31')) ] in
  row ~check "D6 ANTECEDENT: a bare renew" (sc (d (connect "renew"))) "200";
  row ~check "D6 renew + author -> 400 invalid_request" (sc (d (connect ~extra:author "renew"))) "400 invalid_request";
  row ~check "D6 renew + capability -> 400 invalid_request" (sc (d (connect ~extra:capability "renew"))) "400 invalid_request";
  let full = connect ~extra:(author @ [ (Cbor.Text "audience", Cbor.Text p.Peer.local_peer) ] @ exp_in 60_000L) "renew" in
  let full = { full with Model.included = inc [ who.Identity.peer_entity; Identity.sign_entity who full.Model.root ] } in
  row ~check "D6 renew + author, audience, expires_at and a valid signature -> 400" (sc (d full)) "400 invalid_request";
  row ~check "D6 renew + capability and author -> 400" (sc (d (connect ~extra:(author @ capability) "renew"))) "400 invalid_request";
  row ~check "D6 an unimplemented connect op + author -> operation first (501)" (sc (d (connect ~extra:author "ping")))
    "501 unsupported_operation";
  let params = Sess.auth_params who in
  let c0 = Peer.new_conn () in
  let a0 =
    { Model.root = with_fields (Sess.connect_exec "authenticate" params) author;
      included = Sess.proof_inc ~channel:c0.Peer.channel who ~declared:params ~binding:c0.Peer.binding }
  in
  row ~check "D6 an authenticate carrying author (not established) -> 400" (sc (d ~c:c0 a0)) "400 invalid_request";
  check "D6 ... and it did not establish" (not c0.Peer.established);
  (* the sender's half: the general execute path sends a connect EXECUTE bare *)
  let sent = ref [] in
  let c = Peer.new_conn () in
  c.Peer.remote_peer_id <- Some other.Identity.peer_id;
  c.Peer.outbound <- Some (fun env -> sent := env :: !sent; None);
  let bare uri =
    sent := [];
    (match
       Peer.outbound_dispatch p c ~uri ~operation:"renew" ~params:Wire.empty_params
         ~capability:(Some (fst (Peer.mint_token p ~grantee_hash:who.Identity.identity_hash ~grants:(all_grant ()) ())))
         ~granter_peers:[] ~capability_signatures:[] ()
     with
     | _ -> ()
     | exception _ -> ());
    match !sent with
    | [ env ] ->
        Model.field env.Model.root "author" = None && Model.field env.Model.root "capability" = None
        && Model.field env.Model.root "audience" = None && env.Model.included = []
    | _ -> false
  in
  check "D6 sender: outbound_dispatch to system/protocol/connect sends {root}, no author/capability" (bare "system/protocol/connect");
  check "D6 sender: ... to /{peer}/system/protocol/connect too" (bare ("/" ^ other.Identity.peer_id ^ "/system/protocol/connect"));
  check "D6 sender: ... to entity://{peer}/system/protocol/connect too"
    (bare ("entity://" ^ other.Identity.peer_id ^ "/system/protocol/connect"));
  check "D6 sender: Wire.make_execute refuses to author a connect EXECUTE"
    (match Wire.make_execute ~request_id:"x" ~uri:"system/protocol/connect" ~operation:"renew" ~params:Wire.empty_params
             ~author:who.Identity.identity_hash ()
     with _ -> false | exception Invalid_argument _ -> true);
  let io = Transport.make_io (fst (Sess.pair ())) in
  let authored = { Model.root = with_fields (Sess.connect_exec ~rid:"r1" "renew" Wire.empty_params) author; included = [] } in
  check "D6 sender: Transport.request refuses an authored connect EXECUTE before writing"
    (match Transport.request ~deadline_s:0.1 io authored with _ -> false | exception Invalid_argument _ -> true)

(* ── D7 ──────────────────────────────────────────────────────────────────── *)

let d7 ~check =
  let p, who, conn, d = fixture () in
  ignore p;
  row ~check "D7 once: true on an unimplemented connect operation -> 501 unsupported_operation"
    (sc (d (connect ~extra:once "ping"))) "501 unsupported_operation";
  let params = Sess.auth_params who in
  let a =
    { Model.root = with_fields (Sess.connect_exec "authenticate" params) once;
      included = Sess.proof_inc ~channel:conn.Peer.channel who ~declared:params ~binding:conn.Peer.binding }
  in
  row ~check "D7 once: true on a second authenticate -> 409" (sc (d a)) "409 connection_already_established";
  (* 0.8.3.40 (`once` leaves the core): D-7 is withdrawn. `once` is an unknown member in
     every shape (§2.10); §4.7 step 4 no longer refuses it and member types no longer type
     it. Re-derived, count unchanged. BEFORE (until 2026-12-01): once: true on renew 400,
     once: 5 on renew 400 and on ping 400 (member types before 501). *)
  row ~check "D7 once: true on renew -> served (0.8.3.40)" (sc (d (connect ~extra:once "renew"))) "200";
  row ~check "D7 once: true + expires_at on renew -> expires_at's 400 (D-13)" (sc (d (connect ~extra:(once @ exp_in 60_000L) "renew")))
    "400 invalid_request";
  row ~check "D7 once: 5 on renew -> an unknown member, served (0.8.3.40)" (sc (d (connect ~extra:[ (Cbor.Text "once", Cbor.Uint 5L) ] "renew")))
    "200";
  row ~check "D7 once: 5 on an unimplemented op -> operation-existence 501 (0.8.3.40)"
    (sc (d (connect ~extra:[ (Cbor.Text "once", Cbor.Uint 5L) ] "ping"))) "501 unsupported_operation";
  row ~check "D7 once: false on renew -> absent -> 200" (sc (d (connect ~extra:[ (Cbor.Text "once", Cbor.Bool false) ] "renew"))) "200"

(* ── D8 ──────────────────────────────────────────────────────────────────── *)

let d8 ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let sp, port = Sess.serve ~seed:(String.make 32 '\x5c') ~conformance:true () in
  let who = Identity.of_seed (String.make 32 '\x5a') in
  let c = Sess.connect_as ~port ~expect:sp.Peer.local_peer who in
  let root =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "request_id", Cbor.Uint 7L); (Cbor.Text "uri", Cbor.Text "system/validate/echo");
           (Cbor.Text "operation", Cbor.Text "echo"); (Cbor.Text "params", Model.to_cbor Wire.empty_params) ])
  in
  let good = Model.make ~typ:"test/d8" (Cbor.Map []) in
  let payload =
    Cbor.encode
      (Cbor.Map
         [ (Cbor.Text "root", Model.to_cbor root);
           (Cbor.Text "included", Cbor.Map [ (Cbor.Bytes ("\x00" ^ String.make 32 '\x02'), Model.to_cbor good) ]) ])
  in
  Sess.send_payload c payload;
  (match Sess.next c with
   | `Env e ->
       row ~check "D8 request_id 7 + a mis-keyed entry -> 400 hash_mismatch" (sc (Sess.answer_of e)) "400 hash_mismatch";
       check "D8 ... request_id present and the empty string" (Model.field e.Model.root "request_id" = Some (Cbor.Text ""))
   | _ -> row ~check "D8 request_id 7 + a mis-keyed entry -> 400 hash_mismatch" "NO FRAME" "400 hash_mismatch");
  Sess.close c;
  (* the sender's half *)
  let io = Transport.make_io (fst (Sess.pair ())) in
  let empty = { Model.root = Sess.connect_exec ~rid:"" "renew" Wire.empty_params; included = [] } in
  check "D8 sender: Transport.request refuses an empty request_id before writing"
    (match Transport.request ~deadline_s:0.1 io empty with _ -> false | exception Wire.Empty_request_id -> true);
  let no_id = { Model.root = Model.make ~typ:"system/protocol/execute" (Cbor.Map [ (Cbor.Text "uri", Cbor.Text "x") ]); included = [] } in
  check "D8 sender: ... and an absent one"
    (match Transport.request ~deadline_s:0.1 io no_id with _ -> false | exception Wire.Empty_request_id -> true);
  check "D8 sender: Wire.make_execute refuses an empty request_id"
    (match Wire.make_execute ~request_id:"" ~uri:"system/tree" ~operation:"get" ~params:Wire.empty_params ~author:"a" () with
     | _ -> false
     | exception Wire.Empty_request_id -> true);
  check "D8 sender: the random allocator never yields the empty string" (Peer.random_request_id () <> "")

(* ── D9, F135, PB, ZT ────────────────────────────────────────────────────── *)

let d9 ~check =
  let p, who, _, d = fixture () in
  (* core -C Am. 9 row 66: deliver_token is a member §3.2 declares (system/hash), so a
     mistyped one is 400 invalid_request at member types, ahead of the signature. BEFORE
     (until 2026-12-14) these two rows wanted 401 and 200: D-9's reading from before
     deliver_token joined §3.2. The control is the spec's: the same failing request with
     no deliver_token is 401. *)
  row ~check "D9 a mistyped deliver_token on a request whose signature fails -> 400 (row 66)"
    (sc (d (echo p ~bad:true ~extra:[ (Cbor.Text "deliver_token", Cbor.Uint 3L) ] who))) "400 invalid_request";
  row ~check "D9 CONTROL: the same failing request with no deliver_token -> 401"
    (sc (d (echo p ~bad:true who))) "401 authentication_failed";
  row ~check "D9 a member nothing defines, mistyped, signature failing -> 401"
    (sc (d (echo p ~bad:true ~extra:[ (Cbor.Text "frobnicate", Cbor.Map [ (Cbor.Text "x", Cbor.Uint 1L) ]) ] who)))
    "401 authentication_failed";
  row ~check "D9 a mistyped deliver_token, signature valid -> 400 (row 66)"
    (sc (d (echo p ~extra:[ (Cbor.Text "deliver_token", Cbor.Uint 3L) ] who))) "400 invalid_request";
  row ~check "D9 ANTECEDENT: a mistyped DECLARED member (deliver_to), signature failing -> 400"
    (sc (d (echo p ~bad:true ~extra:[ (Cbor.Text "deliver_to", Cbor.Uint 3L) ] who))) "400 invalid_request"

let f135 ~check =
  let p, who, _, d = fixture () in
  let cap, capsig = Peer.mint_token p ~grantee_hash:(String.make 33 '\000') ~grants:(all_grant ()) () in
  let exec =
    Wire.make_execute ~request_id:"f135" ~uri:"system/validate/echo" ~operation:"echo" ~params:Wire.empty_params
      ~author:who.Identity.identity_hash ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let env = { Model.root = exec; included = inc [ cap; capsig; who.Identity.peer_entity; Identity.sign_entity who exec ] } in
  row ~check "F135 a zero-hash leaf grantee -> 401 unresolvable_grantee" (sc (d env)) "401 unresolvable_grantee"

let part_b ~check =
  let p, who, _, d = fixture () in
  let tok = Peer.mint_token p ~grantee_hash:who.Identity.identity_hash ~grants:(all_grant ()) () in
  let at uri op =
    let cap, capsig = tok in
    let exec =
      Wire.make_execute ~request_id:"pb" ~uri ~operation:op ~params:Wire.empty_params ~author:who.Identity.identity_hash
        ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
    in
    (* Re-pointed 2026-12-01 (-41-B G7): the granter's system/peer is carried. *)
    sc (d { Model.root = exec; included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; who.Identity.peer_entity; Identity.sign_entity who exec ] })
  in
  let gp pat = Capability.grant_path_for ~local_peer:p.Peer.local_peer pat in
  row ~check "PB a compiled handler with an empty grant scope and no grant is dispatched (system/type)"
    (at "system/type" "validate") "501 unsupported_operation";
  check "PB ANTECEDENT: system/capability declares a grant scope and holds its grant"
    (Store.get_at p.Peer.store ~path:(gp "system/capability") <> None);
  (* a present grant failing a check: another entity bound at the grant's path *)
  Store.bind p.Peer.store ~path:(gp "system/capability") (Model.make ~typ:"system/capability/token" (Cbor.Map []));
  row ~check "PB a compiled handler with a grant scope whose grant is present and invalid -> 403 permission_denied"
    (at "system/capability" "request") "403 permission_denied";
  Store.unbind p.Peer.store ~path:(gp "system/capability");
  row ~check "PB a compiled handler with a grant scope whose grant is absent -> 403 permission_denied"
    (at "system/capability" "request") "403 permission_denied";
  check "PB the condition is list emptiness, not truthiness: declares_no_scope reads the declared scope"
    (Peer.declares_no_scope "system/type" && not (Peer.declares_no_scope "system/capability"))

let zero_token ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x5d') in
  let grant = Cbor.Map [ (Cbor.Text "token", Cbor.Bytes (String.make 33 '\000')) ] in
  let c = Peer.new_conn () in
  let params = Sess.auth_params ~set:[ ("grant", grant) ] who in
  let env_inc = Sess.proof_inc ~channel:c.Peer.channel who ~declared:params ~binding:c.Peer.binding in
  let o = Peer.connect_handler p c (Sess.connect_exec "authenticate" params) ~included:env_inc in
  (* Re-derived 2026-12-01 (-41-A Z-h / CSF-14): nothing at authenticate resolves
     grant.token, so ZERO_HASH is a well-formed system/hash of its type and the session
     establishes; the grant confers nothing. Count unchanged. BEFORE: 400 invalid_request. *)
  row ~check "ZT an authenticate whose grant.token is the zero hash (nothing included) establishes (-41-A Z-h)"
    (sc (Sess.code_of o)) "200"

let amend2 ~check =
  f128 ~check;
  d1 ~check;
  d2 ~check;
  d4 ~check;
  d5 ~check;
  d6 ~check;
  d7 ~check;
  d8 ~check;
  d9 ~check;
  f135 ~check;
  part_b ~check;
  zero_token ~check
