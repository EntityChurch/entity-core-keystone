(* Standalone peer host — the runnable target for S4 conformance. Boots one
   Peer listener on a TCP port and blocks until signalled, so the entity-core-go
   `validate-peer` oracle can drive the live wire surface against it. Twin of the
   C# `EntityCore.Protocol.Host` and the TS `host.ts`.

     --port N               listen port (default 7777; 0 = auto-assign)
     --debug-open-grants    mint a wide-open admin capability on authenticate
                            instead of the §4.4 restricted standard grant, so
                            the validator can reach grant-gated paths.
     --validate             conformance build (GUIDE-CONFORMANCE §7a): register the
                            system/validate/* test-handlers (echo + dispatch-outbound)
                            so a black-box validator can drive the §6.13(a)/(b) hooks.
                            NOT core protocol; OFF by default (dispatch-outbound is an
                            outbound originator that must never ship live in production).
     --name NAME            load a persistent Ed25519 identity from the standard
                            on-disk location ~/.entity/peers/NAME/keypair (the
                            entity-core PEM keypair: a base64-encoded 32-byte seed
                            between BEGIN/END ENTITY PRIVATE KEY lines — the same
                            convention the Go entity-peer --name and peer-manager use).
                            Without --name a fixed test seed is used (stable peer_id).

     -channel B             the ONE channel binding this listener serves (core §4.0a):
                            ecs (default, the floor), tls13 or plain. plain is the
                            operator's opt-in (ENTITY-CHANNEL-PLAIN.md §4 rule 3) and is
                            never a default or a fallback.
     -check ADDR            one-shot CLIENT (the interop harness's contract, shared with the
                            go host's -check): dial ADDR -- tls13://h:p, plain://h:p,
                            ecs://h:p or bare h:p (ecs) -- and run the 24 check rows of
                            protocol-generator/shared/channel-interop/CHECKS.md,
                            one line each, `check: PASS|FAIL <row> <detail>`, then
                            `check: done N pass, M fail`; exit 0 only if every row passed.
                            The tls13:// and plain:// spellings are this tool's convention,
                            not the protocol's (§4.0a). See [Check] below.

   Binds loopback; run validate-peer in the same network namespace. `LISTENING <port>` on
   stdout signals readiness; a second line carries the peer_id and the binding. *)

open Entitycore_codec

(* Fixed 32-byte Ed25519 seed → stable peer identity across runs (no --name). *)
let default_seed = String.make 32 '\x11'

(* Decode standard-alphabet base64, ignoring whitespace and padding. *)
let b64_decode (s : string) : string =
  let tbl c =
    if c >= 'A' && c <= 'Z' then Char.code c - 65
    else if c >= 'a' && c <= 'z' then Char.code c - 71
    else if c >= '0' && c <= '9' then Char.code c + 4
    else if c = '+' then 62
    else if c = '/' then 63
    else -1
  in
  let buf = Buffer.create (String.length s) and acc = ref 0 and bits = ref 0 in
  String.iter
    (fun c ->
      let v = tbl c in
      if v >= 0 then begin
        acc := (!acc lsl 6) lor v;
        bits := !bits + 6;
        if !bits >= 8 then begin
          bits := !bits - 8;
          Buffer.add_char buf (Char.chr ((!acc lsr !bits) land 0xff))
        end
      end)
    s;
  Buffer.contents buf

(* Load the 32-byte Ed25519 seed from the standard on-disk keypair (§ EXTENSION-
   IDENTITY / Go entity-peer --name): ~/.entity/peers/NAME/keypair, a PEM whose
   body is base64(seed) between BEGIN/END ENTITY PRIVATE KEY lines. *)
let load_seed_from_name (name : string) : string =
  let home = try Sys.getenv "HOME" with Not_found -> "/root" in
  let path =
    List.fold_left Filename.concat home [ ".entity"; "peers"; name; "keypair" ]
  in
  let ic =
    try open_in path
    with Sys_error e -> Printf.eprintf "error: --name %s: %s\n" name e; exit 2
  in
  let lines = ref [] in
  (try while true do lines := input_line ic :: !lines done with End_of_file -> ());
  close_in ic;
  let body =
    String.concat ""
      (List.filter (fun l -> not (String.length l > 0 && l.[0] = '-')) (List.rev !lines))
  in
  let seed = b64_decode (String.trim body) in
  if String.length seed <> 32 then begin
    Printf.eprintf "error: --name %s: expected a 32-byte seed, got %d bytes\n" name
      (String.length seed);
    exit 2
  end;
  seed

(* ── -check: the interop harness's client ────────────────────────────────────

   The 24 rows of protocol-generator/shared/channel-interop/CHECKS.md (the harness
   matches them BY NAME), in its order, each expectation RE-DERIVED from 0.8.3.28 (the
   fold) and its binding documents. Every row that sends a request also requires that the
   answer VERIFIES: signed by the responder over the response root and naming the
   envelope sent (§3.3) -- this caller accepts nothing else, so an unverified answer shows
   as "no verified response". Rows 22-24 are refused at the receive boundary with no
   `request`, so they are read off [Transport.response_tap] (CHECKS.md §2.2), each on a
   session of its own. *)
module Check = struct
  let pass = ref 0
  let fail = ref 0

  (* Every response any read loop of this process decodes, in arrival order. *)
  let tapped : Model.envelope list ref = ref []   (* newest first *)
  let tap_n = ref 0
  let tap_mu = Mutex.create ()

  let install_tap () =
    Transport.response_tap :=
      Some (fun e -> Mutex.lock tap_mu; tapped := e :: !tapped; incr tap_n; Mutex.unlock tap_mu)

  let tap_mark () = Mutex.lock tap_mu; let n = !tap_n in Mutex.unlock tap_mu; n

  (* The responses tapped after [mark], oldest first. *)
  let tap_since mark =
    Mutex.lock tap_mu;
    let l = List.filteri (fun i _ -> i < !tap_n - mark) !tapped in
    Mutex.unlock tap_mu;
    List.rev l

  (* Wait up to [d] s for a tapped response with request_id [rid] -- or none: the
     uncorrelated refusal §4.11 permits ("a request_id the peer read MAY ride in it"). *)
  let tap_await mark rid d =
    let until = Unix.gettimeofday () +. d in
    let rec go () =
      let hit =
        List.find_opt
          (fun (e : Model.envelope) ->
            match Model.text_field e.Model.root "request_id" with Some id -> id = rid || id = "" | None -> true)
          (tap_since mark)
      in
      match hit with
      | Some e -> Some e
      | None -> if Unix.gettimeofday () >= until then None else (Thread.delay 0.01; go ())
    in
    go ()

  let row name ok detail =
    if ok then incr pass else incr fail;
    Printf.printf "check: %s %s %s\n%!" (if ok then "PASS" else "FAIL") name detail

  let done_ () =
    Printf.printf "check: done %d pass, %d fail\n%!" !pass !fail;
    if !fail > 0 then 1 else 0

  (* ADDR: tls13://h:p | plain://h:p | ecs://h:p | h:p *)
  let parse_address (a : string) : (Session.binding * Unix.inet_addr * int, string) result =
    let binding, rest =
      match String.index_opt a ':' with
      | Some i when i + 2 < String.length a && String.sub a i 3 = "://" -> (
          let scheme = String.sub a 0 i and rest = String.sub a (i + 3) (String.length a - i - 3) in
          match Session.binding_of_name scheme with Some b -> (Ok b, rest) | None -> (Error ("unknown binding " ^ scheme), rest))
      | _ -> (Ok Session.Ecs, a)
    in
    match binding, String.rindex_opt rest ':' with
    | Error e, _ -> Error e
    | Ok b, Some i -> (
        let h = String.sub rest 0 i and p = String.sub rest (i + 1) (String.length rest - i - 1) in
        match int_of_string_opt p with
        | None -> Error ("bad port " ^ p)
        | Some port -> (
            match Unix.inet_addr_of_string h with
            | addr -> Ok (b, addr, port)
            | exception _ -> (
                match Unix.gethostbyname h with
                | { Unix.h_addr_list; _ } when Array.length h_addr_list > 0 -> Ok (b, h_addr_list.(0), port)
                | _ | (exception Not_found) -> Error ("cannot resolve " ^ h))))
    | Ok _, None -> Error "no port"

  let status_code (env : Model.envelope) =
    let s = Option.value ~default:0L (Model.uint_field env.Model.root "status") in
    let code =
      if s = 200L then ""
      else
        match Model.field env.Model.root "result" with
        | Some r -> (try Option.value ~default:"" (Model.text_field (Model.of_cbor r) "code") with _ -> "")
        | None -> ""
    in
    (Int64.to_int s, code)

  (* §3.3: signed over its root by the peer the request went to, and naming [req]. *)
  let verifies ~(responder : Model.entity) (req : Model.envelope) (resp : Model.envelope) =
    Peer.response_signed_by ~responder resp && Model.bytes_field resp.Model.root "request" = Some (Model.envelope_name req)

  let with_fields (e : Model.entity) extra =
    match e.Model.data with
    | Cbor.Map kvs ->
        let keys = List.map fst extra in
        Model.make ~typ:e.Model.typ (Cbor.Map (List.filter (fun (k, _) -> not (List.mem k keys)) kvs @ extra))
    | _ -> e

  (* The grant this session was given: the token's hash and what was carried beside it. *)
  let grant_of (link : Transport.link) =
    match link.Transport.conn.Peer.remote_grant with
    | Some (g, carried) -> (
        match Model.bytes_field g "token" with
        | Some tok -> Some (tok, List.filter (fun (_, (e : Model.entity)) -> not (String.equal e.Model.typ "system/protocol/execute/response")) carried)
        | None -> None)
    | None -> None

  (* An EXECUTE authored by [by] under the token [cap] (its chain carried), for the tree
     read every row uses: system/tree:get of system/type/system/peer. *)
  let tree_get ~(responder_id : string) ~(by : Identity.t) ~(cap : string * (string * Model.entity) list)
      ?(request_id = Peer.random_request_id ()) ?(operation = "get") ?(extra = []) ?expires_at ?(once = false) () :
      Model.envelope =
    let tok, chain = cap in
    let exec =
      Wire.make_execute ~request_id ~uri:("/" ^ responder_id ^ "/system/tree") ~operation ~params:Wire.empty_params
        ~resource:(Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text "system/type/system/peer" ]) ])
        ~author:by.Identity.identity_hash ~audience:responder_id ~capability:tok ()
    in
    let exec =
      with_fields exec
        ((match expires_at with Some e -> [ (Cbor.Text "expires_at", Cbor.Uint e) ] | None -> [])
        @ (if once then [ (Cbor.Text "once", Cbor.Bool true) ] else [])
        @ extra)
    in
    let sg = Identity.sign_entity by exec in
    let entries = chain @ [ (by.Identity.identity_hash, by.Identity.peer_entity); (sg.Model.hash, sg) ] in
    let included = List.fold_left (fun acc (k, e) -> if List.mem_assoc k acc then acc else acc @ [ (k, e) ]) [] entries in
    { Model.root = exec; included }

  (* An unsigned EXECUTE with no author: {root} (§3.1). *)
  let unsigned_exec fields =
    { Model.root =
        Model.make ~typ:"system/protocol/execute"
          (Cbor.Map ((Cbor.Text "request_id", Cbor.Text (Peer.random_request_id ())) :: fields));
      included = [] }

  (* [env]'s wire map with its `included` entries edited by [edit] (the encoder re-sorts;
     an edit to no entries writes `included: {}`, which [Wire.frame_of_envelope] never
     does). *)
  let encode_with (env : Model.envelope) (edit : (Cbor.t * Cbor.t) list -> (Cbor.t * Cbor.t) list) : string =
    let inc = List.map (fun (k, e) -> (Cbor.Bytes k, Model.to_cbor e)) env.Model.included in
    Cbor.encode (Cbor.Map [ (Cbor.Text "root", Model.to_cbor env.Model.root); (Cbor.Text "included", Cbor.Map (edit inc)) ])

  let close_and_wait (link : Transport.link) =
    Transport.begin_close ~deadline:10. link.Transport.io;
    let until = Unix.gettimeofday () +. 12. in
    while (not link.Transport.io.Transport.closed) && Unix.gettimeofday () < until do Thread.delay 0.02 done

  let run (address : string) : int =
    let fatal why =
      Printf.printf "check: FAIL setup %s\n" why;
      incr fail;
      done_ ()
    in
    match parse_address address with
    | Error e -> fatal ("address: " ^ e)
    | Ok (binding, host, port) -> (
        install_tap ();
        let me_peer = Peer.create ~seed:(Session.urandom 32) ~open_grants:false () in
        let me = me_peer.Peer.identity in
        match Transport.dial ~binding me_peer ~port ~host () with
        | Error e -> fatal ("dial: " ^ e)
        | Ok link -> (
            let ch = Session.binding_name binding in
            let secure = Session.secure link.Transport.io.Transport.session in
            let responder = Option.get link.Transport.conn.Peer.remote_peer in
            let responder_id = Option.get link.Transport.conn.Peer.remote_peer_id in
            let send ?(deadline = 10.) env =
              match Transport.request ~deadline_s:deadline link.Transport.io env with
              | `Reply r -> Some r
              | _ -> None
            in
            (* k1k2_responder_proof: §4.6 -- the proof names THIS binding and covers the hello *)
            let hello = link.Transport.first_frame.Model.root in
            (match Peer.the_proof link.Transport.first_frame.Model.included with
             | Some pr ->
                 let pch = Option.value ~default:"" (Model.text_field pr "channel") in
                 let decl = Model.bytes_field pr "declarations" = Some hello.Model.hash in
                 row "k1k2_responder_proof" (pch = ch && decl) (Printf.sprintf "channel=%S declarations=hello:%b" pch decl)
             | None -> row "k1k2_responder_proof" false "no single session-proof");
            (* authenticate_response_signed: §3.3 *)
            row "authenticate_response_signed"
              (verifies ~responder link.Transport.auth_request link.Transport.auth_response) "";
            (* renew_response_signed: renew is {root} (§3.1), answered 200 and verifying *)
            let renew_env () =
              unsigned_exec
                [ (Cbor.Text "uri", Cbor.Text "system/protocol/connect"); (Cbor.Text "operation", Cbor.Text "renew");
                  (Cbor.Text "params", Model.to_cbor Wire.empty_params) ]
            in
            (* 0.8.3.38 §4.2: a granter that mints fresh at renew revokes the token it replaces,
               so every later row presents the token renew delivered (CHECKS.md row 3), as the
               dialer takes authenticate's (Transport.dial). BEFORE (until 2026-11-27): every row
               kept the authenticate token, and a -P peer answered them 403 capability_revoked. *)
            let adopt renew r =
              if fst (status_code r) = 200 && verifies ~responder renew r then
                match Model.field r.Model.root "result" with
                | Some g -> link.Transport.conn.Peer.remote_grant <- Some (Model.of_cbor g, r.Model.included)
                | None -> ()
            in
            let renew = renew_env () in
            (match send renew with
             | Some r ->
                 let s, _ = status_code r in
                 row "renew_response_signed" (s = 200 && verifies ~responder renew r) (Printf.sprintf "status=%d" s);
                 adopt renew r
             | None -> row "renew_response_signed" false "no verified response");
            match grant_of link with
            | None -> ignore (fatal "the authenticate response carried no grant token"); done_ ()
            | Some my_cap0 ->
                let my_cap_ref = ref my_cap0 in
                let ask ?(cap = !my_cap_ref) ~by ?request_id ?operation ?extra ?expires_at ?once () =
                  let env = tree_get ~responder_id ~by ~cap ?request_id ?operation ?extra ?expires_at ?once () in
                  match send env with
                  | Some r -> let s, c = status_code r in (s, c, verifies ~responder env r)
                  | None -> (0, "no verified response", false)
                in
                let now = Peer.now_ms () in
                let later = Int64.add now 60_000L in
                let past = Int64.sub now (Int64.of_int ((10 * 30_000) + 60_000)) in
                (* own_no_expiry: §4.2a -- protected by a secure binding (needs no
                   expires_at, so it RUNS: 200); unprotected on plain (400 invalid_request) *)
                let s, c, v = ask ~by:me () in
                if secure then row "own_no_expiry" (s = 200 && v) (Printf.sprintf "%s: %d %s (want 200)" ch s c)
                else
                  row "own_no_expiry" (s = 400 && c = "invalid_request" && v)
                    (Printf.sprintf "%s: %d %s (want 400 invalid_request)" ch s c);
                let s, c, v = ask ~by:me ~expires_at:later () in
                row "own_with_expiry" (s = 200 && v) (Printf.sprintf "%d %s signed=%b" s c v);
                (* expired: §3.2 / §5.2 step 2b, past expires_at + S *)
                let s, c, v = ask ~by:me ~expires_at:past () in
                row "expired" (s = 403 && c = "request_expired" && v) (Printf.sprintf "%d %s" s c);
                (* once_no_expiry: §4.2b item 1, the structure step *)
                let s, c, v = ask ~by:me ~once:true () in
                row "once_no_expiry" (s = 400 && c = "invalid_request" && v) (Printf.sprintf "%d %s" s c);
                (* The once arm (CHECKS.md §2.1): the responder's hello decides it (§4.2b
                   item 7: once_max_ms present means `once` is offered). *)
                let once_arm (s, c, v) =
                  match Model.uint_field hello "once_max_ms" with
                  | Some max when max < 60_000L ->
                      (s = 400 && c = "invalid_request" && v, Printf.sprintf "once_max_ms %Ld < 60000: want 400 invalid_request" max)
                  | Some max -> (s = 200 && v, Printf.sprintf "once_max_ms %Ld: want 200, executed once" max)
                  | None -> (s = 501 && c = "once_unsupported" && v, "no once_max_ms: want 501 once_unsupported")
                in
                (* once_unsupported: §4.2b items 2, 4, 7; §5.2's `once` step *)
                let s, c, v = ask ~by:me ~expires_at:later ~once:true () in
                let ok, want = once_arm (s, c, v) in
                row "once_unsupported" ok (Printf.sprintf "%d %s (%s)" s c want);
                (* B: a second identity takes its own grant on its own session, and closes *)
                let b_peer = Peer.create ~seed:(Session.urandom 32) ~open_grants:false () in
                let b = b_peer.Peer.identity in
                (match Transport.dial ~binding b_peer ~port ~host ~expect:responder_id () with
                 | Error e ->
                     List.iter (fun n -> row n false ("B's own session: " ^ e))
                       [ "carried_runs"; "carried_no_expiry"; "carried_carrier_grant"; "two_authors_one_request_id";
                         "expired_before_chain" ]
                 | Ok blink -> (
                     let b_cap = grant_of blink in
                     close_and_wait blink;
                     match b_cap with
                     | None ->
                         List.iter (fun n -> row n false "B's session carried no grant")
                           [ "carried_runs"; "carried_no_expiry"; "carried_carrier_grant"; "two_authors_one_request_id";
                             "expired_before_chain" ]
                     | Some b_cap ->
                         (* carried (§4.2a): runs under its OWN capability, with expires_at *)
                         let s, c, v = ask ~cap:b_cap ~by:b ~expires_at:later () in
                         row "carried_runs" (s = 200 && v) (Printf.sprintf "%d %s signed=%b" s c v);
                         let s, c, v = ask ~cap:b_cap ~by:b () in
                         row "carried_no_expiry" (s = 400 && c = "invalid_request" && v) (Printf.sprintf "%d %s" s c);
                         (* the carrier's grant is never lent: §5.2's chain step, a leaf
                            grantee that is not the author -> 403 capability_denied *)
                         let s, c, v = ask ~cap:!my_cap_ref ~by:b ~expires_at:later () in
                         row "carried_carrier_grant" (s = 403 && c = "capability_denied" && v) (Printf.sprintf "%d %s" s c);
                         (* two authors, one request_id, one session: told apart by `request` *)
                         let got = Array.make 2 "none" in
                         let one i (cap, by) =
                           Thread.create
                             (fun () ->
                               let s, _, v = ask ~cap ~by ~request_id:"same-id" ~expires_at:later () in
                               got.(i) <- (if s = 0 then "none" else Printf.sprintf "%d/own=%b" s v))
                             ()
                         in
                         let t0 = one 0 (!my_cap_ref, me) and t1 = one 1 (b_cap, b) in
                         Thread.join t0;
                         Thread.join t1;
                         row "two_authors_one_request_id" (got.(0) = "200/own=true" && got.(1) = "200/own=true")
                           (Printf.sprintf "A=%s B=%s" got.(0) got.(1));
                         (* expired_before_chain (§5.2's order): the author's deadline is
                            judged right after the request's own signature and before
                            every chain refusal; carried_carrier_grant is its control. *)
                         let s, c, v = ask ~cap:!my_cap_ref ~by:b ~expires_at:past () in
                         row "expired_before_chain" (s = 403 && c = "request_expired" && v)
                           (Printf.sprintf "%d %s (want 403 request_expired)" s c)));
                (* once_unimplemented_operation (§5.2's order: operation-existence, then
                   the `once` step; §4.2b item 3; §6.5): 501 unsupported_operation, and
                   (§5.2) "is not recorded". *)
                let once_rid = Peer.random_request_id () in
                let s, c, v = ask ~by:me ~operation:"frobnicate" ~request_id:once_rid ~expires_at:later ~once:true () in
                row "once_unimplemented_operation" (s = 501 && c = "unsupported_operation" && v)
                  (Printf.sprintf "%d %s (want 501 unsupported_operation)" s c);
                (* once_unimplemented_no_record: the same author and request_id, an
                   implemented operation -> the once arm, never 409 duplicate_request_id *)
                let s, c, v = ask ~by:me ~request_id:once_rid ~expires_at:later ~once:true () in
                let ok, want = once_arm (s, c, v) in
                row "once_unimplemented_no_record" (ok && s <> 409) (Printf.sprintf "%d %s (%s; never 409)" s c want);
                (* once_false_is_absent (§3.2; §5.2: `once: false` is the same request as
                   no `once`, never refused for it) *)
                let s, c, v = ask ~by:me ~expires_at:later ~extra:[ (Cbor.Text "once", Cbor.Bool false) ] () in
                row "once_false_is_absent" (s = 200 && v) (Printf.sprintf "%d %s (want 200)" s c);
                (* renew_once_no_author (§5.2: the structure step covers every EXECUTE,
                   connect included; `once: true` with no author -> 400 invalid_request) *)
                let env =
                  unsigned_exec
                    [ (Cbor.Text "uri", Cbor.Text "system/protocol/connect"); (Cbor.Text "operation", Cbor.Text "renew");
                      (Cbor.Text "params", Model.to_cbor Wire.empty_params); (Cbor.Text "once", Cbor.Bool true) ]
                in
                (match send env with
                 | Some r ->
                     let s, c = status_code r in
                     row "renew_once_no_author" (s = 400 && c = "invalid_request" && verifies ~responder env r)
                       (Printf.sprintf "%d %s (want 400 invalid_request)" s c)
                 | None -> row "renew_once_no_author" false "no verified response");
                (* member_types_before_address / address_gate_invalid_path (§5.2's order:
                   member types, then the address gate; §4.7's address table; §6.5):
                   /foo/system/tree fails validate_absolute_path; with a mistyped
                   `audience` member types answer first. *)
                List.iter
                  (fun (name, want, audience) ->
                    let env =
                      unsigned_exec
                        [ (Cbor.Text "uri", Cbor.Text "/foo/system/tree"); (Cbor.Text "operation", Cbor.Text "get");
                          (Cbor.Text "params", Model.to_cbor Wire.empty_params); (Cbor.Text "audience", audience) ]
                    in
                    match send env with
                    | Some r ->
                        let s, c = status_code r in
                        row name (s = 400 && c = want && verifies ~responder env r) (Printf.sprintf "%d %s (want 400 %s)" s c want)
                    | None -> row name false "no verified response")
                  [ ("member_types_before_address", "invalid_request", Cbor.Uint 1L);
                    ("address_gate_invalid_path", "invalid_path", Cbor.Text responder_id) ];
                (* response_not_answered / bad_response_not_answered (§3.3 "A response is
                   never answered"; §3.1; §4.11; §6.5): nothing comes back in 1.5 s, and
                   the session still serves (renew 200). Nothing else is in flight. *)
                let not_answered name payload =
                  let m = tap_mark () in
                  match Session.write_frame link.Transport.io.Transport.session payload with
                  | exception e -> row name false ("write: " ^ Printexc.to_string e)
                  | () ->
                      Thread.delay 1.5;
                      let back = List.length (tap_since m) in
                      let renew = renew_env () in
                      let alive =
                        match send renew with
                        | Some r ->
                            adopt renew r;
                            (match grant_of link with Some c -> my_cap_ref := c | None -> ());
                            verifies ~responder renew r
                        | None -> false
                      in
                      row name (back = 0 && alive) (Printf.sprintf "frames back=%d, session serves=%b (want 0, true)" back alive)
                in
                let resp = Wire.make_response ~request_id:(Peer.random_request_id ()) ~status:200 ~result:Wire.empty_params in
                let sg = Identity.sign_entity me resp in
                let resp_env = { Model.root = resp; included = [ (sg.Model.hash, sg) ] } in
                not_answered "response_not_answered" (Wire.frame_of_envelope resp_env);
                let bad =
                  match Model.envelope_to_cbor resp_env with
                  | Cbor.Map kvs -> Cbor.Map (kvs @ [ (Cbor.Text "extra", Cbor.Uint 1L) ])
                  | c -> c
                in
                not_answered "bad_response_not_answered" (Cbor.encode bad);
                close_and_wait link;
                (* The receive boundary (§3.1, §1.8 item 1, §4.11): a signed 400 with NO
                   `request`, read off the tap. Each on a session of its own: with
                   nothing admitted in flight the responder MAY close after it. *)
                let boundary name edit want =
                  match Transport.dial ~binding me_peer ~port ~host ~expect:responder_id () with
                  | Error e -> row name false ("own session: " ^ e)
                  | Ok l -> (
                      Fun.protect ~finally:(fun () -> Session.close_transport l.Transport.io.Transport.session) @@ fun () ->
                      match grant_of l with
                      | None -> row name false "own session carried no grant"
                      | Some cap -> (
                          let rid = Peer.random_request_id () in
                          let env = tree_get ~responder_id ~by:me ~cap ~request_id:rid ~expires_at:later () in
                          let m = tap_mark () in
                          match Session.write_frame l.Transport.io.Transport.session (encode_with env edit) with
                          | exception e -> row name false ("write: " ^ Printexc.to_string e)
                          | () -> (
                              match tap_await m rid 10. with
                              | None -> row name false ("no response (want a signed 400 " ^ want ^ ")")
                              | Some e ->
                                  let s, c = status_code e in
                                  let named = Model.field e.Model.root "request" <> None in
                                  let signed = Peer.response_signed_by ~responder e in
                                  row name (s = 400 && c = want && (not named) && signed)
                                    (Printf.sprintf "%d %s request=%b signed=%b (want 400 %s, no request, signed)" s c named
                                       signed want))))
                in
                let stray = Model.make ~typ:"test/stray" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
                (* unreferenced_miskeyed_entry (§1.8 item 1; §5.2a; §4.11's table): an
                   entry nothing references under a key that is not its content hash *)
                let miskey =
                  String.mapi (fun i ch -> if i = String.length stray.Model.hash - 1 then Char.chr (Char.code ch lxor 0xff) else ch)
                    stray.Model.hash
                in
                boundary "unreferenced_miskeyed_entry" (fun inc -> inc @ [ (Cbor.Bytes miskey, Model.to_cbor stray) ]) "hash_mismatch";
                (* included_unsupported_format (§4.11's table; §1.2): the key under format
                   code 0x7f, which no peer runs *)
                boundary "included_unsupported_format"
                  (fun inc -> inc @ [ (Cbor.Bytes ("\x7f" ^ String.make 32 '\x00'), Model.to_cbor stray) ])
                  "unsupported_content_hash_format";
                (* included_empty (§3.1: an `included` with no entries is a wrapper that is
                   not closed; §4.11): 400 invalid_request, no request *)
                boundary "included_empty" (fun _ -> []) "invalid_request";
                done_ ()))
end

let () =
  let port = ref 7777 and open_grants = ref false and validate = ref false in
  let seed = ref default_seed and binding = ref Session.Ecs and check = ref None in
  let rec parse = function
    | ("--port" | "-port") :: n :: rest -> port := int_of_string n; parse rest
    | ("--name" | "-name") :: n :: rest -> seed := load_seed_from_name n; parse rest
    | ("--debug-open-grants" | "-debug-open-grants") :: rest ->
        open_grants := true;
        Printf.eprintf
          "warning: --debug-open-grants is DEPRECATED (v7.74 §6.9a; removed v7.75) — it now selects the degenerate `default -> *` seed policy. Prefer --seed-policy.\n%!";
        parse rest
    | ("--validate" | "-validate") :: rest -> validate := true; parse rest
    | ("-channel" | "--channel") :: b :: rest -> (
        match Session.binding_of_name b with
        | Some x -> binding := x; parse rest
        | None -> Printf.eprintf "error: -channel must be ecs, tls13 or plain\n"; exit 2)
    | ("-check" | "--check") :: a :: rest -> check := Some a; parse rest
    | ("-h" | "--help") :: _ ->
        print_string
          "usage: host [--port N] [--name NAME] [--debug-open-grants] [--validate] [-channel ecs|tls13|plain]\n\
          \       host -check ADDR      (ADDR: tls13://h:p | plain://h:p | ecs://h:p | h:p)\n";
        exit 0
    | [] -> ()
    | arg :: _ -> Printf.eprintf "error: unknown argument '%s'\n" arg; exit 2
  in
  parse (List.tl (Array.to_list Sys.argv));
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  match !check with
  | Some address -> exit (Check.run address)
  | None ->
      let peer = Peer.create ~seed:!seed ~open_grants:!open_grants ~conformance:!validate () in
      let sock, bound = Transport.listen ~port:!port in
      Printf.printf "LISTENING %d\n%!" bound;
      (* CHECKS.md §1.1: LISTENING is the one stdout line; the rest goes to stderr. *)
      Printf.eprintf "host: 127.0.0.1:%d peer_id=%s channel=%s open_grants=%b validate=%b\n%!" bound peer.Peer.local_peer
        (Session.binding_name !binding) !open_grants !validate;
      Transport.accept_loop ~binding:!binding peer sock
