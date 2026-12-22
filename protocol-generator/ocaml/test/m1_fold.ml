(* K-30-1 (2026-10-16): M1 at the fold, ENTITY-CORE-PROTOCOL 0.8.3.27 as vendored at
   v0.8.3.28 (the restatement fix, no rule moved), and the three channel bindings it
   registers (channels/ENTITY-CHANNEL-{ECS,TLS13,PLAIN}.md). Every row here was derived
   from that text, never from the oracle.

     D   the §2.1 delta, in-process: the order with the `once` step after
         operation-existence (§5.2, §4.2b item 3); `once: false` is absent (§3.2); K-1/K-2
         on every binding (§4.6); what a session carries by binding (§4.2a); every
         `included` key bound at the boundary, referenced or not (§1.8); the record of a
         session names its channel (§3.13)
     P   plain: the known-answer vector, the opening refused at its first foreign byte,
         every authored request needs expires_at, a CLOSE proves nothing, C-0 (a proof
         from an earlier connection fails), a response altered in transit is discarded,
         an ecs dial that fails never becomes plain (PLAIN §2-§4, §7)
     L   tls13: X25519MLKEM768 negotiated and verified, ALPN, no resumption, the exporter
         recomputed from scratch from the key log, the shared vector's exporter and first
         frame byte-exact, and TLS13 §6's refusals driven against a looser OpenSSL end
     W   the same rules over the wire on all three bindings (a served peer per binding)

   PLANTS (each executed against a scratch copy; see the K-30-1 report):
     P-SW  the off arm restored in Transport.route_response    -> W "unsigned, unnamed" rows
     P-ON  `once` refused before operation-existence           -> D "once + an unimplemented
                                                                  operation" rows
     P-K1  proof_names_its_session accepts absence             -> D "K-1/K-2 on plain" absent rows
     P-PL  the structure step ignores the binding              -> D/W "plain: own, no expires_at"
     P-CL  a CLOSE proves not-admitted on every binding        -> P "a CLOSE proves nothing"
     P-GR  tls_stubs.c skips the negotiated-group check        -> L "classical group" row
     P-EX  the exporter label misspelled                       -> L "exporter = from scratch" *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let row = M1_draft7.row
let sc = M1_draft7.sc
let echo = M1_draft7.echo
let exp_in = M1_draft7.exp_in
let once = M1_draft7.once
let named = M1_draft7.named
let other = M1_draft7.other
let with_fields = M1_draft7.with_fields

let unhex h = String.init (String.length h / 2) (fun i -> Char.chr (int_of_string ("0x" ^ String.sub h (i * 2) 2)))

let all_token (p : Peer.t) (by : Identity.t) =
  Peer.mint_token p ~grantee_hash:by.Identity.identity_hash
    ~grants:[ Peer.grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] () ] ()

(* An EXECUTE authored by [by] at [uri] / [op] under an all-grant token. *)
let req (p : Peer.t) ?(rid = "fold") ?(extra = []) ~uri ~op (by : Identity.t) =
  let cap, capsig = all_token p by in
  let exec =
    Wire.make_execute ~request_id:rid ~uri ~operation:op ~params:Wire.empty_params ~author:by.Identity.identity_hash
      ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let exec = with_fields exec extra in
  { Model.root = exec;
    included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; by.Identity.peer_entity; Identity.sign_entity by exec ] }

let connect_req ?(extra = []) op =
  { Model.root =
      with_fields
        (Model.make ~typ:"system/protocol/execute"
           (Cbor.Map
              [ (Cbor.Text "request_id", Cbor.Text "c"); (Cbor.Text "uri", Cbor.Text "system/protocol/connect");
                (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor Wire.empty_params) ]))
        extra;
    included = [] }

(* ── D: the delta, in-process ───────────────────────────────────────────────── *)

let d_rows ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x91') in
  let conn = Sess.establish p who in
  let d ?(c = conn) env = match Peer.dispatch p c env with Some r -> Sess.answer_of r | None -> (-1, "NONE") in
  let live = exp_in 60_000L in
  (* 0.8.3.40 (`once` leaves the core): there is no `once` step. A request carrying
     `once: true` is answered exactly as the same request without it (§2.10). Re-derived,
     count unchanged. BEFORE (until 2026-12-01): "D1 ANTECEDENT: <uri>:<impl> with once ->
     the once step" -> 501 once_unsupported. *)
  List.iter
    (fun (uri, impl, unimpl) ->
      let without = sc (d (req p ~uri ~op:impl ~extra:live who)) in
      row ~check (Printf.sprintf "D1 %s:%s with once is answered as without it (%s), never once_unsupported" uri impl without)
        (sc (d (req p ~uri ~op:impl ~extra:(live @ once) who)))
        (if without = "501 once_unsupported" then "(impossible)" else without);
      row ~check (Printf.sprintf "D1 once + an unimplemented operation %s:%s is operation-existence's 501" uri unimpl)
        (sc (d (req p ~uri ~op:unimpl ~extra:(live @ once) who))) "501 unsupported_operation";
      row ~check (Printf.sprintf "D1 CONTROL: %s:%s without once" uri unimpl)
        (sc (d (req p ~uri ~op:unimpl ~extra:live who))) "501 unsupported_operation")
    [ ("system/tree", "get", "bogus"); ("system/capability", "request", "bogus");
      ("system/handler", "register", "bogus") ];
  row ~check "D1 once on system/type (it implements no operation) -> operation-existence"
    (sc (d (req p ~uri:"system/type" ~op:"get" ~extra:(live @ once) who))) "501 unsupported_operation";
  (* Re-pointed by amendment DRAFT 2 D-6 / D-7 (count unchanged): a connect EXECUTE
     carrying `author` is refused 400 invalid_request at §4.7 step 4; there is no `once`
     step on the connect path. *)
  row ~check "D1 once on the connect path: an implemented operation, authored -> structure (D-6)"
    (sc (d (connect_req ~extra:([ (Cbor.Text "author", Cbor.Bytes who.Identity.identity_hash) ] @ live @ once) "renew")))
    "400 invalid_request";
  row ~check "D1 once on the connect path: an unimplemented operation -> operation-existence"
    (sc (d (connect_req ~extra:([ (Cbor.Text "author", Cbor.Bytes who.Identity.identity_hash) ] @ live @ once) "ping")))
    "501 unsupported_operation";
  (* once: false is absent (and since 0.8.3.40 `once` is an unknown member in every shape) *)
  let nonce_false = [ (Cbor.Text "once", Cbor.Bool false) ] in
  row ~check "D2 once:false on renew is the same request as renew" (sc (d (connect_req ~extra:nonce_false "renew"))) "200";
  (* 0.8.3.40: the 400 is expires_at's (D-13), not once's -- `once` is ignored. *)
  row ~check "D2 once:true + expires_at on renew -> expires_at's structure refusal (D-13)" (sc (d (connect_req ~extra:(live @ once) "renew")))
    "400 invalid_request";
  row ~check "D2 a carried request with once:false and no expires_at is refused as one with no once"
    (sc (d (echo p ~extra:nonce_false other))) "400 invalid_request";
  row ~check "D2 a carried request with once:false and a live expires_at runs"
    (sc (d (echo p ~extra:(live @ nonce_false) other))) "200";
  (* member types cover every member §3.2 declares, deliver_to and (since 0.8.4.11, -E;
     core -C Am. 9 row 66) deliver_token included; a field it does not declare is open.
     BEFORE (until 2026-12-14) the open-field row used deliver_token, from F126's note. *)
  row ~check "D2b an undeclared field (x_extension_member, text) is open: ignored"
    (sc (d (echo p ~extra:[ (Cbor.Text "x_extension_member", Cbor.Text "t") ] who))) "200";
  row ~check "D2b deliver_token is declared: text is not a system/hash (row 66)"
    (sc (d (echo p ~extra:[ (Cbor.Text "deliver_token", Cbor.Text "t") ] who))) "400 invalid_request";
  List.iter
    (fun (k, v) ->
      row ~check (Printf.sprintf "D2b member types: %s not of its declared type" k)
        (sc (d (echo p ~extra:[ (Cbor.Text k, v) ] who))) "400 invalid_request")
    [ ("deliver_to", Cbor.Text "x"); ("resource", Cbor.Uint 1L); ("bounds", Cbor.Text "b"); ("params", Cbor.Uint 2L) ];
  row ~check "D2b member types come before the address gate: a mistyped deliver_to at an invalid path"
    (sc (d (echo p ~uri:"/foo/app/x" ~extra:[ (Cbor.Text "deliver_to", Cbor.Text "x") ] who))) "400 invalid_request";
  row ~check "D2b ANTECEDENT: the same invalid path, members typed -> the address gate's code"
    (sc (d (echo p ~uri:"/foo/app/x" who))) "400 invalid_path";
  (* K-1/K-2 on every binding: a conn on plain / tls13 takes only a proof naming it *)
  List.iter
    (fun (ch, secure) ->
      let auth ?proof_ch ?(drop_decl = false) () =
        let c = Peer.new_conn ~channel:ch ~secure () in
        let params = Sess.auth_params who in
        let proof =
          Peer.session_proof ?channel:proof_ch
            ?declarations:(if drop_decl then None else Some params.Model.hash)
            ~role:"initiator" ~peer_id:who.Identity.peer_id ~binding:c.Peer.binding ()
        in
        sc (Sess.code_of
              (Peer.connect_handler p c (Sess.connect_exec "authenticate" params)
                 ~included:(inc [ who.Identity.peer_entity; proof; Identity.sign_entity who proof ])))
      in
      row ~check (Printf.sprintf "D3 K-1/K-2 on %s ANTECEDENT: a proof naming %s" ch ch) (auth ~proof_ch:ch ()) "200";
      row ~check (Printf.sprintf "D3 K-1/K-2 on %s: a proof naming ecs" ch) (auth ~proof_ch:"ecs" ()) "401 authentication_failed";
      row ~check (Printf.sprintf "D3 K-1/K-2 on %s: a proof with no channel" ch) (auth ()) "401 authentication_failed";
      row ~check (Printf.sprintf "D3 K-1/K-2 on %s: a proof with no declarations" ch)
        (auth ~proof_ch:ch ~drop_decl:true ()) "401 authentication_failed")
    [ ("plain", false); ("tls13", true) ];
  (* what a session carries, by binding (§4.2a) *)
  let on ch secure =
    (* as Peer.conn_of_session builds it: plain has no suite *)
    let c = Peer.new_conn ~channel:ch ~secure ~suite:(if secure then Some "TLS_AES_256_GCM_SHA384" else None) () in
    ignore (Sess.authenticate p c who);
    c
  in
  let plain = on "plain" false and tls = on "tls13" true in
  row ~check "D4 tls13 (secure): the session peer's own request needs no expires_at" (sc (d ~c:tls (echo p who))) "200";
  row ~check "D4 plain: the session peer's own request with no expires_at is unprotected -> structure"
    (sc (d ~c:plain (echo p who))) "400 invalid_request";
  row ~check "D4 plain: ... with a live expires_at it runs" (sc (d ~c:plain (echo p ~extra:live who))) "200";
  row ~check "D4 plain: a carried request with a live expires_at runs under its own capability"
    (sc (d ~c:plain (echo p ~extra:live other))) "200";
  row ~check "D4 plain: a carried request never runs under the session's grant"
    (sc (d ~c:plain (echo p ~grantee:who ~extra:live other))) "403 capability_denied";
  (* every included key bound at the boundary, referenced or not (§1.8; SA-PY-95) *)
  let honest = echo p ~extra:live who in
  let stray = Model.make ~typ:"test/unreferenced" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 9L) ]) in
  let frame_with key =
    match Cbor.decode (Wire.frame_of_envelope honest) with
    | Cbor.Map kvs ->
        Cbor.encode
          (Cbor.Map
             (List.map
                (function
                  | Cbor.Text "included", Cbor.Map inc -> (Cbor.Text "included", Cbor.Map (inc @ [ (Cbor.Bytes key, Model.to_cbor stray) ]))
                  | kv -> kv)
                kvs))
    | _ -> ""
  in
  let boundary payload =
    match Wire.envelope_of_frame payload with
    | _ -> "admitted"
    | exception e -> let st, code = Wire.pre_admission_refusal e in Printf.sprintf "%d %s" st code
  in
  row ~check "D5 ANTECEDENT: an unreferenced entry under its own key is admitted" (boundary (frame_with stray.Model.hash)) "admitted";
  row ~check "D5 an UNREFERENCED entry under another entity's key -> 400 hash_mismatch at the boundary"
    (boundary (frame_with ("\x00" ^ String.make 32 '\x33'))) "400 hash_mismatch";
  row ~check "D5 an unreferenced entry under a format this peer does not run -> 400 unsupported_content_hash_format"
    (boundary (frame_with ("\x01" ^ String.make 48 '\x33'))) "400 unsupported_content_hash_format";
  (* the session's record names its channel (§3.13) *)
  let record (c : Peer.conn) =
    Peer.record_connection p c ~session:("s-" ^ c.Peer.channel) ~address:"x" ~status:"active";
    let path = "/" ^ p.Peer.local_peer ^ "/system/connection/" ^ who.Identity.peer_id ^ "/s-" ^ c.Peer.channel in
    let params = Option.bind (Store.get_at p.Peer.store ~path) (fun e -> Model.field e "parameters") in
    let get k = match Option.bind params (fun m -> Model.map_get m k) with Some (Cbor.Text s) -> s | Some _ -> "?" | None -> "-" in
    get "channel" ^ "/" ^ get "suite"
  in
  row ~check "D6 system/connection.parameters on ecs: channel and the ecs suite" (record conn)
    ("ecs/" ^ Session.suite);
  row ~check "D6 ... on plain: channel plain, no suite" (record plain) "plain/-";
  (* §6.12 protocol_error: an accepted response that is malformed (the reentry seam) *)
  let cp = Peer.create ~seed ~open_grants:false ~conformance:true () in
  let call (reply : Model.envelope) =
    let c = Peer.new_conn () in
    c.Peer.outbound <- Some (fun _ -> Some reply);
    let params =
      Model.make ~typ:"primitive/any"
        (Cbor.Map
           [ (Cbor.Text "target", Cbor.Text "system/validate/echo"); (Cbor.Text "operation", Cbor.Text "echo");
             (Cbor.Text "value", Cbor.Map [ (Cbor.Text "x", Cbor.Uint 1L) ]) ])
    in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map [ (Cbor.Text "operation", Cbor.Text "dispatch"); (Cbor.Text "params", Model.to_cbor params) ])
    in
    match Peer.validate_own_grant cp "system/validate/dispatch-outbound" with
    | None -> "own grant did not validate"
    | Some own_grant -> sc (Sess.code_of (Peer.dispatch_outbound_handler cp c exec ~own_grant ~included:[]))
  in
  let resp ?(status = 200) result = { Model.root = Wire.make_response ~request_id:"x" ~status ~result; included = [] } in
  row ~check "D7 ANTECEDENT: an accepted, well-formed reentry response" (call (resp Wire.empty_params)) "200";
  row ~check "D7 ANTECEDENT: an accepted error response carrying its code" (call (resp ~status:404 (Wire.error_result "x"))) "200";
  row ~check "D7 an accepted error response with no code -> 502 protocol_error (§6.12)"
    (call (resp ~status:404 Wire.empty_params)) "502 protocol_error";
  row ~check "D7 an accepted response with no status -> 502 protocol_error"
    (call { Model.root = Model.make ~typ:"system/protocol/execute/response"
                           (Cbor.Map [ (Cbor.Text "request_id", Cbor.Text "x"); (Cbor.Text "result", Model.to_cbor Wire.empty_params) ]);
            included = [] })
    "502 protocol_error"

(* ── P: plain ───────────────────────────────────────────────────────────────── *)

let plain_pair () =
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let r = ref None in
  let th = Thread.create (fun () -> r := Some (Session.respond_plain b)) () in
  let i = Session.initiate_plain a in
  Thread.join th;
  let r = Option.get !r in
  Session.established i;
  Session.established r;
  (i, r)

(* Write [bytes] to a responder that runs [respond]; answer how it ended and whether it
   wrote anything. The opening is fed ONE byte at a time and nothing more is ever sent, so
   a responder that waits for a whole opening hangs and is reported "waited". *)
let opening (respond : Unix.file_descr -> Session.t) (bytes : string) =
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let out = Atomic.make "waited" in
  let _ : Thread.t =
    Thread.create
      (fun () ->
        Atomic.set out
          (match respond b with
           | _ -> "established"
           | exception Session.Abort _ -> "closed"
           | exception _ -> "ended");
        (try Unix.close b with _ -> ()))
      ()
  in
  String.iter (fun c -> (try ignore (Unix.write_substring a (String.make 1 c) 0 1) with _ -> ()); Thread.delay 0.02) bytes;
  let until = Unix.gettimeofday () +. 2.0 in
  while Atomic.get out = "waited" && Unix.gettimeofday () < until do Thread.delay 0.01 done;
  let r = Atomic.get out in
  let wrote =
    if r = "waited" then "?"
    else begin
      Unix.setsockopt_float a Unix.SO_RCVTIMEO 1.0;
      let buf = Bytes.create 64 in
      match Unix.read a buf 0 64 with 0 -> "no byte" | n -> Printf.sprintf "%d bytes" n | exception _ -> "no byte"
    end
  in
  (try Unix.close a with _ -> ());
  r ^ ", " ^ wrote

let p_rows ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  row ~check "P1 the known-answer vector: SHA-256(\"entity-core-plain/1\" || 00x32 || 01x32)"
    (Model.hex (Session.plain_binding ~r_i:(String.make 32 '\x00') ~r_r:(String.make 32 '\x01')))
    "917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5";
  let i, r = plain_pair () in
  check "P2 both ends of a plain channel hold one 32-byte binding value"
    (String.length (Session.binding i) = 32 && Session.binding i = Session.binding r);
  check "P2 ... named plain, not secure, DATA bodies up to 65,534"
    (Session.channel i = "plain" && (not (Session.secure i)) && i.Session.max_body = 65534);
  Session.write_frame i "hello";
  check "P2 a frame crosses it" (Session.read_frame r = `Frame "hello");
  Session.close_transport i; Session.close_transport r;
  let i2, r2 = plain_pair () in
  check "P3 C-0: a second plain connection has a different binding value" (Session.binding i2 <> Session.binding i);
  (* PLAIN §7: a responder proof replayed from an earlier plain connection -> the
     initiator's check fails *)
  let rp = Peer.create ~seed:(String.make 32 '\x95') ~open_grants:false () in
  let first_on (s : Session.t) = Peer.first_frame rp (Peer.conn_of_session s) in
  let verify_on (s : Session.t) env =
    match Peer.verify_first_frame ~channel:"plain" ~expect:rp.Peer.local_peer ~binding:(Session.binding s) env with
    | Ok _ -> "ok"
    | Error _ -> "end"
  in
  row ~check "P3 ANTECEDENT: a responder proof on its own plain connection" (verify_on i2 (first_on r2)) "ok";
  row ~check "P3 C-0: a responder proof replayed from an EARLIER plain connection" (verify_on i2 (first_on r)) "end";
  Session.close_transport i2; Session.close_transport r2;
  row ~check "P4 a plain responder: an HTTP request line is closed at its first byte, with no byte sent"
    (opening Session.respond_plain "G") "closed, no byte";
  row ~check "P4 a plain responder: an ecs opening is closed at its third byte" (opening Session.respond_plain "ECS") "closed, no byte";
  row ~check "P4 a plain responder: a TLS ClientHello's first byte is closed" (opening Session.respond_plain "\x16") "closed, no byte";
  row ~check "P4 an ecs responder refuses \"ECP\" at its third byte, with no byte sent" (opening Session.respond "ECP")
    "closed, no byte";
  row ~check "P4 a tls13 responder closes at a first byte that is not 0x16" (opening (fun fd -> Session.respond_tls fd) "E")
    "closed, no byte";
  row ~check "P4 a plain responder: a wrong version byte is closed" (opening Session.respond_plain "ECP\x02") "closed, no byte";
  (* a malformed message ends the session with no byte (§2, core §4.0) *)
  let i, r = plain_pair () in
  Session.write_raw i.Session.fd (Session.len16 3 ^ "\x02ab");
  check "P5 a CLOSE with a body ends the session" (match Session.read_frame r with exception Session.Abort _ -> true | _ -> false);
  Session.close_transport i; Session.close_transport r;
  let i, r = plain_pair () in
  Session.write_raw i.Session.fd (Session.len16 0);
  check "P5 a zero-length message ends the session" (match Session.read_frame r with exception Session.Abort _ -> true | _ -> false);
  Session.close_transport i; Session.close_transport r;
  let i, r = plain_pair () in
  Session.write_raw i.Session.fd (Session.len16 2 ^ "\x07x");
  check "P5 an unknown message type ends the session" (match Session.read_frame r with exception Session.Abort _ -> true | _ -> false);
  Session.close_transport i; Session.close_transport r;
  (* a CLOSE proves nothing over plain; it proves not-admitted over ecs (§4.0 Close (3)) *)
  let close_probe (i, r) =
    let io = Transport.make_io i in
    let _ : Thread.t = Thread.create (fun () -> Transport.finish io (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
    let _ : Thread.t =
      Thread.create (fun () -> match Session.read_frame r with `Frame _ -> (try Session.send_close r with _ -> ()) | _ -> ()) ()
    in
    let req = echo (rd_peer ()) ~rid:(Peer.random_request_id ()) other in
    let out = Transport.request ~deadline_s:3.0 io req in
    Session.close_transport i; Session.close_transport r;
    match out with `Reply _ -> "reply" | `Timeout -> "timeout" | `Closed -> "outcome unknown" | `Not_admitted -> "not admitted"
  in
  row ~check "P6 ANTECEDENT: over ecs a CLOSE with a request outstanding proves it was not admitted"
    (close_probe (Sess.pair ())) "not admitted";
  row ~check "P6 over plain a CLOSE proves nothing: the outstanding request's outcome is unknown"
    (close_probe (plain_pair ())) "outcome unknown";
  (* a response altered in transit is discarded (P-8: it verifies by its own bytes) *)
  let responder = Peer.create ~seed:(String.make 32 '\x92') ~open_grants:false () in
  let alter_probe alter =
    let i, r = plain_pair () in
    let io = Transport.make_io i in
    io.Transport.remote_of <- (fun () -> Some responder.Peer.identity.Identity.peer_entity);
    let _ : Thread.t = Thread.create (fun () -> Transport.finish io (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
    let _ : Thread.t =
      Thread.create
        (fun () ->
          match Session.read_frame r with
          | `Frame f ->
              let q = Wire.envelope_of_frame f in
              let rid = Option.value ~default:"" (Model.text_field q.Model.root "request_id") in
              let resp = Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params in
              let signed = Peer.sign_response responder ~request:(Model.envelope_name q) { Model.root = resp; included = [] } in
              (try Session.write_frame r (alter signed) with _ -> ())
          | _ -> ())
        ()
    in
    let req = echo (rd_peer ()) ~rid:(Peer.random_request_id ()) other in
    let out = Transport.request ~deadline_s:0.8 io req in
    Session.close_transport i; Session.close_transport r;
    match out with `Reply _ -> "accepted" | `Timeout -> "discarded" | _ -> "ended"
  in
  row ~check "P7 ANTECEDENT: a signed, named response over plain is accepted" (alter_probe Wire.frame_of_envelope) "accepted";
  row ~check "P7 a response whose status was altered in transit (and re-hashed) is discarded"
    (alter_probe (fun env ->
         let root = with_fields env.Model.root [ (Cbor.Text "status", Cbor.Uint 403L) ] in
         Wire.frame_of_envelope { env with Model.root }))
    "discarded";
  row ~check "P7 a response whose status was altered in transit (hash left) fails the boundary and is discarded"
    (alter_probe (fun env ->
         let f = Wire.frame_of_envelope env in
         let marker = "\x66status\x18\xc8" in
         match Str.search_forward (Str.regexp_string marker) f 0 with
         | k -> String.sub f 0 k ^ "\x66status\x19\x01\x93" ^ String.sub f (k + 8) (String.length f - k - 8)
         | exception Not_found -> f))
    "discarded";
  (* an ecs dial that fails never becomes plain (§4 rule 2) *)
  let sock, port = Transport.listen ~port:0 in
  let openings = ref [] in
  let _ : Thread.t =
    Thread.create
      (fun () ->
        let rec loop () =
          match Unix.accept sock with
          | fd, _ ->
              (try ignore (Session.respond_plain fd) with Session.Abort why -> openings := why :: !openings | _ -> ());
              (try Unix.close fd with _ -> ());
              loop ()
          | exception _ -> ()
        in
        loop ())
      ()
  in
  let res = Transport.open_session ~binding:Session.Ecs ~port ~expect:other.Identity.peer_id () in
  Thread.delay 0.3;
  (try Unix.close sock with _ -> ());
  check "P8 an ecs dial to a plain-only listener fails" (Result.is_error res);
  row ~check "P8 ... and is never redialed over plain: the listener saw ONE opening, refused as not plain"
    (String.concat "," !openings) "not a plain opening"

(* ── L: tls13 ───────────────────────────────────────────────────────────────── *)

(* RFC 8446 §7.1 HKDF-Expand-Label and §7.5's exporter, from scratch over digestif's HMAC:
   the independent computation the stub's exporter is checked against. *)
let hkdf_expand_label ~(hmac : key:string -> string -> string) ~hash_len secret label context len =
  let label = "tls13 " ^ label in
  let info =
    String.init 2 (fun i -> Char.chr ((len lsr (8 * (1 - i))) land 0xff))
    ^ String.make 1 (Char.chr (String.length label)) ^ label
    ^ String.make 1 (Char.chr (String.length context)) ^ context
  in
  let rec go prev i acc =
    if String.length acc >= len then String.sub acc 0 len
    else
      let t = hmac ~key:secret (prev ^ info ^ String.make 1 (Char.chr i)) in
      go t (i + 1) (acc ^ t)
  in
  ignore hash_len;
  go "" 1 ""

let exporter ?(stock = false) ~cipher ~exporter_secret label =
  let sha384 = String.length exporter_secret = 48 || Str.string_match (Str.regexp ".*SHA384") cipher 0 in
  let hmac ~key m =
    if sha384 then Digestif.SHA384.(to_raw_string (hmac_string ~key m)) else Digestif.SHA256.(to_raw_string (hmac_string ~key m))
  in
  let hash_empty = if sha384 then Hash.sha384 "" else Hash.sha256 "" in
  let hl = String.length hash_empty in
  (* Derive-Secret(exporter_master_secret, label, "") = Expand-Label(.., label, Hash(""), Hash.length).
     [stock] is F104's defect: the empty string where §7.5 requires Hash(""). *)
  let derived = hkdf_expand_label ~hmac ~hash_len:hl exporter_secret label (if stock then "" else hash_empty) hl in
  hkdf_expand_label ~hmac ~hash_len:hl derived "exporter" hash_empty 32

let tls_pair ?igroups ?rgroups () =
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let r = ref (Error "none") in
  let th =
    Thread.create (fun () -> r := (match Session.respond_tls ?groups:rgroups b with s -> Ok s | exception e -> Error (Printexc.to_string e))) ()
  in
  let i = match Session.initiate_tls ?groups:igroups a with s -> Ok s | exception e -> Error (Printexc.to_string e) in
  Thread.join th;
  (i, !r, a, b)

(* Our end against the test kit's looser OpenSSL end over a socketpair. [ours] runs on one
   fd, [adv] on the other; answers "ours: <ok|refused>" and the adversary's outcome. *)
let versus ~(ours : Unix.file_descr -> Session.t) ~(adv : Unix.file_descr -> Session.Tls.conn) =
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let advr = ref None in
  let th = Thread.create (fun () -> advr := Some (match adv b with c -> Ok c | exception Failure w -> Error w)) () in
  let mine = match ours a with s -> Ok s | exception Session.Abort w -> Error w | exception e -> Error (Printexc.to_string e) in
  (try Unix.shutdown a Unix.SHUTDOWN_ALL with _ -> ());
  Thread.join th;
  (try Unix.close a with _ -> ());
  (try Unix.close b with _ -> ());
  (mine, Option.get !advr)

let l_rows ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  (match tls_pair () with
   | Ok i, Ok r, _, _ ->
       check "L1 a tls13 channel: both ends hold one 32-byte binding value"
         (String.length (Session.binding i) = 32 && Session.binding i = Session.binding r);
       check "L1 ... named tls13, secure, DATA bodies up to 65,534"
         (Session.channel i = "tls13" && Session.secure i && i.Session.max_body = 65534);
       let c = Option.get !Session.tls_last in
       let group, cipher, alpn, es, resumed = Session.Tls.info c in
       row ~check "L1 the negotiated group" group "X25519MLKEM768";
       row ~check "L1 ALPN" alpn "entity-core/1";
       check "L1 a full handshake, not resumed" (not resumed);
       check "L1 the record's suite is the cipher suite" (i.Session.suite = Some cipher || r.Session.suite = Some cipher);
       row ~check "L2 the exporter = RFC 8446 §7.5 from scratch over the key log's EXPORTER_SECRET"
         (Model.hex (exporter ~cipher ~exporter_secret:(unhex es) "EXPORTER-Channel-Binding"))
         (Model.hex (Session.binding i));
       check "L2 ... and differs from F104's stock reading (Derive-Secret over \"\")"
         (exporter ~stock:true ~cipher ~exporter_secret:(unhex es) "EXPORTER-Channel-Binding" <> Session.binding i);
       Session.write_frame i "over tls";
       check "L3 a frame crosses it" (Session.read_frame r = `Frame "over tls");
       Session.send_close i;
       check "L3 CLOSE is the core's message, not close_notify" (Session.read_frame r = `Close);
       Session.close_transport i; Session.close_transport r
   | i, r, _, _ ->
       let e = function Ok _ -> "ok" | Error w -> w in
       check ("L1 a tls13 channel is established: initiator " ^ e i ^ ", responder " ^ e r) false);
  (* tls13 §3: close_notify after sending and receiving CLOSE, and never on an abort. Read
     at the raw socket under the TLS stream: a record arriving = a byte was sent. *)
  let after_end ~orderly =
    match tls_pair () with
    | Ok i, Ok r, _, _ ->
        if orderly then begin
          Session.send_close i;
          ignore (Session.read_frame r);
          Session.send_close r;
          ignore (Session.read_frame i)
        end
        else Session.kill r;
        Session.close_transport r;
        let fd = i.Session.fd in
        let got =
          match Unix.select [ fd ] [] [] 2.0 with
          | [], _, _ -> "nothing"
          | _ -> (
              let b = Bytes.create 64 in
              match Unix.read fd b 0 64 with 0 -> "no byte" | n -> Printf.sprintf "%d bytes" n | exception _ -> "no byte")
        in
        Session.close_transport i;
        if got = "no byte" || got = "nothing" then "no byte" else "a record"
    | _ -> "no channel"
  in
  row ~check "L3 ANTECEDENT: after sending and receiving CLOSE the responder sends close_notify" (after_end ~orderly:true)
    "a record";
  row ~check "L3 an aborted tls13 session ends with no byte sent (no close_notify)" (after_end ~orderly:false) "no byte";
  (* the shared vector (tools/spike/tls13-vector, go crypto/tls x patched haskell tls) *)
  let vec_es =
    unhex "feb72dfeb79848eab903db92d3ad721e4a2f01e21ec643943625b0531f9aa014df6d0aef3d030981609d115276f7efbb"
  in
  row ~check "L4 the vector's exporter from its EXPORTER_SECRET (TLS_AES_256_GCM_SHA384)"
    (Model.hex (exporter ~cipher:"TLS_AES_256_GCM_SHA384" ~exporter_secret:vec_es "EXPORTER-Channel-Binding"))
    "f0add952476adce55a21f10798a927fafe80e44be7f14f6f1be3b0ed1d02b3c6";
  row ~check "L4 ... and the stock tls 2.4.3 value the vector pins as the defect"
    (Model.hex (exporter ~stock:true ~cipher:"TLS_AES_256_GCM_SHA384" ~exporter_secret:vec_es "EXPORTER-Channel-Binding"))
    "a407ee27a09cad34e41c5c1c5b6353301a4c3d5ba9ebffddb1d1e3bec54c6baf";
  let vp = Peer.create ~seed:(unhex "f22e52224dc077607b2c9b33f9589773380c92aaff2c8396b8e13ab393485f60") ~open_grants:false () in
  let vconn =
    Peer.new_conn ~binding:(unhex "f0add952476adce55a21f10798a927fafe80e44be7f14f6f1be3b0ed1d02b3c6") ~channel:"tls13" ()
  in
  let ff = Peer.first_frame ~timestamp:1760486400000L vp vconn in
  (* C DRAFT 5 item 7a (2026-10-25): the vector predates the removal of `algorithm` from
     system/signature, so its frame's signature carries "algorithm": "ed25519" and this
     peer's no longer does. The row is re-pointed, count unchanged: this peer's frame with
     that ONE member restored on the signature must be byte-exact with the vector, so every
     other byte is still pinned. Drop [with_algorithm] when the vector is regenerated. *)
  let with_algorithm (env : Model.envelope) =
    { env with
      Model.included =
        List.map
          (fun (k, (e : Model.entity)) ->
            match e.Model.typ, e.Model.data with
            | "system/signature", Cbor.Map kvs ->
                let e' = Model.make ~typ:e.Model.typ (Cbor.Map (kvs @ [ (Cbor.Text "algorithm", Cbor.Text "ed25519") ])) in
                (e'.Model.hash, e')
            | _ -> (k, e))
          env.Model.included }
  in
  let payload = Wire.frame_of_envelope (with_algorithm ff) in
  let n = String.length payload in
  let framed = String.init 4 (fun i -> Char.chr ((n lsr (8 * (3 - i))) land 0xff)) ^ payload in
  (* the vector file, read where the repo is mounted; its absence is a FAILED row, never a skip *)
  let vector_frame =
    match In_channel.with_open_bin "/work/tools/spike/tls13-vector/tls13-exporter-vector.json" In_channel.input_all with
    | json -> (
        match Str.search_forward (Str.regexp "\"frame_hex\": *\"\\([0-9a-f]+\\)\"") json 0 with
        | _ -> Some (unhex (Str.matched_group 1 json))
        | exception Not_found -> None)
    | exception _ -> None
  in
  row ~check "L4 the vector's first frame, rebuilt by this peer's own constructor (+ the pre-C-DRAFT-5 `algorithm` member), byte-exact (SHA-256 of the frame)"
    (Digestif.SHA256.(to_hex (digest_string framed)))
    (match vector_frame with Some f -> Digestif.SHA256.(to_hex (digest_string f)) | None -> "the vector file is unreadable");
  (* TLS13 §6's refusals against the looser end *)
  let ok_or = function Ok _ -> "ok" | Error _ -> "refused" in
  let mine, _ =
    versus ~ours:(fun fd -> Session.initiate_tls ~groups:"X25519MLKEM768:X25519" fd)
      ~adv:(fun fd -> Session.Tls.adv true fd "X25519MLKEM768" "entity-core/1" false "" None)
  in
  row ~check "L5 ANTECEDENT: an initiator offering hybrid AND classical, to a hybrid server -> completes" (ok_or mine) "ok";
  let mine, adv =
    versus ~ours:(fun fd -> Session.initiate_tls ~groups:"X25519MLKEM768:X25519" fd)
      ~adv:(fun fd -> Session.Tls.adv true fd "X25519" "entity-core/1" false "" None)
  in
  row ~check "L5 a responder completing with a classical-only group: the initiator's post-handshake check ends it"
    (ok_or mine ^ (match mine with Error w -> " (" ^ w ^ ")" | Ok _ -> ""))
    "refused (tls13: the negotiated group is not X25519MLKEM768)";
  check "L5 ... the handshake itself completed at the looser server (the check is post-handshake)" (Result.is_ok adv);
  let mine, _ =
    versus ~ours:(fun fd -> Session.respond_tls fd) ~adv:(fun fd -> Session.Tls.adv false fd "X25519" "entity-core/1" false "" None)
  in
  row ~check "L5 a client offering only a classical group: no channel at our responder" (ok_or mine) "refused";
  let mine, adv =
    versus ~ours:(fun fd -> Session.respond_tls fd) ~adv:(fun fd -> Session.Tls.adv false fd "X25519MLKEM768" "" false "" None)
  in
  row ~check "L6 ALPN absent (client offers none): our responder ends the connection" (ok_or mine) "refused";
  check "L6 ... after a completed TLS handshake (the check is ours, not the stack's)" (Result.is_ok adv);
  let mine, _ =
    versus ~ours:(fun fd -> Session.respond_tls fd) ~adv:(fun fd -> Session.Tls.adv false fd "X25519MLKEM768" "h2" false "" None)
  in
  row ~check "L6 ALPN different (h2): no channel" (ok_or mine) "refused";
  let mine, _ =
    versus ~ours:(fun fd -> Session.initiate_tls fd) ~adv:(fun fd -> Session.Tls.adv true fd "X25519MLKEM768" "" false "" None)
  in
  row ~check "L6 a server selecting no ALPN: our initiator ends the connection" (ok_or mine) "refused";
  (* a PSK and early data: get a ticket from a resuming server, then present it to ours.
     A fresh ticket per probe: one that offers 0-RTT is single-use. *)
  let fresh_session () =
    let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let th =
      Thread.create
        (fun () ->
          try
            let s = Session.Tls.adv true b "X25519MLKEM768" "entity-core/1" true "" None in
            ignore (Session.Tls.write s "x" 0 1)
          with _ -> ())
        ()
    in
    let cli = Session.Tls.adv false a "X25519MLKEM768" "entity-core/1" true "" None in
    let buf = Bytes.create 1 in
    ignore (Session.Tls.read cli buf 0 1);
    Thread.join th;
    let s = Session.Tls.adv_session cli in
    Unix.close a; Unix.close b;
    s
  in
  let sess = fresh_session () in
  check "L7 ANTECEDENT: the looser server issued a resumable session" (sess <> None);
  (* control: the same session IS resumed by a server that keeps tickets -- the probe can resume *)
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let th2 = Thread.create (fun () -> try ignore (Session.Tls.adv true b "X25519MLKEM768" "entity-core/1" true "" None) with _ -> ()) () in
  let c2 = (try Some (Session.Tls.adv false a "X25519MLKEM768" "entity-core/1" true "" sess) with _ -> None) in
  Thread.join th2;
  let _, _, _, _, res2 = match c2 with Some c -> Session.Tls.info c | None -> ("", "", "", "", false) in
  Unix.close a; Unix.close b;
  check "L7 CONTROL: the same session IS resumed by a server that keeps tickets (the probe can resume)" res2;
  (* control: 0-RTT data with that session IS accepted by the ticket server *)
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let srv3 = ref (Error "none") in
  let th3 =
    Thread.create
      (fun () -> srv3 := (try Ok (Session.Tls.adv true b "X25519MLKEM768" "entity-core/1" true "" None) with Failure w -> Error w))
      ()
  in
  let s3 = fresh_session () in
  let c3 = (try Ok (Session.Tls.adv false a "X25519MLKEM768" "entity-core/1" true "early!" s3) with Failure w -> Error w) in
  Thread.join th3;
  (* status 0 = never sent, 1 = sent and rejected, 2 = accepted. The kit's server never
     reads 0-RTT, so it rejects; what this control shows is that the probe SENDS it. *)
  check
    ("L7 CONTROL: on a fresh ticket the probe sends 0-RTT data (status: sent)"
     ^ (match c3, !srv3 with Ok _, Ok _ -> "" | Error w, _ | _, Error w -> " (" ^ w ^ ")"))
    (match c3 with Ok c -> Session.Tls.adv_early_status c <> 0 | Error _ -> false);
  Unix.close a; Unix.close b;
  (* the ticket alone, then the ticket with 0-RTT data, offered to OUR responder *)
  let mine, adv =
    versus ~ours:(fun fd -> Session.respond_tls fd)
      ~adv:(fun fd -> Session.Tls.adv false fd "X25519MLKEM768" "entity-core/1" true "" sess)
  in
  check
    ("L7 a PSK offered: our responder completes a FULL handshake"
     ^ match mine with Ok _ -> "" | Error w -> " (ours: " ^ w ^ ")")
    (Result.is_ok mine);
  (match adv with
   | Ok c -> let _, _, _, _, resumed = Session.Tls.info c in check "L7 ... the client sees it not resumed" (not resumed)
   | Error w -> check ("L7 the PSK client completed: " ^ w) false);
  (match mine with Ok s -> Session.close_transport s | Error _ -> ());
  let mine, adv =
    versus ~ours:(fun fd -> Session.respond_tls fd)
      ~adv:(let s4 = fresh_session () in fun fd -> Session.Tls.adv false fd "X25519MLKEM768" "entity-core/1" true "early!" s4)
  in
  check
    ("L7 a PSK offered with early data: our responder completes a FULL handshake"
     ^ match mine with Ok _ -> "" | Error w -> " (ours: " ^ w ^ ")")
    (Result.is_ok mine);
  (match adv with
   | Ok c ->
       let _, _, _, _, resumed = Session.Tls.info c in
       check "L7 ... not resumed (the client sees a full handshake)" (not resumed);
       row ~check "L7 ... and its 0-RTT data was SENT and REJECTED"
         (match Session.Tls.adv_early_status c with 0 -> "not sent" | 1 -> "rejected" | _ -> "accepted") "rejected"
   | Error w -> check ("L7 the PSK client completed: " ^ w) false);
  (match mine with Ok s -> Session.close_transport s | Error _ -> ())

(* ── W: the rules over the wire, per binding ────────────────────────────────── *)

let w_rows ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  List.iter
    (fun binding ->
      let name = Session.binding_name binding in
      let p, port = Sess.serve ~seed:(String.make 32 '\x93') ~conformance:true ~binding () in
      let who = Identity.of_seed (String.make 32 '\x94') in
      (match Sess.connect_as ~binding ~port ~expect:p.Peer.local_peer who with
       | c ->
           check (Printf.sprintf "W1 %s: the responder's proof names %s" name name)
             (match Peer.the_proof c.Sess.first.Model.included with
              | Some pr -> Model.field pr "channel" = Some (Cbor.Text name)
              | None -> false);
           let ask env =
             match Sess.rpc_env c env with
             | Some e -> (sc (Sess.answer_of e), M1_draft7.response_signed p e && named e = Some (Model.envelope_name env))
             | None -> ("NO FRAME", false)
           in
           let s, signed = ask (echo p ~rid:"w1" who) in
           row ~check (Printf.sprintf "W2 %s: own request, no expires_at" name) s
             (if Session.secure c.Sess.s then "200" else "400 invalid_request");
           check (Printf.sprintf "W2 %s: ... the answer is signed and names the request" name) signed;
           let s, _ = ask (echo p ~rid:"w2" ~extra:(exp_in 60_000L) who) in
           row ~check (Printf.sprintf "W2 %s: own request with a live expires_at" name) s "200";
           let s, _ = ask (req p ~rid:"w3" ~uri:"system/tree" ~op:"bogus" ~extra:(exp_in 60_000L @ once) who) in
           row ~check (Printf.sprintf "W3 %s: once + an unimplemented operation" name) s "501 unsupported_operation";
           (* a response arriving at the responder is never answered *)
           let resp = { Model.root = Wire.make_response ~request_id:"zz" ~status:200 ~result:Wire.empty_params; included = [] } in
           Sess.send c resp;
           let s, _ = ask (echo p ~rid:"w4" ~extra:(exp_in 60_000L) who) in
           row ~check (Printf.sprintf "W4 %s: a stray response is not answered (the next frame answers the next request)" name)
             s "200";
           let prefix = "/" ^ p.Peer.local_peer ^ "/system/connection/" ^ who.Identity.peer_id ^ "/" in
           let rec_ =
             match Store.listing p.Peer.store ~prefix with
             | (seg, _, _) :: _ -> (
                 match Store.get_at p.Peer.store ~path:(prefix ^ seg) with
                 | Some e -> (
                     match Option.bind (Model.field e "parameters") (fun m -> Model.map_get m "channel") with
                     | Some (Cbor.Text ch) -> ch
                     | _ -> "-")
                 | None -> "none")
             | [] -> "none"
           in
           row ~check (Printf.sprintf "W5 %s: system/connection.parameters.channel" name) rec_ name;
           Sess.close c
       | exception Failure w -> check (Printf.sprintf "W1 %s: a session is established (%s)" name w) false))
    [ Session.Ecs; Session.Tls13; Session.Plain ]

let fold ~check =
  d_rows ~check;
  p_rows ~check;
  l_rows ~check;
  w_rows ~check
