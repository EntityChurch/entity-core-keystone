(* K-29-1 alignment (2026-10-16): ONE reading per point for the M1 cohort, on top of
   carried-request DRAFT 7 (test/m1_draft7.ml). Each AL row was run against the DRAFT 7
   source first (green from the start = evidence; red = this peer diverged and was fixed);
   a row green from the start was then shown red under a plant of the other reading.

     AL-1  403 request_expired right after the author's signature, before
           unresolvable_grantee, chain_depth_exceeded and every chain refusal
     AL-2  `once` with no `author` -> 400 invalid_request on the connect path too
     AL-3  a response failing the receive boundary: discarded, counted, NO frame back
     AL-4  a response is routed by request_id AND its `request` name
     AL-5  a response's signature is the one targeting its root (F127; until the fold
           this was the switch's legacy-arm test, and the arm is gone)
     AL-6  a mistyped EXECUTE: after 503 session_closing, before the address gate
     AL-7  the served execute / hello / authenticate types carry audience / once_max_ms *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let row = M1_draft7.row
let sc = M1_draft7.sc
let with_fields = M1_draft7.with_fields
let other = M1_draft7.other
let third = M1_draft7.third
let echo = M1_draft7.echo
let exp_in = M1_draft7.exp_in
let once = M1_draft7.once
let named = M1_draft7.named

let expired () = exp_in (Int64.neg (Int64.add Capability.skew_ms 5_000L))

(* An echo authored by [by] presenting [chain] (leaf first) as its capability, every
   chain entity carried in `included`. *)
let echo_chain (p : Peer.t) ?(rid = "al") ?(extra = []) ?(bad = false) (by : Identity.t) (chain : Model.entity list) =
  let leaf = List.hd chain in
  let exec =
    Wire.make_execute ~request_id:rid ~uri:"system/validate/echo" ~operation:"echo"
      ~params:(Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ]))
      ~author:by.Identity.identity_hash ~audience:p.Peer.local_peer ~capability:leaf.Model.hash ()
  in
  let exec = with_fields exec extra in
  let sg = if bad then sign_as third by.Identity.peer_entity exec else Identity.sign_entity by exec in
  { Model.root = exec; included = inc (chain @ [ p.Peer.identity.Identity.peer_entity; by.Identity.peer_entity; sg ]) }

let all_grant () = [ Peer.grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] () ]

(* ── AL-1 ──────────────────────────────────────────────────────────────────── *)

let al1 ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x7b') in
  let conn = Sess.establish p who in
  let d env = match Peer.dispatch p conn env with Some r -> Sess.answer_of r | None -> (-1, "NONE") in
  (* a token whose grantee is malformed: unresolvable *)
  let cap, capsig = Peer.mint_token p ~grantee_hash:"\x00abcd" ~grants:(all_grant ()) () in
  let unres extra = echo_chain p ~extra other [ cap; capsig ] in
  row ~check "AL1a ANTECEDENT: a live request whose grantee does not resolve"
    (sc (d (unres (exp_in 60_000L)))) "401 unresolvable_grantee";
  row ~check "AL1a an EXPIRED request whose capability's grantee does not resolve"
    (sc (d (unres (expired ())))) "403 request_expired";
  (* an over-deep chain: 66 tokens linked by `parent`, the leaf granted to the author *)
  let deep =
    let rec go acc parent n =
      if n = 0 then acc
      else
        let grantee = if n = 1 then other.Identity.identity_hash else p.Peer.identity.Identity.identity_hash in
        let t, s = Peer.mint_token p ~grantee_hash:grantee ?parent ~grants:(all_grant ()) () in
        go (t :: s :: acc) (Some t.Model.hash) (n - 1)
    in
    go [] None 66
  in
  (* [deep] is leaf-first: the last token minted heads the list *)
  let deep_req extra = echo_chain p ~extra other deep in
  row ~check "AL1b ANTECEDENT: a live request whose chain is over-deep"
    (sc (d (deep_req (exp_in 60_000L)))) "400 chain_depth_exceeded";
  row ~check "AL1b an EXPIRED request whose chain is over-deep"
    (sc (d (deep_req (expired ())))) "403 request_expired";
  row ~check "AL1c an EXPIRED request with a bad author signature (unchanged)"
    (sc (d (echo_chain p ~bad:true ~extra:(expired ()) other [ cap; capsig ]))) "401 authentication_failed"

(* ── AL-2, AL-6 in-process ─────────────────────────────────────────────────── *)

let renew ?(rid = "rn") extra = { Model.root = with_fields (Sess.connect_exec ~rid "renew" Wire.empty_params) extra; included = [] }

let al2_al6 ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x7b') in
  let conn = Sess.establish p who in
  let d ?(c = conn) env = match Peer.dispatch p c env with Some r -> Sess.answer_of r | None -> (-1, "NONE") in
  row ~check "AL2b ANTECEDENT: renew on an established session" (sc (d (renew []))) "200";
  row ~check "AL2b ANTECEDENT: renew with once: false (read as absent)" (sc (d (renew [ (Cbor.Text "once", Cbor.Bool false) ]))) "200";
  (* 0.8.3.40 (`once` leaves the core): §4.7 step 4 no longer refuses `once: true`; it is an
     unknown member, ignored (§2.10). Re-derived, count unchanged. BEFORE (until
     2026-12-01): "AL2b renew carrying once: true (no author)" -> 400 invalid_request. *)
  row ~check "AL2b renew carrying once: true (no author): ignored, served (0.8.3.40)" (sc (d (renew once))) "200";
  row ~check "AL2b renew carrying once: true and expires_at: expires_at's refusal (D-13), once changes nothing"
    (sc (d (renew (once @ exp_in 60_000L)))) "400 invalid_request";
  (* Re-pointed by amendment DRAFT 2 D-7 (count unchanged): `once: true` on a connect
     operation is judged at §4.7 step 4, after operation-existence (step 2), so an
     unimplemented one is 501 -- it was 400 here, judged ahead of the operation. *)
  row ~check "AL2b ping carrying once: true (no author) -> operation-existence first (D-7)"
    (sc (d { Model.root = with_fields (Sess.connect_exec ~rid:"pg" "ping" Wire.empty_params) once; included = [] }))
    "501 unsupported_operation";
  (* AL-6: a mistyped member against an address that fails the gate *)
  let bad_uri ?(op = Cbor.Uint 7L) uri = echo p ~extra:[ (Cbor.Text "uri", Cbor.Text uri); (Cbor.Text "operation", op) ] who in
  row ~check "AL6b ANTECEDENT: a well-typed request to /foo/app/x is the address gate's"
    (sc (d (bad_uri ~op:(Cbor.Text "echo") "/foo/app/x"))) "400 invalid_path";
  row ~check "AL6b a mistyped operation whose uri also fails the address gate"
    (sc (d (bad_uri "/foo/app/x"))) "400 invalid_request";
  row ~check "AL6b a mistyped expires_at whose uri also fails the address gate"
    (sc (d (echo p ~extra:[ (Cbor.Text "uri", Cbor.Text "/foo/app/x"); (Cbor.Text "expires_at", Cbor.Text "x") ] who)))
    "400 invalid_request";
  row ~check "AL6b a non-text uri (the address cannot be read)"
    (sc (d (echo p ~extra:[ (Cbor.Text "uri", Cbor.Uint 3L) ] who))) "400 invalid_request";
  row ~check "AL6c a mistyped EXECUTE on a session not established: structure before the 401"
    (sc (d ~c:(Peer.new_conn ()) (echo p ~extra:[ (Cbor.Text "operation", Cbor.Uint 7L) ] who))) "400 invalid_request";
  row ~check "AL6d a mistyped connect operation (renew with a text expires_at)"
    (sc (d (renew [ (Cbor.Text "expires_at", Cbor.Text "x") ]))) "400 invalid_request"

(* ── AL-2, AL-6 over the wire ─────────────────────────────────────────────── *)

let al_wire ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let p, port = Sess.serve ~seed:(String.make 32 '\x6e') ~conformance:true () in
  let who = Identity.of_seed (String.make 32 '\x7b') in
  let c = Sess.connect_as ~port ~expect:p.Peer.local_peer who in
  let signed_named env r =
    match r with Some e -> M1_draft7.response_signed p e && named e = Some (Model.envelope_name env) | None -> false
  in
  let rn = renew ~rid:"rw" once in
  let r = Sess.rpc_env c rn in
  (* 0.8.3.40: served (was 400 invalid_request until 2026-12-01). *)
  row ~check "AL2a wire: an established session's renew carrying once: true is served (0.8.3.40)"
    (match r with Some e -> sc (Sess.answer_of e) | None -> "NO FRAME") "200";
  check "AL2a ... signed and named" (signed_named rn r);
  let mt = echo p ~rid:"mw" ~extra:[ (Cbor.Text "uri", Cbor.Text "/foo/app/x"); (Cbor.Text "operation", Cbor.Uint 7L) ] who in
  let r = Sess.rpc_env c mt in
  row ~check "AL6b wire: a mistyped operation whose uri fails the address gate"
    (match r with Some e -> sc (Sess.answer_of e) | None -> "NO FRAME") "400 invalid_request";
  check "AL6b wire ... signed and named" (signed_named mt r);
  Sess.close c;
  (* AL-6 on a closing session: 503 first *)
  let i, r = Sess.pair () in
  let io = Transport.make_io ~peer:p r in
  io.Transport.closing <- true;
  let _ : Thread.t = Thread.create (fun () -> ignore (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
  let req = echo p ~rid:"cm" ~extra:[ (Cbor.Text "operation", Cbor.Uint 7L) ] who in
  Session.write_frame i (Wire.frame_of_envelope req);
  (match Session.read_frame i with
   | `Frame f ->
       let e = Wire.envelope_of_frame f in
       row ~check "AL6a a mistyped EXECUTE on a closing session" (sc (Sess.answer_of e)) "503 session_closing";
       check "AL6a ... signed and named" (M1_draft7.response_signed p e && named e = Some (Model.envelope_name req))
   | _ -> check "AL6a a mistyped EXECUTE on a closing session -> a frame" false);
  Session.close_transport i

(* ── AL-3, AL-4, AL-5: the caller ──────────────────────────────────────────── *)

(* The caller [io] (a real peer's, so it would sign anything it wrote) sends one request;
   the other end answers it with [answer]'s bytes, then waits up to 1 s for anything the
   caller writes back. Answers (outcome, wrote_back). *)
let probe (answer : Model.envelope -> string) =
  let responder = Identity.of_seed (String.make 32 '\x6f') in
  let caller = rd_peer () in
  let i, r = Sess.pair () in
  let io = Transport.make_io ~peer:caller i in
  io.Transport.remote_of <- (fun () -> Some responder.Identity.peer_entity);
  let _ : Thread.t = Thread.create (fun () -> ignore (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
  let wrote_back = ref "none" in
  let th =
    Thread.create
      (fun () ->
        match Session.read_frame r with
        | `Frame f -> (
            (try Session.write_frame r (answer (Wire.envelope_of_frame f)) with _ -> ());
            Unix.setsockopt_float r.Session.fd Unix.SO_RCVTIMEO 1.0;
            match Session.read_frame r with
            | `Frame b -> wrote_back := (try sc (Sess.answer_of (Wire.envelope_of_frame b)) with _ -> "a frame")
            | `Close -> wrote_back := "close"
            | `Oversize _ -> wrote_back := "oversize"
            | exception _ -> ())
        | _ -> ())
      ()
  in
  let req = echo caller ~rid:(Peer.random_request_id ()) responder in
  let out = Transport.request ~deadline_s:0.6 io req in
  Thread.join th;
  Session.close_transport i; Session.close_transport r;
  ((match out with `Reply _ -> "accepted" | `Timeout -> "timed out" | `Closed -> "closed" | `Not_admitted -> "not admitted"), !wrote_back)

let al_caller ~check =
  let responder = Identity.of_seed (String.make 32 '\x6f') in
  let resp ?rid (q : Model.envelope) =
    let rid = match rid with Some r -> r | None -> Option.value ~default:"" (Model.text_field q.Model.root "request_id") in
    Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params
  in
  let signed_named ?rid ?(name = true) (q : Model.envelope) =
    let base = resp ?rid q in
    let root = if name then with_fields base [ (Cbor.Text "request", Cbor.Bytes (Model.envelope_name q)) ] else base in
    { Model.root; included = inc [ Identity.sign_entity responder root ] }
  in
  let fr = Wire.frame_of_envelope in
  let extra_env_key q =
    match Cbor.decode (fr (signed_named q)) with
    | Cbor.Map kvs -> Cbor.encode (Cbor.Map (kvs @ [ (Cbor.Text "x", Cbor.Uint 1L) ]))
    | _ -> ""
  in
  (* AL-3 *)
  let ok = probe (fun q -> fr (signed_named q)) in
  row ~check "AL3 ANTECEDENT: a genuine signed, named response is accepted" (fst ok) "accepted";
  let before = Atomic.get Transport.discarded_responses in
  let out, back = probe extra_env_key in
  row ~check "AL3a a signed, named response with an extra key in its envelope map: NO frame written back" back "none";
  row ~check "AL3a ... the outstanding request times out" out "timed out";
  check "AL3a ... the discard counter rises" (Atomic.get Transport.discarded_responses > before);
  let _, back =
    probe (fun q ->
        match Cbor.decode (fr (signed_named q)) with
        | Cbor.Map kvs -> Cbor.encode (Cbor.Map (List.filter (fun (k, _) -> k = Cbor.Text "root") kvs @ [ (Cbor.Text "included", Cbor.Map []) ]))
        | _ -> "")
  in
  row ~check "AL3b a response with included: {}: NO frame written back" back "none";
  let _, back = probe (fun q -> M1_rx.splice (M1_rx.raw_enc (Cbor.decode (fr (signed_named q)))) "\x66status" "\x78\x06status") in
  row ~check "AL3c a non-canonical response (a non-minimal head): NO frame written back" back "none";
  (* the control: a non-response frame failing the boundary is still answered *)
  let _, back =
    probe (fun q ->
        match Cbor.decode (fr q) with
        | Cbor.Map kvs -> Cbor.encode (Cbor.Map (kvs @ [ (Cbor.Text "x", Cbor.Uint 1L) ]))
        | _ -> "")
  in
  row ~check "AL3d CONTROL: an EXECUTE with an extra envelope key IS answered (the probe sees a write-back)"
    back "400 invalid_request";
  row ~check "AL3e CONTROL: a frame that is not CBOR is answered" (snd (probe (fun _ -> "\xff\xff"))) "400 invalid_request";
  (* AL-4 *)
  let before = Atomic.get Transport.discarded_responses in
  row ~check "AL4 a signed response naming the outstanding envelope under ANOTHER request_id: the request times out"
    (fst (probe (fun q -> fr (signed_named ~rid:"0123456789abcdef0123456789abcdef" q)))) "timed out";
  check "AL4 ... discarded and counted" (Atomic.get Transport.discarded_responses > before);
  (* AL-5 *)
  let other_sig (q : Model.envelope) =
    let target = Model.make ~typ:"test/grant-token" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
    { Model.root = resp q; included = inc [ target; Identity.sign_entity responder target ] }
  in
  (* AL-5 after the fold (F127, §3.3: "The signature is one whose `target` is the
     response's root"). AL5a read "trigger OFF: ... heard" and AL5c "trigger ON:
     discarded"; with the switch gone both arms are one, and AL5d is the F127 row proper:
     a NAMED response whose only signature by the responder is over another entity. *)
  row ~check "AL5a no request, a signature targeting ANOTHER entity -> discarded"
    (fst (probe (fun q -> fr (other_sig q)))) "timed out";
  row ~check "AL5b no request, a signature targeting the ROOT -> discarded"
    (fst (probe (fun q -> fr (signed_named ~name:false q)))) "timed out";
  let named_other_sig (q : Model.envelope) =
    let root = with_fields (resp q) [ (Cbor.Text "request", Cbor.Bytes (Model.envelope_name q)) ] in
    let target = Model.make ~typ:"test/grant-token" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
    { Model.root; included = inc [ target; Identity.sign_entity responder target ] }
  in
  row ~check "AL5d F127: named, signed by the responder only over a grant token -> discarded"
    (fst (probe (fun q -> fr (named_other_sig q)))) "timed out"

(* ── AL-7 ──────────────────────────────────────────────────────────────────── *)

let al7 ~check =
  let fld name f =
    Option.bind (List.assoc_opt name Type_defs.all) (fun e -> Option.bind (Model.field e "fields") (fun fs -> Model.map_get fs f))
  in
  let decl name f = match fld name f with
    | Some m -> (Model.map_get m "type_ref", Model.map_get m "optional")
    | None -> (None, None)
  in
  check "AL7 execute declares audience: system/peer-id, optional (the oracle's render)"
    (decl "system/protocol/execute" "audience" = (Some (Cbor.Text "system/peer-id"), Some (Cbor.Bool true)));
  (* 0.8.3.40 (TYPE-SYSTEM 4.12 §9.2, §9.3): hello and authenticate no longer declare
     `once_max_ms`. BEFORE (until 2026-12-01): each declared it primitive/uint, optional. *)
  check "AL7 hello declares no once_max_ms (0.8.3.40)"
    (decl "system/protocol/connect/hello" "once_max_ms" = (None, None));
  check "AL7 authenticate declares no once_max_ms (0.8.3.40)"
    (decl "system/protocol/connect/authenticate" "once_max_ms" = (None, None));
  let p = rd_peer () in
  check "AL7 ... and the hello this peer SENDS carries no once_max_ms (once is not offered)"
    (Model.field (Peer.hello_entity p) "once_max_ms" = None)

let align ~check =
  al1 ~check;
  al2_al6 ~check;
  al_wire ~check;
  al_caller ~check;
  al7 ~check
