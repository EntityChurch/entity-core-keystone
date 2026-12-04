(* Test helpers for the session (core §4.0, 0.8.3.26): an in-process `authenticate`
   against a conn's binding, a connected pair of sessions over a socketpair, and a
   wire client that dials a listening peer as the initiator. *)

open Entitycore_codec

let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l)
let text_arr l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)

(* The authenticate params for [who], with [set] overriding fields and [drop]
   removing them. *)
let auth_params ?(set = []) ?(drop = []) (who : Identity.t) : Model.entity =
  let base =
    [ ("peer_id", Cbor.Text who.Identity.peer_id); ("public_key", Cbor.Bytes who.Identity.public_key);
      ("key_type", Cbor.Text "ed25519"); ("protocols", text_arr [ "entity-core/1.0" ]);
      ("timestamp", Cbor.Uint (Peer.now_ms ())) ]
  in
  let kept = List.filter (fun (k, _) -> not (List.mem k drop) && not (List.mem_assoc k set)) base in
  Model.make ~typ:"system/protocol/connect/authenticate" (m (kept @ set))

let connect_exec ?(rid = "authenticate") op (params : Model.entity) : Model.entity =
  Model.make ~typ:"system/protocol/execute"
    (m [ ("request_id", Cbor.Text rid); ("uri", Cbor.Text "system/protocol/connect"); ("operation", Cbor.Text op);
         ("params", Model.to_cbor params) ])

(* The proof bundle [who] signs over [binding] (role "initiator" unless [role]); [sign]
   false leaves the signature out. Since the fold (K-1/K-2 always on) a proof names its
   binding ([channel], "ecs" unless given) and covers [declared], the declaration entity
   it travels with (the authenticate params; the hello for a responder). *)
let proof_inc ?(role = "initiator") ?proof_peer_id ?(sign = true) ?(channel = "ecs") (who : Identity.t)
    ~(declared : Model.entity) ~(binding : string) =
  let proof =
    Peer.session_proof ~channel ~declarations:declared.Model.hash ~role
      ~peer_id:(Option.value ~default:who.Identity.peer_id proof_peer_id) ~binding ()
  in
  let sg = Identity.sign_entity who proof in
  [ (who.Identity.identity_hash, who.Identity.peer_entity); (proof.Model.hash, proof) ]
  @ if sign then [ (sg.Model.hash, sg) ] else []

(* An in-process authenticate on [conn]: the outcome. *)
let authenticate ?set ?drop ?role ?proof_peer_id ?sign ?binding (p : Peer.t) (conn : Peer.conn) (who : Identity.t) =
  let binding = Option.value ~default:conn.Peer.binding binding in
  let params = auth_params ?set ?drop who in
  Peer.connect_handler p conn (connect_exec "authenticate" params)
    ~included:(proof_inc ?role ?proof_peer_id ?sign ~channel:conn.Peer.channel who ~declared:params ~binding)

let code_of (o : Peer.outcome) =
  (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))

(* A conn established in-process as [who]. *)
let establish (p : Peer.t) (who : Identity.t) : Peer.conn =
  let conn = Peer.new_conn () in
  let o = authenticate p conn who in
  if o.Peer.status <> 200 || not conn.Peer.established then
    failwith ("Sess.establish: authenticate refused " ^ snd (code_of o));
  conn

(* Two sessions connected over a socketpair: (initiator, responder), both established. *)
let pair () : Session.t * Session.t =
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let r = ref None in
  let th = Thread.create (fun () -> r := Some (Session.respond b)) () in
  let i = Session.initiate a in
  Thread.join th;
  let r = Option.get !r in
  Session.established i;
  Session.established r;
  (i, r)

(* ── a wire client: the initiator side driven by hand ──────────────────── *)

type client = { s : Session.t; first : Model.envelope }

(* A session to the peer at [port], its first frame authenticated (§4.7); NOT yet
   authenticated ourselves. *)
let connect_on ~(binding : Session.binding) ~(port : int) ~(expect : string) : client =
  match Transport.open_session ~binding ~port ~expect () with
  | Ok (s, first, _) ->
      Unix.setsockopt_float s.Session.fd Unix.SO_RCVTIMEO 5.0;
      { s; first }
  | Error e -> failwith ("Sess.connect: " ^ e)

let connect ~port ~expect = connect_on ~binding:Session.Ecs ~port ~expect

let send_payload (c : client) (payload : string) = Session.write_frame c.s payload
let send (c : client) (env : Model.envelope) = send_payload c (Wire.frame_of_envelope env)

(* The next frame: [`Env env], [`Close] (the other end's CLOSE), [`Gone] (the
   transport ended or the session failed). *)
let next (c : client) =
  match Session.read_frame c.s with
  | `Frame p -> (try `Env (Wire.envelope_of_frame p) with _ -> `Gone)
  | `Close -> `Close
  | `Oversize _ -> `Gone
  | exception _ -> `Gone

let answer_of (env : Model.envelope) =
  let st = match Model.uint_field env.Model.root "status" with Some s -> Int64.to_int s | None -> -1 in
  let code =
    if st = 200 then ""
    else
      match Model.field env.Model.root "result" with
      | Some r -> ( try Option.value ~default:"" (Model.text_field (Model.of_cbor r) "code") with _ -> "")
      | None -> ""
  in
  (st, code)

(* Send [env] and read the next frame as an answer: (status, code), or (-1, "NO FRAME")
   when the session ended without one. *)
let rpc (c : client) (env : Model.envelope) =
  match send c env with
  | exception _ -> (-1, "NO FRAME")
  | () -> ( match next c with `Env e -> answer_of e | _ -> (-1, "NO FRAME"))

let rpc_env (c : client) (env : Model.envelope) =
  match send c env with exception _ -> None | () -> ( match next c with `Env e -> Some e | _ -> None)

(* Authenticate as [who] on the client's session: (status, code) and the response. *)
let authenticate_wire ?set ?drop ?(rid = "authenticate") (c : client) (who : Identity.t) =
  let params = auth_params ?set ?drop who in
  let env =
    { Model.root = connect_exec ~rid "authenticate" params;
      included = proof_inc ~channel:(Session.channel c.s) who ~declared:params ~binding:(Session.binding c.s) }
  in
  match rpc_env c env with Some e -> (answer_of e, Some e) | None -> ((-1, "NO FRAME"), None)

(* A session to [port] authenticated as [who]. *)
let connect_as ?(binding = Session.Ecs) ~port ~expect (who : Identity.t) : client =
  let c = connect_on ~binding ~port ~expect in
  match authenticate_wire c who with
  | (200, _), _ -> c
  | (st, code), _ -> failwith (Printf.sprintf "Sess.connect_as: authenticate %d %s" st code)

let close (c : client) = Session.close_transport c.s

let serve ?(seed = String.make 32 '\xc0') ?(open_grants = false) ?(conformance = false) ?(binding = Session.Ecs) () =
  let p = Peer.create ~seed ~open_grants ~conformance () in
  let sock, port = Transport.listen ~port:0 in
  let _ : Thread.t = Thread.create (fun () -> Transport.accept_loop ~binding p sock) () in
  (p, port)
