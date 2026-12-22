(* Transport — TCP listener, the session (core §4.0) on every connection, and the
   per-session frame loop (§1.6 framing, §4.8 inbound concurrency, §6.11 reentry).

   Every connection is a session: the responder runs [Session.respond], sends its
   first frame (its hello, §4.1), admits only `authenticate` and what is pipelined
   behind it until the session is established (§4.2), and then serves frames from
   either end (§4.1 symmetry). The initiator side ([dial]) runs [Session.initiate],
   authenticates the responder from its first frame (§4.7) before identifying itself,
   and then serves the same loop.

   Concurrency: one reader thread per session demultiplexes inbound frames by root
   type. An EXECUTE_RESPONSE is routed to the awaiting outbound caller by
   [request_id] (§6.11(b)); one that answers nothing outstanding is discarded
   (§4.2a). An EXECUTE runs on its OWN thread (§4.8), so a handler that originates an
   outbound EXECUTE and awaits its response does not block the reader. Every write is
   encrypt-and-write under the session's lock (§6.11 (a′)). *)

(* Set PEER_DEBUG=1 to log why a session ended (stderr). *)
let debug_on = Sys.getenv_opt "PEER_DEBUG" = Some "1"
let debug fmt = Printf.ksprintf (fun s -> if debug_on then prerr_endline ("peer: " ^ s)) fmt

(* ── declared bounds (§4.0, §4.10) ───────────────────────────────────────── *)

(* §4.10(e): concurrent sessions whose initiator is not yet authenticated. As the
   bound is reached the OLDEST is dropped (the text's SHOULD). *)
let max_pre_auth_sessions = ref 256

(* §4.10(f): time from accept to the responder's decision on the session's first
   authenticate (RECOMMENDED 10 s; -42-A DRAFT 6 wording -- until 2026-12-02 "to a verified
   authenticate"). *)
let pre_auth_seconds = ref 10.0

(* §4.10(i) (-41-B G14, DRAFT 10): the DIALER's establishment bound -- from starting a dial
   to a verified authenticate response, every transport profile it tries (this peer tries
   one), the transport's connect and the channel binding's exchange included (RECOMMENDED
   10 s). Past it the dial fails. Declared here beside (f).
   This peer shares no dial between dispatches (every [dial] is its own), so the failure
   reaches the one caller waiting on it. BEFORE (until 2026-12-01): only the authenticate
   response was bounded; the TCP connect, the key exchange and the responder's first frame
   could wait for ever. *)
let dial_bound_seconds = ref 10.0

(* §4.0 Close: a drain MAY be cut off after a declared deadline (RECOMMENDED 30 s). *)
let drain_seconds = 30.0

(* How a refused authenticate's drain ended ("close": the initiator's CLOSE; "ended: <why>"
   otherwise): a test's evidence. Nothing in the peer reads it. *)
let refused_drain_ended : (string -> unit) ref = ref (fun _ -> ())

(* The deadline of a refused authenticate's drain: [drain_seconds], the declared one. A
   test shortens it; nothing in the peer sets it. *)
let refused_drain_seconds = ref drain_seconds

(* Run at the responder's decision on the session's first authenticate, before its answer
   is written: a test's seam (a slow answer). Nothing in the peer sets it. *)
let after_decision : (unit -> unit) ref = ref (fun () -> ())

(* ── §3.3 at the caller (0.8.3.27): a response is accepted only when signed and named ──

   "A caller accepts a response only when [MUST] its wrapper is closed (§3.1), its
   signature verifies under the identity key of the peer the request was sent to, and
   its `request` names an envelope the caller sent and has not had answered" -- on EVERY
   binding. Anything else is discarded and counted, and the request it claims to answer
   stays outstanding until its deadline. (Until the fold this was behind one switch,
   OFF: an unsigned, unnamed response was heard on `ecs`, matched by request_id. The
   switch and its off arm are removed, not left defaulted on.) *)

(* §3.3: "A caller SHOULD count the responses it discards." *)
let discarded_responses = Atomic.make 0

(* A tap on every EXECUTE_RESPONSE a read loop decodes, before it is routed or
   discarded: the only way to read a refusal that carries no `request` (§3.3: it ends
   nothing, so the caller discards it). Set only by the host's -check client and tests
   (CHECKS.md §2.2); the peer never sets it. *)
let response_tap : (Model.envelope -> unit) option ref = ref None

type pending_call = {
  rid : string;                        (* the request_id it was sent under (§6.11 (b) routing) *)
  name : string;                       (* the NAME of the envelope it wrote ([Model.envelope_name]) *)
  slot : Model.envelope option ref;
  cond : Condition.t;
}

type io = {
  session : Session.t;
  pending_mutex : Mutex.t;
  mutable pending : pending_call list;
  (* The responder's identity a response on this session is verified under (§3a): the
     session's peer. Set by [wire_seam] from the conn. *)
  mutable remote_of : unit -> Model.entity option;
  (* The peer that signs every response this session sends (§3a); [None] only for a
     test's bare io. *)
  signer : Peer.t option;
  changed : Condition.t;           (* broadcast when [inflight] or the state below moves *)
  mutable closed : bool;           (* no response can arrive any more *)
  mutable peer_closed : bool;      (* the other end's CLOSE arrived: outstanding were NOT admitted *)
  mutable closing : bool;          (* we stopped admitting: 503 session_closing (§4.0 Close (1)) *)
  (* Admitted inbound requests not yet answered (§4.11: with any in flight the peer
     MUST NOT close). Incremented before the request's thread starts. *)
  mutable inflight : int;
}

let make_io ?peer (session : Session.t) : io =
  { session; pending_mutex = Mutex.create (); pending = []; remote_of = (fun () -> None); signer = peer;
    changed = Condition.create ();
    closed = false; peer_closed = false; closing = false; inflight = 0 }

let locked io f =
  Mutex.lock io.pending_mutex;
  Fun.protect ~finally:(fun () -> Mutex.unlock io.pending_mutex) f

let inflight_add (io : io) (d : int) : unit =
  locked io (fun () -> io.inflight <- io.inflight + d; Condition.broadcast io.changed)

let inflight_count (io : io) : int = locked io (fun () -> io.inflight)

(* One frame, encrypt-and-write under the session's lock (§6.11 (a′)). *)
let write_framed (io : io) (env : Model.envelope) : unit =
  Session.write_frame io.session (Wire.frame_of_envelope env)

(* Write a RESPONSE on this session: signed by this peer, and naming [request] (the
   envelope's name) when the envelope answered passed the receive boundary (§3a). *)
let respond (io : io) ?request (env : Model.envelope) : unit =
  let env = match io.signer with Some p -> Peer.sign_response p ?request env | None -> env in
  write_framed io env

(* K-29-1 alignment AL-3: does a frame the receive boundary refused read as a RESPONSE?
   It decodes as CBOR (liberally: non-canonical members read through) and the `type` of
   its root map's `root` entity is the text system/protocol/execute/response. Such a
   frame is discarded and counted with NO frame written back (§3.1 "a caller discards a
   response whose wrapper is not this shape"; a refusal of a response answers nothing).
   Anything else -- not CBOR, or another root -- keeps §4.11's coded 400. *)
let refused_frame_is_response (payload : string) : bool =
  match Cbor.decode_liberal payload with
  | exception _ -> false
  | c -> (
      match Model.map_get c "root" with
      | Some r -> Model.map_get r "type" = Some (Cbor.Text "system/protocol/execute/response")
      | None -> false
      | exception _ -> false)

(* Route an inbound EXECUTE_RESPONSE to its awaiting outbound caller (§6.11(b), §3.3):
   by request_id, then accepted only by its `request` and its signature -- the one whose
   `target` is the response root ([Peer.response_signed_by]; F127: a grant token's
   signature decides nothing). Answers whether it was ACCEPTED; anything not accepted is
   discarded and counted, and the request it claims to answer stays outstanding. A
   response whose wrapper is not closed never gets here: [Wire.envelope_of_frame]
   refuses it at the boundary and [read_loop] discards it.
   PLANT P-SW: hear an unsigned, unnamed response by request_id again (the off arm) ->
   "T1 an unsigned, unnamed response is discarded" red. *)
let route_response (io : io) (env : Model.envelope) : bool =
  let root = env.Model.root in
  let request_id = Option.value ~default:"" (Model.text_field root "request_id") in
  let fill (pc : pending_call) = pc.slot := Some env; Condition.broadcast pc.cond; true in
  let accepted =
      match Model.bytes_field root "request", io.remote_of () with
      | Some name, Some responder when Peer.response_signed_by ~responder env ->
          locked io (fun () ->
              match
                List.find_opt
                  (fun pc -> String.equal pc.rid request_id && String.equal pc.name name && !(pc.slot) = None)
                  io.pending
              with
              | Some pc -> fill pc
              | None -> false)
      | _ -> false
  in
  if not accepted then begin
    Atomic.incr discarded_responses;
    debug "response discarded (request_id %S): unsigned, unnamed, or naming nothing outstanding" request_id
  end;
  accepted

type reply = [ `Reply of Model.envelope | `Closed | `Not_admitted | `Timeout ]

(* §4.0 Close (3) (0.8.3.27): what a received CLOSE proves depends on the binding. Over
   a secure one the other end sent it, so each request outstanding at it was NOT
   ADMITTED. Over one that is not secure (plain) anyone on the path can write a CLOSE:
   it ends the direction and proves nothing more, so outstanding requests have an
   UNKNOWN outcome, as after connection_broken ([`Closed]).
   PLANT P-CL: [`Not_admitted] on every binding -> "plain: a CLOSE proves nothing" red. *)
let ended_outcome io : reply =
  if io.peer_closed && Session.secure io.session then `Not_admitted else `Closed

(* Send a request on the session and await its correlated response. With [deadline_s]
   the deadline belongs to THIS call (a timer thread on a private pipe, §6.11(c)),
   never to the session. [`Closed]: the transport ended first (§6.12
   connection_broken); [`Not_admitted]: the other end's CLOSE arrived first (§4.0
   Close (3)); [`Timeout]: the deadline expired. *)
(* Amendment DRAFT 2, the sender's halves, at the ONE point every outbound request is
   registered and written: D-8 -- never the empty string (or no string) as a
   `request_id`; D-6 -- a connect EXECUTE never carries `author` or `capability`. Either
   is a programming error in this peer, raised before anything is registered or written. *)
let check_outbound (req : Model.envelope) : unit =
  let root = req.Model.root in
  (match Model.text_field root "request_id" with
   | Some rid -> Wire.require_request_id rid
   | None -> raise Wire.Empty_request_id);
  match Model.text_field root "uri" with
  (* Amendment DRAFT 3 D-13, the sender's half: none of author, capability, audience and
     expires_at. PLANT P-D13S: test author/capability only -> m1_amend3 "D13 sender" red. *)
  | Some u when Wire.names_connect_path u
                && List.exists (fun k -> Model.field root k <> None) [ "author"; "capability"; "audience"; "expires_at" ] ->
      invalid_arg "Transport.request: a connect EXECUTE is sent with none of author, capability, audience, expires_at"
  | _ -> ()

let request ?deadline_s (io : io) (req : Model.envelope) : reply =
  check_outbound req;
  let request_id = Option.value ~default:"" (Model.text_field req.Model.root "request_id") in
  let slot = ref None and expired = ref false and cond = Condition.create () in
  (* §3a: registered under the NAME of the envelope it writes. *)
  let pc = { rid = request_id; name = Model.envelope_name req; slot; cond } in
  let refused =
    locked io (fun () ->
        if io.closed || io.peer_closed then Some (ended_outcome io)
        else (io.pending <- pc :: io.pending; None))
  in
  match refused with
  | Some r -> r
  | None ->
      let cancel =
        match deadline_s with
        | None -> None
        | Some d ->
            let cancel_r, cancel_w = Unix.pipe ~cloexec:true () in
            let until = Unix.gettimeofday () +. d in
            let timer () =
              let rec wait () =
                let left = until -. Unix.gettimeofday () in
                if left <= 0. then true
                else
                  match Unix.select [ cancel_r ] [] [] left with
                  | [], _, _ -> wait ()
                  | _ -> false
                  | exception Unix.Unix_error (Unix.EINTR, _, _) -> wait ()
              in
              let fired = wait () in
              (try Unix.close cancel_r with _ -> ());
              if fired then locked io (fun () -> expired := true; Condition.broadcast cond)
            in
            let _ : Thread.t = Thread.create timer () in
            Some cancel_w
      in
      let sent = (try write_framed io req; true with _ -> false) in
      let outcome =
        locked io (fun () ->
            while sent && !slot = None && not io.closed && not io.peer_closed && not !expired do
              Condition.wait cond io.pending_mutex
            done;
            io.pending <- List.filter (fun p -> p != pc) io.pending;
            match !slot with
            | Some env -> `Reply env
            | None -> if sent && !expired && not io.closed && not io.peer_closed then `Timeout else ended_outcome io)
      in
      (match cancel with Some w -> (try Unix.close w with _ -> ()) | None -> ());
      outcome

let outbound (io : io) (req : Model.envelope) : Model.envelope option =
  match request io req with `Reply e -> Some e | _ -> None

let outbound_within (io : io) (req : Model.envelope) ~(deadline_s : float) : reply =
  request ~deadline_s io req

(* Wake every pending outbound waiter: the session is over. *)
let close_io (io : io) : unit =
  locked io (fun () ->
      io.closed <- true;
      List.iter (fun pc -> Condition.broadcast pc.cond) io.pending;
      Condition.broadcast io.changed)

let mark_peer_closed (io : io) : unit =
  locked io (fun () ->
      io.peer_closed <- true;
      List.iter (fun pc -> Condition.broadcast pc.cond) io.pending;
      Condition.broadcast io.changed)

(* Wait until nothing admitted is unanswered, or [until]. *)
let await_idle (io : io) ~(until : float) : unit =
  let rec go () =
    let busy = inflight_count io > 0 in
    if busy && Unix.gettimeofday () < until then (Thread.delay 0.005; go ())
  in
  go ()

(* §4.11: the coded EXECUTE_RESPONSE for a frame refused before admission, carrying the
   request_id where it survives. Signed (§3a). [request] is the envelope's name, given
   ONLY when the envelope passed the receive boundary (503 session_closing); every
   refusal at or before the boundary names nothing and ends nothing at the caller. *)
let refuse_pre_admission ?request (io : io) ~(request_id : string) ~(status : int) ~(code : string) : unit =
  let resp =
    { Model.root = Wire.make_response ~request_id ~status ~result:(Wire.error_result code); Model.included = [] }
  in
  (try respond io ?request resp with _ -> ())

(* The established frame loop (§4.1 symmetric): EXECUTE_RESPONSE -> route; EXECUTE ->
   admitted on its own thread, or 503 session_closing once we stopped admitting, or
   read and discarded once our CLOSE is sent; any other root -> [on_other]. Returns
   why it ended: the other end's CLOSE, the transport ending, or a malformed message
   (the session ends with no byte). [admit] is called with the frame before a thread
   is started for it, and [`Reject] answers 503 session_closing. *)
let read_loop ?(on_other : Model.envelope -> unit = fun _ -> ()) ?(on_response : Model.envelope -> unit = fun _ -> ()) (io : io)
    ~(on_execute : Model.envelope -> unit) : [ `Peer_close | `Ended | `Abort ] =
  let s = io.session in
  let rec loop () =
    match Session.read_frame s with
    (* (a2), 0.8.3.26 CORE-PREADMISSION-REFUSAL-1: the underlying transport ended
       MID-FRAME (EOF, no CLOSE) while our write side may still be open -- a best-effort
       400 invalid_request, signed, no `request`, then the session ends. A CLOSE that is
       not on a frame boundary is §4.0's malformed message instead ([Abort]): the session
       ends with NO byte. *)
    | exception Session.Truncated ->
        refuse_pre_admission io ~request_id:"" ~status:400 ~code:"invalid_request";
        `Ended
    | exception Session.Abort _ -> `Abort
    | exception Session.Ended -> `Ended
    | exception _ -> `Ended
    | `Close -> `Peer_close
    | `Oversize declared ->
        (* §4.10(a): the 413 is always emitted, and on an established session the declared
           body is SKIPPED without buffering it ([Session.discard]: one transport message at
           a time) and the session continues -- whether or not this peer counts a request in
           flight. §4.11: "Continuing is therefore the only disposition that is conformant on
           every connection, and a peer that closes must first establish that nothing
           admitted is outstanding"; SUITE §7 (f) binds arm (c). A request the caller still
           awaits may already be answered on this side, so this peer's own in-flight count
           cannot establish that, and it no longer closes on it. Before establishment
           nothing changes (§4.2 governs; that loop is not this one).
           BEFORE (until 2026-12-09): idle by [inflight_count], this peer closed after the
           413; with a fast request answered before the oversize prefix was read, the caller
           saw the session end under a request it still awaited (oracle d5f4d5cb,
           session_layer/core_preadmission_multiplex_inflight_survives: broken pipe).
           PLANT P-OV: test/m1_rules.ml R-j's rewritten rows. *)
        let status, code = Wire.pre_admission_refusal Wire.Frame_too_large in
        refuse_pre_admission io ~request_id:"" ~status ~code;
        (match Session.discard s declared with
         | () -> loop ()
         | exception Session.Abort _ -> `Abort
         | exception _ -> `Ended)
    | `Frame payload -> (
        match Wire.envelope_of_frame payload with
        | exception _ when refused_frame_is_response payload ->
            (* AL-3: a response failing the boundary is discarded and counted, never
               answered. PLANT P-AL3: drop this arm -> AL3a red (a 400 comes back). *)
            Atomic.incr discarded_responses;
            debug "response discarded at the receive boundary";
            loop ()
        | exception e ->
            (* A complete frame the decoder refused: answered by its cause's code, and
               the stream stays synchronized. *)
            let status, code = Wire.pre_admission_refusal e in
            let request_id = Option.value ~default:"" (Wire.salvage_request_id payload) in
            refuse_pre_admission io ~request_id ~status ~code;
            loop ()
        | env ->
            let typ = env.Model.root.Model.typ in
            if String.equal typ "system/protocol/execute/response" then begin
              (match !response_tap with Some f -> (try f env with _ -> ()) | None -> ());
              if route_response io env then on_response env
            end
            else if String.equal typ "system/protocol/execute" then begin
              if s.Session.sent_close then ()   (* §4.0 Close (2): read and discarded, not admitted *)
              else if io.closing then begin
                let request_id = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
                refuse_pre_admission io ~request:(Model.envelope_name env) ~request_id ~status:503 ~code:"session_closing"
              end
              else begin
                inflight_add io 1;
                let run env = Fun.protect ~finally:(fun () -> inflight_add io (-1)) (fun () -> on_execute env) in
                let _ : Thread.t = Thread.create run env in
                ()
              end
            end
            else on_other env;
            loop ())
  in
  try loop () with _ -> `Ended

(* ── closing (§4.0 Close — both directions) ──────────────────────────────── *)

(* Our close: stop admitting (503 session_closing), and once nothing admitted is
   unanswered (or the drain deadline passes) send CLOSE. The reader keeps reading
   until the other end's CLOSE; [finish] ends the transport. *)
let begin_close ?(deadline = drain_seconds) (io : io) : unit =
  let first = locked io (fun () -> let f = not io.closing in io.closing <- true; f) in
  if first then
    let until = Unix.gettimeofday () +. deadline in
    let _ : Thread.t =
      Thread.create
        (fun () ->
          await_idle io ~until;
          (try Session.send_close io.session with _ -> ());
          (* the other end has the rest of the deadline to answer with its CLOSE *)
          let rec wait () =
            if not io.closed && Unix.gettimeofday () < until then (Thread.delay 0.01; wait ())
          in
          wait ();
          if not io.closed then Session.close_transport io.session)
        ()
    in
    ()

(* How a session's frame loop ended, and what follows. On the other end's CLOSE:
   our outstanding requests were not admitted; we answer what we admitted (bounded by
   the drain deadline) and send our CLOSE. Ended any other way it was truncated, and
   outstanding requests fail as connection_broken (§6.12). *)
let finish (io : io) (why : [ `Peer_close | `Ended | `Abort ]) : unit =
  (match why with
   | `Peer_close ->
       mark_peer_closed io;
       await_idle io ~until:(Unix.gettimeofday () +. drain_seconds);
       (try Session.send_close io.session with _ -> ())
   | `Ended | `Abort -> Session.kill io.session);
  close_io io;
  Session.close_transport io.session

(* ── the responder ──────────────────────────────────────────────────────── *)

(* §4.10(e): the sessions not yet authenticated, oldest first. *)
let pre_auth_lock = Mutex.create ()
let pre_auth : (int * Unix.file_descr) Queue.t = Queue.create ()
let pre_auth_seq = ref 0

let pre_auth_enter (fd : Unix.file_descr) : int =
  Mutex.lock pre_auth_lock;
  incr pre_auth_seq;
  let id = !pre_auth_seq in
  (* drop the oldest as the bound is reached *)
  while Queue.length pre_auth >= !max_pre_auth_sessions do
    let _, old = Queue.pop pre_auth in
    (try Unix.shutdown old Unix.SHUTDOWN_ALL with _ -> ())
  done;
  Queue.push (id, fd) pre_auth;
  Mutex.unlock pre_auth_lock;
  id

let pre_auth_leave (id : int) : unit =
  Mutex.lock pre_auth_lock;
  let keep = Queue.create () in
  Queue.iter (fun ((i, _) as e) -> if i <> id then Queue.push e keep) pre_auth;
  Queue.clear pre_auth;
  Queue.transfer keep pre_auth;
  Mutex.unlock pre_auth_lock

let is_authenticate_root (peer : Peer.t) ~(typ : string) ~(uri : string option) ~(operation : string option) =
  String.equal typ "system/protocol/execute"
  && (match uri with Some u -> Peer.is_connect_uri peer u | None -> false)
  && operation = Some "authenticate"

let is_authenticate peer (env : Model.envelope) =
  is_authenticate_root peer ~typ:env.Model.root.Model.typ ~uri:(Model.text_field env.Model.root "uri")
    ~operation:(Model.text_field env.Model.root "operation")

(* A frame that did not decode is an `authenticate` (owed §4.11's coded refusal) when
   its liberal decode says so; anything else before establishment ends the session. *)
let salvaged_authenticate peer (payload : string) : bool =
  match Cbor.decode_liberal payload with
  | exception _ -> false
  | c -> (
      match Model.map_get c "root" with
      | Some r -> (
          let text k m = match Model.map_get m k with Some (Cbor.Text s) -> Some s | _ -> None in
          match text "type" r, Model.map_get r "data" with
          | Some typ, Some d -> is_authenticate_root peer ~typ ~uri:(text "uri" d) ~operation:(text "operation" d)
          | _ -> false)
      | None -> false)

let session_id (conn : Peer.conn) = String.sub (Model.hex conn.Peer.binding) 0 16

(* The established sessions of this process, by the remote peer_id, so either end can
   originate on a session it holds (§4.1: "Which end dialed confers no authority"). *)
let live_lock = Mutex.create ()
let live : (string * (io * Peer.conn)) list ref = ref []

let live_add io (conn : Peer.conn) =
  match conn.Peer.remote_peer_id with
  | Some pid -> Mutex.lock live_lock; live := (pid, (io, conn)) :: !live; Mutex.unlock live_lock
  | None -> ()

let live_remove io =
  Mutex.lock live_lock;
  live := List.filter (fun (_, (i, _)) -> i != io) !live;
  Mutex.unlock live_lock

(* The established sessions with [peer_id] held by this process, newest first. *)
let sessions_with (peer_id : string) : (io * Peer.conn) list =
  Mutex.lock live_lock;
  let l = List.filter_map (fun (p, x) -> if String.equal p peer_id then Some x else None) !live in
  Mutex.unlock live_lock;
  l

(* A session's frame-serving body, shared by both roles once established. *)
let serve_established (peer : Peer.t) (io : io) (conn : Peer.conn) ~(address : string) : unit =
  Peer.record_connection peer conn ~session:(session_id conn) ~address ~status:"active";
  live_add io conn;
  let on_execute env =
    let resp = Option.map (Peer.with_responder_identity peer conn env.Model.root)
      (try Peer.dispatch peer conn env with _ -> Peer.internal_error_response env) in
    match resp with Some resp -> (try respond io ~request:(Model.envelope_name env) resp with _ -> ()) | None -> ()
  in
  let on_other env =
    match Peer.dispatch peer conn env with
    | Some resp -> (try respond io ~request:(Model.envelope_name env) resp with _ -> ())
    | None -> ()
  in
  let why = read_loop io ~on_execute ~on_other in
  live_remove io;
  finish io why;
  Peer.record_connection peer conn ~session:(session_id conn) ~address ~status:"closed"

let wire_seam (io : io) (conn : Peer.conn) =
  io.remote_of <- (fun () -> conn.Peer.remote_peer);
  conn.Peer.outbound <- Some (fun req -> outbound io req);
  conn.Peer.outbound_within <-
    Some (fun req d -> match outbound_within io req ~deadline_s:d with
                       | `Not_admitted -> `Closed
                       | (`Reply _ | `Closed | `Timeout) as r -> r)

(* Serve one accepted connection as the responder, over the ONE binding this listener
   serves (core §4.0a: named by the address; a listener serving plain is the operator's
   opt-in, ENTITY-CHANNEL-PLAIN.md §4 rule 3). *)
let serve_connection (peer : Peer.t) ?(binding = Session.Ecs) ?(address = "") (fd : Unix.file_descr) : unit =
  if not (Peer.admit peer.Peer.handshakes) then (try Unix.close fd with _ -> ())   (* §4.10(h) *)
  else begin
    let ticket = pre_auth_enter fd in
    let authenticated = Atomic.make false in
    (* §4.10(f): no decision on the first authenticate within the bound -> the transport ends.
       The decision moves the deadline ([decided]): to none once accepted, to the drain's own
       once refused ([refused_then_close]). *)
    let until = Atomic.make (Unix.gettimeofday () +. !pre_auth_seconds) in
    let _ : Thread.t =
      Thread.create
        (fun () ->
          while (not (Atomic.get authenticated)) && Unix.gettimeofday () < Atomic.get until do Thread.delay 0.05 done;
          (* Under the lock [done_pre_auth] takes before the descriptor can be closed,
             so a reused descriptor number is never shut down. *)
          Mutex.lock pre_auth_lock;
          if not (Atomic.get authenticated) then (try Unix.shutdown fd Unix.SHUTDOWN_ALL with _ -> ());
          Mutex.unlock pre_auth_lock)
        ()
    in
    let done_pre_auth () =
      Mutex.lock pre_auth_lock;
      Atomic.set authenticated true;
      Mutex.unlock pre_auth_lock;
      pre_auth_leave ticket
    in
    match Session.respond_on binding fd with
    | exception e -> debug "handshake ended: %s" (Printexc.to_string e); done_pre_auth (); (try Unix.close fd with _ -> ())
    | s -> (
        let io = make_io ~peer s in
        let conn = Peer.conn_of_session s in
        wire_seam io conn;
        let ended () = done_pre_auth (); close_io io; Session.close_transport s in
        match write_framed io (Peer.first_frame peer conn) with
        | exception _ -> ended ()
        | () -> (
            (* §4.2: before establishment only `authenticate`; anything else ends the
               session with no frame. A refused authenticate is answered, then the
               responder drains and closes: what was pipelined is discarded. *)
            (* PROPOSAL-POST-0.8.3.42-A DRAFT 5 K-02b-4 (§4.2): the drain "ends at the
               initiator's `CLOSE`, at the transport's end, or at the drain deadline (§4.0)"
               -- not at (g) (Session.drain lifts it) and not at (f), which bounds the time
               to a verified authenticate and has nothing left to bound once the
               authenticate is decided: the watchdog's deadline becomes the drain's, from
               the refusal. BEFORE (until 2026-12-02): the drain read frames under the (g)
               count and ended at it, and (f)'s deadline from accept cut it short. *)
            (* PROPOSAL-POST-0.8.3.42-A DRAFT 6 K-02c-2 (§4.2: the refused `authenticate` "is
               answered with §4.7's coded refusal, and the responder then closes as §4.0 closes
               a session: it sends `CLOSE`, then drains"): held -- the coded refusal, then our
               CLOSE, then [Session.drain], for every refusal, the receive boundary's
               ([salvaged_authenticate]) included. The drain still counts toward §4.10(e): the
               ticket leaves the queue only in [ended], after the drain, so an (e) drop shuts
               it (K-02c-3 (v)). PLANTS P-D6CF (no CLOSE) and P-D6E (leave (e) at the refusal):
               test/m1_d6.ml. The declared drain deadline is [drain_seconds], 30 s. *)
            (* PROPOSAL-POST-0.8.3.42-A DRAFT 6 (§4.10(f): "time from accept to the responder's
               decision on the session's first `authenticate`"; §4.2: "§4.10(f) was met when the
               `authenticate` was decided"): the watchdog stops being (f) AT the decision, before
               the answer is written -- accepted: nothing pre-establishment bounds the session
               any more; refused: the drain deadline does, from here and again from the drain's
               start. PLANT P-D6F: drop the [Atomic.set] -> "D6 F4" red at every binding.
               BEFORE (until 2026-12-02): (f) ran on until the refusal's drain began, or the
               acceptance was recorded, so an answer slow to be written after the decision was
               cut by (f) with no byte sent. *)
            let decided ~accepted =
              Atomic.set until (if accepted then infinity else Unix.gettimeofday () +. !refused_drain_seconds);
              !after_decision ()
            in
            let refused_then_close () =
              Atomic.set until (Unix.gettimeofday () +. !refused_drain_seconds);
              (try Session.send_close s with _ -> ());
              (match Session.drain s with
               | `Close -> !refused_drain_ended "close"
               | `Ended e -> !refused_drain_ended ("ended: " ^ Printexc.to_string e));
              ended ()
            in
            match Session.read_frame s with
            | exception e -> debug "before authenticate: %s" (Printexc.to_string e); ended ()
            (* PROPOSAL-POST-0.8.3.42-A DRAFT 6 P7-a (§4.2: "a `CLOSE` received before the
               `authenticate`, ends the session with no byte (§4.0)"): held -- no CLOSE in reply.
               PLANT P-D6P7 (reply CLOSE): test/m1_d6.ml "D6 P7" red. *)
            | `Close | `Oversize _ -> debug "before authenticate: CLOSE or oversize"; ended ()
            (* §4.10(g) to the end of this frame and no further (P4): what rode behind it
               in the same message is judged after it is decided. Past the bound: no byte. *)
            | `Frame _ when not (Session.first_frame_within_bound s) ->
                debug "before authenticate: the first frame ends past the byte bound (4.10(g))";
                ended ()
            | `Frame payload -> (
                match Wire.envelope_of_frame payload with
                (* -41-B G1 (DRAFT 6): a frame refused before establishment for its nesting
                   depth (§4.10(d)) ends the session with no byte, WHATEVER the frame -- the
                   bound is judged before its uri and operation can be read, so a coded
                   answer would depend on how far a decoder had got. (Size, §4.10(a)/(g), is
                   the `Oversize arm above and the session's byte bound: no byte either.)
                   BEFORE (until 2026-12-01) the same answer was reached only because the
                   salvage walk ([Cbor.decode_liberal]) is bounded too and so never read an
                   `authenticate` out of such a frame; this arm states the rule instead of
                   leaning on that. No behaviour moved. *)
                | exception Cbor.Too_deep ->
                    debug "before authenticate: frame past the nesting bound";
                    ended ()
                | exception e ->
                    debug "before authenticate: frame did not decode: %s" (Printexc.to_string e);
                    if salvaged_authenticate peer payload then begin
                      decided ~accepted:false;
                      let status, code = Wire.pre_admission_refusal e in
                      let request_id = Option.value ~default:"" (Wire.salvage_request_id payload) in
                      refuse_pre_admission io ~request_id ~status ~code;
                      refused_then_close ()
                    end
                    else ended ()
                | env when not (is_authenticate peer env) ->
                    debug "before authenticate: not an authenticate (%s %s %s)" env.Model.root.Model.typ
                      (Option.value ~default:"-" (Model.text_field env.Model.root "uri"))
                      (Option.value ~default:"-" (Model.text_field env.Model.root "operation"));
                    ended ()
                | env ->
                    let resp = Option.map (Peer.with_responder_identity peer conn env.Model.root)
      (try Peer.dispatch peer conn env with _ -> Peer.internal_error_response env) in
                    decided ~accepted:conn.Peer.established;
                    (match resp with
                     | Some r -> (try respond io ~request:(Model.envelope_name env) r with _ -> ())
                     | None -> ());
                    if not conn.Peer.established then refused_then_close ()
                    else begin
                      Session.established s;
                      done_pre_auth ();
                      serve_established peer io conn ~address
                    end)))
  end

(* Listen on 127.0.0.1:[port] (0 = auto). Returns the socket and the bound port. *)
let listen ~(port : int) : Unix.file_descr * int =
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.setsockopt sock Unix.SO_REUSEADDR true;
  Unix.bind sock (Unix.ADDR_INET (Unix.inet_addr_loopback, port));
  Unix.listen sock 64;
  let bound = match Unix.getsockname sock with Unix.ADDR_INET (_, p) -> p | _ -> port in
  (sock, bound)

let string_of_sockaddr = function
  | Unix.ADDR_INET (a, p) -> Unix.string_of_inet_addr a ^ ":" ^ string_of_int p
  | Unix.ADDR_UNIX s -> s

let accept_loop ?(binding = Session.Ecs) (peer : Peer.t) (sock : Unix.file_descr) : unit =
  let rec loop () =
    match (try Some (Unix.accept sock) with _ -> None) with
    | Some (fd, addr) ->
        let address = string_of_sockaddr addr in
        let _ : Thread.t = Thread.create (fun () -> serve_connection peer ~binding ~address fd) () in
        loop ()
    | None -> ()
  in
  loop ()

(* ── the initiator ──────────────────────────────────────────────────────── *)

(* §4.10(i): a connect that cannot outlive [until] -- non-blocking, waited on with select,
   its outcome read from SO_ERROR. What follows it (the key exchange and the first frame) is
   held to the same deadline by [arm_bound]. *)
let bounded_connect (fd : Unix.file_descr) (addr : Unix.sockaddr) ~(until : float) : unit =
  let left () = until -. Unix.gettimeofday () in
  Unix.set_nonblock fd;
  (match Unix.connect fd addr with
   | () -> ()
   | exception Unix.Unix_error ((Unix.EINPROGRESS | Unix.EWOULDBLOCK | Unix.EAGAIN), _, _) ->
       let rec wait () =
         let l = left () in
         if l <= 0.0 then failwith "dial: the establishment bound (4.10(i)) passed during connect"
         else
           match Unix.select [] [ fd ] [] l with
           | _, [], _ -> wait ()
           | _ -> (
               match Unix.getsockopt_error fd with
               | None -> ()
               | Some err -> raise (Unix.Unix_error (err, "connect", "")))
           | exception Unix.Unix_error (Unix.EINTR, _, _) -> wait ()
       in
       wait ());
  Unix.clear_nonblock fd

(* §4.10(i) over the key exchange and the first frame: ONE deadline, kept by a watchdog that
   shuts the stream down at [until], which ends every blocked read and write. The returned
   [stop] disarms it and says whether it fired; after [stop] the watchdog never touches [fd],
   so the caller may close it. BEFORE (until 2026-12-01, found reading the cohort against
   -41-B DRAFT 10): SO_RCVTIMEO/SO_SNDTIMEO set once to the time left. Those bound each
   syscall, not the exchange, so a counterpart writing one byte inside every window held the
   dial far past [until]. *)
let arm_bound (fd : Unix.file_descr) ~(until : float) : unit -> bool =
  let m = Mutex.create () in
  let state = ref `Armed in
  let locked f = Mutex.lock m; Fun.protect ~finally:(fun () -> Mutex.unlock m) f in
  let rec watch () =
    let l = until -. Unix.gettimeofday () in
    let go_on =
      locked (fun () ->
          if !state <> `Armed then false
          else if l <= 0.0 then (state := `Fired; (try Unix.shutdown fd Unix.SHUTDOWN_ALL with _ -> ()); false)
          else true)
    in
    if go_on then (Thread.delay (Float.min l 0.02); watch ())
  in
  let _ : Thread.t = Thread.create watch () in
  fun () -> locked (fun () -> if !state = `Armed then state := `Disarmed; !state = `Fired)

(* How a dial turns a host name into an address (IPv4: the dial's socket is PF_INET). A seam
   for the test of §4.10(i)'s bound over resolution; nothing in the peer sets it. *)
let resolver : (string -> Unix.inet_addr option) ref =
  ref (fun h ->
      match Unix.getaddrinfo h "" [ Unix.AI_FAMILY Unix.PF_INET; Unix.AI_SOCKTYPE Unix.SOCK_STREAM ] with
      | { Unix.ai_addr = Unix.ADDR_INET (a, _); _ } :: _ -> Some a
      | _ -> None)

(* 0.8.4 §4.10(i) (-41-B DRAFT 11): resolving the counterpart's address is inside the dial's
   one bound. A literal needs no lookup. A name is looked up on its own thread and waited on
   until [until]; past it the dial fails as any other establishment past its bound, and the
   lookup is left to finish on its own. BEFORE (until 2026-12-02): the host tool resolved
   with [gethostbyname] while parsing the address, before the clock started, so a resolver
   that never answered held the dial for as long as it stayed silent. *)
let resolve ~(until : float) (h : string) : (Unix.inet_addr, string) result =
  match Unix.inet_addr_of_string h with
  | a -> Ok a
  | exception _ ->
      let m = Mutex.create () in
      let out = ref None in
      let _ : Thread.t =
        Thread.create
          (fun () ->
            let r = try !resolver h with _ -> None in
            Mutex.lock m; out := Some r; Mutex.unlock m)
          ()
      in
      let rec wait () =
        Mutex.lock m;
        let v = !out in
        Mutex.unlock m;
        match v with
        | Some (Some a) -> Ok a
        | Some None -> Error ("cannot resolve " ^ h)
        | None ->
            if Unix.gettimeofday () >= until then Error "dial: the establishment bound (4.10(i)) passed"
            else (Thread.delay 0.01; wait ())
      in
      wait ()

(* A dial names a peer (§4.7): [expect] is the peer_id the caller chose. Runs the key
   exchange, authenticates the responder from its first frame (any failure ends the
   session with no frame), and returns the session with the responder's first frame. *)
(* [binding] is the one the address names (§4.0a); there is no fallback to another, and
   a failed dial is never redialed over plain (ENTITY-CHANNEL-PLAIN.md §4 rule 2). *)
let rec open_session ?(binding = Session.Ecs) ~(port : int) ?(host = Unix.inet_addr_loopback) ~(expect : string) ()
    : (Session.t * Model.envelope * Model.entity, string) result =
  open_session_as ~binding ~port ~host ~expect:(Some expect) ()

(* [expect] None is a PROBE dial (the host's -check client): it names no peer, so the
   peer it authenticates is the one the responder's proof names, held to every other
   §4.7 check. The peer itself only ever dials a named peer. *)
and open_session_as ?until ~binding ~(port : int) ~host ~(expect : string option) ()
    : (Session.t * Model.envelope * Model.entity, string) result =
  let until = match until with Some u -> u | None -> Unix.gettimeofday () +. !dial_bound_seconds in
  let fd = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  match bounded_connect fd (Unix.ADDR_INET (host, port)) ~until with
  | exception e -> (try Unix.close fd with _ -> ()); Error (Printexc.to_string e)
  | () -> (
      let stop = arm_bound fd ~until in
      let past = "dial: the establishment bound (4.10(i)) passed" in
      match Session.initiate_on binding fd with
      | exception Session.Abort why -> let fired = stop () in (try Unix.close fd with _ -> ()); Error (if fired then past else "session: " ^ why)
      | exception e -> let fired = stop () in (try Unix.close fd with _ -> ()); Error (if fired then past else "session: " ^ Printexc.to_string e)
      | s -> (
          let fail why = let fired = stop () in Session.close_transport s; Error (if fired then past else why) in
          match Session.read_frame s with
          | exception _ -> fail "no first frame"
          | `Close | `Oversize _ -> fail "no first frame"
          | `Frame payload -> (
              match Wire.envelope_of_frame payload with
              | exception _ -> fail "first frame did not decode"
              | env -> (
                  let expect =
                    match expect with
                    | Some e -> e
                    | None -> (
                        match Peer.the_proof env.Model.included with
                        | Some pr -> Option.value ~default:"" (Model.text_field pr "peer_id")
                        | None -> "")
                  in
                  match Peer.verify_first_frame ~channel:(Session.channel s) ~expect ~binding:(Session.binding s) env with
                  | Error why -> fail ("first frame: " ^ why)
                  | Ok responder ->
                      (* the watchdog leaves the socket; the authenticate wait is bounded by
                         [dial] on the remaining time, and an established session reads
                         without one. A watchdog that fired first has already ended it. *)
                      if stop () then fail past else Ok (s, env, responder)))))

type link = {
  io : io;
  conn : Peer.conn;
  first_frame : Model.envelope;
  auth_request : Model.envelope;   (* the authenticate this end wrote: its name is what the response names *)
  auth_response : Model.envelope;
}

(* Dial [expect] at [port] as [peer], authenticate, and serve the session (either end
   may send an EXECUTE once established). [grant]: the capability this peer grants the
   responder in `authenticate` (§4.4: a serving peer that dials sends at least its
   floor), minted by default under the same rule as a handshake. *)
let dial ?(binding = Session.Ecs) (peer : Peer.t) ~(port : int) ?(host = Unix.inet_addr_loopback) ?name ?expect () :
    (link, string) result =
  (* §4.10(i): one deadline from the start of the dial to the verified response; a [name]
     is resolved under it. *)
  let until = Unix.gettimeofday () +. !dial_bound_seconds in
  match match name with None -> Ok host | Some n -> resolve ~until n with
  | Error e -> Error e
  | Ok host ->
  match open_session_as ~until ~binding ~port ~host ~expect () with
  | Error e -> Error e
  | Ok (s, first_frame, responder) -> (
      let expect = Option.value ~default:"" (Identity.peer_id_of responder) in
      let io = make_io ~peer s in
      let conn = Peer.conn_of_session s in
      conn.Peer.remote_peer_id <- Some expect;
      conn.Peer.remote_peer <- Some responder;
      wire_seam io conn;
      (* core -K DRAFT 2 K3: this reciprocal grant is a root this key signs, so its
         issuance record is written by [mint_session_grant] BEFORE the authenticate that
         carries it is built. A failed record write fails the dial and sends nothing. *)
      match Peer.mint_session_grant peer ~remote_peer:responder ~remote_peer_id:expect with
      | exception ((Store.Storage_error _ | Store.Storage_full _) as e) ->
          (try Session.close_transport s with _ -> ());
          Error ("authenticate: the grant's issuance record could not be written: " ^ Printexc.to_string e)
      | grant ->
      (* F108: the authenticate's request_id comes from the one random allocator too. *)
      let auth_rid = Peer.random_request_id () in
      let auth =
        Peer.authenticate_envelope ~channel:(Session.channel s) ~identity:peer.Peer.identity ~binding:(Session.binding s)
          ~request_id:auth_rid ~grant ()
      in
      (* Before the authenticate response only responses are expected; an EXECUTE from
         the responder before it has established the session ends it. *)
      let on_execute env =
        if not conn.Peer.established then Session.close_transport s
        else
          let resp = Option.map (Peer.with_responder_identity peer conn env.Model.root)
      (try Peer.dispatch peer conn env with _ -> Peer.internal_error_response env) in
          match resp with Some r -> (try respond io ~request:(Model.envelope_name env) r with _ -> ()) | None -> ()
      in
      let on_other env =
        match Peer.dispatch peer conn env with
        | Some r -> (try respond io ~request:(Model.envelope_name env) r with _ -> ())
        | None -> ()
      in
      (* The authenticate response establishes the session on the reader, before the
         next frame is read, so an EXECUTE right behind it is served. *)
      let on_response (env : Model.envelope) =
        if (not conn.Peer.established)
           && Model.text_field env.Model.root "request_id" = Some auth_rid
           && Model.uint_field env.Model.root "status" = Some 200L
        then (conn.Peer.established <- true; Session.established s)
      in
      let _ : Thread.t =
        Thread.create
          (fun () ->
            let why = read_loop io ~on_execute ~on_other ~on_response in
            live_remove io;
            finish io why;
            if conn.Peer.established then
              Peer.record_connection peer conn ~session:(session_id conn) ~address:(string_of_int port) ~status:"closed")
          ()
      in
      (* §4.10(i): what is left of the dial's one bound. An authenticate answered by nothing
         the caller can accept (unsigned, unnamed) never ends a wait. BEFORE (until
         2026-12-01): a fresh [pre_auth_seconds] here, after an unbounded connect. *)
      match request ~deadline_s:(max 0.001 (until -. Unix.gettimeofday ())) io auth with
      | `Reply resp when Model.uint_field resp.Model.root "status" = Some 200L ->
          (match Model.field resp.Model.root "result" with
           | Some r -> conn.Peer.remote_grant <- Some (Model.of_cbor r, resp.Model.included)
           | None -> ());
          Peer.record_connection peer conn ~session:(session_id conn) ~address:(string_of_int port) ~status:"active";
          live_add io conn;
          Ok { io; conn; first_frame; auth_request = auth; auth_response = resp }
      | `Reply resp ->
          let code =
            match Model.field resp.Model.root "result" with
            | Some r -> Option.value ~default:"" (Model.text_field (Model.of_cbor r) "code")
            | None -> ""
          in
          Error ("authenticate refused: " ^ code)
      | `Timeout -> (try Session.close_transport s with _ -> ()); Error "dial: the establishment bound (4.10(i)) passed"
      | `Closed | `Not_admitted -> Error "authenticate: the session ended")

(* The third-peer dial dispatch-outbound makes (Peer.outbound_dispatch; keystone decision
   2026-12-10): THIS dialer, naming the peer (`expect`, §4.7), over the binding the profile
   names and no other. The dialed session carries one EXECUTE; [d_close] begins its close
   (§4.0's CLOSE, bounded by the drain), and it is never pooled. *)
let () =
  Peer.third_peer_dial :=
    fun peer ~expect ~binding ~host ~port ->
      match dial ~binding peer ~port ~name:host ~expect () with
      | Error e -> Error e
      | Ok link ->
          Ok
            { Peer.d_send =
                (fun deadline req ->
                  match request ?deadline_s:deadline link.io req with
                  | `Reply e -> `Reply e
                  | `Closed | `Not_admitted -> `Closed
                  | `Timeout -> `Timeout);
              d_secure = link.conn.Peer.secure;
              d_close = (fun () -> begin_close link.io) }
