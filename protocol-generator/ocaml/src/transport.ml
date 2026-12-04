(* Transport (L4) — TCP listener + per-connection serve loop via stdlib
   [Unix] + [Thread] (§1.6 framing, §4.8 inbound concurrency, §6.11 reentry).

   Concurrency model: one reader thread per connection demuxes inbound frames
   (§6.11). An EXECUTE_RESPONSE is routed to the awaiting outbound caller by
   [request_id]; an EXECUTE is dispatched on its OWN thread (§4.8) so a handler
   that originates an outbound EXECUTE (§6.13(b)) and awaits its response does NOT
   block the reader — the reader keeps reading and routes the response back. Writes
   (inbound responses + outbound requests share the fd) are serialized by a mutex.

   The handler-facing outbound seam (§6.13(b)) is the per-connection [outbound]
   primitive below, exposed to handlers via [Peer.conn.outbound]. Even though no
   core handler originates, the seam is present and routed through §6.11 reentry —
   the substrate must support a handler-initiated outbound the moment one is
   registered (§6.13(a)). [Condition.wait] has no stdlib timeout: on the plain
   [outbound] a never-arriving response is bounded by connection close (which
   broadcasts all pending waiters); [outbound_within] adds a per-CALL timer thread for
   GUIDE-CONFORMANCE §7a.1b's deadline_ms (R-h), never a connection-wide one. *)

type io = {
  fd : Unix.file_descr;
  write_mutex : Mutex.t;
  pending_mutex : Mutex.t;
  pending : (string, Model.envelope option ref * Condition.t) Hashtbl.t;
  mutable closed : bool;
  (* [inflight] counts ADMITTED inbound requests not yet answered (R-j, §4.11
     0.8.2.29): "where any admitted request is in flight on that connection ... the
     peer MUST NOT close". Incremented on the read loop BEFORE the request's thread
     starts, so there is no window in which a dispatched request is uncounted, and
     decremented after its response is written. Guarded by [pending_mutex]. *)
  mutable inflight : int;
}

let make_io (fd : Unix.file_descr) : io =
  { fd; write_mutex = Mutex.create (); pending_mutex = Mutex.create ();
    pending = Hashtbl.create 16; closed = false; inflight = 0 }

let inflight_add (io : io) (d : int) : unit =
  Mutex.lock io.pending_mutex;
  io.inflight <- io.inflight + d;
  Mutex.unlock io.pending_mutex

let inflight_count (io : io) : int =
  Mutex.lock io.pending_mutex;
  let n = io.inflight in
  Mutex.unlock io.pending_mutex;
  n

(* Serialized framed write (responses + outbound requests share the fd). *)
let write_framed (io : io) (env : Model.envelope) : unit =
  Mutex.lock io.write_mutex;
  Fun.protect ~finally:(fun () -> Mutex.unlock io.write_mutex)
    (fun () -> Wire.write_frame io.fd (Wire.frame_of_envelope env))

(* Route an inbound EXECUTE_RESPONSE to its awaiting outbound caller (§6.11 demux). *)
let route_response (io : io) (env : Model.envelope) : unit =
  let request_id = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
  Mutex.lock io.pending_mutex;
  (match Hashtbl.find_opt io.pending request_id with
   | Some (slot, cond) -> slot := Some env; Condition.broadcast cond
   | None -> ());
  Mutex.unlock io.pending_mutex

(* §6.13(b) outbound primitive: send a request envelope, await its correlated
   EXECUTE_RESPONSE. Blocks the calling (dispatch worker) thread; the reader routes
   the response. Returns None if the connection closes first. *)
let outbound (io : io) (request : Model.envelope) : Model.envelope option =
  let request_id = Option.value ~default:"" (Model.text_field request.Model.root "request_id") in
  let slot = ref None in
  let cond = Condition.create () in
  Mutex.lock io.pending_mutex;
  Hashtbl.replace io.pending request_id (slot, cond);
  Mutex.unlock io.pending_mutex;
  write_framed io request;
  Mutex.lock io.pending_mutex;
  while !slot = None && not io.closed do
    Condition.wait cond io.pending_mutex
  done;
  Hashtbl.remove io.pending request_id;
  Mutex.unlock io.pending_mutex;
  !slot

(* [outbound_within io request ~deadline_s] is [outbound] with a PER-REQUEST deadline
   (R-h; GUIDE-CONFORMANCE §7a.1b, core §6.11(c): "Per-request deadlines MUST be
   enforced at the request layer, not via connection-wide deadline primitives ... that
   would race across concurrent in-flight requests on the same connection").

   The stdlib [Condition] has NO timed wait, so the timer is a thread OWNED BY THIS
   CALL: it sleeps in [Unix.select] on a private cancellation pipe for [deadline_s],
   then marks THIS call's [expired] flag and wakes THIS call's condition. Nothing on
   the socket, nothing shared with any other request -- two calls on one connection
   carry two independent timers. When the call ends first (reply or close) it writes
   the pipe, so the timer thread returns at once instead of sleeping out the deadline.

   On expiry the pending entry is REMOVED, so a late reply finds no slot and is
   dropped by [route_response] rather than mis-routed.

   Answers [`Reply env], [`Closed] (connection closed first), or [`Timeout]. *)
let outbound_within (io : io) (request : Model.envelope) ~(deadline_s : float)
    : [ `Reply of Model.envelope | `Closed | `Timeout ] =
  let request_id = Option.value ~default:"" (Model.text_field request.Model.root "request_id") in
  let slot = ref None in
  let expired = ref false in
  let cond = Condition.create () in
  Mutex.lock io.pending_mutex;
  if io.closed then (Mutex.unlock io.pending_mutex; `Closed)
  else begin
    Hashtbl.replace io.pending request_id (slot, cond);
    Mutex.unlock io.pending_mutex;
    let cancel_r, cancel_w = Unix.pipe ~cloexec:true () in
    let until = Unix.gettimeofday () +. deadline_s in
    let timer () =
      (* Readable [cancel_r] means the call closed [cancel_w]: it ended first. *)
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
      if fired then begin
        Mutex.lock io.pending_mutex;
        expired := true;
        Condition.broadcast cond;
        Mutex.unlock io.pending_mutex
      end
    in
    let _ : Thread.t = Thread.create timer () in
    let sent = (try write_framed io request; true with _ -> false) in
    Mutex.lock io.pending_mutex;
    while sent && !slot = None && not io.closed && not !expired do
      Condition.wait cond io.pending_mutex
    done;
    Hashtbl.remove io.pending request_id;
    let outcome =
      match !slot with
      | Some env -> `Reply env
      | None -> if sent && !expired && not io.closed then `Timeout else `Closed
    in
    Mutex.unlock io.pending_mutex;
    (* Cancel the timer by CLOSING the write end (EOF makes [cancel_r] readable). Never
       a write: if the timer already fired and closed its read end, a write would
       raise SIGPIPE; a close is harmless either way. *)
    (try Unix.close cancel_w with _ -> ());
    outcome
  end

(* Wake every pending outbound waiter on connection close. *)
let close_io (io : io) : unit =
  Mutex.lock io.pending_mutex;
  io.closed <- true;
  Hashtbl.iter (fun _ (_, cond) -> Condition.broadcast cond) io.pending;
  Mutex.unlock io.pending_mutex

(* The reader loop (§6.11 demux): EXECUTE_RESPONSE → route; EXECUTE → dispatch on its
   own thread (§4.8). [on_execute] dispatches one inbound EXECUTE and writes its
   response. Returns when the connection closes / a malformed frame ends it. *)
(* [refuse_pre_admission] puts the coded EXECUTE_RESPONSE §4.11 (0.8.2.25) requires
   on the wire for a frame refused BEFORE it becomes an admitted request.

     "A peer that refuses a frame pre-admission MUST put a coded EXECUTE_RESPONSE
      on the wire [MUST] — correlated by request_id where the id is available, and
      otherwise as a best-effort coded frame carrying no correlation."

   §4.9(c)'s deliver-or-signal rule is scoped to "every request the peer ADMITS"
   and therefore reaches NONE of these, which is why §4.11 exists. The two
   non-conformant behaviours it names are SEPARATE failures and this peer had one
   of each: DROPPING the frame (the un-salvageable arm below fell through to
   silence — "the weaker of the two precisely because nothing surfaces it") and
   CLOSING with no coded frame (the oversize arm, which ended the read loop).

   An EMPTY [request_id] IS the best-effort form, not a bug: it is what the section
   prescribes where no id can be recovered. *)
let refuse_pre_admission (io : io) ~(request_id : string) ~(status : int) ~(code : string) : unit =
  let resp =
    { Model.root = Wire.make_response ~request_id ~status ~result:(Wire.error_result code);
      Model.included = [] }
  in
  (try write_framed io resp with _ -> ())

let read_loop (io : io) ~(on_execute : Model.envelope -> unit) : unit =
  let rec loop () =
    match (try Ok (Wire.read_frame_declared io.fd) with e -> Error e) with
    | Ok (`Oversize declared) ->
        (* §4.10(a): the 413 is emitted, always. Then OVERSIZE (R-j, §4.11 0.8.2.29):
           the length prefix COMPLETED, so the stream is resynchronizable -- and
           "where the close is a choice, it is bounded by what it costs": with an
           admitted request in flight the peer MUST NOT close, because §4.9(c) owes
           each of them a response. Stream-discard EXACTLY the declared length (never
           buffered) and keep serving. With nothing in flight the close stays our
           choice and we take it (the coordinator's option (b)): an idle connection
           announcing a 4 GiB body costs one close, not a drain. The TRUNCATED arm
           never resynchronizes and always ends the loop (below). *)
        let status, code = Wire.pre_admission_refusal Wire.Frame_too_large in
        refuse_pre_admission io ~request_id:"" ~status ~code;
        if inflight_count io > 0 then
          (match Wire.discard_exact io.fd declared with
           | () -> loop ()
           | exception _ -> ())
    | Error e ->
        (* The TRUNCATED arm (the oversize arm is handled above): the body never
           arrived, so the stream is desynchronized and the coded frame goes out
           and THEN the loop ends. §4.11 makes the frame mandatory and
           leaves the close to us; closing is the only sound choice once the
           framing is lost, and it is a choice rather than an alternative to
           answering. An ordinary close ([Wire.Closed], EOF, a reset socket) is not
           a refusal of anything and there is nobody left to answer. *)
        if Wire.is_framing_refusal e then begin
          let status, code = Wire.pre_admission_refusal e in
          refuse_pre_admission io ~request_id:"" ~status ~code
        end
    | Ok (`Frame payload) ->
        (match (try Ok (Wire.envelope_of_frame payload) with e -> Error e) with
         | Error e ->
             (* A COMPLETE frame the decoder refused. The framing is intact, so we
                answer and KEEP SERVING — this used to drop the frame when even the
                request_id was unrecoverable, which left the sender blocked until
                its own §6.11(c) deadline and made a refusal indistinguishable from
                a dead peer.

                THE CODE IS THE CAUSE'S (§4.11, §5.2a). This answered
                non_canonical_ecf for EVERY cause until 0.8.2.24/.25 pinned them
                apart: a mis-keyed `included` entry is 400 hash_mismatch (its
                encoding is canonical — what is false is the claim the key makes),
                a tag-policy violation keeps non_canonical_ecf, and everything else
                that never becomes an Envelope is 400 invalid_request.

                The frame is still REJECTED — we only salvage enough to correlate
                the response, and an unrecoverable id yields the uncorrelated
                best-effort frame rather than silence. *)
             let status, code = Wire.pre_admission_refusal e in
             let request_id = Option.value ~default:"" (Wire.salvage_request_id payload) in
             refuse_pre_admission io ~request_id ~status ~code;
             loop ()
         | Ok env ->
             if String.equal env.Model.root.Model.typ "system/protocol/execute/response" then
               route_response io env
             else begin
               (* Counted BEFORE the thread starts (R-j), released after
                  [on_execute] -- which writes the response -- returns or raises. *)
               inflight_add io 1;
               let run env =
                 Fun.protect ~finally:(fun () -> inflight_add io (-1)) (fun () -> on_execute env)
               in
               let _ : Thread.t = Thread.create run env in ()
             end;
             loop ())
  in
  (try loop () with _ -> ())

(* Serve one accepted connection. A fresh per-connection [Peer.conn] holds the
   handshake state and the §6.13(b) outbound seam (wired to this connection's io). *)
let serve_connection (peer : Peer.t) (fd : Unix.file_descr) : unit =
  let io = make_io fd in
  let conn = Peer.new_conn () in
  conn.Peer.outbound <- Some (fun req -> outbound io req);
  conn.Peer.outbound_within <- Some (fun req deadline_s -> outbound_within io req ~deadline_s);
  (* S-9: binding a revocation of this session's key ends the session. A shutdown makes
     the reader's next read return EOF, so the loop below ends and the socket closes; a
     response still being written fails like any write to a closed peer. *)
  conn.Peer.close_session <- Some (fun () -> try Unix.shutdown fd Unix.SHUTDOWN_ALL with _ -> ());
  let on_execute env =
    (* Per-request isolation: an exception on one adversarial request must NOT tear
       down the connection (§3.3 every EXECUTE receives a response). *)
    let resp = try Peer.dispatch peer conn env with _ -> Peer.internal_error_response env in
    match resp with
    | Some resp -> (try write_framed io resp with _ -> ())
    | None -> ()
  in
  read_loop io ~on_execute;
  Peer.session_closed peer conn;
  close_io io;
  (try Unix.close fd with _ -> ())

(* Listen on 127.0.0.1:[port] (0 = auto). Returns the socket and the bound port. *)
let listen ~(port : int) : Unix.file_descr * int =
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.setsockopt sock Unix.SO_REUSEADDR true;
  Unix.bind sock (Unix.ADDR_INET (Unix.inet_addr_loopback, port));
  Unix.listen sock 64;
  let bound =
    match Unix.getsockname sock with Unix.ADDR_INET (_, p) -> p | _ -> port
  in
  (sock, bound)

let accept_loop (peer : Peer.t) (sock : Unix.file_descr) : unit =
  let rec loop () =
    match (try Some (Unix.accept sock) with _ -> None) with
    | Some (fd, _) ->
        let _ : Thread.t = Thread.create (fun () -> serve_connection peer fd) () in
        loop ()
    | None -> ()
  in
  loop ()
