(* R-x of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 — every non-canonical ECF frame is 400
   non_canonical_ecf (§1.11, §4.7, §4.11; ENTITY-CBOR-ENCODING §6.3, §9.2; required
   since 0.8.2.27, tag positions widened to the whole frame at 0.8.3.23). Bytes that
   DECODE as CBOR and are not canonical ECF take that code wherever the defect sits;
   bytes that do NOT decode stay 400 invalid_request; a correlated coded frame
   wherever the request_id survives, and the stream stays synchronized.

   DRIVEN OVER A REAL SOCKET: the peer is [Peer.create] behind [Transport.listen] +
   [Transport.accept_loop] on 127.0.0.1 -- the same listener bin/host.ml runs -- and
   each frame is written raw to a fresh TCP connection and the coded response read
   back. So the transport/admission path a frame actually takes is what answers, not
   the decoder function alone. The base frame is a valid `hello` EXECUTE (admitted
   pre-authentication: the control row answers 200). After each refusal the SAME
   connection is sent a canonical hello, which must be served (200, its own id): the
   stream stayed synchronized.

   This module uses only APIs that existed BEFORE the sweep, so the identical harness
   ran against the committed HEAD for the BEFORE column of the recipe's R-x table.
   RX_TABLE=1 prints the table.

   PLANTS (each must redden a named row):
     X1 map one member back to invalid_request (indefinite -> Decode_error)
                                              -> the three "indefinite length" rows
     X2 let a non-minimal head decode           -> caught only with the re-encode
                                                  compare ALSO removed (X4); with it,
                                                  by the codec partition row
     X3 check tags inside `data` only           -> likewise (the compare refuses an
                                                  envelope tag); X3a = X3 + X4
     X4 drop the re-encode compare              -> key-order / duplicate / float rows *)

open Entitycore_codec

(* [raw_enc v] encodes with minimal heads but writes every map's pairs IN THE GIVEN
   ORDER and keeps duplicates -- the one thing [Cbor.encode] refuses to do. Scalars
   go through [Cbor.encode]. raw_enc (decode canonical) = canonical (asserted). *)
let rec raw_enc (v : Cbor.t) : string =
  let head major n =
    let b = Buffer.create 9 in
    Cbor.add_head b major (Int64.of_int n);
    Buffer.contents b
  in
  match v with
  | Cbor.Array l -> head 4 (List.length l) ^ String.concat "" (List.map raw_enc l)
  | Cbor.Map kvs -> head 5 (List.length kvs) ^ String.concat "" (List.map (fun (k, x) -> raw_enc k ^ raw_enc x) kvs)
  | v -> Cbor.encode v

let map_set (m : Cbor.t) key f =
  match m with
  | Cbor.Map kvs -> Cbor.Map (List.map (fun (k, v) -> if k = Cbor.Text key then (k, f v) else (k, v)) kvs)
  | _ -> failwith "map_set: not a map"

let map_update (m : Cbor.t) f = match m with Cbor.Map kvs -> Cbor.Map (f kvs) | _ -> failwith "not a map"

let map_find (m : Cbor.t) key =
  match m with Cbor.Map kvs -> List.assoc (Cbor.Text key) kvs | _ -> failwith "not a map"

(* Replace the ONE occurrence of [find] in [s] with [repl]; fails the build of the
   row if it is not unique (a row that cannot be built is a red row, never a skip). *)
let splice s find repl =
  let n = String.length find and occ = ref [] in
  for i = 0 to String.length s - n do
    if String.sub s i n = find then occ := i :: !occ
  done;
  match !occ with
  | [ i ] -> String.sub s 0 i ^ repl ^ String.sub s (i + n) (String.length s - i - n)
  | l -> failwith (Printf.sprintf "splice: %d occurrences" (List.length l))

let me = Identity.of_seed (String.make 32 '\xc1')
let inc_entity =
  Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "zz", Cbor.Text "rx-included"); (Cbor.Text "a", Cbor.Uint 1L) ])

(* The base frame: a valid hello EXECUTE with request_id [rid]. `xfloat` (1.5),
   `xint` (5) and `xnan` (NaN) are unknown params fields -- MUST-ignore -- that give
   the float, NaN and small-integer members a unique splice site inside `data`; the
   NaN row splices one NaN for another so the content_hash still verifies and the
   only defect left is the encoding. One `included` entity carries the included
   position. Fixed values: frames are compared byte-for-byte. *)
let hello_payload rid =
  let params =
    Model.make ~typ:"system/protocol/connect/hello"
      (Cbor.Map
         [ (Cbor.Text "peer_id", Cbor.Text me.Identity.peer_id);
           (Cbor.Text "nonce", Cbor.Bytes (String.make 32 '\x5a'));
           (Cbor.Text "protocols", Cbor.Array [ Cbor.Text "entity-core/1.0" ]);
           (Cbor.Text "timestamp", Cbor.Uint 1_700_000_000_000L);
           (Cbor.Text "xfloat", Cbor.Float 1.5);
           (Cbor.Text "xint", Cbor.Uint 5L);
           (Cbor.Text "xnan", Cbor.Float Float.nan) ])
  in
  let root =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "request_id", Cbor.Text rid);
           (Cbor.Text "uri", Cbor.Text "system/protocol/connect");
           (Cbor.Text "operation", Cbor.Text "hello");
           (Cbor.Text "params", Model.to_cbor params) ])
  in
  Wire.frame_of_envelope { Model.root; included = [ (inc_entity.Model.hash, inc_entity) ] }

type case = { member : string; position : string; payload : string; code : string; rid : string }
(* [code] "" = admitted (200). [rid] "" = an uncorrelated answer is allowed. *)

let enc v = Cbor.encode v

let cases () : case list =
  let c member position rid payload code = { member; position; payload; code; rid } in
  let mutate rid f = raw_enc (f (Cbor.decode (hello_payload rid))) in
  let root_data f env = map_set env "root" (fun r -> map_set r "data" f) in
  let params_data f = root_data (fun d -> map_set d "params" (fun p -> map_set p "data" f)) in
  let included_data f env =
    map_set env "included" (fun m -> map_update m (List.map (fun (k, e) -> (k, map_set e "data" f))))
  in
  let rev = map_update in
  let proto = enc (Cbor.Text "entity-core/1.0") in
  let uri = enc (Cbor.Text "system/protocol/connect") in
  let ridt r = enc (Cbor.Text r) in
  let xint = enc (Cbor.Text "xint") ^ "\x05" in
  let incm = enc (Cbor.Text "rx-included") in
  let b = hello_payload in
  if mutate "rx-self" (fun v -> v) <> b "rx-self" then
    failwith "raw_enc does not reproduce the canonical frame -- every key-order row would be meaningless";
  let trunc = b "rx-trunc" in
  [ c "canonical (control)" "-" "rx-ok" (b "rx-ok") "";
    c "truncated item (does not decode)" "whole frame" "" (String.sub trunc 0 (String.length trunc - 3)) "invalid_request";
    c "trailing bytes (does not decode)" "whole frame" "" (b "rx-trail" ^ "\x00") "invalid_request";
    (* tag (major type 6) *)
    c "tag" "data (params.protocols[0])" "rx-tag-d" (splice (b "rx-tag-d") proto ("\xc0" ^ proto)) "non_canonical_ecf";
    c "tag" "included entity data" "rx-tag-i" (splice (b "rx-tag-i") incm ("\xc0" ^ incm)) "non_canonical_ecf";
    c "tag" "envelope (tag 32 on uri)" "rx-tag-e" (splice (b "rx-tag-e") uri ("\xd8\x20" ^ uri)) "non_canonical_ecf";
    c "tag" "envelope (tag on request_id)" "rx-tag-e2" (splice (b "rx-tag-e2") (ridt "rx-tag-e2") ("\xc0" ^ ridt "rx-tag-e2")) "non_canonical_ecf";
    c "tag 55799" "whole frame" "rx-tag-f" ("\xd9\xd9\xf7" ^ b "rx-tag-f") "non_canonical_ecf";
    (* non-minimal integer / length *)
    c "non-minimal integer" "data (xint 5 as 18 05)" "rx-nmi-d"
      (splice (b "rx-nmi-d") xint (enc (Cbor.Text "xint") ^ "\x18\x05")) "non_canonical_ecf";
    c "non-minimal length" "data (protocols array 98 01)" "rx-nml-d"
      (splice (b "rx-nml-d") ("\x81" ^ proto) ("\x98\x01" ^ proto)) "non_canonical_ecf";
    c "non-minimal length" "envelope (request_id text 78 len)" "rx-nml-e"
      (splice (b "rx-nml-e") (ridt "rx-nml-e") ("\x78\x08rx-nml-e")) "non_canonical_ecf";
    (let p = b "rx-nml-f" in
     c "non-minimal length" "whole frame (top map b8 n)" "rx-nml-f"
       ("\xb8" ^ String.make 1 (Char.chr (Char.code p.[0] land 0x1f)) ^ String.sub p 1 (String.length p - 1))
       "non_canonical_ecf");
    (* indefinite length *)
    c "indefinite length" "data (protocols 9f..ff)" "rx-ind-d"
      (splice (b "rx-ind-d") ("\x81" ^ proto) ("\x9f" ^ proto ^ "\xff")) "non_canonical_ecf";
    c "indefinite length" "envelope (request_id 7f..ff)" "rx-ind-e"
      (splice (b "rx-ind-e") (ridt "rx-ind-e") ("\x7f" ^ ridt "rx-ind-e" ^ "\xff")) "non_canonical_ecf";
    (let p = b "rx-ind-f" in
     c "indefinite length" "whole frame (top map bf..ff)" "rx-ind-f"
       ("\xbf" ^ String.sub p 1 (String.length p - 1) ^ "\xff") "non_canonical_ecf");
    (* keys out of ECF order *)
    c "keys out of order" "data (params.data reversed)" "rx-ord-d" (mutate "rx-ord-d" (params_data (fun d -> rev d List.rev))) "non_canonical_ecf";
    c "keys out of order" "included entity data reversed" "rx-ord-i" (mutate "rx-ord-i" (included_data (fun d -> rev d List.rev))) "non_canonical_ecf";
    c "keys out of order" "envelope (execute data reversed)" "rx-ord-e" (mutate "rx-ord-e" (root_data (fun d -> rev d List.rev))) "non_canonical_ecf";
    c "keys out of order" "entity wrapper (root reversed)" "rx-ord-w" (mutate "rx-ord-w" (fun env -> map_set env "root" (fun r -> rev r List.rev))) "non_canonical_ecf";
    c "keys out of order" "envelope (top map reversed)" "rx-ord-t" (mutate "rx-ord-t" (fun env -> rev env List.rev)) "non_canonical_ecf";
    (* duplicate map key *)
    c "duplicate key" "data (params.data nonce twice)" "rx-dup-d"
      (mutate "rx-dup-d" (params_data (fun d -> rev d (fun kvs -> kvs @ [ (Cbor.Text "nonce", map_find d "nonce") ]))))
      "non_canonical_ecf";
    c "duplicate key" "envelope (request_id twice)" "rx-dup-e"
      (mutate "rx-dup-e" (root_data (fun d -> rev d (fun kvs -> kvs @ [ (Cbor.Text "request_id", Cbor.Text "rx-dup-e") ]))))
      "non_canonical_ecf";
    (* non-shortest float, non-canonical NaN *)
    c "non-shortest float" "data (1.5 as fb)" "rx-flt-d"
      (splice (b "rx-flt-d") "\xf9\x3e\x00" "\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00") "non_canonical_ecf";
    c "non-canonical NaN" "data (f9 7e00 -> f9 7e01)" "rx-nan-d" (splice (b "rx-nan-d") "\xf9\x7e\x00" "\xf9\x7e\x01") "non_canonical_ecf";
    (* AMENDED by P-6 (post-0.8.3.23 proposal rev 1, 2026-10-03): invalid UTF-8 was
       "unsure: does not decode" -> invalid_request, uncorrelated (the go vanguard's
       call). RFC 8949 well-formedness puts it on the non-canonical side, correlated. *)
    (let p = b "rx-utf-d" in
     let bad = String.sub proto 0 (String.length proto - 1) ^ "\xff" in
     c "invalid UTF-8 (P-6: non-canonical)" "data (protocols[0])" "rx-utf-d" (splice p proto bad) "non_canonical_ecf");
    c "undefined f7 (unsure: non-canonical)" "data (xint -> f7)" "rx-und-d"
      (splice (b "rx-und-d") xint (enc (Cbor.Text "xint") ^ "\xf7")) "non_canonical_ecf";
    c "simple(16) f0 (unsure: non-canonical)" "data (xint -> f0)" "rx-smp-d"
      (splice (b "rx-smp-d") xint (enc (Cbor.Text "xint") ^ "\xf0")) "non_canonical_ecf" ]

(* ── the socket side ──────────────────────────────────────────────────────── *)

let serve () =
  let p = Peer.create ~seed:(String.make 32 '\xc0') ~open_grants:false () in
  let sock, port = Transport.listen ~port:0 in
  let _ : Thread.t = Thread.create (fun () -> Transport.accept_loop p sock) () in
  (p, port)

let dial port =
  let fd = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.connect fd (Unix.ADDR_INET (Unix.inet_addr_loopback, port));
  Unix.setsockopt_float fd Unix.SO_RCVTIMEO 3.0;
  fd

type answer = { got : bool; status : int; acode : string; arid : string }

let show a = if not a.got then "NO FRAME" else Printf.sprintf "%d %s rid=%s" a.status a.acode a.arid

let send fd payload : answer =
  let n = String.length payload in
  let frame = String.init 4 (fun i -> Char.chr ((n lsr (8 * (3 - i))) land 0xff)) ^ payload in
  match ignore (Unix.write_substring fd frame 0 (String.length frame)) with
  | exception _ -> { got = false; status = 0; acode = ""; arid = "" }
  | () -> (
      match Wire.read_frame fd with
      | exception _ -> { got = false; status = 0; acode = ""; arid = "" }
      | resp -> (
          match Wire.envelope_of_frame resp with
          | exception _ -> { got = true; status = 0; acode = "UNDECODABLE RESPONSE"; arid = "" }
          | env ->
              let st = Int64.to_int (Option.value ~default:0L (Model.uint_field env.Model.root "status")) in
              let code =
                if st = 200 then ""
                else
                  match Model.field env.Model.root "result" with
                  | Some r -> ( match Model.map_get (Option.value ~default:Cbor.Null (Model.map_get r "data")) "code" with
                      | Some (Cbor.Text c) -> c | _ -> "")
                  | None -> ""
              in
              { got = true; status = st; acode = code; arid = Option.value ~default:"" (Model.text_field env.Model.root "request_id") }))

let table = Sys.getenv_opt "RX_TABLE" = Some "1"

(* One check per case: the answer (status, code, correlation) AND the stream served a
   canonical hello afterwards on the same connection. *)
let r_x_wire ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let _, port = serve () in
  List.iter
    (fun c ->
      let fd = dial port in
      let a = send fd c.payload in
      let ok =
        a.got
        && (if c.code = "" then a.status = 200 else a.status = 400 && a.acode = c.code)
        && (c.rid = "" || a.arid = c.rid)
      in
      let after, ok =
        if c.code = "" then ("-", ok)
        else
          let b = send fd (hello_payload "rx-after") in
          (show b, ok && b.got && b.status = 200 && b.arid = "rx-after")
      in
      if table then Printf.printf "| %-38s | %-36s | %-42s | after: %s\n%!" c.member c.position (show a) after;
      (try Unix.close fd with _ -> ());
      check
        (Printf.sprintf "R-x wire: %s @ %s -> %s%s, then the stream serves" c.member c.position
           (if c.code = "" then "200" else "400 " ^ c.code)
           (if c.rid = "" then "" else " correlated"))
        ok)
    (cases ())
