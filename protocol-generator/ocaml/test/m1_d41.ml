(* M1 to the release drafts (2026-12-01), read as text at entity-core-protocol 51ce6d6:
     PROPOSAL-POST-0.8.3.41-A-THE-ZERO-HASH-HAS-ONE-SPELLING-AND-A-PRESENT-EXPECTED-HASH-NEVER-WRITES-UNCONDITIONALLY (DRAFT 6)
     PROPOSAL-POST-0.8.3.41-B-THE-ROWS-FOLLOW-THEIR-HOMES-AND-SIX-INPUTS-GET-ONE-ANSWER (DRAFT 9)
     PROPOSAL-POST-0.8.3.41-C-A-RESTRICTION-NO-READING-DROPS-AND-THE-SECOND-REVIEWS-ROWS-FOLLOW-THEIR-HOMES (DRAFT 7)
   The candidate oracle (go 934d066e) drives most of their rows; these are the ones it does
   not, or drives only on one arm, held in-process so a plant can turn them red:

     Z      -A Z1/Z2/Z3: expected_hash -- ZERO_HASH and null CAS-create; h'', h'00', a wrong
            width, a non-bytes value 400 invalid_params; an unrun format 400
            unsupported_content_hash_format; h'02' (no digest) malformed, never the format's.
     Z6     -A Z6 / -B R28: get `mode` outside {"entity","hash"} 400 invalid_params; null is
            absent; mode "hash" answers a system/hash whose data IS the byte string; a listing
            honours limit/offset over the filtered entries in segment order, limit 0 none.
     G9     -C G9: a content_hash that is a code with no digest is 400 invalid_request.
     ZH     -A Z-h / Z-i: authenticate grant.token ZERO_HASH (or naming nothing) establishes;
            h'' / h'00' are 400 invalid_request.
     G4M    -B G4 (DRAFT 6): member types refuses an author / capability that does not
            decode (400 invalid_request); one under an unrun format is named where resolved.
     G7     -B G7: a request's chain is collected over what it carries -- a leaf whose
            parent P heads a 66-deep chain held in the STORE is 403, never 400.
     F2     -C F2: configure authorized on policy/{peer_pattern} (after classification);
            F2-a revoke on its marker path.
     F4     -C F4: a present manifest.pattern differing by bytes -> 400
            manifest_pattern_mismatch, nothing installed.
     F9     -C F9: dispatch-time provenance re-reads the kept chain -- every link's validity
            -> 403 permission_denied. Its root-record arm is SUPERSEDED by core -F F6
            (2026-12-07): the record is not read; a revoke of the root ends the handler.

   Read, not driven here (each already holds; see the commit): F3 (requested_scope read
   from the request), F6-a (an added allowances key, m1_sweep23 R-CA), G2 (a non-text
   request_id is answered ""), G3 (nothing refuses a repeat; m1_draft7 C5), G14 (the
   dialer's bound, Transport.dial_bound_seconds; this peer has no dispatch that dials).
   G14 is DRIVEN at the transport since 2026-12-01 ([g14]): a silent counterpart, and one
   that drips its key exchange a byte at a time. The second was the defect: the bound was a
   per-read socket timeout, so the drip held the dial ~3.6 s past a 0.6 s bound.
   0.8.4 (-41-B DRAFT 11, 2026-12-02): resolving the name is inside the bound. The host tool
   resolved with gethostbyname while parsing the address, before the clock; [g14]'s third arm
   stubs a resolver that stalls 3 s (plant P-G14R: resolve before [until] is taken).

   PLANTS (2026-12-01; each in a scratch edit of src/, the rows it turned red, restored):
     P-Z2   a present null expected_hash read as absent            -> the 2 "Z-c ... bound" rows
     P-Z6M  mode "" read as the default                             -> the "Z6 get mode \"\"" row
     P-G7   the old depth probe, walked through the store, put back
            ahead of collect_carried                                -> the "G7 ... held" row
     P-F2   configure's policy-path check dropped                   -> the 2 "F2-b configure Y" rows
     P-F4   the manifest.pattern comparison dropped                 -> the 3 "F4" mismatch rows
     P-F9   minted_under_live's per-link validity back to the
            named token's own interval                              -> the "F9 ... PARENT expired" row
     P-F9R  RETIRED 2026-12-07 with the read it planted (-F F6); the inverse plant -- the
            record read put back -- turns the "F9->F6 ... still served" row red
   Each turned exactly the rows named, and nothing else, of 2802.
     P-G14  the old bound put back: per-read SO_RCVTIMEO/SO_SNDTIMEO
            set to the time left, arm_bound's watchdog disarmed     -> both G14 rows: "drips" on
            time, "silent" on its message (the old dial ended in time, as "session: ...") *)

open Entitycore_codec
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules
open M1_rev4
open M1_rev14

let bad_params = (400, "invalid_params")
let unsupported = (400, "unsupported_content_hash_format")
let mismatch = (409, "hash_mismatch")
let invalid = (400, "invalid_request")
let pd = (403, "permission_denied")

(* A full-authority caller [c] on an established session at a fresh peer. *)
let caller_at seedc cseed =
  let p = fresh seedc in
  let c = Identity.of_seed (String.make 32 cseed) in
  let conn = establish p c in
  let cap =
    Peer.mint_token p ~grantee_hash:(h c) ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] ()
  in
  (p, c, conn, cap)

(* ── Z: expected_hash (-A Z1, Z2, Z3) ─────────────────────────────────────────── *)
let z ~check =
  let p, c, conn, cap = caller_at '\xd4' '\xd5' in
  let st = p.Peer.store in
  let t = Model.make ~typ:"test/d41-z" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let t2 = Model.make ~typ:"test/d41-z" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
  let path = abs p "test/d41/z" in
  let put members = M1_k13.tree_req p c conn cap "put" path members in
  let write eh = ("entity", Model.to_cbor t2) :: (match eh with Some v -> [ ("expected_hash", v) ] | None -> []) in
  let bound () = Store.bind st ~path t in
  let unbound () = if Store.hash_at st ~path <> None then Store.unbind st ~path in
  let unchanged () = Store.hash_at st ~path = Some t.Model.hash in
  let zero = Cbor.Bytes Capability.zero_hash in
  unbound ();
  row ~check "Z-a ZERO_HASH at an unbound path creates" (put (write (Some zero))) ok200;
  check "Z-a ... bound to the submitted entity" (Store.hash_at st ~path = Some t2.Model.hash);
  bound ();
  row ~check "Z-b ZERO_HASH at a bound path" (put (write (Some zero))) mismatch;
  check "Z-b ... the binding is unchanged" (unchanged ());
  row ~check "Z-c a present null at a bound path is CAS-create, never unconditional" (put (write (Some Cbor.Null))) mismatch;
  check "Z-c ... the binding is unchanged (the lost update -A closes)" (unchanged ());
  unbound ();
  row ~check "Z-c a present null at an unbound path creates" (put (write (Some Cbor.Null))) ok200;
  bound ();
  List.iter
    (fun (what, v) ->
      row ~check ("Z-d expected_hash " ^ what) (put (write (Some v))) bad_params;
      check ("Z-d ... the binding is unchanged (" ^ what ^ ")") (unchanged ()))
    [ ("h'' (empty)", Cbor.Bytes ""); ("h'00' (the format byte alone)", Cbor.Bytes "\x00");
      ("0x00 || 0x00 x31 (short)", Cbor.Bytes (String.make 32 '\x00'));
      ("0x00 || 33 bytes (long)", Cbor.Bytes ("\x00" ^ String.make 33 '\x01'));
      ("h'02' (a code with no digest: malformed wins)", Cbor.Bytes "\x02");
      ("a text value", Cbor.Text "x"); ("an integer", Cbor.Uint 0L) ];
  List.iter
    (fun (what, v) ->
      row ~check ("Z2 expected_hash under a format this peer does not run: " ^ what) (put (write (Some v))) unsupported;
      check ("Z2 ... the binding is unchanged (" ^ what ^ ")") (unchanged ()))
    [ ("0x02 || 0x00 x32", Cbor.Bytes ("\x02" ^ String.make 32 '\x00'));
      ("0x01 || 48 bytes", Cbor.Bytes ("\x01" ^ String.make 48 '\x07')) ];
  row ~check "Z ANTECEDENT: the bound hash replaces" (put (write (Some (Cbor.Bytes t.Model.hash)))) ok200;
  bound ();
  row ~check "Z ANTECEDENT: an absent expected_hash is unconditional" (put (write None)) ok200

(* ── Z6 / R28: get mode, limit, offset ───────────────────────────────────────── *)
let get_env (p : Peer.t) (c : Identity.t) conn ((cap : Model.entity), capsig) path members =
  let params =
    Model.make ~typ:"system/tree/get-request" (Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) members))
  in
  wire_env p conn ~by:c ~uri:"system/tree" ~op:"get" ~params ~target:path ~cap_h:cap.Model.hash [ cap; capsig; lpe p ]

let z6 ~check =
  let p, c, conn, cap = caller_at '\xd6' '\xd7' in
  let st = p.Peer.store in
  let t = Model.make ~typ:"test/d41-g" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let path = abs p "test/d41/g/e" in
  Store.bind st ~path t;
  let g members = status_code (get_env p c conn cap path members) in
  row ~check "Z6 get mode \"\" -> invalid_params, never the absent default" (g [ ("mode", Cbor.Text "") ]) bad_params;
  row ~check "Z6 get mode \"Hash\" (not a value mode defines)" (g [ ("mode", Cbor.Text "Hash") ]) bad_params;
  row ~check "Z6 get mode 5 (not text)" (g [ ("mode", Cbor.Uint 5L) ]) bad_params;
  row ~check "Z6 CONTROL: mode \"entity\"" (g [ ("mode", Cbor.Text "entity") ]) ok200;
  row ~check "Z6 CONTROL: mode null is absent (§1.3)" (g [ ("mode", Cbor.Null) ]) ok200;
  check "R28 mode \"hash\" -> a system/hash whose data IS the bound hash, a byte string"
    (match result_of (get_env p c conn cap path [ ("mode", Cbor.Text "hash") ]) with
     | Some e -> String.equal e.Model.typ "system/hash" && e.Model.data = Cbor.Bytes t.Model.hash
     | None -> false);
  let dir = abs p "test/d41/g/l/" in
  List.iter (fun s -> Store.bind st ~path:(dir ^ s) t) [ "c"; "a"; "b" ];
  let lst members = get_env p c conn cap dir members in
  let entries env =
    match result_of env with
    | Some e -> (
        match Model.field e "entries" with
        | Some (Cbor.Map kvs) -> List.sort compare (List.filter_map (function Cbor.Text k, _ -> Some k | _ -> None) kvs)
        | _ -> [ "?" ])
    | None -> [ "NONE" ]
  in
  let count env = Option.bind (result_of env) (fun e -> Model.uint_field e "count") in
  check "Z6 listing CONTROL: no limit -> a, b, c" (entries (lst []) = [ "a"; "b"; "c" ]);
  let l0 = lst [ ("limit", Cbor.Uint 0L) ] in
  check "Z6 listing limit 0 -> 200 with no entries" (status_code l0 = ok200 && entries l0 = []);
  check "Z6 ... count is the in-scope filtered total under the prefix (3)" (count l0 = Some 3L);
  check "Z6 listing limit 1, offset 1 -> b (lexicographic segment order)"
    (entries (lst [ ("limit", Cbor.Uint 1L); ("offset", Cbor.Uint 1L) ]) = [ "b" ]);
  check "Z6 listing offset past the end -> no entries" (entries (lst [ ("offset", Cbor.Uint 5L) ]) = []);
  row ~check "Z6 listing limit \"x\" -> invalid_params" (status_code (lst [ ("limit", Cbor.Text "x") ])) bad_params;
  row ~check "Z6 listing limit null is the default (absent, §1.3)" (status_code (lst [ ("limit", Cbor.Null) ])) ok200

(* ── G9: put admission, a code with no digest ────────────────────────────────── *)
let g9 ~check =
  let code_of_r = function
    | Ok _ -> ok200
    | Error (o : Peer.outcome) -> (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  let ent ch =
    Cbor.Map [ (Cbor.Text "type", Cbor.Text "test/g9"); (Cbor.Text "data", Cbor.Uint 1L); (Cbor.Text "content_hash", Cbor.Bytes ch) ]
  in
  row ~check "G9 put entity.content_hash h'02' (a code, no digest) -> invalid_request, never the format's"
    (code_of_r (Peer.admit_put (ent "\x02"))) invalid;
  row ~check "G9 CONTROL: 0x02 || 32 bytes -> unsupported_content_hash_format"
    (code_of_r (Peer.admit_put (ent ("\x02" ^ String.make 32 '\x01')))) unsupported

(* ── ZH: authenticate grant.token (-A Z-h, Z-i) ──────────────────────────────── *)
let zh ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\xd8') in
  let auth tok =
    let c = Peer.new_conn () in
    let params = Sess.auth_params ~set:[ ("grant", Cbor.Map [ (Cbor.Text "token", tok) ]) ] who in
    let o =
      Peer.connect_handler p c (Sess.connect_exec "authenticate" params)
        ~included:(Sess.proof_inc ~channel:c.Peer.channel who ~declared:params ~binding:c.Peer.binding)
    in
    (fst (Sess.code_of o), c.Peer.established)
  in
  check "Z-h grant.token ZERO_HASH establishes (nothing at authenticate resolves it)"
    (auth (Cbor.Bytes Capability.zero_hash) = (200, true));
  check "Z-h grant.token a well-formed hash naming nothing establishes"
    (auth (Cbor.Bytes ("\x00" ^ String.make 32 '\x05')) = (200, true));
  check "Z-i grant.token h'' -> 400 invalid_request, not established" (auth (Cbor.Bytes "") = (400, false));
  check "Z-i grant.token h'00' -> 400 invalid_request, not established" (auth (Cbor.Bytes "\x00") = (400, false))

(* ── G4M: member types judges a hash by whether it decodes (-B G4 DRAFT 6) ───── *)
let g4m ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\xd9') in
  let conn = establish p who in
  let d env = match Peer.dispatch p conn env with Some r -> Sess.answer_of r | None -> (-1, "NONE") in
  let e extra = M1_draft7.echo p ~extra:(M1_draft7.exp_in 60_000L @ extra) who in
  row ~check "G4 author h'02' (does not decode) -> member types' invalid_request"
    (d (e [ (Cbor.Text "author", Cbor.Bytes "\x02") ])) invalid;
  row ~check "G4 author h'' -> invalid_request" (d (e [ (Cbor.Text "author", Cbor.Bytes "") ])) invalid;
  row ~check "G4 capability h'02' -> invalid_request" (d (e [ (Cbor.Text "capability", Cbor.Bytes "\x02") ])) invalid;
  row ~check "G4 CONTROL: author under 0x02 at its width decodes -> named where resolved"
    (d (e [ (Cbor.Text "author", Cbor.Bytes ("\x02" ^ String.make 64 '\x01')) ])) unsupported;
  row ~check "G4 CONTROL: capability under 0x02 -> named where resolved"
    (d (e [ (Cbor.Text "capability", Cbor.Bytes ("\x02" ^ String.make 32 '\x01')) ])) unsupported

(* ── G7: the chain is collected over what the request carries ─────────────────── *)
let g7 ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\xda') in
  let conn = establish p who in
  let root, _ = Peer.mint_token p ~grantee_hash:(h who) ~grants:all_grants () in
  Store.put_entity p.Peer.store root;
  let rec build (prev : Model.entity) n =
    if n = 0 then prev
    else
      let tk, _ = Peer.mint_token p ~grantee_hash:(h who) ~parent:prev.Model.hash ~grants:all_grants () in
      Store.put_entity p.Peer.store tk;
      build tk (n - 1)
  in
  let top = build root 65 in
  let leaf parent_h =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes (h who)); (Cbor.Text "grantee", Cbor.Bytes (h who));
           (Cbor.Text "parent", Cbor.Bytes parent_h); (Cbor.Text "grants", Cbor.Array all_grants) ])
  in
  let ask parent_h =
    let l = leaf parent_h in
    status_code (wire_env p conn ~by:who ~uri:"system/validate/echo" ~op:"echo" ~cap_h:l.Model.hash [ l; lpe p ])
  in
  check "G7 ANTECEDENT: the store holds a chain 66 deep under P" (Store.get_by_hash p.Peer.store top.Model.hash <> None);
  row ~check "G7 a leaf whose uncarried parent P heads a chain held in the store -> 403, never 400" (ask top.Model.hash) denied;
  row ~check "G7 CONTROL: the same with a P this peer does not hold -> the same 403"
    (ask ("\x00" ^ String.make 32 '\x33')) denied

(* ── F2: configure and revoke are authorized on the path they write ──────────── *)
let f2 ~check =
  let p = rd_peer () in
  let y = Identity.of_seed (String.make 32 '\xdb') in
  let cap =
    granted_token_of
      [ grant ~handlers:[ "system/capability" ] ~operations:[ "configure" ] ~resources:[ "system/capability/policy/default" ] ]
  in
  let configure pp =
    let params =
      Model.make ~typ:"system/capability/policy-entry"
        (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array []) ])
    in
    let exec =
      Wire.make_execute ~request_id:"f2" ~uri:"system/capability" ~operation:"configure" ~params
        ~author:p.Peer.identity.Identity.identity_hash ()
    in
    let o = Peer.capability_handler p ~included:[] exec ~caller_cap:(Some cap) in
    (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  let entry pp = Store.get_at p.Peer.store ~path:(abs p ("system/capability/policy/" ^ pp)) in
  let before = entry y.Identity.peer_id in
  row ~check "F2-b configure Y under a grant covering only policy/default -> capability_denied"
    (configure y.Identity.peer_id) denied;
  check "F2-b ... the entry at Y is unchanged" (entry y.Identity.peer_id = before);
  row ~check "F2-b classification first: peer_pattern \"00abc*\" -> invalid_request" (configure "00abc*") invalid;
  row ~check "F2-b CONTROL: configure default (the path it covers)" (configure "default") ok200;
  (* F2-a: revoke's resource is the marker it writes *)
  let q = fresh '\xdc' in
  let o = Identity.of_seed (String.make 32 '\xdd') in
  let oc = establish q o in
  let a = "\x00" ^ String.make 32 '\x61' and b = "\x00" ^ String.make 32 '\x62' in
  let k, ks =
    Peer.mint_token q ~grantee_hash:(h o)
      ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "system/capability/revocations/" ^ Model.hex a ] ] ()
  in
  let rv th = send q oc ~by:o ~cap_h:k.Model.hash ~token_h:th [ k; ks; lpe q ] in
  row ~check "F2-a revoke B under a grant covering only A's marker path -> capability_denied" (rv b) denied;
  check "F2-a ... no marker for B" (at q (marker_path q b) = None);
  row ~check "F2-a CONTROL: revoke A" (rv a) ok200

(* ── F4: the install path is the resource's ──────────────────────────────────── *)
let f4 ~check =
  let p = fresh '\xde' in
  let c = Identity.of_seed (String.make 32 '\xdf') in
  let cc = establish p c in
  let reg ?manifest pattern =
    let k, ks = Peer.mint_token p ~grantee_hash:(h c) ~grants:reg_grants () in
    register p cc ~by:c ~cap:(k, ks) ?manifest pattern
  in
  let installed pattern = Store.get_at p.Peer.store ~path:(abs p pattern) <> None || grant_entity p pattern <> None in
  row ~check "F4 manifest.pattern \"system/tree\" differs from the resource's -> manifest_pattern_mismatch"
    (reg ~manifest:[ (Cbor.Text "pattern", Cbor.Text "system/tree") ] "app/d41/f4a") (400, "manifest_pattern_mismatch");
  check "F4 ... nothing installed" (not (installed "app/d41/f4a"));
  row ~check "F4 manifest.pattern naming the same handler in another spelling differs by bytes"
    (reg ~manifest:[ (Cbor.Text "pattern", Cbor.Text (abs p "app/d41/f4d")) ] "app/d41/f4d") (400, "manifest_pattern_mismatch");
  row ~check "F4 CONTROL: no manifest.pattern -> installed" (reg "app/d41/f4b") ok200;
  row ~check "F4 CONTROL: manifest.pattern equal to the resource's" (reg ~manifest:[ (Cbor.Text "pattern", Cbor.Text "app/d41/f4c") ] "app/d41/f4c") ok200;
  check "F4 CONTROL: ... installed" (installed "app/d41/f4b" && installed "app/d41/f4c")

(* ── F9: dispatch-time provenance re-reads the kept chain ────────────────────── *)
let f9 ~check =
  let p = fresh '\xe2' in
  let c = Identity.of_seed (String.make 32 '\xe3') in
  let cc = establish p c in
  let reg pattern =
    let k, ks = Peer.mint_token p ~grantee_hash:(h c) ~grants:reg_grants () in
    (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
    bind_body p pattern;
    let s = register p cc ~by:c ~cap:(k, ks) ~manifest:(body pattern) pattern in
    (s, k)
  in
  let s, k = reg "app/d41/f9r" in
  row ~check "F9 ANTECEDENT: register under T -> 200" s ok200;
  row ~check "F9 ANTECEDENT: the handler runs" (call p cc ~by:c "app/d41/f9r") ok200;
  M1_k2.drop_record p k;
  (* -F F6 (Amendment 1 §10.1, 2026-12-07; §5.1 governs): a stored entry carrying
     `minted_under` does not read its root's issuance record, so a dropped record ends
     nothing built under T; a `revoke` of T ends it. BEFORE (2026-12-01 to 2026-12-07):
     -C F9, "T's issuance record no longer held -> permission_denied". *)
  row ~check "F9->F6 T's issuance record dropped: the handler is still served" (call p cc ~by:c "app/d41/f9r") ok200;
  row ~check "F9->F6 control: revoke T (its record still dropped)" (revoke p k.Model.hash) ok200;
  row ~check "F9->F6 control: ... the handler, its root revoked -> permission_denied" (call p cc ~by:c "app/d41/f9r") pd;
  let s, _ = reg "app/d41/f9e" in
  row ~check "F9 ANTECEDENT: register app/d41/f9e -> 200" s ok200;
  let te, _ = M1_rev15.stale_token p (h c) in
  Store.put_entity p.Peer.store te;
  let kc, _ = Peer.mint_token p ~grantee_hash:(h c) ~parent:te.Model.hash ~grants:reg_grants () in
  Store.put_entity p.Peer.store kc;
  let g, _ = Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~minted_under:kc.Model.hash ~grants:[] () in
  rebind_grant p "app/d41/f9e" g;
  row ~check "F9 minted_under names a link valid now whose PARENT expired -> permission_denied"
    (call p cc ~by:c "app/d41/f9e") pd

(* ── G14: the dialer's one bound (-B §4.10(i), DRAFT 10) ───────────────────────── *)
let listen_local () =
  let fd = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.setsockopt fd Unix.SO_REUSEADDR true;
  Unix.bind fd (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
  Unix.listen fd 8;
  (fd, match Unix.getsockname fd with Unix.ADDR_INET (_, p) -> p | _ -> 0)

let g14 ~check =
  let saved = !Transport.dial_bound_seconds in
  Transport.dial_bound_seconds := 0.6;
  Fun.protect ~finally:(fun () -> Transport.dial_bound_seconds := saved) @@ fun () ->
  let past = Error "dial: the establishment bound (4.10(i)) passed" in
  let dial port =
    let t0 = Unix.gettimeofday () in
    let r = Transport.open_session ~port ~expect:"nobody" () in
    ((match r with Ok _ -> Error "established" | Error e -> Error e), Unix.gettimeofday () -. t0)
  in
  (* accepts the connection (the listener's backlog completes it) and never writes *)
  let lfd, port = listen_local () in
  let r, took = dial port in
  Unix.close lfd;
  check "G14 a silent counterpart: the dial fails at its bound" (r = past && took < 1.5);
  (* accepts the offer, then writes M2's accept byte and length and its body one byte every
     0.1 s: each read is short, the exchange is not *)
  let lfd, port = listen_local () in
  let drip =
    Thread.create
      (fun () ->
        let c, _ = Unix.accept lfd in
        let send b = ignore (Unix.write_substring c b 0 (String.length b)) in
        (try
           send ("\x00" ^ Session.len16 Session.m2_len);
           for _ = 1 to 30 do Thread.delay 0.1; send "\x00" done
         with _ -> ());
        Unix.close c)
      ()
  in
  let r, took = dial port in
  Thread.join drip;
  Unix.close lfd;
  check "G14 a counterpart that drips its key exchange: the dial fails at its ONE bound" (r = past && took < 1.5);
  (* 0.8.4 §4.10(i) (DRAFT 11): resolving the name is inside the same bound. The stub stalls
     3 s, then answers with a listener that never writes: resolved outside the clock that is
     3 s + 0.6 s, inside it 0.6 s. *)
  let lfd, port = listen_local () in
  let saved_resolver = !Transport.resolver in
  Transport.resolver := (fun _ -> Thread.delay 3.0; Some Unix.inet_addr_loopback);
  let me = Peer.create ~seed:(Session.urandom 32) ~open_grants:false () in
  let t0 = Unix.gettimeofday () in
  let r =
    Fun.protect ~finally:(fun () -> Transport.resolver := saved_resolver) @@ fun () ->
    match Transport.dial me ~port ~name:"stalls.invalid" ~expect:"nobody" () with Ok _ -> Error "established" | Error e -> Error e
  in
  let took = Unix.gettimeofday () -. t0 in
  Unix.close lfd;
  check "G14 a resolver that does not answer: the dial fails at its ONE bound (0.8.4, DRAFT 11)" (r = past && took < 1.5)

let d41 ~check =
  z ~check;
  z6 ~check;
  g9 ~check;
  zh ~check;
  g4m ~check;
  g7 ~check;
  f2 ~check;
  f4 ~check;
  f9 ~check;
  g14 ~check
