(* M1 re-pin 0.8.4.13 -> 0.8.4.15 (2026-12-10), at this peer. Read as text in
   protocol-generator/shared/spec-data/v0.8.4.15/ENTITY-CORE-PROTOCOL.md (9f2e95fd...):
   core -L folded at 0.8.4.14, core -O at 0.8.4.15. Every wire row drives the real §6.5 chain
   through [Peer.dispatch] on an established in-process connection unless it names a function;
   the D rows run real sessions over loopback sockets.

     L1  §1.5 *Where this binds*, §5.2 step 2, §5.2a: an `author` whose key_type this peer does
         not verify (§7.3) is 400 unsupported_key_type at the signature step, never 401 -- a
         Reserved key_type string and one the table does not list are the same.
     L2  §5.5 verify_capability_chain: a single-sig `granter` on a non-root link whose key_type
         this peer does not verify is 400 unsupported_key_type, at that link; a root's is root
         trust's 403 first; the first failing link from the leaf decides.
     L3  §1.5, §5.5 (multi-granter): such a signer is not counted, and nothing is refused for it.
     L4  §5.2 *How deep member types goes*, §4.7 step 1a: a `params` under a format this peer
         does not run is 400 unsupported_content_hash_format at member types, after every member
         is well-typed (malformed wins), on every EXECUTE path, connect included.
     L5  §4.11 pre-admission: the root's or an `included` value's content_hash, or an
         `included` key, under an unrun format -> 400 unsupported_content_hash_format (held
         already; rows added), malformed wins.
     L6  §1.5 / §6.2: keep's `signer` under a key_type this peer does not verify -> 400
         unsupported_key_type (held already since C DRAFT 6; rows added for the Validated and
         the unlisted string).
     D   system/validate/dispatch-outbound extended to a third peer (keystone decision
         2026-12-10): a target naming a peer that is not the caller is dialed through its
         system/peer/transport/{h}/ profiles, naming that peer (§4.7); the wrong peer at the
         address is refused with no EXECUTE read; no profile, or no establishment, is 503
         service_unavailable; the dialed session stays open after the response.
     E   K-09c-3 (core §4.2a): this peer's own authored request on a binding that is not secure
         carries `expires_at`.

   DELETED with -I (core -O, 0.8.4.15), 19 rows of test/m1_r13.ml "I", each asserting the
   removed rule or its scaffold (named as they printed):
     R13 I marked, the target is the session's peer: rides the session -> 200
     R13 I ... one frame sent
     R13 I marked, no session established with the target (a third peer) -> 503 <the -I code>
     R13 I ... no frame sent, nothing dialed
     R13 I CONTROL: unmarked, the same third-peer target is sent on the session -> 200
       (also superseded by D: a third-peer target is dialed now, never sent to the caller)
     R13 I CONTROL: ... one frame sent
     R13 I marked, the session with the target is not established -> 503 <the -I code>
     R13 I ... no frame sent
     R13 I marked, no session at all (no seam) -> 503 <the -I code>
     R13 I ... no frame sent
     R13 I CONTROL: unmarked, no seam -> 503 service_unavailable  (the behaviour stays; m1_rules R-h /
       m1_post24 X-10 hold it)
     R13 I marked, the send over the open session fails (closed) -> 503 connection_broken
     R13 I ... one frame sent, no resend
     R13 I marked, the send over the open session times out -> 503 recv_timeout
     R13 I ... one frame sent, no resend
     R13 I the mark is never placed on the wire (not in the EXECUTE, not in its params)
     R13 I an inbound EXECUTE carrying <the -I field> (outside params) starts no marked context -> 200
     R13 I ... the third-peer send goes out
     R13 I <the -I field> that is not a boolean -> 400 invalid_params  (the field is gone: an
       unknown params member, ignored)

   PLANTS (measured 2026-12-10; each one src/ edit, the whole selftest run, the green src/
   restored; the rows it reddened, nothing else in this file unless named):
     P-L1    verify_request's author key-type arm dropped                 -> L1 7 (every unverifiable author;
             9 until row 69 moved the absent and integer key_types to 401)
     P-69A   verify_request's names_key_type arm dropped (2026-12-14)     -> 69 author 2
     P-69G   chain_verdict's names_key_type arm dropped (2026-12-14)      -> 69 granter 2
     P-L2    chain_verdict's granter key-type arm dropped                 -> L2 5 (four leaf key types + ORDER)
     P-L3    verifying_signers COUNTS an unverifiable signer              -> L3 2 (the ed448-only 403 + in-process)
     P-L4    dispatch's params_unrun_format arm dropped                   -> L4 5 (signature ORDER, address ORDER,
             renew, 501 ORDER, authenticate); the authorized echo rows stay green because the echo handler's
             own params read refuses an unrun hash with the same code -- AFTER authorization, which the ORDER
             rows catch
     P-L5    Model.hash_form reads an unrun code as malformed             -> L5 3, L4 7, + 11 older rows (m1_rules
             R-e, m1_draft7 H4/H8, m1_amend2 D5, m1_amend3 D12, m1_r13 V9)
     P-L6    keep_admit's key-type arm answers signature_unverified       -> L6 2, + m1_c5 C5-SHAPE 1, m1_c6 C6-KT 2
     P-D-EXPECT   the third-peer dial names no peer (expect dropped)      -> D 3 (refused, impostor x2)
     P-D-ROUTE    a third-peer target rides the caller's session again    -> D 6
     P-D-TT       transport_type not held to the type suffix              -> D 1
     P-D-CLOSE    the dialed session is closed after the response (lead)  -> D 1 (held open)
     P-RES        the gate's resource placed in the sent EXECUTE again    -> D 2 (B's inner 200, no resource)
     P-EXP        expires_at never set (every binding read as secure)     -> E 2 *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want =
  if got <> want then Printf.printf "  R15 got %s for: %s\n" (show got) name;
  check (Printf.sprintf "R15 %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("R15 " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let ukt = (400, "unsupported_key_type")
let ucf = (400, "unsupported_content_hash_format")
let ireq = (400, "invalid_request")
let m = M1_k2.m
let h = M1_k2.h
let gr = M1_k2.grant
let inc = M1_k2.inc
let id c = Identity.of_seed (String.make 32 c)
let establish = M1_rules.establish
let now () = Peer.now_ms ()
let present n = M1_k08l.present n

(* resources "/*/*": a delegated link canonicalizes its patterns in its own granter's frame (§5.5a), so a
   frame-relative "*" under a different granter is not a subset of its parent's *)
let echo_grants = [ gr ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "/*/*" ] () ]
let echo_params = Model.make ~typ:"primitive/any" (m [ ("v", Cbor.Uint 1L) ])

(* A system/peer of key type [kt] (None: no key_type member) over a fixed 32-byte key. *)
let peer_of ?(pk = String.make 32 '\x55') (kt : Cbor.t option) =
  Model.make ~typ:"system/peer"
    (m ([ ("public_key", Cbor.Bytes pk) ] @ match kt with Some k -> [ ("key_type", k) ] | None -> []))

(* A system/signature by [signer] over [target] whose bytes verify under nothing. *)
let fake_sig (signer : Model.entity) (target : Model.entity) =
  Model.make ~typ:"system/signature"
    (m [ ("target", Cbor.Bytes target.Model.hash); ("signer", Cbor.Bytes signer.Model.hash);
         ("signature", Cbor.Bytes (String.make 64 '\x07')) ])

(* A capability link: [granter_h] -> [grantee_h], echo grants, optional parent. *)
let mk_tok (kvs : (string * Cbor.t) list) (extra : (Cbor.t * Cbor.t) list) =
  Model.make ~typ:"system/capability/token" (Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) kvs @ extra))

let link ?parent ?(extra = []) ~granter_h ~grantee_h () =
  mk_tok
    ([ ("granter", Cbor.Bytes granter_h); ("grantee", Cbor.Bytes grantee_h); ("grants", Cbor.Array echo_grants) ]
     @ match parent with Some (p : Model.entity) -> [ ("parent", Cbor.Bytes p.Model.hash) ] | None -> [])
    extra

(* One echo EXECUTE authored by [author] (its system/peer), signed by [sign] (or a signature
   that verifies under nothing), carrying [cap] and [carried]; `expires_at` when [expires]. *)
let send (p : Peer.t) conn ~(author : Model.entity) ?sign ?cap ?(expires = false) ?params ?(uri = "system/validate/echo")
    (carried : Model.entity list) =
  let params = Option.value ~default:echo_params params in
  let exec =
    Wire.make_execute ~request_id:(Printf.sprintf "r15-%Ld" (now ())) ~uri ~operation:"echo" ~params
      ?expires_at:(if expires then Some (Int64.add (now ()) 60_000L) else None)
      ~author:author.Model.hash ~audience:p.Peer.local_peer
      ?capability:(Option.map (fun (c : Model.entity) -> c.Model.hash) cap) ()
  in
  let esig = match sign with Some (i : Identity.t) -> Identity.sign_entity i exec | None -> fake_sig author exec in
  status_code
    (Peer.dispatch p conn
       { Model.root = exec; included = inc ((author :: esig :: Option.to_list cap) @ carried) })

(* ── L1 -- the author's key_type ──────────────────────────────────────────────────── *)
let l1 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x51') ~open_grants:false ~conformance:true () in
  let c = id '\x52' and a = id '\x53' in
  let cc = establish p c in
  (* control: a CARRIED request by an Ed25519 author (`expires_at`, its own capability) *)
  let ka, kas = Peer.mint_token p ~grantee_hash:(h a) ~grants:echo_grants () in
  let pe = p.Peer.identity.Identity.peer_entity in
  row ~check "L1 CONTROL: an ed25519 author, carried, signed" (send p cc ~author:a.Identity.peer_entity ~sign:a ~cap:ka ~expires:true [ kas; pe ]) ok200;
  let unverifiable =
    [ ("ed448 (Validated; this peer has no Ed448 verifier)", Some (Cbor.Text "ed448"));
      ("ml-dsa-65 (Allocated)", Some (Cbor.Text "ml-dsa-65"));
      ("slh-dsa-sha2-128s (Reserved)", Some (Cbor.Text "slh-dsa-sha2-128s"));
      ("experimental-test (0xFE)", Some (Cbor.Text "experimental-test"));
      ("rot13 (not in the table)", Some (Cbor.Text "rot13")) ]
  in
  List.iter
    (fun (name, kt) ->
      let author = peer_of kt in
      let k, ks = Peer.mint_token p ~grantee_hash:author.Model.hash ~grants:echo_grants () in
      row ~check ("L1 an author of key_type " ^ name) (send p cc ~author ~cap:k ~expires:true [ ks; pe ]) ukt)
    unverifiable;
  (* core -C Am. 9 row 69: an author naming no key_type STRING verifies nothing -> 401, never
     the named 400. BEFORE (until 2026-12-14) these two were in the list above, answering 400
     ("ours: no key_type is one this peer does not verify"). The control is the ruling's own:
     a key_type string naming no algorithm stays 400 (rot13, above). *)
  List.iter
    (fun (name, kt) ->
      let author = peer_of kt in
      let k, ks = Peer.mint_token p ~grantee_hash:author.Model.hash ~grants:echo_grants () in
      row ~check ("69 an author whose key_type is " ^ name ^ ": verifies nothing")
        (send p cc ~author ~cap:k ~expires:true [ ks; pe ]) (401, "authentication_failed"))
    [ ("absent", None); ("an integer", Some (Cbor.Uint 1L)) ];
  let ed448 = peer_of (Some (Cbor.Text "ed448")) in
  row ~check "L1 ... with no capability at all (step 2 precedes the chain)" (send p cc ~author:ed448 ~expires:true []) ukt;
  row ~check "L1 ... signed by a real Ed25519 key over its public_key bytes (still not verified: the key type decides)"
    (let author = peer_of ~pk:c.Identity.public_key (Some (Cbor.Text "ed448")) in
     send p cc ~author ~sign:c ~expires:true [])
    ukt;
  (* the order around it, unchanged *)
  row ~check "L1 ORDER: an author not carried is still 401 (it does not resolve)"
    (let exec =
       Wire.make_execute ~request_id:"r15-nc" ~uri:"system/validate/echo" ~operation:"echo" ~params:echo_params
         ~expires_at:(Int64.add (now ()) 60_000L) ~author:ed448.Model.hash ~audience:p.Peer.local_peer ()
     in
     status_code (Peer.dispatch p cc { Model.root = exec; included = inc [ fake_sig ed448 exec ] }))
    (401, "authentication_failed");
  row ~check "L1 ORDER: the structure step precedes it (a carried request with no expires_at)"
    (send p cc ~author:ed448 []) ireq;
  row ~check "L1 CONTROL: an ed25519 author whose signature does not verify is 401"
    (send p cc ~author:a.Identity.peer_entity ~cap:ka ~expires:true [ kas; pe ]) (401, "authentication_failed")

(* ── L2 -- a single-sig granter's key_type ────────────────────────────────────────── *)
let l2 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x54') ~open_grants:false ~conformance:true () in
  let c = id '\x55' and x = id '\x56' in
  let cc = establish p c in
  let n = now () in
  let pr = present n in
  (* root p -> [g], recorded at its mint; leaf [g] -> c *)
  let two_link ~(g : Model.entity) ~(leaf_sign : Model.entity -> Model.entity) =
    let root, rs = Peer.mint_token p ~grantee_hash:g.Model.hash ~created_at:(Int64.sub n 60_000L) ~grants:echo_grants () in
    let leaf = link ~parent:root ~extra:pr ~granter_h:g.Model.hash ~grantee_h:(h c) () in
    send p cc ~author:c.Identity.peer_entity ~sign:c ~cap:leaf [ leaf_sign leaf; root; rs; g; p.Peer.identity.Identity.peer_entity ]
  in
  row ~check "L2 CONTROL: an ed25519 middle granter that signed the leaf"
    (two_link ~g:x.Identity.peer_entity ~leaf_sign:(Identity.sign_entity x)) ok200;
  List.iter
    (fun (name, kt) ->
      let g = peer_of (Some (Cbor.Text kt)) in
      row ~check ("L2 the leaf's granter is of key_type " ^ name) (two_link ~g ~leaf_sign:(fake_sig g)) ukt)
    [ ("ed448", "ed448"); ("ml-dsa-65", "ml-dsa-65"); ("slh-dsa-sha2-128s (Reserved)", "slh-dsa-sha2-128s");
      ("rot13 (not in the table)", "rot13") ];
  (* core -C Am. 9 row 69: a single-sig granter naming no key_type string verifies nothing ->
     403 capability_denied, never the named 400 *)
  List.iter
    (fun (name, kt) ->
      let g = peer_of kt in
      row ~check ("69 the leaf's granter's key_type is " ^ name ^ ": verifies nothing") (two_link ~g ~leaf_sign:(fake_sig g))
        denied)
    [ ("absent", None); ("an integer", Some (Cbor.Uint 1L)) ];
  (* the ROOT's granter: root trust denies first, 403 (§1.5's exception) *)
  let g = peer_of (Some (Cbor.Text "ed448")) in
  let root = link ~extra:pr ~granter_h:g.Model.hash ~grantee_h:(h c) () in
  row ~check "L2 a ROOT whose granter's key_type is unverifiable: root trust, 403"
    (send p cc ~author:c.Identity.peer_entity ~sign:c ~cap:root [ fake_sig g root; g ]) denied;
  (* three links: root p -> y (unverifiable), mid y -> x, leaf x -> c *)
  let y = peer_of (Some (Cbor.Text "ed448")) in
  let three ~leaf_ok =
    let root, rs = Peer.mint_token p ~grantee_hash:y.Model.hash ~created_at:(Int64.sub n 60_000L) ~grants:echo_grants () in
    let mid = link ~parent:root ~extra:pr ~granter_h:y.Model.hash ~grantee_h:(h x) () in
    let leaf = link ~parent:mid ~extra:pr ~granter_h:(h x) ~grantee_h:(h c) () in
    let leaf_sig = if leaf_ok then Identity.sign_entity x leaf else fake_sig x.Identity.peer_entity leaf in
    send p cc ~author:c.Identity.peer_entity ~sign:c ~cap:leaf
      [ leaf_sig; mid; fake_sig y mid; root; rs; y; x.Identity.peer_entity; p.Peer.identity.Identity.peer_entity ]
  in
  (* §5.5's per-level order: the LEAF's delegation test (is_attenuated) reads the middle link's
     frame, frame_of -> peer_id_of(y), which is null here (§7.4: derived with the table this
     peer verifies with, Ed25519 only) -- so the leaf link fails first, 403, before the middle
     link's own key-type test is asked (A-OC-016). *)
  row ~check "L2 the MIDDLE link's granter is unverifiable: the leaf's attenuation reads its frame first, 403"
    (three ~leaf_ok:true) denied;
  row ~check "L2 CONTROL: ... the leaf's own signature failing is 403 too" (three ~leaf_ok:false) denied;
  (* the leaf's granter unverifiable ABOVE a middle link whose signature fails: from the leaf *)
  let leaf_first =
    let root, rs = Peer.mint_token p ~grantee_hash:(h x) ~created_at:(Int64.sub n 60_000L) ~grants:echo_grants () in
    let mid = link ~parent:root ~extra:pr ~granter_h:(h x) ~grantee_h:y.Model.hash () in
    let leaf = link ~parent:mid ~extra:pr ~granter_h:y.Model.hash ~grantee_h:(h c) () in
    send p cc ~author:c.Identity.peer_entity ~sign:c ~cap:leaf
      [ fake_sig y leaf; mid; fake_sig x.Identity.peer_entity mid; root; rs; y; x.Identity.peer_entity;
        p.Peer.identity.Identity.peer_entity ]
  in
  row ~check "L2 ORDER: the leaf's granter unverifiable above a middle link whose signature fails -> 400 (from the leaf)"
    leaf_first ukt

(* ── L3 -- a multi-granter does not count such a signer ───────────────────────────── *)
let l3 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x57') ~open_grants:false ~conformance:true () in
  let c = id '\x58' and x = id '\x59' in
  let cc = establish p c in
  let y = peer_of (Some (Cbor.Text "ed448")) in
  let l = p.Peer.identity in
  let root =
    mk_tok
      [ ("granter", m [ ("signers", Cbor.Array [ Cbor.Bytes (h l); Cbor.Bytes (h x); Cbor.Bytes y.Model.hash ]);
                        ("threshold", Cbor.Uint 2L) ]);
        ("grantee", Cbor.Bytes (h c)); ("grants", Cbor.Array echo_grants) ]
      (present (now ()))
  in
  Keyholder.record p [ root ];
  let go sigs = send p cc ~author:c.Identity.peer_entity ~sign:c ~cap:root (sigs @ [ l.Identity.peer_entity; x.Identity.peer_entity; y ]) in
  row ~check "L3 2-of-3, the local peer and an ed25519 signer signed, an ed448 signer listed: admitted, nothing refused"
    (go [ Identity.sign_entity l root; Identity.sign_entity x root; fake_sig y root ]) ok200;
  row ~check "L3 2-of-3, the local peer and the ed448 signer only: not counted -> 403, never 400"
    (go [ Identity.sign_entity l root; fake_sig y root ]) denied;
  rowb ~check "L3 verifying_signers does not count it (in-process)"
    (match Capability.multi_granter_of_entity root with
     | Some mg ->
         Capability.verifying_signers ~resolve_fn:(Capability.resolve_carried (inc [ l.Identity.peer_entity; x.Identity.peer_entity; y ]))
           root mg (inc [ Identity.sign_entity l root; fake_sig y root ])
         = [ h l ]
     | None -> false)

(* ── L4 -- params under an unrun format, at member types ──────────────────────────── *)
let l4 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x5a') ~open_grants:false ~conformance:true () in
  let c = id '\x5b' in
  let cc = establish p c in
  let k, ks = Peer.mint_token p ~grantee_hash:(h c) ~grants:echo_grants () in
  let with_hash hs = { echo_params with Model.hash = hs } in
  let unrun = "\x01" ^ String.make 48 '\x31' in
  let own ?uri ?(extra = []) params =
    let exec0 =
      Wire.make_execute ~request_id:"r15-l4" ~uri:(Option.value ~default:"system/validate/echo" uri) ~operation:"echo" ~params
        ~author:(h c) ~audience:p.Peer.local_peer ~capability:k.Model.hash ()
    in
    let exec = if extra = [] then exec0 else M1_k08l.with_fields exec0 extra in
    status_code
      (Peer.dispatch p cc { Model.root = exec; included = inc [ c.Identity.peer_entity; Identity.sign_entity c exec; k; ks; p.Peer.identity.Identity.peer_entity ] })
  in
  row ~check "L4 CONTROL: params that bind" (own echo_params) ok200;
  row ~check "L4 params under format 0x01 (SHA-384 width)" (own (with_hash unrun)) ucf;
  row ~check "L4 params under format 0x7f at a 33-byte total (whatever its length)" (own (with_hash ("\x7f" ^ String.make 32 '\x31'))) ucf;
  row ~check "L4 params under a nine-byte format code" (own (with_hash (String.make 8 '\x80' ^ "\x01" ^ String.make 32 '\x31'))) ucf;
  row ~check "L4 CONTROL: params under 0x00 that does not bind" (own (with_hash ("\x00" ^ String.make 32 '\x31'))) ireq;
  row ~check "L4 CONTROL: params whose content_hash does not decode (80 00 || 32)" (own (with_hash ("\x80\x00" ^ String.make 32 '\x31'))) ireq;
  row ~check "L4 MALFORMED WINS: unrun params and a uri that is not text"
    (own ~extra:[ (Cbor.Text "uri", Cbor.Uint 5L) ] (with_hash unrun)) ireq;
  row ~check "L4 MALFORMED WINS: unrun params and resource.targets 5"
    (own ~extra:[ (Cbor.Text "resource", m [ ("targets", Cbor.Uint 5L) ]) ] (with_hash unrun)) ireq;
  row ~check "L4 ORDER: member types precedes the signature (unrun params, a signature that does not verify)"
    (let exec =
       Wire.make_execute ~request_id:"r15-l4s" ~uri:"system/validate/echo" ~operation:"echo" ~params:(with_hash unrun)
         ~author:(h c) ~audience:p.Peer.local_peer ~capability:k.Model.hash ()
     in
     status_code
       (Peer.dispatch p cc
          { Model.root = exec; included = inc [ c.Identity.peer_entity; fake_sig c.Identity.peer_entity exec; k; ks; p.Peer.identity.Identity.peer_entity ] }))
    ucf;
  row ~check "L4 ORDER: member types precedes the address gate (a foreign namespace)"
    (own ~uri:"/2KZFnotthispeerXXXXXXXXXXXXXXXXXXXXXXXXXXXXX/system/validate/echo" (with_hash unrun)) ucf;
  (* the connect path: renew on an established session, and an authenticate before it *)
  let connect ?(conn = cc) op params =
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (m [ ("request_id", Cbor.Text "r15-l4c"); ("uri", Cbor.Text "system/protocol/connect"); ("operation", Cbor.Text op);
             ("params", Model.to_cbor params) ])
    in
    status_code (Peer.dispatch p conn { Model.root = exec; included = [] })
  in
  row ~check "L4 connect:renew whose params is under an unrun format (section 4.7 step 1a)" (connect "renew" (with_hash unrun)) ucf;
  row ~check "L4 CONTROL: connect:renew whose params under 0x00 does not bind" (connect "renew" (with_hash ("\x00" ^ String.make 32 '\x31'))) ireq;
  row ~check "L4 CONTROL: connect:renew with params that bind" (connect "renew" Wire.empty_params) ok200;
  row ~check "L4 connect: an unimplemented operation with unrun params (step 1a precedes 501)" (connect "frobnicate" (with_hash unrun)) ucf;
  row ~check "L4 authenticate before establishment whose params is under an unrun format"
    (connect ~conn:(Peer.new_conn ()) "authenticate" (with_hash unrun)) ucf

(* ── L5 -- pre-admission: unrun formats in the frame ──────────────────────────────── *)
let l5 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x5c') ~open_grants:false () in
  let c = id '\x5d' in
  let e = Model.make ~typ:"primitive/any" (m [ ("v", Cbor.Uint 2L) ]) in
  let exec =
    Wire.make_execute ~request_id:"r15-l5" ~uri:"system/validate/echo" ~operation:"echo" ~params:Wire.empty_params ~author:(h c)
      ~audience:p.Peer.local_peer ()
  in
  let unrun = "\x01" ^ String.make 48 '\x32' in
  let frame ?(root = Model.to_cbor exec) kvs =
    let env = Cbor.Map ([ (Cbor.Text "root", root) ] @ if kvs = [] then [] else [ (Cbor.Text "included", Cbor.Map kvs) ]) in
    match Wire.envelope_of_frame (Cbor.encode env) with
    | _ -> (0, "admitted")
    | exception ex -> Wire.pre_admission_refusal ex
  in
  let rehash (en : Model.entity) hs = Model.to_cbor { en with Model.hash = hs } in
  row ~check "L5 CONTROL: a well-formed frame" (frame [ (Cbor.Bytes e.Model.hash, Model.to_cbor e) ]) (0, "admitted");
  row ~check "L5 the root's content_hash under format 0x01" (frame ~root:(rehash exec unrun) []) ucf;
  row ~check "L5 an included value's content_hash under format 0x01" (frame [ (Cbor.Bytes e.Model.hash, rehash e unrun) ]) ucf;
  row ~check "L5 an included key under format 0x01" (frame [ (Cbor.Bytes unrun, Model.to_cbor e) ]) ucf;
  row ~check "L5 MALFORMED WINS: an unrun included key and a root content_hash of the wrong width"
    (frame ~root:(rehash exec ("\x00" ^ String.make 31 '\x33')) [ (Cbor.Bytes unrun, Model.to_cbor e) ]) ireq

(* ── L6 -- keep's signer ──────────────────────────────────────────────────────────── *)
let l6 ~check =
  let fx = M1_c5.setup '\x5e' in
  let p = M1_c5.p_of fx in
  let s = id '\x5f' in
  let t = Model.make ~typ:"test/r15-keep" (m [ ("n", Cbor.Uint 1L) ]) in
  M1_c5.hold p t;
  let g = Identity.sign_entity s t in
  List.iter
    (fun kt ->
      let ide = peer_of ~pk:s.Identity.public_key (Some (Cbor.Text kt)) in
      row ~check ("L6 keep with a signer of key_type " ^ kt) (fst (M1_c5.keep_of fx (M1_c5.relabel_field "signer" ide.Model.hash g) ide)) ukt)
    [ "ed448"; "rot13" ];
  row ~check "L6 CONTROL: the ed25519 signer" (fst (M1_c5.keep_of fx g s.Identity.peer_entity)) ok200

(* ── D -- dispatch-outbound reaches a third peer by dialing it ──────────────────────── *)
let listen_as (p : Peer.t) =
  let sock, port = Transport.listen ~port:0 in
  let _ : Thread.t = Thread.create (fun () -> Transport.accept_loop p sock) () in
  port

let profile_path (a : Peer.t) (target : Peer.t) pid =
  "/" ^ a.Peer.local_peer ^ "/system/peer/transport/" ^ Model.hex target.Peer.identity.Identity.peer_entity.Model.hash ^ "/" ^ pid

let tcp_profile ?(transport_type = "tcp") ?priority (target : Peer.t) port =
  Model.make ~typ:"system/peer/transport/tcp"
    (m ([ ("peer_id", Cbor.Text target.Peer.local_peer); ("transport_type", Cbor.Text transport_type);
          ("endpoint", m [ ("url", Cbor.Text (Printf.sprintf "tcp://127.0.0.1:%d" port)) ]);
          ("supported_ops", Cbor.Array [ Cbor.Text "EXECUTE" ]); ("freshness", Cbor.Text "live");
          ("nonce_required", Cbor.Bool true); ("cap_flow", Cbor.Text "both") ]
        @ match priority with Some n -> [ ("priority", Cbor.Uint n) ] | None -> []))

let rec poll n f = f () || (n > 0 && (Thread.delay 0.05; poll (n - 1) f))

let d ~check =
  let a = Peer.create ~seed:(String.make 32 '\x61') ~open_grants:false ~conformance:true () in
  let b = Peer.create ~seed:(String.make 32 '\x62') ~open_grants:false ~conformance:true () in
  let imp = Peer.create ~seed:(String.make 32 '\x63') ~open_grants:false ~conformance:true () in
  let port_b = listen_as b and port_imp = listen_as imp in
  (* every tree write at the impostor, from here on: a session it established, or an
     authenticate it answered, writes one; an EXECUTE it read needs an established session *)
  let imp_writes = ref 0 in
  Store.register_tree_consumer imp.Peer.store (fun _ -> incr imp_writes);
  let caller = id '\x64' in
  (* the presented credential: minted by B for A (§1.4's relaxation is TO the target) *)
  let n = now () in
  let cred_by ?(grants = echo_grants) (t : Identity.t) =
    let root =
      mk_tok
        [ ("granter", Cbor.Bytes t.Identity.identity_hash); ("grantee", Cbor.Bytes a.Peer.identity.Identity.identity_hash);
          ("grants", Cbor.Array grants) ]
        (present n)
    in
    (root,
     [ ("reentry_capability", Model.to_cbor root);
       ("reentry_granters", Cbor.Array [ Model.to_cbor t.Identity.peer_entity ]);
       ("reentry_cap_signatures", Cbor.Array [ Model.to_cbor (Identity.sign_entity t root) ]) ])
  in
  let root_b, cred_b = cred_by b.Peer.identity in
  Keyholder.record b [ root_b ];
  let seam_sent = ref 0 and seam_last = ref None in
  let conn () =
    let cn = Peer.new_conn () in
    cn.Peer.established <- true;
    cn.Peer.remote_peer_id <- Some caller.Identity.peer_id;
    cn.Peer.outbound <- Some (fun env -> incr seam_sent; seam_last := Some env; Some { Model.root = Wire.make_response ~request_id:(Option.value ~default:"" (Model.text_field env.Model.root "request_id")) ~status:200 ~result:Wire.empty_params; included = [] });
    cn
  in
  let call ?(target = "entity://" ^ b.Peer.local_peer ^ "/system/validate/echo") ?(cred = cred_b) () =
    seam_sent := 0;
    let params =
      Model.make ~typ:"primitive/any"
        (m ([ ("target", Cbor.Text target); ("operation", Cbor.Text "echo"); ("value", m [ ("x", Cbor.Uint 7L) ]) ] @ cred))
    in
    let exec = Model.make ~typ:"system/protocol/execute" (m [ ("operation", Cbor.Text "dispatch"); ("params", Model.to_cbor params) ]) in
    match Peer.validate_own_grant a "system/validate/dispatch-outbound" with
    | None -> ((-1, "own grant did not validate"), None)
    | Some own_grant ->
        let o = Peer.dispatch_outbound_handler a (conn ()) exec ~own_grant ~included:[] in
        ((o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code")),
         if o.Peer.status = 200 then Model.uint_field o.Peer.result "status" else None)
  in
  let put pid e = Store.bind a.Peer.store ~path:(profile_path a b pid) e in
  let clear () = List.iter (fun pid -> Store.unbind a.Peer.store ~path:(profile_path a b pid)) [ "primary"; "backup"; "z" ] in
  let su = (503, "service_unavailable") in
  (* no profile *)
  row ~check "D no transport profile for the third peer" (fst (call ())) su;
  rowb ~check "D ... nothing sent on the caller's session" (!seam_sent = 0);
  (* the right peer *)
  put "primary" (tcp_profile b port_b);
  let st, inner = call () in
  row ~check "D the profile names the right peer: dialed, the EXECUTE answered" st ok200;
  rowb ~check "D ... the target's own answer is 200" (inner = Some 200L);
  rowb ~check "D ... nothing sent on the caller's session" (!seam_sent = 0);
  rowb ~check "D ... the dialed session stays open after the response (lead, 2026-12-10)"
    (Thread.delay 0.2; Transport.sessions_with b.Peer.local_peer <> [] || Transport.sessions_with a.Peer.local_peer <> []);
  (* a credential covering only the echo's own path at B (no system/handler/...): the sent
     EXECUTE names no resource, so B reads its effective target from the uri *)
  let root_n, cred_n =
    cred_by ~grants:[ gr ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ]
                        ~resources:[ "/" ^ b.Peer.local_peer ^ "/system/validate/echo" ] () ] b.Peer.identity
  in
  Keyholder.record b [ root_n ];
  let st, inner = call ~cred:cred_n () in
  row ~check "D a credential covering only /B/system/validate/echo: dialed, answered" st ok200;
  rowb ~check "D ... B's own answer is 200 (the sent EXECUTE names no resource)" (inner = Some 200L);
  (* the wrong peer at the address *)
  clear ();
  put "primary" (tcp_profile b port_imp);
  imp_writes := 0;
  row ~check "D the address answers as another peer: refused" (fst (call ())) su;
  Thread.delay 0.2;
  rowb ~check "D ... the impostor established nothing and read no EXECUTE (no write at it)" (!imp_writes = 0);
  (* ordered fallback: the wrong peer first, then the right one *)
  put "primary" (tcp_profile ~priority:50L b port_imp);
  put "backup" (tcp_profile ~priority:60L b port_b);
  imp_writes := 0;
  row ~check "D (priority asc): the wrong peer first, then the right one -> 200" (fst (call ())) ok200;
  rowb ~check "D ... the impostor read nothing" (!imp_writes = 0);
  (* a profile whose transport_type is not its type suffix is rejected *)
  clear ();
  put "primary" (tcp_profile ~transport_type:"websocket" b port_b);
  row ~check "D a profile whose transport_type mismatches its type is rejected (no route)" (fst (call ())) su;
  (* nothing listening *)
  clear ();
  let dead = Transport.listen ~port:0 in
  Unix.close (fst dead);
  put "primary" (tcp_profile b (snd dead));
  row ~check "D the profile's address refuses the connection" (fst (call ())) su;
  clear ();
  (* the caller and a peer-relative target are the reentry path, unchanged *)
  let st, _ = call ~target:("entity://" ^ caller.Identity.peer_id ^ "/system/validate/echo") ~cred:(snd (cred_by caller)) () in
  row ~check "D CONTROL: a target naming the caller rides the caller's session" st ok200;
  rowb ~check "D CONTROL: ... one frame on the caller's session" (!seam_sent = 1);
  rowb ~check "D CONTROL: ... and it names no resource (the gate's system/handler/<target> stays local)"
    (match !seam_last with Some env -> Model.field env.Model.root "resource" = None | None -> false)

(* ── E -- expires_at on a binding that is not secure (K-09c-3) ──────────────────────── *)
let e ~check =
  let p = Peer.create ~seed:(String.make 32 '\x65') ~open_grants:false ~conformance:true () in
  let r = id '\x66' in
  let sent = ref [] in
  let conn ~secure =
    let c = Peer.new_conn ~secure ~channel:(if secure then "ecs" else "plain") () in
    c.Peer.established <- true;
    c.Peer.remote_peer_id <- Some r.Identity.peer_id;
    let reply (env : Model.envelope) =
      sent := env :: !sent;
      { Model.root = Wire.make_response ~request_id:(Option.value ~default:"" (Model.text_field env.Model.root "request_id")) ~status:200 ~result:Wire.empty_params; included = [] }
    in
    c.Peer.outbound <- Some (fun env -> Some (reply env));
    c.Peer.outbound_within <- Some (fun env _ -> `Reply (reply env));
    c
  in
  let exp ?deadline_ms ~secure () =
    sent := [];
    let t0 = now () in
    match
      Peer.outbound_dispatch p (conn ~secure) ~uri:"system/validate/echo" ~operation:"echo" ~params:echo_params ?deadline_ms
        ~capability:None ~granter_peers:[] ~capability_signatures:[] ()
    with
    | `Reply _ -> (
        match !sent with
        | [ env ] -> (t0, Model.field env.Model.root "expires_at")
        | _ -> (t0, Some (Cbor.Text "no single frame")))
    | _ -> (t0, Some (Cbor.Text "not sent"))
  in
  let t0, v = exp ~secure:false () in
  rowb ~check "E plain: the reentry EXECUTE carries expires_at, at least 60 s out"
    (match v with Some (Cbor.Uint e) -> Int64.compare e (Int64.add t0 60_000L) >= 0 | _ -> false);
  let t0, v = exp ~secure:false ~deadline_ms:120_000L () in
  rowb ~check "E plain with deadline_ms 120000: expires_at no earlier than the deadline"
    (match v with Some (Cbor.Uint e) -> Int64.compare e (Int64.add t0 120_000L) >= 0 | _ -> false);
  let _, v = exp ~secure:true () in
  rowb ~check "E CONTROL: ecs (secure, the session peer's own request): no expires_at" (v = None)

let r15 ~check =
  l1 ~check;
  l2 ~check;
  l3 ~check;
  l4 ~check;
  l5 ~check;
  l6 ~check;
  d ~check;
  e ~check
