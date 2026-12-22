(* Self-tests for surfaces the v1 corpus does NOT exercise but the spec range
   requires (codec-review heuristic: conformance-green ≠ bug-free — probe the
   uncovered ranges). Chiefly the full uint64/nint64 range above i64-max, which
   is where OCaml's 63-bit native int would silently truncate if integers were
   not carried as unsigned Int64. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k

let fails = ref 0

(* [ran] counts EXECUTED checks. A suite that examined zero things prints exactly
   what one that examined all of them prints, so the count is asserted against a
   floor at the end — the rule this repo has now earned seven times. *)
let ran = ref 0
(* SELFTEST_TRACE=1 prints every check as it completes, flushed, so a hang is locatable. *)
let trace = Sys.getenv_opt "SELFTEST_TRACE" = Some "1"
let check name cond =
  incr ran;
  if trace then Printf.printf "ran %s\n%!" name;
  if not cond then (incr fails; Printf.printf "FAIL %s\n%!" name)

let hex s = String.concat "" (List.map (Printf.sprintf "%02x") (List.of_seq (Seq.map Char.code (String.to_seq s))))
let unhex h =
  String.init (String.length h / 2) (fun i -> Char.chr (int_of_string ("0x" ^ String.sub h (i * 2) 2)))

let () =
  (* uint64 max = 2^64-1 → 0x1b ffffffffffffffff (above i64-max; OCaml int63 would truncate) *)
  let umax = Cbor.Uint (-1L) in (* -1L bits = 0xFFFFFFFFFFFFFFFF, unsigned 2^64-1 *)
  check "uint64-max encode" (String.equal (hex (Cbor.encode umax)) "1bffffffffffffffff");
  check "uint64-max roundtrip" (Cbor.decode (Cbor.encode umax) = umax);

  (* nint min = -2^64 → major 1, arg 2^64-1 → 0x3b ffffffffffffffff *)
  let nmin = Cbor.Nint (-1L) in
  check "nint64-min encode" (String.equal (hex (Cbor.encode nmin)) "3bffffffffffffffff");

  (* uint just above i64-max: 2^63 = 0x8000000000000000 *)
  let u63 = Cbor.Uint 0x8000000000000000L in
  check "uint 2^63 encode" (String.equal (hex (Cbor.encode u63)) "1b8000000000000000");
  check "uint 2^63 roundtrip" (Cbor.decode (Cbor.encode u63) = u63);

  (* peer-id format → parse round-trip (parse surface is uncovered by corpus) *)
  let comps = Peer_id.{ key_type = 1; hash_type = 1;
                        digest = unhex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" } in
  let pid = Peer_id.format comps in
  let back = Peer_id.parse pid in
  check "peer-id roundtrip"
    (back.key_type = comps.key_type && back.hash_type = comps.hash_type
     && String.equal back.digest comps.digest);

  (* multi-byte varint key_type round-trip through peer-id *)
  let big = Peer_id.{ key_type = 128; hash_type = 1; digest = comps.digest } in
  let back2 = Peer_id.parse (Peer_id.format big) in
  check "peer-id multibyte-keytype roundtrip" (back2.key_type = 128);

  (* base58 decode(encode x) = x, including leading-zero preservation *)
  let raw = unhex "0000abcdef" in
  check "base58 leading-zero roundtrip" (String.equal (Base58.decode (Base58.encode raw)) raw);

  (* Ed25519 sign/verify round-trip on a fixed seed (verify surface) *)
  let seed = unhex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" in
  let msg = "entity-core ocaml self-test" in
  let sg = Sign.sign ~seed msg in
  let pub = Sign.public_of_seed seed in
  check "ed25519 sign/verify" (Sign.verify ~pub ~signature:sg ~msg);
  check "ed25519 reject-tamper" (not (Sign.verify ~pub ~signature:sg ~msg:(msg ^ "!")));

  (* decoder rejects a bare CBOR tag (major 6) anywhere — N2.
     The exception is [Tag_rejected] and NOT the generic [Decode_error] since
     0.8.2.25: §4.11 makes the peer answer a different CODE for a tag-policy
     violation (400 non_canonical_ecf, ENTITY-CBOR-ENCODING §5.4) than for every
     other decode fault (400 invalid_request), so the decoder has to distinguish
     them. Asserting the SPECIFIC exception is what keeps the two from being
     re-merged: a [Decode_error] catch here would still pass if the tag arm
     regressed into the structural family. *)
  check "tag-reject bare"
    (try ignore (Cbor.decode (unhex "c100")); false
     with Cbor.Tag_rejected -> true
        (* Named rather than left to escape: an uncaught exception kills the suite
           before it can report WHICH check failed, so a regression here would read
           as a crash instead of as a red test. *)
        | Cbor.Decode_error _ | Cbor.Non_canonical _ -> false);
  (* And the other direction: a STRUCTURAL fault must NOT come back as
     [Tag_rejected], or the split is one-way and every malformed frame answers
     non_canonical_ecf again. "c1" is a tag head with its argument missing. *)
  check "structural-fault is not tag-reject"
    (try ignore (Cbor.decode (unhex "1b00")); false
     with Cbor.Tag_rejected | Cbor.Non_canonical _ -> false | Cbor.Decode_error _ -> true);

  (* ── F3 emit pathway (§6.10 / §6.13(c)): event-type derivation + no-op suppression ── *)
  let st = Store.create () in
  let evs = ref [] in
  Store.register_tree_consumer st (fun ev -> evs := ev.Store.event_type :: !evs);
  let mk b = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text b) ]) in
  Store.bind st ~path:"/p/x" (mk "one");   (* created *)
  Store.bind st ~path:"/p/x" (mk "two");   (* modified *)
  Store.bind st ~path:"/p/x" (mk "two");   (* no-op re-bind → suppressed *)
  Store.unbind st ~path:"/p/x";            (* deleted *)
  check "F3 emit event-type derivation + no-op suppression"
    (List.rev !evs = [ "created"; "modified"; "deleted" ]);
  (* deletion-marker bind fires "modified", not "deleted" (keys on null new_hash only) *)
  let mevs = ref [] in
  let st2 = Store.create () in
  Store.register_tree_consumer st2 (fun ev -> mevs := ev.Store.event_type :: !mevs);
  Store.bind st2 ~path:"/p/z" (mk "live");
  Store.bind st2 ~path:"/p/z" (Model.make ~typ:"system/deletion-marker" (Cbor.Map []));
  check "F3 deletion-marker bind → modified" (List.rev !mevs = [ "created"; "modified" ]);

  (* ── F1 register live (§6.13(a) / §6.2): 5 writes + entity-native dispatch ── *)
  let peer = Peer.create ~seed ~open_grants:true () in
  let pp = "app/test/echo" in
  let at rel = "/" ^ peer.Peer.local_peer ^ "/" ^ rel in
  let manifest =
    Cbor.Map
      [ (Cbor.Text "pattern", Cbor.Text pp);
        (Cbor.Text "name", Cbor.Text "echo");
        (Cbor.Text "operations", Cbor.Map [ (Cbor.Text "compute", Cbor.Map []) ]);
        (Cbor.Text "expression_path", Cbor.Text (pp ^ "/expr")) ]
  in
  let reg_req = Model.make ~typ:"system/handler/register-request" (Cbor.Map [ (Cbor.Text "manifest", manifest) ]) in
  let reg_exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "operation", Cbor.Text "register");
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text ("system/handler/" ^ pp) ]) ]);
           (Cbor.Text "params", Model.to_cbor reg_req) ])
  in
  (* RE-POINTED 2026-12-07 (-F F17): the peer's own register is the explicit own-act state,
     [Peer.own_handler_act]; [handlers_handler] with no capability is a null, refused 403. *)
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE
     register, which records its hash (it was bound after, below). *)
  Store.bind peer.Peer.store ~path:(at (pp ^ "/expr"))
    (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 42L) ]));
  let r = Peer.own_handler_act peer reg_exec in
  check "F1 register → 200" (r.Peer.status = 200 && String.equal r.Peer.result.Model.typ "system/handler/register-result");
  let typ_at rel = match Store.get_at peer.Peer.store ~path:(at rel) with Some e -> e.Model.typ | None -> "" in
  check "F1 write: manifest" (String.equal (typ_at pp) "system/handler");
  check "F1 write: interface" (String.equal (typ_at ("system/handler/" ^ pp)) "system/handler/interface");
  check "F1 write: grant" (String.equal (typ_at ("system/capability/grants/" ^ pp)) "system/capability/token");
  (match Store.get_at peer.Peer.store ~path:(at ("system/capability/grants/" ^ pp)) with
   | Some g -> check "F1 write: grant-signature at §3.5 pointer"
                 (Store.get_at peer.Peer.store ~path:(at ("system/signature/" ^ Model.hex g.Model.hash)) <> None)
   | None -> check "F1 write: grant-signature at §3.5 pointer" false);
  (* entity-native dispatch round-trip: bind compute/literal(42), dispatch → compute/result 42 *)
  Store.bind peer.Peer.store ~path:(at (pp ^ "/expr"))
    (Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint 42L) ]));
  let d = Peer.entity_native_dispatch peer (at pp) in
  check "F1 dispatch round-trip → compute/result 42"
    (d.Peer.status = 200 && String.equal d.Peer.result.Model.typ "compute/result"
     && (match Model.field d.Peer.result "value" with Some (Cbor.Uint 42L) -> true | _ -> false));
  (* unregister reverses the writes (incl. grant-sig) *)
  let unreg_exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "operation", Cbor.Text "unregister");
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text ("system/handler/" ^ pp) ]) ]) ])
  in
  let u = Peer.handlers_handler peer unreg_exec in
  check "F1 unregister → 200 + manifest removed"
    (u.Peer.status = 200 && Store.get_at peer.Peer.store ~path:(at pp) = None);

  (* ── F2 outbound seam (§6.13(b) / §6.11): reader-demux + request_id correlation ──
     A socketpair stands in for a reentrant connection. The reader routes responses
     by request_id; the "remote" end echoes a 200 for the outbound request. Proves the
     §6.11 reentry primitive end-to-end (write request → reader routes correlated
     response → outbound unblocks) — the machinery the handler-facing closure rides. *)
  let a, b = Sess.pair () in
  let io = Transport.make_io a in
  (* Since the fold (§3.3 on every binding) the remote signs and names its response, and
     the caller verifies it under the session peer's key; an unsigned one is discarded
     and this check used to hang on it. *)
  let remote_peer = Peer.create ~seed:(String.make 32 '\x5e') ~open_grants:false () in
  io.Transport.remote_of <- (fun () -> Some remote_peer.Peer.identity.Identity.peer_entity);
  let _reader : Thread.t = Thread.create (fun () -> ignore (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
  let _remote : Thread.t =
    Thread.create
      (fun () ->
        match Session.read_frame b with
        | `Frame payload ->
            let env = Wire.envelope_of_frame payload in
            let rid = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
            let resp = Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params in
            let signed = Peer.sign_response remote_peer ~request:(Model.envelope_name env) { Model.root = resp; included = [] } in
            Session.write_frame b (Wire.frame_of_envelope signed)
        | _ -> ())
      ()
  in
  let zero33 = String.make 33 '\000' in
  let req_exec =
    Wire.make_execute ~request_id:"out-1" ~uri:"system/tree" ~operation:"get"
      ~params:Wire.empty_params ~author:zero33 ~capability:zero33 ()
  in
  let response = Transport.outbound io { Model.root = req_exec; included = [] } in
  check "F2 outbound reentry round-trips the correlated response"
    (match response with
     | Some env ->
         Option.value ~default:"" (Model.text_field env.Model.root "request_id") = "out-1"
         && (match Model.uint_field env.Model.root "status" with Some 200L -> true | _ -> false)
     | None -> false);
  Transport.close_io io;
  Session.close_transport a;
  Session.close_transport b;

  (* ── §7a conformance handlers (the system/validate namespace) — GUIDE-CONFORMANCE §7a ──
     echo (resolve→dispatch, closes A-011) + dispatch-outbound (reentry origination,
     closes A-013). Off by default (only bootstrapped under --validate). *)
  let cpeer = Peer.create ~seed ~open_grants:true ~conformance:true () in
  let plain = Peer.create ~seed ~open_grants:true () in
  let vpath p = "/" ^ p.Peer.local_peer ^ "/system/validate/echo" in
  check "§7a.2 conformance handlers OFF by default (not bootstrapped)"
    (Store.get_at plain.Peer.store ~path:(vpath plain) = None);
  check "§7a conformance handlers bootstrapped under --validate"
    (Store.get_at cpeer.Peer.store ~path:(vpath cpeer) <> None);
  (* echo returns the params entity verbatim *)
  let echo_params = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "value", Cbor.Text "ping-42") ]) in
  let echo_exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map [ (Cbor.Text "operation", Cbor.Text "echo"); (Cbor.Text "params", Model.to_cbor echo_params) ])
  in
  let e = Peer.echo_handler cpeer echo_exec in
  check "§7a echo returns the params value"
    (e.Peer.status = 200
    && (match Model.field e.Peer.result "value" with Some (Cbor.Text "ping-42") -> true | _ -> false));
  (* dispatch-outbound: a fake reentry conn reflects the inner params back (simulates the
     caller's echo over §6.11 reentry); the handler originates + wraps the response. *)
  let conn = Peer.new_conn () in
  conn.Peer.outbound <-
    Some
      (fun (env : Model.envelope) ->
        let rid = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
        let inner =
          match Model.field env.Model.root "params" with
          | Some pc -> Model.of_cbor pc
          | None -> Model.make ~typ:"primitive/any" (Cbor.Map [])
        in
        Some { Model.root = Wire.make_response ~request_id:rid ~status:200 ~result:inner; included = [] });
  let cap, capsig = Peer.mint_token cpeer ~grantee_hash:cpeer.Peer.identity.Identity.identity_hash ~grants:[] () in
  let granter = cpeer.Peer.identity.Identity.peer_entity in
  let do_params =
    Model.make ~typ:"primitive/any"
      (Cbor.Map
         [ (Cbor.Text "target", Cbor.Text "system/validate/echo");
           (Cbor.Text "operation", Cbor.Text "echo");
           (Cbor.Text "value", Cbor.Text "round-trip-99");
           (Cbor.Text "reentry_capability", Model.to_cbor cap);
           (Cbor.Text "reentry_granter", Model.to_cbor granter);
           (Cbor.Text "reentry_cap_signature", Model.to_cbor capsig) ])
  in
  let do_exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map [ (Cbor.Text "operation", Cbor.Text "dispatch"); (Cbor.Text "params", Model.to_cbor do_params) ])
  in
  let dout =
    (* The own grant is now validated by [dispatch] and CARRIED (R-d, 0.8.3.13), so a
       direct handler call passes the bootstrapped grant it would have read itself --
       and a grant that does not validate is a red check here, not a crash. *)
    match Peer.validate_own_grant cpeer "system/validate/dispatch-outbound" with
    | None -> Peer.err 0 "dispatch-outbound's bootstrapped own grant did not validate"
    | Some own_grant -> Peer.dispatch_outbound_handler cpeer conn do_exec ~own_grant ~included:[]
  in
  (* The round-tripped entity's DATA *is* the value — not a {value: …} map.
     §7a.1 passes the `value` field through as the outbound params entity data
     (Peer.dispatch_outbound_handler, `let inner = Model.make ~typ:"primitive/any"
     value`), because re-wrapping it double-wraps and makes the echo's
     result.value come back as a map — keystone §7b t1_2.

     This assertion read `Model.field (Model.of_cbor rc) "value"` — the
     double-wrapped shape — from before that pass-through change, and had been
     FAILING ever since. Nothing caught it because this peer had no run-s2.sh, so
     `selftest.exe` was not on any swept path; the only host-invocable entry
     point was run-agility.sh, which does not build or run it. Traced before
     changing: status is 200 and the value arrives intact as
     `primitive/any` / `Text "round-trip-99"`, so the peer is correct here and
     the expectation was stale. Its S4 row (756 · 0F) agrees. *)
  check "§7a dispatch-outbound originates reentry + round-trips the value"
    (dout.Peer.status = 200
    &&
    match Model.field dout.Peer.result "result" with
    | Some rc -> (
        let inner = Model.of_cbor rc in
        String.equal inner.Model.typ "primitive/any"
        && match inner.Model.data with Cbor.Text "round-trip-99" -> true | _ -> false)
    | None -> false);

  (* ── §3.6 M3 multi-signature K-of-N — ACCEPT path. The validate-peer `multisig`
     category is 100% rejection tests (malformed quorum → 403), which a fail-closed
     peer passes without genuine k-of-n. This is the direction the oracle does NOT
     cover: a real 2-of-3 root (one signer = local peer) with a threshold of valid
     signatures over the cap's content hash MUST be ALLOWed — and each M3/M4/M6
     invariant flip MUST deny. *)
  let ms_store = Store.create () in
  let id1 = Identity.of_seed (String.make 32 '\001') in
  let id2 = Identity.of_seed (String.make 32 '\002') in
  let id3 = Identity.of_seed (String.make 32 '\003') in
  let local = id1.Identity.peer_id in
  let mk_cap ~signers ~threshold ?parent () =
    let granter =
      Cbor.Map
        [ (Cbor.Text "signers", Cbor.Array (List.map (fun s -> Cbor.Bytes s) signers));
          (Cbor.Text "threshold", Cbor.Uint threshold) ]
    in
    let fields =
      [ (Cbor.Text "granter", granter);
        (Cbor.Text "grantee", Cbor.Bytes id1.Identity.identity_hash);
        (Cbor.Text "grants", Cbor.Array []) ]
      @ (match parent with Some p -> [ (Cbor.Text "parent", Cbor.Bytes p) ] | None -> [])
    in
    Model.make ~typ:"system/capability/token" (Cbor.Map fields)
  in
  let mk_cap_grants ~signers ~threshold =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter",
            Cbor.Map
              [ (Cbor.Text "signers", Cbor.Array (List.map (fun s -> Cbor.Bytes s) signers));
                (Cbor.Text "threshold", Cbor.Uint threshold) ]);
           (Cbor.Text "grantee", Cbor.Bytes id1.Identity.identity_hash);
           (* Q-R R2 (2026-10-03): was [Cbor.Map []]. With the three required dimensions
              absent the grant is UNREADABLE, so grants_of_token drops it and the
              relaxation answers None BEFORE §1.4 -- the very "passes for a reason
              unrelated to the rule" this fixture's comment below exists to prevent. *)
           (Cbor.Text "grants",
            Cbor.Array
              [ Cbor.Map
                  [ (Cbor.Text "handlers", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "*" ]) ]);
                    (Cbor.Text "operations", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "*" ]) ]);
                    (Cbor.Text "resources", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "*" ]) ]) ] ]) ])
  in
  let peer_inc id = (id.Identity.identity_hash, id.Identity.peer_entity) in
  let sig_inc s = (s.Model.hash, s) in
  let allows local cap inc =
    Capability.verify_capability_chain ~local_peer:local ~store:ms_store cap inc = Capability.Allow
  in
  (* valid 2-of-3, local in quorum, 2 valid sigs → Allow *)
  let signers = [ id1.Identity.identity_hash; id2.Identity.identity_hash; id3.Identity.identity_hash ] in
  let cap = mk_cap ~signers ~threshold:2L () in
  let s1 = Identity.sign_entity id1 cap and s2 = Identity.sign_entity id2 cap in
  let inc3 = [ peer_inc id1; peer_inc id2; peer_inc id3 ] in
  check "multisig 2-of-3 valid quorum → Allow" (allows local cap (inc3 @ [ sig_inc s1; sig_inc s2 ]));
  (* only 1 valid sig (< threshold) → Deny (M4) *)
  check "multisig 1-of-3 below threshold → Deny" (not (allows local cap (inc3 @ [ sig_inc s1 ])));
  (* local peer not among the signers → Deny (M6) *)
  let cap_nl = mk_cap ~signers:[ id2.Identity.identity_hash; id3.Identity.identity_hash ] ~threshold:2L () in
  let n2 = Identity.sign_entity id2 cap_nl and n3 = Identity.sign_entity id3 cap_nl in
  check "multisig local-not-in-signers → Deny"
    (not (allows local cap_nl ([ peer_inc id2; peer_inc id3 ] @ [ sig_inc n2; sig_inc n3 ])));
  (* threshold = 1 (M3 structure) → Deny even with valid sigs (precedence) *)
  let cap_t1 = mk_cap ~signers ~threshold:1L () in
  check "multisig threshold=1 (M3) → Deny" (not (allows local cap_t1 (inc3 @ [ sig_inc s1; sig_inc s2 ])));
  (* duplicate signers (M3 structure) → Deny *)
  let cap_dup = mk_cap ~signers:[ id1.Identity.identity_hash; id1.Identity.identity_hash ] ~threshold:2L () in
  check "multisig duplicate-signers (M3) → Deny"
    (not (allows local cap_dup ([ peer_inc id1 ] @ [ sig_inc (Identity.sign_entity id1 cap_dup) ])));
  (* single-sig strict-superset: a normal single-sig root still verifies identically *)
  let ss_cap =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes id1.Identity.identity_hash);
           (Cbor.Text "grantee", Cbor.Bytes id1.Identity.identity_hash);
           (Cbor.Text "grants", Cbor.Array []) ])
  in
  let ss_sig = Identity.sign_entity id1 ss_cap in
  check "single-sig root still verifies (strict superset)"
    (allows local ss_cap ([ peer_inc id1; sig_inc ss_sig ]));

  (* ── §1.4 PD-2 outbound sub-dispatch gate, and the ONE RULE THE WIRE CANNOT SEE ──
     The oracle's dispatch_outbound_multisig_root_refused check is GREEN on a peer that
     has never implemented §1.4's multi-signature clause. Measured by planting the guard
     out on both vanguards: the oracle's K-of-2 root is co-signed by the target and a
     third party and NOT by the local peer, so §5.5's M6 refuses it first, for a reason
     that has nothing to do with §1.4. The discriminating input is a quorum THE LOCAL
     PEER IS A MEMBER OF, minted at the target, and nothing on the wire drives it.

     So the green row is not evidence for that rule and these assertions are. The
     ANTECEDENT is load-bearing: it pins that the very same quorum DOES verify in the
     local frame, so a refusal in the foreign frame is attributable to §1.4 and not to a
     fixture M6 was rejecting anyway. Without it the control is INERT — which is how the
     first `go` version shipped, and only planting caught it. *)
  let target_peer = id2.Identity.peer_id in
  (* The 2-of-3 quorum again, but carrying a NON-EMPTY grants list. [cap] above has
     `grants: []`, and target_minted_peers_relaxation (now target_minted_presented) answered None for an empty list
     BEFORE it ever reaches §1.4 -- so the "relaxes nothing" assertion below would have
     passed for a reason unrelated to the rule, and a plant that removes the §1.4
     refusal would leave it green. Measured: with [cap] it reddened one case; with this
     one it reddens both. [local] IS a signer, which is the input the oracle cannot
     build. *)
  let msg_cap = mk_cap_grants ~signers ~threshold:2L in
  let g1 = Identity.sign_entity id1 msg_cap and g2 = Identity.sign_entity id2 msg_cap in
  let ms_inc = inc3 @ [ sig_inc g1; sig_inc g2 ] in
  let cap = msg_cap in
  check "PD-2 ANTECEDENT: the quorum DOES verify in the LOCAL frame"
    (Capability.verify_capability_chain ~local_peer:local ~store:ms_store cap ms_inc = Capability.Allow);
  check "PD-2 the same quorum rooted at the TARGET is REFUSED (E3/F66)"
    (Capability.verify_capability_chain ~root_peer:target_peer ~local_peer:local ~store:ms_store cap ms_inc
     = Capability.Deny);
  check "PD-2 a multi-signature root therefore relaxes NOTHING"
    (not (Capability.target_minted_presented ~local_peer:local ~target_peer ~store:ms_store cap ms_inc));
  (* CONTRAST: a SINGLE-signature root minted by the target DOES relax. The granter
     form is the only variable against the case above, which is what says the refusal
     is about the quorum and not about foreign rooting generally. *)
  let tcap =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes id2.Identity.identity_hash);
           (Cbor.Text "grantee", Cbor.Bytes id1.Identity.identity_hash);
           (* Q-R R2 (2026-10-03): was [Cbor.Map []] -- a grant with NO handlers /
              operations / resources, which the .23 grant type makes UNREADABLE (they
              are required), so it satisfies nothing and relaxes nothing. The fixture
              now carries the three required dimensions; the row still asks only
              whether Dimension 4 relaxes (peers absent -> the target). *)
           (Cbor.Text "grants",
            Cbor.Array
              [ Cbor.Map
                  [ (Cbor.Text "handlers", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "*" ]) ]);
                    (Cbor.Text "operations", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "*" ]) ]);
                    (Cbor.Text "resources", Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "*" ]) ]) ] ]) ])
  in
  let tsig = Identity.sign_entity id2 tcap in
  let tinc = [ peer_inc id1; peer_inc id2; sig_inc tsig ] in
  check "PD-2 CONTRAST: a single-sig target-minted credential DOES relax Dimension 4"
    (* core -I I1: the relaxation is TO THE TARGET, and is a yes/no on provenance. *)
    (Capability.target_minted_presented ~local_peer:local ~target_peer ~store:ms_store tcap tinc);
  (* One gate and one exemption (§6.8 confused-deputy). The BYPASS case is the only
     input that separates the two readings: both obvious vectors agree under either one
     (sources agree -> allow, no source -> refuse). *)
  let narrow_grant =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes id1.Identity.identity_hash);
           (Cbor.Text "grantee", Cbor.Bytes id1.Identity.identity_hash);
           (Cbor.Text "grants", Cbor.Array (Peer.own_grants_for "system/validate/dispatch-outbound")) ])
  in
  let pd2_resource =
    Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text "system/handler/system/validate/echo" ]) ]
  in
  let gate cred op =
    Capability.check_outbound_sub_dispatch ~local_peer:local ~target_peer
      ~handler_pattern:"system/validate/echo" ~operation:op ~store:ms_store
      ~handler_grant:narrow_grant ~resource:pd2_resource ~cred tinc
  in
  check "PD-2 COMPOSE: credential + a handler grant that covers -> allow"
    (gate (Some tcap) "echo");
  check "PD-2 BYPASS: the SAME valid credential, an op the grant does NOT cover -> refuse"
    (not (gate (Some tcap) "put"));
  check "PD-2 AMBIENT: no credential, foreign target, grant names no peers -> refuse"
    (not (gate None "echo"));
  (* peer_relative_of — §1.4's three spellings onto the one form a grant can match. *)
  check "PD-2 peer_relative_of: peer-relative passes through"
    (String.equal (Capability.peer_relative_of "system/validate/echo") "system/validate/echo");
  check "PD-2 peer_relative_of: absolute loses the peer segment"
    (String.equal (Capability.peer_relative_of ("/" ^ local ^ "/system/validate/echo")) "system/validate/echo");
  check "PD-2 peer_relative_of: schemed loses scheme and peer segment"
    (String.equal (Capability.peer_relative_of ("entity://" ^ local ^ "/system/validate/echo")) "system/validate/echo");
  (* The standing smalltalk/forth defect: an unconditional strip turns
     system/protocol/connect into protocol/connect and every self-minted grant becomes
     unusable while the handshake stays green. *)
  check "PD-2 peer_relative_of: a NON-peer-id first segment is NOT stripped"
    (String.equal (Capability.peer_relative_of "/system/protocol/connect") "system/protocol/connect");
  check "PD-2 grant_path_for tolerates an ABSOLUTE pattern without doubling the peer"
    (String.equal
       (Capability.grant_path_for ~local_peer:local ("/" ^ local ^ "/system/validate/echo"))
       (Capability.grant_path_for ~local_peer:local "system/validate/echo"));

  (* ── 0.8.2.20/.21/.24 — §5.2 effective targets, §6.3 check_path_permission,
        the path-scope sentinel, and F50's typing of scope_subset ────────────── *)

  let sid = Identity.of_seed (String.make 32 '\007') in
  let slocal = sid.Identity.peer_id in
  let scope ?(excl = []) incl = Cbor.Map
    ((Cbor.Text "include", Cbor.Array (List.map (fun s -> Cbor.Text s) incl))
     :: (if excl = [] then []
         else [ (Cbor.Text "exclude", Cbor.Array (List.map (fun s -> Cbor.Text s) excl)) ])) in
  let grant ~handlers ~operations ~resources =
    Cbor.Map [ (Cbor.Text "handlers", handlers);
               (Cbor.Text "operations", operations);
               (Cbor.Text "resources", resources) ] in
  let token grants =
    Model.make ~typ:"system/capability/token" (Cbor.Map [ (Cbor.Text "grants", Cbor.Array grants) ]) in
  let exec_with ?targets ?exclude () =
    let resource = match targets with
      | None -> []
      | Some ts ->
          [ (Cbor.Text "resource",
             Cbor.Map ((Cbor.Text "targets", Cbor.Array (List.map (fun s -> Cbor.Text s) ts))
                       :: (match exclude with
                           | None -> []
                           | Some xs -> [ (Cbor.Text "exclude", Cbor.Array (List.map (fun s -> Cbor.Text s) xs)) ]))) ]
    in
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map ((Cbor.Text "operation", Cbor.Text "get") :: resource)) in
  let eff e = Capability.effective_targets ~local_peer:slocal e in

  (* §5.2 effective targets (0.8.2.20): the caller's own exclude removes entries
     BEFORE anything else looks at the request, and survivors keep the caller's
     RAW spelling (0.8.2.21) rather than a canonical form. *)
  check "eff: caller exclude removes its own target"
    (eff (exec_with ~targets:[ "qA"; "qB" ] ~exclude:[ "qB" ] ()) = ([ "qA" ], true));
  check "eff: survivors are raw, not canonicalized"
    (eff (exec_with ~targets:[ "qA" ] ()) = ([ "qA" ], true));
  (* N11's NON-LOSSY PROJECTION [MUST]: the two empties are DIFFERENT REQUESTS and
     a function returning only a list cannot tell them apart. A resource-OPTIONAL
     operation answers them differently (N7/N10 + EXTENSION-TREE §2.2a: absent ->
     root listing, self-excluded -> 400 path_required), so collapsing them here
     deletes the discriminator before any handler can read it. *)
  check "eff: absent resource is (\\[\\], false)" (eff (exec_with ()) = ([], false));
  check "eff: self-excluded resource is (\\[\\], TRUE) — not the absent case"
    (eff (exec_with ~targets:[ "qA" ] ~exclude:[ "qA" ] ()) = ([], true));
  (* PRESENT-BUT-ILL-TYPED `targets` IS PRESENT — the cell the two vanguards
     disagreed on until 0.8.2.25, corrected toward `go`. Reading it as ABSENT
     would serve a present resource the wider absent-case answer §3.3 forbids
     (on `get`, the root listing instead of 400 path_required). The KEY's
     presence is the discriminator, not the value's type. *)
  check "eff: ill-typed targets is PRESENT with an empty effective list"
    (Capability.effective_targets ~local_peer:slocal
       (Model.make ~typ:"system/protocol/execute"
          (Cbor.Map [ (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", Cbor.Text "qA") ]) ]))
     = ([], true));
  (* ...and a `resource` map with no `targets` KEY at all is absent. *)
  check "eff: a resource with no targets key is absent"
    (Capability.effective_targets ~local_peer:slocal
       (Model.make ~typ:"system/protocol/execute"
          (Cbor.Map [ (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "exclude", Cbor.Array []) ]) ]))
     = ([], false));
  (* RE-POINTED 0.8.3.29 F156 (count unchanged): an unmatchable caller exclude COVERS
     EVERY TARGET -- effective_targets returns the empty set, resource present. Until
     0.8.3.29 this row asserted the fail-OPEN reading (the target survived). *)
  check "eff: unmatchable caller exclude covers every target (F156)"
    (eff (exec_with ~targets:[ "qA" ] ~exclude:[ "../nope" ] ()) = ([], true));

  (* §6.3 check_path_permission. THE ACCEPT CASE IS WHAT VALIDATES THE FIXTURE —
     a predicate test built only from deny cases is indistinguishable from one
     asserting False == False, and a broken fixture makes every deny pass for
     free. One deny per DIMENSION, because a single deny cannot separate "it
     checks the dimension I care about" from "it denies". *)
  let cpp ?(op = "get") ?(pattern = "system/tree") tok path =
    Capability.check_path_permission ~local_peer:slocal ~operation:op ~path ~token:tok
      ~handler_pattern:pattern in
  let tok_ok = token [ grant ~handlers:(scope [ "system/tree" ])
                         ~operations:(scope [ "get" ]) ~resources:(scope [ "q/*" ]) ] in
  check "cpp: ACCEPT (validates the fixture)" (cpp tok_ok "q/a");
  check "cpp: DENY on the resources dimension" (not (cpp tok_ok "other/a"));
  check "cpp: DENY on the operations dimension" (not (cpp ~op:"put" tok_ok "q/a"));
  check "cpp: DENY on the handlers dimension" (not (cpp ~pattern:"system/other" tok_ok "q/a"));
  (* §5.2's note: an empty resources.include is a legal grant shape (a handler
     that touches no tree paths) and DENIES every path here. *)
  check "cpp: empty resources.include denies every path"
    (not (cpp (token [ grant ~handlers:(scope [ "system/tree" ])
                         ~operations:(scope [ "get" ]) ~resources:(scope []) ]) "q/a"));
  (* A malformed path canonicalizes to the sentinel, which matches no grant
     (§5.4), so it falls through to DENY rather than being matched at all. *)
  check "cpp: a malformed path denies" (not (cpp tok_ok "../nope"));
  (* A grant exclude covering the subject denies: the caller's exclusions were
     already applied in deriving this concrete path, so nothing carves it back. *)
  check "cpp: a grant exclude covering the path denies"
    (not (cpp (token [ grant ~handlers:(scope [ "system/tree" ]) ~operations:(scope [ "get" ])
                         ~resources:(scope ~excl:[ "q/a" ] [ "q/*" ]) ]) "q/a"));

  (* §5.4's unmatchable-pattern rule is SCOPED TO PATH-SCOPE (0.8.2.24, N2/N3):
     "It does NOT reach `operations` or `peers` [MUST]". This is the
     discriminating pair, and the id case cannot be passed by accident —
     "*/apply" is an ordinary namespaced operation name that PATH-canonicalizes
     to the sentinel, so on the pre-.24 unscoped reading it denied the WHOLE
     dimension and `get` included by a bare "*" came back false. *)
  check "sentinel: id-scope operations must NOT consult it"
    (Capability.matches_scope ~local_peer:slocal ~kind:Capability.Id_scope "get"
       { Capability.incl = [ "*" ]; excl = [ "*/apply" ] });
  check "sentinel: id-scope peers must NOT consult it"
    (Capability.matches_scope ~local_peer:slocal ~kind:Capability.Id_scope slocal
       { Capability.incl = [ "*" ]; excl = [ "../nope" ] });
  (* The other half, and it proves this is a scope SPLIT rather than a removal:
     on a path-scope dimension an unmatchable exclude still denies (0.8.2.21),
     because there it would otherwise carve out nothing and leave the grant
     silently wider than its author wrote. *)
  check "sentinel: path-scope still denies on an unmatchable exclude"
    (not (Capability.matches_scope ~local_peer:slocal ~kind:Capability.Path_scope "system/tree"
            { Capability.incl = [ "*" ]; excl = [ "../nope" ] }));
  check "sentinel: path-scope ordinary exclude still carves out only its target"
    (Capability.matches_scope ~local_peer:slocal ~kind:Capability.Path_scope "system/tree"
       { Capability.incl = [ "*" ]; excl = [ "system/secret" ] });

  (* F50 (ruled 0.8.2.16): scope_subset is typed by SCOPE KIND exactly as its
     sibling matches_scope is. The two readings agree on every well-formed grant,
     which is why no hand-tried example found it; these are the two pairs
     `entity-core-formalization` measured as disagreeing, both fail-CLOSED under
     the canonicalizing reading. On the id matcher a literal child include is
     covered by a bare "*" parent. *)
  let ssub ~kind child parent =
    Capability.scope_subset ~child_peer:slocal ~parent_peer:slocal ~kind child parent in
  check "scope_subset id: /tree/get is covered by *"
    (ssub ~kind:Capability.Id_scope
       { Capability.incl = [ "/tree/get" ]; excl = [] } { Capability.incl = [ "*" ]; excl = [] });
  check "scope_subset id: */apply is covered by *"
    (ssub ~kind:Capability.Id_scope
       { Capability.incl = [ "*/apply" ]; excl = [] } { Capability.incl = [ "*" ]; excl = [] });
  (* The id matcher must still REFUSE a genuine widening, or "typed" would just
     mean "always true". *)
  check "scope_subset id: * is NOT covered by a literal"
    (not (ssub ~kind:Capability.Id_scope
            { Capability.incl = [ "*" ]; excl = [] } { Capability.incl = [ "get" ]; excl = [] }));
  (* And the path arm is UNCHANGED — this is a split, not a replacement. *)
  check "scope_subset path: a subtree child is covered by a bare * parent"
    (ssub ~kind:Capability.Path_scope
       { Capability.incl = [ "q/a" ]; excl = [] } { Capability.incl = [ "*" ]; excl = [] });
  check "scope_subset path: an uncovered child is refused"
    (not (ssub ~kind:Capability.Path_scope
            { Capability.incl = [ "q/a" ]; excl = [] } { Capability.incl = [ "r/*" ]; excl = [] }));

  (* §5.2a / §4.11 (0.8.2.24 N4/N5, 0.8.2.25): THE CODE BELONGS TO THE CAUSE. A
     mis-keyed `included` entry is a RESOLUTION-INTEGRITY failure, not a CBOR
     tag-policy violation — its encoding is canonical, and what is false is the
     claim the KEY makes — so it MUST answer 400 hash_mismatch and
     non_canonical_ecf is explicitly non-conformant there. Asserted through the
     peer's own mapping function, not by reading it. *)
  let mis_keyed =
    let e = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text "x") ]) in
    Cbor.Map [ (Cbor.Text "root", Model.to_cbor (Model.make ~typ:"system/protocol/execute" (Cbor.Map [])));
               (Cbor.Text "included", Cbor.Map [ (Cbor.Bytes (String.make 33 '\000'), Model.to_cbor e) ]) ] in
  check "decode: a mis-keyed included entry raises Hash_mismatch"
    (try ignore (Model.envelope_of_cbor mis_keyed); false
     with Model.Hash_mismatch _ -> true
        (* The pre-0.8.2.24 spelling, named so a regression reports as a red check
           rather than as an uncaught exception that ends the run. *)
        | Model.Bad_entity _ -> false);
  check "pre-admission: mis-keyed included maps to 400 hash_mismatch"
    (Wire.pre_admission_refusal (Model.Hash_mismatch "x") = (400, "hash_mismatch"));
  check "pre-admission: a tag-policy violation KEEPS 400 non_canonical_ecf"
    (Wire.pre_admission_refusal Cbor.Tag_rejected = (400, "non_canonical_ecf"));
  check "pre-admission: a structural fault is 400 invalid_request"
    (Wire.pre_admission_refusal (Model.Bad_entity "x") = (400, "invalid_request"));
  check "pre-admission: an oversize frame is 413 payload_too_large"
    (Wire.pre_admission_refusal Wire.Frame_too_large = (413, "payload_too_large"));
  (* The frame boundary inside a session (§4.0): a CLOSE at a boundary is the other
     end's close; a CLOSE while a frame is incomplete is "not on a frame boundary" and
     malformed (the session ends with no byte); a transport that ends without CLOSE is
     truncated. Driven over a real session pair, where the boundary is known. *)
  let read_after ?(close = true) (bytes_sent : string) =
    let a, b = Sess.pair () in
    if String.length bytes_sent > 0 then Session.send_data b bytes_sent;
    if close then Session.send_close b else (try Unix.shutdown b.Session.fd Unix.SHUTDOWN_SEND with _ -> ());
    let r =
      match Session.read_frame a with
      | `Close -> `Close
      | `Frame _ -> `Frame
      | `Oversize n -> `Oversize n
      | exception Session.Abort _ -> `Abort
      | exception Session.Ended -> `Ended
      | exception Session.Truncated -> `Truncated
    in
    Session.close_transport a; Session.close_transport b;
    r
  in
  check "read_frame: a CLOSE AT A BOUNDARY is the other end's close" (read_after "" = `Close);
  check "read_frame: a CLOSE after a PARTIAL length prefix is malformed (no byte)" (read_after "\x00\x00" = `Abort);
  check "read_frame: a CLOSE after a prefix declaring more than arrived is malformed"
    (read_after "\x00\x00\x00\x64ab" = `Abort);
  check "read_frame: a CLOSE after a prefix with NO body at all is malformed" (read_after "\x00\x00\x00\x64" = `Abort);
  check "read_frame: an over-max length prefix is answered as oversize" (read_after "\xff\xff\xff\xff" = `Oversize 0xffffffff);
  (* (a2) (carried-request DRAFT 5 §12b, keystone's reading): EOF MID-FRAME is its own
     outcome, [Truncated], which the frame loop answers best-effort 400 invalid_request;
     EOF at a boundary stays [Ended]. Re-pointed 2026-10-16 from `Ended. *)
  check "read_frame: the transport ending mid-frame with no CLOSE is truncated (a2)"
    (read_after ~close:false "\x00\x00\x00\x64ab" = `Truncated);
  check "read_frame: ... and ending at a frame boundary with no CLOSE is Ended, nothing to refuse"
    (read_after ~close:false "" = `Ended);

  (* ── SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 (tier M1): R-c, R-a, R-d, R-e, R-b ──
     The 0.8.3.x rules have NO oracle check; these are their only gate. *)
  M1_rules.r_c ~check;
  M1_rules.r_a ~check;
  M1_rules.r_d ~check;
  M1_rules.r_e ~check;
  M1_rules.r_b ~check;
  (* Second tranche: R-g, R-i, R-k, R-l, R-j, R-h. R-f was HELD there; R-f′ (below,
     SWEEP-RECIPE-0.8.3.13-to-0.8.3.19) is its successor and is applied. *)
  (* M1_rules.r_g and M1_rules.r_t were DELETED by R-u (0.8.3.21 withdrew both
     canonicalizers); their successors are M1_sweep23.r_u. *)
  M1_rules.r_i ~check;
  M1_rules.r_k ~check;
  M1_rules.r_l ~check;
  M1_rules.r_j ~check;
  M1_rules.r_h ~check;
  M1_rules.r_s1 ~check;
  M1_rules.r_f ~check;
  M1_rules.r_nol ~check;
  M1_rules.r_outid ~check;
  (* SWEEP-RECIPE-0.8.3.20-to-0.8.3.23: R-u, R-v, R-x (codec + a socket table), Tranche A. *)
  M1_sweep23.r_u ~check;
  M1_sweep23.r_u_wire ~check;
  M1_sweep23.r_recon ~check;
  M1_sweep23.r_ca ~check;
  M1_sweep23.r_v ~check;
  M1_sweep23.r_x_codec ~check;
  M1_rx.r_x_wire ~check;
  (* Core 0.8.3.26 §4: the encrypted session (test/m1_session.ml). *)
  M1_session.run ~check;
  M1_sweep23.tranche_a ~check;
  (* SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 (2026-10-03): the post-0.8.3.23
     proposal, draft rev 1 -- Q-7, Q-3, Q-1 (re-confirmed), Q-2, Q-5, Q-6, Q-8. *)
  M1_post23.q7 ~check;
  M1_post23.q3 ~check;
  M1_post23.q1 ~check;
  M1_post23.q2 ~check;
  M1_post23.q5 ~check;
  M1_post23.q6 ~check;
  M1_post23.q8 ~check;
  (* the same recipe's Q-R (2026-10-03): the reconciliation after the first port, R1-R8. *)
  M1_qr.qr ~check;
  M1_v24.v24 ~check;
  (* SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1 (2026-10-05): X-1, X-5, X-6, X-7,
     X-10 built; X-2, X-3, X-9 verified. *)
  M1_post24.x25 ~check;
  (* post-0.8.3.25 rev 3 S-7 (2026-10-06): revocation at every link; a repeat revoke never
     overwrites a marker. (Grow-only and case (b) deleted 2026-10-11.) *)
  M1_s7.s7 ~check;
  (* post-0.8.3.25 rev 3 S-13 (2026-10-06): delegation_caveats fail closed, on every link. *)
  M1_s13.s13 ~check;
  (* post-0.8.3.25 rev 4 (2026-10-07), what survives revision 11: revoke by the ordinary
     check, S-13's undeclared constraint key skips the entry, M6 on the normal path. *)
  M1_rev4.rev4 ~check;
  (* post-0.8.3.25 rev 4 S-10 (2026-10-07): verify-before-bind at every signature slot,
     the F-1 wrong-slot shape; core proposal Y-2: one encoding per varint. *)
  M1_s10.s10 ~check;
  (* post-0.8.3.25 core proposal revisions 5 + 6 (2026-10-08), what survives revisions 11
     and 12: validity codes and S-8's skewed predicate, unregister keeps signatures,
     marker expiry, landed M6 on a multi-granter root, the K-of-N count over included,
     S-8's delegation edits. *)
  M1_rev56.rev56 ~check;
  (* M1 back to landed text plus what keystone's revision-11 analysis keeps (2026-10-11):
     D1-D8 deleted and asserted gone, B1-B6 built. *)
  M1_rev11.rev11 ~check;
  (* The fix-up after the revision-11 round (2026-10-11): F1 request is bounded by the
     matched policy entry (grants and ttl_ms); F2 a live session is an S-9 dependency. *)
  M1_fix11.fix11 ~check;
  (* M1 to proposal revision 12 (2026-10-11): S-9, the marker's revoker and the
     multi-granter addressee withdrawn and asserted gone; revoke's refusal code, unregister,
     the ttl_ms-0 handshake token, and the delegate lead confirmed. *)
  M1_rev12.rev12 ~check;
  (* M1 to proposal revisions 13 + 14 (2026-10-12): the marker's expires_at, revision 12's
     S-8 acceptance arm and the default self-grant deleted; S-15 at register and configure
     with parent, the readers checking it, the persistence it needs, every built-in's
     declared scope, revoke's marker-path resource, the granter frame at section 6.3, and
     landed delegate. *)
  M1_rev14.rev14 ~check;
  (* M1 to landed 0.8.3.26 (2026-10-13): a dead policy entry still matches and grants
     nothing; a failing handler grant is 403 permission_denied; unregister answers 404
     not_registered off a system/handler; no mint at a caller's request stores an empty
     grant; delegate's subset is not proper; a persisted token is never presented. *)
  M1_rev15.rev15 ~check;
  M1_repin.repin ~check;
  (* K-29-1 (2026-10-16): M1 to carried-request DRAFT 7 on `ecs` -- signed, named responses,
     the closed wrapper, F119 and the width rule, §5.2's new order, the carried request, the
     caller's fold trigger, F108 and (a2). test/m1_draft7.ml. *)
  M1_draft7.draft7 ~check;
  (* K-29-1 alignment (2026-10-16): one reading per split for the M1 cohort, AL-1..AL-7.
     test/m1_align.ml. *)
  M1_align.align ~check;
  (* K-30-1 (2026-10-16): the fold (0.8.3.27, vendored v0.8.3.28) and the three channel
     bindings: the switch removed, the once step after operation-existence, K-1/K-2 on
     every binding, plain and tls13 built and refused where their documents refuse.
     test/m1_fold.ml. *)
  M1_fold.fold ~check;
  (* K-30 reconciliation (2026-10-16): §4.10(g) counted from the first byte on every
     binding (tls13 at the socket), and a closed tls13 session never reads its
     descriptor's next owner. test/m1_recon.ml. *)
  M1_recon.recon ~check;
  (* K-31-1 (2026-10-18): amendment DRAFT 2 of the fold's correction, one group per
     ruling (F128, D-1..D-9 but D-3, F135, Part B, the zero grant token).
     test/m1_amend2.ml. *)
  M1_amend2.amend2 ~check;
  (* K-32-1 (2026-10-18): amendment DRAFT 3, Part D's D-10..D-14 (the absent get on its
     prefix, stated minimums, malformed-wins hash format, the four authoring members on a
     connect EXECUTE, exclude admitted). test/m1_amend3.ml. *)
  M1_amend3.amend3 ~check;
  (* K-33-1 / K-34 / K-35-1 (2026-10-20): 0.8.3.29 (F156, F157, F159) and post-0.8.3.29
     DRAFT 2 (F160 items 1/3/4/6, D-15, D-16, F164, D-17; C-5 proved). test/m1_post29.ml. *)
  M1_post29.post29 ~check;
  (* PT (2026-10-24): pseudocode transcription of §5.2 signature_verifies,
     effective_targets and check_resource_scope at v0.8.3.29, one row per arm not
     already covered exactly. test/m1_pt.ml. *)
  M1_pt.pt ~check;
  (* Core proposal C DRAFT 2 (2026-10-25): no write rule at a signature pointer, carrying
     persists nothing, the read recipe at every reader, `algorithm` ignored, strict
     Ed25519. test/m1_c.ml. *)
  M1_c.c ~check;
  (* Core proposal C DRAFT 5 (2026-10-25): the exact strict set (the ed25519-strict
     corpus), system/signature:keep, no field compared at a pointer, `algorithm` removed,
     unregister keeps the peer's own signatures. test/m1_c5.ml. *)
  M1_c5.c5 ~check;
  (* Core proposal C DRAFTs 6 and 7 (2026-10-26): held is a binding or a declared
     retention, §6.3's tree:put removal, unsupported_key_type at keep. test/m1_c6.ml. *)
  M1_c6.c6 ~check;
  (* Core proposal D DRAFT 2 items 1 and 2 (2026-11-01, K-C-13): extract_peer through
     dispatch_path (NO_PEER), check_grant_covers, dispatch-outbound's refused target, and
     §6.3's put-order rows. test/m1_k13.ml. *)
  M1_k13.k13 ~check;
  (* Core proposals C DRAFT 10 item 3c and D DRAFT 3 item 2 (2026-11-03, K-C-15): a core
     retention ends when the grant or entry it serves is no longer bound; put admission
     after the path check and before the precondition; register's pattern from the
     effective target. test/m1_kc15.ml. *)
  M1_kc15.kc15 ~check;
  (* Core 0.8.3.32 (2026-11-09): X-12, a mint at a caller's request reads the minted side
     locally and the presented capability in its granter's frame (request, configure,
     register; delegate's parent link likewise); X-2, a remote caller's keep is bounded by
     a get of the one path P it names, signs as the author, and is held only at P.
     test/m1_v32.ml. *)
  M1_v32.v32 ~check;
  (* core -K DRAFT 2 + §11.1 and core -I DRAFT 1 amended (2026-11-19, post-0.8.3.33, not
     folded): issuance records, root trust's record and marker pin, the restart, the
     sweep, K7/K8/§11.1 under an injected store failure, and -I's sender rows.
     test/m1_k2.ml (real Peer.dispatch, no key-holder shadow). *)
  M1_k2.k2 ~check;
  (* core 0.8.3.34-.39 (2026-11-27): -K step 4b, nonce, a failed marker, -M, -P, -37-A at
     the sender and reentry_ancestors (test/m1_fold39.ml). *)
  M1_fold39.fold39 ~check;
  (* 2026-12-01: the release drafts -41-A DRAFT 6, -41-B DRAFT 9, -41-C DRAFT 7, the rows
     the candidate oracle does not drive (test/m1_d41.ml). *)
  M1_d41.d41 ~check;
  (* PROPOSAL-POST-0.8.3.42-A DRAFT 3 P4 (2026-12-02): what is pipelined behind an
     authenticate is judged after it, at every binding (test/m1_p4.ml). *)
  M1_p4.p4 ~check;
  (* PROPOSAL-POST-0.8.3.42-A DRAFT 5 (2026-12-02): K-02b-3's hold, K-02b-4's drain and
     §4.2's only-the-first-authenticate, at every binding (test/m1_d5.ml). *)
  M1_d5.d5 ~check;
  (* PROPOSAL-POST-0.8.3.42-A DRAFT 6 (2026-12-02): K-02c-1's count by the unit a binding
     reads whole, (f) met at the decision, the drain's closed list of ends, P7-a, at every
     binding (test/m1_d6.ml). *)
  M1_d6.d6 ~check;
  (* 2026-12-07: core -F DRAFT 1 + Amendment 1 (F3, F3 widened, F6, F-7, F-8), -E DRAFT 2
     Am. 2 (E2a/E2b, E3, E7), -A R8, ported from the go pilot (test/m1_roundf.ml). F1 is
     m1_fold39's inverted "F1" rows. *)
  M1_roundf.roundf ~check;
  (* 2026-12-07: core -G G1 (rows G-1..G-4) and core -F Amendment 2 (F9; rows F-9 and F-10)
     (test/m1_roundg.ml). *)
  M1_roundg.roundg ~check;
  (* 2026-12-07: the M1 alignment round -- A1 revoke/configure call check_grant_covers, A2 a
     non-bytes minted_under does not decode, A3 the no-grant-scope test, A4 the conformance
     handlers off (test/m1_align5.ml). *)
  M1_align5.align5 ~check;
  (* 2026-12-07: K-07f-1 -- -H H1/H2 (H-1..H-3), -F Amendment 3 (F10 F-11, F12 F-12, F13),
     -G G4 (G-5), minted_under null is absent (K5), our drifts 1 (K8) and 3 (K9)
     (test/m1_k07f.ml). *)
  M1_k07f.k07f ~check;
  (* 2026-12-07: K-07g-1 / -F Amendments 4 and 5 -- F17 (F-17), F14 (F-14), F15 (F-15), F16
     (F-16), -H H1 exact (H-4), F-13 (test/m1_k07i.ml). *)
  M1_k07i.k07i ~check;
  (* 2026-12-08: K-08l-1 -- core 0.8.4.11 (arch -08-l §3): created_at at every link, the root
     included, at the request path and every stored-authority walker (V1); §3.10's three types
     published (T3); validity decided from the leaf (O3) (test/m1_k08l.ml). *)
  M1_k08l.k08l ~check;
  (* 2026-12-09: the M1 re-pin 0.8.4.11 -> 0.8.4.13 -- -K K1 (the carrier of a caveat is not
     denied for it), -K K2 (the chain step's passes), -J (register records `expression`;
     dispatch runs only it), -I (its I rows deleted 2026-12-10, -O), §6.9a item 4's seed records, member
     types' presence, revoke's other zero spellings, NEVER_MATCH at request, nine-byte
     varints at three sites (test/m1_r13.ml). Item 11 is m1_rules R-j's rewritten rows. *)
  M1_r13.r13 ~check;
  (* 2026-12-10: the M1 re-pin 0.8.4.13 -> 0.8.4.15 -- core -L (an author's / a single-sig
     granter's key_type this peer does not verify: 400 unsupported_key_type; a multi-granter
     does not count it; params under an unrun format at member types; pre-admission and keep
     rows), -O (m1_r13's I rows deleted), dispatch-outbound's third-peer dial (keystone
     decision) and K-09c-3's expires_at on plain (test/m1_r15.ml). *)
  M1_r15.r15 ~check;

  (* 2026-12-21: core 0.8.4.18 folds -N -- rule 4 of *Mints at a caller's request*, §5.7
     mint_caveats' arithmetic, and request's empty-grants exemption (test/m1_n.ml). *)
  M1_n.n ~check;

  (* THE COUNT IS THE ONLY THING THAT SEPARATES "all green" FROM "nothing ran".
     `fails = 0` is the expected output of a passing suite AND of one whose checks
     were dropped — the examined-zero-things class, which this repo has now hit
     seven times. The floor is raised when checks are added; it is deliberately a
     floor rather than an equality so adding one does not fail the gate.
     175 = 80 (2026-10-01, before the sweep) + 95 SWEEP-RECIPE-0.8.2.31-to-0.8.3.13
     checks (test/m1_rules.ml: 57 for R-a..R-e, 38 for R-g/R-i/R-k/R-l/R-j/R-h).
     176 = + R-S1; 190 = + 14 R-T (SWEEP-RECIPE-0.8.3.13-to-0.8.3.19: 7 cases, each at
     check_permission AND the PD-2 gate); 218 = + 28 R-f′ (SWEEP-RECIPE-0.8.3.13-to-0.8.3.19:
     §4.7's total connect refusal order + §4.6 Hardening's nonce consumption);
     227 = + 9 (same recipe): R-m 4, R-n 2, R-o 1, R-l′ 1, and R-f′'s second 6+7 double.
     228 = + 1 (r_outid): concurrent outbound request_ids are distinct.
     408 = 228 - 26 + 206 (SWEEP-RECIPE-0.8.3.20-to-0.8.3.23): R-g's 12 and R-T's 14
     DELETED (0.8.3.21 withdrew both canonicalizers; R-i's 7 kept, 4 inverted); added
     R-u 66 (incl. 2 wire), gap (a) 2, R-v 20, R-x 67 (codec 40 + a 27-row socket
     table), Tranche A 51 (28 L2 cells, 50 arms, + the table's own shape check) = 206.
     482 = 408 + 74 (cohort reconciliation, 2026-10-02, test/m1_sweep23.ml r_recon):
     R1 4 (invalid_path AFTER verify_request) + 1 wire row (foreign namespace still
     before auth), R2 63 (ill-typed scope fails closed: 4 dimensions x 5 shapes x 3
     sites + 3 antecedents), R3 6 (mint refuses non-text / non-array peers).
     536 = 482 + 54 (2026-10-02, spec 0.8.3.23 §5.5a grant_subset, test/m1_sweep23.ml
     r_ca): R-CA constraint/allowance attenuation, 18 rows (7 accept, 11 refuse) x 3 sites
     (chain walk, mint via request, mint via delegate).
     677 = 536 + 141 (2026-10-03, SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1, the
     post-0.8.3.23 proposal draft rev 1, test/m1_post23.ml): Q-7 22 (depth bound 64:
     11 codec + 11 wire incl. the 20 000-deep and 16 MiB frames and survival), Q-3 15
     (declared-form path guard), Q-1 12 (P-1 re-confirmed: absent/non-map/null
     readings, chain parent link), Q-2 47 (mint readability at configure / request /
     delegate), Q-5 8 (pre-establishment invalid_path; established order), Q-6 25
     (RFC 8949 well-formedness line, over the wire), Q-8 12 (policy peer_pattern forms).
     Q-4 adds none: this peer has no initiator. Amended in place, count unchanged:
     r_x_codec's and r_x_wire's invalid-UTF-8 rows (P-6), r_u_wire's three
     unauthenticated invalid-path rows (P-5), r_ca's mint refusal code (P-2).
     772 = 677 + 95 (2026-10-03, the same recipe's Q-R, the reconciliation after the
     first port, test/m1_qr.ml): R1 14 (a null `peers` / `exclude` is absent), R2 30 (a
     required dimension null or missing is unreadable, at mint and dispatch), R3 15
     (`grants` absent / not an array / a non-map element -> 400), R4 9 (readability
     first, then the peers form test), R5 5 (peer_pattern: hex first, then a Base58
     peer-id), R6 4 (an unreadable dimension the dispatch never consults still
     satisfies nothing), R7 9 (an unreadable grant on either chain link fails the
     subset test), R8 9 (a signed pre-handshake EXECUTE is 401); antecedents
     counted in their items. Re-pointed, count unchanged: M1_rules.drive now dispatches
     on an ESTABLISHED connection (it asserted serving a never-handshaken request);
     three PD-2 / multisig fixtures carried grants with no required dimension.
     776 = 772 + 4 (2026-10-03, Q-R R7 corrected to PER GRANT PAIR): an unreadable
     PARENT grant covers nothing but a readable sibling still may -- the exact
     [good, {..operations: 7..}] parent ALLOW and the only-unreadable-parent DENY, each
     in-process and over the wire; two parent rows re-pointed DENY/403 -> ALLOW/200.
     872 = 776 + 96 (2026-10-05, SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24, spec
     0.8.3.24, test/m1_v24.ml): V-1 46 (a peer-id has the digest length its form
     fixes: mint, received grant, path guard, peer_pattern, positive controls), V-2 22
     (a non-map constraints/allowances is unreadable at dispatch, listing, PD-2), V-3 16
     (one grant_readable with the peers-value test: listing, chain, the predicate), V-4 7
     (no relaxation rescues an unreadable grant), V-5 5 (hex peer_pattern length; row
     only). Re-pointed, count unchanged: m1_sweep23's "derive_peer_id(Ed25519, a 40-byte
     key)" row (0.8.3.24: that digest names no key).
     989 = 872 + 117 (2026-10-05, SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1, the
     post-0.8.3.24 proposal draft rev 1, test/m1_post24.ml): X-1 8 (hex peer_pattern is
     00 + 64 hex), X-5 30 (0xFE allocated by the table; refused only at hello /
     authenticate), X-6 12 (a wrong-length peer_id decodes; step 7), X-7 28 (configure's
     classification order), X-2/X-3 13 (address before verify_request in every state),
     X-9 21 (codec + wire), X-10 5 (generic 503 service_unavailable, connection_broken).
     X-4 none (no initiator). Re-pointed, count unchanged: R-m's 31-byte hello row, R-u's
     0xFE row, Q-3's is_canonical row, Q-5's two established bad-signature rows, Q-8's
     0xFE / "1"x46 / short rows, Q-R R5's three rows, V1h.
     1013 = 989 + 24 (2026-10-06, post-0.8.3.25 rev 3 S-7, test/m1_s7.ml): S7a 7 (a marker
     on any link revokes; revoked_by / expires_at on the marker), S7b 1 (an unresolvable
     link is revoked), S7c 10 (grow-only: no overwrite by revoke, tree put refused 403
     permission_denied, subtree predicate incl. a sibling-prefix negative), S7d 6
     (granter_may_revoke table).
     1023 = 1013 + 10 (2026-10-06, post-0.8.3.25 rev 3 S-13, test/m1_s13.ml): 5 antecedents
     Allow + 5 Deny -- a delegation_caveats block with an unknown key, an ill-typed known
     value, or that is not a map denies, on every link including the presented token.
     1026 = 1023 + 3 (2026-10-06, S-7 grow-only under concurrency, test/m1_s7.ml S7e):
     Store.bind_if_absent binds an empty path, reports false on a bound one, and the
     first binding survives -- revoke writes its marker through it (go b0554cae).
     1090 = 1026 + 64 (2026-10-07, post-0.8.3.25 rev 4, test/m1_rev4.ml): S-7 case (b)
     carried as the target, multi-granter withdrawal and count, the per-revoker quota,
     grow-only withdrawals/; S-13's undeclared constraint key skips the entry. S7d's six
     rows re-pointed from granter_may_revoke to case_b_decide (count unchanged).
     1100 = 1090 + 10 (2026-10-07, test/m1_rev4.ml X: unregister into the grow-only sets,
     M6 on the normal path).
     1156 = 1100 + 56 (2026-10-07, post-0.8.3.25 rev 4 S-10 + core proposal Y-2,
     test/m1_s10.ml): S10 store 25, S10 peer 15 (tree put junk/genuine/junk, F-1 wrong
     slot, ingest, own-signature slots), Y2 15 (one encoding per varint: codec, peer_id,
     hello, authenticate, content_hash); + 1 R-d 6b fixture row (the corrupted slot is
     staged with Store.bind_raw and asserted).
     1157 = 1156 + 1 (2026-10-07, test/m1_rev4.ml B3: a self-held revoke that fails the
     case-(b) predicate is case (a) -- go-the-reference alignment, Q-31; + the marker row).
     1279 = 1157 + 122 (2026-10-08, post-0.8.3.25 core proposal revisions 5 + 6,
     test/m1_rev56.ml): V 26 (S-6/L-18/S-8 validity codes and the skewed predicate),
     U 5 (unregister removes no signature), W 7 (the withdrawal record; the A1 tree:get
     trace), M 7 (marker expires_at = chain's earliest; charged_to), K 44 (S-9 peer key
     revocation), G 6 (multi-granter audience), Q 25 (root-grantee quota, held group,
     pre-threshold withdrawal, restart), N 2 (the K-of-N count over included).
     Re-pointed, count unchanged: every multi-granter fixture now carries `audience`
     (m1_rev4 group_root, selftest mk_cap / mk_cap_grants, m1_rules R-b's ed448 quorum),
     and m1_rev4's N rows read full verification (chain AND not is_revoked).
     Red first: "selftest: 58 of 1277 FAILED" (K20's 2 rows were added after, and
     planted red).
     1299 (run-s2.sh's floor; this one was left at 1279): + 20 for the rev 5/6 fix-up.
     1306 = 1299 - 106 + 113 (2026-10-11, M1 to revision 11's analysis). DELETED with the
     mechanisms they asserted: m1_s7 8 (S7c's subtree predicate and two 403 put rows, S7d's
     six case-(b) rows; S7c +2 re-pointed rows, S7e +1), m1_rev4 51 (case (b) B1/B4-B7,
     withdrawals W/N, grow-only withdrawals G, the quota Q1-Q8, unregister's guard X0-X3),
     m1_rev56 47 (the withdrawal record W, the quota / held group / restart Q, V13, M3,
     K11/K15/K19/K20, G7-G9). ADDED: test/m1_rev11.ml 113 (D 40, D5 4, D8 16, B1 15, B2 6,
     B3 14, B4 9, B5 5, B6 4). Re-pointed, count unchanged: R-b's frame and carried-signature
     rows, R-o, S10y, L6, K4/K5/K9/K10/K12/K13/K18, M1/M2.
     Red first: "selftest: 50 of 1398 FAILED" (m1_rev11 against the revision-6 tree; its two
     granter_frame rows were added after, as the function did not exist).
     1339 = 1306 + 33 (2026-10-11, the revision-11 fix-up; test/m1_fix11.ml): F1 24
     (capability:request bounded by the matched policy entry -- grants and ttl_ms; no
     entry, an empty entry, default, hex/Base58 precedence, MIN_DEFINED rules 2-3), F2 9
     (a live session is an S-9 dependency). Re-pointed, count unchanged: K4-K6, K10/K12
     (m1_rev56) and B3's K/chain rows (m1_rev11) to F2; R-u (6), R-CA, Q-2 and m1_qr's
     wire mint (R1, V1a, X5c) to no matched entry (M1_rules.no_policy).
     Red first: "selftest: 15 of 1339 FAILED".
     1310 = 1339 - 75 + 46 (2026-10-11, M1 to proposal revision 12, which withdraws S-9,
     the marker's revoker and the multi-granter addressee). DELETED with what they
     asserted: m1_rev56 40 (K 36, G2-G5 4), m1_rev11 26 (B3 14, D5 4, D6's
     system/peer/revocations/ rows 6, D7 2), m1_fix11 9 (F2). ADDED: test/m1_rev12.ml 46
     (X1 20, X2 5, X3 7, X4 3, C1 2, C2 4, C3 3, C4 2). Re-pointed, count unchanged: the
     revoker rows S7a, B3, B9, B4 x2 to "names no revoker"; every multi-granter fixture
     to the landed {signers, threshold} (selftest mk_cap / mk_cap_grants, m1_rev4
     group_root, m1_rules R-b, m1_rev56 G1/G6).
     Red first: 38 FAIL rows of 1310 executed (the revision-11 tree; C1-C4 and one X1
     row already held there).
     1417 = 1310 - 12 + 119 (2026-10-12, M1 to proposal revisions 13 + 14). DELETED with
     what they asserted: the marker's expires_at (m1_s7 1, m1_rev56 2, m1_rev11 1, m1_rev12
     3), revision 12's S-8 acceptance arm (m1_rev56 L4), the default self-grant (m1_rules
     R-c 3, m1_rev11 B1 1). ADDED: test/m1_rev14.ml 119. Re-pointed, count unchanged:
     R-d 6e, R-a's caller capability, the in-process delegate fixtures, m1_rev12 C4.
     Red first: "selftest: 61 of 1429 FAILED".
     1423 = 1417 + 6 (2026-10-12, revision 14 B1: system/tree's own grant is [], its /*/*
     get+put is its max_scope = serve bound). Red first: "selftest: 5 of 1423 FAILED".
     1493 = 1423 + 70 (2026-10-13, M1 to landed 0.8.3.26; test/m1_rev15.ml): R1 15 (a
     dead policy entry still matches and grants nothing), R2 13 (a failing handler grant
     is 403 permission_denied), R3 14 (unregister off a system/handler is 404
     not_registered), R4 8 (no empty grant is stored), R5 4, R6 5, R7 5, R9 6.
     Re-pointed, count unchanged: R-d 6e and m1_rev14 B4 x3 / B5 to permission_denied;
     m1_rev14 B4's two in-skew mints to 403 capability_expired; m1_rev11 D6 to 404.
     Red first: "selftest: 28 of 1493 FAILED".
     1499 = 1493 + 6 (2026-10-13, section 4.4 0.8.3.26; test/m1_rev15.ml R1L): a dead
     matched entry's handshake token takes its ttl_ms, never its expires_at.
     Red first: "selftest: 1 of 1499 FAILED".
     1624 = 1499 + 122 + 5 - 2 (2026-10-13, core 0.8.3.26 section 4, the encrypted session):
     test/m1_session.ml 122; R-f′ 33 -> 38; the 8 plaintext framing rows -> 6 at the
     session's frame boundary. See run-s2.sh.
     1645 = 1624 + 21 (2026-10-13, the cohort's session alignment; test/m1_session.ml SA):
     A1 9 (exactly one session proof, both ends), A2 5 (no author off the connect path
     is 401 not_session_author, §4.2a), A3 7 (§3.13 active -> closed, bounded at 64).
     Red first: "selftest: 3 of 1645 FAILED".
     1659 = 1645 + 14 (2026-10-13, close-out B C-2/C-14/B-2; test/m1_session.ml SA):
     A3 7 -> 9 (the connection entry is removed at close, none at boot), B2 12 (an own
     no-scope handler holds no grant and admits nothing). A2 re-pointed to 401
     authentication_failed (C-14). Red first: "selftest: 7 of 1659 FAILED".
     1798 = 1676 (run-s2.sh's floor at dev 43c74816; this one was left at 1659) + 1 (the
     (a2) boundary-EOF row beside the re-pointed mid-frame row) + 121 (2026-10-16, K-29-1,
     carried-request DRAFT 7, test/m1_draft7.ml). Re-pointed, count unchanged: m1_session
     S4's two not_session_author rows -> 400 invalid_request (a carried request with no
     expires_at); the mid-frame EOF row -> Truncated.
     1837 = 1798 + 39 (2026-10-16, K-29-1 alignment AL-1..AL-7, test/m1_align.ml). Red
     first on the DRAFT 7 source: 17 rows. See run-s2.sh.
     1944 = 1837 - 2 + 4 + 105 (2026-10-16, K-30-1, the fold): the two T9 "ON arm" rows
     RETIRED (T1 is that row now, the switch is gone); AL5a/AL5c re-pointed and AL5c
     replaced by AL5d (F127), count unchanged; K-1/K-2's two "absence is accepted" rows
     re-pointed and split by field, 2 -> 6; test/m1_fold.ml 105 (delta, plain, tls13,
     the wire on all three bindings). Re-pointed, count unchanged: T0, T1, and every
     helper that wrote an unsigned answer or an unscoped proof (F2, R-h, Sess.proof_inc).
     1958 = 1944 + 14 (2026-10-16, the post-merge review of the fold): member types over
       every declared member (D2b 7), §6.12 protocol_error (D7 4), PLAIN §7's replayed
       proof (P3 2), TLS13 §3's close_notify only after both CLOSEs (L3 2); and B-2's tree
       (no grant: max_scope does not count) -- S0's two old rows re-pointed into one (-1),
       SA B2, B1 and S10r re-pointed, count unchanged. Each planted red (P-MT, P-PE, P-CN,
       P-B2).
     2062 = 1976 (run-s2.sh's floor; this one was left at 1958) + 86 (2026-10-18, K-31-1,
       amendment DRAFT 2; test/m1_amend2.ml): F128 10, D1 7, D2 21, D4 5, D5 6, D6 13,
       D7 7, D8 6, D9 4, F135 1, PB 5, ZT 1. Re-pointed, count unchanged: m1_align AL2b
       (ping + once -> 501, D-7) and m1_fold D1 (an authored renew + once -> 400, D-6).
     2117 = 2062 + 55 (2026-10-18, K-32-1, amendment DRAFT 3 Part D; test/m1_amend3.ml):
       D10 8, D11 12, D12 8, D13 16, D14 11. Nothing re-pointed. Plants P-D10, P-D11, P-D12,
       P-D13, P-D13S, P-D14 each turned named rows red.
     2134 = 2117 + 17 (2026-10-24, PT: pseudocode transcription of §5.2
       signature_verifies, effective_targets, check_resource_scope at v0.8.3.29;
       test/m1_pt.ml): SV 6, ET 3, CRS 8. Nothing re-pointed. Plants P-PT-SV, P-PT-ET,
       P-PT-CRS each turned named rows red.
     2136 = 2134 + 2 (2026-10-24, PT follow-up: check_resource_scope's hoisted
       unmatchable-grant-exclude test and empty-targets guard removed, §5.2;
       test/m1_pt.ml): PT CRS12, PT CRS13. Plants P-PT-CRS12, P-PT-CRS13 each red.
     2287 = 2273 (run-s2.sh's floor; this one was left at 2136) - 50 + 64 (2026-10-25, core
       proposal C DRAFT 2): RETIRED 50 -- test/m1_s10.ml's S10 store rows and S10w/S10x/S10y
       (36: verify-before-bind, never displaced, reclaim, the slot predicate, the bind_raw
       grep, 400 signature_path_conflict, a put's carried signature bound) and
       test/m1_post29.ml D17 (14); ADDED test/m1_c.ml 64 (C-NOWRITE 17, C-CARRY 9, C-READ 15,
       C-ALG 16 = 3 variants x 5 + 1, C-STRICT 7). Re-pointed, count unchanged: m1_rev11 D8 (the put
       binds NO carried signature), m1_rules R-b (b) (ed448 has no verifier, was "is not
       bound"), S10r (read recipe), m1_rules 6b / m1_amend2 PB (Store.bind, bind_raw gone).
       Plants P-C1, P-C2, P-C3, P-C7 each turned named rows red.
     2369 = 2287 + 82 (2026-10-25, core proposal C DRAFT 5; test/m1_c5.ml): C5-STRICT 19 (the
       11 ed25519-strict vectors through Identity.verify_over + 2 corpus-shape rows + 6
       encoding rows the corpus does not isolate), C5-KEEP 11, C5-REPAIR 11, C5-REQ 21 (10 rows at a peer that met the
       signer and one that did not + their equality), C5-AUTH 6, C5-SHAPE 9, C5-KEPT 5.
       Re-pointed, count unchanged: m1_c C-READ's three relabel rows (now FOUND / valid --
       no field is compared at a pointer), m1_c C-ALG's third variant (adds `algorithm`;
       the peer no longer emits it), m1_draft7 B1 (the response signature has no
       `algorithm`), m1_fold L4 (the tls13 vector frame predates item 7a: compared with the
       one member restored). Plants P-C5-SMALL, P-C5-CANON, P-C5-ID, P-C5-KEEPALL,
       P-C5-FIELD, P-C5-HELD each turned named rows red.
     2408 = 2378 (run-s2.sh's floor; this one was left at 2369: + 9, the M1 DRAFT 5
       agreement) + 30 (2026-10-26, core proposal C DRAFTs 6 and 7; test/m1_c6.ml 27 --
       C6-HELD 5, C6-REMOVE 17, C6-KT 5 -- + m1_rev14 B5 2 + m1_c5 C5-AUTH 1). See run-s2.sh.
     2477 = 2408 + 69 (2026-11-01, K-C-13, core proposal D DRAFT 2 items 1 and 2;
       test/m1_k13.ml): EP 20, PUT 29, PUT-H 20. See run-s2.sh.
     2514 = 2477 + 37 (2026-11-03, K-C-15, core proposals C DRAFT 10 item 3c and D DRAFT 3
       item 2, and §6.2's register pattern; test/m1_kc15.ml): REG 13, CFG 11, PUT 4,
       PUT-H 3, PATTERN 7. See run-s2.sh.
     2579 = 2514 + 65 (2026-11-09, core 0.8.3.32 X-12 and X-2; test/m1_v32.ml 63, m1_c5
       C5-AUTH +2). Re-pointed, count unchanged: every other C5 / C6 keep row to the
       peer's OWN keep road (Peer.signature_keep_own). See run-s2.sh.
     2662 = 2579 + 83 (2026-11-19, core -K DRAFT 2 + §11.1 and core -I DRAFT 1 amended;
       test/m1_k2.ml 83). Re-pointed, count unchanged: the pre-K fixtures that sign roots
       with the peer's own key record them through test/keyholder.ml; KC15's held rows
       read the root as held by its record; the -I rows in m1_v24 V4a (3), m1_sweep23 R-u
       (1) and selftest PD-2 (2) to "sent". See run-s2.sh.
     2728 = 2662 + 66 (2026-11-27, core 0.8.3.34-.39; test/m1_fold39.ml 66): K4b 8, NONCE
       4, MARK 5, M 13, P 16, 37A 9, RA 11 (plants beside the rows they turned red
       in that file). Re-pointed, count unchanged: m1_k2 CHAIN's two record rows (step 4b is not
       a chain step), m1_session S3's bare "nonce" residue needle (the token carries one).
       See run-s2.sh.
     2730 = 2728 + 2 (2026-12-01, core 0.8.3.40-.41): + m1_fold39 "P B1" 2 (a failed
       replacement marker unbinds the fresh issuance record; plant P-B1 turned exactly those
       two red). Re-derived from §2.10, count unchanged (`once` left the core at .40): 17 rows
       that asserted withdrawn `once` behaviour, in m1_draft7 O1/O6/O10, m1_align AL2a/AL2b/AL7,
       m1_fold D1/D2, m1_amend2 D1/D7. See run-s2.sh.
     3135 = 3043 + 92 (2026-12-07, the M1 alignment round: test/m1_align5.ml 92 -- A1 59 (revoke /
       configure call check_grant_covers: wire 12, frame 4, a 21-input x 2-path agreement table
       with its antecedent 43), A2 20 (a non-bytes minted_under does not decode, at both readers
       and the naming), A3 6 (the no-grant-scope test: max_scope does not count), A4 7 (the
       conformance handlers are not consulted with --validate off)). Re-pointed, count unchanged:
       m1_k13 EP (v)'s check_grant_covers fixtures carry a granter (§5.2's frame step). Plants in
       m1_align5's header.
     3043 = 3000 + 43 (2026-12-07, core -G G1 and -F Amendment 2 F9: test/m1_roundg.ml 42 --
       G-4 7, G-1 6, G-2/G-3 7, F-10 10, F-9 12 -- and m1_v24 +1 (V3a's foreign-X row
       re-pointed to DENY by G1, its readability antecedent moved to the local id)). Inverted
       in place, count unchanged: m1_roundf's F3W unresolvable-link row (skip -> error, F9).
       Plants P-G1 / P-F9 in m1_roundg's header.
     3000 = 2918 + 82 (2026-12-07, core -F DRAFT 1 + Amendment 1, -E DRAFT 2 Am. 2, -A R8,
       ported from the go pilot; test/m1_roundf.ml 79: F3 5, F3 CLOSED 5, F3W 18, F6 8, F-7 12,
       F-8 10, E2 5, E3 4, E7 7, R8 5), + m1_fold39 1 (the -P/B1 "P" rows inverted in place to
       "F1", 18 -> 19), + m1_d41 2 (F9's record row inverted to F6, with a revoke control).
       Re-pointed, count unchanged: m1_fix11 "F1 entry ttl_ms 0" (R8: 403 capability_expired,
       nothing recorded) and m1_k2 SWEEP (ttl_ms 1, not 0: R8 refuses the empty interval).
     2918 = 2857 + 61 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 6: K-02c-1's count by the
     unit a binding reads whole, (f) met at the decision, the drain's closed list of ends and
     P7-a, at ecs, tls13, plain, test/m1_d6.ml: G 16, F4 6, X 12, M 12, E 6, P7 3, R 6 (the
     antecedents included); 6 red before (F4), the rest held, each proved by a plant).
     2857 = 2827 + 30 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 5: K-02b-3's hold,
     K-02b-4's drain and only the first authenticate answered, at ecs, tls13, plain,
     test/m1_d5.ml: H 6, D 12, DD 6, F5 6; 10 red before, F5 held already).
     2827 = 2805 + 22 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 3 P4: what is pipelined
     behind an authenticate is judged after it, test/m1_p4.ml: P4-a/P4-b 4 and P4-c 2 at each
     of ecs, tls13, plain, and P4-a/P4-b 4 at ecs under 64 KiB; 12 red on the old count).
     2805 = 2804 + 1 (2026-12-02, 0.8.4 §4.10(i) / -41-B DRAFT 11: a resolver that does not
     answer is inside the dial's one bound, test/m1_d41.ml g14; plant P-G14R red on it).
     2804 = 2802 + 2 (2026-12-01, -41-B G14 DRAFT 10 driven at the transport: the silent and the
     dripping counterpart, test/m1_d41.ml g14; plant P-G14 in its header).
     2802 = 2730 + 72 (2026-12-01, the release drafts -41-A DRAFT 6, -41-B DRAFT 9, -41-C
       DRAFT 7; test/m1_d41.ml 72): Z 23, Z6/R28 13, G9 2, ZH 4, G4M 5, G7 3, F2 7, F4 6, F9 6
       -- the rows the candidate oracle does not drive. Re-pointed, count unchanged: 13
       fixtures that leaned on the store for a chain's identities (G7: B4, D2, PB), on a
       granter-less caller capability at configure (F2: R-u (6), Q-2), on a 33 x 0x01
       "non-matching" expected_hash that is an unrun format (Z2: C6, PUT, PUT-H, KC15), and
       ZT re-derived to Z-h (200). Plants in m1_d41's header. See run-s2.sh.
     MIRRORED in run-s2.sh (SELFTEST_FLOOR) -- raise both. *)
  (* 3211 = 3135 + 1 + 75 (2026-12-07, K-07f-1: test/m1_k07f.ml 75 -- H 12, F-11 4, F-12 10,
     K5 14, F13 12, G-5 4, K8 10, K9 9 -- and m1_roundf's F3 "not an expired root" row split
     in two by -F F10). Rewritten, count unchanged: m1_roundf F3W-X ("still named at
     expires_at + S"), m1_rev14 X3 ("NO grant", our drift 3), m1_rules R-d row 4 (a grant
     scope, our drift 1). Re-pointed to the administrative entry (-F F13): m1_post23 Q-8,
     m1_post24 X7, m1_s7, m1_rev56 case_a_revoke, m1_rev14 B1/B3; to a handler that is
     granted (our drift 3): m1_rules R-c / R-d 7a / R-l', m1_s10 S10r, m1_rev56 U, m1_rev12 C2,
     m1_rev14 B2, m1_rev15 R3 x2, m1_c5 C5-KEPT. Plants in m1_k07f's header. *)
  (* 3213 = 3211 + 2 (K-07f-1 alignment AL4: H1 before the unrun-format test, + control). *)
  (* 3259 = 3213 + 46 (2026-12-07, K-07g-1 / -F Amendments 4-5: test/m1_k07i.ml 46 -- F-17 16,
     F-14 10, F-15 6, F-16 4, H-4 3, F-13 7). Rewritten, count unchanged (-F F14: the naming
     reports itself incomplete instead of an Error): m1_roundf F3 CLOSED x3, F3W x4 (and its
     [named] helper), m1_align5 A2 x4, m1_k07f F-11's helper, F-12 x3, K5 control. Re-pointed
     to the explicit own act [Peer.own_handler_act] (-F F17): selftest F1, m1_rules
     [register_demo]. Plants in m1_k07i's header. *)
  (* 3279 = 3270 + 9 (2026-12-08, core 0.8.4.10 §6.2 Withdrawal, "its `data` not a map
     included": test/m1_k07i.ml F-14 (d) -- antecedent 1, d1 3, d2 1, d3 3, control 1).
     Red first: "selftest: 7 of 3279 FAILED". *)
  (* 3285 = 3279 + 6 (2026-12-08, core 0.8.4 §5.5 Validity, E6 created_at first:
     test/m1_rev11.ml B6 -- future + expired 1, future + empty 2, controls 3).
     Red first: "selftest: 3 of 3285 FAILED". *)
  (* 3325 = 3285 + 40 (2026-12-08, K-08l-1, core 0.8.4.11: test/m1_k08l.ml -- V1a 6, V1b 17,
     T3 11, O3 6; m1_c5's published-type count re-pointed 56 -> 59, count unchanged).
     Red first: "selftest: 24 of 3325 FAILED". *)
  (* 3416 = 3325 + 91 (2026-12-09, the M1 re-pin 0.8.4.11 -> 0.8.4.13: test/m1_r13.ml 91 --
     K1 13, K2 4, J 14, I 19, S5 5, MT 5, RZ 6, NM 7, V9 18 (15 at three sites + 3 decoder)).
     Rewritten, count unchanged: m1_rules R-j (2) and (3) (an established session continues
     after an oversize frame, idle or not), m1_s13's carrier row inverted (Deny -> Allow, -K
     K1), m1_rev11 B6's structural failure moved to the root's caveats. Re-pointed (the body
     bound before register, -J): selftest F1, m1_rules R-d, m1_rev14 B4/B5, m1_rev15 R2/R7,
     m1_d41 F9; m1_k07f H-3's tree-written handler carries `expression`.
     Red first: "selftest: 39 of 3416 FAILED" (36 m1_r13 rows + R-j 2 + S13 1) and
     type-registry 53/54 (system/handler). Plants in m1_r13's header. *)
  (* 3465 = 3416 - 19 + 68 (2026-12-10, the M1 re-pin 0.8.4.13 -> 0.8.4.15: test/m1_r15.ml 68 --
     L1 13, L2 9, L3 3, L4 15, L5 5, L6 3, D 17, E 3). DELETED: m1_r13's I rows (19), -I left the
     core at 0.8.4.15 (-O); their names are in m1_r15's header. Plants in m1_r15's header. *)
  (* 3492 = 3465 + 4 + 23 (2026-12-21): core -C Am. 9 rows 66 and 69 (+4, 2026-12-14, test/m1_amend2,
     m1_fold, m1_r15; the floor was not raised then), and core 0.8.4.18 -N (test/m1_n.ml 23 -- U 12,
     R 6, G 5). Plants in m1_n's header. *)
  let floor = 3492 in
  if !ran < floor then begin
    Printf.printf "selftest: executed %d checks, below the floor of %d — checks were DROPPED\n" !ran floor;
    exit 1
  end;
  if !fails = 0 then Printf.printf "selftest: all %d uncovered-range checks PASS\n" !ran
  else (Printf.printf "selftest: %d of %d FAILED\n" !fails !ran; exit 1)
