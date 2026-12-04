(* The fix-up after the revision-11 round (2026-10-11).

   F1 -- `capability:request` applies the MATCHED POLICY ENTRY (landed 0.8.3.25 section 6.2
         "Evaluation contract for request", steps 3-4; CAP-2's empty entry; section 5.6
         MIN_DEFINED). The request mint checked only the caller's presented capability.
         Now the requested grants must also be a subset of the entry that matches the
         caller (hex, then Base58, then `default` -- the handshake's own
         [Peer.matched_policy_entry]); no entry matched -> that bound does not exist
         ("step 3 only enforces bounds that exist"); an EMPTY entry refuses every
         non-empty request; the entry's `ttl_ms` is a MIN_DEFINED term of the minted
         expires_at.
   F2 -- S-9 retention gains its fourth dependency: A LIVE SESSION with the key. A
         verified self-revocation carried in ANY envelope (another peer's included) for
         a key with a live session here is BOUND, and binding ends that key's sessions.

   Every row drives [Peer.dispatch] on an ESTABLISHED connection. RED first: run against
   the tree before any source changed (see run-s2.sh's floor note). *)

open Entitycore_codec
open M1_rules
open M1_rev4

let u64 k v = (Cbor.Text k, Cbor.Uint v)
let sea = (403, "scope_exceeds_authority")

let tget = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "/*/*" ]
let tput = grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "/*/*" ]

let entry ?ttl pp grants =
  Model.make ~typ:"system/capability/policy-entry"
    (Cbor.Map ([ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array grants) ]
               @ match ttl with Some t -> [ u64 "ttl_ms" t ] | None -> []))

(* One `system/capability:request` by [by] over [conn], presenting [cap] (a token the
   local peer minted [by]). Answers (status, code) and the minted token's lifetime:
   `None (no expires_at) | `Life (expires_at - created_at) | `No_token. *)
let request (p : Peer.t) conn ~(by : Identity.t) ~cap:((cap : Model.entity), caps) ?ttl grants =
  let params =
    Model.make ~typ:"system/capability/request"
      (Cbor.Map ((Cbor.Text "grants", Cbor.Array grants) :: match ttl with Some t -> [ u64 "ttl_ms" t ] | None -> []))
  in
  let exec =
    Wire.make_execute ~request_id:"fix11" ~uri:"system/capability" ~operation:"request" ~params ~author:(h by)
      ~capability:cap.Model.hash ()
  in
  let esig = Identity.sign_entity by exec in
  let env =
    Peer.dispatch p conn
      { Model.root = exec;
        included = inc [ by.Identity.peer_entity; esig; cap; caps; p.Peer.identity.Identity.peer_entity ] }
  in
  let life =
    match env with
    | Some env -> (
        match
          Option.bind (Model.field env.Model.root "result") (fun r ->
              Option.bind (Model.bytes_field (Model.of_cbor r) "token") (fun th -> List.assoc_opt th env.Model.included))
        with
        | Some t -> (
            match Model.uint_field t "created_at", Model.uint_field t "expires_at" with
            | Some c, Some e -> `Life (Int64.sub e c)
            | _, None -> `None
            | None, Some _ -> `No_token)
        | None -> `No_token)
    | None -> `No_token
  in
  (status_code env, life)

let st r = fst r

(* ── F1 -- request is bounded by the matched policy entry ──────────────────────── *)
let f1 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xc1') ~open_grants:false ~conformance:true () in
  let base = abs p "system/capability/policy/" in
  let put_entry path e = Store.bind p.Peer.store ~path:(base ^ path) e in
  let clear path = Store.unbind p.Peer.store ~path:(base ^ path) in
  let c = Identity.of_seed (String.make 32 '\xc2') in
  let cc = establish p c in
  let cap = Peer.mint_token p ~grantee_hash:(h c) ~grants:all_grants () in
  let req ?ttl g = request p cc ~by:c ~cap ?ttl g in
  let chex = Model.hex (h c) in
  (* No entry matches at all: the caller's capability is the only bound. *)
  clear "default";
  row ~check "F1 ANTECEDENT: no entry matched (default removed) -> request tree:put within the caller's cap" (st (req [ tput ])) ok200;
  check "F1 ... no entry, no ttl -> the minted token has no expires_at (unchanged)" (snd (req [ tput ]) = `None);
  (* An exact (hex) entry narrower than the caller's token. *)
  put_entry chex (entry chex [ tget ]);
  row ~check "F1 exact hex entry {tree:get}: request tree:put (inside the caller's cap, outside the entry)" (st (req [ tput ])) sea;
  row ~check "F1 ... request tree:get (inside both) -> 200" (st (req [ tget ])) ok200;
  row ~check "F1 ... request [tree:get, tree:put] -> one grant outside the entry" (st (req [ tget; tput ])) sea;
  row ~check "F1 ... request [] (empty is within any bound) -> 200" (st (req [])) ok200;
  (* CAP-2: an EMPTY matched entry is the ceiling -- every non-empty request fails. *)
  put_entry chex (entry chex []);
  row ~check "F1 EMPTY exact entry: request tree:get" (st (req [ tget ])) sea;
  row ~check "F1 ... EMPTY entry: request [] -> 200" (st (req [])) ok200;
  (* `default` is the fallback when nothing exact matches ... *)
  clear chex;
  put_entry "default" (entry "default" [ tget ]);
  row ~check "F1 default entry {tree:get} only: request tree:put" (st (req [ tput ])) sea;
  row ~check "F1 ... default entry: request tree:get -> 200" (st (req [ tget ])) ok200;
  (* ... and an exact entry suppresses it. *)
  put_entry chex (entry chex [ tput ]);
  row ~check "F1 exact entry {tree:put} suppresses default {tree:get}: request tree:put -> 200" (st (req [ tput ])) ok200;
  row ~check "F1 ... and request tree:get is now outside the matched entry" (st (req [ tget ])) sea;
  clear chex;
  (* The Base58 form matches before default. *)
  put_entry c.Identity.peer_id (entry c.Identity.peer_id [ tput ]);
  row ~check "F1 Base58 entry {tree:put} suppresses default: request tree:put -> 200" (st (req [ tput ])) ok200;
  row ~check "F1 ... request tree:get outside the Base58 entry" (st (req [ tget ])) sea;
  clear c.Identity.peer_id;
  (* The matched entry's ttl_ms is a MIN_DEFINED term (section 5.6 rules 1-3). *)
  put_entry "default" (entry ~ttl:5_000L "default" [ tget ]);
  check "F1 entry ttl_ms 5000, no request ttl -> expires_at = created_at + 5000" (req [ tget ] = (ok200, `Life 5_000L));
  check "F1 ... request ttl_ms 1000 < entry's -> 1000" (req ~ttl:1_000L [ tget ] = (ok200, `Life 1_000L));
  check "F1 ... request ttl_ms 60000 > entry's -> clamped to 5000, still 200" (req ~ttl:60_000L [ tget ] = (ok200, `Life 5_000L));
  put_entry "default" (entry ~ttl:0L "default" [ tget ]);
  check "F1 entry ttl_ms 0 -> expires_at = created_at (rule 2: expire immediately)" (req [ tget ] = (ok200, `Life 0L));
  put_entry "default" (entry ~ttl:(-2L) "default" [ tget ]);
  check "F1 entry ttl_ms 2^64-2 overflows created_at + ttl -> the term is DROPPED (rule 3): no expires_at" (req [ tget ] = (ok200, `None));
  put_entry chex (entry ~ttl:9_000L chex [ tget ]);
  check "F1 an exact entry's ttl_ms (9000), not default's -> 9000" (req [ tget ] = (ok200, `Life 9_000L));
  put_entry chex (entry chex [ tget ]);
  check "F1 an exact entry with NO ttl_ms suppresses default's ttl_ms -> no expires_at" (req [ tget ] = (ok200, `None));
  (* The caller's capability expiry is still a term. *)
  clear chex;
  put_entry "default" (entry ~ttl:60_000L "default" [ tget ]);
  let created = Peer.now_ms () in
  let short = Peer.mint_token p ~grantee_hash:(h c) ~created_at:created ~expires_at:(Int64.add created 3_600_000L) ~grants:all_grants () in
  (match request p cc ~by:c ~cap:short [ tget ] with
   | (200, ""), `Life l -> check "F1 caller cap expiring in 1 h, entry ttl 60 s -> the entry's 60000 wins" (l = 60_000L)
   | _ -> check "F1 caller cap expiring in 1 h, entry ttl 60 s -> the entry's 60000 wins" false);
  put_entry "default" (entry ~ttl:7_200_000L "default" [ tget ]);
  (match request p cc ~by:c ~cap:short [ tget ] with
   | (200, ""), `Life l -> check "F1 ... entry ttl 2 h, caller cap 1 h -> the caller's expiry wins (< 2 h)" (l <= 3_600_000L)
   | _ -> check "F1 ... entry ttl 2 h, caller cap 1 h -> the caller's expiry wins (< 2 h)" false);
  (* The entry never widens the caller's cap. *)
  let narrow = Peer.mint_token p ~grantee_hash:(h c) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "request" ] ~resources:[ "*" ]; tget ] () in
  put_entry chex (entry chex [ tget; tput ]);
  row ~check "F1 entry {get, put} wider than the caller's cap {request, get}: request tree:put" (st (request p cc ~by:c ~cap:narrow [ tput ])) sea

(* ── F2 -- a live session is a dependency (S-9 retention) ──────────────────────── *)
let f2 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xc3') ~open_grants:true ~conformance:true () in
  let l = p.Peer.identity in
  let k = Identity.of_seed (String.make 32 '\xc4') in
  let kc = establish p k in
  let kclosed = ref false in
  kc.Peer.close_session <- Some (fun () -> kclosed := true);
  let kcap, kcaps = Peer.mint_token p ~grantee_hash:(h k) ~grants:M1_rev11.wide () in
  let k_send () = M1_rev11.wire p kc ~by:k ~cap_h:kcap.Model.hash [ kcap; kcaps; l.Identity.peer_entity ] in
  row ~check "F2 ANTECEDENT: K (live session here) is served" (k_send ()) ok200;
  let o = Identity.of_seed (String.make 32 '\xc5') in
  let oc = establish p o in
  let ocap, ocaps = Peer.mint_token p ~grantee_hash:(h o) ~grants:M1_rev11.wide () in
  let o_send extra = M1_rev11.wire p oc ~by:o ~cap_h:ocap.Model.hash ([ ocap; ocaps; l.Identity.peer_entity ] @ extra) in
  let krv, krvs = M1_rev11.rev_of k in
  row ~check "F2 O's request carrying K's self-revocation is served (it is not O's)" (o_send [ krv; krvs; k.Identity.peer_entity ]) ok200;
  check "F2 K has a live session here: its revocation is BOUND"
    (match at p (M1_rev11.rev_path p k) with Some e -> e.Model.hash = krv.Model.hash | None -> false);
  check "F2 ... and K's live session ended when it was bound" !kclosed;
  row ~check "F2 ... K's next request on its session is refused" (k_send ()) M1_rev11.pr403;
  row ~check "F2 ... K's next authenticate" (fst (M1_rev11.auth p k)) M1_rev11.pr401;
  (* A key whose session has CLOSED (the transport's session_closed) has no live session. *)
  let j = Identity.of_seed (String.make 32 '\xc6') in
  let jc = establish p j in
  Peer.session_closed p jc;
  let jrv, jrvs = M1_rev11.rev_of j in
  row ~check "F2 ANTECEDENT: O carries J's revocation (J's session closed)" (o_send [ jrv; jrvs; j.Identity.peer_entity ]) ok200;
  check "F2 a key whose session CLOSED (nothing else depends on it): not kept" (at p (M1_rev11.rev_path p j) = None);
  row ~check "F2 ... J authenticates again without it" (fst (M1_rev11.auth p j)) ok200

let fix11 ~check =
  List.iter (fun (n, f) -> M1_rev11.guard ~check n f) [ ("F1", f1); ("F2", f2) ]
