(* core 0.8.4.18 folds -N (2026-12-21): "a mint at a caller's request passes on no more than the
   capability could". Read as text in protocol-generator/shared/spec-data/v0.8.4.18/
   ENTITY-CORE-PROTOCOL.md (968d25c5...): §5.7 `mint_caveats`, §6.2 *Mints at a caller's
   request* rule 4, `request` steps 2a and 4, `configure`'s Order, `register`'s pseudocode,
   §4.4's handshake paragraph.

     U   [Capability.mint_caveats] itself: the depth a minted token carries is the least, over
         the chain, of D_j - (j + 1); the ttl bound is the least max_delegation_ttl; a denial
         (no_delegation, a depth exhausted at any link, a caveat not understood on the leaf)
         carries depth 0 and keeps the ttl (Am. 5).
     R   `request` (step 2a): a denying chain is 403 capability_denied with no token, unless the
         ask's grants are empty, which mint and carry depth 0; an admitted chain's token
         carries the depth that remains. Driven by [Peer.dispatch] on an established
         connection. The oracle's CAVEAT-MINT-1..10 rows drive the rest on the wire (request,
         configure, register, the handshake); no oracle row drives the empty-grants request.

   PLANTS (measured 2026-12-21; each one src/ edit, the whole selftest run, src/ restored):
     P-N-OFF0  mint_caveats' depth term D_j - j                       -> U depth rows red
     P-N-OFF2  mint_caveats' depth term D_j - (j + 2)                 -> U depth rows red
     P-N-DEN0  a denial carries no depth                              -> U denial rows, R empty-grants row red
     P-N-REQ   mint_bounded's rule-4 refusal dropped                  -> R deny row red
     P-N-EMPTY the refusal applied to an empty ask too                -> R empty-grants row red
     P-N-REGD  register's rule-4 refusal dropped                      -> G deny rows red (no oracle row)
     P-N-HOP   stored_mint_chain follows `parent` only                -> H deny row red (no oracle row)
     P-V-HOP   minted_under_live reads the named token's chain only   -> V H2 and H3 rows red (no oracle row)
   Measured by the oracle instead (census of the planted tree, capability category):
     P-N-CFG   configure's rule-4 arm dropped        -> caveat_mint_configure_under_no_delegation_refused
     P-N-REG   register's ttl term dropped            -> caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry
     P-N-HS    the handshake carries nothing           -> caveat_mint_handshake_* x2 + _ttl_clamp_
     P-N-HS0   a denial carries no depth (as DEN0)     -> caveat_mint_handshake_under_a_denying_chain_carries_depth_zero *)

open Entitycore_codec

module Peer = Keyholder.Peer_k
open M1_rules
open M1_rev4

let tget = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "/*/*" ]

(* ── U: mint_caveats ─────────────────────────────────────────────────────────── *)

let tok ?caveats () =
  Model.make ~typ:"system/capability/token"
    (Cbor.Map
       ((Cbor.Text "created_at", Cbor.Uint 1L)
        :: match caveats with Some c -> [ (Cbor.Text "delegation_caveats", Cbor.Map c) ] | None -> []))

let depth d = (Cbor.Text "max_delegation_depth", Cbor.Uint d)
let ttl t = (Cbor.Text "max_delegation_ttl", Cbor.Uint t)
let nodeleg = (Cbor.Text "no_delegation", Cbor.Bool true)

let carry chain =
  let now = Peer.now_ms () in
  let c = Capability.mint_caveats ~f:now ~created_at:now chain in
  (c.Capability.denied, c.Capability.ttl, c.Capability.depth)

let u ~check =
  let r name got want = check ("N U " ^ name) (got = want) in
  r "no caveats on any link -> admitted, no ttl, no depth" (carry [ tok (); tok () ]) (false, None, None);
  r "leaf max_delegation_depth 2 -> the token carries 1" (carry [ tok ~caveats:[ depth 2L ] (); tok () ]) (false, None, Some 1L);
  r "leaf max_delegation_depth 1 -> the token carries 0" (carry [ tok ~caveats:[ depth 1L ] (); tok () ]) (false, None, Some 0L);
  r "leaf max_delegation_depth 0 -> denied, depth 0" (carry [ tok ~caveats:[ depth 0L ] () ]) (true, None, Some 0L);
  r "a link one hop above the leaf at depth 2 -> the token carries 0 (2 - 2)"
    (carry [ tok (); tok ~caveats:[ depth 2L ] (); tok () ]) (false, None, Some 0L);
  r "... at depth 3 -> the token carries 1 (3 - 2, CAVEAT-MINT-5b)"
    (carry [ tok (); tok ~caveats:[ depth 3L ] (); tok () ]) (false, None, Some 1L);
  r "... at depth 1 -> denied (the mint would stand two hops below it)"
    (carry [ tok (); tok ~caveats:[ depth 1L ] (); tok () ]) (true, None, Some 0L);
  r "the least term over the chain: leaf 5, the link above it 2 -> 0"
    (carry [ tok ~caveats:[ depth 5L ] (); tok ~caveats:[ depth 2L ] () ]) (false, None, Some 0L);
  r "leaf no_delegation -> denied, depth 0" (carry [ tok ~caveats:[ nodeleg ] () ]) (true, None, Some 0L);
  r "the ttl bound is the least max_delegation_ttl over the chain, and is not a depth"
    (carry [ tok ~caveats:[ ttl 60000L ] (); tok ~caveats:[ ttl 30000L ] () ]) (false, Some 30000L, None);
  r "a denial keeps the ttl (Am. 5): no_delegation with max_delegation_ttl 5000"
    (carry [ tok ~caveats:[ nodeleg; ttl 5000L ] () ]) (true, Some 5000L, Some 0L);
  r "a caveat not understood on the leaf (an unknown key) -> denied"
    (carry [ tok ~caveats:[ (Cbor.Text "x_unknown", Cbor.Bool true) ] () ]) (true, None, Some 0L)

(* ── R: request (step 2a) ────────────────────────────────────────────────────── *)

(* One `system/capability:request` by [by] presenting [cap]: (status, code) and the minted
   token's max_delegation_depth (`Absent where it carries none, `No_token where none came). *)
let request (p : Peer.t) conn ~(by : Identity.t) ~cap:((cap : Model.entity), caps) grants =
  let params = Model.make ~typ:"system/capability/request" (Cbor.Map [ (Cbor.Text "grants", Cbor.Array grants) ]) in
  let exec =
    Wire.make_execute ~request_id:"m1n" ~uri:"system/capability" ~operation:"request" ~params ~author:(h by)
      ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let env =
    Peer.dispatch p conn
      { Model.root = exec;
        included = inc [ by.Identity.peer_entity; Identity.sign_entity by exec; cap; caps; p.Peer.identity.Identity.peer_entity ] }
  in
  let carried =
    match
      Option.bind env (fun env ->
          Option.bind (Model.field env.Model.root "result") (fun r ->
              Option.bind (Model.bytes_field (Model.of_cbor r) "token") (fun th -> List.assoc_opt th env.Model.included)))
    with
    | None -> `No_token
    | Some t -> (
        match Option.bind (Model.field t "delegation_caveats") (fun c -> Model.map_get c "max_delegation_depth") with
        | Some (Cbor.Uint d) -> `Depth d
        | _ -> `Absent)
  in
  (status_code env, carried)

let r ~check =
  let p = Peer.create ~seed:(String.make 32 '\xd1') ~open_grants:false ~conformance:true () in
  let c = Identity.of_seed (String.make 32 '\xd2') in
  let cc = establish p c in
  let under d = Peer.mint_token p ~grantee_hash:(h c) ?max_delegation_depth:d ~grants:all_grants () in
  let show ((s, c), d) = Printf.sprintf "%d %s %s" s c (match d with `No_token -> "no token" | `Absent -> "absent" | `Depth x -> Int64.to_string x) in
  let row name got want =
    if got <> want then Printf.printf "  N R got %s for: %s\n" (show got) name;
    check ("N R " ^ name) (got = want) in
  let row_st name ((gs, gc) as got) want =
    if got <> want then Printf.printf "  N R got %d %s for: %s\n" gs gc name;
    check ("N R " ^ name) (got = want) in
  (* ORDER: step 2a precedes step 3. The peer's `default` entry caps tree:get, so this ask is
     scope_exceeds_authority under an admitted chain; under a denying one rule 4 answers first. *)
  row_st "ORDER antecedent: the default entry in place, an admitted chain -> 403 scope_exceeds_authority"
    (fst (request p cc ~by:c ~cap:(under None) [ tget ])) (403, "scope_exceeds_authority");
  row_st "ORDER: the default entry in place, a denying chain -> 403 capability_denied (step 2a before step 3)"
    (fst (request p cc ~by:c ~cap:(under (Some 0L)) [ tget ])) (403, "capability_denied");
  (* from here no policy entry matches, so the caller's capability is the only scope bound
     (step 3 "only enforces bounds that exist") *)
  Store.unbind p.Peer.store ~path:(abs p "system/capability/policy/default");
  row "a presented root carrying max_delegation_depth 0 (a chain that denies): request [tree:get] -> 403 capability_denied, no token"
    (request p cc ~by:c ~cap:(under (Some 0L)) [ tget ]) ((403, "capability_denied"), `No_token);
  row "... the same chain, an EMPTY ask -> 200, the token carries max_delegation_depth 0 (rule 4 does not refuse it)"
    (request p cc ~by:c ~cap:(under (Some 0L)) []) ((200, ""), `Depth 0L);
  row "a presented root at max_delegation_depth 2: request [tree:get] -> 200, the token carries 1"
    (request p cc ~by:c ~cap:(under (Some 2L)) [ tget ]) ((200, ""), `Depth 1L);
  row "CONTROL: a presented root with no caveats -> 200, the token carries no delegation_caveats"
    (request p cc ~by:c ~cap:(under None) [ tget ]) ((200, ""), `Absent)

(* ── G: register (rule 4's refusal) ──────────────────────────────────────────── *)

(* No oracle row drives `register` under a denying chain (CAVEAT-MINT-8 drives its ttl clamp
   only; measured 2026-12-21: dropping the refusal turned no oracle row red), so it is held
   here. *)
let g ~check =
  let p = Peer.create ~seed:(String.make 32 '\xd3') ~open_grants:false () in
  let c = Identity.of_seed (String.make 32 '\xd4') in
  let reg pat requested d =
    let cap, caps =
      Peer.mint_token p ~grantee_hash:(h c) ?max_delegation_depth:d
        ~grants:[ M1_k07i.reg_at pat; M1_k07i.tree_get_app ] ()
    in
    Sess.code_of
      (Peer.register p ~authority:(`Presented (Some cap)) ~included:[ (cap.Model.hash, cap); (caps.Model.hash, caps) ]
         (M1_k07i.reg_exec p pat ~requested))
  in
  let row name got want =
    if got <> want then Printf.printf "  N G got %d %s for: %s\n" (fst got) (snd got) name;
    check ("N G " ^ name) (got = want) in
  row "a denying chain (max_delegation_depth 0), requested_scope [tree:get] -> 403 capability_denied"
    (reg "app/n/g1" [ M1_k07i.tree_get_app ] (Some 0L)) (403, "capability_denied");
  check "N G ... nothing installed" (not (M1_k07i.installed p "app/n/g1"));
  row "... the same chain, an EMPTY requested_scope -> 200 (an empty grant passes nothing on)"
    (reg "app/n/g2" [] (Some 0L)) (200, "");
  row "CONTROL: an admitted chain (no caveats), requested_scope [tree:get] -> 200"
    (reg "app/n/g3" [ M1_k07i.tree_get_app ] None) (200, "");
  check "N G CONTROL: ... installed" (M1_k07i.installed p "app/n/g3")

(* ── H: a handler's own-behalf mints, two hops down (decided 2026-12-21) ─────────── *)

(* [Peer.stored_mint_chain]: a caller holding C with max_delegation_depth 2 registers H1 (grant
   G1, minted under C). H1, on its own behalf, registers H2 (chain [G1; C]: C at depth 1,
   admitted). H2, on its own behalf, asks to register H3: read transitively the chain is
   [G2; G1; C], C at depth 2 -- denied; read as the named token's §5.5 chain alone it is [G2; G1]
   and C's caveat drops out. No oracle row drives it: own-behalf has no wire road.
   PLANT P-N-HOP (follow `parent` only) -> the deny row red. *)
let hops ~check =
  let p = Peer.create ~seed:(String.make 32 '\xd5') ~open_grants:false () in
  let c = Identity.of_seed (String.make 32 '\xd6') in
  let regn = M1_k07i.reg_at "app/n/*" in
  let cap, caps = Peer.mint_token p ~grantee_hash:(h c) ~max_delegation_depth:2L ~grants:[ regn ] () in
  let row name got want =
    if got <> want then Printf.printf "  N H got %d %s for: %s\n" (fst got) (snd got) name;
    check ("N H " ^ name) (got = want) in
  row "antecedent: the caller registers H1 under C (depth 2) -> 200"
    (Sess.code_of
       (Peer.register p ~authority:(`Presented (Some cap)) ~included:[ (cap.Model.hash, cap); (caps.Model.hash, caps) ]
          (M1_k07i.reg_exec p "app/n/h1" ~requested:[ regn ])))
    (200, "");
  row "H1 on its own behalf registers H2 (chain [G1; C], C at depth 1) -> 200"
    (Sess.code_of (Peer.handler_own_act p ~handler_pattern:"app/n/h1" (M1_k07i.reg_exec p "app/n/h2" ~requested:[ regn ])))
    (200, "");
  row "H2 on its own behalf, a non-empty grant: chain [G2; G1; C], C at depth 2 -> 403 capability_denied"
    (Sess.code_of (Peer.handler_own_act p ~handler_pattern:"app/n/h2" (M1_k07i.reg_exec p "app/n/h3" ~requested:[ regn ])))
    (403, "capability_denied");
  row "CONTROL: ... an EMPTY grant scope -> 200"
    (Sess.code_of (Peer.handler_own_act p ~handler_pattern:"app/n/h2" (M1_k07i.reg_exec p "app/n/h4" ~requested:[])))
    (200, "")

(* ── V: rule 3's provenance read, through every own-behalf hop (decided 2026-12-21) ─── *)

(* [Peer.minted_under_live], read by dispatch ([Peer.own_grant_verdict]): a caller holding C
   registers H1 (grant G1, minted under C); H1, on its own behalf, registers H2 (G2, minted under
   G1); H2 registers H3 (G3, minted under G2). C is revoked. Rule 3: "Revoking the caller's token
   revokes what it minted", and the reader "checks every link of its chain". Read transitively
   (the walk follows `minted_under` at every hop, as rule 4's does, F370) G2 and G3 are dead: their
   chains reach C. Read as the named token's §5.5 chain alone, G2's chain is [G1], G1 is neither
   revoked nor expired, and H2 still runs on authority its caller has lost. No oracle row drives
   it: own-behalf has no wire road.
   PLANT P-V-HOP (minted_under_live reads the named token's chain only) -> the H2 and H3 rows red. *)
let provenance ~check =
  let p = Peer.create ~seed:(String.make 32 '\xd7') ~open_grants:false () in
  let c = Identity.of_seed (String.make 32 '\xd8') in
  let regn = M1_k07i.reg_at "app/v/*" in
  let cap, caps = Peer.mint_token p ~grantee_hash:(h c) ~grants:[ regn ] () in
  let row name got want =
    if got <> want then Printf.printf "  N V got %d %s for: %s\n" (fst got) (snd got) name;
    check ("N V " ^ name) (got = want) in
  let live pat = match Peer.own_grant_verdict p pat with Ok _ -> (200, "") | Error o -> Sess.code_of o in
  row "antecedent: the caller registers H1 under C -> 200"
    (Sess.code_of
       (Peer.register p ~authority:(`Presented (Some cap)) ~included:[ (cap.Model.hash, cap); (caps.Model.hash, caps) ]
          (M1_k07i.reg_exec p "app/v/h1" ~requested:[ regn ])))
    (200, "");
  row "antecedent: H1 on its own behalf registers H2 -> 200"
    (Sess.code_of (Peer.handler_own_act p ~handler_pattern:"app/v/h1" (M1_k07i.reg_exec p "app/v/h2" ~requested:[ regn ])))
    (200, "");
  row "antecedent: H2 on its own behalf registers H3 -> 200"
    (Sess.code_of (Peer.handler_own_act p ~handler_pattern:"app/v/h2" (M1_k07i.reg_exec p "app/v/h3" ~requested:[ regn ])))
    (200, "");
  row "CONTROL: before the revocation H3's grant is live" (live "app/v/h3") (200, "");
  M1_fold39.bind_marker p cap;
  row "C revoked: H1's grant (minted under C) -> 403 permission_denied" (live "app/v/h1") (403, "permission_denied");
  row "C revoked: H2's grant (minted under G1, under C) -> 403 permission_denied" (live "app/v/h2") (403, "permission_denied");
  row "C revoked: H3's grant (three hops below C) -> 403 permission_denied" (live "app/v/h3") (403, "permission_denied")

let n ~check =
  u ~check;
  r ~check;
  g ~check;
  hops ~check;
  provenance ~check
