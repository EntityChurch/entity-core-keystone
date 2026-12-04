%% entity-core-protocol-oz — §1.4 PD-2 unit gate.
%%
%% ⛔ THIS IS THE ONLY THING THAT MEASURES THE RULE. §1.4's outbound sub-dispatch gate has
%% NO wire-observable surface: §6.8 says the defect is "wire-invisible, because both
%% readings produce a well-formed response and differ only in which authority was
%% consulted", and a sub-dispatch that SUCCEEDS cannot report that the grant was read too
%% loosely. The oracle's `dispatch_outbound_*` checks going green is not evidence for any
%% of it, and `tools/arc-probe` files the PD-2 arm under `notDriven` outright. Deleting this
%% step does not turn a number red; it silently stops measuring a security rule.
%%
%% Wired into `make pd2`, which `run-s2.sh` invokes as a second goal, so a silently-dropped
%% test fails the S2 axis. This peer has no `run-s3.sh` (one of seven), so the gate rides a
%% target the peer actually has — and every outcome reaches `Application.exit` below,
%% because a step whose verdict is PRINTED and not TESTED is a gate that cannot go red.
%%
%% What each group is for, and why the obvious version of it is inert:
%%
%%   R3  peerRelativeOf — the discriminating input is an ABSOLUTE path whose first segment
%%       is NOT a peer-id. `f("system/protocol/connect") == "system/protocol/connect"`
%%       returns at the leading-slash guard and never reaches the conditional strip, so a
%%       test built from it certifies the absence of the thing it was written to find.
%%   R4  grantPathFor — both spellings must land on ONE key; the absolute one is what §6.6's
%%       tree walk answers, and doubling the peer segment fails closed as "no handler grant".
%%   R8  the quorum needs THREE cases and the ANTECEDENT is the load-bearing one: it pins
%%       that the very same quorum DOES verify in the LOCAL frame, so the refusal in the
%%       foreign frame is attributable to §1.4 and not to a fixture §5.5's M6 was rejecting
%%       anyway. The fixture therefore has BOTH the local peer and the target as signers.
%%       VERIFY THIS GROUP BY PLANTING THE GUARD AWAY: delete `RootPeer == LocalPeer` in
%%       capability.oz's VerifyChainRootedAt and rows R8-2/R8-3 MUST redden. Three cases
%%       all green with the guard dead is the measured failure mode on `sql`.
%%   R9  clause 1 is unobservable with a foreign-minted fixture — with target == local the
%%       root frame is local too, so root trust already refuses a target-minted chain. The
%%       discriminating fixture is a SELF-minted credential, with an antecedent proving it
%%       verifies in the local frame.
%%   R10 ONE BYPASS ROW PER DIMENSION — four, not one. The handler pattern and the resource
%%       target are derived from the SAME peer-relative string, so a single bypass row
%%       leaves whole dimensions unmeasured: deleting Dimension 1 entirely left all four
%%       cases of the recipe's table green on `io`, and deleting the resource dimension
%%       reddened nothing on `sql`. Rows R10-2..R10-5 decouple the pattern from the resource
%%       and each fails EXACTLY ONE dimension, so deleting any one dimension reddens one row.
%%   R14 read the BOUND entity, not the table that mints it: assert `operations` is ["echo"]
%%       and not `*` or empty. An empty grant and a wide grant fail in opposite directions
%%       and both look fine — wide is the one that ships, because the smoke stays green and
%%       the BYPASS case cannot fire.
%%   R1  "never a silently shorter list" is untestable with a one-member malformed array —
%%       both readings answer the empty list. The discriminator is one GOOD member plus one
%%       BAD one, and the three rejection branches are driven separately.
%%
%% Every accessor below is TOTAL on `absent`. A regression that leaves the scaffold grant
%% unbound must produce a named FAIL, not an exception out of the fixture block: a test that
%% dies before it reports cannot say WHICH case died.
%%
%% Usage: ozengine build/pd2.ozf <daemon>
functor
import
   System Application
   Crypto at 'crypto.ozf'
   Peer at 'peer.ozf'
   Id at 'identity.ozf'
   Ent at 'entity.ozf'
   Val at 'val.ozf'
   Cap at 'capability.ozf'
   Store at 'store.ozf'
   Wire at 'wire.ozf'
define
   %% the number of cases below. A FLOOR, not a comment: "all green" and "nothing ran"
   %% print the same string without one.
   Expected = 40

   fun {Rep N X} if N =< 0 then nil else X|{Rep N-1 X} end end

   Pass = {NewCell 0}
   Fails = {NewCell nil}

   proc {Chk Name Got Want}
      if Got == Want then Pass := @Pass + 1
      else
         Fails := (Name#": got "#{Value.toVirtualString Got 5 40}
                   #" want "#{Value.toVirtualString Want 5 40})|@Fails
      end
   end

   %% The narrow scaffold grant GUIDE-CONFORMANCE §7a.1 requires of dispatch-outbound.
   %% Spelled here independently of Peer's own table on purpose: a control that reads the
   %% value under test is not a control.
   fun {NarrowGrant}
      {Cap.mkGrant ["system/validate/echo"]
                   ["system/handler/system/validate/echo"]
                   ["echo"]
                   absent}
   end

   %% a single-signature token: granter and grantee are identity HASHES
   fun {MkCap GranterH GranteeH Grants}
      {Ent.make "system/capability/token"
       map([{Val.mkPair "granter" bytes(GranterH)}
            {Val.mkPair "grantee" bytes(GranteeH)}
            {Val.mkPair "grants" arr(Grants)}
            {Val.mkPair "created_at" int({Cap.nowMs})}])}
   end

   %% a §3.6 K-of-N quorum-rooted token
   fun {MkMultiCap Signers Threshold GranteeH Grants}
      {Ent.make "system/capability/token"
       map([{Val.mkPair "granter"
             map([{Val.mkPair "signers" arr({Map Signers fun {$ H} bytes(H) end})}
                  {Val.mkPair "threshold" int(Threshold)}])}
            {Val.mkPair "grantee" bytes(GranteeH)}
            {Val.mkPair "grants" arr(Grants)}
            {Val.mkPair "created_at" int({Cap.nowMs})}])}
   end

   %% ── total accessors ──
   NoGrant = grant(handlers:absent resources:absent operations:absent peers:absent)
   fun {NGrants Token}
      if Token == absent then ~1 else {Length {Cap.grantsOfToken Token}} end
   end
   fun {FirstGrantOf Token}
      Gs = if Token == absent then nil else {Cap.grantsOfToken Token} end
   in
      case Gs of nil then NoGrant
      [] G|_ then G
      end
   end
   fun {InclOf S} if S == absent then absent else S.incl end end
   fun {FirstHashOf L} case L of nil then absent [] X|_ then {Ent.hash X} end end

   Args = {Application.getArgs plain}
in
   case Args of DaemonPath|_ then
      {Crypto.init DaemonPath}
      local
         I0 = {Id.ofSeed {Rep 32 17}}     % 0x11 — the LOCAL peer
         I1 = {Id.ofSeed {Rep 32 34}}     % 0x22 — the TARGET peer
         I2 = {Id.ofSeed {Rep 32 51}}     % 0x33 — a third party
         H0 = {Id.idHash I0}
         H1 = {Id.idHash I1}
         H2 = {Id.idHash I2}
         Local = {Id.peerId I0}
         TargetPeer = {Id.peerId I1}
         ThirdPeer = {Id.peerId I2}
         St = {Store.new}          % empty: nothing resolves that `included` does not carry

         %% the ordinary reentry credential: minted BY THE TARGET, naming the LOCAL peer as
         %% grantee, with no `peers` scope — "you may dispatch back to me".
         Cred = {MkCap H1 H0 [{NarrowGrant}]}
         CredInc = [Cred {Id.peerEntity I1} {Id.peerEntity I0} {Id.sign I1 Cred}]
         %% the same, minus the cap signature: the chain must become unverifiable.
         CredIncNoSig = [Cred {Id.peerEntity I1} {Id.peerEntity I0}]
         %% target-minted, granted to SOMEONE ELSE (clause 4).
         Foreign = {MkCap H1 H2 [{NarrowGrant}]}
         ForeignInc = [Foreign {Id.peerEntity I1} {Id.peerEntity I2} {Id.sign I1 Foreign}]
         %% SELF-minted — clause 1's only discriminating fixture.
         SelfCred = {MkCap H0 H0 [{NarrowGrant}]}
         SelfInc = [SelfCred {Id.peerEntity I0} {Id.sign I0 SelfCred}]
         %% target-minted, but relaxing Dimension 4 to a peer that is NOT the target.
         CredThird = {MkCap H1 H0
                      [{Cap.mkGrant ["system/validate/echo"]
                                    ["system/handler/system/validate/echo"]
                                    ["echo"]
                                    [ThirdPeer]}]}
         CredThirdInc = [CredThird {Id.peerEntity I1} {Id.peerEntity I0}
                         {Id.sign I1 CredThird}]
         %% a K-of-2 quorum the LOCAL peer IS a member of, BOTH members signed, granted to
         %% the local peer — so every clause but §1.4's own is satisfied.
         MsCap = {MkMultiCap [H0 H1] 2 H0 [{NarrowGrant}]}
         MsInc = [MsCap {Id.peerEntity I0} {Id.peerEntity I1}
                  {Id.sign I0 MsCap} {Id.sign I1 MsCap}]

         %% the gate's inputs
         HandlerGrant = {MkCap H0 H0 [{NarrowGrant}]}
         EchoRes = {Wire.resourceTarget "system/handler/system/validate/echo"}
         TreeRes = {Wire.resourceTarget "system/handler/system/tree"}
         RelaxNone = {Cap.noRelaxation}
         RelaxYes = {Cap.targetMintedPeersRelaxation Local TargetPeer St Cred CredInc false}
         RelaxThird = {Cap.targetMintedPeersRelaxation Local TargetPeer St
                       CredThird CredThirdInc false}
         RelaxQuorum = {Cap.targetMintedPeersRelaxation Local TargetPeer St MsCap MsInc false}
         RelaxSelf = {Cap.targetMintedPeersRelaxation Local Local St SelfCred SelfInc false}
         RelaxNoSig = {Cap.targetMintedPeersRelaxation Local TargetPeer St
                       Cred CredIncNoSig false}
         RelaxRevoked = {Cap.targetMintedPeersRelaxation Local TargetPeer St Cred CredInc true}
         RelaxForeign = {Cap.targetMintedPeersRelaxation Local TargetPeer St
                         Foreign ForeignInc false}
         fun {Gate Pattern Op Res Relax}
            {Cap.checkOutboundSubDispatch Local TargetPeer Pattern Op HandlerGrant Res Relax}
         end

         %% R14 is read off a REAL bootstrapped peer, not off the table that mints it.
         P = {Peer.create {Rep 32 17} false true}   % openGrants=false, conformance=true
         PSt = {Peer.storeOf P}
         PLocal = {Peer.localPeer P}
         DoGrant = {Store.getAt PSt
                    {Cap.grantPathFor PLocal "system/validate/dispatch-outbound"}}
         DoG1 = {FirstGrantOf DoGrant}
         TreeHandlerGrant = {Store.getAt PSt {Cap.grantPathFor PLocal "system/tree"}}

         %% R1's carriers
         Good1 = {Ent.toCbor {Id.peerEntity I1}}
         Good2 = {Ent.toCbor {Id.peerEntity I2}}
         %% `type` present, `data` ABSENT -> Ent.ofCbor rejects (missingData)
         BadMember = map([{Val.mkPair "type" {Val.txt "system/peer"}}])
         fun {Params Pairs} {Ent.make "primitive/any" map(Pairs)} end
         fun {Granters E} {Peer.entityListField E "reentry_granters" "reentry_granter"} end
         Plural2 = {Params [{Val.mkPair "reentry_granters" arr([Good1 Good2])}]}
         PluralBad = {Params [{Val.mkPair "reentry_granters" arr([Good1 BadMember])}]}
      in
         %% ── R3 ──────────────────────────────────────────────────────────────────
         {Chk "R3-1 peer-relative passes through"
          {Cap.peerRelativeOf "system/validate/echo"} "system/validate/echo"}
         {Chk "R3-2 absolute loses the peer segment"
          {Cap.peerRelativeOf {Append &/|Local "/system/validate/echo"}}
          "system/validate/echo"}
         {Chk "R3-3 schemed loses scheme and peer segment"
          {Cap.peerRelativeOf {Append "entity://" {Append Local "/system/validate/echo"}}}
          "system/validate/echo"}
         {Chk "R3-4 a NON-peer-id first segment is NOT stripped"
          {Cap.peerRelativeOf "/system/protocol/connect"} "system/protocol/connect"}

         %% ── R4 ──────────────────────────────────────────────────────────────────
         local Want = {Append &/|Local "/system/capability/grants/system/validate/echo"} in
            {Chk "R4-1 peer-relative pattern"
             {Cap.grantPathFor Local "system/validate/echo"} Want}
            {Chk "R4-2 absolute pattern does not double the peer segment"
             {Cap.grantPathFor Local {Append &/|Local "/system/validate/echo"}} Want}
         end

         %% ── R8: a MULTI-SIGNATURE root never relaxes Dimension 4 ────────────────
         {Chk "R8-1 ANTECEDENT: the same quorum DOES verify in the LOCAL frame"
          {Cap.verifyChain Local St MsCap MsInc} 'ALLOW'}
         {Chk "R8-2 the same quorum rooted at the TARGET is REFUSED"
          {Cap.verifyChainRootedAt Local TargetPeer St MsCap MsInc} 'DENY'}
         {Chk "R8-3 and so it relaxes NOTHING" RelaxQuorum.ok false}
         {Chk "R8-4 CONTRAST: a SINGLE-signature target-minted root DOES relax"
          RelaxYes.ok true}
         {Chk "R8-5 and it relaxes to the granter (an absent peers scope)"
          RelaxYes.scope absent}

         %% ── R9: fail-closed on every clause ─────────────────────────────────────
         {Chk "R9-1 ANTECEDENT: the self-minted credential verifies in the LOCAL frame"
          {Cap.verifyChain Local St SelfCred SelfInc} 'ALLOW'}
         {Chk "R9-2 clause 1: target == local relaxes nothing" RelaxSelf.ok false}
         {Chk "R9-3 clause 2: an unverifiable chain relaxes nothing (not an error)"
          RelaxNoSig.ok false}
         {Chk "R9-4 clause 3: a revoked credential relaxes nothing" RelaxRevoked.ok false}
         {Chk "R9-5 ANTECEDENT: the someone-else credential's chain DOES verify"
          {Cap.verifyChainRootedAt Local TargetPeer St Foreign ForeignInc} 'ALLOW'}
         {Chk "R9-6 clause 4: a credential granted to SOMEONE ELSE relaxes nothing"
          RelaxForeign.ok false}
         {Chk "R9-7 the relaxation carries the credential's own peers scope"
          {InclOf RelaxThird.scope} [ThirdPeer]}

         %% ── R10: the four-dimension gate, one BYPASS row PER DIMENSION ──────────
         {Chk "R10-1 COMPOSE: credential + a handler grant that covers -> allow"
          {Gate "system/validate/echo" "echo" EchoRes RelaxYes} true}
         {Chk "R10-2 BYPASS D1: the SAME credential, a HANDLER the grant does not cover"
          {Gate "system/validate/other" "echo" EchoRes RelaxYes} false}
         {Chk "R10-3 BYPASS D2: the SAME credential, an OPERATION the grant does not cover"
          {Gate "system/validate/echo" "put" EchoRes RelaxYes} false}
         {Chk "R10-4 BYPASS D3: the SAME credential, a RESOURCE the grant does not cover"
          {Gate "system/validate/echo" "echo" TreeRes RelaxYes} false}
         {Chk "R10-5 BYPASS D4: a credential relaxing to a peer that is NOT the target"
          {Gate "system/validate/echo" "echo" EchoRes RelaxThird} false}
         {Chk "R10-6 AMBIENT: no credential, foreign target, grant names no peers"
          {Gate "system/validate/echo" "echo" EchoRes RelaxNone} false}
         {Chk "R10-7 a QUORUM-rooted credential does not get past Dimension 4"
          {Gate "system/validate/echo" "echo" EchoRes RelaxQuorum} false}

         %% ── R14: the scaffold grant is BOUND, and NARROW ────────────────────────
         {Chk "R14-1 the dispatch-outbound grant is bound" (DoGrant \= absent) true}
         {Chk "R14-2 it carries exactly one grant entry" {NGrants DoGrant} 1}
         {Chk "R14-3 operations is [echo], not * and not empty"
          {InclOf DoG1.operations} ["echo"]}
         {Chk "R14-4 handlers is the echo handler alone"
          {InclOf DoG1.handlers} ["system/validate/echo"]}
         {Chk "R14-5 resources is the echo handler entity alone"
          {InclOf DoG1.resources} ["system/handler/system/validate/echo"]}
         {Chk "R14-6 peers is ABSENT, so Dimension 4 defaults to {include:[local]}"
          DoG1.peers absent}
         {Chk "R14-7 a handler that never dispatches onward still HAS a grant"
          (TreeHandlerGrant \= absent) true}
         %% (ASCII only in every string CONSTANT below -- A-OZ-008: a non-ASCII byte baked
         %% into an Oz string literal has crashed this peer at runtime before.)
         {Chk "R14-8 and that grant is EMPTY -- a table, not a blanket"
          {NGrants TreeHandlerGrant} 0}

         %% ── R1: the plural carriers ─────────────────────────────────────────────
         {Chk "R1-1 absent key and absent singular -> absent"
          {Length {Granters {Params nil}}} 0}
         {Chk "R1-2 an array of TWO good members decodes to two"
          {Length {Granters Plural2}} 2}
         {Chk "R1-3 and in order"
          {FirstHashOf {Granters Plural2}} {Ent.hash {Id.peerEntity I1}}}
         {Chk "R1-4 one GOOD member plus one BAD one is ABSENT, never a shorter list"
          {Length {Granters PluralBad}} 0}
         {Chk "R1-5 an EMPTY array counts as absent"
          {Length {Granters {Params [{Val.mkPair "reentry_granters" arr(nil)}]}}} 0}
         {Chk "R1-6 a value of the WRONG KIND falls back to the singular spelling"
          {Length {Granters {Params [{Val.mkPair "reentry_granters" {Val.txt "nope"}}
                                     {Val.mkPair "reentry_granter" Good1}]}}} 1}
         {Chk "R1-7 the singular spelling alone is a list of ONE (TRANSITIONAL)"
          {Length {Granters {Params [{Val.mkPair "reentry_granter" Good1}]}}} 1}

         %% ── verdict ─────────────────────────────────────────────────────────────
         {System.showInfo ""}
         {System.showInfo "=== pd2 (section 1.4 PD-2 gate): "#@Pass#" pass / "
                          #{Length @Fails}#" fail (expected "#Expected#" cases) ==="}
         {ForAll {Reverse @Fails}
          proc {$ F} {System.showInfo "  FAIL "#F} end}
         if {Length @Fails} > 0 then {Application.exit 1}
         elseif @Pass < Expected then
            {System.showInfo "FAIL pd2: expected "#Expected#" cases, ran "#@Pass}
            {Application.exit 1}
         else {Application.exit 0} end
      end
   else
      {System.showInfo "usage: pd2 <daemon>"}
      {Application.exit 2}
   end
end
