{-# LANGUAGE OverloadedStrings #-}

-- | Core 0.8.3.39 (-37-A, spec-data v0.8.3.39): at a sender presenting a target-minted
-- credential, the chain checks the credential's bytes fix are kept and every check
-- that reads the sender's clock is the target's, the @now + S@ bound on @child_ttl@
-- included (§1.4, §5.7). Plus GUIDE-CONFORMANCE §7a.1's @reentry_ancestors@, the
-- carrier that puts a two-link chain on the wire. Mirrors go's @fold_0839_test.go@.
--
-- The dating is derived from the .39 text, not from any check set's row: a delegated
-- link whose @created_at@ C is later than @now + S@, with @E − C@ under the parent's
-- @max_delegation_ttl@ and @E − (now + S)@ over it. A sender that reads its clock in
-- EITHER half of §5.7 refuses it; a sender built to .39 relaxes it.
module Fold0839Spec (spec) where

import Data.ByteString (ByteString)
import Data.IORef
import Data.Maybe (isJust)
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64)
import Test.Hspec

import EntityCore.Capability (ChainVerdict (..), checkDelegationCaveats, checkOutboundSubDispatch, pureCtx, verifyChain)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), OutboundResult (..))
import PeerHarness

cap10 :: Word64
cap10 = 10 * 60 * 1000 -- the root's max_delegation_ttl, 10 min

minute, hour :: Word64
minute = 60 * 1000
hour = 60 * minute

-- | A two-link chain: @target@ mints a root to @x@ with max_delegation_ttl 'cap10'
-- expiring at @rootExp@; @x@ delegates it to @local@, dated @(c, e)@. Answers the root,
-- the leaf and their signatures.
data Chain = Chain {cRoot, cLeaf, cRootSig, cLeafSig :: Entity}

build :: Identity -> Identity -> Identity -> Word64 -> Word64 -> Word64 -> Word64 -> Chain
build target x local now rootExp c e =
  let -- An ABSOLUTE resource pattern: §5.5a canonicalizes each link in its granter's
      -- frame, so a bare `*` at x is not within the target's `*` and the control would
      -- fail closed.
      g =
        VMap
          [ (VText "handlers", VMap [(VText "include", VArray [VText "system/validate/echo"])])
          , (VText "operations", VMap [(VText "include", VArray [VText "echo"])])
          , (VText "resources", VMap [(VText "include", VArray [VText ("/" <> idPeerId target <> "/*")])])
          ]
      root =
        makeEntity "system/capability/token" . VMap $
          [ (VText "granter", VBytes (idIdentityHash target))
          , (VText "grantee", VBytes (idIdentityHash x))
          , (VText "grants", VArray [g])
          , (VText "created_at", VUInt now)
          , (VText "expires_at", VUInt rootExp)
          , (VText "delegation_caveats", VMap [(VText "max_delegation_ttl", VUInt cap10)])
          ]
      leaf =
        makeEntity "system/capability/token" . VMap $
          [ (VText "granter", VBytes (idIdentityHash x))
          , (VText "grantee", VBytes (idIdentityHash local))
          , (VText "grants", VArray [g])
          , (VText "created_at", VUInt c)
          , (VText "expires_at", VUInt e)
          , (VText "parent", VBytes (entHash root))
          ]
   in Chain root leaf (signEntity target root) (signEntity x leaf)

bundleOf :: [Identity] -> Chain -> [(ByteString, Entity)]
bundleOf ids ch =
  [(idIdentityHash i, idPeerEntity i) | i <- ids]
    ++ [(entHash e, e) | e <- [cRoot ch, cLeaf ch, cRootSig ch, cLeafSig ch]]

nowReal :: IO Word64
nowReal = round . (* 1000) <$> getPOSIXTime

spec :: Spec
spec = describe "core 0.8.3.39 (-37-A) and GUIDE-CONFORMANCE §7a.1 reentry_ancestors" $ do
  let local = seedIdentity 0x3a
      target = seedIdentity 0x3b
      x = seedIdentity 0x39
      now = 2000000000000 :: Word64
      rootExp = now + 3 * hour
      ids = [local, target, x]
      narrow =
        VMap
          [ (VText "handlers", VMap [(VText "include", VArray [VText "system/validate/echo"])])
          , (VText "operations", VMap [(VText "include", VArray [VText "echo"])])
          , (VText "resources", VMap [(VText "include", VArray [VText "system/handler/system/validate/echo"])])
          ]
      handlerGrant = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash local)), (VText "grantee", VBytes (idIdentityHash local)), (VText "grants", VArray [narrow]), (VText "created_at", VUInt 1)])
      echoResource = VMap [(VText "targets", VArray [VText "system/handler/system/validate/echo"])]
      gate ch =
        let b = bundleOf ids ch
         in checkOutboundSubDispatch (idPeerId local) (idPeerId target) "system/validate/echo" "echo" now (const False) (`lookup` b) b handlerGrant echoResource (Just (cLeaf ch))

  -- PLANT SB (drop asSender: child_ttl from min(created_at, now + S) at the sender):
  -- A-b goes red. The two refusals are byte-fixed checks and stay red under any relaxation
  -- of the clock: A-c ('isAttenuated''s expiry pair) and A-d (the cap measured E − C).
  describe "-37-A §1.4 / §5.7: the sender keeps the bytes and drops the clock (through the PD-2 gate)" $ do
    it "(A0) control: an ordinary delegated link -> sent" $
      gate (build target x local now rootExp now (now + 5 * minute)) `shouldBe` True
    it "(A-b) forward-dated an hour, E - C 5 min under a 10 min cap -> sent (the target judges the clock)" $
      gate (build target x local now rootExp (now + hour) (now + hour + 5 * minute)) `shouldBe` True
    it "(A-c) the link expires an hour after its parent -> refused at the sender" $
      gate (build target x local now rootExp now (rootExp + hour)) `shouldBe` False
    it "(A-d) E - C is 70 min over a 10 min cap -> refused at the sender" $
      gate (build target x local now rootExp now (now + 70 * minute)) `shouldBe` False

  -- PLANT ST (asSender True everywhere): T1 goes red (ChainNotYetValid, the caveat passed),
  -- and so does the existing S-8 row that measures child_ttl from min(created_at, F + S).
  describe "-37-A: the target still reads its clock" $ do
    it "(T1) the A-b link verified where its root was minted -> ChainDenied (the now + S bound on child_ttl)" $ do
      let ch = build target x local now rootExp (now + hour) (now + hour + 5 * minute)
          b = bundleOf ids ch
      verifyChain (pureCtx (idPeerId target) now b) (idPeerId target) (`lookup` b) b (cLeaf ch) `shouldBe` ChainDenied
    it "(T2) the caveat itself: at the target E - (now + S) is over the cap; at the sender E - C is under it" $ do
      let ch = build target x local now rootExp (now + hour) (now + hour + 5 * minute)
      (checkDelegationCaveats False now (cRoot ch) (cLeaf ch) 0, checkDelegationCaveats True now (cRoot ch) (cLeaf ch) 0)
        `shouldBe` (False, True)

  -- ── reentry_ancestors, through the real dispatch of system/validate/dispatch-outbound ──
  -- The peer (seed 0x61) is the sender; the client (0x62), the session's remote, is the
  -- target that minted the root; x (0x39) delegated it to the peer.
  describe "GUIDE-CONFORMANCE §7a.1 reentry_ancestors at dispatch-outbound" $ do
    let setup = do
          h <- newH True
          t <- nowReal
          let ch = build (hClient h) x (hOwner h) t (t + 3 * hour) (t + hour) (t + hour + 5 * minute)
          sent <- newIORef Nothing
          writeIORef (connOutbound (hAuthConn h)) (Just (\_ env -> writeIORef sent (Just env) >> pure OutTimedOut))
          pure (h, ch, sent)
        triple h ch =
          [ (VText "reentry_capability", entityToCbor (cLeaf ch))
          , (VText "reentry_granters", VArray [entityToCbor (idPeerEntity (hClient h)), entityToCbor (idPeerEntity x)])
          , (VText "reentry_cap_signatures", VArray [entityToCbor (cRootSig ch), entityToCbor (cLeafSig ch)])
          ]
        call' h extra =
          (\r -> (rStatus r, rCode r))
            <$> callAs h (capFor h [grantOf ["*"] ["*"] ["*", "/*/*"]]) [] "system/validate/dispatch-outbound" "dispatch"
              ( makeEntity "primitive/any" . VMap $
                  [ (VText "target", VText "system/validate/echo")
                  , (VText "operation", VText "echo")
                  , (VText "value", VMap [(VText "x", VUInt 1)])
                  ]
                    ++ extra
              )
              Nothing
    -- PLANT AP (ignore reentry_ancestors when the triple is absent): R1's first row is
    -- answered by the ambient arm instead (403), so it goes red.
    it "(R1) without the triple, or not an array of entities -> 400 invalid_params, and nothing is sent" $ do
      (h, ch, sent) <- setup
      a <- call' h [(VText "reentry_ancestors", VArray [entityToCbor (cRoot ch)])]
      b <- call' h (triple h ch ++ [(VText "reentry_ancestors", entityToCbor (cRoot ch))])
      c <- call' h (triple h ch ++ [(VText "reentry_ancestors", VArray [VUInt 7])])
      s <- readIORef sent
      ([a, b, c], isJust s) `shouldBe` (replicate 3 (400, Just "invalid_params"), False)
    -- PLANT AB (leave the ancestors out of the verification bundle): the chain does not
    -- resolve, 403, nothing sent -> R2 red.
    -- PLANT AF (leave them out of the outbound included): the request is sent, but the
    -- target could not resolve the parent -> R2 red on its included row.
    -- PLANT SB (Fold0839's first group) also turns R2 red: it is the A-b dating.
    it "(R2) with the triple, the A-b chain is sent, and its parent travels in the outbound included" $ do
      (h, ch, sent) <- setup
      r <- call' h (triple h ch ++ [(VText "reentry_ancestors", VArray [entityToCbor (cRoot ch)])])
      s <- readIORef sent
      (r, isJust s, fmap (isJust . lookup (entHash (cRoot ch)) . envIncluded) s, fmap (isJust . lookup (entHash (cLeaf ch)) . envIncluded) s)
        `shouldBe` ((503, Just "recv_timeout"), True, Just True, Just True)
    it "(R3) control: the same call without reentry_ancestors -> the leaf's parent resolves nowhere: 403 capability_denied, nothing sent" $ do
      (h, ch, sent) <- setup
      r <- call' h (triple h ch)
      s <- readIORef sent
      (r, isJust s) `shouldBe` ((403, Just "capability_denied"), False)
    it "(R4) A-c on the wire: a link outliving its parent, ancestors carried -> 403 capability_denied at the sender, nothing sent" $ do
      (h, _, sent) <- setup
      t <- nowReal
      let ch = build (hClient h) x (hOwner h) t (t + 3 * hour) t (t + 4 * hour)
      r <- call' h (triple h ch ++ [(VText "reentry_ancestors", VArray [entityToCbor (cRoot ch)])])
      s <- readIORef sent
      (r, isJust s) `shouldBe` ((403, Just "capability_denied"), False)
