{-# LANGUAGE OverloadedStrings #-}

-- | R-c of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — the serve bound (§6.3
-- @serve_bound@, 0.8.3.2) and the default self-grant it falls back to (§6.8,
-- 0.8.2.3).
--
-- No oracle check sees any of this: the pinned oracle implements no 0.8.3.x rule.
-- These tests are the gate. Each names the PLANT that must turn it red.
--
-- Proposal §7 case (3), "reach never authorizes", is an R-a property — it needs
-- @check_caller_path@, which intersects the bound with the caller — and lands in
-- 'CallerPathSpec'. Case (4), standing authority (a continuation's
-- @dispatch_capability@), is NOT APPLICABLE: this peer has no continuation
-- extension, and inventing one to test it would test the invention.
module ServeBoundSpec (spec) where

import Data.Text (Text)
import Test.Hspec

import EntityCore.Capability (defaultSelfGrant, grantPathFor)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Model
import EntityCore.Peer (Peer (..), serveBound)
import qualified EntityCore.Store as Store
import PeerHarness

ownGrants :: H -> Text -> IO (Maybe Value)
ownGrants h pattern = do
  mg <- Store.getAt (peerStore (hPeer h)) (grantPathFor (peerLocal (hPeer h)) pattern)
  pure (mg >>= (`field` "grants"))

reach :: Value
reach = VArray [grantOf ["system/tree"] ["get"] ["app/rc/*"]]

boundGrants :: Maybe Entity -> Maybe Value
boundGrants mb = mb >>= (`field` "grants")

spec :: Spec
spec = describe "R-c: serve_bound (§6.3, 0.8.3.2) and the default self-grant (§6.8, 0.8.2.3)" $ do
  -- PLANT: `ownGrantsFor _ = []` again in Peer.hs.
  it "the bootstrap system/tree own grant IS §6.8's default self-grant, not []" $ do
    h <- newH False
    ownGrants h "system/tree" `shouldReturn` Just (VArray defaultSelfGrant)

  -- The default is pinned, so its shape is too: peers OMITTED (local only), not "*".
  -- PLANT: add `(VText "peers", {include: ["*"]})` to defaultSelfGrant.
  it "the default self-grant's shape: handlers *, operations *, resources /*/*, peers OMITTED" $
    defaultSelfGrant
      `shouldBe` [ VMap
                     [ (VText "handlers", VMap [(VText "include", VArray [VText "*"])])
                     , (VText "operations", VMap [(VText "include", VArray [VText "*"])])
                     , (VText "resources", VMap [(VText "include", VArray [VText "/*/*"])])
                     ]
                 ]

  -- B1 of the M1 round (post-0.8.3.25 S-15, rev 11): a handler a CALLER registers
  -- with no scope gets an EMPTY grant; §6.8's default self-grant is for the
  -- handlers the peer registers itself (the bootstrap rows above). This row asserted
  -- the default until 2026-10-11 (RED against the rev-6 build once re-pointed).
  -- PLANT: make register's final grantScope arm `defaultSelfGrant` again.
  it "a caller's register with neither requested_scope nor internal_scope takes an EMPTY grant, not the default [RED M1]" $ do
    h <- newH False
    registerApp h "rc-default" [] `shouldReturn` 200
    ownGrants h "app/rc-default" `shouldReturn` Just (VArray [])

  -- Antecedent of the row above: an EXPLICIT empty scope is kept ("MAY be empty").
  -- PLANT: treat an empty internal_scope as absent (fall through to the default).
  it "register with an EXPLICIT internal_scope [] keeps it (the default is for ABSENT)" $ do
    h <- newH False
    registerApp h "rc-empty" [(VText "internal_scope", VArray [])] `shouldReturn` 200
    ownGrants h "app/rc-empty" `shouldReturn` Just (VArray [])

  -- Proposal §7 case (1): a declared reach is the bound, not the own grant.
  -- PLANT: drop the max_scope arm of serveBoundOf; or stop carrying max_scope in register.
  it "case (1): the serve bound is the declared max_scope" $ do
    h <- newH False
    registerApp h "rc-reach" [(VText "internal_scope", VArray []), (VText "max_scope", reach)] `shouldReturn` 200
    boundGrants <$> serveBound (hPeer h) "app/rc-reach" `shouldReturn` Just reach

  -- The tree walk hands the handler an ABSOLUTE pattern (/{peer}/app/...).
  -- PLANT: drop the stripLocal in serveBound — the declared reach is then silently
  -- skipped and the own grant ([]) answers, so a bound "works" for the wrong reason.
  it "case (1) from the ABSOLUTE pattern the §6.6 walk produces" $ do
    h <- newH False
    registerApp h "rc-abs" [(VText "internal_scope", VArray []), (VText "max_scope", reach)] `shouldReturn` 200
    boundGrants <$> serveBound (hPeer h) (absPath h "app/rc-abs") `shouldReturn` Just reach

  -- Proposal §7 case (2), the antecedent of (1): no max_scope -> the own grant.
  -- PLANT: answer "no ceiling" (Nothing, or a wildcard) when max_scope is absent —
  -- the EXTENSION-TREE §8.5 reduction §6.8 names.
  it "case (2): with no max_scope the bound is the (here empty) own grant" $ do
    h <- newH False
    registerApp h "rc-own" [(VText "internal_scope", VArray [])] `shouldReturn` 200
    boundGrants <$> serveBound (hPeer h) "app/rc-own" `shouldReturn` Just (VArray [])

  -- §6.8: "never absent". No own grant is no bound — a refusal, never "unbounded".
  -- PLANT: return a wildcard bound when the own grant is missing.
  it "a handler with no own grant has NO bound (never unbounded)" $ do
    h <- newH False
    unbindAt h "system/capability/grants/system/tree"
    boundGrants <$> serveBound (hPeer h) "system/tree" `shouldReturn` Nothing
