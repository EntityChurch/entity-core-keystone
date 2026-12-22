{-# LANGUAGE OverloadedStrings #-}

-- | R-c of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — the serve bound (§6.3
-- @serve_bound@, 0.8.3.2). The default self-grant it fell back to (§6.8, 0.8.2.3)
-- is deleted by revision 14 S-15.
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

import EntityCore.Capability (grantPathFor)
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
spec = describe "R-c: serve_bound (§6.3, 0.8.3.2); no default self-grant (revision 14 S-15)" $ do
  -- Revision 14 S-15 (2026-10-12): the default self-grant is DELETED for every
  -- handler. Its two rows ("the bootstrap system/tree own grant IS the default",
  -- "the default's shape") were deleted with it; the built-ins' declarations are
  -- pinned in Rev14Spec B1. The tree's serve bound is now its declared max_scope.
  -- PLANT: give system/tree an own grant again, or drop its max_scope.
  -- A3 (alignment round, 2026-12-07): system/tree declares max_scope alone, which
  -- confers nothing and is not a grant scope (§6.2, 0.8.3.27/0.8.3.29), so it has NO
  -- own grant. BEFORE: "system/tree's own grant is EMPTY" (Just (VArray [])).
  it "system/tree has NO own grant and its serve bound is its declared max_scope" $ do
    h <- newH False
    ownGrants h "system/tree" `shouldReturn` Nothing
    boundGrants <$> serveBound (hPeer h) "system/tree" `shouldReturn` Just (VArray [grantOf ["system/tree"] ["get", "put"] ["/*/*"]])

  -- Revision 14 S-15: a handler declaring no scope gets an EMPTY grant (there is
  -- no default for any handler). This row asserted the default until 2026-10-11.
  -- PLANT: make register's final grantScope arm a wildcard again.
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
  -- Re-pointed 2026-10-12 from system/tree, which now declares max_scope (its
  -- bound no longer falls back to its grant).
  it "a handler with no own grant and no max_scope has NO bound (never unbounded)" $ do
    h <- newH False
    registerApp h "rc-nogrant" [] `shouldReturn` 200
    unbindAt h "system/capability/grants/app/rc-nogrant"
    boundGrants <$> serveBound (hPeer h) "app/rc-nogrant" `shouldReturn` Nothing

  -- §6.8 (0.8.3.26): "a handler with no max_scope is bounded by its own grant",
  -- and §6.2: a handler declaring nothing gets an EMPTY grant. So a handler that
  -- declares nothing serves nothing, whatever the caller's token covers. The tree
  -- is re-declared with no max_scope (its own grant is already []), and the caller
  -- holds a token covering the target: refused 403 capability_denied.
  -- PLANT: read an empty or absent own grant as "no ceiling" in serveBoundOf or
  -- checkCallerPathIn.
  it "S0: a handler that declares nothing serves nothing — caller token covers the target -> 403" $ do
    h <- newH False
    bindAt h "app/s0/x" (makeEntity "primitive/any" (VMap [(VText "v", VText "x")]))
    bindAt h "system/tree" $
      makeEntity "system/handler" (VMap [(VText "interface", VText "system/handler/system/tree")])
    -- A3: the tree has no own grant (was: an empty one), so with max_scope removed
    -- its serve bound is the absent grant, which admits nothing either way.
    ownGrants h "system/tree" `shouldReturn` Nothing
    r <-
      call h [grantOf ["system/tree"] ["get"] ["app/s0/*"]] "system/tree" "get" (makeEntity "primitive/any" (VMap []))
        (Just (treeGetResource ["app/s0/x"] []))
    (rStatus r, rCode r) `shouldBe` (403, Just "capability_denied")
