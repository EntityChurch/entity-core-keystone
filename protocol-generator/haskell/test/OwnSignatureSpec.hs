{-# LANGUAGE OverloadedStrings #-}

-- | R-o of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — §6.5 ingestion skips the
-- envelope's OWN signature (0.8.3.18): one whose target is the root entity is
-- neither stored nor bound. Mirrors go's @own_signature_test.go@, driven through the
-- real 'dispatch'.
--
-- M1 ROUND (2026-10-11, D8; post-0.8.3.25 S-10 rev 9): ingestion is gone, so the
-- capability signature carried in the same envelope is NOT bound either — this row
-- asserted it was (RED against the rev-6 build on that member). The own-signature
-- half is unchanged.
module OwnSignatureSpec (spec) where

import Data.Maybe (isJust)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..), dispatch)
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import PeerHarness

spec :: Spec
spec = describe "R-o: the envelope's own signature is not ingested (0.8.3.18); D8: nothing carried is" $
  it "a signature targeting the root is neither stored nor bound; a capability signature in the same envelope is not bound either (D8)" $ do
    h <- newH False
    let owner = hOwner h
        capTok = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [])])
        exec = makeExecute "ro" "system/tree" "get" (makeEntity "primitive/any" (VMap [(VText "ro", VText "root")])) Nothing (idIdentityHash owner) Nothing
        own = signEntity owner exec
        capSig = signEntity owner capTok
        inc = [(entHash e, e) | e <- [idPeerEntity owner, own, capSig]]
        store = peerStore (hPeer h)
    _ <- dispatch (hPeer h) (hConn h) (Envelope exec inc)
    ownBound <- isJust <$> Store.getAt store (relPath h ("system/signature/" <> hexOf (entHash exec)))
    ownStored <- isJust <$> Store.getByHash store (entHash own)
    capBound <- isJust <$> Store.getAt store (relPath h ("system/signature/" <> hexOf (entHash capTok)))
    (ownBound, ownStored, capBound) `shouldBe` (False, False, False)
