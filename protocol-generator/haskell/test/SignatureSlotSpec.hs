{-# LANGUAGE OverloadedStrings #-}

-- | Post-0.8.3.25 rev 4 S-10 — "a signed statement counts only when its signature
-- does": /"A signature is bound at its invariant pointer only after it verifies. A
-- slot holding a signature that does not verify is reclaimed by one that does; a
-- verified binding is never displaced."/ The invariant pointer is §3.5's
-- @/{signer}/system/signature/{hex(target)}@, keyed by SIGNER.
--
-- The choke point is 'Store.bindCore' — every bind in this peer (tree put and the
-- signatures it carries, register, bootstrap, the owner cap, revoke) goes through it
-- — so the rows below drive it from each entry: tree put through the real
-- 'dispatch', and 'Store.bind' directly (what every handler calls). A refused tree
-- put answers 400 @signature_path_conflict@ — RE-POINTED (K-34, post-0.8.3.29
-- DRAFT 2 D-17): it answered 403 @permission_denied@ until then, a code §3.3 gives
-- to the handler's own grant. The row names below still say "403"; the assertion
-- is 'pd'. (Envelope ingestion is gone: D8 of the M1 round, 2026-10-11 — row (3)
-- now asserts it binds nothing.)
--
-- RED (2026-10-07, before any source change): rows (1)-(7) and (9) failed — every
-- junk/mis-slotted/mis-targeted/non-signature put answered 200 and bound, and the
-- junk re-put displaced the genuine signature ("the junk signature displaced the
-- verified one", the oracle's signature_junk_does_not_suppress_genuine). Rows (8)
-- and (10) were green (guards). Rows (11)-(13) are the pure verdict, written after
-- the choke point existed (they name a function that did not).
module SignatureSlotSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import qualified EntityCore.Store as Store
import PeerHarness

putGrant :: [Value]
putGrant = [grantOf ["system/tree"] ["put"] ["*", "/*/*"]]

-- | Tree put of @e@ at the absolute @path@, as the harness client.
putAt :: H -> Text -> Entity -> IO (Int, Maybe Text)
putAt h path e = do
  r <-
    call h putGrant "system/tree" "put"
      (makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)]))
      (Just (treeGetResource [path] []))
  pure (rStatus r, rCode r)

-- | A fresh target entity.
targetE :: Text -> Entity
targetE tag = makeEntity "test/s10-target" (VMap [(VText "tag", VText tag)])

-- | @who@'s signature over @t@ with junk (zero) signature bytes — right signer,
-- right target, does not verify.
junkBy :: Identity -> Entity -> Entity
junkBy who t =
  makeEntity
    "system/signature"
    ( VMap
        [ (VText "target", VBytes (entHash t))
        , (VText "signer", VBytes (idIdentityHash who))
        , (VText "algorithm", VText "ed25519")
        , (VText "signature", VBytes (BS.replicate 64 0))
        ]
    )

-- | A genuine signature with its @algorithm@ replaced.
withAlgorithm :: Text -> Entity -> Entity
withAlgorithm alg s = case entData s of
  VMap kvs -> makeEntity "system/signature" (VMap [(k, if k == VText "algorithm" then VText alg else v) | (k, v) <- kvs])
  _ -> s

-- | The genuine signature with NO algorithm member (still verifies: algorithm,
-- when present, must equal the signer's key_type).
withoutAlgorithm :: Entity -> Entity
withoutAlgorithm s = case entData s of
  VMap kvs -> makeEntity "system/signature" (VMap [(k, v) | (k, v) <- kvs, k /= VText "algorithm"])
  _ -> s

slotOf :: Identity -> Entity -> Text
slotOf who t = "/" <> idPeerId who <> "/system/signature/" <> hexOf (entHash t)

boundAt :: H -> Text -> IO (Maybe BS.ByteString)
boundAt h = Store.hashAt (peerStore (hPeer h))

-- | The refusal of a tree put at a signature slot: D-17's 400
-- signature_path_conflict (was 403 permission_denied).
pd :: (Int, Maybe Text)
pd = (400, Just "signature_path_conflict")

spec :: Spec
spec = describe "S-10 (post-0.8.3.25 rev 4): a signature is bound at its slot only after it verifies" $ do
  -- (1) The oracle's signature_junk_does_not_suppress_genuine, at the CALLER's own
  -- slot: junk first, then genuine, then junk again.
  -- PLANT S1: drop the S-10 check in Store.bindWhenQuota.
  it "(1) tree put at the caller's slot: junk 403, genuine 200, junk again 403; the genuine one stays bound [RED]" $ do
    h <- newH False
    let cl = hClient h
        t = targetE "one"
        slot = slotOf cl t
        genuine = signEntity cl t
    a <- putAt h slot (junkBy cl t)
    b <- putAt h slot genuine
    c <- putAt h slot (junkBy cl t)
    bound <- boundAt h slot
    (a, fst b, c, bound) `shouldBe` (pd, 200, pd, Just (entHash genuine))

  -- (2) The same sequence at the LOCAL peer's slot, with the peer's own signature
  -- (carried by the client).
  it "(2) tree put at the local peer's slot: junk 403, genuine 200, junk again 403 [RED]" $ do
    h <- newH False
    let ow = hOwner h
        t = targetE "two"
        slot = slotOf ow t
        genuine = signEntity ow t
    a <- putAt h slot (junkBy ow t)
    b <- putAt h slot genuine
    c <- putAt h slot (junkBy ow t)
    bound <- boundAt h slot
    (a, fst b, c, bound) `shouldBe` (pd, 200, pd, Just (entHash genuine))

  -- (3) D8 (M1 round; post-0.8.3.25 S-10 rev 9, "carrying a thing persists
  -- nothing"): a signature carried on an ordinary request is bound NOWHERE, junk or
  -- genuine. The one route by which a carried signature persists is an operation
  -- that binds the entity it signs: a tree:put of the target binds the genuine
  -- signature it carries (verify-before-bind still refuses junk carried that way).
  -- RED against the rev-6 build: the carried genuine signature was bound by ingest.
  it "(3) D8: carriage binds no signature; a tree:put of the target binds the genuine one it carries, never junk [RED M1]" $ do
    h <- newH False
    let ow = hOwner h
        t = targetE "three"
        slot = slotOf ow t
        genuine = signEntity ow t
        ping = makeEntity "primitive/any" (VMap [])
        carry s = callAs h (capFor h putGrant) [s] "system/tree" "get" ping (Just (treeGetResource ["app/x"] []))
        putTarget extra =
          callAs h (capFor h putGrant) extra "system/tree" "put"
            (makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor t)]))
            (Just (treeGetResource ["app/three"] []))
    _ <- carry genuine
    afterCarry <- boundAt h slot
    r1 <- putTarget [junkBy ow t]
    afterJunkPut <- boundAt h slot
    r2 <- putTarget [genuine]
    afterGenuinePut <- boundAt h slot
    (afterCarry, rStatus r1, afterJunkPut, rStatus r2, afterGenuinePut)
      `shouldBe` (Nothing, 200, Nothing, 200, Just (entHash genuine))

  -- (4) F-1's shape: a party's genuine signature put at ANOTHER peer's slot. The
  -- slot's {signer} is not the signature's signer — refused, nothing bound.
  it "(4) F-1: the peer's genuine signature put at the CALLER's slot is 403, nothing bound [RED]" $ do
    h <- newH False
    let t = targetE "four"
        slot = slotOf (hClient h) t
    r <- putAt h slot (signEntity (hOwner h) t)
    bound <- boundAt h slot
    (r, bound) `shouldBe` (pd, Nothing)

  -- (5) The slot's {hex(target)} is not the signature's target.
  it "(5) a genuine signature over T put at the slot of T' is 403 [RED]" $ do
    h <- newH False
    let cl = hClient h
        t = targetE "five"
        t' = targetE "five-prime"
    r <- putAt h (slotOf cl t') (signEntity cl t)
    r `shouldBe` pd

  -- (6) An algorithm that is not the signer's key_type — go wrote "system/peer"
  -- there in three sites. The signature bytes still verify over the target.
  it "(6) a signature whose algorithm is an entity type name (system/peer) is 403 [RED]" $ do
    h <- newH False
    let cl = hClient h
        t = targetE "six"
    r <- putAt h (slotOf cl t) (withAlgorithm "system/peer" (signEntity cl t))
    r `shouldBe` pd

  -- (7) Only a signature binds at a signature slot.
  it "(7) a non-signature entity put at a signature slot is 403 [RED]" $ do
    h <- newH False
    let t = targetE "seven"
    r <- putAt h (slotOf (hClient h) t) (targetE "not-a-signature")
    r `shouldBe` pd

  -- (8) Re-putting the bound verified signature is a no-op, not a displacement.
  it "(8) re-putting the same verified signature answers 200 (guard)" $ do
    h <- newH False
    let cl = hClient h
        t = targetE "eight"
        g = signEntity cl t
    a <- putAt h (slotOf cl t) g
    b <- putAt h (slotOf cl t) g
    (fst a, fst b) `shouldBe` (200, 200)

  -- (9) A DIFFERENT verifying signature does not displace a verified binding, and
  -- 'Store.bind' itself — the call every handler makes — refuses junk.
  it "(9) Store.bind: junk is not bound; a second verifying signature does not displace the first [RED]" $ do
    h <- newH False
    let ow = hOwner h
        t = targetE "nine"
        slot = slotOf ow t
        g = signEntity ow t
        g2 = withoutAlgorithm g
        st = peerStore (hPeer h)
    Store.bind st slot (junkBy ow t)
    a <- boundAt h slot
    Store.bind st slot g
    b <- boundAt h slot
    Store.bind st slot g2
    Store.bind st slot (junkBy ow t)
    c <- boundAt h slot
    (a, b, c) `shouldBe` (Nothing, Just (entHash g), Just (entHash g))

  -- (10) register's grant signature is bound at the local slot (the internal bind
  -- passes the choke point), and unregister removes only the local peer's own grant
  -- signature: a verified signature over the same grant at ANOTHER signer's slot
  -- survives. (Landed §6.13: unregister removes the grant signature it created; that
  -- is left as is, Q-33.)
  -- Re-pointed 2026-10-08 (post-0.8.3.25 rev 5, §6.2/§6.13(a)): unregister removes NO
  -- signature — its own grant's signature now stays bound too (ownAfter).
  it "(10) register binds a verifying grant signature; unregister removes no signature (rev 5)" $ do
    h <- newH False
    st0 <- registerApp h "s10" []
    let grantPath = relPath h "system/capability/grants/app/s10"
    mg <- Store.getAt (peerStore (hPeer h)) grantPath
    case mg of
      Nothing -> expectationFailure "register bound no grant"
      Just g -> do
        let own = slotOf (hOwner h) g
            other = slotOf (hClient h) g
        ownBound <- boundAt h own
        r <- putAt h other (signEntity (hClient h) g)
        u <-
          call h [grantOf ["system/handler"] ["unregister"] ["*", "/*/*"]] "system/handler" "unregister"
            (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource ["system/handler/app/s10"] []))
        ownAfter <- boundAt h own
        otherAfter <- boundAt h other
        (st0, ownBound, fst r, rStatus u, ownAfter, otherAfter)
          `shouldBe` (200, Just (entHash (signEntity (hOwner h) g)), 200, 200, Just (entHash (signEntity (hOwner h) g)), Just (entHash (signEntity (hClient h) g)))

  -- (11)-(13) The verdict itself, over a slot whose current binding is given — the
  -- reclaim case cannot be reached through the store once the check is in place.
  describe "the slot verdict" $ do
    let ow = either error id (identityOfSeed (BS.replicate 32 0x61))
        t = targetE "pure"
        slot = slotOf ow t
        g = signEntity ow t
        resolve hsh = if hsh == idIdentityHash ow then Just (idPeerEntity ow) else Nothing
    it "(11) a slot holding junk is RECLAIMED by a signature that verifies" $
      Store.signatureSlotVerdict resolve slot (Just (junkBy ow t)) g `shouldBe` Store.SlotAdmit
    it "(12) a verified binding is never displaced, by junk or by another verifying signature" $
      ( Store.signatureSlotVerdict resolve slot (Just g) (junkBy ow t)
      , Store.signatureSlotVerdict resolve slot (Just g) (withoutAlgorithm g)
      )
        `shouldBe` (Store.SlotUnverified, Store.SlotTaken)
    it "(13) a path that is not a signature slot is not governed; an unresolvable signer does not verify" $
      ( Store.signatureSlotVerdict resolve ("/" <> idPeerId ow <> "/app/x") Nothing (junkBy ow t)
      , Store.signatureSlotVerdict (const Nothing) slot Nothing g
      )
        `shouldBe` (Store.SlotNotGoverned, Store.SlotUnverified)
