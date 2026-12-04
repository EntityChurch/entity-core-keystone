{-# LANGUAGE OverloadedStrings #-}

-- | Core proposal post-0.8.3.30 D DRAFT 2 (core @16cf700@, not yet folded), its §4
-- rows that are observable in process. The live half of item 1's row (a) — over a
-- real session, where "nothing is dispatched" is observable as no reentry EXECUTE
-- reaching the socket — is in 'LiveSpec' (DX).
--
--   EP   item 1: §5.2 @extract_peer@ goes THROUGH §1.4's @dispatch_path@. A
--        peer-relative uri is the local peer (canonicalization qualifies it); a uri
--        dispatch_path refuses is @NO_PEER@, never local; @NO_PEER@ is not a
--        peer-id, so the @peers@ dimension refuses it (DENY) under a grant whose
--        @peers@ is absent — the scope that covers the local peer.
--   PO   item 2: §6.3's put order for a write and a removal alike — path check
--        (403) → @expected_hash@ (409 hash_mismatch) → the removal's binding test
--        (bound 200, unbound 404). The zero hash never removes.
--
-- Each row names its PLANT.
module DDraft2Spec (spec, narrowTreeBound, writer) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Text (Text)
import Test.Hspec

import EntityCore.Capability (Verdict (..), checkPermission, extractPeer, isCanonicalPeerIdT, isPeerId, noPeer)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import PeerHarness

-- | A first segment that is NOT a peer_id (§1.4's grammar is
-- @"entity://" peer_id "/" path@): too short, and @-@ is outside Base58.
notAPeer :: Text
notAPeer = "not-a-peer"

other :: Identity
other = seedIdentity 0x5d

targetE :: Text -> Entity
targetE tag = makeEntity "test/d-draft-2" (VMap [(VText "tag", VText tag)])

hashAt :: H -> Text -> IO (Maybe ByteString)
hashAt h rel = Store.hashAt (peerStore (hPeer h)) (relPath h rel)

-- | A tree:put at @rel@ under @grants@, with @entity@ (Nothing = a removal) and
-- @expected_hash@.
putAt :: H -> [Value] -> Text -> Maybe Entity -> Maybe ByteString -> IO (Int, Maybe Text)
putAt h grants rel ment mexp = do
  let prm =
        makeEntity "primitive/any" $
          VMap $
            [(VText "entity", entityToCbor e) | Just e <- [ment]]
              ++ [(VText "expected_hash", VBytes x) | Just x <- [mexp]]
  r <- call h grants "system/tree" "put" prm (Just (treeGetResource [relPath h rel] []))
  pure (rStatus r, rCode r)

getAt :: H -> Text -> IO (Int, Maybe Text)
getAt h rel = do
  r <- call h [grantOf ["system/tree"] ["get"] ["*", "/*/*"]] "system/tree" "get" (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource [relPath h rel] []))
  pure (rStatus r, rCode r)

-- | May write anything.
writer :: [Value]
writer = [grantOf ["system/tree"] ["put"] ["*", "/*/*"]]

-- | May write only under @test/ok/@ — so @test/p/…@ is a path it may NOT write.
narrow :: [Value]
narrow = [grantOf ["system/tree"] ["put"] ["test/ok/*"]]

zero33 :: ByteString
zero33 = BS.replicate 33 0

-- | Narrow the tree's serve bound to @test/ok/@: rebind the bootstrap
-- @system/tree@ handler entity with that @max_scope@ (§6.3's serve_bound reads it).
narrowTreeBound :: H -> IO ()
narrowTreeBound h = do
  mh <- Store.getAt (peerStore (hPeer h)) (relPath h "system/tree")
  case mh of
    Just he | VMap kvs <- entData he ->
      bindAt h "system/tree" $
        makeEntity (entType he) $
          VMap
            [ (k, if k == VText "max_scope" then VArray [grantOf ["system/tree"] ["get", "put"] ["test/ok/*"]] else v)
            | (k, v) <- kvs
            ]
    _ -> expectationFailure "precondition: no system/tree handler entity"

-- | Run @act@ for both unwritable shapes on a fresh peer each; every answer must
-- be 403 capability_denied and P's binding unchanged. Antecedent of the bound
-- shape: under the narrowed bound, test/ok/ is still writable (200).
forUnwritable :: (H -> [Value] -> IO ([(Int, Maybe Text)], Bool)) -> IO ()
forUnwritable act = do
  ha <- newH False
  ra <- act ha narrow
  hb <- newH False
  narrowTreeBound hb
  okB <- putAt hb writer "test/ok/antecedent" (Just (targetE "ok")) Nothing
  rb <- act hb writer
  let denied :: [(Int, Maybe Text)] -> ([(Int, Maybe Text)], Bool)
      denied rs = (map (const (403, Just "capability_denied")) rs, True)
  (("cap" :: Text, ra), okB, ("bound" :: Text, rb)) `shouldBe` (("cap", denied (fst ra)), (200, Nothing), ("bound", denied (fst rb)))

spec :: Spec
spec = describe "post-0.8.3.30 D DRAFT 2" $ do
  -- ── EP ─────────────────────────────────────────────────────────────────────
  -- PLANT EP-old: restore the v0.8.0 extract_peer (first segment of the
  -- normalized uri if is_peer_id, else LOCAL). EP2, EP4 and EP5 go red; EP1, EP3
  -- and the controls stay green. (LiveSpec DX1 is held by dispatch-outbound's own
  -- dispatch_path test — PLANT DX-guard.)
  describe "EP (item 1): extract_peer goes through dispatch_path" $ do
    it "(EP1) entity://{local}/system/tree -> the local peer" $ do
      h <- newH False
      let l = peerLocal (hPeer h)
      extractPeer l ("entity://" <> l <> "/system/tree") `shouldBe` l
    -- §5.4 canonicalize: a path starting "/" is ALREADY ABSOLUTE and passes
    -- through, so "/system/tree" is not peer-relative — its first segment is
    -- "system", dispatch_path refuses it, and it is NO_PEER like EP4.
    it "(EP2) peer-relative system/tree -> the local peer (canonicalization qualifies it); /system/tree is absolute, refused, NO_PEER" $ do
      h <- newH False
      let l = peerLocal (hPeer h)
      map (extractPeer l) ["system/tree", "/system/tree"]
        `shouldBe` [l, noPeer]
    it "(EP3) entity://{other valid peer}/x -> that peer" $ do
      h <- newH False
      let l = peerLocal (hPeer h)
          o = idPeerId other
      (o /= l, extractPeer l ("entity://" <> o <> "/x")) `shouldBe` (True, o)
    it "(EP4) entity://X/system/tree, X not a peer_id -> NO_PEER, which is not a peer-id and not local" $ do
      h <- newH False
      let l = peerLocal (hPeer h)
          r = extractPeer l ("entity://" <> notAPeer <> "/system/tree")
      (r, r == l, isPeerId r, isCanonicalPeerIdT r) `shouldBe` (noPeer, False, False, False)
    -- §4 row (b). This peer implements no extension and so no
    -- check_grant_covers (an extension pre-flight helper); §5.2 makes it
    -- check_permission's target tuple supplied directly, sharing its
    -- extract_peer and its scope loop. check_permission is driven here.
    it "(EP5) check_permission at entity://X/system/tree under a grant with NO peers scope -> DENY; control entity://{local}/system/tree -> ALLOW" $ do
      h <- newH False
      let l = peerLocal (hPeer h)
          (tok, _) = capFor h [grantOf ["*"] ["*"] ["*", "/*/*"]]
          verdictAt uri =
            checkPermission l l (makeExecute "t" uri "get" (makeEntity "primitive/any" (VMap [])) Nothing (idIdentityHash (hClient h)) (Just (entHash tok))) tok "system/tree"
      ( verdictAt ("entity://" <> notAPeer <> "/system/tree")
        , verdictAt ("entity://" <> l <> "/system/tree")
        )
        `shouldBe` (Deny, Allow)

  -- ── PO ─────────────────────────────────────────────────────────────────────
  describe "PO (item 2): put order is path -> expected_hash -> binding test" $ do
    -- PLANT PO-bt: an unbound removal answers 200 (removed: false) instead of
    -- 404. PO1 goes red.
    it "(PO1) a removal of nothing -> 404 not_found, nothing changes; control: bound -> 200, then get -> 404" $ do
      h <- newH False
      let rel = "test/p/po1"
      a <- putAt h writer rel Nothing Nothing
      bindAt h rel (targetE "po1")
      b <- putAt h writer rel Nothing Nothing
      g <- getAt h rel
      (a, b, g) `shouldBe` ((404, Just "not_found"), (200, Nothing), (404, Just "not_found"))
    -- A caller that may NOT write P, in the two shapes §6.3 has: (cap) the caller's
    -- capability does not cover P — refused by check_permission at DISPATCH, before
    -- the tree handler runs; (bound) the capability covers P but the tree's serve
    -- bound (its max_scope, §6.3 check_path_permission's second half) does not —
    -- refused INSIDE put, where the order this item rules is the only thing between
    -- the caller and P's state. Each row runs both.
    -- PLANT PO-ord: the binding test before the path check (PO2 red, bound shape).
    -- PLANT PO-cas: expected_hash before the path check (PO3, PO4 red, bound shape).
    it "(PO2) an unwritable removal -> 403 bound and unbound alike (both shapes)" $
      forUnwritable $ \h grants -> do
        let rel = "test/p/po2"
        a <- putAt h grants rel Nothing Nothing
        bindAt h rel (targetE "po2")
        b <- putAt h grants rel Nothing Nothing
        bound <- hashAt h rel
        pure ([a, b], bound == Just (entHash (targetE "po2")))
    it "(PO3) zero expected_hash from a caller that may NOT write P: write and removal, P bound and unbound -> 403 all four (both shapes)" $
      forUnwritable $ \h grants -> do
        let rel = "test/p/po3"
            e = targetE "po3"
        wu <- putAt h grants rel (Just e) (Just zero33)
        ru <- putAt h grants rel Nothing (Just zero33)
        unbound <- hashAt h rel
        bindAt h rel e
        wb <- putAt h grants rel (Just e) (Just zero33)
        rb <- putAt h grants rel Nothing (Just zero33)
        bound <- hashAt h rel
        pure ([wu, ru, wb, rb], unbound == Nothing && bound == Just (entHash e))
    it "(PO4) guessed expected_hash (the bound hash, and another) from a caller that may NOT write P, P bound: write and removal -> 403 all four (both shapes)" $
      forUnwritable $ \h grants -> do
        let rel = "test/p/po4"
            e = targetE "po4"
            guess = entHash (targetE "po4-other")
        bindAt h rel e
        rs <- sequence [putAt h grants rel ment (Just x) | x <- [entHash e, guess], ment <- [Just (targetE "po4-new"), Nothing]]
        bound <- hashAt h rel
        pure (rs, bound == Just (entHash e))
    -- PLANT PO-bt2: the binding test before the precondition. PO5 goes red
    -- (404 instead of 409).
    it "(PO5) precondition before the binding test: a caller that MAY write P, removal with a non-zero expected_hash on unbound P -> 409 hash_mismatch" $ do
      h <- newH False
      let rel = "test/p/po5"
      r <- putAt h writer rel Nothing (Just (entHash (targetE "po5")))
      unbound <- hashAt h rel
      (r, unbound) `shouldBe` ((409, Just "hash_mismatch"), Nothing)
    it "(PO6) the zero hash never removes: a caller that MAY write P -> bound 409, unbound 404; control: the bound hash removes -> 200" $ do
      h <- newH False
      let rel = "test/p/po6"
          e = targetE "po6"
      u <- putAt h writer rel Nothing (Just zero33)
      bindAt h rel e
      b <- putAt h writer rel Nothing (Just zero33)
      still <- hashAt h rel
      c <- putAt h writer rel Nothing (Just (entHash e))
      gone <- hashAt h rel
      (u, b, still, c, gone)
        `shouldBe` ((404, Just "not_found"), (409, Just "hash_mismatch"), Just (entHash e), (200, Nothing), Nothing)
