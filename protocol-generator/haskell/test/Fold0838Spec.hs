{-# LANGUAGE OverloadedStrings #-}

-- | The core folds 0.8.3.34–.38 (spec-data v0.8.3.38), where this build changed what
-- the peer does: -K's record step moved after validity and revocation (.34, §5.2 step
-- 4b), the token @nonce@ (.34, §3.6 / §5.1), a marker that does not land is 500/507
-- (.34, §5.1), -M's @patterns_overlap@ (.36, §5.2), and -P's revoke-on-replace (.38,
-- §4.2). -L (.35) and -I (.37) changed no code here: @tree:put@ binds only the entity
-- its params carry, and the PD-2 sender rows were built at -I DRAFT 1 (IDraft1Spec).
--
-- Mirrors go's @fold_0838_test.go@. Every request goes through the real
-- 'EntityCore.Peer.dispatch'; 'presentRaw' records nothing on the fixture's behalf,
-- because whether a root has an issuance record is what the RS rows are about.
module Fold0838Spec (spec) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (readIORef)
import Data.Maybe (isJust, listToMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Test.Hspec

import EntityCore.Capability (afterPeer, issuedBase, patternsOverlap)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Peer (..), handshakeMint, newConn)
import qualified EntityCore.Peer as P
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeConnectExecute, makeExecute)
import PeerHarness

anyP :: [(Value, Value)] -> Entity
anyP = makeEntity "primitive/any" . VMap

treeGet :: Value
treeGet = grantOf ["system/tree"] ["get"] ["*", "/*/*"]

-- | A root signed by the peer's own key outside any peer operation (so unrecorded).
rootOf :: H -> [Value] -> [(Value, Value)] -> (Entity, Entity)
rootOf h grants extra =
  let tok =
        makeEntity
          "system/capability/token"
          ( VMap
              ( [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
                , (VText "grantee", VBytes (idIdentityHash (hClient h)))
                , (VText "grants", VArray grants)
                , (VText "created_at", VUInt 5)
                ]
                  ++ extra
              )
          )
   in (tok, signEntity (hOwner h) tok)

-- | tree:get data/x under @(cap, capSig)@, RAW dispatch: nothing is recorded.
presentRaw :: H -> (Entity, Entity) -> IO (Int, Maybe Text)
presentRaw h (cap, capSig) = do
  let cl = hClient h
      exec = makeExecute "f38" (relPath h "system/tree") "get" (anyP []) (Just (treeGetResource [relPath h "data/x"] [])) (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      inc =
        [ (idIdentityHash cl, idPeerEntity cl)
        , (entHash execSig, execSig)
        , (entHash cap, cap)
        , (entHash capSig, capSig)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
  answer <$> P.dispatch (hPeer h) (hAuthConn h) (Envelope exec inc)

answer :: Maybe Envelope -> (Int, Maybe Text)
answer Nothing = (-1, Nothing)
answer (Just env) =
  let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
      res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
   in (st, res >>= (`textField` "code"))

markerAt :: H -> ByteString -> IO Bool
markerAt h t = isJust <$> Store.hashAt (peerStore (hPeer h)) (relPath h ("system/capability/revocations/" <> hexOf t))

bindMarker :: H -> ByteString -> IO ()
bindMarker h t =
  bindAt h ("system/capability/revocations/" <> hexOf t)
    (makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes t), (VText "revoked_at", VUInt 1)]))

faultMarkers :: Store.StoreFault -> Store.Faults
faultMarkers f = Store.noFaults {Store.fWrite = \p -> if "/system/capability/revocations/" `T.isInfixOf` p then Just f else Nothing}

-- | The handshake token (and its signature) an authenticate response carries.
tokenOf :: Envelope -> Maybe (Entity, Entity)
tokenOf env = do
  t <- listToMaybe [e | (_, e) <- envIncluded env, entType e == "system/capability/token"]
  s <- listToMaybe [e | (_, e) <- envIncluded env, entType e == "system/signature", bytesField e "target" == Just (entHash t)]
  pure (t, s)

-- | A peer whose policy gives the client a token that reads data/x, and the datum.
withPolicy :: IO H
withPolicy = do
  h <- newH False
  bindAt h "data/x" (anyP [(VText "v", VUInt 1)])
  let clientHex = hexOf (idIdentityHash (hClient h))
  bindAt h ("system/capability/policy/" <> clientHex)
    (makeEntity "system/capability/policy-entry" (VMap [(VText "peer_pattern", VText clientHex), (VText "grants", VArray [treeGet])]))
  pure h

readWith :: H -> (Entity, Entity) -> IO (Int, Maybe Text)
readWith h t = (\r -> (rStatus r, rCode r)) <$> callAs h t [] "system/tree" "get" (anyP []) (Just (treeGetResource [relPath h "data/x"] []))

spec :: Spec
spec = describe "core 0.8.3.34–.38 (spec-data v0.8.3.38)" $ do
  -- ── .34 §5.2 step 4b ──────────────────────────────────────────────────────
  -- PLANT RS (read the record first, ahead of the walk, validity and revocation): RS1
  -- goes red, and with it KDraft2Spec K2c, K2e and R2 (no DRAFT 2 marker pin to rescue
  -- them).
  describe ".34 §5.2 step 4b: the issuance record is its own step, after scope, validity and revocation" $ do
    it "(RS1) an EXPIRED root this peer signed, unrecorded -> 403 capability_expired (validity first, not the record)" $ do
      h <- newH False
      bindAt h "data/x" (anyP [(VText "v", VUInt 1)])
      presentRaw h (rootOf h [treeGet] [(VText "expires_at", VUInt 6)]) `shouldReturn` (403, Just "capability_expired")
    it "(RS2) OUT OF SCOPE and REVOKED, unrecorded -> 403 capability_denied (scope first); recorded -> the same" $ do
      h <- newH False
      bindAt h "data/x" (anyP [(VText "v", VUInt 1)])
      let r = rootOf h [grantOf ["system/tree"] ["get"] ["other/*"]] []
      bindMarker h (entHash (fst r))
      unrecorded <- presentRaw h r
      recordSignedRoots (hPeer h) [fst r]
      recorded <- presentRaw h r
      (unrecorded, recorded) `shouldBe` ((403, Just "capability_denied"), (403, Just "capability_denied"))
    it "(RS3) in scope, valid, unrevoked, unrecorded -> 403 capability_denied, last; recorded -> 200" $ do
      h <- newH False
      bindAt h "data/x" (anyP [(VText "v", VUInt 1)])
      let r = rootOf h [treeGet] []
      unrecorded <- presentRaw h r
      recordSignedRoots (hPeer h) [fst r]
      recorded <- presentRaw h r
      (unrecorded, recorded) `shouldBe` ((403, Just "capability_denied"), (200, Nothing))

  -- ── .34 §3.6 / §5.1: nonce ────────────────────────────────────────────────
  -- PLANT NONCE (drop the nonce from 'mintTokenLinked'): NC1, NC2, P2 (a renew in the
  -- handshake's millisecond is the same root) and M1Rev11Spec's step-back row go red.
  describe ".34 §3.6 / §5.1: every runtime mint carries a fresh 16-byte nonce" $ do
    it "(NC1) two mints of one grant in one millisecond carry 16-byte nonces, distinct, so they are two roots" $ do
      h <- newH False
      (a, _) <- handshakeMint (hPeer h) 5000000 (idIdentityHash (hClient h)) [treeGet] Nothing
      (b, _) <- handshakeMint (hPeer h) 5000000 (idIdentityHash (hClient h)) [treeGet] Nothing
      let na = bytesField a "nonce"
          nb = bytesField b "nonce"
      (BS.length <$> na, BS.length <$> nb, na /= nb, entHash a /= entHash b) `shouldBe` (Just 16, Just 16, True, True)
    it "(NC2) the authenticate token and the boot-time owner capability each carry one" $ do
      h <- newH False
      conn <- newConn
      hs <- handshakeEnv (hPeer h) conn (hClient h)
      Just owner <- Store.getAt (peerStore (hPeer h)) (relPath h ("system/capability/policy/" <> hexOf (idIdentityHash (hOwner h))))
      ( (BS.length <$>) . (`bytesField` "nonce") . fst <$> tokenOf hs
        , BS.length <$> bytesField owner "nonce"
        )
        `shouldBe` (Just (Just 16), Just 16)

  -- ── .34 §5.1: a marker that did not land ──────────────────────────────────
  -- PLANT MK (restore Store.bindIfAbsent in revoke): MK1 and MK2 go red.
  describe ".34 §5.1: a revocation marker that does not land is 500 / 507, and nothing is revoked" $ do
    let revokeCap h = capFor h [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]]
        revokeOf h t = (\r -> (rStatus r, rCode r)) <$> callAs h (revokeCap h) [] "system/capability" "revoke" (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes t)])) Nothing
    it "(MK1) the marker write fails -> 500 storage_error, no marker; with the fault gone -> 200, marked" $ do
      h <- newH False
      let t = entHash (fst (rootOf h [treeGet] []))
      Store.setFaults (peerStore (hPeer h)) (faultMarkers Store.FaultError)
      bad <- revokeOf h t
      badMarked <- markerAt h t
      Store.setFaults (peerStore (hPeer h)) Store.noFaults
      good <- revokeOf h t
      goodMarked <- markerAt h t
      (bad, badMarked, good, goodMarked) `shouldBe` ((500, Just "storage_error"), False, (200, Nothing), True)
    it "(MK2) the store is full -> 507 storage_full; a repeat revoke of a marked token under the fault -> 200 (nothing to write)" $ do
      h <- newH False
      let t = entHash (fst (rootOf h [treeGet] []))
      Store.setFaults (peerStore (hPeer h)) (faultMarkers Store.FaultFull)
      full <- revokeOf h t
      bindMarker h t
      repeat' <- revokeOf h t
      (full, repeat') `shouldBe` ((507, Just "storage_full"), (200, Nothing))

  -- ── .38 §4.2 (-P) ─────────────────────────────────────────────────────────
  -- PLANT P (drop the revocation of the replaced token in 'mintGrantFor'): P1, P2 and P4
  -- go red; P3, the control, stays green.
  describe ".38 §4.2 (-P): a fresh handshake mint revokes, by marker, the token it replaces" $ do
    it "(P1) a second authenticate by the same remote: the first token is marked and refused capability_revoked; the fresh one serves" $ do
      h <- withPolicy
      c1 <- newConn
      Just old <- tokenOf <$> handshakeEnv (hPeer h) c1 (hClient h)
      pre <- readWith h old
      c2 <- newConn
      Just fresh <- tokenOf <$> handshakeEnv (hPeer h) c2 (hClient h)
      oldMarked <- markerAt h (entHash (fst old))
      oldNow <- readWith h old
      freshNow <- readWith h fresh
      (pre, entHash (fst old) /= entHash (fst fresh), oldMarked, oldNow, freshNow)
        `shouldBe` ((200, Nothing), True, True, (403, Just "capability_revoked"), (200, Nothing))
    it "(P2) renew on the session replaces its token the same way" $ do
      h <- withPolicy
      c1 <- newConn
      Just old <- tokenOf <$> handshakeEnv (hPeer h) c1 (hClient h)
      renewed <- P.dispatch (hPeer h) c1 (Envelope (makeConnectExecute "r1" "renew" (anyP [])) [])
      let fresh = renewed >>= tokenOf
      oldMarked <- markerAt h (entHash (fst old))
      (isJust fresh, fmap ((/= entHash (fst old)) . entHash . fst) fresh, oldMarked) `shouldBe` (True, Just True, True)
    it "(P3) control: another remote's handshake does not revoke this remote's token" $ do
      h <- withPolicy
      c1 <- newConn
      Just mine <- tokenOf <$> handshakeEnv (hPeer h) c1 (hClient h)
      c2 <- newConn
      _ <- handshakeEnv (hPeer h) c2 (seedIdentity 0x77)
      (,) <$> markerAt h (entHash (fst mine)) <*> readWith h mine `shouldReturn` (False, (200, Nothing))
    it "(P4) the replaced token's marker fails to land -> the fresh authenticate is 500 storage_error, no token, not established" $ do
      h <- withPolicy
      c1 <- newConn
      _ <- handshakeEnv (hPeer h) c1 (hClient h)
      Store.setFaults (peerStore (hPeer h)) (faultMarkers Store.FaultError)
      c2 <- newConn
      env <- handshakeEnv (hPeer h) c2 (hClient h)
      est <- readIORef (connEstablished c2)
      (answer (Just env), tokenOf env, est) `shouldBe` ((500, Just "storage_error"), Nothing, False)
    -- B1 (0.8.3.41 §4.2): record and revocation are one step, so the failed marker also
    -- unbinds the fresh token's issuance record: no recorded, undelivered token stays
    -- live. PLANT (drop the unbind in mintGrantFor): the record count rises by one.
    it "(P5) B1: the same failure leaves no fresh issuance record bound (record and revocation are one step)" $ do
      h <- withPolicy
      c1 <- newConn
      _ <- handshakeEnv (hPeer h) c1 (hClient h)
      let records = either (const (-1)) length <$> Store.tryBindingsUnder (peerStore (hPeer h)) (issuedBase (peerLocal (hPeer h)) <> "/")
      nBefore <- records
      Store.setFaults (peerStore (hPeer h)) (faultMarkers Store.FaultError)
      c2 <- newConn
      env <- handshakeEnv (hPeer h) c2 (hClient h)
      Store.setFaults (peerStore (hPeer h)) Store.noFaults
      nAfter <- records
      (answer (Just env), nBefore >= 1, nAfter) `shouldBe` ((500, Just "storage_error"), True, nBefore)

  -- ── .36 §5.2 (-M) ─────────────────────────────────────────────────────────
  -- PLANT M (restore the prefix-only patternsOverlap): M1 goes red.
  describe ".36 §5.2 (-M): patterns_overlap reads the peer wildcard as matching does" $ do
    let pp = "/12D3KooWPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" :: Text
        rows =
          [ ("/*/secret", pp <> "/secret", True) -- the -M hole: a peer wildcard against its peer
          , ("/*/secret/*", pp <> "/secret/*", True)
          , (pp <> "/secret", "/*/secret", True) -- either side
          , (pp <> "/secret/*", "/*/secret", False) -- no path is both the leaf and under it
          , ("/*/a/*", pp <> "/b/*", False) -- after the peer, disjoint
          , (pp <> "/a", pp <> "/a/*", False) -- concrete: `/*` gives no bare-prefix self-match
          , (pp <> "/a/x", pp <> "/a/*", True) -- concrete, matched
          , ("/*", pp <> "/x", True) -- every path of every peer
          , ("/*", "/*/x/*", True) -- after_peer("/*") is "*"
          , (pp <> "/sec/*", pp <> "/secret/*", True) -- character-prefix siblings: the permitted direction
          , ("*", pp <> "/anything/*", True) -- bare `*`
          ]
    it "(M1) the 11 rows of go's table" $
      [(a, b, patternsOverlap a b) | (a, b, _) <- rows] `shouldBe` rows
    it "(M2) after_peer: \"*\" and \"/*\" -> \"*\"; /seg/rest -> rest; one segment -> \"\"" $
      map afterPeer ["*", "/*", pp <> "/a/b", "/*/x/*", pp] `shouldBe` ["*", "*", "a/b", "x/*", ""]
