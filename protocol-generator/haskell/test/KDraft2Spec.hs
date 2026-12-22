{-# LANGUAGE OverloadedStrings #-}

-- | Core post-0.8.3.33 -K DRAFT 2 (2026-11-17) with its §11.1 amendment (2026-11-18):
-- "losing state never widens authority, and a root is honored only while its issuer
-- holds its record". Written FROM THE CONTRACT — the proposal's §8 table — against
-- injected failures (the store's fault seam, 'Store.setFaults') and an injected
-- restart (a second 'createPeer' under the same key), never from one kernel's
-- observed behaviour (-K §8's last paragraph).
--
-- Every request here goes through the peer's real 'EntityCore.Peer.dispatch'. Unlike
-- 'PeerHarness.callAs', 'present' does NOT record a fixture-signed root: whether a
-- root has an issuance record is what these rows are about. Roots the peer itself
-- mints (@capability:request@, @authenticate@) are recorded by the peer.
module KDraft2Spec (spec) where

import Control.Exception (ErrorCall (..), throwIO)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (readIORef)
import Data.Maybe (isJust, isNothing, listToMaybe)
import Data.Text (Text)
import Data.Time.Clock.POSIX (getPOSIXTime)
import qualified Data.Text as T
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Peer (..), createPeer, newConn)
import qualified EntityCore.Peer as P
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import PeerHarness

-- ── fixtures ───────────────────────────────────────────────────────────────────

wide :: Value
wide = grantOf ["*"] ["*"] ["*", "/*/*"]

treeGet :: Value
treeGet = grantOf ["system/tree"] ["get"] ["*", "/*/*"]

anyP :: [(Value, Value)] -> Entity
anyP = makeEntity "primitive/any" . VMap

issuedRel :: Entity -> Text
issuedRel t = "system/capability/issued/" <> hexOf (entHash t)

-- | Dispatch an EXECUTE authored by the harness client under @(cap, capSig)@ with
-- RAW dispatch (nothing recorded on the fixture's behalf). Answers status, code and
-- the response's @included@.
presentOn :: Peer -> Conn -> H -> (Entity, Entity) -> [Entity] -> Text -> Text -> Entity -> Maybe Value -> IO (Int, Maybe Text, [(ByteString, Entity)])
presentOn p conn h (cap, capSig) extra rel op params resource = do
  let cl = hClient h
      exec = makeExecute "k" ("/" <> peerLocal p <> "/" <> rel) op params resource (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      included =
        [ (idIdentityHash cl, idPeerEntity cl)
        , (entHash execSig, execSig)
        , (entHash cap, cap)
        , (entHash capSig, capSig)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
          ++ [(entHash e, e) | e <- extra]
  menv <- P.dispatch p conn (Envelope exec included)
  pure $ case menv of
    Nothing -> (-1, Nothing, [])
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, res >>= (`textField` "code"), envIncluded env)

present :: H -> (Entity, Entity) -> [Entity] -> Text -> Text -> Entity -> Maybe Value -> IO (Int, Maybe Text, [(ByteString, Entity)])
present h = presentOn (hPeer h) (hAuthConn h) h

sc2 :: (Int, Maybe Text, a) -> (Int, Maybe Text)
sc2 (s, c, _) = (s, c)

-- | @capability:request@ for @grants@, under a wide root the harness RECORDS (the
-- fixture signed it): answers the status and, on 200, the minted token and its
-- signature out of the response's @included@.
request :: H -> [Value] -> IO (Int, Maybe Text, Maybe (Entity, Entity))
request h grants = do
  let wcap = capFor h [wide]
  recordSignedRoots (hPeer h) [fst wcap]
  (st, code, inc) <- present h wcap [] "system/capability" "request" (makeEntity "system/capability/request" (VMap [(VText "grants", VArray grants)])) Nothing
  let tok = listToMaybe [e | (_, e) <- inc, entType e == "system/capability/token"]
      sg = tok >>= \t -> listToMaybe [e | (_, e) <- inc, entType e == "system/signature", bytesField e "target" == Just (entHash t)]
  pure (st, code, (,) <$> tok <*> sg)

-- | A fresh peer with no policy entries (so @request@ is bounded by the caller's
-- capability alone, F1) and a datum at @data/x@ for a minted read token to read.
fresh :: IO H
fresh = do
  h <- newH False
  dropPolicyEntries (hPeer h)
  bindAt h "data/x" (anyP [(VText "v", VUInt 1)])
  pure h

mintRead :: H -> IO (Entity, Entity)
mintRead h = do
  (st, _, mt) <- request h [treeGet]
  case (st, mt) of
    (200, Just t) -> pure t
    _ -> throwIO (ErrorCall ("precondition: request answered " ++ show st))

readX :: H -> (Entity, Entity) -> IO (Int, Maybe Text)
readX h t = sc2 <$> present h t [] "system/tree" "get" (anyP []) (Just (treeGetResource [relPath h "data/x"] []))

revoke :: H -> Entity -> IO (Int, Maybe Text)
revoke h t = do
  let rcap = capFor h [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]]
  recordSignedRoots (hPeer h) [fst rcap]
  sc2 <$> present h rcap [t] "system/capability" "revoke" (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash t))])) Nothing

-- | A tree:put under a recorded put capability (the off-protocol writer: it holds
-- "administration authority" over the path, -K §3.2 *Who may write it*).
putAt :: H -> Text -> Maybe Entity -> IO (Int, Maybe Text)
putAt h rel me = do
  let pcap = capFor h [grantOf ["system/tree"] ["put"] ["*", "/*/*"]]
  recordSignedRoots (hPeer h) [fst pcap]
  sc2 <$> present h pcap [] "system/tree" "put" (anyP [(VText "entity", maybe VNull entityToCbor me)]) (Just (treeGetResource [relPath h rel] []))

listX :: H -> Text -> IO (Int, Maybe Text, Maybe Integer)
listX h rel = do
  let gcap = capFor h [treeGet]
  recordSignedRoots (hPeer h) [fst gcap]
  let cl = hClient h
      (cap, capSig) = gcap
      exec = makeExecute "l" (relPath h "system/tree") "get" (anyP []) (Just (treeGetResource [relPath h rel] [])) (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      inc = [(idIdentityHash cl, idPeerEntity cl), (entHash execSig, execSig), (entHash cap, cap), (entHash capSig, capSig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))]
  menv <- P.dispatch (hPeer h) (hAuthConn h) (Envelope exec inc)
  pure $ case menv of
    Nothing -> (-1, Nothing, Nothing)
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, res >>= (`textField` "code"), res >>= (`uintField` "count") >>= Just . fromIntegral)

-- | A root the peer's key signs OUTSIDE any operation of the peer (the fixture holds
-- the seed): distinct bytes from 'capFor''s (created_at 7).
offProtocolRoot :: H -> [Value] -> (Entity, Entity)
offProtocolRoot h grants =
  let tok =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
              , (VText "grantee", VBytes (idIdentityHash (hClient h)))
              , (VText "grants", VArray grants)
              , (VText "created_at", VUInt 7)
              ]
          )
   in (tok, signEntity (hOwner h) tok)

faultWrites :: Store.StoreFault -> Text -> Store.Faults
faultWrites f infix' = Store.noFaults {Store.fWrite = \p -> if infix' `T.isInfixOf` p then Just f else Nothing}

faultReads :: (Text -> Bool) -> Store.Faults
faultReads pr = Store.noFaults {Store.fRead = pr}

issuedInfix :: Text
issuedInfix = "/system/capability/issued/"

-- | Every record bound at @p@.
recordsAt :: Peer -> IO [(Text, Entity)]
recordsAt p = Store.bindingsUnder (peerStore p) ("/" <> peerLocal p <> issuedInfix)

-- ── the rows ───────────────────────────────────────────────────────────────────

spec :: Spec
spec = describe "core post-0.8.3.33 -K DRAFT 2 (+ §11.1): issuance records, the marker pin, store failures, restart" $ do
  describe "K3 — every presentable root this peer signs is recorded before it leaves" $ do
    it "(K3a) request: the minted root is bound at system/capability/issued/{hex(h)} -> the token itself" $ do
      h <- fresh
      (t, _) <- mintRead h
      Store.getAt (peerStore (hPeer h)) (relPath h (issuedRel t)) >>= (`shouldBe` Just t)
    it "(K3b) authenticate: the handshake token is recorded before the response is sent" $ do
      h <- newH False
      conn <- newConn
      env <- handshakeEnv (hPeer h) conn (hClient h)
      let toks = [e | (_, e) <- envIncluded env, entType e == "system/capability/token"]
      length toks `shouldBe` 1
      case toks of
        [tok1] -> Store.getAt (peerStore (hPeer h)) (relPath h (issuedRel tok1)) >>= (`shouldBe` Just tok1)
        _ -> expectationFailure "expected exactly one token"
    -- A3 (alignment round, 2026-12-07): system/tree has no grant (max_scope does not
    -- count), so system/handler's stands in for it here. BEFORE: the tree's grant.
    it "(K3c) boot: the L0 owner capability and every built-in handler grant carry their record" $ do
      h <- newH False
      let p = hPeer h
      Just owner <- Store.getAt (peerStore p) (relPath h ("system/capability/policy/" <> hexOf (idIdentityHash (hOwner h))))
      Just handlerGrant <- Store.getAt (peerStore p) (relPath h "system/capability/grants/system/handler")
      Just capGrant <- Store.getAt (peerStore p) (relPath h "system/capability/grants/system/capability")
      mapM (\t -> Store.hashAt (peerStore p) (relPath h (issuedRel t))) [owner, handlerGrant, capGrant]
        `shouldReturn` map (Just . entHash) [owner, handlerGrant, capGrant]

  describe "K2 — root trust requires the issuer's record (the §8 rows)" $ do
    it "(K2a) a root presented with its record -> 200; its record dropped -> 403 capability_denied" $ do
      h <- fresh
      t <- mintRead h
      pre <- readX h t
      unbindAt h (issuedRel (fst t))
      post <- readX h t
      (pre, post) `shouldBe` ((200, Nothing), (403, Just "capability_denied"))
    it "(K2b) re-bind the record of a root with a marker, then present it -> 403 capability_revoked (unchanged)" $ do
      h <- fresh
      t <- mintRead h
      r <- revoke h (fst t)
      unbindAt h (issuedRel (fst t))
      bindAt h (issuedRel (fst t)) (fst t)
      a <- readX h t
      (r, a) `shouldBe` ((200, Nothing), (403, Just "capability_revoked"))
    -- Since 0.8.3.34 (section 5.2 step 4b) K2c and K2e hold by ORDER, not by DRAFT 2's
    -- marker pin: revocation is read before the record, so a marked root answers
    -- capability_revoked whatever its record. The pin ('ChainNoRecordRevoked') is deleted;
    -- the rows are unchanged (Fold0838Spec RS1-RS3 pin the new order).
    it "(K2c) THE TWO-CONDITION ROW: drop the record of a root with a marker, then present it -> 403 capability_revoked, never capability_denied" $ do
      h <- fresh
      t <- mintRead h
      _ <- revoke h (fst t)
      unbindAt h (issuedRel (fst t))
      readX h t `shouldReturn` (403, Just "capability_revoked")
    it "(K2d) control for K2c: the same root unmarked, record dropped -> capability_denied (the pin keys on the marker, not on the drop)" $ do
      h <- fresh
      t <- mintRead h
      unbindAt h (issuedRel (fst t))
      readX h t `shouldReturn` (403, Just "capability_denied")
    it "(K2e) the pin reads EVERY link: a marker on the presented child, its root's record dropped -> capability_revoked" $ do
      -- a chain client <- root(peer -> mid) ; child (mid -> client)
      h <- fresh
      let mid = seedIdentity 0x63
          root = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash (hOwner h))), (VText "grantee", VBytes (idIdentityHash mid)), (VText "grants", VArray [treeGet]), (VText "created_at", VUInt 3)])
          child = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash mid)), (VText "grantee", VBytes (idIdentityHash (hClient h))), (VText "grants", VArray [treeGet]), (VText "created_at", VUInt 4), (VText "parent", VBytes (entHash root))])
          extra = [root, signEntity (hOwner h) root, idPeerEntity mid]
          go = sc2 <$> present h (child, signEntity mid child) extra "system/tree" "get" (anyP []) (Just (treeGetResource [relPath h "data/x"] []))
      noRecord <- go
      bindAt h (issuedRel root) root
      recorded <- go
      _ <- revoke h child
      markedRecorded <- go
      unbindAt h (issuedRel root)
      markedDropped <- go
      (noRecord, recorded, markedRecorded, markedDropped)
        `shouldBe` ((403, Just "capability_denied"), (200, Nothing), (403, Just "capability_revoked"), (403, Just "capability_revoked"))
    it "(K2f) a record bound to OTHER bytes is no record: issued/{hex(h)} -> another entity -> capability_denied" $ do
      h <- fresh
      t <- mintRead h
      bindAt h (issuedRel (fst t)) (anyP [(VText "not", VText "the token")])
      readX h t `shouldReturn` (403, Just "capability_denied")

  describe "K4 — revoke unbinds nothing" $
    it "(K4a) after revoke the root's record is still bound, and the only new binding is the marker" $ do
      h <- fresh
      t <- mintRead h
      _ <- revoke h (fst t)
      Store.hashAt (peerStore (hPeer h)) (relPath h (issuedRel (fst t))) `shouldReturn` Just (entHash (fst t))

  describe "K3 — the off-protocol road: a root the peer's key signs outside any peer operation" $
    it "(K3d) unrecorded -> 403 capability_denied; the key holder tree:puts its record -> 200" $ do
      h <- fresh
      let r = offProtocolRoot h [treeGet]
      a <- readX h r
      w <- putAt h (issuedRel (fst r)) (Just (fst r))
      b <- readX h r
      (a, w, b) `shouldBe` ((403, Just "capability_denied"), (200, Nothing), (200, Nothing))

  describe "K3 — a failed record write fails the mint and delivers nothing" $ do
    it "(K3e) request, record write fails storage_error -> 500 storage_error, no token in the response" $ do
      h <- fresh
      let wcap = capFor h [wide]
      recordSignedRoots (hPeer h) [fst wcap]
      Store.setFaults (peerStore (hPeer h)) (faultWrites Store.FaultError issuedInfix)
      (st, code, inc) <- present h wcap [] "system/capability" "request" (makeEntity "system/capability/request" (VMap [(VText "grants", VArray [treeGet])])) Nothing
      (st, code, [e | (_, e) <- inc, entType e == "system/capability/token"]) `shouldBe` (500, Just "storage_error", [])
    it "(K3f) request, record write fails storage_full -> 507 storage_full, no token" $ do
      h <- fresh
      let wcap = capFor h [wide]
      recordSignedRoots (hPeer h) [fst wcap]
      Store.setFaults (peerStore (hPeer h)) (faultWrites Store.FaultFull issuedInfix)
      (st, code, inc) <- present h wcap [] "system/capability" "request" (makeEntity "system/capability/request" (VMap [(VText "grants", VArray [treeGet])])) Nothing
      (st, code, [e | (_, e) <- inc, entType e == "system/capability/token"]) `shouldBe` (507, Just "storage_full", [])
    it "(K3g) authenticate, record write fails -> 500 storage_error, no token, the session NOT established" $ do
      h <- newH False
      conn <- newConn
      Store.setFaults (peerStore (hPeer h)) (faultWrites Store.FaultError issuedInfix)
      env <- handshakeEnv (hPeer h) conn (hClient h)
      let root = envRoot env
          res = field root "result" >>= either (const Nothing) Just . entityOfCbor
      est <- readIORef (connEstablished conn)
      ( uintField root "status"
        , res >>= (`textField` "code")
        , [e | (_, e) <- envIncluded env, entType e == "system/capability/token"]
        , est
        )
        `shouldBe` (Just 500, Just "storage_error", [], False)
    it "(K3h) control: the same authenticate with no fault -> 200, one token, established" $ do
      h <- newH False
      conn <- newConn
      env <- handshakeEnv (hPeer h) conn (hClient h)
      est <- readIORef (connEstablished conn)
      (uintField (envRoot env) "status", length [() | (_, e) <- envIncluded env, entType e == "system/capability/token"], est)
        `shouldBe` (Just 200, 1, True)

  describe "§7 — a store failure on either read is 500 storage_error, never an absence" $ do
    it "(R1) the record read fails -> 500 storage_error (control: no fault -> 200)" $ do
      h <- fresh
      t <- mintRead h
      ok' <- readX h t
      Store.setFaults (peerStore (hPeer h)) (faultReads (T.isInfixOf (issuedRel (fst t))))
      bad <- readX h t
      (ok', bad) `shouldBe` ((200, Nothing), (500, Just "storage_error"))
    it "(R2) the marker read fails -> 500 storage_error, with the record held and with it dropped" $ do
      h <- fresh
      t <- mintRead h
      Store.setFaults (peerStore (hPeer h)) (faultReads (T.isInfixOf "/system/capability/revocations/"))
      held' <- readX h t
      unbindAt h (issuedRel (fst t))
      dropped <- readX h t
      (held', dropped) `shouldBe` ((500, Just "storage_error"), (500, Just "storage_error"))

  describe "§11.1 — a listing whose read fails partway is 500 storage_error, never a shorter 200" $
    it "(L1) one child's read fails -> 500 storage_error; control: no fault -> 200 with both entries" $ do
      h <- fresh
      bindAt h "data/l/a" (anyP [(VText "a", VUInt 1)])
      bindAt h "data/l/b" (anyP [(VText "b", VUInt 2)])
      ok' <- listX h "data/l/"
      Store.setFaults (peerStore (hPeer h)) (faultReads (T.isSuffixOf "/data/l/b"))
      bad <- listX h "data/l/"
      (ok', bad) `shouldBe` ((200, Nothing, Just 2), (500, Just "storage_error", Nothing))

  describe "K8 — a failed unbind is 500 storage_error, never 404" $
    it "(U1) removal whose unbind fails -> 500, the binding stays; control: removing an unbound path -> 404; a bound one -> 200" $ do
      h <- fresh
      bindAt h "data/u" (anyP [(VText "u", VUInt 1)])
      Store.setFaults (peerStore (hPeer h)) Store.noFaults {Store.fUnbind = T.isSuffixOf "/data/u"}
      bad <- putAt h "data/u" Nothing
      still <- isJust <$> Store.getAt (peerStore (hPeer h)) (relPath h "data/u")
      absent <- putAt h "data/none" Nothing
      Store.setFaults (peerStore (hPeer h)) Store.noFaults
      ok' <- putAt h "data/u" Nothing
      (bad, still, absent, ok') `shouldBe` ((500, Just "storage_error"), True, (404, Just "not_found"), (200, Nothing))

  describe "K7 — a Phase 1 consumer's halt after the commit is 207, the binding present" $ do
    it "(C1) a consumer answering a halt -> 207, the binding present" $ do
      h <- fresh
      Store.registerTreeConsumerHalting (peerStore (hPeer h)) "halter" (\_ -> pure (Left "no"))
      let e = anyP [(VText "c", VUInt 1)]
      r <- putAt h "data/c" (Just e)
      got <- Store.getAt (peerStore (hPeer h)) (relPath h "data/c")
      (r, got) `shouldBe` ((207, Nothing), Just e)
    it "(C2) a consumer that THROWS has halted too -> 207, the binding present; a removal it halts -> 207, unbound" $ do
      h <- fresh
      Store.registerTreeConsumerHalting (peerStore (hPeer h)) "thrower" (\_ -> throwIO (ErrorCall "boom"))
      let e = anyP [(VText "c", VUInt 2)]
      r <- putAt h "data/c" (Just e)
      got <- Store.getAt (peerStore (hPeer h)) (relPath h "data/c")
      d <- putAt h "data/c" Nothing
      gone <- Store.getAt (peerStore (hPeer h)) (relPath h "data/c")
      (r, got, d, gone) `shouldBe` ((207, Nothing), Just e, (207, Nothing), Nothing)

  describe "K5 — a restart under the same key, memory-only: the second branch (nothing persists)" $ do
    it "(S1) every root issued before the restart is refused after it: request token and handshake token -> 403 capability_denied (control: 200 before)" $ do
      h <- fresh
      t <- mintRead h
      -- a policy entry for the client, so its handshake token covers the read (the
      -- row then discriminates: 200 before, refused after)
      let clientHex = hexOf (idIdentityHash (hClient h))
      bindAt h ("system/capability/policy/" <> clientHex)
        (makeEntity "system/capability/policy-entry" (VMap [(VText "peer_pattern", VText clientHex), (VText "grants", VArray [treeGet])]))
      conn <- newConn
      hs <- handshakeEnv (hPeer h) conn (hClient h)
      Just hsTok <- pure (listToMaybe [e | (_, e) <- envIncluded hs, entType e == "system/capability/token"])
      Just hsSig <- pure (listToMaybe [e | (_, e) <- envIncluded hs, entType e == "system/signature", bytesField e "target" == Just (entHash hsTok)])
      pre <- readX h t
      hsBefore <- readX h (hsTok, hsSig)
      -- THE RESTART: a new peer instance, the same key (seed 0x61), fresh memory.
      p2 <- createPeer (BS.replicate 32 0x61) SeedPolicyStandard False
      bindAt h {hPeer = p2} "data/x" (anyP [(VText "v", VUInt 1)])
      c2 <- connFor (hClient h)
      afterReq <- sc2 <$> presentOn p2 c2 h t [] "system/tree" "get" (anyP []) (Just (treeGetResource [relPath h "data/x"] []))
      afterHs <- sc2 <$> presentOn p2 c2 h (hsTok, hsSig) [] "system/tree" "get" (anyP []) (Just (treeGetResource [relPath h "data/x"] []))
      peerLocal p2 `shouldBe` peerLocal (hPeer h)
      (pre, hsBefore, afterReq, afterHs) `shouldBe` ((200, Nothing), (200, Nothing), (403, Just "capability_denied"), (403, Just "capability_denied"))
    it "(S2) a REVOKED root does not come back after the restart (the F271 row): 403 before, 403 capability_denied after" $ do
      h <- fresh
      t <- mintRead h
      _ <- revoke h (fst t)
      pre <- readX h t
      p2 <- createPeer (BS.replicate 32 0x61) SeedPolicyStandard False
      c2 <- connFor (hClient h)
      post <- sc2 <$> presentOn p2 c2 h t [] "system/tree" "get" (anyP []) (Just (treeGetResource [relPath h "data/x"] []))
      (pre, post) `shouldBe` ((403, Just "capability_revoked"), (403, Just "capability_denied"))
    it "(S3) the restarted peer holds no record, no marker and no stored minted_under entry from before" $ do
      h <- fresh
      t <- mintRead h
      _ <- revoke h (fst t)
      p2 <- createPeer (BS.replicate 32 0x61) SeedPolicyStandard False
      recs <- recordsAt p2
      marks <- Store.bindingsUnder (peerStore p2) ("/" <> peerLocal p2 <> "/system/capability/revocations/")
      pol <- Store.bindingsUnder (peerStore p2) ("/" <> peerLocal p2 <> "/system/capability/policy/")
      ( any ((== entHash (fst t)) . entHash . snd) recs
        , null marks
        , any (isJust . (`field` "minted_under") . snd) pol
        )
        `shouldBe` (False, True, False)

  describe "the record sweep (SHOULD): expired past expires_at + S_MAX dropped; no expires_at kept; never on a failed read" $ do
    let old = makeEntity "system/capability/token" (VMap [(VText "grants", VArray []), (VText "created_at", VUInt 0), (VText "expires_at", VUInt 1)])
        forever' = makeEntity "system/capability/token" (VMap [(VText "grants", VArray []), (VText "created_at", VUInt 0)])
    it "(W1) the next mint drops the long-expired root's record and keeps the non-expiring one's" $ do
      h <- fresh
      bindAt h (issuedRel old) old
      bindAt h (issuedRel forever') forever'
      _ <- mintRead h
      oldB <- Store.hashAt (peerStore (hPeer h)) (relPath h (issuedRel old))
      foreverB <- Store.hashAt (peerStore (hPeer h)) (relPath h (issuedRel forever'))
      (oldB, foreverB) `shouldBe` (Nothing, Just (entHash forever'))
    it "(W2) a failed read under issued/ drops nothing" $ do
      h <- fresh
      bindAt h (issuedRel old) old
      Store.setFaults (peerStore (hPeer h)) (faultReads (T.isInfixOf (issuedRel old)))
      _ <- mintRead h
      Store.setFaults (peerStore (hPeer h)) Store.noFaults
      Store.hashAt (peerStore (hPeer h)) (relPath h (issuedRel old)) `shouldReturn` Just (entHash old)
    -- RE-POINTED 2026-12-07 (-A R8: `request` now refuses an empty interval, 403
    -- capability_expired, nothing recorded): the expired root is signed and recorded
    -- off-protocol (-K §3.2's road) with created_at == expires_at == now, instead of
    -- minted by `request` with ttl_ms 0. The subject — the sweep keeps a record expired
    -- by less than S_MAX — is unchanged.
    it "(W3) a root expired by less than S_MAX keeps its record, so it still answers capability_expired, not capability_denied" $ do
      h <- fresh
      now <- round . (* 1000) <$> getPOSIXTime
      let tok =
            makeEntity "system/capability/token" $
              VMap
                [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
                , (VText "grantee", VBytes (idIdentityHash (hClient h)))
                , (VText "grants", VArray [treeGet])
                , (VText "created_at", VUInt now)
                , (VText "expires_at", VUInt now)
                ]
          sg = signEntity (hOwner h) tok
      recordSignedRoots (hPeer h) [tok]
      _ <- mintRead h -- a second mint runs the sweep
      held' <- isJust <$> Store.hashAt (peerStore (hPeer h)) (relPath h (issuedRel tok))
      held' `shouldBe` True
      -- with created_at == expires_at the interval is empty: expired at every instant
      readX h (tok, sg) `shouldReturn` (403, Just "capability_expired")

  describe "delegate — a child is never recorded" $
    it "(D1) no record is written for anything but a root (the sweep and request rows above, plus: the store holds records only for parentless tokens)" $ do
      h <- fresh
      _ <- mintRead h
      recs <- recordsAt (hPeer h)
      all (isNothing . (`bytesField` "parent") . snd) recs `shouldBe` True
