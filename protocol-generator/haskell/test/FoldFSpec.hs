{-# LANGUAGE OverloadedStrings #-}

-- | Core PROPOSAL-POST-0.8.4-F DRAFT 1 + Amendment 1 (2026-12-07), the rows a generated
-- peer owes:
--
--   F1 (§4.2 [MUST]) a mint revokes nothing: a token minted for an identity, at
--      authenticate or renew, at either end, leaves every earlier token of that
--      identity as it was; the granter neither revokes one nor drops its record because
--      it minted another.                                   → (F1a) (F1b) (F1c) (F1d)
--      (the inversions of Fold0838Spec's P1–P5, whose rule -F withdraws)
--   F3 (§6.2 *Withdrawal*, widened by Amendment 1 §10.2) the peer can name every
--      unrevoked root (expired or not since Amendment 3 F10) whose grantee is the identity and which it holds,
--      through its issuance record or as a link of a chain a stored entry carrying
--      @minted_under@ persisted ('issuedRootsFor'), failing closed.
--                                                              → (F3a) (F3b) (F3c)
--   F6 (Amendment 1 §10.1) a stored entry carrying @minted_under@ does not read its
--      root's record, at EVERY reader: handler-grant dispatch and policy-entry
--      resolution agree on a dropped record.                                → (F6)
--   F-7, F-8 (§10.3) driven in process through the real dispatch.     → (F-7) (F-8)
--
-- Every request goes through the peer's REAL 'EntityCore.Peer.dispatch'. Rows that
-- present a token whose record matters dispatch it RAW ('presentRaw'): PeerHarness's
-- 'callAs' records every root it presents, which would put back a dropped record. The
-- rows that need a caller other than R (the app dispatch, the operator's revoke) use a
-- third identity D, so the harness's own capabilities are never roots of R's.
--
-- Plants (named in the commit and the agent report): put the record re-read back at one
-- reader; drop the stored-entry walk from 'issuedRootsFor'; put the F1 marker back in
-- 'mintGrantFor'.
module FoldFSpec
  ( spec
    -- helpers shared with FoldGSpec (-G G1, -F Amendment 2)
  , anyP, treeGet, registerG, configureG, hexI, d, q, answer, tokenOf, callD, runAppD, revokeD
  , issuedRel, markerAt, withPolicy, handshake, namesFor, hashes, presentRaw
  ) where

import Data.IORef (readIORef)
import Data.List (sort)
import Data.Maybe (isJust, listToMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Test.Hspec

import EntityCore.Capability (issuedBase)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Naming (..), Peer (..), issuedRootsFor, namingComplete, newConn, ownGrantVerdict)
import qualified EntityCore.Peer as P
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeConnectExecute, makeExecute)
import PeerHarness
import Rev14Spec (callBy, hasGrant, nowMsIO, policyEntry, registerReq, tok)

anyP :: [(Value, Value)] -> Entity
anyP = makeEntity "primitive/any" . VMap

treeGet, registerG, configureG, requestG :: Value
treeGet = grantOf ["system/tree"] ["get"] ["*", "/*/*"]
registerG = grantOf ["system/handler"] ["register"] ["*", "/*/*"]
configureG = grantOf ["system/capability"] ["configure"] ["*", "/*/*"]
requestG = grantOf ["system/capability"] ["request"] ["*", "/*/*"]

hexI :: Identity -> Text
hexI = hexOf . idIdentityHash

-- | The third identity: the app's caller and the operator's revoker.
d :: Identity
d = seedIdentity 0x55

-- | Q, the peer R configures a policy entry for.
q :: Identity
q = seedIdentity 0x77

answer :: Maybe Envelope -> (Int, Maybe Text)
answer Nothing = (-1, Nothing)
answer (Just env) =
  let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
      res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
   in (st, res >>= (`textField` "code"))

-- | The token (and its signature) a response carries.
tokenOf :: Envelope -> Maybe (Entity, Entity)
tokenOf env = do
  t <- listToMaybe [e | (_, e) <- envIncluded env, entType e == "system/capability/token"]
  s <- listToMaybe [e | (_, e) <- envIncluded env, entType e == "system/signature", bytesField e "target" == Just (entHash t)]
  pure (t, s)

-- | The client R presents @(cap, capSig)@ on its established session, RAW: nothing is
-- recorded on its behalf.
presentRawEnv :: H -> (Entity, Entity) -> Text -> Text -> Entity -> Maybe Value -> IO (Maybe Envelope)
presentRawEnv h (cap, capSig) rel op params resource = do
  let cl = hClient h
      exec = makeExecute "fF" (relPath h rel) op params resource (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      inc =
        [ (idIdentityHash cl, idPeerEntity cl)
        , (entHash execSig, execSig)
        , (entHash cap, cap)
        , (entHash capSig, capSig)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
  P.dispatch (hPeer h) (hAuthConn h) (Envelope exec inc)

presentRaw :: H -> (Entity, Entity) -> Text -> Text -> Entity -> Maybe Value -> IO (Int, Maybe Text)
presentRaw h t rel op params resource = answer <$> presentRawEnv h t rel op params resource

readRaw :: H -> (Entity, Entity) -> IO (Int, Maybe Text)
readRaw h t = presentRaw h t "system/tree" "get" (anyP []) (Just (treeGetResource [relPath h "data/x"] []))

-- | D, with a root of its own covering @grants@, calls @rel:op@ (recorded: D is not R).
callD :: H -> [Value] -> Text -> Text -> Entity -> Maybe Value -> IO (Int, Maybe Text)
callD h grants rel op params resource = do
  let cap = tok (hOwner h) d Nothing grants []
  (r, _) <- callBy h d cap [signEntity (hOwner h) cap, idPeerEntity (hOwner h)] rel op params resource
  pure (rStatus r, rCode r)

runAppD :: H -> Text -> IO (Int, Maybe Text)
runAppD h name = callD h [grantOf ["app/" <> name] ["run"] ["*", "/*/*"]] ("app/" <> name) "run" (anyP [(VText "ping", VUInt 1)]) Nothing

revokeD :: H -> Entity -> IO (Int, Maybe Text)
revokeD h t =
  callD h [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]] "system/capability" "revoke"
    (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash t))])) Nothing

issuedRel :: Entity -> Text
issuedRel t = "system/capability/issued/" <> hexOf (entHash t)

markerAt :: H -> Entity -> IO Bool
markerAt h t = isJust <$> Store.hashAt (peerStore (hPeer h)) (relPath h ("system/capability/revocations/" <> hexOf (entHash t)))

recordHeld :: H -> Entity -> IO Bool
recordHeld h t = isJust <$> Store.hashAt (peerStore (hPeer h)) (relPath h (issuedRel t))

records :: H -> IO [Text]
records h = do
  r <- Store.tryBindingsUnder (peerStore (hPeer h)) (issuedBase (peerLocal (hPeer h)) <> "/")
  pure (either (const ["<read failed>"]) (sort . map fst) r)

faultMarkerWrites :: Store.Faults
faultMarkerWrites = Store.noFaults {Store.fWrite = \p -> if "/system/capability/revocations/" `T.isInfixOf` p then Just Store.FaultError else Nothing}

-- | A peer whose policy gives R a token covering @grants@, and the datum data/x.
withPolicy :: [Value] -> IO H
withPolicy grants = do
  h <- newH False
  bindAt h "data/x" (anyP [(VText "v", VUInt 1)])
  bindAt h ("system/capability/policy/" <> hexI (hClient h)) (policyEntry (hexI (hClient h)) grants [])
  pure h

-- | @who@ authenticates on a fresh session: the session and the token delivered.
handshake :: H -> Identity -> IO (Conn, (Entity, Entity))
handshake h who = do
  c <- newConn
  env <- handshakeEnv (hPeer h) c who
  case tokenOf env of
    Just t -> pure (c, t)
    Nothing -> error ("authenticate delivered no token: " <> show (answer (Just env)))

-- | A root this peer's key signs off-protocol (the fixture knows the seed), granted to
-- @grantee@, recorded as -K §3.2's off-protocol road records one. @extra@ makes it
-- distinct.
recordedRoot :: H -> Maybe Identity -> [(Value, Value)] -> IO Entity
recordedRoot h grantee extra = do
  let t =
        makeEntity "system/capability/token" $
          VMap
            ( [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
              , (VText "grants", VArray [treeGet])
              , (VText "created_at", VUInt 5)
              ]
                ++ [(VText "grantee", VBytes (idIdentityHash g)) | Just g <- [grantee]]
                ++ extra
            )
  bindAt h (issuedRel t) t
  pure t

-- | The withdrawal naming for @who@ (-F F14: the roots named and what was left unjudged).
namesFor :: H -> Identity -> IO Naming
namesFor h who = do
  now <- nowMsIO
  issuedRootsFor (hPeer h) (idIdentityHash who) now

-- | The named roots' hashes, sorted, and whether the naming is complete (-F F14).
hashes :: Naming -> ([Text], Bool)
hashes n = (sort (map (hexOf . entHash) (namedRoots n)), namingComplete n)

-- | F-7's setup: under T1 (R's authenticate token), R registers app/<name> and
-- configures a policy entry for Q granting tree get. Answers T1.
f7Setup :: H -> Text -> IO (Entity, Entity)
f7Setup h name = do
  (_, t1) <- handshake h (hClient h)
  reg <- presentRaw h t1 "system/handler" "register" (registerReq name Nothing) (Just (treeGetResource ["system/handler/app/" <> name] []))
  cfg <- presentRaw h t1 "system/capability" "configure" (policyEntry (hexI q) [treeGet] []) Nothing
  (reg, cfg) `shouldBe` ((200, Nothing), (200, Nothing))
  pure t1

-- | Q authenticates; does its token carry the entry's tree get?
qGetsEntry :: H -> IO Bool
qGetsEntry h = hasGrant treeGet . fst . snd <$> handshake h q

spec :: Spec
spec = describe "core -F DRAFT 1 + Amendment 1: a mint revokes nothing; withdrawal names every root" $ do
  -- ── F1 ────────────────────────────────────────────────────────────────────
  describe "F1 (section 4.2): a mint revokes nothing and drops no record" $ do
    it "(F1a) a second authenticate by the same remote: the first token is unmarked, recorded, and still serves; the fresh one serves" $ do
      h <- withPolicy [treeGet]
      (_, old) <- handshake h (hClient h)
      (_, fresh) <- handshake h (hClient h)
      oldMarked <- markerAt h (fst old)
      oldHeld <- recordHeld h (fst old)
      oldNow <- readRaw h old
      freshNow <- readRaw h fresh
      (entHash (fst old) /= entHash (fst fresh), oldMarked, oldHeld, oldNow, freshNow)
        `shouldBe` (True, False, True, (200, Nothing), (200, Nothing))
    it "(F1b) renew on the session mints fresh and leaves the authenticate token unmarked, recorded and serving" $ do
      h <- withPolicy [treeGet]
      (c1, old) <- handshake h (hClient h)
      renewed <- P.dispatch (hPeer h) c1 (Envelope (makeConnectExecute "r1" "renew" (anyP [])) [])
      let fresh = renewed >>= tokenOf
      oldMarked <- markerAt h (fst old)
      oldHeld <- recordHeld h (fst old)
      oldNow <- readRaw h old
      freshNow <- maybe (pure (-1, Nothing)) (readRaw h) fresh
      (fmap ((/= entHash (fst old)) . entHash . fst) fresh, oldMarked, oldHeld, oldNow, freshNow)
        `shouldBe` (Just True, False, True, (200, Nothing), (200, Nothing))
    it "(F1c) with every marker write failing, a second authenticate still lands (200, a token, established) and every earlier record stays" $ do
      h <- withPolicy [treeGet]
      (_, old) <- handshake h (hClient h)
      recBefore <- records h
      Store.setFaults (peerStore (hPeer h)) faultMarkerWrites
      c2 <- newConn
      env <- handshakeEnv (hPeer h) c2 (hClient h)
      est <- readIORef (connEstablished c2)
      Store.setFaults (peerStore (hPeer h)) Store.noFaults
      recAfter <- records h
      oldNow <- readRaw h old
      (answer (Just env), isJust (tokenOf env), est, length recAfter, all (`elem` recAfter) recBefore, oldNow)
        `shouldBe` ((200, Nothing), True, True, length recBefore + 1, True, (200, Nothing))
    it "(F1d) control: another remote's handshake leaves this remote's token unmarked and serving" $ do
      h <- withPolicy [treeGet]
      (_, mine) <- handshake h (hClient h)
      _ <- handshake h q
      (,) <$> markerAt h (fst mine) <*> readRaw h mine `shouldReturn` (False, (200, Nothing))

  -- ── F3 ────────────────────────────────────────────────────────────────────
  describe "F3 (section 6.2 Withdrawal, Amendment 1 section 10.2): issuedRootsFor" $ do
    -- RE-POINTED 2026-12-07 (-F Amendment 3 F10, §12.1: "every unrevoked root"): the
    -- expired root WAS asserted not named; the naming reads no clock, so it is named.
    it "(F3a) names T1, T2 (two authenticates), T3 (request's root) and an expired root (F10), and not a revoked or another identity's root" $ do
      h <- withPolicy [treeGet, requestG]
      (_, t1) <- handshake h (hClient h)
      (_, t2) <- handshake h (hClient h)
      reqEnv <- presentRawEnv h t1 "system/capability" "request" (makeEntity "system/capability/request" (VMap [(VText "grants", VArray [treeGet])])) Nothing
      Just (t3, _) <- pure (reqEnv >>= tokenOf)
      expired <- recordedRoot h (Just (hClient h)) [(VText "expires_at", VUInt 6)]
      revoked <- recordedRoot h (Just (hClient h)) [(VText "tag", VText "revoked")]
      bindAt h ("system/capability/revocations/" <> hexOf (entHash revoked))
        (makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes (entHash revoked)), (VText "revoked_at", VUInt 1)]))
      _ <- recordedRoot h (Just q) [(VText "tag", VText "other")]
      named <- namesFor h (hClient h)
      (answer reqEnv, hashes named) `shouldBe` ((200, Nothing), (sort (map (hexOf . entHash) [fst t1, fst t2, t3, expired]), True))

    -- RE-POINTED 2026-12-07 (-F Amendment 5 F14, §14.1, replacing F9's last sentence):
    -- each input below WAS asserted to fail the naming closed (an error, nothing named).
    -- An entry the naming cannot judge now leaves it INCOMPLETE, the path listed, and
    -- every root it can judge is still named (the a/b record pair names b).
    it "(F3b) an unjudgeable input reports the naming incomplete, its path listed: a record binding another root (b still named), a record with no grantee, a failed listing, an unreadable stored listing, a stored root with no grantee" $ do
      -- a record whose path names one root and whose binding is another
      h1 <- newH False
      a <- recordedRoot h1 (Just (hClient h1)) [(VText "tag", VText "a")]
      b <- recordedRoot h1 (Just (hClient h1)) [(VText "tag", VText "b")]
      bindAt h1 (issuedRel a) b
      anotherRoot <- namesFor h1 (hClient h1)
      -- a record that names no grantee
      h2 <- newH False
      _ <- recordedRoot h2 Nothing [(VText "tag", VText "nograntee")]
      noGrantee <- namesFor h2 (hClient h2)
      -- the issued/ listing fails
      h3 <- newH False
      _ <- recordedRoot h3 (Just (hClient h3)) []
      Store.setFaults (peerStore (hPeer h3)) Store.noFaults {Store.fRead = T.isInfixOf "/system/capability/issued/"}
      listingFails <- namesFor h3 (hClient h3)
      -- a stored handler grant that is listed but cannot be read
      h4 <- newH False
      Store.setFaults (peerStore (hPeer h4)) Store.noFaults {Store.fRead = T.isInfixOf "/system/capability/grants/"}
      grantUnreadable <- namesFor h4 (hClient h4)
      -- a stored entry whose persisted chain's root names no grantee
      h5 <- newH False
      let root0 = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash (hOwner h5))), (VText "grants", VArray [treeGet]), (VText "created_at", VUInt 5)])
          g = tok (hOwner h5) (hOwner h5) Nothing [] [(VText "minted_under", VBytes (entHash root0))]
      Store.putEntity (peerStore (hPeer h5)) root0
      bindAt h5 "system/capability/grants/app/f3b" g
      storedNoGrantee <- namesFor h5 (hClient h5)
      let at h rel = relPath h ("system/capability/" <> rel)
      ( map namingComplete [anotherRoot, noGrantee, listingFails, grantUnreadable, storedNoGrantee]
        , (hashes anotherRoot, unjudgedPaths anotherRoot)
        , unjudgedPaths listingFails
        , unjudgedPaths grantUnreadable
        , unjudgedPaths storedNoGrantee
        )
        `shouldBe` ( replicate 5 False
                   , (([hexOf (entHash b)], False), [relPath h1 (issuedRel a)])
                   , ["/" <> peerLocal (hPeer h3) <> "/system/capability/issued/"]
                   , [at h4 "grants/"]
                   , [at h5 "grants/app/f3b"]
                   )
      length (unjudgedPaths noGrantee) `shouldBe` 1

    it "(F3c) widened: T1's record dropped after R registered and configured under it -> T1 is still named (once); revoked -> named no more, no error" $ do
      h <- withPolicy [treeGet, registerG, configureG]
      t1 <- f7Setup h "f3c"
      held <- namesFor h (hClient h)
      unbindAt h (issuedRel (fst t1))
      dropped <- namesFor h (hClient h)
      revokeD h (fst t1) `shouldReturn` (200, Nothing)
      afterRevoke <- namesFor h (hClient h)
      (hashes held, hashes dropped, hashes afterRevoke)
        `shouldBe` (([hexOf (entHash (fst t1))], True), ([hexOf (entHash (fst t1))], True), ([], True))

  -- ── F6 ────────────────────────────────────────────────────────────────────
  describe "F6 (Amendment 1 section 10.1): every minted_under reader skips the root's record" $
    it "(F6) the two readers agree on a dropped root record: handler dispatch serves, and authenticate and renew deliver Q's entry; after revoke both refuse" $ do
      h <- withPolicy [treeGet, registerG, configureG]
      t1 <- f7Setup h "f6"
      unbindAt h (issuedRel (fst t1))
      now <- nowMsIO
      handlerLive <- either (const False) (const True) <$> ownGrantVerdict (hPeer h) now "app/f6"
      (cq, tq) <- handshake h q
      renewed <- P.dispatch (hPeer h) cq (Envelope (makeConnectExecute "rq" "renew" (anyP [])) [])
      let renewGets = maybe False (hasGrant treeGet . fst) (renewed >>= tokenOf)
      _ <- revokeD h (fst t1)
      handlerDead <- either (const True) (const False) <$> ownGrantVerdict (hPeer h) now "app/f6"
      entryDead <- not <$> qGetsEntry h
      (handlerLive, hasGrant treeGet (fst tq), renewGets, handlerDead, entryDead) `shouldBe` (True, True, True, True, True)

  -- ── F-7 / F-8 ─────────────────────────────────────────────────────────────
  describe "section 10.3's rows, in process" $ do
    it "(F-7) a dropped record ends nothing built under its token: dispatch served, Q gets the entry, T1 presented is 403 capability_denied; control: after revoke, 403 permission_denied and Q the floor" $ do
      h <- withPolicy [treeGet, registerG, configureG]
      t1 <- f7Setup h "f7"
      unbindAt h (issuedRel (fst t1))
      served <- runAppD h "f7"
      qEntry <- qGetsEntry h
      t1Presented <- readRaw h t1
      revokeD h (fst t1) `shouldReturn` (200, Nothing)
      refused <- runAppD h "f7"
      qFloor <- not <$> qGetsEntry h
      (served, qEntry, t1Presented, refused, qFloor)
        `shouldBe` ((501, Just "unsupported_operation"), True, (403, Just "capability_denied"), (403, Just "permission_denied"), True)

    it "(F-8) a withdrawal reaches what a dropped record leaves: R's entry written empty, every root named for R revoked -> 403 permission_denied, Q the floor, R the floor" $ do
      h <- withPolicy [treeGet, registerG, configureG]
      t1 <- f7Setup h "f8"
      unbindAt h (issuedRel (fst t1))
      bindAt h ("system/capability/policy/" <> hexI (hClient h)) (policyEntry (hexI (hClient h)) [] [])
      Naming named [] <- namesFor h (hClient h)
      revokes <- mapM (revokeD h) named
      refused <- runAppD h "f8"
      qFloor <- not <$> qGetsEntry h
      (_, tr) <- handshake h (hClient h)
      ( entHash (fst t1) `elem` map entHash named
        , all (== (200, Nothing)) revokes
        , refused
        , qFloor
        , any (`hasGrant` fst tr) [treeGet, registerG, configureG]
        )
        `shouldBe` (True, True, (403, Just "permission_denied"), True, False)
