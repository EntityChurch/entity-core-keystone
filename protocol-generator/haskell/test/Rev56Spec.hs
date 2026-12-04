{-# LANGUAGE OverloadedStrings #-}

-- | Post-0.8.3.25 core proposal REVISIONS 5 + 6 (built against go's validator at
-- 7f10079). Every wire row goes through the peer's REAL 'dispatch' (PeerHarness), so
-- the answer asserted is the wire answer.
--
--   (1) S-6 / S-8 / L-18: the validity codes — capability_expired,
--       capability_not_yet_valid, capability_revoked — on one predicate with skew S;
--       chain, scope and expiry BEFORE revocation.
--   (2) rev 5: unregister removes no signature.
--   (4) the marker: the earliest expires_at on the chain; revoked_by; no charged_to.
--   (5) S-9: peer key revocation — a carried one denies its key for the request
--       that carries it; it is KEPT only while something here depends on the key
--       (B3 of the M1 round); a bound one ends live sessions.
--   (6) rev 6: a multi-granter root names its audience (a system/hash, a signer) and
--       is valid only where that is the local peer's system/peer.
--   (8) rev 6: the K-of-N count is over the signatures in `included`.
--
-- Rows marked [RED] failed against the tree at 94f49858 before any source change.
--
-- M1 ROUND (2026-10-11, keystone's revision-11 analysis): deleted with what they
-- tested — (3) the withdrawal record (D3); (5) the bounded cache (D7) and the
-- chain-beside tier's quota charge (D1); (6) the audience switch-OFF row (D5); all of
-- (7), the quota and the held group (D1, D4). Re-pointed: every revoke here is an
-- authorized one (a token covering revoke; case (b) is gone, D2); the S-9 rows
-- follow B3's one-sentence retention; the future-dated-link row answers G-2's
-- capability_not_yet_valid (B6). Rows marked [RED M1] failed against the rev-6
-- build before this round's source change.
module Rev56Spec (spec) where

import Control.Monad (forM_)
import qualified Data.ByteString as BS
import Data.IORef
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64, Word8)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Peer (..), createPeer, dispatch, forgetSession, newConn)
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import PeerHarness

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

-- w, v: delegates · x, y: constituents · k: the key whose revocation is carried.
w, v, x, y, k :: Identity
w = identOf 0xE4
v = identOf 0xE5
x = identOf 0xE7
y = identOf 0xE8
k = identOf 0xE9

ping :: Entity
ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])

echoGrant :: Value
echoGrant = grantOf ["system/validate/echo"] ["echo"] ["*", "/*/*"]

nowMsIO :: IO Word64
nowMsIO = round . (* 1000) <$> getPOSIXTime

tok :: Identity -> Identity -> Maybe Entity -> [Value] -> [(Value, Value)] -> Entity
tok granter grantee parent grants extra =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ (VText "granter", VBytes (idIdentityHash granter))
          , (VText "grantee", VBytes (idIdentityHash grantee))
          , (VText "grants", VArray grants)
          ]
            ++ [(VText "parent", VBytes (entHash p)) | Just p <- [parent]]
            ++ extra
        )
    )

-- | A K-of-N root granted to @grantee@, its @audience@ inside the granter (§3.6).
groupRootA :: [Identity] -> Word64 -> Maybe Value -> Identity -> [(Value, Value)] -> Entity
groupRootA signers kk aud grantee extra =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ ( VText "granter"
            , VMap
                ( [(VText "signers", VArray (map (VBytes . idIdentityHash) signers)), (VText "threshold", VUInt kk)]
                    ++ [(VText "audience", a) | Just a <- [aud]]
                )
            )
          , (VText "grantee", VBytes (idIdentityHash grantee))
          , (VText "grants", VArray [echoGrant])
          ]
            ++ extra
        )
    )

-- | A group root whose audience is the peer under test.
groupRoot :: H -> [Identity] -> Word64 -> Identity -> Entity
groupRoot h signers kk grantee = groupRootA signers kk (Just (VBytes (idIdentityHash (hOwner h)))) grantee []

revokeParams :: Entity -> Entity
revokeParams t = makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash t))])

callOn :: H -> Conn -> Identity -> Entity -> [Entity] -> Text -> Text -> Entity -> Maybe Value -> IO Reply
callOn h conn by cap extra rel op params resource = do
  let exec = makeExecute "r56" (relPath h rel) op params resource (idIdentityHash by) (Just (entHash cap))
      execSig = signEntity by exec
      included =
        [ (idIdentityHash by, idPeerEntity by)
        , (entHash execSig, execSig)
        , (entHash cap, cap)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
          ++ [(entHash e, e) | e <- extra]
  menv <- dispatch (hPeer h) conn (Envelope exec included)
  pure $ case menv of
    Nothing -> Reply (-1) Nothing Nothing
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in Reply st (res >>= (`textField` "code")) res

callBy :: H -> Identity -> Entity -> [Entity] -> Text -> Text -> Entity -> IO Reply
callBy h by cap extra rel op params = callOn h (hAuthConn h) by cap extra rel op params Nothing

-- | An AUTHORIZED revoke: the harness client presents a token covering
-- system/capability:revoke (landed §6.2; D2 removed the case-(b) route these rows
-- used), carrying @extra@ so the target's chain resolves through the request's view.
revokeA :: H -> Entity -> [Entity] -> IO Reply
revokeA h target extra =
  callAs h (capFor h [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]]) extra "system/capability" "revoke" (revokeParams target) Nothing

echoBy :: H -> Identity -> Entity -> [Entity] -> IO (Int, Maybe Text)
echoBy h by cap extra = sc <$> callBy h by cap extra "system/validate/echo" "echo" ping

sc :: Reply -> (Int, Maybe Text)
sc r = (rStatus r, rCode r)

local :: H -> Text
local h = peerLocal (hPeer h)

markerPath :: H -> Entity -> Text
markerPath h t = "/" <> local h <> "/system/capability/revocations/" <> hexOf (entHash t)

peerRevPath :: H -> Identity -> Text
peerRevPath h key = "/" <> local h <> "/system/peer/revocations/" <> hexOf (idIdentityHash key)

getAt :: H -> Text -> IO (Maybe Entity)
getAt h = Store.getAt (peerStore (hPeer h))

peers :: [Identity] -> [Entity]
peers = map idPeerEntity

-- | The key's own signed revocation, and its signature (by @signer@, normally the key).
peerRevocation :: Identity -> Identity -> (Entity, Entity)
peerRevocation key signer =
  let r = makeEntity "system/peer/revocation" (VMap [(VText "peer", VBytes (idIdentityHash key)), (VText "revoked_at", VUInt 1)])
   in (r, signEntity signer r)

-- | The client carries @extra@ in the `included` of an ordinary echo (its own cap).
carry :: H -> [Entity] -> IO (Int, Maybe Text)
carry h extra = sc <$> callAs h (capFor h [echoGrant]) extra "system/validate/echo" "echo" ping Nothing

-- | hello + authenticate as @who@ on @conn@; answers the authenticate's (status, code).
handshake :: H -> Conn -> Identity -> IO (Int, Maybe Text)
handshake h conn who = handshakeCarrying h conn who []

-- | 'handshake' whose authenticate also carries @extra@ in its included.
handshakeCarrying :: H -> Conn -> Identity -> [Entity] -> IO (Int, Maybe Text)
handshakeCarrying h conn who carried = do
  let run :: Text -> Entity -> [Entity] -> IO (Int, Maybe Text)
      run op params extra = do
        let exec = makeExecute ("c-" <> op) "system/protocol/connect" op params Nothing (idIdentityHash who) (Just BS.empty)
            inc = (idIdentityHash who, idPeerEntity who) : [(entHash e, e) | e <- extra]
        menv <- dispatch (hPeer h) conn (Envelope exec inc)
        pure $ case menv of
          Nothing -> (-1, Nothing)
          Just env ->
            let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
                res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
             in (st, if st == 200 then Nothing else res >>= (`textField` "code"))
      hello =
        makeEntity "system/protocol/connect/hello" $
          VMap
            [ (VText "peer_id", VText (idPeerId who))
            , (VText "nonce", VBytes (BS.replicate 32 7))
            , (VText "protocols", VArray [VText "entity-core/1.0"])
            , (VText "timestamp", VUInt 1)
            , (VText "hash_formats", VArray [VText "ecfv1-sha256"])
            , (VText "key_types", VArray [VText "ed25519"])
            ]
  _ <- run "hello" hello []
  nonce <- maybe BS.empty id <$> readIORef (connIssuedNonce conn)
  let auth =
        makeEntity "system/protocol/connect/authenticate" $
          VMap
            [ (VText "peer_id", VText (idPeerId who))
            , (VText "public_key", VBytes (idPublicKey who))
            , (VText "key_type", VText "ed25519")
            , (VText "nonce", VBytes nonce)
            ]
  run "authenticate" auth (signEntity who auth : carried)

-- | Owner → client root (echo), client → w, w → v; everything signed.
data Chain = Chain {_cRoot :: Entity, cLink :: Entity, cLink2 :: Entity, cBundle :: [Entity]}

chainWith :: H -> Identity -> Identity -> [(Value, Value)] -> [(Value, Value)] -> [(Value, Value)] -> Chain
chainWith h mid leaf rootX linkX link2X =
  let cl = hClient h
      root = tok (hOwner h) cl Nothing [echoGrant] ((VText "created_at", VUInt 1) : rootX)
      link = tok cl mid (Just root) [echoGrant] linkX
      link2 = tok mid leaf (Just link) [echoGrant] link2X
   in Chain root link link2 ([root, signEntity (hOwner h) root, link, signEntity cl link, link2, signEntity mid link2] ++ peers [cl, mid, leaf])

treePutCap :: Value
treePutCap = grantOf ["system/tree"] ["put", "get"] ["*", "/*/*"]

treePut :: H -> Text -> Entity -> [Entity] -> IO Reply
treePut h rel e extra =
  callAs h (capFor h [treePutCap]) extra "system/tree" "put"
    (makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)]))
    (Just (treeGetResource [rel] []))

-- | A policy entry naming @key@ (Base58), configured by a caller whose token covers
-- configure AND the entry's grants (B1: S-15 bounds configure by the caller's
-- presented capability).
namePolicy :: H -> Identity -> IO ()
namePolicy h key = do
  let cfg = makeEntity "system/capability/policy-entry"
        (VMap [(VText "peer_pattern", VText (idPeerId key)), (VText "grants", VArray [echoGrant])])
  r <- call h [grantOf ["system/capability"] ["configure"] ["*", "/*/*"], echoGrant] "system/capability" "configure" cfg Nothing
  rStatus r `shouldBe` 200

-- | Like 'handshake', on a fresh connection, answering the token the authenticate
-- minted (the connection grant) and its signature.
handshakeTok :: H -> Identity -> IO (Entity, Entity)
handshakeTok h who = do
  conn <- newConn
  let run :: Text -> Entity -> [Entity] -> IO Envelope
      run op params extra = do
        let exec = makeExecute ("c-" <> op) "system/protocol/connect" op params Nothing (idIdentityHash who) (Just BS.empty)
            inc = (idIdentityHash who, idPeerEntity who) : [(entHash e, e) | e <- extra]
        Just env <- dispatch (hPeer h) conn (Envelope exec inc)
        pure env
      hello =
        makeEntity "system/protocol/connect/hello" $
          VMap
            [ (VText "peer_id", VText (idPeerId who))
            , (VText "nonce", VBytes (BS.replicate 32 7))
            , (VText "protocols", VArray [VText "entity-core/1.0"])
            , (VText "timestamp", VUInt 1)
            , (VText "hash_formats", VArray [VText "ecfv1-sha256"])
            , (VText "key_types", VArray [VText "ed25519"])
            ]
  _ <- run "hello" hello []
  nonce <- maybe BS.empty id <$> readIORef (connIssuedNonce conn)
  let auth =
        makeEntity "system/protocol/connect/authenticate" $
          VMap
            [ (VText "peer_id", VText (idPeerId who))
            , (VText "public_key", VBytes (idPublicKey who))
            , (VText "key_type", VText "ed25519")
            , (VText "nonce", VBytes nonce)
            ]
  env <- run "authenticate" auth [signEntity who auth]
  let toks = [e | (_, e) <- envIncluded env, entType e == "system/capability/token"]
  case toks of
    [t] -> case [e | (_, e) <- envIncluded env, entType e == "system/signature", bytesField e "target" == Just (entHash t)] of
      (sg : _) -> pure (t, sg)
      [] -> error "authenticate: no signature over the minted token"
    _ -> error "authenticate: expected exactly one minted token"

spec :: Spec
spec = describe "post-0.8.3.25 revisions 5 + 6, as the M1 round leaves them: validity codes, unregister, the marker, S-9, audience" $ do
  -- ── (1) ───────────────────────────────────────────────────────────────────
  describe "(1) S-6 / S-8 / L-18 validity codes" $ do
    it "[RED] an expired capability is 403 capability_expired" $ do
      h <- newH True
      r <- call h [echoGrant] "system/validate/echo" "echo" ping Nothing
      sc r `shouldBe` (200, Nothing)
      let cl = hClient h
          t = tok (hOwner h) cl Nothing [echoGrant] [(VText "created_at", VUInt 1), (VText "expires_at", VUInt 2)]
      sc <$> callAs h (t, signEntity (hOwner h) t) [] "system/validate/echo" "echo" ping Nothing
        `shouldReturn` (403, Just "capability_expired")

    it "[RED] a capability not yet valid (not_before an hour ahead) is 403 capability_not_yet_valid" $ do
      h <- newH True
      now <- nowMsIO
      let t = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "created_at", VUInt 1), (VText "not_before", VUInt (now + 3600000))]
      sc <$> callAs h (t, signEntity (hOwner h) t) [] "system/validate/echo" "echo" ping Nothing
        `shouldReturn` (403, Just "capability_not_yet_valid")

    it "[RED] skew S = 30 s: expired 10 s ago is still served; 60 s ago is capability_expired; an expired LINK names the code too" $ do
      h <- newH True
      now <- nowMsIO
      let mk e = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "created_at", VUInt 1), (VText "expires_at", VUInt e)]
          use t = sc <$> callAs h (t, signEntity (hOwner h) t) [] "system/validate/echo" "echo" ping Nothing
      use (mk (now - 10000)) `shouldReturn` (200, Nothing)
      use (mk (now - 60000)) `shouldReturn` (403, Just "capability_expired")
      let c = chainWith h w v [] [(VText "expires_at", VUInt 5)] []
      echoBy h v (cLink2 c) (cBundle c) `shouldReturn` (403, Just "capability_expired")

    it "[RED] S-8 rev 5: a link with NO expires_at under a parent that has one is accepted (dead when its parent is)" $ do
      h <- newH True
      let c = chainWith h w v [] [(VText "expires_at", VUInt 9000000000000)] []
      echoBy h v (cLink2 c) (cBundle c) `shouldReturn` (200, Nothing)

    it "the one predicate (K-24): F = end+S-1 valid, F = end+S expired, F = start-S-1 not yet valid, an empty interval never valid" $ do
      let s = Cap.skewS
          base = Cap.discardRecordR + 10000000
          t st en = makeEntity "system/capability/token" (VMap ([(VText "created_at", VUInt st)] ++ [(VText "expires_at", VUInt e) | Just e <- [en]]))
          ivl = t base (Just (base + 1000))
      Cap.validityAt (base + 1000 + s - 1) ivl `shouldBe` Cap.Valid
      Cap.validityAt (base + 1000 + s) ivl `shouldBe` Cap.Expired
      Cap.validityAt (base - s - 1) ivl `shouldBe` Cap.NotYetValid
      Cap.validityAt (base - s) ivl `shouldBe` Cap.Valid
      forM_ [base - 1000000, base, base + 1000000] $ \f -> Cap.validityAt f (t base (Just base)) `shouldNotBe` Cap.Valid
      -- R, the discard record, sits on the upper side: max(F, R).
      let old = t 1 (Just 2)
      Cap.validityAt 0 old `shouldBe` Cap.Expired
      Cap.skewS <= Cap.skewSMax `shouldBe` True

    it "[RED] a revoked capability: positive control 200, then 403 capability_revoked" $ do
      h <- newH True
      let c = chainWith h w v [] [] []
      echoBy h v (cLink2 c) (cBundle c) `shouldReturn` (200, Nothing)
      sc <$> revokeA h (cLink c) (cBundle c) `shouldReturn` (200, Nothing)
      echoBy h v (cLink2 c) (cBundle c) `shouldReturn` (403, Just "capability_revoked")
      echoBy h w (cLink c) (cBundle c) `shouldReturn` (403, Just "capability_revoked")

    it "order: scope before revocation — an out-of-scope AND revoked capability answers capability_denied" $ do
      h <- newH True
      let c = chainWith h w v [] [] []
      sc <$> revokeA h (cLink c) (cBundle c) `shouldReturn` (200, Nothing)
      sc <$> callBy h v (cLink2 c) (cBundle c) "system/tree" "get" (makeEntity "primitive/any" (VMap []))
        `shouldReturn` (403, Just "capability_denied")

    it "order: expiry before revocation — an expired AND revoked capability answers capability_expired" $ do
      h <- newH True
      let c = chainWith h w v [] [(VText "expires_at", VUInt 5)] []
      sc <$> revokeA h (cLink c) (cBundle c) `shouldReturn` (200, Nothing)
      echoBy h v (cLink2 c) (cBundle c) `shouldReturn` (403, Just "capability_expired")

    -- S-5's ONE order, fixed for every M1 peer: chain, then scope (check_permission),
    -- then expiry / not-yet-valid, then revocation. A capability out of scope AND
    -- invalid in time is a scope refusal.
    it "[RED] order: scope before expiry — an expired AND out-of-scope capability answers capability_denied" $ do
      h <- newH True
      let t = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "created_at", VUInt 1), (VText "expires_at", VUInt 2)]
      sc <$> callAs h (t, signEntity (hOwner h) t) [] "system/tree" "get" (makeEntity "primitive/any" (VMap [])) Nothing
        `shouldReturn` (403, Just "capability_denied")

    it "[RED] order: scope before not-yet-valid — a not-yet-valid AND out-of-scope capability answers capability_denied" $ do
      h <- newH True
      now <- nowMsIO
      let t = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "created_at", VUInt 1), (VText "not_before", VUInt (now + 3600000))]
      sc <$> callAs h (t, signEntity (hOwner h) t) [] "system/tree" "get" (makeEntity "primitive/any" (VMap [])) Nothing
        `shouldReturn` (403, Just "capability_denied")

  -- ── (2) ───────────────────────────────────────────────────────────────────
  describe "(2) rev 5: unregister removes no signature" $ do
    let unreg h name =
          call h [grantOf ["system/handler"] ["unregister"] ["*", "/*/*"]] "system/handler" "unregister"
            (makeEntity "system/handler/unregister-request" (VMap []))
            (Just (treeGetResource ["system/handler/app/" <> name] []))
    it "[RED] unregister unbinds manifest, interface and grants/{pattern}; the grant's signature stays bound" $ do
      h <- newH True
      registerApp h "r56u" [] `shouldReturn` 200
      Just g <- getAt h (relPath h "system/capability/grants/app/r56u")
      let sigPath = relPath h ("system/signature/" <> hexOf (entHash g))
      getAt h sigPath >>= (`shouldSatisfy` isJust)
      rStatus <$> unreg h "r56u" `shouldReturn` 200
      getAt h (relPath h "system/capability/grants/app/r56u") >>= (`shouldSatisfy` isNothing)
      getAt h (relPath h "app/r56u") >>= (`shouldSatisfy` isNothing)
      getAt h (relPath h "system/handler/app/r56u") >>= (`shouldSatisfy` isNothing)
      getAt h sigPath >>= (`shouldSatisfy` isJust)

    it "[RED] grants/{pattern} rebound to ANOTHER token the peer signed, then unregister: that token's signature survives" $ do
      h <- newH True
      registerApp h "r56v" [] `shouldReturn` 200
      -- The owner policy token is signed by the peer and bound at its §3.5 slot.
      let ownerPath = relPath h ("system/capability/policy/" <> hexOf (idIdentityHash (hOwner h)))
      Just ownerTok <- getAt h ownerPath
      let ownerSig = relPath h ("system/signature/" <> hexOf (entHash ownerTok))
      getAt h ownerSig >>= (`shouldSatisfy` isJust)
      bindAt h "system/capability/grants/app/r56v" ownerTok
      rStatus <$> unreg h "r56v" `shouldReturn` 200
      getAt h ownerSig >>= (`shouldSatisfy` isJust)

  -- ── (4) ───────────────────────────────────────────────────────────────────
  describe "(4) the marker (B4)" $ do
    it "expires_at is the EARLIEST on the target's chain (resolved through the request's view); revoked_by is the revoker; no charged_to" $ do
      h <- newH True
      let c = chainWith h w v [(VText "expires_at", VUInt 9500000000000)] [(VText "expires_at", VUInt 9000000000000)] []
      sc <$> revokeA h (cLink2 c) (cBundle c) `shouldReturn` (200, Nothing)
      Just m <- getAt h (markerPath h (cLink2 c))
      uintField m "expires_at" `shouldBe` Just 9000000000000
      field m "charged_to" `shouldBe` Nothing
      bytesField m "revoked_by" `shouldBe` Just (idIdentityHash (hClient h))

    it "a marker carries no expires_at when no link has one" $ do
      h <- newH True
      let target = tok (hOwner h) w Nothing [echoGrant] []
      sc <$> revokeA h target [target] `shouldReturn` (200, Nothing)
      Just m <- getAt h (markerPath h target)
      field m "charged_to" `shouldBe` Nothing
      uintField m "expires_at" `shouldBe` Nothing

    it "a target that does not resolve here: the marker has no expires_at (permanent), even though the token carries one" $ do
      h <- newH True
      let target = tok (hOwner h) w Nothing [echoGrant] [(VText "expires_at", VUInt 9000000000000)]
      sc <$> revokeA h target [] `shouldReturn` (200, Nothing)
      Just m <- getAt h (markerPath h target)
      uintField m "expires_at" `shouldBe` Nothing
      bytesField m "revoked_by" `shouldBe` Just (idIdentityHash (hClient h))

  -- ── (5) ───────────────────────────────────────────────────────────────────
  describe "(5) S-9 peer key revocation (B3: enforced for the carrying request; kept while something here depends on the key)" $ do
    -- F2 (2026-10-11): a LIVE SESSION is a dependency too, so this row's key now
    -- closes its session before the carry (it asserted "not kept" with k's session
    -- still live — exactly the case F2 reverses; that case is the next row).
    it "[RED M1] carried by ANOTHER peer, for a key nothing here depends on (its session closed): NOT kept — the key's later authenticate is 200" $ do
      h <- newH True
      c1 <- newConn
      handshake h c1 k `shouldReturn` (200, Nothing)
      forgetSession (hPeer h) c1
      let (rv, sg) = peerRevocation k k
      carry h [rv, sg, idPeerEntity k] `shouldReturn` (200, Nothing)
      getAt h (peerRevPath h k) >>= (`shouldSatisfy` isNothing)
      c2 <- newConn
      handshake h c2 k `shouldReturn` (200, Nothing)

    it "[RED F2] carried by ANOTHER peer for a key with a LIVE SESSION here (nothing else depends on it): kept, the session ends, its next request is refused and its next authenticate is 401 peer_revoked" $ do
      h <- newH True
      c1 <- newConn
      closed <- newIORef False
      writeIORef (connClose c1) (writeIORef closed True)
      handshake h c1 k `shouldReturn` (200, Nothing)
      let kt = tok (hOwner h) k Nothing [echoGrant] [(VText "created_at", VUInt 1)]
          kb = [signEntity (hOwner h) kt]
      sc <$> callOn h c1 k kt kb "system/validate/echo" "echo" ping Nothing `shouldReturn` (200, Nothing)
      let (rv, sg) = peerRevocation k k
      carry h [rv, sg, idPeerEntity k] `shouldReturn` (200, Nothing)
      Just b <- getAt h (peerRevPath h k)
      entHash b `shouldBe` entHash rv
      readIORef closed `shouldReturn` True
      r <- callOn h c1 k kt kb "system/validate/echo" "echo" ping Nothing
      rStatus r `shouldNotBe` 200
      c2 <- newConn
      handshake h c2 k `shouldReturn` (401, Just "peer_revoked")

    it "carried in the key's OWN authenticate: 401 peer_revoked, whether or not it is kept" $ do
      h <- newH True
      c2 <- newConn
      let (rv, sg) = peerRevocation k k
      handshakeCarrying h c2 k [rv, sg] `shouldReturn` (401, Just "peer_revoked")
      getAt h (peerRevPath h k) >>= (`shouldSatisfy` isNothing)

    it "kept even from an envelope whose request is then refused, when a policy entry names the key" $ do
      h <- newH True
      namePolicy h k
      let (rv, sg) = peerRevocation k k
      r <- callAs h (capFor h [echoGrant]) [rv, sg, idPeerEntity k] "system/tree" "get" (makeEntity "primitive/any" (VMap [])) Nothing
      rStatus r `shouldBe` 403
      getAt h (peerRevPath h k) >>= (`shouldSatisfy` isJust)
      c2 <- newConn
      handshake h c2 k `shouldReturn` (401, Just "peer_revoked")

    it "a revocation signed by ANOTHER key is not the key's statement: ignored, even where a policy names the key" $ do
      h <- newH True
      namePolicy h k
      let (rv, sg) = peerRevocation k w
      carry h [rv, sg, idPeerEntity k, idPeerEntity w] `shouldReturn` (200, Nothing)
      getAt h (peerRevPath h k) >>= (`shouldSatisfy` isNothing)
      c2 <- newConn
      handshake h c2 k `shouldReturn` (200, Nothing)

    it "binding a revocation ends the key's live session: its next request there is not served" $ do
      h <- newH True
      c1 <- newConn
      closed <- newIORef False
      writeIORef (connClose c1) (writeIORef closed True)
      handshake h c1 k `shouldReturn` (200, Nothing)
      let kt = tok (hOwner h) k Nothing [echoGrant] [(VText "created_at", VUInt 1)]
          kb = [signEntity (hOwner h) kt]
      -- a stored link naming k: something here depends on the key
      bindAt h "app/stored-link" kt
      sc <$> callOn h c1 k kt kb "system/validate/echo" "echo" ping Nothing `shouldReturn` (200, Nothing)
      let (rv, sg) = peerRevocation k k
      carry h [rv, sg, idPeerEntity k] `shouldReturn` (200, Nothing)
      readIORef closed `shouldReturn` True
      r <- callOn h c1 k kt kb "system/validate/echo" "echo" ping Nothing
      rStatus r `shouldNotBe` 200

    it "[RED M1] a request carrying its author's own revocation is 403 peer_revoked; nothing depends on the key, so the next request (not carrying it) is served" $ do
      h <- newH True
      let kt = tok (hOwner h) k Nothing [echoGrant] [(VText "created_at", VUInt 1)]
          kb = [signEntity (hOwner h) kt]
          (rv, sg) = peerRevocation k k
      echoBy h k kt kb `shouldReturn` (200, Nothing)
      echoBy h k kt (kb ++ [rv, sg]) `shouldReturn` (403, Just "peer_revoked")
      echoBy h k kt kb `shouldReturn` (200, Nothing)

    it "[RED M1] a chain with a link the revoked key GRANTED is capability_revoked for the request carrying the revocation; the chain is not stored, so it is not kept" $ do
      h <- newH True
      let c = chainWith h k v [] [] []
          (rv, sg) = peerRevocation k k
      echoBy h v (cLink2 c) (cBundle c) `shouldReturn` (200, Nothing)
      echoBy h v (cLink2 c) (cBundle c ++ [rv, sg]) `shouldReturn` (403, Just "capability_revoked")
      getAt h (peerRevPath h k) >>= (`shouldSatisfy` isNothing)
      echoBy h v (cLink2 c) (cBundle c) `shouldReturn` (200, Nothing)

    it "a multi-granter root: a revoked constituent's signature stops counting (slack survives, at threshold it dies)" $ do
      h <- newH True
      let g3 = groupRoot h [hOwner h, k, x] 2 w
          b3 = [g3, signEntity (hOwner h) g3, signEntity k g3, signEntity x g3] ++ peers [w, k, x]
          g2 = groupRoot h [hOwner h, k] 2 w
          b2 = [g2, signEntity (hOwner h) g2, signEntity k g2] ++ peers [w, k]
          (rv, sg) = peerRevocation k k
      echoBy h w g3 b3 `shouldReturn` (200, Nothing)
      echoBy h w g2 b2 `shouldReturn` (200, Nothing)
      echoBy h w g3 (b3 ++ [rv, sg]) `shouldReturn` (200, Nothing)
      echoBy h w g2 (b2 ++ [rv, sg]) `shouldReturn` (403, Just "capability_revoked")

    it "[RED M1] retention: a key holding a STORED link is bound at system/peer/revocations/{hex}; a floor-only key's is not kept, and its later authenticate is 200" $ do
      h <- newH True
      let held = tok (hOwner h) k Nothing [echoGrant] [(VText "created_at", VUInt 1)]
      bindAt h "app/stored-link" held
      let (rv, sg) = peerRevocation k k
      carry h [rv, sg, idPeerEntity k] `shouldReturn` (200, Nothing)
      Just b <- getAt h (peerRevPath h k)
      entHash b `shouldBe` entHash rv
      -- its own signature is bound beside it, at k's slot
      getAt h ("/" <> idPeerId k <> "/system/signature/" <> hexOf (entHash rv)) >>= (`shouldSatisfy` isJust)
      -- floor only: y authenticated (floor), nothing stored names it
      cy <- newConn
      handshake h cy y `shouldReturn` (200, Nothing)
      forgetSession (hPeer h) cy -- F2: a live session would be a dependency
      let (ry, sy) = peerRevocation y y
      carry h [ry, sy, idPeerEntity y] `shouldReturn` (200, Nothing)
      getAt h (peerRevPath h y) >>= (`shouldSatisfy` isNothing)
      c2 <- newConn
      handshake h c2 y `shouldReturn` (200, Nothing)

    it "retention: a key named in a policy entry is kept (bound)" $ do
      h <- newH True
      namePolicy h k
      let (rv, sg) = peerRevocation k k
      carry h [rv, sg, idPeerEntity k] `shouldReturn` (200, Nothing)
      getAt h (peerRevPath h k) >>= (`shouldSatisfy` isJust)

    it "retention: a key with a bound statement here (its signature bound by a tree:put) is kept" $ do
      h <- newH True
      let stmt = makeEntity "primitive/any" (VMap [(VText "said-by", VText "k")])
      sc <$> treePut h "app/k-statement" stmt [signEntity k stmt, idPeerEntity k] `shouldReturn` (200, Nothing)
      getAt h ("/" <> idPeerId k <> "/system/signature/" <> hexOf (entHash stmt)) >>= (`shouldSatisfy` isJust)
      let (rv, sg) = peerRevocation k k
      carry h [rv, sg, idPeerEntity k] `shouldReturn` (200, Nothing)
      getAt h (peerRevPath h k) >>= (`shouldSatisfy` isJust)

    it "[RED M1] D6: nothing reserved — an authorized put may overwrite a bound peer revocation with another the key signed; junk is refused by verify-before-bind; unregister naming it unbinds it" $ do
      h <- newH True
      let held = tok (hOwner h) k Nothing [echoGrant] [(VText "created_at", VUInt 1)]
      bindAt h "app/stored-link" held
      let (rv, sg) = peerRevocation k k
      carry h [rv, sg, idPeerEntity k] `shouldReturn` (200, Nothing)
      let rel = "system/peer/revocations/" <> hexOf (idIdentityHash k)
          junk = makeEntity "primitive/any" (VMap [(VText "v", VUInt 1)])
          rv2 = makeEntity "system/peer/revocation" (VMap [(VText "peer", VBytes (idIdentityHash k)), (VText "revoked_at", VUInt 2)])
      sc <$> treePut h rel junk [] `shouldReturn` (403, Just "permission_denied")
      sc <$> treePut h rel rv2 [signEntity k rv2, idPeerEntity k] `shouldReturn` (200, Nothing)
      Just b <- getAt h (peerRevPath h k)
      entHash b `shouldBe` entHash rv2
      rStatus <$> treePut h "system/peer/revocationsX" junk [] `shouldReturn` 200
      r <- call h [grantOf ["system/handler"] ["unregister"] ["*", "/*/*"]] "system/handler" "unregister"
        (makeEntity "system/handler/unregister-request" (VMap []))
        (Just (treeGetResource ["system/handler/" <> rel] []))
      sc r `shouldBe` (200, Nothing)
      getAt h (peerRevPath h k) >>= (`shouldSatisfy` isNothing)

    it "tree put of a revocation: authorized and self-signed -> bound; signed by another key -> 403" $ do
      h <- newH True
      let (rv, sg) = peerRevocation k k
          (bad, bsg) = peerRevocation w x
      sc <$> treePut h ("system/peer/revocations/" <> hexOf (idIdentityHash w)) bad [bsg, idPeerEntity w, idPeerEntity x]
        `shouldReturn` (403, Just "permission_denied")
      rStatus <$> treePut h ("system/peer/revocations/" <> hexOf (idIdentityHash k)) rv [sg, idPeerEntity k] `shouldReturn` 200
      c2 <- newConn
      handshake h c2 k `shouldReturn` (401, Just "peer_revoked")

    it "[RED] a deny entry without `before`: authenticate 401 peer_revoked; with `before`, links created at or before it are revoked and later ones are not" $ do
      h <- newH True
      let denyAt key bf =
            makeEntity "system/peer/deny" (VMap ((VText "peer", VBytes (idIdentityHash key)) : [(VText "before", VUInt b) | Just b <- [bf]]))
      rStatus <$> treePut h ("system/peer/deny/" <> hexOf (idIdentityHash k)) (denyAt k Nothing) [] `shouldReturn` 200
      c2 <- newConn
      handshake h c2 k `shouldReturn` (401, Just "peer_revoked")
      rStatus <$> treePut h ("system/peer/deny/" <> hexOf (idIdentityHash x)) (denyAt x (Just 100)) [] `shouldReturn` 200
      c3 <- newConn
      handshake h c3 x `shouldReturn` (200, Nothing)
      let early = chainWith h x v [] [(VText "created_at", VUInt 50)] []
          late = chainWith h x v [] [(VText "created_at", VUInt 500)] [(VText "created_at", VUInt 501)]
      echoBy h v (cLink2 early) (cBundle early) `shouldReturn` (403, Just "capability_revoked")
      echoBy h v (cLink2 late) (cBundle late) `shouldReturn` (200, Nothing)

  -- ── (6) ───────────────────────────────────────────────────────────────────
  describe "(6) rev 6: a multi-granter root's audience" $ do
    let mk h aud = groupRootA [hOwner h, x, y] 2 aud w []
        bundleOf h g = [g, signEntity (hOwner h) g, signEntity x g, signEntity y g] ++ peers [w, x, y]
    it "positive control: audience = the local peer's system/peer hash, local signed -> 200" $ do
      h <- newH True
      let g = mk h (Just (VBytes (idIdentityHash (hOwner h))))
      echoBy h w g (bundleOf h g) `shouldReturn` (200, Nothing)
    it "[RED] audience absent -> 403 capability_denied" $ do
      h <- newH True
      let g = mk h Nothing
      echoBy h w g (bundleOf h g) `shouldReturn` (403, Just "capability_denied")
    it "[RED] audience = another constituent -> 403 capability_denied" $ do
      h <- newH True
      let g = mk h (Just (VBytes (idIdentityHash x)))
      echoBy h w g (bundleOf h g) `shouldReturn` (403, Just "capability_denied")
    it "[RED] audience not a member of signers (a non-signer's hash) -> 403 capability_denied" $ do
      h <- newH True
      let g = mk h (Just (VBytes (idIdentityHash v)))
      echoBy h w g (bundleOf h g) `shouldReturn` (403, Just "capability_denied")
    it "[RED] revision 5's form (the local peer-id as text) is not accepted -> 403 capability_denied" $ do
      h <- newH True
      let g = mk h (Just (VText (local h)))
      echoBy h w g (bundleOf h g) `shouldReturn` (403, Just "capability_denied")

  -- ── (B) ───────────────────────────────────────────────────────────────────
  describe "(B) S-8's delegation edits (rev 5, §5.7): two fields compared exactly, no clock but F + S" $ do
    let cl h = hClient h
        rootAt h now extra = tok (hOwner h) (cl h) Nothing [echoGrant] ((VText "created_at", VUInt now) : extra)
        run h root link = echoBy h w link [root, signEntity (hOwner h) root, link, signEntity (cl h) link, idPeerEntity (cl h), idPeerEntity w]
    it "no comparison with the parent's created_at: a link created (and not_before) BEFORE its parent is admitted" $ do
      h <- newH True
      now <- nowMsIO
      let root = rootAt h now []
          link = tok (cl h) w (Just root) [echoGrant] [(VText "created_at", VUInt (now - 7200000)), (VText "not_before", VUInt (now - 7100000))]
      run h root link `shouldReturn` (200, Nothing)
    -- B6 (G-2, rev 7): the not-yet-valid arm applied to created_at, at the validity
    -- step (after scope). Was 403 capability_denied until the M1 round.
    it "[RED M1] a link whose created_at is later than F + S is 403 capability_not_yet_valid, even with a past not_before" $ do
      h <- newH True
      now <- nowMsIO
      let root = rootAt h 1 []
          link = tok (cl h) w (Just root) [echoGrant] [(VText "created_at", VUInt (now + 3600000)), (VText "not_before", VUInt 1)]
      run h root link `shouldReturn` (403, Just "capability_not_yet_valid")
    it "order: scope before validity — the same future-dated link presented OUTSIDE its scope is 403 capability_denied" $ do
      h <- newH True
      now <- nowMsIO
      let root = rootAt h 1 []
          link = tok (cl h) w (Just root) [echoGrant] [(VText "created_at", VUInt (now + 3600000)), (VText "not_before", VUInt 1)]
      sc <$> callBy h w link [root, signEntity (hOwner h) root, link, signEntity (cl h) link, idPeerEntity (cl h), idPeerEntity w] "system/tree" "get" (makeEntity "primitive/any" (VMap []))
        `shouldReturn` (403, Just "capability_denied")
    it "a link created_at within S ahead (10 s) is admitted" $ do
      h <- newH True
      now <- nowMsIO
      let root = rootAt h 1 []
          link = tok (cl h) w (Just root) [echoGrant] [(VText "created_at", VUInt (now + 10000)), (VText "not_before", VUInt 1)]
      run h root link `shouldReturn` (200, Nothing)
    it "a link's expires_at later than its parent's is refused; equal is admitted" $ do
      h <- newH True
      now <- nowMsIO
      let pe = now + 3600000
          root = rootAt h 1 [(VText "expires_at", VUInt pe)]
          mk e = tok (cl h) w (Just root) [echoGrant] [(VText "created_at", VUInt 1), (VText "expires_at", VUInt e)]
      run h root (mk (pe + 1)) `shouldReturn` (403, Just "capability_denied")
      run h root (mk pe) `shouldReturn` (200, Nothing)
    it "outside a max_delegation_ttl caveat, a link with no expires_at under a parent that has one is admitted" $ do
      h <- newH True
      now <- nowMsIO
      let root = rootAt h 1 [(VText "expires_at", VUInt (now + 3600000))]
      run h root (tok (cl h) w (Just root) [echoGrant] [(VText "created_at", VUInt 1)]) `shouldReturn` (200, Nothing)
    it "[RED] under max_delegation_ttl: no expires_at is refused; child_ttl is measured from min(created_at, F + S) (an absent created_at from F + S)" $ do
      h <- newH True
      now <- nowMsIO
      let hour = 3600000
          root = rootAt h 1 [(VText "delegation_caveats", VMap [(VText "max_delegation_ttl", VUInt hour)])]
          mk extra = tok (cl h) w (Just root) [echoGrant] extra
      run h root (mk [(VText "created_at", VUInt now)]) `shouldReturn` (403, Just "capability_denied")
      run h root (mk [(VText "created_at", VUInt now), (VText "expires_at", VUInt (now + hour - 60000))]) `shouldReturn` (200, Nothing)
      run h root (mk [(VText "created_at", VUInt now), (VText "expires_at", VUInt (now + 2 * hour))]) `shouldReturn` (403, Just "capability_denied")
      -- absent created_at: measured from F + S, so 2 h is over and 30 min is under
      run h root (mk [(VText "not_before", VUInt 1), (VText "expires_at", VUInt (now + 2 * hour))]) `shouldReturn` (403, Just "capability_denied")
      run h root (mk [(VText "not_before", VUInt 1), (VText "expires_at", VUInt (now + hour `div` 2))]) `shouldReturn` (200, Nothing)

  -- ── (D) ───────────────────────────────────────────────────────────────────
  describe "(D) go's authz_expired_1, in process" $ do
    -- §5.5a granter-frame canonicalization: the child's bare `*` is /{client}/*,
    -- which does not cover /{local}/system/type/system/peer — out of scope, and
    -- S-5's order puts scope before expiry: capability_denied. With `/*/*` it is
    -- in scope and expiry decides: capability_expired.
    let authzExpired res = do
          p <- createPeer (BS.replicate 32 0x61) SeedPolicyDebugOpen True
          c0 <- newConn
          ca <- newConn
          writeIORef (connEstablished ca) True
          let h = H p c0 (identOf 0x61) (identOf 0x62) ca
              me = hClient h
          (parent, parentSig) <- handshakeTok h me
          now <- nowMsIO
          let hour = 3600000
              child =
                tok me me (Just parent) [grantOf ["system/tree"] ["get"] [res]]
                  [ (VText "created_at", VUInt (now - hour - 120000))
                  , (VText "not_before", VUInt (now - hour - 60000))
                  , (VText "expires_at", VUInt (now - hour))
                  ]
          sc <$> callOn h ca me child [parent, parentSig, signEntity me child] "system/tree" "get"
            (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource ["system/type/system/peer"] []))
    it "[RED] a self-delegated child (resource bare `*`, out of scope), created an hour BEFORE the connection grant and expired an hour ago, is 403 capability_denied" $
      authzExpired "*" `shouldReturn` (403, Just "capability_denied")
    it "the same child with resource `/*/*` (in scope) is 403 capability_expired" $
      authzExpired "/*/*" `shouldReturn` (403, Just "capability_expired")

  -- ── (8) ───────────────────────────────────────────────────────────────────
  describe "(8) rev 6: the K-of-N count is over the signatures in included" $
    it "a valid root on its FIRST use, its signatures only in included (none bound), is admitted" $ do
      h <- newH True
      let g = groupRoot h [hOwner h, x, y] 2 w
          sx = signEntity x g
      getAt h ("/" <> idPeerId x <> "/system/signature/" <> hexOf (entHash g)) >>= (`shouldSatisfy` isNothing)
      echoBy h w g ([g, signEntity (hOwner h) g, sx] ++ peers [w, x, y]) `shouldReturn` (200, Nothing)
