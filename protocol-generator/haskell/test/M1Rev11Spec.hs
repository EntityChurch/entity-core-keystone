{-# LANGUAGE OverloadedStrings #-}

-- | The M1 round of 2026-10-11 — landed 0.8.3.24/.25 plus what keystone's
-- revision-11 analysis keeps of the post-0.8.3.25 core proposal (S-7, S-9, S-10,
-- S-15). The rows here are the BUILDS that had no home in an older file:
--
--   B1 S-15 — a mint at a caller's request is bounded by the caller's PRESENTED
--      capability: @register@'s handler grant and @configure@'s policy entry, by
--      the subset test @capability:request@ uses; beyond it 403
--      @scope_exceeds_authority@. A handler a caller registers with no scope gets
--      an EMPTY grant.
--   B2 the handshake mint carries the MATCHED policy entry's @ttl_ms@ as its
--      lifetime; none matched, or none set, no @expires_at@; and it never returns a
--      token a marker already revokes.
--   B5 the leaf grantee is matched with the author BY HASH before any resolution.
--   D8 carriage persists nothing, and a failed resolution through the request's
--      view is a refusal, never a fallback to something an earlier request left
--      behind.
--
-- Every wire row goes through the peer's REAL 'dispatch' (PeerHarness). Rows marked
-- [RED] failed against the rev-6 build (dev @ 1a61392b) before this round's source
-- change; the others are guards and positive controls.
module M1Rev11Spec (spec) where

import qualified Data.ByteString as BS
import Data.IORef (readIORef)
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Data.Word (Word64, Word8)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Peer (..), dispatch, handshakeMint, newConn)
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import PeerHarness

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

w, y :: Identity
w = identOf 0xA4
y = identOf 0xA8

ping :: Entity
ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])

echoGrant :: Value
echoGrant = grantOf ["system/validate/echo"] ["echo"] ["*", "/*/*"]

sc :: Reply -> (Int, Maybe Text)
sc r = (rStatus r, rCode r)

getAt :: H -> Text -> IO (Maybe Entity)
getAt h = Store.getAt (peerStore (hPeer h))

-- ── register / configure (B1) ────────────────────────────────────────────────

registerGrant :: Value
registerGrant = grantOf ["system/handler"] ["register"] ["*", "/*/*"]

-- | Register @app/<name>@ presenting @caps@, with an optional @requested_scope@ and
-- extra manifest fields.
registerWith :: H -> [Value] -> Text -> Maybe [Value] -> [(Value, Value)] -> IO Reply
registerWith h caps name requested manifestExtra = do
  let manifest = VMap ([(VText "name", VText name), (VText "operations", VMap [(VText "run", VMap [])])] ++ manifestExtra)
      req =
        makeEntity "system/handler/register-request" $
          VMap ((VText "manifest", manifest) : [(VText "requested_scope", VArray rs) | Just rs <- [requested]])
  call h caps "system/handler" "register" req (Just (treeGetResource ["system/handler/app/" <> name] []))

grantsAt :: H -> Text -> IO (Maybe [Value])
grantsAt h name = do
  mg <- getAt h (relPath h ("system/capability/grants/app/" <> name))
  pure $ mg >>= \g -> case field g "grants" of Just (VArray l) -> Just l; _ -> Nothing

configureGrant :: Value
configureGrant = grantOf ["system/capability"] ["configure"] ["*", "/*/*"]

policyEntry :: Text -> [Value] -> Maybe Word64 -> Entity
policyEntry pp grants ttl =
  makeEntity "system/capability/policy-entry" $
    VMap ([(VText "peer_pattern", VText pp), (VText "grants", VArray grants)] ++ [(VText "ttl_ms", VUInt t) | Just t <- [ttl]])


-- ── handshake (B2) ───────────────────────────────────────────────────────────

-- | hello + authenticate as @who@ on a fresh connection; the token the authenticate
-- minted.
handshakeTok :: H -> Identity -> IO Entity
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
  case [e | (_, e) <- envIncluded env, entType e == "system/capability/token"] of
    [t] -> pure t
    _ -> error "authenticate: expected exactly one minted token"

lifetime :: Entity -> Maybe Integer
lifetime t = do
  c <- uintField t "created_at"
  e <- uintField t "expires_at"
  pure (fromIntegral e - fromIntegral c)

-- ── tokens and calls (B5 / D8) ───────────────────────────────────────────────

tok :: Identity -> Maybe BS.ByteString -> Maybe Entity -> [Value] -> Entity
tok granter grantee parent grants =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [(VText "granter", VBytes (idIdentityHash granter)), (VText "grants", VArray grants), (VText "created_at", VUInt 1)]
            ++ [(VText "grantee", VBytes g) | Just g <- [grantee]]
            ++ [(VText "parent", VBytes (entHash p)) | Just p <- [parent]]
        )
    )

-- | An EXECUTE authored by @by@ presenting @cap@, carrying exactly @extra@ beyond
-- the author's own system/peer and the EXECUTE's signature (the local peer's
-- system/peer is NOT added: a test says what it carries).
callBare :: H -> Identity -> Entity -> [Entity] -> Text -> Text -> Entity -> IO Reply
callBare h by cap extra rel op params = do
  let exec = makeExecute "m1" (relPath h rel) op params Nothing (idIdentityHash by) (Just (entHash cap))
      execSig = signEntity by exec
      included =
        [(idIdentityHash by, idPeerEntity by), (entHash execSig, execSig), (entHash cap, cap)]
          ++ [(entHash e, e) | e <- extra]
  menv <- dispatch (hPeer h) (hAuthConn h) (Envelope exec included)
  pure $ case menv of
    Nothing -> Reply (-1) Nothing Nothing
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in Reply st (res >>= (`textField` "code")) res

-- ── capability:request bounded by the matched policy entry (F1) ──────────────

requestGrant :: Value
requestGrant = grantOf ["system/capability"] ["request"] ["*", "/*/*"]

treeGetGrant :: Value
treeGetGrant = grantOf ["system/tree"] ["get"] ["*", "/*/*"]

-- | The client's capability for the F1 rows: request + configure + echo + tree get,
-- so the caller's own bound never decides a row.
f1Cap :: [Value]
f1Cap = [requestGrant, configureGrant, echoGrant, treeGetGrant]

-- | @capability:request@ for @grants@ (with an optional request @ttl_ms@), by the
-- client presenting 'f1Cap': (status, code, the minted token).
requestMint :: H -> [Value] -> Maybe Word64 -> IO (Int, Maybe Text, Maybe Entity)
requestMint h grants ttl = do
  let cl = hClient h
      (cap, capSig) = capFor h f1Cap
      params = makeEntity "system/capability/request" (VMap ((VText "grants", VArray grants) : [(VText "ttl_ms", VUInt t) | Just t <- [ttl]]))
      exec = makeExecute "f1" (relPath h "system/capability") "request" params Nothing (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      included =
        [ (idIdentityHash cl, idPeerEntity cl), (entHash execSig, execSig), (entHash cap, cap), (entHash capSig, capSig)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h)) ]
  Just env <- dispatch (hPeer h) (hAuthConn h) (Envelope exec included)
  let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
      res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
      toks = [e | (_, e) <- envIncluded env, entType e == "system/capability/token"]
  pure (st, if st == 200 then Nothing else res >>= (`textField` "code"), case toks of [t] -> Just t; _ -> Nothing)

stc :: (Int, Maybe Text, Maybe Entity) -> (Int, Maybe Text)
stc (a, b, _) = (a, b)

configureF1 :: H -> Entity -> IO (Int, Maybe Text)
configureF1 h entry = sc <$> call h f1Cap "system/capability" "configure" entry Nothing

spec :: Spec
spec = describe "M1 round (revision-11 analysis): S-15 mints, handshake lifetime, leaf grantee first, carriage persists nothing" $ do
  -- ── B1 ────────────────────────────────────────────────────────────────────
  describe "B1 S-15: register" $ do
    -- (The no-scope-means-EMPTY row is ServeBoundSpec's, re-pointed there.)
    it "[RED] requested_scope beyond the registrant's capability: 403 scope_exceeds_authority, nothing bound" $ do
      h <- newH False
      let wide = grantOf ["system/tree"] ["put"] ["*", "/*/*"]
      sc <$> registerWith h [registerGrant] "m1w" (Just [wide]) [] `shouldReturn` (403, Just "scope_exceeds_authority")
      getAt h (relPath h "app/m1w") >>= (`shouldSatisfy` isNothing)
      grantsAt h "m1w" `shouldReturn` Nothing

    it "[RED] internal_scope beyond the registrant's capability: 403 scope_exceeds_authority" $ do
      h <- newH False
      let wide = grantOf ["system/tree"] ["put"] ["*", "/*/*"]
      sc <$> registerWith h [registerGrant] "m1i" Nothing [(VText "internal_scope", VArray [wide])]
        `shouldReturn` (403, Just "scope_exceeds_authority")

    it "requested_scope within the registrant's capability: 200, the grant IS the requested scope" $ do
      h <- newH False
      sc <$> registerWith h [registerGrant, echoGrant] "m1o" (Just [echoGrant]) [] `shouldReturn` (200, Nothing)
      grantsAt h "m1o" `shouldReturn` Just [echoGrant]

    it "an operator token covering everything registers any scope" $ do
      h <- newH False
      let op = grantOf ["*"] ["*"] ["*", "/*/*"]
      sc <$> registerWith h [op] "m1x" (Just [op]) [] `shouldReturn` (200, Nothing)

  describe "B1 S-15: configure" $ do
    let pp h = hexOf (idIdentityHash (hClient h))
    it "[RED] an entry whose grants exceed the caller's capability: 403 scope_exceeds_authority, nothing written" $ do
      h <- newH False
      sc <$> call h [configureGrant] "system/capability" "configure" (policyEntry (pp h) [echoGrant] Nothing) Nothing
        `shouldReturn` (403, Just "scope_exceeds_authority")
      getAt h (relPath h ("system/capability/policy/" <> pp h)) >>= (`shouldSatisfy` isNothing)

    it "an empty grants array is valid under a configure-only capability (CAP-2), and is written" $ do
      h <- newH False
      sc <$> call h [configureGrant] "system/capability" "configure" (policyEntry (pp h) [] Nothing) Nothing
        `shouldReturn` (200, Nothing)
      getAt h (relPath h ("system/capability/policy/" <> pp h)) >>= (`shouldSatisfy` isJust)

    it "grants within the caller's capability: 200" $ do
      h <- newH False
      sc <$> call h [configureGrant, echoGrant] "system/capability" "configure" (policyEntry (pp h) [echoGrant] Nothing) Nothing
        `shouldReturn` (200, Nothing)

    it "400 before 403: an unreadable grant is invalid_request even when it would also exceed" $ do
      h <- newH False
      let unreadable = VMap [(VText "handlers", VMap [(VText "include", VArray [VText "*"])])]
      sc <$> call h [configureGrant] "system/capability" "configure" (policyEntry (pp h) [unreadable] Nothing) Nothing
        `shouldReturn` (400, Just "invalid_request")

  -- ── B2 ────────────────────────────────────────────────────────────────────
  describe "B2 the handshake mint's lifetime is the matched entry's ttl_ms" $ do
    let configure h entry = sc <$> call h [configureGrant, echoGrant] "system/capability" "configure" entry Nothing
    it "[RED] an exact entry's ttl_ms: expires_at = created_at + ttl_ms" $ do
      h <- newH False
      configure h (policyEntry (hexOf (idIdentityHash (hClient h))) [echoGrant] (Just 60000)) `shouldReturn` (200, Nothing)
      t <- handshakeTok h (hClient h)
      lifetime t `shouldBe` Just 60000

    it "[RED] the default entry's ttl_ms reaches an identity with no exact entry; ttl_ms 0 gives expires_at = created_at" $ do
      h <- newH False
      configure h (policyEntry "default" [] (Just 5000)) `shouldReturn` (200, Nothing)
      t <- handshakeTok h y
      lifetime t `shouldBe` Just 5000
      configure h (policyEntry "default" [] (Just 0)) `shouldReturn` (200, Nothing)
      t0 <- handshakeTok h y
      lifetime t0 `shouldBe` Just 0

    it "an exact entry without ttl_ms suppresses default's: no expires_at" $ do
      h <- newH False
      configure h (policyEntry "default" [] (Just 5000)) `shouldReturn` (200, Nothing)
      configure h (policyEntry (hexOf (idIdentityHash (hClient h))) [echoGrant] Nothing) `shouldReturn` (200, Nothing)
      t <- handshakeTok h (hClient h)
      uintField t "expires_at" `shouldBe` Nothing

    it "no entry matched (the floor alone): no expires_at — no forced floor expiry" $ do
      h <- newH False
      unbindAt h "system/capability/policy/default"
      t <- handshakeTok h y
      uintField t "expires_at" `shouldBe` Nothing
      field t "grants" `shouldSatisfy` isJust

    it "a same-millisecond mint that a marker already revokes is never returned: created_at steps back" $ do
      h <- newH False
      let p = hPeer h
          kh = idIdentityHash y
      (t1, _) <- handshakeMint p 5000000 kh [echoGrant] (Just 1000)
      Store.bind (peerStore p) (relPath h ("system/capability/revocations/" <> hexOf (entHash t1)))
        (makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes (entHash t1)), (VText "revoked_at", VUInt 1)]))
      (t2, _) <- handshakeMint p 5000000 kh [echoGrant] (Just 1000)
      entHash t2 `shouldNotBe` entHash t1
      uintField t2 "created_at" `shouldBe` Just 4999999
      uintField t2 "expires_at" `shouldBe` Just 5000999

  -- ── B5 ────────────────────────────────────────────────────────────────────
  describe "B5 the leaf grantee is matched with the author by hash, before any resolution" $ do
    it "[RED] a well-formed grantee that is not the author: 403 capability_denied, even with that grantee's system/peer NOT carried" $ do
      h <- newH True
      let cap = tok (hOwner h) (Just (idIdentityHash w)) Nothing [echoGrant]
      -- w's system/peer is not carried and is in no store: resolution-first was 401.
      sc <$> callBare h (hClient h) cap [signEntity (hOwner h) cap, idPeerEntity (hOwner h)] "system/validate/echo" "echo" ping
        `shouldReturn` (403, Just "capability_denied")

    it "an absent, zero or malformed grantee: 401 unresolvable_grantee" $ do
      h <- newH True
      let rows = [Nothing, Just (BS.replicate 33 0), Just (BS.pack [0, 1, 2, 3])]
      rs <- mapM
        ( \g -> do
            let cap = tok (hOwner h) g Nothing [echoGrant]
            sc <$> callBare h (hClient h) cap [signEntity (hOwner h) cap, idPeerEntity (hOwner h)] "system/validate/echo" "echo" ping
        )
        rows
      rs `shouldBe` replicate 3 (401, Just "unresolvable_grantee")

    it "positive control: the author's own grantee is served" $ do
      h <- newH True
      let cap = tok (hOwner h) (Just (idIdentityHash (hClient h))) Nothing [echoGrant]
      sc <$> callBare h (hClient h) cap [signEntity (hOwner h) cap, idPeerEntity (hOwner h)] "system/validate/echo" "echo" ping
        `shouldReturn` (200, Nothing)

  -- ── D8 ────────────────────────────────────────────────────────────────────
  describe "D8 carriage persists nothing; a failed resolution is a refusal" $ do
    it "[RED] a signature and its signer carried on an ordinary request are neither bound nor stored" $ do
      h <- newH True
      let target = makeEntity "primitive/any" (VMap [(VText "carried", VText "only")])
          sg = signEntity w target
      sc <$> callAs h (capFor h [echoGrant]) [sg, idPeerEntity w] "system/validate/echo" "echo" ping Nothing
        `shouldReturn` (200, Nothing)
      getAt h ("/" <> idPeerId w <> "/system/signature/" <> hexOf (entHash target)) >>= (`shouldSatisfy` isNothing)
      Store.getByHash (peerStore (hPeer h)) (entHash sg) >>= (`shouldSatisfy` isNothing)
      Store.getByHash (peerStore (hPeer h)) (idIdentityHash w) >>= (`shouldSatisfy` isNothing)

    -- THE FALLBACK TEST. A reader that went to the store found what an earlier
    -- request had carried (ingestion wrote it there), so the second request was
    -- served on the first one's material. It must resolve through ITS OWN view, and
    -- a granter that does not resolve there is a refusal.
    it "[RED] a delegated chain served once with its granter's system/peer carried is REFUSED when the next request omits it" $ do
      h <- newH True
      let cl = hClient h
          root = tok (hOwner h) (Just (idIdentityHash cl)) Nothing [echoGrant]
          link = tok cl (Just (idIdentityHash w)) (Just root) [echoGrant]
          sigs = [signEntity (hOwner h) root, signEntity cl link]
          full = [root, idPeerEntity (hOwner h), idPeerEntity cl] ++ sigs
          withoutGranter = [root, idPeerEntity (hOwner h)] ++ sigs
      sc <$> callBare h w link full "system/validate/echo" "echo" ping `shouldReturn` (200, Nothing)
      sc <$> callBare h w link withoutGranter "system/validate/echo" "echo" ping `shouldReturn` (403, Just "capability_denied")

  -- ── F1 ────────────────────────────────────────────────────────────────────
  describe "F1 capability:request applies the matched policy entry (landed section 6.2 request steps 3-4)" $ do
    let hexPP h = hexOf (idIdentityHash (hClient h))
    it "[RED] an exact entry narrower than the caller's token refuses a request outside it: 403 scope_exceeds_authority; inside it 200" $ do
      h <- newH False
      configureF1 h (policyEntry (hexPP h) [echoGrant] Nothing) `shouldReturn` (200, Nothing)
      stc <$> requestMint h [treeGetGrant] Nothing `shouldReturn` (403, Just "scope_exceeds_authority")
      stc <$> requestMint h [echoGrant] Nothing `shouldReturn` (200, Nothing)

    it "[RED] an entry under the caller's Base58 peer-id (the pre-contact form) is matched the same way" $ do
      h <- newH False
      configureF1 h (policyEntry (idPeerId (hClient h)) [echoGrant] Nothing) `shouldReturn` (200, Nothing)
      stc <$> requestMint h [treeGetGrant] Nothing `shouldReturn` (403, Just "scope_exceeds_authority")
      stc <$> requestMint h [echoGrant] Nothing `shouldReturn` (200, Nothing)

    it "[RED] no exact entry: the default entry is the ceiling (default here is the discovery floor)" $ do
      h <- newH False
      stc <$> requestMint h [echoGrant] Nothing `shouldReturn` (403, Just "scope_exceeds_authority")

    it "[RED] the entry's ttl_ms caps the minted lifetime (MIN_DEFINED with the request's ttl_ms); ttl_ms 0 mints an already-expired token" $ do
      h <- newH False
      configureF1 h (policyEntry (hexPP h) [echoGrant] (Just 60000)) `shouldReturn` (200, Nothing)
      (st, _, Just t) <- requestMint h [echoGrant] (Just 120000)
      st `shouldBe` 200
      lifetime t `shouldBe` Just 60000
      (_, _, Just t') <- requestMint h [echoGrant] (Just 30000)
      lifetime t' `shouldBe` Just 30000
      (_, _, Just t'') <- requestMint h [echoGrant] Nothing
      lifetime t'' `shouldBe` Just 60000
      configureF1 h (policyEntry (hexPP h) [echoGrant] (Just 0)) `shouldReturn` (200, Nothing)
      (_, _, Just t0) <- requestMint h [echoGrant] Nothing
      lifetime t0 `shouldBe` Just 0

    it "an entry's ttl_ms that overflows created_at + ttl_ms drops the term (no expires_at)" $ do
      h <- newH False
      configureF1 h (policyEntry (hexPP h) [echoGrant] (Just maxBound)) `shouldReturn` (200, Nothing)
      (st, _, Just t) <- requestMint h [echoGrant] Nothing
      st `shouldBe` 200
      uintField t "expires_at" `shouldBe` Nothing

    it "no entry matched (default unbound, no exact): unchanged — bounded by the caller's token alone, no expires_at" $ do
      h <- newH False
      unbindAt h "system/capability/policy/default"
      (st, _, Just t) <- requestMint h [echoGrant, treeGetGrant] Nothing
      st `shouldBe` 200
      uintField t "expires_at" `shouldBe` Nothing
      stc <$> requestMint h [grantOf ["system/tree"] ["put"] ["*", "/*/*"]] Nothing `shouldReturn` (403, Just "scope_exceeds_authority")

    it "[RED] an EMPTY entry matched: every non-empty request is refused (CAP-2's ceiling); an empty request mints" $ do
      h <- newH False
      configureF1 h (policyEntry (hexPP h) [] Nothing) `shouldReturn` (200, Nothing)
      stc <$> requestMint h [echoGrant] Nothing `shouldReturn` (403, Just "scope_exceeds_authority")
      stc <$> requestMint h [] Nothing `shouldReturn` (200, Nothing)
