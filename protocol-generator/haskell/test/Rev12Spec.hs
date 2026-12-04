{-# LANGUAGE OverloadedStrings #-}

-- | Post-0.8.3.25 core proposal REVISION 12 (2026-10-11): the two small changes it
-- makes to what M1 carries, and the confirmations the round asks for. Every row
-- goes through the peer's REAL 'dispatch' (PeerHarness).
--
--   C1  @revoke@'s scope refusal is the dispatch check's @403 capability_denied@
--       (S-7); @scope_exceeds_authority@ stays a MINT's code (S-15).
--   C3  S-6 / S-8: a handshake token minted under an entry whose @ttl_ms@ is 0 has
--       an empty interval — presented, it is @403 capability_expired@.
--   C4  @delegate@ over a parent that does not resolve, or beyond its parent's
--       grants: whatever the handler answers, nothing it mints is served (the chain
--       walk refuses an unresolvable link and an unattenuated one).
--
-- The withdrawals (S-9, revoked_by, the multi-granter audience) are shown holding
-- in Rev56Spec (4)/(5)/(6), RevocationEveryLinkSpec and RevocationRev4Spec.
module Rev12Spec (spec) where

import qualified Data.ByteString as BS
import Data.IORef
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Data.Word (Word64, Word8)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Peer (..), dispatch, newConn)
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import PeerHarness

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

y :: Identity
y = identOf 0xB8

ping :: Entity
ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])

echoGrant :: Value
echoGrant = grantOf ["system/validate/echo"] ["echo"] ["*", "/*/*"]

sc :: Reply -> (Int, Maybe Text)
sc r = (rStatus r, rCode r)

revokeParams :: BS.ByteString -> Entity
revokeParams t = makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes t)])

markerAt :: H -> BS.ByteString -> IO (Maybe Entity)
markerAt h t = Store.getAt (peerStore (hPeer h)) (relPath h ("system/capability/revocations/" <> hexOf t))

-- | An EXECUTE authored and signed by @by@ on @conn@, presenting @cap@, carrying
-- @extra@ (plus the author's and the local peer's system/peer). Answers the reply
-- and the response's included.
callOn :: H -> Conn -> Identity -> Entity -> [Entity] -> Text -> Text -> Entity -> IO (Reply, [(BS.ByteString, Entity)])
callOn h conn by cap extra rel op params = do
  let exec = makeExecute "r12" (relPath h rel) op params Nothing (idIdentityHash by) (Just (entHash cap))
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
    Nothing -> (Reply (-1) Nothing Nothing, [])
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (Reply st (res >>= (`textField` "code")) res, envIncluded env)

-- | hello + authenticate as @who@ on a fresh connection: the connection, the minted
-- token and its signature.
handshake :: H -> Identity -> IO (Conn, Entity, Entity)
handshake h who = do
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
    [t] -> case [s | (_, s) <- envIncluded env, entType s == "system/signature", bytesField s "target" == Just (entHash t)] of
      (sg : _) -> pure (conn, t, sg)
      [] -> error "authenticate: no signature over the minted token"
    _ -> error "authenticate: expected exactly one minted token"

defaultEntry :: [Value] -> Word64 -> Entity
defaultEntry grants ttl =
  makeEntity "system/capability/policy-entry" $
    VMap [(VText "peer_pattern", VText "default"), (VText "grants", VArray grants), (VText "ttl_ms", VUInt ttl)]

-- | A self-held token of the local peer's own identity (granter = grantee = owner).
ownerTok :: H -> [Value] -> (Entity, Entity)
ownerTok h grants =
  let o = hOwner h
      t =
        makeEntity "system/capability/token" $
          VMap
            [ (VText "granter", VBytes (idIdentityHash o))
            , (VText "grantee", VBytes (idIdentityHash o))
            , (VText "grants", VArray grants)
            , (VText "created_at", VUInt 1)
            ]
   in (t, signEntity o t)

-- | @delegate@ by the local peer itself (landed: same-peer-only) over @parent@,
-- presenting a self-held token covering delegate + echo; then the minted link, if
-- any, presented for echo. Answers (delegate's status, the echo's (status, code)
-- when something was minted).
delegateThenUse :: H -> BS.ByteString -> [Entity] -> [Value] -> IO (Int, Maybe (Int, Maybe Text))
delegateThenUse h parentH extra grants = do
  let o = hOwner h
      (cap, capSig) = ownerTok h [grantOf ["system/capability"] ["delegate"] ["*", "/*/*"], echoGrant]
      params = makeEntity "system/capability/delegate-request" (VMap [(VText "grants", VArray grants), (VText "parent", VBytes parentH)])
  (r, inc) <- callOn h (hAuthConn h) o cap (capSig : extra) "system/capability" "delegate" params
  case [e | (_, e) <- inc, entType e == "system/capability/token"] of
    [minted] | rStatus r == 200 -> do
      let msig = [s | (_, s) <- inc, entType s == "system/signature", bytesField s "target" == Just (entHash minted)]
      (u, _) <- callOn h (hAuthConn h) o minted (msig ++ extra) "system/validate/echo" "echo" ping
      pure (rStatus r, Just (sc u))
    _ -> pure (rStatus r, Nothing)

spec :: Spec
spec = describe "revision 12: revoke's refusal code, the handshake's empty interval, delegate's parent" $ do
  describe "C1 revoke's scope refusal is 403 capability_denied (S-7), never scope_exceeds_authority" $ do
    let target = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [])])
    it "a token covering only echo: 403 capability_denied, no marker" $ do
      h <- newH True
      sc <$> call h [echoGrant] "system/capability" "revoke" (revokeParams (entHash target)) Nothing
        `shouldReturn` (403, Just "capability_denied")
      markerAt h (entHash target) >>= (`shouldSatisfy` isNothing)
    it "a token covering system/capability for request only (not revoke): 403 capability_denied, no marker" $ do
      h <- newH True
      sc <$> call h [grantOf ["system/capability"] ["request"] ["*", "/*/*"]] "system/capability" "revoke" (revokeParams (entHash target)) Nothing
        `shouldReturn` (403, Just "capability_denied")
      markerAt h (entHash target) >>= (`shouldSatisfy` isNothing)
    it "control: a token covering system/capability:revoke: 200 and the marker" $ do
      h <- newH True
      sc <$> call h [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]] "system/capability" "revoke" (revokeParams (entHash target)) Nothing
        `shouldReturn` (200, Nothing)
      markerAt h (entHash target) >>= (`shouldSatisfy` isJust)

  describe "C3 S-6 / S-8: the handshake mint takes default's ttl_ms; 0 is an empty interval" $ do
    let configure h e = sc <$> call h [grantOf ["system/capability"] ["configure"] ["*", "/*/*"], echoGrant] "system/capability" "configure" e Nothing
    it "default ttl_ms 0: the minted token, presented on its own session, is 403 capability_expired" $ do
      h <- newH True
      configure h (defaultEntry [echoGrant] 0) `shouldReturn` (200, Nothing)
      (conn, t, sg) <- handshake h y
      uintField t "expires_at" `shouldBe` uintField t "created_at"
      (r, _) <- callOn h conn y t [sg] "system/validate/echo" "echo" ping
      sc r `shouldBe` (403, Just "capability_expired")
    it "control: default ttl_ms 60000: the same token shape is served (200)" $ do
      h <- newH True
      configure h (defaultEntry [echoGrant] 60000) `shouldReturn` (200, Nothing)
      (conn, t, sg) <- handshake h y
      (r, _) <- callOn h conn y t [sg] "system/validate/echo" "echo" ping
      sc r `shouldBe` (200, Nothing)

  describe "C4 delegate: an unresolvable or narrower parent never yields a served link" $ do
    it "a parent that resolves nowhere: nothing minted is served" $ do
      h <- newH True
      (_, used) <- delegateThenUse h (BS.cons 0x00 (BS.replicate 32 0x5A)) [] [echoGrant]
      used `shouldSatisfy` maybe True (\(st, _) -> st /= 200)
    it "a resolvable parent narrower than the request (parent grants nothing): nothing minted is served" $ do
      h <- newH True
      let (parent, parentSig) = ownerTok h []
      (_, used) <- delegateThenUse h (entHash parent) [parent, parentSig] [echoGrant]
      used `shouldSatisfy` maybe True (\(st, _) -> st /= 200)
    it "control: a resolvable parent covering the request: the minted link is served" $ do
      h <- newH True
      let (parent, parentSig) = ownerTok h [echoGrant]
      (st, used) <- delegateThenUse h (entHash parent) [parent, parentSig] [echoGrant]
      (st, used) `shouldBe` (200, Just (200, Nothing))
