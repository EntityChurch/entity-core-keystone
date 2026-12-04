{-# LANGUAGE OverloadedStrings #-}

-- | §4.6 step 3, identity binding — INVERTED by R-u of
-- SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 (§1.5 one form per key_type, 0.8.3.21).
--
-- This file was R-i of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 (0.8.2.29, "the BINDING,
-- not the FORM"): a well-formed SHA-256-form peer_id for the presented key bound,
-- was accepted, and was CANONICALIZED ON ACCEPTANCE. 0.8.3.21 withdrew all of it: a
-- peer_id in a form §1.5 does not admit is refused 400 unsupported_key_type — at
-- hello step 7, at authenticate step 3's place — and never reaches the binding,
-- which now derives and compares in the one form, by byte equality.
--
-- Rows INVERTED: (1) SHA-256 hello+authenticate (was 200 + canonical stored id),
-- (2b) another key's SHA-256 form (was 401 identity_mismatch), (3) hello canonical +
-- authenticate SHA-256 (was 200). Row (4) REPLACED: its hello named another key in
-- SHA-256 form, which step 7 now refuses before the hello-vs-authenticate compare it
-- measured; it names the other key canonically instead. Row (6) now presents the
-- canonical id (the SHA-256 route to the seed policy no longer exists).
--
-- 0.8.3.26: the hello request is gone (§4.1), so the rows that compared a hello's
-- peer_id with authenticate's are replaced by the proof's (§4.6 step 1). Driven
-- in-process through the peer's real 'dispatch' so the session's STORED peer
-- (@connRemote@) can be asserted — the wire cannot see it.
module BindingSpec (spec) where

import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS
import Data.IORef (readIORef)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Remote (..), dispatch)
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import EntityCore.Wire (makeConnectExecute)
import PeerHarness

other :: Identity
other = either error id (identityOfSeed (BS.replicate 32 0x77))

sha256Form :: Identity -> Text
sha256Form i =
  TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x01 (BA.convert (hash (idPublicKey i) :: Digest SHA256))))

-- | One connect EXECUTE through dispatch; answers (status, code, result).
connect :: H -> Text -> Entity -> [Entity] -> IO (Int, Maybe Text, Maybe Envelope)
connect h op params extra = do
  let cl = hClient h
      exec = makeConnectExecute ("c-" <> op) op params
      inc = (idIdentityHash cl, idPeerEntity cl) : [(entHash e, e) | e <- extra]
  menv <- dispatch (hPeer h) (hConn h) (Envelope exec inc)
  pure $ case menv of
    Nothing -> (-1, Nothing, Nothing)
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, res >>= (`textField` "code"), Just env)

-- | authenticate presenting @authPid@ for the CLIENT's own key, its session proof
-- naming @proofPid@ (signed by the client). Answers (status, code) and the envelope.
handshakeWith :: H -> Text -> Text -> IO (Int, Maybe Text, Maybe Envelope)
handshakeWith h proofPid authPid = do
  let cl = hClient h
      auth =
        makeEntity
          "system/protocol/connect/authenticate"
          ( VMap
              [ (VText "public_key", VBytes (idPublicKey cl))
              , (VText "key_type", VText "ed25519")
              , (VText "peer_id", VText authPid)
              , (VText "protocols", VArray [VText "entity-core/1.0"])
              , (VText "timestamp", VUInt 1)
              ]
          )
      proof =
        makeEntity
          "system/protocol/connect/session-proof"
          (VMap [(VText "role", VText "initiator"), (VText "peer_id", VText proofPid), (VText "binding", VBytes testBinding), (VText "channel", VText "ecs"), (VText "declarations", VBytes (entHash auth))])
  connect h "authenticate" auth [proof, signEntity cl proof]

handshakeAs :: H -> Text -> IO (Int, Maybe Text, Maybe Envelope)
handshakeAs h pid = handshakeWith h pid pid

-- | The session's stored peer (§4.2a) — the wire cannot see it.
storedRemote :: H -> IO (Maybe Text)
storedRemote h = fmap remotePeerId <$> readIORef (connRemote (hConn h))

spec :: Spec
spec = describe "§4.6 step 3 binds in the ONE form (R-u inverts R-i, 0.8.3.21; on the session, 0.8.3.26)" $ do
  it "antecedent: canonical authenticate -> 200, the session's peer is the canonical id" $ do
    h <- newH False
    (st, _, _) <- handshakeAs h (idPeerId (hClient h))
    st `shouldBe` 200
    storedRemote h `shouldReturn` Just (idPeerId (hClient h))

  -- INVERTED (was: accepted, stored id canonicalized).
  it "(1) a SHA-256-form peer_id for the presented key -> 400 unsupported_key_type, nothing stored" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h (sha256Form (hClient h))
    (st, code) `shouldBe` (400, Just "unsupported_key_type")
    readIORef (connEstablished (hConn h)) `shouldReturn` False
    storedRemote h `shouldReturn` Nothing

  it "(2) a peer_id for ANOTHER key, identity form -> 401 identity_mismatch" $ do
    h <- newH False
    (s1, c1, _) <- handshakeAs h (idPeerId other)
    (s1, c1) `shouldBe` (401, Just "identity_mismatch")

  it "(2b) ANOTHER key's SHA-256 form -> 400 unsupported_key_type" $ do
    h <- newH False
    (s2, c2, _) <- handshakeAs h (sha256Form other)
    (s2, c2) `shouldBe` (400, Just "unsupported_key_type")

  -- The proof's peer_id is bound to authenticate.peer_id (§4.6 step 1): a proof
  -- naming another peer is a session-binding failure, before identity binding.
  it "(4) proof naming ANOTHER peer, authenticate canonical for our own -> 401 authentication_failed" $ do
    h <- newH False
    (st, code, _) <- handshakeWith h (idPeerId other) (idPeerId (hClient h))
    (st, code) `shouldBe` (401, Just "authentication_failed")

  it "(5) an unparseable peer_id -> 400 invalid_request (§4.7 step 4, before §4.6)" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h "0OIl-not-base58"
    (st, code) `shouldBe` (400, Just "invalid_request")

  it "(6) the seed policy is looked up by the (canonical) id: the entry's grants are delivered" $ do
    h <- newH False
    let entry =
          makeEntity
            "system/capability/policy-entry"
            ( VMap
                [ (VText "peer_pattern", VText (idPeerId (hClient h)))
                , (VText "grants", VArray [grantOf ["app/rg"] ["run"] ["app/rg/*"]])
                ]
            )
    bindAt h ("system/capability/policy/" <> idPeerId (hClient h)) entry
    (st, _, menv) <- handshakeAs h (idPeerId (hClient h))
    st `shouldBe` 200
    let grantsOf = do
          env <- menv
          res <- field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
          th <- bytesField res "token"
          tok <- lookup th (envIncluded env)
          case field tok "grants" of
            Just (VArray gs) -> Just (length gs)
            _ -> Nothing
    -- the §4.4 discovery floor (2) UNION the entry's one grant
    grantsOf `shouldBe` Just 3
