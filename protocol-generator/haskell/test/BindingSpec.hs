{-# LANGUAGE OverloadedStrings #-}

-- | R-i of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — §4.6 step 3 tests the BINDING, not
-- the FORM (0.8.2.29; CONFORMANCE-MATRIX fn ¹⁴(c)). A well-formed SHA-256-form
-- peer_id for the presented key binds and is accepted, then CANONICALIZED ON
-- ACCEPTANCE; @401 identity_mismatch@ is for different key material only. Hello
-- and authenticate ids are compared canonically.
--
-- Driven in-process through the peer's real 'dispatch' so the STORED remote id
-- (@connHelloPeerId@, later read as the remote's identity) can be asserted — the
-- wire cannot see it. Each row names its PLANT.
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
import EntityCore.Peer (Conn (..), dispatch)
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import EntityCore.Wire (makeExecute)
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
      exec = makeExecute ("c-" <> op) "system/protocol/connect" op params Nothing (idIdentityHash cl) (Just BS.empty)
      inc = (idIdentityHash cl, idPeerEntity cl) : [(entHash e, e) | e <- extra]
  menv <- dispatch (hPeer h) (hConn h) (Envelope exec inc)
  pure $ case menv of
    Nothing -> (-1, Nothing, Nothing)
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, res >>= (`textField` "code"), Just env)

-- | hello presenting @helloPid@, then authenticate presenting @authPid@ for the
-- CLIENT's own key. Answers authenticate's (status, code) and its envelope.
--
-- R-f′ (0.8.3.14): a hello with no @peer_id@ or no @nonce@ is now §4.7 step 4,
-- 400 invalid_request, so the hello always carries both (it used to take a
-- 'Maybe' and omit the peer_id); the rows that omitted it now present the
-- client's own canonical id, which leaves what each row measures unchanged.
-- The authenticate carries @key_type@, a required field of its type (step 4).
handshakeAs :: H -> Text -> Text -> IO (Int, Maybe Text, Maybe Envelope)
handshakeAs h helloPid authPid = do
  let helloParams =
        makeEntity
          "primitive/any"
          ( VMap
              [ (VText "peer_id", VText helloPid)
              , (VText "nonce", VBytes (BS.replicate 32 7))
              , (VText "key_types", VArray [VText "ed25519"])
              , (VText "protocols", VArray [VText "entity-core/1.0"])
              , (VText "timestamp", VUInt 1)
              , (VText "hash_formats", VArray [VText "ecfv1-sha256"])
              ]
          )
  (hs, _, henv) <- connect h "hello" helloParams []
  hs `shouldBe` 200
  let nonce = maybe BS.empty id $ do
        env <- henv
        res <- field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
        bytesField res "nonce"
      cl = hClient h
      auth =
        makeEntity
          "primitive/any"
          ( VMap
              [ (VText "public_key", VBytes (idPublicKey cl))
              , (VText "key_type", VText "ed25519")
              , (VText "nonce", VBytes nonce)
              , (VText "peer_id", VText authPid)
              ]
          )
  connect h "authenticate" auth [signEntity cl auth]

storedRemote :: H -> IO (Maybe Text)
storedRemote h = readIORef (connHelloPeerId (hConn h))

spec :: Spec
spec = describe "R-i: §4.6 step 3 tests the BINDING, not the FORM (0.8.2.29)" $ do
  it "antecedent: canonical hello + canonical authenticate -> 200, stored id canonical" $ do
    h <- newH False
    (st, _, _) <- handshakeAs h (idPeerId (hClient h)) (idPeerId (hClient h))
    st `shouldBe` 200
    storedRemote h `shouldReturn` Just (idPeerId (hClient h))

  -- PLANT I1: compare the presented id against the CANONICAL derivation (the old
  -- string equality) -> 401 identity_mismatch.
  -- PLANT I2: accept without canonicalizing the stored id -> stored is SHA-256 form.
  it "(1) SHA-256-form peer_id for the presented key -> accepted, and the STORED remote id is canonical" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h (sha256Form (hClient h)) (sha256Form (hClient h))
    (st, code) `shouldBe` (200, Nothing)
    storedRemote h `shouldReturn` Just (idPeerId (hClient h))

  -- PLANT I3: compare only the key_type byte (any Ed25519 id binds).
  it "(2) a peer_id for ANOTHER key -> 401 identity_mismatch (identity form and SHA-256 form)" $ do
    h1 <- newH False
    (s1, c1, _) <- handshakeAs h1 (idPeerId (hClient h1)) (idPeerId other)
    (s1, c1) `shouldBe` (401, Just "identity_mismatch")
    h2 <- newH False
    (s2, c2, _) <- handshakeAs h2 (idPeerId (hClient h2)) (sha256Form other)
    (s2, c2) `shouldBe` (401, Just "identity_mismatch")

  -- PLANT I4: compare hello vs authenticate by STRING.
  it "(3) hello canonical, authenticate SHA-256 form, same key -> accepted" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h (idPeerId (hClient h)) (sha256Form (hClient h))
    (st, code) `shouldBe` (200, Nothing)
    storedRemote h `shouldReturn` Just (idPeerId (hClient h))

  -- PLANT I5: skip the hello comparison.
  it "(4) hello naming ANOTHER key (SHA-256 form), authenticate canonical -> 401 identity_mismatch" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h (sha256Form other) (idPeerId (hClient h))
    (st, code) `shouldBe` (401, Just "identity_mismatch")

  -- CHANGED by R-f′ (0.8.3.14): this row used to pin 401 identity_mismatch. An
  -- authenticate peer_id that does not decode as a peer-id is now §4.7 step 4
  -- structure, refused before §4.6 runs at all.
  it "(5) an unparseable peer_id -> 400 invalid_request (§4.7 step 4, before §4.6)" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h (idPeerId (hClient h)) "0OIl-not-base58"
    (st, code) `shouldBe` (400, Just "invalid_request")

  -- PLANT I6: derive the seed grants from the PRESENTED (non-canonical) id.
  it "(6) the seed policy is looked up by the CANONICAL id: a SHA-256-form authenticate gets its entry's grants" $ do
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
    (st, _, menv) <- handshakeAs h (idPeerId (hClient h)) (sha256Form (hClient h))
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
