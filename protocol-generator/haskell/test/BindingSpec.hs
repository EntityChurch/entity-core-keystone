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
-- Driven in-process through the peer's real 'dispatch' so the STORED remote id
-- (@connHelloPeerId@) can be asserted — the wire cannot see it.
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
helloParamsFor :: Text -> Entity
helloParamsFor helloPid =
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

handshakeAs :: H -> Text -> Text -> IO (Int, Maybe Text, Maybe Envelope)
handshakeAs h helloPid authPid = do
  (hs, _, henv) <- connect h "hello" (helloParamsFor helloPid) []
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
spec = describe "§4.6 step 3 binds in the ONE form (R-u inverts R-i, 0.8.3.21)" $ do
  it "antecedent: canonical hello + canonical authenticate -> 200, stored id canonical" $ do
    h <- newH False
    (st, _, _) <- handshakeAs h (idPeerId (hClient h)) (idPeerId (hClient h))
    st `shouldBe` 200
    storedRemote h `shouldReturn` Just (idPeerId (hClient h))

  -- INVERTED (was: accepted, stored id canonicalized).
  it "(1) a SHA-256-form hello peer_id for the presented key -> 400 unsupported_key_type, nothing stored" $ do
    h <- newH False
    (hs, hc, _) <- connect h "hello" (helloParamsFor (sha256Form (hClient h))) []
    (hs, hc) `shouldBe` (400, Just "unsupported_key_type")
    storedRemote h `shouldReturn` Nothing

  it "(2) a peer_id for ANOTHER key, identity form -> 401 identity_mismatch" $ do
    h <- newH False
    (s1, c1, _) <- handshakeAs h (idPeerId (hClient h)) (idPeerId other)
    (s1, c1) `shouldBe` (401, Just "identity_mismatch")

  -- INVERTED (was 401 identity_mismatch): the form is refused before the binding.
  it "(2b) ANOTHER key's SHA-256 form at authenticate -> 400 unsupported_key_type" $ do
    h <- newH False
    (s2, c2, _) <- handshakeAs h (idPeerId (hClient h)) (sha256Form other)
    (s2, c2) `shouldBe` (400, Just "unsupported_key_type")

  -- INVERTED (was 200).
  it "(3) hello canonical, authenticate SHA-256 form, same key -> 400 unsupported_key_type, stored id unchanged" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h (idPeerId (hClient h)) (sha256Form (hClient h))
    (st, code) `shouldBe` (400, Just "unsupported_key_type")
    readIORef (connEstablished (hConn h)) `shouldReturn` False
    storedRemote h `shouldReturn` Just (idPeerId (hClient h))

  -- REPLACED: hello vs authenticate is byte equality now. PLANT I5: skip it.
  it "(4) hello naming ANOTHER key (canonical), authenticate canonical for our own -> 401 identity_mismatch" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h (idPeerId other) (idPeerId (hClient h))
    (st, code) `shouldBe` (401, Just "identity_mismatch")

  it "(5) an unparseable peer_id -> 400 invalid_request (§4.7 step 4, before §4.6)" $ do
    h <- newH False
    (st, code, _) <- handshakeAs h (idPeerId (hClient h)) "0OIl-not-base58"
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
    (st, _, menv) <- handshakeAs h (idPeerId (hClient h)) (idPeerId (hClient h))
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
