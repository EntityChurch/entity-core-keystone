{-# LANGUAGE OverloadedStrings #-}

-- | R-f′ of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — §4.7's total refusal order
-- (0.8.3.5, total at 0.8.3.14) and §4.6 Hardening's nonce consumption. One
-- single-failure input per step, one double failure per adjacent pair (the FIRST
-- step answers), and the consumed-nonce sequence. Driven in-process through the
-- peer's real 'dispatch'. Mirrors go's @connect_order_test.go@ scenario for
-- scenario. The candidate oracle asks only the two unknown-operation rows; the
-- rest is here.
--
-- PLANTS (each must redden a named example):
--   F1 unknown connect op back to 400 invalid_request   → "(1) unknown op is 501 in every state"
--   F2 hello: structure before state                    → "(3) state before structure"
--   F3 hello: hash_formats before protocols (swap 5/6)  → "(8) 5+6"
--   F4 hello: key types before hash_formats (swap 6/7)  → "(9) 6+7" — BOTH step-7 arms are
--      planted separately: the key_types accept-set, and the key type the peer_id
--      encodes. The second arm was a survivor until (9) gained its peer_id input.
--   F5 hello: protocols before structure (swap 4/5)     → "(7) 4+5"
--   F6 a refused authenticate leaves the nonce live     → "(12) a refused authenticate consumes the nonce"
--   F7 authenticate: structure before state             → "(10) authenticate: state before everything"
module ConnectOrderSpec
  ( spec
    -- reused by HashTypeSpec (R-m)
  , helloWith
  , authWith
  , run
  , fresh
  , halfOpen
  , established
  , liveNonce
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.IORef (readIORef)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), dispatch)
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import EntityCore.Wire (makeExecute)
import PeerHarness

type Fields = [(Text, Value)]

-- | Override @set@, then remove @drop@, preserving the base list's keys.
shape :: Fields -> Fields -> [Text] -> Value
shape base set dropped =
  VMap
    [ (VText k, v)
    | (k, v) <- [(k, maybe v id (lookup k set)) | (k, v) <- base] ++ [kv | kv@(k, _) <- set, lookup k base == Nothing]
    , k `notElem` dropped
    ]

strList :: [Text] -> Value
strList = VArray . map VText

-- | A valid hello with fields overridden / dropped.
helloWith :: H -> Fields -> [Text] -> Entity
helloWith h set dropped =
  makeEntity "system/protocol/connect/hello" $
    shape
      [ ("peer_id", VText (idPeerId (hClient h)))
      , ("nonce", VBytes (BS.replicate 32 7))
      , ("protocols", strList ["entity-core/1.0"])
      , ("timestamp", VUInt 1)
      , ("hash_formats", strList ["ecfv1-sha256"])
      , ("key_types", strList ["ed25519"])
      ]
      set
      dropped

-- | An authenticate echoing @nonce@, signed or not, with fields overridden / dropped.
authWith :: H -> ByteString -> Bool -> Fields -> [Text] -> (Entity, [Entity])
authWith h nonce sign set dropped =
  let cl = hClient h
      auth =
        makeEntity "system/protocol/connect/authenticate" $
          shape
            [ ("peer_id", VText (idPeerId cl))
            , ("public_key", VBytes (idPublicKey cl))
            , ("key_type", VText "ed25519")
            , ("nonce", VBytes nonce)
            ]
            set
            dropped
   in (auth, [signEntity cl auth | sign])

-- | One connect EXECUTE through dispatch; answers (status, code).
run :: H -> Text -> Entity -> [Entity] -> IO (Int, Maybe Text)
run h op params extra = do
  let cl = hClient h
      exec = makeExecute ("c-" <> op) "system/protocol/connect" op params Nothing (idIdentityHash cl) (Just BS.empty)
      inc = (idIdentityHash cl, idPeerEntity cl) : [(entHash e, e) | e <- extra]
  menv <- dispatch (hPeer h) (hConn h) (Envelope exec inc)
  pure $ case menv of
    Nothing -> (-1, Nothing)
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, if st == 200 then Nothing else res >>= (`textField` "code"))

liveNonce :: H -> IO ByteString
liveNonce h = maybe BS.empty id <$> readIORef (connIssuedNonce (hConn h))

fresh :: IO H
fresh = newH False

halfOpen :: IO H
halfOpen = do
  h <- fresh
  run h "hello" (helloWith h [] []) [] `shouldReturn` (200, Nothing)
  pure h

established :: IO H
established = do
  h <- halfOpen
  n <- liveNonce h
  let (a, sig) = authWith h n True [] []
  run h "authenticate" a sig `shouldReturn` (200, Nothing)
  pure h

unallocatedKeyPeer :: Text
unallocatedKeyPeer = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x7f 0x00 (BS.replicate 32 0)))

spec :: Spec
spec = describe "R-f′: §4.7's refusal order is total; a refused authenticate consumes the nonce (0.8.3.14)" $ do
  -- Step 2, in every state, including a ping (no keepalive here; NETWORK 1.14).
  it "(1) unknown op is 501 in every state (fresh, half-open ping, established)" $ do
    h <- fresh
    run h "frobnicate" (helloWith h [] []) [] `shouldReturn` (501, Just "unsupported_operation")
    g <- halfOpen
    run g "ping" (helloWith g [] []) [] `shouldReturn` (501, Just "unsupported_operation")
    e <- established
    run e "frobnicate" (helloWith e [] []) [] `shouldReturn` (501, Just "unsupported_operation")

  -- Step 4 for an absent operation name — not step 2.
  it "(2) an absent operation name is structure -> 400 invalid_request" $ do
    h <- fresh
    run h "" (helloWith h [] []) [] `shouldReturn` (400, Just "invalid_request")

  -- Step 3: both 409s, and parameters are not evaluated (3+4).
  it "(3) state before structure: second hello w/o protocols -> 409 (sequence_error half-open, already_established)" $ do
    h <- halfOpen
    run h "hello" (helloWith h [] ["protocols"]) [] `shouldReturn` (409, Just "connection_sequence_error")
    e <- established
    run e "hello" (helloWith e [] ["protocols"]) [] `shouldReturn` (409, Just "connection_already_established")

  -- Step 4 single failures.
  it "(4) hello structure singles -> 400 invalid_request" $ do
    let cases :: [(Text, Fields, [Text])]
        cases =
          [ ("protocols absent", [], ["protocols"])
          , ("protocols empty", [("protocols", strList [])], [])
          , ("protocols not array", [("protocols", VText "entity-core/1.0")], [])
          , ("peer_id absent", [], ["peer_id"])
          , ("nonce absent", [], ["nonce"])
          , ("peer_id undecodable", [("peer_id", VText "0OIl")], [])
          ]
    got <- mapM (\(name, set, dropped) -> fresh >>= \h -> (,) name <$> run h "hello" (helloWith h set dropped) []) cases
    got `shouldBe` [(name, (400, Just "invalid_request")) | (name, _, _) <- cases]

  -- A peer_id that DECODES and names an unallocated key type is step 7, not 4.
  it "(5) a peer_id with an unallocated key type -> 400 unsupported_key_type (step 7, not structure)" $ do
    h <- fresh
    run h "hello" (helloWith h [("peer_id", VText unallocatedKeyPeer)] []) []
      `shouldReturn` (400, Just "unsupported_key_type")

  -- Steps 5, 6, 7 single failures.
  it "(6) negotiation singles: protocols, hash_formats, key_types" $ do
    h1 <- fresh
    run h1 "hello" (helloWith h1 [("protocols", strList ["entity-core/9"])] []) []
      `shouldReturn` (400, Just "incompatible_protocol")
    h2 <- fresh
    run h2 "hello" (helloWith h2 [("hash_formats", strList ["x"])] []) []
      `shouldReturn` (400, Just "incompatible_hash_format")
    h3 <- fresh
    run h3 "hello" (helloWith h3 [("key_types", strList ["x"])] []) []
      `shouldReturn` (400, Just "unsupported_key_type")

  it "(7) 4+5: peer_id absent AND protocols disjoint -> 400 invalid_request" $ do
    h <- fresh
    run h "hello" (helloWith h [("protocols", strList ["entity-core/9"])] ["peer_id"]) []
      `shouldReturn` (400, Just "invalid_request")

  it "(8) 5+6: protocols AND hash_formats disjoint -> 400 incompatible_protocol" $ do
    h <- fresh
    run h "hello" (helloWith h [("protocols", strList ["entity-core/9"]), ("hash_formats", strList ["x"])] []) []
      `shouldReturn` (400, Just "incompatible_protocol")

  it "(9) 6+7: hash_formats disjoint AND (key_types excludes ours | peer_id key type unallocated) -> 400 incompatible_hash_format" $ do
    h <- fresh
    run h "hello" (helloWith h [("hash_formats", strList ["x"]), ("key_types", strList ["x"])] []) []
      `shouldReturn` (400, Just "incompatible_hash_format")
    g <- fresh
    run g "hello" (helloWith g [("hash_formats", strList ["x"]), ("peer_id", VText unallocatedKeyPeer)] []) []
      `shouldReturn` (400, Just "incompatible_hash_format")

  -- authenticate: state precedes step 4 and §4.6 step 0.
  it "(10) authenticate: state before everything — pre-hello, bad key_type, public_key absent -> 401 invalid_nonce" $ do
    h <- fresh
    let (a, sig) = authWith h (BS.replicate 32 1) True [("key_type", VText "x")] ["public_key"]
    run h "authenticate" a sig `shouldReturn` (401, Just "invalid_nonce")

  -- authenticate step 4: an absent field AND a bad (absent) signature is 400, not 401.
  it "(11) authenticate structure: each of nonce/peer_id/public_key/key_type absent, unsigned -> 400 invalid_request" $ do
    let fields = ["nonce", "peer_id", "public_key", "key_type"] :: [Text]
    got <- mapM
      ( \f -> do
          h <- halfOpen
          n <- liveNonce h
          let (a, sig) = authWith h n False [] [f]
          (,) f <$> run h "authenticate" a sig
      )
      fields
    got `shouldBe` [(f, (400, Just "invalid_request")) | f <- fields]

  -- §4.6 Hardening (0.8.3.14): a refused authenticate consumes the nonce. Refused at
  -- step 2, then the right nonce is invalid_nonce, then a hello is out of order.
  it "(12) a refused authenticate consumes the nonce; then right nonce -> 401 invalid_nonce, hello -> 409 sequence_error" $ do
    h <- halfOpen
    n <- liveNonce h
    let (a, _) = authWith h n False [] []
    run h "authenticate" a [] `shouldReturn` (401, Just "authentication_failed")
    let (a2, sig2) = authWith h n True [] []
    run h "authenticate" a2 sig2 `shouldReturn` (401, Just "invalid_nonce")
    run h "hello" (helloWith h [] []) [] `shouldReturn` (409, Just "connection_sequence_error")
