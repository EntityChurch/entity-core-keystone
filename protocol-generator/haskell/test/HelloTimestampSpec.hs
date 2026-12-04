{-# LANGUAGE OverloadedStrings #-}

-- | R-v of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 — @hello.timestamp@ is REQUIRED and its
-- value is never refused (§4.6, §4.7 step 4, 0.8.3.22). §3.8 declares @timestamp@
-- primitive/uint without @optional: true@, and step 4 owes every such field at every
-- §2.11 level: absent or not an unsigned integer → 400 invalid_request, after step
-- 3's state refusal and before step 5's protocols. 0, a far-future value and any skew
-- are admitted. This peer had NO timestamp check before the sweep (absent → 200).
-- Driven in-process through the real 'dispatch' (ConnectOrderSpec's helpers).
-- Mirrors go's @hello_timestamp_test.go@.
--
-- PLANTS (each must redden a named example):
--   V1 make timestamp optional (absent → 200)   → "(1) absent"
--   V2 refuse a timestamp of 0 or skewed        → "(3) the value is never refused"
--   V3 check it after protocols (step 5)        → "(4) step four"
module HelloTimestampSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model
import EntityCore.Peer (dispatch)
import EntityCore.Wire (makeExecute)
import ConnectOrderSpec (established, fresh, halfOpen, helloWith, run)
import PeerHarness

nowMillis :: IO Word64
nowMillis = round . (* 1000) <$> getPOSIXTime

spec :: Spec
spec = describe "R-v: hello.timestamp is required; its value is never refused (§4.6, §4.7 step 4, 0.8.3.22)" $ do
  it "(1) absent -> 400 invalid_request" $ do
    h <- fresh
    run h "hello" (helloWith h [] ["timestamp"]) [] `shouldReturn` (400, Just "invalid_request")

  it "(2) not an unsigned integer -> 400 invalid_request (text \"1\", negative, float, null, bytes)" $ do
    let cases :: [(String, Value)]
        cases =
          [ ("text \"1\"", VText "1")
          , ("negative int", VNInt 0)
          , ("float 1.5", VFloat 1.5)
          , ("null", VNull)
          , ("bytes", VBytes (BS.singleton 1))
          ]
    got <- mapM (\(w, v) -> fresh >>= \h -> (,) w <$> run h "hello" (helloWith h [("timestamp", v)] []) []) cases
    got `shouldBe` [(w, (400, Just "invalid_request")) | (w, _) <- cases]

  it "(3) the value is never refused: 0, 2^63, 2^64-1, a year ago, a year ahead -> 200" $ do
    now <- nowMillis
    let year = 365 * 24 * 3600 * 1000
        cases =
          [ ("0" :: String, 0)
          , ("2^63", 2 ^ (63 :: Int))
          , ("2^64-1", maxBound)
          , ("a year ago", now - year)
          , ("a year ahead", now + year)
          ]
    got <- mapM (\(w, t) -> fresh >>= \h -> (,) w <$> run h "hello" (helloWith h [("timestamp", VUInt t)] []) []) cases
    got `shouldBe` [(w, (200, Nothing)) | (w, _) <- cases]

  it "(4) step four: no timestamp AND empty protocols, AND non-intersecting protocols -> 400 invalid_request" $ do
    h <- fresh
    run h "hello" (helloWith h [("protocols", VArray [])] ["timestamp"]) [] `shouldReturn` (400, Just "invalid_request")
    g <- fresh
    run g "hello" (helloWith g [("protocols", VArray [VText "entity-core/9.9"])] ["timestamp"]) []
      `shouldReturn` (400, Just "invalid_request")

  it "(5) state before structure: a second hello with no timestamp -> 409 (already_established; sequence_error half-open)" $ do
    e <- established
    run e "hello" (helloWith e [] ["timestamp"]) [] `shouldReturn` (409, Just "connection_already_established")
    h <- halfOpen
    run h "hello" (helloWith h [] ["timestamp"]) [] `shouldReturn` (409, Just "connection_sequence_error")

  it "(6) every other §3.8-declared optional list is typed: compression, encryption, hash_formats, key_types" $ do
    let ks = ["compression", "encryption", "hash_formats", "key_types"] :: [Text]
    got <- mapM (\k -> fresh >>= \h -> (,) k <$> run h "hello" (helloWith h [(k, VText "x")] []) []) ks
    got `shouldBe` [(k, (400, Just "invalid_request")) | k <- ks]
    -- antecedent: present and well-typed is admitted.
    h <- fresh
    run h "hello" (helloWith h [("compression", VArray [VText "none"]), ("encryption", VArray [])] []) []
      `shouldReturn` (200, Nothing)

  it "(7) our own hello response carries an unsigned timestamp" $ do
    h <- fresh
    let cl = hClient h
        exec = makeExecute "rv" "system/protocol/connect" "hello" (helloWith h [] []) Nothing (idIdentityHash cl) (Just BS.empty)
    menv <- dispatch (hPeer h) (hConn h) (Envelope exec [(idIdentityHash cl, idPeerEntity cl)])
    let ts = do
          env <- menv
          res <- field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
          uintField res "timestamp"
    fmap (const ()) ts `shouldBe` Just ()

  -- Half-open `ping` (0.8.3.22): 409 only from a responder that implements ping.
  -- This one does not: 501, step 2 before step 3. Verified, not changed.
  it "(8) half-open ping -> 501 unsupported_operation" $ do
    h <- halfOpen
    run h "ping" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (501, Just "unsupported_operation")
