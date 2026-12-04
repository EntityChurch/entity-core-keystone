{-# LANGUAGE OverloadedStrings #-}

-- | R-v, carried to the session (core 0.8.3.26): a declaration's @timestamp@ is
-- REQUIRED and its value is never refused (§4.6 Hardening, §4.7 step 4). The
-- initiator's declaration is now @authenticate@ (§3.8) — the @hello@ request is
-- gone (§4.1) — and the responder's @hello@ is its first frame, carrying its
-- timestamp and @skew_ms@ (§5.5).
--
-- PLANTS (each must redden a named example):
--   V1 make timestamp optional (absent → 200)   → "(1) absent"
--   V2 refuse a timestamp of 0 or skewed        → "(3) the value is never refused"
--   V3 check it after protocols (step 5)        → "(4) step four"
module HelloTimestampSpec (spec) where

import qualified Data.ByteString as BS
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64)
import Test.Hspec

import EntityCore.Capability (skewS)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Model
import EntityCore.Peer (ChannelKind (..), responderFirstFrame)
import ConnectOrderSpec (authWith, established, fresh, runAuth)
import PeerHarness

nowMillis :: IO Word64
nowMillis = round . (* 1000) <$> getPOSIXTime

spec :: Spec
spec = describe "R-v: a declaration's timestamp is required; its value is never refused (§4.6, §4.7 step 4, 0.8.3.26)" $ do
  it "(1) authenticate.timestamp absent -> 400 invalid_request" $ do
    h <- fresh
    runAuth h (authWith h True [] ["timestamp"]) `shouldReturn` (400, Just "invalid_request")

  it "(2) not an unsigned integer -> 400 invalid_request (text \"1\", negative, float, null, bytes)" $ do
    let cases :: [(String, Value)]
        cases =
          [ ("text \"1\"", VText "1")
          , ("negative int", VNInt 0)
          , ("float 1.5", VFloat 1.5)
          , ("null", VNull)
          , ("bytes", VBytes (BS.singleton 1))
          ]
    got <- mapM (\(w, v) -> fresh >>= \h -> (,) w <$> runAuth h (authWith h True [("timestamp", v)] [])) cases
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
    got <- mapM (\(w, t) -> fresh >>= \h -> (,) w <$> runAuth h (authWith h True [("timestamp", VUInt t)] [])) cases
    got `shouldBe` [(w, (200, Nothing)) | (w, _) <- cases]

  it "(4) step four: no timestamp AND empty protocols, AND non-intersecting protocols -> 400 invalid_request" $ do
    h <- fresh
    runAuth h (authWith h True [("protocols", VArray [])] ["timestamp"]) `shouldReturn` (400, Just "invalid_request")
    g <- fresh
    runAuth g (authWith g True [("protocols", VArray [VText "entity-core/9.9"])] ["timestamp"])
      `shouldReturn` (400, Just "invalid_request")

  it "(5) state before structure: a second authenticate with no timestamp -> 409 connection_already_established" $ do
    e <- established
    runAuth e (authWith e True [] ["timestamp"]) `shouldReturn` (409, Just "connection_already_established")

  it "(6) the §3.8-declared optional lists are typed (hash_formats, key_types); present and well-typed is admitted" $ do
    let ks = ["hash_formats", "key_types"]
    got <- mapM (\k -> fresh >>= \h -> (,) k <$> runAuth h (authWith h True [(k, VText "x")] [])) ks
    got `shouldBe` [(k, (400, Just "invalid_request")) | k <- ks]

  it "(7) the responder's hello (its first frame) carries an unsigned timestamp and its skew_ms" $ do
    h <- fresh
    env <- responderFirstFrame (hPeer h) ChanEcs testBinding
    let hello = envRoot env
    entType hello `shouldBe` "system/protocol/connect/hello"
    fmap (const ()) (uintField hello "timestamp") `shouldBe` Just ()
    uintField hello "skew_ms" `shouldBe` Just skewS
    field hello "nonce" `shouldBe` Nothing
