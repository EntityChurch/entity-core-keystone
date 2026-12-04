{-# LANGUAGE OverloadedStrings #-}

-- | S2/S5 of the M1 session round over LIVE loopback sessions (core 0.8.3.26
-- §4.0–§4.2, §4.10, §4.11): what the responder does with what it receives before
-- and after establishment, and how a session closes. Every wait is bounded.
--
-- PLANTS (each must redden a named example):
--   L1 answer a pre-establishment non-authenticate frame       → "(L1)"
--   L2 admit what was pipelined behind a refused authenticate  → "(L2)"
--   L3 close after a refused authenticate without its coded 401 → "(L2)"
--   L4 drop the (g) byte bound                                  → "(L5)"
module LiveSessionSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model
import EntityCore.Peer (ChannelKind (..), Remote (..), verifyResponderFrame)
import EntityCore.Wire (frameHeader, makeResponse)
import WireHarness

frameOf :: BS.ByteString -> BS.ByteString
frameOf payload = frameHeader (BS.length payload) <> payload

statusOfGot :: Got -> Maybe (Int, Text, Text)
statusOfGot g = case g of
  GotEnv env -> case answerOf env of
    Answer s c r -> Just (s, c, r)
    NoFrame -> Nothing
  _ -> Nothing

isEnded :: Got -> Bool
isEnded g = case g of GotEof -> True; GotClose -> True; _ -> False

spec :: Spec
spec = describe "S2/S5 live: the responder before and after establishment, and close (§4.0–§4.2, 0.8.3.26)" $ do
  it "(L0) the responder's first frame arrives right after M2 and passes the initiator's §4.7 checks" $
    withListeningPeer $ \_ port -> withConn port $ \w -> do
      let v = maybe (Left "no first frame") (verifyResponderFrame ChanEcs (wBinding w) (Just (idPeerId peerOwner))) (wFirst w)
      fmap remotePeerId v `shouldBe` Right (idPeerId peerOwner)

  it "(L1) before establishment a non-authenticate EXECUTE (renew, a signed tree get) gets NO frame and the session ends" $
    withListeningPeer $ \_ port -> do
      a <- withConn port $ \w -> do
        _ <- sendFrameRaw w (frameOf (helloFrame "pre-renew"))
        readFrameW 3000000 w
      b <- withConn port $ \w -> do
        _ <- sendFrameRaw w (frameOf (execFrame True [] "pre-get" ("/" <> idPeerId peerOwner <> "/system/tree") "get" (makeEntity "primitive/any" (VMap [])) Nothing))
        readFrameW 3000000 w
      (isEnded a, isEnded b) `shouldBe` (True, True)

  it "(L2) a refused authenticate is answered 401, the responder then CLOSEs, and what was pipelined behind it is never answered" $
    withListeningPeer $ \_ port -> withConn port $ \w -> do
      -- a proof over ANOTHER session's h: §4.6 step 1
      let bad = authFrameAs helloIdentity (BS.replicate 32 0x01) "a-bad"
      _ <- sendFrameRaw w (frameOf bad <> frameOf (helloFrame "piped"))
      first <- readFrameW 3000000 w
      second <- readFrameW 3000000 w
      (statusOfGot first, isEnded second) `shouldBe` (Just (401, "authentication_failed", "a-bad"), True)

  it "(L3) what is pipelined behind an ACCEPTED authenticate is admitted and answered" $
    withListeningPeer $ \_ port -> withConn port $ \w -> do
      _ <- sendFrameRaw w (frameOf (authFrameAs helloIdentity (wBinding w) "a-ok") <> frameOf (helloFrame "piped"))
      first <- readFrameW 3000000 w
      second <- readFrameW 3000000 w
      (statusOfGot first, statusOfGot second) `shouldBe` (Just (200, "", "a-ok"), Just (200, "", "piped"))

  it "(L4) a second authenticate on the live session -> 409 connection_already_established" $
    withListeningPeer $ \_ port -> withEstConn port $ \w -> do
      a <- rxSend w (authFrameAs helloIdentity (wBinding w) "again")
      a `shouldBe` Answer 409 "connection_already_established" "again"

  it "(L5) §4.10(g): more than 64 KiB before establishment ends the session with no byte" $
    withListeningPeer $ \_ port -> withConn port $ \w -> do
      _ <- sendFrameRaw w (frameOf (BS.replicate 70000 0x00))
      g <- readFrameW 3000000 w
      isEnded g `shouldBe` True

  -- -41-B G1 (DRAFT 5): before establishment only an authenticate (by its uri and
  -- operation) is answered; bytes that do not decode are not one, so the session
  -- ends with no byte. BEFORE (until 2026-12-01): a coded 400, then a CLOSE.
  it "(L6) a first frame that does not decode ends the session with no byte (G1)" $
    withListeningPeer $ \_ port -> withConn port $ \w -> do
      _ <- sendFrameRaw w (frameOf (BS.pack [0x62, 0x61]))
      first <- readFrameW 3000000 w
      isEnded first `shouldBe` True

  it "(L7) an EXECUTE_RESPONSE answering nothing outstanding is discarded; the session continues" $
    withListeningPeer $ \_ port -> withEstConn port $ \w -> do
      let stray = encode (envelopeToCbor (Envelope (makeResponse "nothing-outstanding" 200 (makeEntity "primitive/any" (VMap []))) []))
      _ <- sendFrameRaw w (frameOf stray)
      a <- rxSend w (helloFrame "after-stray")
      a `shouldBe` Answer 200 "" "after-stray"

  it "(L8) this side's CLOSE: the responder answers what it admitted, sends its own CLOSE, and the transport ends" $
    withListeningPeer $ \_ port -> withEstConn port $ \w -> do
      _ <- sendFrameRaw w (frameOf (helloFrame "last"))
      sendCloseW w
      a <- readFrameW 3000000 w
      b <- readFrameW 3000000 w
      (statusOfGot a, b) `shouldSatisfy` \(x, y) -> x == Just (200, "", "last") && case y of GotClose -> True; _ -> False
