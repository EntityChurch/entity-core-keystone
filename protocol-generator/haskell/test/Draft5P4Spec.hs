{-# LANGUAGE OverloadedStrings #-}

-- | PROPOSAL-POST-0.8.3.42-A DRAFT 5 — what P4 counts, holds and drains (§2's §4.2
-- bullet and §4.10(g) edit), built over the DRAFT 3 P4 build ('PipelinedAuthSpec').
--
--   K-02b-2 (count) §4.10(g) counts "through the transport message that carries the
--           last byte of the session's first authenticate, less the bytes of later
--           frames that message carries": ecs's 16-byte tag counts; under tls13 the
--           record's header, inner type and tag count. Row P4-c.
--   K-02b-3 (hold)  until the authenticate is decided the responder "holds no input
--           past the transport message that carries the authenticate's last byte"
--           — under tls13 the RECORD, though a clear message spans records. Not
--           observable on the wire: driven here over in-memory streams that count
--           what was received from beneath.
--   K-02b-4 (drain) a refused authenticate's drain "discards what it reads and holds
--           none of it, so §4.10(g) does not end it: it ends at the initiator's
--           CLOSE, at the transport's end, or at the drain deadline (§4.0)" — nor at
--           a per-frame size cap.
--   obligation 4    every other pre-establishment exit — here the §4.10(f) deadline
--                   — ends with no byte (no CLOSE).
--   obligation 5    only the session's first authenticate is answered: behind one
--                   refused at the receive boundary, a second is never answered.
--
-- PLANTS (each must redden a named example; each is the fix removed):
--   D5-1 subtract ecs's tag again in 'readFirstFrame' (the DRAFT 3 reading)  → "(P4-c ecs"
--   D5-2 read the first frame a whole clear message at a time ('pullMsg')    → "(K-02b-3 tls13"
--   D5-3 drain by frames ('readFrameS') instead of by transport messages     → "(K-02b-4"
module Draft5P4Spec (spec) where

import Control.Concurrent (threadWaitRead)
import qualified Data.ByteString as BS
import Data.IORef
import Data.Maybe (isJust)
import Network.Socket (withFdSocket)
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Peer (ChannelKind (..), preEstablishmentBytes)
import qualified EntityCore.Session as S
import EntityCore.Transport (FrameRead (..), readFirstFrame)
import EntityCore.Wire (frameHeader, maxFrame)
import PipelinedAuthSpec (chanText, frameOf, noByte, statusOf, withSessionCounted, withSessionOn)
import WireHarness

-- | An authenticate frame of exactly @n@ bytes, its 4-byte header included: the
-- session proof covers a zero pad sized to fit (one 3-byte bytes head throughout).
authOfLength :: ChannelKind -> BS.ByteString -> Int -> BS.ByteString
authOfLength chan h n =
  let mk p = frameOf (authFrameOn (chanText chan) helloIdentity h "a-c" [(VText "pad", VBytes (BS.replicate p 0))])
      f = mk (1000 + n - BS.length (mk 1000))
   in if BS.length f == n then f else error ("authOfLength: built " ++ show (BS.length f) ++ ", wanted " ++ show n)

-- | Over @ecs@ or @plain@: an honest authenticate, nothing behind it, whose last
-- byte is byte @lastByte@ of the session's input (the exchange's bytes included).
-- Its transport message is @len16 ‖ type ‖ body@, plus ecs's 16-byte tag after.
authEndingAt :: ChannelKind -> Int -> IO Got
authEndingAt chan lastByte = withSessionCounted chan $ \cnt w -> do
  sent <- readIORef cnt
  _ <- sendFrameRaw w (authOfLength chan (wBinding w) (lastByte - sent - 3))
  nextAfterQuiet 5000000 w

-- | Whether the socket beneath turns readable (a byte, the transport's end or a
-- reset) within @us@ microseconds.
--
-- WHY NOT 'readFrameW''s own timeout: the socket and TLS streams read under
-- @try \@SomeException@ ('socketStream', 'Tls.tlsStream'), which also catches
-- 'timeout''s asynchronous exception, so a read that TIMES OUT returns 'GotEof' —
-- indistinguishable from the transport ending. A "no byte" asserted through it
-- alone passes vacuously against a peer that never answers and never closes.
readableWithin :: Int -> WConn -> IO Bool
readableWithin us w = withFdSocket (wSock w) $ \fd -> isJust <$> timeout us (threadWaitRead (fromIntegral fd))

-- | What arrives next, when nothing is buffered on this side: 'GotTimeout' if the
-- socket stays quiet for @us@, else the frame, the CLOSE, or 'GotEof' for an end
-- that really came.
nextAfterQuiet :: Int -> WConn -> IO Got
nextAfterQuiet us w = do
  r <- readableWithin us w
  if r then readFrameW 2000000 w else pure GotTimeout

-- ── in-memory streams for what is held ───────────────────────────────────────

-- | The frame stream as clear DATA messages, @len16 ‖ 0x01 ‖ body@, each body as
-- large as the binding allows (65,534 bytes).
clearMessages :: BS.ByteString -> BS.ByteString
clearMessages bs
  | BS.null bs = BS.empty
  | otherwise =
      let (c, r) = BS.splitAt 65534 bs
          l = BS.length c + 1
       in BS.pack [fromIntegral (l `div` 256), fromIntegral (l `mod` 256), 0x01] <> c <> clearMessages r

chunksOf :: Int -> BS.ByteString -> [BS.ByteString]
chunksOf k bs
  | BS.null bs = []
  | otherwise = let (a, b) = BS.splitAt k bs in a : chunksOf k b

-- | A tls13-like stream: @pt@ in records of @size@ plaintext bytes, each received
-- whole from beneath and counted against @budget@ with its 22 bytes of record
-- overhead (5-byte header, inner content type, 16-byte tag), as
-- 'EntityCore.Tls13.tlsServerCounted' counts at the socket. Answers the stream and
-- how many records were received.
recordStream :: IORef Int -> Int -> BS.ByteString -> IO (S.Stream, IORef Int)
recordStream budget size pt = do
  rest <- newIORef (chunksOf size pt)
  buf <- newIORef BS.empty
  pulls <- newIORef (0 :: Int)
  let pull = do
        rs <- readIORef rest
        case rs of
          [] -> pure False
          r : more -> do
            writeIORef rest more
            modifyIORef' pulls (+ 1)
            modifyIORef' budget (subtract (BS.length r + 22))
            modifyIORef' buf (<> r)
            pure True
      takeN n = do
        b <- readIORef buf
        let (a, r) = BS.splitAt n b
        writeIORef buf r
        pure (Just a)
      rcv n = do
        b <- readIORef buf
        if BS.length b >= n then takeN n else pull >>= \ok -> if ok then rcv n else pure Nothing
      some n = do
        b <- readIORef buf
        if not (BS.null b) then takeN n else pull >>= \ok -> if ok then some n else pure Nothing
  pure (S.Stream rcv (const (pure ())) (BS.length <$> readIORef buf) (Just some), pulls)

-- | A socket-like stream (@plain@, @ecs@): reads exactly what is asked, so it holds
-- nothing. Answers the stream and how many bytes were received.
exactStream :: IORef Int -> BS.ByteString -> IO (S.Stream, IORef Int)
exactStream budget pt = do
  rest <- newIORef pt
  used <- newIORef 0
  let rcv n = do
        r <- readIORef rest
        if BS.length r < n
          then pure Nothing
          else do
            writeIORef rest (BS.drop n r)
            modifyIORef' used (+ n)
            modifyIORef' budget (subtract n)
            pure (Just (BS.take n r))
  pure (S.Stream rcv (const (pure ())) (pure 0) Nothing, used)

-- | The first frame (a @payload@-byte one) and @trailing@ bytes pipelined behind it,
-- read by 'readFirstFrame' over the stream @mk@ builds; the session's exchange
-- counted as nothing. Answers the first frame's length if it was read, what the
-- stream received from beneath when it was, and whether the pipelined bytes are
-- intact behind it.
firstFrameOver :: (IORef Int -> BS.ByteString -> IO (S.Stream, IORef Int)) -> Int -> Int -> IO (Maybe Int, Int, Bool)
firstFrameOver mk payload trailing = do
  budget <- newIORef preEstablishmentBytes
  let behind = BS.replicate trailing 0x62
  (st, used) <- mk budget (clearMessages (frameHeader payload <> BS.replicate payload 0x61 <> behind))
  ch <- S.newClearChannel st
  fr <- readFirstFrame ch budget
  n <- readIORef used
  case fr of
    FrOk p -> do
      r <- if trailing == 0 then pure (S.PlainOk BS.empty) else S.readPlain ch False trailing
      let intact = case r of S.PlainOk b -> b == behind; _ -> False
      pure (Just (BS.length p), n, intact)
    _ -> pure (Nothing, n, False)

spec :: Spec
spec = describe "PROPOSAL-POST-0.8.3.42-A DRAFT 5: what P4 counts, holds and drains" $ do
  describe "K-02b-2 (count): (g) counts through the transport message carrying the authenticate's last byte" $ do
    -- the oracle's P4-c: last byte at 65,534, its ecs message ending at 65,550
    it "(P4-c ecs) last byte at 65,534, message (tag) ending at 65,550 -> no byte, never the 200" $
      authEndingAt ChanEcs 65534 >>= (`shouldSatisfy` noByte)
    it "(P4-c ecs) the message ending at 65,537 -> no byte" $
      authEndingAt ChanEcs 65521 >>= (`shouldSatisfy` noByte)
    it "(P4-c ecs control) the message ending exactly at 65,536 -> 200" $
      statusOf <$> authEndingAt ChanEcs 65520 >>= (`shouldBe` Just (200, ""))
    it "(P4-c ecs control) the message ending 64 bytes inside (g) -> 200" $
      statusOf <$> authEndingAt ChanEcs (65536 - 64 - 16) >>= (`shouldBe` Just (200, ""))
    -- plain: the message ends at the frame's last byte (P4-c not applicable)
    it "(P4-c plain) nothing follows the body: last byte at 65,536 -> 200" $
      statusOf <$> authEndingAt ChanPlain 65536 >>= (`shouldBe` Just (200, ""))
    it "(P4-c plain) last byte at 65,537 -> no byte" $
      authEndingAt ChanPlain 65537 >>= (`shouldSatisfy` noByte)
    -- tls13: through the RECORD's end — plaintext through the frame end plus 22
    -- bytes per record (four 16 KiB records here), less what follows the frame
    it "(P4-c tls13) the record carrying the end ends at 65,536 -> read; at 65,537 -> no frame" $ do
      (a, _, _) <- firstFrameOver (\b -> recordStream b 16384) (65448 - 7) 0
      (b, _, _) <- firstFrameOver (\b' -> recordStream b' 16384) (65449 - 7) 0
      (a, b) `shouldBe` (Just (65448 - 7), Nothing)
    it "(P4-c tls13) a later frame's bytes in that record are not counted" $ do
      (a, _, _) <- firstFrameOver (\b -> recordStream b 16384) (65448 - 7) 30
      (b, _, _) <- firstFrameOver (\b' -> recordStream b' 16384) (65449 - 7) 30
      (a, b) `shouldBe` (Just (65448 - 7), Nothing)

  describe "K-02b-3 (hold): nothing past the transport message carrying the authenticate's last byte is received before it is decided" $ do
    -- one clear message of 65,537 bytes spans five 16 KiB records; the frame ends in
    -- the first (or the third): no record after it may have been received
    it "(K-02b-3 tls13) a 3 KB first frame + 150 KB pipelined in one clear message: one record received, the rest intact" $
      firstFrameOver (\b -> recordStream b 16384) 3000 150000 >>= (`shouldBe` (Just 3000, 1, True))
    it "(K-02b-3 tls13) the first frame ending in the third record: three records received, the rest intact" $
      firstFrameOver (\b -> recordStream b 16384) 40000 150000 >>= (`shouldBe` (Just 40000, 3, True))
    it "(K-02b-3 plain/ecs) over a stream that reads what is asked: exactly the carrying message (65,537 bytes) received" $
      firstFrameOver exactStream 3000 150000 >>= (`shouldBe` (Just 3000, 65537, True))

  describe "K-02b-4 (drain), obligations 4 and 5" $ mapM_ wireRows [ChanEcs, ChanTls13, ChanPlain]
  where
    wireRows chan = describe (show chan) $ do
      it "(K-02b-4) behind a refused authenticate, a frame declaring past the frame bound and 200 KB more: the drain keeps reading until the initiator's CLOSE" $ do
        got <- withSessionOn chan $ \w -> do
          _ <- sendFrameRaw w (frameOf (authFrameOn (chanText chan) helloIdentity (BS.replicate 32 0x01) "a-bad" []))
          refusal <- readFrameW 5000000 w
          close1 <- readFrameW 5000000 w
          _ <- S.sendFrameBytes (wChan w) (frameHeader (maxFrame + 1) <> BS.replicate 200000 0)
          still <- nextAfterQuiet 1500000 w -- still draining: nothing, the transport open
          S.sendCloseMsg (wChan w)
          end <- nextAfterQuiet 5000000 w
          pure (statusOf refusal, show close1, show still, show end)
        got `shouldBe` (Just (401, "authentication_failed"), "GotClose", "GotTimeout", "GotEof")

      it "(O5) an authenticate refused at the receive boundary (not canonical ECF), a valid one pipelined behind it: the refusal, the CLOSE, never a second answer" $ do
        got <- withSessionOn chan $ \w -> do
          let ok = frameOf (authFrameOn (chanText chan) helloIdentity (wBinding w) "a-2" [])
          _ <- S.sendFrameBytes (wChan w) (frameOf (nonCanonicalAuth chan (wBinding w)) <> ok)
          first <- readFrameW 5000000 w
          second <- readFrameW 5000000 w
          S.sendCloseMsg (wChan w) -- ends the drain
          third <- nextAfterQuiet 5000000 w
          pure (statusOf first, show second, show third)
        got `shouldBe` (Just (400, "non_canonical_ecf"), "GotClose", "GotEof")

      -- (f) is 10 s ('authDeadlineMs'); driven on ecs and tls13 only, to bound the suite
      if chan == ChanPlain
        then pure ()
        else it "(O4-f) no authenticate by the (f) deadline (half a frame sent): the session ends with no byte, no CLOSE" $ do
          got <- withSessionOn chan $ \w -> do
            _ <- S.sendFrameBytes (wChan w) (frameHeader 100 <> BS.replicate 10 0)
            nextAfterQuiet 15000000 w
          got `shouldSatisfy` noByte

-- | An authenticate whose bytes decode and are not canonical ECF: its 30-byte pad's
-- length in a 2-byte head where the 1-byte one is canonical.
nonCanonicalAuth :: ChannelKind -> BS.ByteString -> BS.ByteString
nonCanonicalAuth chan h =
  let canon = authFrameOn (chanText chan) helloIdentity h "a-nc" [(VText "pad", VBytes (BS.replicate 30 0))]
      minimal = BS.pack [0x58, 0x1e] <> BS.replicate 30 0
      (pre, rest) = BS.breakSubstring minimal canon
   in if BS.null rest then error "nonCanonicalAuth: head not found" else pre <> BS.pack [0x59, 0x00, 0x1e] <> BS.drop 2 rest
