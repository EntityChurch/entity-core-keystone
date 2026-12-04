{-# LANGUAGE OverloadedStrings #-}

-- | S1 of the M1 session round — the §4.0 session layer (core 0.8.3.26), no
-- protocol on top.
--
-- The known-answer rows replay @shared/test-vectors/session/session-vectors.json@
-- from BOTH roles through this peer's own flight code ('initiatorHandshake',
-- 'responderHandshake') and the C-ABI binding, with the C-ABI's seeded
-- constructor (test-only, renamed @ects_*@). Every other row runs the release
-- path with fresh ephemerals.
module SessionSpec (spec) where

import Control.Concurrent (forkIO)
import Control.Concurrent.MVar
import qualified Crypto.Cipher.ChaChaPoly1305 as CP
import Crypto.Error (throwCryptoError)
import qualified Data.ByteArray as BA
import Data.Bits (shiftR)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC
import Data.IORef
import Data.Word (Word64, Word8)
import Test.Hspec

import EntityCore.Session
import SessionHarness

vectorsPath :: FilePath
vectorsPath = "../shared/test-vectors/session/session-vectors.json"

data V = V
  { vOffer, vIx, vRx, vIseed, vRm :: ByteString
  , vP, vM1, vM2, vHm1, vH, vK1, vK2 :: ByteString
  , rP, rM1, rM2, rHm1, rH, rK1, rK2 :: ByteString
  , vT :: [(String, Word8, ByteString, ByteString)]
  }

loadV :: IO V
loadV = do
  raw <- readFile vectorsPath
  j <- maybe (fail "session-vectors.json did not parse") pure (parseJson raw)
  let i k = jhex ["inputs", k] j
      hs k = jhex ["handshake", k] j
      rk k = jhex ["retry_k1", k] j
      rows = case jget ["transport"] j of
        Just (JA xs) -> [(jstr ["dir"] x, tyOf x, jhex ["body"] x, jhex ["t"] x) | x <- xs]
        _ -> []
      tyOf x = case jget ["type"] x of Just (JN n) -> fromIntegral n; _ -> 0
  pure
    V
      { vOffer = i "offer", vIx = i "initiator_x25519_private", vRx = i "responder_x25519_private"
      , vIseed = i "initiator_mlkem768_seed_d_z", vRm = i "responder_encaps_m"
      , vP = hs "prologue", vM1 = hs "m1", vM2 = hs "m2", vHm1 = hs "h_after_m1", vH = hs "h", vK1 = hs "k1", vK2 = hs "k2"
      , rP = rk "prologue", rM1 = rk "m1", rM2 = rk "m2", rHm1 = rk "h_after_m1", rH = rk "h", rK1 = rk "k1", rK2 = rk "k2"
      , vT = rows
      }

iOps, rOps :: V -> Ops
iOps v = seededOps (vIx v) (vIseed v) BS.empty
rOps v = seededOps (vRx v) BS.empty (vRm v)

-- | Field-by-field replay of one handshake (prologue given), both roles at the
-- C-ABI level: M1, h after M1 (each side), M2, h (each side), k1, k2. Answers the
-- number of fields matched and the two established sessions.
replay :: V -> ByteString -> (ByteString, ByteString, ByteString, ByteString, ByteString, ByteString) -> IO (Int, Sess, Sess)
replay v p (m1W, m2W, hm1W, hW, k1W, k2W) = do
  Just si <- sessNew (iOps v) Initiator p
  Just sr <- sessNew (rOps v) Responder p
  Just m1 <- sessWriteHandshake si
  Just hi1 <- sessHash si
  True <- sessReadHandshake sr m1
  Just hr1 <- sessHash sr
  Just m2 <- sessWriteHandshake sr
  Just hr <- sessHash sr
  True <- sessReadHandshake si m2
  Just hi <- sessHash si
  Just (ik1, ik2) <- splitKeys si
  Just (rk1, rk2) <- splitKeys sr
  let checks =
        [ m1 == m1W, hi1 == hm1W, hr1 == hm1W, m2 == m2W, hi == hW, hr == hW
        , ik1 == k1W, rk1 == k1W, ik2 == k2W, rk2 == k2W
        ]
  pure (length (filter id checks), si, sr)

-- | A transport message sealed by hand with ChaCha20-Poly1305 (Noise nonce: four
-- zero bytes then the 64-bit little-endian count), for the inputs the C-ABI will
-- not seal: an unknown type, a CLOSE with a body.
rawSeal :: ByteString -> Word64 -> ByteString -> ByteString
rawSeal key n pt =
  let nonce = throwCryptoError (CP.nonce12 (BS.replicate 4 0 <> BS.pack [fromIntegral (n `shiftR` (8 * k)) | k <- [0 .. 7]]))
      st0 = throwCryptoError (CP.initialize key nonce)
      st1 = CP.finalizeAAD st0
      (ct, st2) = CP.encrypt pt st1
      tag = BA.convert (CP.finalize st2) :: ByteString
      c = ct <> tag
   in BS.pack [fromIntegral (BS.length c `shiftR` 8), fromIntegral (BS.length c)] <> c

-- | Run both sides of a release handshake over in-memory pipes. Answers each side's
-- result and the pipes (i→r, r→i).
handshakePair :: [ByteString] -> IO (Either String (Sess, ByteString), Either String (Sess, ByteString), Pipe, Pipe)
handshakePair names = do
  i2r <- newPipe
  r2i <- newPipe
  rv <- newEmptyMVar
  _ <- forkIO (responderHandshake releaseOps (pipePair i2r r2i) >>= putMVar rv)
  ir <- initiatorHandshake releaseOps names (pipePair r2i i2r)
  rr <- takeMVar rv
  pure (ir, rr, i2r, r2i)

-- | Feed the responder exactly @bytes@ (then end the stream); answer its result and
-- every byte it wrote.
responderOn :: ByteString -> IO (Either String (Sess, ByteString), ByteString)
responderOn bytes = do
  i2r <- newPipe
  r2i <- newPipe
  stSend (pipePair r2i i2r) bytes
  closePipe i2r
  r <- responderHandshake releaseOps (pipePair i2r r2i)
  out <- drained r2i
  pure (r, out)

-- | A valid flight 1 under the one suite, fresh ephemerals.
flight1 :: IO ByteString
flight1 = do
  let offer = maybe "" id (encodeOffer [suiteName])
  Just s <- sessNew releaseOps Initiator (prologuePrefix <> offer)
  Just m1 <- sessWriteHandshake s
  pure (offer <> len16 (BS.length m1) <> m1)

len16 :: Int -> ByteString
len16 n = BS.pack [fromIntegral (n `shiftR` 8), fromIntegral n]

offerRaw :: Word8 -> [ByteString] -> ByteString
offerRaw n names = "ECS\x01" <> BS.singleton n <> BS.concat [BS.singleton (fromIntegral (BS.length nm)) <> nm | nm <- names]

-- | A fake responder: read the initiator's flight 1, then answer @reply@ (and, if
-- the initiator retries, @reply2@). Answers the initiator's result.
initiatorAgainst :: [ByteString] -> ByteString -> Maybe ByteString -> IO (Either String (Sess, ByteString), ByteString)
initiatorAgainst names reply reply2 = do
  i2r <- newPipe
  r2i <- newPipe
  let rs = pipePair i2r r2i
  done <- newEmptyMVar
  _ <- forkIO $ do
    _ <- stRecv rs (BS.length (maybe "" id (encodeOffer names)) + 2 + m1Len)
    stSend rs reply
    case reply2 of
      Just r2 -> do
        _ <- stRecv rs (2 + m1Len)
        stSend rs r2
      Nothing -> pure ()
    closePipe r2i
    putMVar done ()
  r <- initiatorHandshake releaseOps names (pipePair r2i i2r)
  takeMVar done
  sent <- drained i2r
  pure (r, sent)

isLeft' :: Either a b -> Bool
isLeft' = either (const True) (const False)

spec :: Spec
spec = describe "S1: the session layer (§4.0, 0.8.3.26)" $ do
  v <- runIO loadV

  describe "known answers (session-vectors.json), both roles" $ do
    it "inputs: the offer is this peer's own encoding of the one suite; P = prefix ‖ offer" $ do
      encodeOffer [suiteName] `shouldBe` Just (vOffer v)
      prologuePrefix <> vOffer v `shouldBe` vP v

    it "handshake: M1, h_after_m1 (both ends), M2, h (both ends), k1, k2 — 10/10 byte for byte" $ do
      (n, _, _) <- replay v (vP v) (vM1 v, vM2 v, vHm1 v, vH v, vK1 v, vK2 v)
      n `shouldBe` 10
      BS.length (vM1 v) `shouldBe` m1Len
      BS.length (vM2 v) `shouldBe` m2Len

    it "retry_k1: the prologue P ‖ 0x01, M1, h_after_m1, M2, h, k1, k2 — 11/11" $ do
      rP v `shouldBe` vP v <> "\x01"
      (n, _, _) <- replay v (rP v) (rM1 v, rM2 v, rHm1 v, rH v, rK1 v, rK2 v)
      n `shouldBe` 10

    it "the initiator's flight code sends offer ‖ len16(M1) ‖ M1 and completes on 0x00 ‖ M2 to h" $ do
      i2r <- newPipe
      r2i <- newPipe
      let rs = pipePair i2r r2i
      stSend rs (BS.singleton 0x00 <> len16 m2Len <> vM2 v)
      r <- initiatorHandshake (iOps v) [suiteName] (pipePair r2i i2r)
      sent <- drained i2r
      sent `shouldBe` vOffer v <> len16 m1Len <> vM1 v
      fmap snd r `shouldBe` Right (vH v)

    it "the responder's flight code takes offer ‖ M1 and sends 0x00 ‖ len16(M2) ‖ M2 to h" $ do
      i2r <- newPipe
      r2i <- newPipe
      stSend (pipePair r2i i2r) (vOffer v <> len16 m1Len <> vM1 v)
      r <- responderHandshake (rOps v) (pipePair i2r r2i)
      out <- drained r2i
      out `shouldBe` BS.singleton 0x00 <> len16 m2Len <> vM2 v
      fmap snd r `shouldBe` Right (vH v)

    it "transport: all seven rows sealed by their sender and opened by the other end, byte for byte" $ do
      (_, si, sr) <- replay v (vP v) (vM1 v, vM2 v, vHm1 v, vH v, vK1 v, vK2 v)
      results <- mapM
        ( \(dir, ty, body, t) -> do
            let (snd', rcv) = if dir == "i2r" then (si, sr) else (sr, si)
            sealed <- sessSeal snd' ty body
            opened <- sessOpen rcv (BS.drop 2 t)
            pure (sealed == Just t && opened == Just (ty, body))
        )
        (vT v)
      length (vT v) `shouldBe` 7
      results `shouldBe` replicate 7 True

  describe "flights (release path, fresh ephemerals)" $ do
    it "a full exchange: both ends hold the same binding h; M1 is 1,216 and M2 1,152 bytes" $ do
      (ir, rr, i2r, r2i) <- handshakePair [suiteName]
      fmap snd ir `shouldBe` fmap snd rr
      isLeft' ir `shouldBe` False
      a <- drained i2r
      b <- drained r2i
      BS.length a `shouldBe` BS.length (vOffer v) + 2 + 1216
      BS.length b `shouldBe` 1 + 2 + 1152

    it "ephemerals are fresh per handshake: two M1s differ" $ do
      a <- flight1
      b <- flight1
      a `shouldNotBe` b

    it "under an unsupported offer[0] the responder skips M1 by len16 and retries with k; both end at one h" $ do
      (ir, rr, _, r2i) <- handshakePair ["Noise_XX_unknown", suiteName]
      isLeft' rr `shouldBe` False
      fmap snd ir `shouldBe` fmap snd rr
      out <- drained r2i
      BS.take 1 out `shouldBe` "\x01"

    it "no offered suite is supported: the responder answers 0xFF and nothing else" $ do
      (r, out) <- responderOn (offerRaw 1 ["Noise_XX_unknown"] <> len16 3 <> "abc")
      isLeft' r `shouldBe` True
      out `shouldBe` "\xff"

    describe "a malformed flight 1 is closed with no byte" $ do
      let noByte bytes = do
            (r, out) <- responderOn bytes
            isLeft' r `shouldBe` True
            out `shouldBe` ""
      it "wrong prefix" $ flight1 >>= \f -> noByte ("ECT" <> BS.drop 3 f)
      it "wrong version byte" $ flight1 >>= \f -> noByte ("ECS\x02" <> BS.drop 4 f)
      it "n = 0" $ noByte (offerRaw 0 [] <> len16 m1Len)
      it "n = 17" $ noByte (offerRaw 17 (map (\k -> BC.pack ("suite-" ++ show k)) [1 .. 17 :: Int]))
      it "a name of length 0" $ noByte (offerRaw 1 [""] <> len16 m1Len)
      it "a name of length 65" $ noByte (offerRaw 1 [BS.replicate 65 0x41])
      it "a name byte outside 0x21-0x7E (a space)" $ noByte (offerRaw 1 ["Noise NN"])
      it "a duplicate name" $ noByte (offerRaw 2 [suiteName, suiteName])
      it "a truncated offer" $ noByte (BS.take 20 (offerRaw 1 [suiteName]))
      it "an M1 of the wrong length under the supported offer[0]" $ do
        f <- flight1
        let offer = BS.take (BS.length f - 2 - m1Len) f
        noByte (offer <> len16 (m1Len - 1) <> BS.replicate (m1Len - 1) 7)
      it "an M1 whose ML-KEM encapsulation key fails FIPS 203 §7.2's check" $ do
        f <- flight1
        let cut = BS.length f - m1Len
            m1 = BS.drop cut f
            bad = BS.take 32 m1 <> "\xff\xff\xff" <> BS.drop 35 m1
        noByte (BS.take cut f <> bad)

    describe "the initiator aborts" $ do
      it "on a k it did not offer (one suite offered, retry 0x01)" $ do
        (r, _) <- initiatorAgainst [suiteName] "\x01" Nothing
        isLeft' r `shouldBe` True
      it "on a second retry" $ do
        (r, sent) <- initiatorAgainst ["Noise_XX_unknown", suiteName] "\x01" (Just "\x01")
        isLeft' r `shouldBe` True
        -- never narrowed: the first flight carries the whole offer, the retry only M1'
        let offer = maybe "" id (encodeOffer ["Noise_XX_unknown", suiteName])
        BS.take (BS.length offer) sent `shouldBe` offer
        BS.length sent `shouldBe` BS.length offer + 2 + m1Len + 2 + m1Len
      it "on 0xFF" $ do
        (r, _) <- initiatorAgainst [suiteName] "\xff" Nothing
        isLeft' r `shouldBe` True
      it "on any other byte" $ do
        (r, _) <- initiatorAgainst [suiteName] "\x10" Nothing
        isLeft' r `shouldBe` True
      it "on an M2 of the wrong length" $ do
        (r, _) <- initiatorAgainst [suiteName] (BS.singleton 0 <> len16 (m2Len + 1) <> BS.replicate (m2Len + 1) 0) Nothing
        isLeft' r `shouldBe` True
      it "on any tampered byte of M2 (processes all of M2)" $ do
        i2r <- newPipe
        r2i <- newPipe
        let rs = pipePair i2r r2i
        stSend rs (BS.singleton 0x00 <> len16 m2Len <> BS.take (m2Len - 1) (vM2 v) <> BS.singleton (BS.last (vM2 v) + 1))
        r <- initiatorHandshake (iOps v) [suiteName] (pipePair r2i i2r)
        isLeft' r `shouldBe` True

  describe "transport messages (§4.0)" $ do
    let established = do
          (_, si, sr) <- replay v (vP v) (vM1 v, vM2 v, vHm1 v, vH v, vK1 v, vK2 v)
          pure (si, sr)
        -- a channel at the responder fed with the given raw messages, then ended
        chanFed sr raw = do
          i2r <- newPipe
          r2i <- newPipe
          stSend (pipePair r2i i2r) raw
          closePipe i2r
          newChannel sr (pipePair i2r r2i)
    it "a DATA message with an empty body is well-formed (17-byte ciphertext)" $ do
      (si, sr) <- established
      Just t <- sessSeal si msgData ""
      BS.length t `shouldBe` 2 + 17
      sessOpen sr (BS.drop 2 t) `shouldReturn` Just (msgData, "")
    it "a ciphertext under 17 bytes ends the session" $ do
      (_, sr) <- established
      ch <- chanFed sr (len16 16 <> BS.replicate 16 0)
      r <- readPlain ch True 4
      isBroken r `shouldBe` True
    it "a failed tag ends the session, and nothing opens after it" $ do
      (si, sr) <- established
      Just t <- sessSeal si msgData "abc"
      sessOpen sr (BS.drop 2 (BS.init t <> BS.singleton (BS.last t + 1))) `shouldReturn` Nothing
      Just t2 <- sessSeal si msgData "abc"
      sessOpen sr (BS.drop 2 t2) `shouldReturn` Nothing
    it "an unknown type ends the session" $ do
      (_, sr) <- established
      sessOpen sr (BS.drop 2 (rawSeal (vK1 v) 0 "\x03hi")) `shouldReturn` Nothing
    it "a CLOSE with a body ends the session" $ do
      (_, sr) <- established
      sessOpen sr (BS.drop 2 (rawSeal (vK1 v) 0 "\x02x")) `shouldReturn` Nothing
    it "anything after CLOSE in that direction ends the session" $ do
      (si, sr) <- established
      Just c <- sessSeal si msgClose ""
      sessOpen sr (BS.drop 2 c) `shouldReturn` Just (msgClose, "")
      sessOpen sr (BS.drop 2 (rawSeal (vK1 v) 1 "\x01x")) `shouldReturn` Nothing
    it "the nonce is per direction: i2r and r2i both start at 0" $ do
      (si, sr) <- established
      Just a <- sessSeal si msgData "a"
      Just b <- sessSeal sr msgData "a"
      a `shouldBe` rawSeal (vK1 v) 0 "\x01\&a"
      b `shouldBe` rawSeal (vK2 v) 0 "\x01\&a"
    it "a frame larger than one message spans DATA messages and reassembles" $ do
      (si, sr) <- established
      i2r <- newPipe
      r2i <- newPipe
      chI <- newChannel si (pipePair r2i i2r)
      let frame = BS.pack (take 70000 (cycle [0 .. 255]))
      sendFrameBytes chI frame `shouldReturn` True
      chR <- newChannel sr (pipePair i2r r2i)
      r <- readPlain chR True (BS.length frame)
      plainBytes r `shouldBe` Just frame
    it "a CLOSE on a frame boundary is the other end's close; inside a frame it ends the session" $ do
      (si, sr) <- established
      Just c <- sessSeal si msgClose ""
      ch <- chanFed sr c
      r <- readPlain ch True 4
      isClosed r `shouldBe` True
      (si2, sr2) <- established
      Just d <- sessSeal si2 msgData "ab"
      Just c2 <- sessSeal si2 msgClose ""
      ch2 <- chanFed sr2 (d <> c2)
      r2 <- readPlain ch2 True 4
      isBroken r2 `shouldBe` True
    it "a transport that ends without CLOSE is truncated" $ do
      (_, sr) <- established
      ch <- chanFed sr ""
      r <- readPlain ch True 4
      isEnded r `shouldBe` True
    it "after this side's CLOSE nothing more is sealed" $ do
      (si, _) <- established
      i2r <- newPipe
      r2i <- newPipe
      ch <- newChannel si (pipePair r2i i2r)
      sendCloseMsg ch
      sendFrameBytes ch "abcd" `shouldReturn` False
      closeSent ch `shouldReturn` True
    it "the (g) byte budget reads as an ended stream once spent" $ do
      i2r <- newPipe
      r2i <- newPipe
      budget <- newIORef 10
      stSend (pipePair r2i i2r) (BS.replicate 20 1)
      let st = limitStream budget (pipePair i2r r2i)
      stRecv st 8 `shouldReturn` Just (BS.replicate 8 1)
      stRecv st 8 `shouldReturn` Nothing
  where
    isBroken r = case r of PlainBroken -> True; _ -> False
    isClosed r = case r of PlainClosed -> True; _ -> False
    isEnded r = case r of PlainEnded -> True; _ -> False
    plainBytes r = case r of PlainOk b -> Just b; _ -> Nothing
