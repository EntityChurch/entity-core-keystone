{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

-- | The channel bindings' exchanges and the transport messages: the @ecs@ binding
-- (@ENTITY-CHANNEL-ECS.md@ 1.0, the floor; core §4.0a registers it), whose key
-- exchange is the bulk of this module, and the @plain@ binding's opening
-- (@ENTITY-CHANNEL-PLAIN.md@ §2), which carries the same transport messages
-- (core §4.0) in the clear and is only ever chosen by address. Until the
-- 0.8.3.27 fold the ecs exchange was core 0.8.3.26 §4.0 itself.
--
-- The suite is @Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256@. Its primitives and
-- the Noise state machine are the codec C-ABI's session
-- (@ffi-generator/c-abi/spec/entitycore_session_draft.h@), compiled into this
-- package from the C implementation's source (@cbits/ec_session.c@) and bound
-- here. This module owns what the C-ABI does not: the flights (the offer, the
-- retry byte, @0xFF@, the exact lengths and the malformed-flight-1 rules), and the
-- transport-message stream (@len16 ‖ ciphertext@, @DATA@ / @CLOSE@, the §1.6
-- frame stream carried in @DATA@ bodies).
--
-- Every function that can see a malformed byte answers a failure and SENDS
-- NOTHING: core §4.0 "ends the session with no byte sent". The
-- caller closes the transport.
module EntityCore.Session
  ( -- * the C-ABI binding
    CSession
  , Ops (..)
  , releaseOps
  , Role (..)
  , Sess
  , sessNew
  , sessWriteHandshake
  , sessReadHandshake
  , sessHash
  , sessSeal
  , sessOpen
  , withSessPtr
    -- * constants (§4.0)
  , suiteName
  , m1Len
  , m2Len
  , minCt
  , maxCt
  , maxBody
  , msgData
  , msgClose
  , prologuePrefix
    -- * the offer
  , encodeOffer
    -- * a byte stream
  , Stream (..)
  , limitStream
    -- * flights
  , initiatorHandshake
  , responderHandshake
    -- * transport messages
  , Channel
  , newChannel
  , newClearChannel
  , chanSess
  , Msg (..)
  , recvMsg
  , PlainRead (..)
  , readPlain
  , pullMsg
  , pullUnit
  , plainPeek
  , plainHeld
  , plainDiscard
  , sendFrameBytes
  , sendCloseMsg
  , closeSent
    -- * the @plain@ binding (spike: channel proposal DRAFT 3 §4.4)
  , plainLabel
  , plainBindingValue
  , plainInitiator
  , plainResponder
  ) where

import Control.Concurrent.MVar
import Crypto.Hash (Digest, SHA256, hash)
import Crypto.Random (getRandomBytes)
import qualified Data.ByteArray as BA
import Control.Exception (SomeException, try)
import Control.Monad (foldM)
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Internal as BSI
import qualified Data.ByteString.Unsafe as BSU
import Data.IORef
import Data.List (elemIndex)
import Data.Word (Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.ForeignPtr
import Foreign.Marshal.Alloc (alloca)
import Foreign.Ptr
import Foreign.Storable (peek)

-- ── the C-ABI binding ────────────────────────────────────────────────────────

-- | The opaque @ec_session_t@.
data CSession

foreign import ccall unsafe "ec_session_new"
  c_new :: CInt -> Ptr Word8 -> CSize -> Ptr (Ptr CSession) -> IO CInt
foreign import ccall unsafe "&ec_session_free"
  c_free :: FunPtr (Ptr CSession -> IO ())
foreign import ccall unsafe "ec_session_write_handshake"
  c_write :: Ptr CSession -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt
foreign import ccall unsafe "ec_session_read_handshake"
  c_read :: Ptr CSession -> Ptr Word8 -> CSize -> IO CInt
foreign import ccall unsafe "ec_session_handshake_hash"
  c_hash :: Ptr CSession -> Ptr Word8 -> IO CInt
foreign import ccall unsafe "ec_session_seal"
  c_seal :: Ptr CSession -> Word8 -> Ptr Word8 -> CSize -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt
foreign import ccall unsafe "ec_session_open"
  c_open :: Ptr CSession -> Ptr Word8 -> CSize -> Ptr Word8 -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt

-- | The session operations, as a record so that a test can supply the C-ABI's
-- SEEDED constructor (@EC_TEST_SEEDS@, compiled only into the test suite under
-- renamed symbols) and drive this module's flights with it. The peer only ever
-- uses 'releaseOps', whose constructor draws every ephemeral from the CSPRNG.
data Ops = Ops
  { opNew :: CInt -> Ptr Word8 -> CSize -> Ptr (Ptr CSession) -> IO CInt
  , opFree :: FunPtr (Ptr CSession -> IO ())
  , opWrite :: Ptr CSession -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt
  , opRead :: Ptr CSession -> Ptr Word8 -> CSize -> IO CInt
  , opHash :: Ptr CSession -> Ptr Word8 -> IO CInt
  , opSeal :: Ptr CSession -> Word8 -> Ptr Word8 -> CSize -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt
  , opOpen :: Ptr CSession -> Ptr Word8 -> CSize -> Ptr Word8 -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt
  }

-- | Fresh X25519 and ML-KEM-768 key pairs on every 'sessNew' (ECS §2: "every
-- handshake generates fresh X25519 and ML-KEM key pairs, never cached or reused").
releaseOps :: Ops
releaseOps = Ops c_new c_free c_write c_read c_hash c_seal c_open

data Role = Initiator | Responder deriving (Eq, Show)

-- | One session. Every call into the C state is serialized by 'sLock': the reader
-- opens while a writer seals, and a failure wipes the whole state.
data Sess = Sess
  { sOps :: Ops
  , sPtr :: ForeignPtr CSession
  , sLock :: MVar ()
  }

withSessPtr :: Sess -> (Ptr CSession -> IO a) -> IO a
withSessPtr s f = withMVar (sLock s) $ \_ -> withForeignPtr (sPtr s) f

roleCode :: Role -> CInt
roleCode Initiator = 1
roleCode Responder = 2

sessNew :: Ops -> Role -> ByteString -> IO (Maybe Sess)
sessNew ops role prologue =
  BSU.unsafeUseAsCStringLen prologue $ \(pp, plen) ->
    alloca $ \out -> do
      rc <- opNew ops (roleCode role) (castPtr pp) (fromIntegral plen) out
      if rc /= 0
        then pure Nothing
        else do
          raw <- peek out
          fp <- newForeignPtr (opFree ops) raw
          lock <- newMVar ()
          pure (Just (Sess ops fp lock))

-- | The handshake message this side writes next (M1 or M2).
sessWriteHandshake :: Sess -> IO (Maybe ByteString)
sessWriteHandshake s = withSessPtr s $ \p ->
  alloca $ \outLen -> do
    (bs, rc) <- createWith 2048 $ \buf -> do
      rc <- opWrite (sOps s) p buf 2048 outLen
      n <- peek outLen
      pure (if rc == 0 then fromIntegral n else 0, rc)
    pure (if rc == 0 then Just bs else Nothing)

sessReadHandshake :: Sess -> ByteString -> IO Bool
sessReadHandshake s msg = withSessPtr s $ \p ->
  BSU.unsafeUseAsCStringLen msg $ \(mp, ml) ->
    (== 0) <$> opRead (sOps s) p (castPtr mp) (fromIntegral ml)

-- | The handshake hash: the session's binding @h@ once established.
sessHash :: Sess -> IO (Maybe ByteString)
sessHash s = withSessPtr s $ \p -> do
  (bs, rc) <- createWith 32 $ \buf -> do
    rc <- opHash (sOps s) p buf
    pure (32, rc)
  pure (if rc == 0 then Just bs else Nothing)

-- | Seal one transport message: @len16 ‖ ciphertext@. 'Nothing' when the C state
-- refuses (dead session, CLOSE already sent, nonce @2⁶⁴ − 1@).
sessSeal :: Sess -> Word8 -> ByteString -> IO (Maybe ByteString)
sessSeal s ty body
  | BS.length body > maxBody = pure Nothing
  | otherwise = withSessPtr s $ \p ->
      BSU.unsafeUseAsCStringLen body $ \(bp, bl) ->
        alloca $ \outLen -> do
          let cap = 2 + 1 + bl + 16
          (bs, rc) <- createWith cap $ \buf -> do
            rc <- opSeal (sOps s) p ty (castPtr bp) (fromIntegral bl) buf (fromIntegral cap) outLen
            n <- peek outLen
            pure (if rc == 0 then fromIntegral n else 0, rc)
          pure (if rc == 0 then Just bs else Nothing)

-- | Open one transport message (the ciphertext without its @len16@). 'Nothing' is
-- §4.0's malformed message — a failed tag, an unknown type, a CLOSE with a body,
-- anything after CLOSE in that direction, the nonce exhausted — and the session
-- is dead.
sessOpen :: Sess -> ByteString -> IO (Maybe (Word8, ByteString))
sessOpen s ct = withSessPtr s $ \p ->
  BSU.unsafeUseAsCStringLen ct $ \(cp, cl) ->
    alloca $ \tyP ->
      alloca $ \lenP -> do
        (bs, rc) <- createWith maxCt $ \buf -> do
          rc <- opOpen (sOps s) p (castPtr cp) (fromIntegral cl) tyP buf (fromIntegral maxCt) lenP
          n <- peek lenP
          pure (if rc == 0 then fromIntegral n else 0, rc)
        if rc /= 0
          then pure Nothing
          else do
            ty <- peek tyP
            pure (Just (ty, bs))

-- | Allocate @cap@ bytes, let @f@ fill a prefix and say how long, and return it
-- with @f@'s extra result.
createWith :: Int -> (Ptr Word8 -> IO (Int, a)) -> IO (ByteString, a)
createWith cap f = do
  fp <- BSI.mallocByteString cap
  (n, a) <- withForeignPtr fp f
  pure (BS.copy (BSI.fromForeignPtr fp 0 n), a)

-- ── constants (ENTITY-CHANNEL-ECS.md §2, §3) ──────────────────────────────────

-- | The one suite every peer MUST offer and support; the protocol name is these
-- 44 ASCII bytes.
suiteName :: ByteString
suiteName = "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"

m1Len, m2Len, minCt, maxCt, maxBody :: Int
m1Len = 1216
m2Len = 1152
minCt = 17
maxCt = 65535

-- | The largest body one transport message carries: @65,535 − 1 (type) − 16 (tag)@.
maxBody = maxCt - minCt

msgData, msgClose :: Word8
msgData = 0x01
msgClose = 0x02

-- | @P = "entity-core-session/1" ‖ offer@; after a retry @P ‖ k@.
prologuePrefix :: ByteString
prologuePrefix = "entity-core-session/1"

-- ── the offer ────────────────────────────────────────────────────────────────

-- | @"ECS" 0x01 ‖ n ‖ n × (len ‖ name)@. The names are this peer's own
-- configuration, never input; 'Nothing' for an offer ECS §2 calls malformed.
encodeOffer :: [ByteString] -> Maybe ByteString
encodeOffer names
  | null names || length names > 16 = Nothing
  | any (not . nameOk) names = Nothing
  | hasDup names = Nothing
  | otherwise = Just (BS.concat ("ECS\x01" : BS.singleton (fromIntegral (length names)) : concatMap one names))
  where
    one nm = [BS.singleton (fromIntegral (BS.length nm)), nm]

nameOk :: ByteString -> Bool
nameOk nm = BS.length nm >= 1 && BS.length nm <= 64 && BS.all (\b -> b >= 0x21 && b <= 0x7e) nm

hasDup :: [ByteString] -> Bool
hasDup [] = False
hasDup (x : xs) = x `elem` xs || hasDup xs

len16 :: Int -> ByteString
len16 n = BS.pack [fromIntegral (n `shiftR` 8), fromIntegral (n .&. 0xff)]

unLen16 :: ByteString -> Int
unLen16 b = (fromIntegral (BS.index b 0) `shiftL` 8) .|. fromIntegral (BS.index b 1)

-- ── a byte stream ────────────────────────────────────────────────────────────

-- | An ordered, reliable byte stream (§4.0). 'stRecv' answers exactly @n@ bytes or
-- 'Nothing' when the stream ended first; 'stSend' writes all of its argument;
-- 'stHeld' is how many bytes it has received from beneath and not yet handed out
-- (a stream inside TLS holds the rest of a record; a socket holds nothing).
-- 'stRecvSome', where the stream receives from beneath in UNITS that are
-- themselves the binding's transport message for §4.10(g) (@tls13@: a TLS record),
-- answers up to @n@ bytes, at least one: from what it holds, or else by receiving
-- exactly ONE more unit — never more ('Nothing' when the stream ended first). A
-- stream that reads exactly what is asked (a socket) has none.
data Stream = Stream
  { stRecv :: Int -> IO (Maybe ByteString)
  , stSend :: ByteString -> IO ()
  , stHeld :: IO Int
  , stRecvSome :: Maybe (Int -> IO (Maybe ByteString))
  }

-- | §4.10(g): a bound on the bytes received before establishment. Past it the
-- stream reads as ended, so the session closes with no byte. The budget is a
-- shared cell so the owner can lift it (set it to 'maxBound') once established —
-- or, for the session's first frame, once the binding's exchange is done: P4
-- (PROPOSAL-POST-0.8.3.42-A DRAFT 3) counts (g) to the END of the first
-- authenticate frame, which lies inside a transport message, so the frame is
-- judged by the responder ('EntityCore.Transport'), never by a cut mid-message.
limitStream :: IORef Int -> Stream -> Stream
limitStream budget st = st {stRecv = recv}
  where
    recv n = do
      left <- atomicModifyIORef' budget (\b -> (b - n, b - n))
      if left < 0 then pure Nothing else stRecv st n

recvByte :: Stream -> IO (Maybe Word8)
recvByte st = fmap BS.head <$> stRecv st 1

-- ── flights (ENTITY-CHANNEL-ECS.md §2) ────────────────────────────────────────

-- | The initiator's side. Sends @offer ‖ len16(M1) ‖ M1@ under @names !! 0@, then
-- takes flight 2: @0x00 ‖ len16(M2) ‖ M2@ completes; a retry @k@ is honoured ONCE,
-- under @names !! k@ with fresh ephemerals and the prologue @P ‖ k@; a second
-- retry, a @k@ not offered, @0xFF@ and any other byte abort. The offer is never
-- narrowed or reordered. Answers the session and its binding @h@.
initiatorHandshake :: Ops -> [ByteString] -> Stream -> IO (Either String (Sess, ByteString))
initiatorHandshake ops names st = case encodeOffer names of
  Nothing -> pure (Left "offer: malformed")
  Just offer -> do
    let p = prologuePrefix <> offer
    ms <- sessNew ops Initiator p
    case ms of
      Nothing -> pure (Left "session: new")
      Just s -> do
        mm1 <- sessWriteHandshake s
        case mm1 of
          Nothing -> pure (Left "session: M1")
          Just m1 -> do
            stSend st (offer <> len16 (BS.length m1) <> m1)
            b <- recvByte st
            case b of
              Just 0x00 -> finish s
              Just k
                | k >= 0x01 && k <= 0x0f ->
                    if fromIntegral k >= length names || names !! fromIntegral k /= suiteName
                      then pure (Left "flight 2: a retry k this initiator did not offer")
                      else retry (p <> BS.singleton k)
              Just 0xff -> pure (Left "flight 2: no offered suite is supported")
              Just _ -> pure (Left "flight 2: an unknown first byte")
              Nothing -> pure (Left "flight 2: the stream ended")
  where
    retry p' = do
      ms <- sessNew ops Initiator p'
      case ms of
        Nothing -> pure (Left "session: new")
        Just s -> do
          mm1 <- sessWriteHandshake s
          case mm1 of
            Nothing -> pure (Left "session: M1'")
            Just m1 -> do
              stSend st (len16 (BS.length m1) <> m1)
              b <- recvByte st
              case b of
                Just 0x00 -> finish s
                Just _ -> pure (Left "flight 2': a second retry or another byte")
                Nothing -> pure (Left "flight 2': the stream ended")
    finish s = do
      ml <- stRecv st 2
      case ml of
        Just lb
          | unLen16 lb == m2Len -> do
              mm2 <- stRecv st m2Len
              case mm2 of
                Nothing -> pure (Left "M2: the stream ended")
                Just m2 -> do
                  okR <- sessReadHandshake s m2
                  mh <- if okR then sessHash s else pure Nothing
                  pure (maybe (Left "M2: refused") (\h -> Right (s, h)) mh)
          | otherwise -> pure (Left "M2: wrong length")
        Nothing -> pure (Left "M2: the stream ended")

-- | The responder's side. Reads flight 1 and closes with no byte on any malformed
-- one (wrong prefix, @n@ outside 1–16, a name of length 0 or over 64 or with a byte
-- outside @0x21@–@0x7E@, a duplicate name, a truncated offer, an @M1@ of the wrong
-- length under the supported @offer[0]@). Under an unsupported @offer[0]@ it skips
-- @M1@ by its @len16@ and answers the retry byte @k@ of the first offered suite it
-- supports, or @0xFF@. On success it has SENT @0x00 ‖ len16(M2) ‖ M2@ and answers
-- the session (established) and its binding @h@; the first transport message is
-- the caller's.
responderHandshake :: Ops -> Stream -> IO (Either String (Sess, ByteString))
responderHandshake ops st = do
  mo <- readOffer
  case mo of
    Left e -> pure (Left e)
    Right (offer, names) -> do
      let p = prologuePrefix <> offer
      ml <- stRecv st 2
      case ml of
        Nothing -> pure (Left "flight 1: truncated before len16(M1)")
        Just lb
          | take 1 names == [suiteName] -> respond p (unLen16 lb)
          | otherwise -> do
              -- skip M1 by its len16 (an unsupported suite's message)
              skipped <- stRecv st (unLen16 lb)
              case skipped of
                Nothing -> pure (Left "flight 1: truncated M1")
                Just _ -> case elemIndex suiteName names of
                  Just k -> do
                    let kb = BS.singleton (fromIntegral k)
                    stSend st kb
                    ml' <- stRecv st 2
                    case ml' of
                      Nothing -> pure (Left "flight 1': truncated")
                      Just lb' -> respond (p <> kb) (unLen16 lb')
                  Nothing -> do
                    stSend st (BS.singleton 0xff)
                    pure (Left "flight 1: no offered suite is supported (0xFF sent)")
  where
    readOffer = do
      hdr <- stRecv st 4
      case hdr of
        Just "ECS\x01" -> do
          mn <- recvByte st
          case mn of
            Just n | n >= 1 && n <= 16 -> do
              r <- foldM step (Right []) [1 .. n]
              pure $ case r of
                Left e -> Left e
                Right rev ->
                  let names = reverse rev
                   in Right ("ECS\x01" <> BS.singleton n <> BS.concat (concatMap (\nm -> [len16Byte nm, nm]) names), names)
            Just _ -> pure (Left "offer: n outside 1-16")
            Nothing -> pure (Left "offer: truncated")
        Just _ -> pure (Left "offer: not this protocol")
        Nothing -> pure (Left "offer: truncated")
    len16Byte nm = BS.singleton (fromIntegral (BS.length nm))
    step (Left e) _ = pure (Left e)
    step (Right acc) _ = do
      ml <- recvByte st
      case ml of
        Just l | l >= 1 && l <= 64 -> do
          mnm <- stRecv st (fromIntegral l)
          pure $ case mnm of
            Nothing -> Left "offer: truncated name"
            Just nm
              | not (nameOk nm) -> Left "offer: a name byte outside 0x21-0x7E"
              | nm `elem` acc -> Left "offer: a duplicate name"
              | otherwise -> Right (nm : acc)
        Just _ -> pure (Left "offer: a name of length 0 or over 64")
        Nothing -> pure (Left "offer: truncated")
    respond p l
      | l /= m1Len = pure (Left "M1: wrong length")
      | otherwise = do
          mm1 <- stRecv st m1Len
          case mm1 of
            Nothing -> pure (Left "M1: truncated")
            Just m1 -> do
              ms <- sessNew ops Responder p
              case ms of
                Nothing -> pure (Left "session: new")
                Just s -> do
                  okR <- sessReadHandshake s m1
                  if not okR
                    then pure (Left "M1: refused (encapsulation-key check or other)")
                    else do
                      mm2 <- sessWriteHandshake s
                      mh <- sessHash s
                      case (mm2, mh) of
                        (Just m2, Just h) -> do
                          stSend st (BS.singleton 0x00 <> len16 (BS.length m2) <> m2)
                          pure (Right (s, h))
                        _ -> pure (Left "M2: could not be written")

-- ── transport messages ───────────────────────────────────────────────────────

-- | What carries the transport messages. @ecs@: each one sealed by the session
-- (@len16 ‖ ciphertext@). A binding whose secure channel lies BELOW the byte
-- stream (@tls13@, spike): each one in the clear, @len16 ‖ type ‖ body@ — the
-- same messages, the same malformed rules, encrypted by the channel instead.
data Carrier
  = CarrierSess Sess
  | -- | the clear carrier; True once the other end's CLOSE was received (§4.0:
    -- anything after it in that direction is malformed — the C state enforces
    -- this for @ecs@)
    CarrierClear (IORef Bool)

-- | A session's transport: the established binding over its byte stream. Writes
-- are serialized by 'cWrite' — encrypt-and-write is one step under one lock, in
-- nonce order (§6.11 (a′)) — and the reader alone owns 'cBuf', the plaintext of
-- the §1.6 frame stream received but not yet consumed.
data Channel = Channel
  { cCarrier :: Carrier
  , cStream :: Stream
  , cWrite :: MVar Bool -- ^ True once this side's CLOSE is sent
  , cBuf :: IORef ByteString
  , cPartial :: IORef Int
    -- ^ in the clear, the body bytes of the DATA message 'pullUnit' began and has
    -- not finished taking ('recvMsg' finishes it first); always 0 under @ecs@
  }

-- | An @ecs@ session's channel.
newChannel :: Sess -> Stream -> IO Channel
newChannel s st = Channel (CarrierSess s) st <$> newMVar False <*> newIORef BS.empty <*> newIORef 0

-- | A channel over a byte stream already secured beneath it (@tls13@): the
-- transport messages travel unsealed.
newClearChannel :: Stream -> IO Channel
newClearChannel st = do
  rc <- newIORef False
  Channel (CarrierClear rc) st <$> newMVar False <*> newIORef BS.empty <*> newIORef 0

-- | The @ecs@ session under a channel, if that is its binding.
chanSess :: Channel -> Maybe Sess
chanSess ch = case cCarrier ch of
  CarrierSess s -> Just s
  CarrierClear _ -> Nothing

-- | The largest body one transport message carries on this channel: @ecs@'s
-- 'maxBody'; in the clear, @65,535 − 1 (type)@.
chanMaxBody :: Channel -> Int
chanMaxBody ch = case cCarrier ch of
  CarrierSess _ -> maxBody
  CarrierClear _ -> maxCt - 1

-- | One transport message, ready to write: sealed (@ecs@) or @len16 ‖ type ‖
-- body@. 'Nothing' when the session refuses it.
sealMsg :: Channel -> Word8 -> ByteString -> IO (Maybe ByteString)
sealMsg ch ty body = case cCarrier ch of
  CarrierSess s -> sessSeal s ty body
  CarrierClear _
    | BS.length body > maxCt - 1 -> pure Nothing
    | otherwise -> pure (Just (len16 (1 + BS.length body) <> BS.singleton ty <> body))

-- | One received transport message.
data Msg
  = MsgData ByteString
  | MsgClose
  | -- | The transport ended (at or inside a message) without a CLOSE: truncated.
    MsgEnded
  | -- | §4.0's malformed message: the session ends with no byte.
    MsgBroken

recvMsg :: Channel -> IO Msg
recvMsg ch = case cCarrier ch of
  CarrierSess s -> do
    ml <- stRecv (cStream ch) 2
    case ml of
      Nothing -> pure MsgEnded
      Just lb -> do
        let l = unLen16 lb
        if l < minCt
          then pure MsgBroken
          else do
            mct <- stRecv (cStream ch) l
            case mct of
              Nothing -> pure MsgEnded
              Just ct -> do
                r <- sessOpen s ct
                pure $ case r of
                  Just (t, body)
                    | t == msgData -> MsgData body
                    | t == msgClose -> MsgClose
                  _ -> MsgBroken
  CarrierClear closedIn -> do
    left <- readIORef (cPartial ch)
    if left > 0
      then do
        -- the rest of a DATA message 'pullUnit' began
        mb <- stRecv (cStream ch) left
        writeIORef (cPartial ch) 0
        pure (maybe MsgEnded MsgData mb)
      else clearMsg closedIn
  where
    clearMsg rc = do
      -- @len16 ‖ type ‖ body@, 1 ≤ len16 ≤ 65,535, and the malformed rules @ecs@
      -- has: an unknown type, a CLOSE with a body, anything after CLOSE.
      ml <- stRecv (cStream ch) 2
      case ml of
        Nothing -> pure MsgEnded
        Just lb -> do
          let l = unLen16 lb
          if l < 1
            then pure MsgBroken
            else do
              mpt <- stRecv (cStream ch) l
              after <- readIORef rc
              case mpt of
                Nothing -> pure MsgEnded
                Just _ | after -> pure MsgBroken
                Just pt
                  | BS.head pt == msgData -> pure (MsgData (BS.drop 1 pt))
                  | BS.head pt == msgClose && BS.length pt == 1 -> writeIORef rc True >> pure MsgClose
                  | otherwise -> pure MsgBroken

-- | What a read of the plaintext frame stream produced.
data PlainRead
  = PlainOk ByteString
  | -- | The other end's CLOSE, received on a frame boundary.
    PlainClosed
  | -- | The transport ended without a CLOSE (truncated).
    PlainEnded
  | -- | A malformed message, or a CLOSE not on a frame boundary.
    PlainBroken

-- | Exactly @n@ bytes of the frame stream, pulling DATA messages as needed (a
-- frame may span messages; message boundaries carry no meaning). @atBoundary@ says
-- whether the caller is between frames: only there is a CLOSE well-formed.
readPlain :: Channel -> Bool -> Int -> IO PlainRead
readPlain ch atBoundary n = loop
  where
    loop = do
      buf <- readIORef (cBuf ch)
      if BS.length buf >= n
        then do
          let (a, rest) = BS.splitAt n buf
          writeIORef (cBuf ch) rest
          pure (PlainOk a)
        else pullMsg ch atBoundary >>= maybe loop pure

-- | Receive ONE transport message into the frame stream: 'Nothing' when it was
-- DATA (its body appended), else what ended the read, as 'readPlain' answers it.
pullMsg :: Channel -> Bool -> IO (Maybe PlainRead)
pullMsg ch atBoundary = do
  buf <- readIORef (cBuf ch)
  m <- recvMsg ch
  case m of
    MsgData body -> modifyIORef' (cBuf ch) (<> body) >> pure Nothing
    MsgClose
      | atBoundary && BS.null buf -> pure (Just PlainClosed)
      | otherwise -> pure (Just PlainBroken)
    MsgEnded -> pure (Just PlainEnded)
    MsgBroken -> pure (Just PlainBroken)

-- | Receive into the frame stream at most ONE unit of the stream beneath — a
-- TLS record under @tls13@ — where the stream receives in units
-- ('stRecvSome'); elsewhere one whole transport message, as 'pullMsg'. A DATA
-- message may span records: its body is taken as its records arrive, and the
-- rest is left for 'recvMsg' to finish ('cPartial'). 'Nothing' when something
-- was taken, else what ended the read, as 'pullMsg' answers it.
--
-- PROPOSAL-POST-0.8.3.42-A DRAFT 5 §4.2 (K-02b-3): until the session's first
-- authenticate is decided the responder "holds no input past the transport
-- message that carries the authenticate's last byte" — under @tls13@ the record.
-- Reading the whole @len16 ‖ type ‖ body@ message could take records past it.
-- BEFORE (until 2026-12-02): the first frame was read a whole clear message at a
-- time, so over @tls13@ up to ~48 KiB of records past the one carrying the
-- authenticate's end were read and held before it was decided.
pullUnit :: Channel -> Bool -> IO (Maybe PlainRead)
pullUnit ch atBoundary = case (cCarrier ch, stRecvSome (cStream ch)) of
  (CarrierClear rc, Just some) -> do
    left <- readIORef (cPartial ch)
    if left > 0
      then do
        mb <- some left
        case mb of
          Nothing -> pure (Just PlainEnded)
          Just b -> do
            modifyIORef' (cBuf ch) (<> b)
            writeIORef (cPartial ch) (left - BS.length b)
            pure Nothing
      else do
        buf <- readIORef (cBuf ch)
        -- the message's @len16 ‖ type@, then its body as it arrives
        ml <- stRecv (cStream ch) 2
        case ml of
          Nothing -> pure (Just PlainEnded)
          Just lb
            | unLen16 lb < 1 -> pure (Just PlainBroken)
            | otherwise -> do
                mt <- stRecv (cStream ch) 1
                after <- readIORef rc
                case BS.unpack <$> mt of
                  Nothing -> pure (Just PlainEnded)
                  Just _ | after -> pure (Just PlainBroken)
                  Just [t]
                    | t == msgData -> writeIORef (cPartial ch) (unLen16 lb - 1) >> pure Nothing
                    | t == msgClose && unLen16 lb == 1 -> do
                        writeIORef rc True
                        pure (Just (if atBoundary && BS.null buf then PlainClosed else PlainBroken))
                  _ -> pure (Just PlainBroken)
  _ -> pullMsg ch atBoundary

-- | Up to @n@ bytes of the frame stream already received, NOT consumed.
plainPeek :: Channel -> Int -> IO ByteString
plainPeek ch n = BS.take n <$> readIORef (cBuf ch)

-- | What is received and not yet consumed: the frame stream's bytes, and the
-- bytes the stream beneath holds that no transport message has taken yet.
plainHeld :: Channel -> IO (Int, Int)
plainHeld ch = (,) <$> (BS.length <$> readIORef (cBuf ch)) <*> stHeld (cStream ch)

-- | Drop what the frame stream holds received and unconsumed (a refused
-- authenticate's drain: PROPOSAL-POST-0.8.3.42-A DRAFT 5 §4.2, it holds nothing).
plainDiscard :: Channel -> IO ()
plainDiscard ch = writeIORef (cBuf ch) BS.empty

-- | Write one whole frame (its §1.6 header included) as DATA messages, atomically
-- with respect to every other frame: seal-and-write of each message happens under
-- the one write lock, in nonce order (§6.11 (a′)). 'False' when this side's CLOSE
-- was already sent or the transport refused the write.
sendFrameBytes :: Channel -> ByteString -> IO Bool
sendFrameBytes ch frame = modifyMVar (cWrite ch) $ \closed ->
  if closed
    then pure (closed, False)
    else do
      r <- try (go frame) :: IO (Either SomeException Bool)
      pure (closed, either (const False) id r)
  where
    go bs
      | BS.null bs = pure True
      | otherwise = do
          let (chunk, rest) = BS.splitAt (chanMaxBody ch) bs
          mt <- sealMsg ch msgData chunk
          case mt of
            Nothing -> pure False
            Just t -> stSend (cStream ch) t >> go rest

-- | Send this side's CLOSE (it closes this direction only). Idempotent.
sendCloseMsg :: Channel -> IO ()
sendCloseMsg ch = modifyMVar_ (cWrite ch) $ \closed ->
  if closed
    then pure True
    else do
      mt <- sealMsg ch msgClose BS.empty
      case mt of
        Just t -> do
          _ <- try (stSend (cStream ch) t) :: IO (Either SomeException ())
          pure True
        Nothing -> pure True

closeSent :: Channel -> IO Bool
closeSent ch = readMVar (cWrite ch)

-- ── the @plain@ binding (spike: channel proposal DRAFT 3 §4.4) ───────────────

-- | @plain@'s exchange gives no confidentiality and no integrity: it carries the
-- transport messages in the clear ('newClearChannel') and contributes only C-0,
-- a fresh binding value both ends computed from both ends' randomness:
--
-- @
-- initiator → "ECP" 0x01 ‖ r_i     (36 bytes)
-- responder → 0x00 ‖ r_r           (33 bytes)
-- binding   = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)
-- @
plainLabel :: ByteString
plainLabel = BS.pack (map (fromIntegral . fromEnum) "entity-core-plain/1")

plainBindingValue :: ByteString -> ByteString -> ByteString
plainBindingValue ri rr = BA.convert (hash (plainLabel <> ri <> rr) :: Digest SHA256)

plainPrefix :: ByteString
plainPrefix = BS.pack [0x45, 0x43, 0x50, 0x01] -- "ECP" 0x01

-- | The initiator's side: send @"ECP" 0x01 ‖ r_i@, take @0x00 ‖ r_r@. Anything
-- else (or an end) is a failure; a responder that does not accept @plain@ closes
-- with no byte.
plainInitiator :: Stream -> IO (Either String ByteString)
plainInitiator st = do
  ri <- getRandomBytes 32
  stSend st (plainPrefix <> ri)
  m <- stRecv st 33
  pure $ case m of
    Just b | BS.head b == 0x00 -> Right (plainBindingValue ri (BS.drop 1 b))
    Just _ -> Left "plain: responder answered something other than 0x00"
    Nothing -> Left "plain: responder closed (it does not accept plain)"

-- | The responder's side: read all 36 bytes before sending anything; a wrong
-- prefix, a version other than @0x01@ or a short read closes with NO byte. The
-- prefix is checked a byte at a time, so a stream that is not a plain open is
-- closed at its first wrong byte rather than held until 36 bytes arrive (K-16).
plainResponder :: Stream -> IO (Either String ByteString)
plainResponder st = go (BS.unpack plainPrefix)
  where
    go (p : ps) = do
      m <- stRecv st 1
      case m of
        Just b | BS.unpack b == [p] -> go ps
        Just _ -> pure (Left "plain: not \"ECP\" 0x01")
        Nothing -> pure (Left "plain: short read")
    go [] = do
      m <- stRecv st 32
      case m of
        Just ri -> do
          rr <- getRandomBytes 32
          stSend st (BS.singleton 0x00 <> rr)
          pure (Right (plainBindingValue ri rr))
        Nothing -> pure (Left "plain: short read")
