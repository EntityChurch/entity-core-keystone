{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Test-only support for the §4.0 session: the C-ABI's SEEDED constructor (from
-- the renamed @ects_*@ copy in @test/cbits/ec_session_seeded.c@, never linked into
-- the peer), in-memory byte pipes, and a small JSON reader for
-- @shared/test-vectors/session/session-vectors.json@ (no JSON library is in this
-- peer's pinned closure).
module SessionHarness
  ( seededOps
  , splitKeys
  , Pipe (..)
  , newPipe
  , pipePair
  , closePipe
  , drained
  , J (..)
  , parseJson
  , jget
  , jstr
  , jhex
  , unhex
  , hexs
  ) where

import Control.Concurrent.STM
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Unsafe as BSU
import Data.Char (digitToInt, isDigit, isHexDigit, isSpace)
import Data.Word (Word8)
import Foreign.C.Types (CInt (..), CSize (..))
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Ptr
import Numeric (showHex)

import EntityCore.Session

foreign import ccall unsafe "ects_session_new_seeded"
  t_new_seeded :: CInt -> Ptr Word8 -> CSize -> Ptr Word8 -> Ptr Word8 -> Ptr Word8 -> Ptr (Ptr CSession) -> IO CInt
foreign import ccall unsafe "&ects_session_free"
  t_free :: FunPtr (Ptr CSession -> IO ())
foreign import ccall unsafe "ects_session_write_handshake"
  t_write :: Ptr CSession -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt
foreign import ccall unsafe "ects_session_read_handshake"
  t_read :: Ptr CSession -> Ptr Word8 -> CSize -> IO CInt
foreign import ccall unsafe "ects_session_handshake_hash"
  t_hash :: Ptr CSession -> Ptr Word8 -> IO CInt
foreign import ccall unsafe "ects_session_seal"
  t_seal :: Ptr CSession -> Word8 -> Ptr Word8 -> CSize -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt
foreign import ccall unsafe "ects_session_open"
  t_open :: Ptr CSession -> Ptr Word8 -> CSize -> Ptr Word8 -> Ptr Word8 -> CSize -> Ptr CSize -> IO CInt
foreign import ccall unsafe "ects_session_test_split_keys"
  t_split :: Ptr CSession -> Ptr Word8 -> Ptr Word8 -> IO CInt

-- | Every session this 'Ops' builds uses the given ephemerals: the X25519 private
-- key, the initiator's ML-KEM-768 @d ‖ z@ and the responder's encapsulation @m@.
seededOps :: ByteString -> ByteString -> ByteString -> Ops
seededOps x mlkem coins =
  Ops
    { opNew = \role p l out ->
        BSU.unsafeUseAsCString x $ \xp ->
          BSU.unsafeUseAsCString (pad 64 mlkem) $ \mp ->
            BSU.unsafeUseAsCString (pad 32 coins) $ \cp ->
              t_new_seeded role p l (castPtr xp) (castPtr mp) (castPtr cp) out
    , opFree = t_free
    , opWrite = t_write
    , opRead = t_read
    , opHash = t_hash
    , opSeal = t_seal
    , opOpen = t_open
    }
  where
    pad n b = if BS.null b then BS.replicate n 0 else b

-- | The two Split() keys (k1 initiator→responder, k2), seeded sessions only.
splitKeys :: Sess -> IO (Maybe (ByteString, ByteString))
splitKeys s = withSessPtr s $ \p ->
  allocaBytes 32 $ \a ->
    allocaBytes 32 $ \b -> do
      rc <- t_split p a b
      if rc /= 0
        then pure Nothing
        else do
          ka <- BS.packCStringLen (castPtr a, 32)
          kb <- BS.packCStringLen (castPtr b, 32)
          pure (Just (ka, kb))

-- ── in-memory byte pipes ─────────────────────────────────────────────────────

-- | One direction: bytes written and not yet read, whether the writer closed, and
-- every byte ever written (to assert "no byte").
data Pipe = Pipe {pBuf :: TVar ByteString, pClosed :: TVar Bool, pAll :: TVar ByteString}

newPipe :: IO Pipe
newPipe = Pipe <$> newTVarIO BS.empty <*> newTVarIO False <*> newTVarIO BS.empty

closePipe :: Pipe -> IO ()
closePipe p = atomically (writeTVar (pClosed p) True)

-- | Everything ever written into the pipe.
drained :: Pipe -> IO ByteString
drained p = readTVarIO (pAll p)

-- | A 'Stream' reading from @inp@ and writing to @out@.
pipePair :: Pipe -> Pipe -> Stream
pipePair inp out = Stream recv send (pure 0) Nothing
  where
    recv n = atomically $ do
      b <- readTVar (pBuf inp)
      c <- readTVar (pClosed inp)
      if BS.length b >= n
        then do
          let (a, rest) = BS.splitAt n b
          writeTVar (pBuf inp) rest
          pure (Just a)
        else if c then pure Nothing else retry
    send bs = atomically $ do
      c <- readTVar (pClosed out)
      if c
        then pure ()
        else do
          modifyTVar' (pBuf out) (<> bs)
          modifyTVar' (pAll out) (<> bs)

-- ── a small JSON reader ──────────────────────────────────────────────────────

data J = JO [(String, J)] | JA [J] | JS String | JN Integer | JB Bool | JNull
  deriving (Show)

parseJson :: String -> Maybe J
parseJson s = case value (skip s) of
  Just (v, rest) | all isSpace rest -> Just v
  _ -> Nothing
  where
    skip = dropWhile isSpace
    value ('{' : r) = obj (skip r) []
    value ('[' : r) = arr (skip r) []
    value ('"' : r) = (\(t, r') -> (JS t, r')) <$> str r ""
    value ('t' : 'r' : 'u' : 'e' : r) = Just (JB True, r)
    value ('f' : 'a' : 'l' : 's' : 'e' : r) = Just (JB False, r)
    value ('n' : 'u' : 'l' : 'l' : r) = Just (JNull, r)
    value r@(c : _) | isDigit c || c == '-' = let (d, r') = span (\x -> isDigit x || x == '-') r in Just (JN (read d), r')
    value _ = Nothing
    obj ('}' : r) acc = Just (JO (reverse acc), r)
    obj r acc = do
      ('"' : r1) <- Just r
      (k, r2) <- str r1 ""
      (':' : r3) <- Just (skip r2)
      (v, r4) <- value (skip r3)
      case skip r4 of
        ',' : r5 -> obj (skip r5) ((k, v) : acc)
        '}' : r5 -> Just (JO (reverse ((k, v) : acc)), r5)
        _ -> Nothing
    arr (']' : r) acc = Just (JA (reverse acc), r)
    arr r acc = do
      (v, r1) <- value (skip r)
      case skip r1 of
        ',' : r2 -> arr (skip r2) (v : acc)
        ']' : r2 -> Just (JA (reverse (v : acc)), r2)
        _ -> Nothing
    str ('"' : r) acc = Just (reverse acc, r)
    str ('\\' : c : r) acc = str r (c : acc)
    str (c : r) acc = str r (c : acc)
    str [] _ = Nothing

jget :: [String] -> J -> Maybe J
jget [] j = Just j
jget (k : ks) (JO kvs) = lookup k kvs >>= jget ks
jget _ _ = Nothing

jstr :: [String] -> J -> String
jstr ks j = case jget ks j of
  Just (JS t) -> t
  _ -> error ("vector field missing: " ++ show ks)

jhex :: [String] -> J -> ByteString
jhex ks = unhex . jstr ks

unhex :: String -> ByteString
unhex = BS.pack . go
  where
    go (a : b : r) | isHexDigit a && isHexDigit b = fromIntegral ((digitToInt a `shiftL` 4) .|. digitToInt b) : go r
    go _ = []

hexs :: ByteString -> String
hexs = concatMap (\w -> let t = showHex w "" in if length t == 1 then '0' : t else t) . BS.unpack
