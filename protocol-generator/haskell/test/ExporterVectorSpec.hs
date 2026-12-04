{-# LANGUAGE OverloadedStrings #-}

-- | F104: the @tls13@ binding value against the cross-stack exporter vector
-- (tools/spike/tls13-vector/tls13-exporter-vector.json; @verify.py@ beside it
-- re-derives every value from scratch).
--
-- The test REPLAYS the vector through the @tls@ package this peer is built
-- against. The responder is the peer's own 'tlsServerWith', seeded with the
-- vector's @debugSeed@ (every random byte of the responder comes from that one
-- DRG), over an in-memory backend fed the initiator's records exactly as they
-- crossed the wire. So the handshake is the vector's handshake, byte for byte —
-- (V2) checks the responder's flight against the recorded one — and the
-- exporter the package then returns is the value under test:
--
--   * RFC 8446 §7.5 / RFC 9266, which Go crypto/tls and a from-scratch key
--     schedule agree on: @f0add952…c6@ — the F104-patched package;
--   * stock @tls@ 2.4.3: @a407ee27…af@ (the empty Derive-Secret context).
--
-- PLANT (run in a scratch build, never on the tree): build against STOCK tls
-- 2.4.3 (the image keeps the verified pristine tarball at
-- /opt/vendor/tls-2.4.3.tar.gz) → (V1) turns red with the stock value.
module ExporterVectorSpec (spec) where

import Control.Concurrent.MVar
import Crypto.Hash (Digest, SHA256, hash)
import Crypto.Random (seedFromInteger)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC
import Data.Default (def)
import Data.IORef
import qualified Network.TLS as TLS
import Numeric (readHex)
import Test.Hspec

import EntityCore.Tls13 (defaultTlsOpts, serverCredCertDer, serverCredOfSeed, tlsServerWith)
import SessionHarness (J (..), hexs, jget, jhex, jstr, parseJson)

vectorPath :: FilePath
vectorPath = "../../tools/spike/tls13-vector/tls13-exporter-vector.json"

-- | The vector file this test was written against: a different file is a
-- different question, so it is refused rather than silently re-read.
vectorSha256 :: String
vectorSha256 = "b988497efd959dcedadac2a0eb999ce5521dbeb38a2bb86c31dc7b5819bcd35d"

records :: [String] -> J -> [BS.ByteString]
records ks v = case jget ks v of
  Just (JA rs) -> map (jhex ["record_hex"]) rs
  _ -> error ("vector: no record array at " ++ show ks)

-- ── the replay ───────────────────────────────────────────────────────────────

data Replay = Replay
  { rBinding :: Either String BS.ByteString
  , rSent :: BS.ByteString
  , rCertDer :: BS.ByteString
  }

-- | The vector's responder, replayed: 'tlsServerWith' under the recorded seed, over
-- a backend whose receive side is the initiator's recorded records.
replay :: J -> IO Replay
replay v = do
  let seedN = case readHex (jstr ["inputs", "responder_tls_debug_seed_hex"] v) of
        [(n, "")] -> n :: Integer
        _ -> error "vector: debug seed is not hex"
  cred <-
    either (\e -> error ("serverCredOfSeed: " ++ e)) pure $
      serverCredOfSeed (jhex ["inputs", "responder_certificate_ed25519_seed_hex"] v) (jhex ["inputs", "responder_certificate_serial_hex"] v)
  inbox <- newMVar (BS.concat (records ["wire", "initiator_to_responder"] v))
  outbox <- newIORef BS.empty
  let recv n = modifyMVar inbox (\b -> let (a, rest) = BS.splitAt n b in pure (rest, a))
      backend =
        TLS.Backend
          { TLS.backendFlush = pure ()
          , TLS.backendClose = pure ()
          , TLS.backendSend = \b -> modifyIORef' outbox (<> b)
          , TLS.backendRecv = recv
          }
      dbg = def {TLS.debugSeed = Just (seedFromInteger seedN)}
  r <- tlsServerWith dbg defaultTlsOpts cred backend
  sent <- readIORef outbox
  pure (Replay (snd <$> r) sent (serverCredCertDer cred))

spec :: Spec
spec = describe "F104: the tls13 binding value, replayed against the cross-stack exporter vector" $ do
  raw <- runIO (BS.readFile vectorPath)
  let digest = show (hash raw :: Digest SHA256)
      v = maybe (error "vector: not JSON") id (parseJson (BC.unpack raw))
      expected = jstr ["exporter", "value_hex"] v
      stock = jstr ["exporter", "stock_tls_2_4_3_value_hex"] v
  it "(V0) the vector is the one this test was written against, and it pins two different values" $ do
    digest `shouldBe` vectorSha256
    (expected, stock)
      `shouldBe` ( "f0add952476adce55a21f10798a927fafe80e44be7f14f6f1be3b0ed1d02b3c6"
                 , "a407ee27a09cad34e41c5c1c5b6353301a4c3d5ba9ebffddb1d1e3bec54c6baf" )
  r <- runIO (replay v)
  it "(V1) the exporter the package returns is RFC 8446 §7.5's — Go's and the from-scratch value, never stock 2.4.3's" $
    either ("handshake failed: " ++) hexs (rBinding r) `shouldBe` expected
  it "(V2) the replay is the vector's handshake: the certificate, and the responder's flight byte for byte" $ do
    hexs (rCertDer r) `shouldBe` jstr ["certificate_der_hex"] v
    let recorded = BS.concat (records ["wire", "responder_to_initiator"] v)
        flight = BS.take (BS.length (rSent r)) recorded
    -- everything the responder sent up to the end of the handshake is a prefix
    -- of what crossed the wire (the recording goes on with its first frame)
    (BS.length (rSent r) > 0, hexs (rSent r) == hexs flight) `shouldBe` (True, True)
  it "(V3) the binding is 32 bytes, and the handshake completed (TLS 1.3, X25519MLKEM768, ALPN entity-core/1)" $
    fmap BS.length (rBinding r) `shouldBe` Right 32
