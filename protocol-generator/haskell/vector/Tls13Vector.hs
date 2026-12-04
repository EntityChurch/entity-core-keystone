-- | SPIKE (branch spike/tls13-vector) — the RESPONDER half of channel DRAFT 4 §9's
-- cross-implementation tls13 exporter vector (keystone K-27-3). Never part of the
-- peer: a separate executable, built against a vendored tls 2.4.3 (see
-- tools/spike/tls13-vector/README.md).
--
-- It listens once, runs the peer's own tls13 responder ('tlsServerWith') under a
-- FIXED 'debugSeed' (every random byte of the responder — server random, X25519
-- share, ML-KEM-768 encapsulation — then comes from one ChaCha DRG), and the peer's
-- own first frame ('responderFirstFrameAt') from a fixed identity seed and hello
-- timestamp over the binding value it computed. It sends that frame as one DATA
-- message, prints what it computed, and exits.
--
--   tls13-vector PORT DEBUG_SEED_HEX CERT_SEED_HEX CERT_SERIAL_HEX PEER_SEED_HEX TIMESTAMP_MS
module Main (main) where

import Control.Exception (bracket)
import Crypto.Random (seedFromInteger)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as BL
import qualified Data.Text as T
import Data.Bits (shiftR)
import Data.Default (def)
import Data.IORef
import Data.Word (Word8)
import Network.Socket
import qualified Network.TLS as TLS
import Numeric (readHex, showHex)
import System.Environment (getArgs)
import System.Exit (exitFailure)
import System.IO (BufferMode (LineBuffering), hSetBuffering, stdout)

import EntityCore.Model (Entity (..), Envelope (..))
import EntityCore.Peer (ChannelKind (..), createPeer, responderFirstFrameAt)
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Tls13 (defaultTlsOpts, serverCredCertDer, serverCredOfSeed, tlsServerWith)
import EntityCore.Wire (frameOfEnvelope)

hex :: BS.ByteString -> String
hex = concatMap (\w -> let s = showHex w "" in if length s == 1 then '0' : s else s) . BS.unpack

unhex :: String -> BS.ByteString
unhex [] = BS.empty
unhex (a : b : r) = case readHex [a, b] of
  [(w, "")] -> BS.cons (w :: Word8) (unhex r)
  _ -> error ("bad hex: " ++ [a, b])
unhex _ = error "odd hex"

out :: String -> String -> IO ()
out k v = putStrLn ("vector-hs: " ++ k ++ " " ++ v)

main :: IO ()
main = do
  hSetBuffering stdout LineBuffering
  args <- getArgs
  case args of
    [port, dseed, cseed, serial, pseed, ts] -> run (read port) dseed (unhex cseed) (unhex serial) (unhex pseed) (read ts)
    _ -> putStrLn "usage: tls13-vector PORT DEBUG_SEED_HEX CERT_SEED_HEX CERT_SERIAL_HEX PEER_SEED_HEX TIMESTAMP_MS" >> exitFailure
  where
    run port dseed cseed serial pseed ts = do
      cred <- either (\e -> putStrLn e >> exitFailure) pure (serverCredOfSeed cseed serial)
      out "cert_der" (hex (serverCredCertDer cred))
      keylog <- newIORef []
      n <- case readHex dseed of
        [(v, "")] -> pure (v :: Integer)
        _ -> putStrLn "DEBUG_SEED_HEX is not hex" >> exitFailure
      let dbg = def {TLS.debugSeed = Just (seedFromInteger n), TLS.debugKeyLogger = \l -> modifyIORef keylog (l :)}
      peer <- createPeer pseed SeedPolicyStandard False
      let addr = SockAddrInet port (tupleToHostAddress (127, 0, 0, 1))
      bracket (socket AF_INET Stream defaultProtocol) close $ \ls -> do
        setSocketOption ls ReuseAddr 1
        bind ls addr
        listen ls 1
        putStrLn "LISTENING"
        (s, _) <- accept ls
        r <- tlsServerWith dbg defaultTlsOpts cred s
        readIORef keylog >>= mapM_ (out "keylog") . reverse
        case r of
          Left e -> out "error" e >> close s >> exitFailure
          Right (ctx, h) -> do
            out "exporter" (hex h)
            let env = responderFirstFrameAt peer ChanTls13 h ts
                frame = frameOfEnvelope env
                ofType t = [e | (_, e) <- envIncluded env, entType e == T.pack t]
                body = BS.cons 0x01 frame
                len16 = BS.pack [fromIntegral (BS.length body `shiftR` 8), fromIntegral (BS.length body)]
            out "hello_hash" (hex (entHash (envRoot env)))
            mapM_ (out "proof_hash" . hex . entHash) (ofType "system/protocol/connect/session-proof")
            mapM_ (out "signature_hash" . hex . entHash) (ofType "system/signature")
            out "first_frame" (hex frame)
            TLS.sendData ctx (BL.fromStrict (len16 <> body))
            _ <- TLS.recvData ctx -- the initiator's ack: one byte, then it closes
            TLS.bye ctx
            close s
