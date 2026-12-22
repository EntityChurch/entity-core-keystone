{-# LANGUAGE OverloadedStrings #-}

-- | The @tls13@ channel binding: @ENTITY-CHANNEL-TLS13.md@ 1.0, registered in core
-- §4.0a (0.8.3.27). It began as the 2026-10-13 tls13 spike.
--
-- TLS 1.3 from the @tls@ package, configured to the spike's table and nothing else:
--
-- * TLS 1.3 only; @X25519MLKEM768@ the ONLY group offered and accepted, and after
--   the handshake each end reads the negotiated group and ends the connection if it
--   is anything else;
-- * no early data, no session cache at either end (a PSK offered is a full
--   handshake). The package still SENDS a NewSessionTicket (lifetime 0; read from
--   its source, not measured) — see 'tlsServer';
-- * the server presents a fresh self-signed Ed25519 certificate, requests no client
--   certificate, and the client accepts any server certificate — no certificate is
--   ever an input to identity, which comes from layer A alone;
-- * ALPN @entity-core/1@, required at both ends;
-- * the binding value is the RFC 9266 exporter: label @EXPORTER-Channel-Binding@,
--   empty context, 32 bytes, computed by RFC 8446 §7.5 — which stock @tls@ 2.4.3
--   does NOT do; this peer builds against the package with the F104 local patch
--   (see 'exporterBinding').
--
-- What this module returns is a TLS 'TLS.Context' that has passed every check, and
-- its binding. The transport messages (@len16 ‖ type ‖ body@) travel inside it;
-- they are 'EntityCore.Session''s, carried in the clear by us and encrypted by TLS.
module EntityCore.Tls13
  ( -- * configuration
    alpnId
  , bindingGroup
  , TlsOpts (..)
  , defaultTlsOpts
    -- * the server's certificate
  , ServerCred
  , newServerCred
  , serverCredOfSeed
  , serverCredCertDer
    -- * handshakes
  , TLS.Context
  , tlsServer
  , tlsServerWith
  , tlsServerCounted
  , tlsClient
  , exporterBinding
    -- * the byte stream inside TLS
  , tlsStream
  , tlsBye
  ) where

import Control.Exception (Exception, SomeException, throwIO, try)
import Control.Monad (void)
import Crypto.Error (CryptoFailable (..))
import qualified Crypto.PubKey.Ed25519 as Ed25519
import Crypto.Random (getRandomBytes)
import Data.ASN1.OID (getObjectID)
import Data.ASN1.Types.String (ASN1StringEncoding (UTF8))
import qualified Data.ByteArray as BA
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as BL
import Data.Default (def)
import Data.Hourglass (Date (..), DateTime (..), Month (..), TimeOfDay (..))
import Data.IORef
import Data.X509
import Network.Socket (Socket)
import qualified Network.Socket as NS
import qualified Network.Socket.ByteString as NSB
import qualified Network.TLS as TLS
import System.Timeout (timeout)

import qualified EntityCore.Session as S

-- ── configuration ───────────────────────────────────────────────────────────

-- | The ALPN protocol id, required at both ends.
alpnId :: ByteString
alpnId = "entity-core/1"

-- | The one group offered, accepted, and required after the handshake.
bindingGroup :: TLS.Group
bindingGroup = TLS.X25519MLKEM768

-- | What an end offers. The binding is 'defaultTlsOpts'; the other values exist so
-- a test can drive a NON-conforming end (a classical group, no ALPN) against a
-- conforming one. The post-handshake checks never read these: they always demand
-- 'bindingGroup' and 'alpnId'.
data TlsOpts = TlsOpts
  { toGroups :: [TLS.Group]
    -- ^ the groups this end offers (client) or accepts (server)
  , toAlpn :: Maybe ByteString
    -- ^ the ALPN id this end offers (client) or selects (server); 'Nothing' = none
  }

defaultTlsOpts :: TlsOpts
defaultTlsOpts = TlsOpts [bindingGroup] (Just alpnId)

supportedFor :: TlsOpts -> TLS.Supported
supportedFor o =
  def
    { TLS.supportedVersions = [TLS.TLS13]
    , TLS.supportedGroups = toGroups o
    , TLS.supportedGroupsTLS13 = [toGroups o]
    }

-- ── the server's certificate ────────────────────────────────────────────────

-- | A self-signed certificate and its key, generated once per listener at
-- startup. Nothing reads it but TLS: the client accepts any certificate.
newtype ServerCred = ServerCred TLS.Credential

-- | A fresh Ed25519 key and a self-signed certificate over it (any subject; a
-- fixed wide validity, since nothing checks it).
newServerCred :: IO ServerCred
newServerCred = do
  sk <- Ed25519.generateSecretKey
  serial <- getRandomBytes 8 :: IO ByteString
  pure (credOf sk serial)

-- | A certificate fixed by its inputs: the Ed25519 key from a 32-byte seed and the
-- serial (any bytes). Ed25519 signing is deterministic, so the certificate is too
-- (the tls13 exporter vector commits it).
serverCredOfSeed :: ByteString -> ByteString -> Either String ServerCred
serverCredOfSeed seed serial = case Ed25519.secretKey seed of
  CryptoPassed sk -> Right (credOf sk serial)
  CryptoFailed e -> Left (show e)

-- | The DER of the certificate the credential presents.
serverCredCertDer :: ServerCred -> ByteString
serverCredCertDer (ServerCred (CertificateChain cs, _)) = case cs of
  (c : _) -> encodeSignedObject c
  [] -> BS.empty

credOf :: Ed25519.SecretKey -> ByteString -> ServerCred
credOf sk serial =
  let pk = Ed25519.toPublic sk
      alg = SignatureALG_IntrinsicHash PubKeyALG_Ed25519
      dn = DistinguishedName [(getObjectID DnCommonName, ASN1CharacterString UTF8 "entity-core")]
      jan1 y = DateTime (Date y January 1) (TimeOfDay 0 0 0 0)
      cert =
        Certificate
          { certVersion = 2
          , certSerial = BS.foldl' (\a b -> a * 256 + fromIntegral b) 1 serial
          , certSignatureAlg = alg
          , certIssuerDN = dn
          , certValidity = (jan1 2000, jan1 2100)
          , certSubjectDN = dn
          , certPubKey = PubKeyEd25519 pk
          , certExtensions = Extensions Nothing
          }
      signer bytes = (BA.convert (Ed25519.sign sk pk bytes), alg, ())
      (signed, ()) = objectToSignedExact signer cert
   in ServerCred (CertificateChain [signed], PrivKeyEd25519 sk)

-- ── handshakes ──────────────────────────────────────────────────────────────

-- | The responder's end: a TLS 1.3 server over an accepted socket. 'Right' is the
-- context and its binding once the handshake completed AND every check passed;
-- on 'Left' the caller closes the socket (nothing of ours was sent).
tlsServer :: TlsOpts -> ServerCred -> Socket -> IO (Either String (TLS.Context, ByteString))
tlsServer = tlsServerWith def

-- | 'tlsServer' under the given 'TLS.DebugParams' — a fixed 'TLS.debugSeed' and a
-- key logger, for the exporter vector only — over any 'TLS.HasBackend' (the
-- vector's replay test drives it over an in-memory one). The peer itself passes
-- 'def' and a socket.
tlsServerWith :: TLS.HasBackend b => TLS.DebugParams -> TlsOpts -> ServerCred -> b -> IO (Either String (TLS.Context, ByteString))
tlsServerWith dbg o (ServerCred cred) sock = do
  let params =
        (TLS.defaultParamsServer :: TLS.ServerParams)
          { TLS.serverDebug = dbg
          , TLS.serverWantClientCert = False
          , TLS.serverShared =
              def
                { TLS.sharedCredentials = TLS.Credentials [cred]
                , TLS.sharedSessionManager = TLS.noSessionManager
                }
          , TLS.serverSupported = supportedFor o
          , TLS.serverHooks = def {TLS.onALPNClientSuggest = selectAlpn <$> toAlpn o}
          , TLS.serverEarlyDataSize = 0
          , -- the tls package (2.4.3, sendNewSessionTicket in Handshake/Server/TLS13.hs;
            -- read, not measured) sends a NewSessionTicket to every TLS 1.3 client that
            -- offers psk_dhe_ke, session manager or not; a lifetime of 0 is RFC
            -- 8446's "discard immediately", and with no session manager a PSK
            -- presented later finds nothing (a full handshake)
            TLS.serverTicketLifetime = 0
          }
      -- an offer without ours: "" is the package's no_application_protocol abort
      selectAlpn ours offered = pure (if ours `elem` offered then ours else "")
  ctx <- TLS.contextNew sock params
  handshakeAndCheck ctx

-- | The responder's end over @sock@ with every byte READ FROM THE SOCKET counted
-- against @budget@ — core §4.10 (g) (0.8.3.27): "bytes received before
-- establishment, counting every byte of the session's input from its first, the
-- channel binding's own exchange included", and @ENTITY-CHANNEL-TLS13.md@ §1: "One
-- full TLS 1.3 handshake, counted from its first byte against §4.10 (g)". The
-- records carrying the first frames are counted here too, as ciphertext, so the
-- stream inside TLS is not counted again. Past the budget the backend reads
-- nothing and the handshake (or the stream) ends. Until the post-fold review the
-- handshake was bounded only by the (f) deadline and (g) counted the inner stream.
tlsServerCounted :: TlsOpts -> ServerCred -> IORef Int -> Socket -> IO (Either String (TLS.Context, ByteString))
tlsServerCounted o cred budget sock = tlsServerWith def o cred backend
  where
    backend =
      TLS.Backend
        { TLS.backendFlush = pure ()
        , TLS.backendClose = NS.close sock
        , TLS.backendSend = NSB.sendAll sock
        , TLS.backendRecv = \n -> do
            left <- atomicModifyIORef' budget (\b -> (b - n, b - n))
            if left < 0 then pure BS.empty else recvEnding sock n
        }

-- | The transport ended under TLS: the socket read EOF. Thrown from the backend
-- instead of handing the package a short read, because the package answers a short
-- read with 'TLS.setEOF' (tls-2.4.3 Record/Recv.hs readExactBytes, read), and from then
-- on every 'TLS.sendData' throws @Error_EOF@ (IO.hs checkValid). The session would
-- lose its WRITE direction when only the READ direction ended, and §4.11's
-- @400 invalid_request@ for a frame the transport cut (core §4.0 C-5: a direction
-- that ends without a CLOSE was truncated) could never be sent. Thrown, it passes
-- out of 'TLS.recvData' with the flag unset; 'tlsStream' reads it as the end.
-- Found by go's @session_frame_cut_by_transport_end_invalid_request@ under
-- @-channel tls13@ (2026-12-09): ecs and plain passed, tls13 failed 3 of 3.
data TransportEnded = TransportEnded deriving (Show)

instance Exception TransportEnded

-- | Exactly @n@ bytes from the socket, or 'TransportEnded' if it reads EOF first.
recvEnding :: Socket -> Int -> IO ByteString
recvEnding sock n = go BS.empty
  where
    go acc
      | BS.length acc >= n = pure acc
      | otherwise = do
          chunk <- NSB.recv sock (min 65536 (n - BS.length acc))
          if BS.null chunk then throwIO TransportEnded else go (acc <> chunk)

-- | A socket backend whose EOF is 'TransportEnded' (the initiator's end: the same
-- cut frame can arrive from a responder).
endingBackend :: Socket -> TLS.Backend
endingBackend sock =
  TLS.Backend
    { TLS.backendFlush = pure ()
    , TLS.backendClose = NS.close sock
    , TLS.backendSend = NSB.sendAll sock
    , TLS.backendRecv = recvEnding sock
    }

-- | The initiator's end: a TLS 1.3 client over a connected socket. No SNI, no
-- client certificate, and any server certificate is accepted (identity is layer
-- A's).
tlsClient :: TlsOpts -> Socket -> IO (Either String (TLS.Context, ByteString))
tlsClient o sock = do
  let params =
        (TLS.defaultParamsClient "entity-core" "")
          { TLS.clientUseServerNameIndication = False
          , TLS.clientShared = def {TLS.sharedSessionManager = TLS.noSessionManager}
          , TLS.clientSupported = supportedFor o
          , TLS.clientHooks =
              def
                { TLS.onServerCertificate = \_ _ _ _ -> pure []
                , TLS.onSuggestALPN = pure ((: []) <$> toAlpn o)
                , TLS.onSelectKeyShareGroups = take 1
                }
          , TLS.clientUseEarlyData = False
          }
  ctx <- TLS.contextNew (endingBackend sock) params
  handshakeAndCheck ctx

-- | The handshake, then the checks each end makes on what was negotiated: TLS 1.3,
-- the group, ALPN, and a 32-byte binding.
handshakeAndCheck :: TLS.Context -> IO (Either String (TLS.Context, ByteString))
handshakeAndCheck ctx = do
  r <- try (TLS.handshake ctx) :: IO (Either SomeException ())
  case r of
    Left e -> pure (Left ("tls handshake: " ++ show e))
    Right () -> do
      minfo <- TLS.contextGetInformation ctx
      proto <- TLS.getNegotiatedProtocol ctx
      mb <- exporterBinding ctx
      pure $ case minfo of
        Nothing -> Left "tls: no information after the handshake"
        Just info
          | TLS.infoVersion info /= TLS.TLS13 -> Left "tls: not TLS 1.3"
          | TLS.infoSupportedGroup info /= Just bindingGroup ->
              Left ("tls: negotiated group " ++ show (TLS.infoSupportedGroup info) ++ ", not X25519MLKEM768")
          | proto /= Just alpnId -> Left ("tls: ALPN " ++ show proto ++ ", not entity-core/1")
          | otherwise -> case mb of
              Just b | BS.length b == 32 -> Right (ctx, b)
              _ -> Left "tls: no exporter"

-- | The binding: RFC 9266's tls-exporter — TLS-Exporter("EXPORTER-Channel-Binding",
-- empty context, 32) — @ENTITY-CHANNEL-TLS13.md@'s binding value.
--
-- ⚠ STOCK @tls@ 2.4.3 GETS IT WRONG (F104; unchanged in 2.4.11): its @exporter@
-- (Network/TLS/Context.hs) derives the per-label secret as @deriveSecret h secret
-- label (TranscriptHash "")@, HKDF-Expand-Label with an EMPTY context, where RFC 8446
-- §7.5's @Derive-Secret(Secret, label, "")@ hashes the empty message list, so the
-- context must be @Hash("")@. Against Go crypto/tls the stock value fails the session
-- proof's @binding@ check in both directions (measured 2026-10-13). This peer is
-- built against the package with the one-argument local patch
-- (containers/ghc-toolchain/patches/tls-2.4.3-f104-exporter-hash-empty.patch, listed
-- in cabal.project), and the conformance suite's ExporterVectorSpec pins the value
-- against the cross-stack vector: on stock 2.4.3 that test is red.
exporterBinding :: TLS.Context -> IO (Maybe ByteString)
exporterBinding = TLS.getTLSExporter

-- ── the byte stream inside TLS ──────────────────────────────────────────────

-- | TLS application data as §4.0's ordered, reliable byte stream. A close_notify,
-- an EOF and an error all read as the stream ending — WHICH of them it was decides
-- nothing: truncation is decided by the transport messages' CLOSE alone.
tlsStream :: TLS.Context -> IO S.Stream
tlsStream ctx = do
  buf <- newIORef BS.empty
  let rcv n = go
        where
          go = do
            b <- readIORef buf
            if BS.length b >= n
              then do
                let (a, rest) = BS.splitAt n b
                writeIORef buf rest
                pure (Just a)
              else do
                r <- try (TLS.recvData ctx) :: IO (Either SomeException ByteString)
                case r of
                  Right chunk | not (BS.null chunk) -> writeIORef buf (b <> chunk) >> go
                  _ -> pure Nothing
      -- up to n bytes: what is held, or else ONE more record ('TLS.recvData'
      -- answers one record's application data; tls-2.4.3 Core.hs recvData13, read)
      some n = do
        b <- readIORef buf
        if not (BS.null b)
          then do
            let (a, rest) = BS.splitAt n b
            writeIORef buf rest
            pure (Just a)
          else do
            r <- try (TLS.recvData ctx) :: IO (Either SomeException ByteString)
            case r of
              Right chunk | not (BS.null chunk) -> writeIORef buf chunk >> some n
              _ -> pure Nothing
      snd' bs = void (try (TLS.sendData ctx (BL.fromStrict bs)) :: IO (Either SomeException ()))
  -- held: the rest of the last record, received and not yet handed out
  pure (S.Stream rcv snd' (BS.length <$> readIORef buf) (Just some))

-- | TLS close_notify, sent after this side has sent and received CLOSE. Bounded:
-- the package's client 'TLS.bye' may wait one RTT for a NewSessionTicket.
tlsBye :: TLS.Context -> IO ()
tlsBye ctx = void (try (timeout 2000000 (TLS.bye ctx)) :: IO (Either SomeException (Maybe ())))
