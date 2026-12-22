{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Transport (L4) — TCP, the channel (§4.0) and its bindings (§4.0a) over it, and the per-session serve loop
-- on GHC green threads ('forkIO') + STM (§1.6 framing, §4.8 inbound concurrency,
-- §6.11 reentry).
--
-- Every connection runs over a registered channel binding named by its address
-- (core §4.0a; 0.8.3.27): @ecs@ (ENTITY-CHANNEL-ECS.md, the floor), @tls13@
-- (ENTITY-CHANNEL-TLS13.md) or @plain@ (ENTITY-CHANNEL-PLAIN.md — a listener only
-- by the operator's opt-in, @-channel plain@, and a @plain://@ dialer). The §1.6 frame stream travels in the
-- session's @DATA@ messages; the reader reassembles frames across messages and a
-- frame is written as consecutive messages under the one write lock, each
-- encrypted and written in nonce order (§6.11 (a′)).
--
-- == Concurrency model
--
-- One reader green thread per session demultiplexes inbound frames by root type
-- (§4.1: the session is symmetric — either end sends EXECUTEs). An
-- EXECUTE_RESPONSE is routed to the awaiting outbound caller by @request_id@
-- through an STM-'TVar' pending map (§6.11 (b)); one that answers nothing
-- outstanding on this session is discarded and counted (§3.3). An admitted EXECUTE runs on its
-- OWN green thread (§4.8), so a handler that originates an outbound EXECUTE and
-- awaits its response does not block the reader.
--
-- == Close (§4.0, both directions)
--
-- A side that intends to close stops admitting (a later EXECUTE is answered
-- @503 session_closing@), sends CLOSE once nothing it admitted is unanswered, and
-- then reads and discards EXECUTEs. On the other end's CLOSE every request still
-- outstanding there was not admitted; this side answers what it admitted and sends
-- its own CLOSE. A transport that ends without both CLOSEs was truncated:
-- outstanding requests fail @connection_broken@ (§6.12). The drain is cut off at
-- 'drainDeadlineMs'.
--
-- == Bindings (core §4.0a and the three binding documents, 0.8.3.27)
--
-- Layer S (the transport messages, close) and layer A (the first frame,
-- @authenticate@) run unchanged over every binding. @ecs@ is ENTITY-CHANNEL-ECS.md over
-- TCP. @tls13@ is TLS 1.3 over TCP ('EntityCore.Tls13') with the same transport
-- messages carried in the clear inside it; its binding is the exporter, and after
-- both CLOSEs each end sends TLS close_notify. A dial names its binding by the
-- address (@tls13://host:port@, @plain://host:port@; bare or @ecs://@ is @ecs@); a
-- listener serves one. A dial that fails is never retried on another binding.
module EntityCore.Transport
  ( serveConnection
  , serveConnectionOn
  , Serve (..)
  , listenOn
  , acceptLoop
  , acceptLoopOn
  , dialSession
  , Binding (..)
  , dialSessionVia
  , parseDialAddress
  , dialAddress
  , dialResolver
  , Dialed (..)
  , ConnIOHandle
  , sendOver
  , sendOverWithin
  , sendRaw
  , closeSession
  , closeSessionClean
  , sessionEnded
  , pendingCount
  , discardCount
    -- * the client's response tap (channel-interop CHECKS.md §2.2)
  , tapEnable
  , tapMark
  , tapSince
  , sendRawPayload
  , Admission (..)
  , admission
  , socketStream
  , FrameRead (..)
  , readFirstFrame
    -- * test seams (production never writes them)
  , drainDeadlineRef
  , afterDecisionHook
  ) where

import Control.Concurrent (forkIO, newEmptyMVar, putMVar, takeMVar)
import Control.Concurrent.STM
import Control.Exception (SomeException, finally, mask_, try)
import Control.Monad (forever, unless, void, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.IORef
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe)
import Data.List (isInfixOf, isPrefixOf)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word64)
import Network.Socket
import Network.Socket.ByteString (recv, sendAll)
import System.Environment (lookupEnv)
import System.IO (hPutStrLn, stderr)
import System.IO.Unsafe (unsafePerformIO)
import System.Timeout (timeout)

import EntityCore.Codec.Error (CodecError (TooDeep))
import EntityCore.Identity (Identity (..))
import EntityCore.Model (Entity (..), Envelope (..), bytesField, entityOfCbor, envelopeName, field, textField, uintField)
import EntityCore.Peer
  ( ChannelKind (..)
  , Conn (..)
  , DialTarget (..)
  , OutboundResult (..)
  , Peer (..)
  , Remote (..)
  , admitHandshake
  , authDeadlineMs
  , dispatch
  , drainDeadlineMs
  , initiatorAuthenticate
  , isAuthenticate
  , isConnectUri
  , internalErrorResponse
  , newConn
  , nextSessionId
  , preEstablishmentBytes
  , chanSecure
  , recordConnection
  , registerPreAuth
  , responseAcceptable
  , signResponseEnv
  , releasePreAuth
  , responderFirstFrame
  , verifyResponderFrame
  )
import EntityCore.Session hiding (Stream (..))
import qualified EntityCore.Session as S
import qualified EntityCore.Tls13 as Tls
import EntityCore.Wire (FramingRefusal (..), envelopeOfFrame, errorResult, executeMemberRefusal, senderRefusal, frameHeader, frameOfEnvelope, makeResponse, maxFrame, parseFrameLength, preAdmissionRefusal, salvageIsResponse, salvageRequestId, salvageUriOperation)

-- ── the byte stream under the session ────────────────────────────────────────

-- | A TCP socket as §4.0's ordered, reliable byte stream. A reset or an EOF reads
-- as the stream ending; a failed write is swallowed (the reader sees the end). It
-- reads exactly what is asked, so it holds nothing.
socketStream :: Socket -> S.Stream
socketStream sock = S.Stream rcv snd' (pure 0) Nothing
  where
    rcv n = go BS.empty
      where
        go acc
          | BS.length acc >= n = pure (Just acc)
          | otherwise = do
              r <- try (recv sock (min 65536 (n - BS.length acc))) :: IO (Either SomeException ByteString)
              case r of
                Right chunk | not (BS.null chunk) -> go (acc <> chunk)
                _ -> pure Nothing
    snd' bs = void (try (sendAll sock bs) :: IO (Either SomeException ()))

-- ── per-session IO state ─────────────────────────────────────────────────────

data Reply = RReply Envelope | RBroken | RNotAdmitted

data ConnIO = ConnIO
  { ioPeer :: Peer
  , ioConn :: Conn
    -- ^ the session's state: its peer's identity is what a response is verified
    -- under (§3.3)
  , ioKind :: ChannelKind
    -- ^ the binding: on one that is not secure a received CLOSE proves only the
    -- end of the direction (§4.0 Close (3), 0.8.3.27)
  , ioChan :: Channel
  , ioSock :: Socket
  , ioBye :: IO ()
    -- ^ the binding's own clean close, once both CLOSEs crossed (@tls13@: TLS
    -- close_notify; @ecs@: nothing)
  , ioPending :: TVar (Map ByteString (Text, TVar (Maybe Reply)))
    -- ^ keyed by the outstanding request's NAME ('envelopeName', carried-request
    -- §3.3: a response is accepted only by @request@, so two authors'
    -- equal @request_id@s are told apart, and nothing matches by @request_id@
    -- alone), with its @request_id@: K-29-1 AL-4, §3.3 "a caller routes a response
    -- by @request_id@ … and verifies @request@" — BOTH must equal
  , ioEnded :: TVar Bool
    -- ^ the transport is gone
  , ioInflight :: TVar Int
    -- ^ ADMITTED inbound requests not yet answered (§4.0 Close, §4.11)
  , ioClosing :: TVar Bool
    -- ^ this side stopped admitting (§4.0 Close step 1)
  , ioPeerClosed :: TVar Bool
    -- ^ the other end's CLOSE was received
  , ioDiscards :: TVar Int
    -- ^ received responses DISCARDED (§3.3's caller test, AL-4's routing, AL-3's
    -- receive boundary): each answered nothing and wrote nothing back
  , ioTap :: TVar (Maybe (Int, [Maybe Envelope]))
    -- ^ OFF ('Nothing') unless a client asks ('tapEnable'): every frame the read loop
    -- reads once established, newest first, with its count — the decoded envelope,
    -- or 'Nothing' for one that does not decode. The only way a client reads a
    -- refusal that carries no @request@, which §3.3 has it discard. Never on in a
    -- serving peer (it grows with the session).
  }

makeConnIO :: Peer -> Conn -> ChannelKind -> Channel -> Socket -> IO () -> IO ConnIO
makeConnIO peer conn kind ch sock bye =
  ConnIO peer conn kind ch sock bye <$> newTVarIO Map.empty <*> newTVarIO False <*> newTVarIO 0 <*> newTVarIO False <*> newTVarIO False <*> newTVarIO 0 <*> newTVarIO Nothing

{-# NOINLINE dbgEnabled #-}
dbgEnabled :: Bool
dbgEnabled = unsafePerformIO (maybe False (const True) <$> lookupEnv "EC_DEBUG")

dbg :: String -> IO ()
dbg s = when dbgEnabled (hPutStrLn stderr ("[transport] " ++ s))

-- | TEST SEAM: the drain deadline a refused first @authenticate@ is bounded by,
-- in ms. Production never writes it; it stays the declared 'drainDeadlineMs'.
{-# NOINLINE drainDeadlineRef #-}
drainDeadlineRef :: IORef Int
drainDeadlineRef = unsafePerformIO (newIORef drainDeadlineMs)

-- | TEST SEAM: run at the responder's decision on the session's first
-- @authenticate@, before its answer is written (a stalled write, in a test).
-- Production never writes it; it stays @pure ()@.
{-# NOINLINE afterDecisionHook #-}
afterDecisionHook :: IORef (IO ())
afterDecisionHook = unsafePerformIO (newIORef (pure ()))

-- | Write one envelope as one frame, atomically (§6.11 (a′)). 'False' after this
-- side's CLOSE or on a dead transport.
writeEnvelope :: ConnIO -> Envelope -> IO Bool
writeEnvelope cio env = sendFrameBytes (ioChan cio) (frameOfEnvelope env)

-- ── reading frames off the session ───────────────────────────────────────────

data FrameRead
  = FrOk ByteString
  | -- | §4.10(a): the DECLARED length is over 'maxFrame'; the body is unread.
    FrOversize Int
  | -- | The other end's CLOSE, on a frame boundary.
    FrClosed
  | -- | The transport ended without a CLOSE, on a frame boundary: no frame was cut.
    FrEnded
  | -- | The transport ended mid-frame — a length prefix that never completed, or a
    -- body cut short (§4.11's framing row: a truncated frame, @400 invalid_request@).
    -- A frame cut by a CLOSE is 'FrBroken', never this.
    FrTruncated
  | -- | A malformed message, or a CLOSE inside a frame: end with no byte (§4.0).
    FrBroken

readFrameS :: Channel -> IO FrameRead
readFrameS ch = do
  h <- readPlain ch True 4
  case h of
    PlainOk hdr ->
      let len = parseFrameLength hdr
       in if len < 0 || len > maxFrame
            then pure (FrOversize len)
            else do
              b <- readPlain ch False len
              pure $ case b of
                PlainOk body -> FrOk body
                PlainEnded -> FrTruncated
                _ -> FrBroken
    PlainClosed -> pure FrClosed
    -- K-08r-1 (§4.11's framing row): ended with part of a length prefix received is
    -- a truncated frame; ended with nothing of the next frame received is the end.
    PlainEnded -> do
      held <- plainPeek ch 1
      pure (if BS.null held then FrEnded else FrTruncated)
    PlainBroken -> pure FrBroken

-- | The session's first frame, judged against §4.10(g) as P4 of
-- PROPOSAL-POST-0.8.3.42-A (DRAFT 3, refined by DRAFT 5) amends it: the bound counts every byte of the
-- session's input from its first, the binding's exchange included, "and counting
-- up to the end of the session's first authenticate frame, what follows it being
-- judged after that authenticate is decided". So what follows the frame — the rest
-- of the transport message carrying its tail included — is not counted, and stays
-- unread in the frame stream until the authenticate is decided (§4.2). A frame
-- whose end lies past the bound reads as the stream's end: no byte.
--
-- The exchange was counted, and cut, by the limited stream ('limitStream',
-- 'Tls.tlsServerCounted'); from here the budget is lifted and only counts, and this
-- reader judges. PROPOSAL-POST-0.8.3.42-A DRAFT 5 §4.10(g) (K-02b-2) fixes what is
-- counted: "counting through the transport message that carries the last byte of
-- the session's first authenticate, less the bytes of later frames that message
-- carries". So, at the frame's end: everything received — which ends at the end of
-- the message carrying that end, its framing and tag included (ecs: len16 ‖
-- AEAD(type ‖ body) ‖ 16-byte tag; tls13: the RECORD, 5-byte header, ciphertext,
-- inner type and tag, counted at the socket; plain: len16 ‖ type ‖ body) — less
-- what was received past the frame's end: the frame stream's remainder and what
-- the stream beneath holds. Reading stops once the input reaches the bound with
-- the frame still incomplete (its message can only end past it).
--
-- Holding (K-02b-3): nothing is received past that message before the frame is
-- judged and the authenticate decided. ecs and plain read one transport message
-- at a time, exactly; tls13 takes ONE record at a time ('S.pullUnit'), since a
-- clear message spans records.
--
-- BEFORE (until 2026-12-02, DRAFT 3): the count stopped at the frame's last byte —
-- ecs's tag was subtracted — so an authenticate whose last byte lay within (g) and
-- whose message ended past it was answered 200 (oracle row P4-c); and tls13 read
-- the whole clear message, holding up to ~48 KiB of records past the one carrying
-- the end before deciding (it also over-counted their 22-byte overheads). Before
-- that (until the DRAFT 3 build): the limited stream stayed on through the first
-- frame and cut any raw read that would pass the bound, so an authenticate sharing
-- a transport message with a large pipelined frame was never read (P4-a / P4-b).
readFirstFrame :: Channel -> IORef Int -> IO FrameRead
readFirstFrame ch budget = do
  left <- readIORef budget
  let before = preEstablishmentBytes - left -- the exchange's bytes
  writeIORef budget maxBound
  let received = (\b -> before + (maxBound - b)) <$> readIORef budget
      loop = do
        hdr <- plainPeek ch 4
        (inBuf, held) <- plainHeld ch
        spent <- received
        step (BS.length hdr == 4) (parseFrameLength hdr) inBuf held spent
      step whole len inBuf held spent
        | whole && (len < 0 || len > maxFrame) = pure (FrOversize len)
        | whole && inBuf >= 4 + len = do
            let counted = spent - (inBuf - (4 + len)) - held
            if counted > preEstablishmentBytes
              then dbg ("(g): the first frame ends at byte " ++ show counted ++ ", past the bound") >> pure FrEnded
              else readFrameS ch -- from the buffer: what follows stays unread
        | held == 0 && spent >= preEstablishmentBytes =
            -- incomplete, and every further byte is counted: its end is past (g)
            dbg "(g): the first frame is not complete at the bound" >> pure FrEnded
        | otherwise = pullUnit ch (inBuf == 0) >>= maybe loop (pure . frameOfPlain)
  loop
  where
    frameOfPlain r = case r of
      PlainClosed -> FrClosed
      PlainEnded -> FrEnded
      _ -> FrBroken

-- | Discard exactly @n@ bytes of the frame stream, in bounded chunks (§4.10(a):
-- never buffered whole). 'False' when the session ended first.
discardPlain :: Channel -> Int -> IO Bool
discardPlain ch = go
  where
    go 0 = pure True
    go n = do
      r <- readPlain ch False (min n 65536)
      case r of
        PlainOk b -> go (n - BS.length b)
        _ -> pure False

-- ── §6.11 demux ──────────────────────────────────────────────────────────────

-- | Route an inbound EXECUTE_RESPONSE to its awaiting caller (§3.3, §6.11 (b);
-- 0.8.3.27): it is accepted only if its wrapper is closed (the receive boundary,
-- already passed), it carries a signature whose @target@ is ITS ROOT by the
-- session's peer, and its @request@ names an envelope this caller sent and has not
-- had answered, under the request_id it was routed by. Anything else — an unsigned
-- response, one with no @request@, one whose only signature is a grant token's — is
-- DISCARDED and counted, nothing is written back, and the request stays
-- outstanding until its deadline (§6.12 @recv_timeout@): a forged response must not
-- end a wait it could not answer. On every binding: until the fold a bare response
-- was heard by its request_id over a secure binding (the switch 'foldTrigger', OFF;
-- removed at 0.8.3.27).
routeResponse :: ConnIO -> Envelope -> IO ()
routeResponse cio env = do
  mremote <- readIORef (connRemote (ioConn cio))
  verdict <- case mremote of
    Nothing -> pure (Left "no authenticated session peer")
    Just remote -> responseAcceptable (remotePeerEntity remote) env
  let rid = textField (envRoot env) "request_id"
  case verdict of
    -- §3.3: only for an envelope this caller sent AND has not had answered — the
    -- first accepted answer fills the slot; a second naming it is discarded.
    -- K-29-1 AL-4: and only when the response's request_id is the outstanding
    -- call's (§3.3: "routes a response by request_id … and verifies request").
    Right h -> do
      filled <- atomically $ do
        m <- readTVar (ioPending cio)
        case Map.lookup h m of
          Just (want, slot) | rid == Just want ->
            readTVar slot >>= maybe (writeTVar slot (Just (RReply env)) >> pure True) (const (pure False))
          _ -> pure False
      unless filled (discardResponse cio "names no outstanding call with this request_id, or already answered")
    Left why ->
      -- §3.3: a response with no @request@ ends nothing, signed or not, refusal or
      -- not ("no response is matched by request_id alone"). It is information only,
      -- and discarded.
      discardResponse cio why

-- | Discard a received response and count it (§3.3: "A caller SHOULD count the
-- responses it discards"). Nothing is written back.
discardResponse :: ConnIO -> String -> IO ()
discardResponse cio why = do
  atomically (modifyTVar' (ioDiscards cio) (+ 1))
  dbg ("response discarded: " ++ why)

-- | Resolve every outstanding request with @r@ (the other end's CLOSE: not
-- admitted; the transport's end: broken).
resolveAll :: ConnIO -> Reply -> STM ()
resolveAll cio r = do
  m <- readTVar (ioPending cio)
  mapM_ (\(_, slot) -> readTVar slot >>= maybe (writeTVar slot (Just r)) (const (pure ()))) (Map.elems m)

-- | §6.13(b) outbound primitive: register a reply slot, send, then wait for the
-- reader to fill it, the session to end, or THIS request's deadline (§6.11(c) —
-- a timer owned by the call, never a connection-wide one).
outboundWithin :: ConnIO -> Maybe Word64 -> Envelope -> IO OutboundResult
outboundWithin cio mdeadline request = do
  peerClosed <- readTVarIO (ioPeerClosed cio)
  -- Amendment DRAFT 2, D-6 / D-8: the sender rules, at the one point every
  -- outbound request passes — never an empty request_id, never a connect EXECUTE
  -- with an author or a capability. Refused before it is registered or written.
  case senderRefusal (envRoot request) of
    Just why -> pure (OutRefused why)
    Nothing -> outboundChecked cio mdeadline request peerClosed

outboundChecked :: ConnIO -> Maybe Word64 -> Envelope -> Bool -> IO OutboundResult
outboundChecked cio mdeadline request peerClosed =
  if peerClosed
    then pure OutNotAdmitted
    else do
      let requestHash = envelopeName request
      slot <- newTVarIO Nothing
      let rid = fromMaybe "" (textField (envRoot request) "request_id")
      atomically $ modifyTVar' (ioPending cio) (Map.insert requestHash (rid, slot))
      sent <- writeEnvelope cio request
      result <-
        if not sent
          then pure OutBroken
          else do
            expired <- case mdeadline of
              Nothing -> pure Nothing
              Just ms -> Just <$> registerDelay (fromIntegral ms * 1000)
            let awaitReply = do
                  mres <- readTVar slot
                  ended <- readTVar (ioEnded cio)
                  case mres of
                    Just (RReply env) -> pure (OutReply env)
                    Just RBroken -> pure OutBroken
                    Just RNotAdmitted -> pure OutNotAdmitted
                    Nothing -> if ended then pure OutBroken else retry
                awaitExpiry = case expired of
                  Nothing -> retry
                  Just t -> readTVar t >>= check >> pure OutTimedOut
            atomically (awaitReply `orElse` awaitExpiry)
      atomically $ modifyTVar' (ioPending cio) (Map.delete requestHash)
      pure result

-- | The transport is gone: wake every waiter.
markEnded :: ConnIO -> IO ()
markEnded cio = atomically $ do
  writeTVar (ioEnded cio) True
  resolveAll cio RBroken

-- | §4.11: the coded EXECUTE_RESPONSE for a frame refused before admission. An
-- empty @request_id@ is the best-effort uncorrelated form. Signed (§3.3). @mreq@ is
-- the envelope's name when the envelope passed the receive boundary, and 'Nothing'
-- for every refusal at or before it (§3.3, §4.11, 0.8.3.27: such a refusal
-- names no @request@ and ends nothing; it may carry a request_id it read).
refusePreAdmission :: ConnIO -> Maybe ByteString -> Text -> Int -> Text -> IO ()
refusePreAdmission cio mreq requestId status code = do
  env <- signResponseEnv (ioPeer cio) mreq (Envelope (makeResponse requestId status (errorResult Nothing code)) [])
  void (writeEnvelope cio env)

-- | A member-types refusal: 'refusePreAdmission' with the responder's identity added for a
-- request another author wrote (§3.3, below).
refuseMemberTypes :: ConnIO -> Envelope -> Text -> Int -> Text -> IO ()
refuseMemberTypes cio req requestId status code = do
  base <- withResponderIdentity (ioPeer cio) (ioConn cio) (envRoot req)
            (Envelope (makeResponse requestId status (errorResult Nothing code)) [])
  env <- signResponseEnv (ioPeer cio) (Just (envelopeName req)) base
  void (writeEnvelope cio env)

-- | core 0.8.4.20 §3.3 /The responder's identity/ (-M): a response that carries @request@ and
-- answers a request whose @author@ is not the session's peer carries the responder's identity
-- entity in @included@ — the 202, and every refusal from member types on. A refusal judged before
-- member types (the drain's 503 session_closing) is the session peer's own. The responder decides
-- from its own state: a request with no readable @author@, or a session with no peer yet, is not
-- another author's.
withResponderIdentity :: Peer -> Conn -> Entity -> Envelope -> IO Envelope
withResponderIdentity peer conn root env = do
  remote <- readIORef (connRemote conn)
  let me = idPeerEntity (peerIdentity peer)
  pure $ case (bytesField root "author", remote) of
    (Just a, Just r)
      | a /= remoteIdentity r
      , entHash me `notElem` map fst (envIncluded env) ->
          env {envIncluded = envIncluded env ++ [(entHash me, me)]}
    _ -> env

-- ── close (§4.0) ─────────────────────────────────────────────────────────────

-- | Stop admitting; send CLOSE once nothing admitted is unanswered (bounded by
-- the drain deadline).
beginClose :: ConnIO -> IO ()
beginClose cio = do
  already <- atomically $ do
    c <- readTVar (ioClosing cio)
    writeTVar (ioClosing cio) True
    pure c
  unless already $ void $ forkIO $ do
    deadline <- registerDelay (drainDeadlineMs * 1000)
    atomically $ do
      n <- readTVar (ioInflight cio)
      late <- readTVar deadline
      ended <- readTVar (ioEnded cio)
      check (n == 0 || late || ended)
    sendCloseMsg (ioChan cio)
    -- the drain is bounded: past the deadline the transport is cut off
    expired <- registerDelay (drainDeadlineMs * 1000)
    atomically $ readTVar expired >>= \e -> readTVar (ioEnded cio) >>= \d -> check (e || d)
    ended <- readTVarIO (ioEnded cio)
    unless ended $ void (try (close (ioSock cio)) :: IO (Either SomeException ()))

-- ── the established session's read loop ──────────────────────────────────────

-- | Read frames until the session ends. Answers when the transport is done with.
readLoop :: ConnIO -> (Envelope -> IO ()) -> IO ()
readLoop cio onExecute = loop
  where
    ch = ioChan cio
    loop = do
      fr <- readFrameS ch
      case fr of
        FrBroken -> dbg "malformed message: the session ends with no byte"
        FrEnded -> dbg "transport ended without CLOSE (truncated)"
        -- §4.11's framing row (core 0.8.4.11): "a truncated frame is one the
        -- transport ended mid-frame" — 400 invalid_request, §4.11's coded
        -- pre-admission refusal (best-effort, correlated by nothing: the frame was
        -- never read), then the session ends; the stream is desynchronized, so the
        -- close is forced. A frame cut by a CLOSE stays 'FrBroken': no byte.
        -- BEFORE (until 2026-12-08, K-08r-1): read as 'FrEnded', the session ended
        -- with no byte.
        FrTruncated -> do
          dbg "transport ended mid-frame: 400 invalid_request, then the session ends"
          sent <- closeSent ch
          unless sent $ do
            let (status, code) = preAdmissionRefusal (Left FrameTruncated)
            refusePreAdmission cio Nothing "" status code
        FrClosed -> do
          -- The other end's CLOSE (§4.0 Close step 3): every request of ours still
          -- outstanding there was not admitted. Answer what this side admitted,
          -- then send this side's CLOSE; the transport ends after both.
          -- Channel DRAFT 3 §3: on a binding that is not secure anyone on the
          -- path can write a CLOSE, so it proves only that the direction ended:
          -- outstanding requests are outcome-UNKNOWN, as after connection_broken.
          atomically $ do
            writeTVar (ioPeerClosed cio) True
            writeTVar (ioClosing cio) True
            resolveAll cio (if chanSecure (ioKind cio) then RNotAdmitted else RBroken)
          deadline <- registerDelay (drainDeadlineMs * 1000)
          atomically $ do
            n <- readTVar (ioInflight cio)
            late <- readTVar deadline
            check (n == 0 || late)
          sendCloseMsg ch
        FrOversize declared -> do
          -- §4.10(a) / §4.11: 413, correlated by nothing (the body is unread). The
          -- prefix completed, so the stream is resynchronized by discarding exactly
          -- the declared length, in bounded chunks ('discardPlain', never buffered
          -- whole), and the session continues (§4.11: "Continuing is therefore the
          -- only disposition that is conformant on every connection"; SUITE §7
          -- CORE-PREADMISSION-REFUSAL-1 (f) over member (c)).
          -- BEFORE (until 2026-12-09): an IDLE session (this side's in-flight count
          -- 0) was closed instead. The count drops when this side has WRITTEN its
          -- answer, so a request whose answer was still on its way to the caller
          -- read as idle and the session closed under the caller's 16 MiB write
          -- (oracle row session_layer.core_preadmission_multiplex_inflight_survives:
          -- "connection reset by peer"). Before establishment nothing changes:
          -- 'readFirstFrame' is not this loop.
          let (status, code) = preAdmissionRefusal (Left FrameTooLarge)
          refusePreAdmission cio Nothing "" status code
          okD <- discardPlain ch declared
          when okD loop
        FrOk payload -> do
          atomically $ modifyTVar' (ioTap cio) (fmap (\(n, l) -> (n + 1, either (const Nothing) Just (envelopeOfFrame payload) : l)))
          handleFrame payload
          loop
    handleFrame payload = case envelopeOfFrame payload of
      Left e
        -- K-29-1 AL-3: a frame that reads liberally as a response and fails the
        -- receive boundary is discarded and counted; NO frame goes back.
        | salvageIsResponse payload -> discardResponse cio ("response failed the receive boundary: " ++ show e)
        | otherwise -> do
            -- A complete frame the decoder refused: answered with the cause's code,
            -- correlated where the id is recoverable (§4.11), and the session continues.
            dbg ("envelopeOfFrame FAIL: " ++ show e)
            let (status, code) = preAdmissionRefusal (Right e)
            sent <- closeSent ch
            unless sent $ refusePreAdmission cio Nothing (fromMaybe "" (salvageRequestId payload)) status code
      Right env
        | entType (envRoot env) == "system/protocol/execute/response" -> routeResponse cio env
        | otherwise -> do
            sent <- closeSent ch
            closing <- readTVarIO (ioClosing cio)
            let rid = fromMaybe "" (textField (envRoot env) "request_id")
            case admission sent closing (envRoot env) of
              AdmitDiscard -> dbg "EXECUTE after this side's CLOSE: discarded, not admitted"
              AdmitRefuse 503 code -> refusePreAdmission cio (Just (envelopeName env)) rid 503 code
              AdmitRefuse status code -> refuseMemberTypes cio env rid status code
              Admit -> do
                atomically $ modifyTVar' (ioInflight cio) (+ 1)
                void (forkIO (onExecute env `finally` atomically (modifyTVar' (ioInflight cio) (subtract 1))))

-- | What the read loop does with an envelope that passed the receive boundary and
-- is not a response.
data Admission = AdmitDiscard | AdmitRefuse Int Text | Admit
  deriving (Eq, Show)

-- | The admission decision, given this side's CLOSE sent and this side closing.
-- After this side's CLOSE an EXECUTE is discarded; a closing side refuses it 503
-- session_closing; then a root whose fields do not type as an EXECUTE is 400
-- invalid_request (§5.2 member types / §3.3, F110; DRAFT 6/7: structure before the
-- signature, named by its envelope). K-29-1 AL-6: the mistyped refusal is judged
-- AFTER session_closing (it had been ahead of it) and BEFORE the address gate,
-- which runs in dispatch.
admission :: Bool -> Bool -> Entity -> Admission
admission sent closing root
  | sent = AdmitDiscard
  | closing && entType root == "system/protocol/execute" = AdmitRefuse 503 "session_closing"
  -- core 0.8.4.14 -L: member types' second code, a params under an unrun format, after
  -- every member is typed ('executeMemberRefusal').
  | Just code <- executeMemberRefusal root = AdmitRefuse 400 code
  | otherwise = Admit

-- | Dispatch one admitted inbound frame and write its response.
executeWith :: Peer -> Conn -> ConnIO -> Envelope -> IO ()
executeWith peer conn cio env = decideExecute peer conn cio env >>= id

-- | Decide one inbound frame ('dispatch'), returning the write of its answer
-- unrun: the responder's first @authenticate@ is decided under §4.10(f) and
-- answered after it.
decideExecute :: Peer -> Conn -> ConnIO -> Envelope -> IO (IO ())
decideExecute peer conn cio env = do
  -- Per-request isolation: an exception on one adversarial request does NOT tear
  -- down the session (§3.3 every EXECUTE receives a response).
  resp <- (try (dispatch peer conn env) :: IO (Either SomeException (Maybe Envelope)))
  let out = case resp of
        Right r -> r
        Left _ -> internalErrorResponse env
  pure $ case out of
    Just r ->
      withResponderIdentity peer conn (envRoot env) r
        >>= signResponseEnv peer (Just (envelopeName env))
        >>= void . writeEnvelope cio
    Nothing -> pure ()

-- | Run an established session to its end, then release the socket. A close in
-- which both CLOSEs crossed ends with the binding's own close (@tls13@:
-- close_notify) first; any other end is a cut.
runEstablished :: Peer -> Conn -> ConnIO -> IO ()
runEstablished peer conn cio = do
  readLoop cio (executeWith peer conn cio)
  bothClosed <- (&&) <$> readTVarIO (ioPeerClosed cio) <*> closeSent (ioChan cio)
  when bothClosed (ioBye cio)
  markEnded cio
  void (try (close (ioSock cio)) :: IO (Either SomeException ()))

-- ── the channel under the session ────────────────────────────────────────────

-- | A secured channel, before layer A: the transport-message channel, which
-- binding it is, its binding value, and the binding's clean close.
data Secured = Secured Channel ChannelKind ByteString (IO ())

-- | The binding a listener serves. 'Tls.TlsOpts' is what its TLS end accepts — the
-- binding's is 'Tls.defaultTlsOpts'; anything else is a test's non-conforming end.
data Serve = ServeEcs | ServeTls13 Tls.TlsOpts Tls.ServerCred | ServePlain

-- | The binding a dial uses (and, for @tls13@, what its TLS end offers).
data Binding = BindEcs | BindTls13 Tls.TlsOpts | BindPlain

-- | The responder's channel: the binding's exchange (@ENTITY-CHANNEL-ECS.md@ §2,
-- @ENTITY-CHANNEL-PLAIN.md@ §2, or the TLS 1.3 server handshake and its checks,
-- @ENTITY-CHANNEL-TLS13.md@ §2). The (g) byte bound counts every byte of the
-- session's input from its first, the binding's own exchange included (§4.10 (g),
-- 0.8.3.27) — for @tls13@ at the socket, under TLS ('Tls.tlsServerCounted').
secureResponder :: Serve -> IORef Int -> Socket -> IO (Either String Secured)
secureResponder serve budget sock = case serve of
  ServeEcs -> do
    let st = limitStream budget (socketStream sock)
    hs <- try (responderHandshake releaseOps st) :: IO (Either SomeException (Either String (Sess, ByteString)))
    case hs of
      Right (Right (sess, h)) -> do
        ch <- newChannel sess st
        pure (Right (Secured ch ChanEcs h (pure ())))
      Right (Left e) -> pure (Left ("handshake: " ++ e))
      Left e -> pure (Left ("handshake exception: " ++ show e))
  ServePlain -> do
    -- (g) counts from the first byte, the 36-byte exchange included (F106)
    let st = limitStream budget (socketStream sock)
    hs <- try (plainResponder st) :: IO (Either SomeException (Either String ByteString))
    case hs of
      Right (Right h) -> do
        ch <- newClearChannel st
        pure (Right (Secured ch ChanPlain h (pure ())))
      Right (Left e) -> pure (Left e)
      Left e -> pure (Left ("plain exception: " ++ show e))
  ServeTls13 o cred -> do
    r <- try (Tls.tlsServerCounted o cred budget sock) :: IO (Either SomeException (Either String (Tls.Context, ByteString)))
    secureTls r
  where
    secureTls r = case r of
      Right (Right (ctx, h)) -> do
        -- counted at the socket already, under TLS
        ch <- newClearChannel =<< Tls.tlsStream ctx
        pure (Right (Secured ch ChanTls13 h (Tls.tlsBye ctx)))
      Right (Left e) -> pure (Left e)
      Left e -> pure (Left ("tls exception: " ++ show e))

-- | The initiator's channel.
secureInitiator :: Binding -> Socket -> IO (Either String Secured)
secureInitiator b sock = case b of
  BindEcs -> do
    let st = socketStream sock
    hs <- initiatorHandshake releaseOps [suiteName] st
    case hs of
      Left e -> pure (Left e)
      Right (sess, h) -> do
        ch <- newChannel sess st
        pure (Right (Secured ch ChanEcs h (pure ())))
  BindPlain -> do
    let st = socketStream sock
    hs <- plainInitiator st
    case hs of
      Left e -> pure (Left e)
      Right h -> do
        ch <- newClearChannel st
        pure (Right (Secured ch ChanPlain h (pure ())))
  BindTls13 o -> do
    r <- try (Tls.tlsClient o sock) :: IO (Either SomeException (Either String (Tls.Context, ByteString)))
    case r of
      Right (Right (ctx, h)) -> do
        ch <- newClearChannel =<< Tls.tlsStream ctx
        pure (Right (Secured ch ChanTls13 h (Tls.tlsBye ctx)))
      Right (Left e) -> pure (Left e)
      Left e -> pure (Left ("tls exception: " ++ show e))

-- ── responder ────────────────────────────────────────────────────────────────

-- | Serve one accepted connection as the responder on @ecs@.
serveConnection :: Peer -> Socket -> IO ()
serveConnection = serveConnectionOn ServeEcs

-- | Serve one accepted connection as the responder (§4.0, §4.1, §4.2). Within the
-- (f) deadline: the channel, the first frame, and an @authenticate@. A session
-- that fails before its first frame, or whose first frame from the initiator is
-- anything but @authenticate@, ends with no byte (a CLOSE received before the
-- authenticate included: PROPOSAL-POST-0.8.3.42-A DRAFT 6 P7). A refused
-- @authenticate@ is answered, then this side's CLOSE is sent, then the session
-- drains, discarding what was pipelined behind it (DRAFT 6 §4.2).
serveConnectionOn :: Serve -> Peer -> Socket -> IO ()
serveConnectionOn serve peer sock = do
  setSocketOption sock NoDelay 1
  address <- either (const "") show <$> (try (getPeerName sock) :: IO (Either SomeException SockAddr))
  let hangUp = void (try (close sock) :: IO (Either SomeException ()))
  -- (e): counted until authenticated; past the bound the oldest is dropped
  ticket <- registerPreAuth peer hangUp
  admitted <- admitHandshake peer -- (h)
  if not admitted
    then releasePreAuth peer ticket >> hangUp
    else do
      budget <- newIORef preEstablishmentBytes -- (g)
      -- PROPOSAL-POST-0.8.3.42-A DRAFT 6 §4.10(f) (K-02c-3): "time from accept to
      -- the responder's decision on the session's first authenticate" — so the
      -- timeout ends here, at the decision, and nothing after it (the answer's
      -- write and the drain included) runs under it: 'preAuth' returns the answer
      -- decided and unwritten.
      -- BEFORE (until 2026-12-02): the answer was written inside this timeout.
      r <- timeout (authDeadlineMs * 1000) (secureResponder serve budget sock >>= either (\e -> dbg e >> pure Nothing) (preAuth budget)) -- (f)
      let afterDecision = readIORef afterDecisionHook >>= id -- test seam; production: no-op
      case r of
        Just (Just (conn, cio, True, answer)) -> do
          afterDecision
          answer
          releasePreAuth peer ticket
          writeIORef budget maxBound
          session <- nextSessionId peer
          writeIORef (connOutbound conn) (Just (outboundWithin cio))
          recordConnection peer conn session (T.pack address) True
          runEstablished peer conn cio `finally` recordConnection peer conn session "" False
        Just (Just (_, cio, False, answer)) -> do
          -- refused authenticate: decided, not yet answered. PROPOSAL-POST-0.8.3.42-A DRAFT 6
          -- §4.2 (K-02c-6): the responder "then closes as §4.0 closes a session: it
          -- sends CLOSE, then drains". The CLOSE is written HERE, before the first
          -- byte of the drain is read; 'beginClose' only marks the session closing
          -- (its own send is then a no-op, 'sendCloseMsg' sends once).
          -- BEFORE (until 2026-12-02): the CLOSE was left to 'beginClose''s forked
          -- thread while the drain began at once, so an initiator CLOSE already
          -- waiting behind the authenticate ended the drain and the transport before
          -- that thread ran: 401, then a bare transport end (20/20 on every binding,
          -- Draft6Spec "(O2)").
          -- §4.10(e) (K-02c-3 (v)): "a draining refused session still counts toward
          -- (e)" — its ticket is held through the drain, and (e) dropping it (the
          -- ticket's action closes the socket) ends the drain.
          -- BEFORE (until 2026-12-02): the ticket was released at the decision, so a
          -- draining session escaped (e) for up to the 30 s drain deadline.
          -- The drain deadline ('drainDeadlineMs', 30 s) runs FROM THE DECISION
          -- (K-02d-1, keystone's reading of PROPOSAL-POST-0.8.3.42-A DRAFT 6 §4.2:
          -- the drain deadline runs from the decision): ONE budget bounds the coded
          -- refusal's write, the CLOSE's write and the drain, and it is not restarted
          -- when the drain begins. Past it the transport ends, whatever was written.
          -- BEFORE (until 2026-12-02): from the drain's start — the refusal was
          -- written under (f) and the CLOSE under no deadline at all.
          writeIORef budget maxBound
          drainMs <- readIORef drainDeadlineRef -- test seam; production: 'drainDeadlineMs'
          _ <- timeout (drainMs * 1000) $ do
            afterDecision
            answer
            sendCloseMsg (ioChan cio)
            beginClose cio
            discardUntilEnd cio
          releasePreAuth peer ticket
          markEnded cio
          hangUp
        _ -> releasePreAuth peer ticket >> hangUp
  where
    preAuth budget (Secured ch chan h bye) = do
      conn <- newConn
      cio <- makeConnIO peer conn chan ch sock bye
      writeIORef (connBinding conn) h
      writeIORef (connChannel conn) chan
      first <- responderFirstFrame peer chan h
      _ <- writeEnvelope cio first
      -- (g) to the end of this frame; anything pipelined behind it is judged after
      -- it is decided (P4, PROPOSAL-POST-0.8.3.42-A DRAFT 3)
      fr <- readFirstFrame ch budget
      case fr of
        FrOk payload -> case envelopeOfFrame payload of
          Right env
            | isAuthenticate peer (envRoot env)
            , Just code <- executeMemberRefusal (envRoot env) -> do
                -- authenticate's place, its fields mistyped (or, core 0.8.4.14 -L, its
                -- params under an unrun format): refused before admission, named by its
                -- envelope (§3.3), then drain and close
                pure (Just (conn, cio, False, refusePreAdmission cio (Just (envelopeName env)) (fromMaybe "" (textField (envRoot env) "request_id")) 400 code))
            | isAuthenticate peer (envRoot env) -> do
                answer <- decideExecute peer conn cio env
                est <- readIORef (connEstablished conn)
                pure (Just (conn, cio, est, answer))
            -- §3.3 (0.8.3.27): a response is never answered — in authenticate's
            -- place it answers nothing outstanding, so it is discarded AND counted;
            -- like any frame but authenticate here, the session ends with no frame.
            | entType (envRoot env) == "system/protocol/execute/response" -> do
                discardResponse cio "pre-establishment response: answers nothing outstanding"
                pure Nothing
            | otherwise -> do
                dbg ("pre-establishment frame is not authenticate: " ++ show (envRoot env))
                pure Nothing -- §4.2: anything else, no frame
          Left e
            | salvageIsResponse payload -> do
                -- K-29-1 AL-3: a response in authenticate's place that fails the
                -- boundary is discarded, counted, and answers nothing; like any
                -- frame but authenticate here, the session ends with no frame.
                discardResponse cio ("pre-establishment response failed the receive boundary: " ++ show e)
                pure Nothing
          -- -41-B G1 (DRAFT 6): a frame refused before establishment for its nesting
          -- depth (§4.10(d)) ends the session with no byte, WHATEVER the frame: the
          -- bound is judged before its uri and operation can be read, so a coded
          -- answer would depend on how far the decoder had got.
          Left e@(TooDeep _) -> do
            dbg ("pre-establishment frame past the depth bound: " ++ show e)
            pure Nothing
          Left e
            | Just (uri, "authenticate") <- salvageUriOperation payload
            , isConnectUri peer uri -> do
                dbg ("pre-establishment authenticate refused: " ++ show e)
                -- An authenticate (by its uri and operation, §4.7 step 1a) refused
                -- before admission: the cause's code (§4.11 reaches authenticate),
                -- then drain and close.
                let (status, code) = preAdmissionRefusal (Right e)
                pure (Just (conn, cio, False, refusePreAdmission cio Nothing (fromMaybe "" (salvageRequestId payload)) status code))
            | otherwise -> do
                -- -41-B G1 (DRAFT 5): every other frame refused before establishment
                -- (bytes that do not decode, a root that is not an EXECUTE, a renew,
                -- anything whose uri and operation cannot be read) ends the session
                -- with no byte. BEFORE (until 2026-12-01): every refused frame here
                -- was answered with the cause's code, authenticate or not.
                dbg ("pre-establishment frame refused, not authenticate: " ++ show e)
                pure Nothing
        _ -> dbg "no frame after the first frame" >> pure Nothing
    -- PROPOSAL-POST-0.8.3.42-A DRAFT 5 §4.2 (K-02b-4): "the drain discards what it
    -- reads and holds none of it, so §4.10(g) does not end it: it ends at the
    -- initiator's CLOSE, at the transport's end, or at the drain deadline (§4.0)".
    -- So it drains TRANSPORT MESSAGES, never frames: nothing is assembled, no frame
    -- length is read, and no per-frame bound ends it. A malformed message ends it
    -- too (§4.0: the session ends). Bounded by 'drainDeadlineMs' above, from the decision.
    -- PROPOSAL-POST-0.8.3.42-A DRAFT 6 §4.2 (K-02c-3) closes the list: it "ends at
    -- the initiator's CLOSE (MsgClose), at the transport's end (MsgEnded), at a
    -- message §4.0 ends a session on (MsgBroken: fails the protection, an unknown
    -- type, a CLOSE with a body, anything after CLOSE), at the drain deadline
    -- ('drainDeadlineMs'), or when §4.10(e) drops the session (its ticket is held
    -- through the drain; the drop closes the socket, read here as MsgEnded), and at
    -- nothing else" — not (g) (the budget is lifted), not (f) (met at the decision,
    -- the drain runs outside its timeout), not a frame size. Each transport message
    -- is discarded as it is read, and no frame is assembled.
    -- BEFORE (until 2026-12-02): it read whole frames ('readFrameS'), holding up to
    -- 'maxFrame' (16 MiB) of each, and a frame header declaring past 'maxFrame'
    -- ended it, closing the transport with the initiator's input unread.
    discardUntilEnd cio = do
      let ch = ioChan cio
      plainDiscard ch
      m <- recvMsg ch
      case m of
        MsgData _ -> discardUntilEnd cio
        _ -> pure ()

-- | Listen on 127.0.0.1:port (0 = auto). Returns the socket + the bound port.
listenOn :: Int -> IO (Socket, Int)
listenOn port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrFlags = [AI_PASSIVE], addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
  sock <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
  setSocketOption sock ReuseAddr 1
  bind sock (addrAddress addr)
  listen sock 64
  bound <- socketPort sock
  pure (sock, fromIntegral bound)

acceptLoop :: Peer -> Socket -> IO ()
acceptLoop = acceptLoopOn ServeEcs

-- | Accept forever, serving every connection on the one binding @serve@.
acceptLoopOn :: Serve -> Peer -> Socket -> IO ()
acceptLoopOn serve peer sock = do
  installDialer peer
  forever $ do
    (conn, _) <- accept sock
    void (forkIO (serveConnectionOn serve peer conn))

-- | Give a serving peer its dialer ('peerDialer'): how dispatch-outbound reaches a
-- peer that is not the caller (keystone decision, 2026-12-10). A dial names the peer
-- ('DialPeer'), so §4.7's initiator checks hold — a responder whose proof names
-- another peer ends the session with no frame sent — and the address names its
-- binding ('parseDialAddress'). The established session is served like any other
-- ('runEstablished') and is not closed here; a failed establishment keeps nothing.
installDialer :: Peer -> IO ()
installDialer peer = writeIORef (peerDialer peer) (Just dial)
  where
    dial pid addr = do
      r <- dialAddress peer addr (DialPeer pid)
      pure (fmap dConn r)

-- ── initiator ────────────────────────────────────────────────────────────────

-- | Opaque handle on one session this peer is part of.
newtype ConnIOHandle = ConnIOHandle ConnIO

-- | An established session this peer dialed.
data Dialed = Dialed
  { dConn :: Conn
  , dHandle :: ConnIOHandle
  , dRemote :: Remote
  , dGrant :: Maybe (Entity, [(ByteString, Entity)])
    -- ^ the responder's grant: the authenticate response's @result@ and @included@
  , dAuthResponse :: Envelope
    -- ^ the accepted authenticate response (§3.3: signed, naming the request)
  , dAuthRequest :: ByteString
    -- ^ the name ('envelopeName') of the authenticate envelope it answered
  , dHello :: Entity
    -- ^ the responder's hello as it arrived (its declarations: @once_max_ms@, …)
  }

-- | Dial @host:port@ as the initiator (§4.0, §4.1, §4.7). A dial names a peer;
-- 'DialDiscover' authenticates whatever key answers and sends nothing after the
-- exchange until its caller accepts the received peer-id. The responder is
-- authenticated by §4.7's eight checks before this peer identifies itself; any
-- failure ends the session with no frame. Then @authenticate@, and the session is
-- established when the responder accepts it. This side serves the responder's
-- EXECUTEs on the same session (§4.1: symmetric).
dialSession :: Peer -> String -> Int -> DialTarget -> IO (Either String Dialed)
dialSession = dialSessionVia BindEcs

-- | A dial address names its binding (proposal §4.3): @tls13://host:port@ is
-- @tls13@; @ecs://host:port@ or a bare @host:port@ is @ecs@. No bytes choose.
parseDialAddress :: String -> Either String (Binding, String, Int)
parseDialAddress a
  | "tls13://" `isPrefixOf` a = hostPort (BindTls13 Tls.defaultTlsOpts) (drop 8 a)
  | "ecs://" `isPrefixOf` a = hostPort BindEcs (drop 6 a)
  | "plain://" `isPrefixOf` a = hostPort BindPlain (drop 8 a)
  | "://" `isInfixOf` a = Left ("unknown binding in " ++ show a)
  | otherwise = hostPort BindEcs a
  where
    hostPort b hp = case break (== ':') (reverse hp) of
      (rp, ':' : rh) | not (null rp), all (`elem` ['0' .. '9']) rp, not (null rh) ->
        Right (b, unbracket (reverse rh), read (reverse rp))
      _ -> Left ("not host:port: " ++ show hp)
    unbracket h = case h of
      '[' : rest | not (null rest), last rest == ']' -> init rest
      _ -> h

-- | Dial an address (see 'parseDialAddress').
dialAddress :: Peer -> String -> DialTarget -> IO (Either String Dialed)
dialAddress peer addr target = case parseDialAddress addr of
  Left e -> pure (Left e)
  Right (b, host, port) -> dialSessionVia b peer host port target

-- | How a dial turns a host into addresses. A seam for the test of §4.10(i)'s bound over
-- resolution; nothing in the peer sets it.
{-# NOINLINE dialResolver #-}
dialResolver :: IORef (String -> Int -> IO [AddrInfo])
dialResolver = unsafePerformIO . newIORef $ \host port ->
  getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just host) (Just (show port))

-- | 'dialSession' over the binding @b@.
dialSessionVia :: Binding -> Peer -> String -> Int -> DialTarget -> IO (Either String Dialed)
dialSessionVia b peer host port target = do
  resolve <- readIORef dialResolver
  sockRef <- newIORef Nothing
  let hangUp = readIORef sockRef >>= maybe (pure ()) (\s -> void (try (close s) :: IO (Either SomeException ())))
      -- -41-B G14 (§4.10(i), DRAFT 7): the dial is bounded from its START to a verified
      -- authenticate response, the transport's connect and the binding's exchange
      -- included, at the declared 10 s ('authDeadlineMs'). Past it the dial fails.
      -- BEFORE (until 2026-12-01): the TCP connect ran outside the bound, so a
      -- counterpart that never completed the connect held the dial for the OS's own
      -- connect timeout.
      -- 0.8.4 §4.10(i) (-41-B DRAFT 11): resolving the counterpart's address is inside
      -- the bound too. The lookup runs on its own thread and the dial waits on it in
      -- 'takeMVar', which 'timeout' interrupts: 'getAddrInfo' is a foreign call, and an
      -- exception thrown at a thread inside one waits for the call to return.
      -- BEFORE (until 2026-12-02): 'getAddrInfo' ran before the clock started, so a
      -- resolver that never answered held the dial for as long as it kept silent.
      establish = do
        mv <- newEmptyMVar
        _ <- forkIO (try (resolve host port) >>= putMVar mv)
        ra <- takeMVar mv
        case ra :: Either SomeException [AddrInfo] of
          Left e -> pure (Left ("resolve: " ++ show e))
          Right [] -> pure (Left ("resolve: no address for " ++ host))
          Right (addr : _) -> do
            sock <- mask_ $ do
              s <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
              writeIORef sockRef (Just s)
              pure s
            c <- try (connect sock (addrAddress addr)) :: IO (Either SomeException ())
            case c of
              Left e -> pure (Left ("connect: " ++ show e))
              Right () -> do
                setSocketOption sock NoDelay 1
                secureInitiator b sock >>= either (pure . Left) (initiate sock)
  r <- timeout (authDeadlineMs * 1000) establish
  case r of
    Just (Right d) -> pure (Right d)
    Just (Left e) -> hangUp >> pure (Left e)
    Nothing -> hangUp >> pure (Left "dial: deadline")
  where
    initiate sock (Secured ch chan h bye) = do
      fr <- readFrameS ch
      case fr of
        FrOk payload -> case envelopeOfFrame payload of
          Left _ -> pure (Left "first frame does not decode")
          Right env -> do
            let dialed = case target of DialPeer pid -> Just pid; DialDiscover _ -> Nothing
            case verifyResponderFrame chan h dialed env of
              Left why -> pure (Left ("responder not authenticated: " ++ why))
              Right remote -> do
                accepted <- case target of
                  DialPeer _ -> pure True
                  DialDiscover ok' -> ok' (remotePeerId remote)
                if not accepted
                  then pure (Left "discovery dial: the caller did not accept the peer")
                  else authenticateAs sock ch chan h bye remote (envRoot env)
        _ -> pure (Left "no first frame")
    authenticateAs sock ch chan h bye remote hello = do
      conn <- newConn
      cio <- makeConnIO peer conn chan ch sock bye
      writeIORef (connBinding conn) h
      writeIORef (connChannel conn) chan
      writeIORef (connRemote conn) (Just remote)
      writeIORef (connOutbound conn) (Just (outboundWithin cio))
      _ <- forkIO (runEstablished peer conn cio)
      auth <- initiatorAuthenticate peer chan h remote "authenticate-1"
      res <- outboundWithin cio (Just (fromIntegral authDeadlineMs)) auth
      case res of
        OutReply env
          | uintField (envRoot env) "status" == Just 200 -> do
              writeIORef (connEstablished conn) True
              let result = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
              writeIORef (connPeerGrant conn) result
              session <- nextSessionId peer
              recordConnection peer conn session (T.pack host <> ":" <> T.pack (show port)) True
              -- §3.13 / close-out B C-2: the entry lives as long as its session —
              -- the initiator's is removed when the session ends, however it ends.
              _ <- forkIO (atomically (readTVar (ioEnded cio) >>= check) >> recordConnection peer conn session "" False)
              pure (Right (Dialed conn (ConnIOHandle cio) remote ((\g -> (g, envIncluded env)) <$> result) env (envelopeName auth) hello))
          | otherwise -> do
              beginClose cio
              pure (Left ("authenticate refused: " ++ show (uintField (envRoot env) "status")))
        _ -> do
          markEnded cio
          pure (Left "authenticate: no response")

-- | Send an EXECUTE envelope on a session, awaiting the correlated
-- EXECUTE_RESPONSE by @request_id@ (§6.11 demux).
sendOver :: ConnIOHandle -> Envelope -> IO (Maybe Envelope)
sendOver h env = do
  r <- sendOverWithin h Nothing env
  pure $ case r of
    OutReply e -> Just e
    _ -> Nothing

-- | 'sendOver' with a per-request deadline in ms (§6.11(c)).
sendOverWithin :: ConnIOHandle -> Maybe Word64 -> Envelope -> IO OutboundResult
sendOverWithin (ConnIOHandle cio) = outboundWithin cio

-- | Write one envelope as a frame with no reply expected (test surface).
sendRaw :: ConnIOHandle -> Envelope -> IO Bool
sendRaw (ConnIOHandle cio) = writeEnvelope cio

-- | Close the session from this side (§4.0 Close) and wait for its end.
closeSession :: ConnIOHandle -> IO ()
closeSession (ConnIOHandle cio) = do
  beginClose cio
  atomically (readTVar (ioEnded cio) >>= check)

-- | 'closeSession', answering whether the close was clean: this side's CLOSE sent
-- AND the other end's received. Anything else was a truncation (§4.0).
closeSessionClean :: ConnIOHandle -> IO Bool
closeSessionClean h@(ConnIOHandle cio) = do
  closeSession h
  (&&) <$> readTVarIO (ioPeerClosed cio) <*> closeSent (ioChan cio)

-- | Has the session ended?
sessionEnded :: ConnIOHandle -> IO Bool
sessionEnded (ConnIOHandle cio) = readTVarIO (ioEnded cio)

-- | How many outbound requests await a reply on this session (test surface).
pendingCount :: ConnIOHandle -> IO Int
pendingCount (ConnIOHandle cio) = Map.size <$> readTVarIO (ioPending cio)

-- | How many received responses this session discarded (test surface, AL-3/AL-4).
discardCount :: ConnIOHandle -> IO Int
discardCount (ConnIOHandle cio) = readTVarIO (ioDiscards cio)

-- | Turn on this session's response tap ('ioTap'); a no-op when it is on.
tapEnable :: ConnIOHandle -> IO ()
tapEnable (ConnIOHandle cio) = atomically $ modifyTVar' (ioTap cio) (maybe (Just (0, [])) Just)

-- | How many frames the tap has seen (0 while it is off).
tapMark :: ConnIOHandle -> IO Int
tapMark (ConnIOHandle cio) = maybe 0 fst <$> readTVarIO (ioTap cio)

-- | The frames the tap saw after @mark@, oldest first.
tapSince :: ConnIOHandle -> Int -> IO [Maybe Envelope]
tapSince (ConnIOHandle cio) mark = do
  t <- readTVarIO (ioTap cio)
  pure $ case t of
    Nothing -> []
    Just (n, l) -> reverse (take (n - mark) l)

-- | Write one frame whose payload is the given bytes, as given (a client writing
-- what no conformant encoder would: an envelope with an extra key, an @included@
-- with no entries, a key that does not bind). 'False' after this side's CLOSE.
sendRawPayload :: ConnIOHandle -> ByteString -> IO Bool
sendRawPayload (ConnIOHandle cio) payload = sendFrameBytes (ioChan cio) (frameHeader (BS.length payload) <> payload)
