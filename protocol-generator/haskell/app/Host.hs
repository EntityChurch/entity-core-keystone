{-# LANGUAGE OverloadedStrings #-}

-- | Standalone peer host — the runnable target for S4 conformance. Boots one
-- 'Peer' listener on a TCP port and blocks, so the entity-core-go @validate-peer@
-- oracle can drive the live wire surface. Twin of the C# @Host@, the TS @host.ts@,
-- and the OCaml @bin/host.ml@.
--
-- @
--   --port N               listen port (default 7777; 0 = auto-assign)
--   --name NAME            load a persistent Ed25519 identity from the standard
--                          on-disk location ~\/.entity\/peers\/NAME\/keypair (the
--                          entity-core PEM keypair: a base64-encoded 32-byte seed
--                          between BEGIN\/END ENTITY PRIVATE KEY lines — the same
--                          convention the Go entity-peer --name and peer-manager
--                          use). Without --name a fixed test seed is used.
--   --debug-open-grants    DEPRECATED (v7.74; removed v7.75): select the
--                          degenerate `default -> *` seed policy.
--   --seed-policy FILE     (next increment; A-HS-011) a seed-policy JSON file.
--   --validate             conformance build (GUIDE-CONFORMANCE §7a): register the
--                          system/validate/* test-handlers. OFF by default.
--   -channel ecs|tls13|plain  (spike) the one binding the listener serves; default
--                          ecs. `plain` is the operator's opt-in (ENTITY-CHANNEL-PLAIN.md §4 rule 3).
--   -sign-responses=false  (spike, BENCH ONLY) send responses unsigned (§3.3 off).
--   -verify-responses=false (spike, BENCH ONLY) accept responses unverified.
--   -check ADDRESS         the channel-interop client: every row of
--                          protocol-generator/shared/channel-interop/CHECKS.md (24), one line each.
--   -dial-probe ADDRESS    (spike) a one-shot client instead of a listener: dial
--                          ADDRESS (tls13://, plain://, ecs://host:port or bare
--                          host:port) under a fresh identity, authenticate, send
--                          connect:renew, close (CLOSE both ways, then the binding's
--                          own close), print ONE line and exit 0 on ok:
--                            dial-probe: ok channel=<b> responder=<peer_id> status=<n> signed=yes
--                            dial-probe: FAIL <reason>
-- @
module Main (main) where

import Control.Concurrent (forkIO, threadDelay)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Exception (SomeException, try)
import Control.Monad (forM_)
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC
import Data.IORef (modifyIORef', newIORef, readIORef, writeIORef)
import Data.Text (Text)
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64)
import Data.Word (Word8)
import System.Environment (getArgs, lookupEnv)
import System.Exit (exitFailure, exitSuccess, exitWith, ExitCode (ExitFailure))
import System.IO (hPutStrLn, hSetBuffering, stderr, stdout, BufferMode (LineBuffering))
import System.IO.Error (catchIOError)
import System.Timeout (timeout)
import qualified Data.Text as T

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity, verifySignature)
import EntityCore.Model (Entity (..), Envelope (..), bytesField, entityOfCbor, entityToCbor, envelopeName, envelopeToCbor, field, makeEntity, textField, uintField)
import EntityCore.Peer (Conn (..), DialTarget (..), OutboundResult (..), Peer (..), Remote (..), channelName, createPeer, responseAcceptable, responseSignedBy, signResponsesRef, verifyResponsesRef, withFields)
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Tls13 as Tls
import EntityCore.Transport (Dialed (..), Serve (..), acceptLoopOn, closeSession, closeSessionClean, dialAddress, listenOn, parseDialAddress, sendOver, sendOverWithin, sendRawPayload, tapEnable, tapMark, tapSince)
import EntityCore.Wire (makeConnectExecute, makeExecuteTo, makeResponse)

-- | Fixed 32-byte Ed25519 seed → stable peer identity across runs (no --name).
defaultSeed :: BC.ByteString
defaultSeed = BC.replicate 32 '\x11'

-- | Decode standard-alphabet base64, ignoring whitespace and padding. Returns
-- 'Nothing' on an invalid character. Hand-rolled (no base64 package is available
-- in the sealed-offline store; depends only on bytestring, already a host dep).
b64Decode :: BC.ByteString -> Maybe B.ByteString
b64Decode = go 0 0 [] . BC.unpack
  where
    val :: Char -> Int
    val c
      | c >= 'A' && c <= 'Z' = fromEnum c - 65
      | c >= 'a' && c <= 'z' = fromEnum c - 71
      | c >= '0' && c <= '9' = fromEnum c + 4
      | c == '+' = 62
      | c == '/' = 63
      | otherwise = -1
    -- acc/bits accumulate sextets; emit a byte once >= 8 bits are buffered.
    go :: Int -> Int -> [Word8] -> [Char] -> Maybe B.ByteString
    go _ _ out [] = Just (B.pack (reverse out))
    go acc bits out (c : rest)
      | c `elem` (" \t\r\n=" :: String) = go acc bits out rest
      | v < 0 = Nothing
      | bits' >= 8 =
          let bits'' = bits' - 8
              byte = fromIntegral ((acc' `shiftR` bits'') .&. 0xff)
          in go acc' bits'' (byte : out) rest
      | otherwise = go acc' bits' out rest
      where
        v = val c
        acc' = (acc `shiftL` 6) .|. v
        bits' = bits + 6

-- | Load the 32-byte Ed25519 seed from the standard on-disk keypair (Go
-- entity-peer --name / peer-manager): ~\/.entity\/peers\/NAME\/keypair, a PEM
-- whose body is base64(seed) between BEGIN\/END ENTITY PRIVATE KEY lines.
loadSeedFromName :: String -> IO BC.ByteString
loadSeedFromName name = do
  home <- maybe "/root" id <$> lookupEnv "HOME"
  let path = home ++ "/.entity/peers/" ++ name ++ "/keypair"
  contents <-
    BC.readFile path `catchIOError` \e -> do
      hPutStrLn stderr ("error: --name " ++ name ++ ": " ++ show e)
      exitWith (ExitFailure 2)
  let body = BC.concat [l | l <- BC.lines contents, not (BC.isPrefixOf "-" l)]
  case b64Decode body of
    Just s | B.length s == 32 -> pure s
    Just s -> do
      hPutStrLn stderr
        ("error: --name " ++ name ++ ": expected a 32-byte seed, got "
          ++ show (B.length s) ++ " bytes")
      exitWith (ExitFailure 2)
    Nothing -> do
      hPutStrLn stderr ("error: --name " ++ name ++ ": malformed base64 keypair body")
      exitWith (ExitFailure 2)

data Opts = Opts
  { optPort :: Int
  , optOpen :: Bool
  , optValidate :: Bool
  , optSeed :: BC.ByteString
  , optChannel :: String
  , optDialProbe :: Maybe String
  , optCheck :: Maybe String
  }

parse :: [String] -> IO Opts
parse = go (Opts 7777 False False defaultSeed "ecs" Nothing Nothing)
  where
    go o [] = pure o
    go o (flag : rest)
      | flag `elem` ["-sign-responses=false", "--sign-responses=false"] = writeIORef signResponsesRef False >> go o rest
      | flag `elem` ["-verify-responses=false", "--verify-responses=false"] = writeIORef verifyResponsesRef False >> go o rest
      | flag `elem` ["-sign-responses=true", "--sign-responses=true", "-verify-responses=true", "--verify-responses=true"] = go o rest
    go o (flag : c : rest)
      | flag `elem` ["-channel", "--channel"] =
          if c `elem` ["ecs", "tls13", "plain"]
            then go o {optChannel = c} rest
            else hPutStrLn stderr ("error: -channel " ++ c ++ ": not ecs, tls13 or plain") >> exitWith (ExitFailure 2)
      | flag `elem` ["-dial-probe", "--dial-probe"] = go o {optDialProbe = Just c} rest
      | flag `elem` ["-check", "--check"] = go o {optCheck = Just c} rest
    go o ("--port" : n : rest) = go o {optPort = read n} rest
    go o ("--name" : n : rest) = do
      s <- loadSeedFromName n
      go o {optSeed = s} rest
    go o ("--debug-open-grants" : rest) = do
      hPutStrLn stderr "warning: --debug-open-grants is DEPRECATED (v7.74 §6.9a; removed v7.75) — it now selects the degenerate `default -> *` seed policy. Prefer --seed-policy."
      go o {optOpen = True} rest
    go o ("--validate" : rest) = go o {optValidate = True} rest
    go _ (h : _) | h `elem` ["-h", "--help"] = do
      putStrLn "usage: host [--port N] [--name NAME] [--debug-open-grants] [--validate] [-channel ecs|tls13|plain] [-sign-responses=false]\n       host [-verify-responses=false] -dial-probe ADDRESS\n       host -check ADDRESS"
      exitSuccess
    go _ (arg : _) = do
      hPutStrLn stderr ("error: unknown argument '" ++ arg ++ "'")
      exitFailure

main :: IO ()
main = do
  hSetBuffering stdout LineBuffering
  opts <- getArgs >>= parse
  case (optCheck opts, optDialProbe opts) of
    (Just a, _) -> checkMode a
    (_, Just a) -> dialProbe a
    _ -> listener opts

listener :: Opts -> IO ()
listener opts = do
  let policy = if optOpen opts then SeedPolicyDebugOpen else SeedPolicyStandard
  peer <- createPeer (optSeed opts) policy (optValidate opts)
  serve <- case optChannel opts of
    "tls13" -> ServeTls13 Tls.defaultTlsOpts <$> Tls.newServerCred
    "plain" -> pure ServePlain
    _ -> pure ServeEcs
  (sock, bound) <- listenOn (optPort opts)
  -- CHECKS.md §1.1: exactly "LISTENING <port>" on stdout; the rest to stderr
  putStrLn ("LISTENING " ++ show bound)
  hPutStrLn stderr $
    "listening on 127.0.0.1:" ++ show bound
      ++ " peer_id="
      ++ T.unpack (peerLocal peer)
      ++ " open_grants="
      ++ show (optOpen opts)
      ++ " validate="
      ++ show (optValidate opts)
      ++ (if optChannel opts == "ecs" then "" else " channel=" ++ optChannel opts)
  acceptLoopOn serve peer sock

-- | The one-shot dial probe (spike §5): an ordinary initiator under a fresh
-- identity, one connect:renew, a clean close, one line.
dialProbe :: String -> IO ()
dialProbe addr = do
  r <- try (timeout (30 * 1000000) probe) :: IO (Either SomeException (Maybe (Either String String)))
  case r of
    Right (Just (Right line)) -> putStrLn ("dial-probe: ok " ++ line) >> exitSuccess
    Right (Just (Left why)) -> failWith why
    Right Nothing -> failWith "timed out"
    Left e -> failWith ("exception: " ++ show e)
  where
    failWith why = putStrLn ("dial-probe: FAIL " ++ why) >> exitWith (ExitFailure 1)
    probe = case parseDialAddress addr of
      Left e -> pure (Left e)
      Right _ -> do
        seed <- getRandomBytes 32
        peer <- createPeer seed SeedPolicyStandard False
        dialed <- dialAddress peer addr (DialDiscover (const (pure True)))
        case dialed of
          Left e -> pure (Left ("dial: " ++ e))
          Right d -> do
            chan <- readIORef (connChannel (dConn d))
            -- K-1 and K-2 were checked on the responder's proof by the dial itself
            -- (verifyResponderFrame); §3.3 on the renew response here, explicitly.
            let renew = makeConnectExecute "probe-renew" "renew" (makeEntity "primitive/any" (VMap []))
            resp <- sendOver (dHandle d) (Envelope renew [])
            signedOk <- case resp of
              Nothing -> pure False
              Just env -> do
                v <- responseAcceptable (remotePeerEntity (dRemote d)) env
                pure (v == Right (envelopeName (Envelope renew [])))
            clean <- closeSessionClean (dHandle d)
            pure $ case resp >>= \env -> uintField (envRoot env) "status" of
              Nothing -> Left "connect:renew: no response"
              Just st
                | not signedOk -> Left "connect:renew: the response is not signed by the responder or does not name the request (§3.3)"
                | not clean -> Left "close: the session ended without CLOSE both ways"
                | otherwise ->
                    Right
                      ( "channel=" ++ T.unpack (channelName chan)
                          ++ " responder="
                          ++ T.unpack (remotePeerId (dRemote d))
                          ++ " status="
                          ++ show st
                          ++ " signed=yes"
                      )

-- ── -check (spike §5.2; rows re-derived from core 0.8.3.28) ───────────────────

-- | A session's credential: the identity, its granted token, the token's
-- signature and the granter (the responder).
data Cred = Cred
  { crIdent :: Identity
  , crToken :: Entity
  , crTokSig :: Entity
  , crGranter :: Entity
  }

credOf :: Identity -> Dialed -> Maybe Cred
credOf ident d = do
  (result, inc) <- dGrant d
  th <- bytesField result "token"
  token <- lookup th inc
  -- Post-0.8.3.29 DRAFT 2 F160 items 1/6: the token's signature carried forward is
  -- one by the granter that VERIFIES — never the first signature over the token,
  -- which anyone who could add to included chose.
  let granter = remotePeerEntity (dRemote d)
  sig <- case [e | (_, e) <- inc, entType e == "system/signature", bytesField e "target" == Just th, bytesField e "signer" == Just (entHash granter), verifySignature e granter] of
    (e : _) -> Just e
    _ -> Nothing
  pure (Cred ident token sig granter)

nowMsH :: IO Word64
nowMsH = round . (* 1000) <$> getPOSIXTime

-- | An authored EXECUTE at @/<responder>/system/tree@ (CHECKS.md §1.3: the target),
-- operation @op@, resource @system/type/system/peer@, authored by @author@ and
-- presenting @capCred@'s token, plus @extra@ data members.
authoredOp :: Text -> Text -> Cred -> Cred -> Text -> [(Value, Value)] -> Envelope
authoredOp op audience author capCred rid extra =
  let ident = crIdent author
      params = makeEntity "primitive/any" (VMap [])
      res = VMap [(VText "targets", VArray [VText "system/type/system/peer"])]
      exec0 = makeExecuteTo (Just audience) rid ("/" <> audience <> "/system/tree") op params (Just res) (idIdentityHash ident) (Just (entHash (crToken capCred)))
      exec = withFields exec0 extra
      sig = signEntity ident exec
   in Envelope
        exec
        [ (idIdentityHash ident, idPeerEntity ident)
        , (entHash sig, sig)
        , (entHash (crToken capCred), crToken capCred)
        , (entHash (crTokSig capCred), crTokSig capCred)
        , (entHash (crGranter capCred), crGranter capCred)
        ]

-- | The row's *get*.
authoredGet :: Text -> Cred -> Cred -> Text -> [(Value, Value)] -> Envelope
authoredGet = authoredOp "get"

statusCode :: Envelope -> (Int, Maybe Text)
statusCode env =
  ( maybe (-1) fromIntegral (uintField (envRoot env) "status")
  , field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor >>= (`textField` "code")
  )

showSC :: (Int, Maybe Text) -> String
showSC (st, c) = show st ++ maybe "" (\x -> " " ++ T.unpack x) c

-- | A fresh request_id under a row's prefix (§3.2: unique among the author's
-- requests; two runs against one responder must not collide).
freshRid :: Text -> IO Text
freshRid prefix = do
  b <- getRandomBytes 8 :: IO B.ByteString
  pure (prefix <> "-" <> T.pack (concatMap hex2 (B.unpack b)))
  where
    hex2 w = [digit (w `shiftR` 4), digit (w .&. 15)]
    digit d = "0123456789abcdef" !! fromIntegral d

-- | The envelope's wire map with its @included@ map edited (keys need not bind;
-- the encoder re-sorts, so the frame stays canonical).
encodeWithIncluded :: Envelope -> ([(Value, Value)] -> [(Value, Value)]) -> B.ByteString
encodeWithIncluded env edit =
  let inc0 = [(VBytes k, entityToCbor e) | (k, e) <- envIncluded env]
   in encode (VMap [(VText "root", entityToCbor (envRoot env)), (VText "included", VMap (edit inc0))])

checkMode :: String -> IO ()
checkMode addr = do
  results <- newIORef (0 :: Int, 0 :: Int)
  let report ok name detail = do
        putStrLn ("check: " ++ (if ok then "PASS " else "FAIL ") ++ name ++ " " ++ detail)
        modifyIORef' results (\(p, f) -> if ok then (p + 1, f) else (p, f + 1))
      finish = do
        (p, f) <- readIORef results
        putStrLn ("check: done " ++ show p ++ " pass, " ++ show f ++ " fail")
        if f == 0 && p > 0 then exitSuccess else exitWith (ExitFailure 1)
      dialFresh = do
        seed <- getRandomBytes 32
        let ident = either error id (identityOfSeed seed)
        peer <- createPeer seed SeedPolicyStandard False
        d <- dialAddress peer addr (DialDiscover (const (pure True)))
        pure (ident, d)
  r <- try (timeout (160 * 1000000) (body report dialFresh)) :: IO (Either SomeException (Maybe ()))
  case r of
    Right (Just ()) -> pure ()
    Right Nothing -> report False "deadline" "the check run did not finish in 160 s"
    Left e -> report False "exception" (show e)
  finish
  where
    body report dialFresh = do
      (identA, da) <- dialFresh
      case da of
        Left e -> do
          report False "setup" ("dial: " ++ e)
        Right d -> do
          chan <- readIORef (connChannel (dConn d))
          let plain = channelName chan == "plain"
              h = dHandle d
              responder = remotePeerEntity (dRemote d)
              aud = remotePeerId (dRemote d)
              verified env = responseAcceptable responder env
              -- one exchange on session hh: (status, code), or why there was none.
              -- Only a response signed over its root by the responder and naming the
              -- envelope sent counts (§3.3; CHECKS.md §1.3).
              exchangeOn hh env = do
                o <- sendOverWithin hh (Just 10000) env
                case o of
                  OutReply e -> do
                    v <- verified e
                    pure $ case v of
                      Right rq | rq == envelopeName env -> Right (statusCode e)
                      Right _ -> Left "the response names another request"
                      Left why -> Left why
                  OutTimedOut -> pure (Left "no verified response (recv_timeout)")
                  OutBroken -> pure (Left "connection_broken")
                  OutNotAdmitted -> pure (Left "not admitted")
                  OutUnavailable -> pure (Left "unavailable")
                  OutRefused why -> pure (Left ("not sent: " ++ why))
              exchange = exchangeOn h
              expect name want got = case got of
                Right sc -> report (want sc) name ("got " ++ showSC sc)
                Left why -> report False name why
              -- a session's own operations, no author (§4.2a)
              renewEnv rid extra = Envelope (withFields (makeConnectExecute rid "renew" (makeEntity "primitive/any" (VMap []))) extra) []
          tapEnable h
          -- 1 k1k2_responder_proof (§4.7, §4.6, §3.8)
          report True "k1k2_responder_proof" ("channel=" ++ T.unpack (channelName chan) ++ "; the dial verified channel and declarations = hash(hello) (absence or mismatch ends the dial)")
          -- 2 authenticate_response_signed (§3.3)
          av <- verified (dAuthResponse d)
          report (av == Right (dAuthRequest d)) "authenticate_response_signed" (either id (const "request = the authenticate envelope's name, responder signature valid") av)
          -- 3 renew_response_signed (§3.3, §4.4)
          renewE <- renewEnv <$> freshRid "chk-renew" <*> pure []
          ro <- sendOverWithin h (Just 10000) renewE
          rr <- case ro of
            OutReply e -> do
              v <- verified e
              pure $ case v of
                Right rq | rq == envelopeName renewE -> Right (statusCode e, e)
                Right _ -> Left "the response names another request"
                Left why -> Left why
            _ -> pure (Left "no verified response")
          expect "renew_response_signed" ((== 200) . fst) (fst <$> rr)
          -- 0.8.3.38 §4.2: a granter that mints fresh at renew revokes the token it
          -- replaces, so every later row presents the token renew delivered (CHECKS.md
          -- row 3), taken as the dial takes authenticate's. BEFORE (until 2026-11-27):
          -- every row kept the authenticate token, and a -P peer answered 403
          -- capability_revoked.
          let dR = case rr of
                Right ((200, _), e)
                  | Just g <- field (envRoot e) "result" >>= either (const Nothing) Just . entityOfCbor ->
                      d {dGrant = Just (g, envIncluded e)}
                _ -> d
          t <- nowMsH
          let future = [(VText "expires_at", VUInt (t + 60000))]
              -- CHECKS.md §1.3: past = now - 360 s, beyond any skew a responder declares
              past = [(VText "expires_at", VUInt (t - 360000))]
              onceT = [(VText "once", VBool True)]
              -- §4.2b items 2, 4, 7 (CHECKS.md §2.1): the responder's hello decides.
              onceMax = uintField (dHello d) "once_max_ms"
              onceWant = case onceMax of
                Just m | m < 60000 -> (== (400, Just "invalid_request"))
                Just _ -> ((== 200) . fst)
                Nothing -> (== (501, Just "once_unsupported"))
          case credOf identA dR of
            Nothing -> forM_ (credRows) (\n -> report False n "authenticate delivered no usable grant")
            Just credA -> do
              let rid' = freshRid
              -- 4 own_no_expiry (§4.2a): on a secure binding an own request needs no
              -- expires_at and runs; on plain every authored request is unprotected.
              r1 <- rid' "chk-own-noexp" >>= \rid -> exchange (authoredGet aud credA credA rid [])
              if plain
                then expect "own_no_expiry" (== (400, Just "invalid_request")) r1
                else expect "own_no_expiry" ((== 200) . fst) r1
              -- 5 own_with_expiry (§4.2a, §3.2)
              rid' "chk-own-exp" >>= \rid -> exchange (authoredGet aud credA credA rid future) >>= expect "own_with_expiry" ((== 200) . fst)
              -- 6 expired (§3.2, §5.2: the author's deadline)
              rid' "chk-expired" >>= \rid -> exchange (authoredGet aud credA credA rid past) >>= expect "expired" (== (403, Just "request_expired"))
              -- 7 once_no_expiry (§4.2b item 1)
              rid' "chk-once-noexp" >>= \rid -> exchange (authoredGet aud credA credA rid onceT) >>= expect "once_no_expiry" (== (400, Just "invalid_request"))
              -- 8 once_unsupported (§4.2b items 2, 4, 7; the arm is the hello's)
              rid' "chk-once" >>= \rid -> exchange (authoredGet aud credA credA rid (onceT ++ future)) >>= expect "once_unsupported" onceWant
              -- a second identity B: its own session, its own grant, closed
              (identB, db) <- dialFresh
              case db >>= \dB -> maybe (Left "B received no grant") (\c -> Right (dB, c)) (credOf identB dB) of
                Left e -> forM_ ["carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id", "expired_before_chain"] (\n -> report False n ("B's own session: " ++ e))
                Right (dB, credB) -> do
                  _ <- closeSessionClean (dHandle dB)
                  -- 9 carried_runs (§4.2a)
                  rid' "chk-carried" >>= \rid -> exchange (authoredGet aud credB credB rid future) >>= expect "carried_runs" ((== 200) . fst)
                  -- 10 carried_no_expiry (§4.2a: a carried request is unprotected)
                  rid' "chk-carried-noexp" >>= \rid -> exchange (authoredGet aud credB credB rid []) >>= expect "carried_no_expiry" (== (400, Just "invalid_request"))
                  -- 11 carried_carrier_grant (§4.2a: its own capability only; §5.2: the
                  -- leaf's grantee is compared with the author first, and a
                  -- well-formed grantee that is not the author is capability_denied)
                  rid' "chk-carried-carrier" >>= \rid -> exchange (authoredGet aud credB credA rid future) >>= expect "carried_carrier_grant" (== (403, Just "capability_denied"))
                  -- 12 two_authors_one_request_id (§3.3 Correlation, §6.11 (b))
                  sameId <- rid' "chk-dup"
                  let envA = authoredGet aud credA credA sameId future
                      envB = authoredGet aud credB credB sameId future
                  mA <- newEmptyMVar
                  mB <- newEmptyMVar
                  _ <- forkIO (exchange envA >>= putMVar mA)
                  _ <- forkIO (exchange envB >>= putMVar mB)
                  ra <- takeMVar mA
                  rb <- takeMVar mB
                  case (ra, rb) of
                    (Right a, Right b) ->
                      report (fst a == 200 && fst b == 200) "two_authors_one_request_id" ("A " ++ showSC a ++ ", B " ++ showSC b ++ "; each response's request is its own request's name")
                    _ -> report False "two_authors_one_request_id" ("A " ++ either id showSC ra ++ "; B " ++ either id showSC rb)
                  -- 13 expired_before_chain (§5.2's order: the author's deadline right
                  -- after the signature, before every chain refusal; row 11 is its
                  -- control)
                  rid' "chk-exp-chain" >>= \rid -> exchange (authoredGet aud credB credA rid past) >>= expect "expired_before_chain" (== (403, Just "request_expired"))
              -- 14 once_unimplemented_operation (§5.2's order: operation-existence, then
              -- the `once` step; §4.2b item 3). The STRUCTURE step precedes both, and
              -- it holds "at a peer that offers once, an expires_at past its declared
              -- lifetime" (§5.2; §4.2b item 4): so at a responder whose once_max_ms is
              -- under 60 000 this request is 400 invalid_request, and 501
              -- unsupported_operation everywhere else. CHECKS.md gives the 501 alone.
              onceRid <- rid' "chk-once-unimpl"
              let onceStructural = maybe False (< 60000) onceMax
              r14 <- exchange (authoredOp "frobnicate" aud credA credA onceRid (onceT ++ future))
              if onceStructural
                then expect "once_unimplemented_operation" (== (400, Just "invalid_request")) r14
                else expect "once_unimplemented_operation" (== (501, Just "unsupported_operation")) r14
              -- 15 once_unimplemented_no_record (§5.2: "is 501 unsupported_operation
              -- and is not recorded"): the same author and request_id, `get`
              exchange (authoredGet aud credA credA onceRid (onceT ++ future)) >>= expect "once_unimplemented_no_record" (\sc -> onceWant sc && fst sc /= 409)
              -- 16 once_false_is_absent (§3.2; §5.2)
              rid' "chk-once-false" >>= \rid -> exchange (authoredGet aud credA credA rid (future ++ [(VText "once", VBool False)])) >>= expect "once_false_is_absent" ((== 200) . fst)
          -- 17 renew_once_no_author (§5.2: the structure step covers every EXECUTE,
          -- connect included; §4.2b item 1; §6.5)
          freshRid "chk-renew-once" >>= \rid -> exchange (renewEnv rid [(VText "once", VBool True)]) >>= expect "renew_once_no_author" (== (400, Just "invalid_request"))
          -- 18 member_types_before_address / 19 address_gate_invalid_path (§5.2's
          -- order; §4.7's address table): `/foo/...` fails validate_absolute_path (its
          -- first segment is no peer-id); a mistyped audience is judged first.
          forM_ [("member_types_before_address", VUInt 1, "invalid_request"), ("address_gate_invalid_path", VText aud, "invalid_path")] $ \(name, audV, want) -> do
            rid <- freshRid "chk-mt"
            let e =
                  makeEntity
                    "system/protocol/execute"
                    ( VMap
                        [ (VText "request_id", VText rid)
                        , (VText "uri", VText "/foo/system/tree")
                        , (VText "operation", VText "get")
                        , (VText "params", entityToCbor (makeEntity "primitive/any" (VMap [])))
                        , (VText "audience", audV)
                        ]
                    )
            exchange (Envelope e []) >>= expect name (== (400, Just want))
          -- 20 response_not_answered / 21 bad_response_not_answered (§3.3 "A response
          -- is never answered"; §4.11; §6.5): nothing else is in flight, so every
          -- frame back in the window counts; then the session still serves.
          let notAnswered name payload = do
                m <- tapMark h
                sent <- sendRawPayload h payload
                threadDelay 1500000
                back <- length <$> tapSince h m
                rv <- freshRid "chk-alive" >>= \rid -> exchange (renewEnv rid [])
                -- the control: the tap saw the renew's response, so "0 back" was
                -- measured by a live tap, not by one that records nothing
                tapped <- length <$> tapSince h m
                let alive = either (const False) ((== 200) . fst) rv
                report (sent && back == 0 && alive && tapped > back) name ("frames back=" ++ show back ++ ", session serves=" ++ show alive ++ ", tap live=" ++ show (tapped > back) ++ " (want 0, True, True)")
          unsolicited <- freshRid "chk-unsolicited"
          let resp = makeResponse unsolicited 200 (makeEntity "primitive/any" (VMap []))
              rsig = signEntity identA resp
              respWire = envelopeToCbor (Envelope resp [(entHash rsig, rsig)])
          notAnswered "response_not_answered" (encode respWire)
          notAnswered "bad_response_not_answered" $ case respWire of
            VMap kvs -> encode (VMap (kvs ++ [(VText "extra", VUInt 1)]))
            other -> encode other
          -- 22-24: refused AT THE RECEIVE BOUNDARY (§3.1, §1.8 item 1, §4.11): a signed
          -- 400 with NO `request`, read off the tap (the caller discards it, §3.3),
          -- matched by request_id or as the next uncorrelated response. Each on a
          -- session of its own: the close after it is the responder's choice (§4.11).
          let stray = makeEntity "test/stray" (VMap [(VText "n", VUInt 1)])
              boundary name wantCode edit = do
                (ident, dd) <- dialFresh
                case dd >>= \d' -> maybe (Left "no grant") (\c -> Right (d', c)) (credOf ident d') of
                  Left e -> report False name ("own session: " ++ e)
                  Right (d', cred) -> do
                    let hh = dHandle d'
                    rid <- freshRid ("chk-" <> T.pack name)
                    let env = authoredGet (remotePeerId (dRemote d')) cred cred rid future
                    tapEnable hh
                    m <- tapMark hh
                    sent <- sendRawPayload hh (encodeWithIncluded env edit)
                    let isRefusal (Just e) =
                          entType (envRoot e) == "system/protocol/execute/response"
                            && maybe True (\x -> x == rid || T.null x) (textField (envRoot e) "request_id")
                        isRefusal Nothing = False
                        await n = do
                          got <- filter isRefusal <$> tapSince hh m
                          case got of
                            (Just e : _) -> pure (Just e)
                            _ | n <= (0 :: Int) -> pure Nothing
                            _ -> threadDelay 20000 >> await (n - 1)
                    me <- if sent then await 500 else pure Nothing
                    case me of
                      Nothing -> report False name ("no response (want a signed 400 " ++ T.unpack wantCode ++ ")")
                      Just e -> do
                        signed <- responseSignedBy (remotePeerEntity (dRemote d')) e
                        let sc = statusCode e
                            named = field (envRoot e) "request" /= Nothing
                        report (sc == (400, Just wantCode) && not named && signed) name
                          (showSC sc ++ " request=" ++ show named ++ " signed=" ++ show signed ++ " (want 400 " ++ T.unpack wantCode ++ ", no request, signed)")
                    _ <- timeout 2000000 (closeSession hh)
                    pure ()
          -- 22 unreferenced_miskeyed_entry (§1.8 item 1, §5.2a): an entry nothing
          -- references, under a key that is not its hash
          boundary "unreferenced_miskeyed_entry" "hash_mismatch" $ \inc ->
            let k = B.snoc (B.init (entHash stray)) (B.last (entHash stray) `xor` 0xff)
             in inc ++ [(VBytes k, entityToCbor stray)]
          -- 23 included_unsupported_format (§4.11's table; §1.2): format code 0x7f
          boundary "included_unsupported_format" "unsupported_content_hash_format" $ \inc ->
            inc ++ [(VBytes (B.cons 0x7f (B.replicate 32 0)), entityToCbor stray)]
          -- 24 included_empty (§3.1: an `included` with no entries is a wrapper that
          -- is not closed; §4.11)
          boundary "included_empty" "invalid_request" (const [])
          _ <- timeout 5000000 (closeSessionClean h)
          pure ()

-- | The rows that need the session's grant (4-16), printed FAIL when it is missing.
credRows :: [String]
credRows =
  [ "own_no_expiry", "own_with_expiry", "expired", "once_no_expiry", "once_unsupported"
  , "carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id"
  , "expired_before_chain", "once_unimplemented_operation", "once_unimplemented_no_record"
  , "once_false_is_absent"
  ]
