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
--   -check ADDRESS         (spike §5.2) the layer A/S and draft rows, one line each.
--   -dial-probe ADDRESS    (spike) a one-shot client instead of a listener: dial
--                          ADDRESS (tls13://, plain://, ecs://host:port or bare
--                          host:port) under a fresh identity, authenticate, send
--                          connect:renew, close (CLOSE both ways, then the binding's
--                          own close), print ONE line and exit 0 on ok:
--                            dial-probe: ok channel=<b> responder=<peer_id> status=<n> signed=yes
--                            dial-probe: FAIL <reason>
-- @
module Main (main) where

import Control.Concurrent (forkIO)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Exception (SomeException, try)
import Control.Monad (forM_)
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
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

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model (Entity (..), Envelope (..), bytesField, entityOfCbor, envelopeName, field, makeEntity, textField, uintField)
import EntityCore.Peer (Conn (..), DialTarget (..), OutboundResult (..), Peer (..), Remote (..), channelName, createPeer, responseAcceptable, signResponsesRef, verifyResponsesRef, withFields)
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Tls13 as Tls
import EntityCore.Transport (Dialed (..), Serve (..), acceptLoopOn, closeSessionClean, dialAddress, listenOn, parseDialAddress, sendOver, sendOverWithin)
import EntityCore.Wire (makeConnectExecute, makeExecuteTo)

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
  putStrLn $
    "LISTENING 127.0.0.1:" ++ show bound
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
  sig <- case [e | (_, e) <- inc, entType e == "system/signature", bytesField e "target" == Just th] of
    (e : _) -> Just e
    _ -> Nothing
  pure (Cred ident token sig (remotePeerEntity (dRemote d)))

nowMsH :: IO Word64
nowMsH = round . (* 1000) <$> getPOSIXTime

-- | A tree @get@ of a type the §4.4 floor admits, authored by @author@ and
-- presenting @capCred@'s token, plus @extra@ data members.
authoredGet :: Text -> Cred -> Cred -> Text -> [(Value, Value)] -> Envelope
authoredGet audience author capCred rid extra =
  let ident = crIdent author
      params = makeEntity "primitive/any" (VMap [])
      res = VMap [(VText "targets", VArray [VText "system/type/primitive/any"])]
      exec0 = makeExecuteTo (Just audience) rid "system/tree" "get" params (Just res) (idIdentityHash ident) (Just (entHash (crToken capCred)))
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

statusCode :: Envelope -> (Int, Maybe Text)
statusCode env =
  ( maybe (-1) fromIntegral (uintField (envRoot env) "status")
  , field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor >>= (`textField` "code")
  )

showSC :: (Int, Maybe Text) -> String
showSC (st, c) = show st ++ maybe "" (\x -> " " ++ T.unpack x) c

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
  r <- try (timeout (120 * 1000000) (body report dialFresh)) :: IO (Either SomeException (Maybe ()))
  case r of
    Right (Just ()) -> pure ()
    Right Nothing -> report False "deadline" "the check run did not finish in 120 s"
    Left e -> report False "exception" (show e)
  finish
  where
    body report dialFresh = do
      (identA, da) <- dialFresh
      case da of
        Left e -> report False "k1k2_responder_proof" ("dial: " ++ e)
        Right d -> do
          chan <- readIORef (connChannel (dConn d))
          let plain = channelName chan == "plain"
              h = dHandle d
              responder = remotePeerEntity (dRemote d)
              aud = remotePeerId (dRemote d)
              send env = sendOverWithin h (Just 5000) env
              verified env = responseAcceptable responder env
              -- one authored exchange: (status, code) or why there was none
              exchange env = do
                o <- send env
                case o of
                  OutReply e -> do
                    v <- verified e
                    pure $ case v of
                      Right rq | rq == envelopeName env -> Right (statusCode e)
                      Right _ -> Left "the response names another request"
                      Left why -> Left why
                  OutTimedOut -> pure (Left "no response (recv_timeout)")
                  OutBroken -> pure (Left "connection_broken")
                  OutNotAdmitted -> pure (Left "not admitted")
                  OutUnavailable -> pure (Left "unavailable")
              expect name want got = case got of
                Right sc -> report (want sc) name ("got " ++ showSC sc)
                Left why -> report False name why
          report True "k1k2_responder_proof" ("channel=" ++ T.unpack (channelName chan) ++ "; the dial verified channel and declarations = hash(hello) (absence or mismatch ends the dial)")
          av <- verified (dAuthResponse d)
          report (av == Right (dAuthRequest d)) "authenticate_response_signed" (either id (const "request = the authenticate envelope's name, responder signature valid") av)
          let renew = Envelope (makeConnectExecute "chk-renew" "renew" (makeEntity "primitive/any" (VMap []))) []
          rr <- exchange renew
          expect "renew_response_signed" ((== 200) . fst) rr
          case credOf identA d of
            Nothing -> report False "own_no_expiry" "authenticate delivered no usable grant"
            Just credA -> do
              t <- nowMsH
              let future = [(VText "expires_at", VUInt (t + 60000))]
                  -- 10 × S + 60 s in the past, with S taken as 300 s (the largest
                  -- skew_ms this check assumes; the hello's own skew_ms is not read here)
                  past = [(VText "expires_at", VUInt (t - 3060000))]
                  onceT = [(VText "once", VBool True)]
              -- 0.8.3.28 §4.2a: on a secure binding a request whose author is the
              -- session's peer is protected by the channel and needs no expires_at —
              -- §9.1: "a request on its author's own session over a secure binding
              -- with no expires_at → it executes" (this row read "not 400" until the
              -- fold); over plain every authored request is unprotected → 400.
              r1 <- exchange (authoredGet aud credA credA "chk-own-noexp" [])
              if plain
                then expect "own_no_expiry" (== (400, Just "invalid_request")) r1
                else expect "own_no_expiry" ((== 200) . fst) r1
              exchange (authoredGet aud credA credA "chk-own-exp" future) >>= expect "own_with_expiry" ((== 200) . fst)
              exchange (authoredGet aud credA credA "chk-expired" past) >>= expect "expired" (== (403, Just "request_expired"))
              exchange (authoredGet aud credA credA "chk-once-noexp" onceT) >>= expect "once_no_expiry" (== (400, Just "invalid_request"))
              -- K-27-1 (arch -15-b §5): the row's arm is the hello's. A responder that
              -- declares once_max_ms offers `once`, and a 60 s expires_at past its
              -- longest lifetime is 400; one that does not refuses it 501.
              let onceWant = case uintField (dHello d) "once_max_ms" of
                    Just m | m < 60000 -> (== (400, Just "invalid_request"))
                    Just _ -> ((== 200) . fst)
                    Nothing -> (== (501, Just "once_unsupported"))
              exchange (authoredGet aud credA credA "chk-once" (onceT ++ future)) >>= expect "once_unsupported" onceWant
              -- a second identity B: its own session, its own grant, closed
              (identB, db) <- dialFresh
              case db >>= \dB -> maybe (Left "B received no grant") (\c -> Right (dB, c)) (credOf identB dB) of
                Left e -> forM_ ["carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id"] (\n -> report False n ("B: " ++ e))
                Right (dB, credB) -> do
                  _ <- closeSessionClean (dHandle dB)
                  exchange (authoredGet aud credB credB "chk-carried" future) >>= expect "carried_runs" ((== 200) . fst)
                  exchange (authoredGet aud credB credB "chk-carried-noexp" []) >>= expect "carried_no_expiry" (== (400, Just "invalid_request"))
                  -- §4.2a: a carried request runs under its own capability only; the
                  -- carrier's token names A as grantee, and §5.2's chain step compares
                  -- the leaf's grantee with the author first: "a well-formed grantee
                  -- that is not the author is 403 capability_denied" (this row
                  -- accepted any 403 until the fold).
                  exchange (authoredGet aud credB credA "chk-carried-carrier" future) >>= expect "carried_carrier_grant" (== (403, Just "capability_denied"))
                  -- both outstanding at once under one request_id
                  let envA = authoredGet aud credA credA "chk-dup" future
                      envB = authoredGet aud credB credB "chk-dup" future
                  mA <- newEmptyMVar
                  mB <- newEmptyMVar
                  _ <- forkIO (exchange envA >>= putMVar mA)
                  _ <- forkIO (exchange envB >>= putMVar mB)
                  ra <- takeMVar mA
                  rb <- takeMVar mB
                  case (ra, rb) of
                    (Right a, Right b) ->
                      report (fst a == 200 && fst b == 200) "two_authors_one_request_id" ("A " ++ showSC a ++ ", B " ++ showSC b ++ "; each response's request is its own request's hash")
                    _ -> report False "two_authors_one_request_id" ("A " ++ either id showSC ra ++ "; B " ++ either id showSC rb)
          _ <- closeSessionClean h
          pure ()
