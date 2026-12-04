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
--   -channel ecs|tls13     (spike) the one binding the listener serves; default ecs.
--   -dial-probe ADDRESS    (spike) a one-shot client instead of a listener: dial
--                          ADDRESS (tls13://host:port, ecs://host:port or bare
--                          host:port) under a fresh identity, authenticate, send
--                          connect:renew, close (CLOSE both ways, then the binding's
--                          own close), print ONE line and exit 0 on ok:
--                            dial-probe: ok channel=<ecs|tls13> responder=<peer_id> status=<n>
--                            dial-probe: FAIL <reason>
-- @
module Main (main) where

import Control.Exception (SomeException, try)
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC
import Data.IORef (readIORef)
import Data.Word (Word8)
import System.Environment (getArgs, lookupEnv)
import System.Exit (exitFailure, exitSuccess, exitWith, ExitCode (ExitFailure))
import System.IO (hPutStrLn, hSetBuffering, stderr, stdout, BufferMode (LineBuffering))
import System.IO.Error (catchIOError)
import System.Timeout (timeout)
import qualified Data.Text as T

import EntityCore.Codec.Value (Value (..))
import EntityCore.Model (Envelope (..), makeEntity, uintField)
import EntityCore.Peer (Conn (..), DialTarget (..), Peer (..), Remote (..), channelName, createPeer)
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Tls13 as Tls
import EntityCore.Transport (Dialed (..), Serve (..), acceptLoopOn, closeSessionClean, dialAddress, listenOn, parseDialAddress, sendOver)
import EntityCore.Wire (makeConnectExecute)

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
  }

parse :: [String] -> IO Opts
parse = go (Opts 7777 False False defaultSeed "ecs" Nothing)
  where
    go o [] = pure o
    go o (flag : c : rest)
      | flag `elem` ["-channel", "--channel"] =
          if c `elem` ["ecs", "tls13"]
            then go o {optChannel = c} rest
            else hPutStrLn stderr ("error: -channel " ++ c ++ ": not ecs or tls13") >> exitWith (ExitFailure 2)
      | flag `elem` ["-dial-probe", "--dial-probe"] = go o {optDialProbe = Just c} rest
    go o ("--port" : n : rest) = go o {optPort = read n} rest
    go o ("--name" : n : rest) = do
      s <- loadSeedFromName n
      go o {optSeed = s} rest
    go o ("--debug-open-grants" : rest) = do
      hPutStrLn stderr "warning: --debug-open-grants is DEPRECATED (v7.74 §6.9a; removed v7.75) — it now selects the degenerate `default -> *` seed policy. Prefer --seed-policy."
      go o {optOpen = True} rest
    go o ("--validate" : rest) = go o {optValidate = True} rest
    go _ (h : _) | h `elem` ["-h", "--help"] = do
      putStrLn "usage: host [--port N] [--name NAME] [--debug-open-grants] [--validate] [-channel ecs|tls13]\n       host -dial-probe ADDRESS"
      exitSuccess
    go _ (arg : _) = do
      hPutStrLn stderr ("error: unknown argument '" ++ arg ++ "'")
      exitFailure

main :: IO ()
main = do
  hSetBuffering stdout LineBuffering
  opts <- getArgs >>= parse
  maybe (listener opts) dialProbe (optDialProbe opts)

listener :: Opts -> IO ()
listener opts = do
  let policy = if optOpen opts then SeedPolicyDebugOpen else SeedPolicyStandard
  peer <- createPeer (optSeed opts) policy (optValidate opts)
  serve <- if optChannel opts == "tls13" then ServeTls13 Tls.defaultTlsOpts <$> Tls.newServerCred else pure ServeEcs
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
            resp <- sendOver (dHandle d) (Envelope (makeConnectExecute "probe-renew" "renew" (makeEntity "primitive/any" (VMap []))) [])
            clean <- closeSessionClean (dHandle d)
            pure $ case resp >>= \env -> uintField (envRoot env) "status" of
              Nothing -> Left "connect:renew: no response"
              Just st
                | not clean -> Left "close: the session ended without CLOSE both ways"
                | otherwise ->
                    Right
                      ( "channel=" ++ T.unpack (channelName chan)
                          ++ " responder="
                          ++ T.unpack (remotePeerId (dRemote d))
                          ++ " status="
                          ++ show st
                      )
