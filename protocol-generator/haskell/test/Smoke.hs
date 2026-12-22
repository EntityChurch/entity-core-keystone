{-# LANGUAGE OverloadedStrings #-}

-- | S3 smoke runner — boots TWO Haskell peers over real loopback TCP and drives
-- the lifecycle scenario, all green:
--
--   1. §4.0 session + §4.1 exchange: the client DIALS (the library's initiator),
--      authenticates the responder's first frame (§4.7), sends authenticate and
--      receives the §4.4/§6.9a initial cap.
--   2. EXECUTE on an unregistered path → 404.
--   3. Authority-gated tree get → 200 (discovery-floor grant admits system/type/*).
--   4. capability request → 200 (mints a bounded child cap).
--   5. request_id demux (N7): N concurrent EXECUTEs each correlate to their reply.
--   6. Clean teardown: a graceful §4.0 close (both CLOSEs), no hangs.
--   7. (--validate surface) register → dispatch round-trip + dispatch-outbound
--      reentry self-check (the §7a handlers, B-role on the same connection).
--
-- Green = the peer talks the wire correctly. The client side is built from the
-- library's own builders + codec (no fakes): it dials, runs its own dispatcher on
-- the bidirectional connection (so the §6.11 reentry leg works), signs as a real
-- second identity, and asserts statuses by request_id correlation.
module Main (main) where

import Control.Concurrent (forkIO, threadDelay)
import Control.Concurrent.MVar
import Control.Monad (forM, forM_, unless)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as BC
import Data.IORef
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock.POSIX (getPOSIXTime)
import qualified Data.Word as Word
import Network.Socket
import System.Exit (exitFailure)
import System.IO (BufferMode (LineBuffering), hFlush, hSetBuffering, stdout)
import System.Timeout (timeout)

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), DialTarget (..), Peer (..), Remote (..), createPeer)
import qualified EntityCore.Store as Store
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Transport (ConnIOHandle, Dialed (..), acceptLoop, closeSession, dialSession, listenOn, sendOver)
import EntityCore.Wire (makeConnectExecute, makeExecuteTo)

-- ── test harness ──────────────────────────────────────────────────────────────

assertEq :: (Eq a, Show a) => Text -> a -> a -> IO Bool
assertEq label expected got
  | expected == got = do BC.putStrLn (BC.pack ("  ok   " ++ T.unpack label)); pure True
  | otherwise = do
      BC.putStrLn (BC.pack ("  FAIL " ++ T.unpack label ++ " — expected " ++ show expected ++ ", got " ++ show got))
      pure False

statusOf :: Maybe Envelope -> Int
statusOf Nothing = -1
statusOf (Just env) = maybe (-1) fromIntegral (uintField (envRoot env) "status")

-- | The @system/protocol/error@ code out of a response, when it carries one. The
-- §3.3 ladder assertions below need it: several arms differ ONLY in the code, and
-- a status-only assertion cannot tell `path_required` from `ambiguous_resource` —
-- which is the exact inversion 0.8.2.20 forbids. A gate line that prints only a
-- status is a gate line that will be misread.
codeOf :: Maybe Envelope -> Maybe Text
codeOf menv = do
  env <- menv
  res <- resultEntityOf env
  textField res "code"

-- | 'sendOver' with a deadline. A frame the peer DROPS never fills its reply slot,
-- so an un-timed await hangs the suite instead of failing it — and §4.11's silent
-- drop is precisely what several assertions below exist to catch.
sendOverT :: ConnIOHandle -> Envelope -> IO (Maybe Envelope)
sendOverT h env = fromMaybe Nothing <$> timeout 5000000 (sendOver h env)

-- ── client identity + envelope construction ──────────────────────────────────

data Client = Client
  { clIdent :: Identity
  , clHandle :: ConnIOHandle
  , clReqCtr :: IORef Int
  , clCap :: IORef (Maybe Entity) -- the §4.4 initial cap (the granted token)
  , clCapSig :: IORef (Maybe Entity) -- its signature
  , clGranter :: IORef (Maybe Entity) -- the server peer entity (granter)
  , clServer :: Text -- the session's peer: every request's audience (§3.2)
  }

-- | Atomic request-id allocation: 'atomicModifyIORef'' so 16 concurrent senders
-- never collide on a request_id (a duplicate id would cross-wire the §6.11 demux
-- and hang a 'takeMVar' — the N7 trap, in the client this time).
nextReqId :: Client -> IO Text
nextReqId cl = do
  n <- atomicModifyIORef' (clReqCtr cl) (\x -> (x + 1, x + 1))
  pure ("req-" <> T.pack (show n))

-- | Send a self-authored EXECUTE (author + capability + signatures in included),
-- await its EXECUTE_RESPONSE by request_id.
sendAuthed :: Client -> Text -> Text -> Entity -> Maybe Value -> IO (Maybe Envelope)
sendAuthed cl uri operation params resource = do
  rid <- nextReqId cl
  mcap <- readIORef (clCap cl)
  mcapSig <- readIORef (clCapSig cl)
  mgranter <- readIORef (clGranter cl)
  let ident = clIdent cl
      capHash = maybe BS.empty entHash mcap
      exec = makeExecuteTo (Just (clServer cl)) rid uri operation params resource (idIdentityHash ident) (Just capHash)
      execSig = signEntity ident exec
      included =
        [ (idIdentityHash ident, idPeerEntity ident)
        , (entHash execSig, execSig)
        ]
          ++ maybe [] (\cap -> [(entHash cap, cap)]) mcap
          ++ maybe [] (\s -> [(entHash s, s)]) mcapSig
          ++ maybe [] (\g -> [(entHash g, g)]) mgranter
  sendOver (clHandle cl) (Envelope exec included)

-- ── the session's grant (§4.4) ─────────────────────────────────────────────

-- | Capture the granted cap, its signature and the granter (server) peer from the
-- authenticate response, for subsequent authed EXECUTEs.
captureGrant :: Client -> Maybe (Entity, [(BS.ByteString, Entity)]) -> IO Bool
captureGrant cl mg = case mg of
  Nothing -> pure False
  Just (result, inc) -> do
    let tokenHash = result `bytesField` "token"
        token = tokenHash >>= (`lookup` inc)
        tokSig = token >>= \t -> findSigFor (entHash t) inc
        granter = case [e | (_, e) <- inc, entType e == "system/peer"] of (e : _) -> Just e; _ -> Nothing
    writeIORef (clCap cl) token
    writeIORef (clCapSig cl) tokSig
    writeIORef (clGranter cl) granter
    pure (token /= Nothing && tokSig /= Nothing)
  where
    findSigFor h inc = case [e | (_, e) <- inc, entType e == "system/signature", bytesField e "target" == Just h] of
      (e : _) -> Just e
      _ -> Nothing

resultEntityOf :: Envelope -> Maybe Entity
resultEntityOf env = case field (envRoot env) "result" of
  Just v -> either (const Nothing) Just (entityOfCbor v)
  Nothing -> Nothing

-- ── the scenario ──────────────────────────────────────────────────────────────

main :: IO ()
main = withSocketsDo $ do
  hSetBuffering stdout LineBuffering
  BC.putStrLn "== entity-core-protocol-haskell S3 smoke =="
  -- Server peer (validate on, so the §7a surface is reachable).
  serverIdent <- either error pure (identityOfSeed (BC.replicate 32 '\x11'))
  -- Boot with the degenerate open seed policy (= --debug-open-grants) so an
  -- authenticated peer receives a wide cap — the smoke runner drives the
  -- grant-gated register + §7a dispatch-outbound surface end-to-end (exactly what
  -- the validate-peer harness does). The restricted §4.4 floor is exercised by
  -- the get/request steps above with the default policy in the dedicated tests.
  server <- createPeer (idSeed serverIdent) SeedPolicyDebugOpen True
  (lsock, port) <- listenOn 0
  _ <- forkIO (acceptLoop server lsock)
  threadDelay 100000

  -- Client peer identity (a distinct second peer).
  clientIdent <- either error pure (identityOfSeed (BC.replicate 32 '\x22'))
  -- The client also runs a Peer so its dispatcher can answer the reentrant
  -- dispatch-outbound leg (B-role on the same connection, §7a.2a). --validate so
  -- the client's own system/validate/echo is reachable for the reentry target.
  clientPeer <- createPeer (idSeed clientIdent) SeedPolicyStandard True

  -- Dial the server as the INITIATOR (§4.0, §4.1): the key exchange, §4.7's
  -- checks on the responder's first frame, authenticate. The client's Peer serves
  -- the server's EXECUTEs on the same session (§4.1: symmetric).
  dialed <- dialSession clientPeer "127.0.0.1" port (DialPeer (idPeerId serverIdent))
  results <- newIORef []
  let record b = modifyIORef' results (b :)
  d <- case dialed of
    Left e -> BC.putStrLn (BC.pack ("  FAIL dial: " ++ e)) >> exitFailure
    Right x -> pure x
  let handle = dHandle d
  ctr <- newIORef 0
  capRef <- newIORef Nothing
  capSigRef <- newIORef Nothing
  granterRef <- newIORef Nothing
  let cl = Client clientIdent handle ctr capRef capSigRef granterRef (idPeerId serverIdent)

  -- 1. the session: established, the responder authenticated as the dialed peer,
  -- the initial cap delivered
  assertEq "session: the responder is the dialed peer (§4.7)" (idPeerId serverIdent) (remotePeerId (dRemote d)) >>= record
  established <- readIORef (connEstablished (dConn d))
  assertEq "session: established at the initiator" True established >>= record
  captureGrant cl (dGrant d) >>= assertEq "session: authenticate delivered a signed grant (§4.4)" True >>= record

  -- 1b. a dial naming ANOTHER peer authenticates nobody: §4.7 check 2 ends it
  wrong <- dialSession clientPeer "127.0.0.1" port (DialPeer (idPeerId clientIdent))
  assertEq "dial naming the wrong peer → refused before identifying (§4.7)" True (either (const True) (const False) wrong) >>= record

  -- 1c. connect operations on the established session (§4.2, §4.4, §4.7)
  let connectOp rid op params = sendOverT handle (Envelope (makeConnectExecute rid op params) [])
  rRenew <- connectOp "c-renew" "renew" (makeEntity "primitive/any" (VMap []))
  assertEq "connect:renew → 200 (a fresh grant)" 200 (statusOf rRenew) >>= record
  -- Every later step presents the token renew delivered, as the -check client does:
  -- it is the current grant (§4.2). Since core -F (2026-12-07) a mint revokes nothing,
  -- so the authenticate token also stays live; adopting renew's is a choice.
  -- BEFORE (until 2026-12-07): under 0.8.3.38 §4.2 renew revoked the token it replaced,
  -- and a smoke that kept authenticate's token answered 403 capability_revoked.
  adopted <- case rRenew of
    Just e | Just g <- resultEntityOf e -> captureGrant cl (Just (g, envIncluded e))
    _ -> pure False
  assertEq "connect:renew delivered a signed grant, presented from here on" True adopted >>= record
  rPing <- connectOp "c-ping" "ping" (makeEntity "primitive/any" (VMap []))
  assertEq "connect:ping → 501 unsupported_operation" (501, Just "unsupported_operation") (statusOf rPing, codeOf rPing) >>= record

  -- 2. EXECUTE on an unregistered path → 404
  let bogusParams = makeEntity "primitive/any" (VMap [])
      bogusRes = VMap [(VText "targets", VArray [VText "system/nonexistent/thing"])]
  r404 <- sendAuthed cl "system/nonexistent/thing" "get" bogusParams (Just bogusRes)
  assertEq "unregistered path → 404" 404 (statusOf r404) >>= record

  -- 3. authority-gated tree get → 200 (discovery floor admits system/type/*)
  let getParams = makeEntity "primitive/any" (VMap [])
      typeRes = VMap [(VText "targets", VArray [VText "system/type/primitive/any"])]
  rGet <- sendAuthed cl "system/tree" "get" getParams (Just typeRes)
  assertEq "authority-gated tree get → 200" 200 (statusOf rGet) >>= record

  -- 4. capability request → 200 (mints a bounded child cap, subset of ours)
  let reqGrants =
        VArray
          [ VMap
              [ (VText "handlers", VMap [(VText "include", VArray [VText "system/tree"])])
              , (VText "resources", VMap [(VText "include", VArray [VText "system/type/*"])])
              , (VText "operations", VMap [(VText "include", VArray [VText "get"])])
              ]
          ]
      capParams = makeEntity "primitive/any" (VMap [(VText "grants", reqGrants)])
  -- No resource target: capability:request is addressed by handler+operation, and
  -- the §4.4 floor grant for system/capability carries no resource scope, so a
  -- resource target would fail the §5.4 resource check (the floor admits the op,
  -- not a resource).
  rCap <- sendAuthed cl "system/capability" "request" capParams Nothing
  assertEq "capability request → 200" 200 (statusOf rCap) >>= record

  -- 5. request_id demux (N7): N concurrent EXECUTEs, each correlates to its reply
  let n = 16
  done <- newEmptyMVar
  forM_ [1 .. n] $ \_ -> forkIO $ do
    rr <- sendAuthed cl "system/tree" "get" getParams (Just typeRes)
    putMVar done (statusOf rr)
  statuses <- forM [1 .. n] $ \_ -> takeMVar done
  assertEq "request_id demux: N concurrent EXECUTEs all 200" (replicate n 200) statuses >>= record

  -- 7. §7a register → dispatch round-trip (the register *contract*: five writes)
  let regManifest = VMap [(VText "name", VText "smoke-handler"), (VText "operations", VMap [(VText "ping", VMap [])])]
      regReq = makeEntity "system/handler/register-request" (VMap [(VText "manifest", regManifest)])
      regRes = VMap [(VText "targets", VArray [VText "system/handler/smoke/test"])]
  rReg <- sendAuthed cl "system/handler" "register" regReq (Just regRes)
  assertEq "register → 200 (five writes)" 200 (statusOf rReg) >>= record

  -- 7b. dispatch-outbound reentry self-check (§7a.2a): the server originates an
  -- echo back to us (B-role) over the same connection. We pass our own cap as the
  -- reentry authority (the cap valid at the caller = us).
  mcap <- readIORef capRef
  mcapSig <- readIORef capSigRef
  case (mcap, mcapSig) of
    (Just _cap, Just _capSig) -> do
      -- Mint the REENTRY capability: granted by the CLIENT (us) to the SERVER, so
      -- the server is authorized to originate back to us over the connection
      -- (§7a.2a — the reentry direction can only be authorized by the caller). A
      -- wide-open grant over our namespace; signed by the client identity. This is
      -- the cap valid AT THE CALLER (us) — distinct from the server-granted cap we
      -- use for our own outbound EXECUTEs.
      now <- fmap (round . (* 1000)) getPOSIXTime
      let openGrant =
            VMap
              [ (VText "handlers", VMap [(VText "include", VArray [VText "*"])])
              , (VText "resources", VMap [(VText "include", VArray [VText "*", VText "/*/*"])])
              , (VText "operations", VMap [(VText "include", VArray [VText "*"])])
              , (VText "peers", VMap [(VText "include", VArray [VText "*"])])
              ]
          reentryCap =
            makeEntity
              "system/capability/token"
              ( VMap
                  [ (VText "granter", VBytes (idIdentityHash clientIdent))
                  , (VText "grantee", VBytes (idIdentityHash serverIdent))
                  , (VText "grants", VArray [openGrant])
                  , (VText "created_at", VUInt (now :: Word.Word64))
                  ]
              )
          reentryCapSig = signEntity clientIdent reentryCap
          echoInner = VText "reentry-ping"
          echoVal = VMap [(VText "value", echoInner)]
          dispParams =
            makeEntity
              "primitive/any"
              ( VMap
                  [ (VText "target", VText "system/validate/echo")
                  , (VText "operation", VText "echo")
                  , (VText "value", echoVal)
                  , (VText "reentry_capability", entityToCbor reentryCap)
                  , (VText "reentry_granter", entityToCbor (idPeerEntity clientIdent))
                  , (VText "reentry_cap_signature", entityToCbor reentryCapSig)
                  ]
              )
          dispRes = VMap [(VText "targets", VArray [VText "system/validate/dispatch-outbound"])]
      -- -K K3 (post-0.8.3.33 DRAFT 2 §3.2): this runner signs the reentry root with
      -- the client peer's key OUTSIDE any operation of that peer, so "it is recorded
      -- by the act that signs it" -- here -- or the client refuses it, 403
      -- capability_denied, when the server presents it back.
      Store.bind (peerStore clientPeer) ("/" <> peerLocal clientPeer <> "/system/capability/issued/" <> hexOf (entHash reentryCap)) reentryCap
      rDisp <- sendAuthed cl "system/validate/dispatch-outbound" "dispatch" dispParams (Just dispRes)
      okDispStatus <- assertEq "dispatch-outbound reentry → 200" 200 (statusOf rDisp)
      -- the relayed echo result.value must equal what we sent (value pass-through)
      let echoedBack = do
            env <- rDisp
            res <- resultEntityOf env
            innerResultV <- field res "result"
            inner <- either (const Nothing) Just (entityOfCbor innerResultV)
            field inner "value"
      okDispVal <- assertEq "dispatch-outbound reentry: echo value passthrough" (Just echoInner) echoedBack
      record (okDispStatus && okDispVal)
    _ -> do
      BC.putStrLn "  FAIL dispatch-outbound: no cap captured from authenticate"
      record False

  -- ── 8. §3.3's effective-targets ladder + §6.5 operation-first resolution ────
  -- These run over the WIRE because that is the only place the ladder's ORDER is
  -- observable: every arm below answers 200 or a different 400 if the handler
  -- reads `resource.targets` directly, or resolves the resource before the
  -- operation. They ride on the open seed policy this runner boots, so they
  -- measure the LADDER and not the path check (§6.3's check is measured by
  -- `tools/arc-probe`, which mints the narrow capability a seed policy cannot).
  let emptyP = makeEntity "primitive/any" (VMap [])
      res1 t = VMap [(VText "targets", VArray [VText t])]

  -- 8a. RESOLVE THE OPERATION FIRST. An unknown tree operation with NO resource
  -- answered `400 ambiguous_resource` — a RESOURCE fault for an OPERATION fault —
  -- because the any-operation/no-resource arm sat ABOVE the unknown-operation arm.
  -- The same call WITH a resource always answered 501, which is what hid it.
  rBogusNoRes <- sendAuthed cl "system/tree" "bogusop" emptyP Nothing
  assertEq "unknown tree op, no resource → 501 (operation resolved first)" 501 (statusOf rBogusNoRes) >>= record
  rBogusRes <- sendAuthed cl "system/tree" "bogusop" emptyP (Just (res1 "system/type/primitive/any"))
  assertEq "unknown tree op, with resource → 501 (unchanged)" 501 (statusOf rBogusRes) >>= record

  -- 8b. The SELF-EXCLUDED get: `resource` PRESENT, every target carved out by the
  -- caller's own exclude. EXTENSION-TREE §2.2a makes `get` resource-OPTIONAL and
  -- BROAD-RESULT, so this is `400 path_required` and NOT the absent case — serving
  -- the root listing here "answers a request for one excluded path with a listing
  -- of the tree", which is wider than what was asked for.
  let selfExcluded =
        VMap
          [ (VText "targets", VArray [VText "system/type/primitive/any"])
          , (VText "exclude", VArray [VText "system/type/primitive/any"])
          ]
  rSelfExcl <- sendAuthed cl "system/tree" "get" emptyP (Just selfExcluded)
  assertEq "get, self-excluded resource → 400 path_required" 400 (statusOf rSelfExcl) >>= record
  assertEq "get, self-excluded resource → code path_required" (Just "path_required") (codeOf rSelfExcl) >>= record

  -- 8c. The ABSENT case stays the root listing (§2.2a's own answer for `get`), so
  -- 8b is a real discrimination rather than a blanket refusal.
  rAbsent <- sendAuthed cl "system/tree" "get" emptyP Nothing
  assertEq "get, absent resource → 200 root listing (the two empties are distinct)" 200 (statusOf rAbsent) >>= record

  -- 8d. Two surviving targets is ambiguous; a §5.4 PATTERN is malformed.
  let twoTargets = VMap [(VText "targets", VArray [VText "system/type/primitive/any", VText "system/type/primitive/text"])]
  rAmbig <- sendAuthed cl "system/tree" "get" emptyP (Just twoTargets)
  assertEq "get, two effective targets → 400 ambiguous_resource" (400, Just "ambiguous_resource") (statusOf rAmbig, codeOf rAmbig) >>= record
  rPattern <- sendAuthed cl "system/tree" "get" emptyP (Just (res1 "system/type/*"))
  assertEq "get, pattern target → 400 malformed_resource" (400, Just "malformed_resource") (statusOf rPattern, codeOf rPattern) >>= record

  -- 8e. `put` is resource-REQUIRED (§2.2a), so BOTH empties collapse to
  -- path_required. This answered `ambiguous_resource` for a MISSING target, which
  -- 0.8.2.20 names as the exact inversion it forbids: the remedies differ —
  -- *supply a resource* is not *disambiguate your request* — and the code is what
  -- selects between them.
  rPutNoRes <- sendAuthed cl "system/tree" "put" emptyP Nothing
  assertEq "put, absent resource → 400 path_required (NOT ambiguous_resource)" (400, Just "path_required") (statusOf rPutNoRes, codeOf rPutNoRes) >>= record

  -- ── 9. §4.11 / N12-N17: a non-EXECUTE root gets a CODED FRAME ───────────────
  -- §6.5's "Other type?" arm as rewritten at 0.8.2.25: "400 invalid_request, coded
  -- frame; MAY then close. NOT a bare close — that is indistinguishable from a
  -- network fault." This peer did something weaker still: it wrote NOTHING and
  -- kept the connection open, §4.11's SILENT DROP, "the weaker of the two
  -- precisely because nothing surfaces it". The assertion is that a reply ARRIVES
  -- at all — a dropped frame leaves `sendOver` waiting and the request_id is what
  -- correlates it back.
  ridOther <- nextReqId cl
  let otherRoot =
        makeEntity
          "system/protocol/some-other-thing"
          (VMap [(VText "request_id", VText ridOther)])
  rOther <- sendOverT (clHandle cl) (Envelope otherRoot [])
  assertEq "non-EXECUTE root → 400 invalid_request (a coded frame, not silence)" (400, Just "invalid_request") (statusOf rOther, codeOf rOther) >>= record

  -- ── 10. §4.2a (spike): a request the session's peer did not author is carried ──
  let stranger = either error id (identityOfSeed (BC.replicate 32 '\x33'))
  ridS <- nextReqId cl
  let sExec = makeExecuteTo (Just (idPeerId serverIdent)) ridS "system/tree" "get" getParams (Just typeRes) (idIdentityHash stranger) Nothing
      sSig = signEntity stranger sExec
  rS <- sendOverT handle (Envelope sExec [(idIdentityHash stranger, idPeerEntity stranger), (entHash sSig, sSig)])
  -- §4.2a / §4.7's retirement note (0.8.3.27): not_session_author is retired; a carried
  -- request with no expires_at is 400 invalid_request
  assertEq "author ≠ the session's peer, no expires_at → 400 invalid_request (carried)" (400, Just "invalid_request") (statusOf rS, codeOf rS) >>= record
  -- the audience is in the signed request (§3.2): another peer's → 400
  ridA <- nextReqId cl
  mcapA <- readIORef capRef
  let aExec = makeExecuteTo (Just (idPeerId clientIdent)) ridA "system/tree" "get" getParams (Just typeRes) (idIdentityHash clientIdent) (entHash <$> mcapA)
      aSig = signEntity clientIdent aExec
  rA <- sendOverT handle (Envelope aExec [(idIdentityHash clientIdent, idPeerEntity clientIdent), (entHash aSig, aSig)])
  assertEq "audience ≠ the responder → 400 invalid_request" (400, Just "invalid_request") (statusOf rA, codeOf rA) >>= record

  -- 6. teardown — a graceful §4.0 close from this side: CLOSE, the server answers
  -- what it admitted and sends its own, the transport ends. Bounded.
  closed <- timeout 5000000 (closeSession handle)
  assertEq "graceful close: both CLOSEs, the session ends" (Just ()) closed >>= record
  _ <- pure lsock

  rs <- readIORef results
  let passed = length (filter id rs)
      total = length rs
  BC.putStrLn (BC.pack ("== smoke: " ++ show passed ++ "/" ++ show total ++ " green =="))
  hFlush stdout
  unless (and rs) exitFailure
