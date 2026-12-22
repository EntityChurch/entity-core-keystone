{-# LANGUAGE OverloadedStrings #-}

-- | K-32-1: amendment DRAFT 3 of
-- @PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF@
-- (entity-core-protocol @dev@ @ 31ee818), Part D's D-10–D-14. One group per
-- ruling, each citing its id. Rows that cross a socket use 'WireHarness' (the
-- transport's admission runs there; in-process 'dispatch' does not).
--
--   D-10 (F151)   a core get with no resource is checked on its prefix (the root):
--                 403 capability_denied under a narrowed child; under a catch-all
--                 grant the same 200 and the same listing as targets: [""]
--   D-11 (F152)   resource {targets: []} and request_id "" are 400 invalid_request
--                 at member types; targets [P] exclude [P] stays 400 path_required
--   D-12 (F154)   inside the hash-format cause a malformed hash wins, either order
--   D-13 (F155 a) a connect EXECUTE carrying author, capability, audience or
--                 expires_at is 400 at §4.7 step 4 (after 501 and 409); and is
--                 never SENT so
--   D-14 (F155 b) resource admission canonicalizes exclude as well as targets
--
-- PLANTS (each executed against the tree, backup in output/scratch/k32-haskell/):
--   D-10 drop the prefix check in 'treeGet''s absent arm            → (D10a)
--   D-11 accept "" and [] in 'executeMistyped'                     → (D11a) (D11b) (D11d)
--   D-12 first-failing-hash in 'envelopeOfCbor'                    → (D12a)
--   D-13 'connectStructureRefusal' back to author/capability only  → (D13a)
--   D-13 'senderRefusal' back to author/capability only            → (D13d)
--   D-14 admission over targets only ('resourcePaths')             → (D14a) (D14b)
module Amend3Spec (spec) where

import qualified Data.ByteString as BS
import Data.IORef
import Data.Text (Text)
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Transport
import EntityCore.Wire (envelopeOfFrame, executeMistyped, makeConnectExecute, makeExecuteTo, preAdmissionRefusal, senderRefusal)
import PeerHarness (H (..), dispatchRecorded, grantOf, newH, seedIdentity)
import WireHarness

-- ── helpers (the shape of Amend2Spec's) ──────────────────────────────────────

within :: IO a -> IO a
within io = timeout (30 * 1000000) io >>= maybe (expectationFailure "timed out" >> error "timed out") pure

answer :: Maybe Envelope -> (Int, Maybe Text)
answer menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    let root = envRoot env
        res = field root "result" >>= either (const Nothing) Just . entityOfCbor
     in (maybe (-1) fromIntegral (uintField root "status"), res >>= (`textField` "code"))

-- | The listing's @count@ in a 200 response, if any.
listingCount :: Maybe Envelope -> Maybe Integer
listingCount menv = do
  env <- menv
  res <- field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
  fromIntegral <$> uintField res "count"

setMembers :: Entity -> [(Value, Value)] -> Entity
setMembers e extra = case entData e of
  VMap kvs -> makeEntity (entType e) (VMap ([kv | kv@(k, _) <- kvs, k `notElem` map fst extra] ++ extra))
  _ -> e

wide :: Value
wide =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
    ]

-- | A child narrowed to one subtree.
narrow :: Value
narrow = grantOf ["system/tree"] ["get"] ["system/type/*"]

-- | A grant covering the resources but whose operations exclude get.
noGet :: Value
noGet = grantOf ["system/tree"] ["put"] ["*"]

ownerUri :: Text -> Text
ownerUri rel = "/" <> idPeerId peerOwner <> "/" <> rel

authored :: [Value] -> Text -> Text -> Text -> Maybe Value -> [(Value, Value)] -> BS.ByteString
authored grants rid uri op resource extra =
  let cl = helloIdentity
      owner = peerOwner
      tok =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash owner))
              , (VText "grantee", VBytes (idIdentityHash cl))
              , (VText "grants", VArray grants)
              , (VText "created_at", VUInt 1)
              ]
          )
      tokSig = signEntity owner tok
      exec0 = makeExecuteTo (Just (idPeerId owner)) rid uri op (makeEntity "primitive/any" (VMap [])) resource (idIdentityHash cl) (Just (entHash tok))
      exec = setMembers exec0 extra
      execSig = signEntity cl exec
      inc =
        [ (idIdentityHash cl, idPeerEntity cl)
        , (entHash tok, tok)
        , (entHash tokSig, tokSig)
        , (idIdentityHash owner, idPeerEntity owner)
        , (entHash execSig, execSig)
        ]
   in encode (envelopeToCbor (Envelope exec inc))

onWire :: BS.ByteString -> IO Answer
onWire frame = withListeningPeer $ \_ port -> withEstConn port $ \w -> rxSend w frame

onWireEnv :: BS.ByteString -> IO (Maybe Envelope)
onWireEnv frame = withListeningPeer $ \_ port -> withEstConn port $ \w -> rxSendEnv w frame

code :: Answer -> (Int, Text)
code a = case a of Answer s c _ -> (s, c); NoFrame -> (-1, "NO FRAME")

targets :: [Text] -> [Text] -> Maybe Value
targets ts ex =
  Just (VMap ((VText "targets", VArray (map VText ts)) : [(VText "exclude", VArray (map VText ex)) | not (null ex)]))

connectOn :: H -> Text -> [(Value, Value)] -> IO (Int, Maybe Text)
connectOn h op extra = do
  let exec = setMembers (makeConnectExecute ("c-" <> op) op (makeEntity "primitive/any" (VMap []))) extra
  answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec [])

boundary :: Value -> (Int, Text)
boundary v = either (preAdmissionRefusal . Right) (const (0, "decoded")) (envelopeOfFrame (encode v))

spec :: Spec
spec = describe "K-32-1: amendment DRAFT 3 (D-10–D-14)" $ do
  -- ── D-10 ─────────────────────────────────────────────────────────────────
  describe "D-10 (F151): a core get with no resource is checked on its prefix, the root" $ do
    let getAbsent g rid = authored [g] rid (ownerUri "system/tree") "get" Nothing []
        getRoot g rid = authored [g] rid (ownerUri "system/tree") "get" (targets [""] []) []
    it "(D10a) under a child narrowed to one subtree: absent -> 403 capability_denied, as targets: [\"\"] is (was 200, count 0)" $ within $ do
      a <- onWire (getAbsent narrow "d10a")
      b <- onWire (getRoot narrow "d10b")
      map code [a, b] `shouldBe` replicate 2 (403, "capability_denied")
    it "(D10b) under a catch-all grant: absent == targets: [\"\"] -- the same 200 and the same listing count (TWO-EMPTIES-1 arm (a) unchanged)" $ within $ do
      a <- onWireEnv (getAbsent wide "d10c")
      b <- onWireEnv (getRoot wide "d10d")
      (answer a, answer b, listingCount a == listingCount b, listingCount a /= Nothing)
        `shouldBe` ((200, Nothing), (200, Nothing), True, True)
    it "(D10c) with resource present nothing changes: the narrowed child's own subtree -> 200" $ within $ do
      a <- onWire (authored [narrow] "d10e" (ownerUri "system/tree") "get" (targets ["system/type/primitive/any"] []) [])
      code a `shouldBe` (200, "")

  -- ── D-11 ─────────────────────────────────────────────────────────────────
  describe "D-11 (F152): a stated minimum is member types" $ do
    let get rid res extra = authored [wide] rid (ownerUri "system/tree") "get" res extra
    it "(D11a) resource {targets: []} -> 400 invalid_request (was 403: the scope check over an empty list is vacuous)" $ within $
      (code <$> onWire (get "d11a" (Just (VMap [(VText "targets", VArray [])])) [])) `shouldReturn` (400, "invalid_request")
    it "(D11b) request_id \"\" -> 400 invalid_request, and the refusal carries request_id \"\"" $ within $ do
      menv <- onWireEnv (get "" (targets ["system/type/primitive/any"] []) [])
      (answer menv, field . envRoot <$> menv <*> pure "request_id") `shouldBe` ((400, Just "invalid_request"), Just (Just (VText "")))
    it "(D11c) the two empties are untouched: targets [P], exclude [P] -> 400 path_required; the control get -> 200" $ within $ do
      let pth = "system/type/primitive/any"
      a <- onWire (get "d11c" (targets [pth] [pth]) [])
      b <- onWire (get "d11d" (targets [pth] []) [])
      map code [a, b] `shouldBe` [(400, "path_required"), (200, "")]
    it "(D11d) executeMistyped: targets [] and request_id \"\" are mistyped; targets [P] with exclude [] is not" $ do
      -- (core 0.8.4.13 §5.2: an absent required member is mistyped, so every fixture
      -- carries params; before 2026-12-09 these omitted it.)
      let ex = setMembers (makeEntity "system/protocol/execute" (VMap [(VText "request_id", VText "r"), (VText "uri", VText "/x"), (VText "operation", VText "get"), (VText "params", entityToCbor (makeEntity "primitive/any" (VMap [])))]))
          rows =
            [ ("targets []", ex [(VText "resource", VMap [(VText "targets", VArray [])])], True)
            , ("request_id \"\"", ex [(VText "request_id", VText "")], True)
            , ("exclude [] beside targets [a]", ex [(VText "resource", VMap [(VText "targets", VArray [VText "a"]), (VText "exclude", VArray [])])], False)
            , ("request_id r", ex [], False)
            ]
      [(n, executeMistyped e) | (n, e, _) <- rows] `shouldBe` [(n, w) | (n, _, w) <- rows :: [(String, Entity, Bool)]]

  -- ── D-12 ─────────────────────────────────────────────────────────────────
  describe "D-12 (F154): inside the hash-format cause, malformed wins, whatever the order" $ do
    let root = makeEntity "primitive/any" (VMap [])
        stray = makeEntity "primitive/any" (VMap [(VText "x", VUInt 1)])
        env inc = VMap [(VText "root", entityToCbor root), (VText "included", VMap inc)]
        unsup = BS.cons 0x05 (BS.replicate 32 0x33) -- 33 bytes, a format nobody runs
        shortW = BS.cons 0x00 (BS.replicate 31 0x44) -- 32 bytes: sorts BEFORE unsup
        longW = BS.cons 0x00 (BS.replicate 40 0x55) -- 41 bytes: sorts AFTER unsup
    it "(D12a) an unsupported key beside a wrong-width SHA-256 key -> 400 invalid_request, the wrong-width key sorting first AND last" $
      [ boundary (env [(VBytes shortW, entityToCbor stray), (VBytes unsup, entityToCbor stray)])
        , boundary (env [(VBytes unsup, entityToCbor stray), (VBytes longW, entityToCbor stray)])
        ]
        `shouldBe` replicate 2 (400, "invalid_request")
    it "(D12b) the control: the unsupported key alone -> 400 unsupported_content_hash_format; the wrong-width key alone -> 400 invalid_request" $
      [boundary (env [(VBytes unsup, entityToCbor stray)]), boundary (env [(VBytes shortW, entityToCbor stray)])]
        `shouldBe` [(400, "unsupported_content_hash_format"), (400, "invalid_request")]
    it "(D12c) per hash: an unsupported format is unsupported whatever its length (1 byte); an undecodable hash (truncated varint; the format byte alone) wins beside one" $
      [ boundary (env [(VBytes (BS.pack [0x05, 0x01]), entityToCbor stray)])
        , boundary (env [(VBytes (BS.pack [0x80]), entityToCbor stray), (VBytes unsup, entityToCbor stray)])
        , boundary (env [(VBytes unsup, entityToCbor stray), (VBytes (BS.pack [0x05]), entityToCbor stray)])
        ]
        `shouldBe` [(400, "unsupported_content_hash_format"), (400, "invalid_request"), (400, "invalid_request")]

  -- ── D-13 ─────────────────────────────────────────────────────────────────
  describe "D-13 (F155 a): a connect EXECUTE carries none of author, capability, audience, expires_at" $ do
    it "(D13a) renew carrying audience alone, or expires_at alone -> 400 invalid_request (was 200)" $ do
      h <- newH False
      a <- connectOn h "renew" [(VText "audience", VText (peerLocal (hPeer h)))]
      b <- connectOn h "renew" [(VText "expires_at", VUInt 4102444800000)]
      [a, b] `shouldBe` replicate 2 (400, Just "invalid_request")
    it "(D13b) step 4 follows steps 2 and 3: an unimplemented op + audience -> 501; a second authenticate + expires_at -> 409; a bare renew -> 200" $ do
      h <- newH False
      a <- connectOn h "ping" [(VText "audience", VText (peerLocal (hPeer h)))]
      b <- connectOn h "authenticate" [(VText "expires_at", VUInt 4102444800000)]
      c <- connectOn h "renew" []
      [fst a, fst b, fst c] `shouldBe` [501, 409, 200]
    it "(D13c) the order guards (G-K32-1/2): once + author + expires_at on ping -> 501, on a second authenticate -> 409" $ do
      h <- newH False
      let o = [(VText "once", VBool True), (VText "author", VBytes (idIdentityHash (hClient h))), (VText "expires_at", VUInt 4102444800000)]
      a <- connectOn h "ping" o
      b <- connectOn h "authenticate" o
      [a, b] `shouldBe` [(501, Just "unsupported_operation"), (409, Just "connection_already_established")]
    it "(D13d) the sender rule: a connect EXECUTE with audience or expires_at is refused unsent; a bare one passes" $ do
      let bare = makeConnectExecute "s1" "renew" (makeEntity "primitive/any" (VMap []))
          withAud = setMembers bare [(VText "audience", VText (idPeerId peerOwner))]
          withExp = setMembers bare [(VText "expires_at", VUInt 4102444800000)]
      map (maybe False (const True) . senderRefusal) [bare, withAud, withExp] `shouldBe` [False, True, True]
      within $ withListeningPeer $ \_ port -> do
        client <- createPeer (BS.replicate 32 0x74) SeedPolicyStandard False
        Right d <- dialSessionVia BindEcs client "127.0.0.1" port (DialPeer (idPeerId peerOwner))
        r <- sendOverWithin (dHandle d) (Just 2000) (Envelope withExp [])
        n <- pendingCount (dHandle d)
        (case r of OutRefused _ -> True; _ -> False, n) `shouldBe` (True, 0)
    it "(D13e) the sender's GENERAL path: a dispatch-outbound naming system/protocol/connect, on a plain channel with a remote, carries no audience and no expires_at" $ do
      p <- createPeer (BS.replicate 32 0x75) SeedPolicyStandard False
      conn <- newConn
      let r = seedIdentity 0x9b
      writeIORef (connRemote conn) (Just (Remote (idPeerId r) (idIdentityHash r) (idPeerEntity r)))
      writeIORef (connChannel conn) ChanPlain
      sent <- newIORef Nothing
      writeIORef (connOutbound conn) (Just (\_ env -> writeIORef sent (Just env) >> pure OutTimedOut))
      _ <- outboundDispatch p conn "system/protocol/connect" "renew" (makeEntity "primitive/any" (VMap [])) Nothing Nothing [] [] Nothing
      -- the antecedent: the same call at a non-connect path carries both
      _ <- outboundDispatch p conn "system/tree" "get" (makeEntity "primitive/any" (VMap [])) Nothing Nothing [] [] Nothing
      Just env <- readIORef sent
      writeIORef sent Nothing
      _ <- outboundDispatch p conn "system/protocol/connect" "renew" (makeEntity "primitive/any" (VMap [])) Nothing Nothing [] [] Nothing
      Just cenv <- readIORef sent
      let has e k = maybe False (const True) (field (envRoot e) k)
      ( map (has env) ["audience", "expires_at"]
        , map (has cenv) ["author", "capability", "audience", "expires_at"]
        , senderRefusal (envRoot cenv)
        )
        `shouldBe` ([True, True], replicate 4 False, Nothing)
    it "(D13f) the order guard: resource {exclude: []} with no targets -> 400 invalid_request at admission" $
      admission False False (makeEntity "system/protocol/execute" (VMap [(VText "request_id", VText "r"), (VText "uri", VText "/x"), (VText "operation", VText "get"), (VText "resource", VMap [(VText "exclude", VArray [])])]))
        `shouldBe` AdmitRefuse 400 "invalid_request"

  -- ── D-14 ─────────────────────────────────────────────────────────────────
  describe "D-14 (F155 b): resource admission admits every path the caller writes in resource" $ do
    let pth = "system/type/primitive/any"
        get g rid ex = authored [g] rid (ownerUri "system/tree") "get" (targets [pth] ex) []
    it "(D14a) exclude ../system/tree -> 400 invalid_path, in scope (was 200) and under a child whose operations exclude get (was 403)" $ within $ do
      a <- onWire (get wide "d14a" ["../system/tree"])
      b <- onWire (get noGet "d14b" ["../system/tree"])
      map code [a, b] `shouldBe` replicate 2 (400, "invalid_path")
    it "(D14b) ./x and */x in exclude -> 400 invalid_path; at a path with no handler -> 400 invalid_path, never 404" $ within $ do
      a <- onWire (get wide "d14c" ["./x"])
      b <- onWire (get wide "d14d" ["*/x"])
      c <- onWire (authored [wide] "d14e" (ownerUri "app/no-such-handler") "get" (targets [pth] ["../x"]) [])
      map code [a, b, c] `shouldBe` replicate 3 (400, "invalid_path")
    it "(D14c) the controls: an admissible exclude -> 200; the same under the no-get child -> 403" $ within $ do
      a <- onWire (get wide "d14f" ["system/handler"])
      b <- onWire (get noGet "d14g" ["system/handler"])
      map code [a, b] `shouldBe` [(200, ""), (403, "capability_denied")]
