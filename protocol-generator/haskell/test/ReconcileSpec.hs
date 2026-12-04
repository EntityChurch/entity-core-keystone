{-# LANGUAGE OverloadedStrings #-}

-- | Q-R of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — the cohort reconciliation
-- after the first port (2026-10-03): eight inputs the five M1 peers answered
-- differently, each pinned to ONE reading. The basis is the .23 grant type (§3.6):
-- on @system/capability/grant-entry@ the dimensions @handlers@, @resources@ and
-- @operations@ are REQUIRED, @peers@ / @constraints@ / @allowances@ OPTIONAL; and §1
-- makes a present @null@ on an OPTIONAL field absent.
--
-- EVERY ROW IS DRIVEN OVER A SOCKET (a peer listening via 'listenOn' + 'acceptLoop',
-- a real hello + authenticate, then signed EXECUTEs carrying capabilities the peer
-- granted), because every answer here is a wire answer. Each R-id carries its
-- antecedent control: the same request with the defect removed is admitted.
--
--   R1 @peers: null@ / @peers.exclude: null@ is ABSENT: mint admits, dispatch reads
--      the default. (was: 400 at mint, the grant satisfied nothing at dispatch)
--   R2 a REQUIRED dimension null or MISSING is unreadable: mint 400 invalid_request,
--      dispatch satisfies nothing. (was: missing read as empty — minted 200, and a
--      missing @resources@ AUTHORIZED a resource-less dispatch)
--   R3 a non-map grant element, or @grants@ absent / not an array: 400
--      invalid_request at configure / request / delegate. (was: minted / stored)
--   R4 unreadable AND a non-canonical @peers@ in one request: readability first.
--   R5 a Base58 @peer_pattern@ that decodes canonically but is < 46 chars fails
--      is_peer_id: none of the three forms, 400 invalid_request. (was: STORED, 200)
--      AMENDED by post-0.8.3.24 rev 1 X-7: no is_peer_id floor at configure; the
--      value decodes and is not canonical (V-1), so 400 unsupported_key_type.
--   R6 an unreadable dimension the dispatch never consults still makes the grant
--      satisfy nothing — readability per grant, up front. (was: a grant with an
--      unreadable @peers@ admitted listing entries, where only check_path_permission
--      runs and it never consults @peers@)
--   R7 PER GRANT PAIR (§5.6 grant_subset; recipe row corrected 2026-10-03): a CHILD
--      link carrying an unreadable grant does not verify — no drop-and-continue; an
--      unreadable PARENT grant covers nothing, but a readable sibling parent grant
--      may still cover the child (verifies); a parent whose only grant is unreadable
--      covers nothing (does not verify). (was, first port: parent side verified;
--      then, read per LINK: every parent [unreadable, good] refused)
--   R8 a SIGNED non-connect EXECUTE on a never-handshaken connection is 401
--      authentication_failed (§4.2's third pre-authorization rule; §4.7's 0.8.2.5
--      note). (was: served)
--
-- PLANTS (each must turn its own rows red): R1p null @peers@ read as unreadable;
-- R2p a missing required dimension read as empty; R6p readability checked only
-- inside matching; R7p drop-and-continue in the chain (child side); R7w whole-link
-- on the parent side; R7u an unreadable parent grant read as covering; R8p serve a
-- signed pre-handshake EXECUTE.
module ReconcileSpec (spec) where

import qualified Data.ByteArray as BA
import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE

import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import EntityCore.Wire (makeExecuteTo)

import PeerHarness (dropPolicyEntries)
import WireHarness

texts :: [Text] -> Value
texts = VArray . map VText

sc :: [Text] -> Value
sc incl = VMap [(VText "include", texts incl)]

-- | The caller's grant: system/capability, every op, every resource, every peer.
callerGrant :: Value
callerGrant =
  VMap
    [ (VText "handlers", sc ["system/capability"])
    , (VText "operations", sc ["*"])
    , (VText "resources", sc ["*", "/*/*"])
    , (VText "peers", sc ["*"])
    ]

-- | 'callerGrant' with field @k@ set to @v@.
with :: Text -> Value -> Value
with k v = case callerGrant of
  VMap kvs -> VMap ([(kk, vv) | (kk, vv) <- kvs, kk /= VText k] ++ [(VText k, v)])
  g -> g

-- | 'callerGrant' with field @k@ removed.
without :: Text -> Value
without k = case callerGrant of
  VMap kvs -> VMap [(kk, vv) | (kk, vv) <- kvs, kk /= VText k]
  g -> g

sha256FormOf :: Identity -> Text
sha256FormOf i = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x01 (BA.convert (hash (idPublicKey i) :: Digest SHA256))))

inv, uk, admitted :: Answer -> Bool
inv a = case a of Answer 400 "invalid_request" _ -> True; _ -> False
uk a = case a of Answer 400 "unsupported_key_type" _ -> True; _ -> False
admitted a = case a of Answer 200 _ _ -> True; _ -> False

type Row = (String, Maybe Value, Answer -> Bool, String)

-- | A mint at @op@ whose params carry @grants@ = the given value ('Nothing': absent).
mintOn :: WConn -> Identity -> Text -> Maybe Value -> IO Answer
mintOn sock who op mg =
  let gs = maybe [] (\g -> [(VText "grants", g)]) mg
      mk parent = case op of
        "configure" -> makeEntity "system/capability/policy-entry" (VMap ((VText "peer_pattern", VText "default") : gs))
        "request" -> makeEntity "system/capability/request" (VMap gs)
        _ -> makeEntity "system/capability/delegate-request" (VMap ((VText "parent", VBytes parent) : gs))
      (frame, _) = execFrameAs who True [callerGrant] ("m-" <> op) "system/capability" op mk Nothing
   in rxSend sock frame

-- | Every row at @op@, over one established connection; answers the mismatches.
driveOp :: Text -> [Row] -> IO [String]
driveOp op rs = withListeningPeer $ \p port -> withConn port $ \sock -> do
  dropPolicyEntries p -- F1: the caller's bound is these rows' subject, not the policy ceiling
  let who = if op == "delegate" then peerOwner else helloIdentity
  hs <- wireHandshakeAs who sock
  got <- mapM (\(n, g, want, wantS) -> (\a -> (n, a, want a, wantS)) <$> mintOn sock who op g) rs
  pure (["handshake failed" | not hs] ++ [T.unpack op ++ " | " ++ n ++ " | got " ++ show a ++ " | want " ++ w | (n, a, False, w) <- got])

one :: Value -> Maybe Value
one g = Just (VArray [g])

-- | A resource-less dispatch (@system/capability request@, @grants: []@) under a
-- caller capability whose grants are @capGrants@.
dispatchUnder :: [Value] -> IO Answer
dispatchUnder capGrants = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  _ <- wireHandshake sock
  let mk _ = makeEntity "system/capability/request" (VMap [(VText "grants", VArray [])])
  rxSend sock (fst (execFrameAs helloIdentity True capGrants "d" "system/capability" "request" mk Nothing))

-- | A root listing (@get /<local>/system/tree@, NO resource): the listing's @count@,
-- or the refusal. check_permission passes on a grant whose resources are not
-- consulted; each entry is then filtered by check_path_permission, which consults
-- handlers / operations / resources and NEVER @peers@.
listingCount :: [Value] -> IO (Either Answer Integer)
listingCount capGrants = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  _ <- wireHandshake sock
  let q = makeEntity "primitive/any" (VMap [])
      uri = "/" <> idPeerId peerOwner <> "/system/tree"
  menv <- rxSendEnv sock (fst (execFrameAs helloIdentity True capGrants "l" uri "get" (const q) Nothing))
  pure $ case menv of
    Nothing -> Left NoFrame
    Just env -> case answerOf env of
      Answer 200 _ _ ->
        let res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
         in case res >>= (`field` "count") of
              Just (VUInt n) -> Right (toInteger n)
              _ -> Left (answerOf env)
      a -> Left a

-- | A two-link chain owner -> mid -> client; the client presents the CHILD.
mid :: Identity
mid = either error id (identityOfSeed (BS.replicate 32 0xC7))

tokenOf :: Identity -> Identity -> Maybe BS.ByteString -> [Value] -> Entity
tokenOf granter grantee parent gs =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ (VText "granter", VBytes (idIdentityHash granter))
          , (VText "grantee", VBytes (idIdentityHash grantee))
          , (VText "grants", VArray gs)
          , (VText "created_at", VUInt 1)
          ]
            ++ maybe [] (\h -> [(VText "parent", VBytes h)]) parent
        )
    )

-- | A resource-less dispatch under the chain (parent grants, child grants).
chainDispatch :: [Value] -> [Value] -> IO Answer
chainDispatch parentGs childGs = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  _ <- wireHandshake sock
  let cl = helloIdentity
      root = tokenOf peerOwner mid Nothing parentGs
      child = tokenOf mid cl (Just (entHash root)) childGs
      params = makeEntity "system/capability/request" (VMap [(VText "grants", VArray [])])
      exec = makeExecuteTo (Just (idPeerId peerOwner)) "c" "system/capability" "request" params Nothing (idIdentityHash cl) (Just (entHash child))
      ents = [idPeerEntity cl, signEntity cl exec, root, signEntity peerOwner root, child, signEntity mid child, idPeerEntity mid, idPeerEntity peerOwner]
  rxSend sock (encode (envelopeToCbor (Envelope exec [(entHash e, e) | e <- ents])))

-- | A pre-handshake (or, @hs@ True, post-handshake) SIGNED EXECUTE at @uri@.
preHandshake :: Bool -> Text -> IO Answer
preHandshake hs uri = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  ok <- if hs then wireHandshake sock else pure True
  let mk _ = makeEntity "system/capability/request" (VMap [(VText "grants", VArray [])])
      wide = VMap [(VText "handlers", sc ["*"]), (VText "operations", sc ["*"]), (VText "resources", sc ["*", "/*/*"]), (VText "peers", sc ["*"])]
  a <- rxSend sock (fst (execFrameAs helloIdentity True [wide] "p" uri "request" mk Nothing))
  pure (if ok then a else NoFrame)

-- | The P-1 shape: an exclude that is not an array.
unreadableOps :: Value
unreadableOps = with "operations" (VMap [(VText "include", texts ["*"]), (VText "exclude", VText "delete")])

shortCanonical :: Text
shortCanonical = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x00 (BS.replicate 4 7)))

configurePattern :: Text -> IO Answer
configurePattern pp = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  _ <- wireHandshake sock
  let mk _ = makeEntity "system/capability/policy-entry" (VMap [(VText "peer_pattern", VText pp), (VText "grants", VArray [callerGrant])])
  rxSend sock (fst (execFrameAs helloIdentity True [callerGrant] "pp" "system/capability" "configure" mk Nothing))

ops :: [Text]
ops = ["configure", "request", "delegate"]

perOp :: String -> [Row] -> Spec
perOp label rs =
  mapM_ (\op -> it (label ++ " at " ++ T.unpack op ++ " (" ++ show (length rs) ++ " rows)") $ driveOp op rs `shouldReturn` []) ops

spec :: Spec
spec = describe "Q-R: the post-first-port reconciliation (R1-R8), over the wire" $ do
  describe "R1 a present null on an OPTIONAL field is absent (§1)" $ do
    perOp "R1 mint: peers: null and peers.exclude: null -> 200"
      [ ("peers: null", one (with "peers" VNull), admitted, "200")
      , ("peers.exclude: null", one (with "peers" (VMap [(VText "include", texts ["*"]), (VText "exclude", VNull)])), admitted, "200")
      , ("control: peers absent", one (without "peers"), admitted, "200")
      ]
    it "R1 dispatch: a caller grant with peers: null reads the default {include:[local]} -> 200 (control: peers absent -> 200)" $ do
      a <- dispatchUnder [with "peers" VNull]
      b <- dispatchUnder [without "peers"]
      (a, b) `shouldBe` (Answer 200 "" "d", Answer 200 "" "d")

  describe "R2 a REQUIRED dimension null or missing is unreadable" $ do
    perOp "R2 mint: handlers / resources / operations missing or null -> 400 invalid_request"
      ( [("missing " ++ T.unpack d, one (without d), inv, "400 invalid_request") | d <- ["handlers", "resources", "operations"]]
          ++ [("null " ++ T.unpack d, one (with d VNull), inv, "400 invalid_request") | d <- ["handlers", "resources", "operations"]]
          ++ [("control: the caller's own grant", one callerGrant, admitted, "200")]
      )
    it "R2 dispatch: a caller grant MISSING (or null) resources satisfies nothing, even resource-less -> 403 (control: present -> 200)" $ do
      a <- dispatchUnder [without "resources"]
      b <- dispatchUnder [with "resources" VNull]
      c <- dispatchUnder [callerGrant]
      (a, b, c) `shouldBe` (Answer 403 "capability_denied" "d", Answer 403 "capability_denied" "d", Answer 200 "" "d")

  describe "R3 a non-map grant element, or grants absent / not an array" $
    perOp "R3 mint: -> 400 invalid_request"
      [ ("grants: [7]", Just (VArray [VUInt 7]), inv, "400 invalid_request")
      , ("grants: [<own grant>, 7]", Just (VArray [callerGrant, VUInt 7]), inv, "400 invalid_request")
      , ("grants: [\"*\"]", Just (VArray [VText "*"]), inv, "400 invalid_request")
      , ("grants absent", Nothing, inv, "400 invalid_request")
      , ("grants: 7", Just (VUInt 7), inv, "400 invalid_request")
      , ("grants: {} (a map)", Just (VMap []), inv, "400 invalid_request")
      , ("control: grants: [<own grant>]", one callerGrant, admitted, "200")
      ]

  describe "R4 readability first, then the peers form test, then the subset bound" $
    perOp "R4 mint: unreadable operations AND a SHA-256-form peers -> 400 invalid_request"
      [ ("both", one (with "peers" (sc [sha256FormOf helloIdentity]) `withOps` VMap [(VText "include", VArray [VUInt 7])]), inv, "400 invalid_request")
      , ("control: peers form alone -> unsupported_key_type", one (with "peers" (sc [sha256FormOf helloIdentity])), uk, "400 unsupported_key_type")
      , ("control: readability alone -> invalid_request", one (with "operations" (VMap [(VText "include", VArray [VUInt 7])])), inv, "400 invalid_request")
      ]

  describe "R5 a Base58 peer_pattern that decodes canonically but is shorter than 46 chars" $
    -- RE-POINTED 2026-10-05 (post-0.8.3.24 proposal rev 1, X-7): is_peer_id's floor is
    -- not used at configure; the value decodes (§7.4) and is not canonical (a 4-byte
    -- Ed25519 digest, V-1), so it is step 4's 400 unsupported_key_type (was invalid_request).
    it "R5 configure: a short decoding non-canonical value -> 400 unsupported_key_type (X-7 step 4; control: the full canonical id -> 200)" $ do
      T.length shortCanonical < 46 `shouldBe` True
      a <- configurePattern shortCanonical
      b <- configurePattern (idPeerId helloIdentity)
      (a, b) `shouldBe` (Answer 400 "unsupported_key_type" "pp", Answer 200 "" "pp")

  describe "R6 an unreadable dimension the dispatch never consults: the grant satisfies nothing" $ do
    it "R6 go's input {handlers *, operations *, resources: 7}, resource-less -> 403 (control: resources readable -> 200)" $ do
      let g r = VMap [(VText "handlers", sc ["*"]), (VText "operations", sc ["*"]), (VText "resources", r)]
      a <- dispatchUnder [g (VUInt 7)]
      b <- dispatchUnder [g (VMap [(VText "include", texts ["*"]), (VText "exclude", VText "x")])]
      c <- dispatchUnder [g (sc ["*"])]
      (a, b, c) `shouldBe` (Answer 403 "capability_denied" "d", Answer 403 "capability_denied" "d", Answer 200 "" "d")
    it "R6 a root listing: a second grant with UNREADABLE peers admits no entry (check_path_permission never consults peers) -> count 0 (control: readable peers -> count > 0)" $ do
      let narrow = VMap [(VText "handlers", sc ["system/tree"]), (VText "operations", sc ["get"]), (VText "resources", sc ["nothing-here/*"])]
          wideP pv = VMap [(VText "handlers", sc ["*"]), (VText "operations", sc ["*"]), (VText "resources", sc ["/*/*"]), (VText "peers", pv)]
      bad <- listingCount [narrow, wideP (sc ["not-a-peer-id"])]
      bad2 <- listingCount [narrow, wideP (sc [sha256FormOf helloIdentity])]
      good <- listingCount [narrow, wideP (sc ["*"])]
      -- Re-pointed by amendment DRAFT 3 D-10 (F151): a get with no resource is now
      -- checked on its prefix, the root, as naming it is; neither grant covers the
      -- root (the narrow one by scope, the wide one by being unreadable), so the
      -- refusal is 403 where it was a 200 with count 0. The unreadable grant still
      -- admits nothing; the control's readable wide grant still lists.
      (bad, bad2, fmap (> 0) good) `shouldBe` (Left (Answer 403 "capability_denied" "l"), Left (Answer 403 "capability_denied" "l"), Right True)

  describe "R7 a chain link carrying an unreadable grant, read PER GRANT PAIR (§5.6 grant_subset)" $ do
    it "R7 child link [unreadable, good] / [7, good] -> 403 (no drop-and-continue; control: [good]/[good] -> 200)" $ do
      ctl <- chainDispatch [callerGrant] [callerGrant]
      ch <- chainDispatch [callerGrant] [unreadableOps, callerGrant]
      chN <- chainDispatch [callerGrant] [VUInt 7, callerGrant]
      [ctl, ch, chN] `shouldBe` (Answer 200 "" "c" : replicate 2 (Answer 403 "capability_denied" "c"))
    it "R7 parent link [unreadable, good] / [7, good], child [good] -> 200 (the readable parent grant covers; RE-POINTED 2026-10-03, was 403 under the whole-link reading)" $ do
      pa <- chainDispatch [unreadableOps, callerGrant] [callerGrant]
      paN <- chainDispatch [VUInt 7, callerGrant] [callerGrant]
      [pa, paN] `shouldBe` replicate 2 (Answer 200 "" "c")
    it "R7 ALLOW parent [{h *, ops *, res /*/*}, {h *, ops: 7, res /*/*}], child [{h *, ops [request], res /*/*}] -> 200 (the recipe's input, ops narrowed to the dispatched op)" $ do
      let g o = VMap [(VText "handlers", sc ["*"]), (VText "operations", o), (VText "resources", sc ["/*/*"])]
      a <- chainDispatch [g (sc ["*"]), g (VUInt 7)] [g (sc ["request"])]
      a `shouldBe` Answer 200 "" "c"
    it "R7 DENY a parent whose ONLY grant is unreadable covers nothing: parent [unreadable] / [7] / [{h *, ops: 7, res /*/*}], child [good] -> 403" $ do
      let g o = VMap [(VText "handlers", sc ["*"]), (VText "operations", o), (VText "resources", sc ["/*/*"])]
      a <- chainDispatch [unreadableOps] [callerGrant]
      b <- chainDispatch [VUInt 7] [callerGrant]
      c <- chainDispatch [g (VUInt 7)] [g (sc ["request"])]
      [a, b, c] `shouldBe` replicate 3 (Answer 403 "capability_denied" "c")

  describe "R8 a signed non-connect EXECUTE before the handshake (§4.2, §4.7 0.8.2.5)" $ do
    it "R8 never-handshaken, signed, own namespace -> NO frame (registered and unregistered path); control: after the handshake -> 200 / 404" $ do
      let own rel = "/" <> idPeerId peerOwner <> "/" <> rel
      a <- preHandshake False (own "system/capability")
      b <- preHandshake False (own "app/nothing-here")
      c <- preHandshake True (own "system/capability")
      d <- preHandshake True (own "app/nothing-here")
      -- INVERTED (0.8.3.26 §4.2): before establishment, NO frame (was 401).
      (a, b, c, d) `shouldBe` (NoFrame, NoFrame, Answer 200 "" "p", Answer 404 "handler_not_found" "p")
    it "R8 before the handshake an invalid path and a canonical foreign namespace also get NO frame (§4.2; was 400)" $ do
      a <- preHandshake False "/foo/system/capability"
      b <- preHandshake False ("/" <> idPeerId mid <> "/system/capability")
      (a, b) `shouldBe` (NoFrame, NoFrame)
  where
    withOps g v = case g of
      VMap kvs -> VMap ([(kk, vv) | (kk, vv) <- kvs, kk /= VText "operations"] ++ [(VText "operations", v)])
      _ -> g
