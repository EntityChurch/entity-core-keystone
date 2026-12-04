{-# LANGUAGE OverloadedStrings #-}

-- | SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24 (tier M1) — the five rules of
-- ENTITY-CORE-PROTOCOL 0.8.3.24 the per-peer read found unbuilt or unconfirmed here.
--
--   V-1 §1.5 "One form per key_type" + §5.2 @in_declared_form@: a peer-id has the
--       digest length its declared form fixes (identity-multihash: the public-key
--       size; SHA-256-form: 32). (was: hash_type only — a 33-byte Ed25519 "identity"
--       was a peer-id at mint, in a received grant, at the path guard and as a
--       @peer_pattern@)
--   V-2 §5.2 @grant_readable@'s last clause: a non-map @constraints@ / @allowances@
--       makes the grant unreadable at EVERY authority check. (was: refused only at
--       mint and in grant_subset — dispatch, every listing and PD-2 authorized it)
--   V-3 ONE @grant_readable@ at every grant loop, the @peers@ test included (rows
--       only: already built here as 'grantReadable' behind 'grWellTyped').
--   V-4 no rescue of an unreadable grant through the PD-2 target-minted relaxation
--       (rows only: readability is tested before the relaxation here).
--   V-5 §6.2: a hex @peer_pattern@ is the ACTIVE content_hash_format's length (66,
--       ecfv1-sha256). (was: 98-char SHA-384 hex STORED) SUPERSEDED by the
--       post-0.8.3.24 proposal rev 1 X-1: always @00@ + 64 hex, on every home.
--
-- Every wire row is driven over a socket (a real hello + authenticate, then signed
-- EXECUTEs under peer-granted capabilities) and carries its antecedent control.
--
-- PLANTS: V1p1 drop the length test from in_declared_form (V1a, V1c, V1d, V1g red);
-- V1p2 length tested only for hash_type 0x00 (V1e red); V2p drop the
-- constraints/allowances clause (V2a, V2b, V2d, V2e red; V2c green); V3p skip the
-- peers test at the listing site only (V3a red); V4p relax before the readability
-- test (V4a red); V5p every verifiable format's hex length (V5a red).
module Fold24Spec
  ( spec
    -- reused by Post24Spec (the post-0.8.3.24 proposal rev 1)
  , pidOf
  , ed31
  , ed33
  , sc
  , texts
  , setF
  , callerGrant
  , uk
  , admitted
  , Row
  , driveOp
  , perOp
  , dispatchUnder
  , pathAnswer
  , configurePattern
  ) where

import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Word (Word8)

import Test.Hspec

import EntityCore.Capability
  ( checkOutboundSubDispatch
  , grantSubset
  , isCanonicalPeerIdT
  , parseGrant
  , targetMintedPeersRelaxation
  , validateAbsolutePath
  , Scope (..)
  )
import EntityCore.Codec.CBOR (decode, encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.PeerId (PeerIdParts (..), derivePeerId, formatPeerId, inDeclaredForm)
import EntityCore.Wire (makeExecuteTo)

import PeerHarness (dropPolicyEntries)
import WireHarness

-- ── fixtures, built with the peer's own encoders ─────────────────────────────

pidOf :: Integer -> Integer -> Int -> Word8 -> Text
pidOf kt ht n b = TE.decodeUtf8 (formatPeerId (PeerIdParts kt ht (BS.replicate n b)))

-- | Base58(01 00 ‖ 33 B): Ed25519 identity form over 33 bytes (≥ 46 chars).
ed33 :: Text
ed33 = pidOf 0x01 0x00 33 0x42

-- | Base58(01 00 ‖ 31 B).
ed31 :: Text
ed31 = pidOf 0x01 0x00 31 0x42

-- | Base58(02 01 ‖ 31 B): Ed448, SHA-256-form, short — the recipe's V1e input. It is
-- 44 Base58 chars, UNDER is_peer_id's 46 floor, so at the path it is refused by the
-- floor whatever the length test says; 'ed448long' (33 B, 47 chars) is the row that
-- discriminates the SHA-256-form length at the path.
ed448short :: Text
ed448short = pidOf 0x02 0x01 31 0x42

-- | Base58(02 01 ‖ 33 B): Ed448, SHA-256-form, too long, >= 46 chars.
ed448long :: Text
ed448long = pidOf 0x02 0x01 33 0x42

texts :: [Text] -> Value
texts = VArray . map VText

sc :: [Text] -> Value
sc incl = VMap [(VText "include", texts incl)]

callerGrant :: Value
callerGrant =
  VMap
    [ (VText "handlers", sc ["system/capability"])
    , (VText "operations", sc ["*"])
    , (VText "resources", sc ["*", "/*/*"])
    , (VText "peers", sc ["*"])
    ]

setF :: Text -> Value -> Value -> Value
setF k v g = case g of
  VMap kvs -> VMap ([(kk, vv) | (kk, vv) <- kvs, kk /= VText k] ++ [(VText k, v)])
  _ -> g

wide :: Value
wide =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
    ]

uk, admitted :: Answer -> Bool
uk a = case a of Answer 400 "unsupported_key_type" _ -> True; _ -> False
admitted a = case a of Answer 200 _ _ -> True; _ -> False

-- ── wire drivers ─────────────────────────────────────────────────────────────

mintOn :: WConn -> Identity -> Text -> Value -> IO Answer
mintOn sock who op g =
  let gs = [(VText "grants", VArray [g])]
      mk parent = case op of
        "configure" -> makeEntity "system/capability/policy-entry" (VMap ((VText "peer_pattern", VText "default") : gs))
        "request" -> makeEntity "system/capability/request" (VMap gs)
        _ -> makeEntity "system/capability/delegate-request" (VMap ((VText "parent", VBytes parent) : gs))
      (frame, _) = execFrameAs who True [callerGrant] ("m-" <> op) "system/capability" op mk Nothing
   in rxSend sock frame

type Row = (String, Value, Answer -> Bool, String)

driveOp :: Text -> [Row] -> IO [String]
driveOp op rs = withListeningPeer $ \p port -> withConn port $ \sock -> do
  dropPolicyEntries p -- F1: the caller's bound is these rows' subject, not the policy ceiling
  let who = if op == "delegate" then peerOwner else helloIdentity
  hs <- wireHandshakeAs who sock
  got <- mapM (\(n, g, want, wantS) -> (\a -> (n, a, want a, wantS)) <$> mintOn sock who op g) rs
  pure (["handshake failed" | not hs] ++ [T.unpack op ++ " | " ++ n ++ " | got " ++ show a ++ " | want " ++ w | (n, a, False, w) <- got])

perOp :: String -> [Row] -> Spec
perOp label rs =
  mapM_ (\op -> it (label ++ " at " ++ T.unpack op) $ driveOp op rs `shouldReturn` []) ["configure", "request", "delegate"]

-- | A resource-less dispatch (@system/capability request@, @grants: []@) under a
-- caller capability whose grants are @capGrants@.
dispatchUnder :: [Value] -> IO Answer
dispatchUnder capGrants = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  _ <- wireHandshake sock
  let mk _ = makeEntity "system/capability/request" (VMap [(VText "grants", VArray [])])
  rxSend sock (fst (execFrameAs helloIdentity True capGrants "d" "system/capability" "request" mk Nothing))

-- | A root listing's @count@ (@get /<local>/system/tree@, no resource), or the refusal.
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

-- | The narrow grant that satisfies check_permission on a root listing but admits
-- no entry; a second, WIDE grant decides every entry at check_path_permission.
narrowListing :: Value
narrowListing = VMap [(VText "handlers", sc ["system/tree"]), (VText "operations", sc ["get"]), (VText "resources", sc ["nothing-here/*"])]

wideListing :: Value
wideListing = VMap [(VText "handlers", sc ["*"]), (VText "operations", sc ["*"]), (VText "resources", sc ["/*/*"]), (VText "peers", sc ["*"])]

-- | A signed, fully granted @get /<seg>/system/tree@ on an established connection.
pathAnswer :: Text -> IO (Bool, Answer)
pathAnswer s = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  hs <- wireHandshake sock
  a <- rxSend sock (execFrame True [wide] "v1" ("/" <> s <> "/system/tree") "get" (makeEntity "primitive/any" (VMap [])) Nothing)
  pure (hs, a)

configurePattern :: Text -> IO Answer
configurePattern pp = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  _ <- wireHandshake sock
  let mk _ = makeEntity "system/capability/policy-entry" (VMap [(VText "peer_pattern", VText pp), (VText "grants", VArray [callerGrant])])
  rxSend sock (fst (execFrameAs helloIdentity True [callerGrant] "pp" "system/capability" "configure" mk Nothing))

-- | A two-link chain owner -> mid -> client; the client presents the CHILD.
mid :: Identity
mid = either error id (identityOfSeed (BS.replicate 32 0xC7))

tokenOf :: Identity -> Identity -> Maybe ByteString -> [Value] -> Entity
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

-- ── PD-2 (in process: the gate has no wire driver without a live target) ──────

mkIdent :: Word8 -> Identity
mkIdent b = either (error . show) id (identityOfSeed (BS.replicate 32 b))

mkCap :: Identity -> Identity -> [Value] -> Entity
mkCap granter grantee grants =
  makeEntity
    "system/capability/token"
    (VMap [(VText "granter", VBytes (idIdentityHash granter)), (VText "grantee", VBytes (idIdentityHash grantee)), (VText "grants", VArray grants)])

pdLocal, pdTarget :: Identity
pdLocal = mkIdent 1
pdTarget = mkIdent 2

echoGrant :: Value
echoGrant =
  VMap
    [ (VText "handlers", sc ["system/validate/echo"])
    , (VText "operations", sc ["echo"])
    , (VText "resources", sc ["system/handler/system/validate/echo"])
    ]

echoResource :: Value
echoResource = VMap [(VText "targets", texts ["system/handler/system/validate/echo"])]

-- | The PD-2 gate for a foreign target with the handler's own grant @hg@ and an
-- optional target-minted credential whose one grant is @cg@.
pd2 :: Value -> Maybe Value -> Bool
pd2 hg mcg =
  let handlerGrant = mkCap pdLocal pdLocal [hg]
      cred = fmap (\g -> mkCap pdTarget pdLocal [g]) mcg
      inc = [(idIdentityHash pdTarget, idPeerEntity pdTarget), (idIdentityHash pdLocal, idPeerEntity pdLocal)]
        ++ maybe [] (\c -> let s = signEntity pdTarget c in [(entHash s, s)]) cred
   in checkOutboundSubDispatch (idPeerId pdLocal) (idPeerId pdTarget) "system/validate/echo" "echo" 0 (const False) (`lookup` inc) inc handlerGrant echoResource cred

relaxes :: Value -> Maybe [Text]
relaxes g =
  let c = mkCap pdTarget pdLocal [g]
      s = signEntity pdTarget c
      inc = [(idIdentityHash pdTarget, idPeerEntity pdTarget), (idIdentityHash pdLocal, idPeerEntity pdLocal), (entHash s, s)]
   in scIncl <$> targetMintedPeersRelaxation (idPeerId pdLocal) (idPeerId pdTarget) 0 (const False) (`lookup` inc) inc c

credBase :: Value
credBase = VMap [(VText k, sc ["*"]) | k <- ["handlers", "operations", "resources"]]

-- ── the agility corpus's Ed448 peer-id (the positive control) ────────────────

ed448Corpus :: IO (Maybe Text)
ed448Corpus = do
  raw <- BS.readFile "../shared/test-vectors/crypto-agility/agility-vectors.cbor"
  pure $ case decode raw of
    Right (VArray items) ->
      case [kvs | VMap kvs <- items, lookup (VText "id") kvs == Just (VText "key-type-ed448.2.peer_id")] of
        (kvs : _) -> case lookup (VText "canonical_base58") kvs of
          Just (VText t) -> Just t
          _ -> Nothing
        [] -> Nothing
    _ -> Nothing

spec :: Spec
spec = describe "0.8.3.24 (SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24): V-1 .. V-5" $ do
  describe "V-1 a peer-id has the digest length its declared form fixes (§1.5, §5.2 in_declared_form)" $ do
    it "fixtures: ed33 / Ed448-long are >= 46 Base58 chars; ed31 / Ed448-short are < 46" $
      (T.length ed33 >= 46, T.length ed448long >= 46, T.length ed31 < 46, T.length ed448short < 46) `shouldBe` (True, True, True, True)

    it "in_declared_form over digest lengths 0..64: exactly the table's length per declared code" $
      [ (kt, [n | n <- [0 .. 64], inDeclaredForm kt ht (BS.replicate n 1)])
      | (kt, ht) <- [(0x01, 0x00), (0x02, 0x01), (0x03, 0x01), (0x04, 0x00), (0x08, 0x01), (0x09, 0x00), (0x0A, 0x00), (0xFE, 0x01), (0x0B, 0x01)]
      ]
        `shouldBe` [(0x01, [32]), (0x02, [32]), (0x03, [32]), (0x04, [32]), (0x08, [32]), (0x09, [33]), (0x0A, [33]), (0xFE, [32]), (0x0B, [])]

    it "V1i positive control: every canonical id the peer uses is still canonical (own, client, mid, derived Ed448/ML-DSA-65, the agility corpus's Ed448)" $ do
      mc <- ed448Corpus
      fmap (const ()) mc `shouldBe` Just ()
      let ids =
            [ idPeerId peerOwner
            , idPeerId helloIdentity
            , idPeerId mid
            , TE.decodeUtf8 (formatPeerId (derivePeerId 0x02 (BS.replicate 57 0x11)))
            , TE.decodeUtf8 (formatPeerId (derivePeerId 0x03 (BS.replicate 1952 0x22)))
            ]
              ++ maybe [] pure mc
      map isCanonicalPeerIdT ids `shouldBe` map (const True) ids
      map isCanonicalPeerIdT [ed33, ed31, ed448short, ed448long] `shouldBe` [False, False, False, False]

    perOp "V1a/V1b mint: peers {include:[Ed25519 identity over 33 B / 31 B]} -> 400 unsupported_key_type (control: the caller's own id -> 200)"
      [ ("V1a 33 B", setF "peers" (sc [ed33]) callerGrant, uk, "400 unsupported_key_type")
      , ("V1b 31 B", setF "peers" (sc [ed31]) callerGrant, uk, "400 unsupported_key_type")
      , ("control: 32 B (the client's id)", setF "peers" (sc [idPeerId helloIdentity]) callerGrant, admitted, "200")
      ]

    it "V1c a RECEIVED grant peers {include:[*], exclude:[33 B]} satisfies nothing at dispatch -> 403 (control: no exclude -> 200)" $ do
      a <- dispatchUnder [setF "peers" (VMap [(VText "include", texts ["*"]), (VText "exclude", texts [ed33])]) callerGrant]
      b <- dispatchUnder [callerGrant]
      (a, b) `shouldBe` (Answer 403 "capability_denied" "d", Answer 200 "" "d")

    it "V1d/V1e/V1f validate_absolute_path: 33 B Ed25519, 31 B and 33 B Ed448 -> refused; undeclared 0x0B at 32 and 40 B -> passes; canonical -> passes" $
      map (\s -> validateAbsolutePath ("/" <> s <> "/system/tree")) [ed33, ed448short, ed448long, pidOf 0x0B 0x01 32 0x42, pidOf 0x0B 0x00 40 0x42, idPeerId mid]
        `shouldBe` [False, False, False, True, True, True]

    it "V1d wire, established: first segment Ed25519 identity over 33 B -> 400 invalid_path" $
      pathAnswer ed33 `shouldReturn` (True, Answer 400 "invalid_path" "v1")

    it "V1e wire, established: first segment Ed448 SHA-256-form over 31 B (under the floor) and over 33 B (the discriminating row) -> 400 invalid_path" $ do
      a <- pathAnswer ed448short
      b <- pathAnswer ed448long
      (a, b) `shouldBe` ((True, Answer 400 "invalid_path" "v1"), (True, Answer 400 "invalid_path" "v1"))

    it "V1f wire, established: an undeclared key_type 0x0B at 32 B and 40 B stays addressable -> 400 invalid_request (foreign namespace), not invalid_path" $ do
      a <- pathAnswer (pidOf 0x0B 0x01 32 0x42)
      b <- pathAnswer (pidOf 0x0B 0x00 40 0x42)
      (a, b) `shouldBe` ((True, Answer 400 "invalid_request" "v1"), (True, Answer 400 "invalid_request" "v1"))

    it "V1g configure: peer_pattern = Ed25519 identity over 33 B -> 400 unsupported_key_type (control: the canonical id -> 200)" $ do
      a <- configurePattern ed33
      b <- configurePattern (idPeerId helloIdentity)
      (a, b) `shouldBe` (Answer 400 "unsupported_key_type" "pp", Answer 200 "" "pp")

    -- RE-POINTED 2026-10-05 (post-0.8.3.24 proposal rev 1, X-7 = X7b): no is_peer_id
    -- floor at configure, so the value takes the code it takes in peers (was invalid_request).
    it "V1h a 31 B value (< 46 chars): peer_pattern -> 400 unsupported_key_type (X-7 step 4); the same value in peers at request -> 400 unsupported_key_type" $ do
      a <- configurePattern ed31
      b <- driveOp "request" [("V1h peers 31 B", setF "peers" (sc [ed31]) callerGrant, uk, "400 unsupported_key_type")]
      (a, b) `shouldBe` (Answer 400 "unsupported_key_type" "pp", [])

  describe "V-2 a non-map constraints / allowances makes the grant unreadable at EVERY authority check" $ do
    it "V2a/V2b/V2c dispatch: constraints: 7 -> 403, allowances: \"x\" -> 403, constraints: null -> 200 (control: neither -> 200)" $ do
      a <- dispatchUnder [setF "constraints" (VUInt 7) callerGrant]
      b <- dispatchUnder [setF "allowances" (VText "x") callerGrant]
      c <- dispatchUnder [setF "constraints" VNull callerGrant]
      d <- dispatchUnder [callerGrant]
      (a, b, c, d) `shouldBe` (Answer 403 "capability_denied" "d", Answer 403 "capability_denied" "d", Answer 200 "" "d", Answer 200 "" "d")

    it "V2d a root listing: a wide grant with constraints: 7 / allowances: \"x\" admits no entry -> count 0 (control: wide grant readable -> count > 0)" $ do
      a <- listingCount [narrowListing, setF "constraints" (VUInt 7) wideListing]
      b <- listingCount [narrowListing, setF "allowances" (VText "x") wideListing]
      c <- listingCount [narrowListing, wideListing]
      -- Re-pointed by amendment DRAFT 3 D-10 (F151): the absent resource is checked
      -- on the root, which no readable grant here covers -> 403 (was 200, count 0).
      (a, b, fmap (> 0) c) `shouldBe` (Left (Answer 403 "capability_denied" "l"), Left (Answer 403 "capability_denied" "l"), Right True)

    it "V2e PD-2: a handler grant with constraints: 7 does not authorize the outbound sub-dispatch (control: the same grant without it does)" $ do
      let cred = Just (setF "peers" (sc [idPeerId pdTarget]) credBase)
      (pd2 (setF "constraints" (VUInt 7) echoGrant) cred, pd2 (setF "allowances" (VText "x") echoGrant) cred, pd2 echoGrant cred)
        `shouldBe` (False, False, True)

  describe "V-3 one grant_readable at every grant loop, peers test included" $ do
    it "V3a a root listing: a wide grant whose peers is {include:[33 B Ed25519]} admits no entry -> count 0 (control: peers [*] -> count > 0)" $ do
      a <- listingCount [narrowListing, setF "peers" (sc [ed33]) wideListing]
      b <- listingCount [narrowListing, setF "peers" (sc ["garbage"]) wideListing]
      c <- listingCount [narrowListing, wideListing]
      -- Re-pointed by amendment DRAFT 3 D-10 (F151): the absent resource is checked
      -- on the root, which no readable grant here covers -> 403 (was 200, count 0).
      (a, b, fmap (> 0) c) `shouldBe` (Left (Answer 403 "capability_denied" "l"), Left (Answer 403 "capability_denied" "l"), Right True)

    it "V3b grant_subset: a child peers {include:[\"garbage\"]} / [33 B] under parent [*] is NOT covered (control: a canonical id is)" $ do
      let lp = idPeerId peerOwner
          sub child = grantSubset lp lp lp (parseGrant child) (parseGrant callerGrant)
      (sub (setF "peers" (sc ["garbage"]) callerGrant), sub (setF "peers" (sc [ed33]) callerGrant), sub (setF "peers" (sc [idPeerId mid]) callerGrant))
        `shouldBe` (False, False, True)

    it "V3b wire: a delegation chain whose child grant has peers {include:[\"garbage\"]} does not verify -> 403 (control: child peers [local id] -> 200)" $ do
      a <- chainDispatch [callerGrant] [setF "peers" (sc ["garbage"]) callerGrant]
      b <- chainDispatch [callerGrant] [setF "peers" (sc [idPeerId peerOwner]) callerGrant]
      (a, b) `shouldBe` (Answer 403 "capability_denied" "c", Answer 200 "" "c")

  -- RE-POINTED 2026-11-19 by -I DRAFT 1 (amended 2026-11-17), §6: "a credential the
  -- target minted, a single grant whose peers or constraints is unreadable — sent;
  -- refused at the target". V4a asserted the sender's refusal (keystone V4a,
  -- 0.8.3.24); under -I the sender reads no grant of the credential, so each
  -- unreadable target-minted single grant relaxes Dimension 4 to the TARGET and the
  -- gate admits it — the row that changes, not the peer (-I §6's last paragraph).
  describe "V-4 (as -I re-points it): an unreadable grant on a target-minted single grant is the target's to judge" $ do
    it "V4a (-I) a target-minted credential whose grant is unreadable is SENT: peers [33 B], peers [garbage], constraints: 7, operations: 7 each relax to the target and the gate admits (control: readable -> the same)" $ do
      let good = setF "peers" (sc [idPeerId pdTarget]) credBase
          bads =
            [ setF "peers" (sc [ed33]) credBase
            , setF "peers" (sc ["garbage"]) credBase
            , setF "constraints" (VUInt 7) good
            , setF "operations" (VUInt 7) good
            ]
      (map relaxes bads, map (pd2 echoGrant . Just) bads) `shouldBe` (map (const (Just [idPeerId pdTarget])) bads, map (const True) bads)
      (relaxes good, pd2 echoGrant (Just good)) `shouldBe` (Just [idPeerId pdTarget], True)

  describe "V-5 a hex peer_pattern's width (§6.2) — as AMENDED by post-0.8.3.24 rev 1 X-1: always 00 + 64 hex (Post24Spec X1a-X1c); the inputs below answer the same under both" $
    it "V5a 98-char lowercase hex -> 400 invalid_request; a 66-char hex under format byte 01 -> 400 invalid_request; V5b the active 66-char hex -> 200" $ do
      a <- configurePattern ("01" <> T.replicate 96 "a")
      b <- configurePattern ("01" <> T.replicate 64 "a")
      c <- configurePattern (hexOf (idIdentityHash helloIdentity))
      (a, b, c) `shouldBe` (Answer 400 "invalid_request" "pp", Answer 400 "invalid_request" "pp", Answer 200 "" "pp")
