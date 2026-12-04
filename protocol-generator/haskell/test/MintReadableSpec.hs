{-# LANGUAGE OverloadedStrings #-}

-- | Q-2 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — proposal P-2, folded as
-- §3.6 rule 1 in 0.8.3.24 (the same predicate, §5.2 @grant_readable@, now also
-- governs every dispatch-side check — see Fold24Spec V-2): at mint
-- (@configure@, @request@, @delegate@) a requested grant any of whose dimensions is
-- unreadable (§5.2 @scope_readable@), or whose @constraints@ / @allowances@ is
-- present, not null and not a map, is @400 invalid_request@ BEFORE the subset bound,
-- so @403 scope_exceeds_authority@ is only real excess. A @peers@ element that
-- decodes but is not canonical stays @400 unsupported_key_type@. Plus the P-1
-- re-confirmation rows this peer had none for (a null exclude is "or []"; an absent
-- include is unreadable), at dispatch.
--
-- DRIVEN OVER A SOCKET: an established connection (a real hello + authenticate),
-- then a signed EXECUTE carrying a root capability the peer granted. @request@ and
-- @configure@ are authored by the client; @delegate@ is same-peer-only in this peer
-- (501 otherwise), so its rows are authored by — and the connection authenticated
-- as — the peer's own identity.
--
-- @configure@ has no subset bound in this peer (it stores policy; the caller's
-- authority is the dispatch-time capability on @system/capability configure@), so
-- the 403 control is asserted at @request@ and @delegate@ only.
--
-- PLANTS: M1 readability after the subset bound (ill-typed rows go 403 at
-- request/delegate); M2 readability skipped for one dimension (operations: its rows
-- go 403/200); M3 null constraints treated as ill-typed (the null row goes 400).
module MintReadableSpec (spec) where

import qualified Data.ByteArray as BA
import Crypto.Hash (Digest, SHA256, hash)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Network.Socket (Socket)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model (makeEntity)
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)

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

-- | A requested grant: the caller's own (a subset of itself) with one field set.
with :: Text -> Value -> Value
with k v = case callerGrant of
  VMap kvs -> VMap ([(kk, vv) | (kk, vv) <- kvs, kk /= VText k] ++ [(VText k, v)])
  g -> g

sha256FormOf :: Identity -> Text
sha256FormOf i = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x01 (BA.convert (hash (idPublicKey i) :: Digest SHA256))))

inv, uk, exceed, admitted :: Answer -> Bool
inv a = case a of Answer 400 "invalid_request" _ -> True; _ -> False
uk a = case a of Answer 400 "unsupported_key_type" _ -> True; _ -> False
exceed a = case a of Answer 403 "scope_exceeds_authority" _ -> True; _ -> False
admitted a = case a of Answer 200 _ _ -> True; _ -> False

-- | (row, requested grant, expected)
rows :: [(String, Value, Answer -> Bool, String)]
rows =
  [ ("non-map operations", with "operations" (VText "get"), inv, "400 invalid_request")
  , ("operations.exclude: \"delete\"", with "operations" (VMap [(VText "include", texts ["*"]), (VText "exclude", VText "delete")]), inv, "400 invalid_request")
  , ("operations.include: [7]", with "operations" (VMap [(VText "include", VArray [VUInt 7])]), inv, "400 invalid_request")
  , ("non-map handlers", with "handlers" (texts ["system/capability"]), inv, "400 invalid_request")
  , ("non-map resources", with "resources" (VUInt 1), inv, "400 invalid_request")
  , ("non-map peers", with "peers" (VText "*"), inv, "400 invalid_request")
  , ("peers.include: [\"foo/*\"]", with "peers" (sc ["foo/*"]), inv, "400 invalid_request")
  , ("non-map constraints", with "constraints" (VArray [VUInt 1]), inv, "400 invalid_request")
  , ("non-map allowances", with "allowances" (VText "x"), inv, "400 invalid_request")
  , ("operations with no include (scope_readable: include is not an array)", with "operations" (VMap [(VText "exclude", texts ["delete"])]), inv, "400 invalid_request")
  , ("operations: null (a present non-map dimension; see the SITES finding)", with "operations" VNull, inv, "400 invalid_request")
  , ("constraints: null (null is absent)", with "constraints" VNull, admitted, "200")
  , ("allowances: null (null is absent)", with "allowances" VNull, admitted, "200")
  , ("operations.exclude: null (\"scope.exclude or []\")", with "operations" (VMap [(VText "include", texts ["*"]), (VText "exclude", VNull)]), admitted, "200")
  , ("SHA-256-form peers", with "peers" (sc [sha256FormOf helloIdentity]), uk, "400 unsupported_key_type")
  , ("control: the caller's own grant", callerGrant, admitted, "200")
  ]

-- | The bound still runs: a WELL-TYPED grant exceeding the caller.
exceedRow :: (String, Value, Answer -> Bool, String)
exceedRow = ("control: well-typed, exceeding the caller (handlers system/tree)", with "handlers" (sc ["system/tree"]), exceed, "403 scope_exceeds_authority")

mintOn :: Socket -> Identity -> Text -> Value -> IO Answer
mintOn sock who op g =
  let mk parent = case op of
        "configure" -> makeEntity "system/capability/policy-entry" (VMap [(VText "peer_pattern", VText "default"), (VText "grants", VArray [g])])
        "request" -> makeEntity "system/capability/request" (VMap [(VText "grants", VArray [g])])
        _ -> makeEntity "system/capability/delegate-request" (VMap [(VText "parent", VBytes parent), (VText "grants", VArray [g])])
      (frame, _) = execFrameAs who True [callerGrant] ("m-" <> op) "system/capability" op mk Nothing
   in rxSend sock frame

driveOp :: Text -> [(String, Value, Answer -> Bool, String)] -> IO [String]
driveOp op rs = withListeningPeer $ \p port -> withConn port $ \sock -> do
  dropPolicyEntries p -- F1: the caller's bound is these rows' subject, not the policy ceiling
  let who = if op == "delegate" then peerOwner else helloIdentity
  hs <- wireHandshakeAs who sock
  got <- mapM (\(n, g, want, wantS) -> (\a -> (n, a, want a, wantS)) <$> mintOn sock who op g) rs
  pure (["handshake failed" | not hs] ++ [T.unpack op ++ " | " ++ n ++ " | got " ++ show a ++ " | want " ++ w | (n, a, False, w) <- got])

-- | The P-1 re-confirmation rows at DISPATCH (system/capability request under a
-- caller capability whose own grant carries the shape): a null exclude is readable,
-- an absent include is not.
dispatchRow :: Value -> IO Answer
dispatchRow capGrant = withListeningPeer $ \_ port -> withConn port $ \sock -> do
  _ <- wireHandshake sock
  let mk _ = makeEntity "system/capability/request" (VMap [(VText "grants", VArray [])])
  rxSend sock (fst (execFrameAs helloIdentity True [capGrant] "d" "system/capability" "request" mk Nothing))

spec :: Spec
spec = describe "Q-2 / P-2: at mint, an unreadable requested grant is 400 invalid_request, BEFORE the subset bound" $ do
  mapM_
    ( \op ->
        it ("over the wire at " ++ T.unpack op ++ ": every row (" ++ show (length rows + (if op == "configure" then 0 else 1)) ++ ")") $ do
          bad <- driveOp op (rows ++ [exceedRow | op /= "configure"])
          bad `shouldBe` []
    )
    ["configure", "request", "delegate"]

  it "P-1 re-confirmed at dispatch: a caller grant with operations.exclude: null serves (200); one with no operations.include is refused (403)" $ do
    a <- dispatchRow (with "operations" (VMap [(VText "include", texts ["*"]), (VText "exclude", VNull)]))
    b <- dispatchRow (with "operations" (VMap [(VText "exclude", texts ["delete"])]))
    (admitted a, b) `shouldBe` (True, Answer 403 "capability_denied" "d")
