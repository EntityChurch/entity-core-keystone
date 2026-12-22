{-# LANGUAGE OverloadedStrings #-}

-- | Core proposal post-0.8.3.30 C DRAFT 5 (@PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-
-- MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK@), its §6
-- rows that are observable in process, plus the read-recipe readers this peer has.
-- Every refused input is paired with an admitted one.
--
--   NW   §2 items 1/6: no write rule at a signature pointer — a put there is
--        governed by the caller's capability (200 covering, 403 not), any entity,
--        and nothing is permanent
--   CP   §2 item 3: carrying persists nothing, without exception (a put carrying N
--        fresh-key signatures over the put entity stores none and no identity);
--        control: the caller's own signature written at its pointer is stored
--   RR   §2 items 2/2a: §3.5's read recipe at every reader — at a pointer NO field
--        is compared (the bytes verify over H under B's key, or not found here); in
--        included candidates are located by target and signer — the seed-policy
--        reader, the own-grant check, a chain whose pointer holds a relabel
--   HP   §6.5's remaining bullet: a handler storing authority for later keeps the
--        granter's VERIFYING signature, never a carried decoy
--   AL   §2 item 7a: @algorithm@ is REMOVED — never emitted, not in the type, and a
--        leftover member (any value) verifies the same as none
--   ST   §2 item 7, F175: strict Ed25519, S >= L refused
--   SX   §2 item 7: the EXACT strict set — every vector of
--        @shared/test-vectors/ed25519-strict/@ through 'Sig.ed25519Verify'
--   UN   §2 items 3a/5: unregister removes no signature
--   KP   §2 item 3c: @system/signature:keep@ — stores what verifies, repairs junk,
--        is decided by the request (each row at a peer that has met the signer and
--        one that has not), is authorized by the operation; DRAFTs 6/7: its types
--        are published (KP8), an unverifiable key_type is unsupported_key_type
--        (KP9), held is a binding or a declared retention (KP10). Since X-2
--        (0.8.3.32) a remote caller's keep is its own road (Core32Spec X2): the
--        identity / key-type / bytes / junk-repair / held rows ask the PEER'S OWN
--        keep ('ownKeep'), and KP4 asks the remote road's get-P rule
--   TR   §6.3: tree:put with entity absent or null removes the binding (refused
--        from v0.8.0 to 2026-10-26)
--
-- RETIRED with this file (C §6 "Retired"): SignatureSlotSpec (S-10's
-- verify-before-bind / reclaim / never-displaced rows and the slot verdict) and
-- Post29Spec's D-17 group (400 signature_path_conflict, the held slot, and D17d's
-- carried-signature ingestion). REWRITTEN at DRAFT 5: RR1, RR3 and RR4 asserted
-- DRAFT 2's target/signer comparison at a pointer (a relabel was "not found"); a
-- relabel at B's pointer is now B's signature over H.
module PostCSpec (spec) where

import qualified Crypto.PubKey.Ed25519 as Ed25519
import qualified Crypto.Error as CE
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import qualified Data.Text as T
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity, signatureAtPointer, verifySignature)
import EntityCore.Model
import EntityCore.Peer (Peer (..), newConn, ownKeep, responseSignedBy)
import qualified EntityCore.Signature as Sig
import qualified EntityCore.Store as Store
import qualified EntityCore.TypeDefs as TypeDefs
import EntityCore.Wire (makeExecute)
import PeerHarness
import SessionHarness (J (..), jget, jhex, jstr, parseJson)

-- ── helpers ──────────────────────────────────────────────────────────────────

targetE :: Text -> Entity
targetE tag = makeEntity "test/post-c-target" (VMap [(VText "tag", VText tag)])

inc :: Entity -> (ByteString, Entity)
inc e = (entHash e, e)

ptrOf :: Identity -> Entity -> Text
ptrOf who t = "/" <> idPeerId who <> "/system/signature/" <> hexOf (entHash t)

stranger :: Identity
stranger = seedIdentity 0x5c

-- | Rewrite (Just v) or drop (Nothing) one member of a signature's data.
setMember :: Text -> Maybe Value -> Entity -> Entity
setMember k mv s = case entData s of
  VMap kvs ->
    makeEntity (entType s) $
      VMap ([(k', v) | (k', v) <- kvs, k' /= VText k] ++ [(VText k, v) | Just v <- [mv]])
  _ -> s

withAlgorithm :: Text -> Entity -> Entity
withAlgorithm a = setMember "algorithm" (Just (VText a))

withoutAlgorithm :: Entity -> Entity
withoutAlgorithm = setMember "algorithm" Nothing

-- | F173's relabel: the same signature bytes, the unsigned @signer@ field changed.
relabel :: Identity -> Entity -> Entity
relabel to = setMember "signer" (Just (VBytes (idIdentityHash to)))

-- | Right signer and target, junk bytes.
junkBy :: Identity -> Entity -> Entity
junkBy who t = setMember "signature" (Just (VBytes (BS.replicate 64 0))) (signEntity who t)

leInt :: ByteString -> Integer
leInt = BS.foldr (\b acc -> acc * 256 + fromIntegral b) 0

leBytes :: Int -> Integer -> ByteString
leBytes n x = BS.pack [fromIntegral ((x `div` (256 ^ i)) `mod` 256) | i <- [0 .. n - 1]]

-- | R ‖ (S + L): the F175 malleation, computable by anyone from public bytes.
malleate :: ByteString -> ByteString
malleate sig = BS.take 32 sig <> leBytes 32 (leInt (BS.drop 32 sig) + Sig.ed25519L)

-- | Does crypton's own verifier (no strictness wrapper) accept these bytes?
cryptonAccepts :: ByteString -> ByteString -> ByteString -> Bool
cryptonAccepts pub msg sig = case (Ed25519.publicKey pub, Ed25519.signature sig) of
  (CE.CryptoPassed pk, CE.CryptoPassed s) -> Ed25519.verify pk msg s
  _ -> False

-- | The malleated form is one crypton's pre-check (@RS[63] & 224@, S >= 2^253) does
-- not catch: S + L < 2^253. True for about half of all signatures.
lenientShape :: ByteString -> Bool
lenientShape sig = leInt (BS.drop 32 (malleate sig)) < 2 ^ (253 :: Int)

sigBytes :: Entity -> ByteString
sigBytes s = maybe "" id (bytesField s "signature")

withSigBytes :: ByteString -> Entity -> Entity
withSigBytes b = setMember "signature" (Just (VBytes b))

reply :: Maybe Envelope -> (Int, Maybe Text)
reply menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
        res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
     in (st, if st == 200 then Nothing else res >>= (`textField` "code"))

-- | An authored tree get by the client under the peer-granted root @(cap, capSig)@,
-- with request id @rid@; @arrange@ rewrites the EXECUTE's own signature and the
-- whole @included@ (so a row can malleate, rewrite or reorder).
authored :: H -> Text -> (Entity, Entity) -> (Entity -> Entity) -> ([(ByteString, Entity)] -> [(ByteString, Entity)]) -> IO (Int, Maybe Text)
authored h rid (cap, capSig) fixSig arrange = do
  let cl = hClient h
      exec = makeExecute rid (relPath h "system/tree") "get" (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource ["system/type/primitive/any"] [])) (idIdentityHash cl) (Just (entHash cap))
      execSig = fixSig (signEntity cl exec)
      included = [inc (idPeerEntity cl), inc execSig, inc cap, inc capSig, inc (idPeerEntity (hOwner h))]
  reply <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec (arrange included))

putVia :: H -> [Value] -> [Entity] -> Text -> Entity -> IO (Int, Maybe Text)
putVia h grants extra path e = do
  r <-
    callAs h (capFor h grants) extra "system/tree" "put"
      (makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)]))
      (Just (treeGetResource [path] []))
  pure (rStatus r, rCode r)

covering :: [Value]
covering = [grantOf ["system/tree"] ["put"] ["*", "/*/*"]]

boundAt :: H -> Text -> IO (Maybe ByteString)
boundAt h = Store.hashAt (peerStore (hPeer h))

stored :: H -> ByteString -> IO Bool
stored h x = isJust <$> Store.getByHash (peerStore (hPeer h)) x

wide :: [Value]
wide = [grantOf ["*"] ["*"] ["*", "/*/*"]]

-- | The handshake-minted token for @who@ (§6.9a's seed reader runs here).
handshakeGrants :: H -> Identity -> IO [Value]
handshakeGrants h who = do
  conn <- newConn
  env <- handshakeEnv (hPeer h) conn who
  case [e | (_, e) <- envIncluded env, entType e == "system/capability/token"] of
    [t] -> pure (case field t "grants" of Just (VArray l) -> l; _ -> [])
    _ -> error "authenticate: expected exactly one minted token"

-- | The first element of an infinite search (never empty: about half qualify).
firstOf :: [a] -> a
firstOf xs = case xs of
  (x : _) -> x
  [] -> error "firstOf: empty"

-- ── the ed25519-strict corpus ───────────────────────────────────────────────

data SV = SV
  { svName :: String
  , svPub, svMsg, svSig :: ByteString
  , svExpect :: Bool -- ^ accept
  , svRefusal :: Maybe String
  }

strictVectors :: IO [SV]
strictVectors = do
  raw <- readFile "../shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json"
  j <- maybe (fail "ed25519-strict-vectors.json did not parse") pure (parseJson raw)
  case jget ["vectors"] j of
    Just (JA xs) ->
      pure
        [ SV
            { svName = jstr ["name"] x
            , svPub = jhex ["public_key"] x
            , svMsg = jhex ["message"] x
            , svSig = jhex ["signature"] x
            , svExpect = jstr ["expect"] x == "accept"
            , svRefusal = case jget ["refusal"] x of Just (JS r) -> Just r; _ -> Nothing
            }
        | x <- xs
        ]
    _ -> fail "ed25519-strict-vectors.json: no vectors array"

-- | crypton 1.1.5's own verdict per vector, as measured (SX-diag).
cryptonAlone :: String -> Bool
cryptonAlone n = n `notElem` ["noncanonical_R", "noncanonical_R_sign_bit", "mixed_order_A_cofactored_only", "mixed_order_R"]

-- | The pre-check 'Sig.ed25519StrictRefusal' should report for a corpus refusal:
-- the equation (and an accept) is crypton's, so no pre-check.
preCheckOf :: Maybe String -> Maybe String
preCheckOf r = case r of
  Just "equation" -> Nothing
  other -> other

-- ── keep ────────────────────────────────────────────────────────────────────

-- | A @system/signature/keep-request@: both members are DATA maps.
keepParams :: Entity -> Maybe Value -> Entity
keepParams sg mid =
  makeEntity "system/signature/keep-request" $
    VMap ((VText "signature", entData sg) : [(VText "identity", i) | Just i <- [mid]])

idMap :: Identity -> Maybe Value
idMap = Just . entData . idPeerEntity

keepGrant :: [Value]
keepGrant = [grantOf ["system/signature"] ["keep"] ["/*/*"]]

-- | keep under a grant naming system/signature + keep and nothing else, with
-- @extra@ carried in included. Answers (status, code, path, stored).
keepAs :: H -> [Value] -> [Entity] -> Entity -> IO (Int, Maybe Text, Maybe Text, Maybe Bool)
keepAs h grants extra prm = do
  r <- callAs h (capFor h grants) extra "system/signature" "keep" prm Nothing
  let res = rResult r
      stored' = case res >>= (`field` "stored") of Just (VBool b) -> Just b; _ -> Nothing
  pure (rStatus r, rCode r, if rStatus r == 200 then res >>= (`textField` "path") else Nothing, stored')

-- | The PEER'S OWN keep (X-2, 0.8.3.32): any signer, held = bound anywhere or
-- retained. BEFORE (until 2026-11-09, X-2): this was the wire keep ('keepAs' under
-- 'keepGrant'), which took the own road for a remote caller; that reading is
-- withdrawn, and the rows that used it ask the own road here.
keep :: H -> Entity -> Maybe Value -> IO (Int, Maybe Text, Maybe Text, Maybe Bool)
keep h sg mid = do
  (st, res) <- ownKeep (hPeer h) (keepParams sg mid)
  let stored' = case field res "stored" of Just (VBool b) -> Just b; _ -> Nothing
  pure (st, if st == 200 then Nothing else textField res "code", if st == 200 then textField res "path" else Nothing, stored')

-- | A system/tree get grant over the test subtree (X-2: a remote keep reads P).
keepGetGrant :: [Value]
keepGetGrant = [grantOf ["system/tree"] ["get"] ["test/*"]]

-- | A REMOTE keep by the client naming @targets@ as its resource.
keepAt :: H -> [Value] -> [Entity] -> Entity -> [Text] -> IO (Int, Maybe Text, Maybe Text, Maybe Bool)
keepAt h grants extra prm targets = do
  r <- callAs h (capFor h grants) extra "system/signature" "keep" prm (Just (treeGetResource targets []))
  let res = rResult r
      stored' = case res >>= (`field` "stored") of Just (VBool b) -> Just b; _ -> Nothing
  pure (rStatus r, rCode r, if rStatus r == 200 then res >>= (`textField` "path") else Nothing, stored')

-- | Bind @t@ at a test path: C DRAFT 6's /held/ is a binding or a declared
-- retention, never content-store presence. BEFORE (DRAFT 5): 'Store.putEntity'.
holdT :: H -> Entity -> IO ()
holdT h t = bindAt h ("test/held/" <> hexOf (entHash t)) t

-- | A fresh peer that has met @who@ (its system/peer in the content store), or not.
peerMeeting :: Bool -> Identity -> IO H
peerMeeting met who = do
  h <- newH False
  if met then Store.putEntity (peerStore (hPeer h)) (idPeerEntity who) else pure ()
  pure h

spec :: Spec
spec = describe "post-0.8.3.30 C DRAFT 7: a signature means what its math says; the pointer is where you look" $ do
  -- ── NW ───────────────────────────────────────────────────────────────────
  describe "NW (§2 items 1, 6): no write rule at a signature pointer" $ do
    -- RED before C: (a)-(d) and (f) answered 400 signature_path_conflict.
    it "(NW1) under a covering capability ANY entity at /{p}/system/signature/{hex t} -> 200 and bound; the last write wins (nothing is permanent)" $ do
      h <- newH False
      let cl = hClient h
          t = targetE "nw1"
          ptr = ptrOf cl t
          genuine = signEntity cl t
          steps =
            [ targetE "not-a-signature" -- (a) not a system/signature
            , junkBy cl t -- (b) does not verify
            , signEntity stranger t -- (c) another signer
            , signEntity cl (targetE "nw1-other") -- (d) another target
            , genuine -- (e)
            , junkBy cl t -- (f) over the genuine one
            ]
      rs <- mapM (putVia h covering [] ptr) steps
      bound <- boundAt h ptr
      (rs, bound) `shouldBe` (replicate 6 (200, Nothing), Just (entHash (junkBy cl t)))
    it "(NW2) control: a caller whose capability does not cover the pointer -> 403 capability_denied, nothing bound; the same capability's own path -> 200" $ do
      h <- newH False
      let cl = hClient h
          t = targetE "nw2"
          appOnly = [grantOf ["system/tree"] ["put"] ["app/*"]]
      a <- putVia h appOnly [] (ptrOf cl t) (signEntity cl t)
      bound <- boundAt h (ptrOf cl t)
      b <- putVia h appOnly [] "app/nw2" t
      (a, bound, b) `shouldBe` ((403, Just "capability_denied"), Nothing, (200, Nothing))
    it "(NW3) Store.bind has no slot predicate: junk binds, a verifying signature replaces it, junk replaces that" $ do
      h <- newH False
      let ow = hOwner h
          t = targetE "nw3"
          ptr = ptrOf ow t
          st = peerStore (hPeer h)
      Store.bind st ptr (junkBy ow t)
      a <- boundAt h ptr
      Store.bind st ptr (signEntity ow t)
      b <- boundAt h ptr
      Store.bind st ptr (junkBy ow t)
      c <- boundAt h ptr
      (a, b, c) `shouldBe` (Just (entHash (junkBy ow t)), Just (entHash (signEntity ow t)), Just (entHash (junkBy ow t)))

  -- ── CP ───────────────────────────────────────────────────────────────────
  describe "CP (§2 item 3): carrying persists nothing, without exception" $ do
    -- RED before C: the put bound each carried verifying signature at its signer's
    -- pointer and stored the signer's system/peer (bindCarriedSignatures).
    it "(CP1) a put of T carrying 3 verifying signatures over T, each by a fresh key -> 200; no signature and no identity from included is stored or bound" $ do
      h <- newH False
      let t = targetE "cp1"
          fresh = map seedIdentity [0xa1, 0xa2, 0xa3]
          sigs = [signEntity k t | k <- fresh]
          carried = map idPeerEntity fresh ++ sigs
      r <- putVia h covering carried "app/cp1" t
      boundT <- boundAt h (relPath h "app/cp1")
      sigsStored <- mapM (stored h . entHash) sigs
      idsStored <- mapM (stored h . idIdentityHash) fresh
      ptrs <- mapM (\k -> boundAt h (ptrOf k t)) fresh
      (r, boundT, or sigsStored, or idsStored, all isNothing ptrs)
        `shouldBe` ((200, Nothing), Just (entHash t), False, False, True)
    it "(CP2) control: the caller's own signature over T, written by the caller at its pointer under a covering capability, is stored" $ do
      h <- newH False
      let cl = hClient h
          t = targetE "cp2"
          g = signEntity cl t
      a <- putVia h covering [] "app/cp2" t
      b <- putVia h covering [] (ptrOf cl t) g
      bound <- boundAt h (ptrOf cl t)
      isStored <- stored h (entHash g)
      (a, b, bound, isStored) `shouldBe` ((200, Nothing), (200, Nothing), Just (entHash g), True)
    it "(CP3) the old auto-binding shape: a put of T carrying the peer's own genuine signature over T binds nothing at the peer's pointer" $ do
      h <- newH False
      let ow = hOwner h
          t = targetE "cp3"
      r <- putVia h covering [signEntity ow t] "app/cp3" t
      bound <- boundAt h (ptrOf ow t)
      (r, bound) `shouldBe` ((200, Nothing), Nothing)

  -- ── RR ───────────────────────────────────────────────────────────────────
  describe "RR (§2 item 2): §3.5's read recipe at every reader; a failure is not found here" $ do
    let ow = seedIdentity 0x61
        t = targetE "rr"
        g = signEntity ow t
        rr = signatureAtPointer (entHash t) (idPeerEntity ow)
        ed448Peer = setMember "key_type" (Just (VText "ed448")) (idPeerEntity ow)
    it "(RR1) signatureAtPointer compares no field: genuine, algorithm leftover/absent, signer relabelled, target relabelled -> found; another target's bytes, junk, a non-signature, nothing, an ed448 signer -> not found" $
      ( map (rr . Just) [g, withAlgorithm "system/peer" g, withoutAlgorithm g, relabel stranger g, setMember "target" (Just (VBytes (entHash (targetE "rr-other")))) g]
      , map rr [Just (signEntity ow (targetE "rr-other")), Just (junkBy ow t), Just t, Nothing]
      , signatureAtPointer (entHash t) ed448Peer (Just (setMember "signer" (Just (VBytes (entHash ed448Peer))) g))
      )
        `shouldBe` (replicate 5 True, replicate 4 False, False)
    -- The chain reads included, where candidates are LOCATED by target and signer
    -- (C DRAFT 5 item 2): a relabel whose signer field names another party is not
    -- a candidate there (RR2c), whatever the pointer holds.
    it "(RR2) a chain is judged from included: the owner's pointer holds a RELABEL of its signature over the caller's cap; the request carrying the genuine one -> 200; control the genuine alone -> 200; only the relabel carried -> 403" $ do
      h <- newH False
      let pair@(cap, capSig) = capFor h wide
      bindAt h ("system/signature/" <> hexOf (entHash cap)) (relabel stranger capSig)
      a <- authored h "rr2a" pair id id
      h2 <- newH False
      b <- authored h2 "rr2b" (capFor h2 wide) id id
      c <- authored h "rr2c" pair id (\l -> [e | e <- l, fst e /= entHash capSig] ++ [inc (relabel stranger capSig)])
      (a, b, c) `shouldBe` ((200, Nothing), (200, Nothing), (403, Just "capability_denied"))
    it "(RR3) the seed-policy reader (§6.9a): a token-shaped seed counts only when the bytes at its pointer verify over IT under the peer's key — genuine, algorithm leftover, a relabel -> granted; another target's bytes, a non-signature, nothing -> floor only" $ do
      let seedGrant = grantOf ["app/seed-c"] ["run"] ["app/seed-c/*"]
          run sigFor = do
            h <- newH False
            let o = hOwner h
                cl = hClient h
                seedTok =
                  makeEntity "system/capability/token" $
                    VMap
                      [ (VText "granter", VBytes (idIdentityHash o))
                      , (VText "grantee", VBytes (idIdentityHash cl))
                      , (VText "grants", VArray [seedGrant])
                      ]
            bindAt h ("system/capability/policy/" <> hexOf (idIdentityHash cl)) seedTok
            mapM_ (bindAt h ("system/signature/" <> hexOf (entHash seedTok))) (sigFor o seedTok)
            elem seedGrant <$> handshakeGrants h cl
      rs <-
        mapM
          run
          [ \o tk -> [signEntity o tk]
          , \o tk -> [withAlgorithm "ed448" (signEntity o tk)]
          , \o tk -> [relabel stranger (signEntity o tk)]
          , \o _ -> [signEntity o (targetE "rr3-other")]
          , \_ _ -> [targetE "not-a-signature"]
          , \_ _ -> []
          ]
      rs `shouldBe` [True, True, True, False, False, False]
    it "(RR4) the own-grant check (§6.8, item 5a): junk written at the peer's grant-signature pointer -> 403 permission_denied (fails closed); a relabel of the genuine -> 200 (no field compared); the genuine rebound -> 200; algorithm leftover -> 200" $ do
      -- RE-POINTED 2026-12-07 (alignment round A3): system/tree's grant scope is
      -- empty (max_scope does not count), so it has no grant; the row drives
      -- system/capability's (a revoke of a dummy hash; the marker bind is
      -- idempotent, so every call answers 200 when the grant validates).
      h <- newH True
      mg <- Store.getAt (peerStore (hPeer h)) (relPath h "system/capability/grants/system/capability")
      case mg of
        Nothing -> expectationFailure "no own grant for system/capability"
        Just gr -> do
          let ptr = "system/signature/" <> hexOf (entHash gr)
              gs = signEntity (hOwner h) gr
              dummy = makeEntity "primitive/any" (VMap [(VText "rr4", VUInt 1)])
              hit = do
                r <- call h wide "system/capability" "revoke" (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash dummy))])) Nothing
                pure (rStatus r, rCode r)
          bindAt h ptr (junkBy (hOwner h) gr)
          a <- hit
          bindAt h ptr (relabel (hClient h) gs)
          b <- hit
          bindAt h ptr gs
          c <- hit
          bindAt h ptr (withAlgorithm "system/peer" gs)
          d <- hit
          (a, b, c, d) `shouldBe` ((403, Just "permission_denied"), (200, Nothing), (200, Nothing), (200, Nothing))

  -- ── HP ───────────────────────────────────────────────────────────────────
  describe "HP (§6.5's remaining bullet): a handler storing authority keeps only the granter's verifying signature" $
    it "(HP1) register carrying a junk and a relabeled signature over its cap beside the genuine, in both orders -> the pointer holds the genuine one" $ do
      let run first = do
            h <- newH False
            let (cap, capSig) = capFor h [grantOf ["system/handler"] ["register"] ["*", "/*/*"]]
                decoys = [junkBy (hOwner h) cap, relabel (hOwner h) (signEntity stranger cap), idPeerEntity stranger]
                manifest = VMap [(VText "name", VText "hp1"), (VText "operations", VMap [(VText "run", VMap [])])]
                req = makeEntity "system/handler/register-request" (VMap [(VText "manifest", manifest)])
                cl = hClient h
                exec = makeExecute "hp1" (relPath h "system/handler") "register" req (Just (treeGetResource ["system/handler/app/hp1"] [])) (idIdentityHash cl) (Just (entHash cap))
                honest = [inc (idPeerEntity cl), inc (signEntity cl exec), inc cap, inc capSig, inc (idPeerEntity (hOwner h))]
                included = if first then map inc decoys ++ honest else honest ++ map inc decoys
            r <- reply <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec included)
            b <- boundAt h (ptrOf (hOwner h) cap)
            pure (r, b == Just (entHash capSig))
      rs <- mapM run [True, False]
      rs `shouldBe` replicate 2 ((200, Nothing), True)

  -- ── AL ───────────────────────────────────────────────────────────────────
  describe "AL (§2 item 7a): the algorithm field is removed; a leftover member is ignored" $ do
    it "(AL0) signEntity emits no algorithm member, and the rendered system/signature type declares none" $
      ( isNothing (field (signEntity stranger (targetE "al0")) "algorithm")
      , [ () | td <- TypeDefs.allTypes, TypeDefs.tdName td == "system/signature", isJust (lookup "algorithm" (TypeDefs.tdFields td)) ]
      , length [ () | td <- TypeDefs.allTypes, TypeDefs.tdName td == "system/signature" ]
      )
        `shouldBe` (True, [], 1)
    it "(AL1) a request whose capability's signature is carried with a leftover algorithm (ed448, system/peer) and without one -> 200, the same" $ do
      h <- newH False
      let (cap, capSig) = capFor h wide
          swapSig s' l = [e | e <- l, fst e /= entHash capSig] ++ [inc s']
      rs <-
        mapM
          (\(i, s') -> authored h ("al1-" <> T.pack (show i)) (cap, capSig) id (swapSig s'))
          (zip [0 :: Int ..] [capSig, withAlgorithm "ed448" capSig, withAlgorithm "system/peer" capSig, withoutAlgorithm capSig])
      rs `shouldBe` replicate 4 (200, Nothing)
    it "(AL2) a signed response whose signature's algorithm is rewritten or absent is accepted, as the original; a junk one is not" $ do
      let resp = seedIdentity 0x83
          root = makeEntity "system/protocol/execute-response" (VMap [(VText "request_id", VText "al2"), (VText "status", VUInt 200)])
          g = signEntity resp root
      rs <- mapM (\s' -> responseSignedBy (idPeerEntity resp) (Envelope root [inc s'])) [g, withAlgorithm "ed448" g, withoutAlgorithm g, junkBy resp root]
      rs `shouldBe` [True, True, True, False]
    it "(AL3) the request's own signature with algorithm rewritten or absent -> 200" $ do
      h <- newH False
      rs <- mapM (\(i, f) -> authored h ("al3-" <> T.pack (show i)) (capFor h wide) f id) (zip [0 :: Int ..] [withAlgorithm "ed448", withoutAlgorithm])
      rs `shouldBe` replicate 2 (200, Nothing)

  -- ── ST ───────────────────────────────────────────────────────────────────
  describe "ST (§2 item 7, F175): Ed25519 verification is strict — S >= L is refused" $ do
    let who = seedIdentity 0x84
        -- a target whose signature has the lenient shape (S + L < 2^253)
        lenientT = firstOf [t | i <- [0 :: Int ..], let t = targetE ("st-" <> T.pack (show i)), lenientShape (sigBytes (signEntity who t))]
        g = signEntity who lenientT
        msg = entHash lenientT
        pub = idPublicKey who
    it "(ST1) the library alone is lenient on S + L (crypton's ed25519_sign_open checks only S >= 2^253); this peer's verifier refuses it; S is accepted" $
      ( cryptonAccepts pub msg (sigBytes g)
      , cryptonAccepts pub msg (malleate (sigBytes g))
      , Sig.ed25519Verify pub msg (sigBytes g)
      , Sig.ed25519Verify pub msg (malleate (sigBytes g))
      , Sig.ed25519Verify pub msg (BS.take 32 (sigBytes g) <> leBytes 32 Sig.ed25519L)
      )
        `shouldBe` (True, True, Right True, Right False, Right False)
    it "(ST2) verifySignature and signatureAtPointer refuse the S + L entity; accept S" $
      ( verifySignature g (idPeerEntity who)
      , verifySignature (withSigBytes (malleate (sigBytes g)) g) (idPeerEntity who)
      , signatureAtPointer msg (idPeerEntity who) (Just (withSigBytes (malleate (sigBytes g)) g))
      )
        `shouldBe` (True, False, False)
    it "(ST3) a request signed with S + L -> 401 authentication_failed; control the same request with S -> 200" $ do
      h <- newH False
      let pair = capFor h wide
          cl = hClient h
          execFor r0 = makeExecute r0 (relPath h "system/tree") "get" (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource ["system/type/primitive/any"] [])) (idIdentityHash cl) (Just (entHash (fst pair)))
          rid = firstOf [r | i <- [0 :: Int ..], let r = "st3-" <> T.pack (show i), lenientShape (sigBytes (signEntity cl (execFor r)))]
          mall s = withSigBytes (malleate (sigBytes s)) s
      a <- authored h rid pair mall id
      b <- authored h rid pair id id
      (a, b) `shouldBe` ((401, Just "authentication_failed"), (200, Nothing))
    it "(ST4) a capability whose only carried signature is S + L -> 403 capability_denied; with S -> 200" $ do
      h <- newH False
      let mk = do
            -- a grant set whose root signature has the lenient shape
            let cands = [capFor h (wide ++ [grantOf ["app/st4"] ["run"] [T.pack ("app/st4/" <> show i)]]) | i <- [0 :: Int ..]]
            firstOf [c | c <- cands, lenientShape (sigBytes (snd c))]
          (cap, capSig) = mk
          mallSig = withSigBytes (malleate (sigBytes capSig)) capSig
      a <- authored h "st4a" (cap, capSig) id (\l -> [e | e <- l, fst e /= entHash capSig] ++ [inc mallSig])
      b <- authored h "st4b" (cap, capSig) id id
      (a, b) `shouldBe` ((403, Just "capability_denied"), (200, Nothing))

  -- ── SX ───────────────────────────────────────────────────────────────────
  describe "SX (§2 item 7): the exact strict set — shared/test-vectors/ed25519-strict" $ do
    vs <- runIO strictVectors
    it "(SX0) the corpus loads: 11 vectors, 2 accept and 9 refuse" $
      (length vs, length [() | v <- vs, svExpect v], length [() | v <- vs, not (svExpect v)]) `shouldBe` (11, 2, 9)
    mapM_
      ( \v ->
          it ("(SX) " ++ svName v ++ " -> " ++ (if svExpect v then "accept" else "refuse") ++ " through Sig.ed25519Verify, the peer's one Ed25519 entry point") $
            Sig.ed25519Verify (svPub v) (svMsg v) (svSig v) `shouldBe` Right (svExpect v)
      )
      vs
    -- MEASURED, not assumed (2026-10-25, crypton 1.1.5): what crypton's own
    -- verifier answers ALONE on each vector, and which strict pre-check fires
    -- first. crypton refuses the two non-canonical-R vectors by itself (it compares
    -- the recomputed R's canonical ENCODING with R's bytes) and the two mixed-order
    -- equation failures; it ACCEPTS S + L, small-order A and R, the F181 identity
    -- vector and a non-canonical A — so the pre-checks are what make the peer
    -- exact, and the accept-side vector mixed_order_A_k_multiple_of_8 shows no
    -- subgroup check was added.
    it "(SX-diag) crypton alone accepts S + L, small-order A/R, identity A+R, non-canonical A; the pre-checks catch each, in the corpus's order; the equation is crypton's" $
      [ (svName v, cryptonAccepts (svPub v) (svMsg v) (svSig v), Sig.ed25519StrictRefusal (svPub v) (svSig v)) | v <- vs ]
        `shouldBe` [ (svName v, cryptonAlone (svName v), preCheckOf (svRefusal v)) | v <- vs ]

  -- ── UN ───────────────────────────────────────────────────────────────────
  describe "UN (§2 item 5): unregister removes no signature" $
    it "(UN1) register binds the peer's grant signature; a client signature over the grant at the client's pointer -> 200; unregister leaves both bound" $ do
      h <- newH False
      st0 <- registerApp h "unc" []
      mg <- Store.getAt (peerStore (hPeer h)) (relPath h "system/capability/grants/app/unc")
      case mg of
        Nothing -> expectationFailure "register bound no grant"
        Just gr -> do
          let own = ptrOf (hOwner h) gr
              other = ptrOf (hClient h) gr
          ownBound <- boundAt h own
          r <- putVia h covering [] other (signEntity (hClient h) gr)
          u <-
            call h [grantOf ["system/handler"] ["unregister"] ["*", "/*/*"]] "system/handler" "unregister"
              (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource ["system/handler/app/unc"] []))
          ownAfter <- boundAt h own
          otherAfter <- boundAt h other
          (st0, ownBound, r, rStatus u, ownAfter, otherAfter)
            `shouldBe` (200, Just (entHash (signEntity (hOwner h) gr)), (200, Nothing), 200, Just (entHash (signEntity (hOwner h) gr)), Just (entHash (signEntity (hClient h) gr)))

  -- ── KP ───────────────────────────────────────────────────────────────────
  describe "KP (§2 item 3c): system/signature:keep" $ do
    let signer = seedIdentity 0x91
        t = targetE "kp"
        g = signEntity signer t
        ptr = ptrOf signer t
    it "(KP0) the handler is installed like the other system handlers: system/handler/system/signature names keep; an operation other than keep under a grant naming it -> 501" $ do
      h <- newH False
      iface <- Store.getAt (peerStore (hPeer h)) (relPath h "system/handler/system/signature")
      r <- call h [grantOf ["system/signature"] ["other"] ["/*/*"]] "system/signature" "other" (keepParams g (idMap signer)) Nothing
      ( fmap entType iface
        , iface >>= (`field` "operations") >>= \ops -> case ops of VMap kvs -> Just (map fst kvs); _ -> Nothing
        , (rStatus r, rCode r)
        )
        `shouldBe` (Just "system/handler/interface", Just [VText "keep"], (501, Just "unsupported_operation"))
    it "(KP1) keep stores what verifies: a genuine signature over a held target -> 200 stored:true at the invariant pointer, and the identity is stored; controls S + L and a relabelled target -> 400 signature_unverified, pointer unchanged; an unheld target -> 404 target_not_held" $ do
      h <- newH False
      holdT h t
      let other = targetE "kp-unheld"
      sl <- keep h (withSigBytes (malleate (sigBytes g)) g) (idMap signer)
      rt <- keep h (setMember "target" (Just (VBytes (entHash t))) (signEntity signer (targetE "kp-else"))) (idMap signer)
      un <- keep h (signEntity signer other) (idMap signer)
      pBefore <- boundAt h ptr
      a <- keep h g (idMap signer)
      pAfter <- boundAt h ptr
      idStored <- stored h (idIdentityHash signer)
      (sl, rt, un, pBefore, a, pAfter, idStored)
        `shouldBe` ( (400, Just "signature_unverified", Nothing, Nothing)
                   , (400, Just "signature_unverified", Nothing, Nothing)
                   , (404, Just "target_not_held", Nothing, Nothing)
                   , Nothing
                   , (200, Nothing, Just ptr, Just True)
                   , Just (entHash g)
                   , True
                   )
    it "(KP2) keep repairs junk and leaves a genuine signature alone: junk -> stored:true and the pointer verifies; again -> stored:false, unchanged; a relabel already there verifies -> stored:false; control a signer relabel -> 400 signature_unverified" $ do
      h <- newH False
      holdT h t
      Store.bind (peerStore (hPeer h)) ptr (junkBy signer t)
      a <- keep h g (idMap signer)
      p1 <- boundAt h ptr
      b <- keep h g (idMap signer)
      p2 <- boundAt h ptr
      h2 <- newH False
      holdT h2 t
      let rl = setMember "target" (Just (VBytes (entHash (targetE "kp-x")))) g
      Store.bind (peerStore (hPeer h2)) ptr rl
      c <- keep h2 g (idMap signer)
      p3 <- boundAt h2 ptr
      d <- keep h (relabel stranger g) (idMap stranger)
      pS <- boundAt h (ptrOf stranger t)
      (a, p1, b, p2, c, p3, d, pS)
        `shouldBe` ( (200, Nothing, Just ptr, Just True), Just (entHash g)
                   , (200, Nothing, Just ptr, Just False), Just (entHash g)
                   , (200, Nothing, Just ptr, Just False), Just (entHash rl)
                   , (400, Just "signature_unverified", Nothing, Nothing), Nothing
                   )
    it "(KP3) keep is decided by the request, never by what the peer has met — the same answers at a peer that has met the signer and one that has not" $ do
      let run met = do
            h <- peerMeeting met signer
            -- absent identity
            a <- keep h g Nothing
            -- wrong-hash identity (another key's map), and an extra member
            holdT h t
            b <- keep h g (idMap stranger)
            c <- keep h g (Just (VMap [(VText "public_key", VBytes (idPublicKey signer)), (VText "key_type", VText "ed25519"), (VText "peer_id", VText (idPeerId signer))]))
            pb <- boundAt h ptr
            -- a target carried only in the keep request's own included. X-2: asked
            -- on the REMOTE road (the own road reads no envelope at all), so the
            -- signer is the author (the client) and the request names P.
            -- BEFORE (until 2026-11-09, X-2): signed by `signer`, no resource.
            let t2 = targetE "kp-carried"
                cl = hClient h
                g2 = signEntity cl t2
                p2 = "test/held/" <> hexOf (entHash t2)
            d <- keepAt h (keepGetGrant ++ keepGrant) [t2, g2] (keepParams g2 (idMap cl)) [relPath h p2]
            t2Stored <- stored h (entHash t2)
            g2Stored <- stored h (entHash g2)
            pd <- boundAt h (ptrOf cl t2)
            -- control: the same target bound at P first
            holdT h t2
            e <- keepAt h (keepGetGrant ++ keepGrant) [] (keepParams g2 (idMap cl)) [relPath h p2]
            pure (a, b, c, pb, d, t2Stored, g2Stored, pd, e)
      met <- run True
      unmet <- run False
      let want =
            ( (400, Just "invalid_params", Nothing, Nothing)
            , (400, Just "signature_unverified", Nothing, Nothing)
            , (400, Just "signature_unverified", Nothing, Nothing)
            , Nothing
            , (404, Just "target_not_held", Nothing, Nothing)
            , False
            , False
            , Nothing
            , (200, Nothing, Just (ptrOf (seedIdentity 0x62) (targetE "kp-carried")), Just True)
            )
      (met, unmet) `shouldBe` (want, want)
    -- X-2 (0.8.3.32): a remote caller's keep is authorized by the keep grant AND a
    -- get of P. BEFORE (until 2026-11-09, X-2): "keep is authorized by the
    -- operation: a grant naming system/signature + keep (no tree grant at all) ->
    -- 200", by another signer, with no resource.
    it "(KP4) a remote keep needs the keep grant and a get of P: another operation -> 403; a tree:put grant over /*/system/signature/* -> 403; the keep grant alone -> 403 capability_denied; keep + get P -> 200" $ do
      h <- newH False
      let cl = hClient h
          gc = signEntity cl t
          prm = keepParams gc (idMap cl)
          pP = [relPath h ("test/held/" <> hexOf (entHash t))]
          ptrC = ptrOf cl t
      holdT h t
      no1 <- keepAt h [grantOf ["system/signature"] ["not-keep"] ["/*/*"]] [] prm pP
      no2 <- keepAt h [grantOf ["system/tree"] ["put"] ["/*/system/signature/*"]] [] prm pP
      no3 <- keepAt h keepGrant [] prm pP
      pNo <- boundAt h ptrC
      yes <- keepAt h (keepGrant ++ keepGetGrant) [] prm pP
      (no1, no2, no3, pNo, yes)
        `shouldBe` ( (403, Just "capability_denied", Nothing, Nothing)
                   , (403, Just "capability_denied", Nothing, Nothing)
                   , (403, Just "capability_denied", Nothing, Nothing)
                   , Nothing
                   , (200, Nothing, Just ptrC, Just True)
                   )
    it "(KP5) a leftover algorithm member on the kept signature is ignored: 200 stored:true; a non-map signature or identity -> 400 invalid_params" $ do
      h <- newH False
      holdT h t
      a <- keep h (withAlgorithm "ed448" g) (idMap signer)
      b <- keepAs h keepGrant [] (makeEntity "system/signature/keep-request" (VMap [(VText "signature", VBytes "x"), (VText "identity", entData (idPeerEntity signer))]))
      c <- keepAs h keepGrant [] (makeEntity "system/signature/keep-request" (VMap [(VText "signature", entData g), (VText "identity", VText "x")]))
      (a, b, c)
        `shouldBe` ( (200, Nothing, Just ptr, Just True)
                   , (400, Just "invalid_params", Nothing, Nothing)
                   , (400, Just "invalid_params", Nothing, Nothing)
                   )
    -- M1 DRAFT 5 agreement (SPEC-AMBIGUITY-LOG, DRAFT 5 entry), decision 1: item 2's
    -- "at a pointer no field of the entity is compared" includes its type — an entity
    -- of ANY type at B's pointer whose signature bytes verify over H under B's key is
    -- B's signature there, to the read recipe and to keep's step (f).
    it "(KP6) decision 1: an entity of another type at the pointer whose bytes verify is found, and keep leaves it alone (stored:false); control: the same type with junk bytes is not found" $ do
      h <- newH False
      holdT h t
      let other = makeEntity "test/not-a-signature" (VMap [(VText "signature", VBytes (sigBytes g))])
          otherJunk = makeEntity "test/not-a-signature" (VMap [(VText "signature", VBytes (BS.replicate 64 0))])
      Store.bind (peerStore (hPeer h)) ptr other
      r <- keep h g (idMap signer)
      afterP <- boundAt h ptr
      ( signatureAtPointer (entHash t) (idPeerEntity signer) (Just other)
        , signatureAtPointer (entHash t) (idPeerEntity signer) (Just otherJunk)
        , r
        , afterP
        )
        `shouldBe` (True, False, (200, Nothing, Just ptr, Just False), Just (entHash other))
    -- Decision 2: a signature map lacking signer / target / signature (bytes) fails
    -- keep-request's shape — step (a), 400 invalid_params, never signature_unverified.
    it "(KP7) decision 2: a signature lacking signer, target or signature bytes -> 400 invalid_params, nothing bound" $ do
      h <- newH False
      holdT h t
      rs <- mapM (\k -> keep h (setMember k Nothing g) (idMap signer)) ["signer", "target", "signature"]
      pb <- boundAt h ptr
      (rs, pb) `shouldBe` (replicate 3 (400, Just "invalid_params", Nothing, Nothing), Nothing)
    -- C DRAFT 7 item 3c: a peer hosting the handler registers both keep types at
    -- system/type/*; neither is in the §9.5 floor, so the published set is 54 + 2.
    -- BEFORE (DRAFT 5 decision 3): not published, exactly 54. PLANT: publish
    -- without 'TypeDefs.signatureHandlerTypes'.
    -- Re-pointed 2026-12-08 (K-08l-1, core 0.8.4.11 §9.5's conditional class): §3.10's
    -- three Types handler types are published beside them (K08lSpec (2a)-(2c)), so 59
    -- bound. Was 56.
    it "(KP8) C DRAFT 7 item 3c: keep-request and keep-result are published beside the floor; the floor stays 54, 59 bound (with the Types handler's 3)" $ do
      h <- newH False
      let st = peerStore (hPeer h)
      kr <- Store.getAt st (relPath h "system/type/system/signature/keep-request")
      ks <- Store.getAt st (relPath h "system/type/system/signature/keep-result")
      ts <- Store.bindingsUnder st (relPath h "system/type/")
      (isJust kr, isJust ks, length TypeDefs.allTypes, length ts) `shouldBe` (True, True, 54, 59)
    -- C DRAFT 6 (§1.5): an identity that hashes to signer whose key_type this peer
    -- cannot verify -> 400 unsupported_key_type, before the bytes and before held.
    -- This peer advertises key_types ["ed25519"] and verifies Ed25519 only.
    -- BEFORE (DRAFT 5): signature_unverified.
    it "(KP9) an unverifiable key_type (ml-dsa-65, slh-dsa-sha2-128s, ed448, an unknown) -> 400 unsupported_key_type, nothing bound; control ed25519 -> 200" $ do
      h <- newH False
      holdT h t
      let kts = ["ml-dsa-65", "slh-dsa-sha2-128s", "ed448", "x-unknown"]
          withKt kt =
            let m = VMap [(VText "public_key", VBytes (idPublicKey signer)), (VText "key_type", VText kt)]
                sg = setMember "signer" (Just (VBytes (entHash (makeEntity "system/peer" m)))) g
             in (sg, m)
      rs <- mapM (\kt -> let (sg, m) = withKt kt in keep h sg (Just m)) kts
      pb <- boundAt h ptr
      ok' <- keep h g (idMap signer)
      (rs, pb, ok')
        `shouldBe` ( replicate 4 (400, Just "unsupported_key_type", Nothing, Nothing)
                   , Nothing
                   , (200, Nothing, Just ptr, Just True)
                   )
    -- C DRAFT 6/7 §6 "Held is visible retention": T bound at a path, the binding
    -- deleted, keep of a genuine signature over T -> 404 target_not_held, though T is
    -- still in the content store (§6.3: removal leaves it there). Control: T bound at
    -- a second path as well -> 200. PLANT: 'Store.held' reading the content store.
    it "(KP10) held is visible retention: T bound then unbound -> 404 target_not_held while T is in the content store; control bound at a second path -> 200" $ do
      h <- newH False
      let a = "test/held-a/" <> hexOf (entHash t)
          b = "test/held-b/" <> hexOf (entHash t)
      bindAt h a t
      unbindAt h a
      inStore <- stored h (entHash t)
      r1 <- keep h g (idMap signer)
      bindAt h a t
      bindAt h b t
      unbindAt h a
      r2 <- keep h g (idMap signer)
      (inStore, r1, r2)
        `shouldBe` (True, (404, Just "target_not_held", Nothing, Nothing), (200, Nothing, Just ptr, Just True))

  -- ── TR ───────────────────────────────────────────────────────────────────
  -- §6.3: "When `entity` is absent or null: removes the binding at the path. The
  -- entity remains in the content store." An unbound path -> 404 not_found
  -- (A-K41-1, the reference's reading). PLANT: the v0.8.0 400 unexpected_params.
  -- core 0.8.4.20 §6.3 *put's result* (-M): a removal answers system/hash ZERO_HASH
  -- (33 x 0x00). BEFORE (until 2026-12-21): system/tree/put-result {removed: true}.
  describe "TR (§6.3): tree:put with entity absent or null removes the binding" $
    it "(TR1) entity absent and entity null: 200 system/hash ZERO_HASH, unbound, T still in the content store; again on the unbound path -> 404 not_found" $ do
      h <- newH False
      let t = targetE "tr1"
          rel = "test/remove/" <> hexOf (entHash t)
          putParams prm = do
            r <- callAs h (capFor h covering) [] "system/tree" "put" prm (Just (treeGetResource [relPath h rel] []))
            pure (rStatus r, rCode r, rResult r >>= \e -> if entType e == "system/hash" then Just (entData e) else Nothing)
          run prm = do
            bindAt h rel t
            a <- putParams prm
            bound <- boundAt h (relPath h rel)
            inStore <- stored h (entHash t)
            b <- putParams prm
            pure (a, bound, inStore, b)
      rs <- mapM run [makeEntity "primitive/any" (VMap []), makeEntity "primitive/any" (VMap [(VText "entity", VNull)])]
      rs `shouldBe` replicate 2 ((200, Nothing, Just (VBytes (BS.replicate 33 0))), Nothing, True, (404, Just "not_found", Nothing))
