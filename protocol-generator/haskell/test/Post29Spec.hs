{-# LANGUAGE OverloadedStrings #-}

-- | K-33-1 / K-34 / K-35-1: core @0.8.3.29@ (F156, F157, F159) and post-0.8.3.29
-- DRAFT 2 (@PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-
-- VERIFIES-AND-A-SCHEME-IS-NOT-A-SEGMENT@, entity-core-protocol @dev@ @ d21c900).
-- One group per ruling, each citing its id; every refused input is paired with an
-- admitted one (GUIDE-CONFORMANCE §2.4a, F165). Every F159/F160 row plants its
-- decoy in BOTH orders of @included@ — in-process, so the order is the list's and
-- not ECF map order.
--
--   F156          effective_targets: an unmatchable caller exclude covers every target
--   F157          admission: targets AND exclude, §1.4's path rules, NEVER_MATCH → 400
--   F159          a chain link's signature: any by its granter that verifies suffices
--   F160 item 1   the class rule: the request signature, multi-sig constituents, the
--                 session proof (§4.6), every signature check — signatureVerifies
--   F160 item 3   §4.7: one candidate system/peer satisfies all three; a decoy first
--                 (DRAFT 3 F170: the candidate is the identity entity — a decoy that
--                 signs the proof itself is never kept, in either order)
--   F160 item 4   the EXECUTE_RESPONSE arm: signatureVerifies over the root
--   F160 item 6   the identity recorded is the candidate that satisfied the check
--   D-15          canonicalize normalizes first; entity://{p}/x answers as /{p}/x
--   D-16          pathRulesHold: C0 and DEL refused (400 even where scope denies)
--   F164          admission does not test the first segment
--   D-17          a tree:put at a signature slot that cannot bind: 400
--                 signature_path_conflict, nothing bound; ingestion unchanged
--
-- PLANTS: each executed against the tree (backup in output/scratch/k33-haskell/);
-- the results are recorded in the K-33 report and in status/SPEC-AMBIGUITY-LOG.md.
module Post29Spec (spec) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.IORef
import Data.Text (Text)
import Data.Word (Word8)
import Test.Hspec

import EntityCore.Capability
  ( Verdict (..)
  , Scope (..)
  , canonicalize
  , checkResourceScope
  , effectiveTargets
  , pathRulesHold
  , resourceEntryAdmitted
  , validateAbsolutePath
  , verifyCapabilityChain
  )
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), isIdentityEntity, peerIdOf, signEntity, signatureVerifies)
import EntityCore.Model
import EntityCore.Peer
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeConnectExecute, makeExecute)
import PeerHarness

-- ── helpers ──────────────────────────────────────────────────────────────────

-- | A signature by @signer@ over @t@ whose bytes are junk (@k@ × 64): the right
-- target and signer, and it does not verify — the decoy.
forged :: Word8 -> Identity -> Entity -> Entity
forged k signer t =
  makeEntity
    "system/signature"
    ( VMap
        [ (VText "target", VBytes (entHash t))
        , (VText "signer", VBytes (idIdentityHash signer))
        , (VText "algorithm", VText "ed25519")
        , (VText "signature", VBytes (BS.replicate 64 k))
        ]
    )

inc :: Entity -> (ByteString, Entity)
inc e = (entHash e, e)

-- | The two orders a decoy can take beside the honest entries.
bothOrders :: [(ByteString, Entity)] -> [(ByteString, Entity)] -> [[(ByteString, Entity)]]
bothOrders decoys honest = [decoys ++ honest, honest ++ decoys]

wide :: Value
wide = grantOf ["*"] ["*"] ["*", "/*/*"]

-- | A grant covering every resource whose operations exclude get.
noGet :: Value
noGet = grantOf ["system/tree"] ["put"] ["*", "/*/*"]

reply :: Maybe Envelope -> (Int, Maybe Text)
reply menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
        res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
     in (st, if st == 200 then Nothing else res >>= (`textField` "code"))

-- | An authored request by the harness client under a root the peer granted it
-- (@grants@), whose @included@ is @arrange honest@ — so a row can put its decoys
-- first or last.
authoredWith :: H -> [Value] -> Text -> Text -> Maybe Value -> (Entity -> Entity -> Entity -> [(ByteString, Entity)] -> [(ByteString, Entity)]) -> IO (Int, Maybe Text)
authoredWith h grants rel op resource arrange = do
  let (cap, capSig) = capFor h grants
      cl = hClient h
      exec = makeExecute "k33" (relPath h rel) op (makeEntity "primitive/any" (VMap [])) resource (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      honest =
        [ (idIdentityHash cl, idPeerEntity cl)
        , inc execSig
        , inc cap
        , inc capSig
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
  reply <$> dispatch (hPeer h) (hAuthConn h) (Envelope exec (arrange exec cap capSig honest))

getRes :: [Text] -> [Text] -> Maybe Value
getRes ts ex = Just (treeGetResource ts ex)

getAs :: H -> Value -> [Text] -> [Text] -> IO (Int, Maybe Text)
getAs h g ts ex = authoredWith h [g] "system/tree" "get" (getRes ts ex) (\_ _ _ hon -> hon)

execWith :: Value -> Entity
execWith r = makeEntity "system/protocol/execute" (VMap [(VText "operation", VText "get"), (VText "resource", r)])

stranger :: Identity
stranger = seedIdentity 0x5a

foreignPid :: Text
foreignPid = idPeerId (seedIdentity 0x9b)

targetE :: Text -> Entity
targetE tag = makeEntity "test/k33-target" (VMap [(VText "tag", VText tag)])

slotOf :: Identity -> Entity -> Text
slotOf who t = "/" <> idPeerId who <> "/system/signature/" <> hexOf (entHash t)

putEntity :: H -> [Entity] -> Text -> Entity -> IO (Int, Maybe Text)
putEntity h extra path e = do
  r <-
    callAs h (capFor h [grantOf ["system/tree"] ["put"] ["*", "/*/*"]]) extra "system/tree" "put"
      (makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)]))
      (Just (treeGetResource [path] []))
  pure (rStatus r, rCode r)

conflict :: (Int, Maybe Text)
conflict = (400, Just "signature_path_conflict")

spec :: Spec
spec = describe "K-33/K-34/K-35: 0.8.3.29 + post-0.8.3.29 DRAFT 2" $ do
  let local = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg" :: Text

  -- ── F156 ─────────────────────────────────────────────────────────────────
  describe "F156 (0.8.3.29 §5.2): an unmatchable caller exclude covers every target" $ do
    it "(F156a) exclude ../nope beside targets [qA, qB] -> ([], True); the paired matchable exclude qB -> ([qA], True)" $
      ( effectiveTargets local (execWith (treeGetResource ["system/type/qA", "system/type/qB"] ["../nope"]))
      , effectiveTargets local (execWith (treeGetResource ["system/type/qA", "system/type/qB"] ["system/type/qB"]))
      )
        `shouldBe` (([], True), (["system/type/qA"], True))
    it "(F156b) every NEVER_MATCH spelling (./x, */x) empties the set, wherever it sits in exclude" $
      [ effectiveTargets local (execWith (treeGetResource ["system/type/qA"] ex))
      | ex <- [["./x"], ["*/x"], ["system/type/zz", "../x"], ["../x", "system/type/zz"]]
      ]
        `shouldBe` replicate 4 ([], True)

  -- ── check_resource_scope, §5.2's pseudocode whole (K-33 follow-up) ──────────
  describe "check_resource_scope (§5.2): effective_targets subject, concrete validated, the pattern arm" $ do
    let crs incl excl r = checkResourceScope local local r (Scope incl excl)
    it "(CRS) six inputs, each refusal beside its admitted twin" $
      [ crs ["app/*"] [] (treeGetResource ["app/x"] [])
      , crs ["/*/*"] [] (treeGetResource ["/not-a-peer-id/x"] [])
      , crs ["app/*"] ["app/secret"] (treeGetResource ["app/*"] [])
      , crs ["app/*"] ["app/secret"] (treeGetResource ["app/*"] ["app/secret"])
      , crs ["app/*"] [] (treeGetResource ["outside"] ["../x"])
      , crs ["app/*"] [] (treeGetResource ["outside"] ["app/y"])
      ]
        `shouldBe` [True, False, False, True, True, False]

  -- ── F157 ─────────────────────────────────────────────────────────────────
  describe "F157 (0.8.3.29 §6.5): admission judges targets AND exclude on §1.4's rules" $ do
    it "(F157a) exclude [/a//secret] and targets [//x] -> 400 invalid_path; exclude [system/handler] -> 200" $ do
      h <- newH False
      a <- getAs h wide ["system/type/primitive/any"] ["/a//secret"]
      b <- getAs h wide ["//x"] []
      c <- getAs h wide ["system/type//any"] []
      d <- getAs h wide ["system/type/primitive/any"] ["system/handler"]
      [a, b, c, d] `shouldBe` [(400, Just "invalid_path"), (400, Just "invalid_path"), (400, Just "invalid_path"), (200, Nothing)]
    it "(F157b) under a child whose operations exclude get: an empty segment is 400 (admission), the admissible entry 403 (scope)" $ do
      h <- newH False
      a <- getAs h noGet ["system/type/primitive/any"] ["/a//secret"]
      b <- getAs h noGet ["system/type/primitive/any"] ["system/handler"]
      [a, b] `shouldBe` [(400, Just "invalid_path"), (403, Just "capability_denied")]
    it "(F157c) resourceEntryAdmitted: //, NUL, ../ refused; peer-relative, absolute, pattern admitted" $
      map (resourceEntryAdmitted local) ["a//b", "a\NULb", "../x", "a/b", "/" <> local <> "/a", "*", "/*/secret"]
        `shouldBe` [False, False, False, True, True, True, True]

  -- ── F159 ─────────────────────────────────────────────────────────────────
  describe "F159 (0.8.3.29 §5.5): any signature over a chain link by its granter that verifies suffices" $ do
    it "(F159a) wire-shaped: a forged signature over the root token by its granter, first AND last -> 200 both" $ do
      h <- newH False
      rs <- mapM
        (\first -> authoredWith h [wide] "system/tree" "get" (getRes ["system/type/primitive/any"] [])
            (\_ cap _ hon -> let d = [inc (forged 0x00 (hOwner h) cap)] in if first then d ++ hon else hon ++ d))
        [True, False]
      rs `shouldBe` replicate 2 (200, Nothing)
    it "(F159b) a VALID signature over the root token by another signer, first and last -> 200; the control with only a forged one -> 403" $ do
      h <- newH False
      rs <- mapM
        (\first -> authoredWith h [wide] "system/tree" "get" (getRes ["system/type/primitive/any"] [])
            (\_ cap _ hon -> let d = [inc (signEntity stranger cap), (idIdentityHash stranger, idPeerEntity stranger)] in if first then d ++ hon else hon ++ d))
        [True, False]
      ctl <- authoredWith h [wide] "system/tree" "get" (getRes ["system/type/primitive/any"] [])
        (\_ cap capSig hon -> [e | e <- hon, fst e /= entHash capSig] ++ [inc (forged 0x00 (hOwner h) cap)])
      (rs, ctl) `shouldBe` (replicate 2 (200, Nothing), (403, Just "capability_denied"))
    it "(F159c) a one-link CHILD: a forged signature over the child by its granter, both orders -> Allow; the child's genuine signature removed -> Deny" $ do
      let root = seedIdentity 0x31
          mid = seedIdentity 0x32
          leaf = seedIdentity 0x33
          tok granter grantee parent =
            makeEntity "system/capability/token" $
              VMap
                ( [ (VText "granter", VBytes (idIdentityHash granter))
                  , (VText "grantee", VBytes (idIdentityHash grantee))
                  , (VText "grants", VArray [])
                  ]
                    ++ maybe [] (\p -> [(VText "parent", VBytes p)]) parent
                )
          rootTok = tok root mid Nothing
          child = tok mid leaf (Just (entHash rootTok))
          peers = [(idIdentityHash i, idPeerEntity i) | i <- [root, mid, leaf]]
          honest = peers ++ [inc rootTok, inc child, inc (signEntity root rootTok), inc (signEntity mid child)]
          allows included = fst (verifyCapabilityChain (idPeerId root) 0 (`lookup` included) included child) == Allow
          decoy = [inc (forged 0x01 mid child)]
      ( map allows (bothOrders decoy honest)
        , allows (decoy ++ [e | e <- honest, fst e /= entHash (signEntity mid child)])
        )
        `shouldBe` ([True, True], False)

  -- ── F160 item 1 ──────────────────────────────────────────────────────────
  describe "F160 item 1 (DRAFT 2 §5.2): every check by a named signer is signatureVerifies" $ do
    it "(F160-1a) signatureVerifies: true iff ANY candidate by that signer over that target verifies, in either order" $ do
      let who = seedIdentity 0x41
          t = targetE "sv"
          good = signEntity who t
          bad = forged 0x02 who t
          other = signEntity stranger t
          sv = signatureVerifies (entHash t) (idIdentityHash who) (idPeerEntity who)
      ( map sv (bothOrders [inc bad, inc other] [inc good])
        , sv [inc bad, inc other]
        , sv []
        )
        `shouldBe` ([True, True], False, False)
    it "(F160-1b) the request's own signature: a forged one by the author, first and last -> 200; no verifying one -> 401" $ do
      h <- newH False
      rs <- mapM
        (\first -> authoredWith h [wide] "system/tree" "get" (getRes ["system/type/primitive/any"] [])
            (\exec _ _ hon -> let d = [inc (forged 0x03 (hClient h) exec)] in if first then d ++ hon else hon ++ d))
        [True, False]
      ctl <- authoredWith h [wide] "system/tree" "get" (getRes ["system/type/primitive/any"] [])
        (\exec _ _ hon -> [e | e <- hon, fst e /= entHash (signEntity (hClient h) exec)] ++ [inc (forged 0x03 (hClient h) exec)])
      (rs, ctl) `shouldBe` (replicate 2 (200, Nothing), (401, Just "authentication_failed"))
    it "(F160-1c) a multi-sig constituent: a forged signature by a signer beside its genuine one, both orders -> Allow; the genuine one dropped -> Deny" $ do
      let id1 = seedIdentity 0x51
          id2 = seedIdentity 0x52
          id3 = seedIdentity 0x53
          cap =
            makeEntity "system/capability/token" $
              VMap
                [ (VText "granter", VMap [(VText "signers", VArray (map (VBytes . idIdentityHash) [id1, id2, id3])), (VText "threshold", VUInt 2)])
                , (VText "grantee", VBytes (idIdentityHash id1))
                , (VText "grants", VArray [])
                ]
          peers = [(idIdentityHash i, idPeerEntity i) | i <- [id1, id2, id3]]
          s1 = signEntity id1 cap
          s2 = signEntity id2 cap
          allows included = fst (verifyCapabilityChain (idPeerId id1) 0 (`lookup` included) included cap) == Allow
          decoy = [inc (forged 0x04 id2 cap)]
      ( map allows (bothOrders decoy (peers ++ [inc s1, inc s2]))
        , allows (decoy ++ peers ++ [inc s1])
        )
        `shouldBe` ([True, True], False)
    it "(F160-1d) the session proof at the responder (§4.6 step 2): a forged signature over the proof, both orders -> 200; only the forged one -> 401" $ do
      let who = seedIdentity 0x63
          run arrange = do
            p <- createPeer (BS.replicate 32 0x64) SeedPolicyStandard False
            conn <- newConn
            writeIORef (connBinding conn) testBinding
            let auth =
                  makeEntity "system/protocol/connect/authenticate" $
                    VMap
                      [ (VText "peer_id", VText (idPeerId who))
                      , (VText "public_key", VBytes (idPublicKey who))
                      , (VText "key_type", VText "ed25519")
                      , (VText "protocols", VArray [VText "entity-core/1.0"])
                      , (VText "timestamp", VUInt 1)
                      ]
                proof =
                  makeEntity "system/protocol/connect/session-proof" $
                    VMap
                      [ (VText "role", VText "initiator")
                      , (VText "peer_id", VText (idPeerId who))
                      , (VText "binding", VBytes testBinding)
                      , (VText "channel", VText "ecs")
                      , (VText "declarations", VBytes (entHash auth))
                      ]
                exec = makeConnectExecute "c-authenticate" "authenticate" auth
                base = [(idIdentityHash who, idPeerEntity who), inc proof]
            fst . reply <$> dispatch p conn (Envelope exec (arrange base (inc (signEntity who proof)) (inc (forged 0x05 who proof))))
      a <- run (\bs g d -> bs ++ [d, g])
      b <- run (\bs g d -> bs ++ [g, d])
      c <- run (\bs _ d -> bs ++ [d])
      [a, b, c] `shouldBe` [200, 200, 401]

  -- ── F160 items 3 and 6 ───────────────────────────────────────────────────
  describe "F160 items 3/6 (DRAFT 3 §4.7, F170): the candidate is the identity entity; the one recorded" $ do
    -- The decoy carries EVERY property but the one under test: the honest key and
    -- key_type (so the same peer_id), an extra data member (so another content
    -- hash), and ITS OWN VERIFYING signature over the proof (signer = the decoy's
    -- hash). The one property it lacks is F170's: its hash is not the floor hash of
    -- its own {public_key, key_type}. A decoy that signs nothing (the DRAFT 2 row)
    -- is refused by the signature clause alone and cannot see F170.
    let decoyOf p =
          let me = idPeerEntity (peerIdentity p)
              d = withFields me [(VText "x", VUInt 1)]
           in (me, d, (peerIdentity p) {idIdentityHash = entHash d, idPeerEntity = d})
        proofOf env = [e | (_, e) <- envIncluded env, entType e == "system/protocol/connect/session-proof"]
        pos h l = lookup h (zip (map fst l) [0 :: Int ..])
        recorded = fmap (\rm -> (remotePeerId rm, remoteIdentity rm, entHash (remotePeerEntity rm)))
    it "(F160-3a) a decoy that derives the peer_id AND signs the proof, planted first AND last -> passes, recording the honest derived entity; no decoy -> passes" $ do
      p <- createPeer (BS.replicate 32 0x71) SeedPolicyStandard False
      env <- responderFirstFrame p ChanEcs testBinding
      let (me, decoy, decoyId) = decoyOf p
          proof = case proofOf env of (pr : _) -> pr; [] -> makeEntity "no-proof" (VMap [])
          decoySig = signEntity decoyId proof
          planted = [inc decoy, inc decoySig]
          orders = [planted ++ envIncluded env, envIncluded env ++ planted]
          verifyIn l = verifyResponderFrame ChanEcs testBinding (Just (peerLocal p)) env {envIncluded = l}
      -- the decoy has every property but F170's
      ( ( peerIdOf decoy == Just (peerLocal p)
        , bytesField decoy "public_key" == bytesField me "public_key"
        , entHash decoy /= entHash me
        , signatureVerifies (entHash proof) (entHash decoy) decoy planted
        , (isIdentityEntity me, isIdentityEntity decoy)
        )
        -- both orders were actually observed: decoy before the honest entity, then after
        , [(<) <$> pos (entHash decoy) l <*> pos (entHash me) l | l <- orders]
        -- the admitted control, then both decoy orders: the honest entity is kept
        , recorded (verifyIn (envIncluded env))
        , map (recorded . verifyIn) orders
        )
        `shouldBe` ( (True, True, True, True, (True, False))
                   , [Just True, Just False]
                   , Right (peerLocal p, entHash me, entHash me)
                   , replicate 2 (Right (peerLocal p, entHash me, entHash me))
                   )
    it "(F160-3b) the signing decoy ALONE (honest system/peer and its signature removed) -> refused; an identity that derives beside a signature by a DIFFERENT entity -> refused" $ do
      p <- createPeer (BS.replicate 32 0x72) SeedPolicyStandard False
      env <- responderFirstFrame p ChanEcs testBinding
      let (me, decoy, decoyId) = decoyOf p
          proofs = proofOf env
          nonPeer = [e | e <- envIncluded env, entType (snd e) /= "system/signature", fst e /= entHash me]
          -- every property but F170's, and no identity entity beside it
          decoyAlone = nonPeer ++ [inc decoy] ++ [inc (signEntity decoyId pr) | pr <- proofs]
          -- a stranger's system/peer signs the proof: the signature verifies by an
          -- entity that does not derive the dialed peer_id, and the deriving one
          -- (the decoy) signed nothing — two halves by two candidates
          split = nonPeer ++ [inc decoy, (idIdentityHash stranger, idPeerEntity stranger)] ++ [inc (signEntity stranger pr) | pr <- proofs]
          isLeft' = either (const True) (const False)
      ( isLeft' (verifyResponderFrame ChanEcs testBinding (Just (peerLocal p)) env {envIncluded = decoyAlone})
        , isLeft' (verifyResponderFrame ChanEcs testBinding (Just (peerLocal p)) env {envIncluded = split})
        , isLeft' (verifyResponderFrame ChanEcs testBinding (Just (peerLocal p)) env)
        )
        `shouldBe` (True, True, False)

  -- ── F160 item 4 ──────────────────────────────────────────────────────────
  describe "F160 item 4 (DRAFT 2 §6.5): the EXECUTE_RESPONSE arm is signatureVerifies over the root" $
    it "(F160-4a) a forged responder signature beside the genuine one, both orders -> accepted; only the forged one -> discarded" $ do
      let resp = seedIdentity 0x81
          root = makeEntity "system/protocol/execute-response" (VMap [(VText "request_id", VText "r"), (VText "status", VUInt 200)])
          g = inc (signEntity resp root)
          d = inc (forged 0x06 resp root)
      rs <- mapM (responseSignedBy (idPeerEntity resp) . Envelope root) [[d, g], [g, d], [d]]
      rs `shouldBe` [True, True, False]

  -- ── D-15 ─────────────────────────────────────────────────────────────────
  describe "D-15 (DRAFT 2 §5.4/§6.5): the scheme is not a segment" $ do
    it "(D15a) canonicalize normalizes first: entity://{p}/x == /{p}/x; entity:// alone is /" $
      ( canonicalize local ("entity://" <> foreignPid <> "/x")
      , canonicalize local ("entity://" <> local <> "/a/b")
      , canonicalize local "entity://"
      , canonicalize local "a/b"
      )
        `shouldBe` ("/" <> foreignPid <> "/x", "/" <> local <> "/a/b", "/", "/" <> local <> "/a/b")
    it "(D15b) entity://{local}/x answers as /{local}/x (200 both); for a foreign peer both answer the same" $ do
      h <- newH False
      let lp = peerLocal (hPeer h)
          rel = "system/type/primitive/any"
      a <- getAs h wide ["entity://" <> lp <> "/" <> rel] []
      b <- getAs h wide ["/" <> lp <> "/" <> rel] []
      c <- getAs h wide ["entity://" <> foreignPid <> "/" <> rel] []
      d <- getAs h wide ["/" <> foreignPid <> "/" <> rel] []
      (a, b, c == d, fst c /= 400) `shouldBe` ((200, Nothing), (200, Nothing), True, True)
    it "(D15c) entity://{local}//x and entity:///x -> 400 invalid_path; entity:// alone is admitted (answered by scope, not 400)" $ do
      h <- newH False
      let lp = peerLocal (hPeer h)
      a <- getAs h wide ["entity://" <> lp <> "//x"] []
      b <- getAs h wide ["entity:///x"] []
      c <- getAs h wide ["entity://"] []
      (a, b, fst c /= 400) `shouldBe` ((400, Just "invalid_path"), (400, Just "invalid_path"), True)

  -- ── D-16 ─────────────────────────────────────────────────────────────────
  describe "D-16 (DRAFT 2 §1.4/§5.4): control characters, in one predicate" $ do
    it "(D16a) pathRulesHold: U+0000, U+0001, U+001F, U+007F and // refused; U+0085, SPACE, U+0080 admitted" $
      map pathRulesHold ["a\NULb", "a\x01\&b", "a\x1f\&b", "a\x7f\&b", "a//b", "a\x85\&b", "a b", "a\x80\&b", "/p/a"]
        `shouldBe` [False, False, False, False, False, True, True, True, True]
    it "(D16b) validate_absolute_path calls it first: /{p}/a\\x01b refused, /{p}/a b admitted" $
      map validateAbsolutePath ["/" <> local <> "/a\x01\&b", "/" <> local <> "/a b", "/" <> local <> "/a\x85\&b"]
        `shouldBe` [False, True, True]
    it "(D16c) at admission: a\\x01b and a\\x7fb -> 400 in scope AND under a child whose operations exclude get (never 403); a b, a\\x85b -> 404 (as the entry without them)" $ do
      h <- newH False
      rs <- sequence [getAs h g ["system/type/a" <> c <> "b"] [] | g <- [wide, noGet], c <- ["\x01", "\x7f"]]
      ok' <- sequence [getAs h wide ["system/type/a" <> c <> "b"] [] | c <- [" ", "\x85"]]
      ctl <- getAs h noGet ["system/type/ab"] []
      (rs, ok', ctl)
        `shouldBe` (replicate 4 (400, Just "invalid_path"), replicate 2 (404, Just "not_found"), (403, Just "capability_denied"))
    it "(D16d) at a tree write: put app/a\\x01b -> 400 invalid_path; put app/a\\x85b round-trips (200, then get 200)" $ do
      h <- newH False
      let e = targetE "d16"
      a <- putEntity h [] "app/a\x01\&b" e
      b <- putEntity h [] "app/a\x85\&b" e
      got <- Store.getAt (peerStore (hPeer h)) (relPath h "app/a\x85\&b")
      (a, b, fmap entHash got) `shouldBe` ((400, Just "invalid_path"), (200, Nothing), Just (entHash e))
    it "(D16e) the dispatch address: a uri carrying U+0001 -> 400 invalid_path" $ do
      h <- newH False
      r <- authoredWith h [wide] "system/tree\x01\&x" "get" (getRes ["system/type/primitive/any"] []) (\_ _ _ hon -> hon)
      r `shouldBe` (400, Just "invalid_path")

  -- ── F164 ─────────────────────────────────────────────────────────────────
  describe "F164 (DRAFT 2 §6.5): admission does not test the first segment" $ do
    it "(F164a) exclude [/*/secret] -> 200 beside exclude [/a//secret] -> 400" $ do
      h <- newH False
      a <- getAs h wide ["system/type/primitive/any"] ["/*/secret"]
      b <- getAs h wide ["system/type/primitive/any"] ["/a//secret"]
      [a, b] `shouldBe` [(200, Nothing), (400, Just "invalid_path")]
    it "(F164b) targets [/not-a-peer-id/x] is answered by scope (check_resource_scope's validate_absolute_path: 403), never 400; [//x] -> 400" $ do
      h <- newH False
      a <- getAs h wide ["/not-a-peer-id/x"] []
      b <- getAs h (grantOf ["system/tree"] ["get"] ["system/type/*"]) ["/not-a-peer-id/x"] []
      c <- getAs h wide ["//x"] []
      [a, b, c] `shouldBe` [(403, Just "capability_denied"), (403, Just "capability_denied"), (400, Just "invalid_path")]

  -- ── D-17 ─────────────────────────────────────────────────────────────────
  describe "D-17 (DRAFT 2 §3.5): a write at a signature slot that cannot bind there" $ do
    it "(D17a) a stranger's verifying signature over t at the client's slot -> 400 signature_path_conflict, nothing bound; at the stranger's own slot -> 200" $ do
      h <- newH False
      let t = targetE "d17a"
          s = signEntity stranger t
      a <- putEntity h [idPeerEntity stranger] (slotOf (hClient h) t) s
      boundA <- Store.hashAt (peerStore (hPeer h)) (slotOf (hClient h) t)
      b <- putEntity h [idPeerEntity stranger] (slotOf stranger t) s
      boundB <- Store.hashAt (peerStore (hPeer h)) (slotOf stranger t)
      (a, boundA, b, boundB) `shouldBe` (conflict, Nothing, (200, Nothing), Just (entHash s))
    it "(D17b) a signature over t' at the slot for t -> 400 (the target is COMPARED); a non-signature -> 400; junk -> 400; nothing bound by any" $ do
      h <- newH False
      let cl = hClient h
          t = targetE "d17b"
          t' = targetE "d17b-prime"
      a <- putEntity h [] (slotOf cl t) (signEntity cl t')
      b <- putEntity h [] (slotOf cl t) (targetE "not-a-signature")
      c <- putEntity h [] (slotOf cl t) (forged 0x07 cl t)
      bound <- Store.hashAt (peerStore (hPeer h)) (slotOf cl t)
      boundElsewhere <- Store.hashAt (peerStore (hPeer h)) (slotOf cl t')
      ([a, b, c], bound, boundElsewhere) `shouldBe` (replicate 3 conflict, Nothing, Nothing)
    it "(D17c) the slot holding a DIFFERENT verifying signature -> 400; re-putting the SAME one -> 200" $ do
      h <- newH False
      let cl = hClient h
          t = targetE "d17c"
          g = signEntity cl t
          g2 = case entData g of
            VMap kvs -> makeEntity "system/signature" (VMap [kv | kv@(k, _) <- kvs, k /= VText "algorithm"])
            _ -> g
      a <- putEntity h [] (slotOf cl t) g
      b <- putEntity h [] (slotOf cl t) g2
      c <- putEntity h [] (slotOf cl t) g
      bound <- Store.hashAt (peerStore (hPeer h)) (slotOf cl t)
      ([a, b, c], bound) `shouldBe` ([(200, Nothing), conflict, (200, Nothing)], Just (entHash g))
    it "(D17d) ingestion is NOT changed: a put of t carrying a different verifying signature whose slot holds one -> 200, the slot unchanged" $ do
      h <- newH False
      let cl = hClient h
          t = targetE "d17d"
          g = signEntity cl t
          g2 = case entData g of
            VMap kvs -> makeEntity "system/signature" (VMap [kv | kv@(k, _) <- kvs, k /= VText "algorithm"])
            _ -> g
      _ <- putEntity h [] (slotOf cl t) g
      r <- putEntity h [g2] "app/d17d" t
      bound <- Store.hashAt (peerStore (hPeer h)) (slotOf cl t)
      (r, bound) `shouldBe` ((200, Nothing), Just (entHash g))
