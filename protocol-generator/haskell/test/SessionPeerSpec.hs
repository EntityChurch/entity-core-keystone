{-# LANGUAGE OverloadedStrings #-}

-- | S2/S4/S6 of the M1 session round, in process, through the peer's real
-- 'dispatch' and the session-frame builders (core 0.8.3.26).
--
--   * §4.2a — 0.8.3.26's 401 not_session_author is RETIRED (0.8.3.27; §4.7's
--     retirement note). @author@ ≠ the session's peer makes the request CARRIED: it must carry
--     @expires_at@ (400 invalid_request without one), refused after the address gate.
--   * §3.2 — @audience@ is required with @author@ and ≠ the local peer is 400.
--   * §4.7 — the initiator's eight checks on the responder's first frame.
--   * §4.4 — the initiator's @authenticate@ carries its grant; renew counts against
--     §4.10(h); a dead matched policy entry grants nothing beyond the floor and its
--     ttl_ms still applies.
--   * §4.10(e) — past the bound the OLDEST unauthenticated session is dropped.
--   * §3.13 / close-out B C-2 — connection state keyed by session; it lives as
--     long as its session (removed at close), no closed history, none at boot.
--   * the M1 cohort readings: exactly one session proof (§4.6/§4.7, close-out B
--     C-5, both sides); close-out B C-14: an unauthored non-connect EXECUTE is
--     401 authentication_failed.
--
-- PLANTS (each must redden a named example):
--   A1 drop the carried-request expiry check          → "(A1)"
--   A2 check session authorship before the address  → "(A2)", "(A3)"
--   A3 accept an authored request with no audience  → "(A5)"
--   V* skip any one of §4.7's checks                → the matching "(V…)" row
--   accept an authenticate carrying two proofs       → "(P2)"
--   let an unauthored non-connect EXECUTE through    → "(N1)"
--   keep the connection entry after close            → "(C1)"
--   persist / pre-seed a connection entry at boot     → "(C2)"
module SessionPeerSpec (spec) where

import Control.Monad (replicateM)
import qualified Data.ByteString as BS
import Data.IORef
import Data.Maybe (isNothing)
import Data.Text (Text)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecuteTo)
import PeerHarness

ping :: Entity
ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])

echoGrant :: Value
echoGrant = grantOf ["system/validate/echo"] ["echo"] ["*", "/*/*"]

-- | An echo authored by @by@ (signed, its own root token from the peer), sent with
-- @audience@ on a session whose peer is the CLIENT.
echoBy :: H -> Identity -> Maybe Text -> Text -> IO (Int, Maybe Text)
echoBy h by audience uri = do
  let tok =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
              , (VText "grantee", VBytes (idIdentityHash by))
              , (VText "grants", VArray [echoGrant])
              , (VText "created_at", VUInt 1)
              ]
          )
      tokSig = signEntity (hOwner h) tok
      exec = makeExecuteTo audience "sp" uri "echo" ping Nothing (idIdentityHash by) (Just (entHash tok))
      execSig = signEntity by exec
      inc =
        [ (idIdentityHash by, idPeerEntity by)
        , (entHash execSig, execSig)
        , (entHash tok, tok)
        , (entHash tokSig, tokSig)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
  menv <- dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec inc)
  pure (answer menv)

answer :: Maybe Envelope -> (Int, Maybe Text)
answer menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
        res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
     in (st, if st == 200 then Nothing else res >>= (`textField` "code"))

stranger :: Identity
stranger = seedIdentity 0x77

-- | The responder's first frame with one entity rewritten: @f@ over each entity of
-- the given type (re-hashed), and the proof re-signed only when @resign@.
firstFrame :: H -> BS.ByteString -> IO Envelope
firstFrame h = responderFirstFrame (hPeer h) ChanEcs

retype :: Text -> (Value -> Value) -> Envelope -> Envelope
retype ty f env =
  let g e = if entType e == ty then makeEntity (entType e) (f (entData e)) else e
      root = g (envRoot env)
   in Envelope root [(entHash e', e') | (_, e) <- envIncluded env, let e' = g e]

-- | Replace the first frame's session proof by @f@ of its data, RE-SIGNED by the
-- responder (the peer under test), so the mutant differs only in what @f@ changed.
resignProof :: H -> (Value -> Value) -> Envelope -> Envelope
resignProof h f env =
  let me = peerIdentity (hPeer h)
      old = case [e | (_, e) <- envIncluded env, entType e == "system/protocol/connect/session-proof"] of
        (e : _) -> e
        [] -> error "resignProof: the frame carries no session proof"
      proof = makeEntity "system/protocol/connect/session-proof" (f (entData old))
      sgn = signEntity me proof
      kept = [(k, e) | (k, e) <- envIncluded env, entType e `notElem` ["system/protocol/connect/session-proof", "system/signature"]]
   in env {envIncluded = kept ++ [(entHash proof, proof), (entHash sgn, sgn)]}

setK :: Text -> Value -> Value -> Value
setK k v (VMap kvs) = VMap ([(kk, vv) | (kk, vv) <- kvs, kk /= VText k] ++ [(VText k, v)])
setK _ _ v = v

dropK :: Text -> Value -> Value
dropK k (VMap kvs) = VMap [(kk, vv) | (kk, vv) <- kvs, kk /= VText k]
dropK _ v = v

spec :: Spec
spec = describe "S2/S4/S6: the session's peer, audience, the responder's frame, admission (0.8.3.26)" $ do
  describe "§4.2a a session carries only frames its peer authored" $ do
    it "(A0) antecedent: the session's own peer, audience this peer -> 200" $ do
      h <- newH True
      echoBy h (hClient h) (Just (peerLocal (hPeer h))) (relPath h "system/validate/echo") `shouldReturn` (200, Nothing)
    -- §4.2a (0.8.3.27; §4.7's retirement note): was 401 not_session_author (0.8.3.26).
    it "(A1) author ≠ the session's peer, no expires_at -> 400 invalid_request (a carried request carries its expiry)" $ do
      h <- newH True
      echoBy h stranger (Just (peerLocal (hPeer h))) (relPath h "system/validate/echo") `shouldReturn` (400, Just "invalid_request")
    it "(A2) author ≠ the session's peer AND an invalid path -> 400 invalid_path (the address first)" $ do
      h <- newH True
      echoBy h stranger (Just (peerLocal (hPeer h))) "/foo/system/validate/echo" `shouldReturn` (400, Just "invalid_path")
    it "(A3) author ≠ the session's peer AND a foreign namespace -> 400 invalid_request" $ do
      h <- newH True
      echoBy h stranger (Just (peerLocal (hPeer h))) ("/" <> idPeerId stranger <> "/system/validate/echo") `shouldReturn` (400, Just "invalid_request")
    it "(A4) author ≠ the session's peer AND audience another peer -> 400 invalid_request" $ do
      h <- newH True
      echoBy h stranger (Just (idPeerId stranger)) (relPath h "system/validate/echo") `shouldReturn` (400, Just "invalid_request")
    it "(A5) an authored request with NO audience -> 400 invalid_request (required with author, §3.2)" $ do
      h <- newH True
      echoBy h (hClient h) Nothing (relPath h "system/validate/echo") `shouldReturn` (400, Just "invalid_request")
    it "(A6) the session's peer, a signature by another key -> 401 authentication_failed (the session check passes; §5.2 decides)" $ do
      h <- newH True
      let exec = makeExecuteTo (Just (peerLocal (hPeer h))) "sp" (relPath h "system/validate/echo") "echo" ping Nothing (idIdentityHash (hClient h)) Nothing
          bad = signEntity stranger exec
      menv <- dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec [(idIdentityHash (hClient h), idPeerEntity (hClient h)), (entHash bad, bad), (idIdentityHash stranger, idPeerEntity stranger)])
      answer menv `shouldBe` (401, Just "authentication_failed")

  describe "§4.7 the initiator's eight checks on the responder's first frame" $ do
    let h0 = testBinding
        verify h env = verifyResponderFrame ChanEcs h0 (Just (peerLocal (hPeer h))) env
        isLeftE = either (const True) (const False)
    it "(V0) antecedent: the responder's own first frame verifies, naming it" $ do
      h <- newH False
      env <- firstFrame h h0
      fmap remotePeerId (verify h env) `shouldBe` Right (peerLocal (hPeer h))
    it "(V1) the root is not a hello" $ do
      h <- newH False
      env <- firstFrame h h0
      isLeftE (verify h env {envRoot = makeEntity "system/protocol/execute" (entData (envRoot env))}) `shouldBe` True
    it "(V2) the proof's peer_id is not the dialed peer (a dial naming another peer)" $ do
      h <- newH False
      env <- firstFrame h h0
      isLeftE (verifyResponderFrame ChanEcs h0 (Just (idPeerId stranger)) env) `shouldBe` True
    it "(V3) no included system/peer whose peer_id_of is the proof's" $ do
      h <- newH False
      env <- firstFrame h h0
      let noPeer = env {envIncluded = [(k, e) | (k, e) <- envIncluded env, entType e /= "system/peer"]}
      isLeftE (verify h noPeer) `shouldBe` True
    it "(V4) the system/peer's key_type is not one this initiator verifies" $ do
      h <- newH False
      env <- firstFrame h h0
      isLeftE (verify h (retype "system/peer" (setK "key_type" (VText "ed448")) env)) `shouldBe` True
    it "(V5) role is not responder, or binding is not this initiator's h" $ do
      h <- newH False
      env <- firstFrame h h0
      isLeftE (verify h (retype "system/protocol/connect/session-proof" (setK "role" (VText "initiator")) env)) `shouldBe` True
      isLeftE (verifyResponderFrame ChanEcs (BS.replicate 32 0x01) (Just (peerLocal (hPeer h))) env) `shouldBe` True
    -- K-1 / K-2 (§4.7, 0.8.3.27): the responder's proof names its binding and covers
    -- the hello it is sent with. A mismatch fails, and so does ABSENCE, on every
    -- binding (accepted on a secure one until the fold, behind the switch). Each
    -- mutant proof is RE-SIGNED by the responder, so only the field under test differs.
    it "(K0) the responder's own proof carries channel \"ecs\" and the hello's hash" $ do
      h <- newH False
      env <- firstFrame h h0
      let proof = head' [e | (_, e) <- envIncluded env, entType e == "system/protocol/connect/session-proof"]
      (field proof "channel", bytesField proof "declarations") `shouldBe` (Just (VText "ecs"), Just (entHash (envRoot env)))
    it "(K1) a re-signed proof naming another channel, or none -> refused" $ do
      h <- newH False
      env <- firstFrame h h0
      isLeftE (verify h (resignProof h (setK "channel" (VText "tls13")) env)) `shouldBe` True
      isLeftE (verify h (resignProof h (dropK "channel") env)) `shouldBe` True
    it "(K2) a hello altered under its proof, or a proof with no declarations -> refused" $ do
      h <- newH False
      env <- firstFrame h h0
      let altered = env {envRoot = makeEntity "system/protocol/connect/hello" (setK "timestamp" (VUInt 7) (entData (envRoot env)))}
      isLeftE (verify h altered) `shouldBe` True
      isLeftE (verify h (resignProof h (dropK "declarations") env)) `shouldBe` True
    it "(V6) the signature over the proof is absent, or by another key" $ do
      h <- newH False
      env <- firstFrame h h0
      let noSig = env {envIncluded = [(k, e) | (k, e) <- envIncluded env, entType e /= "system/signature"]}
      isLeftE (verify h noSig) `shouldBe` True
      let proof = head' [e | (_, e) <- envIncluded env, entType e == "system/protocol/connect/session-proof"]
          forged = signEntity stranger proof
          swapped = noSig {envIncluded = envIncluded noSig ++ [(entHash forged, forged)]}
      isLeftE (verify h swapped) `shouldBe` True
    it "(V7) the hello's peer_id is not the proof's" $ do
      h <- newH False
      env <- firstFrame h h0
      isLeftE (verify h env {envRoot = makeEntity "system/protocol/connect/hello" (setK "peer_id" (VText (idPeerId stranger)) (entData (envRoot env)))}) `shouldBe` True
    it "(V8) the hello lacks a member §3.8 declares without optional (protocols, timestamp)" $ do
      h <- newH False
      env <- firstFrame h h0
      let without k = env {envRoot = makeEntity "system/protocol/connect/hello" (dropK k (entData (envRoot env)))}
      map (isLeftE . verify h . without) ["protocols", "timestamp"] `shouldBe` [True, True]
    -- Since the fold the proof covers the hello (declarations), so a hello altered
    -- under an unchanged proof fails on K-2 whatever its members are — which masks
    -- the member checks above. These rows RE-SIGN the proof over the altered hello,
    -- so only the member check can refuse. PLANT: drop skew_ms from (8)'s
    -- optional members -> (V9).
    it "(V8′) the same, with the proof re-signed over the altered hello: still refused by (8)" $ do
      h <- newH False
      env <- firstFrame h h0
      let alter f e =
            let hello = makeEntity "system/protocol/connect/hello" (f (entData (envRoot e)))
             in resignProof h (setK "declarations" (VBytes (entHash hello))) e {envRoot = hello}
      isLeftE (verify h (alter id env)) `shouldBe` False
      map (\k -> isLeftE (verify h (alter (dropK k) env))) ["protocols", "timestamp"] `shouldBe` [True, True]
    -- 0.8.3.40: `once_max_ms` is no longer a hello member, so it is unknown and
    -- ignored whatever its type. BEFORE (until 2026-12-01): a text `once_max_ms` was
    -- refused at (8).
    it "(V9) an optional member present with another type (skew_ms) is refused (8); once_max_ms, unknown since 0.8.3.40, is not" $ do
      h <- newH False
      env <- firstFrame h h0
      let alter f e =
            let hello = makeEntity "system/protocol/connect/hello" (f (entData (envRoot e)))
             in resignProof h (setK "declarations" (VBytes (entHash hello))) e {envRoot = hello}
      ( isLeftE (verify h (alter (setK "once_max_ms" (VText "60000")) env))
        , isLeftE (verify h (alter (setK "skew_ms" (VText "1")) env))
        , isLeftE (verify h (alter (setK "once_max_ms" (VUInt 60000)) env)) )
        `shouldBe` (False, True, False)

  describe "§4.4 the initiator's authenticate, accepted by a responder" $ do
    it "(I1) A's initiatorAuthenticate on B's session -> 200; B's session peer is A; A's grant is held" $ do
      a <- newH False
      b <- newH False
      let remoteB = Remote (peerLocal (hPeer b)) (idIdentityHash (hOwner b)) (idPeerEntity (hOwner b))
      env <- initiatorAuthenticate (hPeer a) ChanEcs testBinding remoteB "ia"
      conn <- newConn
      writeIORef (connBinding conn) testBinding
      answer <$> dispatchRecorded (hPeer b) conn env `shouldReturn` (200, Nothing)
      fmap remotePeerId <$> readIORef (connRemote conn) `shouldReturn` Just (peerLocal (hPeer a))
      g <- readIORef (connPeerGrant conn)
      fmap entType g `shouldBe` Just "system/capability/grant"
    it "(I2) the same authenticate on a session with another binding -> 401 authentication_failed (a proof is valid only under its own session's keys)" $ do
      a <- newH False
      b <- newH False
      let remoteB = Remote (peerLocal (hPeer b)) (idIdentityHash (hOwner b)) (idPeerEntity (hOwner b))
      env <- initiatorAuthenticate (hPeer a) ChanEcs testBinding remoteB "ia"
      conn <- newConn
      writeIORef (connBinding conn) (BS.replicate 32 0x01)
      answer <$> dispatchRecorded (hPeer b) conn env `shouldReturn` (401, Just "authentication_failed")

  describe "§4.4 a dead matched policy entry, at authenticate and renew" $
    it "(D1) an expired entry for the caller grants nothing beyond the floor; its ttl_ms still applies" $ do
      h <- newH False
      let entry =
            makeEntity
              "system/capability/policy-entry"
              ( VMap
                  [ (VText "peer_pattern", VText (idPeerId (hClient h)))
                  , (VText "grants", VArray [grantOf ["app/x"] ["run"] ["app/x/*"]])
                  , (VText "ttl_ms", VUInt 5000)
                  , (VText "expires_at", VUInt 1)
                  ]
              )
      bindAt h ("system/capability/policy/" <> idPeerId (hClient h)) entry
      env <- handshakeEnv (hPeer h) (hConn h) (hClient h)
      renewed <- dispatchRecorded (hPeer h) (hConn h) (Envelope (renewExec "r") [])
      let tokOf e = do
            res <- field (envRoot e) "result" >>= either (const Nothing) Just . entityOfCbor
            th <- bytesField res "token"
            lookup th (envIncluded e)
          shape t = (field t "grants" >>= \v -> case v of VArray gs -> Just (length gs); _ -> Nothing, (-) <$> uintField t "expires_at" <*> uintField t "created_at")
      fmap shape (tokOf env) `shouldBe` Just (Just 2, Just 5000)
      fmap shape (renewed >>= tokOf) `shouldBe` Just (Just 2, Just 5000)

  describe "§4.10 admission" $ do
    it "(h) handshakes per second are bounded; renew past it -> 429 rate_limited" $ do
      h <- newH False
      _ <- handshakeEnv (hPeer h) (hConn h) (hClient h)
      -- exhaust this second's budget, then renew at once (retried should the second
      -- roll over in between)
      let attempt :: Int -> IO (Int, Maybe Text)
          attempt n = do
            let exhaust k = admitHandshake (hPeer h) >>= \ok -> if ok && k < 4 * handshakesPerSecond then exhaust (k + 1) else pure ()
            exhaust (0 :: Int)
            r <- answer <$> dispatchRecorded (hPeer h) (hConn h) (Envelope (renewExec "r") [])
            if r /= (429, Just "rate_limited") && n > 0 then attempt (n - 1) else pure r
      attempt 3 `shouldReturn` (429, Just "rate_limited")
    it "(e) past the bound the OLDEST unauthenticated session is dropped" $ do
      h <- newH False
      dropped <- newIORef ([] :: [Int])
      tickets <- mapM (\i -> registerPreAuth (hPeer h) (modifyIORef' dropped (i :))) [0 .. preAuthMax]
      readIORef dropped `shouldReturn` [0]
      length tickets `shouldBe` preAuthMax + 1
    it "(f, g) the declared bounds are finite: 10 s to authenticate, 64 KiB before establishment, 30 s drain" $
      (authDeadlineMs, preEstablishmentBytes, drainDeadlineMs) `shouldBe` (10000, 65536, 30000)

  describe "§3.13 connection state is keyed by session" $ do
    let path h s = relPath h ("system/connection/" <> idPeerId (hClient h) <> "/" <> s)
        statusAt h s = (>>= (`textField` "status")) <$> Store.getAt (peerStore (hPeer h)) (path h s)
    it "(C1) system/connection/{peer_id}/{session} is written on establishment (active) and REMOVED on close; no closed history" $ do
      h <- newH False
      _ <- handshakeEnv (hPeer h) (hConn h) (hClient h)
      sids <- replicateM 2 (nextSessionId (hPeer h))
      mapM_ (\s -> recordConnection (hPeer h) (hConn h) s "127.0.0.1:1" True) sids
      ents <- mapM (Store.getAt (peerStore (hPeer h)) . path h) sids
      map (fmap entType) ents `shouldBe` replicate 2 (Just "system/connection")
      mapM (statusAt h) sids `shouldReturn` replicate 2 (Just "active")
      recordConnection (hPeer h) (hConn h) (head' sids) "" False
      Store.getAt (peerStore (hPeer h)) (path h (head' sids)) >>= (`shouldSatisfy` isNothing)
      statusAt h (last sids) `shouldReturn` Just "active"
      -- churn leaves nothing behind but the live entry
      more <- replicateM 20 (nextSessionId (hPeer h))
      mapM_ (\s -> recordConnection (hPeer h) (hConn h) s "127.0.0.1:1" True >> recordConnection (hPeer h) (hConn h) s "" False) more
      conns <- Store.bindingsUnder (peerStore (hPeer h)) (relPath h "system/connection/")
      map fst conns `shouldBe` [path h (last sids)]
    it "(C2) a freshly booted peer holds no system/connection entry" $ do
      h <- newH True
      Store.bindingsUnder (peerStore (hPeer h)) (relPath h "system/connection/") >>= (`shouldBe` [])
    -- 0.8.3.27 §3.13: "parameters.channel is required on every record of a session,
    -- ecs included"; suite is the binding's own. PLANT FD-6: drop the channel member
    -- from recordConnection -> (C3).
    it "(C3) every record names the binding its session ran on (ecs included); only ecs claims the Noise suite" $ do
      let paramsOn chan = do
            h <- newH False
            _ <- handshakeEnv (hPeer h) (hConn h) (hClient h)
            writeIORef (connChannel (hConn h)) chan
            s <- nextSessionId (hPeer h)
            recordConnection (hPeer h) (hConn h) s "127.0.0.1:1" True
            e <- Store.getAt (peerStore (hPeer h)) (path h s)
            let ps = e >>= (`entityMap` "parameters")
            pure (ps >>= (`mapText` "channel"), ps >>= (`mapText` "suite"))
          entityMap e k = case field e k of
            Just m@(VMap _) -> Just m
            _ -> Nothing
          mapText m k = case mapGet m k of
            Just (VText t) -> Just t
            _ -> Nothing
      mapM paramsOn [ChanEcs, ChanTls13, ChanPlain]
        `shouldReturn` [ (Just "ecs", Just "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256")
                       , (Just "tls13", Nothing)
                       , (Just "plain", Nothing) ]

  describe "M1 cohort alignment (0.8.3.26)" $ do
    let authOn a b binding = do
          let remoteB = Remote (peerLocal (hPeer b)) (idIdentityHash (hOwner b)) (idPeerEntity (hOwner b))
          env <- initiatorAuthenticate (hPeer a) ChanEcs testBinding remoteB "ia"
          conn <- newConn
          writeIORef (connBinding conn) binding
          pure (env, conn)
        extraProof a =
          makeEntity
            "system/protocol/connect/session-proof"
            ( VMap
                [ (VText "role", VText "initiator")
                , (VText "peer_id", VText (peerLocal (hPeer a)))
                , (VText "binding", VBytes (BS.replicate 32 0x02))
                , (VText "channel", VText "ecs")
                ]
            )
    -- §4.6 step 1 / §4.7 0.8.3.26: "the included proof" — exactly one, fail closed.
    it "(P1) admit twin: exactly one valid session proof -> 200, established" $ do
      a <- newH False
      b <- newH False
      (env, conn) <- authOn a b testBinding
      answer <$> dispatchRecorded (hPeer b) conn env `shouldReturn` (200, Nothing)
      readIORef (connEstablished conn) `shouldReturn` True
    it "(P2) two session proofs, one of them valid -> 401 authentication_failed, not established" $ do
      a <- newH False
      b <- newH False
      (env, conn) <- authOn a b testBinding
      let pr = extraProof a
      answer <$> dispatchRecorded (hPeer b) conn env {envIncluded = envIncluded env ++ [(entHash pr, pr)]} `shouldReturn` (401, Just "authentication_failed")
      readIORef (connEstablished conn) `shouldReturn` False
    it "(P3) zero session proofs -> 401 authentication_failed" $ do
      a <- newH False
      b <- newH False
      (env, conn) <- authOn a b testBinding
      let noProof = env {envIncluded = [(k, e) | (k, e) <- envIncluded env, entType e /= "system/protocol/connect/session-proof"]}
      answer <$> dispatchRecorded (hPeer b) conn noProof `shouldReturn` (401, Just "authentication_failed")
    it "(P4) the responder's first frame with two proofs (one valid) or none -> the initiator ends the session" $ do
      h <- newH False
      env <- firstFrame h testBinding
      let pr = extraProof h
          two = env {envIncluded = envIncluded env ++ [(entHash pr, pr)]}
          none = env {envIncluded = [(k, e) | (k, e) <- envIncluded env, entType e /= "system/protocol/connect/session-proof"]}
          isLeftE = either (const True) (const False)
      map (isLeftE . verifyResponderFrame ChanEcs testBinding (Just (peerLocal (hPeer h)))) [two, none] `shouldBe` [True, True]
    -- Close-out B, C-14: a non-connect EXECUTE with no author is 401
    -- authentication_failed (§5.2's signature step), after the address gate.
    let unauthored h uri = do
          let exec0 = makeExecuteTo (Just (peerLocal (hPeer h))) "na" uri "echo" ping Nothing (idIdentityHash (hClient h)) Nothing
              exec = makeEntity (entType exec0) (dropK "author" (entData exec0))
          answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec [])
    it "(N1) no author, own namespace -> 401 authentication_failed (C-14)" $ do
      h <- newH True
      unauthored h (relPath h "system/validate/echo") `shouldReturn` (401, Just "authentication_failed")
    it "(N2) no author, foreign namespace -> 400 invalid_request (the address first)" $ do
      h <- newH True
      unauthored h ("/" <> idPeerId stranger <> "/system/validate/echo") `shouldReturn` (400, Just "invalid_request")
    it "(N3) admit twin: author = the session's peer -> 200" $ do
      h <- newH True
      echoBy h (hClient h) (Just (peerLocal (hPeer h))) (relPath h "system/validate/echo") `shouldReturn` (200, Nothing)
  where
    head' xs = case xs of (x : _) -> x; [] -> error "empty"

renewExec :: Text -> Entity
renewExec rid =
  makeEntity
    "system/protocol/execute"
    ( VMap
        [ (VText "request_id", VText rid)
        , (VText "uri", VText "system/protocol/connect")
        , (VText "operation", VText "renew")
        , (VText "params", entityToCbor (makeEntity "primitive/any" (VMap [])))
        ]
    )
