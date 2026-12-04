{-# LANGUAGE OverloadedStrings #-}

-- | 0.8.4 §4.10(i) (-41-B DRAFT 11): a dialer's one bound runs from the START of the
-- establishment, and resolving the counterpart's address is part of it. A resolver that
-- never answers holds the caller exactly as a silent connect does, so the dial fails at
-- the declared bound ('authDeadlineMs', 10 s) whatever the resolver is doing.
--
-- The stub stalls 15 s and then answers with a listener that never writes. With the
-- lookup outside the clock (the code before 2026-12-02) that dial takes 15 s + 10 s;
-- inside it, 10 s.
module DialBoundSpec (spec) where

import Control.Concurrent (threadDelay)
import Control.Exception (finally)
import Data.IORef
import Data.Time.Clock (diffUTCTime, getCurrentTime)
import Network.Socket (close)
import Test.Hspec

import EntityCore.Peer (DialTarget (..), authDeadlineMs)
import EntityCore.Transport
import PeerHarness (H (..), newH)

spec :: Spec
spec = describe "§4.10(i) (0.8.4): resolving the counterpart's address is inside the dial bound" $
  it "a resolver that does not answer ends the dial at the declared bound, not after it" $ do
    h <- newH False
    (lsock, port) <- listenOn 0
    real <- readIORef dialResolver
    writeIORef dialResolver (\_ p -> threadDelay 15000000 >> real "127.0.0.1" p)
    t0 <- getCurrentTime
    r <- dialSessionVia BindEcs (hPeer h) "stalls.invalid" port (DialPeer "nobody")
      `finally` (writeIORef dialResolver real >> close lsock)
    t1 <- getCurrentTime
    either id (const "established") r `shouldBe` "dial: deadline"
    (realToFrac (diffUTCTime t1 t0) :: Double) `shouldSatisfy` (< fromIntegral authDeadlineMs / 1000 + 1.5)
