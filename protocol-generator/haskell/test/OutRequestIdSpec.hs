-- | §6.11(b): two concurrent outbound sub-dispatches on one connection never share
-- a request_id. 'nextOutRequestId' was an increment followed by a separate read; two
-- threads could read the same value, the second pending slot replaced the first, and
-- one reply reached the wrong caller (t1_2_concurrent_reentry, once in ~10 runs,
-- 2026-10-01). PLANT C1: put back modifyIORef' + readIORef. That reddens this spec
-- (64 threads x 500 ids on the -N RTS), though only probabilistically; see the commit.
--
-- F108 (carried-request DRAFT 4 §4.2a, 2026-10-16): a resend is a new request, so ids
-- never repeat across connections either. The counter restarted with each connection,
-- so every connection's first outbound request was out-1. PLANT C2: put back the
-- per-connection counter; the second row reddens deterministically.
module OutRequestIdSpec (spec) where

import Control.Concurrent (forkIO)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Monad (forM, replicateM)
import qualified Data.Set as Set
import EntityCore.Peer (newConn, nextOutRequestId)
import Test.Hspec

spec :: Spec
spec = describe "outbound request_id allocation (§6.11(b))" $ do
  it "two connections' first request_ids differ (F108: a resend after a reconnect is a new request)" $ do
    a <- newConn >>= nextOutRequestId
    b <- newConn >>= nextOutRequestId
    a `shouldNotBe` b
  it "64 threads x 500 concurrent allocations on one connection are all distinct" $ do
    conn <- newConn
    let threads = 64
        each = 500
    done <- forM [1 .. threads :: Int] $ \_ -> do
      mv <- newEmptyMVar
      _ <- forkIO (replicateM each (nextOutRequestId conn) >>= putMVar mv)
      pure mv
    ids <- concat <$> mapM takeMVar done
    Set.size (Set.fromList ids) `shouldBe` threads * each
