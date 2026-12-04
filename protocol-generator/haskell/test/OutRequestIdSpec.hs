-- | §6.11(b): two concurrent outbound sub-dispatches on one connection never share
-- a request_id. 'nextOutRequestId' was an increment followed by a separate read; two
-- threads could read the same value, the second pending slot replaced the first, and
-- one reply reached the wrong caller (t1_2_concurrent_reentry, once in ~10 runs,
-- 2026-10-01). PLANT C1: put back modifyIORef' + readIORef. That reddens this spec
-- (64 threads x 500 ids on the -N RTS), though only probabilistically; see the commit.
module OutRequestIdSpec (spec) where

import Control.Concurrent (forkIO)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Monad (forM, replicateM)
import qualified Data.Set as Set
import EntityCore.Peer (newConn, nextOutRequestId)
import Test.Hspec

spec :: Spec
spec = describe "outbound request_id allocation (§6.11(b))" $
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
