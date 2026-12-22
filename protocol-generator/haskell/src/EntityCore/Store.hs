{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Storage — the two layers of §1.7, plus the §6.10 emit pathway.
--
-- @
--   Content Store: hash → entity   (immutable, content-addressed, dedup)
--   Entity Tree:   path → hash      (mutable location index)
-- @
--
-- == Concurrency model (A-HS-003, the §7b headline)
--
-- The store is a small set of 'TVar's mutated inside 'atomically'. STM
-- transactions are atomic + composable + lock-free, so the per-request
-- dispatch-thread store race that crashed the Zig peer (HashMap double-free) and
-- the Common Lisp peer (raced @gethash@ → 500s) is **structurally impossible**
-- here: two concurrent 'bind's serialize at the STM commit point with no manual
-- locking and no lost update. This is a /third/ data-race-free store shape after
-- the Elixir/Swift actor (message/await-serialized) — here /transactional/.
--
-- Emit-consumer effects ('IO' callbacks) MUST run /outside/ the transaction (STM
-- is pure): each mutator commits the state change in 'atomically', then runs the
-- consumer callbacks in 'IO'. The event payload is captured atomically so the
-- effect sees a consistent snapshot. Field names are the §6.10 normative
-- inventory; @event_type@ derives from the null-@new_hash@ rule only.
module EntityCore.Store
  ( Store
  , ContentStoreEvent (..)
  , TreeChangeEvent (..)
  , newStore
  , registerContentConsumer
  , registerTreeConsumer
  , registerTreeConsumerHalting
    -- * -K (post-0.8.3.33 DRAFT 2 + its 11.1): fallible operations and the fault seam
  , StoreFault (..)
  , Faults (..)
  , noFaults
  , setFaults
  , tryBind
  , tryBindIfAbsent
  , tryUnbindIfBound
  , tryListing
  , tryBindingsUnder
  , tryBoundUnder
  , snapshotTreeRead
  , putEntity
  , getByHash
  , bind
  , bindIfAbsent
  , bindWhen
  , unbind
  , unbindIfBound
  , retain
  , held
  , hashAt
  , getAt
  , listing
  , snapshotContentFn
  , snapshotTreeMember
  , bindingsUnder
  , snapshotGetFn
    -- * -F F15 test seam: a binding whose entity is not held
  , bindUnheldForTest
  ) where

import Control.Concurrent.STM
import Control.Exception (SomeException, try)
import Control.Monad (forM, forM_, when)
import Data.ByteString (ByteString)
import Data.List (sortOn)
import Data.Maybe (catMaybes, fromMaybe, isJust)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Set (Set)
import qualified Data.Set as Set
import Data.Text (Text)
import qualified Data.Text as T

import EntityCore.Model (Entity (..))

-- | Content-store event (§6.10 Store step): carries @(hash, entity)@ only — no
-- context.
data ContentStoreEvent = ContentStoreEvent
  { cseHash :: ByteString
  , cseEntity :: Entity
  }

-- | Tree-change event (§6.10 Bind step). @context@ is impl-defined (§6.8a); inert
-- in core, so not carried.
data TreeChangeEvent = TreeChangeEvent
  { tceEventType :: Text -- ^ "created" | "modified" | "deleted"
  , tcePath :: Text
  , tceNewHash :: Maybe ByteString
  , tcePreviousHash :: Maybe ByteString
  }

-- | The store. All four maps/lists live behind 'TVar's; mutators compose the
-- content-put and the tree-bind in a single transaction.
data Store = Store
  { stContent :: TVar (Map ByteString Entity) -- ^ content_hash → entity
  , stTree :: TVar (Map Text ByteString) -- ^ path → content_hash
  , stRetained :: TVar (Map ByteString (Set ByteString))
  -- ^ content hashes held by an effect a specification declares (C DRAFT 6/7 item
  -- 3c: "retained as an effect a specification declares (an extension's stored
  -- authority …)"). Here: the links of a chain a built-in handler stores for later,
  -- each recorded against the OWNER it serves (the policy entry @configure@ binds,
  -- the handler grant @register@ binds): target → owners. C DRAFT 10 item 3c: "A
  -- retention ends when the authority it serves is no longer bound", decided per
  -- target, so a target is retained while ANY of its owners is bound at some path.
  , stContentConsumers :: TVar [ContentStoreEvent -> IO ()]
  , stTreeConsumers :: TVar [(Text, TreeChangeEvent -> IO (Either Text ()))]
    -- ^ Phase 1 tree consumers, each NAMED so that a halt can name it (-K K7)
  , stFaults :: TVar Faults
  }

-- | What a failed store operation reports (§3.3's @500 storage_error@ and @507
-- storage_full@). Never an answer of absence.
data StoreFault = FaultError | FaultFull
  deriving (Eq, Show)

-- | THE FAULT SEAM (-K DRAFT 2 §8: "write these rows ... against an injected
-- failure"). This store is a set of in-memory 'TVar' maps: a bind, an unbind and a
-- read are total functions over an atomic snapshot and CANNOT fail on their own.
-- 'noFaults' is the only value production ever installs ('newStore'); the seam
-- exists so the failure arms the protocol requires (a mint whose record write fails,
-- an unbind that fails, a listing whose read fails partway, a record or marker read
-- that fails) are each driven by a test instead of argued from source. It is not a
-- backend: nothing is stored differently with a fault installed.
data Faults = Faults
  { fWrite :: Text -> Maybe StoreFault -- ^ a bind at this path fails so
  , fUnbind :: Text -> Bool -- ^ an unbind at this path fails (storage_error)
  , fRead :: Text -> Bool -- ^ a read of this path fails (storage_error)
  }

noFaults :: Faults
noFaults = Faults (const Nothing) (const False) (const False)

setFaults :: Store -> Faults -> IO ()
setFaults st f = atomically (writeTVar (stFaults st) f)

newStore :: IO Store
newStore =
  Store <$> newTVarIO Map.empty <*> newTVarIO Map.empty <*> newTVarIO Map.empty <*> newTVarIO [] <*> newTVarIO []
    <*> newTVarIO noFaults

-- | Register an emit consumer (§6.10 consumer-registration primitive). Reachable
-- any time, incl. post-bootstrap. Delivery is sync-inline (impl-defined §9.4).
registerContentConsumer :: Store -> (ContentStoreEvent -> IO ()) -> IO ()
registerContentConsumer st f = atomically (modifyTVar' (stContentConsumers st) (f :))

registerTreeConsumer :: Store -> (TreeChangeEvent -> IO ()) -> IO ()
registerTreeConsumer st f = registerTreeConsumerHalting st "consumer" (\e -> Right <$> f e)

-- | -K K7 (post-0.8.3.33 DRAFT 2, its §6.10 text): "A registered Phase 1 consumer can
-- signal a halt. The registration primitive carries the consumer's failure back to
-- the write." A consumer answers @Left reason@ to halt; one that THROWS has halted
-- too. Either way the binding stays committed: the write reports the halt (207), it
-- is never refused. BEFORE (to 2026-11-19): consumers were @IO ()@ callbacks with no
-- failure channel; an exception escaped the bind after the commit and the dispatcher
-- answered the request as failed while its binding stood.
registerTreeConsumerHalting :: Store -> Text -> (TreeChangeEvent -> IO (Either Text ())) -> IO ()
registerTreeConsumerHalting st name f = atomically (modifyTVar' (stTreeConsumers st) (++ [(name, f)]))

-- | Run every tree consumer on @ev@, post-commit; answer the names of those that
-- halted (a @Left@, or an exception).
runTreeConsumers :: Store -> TreeChangeEvent -> IO [Text]
runTreeConsumers st ev = do
  ts <- readTVarIO (stTreeConsumers st)
  fmap catMaybes . forM ts $ \(name, f) -> do
    r <- try (f ev) :: IO (Either SomeException (Either Text ()))
    pure $ case r of
      Right (Right ()) -> Nothing
      _ -> Just name

deriveEventType :: Maybe ByteString -> Maybe ByteString -> Text
deriveEventType previous newH = case (previous, newH) of
  (Nothing, _) -> "created"
  (_, Nothing) -> "deleted"
  _ -> "modified"

-- ── content store ────────────────────────────────────────────────────────────

-- | §6.10 Store step: fires a content-store event only when the entity is new to
-- the store (a re-put of an existing hash fires nothing). Atomic state change,
-- then effects in IO.
putEntity :: Store -> Entity -> IO ()
putEntity st e = do
  isNew <- atomically $ do
    m <- readTVar (stContent st)
    if Map.member (entHash e) m
      then pure False
      else do writeTVar (stContent st) (Map.insert (entHash e) e m); pure True
  when isNew $ do
    consumers <- readTVarIO (stContentConsumers st)
    forM_ consumers $ \f -> f (ContentStoreEvent (entHash e) e)

getByHash :: Store -> ByteString -> IO (Maybe Entity)
getByHash st h = Map.lookup h <$> readTVarIO (stContent st)

-- | -F F15 (core PROPOSAL-POST-0.8.4-F Amendment 5 §14.2) TEST SEAM: bind @path@ to the
-- hash @h@ WITHOUT the content store holding its bytes — the state "the tree maps a
-- path to a hash, and the content store may not hold that hash's bytes" (§1.4), which
-- sync or a lost content store produce and which no exported bind of this store can
-- (every bind stores the entity first). Called by the unit rows only; no production
-- code calls it. No tree-change event fires: nothing a consumer could read is held.
bindUnheldForTest :: Store -> Text -> ByteString -> IO ()
bindUnheldForTest st path h = atomically (modifyTVar' (stTree st) (Map.insert path h))

-- ── entity tree (location index) ─────────────────────────────────────────────

-- | §6.10 Bind step: runs Store then Bind in one transaction. A tree-change event
-- fires when the binding at the path changes (no event on a re-bind to the same
-- hash). A bind to a @system/deletion-marker@ fires "modified", NOT "deleted" —
-- classification keys on a null @new_hash@ only, never on entity type.
--
-- NO PATH IS SPECIAL HERE (post-0.8.3.30 C DRAFT 2 §2 items 1, 4, 6, 8): a bind
-- under @system/signature/@ is an ordinary bind, governed — where a caller exists —
-- by the caller's capability, which the handler checks before it calls this.
-- "What a signature means is decided by verifying it, never by where it is stored
-- … Nothing is permanent at a pointer." SUPERSEDED: from post-0.8.3.25 rev 4 (S-10)
-- until C, every bind ran a slot predicate here (verify-before-bind, a slot holding
-- junk reclaimed, a verified binding never displaced, the signer stored beside it),
-- and @bindChecked@ reported its refusal for tree:put's
-- @400 signature_path_conflict@ (0.8.3.30 D-17). All of it is deleted; every
-- READER of a pointer now applies §3.5's read recipe itself
-- ('EntityCore.Identity.signatureAtPointer').
bind :: Store -> Text -> Entity -> IO ()
bind st path e = () <$ bindWhen (const True) st path e

-- | 'bind' only when nothing is bound at @path@, decided in the same transaction
-- as the write; True iff it bound. @revoke@ rests on this (a marker is never
-- overwritten, so a repeat revoke is idempotent): a check-then-'bind' in IO would
-- let two concurrent revokes both see an empty path and the second overwrite the
-- first.
bindIfAbsent :: Store -> Text -> Entity -> IO Bool
bindIfAbsent = bindWhen (== Nothing)

-- | THE bind. Every exported bind reaches the tree through here, and only here.
bindWhen :: (Maybe ByteString -> Bool) -> Store -> Text -> Entity -> IO Bool
bindWhen admit st path e = isJust <$> bindWhenH admit st path e

-- | 'bindWhen', answering the Phase 1 consumers that halted ('Nothing': not
-- admitted, nothing bound).
bindWhenH :: (Maybe ByteString -> Bool) -> Store -> Text -> Entity -> IO (Maybe [Text])
bindWhenH admit st path e = do
  r <- atomically $ do
    tm <- readTVar (stTree st)
    cm0 <- readTVar (stContent st)
    let !prev = Map.lookup path tm
    if not (admit prev)
      then pure Nothing
      else do
        let isNew = not (Map.member (entHash e) cm0)
            !chg = prev /= Just (entHash e)
        when isNew $ writeTVar (stContent st) (Map.insert (entHash e) e cm0)
        writeTVar (stTree st) (Map.insert path (entHash e) tm)
        pure (Just (isNew, prev, chg))
  case r of
    Nothing -> pure Nothing
    Just (isNew, previous, changed) -> do
      when isNew $ do
        cs <- readTVarIO (stContentConsumers st)
        forM_ cs $ \f -> f (ContentStoreEvent (entHash e) e)
      if changed
        then Just <$> runTreeConsumers st (TreeChangeEvent (deriveEventType previous (Just (entHash e))) path (Just (entHash e)) previous)
        else pure (Just [])

-- | A bind that can fail (-K K3: "If the write fails, the operation fails"; §3.3's
-- 500/507). 'Right' carries the Phase 1 consumers that halted after the commit (K7):
-- the binding is present either way.
tryBind :: Store -> Text -> Entity -> IO (Either StoreFault [Text])
tryBind st path e = do
  f <- readTVarIO (stFaults st)
  case fWrite f path of
    Just fault -> pure (Left fault)
    Nothing -> Right . fromMaybe [] <$> bindWhenH (const True) st path e

-- | 'bindIfAbsent' that can fail (0.8.3.34 §5.1: "a marker that does not land is
-- @500 storage_error@"). @Right False@: something was already bound, nothing written
-- and nothing to fail — a repeat revoke is idempotent even with a write fault
-- installed. @Right True@: bound. 'Left': the write failed and nothing is bound.
tryBindIfAbsent :: Store -> Text -> Entity -> IO (Either StoreFault Bool)
tryBindIfAbsent st path e = do
  present <- isJust <$> hashAt st path
  f <- readTVarIO (stFaults st)
  case fWrite f path of
    _ | present -> pure (Right False)
    Just fault -> pure (Left fault)
    Nothing -> Right <$> bindIfAbsent st path e

unbind :: Store -> Text -> IO ()
unbind st path = do
  previous <- atomically $ do
    tm <- readTVar (stTree st)
    let !prev = Map.lookup path tm
    writeTVar (stTree st) (Map.delete path tm)
    pure prev
  case previous of
    Nothing -> pure ()
    Just _ -> () <$ runTreeConsumers st (TreeChangeEvent "deleted" path Nothing previous)

-- | §6.3's removal: unbind @path@ only if something is bound there, decided in the
-- same transaction as the delete; True iff it unbound (and the "deleted" tree event
-- fired). The entity stays in the content store.
unbindIfBound :: Store -> Text -> IO Bool
unbindIfBound st path = fst <$> unbindIfBoundH st path

unbindIfBoundH :: Store -> Text -> IO (Bool, [Text])
unbindIfBoundH st path = do
  previous <- atomically $ do
    tm <- readTVar (stTree st)
    let !prev = Map.lookup path tm
    when (prev /= Nothing) $ writeTVar (stTree st) (Map.delete path tm)
    pure prev
  case previous of
    Nothing -> pure (False, [])
    Just _ -> (,) True <$> runTreeConsumers st (TreeChangeEvent "deleted" path Nothing previous)

-- | -K K8 (its §3.3 @500@ row: "a content-store or tree bind, unbind or read failed. A
-- store failure is this code, never an answer of absence (@404@)"): an unbind that
-- can fail. @Right (removed, halted)@.
tryUnbindIfBound :: Store -> Text -> IO (Either StoreFault (Bool, [Text]))
tryUnbindIfBound st path = do
  f <- readTVarIO (stFaults st)
  if fUnbind f path then pure (Left FaultError) else Right <$> unbindIfBoundH st path

-- | Record @h@ as held by a declared effect (see 'stRetained') on behalf of
-- @owner@, the content hash of the entity whose binding is the authority the
-- retention serves. The retention ends when @owner@ is bound at no path:
-- @unregister@, a policy entry's removal, a replacing @register@ / @configure@ (a
-- new grant or entry, so a new owner) — all without a hook: the release follows the
-- write that unbinds the owner, never precedes it. A replacement whose chain
-- contains the same link retains it again under the new owner, so it releases
-- nothing of it (per target).
--
-- Owners no longer bound are pruned here, so the record does not grow with
-- re-registrations — never @owner@ itself, which its handler binds only AFTER every
-- link is retained.
--
-- BEFORE (until 2026-11-03, C DRAFT 6–9): @stRetained@ was a flat set with no
-- release, so every re-registration grew what the peer held and what keep accepted
-- over it (F199).
retain :: Store -> ByteString -> ByteString -> IO ()
retain st h owner = atomically $ do
  bound <- boundSet st
  let live o = o == owner || Set.member o bound
  modifyTVar' (stRetained st) $ \r ->
    Map.insertWith Set.union h (Set.singleton owner) (Map.filter (not . Set.null) (Map.map (Set.filter live) r))

-- | Every content hash bound at some path.
boundSet :: Store -> STM (Set ByteString)
boundSet st = Set.fromList . Map.elems <$> readTVar (stTree st)

-- | C DRAFT 6/7's /held/: @h@ is bound at some path in the tree, or retained by a
-- declared effect whose owner is still bound at some path (C DRAFT 10 item 3c).
-- Content-store presence alone is NOT held — "Content in the content store for no
-- declared reason is not held … keep never reads it."
--
-- BEFORE (2026-10-25, DRAFT 5): keep read 'getByHash', content-store presence, which
-- DRAFT 6 removes because collection is implementation-defined (§6.3) and two peers
-- split after a delete. BEFORE (until 2026-11-03, C DRAFT 6–9): a retained @h@ was
-- held whatever had become of the authority it served.
held :: Store -> ByteString -> IO Bool
held st h = atomically $ do
  bound <- boundSet st
  owners <- Map.findWithDefault Set.empty h <$> readTVar (stRetained st)
  pure (Set.member h bound || any (`Set.member` bound) (Set.toList owners))

hashAt :: Store -> Text -> IO (Maybe ByteString)
hashAt st path = Map.lookup path <$> readTVarIO (stTree st)

getAt :: Store -> Text -> IO (Maybe Entity)
getAt st path = do
  mh <- hashAt st path
  case mh of
    Just h -> getByHash st h
    Nothing -> pure Nothing

-- | A pure content resolver over a one-time atomic snapshot of the content store
-- (N8: the capability verdict is a pure function of a fixed chain state — captured
-- once per dispatch so timing cannot perturb the verdict).
snapshotContentFn :: Store -> IO (ByteString -> Maybe Entity)
snapshotContentFn st = do
  m <- readTVarIO (stContent st)
  pure (`Map.lookup` m)

-- | A pure path-membership predicate over a snapshot of the tree (the revocation
-- check: is @path@ bound?).
snapshotTreeMember :: Store -> IO (Text -> Bool)
snapshotTreeMember st = do
  m <- readTVarIO (stTree st)
  pure (`Map.member` m)

-- | A path -> bound-hash read over ONE atomic snapshot of the tree, each read able to
-- fail through the fault seam ('Faults'). -K DRAFT 2 §7: "A store failure on either
-- read [the issuance record, the marker] is @500 storage_error@, never an absent
-- record or an absent marker" -- so the reader answers 'Left', never 'Nothing', for a
-- read that did not happen.
snapshotTreeRead :: Store -> IO (Text -> Either StoreFault (Maybe ByteString))
snapshotTreeRead st = do
  (tm, f) <- atomically ((,) <$> readTVar (stTree st) <*> readTVar (stFaults st))
  pure (\p -> if fRead f p then Left FaultError else Right (Map.lookup p tm))

-- | -K §11.1 (amended 2026-11-18): a listing whose read fails PARTWAY is @500
-- storage_error@, never a shorter 200. This store's listing is one pure fold over one
-- atomic snapshot ('listing'), so it cannot fail partway of itself; through the fault
-- seam a failed read of ANY path under the prefix fails the whole listing -- no entry
-- read so far is answered as if it were all of them.
tryListing :: Store -> Text -> IO (Either StoreFault [(Text, Maybe ByteString, Bool)])
tryListing st prefix0 = do
  (tm, f) <- atomically ((,) <$> readTVar (stTree st) <*> readTVar (stFaults st))
  let prefix = if not (T.null prefix0) && T.last prefix0 == '/' then prefix0 else prefix0 <> "/"
  if fRead f prefix0 || any (\p -> prefix `T.isPrefixOf` p && fRead f p) (Map.keys tm)
    then pure (Left FaultError)
    else Right <$> listing st prefix0

-- | 'bindingsUnder' through the fault seam: any failed read under the prefix fails
-- it ('Left'), never a shorter list.
tryBindingsUnder :: Store -> Text -> IO (Either StoreFault [(Text, Entity)])
tryBindingsUnder st prefix = do
  (tm, f) <- atomically ((,) <$> readTVar (stTree st) <*> readTVar (stFaults st))
  if any (\p -> prefix `T.isPrefixOf` p && fRead f p) (Map.keys tm)
    then pure (Left FaultError)
    else Right <$> bindingsUnder st prefix

-- | Every binding at or under @prefix@ with its bound hash and, where the content
-- store holds it, its entity — over ONE atomic snapshot of tree and content, through
-- the fault seam: any failed read under the prefix fails it ('Left'). Unlike
-- 'bindingsUnder' a bound path whose content is missing is RETURNED ('Nothing'), so a
-- reader that must fail closed (-F F3's naming) can tell "listed but unreadable" from
-- "not listed".
tryBoundUnder :: Store -> Text -> IO (Either StoreFault [(Text, ByteString, Maybe Entity)])
tryBoundUnder st prefix = do
  (tm, cm, f) <- atomically ((,,) <$> readTVar (stTree st) <*> readTVar (stContent st) <*> readTVar (stFaults st))
  let under = [(p, h) | (p, h) <- Map.toList tm, prefix `T.isPrefixOf` p]
  pure $
    if any (fRead f . fst) under
      then Left FaultError
      else Right [(p, h, Map.lookup h cm) | (p, h) <- under]

-- | One-level listing under @prefix@ (a path ending in "/"). Returns
-- @(segment, hash?, has_children)@ per @system/tree/listing-entry@ (§3.9). A
-- bound path contributes a hash; a path that is also a prefix of deeper paths
-- contributes @has_children@.
listing :: Store -> Text -> IO [(Text, Maybe ByteString, Bool)]
listing st prefix0 = do
  tm <- readTVarIO (stTree st)
  let prefix = if not (T.null prefix0) && T.last prefix0 == '/' then prefix0 else prefix0 <> "/"
      plen = T.length prefix
      step m path h
        | T.length path > plen && T.take plen path == prefix =
            let rest = T.drop plen path
             in case T.findIndex (== '/') rest of
                  Nothing -> note m rest (Just h) False -- direct child, bound
                  Just i -> note m (T.take i rest) Nothing True -- deeper child path
        | otherwise = m
      note m seg hOpt deeper =
        Map.insertWith mergeEntry seg (hOpt, deeper) m
      mergeEntry (hNew, dNew) (hOld, dOld) =
        (maybe hOld Just hNew, dOld || dNew)
      acc = Map.foldlWithKey' step Map.empty tm
  pure $ sortOn (\(s, _, _) -> s) [(seg, h, d) | (seg, (h, d)) <- Map.toList acc]

-- | Every binding at or under @prefix@, with its entity (a path whose content is
-- missing is skipped).
bindingsUnder :: Store -> Text -> IO [(Text, Entity)]
bindingsUnder st prefix = do
  (tm, cm) <- atomically ((,) <$> readTVar (stTree st) <*> readTVar (stContent st))
  pure [(p, e) | (p, h) <- Map.toList tm, prefix `T.isPrefixOf` p, Just e <- [Map.lookup h cm]]

-- | A pure path → entity lookup over one atomic snapshot of tree and content.
snapshotGetFn :: Store -> IO (Text -> Maybe Entity)
snapshotGetFn st = do
  (tm, cm) <- atomically ((,) <$> readTVar (stTree st) <*> readTVar (stContent st))
  pure (\p -> Map.lookup p tm >>= (`Map.lookup` cm))
