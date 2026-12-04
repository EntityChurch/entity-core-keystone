{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE LambdaCase #-}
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
  , putEntity
  , getByHash
  , bind
  , bindChecked
  , SlotVerdict (..)
  , signatureSlot
  , signatureSlotVerdict
  , bindIfAbsent
  , QuotaBind (..)
  , bindIfAbsentQuota
  , unbind
  , hashAt
  , getAt
  , listing
  , snapshotContentFn
  , snapshotTreeMember
    -- * private state (S-5 rev 6): quota counts, never bound in the tree
  , granteeQuotaKey
  , revokerQuotaKey
  , quotaCount
  , dropPrivateQuota
  , setPrivateQuota
  , bindingsUnder
  , snapshotGetFn
  ) where

import Control.Concurrent.STM
import Control.Monad (forM_, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Char (isHexDigit, digitToInt)
import Data.List (sortOn)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import qualified Data.Text as T

import EntityCore.Identity (peerIdOf, verifySignature)
import EntityCore.Model (Entity (..), bytesField, textField)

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
  , stContentConsumers :: TVar [ContentStoreEvent -> IO ()]
  , stTreeConsumers :: TVar [TreeChangeEvent -> IO ()]
  , stQuota :: TVar (Map ByteString Int)
    -- ^ per-key write counts for 'bindIfAbsentQuota': post-0.8.3.25 S-7's root-grantee
    -- quota and per-revoker sub-limit ('granteeQuotaKey' / 'revokerQuotaKey'). PRIVATE
    -- state (S-5 rev 6): never bound in the tree, rebuilt at start from @charged_to@.
    -- In memory, as the store itself is.
  }

newStore :: IO Store
newStore =
  Store <$> newTVarIO Map.empty <*> newTVarIO Map.empty <*> newTVarIO [] <*> newTVarIO [] <*> newTVarIO Map.empty

-- | Register an emit consumer (§6.10 consumer-registration primitive). Reachable
-- any time, incl. post-bootstrap. Delivery is sync-inline (impl-defined §9.4).
registerContentConsumer :: Store -> (ContentStoreEvent -> IO ()) -> IO ()
registerContentConsumer st f = atomically (modifyTVar' (stContentConsumers st) (f :))

registerTreeConsumer :: Store -> (TreeChangeEvent -> IO ()) -> IO ()
registerTreeConsumer st f = atomically (modifyTVar' (stTreeConsumers st) (f :))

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

-- ── entity tree (location index) ─────────────────────────────────────────────

-- | §6.10 Bind step: runs Store then Bind in one transaction. A tree-change event
-- fires when the binding at the path changes (no event on a re-bind to the same
-- hash). A bind to a @system/deletion-marker@ fires "modified", NOT "deleted" —
-- classification keys on a null @new_hash@ only, never on entity type.
--
-- Every bind passes the S-10 check below ('signatureSlotVerdict'); a refused bind
-- writes nothing. Callers that must answer the refusal use 'bindChecked'.
bind :: Store -> Text -> Entity -> IO ()
bind st path e = () <$ bindWhen (const True) st path e

-- | 'bind' that reports an S-10 refusal (post-0.8.3.25 rev 4): 'Left' the verdict
-- when @path@ is a signature slot and @e@ may not be bound there. @extra@ resolves
-- a signer the content store does not hold yet (a tree put's envelope @included@);
-- a signer resolved through it is stored with the signature, in the same
-- transaction, so the binding stays verifiable.
bindChecked :: Store -> (ByteString -> Maybe Entity) -> Text -> Entity -> IO (Either SlotVerdict ())
bindChecked st extra path e =
  bindWhenQuota (const True) [] extra st path e >>= \case
    QSignatureRefused v -> pure (Left v)
    _ -> pure (Right ())

-- ── S-10: verify before bind, at the ONE choke point ─────────────────────────
--
-- Post-0.8.3.25 rev 4 S-10, §3.5 Signature storage: "A signature is bound at its
-- invariant pointer only after it verifies. A slot holding a signature that does
-- not verify is reclaimed by one that does; a verified binding is never
-- displaced." The pointer is @/{signer}/system/signature/{hex(target)}@, keyed by
-- SIGNER. The check lives in 'bindWhenQuota', which every bind in this peer goes
-- through — envelope ingest, tree put, register, the bootstrap grants, the owner
-- cap — and it runs inside the bind's own transaction, so two concurrent writers
-- cannot both see an unverified slot.

-- | What S-10 says about binding an entity at a path.
data SlotVerdict
  = SlotNotGoverned -- ^ not a signature slot
  | SlotAdmit -- ^ verifies at this slot, and the slot holds nothing verified
  | SlotUnverified -- ^ not a signature by this slot's signer over this slot's target that verifies
  | SlotTaken -- ^ the slot already holds a (different) verified signature
  deriving (Eq, Show)

-- | Parse a §3.5 invariant pointer, @/{signer_peer_id}/system/signature/{hex(target)}@,
-- into the signer's peer-id and the target hash. Every tree path in this store is
-- absolute. 'Nothing' for any other path (including a non-hex last segment).
signatureSlot :: Text -> Maybe (Text, ByteString)
signatureSlot path = case T.splitOn "/" path of
  ["", signer, "system", "signature", hx]
    | not (T.null signer) -> (,) signer <$> unhex hx
  _ -> Nothing
  where
    unhex t
      | T.null t || odd (T.length t) || not (T.all isHexDigit t) = Nothing
      | otherwise = Just (BS.pack (pairs (T.unpack t)))
    pairs (a : b : rest) = fromIntegral (digitToInt a * 16 + digitToInt b) : pairs rest
    pairs _ = []

-- | Does @e@ verify at the slot of @signerPid@ over @target@? A @system/signature@
-- whose @target@ is the slot's; whose @signer@ resolves to a @system/peer@ whose
-- derived peer-id (§7.4 @peer_id_of@) IS the slot's signer — the F-1 test: a
-- party's signature at another peer's slot fails here; whose @algorithm@, when
-- present, is that peer's @key_type@ (not an entity type name); and whose
-- signature verifies over the target under that key.
verifiesAtSlot :: (ByteString -> Maybe Entity) -> Text -> ByteString -> Entity -> Bool
verifiesAtSlot resolve signerPid target e =
  entType e == "system/signature"
    && bytesField e "target" == Just target
    && case bytesField e "signer" >>= resolve of
      Just peer ->
        entType peer == "system/peer"
          && peerIdOf peer == Just signerPid
          && maybe True (\alg -> Just alg == textField peer "key_type") (textField e "algorithm")
          && verifySignature e peer
      Nothing -> False

-- | The S-10 verdict for binding @new@ at @path@ over the @current@ binding.
-- Re-binding the hash already there is not a displacement and is not governed.
signatureSlotVerdict :: (ByteString -> Maybe Entity) -> Text -> Maybe Entity -> Entity -> SlotVerdict
signatureSlotVerdict resolve path current new = case signatureSlot path of
  Nothing -> SlotNotGoverned
  Just (signerPid, target)
    | fmap entHash current == Just (entHash new) -> SlotNotGoverned
    | not (verifiesAtSlot resolve signerPid target new) -> SlotUnverified
    | maybe False (verifiesAtSlot resolve signerPid target) current -> SlotTaken
    | otherwise -> SlotAdmit

-- | 'bind' only when nothing is bound at @path@, decided in the same transaction
-- as the write; True iff it bound. The grow-only revocation set (post-0.8.3.25
-- rev 3 S-7) rests on this: a check-then-'bind' in IO would let two concurrent
-- revokes both see an empty path and the second overwrite the first.
bindIfAbsent :: Store -> Text -> Entity -> IO Bool
bindIfAbsent = bindWhen (== Nothing)

bindWhen :: (Maybe ByteString -> Bool) -> Store -> Text -> Entity -> IO Bool
bindWhen admit st path e = (== QBound) <$> bindWhenQuota admit [] (const Nothing) st path e

-- | What 'bindIfAbsentQuota' did. 'QSignatureRefused' is S-10's refusal, which
-- any bind can meet.
data QuotaBind = QBound | QAlreadyBound | QOverQuota | QSignatureRefused SlotVerdict
  deriving (Eq, Show)

-- | 'bindIfAbsent' that also counts against EVERY @(key, limit)@ quota given, in ONE
-- transaction: a bound path is 'QAlreadyBound' (nothing written, nothing counted);
-- otherwise any key already at its @limit@ is 'QOverQuota' (nothing written, nothing
-- counted); otherwise the bind happens and every count goes up. No check-then-act
-- window, so concurrent writers cannot overshoot a limit at all (post-0.8.3.25 S-7:
-- the root grantee's quota and the per-revoker sub-limit rest on this).
bindIfAbsentQuota :: Store -> [(ByteString, Int)] -> Text -> Entity -> IO QuotaBind
bindIfAbsentQuota st quotas = bindWhenQuota (== Nothing) quotas (const Nothing) st

-- | THE bind. Every exported bind reaches the tree through here, and only here.
bindWhenQuota ::
  (Maybe ByteString -> Bool) ->
  [(ByteString, Int)] ->
  (ByteString -> Maybe Entity) ->
  Store ->
  Text ->
  Entity ->
  IO QuotaBind
bindWhenQuota admit quota extra st path e = do
  r <- atomically $ do
    tm <- readTVar (stTree st)
    cm0 <- readTVar (stContent st)
    let !prev = Map.lookup path tm
        resolve h = case Map.lookup h cm0 of Just x -> Just x; Nothing -> extra h
        verdict = signatureSlotVerdict resolve path (prev >>= (`Map.lookup` cm0)) e
    -- The quota map is read only by a quota'd bind, so ordinary binds never
    -- conflict with it.
    overQuota <- case quota of
      [] -> pure False
      qs -> do
        qm <- readTVar (stQuota st)
        pure (any (\(k, limit) -> Map.findWithDefault 0 k qm >= limit) qs)
    if not (admit prev)
      then pure (Left QAlreadyBound)
      else if verdict == SlotUnverified || verdict == SlotTaken
      then pure (Left (QSignatureRefused verdict))
      else if overQuota
      then pure (Left QOverQuota)
      else do
        forM_ quota $ \(k, _) -> modifyTVar' (stQuota st) (Map.insertWith (+) k 1)
        -- A verified signature's signer is kept beside it, so a later verdict at
        -- this slot can resolve it without the envelope that carried it.
        let signerNew = case (verdict, bytesField e "signer") of
              (SlotAdmit, Just sh) | not (Map.member sh cm0) -> [x | Just x <- [extra sh]]
              _ -> []
            news = [x | x <- e : signerNew, not (Map.member (entHash x) cm0)]
            cm = foldr (\x m -> Map.insert (entHash x) x m) cm0 news
            !chg = prev /= Just (entHash e)
        when (not (null news)) $ writeTVar (stContent st) cm
        writeTVar (stTree st) (Map.insert path (entHash e) tm)
        pure (Right (news, prev, chg))
  case r of
    Left q -> pure q
    Right (contentNew, previous, changed) -> do
      cs <- readTVarIO (stContentConsumers st)
      forM_ (reverse contentNew) $ \x -> forM_ cs $ \f -> f (ContentStoreEvent (entHash x) x)
      when changed $ do
        ts <- readTVarIO (stTreeConsumers st)
        forM_ ts $ \f ->
          f (TreeChangeEvent (deriveEventType previous (Just (entHash e))) path (Just (entHash e)) previous)
      pure QBound

unbind :: Store -> Text -> IO ()
unbind st path = do
  previous <- atomically $ do
    tm <- readTVar (stTree st)
    let !prev = Map.lookup path tm
    writeTVar (stTree st) (Map.delete path tm)
    pure prev
  case previous of
    Nothing -> pure ()
    Just _ -> do
      ts <- readTVarIO (stTreeConsumers st)
      forM_ ts $ \f -> f (TreeChangeEvent "deleted" path Nothing previous)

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

-- ── private state: the quota counts (post-0.8.3.25 S-5 rev 6, S-7) ────────────

-- | The quota key of a chain ROOT GRANTEE (rev 5: case-(b) growth is charged there),
-- or of a pre-threshold withdrawal's constituent (rev 6).
granteeQuotaKey :: ByteString -> ByteString
granteeQuotaKey h = BS.cons 0x47 h -- 'G'

-- | The quota key of a per-revoker sub-limit (rev 5 permits one; this peer keeps the
-- rev 4 limit as it).
revokerQuotaKey :: ByteString -> ByteString
revokerQuotaKey h = BS.cons 0x52 h -- 'R'

quotaCount :: Store -> ByteString -> IO Int
quotaCount st key = Map.findWithDefault 0 key <$> readTVarIO (stQuota st)

-- | Drop every count, as a restart drops in-memory state (the test seam for
-- "the count survives a restart").
dropPrivateQuota :: Store -> IO ()
dropPrivateQuota st = atomically (writeTVar (stQuota st) Map.empty)

-- | Replace every count (the rebuild at start, from the subtrees' @charged_to@).
setPrivateQuota :: Store -> Map ByteString Int -> IO ()
setPrivateQuota st m = atomically (writeTVar (stQuota st) m)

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
