{-# LANGUAGE OverloadedStrings #-}

-- | TRANCHE A of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 (arch @-b@ §2) — the 28 L2
-- @check_path_permission@ cells of @tools/scope-cell-table.py@, driven IN-PROCESS at
-- this peer's 'checkPathPermission'. A table test, not a wire run: no oracle vector
-- reaches any L2 cell at the pinned set.
--
-- SHAPE OF A CELL. One grant whose other two dimensions are @["*"]@ (they admit every
-- probe here: local paths, local handler patterns, plain operation names) and whose
-- dimension under test carries the operand as its include (IN), or @include:["*"]@
-- with the operand as its exclude (GX). Each ARM is one probe and the answer §6.3
-- @check_path_permission@ owes it, DERIVED FROM THE TEXT BEFORE RUNNING: §5.4
-- @canonicalize@ / @matches_pattern@ for @handlers@ / @resources@ (path-scope), and
-- §5.2's id-scope literal grammar for @operations@ (bare @*@, trailing @/*@
-- segment-prefix, else equality — no path transforms). An unmatchable (NEVER_MATCH)
-- path-scope exclude excludes everything (§5.2 @matches_scope@, 0.8.2.21).
--
-- ONE-ARM CELLS (6), each saying why:
--   * IN NEVER_MATCH (handlers, resources): the include admits nothing — no positive arm.
--   * GX NEVER_MATCH (handlers, resources): the exclude excludes everything — no positive arm.
--   * GX bare @*@ (operations): exclude == include, nothing is left admitted.
--   * IN bare @*@ (operations): id-scope @*@ matches every operation — no deny arm.
-- (The PATH-scope bare @*@ include HAS a deny arm: @*@ canonicalizes to @/{local}/*@,
-- which does not admit a foreign namespace.)
--
-- ONE DEVIATION FROM THE RECIPE'S SHAPE, stated on the arm, as go and ocaml did:
-- @{HAN,RES}-GX-bareS@'s positive arm WIDENS the include to @["*", "/*/*"]@. Under
-- @include:["*"]@ both sides are @/{local}/*@ and no positive arm exists; widened, a
-- foreign @/F/…@ subject is admitted and not carved out by the local-only @*@ exclude,
-- which is the fact the cell is about. So 22 cells × 2 arms + 6 × 1 = 50 arms.
--
-- PLANTS (each must redden this example):
--   A1 drop the exclude test on one dimension      → every GX deny on it goes ALLOW
--   A2 canonicalize `operations` as a path         → the path-form-string cells move
--   A3 matches_pattern treats NEVER_MATCH as `*`   → the IN NEVER_MATCH deny arms go ALLOW
module TrancheASpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text as T
import Test.Hspec

import EntityCore.Capability (checkPathPermission)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed)
import EntityCore.Model

ident :: Int -> Identity
ident b = either error id (identityOfSeed (BS.replicate 32 (fromIntegral b)))

local, foreignP :: Text
local = idPeerId (ident 0x90)
foreignP = idPeerId (ident 0x91)

data Dim = Han | Ope | Res deriving (Eq, Show)

data Pol = IN | GX deriving (Eq, Show)

-- | One arm: the probe value on the dimension under test, and the answer owed.
data Arm = Allow' Text | Deny' Text | AllowWidened Text -- ^ include widened to ["*", "/*/*"]

data Cell = Cell
  { cId :: String
  , cDim :: Dim
  , cPol :: Pol
  , cOperand :: Text
  , cArms :: [Arm]
  , cWhyOneArm :: String
  }

scope :: [Text] -> [Text] -> Value
scope incl excl =
  VMap
    ( (VText "include", VArray (map VText incl))
        : [(VText "exclude", VArray (map VText excl)) | not (null excl)]
    )

tokenFor :: Bool -> Cell -> Entity
tokenFor widened c =
  let under = case cPol c of
        IN -> scope [cOperand c] []
        GX -> scope (if widened then ["*", "/*/*"] else ["*"]) [cOperand c]
      dimV d = if d == cDim c then under else scope ["*"] []
   in makeEntity
        "system/capability/token"
        ( VMap
            [ ( VText "grants"
              , VArray
                  [ VMap
                      [ (VText "handlers", dimV Han)
                      , (VText "operations", dimV Ope)
                      , (VText "resources", dimV Res)
                      ]
                  ]
              )
            ]
        )

-- | The probe goes in on the dimension under test; the other two take a value
-- their @["*"]@ admits.
answer :: Bool -> Cell -> Text -> Bool
answer widened c probe =
  let (handler, op, path) = case cDim c of
        Han -> (probe, "get", "app/x")
        Ope -> ("system/tree", probe, "app/x")
        Res -> ("system/tree", "get", probe)
   in checkPathPermission local op path (tokenFor widened c) handler

cells :: [Cell]
cells =
  [ -- ── handlers (path-scope) ── probes are handler patterns ─────────────────
    Cell "L2-HAN-IN-concrete" Han IN "system/tree" [Allow' "system/tree", Deny' "system/handler"] ""
  , Cell "L2-HAN-IN-trailingS" Han IN "system/*" [Allow' "system/tree", Deny' "app/tree"] ""
  , Cell "L2-HAN-IN-Sinterior" Han IN "/*/system/tree" [Allow' "system/tree", Deny' "system/handler"] ""
  , Cell "L2-HAN-IN-bareS" Han IN "*" [Allow' "system/tree", Deny' ("/" <> foreignP <> "/system/tree")] ""
  , Cell "L2-HAN-IN-NEVER_MATCH" Han IN "../system/tree" [Deny' "system/tree"] "include admits nothing: no positive arm"
  , Cell "L2-HAN-GX-concrete" Han GX "system/tree" [Deny' "system/tree", Allow' "system/handler"] ""
  , Cell "L2-HAN-GX-trailingS" Han GX "system/*" [Deny' "system/tree", Allow' "app/tree"] ""
  , Cell "L2-HAN-GX-Sinterior" Han GX "/*/system/tree" [Deny' "system/tree", Allow' "system/handler"] ""
  , Cell "L2-HAN-GX-bareS" Han GX "*" [Deny' "system/tree", AllowWidened ("/" <> foreignP <> "/system/tree")] ""
  , Cell "L2-HAN-GX-NEVER_MATCH" Han GX "../system/tree" [Deny' "system/tree"] "unmatchable exclude excludes everything: no positive arm"
  , -- ── operations (id-scope, literal) ─────────────────────────────────────────
    Cell "L2-OPE-IN-literal" Ope IN "get" [Allow' "get", Deny' "put"] ""
  , Cell "L2-OPE-IN-trailingS" Ope IN "tree/*" [Allow' "tree/get", Deny' "tree"] ""
  , Cell "L2-OPE-IN-bareS" Ope IN "*" [Allow' "get"] "id-scope * matches every operation: no deny arm"
  , Cell "L2-OPE-IN-path-formstring" Ope IN "/*/get" [Allow' "/*/get", Deny' "get"] ""
  , Cell "L2-OPE-GX-literal" Ope GX "get" [Deny' "get", Allow' "put"] ""
  , Cell "L2-OPE-GX-trailingS" Ope GX "tree/*" [Deny' "tree/get", Allow' "tree"] ""
  , Cell "L2-OPE-GX-bareS" Ope GX "*" [Deny' "get"] "exclude == include: no positive arm"
  , Cell "L2-OPE-GX-path-formstring" Ope GX "/*/get" [Deny' "/*/get", Allow' "get"] ""
  , -- ── resources (path-scope) ── probes are paths ───────────────────────────
    Cell "L2-RES-IN-concrete" Res IN "app/x" [Allow' "app/x", Deny' "app/y"] ""
  , Cell "L2-RES-IN-trailingS" Res IN "app/*" [Allow' "app/x", Deny' "app"] ""
  , Cell "L2-RES-IN-Sinterior" Res IN "/*/app/x" [Allow' "app/x", Deny' "app/y"] ""
  , Cell "L2-RES-IN-bareS" Res IN "*" [Allow' "app/x", Deny' ("/" <> foreignP <> "/app/x")] ""
  , Cell "L2-RES-IN-NEVER_MATCH" Res IN "../app/x" [Deny' "app/x"] "include admits nothing: no positive arm"
  , Cell "L2-RES-GX-concrete" Res GX "app/x" [Deny' "app/x", Allow' "app/y"] ""
  , Cell "L2-RES-GX-trailingS" Res GX "app/*" [Deny' "app/x", Allow' "app"] ""
  , Cell "L2-RES-GX-Sinterior" Res GX "/*/app/x" [Deny' "app/x", Allow' "app/y"] ""
  , Cell "L2-RES-GX-bareS" Res GX "*" [Deny' "app/x", AllowWidened ("/" <> foreignP <> "/app/x")] ""
  , Cell "L2-RES-GX-NEVER_MATCH" Res GX "../app/x" [Deny' "app/x"] "unmatchable exclude excludes everything: no positive arm"
  ]

spec :: Spec
spec = describe "Tranche A: the 28 L2 check_path_permission cells, in-process (arch -b §2)" $
  it "28 cells, 50 arms, every answer the one §5.4 / §5.2 / §6.3 derive" $ do
    let run c a = case a of
          Allow' p -> (cId c, "allow " ++ T.unpack p, answer False c p, True)
          AllowWidened p -> (cId c, "allow (include widened) " ++ T.unpack p, answer True c p, True)
          Deny' p -> (cId c, "deny  " ++ T.unpack p, answer False c p, False)
        rows = [run c a | c <- cells, a <- cArms c]
        bad = [(i, arm, got) | (i, arm, got, want) <- rows, got /= want]
    mapM_
      (\c -> putStrLn ("| " ++ cId c ++ " | " ++ T.unpack (cOperand c) ++ " | arms " ++ show (length (cArms c)) ++ (if null (cWhyOneArm c) then "" else " — " ++ cWhyOneArm c)))
      cells
    (length cells, length rows, length [c | c <- cells, length (cArms c) == 1]) `shouldBe` (28, 50, 6)
    -- every one-arm cell says why; every two-arm cell has one of each
    [cId c | c <- cells, length (cArms c) == 1, null (cWhyOneArm c)] `shouldBe` []
    [cId c | c <- cells, length (cArms c) == 2, length [() | Deny' _ <- cArms c] /= 1] `shouldBe` []
    bad `shouldBe` []
