module Main (main) where

import Test.Hspec

import qualified AgilitySpec
import qualified CallerPathSpec
import qualified ConformanceSpec
import qualified ConnectOrderSpec
import qualified GrantDispatchSpec
import qualified HashFormatSpec
import qualified HashTypeSpec
import qualified Level2Spec
import qualified OwnSignatureSpec
import qualified OutRequestIdSpec
import qualified MultiSigSpec
import qualified PD2Spec
import qualified PeerIdOfSpec
import qualified PeerScopeSpec
import qualified BindingSpec
import qualified TagAndOrderSpec
import qualified LiveSpec
import qualified PropertySpec
import qualified ScopeAlgebraSpec
import qualified ServeBoundSpec
import qualified SelftestSpec
import qualified TypeRegistrySpec

main :: IO ()
main = hspec $ do
  ConformanceSpec.spec
  SelftestSpec.spec
  ScopeAlgebraSpec.spec
  MultiSigSpec.spec
  PD2Spec.spec
  PropertySpec.spec
  AgilitySpec.spec
  TypeRegistrySpec.spec
  ServeBoundSpec.spec
  CallerPathSpec.spec
  GrantDispatchSpec.spec
  HashFormatSpec.spec
  PeerIdOfSpec.spec
  PeerScopeSpec.spec
  BindingSpec.spec
  TagAndOrderSpec.spec
  LiveSpec.spec
  ConnectOrderSpec.spec
  HashTypeSpec.spec
  Level2Spec.spec
  OwnSignatureSpec.spec
  OutRequestIdSpec.spec
