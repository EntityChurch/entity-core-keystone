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
import qualified PostCSpec
import qualified DDraft2Spec
import qualified OutRequestIdSpec
import qualified NonCanonicalSpec
import qualified MultiSigSpec
import qualified PD2Spec
import qualified PeerIdOfSpec
import qualified OneFormSpec
import qualified HelloTimestampSpec
import qualified TrancheASpec
import qualified IllTypedScopeSpec
import qualified AttenuationTypedSpec
import qualified ConstraintAttenuationSpec
import qualified DepthBoundSpec
import qualified DeclaredFormSpec
import qualified MintReadableSpec
import qualified PreEstPathSpec
import qualified WellFormedSpec
import qualified PolicyPatternSpec
import qualified ReconcileSpec
import qualified Fold24Spec
import qualified Post24Spec
import qualified RevocationEveryLinkSpec
import qualified RestrictionFailClosedSpec
import qualified RevocationRev4Spec
import qualified Rev56Spec
import qualified M1Rev11Spec
import qualified Rev12Spec
import qualified Rev14Spec
import qualified Rev15Spec
import qualified BindingSpec
import qualified TagAndOrderSpec
import qualified LiveSpec
import qualified PropertySpec
import qualified ScopeAlgebraSpec
import qualified ServeBoundSpec
import qualified SelftestSpec
import qualified SessionSpec
import qualified SessionPeerSpec
import qualified DialBoundSpec
import qualified LiveSessionSpec
import qualified Tls13Spec
import qualified PlainSpec
import qualified Draft7Spec
import qualified Align291Spec
import qualified Amend2Spec
import qualified Amend3Spec
import qualified Post29Spec
import qualified KC15Spec
import qualified Core32Spec
import qualified PTSpec
import qualified ExporterVectorSpec
import qualified KDraft2Spec
import qualified IDraft1Spec
import qualified Fold0838Spec
import qualified Fold0839Spec
import qualified PipelinedAuthSpec
import qualified Draft5P4Spec
import qualified Draft6Spec
import qualified TypeRegistrySpec
import qualified FoldFSpec
import qualified FoldGSpec
import qualified AlignM1Spec
import qualified K07fSpec
import qualified K07iSpec
import qualified M1NSpec
import qualified RoundESpec
import qualified K08lSpec
import qualified Repin0813Spec
import qualified Repin0815Spec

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
  OneFormSpec.spec
  BindingSpec.spec
  TagAndOrderSpec.spec
  LiveSpec.spec
  ConnectOrderSpec.spec
  HashTypeSpec.spec
  Level2Spec.spec
  OwnSignatureSpec.spec
  PostCSpec.spec
  DDraft2Spec.spec
  OutRequestIdSpec.spec
  NonCanonicalSpec.spec
  HelloTimestampSpec.spec
  TrancheASpec.spec
  IllTypedScopeSpec.spec
  AttenuationTypedSpec.spec
  ConstraintAttenuationSpec.spec
  DepthBoundSpec.spec
  DeclaredFormSpec.spec
  MintReadableSpec.spec
  PreEstPathSpec.spec
  WellFormedSpec.spec
  PolicyPatternSpec.spec
  ReconcileSpec.spec
  Fold24Spec.spec
  Post24Spec.spec
  RevocationEveryLinkSpec.spec
  RestrictionFailClosedSpec.spec
  RevocationRev4Spec.spec
  Rev56Spec.spec
  M1Rev11Spec.spec
  Rev12Spec.spec
  Rev14Spec.spec
  Rev15Spec.spec
  SessionSpec.spec
  SessionPeerSpec.spec
  DialBoundSpec.spec
  LiveSessionSpec.spec
  Tls13Spec.spec
  PlainSpec.spec
  Draft7Spec.spec
  Align291Spec.spec
  Amend2Spec.spec
  Amend3Spec.spec
  Post29Spec.spec
  KC15Spec.spec
  Core32Spec.spec
  PTSpec.spec
  ExporterVectorSpec.spec
  KDraft2Spec.spec
  IDraft1Spec.spec
  Fold0838Spec.spec
  Fold0839Spec.spec
  PipelinedAuthSpec.spec
  Draft5P4Spec.spec
  Draft6Spec.spec
  FoldFSpec.spec
  FoldGSpec.spec
  AlignM1Spec.spec
  K07fSpec.spec
  K07iSpec.spec
  M1NSpec.spec
  RoundESpec.spec
  K08lSpec.spec
  Repin0813Spec.spec
  Repin0815Spec.spec
