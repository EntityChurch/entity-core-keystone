/-
  Pure verdict-core selftest (S3). Validates that the SEGMENT-model §5.4 matcher
  and the §5.6 attenuation logic are faithful to the spec/cohort semantics BEFORE
  the running shell or the Track-B proofs depend on them. Not a conformance gate
  (that is validate-peer); a fast faithfulness check on the highest-risk novel
  representation (matchesSeg) + the attenuation frames.
-/
import EntityCore.Capability
import EntityCore.Wire
import EntityCore.Peer
import EntityCore.Transport
import Lean.Data.Json

open EntityCore (Value)
open EntityCore.Capability
open EntityCore.Model
open EntityCore.Session (SessionIO)

-- ── -K DRAFT 2 FIXTURE: THE TEST IS AN OFF-PROTOCOL SIGNER ─────────────────────────────
-- Root trust now requires the issuer's record of the root (K2). Hundreds of rows below
-- construct roots with a peer's OWN key outside any operation of the peer (`mintTokenAt`,
-- `signAs`) and present them: that is §3.2's *"root signed outside any operation of the
-- peer's own"* road, *"recorded by the act that signs it"*. The act here is the test, so the
-- test records what it signs: every peer it creates is registered (`tCreate`), and every
-- envelope it SENDS through the shared helpers (`tDispatch`, `cWrite`) first records each
-- carried root a registered peer's key signed (`tRecord`). This changes no row's question.
-- The -K rows (`kdCases`) deliberately bypass the hook (raw `EntityCore.Peer.dispatch`), so
-- an unrecorded root is measured as unrecorded there.

initialize tPeers : IO.Ref (List EntityCore.Peer.Peer) ← IO.mkRef []

/-- `EntityCore.Peer.create`, registered for `tRecord`. -/
def tCreate (openGrants conformance : Bool) (seed : Option ByteArray := none) : IO EntityCore.Peer.Peer := do
  let p ← EntityCore.Peer.create openGrants conformance seed
  tPeers.modify (p :: ·)
  pure p

/-- The off-protocol signer's record (-K §3.2): for every ROOT capability carried in `env`
whose granter (or a multi-sig signer) is a registered peer's identity AND whose signature by
that peer verifies in `env`, bind that peer's issuance record. -/
def tRecord (env : Envelope) : IO Unit := do
  for p in ← tPeers.get do
    for (_, tok) in env.included do
      if tok.typ == "system/capability/token" && (bytesField tok "parent").isNone then
        let granters : List ByteArray := match field tok "granter" with
          | some (.bytes g) => [g]
          | some g@(.map _) => match mapGet g "signers" with
            | some (.array xs) => xs.filterMap (fun x => match x with | .bytes b => some b | _ => none)
            | _ => []
          | _ => []
        let me := p.identity.identityHash
        if granters.any (baEq · me)
            && EntityCore.Peer.signatureVerifies env tok.hash me p.identity.peerEntity then
          EntityCore.Store.bind p.store (EntityCore.Peer.issuanceRecordPath p.localPeer tok.hash) tok

/-- `EntityCore.Peer.dispatch` behind the fixture's record (`tRecord`). -/
def tDispatch (peer : EntityCore.Peer.Peer) (conn : EntityCore.Peer.Conn) (env : Envelope) :
    IO (Option Envelope) := do
  tRecord env
  EntityCore.Peer.dispatch peer conn env

-- Carries `handlers`/`operations` `*` (Q-R R2, 2026-10-03): both are REQUIRED (§3.6), and
-- a grant missing one is unreadable and attenuates nothing. These rows are about
-- `resources`; with `resources` alone the attenuation row was a grant the text refuses.
def mkGrant (resIncl : List String) (resExcl : List String) : Value :=
  .map [(.text "handlers", .map [(.text "include", .array [.text "*"])]),
        (.text "operations", .map [(.text "include", .array [.text "*"])]),
        (.text "resources",
         .map [(.text "include", .array (resIncl.map (.text ·))),
               (.text "exclude", .array (resExcl.map (.text ·)))])]

/-- A token entity carrying one grant. -/
-- A real `system/capability/token` (it read `system/capability`, a type nothing mints;
-- it passed only while check_path_permission ignored the authority's type — R-n).
def tokenWith (grantVals : List Value) : Entity :=
  make "system/capability/token" (.map [(.text "grants", .array grantVals)])

/-- The test EXECUTE builder: an authored EXECUTE names its `audience` (§3.2, 0.8.3.26),
here the peer an absolute `uri` names (`aud` overrides; a relative `uri` names none). -/
def tExec (requestId uri operation : String) (params : Entity) (author : ByteArray)
    (capability : Option ByteArray) (resource : Option Value := none) (aud : Option String := none) : Entity :=
  let derived := match uri.splitOn "/" with
    | "" :: p :: _ => if p.isEmpty then none else some p
    | _ => none
  EntityCore.Wire.makeExecute requestId uri operation params author capability resource (aud.orElse (fun _ => derived))

def cases : List (String × Bool × Bool) := [
  -- (name, got, expect)
  -- ── §5.4 matchesSeg over canonical segments ──
  ("trailing /* matches deeper path",
    matchesSeg (canonSegs "alice" "/alice/system/peer") (canonSegs "alice" "/alice/system/*"), true),
  ("trailing /* needs >=1 more segment",
    matchesSeg (canonSegs "alice" "/alice/system") (canonSegs "alice" "/alice/system/*"), false),
  ("leading /*/ matches one peer segment",
    matchesSeg (canonSegs "alice" "/bob/foo") (canonSegs "alice" "/*/foo"), true),
  ("leading /*/ rejects wrong tail",
    matchesSeg (canonSegs "alice" "/bob/foo") (canonSegs "alice" "/*/bar"), false),
  ("exact literal match",
    matchesSeg (canonSegs "alice" "/alice/x/y") (canonSegs "alice" "/alice/x/y"), true),
  ("literal mismatch",
    matchesSeg (canonSegs "alice" "/alice/x/y") (canonSegs "alice" "/alice/x/z"), false),
  ("bare * canonicalizes to frame namespace (covers under frame)",
    matchesSeg (canonSegs "alice" "/alice/anything/deep") (canonSegs "alice" "*"), true),
  ("bare * under frame does NOT cover a foreign peer",
    matchesSeg (canonSegs "alice" "/bob/x") (canonSegs "alice" "*"), false),
  -- ── K2 (formalization K-4a, 2026-11-27): §5.4 has NO interior wildcard ──
  -- `/*/` is a peer wildcard only as the canonical pattern's FIRST segment; the recursion's
  -- remainder has no leading `/`, so any other `*` segment is literal unless it is the whole
  -- final segment (subtree). PLANTED (2026-11-27, one at a time, then restored):
  --   the every-position `*` arm restored in `matchesLit` -> K2-1, K2-3, K2-16 (3 fail);
  --   `afterPeerSegs [_] => []` (the old empty LIST) -> K2-23 (1 fail);
  --   `patternsOverlapTail` back on `matchesSeg` -> K2-24 (1 fail).
  -- K2-20/21/22 do not discriminate the matcher (both operands are patterns, so they reach
  -- the prefix comparison); they pin the overlap answers the corrected matcher implies.
  ("K2-1 interior * is literal: /P/*/x does NOT match /P/q/x",
    matchesSeg (canonSegs "alice" "/P/q/x") (canonSegs "alice" "/P/*/x"), false),
  ("K2-2 interior * is literal: /P/*/x DOES match the literal path /P/*/x",
    matchesSeg (canonSegs "alice" "/P/*/x") (canonSegs "alice" "/P/*/x"), true),
  ("K2-3 /*/*/x vs /Q/q/x: the second * is literal -> false",
    matchesSeg (canonSegs "alice" "/Q/q/x") (canonSegs "alice" "/*/*/x"), false),
  ("K2-4 /*/*/x vs /Q/*/x: the literal * matches itself -> true",
    matchesSeg (canonSegs "alice" "/Q/*/x") (canonSegs "alice" "/*/*/x"), true),
  ("K2-5 /*/* vs /Q/anything: remainder * is match-all -> true",
    matchesSeg (canonSegs "alice" "/Q/anything") (canonSegs "alice" "/*/*"), true),
  ("K2-6 /*/* vs /Q/a/b/c (deep) -> true",
    matchesSeg (canonSegs "alice" "/Q/a/b/c") (canonSegs "alice" "/*/*"), true),
  ("K2-7 /*/* vs /Q (no segment after the peer) -> false",
    matchesSeg (canonSegs "alice" "/Q") (canonSegs "alice" "/*/*"), false),
  ("K2-8 /*/a/* subtree: /Q/a/b -> true",
    matchesSeg (canonSegs "alice" "/Q/a/b") (canonSegs "alice" "/*/a/*"), true),
  ("K2-9 /*/a/* subtree: /Q/b/c -> false",
    matchesSeg (canonSegs "alice" "/Q/b/c") (canonSegs "alice" "/*/a/*"), false),
  ("K2-10 /*/a/* subtree: /Q/a (prefix a/ not a prefix of a) -> false",
    matchesSeg (canonSegs "alice" "/Q/a") (canonSegs "alice" "/*/a/*"), false),
  ("K2-11 /P/a/* vs /P/a/ (listing marker: prefix /P/a/ holds) -> true",
    matchesSeg (canonSegs "alice" "/P/a/") (canonSegs "alice" "/P/a/*"), true),
  ("K2-12 /P/a/* vs /P/a -> false",
    matchesSeg (canonSegs "alice" "/P/a") (canonSegs "alice" "/P/a/*"), false),
  ("K2-13 /* matches a one-segment path (prefix /) -> true",
    matchesSeg (canonSegs "alice" "/Q") (canonSegs "alice" "/*"), true),
  ("K2-14 exact /P/x/y vs /P/x/y -> true",
    matchesSeg (canonSegs "alice" "/P/x/y") (canonSegs "alice" "/P/x/y"), true),
  ("K2-15 exact /P/x vs /P/x/y -> false",
    matchesSeg (canonSegs "alice" "/P/x") (canonSegs "alice" "/P/x/y"), false),
  ("K2-16 /P/*/* is the subtree of the literal /P/*/: /P/q/y -> false",
    matchesSeg (canonSegs "alice" "/P/q/y") (canonSegs "alice" "/P/*/*"), false),
  ("K2-17 /P/*/* is the subtree of the literal /P/*/: /P/*/y -> true",
    matchesSeg (canonSegs "alice" "/P/*/y") (canonSegs "alice" "/P/*/*"), true),
  ("K2-18 never-match path vs /*/* -> false",
    matchesSegNM (canonSegs "alice" "*/x") (canonSegs "alice" "/*/*"), false),
  ("K2-19 a path vs a never-match pattern -> false",
    matchesSegNM (canonSegs "alice" "/P/x") (canonSegs "alice" "../x"), false),
  ("K2-20 overlap /P/*/x vs /P/q/* -> disjoint (interior * literal)",
    patternsOverlapSegs (canonSegs "alice" "/P/*/x") (canonSegs "alice" "/P/q/*"), false),
  ("K2-21 overlap /*/*/x vs /Q/q/* -> disjoint (after the peer, * is literal)",
    patternsOverlapSegs (canonSegs "alice" "/*/*/x") (canonSegs "alice" "/Q/q/*"), false),
  ("K2-22 overlap /*/*/x vs /Q/*/* -> overlap (the literal path /Q/*/x)",
    patternsOverlapSegs (canonSegs "alice" "/*/*/x") (canonSegs "alice" "/Q/*/*"), true),
  ("K2-23 overlap /ab* vs /*/* -> true (after_peer gives \"\", and matches_pattern(\"\", \"*\"))",
    patternsOverlapSegs (canonSegs "alice" "/ab*") (canonSegs "alice" "/*/*"), true),
  ("K2-24 overlap /*/q/x vs /Q/*/x -> disjoint (after the peer, q/x vs the literal */x)",
    patternsOverlapSegs (canonSegs "alice" "/*/q/x") (canonSegs "alice" "/Q/*/x"), false),
  -- ── §5.6 scopeSubset same-frame ──
  ("subset: child ⊆ parent (same frame)",
    scopeSubset .path "alice" "alice" ⟨["/alice/a/b"], []⟩ ⟨["/alice/a/*"], []⟩, true),
  ("not subset: child broadens parent",
    scopeSubset .path "alice" "alice" ⟨["/alice/a/*"], []⟩ ⟨["/alice/a/b"], []⟩, false),
  -- ── §PR-8 / §5.5a granter-frame discipline (the V2(a) class) ──
  -- A foreign-granted bare "*" must canonicalize to the GRANTER's namespace, so it
  -- does NOT subset a parent bare "*" framed on a DIFFERENT granter. Same pattern
  -- text, different frames ⇒ not a subset (this is the v7.73 fix in pure form).
  ("granter-frame: bare * across different frames is NOT a subset",
    scopeSubset .path "bob" "alice" ⟨["*"], []⟩ ⟨["*"], []⟩, false),
  ("granter-frame: bare * within the SAME frame IS a subset",
    scopeSubset .path "alice" "alice" ⟨["*"], []⟩ ⟨["*"], []⟩, true),
  -- ── §5.6 isAttenuated through full grant entities ──
  ("attenuated: narrower child resource grant",
    isAttenuated "alice" "alice" "alice"
      (tokenWith [mkGrant ["/alice/docs/a"] []]) (tokenWith [mkGrant ["/alice/docs/*"] []]), true),
  ("not attenuated: child broader than parent",
    isAttenuated "alice" "alice" "alice"
      (tokenWith [mkGrant ["/alice/docs/*"] []]) (tokenWith [mkGrant ["/alice/docs/a"] []]), false)
]

-- ── §3.6 M3 multi-signature K-of-N — ACCEPT path (the oracle's blind spot) ──
-- The validate-peer `multisig` category is 100% rejection tests (malformed quorum
-- → 403), which a fail-closed peer passes WITHOUT genuine k-of-n. This exercises
-- the direction the oracle cannot: a real 2-of-3 root MUST be ALLOWed, and each
-- M3/M4/M6 invariant flip MUST deny. Pure layer — no crypto, the resolved signer
-- booleans (isLocal/signed) stand in for the shell's resolution.

/-- A root-only multi-sig link: no parent edge, grantee resolvable, no temporal
bounds, single-sig validity irrelevant (quorum lives in `rootAuthority`). -/
def msRootLink : ResolvedLink :=
  { entity := make "system/capability/token" (.map [(.text "grants", .array [])]),
    granterPeer := some "alice", sigValid := false, granteeResolvable := true,
    isMultiSig := true }

/-- A normal single-sig root link (sig valid, grantee resolvable, no temporal). -/
def ssRootLink : ResolvedLink :=
  { entity := make "system/capability/token" (.map [(.text "grants", .array [])]),
    granterPeer := some "alice", sigValid := true, granteeResolvable := true,
    isMultiSig := false }

def msChain (auth : RootAuthority) (link : ResolvedLink := msRootLink) : ResolvedChain :=
  { links := [link], rootAuthority := auth }

def sA : ResolvedSigner := { key := "a", isLocal := true,  signed := true  }
def sB : ResolvedSigner := { key := "b", isLocal := false, signed := true  }
def sC : ResolvedSigner := { key := "c", isLocal := false, signed := false }

-- ── §1.4 PD-2 fixtures ───────────────────────────────────────────────────────
-- A real 46-char Base58 peer_id, so `isPeerId` answers true and peerRelativeOf's
-- strip arm is actually exercised. A short name would make every case pass through
-- the NON-peer-id arm and the discrimination would never be tested.
def pd2Peer : String := String.mk (List.replicate 46 'z')

/-- The narrow scaffold grant GUIDE-CONFORMANCE §7a.1 requires of
`dispatch-outbound`: it is the NARROWNESS that lets the confused-deputy
discriminator fire at all. -/
def pd2HandlerGrant : Entity :=
  make "system/capability/token"
    (.map [(.text "grants", .array (EntityCore.Peer.ownGrantsFor "system/validate/dispatch-outbound"))])

/-- Two canonical (identity-form) Ed25519 peer-ids; only their form matters. -/
def pd2Alice : String := EntityCore.PeerId.formatPeerId 1 0 (ByteArray.mk (Array.replicate 32 0x0a))
def pd2Bob : String := EntityCore.PeerId.formatPeerId 1 0 (ByteArray.mk (Array.replicate 32 0x0b))

def pd2Resource : Value :=
  .map [(.text "targets", .array [.text "system/handler/system/validate/echo"])]

def msCases : List (String × Bool × Bool) := [
  -- valid 2-of-3 (local in quorum, 2 signed) → Allow
  ("multisig 2-of-3 valid quorum → Allow",
    verifyChain (msChain (.multi [sA, sB, sC] 2 true)) "alice" 0 == .allow, true),
  -- below threshold (only 1 signed) → Deny (M4)
  ("multisig 1-of-3 below threshold → Deny",
    verifyChain (msChain (.multi [sA, sC, {key:="d",isLocal:=false,signed:=false}] 2 true)) "alice" 0 == .allow, false),
  -- local peer not among signers → Deny (M6)
  ("multisig local-not-in-signers → Deny",
    verifyChain (msChain (.multi [sB, {key:="d",isLocal:=false,signed:=true}] 2 true)) "alice" 0 == .allow, false),
  -- threshold = 1 (M3 structure) → Deny even with valid sigs (precedence)
  ("multisig threshold=1 (M3) → Deny",
    verifyChain (msChain (.multi [sA, sB, sC] 1 true)) "alice" 0 == .allow, false),
  -- duplicate signer keys (M3 structure) → Deny
  ("multisig duplicate-keys (M3) → Deny",
    verifyChain (msChain (.multi [sA, {key:="a",isLocal:=false,signed:=true}] 2 true)) "alice" 0 == .allow, false),
  -- non-null parent (M3 root-only) → Deny
  ("multisig non-root parentNull=false (M3) → Deny",
    verifyChain (msChain (.multi [sA, sB] 2 false)) "alice" 0 == .allow, false),
  -- n = 1 (M3 real quorum n≥2) → Deny
  ("multisig n=1 (M3) → Deny",
    verifyChain (msChain (.multi [sA] 2 true)) "alice" 0 == .allow, false),
  -- a multi-sig link OFF the root denies (root-only): leaf is multi-sig, parent single
  ("multisig link off-root → Deny",
    verifyChain { links := [msRootLink, ssRootLink], rootAuthority := .single true } "alice" 0 == .allow, false),
  -- pure gate: multiSigRootOk true on the valid 2-of-3
  ("multiSigRootOk 2-of-3 = true", multiSigRootOk [sA, sB, sC] 2 true, true),
  ("multiSigRootOk threshold>n = false", multiSigRootOk [sA, sB] 3 true, false),
  -- single-sig strict superset: a normal single-sig root still verifies
  ("single-sig root (.single true) → Allow",
    verifyChain { links := [ssRootLink], rootAuthority := .single true } "alice" 0 == .allow, true),
  ("single-sig foreign root (.single false) → Deny",
    verifyChain { links := [ssRootLink], rootAuthority := .single false } "alice" 0 == .allow, false),

  -- ── §1.4 PD-2: a MULTI-SIGNATURE root never relaxes Dimension 4 ────────────
  -- THE ONE RULE THE WIRE CANNOT MEASURE. The oracle's
  -- dispatch_outbound_multisig_root_refused check is GREEN on a peer that has never
  -- implemented this clause: its K-of-2 root is co-signed by the target and a third
  -- party and NOT by the local peer, so §5.5's M6 refuses it FIRST, for a reason
  -- that has nothing to do with §1.4. The discriminating input is a quorum the LOCAL
  -- PEER IS A MEMBER OF, minted at the target, and nothing on the wire drives it.
  --
  -- The ANTECEDENT is the load-bearing case: it pins that the very same quorum DOES
  -- verify in the local frame, so the refusal below is attributable to §1.4 and not
  -- to a fixture M6 was rejecting anyway. Without it the control is INERT -- which is
  -- how the first `go` version shipped, and only planting caught it.
  ("PD-2 ANTECEDENT: the quorum verifies in the LOCAL frame",
    verifyChainRootedAt (msChain (.multi [sA, sB, sC] 2 true)) "alice" 0 (frameIsLocal := true) == .allow, true),
  ("PD-2 the same quorum in a FOREIGN frame is REFUSED (E3/F66)",
    verifyChainRootedAt (msChain (.multi [sA, sB, sC] 2 true)) "alice" 0 (frameIsLocal := false) == .allow, false),
  -- CONTRAST: a SINGLE-signature root is unaffected by the frame flag -- the shell
  -- expresses foreign rooting by resolving `.single` against the ROOT peer. The
  -- granter FORM is the only variable against the case above, which is what says the
  -- refusal is about the quorum and not about foreign rooting generally.
  ("PD-2 CONTRAST: a single-sig root in a foreign frame is NOT refused by this guard",
    verifyChainRootedAt { links := [ssRootLink], rootAuthority := .single true } "alice" 0
      (frameIsLocal := false) == .allow, true),

  -- ── §1.4 PD-2: one gate and one exemption (§6.8 confused-deputy) ───────────
  -- `alice`/`bob` are canonical Ed25519 peer-ids: since 0.8.3.21 a target that is not
  -- a peer-id satisfies no grant, so a bare name would make COMPOSE deny for the wrong
  -- reason.
  ("PD-2 COMPOSE: credential + a handler grant that covers -> allow",
    checkOutboundSubDispatch pd2Alice pd2Bob "system/validate/echo" "echo"
      pd2HandlerGrant pd2Resource (some { incl := [pd2Bob], excl := [] }), true),
  -- The ONLY input that separates the two readings: both obvious vectors agree under
  -- either one (sources agree -> allow, no source -> refuse).
  ("PD-2 BYPASS: the SAME relaxation, an op the grant does NOT cover -> refuse",
    checkOutboundSubDispatch pd2Alice pd2Bob "system/validate/echo" "put"
      pd2HandlerGrant pd2Resource (some { incl := [pd2Bob], excl := [] }), false),
  ("PD-2 AMBIENT: no relaxation, foreign target, grant names no peers -> refuse",
    checkOutboundSubDispatch pd2Alice pd2Bob "system/validate/echo" "echo"
      pd2HandlerGrant pd2Resource none, false),

  -- §1.4's three spellings onto the one form a grant can match.
  ("PD-2 peerRelativeOf: peer-relative passes through",
    peerRelativeOf "system/validate/echo" == "system/validate/echo", true),
  ("PD-2 peerRelativeOf: absolute loses the peer segment",
    peerRelativeOf ("/" ++ pd2Peer ++ "/system/validate/echo") == "system/validate/echo", true),
  ("PD-2 peerRelativeOf: schemed loses scheme and peer segment",
    peerRelativeOf ("entity://" ++ pd2Peer ++ "/system/validate/echo") == "system/validate/echo", true),
  -- The standing smalltalk/forth defect: an unconditional strip turns
  -- system/protocol/connect into protocol/connect and every self-minted grant becomes
  -- unusable while the handshake stays green.
  ("PD-2 peerRelativeOf: a NON-peer-id first segment is NOT stripped",
    peerRelativeOf "/system/protocol/connect" == "system/protocol/connect", true),
  ("PD-2 grantPathFor tolerates an ABSOLUTE pattern without doubling the peer",
    grantPathFor pd2Peer ("/" ++ pd2Peer ++ "/system/validate/echo")
      == grantPathFor pd2Peer "system/validate/echo", true)
]

-- ── §5 scope algebra + §4.11 pre-admission (0.8.2.24 / 0.8.2.25) ─────────────
-- The rules landed for spec 0.8.2.25, in the direction the conformance oracle
-- cannot reach: the §6.3 path check and the §3.3 effective-targets ladder moved
-- this peer from violating three landed MUSTs to conformant WITHOUT MOVING A SINGLE
-- SEVERITY in the pinned check set, so these cases are the only thing standing
-- between the code and a silent regression.
--
-- Each predicate group carries at least one ACCEPT case and one DENY case PER
-- DIMENSION. The accept case is what validates the FIXTURE — a predicate built over
-- a mis-shaped grant denies everything, and a deny-only group is then
-- indistinguishable from one asserting `false == false`.

/-- A stand-in local peer_id. Only its SHAPE matters; nothing derives a key. -/
def lp : String := "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg"

def scopeV (incl excl : List String) : Value :=
  .map [(.text "include", .array (incl.map (.text ·))),
        (.text "exclude", .array (excl.map (.text ·)))]

/-- A one-grant token over the three dimensions §6.3 consults. -/
def tok (h r o : Value) : Entity :=
  make "system/capability/token"
    (.map [(.text "grants", .array [.map [(.text "handlers", h), (.text "resources", r),
                                          (.text "operations", o)]])])

/-- The grant the §6.3 cases narrow from: `system/tree` may `get` under
`system/type/*`, and nothing else. -/
def narrowTok : Entity :=
  tok (scopeV ["system/tree"] []) (scopeV ["system/type/*"] []) (scopeV ["get"] [])

/-- An EXECUTE carrying a `resource` map verbatim. -/
def execRes (r : Value) : Entity :=
  make "system/protocol/execute"
    (.map [(.text "operation", .text "get"), (.text "uri", .text "system/tree"),
           (.text "resource", r)])

def targetsV (ts : List String) : Value :=
  .map [(.text "targets", .array (ts.map (.text ·)))]

def targetsExclV (ts xs : List String) : Value :=
  .map [(.text "targets", .array (ts.map (.text ·))),
        (.text "exclude", .array (xs.map (.text ·)))]

/-- A well-formed envelope `Value` whose single `included` entry is filed under
`key`. The entry's own content_hash is the control; anything else is the §5.2a
forgery. -/
def envWithKey (key : Value) : Value :=
  let root := make "primitive/any" (.map [])
  let e := make "primitive/any" (.map [(.text "x", .uint 1)])
  .map [(.text "root", toCbor root), (.text "included", .map [(key, toCbor e)])]

def includedEntityHash : ByteArray := (make "primitive/any" (.map [(.text "x", .uint 1)])).hash

/-- The (status, code) a decode refusal reaches the wire as. -/
def decodeAnswer (v : Value) : Nat × String :=
  match envelopeOfCborE v with
  | .ok _ => (200, "decoded")
  | .error .hashMismatch => EntityCore.Wire.preAdmissionRefusal .hashMismatch
  | .error .malformed => EntityCore.Wire.preAdmissionRefusal .malformed
  | .error .unsupportedHashFormat => EntityCore.Wire.preAdmissionRefusal .unsupportedHashFormat

def scopeCases : List (String × Bool × Bool) := [
  -- ── §5.2 effective targets (0.8.2.20/.21, N11) ──
  ("effectiveTargets ACCEPT: a survivor comes back in the caller's OWN spelling",
    effectiveTargets lp (execRes (targetsV ["system/type/qA"])) == (["system/type/qA"], true), true),
  ("effectiveTargets DENY: the caller's own exclude removes a target first",
    effectiveTargets lp (execRes (targetsExclV ["system/type/qA", "system/type/qB"] ["system/type/qB"]))
      == (["system/type/qA"], true), true),
  -- N11's non-lossy projection [MUST]: collapsing `[qA] exclude [qA]` to `[]` would
  -- delete the two-empties discriminator before any handler could read it.
  ("effectiveTargets TWO EMPTIES: absent resource is ([], false)",
    effectiveTargets lp (make "system/protocol/execute" (.map [(.text "operation", .text "get")]))
      == (([] : List String), false), true),
  ("effectiveTargets TWO EMPTIES: self-excluded resource is ([], true)",
    effectiveTargets lp (execRes (targetsExclV ["system/type/qA"] ["system/type/qA"]))
      == (([] : List String), true), true),
  -- Reading a non-array `targets` as ABSENT answers it with the absent case, which
  -- for `get` is the whole root listing — WIDER than the request, the answer §3.3
  -- forbids.
  ("effectiveTargets: a non-array `targets` is PRESENT-and-empty, never absent",
    effectiveTargets lp (execRes (.map [(.text "targets", .text "not-an-array")]))
      == (([] : List String), true), true),
  -- SUPERSEDED IN PLACE (0.8.3.29 F156): this row asserted the caller arm was fail-OPEN on an
  -- unmatchable exclude ("the target SURVIVES"). §5.4's table now rules effective_targets as a
  -- fifth consumer: an unmatchable caller exclude covers EVERY target, so the set is empty.
  -- The K33 F156 rows (k33Cases) carry the plant and the paired admitted input.
  ("effectiveTargets: an unmatchable caller exclude covers every target -> ([], true) (F156)",
    effectiveTargets lp (execRes (targetsExclV ["system/type/qA"] ["../nope"]))
      == (([] : List String), true), true),

  -- ── §6.3 check_path_permission ──
  -- THE FIXTURE-VALIDATING CASE. Without it the denies below would all pass against
  -- a token whose grants parsed EMPTY, which denies everything.
  ("checkPathPermission ACCEPT: a path inside every dimension is authorized",
    checkPathPermission lp "get" ("system/type/qA") narrowTok "system/tree", true),
  ("checkPathPermission DENY (resources): a path outside the resource scope",
    checkPathPermission lp "get" ("system/other/qA") narrowTok "system/tree", false),
  ("checkPathPermission DENY (operations): an operation the grant does not name",
    checkPathPermission lp "put" ("system/type/qA") narrowTok "system/tree", false),
  ("checkPathPermission DENY (handlers): a handler the grant does not name",
    checkPathPermission lp "get" ("system/type/qA") narrowTok "system/other", false),
  -- §5.2's note: an empty `resources.include` is a legal grant shape (a handler that
  -- touches no tree paths) and denies every path — `any` over `[]` is false.
  ("checkPathPermission DENY: an empty resources.include denies every path",
    checkPathPermission lp "get" ("system/type/qA")
      (tok (scopeV ["*"] []) (scopeV [] []) (scopeV ["*"] [])) "system/tree", false),
  ("checkPathPermission DENY: a malformed path is the sentinel and matches no grant",
    checkPathPermission lp "get" "../escape"
      (tok (scopeV ["*"] []) (scopeV ["*"] []) (scopeV ["*"] [])) "system/tree", false),
  ("checkPathPermission DENY: a grant exclude covering the subject denies it",
    checkPathPermission lp "get" ("system/type/qB")
      (tok (scopeV ["system/tree"] []) (scopeV ["system/type/*"] ["system/type/qB"])
           (scopeV ["get"] [])) "system/tree", false),

  -- ── RULE B: the §5.4 sentinel reaches PATH-SCOPE only (0.8.2.24, N2/N3) ──
  ("sentinel PATH-SCOPE: an unmatchable resources exclude denies the dimension",
    checkPathPermission lp "get" ("system/type/qA")
      (tok (scopeV ["system/tree"] []) (scopeV ["system/type/*"] ["../nope"])
           (scopeV ["get"] [])) "system/tree", false),
  -- THE 0.8.2.24 REGRESSION THIS GUARDS. `*/apply` is an ordinary namespaced
  -- operation name and a literal matching nothing under the id-scope grammar. Asked
  -- outside the type dispatch it was run through the §5.4 path transforms purely to
  -- classify it, canonicalized to the sentinel, and DENIED EVERY OPERATION —
  -- over-denial, invisible on any well-formed grant. §5.4: "It does NOT reach
  -- `operations` or `peers` [MUST]".
  ("sentinel ID-SCOPE: an operations exclude of `*/apply` does NOT deny",
    checkPathPermission lp "get" ("system/type/qA")
      (tok (scopeV ["system/tree"] []) (scopeV ["system/type/*"] [])
           (scopeV ["get"] ["*/apply"])) "system/tree", true),
  -- The companion: scoping the sentinel OFF the id dimension must not make id
  -- excludes inert. Without this, "does not deny" and "is never read" are the same
  -- observation.
  ("sentinel ID-SCOPE: the exclude still EXCLUDES what it literally names",
    checkPathPermission lp "get" ("system/type/qA")
      (tok (scopeV ["system/tree"] []) (scopeV ["system/type/*"] [])
           (scopeV ["*"] ["get"])) "system/tree", false),

  -- ── RULE E: scopeSubset is TYPED by scope kind (F50, 0.8.2.16) ──
  -- entity-core-formalization's differential on this very peer: 2 of 64 include
  -- pairs and 2 of 64 exclude pairs diverged, FAIL-CLOSED, with a 16-pair control
  -- alphabet reporting ZERO — which is why every hand-tried example missed it.
  ("scopeSubset ID: child include `/tree/get` IS covered by parent `*`",
    scopeSubset .id lp lp ⟨["/tree/get"], []⟩ ⟨["*"], []⟩, true),
  ("scopeSubset ID: child include `*/apply` IS covered by parent `*`",
    scopeSubset .id lp lp ⟨["*/apply"], []⟩ ⟨["*"], []⟩, true),
  -- The two accepts above would also pass against a `scopeSubset` that answered
  -- true unconditionally. This is the case that says it is still a subset check.
  ("scopeSubset ID still ATTENUATES: an operation outside a narrow parent is refused",
    scopeSubset .id lp lp ⟨["put"], []⟩ ⟨["get"], []⟩, false),
  ("scopeSubset PATH is unchanged: the same pair under the path matcher is NOT covered",
    scopeSubset .path lp lp ⟨["/tree/get"], []⟩ ⟨["*"], []⟩, false),

  -- ── RULE F: the sentinel guard sits on the ATTENUATION path too (K-6) ──
  -- `scopeSubset` called the RAW `matchesSeg` in both arms while `covered` called
  -- the guarded wrapper, so §5.4's "never matches in EITHER operand" was bypassed
  -- here, in the PERMISSIVE direction. The witness is the sentinel against ITSELF:
  -- raw `matchesSeg` answers true by the literal-equality arm, which made an
  -- unmatchable parent exclude look inherited by an unmatchable child exclude.
  ("RULE F: an unmatchable include is NOT a subset of itself (matchesSegNM, not matchesSeg)",
    scopeSubset .path "alice" "alice" ⟨["../nope"], []⟩ ⟨["../nope"], []⟩, false),
  ("RULE F: an unmatchable parent exclude is NOT inherited by an unmatchable child exclude",
    scopeSubset .path "alice" "alice" ⟨[], ["../nope"]⟩ ⟨[], ["../nope"]⟩, false),
  -- The control: an ordinary pattern IS a subset of itself, so the two rows above
  -- measure the sentinel rather than a broken subset check.
  ("RULE F control: an ordinary pattern IS still a subset of itself",
    scopeSubset .path "alice" "alice" ⟨["/alice/a/b"], ["/alice/a/c"]⟩ ⟨["/alice/a/b"], ["/alice/a/c"]⟩, true),

  -- ── RULE C / §4.11: the code belongs to the CAUSE (§5.2a, 0.8.2.24 N4/N5) ──
  -- "A peer that refuses at the decode boundary MUST answer 400 hash_mismatch
  -- [MUST] ... 400 non_canonical_ecf is NOT conformant here." The entry's encoding
  -- is CANONICAL; what is false is the claim the key makes.
  -- (K-29-1, DRAFT 7 width rule: the key is a WELL-FORMED 0x00 hash of another entity. It
  -- was arbitrary text bytes, which now read as an unsupported format code, 0x6e.)
  ("decode: a mis-keyed `included` entry answers 400 hash_mismatch",
    decodeAnswer (envWithKey (.bytes (make "primitive/any" (.map [(.text "x", .uint 2)])).hash)) == (400, "hash_mismatch"), true),
  -- THE FIXTURE CONTROL: without it the row above would pass against an envelope
  -- builder producing garbage, which fails to decode for unrelated reasons.
  ("decode control: a correctly-keyed `included` entry still decodes",
    decodeAnswer (envWithKey (.bytes includedEntityHash)) == (200, "decoded"), true),
  -- §4.11's table: "the frame obligation belongs to the class; the CODE belongs to
  -- the cause [MUST]".
  ("§4.11 table: oversize is 413 payload_too_large",
    EntityCore.Wire.preAdmissionRefusal .frameTooLarge == (413, "payload_too_large"), true),
  ("§4.11 table: a truncated frame is 400 invalid_request",
    EntityCore.Wire.preAdmissionRefusal .frameTruncated == (400, "invalid_request"), true),
  -- §4.11's non-canonical row is a CLASS (0.8.2.27; every position 0.8.3.23) — the tag
  -- is one member of it (R-x pins the members on the wire).
  ("§4.11 table: a non-canonical ECF frame is 400 non_canonical_ecf",
    EntityCore.Wire.preAdmissionRefusal .nonCanonical == (400, "non_canonical_ecf"), true),
  ("§4.11 table: resolution integrity is 400 hash_mismatch",
    EntityCore.Wire.preAdmissionRefusal .hashMismatch == (400, "hash_mismatch"), true)
]

-- ── §3.3 ladder + §4.11 non-EXECUTE root, driven against a REAL peer ─────────
-- These are IO because the ladder's ORDER is only observable through the handler:
-- every arm below answers 200 or a DIFFERENT 400 if the handler reads
-- `resource.targets` directly, or resolves the resource before the operation.
--
-- They run with `callerCap := none` — the bootstrap/internal context, where §6.3's
-- path check is correctly inert — so they measure the LADDER and not the path
-- check. The path check's wire behaviour is measured by `tools/arc-probe`, which
-- mints the narrow capability a seed policy cannot produce.

/-- (status, code) of an Outcome, so an assertion can name the code. Several arms
below differ ONLY in the code, and a status-only assertion cannot tell
`path_required` from `ambiguous_resource` — the exact inversion 0.8.2.20 forbids. -/
def outcomeAnswer (o : EntityCore.Peer.Outcome) : Nat × String :=
  (o.status, (textField o.result "code").getD "")

def treeExec (op : String) (resource : Option Value) : Entity :=
  make "system/protocol/execute"
    (.map ([(.text "operation", .text op), (.text "uri", .text "system/tree")]
           ++ (match resource with | some r => [(.text "resource", r)] | none => [])))

def ioCases (peer : EntityCore.Peer.Peer) : IO (List (String × Bool × Bool)) := do
  let ctx (op : String) (r : Option Value) : EntityCore.Peer.DispatchCtx :=
    { exec := treeExec op r, callerCap := none, pattern := "system/tree" }
  -- RESOLVE THE OPERATION FIRST. A peer that validates the resource first answers a
  -- RESOURCE fault for every unknown operation; the arm with a resource present
  -- always answered 501, which is what hides it.
  let bogusNoRes ← EntityCore.Peer.treeHandler peer (ctx "bogusop" none)
  let bogusRes ← EntityCore.Peer.treeHandler peer (ctx "bogusop" (some (targetsV ["system/type/primitive/any"])))
  -- The SELF-EXCLUDED get: resource PRESENT, every target carved out by the caller's
  -- own exclude. EXTENSION-TREE §2.2a makes `get` resource-OPTIONAL and BROAD-RESULT,
  -- so this is 400 path_required and NOT the absent case — serving the root listing
  -- here "answers a request for one excluded path with a listing of the tree".
  let selfExcl ← EntityCore.Peer.treeHandler peer
    (ctx "get" (some (targetsExclV ["system/type/primitive/any"] ["system/type/primitive/any"])))
  -- The ABSENT case stays the root listing, so the row above is a real
  -- discrimination rather than a blanket refusal.
  let absent ← EntityCore.Peer.treeHandler peer (ctx "get" none)
  let ambig ← EntityCore.Peer.treeHandler peer
    (ctx "get" (some (targetsV ["system/type/primitive/any", "system/type/primitive/text"])))
  let pattern ← EntityCore.Peer.treeHandler peer (ctx "get" (some (targetsV ["system/type/*"])))
  -- `put` is resource-REQUIRED (§2.2a), so BOTH empties collapse to path_required.
  -- This answered `ambiguous_resource` for a MISSING target, which 0.8.2.20 names as
  -- the exact inversion it forbids: the remedies differ — *supply a resource* is not
  -- *disambiguate your request* — and the code is what selects between them.
  let putNoRes ← EntityCore.Peer.treeHandler peer (ctx "put" none)
  let putSelfExcl ← EntityCore.Peer.treeHandler peer
    (ctx "put" (some (targetsExclV ["system/type/qA"] ["system/type/qA"])))
  -- §4.11 / N12-N17: a non-EXECUTE root gets a CODED FRAME. §6.5's "Other type?" arm
  -- as rewritten at 0.8.2.25: "400 invalid_request, coded frame; MAY then close. NOT
  -- a bare close." This peer did something weaker still — it returned `none`, the
  -- transport wrote NOTHING and kept the connection open, which is §4.11's SILENT
  -- DROP, "the weaker of the two precisely because nothing surfaces it".
  -- (on an ESTABLISHED session: before establishment any non-authenticate frame ends the
  -- session with no frame, §4.2 0.8.3.26 — the prestablishment rows drive that arm)
  let conn ← EntityCore.Peer.Conn.new
  conn.established.set true
  let otherRoot := make "system/protocol/some-other-thing" (.map [(.text "request_id", .text "r-1")])
  let nonExec ← tDispatch peer conn { root := otherRoot, included := [] }
  let nonExecAnswer : Nat × String := match nonExec with
    | none => (0, "SILENTLY DROPPED")
    | some env =>
      (((uintField env.root "status").getD 0).toNat,
       ((field env.root "result").bind ofCbor |>.bind (fun r => textField r "code")).getD "")
  let nonExecCorrelated : String := match nonExec with
    | none => ""
    | some env => (textField env.root "request_id").getD ""
  pure [
    ("tree: unknown op with NO resource is an OPERATION fault (501), not a resource one",
      outcomeAnswer bogusNoRes == (501, "unsupported_operation"), true),
    ("tree: unknown op WITH a resource is 501 (unchanged)",
      outcomeAnswer bogusRes == (501, "unsupported_operation"), true),
    ("tree get: self-excluded resource is 400 path_required, not the absent case",
      outcomeAnswer selfExcl == (400, "path_required"), true),
    ("tree get: absent resource is still the root listing (the two empties are distinct)",
      absent.status == 200 && absent.result.typ == "system/tree/listing", true),
    ("tree get: two effective targets is 400 ambiguous_resource",
      outcomeAnswer ambig == (400, "ambiguous_resource"), true),
    ("tree get: a §5.4 PATTERN target is 400 malformed_resource",
      outcomeAnswer pattern == (400, "malformed_resource"), true),
    ("tree put: absent resource is 400 path_required (NOT ambiguous_resource)",
      outcomeAnswer putNoRes == (400, "path_required"), true),
    ("tree put: self-excluded resource is 400 path_required (both empties collapse)",
      outcomeAnswer putSelfExcl == (400, "path_required"), true),
    ("§4.11: a non-EXECUTE root gets a coded 400 invalid_request, never silence",
      nonExecAnswer == (400, "invalid_request"), true),
    ("§4.11: that refusal is correlated by request_id where one is recoverable",
      nonExecCorrelated == "r-1", true)
  ]


-- ════════════════════════════════════════════════════════════════════════════
-- SWEEP-RECIPE-0.8.2.31-to-0.8.3.13. NO ORACLE CHECK SEES ANY OF THESE RULES: the
-- pinned and candidate oracles implement no 0.8.3.x rule, so the rows below ARE the
-- gate. Every row names the PLANT that must turn it red; a refusal row is paired
-- with an antecedent through the same call (C26).
-- ════════════════════════════════════════════════════════════════════════════

/-- Canonical ECF bytes of a value, for byte-exact comparisons (`Value` has no BEq). -/
def ecf (v : Value) : ByteArray := EntityCore.Codec.encode v

def localAbs (peer : EntityCore.Peer.Peer) (rel : String) : String := "/" ++ peer.localPeer ++ "/" ++ rel

/-- The `grants` array of a handler's own grant at `system/capability/grants/{pattern}`. -/
def ownGrantsAt (peer : EntityCore.Peer.Peer) (pattern : String) : IO (Option Value) := do
  match ← EntityCore.Store.getAt peer.store (grantPathFor peer.localPeer pattern) with
  | some g => pure (field g "grants")
  | none => pure none

/-- Register `app/...` through the real `register` with the given extra manifest pairs. -/
def registerDemo (peer : EntityCore.Peer.Peer) (pattern : String)
    (extra : List (Value × Value) := []) : IO Nat := do
  let manifest : Value := .map ([(.text "name", .text pattern), (.text "operations", .map [])] ++ extra)
  let req := make "system/handler/register-request" (.map [(.text "manifest", manifest)])
  let exec := tExec "rc" (localAbs peer "system/handler") "register" req
    peer.identity.identityHash none (some (targetsV ["system/handler/" ++ pattern]))
  let out ← EntityCore.Peer.registerOwnAct peer exec   -- F17: the explicit own act
  pure out.status

def gV (h r o : List String) : Value := EntityCore.Peer.grantV h r o

-- ── R-c: the serve bound (§6.3, 0.8.3.2) and §6.8's default self-grant (0.8.2.3) ──
-- Proposal §7 case (3), "reach never authorizes", needs check_caller_path and lands
-- with R-a. Case (4), standing authority: N/A — this peer has no continuation
-- extension, so there is no dispatch_capability to arm. Stated, not invented.
def rcCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  -- PLANT Rc4: treat an explicit empty `internal_scope` as absent.
  let s4 ← registerDemo peer "app/rc-empty" [(.text "internal_scope", .array [])]
  let g4 ← ownGrantsAt peer "app/rc-empty"
  -- PLANT Rc5: drop the `max_scope` arm of `serveBound` (or stop carrying it in register).
  let reach := gV ["system/tree"] ["app/rc/*"] ["get"]
  let s5 ← registerDemo peer "app/rc-reach" [(.text "internal_scope", .array []), (.text "max_scope", .array [reach])]
  let b5 ← EntityCore.Peer.serveBound peer "app/rc-reach"
  -- PLANT Rc6: answer "no ceiling" (`none`, or a wildcard) when max_scope is absent —
  -- the EXTENSION-TREE §8.5 reduction §6.8 names.
  let b6 ← EntityCore.Peer.serveBound peer "app/rc-empty"
  -- PLANT Rc7: answer a wildcard bound when the own grant is missing. (Re-pointed rev 14
  -- S-15: the tree now declares a max_scope, so its bound no longer falls to the own grant;
  -- system/capability declares none.)
  let peer7 ← tCreate (openGrants := false) (conformance := false)
  EntityCore.Store.unbind peer7.store (grantPathFor peer7.localPeer "system/capability")
  let b7 ← EntityCore.Peer.serveBound peer7 "system/capability"
  -- (Rev 14 S-15, 2026-10-12: the three default-self-grant rows are DELETED with the default
  -- — the bootstrap tree's grant, the default's shape, register's fallback to it. r14Cases
  -- X3/B1 assert what replaced them: declared built-in scopes, and `[]` for no declaration.)
  pure [
    -- RE-DERIVED 2026-12-07 (K-07f K9, our drift 3; §6.2 register: `no_grant_scope` with no
    -- `expression_path` on the peer's own register -> grant absent, writes 3 and 4 do not occur).
    -- BEFORE: "keeps it" — an EMPTY grant was written.
    ("R-c: the peer's own register with an EXPLICIT internal_scope [] (compiled) -> 200 and NO grant",
      s4 == 200 && g4.isNone, true),
    ("R-c (1): the serve bound is the declared max_scope, carried by register",
      s5 == 200 && (match b5 with | some l => baEq (ecf (.array l)) (ecf (.array [reach])) | none => false), true),
    ("R-c (2): with no max_scope the serve bound is the own grant (here: empty)",
      (match b6 with | some [] => true | _ => false), true),
    ("R-c: no own grant is NO bound (a refusal), never unbounded",
      b7.isNone, true)
  ]


-- ── R-a: row 1 is TWO authorities — check_caller_path (§6.3, 0.8.3.1/.2) ──────
-- Wire-invisible in the both-ALLOW case (proposal §3). The serve bound is narrowed by
-- narrowing the max_scope on the tree's own handler entity: the tree ships declaring
-- max_scope /*/* (rev 14 S-15; its own grant is empty), which covers every local path.

structure RaFix where
  peer : EntityCore.Peer.Peer
  cap : Entity

def newRA (callerOps : List String) (callerRes : List String) : IO RaFix := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  for path in ["app/a/x", "app/a/y", "app/c/x", "app/c/y"] do
    EntityCore.Store.bind peer.store (localAbs peer path) (make "primitive/any" (.map [(.text "v", .text path)]))
  pure { peer, cap := tokenWith [gV ["system/tree"] callerRes callerOps] }

def RaFix.declareTreeReach (f : RaFix) (res : List String) : IO Unit :=
  EntityCore.Store.bind f.peer.store (localAbs f.peer "system/tree") (make "system/handler"
    (.map [(.text "interface", .text "system/handler/system/tree"),
           (.text "max_scope", .array [gV ["system/tree"] res ["get", "put"]])]))

def RaFix.run (f : RaFix) (op : String) (resource : Value) (params : Option Entity := none) :
    IO EntityCore.Peer.Outcome :=
  let exec := make "system/protocol/execute"
    (.map ([(.text "operation", .text op), (.text "uri", .text "system/tree"), (.text "resource", resource)]
           ++ (match params with | some p => [(.text "params", toCbor p)] | none => [])))
  EntityCore.Peer.treeHandler f.peer { exec, callerCap := some f.cap, pattern := "system/tree" }

def RaFix.get (f : RaFix) (target : String) (excl : List String := []) : IO EntityCore.Peer.Outcome :=
  f.run "get" (if excl.isEmpty then targetsV [target] else targetsExclV [target] excl)

def RaFix.put (f : RaFix) (target : String) : IO EntityCore.Peer.Outcome :=
  let e := make "primitive/any" (.map [(.text "put", .text target)])
  f.run "put" (targetsV [target]) (some (make "system/tree/put-request" (.map [(.text "entity", toCbor e)])))

/-- The sorted entry names of a listing outcome; `none` when it is not a 200 listing. -/
def listed (o : EntityCore.Peer.Outcome) : Option (List String) :=
  if o.status != 200 || o.result.typ != "system/tree/listing" then none
  else match field o.result "entries" with
    | some (.map kvs) => some ((kvs.filterMap (fun kv => match kv.1 with | .text t => some t | _ => none)).toArray.qsort (· < ·)).toList
    | _ => none

def raCases : IO (List (String × Bool × Bool)) := do
  -- (1′) antecedent: caller covers P, the default bound covers P.
  let f1 ← newRA ["get"] ["app/a/*"]
  let o1a ← f1.get "app/a/x"
  -- (1) the ceiling binds. PLANT Ra1: return after the caller check in checkCallerPath.
  f1.declareTreeReach ["app/c/*"]
  let o1 ← f1.get "app/a/x"
  -- R-c case (3): reach never authorizes. PLANT Ra2: authorize on the bound alone.
  let f3 ← newRA ["get"] ["app/c/*"]
  f3.declareTreeReach ["app/a/*"]
  let o3 ← f3.get "app/a/x"
  -- The absolute-pattern hazard. PLANT Ra3: drop the prefix strip in serveBound.
  let b4 ← EntityCore.Peer.serveBound f1.peer (localAbs f1.peer "system/tree")
  -- (2) the listing filter takes both sets. PLANT Ra4: filter entries on the caller only.
  let f5 ← newRA ["get"] ["app/a/*"]
  let l5a := listed (← f5.get "app/a/")
  f5.declareTreeReach ["app/a/y"]
  let l5 := listed (← f5.get "app/a/")
  -- (3) the caller's own exclude binds the expansion. PLANT Ra5: delete the
  -- coveredByCallerExclude test in entryVisible.
  let f6 ← newRA ["get"] ["app/c/*"]
  let l6a := listed (← f6.get "app/c/")
  let l6 := listed (← f6.get "app/c/" ["app/c/x"])
  -- put is row 1 too. PLANT Ra6: put on the caller capability alone.
  let f7 ← newRA ["put"] ["app/a/*"]
  let o7a ← f7.put "app/a/x"
  f7.declareTreeReach ["app/c/*"]
  let o7 ← f7.put "app/a/y"
  pure [
    ("R-a (1′): caller AND serve bound both cover the path -> 200", o1a.status == 200, true),
    ("R-a (1): caller covers, serve bound (max_scope) does not -> 403 capability_denied",
      outcomeAnswer o1 == (403, "capability_denied"), true),
    ("R-a / R-c (3): serve bound covers, caller does not -> 403 (reach never authorizes)",
      outcomeAnswer o3 == (403, "capability_denied"), true),
    ("R-a: serveBound reads max_scope from an ABSOLUTE pattern",
      (match b4 with | some [g] => (parseGrant g).resources.incl == ["app/c/*"] | _ => false), true),
    ("R-a (2) antecedent: under the default bound both entries list",
      l5a == some ["x", "y"], true),
    ("R-a (2): the listing filters on caller AND serve bound",
      l5 == some ["y"], true),
    ("R-a (3) antecedent: with no exclude both entries list", l6a == some ["x", "y"], true),
    ("R-a (3): the request's own resource.exclude omits a listing entry",
      l6 == some ["y"], true),
    ("R-a put antecedent: caller and bound cover -> 200", o7a.status == 200, true),
    ("R-a put: caller covers, serve bound does not -> 403 capability_denied",
      outcomeAnswer o7 == (403, "capability_denied"), true)
  ]


-- ── R-d: the handler's own grant is validated at DISPATCH (§6.5/§6.8, 0.8.3.13) ──
-- Driven through the REAL `dispatch` with a signed EXECUTE and a capability the peer
-- minted, so the whole chain runs: resolution → check_permission → grant validation
-- → handler. No wire seam unbinds a grant: these rows are the gate. Row numbers
-- follow the recipe's table.

def clientSelf : EntityCore.Identity.Self :=
  EntityCore.Identity.ofSeed (ByteArray.mk (List.replicate 32 (0x62 : UInt8)).toArray)

-- ── in-process connect helpers (§4.6, §4.7; core 0.8.3.26) ─────────────────────
-- The session's binding `h` is computed by the key exchange; an in-process row stands one
-- in (`testH`) on the connection, which is all `authenticate` reads of the session.

/-- `base` with `set` overriding fields and `drop` removing them. -/
def rfFields (base set : List (String × Value)) (drop : List String) : Value :=
  let keep := base.filter (fun kv => !(drop.contains kv.1) && !(set.any (·.1 == kv.1)))
  .map ((keep ++ set).map (fun kv => (.text kv.1, kv.2)))

/-- An `authenticate` from identity `k` for a session whose binding is `h` (§4.6), with
params overrides `set`/`drop`, proof overrides `proofSet`, and the signature over the
proof present (`sign`) or not; `signer` signs it (default `k`). -/
def authEnvFor (k : EntityCore.Identity.Self) (h : ByteArray) (rid : String := "auth-1")
    (set : List (String × Value) := []) (drop : List String := [])
    (proofSet : List (String × Value) := []) (sign : Bool := true)
    (signer : Option EntityCore.Identity.Self := none) (extra : List Entity := [])
    (covered : Bool := true) (channel : String := "ecs") : Envelope :=
  let params := make "system/protocol/connect/authenticate" (rfFields
    [ ("peer_id", .text k.peerId), ("public_key", .bytes k.publicKey), ("key_type", .text "ed25519"),
      ("protocols", .array [.text "entity-core/1.0"]), ("timestamp", .uint 1),
      ("hash_formats", .array [.text "ecfv1-sha256"]), ("key_types", .array [.text "ed25519"]) ] set drop)
  let proof := make "system/protocol/connect/session-proof" (rfFields
    ([ ("role", .text "initiator"), ("peer_id", .text k.peerId), ("binding", .bytes h) ]
     ++ (if covered then [("channel", .text channel), ("declarations", .bytes params.hash)] else [])) proofSet [])
  let sig := EntityCore.Identity.signEntity (signer.getD k) proof
  let exec := make "system/protocol/execute" (.map
    [ (.text "request_id", .text rid), (.text "uri", .text "system/protocol/connect"),
      (.text "operation", .text "authenticate"), (.text "params", toCbor params) ])
  { root := exec,
    included := [ (k.identityHash, k.peerEntity), (proof.hash, proof) ]
                ++ (if sign then [(sig.hash, sig)] else []) ++ extra.map (fun e => (e.hash, e)) }

/-- A stand-in binding for in-process rows (a session's `h` is 32 bytes). -/
def testH : ByteArray := ByteArray.mk (Array.replicate 32 0x5c)

/-- A fresh, not yet established connection whose binding is `testH`. -/
def sessConn : IO EntityCore.Peer.Conn := do
  let c ← EntityCore.Peer.Conn.new
  c.binding.set testH
  pure c

/-- (status, code) of a dispatch; `(0, "NO FRAME")` when the session is ended without one. -/
def dAns (peer : EntityCore.Peer.Peer) (conn : EntityCore.Peer.Conn) (env : Envelope) : IO (Nat × String) := do
  match ← tDispatch peer conn env with
  | none => pure (0, "NO FRAME")
  | some r => pure (((uintField r.root "status").getD 0).toNat,
                    ((field r.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")

/-- Placeholder params for a connect operation that reads none. -/
def rfParams : Entity := make "primitive/any" (.map [])

/-- Run connect `op` (`none` = the operation field absent) on `conn`, no author. -/
def rfRun (peer : EntityCore.Peer.Peer) (conn : EntityCore.Peer.Conn) (op : Option String)
    (params : Entity := rfParams) : IO (Nat × String) := do
  let exec := make "system/protocol/execute" (.map
    ([ (.text "request_id", .text "rf-1"), (.text "uri", .text "system/protocol/connect"),
       (.text "params", toCbor params) ]
     ++ (match op with | some o => [(.text "operation", .text o)] | none => [])))
  dAns peer conn { root := exec, included := [] }

/-- `authenticate` as `k` (default `clientSelf`) on `conn`, through the real dispatch. -/
def rfAuth (peer : EntityCore.Peer.Peer) (conn : EntityCore.Peer.Conn) (sign : Bool := true)
    (set : List (String × Value) := []) (drop : List String := [])
    (proofSet : List (String × Value) := []) (k : EntityCore.Identity.Self := clientSelf)
    (signer : Option EntityCore.Identity.Self := none) : IO (Nat × String) := do
  dAns peer conn (authEnvFor k (← conn.binding.get) "rf-1" set drop proofSet sign signer)

/-- A signed `authenticate` with params overrides on a FRESH connection. -/
def rfFresh (peer : EntityCore.Peer.Peer) (set : List (String × Value) := [])
    (drop : List String := []) : IO (Nat × String) := do
  rfAuth peer (← sessConn) true set drop

/-- A fresh connection established as `clientSelf`, and the authenticate's answer. -/
def rfEstablished (peer : EntityCore.Peer.Peer) : IO (EntityCore.Peer.Conn × (Nat × String)) := do
  let c ← sessConn
  let a ← rfAuth peer c
  pure (c, a)


/-- A connection whose handshake has COMPLETED (Q-R R8, 2026-10-03). Every in-process row
that dispatches a signed non-connect EXECUTE models an authenticated session, so it
runs on an ESTABLISHED connection. Until 2026-10-03 these rows used a fresh, never-
handshaken `Conn` and were served 200 — they were asserting the R8 defect (§4.2's third
pre-authorization rule: such an EXECUTE is `401 authentication_failed`). Re-pointed, not
counted; R8's own rows drive the pre-handshake arm. -/
def establishedConn (k : EntityCore.Identity.Self := clientSelf) : IO EntityCore.Peer.Conn := do
  let c ← EntityCore.Peer.Conn.new
  c.binding.set testH
  c.remotePeer.set (some k.peerEntity)
  c.remotePeerId.set (some k.peerId)
  c.established.set true
  pure c

/-- An established session whose authenticated peer is the AUTHOR of `env`'s EXECUTE
(§4.2a: a session carries only frames its peer authored), resolved from `included`. -/
def establishedConnOf (env : Envelope) : IO EntityCore.Peer.Conn := do
  let c ← EntityCore.Peer.Conn.new
  c.binding.set testH
  match (bytesField env.root "author").bind (includedGet env) with
  | some pe =>
    c.remotePeer.set (some pe)
    c.remotePeerId.set (EntityCore.Identity.peerIdOf pe)
  | none => pure ()
  c.established.set true
  pure c

/-- Dispatch `op` at local `rel` as `clientSelf`, holding a capability the peer minted
with `grants`. Answers (status, code). -/
def rdSendParams (peer : EntityCore.Peer.Peer) (grants : List Value) (rel op : String) (params : Entity)
    (conn? : Option EntityCore.Peer.Conn := none) : IO (Nat × String) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none grants
  let exec := tExec "rd-1" (localAbs peer rel) op params
    clientSelf.identityHash (some cap.hash)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  let env : Envelope := { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig),
      (peer.identity.identityHash, peer.identity.peerEntity) ] }
  let conn ← match conn? with | some c => pure c | none => establishedConnOf env
  match ← tDispatch peer conn env with
  | none => pure (0, "SILENTLY DROPPED")
  | some r => pure (((uintField r.root "status").getD 0).toNat,
                    ((field r.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")

def rdSend (peer : EntityCore.Peer.Peer) (grants : List Value) (rel op : String) : IO (Nat × String) :=
  rdSendParams peer grants rel op (make "primitive/any" (.map [(.text "ping", .uint 1)]))

/-- A `--validate` peer whose echo handler holds a signed EMPTY own grant — the pre-B-2
bootstrap shape. Since B-2 echo (declaring no scope) receives none; the R-d rows below test
dispatch's validation of a grant that IS PRESENT, which still applies to it. -/
def rdPeer : IO EntityCore.Peer.Peer := do
  let p ← tCreate (openGrants := false) (conformance := true)
  let (tok, sgn) ← EntityCore.Peer.mintToken p p.identity.identityHash none []
  EntityCore.Store.bind p.store (grantPathFor p.localPeer "system/validate/echo") tok
  EntityCore.Store.bind p.store (localAbs p ("system/signature/" ++ hex tok.hash)) sgn
  pure p

def unbindOwnGrant (peer : EntityCore.Peer.Peer) (rel : String) : IO Unit :=
  EntityCore.Store.unbind peer.store (grantPathFor peer.localPeer rel)

def ownGrantOf (peer : EntityCore.Peer.Peer) (rel : String) : IO Entity := do
  pure ((← EntityCore.Store.getAt peer.store (grantPathFor peer.localPeer rel)).getD default)

def sigPathOf (peer : EntityCore.Peer.Peer) (h : ByteArray) : String :=
  localAbs peer ("system/signature/" ++ hex h)

/-- Plant `e` at `path` RAW, beside the store's one bind. Since post-0.8.3.30 C (2026-10-25)
`Store.bind` itself binds anything at a signature pointer (no write rule), so this is now
equivalent to it; kept because R-d 6d/6e/6f state the state they plant, not the path that
produced it. The dispatch-time grant validation (§6.8) must refuse such a pointer. -/
def plantRaw (peer : EntityCore.Peer.Peer) (path : String) (e : Entity) : IO Unit :=
  peer.store.mutex.atomically (modify fun d =>
    { d with content := d.content.insert (hex e.hash) e, tree := d.tree.insert path e.hash })

def rdCases : IO (List (String × Bool × Bool)) := do
  let openG := EntityCore.Peer.openGrantsScope
  let floorG := EntityCore.Peer.discoveryFloor
  let echo := "system/validate/echo"
  -- (A) antecedent. TRAP PLANT Rd0: unbind the bootstrap grant signature again.
  let pA ← rdPeer
  let rA ← rdSend pA openG echo "echo"
  -- (1)/(5) language-native handler that DECLARES a scope, grant absent, caller covered
  -- (B-2: echo declares none, so its absence is accepted — the dispatch-outbound twin).
  -- PLANT Rd1: skip validateOwnGrant / exempt language-native handlers.
  let dout := "system/validate/dispatch-outbound"
  let p1 ← rdPeer
  unbindOwnGrant p1 dout
  let r1 ← rdSend p1 openG dout "dispatch"
  -- (2) valid grant, caller NOT covered (discovery floor) — pairs with (1).
  let p2 ← rdPeer
  let r2 ← rdSend p2 floorG echo "echo"
  -- (3) caller not covered AND grant missing. PLANT Rd3: validate before check_permission.
  let p3 ← rdPeer
  unbindOwnGrant p3 dout
  let r3 ← rdSend p3 floorG dout "dispatch"
  -- (4) covered caller, no grant AND no body. PLANT Rd4: dispatch entity-native
  -- (test the body) before validating the grant.
  -- RE-DERIVED 2026-12-07 (K-07f K8/K9): registered WITH an internal scope, so the 403 is the
  -- scoped case §6.1 keeps (an empty-scope compiled handler with no grant is 501 since K8, and
  -- the peer's own empty-scope register writes no grant since K9). BEFORE: no scope declared.
  let rdScope : List (Value × Value) := [(.text "internal_scope", .array [gV ["system/tree"] ["app/rd/*"] ["get"]])]
  let p4 ← rdPeer
  let _ ← registerDemo p4 "app/rd-nobody" rdScope
  unbindOwnGrant p4 "app/rd-nobody"
  let r4 ← rdSend p4 openG "app/rd-nobody" "run"
  -- (4′) grant present, no body. PLANT Rd4b: restore `501 no_handler_body`.
  let p4b ← rdPeer
  let _ ← registerDemo p4b "app/rd-nobody" rdScope
  let r4b ← rdSend p4b openG "app/rd-nobody" "run"
  -- (6) grant present, signature absent. PLANT Rd6: drop the signature lookup.
  let p6 ← rdPeer
  let g6 ← ownGrantOf p6 echo
  EntityCore.Store.unbind p6.store (sigPathOf p6 g6.hash)
  let r6 ← rdSend p6 openG echo "echo"
  -- (6b) foreign granter, signed by the LOCAL key so only the granter is wrong.
  -- PLANT Rd6b: drop the granter == local check.
  let p6b ← rdPeer
  let g6b ← ownGrantOf p6b echo
  let forged := make "system/capability/token" (.map
    [ (.text "granter", .bytes clientSelf.identityHash), (.text "grantee", .bytes p6b.identity.identityHash),
      (.text "grants", (field g6b "grants").getD (.array [])), (.text "created_at", .uint 1) ])
  EntityCore.Store.bind p6b.store (grantPathFor p6b.localPeer echo) forged
  EntityCore.Store.bind p6b.store (sigPathOf p6b forged.hash) (EntityCore.Identity.signEntity p6b.identity forged)
  let r6b ← rdSend p6b openG echo "echo"
  -- (6c) expired, correctly signed. PLANT Rd6c: drop the temporal check.
  let p6c ← rdPeer
  let g6c ← ownGrantOf p6c echo
  let (tok6c, sig6c) := EntityCore.Peer.mintTokenAt p6c 1 p6c.identity.identityHash none (some 2)
    (match field g6c "grants" with | some (.array l) => l | _ => [])
  EntityCore.Store.bind p6c.store (grantPathFor p6c.localPeer echo) tok6c
  EntityCore.Store.bind p6c.store (sigPathOf p6c tok6c.hash) sig6c
  let r6c ← rdSend p6c openG echo "echo"
  -- (6d) a signature that NAMES the grant and the local signer, whose BYTES do not
  -- verify (go vanguard: without this row, dropping only the cryptographic verify
  -- survived). PLANT Rd6d: drop the verifySignature call.
  let p6d ← rdPeer
  let g6d ← ownGrantOf p6d echo
  let other := EntityCore.Identity.signEntity p6d.identity (make "primitive/any" (.map [(.text "x", .uint 7)]))
  let badSig := make "system/signature" (.map
    [ (.text "target", .bytes g6d.hash), (.text "signer", .bytes p6d.identity.identityHash),
      (.text "algorithm", .text "ed25519"), (.text "signature", .bytes ((bytesField other "signature").getD ByteArray.empty)) ])
  plantRaw p6d (sigPathOf p6d g6d.hash) badSig
  let r6d ← rdSend p6d openG echo "echo"
  -- (6e) a VALID local signature over a DIFFERENT entity, filed at the grant's
  -- signature path: the bytes verify, against the wrong target.
  -- PLANT Rd6e: drop the target == grant hash check.
  let p6e ← rdPeer
  let g6e ← ownGrantOf p6e echo
  let otherE := EntityCore.Identity.signEntity p6e.identity (make "primitive/any" (.map [(.text "x", .uint 8)]))
  plantRaw p6e (sigPathOf p6e g6e.hash) otherE
  let r6e ← rdSend p6e openG echo "echo"
  -- (6f) the local key's VALID bytes over the grant, but the `signer` field names
  -- another identity. Re-pointed 2026-10-25 (post-0.8.3.30 C DRAFT 5 §2 item 2: at a
  -- pointer NO field is compared — the bytes verify over the grant under the local key, so
  -- this IS the peer's signature over its grant, F173). It asserted 403 (DRAFT 2's signer
  -- comparison). PLANT Rd6f′: re-insert the signer comparison in signatureFoundAt.
  let p6f ← rdPeer
  let g6f ← ownGrantOf p6f echo
  let good := EntityCore.Identity.signEntity p6f.identity g6f
  let misSigned := make "system/signature" (.map
    [ (.text "target", .bytes g6f.hash), (.text "signer", .bytes clientSelf.identityHash),
      (.text "algorithm", .text "ed25519"), (.text "signature", .bytes ((bytesField good "signature").getD ByteArray.empty)) ])
  plantRaw p6f (sigPathOf p6f g6f.hash) misSigned
  let r6f ← rdSend p6f openG echo "echo"
  -- (7) valid grant, expression_path names nothing. PLANT Rd7: restore 404 expression_not_found.
  let p7 ← rdPeer
  let _ ← registerDemo p7 "app/rd-dangling" [(.text "expression_path", .text "app/rd-nothing-here")]
  let r7 ← rdSend p7 openG "app/rd-dangling" "run"
  -- (7b) valid grant, an expression kind this peer cannot evaluate.
  -- PLANT Rd7b: restore `501 unsupported_expression`.
  let p7b ← rdPeer
  let _ ← registerDemo p7b "app/rd-kind" [(.text "expression_path", .text "app/rd-expr")]
  EntityCore.Store.bind p7b.store (localAbs p7b "app/rd-expr") (make "compute/lambda" (.map []))
  let r7b ← rdSend p7b openG "app/rd-kind" "run"
  -- (A2) antecedent for the entity-native rows: a literal body runs.
  let pA2 ← rdPeer
  let _ ← registerDemo pA2 "app/rd-lit" [(.text "expression_path", .text "app/rd-lit-expr")]
  EntityCore.Store.bind pA2.store (localAbs pA2 "app/rd-lit-expr") (make "compute/literal" (.map [(.text "value", .uint 5)]))
  let rA2 ← rdSend pA2 openG "app/rd-lit" "run"
  pure [
    ("R-d (A): valid grant, body, covered caller -> 200", rA.1 == 200, true),
    ("R-d (1)/(5): language-native handler declaring a scope, with NO grant -> 403 permission_denied", r1 == (403, "permission_denied"), true),
    ("R-d (2): valid grant, uncovered caller -> 403 capability_denied", r2 == (403, "capability_denied"), true),
    ("R-d (3): uncovered caller AND missing grant -> 403 capability_denied (validation runs after)",
      r3 == (403, "capability_denied"), true),
    ("R-d (4): a scoped handler, no grant AND no body -> 403 permission_denied, never 501", r4 == (403, "permission_denied"), true),
    ("R-d (4'): grant present, no runnable body -> 501 unsupported_operation", r4b == (501, "unsupported_operation"), true),
    ("R-d (6): grant present, signature absent -> 403 permission_denied", r6 == (403, "permission_denied"), true),
    ("R-d (6b): granter is not the local identity -> 403 permission_denied", r6b == (403, "permission_denied"), true),
    ("R-d (6c): expired grant -> 403 permission_denied", r6c == (403, "permission_denied"), true),
    ("R-d (6d): signature names grant and signer but bytes do not verify -> 403 permission_denied",
      r6d == (403, "permission_denied"), true),
    ("R-d (6e): a valid signature over a DIFFERENT target -> 403 permission_denied",
      r6e == (403, "permission_denied"), true),
    ("R-d (6f): valid bytes, the signer field relabelled to another identity -> 200 (C DRAFT 5: no field compared at a pointer)",
      r6f.1 == 200, true),
    ("R-d (7): expression_path names nothing -> 501 unsupported_operation, never 404",
      r7 == (501, "unsupported_operation"), true),
    ("R-d (7b): unsupported expression kind -> 501 unsupported_operation", r7b == (501, "unsupported_operation"), true),
    ("R-d (A2): an entity-native literal body runs -> 200", rA2.1 == 200, true)
  ]


-- ── R-e: a Reserved code is refused AS A CODE IN AN ADDRESS (§1.2, 0.8.3.8/.12) ──
-- (Its precedence against OTHER failures is §4.7 step 1, held with R-f; the code for
-- the single-failure input is not held.) Fixture audit, per the go vanguard: the
-- existing `decode:` rows tamper the `included` KEY, never an entity's carried
-- content_hash, so none of them names a format code by accident.

def reEntity : Entity := make "primitive/any" (.map [(.text "v", .uint 1)])

def carrying (e : Entity) (h : ByteArray) : Value :=
  .map [(.text "type", .text e.typ), (.text "data", e.data), (.text "content_hash", .bytes h)]

def reHash (fmt : UInt8) (n : Nat) : ByteArray := ByteArray.mk ((fmt :: List.replicate n (0xAB : UInt8)).toArray)

def refusalOf (r : Except EnvelopeRefusal Entity) : String :=
  match r with
  | .ok _ => "ok"
  | .error .hashMismatch => "hashMismatch"
  | .error .malformed => "malformed"
  | .error .unsupportedHashFormat => "unsupportedHashFormat"

/-- An `authenticate` (as `clientSelf`, presenting `peerId`) through the real connect
handler on a fresh connection. -/
def helloWith (peer : EntityCore.Peer.Peer) (peerId : String) (hashFormats : List String) : IO (Nat × String) := do
  let env := authEnvFor clientSelf testH "h-1"
    [("peer_id", .text peerId), ("hash_formats", .array (hashFormats.map (.text ·)))] [] [("peer_id", .text peerId)]
  let conn ← EntityCore.Peer.Conn.new
  conn.binding.set testH
  pure (outcomeAnswer (← EntityCore.Peer.connectHandler peer conn env.root env.included))

def reCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let wrong := ByteArray.mk (reEntity.hash.data.set! 32 (reEntity.hash.data[32]! ^^^ 0xFF))
  -- (2c) the same Reserved code on an `included` entity, through the FRAME decoder.
  let h2 := reHash 0x02 64
  let envV : Value := .map [(.text "root", toCbor reEntity), (.text "included", .map [(.bytes h2, carrying reEntity h2)])]
  let viaFrame := match EntityCore.Wire.envelopeOfPayloadE (EntityCore.Codec.encode envV) with
    | .ok _ => (200, "decoded")
    | .error c => EntityCore.Wire.preAdmissionRefusal c
  -- (3)/(4) hello: a reserved identifier in the OFFER is not refused; a reserved key
  -- type in the ADDRESS (peer_id) is.
  let r3 ← helloWith peer clientSelf.peerId ["ecfv1-sha512", "ecfv1-sha256"]
  let pid4 := EntityCore.PeerId.formatPeerId 0x04 0x00 clientSelf.publicKey
  let r4 ← helloWith peer pid4 ["ecfv1-sha256"]
  pure [
    -- PLANT Re4: make hashDigestLen accept 0x02 (64 bytes) at put.
    ("R-e (1): put of an entity under Reserved 0x02 -> 400 unsupported_content_hash_format",
      (match EntityCore.Peer.admitPut (carrying reEntity (reHash 0x02 64)) with
       | .error o => outcomeAnswer o == (400, "unsupported_content_hash_format") | .ok _ => false), true),
    ("R-e (1) control: put under 0x00 with the right digest is admitted",
      (match EntityCore.Peer.admitPut (carrying reEntity reEntity.hash) with | .ok _ => true | .error _ => false), true),
    -- A-LEAN-K32-2. PLANT Re5: drop the empty-digest guard in admitPut — 0x02 alone
    -- then reads unsupported_content_hash_format, disagreeing with the boundary (K29 width).
    ("R-e (1e): put of a code we do NOT run with an EMPTY digest (0x02 alone) -> 400 invalid_request",
      (match EntityCore.Peer.admitPut (carrying reEntity (ByteArray.mk #[0x02])) with
       | .error o => outcomeAnswer o == (400, "invalid_request") | .ok _ => false), true),
    ("R-e (1e): put of a code we run with an EMPTY digest (0x00 alone) -> 400 invalid_request",
      (match EntityCore.Peer.admitPut (carrying reEntity (ByteArray.mk #[0x00])) with
       | .error o => outcomeAnswer o == (400, "invalid_request") | .ok _ => false), true),
    -- PLANT Re1: drop the format test in ofCborE — it then reads hashMismatch.
    ("R-e (2): ingest of a carried 0x02 content_hash -> unsupportedHashFormat, not hashMismatch",
      refusalOf (ofCborE (carrying reEntity (reHash 0x02 64))) == "unsupportedHashFormat", true),
    -- PLANT Re2: refuse every carried hash that does not bind as unsupported.
    ("R-e (2) antecedent: 0x00 with a WRONG digest stays hashMismatch",
      refusalOf (ofCborE (carrying reEntity wrong)) == "hashMismatch", true),
    -- PLANT Re3: compare the first byte instead of decoding the varint.
    ("R-e (2) antecedent: a MALFORMED format varint is not 'unsupported'",
      refusalOf (ofCborE (carrying reEntity (ByteArray.mk #[0x80]))) == "hashMismatch", true),
    ("R-e (2) control: 0x00 with the right digest is accepted",
      refusalOf (ofCborE (carrying reEntity reEntity.hash)) == "ok", true),
    -- PLANT Re7: map the cause to hash_mismatch in envelopeOfPayloadE.
    ("R-e (2c): a 0x02 `included` entity refuses the frame 400 unsupported_content_hash_format",
      viaFrame == (400, "unsupported_content_hash_format"), true),
    -- PLANT Re5: refuse the hello when hash_formats names any unknown identifier.
    ("R-e (3): hello offering [ecfv1-sha512, ecfv1-sha256] is accepted (no intersection != refusal)",
      r3.1 == 200, true),
    -- PLANT Re6: drop the initiator peer_id key-type check.
    ("R-e (4): hello whose peer_id encodes Reserved key type 0x04 -> 400 unsupported_key_type",
      r4 == (400, "unsupported_key_type"), true)
  ]


-- ── R-b: peer_id_of (§7.4, 0.8.3.1) — derived with the key_type table ────────
-- The discriminating fixture carries the LOCAL public key under key_type "ed448":
-- every signature over it still verifies (the key IS the local Ed25519 key), so only
-- the key-type rule can refuse it. The proposal's other discriminator — a
-- non-Ed25519 signer whose signature is bound and found at one path — is NOT
-- APPLICABLE: this peer verifies Ed25519 only, so there is no non-Ed25519 signature
-- to bind. Stated rather than faked.

def peerEntityAs (pub : ByteArray) (keyType : String) : Entity :=
  make "system/peer" (.map [(.text "public_key", .bytes pub), (.text "key_type", .text keyType)])

/-- A signature by the LOCAL KEY over `target`, attributed to `signer`. -/
def signAs (peer : EntityCore.Peer.Peer) (target signer : Entity) : Entity :=
  make "system/signature" (.map
    [ (.text "target", .bytes target.hash), (.text "signer", .bytes signer.hash),
      (.text "algorithm", .text "ed25519"),
      (.text "signature", .bytes (EntityCore.Crypto.ed25519Sign peer.identity.priv target.hash)) ])

def rbToken (granter grantee : ByteArray) (parent : Option ByteArray) : Entity :=
  make "system/capability/token" (.map
    ([ (.text "granter", .bytes granter), (.text "grantee", .bytes grantee),
       (.text "grants", .array [gV ["system/tree"] ["app/*"] ["get"]]), (.text "created_at", .uint 1) ]
     ++ (match parent with | some p => [(.text "parent", .bytes p)] | none => [])))

/-- The §5.5 verdict on `cap`, through the same resolve layer `verifyRequest` uses. -/
def chainVerdict (peer : EntityCore.Peer.Peer) (env : Envelope) (cap : Entity) : IO String := do
  match ← EntityCore.Peer.collectChain peer env cap with
  | .error _ => pure "unreachable"
  | .ok chain =>
    let links ← chain.mapM (EntityCore.Peer.resolveLink peer env)
    let auth ← match chain.getLast? with
      | some root => EntityCore.Peer.rootAuthorityOf peer env root
      | none => pure (.single false)
    let now ← EntityCore.Net.nowMs ()
    match verifyChain { links, rootAuthority := auth } peer.localPeer now with
    | .allow =>
      -- A chain that verifies is then asked S-7's `is_revoked` (a marker at any link).
      pure (if ← EntityCore.Peer.isRevoked peer env cap then "revoked" else "allow")
    | .deny => pure "deny"
    | .unresolvableGrantee => pure "unresolvable"

/-- ONE link rooted at a `system/peer` carrying the local key under `keyType`:
isolates the ROOT check (`rootAuthorityOf`; a single link has no edge). -/
def rbRoot (peer : EntityCore.Peer.Peer) (keyType : String) : IO String := do
  let g := peerEntityAs peer.identity.publicKey keyType
  let tok := rbToken g.hash peer.identity.identityHash none
  let env : Envelope := { root := tok, included :=
    [ (tok.hash, tok), (g.hash, g), ((signAs peer tok g).hash, signAs peer tok g),
      (peer.identity.identityHash, peer.identity.peerEntity) ] }
  chainVerdict peer env tok

/-- TWO links, local → X → local, where X carries the local key under `keyType`:
the root is genuinely local, so this isolates the per-link granter frame
(`linkGranterPeer`) of the leaf. -/
def rbLink (peer : EntityCore.Peer.Peer) (keyType : String) : IO String := do
  let me := peer.identity.peerEntity
  let x := peerEntityAs peer.identity.publicKey keyType
  let root := rbToken me.hash x.hash none
  let leaf := rbToken x.hash me.hash (some root.hash)
  let env : Envelope := { root := leaf, included :=
    [ (leaf.hash, leaf), (root.hash, root), (x.hash, x), (me.hash, me),
      ((signAs peer root me).hash, signAs peer root me), ((signAs peer leaf x).hash, signAs peer leaf x) ] }
  chainVerdict peer env leaf

/-- A §3.6 2-of-2 multi-signature ROOT whose signers are X (the local key under
`keyType`) and `clientSelf`: M6 needs a LOCAL signer, so this isolates the quorum
arm's membership derivation in `rootAuthorityOf`. -/
def rbQuorum (peer : EntityCore.Peer.Peer) (keyType : String) : IO String := do
  let x := peerEntityAs peer.identity.publicKey keyType
  let y := clientSelf.peerEntity
  let tok := make "system/capability/token" (.map
    [ (.text "granter", .map [(.text "signers", .array [.bytes x.hash, .bytes y.hash]), (.text "threshold", .uint 2)]),
      (.text "grantee", .bytes peer.identity.identityHash),
      (.text "grants", .array [gV ["system/tree"] ["app/*"] ["get"]]), (.text "created_at", .uint 1) ])
  let sx := signAs peer tok x
  let sy := EntityCore.Identity.signEntity clientSelf tok
  let env : Envelope := { root := tok, included :=
    [ (tok.hash, tok), (x.hash, x), (y.hash, y), (sx.hash, sx), (sy.hash, sy),
      (peer.identity.identityHash, peer.identity.peerEntity) ] }
  chainVerdict peer env tok

/-- §3.5's read recipe finds a signer's signature at the pointer its DERIVED peer_id names.
Re-pointed 2026-10-25 (post-0.8.3.30 C DRAFT 2): this asked whether tree:put's carried-
signature bind stored the signature under the derived peer_id, and that bind is deleted
(carrying persists nothing). The key-type question survives at the READER: the signature is
stored at the local pointer (the key IS the local key), and `signatureFoundAt` must find it
for an ed25519 signer and not for the same key under ed448, which has no peer_id. -/
def rbIngest (peer : EntityCore.Peer.Peer) (keyType : String) : IO Bool := do
  let signer := peerEntityAs peer.identity.publicKey keyType
  let target := make "primitive/any" (.map [(.text "rb", .text keyType)])
  let sig := signAs peer target signer
  EntityCore.Store.bind peer.store (localAbs peer ("system/signature/" ++ hex target.hash)) sig
  EntityCore.Peer.signatureFoundAt peer signer target.hash

def rbCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let rootOk ← rbRoot peer "ed25519"
  let rootBad ← rbRoot peer "ed448"
  let linkOk ← rbLink peer "ed25519"
  let linkBad ← rbLink peer "ed448"
  let qOk ← rbQuorum peer "ed25519"
  let qBad ← rbQuorum peer "ed448"
  let ingOk ← rbIngest (← tCreate (openGrants := false) (conformance := false)) "ed25519"
  let ingBad ← rbIngest (← tCreate (openGrants := false) (conformance := false)) "ed448"
  pure [
    ("R-b (a) antecedent: the local key under ed25519 roots the chain locally", rootOk == "allow", true),
    -- PLANT Rb1: ignore key_type in peerIdOf. PLANT Rb2: derive from public_key at
    -- the single-root site of rootAuthorityOf.
    ("R-b (a): the local key under key_type ed448 is NOT the local root -> deny", rootBad == "deny", true),
    ("R-b link antecedent: local -> X(ed25519) -> local verifies", linkOk == "allow", true),
    -- PLANT Rb1; PLANT Rb3: derive from public_key in linkGranterPeer.
    ("R-b link: an intermediate granter with key_type ed448 has no frame -> deny", linkBad == "deny", true),
    ("R-b quorum antecedent: a 2-of-2 root with a local ed25519 signer verifies", qOk == "allow", true),
    -- PLANT Rb1; PLANT Rb5: derive from public_key at the quorum (M6) site.
    ("R-b quorum: the local key under ed448 is not a LOCAL signer (M6) -> deny", qBad == "deny", true),
    ("R-b (b) antecedent: an ed25519 signer's signature is found at the pointer its peer_id names (§3.5 read recipe)", ingOk, true),
    -- PLANT Rb1; PLANT Rb4: derive from public_key in signatureFoundAt.
    ("R-b (b): the same key under key_type ed448 has no pointer, and no verifier -> not found", ingBad, false)
  ]

-- ── `peers` fixtures (R-u; R-g and R-T WITHDRAWN at 0.8.3.21) ────────────────
-- R-g (resolve_peer_scope, 0.8.2.29) and R-T (canonical_peer_id on the target,
-- 0.8.3.20) are withdrawn by §1.5's ONE FORM PER key_type: a SHA-256-form value is not
-- a peer-id, so nothing resolves it. Their 28 rows are DELETED (14 + 14); every one
-- that asserted ALLOW on a SHA-256-form value — R-T case 6 above all — now reads DENY,
-- and the R-u rows below (`ruCases`) carry the inputs that still discriminate.

def selfOfByte (b : UInt8) : EntityCore.Identity.Self :=
  EntityCore.Identity.ofSeed (ByteArray.mk (List.replicate 32 b).toArray)

def ySelf : EntityCore.Identity.Self := selfOfByte 0x63
def zSelf : EntityCore.Identity.Self := selfOfByte 0x64
def xSelf : EntityCore.Identity.Self := selfOfByte 0x65

/-- The SHA-256-form spelling (`hash_type 0x01`) of an Ed25519 identity — which
0.8.3.21 says is NOT a peer-id. Built by hand: nothing in the peer constructs one. -/
def shaForm (s : EntityCore.Identity.Self) : String :=
  EntityCore.PeerId.formatPeerId 1 1 (EntityCore.Crypto.sha256 s.publicKey)

def peersTok (incl excl : List String) : Entity :=
  make "system/capability/token" (.map [(.text "grants", .array [.map
      [ (.text "handlers", scopeV ["*"] []), (.text "resources", scopeV ["*"] []),
        (.text "operations", scopeV ["*"] []), (.text "peers", scopeV incl excl) ]])])

/-- `t` with `grantee` set to `g` — re-pointed, not counted (2026-10-12, rev 14 B9): landed
§6.2 `delegate` requires the caller to hold the parent directly (`parent.grantee == caller`),
so the delegate arm of the mint helpers presents a parent the local peer holds. -/
def withGrantee (t : Entity) (g : ByteArray) : Entity :=
  match t.data with
  | .map kvs => make t.typ (.map (kvs ++ [(.text "grantee", .bytes g)]))
  | _ => t

/-- check_permission on `get` of `/{target}/system/tree`. -/
def ruPerm (peer : EntityCore.Peer.Peer) (target : String) (incl excl : List String) : Bool :=
  let exec := make "system/protocol/execute"
    (.map [(.text "operation", .text "get"), (.text "uri", .text ("/" ++ target ++ "/system/tree"))])
  checkPermission peer.localPeer peer.localPeer exec (peersTok incl excl) "system/tree" == .allow

def ruPeer (stored : List EntityCore.Identity.Self) : IO EntityCore.Peer.Peer := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  for s in stored do EntityCore.Store.putEntity peer.store s.peerEntity
  pure peer

/-- The §1.4 PD-2 gate, ambient arm (no relaxation), its handler grant's `peers` =
`incl`/`excl`, the sub-dispatch aimed at `target`. -/
def ruPd2 (peer : EntityCore.Peer.Peer) (target : String) (incl excl : List String) : Bool :=
  let g := match EntityCore.Peer.ownGrantsFor "system/validate/dispatch-outbound" with
    | [.map kvs] => .map (kvs ++ [(.text "peers", scopeV incl excl)])
    | _ => .null
  let tk := make "system/capability/token" (.map [(.text "grants", .array [g])])
  checkOutboundSubDispatch peer.localPeer target "system/validate/echo" "echo" tk pd2Resource none

/-- One case at both sites: (check_permission, PD-2). -/
def ruBoth (peer : EntityCore.Peer.Peer) (target : String) (incl excl : List String) : Bool × Bool :=
  (ruPerm peer target incl excl, ruPd2 peer target incl excl)

/-- dispatch-outbound through the REAL dispatch, its own grant re-minted (signed, so R-d
admits it) with `peers` = `incl`, ambient arm, target on `zSelf`. A gate that passes
reaches the seam, which this unit has none of: 503 service_unavailable (X-10; was
no_outbound_seam until 2026-10-05). -/
def ruOutbound (incl : List String) : IO (Nat × String) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let dout := "system/validate/dispatch-outbound"
  let g := match EntityCore.Peer.ownGrantsFor dout with
    | [.map kvs] => .map (kvs ++ [(.text "peers", scopeV incl [])])
    | _ => .null
  let (tk, sg) := EntityCore.Peer.mintTokenAt peer 1 peer.identity.identityHash none none [g]
  EntityCore.Store.bind peer.store (grantPathFor peer.localPeer dout) tk
  EntityCore.Store.bind peer.store (sigPathOf peer tk.hash) sg
  let params := make "primitive/any" (.map
    [ (.text "target", .text ("/" ++ zSelf.peerId ++ "/system/validate/echo")),
      (.text "operation", .text "echo"), (.text "value", .map [(.text "x", .uint 1)]) ])
  rdSendParams peer EntityCore.Peer.openGrantsScope dout "dispatch" params

-- ── R-i: §4.6 step 3 — identity binding; one peer-id per identity (0.8.3.21) ─────
-- A SHA-256-form peer_id is not a form §1.5 admits: refused 400 unsupported_key_type,
-- ordered with the key types (§4.7 step 7) — it never reaches the binding. A peer_id of
-- another key, proved consistently by this key, is 401 identity_mismatch. Driven
-- in-process through the real connect handler.

/-- authenticate as `authPid` proving `clientSelf`'s key (the proof names `authPid` too).
Answers (status, code), the stored remote id, and how many of the minted token's grants
are the `app/ri` marker grant. -/
def riHandshake (peer : EntityCore.Peer.Peer) (authPid : String) :
    IO ((Nat × String) × Option String × Nat) := do
  let conn ← sessConn
  let env := authEnvFor clientSelf testH "a-1" [("peer_id", .text authPid)] [] [("peer_id", .text authPid)]
  let o ← EntityCore.Peer.connectHandler peer conn env.root env.included
  let nGrants := match bytesField o.result "token" with
    | some th => match o.included.find? (fun kv => baEq kv.1 th) with
      | some (_, tk) => ((grantsOfToken tk).filter (fun g => g.handlers.incl == ["app/ri"])).length
      | none => 0
    | none => 0
  pure (outcomeAnswer o, ← conn.remotePeerId.get, nGrants)

def riCases : IO (List (String × Bool × Bool)) := do
  let canon := clientSelf.peerId
  let sha := shaForm clientSelf
  let peer ← tCreate (openGrants := false) (conformance := false)
  let (a0, s0, _) ← riHandshake peer canon
  let (a1, _, _) ← riHandshake peer sha
  let (a2, _, _) ← riHandshake peer (shaForm ySelf)
  let (a5, _, _) ← riHandshake peer ySelf.peerId
  let (a6, _, _) ← riHandshake peer "not-a-peer-id-0OIl"
  -- A seed-policy entry at the CANONICAL Base58 path is found under the presented
  -- (canonical) id — the only id a remote can now present.
  let pp ← tCreate (openGrants := false) (conformance := false)
  EntityCore.Store.bind pp.store ("/" ++ pp.localPeer ++ "/system/capability/policy/" ++ canon)
    -- RE-DERIVED 2026-12-07 (K-07f K4, -F Amendment 3 F12): the fixture carries its required
    -- `peer_pattern`; an entry without one does not decode and is dead. BEFORE: none.
    (make "system/capability/policy-entry" (.map [(.text "peer_pattern", .text canon),
      (.text "grants", .array [gV ["app/ri"] ["app/ri/*"] ["get"]])]))
  let (a7, _, n7) ← riHandshake pp canon
  pure [
    ("R-i control: canonical authenticate -> 200, stored id is the presented canonical one",
      a0.1 == 200 && s0 == some canon, true),
    -- PLANT U1′ (accept the SHA-256 form at authenticate, the old binding).
    ("R-i/R-u (1b): a SHA-256-form authenticate for the same key -> 400 unsupported_key_type",
      a1 == (400, "unsupported_key_type"), true),
    ("R-i/R-u: a SHA-256-form peer_id of ANOTHER key -> 400 unsupported_key_type (the form, before the binding)",
      a2 == (400, "unsupported_key_type"), true),
    ("R-i: an authenticate naming ANOTHER identity, proved by this key -> 401 identity_mismatch",
      a5 == (401, "identity_mismatch"), true),
    ("R-i/R-f′: an unparseable authenticate peer_id -> 400 invalid_request (step 4)",
      a6 == (400, "invalid_request"), true),
    ("R-i: seed policy is looked up under the presented canonical id",
      a7.1 == 200 && n7 == 1, true)
  ]

-- ── R-f′: §4.7's total refusal order for `authenticate` (0.8.3.26) ────────────
-- One single-failure input per step, one double failure per adjacent pair (the FIRST step
-- answers), then §4.6's steps 1–3 after step 7. Driven in-process through the real
-- dispatch. PLANTS (each must redden the named rows):
--   F1 unknown connect op back to 400 invalid_request   → "R-f′ (2)"
--   F2 authenticate: structure before state             → "R-f′ (3+4)"
--   F3 hash_formats before protocols (swap 5/6)         → "R-f′ (5+6)"
--   F4 key types before hash_formats (swap 6/7)         → "R-f′ (6+7)"
--   F5 protocols before structure (swap 4/5)            → "R-f′ (4+5)"
--   F6 the session binding before the key types         → "R-f′ (7+§4.6.1)"
--   F7 the signature before the session binding         → "R-f′ §4.6 (1+2)"

def rfCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let strs (xs : List String) : Value := .array (xs.map (.text ·))
  -- antecedent: a well-formed signed authenticate establishes.
  let (cE, aE) ← rfEstablished peer
  let estE ← cE.established.get
  -- (2) unknown op on an established session, `hello` (the responder's declaration, not
  -- an operation) and `ping` included.
  let u1 ← rfRun peer cE (some "frobnicate")
  let u2 ← rfRun peer cE (some "ping")
  let u3 ← rfRun peer cE (some "hello")
  -- (4) absent operation name.
  let u4 ← rfRun peer cE none
  -- (3+4) state before structure.
  let s2 ← rfAuth peer cE true [] ["protocols"]
  let s3 ← rfAuth peer cE false [("key_type", .text "x")] ["public_key"]
  -- (4) structure singles.
  let structIn : List (String × List (String × Value) × List String) :=
    [ ("protocols absent", [], ["protocols"]),
      ("protocols empty", [("protocols", strs [])], []),
      ("protocols not an array", [("protocols", .text "entity-core/1.0")], []),
      ("hash_formats not a text array", [("hash_formats", .array [.uint 1])], []),
      ("key_types not a text array", [("key_types", .text "ed25519")], []),
      ("peer_id absent", [], ["peer_id"]),
      ("peer_id undecodable", [("peer_id", .text "0OIl")], []),
      ("public_key absent", [], ["public_key"]),
      ("public_key not bytes", [("public_key", .text "k")], []),
      ("key_type absent", [], ["key_type"]),
      ("timestamp absent", [], ["timestamp"]),
      ("grant not a grant entity", [("grant", .uint 1)], []),
      -- NTS §2.8: `grant` names a type, not core/entity — a bare record `{token}`. An entity
      -- envelope wrapping one has no `token` and is not of the declared type.
      ("grant as an entity envelope", [("grant", toCbor (make "system/capability/grant"
        (.map [(.text "token", .bytes (ByteArray.mk (#[0] ++ Array.replicate 32 1)))])))], []),
      ("grant with no token", [("grant", .map [])], []),
      ("grant.token not a system/hash", [("grant", .map [(.text "token", .bytes (ByteArray.mk #[0, 1]))])], []) ]
  let mut structRows : List (String × Bool × Bool) := []
  for (name, set, drop) in structIn do
    let r ← rfFresh peer set drop
    structRows := structRows ++ [(s!"R-f′ (4) authenticate {name} -> 400 invalid_request", r == (400, "invalid_request"), true)]
  -- (7) a peer_id that DECODES under an unallocated key type is not structure.
  let unalloc := EntityCore.PeerId.formatPeerId 0x7f 0x00 (ByteArray.mk (Array.replicate 32 0))
  let k7 ← rfFresh peer [("peer_id", .text unalloc)]
  -- (5) (6) (7) singles.
  let n5 ← rfFresh peer [("protocols", strs ["entity-core/9"])]
  let n6 ← rfFresh peer [("hash_formats", strs ["x"])]
  let n7 ← rfFresh peer [("key_types", strs ["x"])]
  let n7k ← rfFresh peer [("key_type", .text "ed448")]
  -- doubles.
  let d45 ← rfFresh peer [("protocols", strs ["entity-core/9"])] ["peer_id"]
  let d56 ← rfFresh peer [("protocols", strs ["entity-core/9"]), ("hash_formats", strs ["x"])]
  let d67 ← rfFresh peer [("hash_formats", strs ["x"]), ("key_types", strs ["x"])]
  let d67b ← rfFresh peer [("hash_formats", strs ["x"]), ("peer_id", .text unalloc)]
  -- §4.6 step 1 — session binding.
  let b1 ← rfAuth peer (← sessConn) true [] [] [("role", .text "responder")]
  let b2 ← rfAuth peer (← sessConn) true [] [] [("peer_id", .text ySelf.peerId)]
  let b3 ← rfAuth peer (← sessConn) true [] [] [("binding", .bytes (ByteArray.mk (Array.replicate 32 0x11)))]
  let noProof : Envelope :=
    let e := authEnvFor clientSelf testH "rf-1"
    { e with included := e.included.filter (fun kv => kv.2.typ != "system/protocol/connect/session-proof") }
  let b4 ← dAns peer (← sessConn) noProof
  -- §4.6 step 1 (0.8.3.27): a proof naming another binding, or covering other
  -- declarations, is a failed proof; one covering its own is admitted. Every row above now
  -- sends a covered proof (`authEnvFor`'s `covered` defaults on since the fold); absence is
  -- refused, rowed in FOLD-K below.
  let k1 ← rfAuth peer (← sessConn) true [] [] [("channel", .text "tls13")]
  let k2 ← rfAuth peer (← sessConn) true [] []
    [("declarations", .bytes (make "test/k2-other" (.map [(.text "n", .uint 2)])).hash)]
  let k3 ← (do let c ← sessConn; dAns peer c (authEnvFor clientSelf (← c.binding.get) "rf-1" (covered := true)))
  let twoProofs : Envelope :=
    let p2 := make "system/protocol/connect/session-proof" (.map
      [ (.text "role", .text "initiator"), (.text "peer_id", .text clientSelf.peerId),
        (.text "binding", .bytes (ByteArray.mk (Array.replicate 32 0x22))) ])
    let e := authEnvFor clientSelf testH "rf-1"
    { e with included := e.included ++ [(p2.hash, p2)] }
  let b5 ← dAns peer (← sessConn) twoProofs
  -- §4.6 step 2 — proof of possession: absent, and by another key.
  let p1 ← rfAuth peer (← sessConn) false
  let p2 ← rfAuth peer (← sessConn) true [] [] [] clientSelf (some ySelf)
  -- §4.6 step 3 — identity binding: peer_id of Y, proved and signed by clientSelf.
  let i1 ← rfAuth peer (← sessConn) true [("peer_id", .text ySelf.peerId)] [] [("peer_id", .text ySelf.peerId)]
  -- order across: (7 + §4.6.1), (§4.6 1+2), (§4.6 2+3).
  let o1 ← rfAuth peer (← sessConn) true [("key_types", strs ["x"])] [] [("role", .text "responder")]
  let o2 ← rfAuth peer (← sessConn) false [] [] [("role", .text "responder")]
  let o3 ← rfAuth peer (← sessConn) false [("peer_id", .text ySelf.peerId)] [] [("peer_id", .text ySelf.peerId)]
  -- a refused authenticate leaves the connection unestablished
  let cR ← sessConn
  let _ ← rfAuth peer cR false
  let estR ← cR.established.get
  pure ([
    ("R-f′ antecedent: a well-formed signed authenticate -> 200, established", aE.1 == 200 && estE, true),
    ("R-f′ (2) unknown connect op on an established session -> 501 unsupported_operation",
      u1 == (501, "unsupported_operation"), true),
    ("R-f′ (2) ping on an established session -> 501 unsupported_operation",
      u2 == (501, "unsupported_operation"), true),
    ("R-f′ (2) hello is not an operation: established -> 501 unsupported_operation",
      u3 == (501, "unsupported_operation"), true),
    ("R-f′ (4) operation name absent -> 400 invalid_request", u4 == (400, "invalid_request"), true),
    ("R-f′ (3+4) second authenticate on established, protocols absent -> 409 connection_already_established",
      s2 == (409, "connection_already_established"), true),
    ("R-f′ (3) second authenticate, bad key_type, no public_key, unsigned -> 409 (params not evaluated)",
      s3 == (409, "connection_already_established"), true) ] ++ structRows ++ [
    ("R-f′ (7) peer_id decoding to unallocated key type 0x7f -> 400 unsupported_key_type",
      k7 == (400, "unsupported_key_type"), true),
    ("R-f′ (5) protocols disjoint -> 400 incompatible_protocol", n5 == (400, "incompatible_protocol"), true),
    ("R-f′ (6) hash_formats disjoint -> 400 incompatible_hash_format", n6 == (400, "incompatible_hash_format"), true),
    ("R-f′ (7) key_types excludes ed25519 -> 400 unsupported_key_type", n7 == (400, "unsupported_key_type"), true),
    ("R-f′ (7) key_type ed448 -> 400 unsupported_key_type", n7k == (400, "unsupported_key_type"), true),
    ("R-f′ (4+5) peer_id absent AND protocols disjoint -> 400 invalid_request", d45 == (400, "invalid_request"), true),
    ("R-f′ (5+6) protocols AND hash_formats disjoint -> 400 incompatible_protocol",
      d56 == (400, "incompatible_protocol"), true),
    ("R-f′ (6+7) hash_formats disjoint AND key_types excludes ours -> 400 incompatible_hash_format",
      d67 == (400, "incompatible_hash_format"), true),
    ("R-f′ (6+7′) hash_formats disjoint AND peer_id key type 0x7f -> 400 incompatible_hash_format",
      d67b == (400, "incompatible_hash_format"), true),
    ("R-f′ §4.6 (1) proof role \"responder\" -> 401 authentication_failed", b1 == (401, "authentication_failed"), true),
    ("R-f′ §4.6 (1) proof peer_id not authenticate.peer_id -> 401 authentication_failed",
      b2 == (401, "authentication_failed"), true),
    ("R-f′ §4.6 (1) proof binding not this session's h -> 401 authentication_failed",
      b3 == (401, "authentication_failed"), true),
    ("R-f′ §4.6 (1) no session-proof -> 401 authentication_failed", b4 == (401, "authentication_failed"), true),
    (s!"K-1 §4.6 (1) proof names another binding (tls13) -> 401 authentication_failed (got {k1})",
      k1 == (401, "authentication_failed"), true),
    (s!"K-2 §4.6 (1) proof covers other declarations -> 401 authentication_failed (got {k2})",
      k2 == (401, "authentication_failed"), true),
    (s!"K-1/K-2 admit twin: channel ecs and declarations = the authenticate params' hash -> 200 (got {k3})",
      k3.1 == 200, true),
    ("R-f′ §4.6 (1) two session-proofs -> 401 authentication_failed (the proof is singular)",
      b5 == (401, "authentication_failed"), true),
    ("R-f′ §4.6 (2) no signature over the proof -> 401 authentication_failed",
      p1 == (401, "authentication_failed"), true),
    ("R-f′ §4.6 (2) the proof signed by another key -> 401 authentication_failed",
      p2 == (401, "authentication_failed"), true),
    ("R-f′ §4.6 (3) peer_id of another key, proved by this one -> 401 identity_mismatch",
      i1 == (401, "identity_mismatch"), true),
    ("R-f′ (7+§4.6.1) key_types excludes ours AND a reflected proof -> 400 unsupported_key_type",
      o1 == (400, "unsupported_key_type"), true),
    ("R-f′ §4.6 (1+2) reflected proof AND unsigned -> 401 authentication_failed",
      o2 == (401, "authentication_failed"), true),
    ("R-f′ §4.6 (2+3) unsigned AND another identity's peer_id -> 401 authentication_failed (not identity_mismatch)",
      o3 == (401, "authentication_failed"), true),
    ("R-f′ a refused authenticate does not establish", estR, false) ])

-- ── R-k: tag policy at ANY nesting depth, tag 55799 a member (§4.7, 0.8.2.29) ──
-- Audit-only for this peer: one recursive decoder rejects major type 6 for every tag
-- number, over the whole envelope. These rows PIN it. `Value` has no tag constructor,
-- so the tag head is SPLICED into the canonical bytes of an otherwise-valid frame
-- (definite-length CBOR counts items, not bytes, so the frame stays well-formed).

/-- Insert `ins` before the FIRST occurrence of `needle` in `hay` (`none` if absent). -/
def spliceBefore (hay needle ins : ByteArray) : Option ByteArray := Id.run do
  if needle.size == 0 || needle.size > hay.size then return none
  for i in [0 : hay.size - needle.size + 1] do
    if baEq (hay.extract i (i + needle.size)) needle then
      return some (hay.extract 0 i ++ ins ++ hay.extract i hay.size)
  return none

def rkRootData : Value := .map [(.text "rk", .text "ROOTMARK")]
def rkDeepMark : Value := .text "DEEPMARK"
def rkIncluded : Entity :=
  make "primitive/any" (.map [(.text "a", .map [(.text "b", .map [(.text "c", rkDeepMark)])])])

/-- An envelope payload: root carries `rkRootData`, one `included` entity carries the
marker three maps deep. -/
def rkPayload : ByteArray :=
  let root := make "primitive/any" rkRootData
  EntityCore.Codec.encode (.map [(.text "root", toCbor root),
    (.text "included", .map [(.bytes rkIncluded.hash, toCbor rkIncluded)])])

def rkAnswer (p : Option ByteArray) : Nat × String :=
  match p with
  | none => (0, "SPLICE SITE NOT FOUND")
  | some bs => match EntityCore.Wire.envelopeOfPayloadE bs with
    | .ok _ => (200, "decoded")
    | .error c => EntityCore.Wire.preAdmissionRefusal c

def rkCases : List (String × Bool × Bool) :=
  let tag0 := ByteArray.mk #[0xC0]
  let tag55799 := ByteArray.mk #[0xD9, 0xD9, 0xF7]
  [ ("R-k antecedent: the untagged frame decodes", rkAnswer (some rkPayload) == (200, "decoded"), true),
    -- PLANT K1: nested map values decode tag-TRANSPARENT (the check stops short of depth).
    ("R-k (1): tag 0 three maps deep inside an `included` entity's data -> 400 non_canonical_ecf",
      rkAnswer (spliceBefore rkPayload (EntityCore.Codec.encode rkDeepMark) tag0) == (400, "non_canonical_ecf"), true),
    -- PLANT K2: special-case tag 55799 (self-described CBOR) as transparent.
    ("R-k (2): tag 55799 wrapping a root's whole data -> 400 non_canonical_ecf",
      rkAnswer (spliceBefore rkPayload (EntityCore.Codec.encode rkRootData) tag55799) == (400, "non_canonical_ecf"), true) ]

-- ── R-l: 501 is reachable only AFTER check_permission (§6.5, 0.8.2.30) ─────────
-- Through the real dispatch: the tree implements get/put and not `frobnicate`.
-- §6.11(b): concurrent outbound request_ids on one connection are distinct.
-- PLANT C1: put back `modify` + a separate `get` in Conn.nextOutRequestId.
def outIdCases : IO (List (String × Bool × Bool)) := do
  let conn ← EntityCore.Peer.Conn.new
  let tasks ← (List.range 32).mapM fun _ =>
    IO.asTask (do
      let mut acc : Array String := #[]
      for _ in [0:500] do acc := acc.push (← conn.nextOutRequestId)
      pure acc) .dedicated
  let mut all : Array String := #[]
  for t in tasks do
    match ← IO.wait t with
    | .ok a => all := all ++ a
    | .error _ => pure ()
  let sorted := all.qsort (· < ·)
  let dups := (List.range (sorted.size - 1)).filter (fun i => sorted[i]! == sorted[i+1]!) |>.length
  pure [("§6.11(b) 32 tasks x 500 concurrent outbound request_ids are all distinct",
         all.size == 16000 && dups == 0, true)]

def rlCases : IO (List (String × Bool × Bool)) := do
  let p ← rdPeer
  -- PLANT L1: test the operation's existence before check_permission.
  let outside ← rdSend p [gV ["system/tree"] ["*", "/*/*"] ["get"]] "system/tree" "frobnicate"
  let inside ← rdSend p [gV ["system/tree"] ["*", "/*/*"] ["frobnicate"]] "system/tree" "frobnicate"
  -- R-l′ (stress test, 2026-10-01): R-l drives only system/tree, and R-d (4′) uses a
  -- COVERED caller. A caller check_permission refuses, at a registered handler with a
  -- VALID own grant and NO body. PLANT L1′: answer 501 for a bodiless handler before
  -- check_permission.
  let pl ← rdPeer
  let _ ← registerDemo pl "app/rl-nobody"
  let nobody ← rdSend pl EntityCore.Peer.discoveryFloor "app/rl-nobody" "run"
  pure [
    ("R-l′: uncovered caller at a bodiless handler WITH a valid own grant -> 403 capability_denied, never 501",
      nobody == (403, "capability_denied"), true),
    ("R-l: an unimplemented op OUTSIDE the caller's grant -> 403 capability_denied, never 501",
      outside == (403, "capability_denied"), true),
    ("R-l antecedent: the same op INSIDE the grant -> 501 unsupported_operation",
      inside == (501, "unsupported_operation"), true)
  ]

-- ── R-m: a peer_id's code is its key_type AND its hash_type (0.8.3.16) ──────────
-- §1.5 allocates hash_type 0x00 and 0x01 only; any other is 400 unsupported_key_type at
-- `authenticate`, ordered with the key types (§4.7 step 7) and so BEFORE §4.6's session
-- binding and signature (0.8.3.26 §4.6 step 3: "never reaches this step"). 400
-- invalid_request is kept for a peer_id that does not decode (§7.4); a digest of the
-- wrong length DECODES and is step 7. PLANTS:
--   M1 accept any hash_type that parses            → "R-m authenticate signed"
--   M2 check the form after the signature          → "R-m authenticate unsigned"
--   M3 drop the digest-length check (now in is_canonical_peer_id) → "R-m digest length"
def rmCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let ht7f := EntityCore.PeerId.formatPeerId 1 0x7f clientSelf.publicKey
  let aS ← rfAuth peer (← sessConn) true [("peer_id", .text ht7f)] [] [("peer_id", .text ht7f)]
  let aU ← rfAuth peer (← sessConn) false [("peer_id", .text ht7f)] [] [("peer_id", .text ht7f)]
  let short := EntityCore.PeerId.formatPeerId 1 0 (ByteArray.mk (Array.replicate 31 0))
  let d ← rfFresh peer [("peer_id", .text short)]
  pure [
    ("R-m authenticate signed: peer_id hash_type 0x7f -> 400 unsupported_key_type (step 7)",
      aS == (400, "unsupported_key_type"), true),
    -- Re-pinned 0.8.3.26 (§4.6 step 3), not counted: 401 authentication_failed -> step 7.
    ("R-m authenticate unsigned: peer_id hash_type 0x7f -> 400 unsupported_key_type (step 7 precedes the signature)",
      aU == (400, "unsupported_key_type"), true),
    ("R-m digest length: authenticate peer_id with a 31-byte identity digest -> 400 unsupported_key_type (step 7)",
      d == (400, "unsupported_key_type"), true) ]

-- ── R-n: check_path_permission on a null/non-capability authority DENIES; the
-- Level-2 property (§6.3, 0.8.3.17). AUDIT: no code change; these rows pin it.
-- PLANTS:
--   N1 a null/undecodable authority covers everything (peer-root) → "R-n (a)"
--   N1b drop the capability-type check in checkPathPermission       → "R-n (a)" (its non-capability
--       authority carries a COVERING grants array, so only the type can refuse it)
--   N2 resolve the path's existence before check_caller_path       → "R-n (b)"
def rnCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let pat := "system/tree"
  let path := localAbs peer "app/a/x"
  let nullA := checkPathPermission peer.localPeer "get" path default pat
  let notCap := checkPathPermission peer.localPeer "get" path
    (make "primitive/any" (.map [(.text "grants", .array [gV ["system/tree"] ["app/a/*"] ["get"]])])) pat
  let realCap := checkPathPermission peer.localPeer "get" path (tokenWith [gV ["system/tree"] ["app/a/*"] ["get"]]) pat
  -- (b) same caller, no authority over app/a/: an EXISTING path and an ABSENT one.
  let f ← newRA ["get"] ["app/c/*"]
  let present := outcomeAnswer (← f.get "app/a/x")
  let absent := outcomeAnswer (← f.get "app/a/never-bound")
  pure [
    ("R-n (a): a null and a non-capability authority DENY (a real grant over the path ALLOWS)",
      !nullA && !notCap && realCap, true),
    ("R-n (b): uncovered EXISTING and ABSENT paths answer byte-identical 403 capability_denied",
      present == absent && present == (403, "capability_denied"), true) ]

-- ── R-o (the envelope's own signature is not ingested, 0.8.3.18) is DELETED with
-- dispatcher-level ingestion (revision 11, D8, 2026-10-11): nothing an envelope carries is
-- ingested now; m11Cases D8 holds that.

-- ── live-loopback helpers (R-h, R-j) ─────────────────────────────────────────
-- EVERY CALL BELOW THAT COULD HANG IS BOUNDED (the go vanguard's lesson: an unbounded
-- precondition turns a plant into a stuck binary instead of a named FAIL).

/-- `act`, bounded: `none` if it has not finished (or it threw) within `ms`. -/
def within {α : Type} (ms : Nat) (act : IO α) : IO (Option α) := do
  let p : IO.Promise (Option α) ← IO.Promise.new
  let _ ← IO.asTask (do let r ← act; p.resolve (some r)) .dedicated
  let _ ← IO.asTask (do IO.sleep (UInt32.ofNat ms); p.resolve none) .dedicated
  pure ((← IO.wait p.result?).getD none)

/-- The two ends of a loopback SESSION, (responder, initiator): the key exchange is run
for real by both halves of `Session` (§4.0), so every row driven over it is driven
inside the encrypted session, as the wire now is. -/
def loopPair : IO (SessionIO × SessionIO) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let ct ← IO.asTask (do
    let c ← EntityCore.Net.tcpConnect port
    let s? ← EntityCore.Session.initiatorHandshake c
    pure (c, s?)) .dedicated
  let s ← EntityCore.Net.tcpAccept lfd
  EntityCore.Net.tcpClose lfd
  let cnt ← IO.mkRef 0
  let rs ← EntityCore.Session.responderHandshake s cnt
  let (c, cs) ← IO.ofExcept (← IO.wait ct)
  match rs, cs with
  | some r, some i => pure (← SessionIO.new s r cnt, ← SessionIO.new c i (← IO.mkRef 0))
  | _, _ => throw (IO.userError "loopback session handshake failed")

def nowN : IO Nat := do pure (← EntityCore.Net.nowMs ()).toNat

/-- Write one frame on a session (the test is the other end). -/
def cWrite (c : SessionIO) (env : Envelope) : IO Unit := do
  tRecord env   -- -K fixture: the off-protocol signer records what it signed
  let _ ← EntityCore.Session.sendFrame c env

/-- Write raw frame-stream bytes on a session, as `DATA`. -/
def cRaw (c : SessionIO) (bytes : ByteArray) : IO Unit := do
  -- -K fixture: a frame whose payload decodes carries roots the test signed; record them.
  if bytes.size > 4 then
    if let .ok env := EntityCore.Wire.envelopeOfPayloadE (bytes.extract 4 bytes.size) then tRecord env
  let _ ← EntityCore.Session.sendStream c bytes

/-- Read one frame from a session: `none` on its end (CLOSE, EOF, a failure) or an
undecodable frame. -/
def cRead (c : SessionIO) : IO (Option Envelope) := do
  match ← EntityCore.Session.readFrame c with
  | .payload p => pure (EntityCore.Wire.envelopeOfPayload p)
  | _ => pure none

def cClose (c : SessionIO) : IO Unit := EntityCore.Net.tcpClose c.fd

def mkReq (rid : String) : Envelope :=
  { root := tExec rid "system/validate/echo" "echo"
              (make "primitive/any" (.map [(.text "x", .uint 1)])) clientSelf.identityHash none,
    included := [] }

def mkResp (rid : String) : Envelope :=
  { root := EntityCore.Wire.makeResponse rid 200 (make "primitive/any" (.map [])), included := [] }

/-- (request_id, status) of a frame read from `c`, bounded; `none` = nothing (the session
ended, or a timeout — `eofWithin` tells them apart). -/
def readIdStatus (c : SessionIO) (ms : Nat) : IO (Option (String × Nat)) := do
  match ← within ms (cRead c) with
  | some (some env) => pure (some ((textField env.root "request_id").getD "?",
                                    ((uintField env.root "status").getD 0).toNat))
  | _ => pure none

/-- How a session's read ended within `ms`: "closed" (the other end's CLOSE), "eof"
(the transport ended), "failed", "frame", or "timeout". -/
def endWithin (c : SessionIO) (ms : Nat) : IO String := do
  match ← within ms (EntityCore.Session.readFrame c) with
  | some .closed => pure "closed"
  | some .eof => pure "eof"
  | some .failed => pure "failed"
  | some (.payload _) => pure "frame"
  | some _ => pure "other"
  | none => pure "timeout"

/-- Did the session end (the other end's CLOSE, or its transport ending) within `ms`? -/
def eofWithin (c : SessionIO) (ms : Nat) : IO Bool := do
  let e ← endWithin c ms
  pure (e == "closed" || e == "eof" || e == "failed")

/-- Dial `peer`, served by the REAL `Transport.serveConnection`, over loopback: the key
exchange, then the responder's first frame. -/
def peerSession (peer : EntityCore.Peer.Peer) : IO (SessionIO × Option Envelope) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection peer s) .dedicated
  let c ← EntityCore.Net.tcpConnect port
  let some sess ← EntityCore.Session.initiatorHandshake c
    | throw (IO.userError "peerSession: the key exchange failed")
  let sio ← SessionIO.new c sess (← IO.mkRef 0)
  let first ← within 3000 (cRead sio)
  pure (sio, first.getD none)

/-- `authenticate` as `k` on a session from `peerSession`: (status, code). -/
def cAuth (c : SessionIO) (k : EntityCore.Identity.Self) : IO (Nat × String) := do
  cWrite c (authEnvFor k c.binding)
  match ← within 3000 (cRead c) with
  | some (some env) => pure (((uintField env.root "status").getD 0).toNat,
      ((field env.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")
  | _ => pure (0, "NO FRAME")

/-- A session to `peer` after the key exchange and the first frame, NOT authenticated. -/
def rawSession (peer : EntityCore.Peer.Peer) : IO (SessionIO × Option Envelope) := peerSession peer

/-- A session to `peer` established as `k` (default `clientSelf`). -/
def estSession (peer : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self := clientSelf) :
    IO SessionIO := do
  let (c, _) ← peerSession peer
  let _ ← cAuth c k
  pure c

def isTimedOut : Option EntityCore.Peer.OutboundResult → Bool
  | some .timedOut => true | _ => false
def isReply : Option EntityCore.Peer.OutboundResult → Bool
  | some (.reply _) => true | _ => false

-- ── R-h: deadline_ms on dispatch-outbound, enforced at the REQUEST layer ─────────
-- (GUIDE-CONFORMANCE §7a.1b; §6.11(c).) The TRANSPORT rows drive the real
-- `outboundWithin` over a live loopback socket, with the real read loop routing the
-- replies: the test plays a reentry target that never answers, or answers one of two
-- staggered calls. The HANDLER rows drive the real dispatch with a stub seam (a
-- live dispatch-outbound reentry needs a whole second handshake; the handler's part is
-- the validation, the hand-off of the value, and the mapping of expiry to a code).

def rhTransport : IO (List (String × Bool × Bool)) := do
  let (s, c) ← loopPair
  -- the test end plays the session's peer `ySelf`, and signs and names what it answers (§3.3)
  let cio ← EntityCore.Transport.ConnIO.new s none (some (← IO.mkRef (some ySelf.peerEntity)))
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio (fun _ => pure ())) .dedicated
  -- (1) the anti-vacuity control: a never-answering target, deadline 300 ms.
  -- PLANT H1: ignore the deadline (the call then hangs — bounded at 3 s).
  let t0 ← nowN
  let r1 ← within 3000 (EntityCore.Transport.outboundWithin cio (mkReq "h1") (some 300))
  let e1 := (← nowN) - t0
  -- PLANT H3: leave the pending entry in place on expiry.
  let stale := (← cio.pending.atomically get).any (·.1 == "h1")
  -- (2) the discriminator: A (300 ms) and B (1500 ms) on ONE connection; the target
  -- answers B at ~600 ms, between the two. PLANT H2: one connection-wide timer — the
  -- first expiry fails every pending call.
  let t2 ← nowN
  let ta ← IO.asTask (within 4000 (EntityCore.Transport.outboundWithin cio (mkReq "hA") (some 300))) .dedicated
  let tb ← IO.asTask (within 4000 (EntityCore.Transport.outboundWithin cio (mkReq "hB") (some 1500))) .dedicated
  -- three frames: (1)'s never-answered h1 is still first in the stream, then hA and hB
  let got ← within 2000 (do let a ← cRead c; let b ← cRead c; let d ← cRead c; pure [a, b, d])
  let reqB := ((got.getD []).filterMap id).find? (fun e => textField e.root "request_id" == some "hB")
  let el ← nowN
  if el < t2 + 600 then IO.sleep (UInt32.ofNat (t2 + 600 - el))
  match reqB with
  | some rq => cWrite c (EntityCore.Transport.sealResponse (some ySelf) (some (envelopeName rq)) (mkResp "hB"))
  | none => pure ()
  let ra := match ← IO.wait ta with | .ok r => r | .error _ => none
  let ea := (← nowN) - t2
  let rb := match ← IO.wait tb with | .ok r => r | .error _ => none
  cClose c
  pure [
    ("R-h (1): a never-answering target times out with timedOut near the 300 ms deadline",
      isTimedOut r1 && e1 ≥ 300 && e1 < 1500, true),
    ("R-h: the pending entry is removed on expiry (a late reply is dropped, not mis-routed)",
      stale, false),
    ("R-h (2): two staggered deadlines on one connection — the 300 ms call expires",
      isTimedOut ra, true),
    ("R-h (2): ... and the 1500 ms call answered at ~600 ms SUCCEEDS (the timer is the call's)",
      isReply rb, true),
    ("R-h (2): the first call expired at its own deadline, not at the second's",
      ea < 1400, true)
  ]

/-- A stub seam recording the deadline it was handed and answering `res`. -/
def stubConn (res : EntityCore.Peer.OutboundResult) : IO (EntityCore.Peer.Conn × IO.Ref (Option (Option Nat))) := do
  -- ESTABLISHED (Q-R R8, 2026-10-03): dispatch-outbound is only reachable on a handshaken
  -- connection; this stub was a never-handshaken one served 200. Re-pointed, not counted.
  let conn ← establishedConn
  -- No remote peer_id: these rows are about the deadline's hand-off, so the onward target
  -- stays the local peer (a relative target's destination is the session's peer, §1.4).
  conn.remotePeerId.set none
  let seen ← IO.mkRef none
  conn.outbound.set (some (fun _ d => do seen.set (some d); pure res))
  pure (conn, seen)

def rhParams (deadline : Option Value) : Entity :=
  make "primitive/any" (.map ([ (.text "target", .text "system/validate/echo"),
    (.text "operation", .text "echo"), (.text "value", .map [(.text "x", .uint 1)]) ]
    ++ (match deadline with | some d => [(.text "deadline_ms", d)] | none => [])))

def rhHandler : IO (List (String × Bool × Bool)) := do
  let peer ← rdPeer
  let dout := "system/validate/dispatch-outbound"
  -- the default session names no remote peer_id, so a relative target stays local
  let send (d : Option Value) (conn? : Option EntityCore.Peer.Conn := none) : IO (Nat × String) := do
    let c ← match conn? with
      | some c => pure c
      | none => do let c ← establishedConn; c.remotePeerId.set none; pure c
    rdSendParams peer EntityCore.Peer.openGrantsScope dout "dispatch" (rhParams d) (some c)
  -- PLANT H4: treat 0 as absent.
  let r0 ← send (some (.uint 0))
  let rT ← send (some (.text "500"))
  -- PLANT H5: clamp to the ceiling instead of refusing.
  let rBig ← send (some (.uint 600001))
  let rMax ← send (some (.uint 600000))
  -- PLANT H6: map expiry to the generic 503 (service_unavailable; no_outbound_seam until X-10).
  let (cE, _) ← stubConn .timedOut
  let rE ← send (some (.uint 250)) (some cE)
  -- PLANT H7: do not hand deadline_ms to the seam.
  let (cP, seenP) ← stubConn (.reply (mkResp "x"))
  let rP ← send (some (.uint 250)) (some cP)
  let (cA, seenA) ← stubConn (.reply (mkResp "x"))
  let rA ← send none (some cA)
  pure [
    ("R-h (3): deadline_ms = 0 -> 400 invalid_params", r0 == (400, "invalid_params"), true),
    ("R-h: a non-integer deadline_ms -> 400 invalid_params", rT == (400, "invalid_params"), true),
    ("R-h (4): deadline_ms above the 600000 ms ceiling -> 400 invalid_params, never clamped",
      rBig == (400, "invalid_params"), true),
    ("R-h (4) antecedent: deadline_ms AT the ceiling is honoured (reaches the seam)",
      rMax == (503, "service_unavailable"), true),
    ("R-h: expiry of the request's deadline -> 503 recv_timeout", rE == (503, "recv_timeout"), true),
    ("R-h: deadline_ms is handed to the seam as the request's deadline",
      rP.1 == 200 && (← seenP.get) == some (some 250), true),
    ("R-h: absent deadline_ms is unchanged (no deadline handed to the seam)",
      rA.1 == 200 && (← seenA.get) == some none, true)
  ]

-- ── R-j: §4.11 — where the close is a choice, it is BOUNDED by what is in flight ──
-- The coordinator's option (b): count ADMITTED requests; an oversize frame with any in
-- flight is answered 413, its declared length discarded, and the loop continues; on an
-- idle connection the close stays. Driven over a live loopback socket against the real
-- read loop; the test is the client. The truncated arm is unchanged and not driven.

/-- Serve `s` with the real read loop; each EXECUTE is answered 200 after `delayMs`. -/
def rjServe (s : SessionIO) (delayMs : Nat) : IO Unit := do
  let cio ← EntityCore.Transport.ConnIO.new s
  let onExecute (env : Envelope) : IO Unit := do
    IO.sleep (UInt32.ofNat delayMs)
    let _ ← EntityCore.Transport.writeFramed cio (mkResp ((textField env.root "request_id").getD ""))
  let _ ← IO.asTask (do
    let _ ← EntityCore.Transport.readLoop cio onExecute
    EntityCore.Session.sendClose s
    EntityCore.Transport.failPending cio .closed
    EntityCore.Net.tcpClose s.fd) .dedicated
  pure ()

def oversizeHeader : ByteArray := EntityCore.Net.be32 (EntityCore.Wire.maxFrame + 1)

def rjCases : IO (List (String × Bool × Bool)) := do
  -- in flight: a slow request is admitted, then an oversize frame, then one more.
  let (s, c) ← loopPair
  rjServe s 400
  -- Build the oversize frame BEFORE the slow request goes out. Built after it, a starved
  -- host could take longer than the handler's 400 ms to allocate it, `slow-1` would finish
  -- first, and the peer would correctly read the oversize prefix as IDLE (413 + close) and
  -- never answer `after-1`. That was a race in this test, not in the peer (2026-10-02).
  let oversize := oversizeHeader ++ ByteArray.mk (Array.replicate (EntityCore.Wire.maxFrame + 1) 0)
  let _ ← within 5000 (do
    cWrite c (mkReq "slow-1")
    cRaw c oversize
    cWrite c (mkReq "after-1"))
  let mut got : List (String × Nat) := []
  for _ in [0:3] do
    match ← readIdStatus c 3000 with
    | some f => got := got ++ [f]
    | none => pure ()
  cClose c
  -- idle: one request completes, THEN an oversize prefix (no body is ever sent).
  let (s2, c2) ← loopPair
  rjServe s2 0
  cWrite c2 (mkReq "q-1")
  let q1 ← readIdStatus c2 3000
  cRaw c2 oversizeHeader
  let r413 ← readIdStatus c2 3000
  let closed ← eofWithin c2 2000
  cClose c2
  pure [
    -- PLANT J1: restore the unconditional close on oversize.
    ("R-j: oversize with a request in flight -> the 413 arrives", got.contains ("", 413), true),
    ("R-j: ... AND the admitted in-flight request still gets its response",
      got.contains ("slow-1", 200), true),
    -- PLANT J2: discard one byte short of the declared length.
    ("R-j: ... and the stream resynchronizes: a later request is answered",
      got.contains ("after-1", 200), true),
    ("R-j idle antecedent: a completed request, then oversize -> 413",
      q1 == some ("q-1", 200) && r413 == some ("", 413), true),
    -- PLANT J3: always drain. PLANT J4: never decrement the in-flight count.
    ("R-j idle: with nothing in flight the oversize prefix still CLOSES the connection", closed, true)
  ]

-- ── R-x: every non-canonical ECF frame is 400 non_canonical_ecf (§1.11, §4.7, §4.11;
-- ECF §6.3, §9.2; required since 0.8.2.27, tag positions widened to the whole frame at
-- 0.8.3.23) ─────────────────────────────────────────────────────────────────────
-- DRIVEN OVER A SOCKET through the REAL admission path: each frame is written raw to a
-- loopback connection served by `Transport.serveConnection` (read loop →
-- `envelopeOfPayloadE` → `refusePreAdmission` → `dispatch`) and the coded response read
-- back. The base frame is a valid `hello` EXECUTE, admitted pre-authentication (the
-- control answers 200). After each refusal the SAME connection is sent a canonical hello,
-- which must be served: the stream stayed synchronized. Mirrors go's
-- non_canonical_ecf_test.go. PLANTS (each must redden the named rows):
--   X1 map one member (indefinite length) back to invalid_request → "R-x wire: indefinite …"
--   X2 let a non-minimal integer decode (strict pass)  → "R-x codec: non-minimal …" (the
--      re-encode compare still refuses it on the wire); X2a = X2 + no compare → wire rows
--   X3 tag-transparent strict pass ("tags in data only" cannot be expressed in a
--      position-blind decoder; this is its superset)   → "R-x codec: tag …"; X3a = X3 + no
--      compare → wire tag rows
--   X4 drop the re-encode compare                      → "R-x wire: non-canonical NaN …"

/-- Encode `v` with minimal heads but every map's pairs IN THE GIVEN ORDER, duplicates
kept — the one thing `Codec.encode` refuses to do. Scalars go through `Codec.encode`. -/
partial def rawEnc : Value → ByteArray
  | .array xs => EntityCore.Codec.buildHead 4 (UInt64.ofNat xs.length)
      ++ xs.foldl (fun acc x => acc ++ rawEnc x) ByteArray.empty
  | .map kvs => EntityCore.Codec.buildHead 5 (UInt64.ofNat kvs.length)
      ++ kvs.foldl (fun acc kv => acc ++ rawEnc kv.1 ++ rawEnc kv.2) ByteArray.empty
  | v => EntityCore.Codec.encode v

/-- Replace the FIRST occurrence of `needle` in `hay` by `repl` (`none` if absent). -/
def spliceReplace (hay needle repl : ByteArray) : Option ByteArray := Id.run do
  if needle.size == 0 || needle.size > hay.size then return none
  for i in [0 : hay.size - needle.size + 1] do
    if baEq (hay.extract i (i + needle.size)) needle then
      return some (hay.extract 0 i ++ repl ++ hay.extract (i + needle.size) hay.size)
  return none

def bytesOf (l : List UInt8) : ByteArray := ByteArray.mk l.toArray
def encV (v : Value) : ByteArray := EntityCore.Codec.encode v

def rxSelf : EntityCore.Identity.Self := selfOfByte 0x71

/-- The base frame is `connect:renew` on an established session (§4.4): no author, its
params read by nothing, so `xfloat` (1.5), `xint` (5), `xnan` (NaN), `xbytes` and
`protocols` are fields nothing interprets — MUST-ignore — giving the float, NaN, bytes,
array and small-integer members a unique splice site inside `data`. The NaN row splices
one NaN for another, so the content_hash still verifies and the only defect left is the
encoding. -/
def rxParams : Entity := make "primitive/any" (.map
  [ (.text "xbytes", .bytes (ByteArray.mk (Array.replicate 32 0x5a))),
    (.text "protocols", .array [.text "entity-core/1.0"]),
    (.text "timestamp", .uint 1700000000000),
    (.text "xfloat", .float 1.5), (.text "xint", .uint 5), (.text "xnan", .float (0.0 / 0.0)) ])

def rxExec (rid : String) : Entity := make "system/protocol/execute" (.map
  [ (.text "request_id", .text rid), (.text "uri", .text "system/protocol/connect"),
    (.text "operation", .text "renew"), (.text "params", toCbor rxParams) ])

def rxHello (rid : String) : ByteArray :=
  encV (envelopeToCbor { root := rxExec rid, included := [] })

/-- `v` with the value at text key `k` replaced by `f` of it. -/
def vAt (k : String) (f : Value → Value) : Value → Value
  | .map kvs => .map (kvs.map (fun kv => match kv.1 with
      | .text s => if s == k then (kv.1, f kv.2) else kv
      | _ => kv))
  | v => v

def vPairs (f : List (Value × Value) → List (Value × Value)) : Value → Value
  | .map kvs => .map (f kvs)
  | v => v

def onRoot (f : Value → Value) : Value → Value := vAt "root" f
def onExec (f : Value → Value) : Value → Value := onRoot (vAt "data" f)
def onParams (f : Value → Value) : Value → Value := onExec (vAt "params" (vAt "data" f))

/-- Decode the canonical base frame (maps in ECF order), apply `f`, re-encode RAW. -/
def rxMut (rid : String) (f : Value → Value) : Option ByteArray :=
  match EntityCore.Codec.decode (rxHello rid) with
  | .ok v => some (rawEnc (f v))
  | .error _ => none

def dupKey (k : String) (kvs : List (Value × Value)) : List (Value × Value) :=
  kvs ++ kvs.filter (fun kv => match kv.1 with | .text s => s == k | _ => false)

/-- (member, position, frame, expected code — "" = admitted 200, request_id the answer
must carry — "" = uncorrelated allowed). -/
def rxCases : List (String × String × Option ByteArray × String × String) :=
  let proto := encV (.text "entity-core/1.0")
  let uri := encV (.text "system/protocol/connect")
  let typ := encV (.text "system/protocol/execute")
  let rid (r : String) := encV (.text r)
  let xint := encV (.text "xint") ++ bytesOf [0x05]
  let xfloat := encV (.text "xfloat") ++ bytesOf [0xf9, 0x3e, 0x00]
  let xnan := encV (.text "xnan") ++ bytesOf [0xf9, 0x7e, 0x00]
  let nce := "non_canonical_ecf"
  let trunc := rxHello "rx-trunc"
  let frame (r : String) := rxHello r
  [ ("canonical (control)", "-", some (frame "rx-ok"), "", "rx-ok"),
    ("truncated item (does not decode)", "whole frame", some (trunc.extract 0 (trunc.size - 3)), "invalid_request", ""),
    ("trailing bytes (does not decode)", "whole frame", some (frame "rx-trail" ++ bytesOf [0x00]), "invalid_request", ""),
    ("reserved additional-info 0x1c (does not decode)", "data (xint -> 1c)",
      spliceReplace (frame "rx-rsv") xint (encV (.text "xint") ++ bytesOf [0x1c]), "invalid_request", ""),
    ("tag", "data (params.protocols[0])",
      spliceReplace (frame "rx-tag-d") proto (bytesOf [0xc0] ++ proto), nce, "rx-tag-d"),
    ("tag", "envelope (tag 32 on uri)",
      spliceReplace (frame "rx-tag-e") uri (bytesOf [0xd8, 0x20] ++ uri), nce, "rx-tag-e"),
    ("tag", "envelope (tag on request_id)",
      spliceReplace (frame "rx-tag-e2") (rid "rx-tag-e2") (bytesOf [0xc0] ++ rid "rx-tag-e2"), nce, "rx-tag-e2"),
    ("tag", "entity wrapper (tag on root.type)",
      spliceReplace (frame "rx-tag-w") typ (bytesOf [0xc0] ++ typ), nce, "rx-tag-w"),
    ("tag 55799", "whole frame", some (bytesOf [0xd9, 0xd9, 0xf7] ++ frame "rx-tag-f"), nce, "rx-tag-f"),
    ("non-minimal integer", "data (xint 5 as 18 05)",
      spliceReplace (frame "rx-nmi-d") xint (encV (.text "xint") ++ bytesOf [0x18, 0x05]), nce, "rx-nmi-d"),
    ("non-minimal length", "data (protocols array 98 01)",
      spliceReplace (frame "rx-nml-d") (bytesOf [0x81] ++ proto) (bytesOf [0x98, 0x01] ++ proto), nce, "rx-nml-d"),
    ("non-minimal length", "envelope (request_id text 78 len)",
      spliceReplace (frame "rx-nml-e") (rid "rx-nml-e") (bytesOf [0x78, 8] ++ "rx-nml-e".toUTF8), nce, "rx-nml-e"),
    ("non-minimal length", "whole frame (top map b8 n)",
      (let b := frame "rx-nml-f"; some (bytesOf [0xb8, b[0]! &&& 0x1f] ++ b.extract 1 b.size)), nce, "rx-nml-f"),
    ("indefinite length", "data (protocols 9f..ff)",
      spliceReplace (frame "rx-ind-d") (bytesOf [0x81] ++ proto) (bytesOf [0x9f] ++ proto ++ bytesOf [0xff]), nce, "rx-ind-d"),
    ("indefinite length", "envelope (request_id 7f..ff)",
      spliceReplace (frame "rx-ind-e") (rid "rx-ind-e") (bytesOf [0x7f] ++ rid "rx-ind-e" ++ bytesOf [0xff]), nce, "rx-ind-e"),
    ("indefinite length", "whole frame (top map bf..ff)",
      (let b := frame "rx-ind-f"; some (bytesOf [0xbf] ++ b.extract 1 b.size ++ bytesOf [0xff])), nce, "rx-ind-f"),
    ("keys out of order", "data (params.data reversed)", rxMut "rx-ord-d" (onParams (vPairs List.reverse)), nce, "rx-ord-d"),
    ("keys out of order", "envelope (execute data reversed)", rxMut "rx-ord-e" (onExec (vPairs List.reverse)), nce, "rx-ord-e"),
    ("keys out of order", "entity wrapper (root reversed)", rxMut "rx-ord-w" (onRoot (vPairs List.reverse)), nce, "rx-ord-w"),
    ("duplicate key", "data (params.data xbytes twice)", rxMut "rx-dup-d" (onParams (vPairs (dupKey "xbytes"))), nce, "rx-dup-d"),
    ("duplicate key", "envelope (request_id twice)", rxMut "rx-dup-e" (onExec (vPairs (dupKey "request_id"))), nce, "rx-dup-e"),
    ("non-shortest float", "data (1.5 as fb)",
      spliceReplace (frame "rx-flt-d") xfloat (encV (.text "xfloat") ++ bytesOf [0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]), nce, "rx-flt-d"),
    ("non-canonical NaN", "data (xnan f9 7e00 -> f9 7e01)",
      spliceReplace (frame "rx-nan-d") xnan (encV (.text "xnan") ++ bytesOf [0xf9, 0x7e, 0x01]), nce, "rx-nan-d"),
    -- UNSURE members (the text names neither; classified as go did — see the recipe).
    -- RE-PINNED by P-6 (post-0.8.3.23 proposal, 2026-10-03): invalid UTF-8 is well-formed
    -- CBOR (a validity failure) → non_canonical_ecf, correlated. Was invalid_request.
    ("invalid UTF-8 (P-6: well-formed, not ECF)", "data (protocols[0])",
      spliceReplace (frame "rx-utf-d") proto ((proto.extract 0 (proto.size - 1)).push 0xff), nce, "rx-utf-d"),
    ("undefined f7 (P-6: not ECF)", "data (xint -> f7)",
      spliceReplace (frame "rx-und-d") xint (encV (.text "xint") ++ bytesOf [0xf7]), nce, "rx-und-d"),
    ("simple(16) f0 (P-6: unassigned simple, not ECF)", "data (xint -> f0)",
      spliceReplace (frame "rx-smp-d") xint (encV (.text "xint") ++ bytesOf [0xf0]), nce, "rx-smp-d") ]

/-- Write `payload` as one frame and read one response back, bounded:
(status, code, request_id), or `none` when no frame came back. -/
def rxSendRead (c : SessionIO) (payload : ByteArray) : IO (Option (Nat × String × String)) := do
  -- -K fixture: a payload that decodes is an envelope the test signed; record its roots.
  if let .ok env := EntityCore.Wire.envelopeOfPayloadE payload then tRecord env
  cRaw c (EntityCore.Net.be32 payload.size ++ payload)
  match ← within 3000 (cRead c) with
  | some (some env) =>
    pure (some (((uintField env.root "status").getD 0).toNat,
                ((field env.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "",
                (textField env.root "request_id").getD ""))
  | _ => pure none

def rxShow : Option (Nat × String × String) → String
  | some (s, c, r) => s!"{s} {c} rid={r}"
  | none => "NO FRAME"

/-- The partition at the CODEC: every member is the non-canonical class, every
does-not-decode input is not, and canonical bytes decode. PLANTS X2 / X3 (the strict
pass's member tests) redden their rows here even while the re-encode compare keeps the
wire answer right. -/
def rxCodecRows : List (String × Bool × Bool) :=
  let cls (b : List UInt8) : String := match EntityCore.Codec.decode (bytesOf b) with
    | .ok _ => "accepted"
    | .error e => if e.isNonCanonical then "non-canonical" else "does-not-decode"
  -- the strict pass names the member (not the compare's generic cause)
  let strictNames (b : List UInt8) (pfx : String) : Bool := match EntityCore.Codec.decode (bytesOf b) with
    | .error e => e.message.startsWith pfx
    | .ok _ => false
  let nc : List (String × List UInt8) :=
    [ ("non-minimal uint 18 05", [0x18, 0x05]), ("non-minimal nint 38 05", [0x38, 0x05]),
      ("non-minimal length 78 01 61", [0x78, 0x01, 0x61]), ("indefinite array 9f 01 ff", [0x9f, 0x01, 0xff]),
      ("indefinite text 7f 61 61 ff", [0x7f, 0x61, 0x61, 0xff]),
      ("keys out of order {bb, a}", [0xa2, 0x62, 0x62, 0x62, 0x01, 0x61, 0x61, 0x02]),
      ("duplicate key", [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]), ("tag 0", [0xc0, 0x60]),
      ("tag 55799 around a uint", [0xd9, 0xd9, 0xf7, 0x01]),
      ("float 1.0 as fa", [0xfa, 0x3f, 0x80, 0, 0]), ("NaN payload f9 7e01", [0xf9, 0x7e, 0x01]),
      ("negative NaN f9 fe00", [0xf9, 0xfe, 0x00]), ("unassigned simple value f0 (simple 16)", [0xf0]),
      ("undefined f7", [0xf7]), ("two-byte simple f8 20", [0xf8, 0x20]),
      -- P-6 (2026-10-03): moved from does-not-decode.
      ("invalid UTF-8 (P-6)", [0x61, 0xff]) ]
  let dnd : List (String × List UInt8) :=
    [ ("truncated text", [0x62, 0x61]), ("reserved additional info 0x1c", [0x1c]),
      ("lone break ff", [0xff]), ("simple value < 32 in f8", [0xf8, 0x10]),
      ("trailing bytes", [0x01, 0x01]), ("indefinite text with a byte-string chunk", [0x7f, 0x41, 0x61, 0xff]),
      ("tag then truncation", [0xc0, 0x62, 0x61]), ("indefinite uint 1f", [0x1f]),
      ("non-minimal integer, then the array is truncated", [0x82, 0x18, 0x05]) ]
  let ok : List (String × List UInt8) :=
    [ ("1.0 as f9 3c00", [0xf9, 0x3c, 0x00]), ("sorted map {a:2, bb:1}", [0xa2, 0x61, 0x61, 0x02, 0x62, 0x62, 0x62, 0x01]),
      ("null f6", [0xf6]) ]
  nc.map (fun (w, b) => (s!"R-x codec: {w} -> non-canonical", cls b == "non-canonical", true))
  ++ dnd.map (fun (w, b) => (s!"R-x codec: {w} -> does not decode", cls b == "does-not-decode", true))
  ++ ok.map (fun (w, b) => (s!"R-x codec antecedent: canonical {w} decodes", cls b == "accepted", true))
  ++ [ ("R-x codec: the STRICT pass names a non-minimal integer (not only the compare)",
          strictNames [0x18, 0x05] "non-minimal", true),
       ("R-x codec: the STRICT pass names a tag (not only the compare)",
          strictNames [0xc0, 0x60] "major-type-6", true) ]

def rxWire : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let selfOk := match EntityCore.Codec.decode (rxHello "rx-self") with
    | .ok v => baEq (rawEnc v) (rxHello "rx-self")
    | .error _ => false
  let mut rows : List (String × Bool × Bool) :=
    [("R-x antecedent: rawEnc reproduces the canonical base frame (key-order rows are meaningful)", selfOk, true)]
  for (member, pos, frame?, code, rid) in rxCases do
    let c ← estSession peer
    let ans ← match frame? with
      | some f => rxSendRead c f
      | none => pure none
    let ok1 := match ans with
      | some (st, cd, r) => (if code == "" then st == 200 else st == 400 && cd == code) && (rid == "" || r == rid)
      | none => false
    let mut after := "-"
    let mut ok2 := true
    if code != "" then
      let b ← rxSendRead c (rxHello "rx-after")
      after := rxShow b
      ok2 := match b with | some (200, _, "rx-after") => true | _ => false
    cClose c
    let want := (if code == "" then "200" else s!"400 {code}") ++ (if rid == "" then "" else s!" rid={rid}")
    IO.println s!"RX | {member} | {pos} | {rxShow ans} | after: {after}"
    rows := rows ++ [(s!"R-x wire: {member} @ {pos} -> {want}, then the stream serves", ok1 && ok2, true)]
  pure rows

-- ── R-u: one peer-id per identity (§1.5 "One form per key_type", 0.8.3.21) ──────
-- A value that decodes as a peer-id in a hash_type other than its key_type's canonical
-- one is NOT a peer-id: refused at hello (§4.7 step 7) and authenticate (§4.6 step 3's
-- place) with 400 unsupported_key_type, at mint with 400 unsupported_key_type /
-- invalid_request (§3.6 rule 1), as an absolute path's first segment with 400
-- invalid_path (§5.4), and in a received capability's `peers` scope — or as the
-- dispatch target — it satisfies no grant (§3.6 rule 2, §5.2). Arch's proposal-§4 cases
-- (1)–(7) plus (8), each dispatch case at check_permission AND the §1.4 PD-2 gate.
-- Replaces R-g (14) and R-T (14). Mirrors go's one_form_test.go. PLANTS:
--   U1 accept the SHA-256 form at authenticate (step 7 back to allocatedHashType) → "R-u (1b)"
--   U2 skip peers_scope_readable on exclude only        → "R-u (3)"
--   U3 skip the target predicate                        → "R-u (2)"
--   U4 keep a canonicalizing arm (a SHA-256 value matches its identity-form peer) → "R-u (4)"
--   U5 skip the form test in validate_absolute_path     → "R-u (7)" (pathFlexOk + the wire row)
--   U6 deny everything (peersMatch false)               → "R-u (5)" + the inbound/PD-2 positives

/-- `authenticate` as `clientSelf` over a session from `rawSession`: (whether the
responder's first frame was its hello — 200 — or not, the authenticate status). -/
def q5Establish (c : SessionIO × Option Envelope) : IO (Nat × Nat) := do
  let hs := match c.2 with
    | some env => if env.root.typ == "system/protocol/connect/hello" then 200 else 0
    | none => 0
  let (st, _) ← cAuth c.1 clientSelf
  pure (hs, st)

/-- Fix-up F1 (2026-10-11): `capability:request` is bounded by the caller's MATCHED policy
entry (landed §6.2 step 3). A peer as created matches the local peer to its owner token
(`peers [self]`) and everyone else to `default` = the discovery floor, so a readability row
whose antecedent asks for more than that would now be refused for policy, not for the
defect under test. Such a row's peer gets an exact entry for `key` that bounds nothing
the row asks — re-pointed, not counted. -/
def fxWidePolicy (peer : EntityCore.Peer.Peer) (key : ByteArray) : IO Unit :=
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/capability/policy/" ++ hex key)
    (make "system/capability/policy-entry" (.map
      [(.text "peer_pattern", .text (hex key)), (.text "grants", .array EntityCore.Peer.openGrantsScope)]))

def ruMintGrants (incl excl : List String) : List Value :=
  [ .map [ (.text "handlers", scopeV ["system/tree"] []), (.text "operations", scopeV ["get"] []),
           (.text "resources", scopeV ["app/*"] []), (.text "peers", scopeV incl excl) ] ]

/-- `configure` / `request` / `delegate` through the real capability handler, the
caller holding `peersTok ["*"] []` (so the subset check is not what refuses). -/
def ruMint (peer : EntityCore.Peer.Peer) (op : String) (grants : List Value) : IO (Nat × String) := do
  let cap := if op == "delegate" then withGrantee (peersTok ["*"] []) peer.identity.identityHash else peersTok ["*"] []
  let params : Entity := match op with
    | "configure" => make "system/capability/policy-entry"
        (.map [(.text "peer_pattern", .text "default"), (.text "grants", .array grants)])
    | "delegate" => make "system/capability/delegate-request"
        (.map [(.text "parent", .bytes cap.hash), (.text "grants", .array grants)])
    | _ => make "system/capability/request" (.map [(.text "grants", .array grants)])
  let exec := tExec "ru" "system/capability" op params peer.identity.identityHash none
  pure (outcomeAnswer (← EntityCore.Peer.capabilityHandler peer exec (some cap)))

/-- A SIGNED `echo` EXECUTE at `uri` from `clientSelf`, holding an open capability the
peer minted, as one raw frame — so the verdict ALLOWS and §6.5's canonicalize step is
what answers. -/
def ruFrame (peer : EntityCore.Peer.Peer) (uri : String) : IO ByteArray := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none EntityCore.Peer.openGrantsScope
  let exec := tExec "ru-7" uri "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) clientSelf.identityHash (some cap.hash) (aud := some peer.localPeer)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  pure (encV (envelopeToCbor { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig), (peer.identity.identityHash, peer.identity.peerEntity) ] }))

def ruCases : IO (List (String × Bool × Bool)) := do
  let pid (kt ht n : Nat) := EntityCore.PeerId.formatPeerId kt ht (ByteArray.mk (Array.replicate n 0x11))
  let isC := EntityCore.PeerId.isCanonicalPeerId
  let predRows : List (String × Bool × Bool) := [
      ("Ed25519 identity form", isC xSelf.peerId, true),
      ("Ed25519 SHA-256 form", isC (shaForm xSelf), false),
      ("Ed448 SHA-256 form (its canonical)", isC (pid 2 1 32), true),
      ("Ed448 identity form", isC (pid 2 0 57), false),
      ("reserved key_type 0x04", isC (pid 4 0 32), false),
      -- Re-pinned 2026-10-05 (post-0.8.3.24 rev 1, X-5): allocated is §1.5's table.
      ("experimental key_type 0xFE (declared form; X-5)", isC (pid 0xfe 1 32), true),
      ("empty digest (does not decode, §7.4)", isC (pid 1 0 0), false),
      ("not Base58", isC "0OIl", false),
      ("*", isC "*", false) ]
  -- derive_peer_id takes the hash_type from the TABLE, whatever the key's size.
  -- Re-pinned 2026-10-05 (0.8.3.24, V-1), not counted: this asserted `isC` of the derived
  -- id, and the digest length is now part of the form, so a 40-byte "Ed25519 key" names no
  -- peer-id at all (`isC` answers false, which the V-1 rows assert). What the row is for —
  -- the hash_type comes from §1.5's table, not from the size — is asserted directly.
  let derive := match EntityCore.PeerId.parsePeerId
      (EntityCore.Identity.peerIdOfPubkey (ByteArray.mk (Array.replicate 40 0x22))) with
    | some (1, 0, _) => true
    | _ => false
  -- (1) / (1b) the handshake.
  let peer ← tCreate (openGrants := false) (conformance := false)
  let h1o ← rfFresh peer [("peer_id", .text (shaForm clientSelf)), ("hash_formats", .array [.text "ecfv1-sha384"])]
  let ca ← sessConn
  let a1 ← rfAuth peer ca true [("peer_id", .text (shaForm clientSelf))] [] [("peer_id", .text (shaForm clientSelf))]
  let est ← ca.established.get
  let a1u ← rfAuth peer (← sessConn) false [("peer_id", .text (shaForm clientSelf))] [] [("peer_id", .text (shaForm clientSelf))]
  -- (2)–(5), (8) the `peers` match, at check_permission and the PD-2 gate.
  let pY ← ruPeer [ySelf]      -- a RECORDED key changes nothing
  let pX ← ruPeer [xSelf]
  let p0 ← ruPeer []
  let c2 := ruBoth pY (shaForm ySelf) ["*"] [ySelf.peerId]
  let c2b := ruBoth pY (shaForm xSelf) ["*"] []
  let c3 := ruBoth pY xSelf.peerId ["*"] [shaForm ySelf]
  let c3a := ruBoth pY xSelf.peerId ["*"] [ySelf.peerId]
  -- (3″) a NON-TEXT exclude entry, and an exclude that is not an array: unreadable, not dropped.
  let rawPeersTok (peers : Value) : Entity := make "system/capability/token" (.map [(.text "grants", .array [.map
      [ (.text "handlers", scopeV ["*"] []), (.text "resources", scopeV ["*"] []),
        (.text "operations", scopeV ["*"] []), (.text "peers", peers) ]])])
  let execTo (t : String) := make "system/protocol/execute"
    (.map [(.text "operation", .text "get"), (.text "uri", .text ("/" ++ t ++ "/system/tree"))])
  let nonText : List Value := [ .map [(.text "include", .array [.text "*"]), (.text "exclude", .array [.uint 7])],
                                .map [(.text "include", .array [.text "*"]), (.text "exclude", .text ySelf.peerId)] ]
  let c3nt := nonText.map (fun pv =>
    checkPermission pY.localPeer pY.localPeer (execTo xSelf.peerId) (rawPeersTok pv) "system/tree" == .allow
    || (match EntityCore.Peer.ownGrantsFor "system/validate/dispatch-outbound" with
        | [.map kvs] => checkOutboundSubDispatch pY.localPeer xSelf.peerId "system/validate/echo" "echo"
            (make "system/capability/token" (.map [(.text "grants", .array [.map (kvs ++ [(.text "peers", pv)])])]))
            pd2Resource none
        | _ => true))
  let c4 := ruBoth p0 xSelf.peerId [shaForm xSelf] []
  let c4r := ruBoth pX xSelf.peerId [shaForm xSelf] []
  let c4m := ruBoth p0 xSelf.peerId [xSelf.peerId, shaForm xSelf] []
  let c5 := ruBoth p0 xSelf.peerId [xSelf.peerId] []
  let c8 := [xSelf.peerId, ySelf.peerId, p0.localPeer].map (fun t =>
    let a := ruBoth p0 t ["abc/*"] []
    let b := ruBoth p0 t ["*"] ["/x/y"]
    a.1 || a.2 || b.1 || b.2)
  -- the same two sites through the REAL paths: inbound dispatch (check_permission on the
  -- caller's grant) and dispatch-outbound (the PD-2 gate on the handler's own grant).
  let pL ← rdPeer
  let shaLocal := EntityCore.PeerId.formatPeerId 1 1 (EntityCore.Crypto.sha256 pL.identity.publicKey)
  let callerG (peers : List String) : List Value :=
    [.map [ (.text "handlers", scopeV ["*"] []), (.text "resources", scopeV ["*", "/*/*"] []),
            (.text "operations", scopeV ["*"] []), (.text "peers", scopeV peers []) ]]
  let iSha ← rdSend pL (callerG [shaLocal]) "system/validate/echo" "echo"
  let iCan ← rdSend pL (callerG [pL.localPeer]) "system/validate/echo" "echo"
  let oSha ← ruOutbound [shaForm zSelf]
  let oCan ← ruOutbound [zSelf.peerId]
  -- (6) mint.
  let pm ← tCreate (openGrants := false) (conformance := false)
  fxWidePolicy pm pm.identity.identityHash
  let mut mintRows : List (String × Bool × Bool) := []
  for op in ["configure", "request", "delegate"] do
    let sI ← ruMint pm op (ruMintGrants [shaForm xSelf] [])
    let sE ← ruMint pm op (ruMintGrants ["*"] [shaForm xSelf])
    let f ← ruMint pm op (ruMintGrants ["foo/*"] [])
    let pth ← ruMint pm op (ruMintGrants [xSelf.peerId, "/x/y"] [])
    let ok ← ruMint pm op (ruMintGrants [xSelf.peerId, "*"] [])
    mintRows := mintRows ++ [
      (s!"R-u (6) {op}: a SHA-256-form peers include -> 400 unsupported_key_type", sI == (400, "unsupported_key_type"), true),
      (s!"R-u (6) {op}: a SHA-256-form peers exclude -> 400 unsupported_key_type", sE == (400, "unsupported_key_type"), true),
      (s!"R-u (6) {op}: peers \"foo/*\" -> 400 invalid_request", f == (400, "invalid_request"), true),
      (s!"R-u (6) {op}: peers [X, \"/x/y\"] -> 400 invalid_request", pth == (400, "invalid_request"), true),
      (s!"R-u (6) {op} antecedent: peers [X, *] mints (200)", ok.1 == 200, true) ]
  -- (7) validate_absolute_path: a resource target and a dispatch path.
  let p7a := EntityCore.Peer.pathFlexOk ("/" ++ shaForm xSelf ++ "/app/x")
  let p7b := EntityCore.Peer.pathFlexOk ("/" ++ xSelf.peerId ++ "/app/x")
  let p7c := nonCanonicalPeerSegment ("/" ++ shaForm peer.identity ++ "/system/tree")
    && !nonCanonicalPeerSegment ("/" ++ peer.localPeer ++ "/system/tree")
  -- (7) over a socket, through the real admission + dispatch path (signed, covered).
  let pw ← rdPeer
  let shaW := EntityCore.PeerId.formatPeerId 1 1 (EntityCore.Crypto.sha256 pw.identity.publicKey)
  -- Established first (`estSession`): a signed EXECUTE crosses only an authenticated session.
  let c ← estSession pw
  let w7 ← rxSendRead c (← ruFrame pw ("/" ++ shaW ++ "/system/validate/echo"))
  let w7a ← rxSendRead c (← ruFrame pw ("/" ++ pw.localPeer ++ "/system/validate/echo"))
  cClose c
  pure (predRows.map (fun (w, g, e) => (s!"R-u is_canonical_peer_id: {w}", g, e)) ++ [
    ("R-u derive_peer_id: an Ed25519 key of 40 bytes still derives the table's hash_type 0x00 (the table, not the size)",
      derive, true),
    -- PLANT U1.
    ("R-u (1) authenticate: ordered at step 7 — SHA-256-form peer_id AND no common hash format -> 400 incompatible_hash_format",
      h1o == (400, "incompatible_hash_format"), true),
    ("R-u (1b) authenticate: signed, SHA-256-form peer_id for the signing key -> 400 unsupported_key_type, not established",
      a1 == (400, "unsupported_key_type") && !est, true),
    -- Re-pinned 0.8.3.26 (§4.6 step 3: the form "never reaches this step"), not counted.
    ("R-u (1b) authenticate: UNSIGNED, the same peer_id -> 400 unsupported_key_type (step 7 precedes the signature)",
      a1u == (400, "unsupported_key_type"), true),
    -- PLANT U3.
    ("R-u (2) check_permission: {*} exclude [Y], target Y SHA-256 -> deny", c2.1, false),
    ("R-u (2) PD-2: {*} exclude [Y], target Y SHA-256 -> deny", c2.2, false),
    ("R-u (2′) check_permission: {*}, target X SHA-256 -> deny", c2b.1, false),
    ("R-u (2′) PD-2: {*}, target X SHA-256 -> deny", c2b.2, false),
    -- PLANT U2.
    ("R-u (3) check_permission: {*} exclude [Y SHA-256], target Z canonical -> deny", c3.1, false),
    ("R-u (3) PD-2: {*} exclude [Y SHA-256], target Z canonical -> deny", c3.2, false),
    -- PLANT U2b (peers parsed by parseScope, which DROPS a non-text entry).
    ("R-u (3″): a non-text peers exclude [7], and an exclude that is not an array, deny target Z at both sites",
      c3nt.all (· == false), true),
    ("R-u (3′) antecedent check_permission: exclude [Y canonical], target Z -> allow", c3a.1, true),
    ("R-u (3′) antecedent PD-2: exclude [Y canonical], target Z -> allow", c3a.2, true),
    -- PLANT U4. R-T's case 6, reversed.
    ("R-u (4) check_permission: include [X SHA-256], target X, X not recorded -> deny", c4.1, false),
    ("R-u (4) PD-2: include [X SHA-256], target X, X not recorded -> deny", c4.2, false),
    ("R-u (4) check_permission: include [X SHA-256], target X, X recorded -> deny", c4r.1, false),
    ("R-u (4) PD-2: include [X SHA-256], target X, X recorded -> deny", c4r.2, false),
    ("R-u (4) check_permission: include [X, X SHA-256] (unreadable scope) -> deny", c4m.1, false),
    ("R-u (4) PD-2: include [X, X SHA-256] (unreadable scope) -> deny", c4m.2, false),
    -- PLANT U6.
    ("R-u (5) control check_permission: include [X], target X -> allow", c5.1, true),
    ("R-u (5) control PD-2: include [X], target X -> allow", c5.2, true),
    ("R-u (8): include [\"abc/*\"] and {*} exclude [\"/x/y\"] deny every target at both sites",
      c8.all (· == false), true),
    ("R-u inbound dispatch: caller grant peers [local SHA-256] -> 403 capability_denied",
      iSha == (403, "capability_denied"), true),
    ("R-u inbound dispatch control: caller grant peers [local] -> 200", iCan.1 == 200, true),
    ("R-u PD-2 dispatch: own grant peers [Z SHA-256] -> 403 capability_denied", oSha == (403, "capability_denied"), true),
    ("R-u PD-2 dispatch control: own grant peers [Z] -> gate passes (503 service_unavailable)",
      oCan == (503, "service_unavailable"), true),
    -- PLANT U5.
    ("R-u (7): a resource target under a SHA-256-form first segment fails validate_absolute_path", p7a, false),
    ("R-u (7) antecedent: a resource target under a canonical first segment passes", p7b, true),
    ("R-u (7): the form test classifies the local peer's two spellings", p7c, true),
    ("R-u (7) wire: a signed, covered EXECUTE whose uri names the responder in SHA-256 form -> 400 invalid_path",
      (match w7 with | some (400, "invalid_path", _) => true | _ => false), true),
    ("R-u (7) wire antecedent: the same signed request at the canonical spelling -> 200",
      (match w7a with | some (200, _, _) => true | _ => false), true) ] ++ mintRows)

-- ── RZ: cohort reconciliation (2026-10-02) — R1 dispatch_path · R2 ill-typed scope ·
-- R3 mint `peers` shape ────────────────────────────────────────────────────────────
-- R1 (§1.4 dispatch_path, §6.5): inbound wire dispatch runs the FULL
--   validate_absolute_path on the canonicalized URI path, AFTER verify_request (an
--   unauthenticated request keeps its 401) and before handler resolution: a first
--   segment that is not a peer-id (`/foo/…`, `/system/…`, short Base58), a reserved
--   relative form (`./`, `../`, `*/` → NEVER_MATCH) → 400 invalid_path. This peer
--   answered 404 handler_not_found for the first two and the `./` form (measured).
-- R2 (§5.2/§3.6, extended fail-closed to every dimension — reported as a spec gap): a
--   received grant whose scope in ANY dimension carries a non-text entry, or an
--   include/exclude that is not an array, satisfies NO dispatch — at check_permission,
--   the PD-2 gate and check_path_permission. `parseScope` filter-mapped such entries
--   away, so an exclude [7] carved out nothing (fail-open).
-- R3 (§3.6 rule 1): at mint, a `peers` include/exclude present and not an array, or
--   with a non-text entry → 400 invalid_request.
-- PLANTS: Z1 drop the dispatch validate_absolute_path → "RZ R1 wire"; Z2 drop the
--   well-typed test from the dispatch grant predicate → "RZ R2"; Z3 accept a non-array
--   peers side at mint → "RZ R3 … not an array".

/-- `ruFrame` WITHOUT the exec signature: verify_request answers 401 first. -/
def rzFrameUnsigned (peer : EntityCore.Peer.Peer) (uri : String) : IO ByteArray := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none EntityCore.Peer.openGrantsScope
  let exec := tExec "rz-u" uri "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) clientSelf.identityHash (some cap.hash) (aud := some peer.localPeer)
  pure (encV (envelopeToCbor { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity),
      (cap.hash, cap), (capSig.hash, capSig), (peer.identity.identityHash, peer.identity.peerEntity) ] }))

/-- One grant: every dimension well-typed and open (`peers` absent → §5.2's
`{include:[local]}`), except `dim`, which carries `sv` verbatim. -/
def rzGrant (dim : String) (sv : Value) (res : List String := ["*"]) : Value :=
  let base : List (String × Value) :=
    [("handlers", scopeV ["*"] []), ("resources", scopeV res []), ("operations", scopeV ["*"] [])]
  let kvs := (base.filter (·.1 != dim)) ++ (if dim == "peers" || base.any (·.1 == dim) then [(dim, sv)] else [])
  .map (kvs.map (fun (k, v) => (.text k, v)))

def rzTok (g : Value) : Entity := make "system/capability/token" (.map [(.text "grants", .array [g])])

/-- The three dispatch sites over one token, local frame `L`, request `get` of
`/{L}/app/x` through handler `system/tree`: (check_permission, PD-2, check_path_permission). -/
def rzSites (tk : Entity) : Bool × Bool × Bool :=
  let L := xSelf.peerId
  let res : Value := .map [(.text "targets", .array [.text "app/x"])]
  let exec := make "system/protocol/execute"
    (.map [(.text "operation", .text "get"), (.text "uri", .text ("/" ++ L ++ "/system/tree")),
           (.text "resource", res)])
  (checkPermission L L exec tk "system/tree" == .allow,
   checkOutboundSubDispatch L L "system/tree" "get" tk res none,
   checkPathPermission L "get" "app/x" tk "system/tree")

/-- The four ill-typed shapes, each beside a `*` include so a dropped entry is ALLOW. -/
def rzShapes : List (String × Value) :=
  [ ("exclude [7]", .map [(.text "include", .array [.text "*"]), (.text "exclude", .array [.uint 7])]),
    ("include [*, 7]", .map [(.text "include", .array [.text "*", .uint 7])]),
    ("exclude \"zzz\" (not an array)", .map [(.text "include", .array [.text "*"]), (.text "exclude", .text "zzz")]),
    ("include \"*\" (not an array)", .map [(.text "include", .text "*")]) ]

def rzCases : IO (List (String × Bool × Bool)) := do
  -- R1 over a socket, through the real admission + dispatch path.
  let pw ← rdPeer
  let c ← estSession pw
  let echo := "system/validate/echo"
  let bad : List (String × String) :=
    [ ("/foo/…", "/foo/" ++ echo), ("/system/… (no peer segment)", "/" ++ echo),
      ("./…", "./" ++ echo), ("../…", "../" ++ echo), ("*/…", "*/" ++ echo),
      ("entity://foo/…", "entity://foo/" ++ echo),
      ("a 45-char Base58 first segment", "/" ++ String.ofList (List.replicate 45 'z') ++ "/" ++ echo) ]
  let mut rows : List (String × Bool × Bool) := []
  for (w, uri) in bad do
    let r ← rxSendRead c (← ruFrame pw uri)
    rows := rows ++ [(s!"RZ R1 wire: signed, covered EXECUTE at {w} -> 400 invalid_path",
      (match r with | some (400, "invalid_path", _) => true | _ => false), true)]
  -- RE-PINNED by P-5 (post-0.8.3.23 proposal, operator-accepted 2026-10-03): this
  -- connection is PRE-ESTABLISHMENT, so an invalid path is 400 invalid_path BEFORE
  -- authentication (it was 401 authentication_failed). The established arm is P-5's rows.
  for (w, uri) in [("/foo/…", "/foo/" ++ echo), ("./…", "./" ++ echo), ("/system/…", "/" ++ echo)] do
    let r ← rxSendRead c (← rzFrameUnsigned pw uri)
    rows := rows ++ [(s!"RZ R1 wire (P-5 re-pin): UNSIGNED pre-establishment EXECUTE at {w} -> 400 invalid_path",
      (match r with | some (400, "invalid_path", _) => true | _ => false), true)]
  -- Q-R R8 (2026-10-03): the local-spelling antecedents run on an ESTABLISHED socket. They
  -- ran on the pre-establishment one above and asserted 200 — the R8 defect (§4.2: 401).
  -- Re-pointed, not counted.
  let cEp ← rawSession pw
  let cE := cEp.1
  let _ ← q5Establish cEp
  for (w, uri) in [("peer-relative", echo), ("absolute", "/" ++ pw.localPeer ++ "/" ++ echo),
                   ("entity://", "entity://" ++ pw.localPeer ++ "/" ++ echo)] do
    let r ← rxSendRead cE (← ruFrame pw uri)
    rows := rows ++ [(s!"RZ R1 wire antecedent: signed, covered EXECUTE at the {w} local spelling -> 200",
      (match r with | some (200, _, _) => true | _ => false), true)]
  cClose cE
  let fs ← rxSendRead c (← ruFrame pw ("/" ++ zSelf.peerId ++ "/" ++ echo))
  let fu ← rxSendRead c (← rzFrameUnsigned pw ("/" ++ zSelf.peerId ++ "/" ++ echo))
  rows := rows ++ [
    ("RZ R1 wire: a canonical FOREIGN namespace is still the address gate -> 400 invalid_request (signed)",
      (match fs with | some (400, "invalid_request", _) => true | _ => false), true),
    ("RZ R1 wire: a canonical FOREIGN namespace, unsigned -> 400 invalid_request (address before authentication, §4.7)",
      (match fu with | some (400, "invalid_request", _) => true | _ => false), true) ]
  cClose c
  -- R2 at the three dispatch sites, every dimension × every shape.
  let ctl := rzSites (rzTok (rzGrant "none" .null))
  rows := rows ++ [("RZ R2 antecedent: the well-typed open grant allows at all three sites",
    ctl == (true, true, true), true)]
  for dim in ["handlers", "resources", "operations", "peers"] do
    -- peers' well-typed control (include [*]) — so a deny below is the shape, not `*`.
    if dim == "peers" then
      rows := rows ++ [("RZ R2 antecedent peers: include [*] allows at all three sites",
        rzSites (rzTok (rzGrant "peers" (scopeV ["*"] []))) == (true, true, true), true)]
    for (w, sv) in rzShapes do
      let (a, b, d) := rzSites (rzTok (rzGrant dim sv))
      rows := rows ++ [
        (s!"RZ R2 {dim} {w}: check_permission denies", a, false),
        (s!"RZ R2 {dim} {w}: PD-2 denies", b, false),
        (s!"RZ R2 {dim} {w}: check_path_permission denies", d, false) ]
  -- R2 through the REAL inbound dispatch (the caller's signed grant).
  let pL ← rdPeer
  let callerG (dim : String) (sv : Value) : List Value := [rzGrant dim sv ["*", "/*/*"]]
  let dOk ← rdSend pL (callerG "none" .null) echo "echo"
  let dOps ← rdSend pL (callerG "operations" (rzShapes.head!.2)) echo "echo"
  let dHnd ← rdSend pL (callerG "handlers" (rzShapes.head!.2)) echo "echo"
  rows := rows ++ [
    ("RZ R2 dispatch antecedent: a well-typed caller grant -> 200", dOk.1 == 200, true),
    ("RZ R2 dispatch: caller grant operations exclude [7] -> 403 capability_denied",
      dOps == (403, "capability_denied"), true),
    ("RZ R2 dispatch: caller grant handlers exclude [7] -> 403 capability_denied",
      dHnd == (403, "capability_denied"), true) ]
  -- R3 at mint.
  let pm ← tCreate (openGrants := false) (conformance := false)
  fxWidePolicy pm pm.identity.identityHash
  let mintG (pv : Value) : List Value :=
    [ .map [ (.text "handlers", scopeV ["system/tree"] []), (.text "operations", scopeV ["get"] []),
             (.text "resources", scopeV ["app/*"] []), (.text "peers", pv) ] ]
  let r3 : List (String × Value) :=
    [ ("include \"*\" not an array", .map [(.text "include", .text "*")]),
      ("exclude not an array", .map [(.text "include", .array [.text "*"]), (.text "exclude", .text xSelf.peerId)]),
      ("include [7] a non-text entry", .map [(.text "include", .array [.uint 7])]),
      ("exclude [7] a non-text entry", .map [(.text "include", .array [.text "*"]), (.text "exclude", .array [.uint 7])]),
      ("peers \"*\" not a map", .text "*") ]
  for op in ["configure", "request", "delegate"] do
    for (w, pv) in r3 do
      let r ← ruMint pm op (mintG pv)
      rows := rows ++ [(s!"RZ R3 {op}: peers {w} -> 400 invalid_request", r == (400, "invalid_request"), true)]
    let ok ← ruMint pm op (mintG (.map [(.text "include", .array [.text "*"]), (.text "exclude", .array [])]))
    rows := rows ++ [(s!"RZ R3 {op} antecedent: peers include [*], exclude [] mints (200)", ok.1 == 200, true)]
  pure rows

-- ── RZA: an ill-typed scope on EITHER side of a delegation link fails attenuation ──
-- (cohort reconciliation, attenuation, 2026-10-02.) RZ R2 made an ill-typed grant
-- satisfy NO dispatch, but only at the dispatch sites, and the dispatch sites see the
-- LEAF. §5.6 attenuation (`grantSubset` via `isAttenuated` via `edgeOk`) still read
-- every scope through the lossy `parseScope`, so a PARENT whose exclude was ill-typed
-- (`operations exclude:"delete"`) lost that exclude, and a well-typed, WIDER child
-- `{operations include:["*"]}` was judged a subset — fail-open across the chain. The
-- cohort rule: an ill-typed scope on either side of a link fails that link's subset
-- test (→ `deny` → 403 capability_denied, as for any non-attenuated chain).
-- PLANT ZA: drop the well-typed conjunct from `grantSubset` → "RZA … parent" rows red.

/-- Two links leaf → root under one local frame, root single-sig and local: the only
thing that can fail is the edge's `isAttenuated`. -/
def rzaChain (child parent : Value) : ChainVerdict :=
  let L := xSelf.peerId
  let g := ByteArray.mk #[1, 2, 3]
  let leaf := make "system/capability/token" (.map
    [ (.text "granter", .bytes g), (.text "grantee", .bytes (ByteArray.mk #[9])),
      (.text "grants", .array [child]) ])
  let root := make "system/capability/token" (.map
    [ (.text "granter", .bytes (ByteArray.mk #[7])), (.text "grantee", .bytes g),
      (.text "grants", .array [parent]) ])
  let link (e : Entity) : ResolvedLink :=
    { entity := e, granterPeer := some L, sigValid := true, granteeResolvable := true }
  verifyChain { links := [link leaf, link root], rootAuthority := .single true } L 0

/-- A wire two-link chain: the peer grants `clientSelf` `parentG` (the root), and
`clientSelf` re-delegates `childG` to itself (the leaf) and presents the leaf. -/
def rzaSend (peer : EntityCore.Peer.Peer) (parentG childG : Value) (rel op : String)
    (siblings : List Value := []) : IO (Nat × String) := do
  let (root, rootSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none ([parentG] ++ siblings)
  let leaf := make "system/capability/token" (.map
    [ (.text "granter", .bytes clientSelf.identityHash), (.text "grantee", .bytes clientSelf.identityHash),
      (.text "grants", .array ([childG] ++ siblings)), (.text "created_at", .uint 1),
      (.text "parent", .bytes root.hash) ])
  let leafSig := EntityCore.Identity.signEntity clientSelf leaf
  let exec := tExec "rza-1" (localAbs peer rel) op
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) clientSelf.identityHash (some leaf.hash)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  let env : Envelope := { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (leaf.hash, leaf), (leafSig.hash, leafSig), (root.hash, root), (rootSig.hash, rootSig),
      (peer.identity.identityHash, peer.identity.peerEntity) ] }
  match ← tDispatch peer (← establishedConnOf env) env with
  | none => pure (0, "SILENTLY DROPPED")
  | some r => pure (((uintField r.root "status").getD 0).toNat,
                    ((field r.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")

def rzaCases : IO (List (String × Bool × Bool)) := do
  let allow (v : ChainVerdict) : Bool := v == .allow
  let openG := rzGrant "none" .null
  let mut rows : List (String × Bool × Bool) :=
    [("RZA antecedent: well-typed open parent, well-typed open child -> chain allows",
      allow (rzaChain openG openG), true)]
  for (dim, x) in [("handlers", "system/tree"), ("resources", "app/secret"),
                   ("operations", "delete"), ("peers", zSelf.peerId)] do
    -- The wider child: `peers` must be named (absent reads {include:[local]}).
    let wide := if dim == "peers" then rzGrant "peers" (scopeV ["*"] []) else openG
    let shapes : List (String × Value) :=
      [ (s!"exclude \"{x}\" (not an array)",
          .map [(.text "include", .array [.text "*"]), (.text "exclude", .text x)]),
        ("exclude [7] (a non-text entry)",
          .map [(.text "include", .array [.text "*"]), (.text "exclude", .array [.uint 7])]),
        ("\"*\" (the dimension is not a map)", .text "*") ]
    for (w, sv) in shapes do
      rows := rows ++ [
        (s!"RZA {dim} parent {w}, child well-typed and wider -> chain denies",
          allow (rzaChain wide (rzGrant dim sv)), false),
        (s!"RZA {dim} child {w}, parent well-typed include [*] -> chain denies",
          allow (rzaChain (rzGrant dim sv) wide), false) ]
    let withExcl := rzGrant dim (scopeV ["*"] [x])
    rows := rows ++ [
      (s!"RZA {dim} antecedent: parent exclude [{x}] (a real array), child drops it -> chain denies",
        allow (rzaChain wide withExcl), false),
      (s!"RZA {dim} antecedent: parent exclude [{x}], child carries it -> chain allows",
        allow (rzaChain withExcl withExcl), true) ]
  -- Through the REAL inbound dispatch: verify_request resolves both links.
  let p ← rdPeer
  let echo := "system/validate/echo"
  let res := ["*", "/*/*"]
  let wideW := rzGrant "none" .null res
  let notArr (x : String) : Value :=
    .map [(.text "include", .array [.text "*"]), (.text "exclude", .text x)]
  let ok ← rzaSend p wideW wideW echo "echo"
  let dOps ← rzaSend p (rzGrant "operations" (notArr "delete") res) wideW echo "echo"
  let dHnd ← rzaSend p (rzGrant "handlers" (notArr "system/tree") res) wideW echo "echo"
  rows := rows ++ [
    ("RZA dispatch antecedent: a well-typed two-link chain -> 200", ok.1 == 200, true),
    ("RZA dispatch: parent operations exclude \"delete\" (not an array), wider child -> 403 capability_denied",
      dOps == (403, "capability_denied"), true),
    ("RZA dispatch: parent handlers exclude \"system/tree\" (not an array), wider child -> 403 capability_denied",
      dHnd == (403, "capability_denied"), true) ]
  pure rows

-- ── CA: §5.5a grant_subset constraint/allowance attenuation (0.8.3.23 text) ──────
-- After the four scope dimensions `grant_subset` requires: parent/child `constraints`
-- (absent → {}) MUST be maps, every PARENT constraint key present in the child with a
-- byte-equal value; parent/child `allowances` (absent → {}) MUST be maps, every CHILD
-- allowance key present in the parent with a byte-equal value. Driven through the
-- chain walk (`rzaChain` → `verifyChain` → `isAttenuated`) AND the mint subset check
-- (`capabilityHandler` request + delegate → `mintBounded`), which share `grantSubset`.
-- PLANTS: CA1 drop the constraint loop · CA2 drop the allowance loop · CA3 read a
-- non-map as {} — each turns named rows below red.
-- CA4 read a present null as not-a-map (refuse it) — turns the two null-accept rows red.

/-- The open grant (handlers/resources/operations `*`) plus extra top-level fields. -/
def caG (extra : List (String × Value)) : Value :=
  match rzGrant "none" .null with
  | .map kvs => .map (kvs ++ extra.map (fun (k, v) => (.text k, v)))
  | v => v

/-- `request`/`delegate` minting `[child]` for a caller holding `rzTok parent`. -/
def caMint (peer : EntityCore.Peer.Peer) (op : String) (parent child : Value) : IO (Nat × String) := do
  let cap := if op == "delegate" then withGrantee (rzTok parent) peer.identity.identityHash else rzTok parent
  let params : Entity := match op with
    | "delegate" => make "system/capability/delegate-request"
        (.map [(.text "parent", .bytes cap.hash), (.text "grants", .array [child])])
    | _ => make "system/capability/request" (.map [(.text "grants", .array [child])])
  let exec := tExec "ca" "system/capability" op params peer.identity.identityHash none
  -- Fix-up F1 (2026-10-11): `request` is also bounded by the caller's matched policy entry;
  -- the entry here is the caller's own grant, so it bounds nothing the token does not
  -- (re-pointed, not counted).
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/capability/policy/" ++ hex peer.identity.identityHash)
    (make "system/capability/policy-entry" (.map
      [(.text "peer_pattern", .text (hex peer.identity.identityHash)), (.text "grants", .array [parent])]))
  pure (outcomeAnswer (← EntityCore.Peer.capabilityHandler peer exec (some cap)))

def caCases : IO (List (String × Bool × Bool)) := do
  let c1 : Value := .map [(.text "max_bytes", .uint 100)]
  let c1b : Value := .map [(.text "max_bytes", .uint 200)]
  let c2 : Value := .map [(.text "max_bytes", .uint 100), (.text "region", .text "eu")]
  let a1 : Value := .map [(.text "burst", .uint 5)]
  let a1b : Value := .map [(.text "burst", .uint 6)]
  let a2 : Value := .map [(.text "burst", .uint 5), (.text "late", .bool true)]
  let notMapC : Value := .array [.text "max_bytes", .uint 100]
  let notMapA : Value := .uint 7
  -- (label, parent, child, accepted?)
  let table : List (String × Value × Value × Bool) :=
    [ ("child drops a parent constraint",
        caG [("constraints", c1)], caG [], false),
      ("child changes a constraint value",
        caG [("constraints", c1)], caG [("constraints", c1b)], false),
      ("child adds an allowance the parent lacks",
        caG [("allowances", a1)], caG [("allowances", a2)], false),
      ("child changes an allowance value",
        caG [("allowances", a1)], caG [("allowances", a1b)], false),
      ("parent constraints not a map (child none)",
        caG [("constraints", notMapC)], caG [], false),
      ("child constraints not a map (parent none)",
        caG [], caG [("constraints", notMapC)], false),
      ("parent allowances not a map (child none)",
        caG [("allowances", notMapA)], caG [], false),
      ("child allowances not a map (parent none)",
        caG [], caG [("allowances", notMapA)], false),
      ("antecedent: child carries the parent constraints byte-equal",
        caG [("constraints", c1)], caG [("constraints", c1)], true),
      ("antecedent: child adds a further constraint (narrower)",
        caG [("constraints", c1)], caG [("constraints", c2)], true),
      ("antecedent: child allowances a subset of the parent's",
        caG [("allowances", a2)], caG [("allowances", a1)], true),
      ("antecedent: no constraints or allowances on either side",
        caG [], caG [], true),
      ("null constraints+allowances on both sides (null = absent)",
        caG [("constraints", .null), ("allowances", .null)],
        caG [("constraints", .null), ("allowances", .null)], true),
      ("parent constraints null, child none (null = absent)",
        caG [("constraints", .null)], caG [], true),
      ("parent has a constraint, child constraints null (drops the key)",
        caG [("constraints", c1)], caG [("constraints", .null)], false) ]
  let pm ← tCreate (openGrants := false) (conformance := false)
  let mut rows : List (String × Bool × Bool) := []
  for (w, parent, child, acc) in table do
    let rq ← caMint pm "request" parent child
    let dg ← caMint pm "delegate" parent child
    -- P-2 (post-0.8.3.23 proposal, 2026-10-03): a REQUESTED (child) grant whose
    -- constraints/allowances is present, not null and not a map is malformed — 400
    -- invalid_request BEFORE the subset bound. Re-pinned from 403 scope_exceeds_authority.
    let childIll := w.startsWith "child " && (w.splitOn "not a map").length > 1
    let want : String := if acc then "200" else if childIll then "400 invalid_request" else "403 scope_exceeds_authority"
    let mintOk (r : Nat × String) : Bool :=
      if acc then r.1 == 200 else if childIll then r == (400, "invalid_request") else r == (403, "scope_exceeds_authority")
    rows := rows ++ [
      (s!"CA chain: {w} -> {if acc then "allow" else "deny"}", rzaChain child parent == .allow, acc),
      (s!"CA request: {w} -> {want}", mintOk rq, true),
      (s!"CA delegate: {w} -> {want}", mintOk dg, true) ]
  -- Through the REAL inbound dispatch (two-link chain, leaf presented).
  let p ← rdPeer
  let echo := "system/validate/echo"
  let res := ["*", "/*/*"]
  let wG (extra : List (String × Value)) : Value :=
    match rzGrant "none" .null res with
    | .map kvs => .map (kvs ++ extra.map (fun (k, v) => (.text k, v)))
    | v => v
  -- Re-pointed for post-0.8.3.25 rev 4 S-13 (2026-10-07, not counted): echo is built-in
  -- and declares no constraint key, so the constrained entry is now SKIPPED at dispatch.
  -- A plain sibling entry on both links carries the 200; the chain must still accept the
  -- byte-equal constrained entry (every child entry is attenuation-checked), which is
  -- what this antecedent asserts. (It answered 200 off the constrained entry alone.)
  let okC ← rzaSend p (wG [("constraints", c1)]) (wG [("constraints", c1)]) echo "echo" [wG []]
  let dropC ← rzaSend p (wG [("constraints", c1)]) (wG []) echo "echo"
  let addA ← rzaSend p (wG []) (wG [("allowances", a1)]) echo "echo"
  rows := rows ++ [
    ("CA dispatch antecedent: constraints carried byte-equal down a two-link chain -> 200", okC.1 == 200, true),
    ("CA dispatch: leaf drops the root's constraint -> 403 capability_denied",
      dropC == (403, "capability_denied"), true),
    ("CA dispatch: leaf adds an allowance the root lacks -> 403 capability_denied",
      addA == (403, "capability_denied"), true) ]
  pure rows

-- ── R-v: hello.timestamp is required; its value is never refused (§4.6, §4.7 step 4,
-- 0.8.3.22) ──────────────────────────────────────────────────────────────────────
-- §3.8 declares `timestamp` primitive/uint without `optional: true`, and step 4 owes
-- every such field at every §2.11 level. This peer had NO timestamp check (absent →
-- 200). Driven in-process through the real connect handler. This peer has no outbound
-- dialer, so "our own hello carries it" is the response leg only. PLANTS:
--   V1 make timestamp optional (absent → 200)        → "R-v absent"
--   V2 refuse a timestamp of 0 or skewed             → "R-v value"
--   V3 check it after protocols (step 5)             → "R-v step 4"
def rvCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let absent ← rfFresh peer [] ["timestamp"]
  let wrong : List (String × Value) :=
    [ ("text \"1\"", .text "1"), ("negative int", .nint 0), ("float 1.5", .float 1.5),
      ("null", .null), ("bytes", .bytes (bytesOf [1])) ]
  let mut rows : List (String × Bool × Bool) :=
    [("R-v absent: an authenticate with no timestamp -> 400 invalid_request", absent == (400, "invalid_request"), true)]
  for (w, v) in wrong do
    let r ← rfFresh peer [("timestamp", v)]
    rows := rows ++ [(s!"R-v type: authenticate timestamp {w} -> 400 invalid_request", r == (400, "invalid_request"), true)]
  let now ← nowN
  let year := 365 * 24 * 3600 * 1000
  for (w, n) in [("0", 0), ("2^63", 2 ^ 63), ("2^64-1", 2 ^ 64 - 1), ("a year ago", now - year), ("a year ahead", now + year)] do
    let r ← rfFresh peer [("timestamp", .uint (UInt64.ofNat n))]
    rows := rows ++ [(s!"R-v value: authenticate timestamp {w} -> 200 (never refused for its value)", r.1 == 200, true)]
  let d1 ← rfFresh peer [("protocols", .array [])] ["timestamp"]
  let d2 ← rfFresh peer [("protocols", .array [.text "entity-core/9.9"])] ["timestamp"]
  let (cE, aE) ← rfEstablished peer
  let st ← rfAuth peer cE true [] ["timestamp"]
  for k in ["hash_formats", "key_types"] do
    let r ← rfFresh peer [(k, .text "x")]
    rows := rows ++ [(s!"R-v §3.8 membership: authenticate {k} not a text array -> 400 invalid_request", r == (400, "invalid_request"), true)]
  -- `compression` and `encryption` are no longer declared (0.8.3.26): an unknown field.
  for k in ["compression", "encryption"] do
    let r ← rfFresh peer [(k, .text "x")]
    rows := rows ++ [(s!"R-v §3.8: authenticate {k} is not a declared field (0.8.3.26) -> ignored, 200", r.1 == 200, true)]
  -- the responder's own hello (its first frame) carries an unsigned timestamp and skew_ms
  let first ← EntityCore.Peer.responderFirstFrame peer testH
  pure (rows ++ [
    ("R-v step 4: no timestamp AND empty protocols -> 400 invalid_request", d1 == (400, "invalid_request"), true),
    ("R-v step 4: no timestamp AND non-intersecting protocols -> 400 invalid_request, not step 5's incompatible_protocol",
      d2 == (400, "invalid_request"), true),
    ("R-v state before structure: established, second authenticate with no timestamp -> 409 connection_already_established",
      aE.1 == 200 && st == (409, "connection_already_established"), true),
    ("R-v own hello: the responder's first frame carries an unsigned timestamp and skew_ms (§5.5)",
      first.root.typ == "system/protocol/connect/hello" && (uintField first.root "timestamp").isSome
        && uintField first.root "skew_ms" == some (UInt64.ofNat EntityCore.Capability.SKEW_S_MS), true) ])

-- ── Tranche A: the 28 L2 `check_path_permission` cells, IN-PROCESS (arch -b §2) ──
-- (`python3 tools/scope-cell-table.py | grep '^| \`L2'`.) Not a spec rule and not a wire
-- run: no oracle vector reaches any L2 cell at the pinned set, so this table — driven at
-- this peer's `Capability.checkPathPermission` — is the only measurement, and it is
-- reported as exactly that. Ported from go's tranche_a_test.go with the SAME operands
-- and arms; every expected answer was RE-DERIVED from the text before the table ran:
-- §6.3 check_path_permission → §5.2 matches_scope / scope_value_matches → §5.4
-- canonicalize + matches_pattern (handlers, resources: path-scope) or the §5.2 id-scope
-- grammar (operations: literal, bare `*`, trailing `/*` literal segment-prefix, NO §5.4
-- transforms). Frame L = local_peer_id, F = a second canonical peer-id.
--
-- SHAPE: one grant; the two dimensions not under test carry `["*"]`; the dimension
-- under test carries the operand as its include (IN) or `include:["*"]` plus the operand
-- as its exclude (GX). A DENY arm and a POSITIVE control per cell, except —
-- ONE-ARM CELLS (counted as one arm, never two):
--   *-IN-NEVER_MATCH  the include canonicalizes to NEVER_MATCH, admits nothing — no positive arm
--   *-GX-NEVER_MATCH  an unmatchable path-scope exclude excludes EVERYTHING (0.8.2.21) — no positive arm
--   OPE-IN-bareS      id-scope bare `*` matches every value — no deny arm
--   OPE-GX-bareS      include `*` minus exclude `*` is empty; nothing wider than `*` — no positive arm
-- HAN-GX-bareS / RES-GX-bareS keep TWO arms by WIDENING the positive arm's include to
-- `/*/*` (go's call, kept for cohort uniformity): under `include:["*"]` both sides are
-- /L/* and no positive arm exists. Bare `*` is /L/* (§5.4), so a foreign subject is
-- admitted by `/*/*` and NOT carved out by the `*` exclude — the cell's discriminating fact.
-- 28 cells, 50 arms (22 × 2 + 6 × 1).
-- PLANTS: A1 drop the exclude test on one dimension (A1h handlers / A1o operations / A1r
-- resources) → every GX deny on it; A2 canonicalize `operations` as a path →
-- OPE-*-path-formstring; A3 matches_pattern treats NEVER_MATCH as `*` → *-IN-NEVER_MATCH.

/-- (expected ALLOW, the probe value on the dimension under test, a widened include,
why). -/
abbrev TaArm := Bool × String × Option (List String) × String

/-- (cell id, dimension, grant-exclude?, operand, one-arm reason, arms). -/
abbrev TaCell := String × String × Bool × String × String × List TaArm

def taCells (L F : String) : List TaCell :=
  let abs (p : String) := "/" ++ L ++ "/" ++ p
  let fgn (p : String) := "/" ++ F ++ "/" ++ p
  [ -- handlers (path-scope; the value is handler_pattern, canonicalized to /L/…)
    ("L2-HAN-IN-concrete", "handlers", false, "system/tree", "", [
      (false, "system/capability", none, "/L/system/capability ≠ /L/system/tree"),
      (true, "system/tree", none, "exact match after canonicalization")]),
    ("L2-HAN-IN-trailingS", "handlers", false, "system/*", "", [
      (false, "app/notes", none, "/L/app/notes lacks prefix /L/system/"),
      (true, "system/tree", none, "/L/system/tree has prefix /L/system/")]),
    ("L2-HAN-IN-Sinterior", "handlers", false, "/*/system/tree", "", [
      (false, "system/capability", none, "rest system/capability ≠ system/tree"),
      (true, "system/tree", none, "peer segment stripped; rest == system/tree")]),
    ("L2-HAN-IN-bareS", "handlers", false, "*", "", [
      (false, fgn "system/tree", none, "bare * is /L/* (§5.4), not universal"),
      (true, "system/tree", none, "/L/system/tree under /L/*")]),
    ("L2-HAN-IN-NEVER_MATCH", "handlers", false, "*/system/tree", "include canonicalizes to NEVER_MATCH and admits nothing", [
      (false, "system/tree", none, "matches_pattern false on a NEVER_MATCH operand")]),
    ("L2-HAN-GX-concrete", "handlers", true, "system/tree", "", [
      (false, "system/tree", none, "excluded exactly"),
      (true, "system/capability", none, "not the excluded handler")]),
    ("L2-HAN-GX-trailingS", "handlers", true, "system/*", "", [
      (false, "system/tree", none, "under the excluded subtree"),
      (true, "app/notes", none, "outside /L/system/")]),
    ("L2-HAN-GX-Sinterior", "handlers", true, "/*/system/tree", "", [
      (false, "system/tree", none, "any peer's system/tree is excluded"),
      (true, "system/capability", none, "rest ≠ system/tree")]),
    ("L2-HAN-GX-bareS", "handlers", true, "*", "", [
      (false, "system/tree", none, "exclude /L/* covers every local handler"),
      (true, fgn "system/tree", some ["/*/*"], "include WIDENED to /*/*: /F/… admitted, /L/* does not exclude it")]),
    ("L2-HAN-GX-NEVER_MATCH", "handlers", true, "*/system/tree", "an unmatchable exclude excludes everything", [
      (false, "system/capability", none, "even a handler the exclude's spelling does not name")]),
    -- operations (id-scope: literal; bare * and trailing /* only; no §5.4)
    ("L2-OPE-IN-literal", "operations", false, "get", "", [
      (false, "put", none, "put ≠ get"), (true, "get", none, "get == get")]),
    ("L2-OPE-IN-trailingS", "operations", false, "compute/*", "", [
      (false, "compute", none, "compute lacks the literal prefix compute/"),
      (true, "compute/apply", none, "literal segment-prefix compute/")]),
    ("L2-OPE-IN-bareS", "operations", false, "*", "id-scope bare * matches every value; no deny arm exists", [
      (true, "get", none, "bare * matches any value")]),
    ("L2-OPE-IN-path-formstring", "operations", false, "/*/get", "", [
      (false, "get", none, "F40: /*/get is a literal; it does not match get"),
      (true, "/*/get", none, "the literal equals itself")]),
    ("L2-OPE-GX-literal", "operations", true, "put", "", [
      (false, "put", none, "excluded literally"), (true, "get", none, "get ≠ put")]),
    ("L2-OPE-GX-trailingS", "operations", true, "compute/*", "", [
      (false, "compute/apply", none, "under the excluded literal prefix"),
      (true, "compute", none, "compute lacks the prefix compute/")]),
    ("L2-OPE-GX-bareS", "operations", true, "*", "include * minus exclude * is empty; nothing wider than * exists", [
      (false, "get", none, "bare * excludes every value")]),
    ("L2-OPE-GX-path-formstring", "operations", true, "/*/get", "", [
      (false, "/*/get", none, "the literal excludes only itself"),
      (true, "get", none, "F40: the literal /*/get does NOT exclude get")]),
    -- resources (path-scope; the subject path is canonicalized)
    ("L2-RES-IN-concrete", "resources", false, "app/notes/a", "", [
      (false, abs "app/notes/b", none, "≠ /L/app/notes/a"), (true, abs "app/notes/a", none, "exact match")]),
    ("L2-RES-IN-trailingS", "resources", false, "app/notes/*", "", [
      (false, abs "app/other/a", none, "lacks prefix /L/app/notes/"),
      (true, abs "app/notes/a", none, "has prefix /L/app/notes/")]),
    ("L2-RES-IN-Sinterior", "resources", false, "/*/app/notes/a", "", [
      (false, abs "app/notes/b", none, "rest app/notes/b ≠ app/notes/a"),
      (true, fgn "app/notes/a", none, "any peer: rest app/notes/a matches")]),
    ("L2-RES-IN-bareS", "resources", false, "*", "", [
      (false, fgn "app/notes/a", none, "bare * is /L/* (§5.4); /F/… is outside it"),
      (true, abs "app/notes/a", none, "under /L/*")]),
    ("L2-RES-IN-NEVER_MATCH", "resources", false, "*/app/notes/a", "include canonicalizes to NEVER_MATCH and admits nothing", [
      (false, abs "app/notes/a", none, "matches_pattern false on a NEVER_MATCH operand")]),
    ("L2-RES-GX-concrete", "resources", true, "app/notes/a", "", [
      (false, abs "app/notes/a", none, "excluded exactly"), (true, abs "app/notes/b", none, "a sibling is not excluded")]),
    ("L2-RES-GX-trailingS", "resources", true, "app/notes/*", "", [
      (false, abs "app/notes/a", none, "under the excluded subtree"), (true, abs "app/other/a", none, "outside /L/app/notes/")]),
    ("L2-RES-GX-Sinterior", "resources", true, "/*/app/notes/a", "", [
      (false, abs "app/notes/a", none, "any peer's app/notes/a is excluded"), (true, abs "app/notes/b", none, "rest ≠ app/notes/a")]),
    ("L2-RES-GX-bareS", "resources", true, "*", "", [
      (false, abs "app/notes/a", none, "exclude /L/* covers every local path"),
      (true, fgn "app/notes/a", some ["/*/*"], "include WIDENED to /*/*: /F/… admitted, /L/* does not exclude it")]),
    ("L2-RES-GX-NEVER_MATCH", "resources", true, "*/app/notes/a", "an unmatchable exclude excludes everything", [
      (false, abs "app/other/a", none, "even a path the exclude's spelling does not name")]) ]

/-- A one-grant capability: `["*"]` on the two dimensions not under test, incl/excl on
`dim`. No `peers` — check_path_permission does not read it (§6.3). -/
def taToken (dim : String) (incl excl : List String) : Entity :=
  let sc (d : String) : Value := if d == dim then scopeV incl excl else scopeV ["*"] []
  make "system/capability/token" (.map [(.text "grants", .array [.map
    [ (.text "handlers", sc "handlers"), (.text "resources", sc "resources"), (.text "operations", sc "operations") ]])])

def trancheA : List (String × Bool × Bool) :=
  let L := (selfOfByte 0xA0).peerId
  let F := (selfOfByte 0xA1).peerId
  let cells := taCells L F
  let ids := cells.map (·.1)
  let arms := (cells.map (fun c => c.2.2.2.2.2.length)).foldl (· + ·) 0
  let shapeOk := cells.length == 28 && ids.eraseDups.length == 28 && arms == 50
    && cells.all (fun c => (c.2.2.2.2.1 != "") == (c.2.2.2.2.2.length == 1))
  ("Tranche A: the table is the 28 L2 cells, 50 arms (22 two-arm + 6 one-arm), one-arm reasons agree", shapeOk, true) ::
  cells.foldr (fun (id, dim, gx, operand, oneArm, arms) acc =>
    (arms.map (fun (want, value, widen, why) =>
      let (incl, excl) := if gx then (["*"], [operand]) else ([operand], [])
      let incl := widen.getD incl
      let handler := if dim == "handlers" then value else "system/tree"
      let op := if dim == "operations" then value else "get"
      let path := if dim == "resources" then value else "/" ++ L ++ "/app/notes/a"
      let got := checkPathPermission L op path (taToken dim incl excl) handler
      let arm := if want then "positive" else "deny"
      let one := if oneArm == "" then "" else s!" (ONE ARM: {oneArm})"
      (s!"Tranche A {id} [{arm}] operand {operand} value {value}: {why}{one}", got, want))) ++ acc) []

-- ════════════════════════════════════════════════════════════════════════════════
-- The post-0.8.3.23 proposal, draft revision 1 (2026-10-03) —
-- SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1. Rows are prefixed by the item id.
-- ════════════════════════════════════════════════════════════════════════════════

-- ── Q-7 (P-7): a received-nesting-depth bound, enforced at or before every walk ──
-- PLANTS (each must redden the named rows):
--   N1 no bound (both walks unbounded)            → the wire depth rows (65, 20 000, 1 000 000)
--   N2 bound in the STRICT pass only, not in the well-formedness / salvage walk
--                                                 → the pass-1 + salvage codec rows; the wire rows
--                                                   go correlated (or the 1 000 000 row crashes)
--   N3 bound 4                                    → the positive controls

/-- `k` nested single-element arrays around `0`. -/
def q7Nest (k : Nat) : Value := (List.range k).foldl (fun v _ => .array [v]) (.uint 0)

/-- The raw `0x81`×k `0x00` frame. -/
def q7Raw (k : Nat) : ByteArray := (ByteArray.mk (Array.replicate k 0x81)).push 0x00

/-- A valid `connect:renew` (on an established session) whose params carry an unknown
(MUST-ignore) field nested `k` deep. The frame's depth is 5 + k: envelope → root →
root.data → params → params.data, then the k arrays (the `0` leaf is no level). -/
def q7Hello (rid : String) (k : Nat) : ByteArray :=
  let params := make "primitive/any" (.map
    [ (.text "xbytes", .bytes (ByteArray.mk (Array.replicate 32 0x5a))),
      (.text "protocols", .array [.text "entity-core/1.0"]),
      (.text "timestamp", .uint 1700000000000),
      (.text "xdeep", q7Nest k) ])
  encV (envelopeToCbor { root := make "system/protocol/execute" (.map
    [ (.text "request_id", .text rid), (.text "uri", .text "system/protocol/connect"),
      (.text "operation", .text "renew"), (.text "params", toCbor params) ]), included := [] })

def q7CodecRows : List (String × Bool × Bool) :=
  let B := EntityCore.Codec.maxNestingDepth
  let deep := q7Raw 20000
  let tooDeep (r : Except EntityCore.CodecError Value) : Bool :=
    match r with | .error e => e.isTooDeep | .ok _ => false
  let mapNest (k : Nat) : ByteArray :=
    (List.range k).foldl (fun acc _ => acc ++ bytesOf [0xa1, 0x61, 0x61]) ByteArray.empty |>.push 0x00
  let tagAt (k : Nat) : ByteArray := (ByteArray.mk (Array.replicate k 0x81)) ++ bytesOf [0xc0, 0x00]
  [ ("P-7 codec: the bound is ONE declared constant, 64", B == 64, true),
    ("P-7 codec (positive control): 0x81 x 64 then 0x00 (depth = bound) decodes",
      (match EntityCore.Codec.decode (q7Raw B) with | .ok _ => true | .error _ => false), true),
    ("P-7 codec: 0x81 x 65 then 0x00 (bound + 1) -> the depth refusal",
      tooDeep (EntityCore.Codec.decode (q7Raw (B + 1))), true),
    ("P-7 codec (positive control): 64 nested one-entry maps decode",
      (match EntityCore.Codec.decode (mapNest B) with | .ok _ => true | .error _ => false), true),
    ("P-7 codec: 65 nested one-entry maps -> the depth refusal", tooDeep (EntityCore.Codec.decode (mapNest (B + 1))), true),
    ("P-7 codec: a tag head is a level — a tag at depth 64 passes the well-formedness walk",
      (match EntityCore.Codec.wellFormed (tagAt (B - 1)) with | .ok _ => true | .error _ => false), true),
    ("P-7 codec: a tag head is a level — a tag at depth 65 is refused by the well-formedness walk",
      tooDeep (EntityCore.Codec.wellFormed (tagAt B)), true),
    ("P-7 codec: 20 000 deep -> decode refuses on depth (not non-canonical)",
      tooDeep (EntityCore.Codec.decode deep), true),
    ("P-7 codec: the WELL-FORMEDNESS walk (pass 1) refuses 20 000 deep itself",
      tooDeep (EntityCore.Codec.wellFormed deep), true),
    ("P-7 codec: the SALVAGE walk refuses 20 000 deep itself (no request_id walk past the bound)",
      tooDeep (EntityCore.Codec.decodeSalvage deep), true),
    ("P-7 codec: the STRICT walk refuses 20 000 deep itself",
      (match EntityCore.Codec.decodeItem deep 0 with | .error e => e.isTooDeep | .ok _ => false), true),
    ("P-7 codec: the depth refusal is not the non-canonical class (-> invalid_request)",
      (match EntityCore.Codec.decode deep with | .error e => !e.isNonCanonical | .ok _ => false), true) ]

def q7Wire : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let B := EntityCore.Codec.maxNestingDepth
  -- (label, frame, expected: none = admitted 200 correlated, some code = 400 code UNCORRELATED)
  let rowsIn : List (String × ByteArray × Option String × String) :=
    [ ("a canonical renew (depth 6) — positive control", rxHello "q7-ok", none, "q7-ok"),
      (s!"a renew whose frame depth is exactly the bound ({B}) — positive control", q7Hello "q7-at" (B - 5), none, "q7-at"),
      (s!"a renew at depth bound + 1 ({B + 1})", q7Hello "q7-over" (B - 4), some "invalid_request", "q7-over"),
      ("0x81 x 20 000 then 0x00", q7Raw 20000, some "invalid_request", ""),
      ("a renew whose params nest 20 000 deep (request_id sorts AFTER params)", q7Hello "q7-deep" 20000, some "invalid_request", "q7-deep"),
      ("0x81 x 1 000 000 then 0x00 (aborted the UNCHANGED host: stack overflow, exit 134)",
        q7Raw 1000000, some "invalid_request", "") ]
  let mut rows : List (String × Bool × Bool) := []
  for (label, frame, want, rid) in rowsIn do
    let c ← estSession peer
    let ans ← rxSendRead c frame
    let ok1 := match ans, want with
      | some (200, _, r), none => r == rid
      -- the id sits past the bound in every refused frame here, so the refusal is UNCORRELATED
      | some (400, cd, r), some w => cd == w && r == ""
      | _, _ => false
    let mut ok2 := true
    let mut after := "-"
    if want.isSome then
      let b ← rxSendRead c (rxHello "q7-after")
      after := rxShow b
      ok2 := match b with | some (200, _, "q7-after") => true | _ => false
    cClose c
    -- C-1: the PEER (not only the connection) still serves: a fresh connection's hello.
    let c2 ← estSession peer
    let fresh ← rxSendRead c2 (rxHello "q7-fresh")
    cClose c2
    let ok3 := match fresh with | some (200, _, "q7-fresh") => true | _ => false
    IO.println s!"P7 | {label} | {rxShow ans} | after: {after} | fresh: {rxShow fresh}"
    let wantS := match want with | none => s!"200 rid={rid}" | some w => s!"400 {w} uncorrelated"
    rows := rows ++ [(s!"P-7 wire: {label} -> {wantS}, then the same connection AND a new one serve", ok1 && ok2 && ok3, true)]
  pure rows

-- ── Q-3 (P-3): §5.4's guard reads the DECLARED form ───────────────────────────────
-- `validate_absolute_path`'s `.21` arm fires only when the first segment decodes AND its
-- key_type has a DECLARED form (§1.5's canonical-form table: 0x01–0x0A, 0xFE) AND its
-- hash_type is not that form. `is_canonical_peer_id` is unchanged. PLANTS:
--   Q3a the literal guard (!isCanonicalPeerId)  → (a), (d), (e-pass)
--   Q3b no guard                                 → (b), (c)
--   Q3c declared set = allocated only (0x01–0x03) → (c), (e-refuse)

/-- go's synthetic foreign peer-id: key_type 0x00, hash_type 0x38. -/
def q3Fixture : String := "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z"

def q3Pid (kt ht : Nat) : String := EntityCore.PeerId.formatPeerId kt ht (ByteArray.mk (Array.replicate 32 0x11))

/-- (label, first segment, validate_absolute_path expected). -/
def q3Segs : List (String × String × Bool) :=
  [ ("(a) go's fixture 0x00/0x38 (no declared form)", q3Fixture, true),
    ("(b) Ed25519 SHA-256 form 0x01/0x01", shaForm xSelf, false),
    ("(c) 0x04 Reserved (declared identity) with hash_type 0x01", q3Pid 0x04 0x01, false),
    ("(c') 0x09 Reserved (declared identity) with hash_type 0x01", q3Pid 0x09 0x01, false),
    ("(c'') 0x05 Reserved (declared SHA-256) with hash_type 0x00", q3Pid 0x05 0x00, false),
    ("(d) 0x0B (no declared form) with hash_type 0x00", q3Pid 0x0B 0x00, true),
    ("(d') 0x0B with hash_type 0x01", q3Pid 0x0B 0x01, true),
    ("(d'') 0x0B with hash_type 0x38", q3Pid 0x0B 0x38, true),
    ("(e-refuse) 0xFE with hash_type 0x00", q3Pid 0xFE 0x00, false),
    ("(e-pass) 0xFE with hash_type 0x01 (its declared form)", q3Pid 0xFE 0x01, true),
    ("(f) canonical Ed25519 (control)", xSelf.peerId, true) ]

def q3Cases : IO (List (String × Bool × Bool)) := do
  let fix := EntityCore.PeerId.parsePeerId q3Fixture
  let lenOk := q3Segs.all (fun (_, seg, _) => EntityCore.Capability.isPeerId seg)
  let mut rows : List (String × Bool × Bool) :=
    [ ("P-3 antecedent: go's fixture decodes as key_type 0x00, hash_type 0x38",
        (match fix with | some (0, 0x38, _) => true | _ => false), true),
      ("P-3 antecedent: every segment in the table passes is_peer_id (Base58, >= 46)", lenOk, true),
      ("P-3: has_declared_form is exactly 0x01-0x0A and 0xFE",
        ((List.range 256).filter EntityCore.PeerId.hasDeclaredForm) == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0xFE], true),
      -- Re-pinned 2026-10-05 (post-0.8.3.24 rev 1, X-5): 0xFE/0x01 32 B IS a peer-id now.
      ("P-3: is_canonical_peer_id — 0xFE/0x01 (its declared form) is a peer-id (X-5)",
        EntityCore.PeerId.isCanonicalPeerId (q3Pid 0xFE 0x01), true),
      ("P-3: is_canonical_peer_id is UNCHANGED — go's fixture is not a peer-id there",
        EntityCore.PeerId.isCanonicalPeerId q3Fixture, false) ]
  for (w, seg, want) in q3Segs do
    rows := rows ++ [
      (s!"P-3 validate_absolute_path {w} -> {if want then "passes" else "fails"}",
        validateAbsolutePath ("/" ++ seg ++ "/system/tree"), want),
      (s!"P-3 resource target (pathFlexOk) {w} -> {if want then "passes" else "invalid_path"}",
        EntityCore.Peer.pathFlexOk ("/" ++ seg ++ "/app/x"), want) ]
  -- over a socket: a signed, covered EXECUTE at /{seg}/system/validate/echo. A passing
  -- segment that is not this peer is the foreign-namespace answer (400 invalid_request),
  -- a failing one 400 invalid_path.
  let pw ← rdPeer
  -- Established first (`estSession`): a signed EXECUTE crosses only an authenticated session.
  let c ← estSession pw
  for (w, seg, want) in q3Segs do
    let r ← rxSendRead c (← ruFrame pw ("/" ++ seg ++ "/system/validate/echo"))
    let ok := match r with
      | some (400, cd, _) => cd == (if want then "invalid_request" else "invalid_path")
      | _ => false
    rows := rows ++ [(s!"P-3 wire: signed EXECUTE rooted at {w} -> 400 {if want then "invalid_request (foreign namespace)" else "invalid_path"}", ok, true)]
  let r ← rxSendRead c (← ruFrame pw ("/" ++ pw.localPeer ++ "/system/validate/echo"))
  rows := rows ++ [("P-3 wire antecedent: the same request rooted at the local peer -> 200",
    (match r with | some (200, _, _) => true | _ => false), true)]
  cClose c
  pure rows

-- ── Q-1 re-confirm (P-1, already built) + Q-2 (P-2): the mint code ───────────────
-- P-1: one readability predicate (`scope_readable`) at every matcher; a present null
-- `exclude` / `constraints` / `allowances` is ABSENT; a PRESENT non-map dimension is
-- unreadable and never takes the absent default. P-2: configure / request / delegate
-- refuse an unreadable requested grant 400 invalid_request BEFORE the subset bound.
-- PLANTS:
--   M1 readability after the subset bound   → the request/delegate ill-typed rows go 403
--   M2 readability skipped for `operations` → its rows go 403 (request/delegate) / 200 (configure)
--   M3 null read as ill-typed               → the `constraints: null` rows go 400

/-- A well-typed base grant inside the `peersTok ["*"] []` caller, with `kv` overriding
or adding top-level members. -/
def q2Grant (kv : List (String × Value)) : Value :=
  let base : List (String × Value) :=
    [("handlers", scopeV ["system/tree"] []), ("operations", scopeV ["get"] []), ("resources", scopeV ["app/*"] [])]
  .map (((base.filter (fun b => !(kv.any (·.1 == b.1)))) ++ kv).map (fun (k, v) => (.text k, v)))

def q2Ill : List (String × List (String × Value)) :=
  [ ("non-map operations", [("operations", .text "get")]),
    ("operations.exclude \"delete\" (not an array)",
      [("operations", .map [(.text "include", .array [.text "*"]), (.text "exclude", .text "delete")])]),
    ("operations.include [7]", [("operations", .map [(.text "include", .array [.uint 7])])]),
    ("operations without include", [("operations", .map [(.text "exclude", .array [.text "delete"])])]),
    ("non-map handlers", [("handlers", .uint 7)]),
    ("non-map resources", [("resources", .array [.text "app/*"])]),
    ("non-map peers", [("peers", .text "*")]),
    ("peers.include [\"foo/*\"]", [("peers", scopeV ["foo/*"] [])]),
    ("non-map constraints", [("constraints", .array [])]),
    ("non-map allowances", [("allowances", .text "x")]) ]

def q2Cases : IO (List (String × Bool × Bool)) := do
  let pm ← tCreate (openGrants := false) (conformance := false)
  fxWidePolicy pm pm.identity.identityHash
  let mut rows : List (String × Bool × Bool) := []
  for op in ["configure", "request", "delegate"] do
    for (w, kv) in q2Ill do
      let r ← ruMint pm op [q2Grant kv]
      rows := rows ++ [(s!"P-2 {op}: {w} -> 400 invalid_request (got {r.1} {r.2})", r == (400, "invalid_request"), true)]
    let rn ← ruMint pm op [q2Grant [("constraints", .null), ("allowances", .null)]]
    let rx ← ruMint pm op [q2Grant [("operations", .map [(.text "include", .array [.text "get"]), (.text "exclude", .null)])]]
    let rs ← ruMint pm op [q2Grant [("peers", scopeV [shaForm xSelf] [])]]
    rows := rows ++ [
      (s!"P-2 {op}: constraints null + allowances null are ABSENT -> admitted 200 (got {rn.1} {rn.2})", rn.1 == 200, true),
      (s!"P-2 {op}: operations.exclude null is ABSENT -> admitted 200 (got {rx.1} {rx.2})", rx.1 == 200, true),
      (s!"P-2 {op}: SHA-256-form peers -> 400 unsupported_key_type (got {rs.1} {rs.2})", rs == (400, "unsupported_key_type"), true) ]
    if op != "configure" then
      let re ← ruMint pm op [q2Grant [("resources", scopeV ["/*/*"] [])]]
      rows := rows ++ [(s!"P-2 {op} control: a WELL-TYPED grant exceeding the caller -> 403 scope_exceeds_authority (got {re.1} {re.2})",
        re == (403, "scope_exceeds_authority"), true)]
  -- through the REAL dispatch (signed EXECUTE, a capability the peer minted): request.
  let pL ← rdPeer
  fxWidePolicy pL clientSelf.identityHash
  let callerG : List Value := [.map [ (.text "handlers", scopeV ["*"] []), (.text "resources", scopeV ["*"] []),
                                      (.text "operations", scopeV ["*"] []) ]]
  let reqP (g : Value) : Entity := make "system/capability/request" (.map [(.text "grants", .array [g])])
  let d1 ← rdSendParams pL callerG "system/capability" "request" (reqP (q2Grant [("operations", .text "get")]))
  let d2 ← rdSendParams pL callerG "system/capability" "request" (reqP (q2Grant [("resources", scopeV ["/*/*"] [])]))
  let d3 ← rdSendParams pL callerG "system/capability" "request" (reqP (q2Grant [("constraints", .null)]))
  rows := rows ++ [
    (s!"P-2 dispatch: request, non-map operations -> 400 invalid_request (got {d1.1} {d1.2})", d1 == (400, "invalid_request"), true),
    (s!"P-2 dispatch control: request, well-typed excess -> 403 scope_exceeds_authority (got {d2.1} {d2.2})", d2 == (403, "scope_exceeds_authority"), true),
    (s!"P-2 dispatch: request, constraints null -> 200 (got {d3.1} {d3.2})", d3.1 == 200, true) ]
  -- P-1 re-confirm at the three dispatch sites (check_permission, PD-2, check_path_permission).
  let nullEx := rzSites (rzTok (rzGrant "operations" (.map [(.text "include", .array [.text "*"]), (.text "exclude", .null)])))
  let noIncl := rzSites (rzTok (rzGrant "operations" (.map [(.text "exclude", .array [.text "delete"])])))
  let peersAbsent := rzSites (rzTok (rzGrant "none" .null))
  let peersNonMap := rzSites (rzTok (rzGrant "peers" (.uint 7)))
  let peersNull := rzSites (rzTok (rzGrant "peers" .null))
  rows := rows ++ [
    ("P-1 re-confirm: operations.exclude null is ABSENT -> allow at all three sites", nullEx == (true, true, true), true),
    ("P-1 re-confirm: operations without include is UNREADABLE -> deny at all three sites", noIncl == (false, false, false), true),
    ("P-1 re-confirm: peers ABSENT takes the default {include:[local]} -> allow (local target)", peersAbsent.1 && peersAbsent.2.1, true),
    ("P-1 re-confirm: peers PRESENT non-map (7) does NOT take the default -> deny", peersNonMap.1 || peersNonMap.2.1, false),
    -- RE-PINNED by Q-R R1 (2026-10-03): `peers` is OPTIONAL (§3.6), so a present null is
    -- ABSENT (§1) and takes the default. This row asserted deny. Not counted.
    ("P-1 re-confirm (Q-R R1 re-pin): peers PRESENT null is ABSENT -> the default allows (local target)",
      peersNull.1 && peersNull.2.1, true) ]
  pure rows

-- ── Q-5 (P-5): an invalid path before establishment is 400 invalid_path ──────────
-- Over a socket served by the real `Transport.serveConnection`. Pre-establishment: a
-- fresh connection. Established: a hello + signed authenticate on the SAME socket first.
-- PLANTS:
--   P5a the invalid-path test below the verdict on pre-est → the unsigned pre-est rows go 401
--   P5b (RETIRED 2026-10-05: post-0.8.3.24 rev 1 X-2 makes the address gate every-state, so
--       what this plant planted is now the rule; the established rows were re-pinned to 400)

/-- `ruFrame` signed by the WRONG key (xSelf), author still clientSelf: verify_request
refuses it 401. -/
def q5FrameBadSig (peer : EntityCore.Peer.Peer) (uri : String) : IO ByteArray := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none EntityCore.Peer.openGrantsScope
  let exec := tExec "q5-bad" uri "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) clientSelf.identityHash (some cap.hash) (aud := some peer.localPeer)
  let execSig := EntityCore.Identity.signEntity xSelf exec
  pure (encV (envelopeToCbor { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig), (peer.identity.identityHash, peer.identity.peerEntity) ] }))

def q5Cases : IO (List (String × Bool × Bool)) := do
  let pw ← rdPeer
  let echo := "system/validate/echo"
  let invalid : List (String × String) :=
    [ ("/foo/system/tree", "/foo/system/tree"),
      ("an Ed25519 SHA-256-form first segment", "/" ++ shaForm pw.identity ++ "/system/tree"),
      ("./…", "./" ++ echo) ]
  let mut rows : List (String × Bool × Bool) := []
  -- pre-establishment
  let c ← estSession pw
  for (w, uri) in invalid do
    let u ← rxSendRead c (← rzFrameUnsigned pw uri)
    let g ← rxSendRead c (← ruFrame pw uri)
    rows := rows ++ [
      (s!"P-5 pre-est: UNSIGNED EXECUTE at {w} -> 400 invalid_path ({rxShow u})",
        (match u with | some (400, "invalid_path", _) => true | _ => false), true),
      (s!"P-5 pre-est: signed EXECUTE at {w} -> 400 invalid_path ({rxShow g})",
        (match g with | some (400, "invalid_path", _) => true | _ => false), true) ]
  let own ← rxSendRead c (← rzFrameUnsigned pw ("/" ++ pw.localPeer ++ "/" ++ echo))
  let fo ← rxSendRead c (← rzFrameUnsigned pw ("/" ++ zSelf.peerId ++ "/" ++ echo))
  let foFix ← rxSendRead c (← rzFrameUnsigned pw ("/" ++ q3Fixture ++ "/" ++ echo))
  rows := rows ++ [
    (s!"P-5 pre-est: UNSIGNED EXECUTE at the own namespace -> 401 authentication_failed ({rxShow own})",
      (match own with | some (401, "authentication_failed", _) => true | _ => false), true),
    (s!"P-5 pre-est: UNSIGNED EXECUTE at a canonical foreign namespace -> 400 invalid_request ({rxShow fo})",
      (match fo with | some (400, "invalid_request", _) => true | _ => false), true),
    (s!"P-5 pre-est: UNSIGNED EXECUTE at go's 0x00/0x38 fixture (addressable, P-3) -> 400 invalid_request ({rxShow foFix})",
      (match foFix with | some (400, "invalid_request", _) => true | _ => false), true) ]
  cClose c
  -- established
  let c2p ← rawSession pw
  let c2 := c2p.1
  let (hs, as) ← q5Establish c2p
  rows := rows ++ [("P-5 antecedent: hello 200 then signed authenticate 200 on the socket (established)", hs == 200 && as == 200, true)]
  for (w, uri) in invalid do
    let u ← rxSendRead c2 (← rzFrameUnsigned pw uri)
    let b ← rxSendRead c2 (← q5FrameBadSig pw uri)
    let g ← rxSendRead c2 (← ruFrame pw uri)
    rows := rows ++ [
      -- Re-pinned 2026-10-05 (post-0.8.3.24 rev 1, X-2 = X2c): the address precedes
      -- verify_request in every state, so 401 -> 400 invalid_path.
      (s!"P-5/X2c established: UNSIGNED EXECUTE at {w} -> 400 invalid_path ({rxShow u})",
        (match u with | some (400, "invalid_path", _) => true | _ => false), true),
      (s!"P-5/X2c established: WRONG-KEY signature at {w} -> 400 invalid_path ({rxShow b})",
        (match b with | some (400, "invalid_path", _) => true | _ => false), true),
      (s!"P-5 established: valid signed EXECUTE at {w} -> 400 invalid_path ({rxShow g})",
        (match g with | some (400, "invalid_path", _) => true | _ => false), true) ]
  let ok ← rxSendRead c2 (← ruFrame pw ("/" ++ pw.localPeer ++ "/" ++ echo))
  rows := rows ++ [(s!"P-5 established antecedent: valid signed EXECUTE at the own namespace -> 200 ({rxShow ok})",
    (match ok with | some (200, _, _) => true | _ => false), true)]
  cClose c2
  pure rows

-- ── Q-6 (P-6): the invalid_request / non_canonical_ecf line is RFC 8949 well-formedness ──
-- One frame per member the proposal lists that R-x did not already drive, written raw to
-- a socket served by the real `Transport.serveConnection`, each asserting its code; every
-- non_canonical_ecf row asserts the frame's request_id; the same connection then serves
-- a canonical hello. (R-x already drives: truncated, AI 0x1c, every tag position,
-- indefinite ×3, non-minimal ×4, keys out of order ×3, duplicate ×2, non-shortest float,
-- non-canonical NaN, invalid UTF-8 — re-pinned —, f7 undefined, f0.)
-- PLANTS:
--   E1 invalid UTF-8 → invalid_request (pass 1 refuses it again) → the UTF-8 rows
--   E2 `undefined` admitted by the strict pass                   → "the STRICT pass names undefined"
--   E3 a two-byte simple below 32 → non_canonical_ecf            → the f8 00 / f8 1f rows

/-- `hay` cut right after the first occurrence of `needle`, with `tail` appended. -/
def cutAfter (hay needle tail : ByteArray) : Option ByteArray := Id.run do
  if needle.size == 0 || needle.size > hay.size then return none
  for i in [0 : hay.size - needle.size + 1] do
    if baEq (hay.extract i (i + needle.size)) needle then
      return some (hay.extract 0 (i + needle.size) ++ tail)
  return none

def q6Cases : List (String × String × Option ByteArray × String × String) :=
  let xint := encV (.text "xint") ++ bytesOf [0x05]
  let key := encV (.text "xint")
  let proto := encV (.text "entity-core/1.0")
  let atX (r : String) (b : List UInt8) := spliceReplace (rxHello r) xint (key ++ bytesOf b)
  let ir := "invalid_request"
  let nce := "non_canonical_ecf"
  [ ("truncated after a tag head", "data (xint -> c0, then the frame ends)", cutAfter (rxHello "q6-tt") key (bytesOf [0xc0]), ir, ""),
    ("truncated after a tag head", "whole frame (a lone c0)", some (bytesOf [0xc0]), ir, ""),
    ("additional-information 29 (0x1d)", "data (xint -> 1d)", atX "q6-ai29" [0x1d], ir, ""),
    ("additional-information 30 (0x1e)", "data (xint -> 1e)", atX "q6-ai30" [0x1e], ir, ""),
    ("additional-information 28 on a map head (0xbc)", "data (xint -> bc)", atX "q6-ai28m" [0xbc], ir, ""),
    ("two-byte simple below 32: f8 00", "data (xint -> f8 00)", atX "q6-s00" [0xf8, 0x00], ir, ""),
    ("two-byte simple below 32: f8 1f", "data (xint -> f8 1f)", atX "q6-s1f" [0xf8, 0x1f], ir, ""),
    ("a stray break ff", "data (xint -> ff)", atX "q6-brk" [0xff], ir, ""),
    ("a stray break ff", "whole frame (ff)", some (bytesOf [0xff]), ir, ""),
    ("unassigned simple e0 (simple 0)", "data (xint -> e0)", atX "q6-e0" [0xe0], nce, "q6-e0"),
    ("unassigned simple f3 (simple 19)", "data (xint -> f3)", atX "q6-f3" [0xf3], nce, "q6-f3"),
    ("unassigned two-byte simple f8 20", "data (xint -> f8 20)", atX "q6-f820" [0xf8, 0x20], nce, "q6-f820"),
    ("unassigned two-byte simple f8 ff", "data (xint -> f8 ff)", atX "q6-f8ff" [0xf8, 0xff], nce, "q6-f8ff"),
    ("undefined f7", "envelope (request_id's neighbour: operation -> f7)",
      spliceReplace (rxHello "q6-und-e") (encV (.text "operation") ++ encV (.text "renew")) (encV (.text "operation") ++ bytesOf [0xf7]), nce, "q6-und-e"),
    ("invalid UTF-8", "data (a lone continuation byte 80 in protocols[0])",
      spliceReplace (rxHello "q6-utf-c") proto ((proto.extract 0 (proto.size - 1)).push 0x80), nce, "q6-utf-c"),
    ("invalid UTF-8", "data (overlong NUL c0 80 in protocols[0])",
      spliceReplace (rxHello "q6-utf-o") proto (((proto.extract 0 (proto.size - 2)).push 0xc0).push 0x80), nce, "q6-utf-o"),
    ("invalid UTF-8", "data (a surrogate ed a0 80, as a 3-byte text xint)",
      atX "q6-utf-s" [0x63, 0xed, 0xa0, 0x80], nce, "q6-utf-s"),
    ("invalid UTF-8", "envelope (root.type's last byte -> ff)",
      spliceReplace (rxHello "q6-utf-w") (encV (.text "system/protocol/execute"))
        (((encV (.text "system/protocol/execute")).extract 0 ((encV (.text "system/protocol/execute")).size - 1)).push 0xff), nce, "q6-utf-w") ]

def q6Wire : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let mut rows : List (String × Bool × Bool) := []
  for (member, pos, frame?, code, rid) in q6Cases do
    let c ← estSession peer
    let ans ← match frame? with
      | some f => rxSendRead c f
      | none => pure none
    let ok1 := match ans with
      | some (st, cd, r) => st == 400 && cd == code && (rid == "" || r == rid)
      | none => false
    let b ← rxSendRead c (rxHello "q6-after")
    let ok2 := match b with | some (200, _, "q6-after") => true | _ => false
    cClose c
    IO.println s!"P6 | {member} | {pos} | {rxShow ans} | after: {rxShow b}"
    let want := s!"400 {code}" ++ (if rid == "" then "" else s!" rid={rid}")
    rows := rows ++ [(s!"P-6 wire: {member} @ {pos} -> {want}, then the stream serves", ok1 && ok2, true)]
  pure rows

def q6CodecRows : List (String × Bool × Bool) :=
  let cls (b : List UInt8) : String := match EntityCore.Codec.decode (bytesOf b) with
    | .ok _ => "accepted"
    | .error e => if e.isNonCanonical then "non-canonical" else "does-not-decode"
  let strictNames (b : List UInt8) (pfx : String) : Bool := match EntityCore.Codec.decode (bytesOf b) with
    | .error e => e.message.startsWith pfx
    | .ok _ => false
  let nc : List (String × List UInt8) :=
    [ ("unassigned simple e0", [0xe0]), ("unassigned simple f3", [0xf3]), ("two-byte simple f8 ff", [0xf8, 0xff]),
      ("invalid UTF-8: lone continuation 61 80", [0x61, 0x80]), ("invalid UTF-8: overlong 62 c0 80", [0x62, 0xc0, 0x80]),
      ("invalid UTF-8: surrogate 63 ed a0 80", [0x63, 0xed, 0xa0, 0x80]),
      ("invalid UTF-8 as a map KEY a1 61 ff 01", [0xa1, 0x61, 0xff, 0x01]),
      ("invalid UTF-8 inside an indefinite text 7f 61 ff ff", [0x7f, 0x61, 0xff, 0xff]) ]
  let dnd : List (String × List UInt8) :=
    [ ("two-byte simple f8 00", [0xf8, 0x00]), ("two-byte simple f8 1f", [0xf8, 0x1f]),
      ("AI 29 1d", [0x1d]), ("AI 30 on a text head 7e", [0x7e]), ("lone tag head c0", [0xc0]),
      ("tag head then truncated text d8 20 62 61", [0xd8, 0x20, 0x62, 0x61]),
      ("invalid UTF-8 but TRUNCATED 63 ff 61", [0x63, 0xff, 0x61]) ]
  nc.map (fun (w, b) => (s!"P-6 codec: {w} -> non-canonical (well-formed, not ECF)", cls b == "non-canonical", true))
  ++ dnd.map (fun (w, b) => (s!"P-6 codec: {w} -> does not decode (not well-formed)", cls b == "does-not-decode", true))
  ++ [ ("P-6 codec: the STRICT pass names undefined (not only the compare)", strictNames [0xf7] "undefined", true),
       ("P-6 codec: the STRICT pass names invalid UTF-8 (not only the compare)", strictNames [0x61, 0xff] "text: invalid UTF-8", true),
       ("P-6 codec: the salvage walk reads an invalid-UTF-8 text as BYTES (never a mangled request_id)",
         (match EntityCore.Codec.decodeSalvage (bytesOf [0x61, 0xff]) with | .ok (.bytes _) => true | _ => false), true) ]

-- ── Q-8 (P-8): the policy path's Base58 form is a peer-id ─────────────────────────
-- `configure` through the real capability handler (caller `peersTok ["*"] []`), the
-- entry's grants well-typed, only `peer_pattern` varied. PLANTS:
--   P8a accept a decoding non-canonical form → the SHA-256-form / fixture rows go 200
--   P8b the old code (`invalid_peer_pattern`, decoding Base58 accepted) → every refusal row

def q8Configure (peer : EntityCore.Peer.Peer) (pp : String) : IO (Nat × String) := do
  let params := make "system/capability/policy-entry"
    (.map [(.text "peer_pattern", .text pp), (.text "grants", .array [q2Grant []])])
  let exec := tExec "q8" "system/capability" "configure" params peer.identity.identityHash none
  pure (outcomeAnswer (← EntityCore.Peer.capabilityHandler peer exec (some (peersTok ["*"] []))))

def q8Cases : IO (List (String × Bool × Bool)) := do
  let pm ← tCreate (openGrants := false) (conformance := false)
  let noDecode := EntityCore.Base58.base58Encode (ByteArray.mk (Array.replicate 34 0x80))
  let table : List (String × String × Nat × String) :=
    [ ("canonical Ed25519", xSelf.peerId, 200, ""),
      ("Ed25519 SHA-256 form", shaForm xSelf, 400, "unsupported_key_type"),
      ("go's 0x00/0x38 fixture (decodes, not a peer-id)", q3Fixture, 400, "unsupported_key_type"),
      -- Re-pinned 2026-10-05 (post-0.8.3.24 rev 1, X-5 = X5f): 400 unsupported_key_type -> stored.
      ("0xFE/0x01 (declared form; allocated in §1.5's table, X-5)", q3Pid 0xFE 0x01, 200, ""),
      ("00abc* (partial prefix)", "00abc*", 400, "invalid_request"),
      ("a/b (a slash)", "a/b", 400, "invalid_request"),
      ("\"\" (empty)", "", 400, "invalid_request"),
      ("Base58 that does not decode (unterminated key_type varint)", noDecode, 400, "invalid_request"),
      ("a scope-shaped /{peer}/x", "/" ++ xSelf.peerId ++ "/x", 400, "invalid_request"),
      ("default", "default", 200, ""),
      ("the hex form", hex clientSelf.identityHash, 200, "") ]
  let mut rows : List (String × Bool × Bool) :=
    [ ("P-8 antecedent: the non-decoding Base58 input is Base58 and >= 46 chars and does not decode",
        EntityCore.Capability.isPeerId noDecode && (EntityCore.PeerId.parsePeerId noDecode).isNone, true) ]
  let mut codes : List String := []
  for (w, pp, st, cd) in table do
    let r ← q8Configure pm pp
    codes := codes ++ [r.2]
    let ok := if st == 200 then r.1 == 200 else r == (st, cd)
    rows := rows ++ [(s!"P-8 configure peer_pattern {w} -> {st} {cd} (got {r.1} {r.2})", ok, true)]
  let stored ← EntityCore.Store.getAt pm.store ("/" ++ pm.localPeer ++ "/system/capability/policy/" ++ shaForm xSelf)
  rows := rows ++ [
    ("P-8: invalid_peer_pattern (defined in no spec) is never emitted", codes.contains "invalid_peer_pattern", false),
    ("P-8: the refused SHA-256-form entry was NOT stored", stored.isSome, false) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- Q-R — reconciliation after the first port (SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1,
-- 2026-10-03). One reading for all five M1 peers. Basis: the .23 grant type (§3.6) —
-- `handlers`/`resources`/`operations` REQUIRED, `peers`/`constraints`/`allowances`
-- OPTIONAL; `include` required, `exclude` optional — and §1: a present null on an
-- OPTIONAL field is absent (and on nothing required).
-- PLANTS (each must turn its own rows red, run in scratch copies):
--   R1p null `peers` (and null `exclude`) read as unreadable → the "Q-R R1" rows
--   R2p a missing required dimension read as empty            → the "Q-R R2 … missing" rows
--   R6p readability checked only inside matching              → the "Q-R R6" deny rows
--   R7p drop-and-continue in the chain                        → the "Q-R R7" deny rows
--   R7w whole-link: any unreadable parent grant fails the link → the "Q-R R7 parent" ALLOW rows
--   R7u an unreadable parent grant read as covering            → the "Q-R R7 parent" DENY rows
--   R8p serve a signed pre-handshake EXECUTE                  → the "Q-R R8" 401 rows
-- ════════════════════════════════════════════════════════════════════════════════

/-- The open grant (`*` on the three required dimensions, `peers` absent) with the
members in `drop` REMOVED and those in `set` added or overriding. -/
def qrG (set : List (String × Value) := []) (drop : List String := []) (res : List String := ["*"]) : Value :=
  let base : List (String × Value) :=
    [("handlers", scopeV ["*"] []), ("resources", scopeV res []), ("operations", scopeV ["*"] [])]
  let kept := base.filter (fun b => !(drop.contains b.1) && !(set.any (·.1 == b.1)))
  .map ((kept ++ set).map (fun (k, v) => (.text k, v)))

/-- `q2Grant` (handlers system/tree · operations get · resources app/*) with `drop` removed. -/
def qrMintG (set : List (String × Value) := []) (drop : List String := []) : Value :=
  match q2Grant set with
  | .map kvs => .map (kvs.filter (fun kv => match kv.1 with | .text k => !(drop.contains k) | _ => true))
  | v => v

/-- `configure` / `request` / `delegate` through the real capability handler with the
`grants` member exactly `grants?` (`none` = ABSENT), the caller holding `peersTok ["*"] []`. -/
def qrMintRaw (peer : EntityCore.Peer.Peer) (op : String) (grants? : Option Value) : IO (Nat × String) := do
  let cap := if op == "delegate" then withGrantee (peersTok ["*"] []) peer.identity.identityHash else peersTok ["*"] []
  let gk : List (Value × Value) := match grants? with | some g => [(.text "grants", g)] | none => []
  let params : Entity := match op with
    | "configure" => make "system/capability/policy-entry" (.map ([(.text "peer_pattern", .text "default")] ++ gk))
    | "delegate" => make "system/capability/delegate-request"
        (.map ([(.text "parent", .bytes cap.hash)] ++ gk))
    | _ => make "system/capability/request" (.map gk)
  let exec := tExec "qr" "system/capability" op params peer.identity.identityHash none
  pure (outcomeAnswer (← EntityCore.Peer.capabilityHandler peer exec (some cap)))

/-- check_permission (§5.2) for `echo` at `/{L}/system/validate/echo` with NO `resource`
— a dispatch that never consults the `resources` dimension. -/
def qrPermNoRes (tk : Entity) : Bool :=
  let L := xSelf.peerId
  let exec := make "system/protocol/execute"
    (.map [(.text "operation", .text "echo"), (.text "uri", .text ("/" ++ L ++ "/system/validate/echo"))])
  checkPermission L L exec tk "system/validate/echo" == .allow

/-- The §1.4 PD-2 gate toward a FOREIGN target (`zSelf`), ambient arm. -/
def qrPd2Foreign (tk : Entity) : Bool :=
  let res : Value := .map [(.text "targets", .array [.text "app/x"])]
  checkOutboundSubDispatch xSelf.peerId zSelf.peerId "system/tree" "get" tk res none

def qrTokN (gs : List Value) : Entity := make "system/capability/token" (.map [(.text "grants", .array gs)])

/-- `rzaChain` with a LIST of grants on each link. -/
def qrChain (childGs parentGs : List Value) : ChainVerdict :=
  let L := xSelf.peerId
  let g := ByteArray.mk #[1, 2, 3]
  let leaf := make "system/capability/token" (.map
    [ (.text "granter", .bytes g), (.text "grantee", .bytes (ByteArray.mk #[9])),
      (.text "grants", .array childGs) ])
  let root := make "system/capability/token" (.map
    [ (.text "granter", .bytes (ByteArray.mk #[7])), (.text "grantee", .bytes g),
      (.text "grants", .array parentGs) ])
  let link (e : Entity) : ResolvedLink :=
    { entity := e, granterPeer := some L, sigValid := true, granteeResolvable := true }
  verifyChain { links := [link leaf, link root], rootAuthority := .single true } L 0

/-- `rzaSend` with a LIST of grants on each link (the peer mints the root; `clientSelf`
re-delegates the leaf to itself and presents it), on an ESTABLISHED connection. -/
def qrChainSend (peer : EntityCore.Peer.Peer) (parentGs childGs : List Value) (rel op : String) :
    IO (Nat × String) := do
  let (root, rootSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none parentGs
  let leaf := make "system/capability/token" (.map
    [ (.text "granter", .bytes clientSelf.identityHash), (.text "grantee", .bytes clientSelf.identityHash),
      (.text "grants", .array childGs), (.text "created_at", .uint 1),
      (.text "parent", .bytes root.hash) ])
  let leafSig := EntityCore.Identity.signEntity clientSelf leaf
  let exec := tExec "qr-7" (localAbs peer rel) op
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) clientSelf.identityHash (some leaf.hash)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  let env : Envelope := { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (leaf.hash, leaf), (leafSig.hash, leafSig), (root.hash, root), (rootSig.hash, rootSig),
      (peer.identity.identityHash, peer.identity.peerEntity) ] }
  match ← tDispatch peer (← establishedConnOf env) env with
  | none => pure (0, "SILENTLY DROPPED")
  | some r => pure (((uintField r.root "status").getD 0).toNat,
                    ((field r.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")

/-- A 66-char string that is BOTH a valid hex form (lowercase hex, 66 chars) AND Base58
that decodes as a peer-id (key_type 0x00, hash_type 0x01 — not canonical): read as Base58
it would be `400 unsupported_key_type`; the hex test runs first, so it is the hex form. -/
def qrHexBase58 : String := "139111111111111111111111111111111111111111111111111111111111111111"

def qrCases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let pm ← tCreate (openGrants := false) (conformance := false)
  fxWidePolicy pm pm.identity.identityHash
  let pL ← rdPeer
  let echo := "system/validate/echo"
  let ops := ["configure", "request", "delegate"]
  let peersNullExcl : Value := .map [(.text "include", .array [.text "*"]), (.text "exclude", .null)]
  -- ── R1: `peers: null` (and `exclude: null`) is ABSENT ──────────────────────────
  for op in ops do
    let a ← ruMint pm op [q2Grant []]
    let n ← ruMint pm op [q2Grant [("peers", .null)]]
    let x ← ruMint pm op [q2Grant [("peers", peersNullExcl)]]
    rows := rows ++ [
      (s!"Q-R R1 {op} antecedent: peers ABSENT -> admitted 200 (got {a.1} {a.2})", a.1 == 200, true),
      (s!"Q-R R1 {op}: peers null is ABSENT -> admitted 200 (got {n.1} {n.2})", n.1 == 200, true),
      (s!"Q-R R1 {op}: peers (include [*], exclude null) -> admitted 200 (got {x.1} {x.2})", x.1 == 200, true) ]
  let tNull := rzTok (rzGrant "peers" .null)
  let tAbs := rzTok (rzGrant "none" .null)
  let tStar := rzTok (rzGrant "peers" (scopeV ["*"] []))
  rows := rows ++ [
    ("Q-R R1 dispatch antecedent: peers ABSENT -> allow (local target) at all three sites", rzSites tAbs == (true, true, true), true),
    ("Q-R R1 dispatch: peers null reads the DEFAULT -> allow (local target) at all three sites", rzSites tNull == (true, true, true), true),
    ("Q-R R1 dispatch: peers {include:[*], exclude: null} -> allow at all three sites",
      rzSites (rzTok (rzGrant "peers" peersNullExcl)) == (true, true, true), true),
    ("Q-R R1 PD-2 antecedent: peers [*] -> a FOREIGN target is allowed", qrPd2Foreign tStar, true),
    ("Q-R R1 PD-2: peers null is the default {include:[local]} -> a FOREIGN target is denied", qrPd2Foreign tNull, false),
    ("Q-R R1 PD-2: peers ABSENT -> a FOREIGN target is denied (the same default)", qrPd2Foreign tAbs, false) ]
  let wA ← rdSend pL [rzGrant "none" .null ["*", "/*/*"]] echo "echo"
  let wN ← rdSend pL [rzGrant "peers" .null ["*", "/*/*"]] echo "echo"
  let w7 ← rdSend pL [rzGrant "peers" (.uint 7) ["*", "/*/*"]] echo "echo"
  rows := rows ++ [
    (s!"Q-R R1 wire antecedent: caller grant peers ABSENT -> 200 (got {wA.1} {wA.2})", wA.1 == 200, true),
    (s!"Q-R R1 wire: caller grant peers null -> 200 (got {wN.1} {wN.2})", wN.1 == 200, true),
    (s!"Q-R R1 wire control: caller grant peers 7 (present, not a map) -> 403 (got {w7.1} {w7.2})", w7 == (403, "capability_denied"), true) ]
  let openG := rzGrant "none" .null
  let nullP := rzGrant "peers" .null
  let onlyZ := rzGrant "peers" (scopeV [zSelf.peerId] [])
  rows := rows ++ [
    ("Q-R R1 chain: child peers null, parent peers null -> allows", qrChain [nullP] [nullP] == .allow, true),
    ("Q-R R1 chain: child peers null, parent peers ABSENT -> allows (both the default)", qrChain [nullP] [openG] == .allow, true),
    ("Q-R R1 chain: child peers null (default {include:[local]}) under parent peers [z] only -> denies",
      qrChain [nullP] [onlyZ] == .allow, false) ]
  -- ── R2: a REQUIRED dimension null or MISSING is unreadable ─────────────────────
  for op in ops do
    for d in ["operations", "handlers", "resources"] do
      let m ← ruMint pm op [qrMintG [] [d]]
      let n ← ruMint pm op [q2Grant [(d, .null)]]
      rows := rows ++ [
        (s!"Q-R R2 {op}: {d} missing -> 400 invalid_request (got {m.1} {m.2})", m == (400, "invalid_request"), true),
        (s!"Q-R R2 {op}: {d} null -> 400 invalid_request (got {n.1} {n.2})", n == (400, "invalid_request"), true) ]
  for d in ["operations", "handlers", "resources"] do
    rows := rows ++ [
      (s!"Q-R R2 dispatch: {d} missing -> denies at all three sites", rzSites (rzTok (qrG [] [d])) == (false, false, false), true),
      (s!"Q-R R2 dispatch: {d} null -> denies at all three sites", rzSites (rzTok (qrG [(d, .null)])) == (false, false, false), true) ]
  let wMo ← rdSend pL [qrG [] ["operations"] ["*", "/*/*"]] echo "echo"
  let wNh ← rdSend pL [qrG [("handlers", .null)] [] ["*", "/*/*"]] echo "echo"
  let wOk ← rdSend pL [qrG [] [] ["*", "/*/*"]] echo "echo"
  -- echo carries no resource, so `resources` is never consulted: only here does a
  -- missing dimension read as an EMPTY scope fail OPEN (the rows above fail closed
  -- either way, because the consulted empty include matches nothing).
  let wMr ← rdSend pL [qrG [] ["resources"]] echo "echo"
  rows := rows ++ [
    (s!"Q-R R2 wire antecedent: the open caller grant -> 200 (got {wOk.1} {wOk.2})", wOk.1 == 200, true),
    (s!"Q-R R2 wire: caller grant operations missing -> 403 (got {wMo.1} {wMo.2})", wMo == (403, "capability_denied"), true),
    (s!"Q-R R2 wire: caller grant handlers null -> 403 (got {wNh.1} {wNh.2})", wNh == (403, "capability_denied"), true),
    (s!"Q-R R2 wire: caller grant resources MISSING, echo (no resource) -> 403 (got {wMr.1} {wMr.2})", wMr == (403, "capability_denied"), true),
    ("Q-R R2 chain: child operations MISSING, parent open -> denies", qrChain [qrG [] ["operations"]] [openG] == .allow, false),
    ("Q-R R2 chain: child handlers null, parent open -> denies", qrChain [qrG [("handlers", .null)]] [openG] == .allow, false),
    ("Q-R R2 chain: parent resources MISSING, child open -> denies", qrChain [openG] [qrG [] ["resources"]] == .allow, false) ]
  -- ── R3: a grant element not a map; `grants` absent or not an array ─────────────
  for op in ops do
    let ok ← qrMintRaw pm op (some (.array [q2Grant []]))
    rows := rows ++ [(s!"Q-R R3 {op} antecedent: grants [a well-typed grant] -> 200 (got {ok.1} {ok.2})", ok.1 == 200, true)]
    for (w, g?) in [("grants [7]", some (.array [.uint 7])),
                    ("grants [a well-typed grant, 7]", some (.array [q2Grant [], .uint 7])),
                    ("grants ABSENT", none),
                    ("grants \"x\" (not an array)", some (.text "x")),
                    ("grants {} (a map, not an array)", some (.map []))] do
      let r ← qrMintRaw pm op g?
      rows := rows ++ [(s!"Q-R R3 {op}: {w} -> 400 invalid_request (got {r.1} {r.2})", r == (400, "invalid_request"), true)]
  let callerG : List Value := [.map [ (.text "handlers", scopeV ["*"] []), (.text "resources", scopeV ["*"] []),
                                      (.text "operations", scopeV ["*"] []) ]]
  let d7 ← rdSendParams pL callerG "system/capability" "request"
    (make "system/capability/request" (.map [(.text "grants", .array [.uint 7])]))
  let dAbs ← rdSendParams pL callerG "system/capability" "request" (make "system/capability/request" (.map []))
  rows := rows ++ [
    (s!"Q-R R3 dispatch: request grants [7] -> 400 invalid_request (got {d7.1} {d7.2})", d7 == (400, "invalid_request"), true),
    (s!"Q-R R3 dispatch: request grants ABSENT -> 400 invalid_request (got {dAbs.1} {dAbs.2})", dAbs == (400, "invalid_request"), true) ]
  -- ── R4: readability first, then the `peers` form test, then the subset bound ──
  for op in ops do
    let both ← ruMint pm op [q2Grant [("operations", .uint 7), ("peers", scopeV [shaForm xSelf] [])]]
    let form ← ruMint pm op [q2Grant [("peers", scopeV [shaForm xSelf] [])]]
    rows := rows ++ [
      (s!"Q-R R4 {op}: unreadable operations AND a SHA-256-form peers -> 400 invalid_request (got {both.1} {both.2})",
        both == (400, "invalid_request"), true),
      (s!"Q-R R4 {op} antecedent: SHA-256-form peers alone -> 400 unsupported_key_type (got {form.1} {form.2})",
        form == (400, "unsupported_key_type"), true) ]
    if op != "configure" then
      let ex ← ruMint pm op [q2Grant [("resources", scopeV ["/*/*"] []), ("peers", scopeV [shaForm xSelf] [])]]
      rows := rows ++ [(s!"Q-R R4 {op}: a SHA-256-form peers on a grant that ALSO exceeds the caller -> 400 unsupported_key_type, not 403 (got {ex.1} {ex.2})",
        ex == (400, "unsupported_key_type"), true)]
  -- ── R5: a short canonical Base58 peer_pattern is none of the three forms ──────
  let shortPid := EntityCore.PeerId.formatPeerId 1 0 (ByteArray.mk (Array.replicate 16 0x22))
  let rShort ← q8Configure pm shortPid
  let rHex ← q8Configure pm qrHexBase58
  let storedHex ← EntityCore.Store.getAt pm.store ("/" ++ pm.localPeer ++ "/system/capability/policy/" ++ qrHexBase58)
  rows := rows ++ [
    -- Re-pinned 2026-10-05 (0.8.3.24, V-1), not counted: "canonical by key/hash type" is
    -- no longer canonical — the 16-byte digest fails the form's length. The antecedent is
    -- what R5 needs: it DECODES as Ed25519 identity-form and is under the 46-char floor.
    ("Q-R R5 antecedent: the short value decodes as Ed25519 identity-form, is < 46 chars (and, 0.8.3.24, is NOT canonical)",
      (match EntityCore.PeerId.parsePeerId shortPid with | some (1, 0, _) => true | _ => false)
        && shortPid.length < 46 && !EntityCore.PeerId.isCanonicalPeerId shortPid, true),
    -- Re-pinned 2026-10-05 (post-0.8.3.24 rev 1, X-7 step 4): it decodes -> unsupported_key_type.
    (s!"Q-R R5: configure peer_pattern a short (16 B) Ed25519 Base58 -> 400 unsupported_key_type (got {rShort.1} {rShort.2})",
      rShort == (400, "unsupported_key_type"), true),
    ("Q-R R5 antecedent: the overlap string is 66-char lowercase hex AND decodes as a NON-canonical Base58 peer-id",
      qrHexBase58.length == 66 && EntityCore.Capability.isPeerId qrHexBase58
        && (EntityCore.PeerId.parsePeerId qrHexBase58).isSome && !EntityCore.PeerId.isCanonicalPeerId qrHexBase58, true),
    -- Re-pinned 2026-10-05 (post-0.8.3.24 rev 1, X-1 / X-7 step 3): still the HEX arm (it
    -- wins over the decode), but a hex form is `00` + 64, so "13…" is refused, not stored.
    (s!"Q-R R5: configure peer_pattern the hex/Base58 overlap -> the HEX arm, not 00+64 -> 400 invalid_request, not stored (got {rHex.1} {rHex.2})",
      rHex == (400, "invalid_request") && storedHex.isNone, true) ]
  -- ── R6: an unreadable dimension the dispatch never consults still satisfies nothing ──
  let goInput := qrG [("resources", .uint 7)]
  rows := rows ++ [
    ("Q-R R6 antecedent: resources {include:[*]}, EXECUTE with no resource -> check_permission allows",
      qrPermNoRes (rzTok (qrG [])), true),
    ("Q-R R6 antecedent: resources {include:[]} (readable, empty), no resource -> allows (not consulted)",
      qrPermNoRes (rzTok (qrG [("resources", scopeV [] [])])), true),
    ("Q-R R6: go's input {handlers *, operations *, resources 7}, no resource -> denies", qrPermNoRes (rzTok goInput), false),
    ("Q-R R6: resources MISSING, no resource -> denies", qrPermNoRes (rzTok (qrG [] ["resources"])), false),
    ("Q-R R6: resources null, no resource -> denies", qrPermNoRes (rzTok (qrG [("resources", .null)])), false),
    ("Q-R R6: resources {include:\"*\"} (not an array), no resource -> denies",
      qrPermNoRes (rzTok (qrG [("resources", .map [(.text "include", .text "*")])])), false),
    ("Q-R R6: resources {include:[*], exclude:[7]}, no resource -> denies",
      qrPermNoRes (rzTok (qrG [("resources", .map [(.text "include", .array [.text "*"]), (.text "exclude", .array [.uint 7])])])), false),
    ("Q-R R6 per grant: [go's input, a readable open grant] -> the readable grant allows",
      qrPermNoRes (qrTokN [goInput, qrG []]), true) ]
  let w6 ← rdSend pL [qrG [("resources", .uint 7)]] echo "echo"
  let w6ok ← rdSend pL [qrG [] [] ["*", "/*/*"]] echo "echo"
  rows := rows ++ [
    (s!"Q-R R6 wire antecedent: the open caller grant, echo (no resource) -> 200 (got {w6ok.1} {w6ok.2})", w6ok.1 == 200, true),
    (s!"Q-R R6 wire: go's input as the caller grant, echo (no resource) -> 403 (got {w6.1} {w6.2})", w6 == (403, "capability_denied"), true) ]
  -- ── R7: an unreadable grant on a chain link fails scope_subset — never dropped ──
  let narrow := qrG [("operations", scopeV ["get"] [])]
  let narrow2 := qrG [("operations", scopeV ["put"] [])]
  let unread := qrG [("resources", .uint 7)]
  rows := rows ++ [
    ("Q-R R7 antecedent: child [narrow, narrow2] under parent [open] -> allows", qrChain [narrow, narrow2] [openG] == .allow, true),
    ("Q-R R7: child [narrow, UNREADABLE] under parent [open] -> denies (not: drop it and verify)",
      qrChain [narrow, unread] [openG] == .allow, false),
    ("Q-R R7: child [UNREADABLE] alone under parent [open] -> denies (not: drop it, verify vacuously)",
      qrChain [unread] [openG] == .allow, false),
    ("Q-R R7: child [operations MISSING] under parent [open] -> denies", qrChain [qrG [] ["operations"]] [openG] == .allow, false),
    ("Q-R R7: parent [UNREADABLE] alone, child [narrow] -> denies", qrChain [narrow] [unread] == .allow, false) ]
  let res := ["*", "/*/*"]
  let narrowW := qrG [("operations", scopeV ["echo"] [])] [] res
  let narrowW2 := qrG [("operations", scopeV ["get"] [])] [] res
  let c7ok ← qrChainSend pL [qrG [] [] res] [narrowW, narrowW2] echo "echo"
  let c7bad ← qrChainSend pL [qrG [] [] res] [narrowW, qrG [("resources", .uint 7)] [] res] echo "echo"
  rows := rows ++ [
    (s!"Q-R R7 wire antecedent: leaf [narrow-echo, narrow-get] under the open root -> 200 (got {c7ok.1} {c7ok.2})", c7ok.1 == 200, true),
    (s!"Q-R R7 wire: leaf [narrow-echo, UNREADABLE] under the open root -> 403 (got {c7bad.1} {c7bad.2})",
      c7bad == (403, "capability_denied"), true) ]
  -- R7, PARENT side (the row corrected 2026-10-03): PER GRANT PAIR. An unreadable parent
  -- grant covers nothing, but a readable sibling parent grant may still cover the child.
  -- Plants: R7w (fail the link if ANY parent grant is unreadable) -> the ALLOW rows red;
  -- R7u (an unreadable parent grant read as covering) -> the DENY rows red.
  let pGood := qrG [] [] ["/*/*"]
  let pUnread := qrG [("operations", .uint 7)] [] ["/*/*"]
  let cEcho := qrG [("operations", scopeV ["echo"] [])] [] ["/*/*"]
  rows := rows ++ [
    ("Q-R R7 parent: [good, {operations: 7}], child [operations echo] -> ALLOWS (the readable sibling covers)",
      qrChain [cEcho] [pGood, pUnread] == .allow, true),
    ("Q-R R7 parent: [{operations: 7}] alone, child [operations echo] -> DENIES (an unreadable grant covers nothing)",
      qrChain [cEcho] [pUnread] == .allow, false) ]
  let p7ok ← qrChainSend pL [pGood, pUnread] [cEcho] echo "echo"
  let p7bad ← qrChainSend pL [pUnread] [cEcho] echo "echo"
  rows := rows ++ [
    (s!"Q-R R7 parent wire: root [good, operations-7 grant], leaf [operations echo] -> echo 200 (got {p7ok.1} {p7ok.2})",
      p7ok.1 == 200, true),
    (s!"Q-R R7 parent wire: root [operations-7 grant] alone, leaf [operations echo] -> 403 (got {p7bad.1} {p7bad.2})",
      p7bad == (403, "capability_denied"), true) ]
  pure rows

/-- R8 over a REAL socket served by `Transport.serveConnection`, plus the §6.11 seam: a
signed non-connect EXECUTE before the handshake completes is `401 authentication_failed`
(§4.2's third pre-authorization rule; §4.7's 0.8.2.5 note), after Q-5's invalid-path row
and the foreign-namespace row; the same frame after the handshake is served. -/
def qrWire : IO (List (String × Bool × Bool)) := do
  let pw ← rdPeer
  let echo := "system/validate/echo"
  let mut rows : List (String × Bool × Bool) := []
  let is (r : Option (Nat × String × String)) (st : Nat) (cd : String) : Bool :=
    match r with | some (s, c, _) => s == st && (cd == "" || c == cd) | none => false
  -- §4.2 (0.8.3.26): before establishment the responder accepts only `authenticate`;
  -- anything else ends the session with NO frame — the address rows included (§6.5's
  -- chain forks on the session state before the address gate). One session per frame.
  let preEst (frame : ByteArray) : IO (Option (Nat × String × String) × Bool) := do
    let (c, _) ← rawSession pw
    let r ← rxSendRead c frame
    let ended ← eofWithin c 2000
    cClose c
    pure (r, ended)
  let (own, ownE) ← preEst (← ruFrame pw ("/" ++ pw.localPeer ++ "/" ++ echo))
  let (fo, foE) ← preEst (← ruFrame pw ("/" ++ zSelf.peerId ++ "/" ++ echo))
  let (bad, badE) ← preEst (← ruFrame pw ("/foo/" ++ echo))
  let (hel, helE) ← preEst (encV (envelopeToCbor { root := make "system/protocol/execute" (.map
      [ (.text "request_id", .text "qr-h"), (.text "uri", .text "system/protocol/connect"),
        (.text "operation", .text "hello"), (.text "params", toCbor rfParams) ]), included := [] }))
  let (ren, renE) ← preEst (rxHello "qr-renew")
  let (rsp, rspE) ← preEst (encV (envelopeToCbor (mkResp "qr-resp")))
  rows := rows ++ [
    (s!"pre-establishment: a SIGNED, covered EXECUTE at the own namespace -> no frame, session ended ({rxShow own})",
      own.isNone && ownE, true),
    (s!"pre-establishment: a SIGNED EXECUTE at a FOREIGN namespace -> no frame, session ended ({rxShow fo})",
      fo.isNone && foE, true),
    (s!"pre-establishment: a SIGNED EXECUTE at an invalid path -> no frame, session ended ({rxShow bad})",
      bad.isNone && badE, true),
    (s!"pre-establishment: connect hello -> no frame, session ended ({rxShow hel})", hel.isNone && helE, true),
    (s!"pre-establishment: connect:renew before authenticate -> no frame, session ended ({rxShow ren})",
      ren.isNone && renE, true),
    (s!"pre-establishment: an EXECUTE_RESPONSE -> no frame, session ended ({rxShow rsp})", rsp.isNone && rspE, true) ]
  -- antecedent: the SAME frame on a connection whose handshake completed.
  let c2p ← rawSession pw
  let c2 := c2p.1
  let (hs, as) ← q5Establish c2p
  let est ← rxSendRead c2 (← ruFrame pw ("/" ++ pw.localPeer ++ "/" ++ echo))
  rows := rows ++ [
    ("Q-R R8 antecedent: the responder's first frame is its hello, then signed authenticate 200", hs == 200 && as == 200, true),
    (s!"Q-R R8 antecedent: the same SIGNED EXECUTE after the handshake -> 200 ({rxShow est})", is est 200 "", true) ]
  cClose c2
  -- in-process: the same envelope on a fresh vs an established Conn.
  let fresh ← rdSendParams pw EntityCore.Peer.openGrantsScope echo "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) (some (← sessConn))
  let estd ← rdSendParams pw EntityCore.Peer.openGrantsScope echo "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) (some (← establishedConn))
  rows := rows ++ [
    (s!"pre-establishment in-process: signed EXECUTE on a never-authenticated Conn -> no frame (got {fresh.1} {fresh.2})",
      fresh == (0, "SILENTLY DROPPED"), true),
    (s!"Q-R R8 in-process antecedent: the same on an established Conn -> 200 (got {estd.1} {estd.2})", estd.1 == 200, true) ]
  -- THE SEAM (§6.11): on an established socket, dispatch-outbound sends its outbound
  -- EXECUTE back over the SAME connection; the client RE-ENTERS with a signed EXECUTE of
  -- its own before answering, then answers. R8 must refuse neither.
  let ps ← tCreate (openGrants := false) (conformance := true)
  let dout := "system/validate/dispatch-outbound"
  let g := match EntityCore.Peer.ownGrantsFor dout with
    | [.map kvs] => .map (kvs ++ [(.text "peers", scopeV [clientSelf.peerId] [])])
    | _ => .null
  let (tk, sg) := EntityCore.Peer.mintTokenAt ps 1 ps.identity.identityHash none none [g]
  EntityCore.Store.bind ps.store (grantPathFor ps.localPeer dout) tk
  EntityCore.Store.bind ps.store (sigPathOf ps tk.hash) sg
  let c3p ← rawSession ps
  let c3 := c3p.1
  let (hs3, as3) ← q5Establish c3p
  let (cap, capSig) ← EntityCore.Peer.mintToken ps clientSelf.identityHash none EntityCore.Peer.openGrantsScope
  let params := make "primitive/any" (.map
    [ (.text "target", .text ("/" ++ clientSelf.peerId ++ "/" ++ echo)),
      (.text "operation", .text "echo"), (.text "value", .map [(.text "x", .uint 1)]) ])
  let exec := tExec "qr-seam" (localAbs ps dout) "dispatch" params clientSelf.identityHash (some cap.hash)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  let frame := encV (envelopeToCbor { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig), (ps.identity.identityHash, ps.identity.peerEntity) ] })
  cRaw c3 (EntityCore.Net.be32 frame.size ++ frame)
  let outReq ← within 3000 (cRead c3)
  let (outOk, reentry, final) ← match outReq with
    | some (some oenv) =>
      if oenv.root.typ != "system/protocol/execute" then pure (false, none, none)
      else do
        let orid := (textField oenv.root "request_id").getD ""
        -- re-enter before answering: a signed echo of our own on the same connection.
        let re ← rxSendRead c3 (← ruFrame ps ("/" ++ ps.localPeer ++ "/" ++ echo))
        -- §3.3 (folded): the answer is signed over its root by the peer asked (this client)
        -- and names the envelope it answers, or the caller discards it.
        let resp := encV (envelopeToCbor
          (EntityCore.Transport.sealResponse (some clientSelf) (some (envelopeName oenv)) (mkResp orid)))
        cRaw c3 (EntityCore.Net.be32 resp.size ++ resp)
        let fin ← match ← within 3000 (cRead c3) with
          | some (some fenv) => pure (some (((uintField fenv.root "status").getD 0).toNat,
                                            (textField fenv.root "request_id").getD ""))
          | _ => pure none
        pure (true, re, fin)
    | _ => pure (false, none, none)
  cClose c3
  rows := rows ++ [
    ("Q-R R8 seam antecedent: the dispatch-outbound session is established (first frame hello, authenticate 200)", hs3 == 200 && as3 == 200, true),
    ("Q-R R8 seam: dispatch-outbound's outbound EXECUTE reaches the client over the same connection", outOk, true),
    (s!"Q-R R8 seam: the client's RE-ENTRANT signed EXECUTE during the outbound -> 200 ({rxShow reentry})", is reentry 200 "", true),
    (s!"Q-R R8 seam: dispatch-outbound completes -> 200 correlated (got {final})", final == some (200, "qr-seam"), true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- 0.8.3.24 — SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24 (2026-10-05). Every gap fails
-- OPEN. No oracle check drives any of these; these rows are the gate.
--   V-1 a peer-id has the digest length its form fixes (`in_declared_form`)
--   V-2 a non-map `constraints`/`allowances` makes the grant unreadable at EVERY site
--   V-3 ONE `grant_readable` (with the `peers`-value test) at listing and `grant_subset`
--   V-4 no rescue of an unreadable handler grant by the PD-2 credential relaxation
--   V-5 a hex `peer_pattern` is the ACTIVE format's length (row only) — superseded by
--       post-0.8.3.24 rev 1 X-1: `00` + 64 on every home (the rows still hold)
-- PLANTS (scratch copies, each must turn its rows red):
--   V1p1 drop the length test from `inDeclaredForm`       → V1a, V1c, V1d, V1g (+ predicate rows)
--   V1p2 the length test only for hash_type 0x00          → V1e (predicate + the 33-byte path)
--   V2p  drop `attenMapsReadable` from `grantReadable`     → V2a, V2b, V2d, V2e (V2c stays green)
--   V3p  skip the `peers` test at the listing site only    → V3a
--   V4p  the relaxation before the readability test (PD-2) → V4a
--   V5p  accept the SHA-384 hex length too                 → V5a
-- ════════════════════════════════════════════════════════════════════════════════

/-- An Ed25519 identity-form value with an `n`-byte digest. -/
def v1Ed (n : Nat) : String := EntityCore.PeerId.formatPeerId 1 0 (ByteArray.mk (Array.replicate n 0x33))
/-- An Ed448 SHA-256-form value with an `n`-byte digest. -/
def v1Ed448 (n : Nat) : String := EntityCore.PeerId.formatPeerId 2 1 (ByteArray.mk (Array.replicate n 0x44))
def v1Kt (kt ht n : Nat) : String := EntityCore.PeerId.formatPeerId kt ht (ByteArray.mk (Array.replicate n 0x55))

/-- The dispatch-outbound handler's own grant with `extra` members, re-minted and bound
(signed), then `dispatch-outbound` to `zSelf` through the real dispatch. A gate that passes
reaches the seam this unit has none of: 503 service_unavailable (X-10). -/
def v24Outbound (extra : List (Value × Value)) : IO (Nat × String) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let dout := "system/validate/dispatch-outbound"
  let g := match EntityCore.Peer.ownGrantsFor dout with
    | [.map kvs] => .map (kvs ++ [(.text "peers", scopeV ["*"] [])] ++ extra)
    | _ => .null
  let (tk, sg) := EntityCore.Peer.mintTokenAt peer 1 peer.identity.identityHash none none [g]
  EntityCore.Store.bind peer.store (grantPathFor peer.localPeer dout) tk
  EntityCore.Store.bind peer.store (sigPathOf peer tk.hash) sg
  let params := make "primitive/any" (.map
    [ (.text "target", .text ("/" ++ zSelf.peerId ++ "/system/validate/echo")),
      (.text "operation", .text "echo"), (.text "value", .map [(.text "x", .uint 1)]) ])
  rdSendParams peer EntityCore.Peer.openGrantsScope dout "dispatch" params

/-- The PD-2 gate (pure) toward `pd2Bob` from `pd2Alice`, the dispatch-outbound handler
grant carrying `extra`, relaxed to `relax`. -/
def v4Gate (extra : List (Value × Value)) (relax : Option Scope) : Bool :=
  let g := match EntityCore.Peer.ownGrantsFor "system/validate/dispatch-outbound" with
    | [.map kvs] => .map (kvs ++ extra)
    | _ => .null
  checkOutboundSubDispatch pd2Alice pd2Bob "system/validate/echo" "echo"
    (make "system/capability/token" (.map [(.text "grants", .array [g])])) pd2Resource relax

def v24Cases : IO (List (String × Bool × Bool)) := do
  let isC := EntityCore.PeerId.isCanonicalPeerId
  let ndf := EntityCore.PeerId.nonDeclaredFormSegment
  let ed33 := v1Ed 33
  let ed31 := v1Ed 31
  let e448s := v1Ed448 31
  let e448l := v1Ed448 33
  let ops := ["configure", "request", "delegate"]
  let pm ← tCreate (openGrants := false) (conformance := false)
  fxWidePolicy pm pm.identity.identityHash
  let mut rows : List (String × Bool × Bool) := [
    -- the table, as data
    ("V-1 antecedent: declared_digest_length over 0x01-0x0A, 0xFE is [32,32,32,32,32,32,32,32,33,33,32]",
      ([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0xFE].map EntityCore.PeerId.declaredDigestLength)
        == [32, 32, 32, 32, 32, 32, 32, 32, 33, 33, 32].map some, true),
    ("V-1 antecedent: the 33-byte Ed25519 / Ed448 values and the 0x0B values pass is_peer_id (>= 46)",
      [ed33, e448l, v1Kt 0x0B 0x00 33, v1Ed 32].all EntityCore.Capability.isPeerId, true),
    ("V-1 antecedent: the 31-byte Ed25519 / Ed448 values are under is_peer_id's floor (< 46)",
      ed31.length < 46 && e448s.length < 46, true),
    ("V-1 antecedent: every V-1 value DECODES (§7.4)",
      [ed33, ed31, e448s, e448l].all (fun p => (EntityCore.PeerId.parsePeerId p).isSome), true),
    -- is_canonical_peer_id / in_declared_form
    ("V-1 is_canonical_peer_id: Ed25519 identity, 33-byte digest -> false", isC ed33, false),
    ("V-1 is_canonical_peer_id: Ed25519 identity, 31-byte digest -> false", isC ed31, false),
    ("V-1 is_canonical_peer_id: Ed448 SHA-256-form, 31-byte digest -> false", isC e448s, false),
    ("V-1 is_canonical_peer_id: Ed448 SHA-256-form, 33-byte digest -> false", isC e448l, false),
    ("V-1 in_declared_form: 0x09 identity 33 B -> true, 32 B -> false",
      EntityCore.PeerId.inDeclaredForm 0x09 0x00 (ByteArray.mk (Array.replicate 33 1))
        && !EntityCore.PeerId.inDeclaredForm 0x09 0x00 (ByteArray.mk (Array.replicate 32 1)), true),
    ("V1e path guard (predicate): Ed448 SHA-256-form 31 B is not in its declared form", ndf e448s, true),
    ("V1e path guard (predicate): Ed448 SHA-256-form 33 B is not in its declared form", ndf e448l, true),
    ("V1d path guard (predicate): Ed25519 identity 33 B is not in its declared form", ndf ed33, true),
    ("V1f path guard (predicate): 0x0B (no declared form), 33 B -> not refused", ndf (v1Kt 0x0B 0x00 33), false),
    ("V1f path guard (predicate): 0x0B, 7 B -> not refused", ndf (v1Kt 0x0B 0x01 7), false),
    ("V-1 path guard (predicate): 0x09 identity 33 B (its declared form) -> not refused", ndf (v1Kt 0x09 0x00 33), false),
    ("V-1 path guard (predicate): 0x09 identity 32 B -> refused", ndf (v1Kt 0x09 0x00 32), true),
    -- V1i positive controls
    ("V1i: the peer's own id is canonical", isC pm.localPeer, true),
    ("V1i: clientSelf / xSelf / ySelf / zSelf are canonical",
      [clientSelf.peerId, xSelf.peerId, ySelf.peerId, zSelf.peerId].all isC, true),
    ("V1i: pd2Alice / pd2Bob / lp (oracle-shaped fixtures) are canonical", [pd2Alice, pd2Bob, lp].all isC, true),
    ("V1i: Ed448 SHA-256-form 32 B and ML-DSA-65 SHA-256-form 32 B are canonical",
      isC (v1Ed448 32) && isC (v1Kt 3 1 32), true),
    ("V1i: Ed25519 identity 32 B is canonical, and validate_absolute_path passes it",
      isC (v1Ed 32) && validateAbsolutePath ("/" ++ v1Ed 32 ++ "/system/tree"), true) ]
  -- V1a / V1b at mint, with a control
  for op in ops do
    let a ← ruMint pm op (ruMintGrants [ed33] [])
    let b ← ruMint pm op (ruMintGrants [ed31] [])
    let ax ← ruMint pm op (ruMintGrants ["*"] [ed33])
    let ok ← ruMint pm op (ruMintGrants [xSelf.peerId] [])
    rows := rows ++ [
      (s!"V1a {op}: peers include [Ed25519 identity 33 B] -> 400 unsupported_key_type (got {a.1} {a.2})",
        a == (400, "unsupported_key_type"), true),
      (s!"V1a {op}: peers exclude [Ed25519 identity 33 B] -> 400 unsupported_key_type (got {ax.1} {ax.2})",
        ax == (400, "unsupported_key_type"), true),
      (s!"V1b {op}: peers include [Ed25519 identity 31 B] -> 400 unsupported_key_type (got {b.1} {b.2})",
        b == (400, "unsupported_key_type"), true),
      (s!"V1a {op} control: peers include [canonical] -> 200 (got {ok.1} {ok.2})", ok.1 == 200, true) ]
  -- V1c a RECEIVED signed grant: the three sites (pure) and the real dispatch
  let bad := rzTok (qrG [("peers", scopeV ["*"] [ed33])])
  let good := rzTok (qrG [("peers", scopeV ["*"] [ySelf.peerId])])
  let (bP, bD, bL) := rzSites bad
  let (gP, gD, gL) := rzSites good
  let pw ← rdPeer
  let echo := "system/validate/echo"
  let wBad ← rdSend pw [qrG [("peers", scopeV ["*"] [ed33])]] echo "echo"
  let wGood ← rdSend pw [qrG [("peers", scopeV ["*"] [ySelf.peerId])]] echo "echo"
  rows := rows ++ [
    ("V1c check_permission: peers {*, exclude [Ed25519 33 B]} -> satisfies nothing", bP, false),
    ("V1c PD-2: the same grant -> satisfies nothing", bD, false),
    ("V1c check_path_permission: the same grant -> satisfies nothing", bL, false),
    ("V1c control: exclude [a canonical id] -> all three sites allow", gP && gD && gL, true),
    (s!"V1c wire: caller grant peers \{*, exclude [Ed25519 33 B]} -> 403 (got {wBad.1} {wBad.2})", wBad.1 == 403, true),
    (s!"V1c wire control: exclude [a canonical id] -> 200 (got {wGood.1} {wGood.2})", wGood.1 == 200, true) ]
  -- V1d / V1e / V1f the path guard: validate_absolute_path, pathFlexOk, and over a socket
  let segs : List (String × String × Bool) :=
    [ ("V1d Ed25519 identity 33 B", ed33, false),
      ("V1e Ed448 SHA-256-form 31 B (also under is_peer_id's floor)", e448s, false),
      ("V1e' Ed448 SHA-256-form 33 B", e448l, false),
      ("V1f 0x0B (no declared form) 33 B", v1Kt 0x0B 0x00 33, true),
      ("V1f' 0x0B (no declared form) hash 0x01, 40 B", v1Kt 0x0B 0x01 40, true) ]
  for (w, seg, want) in segs do
    rows := rows ++ [
      (s!"{w}: validate_absolute_path -> {if want then "passes" else "fails"}",
        validateAbsolutePath ("/" ++ seg ++ "/system/tree"), want),
      (s!"{w}: resource target (pathFlexOk) -> {if want then "passes" else "invalid_path"}",
        EntityCore.Peer.pathFlexOk ("/" ++ seg ++ "/app/x"), want) ]
  let ps ← rdPeer
  let cp ← rawSession ps
  let c := cp.1
  let _ ← q5Establish cp
  for (w, seg, want) in segs do
    let r ← rxSendRead c (← ruFrame ps ("/" ++ seg ++ "/system/validate/echo"))
    let ok := match r with
      | some (400, cd, _) => cd == (if want then "invalid_request" else "invalid_path")
      | _ => false
    rows := rows ++ [(s!"{w} wire: signed EXECUTE rooted there -> 400 {if want then "invalid_request (foreign namespace, addressable)" else "invalid_path"} ({rxShow r})", ok, true)]
  cClose c
  -- V1g / V1h peer_pattern at configure
  let g1 ← q8Configure pm ed33
  let g2 ← q8Configure pm e448l
  let h1 ← q8Configure pm ed31
  let h2 ← q8Configure pm e448s
  rows := rows ++ [
    (s!"V1g configure peer_pattern Ed25519 identity 33 B -> 400 unsupported_key_type (got {g1.1} {g1.2})",
      g1 == (400, "unsupported_key_type"), true),
    (s!"V1g configure peer_pattern Ed448 SHA-256-form 33 B -> 400 unsupported_key_type (got {g2.1} {g2.2})",
      g2 == (400, "unsupported_key_type"), true),
    -- Re-pinned 2026-10-05 (post-0.8.3.24 rev 1, X-7 step 4 = X7b): no is_peer_id floor.
    (s!"V1h configure peer_pattern Ed25519 identity 31 B (< 46) -> 400 unsupported_key_type (X-7) (got {h1.1} {h1.2})",
      h1 == (400, "unsupported_key_type"), true),
    (s!"V1h configure peer_pattern Ed448 SHA-256-form 31 B (< 46) -> 400 unsupported_key_type (X-7) (got {h2.1} {h2.2})",
      h2 == (400, "unsupported_key_type"), true) ]
  -- V-2 constraints / allowances at every site
  let cases2 : List (String × List (String × Value) × Bool) :=
    [ ("V2a constraints: 7", [("constraints", .uint 7)], false),
      ("V2b allowances: \"x\"", [("allowances", .text "x")], false),
      ("V2 constraints: [] (an array)", [("constraints", .array [])], false),
      ("V2c constraints: null (absent)", [("constraints", .null)], true),
      ("V2c allowances: null (absent)", [("allowances", .null)], true),
      ("V2 control constraints: {} (a map)", [("constraints", .map [])], true),
      ("V2 control (no constraints)", [], true) ]
  for (w, kv, want) in cases2 do
    let tk := rzTok (qrG kv)
    let (p, d, l) := rzSites tk
    rows := rows ++ [
      (s!"{w}: check_permission -> {if want then "allows" else "denies"}", p, want),
      (s!"{w}: PD-2 gate -> {if want then "allows" else "denies"}", d, want),
      (s!"{w}: check_path_permission (listing) -> {if want then "allows" else "denies"}", l, want),
      (s!"{w}: check_caller_path -> {if want then "allows" else "denies"}",
        checkCallerPath xSelf.peerId "get" "app/x" tk [qrG []] "system/tree", want) ]
  let w2a ← rdSend pw [qrG [("constraints", .uint 7)]] echo "echo"
  let w2b ← rdSend pw [qrG [("allowances", .text "x")]] echo "echo"
  let w2c ← rdSend pw [qrG [("constraints", .null)]] echo "echo"
  let o2a ← v24Outbound [(.text "constraints", .uint 7)]
  let o2b ← v24Outbound [(.text "allowances", .text "x")]
  let o2c ← v24Outbound []
  rows := rows ++ [
    (s!"V2a wire: caller grant constraints 7 -> 403 (got {w2a.1} {w2a.2})", w2a.1 == 403, true),
    (s!"V2b wire: caller grant allowances \"x\" -> 403 (got {w2b.1} {w2b.2})", w2b.1 == 403, true),
    (s!"V2c wire: caller grant constraints null -> 200 (got {w2c.1} {w2c.2})", w2c.1 == 200, true),
    (s!"V2e wire PD-2: own grant constraints 7 -> 403 (got {o2a.1} {o2a.2})", o2a == (403, "capability_denied"), true),
    (s!"V2e wire PD-2: own grant allowances \"x\" -> 403 (got {o2b.1} {o2b.2})", o2b == (403, "capability_denied"), true),
    (s!"V2e wire PD-2 control: own grant peers [*] -> gate passes, 503 service_unavailable (got {o2c.1} {o2c.2})",
      o2c == (503, "service_unavailable"), true) ]
  -- V-3 the listing site and grant_subset
  let lst (incl : List String) : Bool :=
    checkPathPermission xSelf.peerId "get" "app/x" (rzTok (qrG [("peers", scopeV incl [])])) "system/tree"
  let sub (child parent : List String) : Bool :=
    grantSubset xSelf.peerId xSelf.peerId xSelf.peerId
      (parseGrant (qrG [("peers", scopeV child [])])) (parseGrant (qrG [("peers", scopeV parent [])]))
  rows := rows ++ [
    ("V3a listing: peers {include:[\"garbage\"]} -> not listable", lst ["garbage"], false),
    ("V3a listing: peers {include:[Ed25519 33 B]} -> not listable", lst [ed33], false),
    ("V3a listing: peers {include:[Ed25519 SHA-256 form]} -> not listable", lst [shaForm xSelf], false),
    ("V3a listing control: peers {include:[local]} -> listable", lst [xSelf.peerId], true),
    ("V3b grant_subset: child peers [\"garbage\"] under parent [*] -> not a subset", sub ["garbage"] ["*"], false),
    ("V3b grant_subset: child peers [Ed25519 33 B] under parent [*] -> not a subset", sub [ed33] ["*"], false),
    ("V3b grant_subset: child [canonical] under parent [*, garbage] -> not a subset", sub [zSelf.peerId] ["*", "garbage"], false),
    ("V3b grant_subset control: child [canonical] under parent [*] -> a subset", sub [zSelf.peerId] ["*"], true),
    ("V3b chain: leaf peers [\"garbage\"] under root peers [*] -> does not verify",
      qrChain [qrG [("peers", scopeV ["garbage"] [])]] [qrG [("peers", scopeV ["*"] [])]] == .allow, false),
    ("V3b chain control: leaf peers [canonical] under root peers [*] -> verifies",
      qrChain [qrG [("peers", scopeV [zSelf.peerId] [])]] [qrG [("peers", scopeV ["*"] [])]] == .allow, true),
    ("V3c one predicate: Grant.wellTyped is grantReadable on every V-1..V-3 grant shape",
      ([qrG [("peers", scopeV ["garbage"] [])], qrG [("constraints", .uint 7)], qrG [("constraints", .null)],
        qrG [("peers", scopeV ["*"] [ed33])], qrG []].all
        (fun v => (parseGrant v).wellTyped == grantReadable v)), true) ]
  -- V-4 no rescue: the PD-2 gate, handler grant unreadable, a target-minted relaxation present
  let relaxB : Option Scope := some { incl := [pd2Bob], excl := [] }
  let pV (xs : List String) : List (Value × Value) := [(.text "peers", scopeV xs [])]
  rows := rows ++ [
    ("V4a PD-2: handler grant peers [\"garbage\"] + credential relaxing to the target -> refused",
      v4Gate (pV ["garbage"]) relaxB, false),
    ("V4a PD-2: handler grant peers [Ed25519 33 B] + credential relaxing to the target -> refused",
      v4Gate (pV [ed33]) relaxB, false),
    ("V4a PD-2: handler grant constraints 7 + credential relaxing to the target -> refused",
      v4Gate [(.text "constraints", .uint 7)] relaxB, false),
    ("V4a PD-2: readable handler grant + a credential whose peers is unreadable -> refused",
      v4Gate [] (some { incl := ["garbage"], excl := [] }), false),
    ("V4a PD-2 control: handler grant peers [local] (readable) + the same credential -> admitted",
      v4Gate (pV [pd2Alice]) relaxB, true),
    ("V4a PD-2 control: handler grant peers absent + the same credential -> admitted",
      v4Gate [] relaxB, true) ]
  -- V-5 row only
  let hex98 := "02" ++ String.mk (List.replicate 96 'a')
  let v5a ← q8Configure pm hex98
  let v5b ← q8Configure pm (hex xSelf.identityHash)
  rows := rows ++ [
    (s!"V5a configure peer_pattern 98-char lowercase hex (SHA-384 length) -> 400 invalid_request (got {v5a.1} {v5a.2})",
      v5a == (400, "invalid_request"), true),
    (s!"V5b control: the floor hex (00+64, X-1) -> 200 (got {v5b.1} {v5b.2})", v5b.1 == 200, true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- The post-0.8.3.24 proposal, revision 1 (2026-10-05,
-- SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1). Normative text: the proposal, read at
-- entity-core-protocol 49c9055, against spec-data/v0.8.3.24.
--   X-1 a hex peer_pattern is `00` + 64 lowercase hex on every home
--   X-5 is_canonical_peer_id reads §1.5's tables (0xFE allocated); unsupported_key_type
--       binds only at a peer_id field (hello / authenticate)
--   X-6 a wrong-length peer_id DECODES; at hello it is step 7 (unsupported_key_type)
--   X-7 configure classifies a peer_pattern in one stated order (no is_peer_id floor)
--   X-2 (fixed) the address precedes verify_request in EVERY state; X-3, X-9 rows only
--   X-10 the generic 503 is service_unavailable, a closed seam connection_broken (re-pinned
--        rows: R-h, R-u, V2e; + 2 X10 rows)
--   X10p the closed seam back to the generic code            → "X10 ... connection_broken"
-- PLANTS (scratch copies, each must turn its rows red):
--   X1p  accept any 66-character lowercase hex             → X1b
--   X5p1 drop 0xFE from allocatedKeyTypes                   → X5a, X5c, X5d, X5f
--   X5p2 step 7 at hello asks is_canonical_peer_id only     → X5e
--   X6p  restore the length test inside peerIdDecodes       → X6a (X6c stays green)
--   X7p1 the decode test before the hex test                → X7a
--   X7p2 reinstate the is_peer_id floor ahead of step 4     → X7b
--   X2p  the address gate after verification (established) → X2a
-- ════════════════════════════════════════════════════════════════════════════════

/-- `0xFE`/`0x01` with an `n`-byte digest: `Base58(fe 01 ‖ 01 ‖ n B)`. -/
def xFE (n : Nat) : String := EntityCore.PeerId.formatPeerId 0xFE 0x01 (ByteArray.mk (Array.replicate n 0x5e))

/-- A signed `echo` EXECUTE at `uri` from `clientSelf`, the capability minted with
`grants` (minted directly, so an unreadable grant is carried as signed). -/
def xFrameCap (peer : EntityCore.Peer.Peer) (uri : String) (grants : List Value) : IO ByteArray := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none grants
  let exec := tExec "x2-cap" uri "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) clientSelf.identityHash (some cap.hash) (aud := some peer.localPeer)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  pure (encV (envelopeToCbor { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig), (peer.identity.identityHash, peer.identity.peerEntity) ] }))

def xCases : IO (List (String × Bool × Bool)) := do
  let isC := EntityCore.PeerId.isCanonicalPeerId
  let pm ← tCreate (openGrants := false) (conformance := false)
  fxWidePolicy pm pm.identity.identityHash
  let ops := ["configure", "request", "delegate"]
  let fe := xFE 32
  let f0 := EntityCore.PeerId.formatPeerId 0xF0 0x01 (ByteArray.mk (Array.replicate 32 0x5f))
  let h64 := String.mk (List.replicate 64 'c')
  let mut rows : List (String × Bool × Bool) := []
  -- ── X-1 ──
  let x1a ← q8Configure pm ("00" ++ h64)
  let x1aS ← EntityCore.Store.getAt pm.store ("/" ++ pm.localPeer ++ "/system/capability/policy/00" ++ h64)
  let x1b ← q8Configure pm ("01" ++ h64)
  let x1c ← q8Configure pm ("00" ++ String.mk (List.replicate 96 'c'))
  rows := rows ++ [
    (s!"X1a configure peer_pattern 00+64 hex -> 200, stored (got {x1a.1} {x1a.2})", x1a.1 == 200 && x1aS.isSome, true),
    (s!"X1b configure peer_pattern 01+64 hex (66 chars, not 00) -> 400 invalid_request (got {x1b.1} {x1b.2})",
      x1b == (400, "invalid_request"), true),
    (s!"X1c configure peer_pattern 00+96 hex (98 chars) -> 400 invalid_request (got {x1c.1} {x1c.2})",
      x1c == (400, "invalid_request"), true) ]
  -- ── X-5 ──
  let feBytes := (EntityCore.Base58.base58Decode fe).getD ByteArray.empty
  rows := rows ++ [
    ("X5 antecedent: FE = Base58(fe 01 ‖ 01 ‖ 32 B) — varint(0xFE) is two bytes",
      feBytes.size == 35 && feBytes[0]! == 0xfe && feBytes[1]! == 0x01 && feBytes[2]! == 0x01, true),
    ("X5a is_canonical_peer_id(FE) -> true", isC fe, true),
    ("X5b is_canonical_peer_id(FE with a 31-byte digest) -> false", isC (xFE 31), false),
    ("X5b is_canonical_peer_id(FE with a 33-byte digest) -> false", isC (xFE 33), false),
    ("X5 is_canonical_peer_id(0xFE with hash_type 0x00) -> false",
      isC (EntityCore.PeerId.formatPeerId 0xFE 0x00 (ByteArray.mk (Array.replicate 32 1))), false),
    ("X5h antecedent: is_canonical_peer_id(Base58(f0 01 ‖ 01 ‖ 32 B)) -> false (no declared form)", isC f0, false) ]
  for op in ops do
    let c ← ruMint pm op (ruMintGrants [fe] [])
    let cx ← ruMint pm op (ruMintGrants ["*"] [fe])
    let h ← ruMint pm op (ruMintGrants [f0] [])
    rows := rows ++ [
      (s!"X5c {op}: peers include [FE] -> 200 (got {c.1} {c.2})", c.1 == 200, true),
      (s!"X5c {op}: peers exclude [FE] -> 200 (got {cx.1} {cx.2})", cx.1 == 200, true),
      (s!"X5h {op}: peers include [0xF0 id] -> 400 unsupported_key_type (got {h.1} {h.2})",
        h == (400, "unsupported_key_type"), true) ]
  let (dP, dD, dL) := rzSites (rzTok (qrG [("peers", scopeV ["*"] [fe])]))
  let pw ← rdPeer
  let echo := "system/validate/echo"
  let wd ← rdSend pw [qrG [("peers", scopeV ["*"] [fe])]] echo "echo"
  -- The recipe's control reads "exclude:[caller]"; `peers` scopes the TARGET peer (§1.4
  -- "Where the peers dimension is evaluated": on inbound dispatch target == local), and
  -- exclude:[caller] is 200 here. The control that refuses is exclude:[local] (SITES finding).
  let wdc ← rdSend pw [qrG [("peers", scopeV ["*"] [pw.localPeer])]] echo "echo"
  let wdcC ← rdSend pw [qrG [("peers", scopeV ["*"] [clientSelf.peerId])]] echo "echo"
  rows := rows ++ [
    ("X5d received grant peers {*, exclude [FE]}: check_permission -> allows", dP, true),
    ("X5d the same grant: PD-2 gate -> allows", dD, true),
    ("X5d the same grant: check_path_permission (listing) -> allows", dL, true),
    (s!"X5d wire: caller grant peers \{*, exclude [FE]}, caller not FE -> 200 (got {wd.1} {wd.2})", wd.1 == 200, true),
    (s!"X5d wire control: exclude [local = the target] -> refused 403 (got {wdc.1} {wdc.2})", wdc.1 == 403, true),
    (s!"X5d wire: exclude [caller] -> 200 (peers scopes the target, not the caller) (got {wdcC.1} {wdcC.2})", wdcC.1 == 200, true) ]
  let x5e ← rfFresh pm [("peer_id", .text fe)]
  let x5eA ← rfAuth pm (← sessConn) true [("peer_id", .text fe)] [] [("peer_id", .text fe)]
  let x5f ← q8Configure pm fe
  let x5fS ← EntityCore.Store.getAt pm.store ("/" ++ pm.localPeer ++ "/system/capability/policy/" ++ fe)
  rows := rows ++ [
    (s!"X5e authenticate.peer_id = FE (0xFE not implemented here), proof unchanged -> 400 unsupported_key_type (got {x5e.1} {x5e.2})",
      x5e == (400, "unsupported_key_type"), true),
    (s!"X5e authenticate.peer_id = FE, its own proof, signed -> 400 unsupported_key_type (got {x5eA.1} {x5eA.2})",
      x5eA == (400, "unsupported_key_type"), true),
    (s!"X5f configure peer_pattern FE -> 200, stored (got {x5f.1} {x5f.2})", x5f.1 == 200 && x5fS.isSome, true),
    ("X5g first path segment FE: validate_absolute_path passes", validateAbsolutePath ("/" ++ fe ++ "/system/tree"), true),
    ("X5g first path segment FE: resource target (pathFlexOk) passes", EntityCore.Peer.pathFlexOk ("/" ++ fe ++ "/app/x"), true) ]
  -- ── X-6 ──
  let ed33 := v1Ed 33
  let ed31 := v1Ed 31
  let truncVarint := EntityCore.Base58.base58Encode (ByteArray.mk #[0x01, 0x80])
  let x6a ← rfFresh pm [("peer_id", .text ed33)]
  let x6b ← rfFresh pm [("peer_id", .text ed31)]
  let x6c ← rfFresh pm [("peer_id", .text "0OIl0OIl")]
  let x6d ← rfFresh pm [("peer_id", .text truncVarint)]
  let x6e ← rfAuth pm (← sessConn) true [("peer_id", .text ed33)] [] [("peer_id", .text ed33)]
  let x6eU ← rfAuth pm (← sessConn) false [("peer_id", .text ed33)] [] [("peer_id", .text ed33)]
  rows := rows ++ [
    ("X6 antecedent: decode_peer_id(Base58(01 00 ‖ 33 B)) decodes (§7.4 checks no form)",
      (EntityCore.Identity.peerIdDecodes ed33).isSome, true),
    ("X6 antecedent: the truncated-varint value is Base58 and does not decode",
      (EntityCore.Base58.base58Decode truncVarint).isSome && (EntityCore.PeerId.parsePeerId truncVarint).isNone, true),
    (s!"X6a authenticate.peer_id = Base58(01 00 ‖ 33 B) -> 400 unsupported_key_type (got {x6a.1} {x6a.2})",
      x6a == (400, "unsupported_key_type"), true),
    (s!"X6b authenticate.peer_id = Base58(01 00 ‖ 31 B) -> 400 unsupported_key_type (got {x6b.1} {x6b.2})",
      x6b == (400, "unsupported_key_type"), true),
    (s!"X6c authenticate.peer_id not Base58 (contains 0) -> 400 invalid_request (got {x6c.1} {x6c.2})",
      x6c == (400, "invalid_request"), true),
    (s!"X6d authenticate.peer_id a truncated varint -> 400 invalid_request (got {x6d.1} {x6d.2})",
      x6d == (400, "invalid_request"), true),
    (s!"X6e authenticate.peer_id = Base58(01 00 ‖ 33 B), signed -> 400 unsupported_key_type (got {x6e.1} {x6e.2})",
      x6e == (400, "unsupported_key_type"), true),
    -- Re-pinned 0.8.3.26 (§4.6 step 3: the form never reaches the binding), not counted.
    (s!"X6e authenticate the same, UNSIGNED -> 400 unsupported_key_type (step 7 precedes the signature) (got {x6eU.1} {x6eU.2})",
      x6eU == (400, "unsupported_key_type"), true) ]
  -- ── X-7 ──
  let ab49 := String.join (List.replicate 49 "ab")
  let table : List (String × String × Nat × String) :=
    [ ("X7a \"ab\"x49 (98 lowercase hex)", ab49, 400, "invalid_request"),
      ("X7b Base58(01 00 ‖ 31 B) (44 chars)", ed31, 400, "unsupported_key_type"),
      ("X7c Base58(01 00 ‖ 33 B)", ed33, 400, "unsupported_key_type"),
      ("X7d own canonical id", pm.localPeer, 200, ""),
      ("X7d 00+64 hex", "00" ++ String.mk (List.replicate 64 'd'), 200, ""),
      ("X7d default", "default", 200, ""),
      ("X7e a/b", "a/b", 400, "invalid_request"),
      ("X7e \"\"", "", 400, "invalid_request"),
      ("X7e 00abc*", "00abc*", 400, "invalid_request"),
      ("X7e *", "*", 400, "invalid_request"),
      ("X7f Base58(01 01 ‖ 32 B) (Ed25519 SHA-256-form)", v1Kt 1 1 32, 400, "unsupported_key_type") ]
  rows := rows ++ [
    ("X7a antecedent: \"ab\"x49 also DECODES as Base58 (so the order decides its code)",
      (EntityCore.PeerId.parsePeerId ab49).isSome, true),
    ("X7b antecedent: Base58(01 00 ‖ 31 B) is under is_peer_id's 46-char floor", !EntityCore.Capability.isPeerId ed31, true) ]
  for (w, pp, st, cd) in table do
    let r ← q8Configure pm pp
    let ok := if st == 200 then r.1 == 200 else r == (st, cd)
    rows := rows ++ [(s!"{w}: configure -> {st} {cd} (got {r.1} {r.2})", ok, true)]
  -- ── X-2 / X-3 over a socket ──
  let foreign := "/" ++ zSelf.peerId ++ "/" ++ echo
  let own := "/" ++ pw.localPeer ++ "/" ++ echo
  let unreadable := [qrG [("constraints", .uint 7)]]
  -- pre-establishment (§4.2, 0.8.3.26): anything but authenticate → no frame, session ended
  let (cx, _) ← rawSession pw
  let x3 ← rxSendRead cx (← rzFrameUnsigned pw echo)
  let x3e ← eofWithin cx 2000
  cClose cx
  let (cy, _) ← rawSession pw
  let x3s ← rxSendRead cy (← ruFrame pw echo)
  let x3se ← eofWithin cy 2000
  cClose cy
  let c2p ← rawSession pw
  let c2 := c2p.1
  let (hs, as) ← q5Establish c2p
  let x2a ← rxSendRead c2 (← q5FrameBadSig pw foreign)
  let x2b ← rxSendRead c2 (← xFrameCap pw foreign unreadable)
  let x2c ← rxSendRead c2 (← q5FrameBadSig pw "/foo/system/tree")
  let x2ctl ← rxSendRead c2 (← q5FrameBadSig pw own)
  let x2bctl ← rxSendRead c2 (← xFrameCap pw own unreadable)
  let x5gw ← rxSendRead c2 (← ruFrame pw ("/" ++ fe ++ "/" ++ echo))
  cClose c2
  let is (r : Option (Nat × String × String)) (st : Nat) (cd : String) : Bool :=
    match r with | some (st', cd', _) => st' == st && cd' == cd | none => false
  rows := rows ++ [
    (s!"X3a pre-est: UNSIGNED relative own-namespace EXECUTE -> no frame, session ended ({rxShow x3})",
      x3.isNone && x3e, true),
    (s!"X3a pre-est: signed relative own-namespace EXECUTE -> no frame, session ended ({rxShow x3s})",
      x3s.isNone && x3se, true),
    ("X-2 antecedent: the first frame is the hello, then signed authenticate 200 (established)", hs == 200 && as == 200, true),
    (s!"X2a established: foreign-namespace EXECUTE, bad signature -> 400 invalid_request ({rxShow x2a})",
      is x2a 400 "invalid_request", true),
    (s!"X2b established: foreign namespace + a capability with an unreadable grant -> 400 invalid_request ({rxShow x2b})",
      is x2b 400 "invalid_request", true),
    (s!"X2c established: /foo/system/tree + bad signature -> 400 invalid_path ({rxShow x2c})",
      is x2c 400 "invalid_path", true),
    (s!"X2 control established: own namespace + bad signature -> 401 ({rxShow x2ctl})",
      (match x2ctl with | some (401, _, _) => true | _ => false), true),
    (s!"X2 control established: own namespace + the unreadable grant -> 403 ({rxShow x2bctl})",
      (match x2bctl with | some (403, _, _) => true | _ => false), true),
    (s!"X5g wire: signed EXECUTE rooted at FE -> 400 invalid_request (foreign, addressable; not invalid_path) ({rxShow x5gw})",
      is x5gw 400 "invalid_request", true) ]
  -- ── X-9 (ECF §9.2 well-formedness line): the codec, and over the wire ──
  let cls (b : List UInt8) : String := match EntityCore.Codec.decode (bytesOf b) with
    | .ok _ => "accepted"
    | .error e => if e.isNonCanonical then "non-canonical" else "does-not-decode"
  let dnd : List (String × List UInt8) :=
    [ ("X9a a stray break ff", [0xff]), ("X9b AI 31 on major 0 (1f)", [0x1f]),
      ("X9b AI 31 on major 1 (3f)", [0x3f]), ("X9b AI 31 on major 6 (df)", [0xdf]),
      ("X9b AI 31 on major 6, then an item (df 00)", [0xdf, 0x00]), ("X9c f8 00", [0xf8, 0x00]) ]
  rows := rows ++ dnd.map (fun (w, b) => (s!"{w}: codec -> does not decode (invalid_request class)", cls b == "does-not-decode", true))
  rows := rows ++ [("X9d f8 20: codec -> non-canonical (non_canonical_ecf class)", cls [0xf8, 0x20] == "non-canonical", true)]
  let xint := encV (.text "xint") ++ bytesOf [0x05]
  let key := encV (.text "xint")
  let wire : List (String × List UInt8) := [("X9b 1f", [0x1f]), ("X9b 3f", [0x3f]), ("X9b df", [0xdf])]
  for (w, b) in wire do
    let c3 ← estSession pm
    let ans ← match spliceReplace (rxHello s!"x9-{b}") xint (key ++ bytesOf b) with
      | some f => rxSendRead c3 f
      | none => pure none
    cClose c3
    rows := rows ++ [(s!"{w} wire: data (xint -> {w}) -> 400 invalid_request ({rxShow ans})", is ans 400 "invalid_request", true)]
  -- ── X-10: the 503 spellings this peer emits (dispatch-outbound's seam) ──
  let pd ← rdPeer
  let dout := "system/validate/dispatch-outbound"
  let (cNo, _) ← stubConn .closed
  let x10c ← rdSendParams pd EntityCore.Peer.openGrantsScope dout "dispatch" (rhParams none) (some cNo)
  let cN ← establishedConn
  cN.remotePeerId.set none
  let x10n ← rdSendParams pd EntityCore.Peer.openGrantsScope dout "dispatch" (rhParams none) (some cN)
  rows := rows ++ [
    (s!"X10 503 no reentry seam -> service_unavailable (the default; was no_outbound_seam) (got {x10n.1} {x10n.2})",
      x10n == (503, "service_unavailable"), true),
    (s!"X10 503 seam closed before the response -> connection_broken (§6.12) (got {x10c.1} {x10c.2})",
      x10c == (503, "connection_broken"), true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- Post-0.8.3.25 rev 3 S-7 — revocation at every link, markers grow-only, and a granter
-- may revoke what it granted (K-23). Normative text: S-7 of
-- PROPOSAL-POST-0.8.3.25-A-CONNECTION-IS-ONE-MUTUALLY-AUTHENTICATED-ENCRYPTED-SESSION-AND-
-- EVERY-STATUS-IS-DECLARED, read at entity-core-protocol dev @ 03769a2; shape ported from
-- the go peer (keystone 31484352). The wire arms (intermediate, leaf, marker delete) are the oracle's K-23
-- checks; these rows hold the arm the oracle does not drive — (b), a granter revoking
-- its own link with no revoke capability — plus the in-process statement of the rest.
--
-- PLANTS (scratch copies under output/scratch/plant-s7-lean/, each must turn rows red):
--   R1 isRevoked checks only the presented token and the root → S7a
--   R2 drop the inRevocationSubtree guard in treePut           → NOT caught here: these
--      rows never drive tree put; the oracle's revocation_marker_delete_refused is that
--      guard's only test
--   R3 granterMayRevoke returns false                           → S7d (the three granter rows)
--   R4 granterMayRevoke matches the grantee as well             → S7d (the grantee rows)
-- RESULTS (run 2026-10-06, unplanted 1043 · 0 fail): R1 1042 pass · 1 fail (S7a intermediate);
--   R3 1040 · 3 (the three S7d true rows); R4 1041 · 2 (S7d "Y is l1's grantee", "Z is l2's
--   grantee" — the "Z on root's chain" row stays green: Z is no grantee there). All three red.
-- ════════════════════════════════════════════════════════════════════════════════

def s7Token (rootPeer : String) (granter grantee : ByteArray) (parent : Option ByteArray) : Entity :=
  make "system/capability/token" (.map
    ([ (.text "granter", .bytes granter), (.text "grantee", .bytes grantee),
       (.text "grants", .array [EntityCore.Peer.grantV ["*"] ["/" ++ rootPeer ++ "/*"] ["*"] (some ["*"])]),
       (.text "created_at", .uint 1) ]
     ++ (match parent with | some p => [(.text "parent", .bytes p)] | none => [])))

/-- local → X (root) → Y (l1) → Z (l2), every link signed by its granter. -/
structure S7Chain where
  peer : EntityCore.Peer.Peer
  root : Entity
  l1 : Entity
  l2 : Entity
  inc : List (ByteArray × Entity)

def newS7 : IO S7Chain := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let me := peer.identity
  let root := s7Token peer.localPeer me.identityHash xSelf.identityHash none
  let l1 := s7Token peer.localPeer xSelf.identityHash ySelf.identityHash (some root.hash)
  let l2 := s7Token peer.localPeer ySelf.identityHash zSelf.identityHash (some l1.hash)
  let sign := EntityCore.Identity.signEntity
  let es := [me.peerEntity, xSelf.peerEntity, ySelf.peerEntity, zSelf.peerEntity, root, l1, l2,
             sign me root, sign xSelf l1, sign ySelf l2]
  pure { peer, root, l1, l2, inc := es.map (fun e => (e.hash, e)) }

def S7Chain.env (c : S7Chain) (root : Entity) : Envelope := { root, included := c.inc }

def s7RevokeExec (by_ : EntityCore.Identity.Self) (token : Entity) : Entity :=
  tExec "s7" "system/capability" "revoke"
    (make "system/capability/revoke-request" (.map [(.text "token", .bytes token.hash)]))
    by_.identityHash none

/-- The peer's §6.9a owner capability (`policy/{hex(identity)}`): what a fixture presents to
call `revoke`/`configure` IN-PROCESS. Since 2026-12-07 (§6.2 0.8.3.42, `check_grant_covers`) an
absent capability DENIES at those sites; until then a `none` capability was "the peer's own
decision" and these fixtures passed `none`. -/
def peerOwnerCap (peer : EntityCore.Peer.Peer) : IO (Option Entity) :=
  EntityCore.Store.getAt peer.store (localAbs peer ("system/capability/policy/" ++ hex peer.identity.identityHash))

def S7Chain.revoke (c : S7Chain) (by_ : EntityCore.Identity.Self) (token : Entity) : IO Unit := do
  let _ ← EntityCore.Peer.capabilityHandler c.peer (s7RevokeExec by_ token) (← peerOwnerCap c.peer) c.inc

def s7Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  -- S7a: a marker on the intermediate link revokes the chain presented below it.
  let c ← newS7
  let p := c.peer
  let verdict ← chainVerdict p (c.env c.l2) c.l2
  let before ← EntityCore.Peer.isRevoked p (c.env c.l2) c.l2
  c.revoke p.identity c.l1
  let after ← EntityCore.Peer.isRevoked p (c.env c.l2) c.l2
  let parent ← EntityCore.Peer.isRevoked p (c.env c.root) c.root
  rows := rows ++ [
    (s!"S7a antecedent: the three-link chain verifies (got {verdict})", verdict == "allow", true),
    ("S7a antecedent: nothing revoked yet", before, false),
    ("S7a a marker on the intermediate link l1 revokes the chain presented at l2", after, true),
    ("S7a revoking l1 does not revoke its parent (the root)", parent, false) ]
  -- S7b: a link that does not resolve reads as revoked (fail closed).
  let c ← newS7
  let thin : Envelope := { root := c.l2, included := [(c.l2.hash, c.l2)] }
  rows := rows ++ [
    ("S7b an unresolvable link (l1 nowhere) reads as revoked", (← EntityCore.Peer.isRevoked c.peer thin c.l2), true) ]
  -- S7c: markers are grow-only; the subtree predicate.
  let c ← newS7
  let p := c.peer
  c.revoke p.identity c.l1
  let path := EntityCore.Peer.revocationMarkerPath p.localPeer c.l1.hash
  let first ← EntityCore.Store.hashAt p.store path
  c.revoke xSelf c.l1
  let second ← EntityCore.Store.hashAt p.store path
  rows := rows ++ [
    ("S7c antecedent: revoke binds a marker", first.isSome, true),
    ("S7c a second revoke does not overwrite the marker",
      (match first, second with | some a, some b => baEq a b | _, _ => false), true) ]
  -- S7e: Store.bindIfAbsent — check and write in one critical section (2026-10-06, ported
  -- from go b0554cae); revoke writes its marker through it, so two racing revokes cannot
  -- both pass an exists-check and overwrite each other. PLANT (run 2026-10-06): the absence
  -- check replaced by `false` → 1053 · 3 fail (both S7e rows below + S7c's second-revoke row).
  let st ← EntityCore.Store.create
  let ePath := "/p/system/capability/revocations/aa"
  let mkM (n : UInt64) := make "system/capability/revocation"
    (Value.map [(.text "token", .bytes (ByteArray.mk #[1])), (.text "revoked_at", .uint n)])
  let m1 := mkM 1
  let m2 := mkM 2
  let b1 ← EntityCore.Store.bindIfAbsent st ePath m1
  let b2 ← EntityCore.Store.bindIfAbsent st ePath m2
  let now ← EntityCore.Store.hashAt st ePath
  rows := rows ++ [
    ("S7e bindIfAbsent on an empty path binds", b1, true),
    ("S7e bindIfAbsent on a bound path reports false", b2, false),
    ("S7e the first binding survives the second call",
      (match now with | some h => baEq h m1.hash | none => false), true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- Post-0.8.3.25 rev 3 S-13 — a restriction a verifier does not understand denies (K-29),
-- the delegation_caveats half. Ported from the go peer (keystone b2321ec3,
-- restriction_fail_closed_test.go; same 10 rows). Landed §5.7 let an unknown caveat
-- field go unenforced, and a non-map or ill-typed block read as "no caveat"; S-13 makes
-- every such link deny. The rule is read per LINK — including the presented token, which
-- has no child, so the landed parent→child check never looked at its caveats. A known
-- caveat that is null reads as absent (§5.7's pseudocode). The constraints half is held
-- (L-17), as in go.
--
-- BEFORE (these rows against the pre-fix tree, run 2026-10-06): the five antecedents
-- passed and all five deny rows FAILED (got allow, expected deny):
--   FAIL: S13 -> deny: an unknown caveat on a parent  (got false, expected true)
--   FAIL: S13 -> deny: an unknown caveat on the presented token (no child to check it against)  (got false, expected true)
--   FAIL: S13 -> deny: a known caveat of the wrong type  (got false, expected true)
--   FAIL: S13 -> deny: no_delegation that is not a bool  (got false, expected true)
--   FAIL: S13 -> deny: delegation_caveats that is not a map  (got false, expected true)
--   verdict-core selftest: 1048 pass · 5 fail (of 1053)
-- ════════════════════════════════════════════════════════════════════════════════

def s13Token (rootPeer : String) (granter grantee : ByteArray) (parent : Option ByteArray)
    (caveats : Option Value) : Entity :=
  make "system/capability/token" (.map
    ([ (.text "granter", .bytes granter), (.text "grantee", .bytes grantee),
       (.text "grants", .array [EntityCore.Peer.grantV ["*"] ["/" ++ rootPeer ++ "/*"] ["*"] (some ["*"])]),
       (.text "created_at", .uint 1) ]
     ++ (match parent with | some p => [(.text "parent", .bytes p)] | none => [])
     ++ (match caveats with | some c => [(.text "delegation_caveats", c)] | none => [])))

/-- local → X (root) → Y (leaf, presented), each link signed by its granter; the
verdict on the leaf through the same resolve layer `verifyRequest` uses. -/
def s13Verdict (rootCav leafCav : Option Value) : IO String := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let me := peer.identity
  let root := s13Token peer.localPeer me.identityHash xSelf.identityHash none rootCav
  let leaf := s13Token peer.localPeer xSelf.identityHash ySelf.identityHash (some root.hash) leafCav
  let sign := EntityCore.Identity.signEntity
  let es := [me.peerEntity, xSelf.peerEntity, ySelf.peerEntity, root, leaf, sign me root, sign xSelf leaf]
  chainVerdict peer { root := leaf, included := es.map (fun e => (e.hash, e)) } leaf

def s13Cases : IO (List (String × Bool × Bool)) := do
  let kv1 (k : String) (v : Value) : Option Value := some (.map [(.text k, v)])
  let unknown := kv1 "max_hops_by_region" (.uint 1)
  let known := kv1 "max_delegation_depth" (.uint 5)
  let illTyped := kv1 "max_delegation_depth" (.text "5")
  let notMap : Option Value := some (.text "no_delegation")
  let ndFalse := kv1 "no_delegation" (.bool false)
  let ndIllTyped := kv1 "no_delegation" (.uint 0)
  let nullKnown := kv1 "max_delegation_depth" .null
  let table : List (Option Value × Option Value × String × String) :=
    [ (none, none, "allow", "antecedent: no caveats anywhere"),
      (known, none, "allow", "antecedent: a known, well-typed caveat the child satisfies"),
      (ndFalse, none, "allow", "antecedent: no_delegation false"),
      (none, known, "allow", "antecedent: a known caveat on the presented token"),
      (nullKnown, none, "allow", "antecedent: a known caveat that is null reads as absent (§5.7)"),
      (unknown, none, "deny", "an unknown caveat on a parent"),
      (none, unknown, "deny", "an unknown caveat on the presented token (no child to check it against)"),
      (illTyped, none, "deny", "a known caveat of the wrong type"),
      (ndIllTyped, none, "deny", "no_delegation that is not a bool"),
      (notMap, none, "deny", "delegation_caveats that is not a map") ]
  let mut rows : List (String × Bool × Bool) := []
  for (rc, lc, want, why) in table do
    let got ← s13Verdict rc lc
    rows := rows ++ [(s!"S13 -> {want}: {why}", got == want, true)]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- Post-0.8.3.25 REVISION 4, the moves under S-7 and S-13 already built at rev 3 (`r4Cases`).
-- Normative text: S-7 ("Who may revoke", "How case (b) is carried (rev 4)", "A
-- multi-granter root (rev 4)", "The revocation set is grow-only") and S-13 ("Revision 4
-- makes this decidable") of PROPOSAL-POST-0.8.3.25-A-CONNECTION-IS-ONE-MUTUALLY-
-- AUTHENTICATED-ENCRYPTED-SESSION-AND-EVERY-STATUS-IS-DECLARED.
--   R4b  case (b) is carried as the TARGET: `capability == params.token` is decided by
--        signature + root + author-granted-at-or-above, never expiry or revocation; the
--        rev 3 fallback (own non-covering cap, then case (b) after Deny) is gone.
--   R4w  a constituent of a multi-granter root withdraws its own signature (a withdrawal,
--        not a marker). Our reading: a constituent is NOT a granter above the root's
--        descendants.
--   R4n  a multi-granter root counts only unwithdrawn verifying signatures.
--   R4q  case-(b) markers + withdrawals share a per-revoker quota (1024) -> 429 rate_limited.
--   R4g  the tree refuses a put under system/capability/withdrawals/ (403 permission_denied).
--   R4c  S-13: a `constraints` key the target handler does not declare skips that entry.
-- Every row drives the real `dispatch` (or treeHandler / the chain resolve layer), so it
-- compiles against the rev 3 tree. RED (these rows against the rev 3 src, 2026-10-07):
-- 1079 pass · 29 fail of 1108 — every R4b/R4w/R4q row that expects a case-(b) 200 got
-- 403 (verify_request's grantee == author), Z-as-grantee and the rev 3 carriage got 200,
-- the R4n deny rows got allow, R4g's two withdrawals puts got 200, R4c's lone/undeclared
-- rows got 200/501 and constraint_keys was not carried. The 23 that passed are the
-- antecedents and the 403 guard rows that the rev 3 tree already refused.
-- ════════════════════════════════════════════════════════════════════════════════

def aSelf : EntityCore.Identity.Self := selfOfByte 0x66
def bSelf : EntityCore.Identity.Self := selfOfByte 0x67
def cSelf : EntityCore.Identity.Self := selfOfByte 0x68
def qSelf : EntityCore.Identity.Self := selfOfByte 0x69

def r4Pairs (es : List Entity) : List (ByteArray × Entity) := es.map (fun e => (e.hash, e))

/-- A `revoke` of `target` at this peer, authored and signed by `by_`, presenting
`presented` as the EXECUTE's `capability`, with `inc` as the bundle. (status, code). -/
def r4Revoke (peer : EntityCore.Peer.Peer) (by_ : EntityCore.Identity.Self) (presented target : ByteArray)
    (inc : List (ByteArray × Entity)) (rid : String := "r4") : IO (Nat × String) := do
  let exec := tExec rid (localAbs peer "system/capability") "revoke"
    (make "system/capability/revoke-request" (.map [(.text "token", .bytes target)]))
    by_.identityHash (some presented)
  let execSig := EntityCore.Identity.signEntity by_ exec
  let env : Envelope := { root := exec, included :=
    inc ++ [(by_.identityHash, by_.peerEntity), (execSig.hash, execSig)] }
  match ← tDispatch peer (← establishedConnOf env) env with
  | none => pure (0, "SILENTLY DROPPED")
  | some r => pure (((uintField r.root "status").getD 0).toNat,
                    ((field r.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")

def r4Withdrawal (peer : EntityCore.Peer.Peer) (root signer : ByteArray) : String :=
  "/" ++ peer.localPeer ++ "/system/capability/withdrawals/" ++ hex root ++ "/" ++ hex signer

def r4Marker (peer : EntityCore.Peer.Peer) (h : ByteArray) : IO (Option Entity) :=
  EntityCore.Store.getAt peer.store (EntityCore.Peer.revocationMarkerPath peer.localPeer h)

/-- A K-of-N root: `signers` (identity hashes), `threshold`, granted to `grantee`. -/
def r4MultiRoot (rootPeer : String) (signers : List ByteArray) (threshold : Nat) (grantee : ByteArray) (tag : Nat := 0) : Entity :=
  make "system/capability/token" (.map
    -- Landed §3.6 `{signers, threshold}` (revision 12 withdraws rev 6's `audience`).
    [ (.text "granter", .map [(.text "signers", .array (signers.map Value.bytes)), (.text "threshold", .uint threshold.toUInt64)]),
      (.text "grantee", .bytes grantee),
      (.text "grants", .array [EntityCore.Peer.grantV ["*"] ["/" ++ rootPeer ++ "/*"] ["*"] (some ["*"])]),
      (.text "created_at", .uint (1 + tag.toUInt64)) ])

def r4Link (rootPeer : String) (granter grantee parent : ByteArray) (createdAt : Nat) (expiresAt : Option Nat := none) : Entity :=
  make "system/capability/token" (.map
    ([ (.text "granter", .bytes granter), (.text "grantee", .bytes grantee),
       (.text "grants", .array [EntityCore.Peer.grantV ["*"] ["/" ++ rootPeer ++ "/*"] ["*"] (some ["*"])]),
       (.text "created_at", .uint createdAt.toUInt64), (.text "parent", .bytes parent) ]
     ++ (match expiresAt with | some e => [(.text "expires_at", .uint e.toUInt64)] | none => [])))

def r4Is (got : Nat × String) (s : Nat) (c : String) : Bool := got.1 == s && got.2 == c

def r4Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  -- ── R4b: what survives case (b)'s deletion (revision 11 round, 2026-10-11) ────────
  -- Case (b) — a granter revoking with no capability, carried as the target — is DELETED
  -- with its rows (landed §6.2: no carve-out, no granter-identity check; m11Cases D2 holds
  -- the refusal). What stays is the ordinary check on a revoke.
  -- A holder presenting its OWN token, which covers `revoke` on itself, revokes it.
  let c ← newS7
  let a3 ← r4Revoke c.peer zSelf c.l2.hash c.l2.hash c.inc
  let m3 ← r4Marker c.peer c.l2.hash
  rows := rows ++ [
    (s!"R4b Z (l2's grantee) presenting l2 (revoke-capable) as the target -> 200 (got {a3})",
      r4Is a3 200 "", true),
    ("R4b ... the marker is written", m3.isSome, true) ]
  -- ... and a self-held token WITHOUT revoke scope: refused -> 403
  let c ← newS7
  let l2n := make "system/capability/token" (.map
    [ (.text "granter", .bytes ySelf.identityHash), (.text "grantee", .bytes zSelf.identityHash),
      (.text "grants", .array [gV ["system/tree"] ["*"] ["get"]]), (.text "created_at", .uint 1),
      (.text "parent", .bytes c.l1.hash) ])
  let incN := c.inc ++ r4Pairs [l2n, sign ySelf l2n]
  let a3n ← r4Revoke c.peer zSelf l2n.hash l2n.hash incN
  rows := rows ++ [
    (s!"R4b Z presenting its own token WITHOUT revoke scope as the target -> 403 capability_denied (got {a3n})",
      r4Is a3n 403 "capability_denied", true),
    ("R4b ... and nothing is written", (← r4Marker c.peer l2n.hash).isNone, true) ]
  -- Y presents its OWN non-covering capability, target l2 -> 403
  let c ← newS7
  let yTok := make "system/capability/token" (.map
    [ (.text "granter", .bytes c.peer.identity.identityHash), (.text "grantee", .bytes ySelf.identityHash),
      (.text "grants", .array [gV ["system/tree"] ["*"] ["get"]]), (.text "created_at", .uint 1) ])
  let inc := c.inc ++ r4Pairs [yTok, sign c.peer.identity yTok]
  let a6 ← r4Revoke c.peer ySelf yTok.hash c.l2.hash inc
  rows := rows ++ [
    (s!"R4b Y presents its own cap (not covering revoke), target l2 -> 403 (got {a6})",
      r4Is a6 403 "capability_denied", true),
    ("R4b ... and nothing is written", (← r4Marker c.peer c.l2.hash).isNone, true) ]
  -- X presents ITS OWN root (covers revoke), target l2 -> 200
  let c ← newS7
  let a7 ← r4Revoke c.peer xSelf c.root.hash c.l2.hash c.inc
  rows := rows ++ [
    (s!"R4b X presents its covering root cap, target l2 -> 200 (got {a7})", r4Is a7 200 "", true) ]
  -- ── R4n: a multi-granter root counts verified signatures (withdrawals deleted) ──
  let peer ← tCreate (openGrants := false) (conformance := false)
  let me := peer.identity
  let R := r4MultiRoot peer.localPeer [me.identityHash, aSelf.identityHash, bSelf.identityHash] 2 ySelf.identityHash
  let base := r4Pairs [me.peerEntity, aSelf.peerEntity, bSelf.peerEntity, ySelf.peerEntity, R, sign me R, sign aSelf R, sign bSelf R]
  let v0 ← chainVerdict peer { root := R, included := base } R
  rows := rows ++ [(s!"R4n antecedent: the 2-of-3 root verifies (got {v0})", v0 == "allow", true)]
  let R2 := r4MultiRoot peer.localPeer [me.identityHash, aSelf.identityHash, bSelf.identityHash] 2 ySelf.identityHash 1
  let inc2 := r4Pairs [me.peerEntity, aSelf.peerEntity, bSelf.peerEntity, ySelf.peerEntity, R2, sign me R2, sign aSelf R2]
  let v3 ← chainVerdict peer { root := R2, included := inc2 } R2
  rows := rows ++ [
    (s!"R4n antecedent: R2 signed by exactly threshold (local, A) verifies (got {v3})", v3 == "allow", true) ]
  -- ── R4c: S-13, an undeclared `constraints` key skips that entry ─────────────
  let pd ← rdPeer
  let echoG := gV ["system/validate/echo"] ["*"] ["echo"]
  let withC (g : Value) (k : String) : Value := match g with
    | .map kvs => .map (kvs ++ [(.text "constraints", .map [(.text k, .text "eu")])])
    | v => v
  let c1 ← rdSend pd [withC echoG "region"] "system/validate/echo" "echo"
  let c2 ← rdSend pd [withC echoG "region", echoG] "system/validate/echo" "echo"
  let c3 ← rdSend pd [echoG] "system/validate/echo" "echo"
  rows := rows ++ [
    (s!"R4c antecedent: a plain echo entry -> 200 (got {c3})", c3.1 == 200, true),
    (s!"R4c a lone entry with an undeclared constraint at a built-in handler -> 403 capability_denied (got {c1})",
      c1 == (403, "capability_denied"), true),
    (s!"R4c the unreadable entry is skipped and its plain sibling authorizes -> 200 (got {c2})", c2.1 == 200, true) ]
  -- a registered handler that declares `region`
  let rp ← rdPeer
  let st ← registerDemo rp "app/geo" [(.text "constraint_keys", .array [.text "region"])]
  let stored ← EntityCore.Store.getAt rp.store (localAbs rp "app/geo")
  let carried := match stored.bind (fun h => field h "constraint_keys") with
    | some (.array [.text "region"]) => true | _ => false
  let appG := gV ["app/geo"] ["*"] ["run"]
  let d1 ← rdSend rp [withC appG "region"] "app/geo" "run"
  let d2 ← rdSend rp [withC appG "color"] "app/geo" "run"
  let d3 ← rdSend rp [appG] "app/geo" "run"
  rows := rows ++ [
    (s!"R4c antecedent: register succeeds (got {st})", st == 200, true),
    ("R4c the stored system/handler carries constraint_keys from the manifest", carried, true),
    (s!"R4c antecedent: a plain entry passes check_permission (501: no body) (got {d3})", d3 == (501, "unsupported_operation"), true),
    (s!"R4c a DECLARED key passes check_permission (501: no body) (got {d1})", d1 == (501, "unsupported_operation"), true),
    (s!"R4c an UNDECLARED key at the same handler -> 403 capability_denied (got {d2})", d2 == (403, "capability_denied"), true) ]
  -- check_path_permission: the tree handler declares none
  let fc : RaFix := { peer := (← newRA ["get"] ["*"]).peer,
                      cap := tokenWith [withC (gV ["system/tree"] ["*"] ["get"]) "region"] }
  let t1 := outcomeAnswer (← fc.get "app/a/x")
  let fp ← newRA ["get"] ["*"]
  let t2 := outcomeAnswer (← fp.get "app/a/x")
  rows := rows ++ [
    (s!"R4c antecedent: tree get with a plain entry -> 200 (got {t2})", t2.1 == 200, true),
    (s!"R4c check_path_permission: a constrained entry at the tree (declares none) -> 403 (got {t1})", t1.1 == 403, true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- Post-0.8.3.25 REVISION 4, follow-up (`r4fCases`, 2026-10-07): three gaps the go and
-- haskell ports found and closed, ported here.
--   R4m  landed §5.5 M6 root trust: "the local peer MUST be in the cap's `signers` set
--        AND MUST have signed". `multiSigRootOk` checked membership only. "Has signed"
--        is the signature VERIFYING — a withdrawal only takes it out of the M4 count.
--   R4u  `system/handler` unregister unbinds `/{local}/{pattern}`: a crafted pattern
--        under revocations/ or withdrawals/ deleted a marker and revived a revoked
--        chain. The reservation binds every write path -> 403 permission_denied.
--   R4a  case (b)'s chain predicate is "by signature and root" only — per-link
--        signature, parent.grantee == child.granter, the root — as the other four M1
--        peers: NOT attenuation, §5.7 caveats or CAP-6a representability. §4.10(b)'s
--        depth refusal stays 400.
-- RED (these rows against the tree before the fix, 2026-10-07): 1120 pass · 15 fail of
-- 1135 — R4m: the pure row and the resolve layer allowed, Y's case (a) and A's case (b)
-- withdrawal got 200 and wrote; R4u: both unregisters got 200 and unbound the marker and
-- the withdrawal, so l2 read unrevoked; R4a: the widening and past-no_delegation targets
-- got 403. The 12 that passed are antecedents, controls, the withdrawn-local reading and
-- the signature / linkage / depth guards.
-- ════════════════════════════════════════════════════════════════════════════════

/-- Dispatch `exec`, authored and signed by `by_`, with `inc` as the bundle. (status, code). -/
def r4Run (peer : EntityCore.Peer.Peer) (by_ : EntityCore.Identity.Self) (exec : Entity)
    (inc : List (ByteArray × Entity)) : IO (Nat × String) := do
  let execSig := EntityCore.Identity.signEntity by_ exec
  let env : Envelope := { root := exec, included :=
    inc ++ [(by_.identityHash, by_.peerEntity), (execSig.hash, execSig)] }
  match ← tDispatch peer (← establishedConnOf env) env with
  | none => pure (0, "SILENTLY DROPPED")
  | some r => pure (((uintField r.root "status").getD 0).toNat,
                    ((field r.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")

def r4fCases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  -- ── R4m: M6, the local peer is in signers AND has signed ─────────────────────
  rows := rows ++ [
    ("R4m pure: local in signers but unsigned, the other two signed 2-of-3 -> Deny (M6)",
      verifyChain (msChain (.multi [{key:="a",isLocal:=true,signed:=false}, sB,
        {key:="d",isLocal:=false,signed:=true}] 2 true)) "alice" 0 == .allow, false) ]
  let peer ← tCreate (openGrants := false) (conformance := false)
  let me := peer.identity
  let signers := [me.identityHash, aSelf.identityHash, bSelf.identityHash]
  -- Rm: 2-of-3 listing the local peer, signed by A and B only; Ro: signed by local + A.
  let Rm := r4MultiRoot peer.localPeer signers 2 ySelf.identityHash 7
  let Ro := r4MultiRoot peer.localPeer signers 2 ySelf.identityHash 8
  let Lm := r4Link peer.localPeer ySelf.identityHash zSelf.identityHash Rm.hash 9
  let Lo := r4Link peer.localPeer ySelf.identityHash zSelf.identityHash Ro.hash 9
  let ids := r4Pairs [me.peerEntity, aSelf.peerEntity, bSelf.peerEntity, ySelf.peerEntity, zSelf.peerEntity]
  let incM := ids ++ r4Pairs [Rm, sign aSelf Rm, sign bSelf Rm, Lm, sign ySelf Lm]
  let incO := ids ++ r4Pairs [Ro, sign me Ro, sign aSelf Ro, Lo, sign ySelf Lo]
  let vM ← chainVerdict peer { root := Rm, included := incM } Rm
  let vO ← chainVerdict peer { root := Ro, included := incO } Ro
  rows := rows ++ [
    (s!"R4m antecedent: 2-of-3 signed by local + A verifies (got {vO})", vO == "allow", true),
    (s!"R4m 2-of-3 listing local, signed by A + B only -> deny (got {vM})", vM == "deny", true) ]
  -- through dispatch: Y presents the root to revoke Lm/Lo
  let mO ← r4Revoke peer ySelf Ro.hash Lo.hash incO
  let mM ← r4Revoke peer ySelf Rm.hash Lm.hash incM
  rows := rows ++ [
    (s!"R4m antecedent: Y presents the local-signed root -> 200 (got {mO})", r4Is mO 200 "", true),
    (s!"R4m Y presents the root the local peer did NOT sign -> 403 capability_denied (got {mM})",
      r4Is mM 403 "capability_denied", true),
    ("R4m ... and Lm carries no marker", (← r4Marker peer Lm.hash).isNone, true) ]
  -- R4u (the unregister guard) and R4a (case (b)'s chain predicate) are DELETED with
  -- the reservation and case (b) (revision 11 round, 2026-10-11; m11Cases D6 / D2).
  -- §4.10(b): an over-deep chain keeps the 400 on the ordinary path.
  let peer2 ← tCreate (openGrants := false) (conformance := false)
  let me2 := peer2.identity
  let root2 := s7Token peer2.localPeer me2.identityHash xSelf.identityHash none
  let mut prev := root2
  let mut incD := r4Pairs [me2.peerEntity, xSelf.peerEntity, root2, sign me2 root2]
  for i in [0:66] do
    let l := r4Link peer2.localPeer xSelf.identityHash xSelf.identityHash prev.hash (100 + i)
    incD := incD ++ r4Pairs [l, sign xSelf l]
    prev := l
  let a5 ← r4Revoke peer2 xSelf prev.hash prev.hash incD
  rows := rows ++ [
    (s!"R4a a 67-link chain -> 400 chain_depth_exceeded (got {a5})", r4Is a5 400 "chain_depth_exceeded", true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- S-10 helpers (2026-10-07). `s10Cases` itself is RETIRED (2026-10-25, post-0.8.3.30 C
-- DRAFT 2, §6 "Retired"): every row asserted a rule C deletes — a signature bound only after
-- it verifies, a held slot never displaced, a reclaim, tree:put's `400
-- signature_path_conflict` (D-17), and tree:put binding the signatures `included` carries.
-- Its replacement is `pcCases` (near the end of this file); its S10r rows (register's grant
-- signature, `unregister` removes no signature) moved there unchanged in substance.
-- ════════════════════════════════════════════════════════════════════════════════

/-- A `system/signature` over `target` attributed to `signerHash`, with arbitrary bytes. -/
def s10Sig (target signerHash sigBytes : ByteArray) (alg : String := "ed25519") : Entity :=
  make "system/signature" (.map
    [ (.text "target", .bytes target), (.text "signer", .bytes signerHash),
      (.text "algorithm", .text alg), (.text "signature", .bytes sigBytes) ])

def s10Zero : ByteArray := ByteArray.mk (List.replicate 64 (0 : UInt8)).toArray

def s10SlotOf (pid : String) (target : ByteArray) : String :=
  "/" ++ pid ++ "/system/signature/" ++ hex target

/-- The hash bound at `path`, if any, equals `e`'s. -/
def s10BoundIs (peer : EntityCore.Peer.Peer) (path : String) (e : Entity) : IO Bool := do
  match ← EntityCore.Store.hashAt peer.store path with
  | some h => pure (baEq h e.hash)
  | none => pure false

/-- `tree:put` of `e` at `slot`, by `clientSelf` holding `grants` (default: the open-grants
scope), with `extra` carried in `included`. -/
def s10Put (peer : EntityCore.Peer.Peer) (slot : String) (e : Entity)
    (grants : List Value := EntityCore.Peer.openGrantsScope) (extra : List Entity := []) : IO (Nat × String) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none grants
  let exec := tExec "s10" (localAbs peer "system/tree") "put"
    (make "system/tree/put-request" (.map [(.text "entity", toCbor e)]))
    clientSelf.identityHash (some cap.hash) (some (targetsV [slot]))
  r4Run peer clientSelf exec (r4Pairs ([cap, capSig, peer.identity.peerEntity] ++ extra))

-- ════════════════════════════════════════════════════════════════════════════════
-- Post-0.8.3.25 REVISIONS 5 + 6 (`r56Cases`, 2026-10-08). Normative text: S-6 (validity
-- codes), S-7 ("Who may revoke", the quota paragraph, "A multi-granter root (rev 4)",
-- "A group the local peer holds (rev 6)", the withdrawal type, "The revocation set is
-- grow-only", `unregister`), S-8 (one validity predicate), S-9 (peer key revocation) and
-- §12's rev 6 rulings, of the core proposal post-0.8.3.25 at revision 6.
--   V    S-6/S-8/L-18 codes: 403 capability_expired / capability_not_yet_valid /
--        capability_revoked, the skew S, ttl 0, a future-dated created_at; chain, scope
--        and expiry before revocation.
--   U    `unregister` removes no signature (rev 5).
--   W    the withdrawal record read back by tree:get (the A1 trace) — expires_at, charged_to.
--   M    a marker's expires_at is the EARLIEST on the target's chain; charged_to on case (b).
--   P, A DELETED (revision 12, 2026-10-11): S-9 and the multi-granter `audience` are
--        withdrawn; `r12Cases` asserts their absence.
--   Q    the root-grantee quota, the held group, pre-threshold withdrawals, the restart.
--   K    the K-of-N count is over `included` (rev 6): first use admitted.
-- ════════════════════════════════════════════════════════════════════════════════

/-- Dispatch `exec` as `by_`, answering (status, code, the decoded result entity). -/
def r56Run (peer : EntityCore.Peer.Peer) (by_ : EntityCore.Identity.Self) (exec : Entity)
    (inc : List (ByteArray × Entity)) (conn? : Option EntityCore.Peer.Conn := none) :
    IO (Nat × String × Option Entity) := do
  let execSig := EntityCore.Identity.signEntity by_ exec
  let env : Envelope := { root := exec, included :=
    inc ++ [(by_.identityHash, by_.peerEntity), (execSig.hash, execSig)] }
  let conn ← match conn? with | some c => pure c | none => establishedConnOf env
  match ← tDispatch peer conn env with
  | none => pure (0, "SILENTLY DROPPED", none)
  | some r =>
    let res := (field r.root "result").bind ofCbor
    pure (((uintField r.root "status").getD 0).toNat,
          (res.bind (fun e => textField e "code")).getD "", res)

/-- `tree:get` / `tree:put` of local `rel` by `clientSelf` holding the open-grants scope (the
census runs the peer with `--debug-open-grants`), with `extra` in the bundle. -/
def r56Tree (peer : EntityCore.Peer.Peer) (op rel : String) (params : Entity)
    (extra : List Entity := []) : IO (Nat × String × Option Entity) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none EntityCore.Peer.openGrantsScope
  let exec := tExec "r56t" (localAbs peer "system/tree") op
    params clientSelf.identityHash (some cap.hash) (some (targetsV [rel]))
  r56Run peer clientSelf exec (r4Pairs ([cap, capSig, peer.identity.peerEntity] ++ extra))

def r56Get (peer : EntityCore.Peer.Peer) (rel : String) : IO (Nat × String × Option Entity) :=
  r56Tree peer "get" rel EntityCore.Wire.emptyParams

def r56Put (peer : EntityCore.Peer.Peer) (rel : String) (e : Entity) (extra : List Entity := []) :
    IO (Nat × String) := do
  let (st, c, _) ← r56Tree peer "put" rel (make "system/tree/put-request" (.map [(.text "entity", toCbor e)])) extra
  pure (st, c)

def u (n : Nat) : Value := .uint (UInt64.ofNat n)
def r56Ping : Entity := make "primitive/any" (.map [(.text "ping", .uint 1)])
def r56EchoG : Value := gV ["system/validate/echo"] ["*"] ["echo"]
def r56WideG : Value := EntityCore.Peer.grantV ["*"] ["*"] ["*"]
/-- Absolute resource patterns, for a chain whose links are granted by other peers (§5.5a:
a relative pattern is read in its GRANTER's frame). -/
def r56AbsG (peer : EntityCore.Peer.Peer) (h : String) (op : String) : Value :=
  gV [h] ["/" ++ peer.localPeer ++ "/*"] [op]

def r56Tok (granter grantee : ByteArray) (grants : List Value) (extra : List (String × Value))
    (parent : Option ByteArray := none) : Entity :=
  make "system/capability/token" (.map
    ([ (.text "granter", .bytes granter), (.text "grantee", .bytes grantee), (.text "grants", .array grants) ]
     ++ extra.map (fun kv => (.text kv.1, kv.2))
     ++ (match parent with | some p => [(.text "parent", .bytes p)] | none => [])))

/-- `by_` presents `tok` (with `inc` in the bundle) for `op` at local `rel`. -/
def r56Use (peer : EntityCore.Peer.Peer) (by_ : EntityCore.Identity.Self) (tok : Entity)
    (inc : List Entity) (rel op : String) (extra : List Entity := []) : IO (Nat × String) := do
  let exec := tExec "r56u" (localAbs peer rel) op r56Ping by_.identityHash (some tok.hash)
  let (st, c, _) ← r56Run peer by_ exec (r4Pairs (tok :: inc ++ extra))
  pure (st, c)

/-- A landed K-of-N root `{signers, threshold}`, with extra fields. -/
def r56Multi (signers : List ByteArray) (threshold : Nat) (grantee : ByteArray)
    (grants : List Value) (extra : List (String × Value) := []) (tag : Nat := 0) : Entity :=
  make "system/capability/token" (.map
    ([ (.text "granter", .map [(.text "signers", .array (signers.map Value.bytes)), (.text "threshold", u threshold)]),
       (.text "grantee", .bytes grantee), (.text "grants", .array grants), (.text "created_at", u (1 + tag)) ]
     ++ extra.map (fun kv => (.text kv.1, kv.2))))

def r56Revoke (peer : EntityCore.Peer.Peer) (by_ : EntityCore.Identity.Self) (presented target : ByteArray)
    (inc : List Entity) (rid : String := "r56r") : IO (Nat × String) :=
  r4Revoke peer by_ presented target (r4Pairs inc) rid

def r56Bytes (e : Option Entity) (k : String) (want : ByteArray) : Bool :=
  (e.bind (fun x => bytesField x k)).map (baEq · want) == some true

/-- A fresh key, from a two-byte tag (keys beyond `selfOfByte`'s 256). -/
def r56Key (i : Nat) : EntityCore.Identity.Self :=
  EntityCore.Identity.ofSeed (ByteArray.mk ((UInt8.ofNat (i / 256) :: UInt8.ofNat (i % 256) :: List.replicate 30 (0xA5 : UInt8)).toArray))

/-- hello + authenticate as `k` on `conn`: the authenticate's (status, code). -/
def r56Hs (peer : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self)
    (conn? : Option EntityCore.Peer.Conn := none) : IO (Nat × String) := do
  let conn ← match conn? with | some c => pure c | none => sessConn
  let env := authEnvFor k (← conn.binding.get) "a-1"
  pure (outcomeAnswer (← EntityCore.Peer.connectHandler peer conn env.root env.included))

def r56V : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- ── V: S-6 / S-8 / L-18 validity codes ───────────────────────────────────────
  let pv ← rdPeer
  let me := pv.identity
  let vTok (extra : List (String × Value)) (grants : List Value := [r56EchoG]) : Entity :=
    r56Tok me.identityHash clientSelf.identityHash grants extra
  let vUse (t : Entity) : IO (Nat × String) :=
    r56Use pv clientSelf t [sign me t, me.peerEntity] "system/validate/echo" "echo"
  let v0 ← vUse (vTok [("created_at", u now)])
  let v1 ← vUse (vTok [("created_at", u 1), ("expires_at", u 1000)])
  let v2 ← vUse (vTok [("created_at", u now), ("not_before", u (now + 3600000))])
  let v3 ← vUse (vTok [("created_at", u now), ("not_before", u (now + 10000))])
  let v4 ← vUse (vTok [("created_at", u 1), ("expires_at", u (now - 10000))])
  let v5 ← vUse (vTok [("created_at", u 1), ("expires_at", u (now - 60000))])
  let v6 ← vUse (vTok [("created_at", u now), ("expires_at", u now)])
  let v7 ← vUse (vTok [("created_at", u (now + 3600000))])
  let v8 ← vUse (vTok [("created_at", u 1), ("expires_at", u 1000)] [gV ["system/tree"] ["*"] ["get"]])
  rows := rows ++ [
    (s!"V antecedent: a current token in scope -> 200 (got {v0})", v0.1 == 200, true),
    (s!"V expired (expires_at 1000) -> 403 capability_expired (got {v1})", r4Is v1 403 "capability_expired", true),
    (s!"V not_before an hour ahead -> 403 capability_not_yet_valid (got {v2})", r4Is v2 403 "capability_not_yet_valid", true),
    (s!"V not_before 10 s ahead, inside S = 30 s -> 200 (got {v3})", v3.1 == 200, true),
    (s!"V expired 10 s ago, inside S -> 200 (got {v4})", v4.1 == 200, true),
    (s!"V expired 60 s ago, past end + S -> 403 capability_expired (got {v5})", r4Is v5 403 "capability_expired", true),
    (s!"V ttl 0 (created_at == expires_at): an empty interval is never valid -> 403 capability_expired (got {v6})",
      r4Is v6 403 "capability_expired", true),
    (s!"V created_at an hour ahead (no not_before: start = created_at) -> 403 capability_not_yet_valid (got {v7})",
      r4Is v7 403 "capability_not_yet_valid", true),
    (s!"V expired AND out of scope: chain, scope and expiry -> 403 capability_denied (got {v8})",
      r4Is v8 403 "capability_denied", true) ]
  -- E6 created_at first (§5.5 *Validity*, 0.8.4 / 0.8.4.10): "A link whose `created_at` is later
  -- than `now + S` is 403 `capability_not_yet_valid`, whatever its `not_before` ... and this test
  -- is decided before the interval test." Added 2026-12-08; red before the fix (both answered
  -- capability_expired: the created_at test ran only on a `.valid` interval).
  let e6a ← vUse (vTok [("created_at", u (now + 3600000)), ("not_before", u 1), ("expires_at", u (now - 60000))])
  let e6b ← vUse (vTok [("created_at", u (now + 3600000)), ("expires_at", u (now + 3600000))])
  let e6c ← vUse (vTok [("created_at", u (now + 3600000)), ("not_before", u now), ("expires_at", u now)])
  let e6k ← vUse (vTok [("created_at", u now), ("not_before", u 1), ("expires_at", u (now - 60000))])
  let e6s ← vUse (vTok [("created_at", u (now + 3600000)), ("not_before", u 1), ("expires_at", u (now - 60000))]
    [gV ["system/tree"] ["*"] ["get"]])
  rows := rows ++ [
    (s!"V E6 created_at first (§5.5): created_at an hour ahead AND an expired interval (not_before 1, expired 60 s ago) -> 403 capability_not_yet_valid (got {e6a})",
      r4Is e6a 403 "capability_not_yet_valid", true),
    (s!"V E6 created_at first (§5.5): created_at an hour ahead AND an empty interval (ttl 0, created_at == expires_at) -> 403 capability_not_yet_valid (got {e6b})",
      r4Is e6b 403 "capability_not_yet_valid", true),
    (s!"V E6 created_at first (§5.5): created_at an hour ahead AND an empty interval (not_before == expires_at == now) -> 403 capability_not_yet_valid (got {e6c})",
      r4Is e6c 403 "capability_not_yet_valid", true),
    (s!"V E6 created_at first (§5.5) control: created_at now, the same expired interval -> 403 capability_expired (got {e6k})",
      r4Is e6k 403 "capability_expired", true),
    (s!"V E6 created_at first (§5.5) control: created_at an hour ahead, expired AND out of scope -> scope's 403 capability_denied (got {e6s})",
      r4Is e6s 403 "capability_denied", true) ]
  -- an expired DELEGATED link under a valid root
  let rootX := r56Tok me.identityHash xSelf.identityHash [r56AbsG pv "*" "*"] [("created_at", u now)]
  let lx := r56Tok xSelf.identityHash clientSelf.identityHash [r56AbsG pv "system/validate/echo" "echo"] [("created_at", u 1), ("expires_at", u 1000)] (some rootX.hash)
  let v9 ← r56Use pv clientSelf lx [rootX, sign me rootX, sign xSelf lx, me.peerEntity, xSelf.peerEntity]
    "system/validate/echo" "echo"
  rows := rows ++ [
    (s!"V an expired delegated link under a valid root -> 403 capability_expired (got {v9})", r4Is v9 403 "capability_expired", true) ]
  -- revocation: 403 capability_revoked, after scope and expiry
  let tR := vTok [("created_at", u now)]
  let r0 ← vUse tR
  let _ ← EntityCore.Store.bindIfAbsent pv.store (EntityCore.Peer.revocationMarkerPath pv.localPeer tR.hash)
    (make "system/capability/revocation" (.map [(.text "token", .bytes tR.hash), (.text "revoked_at", .uint 1)]))
  let r1 ← vUse tR
  let tO := vTok [("created_at", u (now + 1))] [gV ["system/tree"] ["*"] ["get"]]
  let _ ← EntityCore.Store.bindIfAbsent pv.store (EntityCore.Peer.revocationMarkerPath pv.localPeer tO.hash)
    (make "system/capability/revocation" (.map [(.text "token", .bytes tO.hash), (.text "revoked_at", .uint 1)]))
  let r2 ← vUse tO
  let tE := vTok [("created_at", u 1), ("expires_at", u 2000)]
  let _ ← EntityCore.Store.bindIfAbsent pv.store (EntityCore.Peer.revocationMarkerPath pv.localPeer tE.hash)
    (make "system/capability/revocation" (.map [(.text "token", .bytes tE.hash), (.text "revoked_at", .uint 1)]))
  let r3 ← vUse tE
  rows := rows ++ [
    (s!"V positive control: the token in scope -> 200 (got {r0})", r0.1 == 200, true),
    (s!"V ... revoked, in scope -> 403 capability_revoked (L-18) (got {r1})", r4Is r1 403 "capability_revoked", true),
    (s!"V revoked AND out of scope -> 403 capability_denied (scope before revocation) (got {r2})",
      r4Is r2 403 "capability_denied", true),
    (s!"V revoked AND expired -> 403 capability_expired (expiry before revocation) (got {r3})",
      r4Is r3 403 "capability_expired", true) ]
  pure rows

def r56U : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- ── U: unregister removes no signature (rev 5) ─────────────────────────────────
  let pu ← tCreate (openGrants := false) (conformance := false)
  -- RE-DERIVED 2026-12-07 (K-07f K9): an `expression_path`, so the peer's own register still
  -- writes a grant (a compiled empty-scope one now receives none). BEFORE: no expression_path.
  let _ ← registerDemo pu "app/u56" [(.text "expression_path", .text "app/u56-lit")]
  let g ← ownGrantOf pu "app/u56"
  let gSlot := s10SlotOf pu.localPeer g.hash
  let ownerTok ← EntityCore.Store.getAt pu.store (localAbs pu ("system/capability/policy/" ++ hex pu.identity.identityHash))
  let ownerSlot := s10SlotOf pu.localPeer ((ownerTok.map (·.hash)).getD ByteArray.empty)
  let ownerBefore := (← EntityCore.Store.hashAt pu.store ownerSlot).isSome
  -- rebind grants/{pattern} to ANOTHER token the peer signed, then unregister (the rev 5 attack)
  if let some ot := ownerTok then EntityCore.Store.bind pu.store (localAbs pu "system/capability/grants/app/u56") ot
  let uexec := tExec "u56" (localAbs pu "system/handler") "unregister"
    EntityCore.Wire.emptyParams pu.identity.identityHash none (some (targetsV ["system/handler/app/u56"]))
  let uo ← EntityCore.Peer.unregister pu uexec
  rows := rows ++ [
    (s!"U unregister -> 200 (got {uo.status})", uo.status == 200, true),
    ("U antecedent: the owner token's signature is bound before", ownerBefore, true),
    ("U grants/{pattern} rebound to the owner token: unregister does NOT remove that token's signature",
      (← EntityCore.Store.hashAt pu.store ownerSlot).isSome, true),
    ("U ... nor the grant signature register created", (← EntityCore.Store.hashAt pu.store gSlot).isSome, true),
    ("U ... and the manifest, interface and grant are unbound",
      (← EntityCore.Store.hashAt pu.store (localAbs pu "app/u56")).isNone
      && (← EntityCore.Store.hashAt pu.store (localAbs pu "system/handler/app/u56")).isNone
      && (← EntityCore.Store.hashAt pu.store (localAbs pu "system/capability/grants/app/u56")).isNone, true) ]
  pure rows

def r56M : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- ── M: the marker's expires_at is the earliest on the chain ──────────────────
  let mkM : IO (EntityCore.Peer.Peer × Entity × Entity × Entity × List Entity) := do
    let p ← tCreate (openGrants := false) (conformance := false)
    let m := p.identity
    let grants := [EntityCore.Peer.grantV ["*"] ["/" ++ p.localPeer ++ "/*"] ["*"] (some ["*"])]
    let root := r56Tok m.identityHash xSelf.identityHash grants [("created_at", u 1), ("expires_at", u (now + 36000000))]
    let l1 := r56Tok xSelf.identityHash ySelf.identityHash grants [("created_at", u 2), ("expires_at", u (now + 18000000))] (some root.hash)
    let l2 := r56Tok ySelf.identityHash zSelf.identityHash grants [("created_at", u 3), ("expires_at", u (now + 28800000))] (some l1.hash)
    pure (p, root, l1, l2, [m.peerEntity, xSelf.peerEntity, ySelf.peerEntity, zSelf.peerEntity,
                            root, l1, l2, sign m root, sign xSelf l1, sign ySelf l2])
  let (pm2, rootM, _, l2b, incM2) ← mkM
  let ma ← r56Revoke pm2 xSelf rootM.hash l2b.hash incM2
  let mka ← r4Marker pm2 l2b.hash
  rows := rows ++ [
    (s!"M antecedent: X revokes l2, presenting its root -> 200 (got {ma})", r4Is ma 200 "", true),
    ("M the marker carries no revoked_by (revision 12) and no charged_to (the quota is deleted)",
      (mka.bind (fun e => field e "revoked_by")).isNone && (mka.bind (fun e => field e "charged_to")).isNone, true) ]
  -- (Rev 13 §0.4, 2026-10-12: the row asserting the marker's expires_at — the earliest on the
  -- chain — is DELETED with the field; r14Cases X1 asserts the marker has none.)
  pure rows

def r56K : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- ── K: the K-of-N count is over `included` (rev 6) ─────────────────────────────
  let pk ← rdPeer
  let mk := pk.identity
  let Rf := r56Multi [mk.identityHash, aSelf.identityHash] 2 ySelf.identityHash [r56EchoG] [] 80
  let unbound := (← EntityCore.Store.hashAt pk.store (s10SlotOf pk.localPeer Rf.hash)).isNone
  let kf ← r56Use pk ySelf Rf [mk.peerEntity, aSelf.peerEntity, ySelf.peerEntity, sign mk Rf, sign aSelf Rf]
    "system/validate/echo" "echo"
  rows := rows ++ [
    ("K antecedent: no signature over the root is bound before its first use", unbound, true),
    (s!"K a valid root on its FIRST use, its signatures only in included -> 200 (got {kf})", kf.1 == 200, true) ]
  pure rows

/-- S-8's predicate at its boundaries (K-24), pure. (S-9's session-end rows are deleted with
S-9, revision 12.) -/
def r56S : IO (List (String × Bool × Bool)) := do
  let S := EntityCore.Capability.SKEW_S_MS
  let R := EntityCore.Capability.DISCARD_RECORD_R_MS
  let iv := EntityCore.Capability.intervalValidity
  let st := R + 1000000
  let en := R + 2000000
  let rows : List (String × Bool × Bool) := [
    ("S8 K-24: F = end + S - 1 -> valid", iv (some st) (some en) (en + S - 1) R S == .valid, true),
    ("S8 K-24: F = end + S -> expired", iv (some st) (some en) (en + S) R S == .expired, true),
    ("S8 K-24: F = start - S - 1 -> not yet valid", iv (some st) (some en) (st - S - 1) R S == .notYetValid, true),
    ("S8: F = start - S -> valid", iv (some st) (some en) (st - S) R S == .valid, true),
    ("S8 K-24: ttl 0 (start == end) is valid at no instant", iv (some st) (some st) st R S == .expired, true),
    ("S8: the discard record R: max(F, R) >= end + S is expired even with F behind it",
      iv none (some (R - S)) 0 R S == .expired, true),
    ("S8: no bounds at all -> valid", iv none none 0 R S == .valid, true),
    ("S8: S = 30 s, within S_MAX = 300 s", S == 30000 && S ≤ EntityCore.Capability.SKEW_S_MAX_MS, true) ]
  pure rows

/-- S-8's delegation edits (rev 5, §5.7): `created_at > F + S` refused; `expires_at` no later
than the parent's (two fields, exact); under `max_delegation_ttl` an absent `expires_at` is
refused and `child_ttl` runs from `min(created_at, F + S)`; OUTSIDE that caveat an absent
`expires_at` under a finite parent is accepted; the parent's `created_at` is not compared. -/
def r56B : IO (List (String × Bool × Bool)) := do
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  let pb ← rdPeer
  let me := pb.identity
  let root (extra : List (String × Value)) : Entity :=
    r56Tok me.identityHash xSelf.identityHash [r56AbsG pb "*" "*"] extra
  let link (r : Entity) (extra : List (String × Value)) : Entity :=
    r56Tok xSelf.identityHash clientSelf.identityHash [r56AbsG pb "system/validate/echo" "echo"] extra (some r.hash)
  let useB (r l : Entity) : IO (Nat × String) :=
    r56Use pb clientSelf l [r, sign me r, sign xSelf l, me.peerEntity, xSelf.peerEntity] "system/validate/echo" "echo"
  let cav (ttl : Nat) : String × Value := ("delegation_caveats", .map [(.text "max_delegation_ttl", u ttl)])
  let hr := 3600000
  let r2 := root [("created_at", u now), ("expires_at", u (now + 2 * hr)), cav hr]
  let b2 ← useB r2 (link r2 [("created_at", u now)])
  let r3 := root [("created_at", u now)]
  let b3 ← useB r3 (link r3 [("created_at", u (now - hr - 120000)), ("not_before", u (now - hr - 60000))])
  let b4 ← useB r3 (link r3 [("created_at", u (now + hr)), ("not_before", u (now - 60000))])
  let b4s ← useB r3 (link r3 [("created_at", u (now + 10000)), ("not_before", u (now - 60000))])
  let r5 := root [("created_at", u now), ("expires_at", u (now + hr))]
  let b5 ← useB r5 (link r5 [("created_at", u now), ("expires_at", u (now + hr + 1))])
  let b5e ← useB r5 (link r5 [("created_at", u now), ("expires_at", u (now + hr))])
  -- E6 created_at first (§5.5), on a DELEGATED link (2026-12-08): the test is per link, decided
  -- before that link's interval test; its code is emitted at validity's step, so a chain-step
  -- refusal on the same link (it outlives its parent, §5.7) answers capability_denied.
  let e6d ← useB r3 (link r3 [("created_at", u (now + hr)), ("not_before", u 1), ("expires_at", u (now - 60000))])
  let e6o ← useB r5 (link r5 [("created_at", u (now + 2 * hr)), ("not_before", u (now - 60000)), ("expires_at", u (now + hr + 1))])
  -- B C-10 (ruled): a presented capability carrying `minted_under` on any link -> 403
  -- capability_denied (§5.2 step 3); the same chain without it is the positive control.
  let r10 := root [("created_at", u now)]
  let c10ok ← useB r10 (link r10 [("created_at", u now)])
  let c10leaf ← useB r10 (link r10 [("created_at", u now), ("minted_under", .bytes r10.hash)])
  let r10m := root [("created_at", u now), ("minted_under", .bytes r10.hash)]
  let c10root ← useB r10m (link r10m [("created_at", u now)])
  let r6 := root [("created_at", u now), cav hr]
  let b6 ← useB r6 (link r6 [("created_at", u (now - 2 * hr)), ("expires_at", u (now + 1800000))])
  let b6ok ← useB r6 (link r6 [("created_at", u (now - 600000)), ("expires_at", u (now + 1800000))])
  pure [
    -- (Rev 14 S-8, 2026-10-12: the two acceptance rows — no expires_at under a finite parent
    -- accepted outside a caveat, in-process and pure — are DELETED with the acceptance arm;
    -- r14Cases X2 asserts landed §5.6's refusal.)
    (s!"B under a max_delegation_ttl caveat, a link with no expires_at -> 403 capability_denied (got {b2})",
      r4Is b2 403 "capability_denied", true),
    (s!"B a link created (and not_before) an hour BEFORE its parent: the parent's created_at is not compared -> 200 (got {b3})",
      b3.1 == 200, true),
    (s!"B a link whose created_at is later than F + S (not_before in the past) -> 403 capability_not_yet_valid (got {b4})",
      r4Is b4 403 "capability_not_yet_valid", true),
    (s!"B ... created_at 10 s ahead, inside S -> 200 (got {b4s})", b4s.1 == 200, true),
    (s!"B a link whose expires_at is later than its parent's (by 1 ms) -> 403 capability_denied (got {b5})",
      r4Is b5 403 "capability_denied", true),
    (s!"B ... equal to its parent's -> 200 (got {b5e})", b5e.1 == 200, true),
    (s!"B E6 created_at first (§5.5): a delegated link created an hour ahead AND expired (not_before 1) -> 403 capability_not_yet_valid (got {e6d})",
      r4Is e6d 403 "capability_not_yet_valid", true),
    (s!"B E6 created_at first (§5.5) control: a link created 2 h ahead AND outliving its parent (by 1 ms) -> the chain step's 403 capability_denied (got {e6o})",
      r4Is e6o 403 "capability_denied", true),
    (s!"C-10 control: the chain without minted_under -> 200 (got {c10ok})", c10ok.1 == 200, true),
    (s!"C-10 the leaf carries minted_under -> 403 capability_denied (got {c10leaf})",
      c10leaf == (403, "capability_denied"), true),
    (s!"C-10 an ancestor carries minted_under -> 403 capability_denied (got {c10root})",
      c10root == (403, "capability_denied"), true),
    (s!"B max_delegation_ttl 1 h: child_ttl from created_at (2 h ago) to expires_at (+30 min) = 2.5 h -> 403 (got {b6})",
      r4Is b6 403 "capability_denied", true),
    (s!"B ... created 10 min ago (40 min) -> 200 (got {b6ok})", b6ok.1 == 200, true) ]

/-- go's `authz.authz_expired_1`, reproduced: the connection's own identity delegates from
the capability a fresh connection receives a child created an hour BEFORE that parent and
expired an hour ago, used against `system/type/system/peer`.

THE A1 TRACE (2026-10-08). After S-8 the CHAIN is not refused — `verifyChain` allows the
child (no attenuation failure: the parent's `created_at` is not compared). What denies is
`check_permission`: the child's RELATIVE resource `*` is read in its GRANTER's frame
(§5.5a), and its granter is the connection's identity, so it covers `/{client}/*` and not
`/{local}/system/type/system/peer`. Scope is decided before expiry (S-5's pinned order),
so the expired child answers `capability_denied`. With the resource spelled in the local
peer's frame (`/{local}/*`), the same child answers `capability_expired`. -/
def r56D : IO (List (String × Bool × Bool)) := do
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  let pd ← tCreate (openGrants := true) (conformance := false)
  -- the capability a fresh connection receives: authenticate's mint (seed grants, no expiry)
  let grants ← EntityCore.Peer.deriveSeedGrants pd clientSelf.peerEntity clientSelf.peerId
  let (parent, parentSig) ← EntityCore.Peer.mintToken pd clientSelf.identityHash none grants
  let hr := 3600000
  let kid (res : String) (exp : Nat) : Entity :=
    r56Tok clientSelf.identityHash clientSelf.identityHash [gV ["system/tree"] [res] ["get"]]
      [("created_at", u (now - hr - 120000)), ("not_before", u (now - hr - 60000)), ("expires_at", u exp)]
      (some parent.hash)
  let mkExec (tok : Entity) := tExec "r56d" (localAbs pd "system/tree") "get"
    EntityCore.Wire.emptyParams clientSelf.identityHash (some tok.hash) (some (targetsV ["system/type/system/peer"]))
  let base := [parent, parentSig, pd.identity.peerEntity]
  let use (tok : Entity) : IO (Nat × String) := do
    let (st, c, _) ← r56Run pd clientSelf (mkExec tok) (r4Pairs (base ++ [tok, sign clientSelf tok]))
    pure (st, c)
  let p0 ← use parent
  let rel := kid "*" (now - hr)
  let relLive := kid "*" (now + hr)
  let abs := kid ("/" ++ pd.localPeer ++ "/*") (now - hr)
  let absLive := kid ("/" ++ pd.localPeer ++ "/*") (now + hr)
  let d1 ← use rel
  let d2 ← use abs
  let d3 ← use absLive
  let cv ← chainVerdict pd { root := relLive, included := r4Pairs (base ++ [relLive, sign clientSelf relLive, clientSelf.peerEntity]) } relLive
  let pmGranter := EntityCore.Capability.checkPermission pd.localPeer clientSelf.peerId (mkExec relLive) relLive "system/tree"
  pure [
    (s!"D antecedent: the connection grant itself reads system/type/system/peer -> 200 (got {p0})", p0.1 == 200, true),
    (s!"D the child created an hour BEFORE its parent: the chain verifies (no attenuation failure) (got {cv})", cv == "allow", true),
    ("D A1: its relative `*` is read in the granter's (the connection's) frame and does not cover the target",
      pmGranter == .deny, true),
    (s!"D authz_expired_1 as specified (`*`): scope before expiry -> 403 capability_denied (got {d1})",
      r4Is d1 403 "capability_denied", true),
    (s!"D ... the same child with the resource in the local frame, expired -> 403 capability_expired (got {d2})",
      r4Is d2 403 "capability_expired", true),
    (s!"D ... and unexpired -> 200 (got {d3})", d3.1 == 200, true) ]

/-- Amendment DRAFT 2 Part C, F128's §5.2 order: "… → resource admission (400 invalid_path)
→ handler resolution (404 handler_not_found) → scope (403 capability_denied) → validity →
revocation → …". A delegated child expired 2 h ago, used at a path with NO handler, answers
`404 handler_not_found` — handler resolution precedes validity; the same child at the real
tree handler answers `403 capability_expired` (scope passes, validity refuses). Found by
`tools/amend-probe` row `f128_expired_cap_no_handler` (2026-10-18): the no-handler arm let a
decided validity answer stand (`deferred.getD …`) and answered `403 capability_expired`.
PLANT K31-F128x: restore `deferred.getD` on dispatch's no-handler arm — row 1 answers 403. -/
def k31F128Exp : IO (List (String × Bool × Bool)) := do
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  let pd ← tCreate (openGrants := true) (conformance := false)
  let grants ← EntityCore.Peer.deriveSeedGrants pd clientSelf.peerEntity clientSelf.peerId
  let (parent, parentSig) ← EntityCore.Peer.mintToken pd clientSelf.identityHash none grants
  let hr := 3600000
  let kid := r56Tok clientSelf.identityHash clientSelf.identityHash
    [gV ["system/tree"] ["/" ++ pd.localPeer ++ "/*"] ["get"]]
    [("created_at", u (now - 3 * hr)), ("not_before", u (now - 3 * hr + 60000)), ("expires_at", u (now - 2 * hr))]
    (some parent.hash)
  let inc := r4Pairs [parent, parentSig, pd.identity.peerEntity, kid, sign clientSelf kid]
  let at_ (rel : String) : IO (Nat × String) := do
    let (st, c, _) ← r56Run pd clientSelf
      (tExec ("k31-f128x-" ++ rel) (localAbs pd rel) "get" EntityCore.Wire.emptyParams clientSelf.identityHash
        (some kid.hash) (some (targetsV ["system/type/system/peer"]))) inc
    pure (st, c)
  let noH ← at_ "nohandler/here"
  let tree ← at_ "system/tree"
  pure [
    (s!"K31 F128 a delegated cap expired 2 h ago at a path with NO handler -> 404 handler_not_found (handler resolution before validity) (got {noH})",
      r4Is noH 404 "handler_not_found", true),
    (s!"K31 F128 control: the same expired cap at the tree handler -> 403 capability_expired (got {tree})",
      r4Is tree 403 "capability_expired", true) ]

-- ════════════════════════════════════════════════════════════════════════════════
-- M1 back to landed text plus what keystone's revision-11 analysis keeps (`m11Cases`,
-- 2026-10-11). Authority: keystone's ROUTING-2026-10-11-a analysis of the core proposal
-- post-0.8.3.25 revision 11 (§2, §3, §5); landed ENTITY-CORE-PROTOCOL 0.8.3.25 §6.2
-- (*Authorization on `revoke`*: "no carve-out, no granter-identity check"; *Writing policy
-- entries*; `request`'s subset-validation), §3.6 `ttl_ms`, §5.5 M3-M7, §5.6 rule 2; and
-- revision 11's S-7, S-9, S-10 and S-15 for what is KEPT. The rule: a token grants what it
-- grants — no write without one, nothing decided by who a party is.
--   D2  case (b) is gone: a granter holding no revoke capability cannot revoke.
--   D3  withdrawals are gone; the K-of-N count is verified signatures (revision 12: of any key).
--   D5  (superseded by revision 12: `audience` is withdrawn — see r12Cases X3).
--   D6  no reservation: revocations/, withdrawals/, successions/ are ordinary paths.
--   D7  no key-revocation cache.
--   D8  carriage persists nothing; a failed resolution through the request view refuses.
--   B1  S-15 at register and configure.        B2  the handshake mint takes the entry's ttl_ms.
--   B3  DELETED (revision 12: S-9).            B4  a marker is bound; expires_at.
--   B5  the leaf grantee is matched first.     B6  G-2 (already built; see V/B rows of r56).
-- ════════════════════════════════════════════════════════════════════════════════

/-- `by_` presents a token the peer minted with `grants` for `op` at local `rel`. -/
def m11Send (peer : EntityCore.Peer.Peer) (by_ : EntityCore.Identity.Self) (grants : List Value)
    (rel op : String) (params : Entity) (resource : Option Value := none) (extra : List Entity := []) :
    IO (Nat × String × Option Entity) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer by_.identityHash none grants
  let exec := tExec "m11" (localAbs peer rel) op params by_.identityHash (some cap.hash) resource
  r56Run peer by_ exec (r4Pairs ([cap, capSig, peer.identity.peerEntity] ++ extra))

def m11Ans (r : Nat × String × Option Entity) : Nat × String := (r.1, r.2.1)

def m11RegReq (pattern : String) (scope : Option (List Value)) : Entity :=
  make "system/handler/register-request" (.map
    ([(.text "manifest", .map [(.text "name", .text pattern), (.text "operations", .map [])])]
     ++ (match scope with | some s => [(.text "requested_scope", .array s)] | none => [])))

def m11Register (peer : EntityCore.Peer.Peer) (grants : List Value) (pattern : String)
    (scope : Option (List Value)) : IO (Nat × String) := do
  pure (m11Ans (← m11Send peer clientSelf grants "system/handler" "register" (m11RegReq pattern scope)
    (some (targetsV ["system/handler/" ++ pattern]))))

def m11Entry (pp : String) (grants : List Value) (ttl : Option Nat := none) : Entity :=
  make "system/capability/policy-entry" (.map
    ([(.text "peer_pattern", .text pp), (.text "grants", .array grants)]
     ++ (match ttl with | some t => [(.text "ttl_ms", u t)] | none => [])))

def m11Configure (peer : EntityCore.Peer.Peer) (grants : List Value) (pp : String) (entry : List Value) :
    IO (Nat × String) := do
  pure (m11Ans (← m11Send peer clientSelf grants "system/capability" "configure" (m11Entry pp entry)))

/-- hello + authenticate as `k`, the authenticate through `dispatch` carrying `carry`:
(status, code, the minted token). -/
def m11Hs (peer : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (carry : List Entity := [])
    (conn? : Option EntityCore.Peer.Conn := none) : IO (Nat × String × Option Entity) := do
  let conn ← match conn? with | some c => pure c | none => sessConn
  if (← conn.binding.get).size == 0 then conn.binding.set testH
  let env := authEnvFor k (← conn.binding.get) "a-1" (extra := carry)
  match ← tDispatch peer conn env with
  | none => pure (0, "SILENTLY DROPPED", none)
  | some r =>
    let res := (field r.root "result").bind ofCbor
    let tok := (r.included.find? (fun kv => kv.2.typ == "system/capability/token")).map (·.2)
    pure (((uintField r.root "status").getD 0).toNat, (res.bind (fun e => textField e "code")).getD "", tok)

/-- The minted token's `expires_at` is `created_at + ttl` (`none`: absent). -/
def m11TtlIs (t : Option Entity) (ttl : Option Nat) : Bool :=
  match t with
  | none => false
  | some e => match uintField e "created_at", ttl with
    | some c, some d => uintField e "expires_at" == some (c + UInt64.ofNat d)
    | some _, none => (field e "expires_at").isNone
    | none, _ => false

def m11Bound (peer : EntityCore.Peer.Peer) (rel : String) : IO Bool := do
  pure (← EntityCore.Store.hashAt peer.store (localAbs peer rel)).isSome

def m11D2 : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  -- ── D2: case (b) is gone (landed §6.2: no carve-out, no granter-identity check) ──
  let c ← newS7
  let d2y ← r4Revoke c.peer ySelf c.l2.hash c.l2.hash c.inc
  let d2x ← r4Revoke c.peer xSelf c.l2.hash c.l2.hash c.inc
  rows := rows ++ [
    (s!"D2 Y granted l2 and holds no revoke capability: presenting l2 -> 403 capability_denied (got {d2y})",
      r4Is d2y 403 "capability_denied", true),
    (s!"D2 X granted upstream of l2, presenting l2 -> 403 capability_denied (got {d2x})",
      r4Is d2x 403 "capability_denied", true),
    ("D2 ... and nothing is written", (← r4Marker c.peer c.l2.hash).isNone, true) ]
  pure rows

def m11D3 : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- ── D3: no withdrawals; the count is the constituent signatures that verify ─────
  let pw ← tCreate (openGrants := false) (conformance := false)
  let mw := pw.identity
  let R := r4MultiRoot pw.localPeer [mw.identityHash, aSelf.identityHash, bSelf.identityHash] 2 ySelf.identityHash
  let incR := r4Pairs [mw.peerEntity, aSelf.peerEntity, bSelf.peerEntity, ySelf.peerEntity, R, sign mw R, sign aSelf R, sign bSelf R]
  let d3a ← r4Revoke pw aSelf R.hash R.hash incR
  rows := rows ++ [
    (s!"D3 constituent A presents the root it signed (not its grantee) -> 403 capability_denied (got {d3a})",
      r4Is d3a 403 "capability_denied", true),
    ("D3 ... and no withdrawal is bound", (← EntityCore.Store.getAt pw.store (r4Withdrawal pw R.hash aSelf.identityHash)).isNone, true) ]
  for s in [aSelf, bSelf] do
    EntityCore.Store.bind pw.store (r4Withdrawal pw R.hash s.identityHash) (make "primitive/any" (.map [(.text "w", .uint 1)]))
  let d3v ← chainVerdict pw { root := R, included := incR } R
  let d3y ← r4Revoke pw ySelf R.hash R.hash incR
  rows := rows ++ [
    (s!"D3 entities bound under withdrawals/ count for nothing: the 3-of-3-signed root still verifies (got {d3v})",
      d3v == "allow", true),
    (s!"D3 the root's grantee Y, whose token covers revoke on itself -> 200 (got {d3y})", r4Is d3y 200 "", true),
    ("D3 ... a MARKER is bound at revocations/{root}", (← r4Marker pw R.hash).isSome, true) ]
  pure rows

-- D5 (rev 6's audience) is withdrawn by revision 12; r56A is deleted and r12Cases X3 holds
-- the landed M6 rule.

def m11D6 : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let openG := EntityCore.Peer.openGrantsScope
  -- ── D6: no reservation — the ordinary capability check governs every path ──────
  let c ← newS7
  c.revoke c.peer.identity c.l1
  let markerRel := "system/capability/revocations/" ++ hex c.l1.hash
  let del := make "system/deletion-marker" (.map [])
  let d6a ← r56Put c.peer markerRel del
  let d6r ← EntityCore.Peer.isRevoked c.peer (c.env c.l2) c.l2
  c.revoke c.peer.identity c.l1
  let d6rr ← EntityCore.Peer.isRevoked c.peer (c.env c.l2) c.l2
  let d6w ← r56Put c.peer "system/capability/withdrawals/aa/bb" (make "primitive/any" (.map [(.text "w", .uint 2)]))
  let d6s ← r56Put c.peer "system/peer/successions/aa" (make "primitive/any" (.map [(.text "s", .uint 3)]))
  let (uc, ucs) ← EntityCore.Peer.mintToken c.peer clientSelf.identityHash none openG
  let uexec := tExec "m11u" (localAbs c.peer "system/handler") "unregister"
    EntityCore.Wire.emptyParams clientSelf.identityHash (some uc.hash) (some (targetsV ["system/handler/" ++ markerRel]))
  let d6u ← r4Run c.peer clientSelf uexec (r4Pairs [uc, ucs, c.peer.identity.peerEntity])
  rows := rows ++ [
    (s!"D6 a holder whose token covers the path puts a deletion marker over a revocation marker -> 200 (got {d6a})",
      d6a.1 == 200, true),
    ("D6 ... which un-revokes the chain below it (what that token grants)", d6r, false),
    ("D6 ... and a later revoke binds a marker there again (repeat-revoke never overwrites a LIVE one)", d6rr, true),
    (s!"D6 tree:put under system/capability/withdrawals/ -> 200 (got {d6w})", d6w.1 == 200, true),
    (s!"D6 tree:put under system/peer/successions/ -> 200 (got {d6s})", d6s.1 == 200, true),
    -- landed 0.8.3.26 §6.2: a path holding no `system/handler` answers 404 not_registered.
    (s!"D6 unregister at a revocations/ path with a covering token -> 404 not_registered (got {d6u})",
      r4Is d6u 404 "not_registered", true),
    ("D6 ... and nothing is unbound", (← m11Bound c.peer markerRel), true) ]
  pure rows

def m11D8 : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- ── D8: carriage persists nothing; a failed resolution is a refusal ────────────
  let pd ← rdPeer
  let T := make "test/m11" (.map [(.text "t", .uint 1)])
  let sigXT := sign xSelf T
  let xPid := (EntityCore.Identity.peerIdOf xSelf.peerEntity).get!
  let cPid := (EntityCore.Identity.peerIdOf clientSelf.peerEntity).get!
  let e0 ← m11Send pd clientSelf [r56EchoG] "system/validate/echo" "echo" r56Ping none [sigXT, xSelf.peerEntity]
  rows := rows ++ [
    (s!"D8 antecedent: an echo carrying X's signature over T and X's system/peer -> 200 (got {m11Ans e0})", e0.1 == 200, true),
    ("D8 the carried signature is not in the content store", (← EntityCore.Store.getByHash pd.store sigXT.hash).isNone, true),
    ("D8 ... nor bound at X's slot", (← EntityCore.Store.hashAt pd.store (s10SlotOf xPid T.hash)).isNone, true),
    ("D8 ... and X's carried system/peer is not stored", (← EntityCore.Store.getByHash pd.store xSelf.identityHash).isNone, true),
    ("D8 ... nor the author's", (← EntityCore.Store.getByHash pd.store clientSelf.identityHash).isNone, true) ]
  -- the fallback test: X's system/peer was CARRIED by an earlier request; a later chain
  -- through X that does not carry it must not find it anywhere (a store hit is a fallback)
  let pf ← rdPeer
  let mf := pf.identity
  let _ ← m11Send pf clientSelf [r56EchoG] "system/validate/echo" "echo" r56Ping none [sign xSelf T, xSelf.peerEntity]
  let rootX := r56Tok mf.identityHash xSelf.identityHash [r56AbsG pf "*" "*"] [("created_at", u now)]
  let lx := r56Tok xSelf.identityHash clientSelf.identityHash [r56AbsG pf "system/validate/echo" "echo"] [("created_at", u now)] (some rootX.hash)
  let fWith ← r56Use pf clientSelf lx [rootX, sign mf rootX, sign xSelf lx, mf.peerEntity, xSelf.peerEntity] "system/validate/echo" "echo"
  let fWithout ← r56Use pf clientSelf lx [rootX, sign mf rootX, sign xSelf lx, mf.peerEntity] "system/validate/echo" "echo"
  rows := rows ++ [
    (s!"D8 antecedent: root(local->X) -> l(X->client) with X's system/peer carried -> 200 (got {fWith})", fWith.1 == 200, true),
    (s!"D8 FALLBACK: the same chain NOT carrying X (carried by an EARLIER request) -> 403 capability_denied (got {fWithout})",
      r4Is fWithout 403 "capability_denied", true) ]
  -- tree:put persists NOTHING its included carries — not even the verifying signatures over
  -- the entity it binds (post-0.8.3.30 C DRAFT 2, §2 item 3: §6.5's binding bullet is removed;
  -- until 2026-10-25 the first two rows below asserted those were bound at their slots)
  let pt ← tCreate (openGrants := false) (conformance := false)
  let U := make "test/m11" (.map [(.text "u", .uint 2)])
  let tp ← r56Put pt "app/m11-t" T [sign clientSelf T, sign xSelf T, sign xSelf U, xSelf.peerEntity]
  rows := rows ++ [
    (s!"D8 tree:put of T carrying signatures over T and over U -> 200 (got {tp})", tp.1 == 200, true),
    ("D8 ... the client's carried signature over T is NOT bound at its pointer (carrying persists nothing, C)", (← EntityCore.Store.hashAt pt.store (s10SlotOf cPid T.hash)).isNone, true),
    ("D8 ... nor X's over T at X's pointer (C)", (← EntityCore.Store.hashAt pt.store (s10SlotOf xPid T.hash)).isNone, true),
    ("D8 ... X's signature over U (not the bound entity) is not bound", (← EntityCore.Store.hashAt pt.store (s10SlotOf xPid U.hash)).isNone, true),
    ("D8 ... nor stored", (← EntityCore.Store.getByHash pt.store (sign xSelf U).hash).isNone, true) ]
  pure rows

def m11B1 : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let openG := EntityCore.Peer.openGrantsScope
  -- ── B1: S-15 — register and configure mint no more than the caller holds ───────
  let pr ← tCreate (openGrants := false) (conformance := false)
  let regG := [gV ["system/handler"] ["*"] ["register"]]
  let b1a ← m11Register pr regG "app/s15a" (some [r56WideG])
  let b1b ← m11Register pr regG "app/s15b" (some regG)
  let b1c ← m11Register pr regG "app/s15c" none
  let gC ← ownGrantsAt pr "app/s15c"
  let b1d ← m11Register pr openG "app/s15d" (some [r56WideG])
  let b1e ← m11Register pr openG "app/s15e" none
  let gE ← ownGrantsAt pr "app/s15e"
  rows := rows ++ [
    (s!"B1 register: a requested_scope beyond the caller's token -> 403 scope_exceeds_authority (got {b1a})",
      r4Is b1a 403 "scope_exceeds_authority", true),
    ("B1 ... and nothing is registered", !(← m11Bound pr "app/s15a"), true),
    (s!"B1 register: a requested_scope within the caller's token -> 200 (got {b1b})", r4Is b1b 200 "", true),
    (s!"B1 register by a caller with no requested_scope -> 200 (got {b1c})", r4Is b1c 200 "", true),
    ("B1 ... and its grant is EMPTY, not the default self-grant", (match gC with | some (.array []) => true | _ => false), true),
    (s!"B1 operator path: a token covering * registers a * scope -> 200 (got {b1d})", r4Is b1d 200 "", true),
    (s!"B1 ... even the operator's scope-less registration ({b1e}) gets an empty grant (the default is the peer's own)",
      b1e.1 == 200 && (match gE with | some (.array []) => true | _ => false), true) ]
  let cfgG := [gV ["system/capability"] ["*"] ["configure"]]
  let kc := r56Key 50
  let b1f ← m11Configure pr cfgG (hex kc.identityHash) [r56WideG]
  let b1fBound ← m11Bound pr ("system/capability/policy/" ++ hex kc.identityHash)
  let b1g ← m11Configure pr cfgG (hex kc.identityHash) []
  let b1h ← m11Configure pr cfgG "default" cfgG
  let b1i ← m11Configure pr openG (hex (r56Key 51).identityHash) [r56WideG]
  rows := rows ++ [
    (s!"B1 configure: grants beyond the caller's token -> 403 scope_exceeds_authority (got {b1f})",
      r4Is b1f 403 "scope_exceeds_authority", true),
    ("B1 ... and nothing is written", b1fBound, false),
    (s!"B1 configure: an EMPTY grants array stays valid (CAP-2) -> 200 (got {b1g})", r4Is b1g 200 "", true),
    (s!"B1 configure: grants within the caller's token -> 200 (got {b1h})", r4Is b1h 200 "", true),
    (s!"B1 operator path: a token covering * configures * -> 200 (got {b1i})", r4Is b1i 200 "", true) ]
  pure rows

def m11B2 : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  -- ── B2: the handshake mint takes the matched entry's ttl_ms ────────────────────
  let ph ← tCreate (openGrants := false) (conformance := false)
  let pol (pp : String) : String := "system/capability/policy/" ++ pp
  let k0 := r56Key 60
  let (h0s, _, h0t) ← m11Hs ph k0
  let k1 := r56Key 61
  EntityCore.Store.bind ph.store (localAbs ph (pol (hex k1.identityHash))) (m11Entry (hex k1.identityHash) [] (some 60000))
  let (h1s, _, h1t) ← m11Hs ph k1
  let k2 := r56Key 62
  EntityCore.Store.bind ph.store (localAbs ph (pol (hex k2.identityHash))) (m11Entry (hex k2.identityHash) [] (some 0))
  let (_, _, h2t) ← m11Hs ph k2
  let k3 := r56Key 63
  EntityCore.Store.bind ph.store (localAbs ph (pol k3.peerId)) (m11Entry k3.peerId [] (some 7000))
  let (_, _, h3t) ← m11Hs ph k3
  let k4 := r56Key 64
  EntityCore.Store.bind ph.store (localAbs ph (pol (hex k4.identityHash))) (m11Entry (hex k4.identityHash) [])
  EntityCore.Store.bind ph.store (localAbs ph (pol "default")) (m11Entry "default" EntityCore.Peer.discoveryFloor (some 5000))
  let (_, _, h4t) ← m11Hs ph k4
  let k5 := r56Key 65
  let (_, _, h5t) ← m11Hs ph k5
  EntityCore.Store.unbind ph.store (localAbs ph (pol "default"))
  let k6 := r56Key 66
  let (h6s, _, h6t) ← m11Hs ph k6
  rows := rows ++ [
    (s!"B2 antecedent: the default entry has no ttl_ms -> 200, a token with no expires_at (got {h0s})",
      h0s == 200 && m11TtlIs h0t none, true),
    (s!"B2 an exact entry with ttl_ms 60000 -> expires_at = created_at + 60000 (got {h1s})",
      h1s == 200 && m11TtlIs h1t (some 60000), true),
    ("B2 ttl_ms 0 -> expires_at = created_at (landed §5.6 rule 2)", m11TtlIs h2t (some 0), true),
    ("B2 a Base58 entry with ttl_ms 7000 -> created_at + 7000", m11TtlIs h3t (some 7000), true),
    ("B2 an exact entry WITHOUT ttl_ms suppresses default's: no expires_at", m11TtlIs h4t none, true),
    ("B2 the default entry with ttl_ms 5000 binds an unknown key -> created_at + 5000", m11TtlIs h5t (some 5000), true),
    (s!"B2 no entry at all (the floor alone) -> 200, no expires_at (got {h6s})", h6s == 200 && m11TtlIs h6t none, true) ]
  pure rows

def m11B4 : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  -- ── B4: a marker is bound; expires_at only from a resolved chain ───────────────
  let c ← newS7
  let execNA := make "system/protocol/execute" (.map
    [ (.text "request_id", .text "m11-na"), (.text "uri", .text "system/capability"), (.text "operation", .text "revoke"),
      (.text "params", toCbor (make "system/capability/revoke-request" (.map [(.text "token", .bytes c.l1.hash)]))) ])
  let _ ← EntityCore.Peer.capabilityHandler c.peer execNA (← peerOwnerCap c.peer) c.inc
  let mNA ← r4Marker c.peer c.l1.hash
  let orphanParent := (make "test/m11-nowhere" (.map [(.text "n", .uint 1)])).hash
  let tU := r56Tok xSelf.identityHash zSelf.identityHash [r56WideG] [("created_at", u 1), ("expires_at", u 99999)] (some orphanParent)
  let _ ← EntityCore.Peer.capabilityHandler c.peer (s7RevokeExec c.peer.identity tU) (← peerOwnerCap c.peer) [(tU.hash, tU)]
  let mU ← r4Marker c.peer tU.hash
  rows := rows ++ [
    ("B4 a revoke with no author, under the peer's owner capability, binds a marker", mNA.isSome, true),
    ("B4 a target whose chain does not resolve here: the marker is bound", mU.isSome, true) ]
  -- (Rev 13 §0.4: the "no expires_at only when the chain does not resolve" row is DELETED with
  -- the marker's expires_at.)
  pure rows

def m11B5 : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- ── B5: the leaf grantee is matched against the author first ───────────────────
  let pb ← rdPeer
  let mb := pb.identity
  let gTok (grantee : Option Value) : Entity := make "system/capability/token" (.map
    ([ (.text "granter", .bytes mb.identityHash), (.text "grants", .array [r56EchoG]), (.text "created_at", u now) ]
     ++ (match grantee with | some g => [(.text "grantee", g)] | none => [])))
  let useB (t : Entity) : IO (Nat × String) :=
    r56Use pb clientSelf t [sign mb t, mb.peerEntity] "system/validate/echo" "echo"
  let b5a ← useB (gTok (some (.bytes clientSelf.identityHash)))
  let b5b ← useB (gTok (some (.bytes zSelf.identityHash)))
  let b5c ← useB (gTok none)
  let b5d ← useB (gTok (some (.bytes (ByteArray.mk (List.replicate 33 (0 : UInt8)).toArray))))
  let b5e ← useB (gTok (some (.bytes (ByteArray.mk #[0, 1, 2]))))
  rows := rows ++ [
    (s!"B5 antecedent: grantee = the author -> 200 (got {b5a})", b5a.1 == 200, true),
    (s!"B5 a well-formed grantee that is not the author (and resolves nowhere) -> 403 capability_denied (got {b5b})",
      r4Is b5b 403 "capability_denied", true),
    (s!"B5 an absent grantee -> 401 unresolvable_grantee (got {b5c})", r4Is b5c 401 "unresolvable_grantee", true),
    (s!"B5 a zero grantee -> 401 unresolvable_grantee (got {b5d})", r4Is b5d 401 "unresolvable_grantee", true),
    (s!"B5 a malformed grantee -> 401 unresolvable_grantee (got {b5e})", r4Is b5e 401 "unresolvable_grantee", true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- FX — the rev-11 fix-up round (2026-10-11).
--   F1  `capability:request` is bounded by the MATCHED policy entry (landed §6.2 request
--       steps 2-4): grants ⊆ the entry's when one matches (else 403 scope_exceeds_authority);
--       no entry → no such bound; an EMPTY entry refuses every non-empty request; the
--       entry's `ttl_ms` is a MIN_DEFINED term of `expires_at` (0 = now; overflow drops it).
--   F2  DELETED (revision 12: S-9 withdrawn).
-- ════════════════════════════════════════════════════════════════════════════════

/-- `capability:request` for `ask` (optional `ttl_ms`) by `clientSelf`, presenting a token the
peer minted with `held`: (status, code, the minted token). -/
def fxRequest (peer : EntityCore.Peer.Peer) (held ask : List Value) (ttl : Option Nat := none) :
    IO (Nat × String × Option Entity) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none held
  let params := make "system/capability/request" (.map
    ([(.text "grants", .array ask)] ++ (match ttl with | some t => [(.text "ttl_ms", u t)] | none => [])))
  let exec := tExec "fx" (localAbs peer "system/capability") "request" params
    clientSelf.identityHash (some cap.hash)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  let inc := r4Pairs [cap, capSig, peer.identity.peerEntity, clientSelf.peerEntity, execSig]
  let env : Envelope := { root := exec, included := inc }
  match ← tDispatch peer (← establishedConnOf env) env with
  | none => pure (0, "SILENTLY DROPPED", none)
  | some r =>
    let res := (field r.root "result").bind ofCbor
    let tok := (r.included.find? (fun kv => kv.2.typ == "system/capability/token")).map (·.2)
    pure (((uintField r.root "status").getD 0).toNat, (res.bind (fun e => textField e "code")).getD "", tok)

def fxF1 : IO (List (String × Bool × Bool)) := do
  let held := [r56WideG]
  let treeG := gV ["system/tree"] ["*"] ["get"]
  let pol (peer : EntityCore.Peer.Peer) (pp : String) (grants : List Value) (ttl : Option Nat := none) : IO Unit :=
    EntityCore.Store.bind peer.store (localAbs peer ("system/capability/policy/" ++ pp)) (m11Entry pp grants ttl)
  let hx := hex clientSelf.identityHash
  -- no entry (the peer's seeded `default` removed): the presented token alone bounds it
  let p0 ← rdPeer
  EntityCore.Store.unbind p0.store (localAbs p0 "system/capability/policy/default")
  let (a0, _, t0) ← fxRequest p0 held [treeG]
  -- an exact (hex) entry narrower than the token
  let p1 ← rdPeer
  pol p1 hx [r56EchoG]
  let (a1, c1, _) ← fxRequest p1 held [treeG]
  let (a1b, _, t1b) ← fxRequest p1 held [r56EchoG]
  -- the Base58 form
  let p2 ← rdPeer
  pol p2 clientSelf.peerId [r56EchoG]
  let (a2, c2, _) ← fxRequest p2 held [treeG]
  -- `default`, no exact entry
  let p3 ← rdPeer
  pol p3 "default" [r56EchoG]
  let (a3, c3, _) ← fxRequest p3 held [treeG]
  -- an exact entry suppresses `default`
  let p4 ← rdPeer
  pol p4 "default" [r56EchoG]
  pol p4 hx [treeG]
  let (a4, _, _) ← fxRequest p4 held [treeG]
  -- the EMPTY entry: every non-empty request fails
  let p5 ← rdPeer
  pol p5 hx []
  let (a5, c5, _) ← fxRequest p5 held [r56EchoG]
  -- ttl_ms: a ceiling term
  let p6 ← rdPeer
  pol p6 hx [r56EchoG] (some 60000)
  let (a6, _, t6) ← fxRequest p6 held [r56EchoG]
  let (_, _, t6b) ← fxRequest p6 held [r56EchoG] (some 5000)
  let (_, _, t6c) ← fxRequest p6 held [r56EchoG] (some 900000)
  let p7 ← rdPeer
  pol p7 hx [r56EchoG] (some 0)
  let (a7, c7, t7) ← fxRequest p7 held [r56EchoG]
  let p8 ← rdPeer
  pol p8 "default" [r56EchoG] (some 7000)
  let (_, _, t8) ← fxRequest p8 held [r56EchoG]
  let p9 ← rdPeer
  pol p9 hx [r56EchoG] (some (2^64 - 1))
  let (a9, _, t9) ← fxRequest p9 held [r56EchoG]
  pure [
    (s!"F1 antecedent: no policy entry -> the token alone bounds it: 200, no expires_at (got {a0})",
      a0 == 200 && m11TtlIs t0 none, true),
    (s!"F1 an exact (hex) entry narrower than the token refuses a request outside it -> 403 scope_exceeds_authority (got {a1} {c1})",
      a1 == 403 && c1 == "scope_exceeds_authority", true),
    (s!"F1 ... a request inside it -> 200, no expires_at (got {a1b})", a1b == 200 && m11TtlIs t1b none, true),
    (s!"F1 a Base58 entry bounds it the same -> 403 scope_exceeds_authority (got {a2} {c2})",
      a2 == 403 && c2 == "scope_exceeds_authority", true),
    (s!"F1 the default entry bounds a caller with no exact entry -> 403 scope_exceeds_authority (got {a3} {c3})",
      a3 == 403 && c3 == "scope_exceeds_authority", true),
    (s!"F1 an exact entry suppresses default's narrower ceiling -> 200 (got {a4})", a4 == 200, true),
    (s!"F1 an EMPTY entry refuses every non-empty request -> 403 scope_exceeds_authority (got {a5} {c5})",
      a5 == 403 && c5 == "scope_exceeds_authority", true),
    (s!"F1 an entry's ttl_ms 60000 caps the minted lifetime: expires_at = created_at + 60000 (got {a6})",
      a6 == 200 && m11TtlIs t6 (some 60000), true),
    ("F1 ... a shorter request ttl_ms 5000 wins (MIN_DEFINED)", m11TtlIs t6b (some 5000), true),
    ("F1 ... a longer request ttl_ms 900000 is clamped to the entry's 60000, at 200", m11TtlIs t6c (some 60000), true),
    -- -A R8 (§6.2 rule 2 binds `request`): an entry ttl_ms of 0 bounds the root at created_at,
    -- an empty interval, so the mint is refused and nothing is delivered.
    -- BEFORE (until 2026-12-07): 200 with expires_at == created_at.
    (s!"F1→R8 entry ttl_ms 0 -> 403 capability_expired, no token (got {a7} {c7})",
      a7 == 403 && c7 == "capability_expired" && t7.isNone, true),
    ("F1 the default entry's ttl_ms 7000 caps a caller it matches", m11TtlIs t8 (some 7000), true),
    (s!"F1 an entry ttl_ms that overflows created_at drops the term: 200, no expires_at (got {a9})",
      a9 == 200 && m11TtlIs t9 none, true) ]

def m11Cases : IO (List (String × Bool × Bool)) := do
  pure ((← m11D2) ++ (← m11D3) ++ (← m11D6) ++ (← m11D8) ++ (← m11B1) ++ (← m11B2) ++ (← m11B4) ++ (← m11B5)
    ++ (← fxF1))

def r56Cases : IO (List (String × Bool × Bool)) := do
  pure ((← r56S) ++ (← r56V) ++ (← r56U) ++ (← r56M) ++ (← r56K)
    ++ (← r56B) ++ (← r56D))

-- ════════════════════════════════════════════════════════════════════════════════
-- REVISION 12 of the core proposal (`r12Cases`, 2026-10-11; output/scratch/rev12-m1-brief.md).
-- Authority: proposal revision 12 §0.3/§0.4 (S-9 withdrawn), S-7 (markers; `revoke`'s refusal
-- is 403 capability_denied), S-8, S-10, S-15; landed 0.8.3.25 §5.5 M3-M7 and §3.6 for the
-- multi-granter root. The rule: a token grants what it grants.
--   X1  S-9 is gone: a `system/peer/revocation` is an ordinary entity with no meaning here —
--       carried, bound or denied, it refuses nothing, ends no session, and a `tree:put` of
--       one is an ordinary authorized write. The K-of-N count is verified signatures only.
--   X2  the revocation marker carries no `revoked_by`.
--   X3  the multi-granter root is landed §5.5 again: no `audience`; accepted only where the
--       local peer is in `signers` AND its signature verifies (M6). Type-hash vectors.
--   C1  `revoke` without a covering capability -> 403 capability_denied, never
--       scope_exceeds_authority.
--   C3  the handshake mint under an entry with ttl_ms 0 is an EMPTY interval -> expired.
-- ════════════════════════════════════════════════════════════════════════════════

/-- `k`'s self-signed `system/peer/revocation` (the withdrawn S-9 shape — now just an entity). -/
def r12Rev (k : EntityCore.Identity.Self) : Entity :=
  make "system/peer/revocation" (.map [(.text "peer", .bytes k.identityHash), (.text "revoked_at", u 5)])
def r12RevBundle (k : EntityCore.Identity.Self) : List Entity :=
  [r12Rev k, EntityCore.Identity.signEntity k (r12Rev k), k.peerEntity]

/-- A landed §3.6 K-of-N root: `{signers, threshold}` and nothing else in the granter. -/
def r12Multi (signers : List ByteArray) (threshold : Nat) (grantee : ByteArray) (grants : List Value)
    (tag : Nat) : Entity :=
  make "system/capability/token" (.map
    [ (.text "granter", .map [(.text "signers", .array (signers.map Value.bytes)), (.text "threshold", u threshold)]),
      (.text "grantee", .bytes grantee), (.text "grants", .array grants), (.text "created_at", u (1 + tag)) ])

/-- The content hash (hex, `00` format code + digest) of the `system/type` this peer publishes. -/
def r12TypeHash (name : String) : String :=
  match EntityCore.TypeDefs.coreTypes.lookup name with
  | some d => hex (make "system/type" d).hash
  | none => "absent"

def r12Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- ── X1: S-9 withdrawn ─────────────────────────────────────────────────────────
  let pk ← rdPeer
  let me := pk.identity
  let k := r56Key 120
  let x1a ← m11Hs pk k (r12RevBundle k)
  let tK := r56Tok me.identityHash k.identityHash [r56EchoG] [("created_at", u now)]
  let x1b ← r56Use pk k tK [sign me tK, me.peerEntity] "system/validate/echo" "echo" (r12RevBundle k)
  rows := rows ++ [
    (s!"X1 an authenticate carrying the key's own self-revocation -> 200 (got {m11Ans x1a})", x1a.1 == 200, true),
    (s!"X1 a request the key authors, carrying its own self-revocation -> 200 (got {x1b})", x1b.1 == 200, true) ]
  -- tree:put under system/peer/revocations/ is an ordinary authorized write of an entity
  let k1 := r56Key 121
  let k2 := r56Key 122
  let x1c ← r56Put pk ("system/peer/revocations/" ++ hex k1.identityHash) (r12Rev k1)
  let x1d ← r56Put pk ("system/peer/revocations/" ++ hex k2.identityHash) (r12Rev k2) [sign k2 (r12Rev k2), k2.peerEntity]
  let x1d2 ← m11Hs pk k2
  rows := rows ++ [
    (s!"X1 tree:put of an UNSIGNED system/peer/revocation by a covering token -> 200 (no type meaning) (got {x1c})",
      x1c.1 == 200, true),
    (s!"X1 tree:put of a signed one at its key's path -> 200 (got {x1d})", x1d.1 == 200, true),
    (s!"X1 ... and that key still authenticates -> 200 (got {m11Ans x1d2})", x1d2.1 == 200, true) ]
  -- a `system/peer/deny` entry is an ordinary entity
  let k3 := r56Key 123
  let x1e ← r56Put pk ("system/peer/deny/" ++ hex k3.identityHash)
    (make "system/peer/deny" (.map [(.text "peer", .bytes k3.identityHash)]))
  let x1e2 ← m11Hs pk k3
  let t3 := r56Tok me.identityHash k3.identityHash [r56EchoG] [("created_at", u now)]
  let x1e3 ← r56Use pk k3 t3 [sign me t3, me.peerEntity] "system/validate/echo" "echo"
  rows := rows ++ [
    (s!"X1 a system/peer/deny entity bound by a covering token -> 200 (got {x1e})", x1e.1 == 200, true),
    (s!"X1 ... the key it names authenticates -> 200 (got {m11Ans x1e2})", x1e2.1 == 200, true),
    (s!"X1 ... and its requests are served -> 200 (got {x1e3})", x1e3.1 == 200, true) ]
  -- a chain link granted by a key whose self-revocation rides along
  let kD := r56Key 124
  let rD := r56Tok me.identityHash kD.identityHash [r56AbsG pk "*" "*"] [("created_at", u 1)]
  let lD := r56Tok kD.identityHash clientSelf.identityHash [r56AbsG pk "system/validate/echo" "echo"] [("created_at", u 2)] (some rD.hash)
  let incD := [rD, sign me rD, sign kD lD, me.peerEntity, kD.peerEntity]
  let x1f ← r56Use pk clientSelf lD incD "system/validate/echo" "echo" (r12RevBundle kD)
  rows := rows ++ [
    (s!"X1 a chain whose link-granter's self-revocation is carried beside it -> 200 (got {x1f})", x1f.1 == 200, true) ]
  -- the K-of-N count is the constituent signatures that VERIFY (landed §5.5 M4)
  let a5 := r56Key 125
  let b5 := r56Key 126
  let Rk := r12Multi [me.identityHash, a5.identityHash, b5.identityHash] 2 ySelf.identityHash [r56EchoG] 120
  let x1g ← r56Use pk ySelf Rk [me.peerEntity, a5.peerEntity, b5.peerEntity, ySelf.peerEntity, sign me Rk, sign a5 Rk]
    "system/validate/echo" "echo" (r12RevBundle a5)
  rows := rows ++ [
    (s!"X1 a 2-of-3 root signed by local + A, A's self-revocation carried: both signatures verify -> 200 (got {x1g})",
      x1g.1 == 200, true) ]
  -- over a socket: carrying a session key's revocation ends nothing
  let peer ← tCreate (openGrants := false) (conformance := true)
  let cp ← rawSession peer
  let c := cp.1
  let est ← q5Establish cp
  EntityCore.Store.bind peer.store (localAbs peer ("system/capability/policy/" ++ hex clientSelf.identityHash))
    (make "system/capability/policy-entry" (.map [(.text "peer_pattern", .text (hex clientSelf.identityHash)), (.text "grants", .array [])]))
  let tC := r56Tok peer.identity.identityHash ySelf.identityHash [gV ["system/tree"] ["app/*"] ["get"]] [("created_at", u 1)]
  let _ ← r56Use peer ySelf tC [sign peer.identity tC, peer.identity.peerEntity] "system/validate/echo" "echo"
    (r12RevBundle clientSelf)
  -- The session still ANSWERS (a request on it gets its frame back). Not `eofWithin … == false`:
  -- that leaves a reader blocked on `c` after the close, and the runtime waits on it at exit
  -- (a hung selftest, measured 2026-10-11).
  let alive ← try rxSendRead c (encV (envelopeToCbor (mkReq "x1w"))) catch _ => pure none
  cClose c
  rows := rows ++ [
    (s!"X1 wire antecedent: clientSelf establishes a session (got {est})", est == (200, 200), true),
    (s!"X1 wire: another peer carries clientSelf's self-revocation -> the session still answers ({rxShow alive})",
      (match alive with | some (_, _, rid) => rid == "x1w" | none => false), true) ]
  -- ── X2: the marker carries no revoked_by ───────────────────────────────────────
  let c2 ← newS7
  let x2 ← r4Revoke c2.peer xSelf c2.root.hash c2.l2.hash c2.inc
  let m2 ← r4Marker c2.peer c2.l2.hash
  rows := rows ++ [
    (s!"X2 antecedent: X revokes l2 presenting its covering root -> 200 (got {x2})", r4Is x2 200 "", true),
    ("X2 the marker is {token, revoked_at} and carries no revoked_by",
      (m2.bind (fun m => bytesField m "token")).map (baEq · c2.l2.hash) == some true
      && (m2.bind (fun m => uintField m "revoked_at")).isSome
      && (m2.bind (fun m => field m "revoked_by")).isNone, true) ]
  -- ── X3: the landed multi-granter root ──────────────────────────────────────────
  let pm ← rdPeer
  let mm := pm.identity
  let sg := [mm.identityHash, aSelf.identityHash, bSelf.identityHash]
  let idsM := [mm.peerEntity, aSelf.peerEntity, bSelf.peerEntity, ySelf.peerEntity]
  let R0 := r12Multi sg 2 ySelf.identityHash [r56EchoG] 130
  let R1 := r12Multi sg 2 ySelf.identityHash [r56EchoG] 131
  let R2 := r12Multi [aSelf.identityHash, bSelf.identityHash] 2 ySelf.identityHash [r56EchoG] 132
  let x3a ← r56Use pm ySelf R0 (idsM ++ [sign mm R0, sign aSelf R0]) "system/validate/echo" "echo"
  let x3b ← r56Use pm ySelf R1 (idsM ++ [sign aSelf R1, sign bSelf R1]) "system/validate/echo" "echo"
  let x3c ← r56Use pm ySelf R2 (idsM ++ [sign aSelf R2, sign bSelf R2]) "system/validate/echo" "echo"
  let mgH := r12TypeHash "system/capability/multi-granter"
  -- the landed (0.8.3.25) revocation shape, rendered here: it must equal the shared corpus's
  -- 959ece…, which is what shows this render is the corpus's render.
  let landedRev := make "system/type" (.map [(.text "name", .text "system/capability/revocation"), (.text "fields", .map [
    (.text "reason", .map [(.text "type_ref", .text "primitive/string"), (.text "optional", .bool true)]),
    (.text "revoked_at", .map [(.text "type_ref", .text "primitive/uint")]),
    (.text "token", .map [(.text "type_ref", .text "system/hash")])])])
  rows := rows ++ [
    (s!"X3 a 2-of-3 root with NO audience, signed by local + A -> 200 (got {x3a})", x3a.1 == 200, true),
    (s!"X3 local listed in signers but NOT signed (A + B reach K) -> 403 capability_denied (M6) (got {x3b})",
      r4Is x3b 403 "capability_denied", true),
    (s!"X3 local not in signers (A + B, 2-of-2) -> 403 capability_denied (got {x3c})", r4Is x3c 403 "capability_denied", true),
    (s!"X3 type-hash vector: system/capability/multi-granter is landed 0.8.3.25's 3b9cd006… (got {mgH})",
      mgH == "003b9cd006790e7ed5d8188c4382855e7e02712c7354afcc7da84f1a90c8304079", true),
    (s!"X3 render check: landed system/capability/revocation renders to the corpus's 959ece… (got {hex landedRev.hash})",
      hex landedRev.hash == "00959ece5551c92f303fda84e8cf9025030eb0f9229e5f107e9d350fa898945584", true)
    -- (Rev 13 §0.4, 2026-10-12: the row pinning this peer's render of revision 12's revocation,
    -- 7eabc485…, is DELETED; r14Cases X1 pins the corpus's 959ece… again.)
 ]
  -- ── C1: revoke's scope refusal is capability_denied ───────────────────────────
  let c1 ← newS7
  let yTok := make "system/capability/token" (.map
    [ (.text "granter", .bytes c1.peer.identity.identityHash), (.text "grantee", .bytes ySelf.identityHash),
      (.text "grants", .array [r56EchoG]), (.text "created_at", .uint 1) ])
  let c1r ← r4Revoke c1.peer ySelf yTok.hash c1.l2.hash (c1.inc ++ r4Pairs [yTok, sign c1.peer.identity yTok])
  rows := rows ++ [
    (s!"C1 revoke presenting a token that does not cover system/capability:revoke -> 403 capability_denied, not scope_exceeds_authority (got {c1r})",
      r4Is c1r 403 "capability_denied", true),
    ("C1 ... and nothing is written", (← r4Marker c1.peer c1.l2.hash).isNone, true) ]
  -- ── C3: the handshake token under an entry with ttl_ms 0 is born expired (S-8) ──
  let ph ← rdPeer
  let k0 := r56Key 127
  let k6 := r56Key 128
  EntityCore.Store.bind ph.store (localAbs ph ("system/capability/policy/" ++ hex k0.identityHash))
    (m11Entry (hex k0.identityHash) [r56EchoG] (some 0))
  EntityCore.Store.bind ph.store (localAbs ph ("system/capability/policy/" ++ hex k6.identityHash))
    (m11Entry (hex k6.identityHash) [r56EchoG] (some 60000))
  let (h0, _, t0) ← m11Hs ph k0
  let (h6, _, t6) ← m11Hs ph k6
  let useH (k : EntityCore.Identity.Self) (t : Option Entity) : IO (Nat × String) := match t with
    | some tok => r56Use ph k tok [sign ph.identity tok, ph.identity.peerEntity] "system/validate/echo" "echo"
    | none => pure (0, "no token")
  let c3a ← useH k0 t0
  let c3b ← useH k6 t6
  rows := rows ++ [
    (s!"C3 antecedent: an entry with ttl_ms 60000 -> the handshake token serves echo -> 200 (got {h6} / {c3b})",
      h6 == 200 && c3b.1 == 200, true),
    (s!"C3 an entry with ttl_ms 0 -> the handshake token's interval is empty -> 403 capability_expired (got {h0} / {c3a})",
      h0 == 200 && r4Is c3a 403 "capability_expired", true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- REVISIONS 13 + 14 of the core proposal (`r14Cases`, 2026-10-12;
-- output/scratch/rev14-m1-brief.md). Authority: proposal revision 14 §0.4 (the marker's
-- `expires_at` withdrawn), S-7 (`revoke`'s resource is the marker path), S-8 (landed §5.6's
-- nil-vs-finite rule stands), S-10, S-15 (mints at a caller's request; no default grant), §5's
-- §6.3 item (F93: a principal's resources in its granter's frame), §8 K-23/K-24/K-37/K-38;
-- landed 0.8.3.25 §6.2 `delegate`. The rule: a token grants what it grants.
--   X1  the marker is landed {token, revoked_at}; type hash = the corpus's 959ece….
--   X2  a link with no expires_at under a finite parent is refused (B rows of r56 re-pointed).
--   X3  no default self-grant, for the peer's own registrations too.
--   B1  every built-in declares its scope, and its own writes are held to it.
--   B2  register: grant ⊆ token, expires_at = token's, parent = token.
--   B3  configure: the entry carries the token's expires_at and parent; policy-entry render.
--   B4  readers check parent: dispatch on a handler grant, request/handshake on an entry.
--   B5  register/configure persist the presented chain (links, signatures, peers), nothing else.
--   B6  K-37 / K-38 with admit twins.          B7  revoke's resource is the marker path.
--   B8  listings read a principal's resources in its granter's frame.
--   B9  delegate: parent.grantee == caller; bounded by the parent link.
--   C   confirms: raw puts under policy/ grants/ revocations/ are ordinary writes.
-- ════════════════════════════════════════════════════════════════════════════════

/-- A token the peer grants `by_`, with `grants` and an optional `expires_at`. -/
def r14Tok (peer : EntityCore.Peer.Peer) (by_ : EntityCore.Identity.Self) (grants : List Value)
    (expiresAt : Option Nat := none) (createdAt : Option Nat := none) : IO (Entity × Entity) := do
  let now ← EntityCore.Net.nowMs ()
  let c := match createdAt with | some c => UInt64.ofNat c | none => now
  pure (EntityCore.Peer.mintTokenAt peer c by_.identityHash none (expiresAt.map UInt64.ofNat) grants)

/-- `by_` presents the given token (and its signature) for `op` at local `rel`. -/
def r14Send (peer : EntityCore.Peer.Peer) (by_ : EntityCore.Identity.Self) (tok : Entity × Entity)
    (rel op : String) (params : Entity) (resource : Option Value := none) (extra : List Entity := []) :
    IO (Nat × String × Option Entity) := do
  let exec := tExec "r14" (localAbs peer rel) op params by_.identityHash (some tok.1.hash) resource
  r56Run peer by_ exec (r4Pairs ([tok.1, tok.2, peer.identity.peerEntity] ++ extra))

def r14Register (peer : EntityCore.Peer.Peer) (tok : Entity × Entity) (pattern : String)
    (scope : Option (List Value)) (extra : List Entity := []) : IO (Nat × String) := do
  pure (m11Ans (← r14Send peer clientSelf tok "system/handler" "register" (m11RegReq pattern scope)
    (some (targetsV ["system/handler/" ++ pattern])) extra))

def r14Configure (peer : EntityCore.Peer.Peer) (tok : Entity × Entity) (pp : String) (entry : List Value)
    (extra : List Entity := []) : IO (Nat × String) := do
  pure (m11Ans (← r14Send peer clientSelf tok "system/capability" "configure" (m11Entry pp entry) none extra))

def r14Grant (peer : EntityCore.Peer.Peer) (pattern : String) : IO (Option Entity) :=
  EntityCore.Store.getAt peer.store (grantPathFor peer.localPeer pattern)

def r14Entry (peer : EntityCore.Peer.Peer) (pp : String) : IO (Option Entity) :=
  EntityCore.Store.getAt peer.store (localAbs peer ("system/capability/policy/" ++ pp))

/-- Dispatch `op` at the registered handler `pattern` as clientSelf under an open token. -/
def r14Call (peer : EntityCore.Peer.Peer) (pattern : String) : IO (Nat × String) := do
  let t ← r14Tok peer clientSelf EntityCore.Peer.openGrantsScope
  pure (m11Ans (← r14Send peer clientSelf t pattern "run" r56Ping))

def r14Revoke (peer : EntityCore.Peer.Peer) (t : Entity) : IO Unit := do
  let _ ← EntityCore.Peer.capabilityHandler peer (s7RevokeExec peer.identity t) (← peerOwnerCap peer)
  pure ()

def r14ExpIs (e : Option Entity) (want : Option Nat) : Bool :=
  match e with
  | none => false
  | some x => (uintField x "expires_at") == want.map UInt64.ofNat

/-- B1 (tree) — split out of `r14Cases`, whose do-block is at Lean's recursion limit. -/
def r14TreeCases : IO (List (String × Bool × Bool)) := do
  -- B1 (tree): rev 14 S-15 deletes whole-store authority in the tree handler's own name.
  -- Its /*/* get/put is its max_scope — landed §6.8 row 1's SERVE BOUND, a ceiling on
  -- caller-directed access — and its own grant is []. PLANT: put /*/* back in ownGrantsFor.
  let eqG (o : Option Value) (want : List Value) : Bool :=
    match o with | some v => baEq (ecf v) (ecf (.array want)) | none => false
  let ptr ← tCreate (openGrants := false) (conformance := false)
  let treeOwnPut ← EntityCore.Peer.ownWriteOk ptr "system/tree" (localAbs ptr "app/r14-tree/x")
  let treeReach := [gV ["system/tree"] ["/*/*"] ["get", "put"]]
  let treeMax := (← EntityCore.Store.getAt ptr.store (localAbs ptr "system/tree")).bind (fun h => field h "max_scope")
  let treeBound ← EntityCore.Peer.serveBound ptr "system/tree"
  let ftr : RaFix := { peer := ptr, cap := tokenWith [gV ["system/tree"] ["app/r14-tree/*"] ["get", "put"]] }
  let trPut ← ftr.put "app/r14-tree/x"
  let trGet ← ftr.get "app/r14-tree/x"
  pure [
    ("B1 tree: an OWN-grant check of a tree write is REFUSED (the tree handler holds no authority of its own)",
      !treeOwnPut, true),
    ("B1 tree: the tree's handler entity declares max_scope [{system/tree, get put, /*/*}]",
      eqG treeMax treeReach, true),
    ("B1 tree: its serve bound is that max_scope",
      (match treeBound with | some l => baEq (ecf (.array l)) (ecf (.array treeReach)) | none => false), true),
    (s!"B1 tree: a caller-directed put under the serve bound -> 200 (got {trPut.status})", trPut.status == 200, true),
    (s!"B1 tree: a caller-directed get under the serve bound -> 200 (got {trGet.status})", trGet.status == 200, true) ]

/-- K-38 / B4 expiry — split out of `r14Cases`, whose do-block is at Lean's recursion limit. -/
def r14ExpiryCases : IO (List (String × Bool × Bool)) := do
  let S := EntityCore.Capability.SKEW_S_MS
  let regG := [gV ["system/handler"] ["*"] ["register"], gV ["system/tree"] ["app/*"] ["get"]]
  let cfgG := [gV ["system/capability"] ["*"] ["configure"], r56EchoG]
  -- ── K-38 / B4 expiry: a registrant's / configurer's token that EXPIRES ────────────
  -- The token expires 1.5 s after the mint (§6.2 0.8.3.26 rule 2 refuses a mint whose
  -- `expires_at` is not later than now, so the fixture can no longer start inside the skew
  -- window). Expiry is read at a clock past end + S, in-process, rather than by a 32 s sleep;
  -- R1 in `r15Cases` measures an expired entry and an expired parent over dispatch.
  let pe ← rdPeer
  let nowE := (← EntityCore.Net.nowMs ()).toNat
  let shortEnd := nowE + 1500
  let later := UInt64.ofNat (shortEnd + S + 1000)
  let kC := r56Key 142
  let tShortR ← r14Tok pe clientSelf regG (some shortEnd)
  let tShortC ← r14Tok pe clientSelf cfgG (some shortEnd)
  let k38c ← r14Register pe tShortR "app/k38e" (some [gV ["system/tree"] ["app/k38e/*"] ["get"]])
  let k38d ← r14Configure pe tShortC (hex kC.identityHash) [r56EchoG]
  let k38now ← EntityCore.Peer.validateOwnGrant pe "app/k38e"
  let k38e ← EntityCore.Peer.validateOwnGrantAt pe "app/k38e" later
  let eC ← r14Entry pe (hex kC.identityHash)
  let liveNow ← match eC with
    | some e => EntityCore.Peer.policyEntryLive pe e (← EntityCore.Net.nowMs ())
    | none => pure false
  let liveLater ← match eC with
    | some e => EntityCore.Peer.policyEntryLive pe e later
    | none => pure true
  let isPD (r : Except String (Option Entity)) : Bool := match r with | .error c => c == "permission_denied" | .ok _ => false
  pure [
    (s!"K-38 antecedent: register and configure under a token about to expire -> 200 (got {k38c} / {k38d})",
      r4Is k38c 200 "" && r4Is k38d 200 "", true),
    ("K-38 admit twin: before the registrant's token expires the handler's grant validates",
      (match k38now with | .ok _ => true | .error _ => false), true),
    ("K-38 after the registrant's token expires (past end + S) -> the handler's grant reads 403 permission_denied",
      isPD k38e, true),
    ("B4 admit twin: before the configurer's token expires the entry is live", liveNow, true),
    ("B4 after the configurer's token expires the entry is dead: it matches and grants nothing", liveLater, false) ]

def r14Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  let hr := 3600000
  let S := EntityCore.Capability.SKEW_S_MS
  let openG := EntityCore.Peer.openGrantsScope
  -- ── X1: the marker is landed {token, revoked_at} ─────────────────────────────────
  let px ← tCreate (openGrants := false) (conformance := false)
  let mx := px.identity
  let gX := [EntityCore.Peer.grantV ["*"] ["/" ++ px.localPeer ++ "/*"] ["*"] (some ["*"])]
  let rootX := r56Tok mx.identityHash xSelf.identityHash gX [("created_at", u 1), ("expires_at", u (now + 10 * hr))]
  let l1X := r56Tok xSelf.identityHash ySelf.identityHash gX [("created_at", u 2), ("expires_at", u (now + 5 * hr))] (some rootX.hash)
  let x1 ← r56Revoke px xSelf rootX.hash l1X.hash [mx.peerEntity, xSelf.peerEntity, ySelf.peerEntity, rootX, l1X, sign mx rootX, sign xSelf l1X]
  let mX ← r4Marker px l1X.hash
  let rvH := r12TypeHash "system/capability/revocation"
  rows := rows ++ [
    (s!"X1 antecedent: X revokes l1 (its chain carries expires_at) -> 200 (got {x1})", r4Is x1 200 "", true),
    ("X1 the marker carries NO expires_at, whatever the chain's (rev 13 §0.4: a marker is kept)",
      mX.isSome && (mX.bind (fun e => field e "expires_at")).isNone, true),
    ("X1 ... and is exactly {token, revoked_at}",
      (match mX with | some e => (match e.data with | Value.map kvs => kvs.length == 2 | _ => false) | none => false), true),
    (s!"X1 type-hash vector: system/capability/revocation is the corpus's 959ece… again (got {rvH})",
      rvH == "00959ece5551c92f303fda84e8cf9025030eb0f9229e5f107e9d350fa898945584", true) ]
  -- ── X2: no expires_at under a finite parent is refused (landed §5.6) ──────────────
  let pb ← rdPeer
  let me := pb.identity
  let rB := r56Tok me.identityHash xSelf.identityHash [r56AbsG pb "*" "*"] [("created_at", u now), ("expires_at", u (now + 2 * hr))]
  let lB := r56Tok xSelf.identityHash clientSelf.identityHash [r56AbsG pb "system/validate/echo" "echo"] [("created_at", u now)] (some rB.hash)
  let lBe := r56Tok xSelf.identityHash clientSelf.identityHash [r56AbsG pb "system/validate/echo" "echo"] [("created_at", u now), ("expires_at", u (now + hr))] (some rB.hash)
  let x2a ← r56Use pb clientSelf lB [rB, sign me rB, sign xSelf lB, me.peerEntity, xSelf.peerEntity] "system/validate/echo" "echo"
  let x2b ← r56Use pb clientSelf lBe [rB, sign me rB, sign xSelf lBe, me.peerEntity, xSelf.peerEntity] "system/validate/echo" "echo"
  rows := rows ++ [
    (s!"X2 a link with NO expires_at under a parent that has one -> 403 capability_denied (got {x2a})",
      r4Is x2a 403 "capability_denied", true),
    (s!"X2 admit twin: the same link with an expires_at before its parent's -> 200 (got {x2b})", x2b.1 == 200, true),
    ("X2 pure: isAttenuated refuses a child with no expires_at under a finite parent",
      EntityCore.Capability.isAttenuated "alice" "alice" "alice"
        (tokenWith [mkGrant ["/alice/docs/a"] []])
        (make "system/capability/token" (.map [(.text "grants", .array [mkGrant ["/alice/docs/*"] []]),
                                               (.text "expires_at", .uint 5)])), false) ]
  -- ── X3 / B1: no default self-grant; every built-in declares its scope ─────────────
  let pg ← tCreate (openGrants := false) (conformance := true)
  let eqG (o : Option Value) (want : List Value) : Bool :=
    match o with | some v => baEq (ecf v) (ecf (.array want)) | none => false
  let gTree ← ownGrantsAt pg "system/tree"
  let gCap ← ownGrantsAt pg "system/capability"
  let gHnd ← ownGrantsAt pg "system/handler"
  let gCon ← ownGrantsAt pg "system/protocol/connect"
  let gTyp ← ownGrantsAt pg "system/type"
  let gEcho ← ownGrantsAt pg "system/validate/echo"
  let sIn ← registerDemo pg "app/r14-internal"
  let gIn ← ownGrantsAt pg "app/r14-internal"
  rows := rows ++ [
    -- RE-DERIVED 2026-12-07 (§6.2 0.8.3.27/.29): the tree declares max_scope alone, which does
    -- not count, so it has an empty grant scope and receives NO grant. BEFORE: "its OWN grant
    -- is EMPTY" (an empty grant was written: writes 3 and 4 occurred).
    ("B1 system/tree (max_scope only, empty grant scope) receives NO grant (no entity; its /*/* reach is its serve bound)",
      gTree.isNone, true),
    -- C DRAFT 7 item 3c: no grant over any system/signature/ path, the peer's own handlers
    -- included; they keep through keep. BEFORE (DRAFT 5): both also held /*/system/signature/*.
    ("B1 system/capability declares get/put on policy/* and revocations/* (no /*/system/signature/*)",
      eqG gCap [gV ["system/tree"] ["system/capability/policy/*", "system/capability/revocations/*"] ["get", "put"]], true),
    ("B1 system/handler declares get/put on * (no /*/system/signature/*)",
      eqG gHnd [gV ["system/tree"] ["*"] ["get", "put"]], true),
    ("B1 system/protocol/connect declares get on policy/* and revocations/*",
      eqG gCon [gV ["system/tree"] ["system/capability/policy/*", "system/capability/revocations/*"] ["get"]], true),
    ("B-2 system/type (pure) declares nothing: it receives NO grant (no entity)", gTyp.isNone, true),
    ("B-2 system/validate/echo (pure) declares nothing: it receives NO grant (no entity)", gEcho.isNone, true),
    -- RE-DERIVED 2026-12-07 (K-07f K9, our drift 3): a compiled handler (no expression_path)
    -- the peer registers itself with an empty grant scope receives NO grant. BEFORE: an EMPTY one.
    (s!"X3 the peer's OWN registration declaring no scope (compiled) -> 200 and NO grant, not the default (got {sIn})",
      sIn == 200 && gIn.isNone, true) ]
  -- B1's enforcement point: a built-in's own write is held to its own grant.
  let pw ← tCreate (openGrants := false) (conformance := false)
  let emptyTok := make "system/capability/token" (.map
    [(.text "granter", .bytes pw.identity.identityHash), (.text "grantee", .bytes pw.identity.identityHash),
     (.text "grants", .array []), (.text "created_at", u 1)])
  EntityCore.Store.bind pw.store (grantPathFor pw.localPeer "system/capability") emptyTok
  EntityCore.Store.bind pw.store (grantPathFor pw.localPeer "system/handler") emptyTok
  let cfgExec := tExec "r14w" "system/capability" "configure" (m11Entry "default" [])
    pw.identity.identityHash none
  -- Under the owner capability, which covers the entry (`check_grant_covers` passes), so the
  -- refusal below is the OWN-grant check's and no other.
  let w1 ← EntityCore.Peer.capabilityHandler pw cfgExec (← peerOwnerCap pw)
  let w1e ← r14Entry pw "default"
  let w2 ← registerDemo pw "app/r14-w"
  rows := rows ++ [
    (s!"B1 configure with the capability handler's own grant emptied -> 403 capability_denied (got {outcomeAnswer w1})",
      outcomeAnswer w1 == (403, "capability_denied"), true),
    ("B1 ... and the default entry is untouched (still the floor)",
      (w1e.bind (fun e => field e "grants")).any (fun v => baEq (ecf v) (ecf (.array EntityCore.Peer.discoveryFloor))), true),
    (s!"B1 register with the handlers handler's own grant emptied -> 403 (got {w2})", w2 == 403, true),
    ("B1 ... and nothing is registered", !(← m11Bound pw "app/r14-w"), true) ]
  -- ── B2 / B5 / B6 (K-37, K-38): register ───────────────────────────────────────────
  let pr ← tCreate (openGrants := false) (conformance := false)
  let regG := [gV ["system/handler"] ["*"] ["register"], gV ["system/tree"] ["app/*"] ["get"]]
  let tReg ← r14Tok pr clientSelf regG (some (now + hr))
  let stray := make "test/r14-stray" (.map [(.text "s", .uint 1)])
  let k37a ← r14Register pr tReg "app/k37a" (some [r56WideG])
  let k37b ← r14Register pr tReg "app/k37b" (some [gV ["system/tree"] ["app/k37b/*"] ["get"]]) [stray]
  let gB ← r14Grant pr "app/k37b"
  let k37c ← r14Register pr tReg "app/k37c" none
  let gC ← r14Grant pr "app/k37c"
  let subGet := make "system/protocol/execute" (.map
    [ (.text "operation", .text "get"), (.text "uri", .text (localAbs pr "system/tree")),
      (.text "resource", targetsV ["app/k37c/x"]) ])
  let subDeny := match gC with
    | some g => checkPermission pr.localPeer pr.localPeer subGet g "system/tree" == .deny
    | none => false
  let subAllowB := match gB with
    | some g => checkPermission pr.localPeer pr.localPeer (make "system/protocol/execute" (.map
        [ (.text "operation", .text "get"), (.text "uri", .text (localAbs pr "system/tree")),
          (.text "resource", targetsV ["app/k37b/x"]) ])) g "system/tree" == .allow
    | none => false
  rows := rows ++ [
    (s!"K-37 register with a scope the caller's token does not cover -> 403 scope_exceeds_authority (got {k37a})",
      r4Is k37a 403 "scope_exceeds_authority", true),
    (s!"K-37 admit twin: a covered scope -> 200 (got {k37b})", r4Is k37b 200 "", true),
    ("K-37 ... the grant is exactly that scope",
      (gB.bind (fun g => field g "grants")).any (fun v => baEq (ecf v) (ecf (.array [gV ["system/tree"] ["app/k37b/*"] ["get"]]))), true),
    ("B2 ... its expires_at is the token's", r14ExpIs gB (some (now + hr)), true),
    ("B2 ... its minted_under is the token's content hash (B C-10)", r56Bytes gB "minted_under" tReg.1.hash, true),
    ("B2 ... and it carries no parent (§5.5's chain link only, B C-10)", (gB.bind (fun g => field g "parent")).isNone, true),
    ("K-37 ... and a tree:get it would sub-dispatch inside that scope is admitted by the grant", subAllowB, true),
    (s!"K-37 register declaring no scope -> 200 (got {k37c})", r4Is k37c 200 "", true),
    ("K-37 ... an EMPTY grant", (gC.bind (fun g => field g "grants")).any (fun v => baEq (ecf v) (ecf (.array []))), true),
    ("K-37 ... and a tree:get it sub-dispatches is refused by its grant (403 capability_denied)", subDeny, true),
    -- B5: what register persists
    ("B5 register persisted the presented token (content store)", (← EntityCore.Store.getByHash pr.store tReg.1.hash).isSome, true),
    ("B5 ... its verified signature at the granter's slot",
      (← EntityCore.Store.hashAt pr.store (s10SlotOf pr.localPeer tReg.1.hash)).any (baEq · tReg.2.hash), true),
    -- Companion item 20 (DRAFT 7): each link's signature is kept WITH ITS GRANTER'S identity
    -- and keep stores that identity; the leaf grantee, who signs no link, is not stored.
    -- BEFORE (DRAFT 5): every granter AND grantee system/peer was stored as a separate step.
    ("B5 ... the leaf grantee's system/peer is NOT stored (it signs no link)",
      (← EntityCore.Store.getByHash pr.store clientSelf.identityHash).isNone, true),
    ("B5 ... and the stored token is HELD (retained, C DRAFT 6/7)", (← EntityCore.Store.held pr.store tReg.1.hash), true),
    ("B5 ... and nothing else carried (a stray entity in included is not stored)",
      (← EntityCore.Store.getByHash pr.store stray.hash).isNone, true) ]
  -- K-38: revoke the registrant's token -> the handler's grant reads revoked
  let k38a ← r14Call pr "app/k37b"
  r14Revoke pr tReg.1
  let k38b ← r14Call pr "app/k37b"
  rows := rows ++ [
    (s!"K-38 admit twin: before the revoke the handler's grant is valid (no body -> 501) (got {k38a})",
      r4Is k38a 501 "unsupported_operation", true),
    -- landed 0.8.3.26 §6.8: a handler grant that fails any check is a missing grant.
    (s!"K-38 revoke the registrant's token -> the handler's next dispatch 403 permission_denied (got {k38b})",
      r4Is k38b 403 "permission_denied", true) ]
  -- ── B3 / B4 / B5 / K-37 / K-38: configure ─────────────────────────────────────────
  let pc ← rdPeer
  let cfgG := [gV ["system/capability"] ["*"] ["configure"], r56EchoG]
  let kA := r56Key 140
  let kB := r56Key 141
  let tCfg ← r14Tok pc clientSelf cfgG
  let c1 ← r14Configure pc tCfg (hex kA.identityHash) [r56WideG]
  rows := rows ++ [
    (s!"K-37 configure beyond the caller's token -> 403 scope_exceeds_authority (got {c1})", r4Is c1 403 "scope_exceeds_authority", true) ]
  let c3 ← r14Configure pc tCfg (hex kA.identityHash) [r56EchoG] [stray]
  let eA ← r14Entry pc (hex kA.identityHash)
  let pePolH := r12TypeHash "system/capability/policy-entry"
  rows := rows ++ [
    (s!"K-37 admit twin: configure within the token -> 200 (got {c3})", r4Is c3 200 "", true),
    ("B3 the entry's minted_under is the caller's token (B C-10)", r56Bytes eA "minted_under" tCfg.1.hash, true),
    ("B3 ... and it carries no parent", (eA.bind (fun e => field e "parent")).isNone, true),
    ("B3 ... and no expires_at (the token has none)", (eA.bind (fun e => field e "expires_at")).isNone, true),
    ("B5 configure persisted the presented token", (← EntityCore.Store.getByHash pc.store tCfg.1.hash).isSome, true),
    ("B5 ... and nothing else carried", (← EntityCore.Store.getByHash pc.store stray.hash).isNone, true),
    -- THIS PEER'S RENDER of revision 14's policy-entry (landed + optional `expires_at` and
    -- `minted_under`, the field B C-10 renamed from `parent`), NOT a shared corpus vector: no
    -- corpus carries it. The landed shape's corpus vector is 35b8798e…; the rev-14 render with
    -- `parent` was 00fd7e1f… (equal to go's then and py's); pinned after the render, as a
    -- drift signal.
    (s!"B3 type-hash vector (this peer's render of rev 14 + C-10, not a corpus vector): system/capability/policy-entry (got {pePolH})",
      pePolH == "0037895a0df581ee2058eb3e5343376e1cb3894c1d397891c4f95a90290e97516c", true),
    ("B3 ... and it is no longer the landed corpus render 35b8798e…",
      pePolH != "0035b8798e8a3812ffb4da1c18e3d03efec618243304400008778ba4bd213bc4e7", true) ]
  -- K-38: a mint under that entry, before and after the token's revocation
  let (hA, _, tA) ← m11Hs pc kA
  let useA (t : Option Entity) : IO (Nat × String) := match t with
    | some tok => r56Use pc kA tok [sign pc.identity tok, pc.identity.peerEntity] "system/validate/echo" "echo"
    | none => pure (0, "no token")
  let eA1 ← useA tA
  let reqA (t : Option Entity) : IO (Nat × String) := match t with
    | some tok => do
        let exec := tExec "r14q" (localAbs pc "system/capability") "request"
          (make "system/capability/request" (.map [(.text "grants", .array [r56EchoG])])) kA.identityHash (some tok.hash)
        pure (m11Ans (← r56Run pc kA exec (r4Pairs [tok, sign pc.identity tok, pc.identity.peerEntity])))
    | none => pure (0, "no token")
  let qA1 ← reqA tA
  r14Revoke pc tCfg.1
  -- `tA` is presented BEFORE the second handshake: since 0.8.3.38 (-P, §4.2) that handshake
  -- revokes the token it replaces, and this row asks about the dead entry, not about `tA`.
  -- BEFORE (until 2026-11-27): asked after the second handshake, while `tA` stayed live.
  let qA2 ← reqA tA
  let (_, _, tA2) ← m11Hs pc kA
  let eA2 ← useA tA2
  rows := rows ++ [
    (s!"K-38 admit twin: the handshake under the entry grants echo -> 200 (got {hA} / {eA1})", hA == 200 && eA1.1 == 200, true),
    (s!"K-38 admit twin: request for the entry's grant -> 200 (got {qA1})", qA1.1 == 200, true),
    (s!"K-38 revoke the configuring token -> the next handshake mints nothing from the entry: echo 403 capability_denied (got {eA2})",
      r4Is eA2 403 "capability_denied", true),
    (s!"K-38 ... and request under that entry mints nothing from it: 403 scope_exceeds_authority (got {qA2})",
      r4Is qA2 403 "scope_exceeds_authority", true) ]
  -- B4(b): the entry's expires_at caps the minted token
  let tCfgE ← r14Tok pc clientSelf cfgG (some (now + hr))
  let c4b ← r14Configure pc tCfgE (hex kB.identityHash) [r56EchoG]
  let eB ← r14Entry pc (hex kB.identityHash)
  let (_, _, tB) ← m11Hs pc kB
  let qB ← match tB with
    | some tok => do
        let exec := tExec "r14qb" (localAbs pc "system/capability") "request"
          (make "system/capability/request" (.map [(.text "grants", .array [r56EchoG])])) kB.identityHash (some tok.hash)
        r56Run pc kB exec (r4Pairs [tok, sign pc.identity tok, pc.identity.peerEntity])
    | none => pure (0, "no token", none)
  let qBtok := (qB.2.2.bind (fun g => bytesField g "token"))
  rows := rows ++ [
    (s!"B3 configure under an expiring token -> 200 (got {c4b})", r4Is c4b 200 "", true),
    ("B3 the entry's expires_at is the token's", r14ExpIs eB (some (now + hr)), true),
    ("B4 the handshake token under it expires no later than the entry: = the entry's", r14ExpIs tB (some (now + hr)), true),
    (s!"B4 request under it -> 200 (got {m11Ans qB}) with a minted token", qB.1 == 200 && qBtok.isSome, true) ]
  -- (K-38 / B4 expiry: split out to `r14ExpiryCases`, this do-block is at Lean's recursion limit.)
  -- ── B7: revoke's resource is the marker path ──────────────────────────────────────
  let pv ← tCreate (openGrants := false) (conformance := false)
  let target := make "test/r14-target" (.map [(.text "t", .uint 7)])
  let other := make "test/r14-other" (.map [(.text "t", .uint 8)])
  let revG (res : String) := [gV ["system/capability"] [res] ["revoke"]]
  let doRevoke (res : String) (tgt : Entity) : IO (Nat × String) := do
    let t ← r14Tok pv clientSelf (revG res)
    pure (m11Ans (← r14Send pv clientSelf t "system/capability" "revoke"
      (make "system/capability/revoke-request" (.map [(.text "token", .bytes tgt.hash)]))))
  let b7a ← doRevoke ("system/capability/revocations/" ++ hex other.hash) target
  let b7aM ← r4Marker pv target.hash
  let b7b ← doRevoke ("system/capability/revocations/" ++ hex target.hash) target
  let b7c ← doRevoke "system/capability/revocations/*" other
  rows := rows ++ [
    (s!"B7 a revoke grant whose resources do not cover the target's marker path -> 403 capability_denied (got {b7a})",
      r4Is b7a 403 "capability_denied", true),
    ("B7 ... and nothing is written", b7aM.isNone, true),
    (s!"B7 admit twin: resources naming exactly that marker path -> 200 (got {b7b})", r4Is b7b 200 "", true),
    (s!"B7 admit twin: resources revocations/* -> 200 (got {b7c})", r4Is b7c 200 "", true) ]
  -- ── B8: a principal's resources are read in its GRANTER's frame at a listing ──────
  let pl ← rdPeer
  let ml := pl.identity
  for path in ["app/x", "app/y"] do
    EntityCore.Store.bind pl.store (localAbs pl path) (make "primitive/any" (.map [(.text "v", .text path)]))
  let rL := r56Tok ml.identityHash xSelf.identityHash [gV ["system/tree"] ["/*/*"] ["get"]] [("created_at", u now)]
  let lL (pats : List String) : Entity :=
    r56Tok xSelf.identityHash clientSelf.identityHash
      [gV ["system/tree"] [localAbs pl "app/"] ["get"], gV ["system/tree"] pats ["get"]] [("created_at", u now)] (some rL.hash)
  let listAs (l : Entity) (tgt : String) : IO (Nat × String × Option Entity) := do
    let exec := tExec "r14l" (localAbs pl "system/tree") "get" EntityCore.Wire.emptyParams
      clientSelf.identityHash (some l.hash) (some (targetsV [tgt]))
    r56Run pl clientSelf exec (r4Pairs [l, rL, sign ml rL, sign xSelf l, ml.peerEntity, xSelf.peerEntity])
  let names (r : Nat × String × Option Entity) : List String :=
    match r.2.2.bind (fun e => field e "entries") with
    | some (.map kvs) => kvs.filterMap (fun kv => match kv.1 with | .text t => some t | _ => none)
    | _ => []
  let lRel := lL ["app/*"]
  let lAbs := lL [localAbs pl "app/*"]
  let b8a ← listAs lRel "app/"
  let b8b ← listAs lRel "app/x"
  let b8c ← listAs lAbs "app/"
  let b8d ← listAs lAbs "app/x"
  rows := rows ++ [
    (s!"B8 antecedent: the listing request is admitted (status {b8a.1})", b8a.1 == 200, true),
    (s!"B8 dispatch refuses a get of app/x under X's relative app/* (X's app, not ours) (got {m11Ans b8b})",
      r4Is (m11Ans b8b) 403 "capability_denied", true),
    (s!"B8 ... so the listing must NOT show x or y (got {names b8a})", (names b8a).isEmpty, true),
    (s!"B8 admit twin: an absolute /local/app/* lists x and y (got {names b8c})",
      (names b8c).contains "x" && (names b8c).contains "y", true),
    (s!"B8 admit twin: ... and serves app/x (got {m11Ans b8d})", b8d.1 == 200, true) ]
  -- ── B9: delegate per landed §6.2 ─────────────────────────────────────────────────
  let pd ← tCreate (openGrants := false) (conformance := false)
  let md := pd.identity
  let wideP := r56Tok md.identityHash md.identityHash [gV ["*"] ["*"] ["*"]] [("created_at", u now)]
  let narrowP := r56Tok md.identityHash md.identityHash [gV ["system/tree"] ["app/*"] ["get"]] [("created_at", u now)]
  let otherP := r56Tok md.identityHash zSelf.identityHash [gV ["*"] ["*"] ["*"]] [("created_at", u now)]
  let nowhere := (make "test/r14-nowhere" (.map [(.text "n", .uint 1)])).hash
  let dlg (presented : Entity) (parent : ByteArray) (child : List Value) (inc : List Entity) : IO (Nat × String) := do
    let exec := tExec "r14d" "system/capability" "delegate"
      (make "system/capability/delegate-request" (.map [(.text "parent", .bytes parent), (.text "grants", .array child)]))
      md.identityHash none
    pure (outcomeAnswer (← EntityCore.Peer.capabilityHandler pd exec (some presented) (r4Pairs inc)))
  let childN := [gV ["system/tree"] ["app/a/*"] ["get"]]
  let childW := [gV ["system/tree"] ["other/*"] ["get"]]
  let d1 ← dlg wideP narrowP.hash childN [narrowP]
  let d2 ← dlg wideP otherP.hash childN [otherP]
  let d3 ← dlg wideP nowhere childN []
  let d4 ← dlg wideP narrowP.hash childW [narrowP]
  let d5 ← dlg narrowP wideP.hash childW [wideP]
  rows := rows ++ [
    (s!"B9 admit twin: a parent the caller holds, child within it -> 200 (got {d1})", d1.1 == 200, true),
    (s!"B9 a parent whose grantee is not the caller -> 403 capability_denied (got {d2})", r4Is d2 403 "capability_denied", true),
    (s!"B9 a parent that resolves nowhere -> 403 capability_denied, never an unbounded child (got {d3})",
      r4Is d3 403 "capability_denied", true),
    (s!"B9 a child beyond the PARENT but within the presented capability -> 403 scope_exceeds_authority (got {d4})",
      r4Is d4 403 "scope_exceeds_authority", true),
    (s!"B9 a child within the parent but beyond the presented capability -> 200 (the parent bounds it) (got {d5})",
      d5.1 == 200, true) ]
  -- ── C: raw tree:put under the capability subtrees is an ordinary authorized write ──
  let pcf ← tCreate (openGrants := false) (conformance := false)
  let cp1 ← r56Put pcf "system/capability/policy/default" (m11Entry "default" [r56WideG])
  let cp2 ← r56Put pcf "system/capability/grants/app/r14raw" (make "primitive/any" (.map [(.text "g", .uint 1)]))
  let cp3 ← r56Put pcf "system/capability/revocations/00aa" (make "primitive/any" (.map [(.text "r", .uint 1)]))
  rows := rows ++ [
    (s!"C raw tree:put of a policy entry under a covering grant -> 200, no content check (got {cp1})", cp1.1 == 200, true),
    (s!"C raw tree:put under system/capability/grants/ -> 200 (got {cp2})", cp2.1 == 200, true),
    (s!"C raw tree:put under system/capability/revocations/ -> 200 (got {cp3})", cp3.1 == 200, true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- Landed 0.8.3.26 §6.2 / §4.4 / §6.8 (`r15Cases`, 2026-10-13; output/scratch/rev15-m1-brief.md).
--   R1  a policy entry that is expired, or whose `parent` is expired or revoked, still
--       matches and grants nothing; it suppresses `default` (§6.2 `configure (0.8.3.26)`).
--   R2  a handler grant whose `parent` fails is a missing grant: 403 permission_denied (§6.8).
--   R3  `unregister` at a path holding no `system/handler` -> 404 not_registered (§6.2).
--   R4  a mint at a caller's request whose `expires_at` would not be later than its
--       `created_at` -> 403 capability_expired, nothing written (§6.2 rule 2).
--   R5  `delegate`: grants a subset (⊆) of the parent's — equal is admitted (§6.2).
--   R6  a token the peer persisted is never a source of a caller's presented capability.
--   R7  `parent` is not a §5.5 chain link: no linkage is checked across it (§6.2 rule 3).
-- ════════════════════════════════════════════════════════════════════════════════

/-- A grant on `system/tree` get under `app/*` — what R1's wide `default` adds beyond echo. -/
def r15X : Value := gV ["system/tree"] ["app/*"] ["get"]

/-- `k` asks `system/capability:request` for `gs`, presenting a wide token the peer granted it. -/
def r15Req (peer : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (gs : List Value) : IO (Nat × String) := do
  let (tok, sgn) ← EntityCore.Peer.mintToken peer k.identityHash none [r56WideG]
  let exec := tExec "r15q" (localAbs peer "system/capability") "request"
    (make "system/capability/request" (.map [(.text "grants", .array gs)])) k.identityHash (some tok.hash)
  pure (m11Ans (← r56Run peer k exec (r4Pairs [tok, sgn, peer.identity.peerEntity])))

/-- hello + authenticate as `k`, then echo under the handshake token: (authenticate status, echo answer). -/
def r15HsEcho (peer : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) : IO (Nat × (Nat × String)) := do
  let (h, _, t) ← m11Hs peer k
  match t with
  | some tok => pure (h, ← r56Use peer k tok [EntityCore.Identity.signEntity peer.identity tok, peer.identity.peerEntity]
                              "system/validate/echo" "echo")
  | none => pure (h, (0, "no token"))

def r15R1 : IO (List (String × Bool × Bool)) := do
  let pc ← rdPeer
  -- A `default` wider than the per-peer entries: echo AND tree:get app/*.
  EntityCore.Store.bind pc.store (localAbs pc "system/capability/policy/default") (m11Entry "default" [r56EchoG, r15X])
  let cfgG := [gV ["system/capability"] ["*"] ["configure"], r56EchoG]
  let kN := r56Key 150   -- no entry: `default` applies
  let kL := r56Key 151   -- a live entry [echo]
  let kR := r56Key 152   -- an entry whose parent (the configuring token) is revoked
  let kE := r56Key 153   -- an entry whose own expires_at has passed
  let kP := r56Key 154   -- an entry whose parent has expired
  -- distinct created_at: two tokens minted in the same millisecond would be one content hash
  let nowR := (← EntityCore.Net.nowMs ()).toNat
  let tL ← r14Tok pc clientSelf cfgG none (some nowR)
  let tR ← r14Tok pc clientSelf cfgG none (some (nowR - 7))
  let cL ← r14Configure pc tL (hex kL.identityHash) [r56EchoG]
  let cR ← r14Configure pc tR (hex kR.identityHash) [r56EchoG]
  r14Revoke pc tR.1
  EntityCore.Store.bind pc.store (localAbs pc ("system/capability/policy/" ++ hex kE.identityHash))
    (make "system/capability/policy-entry" (.map
      [(.text "peer_pattern", .text (hex kE.identityHash)), (.text "grants", .array [r56EchoG]), (.text "expires_at", u 1000)]))
  let deadParent := r56Tok pc.identity.identityHash clientSelf.identityHash cfgG [("created_at", u 1), ("expires_at", u 1000)]
  EntityCore.Store.putEntity pc.store deadParent
  EntityCore.Store.bind pc.store (localAbs pc ("system/capability/policy/" ++ hex kP.identityHash))
    (make "system/capability/policy-entry" (.map
      [(.text "peer_pattern", .text (hex kP.identityHash)), (.text "grants", .array [r56EchoG]),
       (.text "minted_under", .bytes deadParent.hash)]))
  let nX ← r15Req pc kN [r15X]
  let lE ← r15Req pc kL [r56EchoG]
  let lX ← r15Req pc kL [r15X]
  let rE ← r15Req pc kR [r56EchoG]
  let rX ← r15Req pc kR [r15X]
  let eX ← r15Req pc kE [r15X]
  let eE ← r15Req pc kE [r56EchoG]
  let pX ← r15Req pc kP [r15X]
  let (hL, hLe) ← r15HsEcho pc kL
  let (hR, hRe) ← r15HsEcho pc kR
  let (hE, hEe) ← r15HsEcho pc kE
  let (hP, hPe) ← r15HsEcho pc kP
  pure [
    (s!"R1 antecedent: configure the restricting entries under live tokens -> 200 (got {cL} / {cR})",
      r4Is cL 200 "" && r4Is cR 200 "", true),
    (s!"R1 control: a peer with no entry gets the wide default: request tree:get app/* -> 200 (got {nX})", nX.1 == 200, true),
    (s!"R1 admit twin: a LIVE entry mints within it: request echo -> 200 (got {lE})", lE.1 == 200, true),
    (s!"R1 ... and suppresses default: request tree:get app/* -> 403 scope_exceeds_authority (got {lX})",
      r4Is lX 403 "scope_exceeds_authority", true),
    (s!"R1 admit twin: the handshake under the live entry grants echo -> 200 (got {hL} / {hLe})", hL == 200 && hLe.1 == 200, true),
    (s!"R1 parent REVOKED: request echo mints nothing from the entry -> 403 scope_exceeds_authority (got {rE})",
      r4Is rE 403 "scope_exceeds_authority", true),
    (s!"R1 parent REVOKED: ... and nothing from default: request tree:get app/* -> 403 scope_exceeds_authority (got {rX})",
      r4Is rX 403 "scope_exceeds_authority", true),
    (s!"R1 parent REVOKED: the handshake grants nothing from default: echo 403 capability_denied (got {hR} / {hRe})",
      hR == 200 && r4Is hRe 403 "capability_denied", true),
    (s!"R1 entry EXPIRED: request echo -> 403 scope_exceeds_authority (got {eE})", r4Is eE 403 "scope_exceeds_authority", true),
    (s!"R1 entry EXPIRED: request tree:get app/* (default's) -> 403 scope_exceeds_authority (got {eX})",
      r4Is eX 403 "scope_exceeds_authority", true),
    (s!"R1 entry EXPIRED: the handshake grants nothing from default: echo 403 capability_denied (got {hE} / {hEe})",
      hE == 200 && r4Is hEe 403 "capability_denied", true),
    (s!"R1 parent EXPIRED: request tree:get app/* (default's) -> 403 scope_exceeds_authority (got {pX})",
      r4Is pX 403 "scope_exceeds_authority", true),
    (s!"R1 parent EXPIRED: the handshake grants nothing from default: echo 403 capability_denied (got {hP} / {hPe})",
      hP == 200 && r4Is hPe 403 "capability_denied", true) ]

def r15R2 : IO (List (String × Bool × Bool)) := do
  let pr ← tCreate (openGrants := false) (conformance := false)
  let regG := [gV ["system/handler"] ["*"] ["register"], r15X]
  let tReg ← r14Tok pr clientSelf regG
  let a ← r14Register pr tReg "app/r15a" (some [r15X])
  let gA ← r14Grant pr "app/r15a"
  let a1 ← r14Call pr "app/r15a"
  r14Revoke pr tReg.1
  let a2 ← r14Call pr "app/r15a"
  -- an unresolvable parent: the peer's own grant re-minted naming a parent nothing holds
  let d ← registerDemo pr "app/r15u"
  let nowhere := (make "test/r15-nowhere" (.map [(.text "n", .uint 1)])).hash
  let (g, s) := EntityCore.Peer.mintTokenAt pr (← EntityCore.Net.nowMs ()) pr.identity.identityHash none none [] (some nowhere)
  EntityCore.Store.bind pr.store (grantPathFor pr.localPeer "app/r15u") g
  EntityCore.Store.bind pr.store (localAbs pr ("system/signature/" ++ hex g.hash)) s
  let u1 ← r14Call pr "app/r15u"
  -- R7: the grant's granter is the local peer, the parent's grantee is the caller — a §5.5
  -- linkage check across `parent` would refuse; dispatch admits (a1 above, 501: no body).
  let linkageWouldFail := match gA with
    | some g => !((bytesField g "granter").any (fun x => (bytesField tReg.1 "grantee").any (baEq x ·)))
    | none => false
  pure [
    (s!"R2 antecedent: register under a token -> 200 (got {a})", r4Is a 200 "", true),
    (s!"R2 admit twin: before the revoke the grant is valid (no body -> 501) (got {a1})", r4Is a1 501 "unsupported_operation", true),
    (s!"R2 revoke the registrant's token -> the handler's next dispatch 403 permission_denied (got {a2})",
      r4Is a2 403 "permission_denied", true),
    (s!"R2 a grant whose parent does not resolve -> 403 permission_denied (got {d} / {u1})", d == 200 && r4Is u1 403 "permission_denied", true),
    ("R7 the handler grant's granter is not its parent's grantee (a §5.5 link check would refuse it)", linkageWouldFail, true),
    (s!"R7 ... and dispatch admits it: no linkage is checked across parent (got {a1})", a1.1 == 501, true) ]

def r15R3 : IO (List (String × Bool × Bool)) := do
  let c ← newS7
  c.revoke c.peer.identity c.l1
  let markerRel := "system/capability/revocations/" ++ hex c.l1.hash
  EntityCore.Store.bind c.peer.store (localAbs c.peer "system/capability/policy/default") (m11Entry "default" [r56EchoG])
  let unreg (pattern : String) : IO (Nat × String) := do
    let (uc, ucs) ← EntityCore.Peer.mintToken c.peer clientSelf.identityHash none EntityCore.Peer.openGrantsScope
    let ex := tExec "r15u" (localAbs c.peer "system/handler") "unregister"
      EntityCore.Wire.emptyParams clientSelf.identityHash (some uc.hash) (some (targetsV ["system/handler/" ++ pattern]))
    pure (m11Ans (← r56Run c.peer clientSelf ex (r4Pairs [uc, ucs, c.peer.identity.peerEntity])))
  let m1 ← unreg markerRel
  let stillRevoked ← EntityCore.Peer.isRevoked c.peer (c.env c.l2) c.l2
  let p1 ← unreg "system/capability/policy/default"
  let nx ← unreg "app/r15-never"
  let rg ← registerDemo c.peer "app/r15-reg"
  let ok ← unreg "app/r15-reg"
  pure [
    (s!"R3 unregister at a revocation marker's path -> 404 not_registered (got {m1})", r4Is m1 404 "not_registered", true),
    ("R3 ... the marker is still bound", (← m11Bound c.peer markerRel), true),
    ("R3 ... and still revokes the chain below it", stillRevoked, true),
    (s!"R3 unregister at a policy entry's path -> 404 not_registered (got {p1})", r4Is p1 404 "not_registered", true),
    ("R3 ... the entry is still bound", (← m11Bound c.peer "system/capability/policy/default"), true),
    (s!"R3 unregister at an empty path -> 404 not_registered (got {nx})", r4Is nx 404 "not_registered", true),
    (s!"R3 admit twin: unregister of a registered handler -> 200 (got {rg} / {ok})", rg == 200 && r4Is ok 200 "", true),
    ("R3 ... and it is unbound", !(← m11Bound c.peer "app/r15-reg"), true) ]

def r15R4 : IO (List (String × Bool × Bool)) := do
  let pe ← rdPeer
  let now := (← EntityCore.Net.nowMs ()).toNat
  let regG := [gV ["system/handler"] ["*"] ["register"], r15X]
  let cfgG := [gV ["system/capability"] ["*"] ["configure"], r56EchoG]
  let kQ := r56Key 160
  let kF := r56Key 161
  -- inside the skew window: still valid by §5.5 (end + S > now), but expires_at <= now
  let tR ← r14Tok pe clientSelf regG (some (now - 1000)) (some (now - 60000))
  let tC ← r14Tok pe clientSelf cfgG (some (now - 1000)) (some (now - 60000))
  let r1 ← r14Register pe tR "app/r15-skew" (some [r15X])
  let g1 ← r14Grant pe "app/r15-skew"
  let c1 ← r14Configure pe tC (hex kQ.identityHash) [r56EchoG]
  let e1 ← r14Entry pe (hex kQ.identityHash)
  let tRf ← r14Tok pe clientSelf regG (some (now + 3600000))
  let tCf ← r14Tok pe clientSelf cfgG (some (now + 3600000))
  let r2 ← r14Register pe tRf "app/r15-fut" (some [r15X])
  let c2 ← r14Configure pe tCf (hex kF.identityHash) [r56EchoG]
  pure [
    (s!"R4 register under a token whose expires_at <= now (inside the skew window) -> 403 capability_expired (got {r1})",
      r4Is r1 403 "capability_expired", true),
    ("R4 ... and no grant is written at the path", g1.isNone, true),
    ("R4 ... nor a handler", !(← m11Bound pe "app/r15-skew"), true),
    (s!"R4 configure under the same kind of token -> 403 capability_expired (got {c1})", r4Is c1 403 "capability_expired", true),
    ("R4 ... and no entry is written", e1.isNone, true),
    (s!"R4 admit twin: register under a token expiring in the future -> 200 (got {r2})", r4Is r2 200 "", true),
    (s!"R4 admit twin: configure under a token expiring in the future -> 200 (got {c2})", r4Is c2 200 "", true) ]

def r15R5R6 : IO (List (String × Bool × Bool)) := do
  let now := (← EntityCore.Net.nowMs ()).toNat
  -- R5: delegate's subset is ⊆
  let pd ← tCreate (openGrants := false) (conformance := false)
  let md := pd.identity
  let wideP := r56Tok md.identityHash md.identityHash [gV ["*"] ["*"] ["*"]] [("created_at", u now)]
  let pg := [gV ["system/tree"] ["app/*"] ["get"]]
  let parentP := r56Tok md.identityHash md.identityHash pg [("created_at", u now)]
  let dlg (child : List Value) : IO (Nat × String) := do
    let exec := tExec "r15d" "system/capability" "delegate"
      (make "system/capability/delegate-request" (.map [(.text "parent", .bytes parentP.hash), (.text "grants", .array child)]))
      md.identityHash none
    pure (outcomeAnswer (← EntityCore.Peer.capabilityHandler pd exec (some wideP) (r4Pairs [parentP])))
  let dEq ← dlg pg
  let dW ← dlg [gV ["system/tree"] ["*"] ["get"]]
  -- R6: a token register persisted is never a source of a caller's presented capability
  let pr ← tCreate (openGrants := false) (conformance := false)
  let regG := [gV ["system/handler"] ["*"] ["register"], r15X]
  let tT ← r14Tok pr clientSelf regG
  let a ← r14Register pr tT "app/r15-p1" (some [r15X])
  let persisted := (← EntityCore.Store.getByHash pr.store tT.1.hash).isSome
  let byHash (carry : Bool) (pattern : String) : IO (Nat × String) := do
    let exec := tExec "r15p" (localAbs pr "system/handler") "register" (m11RegReq pattern (some [r15X]))
      clientSelf.identityHash (some tT.1.hash) (some (targetsV ["system/handler/" ++ pattern]))
    let inc := (if carry then [tT.1] else []) ++ [tT.2, pr.identity.peerEntity]
    pure (m11Ans (← r56Run pr clientSelf exec (r4Pairs inc)))
  let b1 ← byHash false "app/r15-p2"
  let b2 ← byHash true "app/r15-p3"
  pure [
    (s!"R5 delegate a child EQUAL to its parent link -> 200 (got {dEq})", dEq.1 == 200, true),
    (s!"R5 delegate a child WIDER than its parent link -> 403 scope_exceeds_authority (got {dW})",
      r4Is dW 403 "scope_exceeds_authority", true),
    (s!"R6 antecedent: register under T -> 200 and T is persisted (got {a})", r4Is a 200 "" && persisted, true),
    (s!"R6 a request presenting T by hash WITHOUT carrying it -> 403 capability_denied (got {b1})",
      r4Is b1 403 "capability_denied", true),
    (s!"R6 admit twin: the same request carrying T -> 200 (got {b2})", r4Is b2 200 "", true) ]

def r15Cases : IO (List (String × Bool × Bool)) := do
  pure ((← r15R1) ++ (← r15R2) ++ (← r15R3) ++ (← r15R4) ++ (← r15R5R6))

-- ════════════════════════════════════════════════════════════════════════════════
-- THE ENCRYPTED SESSION — core 0.8.3.26 §4 (S0–S6 of the M1 session round). Every row
-- below is the gate for its rule; no oracle check reaches most of them.
-- ════════════════════════════════════════════════════════════════════════════════

-- ── S0: an empty own grant serves nothing (§6.2, §6.8) ─────────────────────────
-- A handler that declares nothing gets an empty grant, and a handler with no `max_scope`
-- is bounded by its own grant: its serve bound is EMPTY, never absent and never "no
-- ceiling". A caller whose token covers the target directs it nowhere. PLANT S0a:
-- `serveBound` answers `none` for an empty `grants` array, and `callerPathAllowed` reads
-- `none` as no ceiling → "S0".
def s0Cases : IO (List (String × Bool × Bool)) := do
  let f0 ← newRA ["get"] ["app/a/*"]
  -- the caller's token covers the HANDLER as well as the target, so only the bound decides
  let f : RaFix := { f0 with cap := tokenWith [gV ["*"] ["app/a/*"] ["get"]] }
  let st ← registerDemo f.peer "app/s0-nothing"
  let bound ← EntityCore.Peer.serveBound f.peer "app/s0-nothing"
  let exec := make "system/protocol/execute"
    (.map [(.text "operation", .text "get"), (.text "uri", .text "system/tree"), (.text "resource", targetsV ["app/a/x"])])
  let viaNothing ← EntityCore.Peer.treeHandler f.peer { exec, callerCap := some f.cap, pattern := "app/s0-nothing" }
  let viaTree ← EntityCore.Peer.treeHandler f.peer { exec, callerCap := some f.cap, pattern := "system/tree" }
  let allowed ← EntityCore.Peer.callerPathAllowed f.peer { exec, callerCap := some f.cap, pattern := "app/s0-nothing" }
    "get" (localAbs f.peer "app/a/x")
  pure [
    ("S0 antecedent: a handler registered declaring nothing -> 200, its serve bound is the EMPTY list",
      st == 200 && (match bound with | some [] => true | _ => false), true),
    ("S0 antecedent: the covering caller through the tree's own bound -> 200", viaTree.status == 200, true),
    ("S0: check_caller_path under the empty bound, caller covers the target -> refused", allowed, false),
    ("S0: a handler that declares nothing, directed by a covering caller -> 403 capability_denied",
      outcomeAnswer viaNothing == (403, "capability_denied"), true) ]

-- ── S1: the session layer (§4.0) ───────────────────────────────────────────────

@[extern "ec_lean_session_new_seeded"]
opaque sessionNewSeeded (role : UInt32) (prologue x dz m : @& ByteArray) : IO (Option EntityCore.Session.Session)
@[extern "ec_lean_session_split_keys"]
opaque sessionSplitKeys (s : @& EntityCore.Session.Session) : IO ByteArray
@[extern "ec_lean_session_seeds_available"]
opaque sessionSeedsAvailable (u : Unit) : Bool

def hexVal (c : Char) : Nat :=
  if c ≥ '0' && c ≤ '9' then c.toNat - 48
  else if c ≥ 'a' && c ≤ 'f' then c.toNat - 87
  else if c ≥ 'A' && c ≤ 'F' then c.toNat - 55 else 0

def unhex (s : String) : ByteArray := Id.run do
  let cs := s.toList.toArray
  let mut out := ByteArray.empty
  for i in [0:cs.size / 2] do
    out := out.push (UInt8.ofNat (hexVal cs[2 * i]! * 16 + hexVal cs[2 * i + 1]!))
  return out

/-- The session known-answer corpus (`session-vectors.json`), from this peer's dir. -/
def kvPath : System.FilePath := "../shared/test-vectors/session/session-vectors.json"

def jstr (j : Lean.Json) (path : List String) : String :=
  let rec go (j : Lean.Json) : List String → Option Lean.Json
    | [] => some j
    | k :: ks => (j.getObjVal? k).toOption.bind (go · ks)
  match go j path with
  | some (.str s) => s
  | _ => ""

/-- Replay one handshake from BOTH roles under `prologue`, comparing every field the
corpus pins for it. Answers (field, matched) pairs. -/
def kvHandshake (j : Lean.Json) (sect : String) : IO (List (String × Bool)) := do
  let inp (k : String) := unhex (jstr j ["inputs", k])
  let want (k : String) := unhex (jstr j [sect, k])
  let P := want "prologue"
  let some ini ← sessionNewSeeded 1 P (inp "initiator_x25519_private") (inp "initiator_mlkem768_seed_d_z")
                   (ByteArray.mk (Array.replicate 32 0)) | return [(s!"{sect} seeded initiator", false)]
  let some rsp ← sessionNewSeeded 2 P (inp "responder_x25519_private") (ByteArray.mk (Array.replicate 64 0))
                   (inp "responder_encaps_m") | return [(s!"{sect} seeded responder", false)]
  let m1 ← EntityCore.Session.writeHandshake ini
  let r1 ← EntityCore.Session.readHandshake rsp m1
  let m2 ← EntityCore.Session.writeHandshake rsp
  let r2 ← EntityCore.Session.readHandshake ini m2
  let hI ← EntityCore.Session.handshakeHash ini
  let hR ← EntityCore.Session.handshakeHash rsp
  let kI ← sessionSplitKeys ini
  let kR ← sessionSplitKeys rsp
  -- `h` after M1 is not exposed by the linked library (its `ec_session_handshake_hash`
  -- answers only once established), so it is computed HERE from the wire bytes — Noise
  -- rev 34's MixHash transcript: h = HASH(protocol name) (44 > 32 bytes), MixHash(P),
  -- `e` MixHash(e.pub), `e1` EncryptAndHash(ek) with no key = MixHash(ek), the empty
  -- payload MixHash(""). Continued over M2 (`e`; `ee` moves only ck; `ekem1`
  -- EncryptAndHash(ct) = MixHash of its ciphertext; the empty payload MixHash of its
  -- tag) it must land on the library's final `h`.
  let H := EntityCore.Crypto.sha256
  let h0 := H EntityCore.Session.suiteName.toUTF8
  let hm1 := H (H (H (H (h0 ++ P) ++ m1.extract 0 32) ++ m1.extract 32 1216) ++ ByteArray.empty)
  let hm2 := H (H (H (hm1 ++ m2.extract 0 32) ++ m2.extract 32 1136) ++ m2.extract 1136 1152)
  let eq (a b : ByteArray) := baEq a b && a.size > 0
  pure [ (s!"{sect}.M1 (initiator writes)", eq m1 (want "m1")),
         (s!"{sect}.M1 read by the responder", r1 == 0),
         (s!"{sect}.h_after_m1 (this peer's MixHash transcript over P ‖ M1)", eq hm1 (want "h_after_m1")),
         (s!"{sect}.M2 (responder writes)", eq m2 (want "m2")),
         (s!"{sect}.h (initiator, M2 read)", r2 == 0 && eq hI (want "h")),
         (s!"{sect}.h (responder)", eq hR (want "h")),
         (s!"{sect}.h (this peer's transcript continued over M2)", eq hm2 (want "h")),
         (s!"{sect}.k1 (initiator)", eq (kI.extract 0 32) (want "k1")),
         (s!"{sect}.k1 (responder)", eq (kR.extract 0 32) (want "k1")),
         (s!"{sect}.k2 (initiator)", eq (kI.extract 32 64) (want "k2")),
         (s!"{sect}.k2 (responder)", eq (kR.extract 32 64) (want "k2")) ]

/-- The seven transport rows, sealed by their sender and opened by their receiver, both
from the seeded main handshake. -/
def kvTransport (j : Lean.Json) : IO (List (String × Bool)) := do
  let inp (k : String) := unhex (jstr j ["inputs", k])
  let P := unhex (jstr j ["handshake", "prologue"])
  let some ini ← sessionNewSeeded 1 P (inp "initiator_x25519_private") (inp "initiator_mlkem768_seed_d_z")
                   (ByteArray.mk (Array.replicate 32 0)) | return [("transport: seeded initiator", false)]
  let some rsp ← sessionNewSeeded 2 P (inp "responder_x25519_private") (ByteArray.mk (Array.replicate 64 0))
                   (inp "responder_encaps_m") | return [("transport: seeded responder", false)]
  let m1 ← EntityCore.Session.writeHandshake ini
  let _ ← EntityCore.Session.readHandshake rsp m1
  let m2 ← EntityCore.Session.writeHandshake rsp
  let _ ← EntityCore.Session.readHandshake ini m2
  let rows := match j.getObjValAs? (Array Lean.Json) "transport" with
    | .ok a => a.toList
    | .error _ => []
  let mut out : List (String × Bool) := []
  let mut i := 0
  for r in rows do
    let dir := match r.getObjValAs? String "dir" with | .ok d => d | .error _ => ""
    let ty : UInt8 := match r.getObjValAs? Nat "type" with | .ok n => UInt8.ofNat n | .error _ => 0
    let body := unhex (match r.getObjValAs? String "body" with | .ok b => b | .error _ => "")
    let t := unhex (match r.getObjValAs? String "t" with | .ok b => b | .error _ => "")
    let (snd, rcv) := if dir == "i2r" then (ini, rsp) else (rsp, ini)
    let sealed ← EntityCore.Session.sealMsg snd ty body
    let opened ← EntityCore.Session.openMsg rcv (t.extract 2 t.size)
    out := out ++ [ (s!"transport[{i}] {dir} type {ty}: sealed == t", baEq sealed t && t.size > 0),
                    (s!"transport[{i}] {dir}: opened == type ‖ body", baEq opened ((ByteArray.mk #[ty]) ++ body)) ]
    i := i + 1
  pure out

def kvCases : IO (List (String × Bool × Bool)) := do
  let txt ← (IO.FS.readFile kvPath).toBaseIO
  let some j := (match txt with | .ok t => (Lean.Json.parse t).toOption | .error _ => none)
    | return [("S1 KAT: session-vectors.json read and parsed", false, true)]
  if !sessionSeedsAvailable () then
    return [("S1 KAT: the linked codec exports the TEST-ONLY seeded constructor (run with the test-seeds build, build-seeded-codec.sh)", false, true)]
  let offer := EntityCore.Session.offerEncode [EntityCore.Session.suiteName]
  let pro := (offer.map (EntityCore.Session.prologue ·)).getD ByteArray.empty
  let inputs := [ ("inputs.offer == offerEncode [suite]", (offer.map (baEq · (unhex (jstr j ["inputs", "offer"])))).getD false),
                  ("handshake.prologue == \"entity-core-session/1\" ‖ offer", baEq pro (unhex (jstr j ["handshake", "prologue"]))),
                  ("retry_k1.prologue == P ‖ 0x01",
                    (offer.map (fun o => baEq (EntityCore.Session.prologue o (some 1)) (unhex (jstr j ["retry_k1", "prologue"])))).getD false),
                  ("inputs.suite is the registered suite", jstr j ["inputs", "suite"] == EntityCore.Session.suiteName) ]
  let hs ← kvHandshake j "handshake"
  let rt ← kvHandshake j "retry_k1"
  let tr ← kvTransport j
  let all := inputs ++ hs ++ rt ++ tr
  let matched := (all.filter (·.2)).length
  IO.println s!"KAT | session-vectors.json | {matched} / {all.length} fields matched"
  pure (all.map (fun (n, ok) => (s!"S1 KAT {n}", ok, true)))

/-- One raw TCP connection to a peer served by the real `serveConnection`. -/
def rawConn (peer : EntityCore.Peer.Peer) : IO UInt32 := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection peer s) .dedicated
  EntityCore.Net.tcpConnect port

/-- Send `bytes` raw, end our sending half, and read everything the peer sends until it
closes (bounded): the bytes it answered with. -/
def rawExchange (peer : EntityCore.Peer.Peer) (bytes : ByteArray) (halfClose : Bool := true) : IO (Option ByteArray) := do
  let fd ← rawConn peer
  EntityCore.Net.tcpSendRaw fd bytes
  if halfClose then EntityCore.Net.tcpShutdown fd 1
  let r ← within 4000 (do
    let mut got := ByteArray.empty
    repeat
      let b ← EntityCore.Net.tcpRecvExact fd 1
      if b.size == 0 then break
      got := got ++ b
    pure got)
  EntityCore.Net.tcpClose fd
  pure r

def offerOf (names : List String) : ByteArray := (EntityCore.Session.offerEncode names).getD ByteArray.empty

/-- The peer closed having sent exactly `want` (empty: no byte at all). -/
def answered (o : Option ByteArray) (want : List UInt8) : Bool :=
  match o with | some b => b.data.toList == want | none => false

def s1Cases : IO (List (String × Bool × Bool)) := do
  let suite := EntityCore.Session.suiteName
  let isMal (r : EntityCore.Session.OfferParse) := match r with | .malformed => true | _ => false
  let isTr (r : EntityCore.Session.OfferParse) := match r with | .truncated => true | _ => false
  let good := offerOf [suite]
  let two := offerOf ["Bogus_suite", suite]
  let withName (n : List UInt8) : ByteArray := (EntityCore.Session.offerMagic.push 1 |>.push (UInt8.ofNat n.length)) ++ ByteArray.mk n.toArray
  let pure_ : List (String × Bool × Bool) := [
    ("S1 offer: encode of the one suite is \"ECS\" 01 01 2c ‖ name", good.size == 4 + 1 + 1 + 44, true),
    ("S1 offer: a two-name offer parses to its two names, consuming it all",
      (match EntityCore.Session.offerParse two with | .ok ns c => ns.length == 2 && c == two.size | _ => false), true),
    ("S1 offer: wrong prefix -> malformed", isMal (EntityCore.Session.offerParse ("ECT".toUTF8 ++ good.extract 3 good.size)), true),
    ("S1 offer: version byte 02 -> malformed", isMal (EntityCore.Session.offerParse (("ECS".toUTF8.push 2) ++ good.extract 4 good.size)), true),
    ("S1 offer: n = 0 -> malformed", isMal (EntityCore.Session.offerParse (EntityCore.Session.offerMagic.push 0)), true),
    ("S1 offer: n = 17 -> malformed", isMal (EntityCore.Session.offerParse (EntityCore.Session.offerMagic.push 17)), true),
    ("S1 offer: a name of length 0 -> malformed", isMal (EntityCore.Session.offerParse ((EntityCore.Session.offerMagic.push 1).push 0)), true),
    ("S1 offer: a name of length 65 -> malformed", isMal (EntityCore.Session.offerParse (withName (List.replicate 65 0x41))), true),
    ("S1 offer: a name of length 64 parses", (match EntityCore.Session.offerParse (withName (List.replicate 64 0x41)) with | .ok _ _ => true | _ => false), true),
    ("S1 offer: a name byte 0x20 (space) -> malformed", isMal (EntityCore.Session.offerParse (withName [0x41, 0x20, 0x42])), true),
    ("S1 offer: a name byte 0x7F -> malformed", isMal (EntityCore.Session.offerParse (withName [0x41, 0x7F])), true),
    ("S1 offer: a duplicate name -> malformed", isMal (EntityCore.Session.offerParse ((EntityCore.Session.offerMagic.push 2) ++ (good.extract 5 good.size) ++ (good.extract 5 good.size))), true),
    ("S1 offer: a truncated offer -> truncated (closed with no byte)", isTr (EntityCore.Session.offerParse (good.extract 0 20)), true),
    ("S1 offer: encode refuses a duplicate, an empty name, 17 names",
      (EntityCore.Session.offerEncode [suite, suite]).isNone && (EntityCore.Session.offerEncode [""]).isNone
        && (EntityCore.Session.offerEncode ((List.range 17).map (s!"S{·}"))).isNone, true),
    ("S1 responder choice: the first offered suite it supports (offer[0])", EntityCore.Session.responderChoice [suite.toUTF8] == some 0, true),
    ("S1 responder choice: unsupported offer[0], ours at 1 -> retry k = 1",
      EntityCore.Session.responderChoice ["Bogus_suite".toUTF8, suite.toUTF8] == some 1, true),
    ("S1 responder choice: nothing supported -> 0xFF", EntityCore.Session.responderChoice ["Bogus_suite".toUTF8] == none, true),
    ("S1 initiator: 0x00 continues", EntityCore.Session.initiatorOnFirstByte [suite] false 0 == .continue_, true),
    ("S1 initiator: a k it did not offer (k = 1, one-suite offer) -> abort",
      EntityCore.Session.initiatorOnFirstByte [suite] false 1 == .abort, true),
    ("S1 initiator: k offered and supported -> retry", EntityCore.Session.initiatorOnFirstByte ["Bogus_suite", suite] false 1 == .retry 1, true),
    ("S1 initiator: k offered and NOT supported -> abort", EntityCore.Session.initiatorOnFirstByte [suite, "Bogus_suite"] false 1 == .abort, true),
    ("S1 initiator: a second retry -> abort", EntityCore.Session.initiatorOnFirstByte ["Bogus_suite", suite] true 1 == .abort, true),
    ("S1 initiator: 0xFF -> abort", EntityCore.Session.initiatorOnFirstByte [suite] false 0xFF == .abort, true),
    ("S1 initiator: any other byte (0x10) -> abort", EntityCore.Session.initiatorOnFirstByte [suite] false 0x10 == .abort, true),
    ("S1 nonce: DATA at 2^64 - 2 is refused, CLOSE there is allowed",
      !EntityCore.Session.nonceAllows 0xFFFFFFFFFFFFFFFE false && EntityCore.Session.nonceAllows 0xFFFFFFFFFFFFFFFE true, true),
    ("S1 nonce: nothing is sealed at 2^64 - 1",
      !EntityCore.Session.nonceAllows 0xFFFFFFFFFFFFFFFF false && !EntityCore.Session.nonceAllows 0xFFFFFFFFFFFFFFFF true, true),
    ("S1 nonce: nonce 0 is allowed", EntityCore.Session.nonceAllows 0 false, true) ]
  -- lengths and fresh ephemerals
  let P := EntityCore.Session.prologue good
  let some i1 ← EntityCore.Session.sessionNew 1 P | return pure_ ++ [("S1 sessionNew", false, true)]
  let some i2 ← EntityCore.Session.sessionNew 1 P | return pure_ ++ [("S1 sessionNew", false, true)]
  let some r1 ← EntityCore.Session.sessionNew 2 P | return pure_ ++ [("S1 sessionNew", false, true)]
  let m1a ← EntityCore.Session.writeHandshake i1
  let m1b ← EntityCore.Session.writeHandshake i2
  let rr ← EntityCore.Session.readHandshake r1 m1a
  let m2 ← EntityCore.Session.writeHandshake r1
  let shortM1 ← do
    let some r2 ← EntityCore.Session.sessionNew 2 P | pure 0
    EntityCore.Session.readHandshake r2 (m1a.extract 0 1215)
  -- a tampered M2 at the initiator: its AEAD tags fail and it aborts
  let some i3 ← EntityCore.Session.sessionNew 1 P | return pure_
  let some r3 ← EntityCore.Session.sessionNew 2 P | return pure_
  let m13 ← EntityCore.Session.writeHandshake i3
  let _ ← EntityCore.Session.readHandshake r3 m13
  let m23 ← EntityCore.Session.writeHandshake r3
  let tampered := m23.set! 100 (m23[100]! ^^^ 0x01)
  let rt ← EntityCore.Session.readHandshake i3 tampered
  -- a prologue that differs (an altered offer) makes M2's tag fail at the initiator
  let some i4 ← EntityCore.Session.sessionNew 1 P | return pure_
  let some r4 ← EntityCore.Session.sessionNew 2 (EntityCore.Session.prologue two) | return pure_
  let m14 ← EntityCore.Session.writeHandshake i4
  let _ ← EntityCore.Session.readHandshake r4 m14
  let m24 ← EntityCore.Session.writeHandshake r4
  let rp ← EntityCore.Session.readHandshake i4 m24
  let lens := [
    ("S1 lengths: M1 is exactly 1,216 bytes", m1a.size == 1216, true),
    ("S1 lengths: M2 is exactly 1,152 bytes", rr == 0 && m2.size == 1152, true),
    ("S1 lengths: an M1 of 1,215 bytes is refused", shortM1 != 0, true),
    ("S1 ephemerals: two handshakes under one prologue send different M1s (fresh, never reused)",
      !baEq m1a m1b, true),
    ("S1 the initiator processes all of M2: a flipped byte aborts", rt != 0, true),
    ("S1 an altered offer (prologue) fails M2's tag at the initiator", rp != 0, true) ]
  -- flights over a socket against the REAL responder (serveConnection)
  let peer ← tCreate (openGrants := false) (conformance := false)
  let notThis ← rawExchange peer ("GET / HTTP/1.1\r\n".toUTF8)
  let n0 ← rawExchange peer (EntityCore.Session.offerMagic.push 0)
  let dup ← rawExchange peer ((EntityCore.Session.offerMagic.push 2) ++ (good.extract 5 good.size) ++ (good.extract 5 good.size))
  let trunc ← rawExchange peer (good.extract 0 20)
  let wrongLen ← rawExchange peer ((good ++ EntityCore.Session.be16 1215) ++ m1a.extract 0 1215)
  let noneSup ← rawExchange peer ((offerOf ["Bogus_suite"] ++ EntityCore.Session.be16 1216) ++ m1a)
  -- the retry: an offer whose offer[0] this peer does not support; the initiator retries
  -- under offer[1] with fresh ephemerals and the session establishes.
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection peer s) .dedicated
  let fd ← EntityCore.Net.tcpConnect port
  let retried ← within 4000 (EntityCore.Session.initiatorHandshake fd ["Bogus_suite", suite])
  let retryFirst ← match retried with
    | some (some s) => do
      let sio ← SessionIO.new fd s (← IO.mkRef 0)
      match ← within 3000 (cRead sio) with
      | some (some e) => pure (e.root.typ == "system/protocol/connect/hello")
      | _ => pure false
    | _ => pure false
  EntityCore.Net.tcpClose fd
  let sockets := [
    ("S1 flight 1: a stream that is not this protocol -> closed with no byte", answered notThis [], true),
    ("S1 flight 1: n = 0 -> closed with no byte", answered n0 [], true),
    ("S1 flight 1: a duplicate name -> closed with no byte", answered dup [], true),
    ("S1 flight 1: a truncated offer -> closed with no byte", answered trunc [], true),
    ("S1 flight 1: an M1 of the wrong length under a supported offer[0] -> closed with no byte",
      answered wrongLen [], true),
    ("S1 flight 2: no offered suite supported -> 0xFF, then close", answered noneSup [0xFF], true),
    ("S1 flight 2: unsupported offer[0] -> retry k, the initiator retries with fresh ephemerals, the first frame arrives",
      retryFirst, true) ]
  pure (pure_ ++ lens ++ sockets)

/-- A frame stream is the content of DATA; a CLOSE not on a frame boundary, a message of a
bad length, or one that does not open ends the session with no byte (§4.0). -/
def s1Transport : IO (List (String × Bool × Bool)) := do
  -- (1) the frame stream across messages, and an empty DATA is well-formed
  let (s, c) ← loopPair
  let env := mkReq "t-1"
  let payload := EntityCore.Wire.payloadOfEnvelope env
  let frame := EntityCore.Net.be32 payload.size ++ payload
  cRaw c ByteArray.empty
  cRaw c (frame.extract 0 3)
  cRaw c (frame.extract 3 frame.size)
  let got ← within 3000 (EntityCore.Session.readFrame s)
  let streamOk := match got with | some (.payload p) => baEq p payload | _ => false
  -- (2) a large frame is split over DATA messages of at most 65,518 body bytes
  let big := make "primitive/any" (.map [(.text "b", .bytes (ByteArray.mk (Array.replicate 200000 7)))])
  cWrite c { root := big, included := [] }
  let gotBig ← within 5000 (EntityCore.Session.readFrame s)
  let bigOk := match gotBig with | some (.payload p) => p.size > 200000 | _ => false
  -- (3) concurrent writers: encrypt-and-write is one step under one lock (§6.11 (a′))
  let tasks ← (List.range 40).mapM (fun i => IO.asTask (cWrite c (mkReq s!"cc-{i}")))
  for t in tasks do let _ ← IO.wait t
  let mut ccOk := 0
  for _ in [0:40] do
    match ← within 3000 (EntityCore.Session.readFrame s) with
    | some (.payload p) => if (EntityCore.Wire.envelopeOfPayload p).isSome then ccOk := ccOk + 1
    | _ => pure ()
  -- (4) CLOSE on a frame boundary is a clean close; then nothing more is sent by us
  EntityCore.Session.sendClose c
  let closedAt ← within 3000 (EntityCore.Session.readFrame s)
  let afterClose ← EntityCore.Session.sendFrame c env
  cClose c; cClose s
  -- (5) CLOSE inside a frame -> failed (no byte)
  let (s2, c2) ← loopPair
  cRaw c2 (frame.extract 0 10)
  EntityCore.Session.sendClose c2
  let mid ← within 3000 (EntityCore.Session.readFrame s2)
  cClose c2; cClose s2
  -- (6) a length below 17, and (7) a flipped ciphertext byte -> failed
  let (s3, c3) ← loopPair
  EntityCore.Net.tcpSendRaw c3.fd (EntityCore.Session.be16 16 ++ ByteArray.mk (Array.replicate 16 0))
  let short ← within 3000 (EntityCore.Session.readFrame s3)
  cClose c3; cClose s3
  let (s4, c4) ← loopPair
  let sealed ← (match c4.chan with | .ecs ss => EntityCore.Session.sealMsg ss 1 frame | _ => pure ByteArray.empty)
  EntityCore.Net.tcpSendRaw c4.fd (sealed.set! 5 (sealed[5]! ^^^ 0x40))
  let flipped ← within 3000 (EntityCore.Session.readFrame s4)
  cClose c4; cClose s4
  -- (8) the transport ends without CLOSE on a boundary: truncated
  let (s5, c5) ← loopPair
  cClose c5
  let trunc ← within 3000 (EntityCore.Session.readFrame s5)
  cClose s5
  -- (9) the per-direction nonce: both counters move independently
  let (s6, c6) ← loopPair
  cWrite c6 env
  cWrite c6 env
  cWrite s6 env
  let nC ← (match c6.chan with | .ecs ss => EntityCore.Session.counter ss 1 | _ => pure 0)
  let nS ← (match s6.chan with | .ecs ss => EntityCore.Session.counter ss 1 | _ => pure 0)
  cClose c6; cClose s6
  let isF (o : Option EntityCore.Session.FrameRead) := match o with | some .failed => true | _ => false
  pure [
    ("S1 transport: a frame split across DATA messages, behind an empty DATA, reassembles", streamOk, true),
    ("S1 transport: a 200 KB frame crosses as several DATA messages", bigOk, true),
    ("S1 transport: 40 concurrent writers -> 40 intact frames (one lock, nonce order)", ccOk == 40, true),
    ("S1 transport: CLOSE on a frame boundary is the other end's close",
      (match closedAt with | some .closed => true | _ => false), true),
    ("S1 transport: after our CLOSE nothing more is sent", afterClose, false),
    ("S1 transport: CLOSE inside a frame ends the session (no byte)", isF mid, true),
    ("S1 transport: a ciphertext length below 17 ends the session", isF short, true),
    ("S1 transport: a message that does not open ends the session", isF flipped, true),
    ("S1 transport: the stream ending on a boundary without CLOSE is truncated",
      (match trunc with | some .eof => true | _ => false), true),
    ("S1 transport: the nonce is per direction (2 sent one way, 1 the other)", nC == 2 && nS == 1, true) ]

/-- A malformed message on an ESTABLISHED session of the real peer ends it with no byte. -/
def s1Wire : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let c ← estSession peer
  EntityCore.Net.tcpSendRaw c.fd (EntityCore.Session.be16 20 ++ ByteArray.mk (Array.replicate 20 0x33))
  let ended ← endWithin c 3000
  cClose c
  pure [("S1 wire: a message that does not open, on an established session -> the peer ends it, no byte",
          ended == "eof", true)]

-- ── S2: the connect exchange (§4.1, §4.2, §4.4–§4.7) ────────────────────────────

def frameAnswer (e : Option Envelope) : Nat × String :=
  match e with
  | some env => (((uintField env.root "status").getD 0).toNat,
                 ((field env.root "result").bind ofCbor |>.bind (fun r => textField r "code")).getD "")
  | none => (0, "NO FRAME")

/-- A signed, covered `echo` at the local peer from `k`, holding a token the peer minted
— as an envelope (the frame a session client sends). -/
def echoEnv (peer : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self := clientSelf) (rid : String := "e-1") : Envelope :=
  let (cap, capSig) := EntityCore.Peer.mintTokenAt peer 1 k.identityHash none none EntityCore.Peer.openGrantsScope
  let exec := tExec rid (localAbs peer "system/validate/echo") "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) k.identityHash (some cap.hash)
  let execSig := EntityCore.Identity.signEntity k exec
  { root := exec, included := [ (k.identityHash, k.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig), (peer.identity.identityHash, peer.identity.peerEntity) ] }

def s2Cases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  -- (1) the responder's first frame, and the initiator's eight checks on it
  let (c, first?) ← peerSession peer
  let some first := first? | return [("S2 the responder sends its first frame immediately after M2", false, true)]
  let h := c.binding
  let chk (e : Envelope) := EntityCore.Peer.checkResponderFrame e peer.localPeer h
  let proof := (EntityCore.Peer.theSessionProof first).getD default
  let sig := (EntityCore.Peer.findSignatures first proof.hash).head?.getD default
  let swap (old new : Entity) : Envelope :=
    { first with included := first.included.map (fun kv => if baEq kv.1 old.hash then (new.hash, new) else kv) }
  let reproof (role : String) (pid : String) (b : ByteArray) : Envelope :=
    let p := make "system/protocol/connect/session-proof" (.map
      [(.text "role", .text role), (.text "peer_id", .text pid), (.text "binding", .bytes b),
       (.text "channel", .text "ecs"), (.text "declarations", .bytes first.root.hash)])
    let sg := EntityCore.Identity.signEntity peer.identity p
    { first with included := first.included.filter (fun kv => !baEq kv.1 proof.hash && !baEq kv.1 sig.hash)
                              ++ [(p.hash, p), (sg.hash, sg)] }
  -- A hello rebuilt for a row is sent with a proof that covers it (K-2), so each row below
  -- still tests its own §4.7 step, not K-2.
  let rehello (data : Value) : Envelope :=
    let hl := make "system/protocol/connect/hello" data
    let (p, sg) := EntityCore.Peer.sessionProof peer "responder" h hl.hash
    { root := hl, included := first.included.filter (fun kv => !baEq kv.1 proof.hash && !baEq kv.1 sig.hash)
                              ++ [(p.hash, p), (sg.hash, sg)] }
  let helloData (drop : String) : Value := match first.root.data with
    | .map kvs => .map (kvs.filter (fun kv => match kv.1 with | .text t => t != drop | _ => true))
    | v => v
  let otherPeer := EntityCore.Identity.peerEntityOfPubkey ySelf.publicKey
  let noSysPeer : Envelope := { first with included := first.included.filter (fun kv => kv.2.typ != "system/peer") ++ [(otherPeer.hash, otherPeer)] }
  let badSig := EntityCore.Identity.signEntity ySelf proof
  let firstRows := [
    ("S2 first frame: root is the responder's hello, with skew_ms", first.root.typ == "system/protocol/connect/hello"
        && (uintField first.root "skew_ms").isSome, true),
    ("S2 first frame: proof role responder, binding = the initiator's h, peer_id the responder's",
      textField proof "role" == some "responder" && (match bytesField proof "binding" with | some b => baEq b h | none => false)
        && textField proof "peer_id" == some peer.localPeer, true),
    ("S2 §4.7 checks: the real first frame authenticates the dialed peer", (chk first).isNone, true),
    ("S2 §4.7 (1): root not a hello -> refused", (chk { first with root := make "primitive/any" first.root.data }).isSome, true),
    ("S2 §4.7 (2): the proof names another peer than the one dialed -> refused",
      (EntityCore.Peer.checkResponderFrame first ySelf.peerId h).isSome, true),
    ("S2 §4.7 (3): no system/peer whose peer_id_of is the dialed peer -> refused", (chk noSysPeer).isSome, true),
    ("S2 §4.7 (5): proof role initiator (reflected) -> refused", (chk (reproof "initiator" peer.localPeer h)).isSome, true),
    ("S2 §4.7 (5): proof binds another session -> refused",
      (chk (reproof "responder" peer.localPeer (ByteArray.mk (Array.replicate 32 9)))).isSome, true),
    ("S2 §4.7 (6): the signature missing -> refused",
      (chk { first with included := first.included.filter (fun kv => !baEq kv.1 sig.hash) }).isSome, true),
    ("S2 §4.7 (6): the proof signed by another key -> refused", (chk (swap sig badSig)).isSome, true),
    ("S2 §4.7 (7): hello names another peer -> refused",
      (chk (rehello (vAt "peer_id" (fun _ => .text ySelf.peerId) first.root.data))).isSome, true),
    ("S2 §4.7 (8): hello without protocols -> refused", (chk (rehello (helloData "protocols"))).isSome, true),
    ("S2 §4.7 (8): hello without timestamp -> refused", (chk (rehello (helloData "timestamp"))).isSome, true),
    ("S2 §4.7 (8) antecedent: hello without the optional skew_ms authenticates", (chk (rehello (helloData "skew_ms"))).isNone, true),
    ("K-1/K-2 first frame: the proof names channel ecs and covers the hello's hash",
      textField proof "channel" == some "ecs"
        && (match bytesField proof "declarations" with | some d => baEq d first.root.hash | none => false), true),
    ("K-2: the hello altered under its proof (skew_ms dropped, proof unchanged) -> refused",
      (chk { first with root := make "system/protocol/connect/hello" (helloData "skew_ms") }).isSome, true),
    ("K-1: a proof naming another binding (tls13) -> refused",
      (chk (let p := make "system/protocol/connect/session-proof" (.map
              [(.text "role", .text "responder"), (.text "peer_id", .text peer.localPeer),
               (.text "channel", .text "tls13"), (.text "binding", .bytes h)])
            let sg := EntityCore.Identity.signEntity peer.identity p
            { first with included := first.included.filter (fun kv => !baEq kv.1 proof.hash && !baEq kv.1 sig.hash)
                                      ++ [(p.hash, p), (sg.hash, sg)] })).isSome, true),
    ("FOLD-K §4.7 antecedent: a re-made proof WITH channel ecs and the hello's declarations authenticates",
      (chk (reproof "responder" peer.localPeer h)).isNone, true),
    -- PLANT FOLD-2 (the stale K-1/K-2 arm): accept a proof whose `channel` or
    -- `declarations` is absent (proofChannelDeclarationsFault's old `none => none` arms),
    -- and these three rows go red.
    ("FOLD-K §4.7: a proof with NEITHER channel nor declarations -> refused (the fold retired A-79's acceptance)",
      (chk (let p := make "system/protocol/connect/session-proof" (.map
              [(.text "role", .text "responder"), (.text "peer_id", .text peer.localPeer), (.text "binding", .bytes h)])
            let sg := EntityCore.Identity.signEntity peer.identity p
            { first with included := first.included.filter (fun kv => !baEq kv.1 proof.hash && !baEq kv.1 sig.hash)
                                      ++ [(p.hash, p), (sg.hash, sg)] })).isSome, true),
    ("FOLD-K §4.7: a proof with channel and NO declarations -> refused",
      (chk (let p := make "system/protocol/connect/session-proof" (.map
              [(.text "role", .text "responder"), (.text "peer_id", .text peer.localPeer), (.text "binding", .bytes h),
               (.text "channel", .text "ecs")])
            let sg := EntityCore.Identity.signEntity peer.identity p
            { first with included := first.included.filter (fun kv => !baEq kv.1 proof.hash && !baEq kv.1 sig.hash)
                                      ++ [(p.hash, p), (sg.hash, sg)] })).isSome, true),
    ("FOLD-K §4.7: a proof with declarations and NO channel -> refused",
      (chk (let p := make "system/protocol/connect/session-proof" (.map
              [(.text "role", .text "responder"), (.text "peer_id", .text peer.localPeer), (.text "binding", .bytes h),
               (.text "declarations", .bytes first.root.hash)])
            let sg := EntityCore.Identity.signEntity peer.identity p
            { first with included := first.included.filter (fun kv => !baEq kv.1 proof.hash && !baEq kv.1 sig.hash)
                                      ++ [(p.hash, p), (sg.hash, sg)] })).isSome, true),
    -- §4.7 0.8.3.26 "the included proof" is singular: zero or two-plus fail closed.
    ("S2 §4.7 first frame with NO session-proof -> refused (the initiator ends the session, no frame)",
      (chk { first with included := first.included.filter (fun kv => !baEq kv.1 proof.hash) }).isSome, true),
    ("S2 §4.7 first frame with TWO session-proofs, one valid -> refused (the proof is singular)",
      (chk (let p2 := make "system/protocol/connect/session-proof" (.map
          [(.text "role", .text "responder"), (.text "peer_id", .text peer.localPeer),
           (.text "binding", .bytes (ByteArray.mk (Array.replicate 32 0x22)))])
        let sg2 := EntityCore.Identity.signEntity peer.identity p2
        { first with included := first.included ++ [(p2.hash, p2), (sg2.hash, sg2)] })).isSome, true) ]
  -- (2) authenticate with pipelining: the pipelined echo is answered after the grant
  cWrite c (authEnvFor clientSelf h)
  cWrite c (echoEnv peer)
  let a1 ← within 3000 (cRead c)
  let a2 ← within 3000 (cRead c)
  let rid (o : Option (Option Envelope)) := match o with | some (some e) => (textField e.root "request_id").getD "" | _ => ""
  let ans (o : Option (Option Envelope)) := frameAnswer (o.getD none)
  -- (3) on the established session: 409 a second authenticate, 501 an unknown op
  cWrite c (authEnvFor clientSelf h "auth-2")
  let a409 ← within 3000 (cRead c)
  cWrite c { root := make "system/protocol/execute" (.map [(.text "request_id", .text "x-1"),
      (.text "uri", .text "system/protocol/connect"), (.text "operation", .text "frobnicate"),
      (.text "params", toCbor rfParams)]), included := [] }
  let a501 ← within 3000 (cRead c)
  -- (4) renew: the current grant on the live session
  cWrite c { root := rxExec "renew-1", included := [] }
  let aRenew ← within 3000 (cRead c)
  cClose c
  let renewTok : Option Entity := match aRenew with
    | some (some e) => (e.included.find? (fun (kv : ByteArray × Entity) => kv.2.typ == "system/capability/token")).map (fun kv => kv.2)
    | _ => none
  -- (5) a refused authenticate discards what was pipelined, after its coded answer
  let (c2, _) ← peerSession peer
  cWrite c2 (authEnvFor clientSelf c2.binding "auth-u" (sign := false))
  cWrite c2 (echoEnv peer clientSelf "e-2")
  let r1 ← within 3000 (cRead c2)
  let rEnd ← endWithin c2 3000
  cClose c2
  -- (6) the initiator's grant (§4.4) is recorded by the responder (in-process)
  let gconn ← sessConn
  let gToken := make "system/capability/grant" (.map [(.text "token", .bytes (ByteArray.mk (#[0] ++ Array.replicate 32 1)))])
  let gAns ← rfAuth peer gconn true [("grant", gToken.data)]  -- the bare record (NTS §2.8)
  let rg ← gconn.remoteGrant.get
  pure (firstRows ++ [
    (s!"S2 authenticate -> 200 grant (got {ans a1})", ans a1 == (200, "") && rid a1 == "auth-1", true),
    (s!"S2 pipelined behind authenticate: the echo is answered after it (got {ans a2} {rid a2})",
      (ans a2).1 == 200 && rid a2 == "e-1", true),
    (s!"S2 a second authenticate -> 409 connection_already_established (got {ans a409})",
      ans a409 == (409, "connection_already_established"), true),
    (s!"S2 an unimplemented connect op -> 501 unsupported_operation (got {ans a501})",
      ans a501 == (501, "unsupported_operation"), true),
    (s!"S2 connect:renew on the live session -> 200 with a token for this identity (got {ans aRenew})",
      (ans aRenew).1 == 200 && (match renewTok.bind (bytesField · "grantee") with | some g => baEq g clientSelf.identityHash | none => false), true),
    (s!"S2 a refused authenticate is answered 401 before the close (got {frameAnswer (r1.getD none)})",
      frameAnswer (r1.getD none) == (401, "authentication_failed"), true),
    (s!"S2 ... what was pipelined behind it is discarded: the session closes with no other frame ({rEnd})",
      rEnd == "closed" || rEnd == "eof", true),
    ("S2 the initiator's grant (§4.4) is accepted with authenticate and recorded",
      (rg.map (·.typ)) == some "system/capability/grant", true),
    (s!"S2 authenticate.grant as the bare record [token] (NTS §2.8) -> 200, held as sent (got {gAns})",
      gAns == (200, "") && (rg.map (·.hash)).any (baEq · gToken.hash), true) ])

/-- `connect:renew` mints exactly as the handshake does — including a DEAD matched entry:
no grants from it, its `ttl_ms` kept, its `expires_at` not applied (§4.4, §6.2). And it
counts against §4.10(h). -/
def s2Renew : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let key := hex clientSelf.identityHash
  let base := "/" ++ peer.localPeer ++ "/system/capability/policy/"
  let now ← EntityCore.Net.nowMs ()
  -- a live exact entry with ttl_ms 60000 and grants echo
  EntityCore.Store.bind peer.store (base ++ key) (make "system/capability/policy-entry" (.map
    [(.text "peer_pattern", .text key), (.text "grants", .array [r56EchoG]), (.text "ttl_ms", .uint 60000)]))
  let (cn, _) ← rfEstablished peer
  let o1 ← EntityCore.Peer.connectRenew peer cn
  let tok1 : Option Entity := (o1.included.find? (fun (kv : ByteArray × Entity) => kv.2.typ == "system/capability/token")).map (fun kv => kv.2)
  -- the same entry made DEAD by an expires_at in the past (and its ttl kept)
  EntityCore.Store.bind peer.store (base ++ key) (make "system/capability/policy-entry" (.map
    [(.text "peer_pattern", .text key), (.text "grants", .array [r56EchoG]), (.text "ttl_ms", .uint 60000),
     (.text "expires_at", .uint (now - 3600000))]))
  let o2 ← EntityCore.Peer.connectRenew peer cn
  let tok2 : Option Entity := (o2.included.find? (fun (kv : ByteArray × Entity) => kv.2.typ == "system/capability/token")).map (fun kv => kv.2)
  let grantsN (t : Option Entity) := match t.bind (field · "grants") with | some (.array l) => l.length | _ => 0
  -- §4.10(h): the per-second budget spent -> 429 rate_limited
  peer.limits.hsWindow.atomically (set ((← EntityCore.Net.nowMs ()).toNat / 1000, EntityCore.Peer.maxHandshakesPerSecond))
  let o3 ← EntityCore.Peer.connectRenew peer cn
  -- the connection path in each §1.4 spelling naming this peer; a foreign one is not ours
  let atUri (u : String) : IO (Nat × String) := do
    let e := authEnvFor clientSelf testH "u-1"
    let ex := make "system/protocol/execute" (vAt "uri" (fun _ => .text u) e.root.data)
    dAns peer (← sessConn) { e with root := ex }
  let uS ← atUri ("entity://" ++ peer.localPeer ++ "/system/protocol/connect")
  let uA ← atUri ("/" ++ peer.localPeer ++ "/system/protocol/connect")
  let uF ← atUri ("entity://" ++ zSelf.peerId ++ "/system/protocol/connect")
  pure [
    ("S2 authenticate at entity://{local}/system/protocol/connect -> 200", uS.1 == 200, true),
    ("S2 authenticate at /{local}/system/protocol/connect -> 200", uA.1 == 200, true),
    ("S2 authenticate at ANOTHER peer's connect path, before establishment -> no frame", uF == (0, "NO FRAME"), true),
    ("S2 renew under a live entry: floor ∪ the entry's grants, expires_at = created_at + ttl_ms",
      o1.status == 200 && grantsN tok1 == EntityCore.Peer.discoveryFloor.length + 1 && m11TtlIs tok1 (some 60000), true),
    ("S2 renew under a DEAD entry: no grants from it (the floor alone), its ttl_ms kept, its expires_at not applied",
      o2.status == 200 && grantsN tok2 == EntityCore.Peer.discoveryFloor.length && m11TtlIs tok2 (some 60000), true),
    ("S2 renew past the §4.10(h) budget -> 429 rate_limited", outcomeAnswer o3 == (429, "rate_limited"), true) ]

-- ── S4: what a session carries (§4.2a) and symmetry (§4.1) ──────────────────────

def s4Cases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let echo := "system/validate/echo"
  -- an EXECUTE built and signed by `k`, sent on a session whose peer is clientSelf
  let mk (k : EntityCore.Identity.Self) (uri : String) (aud : Option String) (signer : EntityCore.Identity.Self := k) : Envelope :=
    let (cap, capSig) := EntityCore.Peer.mintTokenAt peer 1 k.identityHash none none EntityCore.Peer.openGrantsScope
    let exec := EntityCore.Wire.makeExecute "s4" uri "echo" (make "primitive/any" (.map [(.text "ping", .uint 1)]))
      k.identityHash (some cap.hash) none aud
    let sg := EntityCore.Identity.signEntity signer exec
    { root := exec, included := [ (k.identityHash, k.peerEntity), (sg.hash, sg), (cap.hash, cap), (capSig.hash, capSig),
        (peer.identity.identityHash, peer.identity.peerEntity) ] }
  let own := localAbs peer echo
  let send (e : Envelope) : IO (Nat × String) := do dAns peer (← establishedConn clientSelf) e
  let ok ← send (mk clientSelf own (some peer.localPeer))
  let other ← send (mk ySelf own (some peer.localPeer))
  let otherBadSig ← send (mk ySelf own (some peer.localPeer) xSelf)
  let otherBadPath ← send (mk ySelf ("/foo/" ++ echo) (some peer.localPeer))
  let otherForeign ← send (mk ySelf ("/" ++ zSelf.peerId ++ "/" ++ echo) (some peer.localPeer))
  let otherAud ← send (mk ySelf own (some zSelf.peerId))
  let audOther ← send (mk clientSelf own (some zSelf.peerId))
  let audAbsent ← send (mk clientSelf own none)
  -- §4.2a 0.8.3.26: an EXECUTE with no `author` that does not target system/protocol/connect
  let noAuthor (uri : String) : Envelope :=
    { root := make "system/protocol/execute" (.map [(.text "request_id", .text "s4n"), (.text "uri", .text uri),
        (.text "operation", .text "echo"), (.text "params", toCbor (make "primitive/any" (.map [(.text "ping", .uint 1)])))]),
      included := [] }
  let naOwn ← send (noAuthor own)
  let naForeign ← send (noAuthor ("/" ++ zSelf.peerId ++ "/" ++ echo))
  let naBadPath ← send (noAuthor ("/foo/" ++ echo))
  -- over the wire: another identity's request on clientSelf's session
  let c ← estSession peer
  cWrite c (mk ySelf own (some peer.localPeer))
  let wOther ← within 3000 (cRead c)
  -- a response answering nothing outstanding is discarded; the session still serves
  cWrite c (mkResp "nobody-asked")
  cWrite c (mk clientSelf own (some peer.localPeer))
  let wNext ← within 3000 (cRead c)
  cClose c
  -- symmetry: this peer DIALS a serving peer B (B runs dispatch-outbound), and B sends an
  -- EXECUTE back on the same session, which this peer — the initiator — answers.
  let pa ← tCreate (openGrants := false) (conformance := true)
  let pb ← tCreate (openGrants := true) (conformance := true)
  -- B's dispatch-outbound grant reaches A (its peers dimension names A)
  let dout := "system/validate/dispatch-outbound"
  let gB := match EntityCore.Peer.ownGrantsFor dout with
    | [.map kvs] => .map (kvs ++ [(.text "peers", scopeV [pa.localPeer] [])])
    | _ => .null
  let (tkB, sgB) := EntityCore.Peer.mintTokenAt pb 1 pb.identity.identityHash none none [gB]
  EntityCore.Store.bind pb.store (grantPathFor pb.localPeer dout) tkB
  EntityCore.Store.bind pb.store (sigPathOf pb tkB.hash) sgB
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection pb s) .dedicated
  let dialed ← within 5000 (EntityCore.Transport.dial pa port pb.localPeer)
  let (dialOk, aToB, bToA, closedOk) ← match dialed with
    | some (.ok d) => do
      -- A → B: echo under the token B granted A in the authenticate response
      let tok : Option Entity := (d.grantResponse.included.find? (fun (kv : ByteArray × Entity) => kv.2.typ == "system/capability/token")).map (fun kv => kv.2)
      let r1 ← match tok with
        | some t => do
          let ex := EntityCore.Wire.makeExecute "ab-1" (localAbs pb echo) "echo"
            (make "primitive/any" (.map [(.text "x", .uint 1)])) pa.identity.identityHash (some t.hash) none (some pb.localPeer)
          let sg := EntityCore.Identity.signEntity pa.identity ex
          let env : Envelope := { root := ex, included := d.grantResponse.included ++
            [(pa.identity.identityHash, pa.identity.peerEntity), (sg.hash, sg)] }
          match ← within 3000 (d.request env (some 2000)) with
          | some (.reply e) => pure (frameAnswer (some e))
          | _ => pure (0, "NO REPLY")
        | none => pure (0, "NO TOKEN")
      -- B → A: B's dispatch-outbound sends an echo to A over the same session (ambient:
      -- no capability) — A answers it like any other EXECUTE (a refusal, here)
      let (cap, capSig) := EntityCore.Peer.mintTokenAt pb 1 pa.identity.identityHash none none EntityCore.Peer.openGrantsScope
      let params := make "primitive/any" (.map [ (.text "target", .text ("/" ++ pa.localPeer ++ "/" ++ echo)),
        (.text "operation", .text "echo"), (.text "value", .map [(.text "x", .uint 1)]) ])
      let ex := EntityCore.Wire.makeExecute "ab-2" (localAbs pb "system/validate/dispatch-outbound") "dispatch" params
        pa.identity.identityHash (some cap.hash) none (some pb.localPeer)
      let sg := EntityCore.Identity.signEntity pa.identity ex
      let env : Envelope := { root := ex, included := [ (pa.identity.identityHash, pa.identity.peerEntity), (sg.hash, sg),
          (cap.hash, cap), (capSig.hash, capSig), (pb.identity.identityHash, pb.identity.peerEntity) ] }
      tRecord env   -- -K fixture: `cap` was signed off-protocol with pb's key
      let r2 ← match ← within 4000 (d.request env (some 3000)) with
        | some (.reply e) =>
          let inner := (field e.root "result").bind ofCbor
          let st := (uintField e.root "status").getD 0
          let innerSt := (inner.bind (uintField · "status")).getD 0
          pure (st.toNat, innerSt.toNat)
        | _ => pure (0, 0)
      let closed ← within 5000 d.close
      pure (true, r1, r2, closed.isSome)
    | some (.error e) =>
      IO.println s!"S4 DIAL ERROR: {match e with | .connect => "connect" | .handshake => "handshake" | .responder r => "responder: " ++ r | .refused r => "refused " ++ toString (frameAnswer (some r)) | .noAnswer => "no answer" | .grantUnrecorded w => "grant unrecorded: " ++ w | .deadline => "dial deadline"}"
      pure (false, (0, ""), (0, 0), false)
    | _ => pure (false, (0, ""), (0, 0), false)
  let wrongDial ← do
    let lfd2 ← EntityCore.Net.tcpListen 0
    let port2 ← EntityCore.Net.tcpBoundPort lfd2
    let _ ← IO.asTask (do
      let s ← EntityCore.Net.tcpAccept lfd2
      EntityCore.Net.tcpClose lfd2
      EntityCore.Transport.serveConnection pb s) .dedicated
    match ← within 5000 (EntityCore.Transport.dial pa port2 ySelf.peerId) with
    | some (.error (.responder _)) => pure true
    | _ => pure false
  pure [
    ("S4 antecedent: an EXECUTE authored by the session's peer -> 200", ok.1 == 200, true),
    -- K-29-1 (carried-request DRAFT 2+, §4.2a REPLACED): not_session_author is DELETED. A
    -- request another identity authored is UNPROTECTED on this session and must carry
    -- `expires_at`; these carry none. (Were 401 not_session_author; re-pointed, not counted.)
    ("S4 author not the session's peer, no expires_at -> 400 invalid_request (unprotected)", other == (400, "invalid_request"), true),
    ("S4 ... structure before the signature: another author, no expires_at AND a bad signature -> 400 invalid_request",
      otherBadSig == (400, "invalid_request"), true),
    ("S4 ... after the address gate: another author AND an invalid path -> 400 invalid_path",
      otherBadPath == (400, "invalid_path"), true),
    ("S4 ... another author AND a foreign namespace -> 400 invalid_request", otherForeign == (400, "invalid_request"), true),
    ("S4 ... another author AND audience another peer -> 400 invalid_request", otherAud == (400, "invalid_request"), true),
    ("S4 audience another peer -> 400 invalid_request (§3.2)", audOther == (400, "invalid_request"), true),
    ("S4 an authored EXECUTE without audience -> 400 invalid_request (required with author)",
      audAbsent == (400, "invalid_request"), true),
    ("S4 C-14 no author, own namespace (not connect) -> 401 authentication_failed (was not_session_author)", naOwn == (401, "authentication_failed"), true),
    ("S4 §4.2a ... after the address gate: no author AND a foreign namespace -> 400 invalid_request",
      naForeign == (400, "invalid_request"), true),
    ("S4 §4.2a ... after the address gate: no author AND an invalid path -> 400 invalid_path",
      naBadPath == (400, "invalid_path"), true),
    (s!"S4 wire: another identity's request on the session, no expires_at -> 400 invalid_request (got {frameAnswer (wOther.getD none)})",
      frameAnswer (wOther.getD none) == (400, "invalid_request"), true),
    (s!"S4 wire: a response answering nothing is discarded; the next request is answered (got {frameAnswer (wNext.getD none)})",
      (match wNext with | some (some e) => textField e.root "request_id" == some "s4" && (frameAnswer (some e)).1 == 200 | _ => false), true),
    ("S4 this peer dials a peer it names and the session establishes", dialOk, true),
    (s!"S4 the initiator sends an EXECUTE under the granted token -> 200 (got {aToB})", aToB.1 == 200, true),
    (s!"S4 the RESPONDER sends an EXECUTE on the same session; the initiator answers it (B's dispatch 200, A's answer 403 — it serves B nothing) (got {bToA})",
      bToA == (200, 403), true),
    ("S5 the initiator's close completes: CLOSE both ways, the transport ends", closedOk, true),
    ("S2 a dial naming another peer than the responder ends at the §4.7 checks", wrongDial, true) ]

-- ── S5: close (§4.0 Close — both directions) ────────────────────────────────────

def s5Cases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  -- (1) this end closing refuses later EXECUTEs 503 session_closing
  let cc ← establishedConn
  cc.closing.set true
  let r503 ← dAns peer cc (echoEnv peer)
  -- (2) the other end's CLOSE: our outstanding request was not admitted; then our CLOSE
  let (s, c) ← loopPair
  let cio ← EntityCore.Transport.ConnIO.new s
  let conn ← EntityCore.Peer.Conn.new
  let run ← IO.asTask (EntityCore.Transport.runEstablished peer conn cio 0) .dedicated
  let out ← IO.asTask (EntityCore.Transport.outboundWithin cio (mkReq "o-1") none) .dedicated
  let _ ← within 3000 (cRead c)
  EntityCore.Session.sendClose c
  let outR ← within 3000 (IO.wait out)
  let theirClose ← endWithin c 3000
  let _ ← within 3000 (IO.wait run)
  cClose c
  -- (3) truncated: the transport ends without CLOSE -> connection_broken (closed)
  let (s2, c2) ← loopPair
  let cio2 ← EntityCore.Transport.ConnIO.new s2
  let run2 ← IO.asTask (EntityCore.Transport.runEstablished peer (← EntityCore.Peer.Conn.new) cio2 0) .dedicated
  let out2 ← IO.asTask (EntityCore.Transport.outboundWithin cio2 (mkReq "o-2") none) .dedicated
  let _ ← within 3000 (cRead c2)
  cClose c2
  let outR2 ← within 3000 (IO.wait out2)
  let _ ← within 3000 (IO.wait run2)
  -- (4) drain: an admitted slow request is answered BEFORE our CLOSE; an EXECUTE after
  -- our CLOSE is read and discarded
  let (s3, c3) ← loopPair
  let cio3 ← EntityCore.Transport.ConnIO.new s3
  let conn3 ← EntityCore.Peer.Conn.new
  let onEx (env : Envelope) : IO Unit := do
    IO.sleep 400
    let _ ← EntityCore.Transport.writeFramed cio3 (mkResp ((textField env.root "request_id").getD ""))
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio3 onEx) .dedicated
  cWrite c3 (mkReq "slow")
  IO.sleep 100
  let closer ← IO.asTask (EntityCore.Transport.beginClose cio3 conn3) .dedicated
  let first ← within 3000 (EntityCore.Session.readFrame c3)
  let second ← within 3000 (EntityCore.Session.readFrame c3)
  let _ ← within 3000 (IO.wait closer)
  cWrite c3 (mkReq "after-close")
  let late ← endWithin c3 800
  cClose c3
  -- (5) §4.0 (3), core 0.8.3.26: an EXECUTE read BEFORE the other end's CLOSE was
  -- admitted — answered normally, then our CLOSE. Both frames in one burst, so the reader
  -- reaches the CLOSE while the EXECUTE's dispatch task is still running; repeated, since
  -- the defect was a race (the CLOSE set `closing`, which that dispatch then read as OUR
  -- intent to close and refused 503 session_closing). Twin: our OWN close initiated first
  -- -> the same EXECUTE is refused 503 session_closing.
  let peerV ← tCreate (openGrants := false) (conformance := true)
  let mut admitted : List ((Nat × String) × String) := []
  for i in [0:3] do
    let (s5, c5) ← loopPair
    let cio5 ← EntityCore.Transport.ConnIO.new s5
    let conn5 ← establishedConn
    let run5 ← IO.asTask (EntityCore.Transport.runEstablished peerV conn5 cio5 0) .dedicated
    -- Hold the task pool for 300 ms, so the EXECUTE's dispatch task is queued behind it
    -- and the reader (a dedicated thread) reaches the CLOSE first, every time: the order
    -- the oracle hit by chance under a CPU cap, made deterministic.
    let busy ← (List.range 256).mapM (fun _ => IO.asTask (IO.sleep 300))
    cWrite c5 (echoEnv peerV clientSelf s!"adm-{i}")
    EntityCore.Session.sendClose c5
    let ans ← within 3000 (cRead c5)
    let fin ← endWithin c5 3000
    let _ ← within 3000 (IO.wait run5)
    cClose c5
    for b in busy do let _ ← IO.wait b
    admitted := admitted ++ [(frameAnswer (ans.getD none), fin)]
  let ownFirst ← establishedConn
  ownFirst.closing.set true
  let deny ← dAns peerV ownFirst (echoEnv peerV)
  let isNotAdmitted (o : Option (Except IO.Error EntityCore.Peer.OutboundResult)) :=
    match o with | some (.ok .notAdmitted) => true | _ => false
  let isClosed (o : Option (Except IO.Error EntityCore.Peer.OutboundResult)) :=
    match o with | some (.ok .closed) => true | _ => false
  pure [
    ("S5 a closing end refuses a later EXECUTE 503 session_closing", r503 == (503, "session_closing"), true),
    ("S5 at the other end's CLOSE, our outstanding request was NOT admitted", isNotAdmitted outR, true),
    (s!"S5 ... and we answer with our own CLOSE ({theirClose})", theirClose == "closed", true),
    ("S5 a transport that ends without CLOSE is truncated: the outstanding request fails (connection_broken)",
      isClosed outR2, true),
    ("S5 drain: the admitted request is answered BEFORE our CLOSE",
      (match first, second with | some (.payload _), some .closed => true | _, _ => false), true),
    (s!"S5 an EXECUTE after our CLOSE is read and discarded, never answered ({late})", late != "frame", true),
    (s!"S5 §4.0(3) an EXECUTE read before the other end's CLOSE was admitted: answered 200, x3 ({admitted.map (·.1)})",
      admitted.length == 3 && admitted.all (·.1 == (200, "")), true),
    (s!"S5 §4.0(3) ... and THEN our own CLOSE, x3 ({admitted.map (·.2)})",
      admitted.length == 3 && admitted.all (·.2 == "closed"), true),
    (s!"S5 §4.0(1) twin: our own close initiated first -> the same EXECUTE is 503 session_closing ({deny})",
      deny == (503, "session_closing"), true) ]

/-- This peer's render of the three 4.7 connect types (pinned; see s6Cases). -/
-- RE-PINNED 2026-11-29 (0.8.3.40, ENTITY-NATIVE-TYPE-SYSTEM 4.12 §9.2, §9.3): both lose
-- `once_max_ms`, and both hashes return to what this peer served before K-29-1 AL-7 added it
-- (71cc75da… / c3b51a03…). BEFORE (AL-7, go 8dab8b9's render): `0083872d…` / `005fc0a6…`.
def HELLO_HASH : String := "0071cc75da358929728f72d1dd1b36e5e330e63075e23e853bf15034efcb7979f3"
def AUTH_HASH : String := "00c3b51a031e0221a47f27c2152021b67f89a86f8a44cd8f030d413e9f35094371"
-- `channel` and `declarations` REQUIRED, as ENTITY-NATIVE-TYPE-SYSTEM §3.8 declares them
-- (0.8.3.28). Was `00251c1e50…` while both were optional (channel DRAFT 3, A-79). The go
-- and ocaml peers pin the same digest (their type_registry tests).
def PROOF_HASH : String := "002a6b5a26086c55074ee63727b1232a29305f4e728ae5afa816223a33ebf922cd"

-- ── S6: connection state and types (§3.13, ENTITY-NATIVE-TYPE-SYSTEM 4.7) ────────

def typeHashOf (name : String) : String :=
  match EntityCore.TypeDefs.coreTypes.find? (·.1 == name) with
  | some (_, d) => hex (make "system/type" d).hash
  | none => ""

def s6Cases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let names := EntityCore.TypeDefs.coreTypes.map (·.1)
  let published ← EntityCore.Store.entitiesOfType peer.store "system/type"
  let fieldsOf (n : String) : List String :=
    match EntityCore.TypeDefs.coreTypes.find? (·.1 == n) with
    | some (_, d) => match mapGet d "fields" with
      | some (.map kvs) => kvs.filterMap (fun kv => match kv.1 with | .text t => some t | _ => none)
      | _ => []
    | none => []
  -- C-2: never persisted — a booted peer holds no system/connection entry
  let bootConn := (← EntityCore.Store.treeSnapshot peer.store).filter
    (·.1.startsWith ("/" ++ peer.localPeer ++ "/system/connection/"))
  let c ← estSession peer
  IO.sleep 100
  let snap ← EntityCore.Store.treeSnapshot peer.store
  let connPfx := "/" ++ peer.localPeer ++ "/system/connection/" ++ clientSelf.peerId ++ "/"
  let entries := snap.filter (·.1.startsWith connPfx)
  let statusOf : IO (Option String) := do
    match entries.head? with
    | some (p, _) => pure ((← EntityCore.Store.getAt peer.store p).bind (textField · "status"))
    | none => pure none
  let active ← statusOf
  EntityCore.Session.sendClose c
  let _ ← endWithin c 3000
  cClose c
  IO.sleep 200
  let closed ← statusOf
  let snapAfter ← EntityCore.Store.treeSnapshot peer.store
  let pathGone := match entries.head? with
    | some (p, _) => !snapAfter.any (·.1 == p)
    | none => false
  let allConnAfter := snapAfter.filter (·.1.startsWith ("/" ++ peer.localPeer ++ "/system/connection/"))
  -- C-2: a session that ends by FAILURE (the transport drops, no CLOSE) is removed too
  let c2 ← estSession peer
  IO.sleep 100
  let liveN := ((← EntityCore.Store.treeSnapshot peer.store).filter (·.1.startsWith connPfx)).length
  cClose c2
  IO.sleep 300
  let failN := ((← EntityCore.Store.treeSnapshot peer.store).filter (·.1.startsWith connPfx)).length
  let hashes := [("system/protocol/connect/hello", typeHashOf "system/protocol/connect/hello"),
                 ("system/protocol/connect/authenticate", typeHashOf "system/protocol/connect/authenticate"),
                 ("system/protocol/connect/session-proof", typeHashOf "system/protocol/connect/session-proof")]
  for (n, hsh) in hashes do IO.println s!"TYPEHASH | {n} | {hsh}"
  let proofTH := typeHashOf "system/protocol/connect/session-proof"
  pure [
    ("S6 the §9.5 floor is 54 types, each published at bootstrap", names.length == 54 && published.length ≥ 54, true),
    ("S6 session-proof is served: role, peer_id, channel, declarations, binding (K-1, K-2)", fieldsOf "system/protocol/connect/session-proof" == ["role", "peer_id", "channel", "declarations", "binding"], true),
    ("S6 hello per 4.13 §9.2: peer_id, protocols, timestamp, hash_formats, key_types, skew_ms — no nonce, no once_max_ms (0.8.3.40)",
      fieldsOf "system/protocol/connect/hello" == ["peer_id", "protocols", "timestamp", "hash_formats", "key_types", "skew_ms"], true),
    ("S6 authenticate per 4.13 §9.3: no nonce, no once_max_ms (0.8.3.40); protocols, timestamp, grant declared",
      fieldsOf "system/protocol/connect/authenticate" == ["peer_id", "public_key", "key_type", "protocols", "timestamp", "hash_formats", "key_types", "grant"], true),
    (s!"S6 C-2 never persisted: a booted peer holds no system/connection entry (got {bootConn.length})",
      bootConn.isEmpty, true),
    ("S6 connection state is keyed by session: system/connection/{peer_id}/{session}, active while established",
      entries.length == 1 && active == some "active", true),
    ("S6 C-2 ... REMOVED at close: no entry at that path", closed.isNone && pathGone, true),
    (s!"S6 C-2 ... no closed entry is kept: no system/connection entry at all (got {allConnAfter.length})",
      allConnAfter.isEmpty, true),
    (s!"S6 C-2 ... removed at failure too: live {liveN}, after the transport dropped {failN}",
      liveN == 1 && failN == 0, true),
    -- THIS PEER'S RENDER of 4.7's three connect types (no shared corpus carries them yet);
    -- diffed against the oracle's at the re-pin.
    ("S6 type hash: system/protocol/connect/hello", typeHashOf "system/protocol/connect/hello" == HELLO_HASH, true),
    ("S6 type hash: system/protocol/connect/authenticate", typeHashOf "system/protocol/connect/authenticate" == AUTH_HASH, true),
    (s!"S6 type hash: system/protocol/connect/session-proof (got {proofTH})", typeHashOf "system/protocol/connect/session-proof" == PROOF_HASH, true) ]

-- ── §4.10 (e)–(h): the pre-authentication bounds ───────────────────────────────

def boundsCases : IO (List (String × Bool × Bool)) := do
  let good := offerOf [EntityCore.Session.suiteName]
  let some i1 ← EntityCore.Session.sessionNew 1 (EntityCore.Session.prologue good) | return []
  let m1 ← EntityCore.Session.writeHandshake i1
  let flight := (good ++ EntityCore.Session.be16 1216) ++ m1
  -- (h) the per-second handshake budget spent
  let ph ← tCreate (openGrants := false) (conformance := false)
  ph.limits.hsWindow.atomically (set ((← EntityCore.Net.nowMs ()).toNat / 1000 + 0, EntityCore.Peer.maxHandshakesPerSecond))
  let rh ← rawExchange ph flight
  -- (e) the not-yet-authenticated bound reached
  let pe ← tCreate (openGrants := false) (conformance := false)
  pe.limits.preAuth.atomically (set EntityCore.Peer.maxPreAuthSessions)
  let re ← rawExchange pe flight
  -- (f) no authenticate before the deadline (here 300 ms)
  let pf ← tCreate (openGrants := false) (conformance := false)
  pf.limits.authDeadlineMs.set 300
  let (cf, _) ← peerSession pf
  let rf ← endWithin cf 3000
  cClose cf
  -- (g) more than 64 KiB before establishment
  let pg ← tCreate (openGrants := false) (conformance := false)
  let (cg, _) ← peerSession pg
  let pad := make "primitive/any" (.map [(.text "pad", .bytes (ByteArray.mk (Array.replicate 70000 1)))])
  cWrite cg (authEnvFor clientSelf cg.binding (extra := [pad]))
  let rg ← endWithin cg 3000
  cClose cg
  -- the pre-auth count is returned when a session establishes or ends
  let pc ← tCreate (openGrants := false) (conformance := false)
  let c1 ← estSession pc
  let (c2, _) ← peerSession pc
  cClose c2
  IO.sleep 300
  let n ← pc.limits.preAuth.atomically get
  cClose c1
  pure [
    ("§4.10(h): past the handshakes-per-second bound -> closed with no byte", answered rh [], true),
    ("§4.10(e): past the pre-authentication session bound -> closed with no byte", answered re [], true),
    (s!"§4.10(f): no verified authenticate by the deadline -> the session ends with no frame ({rf})", rf == "eof", true),
    (s!"§4.10(g): more than 64 KiB before establishment -> ended with no frame ({rg})", rg == "eof", true),
    ("§4.10(e): an established or ended session leaves the pre-authentication count", n == 0, true) ]

-- ── B-2 (close-out B, post-0.8.3.25 B DRAFT 2): no-scope built-ins receive NO grant ──
-- A handler the peer installs itself that declares no scope receives no grant; dispatch
-- accepts that absence ONLY for such a compiled handler and reads it as admitting NOTHING.
-- A grant minted at a caller's `register` is always written (its `parent` is the
-- revocation link), and any other absence stays 403 permission_denied — never "no ceiling".
def b2Cases : IO (List (String × Bool × Bool)) := do
  let echo := "system/validate/echo"
  let p ← tCreate (openGrants := false) (conformance := true)
  let grantAt (pat : String) : IO (Option Entity) := EntityCore.Store.getAt p.store (grantPathFor p.localPeer pat)
  let gEcho ← grantAt echo
  let gType ← grantAt "system/type"
  let mut scopedHeld := true
  -- (system/tree left this list 2026-12-07: max_scope alone is no grant scope, §6.2.)
  for pat in ["system/capability", "system/handler", "system/protocol/connect",
              "system/validate/dispatch-outbound"] do
    if (← grantAt pat).isNone then scopedHeld := false
  let rEcho ← rdSend p EntityCore.Peer.openGrantsScope echo "echo"
  let rType ← rdSend p EntityCore.Peer.openGrantsScope "system/type" "validate"
  let v ← EntityCore.Peer.validateOwnGrant p echo
  let bound ← EntityCore.Peer.serveBound p echo
  let wide := tokenWith [gV ["*"] ["*"] ["get", "put"]]
  let exec := make "system/protocol/execute"
    (.map [(.text "operation", .text "get"), (.text "uri", .text "system/tree"), (.text "resource", targetsV ["app/b2/x"])])
  let viaEcho ← EntityCore.Peer.callerPathAllowed p { exec, callerCap := some wide, pattern := echo }
    "get" (localAbs p "app/b2/x")
  let ownW ← EntityCore.Peer.ownWriteOk p echo (localAbs p "app/b2/x")
  -- a CALLER's register declaring no scope: the grant is written anyway, carrying `parent`
  let regG := [gV ["system/handler"] ["*"] ["register"], gV ["system/tree"] ["app/*"] ["get"]]
  let tReg ← r14Tok p clientSelf regG
  let reg ← r14Register p tReg "app/b2-none" none
  let gReg ← grantAt "app/b2-none"
  let regEmpty := match gReg.bind (field · "grants") with | some (.array []) => true | _ => false
  let regParent := match gReg.bind (bytesField · "minted_under") with | some h => baEq h tReg.1.hash | none => false
  -- ... and its grant removed, the absence is NOT accepted: 403, and its bound is a refusal
  unbindOwnGrant p "app/b2-none"
  let rReg ← rdSend p EntityCore.Peer.openGrantsScope "app/b2-none" "run"
  let regBound ← EntityCore.Peer.serveBound p "app/b2-none"
  let viaReg ← EntityCore.Peer.callerPathAllowed p { exec, callerCap := some wide, pattern := "app/b2-none" }
    "get" (localAbs p "app/b2/x")
  pure [
    ("B-2 a built-in declaring no scope (system/validate/echo) receives NO grant entity", gEcho.isNone, true),
    ("B-2 ... nor system/type", gType.isNone, true),
    ("B-2 antecedent: every built-in that declares a scope still holds its grant", scopedHeld, true),
    (s!"B-2 the absence is accepted for the compiled no-scope handler: echo -> 200 (got {rEcho})", rEcho.1 == 200, true),
    (s!"B-2 ... and system/type passes the grant step to its body: 501, not 403 (got {rType})",
      rType == (501, "unsupported_operation"), true),
    ("B-2 dispatch reads it as no grant (.ok none), never a minted stand-in",
      (match v with | .ok none => true | _ => false), true),
    ("B-2 its serve bound is EMPTY, never absent and never \"no ceiling\"",
      (match bound with | some [] => true | _ => false), true),
    ("B-2 a covering caller directs it nowhere: check_caller_path refused", viaEcho, false),
    ("B-2 it holds no authority of its own: an own write is refused", ownW, false),
    (s!"B-2 a CALLER's register declaring no scope -> 200 (got {reg})", reg.1 == 200, true),
    ("B-2 ... its grant IS written, EMPTY", regEmpty, true),
    ("B-2 ... carrying `minted_under` = the presented capability (the revocation link, B C-10)", regParent, true),
    -- RE-DERIVED 2026-12-07 (K-07f K8, our drift 1; §6.1 *No runnable body*, §6.8 item 1's
    -- exception keyed on the handler's own fields): the handler has no expression_path and no
    -- internal_scope, so its absent grant admits nothing and, with no body bound, it answers 501
    -- after check_permission. BEFORE: 403 permission_denied, and a refusal bound (none).
    (s!"B-2 that grant unbound -> 501 unsupported_operation (no runnable body), not dispatched (got {rReg})",
      rReg == (501, "unsupported_operation"), true),
    ("B-2 ... and its serve bound is EMPTY (admits nothing), never \"no ceiling\"",
      (match regBound with | some [] => true | _ => false), true),
    ("B-2 ... a covering caller directs it nowhere", viaReg, false) ]


/-- This peer's render of the DRAFT 7 EXECUTE / EXECUTE_RESPONSE types (pinned drift
targets; no shared corpus carries these yet). Both equal the candidate oracle's render at
go 8dab8b9 (its type_system_protocol_execute{,_response}_match, K-29-1 census).
RE-PINNED 2026-11-19 (EXTENSION-DURABILITY retired): `durability_request` / `durability` removed
from the renders; the new values are the candidate oracle's spec-side render as its
`type_system_protocol_execute{,_response}_match` WARNs printed them ("local:"). BEFORE:
`0043e084…` / `0010774a…`.
RE-PINNED 2026-11-27 (arch -27-a §3.2, core §3.3): EXECUTE_RESPONSE publishes the optional
`budget_consumed: primitive/uint`; the new value equals go's render and the candidate oracle's
render of the spec's block (go 14ac2151). BEFORE (without it):
`005dc73695f627e973941adcd3dac079ec0892829cd58807a06ff2c529426415c2`.
RE-PINNED 2026-11-29 (0.8.3.40): EXECUTE loses `once`. BEFORE: `000168a5…`. -/
def K29_EXEC_TYPE_HASH : String := "00002dedb60f351934055a460a9983f262ab6e53036bd45196b683d4a77775f7a3"
def K29_RESP_TYPE_HASH : String := "00defe1d0dc4513a61c6d23e8a42bdcfb73cadda556a4613d10adac1f864fd7a3c"

-- ── K-29-1: carried-request DRAFT 7 on `ecs` (post-0.8.3.26 proposal A, §3, §3a, §3.1,
-- §6.3 put step 1, §4.2a replaced, §4.2b item 2; tools/spike/k29/DESIGN.md) ─────────────
-- Every row names the rule it measures; the PLANT lines are the defects that were executed
-- against these rows (K-29-1 carry report).

/-- `e` with `extra` data members set (replacing a member of the same name). -/
def k29With (e : Entity) (extra : List (String × Value)) : Entity :=
  match e.data with
  | .map kvs =>
    let keep := kvs.filter (fun kv => match kv.1 with
      | .text k => !(extra.any (·.1 == k)) | _ => true)
    make e.typ (.map (keep ++ extra.map (fun kv => (.text kv.1, kv.2))))
  | _ => e

/-- A signed echo EXECUTE authored by `k` at `peer`, holding a token minted for `grantee`
with `grants`, with `extra` EXECUTE members; signed by `signer` (default `k`). -/
def k29Req (peer : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (extra : List (String × Value) := [])
    (grantee : EntityCore.Identity.Self := k) (grants : List Value := EntityCore.Peer.openGrantsScope)
    (signer : EntityCore.Identity.Self := k) (rid : String := "k29") (rel : String := "system/validate/echo")
    (op : String := "echo") : Envelope :=
  let (cap, capSig) := EntityCore.Peer.mintTokenAt peer 1 grantee.identityHash none none grants
  let exec := k29With (tExec rid (localAbs peer rel) op
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) k.identityHash (some cap.hash)) extra
  let sg := EntityCore.Identity.signEntity signer exec
  { root := exec, included := [ (k.identityHash, k.peerEntity), (sg.hash, sg), (cap.hash, cap),
      (capSig.hash, capSig), (peer.identity.identityHash, peer.identity.peerEntity) ] }

def k29Hex (b : ByteArray) : String := hex b

/-- The (status, code) of a decode at the receive boundary, through the FRAME decoder. -/
def k29Decode (v : Value) : Nat × String :=
  match EntityCore.Wire.envelopeOfPayloadE (EntityCore.Codec.encode v) with
  | .ok _ => (200, "decoded")
  | .error c => EntityCore.Wire.preAdmissionRefusal c

/-- A wire entity map with `ch` as its content_hash (`none` = omitted) and `extra` keys. -/
def k29EntV (e : Entity) (ch : Option ByteArray := some e.hash) (extra : List (Value × Value) := []) : Value :=
  .map ([(.text "type", .text e.typ), (.text "data", e.data)]
        ++ (match ch with | some h => [(.text "content_hash", .bytes h)] | none => []) ++ extra)

/-- An honest envelope's wire Value with `rootV` as its root map and `inc` as its
included map entries (`none` = no `included` key) and `extra` envelope keys. -/
def k29EnvV (rootV : Value) (inc : Option (List (Value × Value))) (extra : List (Value × Value) := []) : Value :=
  .map ([(.text "root", rootV)] ++ (match inc with | some l => [(.text "included", .map l)] | none => []) ++ extra)

def k29IncV (env : Envelope) : List (Value × Value) :=
  env.included.map (fun ke => (.bytes ke.1, toCbor ke.2))

def k29Codec : IO (List (String × Bool × Bool)) := do
  -- (1) the name's known-answer vector (go -16-a §4; DESIGN.md), by THIS peer's codec.
  -- PLANT N1: hash the root alone (no included keys) in envelopeNamePreimage.
  let kRoot := make "test/request-name" (.map [(.text "n", .uint 1)])
  let kA := make "test/a" (.map [(.text "n", .uint 2)])
  let kB := make "test/b" (.map [(.text "n", .uint 3)])
  let kEnv : Envelope := { root := kRoot, included := [(kB.hash, kB), (kA.hash, kA)] }
  let pre := EntityCore.Model.envelopeNamePreimage kEnv
  let preHex := "83582100b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9"
    ++ "582100223f069cbbea516891fe5e87bbf16e4d7a579dffbc02f3339cfda371e224972e"
    ++ "58210084f9038104a97b80e10a600e6d4fb2c25182aa0f3f1800b5ae67a860f1345e38"
  let nameHex := "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d"
  -- (2) the key order at go's pair: a 33-byte 0x00 0xff… key and a 49-byte 0x00 0x00… key.
  -- Length first puts the 33-byte key first; a content-bytewise sort would not.
  -- PLANT N2: compare the raw keys bytewise in ecfKeyLt.
  let k33 := ByteArray.mk (#[0x00] ++ Array.replicate 32 0xff)
  let k49 := ByteArray.mk (#[0x00] ++ Array.replicate 48 0x00)
  let oEnv : Envelope := { root := kRoot, included := [(k49, kA), (k33, kB)] }
  let oPre := EntityCore.Model.envelopeNamePreimage oEnv
  let oOrder := match EntityCore.Codec.decode oPre with
    | .ok (.array [.bytes r, .bytes x, .bytes y]) => baEq r kRoot.hash && baEq x k33 && baEq y k49
    | _ => false
  -- (3) the encoder (F122): an envelope with no included entries is a ONE-entry map.
  -- PLANT E1: write `included` unconditionally in envelopeToCbor.
  let bare : Envelope := { root := kRoot, included := [] }
  let bareV := EntityCore.Codec.decode (EntityCore.Wire.payloadOfEnvelope bare)
  let bareOne := match bareV with | .ok (.map [(.text "root", _)]) => true | _ => false
  let fullTwo := match EntityCore.Codec.decode (EntityCore.Wire.payloadOfEnvelope kEnv) with
    | .ok (.map kvs) => kvs.length == 2 | _ => false
  let dupEnv : Envelope := { root := kRoot, included := [(kA.hash, kA), (kA.hash, kA)] }
  let dupOne := match EntityCore.Codec.decode (EntityCore.Wire.payloadOfEnvelope dupEnv) with
    | .ok v => (match mapGet v "included" with | some (.map l) => l.length == 1 | _ => false)
    | _ => false
  -- (4) the closed wrapper (F121), at the receive boundary. R = an honest envelope.
  -- PLANT W1: drop the envelope-key test; W2: drop wireEntityShape on the root;
  -- W3: drop it on included values; W4: accept `included: {}`.
  let rEnv : Envelope := { root := kRoot, included := [(kA.hash, kA)] }
  let rootV := toCbor kRoot
  let inc := k29IncV rEnv
  let honest := k29Decode (k29EnvV rootV (some inc))
  let ir : Nat × String := (400, "invalid_request")
  let w1 := k29Decode (k29EnvV rootV (some inc) [(.text "extra", .uint 1)])
  let w1i := k29Decode (k29EnvV rootV (some inc) [(.uint 7, .uint 1)])
  let w1b := k29Decode (.map [(.bytes "root".toUTF8, rootV), (.text "included", .map inc)])
  let w1r := k29Decode (.map [(.uint 0, rootV), (.text "included", .map inc)])
  let w2 := k29Decode (k29EnvV (k29EntV kRoot (some kRoot.hash) [(.text "x", .uint 1)]) (some inc))
  let w3 := k29Decode (k29EnvV rootV (some [(.bytes kA.hash, k29EntV kA (some kA.hash) [(.text "x", .uint 1)])]))
  let w4 := k29Decode (k29EnvV rootV (some []))
  let w5 := k29Decode (.map [(.text "root", rootV), (.text "included", .array [])])
  let w6 := k29Decode (k29EnvV rootV (some [(.text "k", toCbor kA)]))
  let w7 := k29Decode (.map [(.text "included", .map inc)])
  -- the wrapper is closed only AT the frame: an envelope held in `data` stays open
  let nested := make "primitive/any" (.map [(.text "env", .map [(.text "root", rootV), (.text "extra", .uint 1)])])
  let wOpen := k29Decode (k29EnvV (toCbor nested) none)
  -- (5) put step 1 (F119): the root is a core/entity.
  -- PLANT F1: compute a missing content_hash in wireEntityE (the pre-F119 behaviour).
  let f1 := k29Decode (k29EnvV (k29EntV kRoot none [(.text "pad", .uint 0)]) (some inc))
  let f1b := k29Decode (k29EnvV (.map [(.text "type", .text kRoot.typ), (.text "data", kRoot.data)]) (some inc))
  let eT := make "" (.map [])
  let f2 := k29Decode (k29EnvV (k29EntV eT) (some inc))
  let f3 := k29Decode (k29EnvV (.map [(.text "type", .uint 3), (.text "data", .map []), (.text "content_hash", .bytes kRoot.hash)]) (some inc))
  let f4 := k29Decode (k29EnvV (.map [(.text "type", .text "x"), (.text "dat", .map []), (.text "content_hash", .bytes kRoot.hash)]) (some inc))
  let f5 := k29Decode (k29EnvV (.map [(.text "type", .text kRoot.typ), (.text "data", kRoot.data), (.text "content_hash", .text "h")]) (some inc))
  -- (6) the DRAFT 7 width rule on the root's content_hash and on an included key.
  -- PLANT H1: check the length before the code (a 0x02 at 33 bytes then reads invalid_request);
  -- H2: accept a non-minimal varint (decode it leniently).
  let withHash (h : ByteArray) := k29Decode (k29EnvV (k29EntV kRoot (some h)) (some inc))
  let digest32 := Array.replicate 32 (0x11 : UInt8)
  let us : Nat × String := (400, "unsupported_content_hash_format")
  let h02_33 := withHash (ByteArray.mk (#[0x02] ++ digest32))
  let h02_65 := withHash (ByteArray.mk (#[0x02] ++ Array.replicate 64 0x11))
  let h7f_33 := withHash (ByteArray.mk (#[0x7f] ++ digest32))
  let hByte := withHash (ByteArray.mk #[0x00])
  let h02Byte := withHash (ByteArray.mk #[0x02])
  let h00_32 := withHash (ByteArray.mk (#[0x00] ++ Array.replicate 31 0x11))
  let hNonMin := withHash (ByteArray.mk (#[0x80, 0x00] ++ digest32))
  let hTrunc := withHash (ByteArray.mk #[0x80])
  let hEmpty := withHash ByteArray.empty
  let hLong := withHash (kRoot.hash.push 0x00)
  let kUs := k29Decode (k29EnvV rootV (some [(.bytes (ByteArray.mk (#[0x02] ++ digest32)), toCbor kA)]))
  let kNonMin := k29Decode (k29EnvV rootV (some [(.bytes (ByteArray.mk (#[0x80, 0x00] ++ digest32)), toCbor kA)]))
  let kShort := k29Decode (k29EnvV rootV (some [(.bytes (ByteArray.mk #[0x00]), toCbor kA)]))
  -- (7) binding: hash_mismatch
  let wrong := ByteArray.mk (kRoot.hash.data.set! 32 (kRoot.hash.data[32]! ^^^ 0x01))
  let bRoot := withHash wrong
  let bKey := k29Decode (k29EnvV rootV (some [(.bytes kB.hash, toCbor kA)]))
  -- (8) the served type definitions (§3.2, §3.3 as DRAFT 7 amends them).
  let typeField (t f : String) : Option Value :=
    match EntityCore.TypeDefs.coreTypes.lookup t with
    | some d => (mapGet d "fields").bind (mapGet · f)
    | none => none
  let isRefOpt (v : Option Value) (r : String) : Bool := match v with
    | some fv => (match mapGet fv "type_ref", mapGet fv "optional" with
      | some (.text x), some (.bool true) => x == r | _, _ => false)
    | none => false
  pure [
    (s!"K29 name KAT: the preimage is 106 B and byte-identical (got {pre.size} B)", pre.size == 106 && k29Hex pre == preHex, true),
    (s!"K29 name KAT: name = 0012fb05…2fc2d (got {k29Hex (envelopeName kEnv)})", k29Hex (envelopeName kEnv) == nameHex, true),
    ("K29 name KAT: the name does not depend on the order `included` is listed in",
      baEq (envelopeName kEnv) (envelopeName { kEnv with included := kEnv.included.reverse }), true),
    ("K29 key order: the 33-byte 0x00 0xff.. key sorts BEFORE the 49-byte 0x00 0x00.. key (length first)",
      EntityCore.Model.ecfKeyLt k33 k49 && !EntityCore.Model.ecfKeyLt k49 k33, true),
    ("K29 key order: the name's preimage lists [root, k33, k49]", oOrder, true),
    ("K29 name: a different included set is a different name", baEq (envelopeName kEnv) (envelopeName rEnv), false),
    ("K29 F122 encoder: an envelope with no included entries encodes as a ONE-entry map {root}", bareOne, true),
    ("K29 F122 encoder control: with entries it is {root, included}", fullTwo, true),
    ("K29 encoder: a key listed twice is written once (`included` is a map)", dupOne, true),
    ("K29 F121 control: the honest envelope decodes", honest == (200, "decoded"), true),
    (s!"K29 F121 (1) an extra TEXT key in the envelope map -> 400 invalid_request (got {w1})", w1 == ir, true),
    (s!"K29 F121 (1) an extra INTEGER key in the envelope map -> 400 invalid_request (got {w1i})", w1i == ir, true),
    (s!"K29 F121 a BYTE-STRING key spelling root is not root -> 400 invalid_request (got {w1b})", w1b == ir, true),
    (s!"K29 F121 an INTEGER key in root's place -> 400 invalid_request (got {w1r})", w1r == ir, true),
    (s!"K29 F121 (2) an extra key in the root entity map -> 400 invalid_request (got {w2})", w2 == ir, true),
    (s!"K29 F121 (3) an extra key in one included entity map -> 400 invalid_request (got {w3})", w3 == ir, true),
    (s!"K29 F121 (4) `included: {"{}"}` -> 400 invalid_request (got {w4})", w4 == ir, true),
    (s!"K29 F121 `included` not a map -> 400 invalid_request (got {w5})", w5 == ir, true),
    (s!"K29 F121 a non-bytes `included` key -> 400 invalid_request (got {w6})", w6 == ir, true),
    (s!"K29 F121 no root -> 400 invalid_request (got {w7})", w7 == ir, true),
    (s!"K29 F121 an envelope held inside `data` stays OPEN (content) -> decodes (got {wOpen})", wOpen == (200, "decoded"), true),
    (s!"K29 F119 a root with no content_hash (padded to 3 keys) -> 400 invalid_request, never computed (got {f1})", f1 == ir, true),
    (s!"K29 F119 a root of {"{type, data}"} only -> 400 invalid_request (got {f1b})", f1b == ir, true),
    (s!"K29 put step 1: an EMPTY type -> 400 invalid_request (got {f2})", f2 == ir, true),
    (s!"K29 put step 1: a type that is not text -> 400 invalid_request (got {f3})", f3 == ir, true),
    (s!"K29 put step 1: no data -> 400 invalid_request (got {f4})", f4 == ir, true),
    (s!"K29 put step 1: a content_hash that is not a byte string -> 400 invalid_request (got {f5})", f5 == ir, true),
    (s!"K29 width: 0x02 at 33 bytes -> 400 unsupported_content_hash_format, NOT invalid_request (got {h02_33})", h02_33 == us, true),
    (s!"K29 width: 0x02 at 65 bytes -> unsupported (got {h02_65})", h02_65 == us, true),
    (s!"K29 width: an unallocated code 0x7f at 33 bytes -> unsupported (got {h7f_33})", h7f_33 == us, true),
    (s!"K29 width: the format byte 0x00 alone -> 400 invalid_request (got {hByte})", hByte == ir, true),
    (s!"K29 width: a code we do not run with an EMPTY digest (0x02 alone) -> 400 invalid_request (got {h02Byte})", h02Byte == ir, true),
    (s!"K29 width: 0x00 at 32 bytes total -> 400 invalid_request (got {h00_32})", h00_32 == ir, true),
    (s!"K29 width: 0x00 at 34 bytes total -> 400 invalid_request (got {hLong})", hLong == ir, true),
    (s!"K29 width: a NON-MINIMAL varint 0x80 0x00 -> 400 invalid_request (got {hNonMin})", hNonMin == ir, true),
    (s!"K29 width: a truncated varint 0x80 -> 400 invalid_request (got {hTrunc})", hTrunc == ir, true),
    (s!"K29 width: an empty content_hash -> 400 invalid_request (got {hEmpty})", hEmpty == ir, true),
    (s!"K29 width on an included KEY: 0x02 at 33 bytes -> unsupported (got {kUs})", kUs == us, true),
    (s!"K29 width on an included KEY: non-minimal 0x80 0x00 -> 400 invalid_request (got {kNonMin})", kNonMin == ir, true),
    (s!"K29 width on an included KEY: the format byte alone -> 400 invalid_request (got {kShort})", kShort == ir, true),
    (s!"K29 binding: a root whose 0x00 content_hash does not bind -> 400 hash_mismatch (got {bRoot})", bRoot == (400, "hash_mismatch"), true),
    (s!"K29 binding: a mis-keyed included entry -> 400 hash_mismatch (got {bKey})", bKey == (400, "hash_mismatch"), true),
    ("K29 type: EXECUTE declares expires_at, primitive/uint, optional",
      isRefOpt (typeField "system/protocol/execute" "expires_at") "primitive/uint", true),
    ("K29 type: EXECUTE does not declare once (0.8.3.40: once left the core)",
      (typeField "system/protocol/execute" "once").isNone, true),
    ("K29 type: EXECUTE declares audience, system/peer-id, optional (0.8.3.26 §3.2; was missing)",
      isRefOpt (typeField "system/protocol/execute" "audience") "system/peer-id", true),
    ("K29 type: EXECUTE_RESPONSE declares request, system/hash, optional",
      isRefOpt (typeField "system/protocol/execute/response" "request") "system/hash", true),
    (s!"K29 type hash pin: system/protocol/execute ({typeHashOf "system/protocol/execute"})",
      typeHashOf "system/protocol/execute" == K29_EXEC_TYPE_HASH, true),
    (s!"K29 type hash pin: system/protocol/execute/response ({typeHashOf "system/protocol/execute/response"})",
      typeHashOf "system/protocol/execute/response" == K29_RESP_TYPE_HASH, true) ]

/-- The in-process dispatch rows: §5.2's new order, the carried request, and `once` as an
unknown member (0.8.3.40: it left the core, so every `once` row is served as if it were absent;
until 2026-11-29 these rows expected §4.2b's refusals). -/
def k29Dispatch : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let now := (← EntityCore.Net.nowMs ()).toNat
  let S := EntityCore.Capability.SKEW_S_MS
  let fut : Value := .uint (UInt64.ofNat (now + 60000))
  let past : Value := .uint (UInt64.ofNat (now - S - 5000))
  let inSkew : Value := .uint (UInt64.ofNat (now - S + 20000))
  let send (e : Envelope) : IO (Nat × String) := do dAns peer (← establishedConn clientSelf) e
  let treeOnly := [gV ["system/tree"] ["*"] ["get"]]
  -- the carried request: authored by ySelf, carried on clientSelf's session
  -- PLANT C1: restore 401 not_session_author for an author that is not the session's peer.
  let cOk ← send (k29Req peer ySelf [("expires_at", fut)])
  -- PLANT C2: drop the unprotected-needs-expires_at structure refusal.
  let cNoExp ← send (k29Req peer ySelf)
  -- PLANT C3: drop the deadline check.
  let cExp ← send (k29Req peer ySelf [("expires_at", past)])
  let cSkew ← send (k29Req peer ySelf [("expires_at", inSkew)])
  -- PLANT C4: judge the deadline BEFORE the signature.
  let cExpBadSig ← send (k29Req peer ySelf [("expires_at", past)] (signer := xSelf))
  -- PLANT C5: judge the deadline AFTER the capability.
  let cExpOut ← send (k29Req peer ySelf [("expires_at", past)] (grants := treeOnly))
  -- M-2: the carrier's authority is never lent — ySelf presents the SESSION PEER's token
  let cLent ← send (k29Req peer ySelf [("expires_at", fut)] (grantee := clientSelf))
  -- structure before signature: unprotected, no expires_at, bad signature -> 400
  let cNoExpBadSig ← send (k29Req peer ySelf (signer := xSelf))
  -- the session's own peer
  let oNoExp ← send (k29Req peer clientSelf)
  let oFut ← send (k29Req peer clientSelf [("expires_at", fut)])
  let oExp ← send (k29Req peer clientSelf [("expires_at", past)])
  -- once: an unknown member (§2.10). PLANT O1: restore the once step (in-scope reads 501).
  let onceIn ← send (k29Req peer clientSelf [("expires_at", fut), ("once", .bool true)])
  let onceCarried ← send (k29Req peer ySelf [("expires_at", fut), ("once", .bool true)])
  let onceOut ← send (k29Req peer clientSelf [("expires_at", fut), ("once", .bool true)] (grants := treeOnly))
  let onceNoExp ← send (k29Req peer clientSelf [("once", .bool true)])
  let onceExp ← send (k29Req peer clientSelf [("expires_at", past), ("once", .bool true)])
  let onceFalse ← send (k29Req peer ySelf [("expires_at", fut), ("once", .bool false)])
  let naOnce : Envelope :=
    { root := make "system/protocol/execute" (.map [(.text "request_id", .text "k29n"), (.text "uri", .text (localAbs peer "system/validate/echo")),
        (.text "operation", .text "echo"), (.text "once", .bool true), (.text "expires_at", fut),
        (.text "params", toCbor (make "primitive/any" (.map [])))]), included := [] }
  let onceNoAuthor ← send naOnce
  let renewOnce ← send { root := make "system/protocol/execute" (.map [(.text "request_id", .text "k29r"),
      (.text "uri", .text "system/protocol/connect"), (.text "operation", .text "renew"), (.text "once", .bool true),
      (.text "params", toCbor (make "primitive/any" (.map [])))]), included := [] }
  -- fields that do not type (structure): PLANT T1: drop executeFieldsTyped.
  let tExp ← send (k29Req peer clientSelf [("expires_at", .text "soon")])
  -- `once: 1` is not typed: `once` is no longer a member (PLANT T2: type it as a bool again).
  let tOnce ← send (k29Req peer clientSelf [("once", .uint 1)])
  let tOp ← send (k29Req peer clientSelf [("operation", .uint 5)])
  -- K-2 absence at the verifier: a proof with neither `channel` nor `declarations` holds
  let bareProof := make "system/protocol/connect/session-proof"
    (.map [(.text "role", .text "initiator"), (.text "peer_id", .text clientSelf.peerId), (.text "binding", .bytes testH)])
  pure [
    (s!"K29 carried: another author's request on the session, with expires_at, under ITS OWN capability -> 200 (got {cOk})", cOk.1 == 200, true),
    (s!"K29 carried: no expires_at -> 400 invalid_request (unprotected) (got {cNoExp})", cNoExp == (400, "invalid_request"), true),
    (s!"K29 carried: past expires_at + S -> 403 request_expired (got {cExp})", cExp == (403, "request_expired"), true),
    (s!"K29 deadline: past expires_at but within S -> not yet expired, 200 (got {cSkew})", cSkew.1 == 200, true),
    (s!"K29 order: expired AND a bad signature -> 401 authentication_failed (a forgery first) (got {cExpBadSig})",
      cExpBadSig == (401, "authentication_failed"), true),
    (s!"K29 order: expired, validly signed, outside its capability -> 403 request_expired (got {cExpOut})",
      cExpOut == (403, "request_expired"), true),
    (s!"K29 M-2: a carried request presenting the SESSION PEER's grant is refused 403 (got {cLent})",
      cLent == (403, "capability_denied"), true),
    (s!"K29 order: structure before signature — unprotected, no expires_at, bad signature -> 400 (got {cNoExpBadSig})",
      cNoExpBadSig == (400, "invalid_request"), true),
    (s!"K29 own session peer: no expires_at -> 200 (protected by the channel) (got {oNoExp})", oNoExp.1 == 200, true),
    (s!"K29 own session peer: a future expires_at -> 200 (got {oFut})", oFut.1 == 200, true),
    (s!"K29 own session peer: past expires_at + S -> 403 request_expired (judged by the same rule) (got {oExp})", oExp == (403, "request_expired"), true),
    (s!"K29 once: in scope, with expires_at -> 200, an unknown member ignored (got {onceIn})", onceIn.1 == 200, true),
    (s!"K29 once: a carried request with once -> 200, as without it (got {onceCarried})", onceCarried.1 == 200, true),
    (s!"K29 once: outside its capability -> 403, as without it (got {onceOut})", onceOut == (403, "capability_denied"), true),
    (s!"K29 once: own request, no expires_at -> 200, as without it (got {onceNoExp})", onceNoExp.1 == 200, true),
    (s!"K29 once: past expires_at -> 403 request_expired, as without it (got {onceExp})", onceExp == (403, "request_expired"), true),
    (s!"K29 once: false -> 200 (got {onceFalse})", onceFalse.1 == 200, true),
    (s!"K29 once: on an EXECUTE with no author -> 401 authentication_failed, as without it (got {onceNoAuthor})", onceNoAuthor == (401, "authentication_failed"), true),
    (s!"K29 once: on a session operation (renew, no author) -> 200, served (§4.7 step 4 no longer refuses it) (got {renewOnce})", renewOnce.1 == 200, true),
    (s!"K29 structure: expires_at not a uint -> 400 invalid_request (got {tExp})", tExp == (400, "invalid_request"), true),
    (s!"K29 structure: once: 1 is an unknown member, not typed -> 200 (got {tOnce})", tOnce.1 == 200, true),
    (s!"K29 structure: an integer operation -> 400 invalid_request (got {tOp})", tOp == (400, "invalid_request"), true),
    ("FOLD-K §4.6 step 1: a proof with neither channel nor declarations FAILS (absence accepted no more)",
      (EntityCore.Peer.proofChannelDeclarationsFault bareProof (make "x" (.map []))).isSome, true) ]

/-- Read one frame and say (status, code, named-as, signed-by-peer). -/
def k29Ans (peer : EntityCore.Peer.Peer) (e : Option Envelope) : Nat × String × Option ByteArray × Bool :=
  match e with
  | some env => let (st, code) := frameAnswer (some env)
      (st, code, bytesField env.root "request", EntityCore.Transport.signedBy peer.identity.peerEntity env)
  | none => (0, "NO FRAME", none, false)

def k29WriteV (c : SessionIO) (v : Value) : IO Unit := do
  let p := EntityCore.Codec.encode v
  cRaw c (EntityCore.Net.be32 p.size ++ p)

def k29NameIs (a : Option ByteArray) (b : ByteArray) : Bool := match a with | some x => baEq x b | none => false

/-- The responder on the wire: every response signed, and named only past the boundary. -/
def k29Wire : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  -- authenticate's own response: signed and named
  let (c0, _) ← peerSession peer
  let auth := authEnvFor clientSelf c0.binding
  cWrite c0 auth
  let aAns := k29Ans peer ((← within 3000 (cRead c0)).getD none)
  -- renew: a session operation, no author — signed and named
  let renew : Envelope := { root := make "system/protocol/execute" (.map [(.text "request_id", .text "k29-renew"),
      (.text "uri", .text "system/protocol/connect"), (.text "operation", .text "renew"),
      (.text "params", toCbor (make "primitive/any" (.map [])))]), included := [] }
  cWrite c0 renew
  let rAns := k29Ans peer ((← within 3000 (cRead c0)).getD none)
  cClose c0
  -- R and its copies on one established session
  let c ← estSession peer
  let R := k29Req peer clientSelf (rid := "k29-R")
  let rootV := toCbor R.root
  let inc := k29IncV R
  let copy (v : Value) : IO (Nat × String × Option ByteArray × Bool) := do
    k29WriteV c v
    pure (k29Ans peer ((← within 3000 (cRead c)).getD none))
  -- PLANT S1 (the §9 F121 plant): name every response to a frame that DECODES as CBOR
  -- (decode that drops unknown keys) — (1)-(3) are then named as R.
  let c1 ← copy (k29EnvV rootV (some inc) [(.text "extra", .uint 1)])
  let c2 ← copy (k29EnvV (k29EntV R.root (some R.root.hash) [(.text "x", .uint 1)]) (some inc))
  let c3 ← copy (k29EnvV rootV (some (match inc with
      | (k, _) :: rest => (k, k29EntV R.included.head!.2 (some R.included.head!.2.hash) [(.text "x", .uint 1)]) :: rest
      | [] => [])))
  let c4 ← copy (k29EnvV rootV (some []))
  let w02 ← copy (k29EnvV (k29EntV R.root (some (ByteArray.mk (#[0x02] ++ Array.replicate 32 0x11)))) (some inc))
  let wByte ← copy (k29EnvV (k29EntV R.root (some (ByteArray.mk #[0x00]))) (some inc))
  let noHash ← copy (k29EnvV (.map [(.text "type", .text R.root.typ), (.text "data", R.root.data)]) (some inc))
  let badHash ← copy (k29EnvV (k29EntV R.root (some (ByteArray.mk (R.root.hash.data.set! 32 (R.root.hash.data[32]! ^^^ 1))))) (some inc))
  let misKey ← copy (k29EnvV rootV (some (match inc with
      | (_, v) :: rest => (.bytes (make "primitive/any" (.map [(.text "q", .uint 9)])).hash, v) :: rest
      | [] => [])))
  -- non-canonical: the whole frame under a tag
  let pR := EntityCore.Wire.payloadOfEnvelope R
  let tagged := ByteArray.mk #[0xc0] ++ pR
  cRaw c (EntityCore.Net.be32 tagged.size ++ tagged)
  let nonCanon := k29Ans peer ((← within 3000 (cRead c)).getD none)
  -- past the boundary: an integer operation, the broken copy, a third root type -> NAMED
  -- PLANT S2: name a refusal by the ROOT's hash.
  let intOp := k29Req peer clientSelf [("operation", .uint 5)] (rid := "k29-int")
  cWrite c intOp
  let intAns := k29Ans peer ((← within 3000 (cRead c)).getD none)
  -- F120 the broken copy: R with its author's signature altered (re-keyed, so it binds)
  let sgR := (R.included.find? (fun kv => kv.2.typ == "system/signature"
    && (match bytesField kv.2 "target" with | some t => baEq t R.root.hash | none => false))).map (·.2)
  let broken : Envelope := match sgR with
    | some sg =>
      let bad := make "system/signature" (.map [(.text "target", .bytes R.root.hash),
        (.text "signer", .bytes clientSelf.identityHash), (.text "algorithm", .text "ed25519"),
        (.text "signature", .bytes (EntityCore.Crypto.ed25519Sign xSelf.priv R.root.hash))])
      { R with included := (R.included.filter (fun kv => !baEq kv.1 sg.hash)) ++ [(bad.hash, bad)] }
    | none => R
  cWrite c broken
  let brokenAns := k29Ans peer ((← within 3000 (cRead c)).getD none)
  let other : Envelope := { root := make "test/other" (.map [(.text "request_id", .text "k29-o")]), included := [] }
  cWrite c other
  let otherAns := k29Ans peer ((← within 3000 (cRead c)).getD none)
  -- and R itself: its answer is the one named R
  cWrite c R
  let rRAns := k29Ans peer ((← within 3000 (cRead c)).getD none)
  -- a handler refusal (403) past the boundary
  let out := k29Req peer clientSelf (grants := [gV ["system/tree"] ["*"] ["get"]]) (rid := "k29-403")
  cWrite c out
  let outAns := k29Ans peer ((← within 3000 (cRead c)).getD none)
  cClose c
  -- 503 session_closing, through the reader: signed and named
  let (s5, c5) ← loopPair
  let conn5 ← establishedConn
  let cio5 ← EntityCore.Transport.ConnIO.new s5 (some peer.identity) (some conn5.remotePeer)
  conn5.closing.set true
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio5 (EntityCore.Transport.answerExecute peer conn5 cio5)) .dedicated
  let e5 := k29Req peer clientSelf (rid := "k29-503")
  cWrite c5 e5
  let a503 := k29Ans peer ((← within 3000 (cRead c5)).getD none)
  cClose c5
  -- (a2) the transport ends mid-frame with our write side open: the best-effort coded frame,
  -- signed, naming nothing. PLANT A1: send it unsigned (writeFramed instead of writeResponse).
  let (s6, c6) ← loopPair
  let conn6 ← establishedConn
  let cio6 ← EntityCore.Transport.ConnIO.new s6 (some peer.identity) (some conn6.remotePeer)
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio6 (EntityCore.Transport.answerExecute peer conn6 cio6)) .dedicated
  cRaw c6 (EntityCore.Net.be32 100 ++ ByteArray.mk (Array.replicate 10 0x00))
  EntityCore.Net.tcpShutdown c6.fd 1
  let aTr := k29Ans peer ((← within 3000 (cRead c6)).getD none)
  cClose c6
  let ir := (400, "invalid_request")
  let refusedUnnamed (a : Nat × String × Option ByteArray × Bool) (want : Nat × String) : Bool :=
    (a.1, a.2.1) == want && a.2.2.1.isNone && a.2.2.2
  let namedAs (a : Nat × String × Option ByteArray × Bool) (n : ByteArray) : Bool := k29NameIs a.2.2.1 n && a.2.2.2
  pure [
    (s!"K29 §3a authenticate's response is signed by the responder and names the authenticate envelope ({aAns.1})",
      aAns.1 == 200 && namedAs aAns (envelopeName auth), true),
    (s!"K29 §3a renew's response is signed and named ({rAns.1} {rAns.2.1})", rAns.1 == 200 && namedAs rAns (envelopeName renew), true),
    (s!"K29 F121 wire (1) extra envelope key -> signed 400 invalid_request, NO request ({c1.1} {c1.2.1})", refusedUnnamed c1 ir, true),
    (s!"K29 F121 wire (2) extra root-entity key -> signed 400 invalid_request, NO request ({c2.1} {c2.2.1})", refusedUnnamed c2 ir, true),
    (s!"K29 F121 wire (3) extra included-entity key -> signed 400 invalid_request, NO request ({c3.1} {c3.2.1})", refusedUnnamed c3 ir, true),
    (s!"K29 F121 wire (4) R's root alone with included: {"{}"} -> signed 400 invalid_request, NO request ({c4.1} {c4.2.1})", refusedUnnamed c4 ir, true),
    (s!"K29 width wire: 0x02 at 33 bytes -> signed 400 unsupported_content_hash_format, NO request ({w02.2.1})",
      refusedUnnamed w02 (400, "unsupported_content_hash_format"), true),
    (s!"K29 width wire: the format byte alone -> signed 400 invalid_request, NO request ({wByte.2.1})", refusedUnnamed wByte ir, true),
    (s!"K29 F119 wire: a root with no content_hash -> signed 400 invalid_request, NO request, never run ({noHash.1} {noHash.2.1})", refusedUnnamed noHash ir, true),
    (s!"K29 wire: a root failing its hash -> signed 400 hash_mismatch, NO request ({badHash.2.1})", refusedUnnamed badHash (400, "hash_mismatch"), true),
    (s!"K29 wire: a mis-keyed included entry -> signed 400 hash_mismatch, NO request ({misKey.2.1})", refusedUnnamed misKey (400, "hash_mismatch"), true),
    (s!"K29 F118 wire: a non-canonical frame -> signed 400 non_canonical_ecf, NO request ({nonCanon.2.1})", refusedUnnamed nonCanon (400, "non_canonical_ecf"), true),
    (s!"K29 F114 wire: an integer operation passes the boundary -> 400 invalid_request NAMED as its envelope ({intAns.1} {intAns.2.1})",
      (intAns.1, intAns.2.1) == ir && namedAs intAns (envelopeName intOp), true),
    (s!"K29 F120 the broken copy -> 401 named as the COPY's envelope ({brokenAns.1} {brokenAns.2.1})",
      (brokenAns.1, brokenAns.2.1) == (401, "authentication_failed") && namedAs brokenAns (envelopeName broken), true),
    ("K29 F120 ... and the copy's name is not R's", baEq (envelopeName broken) (envelopeName R), false),
    (s!"K29 a third root type passes the boundary -> 400 invalid_request NAMED ({otherAns.1} {otherAns.2.1})",
      (otherAns.1, otherAns.2.1) == ir && namedAs otherAns (envelopeName other), true),
    (s!"K29 R's own answer is 200, signed, named R ({rRAns.1})", rRAns.1 == 200 && namedAs rRAns (envelopeName R), true),
    (s!"K29 a handler-chain refusal (403) is signed and named ({outAns.1} {outAns.2.1})",
      outAns.1 == 403 && namedAs outAns (envelopeName out), true),
    (s!"K29 503 session_closing is signed and named ({a503.1} {a503.2.1})",
      (a503.1, a503.2.1) == (503, "session_closing") && namedAs a503 (envelopeName e5), true),
    (s!"K29 (a2) the transport ends mid-frame, our write side open -> signed 400 invalid_request, NO request ({aTr.1} {aTr.2.1})",
      refusedUnnamed aTr ir, true) ]

/-- A response to `req` from the test end, sealed by `signer` (`none` = unsigned) and
naming `request` (`none` = no request). -/
def k29Resp (req : Envelope) (signer : Option EntityCore.Identity.Self) (request : Option ByteArray)
    (status : Nat := 200) : Envelope :=
  EntityCore.Transport.sealResponse signer request
    { root := EntityCore.Wire.makeResponse ((textField req.root "request_id").getD "") status
                (make "primitive/any" (.map [])), included := [] }

/-- One outbound call on `cio`, answered by the test end `c` with `craft req` (a list of
frames); `true` when the call was answered (`reply`) within its deadline. -/
def k29Call (cio : EntityCore.Transport.ConnIO) (c : SessionIO) (rid : String)
    (craft : Envelope → List Envelope) (ms : Nat := 400) : IO Bool := do
  let req := mkReq rid
  let t ← IO.asTask (EntityCore.Transport.outboundWithin cio req (some ms)) .dedicated
  match ← within 2000 (cRead c) with
  | some (some r) => for f in craft r do cWrite c f
  | _ => pure ()
  match ← within (ms + 2000) (IO.wait t) with
  | some (.ok (.reply _)) => pure true
  | _ => pure false

/-- The caller (§3.3, folded at 0.8.3.27 — there is no switch any more): what this peer
HEARS. The test end plays the session's peer, `ySelf`. -/
def k29Caller : IO (List (String × Bool × Bool)) := do
  let (s, c) ← loopPair
  let remote ← IO.mkRef (some ySelf.peerEntity)
  let cio ← EntityCore.Transport.ConnIO.new s none (some remote)
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio (fun _ => pure ())) .dedicated
  let nm := envelopeName
  -- PLANT FOLD-1 (a stale switch arm): restore "a response with neither a signature over its
  -- root nor `request` is heard by request_id" in responseVerdict, and this row goes red.
  -- (It replaces K-29-1's P1, which planted the opposite: the switch ON while dev ran OFF.)
  let offUnsigned ← k29Call cio c "k29-u" (fun r => [k29Resp r none none])
  let offGood ← k29Call cio c "k29-g" (fun r => [k29Resp r (some ySelf) (some (nm r))])
  -- PLANT P2: accept a signed response whatever it names (match by request_id only).
  let offWrongReq ← k29Call cio c "k29-w" (fun r => [k29Resp r (some ySelf) (some (nm (mkReq "someone-else")))])
  -- PLANT P3: match on the ROOT's hash (the §9 F120 plant).
  let offRootName ← k29Call cio c "k29-rh" (fun r => [k29Resp r (some ySelf) (some r.root.hash)])
  -- PLANT P4: skip the signature check when `request` is right.
  let offBadKey ← k29Call cio c "k29-k" (fun r => [k29Resp r (some xSelf) (some (nm r))])
  let offForged ← k29Call cio c "k29-f" (fun r =>
    let base := k29Resp r none (some (nm r))
    let bad := make "system/signature" (.map [(.text "target", .bytes base.root.hash),
      (.text "signer", .bytes ySelf.identityHash), (.text "algorithm", .text "ed25519"),
      (.text "signature", .bytes (EntityCore.Crypto.ed25519Sign xSelf.priv base.root.hash))])
    [{ base with included := [(bad.hash, bad)] }])
  let offNamedUnsigned ← k29Call cio c "k29-nu" (fun r => [k29Resp r none (some (nm r))])
  let offSignedNoName ← k29Call cio c "k29-sn" (fun r => [k29Resp r (some ySelf) none 400])
  let d0 ← cio.discarded.get
  let offTwice ← k29Call cio c "k29-2" (fun r => [k29Resp r (some ySelf) (some (nm r)), k29Resp r (some ySelf) (some (nm r))])
  IO.sleep 200
  let d1 ← cio.discarded.get
  cClose c
  -- a response whose wrapper is open never reaches routing
  let (s3, c3) ← loopPair
  let cio3 ← EntityCore.Transport.ConnIO.new s3 none (some (← IO.mkRef (some ySelf.peerEntity)))
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio3 (fun _ => pure ())) .dedicated
  let t3 ← IO.asTask (EntityCore.Transport.outboundWithin cio3 (mkReq "k29-open") (some 400)) .dedicated
  let r3 ← within 2000 (cRead c3)
  match r3 with
  | some (some r) =>
    let good := k29Resp r (some ySelf) (some (nm r))
    k29WriteV c3 (k29EnvV (toCbor good.root) (some (k29IncV good)) [(.text "extra", .uint 1)])
  | _ => pure ()
  let openHeard := match ← within 2500 (IO.wait t3) with | some (.ok (.reply _)) => true | _ => false
  cClose c3
  -- F108: a resend on a new connection gets a new request_id.
  -- PLANT R1: restore the per-connection counter (`out-N`).
  let cA ← EntityCore.Peer.Conn.new
  let cB ← EntityCore.Peer.Conn.new
  let idA ← cA.nextOutRequestId
  let idB ← cB.nextOutRequestId
  let idA2 ← cA.nextOutRequestId
  let isHex32 (x : String) : Bool := x.length == 32 && x.toList.all (fun ch => (ch ≥ '0' && ch ≤ '9') || (ch ≥ 'a' && ch ≤ 'f'))
  let fA ← EntityCore.Peer.freshRequestId
  let fB ← EntityCore.Peer.freshRequestId
  pure [
    ("FOLD §3.3: an unsigned, unnamed response -> discarded (the fold removed the arm that heard it by request_id)", offUnsigned, false),
    ("K29 §3.3: signed by the session's peer and naming the envelope written -> heard", offGood, true),
    ("K29 §3.3: a signed response whose request names another envelope -> discarded (the call times out)", offWrongReq, false),
    ("K29 §3.3: a signed response naming the ROOT's hash, not the envelope -> discarded", offRootName, false),
    ("K29 §3.3: a named response signed by ANOTHER key -> discarded", offBadKey, false),
    ("K29 §3.3: a named response whose signature claims the peer but does not verify -> discarded", offForged, false),
    ("K29 §3.3: named but unsigned -> discarded", offNamedUnsigned, false),
    ("K29 §3.3: a signed refusal with no request ends nothing -> discarded (no id-only match)", offSignedNoName, false),
    ("K29 §3.3: a valid answer is heard once ...", offTwice, true),
    (s!"K29 ... and a second answer naming the answered call is discarded and every discard is counted ({d0} -> {d1})",
      d0 ≥ 7 && d1 == d0 + 1, true),
    ("K29 F121 caller: a response with an extra wrapper key never reaches routing (the call times out)", openHeard, false),
    (s!"K29 F108: a resend on a NEW connection gets a new request_id ({idA} vs {idB})", idA != idB, true),
    ("K29 F108: ... and on the same connection too", idA != idA2, true),
    (s!"K29 F108: a request_id is 16 random bytes, hex ({idA})", isHex32 idA && isHex32 fA, true),
    ("K29 F108: the authenticate allocator (freshRequestId) never repeats", fA != fB, true) ]

-- ── K-29-1 alignment (AL-1 … AL-7): ONE reading per split, fixed for the cohort ───────────
-- Each row names its reading. A row that was GREEN on the carry is evidence and carries the
-- PLANT of the other reading that turned it red; a row that was RED names the fix.

/-- `k29Req` with the capability minted to an arbitrary grantee HASH (AL-1's unresolvable
grantee: a zero or malformed `grantee` never resolves). -/
def alReqG (peer : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (granteeH : ByteArray)
    (extra : List (String × Value) := []) (signer : EntityCore.Identity.Self := k) (rid : String := "al") : Envelope :=
  let (cap, capSig) := EntityCore.Peer.mintTokenAt peer 1 granteeH none none EntityCore.Peer.openGrantsScope
  let exec := k29With (tExec rid (localAbs peer "system/validate/echo") "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) k.identityHash (some cap.hash)) extra
  let sg := EntityCore.Identity.signEntity signer exec
  { root := exec, included := [ (k.identityHash, k.peerEntity), (sg.hash, sg), (cap.hash, cap),
      (capSig.hash, capSig), (peer.identity.identityHash, peer.identity.peerEntity) ] }

/-- An echo EXECUTE by `xSelf` presenting a 67-link chain (§4.10(b): over-deep), rooted at
`peer`, with `extra` EXECUTE members. -/
def alDeep (peer : EntityCore.Peer.Peer) (extra : List (String × Value)) : Envelope := Id.run do
  let sign := EntityCore.Identity.signEntity
  let me := peer.identity
  let root := s7Token peer.localPeer me.identityHash xSelf.identityHash none
  let mut prev := root
  let mut inc := r4Pairs [me.peerEntity, xSelf.peerEntity, root, sign me root]
  for i in [0:66] do
    let l := r4Link peer.localPeer xSelf.identityHash xSelf.identityHash prev.hash (100 + i)
    inc := inc ++ r4Pairs [l, sign xSelf l]
    prev := l
  let exec := k29With (tExec "al-deep" (localAbs peer "system/validate/echo") "echo"
    (make "primitive/any" (.map [(.text "ping", .uint 1)])) xSelf.identityHash (some prev.hash)) extra
  let sg := sign xSelf exec
  return { root := exec, included := inc ++ [(sg.hash, sg)] }

def alCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let now := (← EntityCore.Net.nowMs ()).toNat
  let S := EntityCore.Capability.SKEW_S_MS
  let fut : Value := .uint (UInt64.ofNat (now + 60000))
  let past : Value := .uint (UInt64.ofNat (now - S - 5000))
  let zeroG := ByteArray.mk (Array.replicate 33 (0 : UInt8))
  let send (k : EntityCore.Identity.Self) (e : Envelope) : IO (Nat × String) := do dAns peer (← establishedConn k) e
  -- ── AL-1, the deadline's place: RED on the carry (unresolvable_grantee sat before the
  -- deadline), FIXED by judging the deadline right after the signature check.
  let a1Unres ← send clientSelf (alReqG peer clientSelf zeroG [("expires_at", fut)])
  let a1ExpUnres ← send clientSelf (alReqG peer clientSelf zeroG [("expires_at", past)])
  -- PLANT AL1-D: answer chain_depth_exceeded before the deadline.
  let a1Deep ← send xSelf (alDeep peer [("expires_at", fut)])
  let a1ExpDeep ← send xSelf (alDeep peer [("expires_at", past)])
  let a1ExpBadSig ← send clientSelf (alReqG peer clientSelf zeroG [("expires_at", past)] (signer := xSelf))
  -- ── AL-2, `once` on a session operation. 0.8.3.40: `once` left the core and §4.7 step 4 no
  -- longer refuses it, so a renew carrying it is served (until 2026-11-29: 400 invalid_request).
  -- PLANT AL2: restore the connect path's once refusal (renew then reads 400).
  let ping1 ← send clientSelf { root := make "system/protocol/execute" (.map [(.text "request_id", .text "al-ping"),
      (.text "uri", .text "system/protocol/connect"), (.text "operation", .text "ping"), (.text "once", .bool true),
      (.text "params", toCbor (make "primitive/any" (.map [])))]), included := [] }
  let renewF ← send clientSelf { root := make "system/protocol/execute" (.map [(.text "request_id", .text "al-rf"),
      (.text "uri", .text "system/protocol/connect"), (.text "operation", .text "renew"), (.text "once", .bool false),
      (.text "params", toCbor (make "primitive/any" (.map [])))]), included := [] }
  let c ← estSession peer
  let renew : Envelope := { root := make "system/protocol/execute" (.map [(.text "request_id", .text "al-renew"),
      (.text "uri", .text "system/protocol/connect"), (.text "operation", .text "renew"), (.text "once", .bool true),
      (.text "params", toCbor (make "primitive/any" (.map [])))]), included := [] }
  cWrite c renew
  let a2 := k29Ans peer ((← within 3000 (cRead c)).getD none)
  cClose c
  -- ── AL-3, a response that fails the receive boundary: RED on the carry (answered with a
  -- coded 400), FIXED: discarded and counted, no frame written back.
  let (s3, c3) ← loopPair
  let cio3 ← EntityCore.Transport.ConnIO.new s3 none (some (← IO.mkRef (some ySelf.peerEntity)))
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio3 (fun _ => pure ())) .dedicated
  let d3a ← cio3.discarded.get
  let t3 ← IO.asTask (EntityCore.Transport.outboundWithin cio3 (mkReq "al3-open") (some 600)) .dedicated
  match ← within 2000 (cRead c3) with
  | some (some r) =>
    let good := k29Resp r (some ySelf) (some (envelopeName r))
    k29WriteV c3 (k29EnvV (toCbor good.root) (some (k29IncV good)) [(.text "extra", .uint 1)])
  | _ => pure ()
  -- a NON-CANONICAL response (the whole frame under a tag) and a response with `included: {}`:
  -- also responses, also discarded. (No per-frame read for "nothing came back": an abandoned
  -- bounded read would keep reading and steal the next frame. The stream is ordered, so the
  -- FIRST frame back after the not-CBOR frame below must be that frame's 400.)
  let tagged := ByteArray.mk #[0xc0] ++ EntityCore.Wire.payloadOfEnvelope (k29Resp (mkReq "al3-t") (some ySelf) none)
  cRaw c3 (EntityCore.Net.be32 tagged.size ++ tagged)
  let rE := k29Resp (mkReq "al3-e") none none
  k29WriteV c3 (k29EnvV (toCbor rE.root) (some []))
  let heard3 := match ← within 2500 (IO.wait t3) with | some (.ok (.reply _)) => true | _ => false
  IO.sleep 100
  let d3b ← cio3.discarded.get
  -- unchanged: bytes that are not CBOR, and a root of another type failing the wrapper
  cRaw c3 (EntityCore.Net.be32 3 ++ ByteArray.mk #[0xff, 0xff, 0xff])
  let garbage ← readIdStatus c3 2000
  let oth := make "test/other" (.map [(.text "request_id", .text "al3-o")])
  k29WriteV c3 (k29EnvV (toCbor oth) none [(.text "extra", .uint 1)])
  let otherOpen ← readIdStatus c3 2000
  cClose c3
  -- ── AL-4 / AL-5, caller routing and the legacy arm. GREEN on the carry.
  let (s4, c4) ← loopPair
  let cio4 ← EntityCore.Transport.ConnIO.new s4 none (some (← IO.mkRef (some ySelf.peerEntity)))
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio4 (fun _ => pure ())) .dedicated
  -- PLANT AL4: route a named response by its name alone (request_id not compared).
  let a4 ← k29Call cio4 c4 "al4" (fun r => [EntityCore.Transport.sealResponse (some ySelf) (some (envelopeName r))
      { root := EntityCore.Wire.makeResponse "al4-some-other-id" 200 (make "primitive/any" (.map [])), included := [] }])
  let a4ok ← k29Call cio4 c4 "al4-ok" (fun r => [k29Resp r (some ySelf) (some (envelopeName r))])
  -- F127 (folded §3.3): THE response's signature is the one whose `target` is its root; a
  -- signature over anything else — a grant token the response carries — decides nothing.
  -- PLANT AL5 (now F127): accept a signature by the session's peer whatever its target, and
  -- the NAMED response below, whose only signature is over another entity, is heard.
  let otherE := make "system/capability/grant" (.map [(.text "token", .bytes zeroG)])
  let sgOther := EntityCore.Identity.signEntity ySelf otherE
  let a5 ← k29Call cio4 c4 "al5" (fun r =>
    let base := k29Resp r none none
    [{ base with included := [(sgOther.hash, sgOther), (otherE.hash, otherE)] }])
  let a5named ← k29Call cio4 c4 "al5-named" (fun r =>
    let base := k29Resp r none (some (envelopeName r))
    [{ base with included := [(sgOther.hash, sgOther), (otherE.hash, otherE)] }])
  -- the same response whose signature DOES target its root, unnamed: held to both, discarded
  let a5root ← k29Call cio4 c4 "al5-root" (fun r => [k29Resp r (some ySelf) none])
  cClose c4
  -- ── AL-6, the mistyped EXECUTE. GREEN on the carry.
  -- PLANT AL6-C: judge the field types BEFORE 503 session_closing.
  let connC ← establishedConn clientSelf
  connC.closing.set true
  let a6Closing ← dAns peer connC (k29Req peer clientSelf [("operation", .uint 5)])
  -- PLANT AL6-A: judge the field types AFTER the address gate.
  let badUri : Value := .text "/notapeer/x"
  let a6Addr ← send clientSelf (k29Req peer clientSelf [("uri", badUri)])
  let a6Both ← send clientSelf (k29Req peer clientSelf [("uri", badUri), ("operation", .uint 5)])
  let a6Aud ← send clientSelf (k29Req peer clientSelf [("audience", .uint 7)])
  let ir := (400, "invalid_request")
  pure [
    (s!"AL-1 antecedent: an unexpired request whose grantee does not resolve -> 401 unresolvable_grantee (got {a1Unres})",
      a1Unres == (401, "unresolvable_grantee"), true),
    (s!"AL-1 an EXPIRED request whose capability's grantee does not resolve -> 403 request_expired (got {a1ExpUnres})",
      a1ExpUnres == (403, "request_expired"), true),
    (s!"AL-1 antecedent: an unexpired request with a 67-link chain -> 400 chain_depth_exceeded (got {a1Deep})",
      a1Deep == (400, "chain_depth_exceeded"), true),
    (s!"AL-1 an EXPIRED request whose chain is over-deep -> 403 request_expired (got {a1ExpDeep})",
      a1ExpDeep == (403, "request_expired"), true),
    (s!"AL-1 an EXPIRED request with a bad author signature -> 401 authentication_failed (unchanged) (got {a1ExpBadSig})",
      a1ExpBadSig == (401, "authentication_failed"), true),
    (s!"AL-2 an established session's renew with once: true -> 200, signed and named ({a2.1} {a2.2.1})",
      a2.1 == 200 && k29NameIs a2.2.2.1 (envelopeName renew) && a2.2.2.2, true),
    (s!"AL-2 ... ping (unimplemented) with once: true -> 501 unsupported_operation, as without it (got {ping1})",
      ping1 == (501, "unsupported_operation"), true),
    (s!"AL-2 ... renew with once: false is read as absent -> 200 (got {renewF})", renewF.1 == 200, true),
    (s!"AL-3 a signed, named response with an extra envelope key, a non-canonical response and one with included: {"{}"} -> NO frame written back: the next frame is the not-CBOR frame's 400 (got {garbage})",
      garbage == some ("", 400), true),
    ("AL-3 ... the outstanding request times out", heard3, false),
    (s!"AL-3 ... and the discard counter rises by one per response ({d3a} -> {d3b})", d3b == d3a + 3, true),
    (s!"AL-3 unchanged: a root of another type with an open wrapper -> its coded 400 (got {otherOpen})",
      otherOpen == some ("al3-o", 400), true),
    ("AL-4 a signed response naming the outstanding envelope with a DIFFERENT request_id -> discarded, the call times out", a4, false),
    ("AL-4 antecedent: the same response with the call's request_id -> heard", a4ok, true),
    ("AL-5 (folded): no request, included holds a signature over ANOTHER entity only -> discarded", a5, false),
    ("F127: NAMED, but its only signature is over ANOTHER entity (a grant token) -> discarded: that signature decides nothing", a5named, false),
    ("AL-5 antecedent: no request, a signature over the ROOT -> discarded (a no-name response ends nothing)", a5root, false),
    (s!"AL-6 on a closing session a mistyped EXECUTE -> 503 session_closing (got {a6Closing})", a6Closing == (503, "session_closing"), true),
    (s!"AL-6 antecedent: a well-typed EXECUTE whose uri fails the address gate -> the gate's code (got {a6Addr})",
      a6Addr.1 == 400 && a6Addr != ir, true),
    (s!"AL-6 a mistyped operation whose uri also fails the address gate -> 400 invalid_request, not the gate's code (got {a6Both})",
      a6Both == ir, true),
    (s!"AL-6 an integer audience -> 400 invalid_request (got {a6Aud})", a6Aud == ir, true),
    ("AL-7 withdrawn at 0.8.3.40: hello's type hash pinned without once_max_ms",
      typeHashOf "system/protocol/connect/hello" == HELLO_HASH, true),
    ("AL-7 withdrawn at 0.8.3.40: authenticate's type hash pinned without once_max_ms",
      typeHashOf "system/protocol/connect/authenticate" == AUTH_HASH, true),
    ("AL-7 execute keeps audience as the oracle renders it (system/peer-id, optional) — hash pinned",
      typeHashOf "system/protocol/execute" == K29_EXEC_TYPE_HASH, true) ]

-- ── FOLD (core 0.8.3.27/.28): the switch is on, and the delta from DRAFT 7 (arch -16-d §2.1) ──
-- Each row names its rule; the PLANT lines are the defects executed against them.

def foldCases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let now := (← EntityCore.Net.nowMs ()).toNat
  let fut : Value := .uint (UInt64.ofNat (now + 60000))
  let send (k : EntityCore.Identity.Self) (e : Envelope) : IO (Nat × String) := do dAns peer (← establishedConn k) e
  let ir := (400, "invalid_request")
  -- ── `once` is an unknown member (0.8.3.40, §2.10): every row below answers as it would
  -- without it. Until 2026-11-29 these rows placed §4.2b's `once` step after
  -- operation-existence. PLANT FOLD-3: restore a `once` step before the handler (501
  -- once_unsupported) — the implemented row goes red.
  let unimplOnce ← send clientSelf (k29Req peer clientSelf [("once", .bool true), ("expires_at", fut)]
    (rel := "system/tree") (op := "frobnicate") (rid := "f-once-501"))
  let typeOnce ← send clientSelf (k29Req peer clientSelf [("once", .bool true), ("expires_at", fut)]
    (rel := "system/type") (op := "validate") (rid := "f-once-type"))
  let unimpl ← send clientSelf (k29Req peer clientSelf [("expires_at", fut)]
    (rel := "system/tree") (op := "frobnicate") (rid := "f-501"))
  let implOnce ← send clientSelf (k29Req peer clientSelf [("once", .bool true), ("expires_at", fut)]
    (rel := "system/validate/echo") (op := "echo") (rid := "f-once-501"))
  let sameIdRuns ← send clientSelf (k29Req peer clientSelf [("expires_at", fut)] (rid := "f-once-501"))
  -- out of scope AND unimplemented AND once: scope first (§3.3: a 501 only after check_permission)
  let outOnce ← send clientSelf (k29Req peer clientSelf [("once", .bool true), ("expires_at", fut)]
    (grants := [gV ["system/tree"] ["*"] ["get"]]) (rel := "system/tree") (op := "frobnicate") (rid := "f-out"))
  -- ── `once: false` and `once: true` alike are absent (§2.10).
  -- PLANT FOLD-4: refuse an EXECUTE with `once` and no author 400 (the withdrawn O-7) — the
  -- no-author rows go red.
  let naFalse : Envelope := { root := make "system/protocol/execute" (.map [(.text "request_id", .text "f-naf"),
      (.text "uri", .text (localAbs peer "system/validate/echo")), (.text "operation", .text "echo"),
      (.text "once", .bool false), (.text "params", toCbor (make "primitive/any" (.map [])))]), included := [] }
  let naFalseAns ← send clientSelf naFalse
  let falseNoExp ← send clientSelf (k29Req peer clientSelf [("once", .bool false)] (rid := "f-fne"))
  let carriedFalseNoExp ← send ySelf (k29Req peer clientSelf [("once", .bool false)] (rid := "f-cfne"))
  let naTrue : Envelope := { root := make "system/protocol/execute" (.map [(.text "request_id", .text "f-nat"),
      (.text "uri", .text (localAbs peer "system/validate/echo")), (.text "operation", .text "echo"),
      (.text "once", .bool true), (.text "expires_at", fut), (.text "params", toCbor (make "primitive/any" (.map [])))]), included := [] }
  let naTrueAns ← send clientSelf naTrue
  -- ── F126 member types: `deliver_to` is typed, `deliver_token` is not an EXECUTE member.
  -- PLANT FOLD-5: restore `deliver_token` to executeFieldsTyped (the K-29-1 carry's AL-6) —
  -- the deliver_token row goes red; drop `deliver_to` from it — the deliver_to rows go red.
  let dTo ← send clientSelf (k29Req peer clientSelf [("deliver_to", .text "/x/inbox")] (rid := "f-dto"))
  let dToNoUri ← send clientSelf (k29Req peer clientSelf [("deliver_to", .map [(.text "operation", .text "x")])] (rid := "f-dtonu"))
  let dToOk ← send clientSelf (k29Req peer clientSelf
    [("deliver_to", .map [(.text "uri", .text "/x/inbox"), (.text "operation", .text "deliver")])] (rid := "f-dtook"))
  let dTok ← send clientSelf (k29Req peer clientSelf [("deliver_token", .text "not-a-hash")] (rid := "f-dtok"))
  let pBad ← send clientSelf (k29Req peer clientSelf [("params", .uint 7)] (rid := "f-pbad"))
  let rBad ← send clientSelf (k29Req peer clientSelf [("resource", .text "/x")] (rid := "f-rbad"))
  -- ── §2.1 item 6: every `included` key bound at the boundary, referenced or NOT.
  -- PLANT FOLD-6: bind only the keys something references (mechanism (b)) — the first row
  -- answers 200, named.
  let c ← estSession peer
  let R := k29Req peer clientSelf (rid := "f-mk")
  let stray := make "test/unreferenced" (.map [(.text "n", .uint 1)])
  let wrongKey := (make "test/elsewhere" (.map [(.text "n", .uint 2)])).hash
  k29WriteV c (k29EnvV (toCbor R.root) (some (k29IncV R ++ [(.bytes wrongKey, toCbor stray)])))
  let mk := k29Ans peer ((← within 3000 (cRead c)).getD none)
  let R2 := { R with root := k29With R.root [("request_id", .text "f-mk-ok")] }
  let R2s : Envelope :=
    let sg := EntityCore.Identity.signEntity clientSelf R2.root
    { root := R2.root, included := (R.included.filter (fun kv => kv.2.typ != "system/signature"
        || !(match bytesField kv.2 "target" with | some t => baEq t R.root.hash | none => false)))
        ++ [(sg.hash, sg), (stray.hash, stray)] }
  cWrite c R2s
  let mkOk := k29Ans peer ((← within 3000 (cRead c)).getD none)
  cClose c
  -- ── §2.1 item 4: a response is never answered — one that DECODES, passes the boundary
  -- and fails §3.3's tests (unsigned, naming nothing outstanding) is discarded and counted,
  -- and nothing is written back. PLANT FOLD-7: answer it as a request (§4.11's coded 400).
  let (s4, c4) ← loopPair
  let cio4 ← EntityCore.Transport.ConnIO.new s4 none (some (← IO.mkRef (some ySelf.peerEntity)))
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio4 (fun _ => pure ())) .dedicated
  let d4a ← cio4.discarded.get
  cWrite c4 (mkResp "f-stray-resp")
  cWrite c4 (k29Resp (mkReq "f-nobody") (some ySelf) (some (envelopeName (mkReq "f-nobody"))))
  -- the probe: a root of a third type carrying a request_id — its coded 400 names that id,
  -- so a refusal written back to either response (which can carry no such id) is told apart
  -- (an open wrapper, so it is refused at the boundary with its salvaged id, as AL-3's is)
  k29WriteV c4 (k29EnvV (toCbor (make "test/other" (.map [(.text "request_id", .text "f-probe")]))) none [(.text "extra", .uint 1)])
  let probe ← readIdStatus c4 2000
  IO.sleep 100
  let d4b ← cio4.discarded.get
  cClose c4
  pure [
    (s!"FOLD once + an UNIMPLEMENTED operation (tree:frobnicate) -> 501 unsupported_operation, as without it (got {unimplOnce})",
      unimplOnce == (501, "unsupported_operation"), true),
    (s!"FOLD order: once + a handler whose body implements nothing (type:validate) -> 501 unsupported_operation (got {typeOnce})",
      typeOnce == (501, "unsupported_operation"), true),
    (s!"FOLD order antecedent: the unimplemented operation without once -> 501 unsupported_operation (got {unimpl})",
      unimpl == (501, "unsupported_operation"), true),
    (s!"FOLD once + an IMPLEMENTED operation -> 200, an unknown member ignored (got {implOnce})",
      implOnce.1 == 200, true),
    (s!"FOLD the same (author, request_id) again, without once -> 200, never 409 (got {sameIdRuns})",
      sameIdRuns.1 == 200, true),
    (s!"FOLD once + unimplemented + OUTSIDE its capability -> 403 capability_denied (a 501 only after check_permission) (got {outOnce})",
      outOnce == (403, "capability_denied"), true),
    (s!"FOLD once:false (a) with no author, off the connect path -> 401 authentication_failed, as with no once (got {naFalseAns})",
      naFalseAns == (401, "authentication_failed"), true),
    (s!"FOLD once:false (b) the session peer's own request, no expires_at -> 200, as with no once (got {falseNoExp})",
      falseNoExp.1 == 200, true),
    (s!"FOLD once:false (c) a CARRIED request, no expires_at -> 400 invalid_request (unprotected), as with no once (got {carriedFalseNoExp})",
      carriedFalseNoExp == ir, true),
    (s!"FOLD once:true with no author, off the connect path -> 401 authentication_failed, as with no once (got {naTrueAns})",
      naTrueAns == (401, "authentication_failed"), true),
    (s!"FOLD F126: deliver_to that is not a system/delivery-spec (text) -> 400 invalid_request (got {dTo})", dTo == ir, true),
    (s!"FOLD F126: deliver_to with no uri -> 400 invalid_request (got {dToNoUri})", dToNoUri == ir, true),
    (s!"FOLD F126 antecedent: a well-formed deliver_to -> 200 (a peer without inbox delivery ignores it) (got {dToOk})", dToOk.1 == 200, true),
    (s!"FOLD F126: deliver_token is not an EXECUTE member -> not typed, 200 (got {dTok})", dTok.1 == 200, true),
    (s!"FOLD member types: params not an entity -> 400 invalid_request (got {pBad})", pBad == ir, true),
    (s!"FOLD member types: resource not a resource-target -> 400 invalid_request (got {rBad})", rBad == ir, true),
    (s!"FOLD SA-PY-95: an UNREFERENCED mis-keyed included entry -> 400 hash_mismatch, signed, NO request (got {mk.1} {mk.2.1})",
      (mk.1, mk.2.1) == (400, "hash_mismatch") && mk.2.2.1.isNone && mk.2.2.2, true),
    (s!"FOLD SA-PY-95 antecedent: the same unreferenced entry correctly keyed -> 200, named (got {mkOk.1} {mkOk.2.1})",
      mkOk.1 == 200 && k29NameIs mkOk.2.2.1 (envelopeName R2s), true),
    (s!"FOLD a response is never answered: an unsigned response, and a signed one naming nothing outstanding -> no frame back; the next frame is the probe's 400 (got {probe})",
      probe == some ("f-probe", 400), true),
    (s!"FOLD ... and both are counted ({d4a} -> {d4b})", d4b == d4a + 2, true) ]

def k29Cases : IO (List (String × Bool × Bool)) := do
  pure ((← k29Codec) ++ (← k29Dispatch) ++ (← k29Wire) ++ (← k29Caller) ++ (← alCases) ++ (← foldCases))

def sessCases : IO (List (String × Bool × Bool)) := do
  pure ((← s0Cases) ++ (← kvCases) ++ (← s1Cases) ++ (← s1Transport) ++ (← s1Wire) ++ (← s2Cases) ++ (← s2Renew)
    ++ (← s4Cases) ++ (← s5Cases) ++ (← s6Cases) ++ (← boundsCases))


-- ── CH: the channel bindings (core 0.8.3.28 §4.0, §4.0a; channels/ENTITY-CHANNEL-*.md) ──────
-- `plain` and `tls13` beside `ecs`. Each row names the binding document's rule.

def hexBytes (s : String) : ByteArray := Id.run do
  let nib (c : Char) : UInt8 :=
    if c ≥ '0' && c ≤ '9' then UInt8.ofNat (c.toNat - 48)
    else if c ≥ 'a' && c ≤ 'f' then UInt8.ofNat (c.toNat - 87)
    else UInt8.ofNat (c.toNat - 55)
  let cs := s.toList.toArray
  let mut out := ByteArray.empty
  for i in [0:cs.size / 2] do
    out := out.push ((nib cs[2*i]! <<< 4) ||| nib cs[2*i+1]!)
  return out

/-- Dial `peer`, served by the REAL `serveConnection` over `b`: the binding's exchange, then
the responder's first frame. -/
def peerSessionOn (peer : EntityCore.Peer.Peer) (b : EntityCore.Channel.Binding) :
    IO (SessionIO × Option Envelope) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection peer s b) .dedicated
  let c ← EntityCore.Net.tcpConnect port
  let some sio ← EntityCore.Transport.initiateChannel b c (← IO.mkRef 0) [EntityCore.Session.suiteName]
    | throw (IO.userError s!"peerSessionOn: the {b.name} exchange failed")
  let first ← within 3000 (cRead sio)
  pure (sio, first.getD none)

/-- What a raw client that writes `opening` to a listener serving `b` gets back within
`ms`: the bytes that came back before the stream ended ("" = closed with no byte). -/
def rawOpening (peer : EntityCore.Peer.Peer) (b : EntityCore.Channel.Binding) (opening : ByteArray)
    (ms : Nat := 2000) (want : Nat := 4096) : IO (Option ByteArray) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection peer s b) .dedicated
  let c ← EntityCore.Net.tcpConnect port
  EntityCore.Net.tcpSendRaw c opening
  -- 4096 bytes or the end of the stream, whichever first: a closed stream returns short
  let got ← within ms (EntityCore.Net.tcpRecvExact c (UInt32.ofNat want))
  EntityCore.Net.tcpClose c
  pure got

/-- A `plain` loopback pair (responder, initiator), each half run by `Session`. -/
def plainPair : IO (SessionIO × SessionIO) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let ct ← IO.asTask (do
    let c ← EntityCore.Net.tcpConnect port
    let h ← EntityCore.Session.plainInitiator c
    pure (c, h)) .dedicated
  let s ← EntityCore.Net.tcpAccept lfd
  EntityCore.Net.tcpClose lfd
  let cnt ← IO.mkRef 0
  let rh ← EntityCore.Session.plainResponder s cnt
  let (c, ch) ← IO.ofExcept (← IO.wait ct)
  match rh, ch with
  | some r, some i => pure (← SessionIO.ofChan s .plain r cnt, ← SessionIO.ofChan c .plain i (← IO.mkRef 0))
  | _, _ => throw (IO.userError "plain loopback opening failed")

/-- One TLS 1.3 handshake on loopback: the server end and the client end each under its
profile; `check` runs §2's verdict and §4's value (`tlsEstablishWith`), otherwise the end is
a raw test end (binding value still read). Each result: the connection and its binding
value, or `none`. -/
def tlsPair (srv cli : EntityCore.Session.TlsProfile) (srvCheck cliCheck : Bool := true) :
    IO (Option (EntityCore.Session.Tls × ByteArray) × Option (EntityCore.Session.Tls × ByteArray) × UInt32 × UInt32) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let endOf (fd : UInt32) (role : UInt32) (p : EntityCore.Session.TlsProfile) (check : Bool) :
      IO (Option (EntityCore.Session.Tls × ByteArray)) := do
    if check then EntityCore.Session.tlsEstablishWith fd role p 65536
    else
      match ← EntityCore.Session.tlsHandshakeRaw fd role p.groups p.alpn (if p.tickets then 1 else 0)
          p.earlyMax p.session p.early 65536 p.certName (if p.keylog then 1 else 0) with
      | some t => pure (some (t, ← EntityCore.Session.tlsBindingValue t))
      | none => pure none
  let st ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    let r ← endOf s EntityCore.Session.tlsRoleServer srv srvCheck
    -- a failed end closes its socket at once, as the peer does, so the other end's
    -- handshake ends instead of waiting
    if r.isNone then EntityCore.Net.tcpShutdown s 2
    pure (r, s)) .dedicated
  let c ← EntityCore.Net.tcpConnect port
  let cr ← endOf c EntityCore.Session.tlsRoleClient cli cliCheck
  if cr.isNone then EntityCore.Net.tcpShutdown c 2
  let (sr, s) ← match ← within 5000 (IO.wait st) with
    | some (.ok x) => pure x
    | _ => pure (none, 0)
  pure (sr, cr, s, c)

def tlsCloseFds (s c : UInt32) : IO Unit := do
  EntityCore.Net.tcpClose s
  EntityCore.Net.tcpClose c

/-- The digest the exporter's HKDF runs under, from the negotiated cipher suite. -/
def suiteDigest (cipher : String) : String :=
  if cipher.endsWith "SHA384" then "SHA384" else "SHA256"

/-- The EXPORTER_SECRET line of a key log. -/
def exporterSecretOf (keylog : String) : Option ByteArray :=
  (keylog.splitOn "\n").findSome? (fun l =>
    match l.splitOn " " with
    | ["EXPORTER_SECRET", _, sec] => some (hexBytes sec)
    | _ => none)

set_option maxRecDepth 8192 in
def chCases : IO (List (String × Bool × Bool)) := do
  let open_ ← tCreate (openGrants := true) (conformance := true)
  -- ════ plain ════
  -- PLANT CH-P1: a wrong label in Channel.plainBinding ("entity-core-plain/2").
  let kat := EntityCore.Channel.plainBinding (ByteArray.mk (Array.replicate 32 0x00)) (ByteArray.mk (Array.replicate 32 0x01))
  let katHex := "917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5"
  -- a whole plain session, served by serveConnection and dialed by initiateChannel
  let (pc, pfirst) ← peerSessionOn open_ .plain
  let pFrame := pfirst.getD default
  let pChk := EntityCore.Peer.checkResponderFrame pFrame open_.localPeer pc.binding .plain
  let pChkEcs := EntityCore.Peer.checkResponderFrame pFrame open_.localPeer pc.binding .ecs
  cWrite pc (authEnvFor clientSelf pc.binding (channel := "plain"))
  let pAuth := frameAnswer ((← within 3000 (cRead pc)).getD none)
  -- §4.2a / PLAIN §4 rule 5: over plain EVERY authored request is unprotected.
  -- PLANT CH-P2: read `secure` as true for every binding in dispatch — the own-no-expiry row goes red.
  cWrite pc (echoEnv open_ clientSelf "p-noexp")
  let pNoExp := frameAnswer ((← within 3000 (cRead pc)).getD none)
  let fut : Value := .uint (UInt64.ofNat ((← EntityCore.Net.nowMs ()).toNat + 60000))
  let withExp := k29Req open_ clientSelf [("expires_at", fut)] (rid := "p-exp")
  cWrite pc withExp
  let pExp := frameAnswer ((← within 3000 (cRead pc)).getD none)
  -- an ecs-proof `authenticate` on a plain session is a failed proof (§4.6 step 1, channel)
  let (pc2, _) ← peerSessionOn open_ .plain
  cWrite pc2 (authEnvFor clientSelf pc2.binding)
  let pAuthEcs := frameAnswer ((← within 3000 (cRead pc2)).getD none)
  cClose pc; cClose pc2
  -- the connection record (§3.13 parameters.channel, PLAIN §4 rule 4)
  let (pc3, _) ← peerSessionOn open_ .plain
  let _ ← cAuth pc3 clientSelf
  IO.sleep 100
  let conns ← EntityCore.Store.entitiesOfType open_.store "system/connection"
  cClose pc3
  -- openings at the wrong listener (§4.0a: close at the first byte that fits no binding served)
  let ecp := EntityCore.Channel.plainMagic ++ ByteArray.mk (Array.replicate 32 0x07)
  let atEcs ← rawOpening open_ .ecs ecp
  let ecsOffer := (EntityCore.Session.offerEncode [EntityCore.Session.suiteName]).getD ByteArray.empty
  let atPlainEcs ← rawOpening open_ .plain ecsOffer
  let atPlainHttp ← rawOpening open_ .plain "GET / HTTP/1.1\r\n\r\n".toUTF8
  let atPlainOk ← rawOpening open_ .plain ecp 2000 33
  let noByte (r : Option ByteArray) : Bool := match r with | some b => b.size == 0 | none => false
  -- the responder's opening is 0x00 ‖ r_r, and the binding value is SHA-256(label ‖ r_i ‖ r_r)
  let okOpening := match atPlainOk with | some b => b.size ≥ 33 && b[0]! == 0x00 | none => false
  -- C-0: a proof replayed from an EARLIER plain connection fails the initiator's check
  let (pc4, f4) ← peerSessionOn open_ .plain
  let (pc5, _) ← peerSessionOn open_ .plain
  let replay := EntityCore.Peer.checkResponderFrame (f4.getD default) open_.localPeer pc5.binding .plain
  cClose pc4; cClose pc5
  -- the message framing: a zero length, an unknown type, a CLOSE with a body -> no channel left
  let (ps1, pi1) ← plainPair
  EntityCore.Net.tcpSendRaw pi1.fd (ByteArray.mk #[0x00, 0x00])
  let zeroLen ← endWithin ps1 2000
  cClose ps1; cClose pi1
  let (ps2, pi2) ← plainPair
  EntityCore.Net.tcpSendRaw pi2.fd (ByteArray.mk #[0x00, 0x02, 0x07, 0x00])
  let unkType ← endWithin ps2 2000
  cClose ps2; cClose pi2
  let (ps3, pi3) ← plainPair
  EntityCore.Net.tcpSendRaw pi3.fd (ByteArray.mk #[0x00, 0x02, 0x02, 0x00])
  let closeBody ← endWithin ps3 2000
  cClose ps3; cClose pi3
  -- DATA bodies are at most 65,534 bytes (PLAIN §1): a 70,000-byte stream leaves as 65,534 + rest
  let (ps4, pi4) ← plainPair
  let _ ← EntityCore.Session.sendStream pi4 (ByteArray.mk (Array.replicate 70000 0x41))
  let hdr ← EntityCore.Net.tcpRecvExact ps4.fd 3
  cClose ps4; cClose pi4
  let firstLen := if hdr.size == 3 then EntityCore.Session.readBe16 hdr else 0
  -- PLAIN §4 / core §4.0 Close (3): a CLOSE over plain proves only the end of the direction —
  -- the outstanding request ends outcome-UNKNOWN (connection_broken), never `not admitted`.
  -- PLANT CH-P3: treat every binding as secure in runEstablished's peerClosed arm.
  let (ps5, pi5) ← plainPair
  let cio5 ← EntityCore.Transport.ConnIO.new ps5
  let run5 ← IO.asTask (EntityCore.Transport.runEstablished open_ (← EntityCore.Peer.Conn.new .plain) cio5 0) .dedicated
  let out5 ← IO.asTask (EntityCore.Transport.outboundWithin cio5 (mkReq "pc-1") none) .dedicated
  let _ ← within 3000 (cRead pi5)
  EntityCore.Session.sendClose pi5
  let outR5 ← within 3000 (IO.wait out5)
  let _ ← endWithin pi5 3000
  let _ ← within 3000 (IO.wait run5)
  cClose pi5
  let isClosedR (o : Option (Except IO.Error EntityCore.Peer.OutboundResult)) :=
    match o with | some (.ok .closed) => true | _ => false
  -- a response altered in transit (its result changed under the signature) -> discarded
  let (ps6, pi6) ← plainPair
  let cio6 ← EntityCore.Transport.ConnIO.new ps6 none (some (← IO.mkRef (some ySelf.peerEntity)))
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio6 (fun _ => pure ())) .dedicated
  let altered ← k29Call cio6 pi6 "pc-alt" (fun r =>
    let good := k29Resp r (some ySelf) (some (envelopeName r))
    let bad := make good.root.typ (match good.root.data with
      | .map kvs => .map (kvs.map (fun kv => match kv.1 with
          | .text "status" => (kv.1, .uint 403) | _ => kv))
      | v => v)
    [{ root := bad, included := good.included }])
  let intact ← k29Call cio6 pi6 "pc-ok" (fun r => [k29Resp r (some ySelf) (some (envelopeName r))])
  cClose pi6
  -- ════ tls13 ════
  let prof := EntityCore.Session.tlsProfile
  -- the verdict on facts (§2), pure. PLANT CH-T1: drop the group test from tlsVerdict.
  let good : EntityCore.Session.TlsFacts :=
    { version := "TLSv1.3", group := "X25519MLKEM768", alpn := "entity-core/1", resumed := false, earlyAccepted := false }
  let v (f : EntityCore.Session.TlsFacts) := (EntityCore.Session.tlsVerdict f).isSome
  -- live: our server and our client agree on one exporter value
  let (sr, cr, s1, c1) ← tlsPair prof prof
  let agree := match sr, cr with
    | some (_, hs), some (_, hc) => hs.size == 32 && baEq hs hc
    | _, _ => false
  let liveFacts ← match cr with
    | some (t, _) => pure (some (← EntityCore.Session.tlsFacts t))
    | none => pure none
  tlsCloseFds s1 c1
  -- a responder offering only a classical group: no common group, no channel
  let (_, crC, s2, c2) ← tlsPair { prof with groups := "X25519" } prof (srvCheck := false)
  tlsCloseFds s2 c2
  -- a responder that COMPLETES with a classical group (the initiator's stack would allow it):
  -- §2's post-handshake check ends the connection. PLANT CH-T1 turns this row red too.
  let (srX, crX, s3, c3) ← tlsPair { prof with groups := "X25519" } { prof with groups := "X25519MLKEM768:X25519" }
    (srvCheck := false)
  tlsCloseFds s3 c3
  -- ... and the same at OUR responder: a client whose stack offers both; ours accepts only the hybrid
  let (srH, _, s3b, c3b) ← tlsPair prof { prof with groups := "X25519:X25519MLKEM768" } (cliCheck := false)
  let srHGroup ← match srH with | some (t, _) => EntityCore.Session.tlsGroupName t | none => pure ""
  tlsCloseFds s3b c3b
  -- ALPN absent / different (§2). PLANT CH-T2: drop the ALPN test from tlsVerdict.
  let (srNoAlpn, _, s4, c4) ← tlsPair prof { prof with alpn := "" } (cliCheck := false)
  tlsCloseFds s4 c4
  let (srOther, crOther, s5, c5) ← tlsPair prof { prof with alpn := "other/1" } (cliCheck := false)
  tlsCloseFds s5 c5
  let (_, crNoSel, s6, c6) ← tlsPair { prof with alpn := "" } prof (srvCheck := false)
  tlsCloseFds s6 c6
  -- the exporter (§4): our binding value equals RFC 8446 §7.5 computed from scratch over the
  -- connection's own exporter secret, INCLUDING Hash("") — and the F104 form differs.
  -- PLANT CH-T3: a wrong exporter context in tlsBindingValue (context "x", useContext 1).
  let (srK, crK, s7, c7) ← tlsPair prof { prof with keylog := true } (cliCheck := false)
  let (kOk, kF104) ← match srK, crK with
    | some (_, hs), some (tc, _) =>
      let kl ← EntityCore.Session.tlsKeylog tc
      let dg := suiteDigest (← EntityCore.Session.tlsCipher tc)
      match exporterSecretOf kl with
      | some sec =>
        let mine := EntityCore.Session.tlsExporterFromSecret sec dg EntityCore.Channel.tlsExporterLabel ByteArray.empty 1 32
        let f104 := EntityCore.Session.tlsExporterFromSecret sec dg EntityCore.Channel.tlsExporterLabel ByteArray.empty 0 32
        pure (baEq mine hs, baEq f104 hs)
      | none => pure (false, true)
    | _, _ => pure (false, true)
  tlsCloseFds s7 c7
  -- the K-27-3 vector (tools/spike/tls13-vector, Go crypto/tls = patched Haskell tls): the
  -- from-scratch rule over ITS exporter secret gives its value, and the stock-tls form gives
  -- the defect it pins.
  let vSecret := hexBytes "feb72dfeb79848eab903db92d3ad721e4a2f01e21ec643943625b0531f9aa014df6d0aef3d030981609d115276f7efbb"
  let vExp := EntityCore.Session.tlsExporterFromSecret vSecret "SHA384" EntityCore.Channel.tlsExporterLabel ByteArray.empty 1 32
  let vStock := EntityCore.Session.tlsExporterFromSecret vSecret "SHA384" EntityCore.Channel.tlsExporterLabel ByteArray.empty 0 32
  -- ... and its signed first frame, byte-exact, from this peer's own constructor
  let vPeer ← tCreate false false
    (some (hexBytes "f22e52224dc077607b2c9b33f9589773380c92aaff2c8396b8e13ab393485f60"))
  let vFrame := EntityCore.Peer.responderFirstFrameAt vPeer
    (hexBytes "f0add952476adce55a21f10798a927fafe80e44be7f14f6f1be3b0ed1d02b3c6") .tls13 1760486400000
  let vPayload := EntityCore.Wire.payloadOfEnvelope vFrame
  let vBytes := EntityCore.Net.be32 vPayload.size ++ vPayload
  -- C DRAFT 5 §2 item 7a (2026-10-25): `system/signature` lost `algorithm`, and the K-27-3
  -- vector (minted before it) carries `"algorithm": "ed25519"` on its session-proof signature.
  -- So this peer's frame is asserted byte-identical to the vector with that ONE member
  -- restored (every other byte — the proof, the binding, the key, the signature bytes — is
  -- unchanged), and separately to carry no `algorithm`. The vector is not edited here.
  let withAlg (e : Entity) : Entity := match e.data with
    | .map kvs => make e.typ (.map (kvs ++ [(.text "algorithm", .text "ed25519")]))
    | _ => e
  let vFrameAlg : Envelope := { vFrame with included := vFrame.included.map (fun kv =>
    if kv.2.typ == "system/signature" then let e := withAlg kv.2; (e.hash, e) else kv) }
  let vPayloadAlg := EntityCore.Wire.payloadOfEnvelope vFrameAlg
  let vBytesAlg := EntityCore.Net.be32 vPayloadAlg.size ++ vPayloadAlg
  let vNoAlg := vFrame.included.all (fun kv => kv.2.typ != "system/signature" || (field kv.2 "algorithm").isNone)
    && vFrame.included.any (fun kv => kv.2.typ == "system/signature")
  let vFrameHex := "0000040aa264726f6f74a36464617461a667706565725f6964782e324b4837527675363446337559663571763179475a58457247357765506254513242673232446f5737556555785567736b65775f6d73197530696b65795f74797065738167656432353531396970726f746f636f6c73816f656e746974792d636f72652f312e306974696d657374616d701b00000199e52aa0006c686173685f666f726d617473816c65636676312d7368613235366474797065781d73797374656d2f70726f746f636f6c2f636f6e6e6563742f68656c6c6f6c636f6e74656e745f686173685821009690a00650ae8d6308fff5ff417d57a27865893c21a04379352ef83da8711c6168696e636c75646564a35821001aac11f3961d9302ab0794e95a38723ad1063693c18c6f84f2a4aa79cc1a1b5aa36464617461a4667369676e6572582100734608c7b9720d9c47559baf94dad881f1cf816b36eb65a404587f485682aee666746172676574582100f6a55727db80b826815cee9bc294ae812de6417b13174a5b0b0de67e8673199369616c676f726974686d6765643235353139697369676e6174757265584062474efe77681f1dd6e026349829846900517dd12437eb9b3559e952664b518027172dad17bcf0ce6810425576ac0b7aabd3585222ffe2fa2e1cb29d6a70540964747970657073797374656d2f7369676e61747572656c636f6e74656e745f686173685821001aac11f3961d9302ab0794e95a38723ad1063693c18c6f84f2a4aa79cc1a1b5a582100734608c7b9720d9c47559baf94dad881f1cf816b36eb65a404587f485682aee6a36464617461a2686b65795f7479706567656432353531396a7075626c69635f6b65795820c61ca2791c6dcd63517103d49543bdf13dd77a9414d341163a3b69afb3a7d3d564747970656b73797374656d2f706565726c636f6e74656e745f68617368582100734608c7b9720d9c47559baf94dad881f1cf816b36eb65a404587f485682aee6582100f6a55727db80b826815cee9bc294ae812de6417b13174a5b0b0de67e86731993a36464617461a564726f6c6569726573706f6e6465726762696e64696e675820f0add952476adce55a21f10798a927fafe80e44be7f14f6f1be3b0ed1d02b3c6676368616e6e656c65746c73313367706565725f6964782e324b4837527675363446337559663571763179475a58457247357765506254513242673232446f573755655578556c6465636c61726174696f6e735821009690a00650ae8d6308fff5ff417d57a27865893c21a04379352ef83da8711c616474797065782573797374656d2f70726f746f636f6c2f636f6e6e6563742f73657373696f6e2d70726f6f666c636f6e74656e745f68617368582100f6a55727db80b826815cee9bc294ae812de6417b13174a5b0b0de67e86731993"
  -- no resumption at our responder (§2): it issues no resumable ticket.
  -- PLANT CH-T4: tickets on in tlsProfile.
  let (srT, crT, s8, c8) ← tlsPair prof prof (cliCheck := false)
  let ticket ← match srT, crT with
    | some (ts, _), some (tc, _) =>
      let _ ← EntityCore.Session.tlsWrite ts (ByteArray.mk #[0x00, 0x01, 0x02])
      let _ ← EntityCore.Session.tlsRecvExact tc 3
      EntityCore.Session.tlsSessionDer tc
    | _, _ => pure ByteArray.empty
  tlsCloseFds s8 c8
  -- a PSK offered (a ticket another server issued, with early data) -> a full handshake, and
  -- the early data refused
  let tick := { prof with tickets := true, earlyMax := 16384 }
  let (srI, crI, s9, c9) ← tlsPair tick prof (srvCheck := false) (cliCheck := false)
  let issued ← match srI, crI with
    | some (ts, _), some (tc, _) =>
      let _ ← EntityCore.Session.tlsWrite ts (ByteArray.mk #[0x00, 0x01, 0x02])
      let _ ← EntityCore.Session.tlsRecvExact tc 3
      EntityCore.Session.tlsSessionDer tc
    | _, _ => pure ByteArray.empty
  tlsCloseFds s9 c9
  let (srP, crP, s10, c10) ← tlsPair prof { prof with session := issued, early := "early".toUTF8 } (cliCheck := false)
  let (pskEst, pskResumed, earlyRefused) ← match srP, crP with
    | some (ts, _), some (tc, _) =>
      pure (true, (← EntityCore.Session.tlsResumed ts) || (← EntityCore.Session.tlsResumed tc),
            !(← EntityCore.Session.tlsEarlyAccepted ts) && !(← EntityCore.Session.tlsEarlyAccepted tc))
    | _, _ => pure (false, true, false)
  tlsCloseFds s10 c10
  -- our initiator keeps no ticket: two connections to a ticket-issuing server, neither resumed
  let (srA, _, s11, c11) ← tlsPair tick prof (srvCheck := false)
  tlsCloseFds s11 c11
  let (srB, crB, s12, c12) ← tlsPair tick prof (srvCheck := false)
  let secondResumed ← match srB with | some (t, _) => EntityCore.Session.tlsResumed t | none => pure true
  tlsCloseFds s12 c12
  -- the certificate is never read for identity: a server certificate naming something else
  let (_, crCert, s13, c13) ← tlsPair { prof with certName := "not-the-peer.example" } prof (srvCheck := false)
  tlsCloseFds s13 c13
  -- a first byte that is not a TLS handshake record at a tls13 listener -> closed, no byte
  let atTlsEcs ← rawOpening open_ .tls13 ecsOffer
  -- a whole tls13 session, served by serveConnection: proof names tls13, authenticate 200
  let (tc0, tfirst) ← peerSessionOn open_ .tls13
  let tChk := EntityCore.Peer.checkResponderFrame (tfirst.getD default) open_.localPeer tc0.binding .tls13
  cWrite tc0 (authEnvFor clientSelf tc0.binding (channel := "tls13"))
  let tAuth := frameAnswer ((← within 3000 (cRead tc0)).getD none)
  cWrite tc0 (echoEnv open_ clientSelf "t-noexp")
  let tNoExp := frameAnswer ((← within 3000 (cRead tc0)).getD none)
  -- a 70,000-byte frame (two DATA messages) crosses whole
  let big := make "primitive/any" (.map [(.text "blob", .bytes (ByteArray.mk (Array.replicate 70000 0x5a)))])
  cWrite tc0 (k29Req open_ clientSelf [("params", toCbor big)] (rid := "t-big"))
  let tBig := frameAnswer ((← within 5000 (cRead tc0)).getD none)
  EntityCore.Session.sendClose tc0
  let tEnd ← endWithin tc0 3000
  cClose tc0
  let plainRows : List (String × Bool × Bool) := [
    (s!"CH plain §2 known-answer: SHA-256(\"entity-core-plain/1\" ‖ 00×32 ‖ 01×32) = 917fd699… (got {hex kat})", hex kat == katHex, true),
    (s!"CH plain: a session served over plain — the first frame passes §4.7 with channel plain ({pChk})", pChk.isNone, true),
    ("CH plain: ... the same frame checked as if dialed over ecs -> refused (the proof names its binding)", pChkEcs.isSome, true),
    (s!"CH plain: authenticate with a plain proof -> 200 (got {pAuth})", pAuth.1 == 200, true),
    (s!"CH plain §4 rule 5 / core §4.2a: the session peer's OWN request without expires_at -> 400 invalid_request (got {pNoExp})",
      pNoExp == (400, "invalid_request"), true),
    (s!"CH plain antecedent: the same with expires_at -> 200 (got {pExp})", pExp.1 == 200, true),
    (s!"CH plain §4.6 step 1: an authenticate whose proof names ecs on a plain session -> 401 authentication_failed (got {pAuthEcs})",
      pAuthEcs == (401, "authentication_failed"), true),
    (s!"CH plain §4 rule 4 / §3.13: the connection record carries parameters.channel = plain ({conns.length} record(s))",
      conns.any (fun e => match field e "parameters" with
          | some pv => (match mapGet pv "channel" with | some (.text "plain") => true | _ => false)
          | none => false), true),
    ("CH core §4.0a: \"ECP\" at an ecs listener -> closed with no byte", noByte atEcs, true),
    ("CH plain §2: an ecs offer at a plain listener -> closed with no byte (\"ECS\"/\"ECP\" differ at the third byte)", noByte atPlainEcs, true),
    ("CH plain §7: an HTTP request line at a plain listener -> closed with no byte", noByte atPlainHttp, true),
    ("CH plain §2 antecedent: \"ECP\" 0x01 ‖ r_i at a plain listener -> 0x00 ‖ r_r", okOpening, true),
    (s!"CH plain §3 / C-0: a responder proof replayed from an EARLIER plain connection -> the initiator's check fails ({replay})",
      replay == some "proof binds another session", true),
    (s!"CH plain §2: a zero-length transport message -> the session fails ({zeroLen})", zeroLen == "failed", true),
    (s!"CH plain §2: an unknown message type -> the session fails ({unkType})", unkType == "failed", true),
    (s!"CH plain §2: a CLOSE with a body -> the session fails ({closeBody})", closeBody == "failed", true),
    (s!"CH plain §1: a 70,000-byte stream leaves as a 65,534-byte DATA body first (len16 {firstLen} = 1 + 65,534)",
      firstLen == 65535, true),
    ("CH plain §5 / core §4.0 (3): our request outstanding at a CLOSE over plain -> outcome unknown (connection_broken), never not-admitted",
      isClosedR outR5, true),
    ("CH plain §7: a response altered in transit -> discarded (the call times out)", altered, false),
    ("CH plain antecedent: the intact response -> heard", intact, true) ]
  let verdictRows : List (String × Bool × Bool) := [
    ("CH tls13 §2 verdict: TLS 1.3, X25519MLKEM768, ALPN entity-core/1, full handshake -> the channel may carry the session", v good, false),
    ("CH tls13 §2 verdict: negotiated group X25519 (classical) -> refused", v { good with group := "X25519" }, true),
    ("CH tls13 §2 verdict: negotiated group secp256r1 -> refused", v { good with group := "secp256r1" }, true),
    ("CH tls13 §2 verdict: ALPN absent -> refused", v { good with alpn := "" }, true),
    ("CH tls13 §2 verdict: ALPN different (h2) -> refused", v { good with alpn := "h2" }, true),
    ("CH tls13 §2 verdict: a resumed handshake -> refused", v { good with resumed := true }, true),
    ("CH tls13 §2 verdict: early data accepted -> refused", v { good with earlyAccepted := true }, true),
    ("CH tls13 §2 verdict: TLS 1.2 -> refused", v { good with version := "TLSv1.2" }, true) ]
  let liveRows : List (String × Bool × Bool) := [
    ("CH tls13 live: our responder and our initiator complete, and both hold one 32-byte exporter value", agree, true),
    (s!"CH tls13 live: the negotiated facts are TLS 1.3 / X25519MLKEM768 / entity-core/1, not resumed ({repr liveFacts})",
      (match liveFacts with | some f => (EntityCore.Session.tlsVerdict f).isNone | none => false), true),
    ("CH tls13 §2: a responder offering only a classical group -> our initiator gets no channel", crC.isNone, true),
    ("CH tls13 §2/§6: a responder that COMPLETES with a classical group -> our initiator ends the connection",
      srX.isSome && crX.isNone, true),
    (s!"CH tls13 §2: a client offering X25519 first -> our responder negotiates X25519MLKEM768 ({srHGroup})",
      srHGroup == "X25519MLKEM768", true),
    ("CH tls13 §2/§6: ALPN absent at our responder -> no channel", srNoAlpn.isNone, true),
    ("CH tls13 §2/§6: ALPN different at our responder -> no channel (the handshake fails)", srOther.isNone && crOther.isNone, true),
    ("CH tls13 §2: a responder that selects no ALPN -> our initiator gets no channel", crNoSel.isNone, true),
    ("CH tls13 §4: our binding value = RFC 8446 §7.5 from scratch over the connection's exporter secret, with Hash(\"\")", kOk, true),
    ("CH tls13 §4 / F104: ... and the form with \"\" in place of Hash(\"\") is NOT our value", kF104, false),
    (s!"CH tls13 vector: the from-scratch rule over the vector's exporter secret = its value f0add952… (got {hex vExp})",
      hex vExp == "f0add952476adce55a21f10798a927fafe80e44be7f14f6f1be3b0ed1d02b3c6", true),
    (s!"CH tls13 vector: ... and the stock-tls form = the defect it pins, a407ee27… (got {hex vStock})",
      hex vStock == "a407ee27a09cad34e41c5c1c5b6353301a4c3d5ba9ebffddb1d1e3bec54c6baf", true),
    (s!"CH tls13 vector: this peer's own first frame for the vector's inputs, with the pre-C DRAFT 5 `algorithm` member restored on its signature, is byte-identical ({vBytesAlg.size} bytes)",
      hex vBytesAlg == vFrameHex, true),
    (s!"CH tls13 vector: ... and the frame this peer sends carries a signature with no `algorithm` member (C DRAFT 5 item 7a; {vBytes.size} bytes)",
      vNoAlg && hex vBytes != vFrameHex, true),
    ("CH tls13 §2: our responder issues no resumable ticket", ticket.size == 0, true) ]
  let liveRows2 : List (String × Bool × Bool) := [
    ("CH tls13 antecedent: a ticket-issuing test server DOES issue one (the probe can see a ticket)", issued.size > 0, true),
    ("CH tls13 §2/§6: a PSK offered at our responder -> a full handshake, never a resumed one", pskEst && !pskResumed, true),
    ("CH tls13 §2/§6: early data offered at our responder -> refused", earlyRefused, true),
    ("CH tls13 §2: our initiator keeps no ticket — a second connection to a ticket-issuing server is a full handshake",
      srA.isSome && srB.isSome && crB.isSome && !secondResumed, true),
    ("CH tls13 §2/§6: a server certificate naming another identity -> the channel completes; the proof decides", crCert.isSome, true),
    ("CH core §4.0a: a non-TLS first byte at a tls13 listener -> closed with no byte", noByte atTlsEcs, true),
    (s!"CH tls13: a session served over tls13 — the first frame passes §4.7 with channel tls13 ({tChk})", tChk.isNone, true),
    (s!"CH tls13: authenticate with a tls13 proof -> 200 (got {tAuth})", tAuth.1 == 200, true),
    (s!"CH tls13 (secure): the session peer's own request without expires_at -> 200 (got {tNoExp})", tNoExp.1 == 200, true),
    (s!"CH tls13: a 70,000-byte frame crosses whole -> 200 (got {tBig})", tBig.1 == 200, true),
    (s!"CH tls13 §3: CLOSE both ways ends the session ({tEnd})", tEnd == "closed", true) ]
  pure (plainRows ++ verdictRows ++ liveRows ++ liveRows2)

-- ── §6.12 protocol_error: a response §3.3 ACCEPTED that is malformed ────────────────
-- Over a live loopback session with the real read loop and the real `outboundWithin`: the
-- test end plays the session's peer `ySelf` and answers each call. A response signed by the
-- session's peer over its root and naming the envelope sent, but malformed — an error
-- status with no `code`, or no `result` — ends the call as `protocolError` (§6.12, 502);
-- the same malformed response UNSIGNED fails §3.3 first and is discarded (the call times
-- out, recv_timeout, never protocol_error); a well-formed error and a 200 stay replies. At
-- the handler, a seam that ends as protocolError surfaces as 502 protocol_error.
-- PLANT P1: skip the malformed test in `outboundWithin` (rows 1 and 3 go red).
-- PLANT P2: map protocolError to 503 connection_broken at dispatch-outbound (row 6 goes red).

def isProtocolError : Option EntityCore.Peer.OutboundResult → Bool
  | some (.protocolError _) => true | _ => false

def pe612Cases : IO (List (String × Bool × Bool)) := do
  let (s, c) ← loopPair
  let cio ← EntityCore.Transport.ConnIO.new s none (some (← IO.mkRef (some ySelf.peerEntity)))
  let _ ← IO.asTask (EntityCore.Transport.readLoop cio (fun _ => pure ())) .dedicated
  let call (rid : String) (answer : String → Envelope) (signIt : Bool) :
      IO (Option EntityCore.Peer.OutboundResult) := do
    let t ← IO.asTask (within 4000 (EntityCore.Transport.outboundWithin cio (mkReq rid) (some 1500))) .dedicated
    match ← within 2000 (cRead c) with
    | some (some rq) =>
      let a := answer rid
      cWrite c (if signIt then EntityCore.Transport.sealResponse (some ySelf) (some (envelopeName rq)) a else a)
    | _ => pure ()
    match ← IO.wait t with | .ok r => pure r | .error _ => pure none
  let errNoCode (rid : String) : Envelope :=
    { root := EntityCore.Wire.makeResponse rid 403
        (make "system/protocol/error" (.map [(.text "message", .text "no code")])), included := [] }
  let errCode (rid : String) : Envelope :=
    { root := EntityCore.Wire.makeResponse rid 403 (EntityCore.Wire.errorResult "capability_denied" none),
      included := [] }
  let noResult (rid : String) : Envelope :=
    { root := make "system/protocol/execute/response"
        (.map [(.text "request_id", .text rid), (.text "status", .uint 200)]), included := [] }
  let r1 ← call "pe-1" errNoCode true
  let r2 ← call "pe-2" errCode true
  let r3 ← call "pe-3" noResult true
  let r4 ← call "pe-4" errNoCode false
  let r5 ← call "pe-5" mkResp true
  cClose c
  -- the handler's surface: dispatch-outbound over a seam that ended as protocolError
  let peer ← rdPeer
  let (cP, _) ← stubConn (.protocolError "status 403 with no code")
  let rP ← rdSendParams peer EntityCore.Peer.openGrantsScope "system/validate/dispatch-outbound" "dispatch"
             (rhParams none) (some cP)
  pure [
    ("§6.12: an accepted (signed, named) error response with no code -> protocol_error", isProtocolError r1, true),
    ("§6.12 control: the same error WITH its code -> a reply, not protocol_error", isReply r2, true),
    ("§6.12: an accepted response with no result entity -> protocol_error", isProtocolError r3, true),
    ("§6.12 / §3.3: the malformed response UNSIGNED fails §3.3 first -> discarded, the call times out",
      isTimedOut r4, true),
    ("§6.12 control: a well-formed 200 -> a reply", isReply r5, true),
    (s!"§6.12: dispatch-outbound over a seam ending protocolError -> 502 protocol_error (got {rP})",
      rP == (502, "protocol_error"), true) ]

-- ── §4.10(g) on tls13: the handshake's bytes count, from the first byte ─────────────
-- ENTITY-CHANNEL-TLS13 §1 ("one full TLS 1.3 handshake, counted from its first byte against
-- §4.10 (g)") and core §4.10(g) ("counting every byte of the session's input from its first,
-- the channel binding's own exchange included"). Against the REAL serveConnection over
-- tls13: an `authenticate` whose own raw bytes are UNDER 64 KiB but which, added to the
-- handshake the responder received, carries the session PAST it, ends the session with no
-- frame; the control, 2,000 bytes smaller, still fits beside the handshake and is answered.
-- PLANT T1: reset the shim's raw count at the end of the handshake (row 1 goes red).

/-- An authenticate on `c` padded so its §1.6 frame is `target` bytes. -/
def paddedAuthOn (c : SessionIO) (target : Nat) : Envelope :=
  let padOf (n : Nat) := make "primitive/any" (.map [(.text "pad", .bytes (ByteArray.mk (Array.replicate n 1)))])
  let mk (n : Nat) := authEnvFor clientSelf c.binding (channel := "tls13") (extra := [padOf n])
  let size0 := 4 + (EntityCore.Wire.payloadOfEnvelope (mk 60000)).size
  mk (60000 + target - size0)

def tlsBudgetCases : IO (List (String × Bool × Bool)) := do
  let probe (target : Nat) : IO (String × Nat) := do
    let p ← tCreate (openGrants := false) (conformance := false)
    let (c, _) ← peerSessionOn p .tls13
    let env := paddedAuthOn c target
    let frame := 4 + (EntityCore.Wire.payloadOfEnvelope env).size
    cWrite c env
    let r ← endWithin c 4000
    cClose c
    pure (r, frame)
  -- 65,536 − 700: under the bound alone by ~600 bytes after TLS record and DATA overhead,
  -- over it with the ClientHello (an X25519MLKEM768 key share alone is 1,216 bytes).
  let (rOver, fOver) ← probe (65536 - 700)
  let (rFit, fFit) ← probe (65536 - 2700)
  pure [
    (s!"§4.10(g) tls13: a {fOver}-byte authenticate (< 64 KiB alone) past the bound with the handshake counted -> no frame ({rOver})",
      rOver == "eof" || rOver == "failed" || rOver == "closed", true),
    (s!"§4.10(g) tls13 control: a {fFit}-byte authenticate that fits beside the handshake -> answered ({rFit})",
      rFit == "frame", true) ]

-- ── P4 (PROPOSAL-POST-0.8.3.42-A DRAFT 3): what is pipelined behind `authenticate` is
-- judged after it ─────────────────────────────────────────────────────────────────
-- §4.2 (new): "the responder decides the first `authenticate` before it acts on, or counts
-- toward §4.10(g), any byte past it"; §4.10(g) counts "up to the end of the session's first
-- `authenticate` frame". Driven against the REAL serveConnection on every binding it
-- serves: an ~2 KiB `authenticate` and, in the SAME write (so in the same transport message
-- — one `DATA` carries the authenticate and ~63 KiB of what follows), an ~80 KiB
-- non-canonical frame that carries the session's input past 64 KiB. P4-a: accepted, so
-- the 200 and then `400 non_canonical_ecf` on the established session. P4-b: refused (no
-- proof signature), so the 401, then the close, and nothing answers the pipelined frame.
-- The control: an `authenticate` whose OWN end lies past (g) still ends with no byte.
-- BEFORE (until 2026-12-02): (g) was read off the raw count after the whole transport
-- message carrying the authenticate's tail, so P4-a and P4-b ended with no byte (measured
-- on the wire, ecs). RED FIRST, on the unmodified peer: the three answer rows (P4-a 200,
-- P4-a 400, P4-b 401) on each of the three bindings, 2459 · 9 fail of 2468; the control and
-- P4-b's close rows held (no byte either way).

/-- An ~80 KiB `connect:renew` whose one defect is a non-minimal integer (`xint` 5 as
`18 05`): `400 non_canonical_ecf`, correlated to `rid`. -/
def p4BigPayload (rid : String) : ByteArray :=
  let params := make "primitive/any" (.map
    [ (.text "xbytes", .bytes (ByteArray.mk (Array.replicate 80000 0x5a))), (.text "xint", .uint 5) ])
  let exec := make "system/protocol/execute" (.map
    [ (.text "request_id", .text rid), (.text "uri", .text "system/protocol/connect"),
      (.text "operation", .text "renew"), (.text "params", toCbor params) ])
  let b := encV (envelopeToCbor { root := exec, included := [] })
  (spliceReplace b (encV (.text "xint") ++ bytesOf [0x05]) (encV (.text "xint") ++ bytesOf [0x18, 0x05])).getD b

def p4Cases : IO (List (String × Bool × Bool)) := do
  let big := p4BigPayload "p4-big"
  let bigFrame := EntityCore.Net.be32 big.size ++ big
  let frameOf (e : Envelope) :=
    let p := EntityCore.Wire.payloadOfEnvelope e
    EntityCore.Net.be32 p.size ++ p
  let mut rows : List (String × Bool × Bool) := [
    ("P4 antecedent: the pipelined frame does not decode canonically",
      (match EntityCore.Wire.envelopeOfPayloadE big with | .ok _ => false | .error _ => true), true) ]
  for b in [EntityCore.Channel.Binding.ecs, .tls13, .plain] do
    -- P4-a: accepted
    let pa ← tCreate (openGrants := false) (conformance := false)
    let (ca, _) ← peerSessionOn pa b
    let authA := authEnvFor clientSelf ca.binding (channel := b.name)
    tRecord authA
    cRaw ca (frameOf authA ++ bigFrame)
    let a1 ← within 4000 (cRead ca)
    let a2 ← within 4000 (cRead ca)
    cClose ca
    let rid (o : Option (Option Envelope)) := match o with
      | some (some e) => (textField e.root "request_id").getD "" | _ => ""
    let ans (o : Option (Option Envelope)) := frameAnswer (o.getD none)
    -- P4-b: refused (the proof unsigned)
    let pb ← tCreate (openGrants := false) (conformance := false)
    let (cb, _) ← peerSessionOn pb b
    let authB := authEnvFor clientSelf cb.binding "auth-u" (sign := false) (channel := b.name)
    tRecord authB
    cRaw cb (frameOf authB ++ bigFrame)
    let r1 ← within 4000 (cRead cb)
    let rEnd ← endWithin cb 4000
    cClose cb
    -- control: the authenticate's own end past (g)
    let pg ← tCreate (openGrants := false) (conformance := false)
    let (cg, _) ← peerSessionOn pg b
    let pad := make "primitive/any" (.map [(.text "pad", .bytes (ByteArray.mk (Array.replicate 70000 1)))])
    cWrite cg (authEnvFor clientSelf cg.binding (extra := [pad]) (channel := b.name))
    let rg ← endWithin cg 4000
    cClose cg
    rows := rows ++ [
      (s!"P4-a {b.name}: authenticate + an 80 KiB frame pipelined in one message -> the authenticate is answered 200 (got {ans a1} {rid a1})",
        ans a1 == (200, "") && rid a1 == "auth-1", true),
      (s!"P4-a {b.name}: ... then the pipelined frame, on the established session -> 400 non_canonical_ecf (got {ans a2} {rid a2})",
        ans a2 == (400, "non_canonical_ecf") && rid a2 == "p4-big", true),
      (s!"P4-b {b.name}: a refused authenticate with the same pipelining -> 401 first (got {ans r1})",
        ans r1 == (401, "authentication_failed"), true),
      (s!"P4-b {b.name}: ... then the close, the pipelined frame unanswered ({rEnd})",
        rEnd == "closed" || rEnd == "eof", true),
      (s!"P4 control {b.name}: an authenticate whose own end lies past (g) -> ended with no byte ({rg})",
        rg == "eof" || rg == "failed", true) ]
  pure rows

-- ── -42-A DRAFT 5 (PROPOSAL-POST-0.8.3.42-A DRAFT 5, §4.2): what the responder HOLDS before
-- it decides, what ENDS a refused `authenticate`'s drain, and that only the FIRST
-- `authenticate` is answered ─────────────────────────────────────────────────────────────
-- K-02b-3 (hold): "until then holds no input past the transport message that carries the
-- `authenticate`'s last byte". Not observable on the wire, so measured inside the responder:
-- the REAL respondChannel on each binding, an initiator that writes a ~2 KiB first frame and
-- ~80 KiB behind it in ONE write, the responder's pre-establishment readFrame, then what it
-- holds. tls13: no ciphertext read past the record carrying the frame's last byte (the
-- stack's read buffer is empty) and at most that record's own plaintext left over; ecs/plain:
-- no byte read past the one message carrying it. RED FIRST on tls13 (the shim's 32 KiB socket
-- reads, and pullMessage reading the 64 KiB inner message whole); ecs/plain held already
-- (exact-size reads). PLANTS: (H1) the shim reading RAW_CHUNK again -> row "raw" red;
-- (H2) pullMessage ignoring `want` -> row "plaintext" red.
-- K-02b-4 (drain): "the drain discards what it reads and holds none of it, so §4.10(g) does
-- not end it: it ends at the initiator's `CLOSE`, at the transport's end, or at the drain
-- deadline (§4.0)". Against the REAL serveConnection, the (f) deadline at 1.5 s: a refused
-- `authenticate`, then, past the (f) deadline, ~240 KiB (well past (g)) and a frame header
-- declaring 2 GiB: the transport stays open until our CLOSE, then ends. RED FIRST on every
-- binding: the (f) watchdog ended the drain at 1.5 s.
-- Obligation 5: a refused `authenticate` (signature, or refused at the receive boundary for
-- its bytes) with a VALID `authenticate` pipelined behind it in one write: the refusal, then
-- the close; the second is never answered. Held already.

def d5Frame (p : ByteArray) : ByteArray := EntityCore.Net.be32 p.size ++ p

/-- (first frame's size, frame-stream plaintext held past it, ciphertext held unopened, raw
bytes read after the binding's exchange) at the responder after its pre-establishment
readFrame, or `none` when the setup failed. -/
def d5HoldProbe (b : EntityCore.Channel.Binding) : IO (Option (Nat × Nat × Nat × Nat)) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let rT ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    let cnt ← IO.mkRef 0
    match ← EntityCore.Transport.respondChannel b s cnt with
    | none => EntityCore.Net.tcpClose s; pure none
    | some sio =>
      let hs ← sio.bytesIn.get
      IO.sleep 500   -- everything the initiator wrote has arrived at the socket
      match ← EntityCore.Session.readFrame sio (some EntityCore.Peer.maxPreAuthBytes) with
      | .payload p =>
        let held := (← sio.buf.get).size
        let r ← match sio.chan with
          | .tls t =>
            let raw := (← EntityCore.Session.tlsHeldRaw t).toNat
            let un := (← EntityCore.Session.tlsUnconsumed t).toNat
            pure (some (p.size, held + (un - raw), raw, (← EntityCore.Session.tlsRawIn t).toNat - hs))
          | _ => pure (some (p.size, held, 0, (← sio.bytesIn.get) - hs))
        EntityCore.Net.tcpClose s
        pure r
      | _ => EntityCore.Net.tcpClose s; pure none) .dedicated
  let c ← EntityCore.Net.tcpConnect port
  let some cio ← EntityCore.Transport.initiateChannel b c (← IO.mkRef 0) [EntityCore.Session.suiteName]
    | EntityCore.Net.tcpClose c; pure none
  let _ ← EntityCore.Session.sendStream cio
    (d5Frame (ByteArray.mk (Array.replicate 2000 7)) ++ d5Frame (ByteArray.mk (Array.replicate 80000 9)))
  let r ← within 5000 (IO.wait rT)
  cClose cio
  pure (match r with | some (.ok v) => v | _ => none)

def d5Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  for b in [EntityCore.Channel.Binding.ecs, .tls13, .plain] do
    let h ← d5HoldProbe b
    let (sz, plain, raw, read) := h.getD (0, 0, 0, 0)
    -- one transport message: tls13's record carries at most 16,384 plaintext bytes; ecs and
    -- plain carry at most 65,535 after a 2-byte length
    let msgMax := if b == .tls13 then 16384 else 65535
    rows := rows ++ [
      (s!"K-02b-3 {b.name}: the responder read the first frame ({sz} bytes)", h.isSome && sz == 2000, true),
      (s!"K-02b-3 {b.name} raw: no ciphertext read past the record carrying its last byte (held unopened: {raw})",
        h.isSome && raw == 0, true),
      (s!"K-02b-3 {b.name} plaintext: what it holds past the frame is the rest of that one message (held {plain} < {msgMax})",
        h.isSome && plain < msgMax, true),
      (s!"K-02b-3 {b.name}: raw input read after the exchange is the frame's message, never the 80 KiB behind it (read {read})",
        h.isSome && read < 2000 + 4 + msgMax + 64, true) ]
  for b in [EntityCore.Channel.Binding.ecs, .tls13, .plain] do
    -- K-02b-4: the drain outlives (f) and (g), and ends at our CLOSE
    let p ← tCreate (openGrants := false) (conformance := false)
    p.limits.authDeadlineMs.set 1500
    let t0 ← nowN
    let (c, _) ← peerSessionOn p b
    let authU := authEnvFor clientSelf c.binding "auth-u" (sign := false) (channel := b.name)
    tRecord authU
    cRaw c (d5Frame (EntityCore.Wire.payloadOfEnvelope authU))
    let r1 ← within 3000 (cRead c)
    let rClose ← endWithin c 3000
    let now ← nowN
    if now < t0 + 2300 then IO.sleep (UInt32.ofNat (t0 + 2300 - now))
    for _ in [0:3] do
      let _ ← EntityCore.Session.sendStream c (d5Frame (ByteArray.mk (Array.replicate 80000 3)))
    let _ ← EntityCore.Session.sendStream c (EntityCore.Net.be32 0x7fffffff ++ ByteArray.mk (Array.replicate 1000 4))
    let stillOpen ← within 800 (EntityCore.Net.tcpRecvExact c.fd 1)
    EntityCore.Session.sendClose c
    let ended ← within 3000 (EntityCore.Net.tcpRecvExact c.fd 65536)
    cClose c
    rows := rows ++ [
      (s!"K-02b-4 {b.name}: a refused authenticate -> 401, then the responder's CLOSE (got {frameAnswer (r1.getD none)}, {rClose})",
        frameAnswer (r1.getD none) == (401, "authentication_failed") && rClose == "closed", true),
      (s!"K-02b-4 {b.name}: the drain is not ended by the (f) deadline, (g), or a declared 2 GiB frame: the transport is open until our CLOSE",
        stillOpen.isNone, true),
      (s!"K-02b-4 {b.name}: ... and it ends after our CLOSE", ended.isSome, true) ]
  for b in [EntityCore.Channel.Binding.ecs, .tls13, .plain] do
    -- obligation 5: only the session's first authenticate is answered
    for refusedAtBoundary in [false, true] do
      let p ← tCreate (openGrants := false) (conformance := false)
      let (c, _) ← peerSessionOn p b
      let good := authEnvFor clientSelf c.binding "auth-2" (channel := b.name)
      tRecord good
      let firstBytes ←
        if refusedAtBoundary then do
          -- an `included` entity with a non-minimal integer: refused for its bytes (400)
          let x := make "primitive/any" (.map [(.text "xint", .uint 5)])
          let e := authEnvFor clientSelf c.binding "auth-1" (extra := [x]) (channel := b.name)
          tRecord e
          let pl := EntityCore.Wire.payloadOfEnvelope e
          pure ((spliceReplace pl (encV (.text "xint") ++ bytesOf [0x05]) (encV (.text "xint") ++ bytesOf [0x18, 0x05])).getD pl)
        else do
          let e := authEnvFor clientSelf c.binding "auth-1" (sign := false) (channel := b.name)
          tRecord e
          pure (EntityCore.Wire.payloadOfEnvelope e)
      cRaw c (d5Frame firstBytes ++ d5Frame (EntityCore.Wire.payloadOfEnvelope good))
      let r1 ← within 3000 (cRead c)
      let rEnd ← endWithin c 3000
      cClose c
      let want := if refusedAtBoundary then 400 else 401
      rows := rows ++ [
        (s!"obligation 5 {b.name}: a refused authenticate ({if refusedAtBoundary then "its bytes" else "its signature"}) with a valid one pipelined -> {want} (got {frameAnswer (r1.getD none)})",
          (frameAnswer (r1.getD none)).1 == want, true),
        (s!"obligation 5 {b.name}: ... then the close; the second authenticate is never answered ({rEnd})",
          rEnd == "closed", true) ]
  pure rows

-- ── -42-A DRAFT 6 (PROPOSAL-POST-0.8.3.42-A DRAFT 6, §4.0, §4.2, §4.10(f)/(g)): the unit
-- (g) counts through, the drain's closed list, (f) met at the decision, and P7 ────────────
-- K-02c-1/K-02c-2 (count): (g) counts "through the last byte of the session's first
-- `authenticate` and the protection that follows it in the unit its binding reads whole
-- (§4.0), and none of the bytes that unit carries after it" — on tls13 the unit is the TLS
-- RECORD, and a later transport message's `len16 ‖ type` (and its body) in that record is
-- given back. Driven at the tight boundary, inside the responder (the REAL respondChannel and
-- preEstablish): the initiator writes, in one TLS write, an `authenticate` alone in its DATA
-- message and a second DATA message behind it, sized so the count through the record carrying
-- the authenticate's end is EXACTLY 65,536 — counting the later message's 3-byte header would
-- make it 65,539. Answered; one byte larger (65,537: the record's inner type and tag after the
-- authenticate count) is not. Held already (DRAFT 5 built it, `SessionIO.bytesInToHere`).
-- PLANT C1: `tlsUnconsumed - 3` in bytesInToHere (a later message's framing counted, the shape
-- arch reported at another peer) -> the count and "answered" rows red.
-- K-02c-3 (the drain's closed list): besides our CLOSE (d5Cases), it ends promptly — well
-- inside the 30 s drain deadline — at a message §4.0 ends a session on: an unknown type, a
-- CLOSE with a body (tls13, plain), a message failing the binding's protection (ecs, tls13;
-- plain has none);
-- and a draining session keeps its §4.10(e) slot until the drain ends. PLANT C2: a drain that
-- reads raw stream bytes to the transport's end (go's DRAFT 5 drain) -> d5Cases' "ends after
-- our CLOSE" and every (iii) row red.
-- K-02c-3 ((f) at the decision): `serveConnection`'s `afterDecision` seam holds the refusal
-- 2 s after the decision with (f) at 1.5 s: the 401 and the CLOSE still arrive. RED before the
-- fix (the watchdog was re-armed after the write: the transport ended with no byte).
-- P7-a: a CLOSE received before the `authenticate` ends the session with no byte — never a
-- CLOSE in reply — on every binding (the oracle drives ecs and tls13; plain only here).

/-- The responder's half for the K-02c-2 probe on tls13, over the REAL respondChannel: `hs` is
published as soon as the binding's exchange ends; then either `readFrame` under (g) and the
count there (`decide = false`), or the REAL `preEstablish` (`decide = true`). -/
def d6CountServer (p : EntityCore.Peer.Peer) (lfd : UInt32) (hsRef : IO.Ref (Option Nat))
    (decide : Bool) : IO (Nat × String) := do
  let s ← EntityCore.Net.tcpAccept lfd
  EntityCore.Net.tcpClose lfd
  let cnt ← IO.mkRef 0
  match ← EntityCore.Transport.respondChannel .tls13 s cnt with
  | none => EntityCore.Net.tcpClose s; pure (0, "no channel")
  | some sio =>
    hsRef.set (some (← cnt.get))
    if decide then
      let conn ← EntityCore.Peer.Conn.new .tls13
      conn.binding.set sio.binding
      let cio ← EntityCore.Transport.ConnIO.new sio (some p.identity) (some conn.remotePeer)
      let r ← EntityCore.Transport.preEstablish p conn cio
      EntityCore.Net.tcpClose s
      pure (0, match r with
        | .established => "answered (established)" | .refused => "refused" | .dropped => "dropped")
    else
      let r ← EntityCore.Session.readFrame sio (some EntityCore.Peer.maxPreAuthBytes)
      let n ← sio.bytesInToHere
      EntityCore.Net.tcpClose s
      pure (n, match r with | .payload _ => "payload" | .tooLarge _ => "tooLarge" | _ => "other")

/-- One K-02c-2 run: the count the authenticate's end is sized to (`65536 + delta`), what the
responder did, and (frame size, plaintext offset of its last byte, bytes carried after it in its
record) for the antecedent. -/
def d6CountProbe (decide : Bool) (delta : Nat) : IO (Option ((Nat × String) × Nat × Nat × Nat)) := do
  let p ← tCreate (openGrants := false) (conformance := false)
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let hsRef ← IO.mkRef (none : Option Nat)
  let rT ← IO.asTask (d6CountServer p lfd hsRef decide) .dedicated
  let c ← EntityCore.Net.tcpConnect port
  let some cio ← EntityCore.Transport.initiateChannel .tls13 c (← IO.mkRef 0) [EntityCore.Session.suiteName]
    | EntityCore.Net.tcpClose c; pure none
  let mut hs := 0
  for _ in [0:150] do
    match ← hsRef.get with
    | some h => hs := h; break
    | none => IO.sleep 20
  let .tls t := cio.chan | EntityCore.Net.tcpClose c; pure none
  if hs == 0 then EntityCore.Net.tcpClose c; return none
  -- the count at the authenticate's last byte: hs + its plaintext offset `pEnd` (its DATA
  -- message's len16 and type included) + 22 bytes of protection per record through the one
  -- carrying it (header 5, inner type 1, tag 16; 16,384 plaintext bytes a record). Four records.
  let pEnd := 65536 + delta - hs - 4 * 22
  let env := paddedAuthOn cio (pEnd - 3)
  tRecord env
  let fr := d5Frame (EntityCore.Wire.payloadOfEnvelope env)
  let later := d5Frame (ByteArray.mk (Array.replicate 200 9))
  let msg (b : ByteArray) := (EntityCore.Session.be16 (1 + b.size) ++ ByteArray.mk #[EntityCore.Session.typeData]) ++ b
  let _ ← EntityCore.Session.tlsWrite t (msg fr ++ msg later)
  let r ← within 5000 (IO.wait rT)
  EntityCore.Net.tcpClose c
  let after := min (4 * 16384) (pEnd + 3 + later.size) - pEnd
  match r with
  | some (.ok v) => pure (some (v, fr.size, pEnd, after))
  | _ => pure none

/-- `peerSessionOn` with `serveConnection`'s `afterDecision` seam, and without reading the
first frame when `readFirst` is false. -/
def d6SessionOn (peer : EntityCore.Peer.Peer) (b : EntityCore.Channel.Binding)
    (afterDecision : IO Unit := pure ()) (readFirst : Bool := true) :
    IO (SessionIO × Option Envelope) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection peer s b (afterDecision := afterDecision)) .dedicated
  let c ← EntityCore.Net.tcpConnect port
  let some sio ← EntityCore.Transport.initiateChannel b c (← IO.mkRef 0) [EntityCore.Session.suiteName]
    | throw (IO.userError s!"d6SessionOn: the {b.name} exchange failed")
  if !readFirst then return (sio, none)
  let first ← within 3000 (cRead sio)
  pure (sio, first.getD none)

def d6Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  -- ── K-02c-1/K-02c-2: the count, tls13, at the tight boundary
  let a ← d6CountProbe false 0
  let b ← d6CountProbe true 0
  let c ← d6CountProbe true 1
  let ((aN, aR), fSz, pEnd, after) := a.getD ((0, "none"), 0, 0, 0)
  rows := rows ++ [
    (s!"K-02c-2 tls13 antecedent: the authenticate ({fSz} bytes) ends at plaintext {pEnd}, in record 4, and its record carries {after} bytes of a later DATA message after it",
      a.isSome && pEnd > 3 * 16384 && pEnd + 3 ≤ 4 * 16384 && after ≥ 3, true),
    (s!"K-02c-2 tls13: the count at its end is the record's protection included and the later message's len16 ‖ type ‖ body given back: 65536 (got {aN}, {aR})",
      aN == 65536 && aR == "payload", true),
    (s!"K-02c-2 tls13: ... so preEstablish answers it (counting the later header would be 65539 > 65536) ({(b.map (·.1.2)).getD "none"})",
      (b.map (·.1.2)) == some "answered (established)", true),
    (s!"K-02c-1 tls13 control: one byte larger, the record's inner type and tag after it carry the count to 65537 -> no answer ({(c.map (·.1.2)).getD "none"})",
      (c.map (·.1.2)) == some "dropped", true) ]
  -- ── K-02c-3: the drain ends at a message §4.0 ends a session on, promptly
  let sealRaw (cl : SessionIO) (ty : UInt8) (body : ByteArray) : IO Unit := do
    match ← EntityCore.Session.sealOne cl ty body with
    | some m => let _ ← EntityCore.Session.wireOut cl m
    | none => pure ()
  let refusedThen (b : EntityCore.Channel.Binding) (bad : SessionIO → IO Unit) :
      IO ((Nat × String) × String × Option ByteArray × Nat × Nat) := do
    let p ← tCreate (openGrants := false) (conformance := false)
    let (cl, _) ← peerSessionOn p b
    let authU := authEnvFor clientSelf cl.binding "auth-u" (sign := false) (channel := b.name)
    tRecord authU
    cRaw cl (d5Frame (EntityCore.Wire.payloadOfEnvelope authU))
    let r1 ← within 3000 (cRead cl)
    let rClose ← endWithin cl 3000
    let during ← p.limits.preAuth.atomically get
    bad cl
    let ended ← within 3000 (EntityCore.Net.tcpRecvExact cl.fd 65536)
    IO.sleep 100
    let afterN ← p.limits.preAuth.atomically get
    cClose cl
    pure (frameAnswer (r1.getD none), rClose, ended, during, afterN)
  -- (ecs's codec will not seal an unknown type or a CLOSE with a body — `ec_session_seal`
  -- refuses both — so on ecs those two are not drivable from here; an opened ecs message
  -- reaches the same `pullMessage` type arms tls13 and plain take.)
  -- The last member: whether this row also reads the §4.10(e) slot.
  let cases : List (EntityCore.Channel.Binding × String × (SessionIO → IO Unit) × Bool) := [
    (.ecs, "a message that fails its protection", (fun cl =>
      EntityCore.Net.tcpSendRaw cl.fd (EntityCore.Session.be16 40 ++ ByteArray.mk (Array.replicate 40 0x33))), true),
    (.tls13, "a record that fails its protection", (fun cl =>
      EntityCore.Net.tcpSendRaw cl.fd (ByteArray.mk #[0x17, 0x03, 0x03, 0x00, 0x28] ++ ByteArray.mk (Array.replicate 40 0x33))), true),
    (.tls13, "an unknown message type", (fun cl => sealRaw cl 0x07 (ByteArray.mk #[1, 2])), false),
    (.plain, "an unknown message type", (fun cl => sealRaw cl 0x07 (ByteArray.mk #[1, 2])), true),
    (.tls13, "a CLOSE with a body", (fun cl => sealRaw cl EntityCore.Session.typeClose (ByteArray.mk #[0])), false),
    (.plain, "a CLOSE with a body", (fun cl => sealRaw cl EntityCore.Session.typeClose (ByteArray.mk #[0])), false) ]
  for (b, what, bad, slot) in cases do
    let ((st, _), rClose, ended, during, afterN) ← refusedThen b bad
    rows := rows ++ [
      (s!"K-02c-3 {b.name}: refused (got {st}, {rClose}); then {what} ends the drain at once, not at the 30 s deadline",
        st == 401 && rClose == "closed" && ended.isSome, true) ]
    if slot then
      rows := rows ++ [
        (s!"K-02c-3 {b.name}: the draining refused session counts toward §4.10(e) (slots held during the drain: {during}, after: {afterN})",
          during == 1 && afterN == 0, true) ]
  -- ── K-02c-3: (f) is met at the decision
  for b in [EntityCore.Channel.Binding.ecs, .tls13, .plain] do
    let p ← tCreate (openGrants := false) (conformance := false)
    p.limits.authDeadlineMs.set 1500
    let (cl, _) ← d6SessionOn p b (afterDecision := IO.sleep 2000)
    let authU := authEnvFor clientSelf cl.binding "auth-u" (sign := false) (channel := b.name)
    tRecord authU
    cRaw cl (d5Frame (EntityCore.Wire.payloadOfEnvelope authU))
    let r1 ← within 5000 (cRead cl)
    let rClose ← endWithin cl 3000
    cClose cl
    rows := rows ++ [
      (s!"K-02c-3 {b.name}: (f) expires after the decision and before the refusal is written: the 401 and the CLOSE still go out (got {frameAnswer (r1.getD none)}, {rClose})",
        frameAnswer (r1.getD none) == (401, "authentication_failed") && rClose == "closed", true) ]
  -- ── P7-a: a CLOSE before the authenticate ends the session with no byte
  for b in [EntityCore.Channel.Binding.ecs, .tls13, .plain] do
    let p ← tCreate (openGrants := false) (conformance := false)
    let (cl, first) ← peerSessionOn p b
    EntityCore.Session.sendClose cl
    let r ← endWithin cl 3000
    cClose cl
    let p2 ← tCreate (openGrants := false) (conformance := false)
    let (c2, _) ← d6SessionOn p2 b (readFirst := false)
    EntityCore.Session.sendClose c2
    let f2 ← within 3000 (cRead c2)
    let r2 ← endWithin c2 3000
    cClose c2
    rows := rows ++ [
      (s!"P7-a {b.name}: after the responder's first frame, a CLOSE and nothing else -> the transport ends with no byte, never a CLOSE in reply ({first.isSome}, {r})",
        first.isSome && r == "eof", true),
      (s!"P7-a {b.name}: a CLOSE written before the first frame was read -> only the first frame (written before anything is read), then no byte ({(f2.getD none).isSome}, {r2})",
        (f2.getD none).isSome && r2 == "eof", true) ]
  pure rows

-- ── K-31-1: amendment DRAFT 2 (PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-
-- ITSELF, sha256 3d213525…). One group per ruling; every row names its ruling id, and each
-- group's PLANT line is the defect executed against it (K-31-1 report).

/-- `e` with `extra` members on its root (re-signed by nobody: the proof binds params only). -/
def k31Root (e : Envelope) (extra : List (String × Value)) : Envelope :=
  { e with root := k29With e.root extra }

/-- The (status, code) of an in-process dispatch on a FRESH connection, and whether it established. -/
def k31Pre (peer : EntityCore.Peer.Peer) (e : Envelope → Envelope) : IO ((Nat × String) × Bool) := do
  let c ← sessConn
  let a ← dAns peer c (e (authEnvFor clientSelf testH "k31-pre"))
  pure (a, ← c.established.get)

/-- A bare connect EXECUTE (`op`), with `extra` members, as an envelope. -/
def k31Connect (op : String) (extra : List (String × Value) := []) (inc : List (ByteArray × Entity) := []) : Envelope :=
  { root := k29With (make "system/protocol/execute" (.map
      [ (.text "request_id", .text ("k31-" ++ op)), (.text "uri", .text "system/protocol/connect"),
        (.text "operation", .text op), (.text "params", toCbor rfParams) ])) extra,
    included := inc }

def k31Key (b : UInt8) : ByteArray := ByteArray.mk ((0x00 :: List.replicate 32 b).toArray)

set_option maxRecDepth 8000 in
def k31Cases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let ir := (400, "invalid_request")
  let send (k : EntityCore.Identity.Self) (e : Envelope) : IO (Nat × String) := do dAns peer (← establishedConn k) e
  let narrowTree := [gV ["system/tree"] ["app/*"] ["get"]]
  -- ══ D-1 (F147): member types before establishment, §4.7 step 1a.
  -- PLANT K31-D1: drop dispatch's pre-establishment `executeFieldsTyped` — the audience row
  -- answers 200 and ESTABLISHES. (`once: 5` was the second such row until 0.8.3.40; `once` is no
  -- longer a member, so it is untyped and the authenticate establishes.)
  let (d1Aud, d1AudEst) ← k31Pre peer (k31Root · [("audience", .uint 1)])
  let (d1Once5, d1Once5Est) ← k31Pre peer (k31Root · [("once", .uint 5)])
  let (d1Ok, d1OkEst) ← k31Pre peer id
  let (d1OpNum, _) ← k31Pre peer (k31Root · [("operation", .uint 1)])
  let (d1UriNum, _) ← k31Pre peer (k31Root · [("uri", .uint 1)])
  let (c1, _) ← rfEstablished peer
  let d1Second ← dAns peer c1 (k31Root (authEnvFor clientSelf testH "k31-2nd") [("audience", .uint 1)])
  -- over a socket: the refusal is a coded frame AND the session ends (§4.7's authenticate refusal)
  let (w1, _) ← rawSession peer
  cWrite w1 (k31Root (authEnvFor clientSelf w1.binding "k31-w1") [("audience", .uint 1)])
  let w1Ans := frameAnswer ((← within 3000 (cRead w1)).getD none)
  let w1Ended ← eofWithin w1 3000
  cClose w1
  -- ══ D-2 (F131 depth, F145): member types through every type §3.2 names; params binds.
  -- PLANT K31-D2: type params/resource/bounds as "a map" again — the {} / false-hash /
  -- targets:5 / exclude:3 / no-targets / bounds rows answer 200, 403 or 500.
  let pEmpty ← send clientSelf (k29Req peer clientSelf [("params", .map [])] (rid := "k31-pe"))
  let pe := make "primitive/any" (.map [(.text "ping", .uint 1)])
  let pFalse ← send clientSelf (k29Req peer clientSelf [("params", k29EntV pe (some (k31Key 0x77)))] (rid := "k31-pf"))
  let pNoHash ← send clientSelf (k29Req peer clientSelf [("params", k29EntV pe none)] (rid := "k31-pn"))
  let pOk ← send clientSelf (k29Req peer clientSelf [("params", toCbor pe)] (rid := "k31-po"))
  let rT5 ← send clientSelf (k29Req peer clientSelf [("resource", .map [(.text "targets", .uint 5)])]
    (grants := narrowTree) (rel := "system/tree") (op := "get") (rid := "k31-rt5"))
  let rTNum ← send clientSelf (k29Req peer clientSelf [("resource", .map [(.text "targets", .array [.uint 5])])] (rid := "k31-rtn"))
  let rEx3 ← send clientSelf (k29Req peer clientSelf [("resource", .map [(.text "targets", .array [.text "app/x"]), (.text "exclude", .uint 3)])] (rid := "k31-rex"))
  let rNoT ← send clientSelf (k29Req peer clientSelf [("resource", .map [])] (rid := "k31-rnt"))
  let bBad ← send clientSelf (k29Req peer clientSelf [("bounds", .map [(.text "ttl", .text "x")])] (rid := "k31-bb"))
  let bVis ← send clientSelf (k29Req peer clientSelf [("bounds", .map [(.text "visited", .array [.uint 1])])] (rid := "k31-bv"))
  let bOk ← send clientSelf (k29Req peer clientSelf [("bounds", .map [(.text "ttl", .uint 5), (.text "chain_id", .text "c1")])] (rid := "k31-bo"))
  -- a path is typed by string-ness only: an inadmissible STRING target still reaches its invalid_path arm
  let rPathStr ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["a//b"])]
    (rel := "system/tree") (op := "get") (rid := "k31-rps"))
  -- ══ D-4 (F134): receive-boundary causes, CAUSE-MAJOR; never by key order.
  -- PLANT K31-D4: restore the entry-major foldrM in envelopeOfCborE — one ordering of the
  -- not-entity/mis-keyed pair answers hash_mismatch.
  let R := k29Req peer clientSelf (rid := "k31-d4")
  let notEnt : Value := .map [(.text "type", .uint 7), (.text "data", .map []), (.text "content_hash", .bytes (k31Key 0x10))]
  let stray := make "test/elsewhere" (.map [(.text "n", .uint 2)])
  let lo := k31Key 0x00
  let hi := k31Key 0xff
  let d4a := k29Decode (k29EnvV (toCbor R.root) (some (k29IncV R ++ [(.bytes lo, notEnt), (.bytes hi, toCbor stray)])))
  let d4b := k29Decode (k29EnvV (toCbor R.root) (some (k29IncV R ++ [(.bytes hi, notEnt), (.bytes lo, toCbor stray)])))
  let unsupKey := ByteArray.mk ((0x01 :: List.replicate 32 (0x22 : UInt8)).toArray)
  let d4c := k29Decode (k29EnvV (toCbor R.root) (some (k29IncV R ++ [(.bytes unsupKey, toCbor stray), (.bytes hi, toCbor stray)])))
  let d4d := k29Decode (k29EnvV (toCbor R.root) (some (k29IncV R ++ [(.bytes lo, toCbor stray), (.bytes unsupKey, toCbor stray)])))
  let d4mk := k29Decode (k29EnvV (toCbor R.root) (some (k29IncV R ++ [(.bytes hi, toCbor stray)])))
  let d4ok := k29Decode (k29EnvV (toCbor R.root) (some (k29IncV R)))
  -- the root's binding after every entry's entity test: a false root hash + a not-entity entry → invalid_request
  let d4root := k29Decode (k29EnvV (k29EntV R.root (some (k31Key 0x55))) (some (k29IncV R ++ [(.bytes lo, notEnt)])))
  let c4 ← estSession peer
  k29WriteV c4 (k29EnvV (toCbor R.root) (some (k29IncV R ++ [(.bytes lo, notEnt), (.bytes hi, toCbor stray)])))
  let d4w := k29Ans peer ((← within 3000 (cRead c4)).getD none)
  cClose c4
  -- ══ D-5 (F136): ANY author signature that verifies suffices; others over the root ignored.
  -- PLANT K31-D5: authenticateExec back to findSignature (the first signature over the root).
  let E := k29Req peer clientSelf (rid := "k31-d5")
  let foreignValid := EntityCore.Identity.signEntity xSelf E.root
  let authorForged := s10Sig E.root.hash clientSelf.identityHash s10Zero
  let foreignForged := s10Sig E.root.hash xSelf.identityHash s10Zero
  let d5Foreign ← send clientSelf { E with included := (foreignValid.hash, foreignValid) :: E.included }
  let d5Forged ← send clientSelf { E with included := (authorForged.hash, authorForged) :: E.included }
  let d5ForgedLast ← send clientSelf { E with included := E.included ++ [(authorForged.hash, authorForged)] }
  let noAuthorSig := E.included.filter (fun kv => !(kv.2.typ == "system/signature"
    && (match bytesField kv.2 "target" with | some t => baEq t E.root.hash | none => false)))
  let d5OnlyForged ← send clientSelf { E with included := (authorForged.hash, authorForged) :: noAuthorSig }
  let d5OnlyForeign ← send clientSelf { E with included := (foreignValid.hash, foreignValid) :: (foreignForged.hash, foreignForged) :: noAuthorSig }
  -- ══ D-6 (F137): a connect EXECUTE carrying author or capability → 400 at §4.7 step 4; and
  -- the SENDER never writes one. PLANT K31-D6a: drop connectStructureFault's author/capability
  -- arm (renew+author answers 200). PLANT K31-D6b: `sendable` ignores the connection path.
  let (c6, _) ← rfEstablished peer
  let me := clientSelf
  let d6Author ← dAns peer c6 (k31Connect "renew" [("author", .bytes me.identityHash)])
  let d6Cap ← dAns peer c6 (k31Connect "renew" [("capability", .bytes (k31Key 0x31))])
  let full := k31Connect "renew" [("author", .bytes me.identityHash), ("audience", .text peer.localPeer),
    ("expires_at", .uint 99999999999999)]
  let fsg := EntityCore.Identity.signEntity me full.root
  let d6Full ← dAns peer c6 { full with included := [(me.identityHash, me.peerEntity), (fsg.hash, fsg)] }
  let d6Plain ← dAns peer c6 (k31Connect "renew")
  let d6Second ← dAns peer c6 (k31Root (authEnvFor clientSelf testH "k31-6") [("author", .bytes me.identityHash)])
  let (d6First, d6FirstEst) ← k31Pre peer (k31Root · [("author", .bytes me.identityHash)])
  let authoredConnect := EntityCore.Wire.makeExecute "k31-s" ("/" ++ peer.localPeer ++ "/system/protocol/connect")
    "renew" rfParams me.identityHash none none (some peer.localPeer)
  let sAuth := EntityCore.Wire.sendable { root := authoredConnect, included := [] }
  let sCap := EntityCore.Wire.sendable (k31Connect "renew" [("capability", .bytes (k31Key 0x31))])
  let entityConnect := k29With authoredConnect [("uri", .text ("entity://" ++ peer.localPeer ++ "/system/protocol/connect"))]
  let sEntity := EntityCore.Wire.sendable { root := entityConnect, included := [] }
  let sBare := EntityCore.Wire.sendable (k31Connect "renew")
  let sOther := EntityCore.Wire.sendable (k29Req peer clientSelf (rid := "k31-so"))
  -- the GENERAL execute path: outboundDispatch to a connection path sends it bare
  let (oc, _) ← stubConn .closed
  let sent ← IO.mkRef (none : Option Envelope)
  oc.outbound.set (some (fun e _ => do sent.set (some e); pure .closed))
  let _ ← EntityCore.Peer.outboundDispatch peer oc "system/protocol/connect" "renew" rfParams none none [] []
  let outConnect ← sent.get
  sent.set none
  let _ ← EntityCore.Peer.outboundDispatch peer oc ("/" ++ peer.localPeer ++ "/system/validate/echo") "echo" rfParams none none [] []
  let outOther ← sent.get
  let bareOut := match outConnect with
    | some e => (field e.root "author").isNone && (field e.root "capability").isNone && (field e.root "audience").isNone
    | none => false
  let authoredOut := match outOther with | some e => (field e.root "author").isSome | none => false
  -- and at the wire: writeFramed refuses an authored connect EXECUTE (no byte written)
  let (ws, wc) ← loopPair
  let wcio ← EntityCore.Transport.ConnIO.new ws none
  let wAuth ← EntityCore.Transport.writeFramed wcio { root := authoredConnect, included := [] }
  let wBare ← EntityCore.Transport.writeFramed wcio (k31Connect "renew")
  let wFirst := match ← within 3000 (cRead wc) with
    | some (some e) => textField e.root "request_id"
    | _ => none
  cClose wc; cClose ws
  -- ══ D-7 (F129) is WITHDRAWN at 0.8.3.40: §4.7 step 4 no longer refuses `once` on a connect
  -- EXECUTE; it is an unknown member, ignored (§2.10). Steps 2 and 3 still answer first.
  -- PLANT K31-D7: refuse `once: true` in connectStructureFault again — the renew and
  -- first-authenticate rows answer 400.
  let (c7, _) ← rfEstablished peer
  let d7Ping ← dAns peer c7 (k31Connect "ping" [("once", .bool true)])
  let d7Hello ← dAns peer c7 (k31Connect "hello" [("once", .bool true)])
  let d7Second ← dAns peer c7 (k31Root (authEnvFor clientSelf testH "k31-7") [("once", .bool true)])
  let d7Renew ← dAns peer c7 (k31Connect "renew" [("once", .bool true)])
  let d7Renew5 ← dAns peer c7 (k31Connect "renew" [("once", .uint 5)])
  let d7RenewF ← dAns peer c7 (k31Connect "renew" [("once", .bool false)])
  let (d7First, d7FirstEst) ← k31Pre peer (k31Root · [("once", .bool true)])
  -- ══ D-8 (F150): a refusal that read no request_id carries ""; the sender never writes "".
  -- PLANT K31-D8: `sendable` accepts an empty request_id.
  let c8 ← estSession peer
  let R8 := k29Req peer clientSelf [("request_id", .uint 7)] (rid := "k31-d8")
  k29WriteV c8 (k29EnvV (toCbor R8.root) (some (k29IncV R8 ++ [(.bytes hi, toCbor stray)])))
  let r8 := (← within 3000 (cRead c8)).getD none
  cClose c8
  let d8Ans := frameAnswer r8
  let d8Rid := r8.bind (fun e => field e.root "request_id")
  let d8RidShow : String := match d8Rid with
    | some (.text t) => s!"text '{t}'" | some _ => "not text" | none => "absent"
  let sEmpty := EntityCore.Wire.sendable (k29Req peer clientSelf (rid := ""))
  let sNumRid := EntityCore.Wire.sendable (k29Req peer clientSelf [("request_id", .uint 7)])
  let sRespEmpty := EntityCore.Wire.sendable
    { root := EntityCore.Wire.makeResponse "" 400 (EntityCore.Wire.errorResult "invalid_request"), included := [] }
  let (es, ec) ← loopPair
  let ecio ← EntityCore.Transport.ConnIO.new es none
  let wEmpty ← EntityCore.Transport.writeFramed ecio (k29Req peer clientSelf (rid := ""))
  let fresh ← EntityCore.Peer.freshRequestId
  cClose ec; cClose es
  -- ══ D-9 (F149): only §3.2's members are typed; a mistyped extension member is not a core 400.
  -- PLANT K31-D9: type `deliver_token` as a system/hash in executeFieldsTyped.
  let d9BadSig ← send clientSelf (k29Req peer clientSelf [("deliver_token", .uint 5)] (signer := xSelf) (rid := "k31-d9"))
  let d9Ok ← send clientSelf (k29Req peer clientSelf [("deliver_token", .uint 5)] (rid := "k31-d9ok"))
  let d9Other ← send clientSelf (k29Req peer clientSelf [("x_extension_member", .map [(.text "n", .text "x")])] (rid := "k31-d9x"))
  -- ══ F135: a zero-hash leaf grantee is not a well-formed grantee (§3.9) → 401.
  -- PLANT K31-F135: `wellFormedHash` admits the zero digest — the row answers 403.
  let zeroG := ByteArray.mk (Array.replicate 33 (0 : UInt8))
  let f135 ← send clientSelf (alReqG peer clientSelf zeroG (rid := "k31-f135"))
  -- ══ F128 (CORE-TREE-PATH-FLEX-1): resource admission before handler resolution and scope.
  -- PLANT K31-F128: delete dispatch's resourceTargetsAdmissible gate — the narrow-cap row
  -- answers 403 and the no-handler row 404.
  let fNarrow ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["../system/tree"])]
    (grants := narrowTree) (rel := "system/tree") (op := "get") (rid := "k31-f1"))
  let fNoH ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["../system/tree"])]
    (rel := "nohandler/here") (op := "get") (rid := "k31-f2"))
  let fOpen ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["../system/tree"])]
    (rel := "system/tree") (op := "get") (rid := "k31-f3"))
  let fStar ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["*/x"])]
    (grants := narrowTree) (rel := "system/tree") (op := "get") (rid := "k31-f4"))
  let fSecond ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["app/x", "./y"])]
    (grants := narrowTree) (rel := "system/tree") (op := "get") (rid := "k31-f5"))
  let fNoHOk ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["app/x"])]
    (rel := "nohandler/here") (op := "get") (rid := "k31-f6"))
  let fNarrowOk ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["other/x"])]
    (grants := narrowTree) (rel := "system/tree") (op := "get") (rid := "k31-f7"))
  let fUnsigned ← send clientSelf (k29Req peer clientSelf [("resource", targetsV ["../system/tree"])]
    (signer := xSelf) (rel := "system/tree") (op := "get") (rid := "k31-f8"))
  -- ══ Part B (F142 item 2, F146): grant scope empty iff requested_scope AND internal_scope
  -- are each absent or empty. PLANT K31-B: read `requested_scope: []` as THE scope (the
  -- truthy-[] reading of `requested_scope or internal_scope or []`).
  let x : Value := .text "x"
  let gse := EntityCore.Peer.grantScopeEmpty
  let bTT := [gse none none, gse (some []) none, gse none (some []), gse (some []) (some [])]
  let bFF := [gse (some []) (some [x]), gse (some [x]) none, gse (some [x]) (some []), gse none (some [x])]
  let bType := EntityCore.Peer.ownDeclaresNoScope true "system/type"
  let bTree := EntityCore.Peer.ownDeclaresNoScope true "system/tree"
  let bCap := EntityCore.Peer.ownDeclaresNoScope true "system/capability"
  let bp ← tCreate (openGrants := false) (conformance := true)
  -- RE-DERIVED 2026-12-07 (§6.2 0.8.3.27/.29: `max_scope` does not count): this row unbound
  -- system/tree's grant, but the tree (max_scope alone) declares NO grant scope and now has no
  -- grant to unbind. The compiled handler WITH a grant scope is system/capability.
  unbindOwnGrant bp "system/capability"
  let bAbsent ← dAns bp (← establishedConn) (k29Req bp clientSelf
    (rel := "system/capability") (op := "request") (rid := "k31-b1"))
  let bp2 ← tCreate (openGrants := false) (conformance := true)
  let (badTok, _) := EntityCore.Peer.mintTokenAt bp 1 bp2.identity.identityHash none none []  -- granter is NOT bp2
  plantRaw bp2 (grantPathFor bp2.localPeer "system/tree") badTok
  let bInvalid ← dAns bp2 (← establishedConn) (k29Req bp2 clientSelf [("resource", targetsV ["app/x"])]
    (rel := "system/tree") (op := "get") (rid := "k31-b2"))
  let bTypeOk ← dAns bp2 (← establishedConn) (k29Req bp2 clientSelf (rel := "system/type") (op := "validate") (rid := "k31-b3"))
  -- ══ -41-A Z-h / Z-i (CSF-14): nothing at authenticate resolves `grant.token`, so a
  -- `ZERO_HASH` token (33 zero bytes, nothing included) is of its type: it ESTABLISHES and
  -- confers nothing. A token that does not decode (`h''`, `h'00'`) or has a wrong width
  -- under the format this peer runs is not of its declared type: 400 invalid_request (§4.7
  -- step 4). RE-DERIVED 2026-12-01: this row asserted 400 for the zero hash (K31 §3.9).
  -- PLANT Z-h: keep `wellFormedHash` (the zero row turns red). PLANT Z-i: accept any byte
  -- string as grant.token (the three malformed rows turn red).
  let zeroTok := ByteArray.mk (Array.replicate 33 (0 : UInt8))
  let (zAns, zEst) ← k31Pre peer (fun _ => authEnvFor clientSelf testH "k31-z"
    (set := [("grant", .map [(.text "token", .bytes zeroTok)])]))
  let ziTok (t : ByteArray) := k31Pre peer (fun _ => authEnvFor clientSelf testH "k31-zi"
    (set := [("grant", .map [(.text "token", .bytes t)])]))
  let (ziEmpty, ziEmptyEst) ← ziTok ByteArray.empty
  let (ziOne, ziOneEst) ← ziTok (ByteArray.mk #[0x00])
  let (ziShort, ziShortEst) ← ziTok (ByteArray.mk (Array.replicate 32 (0 : UInt8)))
  pure [
    (s!"K31 D-1 pre-establishment authenticate with audience: 1 -> 400 invalid_request, NOT established (got {d1Aud} est={d1AudEst})",
      d1Aud == ir && !d1AudEst, true),
    (s!"K31 D-1 pre-establishment authenticate with once: 5 -> 200, established (0.8.3.40: an unknown member, not typed) (got {d1Once5} est={d1Once5Est})",
      d1Once5.1 == 200 && d1Once5Est, true),
    (s!"K31 D-1 antecedent: the same authenticate, well-typed -> 200, established (got {d1Ok} est={d1OkEst})",
      d1Ok.1 == 200 && d1OkEst, true),
    (s!"K31 D-1 an operation that is not text is 'anything else' -> the session ends, NO FRAME (got {d1OpNum})", d1OpNum == (0, "NO FRAME"), true),
    (s!"K31 D-1 a uri that is not text is 'anything else' -> NO FRAME (got {d1UriNum})", d1UriNum == (0, "NO FRAME"), true),
    (s!"K31 D-1 a SECOND authenticate with a mistyped audience -> 400 invalid_request (got {d1Second})", d1Second == ir, true),
    (s!"K31 D-1 over a socket: authenticate with audience: 1 -> a coded 400 invalid_request (got {w1Ans})", w1Ans == ir, true),
    (s!"K31 D-1 ... and the session ends (refused as §4.7 refuses an authenticate) (ended={w1Ended})", w1Ended, true),
    (s!"K31 D-2 params = an empty map (not a core/entity) -> 400 invalid_request (got {pEmpty})", pEmpty == ir, true),
    (s!"K31 D-2 params with a FALSE content_hash -> 400 invalid_request, never 500 (got {pFalse})", pFalse == ir, true),
    (s!"K31 D-2 params with no content_hash -> 400 invalid_request (got {pNoHash})", pNoHash == ir, true),
    (s!"K31 D-2 antecedent: params a bound core/entity -> 200 (got {pOk})", pOk.1 == 200, true),
    (s!"K31 D-2 resource with targets: 5 (under a narrow cap) -> 400 invalid_request, not 403 (got {rT5})", rT5 == ir, true),
    (s!"K31 D-2 resource targets [5] (not a system/tree/path) -> 400 invalid_request (got {rTNum})", rTNum == ir, true),
    (s!"K31 D-2 resource exclude: 3 -> 400 invalid_request (got {rEx3})", rEx3 == ir, true),
    (s!"K31 D-2 resource with no targets (a required member) -> 400 invalid_request (got {rNoT})", rNoT == ir, true),
    (s!"K31 D-2 bounds.ttl text -> 400 invalid_request (got {bBad})", bBad == ir, true),
    (s!"K31 D-2 bounds.visited [1] -> 400 invalid_request (got {bVis})", bVis == ir, true),
    (s!"K31 D-2 antecedent: a well-typed system/bounds -> 200 (got {bOk})", bOk.1 == 200, true),
    (s!"K31 D-2 a path is typed by string-ness only: target 'a//b' -> 400 invalid_path, not invalid_request (got {rPathStr})",
      rPathStr == (400, "invalid_path"), true),
    (s!"K31 D-4 not-entity entry (sorts FIRST) + mis-keyed entry -> 400 invalid_request (got {d4a})", d4a == ir, true),
    (s!"K31 D-4 not-entity entry (sorts LAST) + mis-keyed entry -> 400 invalid_request (got {d4b})", d4b == ir, true),
    (s!"K31 D-4 unsupported-format key (sorts first) + mis-keyed -> 400 unsupported_content_hash_format (got {d4c})",
      d4c == (400, "unsupported_content_hash_format"), true),
    (s!"K31 D-4 mis-keyed (sorts first) + unsupported-format key -> 400 unsupported_content_hash_format (got {d4d})",
      d4d == (400, "unsupported_content_hash_format"), true),
    (s!"K31 D-4 a false ROOT hash + a not-entity entry -> 400 invalid_request (the entity test precedes root binding) (got {d4root})",
      d4root == ir, true),
    (s!"K31 D-4 antecedent: the mis-keyed entry alone -> 400 hash_mismatch (got {d4mk})", d4mk == (400, "hash_mismatch"), true),
    (s!"K31 D-4 antecedent: the honest envelope decodes (got {d4ok})", d4ok == (200, "decoded"), true),
    (s!"K31 D-4 over a socket: not-entity + mis-keyed -> 400 invalid_request, signed (got {d4w.1} {d4w.2.1})",
      (d4w.1, d4w.2.1) == ir && d4w.2.2.2, true),
    (s!"K31 D-5 a VALID signature over the root by another signer, sorted first -> 200 (got {d5Foreign})", d5Foreign.1 == 200, true),
    (s!"K31 D-5 a FORGED author-claimed signature sorted first, the real one after -> 200 (got {d5Forged})", d5Forged.1 == 200, true),
    (s!"K31 D-5 ... and sorted last -> 200 (got {d5ForgedLast})", d5ForgedLast.1 == 200, true),
    (s!"K31 D-5 only a forged author signature -> 401 authentication_failed (got {d5OnlyForged})",
      d5OnlyForged == (401, "authentication_failed"), true),
    (s!"K31 D-5 only signatures by others (valid and forged) -> 401 authentication_failed (got {d5OnlyForeign})",
      d5OnlyForeign == (401, "authentication_failed"), true),
    (s!"K31 D-6 renew carrying author -> 400 invalid_request (got {d6Author})", d6Author == ir, true),
    (s!"K31 D-6 renew carrying capability -> 400 invalid_request (got {d6Cap})", d6Cap == ir, true),
    (s!"K31 D-6 renew + author, audience, expires_at and a valid author signature -> 400 invalid_request (got {d6Full})", d6Full == ir, true),
    (s!"K31 D-6 antecedent: a bare renew -> 200 (got {d6Plain})", d6Plain.1 == 200, true),
    (s!"K31 D-6 a SECOND authenticate carrying author -> 409 (state, step 3, before step 4) (got {d6Second})",
      d6Second == (409, "connection_already_established"), true),
    (s!"K31 D-6 a first authenticate carrying author -> 400 invalid_request, NOT established (got {d6First} est={d6FirstEst})",
      d6First == ir && !d6FirstEst, true),
    (s!"K31 D-6 sender: an authored connect EXECUTE is not sendable ({sAuth}); one with capability ({sCap}); entity:// spelling ({sEntity})",
      !sAuth && !sCap && !sEntity, true),
    (s!"K31 D-6 sender antecedents: a bare connect EXECUTE is sendable ({sBare}); an authored non-connect EXECUTE is ({sOther})",
      sBare && sOther, true),
    (s!"K31 D-6 sender, the GENERAL execute path: outboundDispatch to system/protocol/connect sends no author/capability/audience ({bareOut}); to echo it authors ({authoredOut})",
      bareOut && authoredOut, true),
    (s!"K31 D-6 sender at the wire: writeFramed refuses the authored connect EXECUTE ({wAuth}) and writes the bare one ({wBare}); the first frame read is the bare one ({wFirst})",
      !wAuth && wBare && wFirst == some "k31-renew", true),
    (s!"K31 D-7 withdrawn: once: true on an unimplemented connect operation (ping) -> 501 unsupported_operation (got {d7Ping})",
      d7Ping == (501, "unsupported_operation"), true),
    (s!"K31 D-7 ... on hello -> 501 unsupported_operation (got {d7Hello})", d7Hello == (501, "unsupported_operation"), true),
    (s!"K31 D-7 once: true on a SECOND authenticate -> 409 (got {d7Second})", d7Second == (409, "connection_already_established"), true),
    (s!"K31 D-7 withdrawn: once: true on renew -> 200, served (got {d7Renew})", d7Renew.1 == 200, true),
    (s!"K31 D-7 withdrawn: once: 5 on renew -> 200 (not typed: no longer a member) (got {d7Renew5})", d7Renew5.1 == 200, true),
    (s!"K31 D-7 withdrawn: once: false on renew -> 200 (got {d7RenewF})", d7RenewF.1 == 200, true),
    (s!"K31 D-7 withdrawn: once: true on a FIRST authenticate -> 200, established (got {d7First} est={d7FirstEst})",
      d7First.1 == 200 && d7FirstEst, true),
    (s!"K31 D-8 request_id: 7 + a mis-keyed entry -> 400 hash_mismatch (got {d8Ans})", d8Ans == (400, "hash_mismatch"), true),
    (s!"K31 D-8 ... carrying request_id PRESENT and \"\" (got {d8RidShow})",
      (match d8Rid with | some (.text "") => true | _ => false), true),
    (s!"K31 D-8 sender: an EXECUTE with request_id \"\" is not sendable ({sEmpty}); nor a non-text one ({sNumRid}); a REFUSAL carrying \"\" is ({sRespEmpty})",
      !sEmpty && !sNumRid && sRespEmpty, true),
    (s!"K31 D-8 sender at the wire: writeFramed refuses the empty request_id ({wEmpty}); freshRequestId is never empty ({fresh.length})",
      !wEmpty && fresh.length == 32, true),
    (s!"K31 D-9 a mistyped deliver_token on a request whose signature fails -> 401, not a core 400 (got {d9BadSig})",
      d9BadSig == (401, "authentication_failed"), true),
    (s!"K31 D-9 antecedent: the same, well-signed -> 200 (got {d9Ok})", d9Ok.1 == 200, true),
    (s!"K31 D-9 a member nothing in §3.2 declares -> not typed, 200 (got {d9Other})", d9Other.1 == 200, true),
    (s!"K31 F135 a zero-hash leaf grantee -> 401 (got {f135})", f135.1 == 401, true),
    (s!"K31 F128 a ../ target under a NARROW cap -> 400 invalid_path, not 403 (got {fNarrow})", fNarrow == (400, "invalid_path"), true),
    (s!"K31 F128 a ../ target at a path with NO handler -> 400 invalid_path, not 404 (got {fNoH})", fNoH == (400, "invalid_path"), true),
    (s!"K31 F128 a ../ target under an open cap -> 400 invalid_path (got {fOpen})", fOpen == (400, "invalid_path"), true),
    (s!"K31 F128 a */ target (NEVER_MATCH) -> 400 invalid_path (got {fStar})", fStar == (400, "invalid_path"), true),
    (s!"K31 F128 one admissible + one ./ target -> 400 invalid_path (every entry admitted) (got {fSecond})", fSecond == (400, "invalid_path"), true),
    (s!"K31 F128 antecedent: an admissible target at a no-handler path -> 404 handler_not_found (got {fNoHOk})",
      fNoHOk == (404, "handler_not_found"), true),
    (s!"K31 F128 antecedent: an admissible target outside a narrow cap -> 403 capability_denied (got {fNarrowOk})",
      fNarrowOk == (403, "capability_denied"), true),
    (s!"K31 F128 order: a ../ target on a request whose signature fails -> 401 (signature precedes admission) (got {fUnsigned})",
      fUnsigned.1 == 401, true),
    (s!"K31 Part B grantScopeEmpty: absent/absent, []/absent, absent/[], []/[] are EMPTY ({bTT})", bTT.all id, true),
    (s!"K31 Part B grantScopeEmpty: []/[x] (the truthy-[] trap), [x]/absent, [x]/[], absent/[x] are NOT empty ({bFF})", bFF.all (!·), true),
    -- RE-DERIVED 2026-12-07 from §6.2 (*"`max_scope` does not count, because it is the serve
    -- bound and confers nothing"*): system/tree, max_scope alone, declares NO grant scope.
    -- BEFORE: "system/tree (max_scope) no", the reading that counted max_scope.
    (s!"K31 Part B ownDeclaresNoScope: system/type yes ({bType}); system/tree (max_scope only, no grant scope) yes ({bTree}); system/capability (internal scope) no ({bCap})",
      bType && bTree && !bCap, true),
    (s!"K31 Part B a compiled handler WITH a grant scope (system/capability) and an ABSENT grant -> 403 permission_denied (got {bAbsent})",
      bAbsent == (403, "permission_denied"), true),
    (s!"K31 Part B a PRESENT grant failing a check (wrong granter) -> 403 permission_denied (got {bInvalid})",
      bInvalid == (403, "permission_denied"), true),
    (s!"K31 Part B antecedent: system/type (no grant scope, no grant) dispatches -> 501 (it implements no operation), never 403 (got {bTypeOk})",
      bTypeOk == (501, "unsupported_operation"), true),
    (s!"-41-A Z-h a ZERO_HASH authenticate grant.token (33 zero bytes, nothing included) -> 200, established (got {zAns} est={zEst})",
      zAns.1 == 200 && zEst, true),
    (s!"-41-A Z-i grant.token h'' -> 400 invalid_request, NOT established (got {ziEmpty} est={ziEmptyEst})",
      ziEmpty == ir && !ziEmptyEst, true),
    (s!"-41-A Z-i grant.token h'00' (a code, no digest) -> 400 invalid_request, NOT established (got {ziOne} est={ziOneEst})",
      ziOne == ir && !ziOneEst, true),
    (s!"-41-A Z-i grant.token 0x00 + 31 zero bytes (wrong width) -> 400 invalid_request, NOT established (got {ziShort} est={ziShortEst})",
      ziShort == ir && !ziShortEst, true) ]


-- ── K-32-1: amendment DRAFT 3 (PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-
-- ITSELF, DRAFT 3, sha256 a2c03690…), Part D's D-10…D-14. One group per ruling; every row names
-- its ruling id, and each group's PLANT line is the defect executed against it (K-32-1 report).

/-- (status, code, listing `count`, response `request_id`) of an in-process dispatch. -/
def k32Res (peer : EntityCore.Peer.Peer) (conn : EntityCore.Peer.Conn) (env : Envelope) :
    IO (Nat × String × Option Nat × Option String) := do
  match ← tDispatch peer conn env with
  | none => pure (0, "NO FRAME", none, none)
  | some r =>
    let res := (field r.root "result").bind ofCbor
    pure (((uintField r.root "status").getD 0).toNat,
          (res.bind (fun e => textField e "code")).getD "",
          res.bind (fun e => (uintField e "count").map (·.toNat)),
          textField r.root "request_id")

/-- A `system/hash` of format code `0x00` with an `n`-byte digest (32 is the right width). -/
def k32H0 (n : Nat) (b : UInt8) : ByteArray := ByteArray.mk ((0x00 :: List.replicate n b).toArray)
/-- A `system/hash` of format code `0x01` (a code this peer does not run) with an `n`-byte digest. -/
def k32H1 (n : Nat) (b : UInt8) : ByteArray := ByteArray.mk ((0x01 :: List.replicate n b).toArray)

set_option maxRecDepth 8000 in
def k32Cases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let ir := (400, "invalid_request")
  let ip := (400, "invalid_path")
  let send (e : Envelope) : IO (Nat × String) := do dAns peer (← establishedConn clientSelf) e
  let res (e : Envelope) : IO (Nat × String × Option Nat × Option String) := do
    k32Res peer (← establishedConn clientSelf) e
  let narrowTree := [gV ["system/tree"] ["app/*"] ["get"]]
  let treeGet (extra : List (String × Value)) (rid : String) (grants : List Value := EntityCore.Peer.openGrantsScope)
      (rel : String := "system/tree") (signer : EntityCore.Identity.Self := clientSelf) : Envelope :=
    k29Req peer clientSelf extra (grants := grants) (rel := rel) (op := "get") (rid := rid) (signer := signer)
  -- ══ D-10 (F151): a core `get` with no `resource` is checked on its prefix, the root.
  -- PLANT K32-D10: drop treeGet's absent-case `callerPathAllowed` on the root — the narrowed
  -- child's absent row answers 200 with an empty listing.
  let d10Absent ← res (treeGet [] "k32-d10a" (grants := narrowTree))
  let d10Named ← res (treeGet [("resource", targetsV [""])] "k32-d10n" (grants := narrowTree))
  let d10OpenAbsent ← res (treeGet [] "k32-d10oa")
  let d10OpenNamed ← res (treeGet [("resource", targetsV [""])] "k32-d10on")
  -- a narrowed child still reads what it holds when it NAMES it (the prefix check is the absent case only)
  let d10ChildNamed ← res (treeGet [("resource", targetsV ["app/"])] "k32-d10cn" (grants := narrowTree))
  -- ══ D-11 (F152): a stated minimum is member types.
  -- PLANT K32-D11a: drop the `targets` non-empty arm of isResourceTarget — `targets: []`
  -- answers 403. PLANT K32-D11b: drop the `request_id` non-empty arm — `request_id: ""`
  -- answers 200.
  let d11Narrow ← send (treeGet [("resource", targetsV [])] "k32-d11n" (grants := narrowTree))
  let d11Open ← send (treeGet [("resource", targetsV [])] "k32-d11o")
  let d11Echo ← send (k29Req peer clientSelf [("resource", targetsV [])] (rid := "k32-d11e"))
  let d11Rid ← res (k29Req peer clientSelf (rid := ""))
  let d11RidForged ← send (k29Req peer clientSelf (signer := xSelf) (rid := ""))
  let d11RidOk ← send (k29Req peer clientSelf (rid := "k32-d11ok"))
  let d11TwoEmpties ← send (treeGet [("resource", targetsExclV ["app/x"] ["app/x"])] "k32-d11te")
  let d11ExclEmpty ← send (treeGet [("resource", targetsExclV ["app/x"] [])] "k32-d11xe")
  let d11ExclOnly ← send (treeGet [("resource", .map [(.text "exclude", .array [])])] "k32-d11xo")
  -- before establishment: request_id "" on authenticate is step 1a, the session ends
  let (d11Pre, d11PreEst) ← k31Pre peer (k31Root · [("request_id", .text "")])
  -- ══ D-12 (F154): inside the hash-format cause, MALFORMED wins, order-independently.
  -- Already held (boundaryCause, D-4). PLANT K32-D12: a POSITIONAL order inside the cause —
  -- the first failing hash in read order answers — the unsupported-first rows answer
  -- unsupported_content_hash_format.
  let R := k29Req peer clientSelf (rid := "k32-d12")
  let stray := make "test/elsewhere" (.map [(.text "n", .uint 2)])
  let unsup := k32H1 32 0x22            -- 33 bytes, a code this peer does not run
  let malShort := k32H0 31 0x11         -- 32 bytes: supported code, wrong width (sorts BEFORE unsup)
  let malLong := k32H0 33 0x11          -- 34 bytes: supported code, wrong width (sorts AFTER unsup)
  let undec := ByteArray.mk #[0x80, 0x00]  -- a non-minimal varint: does not decode (sorts first)
  let undecLong := ByteArray.mk ((0x80 :: 0x80 :: List.replicate 34 (0x00 : UInt8)).toArray)  -- 36 bytes, sorts last
  let unsupShortLen := k32H1 3 0x22     -- unsupported code at a "wrong" length: still unsupported
  let env (extra : List (Value × Value)) : Nat × String :=
    k29Decode (k29EnvV (toCbor R.root) (some (k29IncV R ++ extra)))
  let d12MalFirst := env [(.bytes malShort, toCbor stray), (.bytes unsup, toCbor stray)]
  let d12MalLast := env [(.bytes unsup, toCbor stray), (.bytes malLong, toCbor stray)]
  let d12MalLastRev := env [(.bytes malLong, toCbor stray), (.bytes unsup, toCbor stray)]
  let d12UndecFirst := env [(.bytes undec, toCbor stray), (.bytes unsup, toCbor stray)]
  let d12UndecLast := env [(.bytes unsup, toCbor stray), (.bytes undecLong, toCbor stray)]
  -- the ROOT's content_hash unsupported (read first) + a malformed included key
  let d12Root := k29Decode (k29EnvV (k29EntV R.root (some unsup)) (some (k29IncV R ++ [(.bytes malLong, toCbor stray)])))
  -- an included VALUE's content_hash malformed + an unsupported key elsewhere
  let d12Val := env [(.bytes unsup, toCbor stray), (.bytes (k31Key 0x44), k29EntV stray (some malLong))]
  let d12UnsupAlone := env [(.bytes unsup, toCbor stray)]
  let d12UnsupLen := env [(.bytes unsupShortLen, toCbor stray)]
  let d12MalAlone := env [(.bytes malLong, toCbor stray)]
  -- the pure verdict, both list orders, directly
  let rv := toCbor R.root
  let pair (a b : ByteArray) : List (Value × Value) := k29IncV R ++ [(.bytes a, toCbor stray), (.bytes b, toCbor stray)]
  let bc1 := EntityCore.Model.boundaryCause rv (pair unsup malLong)
  let bc2 := EntityCore.Model.boundaryCause rv (pair malLong unsup)
  let isMal (o : Option EntityCore.Model.EnvelopeRefusal) : Bool := match o with | some .malformed => true | _ => false
  -- over a socket: unsupported + malformed → a signed 400 invalid_request
  let c12 ← estSession peer
  k29WriteV c12 (k29EnvV (toCbor R.root) (some (k29IncV R ++ [(.bytes unsup, toCbor stray), (.bytes malLong, toCbor stray)])))
  let d12w := k29Ans peer ((← within 3000 (cRead c12)).getD none)
  cClose c12
  -- ══ D-13 (F155 a): a connect EXECUTE carries none of author, capability, audience, expires_at.
  -- PLANT K32-D13a: connectStructureFault back to author/capability only — renew + audience
  -- (and + expires_at) answers 200. PLANT K32-D13b: `sendable` back to author/capability only.
  let (c13, _) ← rfEstablished peer
  let d13Aud ← dAns peer c13 (k31Connect "renew" [("audience", .text peer.localPeer)])
  let d13Exp ← dAns peer c13 (k31Connect "renew" [("expires_at", .uint 99999999999999)])
  let d13Plain ← dAns peer c13 (k31Connect "renew")
  -- the order guards (G-K32-1/2): step 4 follows steps 2 and 3
  let d13PingAud ← dAns peer c13 (k31Connect "ping" [("audience", .text peer.localPeer)])
  let d13PingAll ← dAns peer c13 (k31Connect "ping" [("once", .bool true), ("author", .bytes clientSelf.identityHash),
    ("expires_at", .uint 99999999999999)])
  let d13SecondAud ← dAns peer c13 (k31Root (authEnvFor clientSelf testH "k32-13a") [("audience", .text peer.localPeer)])
  let d13SecondExp ← dAns peer c13 (k31Root (authEnvFor clientSelf testH "k32-13e") [("expires_at", .uint 99999999999999)])
  let d13SecondAll ← dAns peer c13 (k31Root (authEnvFor clientSelf testH "k32-13o") [("once", .bool true),
    ("author", .bytes clientSelf.identityHash), ("expires_at", .uint 99999999999999)])
  let (d13FirstExp, d13FirstExpEst) ← k31Pre peer (k31Root · [("expires_at", .uint 99999999999999)])
  let (d13FirstAud, d13FirstAudEst) ← k31Pre peer (k31Root · [("audience", .text peer.localPeer)])
  -- the SENDER's half
  let sAud := EntityCore.Wire.sendable (k31Connect "renew" [("audience", .text peer.localPeer)])
  let sExp := EntityCore.Wire.sendable (k31Connect "renew" [("expires_at", .uint 99999999999999)])
  let sBare := EntityCore.Wire.sendable (k31Connect "renew")
  let sOther := EntityCore.Wire.sendable (k29Req peer clientSelf (rid := "k32-so"))
  let (oc, _) ← stubConn .closed
  let sent ← IO.mkRef (none : Option Envelope)
  oc.outbound.set (some (fun e _ => do sent.set (some e); pure .closed))
  let _ ← EntityCore.Peer.outboundDispatch peer oc ("/" ++ peer.localPeer ++ "/system/protocol/connect") "renew" rfParams none none [] []
  let outConnect ← sent.get
  let bareOut := match outConnect with
    | some e => EntityCore.Wire.connectAuthoringMembers.all (fun k => (field e.root k).isNone)
    | none => false
  let (ws, wc) ← loopPair
  let wcio ← EntityCore.Transport.ConnIO.new ws none
  let wAud ← EntityCore.Transport.writeFramed wcio (k31Connect "renew" [("audience", .text peer.localPeer)])
  let wBare ← EntityCore.Transport.writeFramed wcio (k31Connect "renew")
  let wFirst := match ← within 3000 (cRead wc) with
    | some (some e) => (field e.root "audience").isNone && textField e.root "request_id" == some "k31-renew"
    | _ => false
  cClose wc; cClose ws
  -- ══ D-14 (F155 b): resource admission admits every path in `targets` AND `exclude`.
  -- PLANT K32-D14: dispatch back to resourceTargetsAdmissible (targets only) — the exclude rows
  -- answer 200, 403, 404 or path_required.
  let d14Root ← send (treeGet [("resource", targetsExclV [""] ["../system/tree"])] "k32-d14r")
  let d14Dot ← send (treeGet [("resource", targetsExclV ["app/x"] ["./y"])] "k32-d14d")
  let d14Star ← send (treeGet [("resource", targetsExclV ["app/x"] ["*/x"])] "k32-d14s")
  let d14Dbl ← send (treeGet [("resource", targetsExclV ["app/x"] ["a//b"])] "k32-d14b")
  let d14Narrow ← send (treeGet [("resource", targetsExclV ["other/x"] ["../x"])] "k32-d14n" (grants := narrowTree))
  let d14NoH ← send (treeGet [("resource", targetsExclV ["app/x"] ["../x"])] "k32-d14h" (rel := "nohandler/here"))
  let d14Self ← send (treeGet [("resource", targetsExclV ["app/x"] ["app/x", "../x"])] "k32-d14x")
  let d14Second ← send (treeGet [("resource", targetsExclV ["app/x"] ["app/y", "../z"])] "k32-d14t")
  let d14Unsigned ← send (treeGet [("resource", targetsExclV ["app/x"] ["../x"])] "k32-d14u" (signer := xSelf))
  -- antecedents: an admissible exclude, a wildcard-first-segment pattern, an absolute one
  let d14Pattern ← send (treeGet [("resource", targetsExclV [""] ["/*/secret"])] "k32-d14p")
  let d14Abs ← send (treeGet [("resource", targetsExclV [""] ["/" ++ peer.localPeer ++ "/app/*"])] "k32-d14a")
  let d14OkNoH ← send (treeGet [("resource", targetsExclV ["app/x"] ["app/y"])] "k32-d14o" (rel := "nohandler/here"))
  pure [
    (s!"K32 D-10 a get with NO resource under a narrowed child (app/*) -> 403 capability_denied, checked on its prefix the root (got {d10Absent.1} {d10Absent.2.1})",
      (d10Absent.1, d10Absent.2.1) == (403, "capability_denied"), true),
    (s!"K32 D-10 ... the same as naming the root, targets [\"\"] (got {d10Named.1} {d10Named.2.1})",
      (d10Named.1, d10Named.2.1) == (403, "capability_denied"), true),
    (s!"K32 D-10 catch-all grant: absent -> 200 with the SAME count as targets [\"\"] (CORE-RESOURCE-TWO-EMPTIES-1 arm (a)) (absent {d10OpenAbsent.1} count {d10OpenAbsent.2.2.1}, named {d10OpenNamed.1} count {d10OpenNamed.2.2.1})",
      d10OpenAbsent.1 == 200 && d10OpenNamed.1 == 200 && d10OpenAbsent.2.2.1.isSome
        && d10OpenAbsent.2.2.1 == d10OpenNamed.2.2.1 && d10OpenAbsent.2.2.1 != some 0, true),
    (s!"K32 D-10 antecedent: the narrowed child NAMING app/ -> 200 (the prefix check is the absent case only) (got {d10ChildNamed.1} {d10ChildNamed.2.1})",
      d10ChildNamed.1 == 200, true),
    (s!"K32 D-11 resource targets [] under a narrowed child -> 400 invalid_request, not 403 (got {d11Narrow})", d11Narrow == ir, true),
    (s!"K32 D-11 resource targets [] under a catch-all grant -> 400 invalid_request (got {d11Open})", d11Open == ir, true),
    (s!"K32 D-11 resource targets [] at the echo handler -> 400 invalid_request (got {d11Echo})", d11Echo == ir, true),
    (s!"K32 D-11 request_id \"\" -> 400 invalid_request (got {d11Rid.1} {d11Rid.2.1})", (d11Rid.1, d11Rid.2.1) == ir, true),
    (s!"K32 D-11 ... the refusal carries request_id \"\" (D-8's value) (got {d11Rid.2.2.2})", d11Rid.2.2.2 == some "", true),
    (s!"K32 D-11 request_id \"\" under a FORGED signature -> 400 invalid_request (member types precede the signature) (got {d11RidForged})",
      d11RidForged == ir, true),
    (s!"K32 D-11 antecedent: the same request with a non-empty request_id -> 200 (got {d11RidOk})", d11RidOk.1 == 200, true),
    (s!"K32 D-11 the two empties untouched: targets [app/x], exclude [app/x] -> 400 path_required (got {d11TwoEmpties})",
      d11TwoEmpties == (400, "path_required"), true),
    (s!"K32 D-11 exclude [] states no minimum: targets [app/x], exclude [] is well-typed, not 400 invalid_request (got {d11ExclEmpty})",
      d11ExclEmpty != ir && d11ExclEmpty.1 != 0, true),
    (s!"K32 D-11 order guard: resource with exclude [] and no targets -> 400 invalid_request (got {d11ExclOnly})", d11ExclOnly == ir, true),
    (s!"K32 D-11 a FIRST authenticate with request_id \"\" -> 400 invalid_request, NOT established (got {d11Pre} est={d11PreEst})",
      d11Pre == ir && !d11PreEst, true),
    (s!"K32 D-12 a wrong-width hash (sorts first) + an unsupported one -> 400 invalid_request (got {d12MalFirst})", d12MalFirst == ir, true),
    (s!"K32 D-12 an unsupported hash (sorts first) + a wrong-width one -> 400 invalid_request (got {d12MalLast})", d12MalLast == ir, true),
    (s!"K32 D-12 ... written in the other order -> 400 invalid_request (got {d12MalLastRev})", d12MalLastRev == ir, true),
    (s!"K32 D-12 an undecodable hash (sorts first) + an unsupported one -> 400 invalid_request (got {d12UndecFirst})", d12UndecFirst == ir, true),
    (s!"K32 D-12 an unsupported hash (sorts first) + an undecodable one -> 400 invalid_request (got {d12UndecLast})", d12UndecLast == ir, true),
    (s!"K32 D-12 the ROOT's content_hash unsupported (read first) + a malformed included key -> 400 invalid_request (got {d12Root})", d12Root == ir, true),
    (s!"K32 D-12 an unsupported key + a malformed included content_hash -> 400 invalid_request (got {d12Val})", d12Val == ir, true),
    (s!"K32 D-12 boundaryCause, both list orders of (unsupported, malformed) -> malformed ({isMal bc1}, {isMal bc2})", isMal bc1 && isMal bc2, true),
    (s!"K32 D-12 antecedent: an unsupported hash alone -> 400 unsupported_content_hash_format (got {d12UnsupAlone})",
      d12UnsupAlone == (400, "unsupported_content_hash_format"), true),
    (s!"K32 D-12 an unsupported format at a 'wrong' length is still unsupported, whatever its length (got {d12UnsupLen})",
      d12UnsupLen == (400, "unsupported_content_hash_format"), true),
    (s!"K32 D-12 antecedent: a wrong-width hash alone -> 400 invalid_request (got {d12MalAlone})", d12MalAlone == ir, true),
    (s!"K32 D-12 over a socket: unsupported + wrong-width -> a signed 400 invalid_request (got {d12w.1} {d12w.2.1})",
      (d12w.1, d12w.2.1) == ir && d12w.2.2.2, true),
    (s!"K32 D-13 renew carrying audience alone -> 400 invalid_request (got {d13Aud})", d13Aud == ir, true),
    (s!"K32 D-13 renew carrying expires_at alone -> 400 invalid_request (got {d13Exp})", d13Exp == ir, true),
    (s!"K32 D-13 antecedent: a bare renew -> 200 (got {d13Plain})", d13Plain.1 == 200, true),
    (s!"K32 D-13 order: an unimplemented connect op (ping) + audience -> 501 (step 2 before step 4) (got {d13PingAud})",
      d13PingAud == (501, "unsupported_operation"), true),
    (s!"K32 D-13 order guard G-K32-1: ping + once + author + expires_at -> 501 unsupported_operation (got {d13PingAll})",
      d13PingAll == (501, "unsupported_operation"), true),
    (s!"K32 D-13 order: a SECOND authenticate + audience -> 409 (got {d13SecondAud})", d13SecondAud == (409, "connection_already_established"), true),
    (s!"K32 D-13 order: a SECOND authenticate + expires_at -> 409 (got {d13SecondExp})", d13SecondExp == (409, "connection_already_established"), true),
    (s!"K32 D-13 order guard G-K32-2: a SECOND authenticate + once + author + expires_at -> 409 (got {d13SecondAll})",
      d13SecondAll == (409, "connection_already_established"), true),
    (s!"K32 D-13 a FIRST authenticate + expires_at -> 400 invalid_request, NOT established (got {d13FirstExp} est={d13FirstExpEst})",
      d13FirstExp == ir && !d13FirstExpEst, true),
    (s!"K32 D-13 a FIRST authenticate + audience -> 400 invalid_request, NOT established (got {d13FirstAud} est={d13FirstAudEst})",
      d13FirstAud == ir && !d13FirstAudEst, true),
    (s!"K32 D-13 sender: a connect EXECUTE with audience is not sendable ({sAud}); with expires_at ({sExp})", !sAud && !sExp, true),
    (s!"K32 D-13 sender antecedents: a bare connect EXECUTE is sendable ({sBare}); an authored non-connect EXECUTE is ({sOther})", sBare && sOther, true),
    (s!"K32 D-13 sender, the GENERAL execute path: outboundDispatch to the absolute connection path sends none of the four ({bareOut})", bareOut, true),
    (s!"K32 D-13 sender at the wire: writeFramed refuses connect + audience ({wAud}), writes the bare one ({wBare}), the first frame read is the bare one ({wFirst})",
      !wAud && wBare && wFirst, true),
    (s!"K32 D-14 targets [\"\"], exclude [../system/tree] -> 400 invalid_path (got {d14Root})", d14Root == ip, true),
    (s!"K32 D-14 exclude [./y] -> 400 invalid_path (got {d14Dot})", d14Dot == ip, true),
    (s!"K32 D-14 exclude [*/x] -> 400 invalid_path (got {d14Star})", d14Star == ip, true),
    (s!"K32 D-14 exclude [a//b] -> 400 invalid_path (got {d14Dbl})", d14Dbl == ip, true),
    (s!"K32 D-14 an inadmissible exclude under a narrowed child, target outside it -> 400 invalid_path, not 403 (got {d14Narrow})", d14Narrow == ip, true),
    (s!"K32 D-14 an inadmissible exclude at a path with NO handler -> 400 invalid_path, not 404 (got {d14NoH})", d14NoH == ip, true),
    (s!"K32 D-14 targets [app/x], exclude [app/x, ../x] -> 400 invalid_path, not path_required (got {d14Self})", d14Self == ip, true),
    (s!"K32 D-14 one admissible + one ../ exclude -> 400 invalid_path (every entry admitted) (got {d14Second})", d14Second == ip, true),
    (s!"K32 D-14 order: an inadmissible exclude on a request whose signature fails -> 401 (got {d14Unsigned})", d14Unsigned.1 == 401, true),
    (s!"K32 D-14 antecedent: exclude [/*/secret] (a pattern, wildcard first segment) is admitted -> 200 (got {d14Pattern})", d14Pattern.1 == 200, true),
    (s!"K32 D-14 antecedent: an absolute exclude pattern is admitted -> 200 (got {d14Abs})", d14Abs.1 == 200, true),
    (s!"K32 D-14 antecedent: admissible exclude at a no-handler path -> 404 handler_not_found (got {d14OkNoH})",
      d14OkNoH == (404, "handler_not_found"), true) ]




-- ════════════════════════════════════════════════════════════════════════════════
-- K33 — 0.8.3.29 (F156 F157 F159) and post-0.8.3.29 DRAFT 2 (F160 items 1–6, D-15, D-16,
-- F164; D-17 RETIRED by post-0.8.3.30 C, its inputs kept as C's no-write-rule rows). One group per ruling; every refused input beside an admitted one
-- (GUIDE-CONFORMANCE §2.4a, F165); every decoy planted in BOTH orders.
-- ════════════════════════════════════════════════════════════════════════════════

/-- A one-character string (`Char.ofNat n`): the control characters D-16 rules on. -/
def k33Ch (n : Nat) : String := String.singleton (Char.ofNat n)

/-- Lexicographic `<` on byte lists: ECF's order for equal-length map keys. -/
def k33LtL : List UInt8 → List UInt8 → Bool
  | [], _ :: _ => true
  | _, [] => false
  | x :: xs, y :: ys => if x < y then true else if y < x then false else k33LtL xs ys

def k33Lt (a b : ByteArray) : Bool := k33LtL a.toList b.toList

/-- A decoy `system/peer`: `honest`'s `public_key` and `key_type` (so the same `peer_id`)
plus an extra data member the decoder ignores, so another content hash — ground until it sorts
BEFORE (`first`) or AFTER the honest entity in ECF key order. -/
def k33Decoy (honest : Entity) (first : Bool) : Entity := Id.run do
  let base : List (Value × Value) := match honest.data with | .map kvs => kvs | _ => []
  let mut d := make "system/peer" (.map (base ++ [(.text "k33_decoy", .uint 0)]))
  for n in [0:512] do
    d := make "system/peer" (.map (base ++ [(.text "k33_decoy", .uint (UInt64.ofNat n))]))
    if k33Lt d.hash honest.hash == first then return d
  return d

/-- `sig` re-attributed to `signer` (the same target and the same bytes): it verifies under
the same key, whichever of two same-key entities it names. -/
def k33Reattr (sig : Entity) (signer : ByteArray) : Entity :=
  match sig.data with
  | .map kvs => make "system/signature" (.map (kvs.map (fun kv => match kv.1 with
      | .text "signer" => (kv.1, .bytes signer) | _ => kv)))
  | _ => sig

/-- `sig` with its optional `algorithm` member dropped: a DIFFERENT entity that still verifies. -/
def k33NoAlg (sig : Entity) : Entity :=
  match sig.data with
  | .map kvs => make "system/signature" (.map (kvs.filter (fun kv => match kv.1 with
      | .text "algorithm" => false | _ => true)))
  | _ => sig

/-- `sig` with a leftover `algorithm` member added (post-0.8.3.30 C DRAFT 5 item 7a: what a
pre-C peer still emits; received, it is ignored): a DIFFERENT entity that still verifies. -/
def k33WithAlg (sig : Entity) : Entity :=
  match sig.data with
  | .map kvs => make sig.typ (.map (kvs.filter (fun kv => match kv.1 with
      | .text "algorithm" => false | _ => true) ++ [(.text "algorithm", .text "ed25519")]))
  | _ => sig

/-- Dial `pb` (served with `edit` applied to its first frame) from `pa`; `some d` when the
session established. -/
def k33Dial (pa pb : EntityCore.Peer.Peer) (edit : Envelope → Envelope) :
    IO (Option EntityCore.Transport.Dialed) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection pb s (firstFrameEdit := edit)) .dedicated
  match ← within 8000 (EntityCore.Transport.dial pa port pb.localPeer) with
  | some (.ok d) => pure (some d)
  | _ => pure none

/-- `k33Dial`, keeping WHY a dial ended (`none` = it never answered within the bound). -/
def k33DialE (pa pb : EntityCore.Peer.Peer) (edit : Envelope → Envelope) :
    IO (Option (Except EntityCore.Transport.DialError EntityCore.Transport.Dialed)) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _ ← IO.asTask (do
    let s ← EntityCore.Net.tcpAccept lfd
    EntityCore.Net.tcpClose lfd
    EntityCore.Transport.serveConnection pb s (firstFrameEdit := edit)) .dedicated
  within 8000 (EntityCore.Transport.dial pa port pb.localPeer)

/-- `included` in ECF key order (every key a 33-byte content hash, so byte-lexicographic):
the order the wire delivers it in, so a list position IS the order a reader iterates. -/
def k33Ecf (inc : List (ByteArray × Entity)) : List (ByteArray × Entity) :=
  (inc.toArray.qsort (fun a b => k33Lt a.1 b.1)).toList

/-- `e`'s position in `inc` (999 = absent): which of two candidates a reader meets first. -/
def k33Pos (inc : List (ByteArray × Entity)) (e : Entity) : Nat :=
  (inc.findIdx? (fun kv => baEq kv.1 e.hash)).getD 999

set_option maxRecDepth 16000 in
def k33Cases : IO (List (String × Bool × Bool)) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let lp := peer.localPeer
  let ip := (400, "invalid_path")
  let send (e : Envelope) : IO (Nat × String) := do dAns peer (← establishedConn clientSelf) e
  let narrowTree := [gV ["system/tree"] ["app/*"] ["get"]]
  let treeReq (op : String) (extra : List (String × Value)) (rid : String)
      (grants : List Value := EntityCore.Peer.openGrantsScope) (params : Option Entity := none) : Envelope :=
    let base := k29Req peer clientSelf extra (grants := grants) (rel := "system/tree") (op := op) (rid := rid)
    match params with
    | none => base
    | some p =>
      let root := k29With base.root [("params", toCbor p)]
      let sg := EntityCore.Identity.signEntity clientSelf root
      { root, included := base.included.filter (fun kv => kv.2.typ != "system/signature"
            || !(match bytesField kv.2 "target" with | some t => baEq t base.root.hash | none => false))
          ++ [(sg.hash, sg)] }
  let get (extra : List (String × Value)) (rid : String) (grants : List Value := EntityCore.Peer.openGrantsScope) :=
    send (treeReq "get" extra rid grants)
  let echo (extra : List (String × Value)) (rid : String) (grants : List Value := EntityCore.Peer.openGrantsScope) :=
    send (k29Req peer clientSelf extra (grants := grants) (rid := rid))
  let putReq (rel : String) (e : Entity) (rid : String) : IO (Nat × String) :=
    send (treeReq "put" [("resource", targetsV [rel])] rid
      (params := some (make "system/tree/put-request" (.map [(.text "entity", toCbor e)]))))
  -- ══ F156 (0.8.3.29): effective_targets — an unmatchable CALLER exclude covers every target.
  -- PLANT K33-F156: drop effectiveTargets' NEVER_MATCH guard — the rows answer (["app/x"], true).
  let execRes (r : Value) : Entity := make "system/protocol/execute" (.map [(.text "resource", r)])
  let et (ts xs : List String) := EntityCore.Capability.effectiveTargets lp (execRes (targetsExclV ts xs))
  let f156a := et ["app/x"] ["../nope"]
  let f156b := et ["app/x", "app/y"] ["*/x"]
  let f156c := et ["app/x"] ["app/z", "./q"]
  let f156d := et ["app/x"] ["./q", "app/z"]
  let f156ok := et ["app/x", "app/y"] ["app/y"]
  let f156none := et ["app/x"] ["app/z"]
  -- ══ F157 (0.8.3.29): admission over targets AND exclude — §1.4's rules, or NEVER_MATCH → 400.
  -- PLANT K33-F157: resourceAdmissible back to `targets` only — the exclude rows answer 200.
  let f157tDbl ← echo [("resource", targetsV ["/a//secret"])] "k33-157td"
  let f157xDbl ← echo [("resource", targetsExclV ["app/x"] ["/a//secret"])] "k33-157xd"
  let f157xNul ← echo [("resource", targetsExclV ["app/x"] ["a" ++ k33Ch 0 ++ "b"])] "k33-157xn"
  let f157xNM ← echo [("resource", targetsExclV ["app/x"] ["../x"])] "k33-157xm"
  let f157tNM ← echo [("resource", targetsV ["*/x"])] "k33-157tm"
  let f157xOk ← echo [("resource", targetsExclV ["app/x"] ["/*/secret"])] "k33-157xo"
  let f157tOk ← echo [("resource", targetsV ["app/x"])] "k33-157to"
  -- ══ F164 (DRAFT 2): admission does not call validate_absolute_path, nor test segment one.
  -- PLANT K33-F164: admission runs validateAbsolutePath on an absolute entry — the
  -- not-a-peer-id rows answer 400 invalid_path.
  let f164open ← echo [("resource", targetsV ["/not-a-peer-id/x"])] "k33-164o"
  let f164narrow ← echo [("resource", targetsV ["/not-a-peer-id/x"])] "k33-164n" (grants := narrowTree)
  let f164star ← get [("resource", targetsExclV [""] ["/*/secret"])] "k33-164s"
  let f164dbl ← echo [("resource", targetsV ["//x"])] "k33-164d"
  let f164xdbl ← echo [("resource", targetsExclV ["app/x"] ["/a//secret"])] "k33-164x"
  -- ... and at the TREE: a read is answered by scope (found nothing: 404), a write is refused at
  -- storage (validate_absolute_path). PLANT K33-F164t: treeGet back to the storage check.
  let f164tget ← get [("resource", targetsV ["/not-a-peer-id/x"])] "k33-164tg"
  let f164tgetN ← get [("resource", targetsV ["/not-a-peer-id/x"])] "k33-164tn" narrowTree
  let f164tput ← putReq "/not-a-peer-id/x" (make "test/k33-164" (.map [(.text "v", .uint 1)])) "k33-164tp"
  -- ══ D-15 (DRAFT 2): the scheme is not a segment; canonicalize normalizes first.
  -- PLANT K33-D15a: drop canonSegs' `entity://` arm — under the narrowed child the schemed
  -- spelling answers 403 where the absolute one answers 200. PLANT K33-D15b: admission tests the
  -- raw entry — every `entity://{p}/x` row answers 400 invalid_path.
  let held := make "test/k33-held" (.map [(.text "v", .uint 15)])
  EntityCore.Store.bind peer.store (localAbs peer "app/k33") held
  let schemed := "entity://" ++ lp ++ "/app/k33"
  let absol := "/" ++ lp ++ "/app/k33"
  let d15s ← get [("resource", targetsV [schemed])] "k33-15s"
  let d15a ← get [("resource", targetsV [absol])] "k33-15a"
  let d15sN ← get [("resource", targetsV [schemed])] "k33-15sn" narrowTree
  let d15aN ← get [("resource", targetsV [absol])] "k33-15an" narrowTree
  let fp := ySelf.peerId
  let d15fs ← get [("resource", targetsV ["entity://" ++ fp ++ "/x"])] "k33-15fs"
  let d15fa ← get [("resource", targetsV ["/" ++ fp ++ "/x"])] "k33-15fa"
  let d15es ← echo [("resource", targetsV ["entity://" ++ fp ++ "/x"])] "k33-15es"
  let d15ea ← echo [("resource", targetsV ["/" ++ fp ++ "/x"])] "k33-15ea"
  let d15dblL ← echo [("resource", targetsV ["entity://" ++ lp ++ "//x"])] "k33-15dl"
  let d15dblF ← echo [("resource", targetsV ["entity://" ++ fp ++ "//x"])] "k33-15df"
  let d15tri ← echo [("resource", targetsV ["entity:///x"])] "k33-15t"
  let d15bare ← echo [("resource", targetsV ["entity://"])] "k33-15b"
  -- an exclude in the schemed spelling narrows exactly as the absolute one does
  let d15xs ← get [("resource", targetsExclV ["app/k33"] [schemed])] "k33-15xs"
  let d15xa ← get [("resource", targetsExclV ["app/k33"] [absol])] "k33-15xa"
  -- ══ D-16 (DRAFT 2): §1.4's path rules in one predicate — C0, DEL and `//`.
  -- PLANT K33-D16: drop pathRulesHold's control-character arm — the U+0001/U+007F rows answer
  -- 404/200 and the pure rows flip.
  let c01 := "app/a" ++ k33Ch 1 ++ "b"
  let c7f := "app/a" ++ k33Ch 0x7f ++ "b"
  let c85 := "app/a" ++ k33Ch 0x85 ++ "b"
  let csp := "app/a b"
  let d16get01 ← get [("resource", targetsV [c01])] "k33-16g1"
  let d16get7f ← get [("resource", targetsV [c7f])] "k33-16g7"
  let d16get85 ← get [("resource", targetsV [c85])] "k33-16g8"
  let d16getSp ← get [("resource", targetsV [csp])] "k33-16gs"
  let d16x01 ← get [("resource", targetsExclV ["app/k33"] [c01])] "k33-16x1"
  -- under a child whose operations exclude get: admission precedes scope, so 400, not 403
  let putOnly := [gV ["system/tree"] ["app/*"] ["put"]]
  let d16po01 ← get [("resource", targetsV [c01])] "k33-16p1" putOnly
  let d16poSp ← get [("resource", targetsV [csp])] "k33-16ps" putOnly
  -- at a tree write, and the admitted spellings round-trip
  let w := make "test/k33-w" (.map [(.text "v", .uint 16)])
  let d16put01 ← putReq c01 w "k33-16w1"
  let d16put7f ← putReq c7f w "k33-16w7"
  let d16put85 ← putReq c85 w "k33-16w8"
  let d16putSp ← putReq csp w "k33-16ws"
  let rt85 ← EntityCore.Store.hashAt peer.store (localAbs peer c85)
  let rtSp ← EntityCore.Store.hashAt peer.store (localAbs peer csp)
  let rt01 ← EntityCore.Store.hashAt peer.store (localAbs peer c01)
  -- the one predicate, and its callers
  let prh := EntityCore.Capability.pathRulesHold
  let pure16 := [!prh c01, !prh c7f, !prh ("a" ++ k33Ch 0x1f), !prh ("a" ++ k33Ch 0 ++ "b"), !prh "a//b",
    prh c85, prh csp, prh "app/x/", prh ("/" ++ lp ++ "/")]
  let vap01 := EntityCore.Capability.validateAbsolutePath ("/" ++ lp ++ "/" ++ c01)
  let vapOk := EntityCore.Capability.validateAbsolutePath ("/" ++ lp ++ "/" ++ c85)
  let dp01 := EntityCore.Capability.dispatchPath lp ("system/validate/echo" ++ k33Ch 1)
  let dpOk := EntityCore.Capability.dispatchPath lp "system/validate/echo"
  let flex01 := EntityCore.Peer.pathFlexOk c01
  let flex85 := EntityCore.Peer.pathFlexOk c85
  -- ══ D-17 (DRAFT 2) RETIRED 2026-10-25 by post-0.8.3.30 C DRAFT 2 (§2 items 1, 6; §6
  -- "Retired"): there is no write rule at a signature pointer and no `400
  -- signature_path_conflict`. The SAME inputs are kept and now assert C's row *No write rule*:
  -- each is an ordinary write the caller's capability covers -> 200, bound at the path it
  -- names, never relocated. (The K33-D17a/b plants are retired with the rule.)
  let t := make "test/k33-t" (.map [(.text "t", .uint 1)])
  let t' := make "test/k33-t" (.map [(.text "t", .uint 2)])
  let cPid := clientSelf.peerId
  let xPid := xSelf.peerId
  let cSlot := s10SlotOf cPid t.hash
  let xSlot := s10SlotOf xPid t.hash
  let xSig := EntityCore.Identity.signEntity xSelf t
  let cSigT' := EntityCore.Identity.signEntity clientSelf t'
  let cSig := EntityCore.Identity.signEntity clientSelf t
  -- the signers' system/peer entities ride in included (S-10 resolves the signer there)
  let putSlot (slot : String) (e : Entity) (rid : String) : IO (Nat × String) := do
    let base := treeReq "put" [("resource", targetsV [slot])] rid
      (params := some (make "system/tree/put-request" (.map [(.text "entity", toCbor e)])))
    send { base with included := base.included ++ [(xSelf.identityHash, xSelf.peerEntity)] }
  let d17stranger ← putSlot cSlot xSig "k33-17a"
  let d17strangerC ← EntityCore.Store.hashAt peer.store cSlot
  let d17strangerX ← EntityCore.Store.hashAt peer.store xSlot
  let d17own ← putSlot xSlot xSig "k33-17b"
  let d17ownBound ← s10BoundIs peer xSlot xSig
  let d17wrongT ← putSlot cSlot cSigT' "k33-17c"
  let d17wrongTC ← EntityCore.Store.hashAt peer.store cSlot
  let d17wrongTT' ← EntityCore.Store.hashAt peer.store (s10SlotOf cPid t'.hash)
  let d17junk ← putSlot cSlot (s10Sig t.hash clientSelf.identityHash s10Zero) "k33-17d"
  let d17notSig ← putSlot cSlot t "k33-17e"
  let d17genuine ← putSlot cSlot cSig "k33-17f"
  let d17again ← putSlot cSlot cSig "k33-17g"
  let d17other ← putSlot cSlot (k33WithAlg cSig) "k33-17h"
  let d17stillC ← s10BoundIs peer cSlot cSig
  -- carrying persists nothing (C §2 item 3): a carried signature is not bound, whatever the
  -- pointer holds, and the operation is not refused
  let ingE := make "test/k33-ing" (.map [(.text "i", .uint 1)])
  let ingSlot := s10SlotOf cPid ingE.hash
  let ingGood := EntityCore.Identity.signEntity clientSelf ingE
  let ingPre ← putSlot ingSlot ingGood "k33-17i0"
  let ingBase := treeReq "put" [("resource", targetsV ["app/k33-ing"])] "k33-17i"
    (params := some (make "system/tree/put-request" (.map [(.text "entity", toCbor ingE)])))
  let ingOther := k33WithAlg ingGood
  let d17ing ← send { ingBase with included := ingBase.included ++ [(ingOther.hash, ingOther)] }
  let d17ingSlot ← s10BoundIs peer ingSlot ingGood
  -- ══ F159 (0.8.3.29): ANY verifying signature by a link's granter suffices.
  -- PLANT K33-F159: resolveLink back to the first signature over the link (then judge it) —
  -- the forged-first rows answer 403 capability_denied.
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  let pv ← rdPeer
  let me := pv.identity
  let rootX := r56Tok me.identityHash xSelf.identityHash [r56AbsG pv "*" "*"] [("created_at", u now)]
  let lx := r56Tok xSelf.identityHash clientSelf.identityHash [r56AbsG pv "system/validate/echo" "echo"]
    [("created_at", u now)] (some rootX.hash)
  let forgedLink := s10Sig lx.hash xSelf.identityHash s10Zero
  let forgedRoot := s10Sig rootX.hash me.identityHash s10Zero
  let lxSig := sign xSelf lx
  let chainEs := [rootX, sign me rootX, lxSig, me.peerEntity, xSelf.peerEntity]
  let use (inc : List Entity) := r56Use pv clientSelf lx inc "system/validate/echo" "echo"
  let f159first ← use (forgedLink :: chainEs)
  let f159last ← use (chainEs ++ [forgedLink])
  let f159rootFirst ← use (forgedRoot :: chainEs)
  let f159rootLast ← use (chainEs ++ [forgedRoot])
  let f159only ← use (forgedLink :: chainEs.filter (fun e => !baEq e.hash lxSig.hash))
  let f159plain ← use chainEs
  -- a multi-sig constituent: a forged signature by a signer, sorted first
  -- PLANT K33-F159m: rootAuthorityOf's constituent test back to the first signature by that signer.
  let pk ← rdPeer
  let mk := pk.identity
  let Rf := r56Multi [mk.identityHash, aSelf.identityHash] 2 ySelf.identityHash [r56EchoG] [] 133
  let forgedA := s10Sig Rf.hash aSelf.identityHash s10Zero
  let aRf := sign aSelf Rf
  let mEs := [mk.peerEntity, aSelf.peerEntity, ySelf.peerEntity, sign mk Rf, aRf]
  let museE (inc : List Entity) := r56Use pk ySelf Rf inc "system/validate/echo" "echo"
  let f159mFirst ← museE (forgedA :: mEs)
  let f159mLast ← museE (mEs ++ [forgedA])
  let f159mOnly ← museE (forgedA :: mEs.filter (fun e => !baEq e.hash aRf.hash))
  -- ══ F160 item 1/2 (DRAFT 2): the session proof at the RESPONDER (§4.6 step 2).
  -- PLANT K33-F160-2: connectAuthenticate takes the first signature by the identity, then
  -- judges it — the forged-first row answers 401.
  let aBase := authEnvFor clientSelf testH "k33-f2"
  let aProof := (EntityCore.Peer.theSessionProof aBase).getD default
  let aForged := s10Sig aProof.hash clientSelf.identityHash s10Zero
  let aGenuine := aBase.included.filter (fun kv => kv.2.typ == "system/signature")
  let aRest := aBase.included.filter (fun kv => kv.2.typ != "system/signature")
  let authOn (inc : List (ByteArray × Entity)) : IO (Nat × String × Bool) := do
    let c ← sessConn
    let a ← dAns peer c { aBase with included := inc }
    pure (a.1, a.2, ← c.established.get)
  let f2first ← authOn (aRest ++ [(aForged.hash, aForged)] ++ aGenuine)
  let f2last ← authOn (aRest ++ aGenuine ++ [(aForged.hash, aForged)])
  let f2only ← authOn (aRest ++ [(aForged.hash, aForged)])
  -- ══ F160 item 4 (DRAFT 2): the EXECUTE_RESPONSE arm — signature_verifies over the root.
  -- PLANT K33-F160-4: signedBy takes the first signature over the root, then judges it.
  let rq := k29Req peer clientSelf (rid := "k33-f4")
  let rsp := k29Resp rq (some ySelf) (some (EntityCore.Model.envelopeName rq))
  let rForged := s10Sig rsp.root.hash ySelf.identityHash s10Zero
  let rGen := rsp.included
  let named (inc : List (ByteArray × Entity)) : Bool :=
    match EntityCore.Transport.responseVerdict (some ySelf.peerEntity) { rsp with included := inc } with
    | .named _ _ => true
    | .discard _ => false
  let f4first := named ((rForged.hash, rForged) :: rGen)
  let f4last := named (rGen ++ [(rForged.hash, rForged)])
  let f4only := named [(rForged.hash, rForged)]
  -- ══ F160 item 3 (DRAFT 2) + DRAFT 3 (F170): §4.7 — ONE condition over ONE candidate, and
  -- the candidate is THE identity entity: a system/peer whose content hash is the floor hash
  -- of its own {public_key, key_type} (§4.5a item 1a).
  -- PLANT K33-F160-3: authenticateResponderFrame selects the first system/peer deriving the
  -- dialed peer, then judges its key_type and signature — the decoy-first rows are refused.
  -- PLANT K33-F170a: the floor-hash conjunct dropped (any satisfying candidate, first found) —
  -- the SIGNING decoy sorted first is kept, and the signing-decoy-only frame passes.
  -- PLANT K33-F170b: DRAFT 2's tie-break reinstated ("the floor identity when one satisfies,
  -- OTHERWISE THE FIRST") — the signing-decoy-only frame passes, and records the decoy.
  let (sc, first?) ← peerSession peer
  let first := first?.getD default
  let h := sc.binding
  let honest := peer.identity.peerEntity
  let fProof := (EntityCore.Peer.theSessionProof first).getD default
  let fSig := (first.included.filter (fun kv => kv.2.typ == "system/signature")).map (·.2)
  let proofSig := (fSig.find? (fun s => match bytesField s "target" with
    | some t => baEq t fProof.hash | none => false)).getD default
  let noPeers := first.included.filter (fun kv => kv.2.typ != "system/peer")
  let arf (inc : List (ByteArray × Entity)) :=
    EntityCore.Peer.authenticateResponderFrame { first with included := inc } lp h
  let chosenIs (r : Except String Entity) (e : Entity) : Bool :=
    match r with | .ok p => baEq p.hash e.hash | .error _ => false
  let refused (r : Except String Entity) : Bool := match r with | .error _ => true | .ok _ => false
  let dFirst := k33Decoy honest true
  let dLast := k33Decoy honest false
  -- the SIGNING decoy's own signature over the proof: signer = the decoy's hash, the same key,
  -- so it verifies — the decoy then carries EVERY property of the identity entity but one,
  -- the floor hash (an extra data member: another content hash, the same peer_id).
  let dSigF := k33Reattr proofSig dFirst.hash
  let dSigL := k33Reattr proofSig dLast.hash
  let i3firstInc := k33Ecf ([(dFirst.hash, dFirst), (honest.hash, honest)] ++ noPeers)
  let i3lastInc := k33Ecf ([(honest.hash, honest), (dLast.hash, dLast)] ++ noPeers)
  let i3first := arf i3firstInc
  let i3last := arf i3lastInc
  let i3plain := arf first.included
  let sgFirstInc := k33Ecf ([(dFirst.hash, dFirst), (dSigF.hash, dSigF), (honest.hash, honest)] ++ noPeers)
  let sgLastInc := k33Ecf ([(dLast.hash, dLast), (dSigL.hash, dSigL), (honest.hash, honest)] ++ noPeers)
  let sgFirst := arf sgFirstInc
  let sgLast := arf sgLastInc
  -- the order each row was ACTUALLY iterated in (the grind can fail; this does not trust it)
  let obsFirst := k33Pos i3firstInc dFirst < k33Pos i3firstInc honest
    && k33Pos sgFirstInc dFirst < k33Pos sgFirstInc honest
  let obsLast := k33Pos i3lastInc dLast > k33Pos i3lastInc honest
    && k33Pos sgLastInc dLast > k33Pos sgLastInc honest && k33Pos sgLastInc honest != 999
  -- antecedent: the signing decoy has every property but the floor hash — so a row that keeps
  -- the honest entity is answering the one property under test, not a weaker decoy
  let decoyHasAllBut (d dSig : Entity) (inc : List (ByteArray × Entity)) : Bool :=
    !baEq d.hash honest.hash
    && !baEq (EntityCore.Identity.peerEntityOfPubkey ((bytesField d "public_key").getD default)).hash d.hash
    && EntityCore.Identity.peerIdOf d == some lp
    && textField d "key_type" == some "ed25519"
    && (inc.any (fun kv => baEq kv.1 dSig.hash))
    && EntityCore.Peer.signatureVerifies { first with included := inc } fProof.hash d.hash d
  let antF := decoyHasAllBut dFirst dSigF sgFirstInc
  let antL := decoyHasAllBut dLast dSigL sgLastInc
  -- the case DRAFT 2's fallback got wrong: ONLY the signing decoy, no honest entity -> refused
  let sgOnlyF := arf (k33Ecf ([(dFirst.hash, dFirst), (dSigF.hash, dSigF)] ++ noPeers))
  let sgOnlyL := arf (k33Ecf ([(dLast.hash, dLast), (dSigL.hash, dSigL)] ++ noPeers))
  -- a decoy with a key_type nobody verifies, sorted first
  let dKt := make "system/peer" (.map [(.text "public_key", .bytes peer.identity.publicKey), (.text "key_type", .text "x-none")])
  let i3kt := arf ([(dKt.hash, dKt), (honest.hash, honest)] ++ noPeers)
  -- guard: an identity that derives (A) and a signature that verifies by a DIFFERENT entity (B)
  -- satisfy each clause separately and no candidate all three -> refused
  let ySig := sign ySelf fProof
  let i3split := arf ([(dFirst.hash, dFirst), (ySelf.identityHash, ySelf.peerEntity), (ySig.hash, ySig)]
    ++ noPeers.filter (fun kv => kv.2.typ != "system/signature"))
  let i3none := arf ([(dFirst.hash, dFirst)] ++ noPeers)
  cClose sc
  -- ══ F160 item 6 (DRAFT 2), over a real dial: the identity the session RECORDS is the one
  -- that satisfied the check. PLANT K33-F160-6: dial re-selects the system/peer by `find?` on
  -- peer_id_of — with the decoy sorted first the authenticate answer is discarded, no session.
  let pa ← tCreate (openGrants := false) (conformance := true)
  let pb ← tCreate (openGrants := true) (conformance := true)
  let hb := pb.identity.peerEntity
  let dbF := k33Decoy hb true
  let dbL := k33Decoy hb false
  let addDecoy (d : Entity) (withSig : Bool) (dropHonest : Bool) (e : Envelope) : Envelope :=
    let sigs := (e.included.filter (fun kv => kv.2.typ == "system/signature")).map (·.2)
    let copies : List (ByteArray × Entity) :=
      if withSig then sigs.map (fun s => let c := k33Reattr s d.hash; (c.hash, c)) else []
    let kept := if dropHonest then e.included.filter (fun kv => !baEq kv.1 hb.hash) else e.included
    { e with included := kept ++ ((d.hash, d) :: copies) }
  -- (established, recorded the honest identity, the decoy met BEFORE the honest one in the
  -- frame the initiator actually checked — `Dialed.firstFrame`, as decoded off the wire)
  let dialRow (d : Entity) (edit : Envelope → Envelope) : IO (Bool × Bool × Bool) := do
    match ← k33Dial pa pb edit with
    | some dd =>
      let recd := baEq dd.responder.hash hb.hash && dd.responderId == pb.localPeer
      let inc := dd.firstFrame.included
      let before := k33Pos inc d < k33Pos inc hb
      let _ ← within 5000 dd.close
      pure (true, recd, before)
    | none => pure (false, false, false)
  let (dlFirstOk, dlFirstRec, dlFirstBefore) ← dialRow dbF (addDecoy dbF false false)
  let (dlLastOk, dlLastRec, dlLastBefore) ← dialRow dbL (addDecoy dbL false false)
  let (dsFirstOk, dsFirstRec, dsFirstBefore) ← dialRow dbF (addDecoy dbF true false)
  let (dsLastOk, dsLastRec, dsLastBefore) ← dialRow dbL (addDecoy dbL true false)
  let (dlPlainOk, dlPlainRec, _) ← dialRow dbF id
  -- only the signing decoy on the wire: §4.7 itself refuses (a `.responder` reason), not a
  -- later discard of an answer signed under the honest hash (which is what keeping it gives)
  let dsOnlyAt47 ← match ← k33DialE pa pb (addDecoy dbF true true) with
    | some (.error (.responder _)) => pure true
    | some (.ok dd) => do let _ ← within 5000 dd.close; pure false
    | _ => pure false
  -- (F160 item 5 — no core helper returns ONE candidate — is checked by the build: the two
  -- removed names no longer exist; `signatureVerifies` is the one predicate.)
  pure [
    (s!"K33 F156 effective_targets: exclude [../nope] covers every target -> ([], true) (got {f156a})", f156a == ([], true), true),
    (s!"K33 F156 ... exclude [*/x] over two targets -> ([], true) (got {f156b})", f156b == ([], true), true),
    (s!"K33 F156 ... an unmatchable exclude written SECOND -> ([], true) (got {f156c})", f156c == ([], true), true),
    (s!"K33 F156 ... and written FIRST -> ([], true) (got {f156d})", f156d == ([], true), true),
    (s!"K33 F156 paired: a matchable exclude narrows to the survivor (got {f156ok})", f156ok == (["app/x"], true), true),
    (s!"K33 F156 paired: an exclude covering nothing leaves the target (got {f156none})", f156none == (["app/x"], true), true),
    (s!"K33 F157 targets [/a//secret] -> 400 invalid_path (got {f157tDbl})", f157tDbl == ip, true),
    (s!"K33 F157 exclude [/a//secret] -> 400 invalid_path (got {f157xDbl})", f157xDbl == ip, true),
    (s!"K33 F157 exclude [a<NUL>b] -> 400 invalid_path (got {f157xNul})", f157xNul == ip, true),
    (s!"K33 F157 exclude [../x] (NEVER_MATCH) -> 400 invalid_path (got {f157xNM})", f157xNM == ip, true),
    (s!"K33 F157 targets [*/x] (NEVER_MATCH) -> 400 invalid_path (got {f157tNM})", f157tNM == ip, true),
    (s!"K33 F157 paired: exclude [/*/secret] admitted -> 200 (got {f157xOk})", f157xOk.1 == 200, true),
    (s!"K33 F157 paired: targets [app/x] admitted -> 200 (got {f157tOk})", f157tOk.1 == 200, true),
    (s!"K33 F164 targets [/not-a-peer-id/x] under a catch-all grant: admitted, answered by scope -> 403 capability_denied (check_resource_scope validates a concrete target, §5.2; K-33 follow-up, was 200) (got {f164open})",
      f164open == (403, "capability_denied"), true),
    (s!"K33 F164 ... under a narrowed child: answered by scope -> 403 capability_denied, not 400 (got {f164narrow})",
      f164narrow == (403, "capability_denied"), true),
    (s!"K33 F164 exclude [/*/secret] admitted -> 200 (got {f164star})", f164star.1 == 200, true),
    (s!"K33 F164 paired: targets [//x] -> 400 invalid_path (got {f164dbl})", f164dbl == ip, true),
    (s!"K33 F164 paired: exclude [/a//secret] -> 400 invalid_path (got {f164xdbl})", f164xdbl == ip, true),
    (s!"K33 F164 tree get /not-a-peer-id/x under a catch-all grant -> 403 capability_denied by scope, never 400 invalid_path (K-33 follow-up, was 404) (got {f164tget})",
      f164tget == (403, "capability_denied"), true),
    (s!"K33 F164 tree get /not-a-peer-id/x under a narrowed child -> 403 capability_denied (got {f164tgetN})",
      f164tgetN == (403, "capability_denied"), true),
    (s!"K33 F164 tree PUT /not-a-peer-id/x -> 403 capability_denied at check_permission, before storage (K-33 follow-up, was 400) (got {f164tput})",
      f164tput == (403, "capability_denied"), true),
    (s!"K33 CRS concrete target the grant covers -> true (antecedent)",
      EntityCore.Capability.checkResourceScope lp lp (targetsV ["app/x"]) { incl := ["app/*"], excl := [] }, true),
    (s!"K33 CRS concrete target failing validate_absolute_path -> false though /*/* covers it",
      EntityCore.Capability.checkResourceScope lp lp (targetsV ["/not-a-peer-id/x"]) { incl := ["/*/*"], excl := [] }, false),
    (s!"K33 CRS pattern target overlapping a grant exclude, no caller exclude -> false",
      EntityCore.Capability.checkResourceScope lp lp (targetsV ["app/*"]) { incl := ["app/*"], excl := ["app/secret"] }, false),
    (s!"K33 CRS ... the caller excludes it -> true",
      EntityCore.Capability.checkResourceScope lp lp (targetsExclV ["app/*"] ["app/secret"]) { incl := ["app/*"], excl := ["app/secret"] }, true),
    (s!"K33 CRS subject is effective_targets: an unmatchable caller exclude empties it -> true",
      EntityCore.Capability.checkResourceScope lp lp (targetsExclV ["outside"] ["../x"]) { incl := ["app/*"], excl := [] }, true),
    (s!"K33 CRS ... beside a well-formed exclude: the uncovered target is judged -> false",
      EntityCore.Capability.checkResourceScope lp lp (targetsExclV ["outside"] ["app/y"]) { incl := ["app/*"], excl := [] }, false),
    (s!"K33 D-15 entity://LOCAL/app/k33 answers as /LOCAL/app/k33 (got {d15s} vs {d15a})", d15s == d15a && d15s.1 == 200, true),
    (s!"K33 D-15 ... and under a narrowed child app/* (got {d15sN} vs {d15aN})", d15sN == d15aN && d15sN.1 == 200, true),
    (s!"K33 D-15 a FOREIGN peer id: entity://Y/x answers as /Y/x at the tree (got {d15fs} vs {d15fa})",
      d15fs == d15fa && d15fs != ip, true),
    (s!"K33 D-15 ... and at echo (got {d15es} vs {d15ea})", d15es == d15ea && d15es != ip, true),
    (s!"K33 D-15 entity://LOCAL//x -> 400 invalid_path (got {d15dblL})", d15dblL == ip, true),
    (s!"K33 D-15 entity://Y//x -> 400 invalid_path (got {d15dblF})", d15dblF == ip, true),
    (s!"K33 D-15 entity:///x -> 400 invalid_path (got {d15tri})", d15tri == ip, true),
    (s!"K33 D-15 entity:// alone normalizes to / and is admitted (answered by scope, not 400 invalid_path) (got {d15bare})",
      d15bare != ip && d15bare.1 != 0, true),
    (s!"K33 D-15 an exclude in the schemed spelling narrows as the absolute one (got {d15xs} vs {d15xa})",
      d15xs == d15xa && d15xs == (400, "path_required"), true),
    (s!"K33 D-16 get app/a<U+0001>b -> 400 invalid_path (got {d16get01})", d16get01 == ip, true),
    (s!"K33 D-16 get app/a<U+007F>b -> 400 invalid_path (got {d16get7f})", d16get7f == ip, true),
    (s!"K33 D-16 paired: get app/a<U+0085>b admitted (404, nothing there) (got {d16get85})", d16get85 == (404, "not_found"), true),
    (s!"K33 D-16 paired: get app/a b admitted (404) (got {d16getSp})", d16getSp == (404, "not_found"), true),
    (s!"K33 D-16 exclude app/a<U+0001>b -> 400 invalid_path (got {d16x01})", d16x01 == ip, true),
    (s!"K33 D-16 under a child whose operations exclude get: <U+0001> -> 400, not 403 (got {d16po01})", d16po01 == ip, true),
    (s!"K33 D-16 paired: ... app/a b -> 403 capability_denied (scope) (got {d16poSp})", d16poSp == (403, "capability_denied"), true),
    (s!"K33 D-16 put app/a<U+0001>b -> 400 invalid_path, nothing bound (got {d16put01}, bound {rt01.isSome})",
      d16put01 == ip && rt01.isNone, true),
    (s!"K33 D-16 put app/a<U+007F>b -> 400 invalid_path (got {d16put7f})", d16put7f == ip, true),
    (s!"K33 D-16 paired: put app/a<U+0085>b -> 200 and round-trips (got {d16put85})",
      d16put85.1 == 200 && (rt85.map (baEq · w.hash)).getD false, true),
    (s!"K33 D-16 paired: put app/a b -> 200 and round-trips (got {d16putSp})",
      d16putSp.1 == 200 && (rtSp.map (baEq · w.hash)).getD false, true),
    (s!"K33 D-16 pathRulesHold: C0, NUL, U+001F, DEL and // refused; U+0085, SPACE, a listing slash admitted ({pure16})",
      pure16.all id, true),
    (s!"K33 D-16 validate_absolute_path calls it first: /P/app/a<U+0001>b fails ({vap01}), U+0085 passes ({vapOk})",
      !vap01 && vapOk, true),
    (s!"K33 D-16 dispatch_path: a uri with U+0001 -> none (400 invalid_path) ({dp01.isNone}); the plain uri resolves ({dpOk.isSome})",
      dp01.isNone && dpOk.isSome, true),
    (s!"K33 D-16 the tree's storage check: pathFlexOk refuses U+0001 ({flex01}), admits U+0085 ({flex85})", !flex01 && flex85, true),
    (s!"K33 C (was D-17) a stranger's verifying signature over t at the CLIENT's pointer -> 200 (no write rule) (got {d17stranger})",
      d17stranger.1 == 200, true),
    (s!"K33 C ... bound at the path it names ({d17strangerC.isSome}) and NOT relocated to the stranger's pointer ({d17strangerX.isNone})",
      d17strangerC.isSome && d17strangerX.isNone, true),
    (s!"K33 C the same signature at the stranger's OWN pointer -> 200, bound (got {d17own}, {d17ownBound})",
      d17own.1 == 200 && d17ownBound, true),
    (s!"K33 C a signature over t' at the pointer for t -> 200 (got {d17wrongT})", d17wrongT.1 == 200, true),
    (s!"K33 C ... bound at t's pointer, where it named ({d17wrongTC.isSome}), nothing at t''s ({d17wrongTT'.isNone})",
      d17wrongTC.isSome && d17wrongTT'.isNone, true),
    (s!"K33 C a signature that does not verify -> 200 (got {d17junk})", d17junk.1 == 200, true),
    (s!"K33 C an entity that is not a signature -> 200 (got {d17notSig})", d17notSig.1 == 200, true),
    (s!"K33 C the genuine signature at its own pointer, over whatever it held -> 200 (got {d17genuine})", d17genuine.1 == 200, true),
    (s!"K33 C a put of the SAME signature again -> 200 (got {d17again})", d17again.1 == 200, true),
    (s!"K33 C a DIFFERENT verifying signature (a leftover algorithm member added) at a pointer holding one -> 200 (got {d17other})",
      d17other.1 == 200, true),
    ("K33 C ... and it REPLACES the one held (nothing is permanent at a pointer)", d17stillC, false),
    (s!"K33 C carrying persists nothing: antecedent put (got {ingPre}); a carried signature over the put entity does not refuse the put (got {d17ing})",
      ingPre.1 == 200 && d17ing.1 == 200, true),
    ("K33 C ... and is not bound: the pointer still holds what was put there", d17ingSlot, true),
    (s!"K33 F159 a forged link signature by its granter, sorted FIRST -> 200 (got {f159first})", f159first.1 == 200, true),
    (s!"K33 F159 ... sorted LAST -> 200 (got {f159last})", f159last.1 == 200, true),
    (s!"K33 F159 a forged ROOT signature by its granter, first -> 200 (got {f159rootFirst})", f159rootFirst.1 == 200, true),
    (s!"K33 F159 ... last -> 200 (got {f159rootLast})", f159rootLast.1 == 200, true),
    (s!"K33 F159 paired: only the forged link signature -> 403 capability_denied (got {f159only})",
      f159only == (403, "capability_denied"), true),
    (s!"K33 F159 antecedent: the honest chain -> 200 (got {f159plain})", f159plain.1 == 200, true),
    (s!"K33 F159 multi-sig: a forged constituent signature by a signer, first -> 200 (got {f159mFirst})", f159mFirst.1 == 200, true),
    (s!"K33 F159 multi-sig: ... last -> 200 (got {f159mLast})", f159mLast.1 == 200, true),
    (s!"K33 F159 multi-sig paired: that signer's only signature forged -> 403 (2-of-2 not met) (got {f159mOnly})",
      f159mOnly.1 == 403, true),
    (s!"K33 F160-2 session proof (§4.6 step 2): a forged signature by the identity, first -> 200, established (got {f2first})",
      f2first.1 == 200 && f2first.2.2, true),
    (s!"K33 F160-2 ... last -> 200, established (got {f2last})", f2last.1 == 200 && f2last.2.2, true),
    (s!"K33 F160-2 paired: only the forged signature -> 401 authentication_failed, not established (got {f2only})",
      (f2only.1, f2only.2.1) == (401, "authentication_failed") && !f2only.2.2, true),
    (s!"K33 F160-4 a response: a forged signature by the peer asked, first -> accepted ({f4first})", f4first, true),
    (s!"K33 F160-4 ... last -> accepted ({f4last})", f4last, true),
    (s!"K33 F160-4 paired: only the forged signature -> discarded ({f4only})", !f4only, true),
    (s!"K33 F160-3/F170 order observed: each decoy met BEFORE the honest entity in its 'first' rows ({obsFirst}) and AFTER it in its 'last' rows ({obsLast})",
      obsFirst && obsLast, true),
    (s!"K33 F160-3 §4.7: a same-key decoy system/peer FIRST -> authenticated, the honest one chosen ({chosenIs i3first honest})",
      chosenIs i3first honest, true),
    (s!"K33 F160-3 ... the decoy LAST -> authenticated, the honest one chosen ({chosenIs i3last honest})", chosenIs i3last honest, true),
    (s!"K33 F160-3 admitted control: the real first frame -> the honest one ({chosenIs i3plain honest})", chosenIs i3plain honest, true),
    (s!"K33 F170 antecedent: the signing decoy has every property but the floor hash — same peer_id, ed25519, its own signature over the proof present and verifying (first {antF}, last {antL})",
      antF && antL, true),
    (s!"K33 F170 a signing decoy sorted FIRST -> authenticated, the floor identity kept ({chosenIs sgFirst honest})",
      chosenIs sgFirst honest, true),
    (s!"K33 F170 ... sorted LAST -> authenticated, the floor identity kept ({chosenIs sgLast honest})",
      chosenIs sgLast honest, true),
    ("K33 F170 ONLY the signing decoy, no honest entity (decoy hash below the honest one) -> refused (DRAFT 2's 'otherwise the first' kept it)",
      refused sgOnlyF, true),
    ("K33 F170 ... the decoy hash above the honest one -> refused", refused sgOnlyL, true),
    (s!"K33 F160-3 a decoy with an unverifiable key_type, first -> the honest one ({chosenIs i3kt honest})", chosenIs i3kt honest, true),
    ("K33 F160-3 guard: identity by one entity and signature by ANOTHER -> refused (the three hold of ONE candidate)",
      refused i3split, true),
    ("K33 F160-3 paired: only the decoy, no signature names it -> refused", refused i3none, true),
    (s!"K33 F160-6 a dial whose responder carries a decoy, observed FIRST ({dlFirstBefore}), establishes ({dlFirstOk}) and records the honest identity ({dlFirstRec})",
      dlFirstOk && dlFirstRec && dlFirstBefore, true),
    (s!"K33 F160-6 ... the decoy observed LAST ({!dlLastBefore}): {dlLastOk}, {dlLastRec}", dlLastOk && dlLastRec && !dlLastBefore, true),
    (s!"K33 F160-6/F170 ... the decoy with its own verifying signature, observed FIRST ({dsFirstBefore}): establishes ({dsFirstOk}), records the honest identity ({dsFirstRec})",
      dsFirstOk && dsFirstRec && dsFirstBefore, true),
    (s!"K33 F160-6/F170 ... observed LAST ({!dsLastBefore}): establishes ({dsLastOk}), records the honest identity ({dsLastRec})",
      dsLastOk && dsLastRec && !dsLastBefore, true),
    (s!"K33 F170 a dial whose responder carries ONLY the signing decoy fails AT §4.7 (a responder reason), no session ({dsOnlyAt47})",
      dsOnlyAt47, true),
    (s!"K33 F160-6 antecedent: a plain dial ({dlPlainOk}, {dlPlainRec})", dlPlainOk && dlPlainRec, true) ]


-- ════════════════════════════════════════════════════════════════════════════════
-- PC — core proposal post-0.8.3.30 C DRAFT 2 (2026-10-25): *a signature means what its math
-- says, and the invariant pointer is where you look.* `pcCases`, one group per §6 row that is
-- observable in-process, every refusal beside its admitted control:
--   PCs  the store: no write rule — anything binds at a pointer, and nothing is permanent.
--   PCr  §3.5's read recipe (`Peer.signatureFoundAt`): target, signer, math; a failure is
--        not found; `algorithm` is not read.
--   PCt  §6 *No write rule*: tree:put at `/{p}/system/signature/{hex(t)}` -> 200 under a
--        covering capability; 403 under one that does not cover the path.
--   PCi  §6 *Carrying persists nothing*: N fresh-key signatures carried on a put -> none
--        stored, no identity; control: the caller's own signature WRITTEN at its pointer is.
--   PCa  §6 *`algorithm` is ignored*: a capability's carried signature, the request's own
--        signature and a signed response, `algorithm` rewritten and absent -> verified.
--   PCv  §6 *Strictness* (§7.3, RFC 8032 §5.1.7): S+L refused at the FFI, on a request
--        (401) and at the peer's own grant pointer (403); S admitted.
--   PCg  §6.2/§6.8 item 5a/§6.9a: the peer's own grant and seed-capability signatures are
--        read by the recipe and fail closed; a party with write at the pointer can replace
--        the grant's signature, and dispatch then refuses — it cannot make it verify.
--   PCu  §6.2 `unregister` removes no signature (was S10r).
-- RETIRED with this group: `s10Cases` (S-10) and the K33 D-17 refusals (their inputs now
-- assert *No write rule*), and the R-b (b) / M11 D8 binding rows (re-pointed).
-- ════════════════════════════════════════════════════════════════════════════════

/-- `e` with field `k` set to `v` (`none` drops it): a DIFFERENT entity, same type. -/
def pcWith (e : Entity) (k : String) (v : Option Value) : Entity :=
  match e.data with
  | .map kvs =>
    make e.typ (.map ((kvs.filter (fun kv => match kv.1 with | .text t => t != k | _ => true))
      ++ (match v with | some x => [(.text k, x)] | none => [])))
  | _ => e

/-- The Ed25519 group order L (RFC 8032 §5.1). -/
def pcL : Nat := 2 ^ 252 + 27742317777372353535851937790883648493

def pcLeNat (b : ByteArray) : Nat := b.data.toList.foldr (fun x acc => acc * 256 + x.toNat) 0

def pcNatLe (n k : Nat) : ByteArray :=
  ByteArray.mk ((List.range k).map (fun i => UInt8.ofNat ((n / 256 ^ i) % 256))).toArray

/-- A 64-byte Ed25519 signature `R ‖ S` with `S` replaced by `S + L` — what a lenient
verifier accepts and anyone can compute from public bytes (F175). `S + L < 2^253`, so it
still fits 32 bytes. -/
def pcPlusLBytes (sig : ByteArray) : ByteArray :=
  sig.extract 0 32 ++ pcNatLe (pcLeNat (sig.extract 32 64) + pcL) 32

def pcPlusL (sig : Entity) : Entity :=
  pcWith sig "signature" (some (.bytes (pcPlusLBytes ((bytesField sig "signature").getD ByteArray.empty))))

/-- A request to local `rel`/`op` by `clientSelf` under a capability the peer minted with
`grants`, with the carried capability signature and the request's own signature edited. -/
def pcSend (peer : EntityCore.Peer.Peer) (grants : List Value) (rel op : String)
    (editCapSig : Entity → Entity := id) (editExecSig : Entity → Entity := id) : IO (Nat × String) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none grants
  let exec := tExec "pc-1" (localAbs peer rel) op r56Ping clientSelf.identityHash (some cap.hash)
  let execSig := editExecSig (EntityCore.Identity.signEntity clientSelf exec)
  let capSig := editCapSig capSig
  let env : Envelope := { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig),
      (peer.identity.identityHash, peer.identity.peerEntity) ] }
  dAns peer (← establishedConnOf env) env

def pcCases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  let openG := EntityCore.Peer.openGrantsScope
  -- ── PCs: the store has no write rule ─────────────────────────────────────────
  let peer ← tCreate (openGrants := false) (conformance := false)
  let me := peer.identity
  let t1 := make "test/pc" (.map [(.text "t", .uint 1)])
  let ptr1 := s10SlotOf peer.localPeer t1.hash
  let junk1 := s10Sig t1.hash me.identityHash s10Zero
  let good1 := sign me t1
  EntityCore.Store.bind peer.store ptr1 junk1
  let s1 ← s10BoundIs peer ptr1 junk1
  EntityCore.Store.bind peer.store ptr1 good1
  let s2 ← s10BoundIs peer ptr1 good1
  EntityCore.Store.bind peer.store ptr1 junk1
  let s3 ← s10BoundIs peer ptr1 junk1
  let s4 ← EntityCore.Store.bindIfAbsent peer.store ptr1 good1
  rows := rows ++ [
    ("PCs1 a signature that does not verify binds at its signer's pointer (no write rule)", s1, true),
    ("PCs2 the genuine signature then binds over it", s2, true),
    ("PCs3 ... and junk binds over the genuine one: nothing is permanent at a pointer", s3, true),
    ("PCs4 bindIfAbsent at a live-bound pointer reports false (S-7's never-overwrite, not a signature rule)", s4, false) ]
  -- ── PCr: §3.5's read recipe ──────────────────────────────────────────────────
  -- C DRAFT 5 (2026-10-25): §2 item 2, *the fields locate; the math judges* — at a pointer NO
  -- field is compared, so a relabel of `signer` or `target`, or another type with the same
  -- data, IS the signer's signature over H (PCr5, PCr6, PCr10 flipped/added). PLANTS: PC5-r1
  -- re-insert the target comparison in signatureFoundAt (PCr10, PT RR9 red); PC5-r2 re-insert
  -- the signer comparison (PCr5, PCg3b, R-d 6f, PT RR4 red); PC5-r3 verify over the entity's
  -- own `target` field instead of H (PCr10, PT RR9 red); PC5-r4 drop the verify (PCr3, PCr4,
  -- PCr9, PCv3, PCg1, PCg3, PCg5, PT RR3/5/7/8 red).
  let t2 := make "test/pc" (.map [(.text "t", .uint 2)])
  let ptr2 := s10SlotOf peer.localPeer t2.hash
  let good2 := sign me t2
  let found (e : Entity) : IO Bool := do
    EntityCore.Store.bind peer.store ptr2 e
    EntityCore.Peer.signatureFoundAt peer me.peerEntity t2.hash
  let r0 ← EntityCore.Peer.signatureFoundAt peer me.peerEntity t2.hash
  let r1 ← found good2
  let r3 ← found (s10Sig t2.hash me.identityHash s10Zero)
  let r4 ← found (sign me t1)                                       -- the local key's, over t1
  let r5 ← found (k33Reattr good2 clientSelf.identityHash)          -- F173: the relabel
  let r6 ← found (make "primitive/any" good2.data)                  -- not a system/signature
  let r7 ← found (pcWith good2 "algorithm" (some (.text "system/peer")))
  let r7b ← found (pcWith good2 "algorithm" (some (.text "ed448")))
  let r7c ← found (pcWith good2 "algorithm" (some (.uint 7)))
  let r8 ← found (k33NoAlg good2)
  let r9 ← found (pcPlusL good2)
  let r10 ← found (pcWith good2 "target" (some (.bytes t1.hash)))    -- `target` relabelled
  rows := rows ++ [
    ("PCr0 an empty pointer -> not found", r0, false),
    ("PCr1 the genuine signature at the pointer -> found (control)", r1, true),
    ("PCr3 target and signer right, bytes do not verify -> not found", r3, false),
    ("PCr4 the signer's genuine signature over ANOTHER target, at t's pointer -> not found (bytes over t1, not H)", r4, false),
    ("PCr5 F173: the signer's bytes, `signer` relabelled to another identity -> FOUND (no field compared, C DRAFT 5)", r5, true),
    ("PCr6 an entity that is not a system/signature, same data -> FOUND (the bytes verify over H under B's key; type not compared)", r6, true),
    ("PCr10 the signer's bytes over H, `target` relabelled to another hash -> FOUND (verified over H, not the field)", r10, true),
    ("PCr7 F174: `algorithm` rewritten (\"system/peer\", \"ed448\", a uint) -> found",
      r7 && r7b && r7c, true),
    ("PCr8 F174: no `algorithm` member (what signEntity emits since C DRAFT 5 item 7a) -> found", r8, true),
    ("PCr9 F175: S+L at the pointer -> not found", r9, false) ]
  -- ── PCt: tree:put at a pointer is an ordinary write under the caller's capability ────
  -- PLANT PC-t: tree:put answers `400 signature_path_conflict` at any path under
  -- `/system/signature/` (PCt1-PCt4, PCi4, PCg1 red).
  let peer ← tCreate (openGrants := false) (conformance := false)
  let tgt := make "test/pc-target" (.map [(.text "at", .uint 7)])
  let cPid := clientSelf.peerId
  let cPtr := s10SlotOf cPid tgt.hash
  let lPtr := s10SlotOf peer.localPeer tgt.hash
  let cJunk := s10Sig tgt.hash clientSelf.identityHash s10Zero
  let cGood := sign clientSelf tgt
  let xGood := sign xSelf tgt
  let p1 ← s10Put peer cPtr cJunk
  let p1b ← s10BoundIs peer cPtr cJunk
  let p2 ← s10Put peer cPtr cGood
  let p2b ← s10BoundIs peer cPtr cGood
  let p3 ← s10Put peer cPtr xGood
  let p3b ← s10BoundIs peer cPtr xGood
  let p3x ← EntityCore.Store.hashAt peer.store (s10SlotOf xSelf.peerId tgt.hash)
  let p4 ← s10Put peer lPtr cGood
  let p4b ← s10BoundIs peer lPtr cGood
  -- a capability that covers app/* only: the pointer is outside it
  let narrow := [gV ["system/tree"] ["app/*"] ["put"]]
  let n1 ← s10Put peer (s10SlotOf cPid t1.hash) cGood narrow
  let n1b ← EntityCore.Store.hashAt peer.store (s10SlotOf cPid t1.hash)
  let n2 ← s10Put peer "app/pc-n" cGood narrow
  rows := rows ++ [
    (s!"PCt1 a junk signature at the caller's pointer, capability covers it -> 200 (got {p1})", p1.1 == 200 && p1b, true),
    (s!"PCt2 the genuine signature over it -> 200, bound (got {p2})", p2.1 == 200 && p2b, true),
    (s!"PCt3 a stranger's verifying signature at the caller's pointer -> 200, bound where named (got {p3})", p3.1 == 200 && p3b, true),
    ("PCt3 ... never relocated to the stranger's pointer", p3x.isNone, true),
    (s!"PCt4 the caller's signature at the LOCAL peer's pointer, covered -> 200, bound (got {p4})", p4.1 == 200 && p4b, true),
    (s!"PCt5 a capability that does NOT cover the pointer -> 403 capability_denied (got {n1})",
      r4Is n1 403 "capability_denied", true),
    ("PCt5 ... and nothing is bound there", n1b.isNone, true),
    (s!"PCt5 control: the same capability at a path it covers -> 200 (got {n2})", n2.1 == 200, true) ]
  -- ── PCi: carrying persists nothing ───────────────────────────────────────────
  -- PLANT PC-i: re-insert tree:put's carried-signature bind, verify-first (PCi2, PCi3, two
  -- M11 D8 rows, K33 C's carried row red).
  let peer ← tCreate (openGrants := false) (conformance := false)
  let T := make "test/pc-carry" (.map [(.text "c", .uint 1)])
  let fresh := [selfOfByte 0x71, selfOfByte 0x72, selfOfByte 0x73]
  let carried := fresh.map (fun k => sign k T)
  let i1 ← s10Put peer "app/pc-carry" T openG (carried ++ fresh.map (·.peerEntity))
  let i1b ← s10BoundIs peer (localAbs peer "app/pc-carry") T
  let noSig ← fresh.zip carried |>.allM (fun (k, sg) => do
    pure ((← EntityCore.Store.getByHash peer.store sg.hash).isNone
      && (← EntityCore.Store.hashAt peer.store (s10SlotOf k.peerId T.hash)).isNone))
  let noId ← fresh.allM (fun k => do pure (← EntityCore.Store.getByHash peer.store k.identityHash).isNone)
  let cSigT := sign clientSelf T
  let i4 ← s10Put peer (s10SlotOf cPid T.hash) cSigT
  let i4b ← s10BoundIs peer (s10SlotOf cPid T.hash) cSigT
  rows := rows ++ [
    (s!"PCi1 a put carrying 3 verifying signatures over the put entity, each by a fresh key -> 200, the entity bound (got {i1})",
      i1.1 == 200 && i1b, true),
    ("PCi2 ... and no carried signature is stored or bound at its pointer", noSig, true),
    ("PCi3 ... and no carried identity is stored", noId, true),
    (s!"PCi4 control: the caller's signature WRITTEN at its pointer under a covering capability is stored (got {i4})",
      i4.1 == 200 && i4b, true) ]
  -- ── PCa: `algorithm` is ignored ──────────────────────────────────────────────
  -- PLANT PC-a: verifySignature refuses `algorithm` ≠ "ed25519" or absent (PCr7, PCr8,
  -- PCa1, PCa2, PCa3, PCa5, PCg4, PT RR6 red).
  let pa ← rdPeer
  let echo := "system/validate/echo"
  let a0 ← pcSend pa openG echo "echo"
  let a1 ← pcSend pa openG echo "echo" (fun s => pcWith s "algorithm" (some (.text "ed448")))
  let a1b ← pcSend pa openG echo "echo" (fun s => pcWith s "algorithm" (some (.text "system/peer")))
  let a2 ← pcSend pa openG echo "echo" k33NoAlg
  let a3 ← pcSend pa openG echo "echo" id (fun s => pcWith s "algorithm" (some (.text "ed448")))
  let a3b ← pcSend pa openG echo "echo" id k33NoAlg
  let aj ← pcSend pa openG echo "echo" (fun s => pcWith s "signature" (some (.bytes s10Zero)))
  let rspRoot := EntityCore.Wire.makeResponse "pc-r" 200 (make "primitive/any" (.map []))
  let rSig := sign ySelf rspRoot
  let respOk (sg : Entity) : Bool :=
    EntityCore.Transport.signedBy ySelf.peerEntity { root := rspRoot, included := [(sg.hash, sg)] }
  rows := rows ++ [
    (s!"PCa0 control: the request as minted -> 200 (got {a0})", a0.1 == 200, true),
    (s!"PCa1 the capability's carried signature with `algorithm` rewritten (ed448 / system/peer) -> 200 (got {a1}, {a1b})",
      a1.1 == 200 && a1b.1 == 200, true),
    (s!"PCa2 ... with `algorithm` absent -> 200 (got {a2})", a2.1 == 200, true),
    (s!"PCa3 the request's own signature, `algorithm` rewritten / absent -> 200 (got {a3}, {a3b})",
      a3.1 == 200 && a3b.1 == 200, true),
    (s!"PCa4 paired: the capability's signature bytes zeroed -> 403 capability_denied (the signature is checked) (got {aj})",
      r4Is aj 403 "capability_denied", true),
    ("PCa5 a signed response: as signed, `algorithm` rewritten, absent -> all verify",
      respOk rSig && respOk (pcWith rSig "algorithm" (some (.text "ed448"))) && respOk (k33NoAlg rSig), true),
    ("PCa5 paired: the response's signature S+L -> refused", respOk (pcPlusL rSig), false) ]
  -- ── PCv: strict verification ─────────────────────────────────────────────────
  -- No plant here: strictness is the linked codec's (ed25519-dalek 2.2.0, no
  -- legacy_compatibility). Linking a lenient verifier would turn PCv1 and PCv3 red.
  let msg := t1.hash
  let sB := EntityCore.Crypto.ed25519Sign me.priv msg
  let sL := pcPlusLBytes sB
  let v1 := EntityCore.Crypto.ed25519Verify me.publicKey msg sB
  let v2 := EntityCore.Crypto.ed25519Verify me.publicKey msg sL
  let sNat := pcLeNat (sB.extract 32 64)
  let pv ← rdPeer
  let v3 ← pcSend pv openG echo "echo" id pcPlusL
  let v4 ← pcSend pv openG echo "echo"
  let pv2 ← rdPeer
  let gE ← ownGrantOf pv2 echo
  EntityCore.Store.bind pv2.store (sigPathOf pv2 gE.hash) (pcPlusL (sign pv2.identity gE))
  let v5 ← rdSend pv2 openG echo "echo"
  rows := rows ++ [
    ("PCv0 antecedent: S < L, and S + L differs from S only in the scalar half",
      sNat < pcL && sL.size == 64 && baEq (sL.extract 0 32) (sB.extract 0 32) && !baEq sL sB, true),
    ("PCv1 the FFI verifier: S verifies, S + L does not (RFC 8032 §5.1.7)", v1 && !v2, true),
    (s!"PCv2 a request signed with S + L -> 401 authentication_failed (got {v3})", r4Is v3 401 "authentication_failed", true),
    (s!"PCv2 control: the same request with S -> 200 (got {v4})", v4.1 == 200, true),
    (s!"PCv3 the peer's own grant signature replaced by its S + L at the pointer -> 403 permission_denied (got {v5})",
      r4Is v5 403 "permission_denied", true) ]
  -- ── PCg: the peer's own grant and seed capability (§6.2, §6.8 item 5a, §6.9a) ────
  -- (DRAFT 2's PLANT PC-g — bytes-only verification at the seed reader — is now the RULE:
  -- C DRAFT 5 §2 item 2 compares no field at a pointer.)
  -- Echo's grant is minted HERE with a non-empty, distinctive scope: rdPeer's (and an
  -- un-scoped register's) grant is `[]` with the local grantee, minted like the tree's own,
  -- so within one millisecond the two are ONE entity at ONE pointer, and junk there broke
  -- tree:put too (measured: the put-back answered 403 permission_denied, twice — rdPeer's
  -- echo, then registerDemo's). A distinct grant is its own entity.
  let pg ← tCreate (openGrants := false) (conformance := true)
  let (gG, gS) ← EntityCore.Peer.mintToken pg pg.identity.identityHash none
    [gV ["system/validate/echo"] ["app/pcg-own"] ["echo"]]
  EntityCore.Store.bind pg.store (grantPathFor pg.localPeer echo) gG
  EntityCore.Store.bind pg.store (sigPathOf pg gG.hash) gS
  let gPtr := s10SlotOf pg.localPeer gG.hash
  let g0 ← rdSend pg openG echo "echo"
  let g1 ← s10Put pg gPtr (s10Sig gG.hash pg.identity.identityHash s10Zero)
  let g1d ← rdSend pg openG echo "echo"
  let g1r ← s10Put pg gPtr (sign pg.identity gG)
  let g1a ← rdSend pg openG echo "echo"
  let ps ← tCreate (openGrants := false) (conformance := false)
  let (st, _) ← EntityCore.Peer.mintToken ps clientSelf.identityHash none [r56EchoG]
  let stPtr := s10SlotOf ps.localPeer st.hash
  let seed (e : Option Entity) : IO Bool := do
    match e with
    | some x => EntityCore.Store.bind ps.store stPtr x
    | none => EntityCore.Store.unbind ps.store stPtr
    pure !(← EntityCore.Peer.seedEntryGrants ps st).isEmpty
  let stGood := sign ps.identity st
  let q0 ← seed (some stGood)
  let q1 ← seed none
  let q2 ← seed (some (sign ps.identity t1))                          -- local key, other target
  let q3 ← seed (some (k33Reattr stGood clientSelf.identityHash))     -- relabelled signer
  let q4 ← seed (some (s10Sig st.hash ps.identity.identityHash s10Zero))
  let q5 ← seed (some (pcWith stGood "algorithm" (some (.text "ed448"))))
  let q6 ← seed (some (k33NoAlg stGood))
  let q7 ← seed (some (pcPlusL stGood))
  rows := rows ++ [
    (s!"PCg0 antecedent: echo with its own grant signed -> 200 (got {g0})", g0.1 == 200, true),
    (s!"PCg1 §6.8 5a: a caller with write at the peer's system/signature/ replaces the grant's signature -> 200 (got {g1})",
      g1.1 == 200, true),
    (s!"PCg1 ... and dispatch then fails closed -> 403 permission_denied (got {g1d})", r4Is g1d 403 "permission_denied", true),
    (s!"PCg1 ... it cannot make a grant verify the peer did not sign; the peer's own signature put back -> 200, and dispatch reads it again ({g1r}, {g1a})",
      g1r.1 == 200 && g1a.1 == 200, true),
    ("PCg2 §6.9a seed capability: its signature at the local pointer -> grants (control)", q0, true),
    ("PCg2 ... no signature -> no grants", q1, false),
    ("PCg3 ... the local key's signature over ANOTHER target at the token's pointer -> no grants (bytes do not verify over the token)", q2, false),
    ("PCg3b ... the local key's bytes over the token, `signer` relabelled -> grants (C DRAFT 5: no field compared)", q3, true),
    ("PCg3 ... bytes that do not verify -> no grants", q4, false),
    ("PCg4 ... `algorithm` rewritten / absent -> grants (ignored)", q5 && q6, true),
    ("PCg5 ... S + L -> no grants (strict)", q7, false) ]
  -- ── PCu: register / unregister (was S10r) ────────────────────────────────────
  let peer ← tCreate (openGrants := false) (conformance := false)
  -- RE-DERIVED 2026-12-07 (K-07f K9): an `expression_path`, so a grant is written.
  let st ← registerDemo peer "app/pc" [(.text "expression_path", .text "app/pc-lit")]
  let g ← ownGrantOf peer "app/pc"
  let gSlot := s10SlotOf peer.localPeer g.hash
  let gBound ← EntityCore.Peer.signatureFoundAt peer peer.identity.peerEntity g.hash
  let exec := tExec "pcu" (localAbs peer "system/handler") "unregister"
    EntityCore.Wire.emptyParams peer.identity.identityHash none (some (targetsV ["system/handler/app/pc"]))
  let u ← EntityCore.Peer.unregister peer exec
  rows := rows ++ [
    (s!"PCu register -> 200 (got {st})", st == 200, true),
    ("PCu register's grant signature is found at the local pointer (§3.5 read recipe)", gBound, true),
    (s!"PCu unregister -> 200 (got {u.status})", u.status == 200, true),
    ("PCu unregister removes no signature (§6.2, C §2 item 5)", (← EntityCore.Store.hashAt peer.store gSlot).isSome, true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- PT — pseudocode transcription of §5.2 (pinned v0.8.3.29): `signature_verifies`,
-- `effective_targets`, `check_resource_scope`, one row per arm (2026-10-24); and §3.5's read
-- recipe as post-0.8.3.30 C DRAFT 5 §2 item 2 words it (`Identity.verifiesOver`, RR1-RR9,
-- 2026-10-25: the math alone, no field compared). §6.5's *carrying persists nothing* has no pure arm; it is `pcCases` PCi. Every refusal
-- row sits beside an admitted control differing only in the arm's input. Arms already
-- covered EXACTLY by an existing row carry no PT row:
--   ET1 "effectiveTargets TWO EMPTIES: absent resource is ([], false)" ·
--   ET3 "K33 F156 effective_targets: exclude [../nope] covers every target ..." (+3 siblings) ·
--   ET5 "effectiveTargets ACCEPT: a survivor comes back in the caller's OWN spelling" ·
--   CRS1 "K33 CRS concrete target the grant covers -> true (antecedent)" ·
--   CRS4 "K33 CRS pattern target overlapping a grant exclude, no caller exclude -> false"
--        + "K33 CRS ... the caller excludes it -> true" ·
--   CRS11 "K33 CRS subject is effective_targets: an unmatchable caller exclude empties it -> true".
-- PLANTS (2026-10-24): SV — `signatureVerifies` drops the signer conjunct (PT SV4 red);
-- ET — `effectiveSurvivors` drops a NEVER_MATCH target (PT ET6 red); CRS — the concrete arm's
-- grant-exclude test dropped (PT CRS7 red).
-- CRS12/CRS13 (2026-10-24) came with the fix that moved the NEVER_MATCH grant-exclude test
-- into the per-target loop and dropped the empty-targets refusal. PLANTS: the hoisted
-- check re-inserted (PT CRS12 red); the `!targets.isEmpty` guard re-inserted (PT CRS13 red).
-- ════════════════════════════════════════════════════════════════════════════════

def ptCases : List (String × Bool × Bool) :=
  -- ── signature_verifies ──
  let tE := make "primitive/any" (.map [(.text "pt", .uint 1)])
  let xE := make "primitive/any" (.map [(.text "pt", .uint 2)])
  let h := tE.hash
  let sv (inc : List Entity) : Bool :=
    EntityCore.Peer.signatureVerifies { root := tE, included := inc.map (fun e => (e.hash, e)) }
      h ySelf.identityHash ySelf.peerEntity
  let genuine := EntityCore.Identity.signEntity ySelf tE
  let overX := EntityCore.Identity.signEntity ySelf xE                       -- target X ≠ H
  let otherSigner := k33Reattr genuine zSelf.identityHash                     -- signer names z
  let badBytes := k33Reattr (EntityCore.Identity.signEntity zSelf tE) ySelf.identityHash
  let zValid := EntityCore.Identity.signEntity zSelf tE                       -- z's own, over H
  let wrongType := make "system/not-a-signature" genuine.data
  -- ── effective_targets / check_resource_scope ──
  let lq := clientSelf.peerId
  let et (r : Value) : List String := (effectiveTargets lq (execRes r)).1
  let crs (r : Value) (incl excl : List String) : Bool :=
    checkResourceScope lq lq r { incl := incl, excl := excl }
  let del := k33Ch 0x7F
  -- ── §3.5 read recipe at a pointer (post-0.8.3.30 C DRAFT 5 §2 item 2): the math alone ──
  let rr (sg : Entity) (signer : Entity := ySelf.peerEntity) : Bool :=
    EntityCore.Identity.verifiesOver sg h signer
  let yAs448 := make "system/peer" (.map [(.text "public_key", .bytes ySelf.publicKey), (.text "key_type", .text "ed448")])
  let genuine448 := k33Reattr genuine yAs448.hash
  [
    ("PT RR1 §3.5 recipe: B's bytes over H, verified under B's key -> found",
      rr genuine, true),
    ("PT RR2 recipe: not a system/signature (same data) -> found (C DRAFT 5: no field compared at a pointer)", rr wrongType, true),
    ("PT RR3 recipe: B's genuine signature over X ≠ H -> not found (the bytes do not verify over H)", rr overX, false),
    ("PT RR4 recipe: signer names another identity, B's bytes over H -> found (F173: the relabel IS B's signature)", rr otherSigner, true),
    ("PT RR9 recipe: B's bytes over H, `target` field names X -> found (verified over the asked H, never the field)",
      rr (pcWith genuine "target" (some (.bytes xE.hash))), true),
    ("PT RR5 recipe: target and signer right, bytes do not verify -> not found (control RR1)", rr badBytes, false),
    ("PT RR6 recipe: `algorithm` rewritten or absent is not read -> found (control RR1)",
      rr (pcWith genuine "algorithm" (some (.text "ed448"))) && rr (k33NoAlg genuine), true),
    ("PT RR7 recipe: the verifier is dispatched from key_type — B's key under ed448, signer naming it -> not found; under ed25519 -> found",
      !rr genuine448 yAs448 && rr genuine, true),
    ("PT RR8 recipe: S+L of B's genuine signature -> not found (strict, §7.3)", rr (pcPlusL genuine), false),
    ("PT SV1 one genuine system/signature over H by the signer -> true", sv [genuine], true),
    ("PT SV2 no system/signature in included (empty; only another type) -> false",
      sv [] || sv [tE], false),
    ("PT SV3 the signer's GENUINE signature over a different hash X -> false (control SV1)",
      sv [overX], false),
    ("PT SV4 signer field names another identity, bytes by the signer's key over H -> false",
      sv [otherSigner], false),
    ("PT SV5 target and signer match, signature bytes do not verify -> false", sv [badBytes], false),
    ("PT SV6 a non-verifying same-target same-signer decoy BEFORE the genuine -> true, AFTER -> true",
      sv [badBytes, genuine] && sv [genuine, badBytes], true),
    ("PT SV7 another signer's valid signature over H first, genuine present -> true; alone -> false",
      sv [zValid, genuine] && !sv [zValid], true),
    ("PT SV8 another type carrying matching target/signer/signature, alone -> false (ignored)",
      sv [wrongType], false),
    ("PT ET2 targets absent / empty -> []",
      et (.map []) == [] && et (targetsV []) == [], true),
    ("PT ET4 a target covered by a caller exclude is skipped, the sibling kept; no exclude keeps both",
      et (targetsExclV ["app/a", "app/b"] ["app/b"]) == ["app/a"]
        && et (targetsV ["app/a", "app/b"]) == ["app/a", "app/b"], true),
    ("PT ET6 a NEVER_MATCH target is not removed by a caller exclude (../x kept; control app/x removed)",
      et (targetsExclV ["../x"] ["/*"]) == ["../x"] && et (targetsExclV ["app/x"] ["/*"]) == [], true),
    ("PT ET7 several survivors keep the caller's order",
      et (targetsExclV ["app/c", "app/a", "app/z", "app/b"] ["app/z"]) == ["app/c", "app/a", "app/b"], true),
    ("PT CRS2 concrete target failing validate_absolute_path (a DEL byte) -> false (control CRS1, app/x)",
      crs (targetsV ["app/a" ++ del ++ "b"]) ["app/*"] [], false),
    ("PT CRS3 target not covered by the grant include -> false (control CRS1)",
      crs (targetsV ["other/x"]) ["app/*"] [], false),
    ("PT CRS5 pattern target, a NON-overlapping grant exclude -> true",
      crs (targetsV ["app/*"]) ["app/*"] ["logs/secret"], true),
    ("PT CRS6 pattern target, a grant exclude canonicalizing to NEVER_MATCH -> false (control CRS5)",
      crs (targetsV ["app/*"]) ["app/*"] ["../x"], false),
    ("PT CRS7 concrete target matching a grant exclude -> false (control CRS1: no exclude)",
      crs (targetsV ["app/x"]) ["app/*"] ["app/x"], false),
    ("PT CRS8 concrete target, a NEVER_MATCH grant exclude -> false (control CRS1)",
      crs (targetsV ["app/x"]) ["app/*"] ["../x"], false),
    ("PT CRS9 a target outside the grant but caller-excluded is not checked -> true (covered sibling)",
      crs (targetsExclV ["app/x", "outside"] ["outside"]) ["app/*"] [], true),
    ("PT CRS10 one bad target among good -> false (control CRS9)",
      crs (targetsV ["app/x", "outside", "app/y"]) ["app/*"] [], false),
    ("PT CRS12 empty effective set (every target caller-excluded), NEVER_MATCH grant exclude -> true; one target not excluded -> false",
      crs (targetsExclV ["app/x"] ["app/x"]) ["app/*"] ["../x"]
        && !crs (targetsExclV ["app/x", "app/y"] ["app/x"]) ["app/*"] ["../x"], true),
    ("PT CRS13 empty / absent targets -> true (controls: CRS1's covered target -> true, an uncovered one -> false)",
      crs (targetsV []) ["app/*"] [] && crs (.map []) ["app/*"] []
        && crs (targetsV ["app/x"]) ["app/*"] [] && !crs (targetsV ["other/x"]) ["app/*"] [], true)
  ]

-- ════════════════════════════════════════════════════════════════════════════════
-- PC5 — core proposal post-0.8.3.30 C DRAFT 5 (2026-10-25), the deltas from DRAFT 2 that
-- `pcCases` / `ptCases` (re-pointed in place) do not already drive. `c5Cases`:
--   PC7  §7.3 strict verification, EXACT set: every vector of the shared corpus
--        `ed25519-strict` through this peer's ONE verification entry point
--        (`Identity.verifiesOver` → codec `ec_ed25519_verify`), asserting `expect`.
--   PC7a `algorithm` is removed from `system/signature`: never emitted, not in the type.
--   PCk  §6.2 `system/signature:keep` — installed; stores what verifies; repairs junk and
--        leaves a genuine signature alone; decided by the request (at a peer that has met
--        the signer and one that has not, same answers); authorized by the operation.
-- ════════════════════════════════════════════════════════════════════════════════

def c5HexNib (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

/-- Lowercase/uppercase hex → bytes (`none` on an odd length or a non-hex digit). -/
def c5Unhex (s : String) : Option ByteArray :=
  let rec go : List Char → Option (List UInt8)
    | a :: b :: rest => do
      let hi ← c5HexNib a
      let lo ← c5HexNib b
      let tl ← go rest
      pure (UInt8.ofNat (hi * 16 + lo) :: tl)
    | [] => some []
    | [_] => none
  (go s.toList).map (fun l => ByteArray.mk l.toArray)

/-- The shared corpus, read from the tree (its path is public surface of this repo). -/
def c5CorpusPath : String := "../shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json"

/-- (name, public_key, message, signature, expect-accept) per vector, or why it did not parse. -/
def c5Vectors : IO (Except String (List (String × ByteArray × ByteArray × ByteArray × Bool))) := do
  let txt ← match ← (IO.FS.readFile c5CorpusPath).toBaseIO with
    | .ok t => pure t
    | .error e => return .error s!"read {c5CorpusPath}: {e}"
  match Lean.Json.parse txt with
  | .error e => pure (.error s!"json: {e}")
  | .ok j =>
    match j.getObjValAs? (Array Lean.Json) "vectors" with
    | .error e => pure (.error s!"vectors: {e}")
    | .ok vs => pure (vs.toList.mapM (fun v => do
        let name ← v.getObjValAs? String "name"
        let str (k : String) : Except String ByteArray := do
          let x ← v.getObjValAs? String k
          match c5Unhex x with | some b => pure b | none => throw s!"{name}.{k}: not hex"
        let pk ← str "public_key"
        let msg ← str "message"
        let sg ← str "signature"
        let ex ← v.getObjValAs? String "expect"
        if ex != "accept" && ex != "refuse" then throw s!"{name}.expect: {ex}"
        pure (name, pk, msg, sg, ex == "accept")))

/-- A keep request at `peer` by `clientSelf` holding `grants`, params `params`, `extra`
carried in `included`. Answers (status, code, result entity). -/
def c5Keep (peer : EntityCore.Peer.Peer) (grants : List Value) (params : Entity)
    (extra : List Entity := []) (op : String := "keep") (resource : Option Value := none) :
    IO (Nat × String × Option Entity) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none grants
  let exec := tExec "c5-keep" (localAbs peer "system/signature") op params clientSelf.identityHash (some cap.hash) resource
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  let env : Envelope := { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig),
      (peer.identity.identityHash, peer.identity.peerEntity) ] ++ extra.map (fun e => (e.hash, e)) }
  match ← tDispatch peer (← establishedConnOf env) env with
  | none => pure (0, "SILENTLY DROPPED", none)
  | some r =>
    let res := (field r.root "result").bind ofCbor
    pure (((uintField r.root "status").getD 0).toNat,
          (res.bind (fun e => textField e "code")).getD "", res)

/-- The PEER'S OWN keep (§6.2, 0.8.3.32: *"The peer's own `keep` and a remote caller's differ"*):
the request check (`keepParse`) and then `keepCore` — any signer, held = bound anywhere or
retained — the road the peer's own handlers take (`keepEntity`). Answers as `c5Keep` does.
X-2 (2026-11-09): the identity, key-type, bytes, junk-repair and held rows below asked this
road through the wire, which since 0.8.3.32 is a remote caller's keep (`x2Cases`). -/
def c5KeepOwn (peer : EntityCore.Peer.Peer) (params : Entity) : IO (Nat × String × Option Entity) := do
  let exec := tExec "c5-own" (localAbs peer "system/signature") "keep" params peer.identity.identityHash none
  let o ← match EntityCore.Peer.keepParse exec with
    | .error o => pure o
    | .ok (sigKvs, idKvs) => EntityCore.Peer.keepCore peer sigKvs idKvs
  pure (o.status, (textField o.result "code").getD "", some o.result)

/-- `system/signature/keep-request` params: both members are DATA maps. -/
def c5KeepReq (sig : Entity) (identity : Option Value) : Entity :=
  make "system/signature/keep-request" (.map ([(.text "signature", sig.data)]
    ++ (match identity with | some i => [(.text "identity", i)] | none => [])))

def c5Is (r : Nat × String × Option Entity) (st : Nat) (code : String) : Bool := r.1 == st && r.2.1 == code

def c5Stored (r : Nat × String × Option Entity) : Option Bool :=
  r.2.2.bind (fun e => match field e "stored" with | some (.bool b) => some b | _ => none)

def c5Path (r : Nat × String × Option Entity) : Option String := r.2.2.bind (fun e => textField e "path")

/-- Make `e` HELD at `peer` by binding it at a test path: C DRAFT 6's *held* is a binding or a
declared retention, never content-store presence. BEFORE (DRAFT 5): `putEntity`. -/
def c5Hold (peer : EntityCore.Peer.Peer) (e : Entity) : IO Unit :=
  EntityCore.Store.bind peer.store (localAbs peer ("test/held/" ++ hex e.hash)) e

def c5Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let sign := EntityCore.Identity.signEntity
  -- ── PC7: the strict set, per vector ──────────────────────────────────────────
  -- Measured per vector, never assumed: this peer adds no pre-check, so each verdict is the
  -- linked codec's `ec_ed25519_verify` (C-ABI §3.7). A vector answered wrong is a codec
  -- that is not (yet) exact — the row names which.
  match ← c5Vectors with
  | .error e => rows := rows ++ [(s!"PC7 the ed25519-strict corpus parses ({e})", false, true)]
  | .ok vs =>
    let names := vs.map (·.1)
    rows := rows ++ [(s!"PC7 the ed25519-strict corpus: 11 vectors, distinct names (got {vs.length})",
      vs.length == 11 && names.eraseDups.length == names.length, true)]
    for (name, pk, msg, sg, acc) in vs do
      let signer := make "system/peer" (.map [(.text "public_key", .bytes pk), (.text "key_type", .text "ed25519")])
      let sigE := make "system/signature" (.map [(.text "signature", .bytes sg)])
      let got := EntityCore.Identity.verifiesOver sigE msg signer
      rows := rows ++ [(s!"PC7 strict {name}: expect {if acc then "accept" else "refuse"} (verifiesOver -> {if got then "accept" else "refuse"})",
        got, acc)]
  -- ── PC7a: `algorithm` removed ────────────────────────────────────────────────
  let tA := make "test/c5" (.map [(.text "a", .uint 1)])
  let sA := sign clientSelf tA
  let sigFields : List String := match EntityCore.TypeDefs.coreTypes.lookup "system/signature" with
    | some d => match mapGet d "fields" with
      | some (.map kvs) => kvs.filterMap (fun (kv : Value × Value) => match kv.1 with | Value.text t => some t | _ => none)
      | _ => []
    | none => []
  rows := rows ++ [
    ("PC7a signEntity emits no `algorithm` member", (field sA "algorithm").isNone, true),
    ("PC7a ... and emits exactly {target, signer, signature}",
      (field sA "target").isSome && (field sA "signer").isSome && (field sA "signature").isSome
        && (match sA.data with | .map kvs => kvs.length == 3 | _ => false), true),
    (s!"PC7a the published system/signature type has no `algorithm` field (fields {sigFields})",
      sigFields.contains "algorithm", false),
    ("PC7a ... and keeps signature, signer, target",
      sigFields.contains "signature" && sigFields.contains "signer" && sigFields.contains "target", true) ]
  -- ── PCk: system/signature:keep ───────────────────────────────────────────────
  let keepG := [gV ["system/signature"] [] ["keep"]]
  let K := selfOfByte 0x81
  let kId : Value := K.peerEntity.data
  -- installed like the other system handlers; no grant (it declares no scope)
  let p0 ← tCreate (openGrants := false) (conformance := false)
  let iface ← EntityCore.Store.getAt p0.store (localAbs p0 "system/handler/system/signature")
  let hEnt ← EntityCore.Store.getAt p0.store (localAbs p0 "system/signature")
  let noGrant ← EntityCore.Store.getAt p0.store (grantPathFor p0.localPeer "system/signature")
  let keepOp := iface.bind (fun e => (field e "operations").bind (mapGet · "keep"))
  -- C DRAFT 7 item 3c: a peer hosting the handler registers both keep types at system/type/*;
  -- neither is in the §9.5 floor, so the published set is 54 + 2.
  -- BEFORE (DRAFT 5 decision 3): not published. PLANT: drop TypeDefs.signatureHandlerTypes.
  let typePfx := localAbs p0 "system/type/"
  let krPub ← EntityCore.Store.getAt p0.store (typePfx ++ "system/signature/keep-request")
  let ksPub ← EntityCore.Store.getAt p0.store (typePfx ++ "system/signature/keep-result")
  let typeN := ((← EntityCore.Store.treeSnapshot p0.store).filter (·.1.startsWith typePfx)).length
  rows := rows ++ [
    ("PCk0 keep-request and keep-result ARE published (C DRAFT 7 item 3c)", krPub.isSome && ksPub.isSome, true),
    (s!"PCk0 ... the §9.5 floor stays 54 (got {EntityCore.TypeDefs.coreTypes.length})", EntityCore.TypeDefs.coreTypes.length == 54, true),
    -- K-08l-1 (0.8.4.11 §9.5's conditional class): + §3.10's three (this peer registers
    -- system/type), so 54 + 2 + 3. BEFORE (until 2026-12-08): 56.
    (s!"PCk0 ... the published type set is the floor plus the 2 keep types and §3.10's 3 (got {typeN})", typeN == 59, true),
    ("PCk0 system/handler/system/signature exists, declaring keep: keep-request -> keep-result",
      (match keepOp with
       | some o => (match mapGet o "input_type" with | some (.text t) => t == "system/signature/keep-request" | _ => false)
           && (match mapGet o "output_type" with | some (.text t) => t == "system/signature/keep-result" | _ => false)
       | none => false), true),
    ("PCk0 ... a system/handler is bound at system/signature", (hEnt.map (·.typ)) == some "system/handler", true),
    ("PCk0 ... and it holds no grant (its store at a pointer is the peer's own write, §6.8)", noGrant.isNone, true) ]
  -- keep stores what verifies (+ controls) — the PEER'S OWN keep (`c5KeepOwn`).
  -- BEFORE (until 2026-11-09, X-2): the same rows over the wire (`c5Keep`), any signer, no
  -- resource; a remote caller's keep is now signer = author, by path (`x2Cases`).
  let p1 ← tCreate (openGrants := false) (conformance := false)
  let T := make "test/c5-keep" (.map [(.text "k", .uint 1)])
  let T2 := make "test/c5-keep" (.map [(.text "k", .uint 2)])
  let U := make "test/c5-keep" (.map [(.text "k", .uint 99)])   -- never stored
  c5Hold p1 T
  c5Hold p1 T2
  let ptrT := s10SlotOf K.peerId T.hash
  let ptrT2 := s10SlotOf K.peerId T2.hash
  let gT := sign K T
  let idBefore ← EntityCore.Store.getByHash p1.store K.identityHash
  let k1 ← c5KeepOwn p1 (c5KeepReq gT (some kId))
  let k1b ← s10BoundIs p1 ptrT gT
  let k1f ← EntityCore.Peer.signatureFoundAt p1 K.peerEntity T.hash
  let k1i ← EntityCore.Store.getByHash p1.store K.identityHash
  let ks ← c5KeepOwn p1 (c5KeepReq (pcPlusL (sign K T2)) (some kId))
  let ksb ← EntityCore.Store.hashAt p1.store ptrT2
  let kt ← c5KeepOwn p1 (c5KeepReq (pcWith (sign K U) "target" (some (.bytes T2.hash))) (some kId))
  let ktb ← EntityCore.Store.hashAt p1.store ptrT2
  let ku ← c5KeepOwn p1 (c5KeepReq (sign K U) (some kId))
  let kub ← EntityCore.Store.hashAt p1.store (s10SlotOf K.peerId U.hash)
  rows := rows ++ [
    ("PCk1 antecedent: the peer has not met the signer (its identity is not stored)", idBefore.isNone, true),
    (s!"PCk1 keep of a signature that verifies, over an entity the peer holds -> 200, stored: true (got {k1.1} {k1.2.1})",
      k1.1 == 200 && c5Stored k1 == some true, true),
    ("PCk1 ... path is the invariant pointer /{signer_peer_id}/system/signature/{hex(target)}", c5Path k1 == some ptrT, true),
    ("PCk1 ... a get at the pointer returns it, and the §3.5 recipe finds it", k1b && k1f, true),
    ("PCk1 ... and the identity is stored", (k1i.map (·.typ)) == some "system/peer", true),
    (s!"PCk1 control: the same with S + L -> 400 signature_unverified (got {ks.1} {ks.2.1})", c5Is ks 400 "signature_unverified", true),
    ("PCk1 ... and the pointer is unchanged (empty)", ksb.isNone, true),
    (s!"PCk1 control: a signature over a target other than the one it names (U's bytes, target T2) -> 400 signature_unverified (got {kt.1} {kt.2.1})",
      c5Is kt 400 "signature_unverified", true),
    ("PCk1 ... and the pointer is unchanged (empty)", ktb.isNone, true),
    (s!"PCk1 control: a genuine signature over an entity the peer does not hold -> 404 target_not_held (got {ku.1} {ku.2.1})",
      c5Is ku 404 "target_not_held", true),
    ("PCk1 ... and nothing is stored at its pointer", kub.isNone, true) ]
  -- keep repairs junk and leaves a genuine signature alone (+ relabel controls)
  let junk := s10Sig T2.hash K.identityHash s10Zero
  EntityCore.Store.bind p1.store ptrT2 junk
  let gT2 := sign K T2
  let r1 ← c5KeepOwn p1 (c5KeepReq gT2 (some kId))
  let r1b ← s10BoundIs p1 ptrT2 gT2
  let r1f ← EntityCore.Peer.signatureFoundAt p1 K.peerEntity T2.hash
  let r2 ← c5KeepOwn p1 (c5KeepReq gT2 (some kId))
  let r2b ← s10BoundIs p1 ptrT2 gT2
  -- a DIFFERENT entity that verifies (a leftover member) already at the pointer: kept as is
  let other := pcWith gT2 "algorithm" (some (.text "ed25519"))
  EntityCore.Store.bind p1.store ptrT2 other
  let r3 ← c5KeepOwn p1 (c5KeepReq gT2 (some kId))
  let r3b ← s10BoundIs p1 ptrT2 other
  -- M1 DRAFT 5 decision 1: an entity of ANOTHER TYPE whose `signature` bytes verify, at the
  -- pointer, is K's signature there (its type is a field; no field is compared) — found by
  -- the read recipe, and left alone by keep. Control: the same type with junk bytes.
  let otherTyped := make "test/not-a-signature" (.map [(.text "signature", (field gT2 "signature").getD (.bytes s10Zero))])
  EntityCore.Store.bind p1.store ptrT2 otherTyped
  let ot1 ← EntityCore.Peer.signatureFoundAt p1 K.peerEntity T2.hash
  let ot2 ← c5KeepOwn p1 (c5KeepReq gT2 (some kId))
  let ot2b ← s10BoundIs p1 ptrT2 otherTyped
  EntityCore.Store.bind p1.store ptrT2 (make "test/not-a-signature" (.map [(.text "signature", .bytes s10Zero)]))
  let ot3 ← EntityCore.Peer.signatureFoundAt p1 K.peerEntity T2.hash
  EntityCore.Store.bind p1.store ptrT2 other
  -- relabels: signer rewritten (identity = the one it now names), target rewritten
  let Z := selfOfByte 0x82
  let rl1 ← c5KeepOwn p1 (c5KeepReq (pcWith gT "signer" (some (.bytes Z.identityHash))) (some Z.peerEntity.data))
  let rl1b ← EntityCore.Store.hashAt p1.store (s10SlotOf Z.peerId T.hash)
  let rl2 ← c5KeepOwn p1 (c5KeepReq (pcWith gT "target" (some (.bytes T2.hash))) (some kId))
  let rl2b ← s10BoundIs p1 ptrT2 other
  rows := rows ++ [
    (s!"PCk2 junk at the pointer, then keep of the genuine signature -> 200, stored: true (got {r1.1} {r1.2.1})",
      r1.1 == 200 && c5Stored r1 == some true, true),
    ("PCk2 ... the pointer holds it and verifies", r1b && r1f, true),
    (s!"PCk2 a verifying signature already there, keep of the same -> 200, stored: false (got {r2.1})",
      r2.1 == 200 && c5Stored r2 == some false && r2b, true),
    (s!"PCk2 a DIFFERENT entity that verifies already there -> stored: false, and it stays (got {r3.1})",
      r3.1 == 200 && c5Stored r3 == some false && r3b, true),
    ("PCk2 an entity of another type whose bytes verify, at the pointer, is found (decision 1: no type compared)", ot1, true),
    (s!"PCk2 ... and keep over it -> 200, stored: false, it stays (got {ot2.1})",
      ot2.1 == 200 && c5Stored ot2 == some false && ot2b, true),
    ("PCk2 control: the same type with junk bytes at the pointer is not found", !ot3, true),
    (s!"PCk2 control: a relabel, `signer` rewritten (identity the one it names) -> 400 signature_unverified (got {rl1.1} {rl1.2.1})",
      c5Is rl1 400 "signature_unverified" && rl1b.isNone, true),
    (s!"PCk2 control: a relabel, `target` rewritten -> 400 signature_unverified, pointer unchanged (got {rl2.1} {rl2.2.1})",
      c5Is rl2 400 "signature_unverified" && rl2b, true) ]
  -- keep is decided by the request, never by what the peer has met: the same set at a peer
  -- that has the signer's identity stored and one that has not.
  let decide (met : Bool) : IO (List (String × Bool)) := do
    let p ← tCreate (openGrants := false) (conformance := false)
    if met then EntityCore.Store.putEntity p.store K.peerEntity
    let H := make "test/c5-req" (.map [(.text "h", .uint 1)])
    c5Hold p H
    let ptrH := s10SlotOf K.peerId H.hash
    let gH := sign K H
    let a ← c5Keep p keepG (c5KeepReq gH none)
    let aNoKt ← c5Keep p keepG (c5KeepReq gH (some (.map [(.text "public_key", .bytes K.publicKey)])))
    let aNoPk ← c5Keep p keepG (c5KeepReq gH (some (.map [(.text "key_type", .text "ed25519")])))
    let aNoSig ← c5Keep p keepG (make "system/signature/keep-request" (.map [(.text "identity", kId)]))
    let aType ← c5Keep p keepG (make "primitive/any" (c5KeepReq gH (some kId)).data)
    -- M1 DRAFT 5 decision 2: a signature lacking a member is the input_type's shape failing
    let aNoSigner ← c5Keep p keepG (c5KeepReq (pcWith gH "signer" none) (some kId))
    let aNoTarget ← c5Keep p keepG (c5KeepReq (pcWith gH "target" none) (some kId))
    let aNoBytes ← c5Keep p keepG (c5KeepReq (pcWith gH "signature" none) (some kId))
    -- From here the PEER'S OWN keep (`c5KeepOwn`): a remote caller's signer is its author,
    -- whose identity and key the handshake verified, so these refusals are exercised by the
    -- peer's own road (§6.2, 0.8.3.32). BEFORE (until 2026-11-09, X-2): over the wire.
    let w ← c5KeepOwn p (c5KeepReq gH (some Z.peerEntity.data))
    let x ← c5KeepOwn p (c5KeepReq gH (some (.map [(.text "public_key", .bytes K.publicKey),
      (.text "key_type", .text "ed25519"), (.text "note", .text "extra")])))
    -- the extra member WITH a signer naming that 3-member map: the hash matches, K's bytes
    -- verify over H — only "exactly {public_key, key_type}" refuses it
    let id3 : Value := .map [(.text "public_key", .bytes K.publicKey), (.text "key_type", .text "ed25519"),
      (.text "note", .text "extra")]
    let x3 ← c5KeepOwn p (c5KeepReq (pcWith gH "signer" (some (.bytes (make "system/peer" id3).hash))) (some id3))
    -- an ed448 identity the signature names: a key_type this peer cannot verify
    let k448 : Value := .map [(.text "public_key", .bytes K.publicKey), (.text "key_type", .text "ed448")]
    let g448 := pcWith gH "signer" (some (.bytes (make "system/peer" k448).hash))
    let e448 ← c5KeepOwn p (c5KeepReq g448 (some k448))
    -- C DRAFT 6 item 7: ML-DSA-65 and SLH-DSA are not verifiable here either
    let ktRow (kt : String) : IO (Nat × String × Option Entity) := do
      let kv : Value := .map [(.text "public_key", .bytes K.publicKey), (.text "key_type", .text kt)]
      c5KeepOwn p (c5KeepReq (pcWith gH "signer" (some (.bytes (make "system/peer" kv).hash))) (some kv))
    let eMl ← ktRow "ml-dsa-65"
    let eSlh ← ktRow "slh-dsa-sha2-128s"
    let ptrAfter ← EntityCore.Store.hashAt p.store ptrH
    -- the target only in a keep request's own `included`: the peer's own road has no envelope,
    -- so this row is the "never stored" half; `x2Cases` carries the target in a remote
    -- caller's `included`. BEFORE (until 2026-11-09, X-2): over the wire, [C, gC, K] carried.
    let C := make "test/c5-req" (.map [(.text "h", .uint 2)])
    let gC := sign K C
    let c ← c5KeepOwn p (c5KeepReq gC (some kId))
    let cT ← EntityCore.Store.getByHash p.store C.hash
    let cS ← EntityCore.Store.getByHash p.store gC.hash
    let cP ← EntityCore.Store.hashAt p.store (s10SlotOf K.peerId C.hash)
    c5Hold p C
    let c2 ← c5KeepOwn p (c5KeepReq gC (some kId))
    pure [
      ("identity absent -> 400 invalid_params", c5Is a 400 "invalid_params"),
      ("identity without key_type -> 400 invalid_params", c5Is aNoKt 400 "invalid_params"),
      ("identity without public_key -> 400 invalid_params", c5Is aNoPk 400 "invalid_params"),
      ("signature absent -> 400 invalid_params", c5Is aNoSig 400 "invalid_params"),
      ("params not a keep-request -> 400 invalid_params", c5Is aType 400 "invalid_params"),
      ("signature lacking signer -> 400 invalid_params (decision 2)", c5Is aNoSigner 400 "invalid_params"),
      ("signature lacking target -> 400 invalid_params (decision 2)", c5Is aNoTarget 400 "invalid_params"),
      ("signature lacking signature bytes -> 400 invalid_params (decision 2)", c5Is aNoBytes 400 "invalid_params"),
      ("an identity whose content_hash is not signer -> 400 signature_unverified", c5Is w 400 "signature_unverified"),
      ("an identity with a member beyond {public_key, key_type} -> 400 signature_unverified", c5Is x 400 "signature_unverified"),
      ("an identity with a member beyond {public_key, key_type}, the signer naming exactly that map -> 400 signature_unverified",
        c5Is x3 400 "signature_unverified"),
      -- C DRAFT 6 (§1.5). BEFORE (DRAFT 5): 400 signature_unverified, the text's code then.
      ("an identity of a key_type this peer cannot verify (ed448) -> 400 unsupported_key_type",
        c5Is e448 400 "unsupported_key_type"),
      ("an identity of key_type ml-dsa-65 -> 400 unsupported_key_type", c5Is eMl 400 "unsupported_key_type"),
      ("an identity of key_type slh-dsa-sha2-128s -> 400 unsupported_key_type", c5Is eSlh 400 "unsupported_key_type"),
      ("... and after all of those the pointer is unchanged (empty)", ptrAfter.isNone),
      ("a genuine signature over a target never stored (own keep) -> 404 target_not_held",
        c5Is c 404 "target_not_held"),
      ("... and afterwards neither the target nor the signature is stored", cT.isNone && cS.isNone && cP.isNone),
      ("control: the same target bound first, the same keep -> 200, stored: true",
        c2.1 == 200 && c5Stored c2 == some true) ]
  let met ← decide true
  let unmet ← decide false
  for ((name, a), (_, b)) in met.zip unmet do
    rows := rows ++ [
      (s!"PCk3 {name} (at a peer that has met the signer)", a, true),
      (s!"PCk3 {name} (at a peer that has not)", b, true) ]
  rows := rows ++ [("PCk3 the two peers ran the same rows", met.length == unmet.length && met.length == 18, true)]
  -- keep is authorized by the operation
  let p4 ← tCreate (openGrants := false) (conformance := false)
  let H4 := make "test/c5-auth" (.map [(.text "a", .uint 4)])
  c5Hold p4 H4
  let g4 := sign K H4
  let wrongOp ← c5Keep p4 [gV ["system/signature"] [] ["drop"]] (c5KeepReq g4 (some kId))
  let pathOnly ← c5Keep p4 [gV ["system/tree"] ["/*/system/signature/*"] ["get", "put", "keep"]] (c5KeepReq g4 (some kId))
  let wrongOpB ← EntityCore.Store.hashAt p4.store (s10SlotOf K.peerId H4.hash)
  -- 0.8.3.32 (X-2): a remote caller's keep names P, its signer is the author, and it needs a
  -- system/tree:get of P as well as the keep grant. BEFORE (until 2026-11-09, X-2): K's
  -- signature, no resource, keepG alone -> 200 ("authorized by the operation alone").
  let P4 := localAbs p4 ("test/held/" ++ hex H4.hash)   -- where `c5Hold` bound H4
  let gY4 := sign clientSelf H4
  let yId : Value := clientSelf.peerEntity.data
  let keepP := [gV ["system/signature"] ["test/*"] ["keep"]]
  let keepGetP := keepP ++ [gV ["system/tree"] ["test/*"] ["get"]]
  let keepAlone ← c5Keep p4 keepP (c5KeepReq gY4 (some yId)) (resource := some (targetsV [P4]))
  let keepAloneB ← EntityCore.Store.hashAt p4.store (s10SlotOf clientSelf.peerId H4.hash)
  let okOp ← c5Keep p4 keepGetP (c5KeepReq gY4 (some yId)) (resource := some (targetsV [P4]))
  let unimpl ← c5Keep p4 [gV ["system/signature"] [] ["drop"]] (c5KeepReq g4 (some kId)) (op := "drop")
  rows := rows ++ [
    (s!"PCk4 a keep grant covering P, NO get of P, NO grant over any system/signature/ path -> 403 capability_denied (got {keepAlone.1} {keepAlone.2.1})",
      c5Is keepAlone 403 "capability_denied", true),
    ("PCk4 ... and nothing is stored at the author's pointer", keepAloneB.isNone, true),
    (s!"PCk4 keep + get of P, NO grant over any system/signature/ path -> 200, stored: true (got {okOp.1} {okOp.2.1})",
      okOp.1 == 200 && c5Stored okOp == some true, true),
    (s!"PCk4 control: a grant naming system/signature but not keep -> 403 capability_denied (got {wrongOp.1} {wrongOp.2.1})",
      c5Is wrongOp 403 "capability_denied", true),
    (s!"PCk4 control: a path grant over /*/system/signature/* (tree) -> 403 capability_denied (got {pathOnly.1} {pathOnly.2.1})",
      c5Is pathOnly 403 "capability_denied", true),
    ("PCk4 ... and neither stored anything", wrongOpB.isNone, true),
    (s!"PCk4 an operation the handler does not implement, granted -> 501 unsupported_operation (got {unimpl.1} {unimpl.2.1})",
      c5Is unimpl 501 "unsupported_operation", true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- C DRAFTs 6 and 7 (2026-10-26, `c67Cases`): *held* is visible retention, and §6.3's
-- tree:put removal (entity absent or null), refused here since v0.8.0.
--   PCh  bind T, unbind, keep → 404 target_not_held while T is still in the content store;
--        control: bound at a second path as well → 200. PLANT: `Store.held` reading the
--        content store.
--   TPr  tree:put with `entity` absent and null removes the binding (200 put-result
--        {removed: true}; the entity stays in the content store; a `deleted` tree event);
--        an unbound path → 404 not_found (A-K41-1, the reference's reading); CAS still
--        gates it. PLANT: the v0.8.0 `400 unexpected_params "put: missing entity"`.
-- ════════════════════════════════════════════════════════════════════════════════

def c67Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let K := selfOfByte 0x83
  -- ── PCh: held is visible retention ──────────────────────────────────────────────
  let p ← tCreate (openGrants := false) (conformance := false)
  let T := make "test/c6-held" (.map [(.text "h", .uint 1)])
  let gT := EntityCore.Identity.signEntity K T
  let a := localAbs p ("test/held-a/" ++ hex T.hash)
  let b := localAbs p ("test/held-b/" ++ hex T.hash)
  EntityCore.Store.bind p.store a T
  EntityCore.Store.unbind p.store a
  let stillThere ← EntityCore.Store.getByHash p.store T.hash
  -- the PEER'S OWN keep (held = bound anywhere or retained is that road's rule; a remote
  -- caller's is bound at P, `x2Cases`). BEFORE (until 2026-11-09, X-2): over the wire.
  let k1 ← c5KeepOwn p (c5KeepReq gT (some K.peerEntity.data))
  let k1p ← EntityCore.Store.hashAt p.store (s10SlotOf K.peerId T.hash)
  EntityCore.Store.bind p.store a T
  EntityCore.Store.bind p.store b T
  EntityCore.Store.unbind p.store a
  let k2 ← c5KeepOwn p (c5KeepReq gT (some K.peerEntity.data))
  rows := rows ++ [
    ("PCh antecedent: removing T's only binding leaves T in the content store", stillThere.isSome, true),
    (s!"PCh keep of a genuine signature over T after its only binding was deleted -> 404 target_not_held (got {k1.1} {k1.2.1})",
      c5Is k1 404 "target_not_held", true),
    ("PCh ... and nothing is stored at the pointer", k1p.isNone, true),
    (s!"PCh control: T still bound at a second path -> 200, stored: true (got {k2.1} {k2.2.1})",
      k2.1 == 200 && c5Stored k2 == some true, true) ]
  -- ── TPr: tree:put with entity absent / null removes the binding ─────────────────
  let q ← tCreate (openGrants := false) (conformance := false)
  let R := make "test/c6-remove" (.map [(.text "r", .uint 1)])
  let rel := "test/remove/" ++ hex R.hash
  let events ← IO.mkRef ([] : List String)
  EntityCore.Store.registerTreeConsumer q.store (fun ev =>
    if ev.path == localAbs q rel then events.modify (· ++ [ev.eventType]) else pure ())
  for (name, params) in [("absent", make "system/tree/put-request" (.map [])),
                         ("null", make "system/tree/put-request" (.map [(.text "entity", .null)]))] do
    EntityCore.Store.bind q.store (localAbs q rel) R
    events.set []
    let r ← r56Tree q "put" rel params
    let removed := r.2.2.any (fun e => e.typ == "system/tree/put-result"
      && (match field e "removed" with | some (.bool true) => true | _ => false))
    let gone := (← EntityCore.Store.hashAt q.store (localAbs q rel)).isNone
    let kept := (← EntityCore.Store.getByHash q.store R.hash).isSome
    let evs ← events.get
    let r2 ← r56Tree q "put" rel params
    let gone2 := (← EntityCore.Store.hashAt q.store (localAbs q rel)).isNone
    rows := rows ++ [
      (s!"TPr put with entity {name} at a bound path -> 200 system/tree/put-result {"{"}removed: true{"}"} (got {r.1} {r.2.1})",
        r.1 == 200 && removed, true),
      (s!"TPr ... (entity {name}) the binding is gone", gone, true),
      (s!"TPr ... (entity {name}) the entity remains in the content store", kept, true),
      (s!"TPr ... (entity {name}) one `deleted` tree event (got {evs})", evs == ["deleted"], true),
      (s!"TPr put with entity {name} at an unbound path -> 404 not_found (got {r2.1} {r2.2.1})",
        r2.1 == 404 && r2.2.1 == "not_found" && gone2, true) ]
  -- CAS still gates a removal: a wrong expected_hash -> 409, the binding stays.
  EntityCore.Store.bind q.store (localAbs q rel) R
  let wrong := (make "test/c6-remove" (.map [(.text "r", .uint 2)])).hash
  let rc ← r56Tree q "put" rel (make "system/tree/put-request" (.map [(.text "expected_hash", .bytes wrong)]))
  let stays ← s10BoundIs q (localAbs q rel) R
  rows := rows ++ [
    (s!"TPr removal with a mismatched expected_hash -> 409 hash_mismatch, the binding stays (got {rc.1} {rc.2.1})",
      rc.1 == 409 && rc.2.1 == "hash_mismatch" && stays, true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- D DRAFT 2 (post-0.8.3.30, core @ 16cf700, not yet folded; `d2Cases`).
-- Item 1 — §5.2 extract_peer is dispatch_path's first segment, and a refused uri is NO_PEER:
--   D2x  (i) entity://{local}/system/tree -> local; (ii) peer-relative system/tree -> local;
--        (iii) entity://{other}/x -> other; (iv) entity://X/system/tree, X not a peer_id ->
--        NO_PEER (and /system/tree, whose first segment is "system", likewise — §1.4: a
--        leading `/` is absolute, so it is NOT the peer-relative form);
--        (v) check_permission on (iv) with no `peers` scope -> DENY (control: local -> ALLOW);
--        (a) dispatch-outbound with target (iv) -> 400 invalid_path, nothing dispatched
--        (control: entity://{local}/system/validate/echo is dispatched -> the seam's 503).
--        PLANT D2-1: restore the old fallback (first segment if isPeerId, else local).
-- Item 2 — §6.3 put order: path check (403) -> expected_hash (409) -> binding test (404):
--   D2z  a caller that may NOT write P, zero expected_hash, write and removal, P bound and
--        unbound -> 403 all four, nothing changes.
--   D2g  same caller, P bound, the bound hash and another non-zero hash, write and removal
--        -> 403 all four, nothing changes.
--   D2u  that caller's plain removal, P bound and unbound -> 403.
--   D2p  a caller that MAY write P: removal with a non-zero expected_hash on unbound P -> 409,
--        not 404; control: removal of a bound P -> 200, then get -> 404.
--        PLANT D2-2: CAS before the path check. PLANT D2-3: binding test before CAS.
-- ════════════════════════════════════════════════════════════════════════════════

def d2PutReq (entity : Option Entity) (expected : Option ByteArray) : Entity :=
  make "system/tree/put-request" (.map
    ((match entity with | some e => [(.text "entity", toCbor e)] | none => [])
     ++ (match expected with | some h => [(.text "expected_hash", .bytes h)] | none => [])))

/-- dispatch-outbound through the real dispatch (its own grant re-minted with `peers` *),
aimed at `target` verbatim. A target that passes reaches the seam this unit has none of. -/
def d2Outbound (target : String) (op : String := "echo") : IO (Nat × String) := do
  let peer ← tCreate (openGrants := false) (conformance := true)
  let dout := "system/validate/dispatch-outbound"
  let g := match EntityCore.Peer.ownGrantsFor dout with
    | [.map kvs] => .map (kvs ++ [(.text "peers", scopeV ["*"] [])])
    | _ => .null
  let (tk, sg) := EntityCore.Peer.mintTokenAt peer 1 peer.identity.identityHash none none [g]
  EntityCore.Store.bind peer.store (grantPathFor peer.localPeer dout) tk
  EntityCore.Store.bind peer.store (sigPathOf peer tk.hash) sg
  let params := make "primitive/any" (.map
    [ (.text "target", .text target),
      (.text "operation", .text op), (.text "value", .map [(.text "x", .uint 1)]) ])
  rdSendParams peer EntityCore.Peer.openGrantsScope dout "dispatch" params

def d2Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  -- ── item 1 ──────────────────────────────────────────────────────────────────────
  let p ← tCreate (openGrants := false) (conformance := false)
  let lp := p.localPeer
  let otherPeer := zSelf.peerId
  let xp := "entity://notapeer/system/tree"
  let ep := EntityCore.Capability.extractPeer lp
  let np := EntityCore.Capability.noPeer
  let execAt (uri : String) : Entity := make "system/protocol/execute"
    (.map [(.text "operation", .text "get"), (.text "uri", .text uri)])
  let tok := tokenWith [gV ["system/tree"] ["*"] ["get"]]
  let perm (uri : String) : EntityCore.Capability.Verdict :=
    EntityCore.Capability.checkPermission lp lp (execAt uri) tok "system/tree"
  rows := rows ++ [
    ("D2x (i) extract_peer entity://{local}/system/tree -> local", ep ("entity://" ++ lp ++ "/system/tree") == lp, true),
    ("D2x (ii) extract_peer peer-relative system/tree -> local", ep "system/tree" == lp, true),
    ("D2x (iii) extract_peer entity://{other valid peer}/x -> that peer", ep ("entity://" ++ otherPeer ++ "/x") == otherPeer, true),
    (s!"D2x (iv) extract_peer entity://X/system/tree, X not a peer_id -> NO_PEER (got {ep xp})", ep xp == np, true),
    ("D2x (iv) ... and /system/tree (first segment \"system\" is not a peer_id) -> NO_PEER", ep "/system/tree" == np, true),
    ("D2x NO_PEER is not a peer-id", EntityCore.PeerId.isCanonicalPeerId np, false),
    ("D2x (v) check_permission on entity://X/system/tree, grant with no peers scope -> DENY",
      perm xp == .deny, true),
    ("D2x (v) control: the same grant on entity://{local}/system/tree -> ALLOW",
      perm ("entity://" ++ lp ++ "/system/tree") == .allow, true) ]
  -- The control's target must be one the handler's own grant covers (PD-2), or it is
  -- refused 403 before the seam: dispatch-outbound's grant names system/validate/echo, so
  -- the dispatched pair is the echo pair; the system/tree row is the brief's literal uri.
  let oBad ← d2Outbound xp "get"
  let oBadE ← d2Outbound "entity://notapeer/system/validate/echo"
  let oCtl ← d2Outbound ("entity://" ++ lp ++ "/system/validate/echo")
  rows := rows ++ [
    (s!"D2x (a) dispatch-outbound target entity://X/system/tree -> 400 invalid_path, nothing dispatched (got {oBad})",
      oBad == (400, "invalid_path"), true),
    (s!"D2x (a) dispatch-outbound target entity://X/system/validate/echo -> 400 invalid_path, nothing dispatched (got {oBadE})",
      oBadE == (400, "invalid_path"), true),
    (s!"D2x (a) control: target entity://(local)/system/validate/echo is dispatched -> the seam's 503 service_unavailable (got {oCtl})",
      oCtl == (503, "service_unavailable"), true) ]
  -- ── item 2 ──────────────────────────────────────────────────────────────────────
  let f ← newRA ["get", "put"] ["app/a/*"]
  let pb := "app/c/x"        -- bound (newRA binds it), not writable by the caller
  let pu := "app/c/z"        -- unbound, not writable
  let bound ← EntityCore.Store.hashAt f.peer.store (localAbs f.peer pb)
  let bh := bound.getD ByteArray.empty
  let zero := ByteArray.mk (List.replicate 33 (0 : UInt8)).toArray
  let guess := (make "primitive/any" (.map [(.text "v", .text "guess")])).hash
  let w := make "primitive/any" (.map [(.text "w", .uint 1)])
  let still (path : String) (want : Option ByteArray) : IO Bool := do
    let h ← EntityCore.Store.hashAt f.peer.store (localAbs f.peer path)
    pure (match h, want with | some a, some b => baEq a b | none, none => true | _, _ => false)
  rows := rows ++ [("D2z antecedent: P is bound", bound.isSome, true)]
  let cases : List (String × String × Option Entity × Option ByteArray) := [
      ("D2z zero expected_hash, WRITE, P bound", pb, some w, some zero),
      ("D2z zero expected_hash, REMOVAL, P bound", pb, none, some zero),
      ("D2z zero expected_hash, WRITE, P unbound", pu, some w, some zero),
      ("D2z zero expected_hash, REMOVAL, P unbound", pu, none, some zero),
      ("D2g the bound hash, WRITE, P bound", pb, some w, some bh),
      ("D2g the bound hash, REMOVAL, P bound", pb, none, some bh),
      ("D2g another non-zero hash, WRITE, P bound", pb, some w, some guess),
      ("D2g another non-zero hash, REMOVAL, P bound", pb, none, some guess),
      ("D2u plain REMOVAL, P bound", pb, none, none),
      ("D2u plain REMOVAL, P unbound", pu, none, none) ]
  let pbEnt ← EntityCore.Store.getByHash f.peer.store bh
  for (name, path, ent, exp) in cases do
    -- each row starts from the same state (P bound as newRA bound it; P' unbound), so a
    -- planted defect reddens the rows it is about and does not cascade into the next one
    if let some e := pbEnt then EntityCore.Store.bind f.peer.store (localAbs f.peer pb) e
    if (← EntityCore.Store.hashAt f.peer.store (localAbs f.peer pu)).isSome then
      EntityCore.Store.unbind f.peer.store (localAbs f.peer pu)
    let o ← f.run "put" (targetsV [path]) (some (d2PutReq ent exp))
    let unchanged ← still path (if path == pb then bound else none)
    rows := rows ++ [(s!"{name}, caller may not write P -> 403 capability_denied, nothing changes (got {outcomeAnswer o})",
      outcomeAnswer o == (403, "capability_denied") && unchanged, true)]
  -- precondition before the binding test, by a caller that MAY write P
  let pw := "app/a/zz"
  let oP ← f.run "put" (targetsV [pw]) (some (d2PutReq none (some guess)))
  let pwEmpty ← still pw none
  -- control: removal of a bound writable P -> 200, then get -> 404
  let oR ← f.run "put" (targetsV ["app/a/x"]) (some (d2PutReq none none))
  let oG ← f.get "app/a/x"
  rows := rows ++ [
    (s!"D2p removal, non-zero expected_hash, unbound writable P -> 409 hash_mismatch, not 404 (got {outcomeAnswer oP})",
      outcomeAnswer oP == (409, "hash_mismatch"), true),
    ("D2p ... and nothing is bound there", pwEmpty, true),
    (s!"D2p control: removal of a bound writable P -> 200 (got {oR.status})", oR.status == 200, true),
    (s!"D2p control: then get -> 404 not_found (got {outcomeAnswer oG})", outcomeAnswer oG == (404, "not_found"), true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- K-C-15 — post-0.8.3.30 C DRAFT 10 item 3c, D DRAFT 3 item 2, and §6.2's register pattern
-- (core entity-core-protocol @ eed0a1d, not yet folded; `kc15Cases`).
--
-- C DRAFT 10 item 3c: "A retention ends when the authority it serves is no longer bound
-- [MUST] … the operation that ends it (unregister, a policy entry's removal), a plain removal
-- of the binding, or a write that replaces it (a register at the same pattern, a configure at
-- the same key …). The release follows the write that ends the binding … It is decided per
-- target: a target that an authority still bound relies on stays held." Here the authority is
-- the grant `register` binds and the entry `configure` binds; each stored link is retained
-- against it (`Store.retain`'s owner). The chain is newS7's local → X → Y → Z, presented by Z
-- as l2, so l1 is the delegated link L that nothing else holds; `direct` is a root from the
-- local peer straight to Z, a chain without L.
--   KR  register: unregister ends it; a re-register at the same pattern under `direct` ends
--       it; control — a re-register under l2 with a different requested_scope (a new grant,
--       so a new owner) keeps it; and L's signature is kept at X's pointer (keep after bind).
--   KC  configure: the entry's removal (CAP-3, a plain unbind) ends it; a configure at the
--       same key under `direct` ends it; control — the same key under l2 with different
--       grants (a new entry, a new owner) keeps it.
-- D DRAFT 3 item 2: put checks the path, then (for a write) admission, then the expected_hash
-- precondition, then (for a removal) the binding test. At the handler seam (`RaFix.run`):
--   KP  a writable P, a tampered entity (content_hash ≠ its content) and a stale expected_hash
--       → 400 hash_mismatch, nothing changes; control: a well-formed entity → 409.
--   KQ  an unwritable P, a tampered entity → 403; control: writable P → 400 hash_mismatch.
-- §6.2: register/unregister read the pattern from effective_targets(resource, local)[0],
-- canonicalized:
--   KN  system/handler/x, /{local}/system/handler/x and entity://{local}/system/handler/x each
--       install (and unregister) their pattern; a target in another peer's namespace installs
--       nothing (on the wire, and at the handler seam → 400 invalid_resource).
--
-- PLANTS (scratch copy; each must redden the named rows and nothing else):
--   P1 Store.held ignores whether an owner is bound (any owner → held) → KR/KC "ends it" rows
--   P2 Store.retain prunes the owner it is recording                    → KR/KC "held after
--                                                                          register/configure"
--   P3 treePut admits after the precondition (the old order)            → KP
--   P4 treePut admits before the path check                             → KQ
--   P5 registerPattern back to the raw `system/handler/` prefix test    → KN
-- MEASURED 2026-11-03 (scratch copies, shared vectors copied beside them; the unplanted copy
-- 2202 · 0 fail): P1 → 4 (KR/KC unregister, removal, both replacements-without-L) · P2 → 5
-- (KR/KC held after the write, both controls, and L's signature kept — keep refuses a link
-- that is not held) · P3 → 1 (KP) · P4 → 1 (KQ) · P5 → 4 (KN absolute and entity://, register
-- and unregister). Nothing outside kc15Cases reddened.
-- ════════════════════════════════════════════════════════════════════════════════

/-- Z presents `cap` (with the s7 bundle and `extra`) for `op` at the local `rel`. -/
def kc15Send (c : S7Chain) (cap : ByteArray) (rel op : String) (params : Entity)
    (resource : Option Value) (extra : List Entity := []) : IO (Nat × String) :=
  r4Run c.peer zSelf (tExec "kc15" (localAbs c.peer rel) op params zSelf.identityHash (some cap) resource)
    (c.inc ++ r4Pairs extra)

def kc15Register (c : S7Chain) (cap : ByteArray) (target : String) (scope : Option (List Value) := none)
    (extra : List Entity := []) : IO (Nat × String) :=
  kc15Send c cap "system/handler" "register" (m11RegReq "kc15" scope) (some (targetsV [target])) extra

def kc15Unregister (c : S7Chain) (cap : ByteArray) (target : String) (extra : List Entity := []) :
    IO (Nat × String) :=
  kc15Send c cap "system/handler" "unregister" EntityCore.Wire.emptyParams (some (targetsV [target])) extra

def kc15Configure (c : S7Chain) (cap : ByteArray) (pp : String) (grants : List Value)
    (extra : List Entity := []) : IO (Nat × String) :=
  kc15Send c cap "system/capability" "configure" (m11Entry pp grants) none extra

/-- A fresh newS7 chain, and `direct`: a root from the local peer to Z (with its signature),
whose chain does not contain l1. -/
def kc15Chains : IO (S7Chain × Entity × List Entity) := do
  let c ← newS7
  let me := c.peer.identity
  let direct := s7Token c.peer.localPeer me.identityHash zSelf.identityHash none
  pure (c, direct, [direct, EntityCore.Identity.signEntity me direct])

def kc15Held (c : S7Chain) : IO Bool := EntityCore.Store.held c.peer.store c.l1.hash

/-- A put-request whose entity does not hash to its content_hash. -/
def kc15Tampered (expected : Option ByteArray) : Entity :=
  let other := (make "primitive/any" (.map [(.text "v", .text "other")])).hash
  make "system/tree/put-request" (.map
    ([(.text "entity", .map [(.text "type", .text "primitive/any"),
                             (.text "data", .map [(.text "w", .uint 1)]),
                             (.text "content_hash", .bytes other)])]
     ++ (match expected with | some h => [(.text "expected_hash", .bytes h)] | none => [])))

/-- KR + KC (split from `kc15Cases`: a long do-block hits Lean's recursion limit). -/
def kc15Retention : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let pat := "system/handler/app/kc15"
  -- ── KR: register ────────────────────────────────────────────────────────────────
  let (c, _, _) ← kc15Chains
  let r1 ← kc15Register c c.l2.hash pat
  let h1 ← kc15Held c
  let lSig ← EntityCore.Store.hashAt c.peer.store (s10SlotOf xSelf.peerId c.l1.hash)
  let u1 ← kc15Unregister c c.l2.hash pat
  let h1u ← kc15Held c
  let (c, direct, dx) ← kc15Chains
  let r2 ← kc15Register c c.l2.hash pat
  let r2b ← kc15Register c direct.hash pat none dx
  let h2 ← kc15Held c
  let (c, _, _) ← kc15Chains
  let r3 ← kc15Register c c.l2.hash pat
  let r3b ← kc15Register c c.l2.hash pat (some [gV ["system/tree"] [localAbs c.peer "app/*"] ["get"]])
  let h3 ← kc15Held c
  rows := rows ++ [
    (s!"KR register under a chain containing L -> 200 (got {r1})", r4Is r1 200 "", true),
    ("KR ... L is held after register", h1, true),
    ("KR ... and L's signature is kept at X's pointer (keep runs after the grant is bound)", lSig.isSome, true),
    (s!"KR unregister -> 200 (got {u1})", r4Is u1 200 "", true),
    ("KR ... unregister ends it: L is not held", h1u, false),
    (s!"KR re-register at the same pattern under a chain without L -> 200 (got {r2} {r2b})",
      r4Is r2 200 "" && r4Is r2b 200 "", true),
    ("KR ... a replacement without L ends it", h2, false),
    (s!"KR control: re-register at the same pattern under the same chain, a new grant -> 200 (got {r3} {r3b})",
      r4Is r3 200 "" && r4Is r3b 200 "", true),
    ("KR control: ... a replacement whose chain contains L keeps it held", h3, true) ]
  -- ── KC: configure ───────────────────────────────────────────────────────────────
  let k := selfOfByte 0xE7
  let (c, _, _) ← kc15Chains
  let c1 ← kc15Configure c c.l2.hash k.peerId []
  let hc1 ← kc15Held c
  EntityCore.Store.unbind c.peer.store (localAbs c.peer ("system/capability/policy/" ++ k.peerId))
  let hc1u ← kc15Held c
  let (c, direct, dx) ← kc15Chains
  let c2 ← kc15Configure c c.l2.hash k.peerId []
  let c2b ← kc15Configure c direct.hash k.peerId [] dx
  let hc2 ← kc15Held c
  let (c, _, _) ← kc15Chains
  let c3 ← kc15Configure c c.l2.hash k.peerId []
  let c3b ← kc15Configure c c.l2.hash k.peerId [gV ["system/tree"] [localAbs c.peer "app/*"] ["get"]]
  let hc3 ← kc15Held c
  rows := rows ++ [
    (s!"KC configure under a chain containing L -> 200 (got {c1})", r4Is c1 200 "", true),
    ("KC ... L is held after configure", hc1, true),
    ("KC ... the entry's removal ends it: L is not held", hc1u, false),
    (s!"KC configure at the same key under a chain without L -> 200 (got {c2} {c2b})",
      r4Is c2 200 "" && r4Is c2b 200 "", true),
    ("KC ... a replacement without L ends it", hc2, false),
    (s!"KC control: configure at the same key under the same chain, different grants -> 200 (got {c3} {c3b})",
      r4Is c3 200 "" && r4Is c3b 200 "", true),
    ("KC control: ... a replacement whose chain contains L keeps it held", hc3, true) ]
  pure rows

def kc15Cases : IO (List (String × Bool × Bool)) := do
  let mut rows ← kc15Retention
  -- ── KP / KQ: put order ──────────────────────────────────────────────────────────
  let f ← newRA ["get", "put"] ["app/a/*"]
  let stale := (make "primitive/any" (.map [(.text "v", .text "stale")])).hash
  let before ← EntityCore.Store.hashAt f.peer.store (localAbs f.peer "app/a/x")
  let kp ← f.run "put" (targetsV ["app/a/x"]) (some (kc15Tampered (some stale)))
  let after ← EntityCore.Store.hashAt f.peer.store (localAbs f.peer "app/a/x")
  let w := make "primitive/any" (.map [(.text "w", .uint 1)])
  let kpc ← f.run "put" (targetsV ["app/a/x"]) (some (d2PutReq (some w) (some stale)))
  let kq ← f.run "put" (targetsV ["app/c/x"]) (some (kc15Tampered none))
  let kqc ← f.run "put" (targetsV ["app/a/x"]) (some (kc15Tampered none))
  rows := rows ++ [
    (s!"KP writable P, tampered entity, stale expected_hash -> 400 hash_mismatch, not 409 (got {outcomeAnswer kp})",
      outcomeAnswer kp == (400, "hash_mismatch"), true),
    ("KP ... and the binding is unchanged",
      (match before, after with | some a, some b => baEq a b | _, _ => false), true),
    (s!"KP control: a well-formed entity, the same stale expected_hash -> 409 hash_mismatch (got {outcomeAnswer kpc})",
      outcomeAnswer kpc == (409, "hash_mismatch"), true),
    (s!"KQ unwritable P, tampered entity -> 403 capability_denied at the handler (got {outcomeAnswer kq})",
      outcomeAnswer kq == (403, "capability_denied"), true),
    (s!"KQ control: writable P, tampered entity -> 400 hash_mismatch (got {outcomeAnswer kqc})",
      outcomeAnswer kqc == (400, "hash_mismatch"), true) ]
  -- ── KN: the register pattern is the effective target, canonicalized ──────────────
  let (c, _, _) ← kc15Chains
  let lp := c.peer.localPeer
  let spellings := [("relative", "system/handler/app/kc15a", "app/kc15a"),
                    ("absolute", "/" ++ lp ++ "/system/handler/app/kc15b", "app/kc15b"),
                    ("entity://", "entity://" ++ lp ++ "/system/handler/app/kc15c", "app/kc15c")]
  for (name, target, rel) in spellings do
    let r ← kc15Register c c.l2.hash target
    let installed ← m11Bound c.peer rel
    let granted ← m11Bound c.peer ("system/capability/grants/" ++ rel)
    let u ← kc15Unregister c c.l2.hash target
    let gone ← m11Bound c.peer rel
    rows := rows ++ [
      (s!"KN register at the {name} spelling of a local path -> 200, the handler and its grant at {rel} (got {r})",
        r4Is r 200 "" && installed && granted, true),
      (s!"KN ... unregister at the same spelling -> 200, unbound (got {u})", r4Is u 200 "" && !gone, true) ]
  let other := selfOfByte 0xE8
  let foreign := "/" ++ other.peerId ++ "/system/handler/app/kc15d"
  let rf ← kc15Register c c.l2.hash foreign
  let wireNone := !(← m11Bound c.peer "app/kc15d")
  let seam ← EntityCore.Peer.handlersHandler c.peer
    (tExec "kc15" (localAbs c.peer "system/handler") "register" (m11RegReq "kc15" none)
      c.peer.identity.identityHash none (some (targetsV [foreign])))
  let seamNone := !(← m11Bound c.peer "app/kc15d")
  rows := rows ++ [
    (s!"KN a target in another peer's namespace installs nothing (got {rf})", rf.1 != 200 && wireNone, true),
    (s!"KN ... at the handler seam -> 400 invalid_resource (got {outcomeAnswer seam})",
      outcomeAnswer seam == (400, "invalid_resource") && seamNone, true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- X-2 (core 0.8.3.32, 2026-11-09, `x2Cases`): a REMOTE caller's `system/signature:keep`
-- (§6.2 *"The peer's own `keep` and a remote caller's differ [MUST]"*), through `dispatch`
-- in-process (an established connection, no socket), rung by rung, each refusal beside the
-- control that differs from it in that rung, the author's pointer unwritten after each:
--   X2-0 dispatch's scope check first · X2-1 not a keep-request → invalid_params · X2-2
--   exactly one concrete P (path_required / ambiguous_resource / malformed_resource) · X2-3
--   signer = author, P not under system/signature → invalid_params · X2-4 identity · bytes →
--   signature_unverified · X2-5 get P (the presented capability in its GRANTER's frame, and
--   the tree's serve bound) → 403 capability_denied · X2-6 held = bound AT P — not elsewhere,
--   not retained, not carried in `included` → 404 target_not_held · X2-7 the control → 200 at
--   the author's pointer · X2-F get P read in a foreign granter's frame.
-- The peer's own keep (any signer, held = bound anywhere or retained) is `c5KeepOwn`'s rows.
-- PLANTED red 2026-11-09, one at a time in a scratch copy, each built: no get-P check → 10
-- (X2-5 ×4, X2-F, PCk4 keep-alone ×2, and the pointer rows after them) · no signer = author →
-- 2 (X2-3 another signer) · no system/signature refusal → 1 (X2-3, answered 404) · held =
-- `Store.held` → 5 (X2-6 elsewhere / another entity / retained). Nothing outside these reddened.
-- ════════════════════════════════════════════════════════════════════════════════

def x2Cases : IO (List (String × Bool × Bool)) := do
  let sign := EntityCore.Identity.signEntity
  let p ← tCreate (openGrants := false) (conformance := false)
  let L := p.localPeer
  let Y := clientSelf                       -- `c5Keep`'s author
  let S := selfOfByte 0x84                  -- another signer
  let X := selfOfByte 0x85                  -- a foreign granter (X2-F)
  let T := make "test/x2-keep" (.map [(.text "t", .uint 1)])
  let P := localAbs p ("test/x2/" ++ hex T.hash)
  EntityCore.Store.bind p.store P T
  let sigY := sign Y T
  let yId : Value := Y.peerEntity.data
  let ptrY := s10SlotOf Y.peerId T.hash
  let req := c5KeepReq sigY (some yId)
  let both := [gV ["system/signature"] ["*"] ["keep"], gV ["system/tree"] ["test/*"] ["get"]]
  let at_ (ts : List String) : Option Value := some (targetsV ts)
  let unwritten : IO Bool := do pure (← EntityCore.Store.hashAt p.store ptrY).isNone
  -- X2-0 / X2-1 / X2-2
  let r0 ← c5Keep p [gV ["system/tree"] ["test/*"] ["get"]] (c5KeepReq sigY none)
  let r1 ← c5Keep p both (c5KeepReq sigY none)
  let r2a ← c5Keep p both req
  let r2b ← c5Keep p both req (resource := at_ [P, localAbs p "test/x2/other"])
  let r2c ← c5Keep p both req (resource := at_ ["test/x2/*"])
  let r2d ← c5Keep p both req (resource := at_ ["test/x2/"])
  let r2e ← c5Keep p both req (resource := some (targetsExclV [P] [P]))
  let w2 ← unwritten
  -- X2-3
  let r3a ← c5Keep p both (c5KeepReq (sign S T) (some S.peerEntity.data)) (resource := at_ [P])
  let r3aB ← EntityCore.Store.hashAt p.store (s10SlotOf S.peerId T.hash)
  let sigPath := localAbs p ("system/signature/" ++ hex T.hash)
  let bothSig := both ++ [gV ["system/tree"] ["system/signature/*"] ["get"]]
  let r3b ← c5Keep p bothSig req (resource := at_ [sigPath])
  let w3 ← unwritten
  -- X2-4 (key_type cannot fail once signer = author: the handshake verified that key)
  let r4a ← c5Keep p both (c5KeepReq sigY (some S.peerEntity.data)) (resource := at_ [P])
  let r4b ← c5Keep p both (c5KeepReq (pcWith sigY "signature" (some (.bytes s10Zero))) (some yId)) (resource := at_ [P])
  let w4 ← unwritten
  -- X2-5: get P before held
  let outside := localAbs p ("other/x2/" ++ hex T.hash)
  let r5a ← c5Keep p both req (resource := at_ [outside])
  EntityCore.Store.bind p.store outside T
  let r5b ← c5Keep p both req (resource := at_ [outside])
  EntityCore.Store.unbind p.store outside
  let r5c ← c5Keep p [gV ["system/signature"] ["*"] ["keep"]] req (resource := at_ [P])
  let w5 ← unwritten
  -- X2-6: held = bound at P
  let empty := localAbs p "test/x2/empty"
  let r6a ← c5Keep p both req (resource := at_ [empty])
  let T3 := make "test/x2-keep" (.map [(.text "t", .uint 3)])   -- never stored
  let r6b ← c5Keep p both (c5KeepReq (sign Y T3) (some yId)) [T3, Y.peerEntity] (resource := at_ [empty])
  let r6bS ← EntityCore.Store.getByHash p.store T3.hash
  let second := localAbs p "test/x2/second"
  EntityCore.Store.bind p.store second (make "test/x2-keep" (.map [(.text "t", .uint 2)]))
  let r6c ← c5Keep p both req (resource := at_ [second])
  let T4 := make "test/x2-keep" (.map [(.text "t", .uint 4)])
  let owner := make "test/x2-owner" (.map [(.text "o", .uint 1)])
  EntityCore.Store.putEntity p.store T4
  EntityCore.Store.bind p.store (localAbs p "test/x2/owner") owner
  EntityCore.Store.retain p.store T4.hash owner.hash
  let t4Held ← EntityCore.Store.held p.store T4.hash
  let r6d ← c5Keep p both (c5KeepReq (sign Y T4) (some yId)) (resource := at_ [empty])
  let r6dB ← EntityCore.Store.hashAt p.store (s10SlotOf Y.peerId T4.hash)
  let w6 ← unwritten
  -- X2-7: the control every refusal above differs from in one rung
  let r7 ← c5Keep p both req (resource := at_ [P])
  let r7v ← EntityCore.Peer.signatureFoundAt p Y.peerEntity T.hash
  let r7b ← c5Keep p both req (resource := at_ [P])
  -- X2-F: get P's resources read in the presented capability's GRANTER's frame
  let now := (← EntityCore.Net.nowMs ()).toNat
  let R := r56Tok p.identity.identityHash X.identityHash [gV ["*"] ["/*/*"] ["*"]] [("created_at", u now)]
  let leaf (getRes : String) : Entity := r56Tok X.identityHash Y.identityHash
    [gV ["system/signature"] ["/" ++ L ++ "/*"] ["keep"], gV ["system/tree"] [getRes] ["get"]]
    [("created_at", u now)] (parent := some R.hash)
  let viaX (lf : Entity) : IO (Nat × String × Option Entity) := do
    let exec := tExec "x2f" (localAbs p "system/signature") "keep" req Y.identityHash (some lf.hash) (at_ [P])
    r56Run p Y exec (r4Pairs [R, sign p.identity R, lf, sign X lf, X.peerEntity, p.identity.peerEntity])
  let rF ← viaX (leaf "test/*")
  let rFc ← viaX (leaf ("/" ++ L ++ "/test/*"))
  pure [
    (s!"X2-0 no keep grant, a malformed request, no resource -> 403 (dispatch's scope check first) (got {r0.1} {r0.2.1})",
      r0.1 == 403, true),
    (s!"X2-1 identity absent, no resource -> 400 invalid_params (before the resource ladder) (got {r1.1} {r1.2.1})",
      c5Is r1 400 "invalid_params", true),
    (s!"X2-2 no resource -> 400 path_required (got {r2a.1} {r2a.2.1})", c5Is r2a 400 "path_required", true),
    (s!"X2-2 two targets -> 400 ambiguous_resource (got {r2b.1} {r2b.2.1})", c5Is r2b 400 "ambiguous_resource", true),
    (s!"X2-2 a pattern target -> 400 malformed_resource (got {r2c.1} {r2c.2.1})", c5Is r2c 400 "malformed_resource", true),
    (s!"X2-2 a trailing-/ listing target -> 400 malformed_resource (got {r2d.1} {r2d.2.1})", c5Is r2d 400 "malformed_resource", true),
    (s!"X2-2 P excluded by the caller's own exclude -> 400 path_required (got {r2e.1} {r2e.2.1})", c5Is r2e 400 "path_required", true),
    ("X2-2 ... and the author's pointer is unwritten", w2, true),
    (s!"X2-3 a genuine signature by ANOTHER signer, at P -> 400 invalid_params (got {r3a.1} {r3a.2.1})",
      c5Is r3a 400 "invalid_params", true),
    ("X2-3 ... and nothing is stored at that signer's pointer", r3aB.isNone, true),
    (s!"X2-3 P under /LOCAL/system/signature/, get of it granted -> 400 invalid_params (got {r3b.1} {r3b.2.1})",
      c5Is r3b 400 "invalid_params", true),
    ("X2-3 ... and the author's pointer is unwritten", w3, true),
    (s!"X2-4 an identity that is not the one the author's signature names -> 400 signature_unverified (got {r4a.1} {r4a.2.1})",
      c5Is r4a 400 "signature_unverified", true),
    (s!"X2-4 bytes that do not verify -> 400 signature_unverified (got {r4b.1} {r4b.2.1})",
      c5Is r4b 400 "signature_unverified", true),
    ("X2-4 ... and the author's pointer is unwritten", w4, true),
    (s!"X2-5 P outside the caller's get, nothing bound there -> 403 capability_denied (got {r5a.1} {r5a.2.1})",
      c5Is r5a 403 "capability_denied", true),
    (s!"X2-5 P outside the caller's get, T bound there -> 403 capability_denied (the same answer) (got {r5b.1} {r5b.2.1})",
      c5Is r5b 403 "capability_denied", true),
    (s!"X2-5 the keep grant alone, T bound at P -> 403 capability_denied (got {r5c.1} {r5c.2.1})",
      c5Is r5c 403 "capability_denied", true),
    ("X2-5 ... and the author's pointer is unwritten", w5, true),
    (s!"X2-6 nothing bound at P (T bound elsewhere) -> 404 target_not_held (got {r6a.1} {r6a.2.1})",
      c5Is r6a 404 "target_not_held", true),
    (s!"X2-6 the target carried only in the request's included -> 404 target_not_held (got {r6b.1} {r6b.2.1})",
      c5Is r6b 404 "target_not_held", true),
    ("X2-6 ... and the carried target is not stored", r6bS.isNone, true),
    (s!"X2-6 another entity bound at P, T bound elsewhere -> 404 target_not_held (got {r6c.1} {r6c.2.1})",
      c5Is r6c 404 "target_not_held", true),
    ("X2-6 antecedent: T4 is HELD for the peer's own keep (retained, its owner bound)", t4Held, true),
    (s!"X2-6 ... a remote caller's keep of T4 at P (T4 retained, not bound at P) -> 404 target_not_held (got {r6d.1} {r6d.2.1})",
      c5Is r6d 404 "target_not_held" && r6dB.isNone, true),
    ("X2-6 ... and the author's pointer is unwritten", w6, true),
    (s!"X2-7 control: the author's signature over T, bound at P, keep + get P -> 200, stored: true (got {r7.1} {r7.2.1})",
      r7.1 == 200 && c5Stored r7 == some true, true),
    ("X2-7 ... at the AUTHOR's pointer, where the §3.5 recipe finds it", c5Path r7 == some ptrY && r7v, true),
    (s!"X2-7 ... the same keep again -> 200, stored: false (got {r7b.1})", r7b.1 == 200 && c5Stored r7b == some false, true),
    (s!"X2-F get granted as X's relative test/* (X's namespace, not ours) -> 403 capability_denied (got {rF.1} {rF.2.1})",
      c5Is rF 403 "capability_denied", true),
    (s!"X2-F control: get granted as /LOCAL/test/* by X -> 200 (got {rFc.1} {rFc.2.1})", rFc.1 == 200, true) ]

-- ════════════════════════════════════════════════════════════════════════════════
-- X-12 (core 0.8.3.32 §5.5a surface 4, 2026-11-09, `x12Cases`): a mint at a caller's request
-- reads what is minted in THIS peer's frame and the presented capability in ITS granter's —
-- canon(new, P) ⊆ canon(presented, granter(presented)), resources only. Through `dispatch`
-- in-process (an established connection, no socket); `delegate` is same-peer-only here (501
-- to any other author), so its rows call `capabilityHandler` directly:
--   R : P → X  grants [data(rRes), mint]     (root, signed by P)
--   L : X → C  grants [data(lRes), mint]     (parent R, signed by X)
-- L's relative `data/*` is X's `/{X}/data/*`: an ask of `data/*` is `/{P}/data/*`, outside L.
-- BEFORE (until 2026-11-09, X-12): `withinCaller` read both sides locally (A, A′, B″ and the
-- configure/register refusals answered 200; B, B′ answered 403), and delegate read its parent
-- link locally (D-1, D-4 answered 200; D-2, D-3 403).
-- PLANTED red 2026-11-09 (scratch copy, each built): the presented side read locally
-- (local-both) → 21 (A, A′, B, B′, B″, every configure/register row, D-1..D-4) · the ask read
-- in the caller's frame (caller-both) → 13 (A, B″, C, the four refusals ×2 postures, D-1, D-4)
-- · delegate's parent read locally → 5 (D-1..D-5). No row outside x12Cases reddened.
-- ════════════════════════════════════════════════════════════════════════════════

def x12Data (res : List String) : Value := gV ["*"] res ["*"]

def x12Mint (P : String) : Value :=
  gV ["system/capability", "system/handler", "system/tree"] ["/" ++ P ++ "/system/*"]
    ["request", "configure", "register", "delegate"]

/-- L (X → C, `lRes`, parent R : P → X, `rRes`) and what a request presenting it carries. -/
def x12Chain (p : EntityCore.Peer.Peer) (X C : EntityCore.Identity.Self) (rRes lRes : List String)
    (now : Nat) : Entity × List Entity :=
  let R := r56Tok p.identity.identityHash X.identityHash [x12Data rRes, x12Mint p.localPeer] [("created_at", u now)]
  let Lk := r56Tok X.identityHash C.identityHash [x12Data lRes, x12Mint p.localPeer] [("created_at", u now)]
    (parent := some R.hash)
  (Lk, [Lk, R, EntityCore.Identity.signEntity p.identity R, EntityCore.Identity.signEntity X Lk,
        X.peerEntity, p.identity.peerEntity])

def x12Send (p : EntityCore.Peer.Peer) (C : EntityCore.Identity.Self) (cap : Entity) (inc : List Entity)
    (rel op : String) (params : Entity) (res : Option Value := none) : IO (Nat × String) := do
  let exec := tExec "x12" (localAbs p rel) op params C.identityHash (some cap.hash) res
  pure (m11Ans (← r56Run p C exec (r4Pairs inc)))

def x12Ask (ask : String) : Entity :=
  make "system/capability/request" (.map [(.text "grants", .array [x12Data [ask]])])

def x12Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let now := (← EntityCore.Net.nowMs ()).toNat
  let X := selfOfByte 0x86
  let C := selfOfByte 0x87
  -- ── request, under open grants (no policy ceiling masks the frame) ─────────────────
  let p ← tCreate (openGrants := true) (conformance := false)
  let P := p.localPeer
  let xd := "/" ++ X.peerId ++ "/data/"
  let (Lk, ch) := x12Chain p X C [xd ++ "*"] ["data/*"] now
  let req (cap : Entity) (inc : List Entity) (ask : String) := x12Send p C cap inc "system/capability" "request" (x12Ask ask)
  let a ← req Lk ch "data/*"
  let a' ← req Lk ch ("/" ++ P ++ "/data/*")
  let b ← req Lk ch (xd ++ "sub/*")
  let b' ← req Lk ch (xd ++ "*")
  let b'' ← req Lk ch "data/sub/*"
  let (LC, chC) := x12Chain p X C [xd ++ "*", "/" ++ P ++ "/data/*"] ["/" ++ P ++ "/data/*"] now
  let c ← req LC chC "data/*"
  let RD := r56Tok p.identity.identityHash C.identityHash [x12Data ["data/*"], x12Mint P] [("created_at", u now)]
  let d ← req RD [RD, EntityCore.Identity.signEntity p.identity RD, p.identity.peerEntity] "data/*"
  -- the handler, in-process, with X's identity NOT in the view: no fallback to the local frame
  let unres ← EntityCore.Peer.capabilityHandler p
    (tExec "x12u" "system/capability" "request" (x12Ask "data/sub/*") C.identityHash (some Lk.hash))
    (some Lk) (r4Pairs (ch.filter (fun e => !baEq e.hash X.peerEntity.hash)))
  rows := rows ++ [
    (s!"X12 request A  ask data/* (= /P/data/*, outside L's /X/data/*) -> 403 scope_exceeds_authority (got {a})",
      r4Is a 403 "scope_exceeds_authority", true),
    (s!"X12 request A' ask /P/data/* (absolute, outside L) -> 403 scope_exceeds_authority (got {a'})",
      r4Is a' 403 "scope_exceeds_authority", true),
    (s!"X12 request B  ask /X/data/sub/* (inside L) -> 200 (got {b})", b.1 == 200, true),
    (s!"X12 request B' ask /X/data/* (equal to L) -> 200 (got {b'})", b'.1 == 200, true),
    (s!"X12 request B'' ask data/sub/* (= /P/data/sub/*) -> 403 scope_exceeds_authority (got {b''})",
      r4Is b'' 403 "scope_exceeds_authority", true),
    (s!"X12 request C  L names /P/data/* (R covers it), ask data/* -> 200 (got {c})", c.1 == 200, true),
    (s!"X12 request D  a root P -> C data/*, ask data/* -> 200 (the same-peer control) (got {d})", d.1 == 200, true),
    (s!"X12 request: L's granter unresolvable in the view, ask data/sub/* -> 403 scope_exceeds_authority, no local fallback (got {outcomeAnswer unres})",
      outcomeAnswer unres == (403, "scope_exceeds_authority"), true) ]
  -- ── configure and register, in both postures ──────────────────────────────────────
  for (posture, open_, sd) in [("open grants", true, (0x88 : UInt8)), ("discovery floor", false, (0x8C : UInt8))] do
    let q ← tCreate (openGrants := open_) (conformance := false)
    let qxd := "/" ++ X.peerId ++ "/data/*"
    let (Lq, chq) := x12Chain q X C [qxd] ["data/*"] now
    let conf (b : UInt8) (res : String) : IO ((Nat × String) × Bool) := do
      let pp := (selfOfByte b).peerId
      let r ← x12Send q C Lq chq "system/capability" "configure" (m11Entry pp [x12Data [res]])
      pure (r, (← r14Entry q pp).isSome)
    let (c1, c1b) ← conf sd "data/*"
    let (c2, c2b) ← conf (sd + 1) qxd
    let reg (pat res : String) : IO ((Nat × String) × Bool) := do
      let r ← x12Send q C Lq chq "system/handler" "register" (m11RegReq pat (some [x12Data [res]]))
        (some (targetsV ["system/handler/" ++ pat]))
      pure (r, (← r14Grant q pat).isSome)
    let (g1, g1b) ← reg "app/x12-refused" "data/*"
    let (g2, g2b) ← reg "app/x12-admitted" qxd
    rows := rows ++ [
      (s!"X12 configure ({posture}): grants data/* (= /P/data/*) under L -> 403 scope_exceeds_authority (got {c1})",
        r4Is c1 403 "scope_exceeds_authority", true),
      (s!"X12 configure ({posture}): ... and no entry is written", c1b, false),
      (s!"X12 configure ({posture}) control: grants /X/data/* -> 200, the entry written (got {c2})",
        c2.1 == 200 && c2b, true),
      (s!"X12 register ({posture}): requested_scope data/* under L -> 403 scope_exceeds_authority (got {g1})",
        r4Is g1 403 "scope_exceeds_authority", true),
      (s!"X12 register ({posture}): ... and no grant is bound", g1b, false),
      (s!"X12 register ({posture}) control: requested_scope /X/data/* -> 200, the grant bound (got {g2})",
        g2.1 == 200 && g2b, true) ]
  -- ── delegate (same-peer-only: in-process at capabilityHandler) ─────────────────────
  -- §5.5a surfaces 2/4, `is_attenuated` with `frame_of`: the child (this peer signs it) in
  -- this peer's frame, the PARENT LINK in its granter's. Lp : X → P (parent R : P → X).
  let pd ← tCreate (openGrants := true) (conformance := false)
  let me := pd.identity
  let dxd := "/" ++ X.peerId ++ "/data/"
  let Rd := r56Tok me.identityHash X.identityHash [x12Data [dxd ++ "*"]] [("created_at", u now)]
  let Lp := r56Tok X.identityHash me.identityHash [x12Data ["data/*"]] [("created_at", u now)] (parent := some Rd.hash)
  let Ls := r56Tok me.identityHash me.identityHash [x12Data ["data/*"]] [("created_at", u now)]
  let dlg (parent : Entity) (res : String) (inc : List Entity) : IO (Nat × String) := do
    let exec := tExec "x12d" "system/capability" "delegate"
      (make "system/capability/delegate-request" (.map [(.text "parent", .bytes parent.hash),
        (.text "grants", .array [x12Data [res]])])) me.identityHash none
    pure (outcomeAnswer (← EntityCore.Peer.capabilityHandler pd exec (some parent) (r4Pairs inc)))
  let incX := [Lp, Rd, X.peerEntity]
  let d1 ← dlg Lp "data/*" incX
  let d2 ← dlg Lp (dxd ++ "sub/*") incX
  let d3 ← dlg Lp (dxd ++ "*") incX
  let d4 ← dlg Lp "data/sub/*" incX
  let d5 ← dlg Lp "data/sub/*" [Lp, Rd]
  let d6 ← dlg Ls "data/sub/*" [Ls]
  rows := rows ++ [
    (s!"X12 delegate D-1 child data/* (= /P/data/*) under parent X->P data/* (= /X/data/*) -> 403 scope_exceeds_authority (got {d1})",
      r4Is d1 403 "scope_exceeds_authority", true),
    (s!"X12 delegate D-2 child /X/data/sub/* -> 200 (got {d2})", d2.1 == 200, true),
    (s!"X12 delegate D-3 child /X/data/* (equal) -> 200 (got {d3})", d3.1 == 200, true),
    (s!"X12 delegate D-4 child data/sub/* (= /P/data/sub/*) -> 403 scope_exceeds_authority (got {d4})",
      r4Is d4 403 "scope_exceeds_authority", true),
    (s!"X12 delegate D-5 the parent's granter unresolvable, child data/sub/* -> 403 scope_exceeds_authority, no local fallback (got {d5})",
      r4Is d5 403 "scope_exceeds_authority", true),
    (s!"X12 delegate D-6 control: a parent P granted (P -> P data/*), child data/sub/* -> 200 (got {d6})", d6.1 == 200, true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- KD — post-0.8.3.33 -K DRAFT 2 (+ §11.1) and -I DRAFT 1 (amended 11-17), WRITTEN FROM
-- THE CONTRACT (-K §8, -I §6), against injected failures (`Store.injectFaults`) and an
-- injected restart (a new peer instance, the same seed, fresh memory). Every peer here is
-- made with RAW `EntityCore.Peer.create` and every request goes through RAW
-- `EntityCore.Peer.dispatch`, so the selftest's off-protocol record fixture (`tRecord`)
-- never touches them: an unrecorded root is measured as unrecorded.
--
-- PLANT (scratch, then restored; 2026-11-19): `Peer.rootTrustRecord`'s marker pin replaced
-- by a bare `authzDeny` → the two-condition row ("KD-K3 marked root, record dropped ->
-- capability_revoked") goes RED; see SPEC-AMBIGUITY-LOG / the commit report for the A/B.
-- Since 0.8.3.34 (2026-11-27) `rootTrustRecord` is gone: the record is §5.2 step 4b, after
-- revocation (`Peer.issuanceRecordStep`), and every KD-K row keeps its expected answer. The
-- two-condition row now holds because revocation is answered before the record is read.
-- ════════════════════════════════════════════════════════════════════════════════

/-- (status, code) of a raw dispatch answer. -/
def kdAns (r : Option Envelope) : Nat × String :=
  match r with
  | none => (0, "NO FRAME")
  | some e => (((uintField e.root "status").getD 0).toNat,
               ((field e.root "result").bind ofCbor |>.bind (fun x => textField x "code")).getD "")

def kdIs (got : Nat × String) (s : Nat) (c : String) : Bool := got.1 == s && got.2 == c

def kdSeed : ByteArray := ByteArray.mk (List.replicate 32 (0x4b : UInt8)).toArray

def kdIssued (p : EntityCore.Peer.Peer) (h : ByteArray) : String :=
  EntityCore.Peer.issuanceRecordPath p.localPeer h

def kdRecordHeld (p : EntityCore.Peer.Peer) (h : ByteArray) : IO Bool := do
  pure ((← EntityCore.Store.hashAt p.store (kdIssued p h)).any (baEq · h))

/-- `authenticate` as `clientSelf` through the REAL connect handler on a fresh session: the
outcome, the token it delivered (if any) and the session. -/
def kdAuth (p : EntityCore.Peer.Peer) : IO (EntityCore.Peer.Outcome × Option Entity × EntityCore.Peer.Conn) := do
  let conn ← sessConn
  let env := authEnvFor clientSelf testH "kd-auth"
  let o ← EntityCore.Peer.connectHandler p conn env.root env.included
  let tok := (bytesField o.result "token").bind (fun h => (o.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  pure (o, tok, conn)

/-- `clientSelf` sends `op` at `rel` presenting `cap` (its chain and signatures in `inc`),
through RAW dispatch on an established session. -/
def kdSend (p : EntityCore.Peer.Peer) (cap : Entity) (inc : List (ByteArray × Entity)) (rel op : String)
    (params : Entity := make "primitive/any" (.map [(.text "ping", .uint 1)]))
    (resource : Option Value := none) : IO ((Nat × String) × Option Envelope) := do
  let exec := tExec "kd" (localAbs p rel) op params clientSelf.identityHash (some cap.hash) resource
  let sg := EntityCore.Identity.signEntity clientSelf exec
  let env : Envelope := { root := exec, included :=
    [(clientSelf.identityHash, clientSelf.peerEntity), (sg.hash, sg), (cap.hash, cap)] ++ inc }
  let r ← EntityCore.Peer.dispatch p (← establishedConn) env
  pure (kdAns r, r)

def kdEcho (p : EntityCore.Peer.Peer) (cap : Entity) (inc : List (ByteArray × Entity)) : IO (Nat × String) := do
  pure (← kdSend p cap inc "system/validate/echo" "echo").1

/-- `capability:request` presenting `t`, asking for one echo grant whose `operations` are `ops`
(distinct `ops` mint distinct roots). The minted token, if any, and the answer. -/
def kdRequest (p : EntityCore.Peer.Peer) (t : Entity) (tinc : List (ByteArray × Entity)) (ops : List String) :
    IO ((Nat × String) × Option Entity × List (ByteArray × Entity)) := do
  let params := make "system/capability/request" (.map
    [(.text "grants", .array [gV ["system/validate/echo"] [] ops])])
  let (a, r) ← kdSend p t tinc "system/capability" "request" params
  match r with
  | some e =>
    let res := (field e.root "result").bind ofCbor
    let tok := (res.bind (bytesField · "token")).bind (fun h => (e.included.find? (fun kv => baEq kv.1 h)).map (·.2))
    pure (a, tok, e.included)
  | none => pure (a, none, [])

/-- `capability:revoke` of `target`, presenting `t`. -/
def kdRevoke (p : EntityCore.Peer.Peer) (t : Entity) (tinc : List (ByteArray × Entity)) (target : ByteArray) :
    IO (Nat × String) := do
  let params := make "system/capability/revoke-request" (.map [(.text "token", .bytes target)])
  pure (← kdSend p t tinc "system/capability" "revoke" params
    (some (targetsV ["system/capability/revocations/" ++ hex target]))).1

/-- `tree:put` of `e` (or a removal, `e = none`) at `rel`, presenting `t`. -/
def kdPut (p : EntityCore.Peer.Peer) (t : Entity) (tinc : List (ByteArray × Entity)) (rel : String)
    (e : Option Entity) : IO ((Nat × String) × Option Envelope) := do
  let params := make "system/tree/put-request" (.map (match e with
    | some x => [(.text "entity", .map [(.text "type", .text x.typ), (.text "data", x.data),
                                         (.text "content_hash", .bytes x.hash)])]
    | none => []))
  kdSend p t tinc "system/tree" "put" params (some (targetsV [rel]))

def kdGet (p : EntityCore.Peer.Peer) (t : Entity) (tinc : List (ByteArray × Entity)) (rel : String) :
    IO ((Nat × String) × Option Envelope) :=
  kdSend p t tinc "system/tree" "get" (make "primitive/any" (.map [])) (some (targetsV [rel]))

/-- -K §8: root trust, the record, the marker pin, the restart. -/
def kdKCases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true) (seed := some kdSeed)
  let issuedPfx := "/" ++ p.localPeer ++ "/system/capability/issued/"
  -- K3 at authenticate: the token is recorded before the response; presenting it is 200.
  let (oT, tT, _) ← kdAuth p
  let some t := tT | return [("KD-K0 antecedent: authenticate delivers a token", false, true)]
  let tinc := oT.included
  let tHeld ← kdRecordHeld p t.hash
  let e0 ← kdEcho p t tinc
  rows := rows ++ [
    (s!"KD-K0 authenticate -> 200 with a token (got {oT.status})", oT.status == 200, true),
    ("KD-K0 ... its issuance record is bound at system/capability/issued/{hex(h)} -> h (K3)", tHeld, true),
    (s!"KD-K0 control: presenting it -> 200 (got {e0})", e0.1 == 200, true) ]
  -- K3 at request: three distinct roots, each recorded.
  let (a1, r1?, i1) ← kdRequest p t tinc ["echo"]
  let (a2, r2?, i2) ← kdRequest p t tinc ["echo", "kd-2"]
  let (a3, r3?, i3) ← kdRequest p t tinc ["echo", "kd-3"]
  let some r1 := r1? | return rows ++ [(s!"KD-K1 antecedent: request mints (got {a1})", false, true)]
  let some r2 := r2? | return rows ++ [(s!"KD-K1 antecedent: request mints (got {a2})", false, true)]
  let some r3 := r3? | return rows ++ [(s!"KD-K1 antecedent: request mints (got {a3})", false, true)]
  let held1 ← kdRecordHeld p r1.hash
  let e1 ← kdEcho p r1 i1
  rows := rows ++ [
    ("KD-K1 request -> 200 and a token, its record bound (K3, §6.2 request step 4)", a1.1 == 200 && held1, true),
    ("KD-K1 ... three requests of different grants mint three distinct roots",
      !baEq r1.hash r2.hash && !baEq r2.hash r3.hash && !baEq r1.hash r3.hash, true),
    (s!"KD-K1 control: presenting the request token -> 200 (got {e1})", e1.1 == 200, true) ]
  -- §8 row 3: a root whose record was dropped -> 403 capability_denied.
  EntityCore.Store.unbind p.store (kdIssued p r1.hash)
  let e1d ← kdEcho p r1 i1
  rows := rows ++ [
    (s!"KD-K2 a root whose record was dropped -> 403 capability_denied (got {e1d})", kdIs e1d 403 "capability_denied", true) ]
  -- §8 rows 4-5 and K4: revoke R2; revoke unbinds nothing; marked + record held -> revoked;
  -- marked + record DROPPED -> revoked (THE TWO-CONDITION ROW); marked + re-bound -> revoked.
  let rv ← kdRevoke p t tinc r2.hash
  let held2 ← kdRecordHeld p r2.hash
  let e2 ← kdEcho p r2 i2
  EntityCore.Store.unbind p.store (kdIssued p r2.hash)
  let e2d ← kdEcho p r2 i2
  EntityCore.Store.bind p.store (kdIssued p r2.hash) r2
  let e2r ← kdEcho p r2 i2
  rows := rows ++ [
    (s!"KD-K3 antecedent: revoke R2 -> 200 (got {rv})", rv.1 == 200, true),
    ("KD-K3 K4: revoke unbinds nothing -- R2's record is still bound after the marker", held2, true),
    (s!"KD-K3 marked root, record held -> 403 capability_revoked (got {e2})", kdIs e2 403 "capability_revoked", true),
    (s!"KD-K3 marked root, record dropped -> 403 capability_revoked, never capability_denied (the two-condition row; got {e2d})",
      kdIs e2d 403 "capability_revoked", true),
    (s!"KD-K3 marked root, record re-bound -> 403 capability_revoked (a record never un-revokes; got {e2r})",
      kdIs e2r 403 "capability_revoked", true) ]
  -- §8 row 9: a failed record write at request and at authenticate -> 500/507, nothing delivered.
  EntityCore.Store.injectFaults p.store { bindFail := [issuedPfx] }
  let (af, rf?, inf) ← kdRequest p t tinc ["echo", "kd-fail"]
  let (oAf, tAf, cAf) ← kdAuth p
  EntityCore.Store.injectFaults p.store { fullFail := [issuedPfx] }
  let (aF, rF?, _) ← kdRequest p t tinc ["echo", "kd-full"]
  EntityCore.Store.injectFaults p.store {}
  let noTokIn (inc : List (ByteArray × Entity)) : Bool := !inc.any (fun kv => kv.2.typ == "system/capability/token")
  rows := rows ++ [
    (s!"KD-K4 request whose record write fails -> 500 storage_error (got {af})", kdIs af 500 "storage_error", true),
    ("KD-K4 ... and delivers no token", rf?.isNone && noTokIn inf, true),
    (s!"KD-K4 request whose record write is full -> 507 storage_full, no token (got {aF})",
      kdIs aF 507 "storage_full" && rF?.isNone, true),
    (s!"KD-K4 authenticate whose record write fails -> 500 storage_error (got {oAf.status} {(textField oAf.result "code").getD ""})",
      oAf.status == 500 && textField oAf.result "code" == some "storage_error", true),
    ("KD-K4 ... delivers no token, and the session is NOT established",
      tAf.isNone && noTokIn oAf.included && !(← cAf.established.get), true),
    ("KD-K4 ... and revokes nothing: the token it would have replaced still serves -> 200",
      (← kdEcho p t tinc).1 == 200, true) ]
  -- -F F1 (§4.2): a mint revokes nothing, so a handshake whose every marker write would fail
  -- writes none and still mints: one fresh record, nothing unbound, the earlier token live.
  -- INVERTED 2026-12-07: under B1 (0.8.3.41, withdrawn by core -F) the same fault was 500 and
  -- the fresh record was unbound (the record count stayed).
  let recCount : IO Nat := do
    pure ((← EntityCore.Store.treeSnapshot p.store).filter (·.1.startsWith issuedPfx)).length
  let nBefore ← recCount
  EntityCore.Store.injectFaults p.store { bindFail := ["/" ++ p.localPeer ++ "/system/capability/revocations/"] }
  let (oMf, tMf, _) ← kdAuth p
  EntityCore.Store.injectFaults p.store {}
  let nAfter ← recCount
  let eKept ← kdEcho p t tinc
  rows := rows ++ [
    (s!"KD-B1→F1 authenticate with every marker write faulted -> 200 with a token: the mint writes no marker (got {oMf.status})",
      oMf.status == 200 && tMf.isSome, true),
    (s!"KD-B1→F1 ... its fresh record is bound and none dropped: records {nBefore} -> {nAfter}", nAfter == nBefore + 1, true),
    (s!"KD-B1 ... and the token it would have replaced still serves -> 200 (got {eKept})", eKept.1 == 200, true) ]
  -- §7's "A store failure on either read is 500 storage_error, never an absence".
  EntityCore.Store.injectFaults p.store { readFail := [issuedPfx] }
  let eRf ← kdEcho p t tinc
  EntityCore.Store.injectFaults p.store { readFail := ["/" ++ p.localPeer ++ "/system/capability/revocations/"] }
  let eMf ← kdEcho p r1 i1   -- R1: no record, so the marker is read
  EntityCore.Store.injectFaults p.store {}
  rows := rows ++ [
    (s!"KD-K5 a failed RECORD read at the record step (§5.2 step 4b) -> 500 storage_error, never capability_denied (got {eRf})",
      kdIs eRf 500 "storage_error", true),
    (s!"KD-K5 no record and a failed MARKER read -> 500 storage_error, never capability_denied (got {eMf})",
      kdIs eMf 500 "storage_error", true) ]
  -- §8 rows 7-8 (item 4): a root signed with the peer's key OUTSIDE any peer operation.
  let now ← EntityCore.Net.nowMs ()
  let (x, xs) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none none
    [gV ["system/validate/echo"] [] ["echo", "kd-offprotocol"]]
  let xinc : List (ByteArray × Entity) := [(xs.hash, xs), (p.identity.identityHash, p.identity.peerEntity)]
  let eX0 ← kdEcho p x xinc
  let (pX, _) ← kdPut p t tinc ("system/capability/issued/" ++ hex x.hash) (some x)
  let eX1 ← kdEcho p x xinc
  rows := rows ++ [
    (s!"KD-K6 off-protocol root (the peer's key, no operation), record not written -> 403 capability_denied (got {eX0})",
      kdIs eX0 403 "capability_denied", true),
    (s!"KD-K6 ... the key holder tree:puts its record under administration authority -> 200 (got {pX})", pX.1 == 200, true),
    (s!"KD-K6 ... then presenting it -> 200 (got {eX1})", eX1.1 == 200, true) ]
  -- K3 by subject at bootstrap: every handler grant the peer installed, and the L0 seed cap.
  let mut bootOk := true
  for pat in ["system/capability", "system/handler", "system/protocol/connect", "system/tree",
              "system/validate/dispatch-outbound"] do
    match ← EntityCore.Store.getAt p.store (grantPathFor p.localPeer pat) with
    | some g => if !(← kdRecordHeld p g.hash) then bootOk := false
    | none => pure ()
  let seedHeld ← match ← EntityCore.Store.getAt p.store
      ("/" ++ p.localPeer ++ "/system/capability/policy/" ++ hex p.identity.identityHash) with
    | some s => kdRecordHeld p s.hash
    | none => pure false
  let grantHashes ← ["system/capability", "system/handler", "system/protocol/connect",
                     "system/validate/dispatch-outbound"].filterMapM (fun pat => do
    pure ((← EntityCore.Store.getAt p.store (grantPathFor p.localPeer pat)).map (hex ·.hash)))
  rows := rows ++ [
    ("KD-K7 every handler grant the peer mints for itself at boot is recorded (K3, §6.8)", bootOk, true),
    ("KD-K7 ... and minted DISTINCT (no two patterns share one token/record)", grantHashes.eraseDups.length == grantHashes.length, true),
    ("KD-K7 the L0 seed capability entity is recorded (§6.9a item 4)", seedHeld, true) ]
  -- delegate signs a CHILD: not recorded (its root carries the record).
  let me := p.identity
  let (pr, _) := EntityCore.Peer.mintTokenAt p now me.identityHash none none [gV ["system/validate/echo"] [] ["echo"]]
  let dex := tExec "kd-dlg" "system/capability" "delegate"
    (make "system/capability/delegate-request" (.map [(.text "parent", .bytes pr.hash),
      (.text "grants", .array [gV ["system/validate/echo"] [] ["echo"]])])) me.identityHash none
  let dOut ← EntityCore.Peer.capabilityHandler p dex (some pr) (r4Pairs [pr])
  let child := (bytesField dOut.result "token").bind (fun h => (dOut.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  let childHeld ← match child with | some c => kdRecordHeld p c.hash | none => pure true
  rows := rows ++ [
    (s!"KD-K8 delegate mints a child -> 200 (got {dOut.status})", dOut.status == 200 && child.isSome, true),
    ("KD-K8 ... and writes NO record for it (children are not recorded)", childHeld, false) ]
  -- An internal register (the peer's own, no caller): its handler grant is recorded.
  -- RE-DERIVED 2026-12-07 (K-07f K9): a declared scope, so the own register writes a grant.
  let rex := tExec "kd-reg" (localAbs p "system/handler") "register"
    (m11RegReq "app/kd" (some [gV ["system/validate/echo"] [] ["echo"]]))
    me.identityHash none (some (targetsV ["system/handler/app/kd"]))
  let rOut ← EntityCore.Peer.registerOwnAct p rex   -- F17: the explicit own act
  let regHeld ← match ← EntityCore.Store.getAt p.store (grantPathFor p.localPeer "app/kd") with
    | some g => kdRecordHeld p g.hash
    | none => pure false
  rows := rows ++ [
    (s!"KD-K9 the peer's own register -> 200 and its handler grant is recorded (got {rOut.status})",
      rOut.status == 200 && regHeld, true) ]
  -- §8 rows 1-2 (K5, second branch): a RESTART under the same key with the tree lost. A new
  -- instance, the same seed, fresh memory: nothing it issued before is honoured.
  let q ← EntityCore.Peer.create (openGrants := true) (conformance := true) (seed := some kdSeed)
  let sameKey := q.localPeer == p.localPeer
  let qT ← kdEcho q t tinc
  let qR2 ← kdEcho q r2 i2
  let qR3 ← kdEcho q r3 i3
  let qRecords := (← EntityCore.Store.treeSnapshot q.store).filter (fun kv =>
    kv.1.startsWith ("/" ++ q.localPeer ++ "/system/capability/issued/")
    && (baEq kv.2 t.hash || baEq kv.2 r2.hash || baEq kv.2 r3.hash))
  let qMarkers := (← EntityCore.Store.treeSnapshot q.store).filter (fun kv =>
    kv.1.startsWith ("/" ++ q.localPeer ++ "/system/capability/revocations/"))
  let (qoA, qtA, _) ← kdAuth q
  let qNew ← match qtA with | some nt => kdEcho q nt qoA.included | none => pure (0, "no token")
  rows := rows ++ [
    ("KD-K10 antecedent: the restarted instance has the same key (same peer_id)", sameKey, true),
    ("KD-K10 K5: the restarted instance starts with no record and no marker of the old one",
      qRecords.isEmpty && qMarkers.isEmpty, true),
    (s!"KD-K10 restart, same key, tree lost: an unrevoked token issued before -> 403 capability_denied (got {qT})",
      kdIs qT 403 "capability_denied", true),
    (s!"KD-K10 ... an unrevoked request token issued before -> 403 capability_denied (got {qR3})",
      kdIs qR3 403 "capability_denied", true),
    (s!"KD-K10 ... a REVOKED token (its marker lost) -> 403 capability_denied, never 200 (F271; got {qR2})",
      kdIs qR2 403 "capability_denied", true),
    (s!"KD-K10 ... the holder re-authenticates and its new token -> 200 (got {qNew})", qNew.1 == 200, true) ]
  pure rows

/-- -K K7/K8, §11.1 and the §5.1 record sweep, at the tree handler and the store. -/
def kdStoreCases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let (oT, tT, _) ← kdAuth p
  let some t := tT | return [("KD-S antecedent: authenticate delivers a token", false, true)]
  let tinc := oT.included
  let v1 := make "test/kd" (.map [(.text "v", .uint 1)])
  -- K7: a registered Phase 1 consumer fails AFTER the commit -> 207, the binding present.
  let haltPath := localAbs p "app/kd/halt"
  EntityCore.Store.registerTreeConsumer p.store (fun ev =>
    if ev.path == haltPath then throw (IO.userError "consumer halted") else pure ()) (name := "kd-consumer")
  let (wH, wEnv) ← kdPut p t tinc "app/kd/halt" (some v1)
  let boundH ← EntityCore.Store.hashAt p.store haltPath
  let haltedNamed := match wEnv.bind (fun e => (field e.root "result").bind ofCbor) with
    | some r => r.typ == "system/tree/partial-result"
        && (match field r "halted" with | some (.array xs) => xs.any (fun x => match x with | .text "kd-consumer" => true | _ => false) | _ => false)
    | none => false
  let (rH, _) ← kdPut p t tinc "app/kd/halt" none
  let goneH := (← EntityCore.Store.hashAt p.store haltPath).isNone
  let (wC, _) ← kdPut p t tinc "app/kd/calm" (some v1)
  rows := rows ++ [
    (s!"KD-S1 a Phase 1 consumer fails after the commit -> 207 (got {wH})", wH.1 == 207, true),
    ("KD-S1 ... the binding is present", boundH.any (baEq · v1.hash), true),
    ("KD-S1 ... the 207 names the consumer that halted", haltedNamed, true),
    (s!"KD-S1 a removal whose consumer halts -> 207, the binding gone (got {rH})", rH.1 == 207 && goneH, true),
    (s!"KD-S1 control: no consumer halts -> 200 (got {wC})", wC.1 == 200, true) ]
  -- K8: tree:delete whose UNBIND fails -> 500 storage_error (never 404), the binding stays.
  let delPath := localAbs p "app/kd/del"
  EntityCore.Store.bind p.store delPath v1
  EntityCore.Store.injectFaults p.store { unbindFail := [delPath] }
  let (dF, _) ← kdPut p t tinc "app/kd/del" none
  EntityCore.Store.injectFaults p.store {}
  let stays := (← EntityCore.Store.hashAt p.store delPath).isSome
  -- §3.3's `500` row on the other two reads: a failed get is never 404; a failed bind is 500.
  EntityCore.Store.injectFaults p.store { readFail := [delPath] }
  let (gF, _) ← kdGet p t tinc "app/kd/del"
  EntityCore.Store.injectFaults p.store { bindFail := [localAbs p "app/kd/bind"] }
  let (bF, _) ← kdPut p t tinc "app/kd/bind" (some v1)
  EntityCore.Store.injectFaults p.store {}
  rows := rows ++ [
    (s!"KD-S2 tree:delete whose unbind fails -> 500 storage_error, never 404 (got {dF})", kdIs dF 500 "storage_error", true),
    ("KD-S2 ... and the binding stays", stays, true),
    (s!"KD-S2 tree:get whose read fails -> 500 storage_error, never 404 not_found (got {gF})", kdIs gF 500 "storage_error", true),
    (s!"KD-S2 tree:put whose bind fails -> 500 storage_error (got {bF})", kdIs bF 500 "storage_error", true) ]
  -- §11.1: a listing whose read fails PARTWAY -> 500 storage_error, never a shorter 200.
  for s in ["a", "b", "c"] do
    EntityCore.Store.bind p.store (localAbs p ("app/kdlist/" ++ s)) (make "test/kd" (.map [(.text "s", .text s)]))
  let (lOk, lEnv) ← kdGet p t tinc "app/kdlist/"
  let lCount := (lEnv.bind (fun e => (field e.root "result").bind ofCbor)).bind (uintField · "count")
  EntityCore.Store.injectFaults p.store { readFail := [localAbs p "app/kdlist/b"] }
  let (lF, _) ← kdGet p t tinc "app/kdlist/"
  EntityCore.Store.injectFaults p.store {}
  rows := rows ++ [
    (s!"KD-S3 control: a listing of three -> 200, count 3 (got {lOk} {lCount})", lOk.1 == 200 && lCount == some 3, true),
    (s!"KD-S3 §11.1 a listing whose read fails partway -> 500 storage_error, never a shorter 200 (got {lF})",
      kdIs lF 500 "storage_error", true) ]
  -- §5.1's record sweep (SHOULD): expired past expires_at + S dropped; no expires_at kept; a
  -- record that cannot be read kept.
  let now ← EntityCore.Net.nowMs ()
  let mk (ops : List String) (exp : Option UInt64) : Entity :=
    (EntityCore.Peer.mintTokenAt p 1 clientSelf.identityHash none exp [gV ["system/validate/echo"] [] ops]).1
  let old := mk ["sw-old"] (some (now - 60000))
  let edge := mk ["sw-edge"] (some (now - 10000))   -- inside S (30 s): kept
  let forever := mk ["sw-forever"] none
  let unread := mk ["sw-unread"] (some (now - 60000))
  for e in [old, edge, forever, unread] do EntityCore.Store.bind p.store (kdIssued p e.hash) e
  EntityCore.Store.injectFaults p.store { readFail := [kdIssued p unread.hash] }
  let _ ← EntityCore.Peer.sweepIssuanceRecords p (← EntityCore.Net.nowMs ())
  EntityCore.Store.injectFaults p.store {}
  rows := rows ++ [
    ("KD-S4 sweep: a record past expires_at + S is dropped", (← kdRecordHeld p old.hash), false),
    ("KD-S4 sweep: a record expired but inside S is kept", (← kdRecordHeld p edge.hash), true),
    ("KD-S4 sweep: a root with no expires_at keeps its record", (← kdRecordHeld p forever.hash), true),
    ("KD-S4 sweep: a record whose read fails is never dropped", (← kdRecordHeld p unread.hash), true),
    ("KD-S4 sweep: a live handshake token's record is kept", (← kdRecordHeld p t.hash), true) ]
  pure rows

/-- A credential `granter` minted for `grantee` with `grants` (and extra data members), signed. -/
def kdCred (granter : EntityCore.Identity.Self) (grantee : ByteArray) (grants : List Value)
    (extra : List (Value × Value) := []) (parent : Option ByteArray := none) : Entity × Entity :=
  let tok := make "system/capability/token" (.map ([(.text "granter", .bytes granter.identityHash),
    (.text "grantee", .bytes grantee), (.text "grants", .array grants), (.text "created_at", .uint 1)]
    ++ (match parent with | some ph => [(.text "parent", .bytes ph)] | none => []) ++ extra))
  (tok, EntityCore.Identity.signEntity granter tok)

/-- -I §6: dispatch-outbound to a target on `xSelf`, presenting `cred` with `carried` as its
granters and `sigs` as its signatures. (answer, whether the stub seam saw a request). -/
def kdOut (p : EntityCore.Peer.Peer) (cred : Entity) (carried sigs : List Entity) (op : String := "echo") :
    IO ((Nat × String) × Bool) := do
  let (c, seen) ← stubConn (.reply (mkResp "x"))
  let params := make "primitive/any" (.map
    [ (.text "target", .text ("/" ++ xSelf.peerId ++ "/system/validate/echo")),
      (.text "operation", .text op), (.text "value", .map [(.text "x", .uint 1)]),
      (.text "reentry_capability", toCbor cred),
      (.text "reentry_granters", .array (carried.map toCbor)),
      (.text "reentry_cap_signatures", .array (sigs.map toCbor)) ])
  let a ← rdSendParams p EntityCore.Peer.openGrantsScope "system/validate/dispatch-outbound" "dispatch" params (some c)
  pure (a, (← seen.get).isSome)

def kdICases : IO (List (String × Bool × Bool)) := do
  -- tCreate: the CALLER's own capability (rdSendParams) is the fixture's, recorded; these rows are about -I
  let p ← tCreate (openGrants := true) (conformance := true)
  let me := p.identity.identityHash
  let echoG := gV ["system/validate/echo"] [] ["echo"]
  let rawG (kvs : List (Value × Value)) : Value := match echoG with | .map g => .map (g ++ kvs) | v => v
  let (ok, okS) := kdCred xSelf me [echoG]
  let (exp, expS) := kdCred xSelf me [echoG] [(.text "expires_at", .uint 1000)]
  let (rev, revS) := kdCred xSelf me [echoG] [(.text "rv", .uint 1)]
  EntityCore.Store.bind p.store (EntityCore.Peer.revocationMarkerPath p.localPeer rev.hash)
    (make "system/capability/revocation" (.map [(.text "token", .bytes rev.hash), (.text "revoked_at", .uint 1)]))
  let (nc, ncS) := kdCred xSelf me [gV ["system/tree"] [] ["get"]]
  let (up, upS) := kdCred xSelf me [rawG [(.text "peers", .map [(.text "include", .array [.text "garbage"])])]]
  let (uc, ucS) := kdCred xSelf me [rawG [(.text "constraints", .uint 7)]]
  let (fr, frS) := kdCred ySelf me [echoG]                      -- rooted at Y, target X
  let (wg, wgS) := kdCred xSelf zSelf.identityHash [echoG]      -- grantee Z, not this peer
  let (dr, drS) := kdCred xSelf ySelf.identityHash [echoG]      -- delegated: root X -> Y …
  let (dcU, dcUS) := kdCred ySelf me [rawG [(.text "peers", .map [(.text "include", .array [.text "garbage"])])]]
    (parent := some dr.hash)                                    -- … child Y -> P, unreadable
  let (dcR, dcRS) := kdCred ySelf me [echoG] (parent := some dr.hash)  -- … child Y -> P, readable
  let x := [xSelf.peerEntity]
  let a0 ← kdOut p ok x [okS]
  let a1 ← kdOut p exp x [expS]
  let a2 ← kdOut p rev x [revS]
  let a3 ← kdOut p nc x [ncS]
  let a4 ← kdOut p up x [upS]
  let a5 ← kdOut p uc x [ucS]
  let a6 ← kdOut p fr [ySelf.peerEntity] [frS]
  let a7 ← kdOut p wg x [wgS]
  let a8 ← kdOut p dcU [xSelf.peerEntity, ySelf.peerEntity, dr] [drS, dcUS]
  let a8c ← kdOut p dcR [xSelf.peerEntity, ySelf.peerEntity, dr] [drS, dcRS]
  let a9 ← kdOut p ok x [okS] (op := "put")
  let sent (a : (Nat × String) × Bool) : Bool := a.1.1 == 200 && a.2
  let refusedHere (a : (Nat × String) × Bool) : Bool := kdIs a.1 403 "capability_denied" && !a.2
  pure [
    (s!"KD-I0 control: a credential the target minted for this peer, covering -> SENT (got {a0})", sent a0, true),
    (s!"KD-I1 the target minted it, EXPIRED -> SENT (the target's to refuse; got {a1})", sent a1, true),
    (s!"KD-I2 the target minted it, REVOKED (a marker held here) -> SENT (got {a2})", sent a2, true),
    (s!"KD-I3 the target minted it, NOT COVERING the request -> SENT (got {a3})", sent a3, true),
    (s!"KD-I4 the target minted it, a single grant whose peers is UNREADABLE -> SENT (got {a4})", sent a4, true),
    (s!"KD-I5 the target minted it, a single grant whose constraints is UNREADABLE -> SENT (got {a5})", sent a5, true),
    (s!"KD-I6 rooted at a peer other than the target -> refused at the sender, not sent (got {a6})", refusedHere a6, true),
    (s!"KD-I7 leaf grantee not this peer -> refused at the sender, not sent (got {a7})", refusedHere a7, true),
    (s!"KD-I8 delegated, the CHILD link's grant unreadable -> not presented authority, refused, not sent (got {a8})",
      refusedHere a8, true),
    (s!"KD-I8 control: the same delegated chain, child readable -> SENT (got {a8c})", sent a8c, true),
    (s!"KD-I9 COMPOSE/BYPASS unchanged: a valid credential, the handler's own grant not covering the op -> refused (got {a9})",
      refusedHere a9, true) ]

def kdCases : IO (List (String × Bool × Bool)) := do
  pure ((← kdKCases) ++ (← kdStoreCases) ++ (← kdICases))

-- ════════════════════════════════════════════════════════════════════════════════
-- F38 — core 0.8.3.34–.38 (spec-data v0.8.3.38), where this build changed what the peer does
-- (2026-11-27, ported from the go peer's fold_0838_test.go): -K's record step moved after
-- revocation (.34, §5.2 step 4b), the token `nonce` (.34, §3.6 / §5.1), a failed marker is 500
-- (.34, §5.1), -M's patterns_overlap (.36, §5.2) and -P's revoke-on-replace (.38, §4.2). -L
-- (.35) and -I (.37) changed no code here: `tree:put` binds only the entity its params carry,
-- and the PD-2 sender rows were built at -I DRAFT 1 (`kdICases`). Raw `EntityCore.Peer.create`
-- and raw dispatch (`kdSend`), so the off-protocol record fixture never touches these rows.
--
-- PLANTS (scratch, then restored; 2026-11-27), one at a time, each red on its named rows:
--   the record step read ahead of the chain walk, answering `capability_denied` at once ->
--     F38-K1, KD-K3's two-condition row, KD-K5 x2 (4 fail);
--   `currentGrant`'s revoke-on-replace dropped -> F38-P1 x3, F38-P2 x2 (5 fail).
-- -P (.38) is WITHDRAWN by core -F F1 (2026-12-07): the F38-P rows are inverted in place (a
-- fresh mint revokes nothing; a faulted marker write fails nothing), and fCases carries F1.
-- ════════════════════════════════════════════════════════════════════════════════

/-- `nonce` is present and 16 bytes. -/
def f38Nonce16 (t : Entity) : Bool := (bytesField t "nonce").any (·.size == 16)

def f38Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let echoG := gV ["system/validate/echo"] [] ["echo"]
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let pInc (sg : Entity) : List (ByteArray × Entity) := [(sg.hash, sg), (p.identity.identityHash, p.identity.peerEntity)]
  let now ← EntityCore.Net.nowMs ()
  let S : UInt64 := UInt64.ofNat EntityCore.Capability.SKEW_S_MS
  -- ── .34 §5.2 step 4b: the record is its own step, after scope, validity and revocation ──
  -- authz_expired_chain_root_record_dropped: an expired root, unrecorded -> validity first.
  let past := now - 10 * S
  let (xr, xs) := EntityCore.Peer.mintTokenAt p (past - 1000) clientSelf.identityHash none (some past) [echoG]
  let eX ← kdEcho p xr (pInc xs)
  -- authz_out_of_scope_revoked_root_record_held_and_dropped: out of scope + revoked + unrecorded
  -- -> scope first; then recorded -> still scope first.
  let (sr, ss) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none none [gV ["system/tree"] [] ["get"]]
  EntityCore.Store.bind p.store (EntityCore.Peer.revocationMarkerPath p.localPeer sr.hash)
    (make "system/capability/revocation" (.map [(.text "token", .bytes sr.hash), (.text "revoked_at", .uint now)]))
  let eS0 ← kdEcho p sr (pInc ss)
  EntityCore.Store.bind p.store (kdIssued p sr.hash) sr
  let eS1 ← kdEcho p sr (pInc ss)
  -- in scope, valid, unrevoked, unrecorded -> capability_denied, last; recorded -> 200.
  let (ur, us) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none none [echoG, gV ["f38"] [] ["u"]]
  let eU0 ← kdEcho p ur (pInc us)
  EntityCore.Store.bind p.store (kdIssued p ur.hash) ur
  let eU1 ← kdEcho p ur (pInc us)
  rows := rows ++ [
    (s!"F38-K1 an EXPIRED root, unrecorded -> 403 capability_expired: validity before the record (authz_expired_chain_root_record_dropped; got {eX})",
      kdIs eX 403 "capability_expired", true),
    (s!"F38-K2 out of scope, REVOKED, unrecorded -> 403 capability_denied: scope first, never capability_revoked (got {eS0})",
      kdIs eS0 403 "capability_denied", true),
    (s!"F38-K2 ... the same root, its record held -> 403 capability_denied (authz_out_of_scope_revoked_root_record_held_and_dropped; got {eS1})",
      kdIs eS1 403 "capability_denied", true),
    (s!"F38-K3 in scope, valid, unrevoked, unrecorded -> 403 capability_denied at the record step (got {eU0})",
      kdIs eU0 403 "capability_denied", true),
    (s!"F38-K3 control: the same root recorded -> 200 (got {eU1})", eU1.1 == 200, true) ]
  -- ── .34 §3.6 / §5.1: every runtime mint carries a fresh 16-byte nonce ──
  let (oT, tT, cT) ← kdAuth p
  let some t := tT | return rows ++ [(s!"F38-N antecedent: authenticate delivers a token (got {oT.status})", false, true)]
  let tinc := oT.included
  let (aR, rT?, iR) ← kdRequest p t tinc ["echo", "f38-n"]
  let (h1, _) ← EntityCore.Peer.handshakeMintAt p 1000 clientSelf.identityHash [echoG] none
  let (h2, _) ← EntityCore.Peer.handshakeMintAt p 1000 clientSelf.identityHash [echoG] none
  let grantTok ← EntityCore.Store.getAt p.store (grantPathFor p.localPeer "system/capability")
  let seedTok ← EntityCore.Store.getAt p.store
    ("/" ++ p.localPeer ++ "/system/capability/policy/" ++ hex p.identity.identityHash)
  let me := p.identity
  let (pr, _) := EntityCore.Peer.mintTokenAt p now me.identityHash none none [echoG]
  let dex := tExec "f38-dlg" "system/capability" "delegate"
    (make "system/capability/delegate-request" (.map [(.text "parent", .bytes pr.hash),
      (.text "grants", .array [echoG])])) me.identityHash none
  let dOut ← EntityCore.Peer.capabilityHandler p dex (some pr) (r4Pairs [pr])
  let child := (bytesField dOut.result "token").bind (fun h => (dOut.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  rows := rows ++ [
    ("F38-N authenticate's token carries a 16-byte nonce", f38Nonce16 t, true),
    (s!"F38-N request's token carries a 16-byte nonce (got {aR})", rT?.any f38Nonce16, true),
    ("F38-N delegate's child carries a 16-byte nonce", child.any f38Nonce16, true),
    ("F38-N the handler grant minted at boot carries a 16-byte nonce", grantTok.any f38Nonce16, true),
    ("F38-N the L0 seed capability carries a 16-byte nonce", seedTok.any f38Nonce16, true),
    ("F38-N two handshake mints of the same grant at the same millisecond are two roots",
      !baEq h1.hash h2.hash && f38Nonce16 h1 && f38Nonce16 h2
        && !(match bytesField h1 "nonce", bytesField h2 "nonce" with
             | some a, some b => baEq a b | _, _ => true), true) ]
  -- ── .34 §5.1: a marker that did not land is 500 / 507, and the token is not revoked ──
  let some rT := rT? | return rows ++ [("F38-R antecedent: request mints", false, true)]
  let revPfx := "/" ++ p.localPeer ++ "/system/capability/revocations/"
  EntityCore.Store.injectFaults p.store { bindFail := [revPfx] }
  let rvF ← kdRevoke p t tinc rT.hash
  EntityCore.Store.injectFaults p.store { fullFail := [revPfx] }
  let rvFull ← kdRevoke p t tinc rT.hash
  EntityCore.Store.injectFaults p.store {}
  let eR ← kdEcho p rT iR
  let rvOk ← kdRevoke p t tinc rT.hash
  let eR2 ← kdEcho p rT iR
  rows := rows ++ [
    (s!"F38-R revoke whose marker write fails -> 500 storage_error (got {rvF})", kdIs rvF 500 "storage_error", true),
    (s!"F38-R revoke whose marker write is full -> 507 storage_full (got {rvFull})", kdIs rvFull 507 "storage_full", true),
    (s!"F38-R ... the token a failed revoke named is not revoked -> 200 (got {eR})", eR.1 == 200, true),
    (s!"F38-R control: the revoke retried -> 200, then the token -> 403 capability_revoked (got {rvOk} / {eR2})",
      rvOk.1 == 200 && kdIs eR2 403 "capability_revoked", true) ]
  -- ── .38 §4.2 (-P), WITHDRAWN by core -F F1: a fresh handshake mint revokes nothing ──
  let (oT2, tT2, cT2) ← kdAuth p
  let some t2 := tT2 | return rows ++ [(s!"F38-P antecedent: a second authenticate delivers a token (got {oT2.status})", false, true)]
  let tMarked ← EntityCore.Peer.revocationMarkerExists p t.hash
  let eOld ← kdEcho p t tinc
  let eNew ← kdEcho p t2 oT2.included
  -- Another remote's handshake is not this remote's to replace.
  let yConn ← sessConn
  let yEnv := authEnvFor ySelf testH "f38-y"
  let oY ← EntityCore.Peer.connectHandler p yConn yEnv.root yEnv.included
  let t2Kept := !(← EntityCore.Peer.revocationMarkerExists p t2.hash)
  -- renew replaces too.
  let oRn ← EntityCore.Peer.connectRenew p cT2
  let t3 := (bytesField oRn.result "token").bind (fun h => (oRn.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  let t2Marked ← EntityCore.Peer.revocationMarkerExists p t2.hash
  let e3 ← match t3 with | some x => kdEcho p x oRn.included | none => pure (0, "no token")
  rows := rows ++ [
    (s!"F38-P1 a second authenticate by the same remote -> 200 with a different token (got {oT2.status})",
      oT2.status == 200 && !baEq t2.hash t.hash, true),
    ("F38-P1→F1 ... the earlier token carries NO revocation marker", tMarked, false),
    (s!"F38-P1→F1 ... presenting the earlier token -> 200 (got {eOld})", eOld.1 == 200, true),
    (s!"F38-P1 ... the fresh token -> 200 (got {eNew})", eNew.1 == 200, true),
    (s!"F38-P1 a handshake by a DIFFERENT remote -> 200, and the first remote's live token is not revoked (got {oY.status})",
      oY.status == 200 && t2Kept, true),
    (s!"F38-P1→F1 renew -> 200, and the earlier token is NOT revoked; the renewed token -> 200 (got {oRn.status} / {e3})",
      oRn.status == 200 && !t2Marked && e3.1 == 200, true) ]
  -- F1: the mint writes no marker, so a faulted marker write fails nothing: token, session.
  let live := match t3 with | some x => x | none => t2
  EntityCore.Store.injectFaults p.store { bindFail := [revPfx] }
  let (oF, tF, cF) ← kdAuth p
  EntityCore.Store.injectFaults p.store {}
  let eLive ← kdEcho p live oRn.included
  rows := rows ++ [
    (s!"F38-P2→F1 authenticate with marker writes faulted -> 200 (got {oF.status} {(textField oF.result "code").getD ""})",
      oF.status == 200, true),
    ("F38-P2→F1 ... delivers a token, and the session IS established", tF.isSome && (← cF.established.get), true),
    (s!"F38-P2→F1 ... the earlier token is still live -> 200 (got {eLive})", eLive.1 == 200, true) ]
  let _ := cT
  -- ── .36 §5.2 (-M): patterns_overlap ──
  let P := "/" ++ clientSelf.peerId
  let Q := "/" ++ ySelf.peerId
  let lp := clientSelf.peerId
  let ov (a b : String) : Bool := EntityCore.Capability.patternsOverlapSegs (canonSegs lp a) (canonSegs lp b)
  rows := rows ++ [
    ("F38-M overlap /*/secret vs /{P}/secret (the -M hole)", ov "/*/secret" (P ++ "/secret"), true),
    ("F38-M overlap /*/secret/* vs /{P}/secret/*", ov "/*/secret/*" (P ++ "/secret/*"), true),
    ("F38-M overlap /{P}/secret vs /*/secret (either side)", ov (P ++ "/secret") "/*/secret", true),
    ("F38-M disjoint /{P}/secret/* vs /*/secret (no path is the leaf and under it)", ov (P ++ "/secret/*") "/*/secret", false),
    ("F38-M disjoint /*/a/* vs /{P}/b/* (after the peer, disjoint)", ov "/*/a/*" (P ++ "/b/*"), false),
    ("F38-M disjoint /{P}/a vs /{P}/a/* (concrete: `/*` gives no bare-prefix self-match)", ov (P ++ "/a") (P ++ "/a/*"), false),
    ("F38-M overlap /{P}/a/x vs /{P}/a/* (concrete, matched)", ov (P ++ "/a/x") (P ++ "/a/*"), true),
    ("F38-M overlap /* vs /{P}/x (every path of every peer)", ov "/*" (P ++ "/x"), true),
    ("F38-M overlap /* vs /*/x/* (after_peer(/*) is *)", ov "/*" "/*/x/*", true),
    ("F38-M overlap /{P}/sec/* vs /{P}/secret/* (character-prefix siblings: the permitted direction)",
      ov (P ++ "/sec/*") (P ++ "/secret/*"), true),
    ("F38-M overlap bare * vs /{P}/anything/*", ov "*" (P ++ "/anything/*"), true) ]
  -- The check set §9.1 names, under a grant including /*/*, at check_resource_scope.
  let crs (ts xs : List String) (ge : String) : Bool :=
    EntityCore.Capability.checkResourceScope lp lp (targetsExclV ts xs) { incl := ["/*/*"], excl := [ge] }
  rows := rows ++ [
    ("F38-M scope: exclude /*/secret/*, target /{P}/secret/* -> refused", crs [P ++ "/secret/*"] [] "/*/secret/*", false),
    ("F38-M scope: exclude /*/secret/*, target secret/* (peer-relative) -> refused", crs ["secret/*"] [] "/*/secret/*", false),
    ("F38-M scope: exclude /*/secret/*, target /{P}/* -> refused", crs [P ++ "/*"] [] "/*/secret/*", false),
    ("F38-M scope: exclude /*/secret/*, target /{P}/public/* -> admitted", crs [P ++ "/public/*"] [] "/*/secret/*", true),
    ("F38-M scope: exclude /*/secret/*, target /*/public/* -> admitted", crs ["/*/public/*"] [] "/*/secret/*", true),
    ("F38-M scope: exclude /{P}/secret/*, target /*/secret/* -> refused", crs ["/*/secret/*"] [] (P ++ "/secret/*"), false),
    ("F38-M scope: exclude /{P}/secret/*, target /*/* -> refused", crs ["/*/*"] [] (P ++ "/secret/*"), false),
    ("F38-M scope: exclude /{P}/secret/*, target /*/secret/* carrying that caller exclude -> admitted",
      crs ["/*/secret/*"] [P ++ "/secret/*"] (P ++ "/secret/*"), true),
    ("F38-M scope: exclude /{Q}/secret/*, target /{P}/secret/* -> admitted", crs [P ++ "/secret/*"] [] (Q ++ "/secret/*"), true) ]
  pure rows

-- ════════════════════════════════════════════════════════════════════════════════
-- F39 — core 0.8.3.39 (-37-A, spec-data v0.8.3.39, ported from the go peer's
-- fold_0839_test.go): at a sender presenting a target-minted credential the chain checks the
-- credential's bytes fix are kept, and every check that reads the sender's clock is the
-- target's (§1.4, §5.7). Plus GUIDE-CONFORMANCE §7a.1's `reentry_ancestors`, the carrier that
-- puts a two-link chain on the wire, and the four type rows of core's blocks (arch -27-a §3.2).
--
-- The dating is derived from the .39 text: a delegated link whose created_at C is later than
-- now + S, with E − C under the parent's max_delegation_ttl and E − (now + S) over it.
-- THIS PEER'S CAVEAT (`Capability.checkDelegationCaveats`) already measured `E − C` at every
-- site, and the sender's walk (`Capability.provenanceVerdict`, -I DRAFT 1) was already
-- untimed, so -37-A changed no code here: these rows pin what was already built. At the target
-- the forward-dated link is refused by the walk's clock (`linkValidity`), so `min(C, now + S)`
-- is `C` wherever a link can pass. The CODE is §5.2's order (arch `-27-j` K-27a-6, F299): A-b's
-- link also breaks the caveat once measured from `now + S` (≈ 65 min over a 10 min cap), and
-- the chain step comes before validity, so it is `capability_denied`. Until 2026-11-28 this
-- peer answered `capability_not_yet_valid` there and F39-T asserted it; F39-T2 is the link
-- forward-dated but inside the clamped cap, which is still `capability_not_yet_valid`.
-- PLANT (2026-11-28): `classifyChain` without `chainTtlClampedOk` -> F39-T red, F39-T2 green.
--
-- An ABSOLUTE resource pattern: §5.5a canonicalizes each link in its granter's frame, so a bare
-- `*` at the delegate is not within the target's `*` and the control would fail closed.
--
-- PLANTS (scratch, then restored; 2026-11-27), one at a time, each red on its named rows:
--   the sender's walk timed (`verifyChainRootedAt` with `now`, the clock read at the sender)
--     -> F39-A A-b, F39-A A-a, F39-C1, F39-C2, KD-I1 (5 fail);
--   the ancestors left out of the verification bundle -> F39-C1, F39-C2 (2 fail);
--   the ancestors left out of the outbound `included` -> F39-C2 alone (1 fail).
-- ════════════════════════════════════════════════════════════════════════════════

def f39Cap : UInt64 := 10 * 60 * 1000   -- the root's max_delegation_ttl, 10 min
def f39D : EntityCore.Identity.Self := selfOfByte 0x39   -- the delegate between root and leaf

/-- A chain the TARGET `tgt` minted: root `tgt -> f39D` with `max_delegation_ttl = f39Cap`,
expiring at `rootExp`; leaf `f39D -> grantee` dated (c, e). Answers (root, leaf, root sig,
leaf sig). -/
def f39Chain (tgt : EntityCore.Identity.Self) (grantee : ByteArray) (now rootExp c e : UInt64) :
    Entity × Entity × Entity × Entity :=
  let grants := [gV ["system/validate/echo"] ["/" ++ tgt.peerId ++ "/*"] ["echo"]]
  let root := make "system/capability/token" (.map
    [ (.text "granter", .bytes tgt.identityHash), (.text "grantee", .bytes f39D.identityHash),
      (.text "grants", .array grants), (.text "created_at", .uint now), (.text "expires_at", .uint rootExp),
      (.text "delegation_caveats", .map [(.text "max_delegation_ttl", .uint f39Cap)]),
      (.text "nonce", .bytes (ByteArray.mk (List.replicate 16 (0x39 : UInt8)).toArray)) ])
  let leaf := make "system/capability/token" (.map
    [ (.text "granter", .bytes f39D.identityHash), (.text "grantee", .bytes grantee),
      (.text "grants", .array grants), (.text "created_at", .uint c), (.text "expires_at", .uint e),
      (.text "parent", .bytes root.hash),
      (.text "nonce", .bytes (ByteArray.mk (List.replicate 16 (0x3a : UInt8)).toArray)) ])
  (root, leaf, EntityCore.Identity.signEntity tgt root, EntityCore.Identity.signEntity f39D leaf)

/-- dispatch-outbound as `clientSelf` with `extra` params, on a stub seam that records the
envelope sent. (answer, the envelope that left, if any). -/
def f39Call (p : EntityCore.Peer.Peer) (extra : List (Value × Value)) :
    IO ((Nat × String) × Option Envelope) := do
  let conn ← establishedConn
  conn.remotePeerId.set none
  let sent ← IO.mkRef (none : Option Envelope)
  conn.outbound.set (some (fun env _ => do sent.set (some env); pure (.reply (mkResp "f39"))))
  let params := make "primitive/any" (.map
    ([ (.text "target", .text ("/" ++ xSelf.peerId ++ "/system/validate/echo")),
       (.text "operation", .text "echo"), (.text "value", .map [(.text "x", .uint 1)]) ] ++ extra))
  let a ← rdSendParams p EntityCore.Peer.openGrantsScope "system/validate/dispatch-outbound" "dispatch" params (some conn)
  pure (a, ← sent.get)

def f39Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let p ← tCreate (openGrants := true) (conformance := true)
  let me := p.identity.identityHash
  let now ← EntityCore.Net.nowMs ()
  let mn : UInt64 := 60 * 1000
  let hr : UInt64 := 60 * mn
  let rootExp := now + 3 * hr
  -- ── -37-A §4's rows at the sender, each beside the control it differs from only in the
  -- delegated link's dates (in-process: `targetMintedPeersRelaxation`, §1.4 PD-2). ──
  let relaxes (c e : UInt64) : IO Bool := do
    let (root, leaf, rs, ls) := f39Chain xSelf me now rootExp c e
    let inc := r4Pairs [leaf, root, rs, ls, xSelf.peerEntity, f39D.peerEntity]
    let env : Envelope := { root := make "primitive/any" (.map []), included := inc }
    pure (← EntityCore.Peer.targetMintedPeersRelaxation p env xSelf.peerId leaf).isSome
  let a0 ← relaxes now (now + 5 * mn)
  let ab ← relaxes (now + hr) (now + hr + 5 * mn)
  let ac ← relaxes now (rootExp + hr)
  let ad ← relaxes now (now + 70 * mn)
  rows := rows ++ [
    ("F39-A control: an ordinary delegated link the target minted the root of -> relaxed (presented authority)", a0, true),
    ("F39-A A-b: forward-dated an hour, E − C 5 min under a 10 min cap -> relaxed (the clock halves are the target's)", ab, true),
    ("F39-A A-c: the link expires an hour after its parent -> refused at the sender (bytes fix it)", ac, false),
    ("F39-A A-d: E − C is 60 min over a 10 min cap -> refused at the sender (bytes fix it)", ad, false) ]
  -- The caveat itself measures E − C (the bytes): A-b passes, A-d does not.
  let (rB, lB, _, _) := f39Chain xSelf me now rootExp (now + hr) (now + hr + 5 * mn)
  let (rD, lD, _, _) := f39Chain xSelf me now rootExp now (now + 70 * mn)
  rows := rows ++ [
    ("F39-A max_delegation_ttl is E − C: A-b's link passes the caveat",
      EntityCore.Capability.checkDelegationCaveats rB lB 0, true),
    ("F39-A max_delegation_ttl is E − C: A-d's link fails the caveat",
      EntityCore.Capability.checkDelegationCaveats rD lD 0, false) ]
  -- A-a: a single target-minted root whose not_before is in the future -> SENT.
  let (nb, nbS) := kdCred xSelf me [gV ["system/validate/echo"] [] ["echo"]] [(.text "not_before", .uint (now + hr))]
  let aa ← kdOut p nb [xSelf.peerEntity] [nbS]
  rows := rows ++ [
    (s!"F39-A A-a: the target minted it, its not_before an hour ahead -> SENT (got {aa})", aa.1.1 == 200 && aa.2, true) ]
  -- The TARGET keeps every clock check: A-b's link, verified where its root was minted.
  let q ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let qSelf := q.identity
  let (qr, ql, qrs, qls) := f39Chain qSelf clientSelf.identityHash now rootExp (now + hr) (now + hr + 5 * mn)
  EntityCore.Store.bind q.store (kdIssued q qr.hash) qr
  let qInc := r4Pairs [qr, qrs, qls, qSelf.peerEntity, f39D.peerEntity]
  let eQ ← kdEcho q ql qInc
  let (qr0, ql0, qrs0, qls0) := f39Chain qSelf clientSelf.identityHash now rootExp now (now + 5 * mn)
  EntityCore.Store.bind q.store (kdIssued q qr0.hash) qr0
  let eQ0 ← kdEcho q ql0 (r4Pairs [qr0, qrs0, qls0, qSelf.peerEntity, f39D.peerEntity])
  -- Forward-dated 2 min (past S), E − C 5 min: E − (now + S) is 6.5 min, inside the 10 min cap.
  let (qr2, ql2, qrs2, qls2) := f39Chain qSelf clientSelf.identityHash now rootExp (now + 2 * mn) (now + 7 * mn)
  EntityCore.Store.bind q.store (kdIssued q qr2.hash) qr2
  let eQ2 ← kdEcho q ql2 (r4Pairs [qr2, qrs2, qls2, qSelf.peerEntity, f39D.peerEntity])
  rows := rows ++ [
    (s!"F39-T at the TARGET, A-b's forward-dated link: E − min(C, now + S) breaks the cap, and §5.2's chain step precedes validity -> 403 capability_denied (got {eQ})",
      kdIs eQ 403 "capability_denied", true),
    (s!"F39-T2 at the TARGET, forward-dated 2 min with the clamped ttl inside the cap -> 403 capability_not_yet_valid (got {eQ2})",
      kdIs eQ2 403 "capability_not_yet_valid", true),
    (s!"F39-T control: at the target, the ordinary delegated link -> 200 (got {eQ0})", eQ0.1 == 200, true) ]
  -- ── GUIDE-CONFORMANCE §7a.1 `reentry_ancestors` ──
  let (root, leaf, rs, ls) := f39Chain xSelf me now rootExp (now + hr) (now + hr + 5 * mn)
  let triple : List (Value × Value) :=
    [ (.text "reentry_capability", toCbor leaf),
      (.text "reentry_granters", .array [toCbor xSelf.peerEntity, toCbor f39D.peerEntity]),
      (.text "reentry_cap_signatures", .array [toCbor rs, toCbor ls]) ]
  let (n1, s1) ← f39Call p [(.text "reentry_ancestors", .array [toCbor root])]
  let (n2, s2) ← f39Call p (triple ++ [(.text "reentry_ancestors", toCbor root)])
  let (n3, s3) ← f39Call p (triple ++ [(.text "reentry_ancestors", .array [toCbor root, .uint 7])])
  rows := rows ++ [
    (s!"F39-B reentry_ancestors without the triple -> 400 invalid_params (got {n1})", kdIs n1 400 "invalid_params", true),
    ("F39-B ... and nothing is sent", s1.isNone, true),
    (s!"F39-B reentry_ancestors not an array -> 400 invalid_params (got {n2})", kdIs n2 400 "invalid_params", true),
    ("F39-B ... and nothing is sent", s2.isNone, true),
    (s!"F39-B reentry_ancestors with a member that is not an entity -> 400 invalid_params (got {n3})", kdIs n3 400 "invalid_params", true),
    ("F39-B ... and nothing is sent", s3.isNone, true) ]
  -- With the triple, the ancestors complete the chain at the sender (A-b's link is SENT) and
  -- ride to the target in `included`, which is the only way it can walk the chain.
  let (c1, cs1) ← f39Call p (triple ++ [(.text "reentry_ancestors", .array [toCbor root])])
  let carried := match cs1 with
    | some env => env.included.any (fun kv => baEq kv.1 root.hash) | none => false
  let (c0, cs0) ← f39Call p triple
  rows := rows ++ [
    (s!"F39-C1 A-b over dispatch-outbound, its parent in reentry_ancestors -> 200 and SENT (got {c1})",
      c1.1 == 200 && cs1.isSome, true),
    ("F39-C2 ... the parent link travels in the outbound envelope's included", carried, true),
    (s!"F39-C3 control: the same call without reentry_ancestors, the parent resolves nowhere -> 403 capability_denied, not sent (got {c0})",
      kdIs c0 403 "capability_denied" && cs0.isNone, true) ]
  -- ── The four type rows (core 0.8.3.39 / arch -27-a §3.2) and the token's nonce (.34) ──
  -- Each hash equals go's render and the candidate oracle's render of the spec's block
  -- (go 14ac2151's type_system_*_match "local" hash); `00` is the format code.
  let hasField (t k : String) : Bool := match EntityCore.TypeDefs.coreTypes.find? (·.1 == t) with
    | some (_, d) => ((mapGet d "fields").bind (mapGet · k)).isSome
    | none => false
  rows := rows ++ [
    -- 0.8.3.34: + `nonce`; without it, 00f0f4b7e7d42f80d065d7a1ee568c347717fda592f30864a641605cef24495326.
    (s!"F39-Y type hash pin: system/capability/token, + nonce ({typeHashOf "system/capability/token"})",
      typeHashOf "system/capability/token" == "00a2e9d1c469303a0e8feab99971dee3287e1ca3d2b87401702798aa873a4fd960", true),
    -- no `peer_id` (NATIVE §10.1); with it, 0047772b56d50baa96b99e42cec8dc7d63a699f874ff1e710622c948e9ed2ff322.
    (s!"F39-Y type hash pin: system/peer, no peer_id ({typeHashOf "system/peer"})",
      typeHashOf "system/peer" == "00fea300f94cf967a54bbabec15a7c3484c2de197f4df7944acb1494c729a4c553", true),
    -- `operation` optional; required, 00dd3caa625ef40c3527f8d8f528e4dcfe202a3c9833fac4408166785ac656a70c.
    (s!"F39-Y type hash pin: system/delivery-spec, operation optional ({typeHashOf "system/delivery-spec"})",
      typeHashOf "system/delivery-spec" == "00dd6866ff29054b5cb22e4f39e705f6a60d0a4002cc0c379373659b2a99714e1e", true),
    -- + `budget_consumed`; without it, 005dc73695f627e973941adcd3dac079ec0892829cd58807a06ff2c529426415c2.
    (s!"F39-Y type hash pin: system/protocol/execute/response, + budget_consumed ({typeHashOf "system/protocol/execute/response"})",
      typeHashOf "system/protocol/execute/response" == "00defe1d0dc4513a61c6d23e8a42bdcfb73cadda556a4613d10adac1f864fd7a3c", true),
    -- core §3.3's {code, message?}; with `rejected_marker`, 005b20c13af577efe9205164e980858fee27f15a5884f15d1b6bb68b02f3179e5e.
    (s!"F39-Y type hash pin: system/protocol/error, code + message? only ({typeHashOf "system/protocol/error"})",
      typeHashOf "system/protocol/error" == "009d4fd215bfd959da470a072326125e9ce90211a39ecaf4c0adfdf63349c1d5a7", true),
    -- core 0.8.4.11 §3.11: + `chain_depth` (K-08r-1); equal to the oracle's render of the block at
    -- go f87c55c8 (type_system_bounds_match `local:`).
    (s!"F39-Y type hash pin: system/bounds, + chain_depth ({typeHashOf "system/bounds"})",
      typeHashOf "system/bounds" == "00af53b40263acc7eb6ec66237cc7bfc3a82da24ba18e11443e1a43fba836af05e", true),
    ("F39-Y system/peer declares no peer_id", hasField "system/peer" "peer_id", false),
    ("F39-Y system/protocol/error declares no rejected_marker", hasField "system/protocol/error" "rejected_marker", false) ]
  pure rows

-- ── -41: the release drafts at protocol 51ce6d6 (-41-A DRAFT 6, -41-B DRAFT 9, -41-C DRAFT 7) ──
-- The rows here are the ones NO oracle row drives (or drives only one arm of): the hash
-- classifier every G4/G9/G10/Z site reads, G7's store-blind collection, G11's leaf-first
-- order, F9's dispatch-time re-read, G2's echo, G3's repeat, Z6's offset arm and G14's dial
-- bound. Each names its draft row; the PLANT line is the defect it turns red on.

/-- The `entries` keys of a listing response, in order. -/
def p41Entries (r : Envelope) : List String :=
  match (field r.root "result").bind ofCbor |>.bind (fun e => field e "entries") with
  | some (.map kvs) => kvs.filterMap (fun kv => match kv.1 with | .text t => some t | _ => none)
  | _ => []

set_option maxRecDepth 8000 in
def p41Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  -- ══ the classifier (-41-A Z1, -41-B G4, -41-C G9/G10). PLANT: drop the ZERO_HASH arm.
  let cls := classifyHash
  let z33 := ByteArray.mk (Array.replicate 33 (0 : UInt8))
  let h02 := ByteArray.mk ((0x02 :: List.replicate 64 (7 : UInt8)).toArray)
  rows := rows ++ [
    ("-41 classify: ZERO_HASH (0x00 + 32 zero bytes) is the zero hash", cls z33 == .zero, true),
    ("-41 classify: h'' does not decode", cls ByteArray.empty == .malformed, true),
    ("-41 classify: h'00' (a code, no digest) does not decode", cls (ByteArray.mk #[0x00]) == .malformed, true),
    ("-41 classify: h'02' (a reserved code, no digest) does not decode: malformed wins", cls (ByteArray.mk #[0x02]) == .malformed, true),
    ("-41 classify: 0x02 + 64 bytes is a format this peer does not run", cls h02 == .unrun, true),
    ("-41 classify: 0x01 + 48 bytes is a format this peer does not run", cls (k32H1 48 7) == .unrun, true),
    ("-41 classify: 0x00 + 31 zero bytes is a wrong width, not the zero hash", cls (k32H0 31 0) == .wrongWidth, true),
    ("-41 classify: 0x00 + 32 non-zero bytes is well-formed", cls (k32H0 32 7) == .ok, true) ]
  -- ══ -41-B G4: member types judges `author` / `capability` by whether they decode.
  -- PLANT G4m: type both as bytes only again — the four refusal rows read false.
  let mt (k : String) (v : ByteArray) : Bool :=
    EntityCore.Wire.executeFieldsTyped (make "system/protocol/execute" (.map [(.text "request_id", .text "m"),
      (.text "uri", .text "/x"), (.text "operation", .text "get"), (.text k, .bytes v)]))
  rows := rows ++ [
    ("-41 G4m: author h'02' does not decode -> not of its type (400 invalid_request)", mt "author" (ByteArray.mk #[0x02]), false),
    ("-41 G4m: author h'' does not decode -> not of its type", mt "author" ByteArray.empty, false),
    ("-41 G4m: capability h'02' does not decode -> not of its type", mt "capability" (ByteArray.mk #[0x02]), false),
    ("-41 G4m: capability h'' does not decode -> not of its type", mt "capability" ByteArray.empty, false),
    ("-41 G4m: author 0x02 + 64 bytes decodes (G4's named 400 comes later)", mt "author" h02, true) ]
  -- ══ G7 / G11-a: a chain of 66 links (65 delegations), held in the STORE and not carried,
  -- under a leaf granted to the author -> 403 (the verdict does not say the store holds it);
  -- the same chain CARRIED -> 400 chain_depth_exceeded; a ZERO_HASH leaf grantee over the
  -- carried deep chain -> 401 (the leaf's tests precede collection). PLANT G7: resolve
  -- parents through the store again (`carried := false`) — the first row reads 400.
  let p ← tCreate (openGrants := true) (conformance := true)
  let me := clientSelf.identityHash
  let grants := EntityCore.Peer.openGrantsScope
  let (root, _) := EntityCore.Peer.mintTokenAt p 7 me none none grants
  let links : List Entity := (List.range 64).foldl (fun acc i =>
    match acc with
    | prev :: _ =>
      let (t, _) := EntityCore.Peer.mintTokenAt p (UInt64.ofNat (100 + i)) me (some prev.hash) none grants
      t :: acc
    | [] => acc) [root]
  let topH := match links with | t :: _ => t.hash | [] => root.hash
  let (leaf, leafSig) := EntityCore.Peer.mintTokenAt p 999 me (some topH) none grants
  let (zleaf, zleafSig) := EntityCore.Peer.mintTokenAt p 998 z33 (some topH) none grants
  for l in links do EntityCore.Store.putEntity p.store l
  let chainReq (cap capSig : Entity) (carried : Bool) (rid : String) : Envelope :=
    let exec := tExec rid (localAbs p "system/validate/echo") "echo"
      (make "primitive/any" (.map [(.text "ping", .uint 1)])) me (some cap.hash)
    let sg := EntityCore.Identity.signEntity clientSelf exec
    { root := exec, included := [ (me, clientSelf.peerEntity), (sg.hash, sg), (cap.hash, cap),
        (capSig.hash, capSig), (p.identity.identityHash, p.identity.peerEntity) ]
        ++ (if carried then r4Pairs links else []) }
  let g7Held ← dAns p (← establishedConn) (chainReq leaf leafSig false "p41-g7")
  let g11Deep ← dAns p (← establishedConn) (chainReq leaf leafSig true "p41-g11a")
  let g11Zero ← dAns p (← establishedConn) (chainReq zleaf zleafSig true "p41-g11c")
  rows := rows ++ [
    (s!"-41-B G7-b a 66-link chain held in the store, NOT carried -> 403 capability_denied, never 400 (got {g7Held})",
      kdIs g7Held 403 "capability_denied", true),
    (s!"-41-C G11-a the same chain carried -> 400 chain_depth_exceeded (got {g11Deep})",
      kdIs g11Deep 400 "chain_depth_exceeded", true),
    (s!"-41-C G11-a a ZERO_HASH leaf grantee over the carried 66-link chain -> 401 unresolvable_grantee (got {g11Zero})",
      kdIs g11Zero 401 "unresolvable_grantee", true) ]
  -- ══ F9 (DRAFT 5): what dispatch re-reads of a `minted_under` chain. `parentValid` is the
  -- predicate `validateOwnGrantAt` answers `403 permission_denied` on. PLANT F9: read only
  -- the named link (the interior-validity row turns red). The record row is INVERTED by core
  -- -F Amendment 1 F6 (2026-12-07): §5.1 governs, the root's record is not re-read.
  let now ← EntityCore.Net.nowMs ()
  let hr : UInt64 := 3600 * 1000
  let (rOk, _) := EntityCore.Peer.mintTokenAt p 11 me none (some (now + hr)) grants
  EntityCore.Store.putEntity p.store rOk
  let _ ← EntityCore.Peer.recordIssuance p rOk
  let (rNoRec, _) := EntityCore.Peer.mintTokenAt p 12 me none (some (now + hr)) grants
  EntityCore.Store.putEntity p.store rNoRec
  let (rExp, _) := EntityCore.Peer.mintTokenAt p 13 me none (some (now - hr)) grants
  let (lUnder, _) := EntityCore.Peer.mintTokenAt p 14 me (some rExp.hash) none grants
  EntityCore.Store.putEntity p.store rExp
  EntityCore.Store.putEntity p.store lUnder
  let _ ← EntityCore.Peer.recordIssuance p rExp
  let (rRev, _) := EntityCore.Peer.mintTokenAt p 15 me none (some (now + hr)) grants
  EntityCore.Store.putEntity p.store rRev
  let _ ← EntityCore.Peer.recordIssuance p rRev
  EntityCore.Store.bind p.store (EntityCore.Peer.revocationMarkerPath p.localPeer rRev.hash)
    (make "system/capability/revocation" (.map [(.text "token", .bytes rRev.hash), (.text "revoked_at", .uint now)]))
  let f9Ok ← EntityCore.Peer.parentValid p rOk.hash now
  let f9NoRec ← EntityCore.Peer.parentValid p rNoRec.hash now
  let f9Interior ← EntityCore.Peer.parentValid p lUnder.hash now
  let f9Rev ← EntityCore.Peer.parentValid p rRev.hash now
  let f9Gone ← EntityCore.Peer.parentValid p (k32H0 32 0x3c) now
  rows := rows ++ [
    ("-41-C F9 control: a held, recorded, unexpired, unrevoked root -> valid", f9Ok, true),
    ("-41-C F9→F6 the root's issuance record is not held -> STILL valid (§5.1: a stored minted_under entry does not read its root's record)", f9NoRec, true),
    ("-41-C F9 a valid link whose PARENT's interval has ended -> not valid (every link's interval)", f9Interior, false),
    ("-41-C F9 a revoked link -> not valid", f9Rev, false),
    ("-41-C F9 a chain no longer held -> not valid", f9Gone, false) ]
  -- ══ G2 / G3: the response echoes `request_id`; a repeated request is never refused for
  -- repeating. PLANT G3: refuse a request_id seen before (the second row reads non-200).
  let rep := k29Req p clientSelf (rid := "r-17")
  let (s1, _, _, rid1) ← k32Res p (← establishedConn) rep
  let (s2, _, _, rid2) ← k32Res p (← establishedConn) rep
  rows := rows ++ [
    (s!"-41-B G2-a an EXECUTE with request_id \"r-17\" -> its response carries \"r-17\" (got {rid1})", rid1 == some "r-17", true),
    (s!"-41-B G3-a the same request presented twice -> both execute (got {s1}, {s2})", s1 == 200 && s2 == 200, true),
    (s!"-41-B G2-a ... and the repeat echoes it too (got {rid2})", rid2 == some "r-17", true) ]
  -- ══ Z6 / §6.3 pagination: entries in segment order, `offset` skipped, at most `limit`;
  -- `count` is the in-scope filtered total. PLANT Z6: ignore `offset`.
  for seg in ["c", "a", "b"] do
    plantRaw p (localAbs p ("app/p41/" ++ seg)) (make "test/p41" (.map [(.text "s", .text seg)]))
  let listReq (prm : List (Value × Value)) (rid : String) : Envelope :=
    k29Req p clientSelf [("resource", targetsV ["app/p41/"]),
      ("params", toCbor (make "system/tree/get-request" (.map prm)))] (rel := "system/tree") (op := "get") (rid := rid)
  let page (prm : List (Value × Value)) (rid : String) : IO (List String × Option Nat) := do
    match ← tDispatch p (← establishedConn) (listReq prm rid) with
    | none => pure ([], none)
    | some r => pure (p41Entries r, ((field r.root "result").bind ofCbor).bind (fun e => (uintField e "count").map (·.toNat)))
  let (all, allN) ← page [] "p41-z6a"
  let (mid, midN) ← page [(.text "offset", .uint 1), (.text "limit", .uint 1)] "p41-z6b"
  let (none0, _) ← page [(.text "limit", .uint 0)] "p41-z6c"
  let badLimit ← dAns p (← establishedConn) (listReq [(.text "limit", .text "2")] "p41-z6d")
  rows := rows ++ [
    (s!"-41-A Z6 control: no limit, no offset -> every entry, in segment order (got {all}, count {allN})", all == ["a", "b", "c"] && allN == some 3, true),
    (s!"-41-A Z6 offset 1, limit 1 -> the second entry only; count stays the filtered total (got {mid}, count {midN})", mid == ["b"] && midN == some 3, true),
    (s!"-41-A Z6 limit 0 -> no entries (got {none0})", none0.isEmpty, true),
    (s!"-41-A Z6 a limit that is not a uint -> 400 invalid_params (got {badLimit})", kdIs badLimit 400 "invalid_params", true) ]
  -- ══ G14: a dial is bounded from its start; a counterpart that accepts and never writes
  -- fails the dial with `.deadline` within the bound (here 300 ms) plus a margin. PLANT G14:
  -- wait on the establishment unbounded (the row times out).
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let _hold ← IO.asTask (do
      let s ← EntityCore.Net.tcpAccept lfd
      IO.sleep 4000
      try EntityCore.Net.tcpClose s catch _ => pure ()) .dedicated
  let t0 ← nowN
  let d ← EntityCore.Transport.dial p port "" (boundMs := 300)
  let el := (← nowN) - t0
  try EntityCore.Net.tcpClose lfd catch _ => pure ()
  let isDeadline := match d with | .error .deadline => true | _ => false
  rows := rows ++ [
    (s!"-41-B G14 a silent counterpart -> the dial fails .deadline within its bound (300 ms) + 1.7 s (took {el} ms)",
      isDeadline && el < 2000, true) ]
  pure rows


-- ════════════════════════════════════════════════════════════════════════════════
-- core -F (PROPOSAL-POST-0.8.4-F DRAFT 1 + Amendment 1, 2026-12-07), -E DRAFT 2 Am. 2 and
-- -A R8 — the rows a generated peer owes, ported from the go pilot (fold_f_test.go,
-- round_e_test.go) and extended by Amendment 1 (F6, F3 widened, F-7, F-8):
--
--   F1 (§4.2 [MUST]) a mint revokes nothing: a token minted for an identity, at authenticate
--      or renew, leaves every earlier token as it was — no marker, no record dropped.
--      → F1-a, F1-b (and the inverted KD-B1 / F38-P rows, whose rule -F withdraws)
--   F3 (§6.2 *Withdrawal*, widened by §10.2) `issuedRootsFor` names every unexpired, unrevoked
--      root of the identity held through its record OR as the root of a chain a stored entry
--      carrying `minted_under` persisted; it fails closed. → F3-a, F3-c, F3-w
--   F6 (§10.1) a stored `minted_under` entry does not read its root's issuance record, at
--      every reader — one predicate (`storedAuthorityVerdict`). → F6-r (and the -41-C F9 row)
--   F-7 / F-8 (§10.3) driven in process through raw dispatch and the real connect handler.
--   E2a/E2b type and interface shapes · E3 listings show marker-bound paths · E7 a trailing
--   `/` is 400 malformed_resource at put, register and unregister · R8 request refuses an
--   empty interval 403 capability_expired, nothing recorded.
-- Every peer here is RAW `EntityCore.Peer.create` and every request RAW dispatch, so the
-- off-protocol record fixture (`tRecord`) never records a root these rows mean unrecorded.
-- PLANTS: see the commit report (record re-read put back at one reader; the stored-entry walk
-- removed from F3; the F1 marker put back).
-- ════════════════════════════════════════════════════════════════════════════════

/-- `authenticate` as `k` through the REAL connect handler on a fresh session. -/
def fAuth (p : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (rid : String := "f-auth") :
    IO (EntityCore.Peer.Outcome × Option Entity × EntityCore.Peer.Conn) := do
  let conn ← sessConn
  let env := authEnvFor k testH rid
  let o ← EntityCore.Peer.connectHandler p conn env.root env.included
  let tok := (bytesField o.result "token").bind (fun h => (o.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  pure (o, tok, conn)

/-- `k` sends `op` at local `rel` presenting `cap` (its bundle in `inc`), RAW dispatch. -/
def fSend (p : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (cap : Entity)
    (inc : List (ByteArray × Entity)) (rel op : String)
    (params : Entity := make "primitive/any" (.map [(.text "ping", .uint 1)]))
    (resource : Option Value := none) : IO ((Nat × String) × Option Envelope) := do
  let exec := tExec "f" (localAbs p rel) op params k.identityHash (some cap.hash) resource
  let sg := EntityCore.Identity.signEntity k exec
  let env : Envelope := { root := exec, included :=
    [(k.identityHash, k.peerEntity), (sg.hash, sg), (cap.hash, cap)] ++ inc }
  let r ← EntityCore.Peer.dispatch p (← establishedConn k) env
  pure (kdAns r, r)

def fRevoke (p : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (cap : Entity)
    (inc : List (ByteArray × Entity)) (target : ByteArray) : IO (Nat × String) := do
  let params := make "system/capability/revoke-request" (.map [(.text "token", .bytes target)])
  pure (← fSend p k cap inc "system/capability" "revoke" params
    (some (targetsV ["system/capability/revocations/" ++ hex target]))).1

/-- `register` at `system/handler/{pattern}` with a literal body at `{pattern}-lit`. -/
def fRegister (p : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (cap : Entity)
    (inc : List (ByteArray × Entity)) (pattern : String) : IO (Nat × String) := do
  let req := make "system/handler/register-request" (.map [(.text "manifest", .map
    [(.text "name", .text pattern), (.text "operations", .map []),
     (.text "expression_path", .text (pattern ++ "-lit"))])])
  let a ← fSend p k cap inc "system/handler" "register" req (some (targetsV ["system/handler/" ++ pattern]))
  EntityCore.Store.bind p.store (localAbs p (pattern ++ "-lit")) (make "compute/literal" (.map [(.text "value", .uint 7)]))
  pure a.1

def fConfigure (p : EntityCore.Peer.Peer) (k : EntityCore.Identity.Self) (cap : Entity)
    (inc : List (ByteArray × Entity)) (pp : String) (grants : List Value) : IO (Nat × String) := do
  pure (← fSend p k cap inc "system/capability" "configure" (m11Entry pp grants)).1

-- RE-DERIVED 2026-12-07 (K-07i, -F Amendment 5 F14): the naming answers `IssuedRoots` — the
-- roots it judged and the entries it could not — so `fNames` reads the roots WHETHER OR NOT the
-- naming is complete, and `fIsErr` reads "incomplete". BEFORE: `Except String (List Entity)`, and
-- an error named nothing.
def fNames (r : EntityCore.Peer.IssuedRoots) (h : ByteArray) : Bool :=
  r.roots.any (fun e => baEq e.hash h)

def fCount (r : EntityCore.Peer.IssuedRoots) (h : ByteArray) : Nat :=
  (r.roots.filter (fun e => baEq e.hash h)).length

/-- The naming reports itself INCOMPLETE (F14). BEFORE (K-07f): the naming errored. -/
def fIsErr (r : EntityCore.Peer.IssuedRoots) : Bool := !r.complete

def fGrantsOf (t : Option Entity) : Option Value := t.bind (fun e => field e "grants")

/-- `Value` has no `BEq`: two values are equal iff their canonical encodings are. -/
def fValEq (a b : Value) : Bool := baEq (make "primitive/any" a).hash (make "primitive/any" b).hash

def fRecCount (p : EntityCore.Peer.Peer) : IO Nat := do
  let pfx := "/" ++ p.localPeer ++ "/system/capability/issued/"
  pure ((← EntityCore.Store.treeSnapshot p.store).filter (·.1.startsWith pfx)).length

def fMark (p : EntityCore.Peer.Peer) (h : ByteArray) : IO Unit := do
  EntityCore.Store.bind p.store (EntityCore.Peer.revocationMarkerPath p.localPeer h)
    (make "system/capability/revocation" (.map [(.text "token", .bytes h), (.text "revoked_at", .uint (← EntityCore.Net.nowMs ()))]))

/-- F1: a fresh mint at authenticate and at renew revokes nothing and drops no record. -/
def fF1Cases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let (o1, t1?, c1) ← fAuth p clientSelf "f1-a"
  let (o2, t2?, _) ← fAuth p clientSelf "f1-b"
  let some t1 := t1? | return [(s!"F1 antecedent: authenticate delivers a token (got {o1.status})", false, true)]
  let some t2 := t2? | return [(s!"F1 antecedent: a second authenticate delivers a token (got {o2.status})", false, true)]
  let oR ← EntityCore.Peer.connectRenew p c1
  let t3 := (bytesField oR.result "token").bind (fun h => (oR.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  let (_, _, _) ← fAuth p ySelf "f1-y"
  let m1 ← EntityCore.Peer.revocationMarkerExists p t1.hash
  let m2 ← EntityCore.Peer.revocationMarkerExists p t2.hash
  let r1 ← kdRecordHeld p t1.hash
  let r2 ← kdRecordHeld p t2.hash
  let e1 ← kdEcho p t1 o1.included
  let e2 ← kdEcho p t2 o2.included
  let e3 ← match t3 with | some x => kdEcho p x oR.included | none => pure (0, "no token")
  let rows1 := [
    (s!"F1-a a second authenticate by the same remote mints a different token (got {o2.status})",
      o2.status == 200 && !baEq t1.hash t2.hash, true),
    ("F1-a ... the earlier token carries NO revocation marker (a mint revokes nothing)", m1, false),
    ("F1-a ... and its issuance record is still held (a mint drops no record)", r1, true),
    (s!"F1-a ... presenting the earlier token -> 200 (got {e1})", e1.1 == 200, true),
    (s!"F1-a ... the fresh token -> 200 (got {e2})", e2.1 == 200, true),
    (s!"F1-a renew on the first session -> 200 and a fresh token -> 200 (got {oR.status} / {e3})",
      oR.status == 200 && t3.any (fun x => !baEq x.hash t1.hash && !baEq x.hash t2.hash) && e3.1 == 200, true),
    ("F1-a ... and the renew revoked neither earlier token, and dropped neither record", m1 || m2 || !r1 || !r2, false) ]
  -- F1-b: the mint writes nothing under revocations/ — every marker write faulted, two mints
  -- still land, and every earlier record stays (inverts KD-B1 and F38-P2).
  let revPfx := "/" ++ p.localPeer ++ "/system/capability/revocations/"
  let issuedPfx := "/" ++ p.localPeer ++ "/system/capability/issued/"
  let before := ((← EntityCore.Store.treeSnapshot p.store).filter (·.1.startsWith issuedPfx)).map (·.1)
  EntityCore.Store.injectFaults p.store { bindFail := [revPfx] }
  let (oF1, tF1, cF1) ← fAuth p clientSelf "f1-f1"
  let (oF2, tF2, _) ← fAuth p clientSelf "f1-f2"
  EntityCore.Store.injectFaults p.store {}
  let after := ((← EntityCore.Store.treeSnapshot p.store).filter (·.1.startsWith issuedPfx)).map (·.1)
  let e1b ← kdEcho p t1 o1.included
  pure (rows1 ++ [
    (s!"F1-b with every marker write faulted, authenticate still mints -> 200 with a token, twice (got {oF1.status}, {oF2.status})",
      oF1.status == 200 && oF2.status == 200 && tF1.isSome && tF2.isSome && (← cF1.established.get), true),
    (s!"F1-b ... two records added and none dropped ({before.length} -> {after.length})",
      after.length == before.length + 2 && before.all (after.contains ·), true),
    (s!"F1-b ... the first token still serves -> 200 (got {e1b})", e1b.1 == 200, true) ])

/-- F3 (DRAFT 1's naming): every root for the identity through the records, and nothing else. -/
def fF3Cases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let now ← EntityCore.Net.nowMs ()
  let S : UInt64 := UInt64.ofNat EntityCore.Capability.SKEW_S_MS
  let (o1, t1?, c1) ← fAuth p clientSelf "f3-a"
  let (_, t2?, _) ← fAuth p clientSelf "f3-b"
  let oR ← EntityCore.Peer.connectRenew p c1
  let t4? := (bytesField oR.result "token").bind (fun h => (oR.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  let some t1 := t1? | return [("F3 antecedent: authenticate delivers a token", false, true)]
  let some t2 := t2? | return [("F3 antecedent: a second authenticate delivers a token", false, true)]
  let some t4 := t4? | return [("F3 antecedent: renew delivers a token", false, true)]
  let (aR, t3?, _) ← kdRequest p t1 o1.included ["echo"]
  let some t3 := t3? | return [(s!"F3 antecedent: request mints (got {aR})", false, true)]
  let echoG := gV ["system/validate/echo"] [] ["echo"]
  let (xp, _) := EntityCore.Peer.mintTokenAt p (now - 20 * S) clientSelf.identityHash none (some (now - 10 * S)) [echoG]
  let _ ← EntityCore.Peer.recordIssuance p xp
  let (rv, _) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none none [echoG, gV ["f3"] [] ["rv"]]
  let _ ← EntityCore.Peer.recordIssuance p rv
  fMark p rv.hash
  let (oth, _) := EntityCore.Peer.mintTokenAt p now ySelf.identityHash none none [echoG]
  let _ ← EntityCore.Peer.recordIssuance p oth
  let r ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash (← EntityCore.Net.nowMs ())
  let n := r.roots.length
  pure [
    ("F3-a names T1 (authenticate)", fNames r t1.hash, true),
    ("F3-a names T2 (a second authenticate)", fNames r t2.hash, true),
    ("F3-a names T4 (renew)", fNames r t4.hash, true),
    ("F3-a names T3 (request)", fNames r t3.hash, true),
    -- INVERTED 2026-12-07 (K-07f K2, -F Amendment 3 F10: the naming reads no clock).
    ("F3-a names an EXPIRED root too (F10)", fNames r xp.hash, true),
    ("F3-a does not name a revoked root", fNames r rv.hash, false),
    ("F3-a does not name another identity's root", fNames r oth.hash, false),
    (s!"F3-a names exactly those five (got {n})", n == 5, true) ]

/-- F3 fails closed: what it cannot judge is an error, never a skip — records and stored
entries alike. -/
def fF3ClosedCases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let now ← EntityCore.Net.nowMs ()
  let echoG := gV ["system/validate/echo"] [] ["echo"]
  let id := clientSelf.identityHash
  let (a, _) := EntityCore.Peer.mintTokenAt p now id none none [echoG]
  let (b, _) := EntityCore.Peer.mintTokenAt p now id none none [echoG, gV ["f3c"] [] ["b"]]
  let _ ← EntityCore.Peer.recordIssuance p a
  let _ ← EntityCore.Peer.recordIssuance p b
  let ok0 ← EntityCore.Peer.issuedRootsFor p id now
  -- a record whose path names one root and whose binding is another
  EntityCore.Store.bind p.store (kdIssued p a.hash) b
  let e1 ← EntityCore.Peer.issuedRootsFor p id now
  EntityCore.Store.bind p.store (kdIssued p a.hash) a
  -- a record naming no grantee
  let odd := make "system/capability/token" (.map [(.text "granter", .bytes p.identity.identityHash),
    (.text "grants", .array [echoG]), (.text "created_at", .uint 5)])
  EntityCore.Store.bind p.store (kdIssued p odd.hash) odd
  let e2 ← EntityCore.Peer.issuedRootsFor p id now
  EntityCore.Store.unbind p.store (kdIssued p odd.hash)
  -- a record read that fails
  EntityCore.Store.injectFaults p.store { readFail := ["/" ++ p.localPeer ++ "/system/capability/issued/"] }
  let e3 ← EntityCore.Peer.issuedRootsFor p id now
  EntityCore.Store.injectFaults p.store {}
  -- a stored entry carrying minted_under whose root names no grantee (the chain resolves and
  -- is live, so the predicate does not refuse it: it is judged, and cannot be)
  EntityCore.Store.putEntity p.store odd
  let stored := make "system/capability/token" (.map [(.text "minted_under", .bytes odd.hash), (.text "created_at", .uint 6)])
  EntityCore.Store.bind p.store (grantPathFor p.localPeer "app/f3c") stored
  let e4 ← EntityCore.Peer.issuedRootsFor p id now
  EntityCore.Store.unbind p.store (grantPathFor p.localPeer "app/f3c")
  -- a stored entry read that fails (the grants/ and policy/ prefixes are both read)
  EntityCore.Store.injectFaults p.store { readFail := ["/" ++ p.localPeer ++ "/system/capability/grants/"] }
  let e5 ← EntityCore.Peer.issuedRootsFor p id now
  EntityCore.Store.injectFaults p.store { readFail := ["/" ++ p.localPeer ++ "/system/capability/policy/"] }
  let e6 ← EntityCore.Peer.issuedRootsFor p id now
  EntityCore.Store.injectFaults p.store {}
  -- a stored entry whose minted_under link does not resolve is an ERROR (-F Am. 2 F9, §11.3:
  -- "an entry ... whose chain does not resolve, still fails the naming closed").
  -- BEFORE (Amendment 1 build, until 2026-12-07): the shared predicate refused it and the
  -- naming SKIPPED it — this row asserted "skipped, not an error" and named `a` beside it.
  let dangling := make "system/capability/token" (.map [(.text "minted_under", .bytes (k32H0 32 0x3d)), (.text "created_at", .uint 7)])
  EntityCore.Store.bind p.store (grantPathFor p.localPeer "app/f3d") dangling
  let s7 ← EntityCore.Peer.issuedRootsFor p id now
  pure [
    -- RE-DERIVED 2026-12-07 (K-07i, -F Amendment 5 F14): what cannot be judged makes the naming
    -- INCOMPLETE, never a skip (BEFORE: an error, and no roots).
    ("F3-c control: two recorded roots -> named, complete", fNames ok0 a.hash && fNames ok0 b.hash && !fIsErr ok0, true),
    ("F3-c a record binding another root -> incomplete, not a skip", fIsErr e1, true),
    ("F3-c a record naming no grantee -> incomplete", fIsErr e2, true),
    ("F3-c a record read that fails -> incomplete", fIsErr e3, true),
    ("F3-c a stored minted_under entry whose root names no grantee -> incomplete (§10.2)", fIsErr e4, true),
    ("F3-c a stored handler grant that cannot be read -> incomplete (§10.2)", fIsErr e5, true),
    ("F3-c a stored policy entry that cannot be read -> incomplete (§10.2)", fIsErr e6, true),
    ("F3-c a stored entry whose minted_under does not resolve -> incomplete, not a skip (F9)",
      fIsErr s7, true) ]

/-- F3 widened (§10.2) and F6 (§10.1): R registers a handler and configures an entry under T1;
T1's record is dropped; T1 is still named, through the stored chains, and both readers of a
stored `minted_under` entry agree that the drop ends nothing. -/
def fF3WCases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  let id := clientSelf.identityHash
  -- (1) a handler alone
  let pH ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let (oH, tH?, _) ← fAuth pH clientSelf "f3w-h"
  let some tH := tH? | return [("F3-w antecedent: authenticate delivers a token", false, true)]
  let rgH ← fRegister pH clientSelf tH oH.included "app/f3w"
  EntityCore.Store.unbind pH.store (kdIssued pH tH.hash)
  let nH ← EntityCore.Peer.issuedRootsFor pH id (← EntityCore.Net.nowMs ())
  rows := rows ++ [
    (s!"F3-w antecedent: register under T1 -> 200 (got {rgH})", rgH.1 == 200, true),
    ("F3-w T1's record dropped, a handler registered under it -> T1 still named (the stored chain)",
      fNames nH tH.hash, true) ]
  -- (2) a policy entry alone
  let pE ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let (oE, tE?, _) ← fAuth pE clientSelf "f3w-e"
  let some tE := tE? | return rows ++ [("F3-w antecedent: authenticate delivers a token", false, true)]
  let cfE ← fConfigure pE clientSelf tE oE.included ySelf.peerId [gV ["app/f3e"] ["*"] ["run"]]
  let nE0 ← EntityCore.Peer.issuedRootsFor pE id (← EntityCore.Net.nowMs ())
  EntityCore.Store.unbind pE.store (kdIssued pE tE.hash)
  let nE ← EntityCore.Peer.issuedRootsFor pE id (← EntityCore.Net.nowMs ())
  fMark pE tE.hash
  let nEr ← EntityCore.Peer.issuedRootsFor pE id (← EntityCore.Net.nowMs ())
  rows := rows ++ [
    (s!"F3-w antecedent: configure under T1 -> 200 (got {cfE})", cfE.1 == 200, true),
    ("F3-w record held AND an entry rests on T1 -> T1 named exactly once (deduplicated by root hash)",
      fCount nE0 tE.hash == 1, true),
    ("F3-w T1's record dropped, an entry configured under it -> T1 still named", fNames nE tE.hash, true),
    ("F3-w control: T1 revoked -> no longer named, and no error (the ROOT filter refuses it, F9)",
      !fIsErr nEr && !fNames nEr tE.hash, true) ]
  -- (3) F6: both readers of a stored minted_under entry, on one dropped root record.
  let pA ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let (oA, tA?, _) ← fAuth pA clientSelf "f6-a"
  let some tA := tA? | return rows ++ [("F6 antecedent: authenticate delivers a token", false, true)]
  let _ ← fRegister pA clientSelf tA oA.included "app/f6"
  let _ ← fConfigure pA clientSelf tA oA.included ySelf.peerId [gV ["app/f6"] ["*"] ["run"]]
  let readers : IO (Bool × Bool) := do
    let now ← EntityCore.Net.nowMs ()
    let g ← EntityCore.Peer.validateOwnGrantAt pA (localAbs pA "app/f6") now
    let entry ← EntityCore.Store.getAt pA.store (localAbs pA ("system/capability/policy/" ++ ySelf.peerId))
    let live ← match entry with
      | some e => EntityCore.Peer.policyEntryLive pA e now
      | none => pure false
    pure ((match g with | .ok (some _) => true | _ => false), live)
  let held ← readers
  EntityCore.Store.unbind pA.store (kdIssued pA tA.hash)
  let dropped ← readers
  fMark pA tA.hash
  let revoked ← readers
  rows := rows ++ [
    (s!"F6-r antecedent: both readers accept the entries while the record is held (got {held})", held == (true, true), true),
    (s!"F6-r T1's record dropped -> the handler grant (dispatch) AND the policy entry (resolution) both still accept (got {dropped})",
      dropped == (true, true), true),
    (s!"F6-r control: T1 revoked -> both refuse (got {revoked})", revoked == (false, false), true) ]
  pure rows

/-- F-7 and F-8 (-F §10.3), in process through raw dispatch and the real connect handler.
R = clientSelf, Q = ySelf, the peer operator O = aSelf (the open `default` entry covers it). -/
def fF78Setup : IO (Option (EntityCore.Peer.Peer × Entity × List (ByteArray × Entity) × Nat × Nat)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let (o1, t1?, _) ← fAuth p clientSelf "f7-r"
  let some t1 := t1? | return none
  let rg ← fRegister p clientSelf t1 o1.included "app/f7"
  let cf ← fConfigure p clientSelf t1 o1.included ySelf.peerId [gV ["app/f7"] ["*"] ["run"]]
  -- as a peer operator: drop T1's issuance record
  EntityCore.Store.unbind p.store (kdIssued p t1.hash)
  pure (some (p, t1, o1.included, rg.1, cf.1))

def fFloorOnly (t : Option Entity) : Bool :=
  match fGrantsOf t with
  | some g => fValEq g (.array EntityCore.Peer.discoveryFloor)
  | none => false

def fF7Cases : IO (List (String × Bool × Bool)) := do
  let some (p, t1, inc1, rg, cf) ← fF78Setup | return [("F-7 antecedent: authenticate delivers a token", false, true)]
  let (oQ, tQ?, _) ← fAuth p ySelf "f7-q"
  let some tQ := tQ? | return [(s!"F-7 antecedent: Q authenticates (got {oQ.status})", false, true)]
  let (d1, _) ← fSend p ySelf tQ oQ.included "app/f7" "run"
  let (t1p, _) ← fSend p clientSelf t1 inc1 "system/validate/echo" "echo"
  -- control: revoke T1, as the operator
  let (oO, tO?, _) ← fAuth p aSelf "f7-o"
  let some tO := tO? | return [(s!"F-7 antecedent: the operator authenticates (got {oO.status})", false, true)]
  let rv ← fRevoke p aSelf tO oO.included t1.hash
  let (d2, _) ← fSend p ySelf tQ oQ.included "app/f7" "run"
  let (_, tQ2?, _) ← fAuth p ySelf "f7-q2"
  pure [
    (s!"F-7 antecedent: under T1, R registers a handler and configures Q's entry -> 200, 200 (got {rg}, {cf})",
      rg == 200 && cf == 200, true),
    (s!"F-7 T1's record dropped: Q authenticates and receives the entry's grants (got {oQ.status})",
      oQ.status == 200 && !fFloorOnly tQ? && tQ?.isSome, true),
    (s!"F-7 ... a dispatch through R's handler is SERVED -> 200 (got {d1})", d1.1 == 200, true),
    (s!"F-7 ... T1 itself presented -> 403 capability_denied (§5.2 step 4b; got {t1p})", kdIs t1p 403 "capability_denied", true),
    (s!"F-7 control: revoke T1 -> 200 (got {rv})", rv.1 == 200, true),
    (s!"F-7 control: ... the dispatch through the handler -> 403 permission_denied (got {d2})", kdIs d2 403 "permission_denied", true),
    ("F-7 control: ... Q authenticates and receives the floor only", fFloorOnly tQ2?, true) ]

def fF8Cases : IO (List (String × Bool × Bool)) := do
  let some (p, t1, _, rg, cf) ← fF78Setup | return [("F-8 antecedent: authenticate delivers a token", false, true)]
  let (oQ, tQ?, _) ← fAuth p ySelf "f8-q"
  let some tQ := tQ? | return [(s!"F-8 antecedent: Q authenticates (got {oQ.status})", false, true)]
  let (d0, _) ← fSend p ySelf tQ oQ.included "app/f7" "run"
  -- the withdrawal of R: the policy write (R's entry empty), then `revoke` of every root the
  -- peer names for R (F3, its exposure: `issuedRootsFor`)
  let (oO, tO?, _) ← fAuth p aSelf "f8-o"
  let some tO := tO? | return [(s!"F-8 antecedent: the operator authenticates (got {oO.status})", false, true)]
  let wr ← fConfigure p aSelf tO oO.included clientSelf.peerId []
  let named ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash (← EntityCore.Net.nowMs ())
  let roots := named.roots
  let mut allRevoked := true
  for r in roots do
    let a ← fRevoke p aSelf tO oO.included r.hash
    if a.1 != 200 then allRevoked := false
  let (d1, _) ← fSend p ySelf tQ oQ.included "app/f7" "run"
  let (_, tQ2?, _) ← fAuth p ySelf "f8-q2"
  let (_, tR?, _) ← fAuth p clientSelf "f8-r2"
  pure [
    (s!"F-8 antecedent: F-7's setup and drop; the handler serves before the withdrawal -> 200 (got {rg}, {cf}, {d0})",
      rg == 200 && cf == 200 && d0.1 == 200, true),
    (s!"F-8 the policy write: R's entry empty -> 200 (got {wr})", wr.1 == 200, true),
    ("F-8 the peer names T1 for R though its record is gone", fNames named t1.hash, true),
    (s!"F-8 ... and every root named is revoked -> 200 each ({roots.length} named)", allRevoked && !roots.isEmpty, true),
    (s!"F-8 the dispatch through R's handler -> 403 permission_denied (got {d1})", kdIs d1 403 "permission_denied", true),
    ("F-8 Q authenticates and receives the floor only", fFloorOnly tQ2?, true),
    ("F-8 control: a later authenticate by R delivers the floor only", fFloorOnly tR?, true) ]

/-- -E E2a/E2b, E3, E7 and -A R8. -/
def fRoundCases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  -- E2a: each equal to the oracle's render of the spec's §3.7 block (the go pilot's pins).
  let hH := r12TypeHash "system/handler"
  let hM := r12TypeHash "system/handler/manifest"
  -- E2b: the published system/handler interface declares unregister's input primitive/any.
  let iface ← EntityCore.Store.getAt p.store (localAbs p "system/handler/system/handler")
  let unregIn := (iface.bind (fun e => field e "operations")).bind (fun ops => mapGet ops "unregister")
    |>.bind (fun s => mapGet s "input_type")
  let (o, t?, _) ← fAuth p clientSelf "fr-a"
  let some t := t? | return [("E antecedent: authenticate delivers a token", false, true)]
  let inc := o.included
  -- E3: a deletion marker put at a path is an ordinary binding, and a listing shows it.
  let (pm, _) ← kdPut p t inc "app/e3/gone" (some (make "system/deletion-marker" (.map [])))
  let (ph, _) ← kdPut p t inc "app/e3/here" (some (make "app/note" (.map [])))
  let (lg, lr) ← kdGet p t inc "app/e3/"
  let listed := match lr with | some r => p41Entries r | none => []
  -- E7: put / register / unregister at a single target ending in `/`.
  let note := make "app/note" (.map [(.text "n", .uint 7)])
  let (p7, _) ← kdPut p t inc "app/e7/" (some note)
  let b7 ← m11Bound p "app/e7"
  let (p7c, _) ← kdPut p t inc "app/e7" (some note)
  let (g7, _) ← kdGet p t inc "app/"
  let reg := make "system/handler/register-request" (.map [(.text "manifest", .map
    [(.text "name", .text "app/e7h"), (.text "operations", .map [])])])
  let (r7, _) ← fSend p clientSelf t inc "system/handler" "register" reg (some (targetsV ["system/handler/app/e7h/"]))
  let (u7, _) ← fSend p clientSelf t inc "system/handler" "unregister" (make "primitive/any" (.map []))
    (some (targetsV ["system/handler/app/e7h/"]))
  -- R8: request with ttl_ms 0 is an empty interval: 403 capability_expired, nothing recorded.
  let n0 ← fRecCount p
  let params := make "system/capability/request" (.map
    [(.text "grants", .array [gV ["system/validate/echo"] [] ["echo"]]), (.text "ttl_ms", .uint 0)])
  let (r8, r8r) ← fSend p clientSelf t inc "system/capability" "request" params
  let n1 ← fRecCount p
  let r8tok := match r8r with
    | some e => e.included.any (fun kv => kv.2.typ == "system/capability/token")
    | none => false
  let params2 := make "system/capability/request" (.map
    [(.text "grants", .array [gV ["system/validate/echo"] [] ["echo"]]), (.text "ttl_ms", .uint 60000)])
  let (r8c, _) ← fSend p clientSelf t inc "system/capability" "request" params2
  pure [
    (s!"E2a system/handler is §3.7's block: ff85b74c… (got {hH})",
      hH == "00ff85b74c69279650e303b920b324fc3828e54ac0594ec58341e60a6884641719", true),
    (s!"E2a system/handler/manifest is §3.7's block: c4b837b7… (got {hM})",
      hM == "00c4b837b77021974766bf7b96b554a553919816ecc431b71914927df577e971e9", true),
    ("E2a the manifest type declares no extends",
      ((EntityCore.TypeDefs.coreTypes.lookup "system/handler/manifest").bind (fun d => mapGet d "extends")).isNone, true),
    ("E2b system/handler's interface: unregister's input_type is primitive/any",
      (match unregIn with | some (.text "primitive/any") => true | _ => false), true),
    (s!"E3 antecedent: put a deletion marker and a control -> 200, 200 (got {pm}, {ph})", pm.1 == 200 && ph.1 == 200, true),
    (s!"E3 the listing shows the marker-bound path (got {lg} {listed})", lg.1 == 200 && listed.contains "gone", true),
    ("E3 control: ... and the ordinary binding", listed.contains "here", true),
    (s!"E7 put at a trailing / -> 400 malformed_resource (got {p7})", kdIs p7 400 "malformed_resource", true),
    ("E7 ... and nothing is bound", b7, false),
    (s!"E7 control: put at the concrete path -> 200 (got {p7c})", p7c.1 == 200, true),
    (s!"E7 control: tree:get at a trailing / is still a listing -> 200 (got {g7})", g7.1 == 200, true),
    (s!"E7 register at a trailing / -> 400 malformed_resource (got {r7})", kdIs r7 400 "malformed_resource", true),
    (s!"E7 unregister at a trailing / -> 400 malformed_resource (got {u7})", kdIs u7 400 "malformed_resource", true),
    (s!"R8 request ttl_ms 0 -> 403 capability_expired (got {r8})", kdIs r8 403 "capability_expired", true),
    (s!"R8 ... no token delivered and nothing recorded (records {n0} -> {n1})", !r8tok && n0 == n1, true),
    (s!"R8 control: request ttl_ms 60000 -> 200 (got {r8c})", r8c.1 == 200, true) ]

def fCases : IO (List (String × Bool × Bool)) := do
  pure ((← fF1Cases) ++ (← fF3Cases) ++ (← fF3ClosedCases) ++ (← fF3WCases) ++ (← fF7Cases)
    ++ (← fF8Cases) ++ (← fRoundCases))


-- ════════════════════════════════════════════════════════════════════════════════
-- core -G DRAFT 1 G1 (PROPOSAL-POST-0.8.4-G, 2026-12-07) and -F Amendment 2 (§11: F8 verified,
-- F9 built), in process through raw dispatch and the real connect handler.
--
--   G1 (§4) `checkPathPermission` matches `peers` (absent: {include: [local]}) against the
--      LOCAL peer, in the same grant, after `operations` and before `resources`, by
--      `peersMatch`. Every path decision here calls it: `checkCallerPath` (row 1, principal and
--      serve-bound ceiling), the listing filter (`entryVisible` → `callerPathAllowed`, entries
--      AND `count`), row 2 (`ownWriteOk`). → G-1, G-2, G-3, G-4
--   G-2/G-3 AS WRITTEN (a `get`/`put` of app/secret with `resource` OMITTED) HAVE NO ADDRESS
--      HERE: EXTENSION-TREE §2.2a makes `get` with `resource` absent the ROOT LISTING and `put`
--      resource-REQUIRED (400 path_required), and this tree handler reads no URI suffix. So the
--      omitted form is driven as the root listing of a token whose B covers a ROOT-LEVEL entry
--      (G-2r), the named forms are driven through dispatch (403 at check_permission, both
--      readings), and the check that would be the sole enforcement is driven at the handler's
--      own call (`callerPathAllowed`, row 1 with the serve bound) for get and put (G-2p, G-3p).
--   F9 (§11.3) `issuedRootsFor` walks every stored `minted_under` entry to its root whatever
--      the state of its chain's other links; an unresolvable one is an ERROR. → F-10, and the
--      inverted F3-c row above.
--   F7 (§11.1) a withdrawal of a delegate ends nothing a delegator's root carries. → F-9
-- PLANTS (2026-12-07), one at a time, each restored; unplanted 2635 / 0 fail:
--   (a) the G1 condition deleted from checkPathPermission → 6 fail: G-1, G-2r, G-2p, G-3p (the
--       B-peers-Q arm), G-4 at checkPathPermission, G-4 at ownWriteOk. The named G-2/G-3 rows
--       stay green under it: check_permission refuses them at dispatch on either reading.
--   (b) F9's skip put back (`storedAuthorityVerdict` in issuedRootsFor) → 2 fail: F-10's
--       "L revoked ... still includes T1", and F3-c's inverted unresolvable-entry row.
-- ════════════════════════════════════════════════════════════════════════════════

/-- Q: a canonical peer-id other than the local peer's. -/
def gQ : String := zSelf.peerId

/-- A token `byK` makes for `to` under `parent` — a §5.5 delegation link, signed by `byK`. -/
def gChild (byK : EntityCore.Identity.Self) (to parent : ByteArray) (grants : List Value)
    (now : UInt64) : Entity × Entity :=
  let t := make "system/capability/token" (.map [(.text "granter", .bytes byK.identityHash),
    (.text "grantee", .bytes to), (.text "grants", .array grants), (.text "created_at", .uint now),
    (.text "parent", .bytes parent)])
  (t, EntityCore.Identity.signEntity byK t)

/-- A `system/tree` grant over `res` minus `resEx`, `ops`, `peers` absent when `none`. -/
def gGrant (res resEx : List String) (peers : Option (List String))
    (ops : List String := ["get", "put"]) : Value :=
  .map ([(.text "handlers", scopeV ["system/tree"] []), (.text "resources", scopeV res resEx),
         (.text "operations", scopeV ops [])]
        ++ (match peers with | some p => [(.text "peers", scopeV p [])] | none => []))

/-- §1's token, built by delegation: a recorded root this peer issued to `clientSelf` whose
`peers` is `*` (it covers Q), and `clientSelf`'s self-delegated child carrying `grants`. -/
def gToken (p : EntityCore.Peer.Peer) (grants : List Value) :
    IO (Entity × List (ByteArray × Entity)) := do
  let (root, rootSig) ← EntityCore.Peer.mintToken p clientSelf.identityHash none
    [EntityCore.Peer.grantV ["system/tree"] ["/*/*"] ["get", "put"] (some ["*"])]
  let _ ← EntityCore.Peer.recordIssuance p root
  let (child, childSig) := gChild clientSelf clientSelf.identityHash root.hash grants (← EntityCore.Net.nowMs ())
  pure (child, [(root.hash, root), (rootSig.hash, rootSig), (childSig.hash, childSig),
    (p.identity.identityHash, p.identity.peerEntity)])

def gCountOf (r : Option Envelope) : Option Nat :=
  r.bind (fun e => (field e.root "result").bind ofCbor |>.bind (fun x => uintField x "count") |>.map (·.toNat))

def gEntriesOf (r : Option Envelope) : List String := match r with | some e => p41Entries e | none => []

def gNote (n : Nat) : Entity := make "app/note" (.map [(.text "n", .uint (UInt64.ofNat n))])

def gPutParams (x : Entity) : Entity :=
  make "system/tree/put-request" (.map [(.text "entity", .map [(.text "type", .text x.typ),
    (.text "data", x.data), (.text "content_hash", .bytes x.hash)])])

/-- One arm of G-1..G-3: B's `peers` = `bPeers`. -/
def gArm (bPeers : Option (List String)) :
    IO ((Nat × String) × List String × Option Nat × (Nat × String) × Bool × Bool × (Nat × String) × Bool
        × (Nat × String) × List String × Option Nat × (Nat × String)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let P := "/" ++ p.localPeer
  EntityCore.Store.bind p.store (P ++ "/app/secret") (gNote 1)
  EntityCore.Store.bind p.store (P ++ "/app/open") (gNote 2)
  EntityCore.Store.bind p.store (P ++ "/secret") (gNote 3)
  -- §1's token: A = app and under it minus app/secret, peers absent; B = app/secret only.
  let (t1, inc1) ← gToken p [gGrant [P ++ "/app", P ++ "/app/*"] [P ++ "/app/secret"] none,
                             gGrant [P ++ "/app/secret"] [] bPeers]
  let (lA, lR) ← fSend p clientSelf t1 inc1 "system/tree" "get" EntityCore.Wire.emptyParams (some (targetsV ["app/"]))
  let (gN, _) ← fSend p clientSelf t1 inc1 "system/tree" "get" EntityCore.Wire.emptyParams (some (targetsV ["app/secret"]))
  -- the handler's own path check (row 1: principal + serve bound), the call that is the sole
  -- enforcement when `resource` is omitted
  let ctx : EntityCore.Peer.DispatchCtx :=
    { exec := tExec "g" (P ++ "/system/tree") "get" EntityCore.Wire.emptyParams clientSelf.identityHash (some t1.hash),
      callerCap := some t1, pattern := "system/tree", granterPeer := some clientSelf.peerId }
  let pg ← EntityCore.Peer.callerPathAllowed p ctx "get" (P ++ "/app/secret")
  let pp ← EntityCore.Peer.callerPathAllowed p ctx "put" (P ++ "/app/secret")
  let h0 ← EntityCore.Store.hashAt p.store (P ++ "/app/secret")
  let (pN, _) ← fSend p clientSelf t1 inc1 "system/tree" "put" (gPutParams (gNote 9)) (some (targetsV ["app/secret"]))
  let h1 ← EntityCore.Store.hashAt p.store (P ++ "/app/secret")
  let unchanged := match h0, h1 with | some a, some b => baEq a b | _, _ => false
  let (pO, _) ← fSend p clientSelf t1 inc1 "system/tree" "put" (gPutParams (gNote 8)) none
  -- G-2r: the ROOT listing (`resource` omitted) of a token whose B covers a root-level entry
  let (t2, inc2) ← gToken p [gGrant ["/*/*"] [P ++ "/secret"] none, gGrant [P ++ "/secret"] [] bPeers]
  let (rA, rR) ← fSend p clientSelf t2 inc2 "system/tree" "get" EntityCore.Wire.emptyParams none
  pure (lA, gEntriesOf lR, gCountOf lR, gN, pg, pp, pN, unchanged, pO, gEntriesOf rR, gCountOf rR, rA)

def gG13Cases : IO (List (String × Bool × Bool)) := do
  let mut rows : List (String × Bool × Bool) := []
  for (lbl, bp, denied) in [("B peers {include:[Q]}", some [gQ], true), ("control: B peers absent", none, false),
                             ("control: B peers {include:[\"*\"]}", some ["*"], false)] do
    let (lA, ents, cnt, gN, pg, pp, pN, unchanged, pO, rEnts, rCnt, rA) ← gArm bp
    let listedOk := lA.1 == 200 && cnt == some ents.length && ents.contains "open"
    let rootOk := rA.1 == 200 && rCnt == some rEnts.length && rEnts.contains "app"
    rows := rows ++ [
      (s!"G-1 {lbl}: listing of app -> 200, `open` listed, count = the entries shown (got {lA} {ents} count {cnt})", listedOk, true),
      (s!"G-1 {lbl}: ... `secret` listed", ents.contains "secret", !denied),
      (s!"G-2r {lbl}: get with resource OMITTED (the root listing) -> 200, count = the entries shown (got {rA} {rEnts} count {rCnt})", rootOk, true),
      (s!"G-2r {lbl}: ... the root-level `secret` listed", rEnts.contains "secret", !denied),
      (s!"G-2p {lbl}: the tree's path check (check_caller_path) on get of app/secret allows", pg, !denied),
      (s!"G-3p {lbl}: the tree's path check (check_caller_path) on put of app/secret allows", pp, !denied),
      (s!"G-2 {lbl}: get of app/secret, resource named -> {if denied then "403 capability_denied" else "200"} (got {gN})",
        if denied then kdIs gN 403 "capability_denied" else gN.1 == 200, true),
      (s!"G-3 {lbl}: put to app/secret, resource named -> {if denied then "403 capability_denied, binding unchanged" else "200, written"} (got {pN})",
        if denied then kdIs pN 403 "capability_denied" && unchanged else pN.1 == 200 && !unchanged, true),
      (s!"G-3 {lbl}: put with resource omitted -> 400 path_required (put is resource-REQUIRED here: no path is addressed) (got {pO})",
        kdIs pO 400 "path_required", true) ]
  pure rows

/-- G-4: row 2, in process — a handler grant whose only grant covering the path has
`peers: {include: [Q]}` → DENY; at `checkPathPermission` and at the row-2 site (`ownWriteOk`). -/
def gG4Cases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let P := "/" ++ p.localPeer
  let path := P ++ "/app/g4/x"
  let tok (bp : Option (List String)) : Entity :=
    make "system/capability/token" (.map [(.text "granter", .bytes p.identity.identityHash),
      (.text "grants", .array [gGrant [P ++ "/other/*"] [] none ["put"], gGrant [P ++ "/app/g4/*"] [] bp ["put"]])])
  let own (bp : Option (List String)) : IO Bool := do
    EntityCore.Store.bind p.store (grantPathFor p.localPeer "app/g4h") (tok bp)
    EntityCore.Peer.ownWriteOk p "app/g4h" path
  let oQ ← own (some [gQ])
  let oA ← own none
  let oS ← own (some ["*"])
  let oL ← own (some [p.localPeer])
  pure [
    ("G-4 check_path_permission: the only covering grant has peers {include:[Q]} -> DENY",
      checkPathPermission p.localPeer "put" path (tok (some [gQ])) "system/tree", false),
    ("G-4 control: peers absent -> ALLOW", checkPathPermission p.localPeer "put" path (tok none) "system/tree", true),
    ("G-4 control: peers {include:[\"*\"]} -> ALLOW", checkPathPermission p.localPeer "put" path (tok (some ["*"])) "system/tree", true),
    ("G-4 control: peers {include:[local]} -> ALLOW", checkPathPermission p.localPeer "put" path (tok (some [p.localPeer])) "system/tree", true),
    ("G-4 control: peers {include:[\"garbage\"]} -> DENY (unreadable, §3.6)",
      checkPathPermission p.localPeer "put" path (tok (some ["garbage"])) "system/tree", false),
    ("G-4 row 2 (ownWriteOk, the handler's own grant): peers {include:[Q]} -> DENY", oQ, false),
    ("G-4 row 2 control: peers absent -> ALLOW", oA, true),
    ("G-4 row 2 control: peers {include:[\"*\"]} -> ALLOW", oS, true),
    ("G-4 row 2 control: peers {include:[local]} -> ALLOW", oL, true) ]

/-- F-10 (§11.4): R holds T1; R delegates L from T1 to Z; Z registers a handler under L; T1's
record is dropped; L is revoked (the entry is refused by its readers); the naming for R still
includes T1. Controls: named before the revoke of L; not named after a revoke of T1. -/
def gF10Cases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let (o1, t1?, _) ← fAuth p clientSelf "f10-r"
  let some t1 := t1? | return [("F-10 antecedent: authenticate delivers a token", false, true)]
  let (l, lSig) := gChild clientSelf zSelf.identityHash t1.hash EntityCore.Peer.openGrantsScope (← EntityCore.Net.nowMs ())
  let incZ := o1.included ++ [(l.hash, l), (lSig.hash, lSig), (clientSelf.identityHash, clientSelf.peerEntity)]
  let rg ← fRegister p zSelf l incZ "app/f10"
  let pat := localAbs p "app/f10"
  let liveOf : IO Bool := do
    match ← EntityCore.Peer.validateOwnGrantAt p pat (← EntityCore.Net.nowMs ()) with
    | .ok (some _) => pure true
    | _ => pure false
  let live0 ← liveOf
  EntityCore.Store.unbind p.store (kdIssued p t1.hash)
  let n0 ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash (← EntityCore.Net.nowMs ())
  fMark p l.hash
  let live1 ← liveOf
  let n1 ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash (← EntityCore.Net.nowMs ())
  fMark p t1.hash
  let n2 ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash (← EntityCore.Net.nowMs ())
  pure [
    (s!"F-10 antecedent: Z registers a handler under L (R's delegation from T1) -> 200, and its grant is live (got {rg})",
      rg.1 == 200 && live0, true),
    ("F-10 control: T1's record dropped, L unrevoked -> T1 named (the stored chain entry -> L -> T1)", fNames n0 t1.hash, true),
    ("F-10 antecedent: L revoked -> the handler grant's reader refuses it", live1, false),
    ("F-10 L revoked, T1's record dropped -> the naming for R still includes T1, no error (F9)",
      !fIsErr n1 && fNames n1 t1.hash, true),
    ("F-10 control: T1 itself revoked -> T1 no longer named, and no error", !fIsErr n2 && !fNames n2 t1.hash, true) ]

/-- F-9 (§11.4, F7), in process: S holds T_S and delegates L to R; R registers a handler under
L. A withdrawal of R leaves the handler served; a `revoke` of L, or a withdrawal of S, ends it.
S = clientSelf, R = zSelf, the operator O = aSelf (the open `default` entry covers it). -/
def gF9Setup : IO (Option (EntityCore.Peer.Peer × Entity × Entity × List (ByteArray × Entity) × Nat × (Nat × String))) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let (oS, tS?, _) ← fAuth p clientSelf "f9-s"
  let some tS := tS? | return none
  let (l, lSig) := gChild clientSelf zSelf.identityHash tS.hash EntityCore.Peer.openGrantsScope (← EntityCore.Net.nowMs ())
  let incR := oS.included ++ [(l.hash, l), (lSig.hash, lSig), (clientSelf.identityHash, clientSelf.peerEntity)]
  let rg ← fRegister p zSelf l incR "app/f9"
  let (oO, tO?, _) ← fAuth p aSelf "f9-o"
  let some tO := tO? | return none
  let (d0, _) ← fSend p aSelf tO oO.included "app/f9" "run"
  pure (some (p, tS, l, oO.included ++ [(tO.hash, tO)], rg.1, d0))

/-- The withdrawal of `who`: the policy write (its entry empty), then `revoke` of every root the
peer names for it (`issuedRootsFor`, F3). Answers (write, named, every revoke 200). -/
def gWithdraw (p : EntityCore.Peer.Peer) (tO : Entity) (incO : List (ByteArray × Entity))
    (who : EntityCore.Identity.Self) : IO ((Nat × String) × EntityCore.Peer.IssuedRoots × Bool) := do
  let wr ← fConfigure p aSelf tO incO who.peerId []
  let named ← EntityCore.Peer.issuedRootsFor p who.identityHash (← EntityCore.Net.nowMs ())
  let mut all := true
  for r in named.roots do
    if (← fRevoke p aSelf tO incO r.hash).1 != 200 then all := false
  pure (wr, named, all)

def gF9Cases : IO (List (String × Bool × Bool)) := do
  let tOf (inc : List (ByteArray × Entity)) : Option Entity := inc.getLast?.map (·.2)
  -- the row: a withdrawal of R
  let some (p, tS, _, incO, rg, d0) ← gF9Setup | return [("F-9 antecedent: authenticate delivers a token", false, true)]
  let some tO := tOf incO | return [("F-9 antecedent: the operator's token", false, true)]
  let (wr, named, all) ← gWithdraw p tO incO zSelf
  let (d1, _) ← fSend p aSelf tO incO "app/f9" "run"
  -- control 1: a revoke of L
  let some (p2, _, l2, incO2, _, d02) ← gF9Setup | return [("F-9 antecedent (control 1)", false, true)]
  let some tO2 := tOf incO2 | return [("F-9 antecedent: the operator's token (control 1)", false, true)]
  let rv ← fRevoke p2 aSelf tO2 incO2 l2.hash
  let (d2, _) ← fSend p2 aSelf tO2 incO2 "app/f9" "run"
  -- control 2: a withdrawal of S
  let some (p3, tS3, _, incO3, _, d03) ← gF9Setup | return [("F-9 antecedent (control 2)", false, true)]
  let some tO3 := tOf incO3 | return [("F-9 antecedent: the operator's token (control 2)", false, true)]
  let (wr3, named3, all3) ← gWithdraw p3 tO3 incO3 clientSelf
  let (d3, _) ← fSend p3 aSelf tO3 incO3 "app/f9" "run"
  pure [
    (s!"F-9 antecedent: R registers a handler under L (S's delegation from T_S) -> 200, served -> 200 (got {rg}, {d0}, {d02}, {d03})",
      rg == 200 && d0.1 == 200 && d02.1 == 200 && d03.1 == 200, true),
    (s!"F-9 the withdrawal of R: the policy write -> 200, the naming succeeds, every named root revoked (got {wr})",
      wr.1 == 200 && !fIsErr named && all, true),
    ("F-9 ... the naming for R does not name T_S (its grantee is S)", fNames named tS.hash, false),
    (s!"F-9 the dispatch through R's handler after R's withdrawal -> SERVED 200 (got {d1})", d1.1 == 200, true),
    (s!"F-9 control: revoke of L -> 200, then the dispatch -> 403 permission_denied (got {rv} / {d2})",
      rv.1 == 200 && kdIs d2 403 "permission_denied", true),
    (s!"F-9 control: the withdrawal of S names T_S, revokes every root, then the dispatch -> 403 permission_denied (got {wr3} / {d3})",
      wr3.1 == 200 && fNames named3 tS3.hash && all3 && kdIs d3 403 "permission_denied", true) ]

def gCases : IO (List (String × Bool × Bool)) := do
  pure ((← gG13Cases) ++ (← gG4Cases) ++ (← gF10Cases) ++ (← gF9Cases))


-- ══ Alignment round (2026-12-07): A1 check_grant_covers at revoke/configure · A2 a
-- `minted_under` present but not a byte string does not decode · A3 `max_scope` never counts in
-- the no-grant-scope test · A4 the no-scope test consults only installed handlers. Each plant
-- (A1: drop `peers` in `grantCoversTuple`; A2: read non-bytes as absent in `mintedUnderOf`; A3:
-- pass `maxScopeFor` as `requested_scope` again; A4: `++ conformanceHandlers` unconditionally)
-- was run against these rows, one at a time.

/-- A grant entry naming the capability handler, `revoke` and `configure`, over `res`, with an
optional `peers` scope. -/
def alCapG (res : List String) (peers : Option (List String)) : Value :=
  .map ([(.text "handlers", scopeV ["system/capability"] []), (.text "resources", scopeV res []),
         (.text "operations", scopeV ["revoke", "configure"] [])]
        ++ (match peers with | some p => [(.text "peers", scopeV p [])] | none => []))

def alTarget : Entity := make "test/align-a1" (.map [(.text "n", .uint 1)])

def alRevokeParams : Entity :=
  make "system/capability/revoke-request" (.map [(.text "token", .bytes alTarget.hash)])

/-- A1 over the wire: a token this peer issued to clientSelf holding grant 1 (passes dispatch:
handler `system/capability`, the op, `EXECUTE.resource` absent — but its `resources` do not
cover P) and grant 2 (covers P, `peers` as given). Answers (revoke answer, marker bound,
configure answer, `default` entry changed). -/
def alA1Arm (peers : Option (List String)) : IO ((Nat × String) × Bool × (Nat × String) × Bool) := do
  let grants := [alCapG ["app/nothing/*"] none, alCapG ["system/capability/*"] peers]
  let p ← tCreate (openGrants := false) (conformance := false)
  let rv ← rdSendParams p grants "system/capability" "revoke" alRevokeParams
  let mk := (← r4Marker p alTarget.hash).isSome
  let before := (← r14Entry p "default").map (·.hash)
  let cf ← rdSendParams p grants "system/capability" "configure" (m11Entry "default" [])
  let after := (← r14Entry p "default").map (·.hash)
  let changed := match before, after with
    | some b, some a => !baEq b a
    | _, _ => true
  pure (rv, mk, cf, changed)

def alA1Cases : IO (List (String × Bool × Bool)) := do
  let (rQ, mQ, cQ, chQ) ← alA1Arm (some [gQ])
  let (rA, mA, cA, chA) ← alA1Arm none
  -- the pure function, and grant 1's standing at dispatch (the antecedent)
  let p ← tCreate (openGrants := false) (conformance := false)
  let L := p.localPeer
  let tok (gs : List Value) : Entity := make "system/capability/token" (.map
    [(.text "granter", .bytes p.identity.identityHash), (.text "grantee", .bytes clientSelf.identityHash),
     (.text "grants", .array gs), (.text "created_at", u 1)])
  let P := "system/capability/revocations/" ++ hex alTarget.hash
  let resP : Option Value := some (targetsV [P])
  let cov (gs : List Value) : Bool :=
    checkGrantCovers L "system/capability" "revoke" resP (some (tok gs)) (some L) == .allow
  let g1 := alCapG ["app/nothing/*"] none
  let probe := make "system/protocol/execute" (.map [(.text "operation", .text "revoke"), (.text "uri", .text "system/capability")])
  let g1Dispatch := checkPermission L L probe (tok [g1]) "system/capability" == .allow
  -- in-process: the inputs on which the function the sites called BEFORE (`checkPermission` on a
  -- synthetic probe) and `check_grant_covers` disagree.
  let exec := s7RevokeExec p.identity alTarget
  let inProc (capOf : EntityCore.Peer.Peer → Option Entity) : IO ((Nat × String) × Bool) := do
    let q ← tCreate (openGrants := false) (conformance := false)
    let o ← EntityCore.Peer.capabilityHandler q exec (capOf q)
    pure (outcomeAnswer o, (← r4Marker q alTarget.hash).isSome)
  let covering := [alCapG ["system/capability/*"] none]
  let (nNull, mNull) ← inProc (fun _ => none)
  -- granted by the peer under test itself, so its frame resolves: only the TYPE is wrong
  let notCap (q : EntityCore.Peer.Peer) : Entity := make "test/not-a-capability" (.map
    [(.text "granter", .bytes q.identity.identityHash), (.text "grantee", .bytes clientSelf.identityHash),
     (.text "grants", .array covering), (.text "created_at", u 1)])
  let (nType, mType) ← inProc (fun q => some (notCap q))
  let unresolved := make "system/capability/token" (.map
    [(.text "granter", .bytes (make "test/nobody" (.map [(.text "n", .uint 2)])).hash),
     (.text "grantee", .bytes clientSelf.identityHash), (.text "grants", .array covering), (.text "created_at", u 1)])
  let (nFrame, mFrame) ← inProc (fun _ => some unresolved)
  let qo ← tCreate (openGrants := false) (conformance := false)
  let oo ← EntityCore.Peer.capabilityHandler qo exec (← peerOwnerCap qo)
  let mOwner := (← r4Marker qo alTarget.hash).isSome
  let qc ← tCreate (openGrants := false) (conformance := false)
  let cfgNull ← EntityCore.Peer.capabilityHandler qc
    (tExec "al-c" "system/capability" "configure" (m11Entry "default" []) qc.identity.identityHash none) none
  pure [
    (s!"A1 revoke: grant 1 passes dispatch, grant 2 covers P with peers \{include:[Q]} -> 403 capability_denied (got {rQ})",
      r4Is rQ 403 "capability_denied", true),
    ("A1 revoke ... and NO marker is written", mQ, false),
    (s!"A1 configure: the same two grants -> 403 capability_denied (got {cQ})", r4Is cQ 403 "capability_denied", true),
    ("A1 configure ... and the policy entry is NOT written", chQ, false),
    (s!"A1 control: grant 2 with peers ABSENT -> revoke 200 (got {rA})", rA.1 == 200, true),
    ("A1 control ... and the marker IS written", mA, true),
    (s!"A1 control: grant 2 with peers ABSENT -> configure 200 (got {cA})", cA.1 == 200, true),
    ("A1 control ... and the policy entry IS written", chA, true),
    ("A1 antecedent: grant 1 alone passes the dispatch check (handler, op, EXECUTE.resource absent)", g1Dispatch, true),
    ("A1 check_grant_covers: grant 1 alone does not cover P", cov [g1], false),
    ("A1 check_grant_covers: grant 2 with peers {include:[Q]} does not cover P", cov [alCapG ["system/capability/*"] (some [gQ])], false),
    ("A1 check_grant_covers control: grant 2 with peers absent covers P", cov [alCapG ["system/capability/*"] none], true),
    ("A1 check_grant_covers control: grant 2 with peers {include:[local]} covers P", cov [alCapG ["system/capability/*"] (some [L])], true),
    ("A1 check_grant_covers: an absent capability DENIES",
      checkGrantCovers L "system/capability" "revoke" resP none (some L) == .allow, false),
    ("A1 check_grant_covers: a frame that did not resolve DENIES",
      checkGrantCovers L "system/capability" "revoke" resP (some (tok covering)) none == .allow, false),
    (s!"A1 in-process revoke with NO capability -> 403 capability_denied, no marker (was: the peer's own decision, written) (got {nNull})",
      r4Is nNull 403 "capability_denied" && !mNull, true),
    (s!"A1 in-process revoke under a non-capability entity carrying a covering grants array -> 403 capability_denied, no marker (got {nType})",
      r4Is nType 403 "capability_denied" && !mType, true),
    (s!"A1 in-process revoke under a covering token whose granter does not resolve (no frame) -> 403 capability_denied, no marker (was: the local frame) (got {nFrame})",
      r4Is nFrame 403 "capability_denied" && !mFrame, true),
    (s!"A1 in-process control: the peer's owner capability -> 200 and the marker is written (got {outcomeAnswer oo})",
      (outcomeAnswer oo).1 == 200 && mOwner, true),
    (s!"A1 in-process configure with NO capability -> 403 capability_denied (got {outcomeAnswer cfgNull})",
      r4Is (outcomeAnswer cfgNull) 403 "capability_denied", true) ]

/-- A2's stored handler grant: the peer's own token at `system/capability`'s grant path, signed,
with `minted_under` as given (or absent). -/
def alPlantGrant (p : EntityCore.Peer.Peer) (pattern : String) (mu : Option Value) : IO Unit := do
  let t := make "system/capability/token" (.map
    ([(.text "granter", .bytes p.identity.identityHash), (.text "grantee", .bytes p.identity.identityHash),
      (.text "grants", .array (EntityCore.Peer.ownGrantsFor pattern)), (.text "created_at", u 1)]
     ++ (match mu with | some v => [(.text "minted_under", v)] | none => [])))
  EntityCore.Store.bind p.store (grantPathFor p.localPeer pattern) t
  EntityCore.Store.bind p.store (sigPathOf p t.hash) (EntityCore.Identity.signEntity p.identity t)

def alEntry (mu : Option Value) : Entity :=
  make "system/capability/policy-entry" (.map
    ([(.text "peer_pattern", .text zSelf.peerId), (.text "grants", .array [r56WideG])]
     ++ (match mu with | some v => [(.text "minted_under", v)] | none => [])))

def alA2Cases : IO (List (String × Bool × Bool)) := do
  let unresolvable : Value := .bytes (make "test/align-a2" (.map [(.text "n", .uint 3)])).hash
  -- (1) handler-grant validation at dispatch
  let grantArm (mu : Option Value) : IO (Bool × (Nat × String)) := do
    let p ← tCreate (openGrants := false) (conformance := false)
    alPlantGrant p "system/capability" mu
    let v ← EntityCore.Peer.validateOwnGrant p (localAbs p "system/capability")
    let ok := match v with | .ok (some _) => true | _ => false
    pure (ok, ← rdSend p EntityCore.Peer.openGrantsScope "system/capability" "request")
  let (gText, dText) ← grantArm (some (.text "x"))
  let (gInt, _) ← grantArm (some (.uint 7))
  let (gNull, _) ← grantArm (some .null)
  let (gAbs, dAbs) ← grantArm none
  let (gBytes, _) ← grantArm (some unresolvable)
  -- (2) policy resolution (the same predicate, `policyEntryLive`, through `matchedPolicyEntryOf`)
  let now ← EntityCore.Net.nowMs ()
  let p ← tCreate (openGrants := false) (conformance := false)
  let lText ← EntityCore.Peer.policyEntryLive p (alEntry (some (.text "x"))) now
  let lInt ← EntityCore.Peer.policyEntryLive p (alEntry (some (.uint 7))) now
  let lAbs ← EntityCore.Peer.policyEntryLive p (alEntry none) now
  let matchArm (mu : Option Value) : IO Bool := do
    let q ← tCreate (openGrants := false) (conformance := false)
    EntityCore.Store.bind q.store (localAbs q ("system/capability/policy/" ++ zSelf.peerId)) (alEntry mu)
    match ← EntityCore.Peer.matchedPolicyEntryOf q zSelf.identityHash (some zSelf.peerId) with
    | some e => pure (match field e "grants" with | some (.array l) => !l.isEmpty | _ => false)
    | none => pure false
  let mText ← matchArm (some (.text "x"))
  let mAbs ← matchArm none
  -- (3) the withdrawal's naming (F3/F9) — a stored policy entry, and a stored handler grant
  let nameArm (policy : Bool) (mu : Option Value) : IO Bool := do
    let q ← tCreate (openGrants := false) (conformance := false)
    if policy then
      EntityCore.Store.bind q.store (localAbs q ("system/capability/policy/" ++ zSelf.peerId)) (alEntry mu)
    else alPlantGrant q "app/align-a2" mu
    pure (fIsErr (← EntityCore.Peer.issuedRootsFor q clientSelf.identityHash (← EntityCore.Net.nowMs ())))
  let wPText ← nameArm true (some (.text "x"))
  let wPInt ← nameArm true (some (.uint 7))
  let wPAbs ← nameArm true none
  let wGText ← nameArm false (some (.text "x"))
  let wGAbs ← nameArm false none
  let wGBytes ← nameArm false (some unresolvable)
  -- (4) a PRESENTED link carrying a non-bytes `minted_under` (B C-10's presence test)
  let presArm (mu : Option Value) : IO (Nat × String) := do
    let q ← tCreate (openGrants := false) (conformance := true)
    let t := make "system/capability/token" (.map
      ([(.text "granter", .bytes q.identity.identityHash), (.text "grantee", .bytes clientSelf.identityHash),
        (.text "grants", .array EntityCore.Peer.openGrantsScope), (.text "created_at", u 1)]
       ++ (match mu with | some v => [(.text "minted_under", v)] | none => [])))
    pure (m11Ans (← r14Send q clientSelf (t, EntityCore.Identity.signEntity q.identity t) "system/validate/echo" "echo" r56Ping))
  let pText ← presArm (some (.text "x"))
  let pAbs ← presArm none
  let pBytes ← presArm (some unresolvable)
  pure [
    ("A2 grant reader: a stored handler grant whose minted_under is TEXT is refused (not admitted as peer-own)", gText, false),
    (s!"A2 grant reader ... at dispatch -> 403 permission_denied (got {dText})", r4Is dText 403 "permission_denied", true),
    ("A2 grant reader: minted_under an INTEGER is refused", gInt, false),
    -- INVERTED 2026-12-07 (K-07f K5, §1.3: null is absent): admitted as the peer's own grant.
    ("A2 grant reader: minted_under NULL reads as ABSENT -> admitted", gNull, true),
    ("A2 grant reader control: minted_under ABSENT -> admitted (the peer's own grant)", gAbs, true),
    (s!"A2 grant reader control ... at dispatch, not 403 permission_denied (got {dAbs})", r4Is dAbs 403 "permission_denied", false),
    ("A2 grant reader control: minted_under bytes that do not resolve -> refused (existing behaviour)", gBytes, false),
    ("A2 policy reader: an entry whose minted_under is TEXT is not live", lText, false),
    ("A2 policy reader: minted_under an INTEGER is not live", lInt, false),
    ("A2 policy reader control: minted_under ABSENT -> live", lAbs, true),
    ("A2 policy resolution: the TEXT entry still matches and grants nothing", mText, false),
    ("A2 policy resolution control: minted_under ABSENT -> grants as written", mAbs, true),
    -- RE-DERIVED 2026-12-07 (K-07i, -F Amendment 5 F14: the naming names what it can and
    -- reports itself INCOMPLETE on an entry it cannot judge). BEFORE: ERROR (fails closed, §11.3).
    ("A2 withdrawal naming: a stored policy entry with a TEXT minted_under -> INCOMPLETE (F14)", wPText, true),
    ("A2 withdrawal naming: ... an INTEGER minted_under -> INCOMPLETE", wPInt, true),
    ("A2 withdrawal naming control: the policy entry with minted_under ABSENT -> complete", wPAbs, false),
    ("A2 withdrawal naming: a stored handler grant with a TEXT minted_under -> INCOMPLETE (F14)", wGText, true),
    ("A2 withdrawal naming control: the handler grant with minted_under ABSENT -> complete", wGAbs, false),
    ("A2 withdrawal naming control: minted_under bytes that do not resolve -> INCOMPLETE", wGBytes, true),
    (s!"A2 presented: a link carrying a TEXT minted_under -> 403 capability_denied (got {pText})", r4Is pText 403 "capability_denied", true),
    (s!"A2 presented control: the same token, minted_under ABSENT -> 200 (got {pAbs})", pAbs.1 == 200, true),
    (s!"A2 presented control: minted_under bytes -> 403 capability_denied (existing behaviour) (got {pBytes})",
      r4Is pBytes 403 "capability_denied", true) ]

def alA3Cases : IO (List (String × Bool × Bool)) := do
  let p ← tCreate (openGrants := false) (conformance := true)
  let held (pat : String) : IO Bool := do
    pure (← EntityCore.Store.getAt p.store (grantPathFor p.localPeer pat)).isSome
  let gTree ← held "system/tree"
  let mut noGrant : List String := []
  let mut withGrant : List String := []
  for (pat, _, _) in EntityCore.Peer.installedBuiltins true do
    if ← held pat then withGrant := withGrant ++ [pat] else noGrant := noGrant ++ [pat]
  -- "with its grant absent", stated rather than assumed: a no-op here, and the dispatch rows
  -- below then bite on their own when an install wrongly writes one.
  unbindOwnGrant p "system/tree"
  let v ← EntityCore.Peer.validateOwnGrant p (localAbs p "system/tree")
  let vNone := match v with | .ok none => true | _ => false
  let bound ← EntityCore.Peer.serveBound p "system/tree"
  let boundIsMax := match bound, EntityCore.Peer.maxScopeFor "system/tree" with
    | some b, some m => !b.isEmpty && baEq (ecf (.array b)) (ecf (.array m))
    | _, _ => false
  let dTree ← rdSend p EntityCore.Peer.openGrantsScope "system/tree" "get"
  let p2 ← tCreate (openGrants := false) (conformance := true)
  unbindOwnGrant p2 "system/capability"
  let dCap ← rdSend p2 EntityCore.Peer.openGrantsScope "system/capability" "request"
  pure [
    ("A3 install: system/tree (empty grant scope, non-empty max_scope) receives NO grant", gTree, false),
    (s!"A3 install: the built-ins with no grant are exactly tree, type, signature, validate/echo (got {noGrant})",
      noGrant == ["system/tree", "system/type", "system/signature", "system/validate/echo"], true),
    (s!"A3 install control: capability, handler, connect, dispatch-outbound hold a grant (got {withGrant})",
      withGrant == ["system/handler", "system/capability", "system/protocol/connect", "system/validate/dispatch-outbound"], true),
    ("A3 predicate: system/tree declares no grant scope (max_scope does not count)", EntityCore.Peer.ownDeclaresNoScope true "system/tree", true),
    ("A3 predicate control: system/capability (internal scope) declares one", EntityCore.Peer.ownDeclaresNoScope true "system/capability", false),
    ("A3 dispatch: the tree's absent grant takes the exception (.ok none), never a refusal", vNone, true),
    ("A3 dispatch: ... its serve bound is its declared max_scope", boundIsMax, true),
    (s!"A3 dispatch: a tree get with the grant absent is DISPATCHED -> 200, not 403 permission_denied (got {dTree})", dTree.1 == 200, true),
    (s!"A3 control: system/capability (internal scope) with its grant absent -> 403 permission_denied (got {dCap})",
      r4Is dCap 403 "permission_denied", true) ]

def alA4Cases : IO (List (String × Bool × Bool)) := do
  let echo := "system/validate/echo"
  let pOff ← tCreate (openGrants := false) (conformance := false)
  let rMissing ← rdSend pOff EntityCore.Peer.openGrantsScope echo "echo"
  -- a `system/handler` written at the conformance pattern on a peer that does not install it
  EntityCore.Store.bind pOff.store (localAbs pOff echo)
    (make "system/handler" (.map [(.text "interface", .text ("system/handler/" ++ echo))]))
  let vOff ← EntityCore.Peer.validateOwnGrant pOff (localAbs pOff echo)
  let bOff ← EntityCore.Peer.serveBound pOff echo
  let rOff ← rdSend pOff EntityCore.Peer.openGrantsScope echo "echo"
  let pOn ← tCreate (openGrants := false) (conformance := true)
  let vOn ← EntityCore.Peer.validateOwnGrant pOn (localAbs pOn echo)
  let rOn ← rdSend pOn EntityCore.Peer.openGrantsScope echo "echo"
  pure [
    ("A4 predicate: conformance OFF, system/validate/echo is not a peer-installed no-scope handler",
      EntityCore.Peer.ownDeclaresNoScope false echo, false),
    ("A4 predicate control: conformance ON, it is", EntityCore.Peer.ownDeclaresNoScope true echo, true),
    (s!"A4 antecedent: conformance OFF, echo is not installed -> 404 handler_not_found (got {rMissing})",
      r4Is rMissing 404 "handler_not_found", true),
    -- RE-DERIVED 2026-12-07 (K-07f K8, our drift 1): the exception is keyed on the handler's own
    -- fields (no expression_path, no internal_scope, no grant), so the absent grant admits
    -- nothing; and no body is bound to an entity the peer did not install, so dispatch answers
    -- 501. BEFORE: a refusal (permission_denied), a refusal bound (none), 403 permission_denied.
    ("A4 conformance OFF, a handler entity written at the echo pattern: its absent grant takes the exception (.ok none)",
      (match vOff with | .ok none => true | _ => false), true),
    ("A4 ... and its serve bound is the EMPTY no-scope bound (admits nothing)",
      (match bOff with | some [] => true | _ => false), true),
    (s!"A4 ... dispatch -> 501 unsupported_operation, the echo body never runs (got {rOff})", r4Is rOff 501 "unsupported_operation", true),
    ("A4 control: conformance ON, echo's absent grant takes the exception (.ok none)",
      (match vOn with | .ok none => true | _ => false), true),
    (s!"A4 control: conformance ON, echo -> 200 (got {rOn})", rOn.1 == 200, true) ]

def alignCases : IO (List (String × Bool × Bool)) := do
  pure ((← alA1Cases) ++ (← alA2Cases) ++ (← alA3Cases) ++ (← alA4Cases))

-- ══ K-07f-1 (2026-12-07): arch's rulings, built at the five M1 peers — core -H DRAFT 1 (H1/H2:
-- every chain link is a system/capability/token), -F Amendment 3 (F10 the naming reads no
-- clock, F12 an undecodable policy entry is dead, F13 a null capability is no authority),
-- -G Amendment 1 G4 (a handler decides from the entry dispatch matched), §1.3's null-is-absent
-- for `minted_under`, and our drifts 1 (a tree-written compiled empty-scope handler is 501)
-- and 3 (the peer's own register of a compiled empty-scope handler writes no grant). Every
-- group was planted red, one plant at a time (the K-07f-1 report).

def kEchoG : Value := gV ["system/validate/echo"] [] ["echo"]

/-- A §5.5 link of type `typ` with a token's fields, `byK` -> `to` under `parent`, signed by
`byK`. (`typ` = `system/capability/token` is an ordinary delegation.) -/
def kLink (typ : String) (byK : EntityCore.Identity.Self) (to parent : ByteArray) (now : UInt64) :
    Entity × Entity :=
  let t := make typ (.map [(.text "granter", .bytes byK.identityHash), (.text "grantee", .bytes to),
    (.text "grants", .array [kEchoG]), (.text "created_at", .uint now), (.text "parent", .bytes parent)])
  (t, EntityCore.Identity.signEntity byK t)

/-- A recorded root this peer issued to `clientSelf`, over echo. -/
def kRoot (p : EntityCore.Peer.Peer) : IO (Entity × Entity) := do
  let (r, rs) ← EntityCore.Peer.mintToken p clientSelf.identityHash none [kEchoG]
  let _ ← EntityCore.Peer.recordIssuance p r
  pure (r, rs)

/-- H-1 and H-2 (-H §6), through raw dispatch: (H-1 answer, H-2 answer) with the presented /
middle link of type `typ`. -/
def kH12Arm (typ : String) : IO ((Nat × String) × (Nat × String)) := do
  let p ← EntityCore.Peer.create (openGrants := false) (conformance := true)
  let now ← EntityCore.Net.nowMs ()
  let (r, rs) ← kRoot p
  -- H-1: the presented capability C, clientSelf -> clientSelf under R
  let (c, cs) := kLink typ clientSelf clientSelf.identityHash r.hash now
  let (a1, _) ← fSend p clientSelf c [(r.hash, r), (rs.hash, rs), (cs.hash, cs),
    (p.identity.identityHash, p.identity.peerEntity)] "system/validate/echo" "echo"
  -- H-2: R -> M (clientSelf -> zSelf, of type `typ`) -> L (zSelf -> zSelf, a token)
  let (m, ms) := kLink typ clientSelf zSelf.identityHash r.hash now
  let (l, ls) := kLink "system/capability/token" zSelf zSelf.identityHash m.hash now
  let (a2, _) ← fSend p zSelf l [(r.hash, r), (rs.hash, rs), (m.hash, m), (ms.hash, ms), (ls.hash, ls),
    (clientSelf.identityHash, clientSelf.peerEntity), (p.identity.identityHash, p.identity.peerEntity)]
    "system/validate/echo" "echo"
  pure (a1, a2)

/-- H-3 (-H §6), in process: a handler grant whose persisted chain (the `minted_under` hop M,
then M's parent, a recorded root T) has M of type `typ`. Answers (grant validation passes,
dispatch answer). -/
def kH3Arm (typ : String) : IO (Bool × (Nat × String)) := do
  let p ← tCreate (openGrants := false) (conformance := false)
  let now ← EntityCore.Net.nowMs ()
  let (t, _) ← kRoot p
  EntityCore.Store.putEntity p.store t
  let (m, _) := kLink typ clientSelf zSelf.identityHash t.hash now
  EntityCore.Store.putEntity p.store m
  let (g, gs) := EntityCore.Peer.mintTokenAt p now p.identity.identityHash none none
    [gV ["system/tree"] ["app/h3/*"] ["get"]] (mintedUnder := some m.hash)
  EntityCore.Store.bind p.store (grantPathFor p.localPeer "app/h3") g
  EntityCore.Store.bind p.store (sigPathOf p g.hash) gs
  EntityCore.Store.bind p.store (localAbs p "app/h3") (make "system/handler" (.map
    [(.text "interface", .text "system/handler/app/h3"), (.text "expression_path", .text "app/h3-lit")]))
  EntityCore.Store.bind p.store (localAbs p "app/h3-lit") (make "compute/literal" (.map [(.text "value", .uint 7)]))
  let v ← EntityCore.Peer.validateOwnGrant p (localAbs p "app/h3")
  let ok := match v with | .ok (some _) => true | _ => false
  pure (ok, ← rdSend p EntityCore.Peer.openGrantsScope "app/h3" "run")

/-- §1.4 PD-2 with -H: the f39 chain the target minted, the leaf (or the root) of type `typ`. -/
def kPd2Arm (leafTyp rootTyp : String) : IO Bool := do
  let p ← tCreate (openGrants := true) (conformance := true)
  let me := p.identity.identityHash
  let now ← EntityCore.Net.nowMs ()
  let (root0, leaf0, _, _) := f39Chain xSelf me now (now + 3600000) now (now + 300000)
  let root := make rootTyp root0.data
  let leafData := match leaf0.data with
    | .map kvs => .map (kvs.map (fun kv => if fValEq kv.1 (.text "parent") then (kv.1, .bytes root.hash) else kv))
    | d => d
  let leaf := make leafTyp leafData
  let inc := r4Pairs [leaf, root, EntityCore.Identity.signEntity xSelf root, EntityCore.Identity.signEntity f39D leaf,
    xSelf.peerEntity, f39D.peerEntity]
  let env : Envelope := { root := make "primitive/any" (.map []), included := inc }
  pure (← EntityCore.Peer.targetMintedPeersRelaxation p env xSelf.peerId leaf).isSome

def kK1Cases : IO (List (String × Bool × Bool)) := do
  let tok := "system/capability/token"
  let (h1, h2) ← kH12Arm "primitive/any"
  let (c1, c2) ← kH12Arm tok
  let (v3, d3) ← kH3Arm "primitive/any"
  let (cv3, cd3) ← kH3Arm tok
  let pdCtl ← kPd2Arm tok tok
  let pdLeaf ← kPd2Arm "primitive/any" tok
  let pdRoot ← kPd2Arm tok "primitive/any"
  -- H2 at the pure functions
  let p ← tCreate (openGrants := false) (conformance := false)
  let L := p.localPeer
  let capG := alCapG ["system/capability/*"] none
  let body (typ : String) : Entity := make typ (.map
    [(.text "granter", .bytes p.identity.identityHash), (.text "grantee", .bytes clientSelf.identityHash),
     (.text "grants", .array [capG]), (.text "created_at", u 1)])
  let P := "system/capability/revocations/" ++ hex alTarget.hash
  let cov (typ : String) : Bool :=
    checkGrantCovers L "system/capability" "revoke" (some (targetsV [P])) (some (body typ)) (some L) == .allow
  let cpp (typ : String) : Bool :=
    checkPathPermission L "get" ("/" ++ L ++ "/app/x")
      (make typ (.map [(.text "grants", .array [gV ["system/tree"] ["app/*"] ["get"]])])) "system/tree"
  pure [
    (s!"H-1 a presented primitive/any entity with a token's fields, signed by R's grantee, within R -> 403 capability_denied (got {h1})",
      r4Is h1 403 "capability_denied", true),
    (s!"H-1 control: the same fields as a system/capability/token -> served 200 (got {c1})", c1.1 == 200, true),
    (s!"H-2 the primitive/any entity as the MIDDLE link of three, the leaf a token -> 403 capability_denied (got {h2})",
      r4Is h2 403 "capability_denied", true),
    (s!"H-2 control: every link a token -> served 200 (got {c2})", c2.1 == 200, true),
    ("H-3 a handler grant whose persisted chain has a primitive/any link: grant validation refuses it", v3, false),
    (s!"H-3 ... dispatch -> 403 permission_denied (got {d3})", r4Is d3 403 "permission_denied", true),
    ("H-3 control: the link a token -> the grant validates", cv3, true),
    (s!"H-3 control ... dispatched -> 200 (got {cd3})", cd3.1 == 200, true),
    ("H1 at §1.4 PD-2 control: a target-minted token chain -> relaxed", pdCtl, true),
    ("H1 at §1.4 PD-2: the presented leaf a primitive/any -> not presented authority", pdLeaf, false),
    ("H1 at §1.4 PD-2: the ROOT (a parent link) a primitive/any -> not presented authority", pdRoot, false),
    ("H2 check_grant_covers: a primitive/any entity with token fields and a covering grant -> DENY", cov "primitive/any", false),
    ("H2 check_grant_covers control: the same as a token -> ALLOW", cov tok, true),
    ("H2 check_path_permission: a primitive/any entity with a covering grants array -> DENY", cpp "primitive/any", false),
    ("H2 check_path_permission control: the same as a token -> ALLOW", cpp tok, true) ]

/-- F-11 (-F §12.5, F10), in process: R holds T1; the clock past T1's `expires_at`; the naming
includes T1 — through its record, and through a stored entry resting on it with the record
dropped. Control: after a revoke of T1 it does not. -/
def kF11Cases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let now ← EntityCore.Net.nowMs ()
  let exp := now + 60000
  let past := exp + UInt64.ofNat EntityCore.Capability.SKEW_S_MS + 1000
  let (t1, _) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none (some exp) [kEchoG]
    (nonce := some (ByteArray.mk (List.replicate 16 (0x11 : UInt8)).toArray))
  let _ ← EntityCore.Peer.recordIssuance p t1
  let expiredThen := EntityCore.Capability.linkValidity t1 past == .expired
  let n0 ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash past
  -- (b): T2, expired, reached only through a stored policy entry carrying minted_under = T2
  let (t2, _) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none (some exp) [kEchoG]
    (nonce := some (ByteArray.mk (List.replicate 16 (0x12 : UInt8)).toArray))
  EntityCore.Store.putEntity p.store t2
  EntityCore.Store.bind p.store (localAbs p ("system/capability/policy/" ++ zSelf.peerId))
    (alEntry (some (.bytes t2.hash)))
  let nB ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash past
  fMark p t1.hash
  fMark p t2.hash
  let n1 ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash past
  pure [
    ("F-11 antecedent: at the clock used, T1 is EXPIRED (§5.5 validity)", expiredThen, true),
    ("F-11 the clock past T1's expires_at: the naming for R includes T1 (its record)", fNames n0 t1.hash, true),
    ("F-11 ... and an expired T2 reached only through a stored entry's minted_under is named", fNames nB t2.hash, true),
    ("F-11 control: after revoke of T1 (and T2) the naming does not include them, no error",
      !fIsErr n1 && !fNames n1 t1.hash && !fNames n1 t2.hash, true) ]

/-- F-12 (-F §12.5, F12), in process through the real connect handler: `default` grants above
the floor (open); R = zSelf's entry stored as given; R authenticates. Answers the token. -/
def kF12Arm (entry : Option Entity) : IO (Option Entity × Option Entity × Bool) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  if let some e := entry then
    EntityCore.Store.bind p.store (localAbs p ("system/capability/policy/" ++ zSelf.peerId)) e
  let (_, t?, conn) ← fAuth p zSelf "f12"
  let oR ← EntityCore.Peer.connectRenew p conn
  let tR := (bytesField oR.result "token").bind (fun h => (oR.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  let named ← EntityCore.Peer.issuedRootsFor p zSelf.identityHash (← EntityCore.Net.nowMs ())
  pure (t?, tR, fIsErr named)

def kEntryWith (kvs : List (Value × Value)) : Entity :=
  make "system/capability/policy-entry" (.map
    ([(.text "peer_pattern", .text zSelf.peerId), (.text "grants", .array [r56WideG])] ++ kvs))

def kF12Cases : IO (List (String × Bool × Bool)) := do
  let defaultG := fun (t : Option Entity) =>
    match fGrantsOf t with
    | some g => fValEq g (.array (EntityCore.Peer.discoveryFloor ++ EntityCore.Peer.openGrantsScope))
    | none => false
  let (aT, rT, eT) ← kF12Arm (some (kEntryWith [(.text "minted_under", .text "x")]))
  let (aX, _, eX) ← kF12Arm (some (kEntryWith [(.text "expires_at", .text "soon")]))
  let (aL, _, eL) ← kF12Arm (some (kEntryWith [(.text "ttl_ms", .text "long")]))
  let (aP, _, eP) ← kF12Arm (some (make "system/capability/policy-entry" (.map
    [(.text "peer_pattern", .uint 4), (.text "grants", .array [r56WideG])])))
  let (aG, _, _) ← kF12Arm (some (make "system/capability/policy-entry" (.map
    [(.text "peer_pattern", .text zSelf.peerId), (.text "grants", .text "all")])))
  let (aN, _, _) ← kF12Arm (some (make "system/capability/policy-entry" (.map [(.text "grants", .array [r56WideG])])))
  let badG : Value := match r56WideG with | .map kvs => .map (kvs ++ [(.text "constraints", .uint 7)]) | v => v
  let (aU, _, _) ← kF12Arm (some (make "system/capability/policy-entry" (.map
    [(.text "peer_pattern", .text zSelf.peerId), (.text "grants", .array [r56WideG, badG])])))
  let (aO, _, _) ← kF12Arm (some (make "primitive/any" (.map
    [(.text "peer_pattern", .text zSelf.peerId), (.text "grants", .array [r56WideG])])))
  let (aC, rC, _) ← kF12Arm none
  let (aW, _, _) ← kF12Arm (some (kEntryWith []))
  pure [
    ("F-12 R's entry with minted_under a TEXT string: R authenticates -> the FLOOR ONLY (dead, suppresses default)", fFloorOnly aT, true),
    ("F-12 ... and renew reads it dead too -> the floor only", fFloorOnly rT, true),
    -- RE-DERIVED 2026-12-07 (K-07i, F14): BEFORE "the naming FAILS CLOSED on it (-F §11.3)".
    ("F-12 ... and the naming reports itself INCOMPLETE on it (-F §14.1)", eT, true),
    ("F-12 control: R's entry removed -> default's grants (floor + open)", defaultG aC, true),
    ("F-12 control ... renew -> default's grants", defaultG rC, true),
    ("F-12 control: R's entry as written (decodes) -> its grants, above the floor", !fFloorOnly aW && !defaultG aW, true),
    ("F12 an entry whose expires_at is not a uint -> floor only (never live with no end)", fFloorOnly aX, true),
    ("F12 an entry whose ttl_ms is not a uint -> floor only", fFloorOnly aL, true),
    ("F12 an entry whose peer_pattern is not text -> floor only", fFloorOnly aP, true),
    ("F12 an entry whose grants is not an array -> floor only, never default", fFloorOnly aG, true),
    ("F12 an entry with NO peer_pattern -> floor only (a required member)", fFloorOnly aN, true),
    ("AL3 an entry one of whose grants is unreadable (`constraints: 7`) beside a readable one -> it DECODES (grant members are judged where read, §3.6): above the floor",
      !fFloorOnly aU && !defaultG aU, true),
    ("AL3 an entity of another type (primitive/any) at R's policy path -> floor only (dead)", fFloorOnly aO, true),
    -- RE-DERIVED 2026-12-07 (K-07i, F14 §14.1 *"one that does not decode … reports that it is
    -- incomplete"*, the fail-closed reading): an entry at R's policy path that does not decode is
    -- unjudged. BEFORE (K-07f): "the naming fails on none of them" (they carry no minted_under).
    ("F12/F14 ... the naming reports itself INCOMPLETE on each of them", eX && eL && eP, true) ]

/-- K5: `minted_under: null` is ABSENT at every reader (§1.3). -/
def kNullCases : IO (List (String × Bool × Bool)) := do
  let now ← EntityCore.Net.nowMs ()
  let p ← tCreate (openGrants := false) (conformance := false)
  let lNull ← EntityCore.Peer.policyEntryLive p (alEntry (some .null)) now
  let lText ← EntityCore.Peer.policyEntryLive p (alEntry (some (.text "x"))) now
  let matchArm (mu : Option Value) : IO Bool := do
    let q ← tCreate (openGrants := false) (conformance := false)
    EntityCore.Store.bind q.store (localAbs q ("system/capability/policy/" ++ zSelf.peerId)) (alEntry mu)
    match ← EntityCore.Peer.matchedPolicyEntryOf q zSelf.identityHash (some zSelf.peerId) with
    | some e => pure (match field e "grants" with | some (.array l) => !l.isEmpty | _ => false)
    | none => pure false
  let mNull ← matchArm (some .null)
  let grantArm (mu : Option Value) : IO (Nat × String) := do
    let q ← tCreate (openGrants := false) (conformance := false)
    alPlantGrant q "system/capability" mu
    rdSend q EntityCore.Peer.openGrantsScope "system/capability" "request"
  let dNull ← grantArm (some .null)
  let dInt ← grantArm (some (.uint 7))
  let nameArm (policy : Bool) (mu : Option Value) : IO EntityCore.Peer.IssuedRoots := do
    let q ← tCreate (openGrants := false) (conformance := false)
    if policy then
      EntityCore.Store.bind q.store (localAbs q ("system/capability/policy/" ++ zSelf.peerId)) (alEntry mu)
    else alPlantGrant q "app/k5" mu
    EntityCore.Peer.issuedRootsFor q clientSelf.identityHash (← EntityCore.Net.nowMs ())
  let nP ← nameArm true (some .null)
  let nG ← nameArm false (some .null)
  let presArm (mu : Option Value) : IO (Nat × String) := do
    let q ← tCreate (openGrants := false) (conformance := true)
    let t := make "system/capability/token" (.map
      ([(.text "granter", .bytes q.identity.identityHash), (.text "grantee", .bytes clientSelf.identityHash),
        (.text "grants", .array EntityCore.Peer.openGrantsScope), (.text "created_at", u 1)]
       ++ (match mu with | some v => [(.text "minted_under", v)] | none => [])))
    pure (m11Ans (← r14Send q clientSelf (t, EntityCore.Identity.signEntity q.identity t) "system/validate/echo" "echo" r56Ping))
  let pNull ← presArm (some .null)
  let pText ← presArm (some (.text "x"))
  pure [
    ("K5 policy reader: an entry with minted_under NULL is live (absent)", lNull, true),
    ("K5 policy reader control: minted_under TEXT is not live (dead)", lText, false),
    ("K5 policy resolution: the NULL entry grants as written", mNull, true),
    (s!"K5 grant reader: a stored handler grant with minted_under NULL is the peer's own -> dispatched, not 403 permission_denied (got {dNull})",
      r4Is dNull 403 "permission_denied", false),
    (s!"K5 grant reader control: minted_under an INTEGER -> 403 permission_denied (got {dInt})",
      r4Is dInt 403 "permission_denied", true),
    ("K5 naming: a policy entry with minted_under NULL -> no error, names nothing", !fIsErr nP && nP.roots.isEmpty, true),
    ("K5 naming: a handler grant with minted_under NULL -> no error, names nothing", !fIsErr nG && nG.roots.isEmpty, true),
    (s!"K5 presented: a link with minted_under NULL does not carry it -> served 200 (got {pNull})", pNull.1 == 200, true),
    (s!"K5 presented control: minted_under TEXT -> 403 capability_denied (got {pText})", r4Is pText 403 "capability_denied", true) ]

/-- K6 (-F F13): `configure` with a null caller capability is no authority; the owner capability
(road (b): a dispatch presenting an authority that covers the write) writes. -/
def kF13Cases : IO (List (String × Bool × Bool)) := do
  let run (cap : EntityCore.Peer.Peer → IO (Option Entity)) : IO ((Nat × String) × Bool) := do
    let q ← tCreate (openGrants := false) (conformance := false)
    let before := (← r14Entry q "default").map (·.hash)
    let o ← EntityCore.Peer.capabilityHandler q
      (tExec "k6" "system/capability" "configure" (m11Entry "default" [kEchoG]) q.identity.identityHash none)
      (← cap q)
    let after := (← r14Entry q "default").map (·.hash)
    let changed := match before, after with | some b, some a => !baEq b a | _, _ => true
    pure (outcomeAnswer o, changed)
  let (aN, chN) ← run (fun _ => pure none)
  let (aO, chO) ← run peerOwnerCap
  pure [
    (s!"K6 in-process configure with NO capability -> 403 capability_denied (got {aN})", r4Is aN 403 "capability_denied", true),
    ("K6 ... and the policy entry is NOT written", chN, false),
    (s!"K6 control: configure presenting the peer's owner capability -> 200 (got {aO})", aO.1 == 200, true),
    ("K6 control ... and the policy entry IS written", chO, true) ]

/-- G-5 (-G §10.3), against the matched-entry API (this peer has no handler that applies
`allowances` or `constraints`): §1's split with B FIRST in `grants`. -/
def kG5Cases : IO (List (String × Bool × Bool)) := do
  let p ← tCreate (openGrants := false) (conformance := false)
  let L := p.localPeer
  let gA : Value := gGrant ["app/*"] [] none ["get"]
  let gB (peers : Option (List String)) : Value := match gGrant ["app/*"] [] peers ["get"] with
    | .map kvs => .map (kvs ++ [(.text "allowances", .map [(.text "scope", .text "content_store")])])
    | v => v
  let tok (gs : List Value) : Entity := make "system/capability/token" (.map
    [(.text "granter", .bytes p.identity.identityHash), (.text "grantee", .bytes clientSelf.identityHash),
     (.text "grants", .array gs), (.text "created_at", u 1)])
  let exec := tExec "g5" (localAbs p "system/tree") "get" EntityCore.Wire.emptyParams clientSelf.identityHash
    none (some (targetsV ["app/x"]))
  let matched (gs : List Value) := matchedGrantEntry L L exec (tok gs) "system/tree"
  let permits (gs : List Value) := checkPermission L L exec (tok gs) "system/tree" == .allow
  let is (o : Option Value) (v : Value) : Bool := match o with | some x => fValEq x v | none => false
  let split := [gB (some [gQ]), gA]
  let ctl := [gB none, gA]
  let none_ := [gGrant ["other/*"] [] none ["get"]]
  pure [
    ("G-5 split (B first, peers {include:[Q]}, allowances content_store; A no allowances): dispatch allows", permits split, true),
    ("G-5 ... the entry dispatch matched is A (B is scoped away), so a handler applies A's allowances", is (matched split) gA, true),
    ("G-5 control: B's peers absent and B first -> the matched entry is B (its allowances apply)", is (matched ctl) (gB none), true),
    ("G-5 a token no entry of which covers -> no matched entry, and dispatch denies",
      (matched none_).isNone && !permits none_, true) ]

/-- K8 (our drift 1): a compiled handler written into the tree with an empty grant scope and
no grant answers 501 after check_permission; a body is bound only where the peer installed it. -/
def kD1Cases : IO (List (String × Bool × Bool)) := do
  let arm (extra : List (Value × Value)) : IO ((Nat × String) × Bool) := do
    let p ← tCreate (openGrants := false) (conformance := false)
    EntityCore.Store.bind p.store (localAbs p "app/k8") (make "system/handler" (.map
      ([(.text "interface", .text "system/handler/app/k8")] ++ extra)))
    let v ← EntityCore.Peer.validateOwnGrant p (localAbs p "app/k8")
    pure (← rdSend p EntityCore.Peer.openGrantsScope "app/k8" "run", match v with | .ok none => true | _ => false)
  let (r0, v0) ← arm []
  let (rE, _) ← arm [(.text "internal_scope", .array [])]
  let (rN, _) ← arm [(.text "internal_scope", .null)]
  let (rS, vS) ← arm [(.text "internal_scope", .array [gV ["system/tree"] ["app/*"] ["get"]])]
  let pu ← tCreate (openGrants := false) (conformance := false)
  EntityCore.Store.bind pu.store (localAbs pu "app/k8") (make "system/handler" (.map
    [(.text "interface", .text "system/handler/app/k8")]))
  let rU ← rdSend pu EntityCore.Peer.discoveryFloor "app/k8" "run"
  -- AL1: conformance ON, the echo handler entity REPLACED by a tree write keeps its body (bound by
  -- installed pattern; the tree's entity is the manifest). PLANT: bind by installed hash → RED.
  let q ← tCreate (openGrants := false) (conformance := true)
  let echo := "system/validate/echo"
  EntityCore.Store.bind q.store (localAbs q echo) (make "system/handler" (.map
    [(.text "interface", .text ("system/handler/" ++ echo)), (.text "notes", .text "tree-written")]))
  let rW ← rdSend q EntityCore.Peer.openGrantsScope echo "echo"
  let q2 ← tCreate (openGrants := false) (conformance := true)
  let rI ← rdSend q2 EntityCore.Peer.openGrantsScope echo "echo"
  pure [
    ("K8 a tree-written compiled handler (no expression_path, no internal_scope, no grant): its absent grant takes the exception", v0, true),
    (s!"K8 ... dispatch at an app/ path -> 501 unsupported_operation (no runnable body) (got {r0})", r4Is r0 501 "unsupported_operation", true),
    (s!"K8 ... internal_scope [] -> 501 (got {rE})", r4Is rE 501 "unsupported_operation", true),
    (s!"K8 ... internal_scope null -> 501 (got {rN})", r4Is rN 501 "unsupported_operation", true),
    ("K8 control: a non-empty internal_scope and no grant: the absence is a refusal", vS, false),
    (s!"K8 control ... dispatch -> 403 permission_denied (got {rS})", r4Is rS 403 "permission_denied", true),
    (s!"K8 order: an uncovered caller at that handler -> 403 capability_denied before the 501 (got {rU})",
      r4Is rU 403 "capability_denied", true),
    (s!"AL1 conformance ON, the echo handler entity replaced by a tree write -> 200, the body stays bound to the installed pattern (got {rW})",
      rW.1 == 200, true),
    (s!"K8 control: the echo the peer installed -> 200, its body runs (got {rI})", rI.1 == 200, true) ]

/-- K9 (our drift 3): the peer's own `register` of a compiled handler with an empty grant scope
writes NO grant (§6.2: writes 3 and 4 do not occur). -/
def kD3Cases : IO (List (String × Bool × Bool)) := do
  let arm (extraManifest : List (Value × Value)) (requested : Option Value) : IO (Nat × Bool × Bool) := do
    let p ← tCreate (openGrants := false) (conformance := false)
    let manifest : Value := .map ([(.text "name", .text "app/k9"), (.text "operations", .map [])] ++ extraManifest)
    let req := make "system/handler/register-request" (.map ([(.text "manifest", manifest)]
      ++ (match requested with | some v => [(.text "requested_scope", v)] | none => [])))
    let exec := tExec "k9" (localAbs p "system/handler") "register" req
      p.identity.identityHash none (some (targetsV ["system/handler/app/k9"]))
    let out ← EntityCore.Peer.registerOwnAct p exec   -- F17: the explicit own act
    let g ← EntityCore.Store.getAt p.store (grantPathFor p.localPeer "app/k9")
    let sigBound ← match g with
      | some ge => pure (← EntityCore.Store.getAt p.store (sigPathOf p ge.hash)).isSome
      | none => pure false
    let handlerBound := (← EntityCore.Store.getAt p.store (localAbs p "app/k9")).isSome
      && (← EntityCore.Store.getAt p.store (localAbs p "system/handler/app/k9")).isSome
    pure (out.status, g.isSome || sigBound, handlerBound)
  let sc := Value.array [gV ["system/tree"] ["app/*"] ["get"]]
  let (s0, g0, h0) ← arm [] none
  let (s1, g1, _) ← arm [] (some (.array []))
  let (_, gX, _) ← arm [(.text "expression_path", .text "app/k9-lit")] none
  let (_, gI, _) ← arm [(.text "internal_scope", sc)] none
  let (_, gR, _) ← arm [] (some sc)
  -- a CALLER's register with an empty scope still writes all five
  let pc ← tCreate (openGrants := false) (conformance := false)
  let tReg ← r14Tok pc clientSelf [gV ["system/handler"] ["*"] ["register"], gV ["system/tree"] ["app/*"] ["get"]]
  let rc ← r14Register pc tReg "app/k9c" none
  let gc := (← r14Grant pc "app/k9c").isSome
  pure [
    (s!"K9 the peer's own register, compiled, no requested_scope/internal_scope -> 200 (got {s0})", s0 == 200, true),
    ("K9 ... NO grant and NO grant signature written (writes 3 and 4 do not occur)", g0, false),
    ("K9 ... the handler and its interface ARE written", h0, true),
    (s!"K9 ... requested_scope [] (empty) -> 200 and no grant (got {s1})", s1 == 200 && !g1, true),
    ("K9 control: with an expression_path -> a grant is written", gX, true),
    ("K9 control: with a non-empty internal_scope -> a grant is written", gI, true),
    ("K9 control: with a non-empty requested_scope -> a grant is written", gR, true),
    (s!"K9 control: a CALLER's register with an empty scope -> 200 and a grant is written (got {rc})", rc.1 == 200 && gc, true) ]

-- ══ K-07i-1 (2026-12-07): -F Amendment 4 (F-13: a marker outlives its token's expiry) and
-- Amendment 5 (F14 the naming reads stored authority and reports what it cannot judge; F15 a
-- policy path bound to an entity not held is dead; F16 an undecodable `ttl_ms` is absent; F17 a
-- `register` mints under the authority its access runs under), and -H Amendment 1 (H-4: the
-- link-type test is exact). Planted red, one group per plant (the K-07i-1 report).

/-- The register-request EXECUTE at `system/handler/{pattern}` (local), authored by the peer. -/
def k17Exec (p : EntityCore.Peer.Peer) (pattern : String) (manifestExtra : List (Value × Value))
    (requested : Option (List Value)) : Entity :=
  let manifest : Value := .map ([(.text "name", .text pattern), (.text "operations", .map [])] ++ manifestExtra)
  let req := make "system/handler/register-request" (.map ([(.text "manifest", manifest)]
    ++ (match requested with | some l => [(.text "requested_scope", .array l)] | none => [])))
  tExec "k17" (localAbs p "system/handler") "register" req p.identity.identityHash none
    (some (targetsV ["system/handler/" ++ pattern]))

/-- Nothing of a `register` at `pattern` is bound: the handler, its interface, its grant. -/
def k17Nothing (p : EntityCore.Peer.Peer) (pattern : String) : IO Bool := do
  pure ((← EntityCore.Store.getAt p.store (localAbs p pattern)).isNone
    && (← EntityCore.Store.getAt p.store (localAbs p ("system/handler/" ++ pattern))).isNone
    && (← EntityCore.Store.getAt p.store (grantPathFor p.localPeer pattern)).isNone)

/-- F-17 (-F §14.5, F17), in process. H at `app/h17` holds a grant covering `system/handler`
`register` at `system/handler/app/p17` and nothing else — a peer-own grant (no `minted_under`),
signed and recorded, bound DIRECTLY as the peer's own install binds one, so that no plant of
`register` reaches the fixture. -/
def kF17Cases : IO (List (String × Bool × Bool)) := do
  let regG := gV ["system/handler"] ["system/handler/app/p17"] ["register"]
  let treeG := gV ["system/tree"] ["app/*"] ["get"]
  let setup : IO (EntityCore.Peer.Peer × Option Entity) := do
    let p ← tCreate (openGrants := false) (conformance := false)
    EntityCore.Store.bind p.store (localAbs p "app/h17") (make "system/handler" (.map
      [(.text "interface", .text "system/handler/app/h17"), (.text "internal_scope", .array [regG])]))
    let (hg, hs) := EntityCore.Peer.mintTokenAt p (← EntityCore.Net.nowMs ()) p.identity.identityHash none none [regG]
    let _ ← EntityCore.Peer.recordIssuance p hg
    EntityCore.Store.bind p.store (grantPathFor p.localPeer "app/h17") hg
    EntityCore.Store.bind p.store (sigPathOf p hg.hash) hs
    pure (p, ← EntityCore.Store.getAt p.store (grantPathFor p.localPeer "app/h17"))
  -- the row: H registers at P, on its own behalf, a handler requesting system/tree get on app/*
  let (p1, hG) ← setup
  let a1 ← EntityCore.Peer.registerOnOwnBehalf p1 "app/h17" (k17Exec p1 "app/p17" [] (some [treeG]))
  let none1 ← k17Nothing p1 "app/p17"
  -- control: the peer's own act registers the same handler
  let (p2, _) ← setup
  let a2 ← EntityCore.Peer.registerOwnAct p2 (k17Exec p2 "app/p17" [] (some [treeG]))
  let g2 ← EntityCore.Store.getAt p2.store (grantPathFor p2.localPeer "app/p17")
  let h2 := (← EntityCore.Store.getAt p2.store (localAbs p2 "app/p17")).isSome
  -- H on its own behalf, within its grant: installed, minted under H's grant
  let (p3, hG3) ← setup
  let a3 ← EntityCore.Peer.registerOnOwnBehalf p3 "app/h17" (k17Exec p3 "app/p17" [] (some [regG]))
  let g3 ← EntityCore.Store.getAt p3.store (grantPathFor p3.localPeer "app/p17")
  let mu3 := match g3, hG3 with
    | some g, some h => (bytesField g "minted_under").any (baEq · h.hash)
    | _, _ => false
  -- H at a pattern its grant does not cover: the seat's check_permission
  let (p4, _) ← setup
  let a4 ← EntityCore.Peer.registerOnOwnBehalf p4 "app/h17" (k17Exec p4 "app/q17" [] (some [regG]))
  let none4 ← k17Nothing p4 "app/q17"
  -- a handler with no grant at all
  let (p5, _) ← setup
  let a5 ← EntityCore.Peer.registerOnOwnBehalf p5 "app/nobody" (k17Exec p5 "app/p17" [] (some [regG]))
  -- no authority: a null capability and not the peer's own act
  let (p6, _) ← setup
  let a6 ← EntityCore.Peer.register p6 (k17Exec p6 "app/p17" [] (some [treeG])) (.under none)
  let none6 ← k17Nothing p6 "app/p17"
  let a6b ← EntityCore.Peer.handlersHandler p6 (k17Exec p6 "app/p17" [] none)
  let none6b ← k17Nothing p6 "app/p17"
  pure [
    ("F-17 antecedent: H's grant is installed, covering register at system/handler/app/p17 only", hG.isSome, true),
    (s!"F-17 H registers at P on its own behalf, requesting system/tree get on app/* -> 403 scope_exceeds_authority (got {outcomeAnswer a1})",
      r4Is (outcomeAnswer a1) 403 "scope_exceeds_authority", true),
    ("F-17 ... nothing installed (handler, interface, grant)", none1, true),
    (s!"F-17 control: the peer's own act registers the same handler -> 200 (got {outcomeAnswer a2})", a2.status == 200 && h2, true),
    ("F-17 control ... its grant carries no minted_under and no expires_at",
      (match g2 with | some g => (field g "minted_under").isNone && (field g "expires_at").isNone | none => false), true),
    (s!"F17 H within its grant -> 200 (got {outcomeAnswer a3})", a3.status == 200, true),
    ("F17 ... the grant is minted_under H's own grant (its content hash)", mu3, true),
    (s!"F17 H at a pattern its grant does not cover -> 403 capability_denied (got {outcomeAnswer a4})",
      r4Is (outcomeAnswer a4) 403 "capability_denied", true),
    ("F17 ... nothing installed", none4, true),
    (s!"F17 a handler holding no grant -> 403 capability_denied (got {outcomeAnswer a5})",
      r4Is (outcomeAnswer a5) 403 "capability_denied", true),
    (s!"F17 register with a NULL capability and not the own act -> 403 capability_denied (got {outcomeAnswer a6})",
      r4Is (outcomeAnswer a6) 403 "capability_denied", true),
    ("F17 ... nothing installed", none6, true),
    (s!"F17 ... the handlers handler with no capability (its default) -> 403 capability_denied (got {outcomeAnswer a6b})",
      r4Is (outcomeAnswer a6b) 403 "capability_denied" && none6b, true) ]

/-- Bind `path` to `h` in the tree WITHOUT putting the entity in the content store: a path bound to
an entity this peer does not hold (F15). Pokes the store's internals; no production road. -/
def kBindUnheld (p : EntityCore.Peer.Peer) (path : String) (h : ByteArray) : IO Unit :=
  p.store.mutex.atomically (modify fun d => { d with tree := d.tree.insert path h })

def kUnheldHash : ByteArray := (make "test/k07i-unheld" (.map [(.text "n", .uint 15)])).hash

/-- F-14 (-F §14.5), in process: R = clientSelf holds T1, recorded; an entity carrying
`minted_under` as a TEXT string is bound at `path` (or `path` is bound to a hash not held). -/
def kF14Arm (place : EntityCore.Peer.Peer → String) (unheld : Bool := false) :
    IO (Bool × EntityCore.Peer.IssuedRoots × String) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let now ← EntityCore.Net.nowMs ()
  let (t1, _) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none none [kEchoG]
    (nonce := some (ByteArray.mk (List.replicate 16 (0x14 : UInt8)).toArray))
  let _ ← EntityCore.Peer.recordIssuance p t1
  let path := place p
  if unheld then kBindUnheld p path kUnheldHash
  else EntityCore.Store.bind p.store path (make "primitive/any" (.map
    [(.text "minted_under", .text "not a hash"), (.text "note", .text "f14")]))
  let n ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash now
  pure (fNames n t1.hash, n, path)

/-- F-14 (d) non-map token (2026-12-08; §6.2 *Withdrawal*, folded core 0.8.4.10: *"one that does
not decode (its `data` not a map included)"*): R = clientSelf holds T1, recorded; `mk p` is bound
at `place p`. Answers (T1 named, the naming, the path). -/
def kF14NonMapArm (place : EntityCore.Peer.Peer → String) (mk : EntityCore.Peer.Peer → UInt64 → Entity) :
    IO (Bool × EntityCore.Peer.IssuedRoots × String) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let now ← EntityCore.Net.nowMs ()
  let (t1, _) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none none [kEchoG]
    (nonce := some (ByteArray.mk (List.replicate 16 (0x34 : UInt8)).toArray))
  let _ ← EntityCore.Peer.recordIssuance p t1
  let path := place p
  EntityCore.Store.bind p.store path (mk p now)
  let n ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash now
  pure (fNames n t1.hash, n, path)

def kF14NonMapCases : IO (List (String × Bool × Bool)) := do
  let lists (n : EntityCore.Peer.IssuedRoots) (path : String) : Bool := n.unjudged.any (·.1 == path)
  let grantsAt := fun (p : EntityCore.Peer.Peer) => grantPathFor p.localPeer "app/f14nm"
  let policyAt := fun (p : EntityCore.Peer.Peer) => localAbs p ("system/capability/policy/" ++ zSelf.peerId)
  let tok (d : Value) := fun (_ : EntityCore.Peer.Peer) (_ : UInt64) => make "system/capability/token" d
  let shapes : List (String × Value) :=
    [("a CBOR integer", .uint 7), ("a text string", .text "token"), ("an array", .array [.uint 1, .text "x"])]
  let mut rows : List (String × Bool × Bool) := []
  for (home, place) in [("grants", grantsAt), ("policy", policyAt)] do
    for (what, d) in shapes do
      let (nT1, n, path) ← kF14NonMapArm place (tok d)
      rows := rows ++ [(s!"F-14 (d) non-map token at the {home} home, data {what}: T1 still named, the naming INCOMPLETE, that path listed",
        nT1 && !n.complete && lists n path, true)]
  -- controls: a well-formed own-act token (map data, no minted_under) is judged at either home
  let ownAct := fun (p : EntityCore.Peer.Peer) (now : UInt64) =>
    (EntityCore.Peer.mintTokenAt p now p.identity.identityHash none none [kEchoG]).1
  let (gT1, gN, gP) ← kF14NonMapArm grantsAt ownAct
  let (pT1, pN, pP) ← kF14NonMapArm policyAt ownAct
  pure (rows ++ [
    ("F-14 (d) non-map token control: a well-formed own-act token at the grants home is NOT unjudged (T1 named, COMPLETE)",
      gT1 && gN.complete && !lists gN gP, true),
    ("F-14 (d) non-map token control: the same token at the policy home is NOT unjudged (T1 named, COMPLETE)",
      pT1 && pN.complete && !lists pN pP, true) ])

def kF14Cases : IO (List (String × Bool × Bool)) := do
  let lists (n : EntityCore.Peer.IssuedRoots) (path : String) : Bool := n.unjudged.any (·.1 == path)
  let (aN, aR, _) ← kF14Arm (fun p => localAbs p "app/f14")
  let (oN, oR, _) ← kF14Arm (fun _ => "/" ++ zSelf.peerId ++ "/system/capability/policy/" ++ ySelf.peerId)
  let (bN, bR, bP) ← kF14Arm (fun p => localAbs p ("system/capability/policy/" ++ zSelf.peerId))
  let (cN, cR, cP) ← kF14Arm (fun p => localAbs p ("system/capability/policy/" ++ zSelf.peerId)) (unheld := true)
  let (gN, gR, gP) ← kF14Arm (fun p => grantPathFor p.localPeer "app/f14g") (unheld := true)
  -- (d) a policy entry that does not decode (ttl_ms text) but whose minted_under is T2's hash
  let pd ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let nowD ← EntityCore.Net.nowMs ()
  let (t2, _) := EntityCore.Peer.mintTokenAt pd nowD clientSelf.identityHash none none [kEchoG]
    (nonce := some (ByteArray.mk (List.replicate 16 (0x24 : UInt8)).toArray))
  EntityCore.Store.putEntity pd.store t2
  let dP := localAbs pd ("system/capability/policy/" ++ zSelf.peerId)
  EntityCore.Store.bind pd.store dP (kEntryWith [(.text "ttl_ms", .text "long"), (.text "minted_under", .bytes t2.hash)])
  let dR ← EntityCore.Peer.issuedRootsFor pd clientSelf.identityHash nowD
  let nonMap ← kF14NonMapCases
  pure ([
    ("F-14 (a) a text minted_under at an app/ path: the naming for R includes T1", aN, true),
    ("F-14 (a) ... and is COMPLETE (the app/ entity is not stored authority, not read)", aR.complete, true),
    ("F-14 (a') the same entity under another peer's namespace: T1 named, complete", oN && oR.complete, true),
    ("F-14 (b) the same entity at R's policy path: the naming includes T1", bN, true),
    ("F-14 (b) ... and reports itself INCOMPLETE, listing that path", !bR.complete && lists bR bP, true),
    ("F-14 (c) R's policy path bound to a hash the peer does not hold: T1 named", cN, true),
    ("F-14 (c) ... and INCOMPLETE, listing that path", !cR.complete && lists cR cP, true),
    ("F14 a handler-grant path bound to a hash not held: T1 named, INCOMPLETE, listed", gN && !gR.complete && lists gR gP, true),
    ("F14 (d) a policy entry that does not decode, minted_under T2: T2 STILL named (its root is known)", fNames dR t2.hash, true),
    ("F14 (d) ... and INCOMPLETE, listing that path once", !dR.complete && (dR.unjudged.filter (·.1 == dP)).length == 1, true) ] ++ nonMap)

/-- F-15 / F-16 (-F §14.5), through the real connect handler: `default` grants above the floor
(open); R = zSelf; `prep` sets R's policy path; R authenticates, then renews. Answers (the
authenticate token, the renew token, the entry `request` resolves for R). -/
def kAuthArm (prep : EntityCore.Peer.Peer → IO Unit) : IO (Option Entity × Option Entity × Option Entity) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  prep p
  let (_, t?, conn) ← fAuth p zSelf "k07i"
  let oR ← EntityCore.Peer.connectRenew p conn
  let tR := (bytesField oR.result "token").bind (fun h => (oR.included.find? (fun kv => baEq kv.1 h)).map (·.2))
  let m ← EntityCore.Peer.matchedPolicyEntryOf p zSelf.identityHash (some zSelf.peerId)
  pure (t?, tR, m)

def kF15Cases : IO (List (String × Bool × Bool)) := do
  let defaultG := fun (t : Option Entity) =>
    match fGrantsOf t with
    | some g => fValEq g (.array (EntityCore.Peer.discoveryFloor ++ EntityCore.Peer.openGrantsScope))
    | none => false
  let pathOf (p : EntityCore.Peer.Peer) := localAbs p ("system/capability/policy/" ++ zSelf.peerId)
  let (aT, rT, mT) ← kAuthArm (fun p => kBindUnheld p (pathOf p) kUnheldHash)
  -- control: the same binding, then removed
  let (cT, rC, _) ← kAuthArm (fun p => do
    kBindUnheld p (pathOf p) kUnheldHash
    EntityCore.Store.unbind p.store (pathOf p))
  let deadMatch := match mT with
    | some e => (match field e "grants" with | some (.array l) => l.isEmpty | _ => false)
    | none => false
  pure [
    ("F-15 R's policy path bound to a hash the peer does not hold: R authenticates -> the FLOOR ONLY", fFloorOnly aT, true),
    ("F-15 ... renew reads it dead too -> the floor only", fFloorOnly rT, true),
    ("F-15 ... the token carries no expires_at from it", (aT.bind (fun t => field t "expires_at")).isNone, true),
    ("F15 ... `request`'s ceiling: the matched entry is the dead entry (no grants), never default", deadMatch, true),
    ("F-15 control: the binding removed -> default's grants", defaultG cT, true),
    ("F-15 control ... renew -> default's grants", defaultG rC, true) ]

def kF16Cases : IO (List (String × Bool × Bool)) := do
  let bindR (e : Entity) (p : EntityCore.Peer.Peer) : IO Unit :=
    EntityCore.Store.bind p.store (localAbs p ("system/capability/policy/" ++ zSelf.peerId)) e
  let (tT, _, _) ← kAuthArm (bindR (kEntryWith [(.text "ttl_ms", .text "long")]))
  let (tC, _, _) ← kAuthArm (bindR (make "system/capability/policy-entry" (.map
    [(.text "peer_pattern", .text zSelf.peerId), (.text "grants", .text "all"), (.text "ttl_ms", .uint 60000)])))
  let expC := match tC with
    | some t => (match uintField t "expires_at", uintField t "created_at" with
        | some x, some c => x == c + 60000
        | _, _ => false)
    | none => false
  pure [
    ("F-16 R's entry with ttl_ms a TEXT string: R authenticates -> the FLOOR ONLY", fFloorOnly tT, true),
    ("F-16 ... its token carries NO expires_at (the undecodable ttl_ms is absent)",
      (tT.bind (fun t => field t "expires_at")).isNone && tT.isSome, true),
    ("F-16 control: ttl_ms 60000 and grants not an array -> the floor", fFloorOnly tC, true),
    ("F-16 control ... expires_at = created_at + 60000", expC, true) ]

/-- H-4 (-H §10.1), in process through raw dispatch: as H-1, the presented C of type `typ`, with
`app/receipt` DECLARED to extend `system/capability/token` (bound at the peer's
`system/type/app/receipt`, where `register`'s `types` writes a definition). -/
def kH4Arm (typ : String) : IO (Nat × String) := do
  let p ← EntityCore.Peer.create (openGrants := false) (conformance := true)
  EntityCore.Store.bind p.store (localAbs p "system/type/app/receipt") (make "system/type" (.map
    [(.text "name", .text "app/receipt"), (.text "extends", .text "system/capability/token")]))
  let now ← EntityCore.Net.nowMs ()
  let (r, rs) ← kRoot p
  let (c, cs) := kLink typ clientSelf clientSelf.identityHash r.hash now
  let (a, _) ← fSend p clientSelf c [(r.hash, r), (rs.hash, rs), (cs.hash, cs),
    (p.identity.identityHash, p.identity.peerEntity)] "system/validate/echo" "echo"
  pure a

def kH4Cases : IO (List (String × Bool × Bool)) := do
  let a ← kH4Arm "app/receipt"
  let c ← kH4Arm "system/capability/token"
  pure [
    (s!"H-4 the presented C of a type declared to extend system/capability/token -> 403 capability_denied (got {a})",
      r4Is a 403 "capability_denied", true),
    (s!"H-4 control: C as a system/capability/token -> served 200 (got {c})", c.1 == 200, true) ]

/-- F-13 (-F §13.1), in process. This peer has NO clock seam (`Net.nowMs` is the C clock) and NO
marker housekeeping (nothing outside an authorized tree removal unbinds under
`system/capability/revocations/`). What is driven: T1 expiring in 60 s, recorded and revoked; the
one clock-driven housekeeping the peer has, the record sweep, run at a clock PAST T1's end; T1
presented at the real clock, which is BEFORE its `expires_at` (the clock "set back"). -/
def kF13MCases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := false) (conformance := true)
  let now ← EntityCore.Net.nowMs ()
  let exp := now + 60000
  let past := exp + UInt64.ofNat EntityCore.Capability.SKEW_S_MS + 1000
  let (t1, s1) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none (some exp) [kEchoG]
    (nonce := some (ByteArray.mk (List.replicate 16 (0x13 : UInt8)).toArray))
  let _ ← EntityCore.Peer.recordIssuance p t1
  let inc := [(s1.hash, s1), (p.identity.identityHash, p.identity.peerEntity)]
  let markerPath := EntityCore.Peer.revocationMarkerPath p.localPeer t1.hash
  let (a0, _) ← fSend p clientSelf t1 inc "system/validate/echo" "echo"
  let rv ← EntityCore.Peer.capabilityHandler p (s7RevokeExec p.identity t1) (← peerOwnerCap p) [(t1.hash, t1)]
  -- the row: the record held; no marker housekeeping exists to run; T1 presented
  let (a1, _) ← fSend p clientSelf t1 inc "system/validate/echo" "echo"
  let held1 := (← EntityCore.Store.getAt p.store (kdIssued p t1.hash)).isSome
  let mk1 := (← EntityCore.Store.getAt p.store markerPath).isSome
  -- control: the record sweep at a clock past T1's end drops T1's record; the marker stays
  let dropped ← EntityCore.Peer.sweepIssuanceRecords p past
  let held2 := (← EntityCore.Store.getAt p.store (kdIssued p t1.hash)).isSome
  let mk2 := (← EntityCore.Store.getAt p.store markerPath).isSome
  let (a2, _) ← fSend p clientSelf t1 inc "system/validate/echo" "echo"
  -- control, the marker gone too (an un-revocation, poked): refused at root trust
  EntityCore.Store.unbind p.store markerPath
  let (a3, _) ← fSend p clientSelf t1 inc "system/validate/echo" "echo"
  pure [
    (s!"F-13 antecedent: T1 presented before the revoke -> 200 (got {a0})", a0.1 == 200, true),
    (s!"F-13 antecedent: revoke of T1 under the owner capability -> 200 (got {rv.status})", rv.status == 200, true),
    (s!"F-13 T1 revoked, its record held, presented at a clock before its expires_at -> 403 capability_revoked (got {a1})",
      r4Is a1 403 "capability_revoked" && held1 && mk1, true),
    (s!"F-13 control: the record sweep at a clock past T1's end drops its record ({dropped} dropped) and keeps the marker",
      !held2 && mk2, true),
    (s!"F-13 control ... T1 presented -> 403, refused (got {a2}; revocation precedes the record step, §5.2a)",
      r4Is a2 403 "capability_revoked", true),
    (s!"F-13 control ... the marker removed as well -> 403 capability_denied at root trust (got {a3})",
      r4Is a3 403 "capability_denied", true) ]

/-- F-14 (c) as entity-core-formalization's FM-07d-1 states it (`WithdrawalJudgeRenamed`): a
withdrawal is complete only after a naming that REPORTS ITSELF COMPLETE; an entry whose bytes return
is judged by naming again. A handler grant is stored minted under T1, the one entry on it; T1 has no
issuance record; the grant's bytes are not held → T1 not named, INCOMPLETE, the path listed (control:
that naming alone is not complete). The bytes return → T1 named, complete. T1 revoked → nothing
named, complete. Plus the K-07i-1 alignment row: a root whose `minted_under` is a present NULL is a
root (§1.3, K5), named, complete. -/
def kF14FormCases : IO (List (String × Bool × Bool)) := do
  let p ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let now ← EntityCore.Net.nowMs ()
  let (t1, _) := EntityCore.Peer.mintTokenAt p now clientSelf.identityHash none none [kEchoG]
    (nonce := some (ByteArray.mk (List.replicate 16 (0x34 : UInt8)).toArray))
  EntityCore.Store.putEntity p.store t1
  let (g, _) := EntityCore.Peer.mintTokenAt p now p.identity.identityHash none none []
    (mintedUnder := some t1.hash) (nonce := some (ByteArray.mk (List.replicate 16 (0x35 : UInt8)).toArray))
  let gP := grantPathFor p.localPeer "app/f14c"
  kBindUnheld p gP g.hash
  let n1 ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash now
  EntityCore.Store.putEntity p.store g
  let n2 ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash now
  EntityCore.Store.bind p.store (EntityCore.Peer.revocationMarkerPath p.localPeer t1.hash)
    (make "system/capability/revocation" (Value.map [(.text "token", .bytes t1.hash), (.text "revoked_at", .uint 1)]))
  let n3 ← EntityCore.Peer.issuedRootsFor p clientSelf.identityHash now
  -- the null-root alignment row
  let q ← EntityCore.Peer.create (openGrants := true) (conformance := true)
  let r := make "system/capability/token" (.map [(.text "granter", .bytes q.identity.identityHash),
    (.text "grantee", .bytes clientSelf.identityHash), (.text "grants", .array []),
    (.text "created_at", .uint now), (.text "minted_under", .null)])
  EntityCore.Store.putEntity q.store r
  let (leaf, _) := EntityCore.Peer.mintTokenAt q now q.identity.identityHash none none []
    (mintedUnder := some r.hash) (nonce := some (ByteArray.mk (List.replicate 16 (0x36 : UInt8)).toArray))
  EntityCore.Store.bind q.store (grantPathFor q.localPeer "app/nr") leaf
  let nq ← EntityCore.Peer.issuedRootsFor q clientSelf.identityHash now
  pure [
    ("F-14 (c) formalization: record dropped, grant unheld -> T1 NOT named", !fNames n1 t1.hash, true),
    ("F-14 (c) formalization control: ... that naming is INCOMPLETE, the grant's path listed", !n1.complete && n1.unjudged.any (·.1 == gP), true),
    ("F-14 (c) formalization: the bytes return; naming again includes T1, COMPLETE", fNames n2 t1.hash && n2.complete, true),
    ("F-14 (c) formalization: T1 revoked -> nothing named, complete", n3.roots.isEmpty && n3.complete, true),
    ("K-07i-AL a root whose minted_under is a present null is a root: named, complete", fNames nq r.hash && nq.complete, true) ]

def k7iCases : IO (List (String × Bool × Bool)) := do
  pure ((← kF17Cases) ++ (← kF14Cases) ++ (← kF14FormCases) ++ (← kF15Cases) ++ (← kF16Cases) ++ (← kH4Cases) ++ (← kF13MCases))

def k7fCases : IO (List (String × Bool × Bool)) := do
  pure ((← kK1Cases) ++ (← kF11Cases) ++ (← kF12Cases) ++ (← kNullCases) ++ (← kF13Cases)
    ++ (← kG5Cases) ++ (← kD1Cases) ++ (← kD3Cases))


-- ════════════════════════════════════════════════════════════════════════════════
-- K-08l-1 (arch -08-l §3, core 0.8.4.11, 2026-12-08). Three lines:
--   1  `created_at` at every link, the root included (§5.5 *Validity*: "every link, the root
--      included, is decided by four tests in this order [MUST]"), on the request path AND at
--      every stored-authority walker (§6.2 rule 3, §6.8 item 5).
--   2  §3.10's three types, published at a peer that registers `system/type` (§9.5's
--      conditional class), beside the 54 and the Signature Handler's 2.
--   3  §5.2 *The order*: "link by link from the leaf ... the first failing test decides" — a
--      validity verdict is the first failing LINK's from the leaf, never combined across links.
-- Every created_at row is `created_at = now + 1 h, not_before = now − 1 h, expires_at = now + 2 h`:
-- with a past `not_before` only the created_at test can refuse it (without one, start =
-- created_at and the interval's own not-yet-valid test refuses it, so the row is vacuous).
-- ════════════════════════════════════════════════════════════════════════════════

/-- (1a) the request path's ROOT, single- and multi-signer. Green from the start at this peer:
`walk` runs `temporalOk` (so `linkValidity`, created_at first) on every link, the root's
`[]` arm included — recorded as evidence, not as a change. -/
def k08l1aCases : IO (List (String × Bool × Bool)) := do
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  let hr := 3600000
  let fut (c : Nat) : List (String × Value) :=
    [("created_at", u c), ("not_before", u (now - hr)), ("expires_at", u (now + 2 * hr))]
  let pv ← rdPeer
  let me := pv.identity
  let vTok (extra : List (String × Value)) : Entity :=
    r56Tok me.identityHash clientSelf.identityHash [r56EchoG] extra
  let vUse (t : Entity) : IO (Nat × String) :=
    r56Use pv clientSelf t [sign me t, me.peerEntity] "system/validate/echo" "echo"
  let s1 ← vUse (vTok (fut (now + hr)))
  let s0 ← vUse (vTok (fut now))
  let pk ← rdPeer
  let mk := pk.identity
  let mroot (c : Nat) : Entity := make "system/capability/token" (.map
    [ (.text "granter", .map [(.text "signers", .array [.bytes mk.identityHash, .bytes aSelf.identityHash]),
                              (.text "threshold", u 2)]),
      (.text "grantee", .bytes ySelf.identityHash), (.text "grants", .array [r56EchoG]),
      (.text "created_at", u c), (.text "not_before", u (now - hr)), (.text "expires_at", u (now + 2 * hr)) ])
  let mUse (R : Entity) : IO (Nat × String) :=
    r56Use pk ySelf R [mk.peerEntity, aSelf.peerEntity, ySelf.peerEntity, sign mk R, sign aSelf R]
      "system/validate/echo" "echo"
  let m1 ← mUse (mroot (now + hr))
  let m0 ← mUse (mroot now)
  pure [
    (s!"K08l-1a control: a single-signer root created now (not_before −1 h, expires +2 h) -> 200 (got {s0})", s0.1 == 200, true),
    (s!"K08l-1a a single-signer ROOT created an hour ahead (not_before −1 h, expires +2 h) -> 403 capability_not_yet_valid (got {s1})",
      r4Is s1 403 "capability_not_yet_valid", true),
    (s!"K08l-1a control: a 2-of-2 multi-signer root created now -> 200 (got {m0})", m0.1 == 200, true),
    (s!"K08l-1a a 2-of-2 multi-signer ROOT created an hour ahead (not_before −1 h, expires +2 h) -> 403 capability_not_yet_valid (got {m1})",
      r4Is m1 403 "capability_not_yet_valid", true) ]

/-- (1b) the stored-authority walkers: a policy entry (`policyEntryLive`, the entry itself — a
`system/capability/policy-entry` or the §6.9a token-shaped seed at a policy path — and its
`minted_under` chain), a persisted chain (`parentValid` → `storedAuthorityVerdict`, root and
leaf), and the peer's own handler grant (`validateOwnGrantAt`). -/
def k08l1bCases : IO (List (String × Bool × Bool)) := do
  let sign := EntityCore.Identity.signEntity
  let nowU ← EntityCore.Net.nowMs ()
  let now := nowU.toNat
  let hr := 3600000
  let fut (c : Nat) : List (String × Value) :=
    [("created_at", u c), ("not_before", u (now - hr)), ("expires_at", u (now + 2 * hr))]
  let pe ← rdPeer
  let me := pe.identity
  -- the entry itself: the §6.9a token-shaped seed (a type that declares created_at)
  let seedF := r56Tok me.identityHash me.identityHash [r56EchoG] (fut (now + hr))
  let seed0 := r56Tok me.identityHash me.identityHash [r56EchoG] (fut now)
  let lSeedF ← EntityCore.Peer.policyEntryLive pe seedF nowU
  let lSeed0 ← EntityCore.Peer.policyEntryLive pe seed0 nowU
  -- the entry itself: a policy-entry carrying created_at / not_before (members its type does
  -- not declare; the fail-closed reading judges them, see the report)
  let pEntry (extra : List (String × Value)) : Entity :=
    make "system/capability/policy-entry" (.map
      ([(.text "peer_pattern", .text "default"), (.text "grants", .array [r56EchoG])]
       ++ extra.map (fun kv => (.text kv.1, kv.2))))
  let lPeF ← EntityCore.Peer.policyEntryLive pe (pEntry (fut (now + hr))) nowU
  let lPe0 ← EntityCore.Peer.policyEntryLive pe (pEntry [("expires_at", u (now + 2 * hr))]) nowU
  -- the entry's minted_under chain: a persisted root created an hour ahead
  let rF := r56Tok me.identityHash clientSelf.identityHash [r56EchoG] (fut (now + hr))
  let r0 := r56Tok me.identityHash clientSelf.identityHash [r56EchoG] (fut now)
  EntityCore.Store.putEntity pe.store rF
  EntityCore.Store.putEntity pe.store r0
  let lMuF ← EntityCore.Peer.policyEntryLive pe (pEntry [("minted_under", .bytes rF.hash)]) nowU
  let lMu0 ← EntityCore.Peer.policyEntryLive pe (pEntry [("minted_under", .bytes r0.hash)]) nowU
  -- a persisted two-link chain whose ROOT is future-dated, and one whose LEAF is
  let leafOn (r : Entity) (c : Nat) : Entity :=
    r56Tok clientSelf.identityHash xSelf.identityHash [r56EchoG] (fut c) (some r.hash)
  let cRootF := leafOn rF now
  let cLeafF := leafOn r0 (now + hr)
  let c00 := leafOn r0 now
  for e in [cRootF, cLeafF, c00] do EntityCore.Store.putEntity pe.store e
  let pRootF ← EntityCore.Peer.parentValid pe cRootF.hash nowU
  let pLeafF ← EntityCore.Peer.parentValid pe cLeafF.hash nowU
  let p00 ← EntityCore.Peer.parentValid pe c00.hash nowU
  -- the peer's own handler grant (no minted_under), future-dated
  let ownOf (c : Nat) : IO (Except String (Option Entity)) := do
    let g := r56Tok me.identityHash me.identityHash [] (fut c)
    EntityCore.Store.bind pe.store (grantPathFor pe.localPeer "system/validate/echo") g
    EntityCore.Store.bind pe.store (localAbs pe ("system/signature/" ++ hex g.hash)) (sign me g)
    EntityCore.Peer.validateOwnGrantAt pe "system/validate/echo" nowU
  let gF ← ownOf (now + hr)
  let g0 ← ownOf now
  let isOk (r : Except String (Option Entity)) : Bool := match r with | .ok (some _) => true | _ => false
  let isPD (r : Except String (Option Entity)) : Bool := match r with | .error c => c == "permission_denied" | .ok _ => false
  pure [
    ("K08l-1b control: a token-shaped seed at a policy path created now (not_before −1 h, expires +2 h) is live", lSeed0, true),
    ("K08l-1b a token-shaped seed at a policy path CREATED AN HOUR AHEAD (not_before −1 h, expires +2 h) is not live (policyEntryLive)", lSeedF, false),
    ("K08l-1b control: a policy entry expiring in 2 h is live", lPe0, true),
    ("K08l-1b a policy entry carrying created_at +1 h, not_before −1 h, expires +2 h is not live (policyEntryLive, the entry itself)", lPeF, false),
    ("K08l-1b control: a policy entry whose minted_under root was created now is live", lMu0, true),
    ("K08l-1b a policy entry whose minted_under ROOT was created an hour ahead is not live", lMuF, false),
    ("K08l-1b control: a persisted two-link chain, both links created now -> parentValid", p00, true),
    ("K08l-1b a persisted two-link chain whose ROOT was created an hour ahead -> not parentValid (storedAuthorityVerdict)", pRootF, false),
    ("K08l-1b a persisted two-link chain whose LEAF was created an hour ahead -> not parentValid", pLeafF, false),
    ("K08l-1b control: the peer's own handler grant created now validates (validateOwnGrantAt)", isOk g0, true),
    ("K08l-1b the peer's own handler grant CREATED AN HOUR AHEAD -> 403 permission_denied (validateOwnGrantAt)", isPD gF, true) ]

/-- (2) §3.10's three types, rendered here from the spec's blocks as written, independently of
`TypeDefs`, and compared by content hash with what the peer publishes. -/
def k08l2Expected : List (String × Value) :=
  let tr (t : String) : Value := .map [(.text "type_ref", .text t)]
  let opt (t : String) : Value := .map [(.text "type_ref", .text t), (.text "optional", .bool true)]
  let arrOpt (t : String) : Value := .map [(.text "array_of", tr t), (.text "optional", .bool true)]
  let blk (n : String) (fs : List (String × Value)) : String × Value :=
    (n, .map [(.text "name", .text n), (.text "fields", .map (fs.map (fun kv => (.text kv.1, kv.2))))])
  [ blk "system/type/validate-request"
      [("entity", tr "core/entity"), ("type_name", opt "system/type/name")],
    blk "system/type/validate-result"
      [("valid", tr "primitive/bool"), ("violations", arrOpt "system/type/violation"),
       ("unevaluated_fields", arrOpt "primitive/string")],
    blk "system/type/violation"
      [("field", tr "primitive/string"), ("kind", tr "primitive/string"),
       ("constraint", opt "system/type/name"), ("reason", tr "primitive/string")] ]

def k08l2Cases : IO (List (String × Bool × Bool)) := do
  let p ← tCreate (openGrants := false) (conformance := false)
  let mut rows : List (String × Bool × Bool) := []
  for (n, d) in k08l2Expected do
    let want := make "system/type" d
    let got ← EntityCore.Store.getAt p.store (localAbs p ("system/type/" ++ n))
    let (st, _, res) ← r56Get p ("system/type/" ++ n)
    rows := rows ++ [
      (s!"K08l-2 {n} is published at system/type/{n}, byte-equal to §3.10's block (hash {(got.map (fun e => hex e.hash)).getD "none"})",
        (got.map (fun e => baEq e.hash want.hash)) == some true, true),
      (s!"K08l-2 ... and tree:get serves it (status {st})",
        st == 200 && (res.map (fun e => baEq e.hash want.hash)) == some true, true) ]
  pure rows

/-- (3) validity is decided link by link from the leaf; the first failing link decides. -/
def k08l3Cases : IO (List (String × Bool × Bool)) := do
  let sign := EntityCore.Identity.signEntity
  let now := (← EntityCore.Net.nowMs ()).toNat
  let hr := 3600000
  let pb ← rdPeer
  let me := pb.identity
  let root (extra : List (String × Value)) : Entity :=
    r56Tok me.identityHash xSelf.identityHash [r56AbsG pb "*" "*"] extra
  let link (r : Entity) (extra : List (String × Value)) : Entity :=
    r56Tok xSelf.identityHash clientSelf.identityHash [r56AbsG pb "system/validate/echo" "echo"] extra (some r.hash)
  let useB (r l : Entity) : IO (Nat × String) :=
    r56Use pb clientSelf l [r, sign me r, sign xSelf l, me.peerEntity, xSelf.peerEntity] "system/validate/echo" "echo"
  -- leaf not yet valid (created an hour ahead, its own interval expired as its parent's), root expired
  let rExp := root [("created_at", u 1), ("expires_at", u (now - 60000))]
  let a ← useB rExp (link rExp [("created_at", u (now + hr)), ("not_before", u 1), ("expires_at", u (now - 60000))])
  -- leaf expired, root not yet valid (not_before an hour ahead)
  let rNyv := root [("created_at", u now), ("not_before", u (now + hr)), ("expires_at", u (now + 3 * hr))]
  let b ← useB rNyv (link rNyv [("created_at", u 1), ("expires_at", u (now - 60000))])
  -- leaf expired, root not yet valid by its created_at alone
  let rNyvC := root [("created_at", u (now + hr)), ("not_before", u (now - hr)), ("expires_at", u (now + 3 * hr))]
  let c ← useB rNyvC (link rNyvC [("created_at", u 1), ("expires_at", u (now - 60000))])
  -- control: a VALID leaf under a not-yet-valid root -> the root's verdict (the first FAILING link)
  let d ← useB rNyv (link rNyv [("created_at", u now), ("expires_at", u (now + 2 * hr))])
  pure [
    (s!"K08l-3 leaf NOT YET VALID (created_at +1 h) under an EXPIRED root -> the leaf's 403 capability_not_yet_valid (got {a})",
      r4Is a 403 "capability_not_yet_valid", true),
    (s!"K08l-3 leaf EXPIRED under a NOT-YET-VALID root (not_before +1 h) -> the leaf's 403 capability_expired (got {b})",
      r4Is b 403 "capability_expired", true),
    (s!"K08l-3 leaf EXPIRED under a root created an hour ahead -> the leaf's 403 capability_expired (got {c})",
      r4Is c 403 "capability_expired", true),
    (s!"K08l-3 control: a VALID leaf under a NOT-YET-VALID root -> the root's 403 capability_not_yet_valid (got {d})",
      r4Is d 403 "capability_not_yet_valid", true) ]

def k08lCases : IO (List (String × Bool × Bool)) := do
  pure ((← k08l1aCases) ++ (← k08l1bCases) ++ (← k08l2Cases) ++ (← k08l3Cases))


def main : IO Unit := do
  let peer ← tCreate (openGrants := false) (conformance := false)
  let io ← ioCases peer
  let rc ← rcCases
  let ra ← raCases
  let rd ← rdCases
  let re ← reCases
  let rb ← rbCases
  let ri ← riCases
  let rl ← rlCases
  let rht ← rhTransport
  let rhh ← rhHandler
  let rj ← rjCases
  let rf ← rfCases
  let rm ← rmCases
  let rn ← rnCases
  let io := io ++ rc ++ ra ++ rd ++ re ++ rb ++ ri ++ rkCases ++ rl ++ rht ++ rhh ++ rj ++ rf
    ++ rm ++ rn ++ (← outIdCases) ++ (← rxWire) ++ rxCodecRows ++ (← ruCases) ++ (← rzCases) ++ (← rzaCases) ++ (← caCases) ++ (← rvCases) ++ trancheA
    ++ q7CodecRows ++ (← q7Wire) ++ (← q3Cases) ++ (← q2Cases) ++ (← q5Cases) ++ (← q6Wire) ++ q6CodecRows ++ (← q8Cases)
    ++ (← qrCases) ++ (← qrWire) ++ (← v24Cases) ++ (← xCases) ++ (← s7Cases) ++ (← s13Cases) ++ (← r4Cases) ++ (← r4fCases) ++ (← r56Cases) ++ (← m11Cases) ++ (← r12Cases) ++ (← r14Cases) ++ (← r14TreeCases) ++ (← r14ExpiryCases) ++ (← r15Cases) ++ (← b2Cases) ++ (← sessCases) ++ (← k29Cases) ++ (← chCases) ++ (← pe612Cases) ++ (← tlsBudgetCases) ++ (← p4Cases) ++ (← d5Cases) ++ (← d6Cases) ++ (← k31Cases) ++ (← k31F128Exp) ++ (← k32Cases) ++ (← k33Cases) ++ (← pcCases) ++ ptCases ++ (← c5Cases) ++ (← c67Cases) ++ (← d2Cases) ++ (← kc15Cases) ++ (← x2Cases) ++ (← x12Cases) ++ (← kdCases)
    ++ (← f38Cases) ++ (← f39Cases) ++ (← p41Cases) ++ (← fCases) ++ (← gCases) ++ (← alignCases) ++ (← k7fCases) ++ (← k7iCases) ++ (← k08lCases)
  let mut fails := 0
  for (name, got, expect) in cases ++ msCases ++ scopeCases ++ io do
    if got != expect then
      fails := fails + 1
      IO.eprintln s!"FAIL: {name}  (got {got}, expected {expect})"
  let total := (cases ++ msCases ++ scopeCases ++ io).length
  IO.println s!"verdict-core selftest: {total - fails} pass · {fails} fail (of {total})"
  if fails != 0 then IO.Process.exit 1
