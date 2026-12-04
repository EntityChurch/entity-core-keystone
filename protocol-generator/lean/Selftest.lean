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

open EntityCore (Value)
open EntityCore.Capability
open EntityCore.Model

def mkGrant (resIncl : List String) (resExcl : List String) : Value :=
  .map [(.text "resources",
         .map [(.text "include", .array (resIncl.map (.text ·))),
               (.text "exclude", .array (resExcl.map (.text ·)))])]

/-- A token entity carrying one grant. -/
def tokenWith (grantVals : List Value) : Entity :=
  make "system/capability" (.map [(.text "grants", .array grantVals)])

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
  ("PD-2 COMPOSE: credential + a handler grant that covers -> allow",
    checkOutboundSubDispatch "alice" "bob" "system/validate/echo" "echo"
      pd2HandlerGrant pd2Resource (some { incl := ["bob"], excl := [] }), true),
  -- The ONLY input that separates the two readings: both obvious vectors agree under
  -- either one (sources agree -> allow, no source -> refuse).
  ("PD-2 BYPASS: the SAME relaxation, an op the grant does NOT cover -> refuse",
    checkOutboundSubDispatch "alice" "bob" "system/validate/echo" "put"
      pd2HandlerGrant pd2Resource (some { incl := ["bob"], excl := [] }), false),
  ("PD-2 AMBIENT: no relaxation, foreign target, grant names no peers -> refuse",
    checkOutboundSubDispatch "alice" "bob" "system/validate/echo" "echo"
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
  -- §5.4 rules the CALLER arm separately from the grant arm: the sentinel carves out
  -- nothing here, so the target SURVIVES. Fail-OPEN, and the asymmetry is the point.
  ("effectiveTargets: the caller-exclude arm is fail-OPEN on an unmatchable pattern",
    effectiveTargets lp (execRes (targetsExclV ["system/type/qA"] ["../nope"]))
      == (["system/type/qA"], true), true),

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
  ("decode: a mis-keyed `included` entry answers 400 hash_mismatch",
    decodeAnswer (envWithKey (.bytes "not-this-entitys-content-hash".toUTF8)) == (400, "hash_mismatch"), true),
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
  -- ENTITY-CBOR-ENCODING §5.4 defines this code for tag-policy violations
  -- SPECIFICALLY, and §6.3 disjoins the two cases by CAUSE — so the tag arm keeps it.
  ("§4.11 table: a CBOR tag in a data field keeps non_canonical_ecf",
    EntityCore.Wire.preAdmissionRefusal .tagRejected == (400, "non_canonical_ecf"), true),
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
  let conn ← EntityCore.Peer.Conn.new
  let otherRoot := make "system/protocol/some-other-thing" (.map [(.text "request_id", .text "r-1")])
  let nonExec ← EntityCore.Peer.dispatch peer conn { root := otherRoot, included := [] }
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
  let exec := EntityCore.Wire.makeExecute "rc" (localAbs peer "system/handler") "register" req
    peer.identity.identityHash none (some (targetsV ["system/handler/" ++ pattern]))
  let out ← EntityCore.Peer.register peer exec
  pure out.status

def gV (h r o : List String) : Value := EntityCore.Peer.grantV h r o

-- ── R-c: the serve bound (§6.3, 0.8.3.2) and §6.8's default self-grant (0.8.2.3) ──
-- Proposal §7 case (3), "reach never authorizes", needs check_caller_path and lands
-- with R-a. Case (4), standing authority: N/A — this peer has no continuation
-- extension, so there is no dispatch_capability to arm. Stated, not invented.
def rcCases : IO (List (String × Bool × Bool)) := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  let dflt := ecf (.array EntityCore.Peer.defaultSelfGrant)
  -- PLANT Rc1: bind `[]` again for a handler with no declared scope (`ownGrantsFor`).
  let treeG ← ownGrantsAt peer "system/tree"
  -- PLANT Rc2: add `(some ["*"])` peers to `defaultSelfGrant`.
  let shape := match EntityCore.Peer.defaultSelfGrant with
    | [g] => let pg := parseGrant g
             pg.peers.isNone && pg.handlers.incl == ["*"] && pg.operations.incl == ["*"]
               && pg.resources.incl == ["/*/*"]
    | _ => false
  -- PLANT Rc3: default `grantScope` to `[]` in `register`.
  let s3 ← registerDemo peer "app/rc-default"
  let g3 ← ownGrantsAt peer "app/rc-default"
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
  -- PLANT Rc7: answer a wildcard bound when the own grant is missing.
  let peer7 ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  EntityCore.Store.unbind peer7.store (grantPathFor peer7.localPeer "system/tree")
  let b7 ← EntityCore.Peer.serveBound peer7 "system/tree"
  pure [
    ("R-c: bootstrap system/tree's own grant is §6.8's default self-grant, not []",
      (match treeG with | some v => baEq (ecf v) dflt | none => false), true),
    ("R-c: the default self-grant is {handlers *, operations *, resources /*/*}, peers OMITTED",
      shape, true),
    ("R-c: register with neither requested_scope nor internal_scope takes the default",
      s3 == 200 && (match g3 with | some v => baEq (ecf v) dflt | none => false), true),
    ("R-c: register with an EXPLICIT internal_scope [] keeps it (default is for absent)",
      s4 == 200 && (match g4 with | some (.array []) => true | _ => false), true),
    ("R-c (1): the serve bound is the declared max_scope, carried by register",
      s5 == 200 && (match b5 with | some l => baEq (ecf (.array l)) (ecf (.array [reach])) | none => false), true),
    ("R-c (2): with no max_scope the serve bound is the own grant (here: empty)",
      (match b6 with | some [] => true | _ => false), true),
    ("R-c: no own grant is NO bound (a refusal), never unbounded",
      b7.isNone, true)
  ]


-- ── R-a: row 1 is TWO authorities — check_caller_path (§6.3, 0.8.3.1/.2) ──────
-- Wire-invisible in the both-ALLOW case (proposal §3). The serve bound is narrowed by
-- declaring a max_scope on the tree's own handler entity: the tree ships with the
-- default self-grant, which covers every local path.

structure RaFix where
  peer : EntityCore.Peer.Peer
  cap : Entity

def newRA (callerOps : List String) (callerRes : List String) : IO RaFix := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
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

/-- Dispatch `op` at local `rel` as `clientSelf`, holding a capability the peer minted
with `grants`. Answers (status, code). -/
def rdSend (peer : EntityCore.Peer.Peer) (grants : List Value) (rel op : String) : IO (Nat × String) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none grants
  let params := make "primitive/any" (.map [(.text "ping", .uint 1)])
  let exec := EntityCore.Wire.makeExecute "rd-1" (localAbs peer rel) op params
    clientSelf.identityHash (some cap.hash)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  let env : Envelope := { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig),
      (peer.identity.identityHash, peer.identity.peerEntity) ] }
  let conn ← EntityCore.Peer.Conn.new
  match ← EntityCore.Peer.dispatch peer conn env with
  | none => pure (0, "SILENTLY DROPPED")
  | some r => pure (((uintField r.root "status").getD 0).toNat,
                    ((field r.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")

def rdPeer : IO EntityCore.Peer.Peer := EntityCore.Peer.create (openGrants := false) (conformance := true)

def unbindOwnGrant (peer : EntityCore.Peer.Peer) (rel : String) : IO Unit :=
  EntityCore.Store.unbind peer.store (grantPathFor peer.localPeer rel)

def ownGrantOf (peer : EntityCore.Peer.Peer) (rel : String) : IO Entity := do
  pure ((← EntityCore.Store.getAt peer.store (grantPathFor peer.localPeer rel)).getD default)

def sigPathOf (peer : EntityCore.Peer.Peer) (h : ByteArray) : String :=
  localAbs peer ("system/signature/" ++ hex h)

def rdCases : IO (List (String × Bool × Bool)) := do
  let openG := EntityCore.Peer.openGrantsScope
  let floorG := EntityCore.Peer.discoveryFloor
  let echo := "system/validate/echo"
  -- (A) antecedent. TRAP PLANT Rd0: unbind the bootstrap grant signature again.
  let pA ← rdPeer
  let rA ← rdSend pA openG echo "echo"
  -- (1)/(5) language-native handler, grant absent, caller covered.
  -- PLANT Rd1: skip validateOwnGrant / exempt language-native handlers.
  let p1 ← rdPeer
  unbindOwnGrant p1 echo
  let r1 ← rdSend p1 openG echo "echo"
  -- (2) valid grant, caller NOT covered (discovery floor) — pairs with (1).
  let p2 ← rdPeer
  let r2 ← rdSend p2 floorG echo "echo"
  -- (3) caller not covered AND grant missing. PLANT Rd3: validate before check_permission.
  let p3 ← rdPeer
  unbindOwnGrant p3 echo
  let r3 ← rdSend p3 floorG echo "echo"
  -- (4) covered caller, no grant AND no body. PLANT Rd4: dispatch entity-native
  -- (test the body) before validating the grant.
  let p4 ← rdPeer
  let _ ← registerDemo p4 "app/rd-nobody"
  unbindOwnGrant p4 "app/rd-nobody"
  let r4 ← rdSend p4 openG "app/rd-nobody" "run"
  -- (4′) grant present, no body. PLANT Rd4b: restore `501 no_handler_body`.
  let p4b ← rdPeer
  let _ ← registerDemo p4b "app/rd-nobody"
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
  EntityCore.Store.bind p6d.store (sigPathOf p6d g6d.hash) badSig
  let r6d ← rdSend p6d openG echo "echo"
  -- (6e) a VALID local signature over a DIFFERENT entity, filed at the grant's
  -- signature path: the bytes verify, against the wrong target.
  -- PLANT Rd6e: drop the target == grant hash check.
  let p6e ← rdPeer
  let g6e ← ownGrantOf p6e echo
  let otherE := EntityCore.Identity.signEntity p6e.identity (make "primitive/any" (.map [(.text "x", .uint 8)]))
  EntityCore.Store.bind p6e.store (sigPathOf p6e g6e.hash) otherE
  let r6e ← rdSend p6e openG echo "echo"
  -- (6f) the local key's VALID bytes over the grant, but the `signer` field names
  -- another identity. Added after plant Rd6f (drop only the signer == local check)
  -- survived every other row. PLANT Rd6f: drop the signer check.
  let p6f ← rdPeer
  let g6f ← ownGrantOf p6f echo
  let good := EntityCore.Identity.signEntity p6f.identity g6f
  let misSigned := make "system/signature" (.map
    [ (.text "target", .bytes g6f.hash), (.text "signer", .bytes clientSelf.identityHash),
      (.text "algorithm", .text "ed25519"), (.text "signature", .bytes ((bytesField good "signature").getD ByteArray.empty)) ])
  EntityCore.Store.bind p6f.store (sigPathOf p6f g6f.hash) misSigned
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
    ("R-d (1)/(5): language-native handler with NO grant -> 403 permission_denied", r1 == (403, "permission_denied"), true),
    ("R-d (2): valid grant, uncovered caller -> 403 capability_denied", r2 == (403, "capability_denied"), true),
    ("R-d (3): uncovered caller AND missing grant -> 403 capability_denied (validation runs after)",
      r3 == (403, "capability_denied"), true),
    ("R-d (4): no grant AND no body -> 403 permission_denied, never 501", r4 == (403, "permission_denied"), true),
    ("R-d (4'): grant present, no runnable body -> 501 unsupported_operation", r4b == (501, "unsupported_operation"), true),
    ("R-d (6): grant present, signature absent -> 403 permission_denied", r6 == (403, "permission_denied"), true),
    ("R-d (6b): granter is not the local identity -> 403 permission_denied", r6b == (403, "permission_denied"), true),
    ("R-d (6c): expired grant -> 403 permission_denied", r6c == (403, "permission_denied"), true),
    ("R-d (6d): signature names grant and signer but bytes do not verify -> 403 permission_denied",
      r6d == (403, "permission_denied"), true),
    ("R-d (6e): a valid signature over a DIFFERENT target -> 403 permission_denied",
      r6e == (403, "permission_denied"), true),
    ("R-d (6f): valid bytes, but the signer field is not the local identity -> 403 permission_denied",
      r6f == (403, "permission_denied"), true),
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

/-- A hello EXECUTE through the real connect handler on a fresh connection. -/
def helloWith (peer : EntityCore.Peer.Peer) (peerId : String) (hashFormats : List String) : IO (Nat × String) := do
  let hello := make "system/protocol/connect/hello" (.map
    [ (.text "peer_id", .text peerId), (.text "nonce", .bytes (reHash 7 31)),
      (.text "protocols", .array [.text "entity-core/1.0"]), (.text "timestamp", .uint 1),
      (.text "hash_formats", .array (hashFormats.map (.text ·))), (.text "key_types", .array [.text "ed25519"]) ])
  let exec := EntityCore.Wire.makeExecute "h-1" "system/protocol/connect" "hello" hello clientSelf.identityHash none
  let conn ← EntityCore.Peer.Conn.new
  pure (outcomeAnswer (← EntityCore.Peer.connectHandler peer conn exec []))

def reCases : IO (List (String × Bool × Bool)) := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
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
    pure (match verifyChain { links, rootAuthority := auth } peer.localPeer now with
          | .allow => "allow" | .deny => "deny" | .unresolvableGrantee => "unresolvable")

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

/-- Ingestion binds an `included` signer's signature under its derived peer_id. -/
def rbIngest (peer : EntityCore.Peer.Peer) (keyType : String) : IO Bool := do
  let signer := peerEntityAs peer.identity.publicKey keyType
  let target := make "primitive/any" (.map [(.text "rb", .text keyType)])
  let sig := signAs peer target signer
  -- the envelope ROOT is a different entity: a signature over the root is the
  -- ephemeral request signature, which ingestion deliberately skips.
  let root := make "primitive/any" (.map [(.text "rb-root", .text keyType)])
  EntityCore.Peer.ingestSignatures peer { root, included := [(signer.hash, signer), (sig.hash, sig)] }
  pure (← EntityCore.Store.getAt peer.store (localAbs peer ("system/signature/" ++ hex target.hash))).isSome

def rbCases : IO (List (String × Bool × Bool)) := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  let rootOk ← rbRoot peer "ed25519"
  let rootBad ← rbRoot peer "ed448"
  let linkOk ← rbLink peer "ed25519"
  let linkBad ← rbLink peer "ed448"
  let qOk ← rbQuorum peer "ed25519"
  let qBad ← rbQuorum peer "ed448"
  let ingOk ← rbIngest (← EntityCore.Peer.create (openGrants := false) (conformance := false)) "ed25519"
  let ingBad ← rbIngest (← EntityCore.Peer.create (openGrants := false) (conformance := false)) "ed448"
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
    ("R-b (b) antecedent: an ed25519 signer's signature is bound under its peer_id", ingOk, true),
    -- PLANT Rb1; PLANT Rb4: derive from public_key in ingestSignatures.
    ("R-b (b): an ed448 signer's signature is NOT bound", ingBad, false)
  ]

def main : IO Unit := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  let io ← ioCases peer
  let rc ← rcCases
  let ra ← raCases
  let rd ← rdCases
  let re ← reCases
  let rb ← rbCases
  let io := io ++ rc ++ ra ++ rd ++ re ++ rb
  let mut fails := 0
  for (name, got, expect) in cases ++ msCases ++ scopeCases ++ io do
    if got != expect then
      fails := fails + 1
      IO.eprintln s!"FAIL: {name}  (got {got}, expected {expect})"
  let total := (cases ++ msCases ++ scopeCases ++ io).length
  IO.println s!"verdict-core selftest: {total - fails} pass · {fails} fail (of {total})"
  if fails != 0 then IO.Process.exit 1
