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

open EntityCore (Value)
open EntityCore.Capability
open EntityCore.Model

def mkGrant (resIncl : List String) (resExcl : List String) : Value :=
  .map [(.text "resources",
         .map [(.text "include", .array (resIncl.map (.text ·))),
               (.text "exclude", .array (resExcl.map (.text ·)))])]

/-- A token entity carrying one grant. -/
-- A real `system/capability/token` (it read `system/capability`, a type nothing mints;
-- it passed only while check_path_permission ignored the authority's type — R-n).
def tokenWith (grantVals : List Value) : Entity :=
  make "system/capability/token" (.map [(.text "grants", .array grantVals)])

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
    checkOutboundSubDispatch (fun _ => some) "alice" "bob" "system/validate/echo" "echo"
      pd2HandlerGrant pd2Resource (some { incl := ["bob"], excl := [] }), true),
  -- The ONLY input that separates the two readings: both obvious vectors agree under
  -- either one (sources agree -> allow, no source -> refuse).
  ("PD-2 BYPASS: the SAME relaxation, an op the grant does NOT cover -> refuse",
    checkOutboundSubDispatch (fun _ => some) "alice" "bob" "system/validate/echo" "put"
      pd2HandlerGrant pd2Resource (some { incl := ["bob"], excl := [] }), false),
  ("PD-2 AMBIENT: no relaxation, foreign target, grant names no peers -> refuse",
    checkOutboundSubDispatch (fun _ => some) "alice" "bob" "system/validate/echo" "echo"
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
def rdSendParams (peer : EntityCore.Peer.Peer) (grants : List Value) (rel op : String) (params : Entity)
    (conn? : Option EntityCore.Peer.Conn := none) : IO (Nat × String) := do
  let (cap, capSig) ← EntityCore.Peer.mintToken peer clientSelf.identityHash none grants
  let exec := EntityCore.Wire.makeExecute "rd-1" (localAbs peer rel) op params
    clientSelf.identityHash (some cap.hash)
  let execSig := EntityCore.Identity.signEntity clientSelf exec
  let env : Envelope := { root := exec, included :=
    [ (clientSelf.identityHash, clientSelf.peerEntity), (execSig.hash, execSig),
      (cap.hash, cap), (capSig.hash, capSig),
      (peer.identity.identityHash, peer.identity.peerEntity) ] }
  let conn ← match conn? with | some c => pure c | none => EntityCore.Peer.Conn.new
  match ← EntityCore.Peer.dispatch peer conn env with
  | none => pure (0, "SILENTLY DROPPED")
  | some r => pure (((uintField r.root "status").getD 0).toNat,
                    ((field r.root "result").bind ofCbor |>.bind (fun e => textField e "code")).getD "")

def rdSend (peer : EntityCore.Peer.Peer) (grants : List Value) (rel op : String) : IO (Nat × String) :=
  rdSendParams peer grants rel op (make "primitive/any" (.map [(.text "ping", .uint 1)]))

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

-- ── R-g: resolve_peer_scope (§5.2, 0.8.2.29) — FORM canonicalization of `peers` ──
-- Every `peers` matcher: inbound check_permission, the PD-2 gate's grant, and the
-- credential's relaxation. The go vanguard's lesson is carried: a row that spells the
-- TARGET in the same SHA-256 form is the only one that catches "keep an unresolvable
-- include verbatim" (G2) — a verbatim SHA-256 string never matches an identity-form
-- target, so every other row is blind to it.

def selfOfByte (b : UInt8) : EntityCore.Identity.Self :=
  EntityCore.Identity.ofSeed (ByteArray.mk (List.replicate 32 b).toArray)

/-- Two identities whose system/peer this test controls (the caller `clientSelf` is
ingested by dispatch, so it is never the "not on hand" key). -/
def ySelf : EntityCore.Identity.Self := selfOfByte 0x63
def zSelf : EntityCore.Identity.Self := selfOfByte 0x64

/-- The §1.5 wire-acceptance SHA-256 form (`hash_type 0x01`) of an Ed25519 identity. -/
def shaForm (s : EntityCore.Identity.Self) : String :=
  EntityCore.PeerId.formatPeerId 1 1 (EntityCore.Crypto.sha256 s.publicKey)

def peersTok (incl excl : List String) : Entity :=
  make "system/capability/token" (.map [(.text "grants", .array [.map
      [ (.text "handlers", scopeV ["*"] []), (.text "resources", scopeV ["*"] []),
        (.text "operations", scopeV ["*"] []), (.text "peers", scopeV incl excl) ]])])

/-- check_permission on `get` of `/{target}/system/tree`, through the STORE-BACKED
resolver the dispatch path uses. -/
def rgPerm (peer : EntityCore.Peer.Peer) (target : String) (incl excl : List String) : IO Bool := do
  let exec := make "system/protocol/execute"
    (.map [(.text "operation", .text "get"), (.text "uri", .text ("/" ++ target ++ "/system/tree"))])
  pure (checkPermission (← EntityCore.Peer.peerResolver peer) peer.localPeer peer.localPeer exec
          (peersTok incl excl) "system/tree" == .allow)

def rgPeer (stored : List EntityCore.Identity.Self) : IO EntityCore.Peer.Peer := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  for s in stored do EntityCore.Store.putEntity peer.store s.peerEntity
  pure peer

/-- PD-2 (pure gate) with a credential relaxation `relax`, foreign target `zSelf`. -/
def rgRelax (peer : EntityCore.Peer.Peer) (relax : Scope) : IO Bool := do
  pure (checkOutboundSubDispatch (← EntityCore.Peer.peerResolver peer) peer.localPeer zSelf.peerId
          "system/validate/echo" "echo" pd2HandlerGrant pd2Resource (some relax))

/-- dispatch-outbound through the REAL dispatch, its own grant re-minted (signed, so R-d
admits it) with `peers` = `incl`, ambient arm, target on `zSelf`. A gate that passes
reaches the seam, which this unit has none of: 503 no_outbound_seam. -/
def rgOutbound (stored : List EntityCore.Identity.Self) (incl : List String) : IO (Nat × String) := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := true)
  for s in stored do EntityCore.Store.putEntity peer.store s.peerEntity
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

def rgCases : IO (List (String × Bool × Bool)) := do
  let idZ := zSelf.peerId
  let pZ ← rgPeer [zSelf]
  let pNone ← rgPeer []
  let pY ← rgPeer [ySelf]
  let c0 ← rgPerm pNone idZ [idZ] []
  let c1 ← rgPerm pZ idZ [shaForm zSelf] []
  let c1n ← rgPerm pNone idZ [shaForm zSelf] []
  let c2 ← rgPerm pNone (shaForm ySelf) [shaForm ySelf] []
  let c3a ← rgPerm pY idZ ["*"] [shaForm ySelf]
  let c3 ← rgPerm pNone idZ ["*"] [shaForm ySelf]
  let c3b ← rgPerm pY ySelf.peerId ["*"] [shaForm ySelf]
  let r4a ← rgRelax pY { incl := ["*"], excl := [shaForm ySelf] }
  let r4 ← rgRelax pNone { incl := ["*"], excl := [shaForm ySelf] }
  let r5a ← rgRelax pZ { incl := [shaForm zSelf], excl := [] }
  let o6 ← rgOutbound [zSelf] [shaForm zSelf]
  let o6n ← rgOutbound [] [shaForm zSelf]
  let pL ← rdPeer
  let shaLocal := EntityCore.PeerId.formatPeerId 1 1 (EntityCore.Crypto.sha256 pL.identity.publicKey)
  let all := ["*"]
  let i7 ← rdSend pL [.map [ (.text "handlers", scopeV all []), (.text "resources", scopeV ["*", "/*/*"] []),
                             (.text "operations", scopeV all []), (.text "peers", scopeV [shaLocal] []) ]]
             "system/validate/echo" "echo"
  let i7n ← rdSend pL [.map [ (.text "handlers", scopeV all []), (.text "resources", scopeV ["*", "/*/*"] []),
                              (.text "operations", scopeV all []), (.text "peers", scopeV [shaForm ySelf] []) ]]
              "system/validate/echo" "echo"
  pure [
    ("R-g control: an identity-form include matches its target", c0, true),
    -- PLANT G1: resolvePeerScope returns the scope unresolved (literal match).
    ("R-g (1): include [X in SHA-256 form], X's system/peer stored -> target X allowed", c1, true),
    ("R-g (1) antecedent: the same include with X NOT on hand is dropped -> refused", c1n, false),
    -- PLANT G2: keep an unresolvable include verbatim instead of dropping it.
    ("R-g (3): an unresolvable include is DROPPED even against a target spelled the same way", c2, false),
    ("R-g (2) antecedent: exclude [Y sha], Y resolvable, target != Y -> allowed", c3a, true),
    -- PLANT G3: skip an unresolvable exclude (treat it as non-matching).
    ("R-g (2): exclude [Y sha], Y NOT resolvable -> the grant is skipped -> refused", c3, false),
    -- PLANT G4: keep exclude entries verbatim (resolve includes only).
    ("R-g: a resolvable SHA-256-form exclude excludes its identity-form target", c3b, false),
    ("R-g PD-2 relaxation antecedent: exclude [Y sha], Y resolvable -> relaxes", r4a, true),
    -- PLANT G5: match the credential's relaxation without resolve_peer_scope.
    ("R-g PD-2 relaxation: exclude [Y sha], Y NOT resolvable -> relaxes nothing", r4, false),
    ("R-g PD-2 relaxation: include [Z sha], Z stored -> relaxes to Z", r5a, true),
    -- PLANT G6: the PD-2 site passes `some` (no store resolver). PLANT G7: the PD-2
    -- grant arm matches `peers` literally.
    ("R-g PD-2 dispatch: own grant peers [Z sha], Z stored -> gate passes (503 no_outbound_seam)",
      o6 == (503, "no_outbound_seam"), true),
    ("R-g PD-2 dispatch antecedent: Z not on hand -> 403 capability_denied",
      o6n == (403, "capability_denied"), true),
    -- PLANT G8: inbound dispatch passes `some` to checkPermission.
    ("R-g inbound dispatch: caller grant peers [local in SHA-256 form] -> 200", i7.1 == 200, true),
    ("R-g inbound dispatch antecedent: peers [unresolvable Y sha] -> 403", i7n == (403, "capability_denied"), true)
  ]

-- ── R-T: the TARGET is form-canonicalized before the `peers` match (0.8.3.20, F91) ──
-- §5.2 `canonical_peer_id` on the other operand, at BOTH sites: check_permission and
-- the §1.4 PD-2 gate (the pure gate the dispatch-outbound shell calls, through the same
-- store-backed resolver). Matched raw, an exclude of Y missed Y's SHA-256 form. Case 6
-- is the ONLY row that sees the scope-embedded arm (b): with the fail-closed arm in
-- place, cases 1-5 answer the same whether (b) exists or not.

def xSelf : EntityCore.Identity.Self := selfOfByte 0x65
def wSelf : EntityCore.Identity.Self := selfOfByte 0x66

/-- The §1.4 PD-2 gate, ambient arm (no relaxation), its handler grant's `peers` =
`incl`/`excl`, the sub-dispatch aimed at `target`. -/
def rtPd2 (peer : EntityCore.Peer.Peer) (target : String) (incl excl : List String) : IO Bool := do
  let g := match EntityCore.Peer.ownGrantsFor "system/validate/dispatch-outbound" with
    | [.map kvs] => .map (kvs ++ [(.text "peers", scopeV incl excl)])
    | _ => .null
  let tk := make "system/capability/token" (.map [(.text "grants", .array [g])])
  pure (checkOutboundSubDispatch (← EntityCore.Peer.peerResolver peer) peer.localPeer target
          "system/validate/echo" "echo" tk pd2Resource none)

/-- One R-T case at both sites: (check_permission, PD-2). -/
def rtBoth (peer : EntityCore.Peer.Peer) (target : String) (incl excl : List String) :
    IO (Bool × Bool) :=
  return (← rgPerm peer target incl excl, ← rtPd2 peer target incl excl)

def rtCases : IO (List (String × Bool × Bool)) := do
  let pNone ← rgPeer []
  let pY ← rgPeer [ySelf]
  let pW ← rgPeer [wSelf]
  let exY := [ySelf.peerId]
  let t1 ← rtBoth pNone (shaForm ySelf) ["*"] exY
  let t2 ← rtBoth pY (shaForm ySelf) ["*"] exY
  let t3 ← rtBoth pNone ySelf.peerId ["*"] exY
  let t4 ← rtBoth pNone zSelf.peerId ["*"] exY
  let t5 ← rtBoth pNone (shaForm wSelf) ["*"] []
  let t5a ← rtBoth pW (shaForm wSelf) ["*"] []
  let t6 ← rtBoth pNone (shaForm xSelf) [xSelf.peerId] []
  pure [
    -- PLANT T1: match the target raw. PLANT T3 (unresolvable target matched raw): 5.
    ("R-T (1) check_permission: exclude [Y id], target Y sha, Y NOT recorded -> deny", t1.1, false),
    ("R-T (1) PD-2: exclude [Y id], target Y sha, Y NOT recorded -> deny", t1.2, false),
    ("R-T (2) check_permission: exclude [Y id], target Y sha, Y recorded -> deny", t2.1, false),
    ("R-T (2) PD-2: exclude [Y id], target Y sha, Y recorded -> deny", t2.2, false),
    ("R-T (3) check_permission: exclude [Y id], target Y id -> deny", t3.1, false),
    ("R-T (3) PD-2: exclude [Y id], target Y id -> deny", t3.2, false),
    -- PLANT T4: the peers match always false.
    ("R-T (4) control check_permission: exclude [Y id], target Z id -> allow", t4.1, true),
    ("R-T (4) control PD-2: exclude [Y id], target Z id -> allow", t4.2, true),
    ("R-T (5) check_permission: include [*], target sha of an UNRECORDED key -> deny", t5.1, false),
    ("R-T (5) PD-2: include [*], target sha of an UNRECORDED key -> deny", t5.2, false),
    ("R-T (5) antecedent check_permission: the same handle, key recorded -> allow", t5a.1, true),
    ("R-T (5) antecedent PD-2: the same handle, key recorded -> allow", t5a.2, true),
    -- PLANT T2: delete the scope-embedded (b) arm of canonical_peer_id.
    ("R-T (6) check_permission: include [X id], target X sha, X NOT recorded -> allow", t6.1, true),
    ("R-T (6) PD-2: include [X id], target X sha, X NOT recorded -> allow", t6.2, true)
  ]

-- ── R-i: §4.6 step 3 tests the BINDING, not the FORM (0.8.2.29) ──────────────
-- Driven in-process through the real connect handler so the STORED remote id is
-- asserted (the drivable half of "canonicalize on acceptance").

/-- hello (as `helloPid`) then authenticate (as `authPid`, proving `clientSelf`'s key)
on one fresh connection. Answers the authenticate (status, code), the stored remote id,
and how many of the minted token's grants are the `app/ri` marker grant. -/
def riHandshake (peer : EntityCore.Peer.Peer) (helloPid authPid : String) :
    IO ((Nat × String) × Option String × Nat) := do
  let conn ← EntityCore.Peer.Conn.new
  let hello := make "system/protocol/connect/hello" (.map
    [ (.text "peer_id", .text helloPid), (.text "nonce", .bytes (reHash 7 31)),
      (.text "protocols", .array [.text "entity-core/1.0"]), (.text "timestamp", .uint 1),
      (.text "hash_formats", .array [.text "ecfv1-sha256"]), (.text "key_types", .array [.text "ed25519"]) ])
  let h ← EntityCore.Peer.connectHandler peer conn
    (EntityCore.Wire.makeExecute "h-1" "system/protocol/connect" "hello" hello clientSelf.identityHash none) []
  let nonce := (bytesField h.result "nonce").getD ByteArray.empty
  let auth := make "system/protocol/connect/authenticate" (.map
    [ (.text "peer_id", .text authPid), (.text "public_key", .bytes clientSelf.publicKey),
      (.text "key_type", .text "ed25519"), (.text "nonce", .bytes nonce) ])
  let sig := EntityCore.Identity.signEntity clientSelf auth
  let o ← EntityCore.Peer.connectHandler peer conn
    (EntityCore.Wire.makeExecute "a-1" "system/protocol/connect" "authenticate" auth clientSelf.identityHash none)
    [(sig.hash, sig)]
  let nGrants := match bytesField o.result "token" with
    | some th => match o.included.find? (fun kv => baEq kv.1 th) with
      | some (_, tk) => ((grantsOfToken tk).filter (fun g => g.handlers.incl == ["app/ri"])).length
      | none => 0
    | none => 0
  pure (outcomeAnswer o, ← conn.helloPeerId.get, nGrants)

def riCases : IO (List (String × Bool × Bool)) := do
  let canon := clientSelf.peerId
  let sha := shaForm clientSelf
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  let (a0, s0, _) ← riHandshake peer canon canon
  let (a1, s1, _) ← riHandshake peer canon sha
  let (a2, _, _) ← riHandshake peer canon (shaForm ySelf)
  let (a3, s3, _) ← riHandshake peer sha sha
  let (a4, _, _) ← riHandshake peer sha canon
  let (a5, _, _) ← riHandshake peer ySelf.peerId canon
  let (a6, _, _) ← riHandshake peer canon "not-a-peer-id-0OIl"
  -- A seed-policy entry at the CANONICAL Base58 path: a tree lookup keyed on the
  -- presented SHA-256 spelling misses it and mints the discovery floor alone.
  let pp ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  EntityCore.Store.bind pp.store ("/" ++ pp.localPeer ++ "/system/capability/policy/" ++ canon)
    (make "system/capability/policy-entry" (.map [(.text "grants", .array [gV ["app/ri"] ["app/ri/*"] ["get"]])]))
  let (a7, _, n7) ← riHandshake pp canon sha
  pure [
    ("R-i control: canonical hello + canonical authenticate -> 200, stored canonical",
      a0.1 == 200 && s0 == some canon, true),
    -- PLANT I1: compare against the canonical derivation (the pre-.29 test).
    ("R-i (1)/(3): canonical hello, SHA-256-form authenticate for the same key -> accepted",
      a1.1 == 200, true),
    ("R-i (1): the stored remote id is the CANONICAL form after a SHA-256-form authenticate",
      s1 == some canon, true),
    -- PLANT I3: compare only the key_type of the presented peer_id.
    ("R-i (2): a SHA-256-form peer_id of ANOTHER key -> 401 identity_mismatch",
      a2 == (401, "identity_mismatch"), true),
    -- PLANT I2: keep the presented (hello) spelling as the stored remote id.
    ("R-i: hello AND authenticate in SHA-256 form -> accepted, stored id canonical",
      a3.1 == 200 && s3 == some canon, true),
    -- PLANT I4: compare hello vs authenticate peer_ids as strings.
    ("R-i (3): SHA-256-form hello, canonical authenticate, same key -> accepted",
      a4.1 == 200, true),
    -- PLANT I5: drop the hello-vs-authenticate comparison.
    ("R-i: a hello naming ANOTHER identity -> 401 identity_mismatch", a5 == (401, "identity_mismatch"), true),
    -- R-f′ (§4.7 step 4, 0.8.3.14): a peer_id that does not decode is STRUCTURE, so
    -- this row, which pinned 401 identity_mismatch before the refusal order was
    -- total, now pins 400 invalid_request.
    ("R-i/R-f′: an unparseable authenticate peer_id -> 400 invalid_request (step 4)",
      a6 == (400, "invalid_request"), true),
    -- PLANT I6: hand the PRESENTED peer_id to the seed-policy lookup.
    ("R-i: seed policy is looked up under the canonical id after a SHA-256-form authenticate",
      a7.1 == 200 && n7 == 1, true)
  ]

-- ── R-f′: §4.7's total refusal order (0.8.3.5, total at 0.8.3.14) ────────────
-- One single-failure input per step, one double failure per adjacent pair (the FIRST
-- step answers), and the consumed-nonce sequence (§4.6 Hardening). Driven in-process
-- through the real connect handler. The candidate oracle asks only the two
-- unknown-operation rows; the rest is here. Mirrors go's connect_order_test.go.
-- PLANTS (each must redden the named rows):
--   F1 unknown connect op back to 400 invalid_request   → "R-f′ (2)"
--   F2 hello: structure before state                    → "R-f′ (3+4)"
--   F3 hello: hash_formats before protocols (swap 5/6)  → "R-f′ (5+6)"
--   F4 hello: key types before hash_formats (swap 6/7)  → "R-f′ (6+7)"
--   F4b hello: ONLY the peer_id key-type arm of step 7 ahead of hash_formats
--                                                       → "R-f′ (6+7′)"
--   F5 hello: protocols before structure (swap 4/5)     → "R-f′ (4+5)"
--   F6 a refused authenticate leaves the nonce live     → "R-f′ consumed"
--   F7 authenticate: structure before state             → "R-f′ authenticate (3)"

/-- `base` with `set` overriding fields and `drop` removing them. -/
def rfFields (base set : List (String × Value)) (drop : List String) : Value :=
  let keep := base.filter (fun kv => !(drop.contains kv.1) && !(set.any (·.1 == kv.1)))
  .map ((keep ++ set).map (fun kv => (.text kv.1, kv.2)))

/-- A valid hello from `clientSelf`, with overrides. -/
def rfHelloP (set : List (String × Value) := []) (drop : List String := []) : Entity :=
  make "system/protocol/connect/hello" (rfFields
    [ ("peer_id", .text clientSelf.peerId), ("nonce", .bytes (reHash 7 31)),
      ("protocols", .array [.text "entity-core/1.0"]), ("timestamp", .uint 1),
      ("hash_formats", .array [.text "ecfv1-sha256"]), ("key_types", .array [.text "ed25519"]) ]
    set drop)

/-- Run connect `op` (`none` = the operation field absent) on `conn`. -/
def rfRun (peer : EntityCore.Peer.Peer) (conn : EntityCore.Peer.Conn) (op : Option String)
    (params : Entity) (included : List (ByteArray × Entity) := []) : IO (Nat × String) := do
  let exec := match op with
    | some o => EntityCore.Wire.makeExecute "rf-1" "system/protocol/connect" o params clientSelf.identityHash none
    | none => make "system/protocol/execute" (.map
        [ (.text "request_id", .text "rf-1"), (.text "uri", .text "system/protocol/connect"),
          (.text "params", toCbor params), (.text "author", .bytes clientSelf.identityHash) ])
  pure (outcomeAnswer (← EntityCore.Peer.connectHandler peer conn exec included))

/-- A valid authenticate against `conn`'s live nonce (or `nonce`), signed or not. -/
def rfAuth (peer : EntityCore.Peer.Peer) (conn : EntityCore.Peer.Conn) (sign : Bool)
    (set : List (String × Value) := []) (drop : List String := []) : IO (Nat × String) := do
  let live := (← conn.issuedNonce.get).getD ByteArray.empty
  let auth := make "system/protocol/connect/authenticate" (rfFields
    [ ("peer_id", .text clientSelf.peerId), ("public_key", .bytes clientSelf.publicKey),
      ("key_type", .text "ed25519"), ("nonce", .bytes live) ] set drop)
  let sig := EntityCore.Identity.signEntity clientSelf auth
  rfRun peer conn (some "authenticate") auth
    ((if sign then [(sig.hash, sig)] else []) ++ [(clientSelf.identityHash, clientSelf.peerEntity)])

def rfHelloOn (peer : EntityCore.Peer.Peer) (conn : EntityCore.Peer.Conn)
    (set : List (String × Value) := []) (drop : List String := []) : IO (Nat × String) :=
  rfRun peer conn (some "hello") (rfHelloP set drop)

/-- A fresh connection, a hello on it, and the hello's answer. -/
def rfHalfOpen (peer : EntityCore.Peer.Peer) : IO (EntityCore.Peer.Conn × (Nat × String)) := do
  let c ← EntityCore.Peer.Conn.new
  let h ← rfHelloOn peer c
  pure (c, h)

def rfFresh (peer : EntityCore.Peer.Peer) (set : List (String × Value) := [])
    (drop : List String := []) : IO (Nat × String) := do
  rfHelloOn peer (← EntityCore.Peer.Conn.new) set drop

def rfCases : IO (List (String × Bool × Bool)) := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  let strs (xs : List String) : Value := .array (xs.map (.text ·))
  -- antecedent: a well-formed hello then a signed authenticate establish.
  let (cE, hE) ← rfHalfOpen peer
  let aE ← rfAuth peer cE true
  -- (2) unknown op in every state.
  let u1 ← rfRun peer (← EntityCore.Peer.Conn.new) (some "frobnicate") (rfHelloP)
  let (cH, _) ← rfHalfOpen peer
  let u2 ← rfRun peer cH (some "ping") (rfHelloP)
  let u3 ← rfRun peer cE (some "frobnicate") (rfHelloP)
  -- (4) absent operation name.
  let u4 ← rfRun peer (← EntityCore.Peer.Conn.new) none (rfHelloP)
  -- (3+4) state before structure.
  let s1 ← rfHelloOn peer cH [] ["protocols"]
  let s2 ← rfHelloOn peer cE [] ["protocols"]
  -- (4) hello structure singles.
  let structIn : List (String × List (String × Value) × List String) :=
    [ ("protocols absent", [], ["protocols"]),
      ("protocols empty", [("protocols", strs [])], []),
      ("protocols not an array", [("protocols", .text "entity-core/1.0")], []),
      ("hash_formats not a text array", [("hash_formats", .array [.uint 1])], []),
      ("key_types not a text array", [("key_types", .text "ed25519")], []),
      ("peer_id absent", [], ["peer_id"]),
      ("nonce absent", [], ["nonce"]),
      ("peer_id undecodable", [("peer_id", .text "0OIl")], []) ]
  let mut structRows : List (String × Bool × Bool) := []
  for (name, set, drop) in structIn do
    let r ← rfFresh peer set drop
    structRows := structRows ++ [(s!"R-f′ (4) hello {name} -> 400 invalid_request", r == (400, "invalid_request"), true)]
  -- (7) a peer_id that DECODES under an unallocated key type is not structure.
  let unalloc := EntityCore.PeerId.formatPeerId 0x7f 0x00 (ByteArray.mk (Array.replicate 32 0))
  let k7 ← rfFresh peer [("peer_id", .text unalloc)]
  -- (5) (6) (7) singles.
  let n5 ← rfFresh peer [("protocols", strs ["entity-core/9"])]
  let n6 ← rfFresh peer [("hash_formats", strs ["x"])]
  let n7 ← rfFresh peer [("key_types", strs ["x"])]
  -- doubles.
  let d45 ← rfFresh peer [("protocols", strs ["entity-core/9"])] ["peer_id"]
  let d56 ← rfFresh peer [("protocols", strs ["entity-core/9"]), ("hash_formats", strs ["x"])]
  let d67 ← rfFresh peer [("hash_formats", strs ["x"]), ("key_types", strs ["x"])]
  -- Step 7 has TWO arms; d67 fails only the accept-set. This one fails the OTHER arm,
  -- the peer_id's key type (a plant moving only that arm survived haskell's d67).
  let d67b ← rfFresh peer [("hash_formats", strs ["x"]), ("peer_id", .text unalloc)]
  -- authenticate: state precedes structure and §4.6 step 0.
  let a3 ← rfAuth peer (← EntityCore.Peer.Conn.new) true [("key_type", .text "x")] ["public_key"]
  -- authenticate structure, unsigned (an absent field AND a bad signature → 400).
  let mut authRows : List (String × Bool × Bool) := []
  for f in ["nonce", "peer_id", "public_key", "key_type"] do
    let (c, _) ← rfHalfOpen peer
    let r ← rfAuth peer c false [] [f]
    authRows := authRows ++ [(s!"R-f′ (4) authenticate {f} absent, unsigned -> 400 invalid_request",
      r == (400, "invalid_request"), true)]
  -- consumed nonce: refused at §4.6 step 2, then the right nonce, then a hello.
  let (cN, _) ← rfHalfOpen peer
  let n0 := (← cN.issuedNonce.get).getD ByteArray.empty
  let c1 ← rfAuth peer cN false
  let c2 ← rfAuth peer cN true [("nonce", .bytes n0)]
  let c3 ← rfHelloOn peer cN
  pure ([
    ("R-f′ antecedent: well-formed hello 200, signed authenticate 200", hE.1 == 200 && aE.1 == 200, true),
    ("R-f′ (2) unknown connect op on a fresh connection -> 501 unsupported_operation",
      u1 == (501, "unsupported_operation"), true),
    ("R-f′ (2) ping on a half-open connection -> 501 unsupported_operation",
      u2 == (501, "unsupported_operation"), true),
    ("R-f′ (2) unknown connect op on an established connection -> 501 unsupported_operation",
      u3 == (501, "unsupported_operation"), true),
    ("R-f′ (4) operation name absent -> 400 invalid_request", u4 == (400, "invalid_request"), true),
    ("R-f′ (3+4) second hello on half-open, protocols absent -> 409 connection_sequence_error",
      s1 == (409, "connection_sequence_error"), true),
    ("R-f′ (3+4) second hello on established, protocols absent -> 409 connection_already_established",
      s2 == (409, "connection_already_established"), true) ] ++ structRows ++ [
    ("R-f′ (7) peer_id decoding to unallocated key type 0x7f -> 400 unsupported_key_type",
      k7 == (400, "unsupported_key_type"), true),
    ("R-f′ (5) protocols disjoint -> 400 incompatible_protocol", n5 == (400, "incompatible_protocol"), true),
    ("R-f′ (6) hash_formats disjoint -> 400 incompatible_hash_format", n6 == (400, "incompatible_hash_format"), true),
    ("R-f′ (7) key_types excludes ed25519 -> 400 unsupported_key_type", n7 == (400, "unsupported_key_type"), true),
    ("R-f′ (4+5) peer_id absent AND protocols disjoint -> 400 invalid_request", d45 == (400, "invalid_request"), true),
    ("R-f′ (5+6) protocols AND hash_formats disjoint -> 400 incompatible_protocol",
      d56 == (400, "incompatible_protocol"), true),
    ("R-f′ (6+7) hash_formats disjoint AND key_types excludes ours -> 400 incompatible_hash_format",
      d67 == (400, "incompatible_hash_format"), true),
    ("R-f′ (6+7′) hash_formats disjoint AND peer_id key type 0x7f -> 400 incompatible_hash_format",
      d67b == (400, "incompatible_hash_format"), true),
    ("R-f′ authenticate (3) pre-hello, bad key_type AND public_key absent -> 401 invalid_nonce",
      a3 == (401, "invalid_nonce"), true) ] ++ authRows ++ [
    ("R-f′ consumed: unsigned authenticate -> 401 authentication_failed",
      c1 == (401, "authentication_failed"), true),
    ("R-f′ consumed: then a signed authenticate echoing the same nonce -> 401 invalid_nonce",
      c2 == (401, "invalid_nonce"), true),
    ("R-f′ consumed: then a hello -> 409 connection_sequence_error",
      c3 == (409, "connection_sequence_error"), true) ])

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
-- §1.5 allocates hash_type 0x00 and 0x01 only; any other is 400 unsupported_key_type —
-- at §4.7 step 7 for hello, at §4.6 step 3's place (AFTER the signature) for
-- authenticate. 400 invalid_request is kept for a peer_id that does not decode,
-- including a digest of the wrong length for its declared types. Mirrors go's
-- hash_type_test.go. PLANTS:
--   M1 accept any hash_type that parses            → "R-m hello", "R-m authenticate signed"
--   M2 refuse the hash_type at authenticate step 0 → "R-m authenticate unsigned"
--   M3 drop the digest-length check                → "R-m digest length"
def rmCases : IO (List (String × Bool × Bool)) := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  let ht7f := EntityCore.PeerId.formatPeerId 1 0x7f clientSelf.publicKey
  let h ← rfFresh peer [("peer_id", .text ht7f)]
  let (cS, _) ← rfHalfOpen peer
  let aS ← rfAuth peer cS true [("peer_id", .text ht7f)]
  let (cU, _) ← rfHalfOpen peer
  let aU ← rfAuth peer cU false [("peer_id", .text ht7f)]
  let short := EntityCore.PeerId.formatPeerId 1 0 (ByteArray.mk (Array.replicate 31 0))
  let d ← rfFresh peer [("peer_id", .text short)]
  pure [
    ("R-m hello: peer_id hash_type 0x7f -> 400 unsupported_key_type (step 7)",
      h == (400, "unsupported_key_type"), true),
    ("R-m authenticate signed: peer_id hash_type 0x7f -> 400 unsupported_key_type (§4.6 step 3's place)",
      aS == (400, "unsupported_key_type"), true),
    ("R-m authenticate unsigned: peer_id hash_type 0x7f -> 401 authentication_failed (signature first)",
      aU == (401, "authentication_failed"), true),
    ("R-m digest length: hello peer_id with a 31-byte identity digest -> 400 invalid_request (step 4)",
      d == (400, "invalid_request"), true) ]

-- ── R-n: check_path_permission on a null/non-capability authority DENIES; the
-- Level-2 property (§6.3, 0.8.3.17). AUDIT: no code change; these rows pin it.
-- PLANTS:
--   N1 a null/undecodable authority covers everything (peer-root) → "R-n (a)"
--   N1b drop the capability-type check in checkPathPermission       → "R-n (a)" (its non-capability
--       authority carries a COVERING grants array, so only the type can refuse it)
--   N2 resolve the path's existence before check_caller_path       → "R-n (b)"
def rnCases : IO (List (String × Bool × Bool)) := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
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

-- ── R-o: the envelope's own signature is not ingested (§6.5, 0.8.3.18) ─────────
-- One ingestion path exists (`ingestSignatures`, inbound non-connect EXECUTE); nothing
-- is ingested from a response. PLANT O1: ingest every signature → "R-o".
def roCases : IO (List (String × Bool × Bool)) := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  let signer := peerEntityAs peer.identity.publicKey "ed25519"
  let root := make "primitive/any" (.map [(.text "ro", .text "root")])
  let capTok := make "system/capability/token" (.map [(.text "grants", .array [])])
  let own := signAs peer root signer
  let capSig := signAs peer capTok signer
  EntityCore.Peer.ingestSignatures peer
    { root, included := [(signer.hash, signer), (own.hash, own), (capSig.hash, capSig)] }
  let ownBound := (← EntityCore.Store.getAt peer.store (localAbs peer ("system/signature/" ++ hex root.hash))).isSome
  let ownStored := (← EntityCore.Store.getByHash peer.store own.hash).isSome
  let capBound := (← EntityCore.Store.getAt peer.store (localAbs peer ("system/signature/" ++ hex capTok.hash))).isSome
  pure [
    ("R-o: the envelope's own signature is neither bound nor stored; a capability signature in it IS bound",
      !ownBound && !ownStored && capBound, true) ]

-- ── live-loopback helpers (R-h, R-j) ─────────────────────────────────────────
-- EVERY CALL BELOW THAT COULD HANG IS BOUNDED (the go vanguard's lesson: an unbounded
-- precondition turns a plant into a stuck binary instead of a named FAIL).

/-- `act`, bounded: `none` if it has not finished (or it threw) within `ms`. -/
def within {α : Type} (ms : Nat) (act : IO α) : IO (Option α) := do
  let p : IO.Promise (Option α) ← IO.Promise.new
  let _ ← IO.asTask (do let r ← act; p.resolve (some r)) .dedicated
  let _ ← IO.asTask (do IO.sleep (UInt32.ofNat ms); p.resolve none) .dedicated
  pure ((← IO.wait p.result?).getD none)

/-- A connected loopback pair: (server fd, client fd). -/
def loopPair : IO (UInt32 × UInt32) := do
  let lfd ← EntityCore.Net.tcpListen 0
  let port ← EntityCore.Net.tcpBoundPort lfd
  let c ← EntityCore.Net.tcpConnect port
  let s ← EntityCore.Net.tcpAccept lfd
  EntityCore.Net.tcpClose lfd
  pure (s, c)

def nowN : IO Nat := do pure (← EntityCore.Net.nowMs ()).toNat

def mkReq (rid : String) : Envelope :=
  { root := EntityCore.Wire.makeExecute rid "system/validate/echo" "echo"
              (make "primitive/any" (.map [(.text "x", .uint 1)])) clientSelf.identityHash none,
    included := [] }

def mkResp (rid : String) : Envelope :=
  { root := EntityCore.Wire.makeResponse rid 200 (make "primitive/any" (.map [])), included := [] }

/-- (request_id, status) of a frame read from `fd`, bounded; `none` = nothing (EOF or
timeout — `eofWithin` tells them apart). -/
def readIdStatus (fd : UInt32) (ms : Nat) : IO (Option (String × Nat)) := do
  match ← within ms (EntityCore.Net.readFrame fd) with
  | some (some env) => pure (some ((textField env.root "request_id").getD "?",
                                    ((uintField env.root "status").getD 0).toNat))
  | _ => pure none

/-- Did `fd` reach EOF (the other side closed) within `ms`? -/
def eofWithin (fd : UInt32) (ms : Nat) : IO Bool := do
  match ← within ms (EntityCore.Net.readFrame fd) with
  | some none => pure true
  | _ => pure false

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
  let cio ← EntityCore.Transport.ConnIO.new s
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
  let _ ← within 2000 (do let _ ← EntityCore.Net.readFrame c; let _ ← EntityCore.Net.readFrame c; pure ())
  let el ← nowN
  if el < t2 + 600 then IO.sleep (UInt32.ofNat (t2 + 600 - el))
  EntityCore.Net.writeFrame c (mkResp "hB")
  let ra := match ← IO.wait ta with | .ok r => r | .error _ => none
  let ea := (← nowN) - t2
  let rb := match ← IO.wait tb with | .ok r => r | .error _ => none
  EntityCore.Net.tcpClose c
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
  let conn ← EntityCore.Peer.Conn.new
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
  let send (d : Option Value) (conn? : Option EntityCore.Peer.Conn := none) :=
    rdSendParams peer EntityCore.Peer.openGrantsScope dout "dispatch" (rhParams d) conn?
  -- PLANT H4: treat 0 as absent.
  let r0 ← send (some (.uint 0))
  let rT ← send (some (.text "500"))
  -- PLANT H5: clamp to the ceiling instead of refusing.
  let rBig ← send (some (.uint 600001))
  let rMax ← send (some (.uint 600000))
  -- PLANT H6: map expiry to no_outbound_seam.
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
      rMax == (503, "no_outbound_seam"), true),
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
def rjServe (s : UInt32) (delayMs : Nat) : IO Unit := do
  let cio ← EntityCore.Transport.ConnIO.new s
  let onExecute (env : Envelope) : IO Unit := do
    IO.sleep (UInt32.ofNat delayMs)
    try EntityCore.Transport.writeFramed cio (mkResp ((textField env.root "request_id").getD "")) catch _ => pure ()
  let _ ← IO.asTask (do
    EntityCore.Transport.readLoop cio onExecute
    EntityCore.Transport.closeConn cio
    EntityCore.Net.tcpClose s) .dedicated
  pure ()

def oversizeHeader : ByteArray := EntityCore.Net.be32 (EntityCore.Wire.maxFrame + 1)

def rjCases : IO (List (String × Bool × Bool)) := do
  -- in flight: a slow request is admitted, then an oversize frame, then one more.
  let (s, c) ← loopPair
  rjServe s 400
  let _ ← within 5000 (do
    EntityCore.Net.writeFrame c (mkReq "slow-1")
    EntityCore.Net.tcpSendRaw c (oversizeHeader ++ ByteArray.mk (Array.replicate (EntityCore.Wire.maxFrame + 1) 0))
    EntityCore.Net.writeFrame c (mkReq "after-1"))
  let mut got : List (String × Nat) := []
  for _ in [0:3] do
    match ← readIdStatus c 3000 with
    | some f => got := got ++ [f]
    | none => pure ()
  EntityCore.Net.tcpClose c
  -- idle: one request completes, THEN an oversize prefix (no body is ever sent).
  let (s2, c2) ← loopPair
  rjServe s2 0
  EntityCore.Net.writeFrame c2 (mkReq "q-1")
  let q1 ← readIdStatus c2 3000
  EntityCore.Net.tcpSendRaw c2 oversizeHeader
  let r413 ← readIdStatus c2 3000
  let closed ← eofWithin c2 2000
  EntityCore.Net.tcpClose c2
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

def main : IO Unit := do
  let peer ← EntityCore.Peer.create (openGrants := false) (conformance := false)
  let io ← ioCases peer
  let rc ← rcCases
  let ra ← raCases
  let rd ← rdCases
  let re ← reCases
  let rb ← rbCases
  let rg ← rgCases
  let rt ← rtCases
  let ri ← riCases
  let rl ← rlCases
  let rht ← rhTransport
  let rhh ← rhHandler
  let rj ← rjCases
  let rf ← rfCases
  let rm ← rmCases
  let rn ← rnCases
  let ro ← roCases
  let io := io ++ rc ++ ra ++ rd ++ re ++ rb ++ rg ++ rt ++ ri ++ rkCases ++ rl ++ rht ++ rhh ++ rj ++ rf
    ++ rm ++ rn ++ ro ++ (← outIdCases)
  let mut fails := 0
  for (name, got, expect) in cases ++ msCases ++ scopeCases ++ io do
    if got != expect then
      fails := fails + 1
      IO.eprintln s!"FAIL: {name}  (got {got}, expected {expect})"
  let total := (cases ++ msCases ++ scopeCases ++ io).length
  IO.println s!"verdict-core selftest: {total - fails} pass · {fails} fail (of {total})"
  if fails != 0 then IO.Process.exit 1
