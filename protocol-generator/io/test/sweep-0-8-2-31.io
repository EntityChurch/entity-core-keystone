// entity-core-protocol-io — 0.8.2.31 sweep unit gate: §1.4's PD-2 gate on the outbound
// sub-dispatch seam (offline, no network, NO PORT BOUND).
//
// ⛔ THIS IS THE ONLY THING THAT MEASURES THE RULE. §6.8 states the reason in terms: "the
// defect is wire-invisible, because both readings produce a well-formed response and differ
// only in which authority was consulted." The oracle's `dispatch_outbound_*` checks going
// green is NOT evidence for any of it -- `tools/arc-probe` files the PD-2 arm under
// `notDriven` ("needs a second peer"). Deleting this file does not turn a number red; it
// silently stops measuring a security rule.
//
// ⭐ THE DISCRIMINATING VECTOR IS THE BYPASS CASE. §1.4: "the two obvious vectors -- both
// sources agree -> allow, no source -> refuse -- are exactly the two that pass a peer whose
// credential path bypasses the grant. The discriminating vector is a VALID credential
// presented to a handler whose own grant does not cover the request -> MUST refuse." Every
// COMPOSE/AMBIENT pair below is therefore accompanied by a BYPASS, and every refusal case by
// an ACCEPT control -- a deny-only test of an authorization predicate is indistinguishable
// from one asserting False == False.
//
// ⚠ EVERY WRAPPED COMPARISON IN THIS FILE ENDS THE PREVIOUS LINE WITH A `\`, AND THAT IS
// LOAD-BEARING. In Io a newline inside parentheses TERMINATES the message chain, so
//
//     check("name",
//         dcode(...)
//             == "no_outbound_seam")
//
// parses as two sequenced messages and sends `==("no_outbound_seam")` to the enclosing
// CONTEXT, not to `dcode`'s result. It answers false, so 12 correct cases reported FAIL on
// the first run of this file while the peer under test was right all along -- the mirror
// image of the `==`-binds-tighter-than-`..` trap sweep-0-8-2-25.io records, same substrate,
// different half. A comparison that spans lines gets a `\`, or it is not asking what it says.
//
// Run: io test/sweep-0-8-2-31.io

EntityCodec
srcDir := Path with(File thisSourceFile parentDirectory parentDirectory path, "src")
loadSrc := method(n, Lobby doFile(Path with(srcDir, n)))
loadSrc("Ec.io"); loadSrc("Entity.io"); loadSrc("Envelope.io"); loadSrc("Identity.io")
loadSrc("Wire.io"); loadSrc("Store.io"); loadSrc("Capability.io"); loadSrc("CoreTypes.io")
loadSrc("Handlers.io"); loadSrc("Peer.io")

fails := 0
ran := 0
check := method(name, ok,
    ran = ran + 1
    if(ok, ("  ok   " .. name) println, fails = fails + 1; ("  FAIL " .. name) println))

// ── identities ──────────────────────────────────────────────────────────────
// idL is the DISPATCHING (local) peer; idT is the TARGET; idX is a third party.
idL := Identity ofSeed(EntityCodec hexDecode("41" repeated(32)))
idT := Identity ofSeed(EntityCodec hexDecode("42" repeated(32)))
idX := Identity ofSeed(EntityCodec hexDecode("43" repeated(32)))
// conformance = true so the §7a scaffold handlers (and their own grants) are installed.
peerL := Peer createFromIdentity(idL, false, true)
LP := peerL localPeer
TP := idT peerId
XP := idX peerId
store := peerL store

DOPAT := "system/validate/dispatch-outbound"
DOABS := "/" .. LP .. "/" .. DOPAT
ECHO := "system/validate/echo"

// ══════════════════════════════════════════════════════════════════════════════
// R3 — peerRelativeOf: §1.4's three spellings of one address (0.8.2.18)
// ══════════════════════════════════════════════════════════════════════════════
"-- R3 peerRelativeOf (1.4, 0.8.2.18) --" println
check("peer-relative form passes through unchanged",
    Capability peerRelativeOf("system/tree") == "system/tree")
check("absolute /{peer}/... loses exactly the peer segment",
    Capability peerRelativeOf("/" .. LP .. "/system/tree") == "system/tree")
check("schemed entity://{peer}/... loses scheme and peer segment",
    Capability peerRelativeOf("entity://" .. LP .. "/system/tree") == "system/tree")
// THE CONDITIONAL STRIP IS THE HALF A GREP CANNOT CONFIRM, and the half that broke
// `smalltalk` and `forth`: an UNCONDITIONAL strip turns a peer-relative
// `system/protocol/connect` into `protocol/connect` and makes every self-minted grant
// unusable WHILE THE HANDSHAKE STAYS GREEN.
//
// ⚠ THE RECIPE'S OWN SUGGESTED TEST -- `f("system/protocol/connect") == "system/protocol/connect"`
// -- IS INERT ON THIS PEER, measured by planting: forcing the strip unconditional leaves it
// GREEN, because a peer-relative input returns at the `beginsWithSeq("/")` guard one line
// earlier and never reaches the conditional at all. It is kept as a regression pin on that
// guard, not as the conditional's test. THE CASE THAT CARRIES THE WEIGHT IS THE ONE BELOW:
// an ABSOLUTE path whose first segment is not a peer-id.
check("a NON-peer-id first segment is NOT stripped (system/protocol/connect survives)",
    Capability peerRelativeOf("system/protocol/connect") == "system/protocol/connect")
check("a leading NON-peer-id segment on an absolute path is kept, only the slash goes",
    Capability peerRelativeOf("/foo/bar") == "foo/bar")
// A second witness on the same arm, spelled like a real handler path so a reader cannot
// mistake it for a synthetic input.
check("an absolute NON-peer-rooted system path keeps its first segment",
    Capability peerRelativeOf("/system/protocol/connect") == "system/protocol/connect")
check("a bare /{peer} answers the empty relative path",
    Capability peerRelativeOf("/" .. LP) == "")
// The three spellings must AGREE, which is the property §1.4 actually states.
check("all three spellings of one address map to ONE value",
    Capability peerRelativeOf(ECHO) == Capability peerRelativeOf("/" .. LP .. "/" .. ECHO) and(
    Capability peerRelativeOf(ECHO) == Capability peerRelativeOf("entity://" .. LP .. "/" .. ECHO)))

// ══════════════════════════════════════════════════════════════════════════════
// R4 — grantPathFor: tolerant of either pattern spelling (§6.8)
// ══════════════════════════════════════════════════════════════════════════════
"-- R4 grantPathFor (6.8) --" println
expected := "/" .. LP .. "/system/capability/grants/" .. DOPAT
check("relative pattern -> the grant key",
    Capability grantPathFor(LP, DOPAT) == expected)
// §6.6's tree walk answers an ABSOLUTE pattern because store keys are absolute; the grant
// path is built from the peer-relative one. Concatenating the wrong one yields a DOUBLED
// peer segment whose lookup MISSES, fails closed as "no handler grant", and is
// indistinguishable at the wire from a genuine authority refusal.
check("absolute pattern (what 6.6's tree walk answers) does NOT double the peer segment",
    Capability grantPathFor(LP, DOABS) == expected)
check("both spellings map to the SAME key",
    Capability grantPathFor(LP, DOPAT) == Capability grantPathFor(LP, DOABS))
// The key must actually RESOLVE in the bootstrapped store, or the tolerance is decorative.
check("the absolute-spelling key resolves to a real bound grant entity",
    store getAt(Capability grantPathFor(LP, DOABS)) != nil)

// ══════════════════════════════════════════════════════════════════════════════
// R14 — the dispatch-outbound scaffold's OWN grant is NARROW
// ══════════════════════════════════════════════════════════════════════════════
"-- R14 narrow scaffold grant (6.8 / 7a.1) --" println
ownTok := store getAt(Capability grantPathFor(LP, DOPAT))
check("the scaffold handler HAS an own grant (6.8: it is never absent)", ownTok != nil)
ownGs := Capability grantsOfToken(ownTok)
check("the own grant carries exactly one grant entry", ownGs size == 1)
// ⚠ AN EMPTY GRANT AND A WIDE GRANT FAIL IN OPPOSITE DIRECTIONS AND BOTH LOOK FINE. Empty ->
// the gate refuses the legitimate probe and the smoke goes red immediately (loud). Wide ->
// the gate accepts everything, the smoke goes green, and the BYPASS case below cannot fire.
// The second is the one that ships, so the narrowness is asserted by VALUE.
check("operations is exactly [echo], not * and not empty",
    (ownGs at(0) at("operations")) at("incl") == list("echo"))
check("handlers is exactly [system/validate/echo]",
    (ownGs at(0) at("handlers")) at("incl") == list(ECHO))
check("resources is exactly [system/handler/system/validate/echo]",
    (ownGs at(0) at("resources")) at("incl") == list("system/handler/" .. ECHO))
// `peers` ABSENT is deliberate: §5.2 defaults it to {include:[local]} and REQUIRES the
// default still be checked, so absent is the shape that exercises the default.
check("peers is ABSENT (so Dimension 4 defaults to [local] and is still checked)",
    ownGs at(0) at("peers") == nil)
// A handler that never dispatches onward keeps the EMPTY grant.
check("a non-dispatching handler's grant stays EMPTY (the table is not global)",
    Capability grantsOfToken(store getAt(Capability grantPathFor(LP, "system/tree"))) size == 0)
check("ownGrantsFor is a TABLE: echo's own grant is empty, dispatch-outbound's is not",
    peerL ownGrantsFor(ECHO) size == 0 and(peerL ownGrantsFor(DOPAT) size == 1))

// ══════════════════════════════════════════════════════════════════════════════
// fixtures: credentials, granters, signatures
// ══════════════════════════════════════════════════════════════════════════════
// R15: THE PEER'S OWN PROBE MUST MINT THE CREDENTIAL BY THE **TARGET**, naming the
// dispatching peer as `grantee`, with a NARROW grant and NO `peers` scope (absent -> the
// granter -> "you may dispatch back to me"). THE SESSION CAPABILITY IS THE WRONG
// CREDENTIAL: its granter is the responder, so under R9 it relaxes nothing and the gate
// refuses. Two sibling peers' smokes had been passing the session capability all along and
// nothing checked until PD-2 landed.
mintBy := method(signer, granteeHash, grants,
    kv := EcMap with(
        "granter", EcBytes with(signer idHash),
        "grantee", EcBytes with(granteeHash),
        "grants", grants,
        "created_at", Capability nowMs)
    Entity with("system/capability/token", kv)
)
narrowGrants := method(peersList,
    list(Capability grant(list(ECHO asSymbol),
                          list(("system/handler/" .. ECHO) asSymbol),
                          list("echo" asSymbol),
                          peersList))
)

// (1) the canonical target-minted reentry credential: granter idT, grantee idL, no `peers`.
credOk := mintBy(idT, idL idHash, narrowGrants(nil))
sigOk := idT sign(credOk)
// (2) same, but `peers` names a THIRD party -- relaxes to somebody who is not the target.
credOther := mintBy(idT, idL idHash, narrowGrants(list(XP)))
sigOther := idT sign(credOther)
// (3) same, but `peers` names the target explicitly (the non-absent accept shape).
credPeersT := mintBy(idT, idL idHash, narrowGrants(list(TP)))
sigPeersT := idT sign(credPeersT)
// (4) granted to SOMEONE ELSE (grantee idX) -- not this peer's to present.
credElse := mintBy(idT, idX idHash, narrowGrants(nil))
sigElse := idT sign(credElse)
// (5) a credential whose signature does not verify: signed by idX, granter idT.
credBadSig := mintBy(idT, idL idHash, narrowGrants(nil))
sigBad := idX sign(credBadSig)
// (6) minted by the LOCAL peer (the "session capability" shape) -- granter is not the target.
credSelf := mintBy(idL, idL idHash, narrowGrants(nil))
sigSelf := idL sign(credSelf)
// (7) a K-of-2 quorum root CO-SIGNED BY THE TARGET, with the local peer the other signer.
quorumGranter := EcMap with(
    "signers", list(EcBytes with(idL idHash), EcBytes with(idT idHash)),
    "threshold", 2)
credQuorum := Entity with("system/capability/token", EcMap with(
    "granter", quorumGranter,
    "grantee", EcBytes with(idL idHash),
    "grants", narrowGrants(nil),
    "created_at", Capability nowMs))
qsigL := idL sign(credQuorum)
qsigT := idT sign(credQuorum)

bundleOf := method(ents,
    b := List clone
    ents foreach(e, b append(e))
    b)

// ══════════════════════════════════════════════════════════════════════════════
// R6 — the in-band bundle is what makes the chain resolvable (§7a.2a)
// ══════════════════════════════════════════════════════════════════════════════
"-- R6 merged included bundle (7a.2a) --" println
// The credential, its granters and its signatures arrive NESTED IN PARAMS, not in
// envelope.included. A verifier handed the envelope alone cannot resolve a single link, so
// EVERY credential reads invalid and the legitimate reentry is refused.
check("ACCEPT: with the merged bundle the target-minted chain verifies in the TARGET frame",
    Capability verifyCapabilityChainRootedAt(LP, TP, store,
        credOk, bundleOf(list(credOk, idT peerEntity, sigOk))) == "ALLOW")
// THE BUNDLE IS LOAD-BEARING: the envelope's own `included` is empty on this path, and the
// target's system/peer entity is NOT in the local store.
check("the same credential does NOT verify against the bare envelope included (empty)",
    Capability verifyCapabilityChainRootedAt(LP, TP, store, credOk, List clone) != "ALLOW")
// ⭐ THE NEGATIVE R6 REQUIRES: drop the cap signature and the chain must become
// UNVERIFIABLE. Without this the test cannot tell a correct bundle from one that happens to
// carry a copy somebody else put there -- how the `python` vanguard passed mis-keyed.
check("dropping the cap SIGNATURE from the bundle makes the chain unverifiable",
    Capability verifyCapabilityChainRootedAt(LP, TP, store,
        credOk, bundleOf(list(credOk, idT peerEntity))) != "ALLOW")
check("dropping the GRANTER identity from the bundle makes the chain unverifiable",
    Capability verifyCapabilityChainRootedAt(LP, TP, store,
        credOk, bundleOf(list(credOk, sigOk))) != "ALLOW")
// §1.8 mechanism (b): an Entity's hash is INTRINSIC (recomputed, never taken from the wire)
// and capResolve addresses the pool by that validated hash, so there is no separate key to
// mis-key. Asserted so the property is measured rather than assumed.
check("the bundle is addressed by the entity's RECOMPUTED hash (mechanism (b))",
    Capability capResolve(bundleOf(list(idT peerEntity)), Store clone, idT idHash) != nil)

// ══════════════════════════════════════════════════════════════════════════════
// R7 — chain verification parameterized by the expected ROOT granter (§1.4)
// ══════════════════════════════════════════════════════════════════════════════
"-- R7 verifyCapabilityChainRootedAt (1.4, 0.8.2.18) --" println
bOk := bundleOf(list(credOk, idT peerEntity, sigOk))
bSelf := bundleOf(list(credSelf, idL peerEntity, sigSelf))
// BOTH ARMS, because "an implementation that passes its own peer id on this path has an arm
// that LOOKS IMPLEMENTED AND DENIES EVERYTHING: it satisfies the refusal case and fails the
// acceptance case."
check("ACCEPTANCE: a genuinely TARGET-minted root is accepted in the target frame",
    Capability verifyCapabilityChainRootedAt(LP, TP, store, credOk, bOk) == "ALLOW")
check("REFUSAL: the same target-minted root is REFUSED in the local frame",
    Capability verifyCapabilityChainRootedAt(LP, LP, store, credOk, bOk) == "DENY")
check("ACCEPTANCE: a LOCAL-minted root is accepted in the local frame",
    Capability verifyCapabilityChainRootedAt(LP, LP, store, credSelf, bSelf) == "ALLOW")
check("REFUSAL: a local-minted root is REFUSED in the target frame",
    Capability verifyCapabilityChainRootedAt(LP, TP, store, credSelf, bSelf) == "DENY")
// THE DELEGATING WRAPPER MUST STILL MEAN "ROOTED AT LOCAL" -- every pre-PD-2 call site
// depends on it and none was edited.
check("verifyCapabilityChain still means rooted-at-LOCAL (the wrapper delegates)",
    Capability verifyCapabilityChain(LP, store, credSelf, bSelf) ==
        Capability verifyCapabilityChainRootedAt(LP, LP, store, credSelf, bSelf))
check("and the wrapper refuses the target-minted root, as it did before the sweep",
    Capability verifyCapabilityChain(LP, store, credOk, bOk) == "DENY")
// A BAD SIGNATURE IS STILL A BAD SIGNATURE in the relaxed frame: R7 relaxes root TRUST
// only, never per-link verification.
check("R7 relaxes root trust ONLY: a bad per-link signature still DENYs in the target frame",
    Capability verifyCapabilityChainRootedAt(LP, TP, store,
        credBadSig, bundleOf(list(credBadSig, idT peerEntity, idX peerEntity, sigBad))) == "DENY")
// ⛔ recipe C37 (2026-10-25): every fixture above is target-, local- or quorum-minted, and
// none of them separates "the root must be the TARGET" from "the root must not be LOCAL".
// Only a credential minted by a THIRD peer does. Antecedent first: it is a valid chain.
credThird := mintBy(idX, idL idHash, narrowGrants(nil))
sigThird := idX sign(credThird)
bThird := bundleOf(list(credThird, idX peerEntity, idL peerEntity, sigThird))
check("C37 antecedent: a THIRD-PARTY-minted root is accepted in ITS OWN frame",
    Capability verifyCapabilityChainRootedAt(LP, XP, store, credThird, bThird) == "ALLOW")
check("C37: the same third-party-minted root is REFUSED in the TARGET frame",
    Capability verifyCapabilityChainRootedAt(LP, TP, store, credThird, bThird) == "DENY")
check("C37: ... and in the LOCAL frame",
    Capability verifyCapabilityChainRootedAt(LP, LP, store, credThird, bThird) == "DENY")
xrel := Capability targetMintedPeersRelaxation(LP, TP, store, credThird, bThird, false)
check("C37: a third-party-minted credential relaxes NOTHING toward the target",
    xrel at(0) == false and(xrel at(1) == nil))

// ══════════════════════════════════════════════════════════════════════════════
// R8 — a MULTI-SIGNATURE (K-of-N) root NEVER relaxes Dimension 4 (§1.4, 0.8.2.19)
// ══════════════════════════════════════════════════════════════════════════════
"-- R8 quorum root never relaxes Dimension 4 (1.4, 0.8.2.19) --" println
bQ := bundleOf(list(credQuorum, idL peerEntity, idT peerEntity, qsigL, qsigT))
// ⭐ THE DISCRIMINATING INPUT IS A **CO-SIGNED** ROOT, not an unsigned one. A peer that
// probes only "listed but not signed" finds it correctly refused and wrongly concludes the
// branch is sound. Three cases, and without (a) and (c) the test cannot distinguish
// "correctly refuses quorum" from "refuses everything":
//   (a) the antecedent -- the SAME quorum DOES verify in the local frame;
check("(a) ANTECEDENT: the same 2-of-2 quorum verifies in the LOCAL frame",
    Capability verifyCapabilityChainRootedAt(LP, LP, store, credQuorum, bQ) == "ALLOW")
//   (b) the same quorum rooted at the TARGET is refused OUTRIGHT -- *minted by the target*
//       means the target SOLELY minted it; a K-of-N root is a GROUP's authority.
check("(b) the SAME quorum rooted at the TARGET is REFUSED",
    Capability verifyCapabilityChainRootedAt(LP, TP, store, credQuorum, bQ) == "DENY")
//   (c) a SINGLE-signature root minted by the target DOES relax -- so (b) is a quorum rule,
//       not a blanket refusal.
check("(c) a SINGLE-SIGNATURE target-minted root DOES verify in the target frame",
    Capability verifyCapabilityChainRootedAt(LP, TP, store, credOk, bOk) == "ALLOW")
// And at the relaxation layer: the quorum credential relaxes NOTHING.
qrel := Capability targetMintedPeersRelaxation(LP, TP, store, credQuorum, bQ, false)
check("the quorum credential yields relaxTo == NONE",
    qrel at(0) == false and(qrel at(1) == nil))

// ══════════════════════════════════════════════════════════════════════════════
// R9 — the Dimension-4 relaxation, fail-closed on EVERY clause (§1.4)
// ══════════════════════════════════════════════════════════════════════════════
"-- R9 targetMintedPeersRelaxation (1.4) --" println
rel := method(tp, cred, sig, revoked,
    Capability targetMintedPeersRelaxation(LP, tp, store, cred,
        bundleOf(list(cred, idT peerEntity, idL peerEntity, idX peerEntity, sig)), revoked))
// ACCEPT, and note the PAIR: verified true with a nil scope is a LEGITIMATE RESULT meaning
// "the target itself". A lone scope return would collapse it into "relaxes nothing" -- the
// absent-vs-present conflation in the direction that REFUSES A VALID REENTRY.
rOk := rel(TP, credOk, sigOk, false)
check("ACCEPT: a target-minted credential with ABSENT peers verifies, scope nil",
    rOk at(0) == true and(rOk at(1) == nil))
rPT := rel(TP, credPeersT, sigPeersT, false)
check("ACCEPT: an explicit peers scope is returned rather than flattened",
    rPT at(0) == true and(rPT at(1) != nil))
// Every clause, and FAILING ANY ONE RELAXES NOTHING -- it is not an error.
check("clause 1: target == local relaxes nothing (nothing to relax)",
    rel(LP, credOk, sigOk, false) at(0) == false)
check("clause 2: a credential whose SIGNATURE does not verify relaxes NOTHING (not an error)",
    rel(TP, credBadSig, sigBad, false) at(0) == false)
check("clause 2: a credential minted by the LOCAL peer (the session capability) relaxes nothing",
    rel(TP, credSelf, sigSelf, false) at(0) == false)
check("clause 3: a REVOKED credential relaxes nothing",
    rel(TP, credOk, sigOk, true) at(0) == false)
check("clause 4: a credential granted to SOMEONE ELSE relaxes nothing",
    rel(TP, credElse, sigElse, false) at(0) == false)
// clause 5: at least one grant entry.
credNoGrants := mintBy(idT, idL idHash, List clone)
check("clause 5: a credential carrying NO grant entry relaxes nothing",
    rel(TP, credNoGrants, idT sign(credNoGrants), false) at(0) == false)
// A failed clause must not be an exception on this single-threaded event loop: an uncaught
// raise is the whole PROCESS (the Wire salvage-path lesson).
check("a failed clause returns a PAIR, never raises",
    rel(TP, credBadSig, sigBad, false) isKindOf(List))

// ══════════════════════════════════════════════════════════════════════════════
// R10 — the four-dimension gate (§1.4's enforcement point)
// ══════════════════════════════════════════════════════════════════════════════
"-- R10 checkOutboundSubDispatch: one gate, one exemption (1.4/6.8) --" println
res := method(relT, EcMap with("targets", list(("system/handler/" .. relT) asSymbol)))
gate := method(tp, relT, op, haveRelax, relaxScope,
    Capability checkOutboundSubDispatch(LP, tp, relT, op, ownTok, res(relT), haveRelax, relaxScope))

// | COMPOSE | valid credential + handler grant covers | allow |
check("COMPOSE: valid credential + the handler grant covers -> ALLOW",
    gate(TP, ECHO, "echo", true, nil))
// | BYPASS  | the SAME credential, an operation the grant does NOT cover | refuse |
// ⭐ THIS IS THE ONE VECTOR THAT SEPARATES A COMPOSE FROM A BYPASS.
check("BYPASS: the SAME credential, an OPERATION the grant does not cover -> REFUSE",
    gate(TP, ECHO, "put", true, nil) not)
check("BYPASS: the SAME credential, a HANDLER the grant does not cover -> REFUSE",
    gate(TP, "system/tree", "echo", true, nil) not)
// ⭐ EACH DIMENSION NEEDS ITS OWN ISOLATING CASE. The `gate` helper derives the resource FROM
// the handler pattern, exactly as the handler does, so Dimensions 1 and 3 move TOGETHER in
// every case above -- and with them coupled, DELETING DIMENSION 1 ENTIRELY LEAVES ALL OF THEM
// GREEN (found by planting; Dimension 3 was answering for both). These three decouple them.
check("Dimension 1 ISOLATED: a wrong handler pattern refuses even when the resource IS covered",
    Capability checkOutboundSubDispatch(LP, TP, "system/tree", "echo", ownTok, res(ECHO), true, nil) not)
check("Dimension 3 ISOLATED: an uncovered resource refuses even when the pattern IS covered",
    Capability checkOutboundSubDispatch(LP, TP, ECHO, "echo", ownTok, res("system/tree"), true, nil) not)
check("ACCEPT control for the two above: matched pattern AND matched resource allows",
    Capability checkOutboundSubDispatch(LP, TP, ECHO, "echo", ownTok, res(ECHO), true, nil))
// | AMBIENT | no credential, foreign target, grant names no peers | refuse |
check("AMBIENT: no credential, FOREIGN target, grant names no peers -> REFUSE",
    gate(TP, ECHO, "echo", false, nil) not)
// | quorum  | K-of-N-rooted credential | refuse, relaxTo == none |
check("QUORUM: relaxTo none + foreign target -> REFUSE (same arm as ambient)",
    gate(TP, ECHO, "echo", qrel at(0), qrel at(1)) not)
// Dimension 4's ABSENT default is STILL CHECKED, and the control that proves the dimension
// is not inert: the identical request to the LOCAL peer is allowed by the default.
check("Dimension 4 default control: the same request to the LOCAL peer is allowed",
    gate(LP, ECHO, "echo", false, nil))
// THE RELAXATION IS ONLY DIMENSION 4. A credential relaxing to a THIRD party does not
// authorize dispatching to the target.
check("a scope carried out of a REAL credential (peers: [target]) authorizes the target",
    gate(TP, ECHO, "echo", true, rPT at(1)))
check("a relaxation scope naming a THIRD party does NOT authorize the target",
    gate(TP, ECHO, "echo", true, Map clone atPut("incl", list(XP)) atPut("excl", List clone)) not)
check("a relaxation scope naming the TARGET does authorize it",
    gate(TP, ECHO, "echo", true, Map clone atPut("incl", list(TP)) atPut("excl", List clone)))
// The relaxation is consulted ONLY AFTER 1-3 have passed: a wide relaxation cannot rescue a
// Dimension-2 miss.
check("a WILDCARD relaxation still cannot rescue an uncovered operation",
    gate(TP, ECHO, "put", true, Map clone atPut("incl", list("*")) atPut("excl", List clone)) not)
// An EMPTY handler grant refuses everything -- which is why R14 exists, and the control that
// says the gate is reading the grant rather than ignoring it.
emptyTok := peerL mintToken(idL idHash, List clone, nil) at("token")
check("an EMPTY handler grant refuses even the COMPOSE case (R10 without R14 is red)",
    Capability checkOutboundSubDispatch(LP, TP, ECHO, "echo", emptyTok, res(ECHO), true, nil) not)
// A WIDE handler grant accepts everything -- the direction that SHIPS, asserted so the
// narrowness above is known to be load-bearing rather than cosmetic.
wideTok := peerL mintToken(idL idHash,
    list(Capability grant(list("*" asSymbol), list("*" asSymbol, "/*/*" asSymbol),
                          list("*" asSymbol), list("*" asSymbol))), nil) at("token")
check("a WIDE handler grant would accept the BYPASS vector (so narrowness is load-bearing)",
    Capability checkOutboundSubDispatch(LP, TP, ECHO, "put", wideTok, res(ECHO), false, nil))

// ══════════════════════════════════════════════════════════════════════════════
// R1 / R2 / R5 / R11 / R13 — driven through the real handler
// ══════════════════════════════════════════════════════════════════════════════
"-- R1/R2/R5/R11/R13 through the dispatch-outbound handler --" println
dh := peerL getHandler(DOPAT)
check("the scaffold handler is installed under --validate", dh != nil)

// A stub §6.11 seam that CAPTURES the outbound envelope and answers nil. Answering nil means
// `outboundDispatch` returns nil and the handler surfaces 503 no_outbound_seam -- which is
// exactly the discriminator this suite needs: 503 says THE GATE ALLOWED and the request
// reached the seam, 403 capability_denied says THE GATE REFUSED. No socket, no port.
StubSeam := Object clone do(
    lastEnv ::= nil
    reentry := method(conn, reqEnv, rid, setLastEnv(reqEnv); nil)
)
mkConn := method(helloPid,
    Map clone atPut("established", true) atPut("issued_nonce", nil) \
        atPut("hello_peer_id", helloPid) atPut("out_counter", 0) \
        atPut("outbound_transport", StubSeam))

// params builder. `plural` selects the §7a.1 array carriers over the transitional singular
// spellings; `credEnt`/`granterEnts`/`sigEnts` nil omits that key entirely.
mkParams := method(target, op, credEnt, granterEnts, sigEnts, plural,
    d := EcMap with("target", target, "operation", op, "value", EcMap clone)
    if(credEnt != nil, d atPut("reentry_capability", credEnt toWire))
    if(granterEnts != nil,
        if(plural,
            d atPut("reentry_granters", granterEnts map(e, e toWire))
        ,
            d atPut("reentry_granter", (granterEnts at(0)) toWire)))
    if(sigEnts != nil,
        if(plural,
            d atPut("reentry_cap_signatures", sigEnts map(e, e toWire))
        ,
            d atPut("reentry_cap_signature", (sigEnts at(0)) toWire)))
    Entity with("primitive/any", d)
)
drive := method(conn, params, handlerPattern,
    exec := Wire makeExecute("r1", DOPAT, "dispatch", params, nil, nil, nil)
    dh dispatch("dispatch", Map clone atPut("exec", exec) atPut("conn", conn) \
        atPut("included", List clone) atPut("callerCap", nil) atPut("env", nil) \
        atPut("handlerPattern", handlerPattern))
)
dstatus := method(conn, params, hp, drive(conn, params, hp) status)
dcode := method(conn, params, hp, drive(conn, params, hp) result text("code"))

absTarget := "entity://" .. TP .. "/" .. ECHO
connT := mkConn(TP)

// R1 — PLURAL carriers. The ACCEPT arm reaching the seam (503) is what says the arrays were
// read; a 400 would say they were not.
check("R1 ACCEPT: the PLURAL array carriers select the presented arm and reach the seam",
    dcode(connT, mkParams(absTarget, "echo", credOk, list(idT peerEntity), list(sigOk), true), DOABS) \
        == "no_outbound_seam")
// R1 transitional — the SINGULAR spellings still work as a list of one. THE PINNED ORACLE
// SENDS THESE, so removing the fallback moves 2 of 778 severities PASS -> FAIL.
check("R1 ACCEPT: the SINGULAR spellings still work as a list of one (transitional)",
    dcode(connT, mkParams(absTarget, "echo", credOk, list(idT peerEntity), list(sigOk), false), DOABS) \
        == "no_outbound_seam")
// R1 — a member that does not decode reports the whole carrier ABSENT, never a shorter list.
// With the credential and the signatures present that is 2 of 3 -> all-or-none -> 400.
badArr := Entity with("primitive/any", EcMap with(
    "target", absTarget, "operation", "echo", "value", EcMap clone,
    "reentry_capability", credOk toWire,
    "reentry_granters", list("not-an-entity"),
    "reentry_cap_signatures", list(sigOk toWire)))
check("R1: an array whose member does not decode is reported ABSENT, not a shorter list",
    dcode(connT, badArr, DOABS) == "invalid_params")
// ⭐ THE DISCRIMINATING INPUT IS A **PARTLY** GOOD ARRAY, and the one-member case above is
// NOT it: on a single bad member "report the whole carrier absent" and "silently drop the
// bad one" produce the SAME empty list, so that case passes under either reading. Found by
// planting -- a `continue` in place of the `break` left it green. With one GOOD and one BAD
// member the readings diverge: ABSENT -> 2 of 3 -> 400 invalid_params; SHORTER -> 3 of 3 ->
// the presented arm on half an input. Both malformed shapes are driven, because the two
// readings live on two different branches.
mixedArr := Entity with("primitive/any", EcMap with(
    "target", absTarget, "operation", "echo", "value", EcMap clone,
    "reentry_capability", credOk toWire,
    "reentry_granters", list(idT peerEntity toWire, "not-an-entity"),
    "reentry_cap_signatures", list(sigOk toWire)))
check("R1: one GOOD + one ILL-TYPED member is ABSENT, never a silently shorter list",
    dcode(connT, mixedArr, DOABS) == "invalid_params")
mixedArr2 := Entity with("primitive/any", EcMap with(
    "target", absTarget, "operation", "echo", "value", EcMap clone,
    "reentry_capability", credOk toWire,
    "reentry_granters", list(idT peerEntity toWire, EcMap with("not", "an entity")),
    "reentry_cap_signatures", list(sigOk toWire)))
check("R1: one GOOD + one UNDECODABLE map member is ABSENT too (the other branch)",
    dcode(connT, mixedArr2, DOABS) == "invalid_params")
// THREE BRANCHES, THREE CASES. The reader rejects a member on `hasSlot("ecKind")` (a bare
// text), on `ecKind != "map"` (a well-formed Ec value of the wrong kind) and on `fromWire`
// answering nil (a map that is not an entity). The ill-typed case above takes the FIRST
// branch, so without this one the middle branch was never driven -- a `continue` planted
// there left the suite green.
mixedArr3 := Entity with("primitive/any", EcMap with(
    "target", absTarget, "operation", "echo", "value", EcMap clone,
    "reentry_capability", credOk toWire,
    "reentry_granters", list(idT peerEntity toWire, EcBytes with(EntityCodec hexDecode("00"))),
    "reentry_cap_signatures", list(sigOk toWire)))
check("R1: one GOOD + one NON-MAP Ec member is ABSENT too (the middle branch)",
    dcode(connT, mixedArr3, DOABS) == "invalid_params")
// An EMPTY array counts as ABSENT (and so makes the triple partial).
emptyArr := Entity with("primitive/any", EcMap with(
    "target", absTarget, "operation", "echo", "value", EcMap clone,
    "reentry_capability", credOk toWire,
    "reentry_granters", List clone,
    "reentry_cap_signatures", list(sigOk toWire)))
check("R1: an EMPTY array counts as absent", dcode(connT, emptyArr, DOABS) == "invalid_params")

// R2 — the triple is ALL-OR-NONE. 3 -> presented, 0 -> ambient, 1 or 2 -> 400 invalid_params.
// A PARTIAL credential is MALFORMED, NOT AMBIENT: reading it as ambient silently downgrades
// the caller's intent. Nothing in the pinned 778-check set drives this input.
check("R2: credential alone (1 of 3) -> 400 invalid_params, not a 403 and not a success",
    dstatus(connT, mkParams(absTarget, "echo", credOk, nil, nil, true), DOABS) == 400)
check("R2: and the code is invalid_params",
    dcode(connT, mkParams(absTarget, "echo", credOk, nil, nil, true), DOABS) == "invalid_params")
check("R2: credential + granters, no signatures (2 of 3) -> 400 invalid_params",
    dcode(connT, mkParams(absTarget, "echo", credOk, list(idT peerEntity), nil, true), DOABS) \
        == "invalid_params")
check("R2: granters alone (1 of 3) -> 400 invalid_params",
    dcode(connT, mkParams(absTarget, "echo", nil, list(idT peerEntity), nil, true), DOABS) \
        == "invalid_params")
// 0 of 3 is the AMBIENT arm and must NOT be a 400 -- it is a legitimate input that the GATE
// then decides (403 here, because the target is foreign and the grant names no peers).
check("R2: 0 of 3 is the AMBIENT arm, decided by the gate rather than refused as malformed",
    dstatus(connT, mkParams(absTarget, "echo", nil, nil, nil, true), DOABS) == 403)
// `value` missing is its OWN 400 invalid_params, separate from the triple's arithmetic.
noValue := Entity with("primitive/any", EcMap with("target", absTarget, "operation", "echo"))
check("R2: a missing `value` is its own 400 invalid_params",
    dcode(connT, noValue, DOABS) == "invalid_params")

// R13 — the refusal surfaces as 403 capability_denied, never a transport/gateway class code.
// Surfacing 503 would launder an authorization verdict into a route fault, and the ambient
// and presented branches would then disagree about what the same gate decided.
bypassP := mkParams(absTarget, "put", credOk, list(idT peerEntity), list(sigOk), true)
check("R13 BYPASS on the wire path: 403, not 503 and not a success",
    dstatus(connT, bypassP, DOABS) == 403)
check("R13 and the code is capability_denied",
    dcode(connT, bypassP, DOABS) == "capability_denied")
check("R13 AMBIENT refusal carries the same code as the presented refusal",
    dcode(connT, mkParams(absTarget, "echo", nil, nil, nil, true), DOABS) == "capability_denied")
// 503 no_outbound_seam stays reachable for a GENUINELY absent seam, and only for it.
check("R13: 503 no_outbound_seam is still what an absent seam answers",
    dcode(mkConn(TP) atPut("outbound_transport", nil),
        mkParams(absTarget, "echo", credOk, list(idT peerEntity), list(sigOk), true), DOABS) \
        == "no_outbound_seam")

// R5 — the EXECUTING handler's own grant, fail-closed when absent. Never fall back to the
// presented credential: §6.8 "a handler with no valid grant does not run."
check("R5: an unknown handler pattern (no bound grant) -> 403 capability_denied",
    dcode(connT, mkParams(absTarget, "echo", credOk, list(idT peerEntity), list(sigOk), true),
        "/" .. LP .. "/system/validate/nope") == "capability_denied")
check("R5: a nil handler pattern fails CLOSED rather than raising",
    dcode(connT, mkParams(absTarget, "echo", credOk, list(idT peerEntity), list(sigOk), true), nil) \
        == "capability_denied")
// And the fail-closed branch is reached by UNBINDING the real grant -- the behavioural test
// the recipe names, driven here instead of over a socket.
store unbind(Capability grantPathFor(LP, DOPAT))
check("R5: with the own grant UNBOUND the legitimate reentry is refused 403, not 503",
    dcode(connT, mkParams(absTarget, "echo", credOk, list(idT peerEntity), list(sigOk), true), DOABS) \
        == "capability_denied")
store bind(Capability grantPathFor(LP, DOPAT), ownTok)
check("R5 control: rebinding the grant restores the ACCEPT arm",
    dcode(connT, mkParams(absTarget, "echo", credOk, list(idT peerEntity), list(sigOk), true), DOABS) \
        == "no_outbound_seam")

// R11 — target_peer = extract_peer(uri, local), with the CONNECTION's remote as the fallback.
// On a PEER-RELATIVE uri there is no peer in it, so Dimension 4 would be tested against the
// LOCAL peer and PASS VACUOUSLY on the default {include:[local]} -- "the exemption would
// then never be exercised and a BYPASS WOULD READ AS A COMPOSE."
check("R11: a peer-relative target over a live reentry conn still refuses the AMBIENT arm",
    dstatus(connT, mkParams(ECHO, "echo", nil, nil, nil, true), DOABS) == 403)
check("R11: and the presented arm on the SAME peer-relative target is allowed through",
    dcode(connT, mkParams(ECHO, "echo", credOk, list(idT peerEntity), list(sigOk), true), DOABS) \
        == "no_outbound_seam")
// THE CONTROL THAT SHOWS THE FALLBACK IS WHAT FIRED: with no remote peer id on the
// connection the target resolves to the local peer and the default authorizes it. A peer
// with the naive derivation answers this for the case above too.
check("R11 control: with NO remote peer id the peer-relative target IS the local peer",
    dcode(mkConn(nil), mkParams(ECHO, "echo", nil, nil, nil, true), DOABS) == "no_outbound_seam")
check("R11: a peer-relative BYPASS is still refused (the fallback does not widen anything)",
    dstatus(connT, mkParams(ECHO, "put", credOk, list(idT peerEntity), list(sigOk), true), DOABS) == 403)

// R15 — the probe's own credential. THE SESSION CAPABILITY IS THE WRONG CREDENTIAL: its
// granter is the responder, not the target, so under R9 it relaxes nothing and the gate
// refuses. Two sibling peers' smokes had been sending it all along.
check("R15: a LOCAL-minted (session-shaped) credential is refused by the gate",
    dcode(connT, mkParams(absTarget, "echo", credSelf, list(idL peerEntity), list(sigSelf), true), DOABS) \
        == "capability_denied")
check("R15: the TARGET-minted credential is the one that composes",
    dcode(connT, mkParams(absTarget, "echo", credOk, list(idT peerEntity), list(sigOk), true), DOABS) \
        == "no_outbound_seam")
check("R15: a credential granted to a THIRD party is refused",
    dcode(connT, mkParams(absTarget, "echo", credElse, list(idT peerEntity), list(sigElse), true), DOABS) \
        == "capability_denied")
check("R15: a quorum-rooted credential CO-SIGNED BY THE TARGET is refused",
    dcode(connT, mkParams(absTarget, "echo", credQuorum, list(idL peerEntity, idT peerEntity),
        list(qsigL, qsigT), true), DOABS) == "capability_denied")

// ══════════════════════════════════════════════════════════════════════════════
// R12 — the ambient arm carries NO `capability` field at all (§5.2)
// ══════════════════════════════════════════════════════════════════════════════
"-- R12 nullable outbound authority (5.2) --" println
// AN EMPTY HASH WILL NOT DO: §5.2 reads a present field resolving to nothing as an
// UNRESOLVABLE capability (401 unresolvable_grantee), which is a DIFFERENT verdict from the
// absent-capability path.
c1 := mkConn(TP)
peerL outboundDispatch(c1, absTarget, "echo", Wire emptyParams, nil, List clone, List clone, res(ECHO))
amb := StubSeam lastEnv
check("ambient: the outgoing EXECUTE is built", amb != nil)
check("ambient: the EXECUTE carries NO `capability` KEY at all (not an empty one)",
    (amb root dataMap) hasKey("capability") not)
check("ambient: included still carries the author identity and the request signature",
    amb included size == 2)
c2 := mkConn(TP)
peerL outboundDispatch(c2, absTarget, "echo", Wire emptyParams, credOk,
    list(idT peerEntity), list(sigOk), res(ECHO))
pres := StubSeam lastEnv
check("presented: the EXECUTE carries the capability hash",
    (pres root bytes("capability")) == credOk hash)
// EVERY PLURAL MEMBER GOES INTO `included`, because §5.5's walk resolves granters and
// signers BY HASH out of that pool -- a granter left out is a link the verifier cannot
// reach, which is the whole reason the carriers went plural.
check("presented: every granter and every signature reaches `included`",
    pres includedGet(credOk hash) != nil and(pres includedGet(idT idHash) != nil) and(
        pres includedGet(sigOk hash) != nil))
c3 := mkConn(TP)
peerL outboundDispatch(c3, absTarget, "echo", Wire emptyParams, credQuorum,
    list(idL peerEntity, idT peerEntity), list(qsigL, qsigT), res(ECHO))
q := StubSeam lastEnv
check("presented: a TWO-granter, TWO-signature K-of-N bundle all reaches `included`",
    q includedGet(qsigL hash) != nil and(q includedGet(qsigT hash) != nil) and(
        q includedGet(idT idHash) != nil))

"" println
("=== sweep 0.8.2.31: " .. (ran - fails) .. " pass / " .. fails .. " fail (" .. ran .. " cases) ===") println
// ASSERT THE COUNT, not merely that the failure list is empty: a gate that examined zero
// things prints the same word as one that examined every case.
if(ran < 100, ("FAIL: only " .. ran .. " cases executed; the suite lost cases") println; System exit(1))
if(fails > 0, System exit(1))
// THE POSITIVE VERDICT LINE IS THE GATE, NOT THE EXIT CODE, and that is measured rather than
// stylistic: `io` EXITS 0 ON AN UNCAUGHT EXCEPTION (verified in this peer's own image -- a
// one-line script referencing a missing slot prints the exception and exits 0), so a raise
// anywhere above this point would leave `make` perfectly happy having run none of the cases
// below it. The Makefile greps for THIS line, which only a run that reached the end can
// print. Asserting the ABSENCE of "FAIL" would not do: absence is a property of the pattern,
// presence is a property of the run.
"SWEEP-0.8.2.31 OK" println
System exit(0)
