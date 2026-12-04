"entity-core-protocol-smalltalk — §1.4 PD-2 outbound sub-dispatch gate unit test.

⛔ THIS IS THE ONLY THING THAT MEASURES THE RULE. §6.8 says the defect the gate closes is
WIRE-INVISIBLE — `both readings produce a well-formed response and differ only in which
authority was consulted` — so the oracle`s dispatch_outbound_* checks going green is not
evidence for it, and tools/arc-probe files the PD-2 arm under notDriven (`needs a second
peer`). Deleting a case here does not turn a conformance number red; it silently stops
measuring a security rule. Hence the floor in tests/pd2.sh AND the raise at the end.

This peer`s culture is a real unit test rather than a source read (the F62 precedent: of the
seven peers with the unwired handler body, this was the one that shipped a peer-local test for
it), so every rule below is DRIVEN — against the peer`s own bootstrapped store where the rule is
about a bound entity, against real Ed25519 fixtures where it is about a chain.

Covers, from the 0.8.2.25 -> 0.8.2.31 sweep recipe:
  R3  peerRelativeOf — the CONDITIONAL strip, driven with the absolute/non-peer-id input
  R4  grantPathFor — both pattern spellings land on ONE key (no doubled peer segment)
  R14 the scaffold grant is NARROW — asserted by VALUE, never by list length
  R10 the four-dimension gate — COMPOSE + a BYPASS row PER DIMENSION + ambient + quorum
  R7/R8 rooted-at chain verification; a K-of-N root NEVER relaxes Dimension 4
  R9  the relaxation, fail-closed per clause, with the 401 carve-out CONTAINED
  R6  the merged in-band bundle (positive + the drop-the-signature negative)
  R1  the plural carriers, with one-good-one-bad reported as ABSENT
  R2/R5/R13 the handler`s all-or-none branch, its fail-closed own-grant read, and the 403

Runs headless against the peer image; no network, no container beyond the toolchain. Prints
`=== pd2: <pass> pass / <fail> fail` and RAISES on any failure."

"Temporaries SHARED across sections are declared at the top: a single live-image doit compiles
 as ONE method, so a temp declaration cannot follow a statement (A-ST-010 / A-ST-013). Every
 section`s OWN temps live in a `[ | ... | ... ] value` block instead, and that is not style.
 ⛔ ONE METHOD`S FRAME HAS A HARD CEILING. As swept (64 top-level temps, all at the top) this
 file did not COMPILE: `Cannot compile -- stack including temps is too deep` (CompiledMethod
 needsFrameSize:), and past 64 it is `genStorePopTemp: index out of range 0 to 63`. Either is a
 compile error that kills the whole driver before case one, so a temp added up here is a temp
 that can take all of PD-2 down. Add it to its section`s block (measured 2026-10-25)."
| out pass fail check localIdent targetIdent thirdIdent otherIdent local targetId otherId
  scopeOf grantEntry mkCred mkEnv
  cred credSig credEnv relaxed relaxScope qRoot qEnv
  peer ownGrant gate |

out := WriteStream on: String new.
pass := 0. fail := 0.
check := [ :flag :name |
	flag
		ifTrue: [ pass := pass + 1. out nextPutAll: 'ok   ' ]
		ifFalse: [ fail := fail + 1. out nextPutAll: 'FAIL ' ].
	out nextPutAll: name; nextPut: Character lf ].

localIdent := EcIdentity fromSeed: (ByteArray new: 32 withAll: 16r11).
targetIdent := EcIdentity fromSeed: (ByteArray new: 32 withAll: 16r22).
thirdIdent := EcIdentity fromSeed: (ByteArray new: 32 withAll: 16r33).
otherIdent := EcIdentity fromSeed: (ByteArray new: 32 withAll: 16r44).
local := localIdent peerId.
targetId := targetIdent peerId.
otherId := otherIdent peerId.

scopeOf := [ :vals |
	EcVal map: { 'include' -> (EcVal array: (vals collect: [ :s | EcVal text: s ])) } ].
grantEntry := [ :handlers :ops :resources |
	EcVal map: {
		'handlers' -> (scopeOf value: handlers).
		'operations' -> (scopeOf value: ops).
		'resources' -> (scopeOf value: resources) } ].
"mkCred — a SINGLE-SIGNATURE capability token: granter = the minting identity, grantee = the
 given id_hash, one grant entry carrying NO `peers` scope (the ordinary target-minted reentry
 shape: absent means the granter, i.e. `you may dispatch back to me`)."
mkCred := [ :granterIdent :granteeHash |
	EcEntity type: 'system/capability/token' data: (EcVal map: {
		'granter' -> (EcVal bytes: granterIdent idHash).
		'grantee' -> (EcVal bytes: granteeHash).
		'grants' -> (EcVal array: { grantEntry value: #('*') value: #('*') value: #('*') }).
		'created_at' -> (EcVal uint: 1) }) ].
"mkEnv — the MERGED bundle a handler hands the chain verifier: the credential, its granters and
 its signatures, keyed by content hash (EcEnvelope>>include: keys and dedups on contentHash, so
 the §5.8 keying is structural here rather than a second index that can disagree)."
mkEnv := [ :rootEnt :entities |
	| e |
	e := EcEnvelope root: rootEnt.
	entities do: [ :each | e include: each ].
	e ].

"══════════ R3 — peerRelativeOf: the strip is CONDITIONAL ══════════"
"⛔ The DISCRIMINATING input is an ABSOLUTE path whose first segment is NOT a peer-id. The
 obvious case below it (a bare peer-relative path) is INERT on any implementation that returns
 early before the conditional, so it is kept and LABELLED rather than trusted."
check value: ((EcCapAuthz peerRelativeOf: '/system/protocol/connect') = 'system/protocol/connect')
	value: 'R3: ABSOLUTE path, non-peer-id first segment is NOT stripped (the discriminating case)'.
check value: ((EcCapAuthz peerRelativeOf: 'system/protocol/connect') = 'system/protocol/connect')
	value: 'R3: peer-relative path unchanged (weak: inert where an early guard returns first)'.
check value: ((EcCapAuthz peerRelativeOf: '/', targetId, '/system/tree') = 'system/tree')
	value: 'R3: /{peer}/system/tree -> system/tree (peer-id first segment IS stripped)'.
check value: ((EcCapAuthz peerRelativeOf: 'entity://', targetId, '/system/tree') = 'system/tree')
	value: 'R3: entity://{peer}/system/tree -> system/tree (scheme dropped, then the peer-id)'.
check value: ((EcCapAuthz peerRelativeOf: 'entity://not-a-peer-id/system/tree') = 'system/tree')
	value: 'R3: scheme + NON-peer-id authority -> system/tree (the authority is stripped UNCONDITIONALLY, C18(c))'.

"══════════ R4 — grantPathFor: both pattern spellings, ONE key ══════════"
check value: ((EcCapAuthz grantPathFor: 'system/validate/dispatch-outbound' local: local)
		= ('/', local, '/system/capability/grants/system/validate/dispatch-outbound'))
	value: 'R4: peer-relative pattern -> the §6.8 grant key'.
check value: ((EcCapAuthz grantPathFor: '/', local, '/system/validate/dispatch-outbound' local: local)
		= (EcCapAuthz grantPathFor: 'system/validate/dispatch-outbound' local: local))
	value: 'R4: ABSOLUTE pattern maps to the SAME key (no doubled peer segment)'.

"══════════ R14 — the scaffold grant, read off the peer that bootstrapped it ══════════"
[ | echoGrant ownEntry opsInc opsVals |
peer := EcPeer new.
peer validate: true; openGrants: false.
peer bootstrapWithSeed: (ByteArray new: 32 withAll: 16r11).
ownGrant := peer store getAt: (EcCapAuthz grantPathFor: 'system/validate/dispatch-outbound' local: local).
echoGrant := peer store getAt: (EcCapAuthz grantPathFor: 'system/validate/echo' local: local).
check value: (ownGrant notNil)
	value: 'R14/§6.8: a grant IS bound at system/capability/grants/system/validate/dispatch-outbound'.
ownEntry := ownGrant ifNil: [ nil ] ifNotNil: [ (EcCapAuthz grantsOf: ownGrant) items first ].
opsInc := ownEntry ifNil: [ nil ]
	ifNotNil: [ EcCapAuthz scopeArray: (EcCapAuthz grantScope: ownEntry key: 'operations') key: 'include' ].
opsVals := opsInc ifNil: [ #() ] ifNotNil: [ (opsInc items collect: [ :e | e string ]) asArray ].
"⛔ ASSERT THE VALUE, NEVER THE LENGTH. A `size = 1` check passes {include: [*]} — the WIDE
 grant, which is the failure that ships: with it the gate accepts everything, the smoke goes
 green and the BYPASS rows below cannot fire."
check value: (opsVals = #('echo'))
	value: 'R14: the scaffold grant operations include is exactly [echo] (not * and not empty)'.
check value: (ownEntry notNil and: [ (EcCapAuthz grantScope: ownEntry key: 'peers') isNil ])
	value: 'R14: `peers` is ABSENT, so Dimension 4 defaults to {include:[local]} and is still checked'.
check value: (echoGrant notNil and: [ (EcCapAuthz grantsOf: echoGrant) items isEmpty ])
	value: 'R14: the echo handler grant is EMPTY (a table keyed by pattern, not a widened default)'.

] value.

"══════════ R7/R8/R9 — the chain fixtures ══════════"
[ | qGmap qSigLocal qSigTarget |
"(c) a SINGLE-SIGNATURE credential minted BY THE TARGET, naming this peer as grantee."
cred := mkCred value: targetIdent value: localIdent idHash.
credSig := targetIdent signatureEntityFor: cred contentHash.
credEnv := mkEnv value: cred value: {
	cred. credSig. targetIdent peerEntity. localIdent peerEntity }.
check value: ((EcCapAuthz verifyChain: cred local: local rootedAt: targetId in: credEnv) = #allow)
	value: 'R7: a single-sig TARGET-minted root verifies in the TARGET frame (the ACCEPTANCE arm)'.
check value: ((EcCapAuthz verifyChain: cred local: local rootedAt: local in: credEnv) ~= #allow)
	value: 'R7: the same credential is REFUSED in the local frame (§5.5 root trust, unchanged)'.
check value: ((EcCapAuthz verifyChain: cred local: local in: credEnv) ~= #allow)
	value: 'R7: the un-parameterized call still means `rooted at local` (no call site changed meaning)'.

"⛔ A credential minted by a THIRD peer — neither the target nor this peer. The target-minted and
 self-minted fixtures above cannot see the ROOT-GRANTER test deleted on the TARGET arm: a target-
 minted root passes it in the target frame either way, and a self-minted one is decided by
 clause 1. Only a root whose granter is somebody else turns that test into the deciding one. The
 ANTECEDENT is that this chain is otherwise valid — it verifies when rooted at its REAL minter —
 so a refusal below can only come from the root-granter comparison."
[ | thirdId thirdCred thirdSig thirdEnv thirdPair |
thirdId := thirdIdent peerId.
thirdCred := mkCred value: thirdIdent value: localIdent idHash.
thirdSig := thirdIdent signatureEntityFor: thirdCred contentHash.
thirdEnv := mkEnv value: thirdCred value: {
	thirdCred. thirdSig. thirdIdent peerEntity. localIdent peerEntity. targetIdent peerEntity }.
check value: ((EcCapAuthz verifyChain: thirdCred local: local rootedAt: thirdId in: thirdEnv) = #allow)
	value: 'R7 third-party antecedent: a THIRD-peer-minted credential verifies rooted at its real minter'.
check value: ((EcCapAuthz verifyChain: thirdCred local: local rootedAt: targetId in: thirdEnv) ~= #allow)
	value: 'R7 third-party: the same credential is REFUSED in the TARGET frame (root granter is not the target)'.
thirdPair := EcCapAuthz targetMintedRelaxation: thirdCred local: local target: targetId revoked: false in: thirdEnv.
check value: (thirdPair first not)
	value: 'R7/R9 third-party: a credential minted by a THIRD peer relaxes NOTHING for the target'.
] value.

"(a)+(b) a GENUINE 2-of-3 quorum root, co-signed by the local peer AND the target.
 ⭐ BOTH must be signers, and both must have signed: a quorum co-signed by the target but not
 including the local peer is refused by §5.5 M6 anyway and would prove nothing about the guard.
 With this fixture, case (b) can only pass BECAUSE of the R8 frame test — delete the guard and
 M6 accepts (the local peer is a signer and has signed), so (b) goes red. That is the plant."
qGmap := EcVal map: {
	'signers' -> (EcVal array: {
		EcVal bytes: localIdent idHash.
		EcVal bytes: targetIdent idHash.
		EcVal bytes: thirdIdent idHash }).
	'threshold' -> (EcVal uint: 2) }.
qRoot := EcEntity type: 'system/capability/token' data: (EcVal map: {
	'granter' -> qGmap.
	'grantee' -> (EcVal bytes: localIdent idHash).
	'grants' -> (EcVal array: { grantEntry value: #('*') value: #('*') value: #('*') }).
	'created_at' -> (EcVal uint: 1) }).
qSigLocal := localIdent signatureEntityFor: qRoot contentHash.
qSigTarget := targetIdent signatureEntityFor: qRoot contentHash.
qEnv := mkEnv value: qRoot value: {
	qRoot. qSigLocal. qSigTarget.
	localIdent peerEntity. targetIdent peerEntity. thirdIdent peerEntity }.
check value: ((EcCapAuthz verifyChain: qRoot local: local rootedAt: local in: qEnv) = #allow)
	value: 'R8(a) antecedent: the SAME quorum DOES verify in the local frame (M3/M4/M6)'.
check value: ((EcCapAuthz verifyChain: qRoot local: local rootedAt: targetId in: qEnv) ~= #allow)
	value: 'R8(b): a K-of-N root co-signed BY THE TARGET is refused in the target frame'.

] value.

"══════════ R9 — the relaxation, clause by clause ══════════"
[ | pairC qPair selfCred selfSig selfEnv selfPair badSig badEnv badPair elseCred elseSig elseEnv elsePair noGrantsCred noGrantsSig noGrantsEnv noGrantsPair unresCred unresSig unresEnv unresPair |
pairC := EcCapAuthz targetMintedRelaxation: cred local: local target: targetId revoked: false in: credEnv.
relaxed := pairC first. relaxScope := pairC second.
check value: (relaxed and: [ relaxScope isNil ])
	value: 'R9: a valid target-minted credential relaxes, and an ABSENT `peers` means the target'.
qPair := EcCapAuthz targetMintedRelaxation: qRoot local: local target: targetId revoked: false in: qEnv.
check value: (qPair first not and: [ qPair second isNil ])
	value: 'R8(c)/R9: the quorum-rooted credential relaxes NOTHING (relaxTo == none)'.

"Clause 1 — and the fixture is SELF-minted, deliberately. With a FOREIGN-minted credential the
 clause is unobservable: at target == local the root frame is local too, so root trust already
 refuses it and the clause never decides anything."
selfCred := mkCred value: localIdent value: localIdent idHash.
selfSig := localIdent signatureEntityFor: selfCred contentHash.
selfEnv := mkEnv value: selfCred value: { selfCred. selfSig. localIdent peerEntity }.
check value: ((EcCapAuthz verifyChain: selfCred local: local rootedAt: local in: selfEnv) = #allow)
	value: 'R9 clause 1 antecedent: the SELF-minted credential is otherwise fully valid'.
selfPair := EcCapAuthz targetMintedRelaxation: selfCred local: local target: local revoked: false in: selfEnv.
check value: (selfPair first not)
	value: 'R9 clause 1: target == local relaxes NOTHING even for a valid self-minted credential'.

"Clause 2 — a credential whose signature does not verify relaxes NOTHING, and it is NOT an error."
badSig := thirdIdent signatureEntityFor: cred contentHash.
badEnv := mkEnv value: cred value: {
	cred. badSig. targetIdent peerEntity. localIdent peerEntity. thirdIdent peerEntity }.
badPair := EcCapAuthz targetMintedRelaxation: cred local: local target: targetId revoked: false in: badEnv.
check value: (badPair first not)
	value: 'R9 clause 2: a credential signed by the WRONG key relaxes nothing (not an error)'.

"Clause 3 — revoked."
check value: ((EcCapAuthz targetMintedRelaxation: cred local: local target: targetId revoked: true in: credEnv) first not)
	value: 'R9 clause 3: a REVOKED credential relaxes nothing'.

"Clause 4 — granted to someone else."
elseCred := mkCred value: targetIdent value: thirdIdent idHash.
elseSig := targetIdent signatureEntityFor: elseCred contentHash.
elseEnv := mkEnv value: elseCred value: {
	elseCred. elseSig. targetIdent peerEntity. thirdIdent peerEntity. localIdent peerEntity }.
elsePair := EcCapAuthz targetMintedRelaxation: elseCred local: local target: targetId revoked: false in: elseEnv.
check value: (elsePair first not)
	value: 'R9 clause 4: a credential granted to SOMEONE ELSE relaxes nothing'.

"Clause 5 — no grant entries."
noGrantsCred := EcEntity type: 'system/capability/token' data: (EcVal map: {
	'granter' -> (EcVal bytes: targetIdent idHash).
	'grantee' -> (EcVal bytes: localIdent idHash).
	'created_at' -> (EcVal uint: 1) }).
noGrantsSig := targetIdent signatureEntityFor: noGrantsCred contentHash.
noGrantsEnv := mkEnv value: noGrantsCred value: {
	noGrantsCred. noGrantsSig. targetIdent peerEntity. localIdent peerEntity }.
noGrantsPair := EcCapAuthz targetMintedRelaxation: noGrantsCred local: local target: targetId revoked: false in: noGrantsEnv.
check value: (noGrantsPair first not)
	value: 'R9 clause 5: a credential carrying no grant entry relaxes nothing'.

"⛔ THE §5.2 401 CARVE-OUT IS CONTAINED HERE. An unresolvable per-link grantee is a 401 verdict
 on the INBOUND path; on THIS path §1.4 says the sub-dispatch is decided `on the handler`s grant
 alone, unrelaxed`, so it must read as RELAXES NOTHING and must not surface as a refusal. Letting
 it escape is a live cohort bug (F89) on peers whose verifier raises instead of returning a
 verdict — this test would ERROR rather than fail if that were reintroduced here."
unresCred := EcEntity type: 'system/capability/token' data: (EcVal map: {
	'granter' -> (EcVal bytes: targetIdent idHash).
	'grantee' -> (EcVal bytes: (ByteArray new: 33 withAll: 16r7E)).
	'grants' -> (EcVal array: { grantEntry value: #('*') value: #('*') value: #('*') }).
	'created_at' -> (EcVal uint: 1) }).
unresSig := targetIdent signatureEntityFor: unresCred contentHash.
unresEnv := mkEnv value: unresCred value: {
	unresCred. unresSig. targetIdent peerEntity. localIdent peerEntity }.
unresPair := [ EcCapAuthz targetMintedRelaxation: unresCred local: local target: targetId revoked: false in: unresEnv ]
	on: Error do: [ :e | #raised ].
check value: (unresPair ~= #raised and: [ unresPair first not ])
	value: 'R9/C15: an UNRESOLVABLE grantee relaxes nothing and does NOT escape as a 401 refusal'.

] value.

"══════════ R6 — the merged in-band bundle ══════════"
[ | noSigEnv |
check value: ((credEnv includedForHash: cred contentHash) == cred)
	value: 'R6: the credential resolves OUT OF the merged bundle, keyed by content hash'.
"The NEGATIVE, which is the half the wire cannot check: the validator also carries the credential
 in the parent envelope, so a mis-keyed bundle still passes the wire probe."
noSigEnv := mkEnv value: cred value: { cred. targetIdent peerEntity. localIdent peerEntity }.
check value: ((EcCapAuthz verifyChain: cred local: local rootedAt: targetId in: noSigEnv) ~= #allow)
	value: 'R6 negative: drop the cap signature from the bundle and the chain is unverifiable'.

] value.

"══════════ R10 — the gate: COMPOSE, one BYPASS row PER DIMENSION, ambient, quorum ══════════"
"gate — the peer`s OWN bound grant against one (target, handler, operation, resource) tuple. The
 predicate is pure, which is what makes the rows below drivable one dimension at a time: the
 pattern and the resource are DECOUPLED here, and they must be, because on every peer the live
 call site derives both from the same rel_target — so a handler-level test cannot tell Dimension
 1 and Dimension 3 apart and a missing dimension reads as covered."
"One ARRAY argument, not six: Pharo`s BlockClosure implements value: up to FOUR keywords and a
 five- or six-argument send is a doesNotUnderstand at run time, not a compile error — so the
 obvious spelling would fail the whole driver rather than one case."
gate := [ :args |
	EcCapAuthz checkOutboundSubDispatch: ownGrant local: local target: (args at: 1)
		handler: (args at: 2) operation: (args at: 3) resource: (args at: 4)
		relaxed: (args at: 5) scope: (args at: 6) ].

check value: (gate value: { targetId. 'system/validate/echo'. 'echo'.
		'system/handler/system/validate/echo'. relaxed. relaxScope })
	value: 'R10 COMPOSE: valid credential + the handler grant covers -> ALLOW'.
check value: ((gate value: { targetId. 'system/tree'. 'echo'.
		'system/handler/system/validate/echo'. relaxed. relaxScope }) not)
	value: 'R10 BYPASS/D1: same credential, a HANDLER the grant does not cover -> REFUSE'.
check value: ((gate value: { targetId. 'system/validate/echo'. 'put'.
		'system/handler/system/validate/echo'. relaxed. relaxScope }) not)
	value: 'R10 BYPASS/D2: same credential, an OPERATION the grant does not cover -> REFUSE'.
check value: ((gate value: { targetId. 'system/validate/echo'. 'echo'.
		'system/handler/system/tree'. relaxed. relaxScope }) not)
	value: 'R10 BYPASS/D3: same credential, a RESOURCE the grant does not cover -> REFUSE'.
"D4`s bypass row is a VALID TARGET-MINTED CREDENTIAL WHOSE `peers` SCOPE DOES NOT NAME THE
 TARGET — not the ambient arm, which tests the absent-`peers` DEFAULT instead. Two different
 deletions, and only this one reddens when Dimension 4 stops reading the relaxation`s scope."
check value: ((gate value: { targetId. 'system/validate/echo'. 'echo'.
		'system/handler/system/validate/echo'. true.
		(scopeOf value: (Array with: otherId)) }) not)
	value: 'R10 BYPASS/D4: a relaxation whose `peers` scope names ANOTHER peer -> REFUSE'.
check value: ((gate value: { targetId. 'system/validate/echo'. 'echo'.
		'system/handler/system/validate/echo'. false. nil }) not)
	value: 'R10 AMBIENT: no credential, foreign target, grant names no peers -> REFUSE'.
check value: (gate value: { local. 'system/validate/echo'. 'echo'.
		'system/handler/system/validate/echo'. false. nil })
	value: 'R10 D4 default: an absent `peers` scope resolves to {include:[local]} and PASSES for self'.

"⛔ THE RELAXATION`S OWN `peers` SCOPE, END TO END. The D4 BYPASS row above hands the gate a
 hand-built scope; these two derive it from REAL target-minted credentials through
 targetMintedRelaxation:, so a relaxation that is honoured while its scope is ignored (or never
 read off the credential) reddens here. The antecedent is the SAME shape scoped to the target."
[ | thirdId mkScopedCred scCred scSig scEnv scPair okCred okSig okEnv okPair |
mkScopedCred := [ :peerVals |
	EcEntity type: 'system/capability/token' data: (EcVal map: {
		'granter' -> (EcVal bytes: targetIdent idHash).
		'grantee' -> (EcVal bytes: localIdent idHash).
		'grants' -> (EcVal array: { EcVal map: {
			'handlers' -> (scopeOf value: #('*')).
			'operations' -> (scopeOf value: #('*')).
			'resources' -> (scopeOf value: #('*')).
			'peers' -> (scopeOf value: peerVals) } }).
		'created_at' -> (EcVal uint: 1) }) ].
thirdId := thirdIdent peerId.
okCred := mkScopedCred value: (Array with: targetId).
okSig := targetIdent signatureEntityFor: okCred contentHash.
okEnv := mkEnv value: okCred value: { okCred. okSig. targetIdent peerEntity. localIdent peerEntity }.
okPair := EcCapAuthz targetMintedRelaxation: okCred local: local target: targetId revoked: false in: okEnv.
check value: (okPair first and: [ gate value: { targetId. 'system/validate/echo'. 'echo'.
		'system/handler/system/validate/echo'. okPair first. okPair second } ])
	value: 'R10 scope antecedent: a target-minted credential scoped {include:[target]} -> ALLOW'.
scCred := mkScopedCred value: (Array with: thirdId).
scSig := targetIdent signatureEntityFor: scCred contentHash.
scEnv := mkEnv value: scCred value: { scCred. scSig. targetIdent peerEntity. localIdent peerEntity }.
scPair := EcCapAuthz targetMintedRelaxation: scCred local: local target: targetId revoked: false in: scEnv.
check value: (scPair first and: [ (gate value: { targetId. 'system/validate/echo'. 'echo'.
		'system/handler/system/validate/echo'. scPair first. scPair second }) not ])
	value: 'R10 scope: a VALID target-minted credential scoped to a THIRD peer relaxes nothing for the target -> REFUSE'.
] value.

"══════════ R1 — the plural carriers ══════════"
[ | listOf p1 p2 p3 p4 |
listOf := [ :m | peer entityListField: (EcEntity type: 'primitive/any' data: m)
	key: 'reentry_granters' singular: 'reentry_granter' ].
p1 := listOf value: (EcVal map: { 'reentry_granters' -> (EcVal array: { targetIdent peerEntity asWireMap }) }).
check value: (p1 size = 1 and: [ p1 first contentHash = targetIdent idHash ])
	value: 'R1: the PLURAL carrier decodes an array of nested entities'.
p2 := listOf value: (EcVal map: { 'reentry_granter' -> targetIdent peerEntity asWireMap }).
check value: (p2 size = 1 and: [ p2 first contentHash = targetIdent idHash ])
	value: 'R1: the SINGULAR spelling still decodes, as a list of one (transitional, pinned oracle)'.
"⛔ ONE GOOD MEMBER PLUS ONE BAD ONE. A single malformed member cannot discriminate: both the
 right reading (absent) and the wrong one (a silently shorter list) answer the empty list."
p3 := listOf value: (EcVal map: { 'reentry_granters' -> (EcVal array: {
	targetIdent peerEntity asWireMap. EcVal text: 'not-an-entity' }) }).
check value: (p3 isEmpty)
	value: 'R1: one good + one BAD member is reported ABSENT, never a silently shorter list'.
p4 := listOf value: (EcVal map: { 'other' -> (EcVal text: 'x') }).
check value: (p4 isEmpty) value: 'R1: an absent carrier is the empty list'.

] value.

"══════════ R2 / R5 / R13 — through the handler body ══════════"
[ | mkParams mkCtx drive res unboundPath |
mkParams := [ :pairs | EcEntity type: 'primitive/any' data: (EcVal map: pairs) ].
mkCtx := [ :paramsEnt |
	| exec env c |
	exec := EcWire execRequestId: 'pd2' uri: 'system/validate/dispatch-outbound'
		operation: 'dispatch' params: paramsEnt author: localIdent idHash capability: nil.
	env := EcEnvelope root: exec.
	c := EcHandlerContext peer: peer connection: nil exec: exec envelope: env.
	c handlerPattern: 'system/validate/dispatch-outbound'.
	c ].
"drive — {status. code. message} of the handler`s answer. The connection is nil on purpose:
 every case below must refuse BEFORE the seam is touched, so a case that reaches the dispatch
 raises — and the raise is CAUGHT and answered as {#raised. ...}, so it reddens the ONE case
 that got through instead of killing the driver. Uncaught (as swept), a gate that let the
 ambient arm through died here with no case named and every earlier verdict unprinted — red,
 but red for no reason anyone could read (measured 2026-10-25, the D4 plant)."
drive := [ :paramsEnt |
	[ | r |
	  r := peer handleValidateDispatchOutbound: (mkCtx value: paramsEnt).
	  { r status. r result textAt: 'code'. (r result textAt: 'message') ifNil: [ '' ] } ]
		on: Error do: [ :e | { #raised. e messageText asString. '' } ] ].

res := drive value: (mkParams value: {
	'target' -> (EcVal text: '/', targetId, '/system/validate/echo').
	'operation' -> (EcVal text: 'echo').
	'value' -> (EcVal map: { 'value' -> (EcVal text: 'hi') }).
	'reentry_capability' -> cred asWireMap }).
check value: ((res at: 1) = 400 and: [ (res at: 2) = 'invalid_params' ])
	value: 'R2: a PARTIAL credential triple is 400 invalid_params (not ambient, not a 403)'.

res := drive value: (mkParams value: {
	'target' -> (EcVal text: '/', targetId, '/system/validate/echo').
	'operation' -> (EcVal text: 'echo') }).
check value: ((res at: 1) = 400 and: [ (res at: 2) = 'invalid_params' ])
	value: 'R2: a missing `value` keeps its own separate 400 invalid_params'.

"The AMBIENT arm reaches the GATE and is refused by Dimension 4 — 403 capability_denied, an
 authorization code, never 503/no_outbound_seam (which stays for a genuinely absent seam).
 ⚠ This is an OBSERVABLE TRANSITION on this peer: before the sweep the same input answered
 400 invalid_params, because the handler required the credential triple unconditionally."
res := drive value: (mkParams value: {
	'target' -> (EcVal text: '/', targetId, '/system/validate/echo').
	'operation' -> (EcVal text: 'echo').
	'value' -> (EcVal map: { 'value' -> (EcVal text: 'hi') }) }).
check value: ((res at: 1) = 403 and: [ (res at: 2) = 'capability_denied' ])
	value: 'R13: the ambient arm is refused by the gate as 403 capability_denied'.

"R5 — the executing handler`s OWN grant is MANDATORY: unbind it and the same request must fail
 CLOSED, with a message that distinguishes it from the Dimension-4 refusal above (two 403s that
 read identically are one test, not two)."
unboundPath := EcCapAuthz grantPathFor: 'system/validate/dispatch-outbound' local: local.
peer store unbind: unboundPath.
res := drive value: (mkParams value: {
	'target' -> (EcVal text: '/', targetId, '/system/validate/echo').
	'operation' -> (EcVal text: 'echo').
	'value' -> (EcVal map: { 'value' -> (EcVal text: 'hi') }) }).
check value: ((res at: 1) = 403 and: [ (res at: 2) = 'capability_denied'
		and: [ (res at: 3) beginsWith: 'no handler grant' ] ])
	value: 'R5: with the handler grant ABSENT the dispatch fails closed (403, never a 503 or a success)'.

] value.

out nextPut: Character lf.
out nextPutAll: '=== pd2: '; print: pass; nextPutAll: ' pass / '; print: fail; nextPutAll: ' fail'; nextPut: Character lf.
Stdio stdout nextPutAll: out contents; flush.
"The EXIT CODE is one of the two mechanisms (the other is the pass-count floor in tests/pd2.sh):
 a raise here catches a case that BREAKS, the floor catches a case that is DELETED. Neither
 catches the other, which is why both are wired."
fail = 0 ifFalse: [ Error signal: 'pd2 had failures' ].
'=== pd2: ', pass printString, ' pass / ', fail printString, ' fail'
