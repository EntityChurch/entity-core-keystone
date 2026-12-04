⍝ entity-core-protocol-apl — test/s3_selftest.apl (offline foundation self-test).
⍝
⍝ Exercises the S3 peer-layer foundation with NO network: the content store + entity tree,
⍝ materialized-entity content_hash + wire round-trip (§1.8 fidelity), L1 identity
⍝ sign/verify, base64 keystore round-trip, the full §5.2 capability verify-request chain
⍝ (A grants to B; B's request ALLOWs; a tampered signature DENIES), the §4.10(b) chain-
⍝ depth pre-check, and the §4.10(a) 413 length-prefix pre-check. This is the accept-path
⍝ coverage the rejection-only oracle categories cannot reach ("conformance-green can be
⍝ vacuous"). Output is file-redirected (A-APL-013). Prints SELFTEST: PASS/FAIL.

nPass←0 ⋄ nFail←0
∇name Check cond
 →(cond)/ok
 nFail←nFail+1 ⋄ ⎕←'  [FAIL] ',name ⋄ →0
 ok:nPass←nPass+1 ⋄ ⎕←'  [PASS] ',name
∇

∇TestKeystore;seed;b64;dec;known
 seed←(32⍴7)×⍳32                       ⍝ 7 14 21 ... mod 256 pattern
 seed←256|seed
 b64←B64Encode seed
 dec←B64Decode b64
 'base64 round-trip (32-byte seed)'Check(32=≢dec)∧seed≡dec
 known←B64Encode KeystoreSeedOfHexbyte'11'
 'seed 0x11 x32 == known base64 ERER...'Check'ERERERER'≡8↑known
∇

∇TestStore;a;b;got
 StoreReset
 a←'primitive/string'EntMake VText'alpha'
 b←'primitive/string'EntMake VText'beta'
 '/x/a'StoreBind a ⋄ '/x/b'StoreBind b
 got←StoreGetAt'/x/a'
 'store bind/get round-trip'Check(EntPresent got)∧'primitive/string'≡EntType got
 'store get by hash'Check EntPresent StoreGetByHash EntHash b
 'store miss -> absent'Check~EntPresent StoreGetAt'/x/missing'
 StoreUnbind'/x/a'
 'store unbind'Check~EntPresent StoreGetAt'/x/a'
∇

∇TestEntityRoundtrip;e;m;wire;bytes;dr;dec;rc
 m←VMapEmpty VmPut('k')(VUint 42)
 m←m VmPut('name')(VText'z')
 e←'system/peer'EntMake m
 wire←EntToCbor e
 bytes←CborEncode wire
 dr←CborDecode bytes
 'entity wire decode ok'Check(EC_OK=3⊃dr)∧(2⊃dr)=≢bytes
 dec←EntOfCbor 1⊃dr
 'entity of_cbor recomputes hash'Check(EC_OK=2⊃dec)∧EntPresent 1⊃dec
 'content_hash stable across round-trip'Check(EntHash e)≡EntHash 1⊃dec
∇

∇TestSignVerify;id;target;sig;other
 id←IdOfSeed KeystoreSeedOfHexbyte'11'
 'peer_id is base58'Check CapIsPeerId IdPeerId id
 target←'primitive/string'EntMake VText'sign me'
 sig←id IdSign target
 'signature verifies against signer peer'Check sig IdVerifySignature IdPeerEntity id
 other←IdOfSeed KeystoreSeedOfHexbyte'22'
 'signature FAILS against wrong peer'Check~sig IdVerifySignature IdPeerEntity other
∇

∇TestFraming;ex;exn
 ⍝ §4.10(a): an oversize length prefix is flagged BEFORE the body is buffered.
 TrReset
 99 TrRxAppend((4⍴256)⊤MAX_FRAME+1),10⍴0
 ex←TrRxExtract 99
 '413 pre-check: oversize length prefix flagged before buffering'Check 2⊃ex
 ⍝ a normal frame is delimited out of the receive buffer.
 TrReset
 88 TrRxAppend FrameOf(5⍴65)
 exn←TrRxExtract 88
 'framing: a normal length-prefixed frame is delimited'Check(1=≢1⊃exn)∧0=2⊃exn
∇

∇TestCapabilityChain;a;b;ap;grants;tm;token;capsig;exec;execsig;inc;env;vr;bexec;bsig;inc2;env2;vr2
 StoreReset
 a←IdOfSeed KeystoreSeedOfHexbyte'aa'         ⍝ responder / granter (local)
 b←IdOfSeed KeystoreSeedOfHexbyte'bb'         ⍝ requester / grantee (author)
 StorePutEntity IdPeerEntity a ⋄ StorePutEntity IdPeerEntity b
 ap←IdPeerId a
 grants←VArrEmpty VArrAdd CapGrant('system/tree')('system/type/*')('get')('')
 tm←VMapEmpty VmPut('granter')(VBytes IdHash a)
 tm←tm VmPut('grantee')(VBytes IdHash b)
 tm←tm VmPut('grants')grants
 tm←tm VmPut('created_at')(VUint CapNowMs)
 token←'system/capability/token'EntMake tm
 capsig←a IdSign token
 exec←WireMakeExecute('r1')('/',ap,'/system/tree')('get')(WireEmptyParams)(IdHash b)(EntHash token)(EV_ABSENT ⍬)
 execsig←b IdSign exec
 inc←(token)(IdPeerEntity a)(IdPeerEntity b)(capsig)(execsig)
 env←exec EnvMake inc
 vr←CapVerifyRequest ap env
 'verify_request ALLOWs a valid delegated request'Check(CV_ALLOW=1⊃vr)∧0=2⊃vr
 ⍝ CapCheckPermission takes the STRIPPED handler pattern, not the absolute URI:
 ⍝ DispatchInner calls it as `CapCheckPermission gLocal granterPeer exec callerCap stripped`
 ⍝ where stripped is `StripLocal pattern`. This assertion passed the absolute
 ⍝ `/{peer}/system/tree` and was therefore comparing an absolute path against a
 ⍝ grant that names the handler RELATIVELY (`CapGrant('system/tree')...` above), so
 ⍝ it could only ever deny. Same shape as the cobol id-scope defect: an id is
 ⍝ compared literally, and the value handed to the matcher decides everything.
 ⍝ The peer was right (756 · 0F); this unit had gone stale under it, and the S3
 ⍝ axis had no cohort sweep to say so.
 'permission check ALLOWs system/tree:get'Check CapCheckPermission ap ap exec token'system/tree'
 'chain-depth pre-check: single token within bound'Check~token CapChainExceedsDepth inc
 ⍝ tamper: A signs but author claims B -> signer!=author -> AUTHN_FAIL
 bexec←WireMakeExecute('r2')('/',ap,'/system/tree')('get')(WireEmptyParams)(IdHash b)(EntHash token)(EV_ABSENT ⍬)
 bsig←a IdSign bexec
 inc2←(token)(IdPeerEntity a)(IdPeerEntity b)(capsig)(bsig)
 env2←bexec EnvMake inc2
 vr2←CapVerifyRequest ap env2
 'verify_request DENIES a mis-signed request (401 authn)'Check CV_AUTHN_FAIL=1⊃vr2
∇

⍝ ═══════════════════════════════════════════════════════════════════════════════════
⍝ 0.8.2.25 — the section 5.4 sentinel's SCOPE-TYPE scoping (RULE B), the TYPED subset
⍝ check (RULE E / F50), the section 5.2 EFFECTIVE TARGET LIST, and section 6.3's
⍝ check_path_permission. Driven through the peer's own functions, never a restatement.
⍝ ═══════════════════════════════════════════════════════════════════════════════════

⍝ The local peer_id for these tests. gLocal is set by PeerInit and does NOT exist in the
⍝ selftest workspace, which loads the modules without starting a peer -- reaching for it
⍝ is a VALUE ERROR, not a wrong answer, which is the good direction for a missing global.
∇Z←SelfLocal
 Z←IdPeerId IdOfSeed KeystoreSeedOfHexbyte'aa'
∇

⍝ a scope map carrying BOTH include and exclude (VScope builds include only).
⍝ ⍵=(includeWords excludeWords), each a blank-separated string.
∇Z←ScopeIE a;m
 m←VMapEmpty VmPut('include')(VTextArray 1⊃a)
 →(0=≢(2⊃a)~' ')/fin
 m←m VmPut('exclude')(VTextArray 2⊃a)
 fin:Z←m
∇
⍝ a one-grant capability token. ⍵=(handlers operations resourcesIncl resourcesExcl).
∇Z←CapTok a;g;m
 g←VMapEmpty
 g←g VmPut('handlers')(VScope 1⊃a)
 g←g VmPut('operations')(VScope 2⊃a)
 g←g VmPut('resources')(ScopeIE(3⊃a)(4⊃a))
 m←VMapEmpty VmPut('grants')(VArrEmpty VArrAdd g)
 Z←'system/capability/token'EntMake m
∇
⍝ The first survivor, or '' when there is none. TOTAL ON PURPOSE.
⍝
⍝ APL's conjunction is NOT short-circuiting, so an assertion of the form
⍝ "the flag is 1 AND the first survivor is a" evaluates BOTH conjuncts, and an EMPTY
⍝ survivor list makes the second an INDEX ERROR -- which ABORTS THE WHOLE SUITE instead
⍝ of reporting the FAIL the assertion exists for. Measured: the fail-CLOSED plant on the
⍝ caller-exclude arm killed the run rather than reddening its named case, so the control
⍝ could not observe the defect it was written for. A test must be able to REPORT the
⍝ failure it is about.
∇Z←Head1 v
 Z←''
 →(0=≢v)/0
 Z←,1⊃v
∇

⍝ an EXECUTE carrying only a `resource` map. ⍵=(targetWords excludeWords).
∇Z←ExecRes a;m;r
 r←VMapEmpty VmPut('targets')(VTextArray 1⊃a)
 →(0=≢(2⊃a)~' ')/mk
 r←r VmPut('exclude')(VTextArray 2⊃a)
 mk:m←VMapEmpty VmPut('resource')r
 Z←'system/protocol/execute'EntMake m
∇

⍝ RULE B — the section 5.4 sentinel is scoped to PATH-SCOPE (0.8.2.24, N2/N3).
⍝
⍝ An `operations` exclude of star-slash-apply is an ordinary NAMESPACED OPERATION NAME;
⍝ under section 3.6's id grammar it is a literal that matches nothing. Running it through
⍝ the section 5.4 PATH transforms purely to classify it answers the sentinel and DENIES
⍝ THE WHOLE DIMENSION -- over-denial, invisible on any well-formed grant. section 5.4:
⍝ "It does NOT reach `operations` or `peers` [MUST]".
⍝
⍝ ON THIS PEER THE ARM IS SATISFIED BY CONSTRUCTION, and that is the evidence rather than
⍝ an assumption: the sentinel test lives in CapMatchesScope, the PATH-scope matcher, and
⍝ the id dimensions go through CapMatchesIdScope, a separate function with no such test
⍝ that never canonicalizes. There is no type dispatch to get wrong. The BEHAVIOUR is
⍝ pinned anyway, because "separate functions" is a claim about today's source.
∇TestSentinelScopeType;idsc;pathsc;tLocal
 tLocal←SelfLocal
 idsc←ScopeIE('*')('*/apply')
 '0.8.2.24: an operations exclude of star-slash-apply does not deny get'Check CapMatchesIdScope('get')(idsc)
 '0.8.2.24: ... and it still excludes ITSELF, as a literal'Check~CapMatchesIdScope('*/apply')(idsc)
 pathsc←ScopeIE('*')('../nope')
 '0.8.2.21: an unmatchable PATH-scope exclude still denies'Check~tLocal CapMatchesScope('q/a')(pathsc)
∇

⍝ RULE F — the sentinel guard sits on EVERY path reaching the decision it protects
⍝ (0.8.2.22: "a sentinel arm is a control-flow obligation, not a line").
⍝
⍝ On this peer the guard is the FIRST ARM OF CapMatchesPattern ITSELF, over BOTH operands,
⍝ and there is no unguarded variant to call -- the four call sites (the /*/-recursion,
⍝ Covered, CoveredLiteral, ScopeSubset) all go through it. That is the opposite of lean,
⍝ where the guard lives in a WRAPPER and the raw matcher stays callable, which is exactly
⍝ how scopeSubset bypassed it, permissively. The ATTENUATION path is the one that was
⍝ bypassed there, so it is asserted directly rather than left to the construction argument.
⍝
⍝ EACH ARM'S FIXTURE IS CHOSEN SO THE ARM DECIDES IT: `/*` is already absolute, survives
⍝ canonicalization unchanged, and its trailing-star prefix test is StartsWith '/', which
⍝ the sentinel satisfies. A bare star canonicalizes to /{local}/* and refuses the sentinel
⍝ on the prefix test anyway -- it would measure the ordinary matcher, not the guard.
∇TestSentinelReachesAttenuation;tLocal
 tLocal←SelfLocal
 'RULE F: an unmatchable CHILD include is not a subset of /*'Check~ScopeSubset tLocal tLocal(ScopeIE('../nope')(''))(ScopeIE('/*')(''))SK_PATH
 'RULE F: two different unmatchable patterns do not certify each other'Check~ScopeSubset tLocal tLocal(ScopeIE('../other')(''))(ScopeIE('../nope')(''))SK_PATH
 'RULE F control: an ordinary child IS a subset of /*'Check ScopeSubset tLocal tLocal(ScopeIE('q/a')(''))(ScopeIE('/*')(''))SK_PATH
 'RULE F control: ... and of a bare star'Check ScopeSubset tLocal tLocal(ScopeIE('q/a')(''))(ScopeIE('*')(''))SK_PATH
∇

⍝ RULE E — ScopeSubset is TYPED by scope kind (F50, ruled YES at 0.8.2.16;
⍝ entity-core-formalization K-7). The differential: 2 of 64 include pairs disagree
⍝ between the two readings, fail-closed, and a 16-pair control alphabet reports 0 --
⍝ which is why every hand-tried example missed it.
∇TestScopeSubsetTyped;tLocal
 tLocal←SelfLocal
 'F50: under ID, a bare star covers any literal'Check ScopeSubset tLocal tLocal(ScopeIE('*/apply')(''))(ScopeIE('*')(''))SK_ID
 'F50: under PATH, the same pair is NOT a subset'Check~ScopeSubset tLocal tLocal(ScopeIE('*/apply')(''))(ScopeIE('*')(''))SK_PATH
 'F50 control: a concrete-under-star pair agrees on ID'Check ScopeSubset tLocal tLocal(ScopeIE('tree/get')(''))(ScopeIE('*')(''))SK_ID
 'F50 control: ... and on PATH, which is why a coarse survey sees nothing'Check ScopeSubset tLocal tLocal(ScopeIE('tree/get')(''))(ScopeIE('*')(''))SK_PATH
∇

⍝ section 5.2's EFFECTIVE TARGET LIST (0.8.2.20) and its NON-LOSSY pair (0.8.2.25 N11).
∇TestEffectiveTargets;r;tLocal
 tLocal←SelfLocal
 ⍝ THE TWO EMPTIES ARE DISTINCT and the second result is what says so. A function
 ⍝ returning only a list collapses them and deletes the discriminator before any handler
 ⍝ can read it -- which is exactly what N11 forbids [MUST].
 r←tLocal CapEffectiveTargets('system/protocol/execute'EntMake VMapEmpty)
 'N11: an ABSENT resource answers (empty, hadResource=0)'Check(0=≢1⊃r)∧(0=2⊃r)
 r←tLocal CapEffectiveTargets ExecRes('a')('a')
 'N11: PRESENT-but-self-excluded answers (empty, hadResource=1)'Check(0=≢1⊃r)∧(1=2⊃r)
 r←tLocal CapEffectiveTargets ExecRes('a b')('b')
 '0.8.2.20: the caller exclude removes b, a survives'Check(1=≢1⊃r)∧(,'a')≡Head1 1⊃r
 ⍝ RAW survivors, not canonical forms (0.8.2.21): the value flows on to the store lookup,
 ⍝ which canonicalizes for itself, and to the trailing-slash test, which is about what
 ⍝ the caller WROTE.
 r←tLocal CapEffectiveTargets ExecRes('x/y')('')
 '0.8.2.21: effective_targets yields RAW survivors'Check(,'x/y')≡Head1 1⊃r
 ⍝ The caller-exclude arm is fail-OPEN on an unmatchable pattern -- section 5.4 rules it
 ⍝ separately from the GRANT arm, and conflating them silently narrows every request
 ⍝ carrying a malformed exclude.
 r←tLocal CapEffectiveTargets ExecRes('a')('../nope')
 'section 5.4: an unmatchable CALLER exclude carves out nothing'Check(1=2⊃r)∧(,'a')≡Head1 1⊃r
∇

⍝ section 6.3's check_path_permission. THE ACCEPT CASE IS WHAT VALIDATES THE FIXTURE:
⍝ without it a capability that parsed as empty would make every deny below pass for free.
⍝ ONE DENY PER DIMENSION, because a single deny cannot distinguish "the predicate checks
⍝ the dimension I care about" from "the predicate denies".
∇TestCheckPathPermission;p;q;tLocal
 tLocal←SelfLocal
 p←'/',tLocal,'/q/a' ⋄ q←'/',tLocal,'/q/b'
 'section 6.3: a covering grant ALLOWS'Check CapCheckPathPermission tLocal('get')(p)(CapTok('*')('*')('*')(''))('system/tree')
 'section 6.3: denies on RESOURCES'Check~CapCheckPathPermission tLocal('get')(q)(CapTok('*')('*')('q/a')(''))('system/tree')
 'section 6.3: denies on OPERATIONS'Check~CapCheckPathPermission tLocal('put')(p)(CapTok('*')('get')('*')(''))('system/tree')
 'section 6.3: denies on HANDLERS'Check~CapCheckPathPermission tLocal('get')(p)(CapTok('system/capability')('*')('*')(''))('system/tree')
 ⍝ An empty resources.include is a LEGAL grant shape (section 5.2: handlers that touch no
 ⍝ tree paths) and DENIES every path here -- Covered over an empty include list is 0.
 'section 5.2: an EMPTY resources.include denies every path'Check~CapCheckPathPermission tLocal('get')(p)(CapTok('*')('*')('')(''))('system/tree')
 ⍝ A malformed subject Canons to NeverMatch, which matches no grant (section 5.4), so it
 ⍝ falls through to DENY rather than being matched against anything. The grant is `/*`
 ⍝ and NOT a bare star deliberately -- see the RULE F note above.
 'section 5.4 control: a /* grant DOES cover an ordinary path'Check CapCheckPathPermission tLocal('get')(p)(CapTok('*')('*')('/*')(''))('system/tree')
 'section 5.4: a reserved-form subject falls through to DENY under /*'Check~CapCheckPathPermission tLocal('get')('../escape')(CapTok('*')('*')('/*')(''))('system/tree')
∇

⍝ RULE G — OPERATION RESOLUTION PRECEDES RESOURCE VALIDATION, AS A DIFFERENTIAL.
⍝
⍝ HndTree's op branch selects before either arm reads `resource`, so an unknown operation
⍝ answers an OPERATION fault (501 unsupported_operation) WHETHER OR NOT a resource is
⍝ present. `ocaml` put the any-operation-no-resource arm ABOVE the unknown-operation arm,
⍝ so the same call answered a RESOURCE fault with no resource and 501 with one -- which is
⍝ why only the PAIR can see it (entity-system-conformance X9/F52).
⍝
⍝ THE THIRD ROW IS WHAT STOPS "501 TO EVERYTHING" SATISFYING THE FIRST TWO VACUOUSLY: a
⍝ KNOWN operation must still REACH the section 3.3 ladder, and here it reaches the
⍝ malformed_resource arm rather than 501.
⍝
⍝ Driven with NO caller capability, which is the bootstrap context section 6.3 does not
⍝ narrow -- so the rows measure the HANDLER's ladder and not the dispatch check.
∇TestOperationBeforeResource;env;r;code
 gLocal←SelfLocal
 code←{2⊃(EntDataMap 2⊃⍵)MText'code'}
 env←('system/protocol/execute'EntMake(VMapEmpty VmPut('operation')(VText'bogusop')))EnvMake ⍬
 r←HndTree('bogusop')(env)(EntAbsent)('system/tree')
 'RULE G: unknown op with NO resource is an OPERATION fault'Check(501=1⊃r)∧'unsupported_operation'≡(2⊃r)EntText'code'
 env←(ExecRes('q/a')(''))EnvMake ⍬
 r←HndTree('bogusop')(env)(EntAbsent)('system/tree')
 'RULE G: unknown op WITH a resource is the same fault'Check(501=1⊃r)∧'unsupported_operation'≡(2⊃r)EntText'code'
 env←(ExecRes('q/*')(''))EnvMake ⍬
 r←HndTree('get')(env)(EntAbsent)('system/tree')
 'RULE G: a KNOWN op still reaches the section 3.3 ladder'Check(400=1⊃r)∧'malformed_resource'≡(2⊃r)EntText'code'
∇

⍝ ═══════════════════════════════════════════════════════════════════════════════════
⍝ 0.8.2.31 — §1.4's PD-2 GATE ON THE OUTBOUND SUB-DISPATCH SEAM (R1..R14).
⍝
⍝ ⛔ THIS BLOCK IS THE ONLY THING THAT MEASURES THE RULE. §6.8 says the defect is
⍝ WIRE-INVISIBLE — *"both readings produce a well-formed response and differ only in which
⍝ authority was consulted"* — so the oracle's `dispatch_outbound_*` checks going green is NOT
⍝ evidence for it, and `tools/arc-probe` files the PD-2 arm under `notDriven`. Deleting these
⍝ functions does not turn a number red; it silently stops measuring a security rule. That is
⍝ what the CHECK-COUNT FLOOR in SelfMain is for.
⍝
⍝ Driven through the peer's OWN functions, never a restatement of them.
⍝ ═══════════════════════════════════════════════════════════════════════════════════

∇Z←SelfId h                                  ⍝ an identity bundle from a one-byte seed
 Z←IdOfSeed KeystoreSeedOfHexbyte h
∇

⍝ a one-grant, single-signature capability token.
⍝ ⍵=(granter grantee handlers resources operations peers) — the last four blank-separated
⍝ pattern strings, `peers` '' meaning the field is ABSENT (the ordinary reentry shape).
∇Z←MintCred a;m
 m←VMapEmpty VmPut('granter')(VBytes IdHash 1⊃a)
 m←m VmPut('grantee')(VBytes IdHash 2⊃a)
 m←m VmPut('grants')(VArrEmpty VArrAdd CapGrant(3⊃a)(4⊃a)(5⊃a)(6⊃a))
 m←m VmPut('created_at')(VUint CapNowMs)
 Z←'system/capability/token'EntMake m
∇

⍝ a K-of-N MULTI-SIGNATURE root (§3.6 M3) + one signature per signer.
⍝ ⍵=(signerIds threshold grantee) -> (root sigs).
∇Z←MintQuorum a;ids;th;sh;gm;m;root;sigs;i
 ids←1⊃a ⋄ th←2⊃a
 sh←VArrEmpty ⋄ i←0
 sl:→(i≥≢ids)/thr
 i←i+1 ⋄ sh←sh VArrAdd VBytes IdHash i⊃ids
 →sl
 thr:gm←VMapEmpty VmPut('signers')sh
 gm←gm VmPut('threshold')(VUint th)
 m←VMapEmpty VmPut('granter')gm
 m←m VmPut('grantee')(VBytes IdHash 3⊃a)
 m←m VmPut('grants')(VArrEmpty VArrAdd CapGrant('system/validate/echo')('system/handler/system/validate/echo')('echo')(''))
 m←m VmPut('created_at')(VUint CapNowMs)
 root←'system/capability/token'EntMake m
 sigs←⍬ ⋄ i←0
 gl:→(i≥≢ids)/fin
 i←i+1 ⋄ sigs←sigs,⊂(i⊃ids)IdSign root
 →gl
 fin:Z←root sigs
∇

⍝ R3 — CapPeerRelativeOf. §1.4's three spellings onto one peer-relative path.
⍝
⍝ ⛔ ROW 3 IS THE ONLY DISCRIMINATING ROW AND IT IS NOT THE OBVIOUS ONE. The suggested test
⍝ `f('system/protocol/connect')` (row 1) returns at the StartsWith'/' guard and NEVER REACHES
⍝ the conditional strip: planting the strip UNCONDITIONAL leaves it green, so on its own it is
⍝ an INERT test that certifies the absence of the thing it was written to find. The
⍝ discriminating input is an ABSOLUTE path whose FIRST SEGMENT IS NOT A PEER-ID.
∇TestPeerRelativeOf;pid
 pid←IdPeerId SelfId'aa'
 'R3: a peer-relative path is returned unchanged'Check(,'system/protocol/connect')≡,CapPeerRelativeOf'system/protocol/connect'
 'R3: /{peer}/system/tree drops the peer segment'Check(,'system/tree')≡,CapPeerRelativeOf'/',pid,'/system/tree'
 'R3 DISCRIMINATOR: an absolute path whose first segment is NOT a peer-id keeps it'Check(,'system/tree')≡,CapPeerRelativeOf'/system/tree'
 'R3: entity://{peer}/... drops scheme AND peer'Check(,'system/validate/echo')≡,CapPeerRelativeOf'entity://',pid,'/system/validate/echo'
 'R3 control: a non-peer-id first segment deeper down is untouched'Check(,'q/a/b')≡,CapPeerRelativeOf'/q/a/b'
∇

⍝ R4 — CapGrantPathFor. BOTH spellings MUST map to the SAME store key: §6.6's tree walk
⍝ answers an ABSOLUTE pattern (store keys are absolute) while the grant path is built from the
⍝ peer-relative one, and concatenating the wrong one yields a DOUBLED peer segment whose lookup
⍝ misses, fails closed as "no handler grant", and is indistinguishable at the wire from a
⍝ genuine authority refusal.
∇TestGrantPathFor;pid;want;p
 pid←IdPeerId SelfId'aa'
 p←'system/validate/dispatch-outbound'
 want←'/',pid,'/system/capability/grants/',p
 'R4: a peer-relative pattern builds the grant key'Check want≡CapGrantPathFor pid p
 'R4: the ABSOLUTE pattern builds the SAME key (no doubled peer segment)'Check want≡CapGrantPathFor pid('/',pid,'/',p)
 'R4: no peer segment is doubled'Check~∨/('/',pid,'/',pid,'/')⍷CapGrantPathFor pid('/',pid,'/',p)
∇

⍝ R1 — the §7a.1 carriers are ARRAYS, with the singular spelling as an array of ONE.
⍝
⍝ ⛔ "NEVER A SILENTLY SHORTER LIST" IS UNTESTABLE WITH A ONE-MEMBER MALFORMED ARRAY — both
⍝ readings answer the empty list. The discriminator is ONE GOOD MEMBER PLUS ONE BAD ONE. And
⍝ the reader has THREE independent rejection branches (absent key, present-but-not-an-array,
⍝ member decode failure); one malformed shape drives only one of them, so each gets a row.
∇TestReentryCarriers;a;b;ga;gb;m;e;good;bad
 ga←IdPeerEntity SelfId'aa' ⋄ gb←IdPeerEntity SelfId'bb'
 good←EntToCbor ga ⋄ bad←VMapEmpty            ⍝ a map with no `type`/`data` → decode failure
 e←'primitive/any'EntMake(VMapEmpty VmPut('reentry_granters')(VArrEmpty VArrAdd good))
 'R1: a plural carrier of one decodes to one entity'Check 1=≢e ReentryList('reentry_granters')('reentry_granter')
 e←'primitive/any'EntMake(VMapEmpty VmPut('reentry_granters')((VArrEmpty VArrAdd good)VArrAdd EntToCbor gb))
 'R1: a plural carrier of TWO decodes to two (a K-of-N root needs this)'Check 2=≢e ReentryList('reentry_granters')('reentry_granter')
 e←'primitive/any'EntMake(VMapEmpty VmPut('reentry_granters')((VArrEmpty VArrAdd good)VArrAdd bad))
 'R1 DISCRIMINATOR: one GOOD + one BAD member is ABSENT, not a shorter list'Check 0=≢e ReentryList('reentry_granters')('reentry_granter')
 e←'primitive/any'EntMake(VMapEmpty VmPut('reentry_granters')(VArrEmpty VArrAdd VText'nope'))
 'R1: a non-map member is the same rejection'Check 0=≢e ReentryList('reentry_granters')('reentry_granter')
 e←'primitive/any'EntMake(VMapEmpty VmPut('reentry_granter')good)
 'R1: the SINGULAR spelling is read as an array of one (transitional)'Check 1=≢e ReentryList('reentry_granters')('reentry_granter')
 e←'primitive/any'EntMake VMapEmpty
 'R1: absent from both spellings is absent'Check 0=≢e ReentryList('reentry_granters')('reentry_granter')
 m←VMapEmpty VmPut('reentry_granters')(VArrEmpty)
 e←'primitive/any'EntMake(m VmPut('reentry_granter')good)
 'R1: a PRESENT-but-empty plural is absent and does NOT reopen the singular'Check 0=≢e ReentryList('reentry_granters')('reentry_granter')
∇

⍝ R7 + R8 — the chain verifier is PARAMETERIZED by the expected ROOT granter, and a
⍝ MULTI-SIGNATURE root NEVER relaxes Dimension 4.
⍝
⍝ ⛔ THREE CASES, AND (a) AND (c) ARE WHAT MAKE (b) MEAN ANYTHING. §1.4 warns that an
⍝ implementation passing its own peer id on this path *"has an arm that looks implemented and
⍝ denies everything"*; without the antecedent and the acceptance case this test cannot
⍝ distinguish "correctly refuses a quorum in a foreign frame" from "refuses everything".
⍝
⍝ ⛔ THE FIXTURE HAS **BOTH** LOCAL AND TARGET AS SIGNERS, EACH HAVING SIGNED. A quorum
⍝ co-signed by the target but NOT including the local peer is refused by §5.5's M6 anyway and
⍝ would prove nothing. Verify this test by PLANTING THE GUARD AWAY (delete the
⍝ `→(~rootPeer≡local)/0` line in VerifyChainRootedAt): case (b) MUST turn red, which is what
⍝ says the guard is load-bearing rather than subsumed by the branch below it.
∇TestQuorumRootNeverRelaxes;a;b;aid;bid;q;root;sigs;inc;cred;csig;r
 StoreReset
 a←SelfId'aa' ⋄ b←SelfId'bb'
 aid←IdPeerId a ⋄ bid←IdPeerId b
 StorePutEntity IdPeerEntity a ⋄ StorePutEntity IdPeerEntity b
 q←MintQuorum((a)(b))(2)(a) ⋄ root←1⊃q ⋄ sigs←2⊃q
 inc←((root)(IdPeerEntity a)(IdPeerEntity b)),sigs
 'R8 (a) ANTECEDENT: the quorum DOES verify in the LOCAL frame'Check CV_ALLOW=1⊃VerifyChainRootedAt aid aid root inc
 'R8 (b) the SAME quorum rooted at the TARGET is refused OUTRIGHT'Check CV_AUTHZ_DENY=1⊃VerifyChainRootedAt aid bid root inc
 cred←MintCred(b)(a)('system/validate/echo')('system/handler/system/validate/echo')('echo')('')
 csig←b IdSign cred
 'R8 (c) a SINGLE-SIGNATURE root minted by the target DOES verify in its frame'Check CV_ALLOW=1⊃VerifyChainRootedAt aid bid cred((cred)(IdPeerEntity a)(IdPeerEntity b)(csig))
 'R7: VerifyChain still means "rooted at local" (the unedited call sites)'Check CV_AUTHZ_DENY=1⊃VerifyChain aid cred((cred)(IdPeerEntity a)(IdPeerEntity b)(csig))
 r←CapTargetMintedRelaxation aid bid root inc
 'R8: a quorum-rooted credential relaxes NOTHING'Check~1⊃r
∇

⍝ R9 — the Dimension-4 relaxation, fail-closed on EVERY clause. Failing a clause relaxes
⍝ NOTHING; it is not an error and does not refuse the dispatch.
⍝
⍝ ⛔ CLAUSE 1's TEST IS A **SELF-MINTED** CREDENTIAL. With a foreign-minted fixture and
⍝ target == local the root frame is local too, so root trust already refuses the chain and the
⍝ clause is unobservable. Self-minted, the chain VERIFIES and the grantee IS local, so clause 1
⍝ is the only thing standing between the peer and relaxing Dimension 4 on its own say-so.
∇TestTargetMintedRelaxation;a;b;c;aid;bid;cid;cred;csig;inc;r;fake;rv;selfc;selfs
 StoreReset
 a←SelfId'aa' ⋄ b←SelfId'bb' ⋄ c←SelfId'cc'
 aid←IdPeerId a ⋄ bid←IdPeerId b ⋄ cid←IdPeerId c
 StorePutEntity IdPeerEntity a ⋄ StorePutEntity IdPeerEntity b ⋄ StorePutEntity IdPeerEntity c
 cred←MintCred(b)(a)('system/validate/echo')('system/handler/system/validate/echo')('echo')('')
 csig←b IdSign cred
 inc←(cred)(IdPeerEntity a)(IdPeerEntity b)(csig)
 r←CapTargetMintedRelaxation aid bid cred inc
 'R9 ACCEPT: a target-minted credential with ABSENT peers relaxes to the TARGET'Check(1⊃r)∧CapMatchesIdScope bid(2⊃r)
 'R9: ... and that scope does NOT cover a third peer'Check~CapMatchesIdScope cid(2⊃r)
 ⍝ clause 1 — the SELF-minted discriminator.
 selfc←MintCred(a)(a)('system/validate/echo')('system/handler/system/validate/echo')('echo')('')
 selfs←a IdSign selfc
 'R9 clause 1 DISCRIMINATOR: a SELF-minted credential relaxes NOTHING'Check~1⊃CapTargetMintedRelaxation aid aid selfc((selfc)(IdPeerEntity a)(selfs))
 ⍝ clause 2 — the signature does not verify (signer is not the granter). NOT an error.
 fake←a IdSign cred
 'R9 clause 2: a credential whose signature does not verify relaxes NOTHING'Check~1⊃CapTargetMintedRelaxation aid bid cred((cred)(IdPeerEntity a)(IdPeerEntity b)(fake))
 'R9 clause 2: a credential with NO signature in the bundle relaxes NOTHING'Check~1⊃CapTargetMintedRelaxation aid bid cred((cred)(IdPeerEntity a)(IdPeerEntity b))
 ⍝ clause 3 — revoked.
 rv←'system/capability/revocation'EntMake(VMapEmpty VmPut('token')(VBytes EntHash cred))
 ('/',aid,'/system/capability/revocations/',HexLc EntHash cred)StoreBind rv
 'R9 clause 3: a REVOKED credential relaxes NOTHING'Check~1⊃CapTargetMintedRelaxation aid bid cred inc
 StoreUnbind'/',aid,'/system/capability/revocations/',HexLc EntHash cred
 'R9 clause 3 control: unrevoked again, it relaxes'Check 1⊃CapTargetMintedRelaxation aid bid cred inc
 ⍝ clause 4 — granted to SOMEONE ELSE.
 fake←MintCred(b)(c)('system/validate/echo')('system/handler/system/validate/echo')('echo')('')
 'R9 clause 4: a credential granted to SOMEONE ELSE relaxes NOTHING'Check~1⊃CapTargetMintedRelaxation aid bid fake((fake)(IdPeerEntity b)(IdPeerEntity c)(b IdSign fake))
 ⍝ clause 5 — no grant entries.
 fake←'system/capability/token'EntMake((VMapEmpty VmPut('granter')(VBytes IdHash b))VmPut('grantee')(VBytes IdHash a))
 'R9 clause 5: a credential carrying NO grant entry relaxes NOTHING'Check~1⊃CapTargetMintedRelaxation aid bid fake((fake)(IdPeerEntity a)(IdPeerEntity b)(b IdSign fake))
 ⍝ R15 — THE SESSION CAPABILITY IS THE WRONG CREDENTIAL, asserted rather than assumed.
 ⍝ The sweep found two peers whose reentry probe had been presenting the SESSION capability
 ⍝ all along: its granter is the RESPONDER (us), not the target, so under R9 it relaxes
 ⍝ nothing and the gate refuses. Nothing checked until PD-2 landed. This peer's harness has
 ⍝ no dispatch-outbound probe to carry that defect, so the property is pinned here instead —
 ⍝ if one is ever added, this row says what its credential must NOT be.
 fake←MintCred(a)(b)('system/validate/echo')('system/handler/system/validate/echo')('echo')('')
 'R15: a SESSION-shaped capability (granter=us, grantee=them) relaxes NOTHING'Check~1⊃CapTargetMintedRelaxation aid bid fake((fake)(IdPeerEntity a)(IdPeerEntity b)(a IdSign fake))
 ⍝ an EXPLICIT peers scope is carried through rather than defaulted.
 fake←MintCred(b)(a)('system/validate/echo')('system/handler/system/validate/echo')('echo')(cid)
 r←CapTargetMintedRelaxation aid bid fake((fake)(IdPeerEntity a)(IdPeerEntity b)(b IdSign fake))
 'R9: an EXPLICIT peers scope is the relaxation, not the target'Check(1⊃r)∧(CapMatchesIdScope cid(2⊃r))∧(~CapMatchesIdScope bid(2⊃r))
 ⍝ R7 — A THIRD-PARTY MINT. Every fixture above is target-, self- or quorum-minted, so
 ⍝ neutering the root-granter == target comparison in VerifyChainRootedAt's FOREIGN frame
 ⍝ reddened NOTHING. A credential minted by C (neither local nor target), granted to us, with
 ⍝ NO `peers` scope, must relax nothing for target B. The antecedent is the SAME credential
 ⍝ rooted at its real minter: it verifies and relaxes, so the refusal is the root check
 ⍝ deciding and not "refuses everything". Plant: make `rootOk←rootPeer≡PeerIdOfPubkey pk`
 ⍝ true whenever rootPeer≢local — the two rule rows turn red, the antecedents stay green.
 fake←MintCred(c)(a)('system/validate/echo')('system/handler/system/validate/echo')('echo')('')
 inc←(fake)(IdPeerEntity a)(IdPeerEntity c)(c IdSign fake)
 'R7 third-party ANTECEDENT: a C-minted chain verifies when rooted at C'Check CV_ALLOW=1⊃VerifyChainRootedAt aid cid fake inc
 'R7 third-party ANTECEDENT: ... and relaxes Dimension 4 for target C'Check 1⊃CapTargetMintedRelaxation aid cid fake inc
 'R7 third-party: the SAME C-minted chain rooted at target B is refused'Check CV_AUTHZ_DENY=1⊃VerifyChainRootedAt aid bid fake inc
 'R7 third-party: ... and presented for target B it relaxes NOTHING'Check~1⊃CapTargetMintedRelaxation aid bid fake inc
∇

⍝ R14 — the scaffold handler's own grant is NARROW, and every other handler's is EMPTY.
⍝
⍝ ⚠ AN EMPTY GRANT AND A WIDE GRANT FAIL IN OPPOSITE DIRECTIONS AND BOTH LOOK FINE, which is
⍝ why the assertion is on the VALUE and not merely on the presence of a grant: with a wide
⍝ grant, consulting it and skipping it give the same answer on every input, so the
⍝ confused-deputy discriminator cannot fire and a BYPASS READS AS CONFORMANT.
∇TestOwnGrants;g;e;tLocal
 tLocal←SelfLocal
 g←OwnGrantsFor'system/validate/dispatch-outbound'
 'R14: the dispatch-outbound handler has exactly one own-grant entry'Check 1=ArrCount g
 e←g ArrItem 1
 'R14: operations is exactly {include:[echo]} — not * and not empty'Check(CapMatchesIdScope('echo')(e MSubmap'operations'))∧~CapMatchesIdScope('reentry-oos-probe')(e MSubmap'operations')
 'R14: handlers covers system/validate/echo'Check tLocal CapMatchesScope('system/validate/echo')(e MSubmap'handlers')
 'R14: ... and NOT another handler'Check~tLocal CapMatchesScope('system/validate/other')(e MSubmap'handlers')
 'R14: `peers` is ABSENT, so Dimension 4 takes its {include:[local]} default'Check~(e MHas'peers')
 'R14: every other handler stays EMPTY (it never dispatches onward)'Check 0=ArrCount OwnGrantsFor'system/tree'
∇

⍝ R10 — THE FOUR-DIMENSION GATE. §1.4: *"There is one gate and one exemption… The target
⍝ answers WHERE; the handler's grant still answers WHAT."*
⍝
⍝ ⛔ ONE BYPASS ROW **PER DIMENSION**, FOUR AND NOT ONE. The four-case table (compose /
⍝ bypass / ambient / quorum) does NOT cover this gate: the resource target is derived from the
⍝ same peer-relative target as the handler pattern, so deleting Dimension 1 entirely can leave
⍝ every row green because Dimension 3 answers for both, and a BYPASS row that drives on the
⍝ OPERATION reddens nothing when the `resources` dimension is deleted. Each row below is
⍝ therefore the SAME valid credential with exactly one dimension out of scope, and the PATTERN
⍝ AND THE RESOURCE ARE DECOUPLED in the Dimension-1 and Dimension-3 rows.
∇TestOutboundGateDimensions;a;b;c;aid;bid;cid;own;res;other;cred;csig;inc;r;rel;sc
 StoreReset
 a←SelfId'aa' ⋄ b←SelfId'bb' ⋄ c←SelfId'cc'
 aid←IdPeerId a ⋄ bid←IdPeerId b ⋄ cid←IdPeerId c
 StorePutEntity IdPeerEntity a ⋄ StorePutEntity IdPeerEntity b
 own←'system/capability/token'EntMake(VMapEmpty VmPut('grants')(OwnGrantsFor'system/validate/dispatch-outbound'))
 res←WireResourceTarget'system/handler/system/validate/echo'
 other←WireResourceTarget'system/handler/system/validate/other'
 cred←MintCred(b)(a)('system/validate/echo')('system/handler/system/validate/echo')('echo reentry-oos-probe')('')
 csig←b IdSign cred
 inc←(cred)(IdPeerEntity a)(IdPeerEntity b)(csig)
 rel←CapTargetMintedRelaxation aid bid cred inc
 'R10 premise: the credential verifies and relaxes Dimension 4 to the target'Check 1⊃rel
 'R10 COMPOSE: a valid credential + a covering handler grant ALLOWS'Check CapCheckOutboundSubDispatch aid bid('system/validate/echo')('echo')(own)(res)(1⊃rel)(2⊃rel)
 ⍝ ── one BYPASS row per dimension: the SAME credential, one dimension out of scope ──
 'R10 BYPASS D1 (handlers): the same credential, a handler the grant does not name'Check~CapCheckOutboundSubDispatch aid bid('system/validate/other')('echo')(own)(res)(1⊃rel)(2⊃rel)
 'R10 BYPASS D2 (operations): the same credential, an operation the grant does not cover'Check~CapCheckOutboundSubDispatch aid bid('system/validate/echo')('reentry-oos-probe')(own)(res)(1⊃rel)(2⊃rel)
 'R10 BYPASS D3 (resources): the same credential, a resource the grant does not cover'Check~CapCheckOutboundSubDispatch aid bid('system/validate/echo')('echo')(own)(other)(1⊃rel)(2⊃rel)
 sc←VScope cid
 'R10 BYPASS D4 (peers): a valid credential relaxing to a DIFFERENT peer'Check~CapCheckOutboundSubDispatch aid bid('system/validate/echo')('echo')(own)(res)(1)(sc)
 ⍝ ── the two obvious vectors, which pass the bypassing peer TOO and are here as controls ──
 'R10 AMBIENT: no credential, a FOREIGN target, a grant naming no peers → refuse'Check~CapCheckOutboundSubDispatch aid bid('system/validate/echo')('echo')(own)(res)(0)(EV_ABSENT ⍬)
 'R10 AMBIENT antecedent: the SAME ambient call to the LOCAL peer is allowed'Check CapCheckOutboundSubDispatch aid aid('system/validate/echo')('echo')(own)(res)(0)(EV_ABSENT ⍬)
 ⍝ Dimension 4's absent-scope default is a DEFAULT, NOT A SKIP: the two rows above differ only
 ⍝ in the target, and a peer that skipped the check would allow both.
 'R10: an EMPTY own grant refuses even the legitimate request'Check~CapCheckOutboundSubDispatch aid bid('system/validate/echo')('echo')('system/capability/token'EntMake(VMapEmpty VmPut('grants')(VArrEmpty)))(res)(1⊃rel)(2⊃rel)
∇

⍝ R2 + R5 + R6 + R11 + R13 — the SAME arc driven through the LIVE handler body, which is where
⍝ the param branches, the own-grant store read, the merged bundle and the status code live.
⍝
⍝ `fd = 0` means "no §6.11 reentry connection", so an ALLOWED dispatch stops at
⍝ 503 no_outbound_seam — which is exactly what makes 503 the ACCEPTANCE signal here and 403 the
⍝ refusal. Without that pair, a gate that refused everything would satisfy every row.
∇TestDispatchOutboundHandler;a;b;aid;bid;own;env;r;cred;csig
 StoreReset
 a←SelfId'aa' ⋄ b←SelfId'bb'
 aid←IdPeerId a ⋄ bid←IdPeerId b
 gLocal←aid ⋄ gIdent←a
 StorePutEntity IdPeerEntity a ⋄ StorePutEntity IdPeerEntity b
 cred←MintCred(b)(a)('system/validate/echo')('system/handler/system/validate/echo')('echo reentry-oos-probe')('')
 csig←b IdSign cred
 ⍝ R5: the handler's own grant, bound where §6.8 requires it and CapGrantPathFor computes it.
 own←MintToken(IdHash a)(OwnGrantsFor'system/validate/dispatch-outbound')(NullHash)
 (CapGrantPathFor aid'system/validate/dispatch-outbound')StoreBind 1⊃own
 ⍝ the PRESENTED arm, in scope → the gate ALLOWS and the absent seam answers 503.
 env←(DoExec aid bid('echo')(1)(cred)(csig)(IdPeerEntity b))EnvMake((IdPeerEntity a)(IdPeerEntity b))
 r←0 HndDispatchOutbound('dispatch')(env)(EntAbsent)('')('/',aid,'/system/validate/dispatch-outbound')
 'R6/R10 live ACCEPT: an in-scope presented dispatch passes the gate (503 = seam absent)'Check(503=1⊃r)∧'no_outbound_seam'≡(2⊃r)EntText'code'
 ⍝ THE DISCRIMINATING VECTOR: the SAME valid credential, an operation the HANDLER's own grant
 ⍝ does not cover. A peer whose credential path bypasses its own grant answers 503 here.
 env←(DoExec aid bid('reentry-oos-probe')(1)(cred)(csig)(IdPeerEntity b))EnvMake((IdPeerEntity a)(IdPeerEntity b))
 r←0 HndDispatchOutbound('dispatch')(env)(EntAbsent)('')('/',aid,'/system/validate/dispatch-outbound')
 'R10/R13 live BYPASS: the same credential out of the grant''s scope → 403 capability_denied'Check(403=1⊃r)∧'capability_denied'≡(2⊃r)EntText'code'
 ⍝ R2: a PARTIAL triple is malformed, not ambient.
 env←(DoExec aid bid('echo')(0)(cred)(csig)(IdPeerEntity b))EnvMake((IdPeerEntity a)(IdPeerEntity b))
 r←0 HndDispatchOutbound('dispatch')(env)(EntAbsent)('')('/',aid,'/system/validate/dispatch-outbound')
 'R2: a PARTIAL credential triple is 400 invalid_params, not 403 and not a success'Check(400=1⊃r)∧'invalid_params'≡(2⊃r)EntText'code'
 ⍝ R2: ZERO present is the AMBIENT arm — it reaches the gate and is refused on Dimension 4.
 env←(DoExec aid bid('echo')(2)(cred)(csig)(IdPeerEntity b))EnvMake((IdPeerEntity a)(IdPeerEntity b))
 r←0 HndDispatchOutbound('dispatch')(env)(EntAbsent)('')('/',aid,'/system/validate/dispatch-outbound')
 'R2/R10: the AMBIENT arm reaches the gate and is refused 403 (not 400)'Check(403=1⊃r)∧'capability_denied'≡(2⊃r)EntText'code'
 ⍝ R5: with the own grant UNBOUND the handler refuses, fail-closed, and does NOT fall back to
 ⍝ the presented credential — §6.8: *"a handler with no valid grant does not run"*.
 StoreUnbind CapGrantPathFor aid'system/validate/dispatch-outbound'
 env←(DoExec aid bid('echo')(1)(cred)(csig)(IdPeerEntity b))EnvMake((IdPeerEntity a)(IdPeerEntity b))
 r←0 HndDispatchOutbound('dispatch')(env)(EntAbsent)('')('/',aid,'/system/validate/dispatch-outbound')
 'R5: NO handler grant → 403 capability_denied, never a fallback to the credential'Check(403=1⊃r)∧'capability_denied'≡(2⊃r)EntText'code'
 ⍝ R11: the accessor the peer-relative fallback reads. The FULL path needs a live authenticated
 ⍝ connection and is NOT measured here — this pins the seam it depends on.
 gConnFd←,7 ⋄ gConnHello←,⊂bid
 'R11: ConnRemotePeer answers the connection''s authenticated remote'Check bid≡ConnRemotePeer 7
 'R11: ... and '''' for an unknown fd'Check 0=≢ConnRemotePeer 99
 gConnFd←⍬ ⋄ gConnHello←⍬
∇

⍝ a dispatch-outbound EXECUTE carrying the §7a.2a in-band triple.
⍝ ⍵=(local targetPeerId operation mode cred capsig granterEntity), `mode` being
⍝ 1 = the FULL triple · 0 = a PARTIAL triple (capability only) · 2 = NO triple (ambient).
⍝
⍝ The target is written in the SCHEMED ABSOLUTE spelling, which is what the validator sends
⍝ — so R3's normalization is on the live path here and not only in its unit test. The nested
⍝ entities are WIRE MAPS (EntToCbor), the shape §7a.2a ratified.
∇Z←DoExec a;local;tp;op;mode;cred;csig;ge;m;params
 local←1⊃a ⋄ tp←2⊃a ⋄ op←3⊃a ⋄ mode←4⊃a ⋄ cred←5⊃a ⋄ csig←6⊃a ⋄ ge←7⊃a
 m←VMapEmpty VmPut('target')(VText'entity://',tp,'/system/validate/echo')
 m←m VmPut('operation')(VText op)
 m←m VmPut('value')(VMapEmpty VmPut('value')(VText'pd2-probe'))
 →(mode=2)/mk
 m←m VmPut('reentry_capability')(EntToCbor cred)
 →(mode=0)/mk
 m←m VmPut('reentry_granters')(VArrEmpty VArrAdd EntToCbor ge)
 m←m VmPut('reentry_cap_signatures')(VArrEmpty VArrAdd EntToCbor csig)
 mk:params←'primitive/any'EntMake m
 Z←'system/protocol/execute'EntMake(VMapEmpty VmPut('params')(EntToCbor params))
∇

∇SelfMain;floor
 TestKeystore ⋄ TestStore ⋄ TestEntityRoundtrip ⋄ TestSignVerify ⋄ TestCapabilityChain ⋄ TestFraming
 TestSentinelScopeType ⋄ TestSentinelReachesAttenuation ⋄ TestScopeSubsetTyped
 TestEffectiveTargets ⋄ TestCheckPathPermission ⋄ TestOperationBeforeResource
 ⍝ 0.8.2.31 PD-2 — see the block header: deleting any of these does not turn a number red,
 ⍝ which is what the FLOOR below is for.
 TestPeerRelativeOf ⋄ TestGrantPathFor ⋄ TestReentryCarriers
 TestQuorumRootNeverRelaxes ⋄ TestTargetMintedRelaxation
 TestOwnGrants ⋄ TestOutboundGateDimensions ⋄ TestDispatchOutboundHandler
 ⎕←''
 ⍝ THE CHECK-COUNT FLOOR. A step whose failure is not read is a gate that cannot go red, and
 ⍝ the same is true of a SUITE: `make selftest` greps for `SELFTEST: PASS`, so a silently
 ⍝ DROPPED test function leaves the marker printed and stops measuring its rule. The floor is
 ⍝ the `swift` mechanism (SWIFT_TEST_FLOOR 69 → 76) in the one place this peer can assert it.
 ⍝ Raise it with the count when tests are added; it must never be lowered to make a run green.
 floor←101
 →((nPass+nFail)≥floor)/counted
 ⎕←'SELFTEST: FAIL — check count ',(⍕nPass+nFail),' is BELOW the floor ',⍕floor
 →0
 counted:→(nFail>0)/bad
 ⎕←'SELFTEST: PASS (',(⍕nPass),'/',(⍕nPass+nFail),')'
 →0
 bad:⎕←'SELFTEST: FAIL (',(⍕nPass),'/',(⍕nPass+nFail),')'
∇

SelfMain
)OFF
