"entity-core-protocol-smalltalk — §7a conformance handlers (behind --validate), compiled onto
EcPeer (EntityCore-Peer). Two handlers the Go validator drives black-box (GUIDE-CONFORMANCE §7a):

  system/validate/echo:echo                  — verbatim echo of the params entity (§7a.1).
  system/validate/dispatch-outbound:dispatch — originate exactly ONE outbound EXECUTE back to
    the validator''s echo over the SAME inbound connection (§6.11 reentry; §7a.2a), then wrap
    the downstream {status, result} in a primitive/any result entity.

Cap-passing (§7a.2a ratified shape (a)): the reentry authority entities travel IN-BAND, nested
as CBOR-encoded entity blobs under the params keys reentry_capability / reentry_granters /
reentry_cap_signatures — NOT via envelope `included`. We decode them, merge them into a BUNDLE
for chain verification, and re-emit them into the OUTBOUND EXECUTE''s included set (so the
validator-as-B finds its own cap chain there).

⛔ THE DISPATCH IS GATED (§1.4 PD-2, 0.8.2.17/.18/.19). This handler is the cohort''s only
locally-originated sub-dispatch, so it is where §1.4''s `check_permission before a
locally-originated sub-dispatch leaves the peer` is either implemented or silently absent. The
gate is one gate and one exemption: the EXECUTING HANDLER''S OWN GRANT decides all four
dimensions (§6.8), and a valid credential minted BY THE TARGET relaxes Dimension 4 — and only
Dimension 4 — to the peers that credential covers. The defect the gate closes is WIRE-INVISIBLE
(both readings produce a well-formed response), so no census reports its absence and
tests/pd2.st is the only thing that measures it.

These handlers are registered only under --validate (EcPeer bootstrap), off in production.

LIVE-IMAGE NOTE: EcEntity / EcWire / EcEnvelope / EcVal / EcCapAuthz resolve at send-time."

| ecPeer |
ecPeer := Smalltalk at: #EcPeer.

"blobToEntity: — a value that is either a nested entity wire-map or a bytes-CBOR blob of one,
 as an EcEntity (re-validating the hash), or nil."
ecPeer compile: 'blobToEntity: aValue
	(aValue isNil or: [ aValue isAbsent ]) ifTrue: [ ^ nil ].
	^ [ EcEntity fromWireValue: aValue ] on: EntityCoreError do: [ :e | nil ]'.

"entityListField:key:singular: — GUIDE-CONFORMANCE §7a.1 (0.8.2.19): the reentry carriers are
 PLURAL, arrays of nested entities, the single-granter case being an array of ONE. They were
 singular here, which made §1.4''s multi-signature-root rule ungateable: driving that input needs
 TWO granter identities and TWO signatures, and a single-credential carrier cannot express it —
 `a K-of-N root is a group''s authority: its co-signers authorized it too`.

 AN ARRAY WHOSE MEMBERS DO NOT ALL DECODE IS REPORTED AS ABSENT, NEVER AS A SILENTLY SHORTER
 LIST. A short list is a DIFFERENT credential from the one the caller presented — it can only
 ever be weaker, so it fails closed and reads as an authority refusal for a reason that is not
 in the request. The discriminating input is ONE GOOD MEMBER PLUS ONE BAD ONE: a single
 malformed member cannot tell the two readings apart, because both answer the empty list.

 ⛔ THE SINGULAR SPELLING STAYS ACCEPTED AND ITS EXIT CONDITION IS NAMED. The PINNED oracle
 sends the SINGULAR names, so a plural-only peer reads the triple as absent there, takes the
 ambient arm and refuses — measured on the `go` vanguard as 2 of 778 severities moving
 PASS -> FAIL. Remove the fallback when tools/oracle-pin.env''s `ref` names an oracle whose
 dispatch-outbound probe sends the plural carriers, and not before."
ecPeer compile: 'entityListField: aParams key: aPluralKey singular: aSingularKey
	| v out ent |
	out := OrderedCollection new.
	v := aParams field: aPluralKey.
	(v isKindOf: EcArray) ifTrue: [
		v items do: [ :item |
			ent := self blobToEntity: item.
			ent isNil ifTrue: [ ^ OrderedCollection new ].
			out add: ent ].
		^ out ].
	"Present but NOT an array is malformed, and malformed reads as absent for the same reason a
	 half-decoded array does. Only a genuinely absent plural key falls through to the singular."
	v isAbsent ifFalse: [ ^ out ].
	ent := self blobToEntity: (aParams field: aSingularKey).
	ent isNil ifTrue: [ ^ out ].
	out add: ent.
	^ out'.

"── §6.8 the executing handler''s OWN GRANT ──
 ownGrantsFor: — the per-handler grant TABLE (§6.8 [MUST], 0.8.2.24: `Row 1''s ceiling is the
 executing handler''s OWN GRANT, and it is never absent`; a missing or invalid one is
 permission_denied and `a handler with no valid grant does not run`).

 EMPTY for every handler that never dispatches onward; NARROW AND SPECIFIC for
 system/validate/dispatch-outbound (GUIDE-CONFORMANCE §7a.1''s scaffold contract). The narrowness
 is a MEASUREMENT property, not a security one:

   With a WIDE grant, consulting it and skipping it give the same answer on every input, so
   §1.4''s confused-deputy discriminator cannot fire and A BYPASS READS AS CONFORMANT.

 ⚠ AN EMPTY GRANT AND A WIDE GRANT FAIL IN OPPOSITE DIRECTIONS AND BOTH LOOK FINE. Empty -> the
 gate refuses the legitimate reentry probe and the smoke goes red at once (loud, easy). Wide ->
 the gate accepts everything, the smoke goes green, and the BYPASS case cannot fire. The second
 is the one that ships, which is why this is a TABLE keyed by pattern rather than a default
 widened at the one call site that complained.

 `peers` is deliberately ABSENT so §5.2''s Dimension 4 defaults to {include: [local]} and IS
 STILL CHECKED — that default is what makes the ambient arm refuse a foreign target, and it is
 what a target-minted credential relaxes."
ecPeer compile: 'ownGrantsFor: aPattern
	aPattern = ''system/validate/dispatch-outbound'' ifFalse: [ ^ EcVal array: #() ].
	^ EcVal array: { EcVal map: {
		''handlers'' -> (EcVal map: { ''include'' -> (EcVal array: { EcVal text: ''system/validate/echo'' }) }).
		''operations'' -> (EcVal map: { ''include'' -> (EcVal array: { EcVal text: ''echo'' }) }).
		''resources'' -> (EcVal map: { ''include'' -> (EcVal array: {
			EcVal text: ''system/handler/system/validate/echo'' }) }) } }'.

"bindOwnGrantFor: — mint + bind the handler''s own grant at the §6.8 path. Self-issued
 (grantee = granter = us), which is what a handler grant IS: the peer bounding its own handler.

 SCOPED TO THE --validate HANDLERS ON THIS PEER, DELIBERATELY, AND IT IS A DEVIATION WORTH
 STATING. The cohort binds a grant (empty, for most) at every bootstrap handler; here only the
 two §7a handlers get one, because they are the only handlers this peer dispatches onward from
 and every additional bound path is a wire-observable change to a peer whose census is currently
 blocked on its toolchain image. The §6.8 obligation for the production handlers is therefore
 still OWED, not met — and it is inert today only because nothing reads those grants. Widen this
 to the bootstrap table in the same change that re-measures the peer."
ecPeer compile: 'bindOwnGrantFor: aPattern
	| token |
	token := self mintGrantToken: identity idHash grants: (self ownGrantsFor: aPattern).
	store bind: (EcCapAuthz grantPathFor: aPattern local: identity peerId) to: token.
	^ token'.

"── system/validate/echo:echo — verbatim (§7a.1). Returning the params ENTITY itself satisfies
    the oracle''s result.data == params.data assertion with no re-encode round-trip. ──"
ecPeer compile: 'handleValidateEcho: ctx
	| params |
	ctx operation = ''echo'' ifFalse: [ ^ EcHandlerResult error: 501 code: ''unsupported_operation'' message: nil ].
	params := ctx params.
	params isNil ifTrue: [ ^ EcHandlerResult error: 400 code: ''invalid_params'' message: nil ].
	^ EcHandlerResult ok: params'.

"── system/validate/dispatch-outbound:dispatch (§7a.2a reentry) ──
    params (primitive/any) data: {target, operation, value, reentry_capability, reentry_granters,
    reentry_cap_signatures}. value is the {value:X} map for the downstream echo''s params data.

    THE CREDENTIAL TRIPLE IS ALL-OR-NONE (§7a.1): 3 present selects the PRESENTED arm, 0 the
    AMBIENT arm, and 1 or 2 is 400 invalid_params — a partial credential is MALFORMED, not
    ambient, and reading it as ambient would silently downgrade a caller''s intent. An EMPTY
    ARRAY COUNTS AS ABSENT. A missing `value` is its own separate 400, and an absent `target`
    keeps the 400 invalid_params this peer already answered (no code is assigned to it). ──"
ecPeer compile: 'handleValidateDispatchOutbound: ctx
	| params target op valueV capEnt granters capSigs nPresent hasCred local pattern ownGrant
	  bundle relTarget resTarget uriPeer targetPeer revoked pair relaxed relaxScope outEnv reply |
	ctx operation = ''dispatch'' ifFalse: [ ^ EcHandlerResult error: 501 code: ''unsupported_operation'' message: nil ].
	params := ctx params.
	params isNil ifTrue: [ ^ EcHandlerResult error: 400 code: ''invalid_params'' message: nil ].
	local := identity peerId.
	target := params textAt: ''target''.
	op := params textAt: ''operation''.
	valueV := params field: ''value''.
	capEnt := self blobToEntity: (params field: ''reentry_capability'').
	granters := self entityListField: params key: ''reentry_granters'' singular: ''reentry_granter''.
	capSigs := self entityListField: params key: ''reentry_cap_signatures'' singular: ''reentry_cap_signature''.
	(target isNil or: [ op isNil or: [ valueV isAbsent ] ]) ifTrue: [
		^ EcHandlerResult error: 400 code: ''invalid_params'' message: nil ].
	nPresent := (capEnt isNil ifTrue: [ 0 ] ifFalse: [ 1 ])
		+ (granters isEmpty ifTrue: [ 0 ] ifFalse: [ 1 ])
		+ (capSigs isEmpty ifTrue: [ 0 ] ifFalse: [ 1 ]).
	(nPresent = 0 or: [ nPresent = 3 ]) ifFalse: [
		^ EcHandlerResult error: 400 code: ''invalid_params''
			message: ''dispatch-outbound reentry authority is all-or-none'' ].
	hasCred := nPresent = 3.
	hasCred ifFalse: [ capEnt := nil. granters := OrderedCollection new. capSigs := OrderedCollection new ].
	"§6.8: the executing handler''s OWN grant, read from the store by the RESOLVED pattern the
	 §6.6 walk already answered. ABSENT -> refuse, and never fall back to the caller''s
	 capability: `a handler with no valid grant does not run`."
	pattern := ctx handlerPattern ifNil: [ ''system/validate/dispatch-outbound'' ].
	ownGrant := store getAt: (EcCapAuthz grantPathFor: pattern local: local).
	ownGrant isNil ifTrue: [
		^ EcHandlerResult error: 403 code: ''capability_denied''
			message: ''no handler grant for '', pattern ].
	"§7a.2a: the credential, its granters and its signatures arrive NESTED IN PARAMS, not in
	 envelope.included — so a verifier handed the inbound envelope alone cannot resolve a single
	 chain link and EVERY credential reads as invalid. The merged bundle is keyed BY CONTENT HASH,
	 which EcEnvelope>>include: guarantees by construction (it keys and dedups on contentHash).
	 ⚠ NEITHER A GREP NOR THE WIRE CAN CHECK THIS: the validator also carries the credential in
	 the parent envelope, so a peer that builds the bundle with the wrong keys still passes the
	 wire probe — it is working off a copy nobody put there. tests/pd2.st asserts the credential
	 resolves OUT OF THE BUNDLE, plus the negative (drop the cap signature -> unverifiable)."
	bundle := EcEnvelope root: ctx envelope root.
	ctx envelope included do: [ :e | bundle include: e ].
	"C20: THIS PEER''S OWN IDENTITY IS A BUNDLE MEMBER. A credential minted FOR us names US as
	 grantee, and §5.5''s per-link grantee check resolves it out of this bundle; a caller need not
	 carry our identity in its envelope, and if it does not every legitimate reentry fails closed
	 with a symptom indistinguishable from an authority refusal. Added to the BUNDLE, never the
	 store — the store route would also let a cap rooted at us verify with its granter absent."
	bundle include: identity peerEntity.
	hasCred ifTrue: [
		bundle include: capEnt.
		granters do: [ :e | bundle include: e ].
		capSigs do: [ :e | bundle include: e ] ].
	"§1.4 [MUST]: Dimension 1''s handler pattern is the PEER-RELATIVE path component of the target
	 uri, and the resource target is system/handler/{that}. The OUTGOING uri stays the RAW target:
	 the receiver canonicalizes it in its own frame."
	relTarget := EcCapAuthz peerRelativeOf: target.
	resTarget := ''system/handler/'', relTarget.
	"§1.4: target_peer = extract_peer(uri, local_peer_id). WHERE THAT ANSWERS THE LOCAL PEER the
	 uri arrived peer-relative, there is no peer in it, and the §6.11 seam''s actual destination is
	 the connection''s remote — so that is the fallback, and it is REQUIRED rather than defensive:
	 without it Dimension 4 is tested against the local peer and passes VACUOUSLY on the default
	 {include: [local]}, so the exemption is never exercised and a bypass reads as a compose."
	uriPeer := EcCapAuthz peerOfUri: target local: local.
	targetPeer := uriPeer.
	(uriPeer = local and: [ ctx connection notNil and: [ ctx connection helloPeerId notNil ] ])
		ifTrue: [ targetPeer := ctx connection helloPeerId ].
	relaxed := false. relaxScope := nil.
	hasCred ifTrue: [
		revoked := EcCapAuthz capRevoked: capEnt local: local store: store in: bundle.
		pair := EcCapAuthz targetMintedRelaxation: capEnt local: local target: targetPeer
			revoked: revoked in: bundle.
		relaxed := pair first.
		relaxScope := pair second ].
	"§7a.1a: the refusal belongs to the AUTHORIZATION domain. A transport- or gateway-class code
	 (503 / no_outbound_seam) would launder an authorization verdict into a route fault, and the
	 ambient and presented branches would then disagree about what the same gate decided. The 503
	 below stays for a genuinely absent seam."
	(EcCapAuthz checkOutboundSubDispatch: ownGrant local: local target: targetPeer
		handler: relTarget operation: op resource: resTarget relaxed: relaxed scope: relaxScope)
		ifFalse: [ ^ EcHandlerResult error: 403 code: ''capability_denied''
			message: ''outbound sub-dispatch not authorized by the handler grant'' ].
	outEnv := self buildOutboundExec: target operation: op value: valueV
		cap: capEnt granters: granters capSigs: capSigs
		resource: (EcWire resourceTarget: resTarget) on: ctx connection.
	reply := self dispatchOutbound: outEnv root envelope: outEnv on: ctx connection.
	reply isNil ifTrue: [ ^ EcHandlerResult error: 503 code: ''no_outbound_seam'' message: nil ].
	^ self wrapReply: reply'.

"buildOutboundExec:... — build+sign the outbound EXECUTE (fresh request_id, author=us, params=
 primitive/any(value), the §4.4 resource naming the downstream handler) and an envelope carrying
 the reentry cap chain + our exec signature in `included`.

 THE AUTHORITY IS NULLABLE AND THE AMBIENT ARM CARRIES NO `capability` FIELD AT ALL. An empty
 hash will NOT do: §5.2 reads a present field resolving to nothing as an UNRESOLVABLE capability
 (401 unresolvable_grantee), which is a different verdict from the absent-capability path. Every
 granter and every signature goes into `included` because §5.5''s chain walk resolves them BY
 HASH out of that map — a granter left out is a link the verifier cannot reach."
ecPeer compile: 'buildOutboundExec: aTarget operation: anOp value: aValue cap: aCapEnt granters: aGranters capSigs: aCapSigs resource: aResource on: aConn
	| paramsEnt rid exec sigEnt env |
	paramsEnt := EcEntity type: ''primitive/any'' data: aValue.
	rid := ''o'', aConn nextOut printString.
	exec := EcWire execRequestId: rid uri: aTarget operation: anOp
		params: paramsEnt author: identity idHash
		capability: (aCapEnt ifNotNil: [ :c | c contentHash ]) resource: aResource.
	sigEnt := identity signatureEntityFor: exec contentHash.
	env := EcEnvelope root: exec.
	aCapEnt ifNotNil: [ :c |
		env include: c.
		aGranters do: [ :e | env include: e ].
		aCapSigs do: [ :e | env include: e ] ].
	env include: identity peerEntity; include: sigEnt.
	^ env'.

"wrapReply: — wrap the downstream {status, result} into a primitive/any result entity (§7a.1)."
ecPeer compile: 'wrapReply: aReplyRoot
	| dstatus drV wrapped |
	dstatus := (aReplyRoot uintAt: ''status'') ifNil: [ 0 ].
	drV := aReplyRoot field: ''result''.
	wrapped := EcEntity type: ''primitive/any'' data: (EcVal map: {
		''status'' -> (EcVal uint: dstatus).
		''result'' -> (drV isAbsent ifTrue: [ EcVal emptyMap ] ifFalse: [ drV ]) }).
	^ EcHandlerResult ok: wrapped'.

'EntityCore-Peer:EcPeer validate handlers installed'
