// pd2.test.mjs — the LOCAL §1.4 PD-2 gate test for the turbowarp peer (sweep rule R16).
//
// ====================================================================================
// WHY THIS FILE EXISTS, ON *THIS* PEER
// ====================================================================================
// turbowarp does not carry its own codec, chain verifier or dispatch engine: it loads
// the TypeScript peer's compiled surface through `extension/ec-core-browser.js` (the
// same edge `run-s2.sh` and `run-s3.sh` already verify for the codec and the peer
// machinery). So every behavioural rule of the `0.8.2.25 -> 0.8.2.31` sweep — the
// plural reentry carriers, the all-or-none triple, `peerRelativeOf`, `grantPathFor`,
// the root-parameterized chain walk, the quorum refusal, the relaxation, the
// four-dimension gate, the narrow scaffold grant, the 403 — arrives here BY
// CONSTRUCTION rather than by a local transcription.
//
// THAT IS EXACTLY WHY IT NEEDS A TEST, AND WHY THE TEST IS NOT OPTIONAL. "It inherits"
// is the shape of claim this repo keeps finding to be stale, and an inheritance nobody
// exercises is indistinguishable from an inheritance that has been quietly severed.
// The §1.4 gate is the worst possible thing to hold on trust, because §6.8 says the
// defect it closes is WIRE-INVISIBLE: "both readings produce a well-formed response and
// differ only in which authority was consulted". The oracle's `dispatch_outbound_*`
// checks going green is not evidence for it, `tools/arc-probe` files the PD-2 arm under
// `notDriven`, and nothing in the pinned 778-check set drives the discriminating input.
// So a census cannot substitute for this file, and a source grep cannot either.
//
// WHAT IS DELIBERATELY *NOT* DONE HERE: a second copy of the gate authored on the
// Scratch canvas. R5 warns that re-resolving the grant "invites the two to drift" and
// R7 says "parameterize; do not fork" — a canvas re-implementation of the gate is a
// fork of the gate, on the one axis this peer does not gate. The gate is measured where
// it runs. See `BLOCK-DESIGN.md`'s "Honest boundary" for the standing finding about
// `dispatch-outbound` being the one resolvable handler still behind `run handler body`.
//
// EVERY ASSERTION BELOW IS DRIVEN, NOT GREPPED. Run:
//     node src/test/pd2.test.mjs        (needs ../../typescript/dist — see run-s3.sh)
// Exit status is 0 only when every case passes, and the final line reports the pass
// count so a DELETED case is caught by the floor in `run-s3.sh` as well as a BROKEN one
// (sweep-recipe correction C10: a tested exit code catches a test that breaks and cannot
// catch a test that is deleted; both mechanisms are required, not either).

import {
  Permissions,
  ChainVerifier,
  Paths,
  CapabilityToken,
  GrantEntry,
  Scope,
} from "../../../typescript/dist/src/capability/index.js";
import { PeerIdentity, signEntity } from "../../../typescript/dist/src/identity/index.js";
import {
  Entity,
  Ecf,
  TypeNames,
  Envelope,
  Execute,
  ExecuteResponse,
  ResourceTarget,
} from "../../../typescript/dist/src/model/index.js";
import { ecfPreEncoded } from "../../../typescript/dist/src/codec/ecf-value.js";
import {
  HandlerContext,
  ConnectionState,
  ValidateDispatchOutboundHandler,
} from "../../../typescript/dist/src/handlers/index.js";
import { createKernel, newSession } from "../extension/ec-core-browser.js";

// ====================================================================================
// a dependency-free runner
// ====================================================================================
let passed = 0;
const failures = [];

function record(name, ok, detail) {
  if (ok) {
    passed++;
    console.log("  ok   " + name);
  } else {
    failures.push(name + (detail ? " — " + detail : ""));
    console.log("  FAIL " + name + (detail ? " — " + detail : ""));
  }
}
function check(name, fn) {
  try {
    const r = fn();
    record(name, r === true, typeof r === "string" ? r : "");
  } catch (e) {
    record(name, false, "threw: " + (e && e.stack ? e.stack.split("\n")[0] : String(e)));
  }
}
async function checkAsync(name, fn) {
  try {
    const r = await fn();
    record(name, r === true, typeof r === "string" ? r : "");
  } catch (e) {
    record(name, false, "threw: " + (e && e.stack ? e.stack.split("\n")[0] : String(e)));
  }
}
const eq = (a, b, what) => (a === b ? true : `${what}: expected ${JSON.stringify(b)}, got ${JSON.stringify(a)}`);
const eqList = (a, b, what) =>
  JSON.stringify([...(a ?? [])]) === JSON.stringify(b)
    ? true
    : `${what}: expected ${JSON.stringify(b)}, got ${JSON.stringify(a)}`;
const section = (s) => console.log("\n" + s);

// ====================================================================================
// fixtures
// ====================================================================================
// The LOCAL seed is `ec-core-browser.js`'s DEFAULT_SEED. Asserted below rather than
// assumed: if the peer's default identity ever moves, this test says so instead of
// silently measuring a different peer.
const LOCAL_SEED = new Uint8Array(32).fill(0x11);
const TARGET_SEED = new Uint8Array(32).fill(0x22);
const OTHER_SEED = new Uint8Array(32).fill(0x33);

const local = PeerIdentity.fromSeed(LOCAL_SEED);
const target = PeerIdentity.fromSeed(TARGET_SEED);
const other = PeerIdentity.fromSeed(OTHER_SEED);
const NOW = BigInt(Date.now());

const DO_PATTERN = "system/validate/dispatch-outbound";
const P_ECHO = "system/validate/echo";
const P_OTHER = "system/validate/other";
const R = (p) => "system/handler/" + p;
const rt = (p) => new ResourceTarget([R(p)], null);
const anyEntity = () => Entity.create(TypeNames.PrimitiveAny, Ecf.emptyMap());

/** A grant entry with every dimension named literally — no `*`, so nothing hides behind a wildcard. */
const grantEntry = (handlers, resources, operations, peers = null) =>
  new GrantEntry(new Scope(handlers, null), new Scope(resources, null), new Scope(operations, null), peers, null, null);

/** The grant list a reentry credential carries. `peers === null` is §1.4's ordinary reentry shape. */
const credGrants = (peers = null) => [grantEntry([P_ECHO], [R(P_ECHO)], ["echo"], peers)];

/** A one-entry handler grant token with each dimension named literally. */
const handlerGrantOf = (handlers, resources, operations, peers = null) =>
  CapabilityToken.createRoot(local, local.identityHash, [grantEntry(handlers, resources, operations, peers)], NOW, null)
    .token;

/** A handler grant with NO entries — §6.8's "covers nothing", not "covers everything". */
const emptyGrant = () => CapabilityToken.createRoot(local, local.identityHash, [], NOW, null).token;

/** A single-signature root credential minted BY `granter` FOR `granteeHash`. */
const mintRoot = (granter, granteeHash, peers = null) =>
  CapabilityToken.createRoot(granter, granteeHash, credGrants(peers), NOW, null);

/**
 * A K-of-N multi-granter (§3.6 M3) root, co-signed by `signerIdentities`.
 *
 * The fixture MUST carry BOTH the local peer and the target among the signers
 * (sweep-recipe correction C3): §5.5's M6 requires the local peer in the signer set, so
 * a quorum co-signed by the target but NOT including us is refused by M6 anyway and
 * proves nothing about §1.4's frame rule. And the signers must genuinely SIGN — "listed
 * but not signed" is refused by the k-of-n count and is likewise not the discriminating
 * input. N=3 with K=2, so the target really is one of several: a root the target signed
 * alongside others still is not the target's SOLE authority.
 */
function mintQuorumRoot(signerIdentities, threshold, granteeHash) {
  const entity = Entity.create(
    TypeNames.CapabilityToken,
    Ecf.map(
      ["grants", Ecf.array(credGrants(null).map((g) => g.toEcf()))],
      [
        "granter",
        Ecf.map(
          ["signers", Ecf.array(signerIdentities.map((s) => Ecf.bytes(s.identityHash)))],
          ["threshold", Ecf.uint(BigInt(threshold))],
        ),
      ],
      ["grantee", Ecf.bytes(granteeHash)],
      ["created_at", Ecf.uint(NOW)],
      ["expires_at", null],
    ),
  );
  return { token: new CapabilityToken(entity), entity };
}

/** Embed an entity as a nested ECF value, the way §7a.2a's in-band shape carries the triple. */
const nested = (entity) => ecfPreEncoded(entity.wireBytes);
/** The reentry triple in its PLURAL spelling (§7a.1, 0.8.2.19). */
const pluralTriple = (cred, granters, sigs) => [
  ["reentry_capability", nested(cred)],
  ["reentry_granters", Ecf.array(granters.map(nested))],
  ["reentry_cap_signatures", Ecf.array(sigs.map(nested))],
];
/** The SINGULAR spelling — transitional, and still what the pinned oracle sends. */
const singularTriple = (cred, granter, sig) => [
  ["reentry_capability", nested(cred)],
  ["reentry_granter", nested(granter)],
  ["reentry_cap_signature", nested(sig)],
];

/** A recording stand-in for the §6.13(b) outbound seam. */
function outboundStub() {
  const calls = [];
  return {
    calls,
    async execute(tgt, operation, params, resource, authority, timeoutMs) {
      calls.push({ tgt, operation, params, resource, authority, timeoutMs });
      return { statusCode: 200, result: anyEntity() };
    },
  };
}

const handler = new ValidateDispatchOutboundHandler();
const statusOf = (r) => r.status;
const codeOf = (r) => Ecf.optText(r.result.data, "code");

const kernel = createKernel({ validate: true });
const ownGrantKey = "/" + local.peerId + "/system/capability/grants/" + DO_PATTERN;

/**
 * Build a `dispatch-outbound` HandlerContext.
 *
 * `included` deliberately carries ONLY the local peer entity. The TARGET's peer entity
 * travels in `reentry_granters`, i.e. NESTED IN PARAMS — which is the whole point of R6:
 * §7a.2a's ratified in-band shape puts the credential, its granters and its signatures
 * in `params`, not in `envelope.included`, so a verifier handed the bare envelope cannot
 * resolve the chain root, and every credential then reads as invalid.
 *
 * ⭐ THIS IS STRICTLY STRONGER THAN THE WIRE PROBE. The recipe warns that a peer which
 * builds the merged bundle with the WRONG KEYS still passes on the wire, because the
 * validator ALSO carries the credential in the parent envelope and the gate is then
 * working off a copy nobody put there — exactly how the python vanguard passed with a
 * mis-keyed bundle. Here the parent envelope does NOT carry it, so a mis-keyed merge
 * cannot resolve the root and every acceptance case below goes red.
 */
function makeCtx({
  k = kernel,
  uri = null,
  target: tgt = "entity://" + target.peerId + "/" + P_ECHO,
  innerOperation = "echo",
  triple = null,
  remotePeerId = target.peerId,
  handlerGrant = undefined,
  outbound = undefined,
} = {}) {
  const seam = outbound === undefined ? outboundStub() : outbound;
  const fields = [
    ["target", Ecf.text(tgt)],
    ["operation", Ecf.text(innerOperation)],
    ["value", Ecf.map(["v", Ecf.text("hello")])],
  ];
  if (triple !== null) fields.push(...triple);
  const execute = Execute.build({
    requestId: "pd2-" + Math.random().toString(16).slice(2),
    // The INBOUND uri is this peer's OWN dispatch-outbound path, so `extract_peer`
    // answers the LOCAL peer and R11's connection-remote fallback is the PRIMARY
    // derivation on this seam rather than a defensive corner.
    uri: uri ?? "/" + local.peerId + "/" + DO_PATTERN,
    operation: "dispatch",
    params: Entity.create(TypeNames.PrimitiveAny, Ecf.map(...fields)),
  });
  const connection = new ConnectionState();
  connection.remotePeerId = remotePeerId;
  return {
    outbound: seam,
    ctx: new HandlerContext({
      peer: k.services,
      execute,
      envelope: new Envelope(execute.entity, [local.peerEntity]),
      pattern: DO_PATTERN,
      suffix: "",
      callerCapability: null,
      handlerGrant: handlerGrant === undefined ? k.registry.resolveGrant(DO_PATTERN) : handlerGrant,
      author: null,
      connection,
      outbound: seam,
    }),
  };
}

// ====================================================================================
// R0 — the premises this whole file rests on
// ====================================================================================
section("premises (controls — every case below is read against these)");
check("the peer's default identity is the one this test mints against", () =>
  eq(kernel.identity.peerId, local.peerId, "kernel peer_id"));
check("the three fixture identities are distinct", () =>
  local.peerId !== target.peerId && target.peerId !== other.peerId && local.peerId !== other.peerId);
check("`system` is NOT a peer-id (the premise R3's discriminating input depends on)", () =>
  eq(Paths.isPeerId("system"), false, "isPeerId('system')"));
check("a real peer-id IS a peer-id (so the strip has something to strip)", () =>
  eq(Paths.isPeerId(target.peerId), true, "isPeerId(<peer_id>)"));

// ====================================================================================
// R3 — peer-relative normalization, and ONLY a leading peer-id is stripped
// ====================================================================================
section("R3 — peerRelativeOf: the conditional strip");
// ⛔ sweep-recipe correction C1. The recipe's own suggested test,
// `f("system/protocol/connect") == "system/protocol/connect"`, is INERT: that input
// returns at the `startsWith("/")` guard one line earlier and never reaches the
// conditional strip, so it stays green even with the strip made unconditional. THE
// DISCRIMINATING INPUT IS AN ABSOLUTE PATH WHOSE FIRST SEGMENT IS NOT A PEER-ID —
// it reaches the segment test, and it is the only input an unconditional strip breaks.
check("ABSOLUTE non-peer-id first segment is NOT stripped  [C1: the discriminating input]", () =>
  eq(Permissions.peerRelativeOf("/system/protocol/connect"), "system/protocol/connect", "peerRelativeOf"));
check("ABSOLUTE peer-id first segment IS stripped", () =>
  eq(Permissions.peerRelativeOf("/" + target.peerId + "/system/tree"), "system/tree", "peerRelativeOf"));
check("SCHEMED form loses the scheme and the peer", () =>
  eq(Permissions.peerRelativeOf("entity://" + target.peerId + "/system/tree"), "system/tree", "peerRelativeOf"));
// Kept, and LABELLED, so nobody re-adds it believing it discriminates.
check("already peer-relative is unchanged  [C1: inert — early-returns, proves nothing]", () =>
  eq(Permissions.peerRelativeOf("system/protocol/connect"), "system/protocol/connect", "peerRelativeOf"));

// ====================================================================================
// R4 — the handler's own grant path, tolerant of either pattern spelling
// ====================================================================================
section("R4 — grantPathFor: both spellings, one key, no doubled peer segment");
check("peer-relative pattern -> the grant key", () =>
  eq(Permissions.grantPathFor(local.peerId, DO_PATTERN), ownGrantKey, "grantPathFor(relative)"));
check("ABSOLUTE pattern (what §6.6's tree walk answers) does NOT double the peer segment", () =>
  eq(Permissions.grantPathFor(local.peerId, "/" + local.peerId + "/" + DO_PATTERN), ownGrantKey, "grantPathFor(absolute)"));
// The live control: a key merely "equal to itself" proves nothing. This one has to
// actually resolve in the peer's store, which is what makes the doubled-segment failure
// mode — a miss that fails closed and reads at the wire as a genuine authority refusal —
// observable here rather than only in production.
check("that key RESOLVES in the running peer's store", () =>
  kernel.services.tree.get(Permissions.grantPathFor(local.peerId, "/" + local.peerId + "/" + DO_PATTERN)) !== undefined);

// ====================================================================================
// R14 — the scaffold grant is NARROW (asserted BY VALUE)
// ====================================================================================
section("R14 — the dispatch-outbound scaffold grant is narrow");
const ownGrantEntity = kernel.services.tree.get(ownGrantKey);
check("a grant is bound at all (§6.8: it is never absent)", () => ownGrantEntity !== undefined);
const ownGrant = ownGrantEntity === undefined ? null : new CapabilityToken(ownGrantEntity);
check("exactly one grant entry", () => eq(ownGrant?.grants.length, 1, "grants.length"));
// ⛔ sweep-recipe correction C11. The recipe invites `operations.length == 1`, which
// PASSES `{include:["*"]}` — the wide grant that stops the BYPASS row firing and makes a
// bypass read as conformant. Assert the VALUE.
check('operations include is EXACTLY ["echo"]  [C11: by value, not by length]', () =>
  eqList(ownGrant?.grants[0]?.operations.include, ["echo"], "operations.include"));
check('handlers include is EXACTLY ["system/validate/echo"]', () =>
  eqList(ownGrant?.grants[0]?.handlers.include, [P_ECHO], "handlers.include"));
check('resources include is EXACTLY ["system/handler/system/validate/echo"]', () =>
  eqList(ownGrant?.grants[0]?.resources.include, [R(P_ECHO)], "resources.include"));
// Absent, NOT `{include:["*"]}` — §1.4 requires Dimension 4 to default to
// `{include:[local]}` and to be STILL CHECKED, which is what makes the ambient arm refuse.
check("peers scope is ABSENT (so Dimension 4 defaults to {include:[local]} and is checked)", () =>
  eq(ownGrant?.grants[0]?.peers, null, "grants[0].peers"));
check("an ordinary handler's grant is still EMPTY (narrowness is per-handler, not global)", () => {
  const echoGrant = kernel.services.tree.get("/" + local.peerId + "/system/capability/grants/" + P_ECHO);
  if (echoGrant === undefined) return "no grant bound for " + P_ECHO;
  return eq(new CapabilityToken(echoGrant).grants.length, 0, "echo grant entries");
});

// ====================================================================================
// R7 + R8 — the root-parameterized chain walk, and the quorum that never relaxes D4
// ====================================================================================
section("R7/R8 — root frame, and a K-of-N root in a foreign frame");
const quorum = mintQuorumRoot([local, target, other], 2, local.identityHash);
const quorumBundle = new Envelope(anyEntity(), [
  quorum.entity,
  local.peerEntity,
  target.peerEntity,
  other.peerEntity,
  signEntity(quorum.entity, local),
  signEntity(quorum.entity, target),
]);
// (a) THE ANTECEDENT. Without it, "correctly refuses a quorum in a foreign frame" is
// indistinguishable from "refuses everything" — §1.4's own warning about an arm that
// looks implemented and denies everything. It is also this file's stand-in for
// sweep-recipe correction C3's "plant the guard away": the guard under test is
// `rootPeerId !== localPeerId || !verifyMultiSigRoot(...)`, and planting the FRAME TEST
// away leaves `!verifyMultiSigRoot(...)` — which is precisely case (a). So (a) GREEN and
// (b) RED together prove the frame test is the only thing refusing (b), i.e. that it is
// load-bearing and not subsumed by the quorum validation it guards.
check("(a) antecedent — the SAME quorum DOES verify in the LOCAL frame", () =>
  eq(ChainVerifier.verifyCapabilityChain(quorum.token, quorumBundle, local.peerId, NOW), true, "local-frame quorum"));
check("(b) the SAME quorum is REFUSED in the TARGET's frame  [R8: a K-of-N root never relaxes D4]", () =>
  eq(
    ChainVerifier.verifyCapabilityChain(quorum.token, quorumBundle, local.peerId, NOW, target.peerId),
    false,
    "target-frame quorum",
  ));
// (c) the ACCEPTANCE arm. A refusal test alone passes a stub that denies everything.
const tgtCred = mintRoot(target, local.identityHash);
const tgtBundle = new Envelope(anyEntity(), [
  tgtCred.token.entity,
  target.peerEntity,
  local.peerEntity,
  tgtCred.signature,
]);
check("(c) a SINGLE-SIGNATURE root minted by the target IS accepted in the target's frame", () =>
  eq(
    ChainVerifier.verifyCapabilityChain(tgtCred.token, tgtBundle, local.peerId, NOW, target.peerId),
    true,
    "target-frame single-sig",
  ));
// (d) the parameter is actually READ. A verifier ignoring `rootPeerId` would pass (c) by
// accident on a peer whose root-trust check had been removed altogether.
check("(d) that same target-minted root is REFUSED in the LOCAL frame (root trust intact)", () =>
  eq(ChainVerifier.verifyCapabilityChain(tgtCred.token, tgtBundle, local.peerId, NOW), false, "local-frame single-sig"));
check('(e) the DEFAULT argument still means "rooted at local" (no existing call site had to change)', () => {
  const selfCred = mintRoot(local, local.identityHash);
  const b = new Envelope(anyEntity(), [selfCred.token.entity, local.peerEntity, selfCred.signature]);
  return eq(ChainVerifier.verifyCapabilityChain(selfCred.token, b, local.peerId, NOW), true, "default root frame");
});
// (f) A THIRD-PARTY MINT. Every fixture above is target-, self- or quorum-minted, so a
// foreign-frame root check that merely refuses a LOCAL granter (rather than requiring the
// TARGET) left all 58 cases green — the self-minted C4 row below catches "accept any
// foreign root" but not that shape. A credential minted by `other` (neither local nor
// target), granted to us, no `peers` scope: the antecedent roots it at its real minter and
// it verifies, so the refusal in the target's frame is the root check deciding.
const thirdCred = mintRoot(other, local.identityHash);
const thirdBundle = new Envelope(anyEntity(), [
  thirdCred.token.entity,
  other.peerEntity,
  local.peerEntity,
  target.peerEntity,
  thirdCred.signature,
]);
check("(f) antecedent — a THIRD-PARTY-minted root verifies in its minter's own frame", () =>
  eq(ChainVerifier.verifyCapabilityChain(thirdCred.token, thirdBundle, local.peerId, NOW, other.peerId), true,
    "minter-frame third-party"));
check("(f) the SAME third-party-minted root is REFUSED in the TARGET's frame  [R7: root granter must BE the target]", () =>
  eq(ChainVerifier.verifyCapabilityChain(thirdCred.token, thirdBundle, local.peerId, NOW, target.peerId), false,
    "target-frame third-party"));

// ====================================================================================
// R10 — the four-dimension gate, ONE BYPASS ROW PER DIMENSION
// ====================================================================================
section("R10 — the four-dimension gate (direct predicate calls)");
// ⛔ sweep-recipe corrections C2 + C12 + C16. The recipe's four-case table does NOT cover
// the gate: because the resource target is derived from the same peer-relative target as
// the handler pattern, deleting Dimension 1 outright left all four cases green on one
// peer, and deleting the `resources` dimension reddened nothing on another. So there is
// one BYPASS row PER DIMENSION — four — with the pattern and the resource DECOUPLED, and
// they are reachable only as DIRECT predicate calls (C12), never through the handler,
// because the handler is exactly where the two are coupled. Every grant below names its
// dimensions literally, so no row can be satisfied by a wildcard in a neighbouring one,
// and every BYPASS row is paired with an ANTECEDENT that widens only the dimension under
// test — without which "D-n refuses" could be any of the other three refusing.
const relaxToTarget = new Scope([target.peerId], null);
const gate = (grant, tgtPeer, pattern, operation, resourcePattern, relax) =>
  Permissions.checkOutboundSubDispatch(grant, local.peerId, tgtPeer, pattern, operation, rt(resourcePattern), relax);

check("COMPOSE — credential valid AND the handler grant covers the request -> ALLOW", () =>
  eq(gate(ownGrant, target.peerId, P_ECHO, "echo", P_ECHO, relaxToTarget), true, "compose"));

check("BYPASS D1 — handlers does not cover the pattern (resources/operations do) -> REFUSE", () =>
  eq(gate(handlerGrantOf([P_ECHO], [R(P_OTHER)], ["echo"]), target.peerId, P_OTHER, "echo", P_OTHER, relaxToTarget),
    false, "D1 bypass"));
check("BYPASS D1 antecedent — widen ONLY handlers and the same request ALLOWS", () =>
  eq(gate(handlerGrantOf([P_OTHER], [R(P_OTHER)], ["echo"]), target.peerId, P_OTHER, "echo", P_OTHER, relaxToTarget),
    true, "D1 antecedent"));

check("BYPASS D2 — operations does not cover the operation -> REFUSE", () =>
  eq(gate(handlerGrantOf([P_ECHO], [R(P_ECHO)], ["echo"]), target.peerId, P_ECHO, "write", P_ECHO, relaxToTarget),
    false, "D2 bypass"));
check("BYPASS D2 antecedent — widen ONLY operations and the same request ALLOWS", () =>
  eq(gate(handlerGrantOf([P_ECHO], [R(P_ECHO)], ["write"]), target.peerId, P_ECHO, "write", P_ECHO, relaxToTarget),
    true, "D2 antecedent"));

// D3 is the row C2 says the cohort's four-case tests are blind to, because on every peer
// the resource target is DERIVED from the same `rel_target` as the pattern. Here they are
// decoupled by construction: the pattern is P_ECHO and the resource target is R(P_OTHER).
check("BYPASS D3 — resources does not cover the resource target  [C2: decoupled from D1] -> REFUSE", () =>
  eq(gate(handlerGrantOf([P_ECHO], [R(P_ECHO)], ["echo"]), target.peerId, P_ECHO, "echo", P_OTHER, relaxToTarget),
    false, "D3 bypass"));
check("BYPASS D3 antecedent — widen ONLY resources and the same request ALLOWS", () =>
  eq(gate(handlerGrantOf([P_ECHO], [R(P_OTHER)], ["echo"]), target.peerId, P_ECHO, "echo", P_OTHER, relaxToTarget),
    true, "D3 antecedent"));

// ⛔ sweep-recipe correction C16 — AMBIENT is NOT this row. Ambient tests the
// absent-`peers` DEFAULT; Dimension 4's bypass row is A VALID TARGET-MINTED CREDENTIAL
// WHOSE `peers` SCOPE DOES NOT NAME THE TARGET. Those are two different deletions, and
// only this one measures the relaxation's own scope check.
check("BYPASS D4 — a VALID credential whose peers scope does not name the target  [C16] -> REFUSE", () =>
  eq(gate(ownGrant, target.peerId, P_ECHO, "echo", P_ECHO, new Scope([other.peerId], null)), false, "D4 bypass"));
check("BYPASS D4 antecedent — the same row with a scope that DOES name the target ALLOWS", () =>
  eq(gate(ownGrant, target.peerId, P_ECHO, "echo", P_ECHO, relaxToTarget), true, "D4 antecedent"));

// AMBIENT — a separate case from D4's bypass row, and the one that proves the
// absent-`peers` default is STILL CHECKED rather than treated as inert.
check("AMBIENT — no credential, foreign target, grant names no peers -> REFUSE", () =>
  eq(gate(ownGrant, target.peerId, P_ECHO, "echo", P_ECHO, null), false, "ambient/foreign"));
check("AMBIENT antecedent — no credential, LOCAL target -> ALLOW (the default is {include:[local]})", () =>
  eq(gate(ownGrant, local.peerId, P_ECHO, "echo", P_ECHO, null), true, "ambient/local"));
check("an EMPTY handler grant refuses even with a perfect credential (a credential is not a grant)", () =>
  eq(gate(emptyGrant(), target.peerId, P_ECHO, "echo", P_ECHO, relaxToTarget), false, "empty grant"));

// ====================================================================================
// the end-to-end and seam cases, then the report
// ====================================================================================
section("R1/R2/R5/R6/R9/R11/R12/R13 — the handler, end to end");
await runHandlerCases();
section("the turbowarp seam — the BYPASS vector through `runHandlerBody`");
await runSeamCase();

const total = passed + failures.length;
console.log("");
if (failures.length > 0) {
  console.log("FAILURES (" + failures.length + "):");
  for (const f of failures) console.log("  - " + f);
}
console.log("PD2-PASS-COUNT " + passed);
console.log("PD2-TOTAL " + total);
console.log(failures.length === 0 ? "PD2 OK" : "PD2 FAILED");
process.exit(failures.length === 0 ? 0 : 1);

// ====================================================================================
// the handler cases
// ====================================================================================
async function runHandlerCases() {
  // ---- R1: the PLURAL carriers are read, and the credential relaxes D4 ---------------
  await checkAsync("R1 — PLURAL carriers accepted; a target-minted credential relaxes D4 -> 200", async () => {
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx, outbound } = makeCtx({ triple: pluralTriple(token.entity, [target.peerEntity], [signature]) });
    const r = await handler.handle(ctx);
    if (statusOf(r) !== 200) return "expected 200, got " + statusOf(r) + " " + codeOf(r);
    return eq(outbound.calls.length, 1, "outbound calls");
  });

  // ---- R1: the SINGULAR fallback, as a list of one -----------------------------------
  // TRANSITIONAL, and its exit condition is named upstream: the pinned oracle sends the
  // singular names, so a plural-only peer reads the triple as absent there, takes the
  // ambient arm and refuses. Removing this before the oracle re-pin moves severities.
  await checkAsync("R1 — SINGULAR fallback read as an array of one -> 200", async () => {
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx } = makeCtx({ triple: singularTriple(token.entity, target.peerEntity, signature) });
    return eq(statusOf(await handler.handle(ctx)), 200, "status");
  });

  // ---- R1: a malformed ARRAY is ABSENT, never a silently shorter list -----------------
  // ⚠ sweep-recipe correction C6: one BAD member alone cannot tell the two readings
  // apart, because both answer the empty list. The discriminator is ONE GOOD MEMBER PLUS
  // ONE BAD ONE — "silently shorter" keeps the good one and reads the triple as complete
  // (then relaxes on a partial credential); "absent" drops the carrier, and the triple is
  // partial.
  await checkAsync("R1 — array with one GOOD and one BAD member reads as ABSENT  [C6] -> 400", async () => {
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx } = makeCtx({
      triple: [
        ["reentry_capability", nested(token.entity)],
        ["reentry_granters", Ecf.array([nested(target.peerEntity), Ecf.text("not-an-entity")])],
        ["reentry_cap_signatures", Ecf.array([nested(signature)])],
      ],
    });
    const r = await handler.handle(ctx);
    if (statusOf(r) !== 400) return "expected 400 (granters absent -> partial triple), got " + statusOf(r);
    return eq(codeOf(r), "invalid_params", "code");
  });

  // ---- R2: the triple is ALL-OR-NONE -------------------------------------------------
  await checkAsync("R2 — 1 of 3 present -> 400 invalid_params (partial is malformed, not ambient)", async () => {
    const { token } = mintRoot(target, local.identityHash);
    const { ctx } = makeCtx({ triple: [["reentry_capability", nested(token.entity)]] });
    const r = await handler.handle(ctx);
    if (statusOf(r) !== 400) return "expected 400, got " + statusOf(r) + " " + codeOf(r);
    return eq(codeOf(r), "invalid_params", "code");
  });
  await checkAsync("R2 — 2 of 3 present -> 400 invalid_params", async () => {
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx } = makeCtx({
      triple: [
        ["reentry_capability", nested(token.entity)],
        ["reentry_cap_signatures", Ecf.array([nested(signature)])],
      ],
    });
    const r = await handler.handle(ctx);
    return statusOf(r) === 400 && codeOf(r) === "invalid_params";
  });
  await checkAsync("R2 — an EMPTY array counts as ABSENT, so the triple is partial -> 400", async () => {
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx } = makeCtx({
      triple: [
        ["reentry_capability", nested(token.entity)],
        ["reentry_granters", Ecf.array([])],
        ["reentry_cap_signatures", Ecf.array([nested(signature)])],
      ],
    });
    const r = await handler.handle(ctx);
    return statusOf(r) === 400 && codeOf(r) === "invalid_params";
  });

  // ---- R10 + R13: ⭐ THE DISCRIMINATING VECTOR OF THE WHOLE SWEEP ---------------------
  // §1.4: "the two obvious vectors — both sources agree -> allow, no source -> refuse —
  // are exactly the two that pass a peer whose credential path bypasses the grant. The
  // discriminating vector is a VALID credential presented to a handler whose own grant
  // does not cover the request -> MUST refuse." The credential here is byte-identical to
  // the one that returned 200 above; only the operation moves outside the scaffold grant.
  await checkAsync("R10/R13 ⭐ BYPASS — valid credential, operation the grant does NOT cover -> 403 capability_denied", async () => {
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx, outbound } = makeCtx({
      innerOperation: "write",
      triple: pluralTriple(token.entity, [target.peerEntity], [signature]),
    });
    const r = await handler.handle(ctx);
    if (statusOf(r) !== 403) return "expected 403, got " + statusOf(r) + " " + codeOf(r);
    if (codeOf(r) !== "capability_denied") return "expected capability_denied, got " + codeOf(r);
    // A refusal that still dispatched is not a refusal.
    return eq(outbound.calls.length, 0, "outbound calls on refusal");
  });
  // R13's other half: the refusal must NOT be laundered into a transport/gateway class.
  await checkAsync("R13 — the refusal is NOT 503 no_outbound_seam", async () => {
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx } = makeCtx({
      innerOperation: "write",
      triple: pluralTriple(token.entity, [target.peerEntity], [signature]),
    });
    const r = await handler.handle(ctx);
    return statusOf(r) !== 503 && codeOf(r) !== "no_outbound_seam";
  });
  await checkAsync("R13 antecedent — 503 no_outbound_seam IS still reachable with no seam at all", async () => {
    const { ctx } = makeCtx({ outbound: null });
    const r = await handler.handle(ctx);
    return statusOf(r) === 503 && codeOf(r) === "no_outbound_seam";
  });

  // ---- R9 clause 2 — the chain root must resolve to the TARGET ------------------------
  // ⛔ sweep-recipe correction C4: a FOREIGN-minted fixture cannot observe this, because
  // root trust already refuses a third-party chain. The discriminating fixture is a
  // SELF-minted credential — one that verifies perfectly in the local frame and is
  // refused only because the frame has been re-pointed at the target.
  await checkAsync("R9 clause 2 — a SELF-minted credential relaxes NOTHING  [C4] -> 403", async () => {
    const { token, signature } = mintRoot(local, local.identityHash);
    const { ctx } = makeCtx({ triple: pluralTriple(token.entity, [local.peerEntity], [signature]) });
    const r = await handler.handle(ctx);
    if (statusOf(r) !== 403) return "expected 403, got " + statusOf(r) + " " + codeOf(r);
    return eq(codeOf(r), "capability_denied", "code");
  });

  // ---- R7 — a THIRD-PARTY mint relaxes nothing for the target -------------------------
  // The C4 row above catches a foreign frame that accepts ANY root, because a self-minted
  // root is not the target either. It does not catch a check that refuses only a LOCAL
  // granter: that plant left every case green. The input that does is a credential minted
  // by a third peer. Antecedent first, through the SAME handler: with the connection's
  // remote = the minter, the credential relaxes D4 and the request is allowed — so the
  // 403 for target B is the root check deciding, not "refuses everything".
  await checkAsync("R7 antecedent — a THIRD-PARTY-minted credential relaxes D4 for its OWN minter -> 200", async () => {
    const { token, signature } = mintRoot(other, local.identityHash);
    const { ctx } = makeCtx({
      remotePeerId: other.peerId,
      triple: pluralTriple(token.entity, [other.peerEntity], [signature]),
    });
    const r = await handler.handle(ctx);
    return eq(statusOf(r), 200, "status (" + codeOf(r) + ")");
  });
  await checkAsync("R7 — the SAME third-party-minted credential presented for target B relaxes NOTHING -> 403", async () => {
    const { token, signature } = mintRoot(other, local.identityHash);
    const { ctx, outbound } = makeCtx({
      remotePeerId: target.peerId,
      triple: pluralTriple(token.entity, [other.peerEntity], [signature]),
    });
    const r = await handler.handle(ctx);
    if (statusOf(r) !== 403) return "expected 403, got " + statusOf(r) + " " + codeOf(r);
    if (codeOf(r) !== "capability_denied") return "expected capability_denied, got " + codeOf(r);
    return eq(outbound.calls.length, 0, "outbound calls on refusal");
  });

  // ---- R9 clause 4 — the leaf grantee must be THIS peer -------------------------------
  await checkAsync("R9 clause 4 — a credential granted to SOMEONE ELSE relaxes nothing -> 403", async () => {
    const { token, signature } = mintRoot(target, other.identityHash);
    const { ctx } = makeCtx({
      triple: pluralTriple(token.entity, [target.peerEntity, other.peerEntity], [signature]),
    });
    const r = await handler.handle(ctx);
    return statusOf(r) === 403 && codeOf(r) === "capability_denied";
  });

  // ---- R9 clause 2 / R6 negative — an unverifiable signature relaxes nothing ----------
  // The merged bundle is what the chain resolves out of, so a signature targeting
  // something else leaves the chain unverifiable — and that is NOT an error.
  await checkAsync("R9/R6 — a credential whose signature does not verify relaxes NOTHING (not an error) -> 403", async () => {
    const { token } = mintRoot(target, local.identityHash);
    const wrongSig = signEntity(anyEntity(), target); // a real signature, over the wrong entity
    const { ctx } = makeCtx({ triple: pluralTriple(token.entity, [target.peerEntity], [wrongSig]) });
    const r = await handler.handle(ctx);
    if (statusOf(r) === 500) return "a failed clause became an ERROR (500) instead of relaxing nothing";
    return statusOf(r) === 403 && codeOf(r) === "capability_denied";
  });

  // ---- C15 — §5.2's 401 unresolvable-grantee carve-out is CONTAINED -------------------
  // ⛔ sweep-recipe correction C15 / F89. On a peer whose chain verifier implements the
  // carve-out as an EXCEPTION, an unresolvable per-link grantee propagates OUT of the
  // relaxation and `dispatch-outbound` answers 401 unresolvable_grantee — where §1.4 says
  // the credential "is not presented authority, and the sub-dispatch is decided on the
  // handler's grant alone, unrelaxed", and R9 says failing a clause "is not an error and
  // does not refuse the dispatch". This peer's lineage uses a VERDICT rather than an
  // exception, which is why it is clean; the property is TESTED rather than assumed,
  // because nothing else in this tree holds it.
  await checkAsync("C15 — an UNRESOLVABLE grantee is contained: 403 capability_denied, never 401 unresolvable_grantee", async () => {
    // A grantee hash that resolves to no entity anywhere in the merged bundle.
    const phantom = new Uint8Array(32).fill(0x7e);
    const { token, signature } = CapabilityToken.createRoot(target, phantom, credGrants(null), NOW, null);
    const { ctx } = makeCtx({ triple: pluralTriple(token.entity, [target.peerEntity], [signature]) });
    const r = await handler.handle(ctx);
    if (statusOf(r) === 401) return "the 401 carve-out ESCAPED the relaxation (this is F89's shape)";
    return statusOf(r) === 403 && codeOf(r) === "capability_denied";
  });

  // ---- R9 — the absent-`peers` default is the GRANTER, not the dispatcher -------------
  // §1.4: evaluated in the dispatcher's frame instead, "the arm refuses every credential
  // it exists to accept" — a target-minted grant ordinarily carries no `peers` field.
  // The ABSENT spelling is driven by the first R1 case above (which returns 200 on a
  // credential carrying no `peers` at all); this case drives the EXPLICIT spelling, and
  // the two together are what pin "absent means the GRANTER". A peer defaulting to the
  // DISPATCHER instead would pass this case and fail that one.
  await checkAsync("R9 — an EXPLICIT `peers: [target]` relaxes too (pairs with the absent case above) -> 200", async () => {
    const { token, signature } = mintRoot(target, local.identityHash, new Scope([target.peerId], null));
    const { ctx } = makeCtx({ triple: pluralTriple(token.entity, [target.peerEntity], [signature]) });
    return eq(statusOf(await handler.handle(ctx)), 200, "status");
  });
  await checkAsync("R9 — a credential whose `peers` names SOMEONE ELSE does not relax to the target -> 403", async () => {
    const { token, signature } = mintRoot(target, local.identityHash, new Scope([other.peerId], null));
    const { ctx } = makeCtx({ triple: pluralTriple(token.entity, [target.peerEntity], [signature]) });
    const r = await handler.handle(ctx);
    return statusOf(r) === 403 && codeOf(r) === "capability_denied";
  });

  // ---- R8 end to end — a quorum credential relaxes nothing ----------------------------
  await checkAsync("R8 — a K-of-N credential co-signed BY THE TARGET relaxes nothing -> 403", async () => {
    const q = mintQuorumRoot([local, target, other], 2, local.identityHash);
    const { ctx } = makeCtx({
      triple: pluralTriple(
        q.entity,
        [local.peerEntity, target.peerEntity, other.peerEntity],
        [signEntity(q.entity, local), signEntity(q.entity, target)],
      ),
    });
    const r = await handler.handle(ctx);
    return statusOf(r) === 403 && codeOf(r) === "capability_denied";
  });

  // ---- R11 — target_peer derivation, with the connection's remote as the fallback -----
  // On this seam the inbound uri is the LOCAL peer's own dispatch-outbound path, so
  // `extract_peer` answers the local peer and the connection's remote IS the destination.
  // Without the fallback Dimension 4 would be tested against the local peer and pass
  // vacuously on the default {include:[local]} — "the exemption would then never be
  // exercised and a bypass would read as a compose". The next two cases differ ONLY in
  // the connection's remote, so anything ignoring it would answer them identically.
  await checkAsync("R11 — the connection's remote decides D4 (foreign remote, no credential -> 403)", async () => {
    const { ctx } = makeCtx({ remotePeerId: target.peerId });
    const r = await handler.handle(ctx);
    return statusOf(r) === 403 && codeOf(r) === "capability_denied";
  });
  await checkAsync("R11/R12 — LOCAL remote, no credential -> 200, and the outgoing EXECUTE carries NO capability", async () => {
    const { ctx, outbound } = makeCtx({ remotePeerId: local.peerId });
    const r = await handler.handle(ctx);
    if (statusOf(r) !== 200) return "expected 200, got " + statusOf(r) + " " + codeOf(r);
    if (outbound.calls.length !== 1) return "expected exactly one outbound call";
    // R12: the ambient arm's authority is NULL, not an empty object. A present field
    // resolving to nothing is an UNRESOLVABLE capability (401), not an absent one, and
    // the two take different verdicts.
    const auth = outbound.calls[0].authority;
    return auth === null ? true : "ambient arm passed a non-null authority";
  });
  await checkAsync("R11 — a uri naming a FOREIGN peer is used directly (not overridden by the remote)", async () => {
    const { ctx } = makeCtx({ uri: "/" + other.peerId + "/" + DO_PATTERN, remotePeerId: local.peerId });
    const r = await handler.handle(ctx);
    // `other` is neither the local peer nor covered by any credential -> refuse.
    return statusOf(r) === 403 && codeOf(r) === "capability_denied";
  });

  // ---- R5 — the executing handler's OWN grant, fail-closed ----------------------------
  // A dedicated kernel, because this case UNBINDS the grant and a shared one would leak
  // the mutation into every later case.
  await checkAsync("R5 — no handler grant (unbound, and none carried) -> 403, never a success and never a 503", async () => {
    const k2 = createKernel({ validate: true });
    k2.services.tree.remove(Permissions.grantPathFor(local.peerId, DO_PATTERN));
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx, outbound } = makeCtx({
      k: k2,
      handlerGrant: null,
      triple: pluralTriple(token.entity, [target.peerEntity], [signature]),
    });
    const r = await handler.handle(ctx);
    if (statusOf(r) !== 403) return "expected 403, got " + statusOf(r) + " " + codeOf(r);
    if (codeOf(r) !== "capability_denied") return "expected capability_denied, got " + codeOf(r);
    // §6.8 forbids falling back to the caller's capability: a perfect credential must not
    // rescue a handler with no grant.
    return eq(outbound.calls.length, 0, "outbound calls with no handler grant");
  });
  await checkAsync("R5 antecedent — a fresh kernel WITH its grant allows the same request (so 403 is not universal)", async () => {
    const k3 = createKernel({ validate: true });
    const { token, signature } = mintRoot(target, local.identityHash);
    const { ctx } = makeCtx({ k: k3, triple: pluralTriple(token.entity, [target.peerEntity], [signature]) });
    return eq(statusOf(await handler.handle(ctx)), 200, "status");
  });
}

/**
 * The same discriminating vector, driven through TURBOWARP'S OWN SEAM.
 *
 * `ec-utils-extension.js`'s `run handler body` block is what the `.sb3` dispatch spine
 * falls through to for `system/validate/dispatch-outbound`, and it is the code that hands
 * the handler its `handlerGrant`. Everything above measures the delegated engine; this
 * measures the wiring THIS peer adds on top of it. A seam that resolved the wrong grant —
 * or passed none — would answer this case differently while every case above stayed green.
 *
 * Only the REFUSE arm is driven: the allow arm would reach `ctx.outbound.execute` on a
 * session whose sender goes nowhere, and block for the full 10 s reentry deadline.
 */
async function runSeamCase() {
  await checkAsync("seam — BYPASS through `runHandlerBody` -> 403 capability_denied", async () => {
    await import("../extension/ec-utils-extension.js");
    const Utils = globalThis.EntityCoreUtils;
    if (typeof Utils !== "function") return "ec-utils-extension.js did not export EntityCoreUtils";
    const utils = new Utils(null);
    utils.kernel = createKernel({ validate: true });

    const { token, signature } = mintRoot(target, local.identityHash);
    const execute = Execute.build({
      requestId: "pd2-seam",
      uri: "/" + local.peerId + "/" + DO_PATTERN,
      operation: "dispatch",
      params: Entity.create(
        TypeNames.PrimitiveAny,
        Ecf.map(
          ["target", Ecf.text("entity://" + target.peerId + "/" + P_ECHO)],
          ["operation", Ecf.text("write")], // outside the scaffold grant -> the BYPASS vector
          ["value", Ecf.map(["v", Ecf.text("hello")])],
          ...pluralTriple(token.entity, [target.peerEntity], [signature]),
        ),
      ),
    });
    const env = new Envelope(execute.entity, [local.peerEntity]);
    const handle = utils._ref({ _exec: true, env, execute });

    // A conn whose session has a live remote, exactly as `_onWs` would have built it.
    const session = newSession(utils.kernel, () => {});
    session.connState.remotePeerId = target.peerId;
    utils.conns.set("1", { buffer: new Uint8Array(0), session });

    const respHandle = await utils.runHandlerBody({ PATTERN: DO_PATTERN, H: handle, CONN: "1" });
    if (respHandle === "") return 'runHandlerBody returned "" (it swallows every throw — the seam faulted)';
    const resp = new ExecuteResponse(utils.h.get(respHandle).env.root);
    if (resp.statusCode !== 403) return "expected 403, got " + resp.statusCode;
    return eq(Ecf.optText(resp.result.data, "code"), "capability_denied", "code");
  });

  // A handler body that THROWS must still answer (§4.11: never a silent drop). Until
  // 2026-10-25 `runHandlerBody` caught every throw and returned "", and `sendResponse("")`
  // returns silently — so on the block path a throwing handler produced no response at all,
  // while the node harness answers 500 internal_error for the same input. The input is
  // the one the 2026-09-28 sweep worker found: `params` with no `target`.
  await checkAsync("seam — a THROWING handler body still answers (never a silent drop)", async () => {
    const Utils = globalThis.EntityCoreUtils;
    const utils = new Utils(null);
    utils.kernel = createKernel({ validate: true });
    const execute = Execute.build({
      requestId: "pd2-seam-throw",
      uri: "/" + local.peerId + "/" + DO_PATTERN,
      operation: "dispatch",
      params: Entity.create(TypeNames.PrimitiveAny, Ecf.map(["operation", Ecf.text("echo")])),
    });
    const handle = utils._ref({ _exec: true, env: new Envelope(execute.entity, []), execute });
    const session = newSession(utils.kernel, () => {});
    utils.conns.set("1", { buffer: new Uint8Array(0), session });
    const respHandle = await utils.runHandlerBody({ PATTERN: DO_PATTERN, H: handle, CONN: "1" });
    if (respHandle === "") return 'runHandlerBody returned "" — a throwing handler got no response';
    const resp = new ExecuteResponse(utils.h.get(respHandle).env.root);
    if (resp.statusCode < 400) return "expected an error status, got " + resp.statusCode;
    return eq(resp.requestId, "pd2-seam-throw", "request_id");
  });
}
