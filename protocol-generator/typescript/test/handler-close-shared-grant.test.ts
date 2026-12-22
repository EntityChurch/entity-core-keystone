/**
 * Two handlers with an empty grant scope registered in the same millisecond get grants of
 * identical content, so one content hash and one `system/signature/{hash}`. Closing one must
 * leave the other's grant signed. Until 2026-12-21 the close removed the signature
 * unconditionally; the peer contract's install.consumer cases went red in about a third of
 * runs (the probe handler's dispatch answered 403 permission_denied after `removable` closed).
 *
 * The clock is pinned on the instance so the collision is deterministic, not a timing accident.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { Ecf, Entity, HandlerResult, Peer } from "../src/index.js";

const ok = (): HandlerResult => HandlerResult.ok(Entity.create("app/ok", Ecf.map(["ok", Ecf.bool(true)])));

test("close keeps a signature another live grant shares, and the last close removes it", async () => {
  const p = new Peer();
  try {
    Object.defineProperty(p, "nowMs", { get: () => 1_800_000_000_000n });
    const at = (rel: string): string => `/${p.localPeerId}/${rel}`;
    const h1 = p.registerHandler({ pattern: "app/one", name: "one", operations: ["go"] }, ok);
    const h2 = p.registerHandler({ pattern: "app/two", name: "two", operations: ["go"] }, ok);
    const g1 = p.tree.get(at("system/capability/grants/app/one"));
    const g2 = p.tree.get(at("system/capability/grants/app/two"));
    assert.ok(g1 !== undefined && g2 !== undefined, "both handlers received a grant");
    assert.equal(g1.contentHashHex, g2.contentHashHex, "precondition: identical content, one hash");
    const sig = at("system/signature/" + g2.contentHashHex);
    assert.ok(p.tree.get(sig) !== undefined, "the shared grant is signed");

    assert.equal(h1.close(), true);
    assert.equal(p.tree.get(at("system/capability/grants/app/one")), undefined, "app/one's grant is unbound");
    assert.ok(p.tree.get(sig) !== undefined, "app/two's grant is still signed after app/one closes");

    assert.equal(h2.close(), true);
    assert.equal(p.tree.get(sig), undefined, "the last grant's close removes the signature");
  } finally {
    await p.dispose();
  }
});
