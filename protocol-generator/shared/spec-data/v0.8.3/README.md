# protocol-generator/shared/spec-data/v0.8.3/

**Verbatim snapshot of the authoritative normative spec files** — byte-for-byte copies of `entity-core-protocol/specs/{ENTITY-CORE-PROTOCOL,ENTITY-CBOR-ENCODING,ENTITY-NATIVE-TYPE-SYSTEM}.md`, not paraphrased tables. The snapshot pins generation inputs to a spec version for reproducibility per `(spec-version, lang, profile)` (S8), so generators can be re-run + version-stamped as the spec moves.

- **Authoring authority:** architecture only. Operators do NOT write spec-data. This snapshot is a mechanical copy — no editorial content is ours.
- **No paraphrase:** spec-data MUST literal-quote the spec wording; paraphrase is a bug.
- **Immutable:** once stamped, a `<version>/` directory is never edited in place. Amendments get a new directory — which is what this one is.
- **Integrity:** see `MANIFEST.md` for the SHA-256 of each file. **The digests are still the only anchor**, and this is the first snapshot since `v0.8.2` where that needs an argument rather than a sentence — see the two measurements below.
- **Version:** Entity Core Protocol **0.8.3**, `ENTITY-CBOR-ENCODING` **1.8**, `ENTITY-NATIVE-TYPE-SYSTEM` **4.3**.
- **Directory is named `v0.8.3` because line 3 of the file says `0.8.3`** — the naming rule every snapshot here follows. The standing rule in `v0.8.2.31/` against *predicting* a `v0.8.3` is satisfied, not broken: the operator has now stripped the fourth component and named the number.
- **Conformance scaffolding + generator defaults** are in `GUIDE-CONFORMANCE.md` + the generator menu — **not in this snapshot**. That file is pinned by hash in `tools/oracle-pin.env` (`821341f4…`, re-verified unmoved on 2026-09-27).
- **`EXTENSION-TREE.md` is deliberately NOT vendored** and is still load-bearing *by reference*: §6.3's ladder cites its Appendix A for the `put` error codes, and §2.2a is what declares which operations are resource-optional and BROAD-RESULT — which §3.3 consumes. Read it in the sibling.

**Targets:** all peers from here forward. Supersedes `v0.8.2.31`, `v0.8.2.28`, `v0.8.2.25`, `v0.8.2.11`, `v0.8.2.3`, `v0.8.2` and `v0.8.0` for new work; all are kept in place as point-in-time pins.

> ⭐ **THE REVISION SERIES CLOSED — `0.8.2.32` IS THE LAST FOUR-COMPONENT MARK AND THIS IS ITS TEXT.**
> The source repo's changelog states the convention: the trailing component exists so core text can
> move without inventing a release number, and it *"is stripped when a release is cut, the same way
> `0.8.0.x` was stripped at `0.8.2`."* The per-revision marks stay in its release notes **because
> implementations cite them** — we cite them, in `tools/peer-tiers.tsv`'s `spec_pin` column.
> Development resumes under `0.8.3.N`.
>
> ⚠ **So do not read a `0.8.2.NN` pin as behind this snapshot by arithmetic.** `0.8.3` *is* `.32`'s
> text (two lines differ, one of them the version header). A row pinned `0.8.2.31` is behind by
> exactly one fold, and that fold added no obligation — *behind* is a provenance fact here, not a
> conformance one.

> ⛔ **PUBLISHED AND NOT TAGGED.** `git ls-remote --tags` on the source repo returns **`v0.8.0` and
> nothing else** — neither `0.8.2` nor `0.8.3` has a tag, though both are on `master`. [ADR-0015]
> says a tag is a release and a push is not, so from a consumer's tree a published-untagged release
> reads exactly like one that never shipped. Recorded and routed; not ours to fix, and not a reason
> to hold the vendor.

> ⬜ **THE PUBLISHED HISTORY IS RE-AUTHORED AT THE CUT ([ADR-0027]), AND THIS SNAPSHOT IS WHERE WE
> FIRST WATCHED IT.** `v0.8.2.31`'s manifest names source `dev` @ `8958aab`; that commit is **no
> longer reachable from `dev`** and lives on `archive/dev-0.8.3` / `release/0.8.3`. It still carries
> the digest we recorded (`f1024e65…`, re-hashed to check) — which is exactly why the digest is the
> anchor and the commit is a convenience. An older manifest's coordinate is not wrong; it has moved
> branches.

> ⬜ **BYTE-IDENTITY ESTABLISHED BY DIGEST, NOT BY HEADER.** `ENTITY-CBOR-ENCODING.md` (`1.8`) and
> `ENTITY-NATIVE-TYPE-SYSTEM.md` (`4.3`) are **byte-identical** to `v0.8.2.31` — same digests, same
> headers. That agreement is the state in which a header-keyed read happens to be right, and it
> tells you nothing about the next snapshot: the rule was earned on `ENTITY-NATIVE-TYPE-SYSTEM.md`
> reading `4.2.1` on both sides of a content move (`entity-system-conformance`'s **`F79`**).

> ⭐ **VENDORED BEFORE CONSUMED — third consecutive snapshot in that order.** At stamping, `spec_pin`
> is `0.8.2.31` on the 26 maintained-tier rows and `0.8.2.25` on the other 20, gated by
> `tools/spec-pin-gate.py`. Nothing in the tree claims this snapshot yet.
>
> **The oracle re-pin is deliberately NOT landed with this vendor**, unchanged policy: the spec
> snapshot is what peers are **written against**, the oracle pin is what they are **measured
> against**. The pin remains `78db4a9` (executed set `7aa6f3de…`, 778 checks).

**What's new vs `v0.8.2.31`:** one revision (`0.8.2.32`) plus the cut. **One file changed** — 6 hunks, **32 added / 28 removed** lines in the core protocol; the encoding spec and the type system are **byte-identical**. **New `[MUST]` obligations: ZERO**, and the evidence is an accounting rather than a grep: **26 of the 32 added lines are exactly their removed line plus `**§X is the normative home and this row is a restatement (0.8.2.32).**`**, with 0 lines unexplained in either direction.

**`.32` is a self-application fold, and it is ours.** `0.8.2.31` added the rule *a row here that restates a rule stated elsewhere NAMES that section as its normative home `[MUST]`* and applied it to the two rows it was investigating; `.32` applies it to the other 25. That gap is **`KS-87`**, filed by this repo on 2026-09-16 and ruled the day it was read — and the fold went further than the finding, reaching a **26th** row in §1.11 *Boundary Conformance*, a second normative floor our ask did not name.

**The remaining four changed lines:** two `>` paragraphs added to the §9.1 preamble (the rule is now satisfied across the section; *a row that CITES a section is not thereby a restatement*), the version header, and **three repaired cross-references** in §"Envelope"'s `included` parenthetical — `ENTITY-NATIVE-TYPE-SYSTEM §1057` → **`§8.3`**, `EXTENSION-QUERY §5.5` → **`§4.3`**, `EXTENSION-REVISION §4.3` → **`§4.4.2`**. `§1057` was a line-number fossil sitting in a section-number slot; that repair was made at the cut, not in the fold.

**There is no `0.8.3` sweep, and the work this vendor does NOT discharge is named in `MANIFEST.md`:** the six `.31` behaviour items outstanding cohort-wide, none gated by the 778-check set. One of them — **`501` reachable only after `check_permission`** — now publishes in the release notes under *"Changed in ways that can break an existing caller"*, with our cohort state at **unknown on 46 peers**.
