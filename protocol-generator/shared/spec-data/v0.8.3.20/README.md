# protocol-generator/shared/spec-data/v0.8.3.20/

**Verbatim snapshot of the authoritative normative spec files.** These are byte-for-byte copies of `entity-core-protocol/specs/{ENTITY-CORE-PROTOCOL,ENTITY-CBOR-ENCODING,ENTITY-NATIVE-TYPE-SYSTEM}.md`, not paraphrased tables.

- **Authoring authority:** architecture only. This snapshot is a mechanical copy; none of its editorial content is ours.
- **Immutable:** once stamped, this directory is never edited in place. A later revision gets its own directory.
- **Integrity:** `MANIFEST.md` holds the SHA-256 of each file. **The digests are the anchor**, because this text is unreleased (see below).
- **Version:** Entity Core Protocol **0.8.3.20**, `ENTITY-CBOR-ENCODING` **1.9**, `ENTITY-NATIVE-TYPE-SYSTEM` **4.5**. The directory is named for what line 3 of `ENTITY-CORE-PROTOCOL.md` says.
- **Unreleased, by design.** `0.8.3.N` is the post-cut revision line: the fourth component is a per-revision mark, and it is stripped at the next release cut. A peer built to this text pins the mark (`0.8.3.20`), not a release number.
- **Vendored ahead of implementation, on purpose.** The correct order is vendor, then implement (see `v0.8.2.25/MANIFEST.md`). It supersedes `v0.8.3.19` as the tier-M1 catch-up target; `.20` canonicalizes the TARGET of the `peers` match and defines `canonical_peer_id`, which every M1 peer owes (see `MANIFEST.md`). No peer implements all of it yet.
- **Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned by hash in `tools/oracle-pin.env`) and `EXTENSION-TREE.md` (load-bearing by reference; read it in the sibling).

**Targets:** new work from here forward. Every earlier snapshot is kept in place as a point-in-time pin.
