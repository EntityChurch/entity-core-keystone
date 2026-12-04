# protocol-generator/shared/spec-data/v0.8.3.29/

**Verbatim snapshot of the authoritative normative spec files.** These are byte-for-byte copies of `entity-core-protocol/specs/{ENTITY-CORE-PROTOCOL,ENTITY-CBOR-ENCODING,ENTITY-NATIVE-TYPE-SYSTEM}.md` and of the three channel binding documents in `specs/channels/`, not paraphrased tables.

- **Authoring authority:** architecture only. This snapshot is a mechanical copy; none of its editorial content is ours.
- **Immutable:** once stamped, this directory is never edited in place. A later revision gets its own directory.
- **Integrity:** `MANIFEST.md` holds the SHA-256 of each file. **The digests are the anchor**, because this text is unreleased (see below).
- **Version:** Entity Core Protocol **0.8.3.29**, `ENTITY-CBOR-ENCODING` **1.16**, `ENTITY-NATIVE-TYPE-SYSTEM` **4.9**, `ENTITY-CHANNEL-{ECS,TLS13,PLAIN}` **1.1**. The directory is named for what line 3 of `ENTITY-CORE-PROTOCOL.md` says.
- **Unreleased, by design.** `0.8.3.N` is the post-cut revision line: the fourth component is a per-revision mark, and it is stripped at the next release cut. A peer built to this text pins the mark (`0.8.3.29`), not a release number.
- **Vendored ahead of implementation, on purpose.** The correct order is vendor, then implement (see `v0.8.2.25/MANIFEST.md`). It supersedes `v0.8.3.28` as the tier-M1 target. It is the fold of the amendment that corrects `0.8.3.28` where it contradicts itself (Parts B–D) and F159.
- **Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned by hash in `tools/oracle-pin.env`), `EXTENSION-TREE.md`, and the extension texts that moved with the fold (`EXTENSION-RELAY` 1.8, `EXTENSION-INBOX` 5.11 and others). A core-only peer implements none of them.

**Targets:** new work from here forward. Every earlier snapshot is kept in place as a point-in-time pin.
