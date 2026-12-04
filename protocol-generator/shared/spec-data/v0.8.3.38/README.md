# protocol-generator/shared/spec-data/v0.8.3.38/

**Verbatim snapshot of the authoritative normative spec files.** These are byte-for-byte copies of `entity-core-protocol/specs/{ENTITY-CORE-PROTOCOL,ENTITY-CBOR-ENCODING,ENTITY-NATIVE-TYPE-SYSTEM}.md` and of the three channel binding documents in `specs/channels/`, not paraphrased tables.

- **Authoring authority:** architecture only. This snapshot is a mechanical copy; none of its editorial content is ours.
- **Immutable:** once stamped, this directory is never edited in place. A later revision gets its own directory.
- **Integrity:** `MANIFEST.md` holds the SHA-256 of each file. **The digests are the anchor**, because this text is unreleased (see below).
- **Version:** Entity Core Protocol **0.8.3.38**, `ENTITY-CBOR-ENCODING` **1.17**, `ENTITY-NATIVE-TYPE-SYSTEM` **4.11**, `ENTITY-CHANNEL-{ECS,TLS13,PLAIN}` **1.1**. The directory is named for what line 3 of `ENTITY-CORE-PROTOCOL.md` says.
- **Unreleased, by design.** `0.8.3.N` is the post-cut revision line: the fourth component is a per-revision mark, and it is stripped at the next release cut. A peer built to this text pins the mark (`0.8.3.38`), not a release number.
- **Five folds.** `0.8.3.34`–`.38` fold core `-K`, `-L`, `-M`, `-I` and `-P`. Only `ENTITY-CORE-PROTOCOL.md` moved; see `MANIFEST.md` for what each obliges. It supersedes `v0.8.3.33` as the tier-M1 target.
- **Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned by hash in `tools/oracle-pin.env`), `EXTENSION-TREE.md`, and the extension texts. A core-only peer implements none of them.

**Targets:** new work from here forward. Every earlier snapshot is kept in place as a point-in-time pin.
