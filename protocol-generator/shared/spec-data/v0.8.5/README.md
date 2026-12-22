# protocol-generator/shared/spec-data/v0.8.5/

**Verbatim snapshot of the authoritative normative spec files.** These are byte-for-byte copies of `entity-core-protocol/specs/{ENTITY-CORE-PROTOCOL,ENTITY-CORE-CONFORMANCE-SUITE,ENTITY-CBOR-ENCODING,ENTITY-NATIVE-TYPE-SYSTEM}.md` and of the three channel binding documents in `specs/channels/`, not paraphrased tables.

- **Authoring authority:** architecture only. This snapshot is a mechanical copy; none of its editorial content is ours.
- **Immutable:** once stamped, this directory is never edited in place. A later revision gets its own directory.
- **Integrity:** `MANIFEST.md` holds the SHA-256 of each file. **The digests are the anchor**: this text is the source's release cut, on its `dev`, and carries no tag yet.
- **Version:** Entity Core Protocol **0.8.5** (the release cut of `0.8.4.20`: `0.8.4.18` with core `-M` and `-C` rows 57–70 folded), `ENTITY-CORE-CONFORMANCE-SUITE` **1.4**, `ENTITY-CBOR-ENCODING` **1.18**, `ENTITY-NATIVE-TYPE-SYSTEM` **4.17**, `ENTITY-CHANNEL-ECS` **1.3**, `ENTITY-CHANNEL-TLS13` **1.3**, `ENTITY-CHANNEL-PLAIN` **1.7**.
- **Same header, different text:** `ENTITY-CBOR-ENCODING` keeps `1.18` across `0.8.4`, `0.8.4.10` and here, and its content moved at `0.8.4.1`. Tell texts apart by digest.
- **`ENTITY-CORE-CONFORMANCE-SUITE`** holds how a conformance oracle judges a peer. What a peer must do stays in `ENTITY-CORE-PROTOCOL`, which governs on any disagreement.
- **Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned by hash in `tools/oracle-pin.env`), `EXTENSION-TREE.md`, and the extension texts. A core-only peer implements none of them.

**Targets:** new work from here forward. It succeeds `v0.8.4.20/`, whose text it repeats under the released number; earlier revisions remain in the specification's own repository.
