# protocol-generator/shared/spec-data/v0.8.3.42/

> **Re-labelled 2026-12-03: this directory was `v0.8.4/`. It is the `0.8.3.42` text** (only the version line differs,
> which reads `0.8.4`). The release was re-folded under the same number at `02475ab` (`-42-A` DRAFT 9), so the name
> `v0.8.4/` now holds that text. Not one byte below this note has changed, and the digests still identify it.

**Verbatim snapshot of the authoritative normative spec files.** These are byte-for-byte copies of `entity-core-protocol/specs/{ENTITY-CORE-PROTOCOL,ENTITY-CBOR-ENCODING,ENTITY-NATIVE-TYPE-SYSTEM}.md` and of the three channel binding documents in `specs/channels/`, not paraphrased tables.

- **Authoring authority:** architecture only. This snapshot is a mechanical copy; none of its editorial content is ours.
- **Immutable:** once stamped, this directory is never edited in place. A later revision gets its own directory.
- **Integrity:** `MANIFEST.md` holds the SHA-256 of each file. **The digests are the anchor**: the release is cut on the source's `dev` and carries no tag yet.
- **Version:** Entity Core Protocol **0.8.4**, `ENTITY-CBOR-ENCODING` **1.18**, `ENTITY-NATIVE-TYPE-SYSTEM` **4.14**, `ENTITY-CHANNEL-ECS` **1.1**, `ENTITY-CHANNEL-TLS13` **1.2**, `ENTITY-CHANNEL-PLAIN` **1.4**. The directory is named for what line 3 of `ENTITY-CORE-PROTOCOL.md` says.
- **A release number.** `0.8.4` is `0.8.3.42` with the fourth component stripped; the normative text is identical. It carries a wire break against `0.8.3` (the handshake is replaced and every response is signed), which the source's changelog states.
- **Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned by hash in `tools/oracle-pin.env`), `EXTENSION-TREE.md`, and the extension texts. A core-only peer implements none of them.

**Targets:** new work from here forward. Every earlier snapshot is kept in place as a point-in-time pin.
