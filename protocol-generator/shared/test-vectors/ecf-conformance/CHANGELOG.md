# ECF Conformance Corpus — Changelog

**This file is the corpus's version.** The directory is named for what the corpus tests and the
artifacts carry no version stamp; what changed, when, why, and who re-blessed it lives here instead.
An integer in a filename says only that something moved — and in practice it did not even say that,
because it was never once incremented while the corpus grew from 69 vectors to 71.

A conformance citation names `(spec-version, corpus-name, artifact sha256)`. The sha is the exact
identifier; this file is the narrative behind it.

**Vectors are never removed.** A landed vector stays a conformance criterion. A vector that is wrong
is corrected in place and the correction is recorded here.

---

## 2026-10-18 — `envelope_name` rows are added beside the corpus, with `ENTITY-CORE-PROTOCOL` `0.8.3.29`

**New artifacts, beside `conformance-vectors.cbor`; that file has not moved.**

| artifact | sha256 |
|---|---|
| `envelope-name-vectors.cbor` | `346f33526860339a78f4fa45530ae4218205d983f8138c1404c64863a1d3ea90` |
| `envelope-name-vectors.diag` | `9eda4f6b46a8ad4f6659a9e4ba53a92b077e71aef91df626a18e03b69627fd49` |

Three rows of kind `envelope_name`, for the envelope's name (`ENTITY-CBOR-ENCODING.md` §5.3;
`ENTITY-CORE-PROTOCOL.md` §3.3's `request`). From `input`, compute `root_hash`, `included_keys` in §4.1 order, the
`preimage` and the `name`. Each must equal. The rows cover a root with two entries, the same entries written in the
other order (the same name), and a root alone (a one-element array). They were generated from the definitions with no
CBOR library, and checked by decoding with an independent one. The `.cbor` is the artifact to cite. Cite these rows
as `(spec-version, ecf-conformance, envelope-name-vectors.cbor sha256)`.

---

## 2026-10-02 — ⛔ `peer_id.1` and `peer_id.2` encode a form that is no longer a peer-id, and the correction is OWED, not landed

**The artifact has NOT moved.** `ENTITY-CORE-PROTOCOL` **0.8.3.21** removed §1.5's wire-acceptance
carve-out: for each `key_type` the canonical `hash_type` is the only one a peer-id may carry. Both vectors
are labelled *"standard Ed25519 + SHA256"* and encode `key_type = 0x01, hash_type = 0x01` — the SHA-256
form of an Ed25519 key, which is now not a peer-id.

**The correction is a re-key, not a removal.** The category tests the Base58 encoding of
`varint(key_type) ‖ varint(hash_type) ‖ digest`, which is unchanged; only the example key type is wrong.
Re-keyed to **Ed448** (`key_type = 0x02`), whose canonical form *is* SHA-256, with the same two digests.
Expected values, computed from a separate encoder that reproduced both current `canonical` values byte
for byte before re-keying — **offered for the regenerating seat to confirm independently, not blessed
here:**

| id | input | `canonical` |
|---|---|---|
| `peer_id.1` | `key_type 2, hash_type 1`, all-zero digest | `h'782e3364506e56386466646b48444844634a6948593235354645555a434d376f416d445737384c70595a346a76654758'` |
| `peer_id.2` | `key_type 2, hash_type 1`, digest `0x00..0x1f` | `h'782e3364506e57324c426a3571735a534173326d5141366a747132377474595168507248366f4c345a767a436732646b'` |

Owed with the `signature` regeneration below, by the same route: one seat regenerates, a second codec
confirms, then the digest is re-pinned.

---

## 2026-09-16 — ⛔ `signature.1`–`signature.3` are KNOWN-DIVERGENT and the correction is OWED, not landed

**The artifact has NOT moved. `conformance-vectors.cbor` is still
`9695b1f1d939cfdfdd4297f8ad32122d424b1ec180cfae74c92d509d88f7c6dc`, and this entry exists so that
nobody reads that digest as still-blessed on the `signature` category.**

`ENTITY-CORE-PROTOCOL` **0.8.2.26** ruled what a signature signs: **the target entity's full
`content_hash`** — `varint(format_code) ‖ SHA256(ECF({type, data}))`, 33 bytes under ECFv1-SHA-256 —
and `ENTITY-CORE-PROTOCOL` §7.3 is its single normative home. `ENTITY-CBOR-ENCODING` Appendix E's `signature` category was
corrected in the same revision.

**The three landed vectors sign `ECF({type, data})` instead** — the message one SHA-256 and one prefix
short of the ruled one. They were generated to match the category's prose, which was wrong.

⭐ **The artifact contains its own correct input, one category above.** `content_hash.1`'s `canonical`
is `h'005f3139…'` — the 33-byte value §7.3 names as the message — and the `signature` category three
rows down does not use it. Nothing in the fixture related the two categories, which is why a
construction defect sat inside one artifact unreadable from either side.

**How it surfaced:** the category was executed — the first time any Class-B category had been executed
rather than read — and `signature.1–3` reproduce over the ECF bytes, not over the `content_hash` §7.3
names.

### What is owed, and by whom

| # | item | owner |
|---|---|---|
| 1 | Recompute `signature.1`, `.2`, `.3` — **`input` maps unchanged**, only `canonical` moves | a seat that runs code; `entity-core-go` as core lead |
| 2 | Add **`signature.4`**, signing an entity that also appears in the `content_hash` category, so the two cross-check by inspection (Appendix E now requires this) | same |
| 3 | Update the `.diag` header comment for the category — it states the old construction informally | same, in the same commit as 1–2 |
| 4 | **Cross-bless with a second independent codec** before the digest is published | `entity-system-conformance` s1-py is the natural second: independent decoder, Ed25519 from the RFC, and it is the instrument that found this |
| 5 | Record the correction here with the new sha256 | whoever lands 1–3 |
| 6 | Re-pin every published conformance report citing the superseded digest | each seat |

**Arch rules the text and does not author the signatures** (`GUIDE-EXTENSION-DEVELOPMENT` §7 Stage 4).
Owning this repo changes who edits it, never how.

⚠ **Until item 5 lands, a conformance report citing this corpus SHOULD state that the `signature`
category is under correction.** The other 68 vectors are unaffected — the defect is in the Class-B
`sign` construction and reaches nothing else.

---

## 2026-08-31 — de-versioned

**No vector value changed and the normative artifact did not move.**

| Artifact | sha256 | Note |
|---|---|---|
| `conformance-vectors.cbor` | `9695b1f1d939cfdfdd4297f8ad32122d424b1ec180cfae74c92d509d88f7c6dc` | **Unchanged.** Measured on both sides of the rename; identical. **This is the number to cite** |
| `conformance-vectors.diag` | `da521d67aa8193a3bf9acd232088d8515d50333f0294c65a5df3b45f46a1a87b` | was `71015b729b205f39e29750e632a136844fe7da3f9e37800e870d14bf87086544` — **two comment lines**, see below |

**71 vectors, unchanged.**

The `.diag` moved because two lines of its header comment named the old filename. Both edits sit
inside the file's opening `/ … /` span; the complete diff is those two lines, no `id`, `kind`,
`input`, `description` or `h'…'` value moved, and the `.cbor` digest confirms the encoding did not
change. **The `.diag` is non-normative source; the `.cbor` is the artifact impls load and the one a
conformance report cites.**

- `conformance-vectors-v1.{cbor,diag}` → `conformance-vectors.{cbor,diag}`.
- `ENTITY-CBOR-ENCODING` Appendix E amended: the citation rule no longer names a corpus version.
  §E.1's fixture reference, §E.3's load step, and §E.5's report rule now cite the corpus by name and
  the artifact by sha256.

**Why this half landed nine days after the crypto-agility half.** The de-versioning proposal scoped
the rule change to `GUIDE-CONFORMANCE` §5.1 and did not notice that **`ENTITY-CBOR-ENCODING`
Appendix E states the same rule independently, normatively, in a different repo's core spec.**
Renaming the artifact while §E still required *"cite the version of `conformance-vectors-v{N}.cbor`"*
would have left a live core `[MUST]` demanding a form that no longer existed. The ECF half waited for
the amendment that covers §E; the crypto-agility half, which no core spec named, did not have to.

That is the whole reason this corpus stayed stamped for nine days while `spec corpus` reported the
error, and it is recorded here rather than in the spec because a spec is not a log.

## Vector history prior to de-versioning

| When | Change |
|---|---|
| 2026-07-12 | **69 → 71.** `nested.5` and `nested.6` added (F29/F30) — CBOR head-length boundaries, on the path of every encode. The filename did not move, which is the concrete case against version stamps |
| — | Earlier history predates the byte-pin and is not reconstructible from artifacts; treat the 2026-07-12 sha as the first firm anchor |

**Consumers that vendor this corpus** must re-vendor against the new name. A vendored copy under the
old filename does not merely go stale — it makes the vendor gate report `vendor-unmatched`, which is
*could-not-look*, not a pass. Verify by sha256, never by filename.
