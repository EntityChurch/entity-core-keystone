"""Materialized entity + protocol envelope (§1.1, §3.1, §3.4).

An :class:`Entity` is the materialized ``{type, data, content_hash}`` triple.
The content_hash covers ONLY ``{type, data}`` (§1.1); the wire form carries it
as a third field so entities are self-describing across serialization (§3.1).

``data`` is an ARBITRARY ECF value — NOT necessarily a dict (A-JAVA-010).  The
value tree is the S2 codec's native tree: ``None / bool / int / float / str /
bytes / list / dict``, with byte-string map keys carried as
:class:`entity_core.ByteKey` so they encode as CBOR major type 2.

Field accessors (``field`` / ``text`` / ``bytes_`` / ``uint`` / ``sub_entity``)
return ``None`` (or a sentinel) when ``data`` is not a map or the key is absent,
so a handler never crashes on a malformed inbound entity (§4.9 no-crash).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .. import _cbor
from ..content_hash import content_hash

#: ecfv1-sha256 floor: a content_hash is the 1-byte format code 0x00 followed by
#: the 32-byte SHA-256 digest (33 bytes total).
FORMAT_ECFV1_SHA256 = 0


class BadEntityError(Exception):
    """A STRUCTURALLY malformed wire entity or envelope: a missing or ill-typed
    ``type``, an absent ``data``, a non-map root, an ``included`` key that is not a
    byte string at all.

    These are bytes that never become an Envelope, which is §4.11's framing arm:
    ``400 invalid_request``.  :class:`HashMismatchError` is the OTHER cause and takes
    a different code — see there.
    """


class HashMismatchError(BadEntityError):
    """A §1.8 / §3.1 RESOLUTION-INTEGRITY failure: an entity whose carried
    ``content_hash`` is not ``content_hash({type, data})``, or an ``included`` entry
    whose MAP KEY does not bind to the entity filed under it.

    §5.2a pins this arm: *"A peer that refuses at the decode boundary MUST answer
    ``400 hash_mismatch`` ``[MUST]`` (mood corrected 0.8.2.24)"*, and in the same
    breath *"``400 non_canonical_ecf`` is NOT conformant here ``[MUST]``"*.  That code
    is ``ENTITY-CBOR-ENCODING`` §6.3's, for a CBOR tag-policy violation, and a
    mis-keyed ``included`` entry carries no tag: its encoding is canonical, what is
    false is the claim the KEY makes, and the remedy ``non_canonical_ecf`` selects
    (*re-encode*) sends an honest caller to the wrong layer.  This peer answered
    ``non_canonical_ecf`` for every decode-boundary refusal until 0.8.2.24 — measured
    on the wire, ``arc-probe`` B1/B2.

    A SUBCLASS of :class:`BadEntityError` rather than a sibling, so every existing
    ``except BadEntityError`` site keeps its behaviour; the classifier that maps a
    refusal to a code tests this type FIRST, which is the whole point of the split.
    """


class UnsupportedHashFormatError(BadEntityError):
    """A ``content_hash`` or ``included`` key under a format code this peer does not
    run (§1.2; §4.11's row): ``400 unsupported_content_hash_format``, decided before any
    recompute — nothing was mis-hashed, the address names an algorithm we do not run."""


# ── how a system/hash reads (§1.2, §4.11 "within hash format, malformed wins") ─────
HASH_OK = "ok"
HASH_MALFORMED = "malformed"      # does not decode: empty, truncated varint, empty digest
HASH_UNRUN = "unrun"              # decodes, under a format this peer does not run
HASH_WRONG_WIDTH = "wrong_width"  # a format this peer runs, at the wrong length


def classify_hash(h: Any) -> str:
    """Classify a ``system/hash`` value. Only ``0x00`` (ecfv1-sha256, 32-byte digest)
    is run here."""
    from .._varint import decode_varint

    if not isinstance(h, (bytes, bytearray)):
        return HASH_MALFORMED
    h = bytes(h)
    try:
        code, n = decode_varint(h)
    except Exception:  # noqa: BLE001 — truncated / non-minimal varint
        return HASH_MALFORMED
    if n >= len(h):
        return HASH_MALFORMED
    if code != FORMAT_ECFV1_SHA256:
        return HASH_UNRUN
    if len(h) != n + 32:
        return HASH_WRONG_WIDTH
    return HASH_OK


def _wire_entity_shape(v: Any) -> bool:
    """§3.1's closed wrapper + core/entity's test: an entity map directly in a frame's
    envelope holds exactly ``type`` (non-empty text), ``data`` and ``content_hash``
    (a byte string), and nothing else."""
    if not isinstance(v, dict) or len(v) != 3:
        return False
    t = v.get("type")
    return (isinstance(t, str) and t != "" and "data" in v
            and isinstance(v.get("content_hash"), (bytes, bytearray)))


@dataclass(frozen=True, slots=True)
class Entity:
    """A materialized entity: declared type, arbitrary-ECF data, content_hash.

    ``hash`` is the 33-byte content_hash (format byte 0x00 ‖ 32-byte SHA-256)
    computed over the canonical ECF of ``{type, data}``.
    """

    type: str
    data: Any
    hash: bytes

    # ── construction ─────────────────────────────────────────────────────────
    @staticmethod
    def make(entity_type: str, data: Any) -> "Entity":
        """Materialize an entity, computing its ecfv1-sha256 content_hash."""
        h = content_hash(entity_type, data, FORMAT_ECFV1_SHA256)
        return Entity(type=entity_type, data=data, hash=h)

    def content_hash_holds(self) -> bool:
        """Whether ``hash`` IS this entity's content hash (§1.1 / §3.1).

        ``Entity`` is a plain dataclass, so nothing stops a caller from building one whose
        carried ``hash`` names another entity (``Entity(type, data, hash=other)``,
        ``dataclasses.replace(e, hash=other)``), or from mutating ``data`` after
        :meth:`make`.  The store refuses both (see :meth:`Store.put_entity`): it is keyed
        by content hash and read by the authority path, so filing an entity under a hash
        it does not have would let in-process code answer for someone else's grantee.

        The hash is RECOMPUTED under the format code it declares; a code this peer cannot
        compute (only ``0x00`` today), or a hash that is not a well-formed ``system/hash``,
        does not hold.
        """
        from .._varint import decode_varint

        h = self.hash
        if not isinstance(h, (bytes, bytearray)) or len(h) == 0 or not isinstance(self.type, str):
            return False
        try:
            format_code, _n = decode_varint(bytes(h))
        except Exception:  # noqa: BLE001 — malformed prefix: it does not hold
            return False
        if format_code != FORMAT_ECFV1_SHA256:
            return False
        try:
            return content_hash(self.type, self.data, format_code) == bytes(h)
        except Exception:  # noqa: BLE001 — data that cannot be ECF-encoded has no hash
            return False

    # ── data-map field accessors (data is an arbitrary ECF value) ────────────
    def field(self, key: str) -> Any:
        """Return the value at ``key`` in the data map, or ``None``."""
        if not isinstance(self.data, dict):
            return None
        return self.data.get(key)

    def text(self, key: str) -> str | None:
        v = self.field(key)
        return v if isinstance(v, str) else None

    def bytes_(self, key: str) -> bytes | None:
        v = self.field(key)
        return bytes(v) if isinstance(v, (bytes, bytearray)) else None

    def uint(self, key: str) -> int | None:
        v = self.field(key)
        # bool is an int subclass — exclude it.
        if isinstance(v, bool):
            return None
        return v if isinstance(v, int) and v >= 0 else None

    def sub_entity(self, key: str) -> "Entity | None":
        """Decode a nested entity (a map with type/data/content_hash) at key."""
        v = self.field(key)
        if not isinstance(v, dict):
            return None
        try:
            return entity_of_cbor(v)
        except BadEntityError:
            return None

    def sub_entities(self, key: str) -> "list[Entity] | None":
        """Decode an ARRAY of nested entities at key.

        GUIDE-CONFORMANCE §7a.1's ``reentry_granters`` / ``reentry_cap_signatures`` are
        plural carriers [0.8.2.19] — arrays, with the single-granter case an array of
        one.  ``None`` means the key is absent or is not a list; an array whose members
        do not all decode is a MALFORMED carrier and is also ``None``, never a silently
        shorter list, because the caller's all-or-none test would then read a partial
        credential as a complete one.
        """
        v = self.field(key)
        if not isinstance(v, list):
            return None
        out: list[Entity] = []
        for item in v:
            if not isinstance(item, dict):
                return None
            try:
                out.append(entity_of_cbor(item))
            except BadEntityError:
                return None
        return out

    # ── wire form: an entity carries its content_hash ────────────────────────
    def to_cbor(self) -> dict:
        """Serialize to the wire map ``{type, data, content_hash}``."""
        return {"type": self.type, "data": self.data, "content_hash": self.hash}


def entity_of_cbor(m: Any) -> Entity:
    """Parse a wire entity map, recompute the hash from ``{type, data}`` and
    validate it against the carried ``content_hash`` (§1.8 fidelity:
    validate-before-trust — the recomputed hash is trusted, not the wire bytes).
    """
    if not isinstance(m, dict):
        raise BadEntityError("entity is not a map")
    typ = m.get("type")
    if not isinstance(typ, str):
        raise BadEntityError("entity missing text type")
    if "data" not in m:
        raise BadEntityError("entity missing data")
    e = Entity.make(typ, m["data"])
    carried = m.get("content_hash")
    if isinstance(carried, (bytes, bytearray)) and classify_hash(carried) == HASH_UNRUN:
        # §1.2: a code in an address this peer does not run is named, never recomputed.
        raise UnsupportedHashFormatError("content_hash under a format this peer does not run")
    if isinstance(carried, (bytes, bytearray)) and bytes(carried) != e.hash:
        # Resolution integrity, not structure: 400 hash_mismatch (§5.2a, §4.11).
        raise HashMismatchError("content_hash mismatch (§1.8)")
    return e


# ── envelope (§3.1) ──────────────────────────────────────────────────────────
class Included(dict):
    """The envelope's included-entity set, keyed by content_hash (hex str)."""

    def get_by_hash(self, h: bytes | None) -> Entity | None:
        if h is None:
            return None
        return self.get(bytes(h).hex())

    def add(self, e: Entity) -> None:
        self[e.hash.hex()] = e


@dataclass(frozen=True, slots=True)
class Envelope:
    """The wire envelope ``{root, included}`` (§3.1)."""

    root: Entity
    included: Included

    @staticmethod
    def of(root: Entity, *included: Entity) -> "Envelope":
        inc = Included()
        for e in included:
            inc.add(e)
        return Envelope(root=root, included=inc)

    def name(self) -> bytes:
        """§3.3's name of an envelope, a response's ``request``: SHA-256 over the ECF
        array ``[root.content_hash, every included key in ECF §1.3 order (encoded length
        first, then bytewise)]``, as a ``system/hash`` under ``0x00``. It reuses the
        hashes the envelope carries; one function for the caller (over the envelope it
        writes) and the responder (over the envelope it received)."""
        import hashlib

        keys = sorted((bytes(e.hash) for e in self.included.values()), key=lambda k: (len(k), k))
        pre = _cbor.encode([bytes(self.root.hash), *keys])
        return b"\x00" + hashlib.sha256(pre).digest()

    def to_cbor(self) -> dict:
        from .. import ByteKey  # byte-string map keys (major type 2)

        inc = {ByteKey(bytes.fromhex(k)): e.to_cbor() for k, e in self.included.items()}
        # §3.1: an `included` with no entries is written ABSENT — absent and empty are
        # one fact with one spelling. A frame carrying nothing beside its root (a
        # connect operation, any unauthored request) is `{root}` alone.
        if not inc:
            return {"root": self.root.to_cbor()}
        return {"root": self.root.to_cbor(), "included": inc}


def envelope_of_cbor(m: Any) -> Envelope:
    """Parse a FRAME's envelope map — the receive boundary after the whole-frame
    canonical decode — refusing, cause-major (§4.11's order):

    * the closed wrapper (§3.1): ``root`` and, only with entries, ``included``, nothing
      else; every entity map directly in it exactly ``type``/``data``/``content_hash``
      (``type`` non-empty text, ``content_hash`` bytes) -> :class:`BadEntityError`;
    * hash format over every ``content_hash`` and ``included`` key, malformed winning
      over unsupported -> :class:`BadEntityError` / :class:`UnsupportedHashFormatError`;
    * the root's binding, then the ``included`` key bindings -> :class:`HashMismatchError`.

    What passes is an envelope :meth:`Envelope.name` identifies (§3.3). A
    ``system/envelope`` held inside ``data`` is content and is never parsed here.
    """
    if not isinstance(m, dict):
        raise BadEntityError("envelope is not a map")
    root_c = m.get("root")
    has_inc = "included" in m
    inc_c = m.get("included")
    if "root" not in m or len(m) != 1 + int(has_inc) or not _wire_entity_shape(root_c):
        raise BadEntityError("the wire wrapper is not closed (§3.1)")
    if has_inc and (not isinstance(inc_c, dict) or len(inc_c) == 0):
        raise BadEntityError("included is present only with entries (§3.1)")
    pairs = list(inc_c.items()) if has_inc else []
    for key, val in pairs:
        if not isinstance(key, (bytes, bytearray)) or not _wire_entity_shape(val):
            raise BadEntityError("an included entry is not an entity under a byte-string key")
    hashes = [root_c["content_hash"]]
    for key, val in pairs:
        hashes += [key, val["content_hash"]]
    verdict = None
    for h in hashes:
        c = classify_hash(h)
        if c in (HASH_MALFORMED, HASH_WRONG_WIDTH):
            verdict = "malformed"
        elif c == HASH_UNRUN and verdict is None:
            verdict = "unrun"
    if verdict == "malformed":
        raise BadEntityError("a content_hash or included key does not decode")
    if verdict == "unrun":
        raise UnsupportedHashFormatError("a content_hash or included key under an unrun format")
    root = entity_of_cbor(root_c)
    included = Included()
    for key, val in pairs:
        e = entity_of_cbor(val)
        if bytes(key) != e.hash:
            # §3.1 key != content_hash — §1.8's resolution-integrity obligation; §5.2a's
            # code for this arm is hash_mismatch.
            raise HashMismatchError("included key != content_hash (§3.1)")
        included.add(e)
    return Envelope(root=root, included=included)


def encode_envelope(env: Envelope) -> bytes:
    """Encode an envelope to canonical ECF bytes."""
    return _cbor.encode(env.to_cbor())


def decode_envelope(payload: bytes) -> Envelope:
    """Decode canonical ECF bytes into an :class:`Envelope`."""
    return envelope_of_cbor(_cbor.decode(payload))
