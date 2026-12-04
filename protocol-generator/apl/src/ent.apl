⍝ entity-core-protocol-apl — src/ent.apl (materialized entity {type,data,content_hash}).
⍝
⍝ A materialized entity (§1.1, §3.4) is a 4-element nested array
⍝   (present typeString dataValue hashBytes)
⍝ over the S2 value model. `present` (0|1) is the absent sentinel (A-APL-011 — an empty
⍝ type/data is a real wire value, so presence is an explicit cell, never inferred). The
⍝ content_hash covers ONLY {type,data} (§1.1) and is computed by the audited C-ABI floor
⍝ (0x00 varint || SHA-256(ECF({type,data}))) via entity.apl's ContentHash. The WIRE form
⍝ (EntToCbor) carries it as a third field; on decode (EntOfCbor) it is RECOMPUTED and
⍝ verified (§1.8 fidelity — trust the recompute, not the wire bytes).
⍝
⍝ →-branch tradfns for the stateful builders/readers (A-APL-012).

⍝ ── accessors (dfns) ──
EntPresent←{1⊃⍵} ⋄ EntType←{2⊃⍵} ⋄ EntDataV←{3⊃⍵} ⋄ EntHash←{4⊃⍵}
EntAbsent←0 '' (EV_ABSENT ⍬)(⍬)

⍝ the data as a MAP view (itself if a map, else the empty map — so field reads never fault).
∇Z←EntDataMap e;d
 d←3⊃e
 Z←d
 →(EV_MAP=1⊃d)/0
 Z←VMapEmpty
∇

⍝ construct a materialized entity, computing the §1.1 content_hash via the C-ABI floor.
∇Z←type EntMake dataV;h
 h←0 ContentHash(VText type)(dataV)
 Z←1(,type)(dataV)h
∇

⍝ the wire entity map {type, data, content_hash}.
∇Z←EntToCbor e;m
 m←VMapEmpty
 m←m VmPut('type')(VText 2⊃e)
 m←m VmPut('data')(3⊃e)
 m←m VmPut('content_hash')(VBytes 4⊃e)
 Z←m
∇

⍝ parse a wire entity map -> (entity rc); recompute + verify the §1.8 hash.
∇Z←EntOfCbor mv;type;data;e;carried
 Z←EntAbsent EC_DECODE_ERROR
 →(EV_MAP≠1⊃mv)/0
 →(~mv MHas'type')/0
 →(~mv MHas'data')/0
 type←mv MText'type'
 data←mv MGet'data'
 e←type EntMake data
 carried←mv MBytes'content_hash'
 →(0=≢carried)/ok
 →((33≠≢carried)∨(~carried≡4⊃e))/mism
 ok:Z←e EC_OK ⋄ →0
 mism:Z←EntAbsent EC_HASH_MISMATCH
∇

⍝ ── field reads off the data-map view ──
∇Z←e EntText key
 Z←(EntDataMap e)MText key
∇
∇Z←e EntBytes key
 Z←(EntDataMap e)MBytes key
∇
∇Z←e EntUint key            ⍝ -> (value present)
 Z←(EntDataMap e)MUint key
∇
∇Z←e EntUintState key       ⍝ -> 0 absent · 1 uint64 · ¯1 present-but-unrepresentable
 Z←(EntDataMap e)MUintState key
∇
∇Z←e EntFieldV key          ⍝ raw value at key
 Z←(EntDataMap e)MGet key
∇
∇Z←e EntSubmap key
 Z←(EntDataMap e)MSubmap key
∇

⍝ decode a nested entity carried at `key` (a wire entity map), or EntAbsent.
∇Z←e EntEntityField key;m;r
 Z←EntAbsent
 m←(EntDataMap e)MSubmap key
 →(EV_MAP≠1⊃m)/0
 r←EntOfCbor m
 →(EC_OK≠2⊃r)/0
 Z←1⊃r
∇

⍝ decode the nested entities carried in the ARRAY at `key` -> (entities isArray).
⍝
⍝ The §7a.1 plural carriers (`reentry_granters`, `reentry_cap_signatures`) are ARRAYS of
⍝ nested entity maps. This is the array-model twin of EntEntityField above, and the SECOND
⍝ RESULT IS LOAD-BEARING: it says the key was present AS AN ARRAY, which is what lets a
⍝ caller distinguish "no plural carrier, fall back to the singular spelling" from "a plural
⍝ carrier that is present and yields nothing".
⍝
⍝ THREE INDEPENDENT REJECTIONS, and one malformed shape drives only ONE of them:
⍝   absent key        -> (⍬ 0)   the caller may fall back to the singular
⍝   present, not an array -> (⍬ 0)   ditto
⍝   a member that does not decode -> (⍬ 1)   authoritative: the carrier is ABSENT
⍝
⍝ ALL-OR-NONE OVER MEMBERS, NEVER A SILENTLY SHORTER LIST. One undecodable member makes the
⍝ WHOLE carrier absent. A shorter list would drop a co-signer's identity from a K-of-N root
⍝ and refuse a quorum whose signature was actually present — and it would let the caller's
⍝ all-or-none count read a partial credential as a complete one.
⍝ (The discriminator for THAT is a one-good-plus-one-bad array: a single bad member answers
⍝ the empty list under BOTH readings, so a one-member fixture measures nothing.)
∇Z←e EntEntityList key;m;n;i;it;r;acc
 Z←(⍬)0
 m←(EntDataMap e)MArray key
 →(EV_ARRAY≠1⊃m)/0
 acc←⍬ ⋄ n←ArrCount m ⋄ i←0
 lp:→(i≥n)/ok
 i←i+1 ⋄ it←m ArrItem i
 →(EV_MAP≠1⊃it)/bad
 r←EntOfCbor it
 →(EC_OK≠2⊃r)/bad
 acc←acc,⊂1⊃r
 →lp
 ok:Z←acc 1 ⋄ →0
 bad:Z←(⍬)1
∇

⍝ ── hash helpers ──
HashEq←{(0<≢,⍺)∧(,⍺)≡,⍵}                         ⍝ both non-empty + equal (≡ is shape-safe)
HashZero←{(0=≢,⍵)∨∧/0=,⍵}
