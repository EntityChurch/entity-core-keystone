package peer

import (
	"encoding/hex"
	"testing"
)

// type_registry_hashes_test.go — expected content_hash (sha256 digest hex) of
// each V7 §9.5 floor type, from the canonical type-registry-vectors (the S8
// golden-file drift target; verbatim ECF of the cross-blessed render). The peer
// renders each type from its OWN model and must reproduce these byte-for-byte.
var floorTypeHashes = map[string]string{
	"primitive/any":            "a004560007aac36b04c7af4be3c2bccd25cedb8b0a5aa87546aad284915e4268",
	"primitive/bool":           "1557fd1ac85235584214bfd9a38c41491ac7ff300098014f9ab94cf73a9b8701",
	"primitive/bytes":          "5044238b9e9fd06227da527366edf486ee52721ba7c4b4e197c818c24c091383",
	"primitive/float":          "9d2e3fcb0885a46f2b3dc7873fffac11fbd09831b62d4f1c67d28859993e1088",
	"primitive/int":            "eac87408aa4c42f5808409ec4ab39e32f5d3103216e0efe020f66d39c638db7f",
	"primitive/null":           "65bf4034c5ea3b53e290bcac0cb106e4f200ea415a6da7f9f3fe1b1ee3a134a9",
	"primitive/string":         "6bc8d94c120bc69edbbbb38dc7b6d27022fbd204e0a0e1962689e92f15253849",
	"primitive/uint":           "659fb438153f98f9f7c5ab5e5e57c1d86a5e94b4bd5b50e9f08a0fb135c20c9e",
	"entity":                   "493669446020013dc15b78c55349765a6d39a797f584df617f48ab3c757d4bec",
	"core/entity":              "fd0582910fa8e619da587ca133d69b63cb5db3efcdf7895c858b07f803262e89",
	"core/envelope":            "27d7947fffe1a3b238c97fb38dc30054d5ee3685cf5e76e097588c01bab618f7",
	"system/envelope":          "90525ea5c11bfbb7b7c7238593ac9b7c564600e17463a5e36c46294c7dee65a5",
	"system/protocol/envelope": "8112fdcbdeb0d7c79dd2972ddb688910830e8eba89d9a4de78fe66351a7e84b8",
	"system/hash":              "cf4d3c3a47506f1229b640841e259862150eacefd432e6030bf77a4be2e6671f",
	// arch -27-a §3.2's three ruled core rows (2026-11-27), each equal to the oracle's render of
	// the spec's block (go 14ac2151's type_system_*_match "local" hash):
	// no `peer_id` (NATIVE §10.1 [MUST]); with it, 47772b56…f322.
	"system/peer":    "fea300f94cf967a54bbabec15a7c3484c2de197f4df7944acb1494c729a4c553",
	"system/peer-id": "1f12324501d421abaa53c39786526560b94ecded1c532bdbf42c322a1cc203e0",
	// Proposal C DRAFT 5 item 7a: `algorithm` removed. THIS PEER'S RENDER, not a shared
	// corpus vector (none carries it yet); with `algorithm` it was a15f82c8…7024 (corpus).
	"system/signature": "7f2fdbed6e49e3fc43fa9081f8305fa9245028d769a5fba629b514d9d262001c",
	// The three connect types are THIS PEER'S OWN RENDER of ENTITY-NATIVE-TYPE-SYSTEM
	// 4.7 (§9.2, §9.3, the session-proof paragraph; core 0.8.3.26 §3.8), not shared
	// corpus vectors (none carries them yet); they are diffed against the oracle's at
	// the re-pin. Their pre-0.8.3.26 corpus values were 659b8253…46b8 (authenticate)
	// and 5c107209…0620 (hello). session-proof + K-1 `channel` and K-2 `declarations`
	// (both optional, as go 03e8b27 types them; A-79): was f5a4482d…4e79 before them.
	// The carry: execute + `expires_at`, `once` (optional; was 71dd3207…da77);
	// execute/response + `request` (system/hash, optional; was abb33f58…eb5).
	// K-29-1 AL-7: execute + `audience` (system/peer-id, optional; was 19c7f122…4ed3);
	// hello and authenticate + `once_max_ms` (primitive/uint, optional; were 71cc75da…79f3
	// and c3b51a03…4371).
	// The fold (core 0.8.3.27 §3.8, ENTITY-NATIVE-TYPE-SYSTEM 4.8): session-proof's
	// `channel` and `declarations` REQUIRED (was 251c1e50…4335, both optional).
	// 0.8.3.40 (`once` leaves the core, TYPE-SYSTEM 4.12): hello and authenticate lose
	// `once_max_ms` and return to their pre-AL-7 values, each equal to the oracle's render
	// at go 934d066e (with it they were 5fc0a6a1…7398 and 83872d91…0652).
	"system/protocol/connect/authenticate":  "c3b51a031e0221a47f27c2152021b67f89a86f8a44cd8f030d413e9f35094371",
	"system/protocol/connect/hello":         "71cc75da358929728f72d1dd1b36e5e330e63075e23e853bf15034efcb7979f3",
	"system/protocol/connect/session-proof": "2a6b5a26086c55074ee63727b1232a29305f4e728ae5afa816223a33ebf922cd",
	// Core §3.3's `{code, message?}`, equal to the oracle's render of the spec's block (go
	// 14ac2151); with EXTENSION-CONTINUATION's `rejected_marker` it was 5b20c13a…9e5e (corpus).
	"system/protocol/error":                 "9d4fd215bfd959da470a072326125e9ce90211a39ecaf4c0adfdf63349c1d5a7",
	// EXTENSION-DURABILITY retired (architecture, 2026-11-17): `durability_request` and
	// `durability` removed from execute and its response. THIS PEER'S RENDER, confirmed by the
	// oracle's type_system_protocol_execute{,_response}_match; with the fields they were
	// 43e08459…3921 and 10774ace…3d02.
	// 0.8.3.40: `once` removed, equal to the oracle's render at go 934d066e (with it,
	// 0168a521…ca38).
	"system/protocol/execute": "002dedb60f351934055a460a9983f262ab6e53036bd45196b683d4a77775f7a3",
	// arch -27-a §3.2's three ruled core rows (2026-11-27), each equal to the oracle's render of
	// the spec's block (go 14ac2151's type_system_*_match "local" hash):
	// + `budget_consumed` (primitive/uint, optional, core §3.3); without it, 5dc73695…15c2.
	"system/protocol/execute/response": "defe1d0dc4513a61c6d23e8a42bdcfb73cadda556a4613d10adac1f864fd7a3c",
	"system/protocol/resource-target":  "dcbda85691f9fe9c85421068f4697894169c6f1419da340093d6e2cd6d213ebe",
	"system/capability/grant":          "fbfe941a08e468872bdb6fa88cd546dffca04381f3e2b87b4b101b3585f3a4f3",
	"system/capability/grant-entry":    "2589e2924c1690352c431d426799f0207ab7a61116a7360cae441fd7e85aa86e",
	"system/capability/id-scope":       "bd127df1776263903dacb7cc4abafccfc534890fe2dfef4e6ca538aed0605430",
	"system/capability/path-scope":     "c0a10ccd0ce83fc26042fccd1f8323cc1235a36630b3a5dd8827233717f5705d",
	"system/capability/request":        "ed632487bd13c3bd7d4fa1aab52c45c9392efc81784769f51d92d793d2eec8bc",
	// The CORPUS vector again (type-registry-vectors.diag): revision 13 withdrew the
	// marker's `expires_at` (with it, revision 12, this peer rendered 7eabc485…cf5b).
	"system/capability/revocation":         "959ece5551c92f303fda84e8cf9025030eb0f9229e5f107e9d350fa898945584",
	"system/capability/revoke-request":     "fc7e38519508a5545c68ec7d05f7bdfbff25937bd41a8841660a6fb8056d990c",
	"system/capability/delegate-request":   "4bbde1cc47eeafb1c5dc5c5421d1575da6e4e776ef233505d55cee0a07228ef5",
	"system/capability/delegation-caveats": "21782403f0fd2200e91f4617b6131dededbb8791e579a271ac16697deb1af00c",
	// Revision 14 S-15: + `expires_at`, `minted_under` (optional; B C-10 renamed
	// `parent`). THIS PEER'S RENDER, NOT a shared corpus vector (none carries it). With
	// `parent` (revision 14 to 2026-10-15) the entry was fd7e1f50…0482, and the token
	// (without `minted_under`) a5e7ebbd…0d6b, the landed corpus vector. The landed
	// 0.8.3.25 policy-entry corpus vector, without either, is 35b8798e…c4e7.
	"system/capability/policy-entry": "37895a0df581ee2058eb3e5343376e1cb3894c1d397891c4f95a90290e97516c",
	"system/capability/token":        "a2e9d1c469303a0e8feab99971dee3287e1ca3d2b87401702798aa873a4fd960",
	// The landed-0.8.3.25 vector again (revision 12 withdrew `audience`; with it, revisions
	// 6–11, this peer rendered 71a893c9a1a72e6af0279dcbca60f0d4a392f136ad87f12ecb6adead23a77ac6).
	"system/capability/multi-granter": "3b9cd006790e7ed5d8188c4382855e7e02712c7354afcc7da84f1a90c8304079",
	// -E E2a (§3.7's blocks are the home): + `constraint_keys` on system/handler, and the
	// manifest as its block states it (no `extends`, `pattern` optional, + `constraint_keys`);
	// each equal to the oracle's render of the spec's block at go 92d8350d (was dd2302c2…9935
	// and cae7ff32…e2e7).
	// -J (core 0.8.4.13 §3.7): + `expression` (system/hash, optional); equal to the type
	// floor rendered from the 0.8.4.13 text (was ff85b74c…1719).
	"system/handler":                  "580b25a301788f341c39355fe73bc437b75f6969aca52271f622cbc4e12c7c25",
	"system/handler/interface":        "a8b9f03f9692f9b39a1040dd2139afcf8a49b3746719ae5681a1dbd32f7e621a",
	"system/handler/manifest":         "c4b837b77021974766bf7b96b554a553919816ecc431b71914927df577e971e9",
	"system/handler/operation-spec":   "60c6ae4d8e3291c0eba09b50a14c4679d6ed6204893fbedc4b6b0127a74dc32d",
	"system/handler/register-request": "6384eb7c00d06bd22a75191a65a2a0cd539990e1490603595ddb85a7f8ea913e",
	"system/handler/register-result":  "f4e20788e43753f356539ffbddb17da196717f35d04f15505b1c398b77607b85",
	"system/tree/get-request":         "f38687ad529b885e02c09cc90e9a79f861821b6fe2e9bcd4ba98dec6339039fb",
	"system/tree/put-request":         "1eb650144f38ae6d47c05664f423ed81d237736f2b27c237132a1c4773af0634",
	"system/tree/listing":             "c920fba05dbddf8df99175027dd07b1ee47879b7890ffd9add37569ebed435b1",
	"system/tree/listing-entry":       "309bef6b57c8b3c0e70b85ca5d17736463a1e6f7c057d7d5d8e1f53aec3ca45f",
	"system/tree/path":                "48ceb85457e159ffe9a04afe3aa4d499d134a7c2b15f24bb717d0425a2f99317",
	"system/type":                     "67868ab380a2c75bce6e9bbc3cd8578c209413033f4d0f6f85aee6607a3d791c",
	"system/type/field-spec":          "e1bcd07acba25fd304df0638b5ddb4576304d2a50a14e7d8930693f5c1f2a8e6",
	"system/type/name":                "4b09ba68d27307dbc28bdbf832d7b4a1320fc5f7eabd607b515f72a72e7a0862",
	// Core 0.8.4.11 §3.11's block (K-08r-1): + `chain_depth` (primitive/uint, optional).
	// THIS PEER'S RENDER of the spec's block, not the corpus vector (the corpus is a harvest
	// of one implementation's registry; its CHANGELOG 2026-11-27 moved the measure to the
	// block). Re-derived by an independent ECF encoding of the block; without `chain_depth`
	// it was cd0b0a87…422d (corpus).
	"system/bounds":          "af53b40263acc7eb6ec66237cc7bfc3a82da24ba18e11443e1a43fba836af05e",
	"system/resource-limits": "a506c55bda1df601290c11700a2b6321f3032ec6f0dcbded64b82cfeda608bd1",
	// arch -27-a §3.2's three ruled core rows (2026-11-27), each equal to the oracle's render of
	// the spec's block (go 14ac2151's type_system_*_match "local" hash):
	// `operation` optional (core §3.11, NATIVE §10.7); required, dd3caa62…a70c.
	"system/delivery-spec":   "dd6866ff29054b5cb22e4f39e705f6a60d0a4002cc0c379373659b2a99714e1e",
	"system/deletion-marker": "e165826008b460b1dc812e3a592621df068490aa8edf4a4cfb104e721c7e342f", // F354: `"fields": {}` as NTS §4.9 writes it (-C Am. 5 row 57); was 2a887a7e… (fields omitted)
}

// TestCoreTypeRegistryByteIdentical renders every §9.5 floor type from the
// in-code model and asserts its content_hash (sha256 digest, the trailing 32
// bytes after the 0x00 format byte) is byte-identical to the canonical
// type-registry vectors. This is the S8 golden-file gate: a divergence means a
// field shape (key set, optional flag, carrier, layout) drifted from the floor.
func TestCoreTypeRegistryByteIdentical(t *testing.T) {
	defs := coreTypeDefs()
	if len(defs) != 54 {
		t.Fatalf("core type floor = %d, want 54 (§9.5, 0.8.3.26)", len(defs))
	}
	if len(floorTypeHashes) != 54 {
		t.Fatalf("floor hash table = %d, want 54", len(floorTypeHashes))
	}
	seen := map[string]bool{}
	for _, td := range defs {
		want, ok := floorTypeHashes[td.name]
		if !ok {
			t.Errorf("%s: not in the floor hash table", td.name)
			continue
		}
		seen[td.name] = true
		e := td.entity()
		// e.Hash = 0x00 format byte ‖ 32-byte SHA-256 digest.
		if len(e.Hash) != 33 || e.Hash[0] != 0x00 {
			t.Errorf("%s: unexpected content_hash framing %x", td.name, e.Hash)
			continue
		}
		got := hex.EncodeToString(e.Hash[1:])
		if got != want {
			t.Errorf("%s: content_hash mismatch\n  got  %s\n  want %s", td.name, got, want)
		}
	}
	for name := range floorTypeHashes {
		if !seen[name] {
			t.Errorf("%s: in hash table but not rendered by coreTypeDefs()", name)
		}
	}
}
