# entity-core-protocol-asm-arm64 — build interface (thin make over the aarch64 cross `as` +
# cc-driver, run under qemu-user). First ISA port off protocol-generator/asm-x86_64.
#
# Runs inside containers/asm-arm64-toolchain (fedora:43 + aarch64 cross binutils/gcc + the
# aarch64 glibc sysroot + qemu-user-static-aarch64). The FFI target libentitycore_codec.so is
# CROSS-BUILT for aarch64 into build-aarch64/ (see the `codec` target) and reached through the
# mounted /work tree — NOT baked into the image. All builds are offline (--network=none).
#
# Verbs:
#   make codec       — cross-build the aarch64 libentitycore_codec.so (the FFI×ISA cost).  [S1]
#   make ffi-smoke   — de-risk the aarch64 asm→C-ABI bridge (ec_sha256 KAT) under qemu.  S1/S2 seam.
#   make host        — the live peer executable (aarch64 ELF, run under qemu).             [S3]
#   make clean

AS      := aarch64-linux-gnu-as
CC      := aarch64-linux-gnu-gcc          # LINK DRIVER only (crt0 + __libc_start_main). No C compiled.
QEMU    := qemu-aarch64-static
SYSROOT := /usr/aarch64-redhat-linux/sys-root/fc43
ASFLAGS := -g -Isrc
# -no-pie: hand-authored asm uses absolute/PC-relative addressing (A-ASM-001, adrp/:lo12:).
LDFLAGS := --sysroot=$(SYSROOT) -no-pie

# The codec C-ABI, cross-built for aarch64. Overridable; defaults relative to this peer dir.
CODEC_SRC ?= $(abspath ../../ffi-generator/c-abi/entity-core-codec-ffi-c)
CODEC_DIR ?= $(CODEC_SRC)/build-aarch64

# Every file the codec compiles from -- DERIVED with `find`, never a hand-listed
# set, because a second copy of a dependency list is a second thing that can
# drift.  Without these prerequisites the rule below is a BARE file target, so
# make runs it only when the .so is ABSENT and a codec source change never
# reaches this peer: that is how two ISA peers shipped a 2026-07-15 codec.
CODEC_DEPS := $(shell find $(CODEC_SRC)/src $(CODEC_SRC)/include \
                          $(CODEC_SRC)/CMakeLists.txt -type f 2>/dev/null)

INC_DIR   ?= $(abspath ../../ffi-generator/c-abi/spec)
CODEC_LDFLAGS := -L$(CODEC_DIR) -lentitycore_codec -Wl,-rpath,$(CODEC_DIR)

SRC := src
OBJ := build
BIN := bin

$(OBJ) $(BIN):
	mkdir -p $@

# -- assemble rule ------------------------------------------------------------
$(OBJ)/%.o: $(SRC)/%.s | $(OBJ)
	$(AS) $(ASFLAGS) -o $@ $<

# -- codec (cross-build the aarch64 .so) --------------------------------------
.PHONY: codec
codec: $(CODEC_DIR)/libentitycore_codec.so
$(CODEC_DIR)/libentitycore_codec.so: $(CODEC_DEPS)
	cmake -S $(CODEC_SRC) -B $(CODEC_DIR) \
	  -DCMAKE_TOOLCHAIN_FILE=$(CODEC_SRC)/aarch64-cross-toolchain.cmake \
	  -DCMAKE_BUILD_TYPE=Release
	cmake --build $(CODEC_DIR) --target entitycore_codec -j4

# -- ffi-smoke (de-risk) ------------------------------------------------------
.PHONY: ffi-smoke
ffi-smoke: $(BIN)/ffi-smoke codec
	@QEMU_LD_PREFIX=$(SYSROOT) LD_LIBRARY_PATH=$(CODEC_DIR) $(QEMU) $(BIN)/ffi-smoke

$(BIN)/ffi-smoke: $(OBJ)/ffi_smoke.o | $(BIN)
	$(CC) $(LDFLAGS) -o $@ $< $(CODEC_LDFLAGS)

# -- host (live peer) ---------------------------------------------------------
HOST_OBJS := $(OBJ)/host.o $(OBJ)/dispatch.o $(OBJ)/cbor.o $(OBJ)/typestore.o
# macros.s is an .include (not a translation unit); changing it must rebuild all objs.
$(OBJ)/host.o $(OBJ)/dispatch.o $(OBJ)/cbor.o: $(SRC)/macros.s

.PHONY: host
host: $(BIN)/host
$(BIN)/host: $(HOST_OBJS) codec | $(BIN)
	$(CC) $(LDFLAGS) -o $@ $(HOST_OBJS) $(CODEC_LDFLAGS)

# -- peers-scope-test (§5.2 `peers` grant dimension accept + reject paths) ----------------
# The conformance oracle has zero vectors for the `peers` dimension (see
# protocol-generator/shared/findings/peers-grant-dimension-oracle-gap.md), so
# this drives derive_handler/grant_scope_ok directly against hand-encoded CBOR fixtures — no
# FFI/.so link needed (dispatch.o's unrelated externs are stubbed in the test file itself).
.PHONY: peers-scope-test
peers-scope-test: $(OBJ)/dispatch.o $(OBJ)/cbor.o | $(BIN)
	$(CC) $(LDFLAGS) -O0 -o $(BIN)/peers-scope-test tools/peers-scope-test.c $(OBJ)/dispatch.o $(OBJ)/cbor.o
	QEMU_LD_PREFIX=$(SYSROOT) $(QEMU) $(BIN)/peers-scope-test

# -- pd2-test (§1.4 PD-2 gate on the outbound sub-dispatch seam — the 0.8.2.31 sweep, R16) -------
# THE ONLY THING THAT MEASURES THE RULE: the defect it guards is wire-invisible (§6.8), so no
# census number moves if this is deleted. Drives dispatch.o + cbor.o in-process under qemu against
# the REAL cross-built codec (hashes, Ed25519, peer ids) — capability chains need real signatures.
# Exits non-zero on any failed case and prints `pd2-test: CASES <n>`; run-s2.sh holds that count
# to a floor (recipe C10: an exit code catches a BROKEN case, only a floor catches a DELETED one).
.PHONY: pd2-test
pd2-test: $(OBJ)/dispatch.o $(OBJ)/cbor.o codec | $(BIN)
	$(CC) $(LDFLAGS) -O0 -I$(INC_DIR) -o $(BIN)/pd2-test tools/pd2-test.c $(OBJ)/dispatch.o $(OBJ)/cbor.o $(CODEC_LDFLAGS)
	QEMU_LD_PREFIX=$(SYSROOT) LD_LIBRARY_PATH=$(CODEC_DIR) $(QEMU) $(BIN)/pd2-test

.PHONY: clean
clean:
	rm -rf $(OBJ) $(BIN)
