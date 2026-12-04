# entity-core-protocol-riscv64 — build interface (thin make over the riscv64 cross `as` +
# cc-driver, run under qemu-user). THIRD ISA port; off protocol-generator/asm-arm64 (the
# generic-syscall-table sibling), NOT asm-x86_64.
#
# Runs inside containers/riscv64-toolchain (fedora:43 + riscv64 cross binutils/gcc + a Debian
# trixie riscv64 glibc+libsodium sysroot + qemu-user-static-riscv). The FFI target
# libentitycore_codec.so is CROSS-BUILT for riscv64 into build-riscv64/ (see the `codec` target)
# and reached through the mounted /work tree — NOT baked into the image. All builds are offline.
#
# Verbs:
#   make codec       — cross-build the riscv64 libentitycore_codec.so (the FFI×ISA cost).  [S1]
#   make ffi-smoke   — de-risk the riscv64 asm→C-ABI bridge (ec_sha256 KAT) under qemu.  S1/S2 seam.
#   make host        — the live peer executable (riscv64 ELF, run under qemu).             [S3]
#   make clean

AS      := riscv64-linux-gnu-as
CC      := riscv64-linux-gnu-gcc          # LINK DRIVER only (crt0 + __libc_start_main). No C compiled.
QEMU    := qemu-riscv64-static
SYSROOT := $(if $(RISCV_SYSROOT),$(RISCV_SYSROOT),/opt/riscv64-sysroot)
# -march=rv64gc: base ISA (no Zbb — byte-swap is hand-rolled in macros.s, A-RISCV-001).
ASFLAGS := -g -Isrc -march=rv64gc
# Debian is multiarch + merged-usr: -B points the link driver at the arch subdir for startfiles
# (crt1.o/crti.o/crtn.o) + the -L that resolves -lc/-lgcc_s; --dynamic-linker names the guest
# loader (resolved under QEMU_LD_PREFIX at run time). -no-pie: hand-authored absolute/PC-rel asm.
LDFLAGS := --sysroot=$(SYSROOT) \
           -B$(SYSROOT)/usr/lib/riscv64-linux-gnu \
           -L$(SYSROOT)/usr/lib/riscv64-linux-gnu \
           -Wl,--dynamic-linker,/lib/ld-linux-riscv64-lp64d.so.1 \
           -no-pie

# The codec C-ABI, cross-built for riscv64. Overridable; defaults relative to this peer dir.
CODEC_SRC ?= $(abspath ../../ffi-generator/c-abi/entity-core-codec-ffi-c)
CODEC_DIR ?= $(CODEC_SRC)/build-riscv64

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

# -- codec (cross-build the riscv64 .so) --------------------------------------
.PHONY: codec
codec: $(CODEC_DIR)/libentitycore_codec.so
# ⚠ THE SESSION LAYER IS NOT LINKED HERE, AND THAT IS A SYSROOT FACT (measured 2026-10-25).
# The codec's CMake `entitycore_codec` target links session.c (ABI §4.7, DRAFT), which needs
# libsodium's ML-KEM-768 (`crypto_kem_mlkem768_*`, libsodium >= 1.0.21). The Debian trixie
# riscv64 sysroot carries libsodium 1.0.18 (A-RISCV-003), so since session.c landed the
# stock target has FAILED TO COMPILE in every fresh tree (`#error "unexpected ML-KEM-768
# sizes"`) -- a peer that could only be built where a pre-session .so happened to survive
# from an earlier build. This peer calls NO ec_session_* entry point (it is not an M1
# row), so the rule builds the codec's OWN core_obj + ed448_obj object libraries from the
# same CMake project (same sources, same flags) and links the shared object from those plus
# the sysroot's static libsodium, under the codec's own export.map -- the CMake link line
# minus $<TARGET_OBJECTS:session_obj>. Nothing in ffi-generator/ is edited. Exit
# condition: a riscv64 sysroot with libsodium >= 1.0.21, then return to `--target
# entitycore_codec`.
$(CODEC_DIR)/libentitycore_codec.so: $(CODEC_DEPS)
	cmake -S $(CODEC_SRC) -B $(CODEC_DIR) \
	  -DCMAKE_TOOLCHAIN_FILE=$(CODEC_SRC)/riscv64-cross-toolchain.cmake \
	  -DCMAKE_BUILD_TYPE=Release
	cmake --build $(CODEC_DIR) --target core_obj ed448_obj -j4
	$(CC) $(LDFLAGS) -shared -o $@ \
	  $$(find $(CODEC_DIR)/CMakeFiles/core_obj.dir $(CODEC_DIR)/CMakeFiles/ed448_obj.dir -name '*.o' | sort) \
	  $(SYSROOT)/usr/lib/riscv64-linux-gnu/libsodium.a \
	  -Wl,--version-script=$(CODEC_SRC)/export.map -Wl,--exclude-libs,ALL

# -- ffi-smoke (de-risk) ------------------------------------------------------
.PHONY: ffi-smoke
ffi-smoke: $(BIN)/ffi-smoke codec
	@QEMU_LD_PREFIX=$(SYSROOT) LD_LIBRARY_PATH=$(CODEC_DIR) $(QEMU) $(BIN)/ffi-smoke

# `codec` is a PREREQUISITE of the link, not a sibling of it in `ffi-smoke`'s list: listed
# after bin/ffi-smoke there, a fresh tree linked before the .so existed (`cannot find
# -lentitycore_codec`) and the S2 gate went red on ordering, not on the seam.
$(BIN)/ffi-smoke: $(OBJ)/ffi_smoke.o codec | $(BIN)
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
#
# THIS TARGET IS THE ONE PLACE THIS PEER ACTUALLY COMPILES C, which is why it needs an
# include flag nothing else here does. $(CC) is described above as a LINK DRIVER only, and
# for the peer itself that is true. The Debian riscv64 sysroot is MULTIARCH (headers under
# usr/include/riscv64-linux-gnu) while the Fedora cross-gcc is not multiarch-aware, so a bare
# compile dies on `bits/libc-header-start.h: No such file or directory` -- which reads like a
# broken image and is not. The codec's riscv64-cross-toolchain.cmake has carried exactly this
# flag, with exactly this explanation, since the sysroot was built; it was simply never needed
# here until something tried to run this unit.
CROSS_INC := -I$(SYSROOT)/usr/include/riscv64-linux-gnu

.PHONY: peers-scope-test
peers-scope-test: $(OBJ)/dispatch.o $(OBJ)/cbor.o | $(BIN)
	$(CC) $(LDFLAGS) $(CROSS_INC) -O0 -o $(BIN)/peers-scope-test tools/peers-scope-test.c $(OBJ)/dispatch.o $(OBJ)/cbor.o
	QEMU_LD_PREFIX=$(SYSROOT) $(QEMU) $(BIN)/peers-scope-test

# -- pd2-test (§1.4 PD-2: the outbound sub-dispatch gate; recipe R16) ------------------------
# THE ONLY THING THAT MEASURES THE RULE: §6.8 calls the defect wire-invisible, and the pinned
# check set has one positive probe on this seam. Links the peer's own dispatch.o/cbor.o/
# typestore.o UNMODIFIED against the REAL riscv64 codec (the chain walk is content hashes and
# Ed25519 all the way down — it cannot be exercised against stubs) plus tools/pd2-support.s in
# place of host.s, whose `main` would collide. Exit code AND case count are both read by
# run-s2.sh (recipe C10); this target only builds and runs it.
$(OBJ)/pd2-support.o: tools/pd2-support.s $(SRC)/macros.s | $(OBJ)
	$(AS) $(ASFLAGS) -o $@ $<

.PHONY: pd2-test
pd2-test: $(OBJ)/dispatch.o $(OBJ)/cbor.o $(OBJ)/typestore.o $(OBJ)/pd2-support.o codec | $(BIN)
	$(CC) $(LDFLAGS) $(CROSS_INC) -O0 -o $(BIN)/pd2-test tools/pd2-test.c \
	  $(OBJ)/dispatch.o $(OBJ)/cbor.o $(OBJ)/typestore.o $(OBJ)/pd2-support.o $(CODEC_LDFLAGS)
	QEMU_LD_PREFIX=$(SYSROOT) LD_LIBRARY_PATH=$(CODEC_DIR) $(QEMU) $(BIN)/pd2-test

.PHONY: clean
clean:
	rm -rf $(OBJ) $(BIN)
