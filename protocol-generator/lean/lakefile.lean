import Lake
open Lake DSL System

/-
  entity-core-protocol-lean — Lake build (S2).

  Two library targets, per the S1 layout decision (1a finding #4 — keep the
  SHIPPING peer mathlib-free, isolate proof deps):

    * `EntityCore`        (srcDir "src")    — the peer. Pure Lean codec/verdict
                                              + @[extern] crypto/transport shell.
                                              Init/Std only; NO mathlib.
    * `EntityCoreProofs`  (srcDir "proofs") — Track B. Built deliberately with
                                              `lake build EntityCoreProofs`.
                                              CORRECTED 2026-09-06: this used to
                                              say "the build IS the proof check (a
                                              `sorry` or failed proof fails the
                                              build)". FALSE for two of three
                                              failure modes — a `sorry` is a
                                              WARNING (lake exits 0) and a
                                              substituted `axiom` exits 0 with no
                                              warning at all; only a proof that
                                              fails to TYPE-CHECK is non-zero.
                                              The proof check is this build PLUS
                                              the `#print axioms` grading in
                                              run-s2.sh, which is what catches the
                                              other two. Measured by
                                              entity-core-formalization in this
                                              pinned toolchain.
                                              Core-Lean tactics only so far —
                                              mathlib stays unpinned/unused until
                                              a proof genuinely needs it.

  Crypto is FFI-hybrid (S1 1a §4): a tiny C shim bridges Lean's ByteArray ABI to
  libentitycore_codec's C-ABI byte-pointer functions. The shim is compiled in via
  `extern_lib`; the external codec `.so` is linked through the exe's `moreLinkArgs`
  (mounted at /codec in-container; `ec_impl_info` records provenance, not the path).
-/

package «entity-core-protocol-lean» where
  -- Pure-core modules must stay kernel-reducible; never blanket-@[extern] them.
  leanOptions := #[]

-- The crypto FFI shim: ByteArray ↔ C-ABI (ec_sha256, ec_ed25519_sign, …).
target ec_ffi_shim.o pkg : FilePath := do
  let oFile := pkg.buildDir / "ec_ffi_shim.o"
  let srcJob ← inputTextFile <| pkg.dir / "ffi" / "ec_ffi_shim.c"
  let leanDir := (← getLeanIncludeDir).toString
  buildO oFile srcJob #["-I", leanDir, "-fPIC"] #[] "cc"

extern_lib libecffishim pkg := do
  let name := nameToStaticLib "ecffishim"
  let o ← ec_ffi_shim.o.fetch
  buildStaticLib (pkg.staticLibDir / name) #[o]

-- The TCP socket shim (S3 transport): blocking POSIX sockets + framed recv_exact.
target ec_socket_shim.o pkg : FilePath := do
  let oFile := pkg.buildDir / "ec_socket_shim.o"
  let srcJob ← inputTextFile <| pkg.dir / "ffi" / "ec_socket_shim.c"
  let leanDir := (← getLeanIncludeDir).toString
  buildO oFile srcJob #["-I", leanDir, "-fPIC"] #[] "cc"

extern_lib libecsocketshim pkg := do
  let name := nameToStaticLib "ecsocketshim"
  let o ← ec_socket_shim.o.fetch
  buildStaticLib (pkg.staticLibDir / name) #[o]

-- The session shim (the `ecs` binding, ENTITY-CHANNEL-ECS.md; core 0.8.3.28 §4.0a): the codec C-ABI's Noise session behind a
-- Lean external object. Its test-only symbols are weak references (see the file).
target ec_session_shim.o pkg : FilePath := do
  let oFile := pkg.buildDir / "ec_session_shim.o"
  let srcJob ← inputTextFile <| pkg.dir / "ffi" / "ec_session_shim.c"
  let leanDir := (← getLeanIncludeDir).toString
  buildO oFile srcJob #["-I", leanDir, "-fPIC"] #[] "cc"

extern_lib libecsessionshim pkg := do
  let name := nameToStaticLib "ecsessionshim"
  let o ← ec_session_shim.o.fetch
  buildStaticLib (pkg.staticLibDir / name) #[o]

-- The `tls13` channel binding's stack (ENTITY-CHANNEL-TLS13.md): the system OpenSSL 3.5
-- (X25519MLKEM768) over memory BIOs. Headers from the image's pinned openssl-devel; the
-- executables link /usr/lib64/libssl.so.3 and libcrypto.so.3 BY PATH: a `-L/usr/lib64` would put
-- the system glibc ahead of the Lean sysroot's and break the link (`__libc_csu_init`). The two
-- libraries need glibc symbols newer than the sysroot's link-time stubs (`pthread_create@GLIBC_2.34`,
-- `__isoc23_strtol@GLIBC_2.38`), so the link allows them unresolved: at run time the executable
-- loads the image's own glibc (2.42), which provides them.
target ec_tls_shim.o pkg : FilePath := do
  let oFile := pkg.buildDir / "ec_tls_shim.o"
  let srcJob ← inputTextFile <| pkg.dir / "ffi" / "ec_tls_shim.c"
  let leanDir := (← getLeanIncludeDir).toString
  buildO oFile srcJob #["-I", leanDir, "-fPIC"] #[] "cc"

extern_lib libectlsshim pkg := do
  let name := nameToStaticLib "ectlsshim"
  let o ← ec_tls_shim.o.fetch
  buildStaticLib (pkg.staticLibDir / name) #[o]

@[default_target]
lean_lib EntityCore where
  srcDir := "src"

-- Track B. Not a default target: `lake build EntityCoreProofs` checks the proofs.
lean_lib EntityCoreProofs where
  srcDir := "proofs"

-- The S2 conformance harness: loads the v0.8.0 corpus with our own decoder and
-- asserts the 69-vector Appendix-E gate. Links the external codec .so for the
-- Class-B crypto vectors (content_hash / signature).
@[default_target]
lean_exe conformance where
  root := `Conformance
  moreLinkArgs := #["-L/codec", "-lentitycore_codec", "/usr/lib64/libssl.so.3", "/usr/lib64/libcrypto.so.3", "-Wl,--allow-shlib-undefined"]

-- S3 pure verdict-core faithfulness selftest (§5.4 matcher + §5.6 attenuation).
-- Links the codec .so because Model.make computes content_hashes over the FFI.
-- Test code only, so its C is compiled at -O0: at Lean's default -O3, clang spent 623 s on one core on Selftest's
-- one generated C file (measured 2026-12-10, 15,356 lines in one module). The shipping targets keep -O3.
@[default_target]
lean_exe selftest where
  root := `Selftest
  moreLeancArgs := #["-O0"]
  moreLinkArgs := #["-L/codec", "-lentitycore_codec", "/usr/lib64/libssl.so.3", "/usr/lib64/libcrypto.so.3", "-Wl,--allow-shlib-undefined"]

-- S3 peer host — the runnable validate-peer target (Transport + Peer + crypto).
@[default_target]
lean_exe host where
  root := `Host
  moreLinkArgs := #["-L/codec", "-lentitycore_codec", "/usr/lib64/libssl.so.3", "/usr/lib64/libcrypto.so.3", "-Wl,--allow-shlib-undefined"]
