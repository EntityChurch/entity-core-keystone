# Containers and build — keystone memory

Podman images, pinned dependency closures, offline sealing, and the stale-build-artifact family.

**Arrive here when:** a build works here and nowhere else, an image will not rebuild from scratch, or a fix did not reach the artifact under test.

Durable findings, not status — each entry names what happens, the mechanism behind it, and
the enforcement point. Moved verbatim out of `AGENTS.md`; the dated session diaries live in
`research/stewardship/` and `docs/status/`. See [`INDEX.md`](INDEX.md) for the other files.

## Entries

- AN EXACT PIN ON A LIBRARY SAYS NOTHING ABOUT ITS MACRO SIBLING, AND A LOCKFILE A COMMENT CLAIMS IS NOT A LOCKFILE
- A PINNED PACKAGE'S FILES CAN BE TAKEN OVER BY AN UNPINNED SIBLING THE RESOLVER IS FREE TO UPGRADE — a third rot mechanism, and the pin group was "complete" by the audit's definition
- ONE PARSER DEFECT MADE BOTH PIN AUDITS LIE, IN OPPOSITE DIRECTIONS, AND THE FALSE-GREEN HALF IS THE ONE THAT MATTERED
- THE PIN CLOSURE IS A FIXPOINT AND ONE PASS IS NOT THE ANSWER — each newly pinned package brings its own version-locked requires into scope (18 → 2 → 1 → 0)
- A `.asc` URL THAT ANSWERS 200 WITH GZIP BYTES AND NO `Content-Encoding`, AND THE TRUST ANCHOR WAS THE ONE DOWNLOAD IN THAT IMAGE WITH NO PIN
- `make images-cold` IS NOT A 35-MINUTE JOB, AND THAT NUMBER WAS A PROPERTY OF ONE HOST
- A blanket `
- A STALE-BUILD-ARTIFACT CARRIER YOU HAVE NOT MET YET IS THE ONE THAT WILL READ AS "THE FIX DID NOT REACH THIS PEER"
- AN ENUMERATED IGNORE LIST FAILS OPEN, AND THE OMISSION IS ALWAYS THE NEWEST ARTIFACT
- A "COMMITTED REPO OUTPUT" THAT IS GITIGNORED IS A BUILD THAT ONLY WORKS WHERE SOMETHING ELSE ALREADY RAN
- THE ONE PEER WHOSE RUN WAS NOT SEALED OFFLINE, AND ITS OWN HARNESS SAID SO IN A COMMENT
- AN IMAGE THAT RESOLVES THE LIBRARY CLOSURE AND NOT THE TEST CLOSURE LOOKS COMPLETE — the peer builds, and only the GATE is missing its dependencies
- A TEST SCRIPT THAT DOES NOT BUILD IS A GATE ON THE PAST
- `tools/run-cohort-census.sh` reuses on-disk build artifacts by design (`NOBUILD=1` / build-only-if-missing) — invalid the moment source changes were verified inside an ISOLATED WORKTREE rather than the primary tree
- Pin dnf packages to Koji, not just an exact NVR
- AN IMAGE NOBODY REBUILDS FROM SCRATCH IS NOT A RECIPE, IT IS A LOCAL ACCIDENT — and the layer cache is what hides that from the machine that authored it
- `short-name resolution enforced but cannot prompt without a TTY` MEANS THE LOCAL IMAGE IS GONE, NOT THAT A NAME IS WRONG

---

- **AN EXACT PIN ON A LIBRARY SAYS NOTHING ABOUT ITS MACRO SIBLING, AND A LOCKFILE A COMMENT
  CLAIMS IS NOT A LOCKFILE.** `datalog-toolchain` failed cold-build 2026-09-27 with
  `cannot find function run_rule in module ascent::internal`, and **not one byte of the recipe had
  changed** — the registry had. `containers/datalog-toolchain/gogate/Cargo.toml` pins
  `ascent = "=0.8.0"`, an exact pin on the **library**; nothing pinned `ascent_macro`, so cargo paired
  a freshly-published `ascent_macro 0.8.1` with the 0.8.0 library and the `ascent!` expansion
  referenced a symbol that exists only in 0.8.1. **The crate's own comment said the closure was
  handled** — *"Cargo.lock (full transitive pin) is generated at build and recorded at S2, mirroring
  the rust peer"* — and **there was no `Cargo.lock` in that directory at all.** The selftest then ran
  `cargo build --release --offline 2>/dev/null || cargo build --release`, whose fallback arm
  re-resolves the whole transitive set from crates.io on every cold build.
  **Enforcement: the lockfile is COMMITTED beside the crate (ascent, ascent_base and ascent_macro all
  at 0.8.0) and both arms of the selftest carry `--locked`**, which turns a drifted lock into a build
  failure instead of a silent re-resolution. Verified by rebuilding that one image: **OK in 44 s.**
  ⇒ **The general rule, and the tree already obeys it one layer down** (line 136 of the same
  Containerfile does `cargo fetch --locked` against the *peer's* real `Cargo.lock`): an image that
  vendors a dependency closure derives it from a lockfile ON DISK, never from a restatement of the
  top-level pins — and **a comment describing a lockfile that does not exist is the most expensive
  form of this, because it reads as the control being present.**

- **A PINNED PACKAGE'S FILES CAN BE TAKEN OVER BY AN UNPINNED SIBLING THE RESOLVER IS FREE TO
  UPGRADE — A THIRD ROT MECHANISM, AND THE PIN GROUP WAS "COMPLETE" BY THE AUDIT'S DEFINITION.**
  `cobol-toolchain`, same cold build, same day: *"file /usr/bin/cobcrun conflicts between attempted
  installs of gnucobol-3.2-8.fc43 and libcob-3.2-11.fc43."* The recipe koji-fetches
  `gnucobol 3.2 8.fc43` and never mentions `libcob` — it did not have to, because at `-8` that file
  lived in `gnucobol`. Between `-8` and `-11` Fedora moved `/usr/bin/cobcrun` into the separate
  `libcob` package, and because gnucobol's dependency on libcob is an **unversioned soname**, dnf
  satisfies it from the rolling repo at the newest NVR — so the pinned package and the floating one
  own the same path. **Nothing in the recipe changed; the sibling's file layout did.** Beside the two
  mechanisms `cold-build-gate.sh` documents (a superseded NVR vanishing, a base tag republished),
  this is the third.
  **Enforcement: pin the sibling at the same NVR** (`libcob:0ee1bbae…` at 3.2-8.fc43) so the local
  RPM satisfies the soname. Verified by rebuilding that one image: **OK in 37 s.**
  ⚠ **AND THE AUDIT THAT SOUNDS LIKE IT COVERS THIS DOES NOT — CHECKED, NOT ASSUMED.**
  `koji-pin.py closure` asks *"does a pinned RPM have a VERSION-LOCKED require that is not pinned"*,
  and `gnucobol-3.2-8`'s `locked_requires` is **empty**: a soname is not version-locked, so this
  failure is outside the question the audit asks. Repairing the audit (below) did not make it see
  this, and it is worth knowing which control covers which shape rather than assuming a
  closely-named one covers yours. *(An earlier revision of this entry asserted the audit "did not
  catch it" because a control keyed on what you declared cannot see what you omitted. That sentence
  was written before the audit was run — and when it was run, the real reason was worse and is the
  entry below.)*

- **ONE PARSER DEFECT MADE BOTH PIN AUDITS LIE, IN OPPOSITE DIRECTIONS, AND THE FALSE-GREEN HALF IS
  THE ONE THAT MATTERED.** `tools/koji-pin.py` parsed recorded pins with
  `re.search(r"koji-fetch\.sh\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", line)` over joined logical lines.
  Two independent faults, each alone fatal: **`re.search` takes only the FIRST match**, while every
  recipe fetches several packages inside one `RUN` (one logical line); and every such line opens
  `chmod +x /usr/local/bin/koji-fetch.sh &&`, so **the first literal `koji-fetch.sh` in the line is
  the chmod's argument** — the three tokens captured as (source, version, release) were `&&`,
  `koji-fetch.sh`, `gcc`.
  **Measured, parse-only, over the live tree: 0 of 98 recorded RPM pins across 16 images landed in a
  well-formed group.** The two consumers then diverged from that single cause:
  * **`verify` went false-RED on everything** — it built `…/&&/koji-fetch.sh/gcc/x86_64/gcc-koji-fetch.sh-gcc.rpm`,
    got 404s, and printed `GONE` for every pin in the tree. The mangled NVR was *printed in the
    message* and had been for weeks. An audit that screams about everything gets read as broken and
    stops being run, which is how it survived.
  * **`closure` went false-GREEN** — `resolve_url(name, "koji-fetch.sh", "gcc")` returned None and
    hit a `continue`, so it printed `0 incomplete pin group(s)` **after examining nothing.**
  **Enforcement, and there are three parts because the defect had three enablers:** iterate EVERY
  invocation per line rather than the first; **validate the parse instead of trusting position** (a
  candidate is accepted only if its release token looks like `\d…\.fcNN` and at least one
  `name:sha256` pair follows, so the chmod's argument cannot parse as a fetch); and both commands now
  assert **examined == recorded**, where `recorded` is counted by a *different* code path
  (`recorded_pin_count`) — a zero or a shortfall is a CONTROL FAILED, not a clean report.
  After the repair: `verify` reports **98 pins checked of 98 recorded, 0 bad** — green for the first
  time — and `closure`, driven across the tree, reports **101 pins examined of 101 recorded and 18
  INCOMPLETE pin groups on 7 images**: `ada` 4, `riscv64` 3, `cpp` 3, `asm-arm64` 3, `c` 2,
  `asm-x86_64` 2, `nim` 1. **Every one is latent rot** — the images build today because dnf can still
  satisfy the unpinned sibling from the rolling repo, and each becomes `nothing provides X = <the NVR
  you pinned>` the day that repo moves past it, which reads as rot and is not. The dominant misses are
  the ones a reader would never guess from the pin list: `cpp` and `libgomp` (5 images each, required
  by the pinned `gcc`) and `cmake-data`/`cmake-filesystem` (4 each). All 18 are now pinned at their
  group's own NVR, digests fetched from Koji.
  ⬜ **The control for the control also failed first, and in the same family:** the initial
  `recorded_pin_count` counted `FROM …@sha256:<64 hex>` as a pin, so every image read as short by
  exactly one and sent the reader hunting a parser bug that was not there. **A control that counts a
  different population from the thing it audits reads as a defect in the audited thing.**

- **THE PIN CLOSURE IS A FIXPOINT AND ONE PASS IS NOT THE ANSWER.** `koji-pin.py closure` inspects the
  version-locked requires of the packages that are *pinned*, so **every package you add brings its own
  requires into scope for the first time.** Measured across four passes on 2026-09-27, fixing
  everything reported each time: **18 → 2 → 1 → 0**, closing at **133 pins examined of 133
  recorded** — the first time this tree's RPM closure has been complete — pinning `glibc` surfaced `glibc-common`; pinning
  `clang-libs` surfaced `clang-resource-filesystem` and `llvm-libs`; pinning `llvm-libs` surfaced
  `llvm-filesystem`. **Each pass is honest and none of them is the answer.**
  **Enforcement: run it to a fixpoint — re-run after every batch of pins and stop when it reports
  zero**, which is also the only state in which its exit code means what a reader assumes. A single
  pass that reports "N incomplete" has told you about one layer of a graph, and treating N as the size
  of the job is the arithmetic mistake this repo keeps finding in cohort claims.

- **A `.asc` URL THAT ANSWERS 200 WITH GZIP BYTES AND NO `Content-Encoding`, AND THE TRUST ANCHOR WAS
  THE ONE DOWNLOAD IN THAT IMAGE WITH NO PIN.** `swift-toolchain` failed cold-build 2026-09-27 with
  `gpg: no valid OpenPGP data found` — after the tarball's own sha256 had **passed**.
  `https://swift.org/keys/all-keys.asc` (Apple CDN, per the `Via:` header) now returns **gzip** bytes
  (magic `1f 8b`) under `Content-Type: text/plain` with **no `Content-Encoding: gzip`**, so curl has no
  reason to decompress and `gpg --import` is handed a compressed stream. Nothing rotted and no pin
  moved: an upstream changed how it serves a file whose name still ends `.asc`.
  **Three separate lessons, and the third is the one with teeth:**
  1. **Fetch to a file and detect, do not pipe.** `curl … | gpg --import -` without `pipefail` turns a
     curl failure into gpg's exit 2, which sends the reader to the wrong end of the pipeline — and did.
  2. **A 200 is not the content you asked for.** The first diagnostic run here fetched the URL, counted
     **12,782 bytes**, and concluded the key was fine; the bytes were gzip. *Count-plus-status is not
     an identity check.*
  3. ⛔ **The trust anchor was unpinned while the thing it authenticates was pinned twice.** The
     tarball had `SWIFT_SHA256` *and* a GPG signature; the KEY that signature is checked against
     arrived over the network with nothing asserting what it was, so the signature check was worth
     exactly as much as today's DNS. Now pinned by the sha256 of the decompressed armored keyring
     (`SWIFT_KEYS_SHA256`, 21,975 B, 10 keys). Verified by rebuild: **OK in 66 s.**
  ⚠ **And `tools/containers-gate.py` scored that fetch as verified**, because its unit is the LOGICAL
  LINE: the same `RUN` contained `sha256sum -c` and `gpg --verify`, so one verified download laundered
  every other download beside it. **Measured before changing anything: exactly ONE line in the tree
  fetches multiple URLs under a single verification token, and it is `apl-toolchain`'s
  `curl A || curl B || curl C` mirror fallback for one artifact** — where a single digest is correct,
  because whichever mirror answers produces the file that is then checked. So the gate's rule is right
  in practice today and its SCOPE is still the thing to remember: it asks "is there a verification on
  this line", never "is every fetch on this line verified".

- **`make images-cold` IS NOT A 35-MINUTE JOB, AND THAT NUMBER WAS A PROPERTY OF ONE HOST.**
  `AGENTS.md` carried *"all 46, ~35 min"*. Measured 2026-09-27 on a 12-core / 15 GiB host carrying
  unrelated load: **28 images took ~6.5 h, and `nim-toolchain` alone took 20,401 s — 5 h 40 m.**
  Nothing was wrong; the estimate was never a property of the gate. **The same image cold-built in 184 s on
  2026-12-22** (`--no-cache`, every step run), so a cold build's time is a property of the host's
  load, and neither figure is a forecast. Plan a batch by what else the host is running.
  **Enforcement is procedural and it is two flags: run NAMED BATCHES** — `tools/cold-build-gate.sh
  <img> …` — **and pass `KEEP=1`, because the default PRUNES every image it just built.** A
  monolithic run on a constrained host also competes with the census for the same cores, and the
  repo's own rule is one census at a time: a starved peer reads as a peer defect.
  **It is not only the census.** 2026-12-02: `tools/channel-interop/run.sh` started alongside a
  `make lint` read **71/75**. The four FAILs were `server never printed LISTENING`: lean and swift
  servers that logged their `host:` line and did not reach `LISTENING` within `LISTEN_WAIT` (60 s).
  Neither server had changed. Re-run alone, the same 25 `ecs` pairs passed 25/25, and so did a full
  re-run (see the pin commit). **Run any container-measuring harness (census, k-probe,
  channel-interop, cold build) with nothing else on the host, and publish the alone-run figure.**
  Enforcement is procedural; there is no shared lock yet.
  **Second occurrence (2026-12-02, evening):** a channel-interop pass with other SESSIONS' containers on the host (rust
  and browser-rust peers, not ours) read **60/75**, all 15 *"server never printed LISTENING"* across four different
  servers; the same builds alone, `NOBUILD=1`, 75/75. Same shape, different neighbour: a seat cannot stop another
  session's work (and process killing is blocked fleet-wide), so the procedure is *re-run alone and publish that*, with
  the shared-host figure disclosed beside it, as the matrix's ¹⁵ now does.

- **A blanket `**/bin/` gitignore rule with a per-peer allowlist silently swallows a new
  peer's entrypoint if nobody adds its exception.** Found 2026-08-17 (W-REGISTER-GUARD
  remediation): `.gitignore` un-ignores `bin/` for ocaml/rust/cobol/apl/smalltalk/fortran/
  julia (interpreted/JIT entrypoint SOURCE, not a compiled-binary dir) but never gained an
  entry for forth — so `protocol-generator/forth/bin/peer.fs` was **never committed**, from
  S3 through S4/S5-complete, even though every prior session's green report
  (`682·0F` etc.) was real and reproducible *from that session's own working tree*: the file
  existed locally, `git add .` silently skipped it every time (no error, no warning), and it
  never propagated to a fresh clone or `git worktree add` — which is exactly how this session
  found it missing. Rexx/Tcl's `bin/peer.{rex,tcl}` happened to already be tracked before a
  matching blanket rule could apply to them (git doesn't retroactively untrack), which is why
  only forth hit this. **Enforcement:** any peer whose `run-s4.sh`/`Makefile`/`LOAD.md` names
  a `bin/<entry-file>` must have a matching `!protocol-generator/<lang>/bin/` pair in the root
  `.gitignore`, or `git ls-files protocol-generator/<lang>/bin/` returns empty while the file
  sits untracked on disk — check that grep whenever a peer's own gate can't reproduce a status
  doc's claimed green from a clean clone/worktree.

- **A STALE-BUILD-ARTIFACT CARRIER YOU HAVE NOT MET YET IS THE ONE THAT WILL READ AS "THE FIX DID
  NOT REACH THIS PEER".** Candidate (2026-09-07, `rust-wasm-wasmtime`; the standing rule in a new
  shape). The three inheriting peers (`rust-wasm`, `rust-wasm-wasmtime`, `node-red`) take their
  parent's fix by rebuilding rather than by editing, and two of the three did. The third runs
  `out/peer.cwasm` — the **wasmtime AOT artifact** — and the census hardcodes `NOBUILD=1` for both
  wasm rows, so rebuilding the `.wasm` left a `.cwasm` five days older beside it and the probe
  reported the peer as completely unchanged. The Makefile's `out/peer.cwasm: out/peer.wasm`
  prerequisite is correct; **nothing had ever run it**. **Enforcement: for an inheriting peer, list
  EVERY derived artifact between the parent's source and the byte the peer executes** — here
  source → `.wasm` → `.cwasm` — and rebuild the last one, not the first. A parent fix that "did not
  propagate" is a claim about a build graph, not about the child.
  **Second shape, 2026-10-17 — a NEW tool borrowing another tool's binaries.** `tools/amend-probe/`'s
  first `run.py` reused `output/channel-interop/bin/<peer>/host`, and every one of those five hosts
  predated the `authenticate.grant` fix, so the probe would have measured the code the
  fix replaced and reported it as the cohort. Caught by the agent writing it, not by any check.
  **Enforcement:** `amend-probe/run.py` builds from the tree by default (`REUSE_INTEROP=1` is the
  explicit opt-in). The general rule: a tool that reads another tool's `output/` directory inherits
  its staleness and none of its rebuild triggers — build your own, or check the binary is newer than
  the last commit touching the peer's source.

- **AN ENUMERATED IGNORE LIST FAILS OPEN, AND THE OMISSION IS ALWAYS THE NEWEST ARTIFACT.** Candidate
  (2026-09-17). `protocol-generator/c/.gitignore` names `conformance` `smoke-bin` `entity-peer-c`
  `typereg-bin` `spike` — and not `scope-bin`, a later Makefile target, so a **3.1 MB ELF executable
  was committed** and nothing objected. Found when `make clean` inside an axis sweep **deleted a
  TRACKED file**, which is the only signal such a mistake produces. Same shape as the root `**/bin/`
  allowlist that swallowed `forth`'s entrypoint, in the opposite direction: there an omission HID a
  source file, here it PUBLISHED a binary. **Enforcement: a scan over the git BLOBS at HEAD for an
  ELF/Mach-O/PE magic, with the read count asserted equal to the listed count.**
  ⚠ **AND THE FIRST FORM OF THAT SCAN WAS VACUOUS ON THE ONE FILE IT WAS CHASING** — it read the
  WORKING TREE, where the binary was already deleted, so `open()` failed, the file was silently
  skipped, and it printed `0 tracked native binaries` over a tree that had one. **A scan of tracked
  files must read them from git, not from disk, or a deleted-but-tracked file is invisible by
  construction** — and asserting `read == listed` is what turns that from a silent skip into a stop.

- **A "COMMITTED REPO OUTPUT" THAT IS GITIGNORED IS A BUILD THAT ONLY WORKS WHERE SOMETHING ELSE
  ALREADY RAN.** Candidate (`asm-x86_64`, 2026-09-02). Its Makefile header called
  `libentitycore_codec.so` a committed repo output; `ffi-generator/.../.gitignore` ignores `build/`.
  Both ISA siblings have a `codec` target that builds it and x86_64 had none — the link succeeded on
  any machine where another peer had already built the `.so`, and would fail on a clean clone. The
  false comment is what made the missing target look deliberate. **Enforcement: for any artifact a
  Makefile describes as committed, `git ls-files` it** — the same one-line check the `riscv64`
  `reference/typestore/` and `forth` `bin/peer.fs` entries already prescribe, applied to a
  build INPUT rather than an output.

- **THE ONE PEER WHOSE RUN WAS NOT SEALED OFFLINE, AND ITS OWN HARNESS SAID SO IN A COMMENT.**
  RATIFIED 2026-09-02 (`csharp`; third occurrence of the vendored-closure class after
  `dart-toolchain` and `ghc`/`python-toolchain`, and the first where the closure was not vendored
  AT ALL). `run-cohort-census.sh` gave `csharp` a network namespace while all 45 siblings ran
  `--network=none`, plus a host-local podman volume named `kc-nuget`: `dotnet restore` reaches
  nuget.org for the service index **even when every package is already cached**, so
  `--network=none` failed at restore rather than at download. On a machine that had not already
  populated that volume the peer produced `NU1301` and **no report at all**. The discipline that
  made this findable rather than invisible is worth copying: `run-s2.sh` carried the gap in prose
  — *"that is a real gap and it is named here rather than papered over with a comment claiming
  offline operation"* — so finding it was a `grep`, not an investigation.
  Closed the ratified way: the image seeds `/opt/nuget` at BUILD time from the peer's own
  `packages.lock.json` with `--locked-mode`, then **re-restores against an empty source list to
  prove the closure is complete**. Only the `.csproj` + lock files are copied in, never sources,
  so an ordinary peer edit does not invalidate the layer; an added project fails the restore,
  which is the fail-closed direction.
  **I NEARLY PUBLISHED A FALSE GREEN OFF IT, BY THE STANDING MECHANISM.** The first offline S4
  passed — while `obj/` and `bin/` were still on disk from an earlier network-enabled restore, so
  `dotnet` found `project.assets.json` and never re-resolved. **A vendoring fix must be verified
  with the local build state DELETED**, exactly as the `haskell` fix was verified with
  `.cabal-home` and `dist-newstyle` moved aside. Re-measured from clean: S2 24/24, S4
  `756 · 315P/335W/0F/106S`, equal to the committed report.
  **That clean re-run is also what exposed the second defect, and it is a rule about WHERE a build
  requirement lives.** `Microsoft.NETCore.App.Host.<rid>` is published for neither the SDK
  library-packs nor nuget.org, and only the `Host` csproj carried `<UseAppHost>false</UseAppHost>`
  — `Conformance`, `Agility` and `Smoke` relied on **every caller passing `-p:UseAppHost=false`**.
  `run-s2.sh` did. The two `dotnet test` / `dotnet run` commands **published in
  `status/CONFORMANCE-REPORT.md` as the reproduce recipe** did not, and failed offline. The
  property was right and its LOCATION was wrong. **A build requirement that every caller must
  remember is not a requirement, it is a trap** — treat a flag that appears at every invocation as
  evidence it belongs in the manifest. (Both published commands now run offline: 34/34 xUnit,
  71/71 corpus. The published xUnit count said 24.)
  **IT WAS NEVER ONE PEER — THE SAME DEFECT WAS ON THREE MORE, AND THE FIX FOR csharp NAMED THEM AND
  STOPPED.** Closed 2026-09-02, the same day. `typescript` ran `--network=none` but mounted a
  host-local `kc-npm` volume, so it was sealed from the registry and **dependent on a machine having
  warmed that volume**; `turbowarp` ran with a **network namespace** and `npm install` (not `ci`), so
  its conformance result depended on the registry being reachable and on whatever `install` resolved
  that day; `node-red` inherited both through the `typescript` build it delegates to. The closure now
  bakes into `containers/node24` from **all three peers' own committed lockfiles**, proved complete by
  wiping `node_modules` and re-running `npm ci --offline` **inside the image build**, and the census
  mounts no volume — mounting one at `/npm-cache` would shadow the baked closure, which the file says.
  Verified the ratified way, **with the local build state deleted**: `node_modules/` and `dist/` were
  removed from all three before measuring. `typescript` `756 · 315P/335W/0F/106S`, `turbowarp` and
  `node-red` `756 · 313P/337W/0F/106S`, 3/3 comparable at the pinned digest, no network, no volume.
  **The delete is what found the next one down: `typescript`'s S2 gate ran `npm test` directly and
  therefore depended on an UNTRACKED `node_modules/` sitting in the working tree** — from clean it
  died `tsc: command not found`, rc=127. Its `pretest` hook (added earlier the same day to fix a
  build-on-the-past defect) cannot help if the compiler was never installed. **Generalize: a gate that
  assumes a derived directory is a gate on somebody's machine.** `npm ci --offline` now runs first.
  *(`turbowarp` and `node-red` also carried the standing build-only-if-MISSING defect — the exact
  shape that had `node-red` measured against a week-old bundle on 2026-08-28. Installs are now guarded
  on the LOCKFILE mtime and the compile is unconditional.)*
  **One row moved and it is NOT reported as an improvement:** `typescript` measured `315P/335W`
  against its committed `314P/336W`, a single check — `concurrency/t1_1_concurrent_demux`, the
  timing-ratio one, WARN→PASS. Per-check diff confirmed **exactly 1 of 756 severities moved**. Two
  re-runs came back WARN, so the PASS is the outlier, the tracked report was left alone, and no
  banner was regenerated. **A single sample is not a rate**, and the temptation to bank a number that
  went the right way is exactly when that rule matters.

- **AN IMAGE THAT RESOLVES THE LIBRARY CLOSURE AND NOT THE TEST CLOSURE LOOKS COMPLETE — the peer
  builds, and only the GATE is missing its dependencies.** RATIFIED 2026-09-02: second and third
  occurrence of the `dart-toolchain` class (*"any image that vendors a dependency closure must derive
  it from the tree's own lockfile"*), and the new half is **which** closure.
  - `ghc-toolchain` vendored **nothing**; the header claimed a resolve step that did not exist. The
    closure lived in a gitignored `.cabal-home`, and `cabal test --offline` died with fourteen
    `refusing to download the package` lines. Fixed by seeding `/opt/cabal-home` at image-build time
    from the peer's **own** `cabal.project.freeze` **with `--enable-tests`** — that flag is the entire
    defect: an unqualified `cabal build` resolves the library only.
  - `python-toolchain` installed `requirements.txt` and stopped. pytest was declared under
    `[project.optional-dependencies] dev` and installed nowhere. **A declared extra nobody installs is
    a dependency that does not exist.** Fixed with a hash-pinned `requirements-dev.txt`, kept separate
    from the runtime lock so the shipped closure stays one dependency, and installed in the image from
    that file — never from a restatement of the pins in the Containerfile.
  **Both prove completeness AT IMAGE BUILD**, by re-resolving `--offline` after the seed: an
  unsatisfiable lockfile fails the image, which is the right place to find out. **Enforcement: for any
  peer whose gate needs deps the peer itself does not, run the gate from a tree with the local caches
  MOVED ASIDE** — `haskell` was verified with both `.cabal-home` and `dist-newstyle` renamed, because
  "it works here" is not the question an adopter asks.

- **A TEST SCRIPT THAT DOES NOT BUILD IS A GATE ON THE PAST.** Candidate (`typescript`, 2026-09-02),
  and it is the standing stale-build-artifact rule reaching the *test runner* rather than the artifact.
  `package.json` had `"test": "node --test dist/test/**"` with no compile step, so `npm test` graded
  whatever was last built. Measured: `dist/test/corpus.js` still named
  `test-vectors/v0.8.0/conformance-vectors-v1.cbor` — a directory **and** a filename both retired in
  the 2026-09-01 de-versioning — while `test/corpus.ts` had been correctly updated the same day; 2 of
  65 failed against a day-old build of correct source. Fixed with npm's `pretest`/`preconformance`
  hooks; 65/65. **Enforcement: read every peer's test entry point for a build step, and treat its
  absence as a defect even when the suite is green** — green is what it looks like right up until the
  source changes. (`node-red`, which rebuilds `dist/` only when `index.js` is MISSING, is the same
  shape already recorded.)
  **AND THE SAME CLASS HAS AN mtime-GRANULARITY FORM THAT NO `--force` FIXES.** The first full S2 sweep
  reported `elixir` RED with the source plainly correct. `mix` compares source mtime to artifact mtime
  at **one-second resolution** and treats equal as up-to-date; the restored file and its `.beam` both
  read `07:57:15`, so the previous build's code ran. `mix compile --force` did not help (different env);
  only `rm -rf _build` did. **The direction that matters is the opposite one — the same mechanism
  yields a false GREEN after a fix.** When a result contradicts a change you just made, suspect the
  cache before the code, and `stat -c %Y` both sides.
  **RATIFIED 2026-09-04, second occurrence, and the new shape is that the STALE THING IS THE SOURCE:
  `cp -a` PRESERVES mtimes, so restoring a saved tree after building something else in between hands
  the build system a source file OLDER than the objects compiled from a DIFFERENT version of it.**
  The bisect pattern this file prescribes everywhere — save the work, `git checkout --` to HEAD,
  build, measure, restore — is what creates it: save at 07:11, build HEAD at 07:13 (objects now
  07:13), `cp -a` the work back (source is 07:11 again), rebuild → **cmake reports success and
  recompiles nothing**, and the binary under test is HEAD's. Measured: the codec leak fix appeared to
  change the leak rate not at all (22.7 MB/suite before and after), which is exactly the reading that
  says "your hypothesis was wrong, abandon it". `touch`ing the sources and rebuilding took it to
  **flat — zero growth after the first suite**. **The fix was correct and the measurement said
  otherwise for a reason that had nothing to do with either.**
  **Two rules, and the second is the one that scales.** (a) **After restoring a saved tree, `touch`
  it** — or copy with `cp` rather than `cp -a`, since only the metadata preservation is harmful here.
  (b) **A build step that reports success is not evidence it BUILT anything** — this is the
  examined-zero-things class in a compiler: `cmake --build` prints the same `Built target` whether it
  compiled four files or none. Grep its output for the compile lines you expect (`Building C object
  .../ecf.c.o`) and treat their absence as a failed rebuild, exactly as a gate must print its count.
  **Third occurrence, 2026-12-21, and the new shape is a PLANT RUN that leaves the tree planted.** The
  `-N` plants at `swift` ran in place: save the file, write the plant, run the suite, move the save
  back. The move restores the file's OLD mtime, older than the planted objects, and SwiftPM keys on
  mtime, so every later plant measured the previous plant's object too (P-N-REQ, P-N-EMPTY and
  P-N-REGD each turned the `mint_caveats` rows red, which none of them touched). **The worse half:
  after the last "restore" the tree's `.build` still held planted code**, and the next step was the
  census of record. Go, GHC, lake and dune key on content and were clean; the contamination showed
  only because the extra red rows were rows the plant could not reach. Fixed by `touch` on every
  restore and a clean re-run of the three; the census ran on touched sources.
  **Enforcement: any in-tree plant runner touches what it restores** (rule (a) above, applied to
  plants). `tools/peer-contract/plant.py` plants in a scratch copy and is not exposed; an ad hoc
  runner is. **Read a plant's red set as well as its count — a red row the plant cannot reach is a
  stale build, not a finding.**

- **`tools/run-cohort-census.sh` reuses on-disk build artifacts by design (`NOBUILD=1` /
  build-only-if-missing) — invalid the moment source changes were verified inside an
  ISOLATED WORKTREE rather than the primary tree.** Found 2026-08-17, W-REGISTER-GUARD
  closeout: the primary tree's post-remediation census reported fresh `FAIL` on
  `core_register_reserved_*` for `rust-wasm`/`rust-wasm-wasmtime`/`node-red` — all three
  already individually verified PASS during their own fix session. A1 (trace before
  theorize): `rust-wasm`'s `out/peer.wasm` mtime was **three weeks older** than the
  source fix that supposedly produced it — `run-cohort-census.sh` hardcodes
  `NOBUILD=1` for both wasm peers (their `run-s4.sh` skips `make peer`/`make aot`
  entirely under that flag), and `node-red`'s `run-s4.sh` only rebuilds the shared TS
  `dist/` if `dist/src/index.js` is *missing*, never if it's merely stale — so both
  reused a binary/bundle built **before** the fix existed, because every batch agent
  that fixed these peers worked in a separate `git worktree` with its **own**
  gitignored build cache (`target/`, `dist/`, `out/`) that a `git merge` of tracked
  source files never touches. Root-caused, not assumed: confirmed via `stat` mtime
  comparison before forcing a rebuild, not by re-running and hoping. **Fix applied**:
  force-rebuilt all three in the primary tree (`make peer`/`make aot` outside
  `NOBUILD`, one `npm`/`tsc` pass for the shared TS `dist/`), re-ran, confirmed 0
  FAIL. **Discipline: after any isolated-worktree fix lands via `git merge`, a
  peer whose build output is a gitignored cache (not source-derived at every
  `run-s4.sh` invocation) needs an explicit rebuild in the primary tree before its
  next census run is trustworthy — a clean `--profile core` verdict from
  `run-cohort-census.sh` right after a worktree-based fix is NOT evidence the fix
  reached the tested binary; check the artifact mtime against the source fix's
  commit time first.** First occurrence — candidate, not yet a second-shape
  confirmation for promotion, but the enforcement point is concrete: `stat -c %Y`
  the peer's build output vs `git log -1 --format=%cI` the peer's fixed source file,
  before trusting a census FAIL as real for any peer just merged from a worktree.

- **Pin dnf packages to Koji, not just an exact NVR.** Every `containers/*/Containerfile`
  pins exact Fedora RPM NVRs (`gcc-15.2.1-7.fc43`), but the `fedora`/`updates` dnf repos only
  carry the CURRENT + recent build of each package — once a newer build ships, the pinned
  NVR vanishes from the repo metadata and `dnf install` dies with `No match for argument`,
  months (2026-07-27: eleven images) or even **hours** (`clang` 21.1.8-4→6.fc43 rotted mid-
  session the same day) later, with no warning until the next rebuild. **Koji** — the build
  system that produces those RPMs — retains every NVR ever built, forever, at a stable URL
  (`https://kojipkgs.fedoraproject.org/packages/<source-pkg>/<ver>/<rel>/<arch>/<binary-
  pkg>-<ver>-<rel>.<arch>.rpm`); fetching the volatile packages (gcc family, binutils, rust
  family, dotnet-sdk — anything that has ever rotted) from there via `containers/koji-
  fetch.sh` instead of `dnf install <NVR>` makes the pin reproducible from any machine,
  indefinitely, no machine-local cache required. `<source-pkg>` is the SRPM name, not always
  the binary name (gcc/gcc-c++/libstdc++*/libasan/libubsan ⇐ `gcc`; rust/cargo/clippy/
  rustfmt ⇐ `rust`; clang/libcxx* ⇐ `llvm`, NOT `clang`; dotnet-sdk-9.0 ⇐ `dotnet9.0`) —
  verify with a HEAD request before assuming otherwise. Koji's raw archive predates distro
  GPG signing, so integrity rides on a SHA-256 recorded at fetch time (the same trust model
  already used for the Nim/APL source tarballs), not GPG.
  **RETRACTED 2026-08-27 — this bullet used to end "Packages that haven't yet been observed
  to rot stay on a plain `dnf install <NVR>` pin; convert them the same way the first time
  they do." That is a policy of waiting to be broken, and it is withdrawn.** It left **36 of
  46 images** on rolling pins and **45 of 46** on a floating base tag, and the only reason it
  read as working is that nobody ever rebuilt without a cache. **Every pinned RPM now comes
  from Koji (0 rolling pins, enforced) and every base image is pinned by digest.**

- **AN IMAGE NOBODY REBUILDS FROM SCRATCH IS NOT A RECIPE, IT IS A LOCAL ACCIDENT — and the
  layer cache is what hides that from the machine that authored it.** Ratified 2026-08-27.
  The trigger was a request to bring peers to parity; the blocker was that the per-toolchain
  images were gone from the host and **nothing in the repo could tell us whether they still
  built.** They mostly did — the panic premise ("our NVRs don't work") was wrong, `c-toolchain`
  rebuilt in 26 s — but the *design* was one supersession away from the 2026-07-27 outage
  repeating, and two images were **already unbuildable and had been for weeks, silently**.
  Four distinct defect classes, all found by actually running the build:
  - **An incomplete pin is indistinguishable from rot, and it is the one you introduce
    yourself.** A Koji pin MUST carry its **version-locked dependency closure**:
    `rust-1.96.1-1.fc43` Requires `rust-std-static(x86-64) = 1.96.1-1.fc43`, `golang` requires
    `golang-bin` + `golang-src` at its own NVR, `glibc-static` requires `glibc-devel`. Pin the
    parent alone and it builds fine *until the rolling repo moves past the sibling*, then dies
    with `nothing provides X = <the exact version you pinned>` — which reads as rot and is not.
    **Four images shipped in that state** (`cargo` `datalog` `rust-wasm` `rust-wasm-wasmtime`),
    plus `asm-x86_64` whose `glibc-static-2.42-13` had *already* rotted against the base's
    `2.42-16`. Enforcement: `tools/koji-pin.py closure` (in `make images-audit`) reads
    `rpm -qpR` on each pinned RPM and reports any locked sibling not in the same group.
  - **Arch is a property of the BINARY, not the source package.** `koji-fetch.sh` hardcoded
    `x86_64`, but one source ships both — `glibc` → `glibc-static` is x86_64 while
    `sysroot-aarch64-fc43-glibc` is **noarch**; `rust` → `rust-std-static-wasm32-wasip1` is
    noarch. The hardcode turns a present package into a 404 that, again, reads exactly like a
    rotted NVR. Now tries both arches and says which it found.
  - **An upstream tarball can become UNFETCHABLE AT ITS RECORDED URL — but "deleted" is a
    conclusion, and ours was wrong. CORRECTED 2026-08-30.** This bullet used to read: *"GNU
    **removed** `apl-1.9.tar.gz` when 2.0 shipped — verified 404 across six mirrors and
    `ftp.gnu.org`, with the `apl/` directory listing exactly one file."* **GNU did not remove it.
    It REORGANIZED `gnu/apl/` into per-version subdirectories**, and
    `https://ftp.gnu.org/gnu/apl/apl-1.9/apl-1.9.tar.gz` answers **HTTP 200** (checked
    2026-08-30, `.sig` and Debian source alongside it). The 404s were real and the inference from
    them was not.
    **The methodological error is the durable half, and it is not about GNU: SIX MIRRORS OF ONE
    ARCHIVE ARE ONE OBSERVATION, NOT SIX.** Mirrors replicate layout, so checking more of them
    raises confidence without adding evidence — every one reproduced the same reorganization. A
    path change and a deletion are **indistinguishable from a single URL**, and the check that
    separates them is to `ls` the parent directory, which costs one request and was never run.
    **Before concluding an artifact is gone, list the directory above it.**
    The operational conclusion is unchanged and still correct: a distro archive (Koji,
    snapshot.debian.org) keeps everything at a stable path; **an upstream project's own download
    directory reorganizes without notice** — treat any `curl` of a project tarball as a rot risk
    equal to a dnf pin, and record the digest so any mirror, or any layout, can serve it.
  - **A mirror REDIRECTOR is not a mirror.** `ftpmirror.gnu.org` picks a different host per
    request and hands out ones that do not carry the project at all (measured: it 302'd to a
    host that 404'd while other mirrors served the file). Name the mirrors explicitly, in
    order, and let the digest make any of them safe.
  **Enforcement, three layers, because they answer different questions:** `tools/containers-gate.py`
  (in `make lint`, offline, ~0.1 s) — no rolling pins, every base digest-pinned, every remote
  download digest-verified; `make images-audit` (network, no build) — every recorded pin still
  resolves, still hashes, and carries its closure; **`make images-cold` / `tools/cold-build-gate.sh`
  (`--no-cache`, all 46, ~35 min) — the only one that asks the adopter's question.** The first two
  passing means the recipes are well-formed, NOT that they work; only the cold build knows that.
  Run the cold build before any release and whenever `containers/` changes. All three are
  regression-tested against planted defects.
  **AND NONE OF THE THREE ASKS WHETHER THE RECIPE STILL FITS THE TREE — the cold build proves the
  image BUILDS, not that the peer still RUNS against it.** RATIFIED 2026-08-28 (second occurrence of
  the incomplete-pin class, first in a non-RPM package manager, and it was introduced BY the
  46/46-green container overhaul). `containers/dart-toolchain` seeded its offline `PUB_CACHE` from
  its own throwaway pubspec pinning the three DIRECT deps exactly and letting every TRANSITIVE
  float. The `--no-cache` rebuild re-resolved `source_maps 0.10.13 → 0.10.14` and
  `vm_service 15.2.0 → 15.3.0` against pub.dev, the peer's committed `pubspec.lock` had not moved,
  and `dart pub get --offline --enforce-lockfile` correctly refused: *"Unable to satisfy
  pubspec.yaml using pubspec.lock"*. **The image built perfectly. The peer would not start.** Only
  running it asks the question, and `dart` had not been run since.
  **AN EXACT PIN ON THE DIRECT DEPS IS NOT A PIN ON WHAT LANDS IN THE CACHE** — the same statement
  `koji-pin.py closure` enforces for RPMs, in a package manager where nothing was watching. **The
  fix is never to regenerate the lockfile against whatever the image happened to resolve** (that
  rewrites a committed record to match an accident and breaks again on the next rebuild): the
  prefetch now seeds from the peer's OWN `pubspec.lock` with `--enforce-lockfile`, so the cache is
  the lockfile's closure BY CONSTRUCTION, the two cannot drift, and an unsatisfiable lockfile fails
  the IMAGE BUILD — which is the right place to find out. The second copy of the pins is deleted
  rather than re-synced. **Generalize: any image that vendors a dependency closure must derive it
  from the tree's own lockfile, not from a hand-maintained restatement of the top-level pins.**
- **A GIT WORKTREE NESTED INSIDE THE CHECKOUT IS RELABELED BY EVERY CONTAINER THAT MOUNTS THE CHECKOUT
  (2026-10-25).** Every harness mounts its tree with `:Z`, a recursive PRIVATE SELinux relabel. A worktree under
  `.claude/worktrees/` sits inside the main tree, so any container started on the main checkout relabels it too.
  A census running in the worktree then fails its writes partway with `permission denied`, which reads as a peer
  defect. Measured: minutes after a worktree was created, its `output/` carried the main checkout's container
  label (`s0:c1022,c1023`). ⇒ **Put a worktree that runs containers OUTSIDE the main tree** (`~/worktrees/…`).
  Give each concurrently-running agent its own worktree, and serialize censuses across them with one lock file
  (`flock ~/worktrees/.census.lock …`). A rootless-podman write from a sandboxed BACKGROUND shell can also fail
  `EACCES` where the same command in the foreground succeeds (`unison`); run podman-heavy steps in the foreground.
- **THREE BUILD INPUTS THAT EXISTED ON ONE DISK AND NOWHERE ELSE (2026-10-25, found by executing the
  read-only sweeps).**
  - (a) `datalog`'s recipe copied `entity-core-codec-ffi-c` alone, but the codec's CMake reads its draft session
    header from the sibling `../spec`, so `session.c` would not compile.
  - (b) Its GO-gate `Cargo.lock` was "committed" according to a comment, but `**/Cargo.lock` in `.gitignore`
    swallowed it.
  - (c) `riscv64`'s codec needs libsodium ≥ 1.0.21 for ML-KEM, and its Debian sysroot ships 1.0.18. Every earlier
    measurement ran on a `.so` left from before `session.c` existed, because the build rule runs only when the
    `.so` is absent.

  The common mechanism: the artifact or input survives locally, so nothing goes red until a FRESH tree builds.
  ⇒ **(a) is GATED since 2026-12-22**: `containers-gate` check 5 refuses a recipe that copies the C codec without
  `c-abi/spec` at the sibling path. It bit a second time first: `sqlite-toolchain` failed `images-cold` batch 2
  (2026-12-21) exactly as `datalog` had. *Until then this read: "Candidate checks, not yet written: … any `COPY` of a
  codec directory must carry `c-abi/spec` to the matching sibling path".* Still candidates: every lockfile a recipe
  passes `--locked` against must be a tracked file; and a peer's
  `profile.toml` interpreter version must agree with its Containerfile `ARG` (`apl`'s docs claimed GNU APL 1.9 for
  two months after the image moved to 2.0).
- **`Error: short-name resolution enforced but cannot prompt without a TTY` MEANS THE LOCAL IMAGE IS GONE, NOT THAT
  A NAME IS WRONG (2026-12-22).** The harnesses name images `entity-core-keystone/<x>:latest` with no registry, so
  when `localhost/entity-core-keystone/<x>` is absent podman tries to resolve the short name, cannot ask, and exits
  `125`. The census reports it as `rc=125 STALE JSON — this run wrote NO report`, and `run-s2.sh` fails AFTER the
  suite printed its pass line when only a SECOND image is missing (ocaml's KAT step needs `c-toolchain`). Measured
  2026-12-22: every `localhost/entity-core-keystone/*` image had been removed from the host between sessions, by
  nothing this repo ran. ⇒ `podman images | grep entity-core-keystone` before a measurement session; `make <image>`
  rebuilds one (1–4 min each from the named caches, which survived). Never prune to "clean up"; it is not ours to do.
