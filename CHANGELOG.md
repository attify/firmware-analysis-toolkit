# Changelog

## [Unreleased]

### Added

- `fat resolve` evaluates ELF symbol and address expressions and previews mapped
  bytes. `fat walk` runs repeatable YAML or JSON steps and checks results against
  saved snapshots or assertions. `decompile` accepts symbols, instruction windows
  and `--no-save`. MIPS32 PIC analysis now resolves the global pointer and reports
  GOT references in `xref-search`, including loads through an alternate base
  register, with optional disassembly context.

- `audit c --rootfs <dir>` builds a Joern CPG from C sources and runs command-injection proof queries. `--decompiled` first cleans r2ghidra/Ghidra pseudocode (`sym.*`, `_reloc.*`, undefined types) into a temporary tree. CPGs are published atomically only after c2cpg succeeds, preserving an existing `--cpg` file on failure. Without `--cpg`, JSON reports `"cpg": null` and `"cpg_retained": false`; text mode prints no deleted artifact path.
- Shell taint binds function positional parameters to the resolved caller arguments at each call site, reports every distinct named source reaching a sink, and ignores command words inside other commands' arguments (for example `echo "cannot mount! [$RESULT]"`). The built-in `shell-command-exec` sink profile is now `version: 2` (`command_pattern`, `requires_unquoted_argument`); version 2 profiles require FAT 2.2.0+, while existing version 1 profiles remain valid.
- `fat edge-ai scan` accepts a file or saved project alongside directory scans.
  It reads embedded TFLite graphs and three Novatek layouts, tracks companions
  and partial recovery, and distinguishes opaque wrappers and hints from models.
  `--json --schema v2` includes tensor data and locations. `fat edge-ai diff`
  compares content, descriptors and I/O. Extraction and analysis refresh the
  same project inventory, including app trees without a selected rootfs.
- Native extraction recovers clean UBI v1 dynamic volumes and clean UBIFS v4
  filesystems with simple keys and uncompressed or LZO1X data. It also recovers
  complete Hikvision DFR and FD packs, including those embedded in DAV images
  as LZMA streams with declared sizes. Unresolved regions remain visible.
- Edge AI inventories distinguish same-tree model links, matches in another
  tree, file-only matches and unresolved references. They show encrypted ZIP
  member names and report Hikvision wrapper fields without decoding the contents.

- `fat search scripts --rootfs` finds shell scripts by `.sh` extension or a
  first-line shell shebang (`sh`, `bash`, `ash`, `dash`, `hush`, `ksh`, `mksh`,
  `zsh`, including `env` and BusyBox/ToyBox wrappers). It scans the supplied
  directory, including files alongside nested filesystems. Use `--path` to
  narrow the scan, `--summary` for one line per script or `--json` for
  `script-search-report/v1`.

- An opt-in, offline fixture checks Linux guest boot and loopback HTTP readiness
  with operator-supplied, hash-pinned kernel and static BusyBox inputs.

- `audit shell --rootfs` runs the built-in shell sink profile and the shell
  taint pass over the same tree, then joins every sink hit with the
  source-to-sink flows that end on its file, line, and family. Sink-only hits
  stay in the text and JSON report; `--profile` loads other shell-target
  profiles and `--family` narrows the report.

- `fat simulate temperature` checks an I²C sensor on a virtual STM32F4 in Renode.
  `fat simulate joint` replays a MuJoCo hinge through the QEMU receiver with
  optional ROS 2 delivery or offline rosbag2 verification.

- The embedded `bmc-asrock-b650d4u-7.02.00` profile selects the original FIT
  kernel and DTB for the matching ASRock B650D4U image. FAT checks the full
  input SHA-256 and stages the first 64 MiB, excluding the 264-byte trailer.

- `fat sensor-demo` checks a bundled Cortex-M3 UART receiver in QEMU with a digit trace and a masked interrupt control.

- `observe net` and `debug suggest` include recorded run status, network
  source and available timestamps in JSON and saved reports.

- Native ESP-IDF partition-table discovery in `identify`, `inspect headers`, and
  `inspect layout`, including custom table locations, optional MD5 validation,
  legacy tables, and separate file offsets and flash addresses.

- `inspect symbols` lists ELF symbols with byte sizes, section and region filters, batched name input, bounded hex previews, demangling, and two-file symbol diffs. The default table shows the 25 largest symbols and hides zero-size, absolute, and undefined entries. Use `--all` to see every match or `--limit N` to set the row count. CSV, JSONL, and JSON include every match by default. Totals count shared bytes once per section and exclude absolute and undefined entries. Text diffs list only changed, added, and removed symbols.

- `fat inspect luajit <file> [--json]` statically inspects LuaJIT version-1
  bytecode dumps without executing them. `--file` is also accepted.
- An offline preparer and guide stage a disposable, hash-pinned Archer C20 v4
  OpenWrt LuCI lab from operator-supplied inputs, with a rehosting profile
  template and printed launch, status and stop commands.

- The disposable LuCI lab recovers failed bootstrap script and module GETs in
  staged copies only, with one fallback per script and one bounded status-0
  retry. `--stock-luci` keeps the shipped bytes.

### Changed

- `emulate` and `fat doctor` check prerequisites for the selected backend mode:
  managed-bundle assets are verified, the system kernel directory and digest
  are checked, qemu-direct launch tools are separated from boot readiness, and
  docker-native is reported without a CLI launch adapter.

- `preflight` reports embedded BMC profile IDs on an exact input hash match,
  but selecting an embedded profile still requires `--pack`; backend ranking
  is unchanged.
- Shared width-aware terminal report presentation (`Report`, bordered tables,
  semantic severity badges, structured findings, and consistent empty states)
  now covers `audit shell`, `sink-discovery`, `taint`, `taint-cross`, static
  analysis (`bootloader-handoff`, `crypto-census`, `handler-table`,
  `identify-launcher`, `signature-fit`, `trust-boundary`, `xref-search`),
  query/triage (`chain-query`, `invariant-query`, `patch-check`, `taint-query`,
  `verify`, `discover`), diff/debug (`diff role`, `diff firmware`, `debug`),
  and runtime/trace/ops (`observe`, `probe`, `rehosting-trace`, `sdk-trace`,
  `trace-ingest`, `experiment`, `data`, `kernel`). Passing an unknown
  `--family` name to `audit shell` or `sink-discovery --rootfs` fails with the
  list of available families instead of silently reporting zero findings.
- `observe net` and `debug suggest` show UTC times and keep IDs in JSON.
  Network reports label recorded readiness in text and include each matched
  endpoint's `recorded_state` in JSON.
- `inspect bmc` reports static AMI FMH partition names, offsets, sizes, and derived MTD mapping.
- `inspect bmc` qualifies `BOOT-FIT-HASH-ONLY` as stored metadata with untested bootloader enforcement and documents that a hash-only FIT is not proof of an unsigned boot chain.
- `inspect bmc` groups matching environment values and puts the FIT
  configuration and components together. `rehost profiles list` labels
  profile names, boot modes and machines.
- `identify` shows structured firmware as a file layout with offsets, sizes,
  and nested objects. `--details` lists the layout before byte measurements.
- `identify` lists ZIP and TAR members with bounded member-relative layout and skip reasons.
- `fat crypto` and `fat crypto-extract` show live progress stages on interactive
  runs and a structured terminal report; `--full` expands capped rows and is
  now supported on `crypto-extract`.

- `emulate` prints a compact failure reason for each launch attempt, including
  fallback and restart attempts, instead of a large generic run view.

### Fixed

- `--port` values are inputs, not live listeners. `emulate status`, `run status`
  and network reports now separate requested ports from active and recorded
  endpoints, including prefixed endpoint labels.

- `search --all-files` searches text files line by line and raw binary files as
  printable strings with byte offsets.

- Shell audit, taint and script search recognize shebangs without a trailing
  newline and distinguish `env` option arguments from the interpreter.
  A `fish` shebang or a path containing `sh` alone no longer qualifies.
- `fat taint` confirms Reaching Definitions flows on angr 10, reporting
  `confirmed-rd` instead of `co-occurrence-only`; primary-source findings return
  to High severity and command-execution flows can reach Critical.
- `preflight` leaves the device family unknown and skips family-specific backend
  recommendations when signals are insufficient or conflicting. Reports show
  architecture and filesystem inputs with their sources.
- QEMU selection rejects incompatible ARM64 and MIPS fallbacks. Stock QEMU no longer receives legacy wrapper flags, and Docker Native is unavailable for emulation.
- `analyze` supplies the full inventory of ELF executables and shared objects
  to plugins and reports the number of records provided.
- Runtime confidence includes pack goals and distinguishes partial validation.
  Guest file checks are marked degraded until a runtime collector is available.
- Finite service launches without a runtime handoff finish with no active
  endpoints. Stopping a run preserves goal progress.
- `analyze` measures userspace architecture and counts executables and shared
  libraries from ELF headers. It distinguishes a configured init path from
  BusyBox presence. `preflight` reports the architecture signal's source.
- Kernel selection prefers a verified, compatible managed bundle over an
  external profile with a stronger family or tier match. Explicit demotions
  still take priority.
- `analyze` reserves `arch:mixed` for two or more identified architectures.
  Unrecognized ELF headers stay visible in the counts and prevent a single
  architecture guess from incomplete evidence.
- `bootloader inspect` and `preflight` report `inspect-only` for projects
  with only raw bootloader hints. Project preflight JSON includes the boot
  mode and reason.
- `extract` separates root filesystem totals from all output, reports partial
  artifact counts and excludes systemd units from kernel candidates.
- Saved service and network snapshots no longer count as live listener
  evidence during readiness validation.
- Native JFFS2 extraction skips device metadata without discarding valid
  regular files. The extraction summary groups repeated failure reasons.
- `observe ps` names the selected backend and run status when guest process
  snapshots are unsupported, and explains the limits of recorded endpoints.
- `inspect envelope` labels its 32-byte entropy sample. `tree --summary` labels
  matched files and wraps long rows. `observe net` and `debug suggest` identify
  saved endpoints and their recorded run status.
- `inspect envelope` and `detect-encryption` identify ZIP archives from matching
  headers and report DEFLATE and encryption flags separately from entropy.
  Sparse repeats in a high-entropy blob no longer imply plaintext.

- Missing external kernels now report the selected image, separate installation options and digest requirement.

- `identify`, `inspect headers`, and `inspect layout` group JFFS2 nodes into
  runs across up to 64 KiB of erased padding. Each run ends at its last
  accepted node. A run does not establish a partition boundary.
- `data verify` reports the active data version, FAT version and required
  compatibility range when they disagree, and preserves file integrity errors.
- `identify` keeps compression members that cross filesystem boundaries visible.
  Use `--details` to see nested members and headers whose spans are unresolved.
- `emulate --stop` selects a single active run, verifies native process
  ownership before signaling, and reports exit separately from saved endpoints.

- `identify`, `inspect headers`, and `inspect layout` report one region per JFFS2
  filesystem instead of one per CRC-valid node, which produced thousands of
  overlapping structure rows for real flash images. Runs joined by erased
  padding or CRC-valid unsupported nodes are reported as a single region, and
  container roles and filesystem measurements appear in the details column.
  Compression members that start inside a filesystem no longer add a second
  overview row when their own span is unresolved.

- A native BMC session restarted after `--stop` with the same `--session-id`
  uses a new run and staging.
- `trust-map`, `update-path`, and `trust-boundary` now print their text reports
  to stdout.
- Native emulation verifies that runtime directories actually exist before
  starting init and hands off to stock OpenWrt `/sbin/init` when no explicit
  init is configured, so boot no longer stalls around `ubusd`.

## [2.1.0]

See the [release notes](release-notes/v2.1.0.md) for installation and upgrade instructions.

### Added

- `fat data install --release` downloads the `fat-data-<version>.zip` and `.sha256` assets for the running executable, verifies them, and activates the data, so a `cargo install` or `cargo binstall` setup needs one follow-up command. `--archive` still installs a local directory or ZIP for offline or pinned installs.

- `decompile --script` applies repeatable r2 rename/comment scripts after
  analysis and before `pdg`, so `afn`, `afvn`, and `CC` names reach the emitted
  pseudocode. Missing scripts and failed script lines report their path and line.

- `experiment external validate` checks pinned external campaign setup, replay
  inputs, evidence, timeouts, and cleanup declarations. `experiment external
  run` executes one exact argv replay and stores its input, logs, outcome, and
  cleanup result in the existing FAT session and artifact model.

- `debug redfish-session` tests session creation, ReadOnly cross-account denial, an administrator positive control, target restoration and token revocation on an emulated BMC. `debug process` attaches userspace GDB over an owned temporary SSH forward and records process identity, detach and cleanup results.

- Hash-pinned BMC profiles for native full-flash and vendor-kernel boot, including verified FIT kernel/DTB/initramfs assets, explicit DTB adaptations, private snapshot flash, and fresh loopback Redfish readiness observations.

- `inspect bmc` reports raw flash layout, FIT authentication metadata, located BMC markers, and CRC-validated U-Boot environments with text, JSON, and SARIF output.

### Changed

- Expanded BMC inspection and native JFFS2 guidance in the command help and documentation, including extraction outcomes, case-sensitive storage, and source-build availability.
- Replaced Binwalk with binwalk-ng 4.0.0 in the source installer, including upgrades of existing installations.
- Added automatic installation of Sasquatch and lzop for SquashFS and LZO extraction.
- Raised the minimum supported Rust version to 1.91.
- Installation documentation now leads with the prebuilt release archives and `cargo binstall`; `cargo install` is documented as the source-build path, and the CLI carries `cargo binstall` metadata so the matching cargo-dist archive is fetched instead of compiling.
- FAT publishes to crates.io as `firmware-analysis-toolkit`, so `cargo install` and `cargo binstall firmware-analysis-toolkit` install the CLI; the `fat-toolkit-*` crates are published as its dependencies. `scripts/publish-crates.sh` publishes them in dependency order, and the `Publish to crates.io` workflow exposes it as a maintainer dispatch.

### Fixed

- `decompile` reports r2ghidra's install hint as an error instead of writing it
  to the raw C output as if it were pseudocode.

- Native debug commands attach to recorded Unix serial/monitor sockets; inactive runs no longer advertise historical validated surfaces as current.

- Gzip outputs use artifact-ID/format directories (for example, `0004-gzip`) instead of implying that every compressed payload is a kernel.
- Raw bootloader assignments are reported as `raw_env_hints`, separately from imported environment values and CRC-validated BMC environments. Raw strings no longer generate boot-policy findings or seed emulation settings.
- Native JFFS2 extraction reconstructs fragmented and versioned files before decoding embedded gzip streams, preserving CRC checks and per-artifact failures.

## [2.0.1]

See the [release notes](release-notes/v2.0.1.md) for installation and retry instructions.

### Added

- Native recursive ZIP, TAR, and gzip extraction with SquashFS 2/3/4 decoding, including both byte orders and legacy LZMA block layouts.
- Extraction manifests include per-artifact lineage, decoder outcomes, limits, and recovery status.
- An Arch Linux and Omarchy installation guide with tested prerequisites, optional tools, and extraction verification steps.

### Fixed

- Carved images and empty output directories no longer stop rootfs recovery attempts.
- Healthy bootloader tmux sessions are reused on tmux versions that sanitize control characters in display formats.
- Binwalk runs that exit without scanning any files are retried up to twice within the original timeout, preserving failed attempts and reporting a failure if scanning never starts.
- Automatic native dependency installation recognizes Omarchy and other distributions declaring `ID_LIKE=arch`, while preserving explicitly supported distribution recipes.

## [2.0.0]

First regular release of the Rust-based FAT CLI.
See the [release notes](release-notes/v2.0.0.md) for capabilities, installation, and migration from FAT 1.x.

### Added

- A shared Rust CLI for firmware identification, extraction, binary and filesystem analysis, and emulation workflows.
- Versioned runtime-data bundles with installation and integrity verification.
- Portable archives with bundled runtime data for macOS Apple Silicon and Intel, Linux x86-64 and ARM64, and Windows x86-64.
- A maintainer release workflow using `cargo-release`, `git-cliff`, `cargo-dist`, and GitHub CLI, with synchronized versions and release links in the README.
- `identify` and `inspect mcu` show compact overviews by default.
  `--details` expands related findings into grouped reference tables; JSON stays unchanged.
- `inspect mcu` reports bounded Thumb code and function candidates, referenced strings, recovered initialization descriptors, and decoded MMIO accesses.
  Literal address references remain separate from reads/writes.
  LPC13xx and Cortex-M3 register names carry documentation sources, alias conditions, and profile-selection provenance; unsupported control flow remains unresolved.

### Fixed

- Identification and MCU tables have outer borders and row separators.
  MCU hardware tables label register addresses and operations explicitly.
- Report tables use a shared renderer; Unicode borders and section dividers remain visible when ANSI colors are disabled.
- MCU terminal output omits the security-controls summary table.
- MCU register descriptions retain chip and DLAB conditions without repetitive proof disclaimers; register metadata uses direct descriptions of observations.
- Default identification and MCU inspection reports omit unmatched sections, absent-feature rows, and explanatory notes/limits footers, keeping matched findings and measurements prominent.
  JSON diagnostics are unchanged.
- `identify` and `inspect mcu` share readable terminal reports with semantic colors, grouped evidence, wrapping tables, and narrow-terminal layouts.
  Confidence labels no longer display invented percentages; identity rows group repeated text while retaining every offset.
  Plain text and JSON remain usable without color, and analysis results are unchanged.
- Fast and detailed MCU reports share vector bounds and populated-handler counts, distinguishing core exceptions, external IRQs, reserved slots, and unpopulated slots.
  Shared targets no longer imply default handlers or an interrupt-driven execution model.
  Vendor address/identity rules live in family profiles, and wide conditional Thumb branches use the correct encoding.
- MCU identification retains vector evidence independently of family and load address, recognizes LPC13xx boot ROM mappings, and reports ASCII/UTF-16LE identity evidence with offsets.
  `identify` and `inspect mcu` share this assessment; explicit bases participate in startup addressing.
- Repeated image copies and uniform fill are measured separately.
  Repeated blocks alone no longer imply ECB encryption or trigger encryption gates.
  Known containers are selected by format signatures rather than entropy; UTPK recognition requires its fixed-position TEA marker as well as its magic.
