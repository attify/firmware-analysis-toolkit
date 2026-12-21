# AGENTS.md

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for setup and verification.

## Documentation

`docs/` is the mdBook source and `docs/SUMMARY.md` defines the navigation.
Build with `mdbook build`; check chapters, links, and anchors with `python3 scripts/check-doc-links.py`.
`.github/workflows/docs.yml` publishes the book to [GitHub Pages](https://attify.github.io/firmware-analysis-toolkit/) on `master`.

## Rust workspace

Workspace crates use Rust 2024, Cargo resolver 3, and a minimum compiler version of Rust 1.91.
Keep dependency upgrades separate from edition changes.
`rustfmt.toml` retains the existing formatting style so edition changes do not reformat unrelated code.
Use `tests/support/subprocess.rs` for tests that need a custom environment or working directory; configure the child command instead of mutating the test process.

## Releases

Follow [RELEASING.md](RELEASING.md) for versioning, validation, packaging, and publication.
Use one `vMAJOR.MINOR.PATCH` product tag and one shared workspace version.
Keep runtime-data and citation versions synchronized through `cargo-release` replacements.
Release notes describe user-facing changes; the first regular release introduces the product and its migration path.
Use `cargo-dist` for native GitHub platform builds and archive smoke tests; publishing is an explicit maintainer workflow dispatch.

## Firmware extraction

`fat_extract::pipeline` owns the recursive container and embedded-region queue and per-artifact outcomes.
`output::OutputTree` owns staged publication, path validation, shared output limits, and deferred symlinks.
SquashFS header, inode, codec, and cached metadata readers remain separate; new formats reuse the output contract.
Carved images and directory names alone do not establish rootfs recovery; unresolved branches must leave fallback available.
Explicit native selection must not invoke external filesystem fallback.
Keep `search --all-files` byte offsets tied to the scanned file.
JFFS2 reconstruction validates node and data CRCs, applies inode versions and dirent deletions, and queues reconstructed regular files for recursive inspection.
Do not treat gzip signatures inside fragmented filesystem data as contiguous streams or suppress unresolved artifacts to improve aggregate status. Gzip output directories identify the artifact and compression format, not a kernel role.
Keep `identify` member inspection bounded. Nested offsets are member-relative, and unresolved spans stay visible.

## MCU analysis and terminal reports

**Raw MCU identification** (`fat_analyze::mcu`): Structural vector candidates, family evidence, and code mapping are independent.
`identify_mcu` preserves unresolved mappings and rejected-candidate diagnostics; family-pack strings only corroborate compatible SRAM/executable ranges.
`ImageLayoutReport.vector_address` maps the selected vector table's file offset to memory.
`image_measurements` reports exact whole-image periods and uniform regions without attributing repetition to encryption.
Both `identify` and `inspect mcu` consume these models.

**MCU static evidence**: Fast and detailed inspection share `mcu::scan_vector_table`; counts describe populated pointers, not enabled IRQs or default-handler roles.
`mcu_code` follows supported Thumb control flow from mapped vector seeds with explicit budgets and reports candidate functions, literal/string references, and local constant-derived accesses.
`mcu_registers` attaches profile names to that evidence without promoting literal loads into accesses.
Declarative `fat_family::mcu_packs` data owns vendor ranges, identity markers, reserved slots, core attribution, and sourced register definitions; unknown profiles retain raw addresses.
Register aliases/part conditions remain unresolved unless supported.

**Terminal reports** (`fat_cli::report`): human text reports across identification, inspection, audit, taint, static analysis, query/discovery, diff, debug, and runtime/trace/ops commands share width-aware sections, aligned colon-on-key labeled values, wrapping tables, `Report::raw_line` for copyable verbatim lines, and structured `FindingEntry` / `Report::finding` presentation.
`mcu_report` owns MCU text presentation.
`terminal_table::render` provides reusable table rendering without a `Report`; `terminal_text` shares width, wrapping, `key_value`, and `file_label` helpers.
Borders and section dividers are independent of color settings.
Use `Palette` for semantic colors, keep evidence readable without color, and preserve all displayed values when tables stack on narrow terminals.
Rendering must not alter analysis models or JSON output; confidence labels must not be converted into invented numeric scores.
Default text reports show matched findings and useful measurements.
Omit empty sections, absent-feature rows, and diagnostic notes/limits footers.
Keep essential qualifications on the finding itself; full diagnostics remain in JSON.
`identify` gives a short identity/image overview.
`inspect mcu` groups findings by image mapping, startup, interrupts, and hardware.
`--details` expands the same groups with reference tables.
Summarize repeated relationships in the overview; keep raw pointers, instruction sites, and accounting in details.
Presentation flags do not change analysis or JSON.
Descriptions state concrete observations and applicability conditions directly.
Avoid generic proof disclaimers such as "presence is not established"; use precise labels and fields to distinguish static accesses, constants, and profile matches.

## Recorded session reports

Use readable times and omit the session and run ID line from the text summaries of `observe net` and `debug suggest`. Printed and saved JSON retain the original timestamps and IDs. An endpoint's optional `recorded_state` describes the matching readiness record for that run. Never use it as current listener evidence.

## Edge AI inventory

`fat_analyze::edge_ai` owns explicit file, directory and project inputs, bounded readers and the v2 inventory. Both project triggers pass one inventory to the plugin host. Keep v1 findings and terminal reports as projections. Distinguish models, locations, path references, filename hints, opaque components and blocked inputs. Preserve per-location extent evidence. Only a known boundary supports an exact object digest. Keep extraction decisions in `fat_extract`, and never execute model payloads.

## ELF symbol inspection

`fat_analyze::symbol_elf` shares one `st_shndx`-based ELF section reader between symbol discovery (`elf_symbols`), enrichment (`symbol_enrich`) and model extent checks; never infer sections from virtual addresses. Section and region labels come from section flags, and `--in-flash` includes read-only and executable sections. Demangling keeps raw names for selection and drains `c++filt` concurrently so large symbol tables cannot deadlock. Diff reports use their own schema version, and selection, rendering, and diffing remain separate modules. Totals are the union of symbol ranges per section, so aliases count once; the default table is capped at 25 rows and hides symbols that occupy no image bytes, while CSV, JSONL, and `--json` stay complete unless `--limit` is given.

## Decompilation

`fat_taint::recon::r2::R2Session` owns the shared r2pipe session lifecycle, `Drop` cleanup, and optional MIPS `anal.gp` via `fat_analyze::mips_gp`.
`fat_cli::decompile_cmd` owns the one-shot assembly and decompilation views. `fat_cli::resolve_cmd` owns expression evaluation and bounded reads from ELF mappings.
`fat_cli::walk_cmd` pools sessions by canonical binary path and effective GP. Keep walk targets separate from executable r2 commands. Walk scripts require explicit `--allow-scripts`. Empty or malformed pin checks must fail.
`--script` files are applied after analysis and before `pdg`; they are user-authored r2 commands (`afn`, `afvn`, `CC`) and remain the reviewable source of truth for names.
Report script failures with the script path and line, and do not treat r2ghidra's install hint as pseudocode.
Never execute LuaJIT bytecode in `inspect luajit`. Keep text and `--json` on one model.

## Shell audit

`fat_cli::audit_cmd` owns `audit shell`; `fat_taint::shell_audit` joins `shell_scan` hits to `shell_taint` flows on `(file, line, family)` and keeps sink-only hits.
It uses only the embedded `shell-base` sources; target-specific sources remain a `--source-profile` overlay on `fat taint --lang shell`.
Unknown `--family` names fail with the loaded profile's available family list instead of emitting an empty report.
`audit c` builds a Joern CPG from a C tree through `fat_taint::proof::cpg`; `--decompiled` cleans copies with `normalizer::clean` first so `sym.*`/`_reloc.*` and r2ghidra intrinsics parse.

`fat_taint::shell_scan` classifies scripts by `.sh` extension or a first-line shell shebang. Search uses `read_script_evidence` to read a bounded first line and shares `script_evidence` with audit and taint. Keep the matched line with its evidence. Never infer scripts from body content or classify a truncated interpreter. `search scripts` walks the supplied directory or explicit `--path` without narrowing the inventory to nested rootfs candidates. Escape controls in text only.

Shell sink matching is shared by `shell_scan` and `shell_taint` in `shell_match`: a profile family's `command_pattern` restricts its regex to the invoked command (basename or BusyBox/ToyBox applet) and `requires_unquoted_argument` requires an unquoted expansion in a command argument. Shell taint tracks every distinct named source per sink and binds function `$1..$N` at each call site; uncalled functions are analysed once with generic positional sources.

## ESP-IDF partition inspection

`fat_analyze::esp_partition` discovers and validates plaintext ESP-IDF partition tables; `fat_core::esp_partition` owns the shared evidence.
`identify` and `inspect headers` use the same scan and terminal renderer.
Table and entry file offsets are separate from partition flash addresses: never infer the dump's flash base from the default table location or manufacture payload regions from it.
Legacy tables may lack MD5; a valid MD5 is table integrity, not authenticity.

## BMC inspection

`fat_analyze::fit` interprets FIT metadata using the shared validated FDT reader in `firmware_formats`; `fat_core::fit` owns its serializable evidence. Image signatures, configuration signatures, and control-FDT key requirements remain distinct. A completely interpreted blob is required before emitting absence-based findings; signature metadata is not cryptographic verification or enforcement.

`fat_analyze::boot_env` owns bounded, CRC-validated raw environment discovery. Region sizes include their headers; preserve offsets, CRC byte order, and redundant flags without selecting an active environment. `fat_analyze::bmc` assembles layout, FIT, environment and located marker evidence. `fat_cli::bmc_cmd` renders text, JSON and SARIF from the same model; presentation flags never change analysis.

Derived AMI FMH partition mapping stays separate from the raw flash layout.

`bootloader inspect` and project `preflight` share `ProjectBootMode`. Keep the plain, panel and JSON views aligned. Signal-only preflight omits `boot_mode`.
Gate embedded BMC profile IDs on an exact input hash match. Keep preflight backend selection unchanged. Use an explicit `--pack` to select an embedded profile.

Raw bootloader text analysis stores assignments in `BootloaderSnapshot.raw_env_hints`; these are unvalidated strings, not boot-policy findings or emulation inputs. Keep imported/legacy `env_variables` separate from those hints and from `BootEnvScan` CRC-validated regions. Older snapshots must remain readable.

## Emulation launch contracts

Keep the legacy `fat-qemu-direct` wrapper protocol separate from stock QEMU system arguments. User-mode candidate selection must preserve architecture and byte order. A backend registry entry alone does not establish CLI launch support.

## BMC emulation

`fat_core::bmc_boot` owns the explicit, hash-pinned flash/vendor-kernel contract. `fat_emulate::bmc_runner` owns native launch arguments; `fat_cli::bmc_emulate` stages private inputs and performs bounded loopback Redfish observations. Reuse FAT native process ownership and lifecycle. FIT boot assets use the validated FDT reader and require SHA-256 integrity checks; never conflate this with signature verification. Record boot-chain bypass, exact asset hashes and each DTB adaptation. Never seed these modes from raw environment hints. Keep NIC subnets distinct and forwarding on loopback. Current BMC validators are the canonical Redfish ServiceRoot probe; reject unsupported validators. Current service readiness must be refreshed and kept separate from process state and historical observations. Vendor images and validation filesystems stay outside Git.
A native BMC restart after `--stop` with the same `--session-id` uses a new run and staging.

`fat_cli::bmc_session` owns the disposable-account Redfish experiment. Require distinct principals, a usable ReadOnly session, denied cross-account mutation with unchanged state, and an administrator positive control. Restore the target and verify token revocation; an unknown session handle or cleanup failure must prevent success. Credentials/tokens stay out of arguments and reports. `fat_cli::bmc_process` owns Unix userspace debugging through an owned temporary loopback SSH forward. Bound helper process groups and transcripts, compare guest PID start time and executable identity, and report resume/forward cleanup separately. Firmware account provisioning, SSH shell changes and gdbserver installation remain explicit lab setup, outside automatic FAT boot adaptations.

## Sensor demonstration

`fat_cli::sensor_demo` builds only the bundled MPS2 AN385 example. Keep the board selection explicit, the UART replay bounded and the masked interrupt control failing. Report the image digest and observations separately from static MCU evidence. The optional passive hinge example uses physics timestamps and sends no actuator commands.

`fat_cli::simulate` stages fixed sources from `crates/fat_cli/assets/simulation`. Keep the optional Python packages local to their scenarios. The Renode test sends only a request byte over UART and measures I²C separately. The joint test uses `sensor-demo` and verifies ROS delivery after the firmware check. Keep live ROS local and require a new directory for bag output. Compare the attached and disconnected cases with identical firmware. Run `python3 -B -m unittest discover -s crates/fat_cli/assets/simulation` and opt in to live tests with `FAT_TEST_RENODE=1` and `FAT_TEST_ROS2=1`.
