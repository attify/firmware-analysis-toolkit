# Command reference

`fat -h` lists every command grouped by task, starting with `identify` and `doctor`. `fat --help` adds common workflows and examples. Every subcommand also has its own `--help` output and examples. Help uses color in a terminal and stays plain when piped; `FAT_COLOR=always` forces color and `FAT_COLOR=never` disables it.

## Projects and extraction

| Command | Purpose |
| --- | --- |
| `new`, `list`, `info`, `delete` | Manage project workspaces under `.fat-projects/` |
| `identify` | Classify evidence in an unknown file or directory and list ZIP and TAR members with member-relative layout and skip reasons |
| `extract` | Recursively unpack firmware and record filesystem recovery and per-artifact outcomes |
| `extract-payload`, `carve` | Extract a known byte range or format-sized object |
| `analyze` | Derive project signals, findings, and the bootloader snapshot |
| `doctor` | Report external-tool and backend readiness |
| `data`, `kernel` | Install and verify runtime data and maintained kernels |

`fat extract firmware.zip --extractor native --json` uses the built-in container and filesystem decoders. The default `auto` selection retains fallback extraction when native recovery is incomplete. `recovery_status` is `rootfs_recovered`, `files_only`, or `partial`; the `artifacts` array explains each recognized branch. `work/native-artifacts.json` also preserves native outcomes when the command cannot produce a final manifest.

Native JFFS2 extraction validates CRCs and reconstructs file versions and fragments before inspecting nested gzip streams. Unsupported codecs and incomplete files remain unresolved. Explicit `--extractor native` does not invoke external fallback; see the [BMC extraction workflow](bmc-inspection.md#extracting-filesystems) for an example and supported formats.

For firmware with case-distinct names, create the project on a case-sensitive volume: `fat new firmware.zip --projects-dir /path/to/case-sensitive/projects`, then extract that project. On macOS, use a case-sensitive APFS volume or disk image. Existing project and extractor-selection arguments remain available.

## Firmware structure and classification

| Command | Purpose |
| --- | --- |
| `inspect` | Inspect headers, layout, carved artifacts, BMC flash, or bare-metal metadata |
| `inspect bmc` | Report FIT authentication metadata, located platform markers, CRC-valid U-Boot environments, and static AMI FMH partitions with derived MTD mapping from raw flash |
| `inspect update`, `inspect envelope` | Build update-envelope and trust-path evidence |
| `inspect luajit` | Statically inspect LuaJIT version-1 bytecode dumps without executing them |
| `detect-encryption`, `compare` | Measure opaque wrappers and compare envelope boundaries |
| `diff role`, `diff firmware` | Compare binaries by role or projects across filesystem, configuration, and binary layers |
| `bootloader` | Inspect bootloader images, environments, handoff, and sessions |

`fat inspect bmc --file flash.mtd --details` expands the text report. Use `--json` or `--sarif` for structured output and `--fail-on-warning` to emit the report before returning a failing status for warning/error findings. Both `--env-offset` and `--env-size` are required for an explicit environment region. See [BMC inspection](bmc-inspection.md) for search bounds, the FMH partition map, and the distinction between signature metadata and boot enforcement.

### ESP-IDF partition tables

`identify` and `inspect headers` discover plaintext ESP-IDF partition tables in
flash dumps, merged images, and standalone table binaries. The scan validates
framing, alignment, ranges, labels, and MD5 when present, and accepts legacy
tables without MD5. Partition offsets are flash addresses, not automatically
file offsets. See [ESP-IDF partition tables](guides/esp-idf.md) for the full
workflow and limits.

## Filesystem evidence

| Command | Purpose |
| --- | --- |
| `ls`, `tree` | Inventory-oriented filesystem views with optional evidence-backed labels |
| `search` | Search printable strings. `--all-files` searches text files line by line and raw binary files as printable strings with byte offsets |
| `search scripts` | List shell scripts throughout a directory by `.sh` extension or shell shebang |
| `xref-search` | Find pointers and code references to an address, string or symbol, including MIPS PIC GOT loads. Add `--context N` for disassembly |
| `source-map`, `startup-map` | Map inputs to consumers and startup metadata to binaries |
| `trust-map`, `trust-boundary` | Identify governing update paths and trust boundaries |
| `crypto-census`, `crypto`, `crypto-extract` | Locate reused crypto material and embedded keys, certificates, or blobs |
| `edge-ai` | [Inventory and compare models](guides/edge-ai-android.md#edge-ai-models) in files, directories and projects |
| `android` | Analyze APK inventory, discovery leads, locality, and capability chains |

See [Filesystem analysis](guides/filesystem.md) for `--all-files` scope and search profiles.

## Binary analysis

| Command | Purpose |
| --- | --- |
| `r2-triage` | Profile a binary with radare2 and rank audit targets |
| `sink-discovery`, `handler-table` | Find sink candidates and URL or command dispatch tables |
| `identify-launcher`, `inspect-handoff` | Detect thin launchers and inspect downstream implementation artifacts |
| `decompile` | Decompile a function by address or symbol. Use `--asm` for disassembly, `--both` for both views and `--no-save` to skip writing C files |
| `resolve` | Evaluate address expressions and inspect mapped bytes, strings or integers with section and symbol information |
| `walk` | Run a sequence of YAML or JSON steps and check results against a snapshot or assertions |
| `taint`, `taint-query`, `taint-cross` | Trace data flow, ask precise path questions, and stitch cross-binary state |
| `taint --lang shell` | Trace source-to-sink flows through shell scripts with a tree-sitter-bash AST |
| `audit shell` | Sweep a rootfs of shell scripts with sink profiles and attach source-to-sink provenance |
| `audit c` | Build a Joern CPG from C sources (optionally cleaned decompiled C) and run command-injection proof queries |
| `sdk-trace`, `bundle-reality`, `runtime-plane` | Inspect dependencies and compare runtime metadata with filesystem reality |

See [LuaJIT bytecode](guides/binary-analysis.md#luajit-bytecode) for the reported fields, offsets and limits. `--file` is accepted in place of the positional path.

`resolve`, `gp` and symbol lookups run in Rust. ELF string searches use `rabin2`. Disassembly and context windows require `r2`, and pseudocode requires the r2ghidra plugin. See [Binary triage and decompilation](guides/binary-analysis.md) for a complete walk.

## Invariants, chains, and verification

| Command | Purpose |
| --- | --- |
| `invariant query` | Query security invariants against source repositories |
| `patch check` | Derive patch guidance and search for nearby variants |
| `chain query` | Assemble multi-step propagation paths from evidence |
| `verify` | Attach runtime confirmation to a derived finding |
| `signature-fit` | Test whether a byte window fits a public-key signature relation |

## Emulation and runtime

| Command | Purpose |
| --- | --- |
| `preflight` | Rank emulator backends and host readiness and report embedded BMC profile IDs on exact input hash match |
| `emulate` | Start, inspect, or stop a firmware runtime |
| `rehost`, `experiment`, `rehosting-trace` | Match, validate, and explain rehosting recipes and experiments; record pinned external campaign replays |
| `debug`, `observe` | Inspect runtime processes, services, networking, shells, maps, monitors, and GDB surfaces |
| `instrument-hooks`, `trace-ingest`, `probe` | Configure QEMU hooks, ingest traces, and compare runtime events with static findings |
| `discover`, `hsm` | Produce family-scoped leads and query derived state-machine models |
| `benchmark` | Score and report analysis and emulation benchmarks |

Preflight leaves backend ranking and profile selection unchanged. Pass a profile ID to `--pack` to apply an embedded BMC profile. See [BMC emulation](bmc-emulation.md#profiles-and-input-identities) for the preflight output and profile IDs.

`fat rehost match <project> --include-embedded` is an opt-in that reports exact input matches against embedded profiles.

`fat experiment external validate` checks the pinned setup, replay input,
retained evidence, and cleanup contract for a campaign owned by another engine.
`fat experiment external run` executes one bounded replay and stores its input,
logs, result, and cleanup outcome in a FAT project. See
[External campaign evidence](external-campaigns.md).

## Graph and label views

| Command | Purpose |
| --- | --- |
| `graph export` | Export analysis facts as reusable JSON graph data |
| `label scan`, `labels explain` | Build label evidence and explain why a path carries a label |

## BMC emulation

`fat rehost profiles list` lists embedded BMC profiles. Use `fat emulate --project <project> --pack <id-or-yaml>`, then `--status` to probe Redfish and `--stop` to terminate the owned QEMU process. `fat debug shell`, `monitor`, and `gdb` attach to the recorded serial socket, monitor socket, and debugger port. See [BMC emulation](bmc-emulation.md) for full-flash/vendor-kernel modes, image hashes and fidelity limits.

After `--stop`, restarting with the same `--session-id` uses a new native BMC run and fresh staging.
