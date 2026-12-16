# Filesystem analysis

After extraction, work from the recovered rootfs. FAT's filesystem commands share one evidence model, so an inventory hit, a startup entry, and a trust-path label can be followed into binary and runtime analysis.

Set a shell variable to keep examples readable:

```bash
rootfs=.fat-projects/firmware/extracted
```

## Inventory

```bash
fat ls --rootfs "$rootfs" --profile inventory --json
fat tree --rootfs "$rootfs" --profile inventory --summary
fat graph export --rootfs "$rootfs" --profile inventory --format json > inventory.json
```

`inventory` is the neutral graph profile: directories, files, kinds, SHA-256 hashes, and rabin2 import/export edges. It adds no research-specific labels. Use it as the baseline before applying a lens such as `update-authority`.

## Strings and cross-references

```bash
fat search --rootfs "$rootfs" --profile credentials -I --context 2
fat search --rootfs "$rootfs" --profile urls --json
fat search --rootfs "$rootfs" --all-files --profile sinks
fat xref-search --rootfs "$rootfs" --help
```

By default `search` inspects ELF binaries under discovered filesystem candidates. Add `--all-files` to scan every regular file, including scripts, configuration, and unknown binary containers such as LuaJIT bytecode. Text files are searched line by line while binary files are searched as printable strings with byte offsets. `-I` enables case-insensitive matching and `--context N` shows nearby strings. Built-in profiles include `credentials`, `urls`, `crypto`, `sinks`, and `debug`. JSON uses `search-report/v2`.

`xref-search` resolves pointer or code references to the strings you found, which is usually the fastest route from a credential or URL to the binary that uses it.

## Shell script inventory

```bash
fat search scripts --rootfs "$rootfs" --summary
fat search scripts --rootfs "$rootfs" --path etc/init.d --json
```

The inventory visits every regular file under the supplied directory. If an extraction contains a nested system filesystem, a sibling app directory and a top-level update script, all three locations are in scope. Use `--path` to narrow the walk to one file or directory. String filters, context options and ranking flags are rejected.

A `.sh` extension takes precedence. Other files need a first-line shell shebang, including forms such as `#!/usr/bin/env -S -u HOME bash` and `#!/bin/busybox ash`. Search reads up to 512 KiB of the first line and counts longer shebangs as skipped. It can list scripts with larger bodies. Shell audit and taint use the same classifier and limit the entire file to 512 KiB.

The default table shows path, evidence and size. `--summary` escapes control characters to keep one line per script. `--json` uses `script-search-report/v1` and preserves the underlying path and shebang values.

## Startup intent

```bash
fat startup-map --rootfs "$rootfs" --profile cloud-tls
fat startup-map --rootfs "$rootfs" --json
```

`startup-map` resolves init scripts, service definitions, and startup metadata to concrete binaries, then attaches profile evidence such as strings, imports, and linked libraries. Use it to choose the next target. Startup intent does not prove runtime reachability or exploitability.

## Trust paths and update authority

```bash
fat trust-map --rootfs "$rootfs"
fat trust-boundary --rootfs "$rootfs"
fat graph export --rootfs "$rootfs" --profile update-authority --output update-graph.json
fat labels explain --rootfs "$rootfs" --profile update-authority --path /sbin/updater --json
```

`update-authority` is an optional lens that adds label assignments, rollups, update/decrypt path evidence, bounded assessments, negative evidence, and symbol metadata. Names such as `UpdateCandidate` and `AuthorityVerdict` are compatibility schema names for evidence groups, not final judgments.

## Crypto material
```bash
fat crypto-census --rootfs "$rootfs"
fat crypto --file "$rootfs/usr/sbin/httpd" --json
fat crypto-extract --file "$rootfs/usr/sbin/httpd" --json
```

`crypto-census` finds reused artifacts across the filesystem and shows whether they appear on a governing update path. `crypto-extract` reports embedded keys, certificates, and blobs with offsets, confidence, validation state, and trust-path context. A valid key length or PEM header says something about bytes; confirm runtime use through disassembly or instrumentation.

## Edge AI and Android

```bash
fat edge-ai scan --rootfs "$rootfs"
fat edge-ai scan --rootfs "$rootfs" --format magik,tflite --json
fat android inventory --apk app.apk
fat android discover --apk app.apk --json
```

See [Edge AI and Android artifacts](edge-ai-android.md) for formats and interpretation.

## From filesystem evidence to runtime

The usual chain is:

1. `search` or `startup-map` identifies a binary and a reason to inspect it.
2. `r2-triage`, `sink-discovery`, and `taint` establish candidate data flow.
3. `preflight` and `emulate` test the runtime hypothesis.
4. `instrument-hooks`, `trace-ingest`, and `probe evaluate` compare runtime events with the static chain.

Each step retains its own evidence boundary; a runtime observation does not retroactively prove the static model.