# Binary triage and decompilation

FAT's binary workflow ranks audit targets, finds sinks and dispatch tables, decompiles selected functions, and feeds addresses into taint and runtime instrumentation.

## Triage first

```bash
fat r2-triage --file ./usr/sbin/httpd --json
fat r2-triage --file ./usr/sbin/httpd --full
```

`r2-triage` profiles an ELF with radare2 and ranks functions by cyclomatic complexity and security-relevant signals. For raw blobs, supply the mapping:

```bash
fat r2-triage --file STM32.bin --arch cortex-m --base 0x08000000 --json
```

## Sinks and handlers

```bash
fat sink-discovery --file ./usr/sbin/httpd --json > sinks.json
fat handler-table --file ./usr/sbin/httpd --json > handlers.json
fat identify-launcher --file ./usr/sbin/httpd --json
fat inspect-handoff --file ./usr/sbin/httpd --json
```

`sink-discovery` matches imports and symbols against sink profiles (command execution, config reads/writes, input sources, string overflow), resolves PLT stubs, and handles MIPS `imp.` symbols. Use `--rootfs` with a shell-target profile for scripts. `handler-table` finds URL or command dispatch tables. `identify-launcher` and `inspect-handoff` detect thin launchers and point at the downstream artifact that implements the behavior.

## ELF symbols

```bash
fat inspect symbols --file ./usr/sbin/httpd
fat inspect symbols --file ./usr/sbin/httpd --all --sort address
fat inspect symbols --file ./usr/sbin/httpd --in-flash --json
fat inspect symbols --file ./usr/sbin/httpd --names-file names.txt --preview 16 --demangle
fat inspect symbols --file ./old/httpd --file ./new/httpd --diff --json
```

The default table shows the 25 largest symbols. It hides zero-size labels, absolute symbols and undefined references. Use `--limit 0` to remove the row cap or `--all` to include the hidden entries as well. Exact selections with `--name` or `--names-file` also include hidden entries and preserve the requested order by default.

`inspect symbols` uses each symbol's `st_shndx` in `.symtab` or `.dynsym` to find its section. Filter by name, substring, regex, size, type or region. `--in-flash` includes read-only and executable sections. Use `--preview` for up to 64 leading bytes and `--demangle` for C++ display names.

CSV, JSONL and `--json` include every matching entry by default. An explicit `--limit N` shortens the listing while totals still cover the full selection. JSON uses `elf-symbols/v3`. The `total_size` field counts overlapping ranges once per section. Absolute and undefined symbols keep their declared sizes and contribute zero bytes. For ARM Thumb functions, `address` preserves the raw ELF value and `range` uses the byte address.

Text diffs list changed, added and removed symbols. JSON diffs keep unchanged rows and use `elf-symbol-diff/v1`.

## LuaJIT bytecode

```bash
fat inspect luajit ./usr/lib/lua/web.ljbc
fat inspect luajit ./usr/lib/lua/web.ljbc --json
```

`--file <path>` is accepted as an alternative to the positional path, matching the other `inspect` commands.

`inspect luajit` is a read-only parser for LuaJIT version-1 dumps (`1b 4c 4a 01`, as written by LuaJIT 2.0 `string.dump`). It reports the chunk name when present, dump flags, prototype count, and for each prototype the record offset and size, parameter count, frame size, upvalue and stored-instruction counts, plus string and numeric constants with their file offsets. Instruction counts are the exact `numbcU` values stored in the file. The CLI labels them "Stored instructions" and adds no synthetic function header.

Integer constants use their signed 32-bit value. Doubles are reconstructed from the two stored ULEB128 words. Template tables, child-prototype references, FFI cdata, and debug data are skipped structurally. Child references must resolve to exactly one root prototype.

Text tables show up to 25 constants per prototype and note how many rows were omitted. `--json` stays complete.

No bytecode instruction is decoded, loaded, or executed. Other versions are rejected with `unsupported_version`. Truncated, corrupt, or trailing data exits non-zero. The `--json` error looks like this.

```json
{
  "schema_version": "luajit-inspect/v1",
  "error": {
    "kind": "unsupported_version",
    "message": "LuaJIT bytecode version 2; only version 1 is supported",
    "offset": 3
  }
}
```

Offsets are byte offsets into the inspected file. Non-UTF8 string bytes render as U+FFFD in JSON. Control bytes stay escaped in the terminal view.

## Decompile one function

```bash
fat decompile --file ./usr/sbin/httpd --function 0x440b3c
fat decompile --file ./usr/sbin/httpd --function 0x440b3c \
  --script names.r2 --output ./decompiled/ --json
```

`decompile` runs r2/r2ghidra on one function. `--script` files are applied after analysis and before `pdg`, so `afn`, `afvn`, and `CC` commands change the emitted pseudocode. Scripts are repeatable and remain the reviewable source of truth for names. Keep them next to the binary.

For raw firmware, add `--arch`, `--base`, and optionally `--family`:

```bash
fat decompile --file STM32.bin --function 0x080002ac \
  --arch cortex-m --base 0x08000000
```

## Stripped-binary workflow

```bash
fat r2-triage --file ./usr/sbin/httpd --json
fat sink-discovery --file ./usr/sbin/httpd --json > sinks.json
fat handler-table --file ./usr/sbin/httpd --json > handlers.json
fat taint --file ./usr/sbin/httpd --sink-candidates sinks.json --json > taint.json
fat instrument-hooks --from-sinks sinks.json --output hooks.yaml
fat emulate --project .fat-projects/firmware --instrument hooks.yaml
```

`instrument-hooks` turns sink or taint addresses into a QEMU hook configuration. After the run, `trace-ingest` normalizes the hook JSONL and `probe evaluate` checks whether a marker propagated through the static chain.

Next: [Taint analysis](taint.md).