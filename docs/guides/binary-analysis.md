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
fat decompile --file ./demo.so --function total --both --no-save
fat decompile --file ./demo.so --at 0x10278 --before 8 --after 4 --asm
fat decompile --file ./usr/sbin/httpd --function 0x440b3c \
  --script names.r2 --output ./decompiled/ --json
```

`--function` accepts a hex address or an ELF symbol name. Use `--asm` for annotated disassembly or `--both` to include pseudocode from the same r2 session. By default FAT writes the C output to `fat-decompile-output/`. Set `--output` to choose another directory or `--no-save` to skip the write.

Use `--at` for an address inside a function. An assembly window includes the selected instruction plus eight instructions on each side by default. Set `--before 0 --after 0` to show only that instruction. With `--both`, the pseudocode covers the enclosing function. JSON keeps the function entry in `function_address` and the selected instruction in `slice_address`.

On MIPS32 ELF files, `--gp auto` tries nonzero definitions of `_gp_disp` and `_gp`, then `DT_PLTGOT + 0x7ff0` and `.got + 0x7ff0`, then a recognized PIC prologue. The header and JSON `loader_hints` identify the value and source. Use `--gp off` to omit the r2 setting or supply a hex value to override it.

Only use trusted `--script` files. FAT runs their r2 commands after analysis and before `pdg`, so `afn`, `afvn` and `CC` can change names and comments in the output. Repeat `--script` to apply multiple files in order.

For raw firmware, add `--arch`, `--base`, and optionally `--family`:

```bash
fat decompile --file STM32.bin --function 0x080002ac \
  --arch cortex-m --base 0x08000000
```

## MIPS PIC cross-references

The next examples use a MIPS32 shared library named `demo.so` with a `total` function and a `banner` string. Use the symbol names and addresses from your own file.

```bash
fat xref-search --file demo.so --vaddr 0x10260 --json
fat xref-search --file demo.so --string 'synthetic banner'
fat xref-search --file demo.so --symbol total --context 4
```

`xref-search` looks for pointer values and candidate code references. On MIPS32, the global pointer (`gp`) can address slots in the global offset table (GOT).

- `gp-got-load` marks a load of a slot whose value matches the address or whose dynamic symbol matches the requested name. This can identify an import that has no local definition.
- `gp-got+addiu` and `gp-got+ori` mark an instruction that combines a loaded GOT value with an immediate. The instruction can be in a call's delay slot.

The MIPS32 PIC scan recognizes direct `gp` loads and alternate bases computed by an O32 function prologue. For an alternate base, `lui`, `addiu` and the add of `t9` must produce the ELF's global pointer within the first 12 instructions. FAT checks the next 32 instructions for loads, including register copies, saved `s0`–`s7` registers across calls and one local stack spill. It stops tracking at branches or unsupported instructions. A load beyond those limits can still have a pointer hit without a code hit.

The report includes the instruction address, register and GOT slot. A name like `fcn.00004280` can come from a candidate function boundary inferred from a PIC prologue. `--context N` adds N preceding instructions, the hit and five following instructions using r2. ELF string lookup uses `rabin2` even when context is disabled.

## Expression resolution

```bash
fat resolve --file demo.so --expr 'total+0x18' --read none
fat resolve --file demo.so --expr 'gp-0x7ff0' --read u32
fat resolve --file demo.so --expr banner --read cstring --len 16 --json
```

`resolve` supports decimal and hex literals, ELF symbols, `gp`, `got`, parentheses, arithmetic, shifts and bitwise operators. Arithmetic wraps at 64 bits. Use `--gp off` or `--gp 0x...` to change automatic GP selection.

The report includes the value and any matching section, region, file offset and enclosing symbol. Reads stop at the end of the file-backed mapping. On raw files the expression gives a file offset and integers use little-endian byte order.

`--read` accepts `auto`, `none`, `cstring`, `bytes`, `u32` or `u64`. The default `auto` mode looks for GOT words or printable strings and otherwise previews bytes. `--len` bounds byte and string previews (default 32, maximum 4096). Integer reads also show where the value points if the address maps into the ELF.

## Multi-step investigation walks

Save the following as `walk.yaml` next to `demo.so`. File and script paths resolve relative to the spec directory unless you set `base_dir`.

```yaml
version: 1
steps:
  - id: global_pointer
    file: demo.so
    op: gp
  - id: greeting
    file: demo.so
    op: resolve
    expr: banner
    read: cstring
  - id: calls
    file: demo.so
    op: xref
    symbol: total
  - id: function
    file: demo.so
    op: both
    symbol: total
```

```bash
fat walk --spec walk.yaml
fat walk --spec walk.yaml --json > walk.json
fat walk --spec walk.yaml --check walk.json
```

Each step needs a unique `id`. Supported operations are `gp`, `symbol`, `resolve`, `xref`, `asm`, `decompile` and `both`. For `xref`, choose one of `vaddr`, `string` or `symbol`. For assembly and pseudocode, use `symbol` or `at`. You can set `gp` on `resolve`, `asm`, `decompile` and `both` steps.

FAT opens r2 only for assembly, pseudocode and `xref` with positive `context`. Steps that use the same binary and GP value share a session. JSON reports the count in `sessions_opened`. A `scripts` list on an assembly or decompilation step executes r2 commands that can affect subsequent steps in that session. Review all referenced files before passing `--allow-scripts`.

To check selected results, save a compact assertion file as `pins.json` and run `fat walk --spec walk.yaml --check pins.json`.

```json
{
  "steps": {
    "greeting": { "contains": ["read_cstring=synthetic banner"] }
  }
}
```

`equals` compares the trimmed summary or the entire trimmed output. `contains` and `not_contains` test substrings in the summary, output and JSON data. A saved snapshot checks each pinned step by ID, ignoring host paths. Empty checks, invalid assertions and mismatches exit nonzero.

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