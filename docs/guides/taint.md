# Taint analysis

FAT traces source-to-sink flow in ELF binaries and shell scripts. The output is a set of findings with provenance, not a proof of exploitability.

## Binary taint

```bash
fat taint --file ./www/cgi-bin/diag.cgi --summary
fat taint --file ./www/cgi-bin/diag.cgi --json > taint.json
fat taint --file ./usr/sbin/httpd --sink-candidates sinks.json --json > taint.json
fat taint-query --file ./www/cgi-bin/diag.cgi
```

`taint` uses the core source/sink models and any operator-supplied profile. `taint-query` asks a narrower path question against the same analysis. `--sink-candidates` consumes the output of `sink-discovery`, which is the usual route for stripped binaries.

## Cross-binary state

```bash
fat taint-cross --rootfs ./rootfs
fat taint-cross --rootfs ./rootfs \
  --source-profile ./my-target-models.yaml \
  --state-profile ./my-target-state.yaml
```

`taint-cross` stitches flows through shared state. It ships **no** catalog of which function reads or writes a device's configuration API:

- `--source-profile` supplies binary source/sink models, merged with the core models.
- `--state-profile` maps read, write, and flush names into shared-state families.

Without `--state-profile`, `taint-cross` assigns no read/write roles and emits no cross-binary findings; JSON is `[]`. A state profile alone does not teach the binary analyzer how an unfamiliar function carries data. Both flags take file paths, and an invalid selected file is an error.

`--json` and `--as-taint-json` preserve identity in `model_provenance` and `state_model_provenance`. External identities include the declared name, selected path, and SHA-256 of the loaded file.

## Shell taint

```bash
fat taint --lang shell --file ./app/init/wifi.sh --summary
fat taint --lang shell --rootfs ./extracted-rootfs --json
fat taint --lang shell --rootfs ./extracted-rootfs \
  --source-profile ./my-target-shell.yaml --severity high
```

Shell analysis parses scripts with `tree-sitter-bash` and walks assignments forward, so a chain such as `$(cat /configs/...)` → `$var` → `sed -i "s/.../$var/g"` is reported as one flow. Function bodies are analysed at each call site with `$1..$N` bound to the actual arguments (an uncalled function is analysed once with generic positional sources). Every distinct named source reaching a sink is reported as its own flow. Sink profiles can constrain a family to a command name (`command_pattern`) and require an unquoted argument expansion (`requires_unquoted_argument`), so a command word inside another command's argument is not a sink. Findings serialize to the same `TaintFinding` JSON as binary taint.

The always-loaded shell profile contains only constructs that hold for any POSIX script: positional parameters, `read`, `cat`/`head`/`tail`, RFC 3875 CGI variables, and documented `uci get`, `fw_printenv`, and `getprop` reads. It asserts nothing about a device's filesystem. A read of `/configs/...` is `Secondary` on the strength of the read alone.

Use `--source-profile` to declare target-specific sources. A `path-prefix` source declares a mount attacker-writable, promotes reads under it to `Primary`, and makes the finding cite the mount by name.

Shell taint is deliberately unsound: shell is too dynamic to prove reachability. Every finding is a `Candidate` at `WEAK` strength, and only flows with a named source are reported. For sink hits without provenance, use `fat sink-discovery --rootfs`.

### Sink profile versions

| Sink profile version | Fields | Reader compatibility |
| --- | --- | --- |
| Version 1 | ELF evidence fields and shell `pattern`, `severity`, `note` | Readable by FAT 2.1.x and 2.2.0+ |
| Version 2 | Adds shell `command_pattern` and `requires_unquoted_argument` | Requires FAT 2.2.0+; rejected by older readers |

The built-in `shell-command-exec` profile is version 2. Exported version 2 profiles are not read by FAT 2.1.x or earlier; keep a version 1 copy when sharing with older builds. A version 1 profile that declares `command_pattern` or `requires_unquoted_argument` is rejected.

## One-shot shell audit

```bash
fat audit shell --rootfs ./extracted-rootfs --summary
fat audit shell --rootfs ./extracted-rootfs --json
fat audit shell --rootfs ./extracted-rootfs --profile shell-command-exec
```

`audit shell` runs the shell sink profile and the shell taint pass over the same
tree, then joins each sink hit with the flows that end on its file, line, and
family. A sink hit can carry more than one flow when several named sources
reach it. A `sed -i` hit with a named source prints the chain under the hit; a
hit with no source stays in the report as `sink-only`. `--family` narrows one
rule at a time. The audit always uses the embedded `shell-base` source profile,
so it assumes no device-specific writable mount; that remains a
`fat taint --source-profile` overlay.

## C source proof with Joern

```bash
fat audit c --rootfs ./decompiled-c --decompiled --json
fat audit c --rootfs ./normalized-c --primary-source config_get --cpg ./target.cpg.bin
```

`audit c` builds a Joern CPG with `c2cpg`, then runs the command-injection query
from specified sources (`getenv`, `FCGX_GetParam`) plus any `--primary-source`
or `--secondary-source` names you supply to `system`/`popen`/`exec*` sinks.
`--decompiled` copies each `.c` file through the r2ghidra/Ghidra cleanup
(`sym.*` and `_reloc.*` identifiers, undefined types, GCC intrinsics) into a
temporary tree before parsing. This requires `joern` and `c2cpg` on the host.
The JSON report keeps the query text in `query_output`; it is proof evidence,
not a `TaintFinding` array. A CPG is staged in a fresh directory and published
atomically only after c2cpg succeeds and produces a non-empty file, so an
existing `--cpg` artifact is preserved on failure. Without `--cpg`, the CPG is
temporary: JSON reports `"cpg": null` with `"cpg_retained": false`, and text
mode prints no copyable artifact path. Joern scratch files stay in a separate
temporary directory.

## Interpret findings

- `model_provenance` and `state_model_provenance` tell you exactly which models produced a result.
- Binary findings also carry `status_reason`. `confirmed-rd` means the Reaching Definitions dependency graph connects the source value to the sink argument; `co-occurrence-only` means the source and sink calls share a function reachable from the entry point but that dependency was not established. A `confirmed-rd` flow from a primary source is High severity; co-occurrence findings stay Medium or Low.
- Shell-metacharacter survivability is only checked for command-execution sinks on `confirmed-rd` flows, so a `critical` severity requires that dependency.
- A named source is evidence of an input path, not proof that an attacker controls it.
- A sink candidate is a place to look, not a vulnerability verdict.
- Runtime confirmation is a separate step: [Binary triage](binary-analysis.md) shows how to turn findings into hooks and compare traces.