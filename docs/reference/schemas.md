# JSON schemas

Structured output carries a `schema_version` (or an equivalent manifest version). Treat these identifiers as the compatibility contract: a breaking change to documented JSON is a major-version change under the [release policy](../RELEASING.md).

## Identification, structure, and update analysis

| Surface | Schema |
| --- | --- |
| `identify --json` | `identify-report/v1` |
| `inspect update --json` | `inspect-update-report/v1` |
| `inspect envelope --json` | `envelope-analysis/v1` |
| Trust-path analysis | `trust-path-analysis/v1` |
| `inspect bmc --json` | `bmc-inspection/v1` |
| ESP-IDF partition evidence | Embedded in the identify/header models; rejected candidates remain in diagnostics |

For `envelope-analysis/v1`, the `zip-archive` classification includes a `zip`
object with `entries`, `deflated_entries` and `encrypted_entries`. These counts
come from matching directory and local headers. The last count records ZIP
encryption flags. FAT does not decompress or verify the payloads in this report.

The ZIP check covers standalone archives with a conventional directory of up
to 4 MiB and 4,096 entries. Other inputs retain byte-level measurements.
`high-entropy` means FAT could not classify the contents from those measurements.

## Filesystem and artifact analysis

| Surface | Schema |
| --- | --- |
| `search --json` | `search-report/v2` |
| `startup-map --json` | `startup-map/v1` |
| `crypto --json` | `crypto-artifact-analysis/v1` |
| `crypto-census --json` | `crypto-reuse-cluster/v1` |
| `crypto-extract --json` | `crypto-key-artifact-export/v1` |
| `edge-ai scan --json` | `edge-ai-scan/v1` |
| `inspect symbols --json` | `elf-symbols/v3` |
| `inspect symbols --diff --json` | `elf-symbol-diff/v1` |

## MCU analysis

| Surface | Schema |
| --- | --- |
| `inspect mcu --json` | `mcu-inspection/v1` |
| `inspect peripheral-map --json` | `mcu-peripheral-surface/v1` |
| `inspect isr-state --json` | `mcu-isr-state/v1` |
| `inspect svd-rank --json` | `svd-rank/v1` |

## Runtime, debugging, and experiments

| Surface | Schema |
| --- | --- |
| `debug redfish-session --json` | `bmc-session/v1` |
| `debug process --json` | `bmc-process/v1` |
| `experiment ... --json` | `experiment-command/v1` |
| `experiment external ... --json` | `external-campaign-command/v1` |
| External campaign manifest | `external-campaign/v1` |
| `decompile --json` | `fat-decompile-raw/v1` |
| `resolve --json` | `resolve-report/v1` |
| `walk --json` | `walk-report/v1` |
| `audit c --json` | `fat.c-cpg-audit.v1` |
| `signature-fit --json` | `signature-fit/v2` |
| Signature-fit artifact export | `signature-fit-artifacts/v2` |
| `bootloader handoff --json` | `bootloader-handoff/v1` |
| `kernel ... --json` | `kernel-command/v1` |

`fat-decompile-raw/v1` keeps its existing fields and adds optional
`symbol_name`, `slice_address` for `--at`, and `asm_output` for `--asm` or `--both`, plus
optional `loader_hints.gp` and `loader_hints.gp_source` (and
`loader_hints.gp_verified_by_prologue` when the MIPS prologue agrees).
For assembly alone, `decompiler` is `radare2` and `raw_output` is empty.
`resolve-report/v1` reports `expr`, `value`/`value_hex`, optional
`gp`/`gp_source`, section, region, file offset, and symbol provenance, and an
optional `read` object carrying the mode, read value, and one-hop `deref`
provenance. `walk-report/v1` reports `spec`, `sessions_opened`, per-step `id`,
`op`, `file`, `summary`, `output`, `data`, optional `asm`/`pseudocode`, and an
optional `check` summary with `passed`, `checked_steps`, and `failures`.

## Reading the version field

- A schema version identifies the shape of one report, not the FAT release. The executable version and runtime-data version are separate.
- Presentation flags (`--details`, `--width`, color) do not change the JSON model.
- Diagnostics are part of the model. Rejected candidates and unresolved branches are intentionally retained rather than suppressed.
- Runtime-data manifests use their own `data_version` and per-file SHA-256 pins. See [Runtime data](../runtime.md).

## Envelope measurements

The report compares the first 32 bytes with the mean entropy of the next
2 to 32 complete windows of the same size. `lower_entropy_prefix_len` is 32
when the first sample is more than one bit per byte below that mean and the
whole file measures at least 6.5 bits per byte. Otherwise the field is null.
`reference_prefix_len` counts
matching bytes against a supplied reference. Neither measurement establishes
a header boundary. The legacy `likely_plaintext_header_len` field remains
present with a null value.
