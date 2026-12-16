# Edge AI and Android artifacts

## Edge AI models

Use a file for a standalone model, ELF or raw image. Use a directory for an extracted tree. Use a project to include the original input, app trees, selected rootfs and loose files from every saved extraction engine. The scan is read-only and skips links below the selected root.

```bash
fat edge-ai scan --file ./firmware.bin
fat edge-ai scan --rootfs ./rootfs --format magik,tflite --json
fat edge-ai scan --project ./device --details
fat edge-ai scan --project ./device --profile novatek --json --schema v2
fat edge-ai diff ./previous ./current --json
```

### Reading the inventory

`model_count` counts distinct recognized payloads. `model_occurrences` includes duplicate copies and embedded offsets. For example, four identical networks recovered by each of three extractors yield four models at twelve locations. A single library name can match multiple patterns and still produce only one filename hint. Optional `novatek` and `hikvision` profiles add library or driver filename patterns. All observations describe static files.

| Format filter | Evidence |
| --- | --- |
| `tflite` | Schema v3 subgraphs, operators, tensor counts, signatures and quantized I/O. FAT inspects standalone files, embedded bytes, ELF objects and simple numeric byte arrays in C or C++ sources. |
| `magik` | MAGIK/JZDL header variant, dimensions, layer count and presence of payload bytes |
| `onnx` | Framed ModelProto, IR 1–12, graph inputs and outputs, operator names and external initializer references |
| `nvtm` | NVTM v1 tensor layout, DMA arena and file offsets, manifest SHA-256 matches and separate LPR components |
| `ai3` | Novatek NVT3 framing and tensor rows, with sibling `.bin.dsc` dimension checks |
| `novatek` | Legacy 0x01010004 layout with matching OINF and OIN2 dimensions |
| `hikvision` | DFR and FD pack members, opaque wrappers, tracker metadata and an unresolved comparison component |
| `dlc` | Qualcomm DLC filename candidates and printable metadata hints |

DLC candidates, opaque wrappers, references, companions, blocked members and library hints have their own counts. A literal path can remain unresolved even when a different model is available. A ZIP member requiring a password leaves coverage incomplete. Zero recognized models then tells you nothing about that member's contents.

### Evidence and limits

Default JSON keeps `edge-ai-scan/v1`, string metadata and `finding_count` for the whole finding list. Select `--json --schema v2` for nested `artifacts[].locations`, tensor arrays and descriptor links. `--details` changes only text output. File offsets refer to the named carrier. Pack offsets refer to the pack, and C source offsets point into the initializer. Extraction chains use artifact IDs in the saved extraction manifest.

For raw TFLite graphs, `minimum_bytes` and `referenced_sha256` describe the prefix through the highest checked byte. FAT never assigns the rest of an image to a graph. A matching complete object can supply an exact size and hash for the group. Each location retains its own extent evidence. A raw file alone may have no exact object boundary.

FAT checks at most 100,000 directory entries and budgets 4 GiB across a scan. Files larger than 256 MiB receive a streaming TFLite search only. Check `coverage.issues` and `coverage.omitted_issues` for limits, unsupported layouts, partial recoveries or conflicting descriptors. Extract ordinary TAR and ZIP containers first. Native extraction can unpack complete supported Hikvision packs and queue their members for recursive inspection.

### Projects and comparisons

`fat extract` and `fat analyze` refresh `analysis/edge-ai.json`. Analysis reports the inventory path and emits measured `ai_format:<format>` signals for recognized models. Older findings absent from a partial rescan move to the target's `previous-edge-ai` directory. A standalone project scan leaves the saved inventory untouched.

`edge-ai diff` compares logical paths from files, directories or projects. It separates changes in model bytes, companion hashes and interface metadata including quantization scales. Unknown extents can leave the byte comparison unresolved. Multiple distinct artifacts at the same path produce an ambiguous comparison. Inspect coverage on both sides before treating an unmatched path as a removal.

## Android packages

`fat android` analyzes APK structure and, when given a semantic bundle or JADX tree, discovery leads and capability chains.

```bash
fat android inventory --apk app.apk
fat android inventory --apk app.apk --splits split-config.arm64_v8a.apk --json
fat android discover --apk app.apk --json
fat android locality --apk app.apk --json
fat android explain --semantic-bundle app.semantic.json
```

`inventory` reports manifest surface and split metadata. `discover` emits family-scoped leads; `--jadx-root` can synthesize a semantic bundle from a JADX decompiled tree, and `--semantic-bundle-out` saves it. `locality` classifies app and bundled logic. `explain` summarizes a semantic bundle.

Query capability chains between an entry and a sink:

```bash
fat android chains --apk app.apk --semantic-bundle app.semantic.json \
  --entry bluetooth --sink main.lua --json
```

Chains prefer strong semantic edges such as runtime role clusters, explicit control surfaces, and narrow subsystems. Broad runtime overlap alone is not enough: informational endpoints and weak runtime-only connections are rejected as no-path.

Android runtime helpers live in the runtime-data bundle. See [Runtime data](../runtime.md) for installation and prerequisites.