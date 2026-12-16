# Architecture

The `fat_cli` crate builds the `fat` executable. It depends directly on all twelve workspace libraries.

```text
fat_cli
├── fat_core         shared models and SQLite persistence
├── fat_extract      recursive native extraction and fallback orchestration
├── fat_analyze      analyzer engine and registry
├── fat_emulate      emulation planning and session orchestration
├── fat_backend      backend abstraction and registry
├── fat_family       signal-based device-family classification
├── fat_bootloader   bootloader profiles and runtime operations
├── fat_query        typed evidence graph and query adapters
├── fat_taint        firmware-wide taint analysis
├── fat_package      vendor firmware packages, key formats and signature relationships
├── fat_plugin_api   Rust analyzer plugin contracts
└── fat_plugin_host  plugin registry, analysis dispatch and result storage
```

`fat_package` parses vendor formats such as Unitree `.upk` images. FAT uses [a separate release workflow](RELEASING.md) to build its own binary archives and runtime-data bundles.

## Analyzer plugins and built-in analyzers

For a Rust application, use `fat-toolkit-plugin-api`, FAT's only supported library API. Implement `AnalyzerPlugin` to describe the events and input kinds your plugin handles in `descriptor()`. The caller passes an `AnalysisRequest` to `analyze()` and decides how to store the returned `AnalysisResult`. See the [runnable example](plugin-api.md#count-the-logs-attached-to-a-run).

The CLI uses a separate path for built-in analyzers. When a run finishes, `fat_plugin_host` reads the run's artifacts and diagnostics into a `NormalizedAnalysisRequest`. The `AnalysisEngine` selects registered analyzers by trigger. The host then saves findings, diagnostics and generated artifacts.

To add a built-in analyzer, implement `fat_analyze::Analyzer` and register it in `fat_analyze::built_in_registry()`. Implementing `AnalyzerPlugin` alone does not add an analyzer to the CLI.

## Other internal extension points

- `fat_backend` ranks `Backend` implementations by architecture and family affinity.
- `fat_family` scores device families from observed firmware signals.
- `fat_query` shares an evidence model across static, runtime and source adapters.

For build, test, and contribution workflow, see [Development](https://attify.github.io/firmware-analysis-toolkit/DEVELOPMENT.html) and [Contributing](https://attify.github.io/firmware-analysis-toolkit/CONTRIBUTING.html).

## Extraction

`fat_extract::pipeline` runs a deterministic queue of container members and embedded regions. Archive handlers unwrap ZIP, TAR, and gzip. SquashFS and CramFS handlers produce terminal trees; JFFS2 reconstructs regular files and queues private copies for recursive inspection. Those copies preserve access even when firmware directory permissions prevent traversal, and failed decodes remove them immediately. Published filesystem contents retain their original layout rather than gaining analysis-generated files. A single signature scanner skips successfully decoded spans.

`output::OutputTree` owns path validation, cumulative output accounting, private staging, mode preservation, and deferred symlinks. Publication happens only after the decoder finishes. SquashFS header, inode, compression, and cached metadata readers are separate modules. CramFS reuses its bounded decoder. New formats can reuse the writer and return child paths for further inspection or a terminal tree.

Artifact records retain their source, parent, source-relative offset, decoder, output, counts, timing, and failure reason. Failed children preserve successful siblings. Rootfs content evidence and unresolved branches determine whether fallback extraction continues. The manifest adds `artifacts` and `recovery_status` without removing earlier fields.

Default native limits are 512 MiB per input, 256 MiB per file, 1 GiB cumulative output including symlink targets, 262,144 output entries, 4,096 artifacts, eight container levels, and 64 path components. Metadata and fragment caches share a 16 MiB cap. Filesystem decoders never execute recovered programs.

Supported SquashFS codecs are zlib, LZMA, and XZ. Other codecs produce explicit unsupported outcomes. Special device entries are counted and omitted; ownership, timestamps, and extended attributes are not restored. TAR hard links and sparse entries are currently unsupported. Case-distinct filenames require case-sensitive output storage; collisions fail the tree instead of overwriting a file.

JFFS2 validates header, inode, data, and filename CRCs, applies inode versions and directory-entry deletions, and supports both byte orders with uncompressed, copy, zero-filled, and zlib fragments. Unsupported nodes/codecs and incomplete reconstruction remain unresolved. See [JFFS2 extraction limits](bmc-inspection.md#extracting-filesystems).

## BMC inspection

`fat_analyze::bmc` combines layout, located markers, FIT metadata from `fat_analyze::fit`, and CRC-validated environments from `fat_analyze::boot_env`. `fat_core` owns the serializable evidence; `fat_cli::bmc_cmd` renders text, JSON, and SARIF from that model. FIT analysis reuses the bounded FDT reader in `firmware_formats` and also appears in generic header inspection. Signature metadata, cryptographic verification, and hardware enforcement remain separate evidence classes; `--details` changes presentation only.
