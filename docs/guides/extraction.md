# Extracting firmware

Extraction turns a firmware image into published files plus a manifest that explains every recognized branch. FAT's native pipeline is deterministic and does not execute recovered programs.

## Projects first

```bash
fat new ./firmware.bin
fat extract .fat-projects/firmware
```

A project records the source identity and owns extraction, analysis, sessions, and runtime state. Use `--name` to override the derived slug and `--projects-dir` to place the project elsewhere.

Use case-sensitive storage when firmware contains names such as `libip6t_HL.so` and `libip6t_hl.so`. On macOS, create a case-sensitive APFS volume or disk image:

```bash
fat new ./firmware.bin --projects-dir /Volumes/FAT/projects
fat extract /Volumes/FAT/projects/firmware
```

## Choose an engine

```bash
fat extract .fat-projects/firmware --extractor auto --json > extraction.json
fat extract .fat-projects/firmware --extractor native
fat extract .fat-projects/firmware --extractor all
```

| Engine | Behavior |
| --- | --- |
| `auto` (default) | Native first, with external fallback when native recovery is incomplete |
| `native` | Built-in decoders only; never invokes external fallback |
| `binwalk` | External binwalk-ng only |
| `unblob` | External unblob only |
| `all` | Runs every engine without skipping |

`--force` reruns extraction and overwrites existing artifacts. `--extract-timeout SECS` bounds a stalled external engine; `0` disables the timeout. The default is `FAT_EXTRACT_TIMEOUT` or 1800 seconds.

## Read the manifest, not just the directory

The extraction manifest is `work/extraction-manifest.json`. Its important fields are:

- `recovery_status`: `rootfs_recovered`, `files_only`, or `partial`;
- `artifacts`: per-artifact lineage, decoder, output path, counts, timing, and failure reason;
- `kernel_paths`: kernel candidates, which are not inferred from directory names.

`work/native-artifacts.json` preserves native outcomes when the command cannot produce a final manifest. A successful exit and a directory full of files do not establish complete rootfs recovery; inspect unresolved branches in `artifacts`.

Gzip members are published under artifact-ID/format directories such as `work/extractions/native/0004-gzip`. The directory name identifies the artifact and compression format, not a kernel role.

## Interpret the counts

In `fat extract --json`, `file_count` covers all regular files under the
extraction directory. The selected tree has its own `rootfs.file_count` and
`rootfs.size_bytes`. Partial recovery reports count artifact records. One
artifact can represent many files.

`fat analyze` reads up to 64 bytes per regular file in the selected tree.
Its ELF inventory includes executables and shared objects, skips file links
and reports counts by architecture in `elf_architectures`. Two or more identified
architectures yield `arch:mixed`. Unrecognized machines retain their own
`unknown` count. If any are present and fewer than two architectures are
identified, the signal is `arch:unknown`. An image string cannot override
these measurements of the recovered userspace. Kernel
architecture and running processes require separate evidence. The configured
init path comes from resolving `/sbin/init` inside the tree.

`analysis/signals.txt` stays a list of signals. The companion
`analysis/signals.json` records their sources. `preflight --json` exposes
these in `signal_evidence`. It labels command-line inputs `supplied` and
uses `unknown` when saved evidence is absent or disagrees with the list.

The analysis snapshot supplies the full ELF inventory to plugins, including
files with unfamiliar names. The text list shows up to ten entries. In JSON,
`plugin_input_count` counts records supplied to the plugin host. Individual
plugins may use only some records, so this count does not measure their coverage.

## Native format support

| Format | Support |
| --- | --- |
| ZIP, TAR, gzip | Recursive container extraction |
| SquashFS 2/3/4 | Both byte orders; zlib, LZMA, and XZ codecs |
| CramFS | Bounded native decoder |
| JFFS2 | CRC-validated nodes, inode versions, dirent deletions, both byte orders |
| JFFS2 fragments | Uncompressed, copy, zero-filled, and zlib |
| UBI | Clean UBI v1 images with matching layout copies and contiguous mappings for dynamic volumes |
| UBIFS | Clean UBIFS v4 images with simple keys and uncompressed or LZO1X data, read from the committed index without journal replay |
| Hikvision DFR and FD | Complete packs and packs inside supported, size-declared LZMA streams embedded in DAV images |

FAT queues UBI volumes, reconstructed UBIFS files and pack members for recursive inspection. A recovered filesystem can still have unresolved regions inside individual files. Check each record's `source` before interpreting its offset.

Each embedded DAV stream has its own `dav` record with decoder `native-dav`. FAT checks the decompressed size and pack structure before publishing `pack.bin` for recursive extraction. Other regions keep their own outcomes. A recovered pack can coexist with `partial` recovery for the image. See [Edge AI models](edge-ai-android.md#edge-ai-models) for the distinction between a wrapper and a recognized model.

Unsupported codecs, incomplete files, and exceeded limits remain explicit unresolved outcomes. SquashFS special device entries are counted and omitted; ownership, timestamps, and xattrs are not restored. TAR hard links and sparse entries are unsupported.

JFFS2 discovery joins nodes across erased gaps of at most 64 KiB. It does not infer partition boundaries, ECC/OOB layouts, or missing fragments. Filenames and symlink targets currently require UTF-8.

JFFS2 character and block devices may store a two- or four-byte device number
even when the inode size is zero. FAT validates the CRCs and counts these
entries as skipped specials. It never creates device files. Unsupported
nodes in the same region still leave recovery partial.

If decoding stops, the scanner can try again at the next node. Several
attempts may reach the same unresolved record. The text report groups
repeated reasons by frequency. Each attempt keeps its own offset, span and
outcome in the manifest.

## Limits

Default native limits are:

| Resource | Limit |
| --- | --- |
| Input | 512 MiB |
| Single output file | 256 MiB |
| Cumulative output, including symlink targets | 1 GiB |
| Output entries | 262,144 |
| Artifacts | 4,096 |
| Container depth | 8 |
| Path components | 64 |
| Shared metadata/fragment cache | 16 MiB |

## Carve a known region

When you already know the offset and size, skip full extraction:

```bash
fat carve --file firmware.bin --offset 0x200000 --size 0x100000 --output part.bin
fat carve --file firmware.bin --offset 0x200000 --format squashfs --output fs.sqsh
fat extract-payload --file firmware.bin --offset 0x40 --format gzip
```

`carve` extracts a byte range or a format-sized object; `extract-payload` extracts a payload fragment at a known offset. Both accept `--project` to resolve the primary firmware image from a project.

Next: [Filesystem analysis](filesystem.md).