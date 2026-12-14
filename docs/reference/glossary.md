# Glossary

**Artifact** — A recognized unit produced or consumed during analysis: a container member, carved region, extracted file, or analysis output. Artifact records retain source, parent, offset, decoder, output, and outcome.

**Backend** — An emulation implementation behind `fat_backend`, ranked by architecture and family affinity. Examples include native QEMU and containerized adapters.

**BMC** — Baseboard management controller. FAT inspects BMC flash offline and can boot supported images with explicit profiles.

**Candidate** — A result that meets a detector's conditions but has not been promoted to a stronger claim. Shell taint findings are always candidates.

**Confidence / strength** — Qualitative labels attached to evidence. FAT does not convert them into invented numeric scores.

**DTB** — Device tree blob. In vendor-kernel BMC boot, FAT records every adaptation made to the original DTB.

**Evidence** — An observation with provenance: an offset, hash, string, structural field, or runtime event. Evidence is what FAT reports; conclusions are the analyst's responsibility.

**Family pack** — Declarative vendor data in `fat_family`: address ranges, identity markers, reserved slots, core attribution, and register definitions.

**FAT** — Firmware Analysis Toolkit. Also the name of the `fat` executable.

**FDT** — Flattened Device Tree. FIT metadata is read with the shared bounded FDT reader.

**Finding** — A structured observation with a rule ID, severity, evidence, and location. Findings are not automatically vulnerability verdicts.

**FIT** — Flattened Image Tree, U-Boot's image format. FAT reports component hashes and image/configuration signature metadata; it does not verify cryptographic validity or hardware enforcement.

**Model provenance** — The declared name, path, and SHA-256 of an operator-supplied source or state profile. It identifies exactly which models produced a taint result.

**Project** — A FAT workspace created by `fat new`, containing the source identity, extraction outputs, analysis, sessions, and runtime records.

**Rehosting pack** — YAML describing the device-specific QEMU machine, init repairs, materialized paths, network mode, and readiness validators needed to emulate an image.

**Recovery status** — Extraction summary: `rootfs_recovered`, `files_only`, or `partial`. It is derived from rootfs content evidence and unresolved branches, not from directory names.

**Runtime data** — Versioned, architecture-independent profiles, schemas, and helper resources in `share/fat`, installed with `fat data install`.

**SARIF** — Static Analysis Results Interchange Format. `inspect bmc --sarif` emits SARIF 2.1.0 with stable rule IDs and byte locations.

**Signal** — A classification input such as `arch:mips` or `web:cgi`, used by `preflight` and family matching.

**Source profile / state profile** — Operator-supplied YAML for taint. Source profiles add source/sink models; state profiles map read/write/flush names into shared-state families.

**Trust path** — Evidence about which components can influence update, decrypt, or configuration decisions. It is a bounded static assessment, not a final authority verdict.

**Validator** — A readiness check run against an emulated service. A validator proves only what it checked during that run on that backend.