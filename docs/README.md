<div class="fat-hero">
  <p class="fat-eyebrow">Firmware security research</p>
  <h1><span class="fat-wordmark">FAT</span><span class="fat-title">Firmware Analysis Toolkit</span></h1>
  <p class="fat-lede">Classify unknown images, extract filesystems, map trust-relevant code and data flow, and coordinate emulation — from one CLI, with structured evidence at every step.</p>
  <div class="fat-actions">
    <a class="fat-button fat-button-primary" href="quickstart.html">Quick start <span aria-hidden="true">→</span></a>
    <a class="fat-button" href="commands.html">Command reference</a>
  </div>
</div>

## Start where you are

<div class="fat-grid">
  <a class="fat-card" href="quickstart.html">
    <span class="fat-card-index">01</span>
    <span class="fat-card-arrow" aria-hidden="true">↗</span>
    <h3>New to FAT</h3>
    <p>Install the CLI and runtime data, then walk through a first investigation.</p>
  </a>
  <a class="fat-card" href="guides/first-contact.html">
    <span class="fat-card-index">02</span>
    <span class="fat-card-arrow" aria-hidden="true">↗</span>
    <h3>Unknown image</h3>
    <p>Identify containers, filesystems, MCU images, update envelopes, and BMC flash.</p>
  </a>
  <a class="fat-card" href="guides/filesystem.html">
    <span class="fat-card-index">03</span>
    <span class="fat-card-arrow" aria-hidden="true">↗</span>
    <h3>Extracted rootfs</h3>
    <p>Inventory startup, credentials, crypto material, trust paths, and Edge AI artifacts.</p>
  </a>
  <a class="fat-card" href="guides/binary-analysis.html">
    <span class="fat-card-index">04</span>
    <span class="fat-card-arrow" aria-hidden="true">↗</span>
    <h3>Binary or script</h3>
    <p>Triage, decompile, and trace source-to-sink flow through binaries and shell.</p>
  </a>
  <a class="fat-card" href="bmc-inspection.html">
    <span class="fat-card-index">05</span>
    <span class="fat-card-arrow" aria-hidden="true">↗</span>
    <h3>BMC flash</h3>
    <p>Read FIT metadata and U-Boot environments, then boot supported images.</p>
  </a>
  <a class="fat-card" href="guides/ci.html">
    <span class="fat-card-index">06</span>
    <span class="fat-card-arrow" aria-hidden="true">↗</span>
    <h3>Automation</h3>
    <p>JSON, SARIF, exit gates, and pinned external campaign replays.</p>
  </a>
</div>

## Quick start

Download the archive for your platform from [FAT Releases](https://github.com/attify/firmware-analysis-toolkit/releases/latest), verify its `.sha256`, and keep `fat` and `share/` together. Or install with Cargo and fetch the matching runtime data:

```bash
cargo binstall firmware-analysis-toolkit
fat data install --release
fat doctor
```

Then point FAT at a file:

```bash
fat ./firmware.bin                 # identify: compact overview
fat ./firmware.bin --details       # supporting tables
fat new ./firmware.bin             # create a project under .fat-projects/
fat extract .fat-projects/firmware
fat analyze .fat-projects/firmware
```

`fat ./firmware.bin` is shorthand for `fat identify --file ./firmware.bin`. See [First contact](guides/first-contact.md) for how to read the result and choose the next command.

## What FAT analyzes

| Target | Evidence |
| --- | --- |
| Unknown blobs and directories | Containers, compressed members, high-entropy regions, MCU signals, candidate firmware files |
| Firmware images | Headers, update envelopes, partitions, bootloaders, image-to-image differences |
| BMC flash | FIT hash/signature metadata, OpenBMC/MegaRAC markers, CRC-valid U-Boot environments, JFFS2 recovery |
| Extracted Linux filesystems | Inventory, startup intent, trust-bearing binaries, crypto material, string evidence |
| ELF binaries | Imports, exports, handler tables, stripped-code sinks, decompilation, source-to-sink taint |
| Bare-metal and MCU images | Vector tables, memory maps, peripheral hints, flash-write authority, boot handoff evidence |
| Edge AI artifacts | MAGIK/JZDL, TFLite, ONNX, Qualcomm DLC, and visible inference runtimes |
| Android applications | APK inventory, discovery leads, locality, capability chains, handoff boundaries |
| Source repositories | Invariant queries, patch guidance, nearby variant searches |

## Evidence, not verdicts

FAT reports observations: offsets, counts, hashes, confidence, validation state, provenance, and next probes. A structurally valid key is not proof of runtime use; a startup entry is not proof of reachability; an emulation validator proves only what it checked during that run. Read [How to read FAT output](epistemics.md) before treating a finding as a conclusion.

## Project and license

FAT is developed by [adi0x90](https://github.com/adi0x90) and maintained under [Attify](https://attify.com/). Version 2.x is source available under [FSL-1.1-ALv2](LICENSING.md), converting to Apache-2.0 two years after each release. See [Security](SECURITY.md) before processing untrusted images or exposing an emulated service.