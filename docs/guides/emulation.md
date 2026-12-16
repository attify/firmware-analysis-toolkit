# Emulation and rehosting

Emulation executes untrusted vendor code. Review [Security](../SECURITY.md) first, use a disposable lab, and do not expose an emulated service to a network you do not control.

## Preflight

```bash
fat preflight .fat-projects/firmware
fat preflight --signal arch:mips --signal video:onvif --json
```

`preflight` ranks emulator backends and reports host readiness from project signals or manual `--signal` values. It does not start firmware.

An ARM userspace and SquashFS can occur on many device types. With only those signals,
`preflight` reports `unknown` and leaves the backend ranking empty. A CPU-specific
family requires consistent architecture evidence and a signal for the device role,
such as ONVIF for a MIPS camera. A tie between eligible families also returns
`unknown`. The report retains architecture and filesystem inputs with their sources.
Use `--json` to see all signals and their provenance.

For a project, `preflight --json` includes `boot_mode.mode` and
`boot_mode.reason`. The mode follows the same artifact checks as
`bootloader inspect`. Raw hints alone yield `inspect-only`. A primary boot
set without an extracted bootloader yields `hybrid-boot-chain`. Reports based
only on `--signal` omit `boot_mode`.

## Start, inspect, stop

```bash
fat emulate --project .fat-projects/firmware
fat emulate --project .fat-projects/firmware --status
fat emulate --project .fat-projects/firmware --stop
```

`emulate` starts the selected runtime, records the session and run, and reports allocated endpoints. `--status` refreshes the current runtime state; `--stop` terminates the owned process. Stopped or failed runs retain historical observations but do not advertise current attachable surfaces.

## Rehosting packs

A rehosting pack is YAML containing device-specific knowledge: the QEMU machine, init repairs, paths to materialize, network mode, and readiness validators.

```bash
fat rehost profiles validate ./my-packs/example-camera.yaml
fat rehost match .fat-projects/firmware --packs-dir ./my-packs
fat emulate --project .fat-projects/firmware --pack example/camera
fat emulate --project .fat-projects/firmware --experimental-rehosting
```

Local packs are discovered from `--packs-dir` arguments in order, then directories in the colon-separated `FAT_REHOSTING_PACKS`. With neither source, no local pack is discovered. Unsupported partition roles and init repairs fail closed in the pack capability report; network declarations remain degraded when the backend cannot prove fidelity.

FAT also embeds explicit, hash-pinned BMC profiles. They require `--pack <id>` and are listed by `fat rehost profiles list`. See [Emulating BMC firmware](../bmc-emulation.md).

## Debug and observe

```bash
fat debug surfaces --project .fat-projects/firmware --json
fat debug shell --project .fat-projects/firmware
fat debug monitor --project .fat-projects/firmware --command 'info status'
fat debug gdb --project .fat-projects/firmware --command 'info registers'
fat observe --help
```

`debug surfaces` lists current attachable endpoints. `debug shell` attaches to the serial console; it does not supply credentials. `debug monitor` speaks to the QEMU monitor. `debug gdb` connects to the whole-system QEMU stub. `observe` inspects runtime processes, services, networking, shells, maps, and monitors.

`fat observe net --json` and `fat debug suggest --json` include a
`session_context` object in stdout and the saved report. It records
`run_status`, `started_at`, `finished_at` and `last_health_check_at`.
Missing times are `null`. When `network_source` is `saved-endpoints`,
`network_observed_at` stays `null` because the report reuses the run's endpoints.
For `emux-helper`, it records when a successful helper query returned,
using `unix-ms` timestamps. A failed query leaves it `null`.
The helper lists endpoints without checking their reachability.

Both commands show UTC dates for `unix-ms` times in the text summary.
Use `--json` for the original timestamps and full session and run IDs.
For a matching saved readiness record, `observe net` labels the historical
state as `recorded-state` in text and `recorded_state` in the endpoint JSON.
The field is absent if there is no match. This value describes the recorded run
and does not indicate current reachability.

BMC-specific userspace debugging is covered in [BMC session and process debugging](../bmc-session-debugging.md).

## Instrumentation and traces

```bash
fat instrument-hooks --file ./usr/sbin/httpd --output hooks.yaml
fat emulate --project .fat-projects/firmware --instrument hooks.yaml
fat trace-ingest --project .fat-projects/firmware --trace hooks.jsonl --json
fat probe evaluate --taint taint.json --trace hooks.jsonl --marker FAT_MARKER
```

`instrument-hooks` builds a QEMU hook configuration from a binary, sink report, or taint findings. `trace-ingest` normalizes hook JSONL into a runtime capture artifact. `probe evaluate` compares the trace with static taint findings; it does not start emulation or inject traffic.

## Fidelity boundaries

An emulation validator proves only what that validator checked during that run on that backend. A booted userspace does not establish physical sensor fidelity, secure boot, update-signature enforcement, or hardware behavior. Keep the source image hash, profile, adaptations, and observations together when comparing runs.

## Run LuCI on OpenWrt for Archer C20 v4

A private disposable staging boots the real Archer C20 v4 OpenWrt 25.12.6 userspace and services on QEMU Malta little-endian with the official Linux 6.12.112 kernel and matching SMP modules, including `e1000.ko`. netifd gets a static `eth0` UCI LAN address `10.0.2.15/24` for QEMU user-mode networking and LuCI serves on guest port 80. The staged Linux 4.1 kernel predates the `GRND_INSECURE` flag used by ubusd, so the 6.12.112 ELF is used here.

Predownload these from the official 25.12.6 directories and keep each directory's `sha256sums` alongside them. FAT launches from local inputs.

| Official location | Input |
| --- | --- |
| [ramips/mt76x8](https://downloads.openwrt.org/releases/25.12.6/targets/ramips/mt76x8/) | `openwrt-25.12.6-ramips-mt76x8-tplink_archer-c20-v4-squashfs-sysupgrade.bin` |
| [malta/le](https://downloads.openwrt.org/releases/25.12.6/targets/malta/le/) | `openwrt-25.12.6-malta-le-vmlinux.elf` |
| [malta/le](https://downloads.openwrt.org/releases/25.12.6/targets/malta/le/) | `openwrt-25.12.6-malta-le-default-rootfs.tar.gz` |
| [malta/le kmods](https://downloads.openwrt.org/releases/25.12.6/targets/malta/le/kmods/6.12.112-1-781222125253ddb3b248afedb2143c4c/) | `kmod-e1000-6.12.112-r1.apk`, source of `./e1000.ko` |

Get the driver from that exact kmod package with your own apk-tools v3. Its `apk extract` subcommand reads package contents into a directory without installing the package.

```bash
apk extract --destination ./e1000-out ./kmod-e1000-6.12.112-r1.apk
cp ./e1000-out/lib/modules/6.12.112/e1000.ko ./e1000.ko
```

From the repository root, run the opt-in preparer with a fresh output directory. It verifies all four digests, rewrites three pinned LuCI files in the staged copy as described below, stages a disposable copy with FAT, and prints the commands to use next. Point `FAT_BIN` at your FAT CLI when `fat` sits outside PATH.

```bash
FAT_BIN="${FAT_BIN:-fat}" python3 scripts/prepare-archer-c20-luci.py \
  --sysupgrade ./openwrt-25.12.6-ramips-mt76x8-tplink_archer-c20-v4-squashfs-sysupgrade.bin \
  --kernel ./openwrt-25.12.6-malta-le-vmlinux.elf \
  --rootfs-tar ./openwrt-25.12.6-malta-le-default-rootfs.tar.gz \
  --e1000-ko ./e1000.ko \
  --output ./archer-c20-luci-lab
```

Run the printed launch, status and stop commands. The launch uses `--backend qemu-direct --substrate-policy system-first` with a guest port 80 validator.

Open the `http-80` URL that FAT prints, since the requested `--port` value is only an input. The forward lives on loopback for that session. The root path answers HTTP 200 and `/cgi-bin/luci/` returns the login markup as HTTP 403 for an anonymous request. The page shows `Authorization Required`, `Username`, `Password` and `Log in`. Check `--status` for the current run, then stop with the printed command and check status again.

### Recover bounded static GET failures in the staged lab

Cold loads can abort a blocking `luci.js` or `cbi.js` GET before LuCI starts, and the dashboard loader can lose a static view module GET. Both were observed as status 0 on this local guest. The preparer changes only disposable staged copies. In each pinned `header.ut` it keeps the stock tag, source, version and order, then adds a dedicated `onerror` flag and an immediately following inline check that writes the identical tag once on failure. In the staged `luci.js`, one `LuCI.require` module GET is replayed once when the transport rejects with status 0. HTTP errors, parsing, CGI, RPC, sign-in, POST, polling and server configuration are unchanged. A persistent failure still fails. Printed before and after SHA-256 values, one-site counts and staged-path guards stop the run on an unexpected file. Add `--stock-luci` to keep all four files byte-for-byte for an A/B check.

Check the result on your own instance with read-only navigation. After signing in, close any upgrade prompt with its visible `Close` button. Repeat three rounds of Status > Processes and find `uhttpd`, System > System and find the UTC clock and tabs, Network > Interfaces and find `lan` with `10.0.2.15`, then Status > Overview and read advancing uptime and real memory values. Pause auto-refresh while reading. Record a failed GET only when the page fails to render. Stop the owned session with the printed command when done. The offline check is `python3 -B -m unittest discover -s tests -p 'test_luci_nav.py'`.

## What the host command check covers

An ARM64 gateway requires `qemu-system-aarch64`. Finding an emulator says nothing about whether a matching kernel and machine are installed. User-mode launch also requires an executable service and a matching emulator. FAT rejects unknown user-mode architectures and incompatible word sizes or byte order.

The legacy direct adapter uses a separate wrapper named `fat-qemu-direct` on PATH. FAT does not ship that wrapper. Stock `qemu-system-*` executables belong to the system runner. A CGI directory alone cannot identify an executable service. The Docker Native registry entry has no CLI launch adapter, even on a host with a working Docker daemon.
