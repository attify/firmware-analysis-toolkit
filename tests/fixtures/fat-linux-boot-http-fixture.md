# Real Linux boot + HTTP readiness fixture (opt-in)

`scripts/fat-linux-boot-http-fixture.sh` is a **manual, opt-in** regression
check. It is not part of `cargo test` and runs nothing unless you supply every
external asset path. It boots an operator-supplied kernel through the normal
`fat` CLI with a synthetic static-BusyBox root, then proves application-level
readiness over FAT's real loopback HTTP forward.

## Run command

```bash
scripts/fat-linux-boot-http-fixture.sh \
  --fat /path/to/fat/target/debug/fat \
  --kernel-dir /path/to/kernel/store \
  --kernel-sha256 <64-hex-sha256-of-vmlinux.mipsel.4> \
  --busybox /path/to/static/busybox.mipsel \
  [--guest-port 80] [--work-dir /tmp/existing-scratch] [--keep]
```

Supply your own hash-pinned `vmlinux.mipsel.4` and a matching static BusyBox
for the MIPSEL Malta path. These are **inputs you supply**, never downloaded
or copied into the checkout.

The script creates a fresh FAT project and a private `FAT_DATA_DIR` under a
temporary directory (or your `--work-dir`); no user data root is written. It
uses a run-specific session id and marker. Exit 0 means all four checks passed:

1. `fat new` + `fat emulate --backend qemu-direct --substrate-policy system-first`
   with an explicit rehosting pack.
2. The run-specific marker appears in the guest serial log (real userspace boot,
   not a planner/endpoint string).
3. `GET http://127.0.0.1:<forward>/index.html` returns **status 200 and exactly
   the marker body** through FAT's `hostfwd=tcp:127.0.0.1:<forward>-:80`.
4. `GET .../__fat_boot_http_absent__` does **not** return 200 and does not carry
   the marker — a negative check so an open port alone cannot pass.

Any missing prerequisite, hash mismatch, timeout, wrong status/body, or
unverified stop makes it exit 1. It never reports a pass on a synthetic endpoint.

## Why a pack, not `--port`

`fat emulate --port N` only records `ports: [N]` and prints a synthetic
`endpoint port-N: 127.0.0.1:N`; it creates **no** QEMU forward or host listener.
The real loopback forward comes from a rehosting pack `http` validator
(`validators: [{goal: http-listener, kind: http, port: 80}]`), which FAT turns
into `hostfwd=tcp:127.0.0.1:<ephemeral>-:80` and an `http-80` endpoint. The
script reads the host port from the run's `qemu-command.sh` artifact and fails
if that artifact or forward is missing.

## Prerequisites and gotchas

- Host: bash, python3 (standard library HTTP client), `shasum`/`sha256sum`,
  `od`, `timeout` or `perl` (bounded deadlines), `qemu-system-mipsel` on PATH,
  and host `mke2fs` plus `debugfs` (on PATH or in Homebrew's e2fsprogs Cellar)
  for native rootfs staging.
- The kernel must be named `vmlinux.mipsel.4` inside `--kernel-dir` and must
  hash to `--kernel-sha256`; FAT requires that operator digest for
  external-required kernels. The script verifies the digest before launch.
- The external BusyBox must include the `httpd`, `ifconfig` and `sleep` applets
  used by the guest `rcS`; the script greps the binary for all three and
  refuses to run otherwise. Guest applets are staged as file copies,
  not symlinks, because host `mke2fs` on macOS can flatten symlinks.
- BusyBox `httpd` listens on guest `--guest-port` and serves `/www/index.html`;
  the guest `rcS` starts it and then sleeps, keeping the guest alive within the
  script's ~75 s readiness deadline. The `rcS` first assigns the SLIRP guest
  address `10.0.2.15` to `eth0` (via `/bin/busybox ifconfig`): QEMU user-mode
  `hostfwd=tcp:127.0.0.1:<host>-:80` delivers to that address, and the pack
  deliberately omits `runtime.network`, so FAT's generated preinit does not
  configure it. Without this line the forward exists but the guest drops the
  SYN and the HTTP check would fail even on a healthy boot.
- The generated netdev is `e1000,netdev=fatnet0`, so the external kernel must
  contain the e1000 driver. Without it there is no guest `eth0` and neither the
  `ifconfig` nor the HTTP step can work; this fixture does not verify the driver.
- The pack is deliberately minimal (`match` mipsel + two signals and one `http`
  validator, with **no** `partitions` or `runtime`) so FAT keeps using
  `<project>/extracted/` as the rootfs and skips the substrate gate. The
  combination of an explicit pack + a real external kernel +
  `--substrate-policy system-first` has not been run end-to-end yet; no audit
  has proven a live guest response through this forward.
- Every run ends via `fat emulate --stop --session-id <owned id>` with a
  `stop: verified` check, followed by an exact-identity QEMU fallback that only
  matches processes whose argv contains this run's project path (SIGTERM, a
  2 s grace, then SIGKILL for survivors) and a final no-stale-guest check.
  Other guests are never touched. Pass `--keep` to retain artifacts.
- No builds, package installs, credentials, public listeners, downloads,
  firmware images, or user data are involved.

## Integration selectors for a later worker

- `crates/fat_emulate/tests/runner_blueprints.rs::native_system_networking_uses_loopback_forwards_and_deduplicates_guest_ports`
  — loopback-only `hostfwd` and `http-<port>` endpoint contract.
- `tests/integration/test_cli_runtime_core.rs::native_system_partition_materialization_assembles_rootfs_and_app`
  — pack-driven native launch with `user,id=fatnet0,hostfwd=tcp:127.0.0.1:`.
- Prior real-boot evidence from earlier local QA notes (kept outside this
  repo): hash-pinned `vmlinux.mipsel.4`, static BusyBox marker boot, and
  verified FAT `--stop` cleanup.
