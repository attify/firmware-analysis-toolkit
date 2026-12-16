#!/bin/bash
# Opt-in, reproducible real-Linux-boot regression fixture through the normal FAT CLI.
#
# Boots an operator-supplied, hash-pinned MIPS kernel with a synthetic static-BusyBox
# root, then proves application-level readiness with an exact HTTP status + body check
# over FAT's loopback-only host forward. A run-specific marker ties the serial boot
# evidence to the HTTP response. No binaries are downloaded or copied into the repo.
#
# See tests/fixtures/fat-linux-boot-http-fixture.md for the exact run command and
# gotchas. This script is intentionally NOT wired into any default test suite.

set -u

usage() {
  cat <<'EOF'
Usage: fat-linux-boot-http-fixture.sh \
  --fat <fat binary> \
  --kernel-dir <dir containing vmlinux.mipsel.4> \
  --kernel-sha256 <64-hex sha256 of that kernel> \
  --busybox <static MIPSel BusyBox binary with httpd applet> \
  [--guest-port <port, default 80>] \
  [--work-dir <existing scratch dir; default: private mktemp>] \
  [--keep]

Opt-in: no flags means no run. All four asset arguments are mandatory.
The kernel and BusyBox are read from the paths you give; nothing is fetched.
A fresh temporary FAT project and a private FAT_DATA_DIR are used; the real
user data root is never written. Every run is cleaned up with `fat emulate
--stop --session-id <owned id>` plus an exact-identity process fallback.

Exit codes: 0 = boot + serial marker + exact HTTP positive + HTTP negative OK;
1 = missing prerequisite, launch/boot/readiness failure, or cleanup not verified;
64 = bad invocation.
EOF
}

FAT_BIN=""
KERNEL_DIR=""
KERNEL_SHA=""
BUSYBOX=""
GUEST_PORT="80"
WORK_DIR=""
KEEP=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --fat|--kernel-dir|--kernel-sha256|--busybox|--guest-port|--work-dir)
      if [ "$#" -lt 2 ]; then
        printf 'missing value for %s\n' "$1" >&2
        exit 64
      fi ;;
  esac
  case "$1" in
    --fat)            FAT_BIN="${2:-}";    shift 2 ;;
    --kernel-dir)     KERNEL_DIR="${2:-}"; shift 2 ;;
    --kernel-sha256)  KERNEL_SHA="${2:-}"; shift 2 ;;
    --busybox)        BUSYBOX="${2:-}";    shift 2 ;;
    --guest-port)     GUEST_PORT="${2:-}"; shift 2 ;;
    --work-dir)       WORK_DIR="${2:-}";   shift 2 ;;
    --keep)           KEEP=1;              shift ;;
    -h|--help)        usage; exit 0 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; usage >&2; exit 64 ;;
  esac
done

need_arg() {
  if [ -z "$2" ]; then
    printf 'missing required argument %s\n' "$1" >&2
    usage >&2
    exit 64
  fi
}
need_arg --fat "$FAT_BIN"
need_arg --kernel-dir "$KERNEL_DIR"
need_arg --kernel-sha256 "$KERNEL_SHA"
need_arg --busybox "$BUSYBOX"

case "$GUEST_PORT" in
  ''|*[!0-9]*) printf -- '--guest-port must be an integer\n' >&2; exit 64 ;;
esac

log()  { printf '[fat-boot-http] %s\n' "$*"; }
fail() { printf '[fat-boot-http] FAIL: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "required tool '$1' is not installed"; }

# Run a command under a finite deadline on macOS and Linux without extra installs.
bounded_run() {
  secs="$1"; shift
  if command -v timeout >/dev/null 2>&1; then
    if command -v nice >/dev/null 2>&1; then
      nice -n 15 timeout "$secs" "$@"
    else
      timeout "$secs" "$@"
    fi
  elif command -v perl >/dev/null 2>&1; then
    # POSIX alarm survives execve; SIGALRM terminates the child at the deadline.
    if command -v nice >/dev/null 2>&1; then
      nice -n 15 perl -e 'alarm shift; exec @ARGV' "$secs" "$@"
    else
      perl -e 'alarm shift; exec @ARGV' "$secs" "$@"
    fi
  else
    fail "need 'timeout' or 'perl' to bound command runtimes"
  fi
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    fail "need 'shasum' or 'sha256sum' to verify the kernel"
  fi
}

# ---- Prerequisites (never guess or auto-fetch) --------------------------------
need python3
need awk
need sed
need grep
need find

case "$FAT_BIN" in
  */*) [ -x "$FAT_BIN" ] || fail "FAT binary is not executable: $FAT_BIN" ;;
  *)   command -v "$FAT_BIN" >/dev/null 2>&1 || fail "FAT binary not found: $FAT_BIN" ;;
esac

KERNEL_FILE="$KERNEL_DIR/vmlinux.mipsel.4"
[ -f "$KERNEL_FILE" ] && [ -r "$KERNEL_FILE" ] || fail "external kernel missing: $KERNEL_FILE (FAT_SYSTEM_KERNEL_DIR expects vmlinux.mipsel.4)"
ACTUAL_SHA=$(sha256_file "$KERNEL_FILE")
WANT_SHA=$(printf '%s' "$KERNEL_SHA" | tr 'A-Z' 'a-z')
case "$WANT_SHA" in
  *[!0-9a-f]*|'') fail '--kernel-sha256 must be 64 hex characters' ;;
esac
[ "${#WANT_SHA}" -eq 64 ] || fail '--kernel-sha256 must be 64 hex characters'
[ "$ACTUAL_SHA" = "$WANT_SHA" ] || fail "kernel SHA-256 mismatch: expected $WANT_SHA, observed $ACTUAL_SHA"

[ -f "$BUSYBOX" ] && [ -r "$BUSYBOX" ] || fail "external BusyBox missing: $BUSYBOX"
for applet in httpd ifconfig sleep; do
  grep -aq "$applet" "$BUSYBOX" 2>/dev/null || fail "external BusyBox has no $applet applet; boot/HTTP readiness is impossible (never pass on an open port alone)"
done

# ---- Private scratch space and owned identity ---------------------------------
if [ -n "$WORK_DIR" ]; then
  [ -d "$WORK_DIR" ] || fail "--work-dir does not exist: $WORK_DIR"
  WORK="$WORK_DIR"
  OWN_WORK=0
else
  WORK=$(mktemp -d "${TMPDIR:-/tmp}/fat-boot-http.XXXXXX") || fail "mktemp failed"
  OWN_WORK=1
fi
OUT="$WORK/out"
mkdir -p "$OUT" || fail "cannot create $OUT"

NONCE=$( { od -An -N4 -tx1 /dev/urandom 2>/dev/null || printf '%s' "$$"; } | tr -cd '0-9a-f' | head -c 8 )
[ -n "$NONCE" ] || NONCE="$$"
MARKER="FATBOOT-READY-${NONCE}"
SID="fatboot-http-${NONCE}"
PROJECT="$WORK/projects/fatboot-http"
DATA_DIR="$WORK/fat-data"
STARTED=0

cleanup() {
  rc=$?
  trap - EXIT INT TERM
  if [ "$STARTED" -eq 1 ]; then
    log "stopping owned session $SID"
    FAT_DATA_DIR="$DATA_DIR" bounded_run 20 "$FAT_BIN" emulate \
      --project "$PROJECT" --stop --session-id "$SID" > "$OUT/stop.out" 2>&1 || true
    if grep -q 'stop: verified' "$OUT/stop.out" 2>/dev/null; then
      log "FAT stop verified for $SID"
    else
      printf '[fat-boot-http] WARNING: FAT stop did not report "stop: verified" (see %s)\n' "$OUT/stop.out" >&2
      rc=1
    fi
    FAT_DATA_DIR="$DATA_DIR" bounded_run 20 "$FAT_BIN" emulate \
      --project "$PROJECT" --list --list-json > "$OUT/list.after.json" 2>&1 || true
    # Exact-identity fallback: only QEMU processes whose own argv names THIS project.
    ps ax -o pid=,command= 2>/dev/null | grep '[q]emu-system-mipsel' | grep -F "$PROJECT/" \
      | awk '{print $1}' > "$OUT/owned_pids.txt" || true
    while IFS= read -r pid; do
      [ -n "$pid" ] || continue
      log "exact-identity fallback SIGTERM pid=$pid"
      kill -TERM "$pid" 2>/dev/null || true
    done < "$OUT/owned_pids.txt"
    sleep 2
    ps ax -o pid=,command= 2>/dev/null | grep '[q]emu-system-mipsel' | grep -F "$PROJECT/" \
      | awk '{print $1}' > "$OUT/owned_pids_after_term.txt" || true
    while IFS= read -r pid; do
      [ -n "$pid" ] || continue
      log "exact-identity fallback SIGKILL pid=$pid"
      kill -KILL "$pid" 2>/dev/null || true
    done < "$OUT/owned_pids_after_term.txt"
    sleep 1
    if ps ax -o pid=,command= 2>/dev/null | grep '[q]emu-system-mipsel' | grep -F "$PROJECT/" \
        | grep -v '[d]efunct' | grep -q .; then
      printf '[fat-boot-http] WARNING: owned QEMU still present after SIGKILL fallback\n' >&2
      rc=1
    else
      log "no owned QEMU remains (verified)"
    fi
  fi
  if [ "$OWN_WORK" -eq 1 ] && [ "$KEEP" -eq 0 ]; then
    rm -rf "$WORK" || printf '[fat-boot-http] WARNING: could not remove %s\n' "$WORK" >&2
  fi
  log "cleanup done rc=$rc (artifacts: $OUT)"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- Exact body/status probe over FAT's loopback forward ----------------------
http_probe() {
  python3 - "$1" "$2" "$3" <<'PY'
import sys
import urllib.error
import urllib.request

url, mode, marker = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with urllib.request.urlopen(url, timeout=4) as response:
        status = response.getcode()
        body = response.read().decode("utf-8", "replace")
except urllib.error.HTTPError as error:
    status, body = error.code, error.read().decode("utf-8", "replace")
except Exception as error:  # no listener, timeout, reset, etc.
    print("ERROR %s: %s" % (type(error).__name__, error), file=sys.stderr)
    sys.exit(2)
print("STATUS %d" % status)
print("BODY %r" % body)
if mode == "expect":
    sys.exit(0 if status == 200 and body.strip() == marker else 1)
if mode == "absent":
    sys.exit(0 if status != 200 and marker not in body else 1)
print("unknown probe mode", file=sys.stderr)
sys.exit(2)
PY
}

# ---- Assemble a clean project and synthetic BusyBox root ----------------------
mkdir -p "$DATA_DIR" "$WORK/projects" || fail "cannot create scratch directories"
[ ! -e "$PROJECT" ] || fail "project already exists in work dir; use a fresh --work-dir"

printf 'synthetic fat boot-http fixture input (not firmware)\n' > "$WORK/fw.bin"
FAT_DATA_DIR="$DATA_DIR" bounded_run 30 "$FAT_BIN" new "$WORK/fw.bin" \
  --name fatboot-http --projects-dir "$WORK/projects" > "$OUT/new.out" 2>&1 \
  || fail "fat new failed (see $OUT/new.out)"
[ -d "$PROJECT" ] || fail "fat new did not create $PROJECT"

ROOT="$PROJECT/extracted"
for d in bin etc/init.d www proc sys dev tmp var/run lib fat; do
  mkdir -p "$ROOT/$d" || fail "cannot create guest directory $d"
done
cp "$BUSYBOX" "$ROOT/bin/busybox" || fail "cannot stage BusyBox"
# Copies, not symlinks: host mke2fs on macOS can flatten symlinks.
for applet in sh mkdir mount; do
  cp "$ROOT/bin/busybox" "$ROOT/bin/$applet" || fail "cannot stage applet $applet"
done
chmod +x "$ROOT/bin/busybox" "$ROOT/bin/sh" "$ROOT/bin/mkdir" "$ROOT/bin/mount"

printf '%s\n' "$MARKER" > "$ROOT/www/index.html"
cat > "$ROOT/etc/init.d/rcS" <<EOF
#!/bin/sh
# QEMU user-mode hostfwd targets the SLIRP guest address 10.0.2.15; without
# assigning it the guest drops the forwarded SYN. Multicall needs no applet copy.
/bin/busybox ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up
echo $MARKER
/bin/busybox httpd -p $GUEST_PORT -h /www &
exec /bin/busybox sleep 180
EOF
chmod +x "$ROOT/etc/init.d/rcS"
printf 'arch:mipsel\nfs:squashfs\ninit:busybox\n' > "$PROJECT/analysis/signals.txt"

# The http validator is what creates a REAL loopback forward. `--port` alone does not bind.
cat > "$WORK/pack.yaml" <<EOF
id: fat-fixture/linux-boot-http
kind: rehosting-pack
version: "0.1"
modified_fixture: true
match:
  architecture: mipsel
  signals: ["fs:squashfs", "init:busybox"]
validators:
  - goal: http-listener
    kind: http
    port: $GUEST_PORT
caveats: ["synthetic static-BusyBox fixture; not vendor firmware"]
EOF

# ---- Launch through the normal FAT CLI ----------------------------------------
log "launching FAT guest (session $SID, marker $MARKER)"
STARTED=1
FAT_DATA_DIR="$DATA_DIR" \
FAT_SYSTEM_KERNEL_DIR="$KERNEL_DIR" \
FAT_SYSTEM_KERNEL_SHA256="$KERNEL_SHA" \
bounded_run 40 "$FAT_BIN" emulate \
  --project "$PROJECT" \
  --pack "$WORK/pack.yaml" \
  --experimental-rehosting \
  --backend qemu-direct \
  --substrate-policy system-first \
  --session-id "$SID" > "$OUT/launch.out" 2>&1
LAUNCH_RC=$?
printf 'launch_exit=%s\n' "$LAUNCH_RC" >> "$OUT/log"
[ "$LAUNCH_RC" -eq 0 ] || fail "fat emulate launch failed (exit $LAUNCH_RC; see $OUT/launch.out)"

QC=$(find "$PROJECT/work/rehosting" -name qemu-command.sh -type f 2>/dev/null | head -1)
[ -n "$QC" ] || fail "no qemu-command.sh artifact; cannot prove a real forward (see $OUT/launch.out)"
# FAT writes the command before launch. QEMU opens the adjacent log asynchronously.
SERIAL="$(dirname "$QC")/serial.log"
cp "$QC" "$OUT/qemu-command.sh" 2>/dev/null || true

grep -q '0\.0\.0\.0' "$QC" 2>/dev/null && fail "forward is not loopback-only in $QC"
HOST_PORT=$(grep -oE 'hostfwd=tcp:127\.0\.0\.1:[0-9]+-:'"$GUEST_PORT"'([^0-9]|$)' "$QC" | head -1 \
  | sed -E 's/hostfwd=tcp:127\.0\.0\.1:([0-9]+)-.*/\1/')
[ -n "$HOST_PORT" ] || fail "no loopback host forward to guest port $GUEST_PORT in $QC (a bare --port does not bind)"
log "loopback forward: 127.0.0.1:$HOST_PORT -> guest:$GUEST_PORT"

# ---- Application-level readiness with strict finite deadlines -----------------
DEADLINE=$(( $(date +%s) + 75 ))
serial_ok=0
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  if grep -Fq "$MARKER" "$SERIAL" 2>/dev/null; then serial_ok=1; break; fi
  sleep 1
done
[ -f "$SERIAL" ] || fail "QEMU did not create the serial log within the boot deadline (see $OUT/launch.out)"
cp "$SERIAL" "$OUT/serial.log" || fail "could not preserve serial log"
[ "$serial_ok" -eq 1 ] || fail "boot marker $MARKER not observed in serial log within deadline (see $OUT/serial.log)"
log "serial boot marker observed: $MARKER"

URL="http://127.0.0.1:${HOST_PORT}/index.html"
http_ok=0
LAST_HTTP=""
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  if LAST_HTTP=$(http_probe "$URL" expect "$MARKER" 2>&1); then
    http_ok=1
    break
  fi
  sleep 1
done
printf 'http_probe=%s\n' "$LAST_HTTP" >> "$OUT/log"
[ "$http_ok" -eq 1 ] || fail "exact HTTP readiness failed at $URL (expected 200 + body '$MARKER'; last probe: $LAST_HTTP)"
log "HTTP positive OK: $LAST_HTTP"

NEG_URL="http://127.0.0.1:${HOST_PORT}/__fat_boot_http_absent__"
if NEG_HTTP=$(http_probe "$NEG_URL" absent "$MARKER" 2>&1); then
  log "HTTP negative OK (absent path does not serve the marker): $NEG_HTTP"
else
  fail "negative HTTP check failed (open port is not proof): $NEG_HTTP"
fi
printf 'http_negative=%s\n' "$NEG_HTTP" >> "$OUT/log"

FAT_DATA_DIR="$DATA_DIR" bounded_run 20 "$FAT_BIN" emulate \
  --project "$PROJECT" --status --session-id "$SID" > "$OUT/status.alive.out" 2>&1 || true

log "PASS: real boot + exact guest HTTP response verified; marker $MARKER"
exit 0
