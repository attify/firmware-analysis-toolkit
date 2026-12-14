"""Exercise the bundled Cortex-M4 fixture on a virtual STM32F4 Discovery."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parent
BOARD = "stm32f4_discovery"


def command(work, args, timeout=15):
    # Resolve relative tool paths before switching into the private build directory.
    tool = shutil.which(args[0])
    if not tool:
        raise RuntimeError(f"cannot find {args[0]}")
    with subprocess.Popen(
        [os.path.abspath(tool), *args[1:]], cwd=work, start_new_session=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as child:
        try:
            out, err = child.communicate(timeout=timeout)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    if child.returncode:
        detail = (err or out)[-1200:].decode(errors="replace")
        raise RuntimeError(f"{args[0]} exited {child.returncode}: {detail}")
    return out


def build(work, fat):
    command(work, [
        "arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-Os", "-nostdlib",
        "-ffreestanding", "-Wl,--build-id=none", "-T", SOURCE / "layout.ld",
        SOURCE / "sample.c", "-o", "receiver.elf",
    ])
    command(work, ["arm-none-eabi-objcopy", "-O", "binary", "receiver.elf", "receiver.bin"])
    image = (work / "receiver.bin").read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    report = json.loads(command(work, [fat, "inspect", "mcu", "--file", "receiver.bin", "--json"]))
    identity = report["identification"]
    vector = next((v for v in identity["vector_candidates"] if v["accepted"] and v["offset"] == 0), None)
    if (report["artifact_identity"]["sha256"] != digest
            or identity["architecture"] != "ARM Cortex-M" or not vector
            or vector["reset_vector"] != int.from_bytes(image[4:8], "little")):
        raise RuntimeError("FAT could not confirm the image hash and Cortex-M reset vector")
    return {
        "artifact_sha256": digest, "image_bytes": len(image),
        "architecture": identity["architecture"], "vector_offset": vector["offset"],
        "reset_vector": vector["reset_vector"],
    }


def monitor(work, samples, attached):
    lines = ["mach create", f"machine LoadPlatformDescription @platforms/boards/{BOARD}.repl"]
    if attached:
        lines.append('machine LoadPlatformDescriptionFromString "temperature: Sensors.TMP103 @ i2c1 0x70"')
    lines.extend([
        'emulation SetGlobalQuantum "0.005"',
        "emulation SetAdvanceImmediately true",
        f"sysbus LoadBinary @{work}/receiver.bin 0x08000000",
        "cpu VectorTableOffset 0x08000000",
        f"usart2 CreateFileBackend @{work}/uart.log true",
        'emulation RunFor "0.010"',
    ])
    for digit in samples:
        if attached:
            lines.append(f"sysbus.i2c1.temperature Temperature {20 + int(digit)}")
        # Wait for the next sensor conversion. UART receives only '?' in both runs.
        lines.extend(['emulation RunFor "1.005"', "sysbus.usart2 WriteChar 0x3f", 'emulation RunFor "0.010"'])
    return "\n".join(lines) + "\n"


def compare(samples, attached, uart):
    lines = uart.splitlines()
    if not lines or lines[0] != "READY" or len(lines) != len(samples) + 1 or not uart.endswith("\n"):
        raise RuntimeError("expected READY and exactly one complete UART reply per sample")
    rows = []
    high = False
    for index, digit in enumerate(samples):
        celsius = 20 + int(digit)
        high = celsius >= 25 or (high and celsius > 23)
        expected = f"{celsius} {'HIGH' if high else 'NORMAL'}"
        rows.append({
            "index": index, "digit": int(digit), "temperature_c": celsius,
            "expected": expected, "observed": lines[index + 1],
        })
    matched = sum(row["expected"] == row["observed"] for row in rows)
    return {
        "schema_version": "temperature-demo/v1", "machine": BOARD, "engine": "renode",
        "sensor_attached": attached, "boot": lines[0], "requested": len(samples),
        "matched": matched, "samples": rows, "passed": attached and matched == len(samples),
    }


def run(args):
    # Fixed path alphabet keeps monitor commands independent of cwd and TMPDIR.
    with tempfile.TemporaryDirectory(prefix="fat-temp-", dir="/tmp") as directory:
        work = Path(directory)
        image = build(work, args.fat)
        attached = not args.disconnect_sensor
        program = work / "sample.resc"
        program.write_text(monitor(work, args.samples, attached), encoding="ascii")
        output = command(work, [
            args.renode, "--disable-xwt", "--plain", "--console",
            "-e", f"include @{program}; quit",
        ], timeout=45)
        uart = work / "uart.log"
        if not uart.exists() or b"[ERROR]" in output:
            raise RuntimeError("Renode failed: " + output[-1200:].decode(errors="replace"))
        return {**compare(args.samples, attached, uart.read_text(encoding="ascii")), **image}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", default="45434", help="each digit adds 0 to 9 °C to 20 °C")
    parser.add_argument("--disconnect-sensor", action="store_true")
    parser.add_argument("--fat", default="fat")
    parser.add_argument("--renode", default="renode")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]{1,256}", args.samples):
        parser.error("--samples needs 1 to 256 ASCII digits")
    try:
        report = run(args)
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print(f"temperature demo failed: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        state = "attached" if report["sensor_attached"] else "disconnected"
        print(f"Renode  |  STM32F4 Discovery  |  TMP103 {state}  |  READY")
        print("Image SHA-256 ", report["artifact_sha256"])
        for row in report["samples"]:
            print(f"{row['index']:3}  {row['temperature_c']} °C  {row['observed']}  (expected {row['expected']})")
        print(f"{report['matched']}/{report['requested']} sensor replies matched")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
