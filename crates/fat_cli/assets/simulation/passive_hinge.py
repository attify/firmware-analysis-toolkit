"""Replay a passive MuJoCo joint-position trace with the FAT sensor demo."""

import argparse
import json
import math
from pathlib import Path
import subprocess
import sys

MODEL = """
<mujoco model="passive_hinge">
  <option timestep="0.001" gravity="0 0 -9.81" integrator="RK4"/>
  <worldbody>
    <body name="link" pos="0 0 1">
      <joint name="hinge" type="hinge" axis="0 1 0" damping="0.02"/>
      <geom type="capsule" fromto="0 0 0 0 0 -0.35" size="0.025" mass="0.4"/>
    </body>
  </worldbody>
  <sensor><jointpos name="angle" joint="hinge"/></sensor>
</mujoco>
"""


def trace(mujoco):
    model = mujoco.MjModel.from_xml_string(MODEL)
    state = mujoco.MjData(model)
    state.qpos[0] = 0.6
    for index in range(61):
        if index:
            mujoco.mj_step(model, state, nstep=25)
        mujoco.mj_forward(model, state)
        angle = float(state.sensor("angle").data[0])
        digit = max(0, min(9, math.floor((angle + 0.75) / 0.15)))
        yield {"physics_ms": round(state.time * 1000), "angle_rad": angle, "digit": digit}


def run(fat):
    import mujoco

    samples = list(trace(mujoco))
    digits = "".join(str(row["digit"]) for row in samples)
    result = subprocess.run(
        [fat, "sensor-demo", "--samples", digits, "--json"],
        stdout=subprocess.PIPE, text=True, timeout=55,
    )
    if result.returncode and not result.stdout.strip():
        result.check_returncode()
    report = json.loads(result.stdout)
    if result.returncode:
        if report.get("passed") is False:
            return report
        result.check_returncode()
    return verify(samples, report, mujoco.__version__)


def verify(samples, report, version):
    if (report["schema_version"] != "sensor-demo/v1" or report["passed"] is not True
            or report["requested"] != 61 or report["matched"] != 61 or len(samples) != 61):
        raise ValueError("expected a successful 61-sample FAT hinge trace")
    # Compare replies with the sign of the original angle independently of the digit threshold.
    changes = []
    previous = None
    for index, (sample, reply) in enumerate(zip(samples, report["samples"], strict=True)):
        angle = sample["angle_rad"]
        if sample["physics_ms"] != index * 25 or not math.isfinite(angle) or abs(angle) > 0.75:
            raise ValueError(f"sample {index} outside expected timing or angle range")
        expected = "IRQ HIGH" if angle >= 0 else "IRQ LOW"
        if (reply["index"], reply["digit"], reply["observed"]) != (index, sample["digit"], expected):
            raise ValueError(f"sample {index} unexpected response: {reply}")
        if previous is not None and previous != reply["observed"]:
            changes.append(sample["physics_ms"])
        previous = reply["observed"]
        reply.update(sample)
    if not changes:
        raise ValueError("the trace did not exercise both sides of zero")
    report.update(mujoco=version, transition_ms=changes, clock="physics only")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fat", default="fat")
    parser.add_argument("--text", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--ros2", action="store_true")
    mode.add_argument("--rosbag", type=Path)
    parser.add_argument("--fault", choices=["stale", "degrees", "sign"])
    args = parser.parse_args()
    if args.fault and not (args.ros2 or args.rosbag):
        parser.error("--fault requires --ros2 or --rosbag")
    try:
        report = run(args.fat)
        if report["passed"] and (args.ros2 or args.rosbag):
            from ros_hinge import deliver
            delivery = deliver(report["samples"], args.rosbag, args.fault)
            report["firmware_passed"] = report["passed"]
            report["delivery"] = delivery
            report["passed"] = delivery["passed"]
    except (OSError, ImportError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"joint simulation failed: {exc}", file=sys.stderr)
        return 2
    if args.text:
        print("MuJoCo  |  passive hinge  |  QEMU Cortex-M3")
        print(f"{report['matched']}/{report['requested']} UART replies matched")
        if "transition_ms" in report:
            print("Sign changes (simulated ms) ", ", ".join(map(str, report["transition_ms"])))
        if "delivery" in report:
            outcome = delivery["error"] if "error" in delivery else f"{delivery['matched']} JointState messages matched"
            print(f"{delivery['transport']}  |  {outcome}")
    else:
        print(json.dumps(report, indent=2, allow_nan=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
