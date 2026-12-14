"""Replay a passive MuJoCo joint-position trace with the FAT sensor demo."""

import argparse
import json
import math
import subprocess

import mujoco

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


def trace():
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fat", default="fat", help="FAT executable")
    args = parser.parse_args()
    samples = list(trace())
    digits = "".join(str(row["digit"]) for row in samples)
    result = subprocess.run(
        [args.fat, "sensor-demo", "--samples", digits, "--json"],
        stdout=subprocess.PIPE, text=True, check=True, timeout=55,
    )
    report = json.loads(result.stdout)
    if report["schema_version"] != "sensor-demo/v1" or not report["passed"]:
        raise RuntimeError("FAT did not confirm the sensor trace")
    # Test against the original joint angle independently of FAT's digit threshold.
    changes = []
    previous = None
    for index, (sample, reply) in enumerate(zip(samples, report["samples"], strict=True)):
        expected = "IRQ HIGH" if sample["angle_rad"] >= 0 else "IRQ LOW"
        if (reply["index"], reply["digit"], reply["observed"]) != (index, sample["digit"], expected):
            raise RuntimeError(f"unexpected response at sample {index}: {reply}")
        if previous is not None and previous != reply["observed"]:
            changes.append(sample["physics_ms"])
        previous = reply["observed"]
        reply.update(sample)
    if not changes:
        raise RuntimeError("the trace did not exercise both sides of zero")
    report.update(mujoco=mujoco.__version__, transition_ms=changes, clock="physics only")
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
