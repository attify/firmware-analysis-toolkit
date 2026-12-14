"""Run with python -m unittest discover -s crates/fat_cli/assets/simulation."""

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

from passive_hinge import verify
import ros_hinge as hinge


def trace():
    rows = [
        {
            "index": i,
            "physics_ms": i * 25,
            "angle_rad": 0.2 if i < 40 else -0.2,
            "digit": 6 if i < 40 else 3,
            "observed": "IRQ HIGH" if i < 40 else "IRQ LOW",
        }
        for i in range(61)
    ]
    samples = [{key: row[key] for key in ("digit", "angle_rad", "physics_ms")} for row in rows]
    return samples, {
        "schema_version": "sensor-demo/v1",
        "clock": "physics only",
        "passed": True,
        "requested": 61,
        "matched": 61,
        "samples": rows,
    }


class TestHinge(unittest.TestCase):
    def test_bad_input(self):
        for field, value in (
            ("index", 0),
            ("physics_ms", 0),
            ("digit", 9),
            ("observed", "IRQ LOW"),
            ("angle_rad", float("nan")),
        ):
            with self.subTest(field=field):
                samples, report = trace()
                row = samples[1] if field in ("physics_ms", "angle_rad") else report["samples"][1]
                row[field] = value
                with self.assertRaisesRegex(ValueError, "sample 1"):
                    verify(samples, report, "test")

    def test_incomplete_trace(self):
        samples, report = trace()
        samples.pop()
        with self.assertRaisesRegex(ValueError, "61-sample"):
            verify(samples, report, "test")

    def test_transitions(self):
        self.assertEqual(verify(*trace(), "test")["transition_ms"], [1000])

    def check_transport(self, roundtrip):
        rows = verify(*trace(), "test")["samples"]
        self.assertEqual(hinge.check_received(rows, roundtrip(rows, None)), [1000])
        for fault, units in (("stale", "ns"), ("degrees", "rad"), ("sign", "rad")):
            with self.subTest(fault=fault):
                messages = list(roundtrip(rows, fault))
                with self.assertRaisesRegex(ValueError, "sample 1 expected .* " + units):
                    hinge.check_received(rows, messages)
        with self.assertRaises(ValueError):
            hinge.check_received(rows, messages[:1])

    @unittest.skipUnless(importlib.util.find_spec("rosbags"), "requires rosbags")
    def test_bag(self):
        with tempfile.TemporaryDirectory() as tmp:
            def send(rows, fault):
                return hinge.bag_roundtrip(Path(tmp) / (fault or "good"), rows, fault)

            self.check_transport(send)
            with self.assertRaises(FileExistsError):
                list(send(verify(*trace(), "test")["samples"], None))

    @unittest.skipUnless(os.environ.get("FAT_TEST_ROS2") == "1", "set FAT_TEST_ROS2=1")
    def test_local_nodes(self):
        self.check_transport(hinge.live_roundtrip)


if __name__ == "__main__":
    unittest.main()
