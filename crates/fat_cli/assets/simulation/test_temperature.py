import argparse
import os
import shutil
import unittest
from pathlib import Path

from temperature import compare, monitor, run


class TemperatureDemo(unittest.TestCase):
    def test_same_reading_depends_on_history(self):
        uart = "READY\n24 NORMAL\n25 HIGH\n24 HIGH\n23 NORMAL\n24 NORMAL\n"
        result = compare("45434", True, uart)
        self.assertTrue(result["passed"])
        self.assertEqual(result["matched"], 5)
        self.assertFalse(compare("45434", True, uart.replace("24 HIGH", "24 NORMAL"))["passed"])

    def test_incomplete_and_extra_output_are_errors(self):
        for trace in ["", "READY\n", "READY\n25 HIGH", "READY\n25 HIGH\nextra\n", "25 HIGH\n"]:
            with self.subTest(trace=trace), self.assertRaises(RuntimeError):
                compare("5", True, trace)

    def test_uart_has_no_temperature_data(self):
        for attached in [True, False]:
            script = monitor(Path("/tmp/example"), "45", attached)
            self.assertEqual("Sensors.TMP103" in script, attached)
            self.assertEqual(script.count("temperature Temperature"), 2 if attached else 0)
            inputs = [line for line in script.splitlines() if "Write" in line]
            self.assertEqual(inputs, ["sysbus.usart2 WriteChar 0x3f"] * 2)

    @unittest.skipUnless(
        os.environ.get("FAT_TEST_RENODE") == "1" and
        all(shutil.which(tool) for tool in ("fat", "renode", "arm-none-eabi-gcc", "arm-none-eabi-objcopy")),
        "requires FAT, Renode and ARM GNU tools on PATH",
    )
    def test_same_firmware_with_and_without_sensor(self):
        args = argparse.Namespace(samples="45434", disconnect_sensor=False, fat="fat", renode="renode")
        positive = run(args)
        args.disconnect_sensor = True
        negative = run(args)
        self.assertEqual(positive["artifact_sha256"], negative["artifact_sha256"])
        self.assertTrue(positive["passed"])
        self.assertEqual(negative["boot"], "READY")
        self.assertFalse(negative["passed"])
        self.assertEqual([row["observed"] for row in negative["samples"]], ["NO SENSOR"] * 5)


if __name__ == "__main__":
    unittest.main()
