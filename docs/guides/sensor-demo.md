# Test a virtual sensor on a Cortex-M3

A smart sensor reports values above or below a threshold. What happens when a sample reaches the UART but the CPU never handles its interrupt? This example runs the same test in both conditions. It needs no FAT project or physical device.

Install GNU Arm Embedded GCC and binutils plus QEMU with the MPS2 AN385 machine. FAT looks for `arm-none-eabi-gcc`, `arm-none-eabi-objcopy` and `qemu-system-arm` on PATH.

## Try the boundary

```bash
fat sensor-demo --samples 0459
fat sensor-demo --samples 8 --mask-receiver --json
```

The first run should report LOW, LOW, HIGH and HIGH in that order. The second command is a negative control. It should exit with status 1, print a JSON report with `boot` equal to `READY` and show `RX PENDING` where the expected reply was `IRQ HIGH`. Both programs enable the UART. The second leaves IRQ0 masked in the interrupt controller and polls the receive status.

FAT builds the bundled example in a temporary directory. It identifies the raw image with the MCU analyzer, checks for an accepted vector table at offset zero, hashes the bytes and starts one QEMU process with networking disabled. The board comes from the example design. The vector table alone cannot identify the board.

FAT sends one ASCII digit over UART0 and waits for one line before sending another. The handler prints `IRQ LOW` for 0–4 and `IRQ HIGH` for 5–9. Replay stops on the first mismatch. A trace accepts 1–256 digits and has a 15 second wall-clock limit. FAT terminates and waits for QEMU after replay. It removes the temporary build. Use `--json` to retain the image hash, reset vector, sample order and replies.

## Replay a joint sensor

With Python 3.10 or later and MuJoCo available, run `fat simulate joint --json`. See [temperature and joint simulations](simulation.md) to check the same trace through ROS 2 or run a stateful sensor on a second board.

The original source example remains available.

```bash
cargo build --locked --bin fat
python3 examples/passive_hinge.py --fat ./target/debug/fat > hinge.json
```

The example was tested with MuJoCo 3.17.0. It releases a 0.35 m link at 0.6 rad, integrates a passive hinge in 1 ms steps and samples its position every 25 ms for 1.5 s. It maps angles to ten bins of 0.15 rad, saturating at digits 0 and 9. Zero lies between digits 4 and 5. The script independently compares every reply with the sign of the original angle. The first sample is at time zero, so 61 replies are expected.

The JSON field `transition_ms` lists the first sample after each sign change. Times belong to the simulated joint. The script generates the trace before launching FAT. This checks ordering and threshold behavior without synchronizing QEMU and MuJoCo clocks. It cannot measure interrupt latency, deadline compliance, contact dynamics or feedback stability. No command goes to an actuator.

## Choosing the right test

- For a connected device, use digits near 4 and 5 to exercise a threshold transition and repeat values to check every sample receives a reply. This example has no radio, protocol stack or hysteresis.
- For a robot, replay a joint trace to check units, sign and sample order. A model of the real sensor bus, register state and interrupt timing would be needed to test a particular board driver.
- To run Linux services or system images, use [emulation and rehosting](emulation.md). The sensor demo accepts only its bundled source. It supplies no evidence of Linux boot or service readiness.
