# Temperature and joint simulations

Use `fat simulate` to check two questions without a project or physical hardware.

- Does the same thermometer reading give the correct alarm state as the device warms and cools?
- Does a simulated joint position keep its sign, units and timestamp as it passes through different programs?

Both examples build bundled firmware. Put `arm-none-eabi-gcc`, `arm-none-eabi-objcopy` and `python3` on PATH. FAT uses the active Python environment and the same FAT executable for each step. Install only the tools for the example you want to run. No firmware downloads or robot commands are involved.

## Read a temperature over I²C

On Unix, install [Renode](https://renode.readthedocs.io/en/latest/introduction/installing.html) and put `renode` on PATH. The example was tested with Renode 1.17.1. Its STM32F4 Discovery platform downloads a register description from Antmicro on first use and caches it.

```bash
fat simulate temperature --samples 45434
fat simulate temperature --samples 45434 --disconnect-sensor --json
```

Each digit adds 0–9 °C to 20 °C. The virtual TMP103 sits on I²C1 at address `0x70`. After each conversion interval the runner sends a single `?` over USART2. The interrupt handler reads the temperature over I²C and reports the state over UART. FAT checks the compiled image digest and Cortex-M reset vector before Renode runs the bytes. The example selects the board explicitly.

| Temperature | 24 °C | 25 °C | 24 °C | 23 °C | 24 °C |
| --- | --- | --- | --- | --- | --- |
| Expected state | NORMAL | HIGH | HIGH | NORMAL | NORMAL |

The alarm turns on at 25 °C and clears at 23 °C. At 24 °C it retains its previous state. That middle reading catches implementations that forget the alarm history.

The disconnected run should exit with status 1. Check that both runs have the same image SHA-256. The second still prints `READY` at boot, then returns `NO SENSOR` for each request. A successful boot alone would miss a broken sensor path. Supply 1–256 digits. Renode has 45 seconds to complete the trace. This checks the simulated peripheral model. Electrical behavior and physical bus timing require a board.

## Check a passive joint

Install `qemu-system-arm` with the MPS2 AN385 machine. With Python 3.10 or later, install MuJoCo in your active environment. The offline bag example also uses `rosbags`.

```bash
python3 -m pip install mujoco==3.17.0 rosbags==0.11.11
fat simulate joint
fat simulate joint --rosbag hinge-bag --json > hinge.json
```

MuJoCo simulates a passive hinge for 1.5 seconds. FAT samples the angle every 25 ms, including time zero, and sends one digit per sample to the [QEMU Cortex-M3 receiver](sensor-demo.md). The example checks 61 replies against the signs of the original angles. With the versions above, the sign first changes at 275, 800 and 1300 ms.

The optional bag step writes [JointState](https://github.com/ros2/common_interfaces/blob/humble/sensor_msgs/msg/JointState.msg) messages to a new rosbag2 directory, then reads the serialized messages back. It checks the topic, type, record timestamps, header timestamps, joint name, angle in radians and agreement with the firmware. Choose a new directory each time. An existing directory is left untouched.

## Deliver messages to local ROS 2 nodes

For live delivery, use a Python environment containing MuJoCo and ROS 2 Humble with `rclpy`, `sensor_msgs` and the CycloneDDS middleware. One option is [RoboStack](https://robostack.github.io/GettingStarted.html).

```bash
mamba create -n fat-hinge --override-channels -c conda-forge -c robostack-humble \
  ros-humble-rclpy ros-humble-sensor-msgs ros-humble-rmw-cyclonedds-cpp pip
mamba activate fat-hinge
python3 -m pip install mujoco==3.17.0
fat simulate joint --ros2
fat simulate joint --ros2 --fault stale --json
```

Two nodes in one process exchange positions on a unique topic under `/fat_demo/hinge/`. The example selects localhost, domain 73 and disabled multicast. It publishes no velocity, effort or actuator commands. Use one delivery mode per run.

The last command intentionally fails. The second message carries 0 ns when 25,000,000 ns was expected. With either delivery mode, `--fault degrees` supplies degrees in the radians field and `--fault sign` reverses the second angle. A bag created with a fault retains the altered message. In the JSON, `matched` counts UART replies, `delivery` records the independent transport result and `passed` covers the complete run.

These are sequential replay checks. The timestamps are simulated physics time. The example does not measure real-time latency, synchronize the QEMU and MuJoCo clocks, or test a closed-loop robot. For a Linux process or a full Linux boot, use [emulation and rehosting](emulation.md).
