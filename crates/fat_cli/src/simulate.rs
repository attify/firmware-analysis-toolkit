//! Fixed simulation examples. Only the bundled sources are staged and run.
use crate::DynResult;
use clap::Subcommand;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

#[derive(Debug, Clone, Subcommand)]
pub enum Scenario {
    /// Read an I²C thermometer on a Renode STM32F4 Discovery and check hysteresis.
    ///
    /// Requires Unix, python3, Arm GNU embedded tools and renode on PATH.
    Temperature {
        /// Each digit adds 0–9 °C to 20 °C. Supply 1–256 digits.
        #[arg(long, default_value = "45434")]
        samples: String,
        /// Negative control. Remove the I²C sensor while keeping the firmware unchanged.
        #[arg(long)]
        disconnect_sensor: bool,
    },
    /// Check MuJoCo joint positions against a QEMU Cortex-M3 receiver.
    ///
    /// Requires Python 3.10+ with MuJoCo, Arm GNU embedded tools and qemu-system-arm.
    /// Delivery also needs rosbags or a ROS 2 environment with rclpy and CycloneDDS.
    Joint {
        /// Replay JointState messages between two local ROS 2 nodes.
        #[arg(long, group = "transport")]
        ros2: bool,
        /// Write and read a new offline ROS 2 bag directory.
        #[arg(long, group = "transport", value_name = "DIR")]
        rosbag: Option<PathBuf>,
        /// Negative control. Change the second message after the firmware check.
        #[arg(long, requires = "transport", value_parser = ["stale", "degrees", "sign"])]
        fault: Option<String>,
    },
}

pub fn run(scenario: Scenario, json: bool) -> DynResult<()> {
    let tmp = tempfile::tempdir()?;
    let stage = |name: &str, source: &str| {
        let file = tmp.path().join(name);
        std::fs::write(&file, source).map(|_| file)
    };
    let mut python = Command::new("python3");
    python.arg("-B").stdin(Stdio::null());
    match scenario {
        Scenario::Temperature {
            samples,
            disconnect_sensor,
        } => {
            crate::sensor_demo::validate_samples(&samples)?;
            if !cfg!(unix) {
                return Err("the Renode temperature example requires a Unix host".into());
            }
            stage("sample.c", include_str!("../assets/simulation/sample.c"))?;
            stage("layout.ld", include_str!("../assets/simulation/layout.ld"))?;
            python
                .arg(stage(
                    "temperature.py",
                    include_str!("../assets/simulation/temperature.py"),
                )?)
                .arg("--samples")
                .arg(samples);
            if disconnect_sensor {
                python.arg("--disconnect-sensor");
            }
            if json {
                python.arg("--json");
            }
        }
        Scenario::Joint {
            ros2,
            rosbag,
            fault,
        } => {
            python.arg(stage(
                "passive_hinge.py",
                include_str!("../assets/simulation/passive_hinge.py"),
            )?);
            if ros2 || rosbag.is_some() {
                stage(
                    "ros_hinge.py",
                    include_str!("../assets/simulation/ros_hinge.py"),
                )?;
            }
            if ros2 {
                python.arg("--ros2");
            }
            if let Some(path) = rosbag {
                python.arg("--rosbag").arg(std::path::absolute(path)?);
            }
            if let Some(fault) = fault {
                python.arg("--fault").arg(fault);
            }
            if !json {
                python.arg("--text");
            }
        }
    }
    let mut child = python
        .arg("--fat")
        .arg(std::env::current_exe()?)
        .spawn()
        .map_err(|err| format!("cannot start python3 for simulation: {err}"))?;
    // Each build and simulator call has its own shorter deadline.
    match child.wait_timeout(Duration::from_secs(110)) {
        Ok(Some(status)) if status.success() => Ok(()),
        Ok(Some(status)) => Err(format!("simulation failed ({status})").into()),
        result => {
            let _ = child.kill();
            child.wait()?;
            result?;
            Err("simulation timed out".into())
        }
    }
}
