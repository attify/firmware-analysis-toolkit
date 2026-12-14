//! Run the bundled passive receiver only. No project, board discovery or hardware access.
use crate::DynResult;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use wait_timeout::ChildExt;

const BOARD: &str = "mps2-an385";
const LIMIT: Duration = Duration::from_secs(15);

#[derive(Debug, Serialize)]
struct Sample {
    index: usize,
    digit: u8,
    expected: &'static str,
    observed: String,
}

fn build_tool(dir: &Path, tool: &str, args: &[&str]) -> DynResult<()> {
    let mut child = Command::new(tool)
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start {tool}: {e}"))?;
    match child.wait_timeout(LIMIT) {
        Ok(Some(status)) if status.success() => Ok(()),
        Ok(Some(status)) => Err(format!("{tool} failed ({status})").into()),
        result => {
            let _ = child.kill();
            child.wait()?;
            result?;
            Err(format!("{tool} timed out").into())
        }
    }
}

fn build(dir: &Path, masked: bool) -> DynResult<()> {
    std::fs::write(
        dir.join("sample.c"),
        include_str!("../assets/sensor-demo/sample.c"),
    )?;
    std::fs::write(
        dir.join("layout.ld"),
        include_str!("../assets/sensor-demo/layout.ld"),
    )?;
    let mut args = vec![
        "-mcpu=cortex-m3",
        "-mthumb",
        "-Os",
        "-nostdlib",
        "-ffreestanding",
        "-Wl,--build-id=none",
        "-Tlayout.ld",
    ];
    if masked {
        args.push("-DMASK_RECEIVER");
    }
    args.extend(["sample.c", "-o", "receiver.elf"]);
    build_tool(dir, "arm-none-eabi-gcc", &args)?;
    build_tool(
        dir,
        "arm-none-eabi-objcopy",
        &["-O", "binary", "receiver.elf", "receiver.bin"],
    )
}

fn line(input: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    input.take(64).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or oversized UART reply",
        ));
    }
    line.pop();
    Ok(line)
}

fn exchange(mut rx: impl BufRead, mut tx: impl Write, samples: &[u8]) -> io::Result<Vec<Sample>> {
    if line(&mut rx)? != "READY" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "receiver did not announce READY",
        ));
    }
    let mut rows = Vec::new();
    for (index, byte) in samples.iter().copied().enumerate() {
        tx.write_all(&[byte])?;
        tx.flush()?;
        let expected = if byte < b'5' { "IRQ LOW" } else { "IRQ HIGH" };
        let observed = line(&mut rx)?;
        let matched = observed == expected;
        rows.push(Sample {
            index,
            digit: byte - b'0',
            expected,
            observed,
        });
        if !matched {
            break;
        }
    }
    Ok(rows)
}

fn replay(dir: &Path, samples: String) -> DynResult<Vec<Sample>> {
    let mut child = Command::new("qemu-system-arm")
        .current_dir(dir)
        .args([
            "-M",
            BOARD,
            "-display",
            "none",
            "-monitor",
            "none",
            "-nic",
            "none",
            "-serial",
            "stdio",
            "-kernel",
            "receiver.bin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start qemu-system-arm: {e}"))?;
    let rx = child.stdout.take().expect("piped stdout");
    let tx = child.stdin.take().expect("piped stdin");
    let (send, recv) = mpsc::channel();
    // Put the deadline around the entire trace, including a missing boot line.
    let worker = std::thread::Builder::new().spawn(move || {
        let _ = send.send(exchange(BufReader::new(rx), tx, samples.as_bytes()));
    });
    let result = recv.recv_timeout(LIMIT);
    let _ = child.kill();
    child.wait()?;
    worker?.join().map_err(|_| "UART worker failed")?;
    Ok(result.map_err(|e| format!("sensor replay incomplete: {e}"))??)
}

pub(super) fn validate_samples(samples: &str) -> DynResult<()> {
    if !(1..=256).contains(&samples.len()) || !samples.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("supply 1 to 256 ASCII digits with --samples".into());
    }
    Ok(())
}

pub fn run(samples: String, masked: bool, json: bool) -> DynResult<()> {
    validate_samples(&samples)?;
    let dir = tempfile::tempdir()?;
    build(dir.path(), masked)?;
    let bytes = std::fs::read(dir.path().join("receiver.bin"))?;
    let id = fat_analyze::mcu::identify_mcu(&bytes);
    let vectors = id
        .vector_candidates
        .iter()
        .find(|v| v.accepted && v.offset == 0)
        .ok_or("FAT could not confirm the fixture vector table at offset zero")?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    let requested = samples.len();
    let rows = replay(dir.path(), samples)?;
    let matched = rows.iter().filter(|r| r.observed == r.expected).count();
    if json {
        let report = serde_json::json!({
            "schema_version":"sensor-demo/v1", "machine": BOARD, "engine":"qemu-system-arm",
            "artifact_sha256":sha256, "image_bytes":bytes.len(), "architecture":id.architecture,
            "vector_offset":vectors.offset, "reset_vector":vectors.reset_vector,
            "receiver_masked":masked, "boot":"READY", "requested":requested, "matched":matched,
            "samples":rows, "passed":matched == requested
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("QEMU {BOARD}  |  Cortex-M3  |  UART0  |  READY");
        println!("Image SHA-256  {sha256}");
        for row in rows {
            println!(
                "{:>3}  {}  {}  (expected {})",
                row.index, row.digit, row.observed, row.expected
            );
        }
        println!("{matched}/{requested} sensor replies matched");
    }
    if matched != requested {
        return Err("sensor reply mismatch".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundary_samples_are_sent_in_order() {
        let mut tx = Vec::new();
        let rows = exchange(&b"READY\nIRQ LOW\nIRQ HIGH\n"[..], &mut tx, b"45").unwrap();
        assert_eq!(tx, b"45");
        assert!(rows.iter().all(|r| r.observed == r.expected));
    }

    #[test]
    fn a_boot_line_is_insufficient_and_a_mismatch_stops_replay() {
        assert!(exchange(&b"READY\n"[..], io::sink(), b"5").is_err());
        assert!(exchange(&b"IRQ HIGH\n"[..], io::sink(), b"5").is_err());
        let mut tx = Vec::new();
        let rows = exchange(&b"READY\nRX PENDING\n"[..], &mut tx, b"53").unwrap();
        assert_eq!(tx, b"5");
        assert_ne!(rows[0].expected, rows[0].observed);
    }

    #[test]
    fn reject_invalid_traces_before_building() {
        for trace in ["", "1 2", "a", &"0".repeat(257)] {
            assert!(run(trace.into(), false, false)
                .unwrap_err()
                .to_string()
                .contains("ASCII digits"));
        }
    }
}
