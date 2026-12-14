use std::path::Path;

use crate::qemu_direct::{
    build_endpoints, common_launch_args, QemuDirectPlacementSpec, QemuDirectRequest,
};
use crate::substrate::{BackendSubstrateContract, BackendSubstrateKind};

pub fn build_placement(request: &QemuDirectRequest, working_dir: &Path) -> QemuDirectPlacementSpec {
    let mut launch_command = vec![request.qemu_binary.clone()];
    launch_command.extend(common_launch_args(request, working_dir));
    launch_command.push("--placement".into());
    launch_command.push("native-host".into());
    launch_command.push("--monitor".into());
    launch_command.push("tcp:127.0.0.1:10024".into());

    QemuDirectPlacementSpec {
        substrate: BackendSubstrateKind::NativeHost,
        substrate_contract: substrate_contract(),
        launch_command,
        endpoints: build_endpoints(10022, 10023, 10024),
        working_dir: working_dir.to_path_buf(),
    }
}

pub fn substrate_contract() -> BackendSubstrateContract {
    BackendSubstrateContract::healthy(
        BackendSubstrateKind::NativeHost,
        "native-host",
        "qemu-direct runs against the host runtime substrate",
    )
}

/// Identify the native process group leader across separate launch and stop
/// invocations. PIDs alone can refer to a different process after reuse.
pub fn supervisor_identity(pid: u32) -> Option<String> {
    if !(2..=i32::MAX as u32).contains(&pid) {
        return None;
    }
    process_birth(pid).map(|birth| format!("{pid}:{birth}"))
}

#[cfg(target_os = "linux")]
fn process_birth(pid: u32) -> Option<String> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    // A command can contain spaces and ')'. Fields 5 and 22 are the process
    // group and start ticks. Ticks are relative to this boot.
    let fields = &stat[stat.iter().rposition(|byte| *byte == b')')? + 1..];
    let mut fields = std::str::from_utf8(fields).ok()?.split_ascii_whitespace();
    if fields.nth(2)?.parse::<u32>().ok()? != pid {
        return None;
    }
    let ticks = fields.nth(16)?.parse::<u64>().ok()?;
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(format!("{}:{ticks}", boot.trim()))
}

#[cfg(target_os = "macos")]
fn process_birth(pid: u32) -> Option<String> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: the buffer is writable for exactly the size requested. Read
    // it only when proc_pidinfo reports the complete structure.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // SAFETY: proc_pidinfo populated the entire buffer above.
    let info = unsafe { info.assume_init() };
    (info.pbi_pid == pid && info.pbi_pgid == pid)
        .then(|| format!("{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_birth(_pid: u32) -> Option<String> {
    None
}
