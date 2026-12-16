#[path = "../../../tests/support/subprocess.rs"]
mod test_subprocess;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use fat_backend::model::{BackendRegistry, KernelAssetProfile};
use fat_backend::CommandProbe;

#[derive(Default)]
struct FakeCommandProbe {
    commands: HashMap<String, PathBuf>,
}

impl FakeCommandProbe {
    fn new(commands: &[&str]) -> Self {
        Self {
            commands: commands
                .iter()
                .map(|command| {
                    (
                        (*command).to_string(),
                        PathBuf::from("/usr/bin").join(command),
                    )
                })
                .collect(),
        }
    }
}

impl CommandProbe for FakeCommandProbe {
    fn command_path(&self, command: &str) -> Option<PathBuf> {
        self.commands.get(command).cloned()
    }
}

fn qemu_summary(probe: &FakeCommandProbe) -> fat_backend::model::BackendHealthSummary {
    BackendRegistry::with_test_backends()
        .health_with_probe(probe)
        .into_iter()
        .find(|summary| summary.backend_id == "qemu-direct")
        .expect("qemu-direct health summary")
}

fn profile(
    image_hint: &str,
    managed_bundle_id: Option<&str>,
    artifact_digest: Option<&str>,
) -> KernelAssetProfile {
    KernelAssetProfile {
        image_hint: image_hint.to_string(),
        managed_bundle_id: managed_bundle_id.map(str::to_string),
        artifact_digest: artifact_digest.map(str::to_string),
    }
}

fn check<'a>(
    checks: &'a [fat_backend::model::BackendCheckRecord],
    subject: &str,
) -> &'a fat_backend::model::BackendCheckRecord {
    checks
        .iter()
        .find(|check| check.subject == subject)
        .expect(subject)
}

#[test]
fn docker_daemon_does_not_make_docker_native_available() {
    let probe = FakeCommandProbe::new(&["docker"]);
    let summary = BackendRegistry::with_test_backends()
        .health_with_probe(&probe)
        .into_iter()
        .find(|summary| summary.backend_id == "docker-native")
        .expect("docker-native health summary");

    assert!(!summary.is_available);
    assert!(summary
        .stable_summary
        .contains("no emulation launch adapter"));
    assert!(summary
        .checks
        .iter()
        .any(|check| check.check_type == "adapter" && !check.passed));
}

#[test]
fn qemu_binary_alone_is_inventory_not_mode_readiness() {
    let probe = FakeCommandProbe::new(&["qemu-system-arm"]);
    let summary = qemu_summary(&probe);

    assert!(summary.is_available, "{}", summary.stable_summary);
    assert!(summary
        .stable_summary
        .contains("launch tools detected (qemu-system-arm)"));
    assert!(summary.stable_summary.contains("does not boot a guest"));
    assert!(!summary.stable_summary.contains("with a configured kernel"));
    assert!(summary.checks.iter().any(|check| {
        check.check_type == "command" && check.subject == "qemu-system-arm" && check.passed
    }));
    assert!(!summary
        .checks
        .iter()
        .any(|check| check.check_type == "verified"));
}

#[test]
fn wrapper_and_user_mode_presence_are_not_launch_claims() {
    let wrapper = qemu_summary(&FakeCommandProbe::new(&["fat-qemu-direct"]));
    assert!(wrapper.is_available);
    let wrapper_check = check(&wrapper.checks, "fat-qemu-direct");
    assert!(wrapper_check.passed);
    assert!(wrapper_check.detail.contains("presence only"));
    assert!(!wrapper.stable_summary.contains("legacy service mode via"));

    let user = qemu_summary(&FakeCommandProbe::new(&["qemu-mipsel"]));
    assert!(check(&user.checks, "mipsel user emulator").passed);
    assert!(!check(&user.checks, "fat-qemu-direct").passed);
    assert!(user.stable_summary.contains("qemu-mipsel"));
}

#[test]
fn kernel_inputs_reject_irrelevant_files_invalid_digest_and_empty_store() {
    if let Some(mut command) = test_subprocess::isolated_test(
        "kernel_inputs_reject_irrelevant_files_invalid_digest_and_empty_store",
    ) {
        let dir = tempfile::tempdir().expect("kernel dir");
        fs::write(dir.path().join("notes.txt"), b"not a kernel").expect("irrelevant file");
        let store = tempfile::tempdir().expect("empty managed store");
        command
            .env("FAT_SYSTEM_KERNEL_DIR", dir.path())
            .env("FAT_SYSTEM_KERNEL_SHA256", "xyz")
            .env("FAT_KERNEL_STORE", store.path());
        test_subprocess::assert_success(&mut command);
        return;
    }

    let checks =
        fat_backend::model::system_kernel_prerequisites(&[profile("vmlinux.mipsel.4", None, None)]);
    assert!(!check(&checks, "kernel-asset").passed);
    assert!(check(&checks, "kernel-asset")
        .detail
        .contains("vmlinux.mipsel.4"));
    assert!(!check(&checks, "kernel-digest").passed);
    assert!(check(&checks, "kernel-digest")
        .detail
        .contains("64 hexadecimal"));
    assert!(!check(&checks, "managed-kernel-bundle").passed);
    assert!(check(&checks, "managed-kernel-bundle")
        .detail
        .contains("no catalog-pinned"));
}

#[test]
fn kernel_inputs_accept_a_catalog_asset_and_qualify_digest_verification() {
    if let Some(mut command) = test_subprocess::isolated_test(
        "kernel_inputs_accept_a_catalog_asset_and_qualify_digest_verification",
    ) {
        let dir = tempfile::tempdir().expect("kernel dir");
        fs::write(dir.path().join("vmlinux.mipsel.4"), b"kernel").expect("kernel asset");
        command
            .env("FAT_SYSTEM_KERNEL_DIR", dir.path())
            .env("FAT_SYSTEM_KERNEL_SHA256", "ab".repeat(32))
            .env_remove("FAT_KERNEL_STORE");
        test_subprocess::assert_success(&mut command);
        return;
    }

    let digest = "ab".repeat(32);
    let pinned = format!("sha256:{digest}");
    let checks = fat_backend::model::system_kernel_prerequisites(&[profile(
        "vmlinux.mipsel.4",
        Some("kab-test"),
        Some(&pinned),
    )]);
    assert!(check(&checks, "kernel-asset").passed);
    assert!(check(&checks, "kernel-digest").passed);
    assert!(check(&checks, "kernel-digest")
        .detail
        .contains("catalog-pinned"));
    assert!(check(&checks, "managed-kernel-store").passed);
    assert!(!checks
        .iter()
        .any(|item| item.subject == "managed-kernel-bundle"));

    // Same syntax, no catalog pin: configured, but never claimed as verified.
    let unpinned =
        fat_backend::model::system_kernel_prerequisites(&[profile("vmlinux.mipsel.4", None, None)]);
    assert!(check(&unpinned, "kernel-digest").passed);
    assert!(check(&unpinned, "kernel-digest")
        .detail
        .contains("not verified by doctor"));
}

#[test]
fn managed_only_setup_does_not_require_an_external_dir() {
    if let Some(mut command) =
        test_subprocess::isolated_test("managed_only_setup_does_not_require_an_external_dir")
    {
        let store = tempfile::tempdir().expect("empty managed store");
        command
            .env("FAT_KERNEL_STORE", store.path())
            .env_remove("FAT_SYSTEM_KERNEL_DIR")
            .env_remove("FAT_SYSTEM_KERNEL_SHA256");
        test_subprocess::assert_success(&mut command);
        return;
    }

    let pinned = format!("sha256:{}", "cd".repeat(32));
    let checks = fat_backend::model::system_kernel_prerequisites(&[profile(
        "vmlinux",
        Some("kab-test"),
        Some(&pinned),
    )]);
    let external = check(&checks, "external-kernel-dir");
    assert!(external.passed);
    assert!(external.detail.contains("not configured"));
    assert!(!checks.iter().any(|item| item.subject == "kernel-asset"));
    assert!(!check(&checks, "managed-kernel-bundle").passed);
}

#[test]
fn empty_bundle_assets_are_not_reported_as_available() {
    if let Some(mut command) =
        test_subprocess::isolated_test("empty_bundle_assets_are_not_reported_as_available")
    {
        let dir = tempfile::tempdir().expect("bundle dir");
        fs::write(dir.path().join("base-image.qcow2"), b"").expect("empty image");
        fs::write(dir.path().join("guest-agent"), b"").expect("empty agent");
        command.env("FAT_MANAGED_LINUX_VM_BUNDLE_DIR", dir.path());
        test_subprocess::assert_success(&mut command);
        return;
    }

    let probe = FakeCommandProbe::default();
    let summary = BackendRegistry::with_test_backends()
        .health_with_probe(&probe)
        .into_iter()
        .find(|summary| summary.backend_id == "firmadyne")
        .expect("firmadyne health summary");

    assert!(!summary.is_available);
    assert!(summary.stable_summary.contains("base-image.qcow2 is empty"));
    assert!(summary.stable_summary.contains("guest-agent is empty"));
}
