use std::fs;
use std::path::Path;

use crate::mcu::detect_cortex_m_ivt;
use crate::mcu_inspect::{inspect_file, McuInspectRequest};
use crate::mips_gp;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoaderHints {
    pub arch: Option<String>,
    pub bits: Option<u32>,
    pub base: Option<u32>,
    pub family: Option<String>,
    pub cpu: Option<String>,
    pub is_raw_blob: bool,
    pub gp: Option<u64>,
    pub gp_source: Option<String>,
}

pub fn resolve_loader_hints(
    file: &Path,
    user_arch: Option<&str>,
    user_base: Option<u32>,
    user_family: Option<&str>,
) -> Result<LoaderHints, String> {
    let bytes =
        fs::read(file).map_err(|err| format!("failed to read {}: {err}", file.display()))?;

    if is_elf_binary(&bytes) {
        return Ok(LoaderHints {
            arch: user_arch.map(|value| value.to_string()),
            bits: None,
            base: user_base,
            family: user_family.map(|value| value.to_string()),
            cpu: None,
            is_raw_blob: false,
            gp: None,
            gp_source: None,
        });
    }

    if let Some(arch) = user_arch {
        if arch.eq_ignore_ascii_case("cortex-m") {
            return Ok(LoaderHints {
                arch: Some("arm".to_string()),
                bits: Some(16),
                base: user_base,
                family: user_family.map(|value| value.to_string()),
                cpu: Some("cortex".to_string()),
                is_raw_blob: true,
                gp: None,
                gp_source: None,
            });
        }

        return Ok(LoaderHints {
            arch: Some(arch.to_string()),
            bits: None,
            base: user_base,
            family: user_family.map(|value| value.to_string()),
            cpu: None,
            is_raw_blob: true,
            gp: None,
            gp_source: None,
        });
    }

    if let Some(profile) = detect_cortex_m_ivt(&bytes) {
        let mut family = user_family
            .map(|value| value.to_string())
            .or_else(|| Some(profile.chip_family.clone()));
        let mut base = user_base.or(Some(profile.flash_base));

        if let Ok(report) = inspect_file(&McuInspectRequest {
            file: file.to_path_buf(),
            user_base,
            user_family: user_family.map(|value| value.to_string()),
            bundle_root: None,
            backend_preference: None,
        }) {
            if let Some(primary) = report
                .address_hypotheses
                .as_ref()
                .and_then(|items| items.iter().find(|item| item.is_primary))
            {
                base = Some(primary.base);
            }
            if family.is_none() {
                family = report
                    .fast_profile
                    .as_ref()
                    .map(|fast| fast.chip_family.clone());
            }
        }

        return Ok(LoaderHints {
            arch: Some("arm".to_string()),
            bits: Some(16),
            base,
            family,
            cpu: Some("cortex".to_string()),
            is_raw_blob: true,
            gp: None,
            gp_source: None,
        });
    }

    Ok(LoaderHints {
        arch: None,
        bits: None,
        base: user_base,
        family: user_family.map(|value| value.to_string()),
        cpu: None,
        is_raw_blob: true,
        gp: None,
        gp_source: None,
    })
}

pub fn resolve_loader_hints_with_gp(
    file: &Path,
    user_arch: Option<&str>,
    user_base: Option<u32>,
    user_family: Option<&str>,
    auto_gp: bool,
    explicit_gp: Option<u64>,
) -> Result<LoaderHints, String> {
    let mut hints = resolve_loader_hints(file, user_arch, user_base, user_family)?;
    if let Some(gp) = explicit_gp {
        hints.gp = Some(gp);
        hints.gp_source = Some("explicit".to_string());
    } else if auto_gp
        && !hints.is_raw_blob
        && let Some(info) = mips_gp::resolve_mips_gp_file(file)?
    {
        hints.gp = Some(info.gp);
        hints.gp_source = Some(info.source.as_str().to_string());
    }
    Ok(hints)
}

fn is_elf_binary(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[..4] == b"\x7fELF"
}
