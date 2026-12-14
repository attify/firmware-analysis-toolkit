//! Passive userspace metadata. Read only regular files in the selected tree.
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use fat_core::inventory::{Architecture, BinaryRecord};
use walkdir::WalkDir;

#[derive(Default)]
pub(super) struct Inventory {
    pub binaries: Vec<BinaryRecord>,
    pub counts: BTreeMap<&'static str, usize>,
    pub unreadable: usize,
    pub init: Option<PathBuf>,
    pub busybox: bool,
}

impl Inventory {
    pub fn scan(root: &Path) -> Self {
        let mut result = Self {
            init: configured_init(root),
            ..Self::default()
        };
        for entry in WalkDir::new(root)
            .follow_root_links(false)
            .sort_by_file_name()
        {
            let Ok(entry) = entry else {
                result.unreadable += 1;
                continue;
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            result.busybox |=
                matches!(name.as_ref(), "busybox" | "busybox.nosuid" | "busybox.suid");
            let architecture = match elf_header(entry.path()) {
                Ok(Some(arch)) => arch,
                Ok(None) => continue,
                Err(_) => {
                    result.unreadable += 1;
                    continue;
                }
            };
            *result
                .counts
                .entry(super::architecture_label(architecture))
                .or_default() += 1;
            result.binaries.push(BinaryRecord {
                id: format!("bin-{}", result.binaries.len() + 1),
                name: name.into_owned(),
                rel_path: entry.path().display().to_string(),
                architecture,
                nx: None,
                pie: None,
                canary: None,
            });
        }
        result
    }

    pub fn summary(&self) -> String {
        let mut summary = format!("ELF binaries: {}", self.binaries.len());
        if !self.counts.is_empty() {
            let counts = self
                .counts
                .iter()
                .map(|(arch, n)| format!("{arch} {n}"))
                .collect::<Vec<_>>();
            summary.push_str(&format!(" ({})", counts.join(", ")));
        }
        if self.counts.contains_key("unknown") {
            summary.push_str(" · incomplete architecture identification");
        }
        if self.unreadable > 0 {
            summary.push_str(&format!(" · {} unreadable entries", self.unreadable));
        }
        summary
    }
}

// ET_EXEC and ET_DYN, including PIEs and shared libraries. Header identity
// alone says nothing about whether a program can run.
fn elf_header(path: &Path) -> io::Result<Option<Architecture>> {
    let mut header = Vec::with_capacity(64);
    File::open(path)?.take(64).read_to_end(&mut header)?;
    if header.len() < 52 || &header[..4] != b"\x7fELF" || header[6] != 1 {
        return Ok(None);
    }
    let (ehsize, size) = match header[4] {
        1 => (40, 52),
        2 if header.len() == 64 => (52, 64),
        _ => return Ok(None),
    };
    let little = match header[5] {
        1 => true,
        2 => false,
        _ => return Ok(None),
    };
    let read = |i: usize| {
        let pair = [header[i], header[i + 1]];
        if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    };
    let version = if little {
        1u32.to_le_bytes()
    } else {
        1u32.to_be_bytes()
    };
    if !matches!(read(16), 2 | 3)
        || read(18) == 0
        || header[20..24] != version
        || read(ehsize) != size
    {
        return Ok(None);
    }
    Ok(Some(match (read(18), header[4], header[5]) {
        (3, 1, 1) => Architecture::X86,
        (8, 1, 1) => Architecture::Mipsel,
        (8, 1, 2) => Architecture::Mips,
        (40, 1, 1) => Architecture::Armel,
        (40, 1, 2) => Architecture::Arm,
        (62, 2, 1) => Architecture::X86_64,
        (183, 2, 1) => Architecture::Arm64,
        (243, 2, 1) => Architecture::Riscv64,
        _ => Architecture::Unknown,
    }))
}

// Resolve links component by component. Absolute guest paths restart at the
// recovered root, including links in /sbin or /lib. Never follow a host link.
fn configured_init(root: &Path) -> Option<PathBuf> {
    if !fs::symlink_metadata(root).ok()?.is_dir() {
        return None;
    }
    let mut pending = PathBuf::from("sbin/init");
    let mut resolved = PathBuf::new();
    for _ in 0..40 {
        let mut components = pending.components();
        loop {
            match components.next() {
                Some(Component::RootDir) => resolved.clear(),
                Some(Component::CurDir) => (),
                Some(Component::ParentDir) => {
                    if !resolved.pop() {
                        return None;
                    }
                }
                Some(Component::Normal(part)) => {
                    resolved.push(part);
                    let path = root.join(&resolved);
                    let metadata = fs::symlink_metadata(&path).ok()?;
                    if metadata.is_symlink() {
                        resolved.pop();
                        pending = fs::read_link(path).ok()?.join(components.as_path());
                        break;
                    }
                    if metadata.is_file() && components.as_path().as_os_str().is_empty() {
                        return Some(Path::new("/").join(resolved));
                    }
                    if !metadata.is_dir() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn elf(class: u8, machine: u16, little: bool) -> Vec<u8> {
        let mut data = vec![0u8; if class == 1 { 52 } else { 64 }];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = class;
        data[5] = if little { 1 } else { 2 };
        data[6] = 1;
        let word = |value: u16| {
            if little {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            }
        };
        data[16..18].copy_from_slice(&word(2));
        data[18..20].copy_from_slice(&word(machine));
        data[if little { 20 } else { 23 }] = 1;
        let size = data.len() as u16;
        let offset = if class == 1 { 40 } else { 52 };
        data[offset..offset + 2].copy_from_slice(&word(size));
        data
    }

    #[test]
    fn measurements_include_both_byte_orders_and_skip_invalid_files() {
        let temp = tempdir().unwrap();
        let root = temp.path();
        for (name, arch, little) in [("one", 8, false), ("two", 8, true), ("three", 40, true)] {
            fs::write(root.join(name), elf(1, arch, little)).unwrap();
        }
        fs::write(root.join("four"), elf(2, 183, true)).unwrap();
        fs::write(root.join("five"), elf(2, 243, true)).unwrap();
        fs::write(root.join("truncated"), &elf(2, 183, true)[..60]).unwrap();
        fs::write(root.join("busybox"), b"plain text").unwrap();
        let mut object = elf(1, 40, true);
        object[16] = 1;
        fs::write(root.join("object"), object).unwrap();
        let inventory = Inventory::scan(root);
        assert_eq!(inventory.binaries.len(), 5);
        for label in ["mipsel", "mips", "armel", "arm64", "riscv64"] {
            assert_eq!(inventory.counts[label], 1);
        }
    }

    #[cfg(unix)]
    #[test]
    fn follows_init_inside_guest_only_and_never_counts_file_links() {
        use std::os::unix::fs::symlink;
        let temp = tempdir().unwrap();
        let root = temp.path().join("guest");
        fs::create_dir_all(root.join("usr/sbin")).unwrap();
        fs::create_dir_all(root.join("lib/systemd")).unwrap();
        symlink("usr/sbin", root.join("sbin")).unwrap();
        let init = root.join("usr/sbin/init");
        let target = "/lib/systemd/systemd";
        symlink(target, &init).unwrap();
        fs::write(root.join("lib/systemd/systemd"), elf(1, 40, true)).unwrap();
        fs::write(root.join("busybox.nosuid"), elf(1, 40, true)).unwrap();
        symlink("busybox.nosuid", root.join("busybox")).unwrap();
        let inventory = Inventory::scan(&root);
        assert_eq!(inventory.binaries.len(), 2);
        assert!(inventory.busybox);
        assert_eq!(inventory.init.as_deref(), Some(Path::new(target)));
        fs::write(temp.path().join("outside"), elf(2, 183, true)).unwrap();
        for link in ["../../../outside", "init", "/missing"] {
            fs::remove_file(&init).unwrap();
            symlink(link, &init).unwrap();
            assert!(configured_init(&root).is_none());
        }
    }
}
