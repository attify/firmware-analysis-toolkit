//! Decode AMI SP-X FMH flash module headers into a derived MTD partition map.
//!
//! The scan is deliberately static: it reads `$MODULE$` headers from the raw
//! image and reports module locations without selecting an active boot image
//! or modifying the input. Malformed candidates are skipped with bounded
//! diagnostics.

use fat_core::bmc::{FmhPartition, FmhPartitionTable};
use memchr::memmem;

const FMH_SIGNATURE: &[u8; 8] = b"$MODULE$";
const FMH_END_SIGNATURE: u16 = 0x55aa;
const FMH_HEADER_SIZE: usize = 64;

// Packed 64-byte FMH layout (drivers/mtd/fmh/fmh.h).
const OFF_VERSION_MAJOR: usize = 8;
const OFF_VERSION_MINOR: usize = 9;
const OFF_FMH_SIZE: usize = 10;
const OFF_ALLOCATED_SIZE: usize = 12;
const OFF_MODULE_NAME: usize = 24;
const OFF_MODULE_TYPE: usize = 34;
const OFF_MODULE_LOCATION: usize = 36;
const OFF_MODULE_SIZE: usize = 40;
const OFF_END_SIGNATURE: usize = 62;

const MAX_CANDIDATES: usize = 256;

/// Module types SP-X exposes as MTD partitions. `mtdblock0` is reserved for
/// the full flash by the device tree.
const PARTITION_MODULE_TYPES: [u16; 7] = [0x07, 0x10, 0x11, 0x12, 0x60, 0x61, 0x70];

#[derive(Debug, Clone, Default)]
pub struct FmhScan {
    /// Present only when at least one module maps to an MTD partition.
    pub table: Option<FmhPartitionTable>,
    /// Bounded, non-fatal notes about skipped candidates.
    pub diagnostics: Vec<String>,
}

pub fn scan(bytes: &[u8]) -> FmhScan {
    let mut partitions: Vec<FmhPartition> = Vec::new();
    let mut malformed = 0usize;
    let mut out_of_bounds = 0usize;
    let mut scanned = 0usize;
    let mut truncated = false;
    // End of the most recent accepted allocation. `find_iter` yields offsets
    // in ascending order and accepted allocations are disjoint, so a signature
    // before this end is module data inside that allocation, not a header.
    let mut last_alloc_end: u64 = 0;

    for offset in memmem::find_iter(bytes, FMH_SIGNATURE) {
        if (offset as u64) < last_alloc_end {
            continue;
        }
        if scanned == MAX_CANDIDATES {
            truncated = true;
            break;
        }
        scanned += 1;
        let Some(header) = offset
            .checked_add(FMH_HEADER_SIZE)
            .and_then(|end| bytes.get(offset..end))
        else {
            malformed += 1;
            continue;
        };
        if !valid_header(header) {
            malformed += 1;
            continue;
        }
        let allocated = read_u32(header, OFF_ALLOCATED_SIZE) as u64;
        let Some(alloc_end) = (offset as u64).checked_add(allocated) else {
            out_of_bounds += 1;
            continue;
        };
        if allocated < FMH_HEADER_SIZE as u64 || alloc_end > bytes.len() as u64 {
            out_of_bounds += 1;
            continue;
        }
        let module_location = read_u32(header, OFF_MODULE_LOCATION) as u64;
        let module_size = read_u32(header, OFF_MODULE_SIZE) as u64;
        let absolute = header[OFF_VERSION_MAJOR] == 1 && header[OFF_VERSION_MINOR] >= 8;
        let start = if absolute {
            module_location
        } else {
            offset as u64 + module_location
        };
        let Some(end) = start.checked_add(module_size) else {
            out_of_bounds += 1;
            continue;
        };
        if module_size == 0 || end > bytes.len() as u64 || start < offset as u64 || end > alloc_end
        {
            out_of_bounds += 1;
            continue;
        }
        last_alloc_end = alloc_end;
        let module_type = read_u16(header, OFF_MODULE_TYPE);
        if !PARTITION_MODULE_TYPES.contains(&module_type) {
            // A valid module, but not a file-system/cache partition.
            continue;
        }
        partitions.push(FmhPartition {
            name: module_name(&header[OFF_MODULE_NAME..OFF_MODULE_NAME + 8]),
            offset: start,
            size: module_size,
            mtd_block: (partitions.len() + 1) as u32,
            module_type,
        });
    }

    let mut result = FmhScan {
        table: (!partitions.is_empty()).then_some(FmhPartitionTable { partitions }),
        diagnostics: Vec::new(),
    };
    if malformed > 0 {
        result.diagnostics.push(format!(
            "FMH: skipped {malformed} malformed $MODULE$ header(s)"
        ));
    }
    if out_of_bounds > 0 {
        result.diagnostics.push(format!(
            "FMH: skipped {out_of_bounds} module(s) with an out-of-bounds location or size"
        ));
    }
    if truncated {
        result.diagnostics.push(format!(
            "FMH: stopped after {MAX_CANDIDATES} $MODULE$ candidates"
        ));
    }
    result
}

fn valid_header(header: &[u8]) -> bool {
    header.len() == FMH_HEADER_SIZE
        && header[..FMH_SIGNATURE.len()] == *FMH_SIGNATURE
        && header[OFF_VERSION_MAJOR] == 1
        && read_u16(header, OFF_FMH_SIZE) == FMH_HEADER_SIZE as u16
        && read_u16(header, OFF_END_SIGNATURE) == FMH_END_SIGNATURE
        && header.iter().copied().fold(0u8, u8::wrapping_add) == 0
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn module_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end])
        .chars()
        .filter(|ch| !ch.is_control())
        .collect()
}
