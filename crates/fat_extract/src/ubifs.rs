//! Read clean, freshly built UBIFS v4 images with simple keys and raw or
//! LZO1X pages. Follow only the committed index shared by both masters.
//! Reject journal replay, extended attributes and unsupported features.
//! File snapshots are private to the pipeline. Only OutputTree publishes paths.
mod lzo;

use crate::output::OutputTree;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub(crate) struct Recovery {
    pub size: usize,
    pub children: Vec<(PathBuf, PathBuf)>,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// Callers check the entire fixed portion of each record before reading fields.
fn u16le(data: &[u8], p: usize) -> usize {
    u16::from_le_bytes(data[p..p + 2].try_into().unwrap()) as usize
}
fn u32le(data: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(data[p..p + 4].try_into().unwrap())
}
fn u64le(data: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(data[p..p + 8].try_into().unwrap())
}

fn node(data: &[u8], len: usize, kind: u8) -> io::Result<&[u8]> {
    let n = data
        .get(..len)
        .ok_or_else(|| invalid("truncated UBIFS node"))?;
    if len < 24
        || u32le(n, 0) != 0x06101831
        || n[20] != kind
        || u32le(n, 16) as usize != len
        || u32le(n, 4) != !crc32fast::hash(&n[8..])
    {
        return Err(invalid("invalid UBIFS node header or CRC"));
    }
    Ok(n)
}

// mkfs writes a single master and commit node, padded to the minimum I/O unit.
// Any later records would require log replay or selecting a newer master.
fn clean_tail(data: &[u8], used: usize, unit: usize) -> io::Result<()> {
    let end = used.next_multiple_of(unit);
    let pad = &data[used..end];
    if !pad.iter().all(|&b| b == 0xff) {
        let header = node(pad, 28, 5)?;
        if u32le(header, 24) as usize != pad.len() - 28 || !pad[28..].iter().all(|&b| b == 0) {
            return Err(invalid("unexpected UBIFS metadata padding"));
        }
    }
    if !data[end..].iter().all(|&b| b == 0xff) {
        return Err(invalid("UBIFS image needs log replay"));
    }
    Ok(())
}

struct Image<'a> {
    bytes: &'a [u8],
    leb: usize,
    first_main: usize,
    fanout: usize,
}

impl<'a> Image<'a> {
    fn open(bytes: &'a [u8]) -> io::Result<(Self, &'a [u8])> {
        let sb = node(bytes, 4096, 6)?;
        let unit = u32le(sb, 32) as usize;
        let leb = u32le(sb, 36) as usize;
        let count = u32le(sb, 40) as usize;
        let log = u32le(sb, 56) as usize;
        let fanout = u32le(sb, 72) as usize;
        let first_main = 3u64 + log as u64 + u32le(sb, 60) as u64 + u32le(sb, 64) as u64;
        if sb[26..28] != [0, 0]
            || u32le(sb, 28) != 0
            || u32le(sb, 80) != 4
            || !unit.is_power_of_two()
            || leb < 15360
            || !leb.is_multiple_of(unit)
            || count > u32le(sb, 44) as usize
            || u32le(sb, 60) < 2
            || u32le(sb, 64) == 0
            || log < 2
            || first_main >= count as u64
            || !(3..=8192).contains(&fanout)
        {
            return Err(invalid("unsupported UBIFS format or geometry"));
        }
        let bytes = leb
            .checked_mul(count)
            .and_then(|size| bytes.get(..size))
            .ok_or_else(|| invalid("truncated UBIFS image"))?;
        let master = node(&bytes[leb..], 512, 7)?;
        let copy = node(&bytes[2 * leb..], 512, 7)?;
        let commit = node(&bytes[3 * leb..], 32, 10)?;
        clean_tail(&bytes[leb..2 * leb], 512, unit)?;
        clean_tail(&bytes[2 * leb..3 * leb], 512, unit)?;
        clean_tail(&bytes[3 * leb..(3 + log) * leb], 32, unit)?;
        if master[24..] != copy[24..]
            || u32le(master, 40) != 2
            || u32le(master, 44) != 3
            || u32le(master, 164) as usize != count
            || u64le(master, 32) != u64le(commit, 24)
        {
            return Err(invalid(
                "UBIFS image needs replay or has inconsistent master nodes",
            ));
        }
        Ok((
            Self {
                bytes,
                leb,
                first_main: first_main as usize,
                fanout,
            },
            &master[48..60],
        ))
    }

    fn branch(
        &self,
        reference: &[u8],
        kind: u8,
        seen: &mut BTreeMap<usize, usize>,
    ) -> io::Result<&'a [u8]> {
        let lnum = u32le(reference, 0) as usize;
        let offset = u32le(reference, 4) as usize;
        let len = u32le(reference, 8) as usize;
        if lnum < self.first_main
            || lnum >= self.bytes.len() / self.leb
            || len < 24
            || !offset.is_multiple_of(8)
            || len > self.leb.saturating_sub(offset)
            || len
                > if kind == 9 {
                    28 + 20 * self.fanout
                } else {
                    4144
                }
        {
            return Err(invalid("invalid UBIFS branch position or size"));
        }
        let pos = lnum * self.leb + offset;
        if seen
            .range(..pos + len)
            .next_back()
            .is_some_and(|(_, &end)| end > pos)
        {
            return Err(invalid("repeated or overlapping UBIFS branch"));
        }
        seen.insert(pos, pos + len);
        node(&self.bytes[pos..], len, kind)
    }

    // The first key in each child index must agree with its parent branch.
    // In-order simple keys place an inode before its data and directory entries.
    // Only directory entries can share a key, because names are hashed.
    fn walk(
        &self,
        reference: &[u8],
        expected: Option<usize>,
        index: &mut Index<'a>,
    ) -> io::Result<()> {
        let n = self.branch(reference, 9, &mut index.seen)?;
        if n.len() < 48 {
            return Err(invalid("short UBIFS index"));
        }
        let count = u16le(n, 24);
        let level = u16le(n, 26);
        if count > self.fanout
            || n.len() != 28 + 20 * count
            || level > 24
            || expected.is_some_and(|l| level != l || reference[12..20] != n[40..48])
        {
            return Err(invalid("invalid UBIFS index level, count or key"));
        }
        for branch in n[28..].chunks_exact(20) {
            if level > 0 {
                self.walk(branch, Some(level - 1), index)?;
            } else {
                let key = (u32le(branch, 12), u32le(branch, 16));
                let kind = (key.1 >> 29) as u8;
                if kind > 2 || key < index.last || (key == index.last && kind != 2) {
                    return Err(invalid("unsupported or unordered UBIFS key"));
                }
                index.last = key;
                let leaf = self.branch(branch, kind, &mut index.seen)?;
                if leaf.get(24..32) != Some(&branch[12..20]) {
                    return Err(invalid("UBIFS leaf key mismatch"));
                }
                index.add(key.0, kind, leaf)?;
            }
        }
        Ok(())
    }
}

struct Inode<'a> {
    raw: &'a [u8],
    pages: Vec<&'a [u8]>,
    entries: BTreeMap<&'a str, (u32, u8)>,
}

struct Index<'a> {
    inodes: BTreeMap<u32, Inode<'a>>,
    last: (u32, u32),
    seen: BTreeMap<usize, usize>,
    remaining: u64,
    pages_left: u64,
}

fn text(data: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(data)
        .ok()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or_else(|| invalid("invalid UBIFS name or link"))
}

impl<'a> Index<'a> {
    fn add(&mut self, id: u32, kind: u8, n: &'a [u8]) -> io::Result<()> {
        if kind == 1 {
            self.pages_left = self
                .pages_left
                .checked_sub(1)
                .ok_or_else(|| invalid("UBIFS page budget exceeded"))?;
        } else {
            self.remaining = self
                .remaining
                .checked_sub(1)
                .ok_or_else(|| invalid("UBIFS entry budget exceeded"))?;
        }
        match kind {
            0 => {
                if n.len() < 160
                    || id == 0
                    || u32le(n, 28) != 0
                    || u32le(n, 92) == 0
                    || u32le(n, 108) & !1 != 0
                    || u32le(n, 112) as usize != n.len() - 160
                    || u32le(n, 116) != 0
                {
                    return Err(invalid("invalid or unsupported UBIFS inode"));
                }
                self.inodes.insert(
                    id,
                    Inode {
                        raw: n,
                        pages: Vec::new(),
                        entries: BTreeMap::new(),
                    },
                );
            }
            1 => {
                let inode = self
                    .inodes
                    .get_mut(&id)
                    .ok_or_else(|| invalid("missing UBIFS data inode"))?;
                if n.len() < 49
                    || u32le(inode.raw, 104) >> 12 != 8
                    || !(1..=4096).contains(&u32le(n, 40))
                    || page_offset(n) + u64::from(u32le(n, 40)) > u64le(inode.raw, 48)
                {
                    return Err(invalid("invalid UBIFS data block"));
                }
                inode.pages.push(n);
            }
            _ => {
                let dir = self
                    .inodes
                    .get_mut(&id)
                    .ok_or_else(|| invalid("missing UBIFS parent"))?;
                if n.len() < 58
                    || u32le(dir.raw, 104) >> 12 != 4
                    || u16le(n, 50) > 255
                    || n.len() != 57 + u16le(n, 50)
                    || n.last() != Some(&0)
                {
                    return Err(invalid("invalid UBIFS directory entry"));
                }
                let name = text(&n[56..n.len() - 1])?;
                let child = u32::try_from(u64le(n, 40))
                    .map_err(|_| invalid("invalid UBIFS inode number"))?;
                if matches!(name, "." | "..")
                    || name.contains(['/', '\\'])
                    || dir.entries.insert(name, (child, n[49])).is_some()
                {
                    return Err(invalid("unsafe or duplicate UBIFS entry"));
                }
            }
        }
        Ok(())
    }
}

fn page_offset(n: &[u8]) -> u64 {
    u64::from(u32le(n, 28) & 0x1fff_ffff) * 4096
}

fn snapshot_file(inode: &Inode<'_>, output: &OutputTree, snapshot: &Path) -> io::Result<File> {
    let length = u64le(inode.raw, 48);
    let limits = output.limits();
    if inode.raw.len() != 160
        || length > limits.max_file_bytes
        || length > limits.max_output_bytes.saturating_sub(output.stats().bytes)
    {
        return Err(invalid("UBIFS file exceeds limits or uses inline data"));
    }
    // Sparse gaps read as zeroes. Bound memory to one decompressed page.
    let mut file = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(snapshot)?;
    file.set_len(length)?;
    let mut buf = [0u8; 4096];
    for &page in &inode.pages {
        file.seek(SeekFrom::Start(page_offset(page)))?;
        let dst = &mut buf[..u32le(page, 40) as usize];
        match u16le(page, 44) {
            0 if dst.len() == page.len() - 48 => dst.copy_from_slice(&page[48..]),
            1 => lzo::decode(&page[48..], dst)?,
            _ => {
                return Err(invalid(
                    "unsupported UBIFS compression or invalid page size",
                ))
            }
        }
        file.write_all(dst)?;
    }
    file.rewind()?;
    Ok(file)
}

pub(crate) fn extract(
    bytes: &[u8],
    output: &mut OutputTree,
    snapshots: &Path,
) -> io::Result<Recovery> {
    let (image, root) = Image::open(bytes)?;
    let max = output.limits().max_entries;
    let mut index = Index {
        inodes: BTreeMap::new(),
        seen: BTreeMap::new(),
        last: (0, 0),
        // Each entry may require an inode, a directory entry, and a partial page.
        remaining: max.saturating_mul(2),
        pages_left: max.saturating_add(output.limits().max_output_bytes / 4096),
    };
    image.walk(root, None, &mut index)?;
    std::fs::create_dir_all(snapshots)?;
    let mut children = Vec::new();
    let mut pending = vec![(1, 1, PathBuf::new())];
    let mut visited = BTreeSet::new();
    while let Some((id, kind, path)) = pending.pop() {
        let inode = index
            .inodes
            .get(&id)
            .ok_or_else(|| invalid("missing UBIFS inode"))?;
        let mode = u32le(inode.raw, 104);
        let new = visited.insert(id);
        match (kind, mode >> 12) {
            (1, 4) if new && inode.raw.len() == 160 => {
                output.create_dir(&path, mode)?;
                for (name, &(child, kind)) in &inode.entries {
                    pending.push((child, kind, path.join(name)));
                }
            }
            (0, 8) => {
                let snapshot = snapshots.join(children.len().to_string());
                let file = snapshot_file(inode, output, &snapshot)?;
                output.write_reader(&path, file, mode)?;
                children.push((path, snapshot));
            }
            (2, 10) if u64le(inode.raw, 48) == (inode.raw.len() - 160) as u64 => {
                output.write_symlink(&path, Path::new(text(&inode.raw[160..])?))?;
            }
            (3, 6) | (4, 2) | (5, 1) | (6, 12) => output.skip_special()?,
            _ => return Err(invalid("UBIFS directory cycle or inconsistent inode type")),
        }
    }
    if visited.len() != index.inodes.len() {
        return Err(invalid("unreachable UBIFS inode"));
    }
    Ok(Recovery {
        size: image.bytes.len(),
        children,
    })
}

#[cfg(test)]
pub(crate) mod tests;
