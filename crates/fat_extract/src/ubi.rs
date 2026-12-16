//! Read clean UBI v1 images with two leading layout blocks and dynamic volumes.
//! The volume table reserves capacity. Only mapped, contiguous LEBs carry data.
//! Interrupted updates, duplicate mappings, and static volumes require another reader.

use crate::output::OutputTree;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::PathBuf;

const LAYOUT: u32 = 0x7fff_efff;
const RECORD: usize = 172;

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// All integer reads are inside a size-checked header or table record.
fn field(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(data[at..at + 4].try_into().unwrap())
}
fn valid_crc(data: &[u8]) -> bool {
    let end = data.len() - 4;
    field(data, end) == !crc32fast::hash(&data[..end])
}
fn erased(data: &[u8]) -> bool {
    data.iter().all(|&b| b == 0xff)
}

fn ec_header(block: &[u8]) -> io::Result<&[u8]> {
    let ec = block
        .get(..64)
        .ok_or_else(|| invalid("truncated UBI EC header"))?;
    if &ec[..5] != b"UBI#\x01" || !valid_crc(ec) {
        return Err(invalid("invalid UBI EC header or CRC"));
    }
    Ok(ec)
}

struct Geometry<'a> {
    ec: &'a [u8],
    vid: usize,
    data: usize,
    stride: usize,
}

impl<'a> Geometry<'a> {
    fn detect(bytes: &'a [u8]) -> io::Result<Self> {
        let ec = ec_header(bytes)?;
        let vid = field(ec, 16) as usize;
        let data = field(ec, 20) as usize;
        if vid < 64
            || !vid.is_multiple_of(4)
            || !data.is_multiple_of(8)
            || data.saturating_sub(vid) < 64
            || data >= bytes.len() / 3
        {
            return Err(invalid("invalid UBI header offsets"));
        }
        // EC encodes the offsets within a block but not the physical erase size.
        // Require a second layout copy at exactly one power-of-two stride.
        let mut candidates = (0..usize::BITS).map(|i| 1usize << i).filter(|&stride| {
            if stride > bytes.len() / 3
                || stride.saturating_sub(data) < RECORD
                || !bytes.len().is_multiple_of(stride)
            {
                return false;
            }
            let next = &bytes[stride..2 * stride];
            let header = &next[vid..vid + 64];
            ec_header(next).is_ok_and(|h| h[16..28] == ec[16..28])
                && field(header, 8) == LAYOUT
                && field(header, 12) == 1
                && valid_crc(header)
        });
        let stride = candidates
            .next()
            .ok_or_else(|| invalid("missing UBI layout copy or incomplete blocks"))?;
        if candidates.next().is_some() {
            return Err(invalid("ambiguous UBI erase size"));
        }
        Ok(Self {
            ec,
            vid,
            data,
            stride,
        })
    }

    fn block(&self, block: &'a [u8]) -> io::Result<(&'a [u8], &'a [u8])> {
        let ec = ec_header(block)?;
        let vid = &block[self.vid..self.vid + 64];
        if ec[16..28] != self.ec[16..28]
            || !erased(&block[64..self.vid])
            || !erased(&block[self.vid + 64..self.data])
        {
            return Err(invalid(
                "inconsistent UBI image sequence, offsets or padding",
            ));
        }
        if &vid[..7] != b"UBI!\x01\x01\x00"
            || !valid_crc(vid)
            || field(vid, 20) != 0
            || field(vid, 24) != 0
            || field(vid, 32) != 0
        {
            return Err(invalid("invalid or unsupported UBI dynamic volume header"));
        }
        Ok((vid, &block[self.data..]))
    }
}

// Borrow the source blocks. OutputTree streams them in logical order and
// applies the shared file and aggregate budgets without a second image buffer.
struct Volume<'a> {
    reserved: u32,
    padding: usize,
    blocks: BTreeMap<u32, &'a [u8]>,
}

impl Read for Volume<'_> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let Some(mut first) = self.blocks.first_entry() else {
            return Ok(0);
        };
        let n = first.get_mut().read(dst)?;
        if first.get().is_empty() {
            first.remove();
        }
        Ok(n)
    }
}

pub(crate) fn extract(bytes: &[u8], output: &mut OutputTree) -> io::Result<Vec<PathBuf>> {
    let geometry = Geometry::detect(bytes)?;
    let mut blocks = bytes.chunks_exact(geometry.stride);
    let mut table = &[][..];
    for copy in 0..2 {
        let (vid, data) =
            geometry.block(blocks.next().ok_or_else(|| invalid("missing UBI layout"))?)?;
        if field(vid, 8) != LAYOUT
            || field(vid, 12) != copy
            || vid[7] != 5
            || field(vid, 28) != 0
            || (copy == 1 && table != data)
        {
            return Err(invalid("inconsistent UBI layout copies"));
        }
        table = data;
    }
    let count = (table.len() / RECORD).min(128);
    if !erased(&table[count * RECORD..]) {
        return Err(invalid("invalid UBI table padding"));
    }
    let mut volumes = BTreeMap::new();
    for (id, row) in table[..count * RECORD].chunks_exact(RECORD).enumerate() {
        if !valid_crc(row) {
            return Err(invalid("invalid UBI volume table CRC"));
        }
        let reserved = field(row, 0);
        if reserved == 0 {
            if row[..RECORD - 4].iter().any(|&b| b != 0) {
                return Err(invalid("invalid empty UBI volume record"));
            }
            continue;
        }
        let align = field(row, 4) as usize;
        let pad = field(row, 8) as usize;
        let name_len = u16::from_be_bytes([row[14], row[15]]) as usize;
        if align == 0
            || align > table.len()
            || pad != table.len() % align
            || row[12..14] != [1, 0]
            || !(1..=127).contains(&name_len)
            || row[16 + name_len] != 0
            || row[16..16 + name_len].contains(&0)
            || row[144] & !1 != 0
        {
            return Err(invalid("invalid or unsupported UBI volume record"));
        }
        volumes.insert(
            id as u32,
            Volume {
                reserved,
                padding: pad,
                blocks: BTreeMap::new(),
            },
        );
    }
    for block in blocks {
        let (vid, data) = geometry.block(block)?;
        let volume = volumes
            .get_mut(&field(vid, 8))
            .ok_or_else(|| invalid("undeclared UBI volume"))?;
        let num = field(vid, 12);
        let end = data.len() - volume.padding;
        if num >= volume.reserved
            || vid[7] != 0
            || field(vid, 28) as usize != volume.padding
            || !erased(&data[end..])
            || volume.blocks.insert(num, &data[..end]).is_some()
        {
            return Err(invalid("invalid or duplicate UBI logical block"));
        }
    }
    let mut paths = Vec::new();
    for (id, volume) in volumes {
        if volume.blocks.is_empty() {
            continue;
        }
        if !volume
            .blocks
            .keys()
            .copied()
            .eq(0..volume.blocks.len() as u32)
        {
            return Err(invalid("missing UBI logical block"));
        }
        let path = PathBuf::from(format!("volume-{id}.bin"));
        output.write_reader(&path, volume, 0o644)?;
        paths.push(path);
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::ExtractionLimits;

    const PEB: usize = 32768;
    const VID: usize = 128;
    const DATA: usize = PEB - crate::ubifs::tests::LEB;

    fn put(b: &mut [u8], at: usize, value: u32) {
        b[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }
    fn seal(b: &mut [u8]) {
        let end = b.len() - 4;
        put(b, end, !crc32fast::hash(&b[..end]));
    }

    fn fixture() -> Vec<u8> {
        wrap(&[vec![3; PEB - DATA], vec![2; PEB - DATA]].concat())
    }

    fn wrap(contents: &[u8]) -> Vec<u8> {
        let leb = PEB - DATA;
        assert!(contents.len().is_multiple_of(leb));
        let count = contents.len() / leb;
        let mut image = vec![0xff; (count + 2) * PEB];
        for (i, block) in image.chunks_exact_mut(PEB).enumerate() {
            let ec = &mut block[..64];
            ec.fill(0);
            ec[..5].copy_from_slice(b"UBI#\x01");
            put(ec, 16, VID as u32);
            put(ec, 20, DATA as u32);
            put(ec, 24, 123);
            seal(ec);
            let vid = &mut block[VID..VID + 64];
            vid.fill(0);
            vid[..6].copy_from_slice(b"UBI!\x01\x01");
            if i < 2 {
                vid[7] = 5;
                put(vid, 8, LAYOUT);
                put(vid, 12, i as u32);
                seal(vid);
                for (n, row) in block[DATA..].chunks_exact_mut(RECORD).take(128).enumerate() {
                    row.fill(0);
                    if n < 2 {
                        put(row, 0, (count + 2) as u32);
                        put(row, 4, 1);
                        row[12] = 1;
                        row[15] = 1;
                        row[16] = b'a' + n as u8;
                    }
                    seal(row);
                }
            } else {
                // Deliberately reversed physical order. Volume 1 is reserved, empty.
                let num = count + 1 - i;
                put(vid, 12, num as u32);
                seal(vid);
                block[DATA..].copy_from_slice(&contents[num * leb..(num + 1) * leb]);
            }
        }
        image
    }

    fn recover(image: &[u8], limits: ExtractionLimits) -> io::Result<Vec<u8>> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("out");
        let mut tree = OutputTree::new(&path, limits)?;
        let files = extract(image, &mut tree)?;
        assert_eq!(files, [PathBuf::from("volume-0.bin")]);
        tree.finish()?;
        std::fs::read(path.join(&files[0]))
    }

    #[test]
    fn pipeline_recovers_file_from_logical_ubifs_volume() {
        let tmp = tempfile::tempdir().unwrap();
        let input = tmp.path().join("firmware");
        let raw = crate::ubifs::tests::fixture();
        std::fs::write(&input, wrap(&raw)).unwrap();
        let report =
            crate::pipeline::extract(&input, &tmp.path().join("out"), Default::default()).unwrap();
        assert!(!report.has_unresolved(), "{report:?}");
        let [ubi, fs] = report.artifacts.as_slice() else {
            panic!("expected UBI and UBIFS records: {report:?}")
        };
        assert_eq!(ubi.format, "ubi");
        assert_eq!(fs.format, "ubifs");
        assert_eq!(fs.parent, Some(ubi.id));
        assert_eq!(std::fs::read(&fs.source).unwrap(), raw);
        let file = std::fs::read(fs.output.as_ref().unwrap().join("x")).unwrap();
        assert_eq!(&file[4096..], b"tail");
    }

    #[test]
    fn orders_logical_blocks_and_skips_empty_reservations() {
        let image = fixture();
        let bytes = recover(&image, Default::default()).unwrap();
        assert_eq!(bytes, [vec![3; PEB - DATA], vec![2; PEB - DATA]].concat());
        assert!(recover(
            &image,
            ExtractionLimits {
                max_file_bytes: 4000,
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn rejects_corrupt_headers_mixed_images_and_bad_mappings() {
        let b = fixture();
        assert!(recover(&b[..b.len() - 1], Default::default()).is_err());
        for offset in [
            60,
            PEB + VID + 60,
            2 * PEB + 60,
            3 * PEB + VID + 60,
            PEB + DATA + 16,
        ] {
            let mut broken = b.clone();
            broken[offset] ^= 1;
            assert!(recover(&broken, Default::default()).is_err());
        }
        let mut table = b.clone();
        table[DATA] ^= 1;
        table[PEB + DATA] ^= 1;
        assert!(recover(&table, Default::default()).is_err());
        for (kind, offset, value) in [
            (0, 24, 42),
            (VID, 8, 7),
            (VID, 12, 1),
            (VID, 12, 2),
            (VID, 28, 1),
        ] {
            let mut changed = b.clone();
            let p = 3 * PEB + kind;
            put(&mut changed, p + offset, value);
            seal(&mut changed[p..p + 64]);
            assert!(recover(&changed, Default::default()).is_err());
        }
    }
}
