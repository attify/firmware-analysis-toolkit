use super::*;
use crate::output::ExtractionLimits;
use std::fs;

pub(crate) const LEB: usize = 32768 - 2048;
const IDX: usize = 8 * LEB;
const ROOT: usize = 9 * LEB;
const ENTRY: usize = ROOT + 160;
const FILE: usize = ENTRY + 64;
const DATA: usize = FILE + 160;

fn put(bytes: &mut [u8], offset: usize, x: u32) {
    bytes[offset..offset + 4].copy_from_slice(&x.to_le_bytes());
}

fn seal(bytes: &mut [u8], offset: usize) {
    let len = u32le(bytes, offset + 16) as usize;
    let crc = !crc32fast::hash(&bytes[offset + 8..offset + len]);
    put(bytes, offset + 4, crc);
}

fn add(bytes: &mut [u8], offset: usize, kind: u8, len: usize, fields: &[(usize, u32)]) {
    bytes[offset..offset + len].fill(0);
    put(bytes, offset, 0x06101831);
    bytes[offset + 20] = kind;
    put(bytes, offset + 16, len as u32);
    for &(p, value) in fields {
        put(bytes, offset + p, value);
    }
    seal(bytes, offset);
}

pub(crate) fn fixture() -> Vec<u8> {
    let mut b = vec![0xff; LEB * 17];
    add(
        &mut b,
        0,
        6,
        4096,
        &[
            (32, 512),
            (36, LEB as u32),
            (40, 17),
            (44, 17),
            (56, 2),
            (60, 2),
            (64, 1),
            (72, 8),
            (80, 4),
        ],
    );
    for off in [LEB, 2 * LEB] {
        add(
            &mut b,
            off,
            7,
            512,
            &[(40, 2), (44, 3), (48, 8), (56, 108), (164, 17)],
        );
    }
    add(&mut b, 3 * LEB, 10, 32, &[]);
    add(&mut b, ROOT, 0, 160, &[(24, 1), (92, 2), (104, 0o40755)]);
    add(
        &mut b,
        ENTRY,
        2,
        58,
        &[(24, 1), (28, 2 << 29 | 42), (40, 65), (48, 1 << 16)],
    );
    b[ENTRY + 56] = b'x';
    seal(&mut b, ENTRY);
    add(
        &mut b,
        FILE,
        0,
        160,
        &[(24, 65), (48, 4100), (92, 1), (104, 0o100644)],
    );
    add(
        &mut b,
        DATA,
        1,
        52,
        &[
            (24, 65),
            (28, 1 << 29 | 1),
            (40, 4),
            (48, u32::from_le_bytes(*b"tail")),
        ],
    );
    add(&mut b, IDX, 9, 108, &[(24, 4)]);
    for (i, offset) in [ROOT, ENTRY, FILE, DATA].into_iter().enumerate() {
        let p = IDX + 28 + 20 * i;
        put(&mut b, p, 9);
        put(&mut b, p + 4, (offset - ROOT) as u32);
        b.copy_within(offset + 16..offset + 20, p + 8);
        b.copy_within(offset + 24..offset + 32, p + 12);
    }
    seal(&mut b, IDX);
    b
}

fn recover(image: &[u8], limits: ExtractionLimits) -> io::Result<Vec<u8>> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("out");
    let mut output = OutputTree::new(&path, limits)?;
    let rec = extract(image, &mut output, &tmp.path().join("files"))?;
    assert_eq!(rec.size, 17 * LEB);
    assert_eq!(rec.children.len(), 1);
    assert_eq!(rec.children[0].0, Path::new("x"));
    output.finish()?;
    let bytes = fs::read(path.join("x"))?;
    assert_eq!(fs::read(&rec.children[0].1)?, bytes);
    Ok(bytes)
}

#[test]
fn committed_sparse_file_and_snapshot() {
    let mut image = fixture();
    // A valid but unreferenced page must have no effect on the result.
    image.copy_within(DATA..DATA + 52, DATA + 56);
    image[DATA + 56 + 48] = b'X';
    seal(&mut image, DATA + 56);
    let file = recover(&image, Default::default()).unwrap();
    assert_eq!(&file[..4096], &[0; 4096]);
    assert_eq!(&file[4096..], b"tail");
    assert!(recover(
        &image,
        ExtractionLimits {
            max_output_bytes: 4099,
            ..Default::default()
        }
    )
    .is_err());
}

#[test]
fn rejects_truncation_bad_crc_and_replay() {
    let b = fixture();
    for n in [0, 4095, 2 * LEB, b.len() - 1] {
        assert!(recover(&b[..n], Default::default()).is_err());
    }
    for p in [4, LEB + 4, 2 * LEB + 4, 3 * LEB + 512, IDX + 4, DATA + 48] {
        let mut broken = b.clone();
        broken[p] ^= 1;
        assert!(recover(&broken, Default::default()).is_err());
    }
    let mut dirty = b;
    for p in [LEB, 2 * LEB] {
        put(&mut dirty, p + 40, 3);
        seal(&mut dirty, p);
    }
    assert!(recover(&dirty, Default::default()).is_err());
}

#[test]
fn rejects_invalid_index_linkage_and_page_geometry() {
    for (base, offset, value) in [
        (IDX, 28, 1),
        (IDX, 32, u32::MAX),
        (IDX, 36, 0),
        (IDX, 40, 2),
        (ENTRY, 40, 66),
        (DATA, 40, 5),
        (DATA, 44, 3),
    ] {
        let mut b = fixture();
        put(&mut b, base + offset, value);
        seal(&mut b, base);
        assert!(recover(&b, Default::default()).is_err());
    }
    let mut b = fixture();
    b[ENTRY + 56] = b'/';
    seal(&mut b, ENTRY);
    assert!(recover(&b, Default::default()).is_err());
}

#[test]
fn lzo_literal_and_overlapping_copy_respect_page_boundaries() {
    let mut dst = [0; 4];
    let stream = [18, b'x', 64, 0, 17, 0, 0];
    lzo::decode(&stream, &mut dst).unwrap();
    assert_eq!(&dst, b"xxxx");
    assert!(lzo::decode(&stream, &mut [0; 3]).is_err());
    assert!(lzo::decode(&stream, &mut [0; 5]).is_err());
    assert!(lzo::decode(&stream[2..], &mut dst).is_err());
    assert!(lzo::decode(&stream[..6], &mut dst).is_err());
    assert!(lzo::decode(&[17, 0, 0, 1], &mut []).is_err());
}

#[test]
fn pipeline_only_scans_after_a_validated_ubifs_extent() {
    use crate::pipeline::{self, ArtifactStatus};
    use std::io::Write;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"independent region").unwrap();
    let gzip = encoder.finish().unwrap();
    let mut image = fixture();
    // The same signature in an unreferenced block is not an independent stream.
    image[14 * LEB..14 * LEB + gzip.len()].copy_from_slice(&gzip);
    let end = image.len();
    image.extend(&gzip);
    image.extend([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0]);

    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("image");
    fs::write(&input, &image).unwrap();
    let report = pipeline::extract(&input, &tmp.path().join("out"), Default::default()).unwrap();
    let [fs_record, valid, cut] = report.artifacts.as_slice() else {
        panic!("unexpected regions {report:?}");
    };
    assert_eq!(fs_record.size, end as u64);
    assert_eq!(fs_record.status, ArtifactStatus::Recovered);
    assert_eq!(valid.format, "gzip");
    assert_eq!(valid.offset, end as u64);
    assert_eq!(valid.status, ArtifactStatus::Recovered);
    assert_eq!(cut.format, "gzip");
    assert_eq!(cut.offset, (end + gzip.len()) as u64);
    assert_eq!(cut.status, ArtifactStatus::Failed);
    assert!(report.has_unresolved());

    image[LEB + 4] ^= 1; // A bad master CRC invalidates the boundary.
    fs::write(&input, image).unwrap();
    let report = pipeline::extract(&input, &tmp.path().join("bad"), Default::default()).unwrap();
    assert_eq!(report.artifacts.len(), 1);
    assert_eq!(report.artifacts[0].status, ArtifactStatus::Failed);
}
