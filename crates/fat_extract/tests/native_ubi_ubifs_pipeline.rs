use std::io::{Cursor, Write};

use fat_extract::hikvision::MAGIC;
use fat_extract::pipeline::{extract, ArtifactStatus, PipelineOptions, PipelineReport};

#[path = "../../../tests/support/firmware_formats.rs"]
mod firmware_formats;

fn hikvision_pack() -> Vec<u8> {
    const START: usize = 0x1_0000;
    let data = [b'x'; 4096];
    let total = START + data.len();
    let mut bytes = vec![0u8; total];
    bytes[..4].copy_from_slice(MAGIC);
    bytes[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
    let row = 20usize;
    bytes[row..row + 4].copy_from_slice(&1u32.to_le_bytes());
    bytes[row + 4..row + 6].copy_from_slice(b"./");
    bytes[row + 129..row + 134].copy_from_slice(b"a.bin");
    bytes[row + 268..row + 272].copy_from_slice(&(START as u32).to_le_bytes());
    bytes[row + 272..row + 276].copy_from_slice(&(data.len() as u32).to_le_bytes());
    bytes[START..].copy_from_slice(&data);
    assert!(fat_extract::hikvision::members(&bytes).is_ok());
    bytes
}

fn lzma_framed(pack: &[u8]) -> Vec<u8> {
    let mut stream = Vec::new();
    let options = lzma_rs::compress::Options {
        unpacked_size: lzma_rs::compress::UnpackedSize::WriteToHeader(Some(pack.len() as u64)),
    };
    lzma_rs::lzma_compress_with_options(&mut Cursor::new(pack), &mut stream, &options).unwrap();
    stream
}

fn gzip_member(name: &str, payload: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::GzBuilder::new()
        .filename(name)
        .write(Vec::new(), flate2::Compression::default());
    encoder.write_all(payload).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn whole_ubi_image_routes_to_the_native_reader_without_region_scanning() {
    let temp = tempfile::tempdir().unwrap();
    let image = firmware_formats::ubi_ubifs_fixture().image;
    let input = temp.path().join("input");
    std::fs::write(&input, &image).unwrap();
    let report = extract(
        &input,
        &temp.path().join("output"),
        PipelineOptions::default(),
    )
    .unwrap();
    let formats: Vec<_> = report.artifacts.iter().map(|a| a.format.as_str()).collect();
    assert_eq!(formats, ["ubi"]);
    assert_eq!(report.artifacts[0].decoder, "native-ubi");
    assert_eq!(report.artifacts[0].offset, 0);
}

#[test]
fn whole_ubifs_image_routes_to_the_native_reader() {
    let temp = tempfile::tempdir().unwrap();
    let mut image = vec![0u8; 128];
    image[..4].copy_from_slice(&[0x31, 0x18, 0x10, 0x06]);
    let input = temp.path().join("input");
    std::fs::write(&input, &image).unwrap();
    let report = extract(
        &input,
        &temp.path().join("output"),
        PipelineOptions::default(),
    )
    .unwrap();
    let formats: Vec<_> = report.artifacts.iter().map(|a| a.format.as_str()).collect();
    assert_eq!(formats, ["ubifs"]);
    assert_eq!(report.artifacts[0].decoder, "native-ubifs");
    assert_eq!(report.artifacts[0].offset, 0);
}

fn run(image: &[u8], options: PipelineOptions) -> PipelineReport {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("input");
    std::fs::write(&input, image).unwrap();
    extract(&input, &temp.path().join("output"), options).unwrap()
}

#[test]
fn dav_packs_are_additive_to_independent_region_outcomes() {
    let stream = lzma_framed(&hikvision_pack());
    let mut image = gzip_member("first.txt", b"first payload");
    // Two overlapping dictionary/size coincidences formerly stopped the scan.
    image.extend([0, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]);
    let offset = image.len();
    image.extend(&stream);
    image.extend(&stream);
    image.extend(gzip_member("last.txt", b"after the packs"));
    image.extend([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0]); // truncated gzip
    let report = run(&image, PipelineOptions::default());
    let rows = &report.artifacts;
    let formats: Vec<_> = rows.iter().map(|a| a.format.as_str()).collect();
    assert_eq!(
        formats,
        [
            "gzip",
            "dav",
            "dav",
            "gzip",
            "gzip",
            "hikvision-pack",
            "hikvision-pack"
        ]
    );
    for i in 0..2 {
        let dav = &rows[1 + i];
        assert_eq!(dav.status, ArtifactStatus::Recovered);
        assert_eq!(dav.offset, (offset + i * stream.len()) as u64);
        assert_eq!(dav.size, stream.len() as u64);
        assert_eq!(rows[5 + i].parent, Some(dav.id));
        assert_eq!(rows[5 + i].status, ArtifactStatus::Recovered);
    }
    assert_eq!(rows[0].status, ArtifactStatus::Recovered);
    assert_eq!(rows[3].status, ArtifactStatus::Recovered);
    assert_eq!(rows[4].status, ArtifactStatus::Failed);
    assert!(report.has_unresolved());
}

#[test]
fn dav_reports_incomplete_and_over_budget_packs_separately() {
    let pack = hikvision_pack();
    let stream = lzma_framed(&pack);
    let mut image = vec![0xaa; 16];
    image.extend(&stream);
    image.extend(&stream[..stream.len() - 1]);
    let report = run(&image, PipelineOptions::default());
    assert_eq!(report.artifacts[0].status, ArtifactStatus::Recovered);
    assert_eq!(report.artifacts[1].format, "dav");
    assert_eq!(report.artifacts[1].status, ArtifactStatus::Failed);
    assert!(report.artifacts[1].output.is_none());
    assert!(report.has_unresolved());
    let mut limits = PipelineOptions::default();
    limits.limits.max_file_bytes = pack.len() as u64 - 1;
    let report = run(&image, limits);
    assert_eq!(report.artifacts[0].status, ArtifactStatus::Limited);
    assert!(report.artifacts[0].output.is_none());
}

#[test]
fn dav_ignores_standalone_lzma_unknown_sizes_and_unrelated_data() {
    let mut stream = lzma_framed(&hikvision_pack());
    assert!(run(&stream, PipelineOptions::default())
        .artifacts
        .is_empty());
    stream[5..13].fill(0xff);
    let mut image = vec![0xaa; 32];
    image.extend(stream);
    image.extend(lzma_framed(&vec![0; 70000]));
    assert!(run(&image, PipelineOptions::default()).artifacts.is_empty());
}

#[test]
fn oversized_dav_preamble_is_limited_before_full_decompression() {
    let declared = 128 * 1024 * 1024 + 1u32;
    let mut prefix = [0u8; 12];
    prefix[..4].copy_from_slice(MAGIC);
    prefix[4..8].copy_from_slice(&declared.to_le_bytes());
    prefix[8..].copy_from_slice(&1u32.to_le_bytes());
    let mut stream = lzma_framed(&prefix);
    stream[5..13].copy_from_slice(&u64::from(declared).to_le_bytes());
    let mut image = vec![0xaa; 16];
    image.extend(stream);
    let report = run(&image, PipelineOptions::default());
    let [record] = report.artifacts.as_slice() else {
        panic!("missing oversized pack {report:?}");
    };
    assert_eq!(record.format, "dav");
    assert_eq!(record.offset, 16);
    assert_eq!(record.status, ArtifactStatus::Limited);
    assert!(record.output.is_none());
    assert!(report.has_unresolved());
}
