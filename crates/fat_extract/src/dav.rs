//! Embedded Hikvision packs seen in DAV images. A match describes one LZMA
//! stream, never the surrounding image or any other regions it contains.
use crate::{hikvision, output::OutputTree};
use std::io;
use std::path::PathBuf;
use xz2::stream::{Action, Status, Stream};

// Restrict LZMA-alone to lc=3/lp=0/pb=2 and power-of-two dictionaries of
// 64 KiB to 64 MiB. This lets the shared region scanner reject other prefixes.
pub(crate) const PREFIX: &[u8] = b"\x5d\x00\x00";
const MAX_DICT: u64 = 64 * 1024 * 1024;
const MAX_BYTES: usize = 128 * 1024 * 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn decoder() -> io::Result<Stream> {
    // The liblzma allocation limit includes decoder state as well as the dictionary.
    Stream::new_lzma_decoder(MAX_DICT + 1024 * 1024).map_err(io::Error::other)
}

fn header(input: &[u8]) -> Option<usize> {
    let h = input.get(..14)?;
    let dict = u32::from_le_bytes(h[1..5].try_into().ok()?) as u64;
    let size = u64::from_le_bytes(h[5..13].try_into().ok()?);
    if !h.starts_with(PREFIX)
        || !(65536..=MAX_DICT).contains(&dict)
        || !dict.is_power_of_two()
        || h[13] != 0
        || !(0x1_0001..=u64::from(u32::MAX)).contains(&size)
    {
        return None;
    }
    Some(size as usize)
}

// Bound speculative decoders per input. Header coincidences do not consume
// pipeline artifact slots. A truncated stream with a valid preamble still does.
#[derive(Default)]
pub(crate) struct Probes {
    headers: usize,
    packs: usize,
    pub(crate) truncated: bool,
}

impl Probes {
    pub(crate) fn plausible(&mut self, input: &[u8]) -> bool {
        let Some(size) = header(input) else {
            return false;
        };
        if self.headers >= 256 || self.packs >= 8 {
            self.truncated = true;
            return false;
        }
        self.headers += 1;
        let Ok(mut stream) = decoder() else {
            return false;
        };
        let mut start = [0; 12];
        if stream
            .process(&input[..input.len().min(128)], &mut start, Action::Run)
            .is_err()
            || stream.total_out() != 12
            || !start.starts_with(hikvision::MAGIC)
            || start[4..8] != (size as u32).to_le_bytes()
            || u32::from_le_bytes(start[8..12].try_into().unwrap()) == 0
        {
            return false;
        }
        self.packs += 1;
        true
    }
}

pub(crate) fn extract(input: &[u8], output: &mut OutputTree) -> io::Result<(PathBuf, u64)> {
    let size = header(input).ok_or_else(|| invalid("invalid DAV LZMA header"))?;
    let limits = output.limits();
    if size > MAX_BYTES
        || size as u64 > limits.max_file_bytes
        || size as u64 > limits.max_output_bytes.saturating_sub(output.stats().bytes)
        || output.stats().entries() >= limits.max_entries
    {
        return Err(invalid("DAV pack exceeds output budget"));
    }
    // Input may contain later streams. Require StreamEnd and the exact output
    // size. total_in excludes data following this compressed member.
    let mut stream = decoder()?;
    let mut pack = vec![0; size + 1];
    let status = stream
        .process(&input[..input.len().min(MAX_BYTES)], &mut pack, Action::Run)
        .map_err(io::Error::other)?;
    if status != Status::StreamEnd || stream.total_out() != size as u64 {
        return Err(invalid("incomplete LZMA pack or incorrect unpacked length"));
    }
    pack.truncate(size);
    hikvision::members(&pack)?;
    let path = PathBuf::from("pack.bin");
    output.write_file(&path, &pack, 0o644)?;
    Ok((path, stream.total_in()))
}
