//! LZO1X for a single UBIFS page. The destination is the declared page size.
use super::invalid;
use std::io;

fn byte(input: &mut &[u8]) -> io::Result<usize> {
    let (b, rest) = input
        .split_first()
        .ok_or_else(|| invalid("truncated LZO stream"))?;
    *input = rest;
    Ok(*b as usize)
}

fn length(input: &mut &[u8], code: usize, mask: usize) -> io::Result<usize> {
    if code & mask != 0 {
        return Ok(code & mask);
    }
    let mut n = mask;
    loop {
        let b = byte(input)?;
        if b != 0 {
            return Ok(n + b);
        }
        n += 255;
        if n > 4096 {
            return Err(invalid("LZO run exceeds page"));
        }
    }
}

fn literals(input: &mut &[u8], dst: &mut [u8], pos: &mut usize, n: usize) -> io::Result<()> {
    let (run, rest) = input
        .split_at_checked(n)
        .ok_or_else(|| invalid("truncated LZO literals"))?;
    dst.get_mut(*pos..*pos + n)
        .ok_or_else(|| invalid("LZO literals exceed page"))?
        .copy_from_slice(run);
    *input = rest;
    *pos += n;
    Ok(())
}

pub(super) fn decode(mut input: &[u8], dst: &mut [u8]) -> io::Result<()> {
    let mut pos = 0;
    let mut preceding = 0;
    if input.first().is_some_and(|&c| c > 17) {
        preceding = byte(&mut input)? - 17;
        literals(&mut input, dst, &mut pos, preceding)?;
    }
    loop {
        let code = byte(&mut input)?;
        let (distance, n, trailing) = match code {
            0..=15 if preceding == 0 => {
                preceding = length(&mut input, code, 15)? + 3;
                literals(&mut input, dst, &mut pos, preceding)?;
                continue;
            }
            0..=15 => {
                let short = preceding < 4;
                let distance = 1 + (code >> 2) + (byte(&mut input)? << 2);
                (
                    if short { distance } else { 2048 + distance },
                    if short { 2 } else { 3 },
                    code & 3,
                )
            }
            16..=63 => {
                let far = code < 32;
                let n = length(&mut input, code, if far { 7 } else { 31 })? + 2;
                let pair = byte(&mut input)? + (byte(&mut input)? << 8);
                let mut distance = pair >> 2;
                if far {
                    distance += (code & 8) << 11;
                    if distance == 0 {
                        if code == 17 && pair == 0 && input.is_empty() && pos == dst.len() {
                            return Ok(());
                        }
                        return Err(invalid("invalid LZO end marker or page length"));
                    }
                    distance += 16384;
                } else {
                    distance += 1;
                }
                (distance, n, pair & 3)
            }
            _ => (
                1 + ((code >> 2) & 7) + (byte(&mut input)? << 3),
                1 + (code >> 5),
                code & 3,
            ),
        };
        if distance > pos || n > dst.len() - pos {
            return Err(invalid("invalid LZO match"));
        }
        // Overlapping matches repeat bytes just copied.
        for _ in 0..n {
            dst[pos] = dst[pos - distance];
            pos += 1;
        }
        preceding = trailing;
        literals(&mut input, dst, &mut pos, preceding)?;
    }
}
