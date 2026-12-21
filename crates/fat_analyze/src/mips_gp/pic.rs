//! Bounded MIPS32 O32 PIC setup and GOT base tracking.

use crate::symbol_elf;

const T9: u32 = 25;
const SP: u32 = 29;
const FP: u32 = 30;
const PROLOGUE_WORDS: usize = 12;
const BASE_LIFETIME: usize = 32;

struct PicSetup {
    gp: u64,
    register: u32,
    end: usize,
    canonical: bool,
}

/// Recognize both .cpload and LLVM's scheduled add of the entry address in t9.
pub fn pic_prologue_gp(bytes: &[u8], little: bool, pc: u64) -> Option<u64> {
    decode_pic_prologue(bytes, little, pc).map(|setup| setup.gp)
}

/// When searching for entries, a general register sequence needs independent
/// GP evidence. Only the conventional three-instruction .cpload may seed GP.
pub fn matched_pic_prologue(
    bytes: &[u8],
    little: bool,
    pc: u64,
    expected_gp: Option<u64>,
) -> Option<u64> {
    let setup = decode_pic_prologue(bytes, little, pc)?;
    match expected_gp {
        Some(gp) if gp == setup.gp => Some(gp),
        None if setup.canonical => Some(setup.gp),
        _ => None,
    }
}

fn decode_pic_prologue(bytes: &[u8], little: bool, pc: u64) -> Option<PicSetup> {
    let hi = symbol_elf::read_u32(bytes, 0, little).ok()?;
    let temp = (hi >> 16) & 31;
    if hi & 0xffe0_0000 != 0x3c00_0000 || matches!(temp, 0 | T9) {
        return None;
    }
    let lo = symbol_elf::read_u32(bytes, 4, little).ok()?;
    if lo >> 16 != (0x2400 | (temp << 5) | temp) {
        return None;
    }
    for i in 2..PROLOGUE_WORDS {
        let word = symbol_elf::read_u32(bytes, i * 4, little).ok()?;
        let rs = (word >> 21) & 31;
        let rt = (word >> 16) & 31;
        let rd = (word >> 11) & 31;
        if word & 0xfc00_07ff == 0x21
            && rd != 0
            && ((rs, rt) == (temp, T9) || (rs, rt) == (T9, temp))
        {
            let disp = (hi << 16).wrapping_add_signed(lo as i16 as i32);
            return Some(PicSetup {
                gp: u64::from((pc as u32).wrapping_add(disp)),
                register: rd,
                end: (i + 1) * 4,
                canonical: i == 2 && temp == 28 && word == 0x0399_e021,
            });
        }
        let written = written_gpr(word)?;
        if written == temp || written == T9 {
            return None;
        }
    }
    None
}

// Zero denotes no GPR write. Control transfers and unmodelled instructions
// terminate the local proof rather than silently preserving stale values.
fn written_gpr(word: u32) -> Option<u32> {
    match word >> 26 {
        0 => match word & 63 {
            0 | 2..=4 | 6..=7 | 10..=11 | 16 | 18 | 32..=39 | 42..=43 => Some((word >> 11) & 31),
            _ => None,
        },
        8..=15 | 0x20..=0x26 | 0x30 => Some((word >> 16) & 31),
        0x28..=0x2b | 0x2e | 0x39 | 0x3d => Some(0),
        _ => None,
    }
}

fn copy_source(word: u32) -> Option<u32> {
    let rs = (word >> 21) & 31;
    let rt = (word >> 16) & 31;
    match word >> 26 {
        0 if matches!(word & 0x7ff, 0x21 | 0x25) && (rs == 0 || rt == 0) => Some(rs | rt),
        9 | 13 if word as u16 == 0 => Some(rs),
        _ => None,
    }
}

/// Check an alternate base immediately before a load. The slice starts at
/// the function entry and excludes the load, which may overwrite its base.
pub fn is_gp_alias(prefix: &[u8], little: bool, entry: u64, gp: u64, register: u32) -> bool {
    if !(1..32).contains(&register) || prefix.len() > (PROLOGUE_WORDS + BASE_LIFETIME) * 4 {
        return false;
    }
    let Some(setup) = decode_pic_prologue(prefix, little, entry) else {
        return false;
    };
    if setup.gp != gp || prefix.len() - setup.end >= BASE_LIFETIME * 4 {
        return false;
    }
    let mut aliases = 0u32;
    let mut frame = Frame::default();
    let mut after_delay_slot = false;
    for offset in (8..prefix.len()).step_by(4) {
        let Ok(word) = symbol_elf::read_u32(prefix, offset, little) else {
            return false;
        };
        let op = word >> 26;
        // jal / jalr ra return with s0..s7 preserved. Process the delay
        // slot before discarding the caller-saved registers.
        if op == 3 || word & 0xfc1f_ffff == 0x0000_f809 {
            if after_delay_slot {
                return false;
            }
            aliases &= !(1 << 31);
            after_delay_slot = true;
            continue;
        }
        let Some(dst) = written_gpr(word) else {
            return false;
        };
        let source = copy_source(word);
        let reloaded = frame.step(word, dst, source, aliases);
        if offset + 4 == setup.end {
            aliases = 1 << setup.register;
        } else if dst != 0 {
            let copied = source.is_some_and(|reg| aliases & (1 << reg) != 0);
            aliases &= !(1 << dst);
            if copied || reloaded {
                aliases |= 1 << dst;
            }
        }
        if after_delay_slot {
            aliases &= 0x00ff_0000;
            after_delay_slot = false;
        }
    }
    aliases & (1 << register) != 0
}

// Only follow one aligned word inside a known frame, above the O32 argument
// home area. Stack/frame changes and ambiguous stores invalidate the slot.
#[derive(Default)]
struct Frame {
    size: i32,
    fp_is_sp: bool,
    spill: Option<i32>,
}

impl Frame {
    /// Update the frame and report whether this instruction reloads the base.
    fn step(&mut self, word: u32, dst: u32, source: Option<u32>, aliases: u32) -> bool {
        let op = word >> 26;
        let rs = (word >> 21) & 31;
        let rt = (word >> 16) & 31;
        let imm = word as i16 as i32;
        if dst == SP {
            self.size = if op == 9 && rs == SP && imm < 0 {
                -imm
            } else {
                0
            };
            self.fp_is_sp = false;
            self.spill = None;
        } else if dst == FP {
            self.fp_is_sp = source == Some(SP);
            self.spill = None;
        }
        let local = (rs == SP || (rs == FP && self.fp_is_sp))
            && imm >= 16
            && imm % 4 == 0
            && imm + 4 <= self.size;
        match op {
            0x23 => return local && self.spill == Some(imm),
            0x2b if local => {
                if aliases & (1 << rt) != 0 {
                    self.spill = Some(imm);
                } else if self.spill == Some(imm) {
                    self.spill = None;
                }
            }
            0x28..=0x2b | 0x2e | 0x39 | 0x3d => self.spill = None,
            _ => {}
        }
        false
    }
}
