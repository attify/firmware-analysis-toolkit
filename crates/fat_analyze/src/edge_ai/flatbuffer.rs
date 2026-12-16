//! Checked FlatBuffer primitives for metadata only. Track the highest referenced
//! byte rather than guessing where an embedded buffer ends.
use std::cell::Cell;

pub(super) type Read<T> = Result<T, &'static str>;
const INVALID: &str = "invalid FlatBuffer range";
pub(super) struct Buffer<'a> {
    data: &'a [u8],
    end: Cell<usize>,
    remaining: Cell<usize>,
}

#[derive(Clone, Copy)]
pub(super) struct Table<'a> {
    buf: &'a Buffer<'a>,
    start: usize,
    size: usize,
    fields: &'a [u8],
}

impl<'a> Buffer<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            end: Cell::new(0),
            remaining: Cell::new(500_000),
        }
    }
    pub fn end(&self) -> usize {
        self.end.get()
    }
    pub fn range(&self, offset: usize, size: usize) -> Read<&'a [u8]> {
        let end = offset.checked_add(size).ok_or(INVALID)?;
        let s = self.data.get(offset..end).ok_or(INVALID)?;
        self.end.set(self.end.get().max(end));
        Ok(s)
    }
    fn word(&self, p: usize) -> Read<usize> {
        Ok(u32::from_le_bytes(self.range(p, 4)?.try_into().unwrap()) as usize)
    }
    fn indirect(&self, p: usize) -> Read<usize> {
        let d = self.word(p)?;
        if d < 4 {
            return Err(INVALID);
        }
        p.checked_add(d).ok_or(INVALID)
    }
    pub fn table(&self, p: usize) -> Read<Table<'_>> {
        let start = self.indirect(p)?;
        let back = self.word(start)? as i32;
        let v = start
            .checked_add_signed(-(back as i64) as isize)
            .ok_or(INVALID)?;
        let h = self.range(v, 4)?;
        let len = u16::from_le_bytes([h[0], h[1]]) as usize;
        let size = u16::from_le_bytes([h[2], h[3]]) as usize;
        if start < 8 || len < 4 || !len.is_multiple_of(2) || size < 4 || back == 0 {
            return Err(INVALID);
        }
        self.range(start, size)?;
        let fields = &self.range(v, len)?[4..];
        Ok(Table {
            buf: self,
            start,
            size,
            fields,
        })
    }
}

impl<'a> Table<'a> {
    fn field(self, index: usize, width: usize) -> Read<Option<usize>> {
        let Some(f) = self.fields.get(2 * index..2 * index + 2) else {
            return Ok(None);
        };
        let d = u16::from_le_bytes([f[0], f[1]]) as usize;
        if d == 0 {
            return Ok(None);
        }
        if d < 4 || d + width > self.size {
            return Err(INVALID);
        }
        Ok(Some(self.start + d))
    }
    pub fn scalar<const N: usize>(self, i: usize) -> Read<[u8; N]> {
        match self.field(i, N)? {
            Some(p) => Ok(self.buf.range(p, N)?.try_into().unwrap()),
            None => Ok([0; N]),
        }
    }
    pub fn index(self, i: usize) -> Read<usize> {
        Ok(u32::from_le_bytes(self.scalar(i)?) as usize)
    }
    pub fn child(self, i: usize) -> Read<Option<Table<'a>>> {
        self.field(i, 4)?.map(|p| self.buf.table(p)).transpose()
    }
    fn vector(self, i: usize, width: usize, limit: usize) -> Read<(usize, &'a [u8])> {
        let Some(field) = self.field(i, 4)? else {
            return Ok((0, &[]));
        };
        let p = self.buf.indirect(field)?;
        let n = self.buf.word(p)?;
        if n > limit {
            return Err("FlatBuffer vector limit exceeded");
        }
        // Byte blobs are only range-checked. Other vectors cost work per entry,
        // including repeated references to the same table.
        if width != 1 || limit <= 4096 {
            self.buf.remaining.set(
                self.buf
                    .remaining
                    .get()
                    .checked_sub(n + 1)
                    .ok_or("FlatBuffer work budget exceeded")?,
            );
        }
        Ok((
            p + 4,
            self.buf
                .range(p + 4, n.checked_mul(width).ok_or(INVALID)?)?,
        ))
    }
    pub fn tables(self, i: usize, max: usize) -> Read<Vec<Self>> {
        let (p, s) = self.vector(i, 4, max)?;
        (0..s.len())
            .step_by(4)
            .map(|k| self.buf.table(p + k))
            .collect()
    }
    pub fn values<T, const N: usize>(
        self,
        i: usize,
        max: usize,
        decode: fn([u8; N]) -> T,
    ) -> Read<Vec<T>> {
        Ok(self
            .vector(i, N, max)?
            .1
            .chunks_exact(N)
            .map(|s| decode(s.try_into().unwrap()))
            .collect())
    }
    pub fn text(self, i: usize) -> Read<&'a str> {
        let (p, s) = self.vector(i, 1, 4096)?;
        if p != 0 && self.buf.range(p + s.len(), 1)? != [0] {
            return Err("unterminated FlatBuffer string");
        }
        std::str::from_utf8(s).map_err(|_| "invalid UTF-8 in FlatBuffer")
    }
    pub fn blob(self, i: usize) -> Read<()> {
        self.vector(i, 1, usize::MAX).map(|_| ())
    }
}
