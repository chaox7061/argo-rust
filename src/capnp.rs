//! Minimal hand-written Cap'n Proto encoding/decoding subset.
//! Single-segment builder; reader supports multi-segment messages.
//! Only what the Argo registration RPC needs: structs, byte/text lists,
//! pointer lists. No capabilities, no composite lists, no far pointers
//! beyond one level (landing pad in another segment).

pub struct Builder {
    words: Vec<u64>,
}

impl Builder {
    pub fn new() -> Self {
        // word 0 reserved for root pointer
        Builder { words: vec![0] }
    }

    fn alloc(&mut self, n: usize) -> usize {
        let at = self.words.len();
        self.words.resize(at + n, 0);
        at
    }

    /// Allocate a struct, return its word index (data section start).
    pub fn struct_(&mut self, data_words: usize, ptrs: usize) -> usize {
        self.alloc(data_words + ptrs)
    }

    pub fn set_root(&mut self, at: usize, data_words: usize, ptrs: usize) {
        self.words[0] = struct_ptr(0, at, data_words, ptrs);
    }

    /// Point pointer slot `ptr_word` at struct at `target`.
    pub fn set_struct_ptr(&mut self, ptr_word: usize, target: usize, data_words: usize, ptrs: usize) {
        self.words[ptr_word] = struct_ptr(ptr_word, target, data_words, ptrs);
    }

    pub fn set_u16(&mut self, struct_at: usize, off: usize, v: u16) {
        let byte = struct_at * 8 + off * 2;
        self.write_bytes(byte, &v.to_le_bytes());
    }
    pub fn set_u32(&mut self, struct_at: usize, off: usize, v: u32) {
        let byte = struct_at * 8 + off * 4;
        self.write_bytes(byte, &v.to_le_bytes());
    }
    pub fn set_u64(&mut self, struct_at: usize, off: usize, v: u64) {
        self.words[struct_at + off] = v;
    }
    pub fn set_u8(&mut self, struct_at: usize, off: usize, v: u8) {
        let byte = struct_at * 8 + off;
        self.write_bytes(byte, &[v]);
    }
    pub fn set_bool(&mut self, struct_at: usize, bit: usize, v: bool) {
        let byte = struct_at * 8 + bit / 8;
        let mut b = [0u8; 1];
        self.read_bytes(byte, &mut b);
        if v {
            b[0] |= 1 << (bit % 8);
        } else {
            b[0] &= !(1 << (bit % 8));
        }
        self.write_bytes(byte, &b);
    }

    fn write_bytes(&mut self, at: usize, data: &[u8]) {
        let mut buf = vec![0u8; self.words.len() * 8];
        for (i, w) in self.words.iter().enumerate() {
            buf[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        buf[at..at + data.len()].copy_from_slice(data);
        for (i, w) in self.words.iter_mut().enumerate() {
            *w = u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
        }
    }
    fn read_bytes(&self, at: usize, out: &mut [u8]) {
        for (i, o) in out.iter_mut().enumerate() {
            let pos = at + i;
            *o = (self.words[pos / 8] >> ((pos % 8) * 8)) as u8;
        }
    }

    /// Allocate a byte list (Data), point ptr_word at it.
    pub fn set_data(&mut self, ptr_word: usize, data: &[u8]) {
        let words_needed = (data.len() + 7) / 8;
        let at = self.alloc(words_needed);
        self.words[ptr_word] = list_ptr(ptr_word, at, 2, data.len());
        self.write_bytes(at * 8, data);
    }

    /// Text = byte list with trailing NUL.
    pub fn set_text(&mut self, ptr_word: usize, text: &str) {
        let mut v = text.as_bytes().to_vec();
        v.push(0);
        self.set_data(ptr_word, &v);
    }

    /// List(Text): pointer list, each element a text list.
    pub fn set_text_list(&mut self, ptr_word: usize, items: &[&str]) {
        let at = self.alloc(items.len());
        self.words[ptr_word] = list_ptr(ptr_word, at, 6, items.len());
        for (i, item) in items.iter().enumerate() {
            self.set_text(at + i, item);
        }
    }

    pub fn finish(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.words.len() * 8);
        out.extend_from_slice(&0u32.to_le_bytes()); // segment count - 1
        out.extend_from_slice(&(self.words.len() as u32).to_le_bytes());
        for w in self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
}

fn struct_ptr(ptr_word: usize, target: usize, data_words: usize, ptrs: usize) -> u64 {
    let offset = target as i64 - ptr_word as i64 - 1;
    ((offset as u64 & 0x3fff_ffff) << 2) | ((data_words as u64) << 32) | ((ptrs as u64) << 48)
}

fn list_ptr(ptr_word: usize, target: usize, elem_size: u64, count: usize) -> u64 {
    let offset = target as i64 - ptr_word as i64 - 1;
    1 | ((offset as u64 & 0x3fff_ffff) << 2) | (elem_size << 32) | ((count as u64) << 35)
}

/// Length of a framed message at the start of `buf`, if complete header present.
/// Err on a segment count no legitimate message can have, so the caller can
/// drop the connection instead of buffering forever waiting for the header.
pub fn framed_len(buf: &[u8]) -> Result<Option<usize>, String> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let segs = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize + 1;
    if segs > 64 {
        return Err("too many segments".into());
    }
    let header_words = (segs + 2) / 2; // (count + sizes) padded to word
    if buf.len() < 4 + segs * 4 {
        return Ok(None);
    }
    let mut total_words = 0usize;
    for i in 0..segs {
        total_words += u32::from_le_bytes(buf[4 + i * 4..8 + i * 4].try_into().unwrap()) as usize;
    }
    Ok(Some(header_words * 8 + total_words * 8))
}

pub struct Reader<'a> {
    segments: Vec<&'a [u8]>,
}

#[derive(Clone, Copy, Debug)]
pub struct StructRef {
    seg: usize,
    data_at: usize, // byte offset of data section in segment
    data_words: usize,
    ptrs: usize,
}

impl<'a> Reader<'a> {
    pub fn parse(buf: &'a [u8]) -> Result<Reader<'a>, String> {
        if buf.len() < 8 {
            return Err("short message".into());
        }
        let segs = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize + 1;
        if segs > 64 {
            return Err("too many segments".into());
        }
        let header = ((segs + 2) / 2) * 8;
        let mut segments = Vec::new();
        let mut at = header;
        for i in 0..segs {
            let words = u32::from_le_bytes(
                buf.get(4 + i * 4..8 + i * 4).ok_or("short segment table")?.try_into().unwrap(),
            ) as usize;
            let end = at + words * 8;
            segments.push(buf.get(at..end).ok_or("segment overruns message")?);
            at = end;
        }
        Ok(Reader { segments })
    }

    fn word(&self, seg: usize, word_idx: usize) -> Result<u64, String> {
        let s = self.segments.get(seg).ok_or("bad segment")?;
        let b = s.get(word_idx * 8..word_idx * 8 + 8).ok_or("word out of bounds")?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    pub fn root(&self) -> Result<StructRef, String> {
        self.struct_at(0, 0)
    }

    /// Resolve struct pointer at (seg, word_idx).
    fn struct_at(&self, seg: usize, word_idx: usize) -> Result<StructRef, String> {
        let w = self.word(seg, word_idx)?;
        if w == 0 {
            return Err("null struct pointer".into());
        }
        match w & 3 {
            0 => {
                let offset = (w as u32 as i32) >> 2;
                let target = (word_idx as i64 + 1 + offset as i64) as usize;
                Ok(StructRef {
                    seg,
                    data_at: target * 8,
                    data_words: ((w >> 32) & 0xffff) as usize,
                    ptrs: ((w >> 48) & 0xffff) as usize,
                })
            }
            2 => {
                // far pointer: landing pad word in another segment
                let two_word = (w >> 2) & 1 == 1;
                let pad_seg = (w >> 32) as usize;
                let pad_word = ((w >> 3) & 0x1fff_ffff) as usize;
                if two_word {
                    let tag = self.word(pad_seg, pad_word + 1)?;
                    let data_at = ((tag >> 2) & 0x3fff_ffff) as usize * 8;
                    Ok(StructRef {
                        seg: pad_seg,
                        data_at,
                        data_words: ((tag >> 32) & 0xffff) as usize,
                        ptrs: ((tag >> 48) & 0xffff) as usize,
                    })
                } else {
                    self.struct_at(pad_seg, pad_word)
                }
            }
            _ => Err("not a struct pointer".into()),
        }
    }

    pub fn ptr_struct(&self, s: StructRef, idx: usize) -> Result<Option<StructRef>, String> {
        if idx >= s.ptrs {
            return Ok(None);
        }
        let word_idx = s.data_at / 8 + s.data_words + idx;
        if self.word(s.seg, word_idx)? == 0 {
            return Ok(None);
        }
        Ok(Some(self.struct_at(s.seg, word_idx)?))
    }

    fn data_bytes(&self, s: StructRef, at: usize, len: usize) -> Result<&'a [u8], String> {
        let seg = self.segments[s.seg];
        seg.get(s.data_at + at..s.data_at + at + len).ok_or_else(|| "data out of bounds".into())
    }

    pub fn u16(&self, s: StructRef, off: usize) -> u16 {
        if off * 2 + 2 > s.data_words * 8 {
            return 0;
        }
        self.data_bytes(s, off * 2, 2).map(|b| u16::from_le_bytes(b.try_into().unwrap())).unwrap_or(0)
    }
    pub fn u32(&self, s: StructRef, off: usize) -> u32 {
        if off * 4 + 4 > s.data_words * 8 {
            return 0;
        }
        self.data_bytes(s, off * 4, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(0)
    }
    pub fn u64(&self, s: StructRef, off: usize) -> u64 {
        if off * 8 + 8 > s.data_words * 8 {
            return 0;
        }
        self.data_bytes(s, off * 8, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).unwrap_or(0)
    }
    pub fn i64(&self, s: StructRef, off: usize) -> i64 {
        self.u64(s, off) as i64
    }
    pub fn bool_bit(&self, s: StructRef, bit: usize, default: bool) -> bool {
        if bit / 8 >= s.data_words * 8 {
            return default;
        }
        let b = self.data_bytes(s, bit / 8, 1).map(|x| x[0]).unwrap_or(0);
        ((b >> (bit % 8)) & 1 == 1) != default
    }

    /// Byte list at pointer idx (Data or Text).
    pub fn ptr_bytes(&self, s: StructRef, idx: usize) -> Result<Option<&'a [u8]>, String> {
        if idx >= s.ptrs {
            return Ok(None);
        }
        let word_idx = s.data_at / 8 + s.data_words + idx;
        let w = self.word(s.seg, word_idx)?;
        if w == 0 {
            return Ok(None);
        }
        if w & 3 != 1 {
            return Err("not a list pointer".into());
        }
        let offset = (w as u32 as i32) >> 2;
        let target = (word_idx as i64 + 1 + offset as i64) as usize;
        let elem_size = (w >> 32) & 7;
        let count = (w >> 35) as usize;
        if elem_size != 2 {
            return Err("not a byte list".into());
        }
        let seg = self.segments[s.seg];
        Ok(Some(seg.get(target * 8..target * 8 + count).ok_or("list out of bounds")?))
    }

    pub fn ptr_text(&self, s: StructRef, idx: usize) -> Result<Option<String>, String> {
        Ok(self.ptr_bytes(s, idx)?.map(|b| {
            let b = if b.last() == Some(&0) { &b[..b.len() - 1] } else { b };
            String::from_utf8_lossy(b).into_owned()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_struct() {
        let mut b = Builder::new();
        let root = b.struct_(1, 2);
        b.set_root(root, 1, 2);
        b.set_u16(root, 0, 8); // discriminant
        b.set_u32(root, 1, 0xdeadbeef);
        b.set_bool(root, 48, true);
        b.set_text(root + 1, "hello");
        b.set_data(root + 2, &[1, 2, 3, 4, 5]);
        let msg = b.finish();
        assert_eq!(framed_len(&msg), Ok(Some(msg.len())));
        let r = Reader::parse(&msg).unwrap();
        let s = r.root().unwrap();
        assert_eq!(r.u16(s, 0), 8);
        assert_eq!(r.u32(s, 1), 0xdeadbeef);
        assert!(r.bool_bit(s, 48, false));
        assert!(!r.bool_bit(s, 49, false));
        assert_eq!(r.ptr_text(s, 0).unwrap().unwrap(), "hello");
        assert_eq!(r.ptr_bytes(s, 1).unwrap().unwrap(), &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn nested_and_text_list() {
        let mut b = Builder::new();
        let root = b.struct_(0, 2);
        b.set_root(root, 0, 2);
        let inner = b.struct_(1, 1);
        b.set_struct_ptr(root, inner, 1, 1);
        b.set_u64(inner, 0, 42);
        b.set_text_list(root + 1, &["a", "bb"]);
        let msg = b.finish();
        let r = Reader::parse(&msg).unwrap();
        let s = r.root().unwrap();
        let inner = r.ptr_struct(s, 0).unwrap().unwrap();
        assert_eq!(r.u64(inner, 0), 42);
        assert!(r.ptr_struct(s, 5).unwrap().is_none());
    }

    #[test]
    fn two_segment_message() {
        // Even segment count: header is count + 2 sizes = 12 bytes, padded to 16.
        let mut msg = Vec::new();
        msg.extend_from_slice(&1u32.to_le_bytes()); // 2 segments
        msg.extend_from_slice(&2u32.to_le_bytes()); // seg0: 2 words
        msg.extend_from_slice(&1u32.to_le_bytes()); // seg1: 1 word
        msg.extend_from_slice(&0u32.to_le_bytes()); // padding
        msg.extend_from_slice(&(1u64 << 32).to_le_bytes()); // root struct ptr: 1 data word, 0 ptrs
        msg.extend_from_slice(&0xdeadbeefu64.to_le_bytes());
        msg.extend_from_slice(&0u64.to_le_bytes()); // seg1 filler
        assert_eq!(msg.len(), 40);
        assert_eq!(framed_len(&msg), Ok(Some(40)));
        let r = Reader::parse(&msg).unwrap();
        let s = r.root().unwrap();
        assert_eq!(r.u32(s, 0), 0xdeadbeef);
    }

    #[test]
    fn framed_len_rejects_huge_segment_count() {
        assert!(framed_len(&64u32.to_le_bytes()).is_err()); // 65 segments
        assert!(framed_len(&u32::MAX.to_le_bytes()).is_err());
    }

    #[test]
    fn framed_len_partial() {
        assert_eq!(framed_len(&[0, 0]), Ok(None));
        let mut b = Builder::new();
        let root = b.struct_(1, 0);
        b.set_root(root, 1, 0);
        let msg = b.finish();
        assert_eq!(framed_len(&msg[..8]), Ok(Some(msg.len())));
    }
}
