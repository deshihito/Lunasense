//! Pluggable `u24` (`0..=0x00FF_FFFF`) tokenizer trait and zero-dependency deterministic
//! BPE-like subword tokenizer (`SubwordTokenizer`).

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::RwLock;

/// Zero-dependency deterministic 64-bit multiplicative hasher (`FxHasher`-class) for internal tables.
#[derive(Default)]
pub(crate) struct FxHasher64(u64);

impl Hasher for FxHasher64 {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            h = (h.rotate_left(5) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        for &b in chunks.remainder() {
            h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }
}

pub(crate) type FxBuildHasher = BuildHasherDefault<FxHasher64>;
pub(crate) type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

/// 24-bit token identifier (`0..=16,777,215`).
pub type TokenId = u32;

/// Maximum valid `u24` token value (`0x00FF_FFFF`).
pub const U24_MAX: TokenId = 0x00FF_FFFF;

/// Pluggable bidirectional text-to-`u24` tokenizer interface.
///
/// Callers can use [`SubwordTokenizer`] with zero external crates or wrap an external BPE
/// vocabulary (`o200k_base`, `cl100k_base`, SentencePiece, or HuggingFace `tokenizers`).
pub trait Tokenizer {
    /// Encode a UTF-8 string into `u24` token IDs (`<= U24_MAX`).
    fn encode(&self, text: &str) -> Vec<TokenId>;

    /// Decode a slice of `u24` token IDs back into lossless UTF-8 text.
    fn decode(&self, tokens: &[TokenId]) -> String;
}

/// Zero-dependency deterministic lossless subword tokenizer mimicking code BPE boundaries:
/// merges indentation space runs (`2..=16` spaces) and attaches a single leading ASCII space
/// (`' '`) to the following word/identifier/number/dot run (just like `cl100k` / `o200k`
/// pre-tokenization) so 1-Token BPE Boundary Healing and suffix matching behave identically
/// to production code BPE tokenizers.
#[derive(Debug)]
pub struct SubwordTokenizer {
    inner: RwLock<VocabTable>,
}

#[derive(Debug, Default)]
struct VocabTable {
    str_to_id: FxHashMap<String, TokenId>,
    id_to_str: Vec<String>,
}

impl Default for SubwordTokenizer {
    fn default() -> Self {
        Self::new()
    }
}

impl SubwordTokenizer {
    /// Create a fresh lossless [`SubwordTokenizer`] pre-seeded with ASCII single-byte tokens.
    pub fn new() -> Self {
        let mut table = VocabTable::default();
        for b in 0u8..=127u8 {
            let s = (b as char).to_string();
            let id = table.id_to_str.len() as TokenId;
            table.id_to_str.push(s.clone());
            table.str_to_id.insert(s, id);
        }
        Self {
            inner: RwLock::new(table),
        }
    }

    /// Number of interned subword tokens currently in the vocabulary.
    pub fn vocab_size(&self) -> usize {
        self.inner.read().expect("vocab lock").id_to_str.len()
    }

    /// Split UTF-8 text into BPE-like pre-tokens (grouping multi-space indentation up to 16 spaces,
    /// attaching a single leading `' '` to identifier/number/dot chunks up to 16 bytes, and
    /// splitting punctuation and newlines cleanly).
    pub fn split_pretokens(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let bytes = text.as_bytes();
        let n = bytes.len();
        let mut i = 0usize;

        while i < n {
            let start = i;
            let b0 = bytes[i];

            // Multi-space indentation token (2..=16 spaces, like cl100k/o200k code indentation tokens)
            if b0 == b' ' && i + 1 < n && bytes[i + 1] == b' ' {
                while i < n && bytes[i] == b' ' && (i - start) < 16 {
                    i += 1;
                }
                out.push(&text[start..i]);
                continue;
            }

            // Attach a single leading space to an immediately following ASCII word/digit/dot run
            if b0 == b' '
                && i + 1 < n
                && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'.')
            {
                i += 1;
            }

            if i < n && bytes[i].is_ascii_alphanumeric() {
                let run_start = i;
                while i < n && bytes[i].is_ascii_alphanumeric() && (i - run_start) < 16 {
                    i += 1;
                }
                out.push(&text[start..i]);
            } else if i < n && bytes[i] == b'.' && i + 1 < n && bytes[i + 1].is_ascii_alphabetic() {
                // Mimic BPE `.net` / `.rs` / `.len` merged dot-identifier tokens
                i += 1;
                let run_start = i;
                while i < n && bytes[i].is_ascii_alphanumeric() && (i - run_start) < 12 {
                    i += 1;
                }
                out.push(&text[start..i]);
            } else if i < n {
                let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
                out.push(&text[start..i]);
            } else {
                out.push(&text[start..i]);
            }
        }
        out
    }

    /// Export the dynamic vocabulary table so `.lsidx` files are self-contained across runs.
    pub fn export_vocab_bytes(&self) -> Vec<u8> {
        let guard = self.inner.read().expect("vocab read");
        let count = guard.id_to_str.len() as u32;
        let mut buf = Vec::with_capacity(4 + guard.id_to_str.len() * 8);
        buf.extend_from_slice(&count.to_le_bytes());
        for s in &guard.id_to_str {
            let sb = s.as_bytes();
            buf.extend_from_slice(&(sb.len() as u16).to_le_bytes());
            buf.extend_from_slice(sb);
        }
        buf
    }

    /// Restore a [`SubwordTokenizer`] from serialized vocabulary bytes.
    pub fn from_vocab_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 4 {
            return Err("truncated vocab header");
        }
        let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if count > (U24_MAX as usize) + 1 {
            return Err("vocab count exceeds u24 limit");
        }
        let mut pos = 4usize;
        let mut id_to_str = Vec::with_capacity(count.min(65_536));
        let mut str_to_id =
            FxHashMap::with_capacity_and_hasher(count.min(65_536), FxBuildHasher::default());
        for id in 0..count {
            if pos + 2 > bytes.len() {
                return Err("truncated vocab entry length");
            }
            let slen = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            pos += 2;
            if pos + slen > bytes.len() {
                return Err("truncated vocab entry payload");
            }
            let s = std::str::from_utf8(&bytes[pos..pos + slen])
                .map_err(|_| "invalid UTF-8 in vocab")?
                .to_string();
            pos += slen;
            if str_to_id.insert(s.clone(), id as TokenId).is_some() {
                return Err("duplicate vocab token");
            }
            id_to_str.push(s);
        }
        if pos != bytes.len() {
            return Err("trailing bytes in vocab section");
        }
        Ok(Self {
            inner: RwLock::new(VocabTable {
                str_to_id,
                id_to_str,
            }),
        })
    }
}

impl Tokenizer for SubwordTokenizer {
    fn encode(&self, text: &str) -> Vec<TokenId> {
        let pieces = Self::split_pretokens(text);
        let mut out = Vec::with_capacity(pieces.len());
        {
            let r = self.inner.read().expect("vocab read");
            let mut missing = false;
            for &p in &pieces {
                if let Some(&id) = r.str_to_id.get(p) {
                    out.push(id);
                } else {
                    missing = true;
                    break;
                }
            }
            if !missing {
                return out;
            }
        }
        out.clear();
        let mut w = self.inner.write().expect("vocab write");
        for p in pieces {
            if let Some(&id) = w.str_to_id.get(p) {
                out.push(id);
            } else if w.id_to_str.len() <= U24_MAX as usize {
                let id = w.id_to_str.len() as TokenId;
                let owned = p.to_string();
                w.id_to_str.push(owned.clone());
                w.str_to_id.insert(owned, id);
                out.push(id);
            } else {
                for ch in p.chars() {
                    let cs = ch.to_string();
                    if let Some(&cid) = w.str_to_id.get(&cs) {
                        out.push(cid);
                    }
                }
            }
        }
        out
    }

    fn decode(&self, tokens: &[TokenId]) -> String {
        let r = self.inner.read().expect("vocab read");
        let mut s = String::with_capacity(tokens.len() * 4);
        for &t in tokens {
            if let Some(piece) = r.id_to_str.get(t as usize) {
                s.push_str(piece);
            }
        }
        s
    }
}
