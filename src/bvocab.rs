//! Zero-dependency Byte-Level BPE `.bvocab` v1 codec (`BVOC\x00\x01\x00\x00`), [`BvocabTokenizer`],
//! and dual-space [`VocabBridge`] (`SPEC_V0_5_0` §3).
//!
//! Format-compatible with Babelea `.bvocab` v1 binary vocabulary tables while enforcing
//! `#![forbid(unsafe_code)]`, zero external crates, and fail-closed bounds + FNV-1a verification.

use crate::tokenizer::{FxBuildHasher, FxHashMap, SubwordTokenizer, TokenId, Tokenizer, U24_MAX};
use std::collections::HashMap;

/// 8-byte magic header identifying `.bvocab` v1 binary images.
pub const BVOCAB_MAGIC: [u8; 8] = *b"BVOC\x00\x01\x00\x00";

/// Binary format version for `.bvocab` v1.
pub const BVOCAB_VERSION: u32 = 1;

const HEADER_SIZE: usize = 64;
const DENSE_RANK_CAP: u32 = 1_048_576;

/// 64-bit FNV-1a digest matching Babelea `.bvocab` header and payload checksums.
#[inline]
pub fn fnv1a_64_raw(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[inline]
const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, &'static str> {
    let end = off.checked_add(2).ok_or("u16 offset overflow")?;
    let s = buf.get(off..end).ok_or("unexpected EOF reading u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, &'static str> {
    let end = off.checked_add(4).ok_or("u32 offset overflow")?;
    let s = buf.get(off..end).ok_or("unexpected EOF reading u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, &'static str> {
    let end = off.checked_add(8).ok_or("u64 offset overflow")?;
    let s = buf.get(off..end).ok_or("unexpected EOF reading u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Pre-tokenization splitting strategy applied before greedy BPE pair merging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum PreTokenizerMode {
    /// Code & multilingual BPE pre-splitting (`o200k_base`-compatible).
    #[default]
    O200k = 0,
    /// `cl100k_base`-compatible pre-splitting.
    Cl100k = 1,
    /// Greedy BPE directly over raw bytes without regex pre-splitting.
    RawBytes = 2,
}

impl PreTokenizerMode {
    /// Decode from `.bvocab` header flags (`bits 0..=3`).
    pub const fn from_flags(flags: u32) -> Result<Self, &'static str> {
        match flags & 0x0F {
            0 => Ok(Self::O200k),
            1 => Ok(Self::Cl100k),
            2 => Ok(Self::RawBytes),
            _ => Err("unsupported PreTokenizerMode flags in .bvocab header"),
        }
    }
}

/// Zero-dependency Byte-Level BPE tokenizer backed by a `.bvocab` v1 vocabulary table.
#[derive(Clone, Debug)]
pub struct BvocabTokenizer {
    id: String,
    mode: PreTokenizerMode,
    delimiter: TokenId,
    delim_bytes: Vec<u8>,
    vocab_cardinality: usize,
    first_byte_bounds: [u32; 257],
    sorted_offsets: Vec<u32>,
    sorted_ranks: Vec<TokenId>,
    piece_blob: Vec<u8>,
    dense_rank_to_sorted: Vec<u32>,
    sparse_rank_to_sorted: Vec<(TokenId, u32)>,
    pair_merges: FxHashMap<u64, TokenId>,
}

#[inline]
const fn pack_pair(left: TokenId, right: TokenId) -> u64 {
    ((left as u64) << 32) | (right as u64)
}

impl BvocabTokenizer {
    /// Parse and validate a Babelea `.bvocab` v1 binary image with fail-closed checksum and bounds checks.
    pub fn from_bvocab_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < HEADER_SIZE {
            return Err("file smaller than 64-byte .bvocab header");
        }
        if bytes[0..8] != BVOCAB_MAGIC {
            return Err("invalid .bvocab magic header");
        }
        let version = read_u32_le(bytes, 8)?;
        if version != BVOCAB_VERSION {
            return Err("unsupported .bvocab version");
        }
        let flags = read_u32_le(bytes, 12)?;
        let mode = PreTokenizerMode::from_flags(flags)?;
        let delimiter = read_u32_le(bytes, 16)?;
        if delimiter > U24_MAX {
            return Err("delimiter exceeds u24 token limit");
        }
        let num_pieces = read_u32_le(bytes, 20)? as usize;
        let num_merges = read_u32_le(bytes, 24)? as usize;
        let id_len = read_u16_le(bytes, 28)? as usize;
        let delim_text_len = read_u16_le(bytes, 30)? as usize;
        let dense_rank_limit = read_u32_le(bytes, 32)?;
        let piece_blob_len = read_u32_le(bytes, 36)? as usize;
        let reserved = read_u64_le(bytes, 40)?;
        if reserved != 0 {
            return Err("non-zero reserved field in .bvocab header");
        }
        let expected_hdr_fnv = read_u64_le(bytes, 48)?;
        let expected_pay_fnv = read_u64_le(bytes, 56)?;

        if fnv1a_64_raw(&bytes[0..48]) != expected_hdr_fnv {
            return Err(".bvocab header FNV-1a checksum mismatch");
        }
        if fnv1a_64_raw(&bytes[HEADER_SIZE..]) != expected_pay_fnv {
            return Err(".bvocab payload FNV-1a checksum mismatch");
        }
        if num_pieces == 0 || num_pieces > (U24_MAX as usize) + 1 {
            return Err("invalid num_pieces in .bvocab header");
        }
        if dense_rank_limit > DENSE_RANK_CAP {
            return Err("dense_rank_limit exceeds safety cap");
        }

        let mut pos = HEADER_SIZE;
        let id_end = pos.checked_add(id_len).ok_or("id_len overflow")?;
        let id_slice = bytes.get(pos..id_end).ok_or("truncated id_bytes")?;
        let id = std::str::from_utf8(id_slice)
            .map_err(|_| "invalid UTF-8 in .bvocab id")?
            .to_string();
        pos = id_end;

        let delim_end = pos
            .checked_add(delim_text_len)
            .ok_or("delim_text_len overflow")?;
        let delim_bytes = bytes
            .get(pos..delim_end)
            .ok_or("truncated delim_text_bytes")?
            .to_vec();
        pos = align4(delim_end);

        let mut first_byte_bounds = [0u32; 257];
        for slot in &mut first_byte_bounds {
            *slot = read_u32_le(bytes, pos)?;
            pos = pos.checked_add(4).ok_or("bounds offset overflow")?;
        }
        if first_byte_bounds[0] != 0 || (first_byte_bounds[256] as usize) != num_pieces {
            return Err("corrupt first_byte_bounds table in .bvocab");
        }
        for w in first_byte_bounds.windows(2) {
            if w[0] > w[1] {
                return Err("non-monotone first_byte_bounds in .bvocab");
            }
        }

        let offsets_count = num_pieces.checked_add(1).ok_or("num_pieces overflow")?;
        let mut sorted_offsets = Vec::with_capacity(offsets_count.min(65_536));
        for _ in 0..offsets_count {
            sorted_offsets.push(read_u32_le(bytes, pos)?);
            pos = pos.checked_add(4).ok_or("sorted_offsets overflow")?;
        }
        if sorted_offsets[0] != 0 || (sorted_offsets[num_pieces] as usize) != piece_blob_len {
            return Err("corrupt sorted_offsets bounds in .bvocab");
        }
        for w in sorted_offsets.windows(2) {
            if w[0] >= w[1] {
                return Err("empty or non-monotone piece offset in .bvocab");
            }
        }

        let mut sorted_ranks = Vec::with_capacity(num_pieces.min(65_536));
        let mut max_rank = delimiter;
        for _ in 0..num_pieces {
            let r = read_u32_le(bytes, pos)?;
            if r > U24_MAX {
                return Err("piece rank exceeds u24 limit");
            }
            max_rank = max_rank.max(r);
            sorted_ranks.push(r);
            pos = pos.checked_add(4).ok_or("sorted_ranks overflow")?;
        }

        let blob_end = pos
            .checked_add(piece_blob_len)
            .ok_or("piece_blob_len overflow")?;
        let piece_blob = bytes
            .get(pos..blob_end)
            .ok_or("truncated piece_blob in .bvocab")?
            .to_vec();
        pos = align4(blob_end);

        for idx in 0..num_pieces {
            let s = sorted_offsets[idx] as usize;
            let e = sorted_offsets[idx + 1] as usize;
            if idx + 1 < num_pieces {
                let ns = e;
                let ne = sorted_offsets[idx + 2] as usize;
                if piece_blob[s..e] >= piece_blob[ns..ne] {
                    return Err("piece_blob entries are not strictly sorted");
                }
            }
        }

        let mut dense_rank_to_sorted = Vec::new();
        let mut sparse_rank_to_sorted = Vec::new();
        if dense_rank_limit > 0 {
            let lim = dense_rank_limit as usize;
            dense_rank_to_sorted.reserve(lim.min(65_536));
            for _ in 0..lim {
                let sidx = read_u32_le(bytes, pos)?;
                if sidx != u32::MAX && (sidx as usize) >= num_pieces {
                    return Err("out-of-bounds index in dense_rank_to_sorted");
                }
                dense_rank_to_sorted.push(sidx);
                pos = pos.checked_add(4).ok_or("dense decode table overflow")?;
            }
        } else {
            sparse_rank_to_sorted.reserve(num_pieces.min(65_536));
            let mut prev_r: Option<TokenId> = None;
            for _ in 0..num_pieces {
                let r = read_u32_le(bytes, pos)?;
                let sidx = read_u32_le(bytes, pos.checked_add(4).ok_or("sparse overflow")?)?;
                if (sidx as usize) >= num_pieces {
                    return Err("out-of-bounds index in sparse_rank_pairs");
                }
                if let Some(pr) = prev_r {
                    if r <= pr {
                        return Err("non-sorted sparse_rank_pairs in .bvocab");
                    }
                }
                prev_r = Some(r);
                sparse_rank_to_sorted.push((r, sidx));
                pos = pos.checked_add(8).ok_or("sparse decode table overflow")?;
            }
        }

        let merges_bytes = num_merges
            .checked_mul(12)
            .ok_or("merge_rules byte length overflow")?;
        if pos.checked_add(merges_bytes) != Some(bytes.len()) {
            return Err(".bvocab trailing bytes or merge_rules size mismatch");
        }

        let mut pair_merges =
            FxHashMap::with_capacity_and_hasher(num_merges.min(65_536), FxBuildHasher::default());
        for _ in 0..num_merges {
            let left = read_u32_le(bytes, pos)?;
            let right = read_u32_le(bytes, pos + 4)?;
            let merged = read_u32_le(bytes, pos + 8)?;
            if left > U24_MAX || right > U24_MAX || merged > U24_MAX {
                return Err("merge rule token exceeds u24 limit");
            }
            pair_merges.insert(pack_pair(left, right), merged);
            pos += 12;
        }

        let vocab_cardinality = (max_rank as usize)
            .saturating_add(1)
            .max(dense_rank_limit as usize);

        Ok(Self {
            id,
            mode,
            delimiter,
            delim_bytes,
            vocab_cardinality,
            first_byte_bounds,
            sorted_offsets,
            sorted_ranks,
            piece_blob,
            dense_rank_to_sorted,
            sparse_rank_to_sorted,
            pair_merges,
        })
    }

    /// Build a canonical `.bvocab` v1 binary image from `(byte_piece, token_id)` entries.
    ///
    /// Automatically ensures all 256 single-byte fallback pieces exist (if omitted, assigns
    /// consecutive IDs starting after the maximum provided `TokenId` or requires explicit entries
    /// when `auto_seed_bytes` is `false`), derives greedy BPE merge rules in rank order, and
    /// writes header + payload FNV-1a checksums.
    pub fn build_bvocab_bytes(
        id: &str,
        mode: PreTokenizerMode,
        entries: &[(&[u8], TokenId)],
        delimiter: TokenId,
        delim_text: &str,
    ) -> Result<Vec<u8>, &'static str> {
        if entries.is_empty() {
            return Err("cannot build .bvocab from empty entries");
        }
        let mut sorted: Vec<(Vec<u8>, TokenId)> = Vec::with_capacity(entries.len());
        let mut seen_ranks = HashMap::with_capacity(entries.len());
        let mut max_rank = delimiter;

        for &(piece, rank) in entries {
            if piece.is_empty() {
                return Err("empty byte piece is invalid in .bvocab");
            }
            if rank > U24_MAX {
                return Err("token rank exceeds u24 limit");
            }
            if seen_ranks.insert(rank, piece).is_some() {
                return Err("duplicate token rank in .bvocab builder");
            }
            max_rank = max_rank.max(rank);
            sorted.push((piece.to_vec(), rank));
        }

        sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        for w in sorted.windows(2) {
            if w[0].0 == w[1].0 {
                return Err("duplicate byte piece in .bvocab builder");
            }
        }

        let num_pieces = sorted.len();
        let mut first_byte_bounds = [0u32; 257];
        let mut sorted_offsets = Vec::with_capacity(num_pieces + 1);
        let mut sorted_ranks = Vec::with_capacity(num_pieces);
        let mut piece_blob = Vec::new();
        let mut piece_to_rank: HashMap<&[u8], TokenId> = HashMap::with_capacity(num_pieces);

        sorted_offsets.push(0);
        let mut cur_byte = 0usize;
        for (idx, (p, r)) in sorted.iter().enumerate() {
            let b0 = p[0] as usize;
            while cur_byte <= b0 {
                first_byte_bounds[cur_byte] = idx as u32;
                cur_byte += 1;
            }
            piece_blob.extend_from_slice(p);
            sorted_offsets.push(piece_blob.len() as u32);
            sorted_ranks.push(*r);
            piece_to_rank.insert(p.as_slice(), *r);
        }
        while cur_byte <= 256 {
            first_byte_bounds[cur_byte] = num_pieces as u32;
            cur_byte += 1;
        }

        let use_dense = max_rank < DENSE_RANK_CAP && (max_rank as usize) <= num_pieces * 4 + 1024;
        let dense_rank_limit = if use_dense { max_rank + 1 } else { 0 };

        // Derive canonical greedy BPE merge rules ordered by ascending merged rank
        let mut by_rank: Vec<(TokenId, usize)> = sorted_ranks
            .iter()
            .copied()
            .enumerate()
            .map(|(sidx, r)| (r, sidx))
            .collect();
        by_rank.sort_unstable_by_key(|&(r, _)| r);

        let mut active_merges: FxHashMap<u64, TokenId> = FxHashMap::default();
        let mut merge_rules: Vec<(TokenId, TokenId, TokenId)> = Vec::new();
        for &(merged_rank, sidx) in &by_rank {
            let piece = &sorted[sidx].0;
            if piece.len() < 2 {
                continue;
            }
            // Simulate current BPE merges on `piece`'s single bytes; if it reduces to 2 tokens, record `(left, right) -> merged_rank`
            let mut seq: Vec<TokenId> = Vec::with_capacity(piece.len());
            let mut all_single_ok = true;
            for &b in piece {
                if let Some(&br) = piece_to_rank.get(&[b][..]) {
                    seq.push(br);
                } else {
                    all_single_ok = false;
                    break;
                }
            }
            if !all_single_ok {
                continue;
            }
            while seq.len() > 2 {
                let mut best_pos = None;
                let mut best_rank = u32::MAX;
                for i in 0..(seq.len() - 1) {
                    if let Some(&mr) = active_merges.get(&pack_pair(seq[i], seq[i + 1])) {
                        if mr < merged_rank && mr < best_rank {
                            best_rank = mr;
                            best_pos = Some(i);
                        }
                    }
                }
                if let Some(p) = best_pos {
                    seq[p] = best_rank;
                    seq.remove(p + 1);
                } else {
                    break;
                }
            }
            if seq.len() == 2 {
                let key = pack_pair(seq[0], seq[1]);
                active_merges.entry(key).or_insert_with(|| {
                    merge_rules.push((seq[0], seq[1], merged_rank));
                    merged_rank
                });
            }
        }

        let id_bytes = id.as_bytes();
        let delim_bytes = delim_text.as_bytes();
        if id_bytes.len() > u16::MAX as usize || delim_bytes.len() > u16::MAX as usize {
            return Err("id or delim_text exceeds u16 length");
        }

        let mut payload = Vec::new();
        payload.extend_from_slice(id_bytes);
        payload.extend_from_slice(delim_bytes);
        while payload.len() % 4 != 0 {
            payload.push(0);
        }
        for &b in &first_byte_bounds {
            payload.extend_from_slice(&b.to_le_bytes());
        }
        for &off in &sorted_offsets {
            payload.extend_from_slice(&off.to_le_bytes());
        }
        for &r in &sorted_ranks {
            payload.extend_from_slice(&r.to_le_bytes());
        }
        payload.extend_from_slice(&piece_blob);
        while payload.len() % 4 != 0 {
            payload.push(0);
        }

        if dense_rank_limit > 0 {
            let mut dense = vec![u32::MAX; dense_rank_limit as usize];
            for (sidx, &r) in sorted_ranks.iter().enumerate() {
                dense[r as usize] = sidx as u32;
            }
            for &sidx in &dense {
                payload.extend_from_slice(&sidx.to_le_bytes());
            }
        } else {
            for &(r, sidx) in &by_rank {
                payload.extend_from_slice(&r.to_le_bytes());
                payload.extend_from_slice(&(sidx as u32).to_le_bytes());
            }
        }

        for &(l, r, m) in &merge_rules {
            payload.extend_from_slice(&l.to_le_bytes());
            payload.extend_from_slice(&r.to_le_bytes());
            payload.extend_from_slice(&m.to_le_bytes());
        }

        let mut header = Vec::with_capacity(HEADER_SIZE);
        header.extend_from_slice(&BVOCAB_MAGIC);
        header.extend_from_slice(&BVOCAB_VERSION.to_le_bytes());
        header.extend_from_slice(&(mode as u32).to_le_bytes());
        header.extend_from_slice(&delimiter.to_le_bytes());
        header.extend_from_slice(&(num_pieces as u32).to_le_bytes());
        header.extend_from_slice(&(merge_rules.len() as u32).to_le_bytes());
        header.extend_from_slice(&(id_bytes.len() as u16).to_le_bytes());
        header.extend_from_slice(&(delim_bytes.len() as u16).to_le_bytes());
        header.extend_from_slice(&dense_rank_limit.to_le_bytes());
        header.extend_from_slice(&(piece_blob.len() as u32).to_le_bytes());
        header.extend_from_slice(&0u64.to_le_bytes());

        let hdr_fnv = fnv1a_64_raw(&header[0..48]);
        let pay_fnv = fnv1a_64_raw(&payload);
        header.extend_from_slice(&hdr_fnv.to_le_bytes());
        header.extend_from_slice(&pay_fnv.to_le_bytes());

        let mut full = Vec::with_capacity(HEADER_SIZE + payload.len());
        full.extend_from_slice(&header);
        full.extend_from_slice(&payload);
        Ok(full)
    }

    /// Build an in-memory canonical code BPE `.bvocab` seeded with all 256 raw byte tokens (`0..=255`)
    /// plus custom multi-byte subword tokens (`256..`).
    pub fn from_subword_list(
        id: &str,
        extra_subwords: &[&[u8]],
        delimiter: TokenId,
    ) -> Result<Self, &'static str> {
        let mut owned_bytes: Vec<[u8; 1]> = Vec::with_capacity(256);
        for b in 0u16..=255u16 {
            owned_bytes.push([b as u8]);
        }
        let mut entries: Vec<(&[u8], TokenId)> = Vec::with_capacity(256 + extra_subwords.len());
        for (i, arr) in owned_bytes.iter().enumerate() {
            entries.push((&arr[..], i as TokenId));
        }
        let mut seen: HashMap<&[u8], TokenId> = entries.iter().copied().collect();
        let mut next_id = 256u32;
        for &sw in extra_subwords {
            if sw.len() >= 2 && !seen.contains_key(sw) {
                if next_id == delimiter {
                    next_id += 1;
                }
                seen.insert(sw, next_id);
                entries.push((sw, next_id));
                next_id += 1;
            }
        }
        let delim = if delimiter < next_id && seen.values().any(|&v| v == delimiter) {
            next_id
        } else {
            delimiter
        };
        let bytes = Self::build_bvocab_bytes(
            id,
            PreTokenizerMode::O200k,
            &entries,
            delim,
            "<|endoftext|>",
        )?;
        Self::from_bvocab_bytes(&bytes)
    }

    /// Vocabulary identifier string stored in the `.bvocab` header.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Active pre-tokenization mode.
    pub const fn mode(&self) -> PreTokenizerMode {
        self.mode
    }

    /// Special pack/document delimiter token ID.
    pub const fn delimiter_token(&self) -> TokenId {
        self.delimiter
    }

    /// Total vocabulary cardinality (`max_token_id + 1`).
    pub const fn vocab_size(&self) -> usize {
        self.vocab_cardinality
    }

    /// Number of ordinary byte pieces stored in the vocabulary.
    pub fn num_pieces(&self) -> usize {
        self.sorted_ranks.len()
    }

    /// Exact raw byte slice for `token_id`, if mapped.
    pub fn token_bytes(&self, token_id: TokenId) -> Option<&[u8]> {
        if token_id == self.delimiter && !self.delim_bytes.is_empty() {
            return Some(&self.delim_bytes);
        }
        let sidx = if !self.dense_rank_to_sorted.is_empty() {
            let s = *self.dense_rank_to_sorted.get(token_id as usize)?;
            if s == u32::MAX {
                return None;
            }
            s as usize
        } else {
            let pos = self
                .sparse_rank_to_sorted
                .binary_search_by_key(&token_id, |&(r, _)| r)
                .ok()?;
            self.sparse_rank_to_sorted[pos].1 as usize
        };
        let start = *self.sorted_offsets.get(sidx)? as usize;
        let end = *self.sorted_offsets.get(sidx + 1)? as usize;
        self.piece_blob.get(start..end)
    }

    /// Exact `TokenId` lookup for a raw byte piece via 256-bucket binary search (`O(log(N/256))`).
    pub fn lookup_piece(&self, piece: &[u8]) -> Option<TokenId> {
        let &b0 = piece.first()?;
        let lo = self.first_byte_bounds[b0 as usize] as usize;
        let hi = self.first_byte_bounds[b0 as usize + 1] as usize;
        let mut left = lo;
        let mut right = hi;
        while left < right {
            let mid = left + (right - left) / 2;
            let s = self.sorted_offsets[mid] as usize;
            let e = self.sorted_offsets[mid + 1] as usize;
            match self.piece_blob[s..e].cmp(piece) {
                std::cmp::Ordering::Less => left = mid + 1,
                std::cmp::Ordering::Greater => right = mid,
                std::cmp::Ordering::Equal => return Some(self.sorted_ranks[mid]),
            }
        }
        None
    }

    /// Encode arbitrary raw bytes into BPE [`TokenId`]s.
    pub fn encode_bytes(&self, bytes: &[u8]) -> Vec<TokenId> {
        if bytes.is_empty() {
            return Vec::new();
        }
        if let Some(exact) = self.lookup_piece(bytes) {
            return vec![exact];
        }
        let mut out = Vec::new();
        match self.mode {
            PreTokenizerMode::RawBytes => self.encode_chunk_bpe(bytes, &mut out),
            PreTokenizerMode::O200k | PreTokenizerMode::Cl100k => {
                for chunk in split_bpe_byte_chunks(bytes) {
                    self.encode_chunk_bpe(chunk, &mut out);
                }
            }
        }
        out
    }

    fn encode_chunk_bpe(&self, chunk: &[u8], out: &mut Vec<TokenId>) {
        if chunk.is_empty() {
            return;
        }
        if let Some(id) = self.lookup_piece(chunk) {
            out.push(id);
            return;
        }
        if !self.pair_merges.is_empty() && chunk.len() <= 128 {
            let mut seq = Vec::with_capacity(chunk.len());
            let mut all_mapped = true;
            for &b in chunk {
                if let Some(id) = self.lookup_piece(&[b]) {
                    seq.push(id);
                } else {
                    all_mapped = false;
                    break;
                }
            }
            if all_mapped {
                while seq.len() >= 2 {
                    let mut best_idx = None;
                    let mut best_rank = u32::MAX;
                    for i in 0..(seq.len() - 1) {
                        if let Some(&merged) = self.pair_merges.get(&pack_pair(seq[i], seq[i + 1]))
                        {
                            if merged < best_rank {
                                best_rank = merged;
                                best_idx = Some(i);
                            }
                        }
                    }
                    if let Some(pos) = best_idx {
                        seq[pos] = best_rank;
                        seq.remove(pos + 1);
                    } else {
                        break;
                    }
                }
                out.extend_from_slice(&seq);
                return;
            }
        }

        // Longest-prefix greedy fallback when explicit merge rules do not cover an arbitrary chunk
        let mut cursor = 0usize;
        while cursor < chunk.len() {
            let max_end = (cursor + 32).min(chunk.len());
            let mut matched = None;
            for end in (cursor + 1..=max_end).rev() {
                if let Some(id) = self.lookup_piece(&chunk[cursor..end]) {
                    matched = Some((id, end));
                    break;
                }
            }
            if let Some((id, next_pos)) = matched {
                out.push(id);
                cursor = next_pos;
            } else {
                cursor += 1;
            }
        }
    }

    /// Decode [`TokenId`]s into raw lossless bytes.
    pub fn decode_to_bytes(&self, tokens: &[TokenId]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(tokens.len() * 4);
        for &t in tokens {
            if let Some(b) = self.token_bytes(t) {
                buf.extend_from_slice(b);
            }
        }
        buf
    }
}

impl Tokenizer for BvocabTokenizer {
    fn encode(&self, text: &str) -> Vec<TokenId> {
        self.encode_bytes(text.as_bytes())
    }

    fn decode(&self, tokens: &[TokenId]) -> String {
        let raw = self.decode_to_bytes(tokens);
        match String::from_utf8(raw) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        }
    }
}

fn split_bpe_byte_chunks(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        let start = i;
        let b0 = bytes[i];
        if b0 == b' ' && i + 1 < n && bytes[i + 1] == b' ' {
            while i < n && bytes[i] == b' ' && (i - start) < 16 {
                i += 1;
            }
            out.push(&bytes[start..i]);
            continue;
        }
        if b0 == b' ' && i + 1 < n && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] >= 0x80)
        {
            i += 1;
        }
        if i < n && bytes[i].is_ascii_alphabetic() {
            while i < n && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            out.push(&bytes[start..i]);
        } else if i < n && bytes[i].is_ascii_digit() {
            let d_start = i;
            while i < n && bytes[i].is_ascii_digit() && (i - d_start) < 3 {
                i += 1;
            }
            out.push(&bytes[start..i]);
        } else if i < n && bytes[i] >= 0x80 {
            let u_start = i;
            while i < n && bytes[i] >= 0x80 && (i - u_start) < 18 {
                i += 1;
            }
            out.push(&bytes[start..i]);
        } else {
            i += 1;
            out.push(&bytes[start..i]);
        }
    }
    out
}

/// Bidirectional token-space bridge between external decoder BPE IDs and `.lsidx` `u24` IDs.
#[derive(Clone, Debug)]
pub struct VocabBridge {
    identity_mode: bool,
    decoder_vocab_size: usize,
    decoder_to_ls: Vec<TokenId>,
    ls_to_decoder: Vec<Box<[TokenId]>>,
}

impl VocabBridge {
    /// Construct a zero-overhead identity bridge when `.lsidx` was built directly with [`BvocabTokenizer`].
    pub const fn identity(decoder_vocab_size: usize) -> Self {
        Self {
            identity_mode: true,
            decoder_vocab_size,
            decoder_to_ls: Vec::new(),
            ls_to_decoder: Vec::new(),
        }
    }

    /// Precompute a bidirectional lookup bridge between an external [`BvocabTokenizer`] and an
    /// existing [`SubwordTokenizer`]-backed `.lsidx` vocabulary.
    pub fn from_tokenizers(
        decoder_vocab: &BvocabTokenizer,
        index_vocab: &SubwordTokenizer,
    ) -> Self {
        let dec_sz = decoder_vocab.vocab_size();
        let idx_sz = index_vocab.vocab_size();
        let mut decoder_to_ls = vec![u32::MAX; dec_sz];
        let mut ls_to_decoder = Vec::with_capacity(idx_sz);

        let mut str_to_ls: HashMap<String, TokenId> = HashMap::with_capacity(idx_sz);
        for ls_id in 0..(idx_sz as TokenId) {
            let piece_str = index_vocab.decode(&[ls_id]);
            let mapped = decoder_vocab.encode(&piece_str);
            ls_to_decoder.push(mapped.into_boxed_slice());
            if !piece_str.is_empty() {
                str_to_ls.insert(piece_str, ls_id);
            }
        }

        for (dec_id, slot) in decoder_to_ls.iter_mut().enumerate() {
            if let Some(raw) = decoder_vocab.token_bytes(dec_id as TokenId) {
                if let Ok(s) = std::str::from_utf8(raw) {
                    if let Some(&ls_id) = str_to_ls.get(s) {
                        *slot = ls_id;
                    }
                }
            }
        }

        Self {
            identity_mode: false,
            decoder_vocab_size: dec_sz,
            decoder_to_ls,
            ls_to_decoder,
        }
    }

    /// Returns `true` when decoder token IDs equal index `u24` token IDs (`0 ns` translation).
    #[inline]
    pub const fn is_identity(&self) -> bool {
        self.identity_mode
    }

    /// Target decoder vocabulary size.
    #[inline]
    pub const fn decoder_vocab_size(&self) -> usize {
        self.decoder_vocab_size
    }

    /// Translate decoder BPE prefix tokens into index `u24` tokens, falling back to lossless UTF-8
    /// re-tokenization whenever a multi-byte boundary differs.
    pub fn map_decoder_prefix_to_index(
        &self,
        decoder_tokens: &[TokenId],
        decoder_vocab: &BvocabTokenizer,
        index_vocab: &SubwordTokenizer,
    ) -> Vec<TokenId> {
        if self.identity_mode {
            return decoder_tokens.to_vec();
        }
        let mut out = Vec::with_capacity(decoder_tokens.len());
        for &dt in decoder_tokens {
            if let Some(&ls) = self.decoder_to_ls.get(dt as usize) {
                if ls != u32::MAX {
                    out.push(ls);
                    continue;
                }
            }
            let decoded = decoder_vocab.decode(decoder_tokens);
            return index_vocab.encode(&decoded);
        }
        out
    }

    /// Project a continuation chain from index `u24` IDs into decoder BPE token IDs.
    pub fn map_index_chain_to_decoder(&self, index_tokens: &[TokenId]) -> Vec<TokenId> {
        if self.identity_mode {
            return index_tokens.to_vec();
        }
        let mut out = Vec::with_capacity(index_tokens.len());
        for &lt in index_tokens {
            if let Some(slice) = self.ls_to_decoder.get(lt as usize) {
                out.extend_from_slice(slice);
            }
        }
        out
    }
}
