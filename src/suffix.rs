//! Packed `u24` (`3 B/token`) Reversed-Context Suffix Index (`SuffixIndex`) with
//! bi-temporal & verification-tier block skipping, IEEE CRC-32 `.lsidx` binary persistence,
//! and 1-Token BPE Subword Boundary Healing.

use crate::oracle::{SpanMeta, ValidityOracle, VerificationTier};
use crate::tokenizer::{SubwordTokenizer, TokenId, Tokenizer, U24_MAX};

/// Maximum suffix match window (`1..=64` tokens).
pub const MAX_SUFFIX_MATCH: usize = 64;

/// Maximum continuation draft depth (`1..=64` tokens).
pub const MAX_DRAFT_DEPTH: usize = 64;

/// Fixed-point `1.0` in `Q16.16` (`65,536`).
pub const Q16_ONE: u32 = 1 << 16;

const BLOCK_STRIDE: usize = 64;
const LSIDX_MAGIC: [u8; 8] = *b"LSNS\x00\x01\x00\x00";

const fn build_crc32_slice8_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
}

const CRC32_SLICE8: [[u32; 256]; 8] = build_crc32_slice8_tables();

/// IEEE 802.3 CRC-32 checksum using compile-time Slice-by-8 tables (zero external dependencies).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut chunks = bytes.chunks_exact(8);
    for c in &mut chunks {
        let lo = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) ^ crc;
        let hi = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
        crc = CRC32_SLICE8[7][(lo & 0xFF) as usize]
            ^ CRC32_SLICE8[6][((lo >> 8) & 0xFF) as usize]
            ^ CRC32_SLICE8[5][((lo >> 16) & 0xFF) as usize]
            ^ CRC32_SLICE8[4][(lo >> 24) as usize]
            ^ CRC32_SLICE8[3][(hi & 0xFF) as usize]
            ^ CRC32_SLICE8[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32_SLICE8[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32_SLICE8[0][(hi >> 24) as usize];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ CRC32_SLICE8[0][((crc ^ (b as u32)) & 0xFF) as usize];
    }
    !crc
}

/// Borrowed token span with validity metadata for index construction.
#[derive(Clone, Copy, Debug)]
pub struct InputSpan<'a> {
    /// `u24` token slice.
    pub tokens: &'a [TokenId],
    /// Validity & verification tier metadata.
    pub meta: SpanMeta,
}

impl<'a> InputSpan<'a> {
    /// Construct an input span with explicit metadata.
    #[inline]
    pub const fn new(tokens: &'a [TokenId], meta: SpanMeta) -> Self {
        Self { tokens, meta }
    }
}

#[derive(Clone, Copy, Debug)]
struct SpanSlot {
    start_tok: u32,
    end_tok: u32,
    meta: SpanMeta,
}

#[derive(Clone, Copy, Debug)]
struct BlockSummary {
    min_valid_from: i64,
    max_invalid_at: i64,
    tier_mask: u8,
}

/// Candidate root continuation token and its greedy continuation chain.
#[derive(Clone, Debug)]
pub struct RootCandidate {
    /// Immediate next token (`depth = 1`).
    pub first_token: TokenId,
    /// Empirical occurrence count among active matching spans.
    pub support_count: u32,
    /// Empirical transition probability in `Q16.16` (`0..=65536`).
    pub prob_q16: u32,
    /// Greedy top-1 continuation token sequence starting with `first_token` (`1..=64` tokens).
    pub chain: Vec<TokenId>,
}

/// Result of a suffix draft lookup prior to or during safety gating.
#[derive(Clone, Debug, Default)]
pub struct RawDraftResult {
    /// Length of the longest active suffix matched (`0..=64`).
    pub matched_suffix_len: usize,
    /// Total active corpus occurrences matching the suffix.
    pub active_match_count: u32,
    /// Top-1 root transition probability in `Q16.16`.
    pub root_top_prob_q16: u32,
    /// Whether 1-Token BPE Subword Boundary Healing was used.
    pub used_bpe_healing: bool,
    /// Top-1 continuation token sequence (or healed UTF-8 tail if `healed_utf8` is set).
    pub tokens: Vec<TokenId>,
    /// Exact UTF-8 continuation suffix when produced via BPE boundary healing.
    pub healed_utf8: Option<String>,
    /// Ranked root candidates (`<= 8`) for BPE healing inspection.
    pub root_candidates: Vec<RootCandidate>,
    /// `span_id` of the primary active corpus match (`0` when no match).
    pub primary_span_id: u64,
}

/// Packed `u24` Reversed-Context Suffix Array (`RSA`) index (`~8.1 B/token`).
#[derive(Clone, Debug)]
pub struct SuffixIndex {
    /// Packed `u24` little-endian token arena (`3 * num_tokens` bytes).
    arena_u24: Vec<u8>,
    num_tokens: usize,
    spans: Vec<SpanSlot>,
    /// Map each token position to its owning span index (`u32`).
    pos_to_span: Vec<u32>,
    /// Reversed-context sorted positions (`pos` is the last token of the matched prefix;
    /// `pos + 1` is the first continuation token).
    rsa: Vec<u32>,
    blocks: Vec<BlockSummary>,
}

impl SuffixIndex {
    /// Build an immutable [`SuffixIndex`] from borrowed token spans in $O(N \log N)$ time.
    pub fn build(inputs: &[InputSpan<'_>]) -> Self {
        let total_toks: usize = inputs.iter().map(|s| s.tokens.len()).sum();
        let mut arena_u24 = Vec::with_capacity(total_toks * 3);
        let mut spans = Vec::with_capacity(inputs.len());
        let mut pos_to_span = Vec::with_capacity(total_toks);
        let mut cursor = 0u32;

        for sp in inputs {
            if sp.tokens.is_empty() {
                continue;
            }
            let span_idx = spans.len() as u32;
            let start = cursor;
            for &raw_t in sp.tokens {
                let t = raw_t.min(U24_MAX);
                arena_u24.push((t & 0xFF) as u8);
                arena_u24.push(((t >> 8) & 0xFF) as u8);
                arena_u24.push(((t >> 16) & 0xFF) as u8);
                pos_to_span.push(span_idx);
                cursor = cursor.saturating_add(1);
            }
            spans.push(SpanSlot {
                start_tok: start,
                end_tok: cursor,
                meta: sp.meta,
            });
        }

        let num_tokens = cursor as usize;
        let idx_helper = Self {
            arena_u24,
            num_tokens,
            spans,
            pos_to_span,
            rsa: Vec::new(),
            blocks: Vec::new(),
        };

        // Pre-pack 2-token reversed prefix key `(tok[pos] << 25) | (tok[pos-1]+1 or 0)` so 95%+ of
        // comparisons resolve in 1 register compare without indirect span/arena lookups, and sort
        // 16 disjoint prefix buckets in parallel across `std::thread::scope`.
        let mut buckets: [Vec<(u64, u32)>; 16] = std::array::from_fn(|_| Vec::new());
        for slot in &idx_helper.spans {
            if slot.end_tok > slot.start_tok + 1 {
                let s_tok = slot.start_tok;
                let mut prev_tok: u64 = 0;
                for pos in s_tok..(slot.end_tok - 1) {
                    let t0 = idx_helper.token_at(pos as usize) as u64;
                    let t1_plus1 = if pos > s_tok { prev_tok + 1 } else { 0 };
                    let key = (t0 << 25) | t1_plus1;
                    // Distribute monotonically across 16 ordered buckets by top bits of `t0`
                    // Note: `t0` can span small vocab IDs (< 4096), so we partition after counting below!
                    buckets[0].push((key, pos));
                    prev_tok = t0;
                }
            }
        }
        let mut keyed = std::mem::take(&mut buckets[0]);
        let mut rsa: Vec<u32> = Vec::with_capacity(keyed.len());
        if keyed.len() < 8_192 {
            keyed.sort_unstable_by(|&(ka, a), &(kb, b)| {
                ka.cmp(&kb)
                    .then_with(|| idx_helper.cmp_reversed_context_from_d2(a as usize, b as usize))
            });
            for &(_, pos) in &keyed {
                rsa.push(pos);
            }
        } else {
            // Exact order-preserving 256-bin histogram over `t0 & 0xFF`? Wait: `t0` high bits might all be 0
            // when vocab < 4096! Find max `key` and partition monotonically into 16 key-range buckets!
            // Even better: sample 15 splitters from `keyed` to get 16 balanced strictly-ordered buckets!
            let step = keyed.len() / 64;
            let mut sample: Vec<u64> = (0..64).map(|i| keyed[i * step].0).collect();
            sample.sort_unstable();
            let mut splitters = [0u64; 15];
            for s_i in 0..15 {
                splitters[s_i] = sample[(s_i + 1) * 4];
            }
            let per_cap = keyed.len() / 12;
            for b in &mut buckets {
                b.reserve(per_cap);
            }
            for (k, pos) in keyed {
                let mut bi = 0usize;
                while bi < 15 && k > splitters[bi] {
                    bi += 1;
                }
                // Guard duplicate splitter values: keys == splitters[bi] always land in the lowest matching `bi`,
                // preserving strict `<` between bucket `bi` (keys <= splitters[bi]) and `bi+1` (keys > splitters[bi])!
                buckets[bi].push((k, pos));
            }
            let n_threads = std::thread::available_parallelism()
                .map(|n| n.get().clamp(1, 8))
                .unwrap_or(4);
            let idx_ref = &idx_helper;
            std::thread::scope(|s| {
                let mut rem: &mut [Vec<(u64, u32)>] = &mut buckets;
                let chunk_sz = 16usize.div_ceil(n_threads);
                while !rem.is_empty() {
                    let take = chunk_sz.min(rem.len());
                    let (head, tail) = rem.split_at_mut(take);
                    rem = tail;
                    s.spawn(move || {
                        for bvec in head {
                            bvec.sort_unstable_by(|&(ka, a), &(kb, b)| {
                                ka.cmp(&kb).then_with(|| {
                                    idx_ref.cmp_reversed_context_from_d2(a as usize, b as usize)
                                })
                            });
                        }
                    });
                }
            });
            for bvec in &buckets {
                for &(_, pos) in bvec {
                    rsa.push(pos);
                }
            }
        }

        let mut blocks = Vec::with_capacity(rsa.len().div_ceil(BLOCK_STRIDE));
        for chunk in rsa.chunks(BLOCK_STRIDE) {
            let mut min_vf = i64::MAX;
            let mut max_ia = i64::MIN;
            let mut mask = 0u8;
            for &pos in chunk {
                let m = &idx_helper.spans[idx_helper.pos_to_span[pos as usize] as usize].meta;
                min_vf = min_vf.min(m.valid_from);
                max_ia = max_ia.max(m.invalid_at);
                mask |= m.tier.bit_mask();
            }
            blocks.push(BlockSummary {
                min_valid_from: min_vf,
                max_invalid_at: max_ia,
                tier_mask: mask,
            });
        }

        Self {
            arena_u24: idx_helper.arena_u24,
            num_tokens: idx_helper.num_tokens,
            spans: idx_helper.spans,
            pos_to_span: idx_helper.pos_to_span,
            rsa,
            blocks,
        }
    }

    /// Total tokens packed in the `u24` arena.
    #[inline]
    pub fn num_tokens(&self) -> usize {
        self.num_tokens
    }

    /// Total spans stored in the index.
    #[inline]
    pub fn num_spans(&self) -> usize {
        self.spans.len()
    }

    /// Collect all stored [`SpanMeta`] records in span order.
    pub fn span_metas(&self) -> Vec<SpanMeta> {
        self.spans.iter().map(|s| s.meta).collect()
    }

    /// Token offset range `(start_tok, end_tok)` for `span_idx`.
    #[inline]
    pub fn span_token_range(&self, span_idx: usize) -> Option<(usize, usize)> {
        let s = self.spans.get(span_idx)?;
        Some((s.start_tok as usize, s.end_tok as usize))
    }

    /// Read a `u24` token at `pos`.
    #[inline]
    pub fn token_at(&self, pos: usize) -> TokenId {
        let base = pos * 3;
        (self.arena_u24[base] as u32)
            | ((self.arena_u24[base + 1] as u32) << 8)
            | ((self.arena_u24[base + 2] as u32) << 16)
    }

    /// Dynamically invalidate all spans carrying `span_id` at `invalid_at` epoch.
    pub fn invalidate_span(&mut self, span_id: u64, invalid_at: i64) -> usize {
        let mut updated = 0usize;
        for s in &mut self.spans {
            if s.meta.span_id == span_id && s.meta.invalid_at > invalid_at {
                s.meta.invalid_at = invalid_at;
                updated += 1;
            }
        }
        if updated > 0 {
            for (bi, chunk) in self.rsa.chunks(BLOCK_STRIDE).enumerate() {
                let mut min_vf = i64::MAX;
                let mut max_ia = i64::MIN;
                let mut mask = 0u8;
                for &pos in chunk {
                    let m = &self.spans[self.pos_to_span[pos as usize] as usize].meta;
                    min_vf = min_vf.min(m.valid_from);
                    max_ia = max_ia.max(m.invalid_at);
                    mask |= m.tier.bit_mask();
                }
                self.blocks[bi] = BlockSummary {
                    min_valid_from: min_vf,
                    max_invalid_at: max_ia,
                    tier_mask: mask,
                };
            }
        }
        updated
    }

    #[inline]
    fn cmp_reversed_context_from_d2(&self, a_pos: usize, b_pos: usize) -> std::cmp::Ordering {
        let a_start = self.spans[self.pos_to_span[a_pos] as usize].start_tok as usize;
        let b_start = self.spans[self.pos_to_span[b_pos] as usize].start_tok as usize;
        let a_avail = (a_pos + 1 - a_start).min(MAX_SUFFIX_MATCH);
        let b_avail = (b_pos + 1 - b_start).min(MAX_SUFFIX_MATCH);
        let common = a_avail.min(b_avail);
        for d in 2..common {
            let ta = self.token_at(a_pos - d);
            let tb = self.token_at(b_pos - d);
            match ta.cmp(&tb) {
                std::cmp::Ordering::Equal => continue,
                non_eq => return non_eq,
            }
        }
        a_avail.cmp(&b_avail)
    }

    #[allow(dead_code)]
    fn cmp_reversed_context(&self, a_pos: usize, b_pos: usize) -> std::cmp::Ordering {
        let a_start = self.spans[self.pos_to_span[a_pos] as usize].start_tok as usize;
        let b_start = self.spans[self.pos_to_span[b_pos] as usize].start_tok as usize;
        let a_avail = (a_pos + 1 - a_start).min(MAX_SUFFIX_MATCH);
        let b_avail = (b_pos + 1 - b_start).min(MAX_SUFFIX_MATCH);
        let common = a_avail.min(b_avail);
        for d in 0..common {
            let ta = self.token_at(a_pos - d);
            let tb = self.token_at(b_pos - d);
            match ta.cmp(&tb) {
                std::cmp::Ordering::Equal => continue,
                non_eq => return non_eq,
            }
        }
        a_avail.cmp(&b_avail)
    }

    fn cmp_pos_against_query(&self, pos: usize, query: &[TokenId]) -> (std::cmp::Ordering, usize) {
        let start = self.spans[self.pos_to_span[pos] as usize].start_tok as usize;
        let avail = (pos + 1 - start).min(MAX_SUFFIX_MATCH);
        let qlen = query.len().min(MAX_SUFFIX_MATCH);
        let common = avail.min(qlen);
        for d in 0..common {
            let ta = self.token_at(pos - d);
            let tq = query[query.len() - 1 - d];
            match ta.cmp(&tq) {
                std::cmp::Ordering::Equal => continue,
                non_eq => return (non_eq, d),
            }
        }
        (avail.cmp(&qlen), common)
    }

    /// Query the index for speculative continuations matching the tail of `prefix_tokens`,
    /// filtered by `oracle`, using zero `HashMap` allocations in the hot query loop.
    pub fn propose<O: ValidityOracle>(
        &self,
        prefix_tokens: &[TokenId],
        oracle: &O,
    ) -> RawDraftResult {
        if prefix_tokens.is_empty() || self.rsa.is_empty() {
            return RawDraftResult::default();
        }
        let q_start = prefix_tokens.len().saturating_sub(MAX_SUFFIX_MATCH);
        let query = &prefix_tokens[q_start..];

        // Binary search in RSA for insertion point of reversed `query`
        let mut lo = 0usize;
        let mut hi = self.rsa.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (ord, _) = self.cmp_pos_against_query(self.rsa[mid] as usize, query);
            if ord == std::cmp::Ordering::Less {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }

        // Scan outward from `lo` to locate the longest active suffix match (`>= 2` tokens),
        // skipping 64-entry blocks that cannot intersect `oracle`.
        let mut best_len = 0usize;
        let mut candidate_positions: Vec<usize> = Vec::with_capacity(64);

        let mut left = lo;
        let mut right = lo;
        let mut inspected = 0usize;

        while (left > 0 || right < self.rsa.len()) && inspected < 512 {
            if right < self.rsa.len() {
                let b_idx = right / BLOCK_STRIDE;
                let blk = &self.blocks[b_idx];
                if !oracle.may_intersect_block(
                    blk.min_valid_from,
                    blk.max_invalid_at,
                    blk.tier_mask,
                ) {
                    let next_block_start = ((b_idx + 1) * BLOCK_STRIDE).min(self.rsa.len());
                    let far_idx = next_block_start - 1;
                    let (_, far_mlen) =
                        self.cmp_pos_against_query(self.rsa[far_idx] as usize, query);
                    if best_len > 0 && far_mlen < 2 {
                        right = self.rsa.len();
                    } else {
                        right = next_block_start;
                    }
                    inspected += 1;
                } else {
                    let r_idx = right;
                    right += 1;
                    inspected += 1;
                    let pos = self.rsa[r_idx] as usize;
                    let (_, mlen) = self.cmp_pos_against_query(pos, query);
                    if mlen >= 2 {
                        let meta = &self.spans[self.pos_to_span[pos] as usize].meta;
                        if oracle.is_span_active(meta) {
                            if mlen > best_len {
                                best_len = mlen;
                                candidate_positions.clear();
                                candidate_positions.push(pos);
                            } else if mlen == best_len && candidate_positions.len() < 128 {
                                candidate_positions.push(pos);
                            }
                        }
                    } else if best_len > 0 {
                        right = self.rsa.len();
                    }
                }
            }
            if left > 0 {
                let probe_idx = left - 1;
                let b_idx = probe_idx / BLOCK_STRIDE;
                let blk = &self.blocks[b_idx];
                if !oracle.may_intersect_block(
                    blk.min_valid_from,
                    blk.max_invalid_at,
                    blk.tier_mask,
                ) {
                    let block_start = b_idx * BLOCK_STRIDE;
                    let (_, far_mlen) =
                        self.cmp_pos_against_query(self.rsa[block_start] as usize, query);
                    if best_len > 0 && far_mlen < 2 {
                        left = 0;
                    } else {
                        left = block_start;
                    }
                    inspected += 1;
                } else {
                    left = probe_idx;
                    inspected += 1;
                    let pos = self.rsa[left] as usize;
                    let (_, mlen) = self.cmp_pos_against_query(pos, query);
                    if mlen >= 2 {
                        let meta = &self.spans[self.pos_to_span[pos] as usize].meta;
                        if oracle.is_span_active(meta) {
                            if mlen > best_len {
                                best_len = mlen;
                                candidate_positions.clear();
                                candidate_positions.push(pos);
                            } else if mlen == best_len && candidate_positions.len() < 128 {
                                candidate_positions.push(pos);
                            }
                        }
                    } else if best_len > 0 {
                        left = 0;
                    }
                }
            }
        }

        if best_len < 2 || candidate_positions.is_empty() {
            return RawDraftResult::default();
        }

        let total_active = candidate_positions.len() as u32;

        // Flat-sort `(first_token, pos)` without HashMap allocations
        let mut pairs: Vec<(TokenId, usize)> = candidate_positions
            .iter()
            .map(|&pos| (self.token_at(pos + 1), pos))
            .collect();
        pairs.sort_unstable_by_key(|&(tok, _)| tok);

        // Extract unique `(first_tok, start_idx, count)` runs and rank by descending count
        let mut runs: Vec<(TokenId, usize, usize)> = Vec::with_capacity(8);
        let mut cursor = 0usize;
        while cursor < pairs.len() {
            let tok = pairs[cursor].0;
            let mut end = cursor + 1;
            while end < pairs.len() && pairs[end].0 == tok {
                end += 1;
            }
            runs.push((tok, cursor, end - cursor));
            cursor = end;
        }
        runs.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));

        let mut active_set: Vec<usize> = Vec::with_capacity(64);
        let mut next_pairs: Vec<(TokenId, usize)> = Vec::with_capacity(64);
        let mut root_candidates = Vec::with_capacity(runs.len().min(8));

        for &(first_tok, run_start, count) in runs.iter().take(8) {
            let support = count as u32;
            let prob_q16 = (((support as u64) * (Q16_ONE as u64)) / (total_active as u64))
                .min(Q16_ONE as u64) as u32;

            let mut chain = Vec::with_capacity(MAX_DRAFT_DEPTH);
            chain.push(first_tok);

            active_set.clear();
            for &(_, pos) in &pairs[run_start..run_start + count] {
                active_set.push(pos);
            }

            for step in 2..=MAX_DRAFT_DEPTH {
                // Fast-path: once narrowed to a single corpus span, copy remaining tokens directly
                if active_set.len() == 1 {
                    let p = active_set[0];
                    let end_tok = self.spans[self.pos_to_span[p] as usize].end_tok as usize;
                    for s in step..=MAX_DRAFT_DEPTH {
                        let target_pos = p + s;
                        if target_pos < end_tok {
                            chain.push(self.token_at(target_pos));
                        } else {
                            break;
                        }
                    }
                    break;
                }

                next_pairs.clear();
                for &p in &active_set {
                    let end_tok = self.spans[self.pos_to_span[p] as usize].end_tok as usize;
                    let target_pos = p + step;
                    if target_pos < end_tok {
                        next_pairs.push((self.token_at(target_pos), p));
                    }
                }
                if next_pairs.is_empty() {
                    break;
                }
                next_pairs.sort_unstable_by_key(|&(tok, _)| tok);

                let mut best_tok = next_pairs[0].0;
                let mut best_start = 0usize;
                let mut best_cnt = 0usize;
                let mut c = 0usize;
                while c < next_pairs.len() {
                    let tok = next_pairs[c].0;
                    let mut e = c + 1;
                    while e < next_pairs.len() && next_pairs[e].0 == tok {
                        e += 1;
                    }
                    let cnt = e - c;
                    if cnt > best_cnt || (cnt == best_cnt && tok < best_tok) {
                        best_tok = tok;
                        best_start = c;
                        best_cnt = cnt;
                    }
                    c = e;
                }

                chain.push(best_tok);
                active_set.clear();
                for &(_, p) in &next_pairs[best_start..best_start + best_cnt] {
                    active_set.push(p);
                }
            }

            root_candidates.push(RootCandidate {
                first_token: first_tok,
                support_count: support,
                prob_q16,
                chain,
            });
        }

        let top_prob = root_candidates.first().map_or(0, |c| c.prob_q16);
        let top_chain = root_candidates
            .first()
            .map(|c| c.chain.clone())
            .unwrap_or_default();

        let primary_span_id = candidate_positions.first().map_or(0, |&p| {
            self.spans[self.pos_to_span[p] as usize].meta.span_id
        });

        RawDraftResult {
            matched_suffix_len: best_len,
            active_match_count: total_active,
            root_top_prob_q16: top_prob,
            used_bpe_healing: false,
            tokens: top_chain,
            healed_utf8: None,
            root_candidates,
            primary_span_id,
        }
    }

    /// Query with **1-Token BPE Subword Boundary Healing**:
    /// Recovers continuations when `prefix_text` ends mid-identifier, after `.`, or after `' '`
    /// where standard BPE merges the boundary character into the next subword token.
    pub fn propose_healed<T: Tokenizer, O: ValidityOracle>(
        &self,
        tokenizer: &T,
        prefix_text: &str,
        oracle: &O,
        min_direct_suffix_len: usize,
        min_direct_prob_q16: u32,
    ) -> RawDraftResult {
        let pfx_tokens = tokenizer.encode(prefix_text);
        if pfx_tokens.len() < 2 {
            return RawDraftResult::default();
        }

        let direct = self.propose(&pfx_tokens, oracle);
        if direct.matched_suffix_len >= min_direct_suffix_len
            && direct.root_top_prob_q16 >= min_direct_prob_q16
        {
            return direct;
        }

        if pfx_tokens.len() < 3 {
            return direct;
        }

        // Back off 1 trailing token and check if any root candidate starts with its UTF-8 text
        let backoff = &pfx_tokens[..pfx_tokens.len() - 1];
        let tail_piece = tokenizer.decode(&pfx_tokens[pfx_tokens.len() - 1..]);
        if tail_piece.is_empty() {
            return direct;
        }

        let healed_probe = self.propose(backoff, oracle);
        if healed_probe.matched_suffix_len + 1 < min_direct_suffix_len {
            return direct;
        }

        let mut matching_support: u32 = 0;
        let mut best_cand: Option<&RootCandidate> = None;
        for cand in &healed_probe.root_candidates {
            let first_str = tokenizer.decode(&[cand.first_token]);
            if first_str.starts_with(&tail_piece) {
                matching_support = matching_support.saturating_add(cand.support_count);
                if best_cand.is_none() {
                    best_cand = Some(cand);
                }
            }
        }

        let Some(winner) = best_cand else {
            return direct;
        };

        let full_decoded = tokenizer.decode(&winner.chain);
        let Some(stripped) = full_decoded.strip_prefix(&tail_piece) else {
            return direct;
        };
        if stripped.is_empty() {
            return direct;
        }

        let cond_prob_q16 = if matching_support > 0 {
            (((winner.support_count as u64) * (Q16_ONE as u64)) / (matching_support as u64))
                .min(Q16_ONE as u64) as u32
        } else {
            0
        };

        let reencoded = tokenizer.encode(stripped);
        RawDraftResult {
            matched_suffix_len: healed_probe.matched_suffix_len + 1,
            active_match_count: matching_support,
            root_top_prob_q16: cond_prob_q16,
            used_bpe_healing: true,
            tokens: reencoded,
            healed_utf8: Some(stripped.to_string()),
            root_candidates: healed_probe.root_candidates,
            primary_span_id: healed_probe.primary_span_id,
        }
    }

    /// Multi-branch token-slice BPE Subword Boundary Healing probe used by `MTP × Lunasense`
    /// Lookahead Tree Grafting (`0` redundant re-tokenization on the direct fast path).
    pub fn propose_tokens_healed<T: Tokenizer, O: ValidityOracle>(
        &self,
        tokenizer: &T,
        pfx_tokens: &[TokenId],
        oracle: &O,
        min_direct_suffix_len: usize,
        min_direct_prob_q16: u32,
    ) -> RawDraftResult {
        if pfx_tokens.len() < 2 {
            return RawDraftResult::default();
        }
        let direct = self.propose(pfx_tokens, oracle);
        if direct.matched_suffix_len >= min_direct_suffix_len
            && direct.root_top_prob_q16 >= min_direct_prob_q16
        {
            return direct;
        }
        if pfx_tokens.len() < 3 {
            return direct;
        }

        let backoff = &pfx_tokens[..pfx_tokens.len() - 1];
        let tail_piece = tokenizer.decode(&pfx_tokens[pfx_tokens.len() - 1..]);
        if tail_piece.is_empty() {
            return direct;
        }

        let healed_probe = self.propose(backoff, oracle);
        if healed_probe.matched_suffix_len + 1 < min_direct_suffix_len {
            return direct;
        }

        let mut matching_support: u32 = 0;
        let mut healed_roots: Vec<(RootCandidate, String)> = Vec::new();
        for cand in &healed_probe.root_candidates {
            let first_str = tokenizer.decode(&[cand.first_token]);
            if first_str.starts_with(&tail_piece) {
                let full_decoded = tokenizer.decode(&cand.chain);
                if let Some(stripped) = full_decoded.strip_prefix(&tail_piece) {
                    if !stripped.is_empty() {
                        let re_chain = tokenizer.encode(stripped);
                        if let Some(&first_re) = re_chain.first() {
                            matching_support = matching_support.saturating_add(cand.support_count);
                            healed_roots.push((
                                RootCandidate {
                                    first_token: first_re,
                                    support_count: cand.support_count,
                                    prob_q16: cand.prob_q16,
                                    chain: re_chain,
                                },
                                stripped.to_string(),
                            ));
                        }
                    }
                }
            }
        }

        if healed_roots.is_empty() || matching_support == 0 {
            return direct;
        }

        let mut final_candidates = Vec::with_capacity(healed_roots.len());
        for (mut rc, _) in healed_roots.iter().cloned() {
            rc.prob_q16 = (((rc.support_count as u64) * (Q16_ONE as u64))
                / (matching_support as u64))
                .min(Q16_ONE as u64) as u32;
            final_candidates.push(rc);
        }
        let top_prob = final_candidates[0].prob_q16;
        let top_tokens = final_candidates[0].chain.clone();
        let top_utf8 = healed_roots[0].1.clone();

        RawDraftResult {
            matched_suffix_len: healed_probe.matched_suffix_len + 1,
            active_match_count: matching_support,
            root_top_prob_q16: top_prob,
            used_bpe_healing: true,
            tokens: top_tokens,
            healed_utf8: Some(top_utf8),
            root_candidates: final_candidates,
            primary_span_id: healed_probe.primary_span_id,
        }
    }

    /// Serialize both a [`SubwordTokenizer`] vocabulary and this [`SuffixIndex`] into a CRC-32
    /// protected `.lsidx` binary container.
    pub fn to_lsidx_bytes(&self, vocab: &SubwordTokenizer) -> Vec<u8> {
        let vocab_bytes = vocab.export_vocab_bytes();
        let mut body = Vec::new();
        body.extend_from_slice(&LSIDX_MAGIC);
        body.extend_from_slice(&(vocab_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&(self.num_tokens as u32).to_le_bytes());
        body.extend_from_slice(&(self.spans.len() as u32).to_le_bytes());
        body.extend_from_slice(&(self.rsa.len() as u32).to_le_bytes());
        body.extend_from_slice(&vocab_bytes);
        body.extend_from_slice(&self.arena_u24);

        for sp in &self.spans {
            body.extend_from_slice(&sp.start_tok.to_le_bytes());
            body.extend_from_slice(&sp.end_tok.to_le_bytes());
            body.extend_from_slice(&sp.meta.span_id.to_le_bytes());
            body.extend_from_slice(&sp.meta.valid_from.to_le_bytes());
            body.extend_from_slice(&sp.meta.invalid_at.to_le_bytes());
            body.push(sp.meta.tier as u8);
        }
        for &p in &self.rsa {
            body.extend_from_slice(&p.to_le_bytes());
        }
        let crc = crc32_ieee(&body);
        body.extend_from_slice(&crc.to_le_bytes());
        body
    }

    /// Deserialize a `(SubwordTokenizer, SuffixIndex)` pair from `.lsidx` bytes with fail-closed
    /// CRC-32 and bounds verification.
    pub fn from_lsidx_bytes(bytes: &[u8]) -> Result<(SubwordTokenizer, Self), &'static str> {
        if bytes.len() < 28 {
            return Err("file smaller than LSIDX header + CRC");
        }
        let payload = &bytes[..bytes.len() - 4];
        let expected_crc = u32::from_le_bytes([
            bytes[bytes.len() - 4],
            bytes[bytes.len() - 3],
            bytes[bytes.len() - 2],
            bytes[bytes.len() - 1],
        ]);
        if crc32_ieee(payload) != expected_crc {
            return Err("LSIDX CRC-32 checksum mismatch");
        }
        if payload[..8] != LSIDX_MAGIC {
            return Err("invalid LSIDX magic header");
        }
        let vocab_len =
            u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]) as usize;
        let num_tokens =
            u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]) as usize;
        let num_spans =
            u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]) as usize;
        let num_rsa =
            u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]]) as usize;

        let mut pos = 24usize;
        let vocab_end = pos.checked_add(vocab_len).ok_or("vocab length overflow")?;
        if vocab_end > payload.len() {
            return Err("truncated vocab section");
        }
        let tokenizer = SubwordTokenizer::from_vocab_bytes(&payload[pos..vocab_end])?;
        pos = vocab_end;

        let arena_len = num_tokens.checked_mul(3).ok_or("arena size overflow")?;
        let arena_end = pos.checked_add(arena_len).ok_or("arena offset overflow")?;
        if arena_end > payload.len() {
            return Err("truncated u24 arena");
        }
        let arena_u24 = payload[pos..arena_end].to_vec();
        pos = arena_end;

        let spans_bytes = num_spans.checked_mul(33).ok_or("spans size overflow")?;
        let spans_end = pos
            .checked_add(spans_bytes)
            .ok_or("spans offset overflow")?;
        if spans_end > payload.len() {
            return Err("truncated spans table");
        }

        let mut spans = Vec::with_capacity(num_spans.min(65_536));
        let mut pos_to_span = vec![0u32; num_tokens];
        let mut prev_end = 0u32;

        for si in 0..num_spans {
            let rec = &payload[pos + si * 33..pos + (si + 1) * 33];
            let start_tok = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            let end_tok = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
            let span_id = u64::from_le_bytes([
                rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14], rec[15],
            ]);
            let valid_from = i64::from_le_bytes([
                rec[16], rec[17], rec[18], rec[19], rec[20], rec[21], rec[22], rec[23],
            ]);
            let invalid_at = i64::from_le_bytes([
                rec[24], rec[25], rec[26], rec[27], rec[28], rec[29], rec[30], rec[31],
            ]);
            let tier = match rec[32] {
                0 => VerificationTier::Quarantined,
                1 => VerificationTier::Corroborated,
                2 => VerificationTier::Verified,
                _ => return Err("invalid VerificationTier byte"),
            };
            if start_tok != prev_end || end_tok <= start_tok || (end_tok as usize) > num_tokens {
                return Err("non-contiguous or out-of-bounds span range");
            }
            for slot in &mut pos_to_span[start_tok as usize..end_tok as usize] {
                *slot = si as u32;
            }
            prev_end = end_tok;
            spans.push(SpanSlot {
                start_tok,
                end_tok,
                meta: SpanMeta::new(span_id, valid_from, invalid_at, tier),
            });
        }
        if prev_end as usize != num_tokens {
            return Err("span token total mismatch");
        }
        pos = spans_end;

        let rsa_bytes = num_rsa.checked_mul(4).ok_or("rsa size overflow")?;
        if pos.checked_add(rsa_bytes) != Some(payload.len()) {
            return Err("rsa section size mismatch");
        }
        let mut rsa = Vec::with_capacity(num_rsa.min(65_536));
        for ri in 0..num_rsa {
            let off = pos + ri * 4;
            let p = u32::from_le_bytes([
                payload[off],
                payload[off + 1],
                payload[off + 2],
                payload[off + 3],
            ]);
            if (p as usize) >= num_tokens {
                return Err("rsa position out of bounds");
            }
            let slot = &spans[pos_to_span[p as usize] as usize];
            if p + 1 >= slot.end_tok {
                return Err("rsa position lacks continuation token");
            }
            rsa.push(p);
        }

        let mut blocks = Vec::with_capacity(rsa.len().div_ceil(BLOCK_STRIDE));
        for chunk in rsa.chunks(BLOCK_STRIDE) {
            let mut min_vf = i64::MAX;
            let mut max_ia = i64::MIN;
            let mut mask = 0u8;
            for &p in chunk {
                let m = &spans[pos_to_span[p as usize] as usize].meta;
                min_vf = min_vf.min(m.valid_from);
                max_ia = max_ia.max(m.invalid_at);
                mask |= m.tier.bit_mask();
            }
            blocks.push(BlockSummary {
                min_valid_from: min_vf,
                max_invalid_at: max_ia,
                tier_mask: mask,
            });
        }

        Ok((
            tokenizer,
            Self {
                arena_u24,
                num_tokens,
                spans,
                pos_to_span,
                rsa,
                blocks,
            },
        ))
    }
}
