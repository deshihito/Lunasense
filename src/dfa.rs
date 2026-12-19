//! Sub-15 µs Contract-Driven `25,000`-Byte Allowed-Vocab Bitmask DFA (`SPEC_V0_5_0` §5).
//!
//! Compiles active [`AgentFocusPacket`] contracts (`owned_contracts` + `1`-hop `neighbor_contracts`),
//! pinned constraint literals, and ACO negative anti-pheromone / superseded-epoch quarantine tables
//! into a zero-allocation [`VocabBitmask200k`] (`[u64; 3125]` = `25,000` bytes covering up to
//! `200,000` BPE token IDs).

use crate::gate::detect_override_intent;
use crate::oracle::{EpochFilter, ValidityOracle, VerificationTier};
use crate::space::AgentFocusPacket;
use crate::swarm::{extract_primary_symbol, StigmergicBlackboard};
use crate::tokenizer::{TokenId, Tokenizer};
use crate::LunasenseEngine;
use std::collections::HashSet;

/// Number of `u64` words in [`VocabBitmask200k`] (`3,125 * 64 = 200,000` bits).
pub const VOCAB_200K_WORDS: usize = 3_125;

/// Maximum BPE vocabulary cardinality addressable by [`VocabBitmask200k`].
pub const VOCAB_200K_SIZE: usize = 200_000;

/// Exact byte footprint of [`VocabBitmask200k`] (`25,000` bytes).
pub const VOCAB_200K_BYTES: usize = 25_000;

/// Default ACO anti-pheromone threshold above which a stale-only symbol root token is quarantined.
pub const DEFAULT_BAN_ANTI_ETA: f64 = 1.50;

/// 64-byte-aligned `25,000`-byte allowed-vocabulary bitmask covering `0..200,000` BPE token IDs.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct VocabBitmask200k {
    /// Little-endian bitset words (`bit (id % 64)` of `words[id / 64]` == `1` iff `id` is allowed).
    pub words: [u64; VOCAB_200K_WORDS],
}

impl std::fmt::Debug for VocabBitmask200k {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VocabBitmask200k")
            .field("allowed_count", &self.count_allowed())
            .finish()
    }
}

impl Default for VocabBitmask200k {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl PartialEq for VocabBitmask200k {
    fn eq(&self, other: &Self) -> bool {
        self.words == other.words
    }
}

impl Eq for VocabBitmask200k {}

impl VocabBitmask200k {
    /// Create an all-zero bitmask (`0` tokens allowed).
    #[inline]
    pub const fn new_empty() -> Self {
        Self {
            words: [0u64; VOCAB_200K_WORDS],
        }
    }

    /// Create an all-one bitmask (`200,000` tokens allowed).
    #[inline]
    pub const fn new_all_allowed() -> Self {
        Self {
            words: [u64::MAX; VOCAB_200K_WORDS],
        }
    }

    /// Reset all `200,000` bits to `0`.
    #[inline]
    pub fn clear(&mut self) {
        self.words = [0u64; VOCAB_200K_WORDS];
    }

    /// Set all `200,000` bits to `1`.
    #[inline]
    pub fn allow_all(&mut self) {
        self.words = [u64::MAX; VOCAB_200K_WORDS];
    }

    /// Copy all `3,125` words from `src`.
    #[inline]
    pub fn copy_from(&mut self, src: &Self) {
        self.words.copy_from_slice(&src.words);
    }

    /// Allow `token` if `< VOCAB_200K_SIZE`.
    #[inline]
    pub fn allow(&mut self, token: TokenId) {
        let idx = token as usize;
        if idx < VOCAB_200K_SIZE {
            self.words[idx >> 6] |= 1u64 << (idx & 63);
        }
    }

    /// Disallow `token` if `< VOCAB_200K_SIZE`.
    #[inline]
    pub fn disallow(&mut self, token: TokenId) {
        let idx = token as usize;
        if idx < VOCAB_200K_SIZE {
            self.words[idx >> 6] &= !(1u64 << (idx & 63));
        }
    }

    /// Test whether `token` is currently allowed.
    #[inline]
    pub const fn is_allowed(&self, token: TokenId) -> bool {
        let idx = token as usize;
        if idx >= VOCAB_200K_SIZE {
            return false;
        }
        (self.words[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    /// Count total allowed tokens via hardware `popcnt`.
    #[inline]
    pub fn count_allowed(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Returns `true` iff zero tokens are allowed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    /// Exact serialized byte length (`25,000`).
    #[inline]
    pub const fn byte_len(&self) -> usize {
        VOCAB_200K_BYTES
    }

    /// In-place bitwise OR (`self |= other`).
    #[inline]
    pub fn bitor_assign(&mut self, other: &Self) {
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst |= src;
        }
    }

    /// In-place bitwise AND (`self &= other`).
    #[inline]
    pub fn bitand_assign(&mut self, other: &Self) {
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst &= src;
        }
    }

    /// In-place bitwise AND-NOT (`self &= !ban`) used for `< 1.5 µs` negative quarantine masking.
    #[inline]
    pub fn and_not_assign(&mut self, ban: &Self) {
        for (dst, &b) in self.words.iter_mut().zip(ban.words.iter()) {
            *dst &= !b;
        }
    }

    /// Clear all bits at or above `decoder_vocab_size`.
    #[inline]
    pub fn clear_above(&mut self, decoder_vocab_size: usize) {
        if decoder_vocab_size >= VOCAB_200K_SIZE {
            return;
        }
        let word_idx = decoder_vocab_size >> 6;
        let bit_rem = decoder_vocab_size & 63;
        if bit_rem > 0 {
            self.words[word_idx] &= (1u64 << bit_rem) - 1;
            for slot in &mut self.words[(word_idx + 1)..] {
                *slot = 0;
            }
        } else {
            for slot in &mut self.words[word_idx..] {
                *slot = 0;
            }
        }
    }

    /// Append all `25,000` little-endian bytes into `out`.
    pub fn write_le_into(&self, out: &mut Vec<u8>) {
        out.reserve(VOCAB_200K_BYTES);
        for &w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }

    /// Deserialize a [`VocabBitmask200k`] from `25,000` little-endian bytes.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != VOCAB_200K_BYTES {
            return Err("VocabBitmask200k requires exact 25,000 bytes");
        }
        let mut mask = Self::new_empty();
        for (i, slot) in mask.words.iter_mut().enumerate() {
            let off = i * 8;
            *slot = u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
        }
        Ok(mask)
    }

    /// Collect up to `limit` allowed token IDs in ascending order (for diagnostics and MCP JSON).
    pub fn sample_allowed_ids(&self, limit: usize) -> Vec<TokenId> {
        let mut out = Vec::with_capacity(limit.min(64));
        if limit == 0 {
            return out;
        }
        for (wi, &word) in self.words.iter().enumerate() {
            if word == 0 {
                continue;
            }
            let mut bits = word;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                let id = wi * 64 + tz;
                if id < VOCAB_200K_SIZE {
                    out.push(id as TokenId);
                    if out.len() >= limit {
                        return out;
                    }
                }
                bits &= bits - 1;
            }
        }
        out
    }
}

/// 4-state slot selector for [`ContractDecodingDfa`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ContractDfaState {
    /// Unconstrained implementation body, minus negatively quarantined stale symbol tokens.
    #[default]
    FreeBody = 0,
    /// Leased module's owned `pub fn` / `pub struct` / `pub trait` signature header.
    OwnedSignatureHeader = 1,
    /// 1-hop neighbor contract call-site or imported type identifier slot.
    NeighborCallOrType = 2,
    /// Grounded numeric or protocol constant invariant slot.
    GroundedConstraintLiteral = 3,
}

impl ContractDfaState {
    /// Convert from C-ABI / binary `u32` discriminant.
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::FreeBody),
            1 => Some(Self::OwnedSignatureHeader),
            2 => Some(Self::NeighborCallOrType),
            3 => Some(Self::GroundedConstraintLiteral),
            _ => None,
        }
    }

    /// Parse human-readable CLI / MCP label.
    pub fn from_label(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "0" | "free" | "body" | "free_body" => Some(Self::FreeBody),
            "1" | "owned" | "sig" | "signature" | "owned_signature" => {
                Some(Self::OwnedSignatureHeader)
            }
            "2" | "neighbor" | "call" | "neighbor_call" => Some(Self::NeighborCallOrType),
            "3" | "literal" | "constraint" | "grounded_literal" => {
                Some(Self::GroundedConstraintLiteral)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TrieNode {
    edge_start: u32,
    edge_len: u16,
}

/// Arena-allocated flat token trie with zero pointer chasing and `O(1)` root bitmask copy.
#[derive(Clone, Debug)]
pub struct FlatTokenTrie {
    nodes: Vec<TrieNode>,
    edges: Vec<(TokenId, u32)>,
    root_mask: Box<VocabBitmask200k>,
}

impl FlatTokenTrie {
    /// Compile a [`FlatTokenTrie`] from a list of token sequences.
    pub fn build(sequences: &[Vec<TokenId>]) -> Self {
        let mut builder_edges: Vec<Vec<(TokenId, u32)>> = vec![Vec::new()];
        let mut root_mask = Box::new(VocabBitmask200k::new_empty());

        for seq in sequences {
            if seq.is_empty() {
                continue;
            }
            root_mask.allow(seq[0]);
            let mut cur = 0usize;
            for &tok in seq {
                if tok as usize >= VOCAB_200K_SIZE {
                    break;
                }
                let next_node = if let Some(&(_, child)) =
                    builder_edges[cur].iter().find(|&&(t, _)| t == tok)
                {
                    child as usize
                } else {
                    let nid = builder_edges.len() as u32;
                    builder_edges.push(Vec::new());
                    builder_edges[cur].push((tok, nid));
                    nid as usize
                };
                cur = next_node;
            }
        }

        let total_edges: usize = builder_edges.iter().map(Vec::len).sum();
        let mut nodes = Vec::with_capacity(builder_edges.len());
        let mut flat_edges = Vec::with_capacity(total_edges);

        for mut adj in builder_edges {
            adj.sort_unstable_by_key(|&(t, _)| t);
            let start = flat_edges.len() as u32;
            let len = adj.len().min(u16::MAX as usize) as u16;
            flat_edges.extend(adj.into_iter().take(len as usize));
            nodes.push(TrieNode {
                edge_start: start,
                edge_len: len,
            });
        }

        Self {
            nodes,
            edges: flat_edges,
            root_mask,
        }
    }

    /// Returns `true` if no sequences were indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    #[inline]
    fn find_child(&self, node_idx: usize, tok: TokenId) -> Option<usize> {
        let node = self.nodes.get(node_idx)?;
        let s = node.edge_start as usize;
        let e = s + node.edge_len as usize;
        let slice = &self.edges[s..e];
        let pos = slice.binary_search_by_key(&tok, |&(t, _)| t).ok()?;
        Some(slice[pos].1 as usize)
    }

    /// Populate `out_mask` with valid next tokens matching the longest active suffix of `recent_tokens`.
    /// Returns `true` if a non-empty constrained transition set was written, or `false` if the slot
    /// reached completion (or had no constrained entries) and should fall back to `FreeBody`.
    pub fn fill_next_mask(
        &self,
        recent_tokens: &[TokenId],
        out_mask: &mut VocabBitmask200k,
    ) -> bool {
        if self.is_empty() {
            return false;
        }
        if recent_tokens.is_empty() {
            out_mask.copy_from(&self.root_mask);
            return !out_mask.is_empty();
        }

        let max_tail = recent_tokens.len().min(32);
        let tail = &recent_tokens[recent_tokens.len() - max_tail..];
        for start in 0..tail.len() {
            let mut cur = 0usize;
            let mut matched_all = true;
            for &t in &tail[start..] {
                if let Some(nxt) = self.find_child(cur, t) {
                    cur = nxt;
                } else {
                    matched_all = false;
                    break;
                }
            }
            if matched_all {
                let node = self.nodes[cur];
                if node.edge_len == 0 {
                    // Reached terminal end of signature/identifier -> release back to FreeBody
                    return false;
                }
                out_mask.clear();
                let s = node.edge_start as usize;
                let e = s + node.edge_len as usize;
                for &(tok, _) in &self.edges[s..e] {
                    out_mask.allow(tok);
                }
                return !out_mask.is_empty();
            }
        }
        out_mask.copy_from(&self.root_mask);
        !out_mask.is_empty()
    }
}

/// Precompiled zero-allocation contract DFA for a leased module or Swarm session.
#[derive(Clone, Debug)]
pub struct ContractDecodingDfa {
    decoder_vocab_size: usize,
    owned_trie: FlatTokenTrie,
    neighbor_trie: FlatTokenTrie,
    literal_trie: FlatTokenTrie,
    quarantine_ban_mask: Box<VocabBitmask200k>,
    quarantined_token_count: usize,
}

impl ContractDecodingDfa {
    /// Construct a [`ContractDecodingDfa`] directly from explicit contract strings and stale symbol lists.
    pub fn compile<T: Tokenizer>(
        tokenizer: &T,
        decoder_vocab_size: usize,
        owned_signatures: &[String],
        neighbor_signatures: &[String],
        constraint_literals: &[String],
        stale_or_quarantined_symbols: &[String],
    ) -> Self {
        let cap_vocab = decoder_vocab_size.clamp(1, VOCAB_200K_SIZE);
        let mut active_text_pool = Vec::new();

        let mut owned_seqs = Vec::new();
        for sig in owned_signatures {
            let trimmed = sig.trim();
            if !trimmed.is_empty() {
                active_text_pool.push(trimmed.to_string());
                owned_seqs.push(tokenizer.encode(trimmed));
                let sym = extract_primary_symbol(trimmed);
                if !sym.is_empty() {
                    owned_seqs.push(tokenizer.encode(&sym));
                    owned_seqs.push(tokenizer.encode(&format!(" {sym}")));
                }
            }
        }

        let mut neighbor_seqs = Vec::new();
        for sig in neighbor_signatures {
            let trimmed = sig.trim();
            if !trimmed.is_empty() {
                active_text_pool.push(trimmed.to_string());
                neighbor_seqs.push(tokenizer.encode(trimmed));
                for ident in extract_code_identifiers(trimmed) {
                    neighbor_seqs.push(tokenizer.encode(&ident));
                    neighbor_seqs.push(tokenizer.encode(&format!(" {ident}")));
                }
            }
        }

        let mut literal_seqs = Vec::new();
        for lit in constraint_literals {
            let trimmed = lit.trim();
            if !trimmed.is_empty() {
                active_text_pool.push(trimmed.to_string());
                literal_seqs.push(tokenizer.encode(trimmed));
                literal_seqs.push(tokenizer.encode(&format!(" {trimmed}")));
            }
        }

        let mut active_tokens: HashSet<TokenId> = HashSet::new();
        for txt in &active_text_pool {
            for t in tokenizer.encode(txt) {
                active_tokens.insert(t);
            }
        }
        // Never ban single-character ASCII punctuation/keywords or short <=2-byte common tokens
        for ascii in 0u8..=127u8 {
            let s = (ascii as char).to_string();
            for t in tokenizer.encode(&s) {
                active_tokens.insert(t);
            }
        }

        let mut quarantine_ban_mask = Box::new(VocabBitmask200k::new_empty());
        let mut quarantined_token_count = 0usize;
        for stale in stale_or_quarantined_symbols {
            let clean = stale.trim();
            if clean.len() < 3 {
                continue;
            }
            for variant in [clean.to_string(), format!(" {clean}")] {
                let toks = tokenizer.encode(&variant);
                if let Some(&root_tok) = toks.first() {
                    let root_str = tokenizer.decode(&[root_tok]);
                    if root_str.trim().len() >= 3
                        && !active_tokens.contains(&root_tok)
                        && (root_tok as usize) < cap_vocab
                        && !quarantine_ban_mask.is_allowed(root_tok)
                    {
                        quarantine_ban_mask.allow(root_tok);
                        quarantined_token_count += 1;
                    }
                }
            }
        }

        Self {
            decoder_vocab_size: cap_vocab,
            owned_trie: FlatTokenTrie::build(&owned_seqs),
            neighbor_trie: FlatTokenTrie::build(&neighbor_seqs),
            literal_trie: FlatTokenTrie::build(&literal_seqs),
            quarantine_ban_mask,
            quarantined_token_count,
        }
    }

    /// Compile a [`ContractDecodingDfa`] directly from an [`AgentFocusPacket`], optional
    /// [`LunasenseEngine`], and optional [`StigmergicBlackboard`] ACO anti-pheromone state.
    #[allow(clippy::too_many_arguments)]
    pub fn from_focus_and_engine<T: Tokenizer>(
        tokenizer: &T,
        decoder_vocab_size: usize,
        focus: &AgentFocusPacket,
        constraint_literals: &[String],
        engine: Option<&LunasenseEngine<T>>,
        blackboard: Option<&StigmergicBlackboard>,
        current_epoch: i64,
        ban_anti_eta: f64,
    ) -> Self {
        let owned_sigs: Vec<String> = focus
            .owned_contracts
            .iter()
            .map(|c| c.signature.clone())
            .collect();
        let neighbor_sigs: Vec<String> = focus
            .neighbor_contracts
            .iter()
            .map(|c| c.signature.clone())
            .collect();

        let mut active_syms: HashSet<String> = HashSet::new();
        for s in owned_sigs.iter().chain(neighbor_sigs.iter()) {
            for id in extract_code_identifiers(s) {
                active_syms.insert(id);
            }
        }

        let mut stale_syms = Vec::new();
        if let Some(eng) = engine {
            let filter = EpochFilter::new(current_epoch);
            for (span_idx, meta) in eng.index().span_metas().into_iter().enumerate() {
                let penalized_by_aco = blackboard
                    .and_then(|bb| bb.pheromone_entry(meta.span_id))
                    .is_some_and(|p| p.anti_eta >= ban_anti_eta);
                let is_stale_or_quarantined = !filter.is_span_active(&meta)
                    || matches!(meta.tier, VerificationTier::Quarantined)
                    || penalized_by_aco;

                if let Some(span_text) = eng.decode_span_preview(span_idx, 32) {
                    let sym = extract_primary_symbol(&span_text);
                    if sym.len() >= 3 {
                        if is_stale_or_quarantined {
                            stale_syms.push(sym);
                        } else {
                            active_syms.insert(sym);
                        }
                    }
                }
            }
        }
        stale_syms.retain(|s| !active_syms.contains(s));

        Self::compile(
            tokenizer,
            decoder_vocab_size,
            &owned_sigs,
            &neighbor_sigs,
            constraint_literals,
            &stale_syms,
        )
    }

    /// Configured decoder vocabulary cardinality (`<= 200,000`).
    #[inline]
    pub const fn decoder_vocab_size(&self) -> usize {
        self.decoder_vocab_size
    }

    /// Number of negatively quarantined stale/anti-pheromone tokens removed from `FreeBody`.
    #[inline]
    pub const fn quarantined_token_count(&self) -> usize {
        self.quarantined_token_count
    }

    /// Populate `out_mask` (`25,000` bytes) in `< 15 µs` with **zero heap allocations**.
    pub fn compute_allowed_vocab_bitmask(
        &self,
        user_prompt: &str,
        state: ContractDfaState,
        recent_tokens: &[TokenId],
        out_mask: &mut VocabBitmask200k,
    ) {
        if detect_override_intent(user_prompt) {
            out_mask.allow_all();
            out_mask.clear_above(self.decoder_vocab_size);
            return;
        }

        let constrained_written = match state {
            ContractDfaState::FreeBody => false,
            ContractDfaState::OwnedSignatureHeader => {
                self.owned_trie.fill_next_mask(recent_tokens, out_mask)
            }
            ContractDfaState::NeighborCallOrType => {
                self.neighbor_trie.fill_next_mask(recent_tokens, out_mask)
            }
            ContractDfaState::GroundedConstraintLiteral => {
                self.literal_trie.fill_next_mask(recent_tokens, out_mask)
            }
        };

        if !constrained_written {
            out_mask.allow_all();
            out_mask.and_not_assign(&self.quarantine_ban_mask);
        }
        out_mask.clear_above(self.decoder_vocab_size);
    }
}

fn extract_code_identifiers(text: &str) -> Vec<String> {
    const SKIP: &[&str] = &[
        "pub", "fn", "struct", "enum", "trait", "type", "const", "mut", "ref", "self", "Self",
        "crate", "super", "where", "async", "unsafe", "extern", "return", "Result", "Option",
        "Vec", "String", "str", "bool", "u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32",
        "i64", "isize", "f32", "f64",
    ];
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            let tok = std::mem::take(&mut cur);
            if tok.len() >= 3
                && !tok.chars().next().unwrap_or('0').is_ascii_digit()
                && !SKIP.contains(&tok.as_str())
                && !out.contains(&tok)
            {
                out.push(tok);
            }
        }
    }
    if cur.len() >= 3
        && !cur.chars().next().unwrap_or('0').is_ascii_digit()
        && !SKIP.contains(&cur.as_str())
        && !out.contains(&cur)
    {
        out.push(cur);
    }
    out
}
