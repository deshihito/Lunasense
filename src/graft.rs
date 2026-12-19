//! Sub-20 µs `MTP × Lunasense` Healed Lookahead Tree Grafting & `128`-Bit Causal Tree-Attention
//! Mask Synthesizer (`SPEC_V0_5_0` §4).
//!
//! Combines short-horizon neural Multi-Token Prediction (`1..=4` lookahead tokens) with
//! Lunasense's bi-temporal, BPE-healed `u24` [`crate::suffix::SuffixIndex`] and [`StigmergicBlackboard`] ACO
//! weights into a single topologically ordered [`GraftedDraftTree`] (`<= 128` nodes).

use crate::dfa::VOCAB_200K_SIZE;
use crate::gate::{compute_bayesian_lcb, detect_override_intent, truncate_to_syntactic_boundary};
use crate::json::JsonVal;
use crate::oracle::ValidityOracle;
use crate::suffix::Q16_ONE;
use crate::swarm::StigmergicBlackboard;
use crate::tokenizer::{TokenId, Tokenizer};
use crate::LunasenseEngine;

/// Maximum speculative nodes in a [`GraftedDraftTree`] (`128` = exact `u128` causal mask width).
pub const MAX_TREE_NODES: usize = 128;

/// Maximum neural MTP lookahead branches accepted per step.
pub const MAX_MTP_BRANCHES: usize = 8;

/// Maximum token length of a single neural MTP lookahead branch.
pub const MAX_MTP_LOOKAHEAD_TOKENS: usize = 4;

/// Maximum neural lookahead prefix depth `k` (`1..=2`) probed for BPE-healed suffix grafting.
pub const MAX_GRAFT_LOOKAHEAD_K: usize = 4;

/// Maximum root-to-leaf continuation depth inside [`GraftedDraftTree`].
pub const MAX_TOTAL_GRAFT_DEPTH: usize = 32;

/// Maximum outgoing children per tree node.
pub const MAX_GRAFT_BRANCH_DEGREE: usize = 16;

/// Stack scratch capacity for `[prefix_tail, mtp[0..k]]` virtual concatenation.
const PREFIX_SCRATCH_CAP: usize = 68;

/// Default Q16 score threshold (`~0.375`) activating Direct Suffix Dominance at the root.
pub const DEFAULT_TAU_SCORE_Q16: u32 = 24_576;

/// Default Q16 confidence threshold (`0.250`) required on an [`MtpLookaheadBranch`] before probing lookahead grafting.
pub const DEFAULT_MIN_MTP_GRAFT_CONFIDENCE_Q16: u32 = 16_384;

/// Node originated directly from the `u24` suffix index at the current cursor.
pub const GRAFT_ORIGIN_SUFFIX_ARENA: u8 = 0;

/// Node originated from a neural Multi-Token Prediction (MTP) lookahead head.
pub const GRAFT_ORIGIN_NEURAL_MTP: u8 = 1;

/// Node grafted onto the tip of a neural MTP branch via BPE-healed lookahead suffix probing.
pub const GRAFT_ORIGIN_HEALED_LOOKAHEAD: u8 = 2;

/// Sentinel `span_ord` value marking pure neural MTP nodes not backed by a corpus span.
pub const MTP_ONLY_SPAN_ORD: u16 = u16::MAX;

/// Exact serialized byte size of [`GraftedDraftTree`] (`128 * 12 + 128 * 8 + 128 * 8 + 8 = 3,592` bytes).
pub const GRAFTED_TREE_WIRE_BYTES: usize = MAX_TREE_NODES * 12 + MAX_TREE_NODES * 16 + 8;

/// 12-byte C-ABI-compatible speculative draft tree node (`#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DraftTreeNode {
    /// Candidate decoder BPE token ID.
    pub token: u32,
    /// 0-based parent index in [`GraftedDraftTree::nodes`], or `-1` for virtual-root children.
    pub parent: i16,
    /// 1-based continuation depth (`1..=32`).
    pub depth: u8,
    /// Origin tag (`GRAFT_ORIGIN_*`).
    pub origin: u8,
    /// Active corpus support count (`0` for pure neural MTP nodes).
    pub support_count: u16,
    /// Truncated primary `span_id` ordinal ([`MTP_ONLY_SPAN_ORD`] for pure neural MTP nodes).
    pub span_ord: u16,
}

/// Short-horizon neural MTP lookahead branch (`1..=4` tokens, `#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtpLookaheadBranch {
    /// Lookahead token IDs (`tokens[0..len]`).
    pub tokens: [u32; MAX_MTP_LOOKAHEAD_TOKENS],
    /// Number of active tokens (`1..=4`).
    pub len: u8,
    /// Reserved alignment byte (`0`).
    pub reserved: u8,
    /// Reserved 16-bit alignment padding (`0`).
    pub pad16: u16,
    /// Aggregate branch confidence in `Q16` (`0..=65_536`).
    pub confidence_q16: u32,
    /// Per-step conditional confidences in `Q16` (`0..=65_536`).
    pub step_confidences_q16: [u32; MAX_MTP_LOOKAHEAD_TOKENS],
}

impl Default for MtpLookaheadBranch {
    fn default() -> Self {
        Self {
            tokens: [0; MAX_MTP_LOOKAHEAD_TOKENS],
            len: 0,
            reserved: 0,
            pad16: 0,
            confidence_q16: 0,
            step_confidences_q16: [0; MAX_MTP_LOOKAHEAD_TOKENS],
        }
    }
}

impl MtpLookaheadBranch {
    /// Construct a validated [`MtpLookaheadBranch`] from a token slice (`1..=4` tokens) and `Q16` confidence.
    pub fn new(tokens: &[TokenId], confidence_q16: u32) -> Self {
        let take = tokens.len().min(MAX_MTP_LOOKAHEAD_TOKENS);
        let conf = confidence_q16.min(Q16_ONE);
        let mut arr = [0u32; MAX_MTP_LOOKAHEAD_TOKENS];
        let mut steps = [0u32; MAX_MTP_LOOKAHEAD_TOKENS];
        for i in 0..take {
            arr[i] = tokens[i];
            steps[i] = conf;
        }
        Self {
            tokens: arr,
            len: take as u8,
            reserved: 0,
            pad16: 0,
            confidence_q16: conf,
            step_confidences_q16: steps,
        }
    }

    /// Parse a CLI specification `"tok1,tok2[:prob_0_to_1]"` (e.g. `"1042,8819:0.82"`).
    pub fn parse_cli_spec(spec: &str) -> Result<Self, String> {
        let (tok_part, conf_q16) = if let Some((lhs, rhs)) = spec.split_once(':') {
            let p: f64 = rhs
                .trim()
                .parse()
                .map_err(|_| format!("invalid MTP probability `{rhs}`"))?;
            let q = (p.clamp(0.0, 1.0) * (Q16_ONE as f64)).round() as u32;
            (lhs, q)
        } else {
            (spec, 49_152) // default 0.75
        };
        let mut toks = Vec::new();
        for piece in tok_part.split(',') {
            let trimmed = piece.trim();
            if trimmed.is_empty() {
                continue;
            }
            let id: u32 = trimmed
                .parse()
                .map_err(|_| format!("invalid MTP token ID `{trimmed}`"))?;
            toks.push(id);
        }
        if toks.is_empty() || toks.len() > MAX_MTP_LOOKAHEAD_TOKENS {
            return Err("MTP branch requires 1..=4 token IDs".to_string());
        }
        Ok(Self::new(&toks, conf_q16))
    }

    /// Active token slice (`&tokens[0..len]`).
    #[inline]
    pub fn active_tokens(&self) -> &[TokenId] {
        let n = (self.len as usize).min(MAX_MTP_LOOKAHEAD_TOKENS);
        &self.tokens[..n]
    }

    /// Returns `true` if `1 <= len <= 4`.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.len >= 1 && (self.len as usize) <= MAX_MTP_LOOKAHEAD_TOKENS
    }
}

/// Limits passed to [`SuffixContinuationSource::propose_into`].
#[derive(Clone, Copy, Debug)]
pub struct SuffixQueryLimits {
    /// Maximum continuation chain depth (`1..=MAX_TOTAL_GRAFT_DEPTH`).
    pub max_depth: usize,
    /// Maximum root branching factor (`1..=MAX_GRAFT_BRANCH_DEGREE`).
    pub max_branch: usize,
    /// Maximum candidate nodes (`1..=MAX_TREE_NODES`).
    pub max_nodes: usize,
}

impl Default for SuffixQueryLimits {
    fn default() -> Self {
        Self {
            max_depth: 16,
            max_branch: 4,
            max_nodes: 64,
        }
    }
}

/// Stack-resident buffer receiving multi-branch suffix continuations (`0` heap allocations).
#[derive(Clone, Debug)]
pub struct SuffixProposalBuf {
    nodes: [DraftTreeNode; MAX_TREE_NODES],
    len: u16,
    matched_suffix_len: u8,
    score_q16: u32,
}

impl Default for SuffixProposalBuf {
    fn default() -> Self {
        Self::empty()
    }
}

impl SuffixProposalBuf {
    /// Create an empty stack buffer.
    pub const fn empty() -> Self {
        Self {
            nodes: [DraftTreeNode {
                token: 0,
                parent: -1,
                depth: 0,
                origin: GRAFT_ORIGIN_SUFFIX_ARENA,
                support_count: 0,
                span_ord: 0,
            }; MAX_TREE_NODES],
            len: 0,
            matched_suffix_len: 0,
            score_q16: 0,
        }
    }

    /// Clear all buffered nodes and match metadata.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
        self.matched_suffix_len = 0;
        self.score_q16 = 0;
    }

    /// Record matched suffix token length and `Q16` confidence score.
    #[inline]
    pub fn set_match_meta(&mut self, matched_suffix_len: u8, score_q16: u32) {
        self.matched_suffix_len = matched_suffix_len;
        self.score_q16 = score_q16.min(Q16_ONE);
    }

    /// Active proposed nodes (`&nodes[0..len]`).
    #[inline]
    pub fn nodes(&self) -> &[DraftTreeNode] {
        &self.nodes[..self.len as usize]
    }

    /// Number of buffered nodes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Matched suffix length in tokens.
    #[inline]
    pub const fn matched_suffix_len(&self) -> usize {
        self.matched_suffix_len as usize
    }

    /// Computed `Q16` match score (`0..=65_536`).
    #[inline]
    pub const fn score_q16(&self) -> u32 {
        self.score_q16
    }

    /// Push a linear token chain starting under `start_parent` (`-1` for virtual root),
    /// deduplicating any shared `(parent, token)` prefix already in the buffer.
    pub fn push_chain(
        &mut self,
        start_parent: i16,
        tokens: &[TokenId],
        support_count: u16,
        span_ord: u16,
    ) -> usize {
        let mut cur_parent = start_parent;
        let mut cur_depth: u8 = if start_parent < 0 {
            0
        } else {
            self.nodes[start_parent as usize].depth
        };
        let mut added = 0usize;

        for &tok in tokens {
            if (self.len as usize) >= MAX_TREE_NODES {
                break;
            }
            let next_depth = cur_depth.saturating_add(1);
            if (next_depth as usize) > MAX_TOTAL_GRAFT_DEPTH {
                break;
            }
            if let Some(existing) = (0..self.len as usize)
                .find(|&idx| self.nodes[idx].parent == cur_parent && self.nodes[idx].token == tok)
            {
                cur_parent = existing as i16;
                cur_depth = self.nodes[existing].depth;
                continue;
            }
            let idx = self.len as usize;
            self.nodes[idx] = DraftTreeNode {
                token: tok,
                parent: cur_parent,
                depth: next_depth,
                origin: GRAFT_ORIGIN_SUFFIX_ARENA,
                support_count,
                span_ord,
            };
            self.len += 1;
            cur_parent = idx as i16;
            cur_depth = next_depth;
            added += 1;
        }
        added
    }
}

/// Pluggable suffix continuation source consumed by [`synthesize_healed_mtp_graft`].
pub trait SuffixContinuationSource {
    /// Populate `out` in-place with topologically ordered continuations for `query_prefix`.
    fn propose_into(
        &self,
        query_prefix: &[TokenId],
        limits: SuffixQueryLimits,
        out: &mut SuffixProposalBuf,
    );
}

/// Adapter coupling [`LunasenseEngine`], [`ValidityOracle`], and optional [`StigmergicBlackboard`]
/// ACO pheromone weights into a [`SuffixContinuationSource`].
pub struct LunasenseSuffixSource<'a, T: Tokenizer, O: ValidityOracle> {
    /// Underlying Lunasense engine.
    pub engine: &'a LunasenseEngine<T>,
    /// Bi-temporal & verification-tier oracle.
    pub oracle: &'a O,
    /// Optional Stigmergic Blackboard supplying ACO trail weights (`tau * exp(-anti_eta)`).
    pub blackboard: Option<&'a StigmergicBlackboard>,
    /// User prompt checked by the `< 30 ns` `G4` Override-Intent Guard.
    pub user_prompt: &'a str,
}

impl<T: Tokenizer, O: ValidityOracle> SuffixContinuationSource for LunasenseSuffixSource<'_, T, O> {
    fn propose_into(
        &self,
        query_prefix: &[TokenId],
        limits: SuffixQueryLimits,
        out: &mut SuffixProposalBuf,
    ) {
        out.clear();
        let gcfg = self.engine.gate_config();
        if gcfg.enable_override_intent_guard && detect_override_intent(self.user_prompt) {
            return;
        }
        if query_prefix.len() < 2 {
            return;
        }

        let min_sfx = gcfg.min_matched_suffix_tokens.max(2);
        let raw = if gcfg.enable_bpe_healing {
            self.engine.index().propose_tokens_healed(
                self.engine.tokenizer(),
                query_prefix,
                self.oracle,
                min_sfx,
                32_768,
            )
        } else {
            self.engine.index().propose(query_prefix, self.oracle)
        };

        if raw.active_match_count == 0 || raw.matched_suffix_len < min_sfx {
            return;
        }

        let lcb = compute_bayesian_lcb(
            raw.root_top_prob_q16,
            raw.active_match_count,
            raw.matched_suffix_len,
            gcfg.bayesian_prior_alpha0,
        );
        let aco_factor = self.blackboard.map_or(1.0, |bb| {
            bb.span_weight(raw.primary_span_id).clamp(0.0, 1.25)
        });
        let effective_conf = (lcb * aco_factor.min(1.0)).clamp(0.0, 1.0);
        let score_q16 = (effective_conf * (Q16_ONE as f64)).round() as u32;
        if score_q16 == 0 {
            return;
        }

        let prefix_decoded = self.engine.tokenizer().decode(query_prefix);
        let span_ord = (raw.primary_span_id & 0xFFFE) as u16;
        let mut inserted_any = false;

        for cand in raw.root_candidates.iter().take(limits.max_branch) {
            if out.len() >= limits.max_nodes {
                break;
            }
            let take_depth = cand.chain.len().min(limits.max_depth);
            let raw_chain = &cand.chain[..take_depth];
            let final_tokens: Vec<TokenId> = if gcfg.require_syntactic_boundary_in_graft() {
                let decoded_cand = self.engine.tokenizer().decode(raw_chain);
                if let Some(closed) = truncate_to_syntactic_boundary(&prefix_decoded, &decoded_cand)
                {
                    self.engine.tokenizer().encode(&closed)
                } else {
                    raw_chain.to_vec()
                }
            } else {
                raw_chain.to_vec()
            };
            if !final_tokens.is_empty() {
                let supp = cand.support_count.min(u16::MAX as u32) as u16;
                if out.push_chain(-1, &final_tokens, supp, span_ord) > 0 {
                    inserted_any = true;
                }
            }
        }

        if inserted_any {
            out.set_match_meta(raw.matched_suffix_len.min(255) as u8, score_q16);
        }
    }
}

/// Configuration parameters for [`synthesize_healed_mtp_graft`].
#[derive(Clone, Copy, Debug)]
pub struct MtpGraftConfig {
    /// Minimum `Q16` score activating Direct Suffix Dominance on `prefix_tokens`.
    pub tau_score_q16: u32,
    /// Minimum `Q16` score accepting a Lookahead Tree Graft subtree under `[prefix_tokens, mtp[0..k]]`.
    pub graft_tau_score_q16: u32,
    /// Minimum `Q16` confidence required on an [`MtpLookaheadBranch`] before probing lookahead grafting.
    pub min_mtp_graft_confidence_q16: u32,
    /// Hard total node budget (`1..=128`).
    pub max_nodes: usize,
    /// Hard root-to-leaf depth (`1..=32`).
    pub max_total_depth: usize,
    /// Maximum root children (`1..=16`).
    pub max_root_branch: usize,
    /// Maximum decoder token ID permitted (`<= 200,000` or `U24_MAX as usize`).
    pub max_valid_token_id: TokenId,
}

impl Default for MtpGraftConfig {
    fn default() -> Self {
        Self {
            tau_score_q16: DEFAULT_TAU_SCORE_Q16,
            graft_tau_score_q16: DEFAULT_TAU_SCORE_Q16,
            min_mtp_graft_confidence_q16: DEFAULT_MIN_MTP_GRAFT_CONFIDENCE_Q16,
            max_nodes: MAX_TREE_NODES,
            max_total_depth: 16,
            max_root_branch: 8,
            max_valid_token_id: (VOCAB_200K_SIZE - 1) as TokenId,
        }
    }
}

/// Stack-resident topologically ordered grafted speculative draft tree with `128`-bit causal
/// tree-attention masks (`#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Debug)]
pub struct GraftedDraftTree {
    /// Speculative tree nodes (`nodes[0..len]`), guaranteed `parent < idx as i16`.
    pub nodes: [DraftTreeNode; MAX_TREE_NODES],
    /// Lower 64 bits (`node 0..64`) of each node's reflexive ancestor mask.
    pub causal_mask_lo: [u64; MAX_TREE_NODES],
    /// Upper 64 bits (`node 64..128`) of each node's reflexive ancestor mask.
    pub causal_mask_hi: [u64; MAX_TREE_NODES],
    /// Active node count (`0..=128`).
    pub len: u16,
    /// Matched suffix length at root cursor (`0` when pure neural fallback).
    pub direct_matched_suffix_len: u8,
    /// Maximum depth reached across all active nodes.
    pub max_depth_reached: u8,
    /// Count of nodes inserted directly from `mtp_branches`.
    pub mtp_seed_nodes: u16,
    /// Count of nodes grafted under MTP lookahead branches via Stage 3.
    pub grafted_lookahead_nodes: u16,
}

impl Default for GraftedDraftTree {
    fn default() -> Self {
        Self::empty()
    }
}

impl GraftedDraftTree {
    /// Construct an empty [`GraftedDraftTree`].
    pub const fn empty() -> Self {
        Self {
            nodes: [DraftTreeNode {
                token: 0,
                parent: -1,
                depth: 0,
                origin: 0,
                support_count: 0,
                span_ord: 0,
            }; MAX_TREE_NODES],
            causal_mask_lo: [0u64; MAX_TREE_NODES],
            causal_mask_hi: [0u64; MAX_TREE_NODES],
            len: 0,
            direct_matched_suffix_len: 0,
            max_depth_reached: 0,
            mtp_seed_nodes: 0,
            grafted_lookahead_nodes: 0,
        }
    }

    /// Reset tree to empty in `O(1)`.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
        self.direct_matched_suffix_len = 0;
        self.max_depth_reached = 0;
        self.mtp_seed_nodes = 0;
        self.grafted_lookahead_nodes = 0;
    }

    /// Number of active nodes (`0..=128`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if `len == 0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Active node slice (`&nodes[0..len]`).
    #[inline]
    pub fn active_nodes(&self) -> &[DraftTreeNode] {
        &self.nodes[..self.len as usize]
    }

    /// Test whether `ancestor_idx` is marked in `node_idx`'s 128-bit causal attention mask.
    #[inline]
    pub const fn causal_attends(&self, node_idx: usize, ancestor_idx: usize) -> bool {
        if node_idx >= (self.len as usize) || ancestor_idx >= (self.len as usize) {
            return false;
        }
        if ancestor_idx < 64 {
            (self.causal_mask_lo[node_idx] & (1u64 << ancestor_idx)) != 0
        } else {
            (self.causal_mask_hi[node_idx] & (1u64 << (ancestor_idx - 64))) != 0
        }
    }

    /// Reconstruct the root-to-node token sequence for `node_idx`.
    pub fn path_tokens(&self, node_idx: usize) -> Vec<TokenId> {
        if node_idx >= (self.len as usize) {
            return Vec::new();
        }
        let mut rev = Vec::with_capacity(self.nodes[node_idx].depth as usize);
        let mut cur = node_idx as i16;
        while cur >= 0 {
            let n = self.nodes[cur as usize];
            rev.push(n.token);
            cur = n.parent;
        }
        rev.reverse();
        rev
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_or_reuse_node(
        &mut self,
        parent: i16,
        token: TokenId,
        origin: u8,
        support_count: u16,
        span_ord: u16,
        max_nodes: usize,
        max_total_depth: usize,
    ) -> Option<i16> {
        let cur_len = self.len as usize;
        let depth: u8 = if parent < 0 {
            1
        } else {
            self.nodes[parent as usize].depth.saturating_add(1)
        };
        if (depth as usize) > max_total_depth.min(MAX_TOTAL_GRAFT_DEPTH) {
            return None;
        }
        if let Some(existing) = (0..cur_len)
            .find(|&idx| self.nodes[idx].parent == parent && self.nodes[idx].token == token)
        {
            return Some(existing as i16);
        }
        if cur_len >= max_nodes.min(MAX_TREE_NODES) {
            return None;
        }
        self.nodes[cur_len] = DraftTreeNode {
            token,
            parent,
            depth,
            origin,
            support_count,
            span_ord,
        };
        self.len += 1;
        if depth > self.max_depth_reached {
            self.max_depth_reached = depth;
        }
        match origin {
            GRAFT_ORIGIN_NEURAL_MTP => self.mtp_seed_nodes += 1,
            GRAFT_ORIGIN_HEALED_LOOKAHEAD => self.grafted_lookahead_nodes += 1,
            _ => {}
        }
        Some(cur_len as i16)
    }

    fn finalize_causal_masks(&mut self) {
        let n = self.len as usize;
        for i in 0..n {
            let (mut lo, mut hi) = if self.nodes[i].parent < 0 {
                (0u64, 0u64)
            } else {
                let p = self.nodes[i].parent as usize;
                (self.causal_mask_lo[p], self.causal_mask_hi[p])
            };
            if i < 64 {
                lo |= 1u64 << i;
            } else {
                hi |= 1u64 << (i - 64);
            }
            self.causal_mask_lo[i] = lo;
            self.causal_mask_hi[i] = hi;
        }
        for i in n..MAX_TREE_NODES {
            self.causal_mask_lo[i] = 0;
            self.causal_mask_hi[i] = 0;
        }
    }

    /// Serialize this [`GraftedDraftTree`] into deterministic little-endian wire bytes (`3,592` bytes).
    pub fn write_le_into(&self, out: &mut Vec<u8>) {
        out.reserve(GRAFTED_TREE_WIRE_BYTES);
        for node in &self.nodes {
            out.extend_from_slice(&node.token.to_le_bytes());
            out.extend_from_slice(&node.parent.to_le_bytes());
            out.push(node.depth);
            out.push(node.origin);
            out.extend_from_slice(&node.support_count.to_le_bytes());
            out.extend_from_slice(&node.span_ord.to_le_bytes());
        }
        for &lo in &self.causal_mask_lo {
            out.extend_from_slice(&lo.to_le_bytes());
        }
        for &hi in &self.causal_mask_hi {
            out.extend_from_slice(&hi.to_le_bytes());
        }
        out.extend_from_slice(&self.len.to_le_bytes());
        out.push(self.direct_matched_suffix_len);
        out.push(self.max_depth_reached);
        out.extend_from_slice(&self.mtp_seed_nodes.to_le_bytes());
        out.extend_from_slice(&self.grafted_lookahead_nodes.to_le_bytes());
    }

    /// Deserialize a [`GraftedDraftTree`] from `3,592` little-endian wire bytes.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != GRAFTED_TREE_WIRE_BYTES {
            return Err("invalid GraftedDraftTree wire byte length");
        }
        let mut tree = Self::empty();
        let mut pos = 0usize;
        for slot in &mut tree.nodes {
            let token =
                u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
            let parent = i16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]);
            let depth = bytes[pos + 6];
            let origin = bytes[pos + 7];
            let support_count = u16::from_le_bytes([bytes[pos + 8], bytes[pos + 9]]);
            let span_ord = u16::from_le_bytes([bytes[pos + 10], bytes[pos + 11]]);
            *slot = DraftTreeNode {
                token,
                parent,
                depth,
                origin,
                support_count,
                span_ord,
            };
            pos += 12;
        }
        for slot in &mut tree.causal_mask_lo {
            *slot = u64::from_le_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            pos += 8;
        }
        for slot in &mut tree.causal_mask_hi {
            *slot = u64::from_le_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            pos += 8;
        }
        tree.len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        if (tree.len as usize) > MAX_TREE_NODES {
            return Err("GraftedDraftTree len exceeds MAX_TREE_NODES");
        }
        tree.direct_matched_suffix_len = bytes[pos + 2];
        tree.max_depth_reached = bytes[pos + 3];
        tree.mtp_seed_nodes = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]);
        tree.grafted_lookahead_nodes = u16::from_le_bytes([bytes[pos + 6], bytes[pos + 7]]);
        Ok(tree)
    }

    /// Convert active tree summary and nodes into a [`JsonVal`] object for CLI / HTTP / MCP responses.
    pub fn to_json_val(&self) -> JsonVal {
        let mut nodes_arr = Vec::with_capacity(self.len as usize);
        for i in 0..(self.len as usize) {
            let n = self.nodes[i];
            nodes_arr.push(JsonVal::Obj(vec![
                ("idx".to_string(), JsonVal::Num(i as f64)),
                ("token".to_string(), JsonVal::Num(n.token as f64)),
                ("parent".to_string(), JsonVal::Num(n.parent as f64)),
                ("depth".to_string(), JsonVal::Num(n.depth as f64)),
                ("origin".to_string(), JsonVal::Num(n.origin as f64)),
                (
                    "support_count".to_string(),
                    JsonVal::Num(n.support_count as f64),
                ),
                (
                    "causal_mask_lo_hex".to_string(),
                    JsonVal::Str(format!("0x{:016x}", self.causal_mask_lo[i])),
                ),
                (
                    "causal_mask_hi_hex".to_string(),
                    JsonVal::Str(format!("0x{:016x}", self.causal_mask_hi[i])),
                ),
            ]));
        }
        JsonVal::Obj(vec![
            ("node_count".to_string(), JsonVal::Num(self.len as f64)),
            (
                "direct_matched_suffix_len".to_string(),
                JsonVal::Num(self.direct_matched_suffix_len as f64),
            ),
            (
                "max_depth_reached".to_string(),
                JsonVal::Num(self.max_depth_reached as f64),
            ),
            (
                "mtp_seed_nodes".to_string(),
                JsonVal::Num(self.mtp_seed_nodes as f64),
            ),
            (
                "grafted_lookahead_nodes".to_string(),
                JsonVal::Num(self.grafted_lookahead_nodes as f64),
            ),
            ("nodes".to_string(), JsonVal::Arr(nodes_arr)),
        ])
    }
}

fn copy_proposal_into_tree(
    prop: &SuffixProposalBuf,
    anchor_parent: i16,
    origin: u8,
    cfg: &MtpGraftConfig,
    out_tree: &mut GraftedDraftTree,
) {
    let mut index_map = [-1i16; MAX_TREE_NODES];
    for (p_idx, pnode) in prop.nodes().iter().enumerate() {
        if pnode.token > cfg.max_valid_token_id {
            continue;
        }
        let target_parent = if pnode.parent < 0 {
            anchor_parent
        } else {
            let mapped = index_map[pnode.parent as usize];
            if mapped < 0 {
                continue;
            }
            mapped
        };
        if let Some(ins) = out_tree.insert_or_reuse_node(
            target_parent,
            pnode.token,
            origin,
            pnode.support_count,
            pnode.span_ord,
            cfg.max_nodes,
            cfg.max_total_depth,
        ) {
            index_map[p_idx] = ins;
        }
    }
}

/// Synthesize a unified [`GraftedDraftTree`] (`<= 128` nodes + `128`-bit causal tree-attention masks)
/// from `prefix_tokens`, short-horizon neural `mtp_branches`, and a [`SuffixContinuationSource`].
pub fn synthesize_healed_mtp_graft<S: SuffixContinuationSource>(
    user_prompt: &str,
    prefix_tokens: &[TokenId],
    mtp_branches: &[MtpLookaheadBranch],
    source: &S,
    cfg: &MtpGraftConfig,
    out_tree: &mut GraftedDraftTree,
) {
    out_tree.clear();
    let max_nodes = cfg.max_nodes.clamp(1, MAX_TREE_NODES);
    let max_depth = cfg.max_total_depth.clamp(1, MAX_TOTAL_GRAFT_DEPTH);

    // Sort valid MTP branches by descending Q16 confidence (bounded stack array, 0 heap allocs)
    let mut sorted_mtp = [MtpLookaheadBranch::default(); MAX_MTP_BRANCHES];
    let mut mtp_cnt = 0usize;
    for b in mtp_branches.iter().take(MAX_MTP_BRANCHES) {
        if b.is_valid()
            && b.active_tokens()
                .iter()
                .all(|&t| t <= cfg.max_valid_token_id)
        {
            sorted_mtp[mtp_cnt] = *b;
            mtp_cnt += 1;
        }
    }
    sorted_mtp[..mtp_cnt].sort_unstable_by_key(|a| std::cmp::Reverse(a.confidence_q16));

    // Stage 1: G4 Override-Intent Fast-Exit (< 30 ns) -> 100% pure neural MTP fallback
    if detect_override_intent(user_prompt) {
        for b in &sorted_mtp[..mtp_cnt] {
            let mut cur_parent = -1i16;
            for &tok in b.active_tokens() {
                if let Some(nid) = out_tree.insert_or_reuse_node(
                    cur_parent,
                    tok,
                    GRAFT_ORIGIN_NEURAL_MTP,
                    0,
                    MTP_ONLY_SPAN_ORD,
                    max_nodes,
                    max_depth,
                ) {
                    cur_parent = nid;
                } else {
                    break;
                }
            }
        }
        out_tree.finalize_causal_masks();
        return;
    }

    // Stage 2: Direct Suffix Probe vs. Free-Form MTP Fallback
    let mut root_prop = SuffixProposalBuf::empty();
    let root_limits = SuffixQueryLimits {
        max_depth,
        max_branch: cfg.max_root_branch.clamp(1, MAX_GRAFT_BRANCH_DEGREE),
        max_nodes: max_nodes.min(64),
    };
    source.propose_into(prefix_tokens, root_limits, &mut root_prop);

    let suffix_dominant = !root_prop.is_empty() && root_prop.score_q16() >= cfg.tau_score_q16;
    if suffix_dominant {
        out_tree.direct_matched_suffix_len = root_prop.matched_suffix_len() as u8;
        copy_proposal_into_tree(&root_prop, -1, GRAFT_ORIGIN_SUFFIX_ARENA, cfg, out_tree);
    }

    // Insert deduplicated neural MTP branches and track their tree node indices for Stage 3 grafting
    let mut mtp_anchors = [[-1i16; MAX_MTP_LOOKAHEAD_TOKENS]; MAX_MTP_BRANCHES];
    for (bi, b) in sorted_mtp[..mtp_cnt].iter().enumerate() {
        let mut cur_parent = -1i16;
        for (ti, &tok) in b.active_tokens().iter().enumerate() {
            if let Some(nid) = out_tree.insert_or_reuse_node(
                cur_parent,
                tok,
                GRAFT_ORIGIN_NEURAL_MTP,
                0,
                MTP_ONLY_SPAN_ORD,
                max_nodes,
                max_depth,
            ) {
                mtp_anchors[bi][ti] = nid;
                cur_parent = nid;
            } else {
                break;
            }
        }
    }

    // Stage 3: BPE-Healed Lookahead Tree Grafting (`k in {1, 2}`)
    let mut scratch = [0u32; PREFIX_SCRATCH_CAP];
    let tail_keep = prefix_tokens.len().min(64);
    let tail_start = prefix_tokens.len() - tail_keep;
    scratch[..tail_keep].copy_from_slice(&prefix_tokens[tail_start..]);

    let mut graft_prop = SuffixProposalBuf::empty();
    for (bi, b) in sorted_mtp[..mtp_cnt].iter().enumerate() {
        if out_tree.len() >= max_nodes {
            break;
        }
        if b.confidence_q16 < cfg.min_mtp_graft_confidence_q16 {
            continue;
        }
        let max_k = b.active_tokens().len().min(MAX_GRAFT_LOOKAHEAD_K);
        for k in (1..=max_k).rev() {
            let anchor_node = mtp_anchors[bi][k - 1];
            if anchor_node < 0 {
                continue;
            }
            scratch[tail_keep..(tail_keep + k)].copy_from_slice(&b.tokens[..k]);
            let extended_prefix = &scratch[..tail_keep + k];
            let rem_depth = max_depth.saturating_sub(k);
            if rem_depth == 0 {
                continue;
            }
            let graft_limits = SuffixQueryLimits {
                max_depth: rem_depth,
                max_branch: 2,
                max_nodes: (max_nodes - out_tree.len()).min(32),
            };
            source.propose_into(extended_prefix, graft_limits, &mut graft_prop);
            if !graft_prop.is_empty() && graft_prop.score_q16() >= cfg.graft_tau_score_q16 {
                copy_proposal_into_tree(
                    &graft_prop,
                    anchor_node,
                    GRAFT_ORIGIN_HEALED_LOOKAHEAD,
                    cfg,
                    out_tree,
                );
                break;
            }
        }
    }

    // Stage 4: Single-pass topological 128-bit causal attention mask generation
    out_tree.finalize_causal_masks();
}
