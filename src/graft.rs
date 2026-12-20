//! Sub-20 µs `MTP × Lunasense` Healed Lookahead Tree Grafting, `128`-Bit Causal Tree-Attention
//! Mask Synthesizer, and Closed-Loop Dynamic Thinking-MTP Controller (`AdaptiveMtpController`).
//!
//! Combines short-horizon neural Multi-Token Prediction (`0..=4` dynamically scheduled lookahead tokens)
//! with Lunasense's bi-temporal, BPE-healed `u24` [`crate::suffix::SuffixIndex`] and
//! [`StigmergicBlackboard`] ACO + canonical pattern-hash quarantine weights into a single
//! topologically ordered [`GraftedDraftTree`] (`<= 128` nodes).

use crate::blast::BlastRadiusReport;
use crate::dfa::{DEFAULT_BAN_ANTI_ETA, VOCAB_200K_SIZE};
use crate::gate::{
    compute_bayesian_lcb, detect_bug_investigation_intent, detect_novelty_intent,
    detect_override_intent, detect_reasoning_pivot_tail, is_unclosed_thinking_prefix,
    truncate_to_syntactic_boundary,
};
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

/// Maximum neural lookahead prefix depth `k` (`1..=4`) probed for BPE-healed suffix grafting.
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

/// Maximum concurrent adaptive controller sessions retained in [`AdaptiveSessionStore`].
pub const MAX_ADAPTIVE_SESSIONS: usize = 64;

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
            if !p.is_finite() {
                return Err(format!("non-finite MTP probability `{rhs}`"));
            }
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
    /// Optional dynamic minimum matched suffix length override (`0` uses [`crate::GateConfig::min_matched_suffix_tokens`]).
    pub min_matched_suffix_tokens: usize,
}

impl Default for SuffixQueryLimits {
    fn default() -> Self {
        Self {
            max_depth: 16,
            max_branch: 4,
            max_nodes: 64,
            min_matched_suffix_tokens: 0,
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
/// ACO + canonical pattern-hash quarantine weights into a [`SuffixContinuationSource`].
pub struct LunasenseSuffixSource<'a, T: Tokenizer, O: ValidityOracle> {
    /// Underlying Lunasense engine.
    pub engine: &'a LunasenseEngine<T>,
    /// Bi-temporal & verification-tier oracle.
    pub oracle: &'a O,
    /// Optional Stigmergic Blackboard supplying ACO trail & pattern quarantine weights.
    pub blackboard: Option<&'a StigmergicBlackboard>,
    /// User prompt checked by the `< 40 ns` `G4` Override / Bug-Investigation Intent Guards.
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
        if (gcfg.enable_override_intent_guard && detect_override_intent(self.user_prompt))
            || (gcfg.enable_bug_inertia_guard && detect_bug_investigation_intent(self.user_prompt))
        {
            return;
        }
        if query_prefix.len() < 2 {
            return;
        }

        let prefix_decoded = self.engine.tokenizer().decode(query_prefix);
        if is_unclosed_thinking_prefix(&prefix_decoded)
            && detect_reasoning_pivot_tail(&prefix_decoded)
        {
            return;
        }

        let min_sfx = limits
            .min_matched_suffix_tokens
            .max(gcfg.min_matched_suffix_tokens)
            .max(2);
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
        if aco_factor <= 0.0 {
            return;
        }

        let span_ord = (raw.primary_span_id & 0xFFFE) as u16;
        let mut inserted_any = false;
        let mut best_pattern_factor = 0.0_f64;

        for cand in raw.root_candidates.iter().take(limits.max_branch) {
            if out.len() >= limits.max_nodes {
                break;
            }
            let take_depth = cand.chain.len().min(limits.max_depth);
            let raw_chain = &cand.chain[..take_depth];
            let decoded_cand = self.engine.tokenizer().decode(raw_chain);
            let (final_tokens, pat_eta): (Vec<TokenId>, f64) = if gcfg
                .require_syntactic_boundary_in_graft()
            {
                if let Some(closed) = truncate_to_syntactic_boundary(&prefix_decoded, &decoded_cand)
                {
                    let eta = self.blackboard.map_or(0.0, |bb| {
                        bb.pattern_anti_eta_with_prefix(&prefix_decoded, &closed)
                    });
                    if eta >= DEFAULT_BAN_ANTI_ETA {
                        continue;
                    }
                    (self.engine.tokenizer().encode(&closed), eta)
                } else {
                    let eta = self.blackboard.map_or(0.0, |bb| {
                        bb.pattern_anti_eta_with_prefix(&prefix_decoded, &decoded_cand)
                    });
                    if eta >= DEFAULT_BAN_ANTI_ETA {
                        continue;
                    }
                    (raw_chain.to_vec(), eta)
                }
            } else {
                let eta = self.blackboard.map_or(0.0, |bb| {
                    bb.pattern_anti_eta_with_prefix(&prefix_decoded, &decoded_cand)
                });
                if eta >= DEFAULT_BAN_ANTI_ETA {
                    continue;
                }
                (raw_chain.to_vec(), eta)
            };
            if !final_tokens.is_empty() {
                let supp = cand.support_count.min(u16::MAX as u32) as u16;
                if out.push_chain(-1, &final_tokens, supp, span_ord) > 0 {
                    inserted_any = true;
                    best_pattern_factor = best_pattern_factor.max((-pat_eta).exp());
                }
            }
        }

        if inserted_any {
            let effective_conf = (lcb * aco_factor.min(1.0) * best_pattern_factor).clamp(0.0, 1.0);
            let score_q16 = (effective_conf * (Q16_ONE as f64)).round() as u32;
            if score_q16 == 0 {
                out.clear();
            } else {
                out.set_match_meta(raw.matched_suffix_len.min(255) as u8, score_q16);
            }
        }
    }
}

/// Configuration parameters for [`synthesize_healed_mtp_graft`].
#[derive(Clone, Copy, Debug)]
pub struct MtpGraftConfig {
    /// Minimum `Q16` score activating Direct Suffix Dominance on `prefix_tokens` (`> Q16_ONE` disables corpus dominance).
    pub tau_score_q16: u32,
    /// Minimum `Q16` score accepting a Lookahead Tree Graft subtree under `[prefix_tokens, mtp[0..k]]` (`> Q16_ONE` disables lookahead grafting).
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
    /// Optional dynamic override for minimum matched suffix length (`0` uses [`crate::GateConfig::min_matched_suffix_tokens`]).
    pub min_matched_suffix_tokens_override: usize,
    /// Maximum neural MTP lookahead tokens emitted per branch (`0..=4`; `0` suppresses neural MTP drafting).
    pub max_neural_mtp_tokens: usize,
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
            min_matched_suffix_tokens_override: 0,
            max_neural_mtp_tokens: MAX_MTP_LOOKAHEAD_TOKENS,
        }
    }
}

/// Operating regime selected by [`AdaptiveMtpController`] for a decoding step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MtpControlRegime {
    /// High-entropy reasoning pivot or active `<think>` exploration during bug/OOD tasks (`gamma = 0`, corpus quarantined).
    DeepExplore,
    /// Cross-module bug or anti-pheromone suspect zone (`gamma = 0..=2` pure neural MTP only, `0` corpus grafting/push).
    SuspectQuarantine,
    /// Out-of-distribution novel code design (`gamma = 0..=2`, strict `>= 7`-token suffix + `0.96` LCB gate).
    NovelOod,
    /// Deterministic derivation / type-tracing inside `<think>` (`gamma = 1..=2`, cautious `>= 6`-token local graft).
    StructuredTrace,
    /// Post-thinking high-acceptance code emission (`gamma = 1..=4`, full Healed Tree Grafting enabled).
    CommitEmit,
}

impl MtpControlRegime {
    /// Stable snake_case identifier emitted in CLI, HTTP, and MCP JSON telemetry.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeepExplore => "deep_explore",
            Self::SuspectQuarantine => "suspect_quarantine",
            Self::NovelOod => "novel_ood",
            Self::StructuredTrace => "structured_trace",
            Self::CommitEmit => "commit_emit",
        }
    }
}

/// Per-step runtime observation signals fed into [`AdaptiveMtpController::decide`].
#[derive(Clone, Copy, Debug)]
pub struct AdaptiveMtpSignals {
    /// Whether the generation cursor is currently inside an unclosed `<think>` / `<thinking>` block.
    pub in_thinking_block: bool,
    /// Whether the trailing tokens indicate a high-entropy hypothesis pivot (`Wait,`, `しかし、`, `?`).
    pub is_reasoning_pivot: bool,
    /// Optional Top-1 minus Top-2 decoder logit margin (`None` when caller does not expose raw logits).
    pub logit_margin: Option<f32>,
    /// Matched suffix length at the current prefix cursor in [`crate::suffix::SuffixIndex`].
    pub matched_suffix_len: usize,
    /// Whether the current prefix/candidate touches a span or canonical pattern flagged with `anti_eta`.
    pub touches_suspect_span: bool,
}

impl AdaptiveMtpSignals {
    /// Derive [`AdaptiveMtpSignals`] automatically from `prefix_text`, `matched_suffix_len`,
    /// optional decoder `logit_margin`, and `touches_suspect_span`.
    pub fn from_prefix(
        prefix_text: &str,
        matched_suffix_len: usize,
        logit_margin: Option<f32>,
        touches_suspect_span: bool,
    ) -> Self {
        Self {
            in_thinking_block: is_unclosed_thinking_prefix(prefix_text),
            is_reasoning_pivot: detect_reasoning_pivot_tail(prefix_text),
            logit_margin,
            matched_suffix_len,
            touches_suspect_span,
        }
    }
}

/// Concrete per-step dynamic MTP & corpus-grafting schedule computed by [`AdaptiveMtpController`].
#[derive(Clone, Copy, Debug)]
pub struct AdaptiveStepDecision {
    /// Selected operating regime.
    pub regime: MtpControlRegime,
    /// Recommended neural MTP draft depth `gamma_t` (`0..=4`).
    pub recommended_gamma: usize,
    /// Dynamic minimum matched suffix tokens required before corpus proposals may fire.
    pub min_matched_suffix_tokens: usize,
    /// Dynamic minimum Bayesian LCB confidence required for Push-MTP prompt injection.
    pub min_bayesian_lcb: f64,
    /// Whether corpus Push-MTP prompt injection (`draft_for_prefix`) is permitted on this step.
    pub allow_corpus_push_draft: bool,
    /// Current EWMA acceptance rate estimate (`0.0..=1.0`).
    pub ewma_alpha: f64,
    /// Count of OOD suffix misses (`matched_suffix_len < 5`) in the last `8` steps (`0..=8`).
    pub recent_ood_misses: u8,
    /// Synthesized [`MtpGraftConfig`] enforcing `recommended_gamma` and corpus thresholds.
    pub graft_config: MtpGraftConfig,
}

impl AdaptiveStepDecision {
    /// Serialize this step decision into a [`JsonVal`] object for CLI, Daemon, and MCP responses.
    pub fn to_json_val(&self) -> JsonVal {
        let corpus_graft_enabled = self.graft_config.tau_score_q16 <= Q16_ONE;
        JsonVal::Obj(vec![
            (
                "regime".to_string(),
                JsonVal::Str(self.regime.as_str().to_string()),
            ),
            (
                "recommended_gamma".to_string(),
                JsonVal::Num(self.recommended_gamma as f64),
            ),
            (
                "min_matched_suffix_tokens".to_string(),
                JsonVal::Num(self.min_matched_suffix_tokens as f64),
            ),
            (
                "min_bayesian_lcb".to_string(),
                JsonVal::Num(self.min_bayesian_lcb),
            ),
            (
                "allow_corpus_push_draft".to_string(),
                JsonVal::Bool(self.allow_corpus_push_draft),
            ),
            (
                "corpus_graft_enabled".to_string(),
                JsonVal::Bool(corpus_graft_enabled),
            ),
            ("ewma_alpha".to_string(), JsonVal::Num(self.ewma_alpha)),
            (
                "recent_ood_misses".to_string(),
                JsonVal::Num(self.recent_ood_misses as f64),
            ),
        ])
    }
}

/// Closed-loop `< 100 ns` Dynamic Thinking-MTP Controller (`0` heap allocations).
///
/// Prevents speculative latency inversion (`< 1.0x`) and `99.9%`-confidence buggy corpus inertia
/// across large cross-module bug investigations and high-novelty greenfield designs by combining:
/// 1. Macro Blast-Radius & `anti_eta` suspect-prior quarantine,
/// 2. `<think>` reasoning-pivot + decoder logit-margin entropy gating + `8`-step OOD novelty detection,
/// 3. Asymmetric EWMA acceptance-rate hysteresis (`gamma_t in {0, 1, 2, 4}`).
#[derive(Clone, Debug)]
pub struct AdaptiveMtpController {
    ewma_alpha: f64,
    full_accept_streak: u8,
    ood_miss_ring: u8,
    current_gamma: usize,
    blast_affected_symbols: usize,
    blast_affected_files: usize,
    touches_suspect_span: bool,
}

impl Default for AdaptiveMtpController {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveMtpController {
    /// Construct a controller initialized for normal high-throughput emission (`ewma_alpha = 0.80`, `gamma = 4`).
    pub const fn new() -> Self {
        Self {
            ewma_alpha: 0.80,
            full_accept_streak: 0,
            ood_miss_ring: 0,
            current_gamma: MAX_MTP_LOOKAHEAD_TOKENS,
            blast_affected_symbols: 0,
            blast_affected_files: 0,
            touches_suspect_span: false,
        }
    }

    /// Construct a controller pre-seeded from a counterfactual [`BlastRadiusReport`] (`< 150 µs` What-If).
    pub fn with_blast_report(blast: &BlastRadiusReport, touches_suspect_span: bool) -> Self {
        let mut ctrl = Self::new();
        ctrl.set_blast_context(
            blast.affected_symbols.len(),
            blast.affected_files.len(),
            touches_suspect_span || !blast.violated_mucs.is_empty(),
        );
        ctrl
    }

    /// Update macro Blast-Radius caller/file counts and suspect-span flag.
    pub fn set_blast_context(
        &mut self,
        affected_symbols: usize,
        affected_files: usize,
        touches_suspect_span: bool,
    ) {
        self.update_blast_context(
            Some(affected_symbols),
            Some(affected_files),
            Some(touches_suspect_span),
        );
    }

    /// Partially update macro Blast-Radius caller/file counts and/or `touches_suspect_span`,
    /// preserving any field passed as `None` and honoring explicit `Some(false)` suspect resets.
    pub fn update_blast_context(
        &mut self,
        affected_symbols: Option<usize>,
        affected_files: Option<usize>,
        touches_suspect_span: Option<bool>,
    ) {
        if let Some(s) = affected_symbols {
            self.blast_affected_symbols = s;
        }
        if let Some(f) = affected_files {
            self.blast_affected_files = f;
        }
        if let Some(t) = touches_suspect_span {
            self.touches_suspect_span = t;
        }
        if self.is_high_blast_risk() && self.current_gamma > 2 {
            self.current_gamma = 0;
            self.ewma_alpha = self.ewma_alpha.min(0.50);
        }
    }

    /// Override the current EWMA acceptance estimate (`0.0..=1.0`, ignoring non-finite inputs).
    pub fn set_ewma_alpha(&mut self, alpha: f64) {
        if alpha.is_finite() {
            self.ewma_alpha = alpha.clamp(0.0, 1.0);
        }
    }

    /// Current EWMA speculative acceptance rate (`0.0..=1.0`).
    #[inline]
    pub const fn ewma_alpha(&self) -> f64 {
        self.ewma_alpha
    }

    /// Current scheduled neural MTP draft depth `gamma_t` (`0..=4`).
    #[inline]
    pub const fn current_gamma(&self) -> usize {
        self.current_gamma
    }

    /// Number of OOD suffix misses (`matched_suffix_len < 5`) observed in the last `8` steps.
    #[inline]
    pub const fn recent_ood_misses(&self) -> u8 {
        self.ood_miss_ring.count_ones() as u8
    }

    #[inline]
    const fn is_high_blast_risk(&self) -> bool {
        self.blast_affected_files >= 3
            || self.blast_affected_symbols >= 6
            || self.touches_suspect_span
    }

    /// Compute the optimal [`AdaptiveStepDecision`] (`gamma_t`, `tau_t`, and [`MtpGraftConfig`])
    /// for the current decoding step in `< 100 ns` (`0` heap allocations).
    pub fn decide(&mut self, user_prompt: &str, sig: AdaptiveMtpSignals) -> AdaptiveStepDecision {
        let is_miss = sig.matched_suffix_len < 5;
        self.ood_miss_ring = (self.ood_miss_ring << 1) | (is_miss as u8);
        let ood_misses = self.recent_ood_misses();
        let is_novel = ood_misses >= 5 || detect_novelty_intent(user_prompt);
        let is_bug_task = self.is_high_blast_risk()
            || sig.touches_suspect_span
            || detect_bug_investigation_intent(user_prompt)
            || detect_override_intent(user_prompt);

        // Sanitize optional logit margin: NaN / negative infinity fail closed to 0.0 (high entropy).
        let margin = match sig.logit_margin {
            Some(m) if m.is_finite() => m.clamp(0.0, 16.0),
            Some(m) if m == f32::INFINITY => 16.0,
            Some(_) => 0.0,
            None => {
                if sig.is_reasoning_pivot {
                    0.4
                } else if sig.in_thinking_block {
                    1.6
                } else {
                    2.5
                }
            }
        };

        // Regime 1: Deep Explore — immediate gamma = 0 & full corpus quarantine on reasoning pivots,
        // low logit margin (< 1.15), or active `<think>` during bug/OOD tasks unless margin is high.
        if sig.is_reasoning_pivot
            || margin < 1.15
            || (sig.in_thinking_block && (is_bug_task || is_novel) && margin < 2.30)
        {
            self.current_gamma = 0;
            self.full_accept_streak = 0;
            return AdaptiveStepDecision {
                regime: MtpControlRegime::DeepExplore,
                recommended_gamma: 0,
                min_matched_suffix_tokens: 12,
                min_bayesian_lcb: 1.0,
                allow_corpus_push_draft: false,
                ewma_alpha: self.ewma_alpha,
                recent_ood_misses: ood_misses,
                graft_config: MtpGraftConfig {
                    tau_score_q16: Q16_ONE + 1,
                    graft_tau_score_q16: Q16_ONE + 1,
                    min_mtp_graft_confidence_q16: Q16_ONE + 1,
                    max_nodes: 1,
                    max_total_depth: 1,
                    max_root_branch: 1,
                    min_matched_suffix_tokens_override: 12,
                    max_neural_mtp_tokens: 0,
                    ..MtpGraftConfig::default()
                },
            };
        }

        // Regime 2: Suspect Quarantine — cross-module bug / anti_eta / breaking redesign:
        // hard-block all corpus Push-Draft & Suffix Grafting (`tau > Q16_ONE`), allowing only
        // cautious pure Neural MTP (`gamma in 0..=2`) during post-thinking code emission.
        if is_bug_task {
            let gamma = if !sig.in_thinking_block && margin >= 2.0 && self.ewma_alpha >= 0.55 {
                2
            } else if !sig.in_thinking_block && margin >= 1.6 && self.ewma_alpha >= 0.40 {
                1
            } else {
                0
            };
            self.current_gamma = gamma;
            return AdaptiveStepDecision {
                regime: MtpControlRegime::SuspectQuarantine,
                recommended_gamma: gamma,
                min_matched_suffix_tokens: 12,
                min_bayesian_lcb: 1.0,
                allow_corpus_push_draft: false,
                ewma_alpha: self.ewma_alpha,
                recent_ood_misses: ood_misses,
                graft_config: MtpGraftConfig {
                    tau_score_q16: Q16_ONE + 1,
                    graft_tau_score_q16: Q16_ONE + 1,
                    min_mtp_graft_confidence_q16: Q16_ONE + 1,
                    max_nodes: 8,
                    max_total_depth: gamma.max(1),
                    max_root_branch: 2,
                    min_matched_suffix_tokens_override: 12,
                    max_neural_mtp_tokens: gamma,
                    ..MtpGraftConfig::default()
                },
            };
        }

        // Regime 3: Novel OOD Design — suppress short 4-token coincidental syntax hijacks;
        // require >= 7 matched suffix tokens + 0.96 Q16 score before grafting any corpus span.
        if is_novel {
            let gamma = if !sig.in_thinking_block && self.ewma_alpha >= 0.58 && margin >= 2.0 {
                2
            } else if self.ewma_alpha >= 0.45 && margin >= 1.5 {
                1
            } else {
                0
            };
            self.current_gamma = gamma;
            let allow_long_exact_graft = gamma > 0 && sig.matched_suffix_len >= 7;
            let tau_q16 = if allow_long_exact_graft {
                62_914 // ~0.96
            } else {
                Q16_ONE + 1
            };
            return AdaptiveStepDecision {
                regime: MtpControlRegime::NovelOod,
                recommended_gamma: gamma,
                min_matched_suffix_tokens: 7,
                min_bayesian_lcb: 0.96,
                allow_corpus_push_draft: false,
                ewma_alpha: self.ewma_alpha,
                recent_ood_misses: ood_misses,
                graft_config: MtpGraftConfig {
                    tau_score_q16: tau_q16,
                    graft_tau_score_q16: tau_q16,
                    min_mtp_graft_confidence_q16: if allow_long_exact_graft {
                        52_428
                    } else {
                        Q16_ONE + 1
                    },
                    max_nodes: if allow_long_exact_graft { 16 } else { 8 },
                    max_total_depth: if allow_long_exact_graft {
                        6
                    } else {
                        gamma.max(1)
                    },
                    max_root_branch: 2,
                    min_matched_suffix_tokens_override: 7,
                    max_neural_mtp_tokens: gamma,
                    ..MtpGraftConfig::default()
                },
            };
        }

        // Regime 4: Structured Trace inside `<think>` — deterministic derivation / type trace
        if sig.in_thinking_block {
            let gamma = if self.ewma_alpha >= 0.65 && margin >= 2.1 {
                2
            } else if self.ewma_alpha >= 0.48 {
                1
            } else {
                0
            };
            self.current_gamma = gamma;
            let tau_q16 = if gamma > 0 { 58_982 } else { Q16_ONE + 1 };
            return AdaptiveStepDecision {
                regime: MtpControlRegime::StructuredTrace,
                recommended_gamma: gamma,
                min_matched_suffix_tokens: 6,
                min_bayesian_lcb: 0.92,
                allow_corpus_push_draft: false,
                ewma_alpha: self.ewma_alpha,
                recent_ood_misses: ood_misses,
                graft_config: MtpGraftConfig {
                    tau_score_q16: tau_q16,
                    graft_tau_score_q16: tau_q16,
                    min_mtp_graft_confidence_q16: if gamma > 0 { 45_875 } else { Q16_ONE + 1 },
                    max_nodes: 16,
                    max_total_depth: if gamma > 0 { 6 } else { 1 },
                    max_root_branch: 2,
                    min_matched_suffix_tokens_override: 6,
                    max_neural_mtp_tokens: gamma,
                    ..MtpGraftConfig::default()
                },
            };
        }

        // Regime 5: Commit Emit — full speculative speed (`gamma = 4` + Healed Tree Grafting)
        let gamma = if self.current_gamma == 0 {
            if self.ewma_alpha >= 0.65 {
                4
            } else if self.ewma_alpha >= 0.45 {
                2
            } else {
                1
            }
        } else {
            self.current_gamma.min(MAX_MTP_LOOKAHEAD_TOKENS)
        };
        self.current_gamma = gamma;
        let full_graft = self.ewma_alpha >= 0.68;
        AdaptiveStepDecision {
            regime: MtpControlRegime::CommitEmit,
            recommended_gamma: gamma,
            min_matched_suffix_tokens: if full_graft { 4 } else { 5 },
            min_bayesian_lcb: if full_graft { 0.80 } else { 0.88 },
            allow_corpus_push_draft: full_graft,
            ewma_alpha: self.ewma_alpha,
            recent_ood_misses: ood_misses,
            graft_config: MtpGraftConfig {
                tau_score_q16: if full_graft {
                    DEFAULT_TAU_SCORE_Q16
                } else {
                    52_428
                },
                graft_tau_score_q16: if full_graft {
                    DEFAULT_TAU_SCORE_Q16
                } else {
                    52_428
                },
                min_mtp_graft_confidence_q16: DEFAULT_MIN_MTP_GRAFT_CONFIDENCE_Q16,
                max_nodes: if full_graft { 64 } else { 24 },
                max_total_depth: if full_graft { 16 } else { 8 },
                max_root_branch: if full_graft { 8 } else { 4 },
                min_matched_suffix_tokens_override: if full_graft { 4 } else { 5 },
                max_neural_mtp_tokens: gamma,
                ..MtpGraftConfig::default()
            },
        }
    }

    /// Feed back verification outcome `(proposed_gamma, accepted_tokens)` from the target model
    /// to update `ewma_alpha` and asymmetric hysteresis depth `current_gamma`.
    pub fn record_acceptance(&mut self, proposed_gamma: usize, accepted_tokens: usize) {
        if proposed_gamma == 0 {
            return;
        }
        let clamped_acc = accepted_tokens.min(proposed_gamma);
        let step_rate = (clamped_acc as f64) / (proposed_gamma as f64);
        self.ewma_alpha = (0.78 * self.ewma_alpha + 0.22 * step_rate).clamp(0.0, 1.0);
        if clamped_acc == proposed_gamma {
            self.full_accept_streak = self.full_accept_streak.saturating_add(1);
            if self.full_accept_streak >= 2 {
                self.current_gamma = match self.current_gamma {
                    0 => 1,
                    1 => 2,
                    _ => MAX_MTP_LOOKAHEAD_TOKENS,
                };
            }
        } else {
            self.full_accept_streak = 0;
            if self.ewma_alpha < 0.45 || clamped_acc == 0 {
                self.current_gamma = match self.current_gamma {
                    4 | 3 => 2,
                    2 => 1,
                    _ => 0,
                };
            }
        }
    }
}

/// Bounded LRU session table (`<= 64` sessions, `const fn new()`) isolating per-agent
/// [`AdaptiveMtpController`] state in [`crate::DaemonState`] and [`crate::McpServer`].
#[derive(Debug, Default)]
pub struct AdaptiveSessionStore {
    entries: Vec<(String, AdaptiveMtpController)>,
}

impl AdaptiveSessionStore {
    /// Construct an empty [`AdaptiveSessionStore`] (`const fn` for static/const server initialization).
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Number of active tracked sessions (`0..=MAX_ADAPTIVE_SESSIONS`).
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no sessions are currently stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Access or create the [`AdaptiveMtpController`] for `session_id`, refreshing its LRU position
    /// and evicting the least-recently-used entry when [`MAX_ADAPTIVE_SESSIONS`] is reached.
    pub fn with_session<R, F: FnOnce(&mut AdaptiveMtpController) -> R>(
        &mut self,
        session_id: &str,
        f: F,
    ) -> R {
        let key = if session_id.trim().is_empty() {
            "default"
        } else {
            session_id.trim()
        };
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == key) {
            let mut item = self.entries.remove(pos);
            let out = f(&mut item.1);
            self.entries.push(item);
            return out;
        }
        if self.entries.len() >= MAX_ADAPTIVE_SESSIONS {
            self.entries.remove(0);
        }
        let mut ctrl = AdaptiveMtpController::new();
        let out = f(&mut ctrl);
        self.entries.push((key.to_string(), ctrl));
        out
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
    let neural_cap = cfg.max_neural_mtp_tokens.min(MAX_MTP_LOOKAHEAD_TOKENS);

    // Sort valid MTP branches by descending Q16 confidence (bounded stack array, 0 heap allocs)
    let mut sorted_mtp = [MtpLookaheadBranch::default(); MAX_MTP_BRANCHES];
    let mut mtp_cnt = 0usize;
    if neural_cap > 0 {
        for b in mtp_branches.iter().take(MAX_MTP_BRANCHES) {
            if b.is_valid()
                && b.active_tokens()[..b.active_tokens().len().min(neural_cap)]
                    .iter()
                    .all(|&t| t <= cfg.max_valid_token_id)
            {
                sorted_mtp[mtp_cnt] = *b;
                mtp_cnt += 1;
            }
        }
        sorted_mtp[..mtp_cnt].sort_unstable_by_key(|a| std::cmp::Reverse(a.confidence_q16));
    }

    // Stage 1: G4 Override / Bug-Investigation Fast-Exit (< 40 ns) -> 100% pure neural MTP fallback
    if detect_override_intent(user_prompt) || detect_bug_investigation_intent(user_prompt) {
        if neural_cap > 0 {
            for b in &sorted_mtp[..mtp_cnt] {
                let active = b.active_tokens();
                let take = active.len().min(neural_cap);
                let mut cur_parent = -1i16;
                for &tok in &active[..take] {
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
        }
        out_tree.finalize_causal_masks();
        return;
    }

    // Stage 2: Direct Suffix Probe vs. Free-Form MTP Fallback
    if cfg.tau_score_q16 <= Q16_ONE {
        let mut root_prop = SuffixProposalBuf::empty();
        let root_limits = SuffixQueryLimits {
            max_depth,
            max_branch: cfg.max_root_branch.clamp(1, MAX_GRAFT_BRANCH_DEGREE),
            max_nodes: max_nodes.min(64),
            min_matched_suffix_tokens: cfg.min_matched_suffix_tokens_override,
        };
        source.propose_into(prefix_tokens, root_limits, &mut root_prop);

        let suffix_dominant = !root_prop.is_empty() && root_prop.score_q16() >= cfg.tau_score_q16;
        if suffix_dominant {
            out_tree.direct_matched_suffix_len = root_prop.matched_suffix_len() as u8;
            copy_proposal_into_tree(&root_prop, -1, GRAFT_ORIGIN_SUFFIX_ARENA, cfg, out_tree);
        }
    }

    if neural_cap == 0 {
        out_tree.finalize_causal_masks();
        return;
    }

    // Insert deduplicated neural MTP branches and track their tree node indices for Stage 3 grafting
    let mut mtp_anchors = [[-1i16; MAX_MTP_LOOKAHEAD_TOKENS]; MAX_MTP_BRANCHES];
    for (bi, b) in sorted_mtp[..mtp_cnt].iter().enumerate() {
        let active = b.active_tokens();
        let take = active.len().min(neural_cap);
        let mut cur_parent = -1i16;
        for (ti, &tok) in active[..take].iter().enumerate() {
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

    // Stage 3: BPE-Healed Lookahead Tree Grafting (`k in 1..=neural_cap`)
    if cfg.graft_tau_score_q16 <= Q16_ONE && cfg.min_mtp_graft_confidence_q16 <= Q16_ONE {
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
            let max_k = b
                .active_tokens()
                .len()
                .min(neural_cap)
                .min(MAX_GRAFT_LOOKAHEAD_K);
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
                    min_matched_suffix_tokens: cfg.min_matched_suffix_tokens_override,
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
    }

    // Stage 4: Single-pass topological 128-bit causal attention mask generation
    out_tree.finalize_causal_masks();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_controller_switches_regimes_and_handles_nan_safely() {
        let mut ctrl = AdaptiveMtpController::new();

        // NaN logit margin fails closed to DeepExplore (`gamma = 0`, corpus disabled)
        let nan_dec = ctrl.decide(
            "Implement helper",
            AdaptiveMtpSignals {
                in_thinking_block: true,
                is_reasoning_pivot: false,
                logit_margin: Some(f32::NAN),
                matched_suffix_len: 8,
                touches_suspect_span: false,
            },
        );
        assert_eq!(nan_dec.regime, MtpControlRegime::DeepExplore);
        assert_eq!(nan_dec.recommended_gamma, 0);
        assert!(!nan_dec.allow_corpus_push_draft);
        assert!(nan_dec.graft_config.tau_score_q16 > Q16_ONE);

        // Cross-module high Blast-Radius selects SuspectQuarantine (`0` corpus graft, cautious neural MTP)
        ctrl.set_blast_context(14, 14, true);
        let bug_dec = ctrl.decide(
            "Update slot acquisition",
            AdaptiveMtpSignals {
                in_thinking_block: false,
                is_reasoning_pivot: false,
                logit_margin: Some(2.4),
                matched_suffix_len: 8,
                touches_suspect_span: true,
            },
        );
        assert_eq!(bug_dec.regime, MtpControlRegime::SuspectQuarantine);
        assert!(!bug_dec.allow_corpus_push_draft);
        assert!(bug_dec.graft_config.tau_score_q16 > Q16_ONE);

        // Clear blast context and verify OOD novelty detection after 5 short-suffix misses
        let mut novel_ctrl = AdaptiveMtpController::new();
        for _ in 0..5 {
            let _ = novel_ctrl.decide(
                "Implement router",
                AdaptiveMtpSignals {
                    in_thinking_block: false,
                    is_reasoning_pivot: false,
                    logit_margin: Some(2.2),
                    matched_suffix_len: 2,
                    touches_suspect_span: false,
                },
            );
        }
        let ood_dec = novel_ctrl.decide(
            "Implement router",
            AdaptiveMtpSignals {
                in_thinking_block: false,
                is_reasoning_pivot: false,
                logit_margin: Some(2.2),
                matched_suffix_len: 4,
                touches_suspect_span: false,
            },
        );
        assert_eq!(ood_dec.regime, MtpControlRegime::NovelOod);
        assert_eq!(ood_dec.min_matched_suffix_tokens, 7);
        assert!(!ood_dec.allow_corpus_push_draft);
    }

    #[test]
    fn adaptive_session_store_enforces_lru_cap() {
        let mut store = AdaptiveSessionStore::new();
        for i in 0..(MAX_ADAPTIVE_SESSIONS + 10) {
            let sid = format!("agent-{i}");
            store.with_session(&sid, |c| c.record_acceptance(4, 4));
        }
        assert_eq!(store.len(), MAX_ADAPTIVE_SESSIONS);
    }
}
