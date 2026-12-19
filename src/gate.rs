//! Safety Gate (`G4`: Dirichlet/Bayesian LCB + Zero-Alloc Override-Intent Detector +
//! Multi-Language Syntactic Boundary Closure + Prefix-Cache-Safe Tail Framing).

use crate::suffix::{RawDraftResult, Q16_ONE};

/// Configuration for [`SafetyGate`].
#[derive(Clone, Debug)]
pub struct GateConfig {
    /// Minimum matched suffix tokens required to fire (`>= 2`, default `4`).
    pub min_matched_suffix_tokens: usize,
    /// Base Dirichlet prior weight `alpha_0` penalizing single-sample short matches (default `2.0`).
    pub bayesian_prior_alpha0: f64,
    /// Minimum Dirichlet Lower-Confidence-Bound probability `p_LCB` (`0.0..=1.0`, default `0.80`).
    pub min_bayesian_lcb: f64,
    /// Require syntactic bracket/statement closure (`;`, `)`, `}`, `]`, `\n`) and drop dangling cuts.
    pub require_syntactic_closure: bool,
    /// Automatically passthrough (`None`) when the user prompt requests an intentional breaking redesign.
    pub enable_override_intent_guard: bool,
    /// Enable 1-Token BPE Subword Boundary Healing.
    pub enable_bpe_healing: bool,
}

impl GateConfig {
    /// Whether grafted suffix subtrees should truncate to balanced syntactic boundaries.
    #[inline]
    pub const fn require_syntactic_boundary_in_graft(&self) -> bool {
        self.require_syntactic_closure
    }
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            min_matched_suffix_tokens: 4,
            bayesian_prior_alpha0: 2.0,
            min_bayesian_lcb: 0.80,
            require_syntactic_closure: true,
            enable_override_intent_guard: true,
            enable_bpe_healing: true,
        }
    }
}

/// Disposition returned by [`SafetyGate::evaluate`].
#[derive(Clone, Debug, PartialEq)]
pub enum GateDecision {
    /// Safe, syntactically closed draft continuation approved for Push-MTP injection.
    Fire {
        /// Clean syntactically closed continuation text (appended to `prefix_text`).
        continuation: String,
        /// Full combined `prefix_text + continuation` reference line.
        full_reference: String,
        /// Computed Bayesian LCB confidence score (`0.0..=1.0`).
        bayesian_lcb: f64,
        /// Matched suffix token length.
        matched_suffix_len: usize,
        /// Whether 1-Token BPE Healing was used.
        used_bpe_healing: bool,
    },
    /// Suppressed (`passthrough` — 0 tokens injected so cloud model runs unmodified).
    Passthrough {
        /// Machine-readable reason for passthrough.
        reason: &'static str,
    },
}

/// Compute Dirichlet / Bayesian Lower-Confidence-Bound (`p_LCB`) probability:
/// `p_LCB(k, n, p) = k / (n + alpha_0 * 2^{-(p - 2)})`.
#[inline]
pub fn compute_bayesian_lcb(
    root_top_prob_q16: u32,
    active_match_count: u32,
    matched_suffix_len: usize,
    alpha0: f64,
) -> f64 {
    let n = active_match_count as f64;
    if n <= 0.0 {
        return 0.0;
    }
    let p_emp = (root_top_prob_q16 as f64) / (Q16_ONE as f64);
    let top_k = p_emp * n;
    let exponent = (matched_suffix_len.max(2) as i32 - 2).min(10);
    let prior = alpha0 / 2.0_f64.powi(exponent);
    top_k / (n + prior)
}

#[inline]
fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - needle_lower.len();
    let mut i = 0usize;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first {
            let mut j = 1usize;
            while j < needle_lower.len() && haystack[i + j].to_ascii_lowercase() == needle_lower[j]
            {
                j += 1;
            }
            if j == needle_lower.len() {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Zero-allocation, zero-LLM Override / Breaking-Redesign Intent Detector (`< 30 ns`, 0 heap allocs).
///
/// Safe for lock-free multi-threaded Swarm execution with zero allocator contention.
pub fn detect_override_intent(user_prompt: &str) -> bool {
    if user_prompt.is_empty() {
        return false;
    }
    const EN_MARKERS: &[&[u8]] = &[
        b"breaking change",
        b"deprecate ",
        b"redesign ",
        b"replace argument",
        b"remove parameter",
        b"change signature",
        b"change return type",
        b"upgrade to v3",
        b"migrate to v3",
        b"new schema v3",
    ];
    const JA_MARKERS: &[&str] = &[
        "破壊的変更",
        "破壊的シグネチャ変更",
        "廃止し",
        "廃止して",
        "新規設計",
        "別方式に書き換え",
        "v3へ移行",
        "v3スキーマを新設",
        "引数を変更",
        "戻り値型を変更",
    ];
    let hb = user_prompt.as_bytes();
    for &m in EN_MARKERS {
        if contains_ascii_case_insensitive(hb, m) {
            return true;
        }
    }
    if !user_prompt.is_ascii() {
        for &m in JA_MARKERS {
            if user_prompt.contains(m) {
                return true;
            }
        }
    }
    false
}

/// Truncate `draft_str` (following `prefix_str`) to the last balanced syntactic boundary
/// (`;`, top-level `\n`, signature header before `{`, or outer closing `)` / `}` / `]`) where
/// `()`, `{}`, `[]`, and generic `<>` depths return to `0`. Returns `None` if no closed
/// syntactic boundary is reached.
pub fn truncate_to_syntactic_boundary(prefix_str: &str, draft_str: &str) -> Option<String> {
    if draft_str.is_empty() {
        return None;
    }

    let mut paren: i32 = 0;
    let mut brace: i32 = 0;
    let mut bracket: i32 = 0;
    let mut angle: i32 = 0;
    let mut prev_dash = false;

    for ch in prefix_str.chars() {
        match ch {
            '(' => paren += 1,
            ')' => paren = (paren - 1).max(0),
            '{' => brace += 1,
            '}' => brace = (brace - 1).max(0),
            '[' => bracket += 1,
            ']' => bracket = (bracket - 1).max(0),
            '<' => angle += 1,
            '>' if !prev_dash => angle = (angle - 1).max(0),
            _ => {}
        }
        prev_dash = ch == '-';
    }

    let mut last_cut: Option<usize> = None;
    for (idx, ch) in draft_str.char_indices() {
        let after = idx + ch.len_utf8();
        match ch {
            '(' => paren += 1,
            ')' => {
                paren = (paren - 1).max(0);
                if paren == 0 && brace == 0 && bracket == 0 && angle == 0 {
                    last_cut = Some(after);
                }
            }
            '{' => {
                if paren == 0 && brace == 0 && bracket == 0 && angle == 0 && idx > 0 {
                    last_cut = Some(idx);
                }
                brace += 1;
            }
            '}' => {
                brace = (brace - 1).max(0);
                if paren == 0 && brace == 0 && bracket == 0 && angle == 0 {
                    last_cut = Some(after);
                }
            }
            '[' => bracket += 1,
            ']' => {
                bracket = (bracket - 1).max(0);
                if paren == 0 && brace == 0 && bracket == 0 && angle == 0 {
                    last_cut = Some(after);
                }
            }
            '<' => angle += 1,
            '>' if !prev_dash => {
                angle = (angle - 1).max(0);
            }
            ';' if paren == 0 && brace == 0 && bracket == 0 && angle == 0 => {
                last_cut = Some(after);
            }
            '\n' if paren == 0 && brace == 0 && bracket == 0 && angle == 0 => {
                last_cut = Some(after);
            }
            _ => {}
        }
        prev_dash = ch == '-';
    }

    let cut = last_cut?;
    let trimmed = draft_str[..cut].trim_end();
    if trimmed.trim().len() < 6 {
        return None;
    }
    Some(trimmed.to_string())
}

/// Format approved reference continuations as a **Prefix-Cache-Safe, Non-Coercive Tail Block**.
pub fn format_tail_push(user_message: &str, references: &[String]) -> String {
    if references.is_empty() {
        return user_message.to_string();
    }
    let mut out = String::with_capacity(user_message.len() + 220 + references.len() * 80);
    out.push_str(user_message);
    if !user_message.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(
        "\n[Lunasense Verified Active Baseline — Reference for unmodified APIs/schemas only; explicit user redesign or breaking-change instructions always supersede this baseline]\n",
    );
    for r in references {
        out.push_str("- `");
        out.push_str(r.trim());
        out.push_str("`\n");
    }
    out
}

/// Stateless safety gate evaluator combining `G4` guardrails.
#[derive(Clone, Debug, Default)]
pub struct SafetyGate {
    cfg: GateConfig,
}

impl SafetyGate {
    /// Construct a [`SafetyGate`] with explicit [`GateConfig`].
    pub const fn new(cfg: GateConfig) -> Self {
        Self { cfg }
    }

    /// Access active configuration.
    pub const fn config(&self) -> &GateConfig {
        &self.cfg
    }

    /// Evaluate a [`RawDraftResult`] and decoded draft text against all `G4` guardrails.
    pub fn evaluate(
        &self,
        user_prompt: &str,
        prefix_text: &str,
        raw: &RawDraftResult,
        decoded_draft: &str,
    ) -> GateDecision {
        if self.cfg.enable_override_intent_guard && detect_override_intent(user_prompt) {
            return GateDecision::Passthrough {
                reason: "override_intent_detected",
            };
        }
        if raw.active_match_count == 0 || decoded_draft.is_empty() {
            return GateDecision::Passthrough { reason: "no_match" };
        }
        if raw.matched_suffix_len < self.cfg.min_matched_suffix_tokens {
            return GateDecision::Passthrough {
                reason: "suffix_too_short",
            };
        }

        let lcb = compute_bayesian_lcb(
            raw.root_top_prob_q16,
            raw.active_match_count,
            raw.matched_suffix_len,
            self.cfg.bayesian_prior_alpha0,
        );
        if lcb < self.cfg.min_bayesian_lcb {
            return GateDecision::Passthrough {
                reason: "below_bayesian_lcb",
            };
        }

        let continuation = if self.cfg.require_syntactic_closure {
            match truncate_to_syntactic_boundary(prefix_text, decoded_draft) {
                Some(closed) => closed,
                None => {
                    return GateDecision::Passthrough {
                        reason: "unclosed_syntax_dangling",
                    };
                }
            }
        } else {
            decoded_draft.to_string()
        };

        let full_reference = format!("{prefix_text}{continuation}");
        GateDecision::Fire {
            continuation,
            full_reference,
            bayesian_lcb: lcb,
            matched_suffix_len: raw.matched_suffix_len,
            used_bpe_healing: raw.used_bpe_healing,
        }
    }
}
