//! Safety Gate (`G4`: Dirichlet/Bayesian LCB + Zero-Alloc Override/Bug/Novelty Intent &
//! `<think>` Reasoning-Pivot Detectors + Multi-Language Syntactic Boundary Closure +
//! Prefix-Cache-Safe Tail Framing).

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
    /// Automatically quarantine Push-MTP corpus injection when investigating bugs, panics, or deadlocks
    /// so repeated buggy idioms cannot anchor root-cause reasoning (`default: true`).
    pub enable_bug_inertia_guard: bool,
    /// Suppress Push-MTP corpus prompt injection while `prefix_text` is inside an unclosed
    /// `<think>` / `<thinking>` reasoning block (`default: true`).
    pub suppress_in_thinking_block: bool,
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
            enable_bug_inertia_guard: true,
            suppress_in_thinking_block: true,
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
const fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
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

/// Word-boundary-safe ASCII case-insensitive phrase matcher (`0` heap allocations).
///
/// Ensures both start and end boundaries of `needle_lower` do not split an ASCII identifier
/// (`[A-Za-z0-9_]`), so `"bug"` matches `"fix bug"` or `"(bug)"` without matching `"debug"` or `"bug_id"`.
#[inline]
fn contains_ascii_word_phrase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - needle_lower.len();
    let check_left = is_ascii_word_byte(first);
    let check_right = is_ascii_word_byte(needle_lower[needle_lower.len() - 1]);
    let mut i = 0usize;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first
            && (!check_left || i == 0 || !is_ascii_word_byte(haystack[i - 1]))
        {
            let mut j = 1usize;
            while j < needle_lower.len() && haystack[i + j].to_ascii_lowercase() == needle_lower[j]
            {
                j += 1;
            }
            if j == needle_lower.len() {
                let end = i + needle_lower.len();
                if !check_right || end == haystack.len() || !is_ascii_word_byte(haystack[end]) {
                    return true;
                }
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

/// Zero-allocation Bug / Root-Cause Investigation Intent Detector (`< 40 ns`, 0 heap allocs).
///
/// Detects defect diagnosis and systemic bug-fix prompts so high-frequency buggy corpus idioms
/// cannot force false confidence (`p_LCB -> 1.0`) during root-cause analysis or cross-module fixes.
pub fn detect_bug_investigation_intent(user_prompt: &str) -> bool {
    if user_prompt.is_empty() {
        return false;
    }
    const EN_WORD_PHRASES: &[&[u8]] = &[
        b"bug",
        b"bugs",
        b"deadlock",
        b"deadlocks",
        b"race condition",
        b"data race",
        b"off-by-one",
        b"out-of-bounds",
        b"out of bounds",
        b"memory leak",
        b"use-after-free",
        b"segfault",
        b"panic",
        b"panics",
        b"regression",
        b"root cause",
        b"data corruption",
    ];
    const JA_MARKERS: &[&str] = &[
        "バグ",
        "デッドロック",
        "競合状態",
        "データ競合",
        "パニック",
        "範囲外アクセス",
        "範囲外",
        "メモリリーク",
        "不具合",
        "原因を特定",
        "原因調査",
        "デグレ",
    ];
    let hb = user_prompt.as_bytes();
    for &phrase in EN_WORD_PHRASES {
        if contains_ascii_word_phrase(hb, phrase) {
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

/// Zero-allocation Greenfield / High-Novelty Architecture Intent Detector (`< 40 ns`, 0 heap allocs).
///
/// Signals that the user is designing unseen algorithms or greenfield modules where short `4`-token
/// corpus matches are likely coincidental syntax collisions.
pub fn detect_novelty_intent(user_prompt: &str) -> bool {
    if user_prompt.is_empty() {
        return false;
    }
    const EN_WORD_PHRASES: &[&[u8]] = &[
        b"from scratch",
        b"novel algorithm",
        b"novel architecture",
        b"new architecture",
        b"brand new",
        b"brand-new",
        b"greenfield",
    ];
    const JA_MARKERS: &[&str] = &[
        "ゼロから",
        "フルスクラッチ",
        "スクラッチで",
        "新規アーキテクチャ",
        "新規アルゴリズム",
        "新規ルータ",
        "新しい方式",
    ];
    let hb = user_prompt.as_bytes();
    for &phrase in EN_WORD_PHRASES {
        if contains_ascii_word_phrase(hb, phrase) {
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

#[inline]
fn is_line_start_whitespace_only(bytes: &[u8], tag_pos: usize) -> bool {
    let mut k = tag_pos;
    while k > 0 {
        let prev = bytes[k - 1];
        if prev == b'\n' || prev == b'\r' {
            return true;
        }
        if prev != b' ' && prev != b'\t' {
            return false;
        }
        k -= 1;
    }
    true
}

#[inline]
fn match_ascii_tag_at(bytes: &[u8], pos: usize, tag_lower: &[u8]) -> Option<usize> {
    let end = pos.checked_add(tag_lower.len())?;
    if end > bytes.len() {
        return None;
    }
    let mut i = 0usize;
    while i < tag_lower.len() {
        if bytes[pos + i].to_ascii_lowercase() != tag_lower[i] {
            return None;
        }
        i += 1;
    }
    Some(end)
}

/// Scan sequential line-leading `<think>` / `<thinking>` blocks and return
/// `(in_unclosed_thinking_block, active_segment_start_byte)`.
///
/// Once an open `<think>` block is closed by `</think>` / `</thinking>`, `active_segment_start_byte`
/// advances strictly past that closing tag so words inside finished thinking blocks never leak into
/// post-thinking code emission pivot checks.
/// Scan a single-line Rust character literal at `pos` (`'x'`, `'\n'`, `'\''`, `'\x7f'`, `'\u{...}'`),
/// returning the byte index immediately past the closing `'`. Returns `None` for lifetimes (`'a`) or tags (`'</think>'`).
fn scan_inline_char_literal_bytes(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'\'') {
        return None;
    }
    let next = *bytes.get(pos + 1)?;
    if next == b'\n' || next == b'\r' || next == b'\'' {
        return None;
    }
    if next == b'\\' {
        let esc_b = *bytes.get(pos + 2)?;
        if esc_b == b'\n' || esc_b == b'\r' {
            return None;
        }
        if esc_b == b'u' && bytes.get(pos + 3) == Some(&b'{') {
            let mut j = pos + 4;
            while j < bytes.len() && j <= pos + 10 && bytes[j] != b'}' {
                if !bytes[j].is_ascii_hexdigit() && bytes[j] != b'_' {
                    return None;
                }
                j += 1;
            }
            if bytes.get(j) == Some(&b'}') && bytes.get(j + 1) == Some(&b'\'') {
                return Some(j + 2);
            }
            return None;
        }
        if esc_b == b'x' {
            if bytes.get(pos + 3).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(pos + 4).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(pos + 5) == Some(&b'\'')
            {
                return Some(pos + 6);
            }
            return None;
        }
        if bytes.get(pos + 3) == Some(&b'\'') {
            return Some(pos + 4);
        }
        None
    } else {
        let clen = if next < 0x80 {
            1
        } else if (next & 0xE0) == 0xC0 {
            2
        } else if (next & 0xF0) == 0xE0 {
            3
        } else {
            4
        };
        let close_pos = pos + 1 + clen;
        if bytes.get(close_pos) == Some(&b'\'') {
            Some(close_pos + 1)
        } else {
            None
        }
    }
}

/// Scan a Rust lifetime token (`'a.`, `<'a>`, `&'a str`, `'_`, `'static`, `lifetime 'a`) at `pos`
/// using explicit Rust/prose lifetime cues so ordinary single-quoted phrases (`'if </think> appears'`)
/// are never skipped as lifetimes.
fn scan_inline_rust_lifetime_bytes(bytes: &[u8], line_start: usize, pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'\'') {
        return None;
    }
    let first = *bytes.get(pos + 1)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut end = pos + 2;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    if bytes.get(end) == Some(&b'\'') {
        return None;
    }
    let ident = &bytes[pos + 1..end];
    let prev = if pos > line_start { bytes[pos - 1] } else { 0 };
    let next = bytes.get(end).copied().unwrap_or(0);
    let lifetime_prefix = matches!(prev, b'<' | b'&' | b'+' | b':');
    let lifetime_suffix = matches!(next, b'.' | b',' | b')' | b':' | b';' | b'>' | b']' | b'}');
    let preceded_by_lifetime_word = (pos >= line_start + 9
        && bytes[pos - 9..pos].eq_ignore_ascii_case(b"lifetime "))
        || (pos >= line_start + 10 && bytes[pos - 10..pos].eq_ignore_ascii_case(b"lifetimes "));
    if lifetime_prefix
        || lifetime_suffix
        || preceded_by_lifetime_word
        || ident == b"_"
        || ident == b"static"
    {
        return Some(end);
    }
    None
}

/// Returns `true` when the tag `bytes[tag_start..tag_end]` lies inside a closed inline quote pair
/// (`"..."`, `'...'`, or `` `...` ``) on the same line (e.g. `"</think>"` or `'</think>'`),
/// while returning `false` for closed quotes (`<think>Use "ready"</think>`), nested quotes (`'"'`),
/// English apostrophes (`Don't`, `users'`), and Rust lifetimes (`'a`, `<'a>`, `&'a str`).
#[inline]
fn is_right_attached_single_quote_opener(bytes: &[u8], bound_start: usize, pos: usize) -> bool {
    let prev_is_open_or_ws = pos == bound_start
        || bytes[pos - 1].is_ascii_whitespace()
        || matches!(
            bytes[pos - 1],
            b'(' | b'[' | b'{' | b'<' | b'&' | b'+' | b':' | b',' | b'='
        );
    let next_starts_ident_or_tag = bytes
        .get(pos + 1)
        .is_some_and(|&nb| nb.is_ascii_alphabetic() || nb == b'_' || nb == b'<');
    prev_is_open_or_ws && next_starts_ident_or_tag
}

fn is_tag_enclosed_in_inline_quotes(
    bytes: &[u8],
    line_start: usize,
    tag_start: usize,
    tag_end: usize,
) -> bool {
    let mut active_quote: Option<u8> = None;
    let mut esc = false;
    let mut k = line_start;
    while k < tag_start {
        let b = bytes[k];
        if let Some(q) = active_quote {
            if esc {
                esc = false;
            } else if b == b'\\' && q != b'`' {
                esc = true;
            } else if b == q {
                if q == b'\'' {
                    let mid_word = k > line_start
                        && bytes[k - 1].is_ascii_alphanumeric()
                        && bytes.get(k + 1).is_some_and(u8::is_ascii_alphanumeric);
                    if mid_word || is_right_attached_single_quote_opener(bytes, line_start, k) {
                        k += 1;
                        continue;
                    }
                }
                active_quote = None;
            }
            k += 1;
            continue;
        }
        if b == b'"' || b == b'`' {
            active_quote = Some(b);
            k += 1;
            continue;
        }
        if b == b'\'' {
            let prev_is_alnum = k > line_start && bytes[k - 1].is_ascii_alphanumeric();
            if prev_is_alnum {
                k += 1;
                continue;
            }
            if let Some(lit_end) = scan_inline_char_literal_bytes(bytes, k) {
                if lit_end <= tag_start {
                    k = lit_end;
                    continue;
                }
            }
            if let Some(lt_end) = scan_inline_rust_lifetime_bytes(bytes, line_start, k) {
                if lt_end <= tag_start {
                    k = lt_end;
                    continue;
                }
            }
            active_quote = Some(b'\'');
        }
        k += 1;
    }

    let Some(q) = active_quote else {
        return false;
    };
    let mut m = tag_end;
    let mut esc_after = false;
    while m < bytes.len() && bytes[m] != b'\n' && bytes[m] != b'\r' {
        let b = bytes[m];
        if esc_after {
            esc_after = false;
            m += 1;
            continue;
        }
        if b == b'\\' && q != b'`' {
            esc_after = true;
            m += 1;
            continue;
        }
        if q == b'\'' && b == b'\'' {
            let mid_word_apostrophe = m > tag_end
                && bytes[m - 1].is_ascii_alphanumeric()
                && bytes.get(m + 1).is_some_and(u8::is_ascii_alphanumeric);
            if mid_word_apostrophe {
                m += 1;
                continue;
            }
            if m > tag_end && !bytes[m - 1].is_ascii_alphanumeric() && bytes[m - 1] != b'>' {
                if let Some(lit_end) = scan_inline_char_literal_bytes(bytes, m) {
                    m = lit_end;
                    continue;
                }
                if let Some(lt_end) = scan_inline_rust_lifetime_bytes(bytes, tag_end, m) {
                    m = lt_end;
                    continue;
                }
                if is_right_attached_single_quote_opener(bytes, tag_end, m) {
                    m += 1;
                    continue;
                }
            }
            return true;
        } else if b == q {
            return true;
        }
        m += 1;
    }
    false
}

fn thinking_tag_state(prefix_text: &str) -> (bool, usize) {
    let bytes = prefix_text.as_bytes();
    let mut in_think = false;
    let mut active_start = 0usize;
    let mut line_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line_start = i + 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'<' {
            if let Some(end) = match_ascii_tag_at(bytes, i, b"</thinking>")
                .or_else(|| match_ascii_tag_at(bytes, i, b"</think>"))
            {
                if !is_tag_enclosed_in_inline_quotes(bytes, line_start, i, end) {
                    in_think = false;
                    active_start = end;
                    i = end;
                    continue;
                }
            }
            if !in_think && is_line_start_whitespace_only(bytes, i) {
                if let Some(end) = match_ascii_tag_at(bytes, i, b"<thinking>")
                    .or_else(|| match_ascii_tag_at(bytes, i, b"<think>"))
                {
                    in_think = true;
                    active_start = end;
                    line_start = end;
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    (in_think, active_start)
}

/// Returns `true` if `prefix_text` is currently inside an unclosed line-leading `<think>` or
/// `<thinking>` reasoning block (`0` heap allocations).
///
/// Requires opening `<think>` / `<thinking>` tags to appear at start-of-input or after line-leading
/// horizontal whitespace so string literals in code (such as `let s = "<think>";`) never false-fire.
pub fn is_unclosed_thinking_prefix(prefix_text: &str) -> bool {
    thinking_tag_state(prefix_text).0
}

/// Returns `true` when the active trailing segment of `prefix_text` (excluding any already-closed
/// `<think>...</think>` blocks) exhibits a high-entropy hypothesis pivot or open question.
pub fn detect_reasoning_pivot_tail(prefix_text: &str) -> bool {
    let (in_think, active_start) = thinking_tag_state(prefix_text);
    let trimmed = prefix_text[active_start..].trim_end();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.ends_with('？') {
        return true;
    }
    if let Some(before_q) = trimmed.strip_suffix('?') {
        if in_think
            || (!before_q.ends_with(')')
                && !before_q.ends_with(']')
                && !before_q.ends_with('\'')
                && !before_q.ends_with('"'))
        {
            return true;
        }
    }
    let mut tail_start = trimmed.len().saturating_sub(128);
    while tail_start < trimmed.len() && !trimmed.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let tail = &trimmed[tail_start..];
    let tb = tail.as_bytes();
    const EN_PIVOTS: &[&[u8]] = &[
        b"wait,",
        b"wait -",
        b"wait:",
        b"wait.",
        b"however,",
        b"actually,",
        b"on second thought",
        b"alternatively,",
        b"let's reconsider",
    ];
    const JA_PIVOTS: &[&str] = &[
        "待てよ",
        "いや、",
        "しかし、",
        "それとも",
        "仮説",
        "別の原因",
        "見直すと",
    ];
    for &p in EN_PIVOTS {
        if contains_ascii_word_phrase(tb, p) {
            return true;
        }
    }
    if !tail.is_ascii() {
        for &p in JA_PIVOTS {
            if tail.contains(p) {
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
    let mut prev_arrow_lead = false;

    let is_generic_open_next = |next_ch: Option<char>| -> bool {
        matches!(
            next_ch,
            Some(c) if !c.is_whitespace() && c != '=' && c != '<' && c != '-'
        )
    };

    let mut p_iter = prefix_str.chars().peekable();
    let draft_first = draft_str.chars().next();
    while let Some(ch) = p_iter.next() {
        let next_ch = p_iter.peek().copied().or(draft_first);
        match ch {
            '(' => paren += 1,
            ')' => paren = (paren - 1).max(0),
            '{' => brace += 1,
            '}' => brace = (brace - 1).max(0),
            '[' => bracket += 1,
            ']' => bracket = (bracket - 1).max(0),
            '<' if is_generic_open_next(next_ch) => angle += 1,
            '>' if !prev_arrow_lead && next_ch != Some('=') => angle = (angle - 1).max(0),
            _ => {}
        }
        prev_arrow_lead = ch == '-' || ch == '=';
    }

    let mut last_cut: Option<usize> = None;
    let mut d_iter = draft_str.char_indices().peekable();
    while let Some((idx, ch)) = d_iter.next() {
        let next_ch = d_iter.peek().map(|&(_, c)| c);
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
            '<' if is_generic_open_next(next_ch) => angle += 1,
            '>' if !prev_arrow_lead && next_ch != Some('=') => {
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
        prev_arrow_lead = ch == '-' || ch == '=';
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
        self.evaluate_with_overrides(
            user_prompt,
            prefix_text,
            raw,
            decoded_draft,
            self.cfg.min_matched_suffix_tokens,
            self.cfg.min_bayesian_lcb,
            false,
        )
    }

    /// Evaluate a [`RawDraftResult`] with dynamic minimum suffix length, Bayesian LCB threshold,
    /// and explicit suspect-pattern quarantine overrides supplied by [`crate::AdaptiveMtpController`].
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_with_overrides(
        &self,
        user_prompt: &str,
        prefix_text: &str,
        raw: &RawDraftResult,
        decoded_draft: &str,
        min_matched_suffix_tokens: usize,
        min_bayesian_lcb: f64,
        suspect_quarantined: bool,
    ) -> GateDecision {
        if self.cfg.enable_override_intent_guard && detect_override_intent(user_prompt) {
            return GateDecision::Passthrough {
                reason: "override_intent_detected",
            };
        }
        if self.cfg.enable_bug_inertia_guard && detect_bug_investigation_intent(user_prompt) {
            return GateDecision::Passthrough {
                reason: "bug_investigation_quarantine",
            };
        }
        if self.cfg.suppress_in_thinking_block && is_unclosed_thinking_prefix(prefix_text) {
            return GateDecision::Passthrough {
                reason: "active_thinking_block",
            };
        }
        if suspect_quarantined {
            return GateDecision::Passthrough {
                reason: "suspect_pattern_quarantined",
            };
        }
        if raw.active_match_count == 0 || decoded_draft.is_empty() {
            return GateDecision::Passthrough { reason: "no_match" };
        }
        let effective_min_sfx = min_matched_suffix_tokens.max(self.cfg.min_matched_suffix_tokens);
        if raw.matched_suffix_len < effective_min_sfx {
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
        let effective_min_lcb = if min_bayesian_lcb.is_finite() {
            min_bayesian_lcb
                .clamp(0.0, 1.0)
                .max(self.cfg.min_bayesian_lcb)
        } else {
            1.0
        };
        if lcb < effective_min_lcb {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bug_and_novelty_intent_detectors_respect_word_boundaries() {
        assert!(detect_bug_investigation_intent(
            "Investigate cross-module deadlock and off-by-one bug across workers"
        ));
        assert!(detect_bug_investigation_intent(
            "高負荷時にデッドロックと範囲外パニックが起きる大規模バグを修正して"
        ));
        // Must NOT false-fire on `debug`, `debugger`, or `debug_assert` identifiers
        assert!(!detect_bug_investigation_intent(
            "Implement debug logger and debug_assert helper wrapper"
        ));
        assert!(!detect_bug_investigation_intent(
            "Commit batch with active ledger API"
        ));

        assert!(detect_novelty_intent(
            "Design a novel architecture from scratch for 4-bit routing"
        ));
        assert!(detect_novelty_intent(
            "ゼロから新規アーキテクチャのルータを実装して"
        ));
        assert!(!detect_novelty_intent("Add new field to existing struct"));
    }

    #[test]
    fn thinking_block_and_pivot_detectors_ignore_string_literals_and_closed_blocks() {
        assert!(is_unclosed_thinking_prefix(
            "<think>\nLet us check the lock acquisition order..."
        ));
        assert!(!is_unclosed_thinking_prefix(
            "<think>\nChecked lock order.\n</think>\npub fn acquire("
        ));
        assert!(is_unclosed_thinking_prefix(
            "<think>pass 1</think>\n<thinking>\nWait, what if index wraps?"
        ));
        // String literal inside Rust code must NOT be treated as an open `<think>` block
        assert!(!is_unclosed_thinking_prefix(
            "pub fn strip_tag(s: &str) -> bool {\n    let marker = \"<think>\";\n    s.starts_with(marker)"
        ));

        assert!(detect_reasoning_pivot_tail(
            "<think>\nInitial idea looks fine. Wait, could req_idx equal pool.cap?"
        ));
        assert!(detect_reasoning_pivot_tail(
            "<think>\nロック順序は問題なさそう。待てよ、初期化レースの可能性は"
        ));
        assert!(!detect_reasoning_pivot_tail(
            "pub fn compute_checksum(data: &[u8]) -> u32 {"
        ));
    }
}
