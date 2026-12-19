//! **Lunasense v0.6.0 `Zero-Tool Symbol-Blitz` (`src/blitz.rs`)**
//!
//! Eliminates multi-turn subagent tool loops and whole-file lease serialization on large hub
//! files via three composable stages:
//!
//! 1. [`run_pack`]: Scans Rust source files with a zero-dependency lexical state machine
//!    (rejecting symlinks and out-of-repo escapes), extracts exact `Type::fn_name` byte spans
//!    (`attr_start..byte_end`), and emits compact self-contained Zero-Tool 1-Turn subagent prompt
//!    packets.
//! 2. [`parse_luna_patches`]: Parses `@replace`, `@insert_after`, `@file_header`, and
//!    `@new_file` patch blocks directly from pure-text LLM responses (inside or outside Markdown
//!    code fences) while blocking path traversal, control characters, `.git/`, `target/`, and
//!    build-script/manifest execution vectors (`build.rs`, `Cargo.toml`, `Cargo.lock`, `.cargo/`).
//! 3. [`run_blitz`]: Reads base files directly from the resolved target branch commit
//!    (`parent_oid`), synthesizes disjoint intra-file symbol edits in one `O(|file|)` pass per
//!    file, checks out the full `parent_oid` tree into a per-batch isolated Cleanroom (auto-cleaned
//!    on drop) with unlinked-before-write protection, verifies via offline `cargo check --offline`
//!    or safe `lib*.rmeta` check, isolates only broken functions while promoting healthy sibling
//!    functions in the **same file**, and commits atomically via NUL-delimited Git index plumbing
//!    with CAS `update-ref` and strict branch/worktree guards.

use crate::daemon::escape_json;
use crate::json::JsonVal;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static BLITZ_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_unique_nonce() -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = BLITZ_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}_{}_{}", std::process::id(), ts, seq)
}

/// RAII cleanup guard for either a locked persistent Warm Cleanroom (cleaning transient new files
/// and releasing `.lock` on drop) or a per-batch isolated Cleanroom directory (removed on drop).
enum CleanroomGuard {
    Isolated(PathBuf),
    Warm {
        dir: PathBuf,
        lock_path: PathBuf,
        incr_dir: PathBuf,
        transient_new_files: Vec<PathBuf>,
    },
}

impl CleanroomGuard {
    fn path(&self) -> &Path {
        match self {
            Self::Isolated(p) => p,
            Self::Warm { dir, .. } => dir,
        }
    }

    fn incr_dir(&self) -> Option<&Path> {
        match self {
            Self::Isolated(_) => None,
            Self::Warm { incr_dir, .. } => Some(incr_dir.as_path()),
        }
    }

    fn track_transient_new_file(&mut self, rel: &str) {
        if let Self::Warm {
            dir,
            transient_new_files,
            ..
        } = self
        {
            transient_new_files.push(dir.join(rel));
        }
    }
}

impl Drop for CleanroomGuard {
    fn drop(&mut self) {
        match self {
            Self::Isolated(p) => {
                let _ = fs::remove_dir_all(p);
            }
            Self::Warm {
                dir,
                lock_path,
                transient_new_files,
                ..
            } => {
                for nf in transient_new_files {
                    if let Ok(meta) = fs::symlink_metadata(&nf) {
                        if meta.is_dir() {
                            let _ = fs::remove_dir_all(&nf);
                        } else {
                            let _ = fs::remove_file(&nf);
                        }
                    }
                    prune_empty_parent_dirs(nf, dir);
                }
                let _ = fs::remove_file(lock_path);
            }
        }
    }
}

/// A lexically extracted Rust function or method span inside a source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolSpan {
    /// Repository-relative POSIX path (e.g. `"src/space.rs"`).
    pub file_path: String,
    /// Qualified symbol name (`"Type::fn_name"` inside `impl`, or `"fn_name"` at module scope).
    pub qualified_name: String,
    /// Optional trait-qualified disambiguator (`"(<Trait> as <Type>)::<fn_name>"`).
    pub trait_qualified_name: Option<String>,
    /// Byte offset of leading `#[...]` attributes (or `sig_start` when none).
    pub attr_start: usize,
    /// Byte offset of visibility/qualifiers (`pub`, `const`, `async`) or `fn` keyword.
    pub sig_start: usize,
    /// Exclusive byte offset immediately after the function's closing `}`.
    pub byte_end: usize,
    /// 1-indexed starting line number (`sig_start`).
    pub start_line: usize,
    /// 1-indexed ending line number (`byte_end`).
    pub end_line: usize,
    /// Compact single-line signature preview (up to opening `{`).
    pub signature_preview: String,
}

/// Requested symbol target for [`run_pack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackTarget {
    pub agent_id: String,
    pub file_path: String,
    pub symbol: String,
    pub instruction: String,
}

/// Self-contained Zero-Tool 1-Turn subagent prompt packet emitted by [`run_pack`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroToolPacket {
    pub agent_id: String,
    pub file_path: String,
    pub qualified_symbol: String,
    pub start_line: usize,
    pub end_line: usize,
    pub current_source: String,
    pub contract_context: Vec<String>,
    pub zero_tool_prompt: String,
}

/// Summary report returned by [`run_pack`].
#[derive(Clone, Debug)]
pub struct PackReport {
    pub scanned_files: usize,
    pub scanned_symbols: usize,
    pub full_files_bytes: usize,
    pub packed_prompts_bytes: usize,
    pub compression_ratio: f64,
    pub elapsed_ms: f64,
    pub packets: Vec<ZeroToolPacket>,
}

/// Operation kind parsed from `@luna-patch` wire syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlitzPatchOp {
    Replace {
        file_path: String,
        qualified_symbol: String,
        body: String,
    },
    InsertAfter {
        file_path: String,
        qualified_symbol: String,
        body: String,
    },
    FileHeader {
        file_path: String,
        body: String,
    },
    NewFile {
        file_path: String,
        body: String,
    },
}

impl BlitzPatchOp {
    /// Return the normalized repository-relative file path targeted by this patch.
    pub fn file_path(&self) -> &str {
        match self {
            BlitzPatchOp::Replace { file_path, .. }
            | BlitzPatchOp::InsertAfter { file_path, .. }
            | BlitzPatchOp::FileHeader { file_path, .. }
            | BlitzPatchOp::NewFile { file_path, .. } => file_path,
        }
    }
}

/// A parsed patch attributed to a specific subagent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPatch {
    pub agent_id: String,
    pub op: BlitzPatchOp,
}

/// Raw text output submitted by one Zero-Tool 1-Turn subagent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlitzResponseInput {
    pub agent_id: String,
    pub raw_text: String,
}

/// Maps a synthesized file's line interval back to the exact agent and operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineAttribution {
    pub file_path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub agent_id: String,
    pub operation: String,
}

/// Surgical 1-turn repair packet emitted for each isolated broken agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MicroRepairPacket {
    pub agent_id: String,
    pub file_path: String,
    pub symbol: String,
    pub diagnostics: Vec<String>,
    pub repair_prompt: String,
}

/// Configuration for [`run_blitz`].
#[derive(Clone, Debug)]
pub struct BlitzConfig {
    pub branch: String,
    pub partial: bool,
    pub fast_rmeta: bool,
    pub verify_cmd: Option<String>,
    pub sync_worktree: bool,
    pub strict_clean_worktree: bool,
    pub commit_message: Option<String>,
}

impl Default for BlitzConfig {
    fn default() -> Self {
        Self {
            branch: "HEAD".to_string(),
            partial: true,
            fast_rmeta: true,
            verify_cmd: None,
            sync_worktree: true,
            strict_clean_worktree: true,
            commit_message: None,
        }
    }
}

/// Final outcome returned by [`run_blitz`].
#[derive(Clone, Debug)]
pub struct BlitzReport {
    pub ok: bool,
    pub promoted_commit: Option<String>,
    pub promoted_agents: Vec<String>,
    pub isolated_agents: Vec<String>,
    pub modified_files: Vec<String>,
    pub micro_repair_packets: Vec<MicroRepairPacket>,
    pub elapsed_ms: f64,
    pub verification_mode: String,
}

/// Validate a repository-relative path to block traversal, absolute paths, control characters
/// (preventing `git update-index` line/tab injection), `.git/`, and `target/` writes.
pub fn validate_repo_rel_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw != raw.trim() {
        return Err(format!(
            "invalid file path `{raw}`: empty or leading/trailing whitespace"
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, '\n' | '\r' | '\t' | '\0' | '"' | '\''))
    {
        return Err(format!(
            "invalid file path `{raw}`: control or quote characters are not allowed"
        ));
    }
    let norm = raw.replace('\\', "/");
    let p = Path::new(&norm);
    if p.is_absolute() {
        return Err(format!("absolute path `{norm}` is not allowed"));
    }
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| format!("non-UTF-8 path segment in `{norm}`"))?;
                if s.eq_ignore_ascii_case(".git") {
                    return Err(format!("path `{norm}` cannot target `.git`"));
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal `{norm}` is not allowed"));
            }
        }
    }
    if parts.is_empty() {
        return Err(format!("invalid empty normalized path `{norm}`"));
    }
    Ok(parts.join("/"))
}

/// Reject patch writes to host-execution or build-artifact paths (`build.rs`, `Cargo.toml`,
/// `Cargo.lock`, `.cargo/**`, `rust-toolchain*`, `target/**`) so untrusted subagent patches cannot
/// execute arbitrary build scripts or overwrite hardlinked host artifacts during cleanroom checks.
pub fn validate_blitz_patch_path(raw: &str) -> Result<String, String> {
    let norm = validate_repo_rel_path(raw)?;
    let lower = norm.to_ascii_lowercase();
    let first_seg = lower.split('/').next().unwrap_or("");
    let file_name = lower.rsplit('/').next().unwrap_or("");

    if first_seg == "target"
        || first_seg == ".cargo"
        || file_name == "build.rs"
        || file_name == "cargo.toml"
        || file_name == "cargo.lock"
        || file_name.starts_with("rust-toolchain")
    {
        return Err(format!(
            "security guard blocked blitz patch to build/artifact path `{norm}`"
        ));
    }
    Ok(norm)
}

/// Read a repository file for [`run_pack`], refusing any symlink traversal or escape outside
/// `canon_repo`.
/// Read a repository-relative file strictly inside `canon_repo`, rejecting any symlink component.
pub fn read_repo_file_no_symlink(
    canon_repo: &Path,
    repo_root: &Path,
    rel: &str,
) -> Result<String, String> {
    // Walk every path component from `repo_root` and reject any symlink component
    let mut cur = repo_root.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        let meta =
            fs::symlink_metadata(&cur).map_err(|e| format!("failed to stat `{rel}`: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "security guard refused symlink component in `{rel}`"
            ));
        }
    }
    let canon_file =
        fs::canonicalize(&cur).map_err(|e| format!("failed to canonicalize `{rel}`: {e}"))?;
    if !canon_file.starts_with(canon_repo) {
        return Err(format!(
            "security guard blocked path `{rel}` escaping repository root"
        ));
    }
    fs::read_to_string(&canon_file).map_err(|e| format!("failed to read `{rel}`: {e}"))
}

fn byte_offset_to_line(src: &str, offset: usize) -> usize {
    let clamped = offset.min(src.len());
    src[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

fn try_skip_raw_string(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    let is_r = b[i] == b'r' && i + 1 < n && (b[i + 1] == b'"' || b[i + 1] == b'#');
    let is_br =
        b[i] == b'b' && i + 2 < n && b[i + 1] == b'r' && (b[i + 2] == b'"' || b[i + 2] == b'#');
    if !is_r && !is_br {
        return None;
    }
    let mut k = if is_br { i + 2 } else { i + 1 };
    let mut hashes = 0usize;
    while k < n && b[k] == b'#' {
        hashes += 1;
        k += 1;
    }
    if k >= n || b[k] != b'"' {
        return None;
    }
    let mut pos = k + 1;
    while pos < n {
        if b[pos] == b'"' {
            let mut h = 0usize;
            while pos + 1 + h < n && h < hashes && b[pos + 1 + h] == b'#' {
                h += 1;
            }
            if h == hashes {
                return Some(pos + 1 + hashes);
            }
        }
        pos += 1;
    }
    Some(n)
}

fn try_skip_non_code_token(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    let c = b[i];
    if c == b'/' && i + 1 < n && b[i + 1] == b'/' {
        let mut p = i + 2;
        while p < n && b[p] != b'\n' {
            p += 1;
        }
        return Some(p);
    }
    if c == b'/' && i + 1 < n && b[i + 1] == b'*' {
        let mut depth = 1usize;
        let mut p = i + 2;
        while p < n && depth > 0 {
            if p + 1 < n && b[p] == b'/' && b[p + 1] == b'*' {
                depth += 1;
                p += 2;
            } else if p + 1 < n && b[p] == b'*' && b[p + 1] == b'/' {
                depth -= 1;
                p += 2;
            } else {
                p += 1;
            }
        }
        return Some(p);
    }
    if let Some(next) = try_skip_raw_string(b, i) {
        return Some(next);
    }
    if c == b'"' || (c == b'b' && i + 1 < n && b[i + 1] == b'"') {
        let mut p = if c == b'b' { i + 2 } else { i + 1 };
        while p < n {
            if b[p] == b'\\' {
                p = (p + 2).min(n);
            } else if b[p] == b'"' {
                return Some(p + 1);
            } else {
                p += 1;
            }
        }
        return Some(n);
    }
    if c == b'\'' || (c == b'b' && i + 1 < n && b[i + 1] == b'\'') {
        let q = if c == b'b' { i + 1 } else { i };
        if q + 2 < n && b[q + 1] != b'\\' && b[q + 2] == b'\'' {
            return Some(q + 3);
        }
        if q + 3 < n && b[q + 1] == b'\\' {
            let mut p = q + 2;
            while p < n && p < q + 12 {
                if b[p] == b'\'' {
                    return Some(p + 1);
                }
                if b[p] == b'\n' {
                    break;
                }
                p += 1;
            }
        }
    }
    None
}

/// Extract all top-level and `impl`-level Rust function spans using a full lexical state machine
/// that safely ignores comments, nested block comments, raw strings (`r#"..."#`), string escapes,
/// char literals, and nested local `fn` definitions.
pub fn extract_symbol_spans(rel_path: &str, src: &str) -> Vec<SymbolSpan> {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    let mut brace_depth: i32 = 0;
    let mut paren_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut angle_depth: i32 = 0;

    let mut current_impl: Option<(String, Option<String>, i32)> = None;
    let mut pending_fn: Option<(String, Option<String>, usize, usize, i32)> = None;

    let mut impl_header_active = false;
    let mut impl_saw_for = false;
    let mut impl_first_type = String::new();
    let mut impl_target_type = String::new();
    let mut attr_anchor: Option<usize> = None;
    let mut vis_anchor: Option<usize> = None;
    let mut out = Vec::new();

    while i < n {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next) = try_skip_non_code_token(b, i) {
            i = next;
            continue;
        }

        let at_item_scope = paren_depth == 0
            && bracket_depth == 0
            && (brace_depth == 0
                || current_impl
                    .as_ref()
                    .is_some_and(|(_, _, d)| *d == brace_depth));

        if at_item_scope
            && pending_fn.is_none()
            && !impl_header_active
            && c == b'#'
            && i + 1 < n
            && b[i + 1] == b'['
        {
            if attr_anchor.is_none() {
                attr_anchor = Some(i);
            }
            i += 2;
            let mut bdepth = 1usize;
            while i < n && bdepth > 0 {
                if let Some(next) = try_skip_non_code_token(b, i) {
                    i = next;
                    continue;
                }
                if b[i] == b'[' {
                    bdepth += 1;
                } else if b[i] == b']' {
                    bdepth -= 1;
                }
                i += 1;
            }
            continue;
        }

        if c == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if c == b')' {
            paren_depth = (paren_depth - 1).max(0);
            i += 1;
            continue;
        }
        if c == b'[' {
            bracket_depth += 1;
            i += 1;
            continue;
        }
        if c == b']' {
            bracket_depth = (bracket_depth - 1).max(0);
            i += 1;
            continue;
        }
        if impl_header_active {
            if c == b'<' {
                angle_depth += 1;
                i += 1;
                continue;
            }
            if c == b'>' {
                angle_depth = (angle_depth - 1).max(0);
                i += 1;
                continue;
            }
        }

        if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let ident = &src[s..i];
            if at_item_scope && pending_fn.is_none() {
                if impl_header_active {
                    if angle_depth == 0 {
                        if ident == "for" {
                            impl_saw_for = true;
                        } else if ident == "where" {
                            angle_depth = 1_000_000;
                        } else if !matches!(ident, "dyn" | "const" | "mut" | "crate" | "super") {
                            if impl_saw_for {
                                impl_target_type = ident.to_string();
                            } else {
                                impl_first_type = ident.to_string();
                            }
                        }
                    }
                } else {
                    match ident {
                        "pub" | "const" | "async" | "extern" => {
                            if vis_anchor.is_none() {
                                vis_anchor = Some(s);
                            }
                        }
                        "impl" if brace_depth == 0 => {
                            impl_header_active = true;
                            impl_saw_for = false;
                            impl_first_type.clear();
                            impl_target_type.clear();
                            angle_depth = 0;
                            vis_anchor = None;
                            attr_anchor = None;
                        }
                        "fn" => {
                            let sig_start = vis_anchor.take().unwrap_or(s);
                            let attr_start = attr_anchor.take().unwrap_or(sig_start);
                            let mut j = i;
                            while j < n && b[j].is_ascii_whitespace() {
                                j += 1;
                            }
                            let ns = j;
                            while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                                j += 1;
                            }
                            if j > ns {
                                let fname = &src[ns..j];
                                let (qname, tqname) = match &current_impl {
                                    Some((ty, tr, _)) => {
                                        let q = format!("{ty}::{fname}");
                                        let tq =
                                            tr.as_ref().map(|t| format!("({t} as {ty})::{fname}"));
                                        (q, tq)
                                    }
                                    None => (fname.to_string(), None),
                                };
                                pending_fn =
                                    Some((qname, tqname, attr_start, sig_start, brace_depth));
                                i = j;
                            }
                        }
                        _ => {
                            vis_anchor = None;
                            attr_anchor = None;
                        }
                    }
                }
            }
            continue;
        }

        if c == b'{' {
            if brace_depth == 0 && impl_header_active {
                brace_depth += 1;
                let (ty, tr) = if impl_saw_for && !impl_target_type.is_empty() {
                    (impl_target_type.clone(), Some(impl_first_type.clone()))
                } else {
                    (impl_first_type.clone(), None)
                };
                current_impl = Some((ty, tr, brace_depth));
                impl_header_active = false;
                impl_saw_for = false;
                angle_depth = 0;
                vis_anchor = None;
                attr_anchor = None;
                i += 1;
                continue;
            }
            brace_depth += 1;
            i += 1;
            continue;
        }

        if c == b';' {
            vis_anchor = None;
            attr_anchor = None;
            impl_header_active = false;
            angle_depth = 0;
            if let Some((_, _, _, _, fn_depth)) = pending_fn {
                if brace_depth == fn_depth {
                    pending_fn = None;
                }
            }
            i += 1;
            continue;
        }

        if c == b'}' {
            brace_depth -= 1;
            vis_anchor = None;
            attr_anchor = None;
            if let Some((qname, tqname, attr_s, sig_s, fn_depth)) = pending_fn.take() {
                if brace_depth == fn_depth {
                    let body_slice = &src[sig_s..=i];
                    let sig_preview = body_slice
                        .split('{')
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    out.push(SymbolSpan {
                        file_path: rel_path.to_string(),
                        qualified_name: qname,
                        trait_qualified_name: tqname,
                        attr_start: attr_s,
                        sig_start: sig_s,
                        byte_end: i + 1,
                        start_line: byte_offset_to_line(src, sig_s),
                        end_line: byte_offset_to_line(src, i + 1),
                        signature_preview: sig_preview,
                    });
                } else {
                    pending_fn = Some((qname, tqname, attr_s, sig_s, fn_depth));
                }
            }
            if let Some((_, _, impl_depth)) = &current_impl {
                if brace_depth < *impl_depth {
                    current_impl = None;
                }
            }
            i += 1;
            continue;
        }

        if at_item_scope
            && !matches!(c, b'<' | b'>' | b':' | b',' | b'\'' | b'&' | b'(' | b')')
            && !impl_header_active
        {
            vis_anchor = None;
            attr_anchor = None;
        }
        i += 1;
    }

    out
}

/// Count all `fn <short_name>` declarations anywhere in `src` (including nested inline `mod`
/// blocks and inner functions), skipping comments, strings, and raw strings.
fn count_all_fn_defs_named(src: &str, short_name: &str) -> usize {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    let mut count = 0usize;
    let is_ident_start = |c: u8| c.is_ascii_alphabetic() || c == b'_';
    let is_ident_cont = |c: u8| c.is_ascii_alphanumeric() || c == b'_';

    while i < n {
        if let Some(next_i) = try_skip_non_code_token(b, i) {
            i = next_i;
            continue;
        }
        if is_ident_start(b[i]) {
            let start = i;
            i += 1;
            while i < n && is_ident_cont(b[i]) {
                i += 1;
            }
            if &src[start..i] == "fn" {
                let mut j = i;
                while j < n {
                    if b[j].is_ascii_whitespace() {
                        j += 1;
                    } else if let Some(nj) = try_skip_non_code_token(b, j) {
                        j = nj;
                    } else {
                        break;
                    }
                }
                if j < n && is_ident_start(b[j]) {
                    let ns = j;
                    j += 1;
                    while j < n && is_ident_cont(b[j]) {
                        j += 1;
                    }
                    if &src[ns..j] == short_name {
                        count += 1;
                    }
                    i = j;
                }
            }
            continue;
        }
        i += 1;
    }
    count
}

fn exact_match_count(all_spans: &[SymbolSpan], file_path: &str, name: &str) -> usize {
    all_spans
        .iter()
        .filter(|s| {
            s.file_path == file_path
                && (s.qualified_name == name || s.trait_qualified_name.as_deref() == Some(name))
        })
        .count()
}

fn format_candidate_list(
    all_spans: &[SymbolSpan],
    file_path: &str,
    matches: &[&SymbolSpan],
    max_items: usize,
) -> String {
    let mut selectable: Vec<&str> = Vec::new();
    let mut unselectable_inherent: Vec<&str> = Vec::new();
    for s in matches {
        let name = s
            .trait_qualified_name
            .as_deref()
            .unwrap_or(&s.qualified_name);
        if exact_match_count(all_spans, file_path, name) == 1 {
            selectable.push(name);
        } else if s.trait_qualified_name.is_none()
            && !unselectable_inherent.contains(&s.qualified_name.as_str())
        {
            unselectable_inherent.push(&s.qualified_name);
        }
    }
    let mut out = if selectable.len() > max_items {
        format!(
            "{}, ... (+{} more)",
            selectable[..max_items].join(", "),
            selectable.len() - max_items
        )
    } else {
        selectable.join(", ")
    };
    if !unselectable_inherent.is_empty() {
        let note = format!(
            "inherent method {} has no unique selector while a same-name trait impl exists",
            unselectable_inherent.join(", ")
        );
        if out.is_empty() {
            out = note;
        } else {
            out.push_str("; ");
            out.push_str(&note);
        }
    }
    out
}

/// Find a unique [`SymbolSpan`] matching `symbol`, optionally checking full `file_src` to
/// prevent unqualified short-name fallback when inline `mod` blocks also declare the same name.
pub fn find_symbol_span_in_source<'a>(
    spans: &'a [SymbolSpan],
    file_path: &str,
    file_src: Option<&str>,
    symbol: &str,
) -> Result<&'a SymbolSpan, String> {
    let exact: Vec<&SymbolSpan> = spans
        .iter()
        .filter(|s| {
            s.file_path == file_path
                && (s.qualified_name == symbol || s.trait_qualified_name.as_deref() == Some(symbol))
        })
        .collect();
    match exact.len() {
        1 => return Ok(exact[0]),
        n if n > 1 => {
            let cands = format_candidate_list(spans, file_path, &exact, 8);
            return Err(format!(
                "ambiguous symbol `{file_path}::{symbol}` ({n} matches; qualify with `(Trait as Type)::fn`; candidates: {cands})"
            ));
        }
        _ => {}
    }

    if !symbol.contains("::") {
        let short_matches: Vec<&SymbolSpan> = spans
            .iter()
            .filter(|s| {
                s.file_path == file_path && s.qualified_name.rsplit("::").next() == Some(symbol)
            })
            .collect();
        match short_matches.len() {
            1 => {
                if let Some(src) = file_src {
                    let total_defs = count_all_fn_defs_named(src, symbol);
                    if total_defs > 1 {
                        let cands = format_candidate_list(spans, file_path, &short_matches, 8);
                        return Err(format!(
                            "ambiguous unqualified symbol `{file_path}::{symbol}` ({total_defs} declarations in file including nested modules/blocks; qualify explicitly; top-level candidate: {cands})"
                        ));
                    }
                }
                return Ok(short_matches[0]);
            }
            n if n > 1 => {
                let cands = format_candidate_list(spans, file_path, &short_matches, 8);
                return Err(format!(
                    "ambiguous unqualified symbol `{file_path}::{symbol}` ({n} matches; qualify with one of: {cands})"
                ));
            }
            _ => {}
        }
    }

    let req_short = symbol.rsplit("::").next().unwrap_or(symbol);
    let near: Vec<&SymbolSpan> = spans
        .iter()
        .filter(|s| {
            s.file_path == file_path && s.qualified_name.rsplit("::").next() == Some(req_short)
        })
        .collect();
    let file_all: Vec<&SymbolSpan> = if near.is_empty() {
        spans.iter().filter(|s| s.file_path == file_path).collect()
    } else {
        near
    };
    if file_all.is_empty() {
        Err(format!("symbol `{file_path}::{symbol}` not found"))
    } else {
        let cands = format_candidate_list(spans, file_path, &file_all, 12);
        Err(format!(
            "symbol `{file_path}::{symbol}` not found (candidates in `{file_path}`: {cands})"
        ))
    }
}

/// Find a unique [`SymbolSpan`] matching `symbol` (either `qualified_name`, `trait_qualified_name`,
/// or a unique unqualified trailing function name within `file_path`).
pub fn find_symbol_span<'a>(
    spans: &'a [SymbolSpan],
    file_path: &str,
    symbol: &str,
) -> Result<&'a SymbolSpan, String> {
    find_symbol_span_in_source(spans, file_path, None, symbol)
}

/// Stage 1 (`lunasense pack`): lazily scan only the unique target files (rejecting symlinks and
/// out-of-repo escapes) and generate self-contained Zero-Tool 1-Turn prompt packets.
pub fn run_pack(repo_root: &Path, targets: &[PackTarget]) -> Result<PackReport, String> {
    let t0 = Instant::now();
    if targets.is_empty() {
        return Err("`pack` requires at least one target".to_string());
    }
    let canon_repo = fs::canonicalize(repo_root)
        .map_err(|e| format!("failed to canonicalize repo `{}`: {e}", repo_root.display()))?;

    let mut files: BTreeMap<String, String> = BTreeMap::new();
    for t in targets {
        let rel = validate_repo_rel_path(&t.file_path)?;
        if let std::collections::btree_map::Entry::Vacant(ent) = files.entry(rel) {
            let txt = read_repo_file_no_symlink(&canon_repo, repo_root, ent.key())?;
            ent.insert(txt);
        }
    }

    let mut spans_by_file: HashMap<String, Vec<SymbolSpan>> = HashMap::new();
    let mut total_symbols = 0usize;
    for (rel, content) in &files {
        let sp = extract_symbol_spans(rel, content);
        total_symbols += sp.len();
        spans_by_file.insert(rel.clone(), sp);
    }

    let mut touched_files = BTreeSet::new();
    let mut packets = Vec::with_capacity(targets.len());
    let mut packed_prompts_bytes = 0usize;

    for t in targets {
        let rel = validate_repo_rel_path(&t.file_path)?;
        touched_files.insert(rel.clone());
        let src = files
            .get(&rel)
            .ok_or_else(|| format!("target file `{rel}` not found"))?;
        let file_spans = spans_by_file
            .get(&rel)
            .ok_or_else(|| format!("no spans for `{rel}`"))?;
        let sp = find_symbol_span_in_source(file_spans, &rel, Some(src), &t.symbol)?;

        let current_source = src[sp.attr_start..sp.byte_end].to_string();
        let contract_context: Vec<String> = file_spans
            .iter()
            .filter(|other| other.qualified_name != sp.qualified_name)
            .take(16)
            .map(|other| format!("{} :: {}", other.qualified_name, other.signature_preview))
            .collect();

        let contracts_block = if contract_context.is_empty() {
            String::new()
        } else {
            format!(
                "\nSame-File Sibling Signatures (read-only context):\n- {}\n",
                contract_context.join("\n- ")
            )
        };

        let zero_tool_prompt = format!(
            "[Zero-Tool 1-Turn Packet: {agent}]\n\
             RULES: Do NOT call any tools (no view_file, no execute_bash, no file writes). \
             Reply in 1 single turn with ONLY the `@replace {rel}::{sym} {{ ... }}` block containing the complete updated function.\n\
             Task: {inst}\n\
             Target: {rel}::{sym} (lines {sl}-{el})\n\
             Current Source:\n```rust\n{cur}\n```{ctx}",
            agent = t.agent_id,
            rel = rel,
            sym = sp.qualified_name,
            inst = t.instruction,
            sl = sp.start_line,
            el = sp.end_line,
            cur = current_source,
            ctx = contracts_block
        );
        packed_prompts_bytes += zero_tool_prompt.len();
        packets.push(ZeroToolPacket {
            agent_id: t.agent_id.clone(),
            file_path: rel,
            qualified_symbol: sp.qualified_name.clone(),
            start_line: sp.start_line,
            end_line: sp.end_line,
            current_source,
            contract_context,
            zero_tool_prompt,
        });
    }

    let full_files_bytes: usize = touched_files
        .iter()
        .filter_map(|f| files.get(f))
        .map(|s| s.len())
        .sum();
    let compression_ratio = if packed_prompts_bytes > 0 {
        full_files_bytes as f64 / packed_prompts_bytes as f64
    } else {
        1.0
    };

    Ok(PackReport {
        scanned_files: files.len(),
        scanned_symbols: total_symbols,
        full_files_bytes,
        packed_prompts_bytes,
        compression_ratio,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        packets,
    })
}

fn find_matching_brace(src: &str, open_brace_idx: usize) -> Option<usize> {
    let b = src.as_bytes();
    let n = b.len();
    if open_brace_idx >= n || b[open_brace_idx] != b'{' {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_brace_idx + 1;
    while i < n {
        if let Some(next) = try_skip_non_code_token(b, i) {
            i = next;
            continue;
        }
        if b[i] == b'{' {
            depth += 1;
        } else if b[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Parse all `@replace`, `@insert_after`, `@file_header`, and `@new_file` blocks from a
/// subagent's pure-text response (works whether wrapped in Markdown fences or raw text).
pub fn parse_luna_patches(agent_id: &str, raw_text: &str) -> Result<Vec<AgentPatch>, String> {
    let mut out = Vec::new();
    let bytes = raw_text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        if bytes[i] == b'@' {
            let tail = &raw_text[i..];
            let directive = if tail.starts_with("@replace ") || tail.starts_with("@replace\t") {
                Some(("@replace", 8usize))
            } else if tail.starts_with("@insert_after ") || tail.starts_with("@insert_after\t") {
                Some(("@insert_after", 13usize))
            } else if tail.starts_with("@file_header ") || tail.starts_with("@file_header\t") {
                Some(("@file_header", 12usize))
            } else if tail.starts_with("@new_file ") || tail.starts_with("@new_file\t") {
                Some(("@new_file", 9usize))
            } else {
                None
            };

            if let Some((kind, kw_len)) = directive {
                let header_start = i + kw_len;
                let Some(rel_open) = raw_text[header_start..].find('{') else {
                    return Err(format!(
                        "agent `{agent_id}`: missing opening `{{` for `{kind}` directive"
                    ));
                };
                let open_idx = header_start + rel_open;
                let target_spec = raw_text[header_start..open_idx].trim();
                let Some(close_idx) = find_matching_brace(raw_text, open_idx) else {
                    return Err(format!(
                        "agent `{agent_id}`: unclosed `{{` block for `{kind} {target_spec}`"
                    ));
                };
                let inner = raw_text[open_idx + 1..close_idx].trim().to_string();

                let op = match kind {
                    "@replace" => {
                        let (fp_raw, sym_raw) = target_spec.split_once("::").ok_or_else(|| {
                            format!(
                                "agent `{agent_id}`: `@replace` target `{target_spec}` must be `<file>::<symbol>`"
                            )
                        })?;
                        let fp = validate_blitz_patch_path(fp_raw)?;
                        let sym = sym_raw.trim().to_string();
                        if sym.is_empty() {
                            return Err(format!("agent `{agent_id}`: empty symbol in `@replace`"));
                        }
                        BlitzPatchOp::Replace {
                            file_path: fp,
                            qualified_symbol: sym,
                            body: inner,
                        }
                    }
                    "@insert_after" => {
                        let (fp_raw, sym_raw) = target_spec.split_once("::").ok_or_else(|| {
                            format!(
                                "agent `{agent_id}`: `@insert_after` target `{target_spec}` must be `<file>::<symbol>`"
                            )
                        })?;
                        let fp = validate_blitz_patch_path(fp_raw)?;
                        let sym = sym_raw.trim().to_string();
                        if sym.is_empty() {
                            return Err(format!(
                                "agent `{agent_id}`: empty symbol in `@insert_after`"
                            ));
                        }
                        BlitzPatchOp::InsertAfter {
                            file_path: fp,
                            qualified_symbol: sym,
                            body: inner,
                        }
                    }
                    "@file_header" => {
                        let fp = validate_blitz_patch_path(target_spec)?;
                        BlitzPatchOp::FileHeader {
                            file_path: fp,
                            body: inner,
                        }
                    }
                    "@new_file" => {
                        let fp = validate_blitz_patch_path(target_spec)?;
                        BlitzPatchOp::NewFile {
                            file_path: fp,
                            body: inner,
                        }
                    }
                    _ => unreachable!(),
                };

                out.push(AgentPatch {
                    agent_id: agent_id.to_string(),
                    op,
                });
                i = close_idx + 1;
                continue;
            }
        }
        i += 1;
    }

    if out.is_empty() {
        return Err(format!(
            "agent `{agent_id}` emitted no valid `@replace`/`@insert_after`/`@file_header`/`@new_file` patches"
        ));
    }
    Ok(out)
}

/// Check whether `candidate_path` collides with any existing path or directory prefix in `tree_paths`.
fn collides_with_existing_tree(candidate_path: &str, tree_paths: &BTreeSet<String>) -> bool {
    if tree_paths.contains(candidate_path) {
        return true;
    }
    let as_dir_prefix = format!("{candidate_path}/");
    for existing in tree_paths {
        if existing.starts_with(&as_dir_prefix) {
            return true;
        }
        let existing_as_dir = format!("{existing}/");
        if candidate_path.starts_with(&existing_as_dir) {
            return true;
        }
    }
    false
}

/// Synthesize a set of disjoint intra-file patches into complete file contents + per-agent line
/// attribution table.
fn synthesize_patches(
    base_files: &BTreeMap<String, String>,
    tree_paths: &BTreeSet<String>,
    patches: &[&AgentPatch],
) -> Result<(BTreeMap<String, String>, Vec<LineAttribution>), String> {
    let mut header_edits: BTreeMap<String, Vec<(&str, &str)>> = BTreeMap::new();
    let mut span_edits_by_file: BTreeMap<String, Vec<&AgentPatch>> = BTreeMap::new();
    let mut new_files: BTreeMap<String, (&str, &str)> = BTreeMap::new();

    for p in patches {
        match &p.op {
            BlitzPatchOp::Replace { file_path, .. }
            | BlitzPatchOp::InsertAfter { file_path, .. } => {
                span_edits_by_file
                    .entry(file_path.clone())
                    .or_default()
                    .push(*p);
            }
            BlitzPatchOp::FileHeader { file_path, body } => {
                header_edits
                    .entry(file_path.clone())
                    .or_default()
                    .push((p.agent_id.as_str(), body.as_str()));
            }
            BlitzPatchOp::NewFile { file_path, body } => {
                if collides_with_existing_tree(file_path, tree_paths) {
                    return Err(format!(
                        "`@new_file` collision: `{file_path}` already exists in target commit tree"
                    ));
                }
                if new_files.contains_key(file_path) {
                    return Err(format!("duplicate `@new_file` collision on `{file_path}`"));
                }
                new_files.insert(file_path.clone(), (p.agent_id.as_str(), body.as_str()));
            }
        }
    }

    // Reject `@new_file` colliding with same-batch edits on the same path
    for nf in new_files.keys() {
        if span_edits_by_file.contains_key(nf) || header_edits.contains_key(nf) {
            return Err(format!(
                "`@new_file` collision: `{nf}` also targeted by existing-file patch in same batch"
            ));
        }
    }

    let mut modified: BTreeMap<String, String> = BTreeMap::new();
    let mut attrs: Vec<LineAttribution> = Vec::new();

    for (fpath, (aid, body)) in new_files {
        let mut content = body.to_string();
        if !content.ends_with('\n') {
            content.push('\n');
        }
        let end_line = content.bytes().filter(|&b| b == b'\n').count().max(1);
        attrs.push(LineAttribution {
            file_path: fpath.clone(),
            start_line: 1,
            end_line,
            agent_id: aid.to_string(),
            operation: format!("@new_file {fpath}"),
        });
        modified.insert(fpath, content);
    }

    let mut touched_existing: BTreeSet<String> = BTreeSet::new();
    for k in header_edits.keys() {
        touched_existing.insert(k.clone());
    }
    for k in span_edits_by_file.keys() {
        touched_existing.insert(k.clone());
    }

    for fpath in touched_existing {
        let orig = base_files
            .get(&fpath)
            .ok_or_else(|| format!("target file `{fpath}` does not exist in target commit"))?;
        let spans = extract_symbol_spans(&fpath, orig);

        let mut edits: Vec<(usize, usize, bool, String, String, String)> = Vec::new();
        let mut replaced_spans: HashSet<(usize, usize)> = HashSet::new();

        if let Some(fpatches) = span_edits_by_file.get(&fpath) {
            for ap in fpatches {
                match &ap.op {
                    BlitzPatchOp::Replace {
                        qualified_symbol,
                        body,
                        ..
                    } => {
                        let sp = find_symbol_span_in_source(
                            &spans,
                            &fpath,
                            Some(orig),
                            qualified_symbol,
                        )?;
                        if !replaced_spans.insert((sp.attr_start, sp.byte_end)) {
                            return Err(format!(
                                "same-symbol collision on `{fpath}::{}`",
                                sp.qualified_name
                            ));
                        }
                        let replace_start = if body.trim_start().starts_with("#[") {
                            sp.attr_start
                        } else {
                            sp.sig_start
                        };
                        edits.push((
                            replace_start,
                            sp.byte_end,
                            false,
                            body.clone(),
                            ap.agent_id.clone(),
                            format!("@replace {fpath}::{qualified_symbol}"),
                        ));
                    }
                    BlitzPatchOp::InsertAfter {
                        qualified_symbol,
                        body,
                        ..
                    } => {
                        let sp = find_symbol_span_in_source(
                            &spans,
                            &fpath,
                            Some(orig),
                            qualified_symbol,
                        )?;
                        edits.push((
                            sp.byte_end,
                            sp.byte_end,
                            true,
                            format!("\n\n{body}"),
                            ap.agent_id.clone(),
                            format!("@insert_after {fpath}::{qualified_symbol}"),
                        ));
                    }
                    _ => {}
                }
            }
        }

        edits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));

        let mut prev_end = 0usize;
        for (s, e, is_ins, _, _, label) in &edits {
            if !*is_ins && *s < prev_end {
                return Err(format!("overlapping byte span detected for `{label}`"));
            }
            if *e > prev_end {
                prev_end = *e;
            }
        }

        let mut out = String::with_capacity(orig.len() + 1024);
        let mut cur_line = 1usize;

        let header_insert_pos = find_header_insert_offset(orig);
        let mut cursor = 0usize;

        if let Some(hdrs) = header_edits.get(&fpath) {
            let prefix = &orig[..header_insert_pos];
            cur_line += prefix.bytes().filter(|&b| b == b'\n').count();
            out.push_str(prefix);
            cursor = header_insert_pos;
            for (aid, body) in hdrs {
                let start_l = cur_line;
                out.push_str(body);
                if !body.ends_with('\n') {
                    out.push('\n');
                }
                let added_nl = body.bytes().filter(|&b| b == b'\n').count()
                    + usize::from(!body.ends_with('\n'));
                let end_l = start_l + added_nl.saturating_sub(1);
                attrs.push(LineAttribution {
                    file_path: fpath.clone(),
                    start_line: start_l,
                    end_line: end_l,
                    agent_id: (*aid).to_string(),
                    operation: format!("@file_header {fpath}"),
                });
                cur_line += added_nl;
            }
        }

        for (s, e, _, rep, aid, label) in edits {
            if s < cursor {
                return Err(format!(
                    "edit `{label}` overlaps file header insertion zone"
                ));
            }
            let gap = &orig[cursor..s];
            cur_line += gap.bytes().filter(|&b| b == b'\n').count();
            out.push_str(gap);
            let start_l = cur_line;
            let rep_nl = rep.bytes().filter(|&b| b == b'\n').count();
            out.push_str(&rep);
            let end_l = start_l + rep_nl;
            attrs.push(LineAttribution {
                file_path: fpath.clone(),
                start_line: start_l,
                end_line: end_l,
                agent_id: aid,
                operation: label,
            });
            cur_line = end_l;
            cursor = e;
        }
        out.push_str(&orig[cursor..]);
        modified.insert(fpath, out);
    }

    Ok((modified, attrs))
}

fn find_header_insert_offset(src: &str) -> usize {
    let mut offset = 0usize;
    for line in src.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("//!") || trimmed.starts_with("#![") {
            offset += line.len();
        } else {
            break;
        }
    }
    offset
}

fn hardlink_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|e| format!("create_dir_all `{}`: {e}", dst.display()))?;
    let rd = fs::read_dir(src).map_err(|e| format!("read_dir `{}`: {e}", src.display()))?;
    for entry in rd.flatten() {
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            let _ = hardlink_dir_recursive(&sp, &dp);
        } else if sp.is_file() && !dp.exists() && fs::hard_link(&sp, &dp).is_err() {
            let _ = fs::copy(&sp, &dp);
        }
    }
    Ok(())
}

/// Write a file into the Cleanroom, always unlinking any existing file first so a hardlinked
/// host artifact can never be mutated in place.
fn prune_empty_parent_dirs(child_path: &Path, stop_root: &Path) {
    let mut cur = child_path.parent();
    while let Some(p) = cur {
        if p == stop_root || !p.starts_with(stop_root) {
            break;
        }
        if fs::remove_dir(p).is_err() {
            break;
        }
        cur = p.parent();
    }
}

fn write_cleanroom_file_unlinked(
    cleanroom_root: &Path,
    dest: &Path,
    content: &str,
) -> Result<(), String> {
    if let Ok(rel) = dest.strip_prefix(cleanroom_root) {
        let mut cur = cleanroom_root.to_path_buf();
        let comps: Vec<_> = rel.components().collect();
        for comp in comps.iter().take(comps.len().saturating_sub(1)) {
            cur.push(comp.as_os_str());
            if let Ok(anc_meta) = fs::symlink_metadata(&cur) {
                if !anc_meta.is_dir() {
                    return Err(format!(
                        "patch path `{}` collides with existing file `{}` on disk",
                        dest.display(),
                        cur.display()
                    ));
                }
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.is_dir() {
            return Err(format!(
                "patch path `{}` collides with an existing directory on disk",
                dest.display()
            ));
        }
        let _ = fs::remove_file(dest);
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all `{}`: {e}", parent.display()))?;
    }
    fs::write(dest, content).map_err(|e| format!("failed to write `{}`: {e}", dest.display()))
}

/// Extract a basic TOML quoted string (`"..."` or `'...'`), ignoring trailing `#` comments.
fn parse_toml_string_value(raw_val: &str) -> Option<String> {
    let trimmed = raw_val.trim();
    let quote = trimmed.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &trimmed[1..];
    let mut out = String::new();
    let mut chars = rest.chars();
    let mut closed = false;
    while let Some(c) = chars.next() {
        if quote == b'"' && c == '\\' {
            let esc = chars.next()?;
            out.push(esc);
            continue;
        }
        if c as u32 == quote as u32 {
            closed = true;
            break;
        }
        out.push(c);
    }
    if !closed {
        return None;
    }
    let trailing = chars.as_str().trim();
    if !trailing.is_empty() && !trailing.starts_with('#') {
        return None;
    }
    Some(out)
}

/// Parse `(package_name, package_version, edition)` from `cleanroom_dir/Cargo.toml`.
/// Returns `None` if an unparseable or ambiguous value is encountered so callers fall back to Cargo.
fn read_cargo_pkg_meta(cleanroom_dir: &Path) -> Option<(String, String, String)> {
    let mut name: Option<String> = None;
    let mut version = "0.0.0".to_string();
    let mut edition = "2015".to_string();
    let toml = fs::read_to_string(cleanroom_dir.join("Cargo.toml")).ok()?;
    let mut in_pkg = false;
    for line in toml.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            in_pkg = t == "[package]";
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some((k, val)) = t.split_once('=') {
            match k.trim() {
                "name" => {
                    let v = parse_toml_string_value(val)?;
                    if v.is_empty() {
                        return None;
                    }
                    name = Some(v.replace('-', "_"));
                }
                "version" => {
                    version = parse_toml_string_value(val)?;
                }
                "edition" => {
                    edition = parse_toml_string_value(val)?;
                }
                _ => {}
            }
        }
    }
    let pkg_name = name?;
    if !matches!(edition.as_str(), "2015" | "2018" | "2021" | "2024") {
        return None;
    }
    Some((pkg_name, version, edition))
}

/// Strictly check whether `cleanroom_dir` is eligible for direct `rustc --emit=metadata` fast
/// checking without Cargo: zero dependencies, no `[features]`, no `build.rs`, no `[workspace]`,
/// no custom `[lib]`/`[[bin]]` targets, and standard `src/lib.rs` layout.
fn is_safe_for_direct_rustc(cleanroom_dir: &Path) -> bool {
    if cleanroom_dir.join("build.rs").is_file() || !cleanroom_dir.join("src/lib.rs").is_file() {
        return false;
    }
    let Ok(toml) = fs::read_to_string(cleanroom_dir.join("Cargo.toml")) else {
        return false;
    };
    let mut section = String::new();
    for line in toml.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            section = t.to_string();
            if section == "[features]"
                || section == "[workspace]"
                || section == "[lib]"
                || section == "[[bin]]"
                || section == "[[example]]"
            {
                return false;
            }
            continue;
        }
        if (section == "[dependencies]"
            || section == "[build-dependencies]"
            || section == "[target]")
            && t.contains('=')
        {
            return false;
        }
        if section == "[package]" && t.starts_with("build") && t.contains('=') {
            return false;
        }
    }
    true
}

fn fast_scratch_dir() -> PathBuf {
    let shm = PathBuf::from("/dev/shm");
    if shm.is_dir() {
        shm
    } else {
        std::env::temp_dir()
    }
}

/// Run verification on `cleanroom_dir`, returning `(passed, json_diagnostics_lines, mode)`.
fn verify_cleanroom(
    cleanroom_dir: &Path,
    incr_dir: Option<&Path>,
    fast_rmeta: bool,
    verify_cmd: Option<&str>,
) -> Result<(bool, Vec<String>, String), String> {
    let mut diag_lines = Vec::new();
    let pkg_meta = read_cargo_pkg_meta(cleanroom_dir);
    let can_fast_rmeta =
        fast_rmeta && pkg_meta.is_some() && is_safe_for_direct_rustc(cleanroom_dir);

    let mode = if let (true, Some((pkg_name, pkg_ver, pkg_edition))) = (can_fast_rmeta, pkg_meta) {
        let nonce = next_unique_nonce();
        let scratch = fast_scratch_dir();
        let lib_rmeta = scratch.join(format!("lib{pkg_name}_blitz_{nonce}.rmeta"));
        let bin_rmeta = scratch.join(format!("{pkg_name}_blitz_bin_{nonce}.rmeta"));

        let incr_ready = incr_dir.and_then(|d| fs::create_dir_all(d).ok().map(|()| d));
        let mut lib_cmd = Command::new("rustc");
        lib_cmd
            .current_dir(cleanroom_dir)
            .env("CARGO_PKG_VERSION", &pkg_ver)
            .env("CARGO_PKG_NAME", &pkg_name)
            .args([
                "--edition",
                &pkg_edition,
                "--crate-type",
                "lib",
                "--emit=metadata",
                "--error-format=json",
            ]);
        if let Some(idir) = incr_ready {
            lib_cmd
                .arg("-C")
                .arg(format!("incremental={}", idir.display()));
        }
        let lib_out = lib_cmd
            .arg("-o")
            .arg(&lib_rmeta)
            .arg("src/lib.rs")
            .output()
            .map_err(|e| format!("failed to run `rustc` on lib.rs: {e}"))?;

        let mut ok = lib_out.status.success();
        for l in String::from_utf8_lossy(&lib_out.stderr).lines() {
            diag_lines.push(l.to_string());
        }

        if ok && cleanroom_dir.join("src/main.rs").is_file() {
            let extern_arg = format!("{pkg_name}={}", lib_rmeta.display());
            let mut bin_cmd = Command::new("rustc");
            bin_cmd
                .current_dir(cleanroom_dir)
                .env("CARGO_PKG_VERSION", &pkg_ver)
                .env("CARGO_PKG_NAME", &pkg_name)
                .args([
                    "--edition",
                    &pkg_edition,
                    "--crate-type",
                    "bin",
                    "--emit=metadata",
                    "--error-format=json",
                    "--extern",
                    &extern_arg,
                ]);
            if let Some(idir) = incr_ready {
                bin_cmd
                    .arg("-C")
                    .arg(format!("incremental={}", idir.display()));
            }
            let bin_out = bin_cmd
                .arg("-o")
                .arg(&bin_rmeta)
                .arg("src/main.rs")
                .output()
                .map_err(|e| format!("failed to run `rustc` on main.rs: {e}"))?;
            ok = bin_out.status.success();
            for l in String::from_utf8_lossy(&bin_out.stderr).lines() {
                diag_lines.push(l.to_string());
            }
        }

        let _ = fs::remove_file(&lib_rmeta);
        let _ = fs::remove_file(&bin_rmeta);

        if !ok {
            return Ok((false, diag_lines, "fast-rmeta".to_string()));
        }
        "fast-rmeta".to_string()
    } else {
        // Strictly offline per SECURITY.md (never triggers network fetches)
        let out = Command::new("cargo")
            .current_dir(cleanroom_dir)
            .args([
                "check",
                "--workspace",
                "--offline",
                "--message-format=json",
                "--quiet",
            ])
            .output()
            .map_err(|e| format!("failed to run `cargo check --offline`: {e}"))?;
        for l in String::from_utf8_lossy(&out.stdout).lines() {
            diag_lines.push(l.to_string());
        }
        for l in String::from_utf8_lossy(&out.stderr).lines() {
            diag_lines.push(l.to_string());
        }
        if !out.status.success() {
            return Ok((false, diag_lines, "cargo-check-offline".to_string()));
        }
        "cargo-check-offline".to_string()
    };

    if let Some(cmd) = verify_cmd {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            let out = if cfg!(windows) {
                Command::new("cmd")
                    .current_dir(cleanroom_dir)
                    .args(["/C", trimmed])
                    .output()
            } else {
                Command::new("sh")
                    .current_dir(cleanroom_dir)
                    .args(["-c", trimmed])
                    .output()
            }
            .map_err(|e| format!("failed to execute verify command `{trimmed}`: {e}"))?;
            if !out.status.success() {
                for l in String::from_utf8_lossy(&out.stderr).lines() {
                    diag_lines.push(l.to_string());
                }
                for l in String::from_utf8_lossy(&out.stdout).lines() {
                    diag_lines.push(l.to_string());
                }
                return Ok((false, diag_lines, format!("{mode}+verify-cmd")));
            }
        }
    }

    Ok((true, diag_lines, mode))
}

fn attribute_culprits_from_diagnostics(
    diag_lines: &[String],
    attrs: &[LineAttribution],
) -> (BTreeSet<String>, HashMap<String, Vec<String>>) {
    let mut culprits = BTreeSet::new();
    let mut diag_by_agent: HashMap<String, Vec<String>> = HashMap::new();

    for line in diag_lines {
        let Ok(val) = JsonVal::parse(line) else {
            continue;
        };
        let msg_obj = if val.get_str("reason") == Some("compiler-message") {
            match val.get("message") {
                Some(m) => m,
                None => continue,
            }
        } else {
            &val
        };
        if msg_obj.get_str("level") != Some("error") {
            continue;
        }
        let err_msg = msg_obj
            .get_str("message")
            .unwrap_or("compiler error")
            .to_string();
        let Some(spans) = msg_obj.get("spans").and_then(JsonVal::as_arr) else {
            continue;
        };
        for sp in spans {
            let Some(fname_raw) = sp.get_str("file_name") else {
                continue;
            };
            let fname = fname_raw.replace('\\', "/");
            let line_start = sp.get_i64("line_start").unwrap_or(0).max(0) as usize;
            let line_end = sp.get_i64("line_end").unwrap_or(line_start as i64).max(0) as usize;

            for attr in attrs {
                let path_matches =
                    attr.file_path == fname || fname.ends_with(&format!("/{}", attr.file_path));
                if path_matches && line_start <= attr.end_line && line_end >= attr.start_line {
                    culprits.insert(attr.agent_id.clone());
                    diag_by_agent
                        .entry(attr.agent_id.clone())
                        .or_default()
                        .push(format!("{}:{}: {}", attr.file_path, line_start, err_msg));
                }
            }
        }
    }

    (culprits, diag_by_agent)
}

fn check_clean_worktree(repo_root: &Path) -> Result<(), String> {
    let filter_overrides = offline_filter_override_args(repo_root);
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(&filter_overrides)
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["status", "--porcelain", "--untracked-files=no"])
        .output()
        .map_err(|e| format!("failed to run `git status`: {e}"))?;
    if !out.status.success() {
        return Err("failed to check git worktree status".to_string());
    }
    let dirty = String::from_utf8_lossy(&out.stdout);
    if !dirty.trim().is_empty() {
        return Err(format!(
            "strict-clean-worktree guard blocked blitz: tracked files have uncommitted edits:\n{}",
            dirty.trim()
        ));
    }
    Ok(())
}

fn git_stdout(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run `git {}`: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git `{}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Resolve absolute Git directory (works for both relative `--repo` paths and linked worktrees).
fn resolve_absolute_git_dir(repo_root: &Path) -> Result<PathBuf, String> {
    let raw = git_stdout(repo_root, &["rev-parse", "--absolute-git-dir"])?;
    Ok(PathBuf::from(raw))
}

/// Determine the default `sync_worktree` value when the caller omits it: `true` if `branch`
/// resolves to the repository's currently checked-out `HEAD` ref (whether passed as `"HEAD"`,
/// `"main"`, or `"refs/heads/main"`), and `false` for non-checked-out branches.
pub fn resolve_default_sync_worktree(repo_root: &Path, branch: &str) -> bool {
    let head_sym = git_stdout(repo_root, &["symbolic-ref", "-q", "HEAD"]).ok();
    let target_ref = if branch == "HEAD" {
        head_sym.clone().unwrap_or_else(|| "HEAD".to_string())
    } else if branch.starts_with("refs/") {
        branch.to_string()
    } else {
        format!("refs/heads/{branch}")
    };
    match &head_sym {
        Some(h) => target_ref == *h || target_ref == "HEAD",
        None => target_ref == "HEAD",
    }
}

/// Check `git worktree list --porcelain -z` to ensure `target_ref` is not checked out in another
/// linked/main worktree whose index and working tree would become desynchronized.
fn check_branch_not_checked_out_in_other_worktree(
    repo_root: &Path,
    target_ref: &str,
) -> Result<(), String> {
    if target_ref == "HEAD" {
        return Ok(());
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["worktree", "list", "--porcelain", "-z"])
        .output()
        .map_err(|e| format!("failed to run `git worktree list`: {e}"))?;
    if !out.status.success() {
        return Ok(());
    }
    let current_top = git_stdout(repo_root, &["rev-parse", "--show-toplevel"])
        .ok()
        .and_then(|p| fs::canonicalize(p).ok())
        .or_else(|| fs::canonicalize(repo_root).ok());

    let mut cur_wt: Option<PathBuf> = None;
    for chunk in out.stdout.split(|&b| b == 0) {
        if chunk.is_empty() {
            cur_wt = None;
            continue;
        }
        let Ok(line) = std::str::from_utf8(chunk) else {
            continue;
        };
        if let Some(wt_path) = line.strip_prefix("worktree ") {
            cur_wt = Some(PathBuf::from(wt_path));
        } else if let Some(br) = line.strip_prefix("branch ") {
            if br == target_ref {
                if let Some(ref wt) = cur_wt {
                    let wt_canon = fs::canonicalize(wt).unwrap_or_else(|_| wt.clone());
                    let is_self = current_top.as_ref().is_some_and(|c| *c == wt_canon);
                    if !is_self {
                        return Err(format!(
                            "worktree guard blocked blitz: target `{target_ref}` is checked out in another worktree `{}`",
                            wt.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Resolve the canonical target Git ref and enforce branch/worktree consistency guards BEFORE
/// synthesizing or committing anything.
fn resolve_and_guard_target_ref(
    repo_root: &Path,
    branch: &str,
    sync_worktree: bool,
) -> Result<(String, String), String> {
    let head_sym = git_stdout(repo_root, &["symbolic-ref", "-q", "HEAD"]).ok();
    let target_ref = if branch == "HEAD" {
        head_sym.clone().unwrap_or_else(|| "HEAD".to_string())
    } else if branch.starts_with("refs/") {
        branch.to_string()
    } else {
        format!("refs/heads/{branch}")
    };

    let targets_checked_out_head = match &head_sym {
        Some(h) => target_ref == *h || target_ref == "HEAD",
        None => target_ref == "HEAD",
    };

    if sync_worktree && !targets_checked_out_head {
        return Err(format!(
            "branch guard blocked `--sync-worktree`: target `{target_ref}` does not match checked-out HEAD `{}`",
            head_sym.as_deref().unwrap_or("DETACHED")
        ));
    }
    if !sync_worktree && targets_checked_out_head {
        return Err(format!(
            "worktree consistency guard: advancing checked-out branch `{target_ref}` without `--sync-worktree` would desync index/worktree; pass `--sync-worktree` or target a non-checked-out `--branch`"
        ));
    }

    check_branch_not_checked_out_in_other_worktree(repo_root, &target_ref)?;

    let parent_oid = git_stdout(repo_root, &["rev-parse", "--verify", &target_ref])?;
    Ok((target_ref, parent_oid))
}

type CommitTreeMap = BTreeMap<String, (String, String)>;

/// List all tracked entries (`rel_path -> (mode, oid)`) and detect gitlink (`160000 commit`)
/// submodules in one `git ls-tree -r -z` call.
fn list_commit_tree_entries(
    repo_root: &Path,
    commit_oid: &str,
) -> Result<(BTreeSet<String>, CommitTreeMap, bool), String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-tree", "-r", "-z", commit_oid])
        .output()
        .map_err(|e| format!("failed to run `git ls-tree`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-tree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut paths = BTreeSet::new();
    let mut blobs = BTreeMap::new();
    let mut has_submodules = false;
    for chunk in out.stdout.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(chunk) {
            if let Some((meta, rel_path)) = text.split_once('\t') {
                let mut parts = meta.split_whitespace();
                let mode = parts.next().unwrap_or("");
                let kind = parts.next().unwrap_or("");
                let oid = parts.next().unwrap_or("");
                if mode == "160000" || kind == "commit" {
                    has_submodules = true;
                } else if kind == "blob" && !oid.is_empty() {
                    blobs.insert(rel_path.to_string(), (mode.to_string(), oid.to_string()));
                }
                paths.insert(rel_path.to_string());
            }
        }
    }
    Ok((paths, blobs, has_submodules))
}

/// Read a single UTF-8 file from `commit_oid`'s Git tree (`git show <commit_oid>:<rel_path>`).
fn read_commit_blob_utf8(
    repo_root: &Path,
    commit_oid: &str,
    rel_path: &str,
) -> Result<String, String> {
    let spec = format!("{commit_oid}:{rel_path}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["cat-file", "blob", &spec])
        .output()
        .map_err(|e| format!("failed to run `git cat-file blob {spec}`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "target file `{rel_path}` not found in commit `{commit_oid}`"
        ));
    }
    String::from_utf8(out.stdout)
        .map_err(|_| format!("target file `{rel_path}` in `{commit_oid}` is not valid UTF-8"))
}

/// Materialize the **complete** Git tree of `parent_oid` (including `Cargo.toml`, `src/`,
/// `tests/`, `examples/`, `benches/`, workspace members) into a unique per-batch Cleanroom
/// directory using an isolated temporary index file.
/// Acquire the persistent Warm Delta Cleanroom (`<git_dir>/lunasense/blitz_warm_cr` + shared
/// `rustc -C incremental` cache) when no gitlink submodules are present and the non-blocking lock
/// is free; seamlessly fall back to [`prepare_isolated_cleanroom`] under concurrency or submodules.
/// Build `-c filter.<name>.*` CLI overrides disabling all external smudge/process filter commands
/// so `git checkout-index` stays 100% offline (`SECURITY.md`) while keeping built-in Git EOL,
/// `ident`, and `working-tree-encoding` conversions active.
fn offline_filter_override_args(repo_root: &Path) -> Vec<String> {
    let mut filter_names: BTreeSet<String> = BTreeSet::new();
    filter_names.insert("lfs".to_string());
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "config",
            "--name-only",
            "--get-regexp",
            r"^filter\..*\.(smudge|process|required)$",
        ])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("filter.") {
                if let Some((name, _)) = rest.rsplit_once('.') {
                    if !name.is_empty()
                        && !name
                            .chars()
                            .any(|c| c.is_control() || c == '=' || c.is_whitespace())
                    {
                        filter_names.insert(name.to_string());
                    }
                }
            }
        }
    }
    let mut args = Vec::with_capacity(filter_names.len() * 8);
    for name in filter_names {
        args.push("-c".to_string());
        args.push(format!("filter.{name}.clean="));
        args.push("-c".to_string());
        args.push(format!("filter.{name}.smudge="));
        args.push("-c".to_string());
        args.push(format!("filter.{name}.process="));
        args.push("-c".to_string());
        args.push(format!("filter.{name}.required=false"));
    }
    args
}

fn resolve_common_git_dir(repo_root: &Path, abs_git_dir: &Path) -> PathBuf {
    if let Ok(raw) = git_stdout(repo_root, &["rev-parse", "--git-common-dir"]) {
        let p = Path::new(&raw);
        if p.is_absolute() {
            return p.to_path_buf();
        }
        return repo_root.join(p);
    }
    abs_git_dir.to_path_buf()
}

/// Parse a Git LFS v1 pointer (`<= 256` bytes) and return its validated 64-hex SHA-256 OID.
fn parse_lfs_pointer_sha256(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.starts_with("version https://git-lfs.github.com/spec/v1\n")
        && !text.starts_with("version https://git-lfs.github.com/spec/v1\r\n")
    {
        return None;
    }
    for line in text.lines() {
        if let Some(hex) = line.trim().strip_prefix("oid sha256:") {
            if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Some(hex);
            }
        }
    }
    None
}

/// Hydrate checked-out Git LFS pointer files strictly from the local `.git/lfs/objects` cache,
/// never attempting any network fetch when an LFS object is uncached locally.
fn hydrate_local_lfs_pointers<'a, I>(
    abs_git_dir: &Path,
    common_git_dir: &Path,
    work_dir: &Path,
    rel_paths: I,
) where
    I: IntoIterator<Item = &'a str>,
{
    let lfs_roots = [
        common_git_dir.join("lfs").join("objects"),
        abs_git_dir.join("lfs").join("objects"),
    ];
    if !lfs_roots.iter().any(|r| r.is_dir()) {
        return;
    }
    for rel in rel_paths {
        let disk = work_dir.join(rel);
        let Ok(meta) = fs::symlink_metadata(&disk) else {
            continue;
        };
        if !meta.is_file() || meta.len() > 256 {
            continue;
        }
        let Ok(raw) = fs::read(&disk) else {
            continue;
        };
        let Some(oid) = parse_lfs_pointer_sha256(&raw) else {
            continue;
        };
        for root in &lfs_roots {
            let cached = root.join(&oid[0..2]).join(&oid[2..4]).join(oid);
            if cached.is_file() {
                let _ = fs::remove_file(&disk);
                let _ = fs::copy(&cached, &disk);
                break;
            }
        }
    }
}

/// Run `git checkout-index` into `dest_worktree` with external smudge/process filters disabled
/// (`SECURITY.md` offline guarantee), streaming NUL-delimited `paths` from a background writer
/// thread so arbitrarily large path lists can never deadlock OS pipes.
fn checkout_index_paths_offline(
    abs_git_dir: &Path,
    index_file: &Path,
    dest_worktree: &Path,
    filter_overrides: &[String],
    paths: &[String],
) -> Result<(), String> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut stdin_bytes = Vec::with_capacity(paths.len() * 32);
    for p in paths {
        stdin_bytes.extend_from_slice(p.as_bytes());
        stdin_bytes.push(0);
    }
    let mut cmd = Command::new("git");
    cmd.arg("--git-dir")
        .arg(abs_git_dir)
        .arg("--work-tree")
        .arg(dest_worktree)
        .args(filter_overrides)
        .env("GIT_INDEX_FILE", index_file)
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["checkout-index", "-f", "-z", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn `git checkout-index`: {e}"))?;
    let child_stdin = child.stdin.take();
    let writer = std::thread::spawn(move || -> Result<(), String> {
        if let Some(mut sin) = child_stdin {
            sin.write_all(&stdin_bytes)
                .map_err(|e| format!("failed writing paths to `git checkout-index`: {e}"))?;
        }
        Ok(())
    });

    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on `git checkout-index`: {e}"))?;
    let write_res = writer
        .join()
        .map_err(|_| "`git checkout-index` stdin writer thread panicked".to_string())?;
    write_res?;
    if !out.status.success() {
        return Err(format!(
            "`git checkout-index` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Compute a deterministic 64-bit FNV-1a fingerprint of all checkout-conversion inputs:
/// every `.gitattributes` blob OID in `tree_blobs`, `core.autocrlf`/`core.eol`/`core.attributesfile`,
/// `.git/info/attributes`, and global gitattributes file contents.
fn compute_checkout_attr_fingerprint(
    repo_root: &Path,
    abs_git_dir: &Path,
    common_git_dir: &Path,
    tree_blobs: &CommitTreeMap,
) -> String {
    let mut buf = Vec::new();
    for (path, (mode, oid)) in tree_blobs {
        if path == ".gitattributes" || path.ends_with("/.gitattributes") {
            buf.extend_from_slice(b"tree_attr:");
            buf.extend_from_slice(path.as_bytes());
            buf.push(b':');
            buf.extend_from_slice(mode.as_bytes());
            buf.push(b':');
            buf.extend_from_slice(oid.as_bytes());
            buf.push(b'\n');
        }
    }
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "config",
            "--get-regexp",
            r"^core\.(autocrlf|eol|attributesfile)$",
        ])
        .output()
    {
        buf.extend_from_slice(b"cfg:");
        buf.extend_from_slice(&out.stdout);
        buf.push(b'\n');
    }

    let mut attr_files = vec![
        abs_git_dir.join("info").join("attributes"),
        common_git_dir.join("info").join("attributes"),
    ];
    if let Ok(custom) = git_stdout(
        repo_root,
        &["config", "--path", "--get", "core.attributesfile"],
    ) {
        if !custom.is_empty() {
            attr_files.push(PathBuf::from(custom));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            attr_files.push(PathBuf::from(xdg).join("git").join("attributes"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            attr_files.push(
                PathBuf::from(home)
                    .join(".config")
                    .join("git")
                    .join("attributes"),
            );
        }
    }
    for af in attr_files {
        if let Ok(bytes) = fs::read(&af) {
            buf.extend_from_slice(b"file:");
            buf.extend_from_slice(af.to_string_lossy().as_bytes());
            buf.push(b':');
            buf.extend_from_slice(&bytes);
            buf.push(b'\n');
        }
    }
    format!("{:016x}", crate::bvocab::fnv1a_64_raw(&buf))
}

fn load_warm_checkout_state(
    state_path: &Path,
) -> (Option<String>, BTreeMap<String, String>, BTreeSet<String>) {
    let Ok(raw) = fs::read_to_string(state_path) else {
        return (None, BTreeMap::new(), BTreeSet::new());
    };
    let Ok(doc) = JsonVal::parse(&raw) else {
        return (None, BTreeMap::new(), BTreeSet::new());
    };
    let attr_fp = doc.get_str("attr_fp").map(str::to_string);
    let mut blobs = BTreeMap::new();
    if let Some(arr) = doc.get("blobs").and_then(JsonVal::as_arr) {
        for item in arr {
            if let (Some(p), Some(tag)) = (item.get_str("path"), item.get_str("tag")) {
                blobs.insert(p.to_string(), tag.to_string());
            }
        }
    }
    let mut dirty = BTreeSet::new();
    if let Some(arr) = doc.get("dirty").and_then(JsonVal::as_arr) {
        for item in arr {
            if let Some(p) = item.as_str() {
                dirty.insert(p.to_string());
            }
        }
    }
    (attr_fp, blobs, dirty)
}

fn save_warm_checkout_state(
    state_path: &Path,
    attr_fp: &str,
    tree_blobs: &CommitTreeMap,
    dirty_paths: &[String],
) -> Result<(), String> {
    let blobs_arr: Vec<JsonVal> = tree_blobs
        .iter()
        .map(|(p, (mode, oid))| {
            JsonVal::Obj(vec![
                ("path".to_string(), JsonVal::Str(p.clone())),
                ("tag".to_string(), JsonVal::Str(format!("{mode}:{oid}"))),
            ])
        })
        .collect();
    let dirty_arr: Vec<JsonVal> = dirty_paths
        .iter()
        .map(|p| JsonVal::Str(p.clone()))
        .collect();
    let doc = JsonVal::Obj(vec![
        ("attr_fp".to_string(), JsonVal::Str(attr_fp.to_string())),
        ("blobs".to_string(), JsonVal::Arr(blobs_arr)),
        ("dirty".to_string(), JsonVal::Arr(dirty_arr)),
    ]);
    fs::write(state_path, doc.to_json_string())
        .map_err(|e| format!("failed writing warm checkout state: {e}"))
}

/// Remove every untracked file (e.g. Cargo-generated `Cargo.lock` or verify artifacts) and every
/// directory not anchoring a tracked path in `tree_paths` (preserving only top-level `target/`).
fn sanitize_warm_cleanroom_workspace(
    warm_dir: &Path,
    tree_paths: &BTreeSet<String>,
) -> Result<(), String> {
    if !warm_dir.exists() {
        return Ok(());
    }
    let mut expected_dirs: BTreeSet<String> = BTreeSet::new();
    for rel in tree_paths {
        let mut cur = rel.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !parent.is_empty() {
                if !expected_dirs.insert(parent.to_string()) {
                    break;
                }
                cur = parent;
            } else {
                break;
            }
        }
    }

    fn walk_clean(
        cur_dir: &Path,
        rel_prefix: &str,
        tree_paths: &BTreeSet<String>,
        expected_dirs: &BTreeSet<String>,
    ) -> Result<(), String> {
        let rd = fs::read_dir(cur_dir)
            .map_err(|e| format!("failed to read warm cleanroom `{}`: {e}", cur_dir.display()))?;
        for entry in rd {
            let entry = entry.map_err(|e| format!("warm cleanroom dir entry error: {e}"))?;
            let path = entry.path();
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                let _ = fs::remove_dir_all(&path).or_else(|_| fs::remove_file(&path));
                continue;
            };
            let rel = if rel_prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{rel_prefix}/{name_str}")
            };
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("failed to stat `{}`: {e}", path.display()))?;

            if rel == "target"
                && meta.is_dir()
                && !tree_paths.contains("target")
                && !expected_dirs.contains("target")
            {
                continue;
            }

            if meta.is_dir() {
                if !expected_dirs.contains(&rel) {
                    fs::remove_dir_all(&path).map_err(|e| {
                        format!("failed to remove stale warm dir `{}`: {e}", path.display())
                    })?;
                } else {
                    walk_clean(&path, &rel, tree_paths, expected_dirs)?;
                }
            } else if !tree_paths.contains(&rel) {
                fs::remove_file(&path).map_err(|e| {
                    format!(
                        "failed to remove untracked warm file `{}`: {e}",
                        path.display()
                    )
                })?;
            }
        }
        Ok(())
    }

    walk_clean(warm_dir, "", tree_paths, &expected_dirs)
}

/// Sync `warm_dir` to `parent_oid` via Git's native `checkout-index` (preserving unchanged file
/// `mtime`s for `rustc -C incremental`, honoring `.gitattributes`/`core.autocrlf`, re-checking out
/// all files if attributes/config changed, and keeping all filters strictly offline).
#[allow(clippy::too_many_arguments)]
fn sync_warm_cleanroom_via_git(
    repo_root: &Path,
    abs_git_dir: &Path,
    warm_dir: &Path,
    state_path: &Path,
    parent_oid: &str,
    tree_paths: &BTreeSet<String>,
    tree_blobs: &CommitTreeMap,
    touched_paths: &[String],
) -> Result<(), String> {
    fs::create_dir_all(warm_dir).map_err(|e| {
        format!(
            "failed creating warm cleanroom `{}`: {e}",
            warm_dir.display()
        )
    })?;
    sanitize_warm_cleanroom_workspace(warm_dir, tree_paths)?;

    let common_git_dir = resolve_common_git_dir(repo_root, abs_git_dir);
    let attr_fp =
        compute_checkout_attr_fingerprint(repo_root, abs_git_dir, &common_git_dir, tree_blobs);
    let (prev_fp, prev_blobs, prev_dirty) = load_warm_checkout_state(state_path);
    let full_refresh = prev_fp.as_deref() != Some(attr_fp.as_str());

    let mut attr_paths: Vec<String> = Vec::new();
    let mut to_checkout: Vec<String> = Vec::new();
    for (path, (mode, oid)) in tree_blobs {
        if path == ".gitattributes" || path.ends_with("/.gitattributes") {
            attr_paths.push(path.clone());
        }
        let tag = format!("{mode}:{oid}");
        let disk_path = warm_dir.join(path);
        let needs_checkout = full_refresh
            || prev_dirty.contains(path)
            || prev_blobs.get(path) != Some(&tag)
            || disk_path.symlink_metadata().is_err();
        if needs_checkout {
            // Unlink before checkout so any hardlink or mode change is replaced cleanly
            let _ = fs::remove_file(&disk_path);
            to_checkout.push(path.clone());
        }
    }

    if !to_checkout.is_empty() {
        let tmp_idx = abs_git_dir.join(format!("lunasense_warm_idx_{}", next_unique_nonce()));
        let read_res = Command::new("git")
            .arg("--git-dir")
            .arg(abs_git_dir)
            .env("GIT_INDEX_FILE", &tmp_idx)
            .args(["read-tree", parent_oid])
            .output()
            .map_err(|e| format!("warm `git read-tree` failed: {e}"))?;
        if !read_res.status.success() {
            let _ = fs::remove_file(&tmp_idx);
            return Err(format!(
                "warm `git read-tree` failed: {}",
                String::from_utf8_lossy(&read_res.stderr).trim()
            ));
        }

        let filter_overrides = offline_filter_override_args(repo_root);
        // Materialize in-tree `.gitattributes` files first so `--work-tree=<warm_dir>` applies
        // `parent_oid`'s exact checkout attributes even when `repo_root` is on a different branch.
        let attr_res = if !attr_paths.is_empty() {
            checkout_index_paths_offline(
                abs_git_dir,
                &tmp_idx,
                warm_dir,
                &filter_overrides,
                &attr_paths,
            )
        } else {
            Ok(())
        };
        let co_res = attr_res.and_then(|()| {
            checkout_index_paths_offline(
                abs_git_dir,
                &tmp_idx,
                warm_dir,
                &filter_overrides,
                &to_checkout,
            )
        });
        let _ = fs::remove_file(&tmp_idx);
        co_res?;

        hydrate_local_lfs_pointers(
            abs_git_dir,
            &common_git_dir,
            warm_dir,
            to_checkout.iter().map(String::as_str),
        );
    }

    save_warm_checkout_state(state_path, &attr_fp, tree_blobs, touched_paths)
}

fn prepare_blitz_cleanroom(
    repo_root: &Path,
    abs_git_dir: &Path,
    parent_oid: &str,
    tree_paths: &BTreeSet<String>,
    tree_blobs: &CommitTreeMap,
    has_submodules: bool,
    touched_paths: &[String],
) -> Result<CleanroomGuard, String> {
    if !has_submodules {
        let base_dir = abs_git_dir.join("lunasense");
        let _ = fs::create_dir_all(&base_dir);
        let lock_path = base_dir.join("blitz_warm.lock");
        let lock_acquired = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .is_ok();
        if lock_acquired {
            let warm_dir = base_dir.join("blitz_warm_cr");
            let incr_dir = base_dir.join("blitz_rustc_incr");
            let state_path = base_dir.join("blitz_warm_checkout_state.json");
            let guard = CleanroomGuard::Warm {
                dir: warm_dir.clone(),
                lock_path,
                incr_dir,
                transient_new_files: Vec::new(),
            };
            if sync_warm_cleanroom_via_git(
                repo_root,
                abs_git_dir,
                &warm_dir,
                &state_path,
                parent_oid,
                tree_paths,
                tree_blobs,
                touched_paths,
            )
            .is_ok()
            {
                let host_deps = repo_root.join("target/debug/deps");
                let clean_deps = warm_dir.join("target/debug/deps");
                if host_deps.is_dir() && !clean_deps.is_dir() {
                    let _ = hardlink_dir_recursive(&host_deps, &clean_deps);
                }
                return Ok(guard);
            }
            drop(guard);
        }
    }
    prepare_isolated_cleanroom(repo_root, abs_git_dir, parent_oid)
}

/// Materialize the **complete** Git tree of `parent_oid` (including `Cargo.toml`, `src/`,
/// `tests/`, `examples/`, `benches/`, workspace members) into a unique per-batch Cleanroom
/// directory using an isolated temporary index file with external network filters disabled.
fn prepare_isolated_cleanroom(
    repo_root: &Path,
    abs_git_dir: &Path,
    parent_oid: &str,
) -> Result<CleanroomGuard, String> {
    let nonce = next_unique_nonce();
    let cleanroom = abs_git_dir
        .join("lunasense")
        .join(format!("blitz_run_{nonce}"));
    fs::create_dir_all(&cleanroom)
        .map_err(|e| format!("failed to create cleanroom `{}`: {e}", cleanroom.display()))?;
    let guard = CleanroomGuard::Isolated(cleanroom);
    let common_git_dir = resolve_common_git_dir(repo_root, abs_git_dir);
    let filter_overrides = offline_filter_override_args(repo_root);

    let tmp_idx = abs_git_dir.join(format!("lunasense_blitz_cr_idx_{nonce}"));
    let read_res = Command::new("git")
        .arg("--git-dir")
        .arg(abs_git_dir)
        .env("GIT_INDEX_FILE", &tmp_idx)
        .args(["read-tree", parent_oid])
        .output()
        .map_err(|e| format!("failed to run `git read-tree` for cleanroom: {e}"))?;
    if !read_res.status.success() {
        let _ = fs::remove_file(&tmp_idx);
        return Err(format!(
            "cleanroom read-tree failed: {}",
            String::from_utf8_lossy(&read_res.stderr).trim()
        ));
    }

    let co_res = Command::new("git")
        .arg("--git-dir")
        .arg(abs_git_dir)
        .arg("--work-tree")
        .arg(guard.path())
        .args(&filter_overrides)
        .env("GIT_INDEX_FILE", &tmp_idx)
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["checkout-index", "-a", "-f"])
        .output()
        .map_err(|e| format!("failed to run `git checkout-index` for cleanroom: {e}"))?;
    let _ = fs::remove_file(&tmp_idx);
    if !co_res.status.success() {
        return Err(format!(
            "cleanroom checkout-index failed: {}",
            String::from_utf8_lossy(&co_res.stderr).trim()
        ));
    }

    // Detect any gitlink (`160000 commit`) submodules in `parent_oid` and populate them from local
    // submodule Git objects without ever performing network fetches.
    let ls_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-tree", "-r", "-z", parent_oid])
        .output()
        .map_err(|e| format!("failed to inspect submodules via `git ls-tree`: {e}"))?;
    if ls_out.status.success() {
        let mut blob_paths: Vec<&str> = Vec::new();
        for entry in ls_out.stdout.split(|&b| b == 0) {
            if entry.is_empty() {
                continue;
            }
            let Ok(text) = std::str::from_utf8(entry) else {
                continue;
            };
            let Some((meta, sub_path)) = text.split_once('\t') else {
                continue;
            };
            let mut parts = meta.split_whitespace();
            let mode = parts.next().unwrap_or("");
            let kind = parts.next().unwrap_or("");
            let sub_oid = parts.next().unwrap_or("");
            if kind == "blob" {
                blob_paths.push(sub_path);
                continue;
            }
            if mode != "160000" || kind != "commit" || sub_oid.is_empty() {
                continue;
            }
            let local_sub_wt = repo_root.join(sub_path);
            let local_sub_mod = abs_git_dir.join("modules").join(sub_path);
            let sub_git_source = if local_sub_wt.join(".git").exists() {
                local_sub_wt
            } else if local_sub_mod.is_dir() {
                local_sub_mod
            } else {
                return Err(format!(
                    "cleanroom blocked: submodule `{sub_path}` (commit `{sub_oid}`) is not initialized locally"
                ));
            };
            let verify_obj = Command::new("git")
                .arg("-C")
                .arg(&sub_git_source)
                .args(["cat-file", "-e", &format!("{sub_oid}^{{tree}}")])
                .output()
                .map_err(|e| format!("failed to inspect submodule `{sub_path}`: {e}"))?;
            if !verify_obj.status.success() {
                return Err(format!(
                    "cleanroom blocked: submodule `{sub_path}` is missing local commit `{sub_oid}`"
                ));
            }
            let sub_dest = guard.path().join(sub_path);
            fs::create_dir_all(&sub_dest)
                .map_err(|e| format!("create_dir_all submodule `{sub_path}`: {e}"))?;
            let sub_idx =
                abs_git_dir.join(format!("lunasense_blitz_sub_idx_{}", next_unique_nonce()));
            let sub_rt = Command::new("git")
                .arg("-C")
                .arg(&sub_git_source)
                .env("GIT_INDEX_FILE", &sub_idx)
                .args(["read-tree", sub_oid])
                .output()
                .map_err(|e| format!("submodule `{sub_path}` read-tree failed: {e}"))?;
            if !sub_rt.status.success() {
                let _ = fs::remove_file(&sub_idx);
                return Err(format!(
                    "submodule `{sub_path}` read-tree failed: {}",
                    String::from_utf8_lossy(&sub_rt.stderr).trim()
                ));
            }
            let sub_filter_overrides = offline_filter_override_args(&sub_git_source);
            let mut sub_prefix = sub_dest.to_string_lossy().replace('\\', "/");
            if !sub_prefix.ends_with('/') {
                sub_prefix.push('/');
            }
            let sub_co = Command::new("git")
                .arg("-C")
                .arg(&sub_git_source)
                .args(&sub_filter_overrides)
                .env("GIT_INDEX_FILE", &sub_idx)
                .env("GIT_LFS_SKIP_SMUDGE", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .args([
                    "checkout-index",
                    "-a",
                    "-f",
                    &format!("--prefix={sub_prefix}"),
                ])
                .output()
                .map_err(|e| format!("submodule `{sub_path}` checkout-index failed: {e}"))?;
            let _ = fs::remove_file(&sub_idx);
            if !sub_co.status.success() {
                return Err(format!(
                    "submodule `{sub_path}` checkout-index failed: {}",
                    String::from_utf8_lossy(&sub_co.stderr).trim()
                ));
            }
        }
        hydrate_local_lfs_pointers(abs_git_dir, &common_git_dir, guard.path(), blob_paths);
    }

    let host_deps = repo_root.join("target/debug/deps");
    let clean_deps = guard.path().join("target/debug/deps");
    if host_deps.is_dir() && !clean_deps.is_dir() {
        let _ = hardlink_dir_recursive(&host_deps, &clean_deps);
    }

    Ok(guard)
}

fn promote_files_to_git(
    repo_root: &Path,
    abs_git_dir: &Path,
    parent_oid: &str,
    target_ref: &str,
    modified_files: &BTreeMap<String, String>,
    commit_msg: &str,
    sync_worktree: bool,
) -> Result<String, String> {
    // Build NUL-delimited `--index-info` stream (immune to newline/tab/quote injection)
    let mut idx_bytes: Vec<u8> = Vec::new();
    for (rel, content) in modified_files {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn `git hash-object`: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(content.as_bytes())
                .map_err(|e| format!("failed to write blob `{rel}`: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("`git hash-object` wait failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git hash-object failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        idx_bytes.extend_from_slice(format!("100644 blob {oid}\t{rel}").as_bytes());
        idx_bytes.push(0);
    }

    let idx_path = abs_git_dir.join(format!("lunasense_blitz_idx_{}", next_unique_nonce()));
    let read_res = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .env("GIT_INDEX_FILE", &idx_path)
        .args(["read-tree", parent_oid])
        .output()
        .map_err(|e| format!("failed to run `git read-tree`: {e}"))?;
    if !read_res.status.success() {
        let _ = fs::remove_file(&idx_path);
        return Err(format!(
            "git read-tree failed: {}",
            String::from_utf8_lossy(&read_res.stderr).trim()
        ));
    }

    let mut upd = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .env("GIT_INDEX_FILE", &idx_path)
        .args(["update-index", "-z", "--index-info"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn `git update-index`: {e}"))?;
    if let Some(mut stdin) = upd.stdin.take() {
        stdin
            .write_all(&idx_bytes)
            .map_err(|e| format!("failed to pipe NUL-delimited index info: {e}"))?;
    }
    let upd_out = upd
        .wait_with_output()
        .map_err(|e| format!("`git update-index` wait failed: {e}"))?;
    if !upd_out.status.success() {
        let _ = fs::remove_file(&idx_path);
        return Err(format!(
            "git update-index failed: {}",
            String::from_utf8_lossy(&upd_out.stderr).trim()
        ));
    }

    let tree_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .env("GIT_INDEX_FILE", &idx_path)
        .args(["write-tree"])
        .output()
        .map_err(|e| format!("failed to run `git write-tree`: {e}"))?;
    let _ = fs::remove_file(&idx_path);
    if !tree_out.status.success() {
        return Err(format!(
            "git write-tree failed: {}",
            String::from_utf8_lossy(&tree_out.stderr).trim()
        ));
    }
    let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();

    let mut commit_cmd = Command::new("git");
    commit_cmd.arg("-C").arg(repo_root).args([
        "commit-tree",
        &tree_oid,
        "-p",
        parent_oid,
        "-m",
        commit_msg,
    ]);
    if git_stdout(repo_root, &["config", "user.name"]).is_err() {
        commit_cmd
            .env("GIT_AUTHOR_NAME", "Lunasense Blitz")
            .env("GIT_COMMITTER_NAME", "Lunasense Blitz");
    }
    if git_stdout(repo_root, &["config", "user.email"]).is_err() {
        commit_cmd
            .env("GIT_AUTHOR_EMAIL", "blitz@lunasense.local")
            .env("GIT_COMMITTER_EMAIL", "blitz@lunasense.local");
    }
    let commit_out = commit_cmd
        .output()
        .map_err(|e| format!("failed to run `git commit-tree`: {e}"))?;
    if !commit_out.status.success() {
        return Err(format!(
            "git commit-tree failed: {}",
            String::from_utf8_lossy(&commit_out.stderr).trim()
        ));
    }
    let commit_oid = String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_string();

    // Compare-and-swap ref advance against the exact `parent_oid` we verified against
    let _ = git_stdout(
        repo_root,
        &["update-ref", target_ref, &commit_oid, parent_oid],
    )?;

    if sync_worktree {
        let filter_overrides = offline_filter_override_args(repo_root);
        let out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(&filter_overrides)
            .env("GIT_LFS_SKIP_SMUDGE", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["reset", "--hard", &commit_oid])
            .output()
            .map_err(|e| format!("failed to run `git reset --hard`: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git `reset --hard` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    Ok(commit_oid)
}

/// Stage 3 (`lunasense blitz`): merge disjoint intra-file symbol patches from `N` Zero-Tool
/// subagent responses against the target branch's exact commit tree, verify in an isolated
/// per-batch Cleanroom, isolate broken functions while promoting healthy sibling functions in the
/// same file, and commit atomically through Git's object store.
pub fn run_blitz(
    repo_root: &Path,
    responses: &[BlitzResponseInput],
    cfg: &BlitzConfig,
) -> Result<BlitzReport, String> {
    let t0 = Instant::now();
    if responses.is_empty() {
        return Err("`blitz` requires at least one subagent response".to_string());
    }
    if cfg.strict_clean_worktree {
        check_clean_worktree(repo_root)?;
    }

    let abs_git_dir = resolve_absolute_git_dir(repo_root)?;
    let (target_ref, parent_oid) =
        resolve_and_guard_target_ref(repo_root, &cfg.branch, cfg.sync_worktree)?;
    let (tree_paths, tree_blobs, has_submodules) =
        list_commit_tree_entries(repo_root, &parent_oid)?;

    let mut parsed_patches: Vec<AgentPatch> = Vec::new();
    let mut isolated_agents: BTreeSet<String> = BTreeSet::new();
    let mut repair_packets: Vec<MicroRepairPacket> = Vec::new();

    for resp in responses {
        match parse_luna_patches(&resp.agent_id, &resp.raw_text) {
            Ok(list) => parsed_patches.extend(list),
            Err(parse_err) => {
                if !cfg.partial {
                    return Err(parse_err);
                }
                isolated_agents.insert(resp.agent_id.clone());
                repair_packets.push(MicroRepairPacket {
                    agent_id: resp.agent_id.clone(),
                    file_path: String::new(),
                    symbol: String::new(),
                    diagnostics: vec![parse_err.clone()],
                    repair_prompt: format!(
                        "[Micro-Repair {}] Your output could not be parsed ({parse_err}). Emit ONLY `@replace <file>::<symbol> {{ ... }}`.",
                        resp.agent_id
                    ),
                });
            }
        }
    }

    if parsed_patches.is_empty() {
        return Ok(BlitzReport {
            ok: false,
            promoted_commit: None,
            promoted_agents: Vec::new(),
            isolated_agents: isolated_agents.into_iter().collect(),
            modified_files: Vec::new(),
            micro_repair_packets: repair_packets,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            verification_mode: "none".to_string(),
        });
    }

    // Load referenced existing files directly from `parent_oid`'s Git tree (never from a different
    // checked-out worktree!)
    let mut base_files: BTreeMap<String, String> = BTreeMap::new();
    for ap in &parsed_patches {
        match &ap.op {
            BlitzPatchOp::Replace { file_path, .. }
            | BlitzPatchOp::InsertAfter { file_path, .. }
            | BlitzPatchOp::FileHeader { file_path, .. } => {
                if !base_files.contains_key(file_path) && tree_paths.contains(file_path) {
                    let txt = read_commit_blob_utf8(repo_root, &parent_oid, file_path)?;
                    base_files.insert(file_path.clone(), txt);
                }
            }
            BlitzPatchOp::NewFile { .. } => {}
        }
    }

    let all_refs: Vec<&AgentPatch> = parsed_patches.iter().collect();
    let (pass1_files, pass1_attrs) = synthesize_patches(&base_files, &tree_paths, &all_refs)?;
    let touched_vec: Vec<String> = pass1_files.keys().cloned().collect();
    let mut cleanroom = prepare_blitz_cleanroom(
        repo_root,
        &abs_git_dir,
        &parent_oid,
        &tree_paths,
        &tree_blobs,
        has_submodules,
        &touched_vec,
    )?;

    for (rel, content) in &pass1_files {
        if !base_files.contains_key(rel) {
            cleanroom.track_transient_new_file(rel);
        }
        write_cleanroom_file_unlinked(cleanroom.path(), &cleanroom.path().join(rel), content)?;
    }

    let (pass1_ok, pass1_diags, ver_mode) = verify_cleanroom(
        cleanroom.path(),
        cleanroom.incr_dir(),
        cfg.fast_rmeta,
        cfg.verify_cmd.as_deref(),
    )?;

    let (final_files, promoted_agents) = if pass1_ok {
        let promoted: BTreeSet<String> =
            parsed_patches.iter().map(|p| p.agent_id.clone()).collect();
        (pass1_files, promoted)
    } else if !cfg.partial {
        return Err(format!(
            "blitz verification failed (`--partial` disabled):\n{}",
            pass1_diags.join("\n")
        ));
    } else {
        let (culprits, diag_by_agent) =
            attribute_culprits_from_diagnostics(&pass1_diags, &pass1_attrs);
        if culprits.is_empty() {
            return Err(format!(
                "blitz verification failed and no culprit could be isolated:\n{}",
                pass1_diags
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n")
            ));
        }

        for cid in &culprits {
            isolated_agents.insert(cid.clone());
            let first_patch = parsed_patches.iter().find(|p| &p.agent_id == cid);
            let (fp, sym) = match first_patch.map(|p| &p.op) {
                Some(BlitzPatchOp::Replace {
                    file_path,
                    qualified_symbol,
                    ..
                })
                | Some(BlitzPatchOp::InsertAfter {
                    file_path,
                    qualified_symbol,
                    ..
                }) => (file_path.clone(), qualified_symbol.clone()),
                Some(BlitzPatchOp::FileHeader { file_path, .. })
                | Some(BlitzPatchOp::NewFile { file_path, .. }) => {
                    (file_path.clone(), String::new())
                }
                None => (String::new(), String::new()),
            };
            let diags = diag_by_agent.get(cid).cloned().unwrap_or_default();
            repair_packets.push(MicroRepairPacket {
                agent_id: cid.clone(),
                file_path: fp.clone(),
                symbol: sym.clone(),
                diagnostics: diags.clone(),
                repair_prompt: format!(
                    "[Micro-Repair {cid}] Compiler rejected your patch on `{fp}::{sym}`:\n{}\nFix ONLY this function and reply with `@replace {fp}::{sym} {{ ... }}`.",
                    diags.join("\n")
                ),
            });
        }

        let healthy_refs: Vec<&AgentPatch> = parsed_patches
            .iter()
            .filter(|p| !isolated_agents.contains(&p.agent_id))
            .collect();

        if healthy_refs.is_empty() {
            return Ok(BlitzReport {
                ok: false,
                promoted_commit: None,
                promoted_agents: Vec::new(),
                isolated_agents: isolated_agents.into_iter().collect(),
                modified_files: Vec::new(),
                micro_repair_packets: repair_packets,
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                verification_mode: ver_mode,
            });
        }

        for rel in pass1_files.keys() {
            let dest = cleanroom.path().join(rel);
            if let Some(orig) = base_files.get(rel) {
                write_cleanroom_file_unlinked(cleanroom.path(), &dest, orig)?;
            } else {
                let _ = fs::remove_file(&dest);
                prune_empty_parent_dirs(&dest, cleanroom.path());
            }
        }
        if matches!(cleanroom, CleanroomGuard::Warm { .. }) {
            let _ = sanitize_warm_cleanroom_workspace(cleanroom.path(), &tree_paths);
        }

        let (pass2_files, _) = synthesize_patches(&base_files, &tree_paths, &healthy_refs)?;
        for (rel, content) in &pass2_files {
            write_cleanroom_file_unlinked(cleanroom.path(), &cleanroom.path().join(rel), content)?;
        }

        let (pass2_ok, pass2_diags, _) = verify_cleanroom(
            cleanroom.path(),
            cleanroom.incr_dir(),
            cfg.fast_rmeta,
            cfg.verify_cmd.as_deref(),
        )?;
        if !pass2_ok {
            return Err(format!(
                "blitz pass-2 verification failed after isolating {:?}:\n{}",
                culprits,
                pass2_diags
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n")
            ));
        }

        let promoted: BTreeSet<String> = healthy_refs.iter().map(|p| p.agent_id.clone()).collect();
        (pass2_files, promoted)
    };

    let commit_msg = cfg.commit_message.clone().unwrap_or_else(|| {
        format!(
            "blitz: promote {}/{} symbol-level agents across {} file(s)",
            promoted_agents.len(),
            promoted_agents.len() + isolated_agents.len(),
            final_files.len()
        )
    });

    let commit_oid = promote_files_to_git(
        repo_root,
        &abs_git_dir,
        &parent_oid,
        &target_ref,
        &final_files,
        &commit_msg,
        cfg.sync_worktree,
    )?;

    Ok(BlitzReport {
        ok: true,
        promoted_commit: Some(commit_oid),
        promoted_agents: promoted_agents.into_iter().collect(),
        isolated_agents: isolated_agents.into_iter().collect(),
        modified_files: final_files.keys().cloned().collect(),
        micro_repair_packets: repair_packets,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        verification_mode: ver_mode,
    })
}

/// Serialize a [`PackReport`] to JSON.
pub fn pack_report_to_json(rep: &PackReport) -> JsonVal {
    let pkts = rep
        .packets
        .iter()
        .map(|p| {
            JsonVal::Obj(vec![
                ("agent_id".to_string(), JsonVal::Str(p.agent_id.clone())),
                ("file_path".to_string(), JsonVal::Str(p.file_path.clone())),
                (
                    "qualified_symbol".to_string(),
                    JsonVal::Str(p.qualified_symbol.clone()),
                ),
                ("start_line".to_string(), JsonVal::Num(p.start_line as f64)),
                ("end_line".to_string(), JsonVal::Num(p.end_line as f64)),
                (
                    "current_source".to_string(),
                    JsonVal::Str(p.current_source.clone()),
                ),
                (
                    "contract_context".to_string(),
                    JsonVal::Arr(
                        p.contract_context
                            .iter()
                            .map(|s| JsonVal::Str(s.clone()))
                            .collect(),
                    ),
                ),
                (
                    "zero_tool_prompt".to_string(),
                    JsonVal::Str(p.zero_tool_prompt.clone()),
                ),
            ])
        })
        .collect();

    JsonVal::Obj(vec![
        ("ok".to_string(), JsonVal::Bool(true)),
        (
            "scanned_files".to_string(),
            JsonVal::Num(rep.scanned_files as f64),
        ),
        (
            "scanned_symbols".to_string(),
            JsonVal::Num(rep.scanned_symbols as f64),
        ),
        (
            "full_files_bytes".to_string(),
            JsonVal::Num(rep.full_files_bytes as f64),
        ),
        (
            "packed_prompts_bytes".to_string(),
            JsonVal::Num(rep.packed_prompts_bytes as f64),
        ),
        (
            "compression_ratio".to_string(),
            JsonVal::Num(rep.compression_ratio),
        ),
        ("elapsed_ms".to_string(), JsonVal::Num(rep.elapsed_ms)),
        ("packets".to_string(), JsonVal::Arr(pkts)),
    ])
}

/// Serialize a [`BlitzReport`] to JSON.
pub fn blitz_report_to_json(rep: &BlitzReport) -> JsonVal {
    let repairs = rep
        .micro_repair_packets
        .iter()
        .map(|r| {
            JsonVal::Obj(vec![
                ("agent_id".to_string(), JsonVal::Str(r.agent_id.clone())),
                ("file_path".to_string(), JsonVal::Str(r.file_path.clone())),
                ("symbol".to_string(), JsonVal::Str(r.symbol.clone())),
                (
                    "diagnostics".to_string(),
                    JsonVal::Arr(
                        r.diagnostics
                            .iter()
                            .map(|d| JsonVal::Str(d.clone()))
                            .collect(),
                    ),
                ),
                (
                    "repair_prompt".to_string(),
                    JsonVal::Str(r.repair_prompt.clone()),
                ),
            ])
        })
        .collect();

    JsonVal::Obj(vec![
        ("ok".to_string(), JsonVal::Bool(rep.ok)),
        (
            "promoted_commit".to_string(),
            match &rep.promoted_commit {
                Some(c) => JsonVal::Str(c.clone()),
                None => JsonVal::Null,
            },
        ),
        (
            "promoted_agents".to_string(),
            JsonVal::Arr(
                rep.promoted_agents
                    .iter()
                    .map(|a| JsonVal::Str(a.clone()))
                    .collect(),
            ),
        ),
        (
            "isolated_agents".to_string(),
            JsonVal::Arr(
                rep.isolated_agents
                    .iter()
                    .map(|a| JsonVal::Str(a.clone()))
                    .collect(),
            ),
        ),
        (
            "modified_files".to_string(),
            JsonVal::Arr(
                rep.modified_files
                    .iter()
                    .map(|f| JsonVal::Str(f.clone()))
                    .collect(),
            ),
        ),
        ("micro_repair_packets".to_string(), JsonVal::Arr(repairs)),
        ("elapsed_ms".to_string(), JsonVal::Num(rep.elapsed_ms)),
        (
            "verification_mode".to_string(),
            JsonVal::Str(rep.verification_mode.clone()),
        ),
    ])
}

/// Format a compact JSON string from [`PackReport`] for CLI stdout.
pub fn format_pack_report_json_string(rep: &PackReport) -> String {
    pack_report_to_json(rep).to_json_string()
}

/// Format a compact JSON string from [`BlitzReport`] for CLI stdout.
pub fn format_blitz_report_json_string(rep: &BlitzReport) -> String {
    blitz_report_to_json(rep).to_json_string()
}

/// Helper for escaping diagnostics when needed externally.
pub fn format_blitz_error_json(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(msg))
}
