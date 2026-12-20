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

/// RAII cleanup guard ensuring every per-batch Cleanroom directory is completely wiped (`remove_dir_all`)
/// on exit/error. When `lock_path` is acquired, uses a fixed directory path + fixed `.rmeta` output
/// paths so `rustc -C incremental` achieves ~6.5x faster warm checks while every run starts from a
/// 100% fresh `git checkout-index` directory (zero stale untracked files, zero attribute drift).
struct CleanroomGuard {
    dir: PathBuf,
    incr_dir: Option<PathBuf>,
    cargo_target_dir: Option<PathBuf>,
    lib_rmeta: PathBuf,
    bin_rmeta: PathBuf,
    lock_path: Option<PathBuf>,
}

impl CleanroomGuard {
    fn path(&self) -> &Path {
        &self.dir
    }
}

fn make_tree_writable_best_effort(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        #[cfg(not(unix))]
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
        if let Ok(rd) = fs::read_dir(path) {
            for ent in rd.flatten() {
                make_tree_writable_best_effort(&ent.path());
            }
        }
    }
}

fn remove_dir_all_strict(path: &Path) -> std::io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => {
            make_tree_writable_best_effort(path);
            match fs::remove_dir_all(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
        }
    }
}

impl Drop for CleanroomGuard {
    fn drop(&mut self) {
        let _ = remove_dir_all_strict(&self.dir);
        let _ = fs::remove_file(&self.lib_rmeta);
        let _ = fs::remove_file(&self.bin_rmeta);
        if let Some(ref lp) = self.lock_path {
            let _ = fs::remove_file(lp);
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
    pub instruction: String,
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

/// Compact symbol metadata entry returned by [`run_list_symbols`] (`lunasense pack --list`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolListEntry {
    pub file_path: String,
    pub qualified_symbol: String,
    pub start_line: usize,
    pub end_line: usize,
    pub signature: String,
}

/// Summary report returned by [`run_list_symbols`].
#[derive(Clone, Debug)]
pub struct SymbolListReport {
    pub scanned_files: usize,
    pub total_symbols: usize,
    pub matched_symbols: usize,
    pub elapsed_ms: f64,
    pub symbols: Vec<SymbolListEntry>,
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
    if i >= n {
        return None;
    }
    let is_r = b[i] == b'r' && i + 1 < n && (b[i + 1] == b'"' || b[i + 1] == b'#');
    let is_br = (b[i] == b'b' || b[i] == b'c')
        && i + 2 < n
        && b[i + 1] == b'r'
        && (b[i + 2] == b'"' || b[i + 2] == b'#');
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
    if i >= n {
        return None;
    }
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
    if c == b'"' || ((c == b'b' || c == b'c') && i + 1 < n && b[i + 1] == b'"') {
        let mut p = if c == b'"' { i + 1 } else { i + 2 };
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

const MAX_REPO_SUFFIX_SCAN_ENTRIES: usize = 50_000;

/// Resolve a validated repository-relative file path or a unique trailing path suffix (such as
/// `"blitz.rs"` -> `"src/blitz.rs"` or `"cli/main.rs"` -> `"crates/cli/src/main.rs"`) without
/// ever following symlinks.
///
/// If `repo_root.join(&rel)` (or any intermediate component of `rel`) exists on disk — including
/// as a symlink or non-directory — returns `rel` directly so [`read_repo_file_no_symlink`]
/// enforces its strict symlink/type rejection instead of masking it with a suffix fallback.
pub fn resolve_unique_repo_file_path(
    canon_repo: &Path,
    repo_root: &Path,
    raw_path: &str,
) -> Result<String, String> {
    let rel = validate_repo_rel_path(raw_path)?;
    let segs: Vec<&str> = rel.split('/').collect();
    let mut cur = repo_root.to_path_buf();
    let mut missing = false;
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Ok(rel);
                }
                if idx + 1 < segs.len() && !m.is_dir() {
                    return Ok(rel);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing = true;
                break;
            }
            Err(_) => return Ok(rel),
        }
    }
    if !missing {
        return Ok(rel);
    }

    let suffix_needle = format!("/{rel}");
    let mut matches: Vec<String> = Vec::new();
    let mut scanned: usize = 0;
    let mut stack: Vec<(PathBuf, String)> = vec![(repo_root.to_path_buf(), String::new())];

    while let Some((dir, prefix)) = stack.pop() {
        let rd = fs::read_dir(&dir)
            .map_err(|e| format!("failed to scan repository `{}`: {e}", dir.display()))?;
        for ent_res in rd {
            let Ok(ent) = ent_res else {
                continue;
            };
            scanned = scanned.saturating_add(1);
            if scanned > MAX_REPO_SUFFIX_SCAN_ENTRIES {
                return Err(format!(
                    "target file `{rel}` not found directly and repository exceeds {MAX_REPO_SUFFIX_SCAN_ENTRIES} entries for suffix scan; pass exact repo-relative path"
                ));
            }
            let fname = ent.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            if name_str == ".git" || name_str == "target" || name_str == "node_modules" {
                continue;
            }
            let ep = ent.path();
            let Ok(meta) = fs::symlink_metadata(&ep) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let child_rel = if prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{prefix}/{name_str}")
            };
            if meta.is_dir() {
                stack.push((ep, child_rel));
            } else if meta.is_file() && child_rel.ends_with(&suffix_needle) {
                if let Ok(canon_f) = fs::canonicalize(&ep) {
                    if canon_f.starts_with(canon_repo) {
                        matches.push(child_rel);
                    }
                }
            }
        }
    }

    matches.sort();
    match matches.len() {
        0 => Err(format!("target file `{rel}` not found")),
        1 => Ok(matches.remove(0)),
        n => {
            let preview = matches
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "ambiguous target file suffix `{rel}` ({n} matches: {preview}); specify exact repo-relative path"
            ))
        }
    }
}

/// Fast lexical symbol discovery (`lunasense pack --list <file_or_suffix> [--filter <substr>]`).
pub fn run_list_symbols(
    repo_root: &Path,
    file_specs: &[String],
    filter: Option<&str>,
) -> Result<SymbolListReport, String> {
    let t0 = Instant::now();
    if file_specs.is_empty() {
        return Err("`pack --list` requires at least one file path or suffix".to_string());
    }
    let canon_repo = fs::canonicalize(repo_root)
        .map_err(|e| format!("failed to canonicalize repo `{}`: {e}", repo_root.display()))?;
    let needle_lower = filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut ordered_rels: Vec<String> = Vec::new();
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    for raw in file_specs {
        let rel = resolve_unique_repo_file_path(&canon_repo, repo_root, raw)?;
        if !files.contains_key(&rel) {
            let txt = read_repo_file_no_symlink(&canon_repo, repo_root, &rel)?;
            files.insert(rel.clone(), txt);
            ordered_rels.push(rel);
        }
    }

    let mut total_symbols = 0usize;
    let mut symbols = Vec::new();
    for rel in &ordered_rels {
        let Some(src) = files.get(rel) else {
            continue;
        };
        let spans = extract_symbol_spans(rel, src);
        total_symbols += spans.len();
        for sp in spans {
            let keep = match needle_lower.as_deref() {
                None => true,
                Some(n) => {
                    sp.qualified_name.to_ascii_lowercase().contains(n)
                        || sp.signature_preview.to_ascii_lowercase().contains(n)
                        || sp
                            .trait_qualified_name
                            .as_ref()
                            .is_some_and(|tq| tq.to_ascii_lowercase().contains(n))
                }
            };
            if keep {
                symbols.push(SymbolListEntry {
                    file_path: sp.file_path,
                    qualified_symbol: sp.qualified_name,
                    start_line: sp.start_line,
                    end_line: sp.end_line,
                    signature: sp.signature_preview,
                });
            }
        }
    }

    Ok(SymbolListReport {
        scanned_files: files.len(),
        total_symbols,
        matched_symbols: symbols.len(),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        symbols,
    })
}

/// Stage 1 (`lunasense pack`): lazily scan only the unique target files (resolving unique trailing
/// path suffixes while rejecting symlinks and out-of-repo escapes) and generate self-contained
/// Zero-Tool 1-Turn prompt packets.
pub fn run_pack(repo_root: &Path, targets: &[PackTarget]) -> Result<PackReport, String> {
    let t0 = Instant::now();
    if targets.is_empty() {
        return Err("`pack` requires at least one target".to_string());
    }
    let canon_repo = fs::canonicalize(repo_root)
        .map_err(|e| format!("failed to canonicalize repo `{}`: {e}", repo_root.display()))?;

    let mut resolved_rels: Vec<String> = Vec::with_capacity(targets.len());
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    for t in targets {
        let rel = resolve_unique_repo_file_path(&canon_repo, repo_root, &t.file_path)?;
        if let std::collections::btree_map::Entry::Vacant(ent) = files.entry(rel.clone()) {
            let txt = read_repo_file_no_symlink(&canon_repo, repo_root, ent.key())?;
            ent.insert(txt);
        }
        resolved_rels.push(rel);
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

    for (t, rel) in targets.iter().zip(resolved_rels) {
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
            instruction: t.instruction.clone(),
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

fn validate_stream_agent_id(raw_id: &str) -> Result<String, String> {
    let trimmed = raw_id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!(
            "invalid `@agent` identifier `{trimmed}` (must be 1..=128 ASCII chars)"
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!(
            "invalid `@agent` identifier `{trimmed}` (allowed characters: `[A-Za-z0-9_.-]`)"
        ));
    }
    Ok(trimmed.to_string())
}

fn is_horizontal_line_start(bytes: &[u8], pos: usize) -> bool {
    let mut k = pos;
    while k > 0 {
        let prev = bytes[k - 1];
        if prev == b'\n' {
            return true;
        }
        if prev != b' ' && prev != b'\t' {
            return false;
        }
        k -= 1;
    }
    true
}

/// Check if `raw_stream[pos..]` starts a horizontal-line-start `@agent <valid_id>` header.
/// Returns `Some((agent_id, next_line_byte_idx))` when matched.
fn match_valid_agent_header_at(raw_stream: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = raw_stream.as_bytes();
    if pos >= bytes.len() || bytes[pos] != b'@' || !is_horizontal_line_start(bytes, pos) {
        return None;
    }
    let after_kw = raw_stream.get(pos..)?.strip_prefix("@agent")?;
    if !(after_kw.is_empty()
        || after_kw.starts_with(' ')
        || after_kw.starts_with('\t')
        || after_kw.starts_with('\r')
        || after_kw.starts_with('\n'))
    {
        return None;
    }
    let line_rel_end = after_kw.find('\n').unwrap_or(after_kw.len());
    let id_raw = after_kw[..line_rel_end].trim_end_matches('\r').trim();
    let aid = validate_stream_agent_id(id_raw).ok()?;
    let mut next_idx = pos + 6 + line_rel_end;
    if next_idx < bytes.len() && bytes[next_idx] == b'\n' {
        next_idx += 1;
    }
    Some((aid, next_idx))
}

fn is_stream_patch_directive_at(raw_stream: &str, pos: usize) -> Option<(&'static str, usize)> {
    let tail = raw_stream.get(pos..)?;
    if tail.starts_with("@replace ") || tail.starts_with("@replace\t") {
        Some(("@replace", 8usize))
    } else if tail.starts_with("@insert_after ") || tail.starts_with("@insert_after\t") {
        Some(("@insert_after", 13usize))
    } else if tail.starts_with("@file_header ") || tail.starts_with("@file_header\t") {
        Some(("@file_header", 12usize))
    } else if tail.starts_with("@new_file ") || tail.starts_with("@new_file\t") {
        Some(("@new_file", 9usize))
    } else {
        None
    }
}

fn try_skip_closed_block_comment(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    if i + 1 >= n || b[i] != b'/' || b[i + 1] != b'*' {
        return None;
    }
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
    if depth == 0 {
        Some(p)
    } else {
        None
    }
}

fn try_skip_closed_raw_string(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    if i >= n {
        return None;
    }
    let is_r = b[i] == b'r' && i + 1 < n && (b[i + 1] == b'"' || b[i + 1] == b'#');
    let is_br = (b[i] == b'b' || b[i] == b'c')
        && i + 2 < n
        && b[i + 1] == b'r'
        && (b[i + 2] == b'"' || b[i + 2] == b'#');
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
    None
}

fn try_skip_closed_quoted_string(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    if i >= n {
        return None;
    }
    let c = b[i];
    let mut p = if c == b'"' {
        i + 1
    } else if (c == b'b' || c == b'c') && i + 1 < n && b[i + 1] == b'"' {
        i + 2
    } else {
        return None;
    };
    while p < n {
        if b[p] == b'\\' {
            if p + 1 >= n {
                return None;
            }
            p += 2;
        } else if b[p] == b'"' {
            return Some(p + 1);
        } else {
            p += 1;
        }
    }
    None
}

fn try_skip_char_literal_only(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    if i >= n {
        return None;
    }
    if b[i] == b'\'' || (b[i] == b'b' && i + 1 < n && b[i + 1] == b'\'') {
        let q = if b[i] == b'b' { i + 1 } else { i };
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamLiteralKind {
    BlockComment,
    RawString,
    QuotedString,
}

/// Check whether `slice` (`raw_stream[last_agent..sec_end]`, scanned fresh from top-level `Code`
/// state at `last_agent`) closes every comment, raw string, and quoted string cleanly before
/// `sec_end` with zero unmatched `*/` AND proves that `rel_end = end - last_agent` fell inside one
/// of `slice`'s own comments, strings, raw strings, or char literals (evidence that an unclosed
/// delimiter in an earlier broken section borrowed/stole `end` from `slice`).
fn is_rust_expr_opener_end_byte(b: u8) -> bool {
    matches!(
        b,
        b'=' | b'('
            | b'['
            | b'{'
            | b','
            | b';'
            | b':'
            | b'>'
            | b'<'
            | b'+'
            | b'-'
            | b'*'
            | b'%'
            | b'^'
            | b'|'
            | b'&'
            | b'!'
    )
}

/// Forward-lex `b` (`inner_q` between two `"`) from byte 0 so nested/multi-line `/* ... */`
/// comments containing `//` on continuation lines never mis-trigger line-comment stripping.
/// Returns `None` if `b` enters an unclosed `//` or `/*` comment before its end (meaning the
/// second `"` itself sits inside an outer comment after the first `"` closed an outer string).
fn strip_comments_from_rust_fragment(b: &[u8]) -> Option<Vec<u8>> {
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut p = 0usize;
    while p < n {
        if b[p] == b'/' && p + 1 < n && b[p + 1] == b'/' {
            p += 2;
            while p < n && b[p] != b'\n' {
                p += 1;
            }
            if p >= n {
                return None;
            }
            out.push(b'\n');
            p += 1;
            continue;
        }
        if b[p] == b'/' && p + 1 < n && b[p + 1] == b'*' {
            let end = try_skip_closed_block_comment(b, p)?;
            out.push(b' ');
            p = end;
            continue;
        }
        if let Some(end) = try_skip_char_literal_only(b, p) {
            out.extend_from_slice(&b[p..end]);
            p = end;
            continue;
        }
        out.push(b[p]);
        p += 1;
    }
    Some(out)
}

fn strip_trailing_lit_prefix(mut s: &[u8]) -> &[u8] {
    s = s.trim_ascii_end();
    let mut hash_trimmed = s;
    while hash_trimmed.ends_with(b"#") {
        hash_trimmed = &hash_trimmed[..hash_trimmed.len() - 1];
    }
    let had_hashes = hash_trimmed.len() < s.len();
    let prefixes: &[&[u8]] = if had_hashes {
        &[b"br", b"cr", b"r"]
    } else {
        &[b"br", b"cr", b"b", b"c", b"r"]
    };
    for pfx in prefixes {
        if hash_trimmed.ends_with(pfx) {
            let rem = hash_trimmed.len() - pfx.len();
            if rem > 0
                && !hash_trimmed[rem - 1].is_ascii_alphanumeric()
                && hash_trimmed[rem - 1] != b'_'
                && hash_trimmed[rem - 1] != b'\''
            {
                return hash_trimmed[..rem].trim_ascii_end();
            }
        }
    }
    s
}

fn ends_with_rust_expr_opener(raw_bytes: &[u8]) -> bool {
    let Some(cleaned) = strip_comments_from_rust_fragment(raw_bytes) else {
        return true;
    };
    let trimmed = strip_trailing_lit_prefix(&cleaned);
    let Some(&last) = trimmed.last() else {
        return false;
    };
    if trimmed.ends_with(b"..") {
        return true;
    }
    if is_rust_expr_opener_end_byte(last) {
        if last == b':' && trimmed.len() >= 2 && trimmed[trimmed.len() - 2] == b':' {
            return false;
        }
        if trimmed.len() == 1 && !matches!(last, b',' | b'=' | b'(' | b'[' | b'{') {
            return false;
        }
        return true;
    }
    for kw in [
        b"return".as_slice(),
        b"break".as_slice(),
        b"match".as_slice(),
        b"in".as_slice(),
        b"if".as_slice(),
        b"while".as_slice(),
        b"else".as_slice(),
        b"let".as_slice(),
    ] {
        if trimmed.ends_with(kw) {
            let prefix_len = trimmed.len() - kw.len();
            if prefix_len == 0
                || (!trimmed[prefix_len - 1].is_ascii_alphanumeric()
                    && trimmed[prefix_len - 1] != b'_')
            {
                return true;
            }
        }
    }
    false
}

fn starts_with_rust_post_quote_continuation(inner_q: &[u8]) -> bool {
    let mut s = inner_q;
    while s.starts_with(b"#") {
        s = &s[1..];
    }
    let trimmed_iq = s.trim_ascii_start();
    trimmed_iq.first().is_some_and(|&ch| {
        matches!(
            ch,
            b';' | b','
                | b'.'
                | b')'
                | b']'
                | b'}'
                | b'{'
                | b'?'
                | b'+'
                | b'-'
                | b'*'
                | b'%'
                | b'^'
                | b'='
                | b'!'
                | b'<'
                | b'>'
                | b':'
                | b'&'
                | b'|'
                | b'/'
        )
    }) || trimmed_iq.starts_with(b"as ")
        || trimmed_iq.starts_with(b"as\t")
}

fn is_quote_at_outer_close_pos(b: &[u8], token_start: usize, q_open: usize) -> bool {
    is_horizontal_line_start(b, q_open)
        || (b[token_start] == b'"'
            && q_open > 0
            && !matches!(
                b[q_open - 1],
                b' ' | b'\t' | b'(' | b'[' | b'{' | b'=' | b',' | b';' | b'`'
            ))
}

fn is_inner_span_rust_bridge_glue(inner_q: &[u8]) -> bool {
    if inner_q.starts_with(b"//") || inner_q.starts_with(b"/*") {
        return false;
    }
    let is_multiline = inner_q.contains(&b'\n');
    (inner_q.starts_with(b";") && inner_q.trim_ascii_end().len() > 1)
        || (is_multiline && ends_with_rust_expr_opener(inner_q))
        || (!is_multiline
            && starts_with_rust_post_quote_continuation(inner_q)
            && ends_with_rust_expr_opener(inner_q))
}

fn is_outer_quote_bridge_glue(b: &[u8], token_start: usize, q_open: usize, inner_q: &[u8]) -> bool {
    is_quote_at_outer_close_pos(b, token_start, q_open) && is_inner_span_rust_bridge_glue(inner_q)
}

/// Detect when a fake quoted string `q_open..end` (formed by pairing an outer string's closing `"`
/// with the opening `"` of a subsequent string literal like `"//"`, `" //"`, `"header\n//"`, or `"/*"`)
/// exposes `//` or `/*` inside that second string literal before its real closing `"`, flipping
/// quote parity by hiding the second string literal's real closing `"`.
fn post_quote_exposes_parity_flipping_comment(b: &[u8], after_quote: usize) -> bool {
    let n = b.len();
    let mut k = after_quote;
    while k < n && b[k] != b'\n' {
        if b[k] == b'\\' {
            k = (k + 2).min(n);
            continue;
        }
        if b[k] == b'"' {
            return false;
        }
        if b[k] == b'/' && k + 1 < n && b[k + 1] == b'/' {
            let rest_line = b[k + 2..].split(|&c| c == b'\n').next().unwrap_or(&[]);
            return rest_line.contains(&b'"');
        }
        if b[k] == b'/' && k + 1 < n && b[k + 1] == b'*' {
            if let Some(ce) = try_skip_closed_block_comment(b, k) {
                let q_cnt = b[k + 2..ce - 2].iter().filter(|&&c| c == b'"').count();
                if q_cnt % 2 == 1 {
                    return true;
                }
                k = ce;
                continue;
            }
            return true;
        }
        k += 1;
    }
    false
}

fn section_evidences_stolen_delimiter(
    slice: &str,
    rel_end: usize,
    kind: StreamLiteralKind,
) -> bool {
    let b = slice.as_bytes();
    let n = b.len();
    if rel_end == 0 || rel_end > n {
        return false;
    }
    let mut p = 0usize;
    let mut slice_brace_depth = 0usize;
    let mut matched_stolen_role = false;
    while p < n {
        if b[p] == b'/' && p + 1 < n && b[p + 1] == b'/' {
            let line_cmt_start = p;
            p += 2;
            while p < n && b[p] != b'\n' {
                p += 1;
            }
            if kind != StreamLiteralKind::BlockComment && line_cmt_start < rel_end && rel_end <= p {
                let slice_has_directive = slice.contains("@replace ")
                    || slice.contains("@replace\t")
                    || slice.contains("@insert_after ")
                    || slice.contains("@insert_after\t")
                    || slice.contains("@file_header ")
                    || slice.contains("@file_header\t")
                    || slice.contains("@new_file ")
                    || slice.contains("@new_file\t");
                let is_close_on_cmt = (kind == StreamLiteralKind::RawString
                    && b[rel_end - 1] == b'#'
                    && is_plausible_post_close_tail(b, rel_end, true))
                    || (!slice_has_directive
                        && is_valid_post_string_close_byte(b.get(rel_end).copied())
                        && has_rust_continuation_on_same_line(b, rel_end));
                if !is_close_on_cmt {
                    matched_stolen_role = true;
                }
            }
            continue;
        }
        if b[p] == b'/' && p + 1 < n && b[p + 1] == b'*' {
            let Some(end) = try_skip_closed_block_comment(b, p) else {
                return false;
            };
            if kind != StreamLiteralKind::BlockComment && p < rel_end && rel_end <= end {
                let is_raw_hash_close_in_blk = kind == StreamLiteralKind::RawString
                    && b[rel_end - 1] == b'#'
                    && is_plausible_post_close_tail(b, rel_end, true);
                if !is_raw_hash_close_in_blk {
                    matched_stolen_role = true;
                }
            }
            p = end;
            continue;
        }
        if b[p] == b'*' && p + 1 < n && b[p + 1] == b'/' {
            return false;
        }
        if let Some(end) = try_skip_char_literal_only(b, p) {
            if p < rel_end && rel_end <= end {
                matched_stolen_role = true;
            }
            p = end;
            continue;
        }
        if (b[p] == b'r' && p + 1 < n && (b[p + 1] == b'"' || b[p + 1] == b'#'))
            || ((b[p] == b'b' || b[p] == b'c')
                && p + 2 < n
                && b[p + 1] == b'r'
                && (b[p + 2] == b'"' || b[p + 2] == b'#'))
        {
            let mut k = if b[p] == b'r' { p + 1 } else { p + 2 };
            while k < n && b[k] == b'#' {
                k += 1;
            }
            if k < n && b[k] == b'"' {
                let Some(end) = try_skip_closed_raw_string(b, p) else {
                    return false;
                };
                if (kind == StreamLiteralKind::RawString && end == rel_end)
                    || (kind != StreamLiteralKind::RawString && p < rel_end && rel_end <= end)
                {
                    matched_stolen_role = true;
                }
                p = end;
                continue;
            }
        }
        if b[p] == b'"' || ((b[p] == b'b' || b[p] == b'c') && p + 1 < n && b[p + 1] == b'"') {
            let q_open = if b[p] == b'"' { p } else { p + 1 };
            let Some(end) = try_skip_closed_quoted_string(b, p) else {
                return false;
            };
            let inner_span = &b[q_open + 1..end - 1];
            if is_inner_span_rust_bridge_glue(inner_span)
                && post_quote_exposes_parity_flipping_comment(b, end)
            {
                return false;
            }
            let rest_after_q2 = &b[end..];
            let rest_line_after_q2 = rest_after_q2
                .split(|&c| c == b'\n')
                .next()
                .unwrap_or(&[])
                .trim_ascii_end();
            let looks_like_prose_quoted_op = !rest_after_q2.contains(&b'"')
                && rest_after_q2.first().copied() == Some(b' ')
                && rest_line_after_q2.ends_with(b".")
                && (!inner_span.contains(&b'\n')
                    && (inner_span == b", " || !inner_span.iter().any(u8::is_ascii_whitespace)));
            let is_outer_close_bridge =
                !looks_like_prose_quoted_op && is_outer_quote_bridge_glue(b, p, q_open, inner_span);
            if (kind == StreamLiteralKind::QuotedString || kind == StreamLiteralKind::RawString)
                && q_open + 1 == rel_end
            {
                if !is_outer_close_bridge {
                    matched_stolen_role = true;
                }
            } else if kind != StreamLiteralKind::QuotedString && q_open < rel_end && rel_end < end {
                let q1_at_close_pos = is_quote_at_outer_close_pos(b, p, q_open);
                let q2_ascii_glued = q1_at_close_pos
                    && b.get(end)
                        .is_some_and(|&ch| ch == b'"' || ch == b'_' || ch.is_ascii_alphanumeric());
                let raw_hash_span = &b[q_open + 1..rel_end];
                let all_hashes =
                    !raw_hash_span.is_empty() && raw_hash_span.iter().all(|&c| c == b'#');
                let after_hashes = b.get(rel_end).copied();
                let is_raw_close_bridge = q2_ascii_glued
                    || (all_hashes
                        && matches!(
                            after_hashes,
                            None | Some(
                                b';' | b','
                                    | b'.'
                                    | b')'
                                    | b']'
                                    | b'}'
                                    | b'?'
                                    | b' '
                                    | b'\t'
                                    | b'\n'
                                    | b'\r'
                                    | b'+'
                                    | b'='
                                    | b'!'
                                    | b'&'
                                    | b'|'
                                    | b'/'
                            )
                        ));
                if !inner_span.contains(&b'\n') && !is_raw_close_bridge {
                    matched_stolen_role = true;
                }
            }
            p = end;
            continue;
        }
        if b[p] == b'{' {
            slice_brace_depth += 1;
            p += 1;
            continue;
        }
        if b[p] == b'}' {
            if slice_brace_depth == 0 {
                return false;
            }
            slice_brace_depth -= 1;
            p += 1;
            continue;
        }
        p = advance_one_utf8_char(slice, p);
    }
    matched_stolen_role
}

/// Check whether `slice` (`cand_agent..next_agent`) is a self-contained, lexically and
/// brace-balanced standalone `@agent` section with at least one valid patch directive and zero
/// leaked outer closing braces or parity-flipping fake-comment string bridges.
fn is_clean_bridged_agent_section(slice: &str) -> bool {
    let b = slice.as_bytes();
    let n = b.len();
    let mut p = 0usize;
    let mut brace_depth = 0usize;
    let mut pending_directive_open = false;
    let mut in_directive_body = false;
    let mut saw_closed_directive = false;
    while p < n {
        if b[p] == b'/' && p + 1 < n && b[p + 1] == b'/' {
            p += 2;
            while p < n && b[p] != b'\n' {
                p += 1;
            }
            continue;
        }
        if b[p] == b'/' && p + 1 < n && b[p + 1] == b'*' {
            let Some(end) = try_skip_closed_block_comment(b, p) else {
                return false;
            };
            p = end;
            continue;
        }
        if b[p] == b'*' && p + 1 < n && b[p + 1] == b'/' {
            return false;
        }
        if let Some(end) = try_skip_char_literal_only(b, p) {
            p = end;
            continue;
        }
        if (b[p] == b'r' && p + 1 < n && (b[p + 1] == b'"' || b[p + 1] == b'#'))
            || ((b[p] == b'b' || b[p] == b'c')
                && p + 2 < n
                && b[p + 1] == b'r'
                && (b[p + 2] == b'"' || b[p + 2] == b'#'))
        {
            let mut k = if b[p] == b'r' { p + 1 } else { p + 2 };
            while k < n && b[k] == b'#' {
                k += 1;
            }
            if k < n && b[k] == b'"' {
                let Some(end) = try_skip_closed_raw_string(b, p) else {
                    return false;
                };
                p = end;
                continue;
            }
        }
        if b[p] == b'"' || ((b[p] == b'b' || b[p] == b'c') && p + 1 < n && b[p + 1] == b'"') {
            let q_open = if b[p] == b'"' { p } else { p + 1 };
            let Some(end) = try_skip_closed_quoted_string(b, p) else {
                return false;
            };
            let inner_span = &b[q_open + 1..end - 1];
            if is_inner_span_rust_bridge_glue(inner_span)
                && post_quote_exposes_parity_flipping_comment(b, end)
            {
                return false;
            }
            p = end;
            continue;
        }
        if brace_depth == 0 && b[p] == b'@' && is_stream_patch_directive_at(slice, p).is_some() {
            pending_directive_open = true;
        }
        if b[p] == b'{' {
            if brace_depth == 0 && pending_directive_open {
                in_directive_body = true;
                pending_directive_open = false;
            }
            brace_depth += 1;
            p += 1;
            continue;
        }
        if b[p] == b'}' {
            if brace_depth == 0 {
                return false;
            }
            brace_depth -= 1;
            if brace_depth == 0 && in_directive_body {
                in_directive_body = false;
                saw_closed_directive = true;
            }
            p += 1;
            continue;
        }
        p = advance_one_utf8_char(slice, p);
    }
    if brace_depth != 0 || pending_directive_open || !saw_closed_directive {
        return false;
    }
    parse_luna_patches("probe", slice).is_ok()
}

fn raw_string_opening_hashes(b: &[u8], i: usize) -> Option<usize> {
    let n = b.len();
    if i >= n {
        return None;
    }
    let is_r = b[i] == b'r' && i + 1 < n && (b[i + 1] == b'"' || b[i + 1] == b'#');
    let is_br = (b[i] == b'b' || b[i] == b'c')
        && i + 2 < n
        && b[i + 1] == b'r'
        && (b[i + 2] == b'"' || b[i + 2] == b'#');
    if !is_r && !is_br {
        return None;
    }
    let mut k = if is_br { i + 2 } else { i + 1 };
    let mut hashes = 0usize;
    while k < n && b[k] == b'#' {
        hashes += 1;
        k += 1;
    }
    if k < n && b[k] == b'"' {
        Some(hashes)
    } else {
        None
    }
}

struct PrefixCodeState {
    saw_any_code: bool,
    saw_directive: bool,
    saw_closed_directive: bool,
    unclosed_directive_brace: bool,
    saw_tokens_after_directive_close: bool,
    code_brace_depth: usize,
    prev_non_ws: Option<u8>,
    last_non_ws: Option<u8>,
    last_word_is_expr_kw: bool,
    touches_string_prefix: bool,
}

enum PrefixLexOutcome {
    InsideInnerRawString {
        same_line_as_delim: bool,
    },
    InsideInnerConstruct {
        same_line_as_delim: bool,
    },
    InLineComment {
        unclosed_directive_brace: bool,
        code_brace_depth: usize,
    },
    InUnclosedQuotedBeforeRawClose,
    Code(PrefixCodeState),
}

/// Lex `raw_stream` from the start of `last_agent`'s body up to `delim_pos` (the start of the
/// candidate closing delimiter `*/`, `"###`, or `"`) so we can distinguish a genuine outer
/// closing delimiter from an opening delimiter in a subsequent `@agent` section (even when that
/// subsequent `@agent` section itself hits EOF inside an unclosed string/comment).
fn lex_prefix_before_closing_delim(
    raw_stream: &str,
    last_agent: usize,
    delim_pos: usize,
    kind: StreamLiteralKind,
    allow_backslash_escapes: bool,
) -> PrefixLexOutcome {
    let Some((_, body_start)) = match_valid_agent_header_at(raw_stream, last_agent) else {
        return PrefixLexOutcome::InsideInnerConstruct {
            same_line_as_delim: true,
        };
    };
    if body_start > delim_pos {
        return PrefixLexOutcome::InsideInnerConstruct {
            same_line_as_delim: true,
        };
    }
    let full_b = raw_stream.as_bytes();
    let sub = &raw_stream[body_start..delim_pos];
    let b = sub.as_bytes();
    let m = b.len();

    let mut p = 0usize;
    let mut saw_any_code = false;
    let mut saw_directive = false;
    let mut saw_closed_directive = false;
    let mut saw_tokens_after_directive_close = false;
    let mut code_brace_depth = 0usize;
    let mut pending_directive_open = false;
    let mut directive_brace_depths: Vec<usize> = Vec::new();
    let mut prev_non_ws: Option<u8> = None;
    let mut last_non_ws: Option<u8> = None;
    let mut last_word_is_expr_kw = false;
    let mut touches_string_prefix = false;

    while p < m {
        if b[p].is_ascii_whitespace() {
            p += 1;
            continue;
        }
        if b[p] >= 0x80 && sub[p..].chars().next().is_some_and(char::is_whitespace) {
            p = advance_one_utf8_char(sub, p);
            continue;
        }
        if b[p] == b'/' && p + 1 < m && b[p + 1] == b'/' {
            if let Some(rel_nl) = b[p + 2..m].iter().position(|&ch| ch == b'\n') {
                p = p + 2 + rel_nl + 1;
                continue;
            }
            return PrefixLexOutcome::InLineComment {
                unclosed_directive_brace: !directive_brace_depths.is_empty(),
                code_brace_depth,
            };
        }
        if b[p] == b'/' && p + 1 < m && b[p + 1] == b'*' {
            let Some(end) = try_skip_closed_block_comment(b, p) else {
                return PrefixLexOutcome::InsideInnerConstruct {
                    same_line_as_delim: !b[p..m].contains(&b'\n'),
                };
            };
            p = end;
            continue;
        }
        if allow_backslash_escapes && b[p] == b'\\' {
            if p + 1 >= m {
                return PrefixLexOutcome::InsideInnerConstruct {
                    same_line_as_delim: true,
                };
            }
            if b[p + 1] == b'\n' {
                p += 2;
                continue;
            }
            if b[p + 1] == b'\r' && p + 2 < m && b[p + 2] == b'\n' {
                p += 3;
                continue;
            }
            let next_p = advance_one_utf8_char(sub, p + 1);
            saw_any_code = true;
            prev_non_ws = last_non_ws;
            last_non_ws = Some(b[next_p - 1]);
            last_word_is_expr_kw = false;
            p = next_p;
            continue;
        }
        let full_pos = body_start + p;
        if let Some(full_end) = try_skip_char_literal_only(full_b, full_pos) {
            if full_end > delim_pos {
                return PrefixLexOutcome::InsideInnerConstruct {
                    same_line_as_delim: true,
                };
            }
            saw_any_code = true;
            prev_non_ws = last_non_ws;
            last_non_ws = Some(b'\'');
            last_word_is_expr_kw = false;
            p = full_end - body_start;
            continue;
        }
        if raw_string_opening_hashes(full_b, full_pos).is_some() {
            let mut q = if full_b[full_pos] == b'r' {
                full_pos + 1
            } else {
                full_pos + 2
            };
            while q < full_b.len() && full_b[q] == b'#' {
                q += 1;
            }
            let after_double_colon = last_non_ws == Some(b':') && prev_non_ws == Some(b':');
            if q == delim_pos && !after_double_colon {
                return PrefixLexOutcome::InsideInnerRawString {
                    same_line_as_delim: true,
                };
            }
            if q < delim_pos {
                let Some(end_sub) = try_skip_closed_raw_string(b, p) else {
                    return PrefixLexOutcome::InsideInnerRawString {
                        same_line_as_delim: !b[p..m].contains(&b'\n'),
                    };
                };
                saw_any_code = true;
                prev_non_ws = last_non_ws;
                last_non_ws = Some(b'"');
                last_word_is_expr_kw = false;
                p = end_sub;
                continue;
            }
        }
        if b[p] == b'"' || ((b[p] == b'b' || b[p] == b'c') && p + 1 < m && b[p + 1] == b'"') {
            match try_skip_closed_quoted_string(b, p) {
                Some(end_sub) => {
                    saw_any_code = true;
                    prev_non_ws = last_non_ws;
                    last_non_ws = Some(b'"');
                    last_word_is_expr_kw = false;
                    p = end_sub;
                    continue;
                }
                None => {
                    return if kind == StreamLiteralKind::RawString {
                        PrefixLexOutcome::InUnclosedQuotedBeforeRawClose
                    } else {
                        PrefixLexOutcome::InsideInnerConstruct {
                            same_line_as_delim: !b[p..m].contains(&b'\n'),
                        }
                    };
                }
            }
        }
        if b[p] == b'@' && is_stream_patch_directive_at(sub, p).is_some() {
            saw_directive = true;
            pending_directive_open = true;
            saw_tokens_after_directive_close = false;
        }
        if b[p] == b'{' {
            code_brace_depth += 1;
            if pending_directive_open {
                directive_brace_depths.push(code_brace_depth);
                pending_directive_open = false;
            }
            saw_any_code = true;
            prev_non_ws = last_non_ws;
            last_non_ws = Some(b'{');
            last_word_is_expr_kw = false;
            p += 1;
            continue;
        }
        if b[p] == b'}' {
            let closed_outermost_dir = if directive_brace_depths.last() == Some(&code_brace_depth) {
                directive_brace_depths.pop();
                directive_brace_depths.is_empty()
            } else {
                false
            };
            code_brace_depth = code_brace_depth.saturating_sub(1);
            if closed_outermost_dir {
                saw_closed_directive = true;
                saw_tokens_after_directive_close = false;
            }
            saw_any_code = true;
            prev_non_ws = last_non_ws;
            last_non_ws = Some(b'}');
            last_word_is_expr_kw = false;
            p += 1;
            continue;
        }
        if saw_closed_directive && directive_brace_depths.is_empty() && !pending_directive_open {
            saw_tokens_after_directive_close = true;
        }
        if let Some((id_end, word, is_raw_ident)) = scan_rust_ident_token(sub, p) {
            let after_double_colon = last_non_ws == Some(b':') && prev_non_ws == Some(b':');
            if !is_raw_ident
                && id_end == m
                && matches!(word, "b" | "c" | "r" | "br" | "cr")
                && !after_double_colon
            {
                touches_string_prefix = true;
            }
            saw_any_code = true;
            prev_non_ws = last_non_ws;
            last_non_ws = Some(b[id_end - 1]);
            last_word_is_expr_kw = matches!(
                word,
                "return" | "break" | "match" | "in" | "if" | "while" | "else"
            );
            p = id_end;
            continue;
        }
        let next_p = advance_one_utf8_char(sub, p);
        saw_any_code = true;
        prev_non_ws = last_non_ws;
        last_non_ws = Some(b[p]);
        last_word_is_expr_kw = false;
        p = next_p;
    }

    PrefixLexOutcome::Code(PrefixCodeState {
        saw_any_code,
        saw_directive,
        saw_closed_directive,
        unclosed_directive_brace: !directive_brace_depths.is_empty(),
        saw_tokens_after_directive_close,
        code_brace_depth,
        prev_non_ws,
        last_non_ws,
        last_word_is_expr_kw,
        touches_string_prefix,
    })
}

fn is_valid_post_string_close_byte(b_opt: Option<u8>) -> bool {
    match b_opt {
        None => true,
        Some(ch) => {
            !matches!(ch, b'"' | b'\'' | b'_' | b'\\') && !ch.is_ascii_alphanumeric() && ch < 0x80
        }
    }
}

fn has_rust_continuation_on_same_line(bytes: &[u8], mut k: usize) -> bool {
    while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
        k += 1;
    }
    let Some(&ch) = bytes.get(k) else {
        return false;
    };
    if matches!(
        ch,
        b';' | b','
            | b')'
            | b']'
            | b'}'
            | b'.'
            | b'?'
            | b'+'
            | b'='
            | b'!'
            | b'&'
            | b'|'
            | b'/'
            | b':'
            | b'<'
            | b'>'
    ) {
        return true;
    }
    bytes[k..].starts_with(b"as ") || bytes[k..].starts_with(b"as\t")
}

fn is_rest_of_line_blank(bytes: &[u8], mut k: usize) -> bool {
    while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
        k += 1;
    }
    matches!(bytes.get(k).copied(), None | Some(b'\n' | b'\r'))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_string_close_in_code_state(
    raw_stream: &str,
    delim_pos: usize,
    end: usize,
    sec_end: usize,
    outer_is_balanced: bool,
    has_clean_outer: bool,
    is_hashed_raw: bool,
    st: &PrefixCodeState,
) -> bool {
    let bytes = raw_stream.as_bytes();
    let post_byte = bytes.get(end).copied();
    if st.touches_string_prefix || !is_valid_post_string_close_byte(post_byte) {
        return false;
    }
    let is_line_start = is_horizontal_line_start(bytes, delim_pos);
    let in_open_dir = st.unclosed_directive_brace;
    let has_same_line_cont = has_rust_continuation_on_same_line(bytes, end);
    let tail_after = raw_stream
        .get(end..sec_end)
        .map_or("", str::trim_ascii_start);
    let has_next_line_cont = has_rust_continuation_on_same_line(tail_after.as_bytes(), 0);
    let is_single_colon = st.last_non_ws == Some(b':') && st.prev_non_ws != Some(b':');
    let raw_expr_open = st.last_word_is_expr_kw
        || is_single_colon
        || matches!(
            st.last_non_ws,
            Some(b'=' | b'(' | b'[' | b',' | b'>' | b'<' | b'+' | b'-' | b'*' | b'|' | b'&')
        );
    let is_non_brace_expr_open =
        (in_open_dir || (!outer_is_balanced && !has_same_line_cont)) && raw_expr_open;

    if matches!(post_byte, Some(b' ' | b'\t'))
        && !is_rest_of_line_blank(bytes, end)
        && !has_same_line_cont
    {
        return false;
    }

    if in_open_dir {
        if is_non_brace_expr_open
            || st.code_brace_depth >= 2
            || (!outer_is_balanced && has_clean_outer && st.last_non_ws == Some(b'{'))
        {
            return false;
        }
        if is_line_start && !is_hashed_raw && !has_same_line_cont {
            return false;
        }
        if !is_line_start
            && !is_hashed_raw
            && !has_same_line_cont
            && (st.last_non_ws == Some(b'{')
                || (delim_pos > 0 && matches!(bytes[delim_pos - 1], b' ' | b'\t')))
        {
            return false;
        }
    } else if is_non_brace_expr_open {
        return false;
    }

    if !outer_is_balanced
        && has_clean_outer
        && sec_end == bytes.len()
        && tail_after.is_empty()
        && !has_same_line_cont
    {
        return false;
    }

    if is_line_start && !outer_is_balanced && !in_open_dir && !has_same_line_cont {
        if st.saw_tokens_after_directive_close {
            return false;
        }
        if st.saw_closed_directive
            && tail_after.is_empty()
            && (sec_end == bytes.len() || has_clean_outer)
        {
            return false;
        }
    }

    if is_hashed_raw && is_line_start {
        return true;
    }

    if is_line_start
        && matches!(
            post_byte,
            Some(b';' | b',' | b')' | b']' | b'}' | b'.' | b'?')
        )
    {
        return outer_is_balanced || st.saw_any_code || post_byte == Some(b';');
    }

    if is_line_start {
        (outer_is_balanced || st.saw_directive)
            && (has_same_line_cont || is_rest_of_line_blank(bytes, end))
    } else if delim_pos > 0 && matches!(bytes[delim_pos - 1], b' ' | b'\t') {
        has_same_line_cont
            || (outer_is_balanced && !in_open_dir && is_rest_of_line_blank(bytes, end))
    } else {
        !(!outer_is_balanced
            && !has_same_line_cont
            && tail_after.is_empty()
            && ((!in_open_dir && st.saw_tokens_after_directive_close && sec_end == bytes.len())
                || (has_clean_outer && !has_next_line_cont)))
    }
}

fn is_plausible_post_close_tail(bytes: &[u8], end: usize, outer_is_balanced: bool) -> bool {
    let post_byte = bytes.get(end).copied();
    if !is_valid_post_string_close_byte(post_byte) {
        return false;
    }
    let has_cont = has_rust_continuation_on_same_line(bytes, end);
    let rest_blank = is_rest_of_line_blank(bytes, end);
    if matches!(post_byte, Some(b' ' | b'\t')) && !rest_blank && !has_cont {
        return false;
    }
    has_cont || (outer_is_balanced && rest_blank)
}

/// Verify whether the closing delimiter of `p..end` at `end` structurally terminates an outer
/// comment/raw-string/quoted-string started at `p` (as opposed to opening a new literal or sitting
/// inside a comment/literal of `last_agent`).
#[allow(clippy::too_many_arguments)]
fn span_closes_outer_literal(
    raw_stream: &str,
    p: usize,
    end: usize,
    sec_end: usize,
    last_agent: usize,
    outer_is_balanced: bool,
    has_clean_outer: bool,
    kind: StreamLiteralKind,
) -> bool {
    let bytes = raw_stream.as_bytes();
    match kind {
        StreamLiteralKind::BlockComment => {
            if end < last_agent + 2 || bytes[end - 2] != b'*' || bytes[end - 1] != b'/' {
                return false;
            }
            match lex_prefix_before_closing_delim(raw_stream, last_agent, end - 2, kind, false) {
                PrefixLexOutcome::InsideInnerRawString { same_line_as_delim }
                | PrefixLexOutcome::InsideInnerConstruct { same_line_as_delim } => {
                    !same_line_as_delim
                }
                PrefixLexOutcome::InUnclosedQuotedBeforeRawClose => false,
                PrefixLexOutcome::InLineComment {
                    unclosed_directive_brace,
                    code_brace_depth,
                } => outer_is_balanced || !(unclosed_directive_brace && code_brace_depth >= 2),
                PrefixLexOutcome::Code(_) => true,
            }
        }
        StreamLiteralKind::RawString => {
            let hashes = raw_string_opening_hashes(bytes, p).unwrap_or(0);
            let close_len = 1 + hashes;
            if end < last_agent + close_len {
                return false;
            }
            let delim_pos = end - close_len;
            let lex_kind = if hashes == 0 {
                StreamLiteralKind::QuotedString
            } else {
                StreamLiteralKind::RawString
            };
            match lex_prefix_before_closing_delim(
                raw_stream, last_agent, delim_pos, lex_kind, false,
            ) {
                PrefixLexOutcome::InsideInnerRawString { .. } => false,
                PrefixLexOutcome::InsideInnerConstruct { .. } => {
                    hashes >= 1
                        && outer_is_balanced
                        && is_plausible_post_close_tail(bytes, end, outer_is_balanced)
                }
                PrefixLexOutcome::InLineComment {
                    unclosed_directive_brace,
                    code_brace_depth,
                } => {
                    is_plausible_post_close_tail(bytes, end, outer_is_balanced)
                        && !(unclosed_directive_brace
                            && (code_brace_depth >= 2 || !outer_is_balanced))
                }
                PrefixLexOutcome::InUnclosedQuotedBeforeRawClose => {
                    hashes >= 1
                        && is_valid_post_string_close_byte(bytes.get(end).copied())
                        && (is_plausible_post_close_tail(bytes, end, outer_is_balanced)
                            || (is_horizontal_line_start(bytes, delim_pos)
                                && is_rest_of_line_blank(bytes, end)))
                }
                PrefixLexOutcome::Code(ref st) => evaluate_string_close_in_code_state(
                    raw_stream,
                    delim_pos,
                    end,
                    sec_end,
                    outer_is_balanced,
                    has_clean_outer,
                    hashes >= 1,
                    st,
                ),
            }
        }
        StreamLiteralKind::QuotedString => {
            if end <= last_agent || bytes[end - 1] != b'"' {
                return false;
            }
            let delim_pos = end - 1;
            match lex_prefix_before_closing_delim(
                raw_stream,
                last_agent,
                delim_pos,
                StreamLiteralKind::QuotedString,
                true,
            ) {
                PrefixLexOutcome::InsideInnerRawString { .. }
                | PrefixLexOutcome::InsideInnerConstruct { .. }
                | PrefixLexOutcome::InUnclosedQuotedBeforeRawClose => false,
                PrefixLexOutcome::InLineComment {
                    unclosed_directive_brace,
                    code_brace_depth,
                } => {
                    (outer_is_balanced || has_rust_continuation_on_same_line(bytes, end))
                        && !unclosed_directive_brace
                        && code_brace_depth == 0
                        && is_plausible_post_close_tail(bytes, end, outer_is_balanced)
                }
                PrefixLexOutcome::Code(ref st) => evaluate_string_close_in_code_state(
                    raw_stream,
                    delim_pos,
                    end,
                    sec_end,
                    outer_is_balanced,
                    has_clean_outer,
                    false,
                    st,
                ),
            }
        }
    }
}

fn find_raw_next_agent_header(raw_stream: &str, start: usize) -> usize {
    let bytes = raw_stream.as_bytes();
    let n = bytes.len();
    let mut p = start;
    while p < n {
        if bytes[p] == b'@' && match_valid_agent_header_at(raw_stream, p).is_some() {
            return p;
        }
        p = advance_one_utf8_char(raw_stream, p);
    }
    n
}

fn has_unmatched_closing_brace_in_code(slice: &str) -> bool {
    let b = slice.as_bytes();
    let n = b.len();
    let mut p = 0usize;
    let mut depth = 0isize;
    while p < n {
        if let Some(next) = try_skip_non_code_token(b, p) {
            p = next;
            continue;
        }
        if b[p] == b'{' {
            depth += 1;
        } else if b[p] == b'}' {
            depth -= 1;
            if depth < 0 {
                return true;
            }
        }
        p = advance_one_utf8_char(slice, p);
    }
    false
}

/// Unified bridge detector for both balanced stream directives (`outer_close_idx = Some(close_idx)`)
/// and unclosed-brace recovery (`outer_close_idx = None`).
fn detect_bridged_agent_in_literal_span(
    raw_stream: &str,
    p: usize,
    end: usize,
    kind: StreamLiteralKind,
    outer_close_idx: Option<usize>,
) -> Option<usize> {
    let bytes = raw_stream.as_bytes();
    let mut scan = p + 1;
    let mut outer_agents: Vec<usize> = Vec::new();
    while scan < end {
        if bytes[scan] == b'@' && match_valid_agent_header_at(raw_stream, scan).is_some() {
            outer_agents.push(scan);
        }
        scan += 1;
    }
    let &last_agent = outer_agents.last()?;

    let mut sec_end = end;
    while sec_end < bytes.len() {
        if bytes[sec_end] == b'@' && match_valid_agent_header_at(raw_stream, sec_end).is_some() {
            break;
        }
        sec_end = advance_one_utf8_char(raw_stream, sec_end);
    }

    let first_clean_outer = (0..outer_agents.len()).find_map(|idx| {
        let c_start = outer_agents[idx];
        let c_end = if idx + 1 < outer_agents.len() {
            agents_next(&outer_agents, idx, sec_end)
        } else {
            sec_end
        };
        is_clean_bridged_agent_section(&raw_stream[c_start..c_end]).then_some(c_start)
    });

    if outer_close_idx.is_some() && first_clean_outer.is_none() {
        return None;
    }
    let rescued_target = first_clean_outer.unwrap_or(outer_agents[0]);

    let last_slice = &raw_stream[last_agent..sec_end];
    if section_evidences_stolen_delimiter(last_slice, end - last_agent, kind) {
        return Some(rescued_target);
    }

    if is_clean_bridged_agent_section(last_slice) {
        let mut cur = last_agent;
        while cur < end {
            if bytes[cur] == b'@' {
                if let Some((_dk, kw_len)) = is_stream_patch_directive_at(raw_stream, cur) {
                    let hdr = cur + kw_len;
                    if let Some(rel_open) = raw_stream[hdr..end].find('{') {
                        let g_open = hdr + rel_open;
                        if let Some(g_close) = find_matching_brace(raw_stream, g_open) {
                            let stole_outer_close = outer_close_idx.is_some_and(|oc| {
                                g_close == oc
                                    && end <= oc
                                    && !has_unmatched_closing_brace_in_code(&raw_stream[end..oc])
                            });
                            if g_close >= end && !stole_outer_close {
                                return Some(rescued_target);
                            }
                            cur = g_close + 1;
                            continue;
                        }
                    }
                }
            }
            cur = advance_one_utf8_char(raw_stream, cur);
        }
    }

    if !span_closes_outer_literal(
        raw_stream,
        p,
        end,
        sec_end,
        last_agent,
        outer_close_idx.is_some(),
        first_clean_outer.is_some(),
        kind,
    ) {
        return Some(rescued_target);
    }

    None
}

#[inline]
fn agents_next(agents: &[usize], idx: usize, fallback: usize) -> usize {
    agents.get(idx + 1).copied().unwrap_or(fallback)
}

fn check_closed_literal_span_for_recovery(
    raw_stream: &str,
    p: usize,
    end: usize,
    kind: StreamLiteralKind,
) -> Result<(), usize> {
    match detect_bridged_agent_in_literal_span(raw_stream, p, end, kind, None) {
        Some(rescued) => Err(rescued),
        None => Ok(()),
    }
}

fn literal_bridged_real_agent_in_balanced_stream(
    s: &str,
    lit_start: usize,
    lit_end: usize,
    kind: StreamLiteralKind,
    close_idx: usize,
) -> bool {
    detect_bridged_agent_in_literal_span(s, lit_start, lit_end, kind, Some(close_idx)).is_some()
}

/// Brace matcher for top-level stream directives in `parse_luna_response_stream`.
fn find_matching_brace_for_stream(s: &str, open_brace_idx: usize) -> Option<usize> {
    let close_idx = find_matching_brace(s, open_brace_idx)?;
    let b = s.as_bytes();
    let mut i = open_brace_idx + 1;
    while i < close_idx {
        if b[i] == b'/' && i + 1 < close_idx && b[i + 1] == b'/' {
            i += 2;
            while i < close_idx && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && i + 1 < close_idx && b[i + 1] == b'*' {
            let end = try_skip_closed_block_comment(b, i)?;
            if literal_bridged_real_agent_in_balanced_stream(
                s,
                i,
                end,
                StreamLiteralKind::BlockComment,
                close_idx,
            ) {
                return None;
            }
            i = end;
            continue;
        }
        if let Some(end) = try_skip_char_literal_only(b, i) {
            i = end;
            continue;
        }
        if (b[i] == b'r' && i + 1 < close_idx && (b[i + 1] == b'"' || b[i + 1] == b'#'))
            || ((b[i] == b'b' || b[i] == b'c')
                && i + 2 < close_idx
                && b[i + 1] == b'r'
                && (b[i + 2] == b'"' || b[i + 2] == b'#'))
        {
            let mut k = if b[i] == b'r' { i + 1 } else { i + 2 };
            while k < close_idx && b[k] == b'#' {
                k += 1;
            }
            if k < close_idx && b[k] == b'"' {
                let end = try_skip_closed_raw_string(b, i)?;
                if literal_bridged_real_agent_in_balanced_stream(
                    s,
                    i,
                    end,
                    StreamLiteralKind::RawString,
                    close_idx,
                ) {
                    return None;
                }
                i = end;
                continue;
            }
        }
        if b[i] == b'"' || ((b[i] == b'b' || b[i] == b'c') && i + 1 < close_idx && b[i + 1] == b'"')
        {
            let end = try_skip_closed_quoted_string(b, i)?;
            if literal_bridged_real_agent_in_balanced_stream(
                s,
                i,
                end,
                StreamLiteralKind::QuotedString,
                close_idx,
            ) {
                return None;
            }
            i = end;
            continue;
        }
        i += 1;
    }
    Some(close_idx)
}

/// Recovery scan used ONLY when `find_matching_brace_for_stream` returned `None` (an agent left an
/// unclosed `{` block). Skips closed comments/strings belonging to the broken agent, and jumps
/// directly to the rescued `@agent` boundary as soon as an unterminated literal is encountered
/// (never re-lexing subsequent lines of an unterminated multi-line literal as Rust code).
fn find_next_agent_header_for_unclosed_recovery(raw_stream: &str, start: usize) -> usize {
    let bytes = raw_stream.as_bytes();
    let n = bytes.len();
    let mut p = start;
    while p < n {
        if bytes[p] == b'@' && match_valid_agent_header_at(raw_stream, p).is_some() {
            return p;
        }
        if bytes[p] == b'/' && p + 1 < n && bytes[p + 1] == b'/' {
            p += 2;
            while p < n && bytes[p] != b'\n' {
                p += 1;
            }
            continue;
        }
        if bytes[p] == b'/' && p + 1 < n && bytes[p + 1] == b'*' {
            match try_skip_closed_block_comment(bytes, p) {
                Some(end) => match check_closed_literal_span_for_recovery(
                    raw_stream,
                    p,
                    end,
                    StreamLiteralKind::BlockComment,
                ) {
                    Ok(()) => {
                        p = end;
                        continue;
                    }
                    Err(rescued) => return rescued,
                },
                None => return find_raw_next_agent_header(raw_stream, p + 2),
            }
        }
        if let Some(end) = try_skip_char_literal_only(bytes, p) {
            p = end;
            continue;
        }
        if (bytes[p] == b'r' && p + 1 < n && (bytes[p + 1] == b'"' || bytes[p + 1] == b'#'))
            || ((bytes[p] == b'b' || bytes[p] == b'c')
                && p + 2 < n
                && bytes[p + 1] == b'r'
                && (bytes[p + 2] == b'"' || bytes[p + 2] == b'#'))
        {
            let mut k = if bytes[p] == b'r' { p + 1 } else { p + 2 };
            while k < n && bytes[k] == b'#' {
                k += 1;
            }
            if k < n && bytes[k] == b'"' {
                match try_skip_closed_raw_string(bytes, p) {
                    Some(end) => match check_closed_literal_span_for_recovery(
                        raw_stream,
                        p,
                        end,
                        StreamLiteralKind::RawString,
                    ) {
                        Ok(()) => {
                            p = end;
                            continue;
                        }
                        Err(rescued) => return rescued,
                    },
                    None => return find_raw_next_agent_header(raw_stream, k + 1),
                }
            }
        }
        if bytes[p] == b'"'
            || ((bytes[p] == b'b' || bytes[p] == b'c') && p + 1 < n && bytes[p + 1] == b'"')
        {
            let q_len = if bytes[p] == b'"' { 1 } else { 2 };
            match try_skip_closed_quoted_string(bytes, p) {
                Some(end) => match check_closed_literal_span_for_recovery(
                    raw_stream,
                    p,
                    end,
                    StreamLiteralKind::QuotedString,
                ) {
                    Ok(()) => {
                        p = end;
                        continue;
                    }
                    Err(rescued) => return rescued,
                },
                None => return find_raw_next_agent_header(raw_stream, p + q_len),
            }
        }
        p = advance_one_utf8_char(raw_stream, p);
    }
    n
}

/// Parse a raw multi-agent `@luna` stream (or JSON responses array/object) from `--stdin` or MCP
/// `raw_stream` into ordered [`BlitzResponseInput`] items without requiring JSON string escaping.
///
/// Recognizes optional top-level `@agent <agent_id>` section headers strictly outside `{ ... }`
/// patch bodies (so `@agent` inside balanced Rust string literals, comments, or function bodies
/// never splits a patch), defaulting to `default_agent_id` before any `@agent` header appears.
/// Agent-attributable malformed directives (such as a missing or unclosed `{`) are preserved in
/// that agent's `raw_text` entry so `run_blitz` can isolate just the faulty agent under `--partial`
/// while still promoting healthy agents (or fail closed under `--no-partial`).
pub fn parse_luna_response_stream(
    raw_stream: &str,
    default_agent_id: &str,
) -> Result<Vec<BlitzResponseInput>, String> {
    let trimmed_all = raw_stream.trim();
    if trimmed_all.is_empty() {
        return Err("empty blitz input stream".to_string());
    }
    if trimmed_all.starts_with('[') || trimmed_all.starts_with('{') {
        let val = JsonVal::parse(trimmed_all)
            .map_err(|e| format!("invalid JSON in blitz stream: {e}"))?;
        let arr = val
            .as_arr()
            .or_else(|| val.get("responses").and_then(JsonVal::as_arr))
            .ok_or("JSON blitz stream must be an array or object with `responses` array")?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let agent_id = item
                .get_str("agent_id")
                .ok_or("missing `agent_id` in JSON stream")?
                .to_string();
            let raw_text = item
                .get_str("raw_text")
                .or_else(|| item.get_str("patch"))
                .ok_or("missing `raw_text` in JSON stream")?
                .to_string();
            out.push(BlitzResponseInput { agent_id, raw_text });
        }
        return Ok(out);
    }

    let default_id = validate_stream_agent_id(default_agent_id)?;
    let bytes = raw_stream.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut current_agent: Option<String> = None;
    let mut order: Vec<String> = Vec::new();
    let mut by_agent: BTreeMap<String, String> = BTreeMap::new();

    while i < n {
        if bytes[i] == b'@' && is_horizontal_line_start(bytes, i) {
            let tail = &raw_stream[i..];
            if let Some(after_kw) = tail.strip_prefix("@agent") {
                if after_kw.is_empty()
                    || after_kw.starts_with(' ')
                    || after_kw.starts_with('\t')
                    || after_kw.starts_with('\r')
                    || after_kw.starts_with('\n')
                {
                    let line_rel_end = after_kw.find('\n').unwrap_or(after_kw.len());
                    let id_raw = after_kw[..line_rel_end].trim_end_matches('\r').trim();
                    let aid = validate_stream_agent_id(id_raw)?;
                    if !by_agent.contains_key(&aid) {
                        order.push(aid.clone());
                        by_agent.insert(aid.clone(), String::new());
                    }
                    current_agent = Some(aid);
                    i += 6 + line_rel_end;
                    if i < n && bytes[i] == b'\n' {
                        i += 1;
                    }
                    continue;
                }
            }
        }

        if bytes[i] == b'@' {
            if let Some((_kind, kw_len)) = is_stream_patch_directive_at(raw_stream, i) {
                let aid = current_agent.clone().unwrap_or_else(|| default_id.clone());
                let header_start = i + kw_len;
                // Search for `{` before any subsequent line-start `@agent` or patch directive.
                let mut probe = header_start;
                let mut found_open: Option<usize> = None;
                let mut boundary_idx = n;
                while probe < n {
                    if bytes[probe] == b'{' {
                        found_open = Some(probe);
                        break;
                    }
                    if bytes[probe] == b'@' && is_horizontal_line_start(bytes, probe) {
                        let is_agent_hdr =
                            raw_stream[probe..]
                                .strip_prefix("@agent")
                                .is_some_and(|rest| {
                                    rest.is_empty()
                                        || rest.starts_with(' ')
                                        || rest.starts_with('\t')
                                        || rest.starts_with('\r')
                                        || rest.starts_with('\n')
                                });
                        if is_agent_hdr || is_stream_patch_directive_at(raw_stream, probe).is_some()
                        {
                            boundary_idx = probe;
                            break;
                        }
                    }
                    probe += raw_stream
                        .get(probe..)
                        .and_then(|s| s.chars().next())
                        .map_or(1, char::len_utf8);
                }

                if !by_agent.contains_key(&aid) {
                    order.push(aid.clone());
                }
                let buf = by_agent.entry(aid).or_default();
                if let Some(open_idx) = found_open {
                    if let Some(close_idx) = find_matching_brace_for_stream(raw_stream, open_idx) {
                        buf.push_str(&raw_stream[i..=close_idx]);
                        buf.push('\n');
                        i = close_idx + 1;
                        continue;
                    }
                    let cut_idx =
                        find_next_agent_header_for_unclosed_recovery(raw_stream, open_idx + 1);
                    buf.push_str(&raw_stream[i..cut_idx]);
                    buf.push('\n');
                    i = cut_idx;
                    continue;
                } else {
                    buf.push_str(&raw_stream[i..boundary_idx]);
                    buf.push('\n');
                    i = boundary_idx;
                    continue;
                }
            }
        }

        i += raw_stream
            .get(i..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
    }

    if order.is_empty() {
        return Err(
            "blitz stream contained no `@replace`, `@insert_after`, `@file_header`, `@new_file`, or `@agent` directives"
                .to_string(),
        );
    }

    Ok(order
        .into_iter()
        .map(|aid| {
            let raw_text = by_agent.remove(&aid).unwrap_or_default();
            BlitzResponseInput {
                agent_id: aid,
                raw_text,
            }
        })
        .collect())
}

fn is_case_insensitive_dir(dir: &Path) -> bool {
    for attempt in 0..16u32 {
        let nonce = next_unique_nonce();
        let lower_name = format!(".lunasense_case_probe_{nonce}_{attempt}_a");
        let upper_name = format!(".LUNASENSE_CASE_PROBE_{nonce}_{attempt}_A");
        let probe_lower = dir.join(&lower_name);
        let probe_upper = dir.join(&upper_name);
        if fs::symlink_metadata(&probe_lower).is_ok() || fs::symlink_metadata(&probe_upper).is_ok()
        {
            continue;
        }
        if let Ok(file) = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_lower)
        {
            drop(file);
            let insensitive = fs::symlink_metadata(&probe_upper).is_ok();
            let _ = fs::remove_file(&probe_lower);
            return insensitive;
        }
    }
    cfg!(windows) || cfg!(target_os = "macos")
}

/// Check whether `candidate_path` collides with any existing raw byte path or directory prefix in
/// `tree_paths` (enforcing case-insensitive matching whenever `case_insensitive` is `true`).
fn collides_with_existing_tree(
    candidate_path: &str,
    tree_paths: &BTreeSet<Vec<u8>>,
    case_insensitive: bool,
) -> bool {
    let cand = candidate_path.as_bytes();
    if !case_insensitive && tree_paths.contains(cand) {
        return true;
    }
    let mut as_dir_prefix = Vec::with_capacity(cand.len() + 1);
    as_dir_prefix.extend_from_slice(cand);
    as_dir_prefix.push(b'/');
    for existing in tree_paths {
        if case_insensitive {
            if existing.eq_ignore_ascii_case(cand) {
                return true;
            }
            if existing.len() >= as_dir_prefix.len()
                && existing[..as_dir_prefix.len()].eq_ignore_ascii_case(&as_dir_prefix)
            {
                return true;
            }
            if cand.len() > existing.len()
                && cand[..existing.len()].eq_ignore_ascii_case(existing)
                && cand[existing.len()] == b'/'
            {
                return true;
            }
        } else {
            if existing.starts_with(&as_dir_prefix) {
                return true;
            }
            if cand.len() > existing.len()
                && cand.starts_with(existing)
                && cand[existing.len()] == b'/'
            {
                return true;
            }
        }
    }
    false
}

/// Synthesize a set of disjoint intra-file patches into complete file contents + per-agent line
/// attribution table.
fn synthesize_patches(
    base_files: &BTreeMap<String, String>,
    tree_paths: &BTreeSet<Vec<u8>>,
    patches: &[&AgentPatch],
    case_insensitive: bool,
) -> Result<(BTreeMap<String, String>, Vec<LineAttribution>), String> {
    let mut header_edits: BTreeMap<String, Vec<(&str, &str)>> = BTreeMap::new();
    let mut span_edits_by_file: BTreeMap<String, Vec<&AgentPatch>> = BTreeMap::new();
    let mut new_files: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    let mut batch_new_paths: BTreeSet<Vec<u8>> = BTreeSet::new();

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
                if collides_with_existing_tree(file_path, tree_paths, case_insensitive) {
                    return Err(format!(
                        "`@new_file` collision: `{file_path}` already exists in target commit tree"
                    ));
                }
                if new_files.contains_key(file_path)
                    || collides_with_existing_tree(file_path, &batch_new_paths, case_insensitive)
                {
                    return Err(format!("duplicate `@new_file` collision on `{file_path}`"));
                }
                batch_new_paths.insert(file_path.as_bytes().to_vec());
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

fn physical_entry_id(path: &Path, meta: &fs::Metadata) -> Option<PhysicalDirId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        Some(PhysicalDirId::Unix(meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        if meta.file_type().is_symlink() {
            return None;
        }
        fs::canonicalize(path).ok().map(PhysicalDirId::Canonical)
    }
}

/// Physical filesystem identity table for Git-tracked entries inside `cleanroom_root`.
///
/// Protects tracked files and ancestor directories even when the filesystem normalizes or
/// case-folds names differently from raw Git tree bytes (e.g. HFS+/APFS NFD `cafe\u{0301}.txt` vs
/// Git NFC `caf\u{00e9}.txt`), and fails closed whenever physical identity cannot be confirmed.
#[derive(Default)]
struct TrackedPhysicalProtection {
    protected_leaves: BTreeSet<PhysicalDirId>,
    protected_dirs: BTreeSet<PhysicalDirId>,
    dirs_with_unresolvable_non_ascii: BTreeSet<PhysicalDirId>,
    dirs_with_unresolvable_any: BTreeSet<PhysicalDirId>,
    has_global_unresolvable: bool,
}

impl TrackedPhysicalProtection {
    fn for_cleanup_targets(
        cleanroom_root: &Path,
        tree_paths: &BTreeSet<Vec<u8>>,
        cleanup_targets: &[String],
    ) -> Self {
        let mut prot = Self::default();
        let Some(root_id) = fs::symlink_metadata(cleanroom_root)
            .ok()
            .and_then(|m| physical_entry_id(cleanroom_root, &m))
        else {
            prot.has_global_unresolvable = true;
            return prot;
        };

        let mut target_top_ids = BTreeSet::new();
        for rel_tgt in cleanup_targets {
            let top_seg = rel_tgt.split('/').next().unwrap_or("");
            if top_seg.is_empty() {
                continue;
            }
            let top_path = cleanroom_root.join(top_seg);
            if let Ok(m) = fs::symlink_metadata(&top_path) {
                if let Some(id) = physical_entry_id(&top_path, &m) {
                    target_top_ids.insert(id);
                } else {
                    prot.has_global_unresolvable = true;
                }
            }
        }

        let mut top_dir_cache: BTreeMap<Vec<u8>, Option<PhysicalDirId>> = BTreeMap::new();
        let mut anc_cache: BTreeMap<Vec<u8>, Option<PhysicalDirId>> = BTreeMap::new();

        for tp in tree_paths {
            let first_slash = tp.iter().position(|&b| b == b'/');
            if let Some(s0) = first_slash {
                let top_bytes = &tp[..s0];
                let top_id_opt = if let Some(cached) = top_dir_cache.get(top_bytes) {
                    cached.clone()
                } else {
                    let resolved = cleanroom_join_raw(cleanroom_root, top_bytes)
                        .and_then(|p| fs::symlink_metadata(&p).ok().map(|m| (p, m)))
                        .and_then(|(p, m)| physical_entry_id(&p, &m));
                    top_dir_cache.insert(top_bytes.to_vec(), resolved.clone());
                    resolved
                };
                match top_id_opt {
                    Some(ref tid) => {
                        if !target_top_ids.contains(tid) {
                            continue;
                        }
                    }
                    None => {
                        prot.protected_dirs.insert(root_id.clone());
                        prot.dirs_with_unresolvable_any.insert(root_id.clone());
                        if !top_bytes.is_ascii() {
                            prot.dirs_with_unresolvable_non_ascii
                                .insert(root_id.clone());
                        }
                        continue;
                    }
                }
            }

            let mut last_parent_id = root_id.clone();
            let mut failed_anc = false;
            let mut prev_start = 0usize;
            for (idx, &b) in tp.iter().enumerate() {
                if b == b'/' && idx > 0 {
                    let anc_slice = &tp[..idx];
                    let seg_slice = &tp[prev_start..idx];
                    prev_start = idx + 1;
                    let anc_id_opt = if let Some(cached) = anc_cache.get(anc_slice) {
                        cached.clone()
                    } else {
                        let resolved = cleanroom_join_raw(cleanroom_root, anc_slice)
                            .and_then(|p| fs::symlink_metadata(&p).ok().map(|m| (p, m)))
                            .and_then(|(p, m)| physical_entry_id(&p, &m));
                        anc_cache.insert(anc_slice.to_vec(), resolved.clone());
                        resolved
                    };
                    if let Some(aid) = anc_id_opt {
                        prot.protected_dirs.insert(aid.clone());
                        last_parent_id = aid;
                    } else {
                        prot.protected_dirs.insert(last_parent_id.clone());
                        prot.dirs_with_unresolvable_any
                            .insert(last_parent_id.clone());
                        if !seg_slice.is_ascii() {
                            prot.dirs_with_unresolvable_non_ascii
                                .insert(last_parent_id.clone());
                        }
                        failed_anc = true;
                        break;
                    }
                }
            }
            if failed_anc {
                continue;
            }
            let leaf_seg = &tp[prev_start..];
            let leaf_id_opt = cleanroom_join_raw(cleanroom_root, tp)
                .and_then(|p| fs::symlink_metadata(&p).ok().map(|m| (p, m)))
                .and_then(|(p, m)| physical_entry_id(&p, &m));
            if let Some(lid) = leaf_id_opt {
                prot.protected_leaves.insert(lid);
            } else {
                prot.protected_dirs.insert(last_parent_id.clone());
                prot.dirs_with_unresolvable_any
                    .insert(last_parent_id.clone());
                if !leaf_seg.is_ascii() {
                    prot.dirs_with_unresolvable_non_ascii.insert(last_parent_id);
                }
            }
        }
        prot
    }
}

fn clean_untracked_target_entry(
    entry_path: &Path,
    parent_id: Option<&PhysicalDirId>,
    rel_path_opt: Option<&str>,
    tree_paths: &BTreeSet<Vec<u8>>,
    prot: &TrackedPhysicalProtection,
    case_insensitive_fs: bool,
) {
    let Ok(meta) = fs::symlink_metadata(entry_path) else {
        return;
    };
    let entry_id = physical_entry_id(entry_path, &meta);
    if let Some(ref id) = entry_id {
        if prot.protected_leaves.contains(id) {
            return;
        }
    }

    let seg_is_non_ascii = entry_path
        .file_name()
        .and_then(|n| n.to_str())
        .map_or(true, |s| !s.is_ascii());
    if prot.has_global_unresolvable && (entry_id.is_none() || seg_is_non_ascii) {
        return;
    }
    if let Some(pid) = parent_id {
        if entry_id.is_none() && prot.dirs_with_unresolvable_any.contains(pid) {
            return;
        }
        if seg_is_non_ascii && prot.dirs_with_unresolvable_non_ascii.contains(pid) {
            return;
        }
    }

    let collides_by_id = entry_id
        .as_ref()
        .is_some_and(|id| prot.protected_dirs.contains(id));
    let collides_by_path = rel_path_opt
        .is_some_and(|rel| collides_with_existing_tree(rel, tree_paths, case_insensitive_fs));

    if !collides_by_id && !collides_by_path {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let _ = remove_dir_all_strict(entry_path);
        } else {
            let _ = fs::remove_file(entry_path).or_else(|_| fs::remove_dir(entry_path));
        }
        return;
    }

    if !meta.is_dir() || meta.file_type().is_symlink() {
        return;
    }

    let Ok(rd) = fs::read_dir(entry_path) else {
        return;
    };
    for child in rd.flatten() {
        let child_path = child.path();
        let child_name = child.file_name();
        let child_rel = match (rel_path_opt, child_name.to_str()) {
            (Some(base), Some(name_str)) => Some(format!("{base}/{name_str}")),
            _ => None,
        };
        clean_untracked_target_entry(
            &child_path,
            entry_id.as_ref(),
            child_rel.as_deref(),
            tree_paths,
            prot,
            case_insensitive_fs,
        );
    }
}

/// Remove untracked build artifacts under validated Cleanroom-relative `rel_dir` while preserving
/// any Git-tracked files or directories (by physical inode/handle identity, case-insensitive path
/// collision, and fail-closed Unicode normalization safety).
fn clean_untracked_target_subtree(
    cleanroom_root: &Path,
    rel_dir: &str,
    tree_paths: &BTreeSet<Vec<u8>>,
    prot: &TrackedPhysicalProtection,
    case_insensitive_fs: bool,
) {
    let Some(root_id) = fs::symlink_metadata(cleanroom_root)
        .ok()
        .and_then(|m| physical_entry_id(cleanroom_root, &m))
    else {
        return;
    };
    let segs: Vec<&str> = rel_dir.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return;
    }
    let mut cur_path = cleanroom_root.to_path_buf();
    let mut cur_parent_id = root_id;
    for (i, seg) in segs.iter().enumerate() {
        if *seg == "." || *seg == ".." || seg.contains('\\') || seg.contains(':') {
            return;
        }
        cur_path.push(seg);
        let Ok(m) = fs::symlink_metadata(&cur_path) else {
            return;
        };
        let cid = physical_entry_id(&cur_path, &m);
        if i + 1 < segs.len() {
            if cid
                .as_ref()
                .is_some_and(|id| prot.protected_leaves.contains(id))
            {
                return;
            }
            if prot.has_global_unresolvable && (cid.is_none() || !seg.is_ascii()) {
                return;
            }
            if cid.is_none() && prot.dirs_with_unresolvable_any.contains(&cur_parent_id) {
                return;
            }
            if !seg.is_ascii()
                && prot
                    .dirs_with_unresolvable_non_ascii
                    .contains(&cur_parent_id)
            {
                return;
            }
            let Some(next_pid) = cid else {
                return;
            };
            cur_parent_id = next_pid;
        }
    }

    clean_untracked_target_entry(
        &cur_path,
        Some(&cur_parent_id),
        Some(rel_dir),
        tree_paths,
        prot,
        case_insensitive_fs,
    );

    let mut parent_rel = rel_dir;
    while let Some(slash) = parent_rel.rfind('/') {
        parent_rel = &parent_rel[..slash];
        if parent_rel.is_empty()
            || collides_with_existing_tree(parent_rel, tree_paths, case_insensitive_fs)
        {
            break;
        }
        let mut p_path = cleanroom_root.to_path_buf();
        for pseg in parent_rel.split('/').filter(|s| !s.is_empty()) {
            p_path.push(pseg);
        }
        let Ok(pmeta) = fs::symlink_metadata(&p_path) else {
            break;
        };
        if let Some(pid) = physical_entry_id(&p_path, &pmeta) {
            if prot.protected_dirs.contains(&pid) || prot.protected_leaves.contains(&pid) {
                break;
            }
        } else {
            break;
        }
        if fs::remove_dir(&p_path).is_err() {
            break;
        }
    }
}

/// Copy regular files recursively from `src` to `dst` without sharing inodes (`fs::copy`, never
/// `fs::hard_link` and never following symlinks) so in-place mutations by custom `--verify`
/// commands inside Cleanroom can never modify host worktree artifacts.
fn copy_dir_recursive_isolated(src: &Path, dst: &Path) -> Result<(), String> {
    if !fs::symlink_metadata(src).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|e| format!("create_dir_all `{}`: {e}", dst.display()))?;
    let rd = fs::read_dir(src).map_err(|e| format!("read_dir `{}`: {e}", src.display()))?;
    for entry in rd.flatten() {
        let sp = entry.path();
        let Ok(meta) = fs::symlink_metadata(&sp) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let dp = dst.join(entry.file_name());
        if meta.is_dir() {
            let _ = copy_dir_recursive_isolated(&sp, &dp);
        } else if meta.is_file() && fs::symlink_metadata(&dp).is_err() {
            let _ = fs::copy(&sp, &dp);
        }
    }
    Ok(())
}

/// Write a file into the Cleanroom, always unlinking any existing file first so a hardlinked
/// host artifact can never be mutated in place.
fn collect_tree_ancestor_dirs(tree_paths: &BTreeSet<Vec<u8>>) -> BTreeSet<Vec<u8>> {
    let mut dirs = BTreeSet::new();
    for p in tree_paths {
        for (idx, &b) in p.iter().enumerate() {
            if b == b'/' && idx > 0 {
                dirs.insert(p[..idx].to_vec());
            }
        }
    }
    dirs
}

fn ensure_cleanroom_ancestors_are_dirs(cleanroom_root: &Path, dest: &Path) -> Result<(), String> {
    if let Ok(rel) = dest.strip_prefix(cleanroom_root) {
        let mut cur = cleanroom_root.to_path_buf();
        let comps: Vec<_> = rel.components().collect();
        for comp in comps.iter().take(comps.len().saturating_sub(1)) {
            cur.push(comp.as_os_str());
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if !meta.is_dir() {
                    return Err(format!(
                        "patch path `{}` collides with existing non-directory `{}` on disk",
                        dest.display(),
                        cur.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn write_cleanroom_file_unlinked(
    cleanroom_root: &Path,
    dest: &Path,
    content: &str,
) -> Result<(), String> {
    ensure_cleanroom_ancestors_are_dirs(cleanroom_root, dest)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.is_dir() {
            return Err(format!(
                "patch target `{}` collides with an existing directory on disk",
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

fn cleanroom_join_raw(cleanroom_root: &Path, rel_raw: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(cleanroom_root.join(std::ffi::OsStr::from_bytes(rel_raw)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(rel_raw)
            .ok()
            .map(|s| cleanroom_root.join(s))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PhysicalDirId {
    #[cfg(unix)]
    Unix(u64, u64),
    #[cfg(not(unix))]
    Canonical(PathBuf),
}

fn dir_parent_slice(dir_bytes: &[u8]) -> &[u8] {
    match dir_bytes.iter().rposition(|&b| b == b'/') {
        Some(pos) => &dir_bytes[..pos],
        None => b"",
    }
}

fn physical_dir_id(path: &Path, meta: &fs::Metadata) -> Option<PhysicalDirId> {
    if !meta.is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        Some(PhysicalDirId::Unix(meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        fs::canonicalize(path).ok().map(PhysicalDirId::Canonical)
    }
}

struct CleanroomDirIndex {
    tree_ancestor_dirs: BTreeSet<Vec<u8>>,
    active_dirs: BTreeSet<Vec<u8>>,
    children_by_parent: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    indexed_parents: BTreeMap<Vec<u8>, BTreeMap<PhysicalDirId, usize>>,
    verified_unambiguous: BTreeSet<Vec<u8>>,
}

impl CleanroomDirIndex {
    fn from_tree_paths(tree_paths: &BTreeSet<Vec<u8>>) -> Self {
        let tree_ancestor_dirs = collect_tree_ancestor_dirs(tree_paths);
        let mut children_by_parent: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
        for d in &tree_ancestor_dirs {
            children_by_parent
                .entry(dir_parent_slice(d).to_vec())
                .or_default()
                .insert(d.clone());
        }
        Self {
            active_dirs: tree_ancestor_dirs.clone(),
            tree_ancestor_dirs,
            children_by_parent,
            indexed_parents: BTreeMap::new(),
            verified_unambiguous: BTreeSet::new(),
        }
    }

    fn reset_verification_cache(&mut self) {
        self.indexed_parents.clear();
        self.verified_unambiguous.clear();
    }

    fn has_physical_alias(
        &mut self,
        cleanroom_root: &Path,
        dir_rel: &str,
        cur_path: &Path,
        cur_meta: &fs::Metadata,
        case_insensitive_fs: bool,
    ) -> bool {
        let dir_bytes = dir_rel.as_bytes();
        let parent_bytes = dir_parent_slice(dir_bytes);
        let Some(siblings) = self.children_by_parent.get(parent_bytes) else {
            return false;
        };
        if siblings.len() <= 1 {
            return false;
        }
        if case_insensitive_fs
            && siblings
                .iter()
                .any(|s| s.as_slice() != dir_bytes && s.eq_ignore_ascii_case(dir_bytes))
        {
            return true;
        }
        let Some(cur_id) = physical_dir_id(cur_path, cur_meta) else {
            return false;
        };
        if !self.indexed_parents.contains_key(parent_bytes) {
            let mut counts: BTreeMap<PhysicalDirId, usize> = BTreeMap::new();
            for sib in siblings {
                if let Some(sib_path) = cleanroom_join_raw(cleanroom_root, sib) {
                    if let Ok(sib_meta) = fs::symlink_metadata(&sib_path) {
                        if let Some(id) = physical_dir_id(&sib_path, &sib_meta) {
                            *counts.entry(id).or_insert(0) += 1;
                        }
                    }
                }
            }
            self.indexed_parents.insert(parent_bytes.to_vec(), counts);
        }
        self.indexed_parents
            .get(parent_bytes)
            .and_then(|m| m.get(&cur_id))
            .copied()
            .unwrap_or(0)
            > 1
    }

    fn record_created_dir(&mut self, dir_bytes: &[u8], new_id: Option<PhysicalDirId>) {
        let parent_bytes = dir_parent_slice(dir_bytes);
        if self.active_dirs.insert(dir_bytes.to_vec()) {
            self.children_by_parent
                .entry(parent_bytes.to_vec())
                .or_default()
                .insert(dir_bytes.to_vec());
            if let (Some(counts), Some(id)) = (self.indexed_parents.get_mut(parent_bytes), new_id) {
                *counts.entry(id).or_insert(0) += 1;
            }
        }
        self.verified_unambiguous.insert(dir_bytes.to_vec());
    }

    fn prune_empty_parents(&mut self, cleanroom_root: &Path, rel_path: &str) {
        let mut slash_positions: Vec<usize> = rel_path
            .bytes()
            .enumerate()
            .filter_map(|(i, b)| (b == b'/' && i > 0).then_some(i))
            .collect();
        while let Some(idx) = slash_positions.pop() {
            let dir_rel = &rel_path[..idx];
            let dir_bytes = dir_rel.as_bytes();
            if self.tree_ancestor_dirs.contains(dir_bytes) {
                break;
            }
            let p = cleanroom_root.join(dir_rel);
            if fs::remove_dir(&p).is_ok() {
                let parent_bytes = dir_parent_slice(dir_bytes);
                self.active_dirs.remove(dir_bytes);
                self.verified_unambiguous.remove(dir_bytes);
                if let Some(sibs) = self.children_by_parent.get_mut(parent_bytes) {
                    sibs.remove(dir_bytes);
                }
                self.indexed_parents.remove(parent_bytes);
                self.indexed_parents.remove(dir_bytes);
            } else {
                break;
            }
        }
    }
}

fn write_cleanroom_new_file_exclusive(
    cleanroom_root: &Path,
    rel_path: &str,
    content: &str,
    dir_index: &mut CleanroomDirIndex,
    case_insensitive_fs: bool,
) -> Result<(), String> {
    for (idx, b) in rel_path.bytes().enumerate() {
        if b == b'/' && idx > 0 {
            let dir_rel = &rel_path[..idx];
            if dir_index.verified_unambiguous.contains(dir_rel.as_bytes()) {
                continue;
            }
            let cur = cleanroom_root.join(dir_rel);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if !meta.is_dir() {
                    return Err(format!(
                        "patch path `{rel_path}` collides with existing non-directory `{}` on disk",
                        cur.display()
                    ));
                }
                if !dir_index.active_dirs.contains(dir_rel.as_bytes())
                    || dir_index.has_physical_alias(
                        cleanroom_root,
                        dir_rel,
                        &cur,
                        &meta,
                        case_insensitive_fs,
                    )
                {
                    return Err(format!(
                        "`@new_file` path `{rel_path}` collides case-insensitively or by normalization with existing directory `{}`",
                        cur.display()
                    ));
                }
                dir_index
                    .verified_unambiguous
                    .insert(dir_rel.as_bytes().to_vec());
            } else {
                fs::create_dir(&cur).map_err(|e| format!("create_dir `{}`: {e}", cur.display()))?;
                let new_id = fs::symlink_metadata(&cur)
                    .ok()
                    .and_then(|m| physical_dir_id(&cur, &m));
                dir_index.record_created_dir(dir_rel.as_bytes(), new_id);
            }
        }
    }
    let dest = cleanroom_root.join(rel_path);
    if fs::symlink_metadata(&dest).is_ok() {
        return Err(format!(
            "`@new_file` target `{}` collides with an existing file or directory on disk",
            dest.display()
        ));
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
        .map_err(|e| format!("failed to create new file `{}`: {e}", dest.display()))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("failed to write `{}`: {e}", dest.display()))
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

struct Sha256Streamer {
    state: [u32; 8],
    total_bytes: u64,
    tail: [u8; 64],
    tail_len: usize,
}

impl Sha256Streamer {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            total_bytes: 0,
            tail: [0u8; 64],
            tail_len: 0,
        }
    }

    fn update(&mut self, mut slice: &[u8]) {
        if slice.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(slice.len() as u64);
        if self.tail_len > 0 {
            let need = 64 - self.tail_len;
            if slice.len() >= need {
                self.tail[self.tail_len..64].copy_from_slice(&slice[..need]);
                sha256_compress(&mut self.state, &self.tail);
                self.tail_len = 0;
                slice = &slice[need..];
            } else {
                self.tail[self.tail_len..self.tail_len + slice.len()].copy_from_slice(slice);
                self.tail_len += slice.len();
                return;
            }
        }
        let mut chunks = slice.chunks_exact(64);
        for blk in &mut chunks {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(blk);
            sha256_compress(&mut self.state, &arr);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.tail[..rem.len()].copy_from_slice(rem);
            self.tail_len = rem.len();
        }
    }

    fn update_file(&mut self, path: &Path) -> Result<(), std::io::Error> {
        use std::io::Read;
        let mut file = fs::File::open(path)?;
        let mut buf = [0u8; 65_536];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.update(&buf[..n]);
        }
        Ok(())
    }

    fn finish_hex(mut self) -> String {
        self.tail[self.tail_len] = 0x80;
        self.tail_len += 1;
        if self.tail_len > 56 {
            for b in &mut self.tail[self.tail_len..64] {
                *b = 0;
            }
            sha256_compress(&mut self.state, &self.tail);
            self.tail_len = 0;
        }
        for b in &mut self.tail[self.tail_len..56] {
            *b = 0;
        }
        self.tail[56..64].copy_from_slice(&(self.total_bytes.wrapping_mul(8)).to_be_bytes());
        sha256_compress(&mut self.state, &self.tail);
        format!(
            "{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            self.state[0],
            self.state[1],
            self.state[2],
            self.state[3],
            self.state[4],
            self.state[5],
            self.state[6],
            self.state[7]
        )
    }
}

fn strip_toml_unquoted_comment(line: &str) -> &str {
    let mut in_quote: Option<u8> = None;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match in_quote {
            Some(q) => {
                if q == b'"' && b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'#' {
                    return &line[..i];
                }
            }
        }
        i += 1;
    }
    line
}

/// Parse a TOML dotted key (`a.b`, `source . crates-io`, `"source".'crates-io'`) into segments.
/// Returns `Err(())` on any malformed quote, empty segment, or invalid bare-key character.
fn split_toml_dotted_keys(raw: &str) -> Result<Vec<String>, ()> {
    let mut segs = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut expect_seg = true;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if !expect_seg {
            if bytes[i] != b'.' {
                return Err(());
            }
            i += 1;
            expect_seg = true;
            continue;
        }
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            i += 1;
            let rest = &raw[i..];
            let mut val = String::new();
            let mut chars = rest.chars();
            let mut closed = false;
            let mut consumed = 0usize;
            while let Some(c) = chars.next() {
                consumed += c.len_utf8();
                if q == b'"' && c == '\\' {
                    let esc = chars.next().ok_or(())?;
                    consumed += esc.len_utf8();
                    val.push(esc);
                    continue;
                }
                if c as u32 == q as u32 {
                    closed = true;
                    break;
                }
                val.push(c);
            }
            if !closed {
                return Err(());
            }
            i += consumed;
            segs.push(val);
            expect_seg = false;
        } else {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            if i == start {
                return Err(());
            }
            segs.push(raw[start..i].to_string());
            expect_seg = false;
        }
    }

    if expect_seg || segs.is_empty() {
        return Err(());
    }
    Ok(segs)
}

fn read_raw_cargo_pkg_name(manifest_path: &Path) -> Result<Option<String>, ()> {
    let toml = fs::read_to_string(manifest_path).map_err(|_| ())?;
    if toml.contains("\"\"\"") || toml.contains("'''") {
        return Err(());
    }
    let mut in_pkg = false;
    let mut saw_pkg_section = false;
    let mut saw_workspace_section = false;
    let mut pkg_name: Option<String> = None;
    for line in toml.lines() {
        let t = strip_toml_unquoted_comment(line).trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('[') {
            if t.starts_with("[[") {
                let inner = t
                    .strip_prefix("[[")
                    .and_then(|s| s.strip_suffix("]]"))
                    .ok_or(())?;
                let segs = split_toml_dotted_keys(inner)?;
                if segs[0] == "package" || segs[0] == "workspace" {
                    return Err(());
                }
                in_pkg = false;
                continue;
            }
            let inner = t
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or(())?;
            let segs = split_toml_dotted_keys(inner)?;
            in_pkg = segs.len() == 1 && segs[0] == "package";
            if in_pkg {
                saw_pkg_section = true;
            } else if segs[0] == "workspace" {
                saw_workspace_section = true;
            }
            continue;
        }
        let Some((k, val)) = t.split_once('=') else {
            continue;
        };
        let key_segs = split_toml_dotted_keys(k)?;
        if !in_pkg {
            if key_segs[0] == "package" {
                return Err(());
            }
            continue;
        }
        if key_segs[0] == "name" {
            if key_segs.len() != 1 || pkg_name.is_some() {
                return Err(());
            }
            let parsed = parse_toml_string_value(val).ok_or(())?;
            if parsed.is_empty() {
                return Err(());
            }
            pkg_name = Some(parsed);
        }
    }
    if saw_pkg_section {
        pkg_name.map(Some).ok_or(())
    } else if saw_workspace_section {
        Ok(None)
    } else {
        Err(())
    }
}

/// Deterministic recursive content digest over every directory and regular file in `root`.
/// Fails closed (`Err(())`) on any I/O error, symlink, or special file.
fn compute_dir_tree_sha256(root: &Path) -> Result<String, ()> {
    let mut entries: BTreeMap<String, (bool, PathBuf)> = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = fs::read_dir(&dir).map_err(|_| ())?;
        for ent_res in rd {
            let ent = ent_res.map_err(|_| ())?;
            let p = ent.path();
            let meta = fs::symlink_metadata(&p).map_err(|_| ())?;
            if meta.file_type().is_symlink() {
                return Err(());
            }
            let rel = p.strip_prefix(root).map_err(|_| ())?;
            let rel_str = rel.to_str().ok_or(())?.replace('\\', "/");
            if meta.is_dir() {
                entries.insert(rel_str, (true, p.clone()));
                stack.push(p);
            } else if meta.is_file() {
                entries.insert(rel_str, (false, p));
            } else {
                return Err(());
            }
        }
    }
    let mut hasher = Sha256Streamer::new();
    for (rel, (is_dir, full)) in entries {
        if is_dir {
            hasher.update(b"D\0");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
        } else {
            let len = fs::metadata(&full).map_err(|_| ())?.len();
            hasher.update(b"F\0");
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update(&len.to_be_bytes());
            hasher.update_file(&full).map_err(|_| ())?;
        }
    }
    Ok(hasher.finish_hex())
}

#[derive(Default)]
struct MergedCargoSourceDef {
    replace_with: Option<String>,
    directory: Option<(String, PathBuf)>,
    has_other_backing: bool,
}

/// Find the first top-level `=` outside quotes and outside `[...]` / `{...}` brackets.
fn split_toml_top_level_assignment(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut depth: usize = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match in_quote {
            Some(q) => {
                if q == b'"' && b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                b'=' if depth == 0 => return Some((&line[..i], &line[i + 1..])),
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// Advance multi-line array/inline-table bracket depth across `fragment` (already comment-stripped).
/// Fails closed (`Err(())`) on unclosed single-line quotes or unmatched closing brackets.
fn update_toml_value_bracket_depth(fragment: &str, depth: &mut usize) -> Result<(), ()> {
    let bytes = fragment.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match in_quote {
            Some(q) => {
                if q == b'"' && b == b'\\' {
                    i += 2;
                    if i > bytes.len() {
                        return Err(());
                    }
                    continue;
                }
                if b == q {
                    in_quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'[' | b'{' => *depth += 1,
                b']' | b'}' => {
                    if *depth == 0 {
                        return Err(());
                    }
                    *depth -= 1;
                }
                _ => {}
            },
        }
        i += 1;
    }
    if in_quote.is_some() {
        return Err(());
    }
    Ok(())
}

/// Resolve the Cleanroom-internal fallback target directory for built-in `cargo check` and custom
/// `--verify` commands. Honors a safe relative `[build] target-dir = "<subpath>"` inside
/// `cleanroom_dir/.cargo/config*` (`32652f1d_0002`) while confining any missing or external target
/// setting to `cleanroom_dir/target`.
/// Parse `[build] target-dir` inside `cleanroom_dir/.cargo/config*` into a strictly confined,
/// `/`-separated relative sub-path (treating both `/` and `\` as separators on all platforms and
/// rejecting `..`, `:`, `.git`, absolute paths, and symlink components so path conversions can
/// never escape `cleanroom_dir`).
fn resolve_cleanroom_fallback_target_rel(cleanroom_dir: &Path) -> String {
    let default_rel = || "target".to_string();
    let dot_cargo = cleanroom_dir.join(".cargo");
    let legacy_cfg = dot_cargo.join("config");
    let toml_cfg = dot_cargo.join("config.toml");
    let cfg_path = if fs::symlink_metadata(&legacy_cfg)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        legacy_cfg
    } else if fs::symlink_metadata(&toml_cfg)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        toml_cfg
    } else {
        return default_rel();
    };

    let Ok(txt) = fs::read_to_string(&cfg_path) else {
        return default_rel();
    };
    if txt.contains("\"\"\"") || txt.contains("'''") {
        return default_rel();
    }

    let mut in_build = false;
    let mut in_other = false;
    let mut val_depth = 0usize;
    let mut configured_rel: Option<String> = None;

    for line in txt.lines() {
        let cleaned = strip_toml_unquoted_comment(line).trim();
        if cleaned.is_empty() {
            continue;
        }
        if val_depth > 0 {
            if update_toml_value_bracket_depth(cleaned, &mut val_depth).is_err() {
                return default_rel();
            }
            continue;
        }
        if cleaned.starts_with('[') {
            if cleaned.starts_with("[[") {
                in_build = false;
                in_other = true;
                continue;
            }
            let Some(inner) = cleaned.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
                return default_rel();
            };
            let Ok(segs) = split_toml_dotted_keys(inner) else {
                return default_rel();
            };
            in_build = segs.len() == 1 && segs[0].eq_ignore_ascii_case("build");
            in_other = !in_build;
            continue;
        }
        let Some((k, val)) = split_toml_top_level_assignment(cleaned) else {
            return default_rel();
        };
        let Ok(key_segs) = split_toml_dotted_keys(k) else {
            return default_rel();
        };
        let is_build_target_dir =
            (in_build && key_segs.len() == 1 && key_segs[0].eq_ignore_ascii_case("target-dir"))
                || (!in_build
                    && !in_other
                    && key_segs.len() == 2
                    && key_segs[0].eq_ignore_ascii_case("build")
                    && key_segs[1].eq_ignore_ascii_case("target-dir"));
        if is_build_target_dir {
            let Some(parsed) = parse_toml_string_value(val) else {
                return default_rel();
            };
            configured_rel = Some(parsed);
        } else if update_toml_value_bracket_depth(val, &mut val_depth).is_err() {
            return default_rel();
        }
    }

    let Some(raw_rel) = configured_rel else {
        return default_rel();
    };
    if raw_rel.is_empty()
        || raw_rel.starts_with('/')
        || raw_rel.starts_with('\\')
        || raw_rel.contains(':')
        || raw_rel.contains('\0')
        || Path::new(&raw_rel).is_absolute()
    {
        return default_rel();
    }
    let mut resolved = cleanroom_dir.to_path_buf();
    let mut clean_segs: Vec<&str> = Vec::new();
    for seg in raw_rel.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.eq_ignore_ascii_case(".git") {
            return default_rel();
        }
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(std::path::Component::Normal(_)), None) => {}
            _ => return default_rel(),
        }
        resolved.push(seg);
        if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_symlink()) {
            return default_rel();
        }
        clean_segs.push(seg);
    }
    if clean_segs.is_empty() || !resolved.starts_with(cleanroom_dir) {
        default_rel()
    } else {
        clean_segs.join("/")
    }
}

fn resolve_cleanroom_fallback_target_dir(cleanroom_dir: &Path) -> PathBuf {
    let mut out = cleanroom_dir.to_path_buf();
    for seg in resolve_cleanroom_fallback_target_rel(cleanroom_dir).split('/') {
        out.push(seg);
    }
    out
}

/// Merge a single `.cargo/config*` file into `merged` using Cargo's closest-wins rule (`defining_root`
/// is the parent of `.cargo`, or `$HOME` for `$CARGO_HOME/config*`). Tracks multi-line array/table
/// continuations (e.g. multi-line `rustflags = [ "-C", "target-cpu=native" ]`) and dotted keys
/// (`[source . crates-io]`, `["source".mirror]`), failing closed (`Err(())`) on ambiguous syntax.
fn merge_cargo_config_sources_closest_wins(
    config_path: &Path,
    defining_root: &Path,
    merged: &mut BTreeMap<String, MergedCargoSourceDef>,
) -> Result<(), ()> {
    let txt = fs::read_to_string(config_path).map_err(|_| ())?;
    if txt.contains("\"\"\"") || txt.contains("'''") {
        return Err(());
    }
    let mut current_source: Option<String> = None;
    let mut in_other_section = false;
    let mut val_bracket_depth: usize = 0;

    let apply_source_kv = |merged: &mut BTreeMap<String, MergedCargoSourceDef>,
                           src_name: &str,
                           field: &str,
                           val: &str|
     -> Result<(), ()> {
        let entry = merged.entry(src_name.to_string()).or_default();
        match field {
            "replace-with" => {
                let v = parse_toml_string_value(val).ok_or(())?;
                if entry.replace_with.is_none() {
                    entry.replace_with = Some(v);
                }
            }
            "directory" => {
                let v = parse_toml_string_value(val).ok_or(())?;
                if entry.directory.is_none() {
                    entry.directory = Some((v, defining_root.to_path_buf()));
                }
            }
            "registry" | "local-registry" | "git" | "branch" | "tag" | "rev" => {
                let _ = parse_toml_string_value(val).ok_or(())?;
                entry.has_other_backing = true;
            }
            _ => return Err(()),
        }
        Ok(())
    };

    for line in txt.lines() {
        let cleaned = strip_toml_unquoted_comment(line).trim();
        if cleaned.is_empty() {
            continue;
        }
        if val_bracket_depth > 0 {
            update_toml_value_bracket_depth(cleaned, &mut val_bracket_depth)?;
            continue;
        }
        if cleaned.starts_with('[') {
            if cleaned.starts_with("[[") {
                let inner = cleaned
                    .strip_prefix("[[")
                    .and_then(|s| s.strip_suffix("]]"))
                    .ok_or(())?;
                let segs = split_toml_dotted_keys(inner)?;
                let root_lower = segs[0].to_ascii_lowercase();
                if root_lower == "source" || root_lower == "patch" || root_lower == "replace" {
                    return Err(());
                }
                current_source = None;
                in_other_section = true;
                continue;
            }
            let inner = cleaned
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or(())?;
            let segs = split_toml_dotted_keys(inner)?;
            let root_lower = segs[0].to_ascii_lowercase();
            if root_lower == "patch" || root_lower == "replace" {
                return Err(());
            }
            if root_lower == "source" {
                if segs.len() != 2 || segs[1].is_empty() {
                    return Err(());
                }
                merged.entry(segs[1].clone()).or_default();
                current_source = Some(segs[1].clone());
                in_other_section = false;
            } else {
                current_source = None;
                in_other_section = true;
            }
            continue;
        }

        let (k, val) = split_toml_top_level_assignment(cleaned).ok_or(())?;
        let key_segs = split_toml_dotted_keys(k)?;
        let first_lower = key_segs[0].to_ascii_lowercase();

        if let Some(ref src_name) = current_source {
            if key_segs.len() != 1 {
                return Err(());
            }
            apply_source_kv(merged, src_name, &first_lower, val)?;
        } else {
            if !in_other_section && first_lower == "paths" {
                return Err(());
            }
            if first_lower == "patch" || first_lower == "replace" {
                return Err(());
            }
            if first_lower == "source" {
                if !in_other_section && key_segs.len() == 3 && !key_segs[1].is_empty() {
                    apply_source_kv(merged, &key_segs[1], &key_segs[2].to_ascii_lowercase(), val)?;
                } else {
                    return Err(());
                }
            } else {
                update_toml_value_bracket_depth(val, &mut val_bracket_depth)?;
            }
        }
    }
    if val_bracket_depth != 0 {
        return Err(());
    }
    Ok(())
}

/// Evaluate merged Cargo `[source.*]` definitions, returning:
/// `(has_any_source_override, has_external_or_unverified_source, active_in_cleanroom_vendor_roots)`.
fn evaluate_merged_cargo_sources(
    merged: &BTreeMap<String, MergedCargoSourceDef>,
    cleanroom_dir: &Path,
) -> (bool, bool, BTreeSet<String>) {
    if merged.is_empty() {
        return (false, false, BTreeSet::new());
    }
    let mut vendor_roots = BTreeSet::new();
    for def in merged.values() {
        if def.has_other_backing {
            return (true, true, BTreeSet::new());
        }
        if let Some(ref target_name) = def.replace_with {
            let Some(target_def) = merged.get(target_name) else {
                return (true, true, BTreeSet::new());
            };
            if target_def.replace_with.is_some() || target_def.has_other_backing {
                return (true, true, BTreeSet::new());
            }
            let Some((ref raw_dir, ref def_root)) = target_def.directory else {
                return (true, true, BTreeSet::new());
            };
            let rel_p = Path::new(raw_dir);
            let resolved = if rel_p.is_absolute() {
                let mut norm = PathBuf::new();
                for comp in rel_p.components() {
                    match comp {
                        std::path::Component::Prefix(p) => norm.push(p.as_os_str()),
                        std::path::Component::RootDir => norm.push(comp.as_os_str()),
                        std::path::Component::Normal(seg) => norm.push(seg),
                        std::path::Component::CurDir => {}
                        std::path::Component::ParentDir => return (true, true, BTreeSet::new()),
                    }
                }
                norm
            } else {
                let mut norm = def_root.to_path_buf();
                for comp in rel_p.components() {
                    match comp {
                        std::path::Component::Normal(seg) => norm.push(seg),
                        std::path::Component::CurDir => {}
                        std::path::Component::ParentDir => {
                            if !norm.pop() {
                                return (true, true, BTreeSet::new());
                            }
                        }
                        _ => return (true, true, BTreeSet::new()),
                    }
                }
                norm
            };
            let Ok(rel_to_cr) = resolved.strip_prefix(cleanroom_dir) else {
                return (true, true, BTreeSet::new());
            };
            let Some(rel_str) = rel_to_cr.to_str() else {
                return (true, true, BTreeSet::new());
            };
            let norm_rel = rel_str.replace('\\', "/").trim_matches('/').to_string();
            if norm_rel.is_empty() {
                return (true, true, BTreeSet::new());
            }
            vendor_roots.insert(norm_rel);
        }
    }
    (true, false, vendor_roots)
}

fn manifest_has_patch_or_replace_section(path: &Path) -> bool {
    let Ok(txt) = fs::read_to_string(path) else {
        return true;
    };
    let mut val_depth = 0usize;
    for line in txt.lines() {
        let cleaned = strip_toml_unquoted_comment(line).trim();
        if cleaned.is_empty() {
            continue;
        }
        if val_depth > 0 {
            let _ = update_toml_value_bracket_depth(cleaned, &mut val_depth);
            continue;
        }
        if cleaned.starts_with('[') && !cleaned.starts_with("[[") {
            let Some(inner) = cleaned.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
                return true;
            };
            let Ok(segs) = split_toml_dotted_keys(inner) else {
                return true;
            };
            let root = segs[0].to_ascii_lowercase();
            if root == "patch" || root == "replace" {
                return true;
            }
        } else if let Some((k, val)) = split_toml_top_level_assignment(cleaned) {
            if let Ok(segs) = split_toml_dotted_keys(k) {
                let root = segs[0].to_ascii_lowercase();
                if root == "patch" || root == "replace" {
                    return true;
                }
            }
            let _ = update_toml_value_bracket_depth(val, &mut val_depth);
        }
    }
    false
}

/// Parse `Cargo.lock` returning `(immutable_registry_with_checksum_pkgs, non_registry_pkgs)`.
fn inspect_cargo_lock_pkgs(lock_path: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut reg_with_cksum = BTreeSet::new();
    let mut non_registry = BTreeSet::new();
    let Ok(txt) = fs::read_to_string(lock_path) else {
        return (reg_with_cksum, non_registry);
    };
    let mut in_pkg = false;
    let mut cur_name: Option<String> = None;
    let mut cur_is_registry = false;
    let mut cur_has_checksum = false;

    let flush = |reg_out: &mut BTreeSet<String>,
                 non_reg_out: &mut BTreeSet<String>,
                 name: &Option<String>,
                 is_reg: bool,
                 has_cksum: bool| {
        if let Some(n) = name {
            if is_reg && has_cksum {
                reg_out.insert(n.replace('-', "_"));
                reg_out.insert(n.clone());
            } else if !is_reg {
                non_reg_out.insert(n.replace('-', "_"));
                non_reg_out.insert(n.clone());
            }
        }
    };

    for line in txt.lines() {
        let t = strip_toml_unquoted_comment(line).trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('[') {
            if in_pkg {
                flush(
                    &mut reg_with_cksum,
                    &mut non_registry,
                    &cur_name,
                    cur_is_registry,
                    cur_has_checksum,
                );
            }
            in_pkg = t == "[[package]]";
            cur_name = None;
            cur_is_registry = false;
            cur_has_checksum = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some((k, val)) = t.split_once('=') {
            match k.trim() {
                "name" => {
                    cur_name = parse_toml_string_value(val).filter(|s| !s.is_empty());
                }
                "source" => {
                    cur_is_registry =
                        parse_toml_string_value(val).is_some_and(|s| s.starts_with("registry+"));
                }
                "checksum" => {
                    cur_has_checksum = parse_toml_string_value(val)
                        .is_some_and(|s| s.len() >= 32 && s.bytes().all(|b| b.is_ascii_hexdigit()));
                }
                _ => {}
            }
        }
    }
    if in_pkg {
        flush(
            &mut reg_with_cksum,
            &mut non_registry,
            &cur_name,
            cur_is_registry,
            cur_has_checksum,
        );
    }
    for p in &non_registry {
        reg_with_cksum.remove(p);
    }
    (reg_with_cksum, non_registry)
}

struct CleanroomCargoScan {
    local_pkgs: BTreeSet<String>,
    immutable_registry_pkgs: BTreeSet<String>,
    has_source_or_patch_override: bool,
    has_external_untracked_source: bool,
    active_vendor_roots: BTreeSet<String>,
    config_digest: String,
    /// Maps normalized relative vendor dir -> `(raw_pkg_name, dir_tree_sha256)`.
    vendored_dirs: BTreeMap<String, (String, String)>,
}

fn scan_cleanroom_cargo_state(cleanroom_dir: &Path) -> Option<CleanroomCargoScan> {
    let mut local_pkgs = BTreeSet::new();
    let mut vendored_dirs: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut config_inputs: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut merged_sources: BTreeMap<String, MergedCargoSourceDef> = BTreeMap::new();
    let mut config_parse_failed = false;

    for (k, _) in std::env::vars_os() {
        let upper = k.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("CARGO_SOURCE_")
            || upper == "CARGO_PATHS"
            || upper.starts_with("CARGO_REGISTRIES_")
        {
            config_parse_failed = true;
        }
    }

    // Walk Cargo's hierarchical `.cargo/config` / `.cargo/config.toml` chain from closest
    // (`cleanroom_dir`, index 0) upward through ancestors, followed by `$CARGO_HOME`.
    let mut visited_cargo_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for (idx, anc) in cleanroom_dir.ancestors().enumerate() {
        let dot_cargo = anc.join(".cargo");
        if let Ok(canon) = fs::canonicalize(&dot_cargo) {
            visited_cargo_dirs.insert(canon);
        }
        let legacy_cfg = dot_cargo.join("config");
        let toml_cfg = dot_cargo.join("config.toml");
        if idx == 0 {
            for cand in [&legacy_cfg, &toml_cfg] {
                if fs::symlink_metadata(cand).is_ok_and(|m| m.file_type().is_symlink()) {
                    return None;
                }
            }
        }
        let has_legacy = fs::metadata(&legacy_cfg).is_ok_and(|m| m.is_file());
        let has_toml = fs::metadata(&toml_cfg).is_ok_and(|m| m.is_file());
        if has_legacy && has_toml {
            config_parse_failed = true;
        }
        if has_legacy {
            if merge_cargo_config_sources_closest_wins(&legacy_cfg, anc, &mut merged_sources)
                .is_err()
            {
                config_parse_failed = true;
            }
            config_inputs.insert(format!("hier:{idx}:config"), legacy_cfg);
        } else if has_toml {
            if merge_cargo_config_sources_closest_wins(&toml_cfg, anc, &mut merged_sources).is_err()
            {
                config_parse_failed = true;
            }
            config_inputs.insert(format!("hier:{idx}:config.toml"), toml_cfg);
        }
    }

    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cargo"))
        });
    if let Some(ch) = cargo_home {
        let already_seen = fs::canonicalize(&ch)
            .ok()
            .is_some_and(|c| visited_cargo_dirs.contains(&c));
        if !already_seen {
            let def_root = ch.parent().unwrap_or(ch.as_path());
            let legacy_cfg = ch.join("config");
            let toml_cfg = ch.join("config.toml");
            let has_legacy = fs::metadata(&legacy_cfg).is_ok_and(|m| m.is_file());
            let has_toml = fs::metadata(&toml_cfg).is_ok_and(|m| m.is_file());
            if has_legacy && has_toml {
                config_parse_failed = true;
            }
            if has_legacy {
                if merge_cargo_config_sources_closest_wins(
                    &legacy_cfg,
                    def_root,
                    &mut merged_sources,
                )
                .is_err()
                {
                    config_parse_failed = true;
                }
                config_inputs.insert("cargo_home:config".to_string(), legacy_cfg);
            } else if has_toml {
                if merge_cargo_config_sources_closest_wins(&toml_cfg, def_root, &mut merged_sources)
                    .is_err()
                {
                    config_parse_failed = true;
                }
                config_inputs.insert("cargo_home:config.toml".to_string(), toml_cfg);
            }
        }
    }

    let (mut has_source_or_patch_override, mut has_external_untracked_source, active_vendor_roots) =
        if config_parse_failed {
            (true, true, BTreeSet::new())
        } else {
            evaluate_merged_cargo_sources(&merged_sources, cleanroom_dir)
        };

    let mut stack = vec![cleanroom_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rel_dir_str = if dir == cleanroom_dir {
            String::new()
        } else {
            dir.strip_prefix(cleanroom_dir)
                .ok()?
                .to_str()?
                .replace('\\', "/")
        };

        for cfg_rel in ["Cargo.lock", ".cargo/config.toml", ".cargo/config"] {
            let cfg_p = dir.join(cfg_rel);
            if let Ok(m) = fs::symlink_metadata(&cfg_p) {
                if m.file_type().is_symlink() {
                    return None;
                }
                if m.is_file() {
                    config_inputs.insert(format!("cr:{rel_dir_str}/{cfg_rel}"), cfg_p);
                }
            }
        }

        if dir != cleanroom_dir {
            let checksum_p = dir.join(".cargo-checksum.json");
            if let Ok(cm) = fs::symlink_metadata(&checksum_p) {
                if cm.file_type().is_symlink() {
                    return None;
                }
                if cm.is_file() {
                    if rel_dir_str.contains('\t') || rel_dir_str.contains('\n') {
                        return None;
                    }
                    let manifest = dir.join("Cargo.toml");
                    let mm = fs::symlink_metadata(&manifest).ok()?;
                    if mm.file_type().is_symlink() || !mm.is_file() {
                        return None;
                    }
                    let raw_pkg = read_raw_cargo_pkg_name(&manifest).ok()??;
                    if raw_pkg.contains('\t') || raw_pkg.contains('\n') {
                        return None;
                    }
                    let digest = compute_dir_tree_sha256(&dir).ok()?;
                    vendored_dirs.insert(rel_dir_str, (raw_pkg, digest));
                    continue;
                }
            }
        }

        let manifest = dir.join("Cargo.toml");
        if let Ok(mm) = fs::symlink_metadata(&manifest) {
            if mm.file_type().is_symlink() {
                return None;
            }
            if mm.is_file() {
                config_inputs.insert(
                    format!("manifest:{rel_dir_str}/Cargo.toml"),
                    manifest.clone(),
                );
                if manifest_has_patch_or_replace_section(&manifest) {
                    has_source_or_patch_override = true;
                    has_external_untracked_source = true;
                }
                match read_raw_cargo_pkg_name(&manifest) {
                    Ok(Some(raw)) => {
                        local_pkgs.insert(raw.replace('-', "_"));
                        local_pkgs.insert(raw);
                    }
                    Ok(None) => {}
                    Err(()) => return None,
                }
            }
        }

        let rd = fs::read_dir(&dir).ok()?;
        for ent_res in rd {
            let ent = ent_res.ok()?;
            let fname = ent.file_name();
            if fname == ".git" {
                continue;
            }
            let p = ent.path();
            let m = fs::symlink_metadata(&p).ok()?;
            if m.file_type().is_symlink() {
                if fs::metadata(&p).is_ok_and(|tm| tm.is_dir()) {
                    return None;
                }
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            }
        }
    }

    if local_pkgs.is_empty() {
        return None;
    }

    let root_lock = cleanroom_dir.join("Cargo.lock");
    let (raw_reg_pkgs, non_reg_lock_pkgs) = if fs::symlink_metadata(&root_lock)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        inspect_cargo_lock_pkgs(&root_lock)
    } else {
        (BTreeSet::new(), BTreeSet::new())
    };
    for p in non_reg_lock_pkgs {
        local_pkgs.insert(p);
    }
    let immutable_registry_pkgs = if !has_source_or_patch_override {
        raw_reg_pkgs
    } else {
        BTreeSet::new()
    };

    let mut cfg_hasher = Sha256Streamer::new();
    for (k, p) in config_inputs {
        let len = fs::metadata(&p).ok()?.len();
        cfg_hasher.update(k.as_bytes());
        cfg_hasher.update(b"\0");
        cfg_hasher.update(&len.to_be_bytes());
        cfg_hasher.update_file(&p).ok()?;
    }

    Some(CleanroomCargoScan {
        local_pkgs,
        immutable_registry_pkgs,
        has_source_or_patch_override,
        has_external_untracked_source,
        active_vendor_roots,
        config_digest: cfg_hasher.finish_hex(),
        vendored_dirs,
    })
}

const VENDOR_STATE_FILENAME: &str = ".lunasense_vendor_state.tsv";
const CACHE_OWNER_FILENAME: &str = ".lunasense_cache_owner";
const CACHE_LOCK_FILENAME: &str = ".lunasense_cache.lock";

struct SharedTargetLockGuard {
    lock_file_path: PathBuf,
}

impl SharedTargetLockGuard {
    fn try_acquire(ctarget: &Path) -> Option<Self> {
        let lock_file_path = ctarget.join(CACHE_LOCK_FILENAME);
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_file_path)
            .ok()?;
        drop(f);
        Some(Self { lock_file_path })
    }
}

impl Drop for SharedTargetLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_file_path);
    }
}

fn read_and_clear_vendor_state(
    ctarget: &Path,
) -> (Option<String>, BTreeMap<String, (String, String)>) {
    let state_path = ctarget.join(VENDOR_STATE_FILENAME);
    let raw = fs::read_to_string(&state_path).ok();
    let _ = fs::remove_file(&state_path);
    let mut cfg_digest = None;
    let mut vendors = BTreeMap::new();
    if let Some(txt) = raw {
        for line in txt.lines() {
            let mut parts = line.split('\t');
            match parts.next() {
                Some("CONFIG") => {
                    if let Some(d) = parts.next() {
                        cfg_digest = Some(d.to_string());
                    }
                }
                Some("VENDOR") => {
                    if let (Some(rel), Some(pkg), Some(dig)) =
                        (parts.next(), parts.next(), parts.next())
                    {
                        vendors.insert(rel.to_string(), (pkg.to_string(), dig.to_string()));
                    }
                }
                _ => {}
            }
        }
    }
    (cfg_digest, vendors)
}

fn serialize_vendor_state(scan: &CleanroomCargoScan) -> String {
    let mut out = format!("CONFIG\t{}\n", scan.config_digest);
    for (rel, (pkg, dig)) in &scan.vendored_dirs {
        out.push_str(&format!("VENDOR\t{rel}\t{pkg}\t{dig}\n"));
    }
    out
}

fn split_legacy_fingerprint_pkg(unit_dir_name: &str) -> Option<&str> {
    let (prefix, hash) = unit_dir_name.rsplit_once('-')?;
    if !prefix.is_empty() && hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(prefix)
    } else {
        None
    }
}

/// Wipe every unit fingerprint and package `build` (`OUT_DIR`) directory in `profile_dir` whose
/// package is NOT in the explicit `keep_verified_pkgs` allowlist. If `force_purge_deps` is true
/// OR any non-local package was invalidated, `<profile_dir>/deps` is also removed.
fn invalidate_profile_dir_artifacts(
    profile_dir: &Path,
    keep_verified_pkgs: &BTreeSet<String>,
    known_local_pkgs: Option<&BTreeSet<String>>,
    force_purge_deps: bool,
) -> Result<(), ()> {
    let mut wiped_non_local = false;

    let legacy_fp = profile_dir.join(".fingerprint");
    if fs::symlink_metadata(&legacy_fp).is_ok() {
        let rd = fs::read_dir(&legacy_fp).map_err(|_| ())?;
        for ent_res in rd {
            let ent = ent_res.map_err(|_| ())?;
            let p = ent.path();
            let parsed_pkg = ent
                .file_name()
                .to_str()
                .and_then(split_legacy_fingerprint_pkg)
                .map(str::to_string);
            let keep = parsed_pkg
                .as_deref()
                .is_some_and(|pkg| keep_verified_pkgs.contains(pkg));
            if !keep {
                let is_known_local = match (known_local_pkgs, parsed_pkg.as_deref()) {
                    (Some(locals), Some(pkg)) => locals.contains(pkg),
                    _ => false,
                };
                if !is_known_local {
                    wiped_non_local = true;
                }
                remove_dir_all_strict(&p).map_err(|_| ())?;
            }
        }
    }

    let build_dir = profile_dir.join("build");
    if fs::symlink_metadata(&build_dir).is_ok() {
        let rd = fs::read_dir(&build_dir).map_err(|_| ())?;
        for ent_res in rd {
            let pkg_ent = ent_res.map_err(|_| ())?;
            let pkg_path = pkg_ent.path();
            let raw_name = pkg_ent.file_name().to_str().map(str::to_string);
            let keep = raw_name.as_deref().is_some_and(|name| {
                keep_verified_pkgs.contains(name)
                    || split_legacy_fingerprint_pkg(name)
                        .is_some_and(|p| keep_verified_pkgs.contains(p))
            });
            if !keep {
                let is_known_local = match (known_local_pkgs, raw_name.as_deref()) {
                    (Some(locals), Some(name)) => {
                        locals.contains(name)
                            || split_legacy_fingerprint_pkg(name)
                                .is_some_and(|p| locals.contains(p))
                    }
                    _ => false,
                };
                if !is_known_local {
                    wiped_non_local = true;
                }
                remove_dir_all_strict(&pkg_path).map_err(|_| ())?;
            }
        }
    }

    if force_purge_deps || wiped_non_local {
        let deps_dir = profile_dir.join("deps");
        if fs::symlink_metadata(&deps_dir).is_ok() {
            remove_dir_all_strict(&deps_dir).map_err(|_| ())?;
        }
    }
    Ok(())
}

/// Prepare a Blitz-owned shared Cargo target directory (`ctarget`) using an explicit allowlist.
fn prepare_shared_cargo_target(ctarget: &Path, cleanroom_dir: &Path) -> Result<Option<String>, ()> {
    let ctarget_meta = fs::symlink_metadata(ctarget).map_err(|_| ())?;
    if ctarget_meta.file_type().is_symlink() || !ctarget_meta.is_dir() {
        return Err(());
    }
    let (prev_cfg, prev_vendors) = read_and_clear_vendor_state(ctarget);
    let scan = scan_cleanroom_cargo_state(cleanroom_dir);

    let (keep_verified_pkgs, known_local_pkgs, force_purge_deps, next_state) = match scan {
        None => (BTreeSet::new(), None, true, None),
        Some(sc) => {
            let serialized = serialize_vendor_state(&sc);
            let mut vendor_or_cfg_changed = sc.has_external_untracked_source
                || prev_cfg.as_deref() != Some(sc.config_digest.as_str())
                || prev_vendors.len() != sc.vendored_dirs.len();
            if !vendor_or_cfg_changed {
                for (rel_dir, (raw_pkg, cur_dig)) in &sc.vendored_dirs {
                    let snake = raw_pkg.replace('-', "_");
                    if sc.local_pkgs.contains(raw_pkg)
                        || sc.local_pkgs.contains(&snake)
                        || !prev_vendors
                            .get(rel_dir)
                            .is_some_and(|(p_pkg, p_dig)| p_pkg == raw_pkg && p_dig == cur_dig)
                    {
                        vendor_or_cfg_changed = true;
                        break;
                    }
                }
            }
            if vendor_or_cfg_changed {
                (BTreeSet::new(), Some(sc.local_pkgs), true, Some(serialized))
            } else {
                let mut keep = BTreeSet::new();
                if !sc.has_source_or_patch_override {
                    for p in &sc.immutable_registry_pkgs {
                        if !sc.local_pkgs.contains(p) {
                            keep.insert(p.clone());
                        }
                    }
                }
                for (rel_dir, (raw_pkg, _)) in &sc.vendored_dirs {
                    let under_active_root = rel_dir
                        .rsplit_once('/')
                        .is_some_and(|(parent, _)| sc.active_vendor_roots.contains(parent));
                    if !under_active_root {
                        continue;
                    }
                    let snake = raw_pkg.replace('-', "_");
                    if !sc.local_pkgs.contains(raw_pkg) && !sc.local_pkgs.contains(&snake) {
                        keep.insert(raw_pkg.clone());
                        keep.insert(snake);
                    }
                }
                (keep, Some(sc.local_pkgs), false, Some(serialized))
            }
        }
    };

    let rd = fs::read_dir(ctarget).map_err(|_| ())?;
    for ent_res in rd {
        let ent = ent_res.map_err(|_| ())?;
        let name = ent.file_name();
        if name == "tmp"
            || name == "doc"
            || name == VENDOR_STATE_FILENAME
            || name == CACHE_OWNER_FILENAME
            || name == CACHE_LOCK_FILENAME
        {
            continue;
        }
        let d1 = ent.path();
        let m1 = fs::symlink_metadata(&d1).map_err(|_| ())?;
        if m1.file_type().is_symlink() {
            return Err(());
        }
        if !m1.is_dir() {
            continue;
        }
        invalidate_profile_dir_artifacts(
            &d1,
            &keep_verified_pkgs,
            known_local_pkgs.as_ref(),
            force_purge_deps,
        )?;
        let sub_rd = fs::read_dir(&d1).map_err(|_| ())?;
        for sub_res in sub_rd {
            let sub_ent = sub_res.map_err(|_| ())?;
            let sname = sub_ent.file_name();
            if sname == ".fingerprint"
                || sname == "build"
                || sname == "deps"
                || sname == "incremental"
                || sname == "examples"
            {
                continue;
            }
            let d2 = sub_ent.path();
            let m2 = fs::symlink_metadata(&d2).map_err(|_| ())?;
            if m2.file_type().is_symlink() {
                return Err(());
            }
            if m2.is_dir() {
                invalidate_profile_dir_artifacts(
                    &d2,
                    &keep_verified_pkgs,
                    known_local_pkgs.as_ref(),
                    force_purge_deps,
                )?;
            }
        }
    }

    Ok(next_state)
}

fn commit_shared_cargo_target_state(ctarget: &Path, state: Option<&str>) {
    if let Some(txt) = state {
        let _ = fs::write(ctarget.join(VENDOR_STATE_FILENAME), txt);
    }
}

/// Returns `true` iff `verify_cmd` is absent/empty or is a pure Cargo `check`/`test` command that
/// honors `CARGO_TARGET_DIR` without referencing `./target` or custom scripts/rustc directly.
fn is_shared_cargo_target_compatible_verify_cmd(verify_cmd: Option<&str>) -> bool {
    let Some(raw) = verify_cmd else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if !crate::verify::is_semantic_short_circuit_safe_cmd(trimmed) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("--target-dir")
        || lower.contains("cargo_target_dir")
        || lower.contains("target/")
        || lower.contains("target\\")
    {
        return false;
    }
    for tok in lower.split_whitespace() {
        if tok == "rustc"
            || tok == "rustc.exe"
            || tok.ends_with("/rustc")
            || tok.ends_with("\\rustc")
        {
            return false;
        }
    }
    true
}

/// Atomically create or verify a Blitz-owned cache directory (`cache_root`), rejecting symlinks
/// and any pre-existing directory not stamped with a matching `.lunasense_cache_owner` byte token.
fn ensure_verified_blitz_cache_dir(cache_root: PathBuf, owner_bytes: &[u8]) -> Option<PathBuf> {
    let owner_file = cache_root.join(CACHE_OWNER_FILENAME);
    match fs::symlink_metadata(&cache_root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = cache_root.parent() {
                fs::create_dir_all(parent).ok()?;
            }
            fs::create_dir(&cache_root).ok()?;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&owner_file)
                .ok()?;
            if f.write_all(owner_bytes).is_err() {
                let _ = remove_dir_all_strict(&cache_root);
                return None;
            }
            Some(cache_root)
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            let om = fs::symlink_metadata(&owner_file).ok()?;
            if om.file_type().is_symlink() || !om.is_file() {
                return None;
            }
            let recorded = fs::read(&owner_file).ok()?;
            if recorded != owner_bytes {
                return None;
            }
            Some(cache_root)
        }
        Err(_) => None,
    }
}

/// Resolve and lock a Blitz-owned shared Cargo target directory ONLY when this process holds the
/// repo's `blitz_active.lock` (`cleanroom.cargo_target_dir` is `Some`), `verify_cmd` is compatible,
/// and the cache-side exclusive lock (`.lunasense_cache.lock`) is acquired.
fn resolve_and_lock_blitz_shared_target_dir(
    cleanroom: &CleanroomGuard,
    verify_cmd: Option<&str>,
) -> Option<(PathBuf, SharedTargetLockGuard)> {
    if !is_shared_cargo_target_compatible_verify_cmd(verify_cmd) {
        return None;
    }
    let default_target = cleanroom.cargo_target_dir.as_ref()?;
    let lunasense_base = default_target.parent()?;
    if fs::symlink_metadata(lunasense_base)
        .ok()?
        .file_type()
        .is_symlink()
    {
        return None;
    }
    let owner_canon = fs::canonicalize(lunasense_base).ok()?;
    let owner_bytes = owner_canon.as_os_str().as_encoded_bytes();

    let candidate = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(val) if !val.is_empty() => {
            let p = PathBuf::from(val);
            let abs_parent = if p.is_absolute() {
                p
            } else {
                std::env::current_dir().ok()?.join(p)
            };
            if let Ok(pm) = fs::symlink_metadata(&abs_parent) {
                if pm.file_type().is_symlink() || !pm.is_dir() {
                    return None;
                }
            }
            let mut hasher = Sha256Streamer::new();
            hasher.update(owner_bytes);
            let hex = hasher.finish_hex();
            abs_parent.join(format!("lunasense_blitz_{}", &hex[..32]))
        }
        _ => default_target.clone(),
    };
    let verified_dir = ensure_verified_blitz_cache_dir(candidate, owner_bytes)?;
    let lock_guard = SharedTargetLockGuard::try_acquire(&verified_dir)?;
    Some((verified_dir, lock_guard))
}

const RMETA_CACHE_STATE_FILENAME: &str = "blitz_rmeta_cache.tsv";
const RMETA_CACHED_LIB_FILENAME: &str = "libblitz_cached.rmeta";

#[derive(Clone, Debug)]
struct SavedFastRmetaState {
    non_main_digest: String,
    lib_rmeta_sha256: String,
    bin_verified_lib_rmeta_sha256: String,
    bin_verified_main_sha256: String,
    bin_verified_context_digest: String,
}

struct FastRmetaCleanroomSnapshot {
    non_main_digest: String,
    bin_context_digest: String,
    main_sha256: Option<String>,
    main_self_contained: bool,
    can_cache_lib: bool,
}

/// Query the live `rustc -vV` fingerprint inside `work_dir` (matching `lib_cmd` / `bin_cmd` CWD
/// and environment so per-directory `rustup` overrides, `rust-toolchain*`, and toolchain upgrades
/// during long-lived MCP sessions immediately reflect in cache digests).
fn query_rustc_vv_fingerprint(work_dir: &Path) -> Option<String> {
    let out = Command::new("rustc")
        .current_dir(work_dir)
        .arg("-vV")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut h = Sha256Streamer::new();
    h.update(&out.stdout);
    if let Some(boot) = std::env::var_os("RUSTC_BOOTSTRAP") {
        h.update(b"\0RUSTC_BOOTSTRAP=");
        h.update(boot.to_string_lossy().as_bytes());
    }
    Some(h.finish_hex())
}

fn skip_rust_ws_and_non_code(src: &str, mut i: usize) -> usize {
    let b = src.as_bytes();
    let n = b.len();
    while i < n {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b[i] >= 0x80 {
            if let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) {
                if ch.is_whitespace() {
                    i += ch.len_utf8();
                    continue;
                }
            }
        }
        // Only skip comments here (never skip string literals when peeking syntax tokens!).
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'/' {
            i += 2;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            if let Some(next) = try_skip_non_code_token(b, i) {
                i = next;
                continue;
            }
        }
        break;
    }
    i
}

fn is_rust_ident_start_char(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphabetic() || (ch > '\x7f' && !ch.is_whitespace())
}

fn is_rust_ident_continue_char(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphanumeric() || (ch > '\x7f' && !ch.is_whitespace())
}

/// Scan a full Rust identifier (ASCII or Unicode, with optional `r#` raw prefix) starting at a
/// valid UTF-8 byte boundary `i`. Returns `(end_byte_idx, ident_without_raw_prefix, is_raw_ident)`.
fn scan_rust_ident_token(src: &str, i: usize) -> Option<(usize, &str, bool)> {
    let rest = src.get(i..)?;
    let (is_raw, ident_offset) = if let Some(after_raw) = rest.strip_prefix("r#") {
        let first = after_raw.chars().next()?;
        if !is_rust_ident_start_char(first) {
            return None;
        }
        (true, i + 2)
    } else {
        let first = rest.chars().next()?;
        if !is_rust_ident_start_char(first) {
            return None;
        }
        (false, i)
    };
    let mut len = 0usize;
    for ch in src[ident_offset..].chars() {
        if is_rust_ident_continue_char(ch) {
            len += ch.len_utf8();
        } else {
            break;
        }
    }
    if len == 0 {
        return None;
    }
    let end = ident_offset + len;
    Some((end, &src[ident_offset..end], is_raw))
}

fn advance_one_utf8_char(src: &str, i: usize) -> usize {
    i + src
        .get(i..)
        .and_then(|s| s.chars().next())
        .map_or(1, char::len_utf8)
}

fn attr_contains_ident_token(attr_src: &str, target_ident: &str) -> bool {
    let b = attr_src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next) = try_skip_non_code_token(b, i) {
            i = next;
            continue;
        }
        if let Some((end, ident, _is_raw)) = scan_rust_ident_token(attr_src, i) {
            if ident == target_ident {
                return true;
            }
            i = end;
            continue;
        }
        i = advance_one_utf8_char(attr_src, i);
    }
    false
}

/// Resolve a plain unescaped relative string literal `"..."` inside `include*!(...)` against
/// `caller_rel_file`'s parent directory within `cleanroom_dir`. Rejects raw/escaped/absolute/drive
/// paths or `..` traversal escaping `cleanroom_dir`.
fn resolve_cleanroom_include_rel_path(caller_rel_file: &str, raw_lit: &str) -> Option<String> {
    if raw_lit.len() < 2 || !raw_lit.starts_with('"') || !raw_lit.ends_with('"') {
        return None;
    }
    let inner = &raw_lit[1..raw_lit.len() - 1];
    if inner.is_empty()
        || inner.contains('\\')
        || inner.contains(':')
        || inner.contains('\0')
        || inner.starts_with('/')
    {
        return None;
    }
    let mut parts: Vec<&str> = match caller_rel_file.rsplit_once('/') {
        Some((dir_part, _)) if !dir_part.is_empty() => dir_part.split('/').collect(),
        _ => Vec::new(),
    };
    for seg in inner.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop()?;
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

/// Verify that `src` has well-formed comments/literals and that every `env!` / `option_env!`
/// invocation only reads `CARGO_PKG_VERSION` or `CARGO_PKG_NAME` (and `env` is not aliased via `as`).
fn uses_only_pkg_meta_env_macros(src: &str) -> bool {
    if crate::verify::try_rust_semantic_fingerprint_hex(src).is_none() {
        return false;
    }
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next) = try_skip_non_code_token(b, i) {
            i = next;
            continue;
        }
        if let Some((end, ident, _is_raw)) = scan_rust_ident_token(src, i) {
            i = end;
            if ident == "option_env" {
                return false;
            }
            if ident == "env" {
                let bang = skip_rust_ws_and_non_code(src, i);
                if b.get(bang..bang + 2) == Some(b"as")
                    && !src
                        .get(bang + 2..)
                        .and_then(|s| s.chars().next())
                        .is_some_and(is_rust_ident_continue_char)
                {
                    return false;
                }
                if bang < n && b[bang] == b'!' && (bang + 1 >= n || b[bang + 1] != b'=') {
                    let open_p = skip_rust_ws_and_non_code(src, bang + 1);
                    if open_p >= n || !matches!(b[open_p], b'(' | b'[' | b'{') {
                        return false;
                    }
                    let close_ch = match b[open_p] {
                        b'(' => b')',
                        b'[' => b']',
                        _ => b'}',
                    };
                    let str_start = skip_rust_ws_and_non_code(src, open_p + 1);
                    let tail_bytes = b.get(str_start..).unwrap_or(&[]);
                    let after_arg = if tail_bytes.starts_with(b"\"CARGO_PKG_VERSION\"") {
                        str_start + b"\"CARGO_PKG_VERSION\"".len()
                    } else if tail_bytes.starts_with(b"\"CARGO_PKG_NAME\"") {
                        str_start + b"\"CARGO_PKG_NAME\"".len()
                    } else {
                        return false;
                    };
                    let mut close_p = skip_rust_ws_and_non_code(src, after_arg);
                    if close_p < n && b[close_p] == b',' {
                        close_p = skip_rust_ws_and_non_code(src, close_p + 1);
                    }
                    if close_p >= n || b[close_p] != close_ch {
                        return false;
                    }
                    i = close_p + 1;
                }
            }
            continue;
        }
        i = advance_one_utf8_char(src, i);
    }
    true
}

/// Lexically inspect non-comment, non-string Rust code tokens of a library source file (`rel_file`)
/// to ensure:
/// - no `#[macro_export]` or `#[path = ...]` attributes are used,
/// - `env!` only reads `CARGO_PKG_VERSION`/`CARGO_PKG_NAME` (no `option_env!` or `env as ...`), and
/// - every `include!` / `include_str!` / `include_bytes!` target is a single relative plain string
///   literal that resolves strictly inside `tracked_files` (excluding `src/main.rs`), and for
///   `include!` specifically resolves to a scanned `src/**/*.rs` module.
fn is_clean_lib_rs_for_rmeta_cache(
    src: &str,
    rel_file: &str,
    tracked_files: &BTreeMap<String, PathBuf>,
) -> bool {
    if !uses_only_pkg_meta_env_macros(src) {
        return false;
    }
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next) = try_skip_non_code_token(b, i) {
            i = next;
            continue;
        }
        if b[i] == b'#' {
            let mut k = skip_rust_ws_and_non_code(src, i + 1);
            if k < n && b[k] == b'!' {
                k = skip_rust_ws_and_non_code(src, k + 1);
            }
            if k < n && b[k] == b'[' {
                let attr_start = k + 1;
                let mut depth = 1usize;
                let mut p = attr_start;
                while p < n && depth > 0 {
                    if let Some(next) = try_skip_non_code_token(b, p) {
                        p = next;
                        continue;
                    }
                    if b[p] == b'[' {
                        depth += 1;
                        p += 1;
                    } else if b[p] == b']' {
                        depth -= 1;
                        p += 1;
                    } else {
                        p = advance_one_utf8_char(src, p);
                    }
                }
                if depth != 0 {
                    return false;
                }
                let attr_inner = &src[attr_start..p - 1];
                if attr_contains_ident_token(attr_inner, "macro_export")
                    || attr_contains_ident_token(attr_inner, "path")
                {
                    return false;
                }
                // Advance to `attr_start` (not `p`) so macros inside attributes such as
                // `#![doc = include_str!(...)]` are also inspected and resolved by the outer loop!
                i = attr_start;
                continue;
            }
        }
        if let Some((end, ident, _is_raw)) = scan_rust_ident_token(src, i) {
            i = end;
            if matches!(ident, "include" | "include_str" | "include_bytes") {
                let bang = skip_rust_ws_and_non_code(src, i);
                if bang < n && b[bang] == b'!' && (bang + 1 >= n || b[bang + 1] != b'=') {
                    let open_p = skip_rust_ws_and_non_code(src, bang + 1);
                    if open_p >= n || !matches!(b[open_p], b'(' | b'[' | b'{') {
                        return false;
                    }
                    let close_ch = match b[open_p] {
                        b'(' => b')',
                        b'[' => b']',
                        _ => b'}',
                    };
                    let lit_start = skip_rust_ws_and_non_code(src, open_p + 1);
                    if lit_start >= n {
                        return false;
                    }
                    let Some(lit_end) = try_skip_non_code_token(b, lit_start) else {
                        return false;
                    };
                    let Some(lit_slice) = src.get(lit_start..lit_end) else {
                        return false;
                    };
                    let Some(resolved) = resolve_cleanroom_include_rel_path(rel_file, lit_slice)
                    else {
                        return false;
                    };
                    if resolved == "src/main.rs" || !tracked_files.contains_key(&resolved) {
                        return false;
                    }
                    if ident == "include"
                        && (!resolved.starts_with("src/") || !resolved.ends_with(".rs"))
                    {
                        return false;
                    }
                    let mut close_p = skip_rust_ws_and_non_code(src, lit_end);
                    if close_p < n && b[close_p] == b',' {
                        close_p = skip_rust_ws_and_non_code(src, close_p + 1);
                    }
                    if close_p >= n || b[close_p] != close_ch {
                        return false;
                    }
                    i = close_p + 1;
                }
            }
            continue;
        }
        i = advance_one_utf8_char(src, i);
    }
    true
}

/// Verify that `src/main.rs` cannot load any external filesystem file beyond `src/main.rs` and
/// `--extern <pkg>=lib.rmeta` (all `mod` items are inline `mod <ident> { ... }`, no `#[path]` /
/// `include*!` / `macro_rules!`, and all macro invocations belong to the pure built-in std set).
fn is_self_contained_bin_root(src: &str) -> bool {
    if !uses_only_pkg_meta_env_macros(src) {
        return false;
    }
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0usize;
    while i < n {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next) = try_skip_non_code_token(b, i) {
            i = next;
            continue;
        }
        if b[i] == b'#' {
            let mut k = skip_rust_ws_and_non_code(src, i + 1);
            if k < n && b[k] == b'!' {
                k = skip_rust_ws_and_non_code(src, k + 1);
            }
            if k < n && b[k] == b'[' {
                let attr_start = k + 1;
                let mut depth = 1usize;
                let mut p = attr_start;
                while p < n && depth > 0 {
                    if let Some(next) = try_skip_non_code_token(b, p) {
                        p = next;
                        continue;
                    }
                    if b[p] == b'[' {
                        depth += 1;
                        p += 1;
                    } else if b[p] == b']' {
                        depth -= 1;
                        p += 1;
                    } else {
                        p = advance_one_utf8_char(src, p);
                    }
                }
                if depth != 0 {
                    return false;
                }
                let attr_inner = &src[attr_start..p - 1];
                if attr_contains_ident_token(attr_inner, "path")
                    || attr_contains_ident_token(attr_inner, "include")
                    || attr_contains_ident_token(attr_inner, "include_str")
                    || attr_contains_ident_token(attr_inner, "include_bytes")
                {
                    return false;
                }
                // Advance to `attr_start` (not `p`) so any macro invocations inside attributes
                // (e.g. `#![doc = include_str!("../README.md")]` or custom attribute macros) are scanned!
                i = attr_start;
                continue;
            }
        }
        if let Some((end, ident, is_raw_ident)) = scan_rust_ident_token(src, i) {
            i = end;
            if matches!(
                ident,
                "macro_rules" | "include" | "include_str" | "include_bytes"
            ) {
                return false;
            }
            if !is_raw_ident && ident == "mod" {
                let k = skip_rust_ws_and_non_code(src, i);
                let Some((mod_end, _mod_name, _mod_raw)) = scan_rust_ident_token(src, k) else {
                    return false;
                };
                let brace_pos = skip_rust_ws_and_non_code(src, mod_end);
                if brace_pos >= n || b[brace_pos] != b'{' {
                    return false;
                }
                i = brace_pos + 1;
                continue;
            }
            let is_strict_kw = !is_raw_ident
                && matches!(
                    ident,
                    "as" | "async"
                        | "await"
                        | "break"
                        | "const"
                        | "continue"
                        | "crate"
                        | "dyn"
                        | "else"
                        | "enum"
                        | "extern"
                        | "false"
                        | "fn"
                        | "for"
                        | "if"
                        | "impl"
                        | "in"
                        | "let"
                        | "loop"
                        | "match"
                        | "mod"
                        | "move"
                        | "mut"
                        | "pub"
                        | "ref"
                        | "return"
                        | "self"
                        | "Self"
                        | "static"
                        | "struct"
                        | "super"
                        | "trait"
                        | "true"
                        | "type"
                        | "unsafe"
                        | "use"
                        | "where"
                        | "while"
                );
            let bang = skip_rust_ws_and_non_code(src, i);
            if !is_strict_kw
                && bang < n
                && b[bang] == b'!'
                && (bang + 1 >= n || b[bang + 1] != b'=')
            {
                let allowed = matches!(
                    ident,
                    "println"
                        | "eprintln"
                        | "print"
                        | "eprint"
                        | "format"
                        | "format_args"
                        | "write"
                        | "writeln"
                        | "vec"
                        | "assert"
                        | "assert_eq"
                        | "assert_ne"
                        | "debug_assert"
                        | "debug_assert_eq"
                        | "debug_assert_ne"
                        | "matches"
                        | "cfg"
                        | "panic"
                        | "unreachable"
                        | "todo"
                        | "unimplemented"
                        | "compile_error"
                        | "concat"
                        | "stringify"
                        | "line"
                        | "column"
                        | "file"
                        | "module_path"
                        | "env"
                );
                if !allowed {
                    return false;
                }
            }
            continue;
        }
        i = advance_one_utf8_char(src, i);
    }
    true
}

fn snapshot_cleanroom_for_fast_rmeta(
    cleanroom_dir: &Path,
    pkg_name: &str,
    pkg_ver: &str,
    pkg_edition: &str,
) -> Option<FastRmetaCleanroomSnapshot> {
    let rustc_fp = query_rustc_vv_fingerprint(cleanroom_dir)?;
    let rel_fb = resolve_cleanroom_fallback_target_rel(cleanroom_dir);
    let fb_deps_prefix = format!("{rel_fb}/debug/deps");

    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(cleanroom_dir.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let rd = fs::read_dir(&dir).ok()?;
        for ent_res in rd {
            let ent = ent_res.ok()?;
            let name = ent.file_name();
            let name_str = name.to_str()?;
            if name_str == ".git" {
                continue;
            }
            let child_rel = if prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{prefix}/{name_str}")
            };
            if child_rel == "target/debug/deps"
                || child_rel.starts_with("target/debug/deps/")
                || child_rel == fb_deps_prefix
                || child_rel.starts_with(&format!("{fb_deps_prefix}/"))
            {
                continue;
            }
            let p = ent.path();
            let meta = fs::symlink_metadata(&p).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            if meta.is_dir() {
                stack.push((p, child_rel));
            } else if meta.is_file() {
                files.insert(child_rel, p);
            }
        }
    }

    let mut bin_ctx_hasher = Sha256Streamer::new();
    bin_ctx_hasher.update(b"lunasense_fast_rmeta_bin_ctx_v2\0");
    bin_ctx_hasher.update(rustc_fp.as_bytes());
    bin_ctx_hasher.update(b"\0");
    bin_ctx_hasher.update(&(pkg_name.len() as u64).to_le_bytes());
    bin_ctx_hasher.update(pkg_name.as_bytes());
    bin_ctx_hasher.update(&(pkg_ver.len() as u64).to_le_bytes());
    bin_ctx_hasher.update(pkg_ver.as_bytes());
    bin_ctx_hasher.update(&(pkg_edition.len() as u64).to_le_bytes());
    bin_ctx_hasher.update(pkg_edition.as_bytes());
    let bin_context_digest = bin_ctx_hasher.finish_hex();

    let mut non_main_hasher = Sha256Streamer::new();
    non_main_hasher.update(b"lunasense_fast_rmeta_v2\0");
    non_main_hasher.update(bin_context_digest.as_bytes());
    non_main_hasher.update(b"\0");

    let mut main_sha256: Option<String> = None;
    let mut main_self_contained = false;
    let mut can_cache_lib = true;

    for (rel, path) in &files {
        let f_sha = sha256_file_hex(path).ok()?;
        if rel == "src/main.rs" {
            let txt = fs::read_to_string(path).ok()?;
            main_self_contained = is_self_contained_bin_root(&txt);
            main_sha256 = Some(f_sha);
            continue;
        }
        non_main_hasher.update(&(rel.len() as u64).to_le_bytes());
        non_main_hasher.update(rel.as_bytes());
        non_main_hasher.update(f_sha.as_bytes());
        non_main_hasher.update(b"\n");
        if can_cache_lib && rel.starts_with("src/") && rel.ends_with(".rs") {
            match fs::read_to_string(path) {
                Ok(rs_txt) => {
                    if !is_clean_lib_rs_for_rmeta_cache(&rs_txt, rel, &files) {
                        can_cache_lib = false;
                    }
                }
                Err(_) => {
                    can_cache_lib = false;
                }
            }
        }
    }

    Some(FastRmetaCleanroomSnapshot {
        non_main_digest: non_main_hasher.finish_hex(),
        bin_context_digest,
        main_sha256,
        main_self_contained,
        can_cache_lib,
    })
}

fn load_saved_fast_rmeta_state(base_dir: &Path) -> Option<SavedFastRmetaState> {
    let p = base_dir.join(RMETA_CACHE_STATE_FILENAME);
    let m = fs::symlink_metadata(&p).ok()?;
    if m.file_type().is_symlink() || !m.is_file() {
        return None;
    }
    let raw = fs::read_to_string(&p).ok()?;
    let line = raw.lines().next()?;
    let mut cols = line.split('\t');
    let non_main_digest = cols.next()?.trim().to_string();
    let lib_rmeta_sha256 = cols.next()?.trim().to_string();
    let bin_verified_lib_rmeta_sha256 = cols.next()?.trim().to_string();
    let bin_verified_main_sha256 = cols.next()?.trim().to_string();
    let bin_verified_context_digest = cols.next()?.trim().to_string();
    if non_main_digest.len() != 64 || lib_rmeta_sha256.len() != 64 {
        return None;
    }
    Some(SavedFastRmetaState {
        non_main_digest,
        lib_rmeta_sha256,
        bin_verified_lib_rmeta_sha256,
        bin_verified_main_sha256,
        bin_verified_context_digest,
    })
}

fn save_fast_rmeta_state(
    base_dir: &Path,
    active_lib_rmeta: &Path,
    reused_cached_lib: bool,
    state: &SavedFastRmetaState,
) {
    let cached_rmeta = base_dir.join(RMETA_CACHED_LIB_FILENAME);
    let state_path = base_dir.join(RMETA_CACHE_STATE_FILENAME);
    if fs::symlink_metadata(&cached_rmeta).is_ok_and(|m| m.file_type().is_symlink())
        || fs::symlink_metadata(&state_path).is_ok_and(|m| m.file_type().is_symlink())
    {
        return;
    }
    if !reused_cached_lib {
        let tmp_rmeta = base_dir.join("libblitz_cached.rmeta.tmp");
        let _ = fs::remove_file(&tmp_rmeta);
        if fs::copy(active_lib_rmeta, &tmp_rmeta).is_err() {
            return;
        }
        if fs::rename(&tmp_rmeta, &cached_rmeta).is_err() {
            let _ = fs::remove_file(&cached_rmeta);
            if fs::rename(&tmp_rmeta, &cached_rmeta).is_err() {
                let _ = fs::remove_file(&tmp_rmeta);
                return;
            }
        }
    }
    let payload = format!(
        "{}\t{}\t{}\t{}\t{}\n",
        state.non_main_digest,
        state.lib_rmeta_sha256,
        state.bin_verified_lib_rmeta_sha256,
        state.bin_verified_main_sha256,
        state.bin_verified_context_digest
    );
    let _ = fs::write(&state_path, payload);
}

/// Run verification on `cleanroom`, returning `(passed, json_diagnostics_lines, mode)`.
fn verify_cleanroom(
    cleanroom: &CleanroomGuard,
    fast_rmeta: bool,
    verify_cmd: Option<&str>,
) -> Result<(bool, Vec<String>, String), String> {
    let cleanroom_dir = cleanroom.path();
    let mut diag_lines = Vec::new();
    let pkg_meta = read_cargo_pkg_meta(cleanroom_dir);
    let can_fast_rmeta =
        fast_rmeta && pkg_meta.is_some() && is_safe_for_direct_rustc(cleanroom_dir);
    let verify_cmd_compatible = is_shared_cargo_target_compatible_verify_cmd(verify_cmd);
    let has_non_empty_verify_cmd = verify_cmd.is_some_and(|c| !c.trim().is_empty());
    let will_invoke_cargo = !can_fast_rmeta || (has_non_empty_verify_cmd && verify_cmd_compatible);
    let active_shared_target: Option<(PathBuf, Option<String>, SharedTargetLockGuard)> =
        if will_invoke_cargo {
            resolve_and_lock_blitz_shared_target_dir(cleanroom, verify_cmd).and_then(
                |(ctarget, lock_guard)| {
                    prepare_shared_cargo_target(&ctarget, cleanroom_dir)
                        .ok()
                        .map(|st| (ctarget, st, lock_guard))
                },
            )
        } else {
            None
        };

    let mode = if let (true, Some((pkg_name, pkg_ver, pkg_edition))) = (can_fast_rmeta, pkg_meta) {
        let incr_ready = cleanroom
            .incr_dir
            .as_deref()
            .and_then(|d| fs::create_dir_all(d).ok().map(|()| d));
        let lib_rmeta = &cleanroom.lib_rmeta;
        let bin_rmeta = &cleanroom.bin_rmeta;
        let _ = fs::remove_file(lib_rmeta);
        let _ = fs::remove_file(bin_rmeta);

        let cache_base = if cleanroom.lock_path.is_some() {
            lib_rmeta.parent()
        } else {
            None
        };
        let rmeta_snap = cache_base.and_then(|_| {
            snapshot_cleanroom_for_fast_rmeta(cleanroom_dir, &pkg_name, &pkg_ver, &pkg_edition)
        });
        let saved_rmeta_state = cache_base.and_then(load_saved_fast_rmeta_state);

        let mut reused_cached_lib = false;
        let mut actual_lib_rmeta_sha: Option<String> = None;
        if let (Some(base_dir), Some(ref snap), Some(ref prev)) =
            (cache_base, &rmeta_snap, &saved_rmeta_state)
        {
            if snap.can_cache_lib && snap.non_main_digest == prev.non_main_digest {
                let cached_p = base_dir.join(RMETA_CACHED_LIB_FILENAME);
                if fs::symlink_metadata(&cached_p)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                    && sha256_file_hex(&cached_p).ok().as_deref()
                        == Some(prev.lib_rmeta_sha256.as_str())
                    && fs::copy(&cached_p, lib_rmeta).is_ok()
                {
                    reused_cached_lib = true;
                    actual_lib_rmeta_sha = Some(prev.lib_rmeta_sha256.clone());
                }
            }
        }

        let mut ok = if reused_cached_lib {
            true
        } else {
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
                    "-C",
                    "debuginfo=0",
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
                .arg(lib_rmeta)
                .arg("src/lib.rs")
                .output()
                .map_err(|e| format!("failed to run `rustc` on lib.rs: {e}"))?;

            let lib_passed = lib_out.status.success();
            for l in String::from_utf8_lossy(&lib_out.stderr).lines() {
                diag_lines.push(l.to_string());
            }
            if lib_passed {
                actual_lib_rmeta_sha = sha256_file_hex(lib_rmeta).ok();
            }
            lib_passed
        };

        let has_main_rs = cleanroom_dir.join("src/main.rs").is_file();
        if ok && has_main_rs {
            let skip_bin = match (
                &rmeta_snap,
                &saved_rmeta_state,
                actual_lib_rmeta_sha.as_deref(),
            ) {
                (Some(snap), Some(prev), Some(cur_lib_sha)) => {
                    snap.can_cache_lib
                        && snap.main_self_contained
                        && prev.bin_verified_context_digest.len() == 64
                        && snap.bin_context_digest == prev.bin_verified_context_digest
                        && cur_lib_sha == prev.bin_verified_lib_rmeta_sha256
                        && snap.main_sha256.as_deref()
                            == Some(prev.bin_verified_main_sha256.as_str())
                }
                _ => false,
            };

            if !skip_bin {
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
                        "-C",
                        "debuginfo=0",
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
                    .arg(bin_rmeta)
                    .arg("src/main.rs")
                    .output()
                    .map_err(|e| format!("failed to run `rustc` on main.rs: {e}"))?;
                ok = bin_out.status.success();
                for l in String::from_utf8_lossy(&bin_out.stderr).lines() {
                    diag_lines.push(l.to_string());
                }
            }
        }

        if ok {
            if let (Some(base_dir), Some(ref snap), Some(ref lib_sha)) =
                (cache_base, &rmeta_snap, &actual_lib_rmeta_sha)
            {
                if snap.can_cache_lib {
                    let (b_lib, b_main, b_ctx) = if has_main_rs {
                        (
                            lib_sha.as_str(),
                            snap.main_sha256.as_deref().unwrap_or("-"),
                            snap.bin_context_digest.as_str(),
                        )
                    } else {
                        ("-", "-", "-")
                    };
                    save_fast_rmeta_state(
                        base_dir,
                        lib_rmeta,
                        reused_cached_lib,
                        &SavedFastRmetaState {
                            non_main_digest: snap.non_main_digest.clone(),
                            lib_rmeta_sha256: lib_sha.clone(),
                            bin_verified_lib_rmeta_sha256: b_lib.to_string(),
                            bin_verified_main_sha256: b_main.to_string(),
                            bin_verified_context_digest: b_ctx.to_string(),
                        },
                    );
                }
            }
        }

        let _ = fs::remove_file(lib_rmeta);
        let _ = fs::remove_file(bin_rmeta);

        if !ok {
            return Ok((false, diag_lines, "fast-rmeta".to_string()));
        }
        "fast-rmeta".to_string()
    } else {
        let mut cargo_cmd = Command::new("cargo");
        cargo_cmd.current_dir(cleanroom_dir).args([
            "check",
            "--workspace",
            "--offline",
            "--message-format=json",
            "--quiet",
        ]);
        let fallback_target = resolve_cleanroom_fallback_target_dir(cleanroom_dir);
        if let Some((ref ctarget, _, _)) = active_shared_target {
            cargo_cmd
                .env("CARGO_TARGET_DIR", ctarget)
                .env("CARGO_INCREMENTAL", "1")
                .env_remove("CARGO_BUILD_TARGET_DIR");
        } else {
            cargo_cmd
                .env("CARGO_TARGET_DIR", &fallback_target)
                .env_remove("CARGO_BUILD_TARGET_DIR");
        }
        let out = cargo_cmd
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
            let mut sh_cmd = if cfg!(windows) {
                let mut c = Command::new("cmd");
                c.current_dir(cleanroom_dir).args(["/C", trimmed]);
                c
            } else {
                let mut c = Command::new("sh");
                c.current_dir(cleanroom_dir).args(["-c", trimmed]);
                c
            };
            let fallback_target = resolve_cleanroom_fallback_target_dir(cleanroom_dir);
            if let Some(orig_ct) = std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
                sh_cmd.env("LUNASENSE_CALLER_CARGO_TARGET_DIR", orig_ct);
            }
            if let Some((ref ctarget, _, _)) = active_shared_target {
                sh_cmd
                    .env("CARGO_TARGET_DIR", ctarget)
                    .env("CARGO_INCREMENTAL", "1")
                    .env_remove("CARGO_BUILD_TARGET_DIR");
            } else {
                sh_cmd
                    .env("CARGO_TARGET_DIR", &fallback_target)
                    .env_remove("CARGO_BUILD_TARGET_DIR");
            }
            let out = sh_cmd
                .output()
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

    if let Some((ref ctarget, ref st, ref _lock_guard)) = active_shared_target {
        commit_shared_cargo_target_state(ctarget, st.as_deref());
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

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha256_file_hex(path: &Path) -> Result<String, std::io::Error> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut total_bytes: u64 = 0;
    let mut tail = [0u8; 64];
    let mut tail_len = 0usize;
    let mut buf = [0u8; 65_536];

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        let mut slice = &buf[..n];
        if tail_len > 0 {
            let need = 64 - tail_len;
            if slice.len() >= need {
                tail[tail_len..64].copy_from_slice(&slice[..need]);
                sha256_compress(&mut state, &tail);
                tail_len = 0;
                slice = &slice[need..];
            } else {
                tail[tail_len..tail_len + slice.len()].copy_from_slice(slice);
                tail_len += slice.len();
                slice = &[];
            }
        }
        let mut chunks = slice.chunks_exact(64);
        for blk in &mut chunks {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(blk);
            sha256_compress(&mut state, &arr);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            tail[..rem.len()].copy_from_slice(rem);
            tail_len = rem.len();
        }
    }

    tail[tail_len] = 0x80;
    tail_len += 1;
    if tail_len > 56 {
        for b in &mut tail[tail_len..64] {
            *b = 0;
        }
        sha256_compress(&mut state, &tail);
        tail_len = 0;
    }
    for b in &mut tail[tail_len..56] {
        *b = 0;
    }
    tail[56..64].copy_from_slice(&(total_bytes.wrapping_mul(8)).to_be_bytes());
    sha256_compress(&mut state, &tail);

    Ok(format!(
        "{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]
    ))
}

fn parse_lfs_pointer_oid_and_size(bytes: &[u8]) -> Option<(&str, u64)> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.starts_with("version https://git-lfs.github.com/spec/v1\n")
        && !text.starts_with("version https://git-lfs.github.com/spec/v1\r\n")
    {
        return None;
    }
    let mut oid_opt = None;
    let mut size_opt = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(hex) = t.strip_prefix("oid sha256:") {
            if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                oid_opt = Some(hex);
            }
        } else if let Some(sz) = t.strip_prefix("size ") {
            size_opt = sz.parse::<u64>().ok();
        }
    }
    Some((oid_opt?, size_opt?))
}

fn query_git_filter_attr(repo_root: &Path, rel_path: &str) -> Option<String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["check-attr", "--stdin", "-z", "filter"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(rel_path.as_bytes());
        let _ = stdin.write_all(&[0]);
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let fields: Vec<&[u8]> = out.stdout.split(|&b| b == 0).collect();
    if fields.len() >= 3 && fields[0] == rel_path.as_bytes() && fields[1] == b"filter" {
        let val = std::str::from_utf8(fields[2]).ok()?.trim();
        if !val.is_empty() && val != "unspecified" && val != "unset" {
            return Some(val.to_string());
        }
    }
    None
}

#[cfg(unix)]
fn is_repo_filemode_tracked(repo_root: &Path) -> bool {
    if let Ok(raw) = git_stdout(repo_root, &["config", "--bool", "--get", "core.filemode"]) {
        return raw.trim().eq_ignore_ascii_case("true");
    }
    true
}

fn is_trusted_local_filter(repo_root: &Path, filter_name: &str) -> bool {
    if filter_name.is_empty()
        || filter_name
            .chars()
            .any(|c| c.is_control() || c == '=' || c.is_whitespace())
    {
        return false;
    }
    // Place `filter_name` in the case-sensitive middle Git config subsection
    // (`lunasense.<filter_name>.allowLocalFilter`) so trusting `SafeFilter` never trusts `safefilter`.
    let key = format!("lunasense.{filter_name}.allowLocalFilter");
    Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["config", "--bool", "--get-all", &key])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next_back()
                .map(|v| v.trim().eq_ignore_ascii_case("true"))
        })
        .unwrap_or(false)
}

fn is_path_clean_with_native_filter(
    repo_root: &Path,
    rel_path: &str,
    trusted_filter: &str,
) -> bool {
    let overrides = offline_status_filter_overrides_except(repo_root, Some(trusted_filter));
    Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .arg("--literal-pathspecs")
        .args(&overrides)
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=no",
            "--",
            rel_path,
        ])
        .output()
        .is_ok_and(|o| o.status.success() && o.stdout.is_empty())
}

fn is_unmodified_hydrated_lfs_worktree_file(repo_root: &Path, rel_path: &str) -> bool {
    let stage_out = match Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .arg("--literal-pathspecs")
        .args(["ls-files", "--stage", "-z", "--", rel_path])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return false,
    };
    let mut matched_mode_oid: Option<(&str, &str)> = None;
    for raw_entry in stage_out
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
    {
        let Ok(entry_str) = std::str::from_utf8(raw_entry) else {
            return false;
        };
        let Some((meta_part, entry_path)) = entry_str.split_once('\t') else {
            return false;
        };
        if entry_path != rel_path {
            return false;
        }
        let mut parts = meta_part.split_whitespace();
        let idx_mode = parts.next().unwrap_or("");
        let idx_oid = parts.next().unwrap_or("");
        let idx_stage = parts.next().unwrap_or("");
        if idx_stage != "0" || !matches!(idx_mode, "100644" | "100755") || idx_oid.is_empty() {
            return false;
        }
        if matched_mode_oid.is_some() {
            return false;
        }
        matched_mode_oid = Some((idx_mode, idx_oid));
    }
    let Some((idx_mode, idx_oid)) = matched_mode_oid else {
        return false;
    };
    let _ = idx_mode;

    let disk_path = repo_root.join(rel_path);
    let Ok(meta) = fs::symlink_metadata(&disk_path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }

    #[cfg(unix)]
    if is_repo_filemode_tracked(repo_root) {
        use std::os::unix::fs::PermissionsExt;
        let disk_exec = (meta.permissions().mode() & 0o100) != 0;
        let idx_exec = idx_mode == "100755";
        if disk_exec != idx_exec {
            return false;
        }
    }

    let idx_out = match Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["cat-file", "blob", idx_oid])
        .output()
    {
        Ok(o) if o.status.success() && o.stdout.len() <= 256 => o,
        _ => return false,
    };
    let Some((expected_oid, expected_size)) = parse_lfs_pointer_oid_and_size(&idx_out.stdout)
    else {
        return false;
    };
    if meta.len() != expected_size {
        return false;
    }
    sha256_file_hex(&disk_path).is_ok_and(|actual| actual == expected_oid)
}

fn offline_status_filter_overrides_except(
    repo_root: &Path,
    keep_enabled: Option<&str>,
) -> Vec<String> {
    let mut filter_names: BTreeSet<String> = BTreeSet::new();
    filter_names.insert("lfs".to_string());
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "config",
            "--name-only",
            "--get-regexp",
            "^filter\\..*\\.(clean|smudge|process|required)$",
        ])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(rest) = line.trim().strip_prefix("filter.") {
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
        if keep_enabled == Some(name.as_str()) {
            continue;
        }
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

fn check_clean_worktree(repo_root: &Path) -> Result<(), String> {
    let overrides = offline_status_filter_overrides_except(repo_root, None);
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(&overrides)
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=no",
        ])
        .output()
        .map_err(|e| format!("failed to run `git status`: {e}"))?;
    if !out.status.success() {
        return Err("failed to check git worktree status".to_string());
    }
    let mut dirty_lines: Vec<String> = Vec::new();
    let mut blocked_custom_filters: Vec<String> = Vec::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.len() < 4 {
            continue;
        }
        let xy = &rec[0..2];
        let path_bytes = &rec[3..];
        if xy == b" M" {
            if let Ok(rel_str) = std::str::from_utf8(path_bytes) {
                match query_git_filter_attr(repo_root, rel_str).as_deref() {
                    Some("lfs") => {
                        if is_unmodified_hydrated_lfs_worktree_file(repo_root, rel_str) {
                            continue;
                        }
                    }
                    Some(custom_filter) => {
                        if is_trusted_local_filter(repo_root, custom_filter) {
                            if is_path_clean_with_native_filter(repo_root, rel_str, custom_filter) {
                                continue;
                            }
                        } else {
                            blocked_custom_filters.push(format!(
                                "`{rel_str}` (filter `{custom_filter}` disabled offline; set `git config \"lunasense.{custom_filter}.allowLocalFilter\" true` if purely local)"
                            ));
                            continue;
                        }
                    }
                    None => {}
                }
            }
        }
        dirty_lines.push(String::from_utf8_lossy(rec).into_owned());
    }
    if !blocked_custom_filters.is_empty() && dirty_lines.is_empty() {
        return Err(format!(
            "strict-clean-worktree guard cannot verify custom Git filter(s) offline without executing external commands:\n{}",
            blocked_custom_filters.join("\n")
        ));
    }
    dirty_lines.extend(blocked_custom_filters);
    if !dirty_lines.is_empty() {
        return Err(format!(
            "strict-clean-worktree guard blocked blitz: tracked files have uncommitted edits:\n{}",
            dirty_lines.join("\n")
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
    let mut current_top: Option<Option<PathBuf>> = None;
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
                    let resolved_top = current_top.get_or_insert_with(|| {
                        git_stdout(repo_root, &["rev-parse", "--show-toplevel"])
                            .ok()
                            .and_then(|p| fs::canonicalize(p).ok())
                            .or_else(|| fs::canonicalize(repo_root).ok())
                    });
                    let wt_canon = fs::canonicalize(wt).unwrap_or_else(|_| wt.clone());
                    let is_self = resolved_top.as_ref().is_some_and(|c| *c == wt_canon);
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

struct CommitTreeSnapshot {
    paths: BTreeSet<Vec<u8>>,
    /// Maps raw tracked path bytes -> `(blob_oid, file_mode)` for regular/symlink blobs.
    blobs: BTreeMap<Vec<u8>, (String, String)>,
    /// `(submodule_rel_path, submodule_commit_oid)` for `160000 commit` gitlinks.
    submodules: Vec<(String, String)>,
}

/// Inspect `commit_oid`'s full tree in a single `git ls-tree -r -z` invocation, extracting raw byte
/// paths (without dropping non-UTF-8 entries), blob OIDs + modes for batched reading, and any
/// `160000 commit` submodule entries.
fn inspect_commit_tree(repo_root: &Path, commit_oid: &str) -> Result<CommitTreeSnapshot, String> {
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
    let mut submodules = Vec::new();
    for entry in out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta_bytes = &entry[..tab_pos];
        let raw_path = &entry[tab_pos + 1..];
        if raw_path.is_empty() {
            continue;
        }
        paths.insert(raw_path.to_vec());
        let Ok(meta_str) = std::str::from_utf8(meta_bytes) else {
            continue;
        };
        let mut parts = meta_str.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let kind = parts.next().unwrap_or("");
        let oid = parts.next().unwrap_or("");
        if kind == "blob" && !oid.is_empty() {
            blobs.insert(raw_path.to_vec(), (oid.to_string(), mode.to_string()));
        } else if mode == "160000" && kind == "commit" && !oid.is_empty() {
            let sub_path = std::str::from_utf8(raw_path).map_err(|_| {
                "cleanroom blocked: non-UTF-8 submodule path in commit tree".to_string()
            })?;
            submodules.push((sub_path.to_string(), oid.to_string()));
        }
    }
    Ok(CommitTreeSnapshot {
        paths,
        blobs,
        submodules,
    })
}

/// Materialize the **complete** Git tree of `parent_oid` (including `Cargo.toml`, `src/`,
/// `tests/`, `examples/`, `benches/`, workspace members) into an isolated Cleanroom directory.
fn prepare_isolated_cleanroom(
    repo_root: &Path,
    abs_git_dir: &Path,
    parent_oid: &str,
    submodules: &[(String, String)],
    has_custom_verify_cmd: bool,
) -> Result<CleanroomGuard, String> {
    let nonce = next_unique_nonce();
    let base_dir = abs_git_dir.join("lunasense");
    fs::create_dir_all(&base_dir)
        .map_err(|e| format!("failed to create `{}`: {e}", base_dir.display()))?;
    let lock_candidate = base_dir.join("blitz_active.lock");
    let mut active_guard = None;
    if let Ok(lock_file) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_candidate)
    {
        drop(lock_file);
        let dir = base_dir.join("blitz_active_cr");
        if remove_dir_all_strict(&dir).is_ok() && fs::create_dir(&dir).is_ok() {
            active_guard = Some(CleanroomGuard {
                dir,
                incr_dir: Some(base_dir.join("blitz_rustc_incr")),
                cargo_target_dir: Some(base_dir.join("blitz_cargo_target")),
                lib_rmeta: base_dir.join("libblitz_active.rmeta"),
                bin_rmeta: base_dir.join("blitz_active_bin.rmeta"),
                lock_path: Some(lock_candidate),
            });
        } else {
            let _ = fs::remove_file(&lock_candidate);
        }
    }
    let guard = match active_guard {
        Some(g) => g,
        None => {
            let dir = base_dir.join(format!("blitz_run_{nonce}"));
            fs::create_dir(&dir)
                .map_err(|e| format!("failed to create cleanroom `{}`: {e}", dir.display()))?;
            CleanroomGuard {
                dir,
                incr_dir: None,
                cargo_target_dir: None,
                lib_rmeta: base_dir.join(format!("libblitz_{nonce}.rmeta")),
                bin_rmeta: base_dir.join(format!("blitz_bin_{nonce}.rmeta")),
                lock_path: None,
            }
        }
    };

    let tmp_idx = abs_git_dir.join(format!("lunasense_blitz_cr_idx_{nonce}"));
    let read_res = Command::new("git")
        .arg("-C")
        .arg(repo_root)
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

    let mut prefix = guard.path().to_string_lossy().replace('\\', "/");
    if !prefix.ends_with('/') {
        prefix.push('/');
    }
    let co_res = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .env("GIT_INDEX_FILE", &tmp_idx)
        .args(["checkout-index", "-a", "-f", &format!("--prefix={prefix}")])
        .output()
        .map_err(|e| format!("failed to run `git checkout-index` for cleanroom: {e}"))?;
    let _ = fs::remove_file(&tmp_idx);
    if !co_res.status.success() {
        return Err(format!(
            "cleanroom checkout-index failed: {}",
            String::from_utf8_lossy(&co_res.stderr).trim()
        ));
    }

    // Populate any gitlink (`160000 commit`) submodules discovered in `inspect_commit_tree` from
    // local submodule Git objects without ever performing network fetches.
    for (sub_path, sub_oid) in submodules {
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
        let sub_idx = abs_git_dir.join(format!("lunasense_blitz_sub_idx_{}", next_unique_nonce()));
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
        let mut sub_prefix = sub_dest.to_string_lossy().replace('\\', "/");
        if !sub_prefix.ends_with('/') {
            sub_prefix.push('/');
        }
        let sub_co = Command::new("git")
            .arg("-C")
            .arg(&sub_git_source)
            .env("GIT_INDEX_FILE", &sub_idx)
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

    // Only walk & hardlink host `target/debug/deps` when a custom `--verify` command or an
    // unlocked fallback cleanroom might read `./target/debug/deps` directly.
    if has_custom_verify_cmd || guard.cargo_target_dir.is_none() {
        let legacy_host_deps = repo_root.join("target/debug/deps");
        let legacy_clean_deps = guard.path().join("target/debug/deps");
        if legacy_host_deps.is_dir() && !legacy_clean_deps.is_dir() {
            let _ = copy_dir_recursive_isolated(&legacy_host_deps, &legacy_clean_deps);
        }
        let rel_fb = resolve_cleanroom_fallback_target_rel(guard.path());
        if rel_fb != "target" {
            let mut cfg_host_deps = repo_root.to_path_buf();
            let mut cfg_clean_deps = guard.path().to_path_buf();
            for seg in rel_fb.split('/') {
                cfg_host_deps.push(seg);
                cfg_clean_deps.push(seg);
            }
            cfg_host_deps.extend(["debug", "deps"]);
            cfg_clean_deps.extend(["debug", "deps"]);
            if cfg_host_deps.is_dir() && fs::symlink_metadata(&cfg_clean_deps).is_err() {
                let _ = copy_dir_recursive_isolated(&cfg_host_deps, &cfg_clean_deps);
            }
        }
    }

    Ok(guard)
}

fn hash_git_blob_stdin(repo_root: &Path, rel: &str, content: &[u8]) -> Result<String, String> {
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
            .write_all(content)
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
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn check_git_user_identity_configured(repo_root: &Path) -> (bool, bool) {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["config", "-z", "--get-regexp", "^user\\.(name|email)$"])
        .output()
    else {
        return (false, false);
    };
    let mut has_name = false;
    let mut has_email = false;
    for rec in out.stdout.split(|&b| b == 0) {
        if let Some(nl) = rec.iter().position(|&b| b == b'\n') {
            let key = &rec[..nl];
            let val = &rec[nl + 1..];
            if key.eq_ignore_ascii_case(b"user.name") {
                has_name = !val.iter().all(u8::is_ascii_whitespace);
            } else if key.eq_ignore_ascii_case(b"user.email") {
                has_email = !val.iter().all(u8::is_ascii_whitespace);
            }
        }
    }
    (has_name, has_email)
}

#[allow(clippy::too_many_arguments)]
fn promote_files_to_git(
    repo_root: &Path,
    abs_git_dir: &Path,
    parent_oid: &str,
    target_ref: &str,
    modified_files: &BTreeMap<String, String>,
    existing_blobs: &BTreeMap<Vec<u8>, (String, String)>,
    commit_msg: &str,
    sync_worktree: bool,
) -> Result<String, String> {
    let entries: Vec<(&str, &str)> = modified_files
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let hashed_oids: Vec<String> = if entries.len() <= 1 {
        let mut v = Vec::with_capacity(entries.len());
        for &(rel, content) in &entries {
            v.push(hash_git_blob_stdin(repo_root, rel, content.as_bytes())?);
        }
        v
    } else {
        let workers = entries.len().min(4);
        let chunk_sz = entries.len().div_ceil(workers);
        let mut results: Vec<Result<String, String>> = Vec::with_capacity(entries.len());
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for chunk in entries.chunks(chunk_sz) {
                handles.push(s.spawn(move || {
                    let mut out = Vec::with_capacity(chunk.len());
                    for &(rel, content) in chunk {
                        out.push(hash_git_blob_stdin(repo_root, rel, content.as_bytes()));
                    }
                    out
                }));
            }
            for h in handles {
                results.extend(h.join().unwrap_or_else(|_| {
                    vec![Err("git hash-object worker thread panicked".to_string())]
                }));
            }
        });
        results.into_iter().collect::<Result<Vec<_>, _>>()?
    };

    // Build NUL-delimited `--index-info` stream (immune to newline/tab/quote injection),
    // preserving `100755` executable mode if an existing tracked file was `100755`.
    let mut idx_bytes: Vec<u8> = Vec::with_capacity(entries.len() * 80);
    for (&(rel, _), oid) in entries.iter().zip(hashed_oids.iter()) {
        let mode = match existing_blobs.get(rel.as_bytes()).map(|(_, m)| m.as_str()) {
            Some("100755") => "100755",
            _ => "100644",
        };
        idx_bytes.extend_from_slice(format!("{mode} blob {oid}\t{rel}").as_bytes());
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
    let (has_name, has_email) = check_git_user_identity_configured(repo_root);
    if !has_name {
        commit_cmd
            .env("GIT_AUTHOR_NAME", "Lunasense Blitz")
            .env("GIT_COMMITTER_NAME", "Lunasense Blitz");
    }
    if !has_email {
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
        let _ = git_stdout(repo_root, &["reset", "--hard", &commit_oid])?;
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
    let tree_snap = inspect_commit_tree(repo_root, &parent_oid)?;
    let tree_paths = tree_snap.paths;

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

    // Load all referenced existing files from `parent_oid`'s Git tree in ONE `git cat-file --batch`
    // pipe (never from a different checked-out worktree, and rejecting `120000` symlinks!).
    let mut requested_blobs: BTreeMap<String, String> = BTreeMap::new();
    for ap in &parsed_patches {
        match &ap.op {
            BlitzPatchOp::Replace { file_path, .. }
            | BlitzPatchOp::InsertAfter { file_path, .. }
            | BlitzPatchOp::FileHeader { file_path, .. } => {
                if !requested_blobs.contains_key(file_path) {
                    if let Some((oid, mode)) = tree_snap.blobs.get(file_path.as_bytes()) {
                        if mode == "120000" {
                            return Err(format!(
                                "target file `{file_path}` in `{parent_oid}` is a symlink and cannot be patched in place"
                            ));
                        }
                        requested_blobs.insert(file_path.clone(), oid.clone());
                    }
                }
            }
            BlitzPatchOp::NewFile { .. } => {}
        }
    }
    let mut base_files: BTreeMap<String, String> = BTreeMap::new();
    if !requested_blobs.is_empty() {
        let oids_vec: Vec<String> = requested_blobs.values().cloned().collect();
        let fetched = crate::verify::read_git_blobs_batch(repo_root, &oids_vec)?;
        for (fpath, oid) in requested_blobs {
            let raw = fetched.get(&oid).ok_or_else(|| {
                format!("target file `{fpath}` not found in commit `{parent_oid}`")
            })?;
            let txt = std::str::from_utf8(raw)
                .map_err(|_| format!("target file `{fpath}` in `{parent_oid}` is not valid UTF-8"))?
                .to_string();
            base_files.insert(fpath, txt);
        }
    }

    let needs_local_target_seed = std::env::var_os("CARGO_TARGET_DIR").is_some()
        || !is_shared_cargo_target_compatible_verify_cmd(cfg.verify_cmd.as_deref());
    let cleanroom = prepare_isolated_cleanroom(
        repo_root,
        &abs_git_dir,
        &parent_oid,
        &tree_snap.submodules,
        needs_local_target_seed,
    )?;
    let case_insensitive_fs = is_case_insensitive_dir(cleanroom.path());
    let mut dir_index = CleanroomDirIndex::from_tree_paths(&tree_paths);
    let all_refs: Vec<&AgentPatch> = parsed_patches.iter().collect();
    let (pass1_files, pass1_attrs) =
        synthesize_patches(&base_files, &tree_paths, &all_refs, case_insensitive_fs)?;

    for (rel, content) in &pass1_files {
        let dest = cleanroom.path().join(rel);
        if base_files.contains_key(rel) {
            write_cleanroom_file_unlinked(cleanroom.path(), &dest, content)?;
        } else {
            write_cleanroom_new_file_exclusive(
                cleanroom.path(),
                rel,
                content,
                &mut dir_index,
                case_insensitive_fs,
            )?;
        }
    }

    let (pass1_ok, pass1_diags, ver_mode) =
        verify_cleanroom(&cleanroom, cfg.fast_rmeta, cfg.verify_cmd.as_deref())?;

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

        let rel_pass1_target = resolve_cleanroom_fallback_target_rel(cleanroom.path());
        let rollback_bump_time = SystemTime::now()
            .checked_add(std::time::Duration::from_secs(2))
            .unwrap_or_else(SystemTime::now);
        for rel in pass1_files.keys() {
            let dest = cleanroom.path().join(rel);
            if let Some(orig) = base_files.get(rel) {
                write_cleanroom_file_unlinked(cleanroom.path(), &dest, orig)?;
                if let Ok(f) = fs::OpenOptions::new().write(true).open(&dest) {
                    let _ = f.set_modified(rollback_bump_time);
                }
            } else {
                let _ = fs::remove_file(&dest);
                dir_index.prune_empty_parents(cleanroom.path(), rel);
            }
        }

        // Phase 1: Remove all untracked Pass-1 target artifacts BEFORE writing Pass-2 files or
        // re-seeding `debug/deps`, protecting tracked paths by physical inode/handle identity,
        // case-insensitive path checks, and fail-closed Unicode normalization safety.
        let rel_base_target = resolve_cleanroom_fallback_target_rel(cleanroom.path());
        let mut cleanup_targets = Vec::with_capacity(3);
        for cand in [rel_pass1_target, rel_base_target, "target".to_string()] {
            let is_dup = cleanup_targets.iter().any(|existing: &String| {
                if case_insensitive_fs {
                    existing.eq_ignore_ascii_case(&cand)
                } else {
                    existing == &cand
                }
            });
            if !is_dup {
                cleanup_targets.push(cand);
            }
        }
        let tracked_prot = TrackedPhysicalProtection::for_cleanup_targets(
            cleanroom.path(),
            &tree_paths,
            &cleanup_targets,
        );
        for rel_tgt in &cleanup_targets {
            clean_untracked_target_subtree(
                cleanroom.path(),
                rel_tgt,
                &tree_paths,
                &tracked_prot,
                case_insensitive_fs,
            );
        }
        dir_index.reset_verification_cache();

        let (pass2_files, _) =
            synthesize_patches(&base_files, &tree_paths, &healthy_refs, case_insensitive_fs)?;
        for (rel, content) in &pass2_files {
            let dest = cleanroom.path().join(rel);
            if base_files.contains_key(rel) {
                write_cleanroom_file_unlinked(cleanroom.path(), &dest, content)?;
                if let Ok(f) = fs::OpenOptions::new().write(true).open(&dest) {
                    let _ = f.set_modified(rollback_bump_time);
                }
            } else {
                write_cleanroom_new_file_exclusive(
                    cleanroom.path(),
                    rel,
                    content,
                    &mut dir_index,
                    case_insensitive_fs,
                )?;
            }
        }

        // Phase 2: Re-seed isolated host `debug/deps` copies AFTER all removals and Pass-2 file
        // writes have completed.
        if needs_local_target_seed || cleanroom.cargo_target_dir.is_none() {
            let mut effective_pass2_paths = tree_paths.clone();
            for rel in pass2_files.keys() {
                effective_pass2_paths.insert(rel.as_bytes().to_vec());
            }
            let rel_pass2_target = resolve_cleanroom_fallback_target_rel(cleanroom.path());
            for rel_seed_tgt in ["target", rel_pass2_target.as_str()] {
                let rel_deps = format!("{rel_seed_tgt}/debug/deps");
                if collides_with_existing_tree(
                    &rel_deps,
                    &effective_pass2_paths,
                    case_insensitive_fs,
                ) {
                    continue;
                }
                let mut host_deps = repo_root.to_path_buf();
                let mut clean_deps = cleanroom.path().to_path_buf();
                for seg in rel_seed_tgt.split('/').filter(|s| !s.is_empty()) {
                    host_deps.push(seg);
                    clean_deps.push(seg);
                }
                host_deps.extend(["debug", "deps"]);
                clean_deps.extend(["debug", "deps"]);
                if host_deps.is_dir() && fs::symlink_metadata(&clean_deps).is_err() {
                    let _ = copy_dir_recursive_isolated(&host_deps, &clean_deps);
                }
            }
        }

        let (pass2_ok, pass2_diags, _) =
            verify_cleanroom(&cleanroom, cfg.fast_rmeta, cfg.verify_cmd.as_deref())?;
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
        &tree_snap.blobs,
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

/// Serialize a [`SymbolListReport`] (`lunasense pack --list`) to JSON.
pub fn symbol_list_report_to_json(rep: &SymbolListReport) -> JsonVal {
    let syms = rep
        .symbols
        .iter()
        .map(|s| {
            JsonVal::Obj(vec![
                ("file_path".to_string(), JsonVal::Str(s.file_path.clone())),
                (
                    "qualified_symbol".to_string(),
                    JsonVal::Str(s.qualified_symbol.clone()),
                ),
                ("start_line".to_string(), JsonVal::Num(s.start_line as f64)),
                ("end_line".to_string(), JsonVal::Num(s.end_line as f64)),
                ("signature".to_string(), JsonVal::Str(s.signature.clone())),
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
            "total_symbols".to_string(),
            JsonVal::Num(rep.total_symbols as f64),
        ),
        (
            "matched_symbols".to_string(),
            JsonVal::Num(rep.matched_symbols as f64),
        ),
        ("elapsed_ms".to_string(), JsonVal::Num(rep.elapsed_ms)),
        ("symbols".to_string(), JsonVal::Arr(syms)),
    ])
}

/// Format a compact JSON string from [`SymbolListReport`] for CLI stdout.
pub fn format_symbol_list_report_json_string(rep: &SymbolListReport) -> String {
    symbol_list_report_to_json(rep).to_json_string()
}

/// Serialize a [`PackReport`] to JSON, optionally omitting redundant `zero_tool_prompt`
/// (`compact == true`, saving ~55-65% LLM context tokens) and `contract_context`
/// (`include_contracts == false`).
pub fn pack_report_to_json_with_options(
    rep: &PackReport,
    compact: bool,
    include_contracts: bool,
) -> JsonVal {
    let pkts = rep
        .packets
        .iter()
        .map(|p| {
            let mut fields = vec![
                ("agent_id".to_string(), JsonVal::Str(p.agent_id.clone())),
                ("file_path".to_string(), JsonVal::Str(p.file_path.clone())),
                (
                    "qualified_symbol".to_string(),
                    JsonVal::Str(p.qualified_symbol.clone()),
                ),
                (
                    "instruction".to_string(),
                    JsonVal::Str(p.instruction.clone()),
                ),
                ("start_line".to_string(), JsonVal::Num(p.start_line as f64)),
                ("end_line".to_string(), JsonVal::Num(p.end_line as f64)),
                (
                    "current_source".to_string(),
                    JsonVal::Str(p.current_source.clone()),
                ),
            ];
            if include_contracts {
                fields.push((
                    "contract_context".to_string(),
                    JsonVal::Arr(
                        p.contract_context
                            .iter()
                            .map(|s| JsonVal::Str(s.clone()))
                            .collect(),
                    ),
                ));
            }
            if !compact {
                fields.push((
                    "zero_tool_prompt".to_string(),
                    JsonVal::Str(p.zero_tool_prompt.clone()),
                ));
            }
            JsonVal::Obj(fields)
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

/// Serialize a [`PackReport`] to full JSON (preserving `zero_tool_prompt` and `contract_context`).
pub fn pack_report_to_json(rep: &PackReport) -> JsonVal {
    pack_report_to_json_with_options(rep, false, true)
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

/// Format a JSON string from [`PackReport`] for CLI stdout.
pub fn format_pack_report_json_string(rep: &PackReport) -> String {
    pack_report_to_json(rep).to_json_string()
}

/// Format a deduplicated `--compact` JSON string from [`PackReport`] (omitting `zero_tool_prompt`).
pub fn format_pack_report_json_string_with_options(
    rep: &PackReport,
    compact: bool,
    include_contracts: bool,
) -> String {
    pack_report_to_json_with_options(rep, compact, include_contracts).to_json_string()
}

/// Format a compact JSON string from [`BlitzReport`] for CLI stdout.
pub fn format_blitz_report_json_string(rep: &BlitzReport) -> String {
    blitz_report_to_json(rep).to_json_string()
}

/// Helper for escaping diagnostics when needed externally.
pub fn format_blitz_error_json(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(msg))
}

#[cfg(test)]
mod pass2_target_cleanup_tests {
    use super::*;

    #[test]
    fn clean_untracked_target_subtree_preserves_case_insensitive_and_mixed_nfc_nfd_tracked_files() {
        let tmp =
            std::env::temp_dir().join(format!("lunasense_ut_clean_target_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("target/debug/deps")).unwrap();
        fs::create_dir_all(tmp.join("target/ci/debug")).unwrap();
        // On-disk decomposed NFD filenames (`cafe\u{0301}.txt` and `nai\u{0308}ve/donne\u{0301}es.txt`)
        // while `tree_paths` stores composed NFC bytes (`caf\u{00e9}.txt` and `na\u{00ef}ve/donn\u{00e9}es.txt`).
        let nfd_file = "target/cafe\u{0301}.txt";
        let nfd_subdir = "target/nai\u{0308}ve";
        let nfd_subfile = "target/nai\u{0308}ve/donne\u{0301}es.txt";
        fs::create_dir_all(tmp.join(nfd_subdir)).unwrap();
        fs::write(tmp.join("target/fixture.txt"), b"tracked_fixture").unwrap();
        fs::write(tmp.join(nfd_file), b"tracked_cafe_nfd").unwrap();
        fs::write(tmp.join(nfd_subfile), b"tracked_donnees_nfd").unwrap();
        fs::write(tmp.join("target/CACHEDIR.TAG"), b"untracked_tag").unwrap();
        fs::write(tmp.join("target/debug/deps/stale.rmeta"), b"stale").unwrap();
        fs::write(tmp.join("target/ci/debug/stale_ci.rmeta"), b"stale_ci").unwrap();

        let mut tree_paths = BTreeSet::new();
        tree_paths.insert(b"Target/fixture.txt".to_vec());
        tree_paths.insert("target/caf\u{00e9}.txt".as_bytes().to_vec());
        tree_paths.insert("target/na\u{00ef}ve/donn\u{00e9}es.txt".as_bytes().to_vec());

        let cleanup_targets = vec!["target/ci".to_string(), "target".to_string()];
        let prot =
            TrackedPhysicalProtection::for_cleanup_targets(&tmp, &tree_paths, &cleanup_targets);

        clean_untracked_target_subtree(&tmp, "target/ci", &tree_paths, &prot, true);
        clean_untracked_target_subtree(&tmp, "target", &tree_paths, &prot, true);

        assert_eq!(
            fs::read(tmp.join("target/fixture.txt")).unwrap(),
            b"tracked_fixture"
        );
        assert_eq!(
            fs::read(tmp.join(nfd_file)).unwrap(),
            b"tracked_cafe_nfd",
            "mixed NFC-in-Git vs NFD-on-disk tracked file must never be deleted"
        );
        assert_eq!(
            fs::read(tmp.join(nfd_subfile)).unwrap(),
            b"tracked_donnees_nfd",
            "mixed NFC-in-Git vs NFD-on-disk tracked subdirectory file must never be deleted"
        );
        assert!(!tmp.join("target/CACHEDIR.TAG").exists());
        assert!(!tmp.join("target/debug").exists());
        assert!(!tmp.join("target/ci").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_cleanroom_fallback_target_rel_blocks_backslash_traversal_and_normalizes_separators()
    {
        let tmp = std::env::temp_dir().join(format!(
            "lunasense_ut_target_rel_sec_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let cr = tmp.join("cleanroom");
        let outside_victim = tmp.join("victim");
        fs::create_dir_all(cr.join(".cargo")).unwrap();
        fs::create_dir_all(&outside_victim).unwrap();
        fs::write(outside_victim.join("keep.txt"), b"must_survive").unwrap();

        for bad in [
            "..\\victim",
            "..\\..\\victim",
            "../victim",
            "target\\..\\..\\victim",
            "\\server\\share",
            "C:\\outside",
            "/tmp/outside",
            ".git/hooks",
            ".GIT\\hooks",
        ] {
            fs::write(
                cr.join(".cargo/config.toml"),
                format!("[build]\ntarget-dir = '{bad}'\n"),
            )
            .unwrap();
            assert_eq!(
                resolve_cleanroom_fallback_target_rel(&cr),
                "target",
                "unsafe target-dir `{bad}` must fall back to `target`"
            );
            assert!(
                resolve_cleanroom_fallback_target_dir(&cr).starts_with(&cr),
                "resolved fallback dir for `{bad}` escaped cleanroom"
            );
        }

        fs::write(
            cr.join(".cargo/config.toml"),
            "[build]\ntarget-dir = 'target\\ci'\n",
        )
        .unwrap();
        assert_eq!(resolve_cleanroom_fallback_target_rel(&cr), "target/ci");
        assert!(outside_victim.join("keep.txt").is_file());

        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rmeta_cache_lexical_scanner_handles_unicode_eof_external_includes_and_own_sources() {
        let mut tracked: BTreeMap<String, PathBuf> = BTreeMap::new();
        for entry in std::fs::read_dir("src").unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                let rel = format!("src/{}", path.file_name().unwrap().to_str().unwrap());
                tracked.insert(rel, path);
            }
        }
        assert!(is_clean_lib_rs_for_rmeta_cache(
            include_str!("blitz.rs"),
            "src/blitz.rs",
            &tracked
        ));
        assert!(is_clean_lib_rs_for_rmeta_cache(
            include_str!("lib.rs"),
            "src/lib.rs",
            &tracked
        ));
        let main_src = std::fs::read_to_string("src/main.rs").unwrap();
        assert!(is_self_contained_bin_root(&main_src));
        for (rel, path) in &tracked {
            if rel != "src/main.rs" {
                let s = std::fs::read_to_string(path).unwrap();
                assert!(
                    is_clean_lib_rs_for_rmeta_cache(&s, rel, &tracked),
                    "failed on {rel}"
                );
            }
        }

        // Thread #4: Non-ASCII / Japanese identifiers (`env設定`, `env` followed by multibyte char) MUST NOT panic!
        assert!(is_clean_lib_rs_for_rmeta_cache(
            "pub fn f() -> i32 { let env設定 = 41; let r#env設定2 = 1; env設定 + r#env設定2 }",
            "src/lib.rs",
            &tracked
        ));
        assert!(is_clean_lib_rs_for_rmeta_cache(
            "pub fn f() -> i32 { let env = 1; let 設定 = 2; env/*日本語*/+設定 }",
            "src/lib.rs",
            &tracked
        ));
        assert!(is_self_contained_bin_root(
            "fn main() { let env設定 = 1; let if設定 = true; if !if設定 { println!(\"{}\", env設定); } }"
        ));

        // Thread #5: Truncated `include!(` / `include_str!(` / `env!(` at EOF MUST return false without panicking!
        assert!(!is_clean_lib_rs_for_rmeta_cache(
            "include!(",
            "src/generated.rs",
            &tracked
        ));
        assert!(!is_clean_lib_rs_for_rmeta_cache(
            "pub fn x() {} include_str!(   ",
            "src/generated.rs",
            &tracked
        ));
        assert!(!uses_only_pkg_meta_env_macros("pub fn x() { let _ = env!("));

        // Thread #2: External/absolute/untracked `include*!` and any `#[path = ...]` MUST return false!
        assert!(!is_clean_lib_rs_for_rmeta_cache(
            "include!(\"/tmp/external_gen/api.rs\");",
            "src/lib.rs",
            &tracked
        ));
        assert!(!is_clean_lib_rs_for_rmeta_cache(
            "include!(\"C:\\\\gen\\\\api.rs\");",
            "src/lib.rs",
            &tracked
        ));
        assert!(!is_clean_lib_rs_for_rmeta_cache(
            "include!(\"nonexistent_untracked.rs\");",
            "src/lib.rs",
            &tracked
        ));
        assert!(!is_clean_lib_rs_for_rmeta_cache(
            "#[path = \"/tmp/ext.rs\"] mod ext;",
            "src/lib.rs",
            &tracked
        ));
        assert!(!is_clean_lib_rs_for_rmeta_cache(
            "#[cfg_attr(unix, path = \"other.rs\")] mod ext;",
            "src/lib.rs",
            &tracked
        ));

        // `#![doc = include_str!(...)]` & `#[doc = include_bytes!(...)]` inside attributes:
        assert!(!is_self_contained_bin_root(
            "#![doc = include_str!(\"../README.md\")]\nfn main() {}"
        ));
        assert!(!is_self_contained_bin_root(
            "#[doc = include_bytes!(\"../data.bin\")]\nfn main() {}"
        ));
        assert!(!is_clean_lib_rs_for_rmeta_cache(
            "#![doc = include_str!(\"/tmp/outside_doc.md\")]\npub fn f() {}",
            "src/lib.rs",
            &tracked
        ));

        // Unclosed patch containing `@agent example` + `@replace` inside block comment / raw string / closed multiline string:
        let comment_example_stream = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n/*\n@agent example\n@replace src/lib.rs::side {\npub fn side() {}\n}\n*/\nlet r = r#\"\n@agent raw_example\n@replace src/lib.rs::side {\npub fn side() {}\n}\n\"#;\nlet s = \"\n@agent str_example\n@replace src/lib.rs::side {\npub fn side() {}\n}\n\";\n\n@agent real_good\n@replace src/lib.rs::ok {\npub fn ok() {}\n}\n";
        let parsed_ce = parse_luna_response_stream(comment_example_stream, "self").unwrap();
        let ids_ce: Vec<&str> = parsed_ce.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_ce, vec!["broken", "real_good"]);

        // Unclosed patch with string ending in `\` + LF immediately before `@agent real_good`:
        let bs_lf_stream = "@agent broken_bs\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"abc\\\n@agent real_good\n@replace src/lib.rs::side {\npub fn side() -> &'static str { \"quoted_in_good\" }\n}\n";
        let parsed_bs = parse_luna_response_stream(bs_lf_stream, "self").unwrap();
        let ids_bs: Vec<&str> = parsed_bs.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_bs, vec!["broken_bs", "real_good"]);

        // Round-3 #1: Closed string with `\` line-continuation + `@agent example` inside `broken`,
        // followed by valid `good`, followed by `broken2` with truncated string at EOF:
        let r3_t1 = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let ex = \"\\\n@agent example\n@replace src/lib.rs::side {\npub fn side() -> &'static str { \\\"evil\\\" }\n}\n\";\n\n@agent good\n@replace src/lib.rs::ok {\npub fn ok() -> i32 { 1 }\n}\n\n@agent broken2\n@replace src/lib.rs::tail {\npub fn tail() {\n    let u = \"unterminated_at_eof\n";
        let parsed_r3_t1 = parse_luna_response_stream(r3_t1, "self").unwrap();
        let ids_r3_t1: Vec<&str> = parsed_r3_t1.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r3_t1, vec!["broken", "good", "broken2"]);

        // Round-3 #2: `broken` truncated at `let s = r#"`, followed by `@agent good` returning `r#"ok"#`
        // (plus `let s = "` followed by `"ok" // "` and `/*` followed by `"*/"`):
        let r3_t2_raw = "@agent broken_raw\n@replace src/lib.rs::run {\npub fn run() {\n    let s = r#\"\n@agent good_raw\n@replace src/lib.rs::side {\npub fn side() -> &'static str { r#\"ok\"# }\n}\n";
        let parsed_r3_raw = parse_luna_response_stream(r3_t2_raw, "self").unwrap();
        let ids_r3_raw: Vec<&str> = parsed_r3_raw.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r3_raw, vec!["broken_raw", "good_raw"]);

        let r3_t2_str_cmt = "@agent broken_q\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good_q\n@replace src/lib.rs::side {\npub fn side() -> &'static str { \"ok\" // \"\n}\n}\n";
        let parsed_r3_q = parse_luna_response_stream(r3_t2_str_cmt, "self").unwrap();
        let ids_r3_q: Vec<&str> = parsed_r3_q.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r3_q, vec!["broken_q", "good_q"]);

        let r3_t2_blk = "@agent broken_blk\n@replace src/lib.rs::run {\npub fn run() {\n    /*\n@agent good_blk\n@replace src/lib.rs::side {\npub fn side() -> &'static str { \"*/\" }\n}\n";
        let parsed_r3_blk = parse_luna_response_stream(r3_t2_blk, "self").unwrap();
        let ids_r3_blk: Vec<&str> = parsed_r3_blk.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r3_blk, vec!["broken_blk", "good_blk"]);

        // Round-4 (`59cde4c1_0002`): `broken` ends with `let s = "`, `good` has quote-free `@replace`
        // followed by trailing prose `Patch "ready".` (or leading prose `Here is my "clean" patch:`):
        let r4_trailing_prose = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\nPatch \"ready\".\n";
        let parsed_r4_tp = parse_luna_response_stream(r4_trailing_prose, "self").unwrap();
        let ids_r4_tp: Vec<&str> = parsed_r4_tp.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r4_tp, vec!["broken", "good"]);

        let r4_leading_prose = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good\nHere is my \"clean\" patch:\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n";
        let parsed_r4_lp = parse_luna_response_stream(r4_leading_prose, "self").unwrap();
        let ids_r4_lp: Vec<&str> = parsed_r4_lp.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r4_lp, vec!["broken", "good"]);

        // Block comment inside `broken` containing BOTH an incomplete `{` example AND a complete `@replace` example:
        let r4_blk_incomplete_ex = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    /*\n@agent ex_incomplete\n@replace src/lib.rs::run {\n    ...\n@agent ex_complete\n@replace src/lib.rs::side {\npub fn side() -> i32 { 999 }\n}\n    */\n\n@agent good\n@replace src/lib.rs::ok {\npub fn ok() -> i32 { 1 }\n}\n";
        let parsed_r4_blk = parse_luna_response_stream(r4_blk_incomplete_ex, "self").unwrap();
        let ids_r4_blk: Vec<&str> = parsed_r4_blk.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r4_blk, vec!["broken", "good"]);

        // Zero-directive `@agent` string inside `broken` followed by `broken`'s own second `@replace`:
        let r4_zero_dir_str = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent fake_note\n\";\n}\n@replace src/lib.rs::other {\npub fn other() {\n\n@agent good\n@replace src/lib.rs::ok {\npub fn ok() -> i32 { 1 }\n}\n";
        let parsed_r4_zd = parse_luna_response_stream(r4_zero_dir_str, "self").unwrap();
        let ids_r4_zd: Vec<&str> = parsed_r4_zd.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r4_zd, vec!["broken", "good"]);

        // Non-ASCII Unicode whitespace between `#` / `!` / `[` and macro name / `!`:
        assert!(!is_self_contained_bin_root(
            "#\u{2028}!\u{3000}[doc = include_str\u{2028}!(\"../README.md\")]\nfn main() {}"
        ));

        // Round-5 (`2eeadccc_0002`): Closed raw string inside `@agent docs` (`@new_file`) containing
        // a complete `@agent sample` + `@replace` example followed by a directive-less `@agent notes` line:
        let r5_docs_template = "@agent docs\n@new_file src/template.rs {\npub const T: &str = r#\"\n@agent sample\n@replace src/lib.rs::side { pub fn side(x: i32) -> i32 { 99 } }\n@agent notes\n\"#;\n}\n";
        let parsed_r5_docs = parse_luna_response_stream(r5_docs_template, "self").unwrap();
        let ids_r5_docs: Vec<&str> = parsed_r5_docs.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r5_docs, vec!["docs"]);

        // `/*` truncated in `broken` followed by `// note */` line comment inside `good`:
        let r5_blk_line_cmt = "@agent broken_bc\n@replace src/lib.rs::run {\npub fn run() {\n    /*\n@agent good_bc\n@replace src/lib.rs::side {\npub fn side() -> i32 {\n    // note */\n    1\n}\n}\n";
        let parsed_r5_bc = parse_luna_response_stream(r5_blk_line_cmt, "self").unwrap();
        let ids_r5_bc: Vec<&str> = parsed_r5_bc.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r5_bc, vec!["broken_bc", "good_bc"]);

        // Closed example string followed on the SAME line by `; let b = "unterminated` inside `broken`:
        let r5_same_line_df = "@agent broken_df\n@replace src/lib.rs::run {\npub fn run() {\n    let a = \"\\\n@agent ex_df\n@replace src/lib.rs::side {\npub fn side() -> i32 { 99 }\n}\n\"; let b = \"unterminated\n@agent good_df\n@replace src/lib.rs::ok {\npub fn ok() -> i32 { 1 }\n}\n";
        let parsed_r5_df = parse_luna_response_stream(r5_same_line_df, "self").unwrap();
        let ids_r5_df: Vec<&str> = parsed_r5_df.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r5_df, vec!["broken_df", "good_df"]);

        // Round-6 (`6debf6a6_0002`): Block comment inside `@agent docs` (and inside unclosed `@agent broken`)
        // closed on a line containing `// end of example */`:
        let r6_docs_blk = "@agent docs\n@new_file src/doc_ex.rs {\n/*\n@agent sample\n@replace src/lib.rs::side { pub fn side(x: i32) -> i32 { 99 } }\n// end of example */\npub fn doc_ex() -> i32 { 1 }\n}\n";
        let parsed_r6_docs = parse_luna_response_stream(r6_docs_blk, "self").unwrap();
        let ids_r6_docs: Vec<&str> = parsed_r6_docs.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r6_docs, vec!["docs"]);

        let r6_broken_blk = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n/*\n@agent sample\n@replace src/lib.rs::side { pub fn side(x: i32) -> i32 { 99 } }\n// end of example */\n\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let parsed_r6_bblk = parse_luna_response_stream(r6_broken_blk, "self").unwrap();
        let ids_r6_bblk: Vec<&str> = parsed_r6_bblk.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r6_bblk, vec!["broken", "good"]);

        // Round-6 (`6debf6a6_0003`): `broken` truncated at `let s = "`, `good` quote-free `@replace`,
        // followed by `tail` starting with `// The "ready" state is now the default` + valid `@replace`:
        let r6_cmt_quote = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent tail\n// The \"ready\" state is now the default\n@replace src/lib.rs::ok {\npub fn ok() -> i32 { 2 }\n}\n";
        let parsed_r6_cq = parse_luna_response_stream(r6_cmt_quote, "self").unwrap();
        let ids_r6_cq: Vec<&str> = parsed_r6_cq.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r6_cq, vec!["broken", "good", "tail"]);

        // Round-6 (`6debf6a6_0004`): `broken` truncated at `let s = "`, `good` quote-free `@replace`
        // followed by prose `Use ";" as the separator.`:
        let r6_semi_prose = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\nUse \";\" as the separator.\n";
        let parsed_r6_sp = parse_luna_response_stream(r6_semi_prose, "self").unwrap();
        let ids_r6_sp: Vec<&str> = parsed_r6_sp.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(ids_r6_sp, vec!["broken", "good"]);

        // Counterexamples 1A, 1B, 1C (closed literal with incomplete+complete examples or `// end */` or `#; let other = "`):
        let ce_1a = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let t = r#\"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n@agent notes\n\"#; let other = \"unterminated\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_1a = parse_luna_response_stream(ce_1a, "self").unwrap();
        assert_eq!(
            p_1a.iter().map(|r| r.agent_id.as_str()).collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let ce_1b = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let doc = r#\"\n@agent ex_inc\n@replace src/lib.rs::run {\n    // incomplete\n@agent ex_comp\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n\"#;\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_1b = parse_luna_response_stream(ce_1b, "self").unwrap();
        assert_eq!(
            p_1b.iter().map(|r| r.agent_id.as_str()).collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let ce_1c = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    /*\n@agent ex_inc\n@replace src/lib.rs::run {\n@agent ex_comp\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n// ここまで */\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_1c = parse_luna_response_stream(ce_1c, "self").unwrap();
        assert_eq!(
            p_1c.iter().map(|r| r.agent_id.as_str()).collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        // Round-7 (`88c081c0_0002`, `_0003`, `_0005`) + multi-line unterminated raw/quoted literals:
        let r7_0002 = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let tmpl = \"\\\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n\"\n    let forgot = \"unterminated\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_0002 = parse_luna_response_stream(r7_0002, "self").unwrap();
        assert_eq!(
            p_0002
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let r7_0003 = "@agent docs\n@new_file src/abbrev_doc.rs {\npub const GUIDE: &str = r#\"\n@agent sample\n@replace src/lib.rs::side {\n    // abbreviated example without closing brace\n\"#;\n}\n";
        let p_0003 = parse_luna_response_stream(r7_0003, "self").unwrap();
        assert_eq!(
            p_0003
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        let r7_0005 = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\nItems are separated by \", \" in the output.\n";
        let p_0005 = parse_luna_response_stream(r7_0005, "self").unwrap();
        assert_eq!(
            p_0005
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let r7_multiline_unterm = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = r#\"line 1 of unterminated raw\nline 2 with a \" quote and /* comment\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> &'static str { r#\"ok\"# }\n}\n";
        let p_mlu = parse_luna_response_stream(r7_multiline_unterm, "self").unwrap();
        assert_eq!(
            p_mlu
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let ce_2cd = "@agent broken\n@new_file src/bad.rs {\npub const S: &str = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent tail\n@replace src/lib.rs::ok {\npub fn ok() -> i32 {\n    if true {\n        // Handle `\"` delimiter\n        2\n    } else {\n        3\n    }\n}\n}\n";
        let p_2cd = parse_luna_response_stream(ce_2cd, "self").unwrap();
        assert_eq!(
            p_2cd
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good", "tail"]
        );

        // Round-8 (`a572c897_0002`): Closed comment / raw string / quoted string inside `broken`
        // containing a complete `@replace` example followed by an example omitting `{`, plus a real `@agent good`:
        let r8_blk = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    /*\n@agent ex_complete\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n@agent ex_omitted_brace\n@replace src/lib.rs::other ...\n    */\n\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r8_blk = parse_luna_response_stream(r8_blk, "self").unwrap();
        assert_eq!(
            p_r8_blk
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let r8_raw = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let doc = r#\"\n@agent ex_complete\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n@agent ex_omitted_brace\n@replace src/lib.rs::other ...\n\"#\n\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r8_raw = parse_luna_response_stream(r8_raw, "self").unwrap();
        assert_eq!(
            p_r8_raw
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let r8_str = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let doc = \"\n@agent ex_complete\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n@agent ex_omitted_brace\n@replace src/lib.rs::other ...\n\"\n\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r8_str = parse_luna_response_stream(r8_str, "self").unwrap();
        assert_eq!(
            p_r8_str
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        // Conversely, `broken` (`"`) + `good1` (quote-free valid) + `broken_tail` (`let x = "unclosed_eof`)
        // MUST still rescue `good1`!
        let r8_bridge_broken_tail = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() {\n    let x = \"unclosed_eof\n";
        let p_r8_bbt = parse_luna_response_stream(r8_bridge_broken_tail, "self").unwrap();
        assert_eq!(
            p_r8_bbt
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        // Round-9 (`59232869_0001` / T18): `broken` (unclosed quote) -> `good1` (valid) -> `broken_tail`
        // reaching EOF immediately at `let x = "` (same line, newline, indented line-start, raw `r"`,
        // balanced `}\n}`, trailing truncated prose, and combined T11+T18 with closed `@agent example`):
        let r9_t18_eof = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() {\n    let x = \"";
        let p_t18_eof = parse_luna_response_stream(r9_t18_eof, "self").unwrap();
        assert_eq!(
            p_t18_eof
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        let r9_t18_nl = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() {\n    let x = \"\n";
        let p_t18_nl = parse_luna_response_stream(r9_t18_nl, "self").unwrap();
        assert_eq!(
            p_t18_nl
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        let r9_t18_after_stmt = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() -> &'static str {\n    let _ = 1;\n    if true { let _ = 2; }\n    \"\n";
        let p_t18_stmt = parse_luna_response_stream(r9_t18_after_stmt, "self").unwrap();
        assert_eq!(
            p_t18_stmt
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        let r9_t18_linestart = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() -> &'static str {\n    \"\n";
        let p_t18_ls = parse_luna_response_stream(r9_t18_linestart, "self").unwrap();
        assert_eq!(
            p_t18_ls
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        let r9_t18_balanced = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() {\n    let x = \"\n}\n}\n";
        let p_t18_bal = parse_luna_response_stream(r9_t18_balanced, "self").unwrap();
        assert_eq!(
            p_t18_bal
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        let r9_t18_r0 = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = r\"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() {\n    let x = \"\n";
        let p_t18_r0 = parse_luna_response_stream(r9_t18_r0, "self").unwrap();
        assert_eq!(
            p_t18_r0
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        let r9_t18_prose = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\nStarting update for \"";
        let p_t18_pr = parse_luna_response_stream(r9_t18_prose, "self").unwrap();
        assert_eq!(
            p_t18_pr
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        let r9_t11_plus_t18 = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let ex = \"\\\n@agent example\n@replace src/lib.rs::side { pub fn side() -> i32 { 999 } }\n\";\n    let unclosed = \"\n@agent good\n@replace src/lib.rs::ok {\npub fn ok() -> i32 { 1 }\n}\n@agent broken2\n@replace src/lib.rs::other {\npub fn other() {\n    let x = \"";
        let p_t11_t18 = parse_luna_response_stream(r9_t11_plus_t18, "self").unwrap();
        assert_eq!(
            p_t11_t18
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good", "broken2"]
        );

        let r9_docs_implicit_ret = "@agent docs\n@replace src/lib.rs::doc_fn {\npub fn doc_fn() -> &'static str {\n    \"\n@agent sample1\n@replace src/lib.rs::side { pub fn side(x: i32) -> i32 { 99 } }\n@agent sample2\n@replace src/lib.rs::other { pub fn other(x: i32) -> i32 { 88 } }\"\n}\n}\n";
        let p_docs_ir = parse_luna_response_stream(r9_docs_implicit_ret, "self").unwrap();
        assert_eq!(
            p_docs_ir
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        // Round-10 (`7f74cbf0_0001`): Multi-line string / raw string containing `@agent sample`
        // closed and continued in an expression (`" + ...`, `" + "unclosed`, `" && ...`, `" == ...`,
        // `".replace("a", "unclosed`, `end of template"\n`, `r#"..."# + "unclosed`) MUST NEVER split `sample`:
        let r10_expr_concat_broken = "@agent broken\n@replace src/lib.rs::run {\npub fn run(s: String) -> String {\n    let a = s + \"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n\" + \"unclosed_tail\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r10_ecb = parse_luna_response_stream(r10_expr_concat_broken, "self").unwrap();
        assert_eq!(
            p_r10_ecb
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let r10_expr_op_broken = "@agent broken\n@replace src/lib.rs::run {\npub fn run(x: &str) -> bool {\n    if x == \"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n\" && !x.is_empty() {\n        true\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r10_eob = parse_luna_response_stream(r10_expr_op_broken, "self").unwrap();
        assert_eq!(
            p_r10_eob
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let r10_method_chain_broken = "@agent broken\n@replace src/lib.rs::run {\npub fn run() -> String {\n    let s = \"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n\".replace(\"side\", \"unclosed\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r10_mcb = parse_luna_response_stream(r10_method_chain_broken, "self").unwrap();
        assert_eq!(
            p_r10_mcb
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let r10_midline_word_close = "@agent docs\n@new_file src/doc_mid.rs {\npub fn template() -> &'static str {\n    \"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n@agent notes\nend of template\"\n}\n}\n";
        let p_r10_mwc = parse_luna_response_stream(r10_midline_word_close, "self").unwrap();
        assert_eq!(
            p_r10_mwc
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        let r10_raw_concat_broken = "@agent broken\n@replace src/lib.rs::run {\npub fn run(s: String) -> String {\n    s + r#\"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n\"# + \"unclosed\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r10_rcb = parse_luna_response_stream(r10_raw_concat_broken, "self").unwrap();
        assert_eq!(
            p_r10_rcb
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        // Round-10 (`7f74cbf0_0002`): Hashless raw string `r"..."` and quoted string `"..."`
        // containing `@agent` AND Windows/Japanese backslash paths (`C:\設定`, `C:\日本語\`, `\設定`)
        // MUST NEVER panic on UTF-8 char boundaries:
        let r10_win_jp_raw0 = "@agent docs\n@new_file src/win_jp.rs {\npub const P1: &str = r\"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n@agent notes\nC:\\設定\\テスト\\\";\n}\n";
        let p_r10_wjr = parse_luna_response_stream(r10_win_jp_raw0, "self").unwrap();
        assert_eq!(
            p_r10_wjr
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        let r10_win_jp_raw0_broken = "@agent broken\n@replace src/lib.rs::run {\npub fn run() -> &'static str {\n    r\"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\nC:\\設定\\パス\\\"\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r10_wjrb = parse_luna_response_stream(r10_win_jp_raw0_broken, "self").unwrap();
        assert_eq!(
            p_r10_wjrb
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        let r10_quoted_jp_backslash = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent sample\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\nC:\\設定\\ファイル\";\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r10_qjb = parse_luna_response_stream(r10_quoted_jp_backslash, "self").unwrap();
        assert_eq!(
            p_r10_qjb
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        // Round-11 (T18 line-start variants, T15 block-comment `// end */` inside unclosed/outer `{`,
        // and T13 line-start `".rmeta"`, Japanese punctuation `"ready"。`, and multi-line quotes in `good`):
        for broken_tail_body in [
            "\"\n",
            "\"\nunterminated line 2\n",
            "\" hello\n",
            "Updating ok.\n\"",
            "@replace src/lib.rs::ok {\n\"\n",
            "@replace src/lib.rs::ok {\npub fn ok() -> &'static str {\n    \".rmeta\n",
            "@replace src/lib.rs::ok {\npub fn ok() {\n    let x =\n        \";\n",
        ] {
            let s_case = format!(
                "@agent broken\n@replace src/lib.rs::run {{\npub fn run() {{\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {{\npub fn side() -> i32 {{ 1 }}\n}}\n@agent broken_tail\n{broken_tail_body}"
            );
            let parsed_case = parse_luna_response_stream(&s_case, "self").unwrap();
            assert_eq!(
                parsed_case
                    .iter()
                    .map(|r| r.agent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["broken", "good1", "broken_tail"],
                "failed on broken_tail_body={broken_tail_body:?}"
            );
        }

        let r11_raw_hash_linestart = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = r#\"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() -> &'static str {\n    \"# heading\n";
        let p_r11_rhl = parse_luna_response_stream(r11_raw_hash_linestart, "self").unwrap();
        assert_eq!(
            p_r11_rhl
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        let r11_t15_unclosed_sample_in_docs = "@agent docs\n@new_file src/doc_ex2.rs {\n/*\n@agent sample\n@replace src/lib.rs::side {\n    pub fn side(x: i32) -> i32 { 99 }\n    // end of example */\npub fn doc_ex2() -> i32 { 1 }\n}\n";
        let p_r11_t15a =
            parse_luna_response_stream(r11_t15_unclosed_sample_in_docs, "self").unwrap();
        assert_eq!(
            p_r11_t15a
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        let r11_t15_quote_in_blk_comment = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n/*\n@agent sample\n@replace src/lib.rs::side { pub fn side(x: i32) -> i32 { 99 } }\nNote: unmatched \" quote inside block comment prose\n*/\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r11_t15b = parse_luna_response_stream(r11_t15_quote_in_blk_comment, "self").unwrap();
        assert_eq!(
            p_r11_t15b
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        for good_suffix in [
            "\".rmeta\" cache is preserved.\n",
            "パッチ \"ready\"。\n",
            "Output:\n\"\nok\n\"\n",
        ] {
            let s_t13 = format!(
                "@agent broken\n@replace src/lib.rs::run {{\npub fn run() {{\n    let s = \"\n@agent good\n@replace src/lib.rs::side {{\npub fn side() -> i32 {{ 1 }}\n}}\n{good_suffix}"
            );
            let p_t13 = parse_luna_response_stream(&s_t13, "self").unwrap();
            assert_eq!(
                p_t13
                    .iter()
                    .map(|r| r.agent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["broken", "good"],
                "failed on good_suffix={good_suffix:?}"
            );
        }

        // Round-12 (`59586bae_0002` / T19 & `59586bae_0003` / T20):
        // - String containing `@agent sample` + `Done!` closed on next line with `", "//",`
        // - String deref comparison `*"\n@agent sample\n...\n" == *"//"` (and `*b"//"` / 3-tuple)
        let r12_t19 = "@agent docs\n@new_file src/docs.rs {\npub const EXAMPLE: (&str, &str) = (\n    \"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\nDone!\n\", \"//\",\n);\n}\n";
        let p_r12_t19 = parse_luna_response_stream(r12_t19, "self").unwrap();
        assert_eq!(
            p_r12_t19
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        let r12_t20 = "@agent docs\n@new_file src/docs.rs {\npub fn is_comment_prefix() -> bool {\n    *\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\" == *\"//\"\n}\n}\n";
        let p_r12_t20 = parse_luna_response_stream(r12_t20, "self").unwrap();
        assert_eq!(
            p_r12_t20
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        let r12_t20_bstr_and_3tuple = "@agent docs\n@new_file src/docs2.rs {\npub const T3: (&str, &str, &str) = (\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\", \" \", \"//\");\npub fn cmp_b() -> bool { *b\"\n@agent sample2\n@new_file src/sample2.rs { pub fn sample2() {} }\n\" == *b\"//\" }\n}\n";
        let p_r12_t20b = parse_luna_response_stream(r12_t20_bstr_and_3tuple, "self").unwrap();
        assert_eq!(
            p_r12_t20b
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        let r12_raw_rhs_and_brace_note = "@agent broken\n@replace src/lib.rs::run {\npub fn run(s: &str) -> bool {\n    let ex = (\n        \"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\nNote: braces look like {\n\", \"//\",\n    );\n    s == \"\n@agent sample2\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\n\" && s == r#\" unclosed_raw\n@agent good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r12_rr = parse_luna_response_stream(r12_raw_rhs_and_brace_note, "self").unwrap();
        assert_eq!(
            p_r12_rr
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        // Round-13 (`a770d202_0002`): Broken outer quote followed by valid `@agent good` with a
        // supplementary heading (`Note:\n"`, `Note:"\n`, `補足:\n"`, `Notes\n"`) + lone quote MUST rescue `good`:
        for note_tail in [
            "Note:\n\"\n",
            "Note:\n\"",
            "Note:\"\n",
            "補足:\n\"\n",
            "Notes\n\"\n",
            "Note:\n\"\nunclosed explanation\n",
        ] {
            let s_r13 = format!(
                "@agent broken\n@replace src/lib.rs::run {{\npub fn run() {{\n    let s = \"\n@agent good\n@replace src/lib.rs::side {{\npub fn side() -> i32 {{ 1 }}\n}}\n{note_tail}"
            );
            let p_r13 = parse_luna_response_stream(&s_r13, "self").unwrap();
            assert_eq!(
                p_r13
                    .iter()
                    .map(|r| r.agent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["broken", "good"],
                "failed on note_tail={note_tail:?}"
            );
        }

        // Round-14 comprehensive regressions across T13, T15, T18, T19, T20:
        // 1. T19 & T20 parity-flipping comment bridges with leading space/tokens (`" //"` / `"x //"`),
        //    multi-line `//` comments between quotes, `.trim() == " //"`, `let c = " //";`,
        //    same-line closing braces `" == *"//" } }`, 3-tuple `", "plain", "//",`, and
        //    abbreviated/unclosed inner `@agent sample` at brace_depth >= 1:
        for docs_case in [
            "@agent docs\n@new_file src/docs.rs {\npub const EX: (&str, &str) = (\n    \"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\nDone!\n\", \" //\",\n);\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub const EX: (&str, &str) = (\n    \"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\nDone!\n\",\n    // second tuple item\n    \"//\",\n);\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn cmp() -> bool {\n    *\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\"\n    // compare with comment prefix\n    == *\"x //\"\n}\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn cmp_same_line() -> bool { *\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\" == *\"//\" } }\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn cmp_unclosed_sample() -> bool {\n    *\"\n@agent sample\n@new_file src/sample.rs {\npub fn sample() -> &'static str {\n\" == *\"//\"\n}\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn demo() {\n    let ex = \"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\";\n    let c = \" //\";\n    let _ = (ex, c);\n}\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub const T3: (&str, &str, &str) = (\n    \"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\nDone!\n\",\n    \"plain\",\n    \"//\",\n);\n}\n",
            "@agent docs\n@new_file src/template.rs {\npub fn template() -> &'static str {\n    \"\n@agent sample\n@replace src/lib.rs::side { pub fn side(x: i32) -> i32 { 99 } }\n@agent notes\n\"\n}\n}\n",
        ] {
            let p_dc = parse_luna_response_stream(docs_case, "self").unwrap();
            assert_eq!(
                p_dc.iter().map(|r| r.agent_id.as_str()).collect::<Vec<_>>(),
                vec!["docs"],
                "failed docs_case={docs_case}"
            );
        }

        // 2. T15 multi-sample block comment closed via `// end of example */` (both balanced `@agent docs`
        //    and unclosed `@agent broken` when `sample2` has unclosed brace depth >= 2):
        let r14_t15_docs_multi = "@agent docs\n@new_file src/docs.rs {\n/*\n@agent sample1\n@replace src/lib.rs::one { pub fn one() -> i32 { 10 } }\n@agent sample2\n@replace src/lib.rs::side {\n    pub fn side() -> i32 {\n// end of example */\npub fn doc_fn() -> i32 { 1 }\n}\n";
        let p_t15_dm = parse_luna_response_stream(r14_t15_docs_multi, "self").unwrap();
        assert_eq!(
            p_t15_dm
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        let r15_0005_mid_good_rescued = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    /*\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() -> i32 {\n    // stray close marker */\n    let x = 1;\n";
        let p_r15_0005 = parse_luna_response_stream(r15_0005_mid_good_rescued, "self").unwrap();
        assert_eq!(
            p_r15_0005
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        // `110f28aa_0002`: Multi-line `/* ... \n // ... */` between quotes MUST NOT strip trailing `*`:
        let r15_0002_multiline_blk_with_slashes = "@agent docs\n@new_file src/docs.rs {\npub fn cmp() -> bool { *\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\" == /* multi-line\n    // slashes inside block comment */ *\"//\" }\n}\n";
        let p_r15_0002 =
            parse_luna_response_stream(r15_0002_multiline_blk_with_slashes, "self").unwrap();
        assert_eq!(
            p_r15_0002
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["docs"]
        );

        // `110f28aa_0003`: Multi-line doc string containing complete `sample1` + incomplete `sample2`
        // closed mid-line (`...";` or `truncated"`):
        for r15_0003 in [
            "@agent docs\n@new_file src/docs.rs {\npub const EX: &str = \"\n@agent sample1\n@replace src/lib.rs::one { pub fn one() -> i32 { 1 } }\n@agent sample2\n@replace src/lib.rs::two {\n    ...\";\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn ex() -> &'static str {\n    \"\n@agent sample1\n@replace src/lib.rs::one { pub fn one() -> i32 { 1 } }\n@agent sample2\n@replace src/lib.rs::two {\n    truncated\"\n}\n}\n",
        ] {
            let p_r15_0003 = parse_luna_response_stream(r15_0003, "self").unwrap();
            assert_eq!(
                p_r15_0003
                    .iter()
                    .map(|r| r.agent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["docs"],
                "failed r15_0003={r15_0003}"
            );
        }

        // `110f28aa_0004`: Healthy `good` with `{}` in trailing prose explanation rescued after unclosed quote:
        for r15_0004 in [
            "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\nNote: empty block {} and \"ready\" state.\n",
            "@agent broken\n@new_file src/broken.rs {\npub const A: &str = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\nNote: returns {} when idle.\n@agent broken_tail\n@replace src/lib.rs::ok {\npub fn ok() {}\n}\ntypo\"",
        ] {
            let p_r15_0004 = parse_luna_response_stream(r15_0004, "self").unwrap();
            assert_eq!(
                p_r15_0004[1].agent_id.as_str(),
                "good",
                "failed r15_0004={r15_0004}"
            );
        }

        // 3. T13 Japanese prose glued directly to closing quote (`パッチ ".env"を更新`, `パス "/tmp"です`,
        //    `演算子 "=="を使用`, `("+1"ms)`), 0-hash `r"` outer broken with multiline quote in `good`,
        //    and bare trailing `"` / `Width: 5"` at EOF after `@replace`:
        for t13_tail in [
            "パッチ \"ready\"を適用しました。\n",
            "設定ファイル \".env\"を更新しました。\n",
            "出力パス \"/tmp\"です。\n",
            "比較演算子 \"==\"を使用。\n",
            "Done (\"+1\"ms).\n",
            "\"\n",
            "Width: 5\"\n",
        ] {
            let s_t13_jp = format!(
                "@agent broken\n@replace src/lib.rs::run {{\npub fn run() {{\n    let s = \"\n@agent good\n@replace src/lib.rs::side {{\npub fn side() -> i32 {{ 1 }}\n}}\n{t13_tail}"
            );
            let p_t13_jp = parse_luna_response_stream(&s_t13_jp, "self").unwrap();
            assert_eq!(
                p_t13_jp
                    .iter()
                    .map(|r| r.agent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["broken", "good"],
                "failed on t13_tail={t13_tail:?}"
            );
        }

        let r14_t13_r0_multiline = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = r\"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\nExample: \"line1\nline2\".\n";
        let p_t13_r0m = parse_luna_response_stream(r14_t13_r0_multiline, "self").unwrap();
        assert_eq!(
            p_t13_r0m
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        // 4. T18 depth-1 `@new_file` / `@replace` unclosed line-start quote after inner `}` (both unclosed
        //    and balanced-steal `\n}`), plus bare trailing `\n"` and `typo"` after closed `@replace`:
        for t18_tail in [
            "@new_file src/tail.rs {\n    pub fn ok() {}\n    \"\n",
            "@new_file src/tail.rs {\n    pub fn ok() {}\n    \"\n}\n",
            "@replace src/lib.rs::ok {\npub fn ok() {}\n}\n\"\n",
            "@replace src/lib.rs::ok {\npub fn ok() {}\n}\ntypo\"",
        ] {
            let s_t18_r14 = format!(
                "@agent broken\n@new_file src/broken.rs {{\n    pub const A: &str = \"\n@agent good1\n@replace src/lib.rs::side {{\npub fn side() -> i32 {{ 1 }}\n}}\n@agent broken_tail\n{t18_tail}"
            );
            let p_t18_r14 = parse_luna_response_stream(&s_t18_r14, "self").unwrap();
            assert_eq!(
                p_t18_r14
                    .iter()
                    .map(|r| r.agent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["broken", "good1", "broken_tail"],
                "failed on t18_tail={t18_tail:?}"
            );
        }

        // Round-16 (`518928b1_0003`): Multi-example raw/quoted strings where `sample1` has `{}`
        // in trailing explanation and `sample2` ends on a `// ...` line (or unclosed `/*` / `"`
        // inside hashed raw string) right before closing `"#;` / `"\n}` / `";`:
        for r16_docs in [
            "@agent docs\n@new_file src/docs.rs {\npub const GUIDE: &str = r#\"\n@agent sample1\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\nNote: wraps body in {} braces.\n@agent sample2\n// end of raw example \"#;\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn guide() -> &'static str {\n    r#\"\n@agent sample1\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\nNote: wraps body in {} braces.\n@agent sample2\n// end of raw example\"#\n}\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub const GUIDE2: &str = r#\"\n@agent sample1\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\nNote: {} braces.\n@agent sample2\nNote: unmatched \" quote before \"#;\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub const GUIDE3: &str = r#\"\n@agent sample1\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\nNote: {} braces.\n@agent sample2\n/* partial comment before \"#;\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub const GUIDE4: &str = \"\n@agent sample1\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\nNote: wraps body in {} braces.\n@agent sample2\n// end of quoted example \";\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn in_range(s: &str) -> bool { (\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\"..\"//\").contains(&s) }\n}\n",
        ] {
            let p_r16 = parse_luna_response_stream(r16_docs, "self").unwrap();
            assert_eq!(
                p_r16.iter().map(|r| r.agent_id.as_str()).collect::<Vec<_>>(),
                vec!["docs"],
                "failed r16_docs={r16_docs}"
            );
        }

        let r16_unclosed_outer_cmt_close = "@agent broken\n@new_file src/docs.rs {\npub const GUIDE: &str = \"\n@agent sample1\n@replace src/lib.rs::side { pub fn side() -> i32 { 99 } }\nNote: wraps body in {} braces.\n@agent sample2\n// end of quoted example \";\n@agent real_good\n@replace src/lib.rs::ok { pub fn ok() -> i32 { 1 } }\n";
        let p_r16_uocc = parse_luna_response_stream(r16_unclosed_outer_cmt_close, "self").unwrap();
        assert_eq!(
            p_r16_uocc
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "real_good"]
        );

        let r16_backtick_op_prose = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\nUsed `\"==\"` operator.\n";
        let p_r16_bop = parse_luna_response_stream(r16_backtick_op_prose, "self").unwrap();
        assert_eq!(
            p_r16_bop
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        // Round-17 & Round-18 regressions across T20 (`<`, `>=`, `{`, trailing space, `r#"... "# == *r#"//"#`),
        // T18 (`@replace src/lib.rs::ok\n"` without `{` at EOF), and `e4a68ea0_0002` / `_0003` / `_0004`:
        for r17_docs in [
            "@agent docs\n@new_file src/docs.rs {\npub fn lt_cmp() -> bool { *\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\" < *\"//\" }\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn ge_cmp() -> bool { *\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\" >= *\"//\" }\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn if_brace(s: &str) -> &'static str { if s == \"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\" { \"//\" } else { \"\" } }\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn trailing_sp() -> bool { *\"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} } \" == *\"//\" }\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn raw_cmp() -> bool { *r#\"\n@agent sample\n@new_file src/sample.rs {\npub fn sample() -> &'static str {\n\"# == *r#\"//\"#\n}\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub const EX_SP: (&str, &str) = (\n    \"\n@agent sample1\n@new_file src/sample1.rs { pub fn sample1() {} }\n@agent sample2\nDone! \"\n    , \"//\",\n);\n}\n",
        ] {
            let p_r17 = parse_luna_response_stream(r17_docs, "self").unwrap();
            assert_eq!(
                p_r17.iter().map(|r| r.agent_id.as_str()).collect::<Vec<_>>(),
                vec!["docs"],
                "failed r17_docs={r17_docs}"
            );
        }

        let r17_t18_no_brace_eof = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok\n\"\n";
        let p_r17_t18 = parse_luna_response_stream(r17_t18_no_brace_eof, "self").unwrap();
        assert_eq!(
            p_r17_t18
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        // `e4a68ea0_0002`: Unclosed outer `{` with example string followed by one unclosed string at EOF:
        let r18_0002 = "@agent broken\n@replace src/lib.rs::run {\npub fn run(s: String) -> String {\n    s + \"\n@agent sample\n@new_file src/sample.rs { pub fn sample() {} }\n\" + \"unclosed_at_eof\n";
        let p_r18_0002 = parse_luna_response_stream(r18_0002, "self").unwrap();
        assert_eq!(
            p_r18_0002
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken"]
        );

        // `e4a68ea0_0003`: Healthy `good` with `"=="` followed on next line by a `//` comment containing `"`:
        let r18_0003 = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good\n@replace src/lib.rs::side {\npub fn side(op: &str) -> bool {\n    let eq = \"==\";\n    // note: handles \" quote\n    op == eq\n}\n}\n";
        let p_r18_0003 = parse_luna_response_stream(r18_0003, "self").unwrap();
        assert_eq!(
            p_r18_0003
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good"]
        );

        // `e4a68ea0_0004`: Subsequent agent with `=` followed on next line by `";,"` with apparent brace balance:
        let r18_0004 = "@agent broken\n@new_file src/b.rs {\npub const A: &str = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@new_file src/t.rs {\npub const X: &str =\n\";,\n}\n";
        let p_r18_0004 = parse_luna_response_stream(r18_0004, "self").unwrap();
        assert_eq!(
            p_r18_0004
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        // Round-19 fuzzer-verified counterexamples across T19/T20 (`@agent sample1` + empty `@agent sample2`
        // before `", "normal")`), T13 (sentence-initial `", " separates items.` / `"==" compares values.`),
        // and T18 (`@replace src/lib.rs::ok {\n    ";` after clean `good1`):
        for r19_docs in [
            "@agent docs\n@new_file src/docs.rs {\npub fn f() { let _ = (\"\n@agent sample1\n@new_file src/s1.rs { pub fn s1() {} }\n@agent sample2\n\", \"normal\"); }\n}\n",
            "@agent docs\n@new_file src/docs.rs {\npub fn f() { let _ = (\"\n@agent sample1\n@new_file src/s1.rs { pub fn s1() {} }\n@agent sample2\n\", \"//\"); }\n}\n",
        ] {
            let p_r19_d = parse_luna_response_stream(r19_docs, "self").unwrap();
            assert_eq!(
                p_r19_d.iter().map(|r| r.agent_id.as_str()).collect::<Vec<_>>(),
                vec!["docs"]
            );
        }

        for r19_t13 in ["\", \" separates items.\n", "\"==\" compares values.\n"] {
            let s_r19_13 = format!(
                "@agent broken\n@replace src/lib.rs::run {{\npub fn run() {{\n    let s = \"\n@agent good\n@replace src/lib.rs::side {{\npub fn side() -> i32 {{ 1 }}\n}}\n{r19_t13}"
            );
            let p_r19_13 = parse_luna_response_stream(&s_r19_13, "self").unwrap();
            assert_eq!(
                p_r19_13
                    .iter()
                    .map(|r| r.agent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["broken", "good"]
            );
        }

        let r19_t18 = "@agent broken\n@replace src/lib.rs::run {\npub fn run() {\n    let s = \"\n@agent good1\n@replace src/lib.rs::side {\npub fn side() -> i32 { 1 }\n}\n@agent broken_tail\n@replace src/lib.rs::ok {\n    \";\n";
        let p_r19_18 = parse_luna_response_stream(r19_t18, "self").unwrap();
        assert_eq!(
            p_r19_18
                .iter()
                .map(|r| r.agent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["broken", "good1", "broken_tail"]
        );

        // Aliased `env as` still rejected, string literal `"env as x"` still accepted
        assert!(!uses_only_pkg_meta_env_macros(
            "use std::env as e; fn f() { let _ = e!(\"HOME\"); }"
        ));
        assert!(!uses_only_pkg_meta_env_macros(
            "use std::{env /* c */ as e};"
        ));
        assert!(uses_only_pkg_meta_env_macros(
            "fn f() -> &'static str { \"env as x\" }"
        ));
    }
}
