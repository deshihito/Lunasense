#![forbid(unsafe_code)]

use lunasense::{
    benchmark_space_vs_worktrees, escape_json, format_blitz_report_json_string,
    format_pack_report_json_string_with_options, format_symbol_list_report_json_string,
    load_engine_from_file, parse_luna_response_stream, render_zero_shot_agents_md,
    render_zero_shot_claude_md, run_blitz, run_list_symbols, run_pack,
    send_daemon_request_with_token, try_generate_daemon_auth_token,
    verify_multiplexed_rust_candidates, write_agent_mcp_configs,
    zero_shot_orchestration_instructions, AdaptiveMtpController, AgentGitSpace, BlitzConfig,
    BlitzResponseInput, BvocabTokenizer, ContractDfaState, DaemonServer, EpochFilter, FileArtifact,
    GateConfig, GateDecision, GraftedDraftTree, HypotheticalChange, JsonVal, LunasenseEngine,
    McpServer, MtpGraftConfig, MtpLookaheadBranch, PackTarget, SpanMeta, StigmergicBlackboard,
    SubwordTokenizer, SwarmConfig, SwarmCoordinator, Tokenizer, VerificationTier, VocabBitmask200k,
    WhatIfConfig, AGH_COMPAT_STATE_REF, DEFAULT_BAN_ANTI_ETA, DEFAULT_DAEMON_ADDR, VOCAB_200K_SIZE,
};
use std::env;
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn default_index_path() -> PathBuf {
    PathBuf::from("repo.lsidx")
}

fn print_usage() {
    eprintln!(
        "Lunasense v{} — Zero-dependency Epistemic Push-MTP, Stigmergic Swarm & AgentGit Shared Space\n\n\
         Usage:\n  \
           lunasense index <path>... [-o <out.lsidx>] [--epoch N] [--tier verified|corroborated|quarantined]\n  \
           lunasense draft --index <in.lsidx> --prefix <code_prefix> [--prompt <user_prompt>] [--epoch N] [--adaptive] [--logit-margin F] [--blast-files N] [--quarantine-pattern <txt> ...] [--json]\n  \
           lunasense graft --index <in.lsidx> --prefix <code_prefix> [--mtp <t1,t2:prob> ...] [--prompt <txt>] [--epoch N] [--adaptive] [--logit-margin F] [--blast-files N] [--quarantine-pattern <txt> ...] [--json]\n  \
           lunasense dfa-mask --agent <id> [--state free|owned|neighbor|literal] [--recent <txt>] [--index <in.lsidx>] [--repo <git_dir>]\n  \
           lunasense serve --index <in.lsidx> [--repo <git_dir>] [--addr 127.0.0.1:18765]\n  \
           lunasense query --prefix <code_prefix> [--prompt <user_prompt>] [--epoch N] [--addr 127.0.0.1:18765]\n  \
           lunasense augment --prompt <user_prompt> --prefix <p1> [--prefix <p2> ...] [--epoch N] [--addr 127.0.0.1:18765]\n  \
           lunasense reload [--index <in.lsidx>] [--addr 127.0.0.1:18765]\n  \
           lunasense space init|status|setup|guide [--repo <git_dir>] [--branch main] [--zero-shot] [--force-agents-md] [--json]\n  \
           lunasense space crystallize --module <mod> --sig <signature> [--repo <git_dir>]\n  \
           lunasense space claim --agent <id> --module <mod> [--path <file> ...] [--import <sym> ...] [--goal <txt>] [--repo <git_dir>]\n  \
           lunasense space submit --agent <id> --token <N> [--file <rel_path> ...] [--map <rel_path>=<src_file> ...] [-m <msg>] [--repo <git_dir>]\n  \
           lunasense space register-oracle --slot <id> --module <mod> --path <rel_path> [--placeholder <tok>] [--repo <git_dir>]\n  \
           lunasense space bind-oracle --slot <id> [--value <val>] [--from-file <src_file>] [--repo <git_dir>]\n  \
           lunasense space abort [--agent <id> | --slot <id>] [--repo <git_dir>]\n  \
           lunasense space what-if --change <sig:sym=new_sig|expr> [--budget N] [--repo <git_dir>]\n  \
           lunasense space add-constraint --statement <expr> [--module <mod>] [--repo <git_dir>]\n  \
           lunasense space integrate [--verify <cmd>] [--sync-worktree] [--partial] [--strict-clean-worktree] [--repo <git_dir>]\n  \
           lunasense pack [--compact] [--no-contracts] --target <agent>=<file_or_suffix>::<symbol>[::<instruction>] ... | --list <file_or_suffix> [--filter <substr>] [--repo <git_dir>] [-o <out.json>]\n  \
           lunasense blitz (--responses <responses.json> | --stdin [--agent <id>] | --response <agent>=<file>) [--repo <git_dir>] [--branch HEAD] [--partial] [--fast-rmeta] [--verify <cmd>] [--sync-worktree] [--strict-clean-worktree] [-m <msg>]\n  \
           lunasense verify-mux --candidate <id>=<file.rs> [--candidate <id2>=<file2.rs> ...] [--metadata-only]\n  \
           lunasense mcp serve [--repo <git_dir>] [--index <in.lsidx>] [--branch main]\n  \
           lunasense bench [--tokens N]\n  \
           lunasense swarm-bench [--tokens N] [--queries Q] [--shards S] [--threads T]\n  \
           lunasense space-bench [--agents N]\n",
        env!("CARGO_PKG_VERSION")
    );
}

fn collect_source_files(p: &Path, out: &mut Vec<PathBuf>) {
    if p.is_file() {
        out.push(p.to_path_buf());
        return;
    }
    if let Ok(rd) = fs::read_dir(p) {
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for ep in entries {
            let name = ep.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with('.') || name == "target" || name == "node_modules" {
                continue;
            }
            if ep.is_dir() {
                collect_source_files(&ep, out);
            } else if let Some(ext) = ep.extension().and_then(|s| s.to_str()) {
                if matches!(
                    ext,
                    "rs" | "py"
                        | "ts"
                        | "tsx"
                        | "js"
                        | "sql"
                        | "go"
                        | "c"
                        | "h"
                        | "cpp"
                        | "json"
                        | "graphql"
                        | "proto"
                        | "toml"
                ) {
                    out.push(ep);
                }
            }
        }
    }
}

fn cmd_index(args: &[String]) -> Result<(), String> {
    let mut src_paths: Vec<PathBuf> = Vec::new();
    let mut out_path: Option<PathBuf> = None;
    let mut epoch: i64 = 0;
    let mut tier = VerificationTier::Verified;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("missing -o value")?));
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch value")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch integer")?;
            }
            "--tier" => {
                i += 1;
                tier = VerificationTier::from_label(args.get(i).ok_or("missing --tier value")?)
                    .ok_or("invalid --tier (use verified|corroborated|quarantined)")?;
            }
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            pos_arg => src_paths.push(PathBuf::from(pos_arg)),
        }
        i += 1;
    }

    if src_paths.is_empty() {
        return Err("missing <path> for `lunasense index`".to_string());
    }
    let out_file = out_path.unwrap_or_else(default_index_path);
    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }

    let mut files = Vec::new();
    for sp in &src_paths {
        collect_source_files(sp, &mut files);
    }
    if files.is_empty() {
        return Err("no supported source files found".to_string());
    }

    let mut raw_docs: Vec<(String, SpanMeta)> = Vec::new();
    let mut span_id = 1u64;
    for f in &files {
        if let Ok(content) = fs::read_to_string(f) {
            let mut block = String::new();
            for line in content.lines() {
                if line.trim().is_empty() {
                    if block.len() >= 1_600 {
                        raw_docs
                            .push((block.clone(), SpanMeta::new(span_id, epoch, i64::MAX, tier)));
                        span_id += 1;
                        block.clear();
                    }
                    continue;
                }
                block.push_str(line);
                block.push('\n');
            }
            if !block.trim().is_empty() {
                raw_docs.push((block, SpanMeta::new(span_id, epoch, i64::MAX, tier)));
                span_id += 1;
            }
        }
    }

    let t0 = Instant::now();
    let borrowed: Vec<(&str, SpanMeta)> = raw_docs.iter().map(|(s, m)| (s.as_str(), *m)).collect();
    let engine = LunasenseEngine::from_texts(&borrowed, GateConfig::default());
    let bytes = engine.to_lsidx_bytes();
    let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
    fs::write(&out_file, &bytes)
        .map_err(|e| format!("failed to write {}: {e}", out_file.display()))?;

    println!(
        "indexed files={} spans={} tokens={} size_kib={:.1} ({:.2} B/tok) build_ms={build_ms:.2} -> {}",
        files.len(),
        engine.index().num_spans(),
        engine.index().num_tokens(),
        bytes.len() as f64 / 1024.0,
        bytes.len() as f64 / (engine.index().num_tokens().max(1) as f64),
        out_file.display()
    );
    Ok(())
}

fn daemon_addr_token_filename(addr: &str) -> String {
    let normalized = addr
        .parse::<SocketAddr>()
        .map(|sa| sa.to_string())
        .unwrap_or_else(|_| addr.trim().to_string());
    let sanitized: String = normalized
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    format!("daemon_{sanitized}.token")
}

fn resolve_git_dir(repo_root: &Path) -> Option<PathBuf> {
    let out = process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--git-dir"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let git_dir = PathBuf::from(raw);
    if git_dir.is_absolute() {
        Some(git_dir)
    } else {
        Some(repo_root.join(git_dir))
    }
}

fn repo_daemon_token_file(repo_root: &Path, addr: &str) -> Option<PathBuf> {
    resolve_git_dir(repo_root).map(|gd| {
        gd.join("lunasense")
            .join("tokens")
            .join(daemon_addr_token_filename(addr))
    })
}

fn default_daemon_token_file(addr: &str) -> Option<PathBuf> {
    env::var_os("HOME").map(|h| {
        PathBuf::from(h)
            .join(".lunasense")
            .join("tokens")
            .join(daemon_addr_token_filename(addr))
    })
}

static TOK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn write_daemon_token_file(path: &Path, tok: &str) -> Result<(), String> {
    let seq = TOK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("failed to create token dir {}: {e}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod token dir {}: {e}", parent.display()))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".tok_tmp_{}_{}_{}", process::id(), nanos, seq));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed to create temp token file {}: {e}",
                    tmp_path.display()
                )
            })?;
        if let Err(e) = f.write_all(tok.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to write temp token file {}: {e}",
                tmp_path.display()
            ));
        }
        drop(f);
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to atomically rename token file {} -> {}: {e}",
                tmp_path.display(),
                path.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create token dir {}: {e}", parent.display()))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".tok_tmp_{}_{}_{}", process::id(), nanos, seq));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "failed to create temp token file {}: {e}",
                    tmp_path.display()
                )
            })?;
        if let Err(e) = f.write_all(tok.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to write temp token file {}: {e}",
                tmp_path.display()
            ));
        }
        drop(f);
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed to rename token file {} -> {}: {e}",
                tmp_path.display(),
                path.display()
            ));
        }
        Ok(())
    }
}

fn resolve_cli_daemon_token(
    explicit: Option<String>,
    addr: &str,
) -> Result<Option<String>, String> {
    if let Some(t) = explicit {
        let trimmed = t.trim().to_string();
        if trimmed.is_empty() {
            return Err("explicit `--auth-token` must not be empty".to_string());
        }
        return Ok(Some(trimmed));
    }
    if let Ok(env_tok) = env::var("LUNASENSE_DAEMON_TOKEN") {
        let trimmed = env_tok.trim().to_string();
        if trimmed.is_empty() {
            return Err("`LUNASENSE_DAEMON_TOKEN` must not be empty".to_string());
        }
        return Ok(Some(trimmed));
    }
    if let Some(local_git_tok) = repo_daemon_token_file(Path::new("."), addr) {
        if let Ok(raw) = fs::read_to_string(local_git_tok) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed));
            }
        }
    }
    if let Some(p) = default_daemon_token_file(addr) {
        if let Ok(raw) = fs::read_to_string(p) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed));
            }
        }
    }
    Ok(None)
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut index_path = default_index_path();
    let mut repo_dir: Option<PathBuf> = None;
    let mut branch = String::from("main");
    let mut addr = DEFAULT_DAEMON_ADDR.to_string();
    let mut allow_non_loopback = false;
    let mut explicit_token: Option<String> = None;
    let mut no_auth = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--index" | "-i" => {
                i += 1;
                index_path = PathBuf::from(args.get(i).ok_or("missing --index value")?);
            }
            "--repo" => {
                i += 1;
                repo_dir = Some(PathBuf::from(args.get(i).ok_or("missing --repo value")?));
            }
            "--branch" => {
                i += 1;
                branch = args.get(i).ok_or("missing --branch value")?.clone();
            }
            "--addr" => {
                i += 1;
                addr = args.get(i).ok_or("missing --addr value")?.clone();
            }
            "--auth-token" => {
                i += 1;
                explicit_token = Some(args.get(i).ok_or("missing --auth-token value")?.clone());
            }
            "--no-auth" => no_auth = true,
            "--allow-non-loopback" => allow_non_loopback = true,
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let engine = load_engine_from_file(&index_path)?;
    let server = if let Some(ref rp) = repo_dir {
        let sp = Arc::new(AgentGitSpace::open_or_init(rp, &branch)?);
        DaemonServer::bind_with_space(&addr, engine, index_path, sp, allow_non_loopback)?
    } else {
        DaemonServer::bind(&addr, engine, index_path, allow_non_loopback)?
    };
    if !no_auth && allow_non_loopback && !server.local_addr().ip().is_loopback() {
        return Err(
            "refusing to serve plaintext HTTP Bearer authentication on a non-loopback interface; omit `--allow-non-loopback` or bind to loopback"
                .to_string(),
        );
    }
    if !no_auth {
        let tok = if let Some(raw) = explicit_token {
            let t = raw.trim().to_string();
            if t.is_empty() {
                return Err("`--auth-token` must not be empty".to_string());
            }
            t
        } else if let Ok(env_raw) = env::var("LUNASENSE_DAEMON_TOKEN") {
            let t = env_raw.trim().to_string();
            if t.is_empty() {
                return Err("`LUNASENSE_DAEMON_TOKEN` must not be empty".to_string());
            }
            t
        } else {
            try_generate_daemon_auth_token()?
        };
        server.state().try_set_auth_token(Some(tok.clone()))?;
        let bound_addr = server.local_addr().to_string();
        if let Some(ref rp) = repo_dir {
            if let Some(repo_tok) = repo_daemon_token_file(rp, &bound_addr) {
                write_daemon_token_file(&repo_tok, &tok)?;
            }
        }
        if let Some(home_tok) = default_daemon_token_file(&bound_addr) {
            write_daemon_token_file(&home_tok, &tok)?;
        }
    } else {
        let bound_addr = server.local_addr().to_string();
        if let Some(ref rp) = repo_dir {
            if let Some(repo_tok) = repo_daemon_token_file(rp, &bound_addr) {
                let _ = fs::remove_file(repo_tok);
            }
        }
        if let Some(home_tok) = default_daemon_token_file(&bound_addr) {
            let _ = fs::remove_file(home_tok);
        }
    }
    server.run_blocking()
}

fn cmd_query(args: &[String]) -> Result<(), String> {
    let mut prefix: Option<String> = None;
    let mut prompt = String::new();
    let mut epoch: i64 = 0;
    let mut addr = DEFAULT_DAEMON_ADDR.to_string();
    let mut auth_tok: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--auth-token" => {
                i += 1;
                auth_tok = Some(args.get(i).ok_or("missing --auth-token value")?.clone());
            }
            "--prefix" => {
                i += 1;
                prefix = Some(args.get(i).ok_or("missing --prefix value")?.clone());
            }
            "--prompt" => {
                i += 1;
                prompt = args.get(i).ok_or("missing --prompt value")?.clone();
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch value")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch integer")?;
            }
            "--addr" => {
                i += 1;
                addr = args.get(i).ok_or("missing --addr value")?.clone();
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let pfx = prefix.ok_or("missing `--prefix <code_prefix>`")?;
    let req_json = format!(
        "{{\"prompt\":\"{}\",\"prefix\":\"{}\",\"epoch\":{epoch}}}",
        escape_json(&prompt),
        escape_json(&pfx)
    );
    let tok = resolve_cli_daemon_token(auth_tok, &addr)?;
    let (_, body) =
        send_daemon_request_with_token(&addr, "POST", "/draft", Some(&req_json), tok.as_deref())?;
    println!("{body}");
    Ok(())
}

fn cmd_augment(args: &[String]) -> Result<(), String> {
    let mut prefixes: Vec<String> = Vec::new();
    let mut prompt: Option<String> = None;
    let mut epoch: i64 = 0;
    let mut addr = DEFAULT_DAEMON_ADDR.to_string();
    let mut auth_tok: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--auth-token" => {
                i += 1;
                auth_tok = Some(args.get(i).ok_or("missing --auth-token value")?.clone());
            }
            "--prefix" => {
                i += 1;
                prefixes.push(args.get(i).ok_or("missing --prefix value")?.clone());
            }
            "--prompt" => {
                i += 1;
                prompt = Some(args.get(i).ok_or("missing --prompt value")?.clone());
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch value")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch integer")?;
            }
            "--addr" => {
                i += 1;
                addr = args.get(i).ok_or("missing --addr value")?.clone();
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let user_prompt = prompt.ok_or("missing `--prompt <user_prompt>`")?;
    let arr: Vec<String> = prefixes
        .iter()
        .map(|p| format!("\"{}\"", escape_json(p)))
        .collect();
    let req_json = format!(
        "{{\"prompt\":\"{}\",\"prefixes\":[{}],\"epoch\":{epoch}}}",
        escape_json(&user_prompt),
        arr.join(",")
    );
    let tok = resolve_cli_daemon_token(auth_tok, &addr)?;
    let (_, body) =
        send_daemon_request_with_token(&addr, "POST", "/augment", Some(&req_json), tok.as_deref())?;
    println!("{body}");
    Ok(())
}

fn cmd_reload(args: &[String]) -> Result<(), String> {
    let mut index_path = default_index_path();
    let mut addr = DEFAULT_DAEMON_ADDR.to_string();
    let mut auth_tok: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--auth-token" => {
                i += 1;
                auth_tok = Some(args.get(i).ok_or("missing --auth-token value")?.clone());
            }
            "--index" | "-i" => {
                i += 1;
                index_path = PathBuf::from(args.get(i).ok_or("missing --index value")?);
            }
            "--addr" => {
                i += 1;
                addr = args.get(i).ok_or("missing --addr value")?.clone();
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let req_json = format!(
        "{{\"index_path\":\"{}\"}}",
        escape_json(&index_path.display().to_string())
    );
    let tok = resolve_cli_daemon_token(auth_tok, &addr)?;
    let (_, body) =
        send_daemon_request_with_token(&addr, "POST", "/reload", Some(&req_json), tok.as_deref())?;
    println!("{body}");
    Ok(())
}

fn cmd_draft(args: &[String]) -> Result<(), String> {
    let mut index_path: Option<PathBuf> = None;
    let mut prefix: Option<String> = None;
    let mut prompt = String::new();
    let mut epoch: i64 = 0;
    let mut adaptive = false;
    let mut logit_margin: Option<f32> = None;
    let mut blast_files: usize = 0;
    let mut blast_symbols: usize = 0;
    let mut ewma_alpha: Option<f64> = None;
    let mut quarantine_patterns: Vec<String> = Vec::new();
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--index" | "-i" => {
                i += 1;
                index_path = Some(PathBuf::from(args.get(i).ok_or("missing --index value")?));
            }
            "--prefix" => {
                i += 1;
                prefix = Some(args.get(i).ok_or("missing --prefix value")?.clone());
            }
            "--prompt" => {
                i += 1;
                prompt = args.get(i).ok_or("missing --prompt value")?.clone();
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch value")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch integer")?;
            }
            "--adaptive" => adaptive = true,
            "--logit-margin" => {
                i += 1;
                let m = args
                    .get(i)
                    .ok_or("missing --logit-margin value")?
                    .parse::<f32>()
                    .map_err(|_| "invalid --logit-margin float")?;
                logit_margin = Some(m);
                adaptive = true;
            }
            "--blast-files" => {
                i += 1;
                blast_files = args
                    .get(i)
                    .ok_or("missing --blast-files value")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --blast-files integer")?;
                adaptive = true;
            }
            "--blast-symbols" => {
                i += 1;
                blast_symbols = args
                    .get(i)
                    .ok_or("missing --blast-symbols value")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --blast-symbols integer")?;
                adaptive = true;
            }
            "--ewma-alpha" => {
                i += 1;
                let a = args
                    .get(i)
                    .ok_or("missing --ewma-alpha value")?
                    .parse::<f64>()
                    .map_err(|_| "invalid --ewma-alpha float")?;
                ewma_alpha = Some(a);
                adaptive = true;
            }
            "--quarantine-pattern" => {
                i += 1;
                quarantine_patterns.push(
                    args.get(i)
                        .ok_or("missing --quarantine-pattern value")?
                        .clone(),
                );
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let idx_file = index_path.unwrap_or_else(default_index_path);
    let pfx = prefix.ok_or("missing `--prefix <code_prefix>`")?;
    let engine = load_engine_from_file(&idx_file)?;

    let mut bb = StigmergicBlackboard::new();
    for pat in &quarantine_patterns {
        let _ = bb.quarantine_pattern(pat, 2.5);
    }

    let t0 = Instant::now();
    let filter = EpochFilter::new(epoch);
    let (dec, adaptive_step) = if adaptive {
        let mut ctrl = AdaptiveMtpController::new();
        if blast_files > 0 || blast_symbols > 0 {
            ctrl.set_blast_context(blast_symbols, blast_files, false);
        }
        if let Some(a) = ewma_alpha {
            ctrl.set_ewma_alpha(a);
        }
        let (d, s) = engine.draft_for_prefix_adaptive(
            &prompt,
            &pfx,
            &filter,
            if quarantine_patterns.is_empty() {
                None
            } else {
                Some(&bb)
            },
            &mut ctrl,
            logit_margin,
        );
        (d, Some(s))
    } else {
        let mut d = engine.draft_for_prefix(&prompt, &pfx, &filter);
        if !quarantine_patterns.is_empty() {
            if let GateDecision::Fire {
                ref continuation, ..
            } = d
            {
                if bb.is_pattern_quarantined(&pfx, continuation, DEFAULT_BAN_ANTI_ETA) {
                    d = GateDecision::Passthrough {
                        reason: "suspect_pattern_quarantined",
                    };
                }
            }
        }
        (d, None)
    };
    let us = t0.elapsed().as_nanos() as f64 / 1000.0;
    let adaptive_suffix = adaptive_step
        .map(|s| format!(",\"adaptive\":{}", s.to_json_val().to_json_string()))
        .unwrap_or_default();

    match dec {
        GateDecision::Fire {
            continuation,
            full_reference,
            bayesian_lcb,
            matched_suffix_len,
            used_bpe_healing,
        } => {
            if as_json {
                println!(
                    "{{\"status\":\"fire\",\"latency_us\":{us:.2},\"bayesian_lcb\":{bayesian_lcb:.4},\"matched_suffix_len\":{matched_suffix_len},\"used_bpe_healing\":{used_bpe_healing},\"continuation\":\"{}\",\"full_reference\":\"{}\"{adaptive_suffix}}}",
                    escape_json(&continuation),
                    escape_json(&full_reference)
                );
            } else {
                println!(
                    "[FIRE {us:.2} µs | p_LCB={bayesian_lcb:.3} | suffix={matched_suffix_len} tok | healed={used_bpe_healing}]\n{full_reference}"
                );
            }
        }
        GateDecision::Passthrough { reason } => {
            if as_json {
                println!(
                    "{{\"status\":\"passthrough\",\"reason\":\"{reason}\",\"latency_us\":{us:.2}{adaptive_suffix}}}"
                );
            } else {
                println!("[PASSTHROUGH {us:.2} µs | reason={reason}]");
            }
        }
    }
    Ok(())
}

fn cmd_space(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "missing `space` action (init|status|setup|guide|crystallize|claim|submit|register-oracle|bind-oracle|abort|what-if|add-constraint|integrate)"
                .to_string(),
        );
    };
    let rest = &args[1..];

    let mut repo_dir = PathBuf::from(".");
    let mut branch = String::from("main");
    let mut bin_name = String::from("lunasense");
    let mut zero_shot = false;
    let mut force_agents_md = false;
    let mut as_json = false;
    let mut module_id: Option<String> = None;
    let mut agent_id: Option<String> = None;
    let mut sigs: Vec<String> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let mut mapped_files: Vec<(String, PathBuf)> = Vec::new();
    let mut imports: Vec<String> = Vec::new();
    let mut goal = String::from("Implement leased module");
    let mut token: Option<u64> = None;
    let mut message = String::new();
    let mut verify_cmd: Option<String> = None;
    let mut sync_wt = false;
    let mut partial_promote = false;
    let mut strict_clean_worktree = false;
    let mut slot_id: Option<String> = None;
    let mut placeholder = String::from("DEFERRED_ORACLE_SLOT");
    let mut oracle_value: Option<String> = None;
    let mut from_file: Option<PathBuf> = None;
    let mut change_spec: Option<String> = None;
    let mut constraint_stmt: Option<String> = None;
    let mut budget_tokens: usize = 250;

    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--repo" => {
                i += 1;
                repo_dir = PathBuf::from(rest.get(i).ok_or("missing --repo")?);
            }
            "--branch" => {
                i += 1;
                branch = rest.get(i).ok_or("missing --branch")?.clone();
            }
            "--bin" => {
                i += 1;
                bin_name = rest.get(i).ok_or("missing --bin")?.clone();
            }
            "--module" => {
                i += 1;
                module_id = Some(rest.get(i).ok_or("missing --module")?.clone());
            }
            "--agent" => {
                i += 1;
                agent_id = Some(rest.get(i).ok_or("missing --agent")?.clone());
            }
            "--sig" => {
                i += 1;
                sigs.push(rest.get(i).ok_or("missing --sig")?.clone());
            }
            "--path" | "--file" => {
                i += 1;
                paths.push(rest.get(i).ok_or("missing --path/--file")?.clone());
            }
            "--map" => {
                i += 1;
                let spec = rest.get(i).ok_or("missing --map <rel_path>=<src_file>")?;
                let (rel, ext_src) = spec
                    .split_once('=')
                    .ok_or("invalid --map format (expected `<rel_path>=<src_file>`)")?;
                if rel.trim().is_empty() || ext_src.trim().is_empty() {
                    return Err("invalid --map format (empty path or source file)".to_string());
                }
                mapped_files.push((rel.trim().to_string(), PathBuf::from(ext_src.trim())));
            }
            "--slot" => {
                i += 1;
                slot_id = Some(rest.get(i).ok_or("missing --slot")?.clone());
            }
            "--placeholder" => {
                i += 1;
                placeholder = rest.get(i).ok_or("missing --placeholder")?.clone();
            }
            "--value" => {
                i += 1;
                oracle_value = Some(rest.get(i).ok_or("missing --value")?.clone());
            }
            "--from-file" => {
                i += 1;
                from_file = Some(PathBuf::from(rest.get(i).ok_or("missing --from-file")?));
            }
            "--change" => {
                i += 1;
                change_spec = Some(rest.get(i).ok_or("missing --change")?.clone());
            }
            "--statement" | "--constraint" => {
                i += 1;
                constraint_stmt = Some(rest.get(i).ok_or("missing --statement")?.clone());
            }
            "--budget" => {
                i += 1;
                budget_tokens = rest
                    .get(i)
                    .ok_or("missing --budget")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --budget")?;
            }
            "--import" => {
                i += 1;
                imports.push(rest.get(i).ok_or("missing --import")?.clone());
            }
            "--goal" => {
                i += 1;
                goal = rest.get(i).ok_or("missing --goal")?.clone();
            }
            "--token" => {
                i += 1;
                token = Some(
                    rest.get(i)
                        .ok_or("missing --token")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --token")?,
                );
            }
            "-m" | "--message" => {
                i += 1;
                message = rest.get(i).ok_or("missing -m value")?.clone();
            }
            "--verify" => {
                i += 1;
                verify_cmd = Some(rest.get(i).ok_or("missing --verify")?.clone());
            }
            "--sync-worktree" => sync_wt = true,
            "--zero-shot" => zero_shot = true,
            "--force-agents-md" => force_agents_md = true,
            "--json" => as_json = true,
            "--partial" => partial_promote = true,
            "--strict-clean-worktree" => strict_clean_worktree = true,
            other => return Err(format!("unknown `space {sub}` option `{other}`")),
        }
        i += 1;
    }

    match sub {
        "init" | "status" => {
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            if sub == "init" {
                space.flush_state()?;
            }
            println!("{}", space.status_json().to_json_string());
            Ok(())
        }
        "guide" => {
            let instr = zero_shot_orchestration_instructions();
            if as_json {
                println!(
                    "{{\"ok\":true,\"instructions\":\"{}\",\"agh_compat_state_ref\":\"{}\"}}",
                    escape_json(instr),
                    escape_json(AGH_COMPAT_STATE_REF)
                );
            } else {
                println!("{instr}");
            }
            Ok(())
        }
        "setup" => {
            let _ = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let written = write_agent_mcp_configs(&repo_dir, &bin_name)?;
            for p in written {
                println!("configured: {}", p.display());
            }
            if zero_shot {
                let abs_repo = fs::canonicalize(&repo_dir).unwrap_or_else(|_| repo_dir.clone());
                let repo_name = abs_repo
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("repository");
                let agents_md_path = repo_dir.join("AGENTS.md");
                let agents_md_written = if !agents_md_path.exists() || force_agents_md {
                    let content = render_zero_shot_agents_md(repo_name, &bin_name);
                    fs::write(&agents_md_path, content)
                        .map_err(|e| format!("failed to write AGENTS.md: {e}"))?;
                    println!("configured: {}", agents_md_path.display());
                    true
                } else {
                    println!(
                        "skipped existing: {} (pass --force-agents-md to overwrite)",
                        agents_md_path.display()
                    );
                    false
                };
                let claude_md_path = repo_dir.join("CLAUDE.md");
                let claude_md_written = if !claude_md_path.exists() || force_agents_md {
                    let content = render_zero_shot_claude_md(repo_name, &bin_name);
                    fs::write(&claude_md_path, content)
                        .map_err(|e| format!("failed to write CLAUDE.md: {e}"))?;
                    println!("configured: {}", claude_md_path.display());
                    true
                } else {
                    println!(
                        "skipped existing: {} (pass --force-agents-md to overwrite)",
                        claude_md_path.display()
                    );
                    false
                };
                println!(
                    "{{\"ok\":true,\"agents_md\":\"{}\",\"agents_md_written\":{},\"claude_md\":\"{}\",\"claude_md_written\":{}}}",
                    escape_json(&agents_md_path.display().to_string()),
                    agents_md_written,
                    escape_json(&claude_md_path.display().to_string()),
                    claude_md_written
                );
            }
            Ok(())
        }
        "crystallize" => {
            let mid = module_id.ok_or("missing `--module <id>`")?;
            if sigs.is_empty() {
                return Err("missing `--sig <signature>`".to_string());
            }
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let crystallized = space.atomic_mutate_and_flush(|sp| {
                let mut out = Vec::with_capacity(sigs.len());
                for s in &sigs {
                    out.push(sp.crystallize_contract(&mid, s)?);
                }
                Ok(out)
            })?;
            for c in crystallized {
                println!(
                    "{{\"ok\":true,\"module_id\":\"{}\",\"symbol\":\"{}\",\"signature\":\"{}\"}}",
                    escape_json(&c.module_id),
                    escape_json(&c.symbol),
                    escape_json(&c.signature)
                );
            }
            Ok(())
        }
        "claim" => {
            let aid = agent_id.ok_or("missing `--agent <id>`")?;
            let mid = module_id.ok_or("missing `--module <id>`")?;
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let focus = space.atomic_mutate_and_flush(|sp| {
                sp.claim_and_focus(&aid, &mid, &goal, paths, Vec::new(), imports)
                    .map_err(|c| c.to_string())
            })?;
            println!(
                "{{\"ok\":true,\"fencing_token\":{},\"wave_id\":{},\"base_commit\":\"{}\",\"rendered_prompt\":\"{}\"}}",
                focus.fencing_token,
                focus.wave_id,
                escape_json(&focus.base_commit),
                escape_json(&focus.rendered_prompt)
            );
            Ok(())
        }
        "submit" => {
            let aid = agent_id.ok_or("missing `--agent <id>`")?;
            let tok = token.ok_or("missing `--token <N>`")?;
            if paths.is_empty() && mapped_files.is_empty() {
                return Err(
                    "missing `--file <rel_path>` or `--map <rel_path>=<src_file>`".to_string(),
                );
            }
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let mut artifacts = Vec::with_capacity(paths.len() + mapped_files.len());
            for rel in &paths {
                let disk_path = repo_dir.join(rel);
                let content = fs::read_to_string(&disk_path)
                    .map_err(|e| format!("failed to read {}: {e}", disk_path.display()))?;
                artifacts.push(FileArtifact {
                    path: rel.clone(),
                    content,
                });
            }
            for (rel, ext_path) in &mapped_files {
                let content = fs::read_to_string(ext_path).map_err(|e| {
                    format!("failed to read mapped source {}: {e}", ext_path.display())
                })?;
                artifacts.push(FileArtifact {
                    path: rel.clone(),
                    content,
                });
            }
            let receipt = space.atomic_mutate_and_flush(|sp| {
                sp.submit_worker_changes(&aid, tok, &artifacts, &message)
            })?;
            println!(
                "{{\"ok\":true,\"git_ref\":\"{}\",\"commit_oid\":\"{}\",\"files_staged\":{}}}",
                escape_json(&receipt.git_ref),
                escape_json(&receipt.commit_oid),
                receipt.files_staged
            );
            Ok(())
        }
        "register-oracle" => {
            let sid = slot_id.ok_or("missing `--slot <id>`")?;
            let mid = module_id.ok_or("missing `--module <id>`")?;
            let target = paths
                .first()
                .ok_or("missing `--path <rel_path>` for oracle target file")?;
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let slot = space.atomic_mutate_and_flush(|sp| {
                sp.register_oracle_slot(&sid, &mid, target, &placeholder)
            })?;
            println!(
                "{{\"ok\":true,\"slot_id\":\"{}\",\"module_id\":\"{}\",\"target_path\":\"{}\",\"placeholder\":\"{}\",\"holder_agent_id\":\"{}\",\"fencing_token\":{}}}",
                escape_json(&slot.slot_id),
                escape_json(&slot.module_id),
                escape_json(&slot.target_path),
                escape_json(&slot.placeholder),
                escape_json(&slot.holder_agent_id),
                slot.fencing_token
            );
            Ok(())
        }
        "bind-oracle" => {
            let sid = slot_id.ok_or("missing `--slot <id>`")?;
            let override_content = match &from_file {
                Some(p) => Some(
                    fs::read_to_string(p)
                        .map_err(|e| format!("failed to read {}: {e}", p.display()))?,
                ),
                None => None,
            };
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let receipt = space.atomic_mutate_and_flush(|sp| {
                sp.bind_oracle_slot(&sid, oracle_value.as_deref(), override_content.as_deref())
            })?;
            println!(
                "{{\"ok\":true,\"slot_id\":\"{}\",\"git_ref\":\"{}\",\"commit_oid\":\"{}\",\"files_staged\":{}}}",
                escape_json(&sid),
                escape_json(&receipt.git_ref),
                escape_json(&receipt.commit_oid),
                receipt.files_staged
            );
            Ok(())
        }
        "abort" => {
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let aborted = space.atomic_mutate_and_flush(|sp| {
                if let Some(sid) = &slot_id {
                    sp.abort_oracle_slot(sid)
                } else if let Some(aid) = &agent_id {
                    sp.abort_worker(aid)
                } else {
                    Err("missing `--agent <id>` or `--slot <id>` for `space abort`".to_string())
                }
            })?;
            println!("{{\"ok\":true,\"aborted\":{aborted}}}");
            Ok(())
        }
        "what-if" => {
            let raw_change = change_spec.ok_or("missing `--change <sig:sym=new_sig|expr>`")?;
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let cfg = WhatIfConfig {
                budget_tokens,
                ..WhatIfConfig::default()
            };
            let change = HypotheticalChange::parse_cli_change(&raw_change);
            let report = space.evaluate_what_if(&change, &cfg)?;
            println!("{}", report.to_json_val().to_json_string());
            Ok(())
        }
        "add-constraint" => {
            let stmt = constraint_stmt.ok_or("missing `--statement <expr>`")?;
            let mid = module_id.unwrap_or_else(|| "global".to_string());
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let count =
                space.atomic_mutate_and_flush(|sp| sp.register_spec_constraint(&mid, &stmt))?;
            println!("{{\"ok\":true,\"constraints_count\":{count}}}");
            Ok(())
        }
        "integrate" => {
            let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
            let rep = space.integrate_wave_full(
                verify_cmd.as_deref(),
                sync_wt,
                partial_promote,
                strict_clean_worktree,
            )?;
            println!(
                "{{\"ok\":{},\"passed\":{},\"partial_promotion\":{},\"semantic_short_circuit\":{},\"wave_id\":{},\"promoted_commit_oid\":{},\"elapsed_ms\":{:.2},\"diagnostic\":\"{}\"}}",
                rep.passed,
                rep.passed,
                rep.partial_promotion,
                rep.semantic_short_circuit,
                rep.wave_id,
                match &rep.promoted_commit_oid {
                    Some(oid) => format!("\"{}\"", escape_json(oid)),
                    None => "null".to_string(),
                },
                rep.elapsed_ms,
                escape_json(&rep.diagnostic)
            );
            if !rep.passed {
                return Err("wave verification gate failed (target branch unchanged)".to_string());
            }
            Ok(())
        }
        other => Err(format!("unknown `space` action `{other}`")),
    }
}

fn cmd_mcp(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err("usage: `lunasense mcp serve [--repo <dir>] [--index <in.lsidx>]`".to_string());
    };
    if sub != "serve" {
        return Err(format!(
            "unknown `mcp` subcommand `{sub}` (expected `serve`)"
        ));
    }
    let mut repo_dir = PathBuf::from(".");
    let mut branch = String::from("main");
    let mut index_path: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                i += 1;
                repo_dir = PathBuf::from(args.get(i).ok_or("missing --repo")?);
            }
            "--branch" => {
                i += 1;
                branch = args.get(i).ok_or("missing --branch")?.clone();
            }
            "--index" | "-i" => {
                i += 1;
                index_path = Some(PathBuf::from(args.get(i).ok_or("missing --index")?));
            }
            other => return Err(format!("unknown `mcp serve` option `{other}`")),
        }
        i += 1;
    }

    let space = Arc::new(AgentGitSpace::open_or_init(&repo_dir, &branch)?);
    let eng_opt = match index_path {
        Some(p) => Some(Arc::new(RwLock::new(load_engine_from_file(&p)?))),
        None => {
            let def = repo_dir.join("repo.lsidx");
            if def.is_file() {
                load_engine_from_file(&def)
                    .ok()
                    .map(|e| Arc::new(RwLock::new(e)))
            } else {
                None
            }
        }
    };
    let server = McpServer::new(space, eng_opt);
    let stdin = io::stdin();
    let stdout = io::stdout();
    server.run_stdio(BufReader::new(stdin.lock()), stdout.lock())
}

fn cmd_space_bench(args: &[String]) -> Result<(), String> {
    let mut agents = 8usize;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--agents" => {
                i += 1;
                agents = args
                    .get(i)
                    .ok_or("missing --agents")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --agents")?;
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }
    let rep = benchmark_space_vs_worktrees(agents)?;
    println!(
        "{{\"baseline_files\":{},\"agents\":{},\"worktree_seq_ms\":{:.2},\"space_parallel_ms\":{:.2},\"speedup_x\":{:.2},\"promoted_commit\":\"{}\"}}",
        rep.baseline_files,
        rep.agents,
        rep.worktree_seq_ms,
        rep.space_parallel_ms,
        rep.speedup_x,
        escape_json(&rep.promoted_commit)
    );
    Ok(())
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let mut target_tokens = 200_000usize;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--tokens" {
            i += 1;
            target_tokens = args
                .get(i)
                .ok_or("missing --tokens value")?
                .parse::<usize>()
                .map_err(|_| "invalid --tokens integer")?;
        } else {
            return Err(format!("unknown option `{}`", args[i]));
        }
        i += 1;
    }

    let mut docs = Vec::new();
    let mut sid = 1u64;
    while docs.len() * 32 < target_tokens {
        let k = sid % 512;
        docs.push((
            format!(
                "pub fn process_pipeline_stage_{k}(stream_id: u64, payload_q15: &[i16], strict_crc: bool) -> Result<StageReceipt, PipelineError> {{\n    verify_frame_crc(stream_id, payload_q15, strict_crc)\n}}\n"
            ),
            SpanMeta::active_verified(sid),
        ));
        sid += 1;
    }

    let t_build = Instant::now();
    let borrowed: Vec<(&str, SpanMeta)> = docs.iter().map(|(s, m)| (s.as_str(), *m)).collect();
    let engine = LunasenseEngine::from_texts(&borrowed, GateConfig::default());
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
    let bytes = engine.to_lsidx_bytes();

    let filter = EpochFilter::new(0);
    let mut latencies_us = Vec::with_capacity(1000);
    for q in 0..1000usize {
        let probe = format!("pub fn process_pipeline_stage_{}(stream_id: u6", q % 512);
        let t0 = Instant::now();
        let dec = engine.draft_for_prefix("Implement pipeline caller", &probe, &filter);
        let us = t0.elapsed().as_nanos() as f64 / 1000.0;
        assert!(matches!(dec, GateDecision::Fire { .. }));
        latencies_us.push(us);
    }
    latencies_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = latencies_us[500];
    let p95 = latencies_us[950];

    println!(
        "{{\"tokens\":{},\"spans\":{},\"lsidx_mib\":{:.2},\"bytes_per_token\":{:.2},\"build_ms\":{build_ms:.2},\"query_p50_us\":{p50:.2},\"query_p95_us\":{p95:.2}}}",
        engine.index().num_tokens(),
        engine.index().num_spans(),
        bytes.len() as f64 / (1024.0 * 1024.0),
        bytes.len() as f64 / (engine.index().num_tokens().max(1) as f64)
    );
    Ok(())
}

fn cmd_swarm_bench(args: &[String]) -> Result<(), String> {
    let mut target_tokens = 250_000usize;
    let mut total_queries = 100_000usize;
    let mut num_shards = 8usize;
    let mut num_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--tokens" => {
                i += 1;
                target_tokens = args
                    .get(i)
                    .ok_or("missing --tokens")?
                    .parse()
                    .map_err(|_| "invalid --tokens")?;
            }
            "--queries" => {
                i += 1;
                total_queries = args
                    .get(i)
                    .ok_or("missing --queries")?
                    .parse()
                    .map_err(|_| "invalid --queries")?;
            }
            "--shards" => {
                i += 1;
                num_shards = args
                    .get(i)
                    .ok_or("missing --shards")?
                    .parse()
                    .map_err(|_| "invalid --shards")?;
            }
            "--threads" => {
                i += 1;
                num_threads = args
                    .get(i)
                    .ok_or("missing --threads")?
                    .parse()
                    .map_err(|_| "invalid --threads")?;
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let mut docs = Vec::new();
    let mut sid = 1u64;
    while docs.len() * 35 < target_tokens {
        let k = sid % 256;
        if sid % 3 == 0 {
            docs.push((
                format!(
                    "pub fn execute_swarm_stage_{k}(ctx: &LegacyCtx, dry_run: bool) -> Result<u64, LegacyErr>;\n"
                ),
                SpanMeta::new(sid, 0, 5, VerificationTier::Verified),
            ));
        } else if sid % 5 == 0 {
            docs.push((
                format!(
                    "pub fn execute_swarm_stage_{k}(ctx: &UntrustedCtx) -> Result<u64, LegacyErr>;\n"
                ),
                SpanMeta::quarantined(sid),
            ));
        } else {
            docs.push((
                format!(
                    "pub fn execute_swarm_stage_{k}(endpoint: &str, lease_epoch: i64, strict_quorum: bool) -> Result<StageReceipt, SwarmErr>;\n"
                ),
                SpanMeta::new(sid, 5, i64::MAX, VerificationTier::Verified),
            ));
        }
        sid += 1;
    }
    let borrowed: Vec<(&str, SpanMeta)> = docs.iter().map(|(s, m)| (s.as_str(), *m)).collect();

    let probe_strings: Vec<String> = (0..total_queries)
        .map(|q| format!("pub fn execute_swarm_stage_{}(endpoint: &", q % 256))
        .collect();
    let query_pairs: Vec<(&str, &str)> = probe_strings
        .iter()
        .map(|p| ("Implement swarm pipeline caller", p.as_str()))
        .collect();

    let t_mono_build = Instant::now();
    let mono_engine = LunasenseEngine::from_texts(&borrowed, GateConfig::default());
    let mono_build_ms = t_mono_build.elapsed().as_secs_f64() * 1000.0;
    let filter = EpochFilter::new(5);

    let t_mono_run = Instant::now();
    let mut mono_fires = 0usize;
    for &(prompt, pfx) in &query_pairs {
        if matches!(
            mono_engine.draft_for_prefix(prompt, pfx, &filter),
            GateDecision::Fire { .. }
        ) {
            mono_fires += 1;
        }
    }
    let mono_total_ms = t_mono_run.elapsed().as_secs_f64() * 1000.0;

    let swarm_cfg = SwarmConfig {
        worker_threads: num_threads.max(1),
        ..SwarmConfig::default()
    };
    let t_swarm_build = Instant::now();
    let swarm = SwarmCoordinator::from_sharded_texts(&borrowed, num_shards, swarm_cfg);
    let swarm_build_ms = t_swarm_build.elapsed().as_secs_f64() * 1000.0;

    let t_swarm_cold = Instant::now();
    let cold_out = swarm.batch_forage_compact(&query_pairs, 5);
    let swarm_cold_ms = t_swarm_cold.elapsed().as_secs_f64() * 1000.0;
    let swarm_cold_fires = cold_out
        .iter()
        .filter(|d| matches!(d, lunasense::CompactForageHit::CrystalId(_)))
        .count();

    let t_swarm_hot = Instant::now();
    let hot_out = swarm.batch_forage_compact(&query_pairs, 5);
    let swarm_hot_ms = t_swarm_hot.elapsed().as_secs_f64() * 1000.0;
    let swarm_hot_fires = hot_out
        .iter()
        .filter(|d| matches!(d, lunasense::CompactForageHit::CrystalId(_)))
        .count();

    let cold_speedup = mono_total_ms / swarm_cold_ms.max(0.000_1);
    let hot_speedup = mono_total_ms / swarm_hot_ms.max(0.000_1);
    let build_speedup = mono_build_ms / swarm_build_ms.max(0.000_1);

    println!(
        "{{\"tokens\":{},\"spans\":{},\"queries\":{total_queries},\"shards\":{num_shards},\"threads\":{},\
          \"mono_build_ms\":{mono_build_ms:.2},\"swarm_build_ms\":{swarm_build_ms:.2},\"build_speedup\":{build_speedup:.2},\
          \"mono_query_ms\":{mono_total_ms:.3},\"swarm_cold_ms\":{swarm_cold_ms:.3},\"swarm_hot_ms\":{swarm_hot_ms:.3},\
          \"cold_speedup_x\":{cold_speedup:.2},\"hot_crystallized_speedup_x\":{hot_speedup:.2},\
          \"mono_fires\":{mono_fires},\"swarm_cold_fires\":{swarm_cold_fires},\"swarm_hot_fires\":{swarm_hot_fires}}}",
        swarm.total_tokens(),
        swarm.total_spans(),
        num_threads.max(1)
    );
    Ok(())
}

fn cmd_graft(args: &[String]) -> Result<(), String> {
    let mut index_path: Option<PathBuf> = None;
    let mut bvocab_path: Option<PathBuf> = None;
    let mut prefix: Option<String> = None;
    let mut prompt = String::new();
    let mut epoch: i64 = 0;
    let mut mtp_specs: Vec<String> = Vec::new();
    let mut adaptive = false;
    let mut logit_margin: Option<f32> = None;
    let mut blast_files: usize = 0;
    let mut blast_symbols: usize = 0;
    let mut ewma_alpha: Option<f64> = None;
    let mut quarantine_patterns: Vec<String> = Vec::new();
    let mut as_json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--index" | "-i" => {
                i += 1;
                index_path = Some(PathBuf::from(args.get(i).ok_or("missing --index value")?));
            }
            "--bvocab" => {
                i += 1;
                bvocab_path = Some(PathBuf::from(args.get(i).ok_or("missing --bvocab value")?));
            }
            "--prefix" => {
                i += 1;
                prefix = Some(args.get(i).ok_or("missing --prefix value")?.clone());
            }
            "--prompt" => {
                i += 1;
                prompt = args.get(i).ok_or("missing --prompt value")?.clone();
            }
            "--mtp" => {
                i += 1;
                mtp_specs.push(args.get(i).ok_or("missing --mtp value")?.clone());
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch value")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch integer")?;
            }
            "--adaptive" => adaptive = true,
            "--logit-margin" => {
                i += 1;
                let m = args
                    .get(i)
                    .ok_or("missing --logit-margin value")?
                    .parse::<f32>()
                    .map_err(|_| "invalid --logit-margin float")?;
                logit_margin = Some(m);
                adaptive = true;
            }
            "--blast-files" => {
                i += 1;
                blast_files = args
                    .get(i)
                    .ok_or("missing --blast-files value")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --blast-files integer")?;
                adaptive = true;
            }
            "--blast-symbols" => {
                i += 1;
                blast_symbols = args
                    .get(i)
                    .ok_or("missing --blast-symbols value")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --blast-symbols integer")?;
                adaptive = true;
            }
            "--ewma-alpha" => {
                i += 1;
                let a = args
                    .get(i)
                    .ok_or("missing --ewma-alpha value")?
                    .parse::<f64>()
                    .map_err(|_| "invalid --ewma-alpha float")?;
                ewma_alpha = Some(a);
                adaptive = true;
            }
            "--quarantine-pattern" => {
                i += 1;
                quarantine_patterns.push(
                    args.get(i)
                        .ok_or("missing --quarantine-pattern value")?
                        .clone(),
                );
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let idx_file = index_path.unwrap_or_else(default_index_path);
    let pfx = prefix.ok_or("missing `--prefix <code_prefix>`")?;
    if let Some(bv_file) = bvocab_path {
        let bv_bytes =
            fs::read(&bv_file).map_err(|e| format!("failed to read {}: {e}", bv_file.display()))?;
        let _ = BvocabTokenizer::from_bvocab_bytes(&bv_bytes)
            .map_err(|e| format!("invalid .bvocab {}: {e}", bv_file.display()))?;
    }

    let engine = load_engine_from_file(&idx_file)?;
    let prefix_tokens = engine.tokenizer().encode(&pfx);
    let mut mtp_branches = Vec::with_capacity(mtp_specs.len());
    for spec in &mtp_specs {
        mtp_branches.push(MtpLookaheadBranch::parse_cli_spec(spec)?);
    }

    let mut bb = StigmergicBlackboard::new();
    for pat in &quarantine_patterns {
        let _ = bb.quarantine_pattern(pat, 2.5);
    }
    let bb_opt = if quarantine_patterns.is_empty() {
        None
    } else {
        Some(&bb)
    };

    let t0 = Instant::now();
    let filter = EpochFilter::new(epoch);
    let mut tree = GraftedDraftTree::empty();
    let adaptive_step = if adaptive {
        let mut ctrl = AdaptiveMtpController::new();
        if blast_files > 0 || blast_symbols > 0 {
            ctrl.set_blast_context(blast_symbols, blast_files, false);
        }
        if let Some(a) = ewma_alpha {
            ctrl.set_ewma_alpha(a);
        }
        Some(engine.graft_for_prefix_adaptive(
            &prompt,
            &pfx,
            &prefix_tokens,
            &mtp_branches,
            &filter,
            bb_opt,
            &mut ctrl,
            logit_margin,
            &mut tree,
        ))
    } else {
        engine.graft_for_prefix(
            &prompt,
            &prefix_tokens,
            &mtp_branches,
            &filter,
            bb_opt,
            &MtpGraftConfig::default(),
            &mut tree,
        );
        None
    };
    let us = t0.elapsed().as_nanos() as f64 / 1000.0;

    let mut fields = vec![
        ("ok".to_string(), lunasense::JsonVal::Bool(true)),
        ("latency_us".to_string(), lunasense::JsonVal::Num(us)),
        ("tree".to_string(), tree.to_json_val()),
    ];
    if let Some(step) = adaptive_step {
        fields.push(("adaptive".to_string(), step.to_json_val()));
    }
    let out = lunasense::JsonVal::Obj(fields);
    if as_json {
        println!("{}", out.to_json_string());
    } else if let Some(step) = adaptive_step {
        println!(
            "[GRAFT {us:.2} µs | regime={} | gamma={} | nodes={} | max_depth={} | direct_sfx={} | mtp_seed={} | healed_graft={}]",
            step.regime.as_str(),
            step.recommended_gamma,
            tree.len(),
            tree.max_depth_reached,
            tree.direct_matched_suffix_len,
            tree.mtp_seed_nodes,
            tree.grafted_lookahead_nodes
        );
    } else {
        println!(
            "[GRAFT {us:.2} µs | nodes={} | max_depth={} | direct_sfx={} | mtp_seed={} | healed_graft={}]",
            tree.len(),
            tree.max_depth_reached,
            tree.direct_matched_suffix_len,
            tree.mtp_seed_nodes,
            tree.grafted_lookahead_nodes
        );
    }
    Ok(())
}

fn cmd_dfa_mask(args: &[String]) -> Result<(), String> {
    let mut repo_dir = PathBuf::from(".");
    let mut branch = String::from("main");
    let mut index_path: Option<PathBuf> = None;
    let mut bvocab_path: Option<PathBuf> = None;
    let mut agent_id: Option<String> = None;
    let mut state = ContractDfaState::FreeBody;
    let mut recent = String::new();
    let mut prompt = String::new();
    let mut epoch: i64 = 0;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                i += 1;
                repo_dir = PathBuf::from(args.get(i).ok_or("missing --repo")?);
            }
            "--branch" => {
                i += 1;
                branch = args.get(i).ok_or("missing --branch")?.clone();
            }
            "--index" | "-i" => {
                i += 1;
                index_path = Some(PathBuf::from(args.get(i).ok_or("missing --index")?));
            }
            "--bvocab" => {
                i += 1;
                bvocab_path = Some(PathBuf::from(args.get(i).ok_or("missing --bvocab")?));
            }
            "--agent" => {
                i += 1;
                agent_id = Some(args.get(i).ok_or("missing --agent")?.clone());
            }
            "--state" => {
                i += 1;
                let s = args.get(i).ok_or("missing --state")?;
                state = ContractDfaState::from_label(s)
                    .ok_or("invalid --state (use free|owned|neighbor|literal)")?;
            }
            "--recent" => {
                i += 1;
                recent = args.get(i).ok_or("missing --recent")?.clone();
            }
            "--prompt" => {
                i += 1;
                prompt = args.get(i).ok_or("missing --prompt")?.clone();
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or("missing --epoch")?
                    .parse::<i64>()
                    .map_err(|_| "invalid --epoch")?;
            }
            other => return Err(format!("unknown option `{other}`")),
        }
        i += 1;
    }

    let aid = agent_id.ok_or("missing `--agent <id>`")?;
    let space = AgentGitSpace::open_or_init(&repo_dir, &branch)?;
    let t0 = Instant::now();

    let (allowed, quarantined) = if let Some(bv_file) = bvocab_path {
        let bv_bytes =
            fs::read(&bv_file).map_err(|e| format!("failed to read {}: {e}", bv_file.display()))?;
        let bvocab = BvocabTokenizer::from_bvocab_bytes(&bv_bytes)
            .map_err(|e| format!("invalid .bvocab {}: {e}", bv_file.display()))?;
        let recent_toks = if recent.is_empty() {
            Vec::new()
        } else {
            bvocab.encode(&recent)
        };
        let dfa = space.compile_agent_dfa(
            &aid,
            &bvocab,
            bvocab.vocab_size().clamp(256, VOCAB_200K_SIZE),
            None,
            epoch,
        )?;
        let mut mask = VocabBitmask200k::new_empty();
        dfa.compute_allowed_vocab_bitmask(&prompt, state, &recent_toks, &mut mask);
        (mask.count_allowed(), dfa.quarantined_token_count())
    } else if let Some(idx_file) = index_path {
        let engine = load_engine_from_file(&idx_file)?;
        let recent_toks = if recent.is_empty() {
            Vec::new()
        } else {
            engine.tokenizer().encode(&recent)
        };
        let dfa = space.compile_agent_dfa(
            &aid,
            engine.tokenizer(),
            engine.tokenizer().vocab_size().clamp(256, VOCAB_200K_SIZE),
            Some(&engine),
            epoch,
        )?;
        let mut mask = VocabBitmask200k::new_empty();
        dfa.compute_allowed_vocab_bitmask(&prompt, state, &recent_toks, &mut mask);
        (mask.count_allowed(), dfa.quarantined_token_count())
    } else {
        let tok = SubwordTokenizer::new();
        let recent_toks = if recent.is_empty() {
            Vec::new()
        } else {
            tok.encode(&recent)
        };
        let dfa = space.compile_agent_dfa(&aid, &tok, tok.vocab_size().max(512), None, epoch)?;
        let mut mask = VocabBitmask200k::new_empty();
        dfa.compute_allowed_vocab_bitmask(&prompt, state, &recent_toks, &mut mask);
        (mask.count_allowed(), dfa.quarantined_token_count())
    };

    let us = t0.elapsed().as_nanos() as f64 / 1000.0;
    println!(
        "{{\"ok\":true,\"latency_us\":{us:.2},\"allowed_count\":{allowed},\"quarantined_count\":{quarantined}}}"
    );
    Ok(())
}

fn cmd_verify_mux(args: &[String]) -> Result<(), String> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    let mut run_tests = true;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--candidate" | "-c" => {
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or("missing `--candidate <id>=<file.rs>` value")?;
                let (cid, fpath) = spec
                    .split_once('=')
                    .ok_or("invalid `--candidate` format (expected `<id>=<file.rs>`)")?;
                if cid.trim().is_empty() || fpath.trim().is_empty() {
                    return Err("empty candidate id or file path".to_string());
                }
                let src = fs::read_to_string(fpath.trim())
                    .map_err(|e| format!("failed to read `{fpath}`: {e}"))?;
                candidates.push((cid.trim().to_string(), src));
            }
            "--metadata-only" => run_tests = false,
            other => return Err(format!("unknown `verify-mux` option `{other}`")),
        }
        i += 1;
    }
    if candidates.is_empty() {
        return Err("provide at least one `--candidate <id>=<file.rs>`".to_string());
    }
    let rep = verify_multiplexed_rust_candidates(&candidates, run_tests)?;
    let passed_json: Vec<String> = rep
        .passed_candidates
        .iter()
        .map(|s| format!("\"{}\"", escape_json(s)))
        .collect();
    let rej_json: Vec<String> = rep
        .rejected_candidates
        .iter()
        .map(|(id, diag)| {
            format!(
                "{{\"id\":\"{}\",\"diagnostic\":\"{}\"}}",
                escape_json(id),
                escape_json(diag)
            )
        })
        .collect();
    println!(
        "{{\"ok\":true,\"passed_count\":{},\"rejected_count\":{},\"rustc_invocations\":{},\"elapsed_ms\":{:.2},\"passed_candidates\":[{}],\"rejected_candidates\":[{}]}}",
        rep.passed_candidates.len(),
        rep.rejected_candidates.len(),
        rep.rustc_invocations,
        rep.elapsed_ms,
        passed_json.join(","),
        rej_json.join(",")
    );
    Ok(())
}

/// Parse one `pack --target` spec: `<agent>=<file>::<symbol>[::<instruction>]`.
///
/// Accepts both the documented `::<instruction>` form (quoted or unquoted, including
/// instructions containing Rust `::` paths after shell quote stripping) and the legacy
/// `||<instruction>` form (preserving literal quotes verbatim). When `repo_dir` is provided,
/// unquoted `::` boundaries are resolved against actual symbols in the target file so
/// qualified symbols (`DaemonState::new`) and instructions containing `std::io` both work.
fn parse_pack_target_spec_with_repo(
    spec: &str,
    repo_dir: Option<&Path>,
) -> Result<PackTarget, String> {
    const DEFAULT_INST: &str = "Update this function according to task requirements.";
    let (aid, rest) = spec.split_once('=').ok_or(
        "invalid `--target` format (expected `<agent>=<file>::<symbol>[::<instruction>]`)",
    )?;
    let (fp, sym_and_inst) = rest
        .split_once("::")
        .ok_or("invalid `--target` format (missing `::` between file and symbol)")?;
    let fp = fp.trim();
    let sym_and_inst = sym_and_inst.trim();

    fn strip_matching_quote(s: &str, q: char) -> &str {
        let s = s.trim();
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            &s[1..s.len() - 1]
        } else {
            s
        }
    }
    fn is_plain_ident(s: &str) -> bool {
        let mut chars = s.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
            _ => return false,
        }
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    // 1. Pick the leftmost explicit delimiter among `||`, `::"`, and `::'` so `||` or opposite
    //    quotes inside a quoted `::<instruction>` never hijack the split boundary.
    let explicit_delim = [
        sym_and_inst.find("||").map(|i| (i, 0u8)),
        sym_and_inst.find("::\"").map(|i| (i, 1u8)),
        sym_and_inst.find("::'").map(|i| (i, 2u8)),
    ]
    .into_iter()
    .flatten()
    .min_by_key(|(i, _)| *i);

    let (sym, inst): (&str, &str) = match explicit_delim {
        Some((idx, 0)) => {
            // Legacy `||`: trim only, never strip quotes from literal strings inside instruction.
            (sym_and_inst[..idx].trim(), sym_and_inst[idx + 2..].trim())
        }
        Some((idx, 1)) => (
            sym_and_inst[..idx].trim(),
            strip_matching_quote(&sym_and_inst[idx + 2..], '"'),
        ),
        Some((idx, 2)) => (
            sym_and_inst[..idx].trim(),
            strip_matching_quote(&sym_and_inst[idx + 2..], '\''),
        ),
        _ => {
            // 2. No explicit delimiter. If `repo_dir` is available and `sym_and_inst` contains `::`,
            //    resolve the longest prefix that matches a symbol in the target file.
            let mut resolved_from_file: Option<(&str, &str)> = None;
            if sym_and_inst.contains("::") {
                if let Some(root) = repo_dir {
                    if let Ok(canon_root) = fs::canonicalize(root) {
                        if let Ok(rel) =
                            lunasense::resolve_unique_repo_file_path(&canon_root, root, fp)
                        {
                            if let Ok(src) =
                                lunasense::read_repo_file_no_symlink(&canon_root, root, &rel)
                            {
                                let spans = lunasense::extract_symbol_spans(&rel, &src);
                                if lunasense::find_symbol_span_in_source(
                                    &spans,
                                    &rel,
                                    Some(&src),
                                    sym_and_inst,
                                )
                                .is_ok()
                                {
                                    resolved_from_file = Some((sym_and_inst, DEFAULT_INST));
                                } else {
                                    let sep_indices: Vec<usize> =
                                        sym_and_inst.match_indices("::").map(|(i, _)| i).collect();
                                    for &idx in sep_indices.iter().rev() {
                                        let cand = sym_and_inst[..idx].trim();
                                        if !cand.is_empty()
                                            && lunasense::find_symbol_span_in_source(
                                                &spans,
                                                &rel,
                                                Some(&src),
                                                cand,
                                            )
                                            .is_ok()
                                        {
                                            resolved_from_file =
                                                Some((cand, sym_and_inst[idx + 2..].trim()));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(pair) = resolved_from_file {
                pair
            } else if let Some(first_sep) = sym_and_inst.find("::") {
                // 3. Pure syntactic fallback (left-to-right, max 2 symbol segments).
                let after_first = &sym_and_inst[first_sep + 2..];
                match after_first.find("::") {
                    Some(rel_second) => {
                        let seg1 = after_first[..rel_second].trim();
                        if is_plain_ident(seg1) {
                            let second_sep = first_sep + 2 + rel_second;
                            (
                                sym_and_inst[..second_sep].trim(),
                                sym_and_inst[second_sep + 2..].trim(),
                            )
                        } else {
                            (sym_and_inst[..first_sep].trim(), after_first.trim())
                        }
                    }
                    None => {
                        if is_plain_ident(after_first.trim()) {
                            (sym_and_inst, DEFAULT_INST)
                        } else {
                            (sym_and_inst[..first_sep].trim(), after_first.trim())
                        }
                    }
                }
            } else {
                (sym_and_inst, DEFAULT_INST)
            }
        }
    };

    if sym.is_empty() {
        return Err("invalid `--target` format (empty symbol)".to_string());
    }
    Ok(PackTarget {
        agent_id: aid.trim().to_string(),
        file_path: fp.to_string(),
        symbol: sym.to_string(),
        instruction: inst.to_string(),
    })
}

#[cfg(test)]
fn parse_pack_target_spec(spec: &str) -> Result<PackTarget, String> {
    parse_pack_target_spec_with_repo(spec, None)
}

fn cmd_pack(args: &[String]) -> Result<(), String> {
    enum PendingTarget {
        Raw(String),
        Parsed(PackTarget),
    }
    let mut repo_dir = PathBuf::from(".");
    let mut out_path: Option<PathBuf> = None;
    let mut compact = false;
    let mut include_contracts = true;
    let mut list_files: Vec<String> = Vec::new();
    let mut filter: Option<String> = None;
    let mut pending: Vec<PendingTarget> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                i += 1;
                repo_dir = PathBuf::from(args.get(i).ok_or("missing `--repo` value")?);
            }
            "-o" | "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("missing `--out` value")?));
            }
            "--compact" => compact = true,
            "--no-compact" => compact = false,
            "--no-contracts" => include_contracts = false,
            "--list" => {
                i += 1;
                list_files.push(
                    args.get(i)
                        .ok_or("missing `--list <file_or_suffix>` value")?
                        .clone(),
                );
            }
            "--filter" => {
                i += 1;
                filter = Some(
                    args.get(i)
                        .ok_or("missing `--filter <substr>` value")?
                        .clone(),
                );
            }
            "--target" | "-t" => {
                i += 1;
                let spec = args.get(i).ok_or("missing `--target` value")?;
                pending.push(PendingTarget::Raw(spec.clone()));
            }
            "--targets-json" => {
                i += 1;
                let jpath = args.get(i).ok_or("missing `--targets-json` file path")?;
                let raw = fs::read_to_string(jpath)
                    .map_err(|e| format!("failed to read `{jpath}`: {e}"))?;
                let val = JsonVal::parse(&raw)?;
                let arr = val
                    .as_arr()
                    .or_else(|| val.get("targets").and_then(JsonVal::as_arr))
                    .ok_or(
                        "`--targets-json` must be a JSON array or object with `targets` array",
                    )?;
                for item in arr {
                    let agent_id = item
                        .get_str("agent_id")
                        .ok_or("missing `agent_id`")?
                        .to_string();
                    let file_path = item
                        .get_str("file_path")
                        .or_else(|| item.get_str("file"))
                        .ok_or("missing `file_path`")?
                        .to_string();
                    let symbol = item
                        .get_str("symbol")
                        .ok_or("missing `symbol`")?
                        .to_string();
                    let instruction = item
                        .get_str("instruction")
                        .unwrap_or("Update this function according to task requirements.")
                        .to_string();
                    pending.push(PendingTarget::Parsed(PackTarget {
                        agent_id,
                        file_path,
                        symbol,
                        instruction,
                    }));
                }
            }
            other => return Err(format!("unknown `pack` option `{other}`")),
        }
        i += 1;
    }

    let json_str = if !list_files.is_empty() {
        if !pending.is_empty() {
            return Err("cannot combine `--list` with `--target` or `--targets-json`".to_string());
        }
        let rep = run_list_symbols(&repo_dir, &list_files, filter.as_deref())?;
        format_symbol_list_report_json_string(&rep)
    } else {
        if filter.is_some() {
            return Err("`--filter` requires `--list <file_or_suffix>`".to_string());
        }
        let mut targets: Vec<PackTarget> = Vec::with_capacity(pending.len());
        for item in pending {
            match item {
                PendingTarget::Raw(spec) => {
                    targets.push(parse_pack_target_spec_with_repo(&spec, Some(&repo_dir))?);
                }
                PendingTarget::Parsed(t) => targets.push(t),
            }
        }
        let rep = run_pack(&repo_dir, &targets)?;
        format_pack_report_json_string_with_options(&rep, compact, include_contracts)
    };

    if let Some(p) = out_path {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        fs::write(&p, &json_str).map_err(|e| format!("failed to write `{}`: {e}", p.display()))?;
    }
    println!("{json_str}");
    Ok(())
}

fn cmd_blitz(args: &[String]) -> Result<(), String> {
    let mut repo_dir = PathBuf::from(".");
    let mut cfg = BlitzConfig::default();
    let mut explicit_sync: Option<bool> = None;
    let mut read_from_stdin = false;
    let mut default_agent_id = String::from("self");
    let mut stream_files: Vec<PathBuf> = Vec::new();
    let mut responses: Vec<BlitzResponseInput> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => {
                i += 1;
                repo_dir = PathBuf::from(args.get(i).ok_or("missing `--repo` value")?);
            }
            "--branch" => {
                i += 1;
                cfg.branch = args.get(i).ok_or("missing `--branch` value")?.to_string();
            }
            "--verify" | "--verify-cmd" => {
                i += 1;
                cfg.verify_cmd = Some(args.get(i).ok_or("missing `--verify` value")?.to_string());
            }
            "-m" | "--message" => {
                i += 1;
                cfg.commit_message =
                    Some(args.get(i).ok_or("missing `--message` value")?.to_string());
            }
            "--stdin" => read_from_stdin = true,
            "--agent" => {
                i += 1;
                default_agent_id = args.get(i).ok_or("missing `--agent` value")?.to_string();
            }
            "--stream-file" => {
                i += 1;
                stream_files.push(PathBuf::from(
                    args.get(i).ok_or("missing `--stream-file` path")?,
                ));
            }
            "--partial" => cfg.partial = true,
            "--no-partial" => cfg.partial = false,
            "--fast-rmeta" => cfg.fast_rmeta = true,
            "--no-fast-rmeta" => cfg.fast_rmeta = false,
            "--sync-worktree" => explicit_sync = Some(true),
            "--no-sync-worktree" => explicit_sync = Some(false),
            "--strict-clean-worktree" => cfg.strict_clean_worktree = true,
            "--no-strict-clean-worktree" => cfg.strict_clean_worktree = false,
            "--response" => {
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or("missing `--response <agent>=<file>` value")?;
                let (aid, fpath) = spec
                    .split_once('=')
                    .ok_or("invalid `--response` format (expected `<agent>=<file>`)")?;
                let raw_text = fs::read_to_string(fpath.trim())
                    .map_err(|e| format!("failed to read `{fpath}`: {e}"))?;
                responses.push(BlitzResponseInput {
                    agent_id: aid.trim().to_string(),
                    raw_text,
                });
            }
            "--responses" => {
                i += 1;
                let jpath = args.get(i).ok_or("missing `--responses` JSON file path")?;
                let raw = fs::read_to_string(jpath)
                    .map_err(|e| format!("failed to read `{jpath}`: {e}"))?;
                let val = JsonVal::parse(&raw)?;
                let arr = val
                    .as_arr()
                    .or_else(|| val.get("responses").and_then(JsonVal::as_arr))
                    .ok_or("`--responses` must be a JSON array or object with `responses` array")?;
                for item in arr {
                    let agent_id = item
                        .get_str("agent_id")
                        .ok_or("missing `agent_id`")?
                        .to_string();
                    let raw_text = item
                        .get_str("raw_text")
                        .or_else(|| item.get_str("patch"))
                        .ok_or("missing `raw_text`")?
                        .to_string();
                    responses.push(BlitzResponseInput { agent_id, raw_text });
                }
            }
            other => return Err(format!("unknown `blitz` option `{other}`")),
        }
        i += 1;
    }
    for sf in &stream_files {
        let raw_s = fs::read_to_string(sf)
            .map_err(|e| format!("failed to read `{}`: {e}", sf.display()))?;
        responses.extend(parse_luna_response_stream(&raw_s, &default_agent_id)?);
    }
    if read_from_stdin {
        let mut raw_stdin = String::new();
        io::stdin()
            .read_to_string(&mut raw_stdin)
            .map_err(|e| format!("failed reading `--stdin`: {e}"))?;
        responses.extend(parse_luna_response_stream(&raw_stdin, &default_agent_id)?);
    }
    cfg.sync_worktree = explicit_sync
        .unwrap_or_else(|| lunasense::resolve_default_sync_worktree(&repo_dir, &cfg.branch));
    let rep = run_blitz(&repo_dir, &responses, &cfg)?;
    println!("{}", format_blitz_report_json_string(&rep));
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return;
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("lunasense {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let res = match args[0].as_str() {
        "index" => cmd_index(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "query" => cmd_query(&args[1..]),
        "augment" => cmd_augment(&args[1..]),
        "reload" => cmd_reload(&args[1..]),
        "draft" => cmd_draft(&args[1..]),
        "graft" => cmd_graft(&args[1..]),
        "dfa-mask" => cmd_dfa_mask(&args[1..]),
        "space" => cmd_space(&args[1..]),
        "mcp" => cmd_mcp(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        "swarm-bench" => cmd_swarm_bench(&args[1..]),
        "space-bench" => cmd_space_bench(&args[1..]),
        "pack" => cmd_pack(&args[1..]),
        "blitz" => cmd_blitz(&args[1..]),
        "verify-mux" => cmd_verify_mux(&args[1..]),
        other => Err(format!("unknown subcommand `{other}`")),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

#[cfg(test)]
mod pack_target_spec_tests {
    use super::parse_pack_target_spec;

    #[test]
    fn documented_double_colon_instruction() {
        // Verbatim README example shape.
        let t =
            parse_pack_target_spec("w1=src/daemon.rs::escape_json::\"制御文字のエスケープを追加\"")
                .unwrap();
        assert_eq!(t.agent_id, "w1");
        assert_eq!(t.file_path, "src/daemon.rs");
        assert_eq!(t.symbol, "escape_json");
        assert_eq!(t.instruction, "制御文字のエスケープを追加");
    }

    #[test]
    fn unquoted_instruction_with_spaces_or_non_ascii() {
        let t = parse_pack_target_spec("w2=src/mod_a.rs::fn_two::Update fn_two now").unwrap();
        assert_eq!(t.symbol, "fn_two");
        assert_eq!(t.instruction, "Update fn_two now");

        let t =
            parse_pack_target_spec("w2=src/daemon.rs::is_loopback_ip::IPv6判定を厳格化").unwrap();
        assert_eq!(t.symbol, "is_loopback_ip");
        assert_eq!(t.instruction, "IPv6判定を厳格化");
    }

    #[test]
    fn legacy_pipe_instruction_still_works() {
        let t = parse_pack_target_spec("w1=src/daemon.rs::escape_json||fix it").unwrap();
        assert_eq!(t.symbol, "escape_json");
        assert_eq!(t.instruction, "fix it");
    }

    #[test]
    fn qualified_symbol_without_instruction_is_not_split() {
        let t = parse_pack_target_spec("w1=src/daemon.rs::DaemonState::new").unwrap();
        assert_eq!(t.symbol, "DaemonState::new");
        assert!(t.instruction.starts_with("Update this function"));
    }

    #[test]
    fn qualified_symbol_with_quoted_instruction() {
        let t =
            parse_pack_target_spec("w1=src/daemon.rs::DaemonState::new::\"use std::io\"").unwrap();
        assert_eq!(t.symbol, "DaemonState::new");
        assert_eq!(t.instruction, "use std::io");
    }

    #[test]
    fn bare_symbol_gets_default_instruction() {
        let t = parse_pack_target_spec("w1=src/daemon.rs::escape_json").unwrap();
        assert_eq!(t.symbol, "escape_json");
        assert!(t.instruction.starts_with("Update this function"));
    }

    #[test]
    fn unquoted_instruction_with_rust_path_splits_at_symbol_boundary() {
        let t = parse_pack_target_spec("w1=src/daemon.rs::escape_json::Use std::io for errors")
            .unwrap();
        assert_eq!(t.symbol, "escape_json");
        assert_eq!(t.instruction, "Use std::io for errors");

        let t2 =
            parse_pack_target_spec("w2=src/daemon.rs::DaemonState::new::Use std::io for errors")
                .unwrap();
        assert_eq!(t2.symbol, "DaemonState::new");
        assert_eq!(t2.instruction, "Use std::io for errors");
    }

    #[test]
    fn quoted_instruction_with_logical_or_and_nested_quotes() {
        let t = parse_pack_target_spec(
            "w1=src/daemon.rs::is_loopback_ip::\"Use ip.is_loopback() || allow_ipv6\"",
        )
        .unwrap();
        assert_eq!(t.symbol, "is_loopback_ip");
        assert_eq!(t.instruction, "Use ip.is_loopback() || allow_ipv6");

        let t2 = parse_pack_target_spec(
            r#"w2=src/daemon.rs::escape_json::'handle ::" literal || keep'"#,
        )
        .unwrap();
        assert_eq!(t2.symbol, "escape_json");
        assert_eq!(t2.instruction, r#"handle ::" literal || keep"#);
    }

    #[test]
    fn legacy_pipe_preserves_quotes_verbatim() {
        let t = parse_pack_target_spec(
            "w1=src/daemon.rs::escape_json||\"bad input\" -> \"invalid input\"",
        )
        .unwrap();
        assert_eq!(t.symbol, "escape_json");
        assert_eq!(t.instruction, "\"bad input\" -> \"invalid input\"");
    }
}
