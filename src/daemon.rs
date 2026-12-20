//! Zero-dependency resident loopback HTTP/JSON daemon (`127.0.0.1:18765`) keeping
//! [`LunasenseEngine`] AND [`AgentGitSpace`] hot in RAM (`0` disk I/O per query, shared
//! multi-process Stigmergic Space across concurrent coding agents).

use crate::blast::{HypotheticalChange, WhatIfConfig};
use crate::dfa::{ContractDfaState, VocabBitmask200k, VOCAB_200K_SIZE};
use crate::gate::{GateConfig, GateDecision};
use crate::graft::{AdaptiveSessionStore, GraftedDraftTree, MtpGraftConfig, MtpLookaheadBranch};
use crate::json::JsonVal;
use crate::oracle::EpochFilter;
use crate::space::{AgentGitSpace, FileArtifact};
use crate::suffix::crc32_ieee;
use crate::swarm::StigmergicBlackboard;
use crate::tokenizer::{SubwordTokenizer, Tokenizer};
use crate::verify::verify_multiplexed_rust_candidates;
use crate::LunasenseEngine;

/// 4-byte request magic for zero-JSON binary loopback grafting (`POST /graft-bin`).
pub const GRAFT_BIN_REQ_MAGIC: [u8; 4] = *b"LGBQ";
/// 4-byte response magic for zero-JSON binary loopback grafting (`POST /graft-bin`).
pub const GRAFT_BIN_RESP_MAGIC: [u8; 4] = *b"LGBR";
/// Request flag (`bit 0`) requesting the `25,000`-byte [`VocabBitmask200k`] alongside [`GraftedDraftTree`].
pub const GRAFT_BIN_FLAG_INCLUDE_BITMASK: u8 = 0x01;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Default loopback address for the resident Lunasense daemon.
pub const DEFAULT_DAEMON_ADDR: &str = "127.0.0.1:18765";

const MAX_HTTP_REQUEST_BYTES: usize = 1024 * 1024;

enum AuthPolicy {
    Disabled,
    Required(String),
    InvalidEmpty,
}

/// Shared hot-resident state served by [`DaemonServer`].
pub struct DaemonState {
    engine: RwLock<LunasenseEngine<SubwordTokenizer>>,
    index_path: RwLock<PathBuf>,
    space: RwLock<Option<Arc<AgentGitSpace>>>,
    blackboard: RwLock<StigmergicBlackboard>,
    adaptive_sessions: RwLock<AdaptiveSessionStore>,
    auth_token: RwLock<AuthPolicy>,
    non_loopback: AtomicBool,
    started_at: Instant,
    queries_served: AtomicU64,
    fires_total: AtomicU64,
    shutdown: AtomicBool,
}

impl DaemonState {
    /// Initialize resident state from an already-loaded engine and source `.lsidx` path.
    pub fn new(engine: LunasenseEngine<SubwordTokenizer>, index_path: PathBuf) -> Self {
        Self {
            engine: RwLock::new(engine),
            index_path: RwLock::new(index_path),
            space: RwLock::new(None),
            blackboard: RwLock::new(StigmergicBlackboard::new()),
            adaptive_sessions: RwLock::new(AdaptiveSessionStore::new()),
            auth_token: RwLock::new(AuthPolicy::Disabled),
            non_loopback: AtomicBool::new(false),
            started_at: Instant::now(),
            queries_served: AtomicU64::new(0),
            fires_total: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
        }
    }

    /// Attach a shared [`AgentGitSpace`] so multiple OS processes/agents coordinate over `/space/*`.
    pub fn attach_space(&self, space: Arc<AgentGitSpace>) {
        *self.space.write().expect("space write") = Some(space);
    }

    /// Configure or clear the required Bearer authentication token, failing closed on empty/control-char input.
    pub fn try_set_auth_token(&self, token: Option<String>) -> Result<(), String> {
        let mut guard = self.auth_token.write().expect("auth_token write");
        match token {
            None => {
                *guard = AuthPolicy::Disabled;
                Ok(())
            }
            Some(raw) => {
                if self.non_loopback.load(Ordering::Acquire) {
                    *guard = AuthPolicy::InvalidEmpty;
                    return Err(
                        "refusing to enable plaintext HTTP Bearer token on a non-loopback listener"
                            .to_string(),
                    );
                }
                let t = raw.trim();
                if t.is_empty() || t.contains('\r') || t.contains('\n') {
                    *guard = AuthPolicy::InvalidEmpty;
                    Err(
                        "daemon authentication token must not be empty or contain control characters"
                            .to_string(),
                    )
                } else {
                    *guard = AuthPolicy::Required(t.to_string());
                    Ok(())
                }
            }
        }
    }

    /// Configure or clear the required Bearer authentication token for mutating/code-executing HTTP routes.
    /// Empty or invalid tokens fail closed (`401 Unauthorized`) rather than disabling authentication.
    pub fn set_auth_token(&self, token: Option<String>) {
        let _ = self.try_set_auth_token(token);
    }

    fn verify_bearer(&self, provided: Option<&str>) -> Result<bool, ()> {
        let guard = self.auth_token.read().expect("auth_token read");
        match &*guard {
            AuthPolicy::Required(expected) => match provided {
                Some(got) if ct_eq_bytes(expected.as_bytes(), got.as_bytes()) => Ok(true),
                _ => Err(()),
            },
            AuthPolicy::InvalidEmpty => Err(()),
            AuthPolicy::Disabled => Ok(false),
        }
    }
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generate a 256-bit (64-hex-char) authentication token exclusively from the OS CSPRNG.
/// Fails closed with `Err` if OS randomness is unavailable or yields all zeros.
pub fn try_generate_daemon_auth_token() -> Result<String, String> {
    #[cfg(unix)]
    {
        let mut seed_bytes = [0u8; 32];
        let mut f = fs::File::open("/dev/urandom")
            .map_err(|e| format!("failed to open OS CSPRNG `/dev/urandom`: {e}"))?;
        f.read_exact(&mut seed_bytes)
            .map_err(|e| format!("failed to read 32 bytes from `/dev/urandom`: {e}"))?;
        if seed_bytes.iter().all(|&b| b == 0) {
            return Err("OS CSPRNG `/dev/urandom` returned all-zero bytes".to_string());
        }
        let mut out = String::with_capacity(64);
        for b in seed_bytes {
            out.push_str(&format!("{b:02x}"));
        }
        Ok(out)
    }
    #[cfg(windows)]
    {
        let output = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$b = New-Object byte[] 32; $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose(); ($b | ForEach-Object { $_.ToString('x2') }) -join ''",
            ])
            .output()
            .map_err(|e| format!("failed to invoke Windows CSPRNG via powershell: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "Windows CSPRNG powershell exited with status {}",
                output.status
            ));
        }
        let hex = String::from_utf8_lossy(&output.stdout)
            .trim()
            .to_ascii_lowercase();
        if hex.len() != 64
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || hex.bytes().all(|b| b == b'0')
        {
            return Err("Windows CSPRNG returned invalid or all-zero hex token".to_string());
        }
        Ok(hex)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("OS CSPRNG unsupported on target platform".to_string())
    }
}

/// Generate a 256-bit (64-hex-char) authentication token using the OS CSPRNG.
/// Panics if the OS CSPRNG is unavailable rather than issuing a weak token.
pub fn generate_daemon_auth_token() -> String {
    try_generate_daemon_auth_token()
        .expect("OS CSPRNG unavailable; refusing to issue weak authentication token")
}

/// Zero-dependency loopback HTTP/1.1 JSON server for resident Push-MTP & Shared Space queries.
pub struct DaemonServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<DaemonState>,
}

impl DaemonServer {
    /// Bind a new loopback [`DaemonServer`]. Rejects non-loopback addresses unless `allow_non_loopback` is set.
    pub fn bind(
        addr_str: &str,
        engine: LunasenseEngine<SubwordTokenizer>,
        index_path: PathBuf,
        allow_non_loopback: bool,
    ) -> Result<Self, String> {
        let sock_addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid bind address `{addr_str}`: {e}"))?;
        if !allow_non_loopback && !is_loopback_ip(sock_addr.ip()) {
            return Err(format!(
                "refusing to bind resident daemon to non-loopback IP `{}` without explicit override",
                sock_addr.ip()
            ));
        }
        let listener =
            TcpListener::bind(sock_addr).map_err(|e| format!("failed to bind {sock_addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr error: {e}"))?;
        let state = Arc::new(DaemonState::new(engine, index_path));
        if !is_loopback_ip(local_addr.ip()) {
            state.non_loopback.store(true, Ordering::Release);
        }
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    /// Bind a [`DaemonServer`] with an attached [`AgentGitSpace`].
    pub fn bind_with_space(
        addr_str: &str,
        engine: LunasenseEngine<SubwordTokenizer>,
        index_path: PathBuf,
        space: Arc<AgentGitSpace>,
        allow_non_loopback: bool,
    ) -> Result<Self, String> {
        let srv = Self::bind(addr_str, engine, index_path, allow_non_loopback)?;
        srv.state.attach_space(space);
        Ok(srv)
    }

    /// Actual bound [`SocketAddr`] (useful when binding to ephemeral port `127.0.0.1:0` in tests).
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Borrow shared [`DaemonState`].
    pub fn state(&self) -> Arc<DaemonState> {
        Arc::clone(&self.state)
    }

    /// Run the blocking request loop until `POST /shutdown` is received.
    pub fn run_blocking(&self) -> Result<(), String> {
        for incoming in self.listener.incoming() {
            if self.state.shutdown.load(Ordering::Acquire) {
                break;
            }
            if let Ok(mut stream) = incoming {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_nodelay(true);
                handle_connection(&mut stream, &self.state);
                if self.state.shutdown.load(Ordering::Acquire) {
                    break;
                }
            }
        }
        Ok(())
    }
}

const fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Escape a UTF-8 string for RFC 8259 JSON string output.
pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn handle_connection(stream: &mut TcpStream, state: &DaemonState) {
    let Some((method, path, bearer, raw_body)) = read_http_request_bytes(stream) else {
        let _ = write_json_response(stream, 400, "{\"ok\":false,\"error\":\"malformed_http\"}");
        return;
    };

    let requires_auth_check = method == "POST" || (method == "GET" && path.starts_with("/space/"));
    let is_authenticated = if requires_auth_check {
        match state.verify_bearer(bearer.as_deref()) {
            Ok(authed) => authed,
            Err(()) => {
                if path == "/graft-bin" {
                    let _ = write_binary_response(stream, 401, b"ERR_UNAUTHORIZED");
                } else {
                    let _ = write_json_response(
                        stream,
                        401,
                        "{\"ok\":false,\"error\":\"unauthorized\"}",
                    );
                }
                return;
            }
        }
    } else {
        state.verify_bearer(bearer.as_deref()).unwrap_or(false)
    };

    if method == "POST" && path == "/graft-bin" {
        handle_graft_bin_route(stream, state, &raw_body);
        return;
    }

    let Ok(body) = std::str::from_utf8(&raw_body) else {
        let _ = write_json_response(
            stream,
            400,
            "{\"ok\":false,\"error\":\"invalid_utf8_body\"}",
        );
        return;
    };
    let body = body.to_string();

    if path.starts_with("/space/") {
        handle_space_route(stream, state, &method, &path, &body, is_authenticated);
        return;
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            let (tokens, spans) = {
                let g = state.engine.read().expect("engine read");
                (g.index().num_tokens(), g.index().num_spans())
            };
            let has_space = state.space.read().expect("space read").is_some();
            let idx_disp = state
                .index_path
                .read()
                .expect("path read")
                .display()
                .to_string();
            let resp = format!(
                "{{\"ok\":true,\"version\":\"{}\",\"pid\":{},\"index_path\":\"{}\",\"tokens\":{tokens},\"spans\":{spans},\"space_attached\":{has_space},\"queries_served\":{},\"fires_total\":{},\"uptime_sec\":{}}}",
                env!("CARGO_PKG_VERSION"),
                std::process::id(),
                escape_json(&idx_disp),
                state.queries_served.load(Ordering::Relaxed),
                state.fires_total.load(Ordering::Relaxed),
                state.started_at.elapsed().as_secs()
            );
            let _ = write_json_response(stream, 200, &resp);
        }
        ("POST", "/draft") => {
            let parsed_opt = JsonVal::parse(&body).ok();
            let prefix_opt = parsed_opt
                .as_ref()
                .and_then(|v| v.get_str("prefix").map(ToOwned::to_owned))
                .or_else(|| json_extract_string(&body, "prefix"));
            let Some(prefix) = prefix_opt else {
                let _ =
                    write_json_response(stream, 400, "{\"ok\":false,\"error\":\"missing_prefix\"}");
                return;
            };
            let prompt = parsed_opt
                .as_ref()
                .and_then(|v| v.get_str("prompt").map(ToOwned::to_owned))
                .or_else(|| json_extract_string(&body, "prompt"))
                .unwrap_or_default();
            let epoch = parsed_opt
                .as_ref()
                .and_then(|v| v.get_i64("epoch"))
                .or_else(|| json_extract_i64(&body, "epoch"))
                .unwrap_or(0);
            let filter = EpochFilter::new(epoch);

            if let Some(ref parsed) = parsed_opt {
                let qpats = parsed.get_str_vec("quarantine_patterns");
                if !qpats.is_empty() {
                    let mut bb = state.blackboard.write().expect("blackboard write");
                    for pat in &qpats {
                        let _ = bb.quarantine_pattern(pat, 2.5);
                    }
                }
            }

            let adaptive_flag = parsed_opt
                .as_ref()
                .and_then(|v| v.get_bool("adaptive"))
                .unwrap_or(false);
            let logit_margin = parsed_opt
                .as_ref()
                .and_then(|v| match v.get("logit_margin") {
                    Some(JsonVal::Num(n)) => Some(*n as f32),
                    _ => None,
                });
            let blast_files = parsed_opt
                .as_ref()
                .and_then(|v| v.get_u64("blast_files").map(|x| x as usize));
            let blast_symbols = parsed_opt
                .as_ref()
                .and_then(|v| v.get_u64("blast_symbols").map(|x| x as usize));
            let touches_suspect_opt = parsed_opt
                .as_ref()
                .and_then(|v| v.get_bool("touches_suspect_span"));
            let fb_prop = parsed_opt
                .as_ref()
                .and_then(|v| v.get_u64("feedback_proposed_gamma"));
            let fb_acc = parsed_opt
                .as_ref()
                .and_then(|v| v.get_u64("feedback_accepted_tokens"));
            let use_adaptive = adaptive_flag
                || logit_margin.is_some()
                || blast_files.is_some()
                || blast_symbols.is_some()
                || touches_suspect_opt.is_some()
                || fb_prop.is_some();
            let agent_id = parsed_opt
                .as_ref()
                .and_then(|v| v.get_str("agent_id"))
                .unwrap_or("default");

            let t0 = Instant::now();
            let (decision, adaptive_step) = if use_adaptive {
                let g = state.engine.read().expect("engine read");
                let bb = state.blackboard.read().expect("blackboard read");
                let mut sessions = state.adaptive_sessions.write().expect("adaptive write");
                let (dec, step) = sessions.with_session(agent_id, |ctrl| {
                    if blast_files.is_some()
                        || blast_symbols.is_some()
                        || touches_suspect_opt.is_some()
                    {
                        ctrl.update_blast_context(blast_symbols, blast_files, touches_suspect_opt);
                    }
                    if let Some(pg) = fb_prop {
                        ctrl.record_acceptance(pg as usize, fb_acc.unwrap_or(0) as usize);
                    }
                    g.draft_for_prefix_adaptive(
                        &prompt,
                        &prefix,
                        &filter,
                        Some(&*bb),
                        ctrl,
                        logit_margin,
                    )
                });
                (dec, Some(step))
            } else {
                let g = state.engine.read().expect("engine read");
                let bb = state.blackboard.read().expect("blackboard read");
                let dec = g.draft_for_prefix_with_blackboard(&prompt, &prefix, &filter, Some(&*bb));
                (dec, None)
            };
            let engine_us = t0.elapsed().as_nanos() as f64 / 1000.0;
            state.queries_served.fetch_add(1, Ordering::Relaxed);

            let adaptive_suffix = adaptive_step
                .map(|s| format!(",\"adaptive\":{}", s.to_json_val().to_json_string()))
                .unwrap_or_default();

            match decision {
                GateDecision::Fire {
                    continuation,
                    full_reference,
                    bayesian_lcb,
                    matched_suffix_len,
                    used_bpe_healing,
                } => {
                    state.fires_total.fetch_add(1, Ordering::Relaxed);
                    let resp = format!(
                        "{{\"ok\":true,\"status\":\"fire\",\"engine_latency_us\":{engine_us:.2},\"bayesian_lcb\":{bayesian_lcb:.4},\"matched_suffix_len\":{matched_suffix_len},\"used_bpe_healing\":{used_bpe_healing},\"continuation\":\"{}\",\"full_reference\":\"{}\"{adaptive_suffix}}}",
                        escape_json(&continuation),
                        escape_json(&full_reference)
                    );
                    let _ = write_json_response(stream, 200, &resp);
                }
                GateDecision::Passthrough { reason } => {
                    let resp = format!(
                        "{{\"ok\":true,\"status\":\"passthrough\",\"reason\":\"{reason}\",\"engine_latency_us\":{engine_us:.2}{adaptive_suffix}}}"
                    );
                    let _ = write_json_response(stream, 200, &resp);
                }
            }
        }
        ("POST", "/quarantine-pattern") => {
            let parsed = match JsonVal::parse(&body) {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!(
                        "{{\"ok\":false,\"error\":\"invalid_json: {}\"}}",
                        escape_json(&e)
                    );
                    let _ = write_json_response(stream, 400, &msg);
                    return;
                }
            };
            let anti_eta = match parsed.get("anti_eta") {
                Some(JsonVal::Num(n)) if n.is_finite() && *n > 0.0 => *n,
                None => 2.5,
                _ => {
                    let _ = write_json_response(
                        stream,
                        400,
                        "{\"ok\":false,\"error\":\"invalid_anti_eta\"}",
                    );
                    return;
                }
            };
            let mut patterns = parsed.get_str_vec("patterns");
            if let Some(single) = parsed.get_str("pattern") {
                if !single.trim().is_empty() {
                    patterns.push(single.to_string());
                }
            }
            if patterns.is_empty() {
                let _ = write_json_response(
                    stream,
                    400,
                    "{\"ok\":false,\"error\":\"missing_pattern\"}",
                );
                return;
            }
            let mut bb = state.blackboard.write().expect("blackboard write");
            let mut added = 0usize;
            for pat in &patterns {
                if bb.quarantine_pattern(pat, anti_eta).is_some() {
                    added += 1;
                }
            }
            let total = bb.quarantined_pattern_count();
            let resp = format!(
                "{{\"ok\":true,\"accepted_patterns\":{added},\"quarantined_patterns\":{total}}}"
            );
            let _ = write_json_response(stream, 200, &resp);
        }
        ("POST", "/mtp-feedback") => {
            let parsed = match JsonVal::parse(&body) {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!(
                        "{{\"ok\":false,\"error\":\"invalid_json: {}\"}}",
                        escape_json(&e)
                    );
                    let _ = write_json_response(stream, 400, &msg);
                    return;
                }
            };
            let agent_id = parsed.get_str("agent_id").unwrap_or("default");
            let prop = parsed.get_u64("proposed_gamma").unwrap_or(0) as usize;
            let acc = parsed.get_u64("accepted_tokens").unwrap_or(0) as usize;
            let b_files = parsed.get_u64("blast_files").map(|x| x as usize);
            let b_syms = parsed.get_u64("blast_symbols").map(|x| x as usize);
            let suspect_opt = parsed.get_bool("touches_suspect_span");
            let mut sessions = state.adaptive_sessions.write().expect("adaptive write");
            let (ewma, gamma) = sessions.with_session(agent_id, |ctrl| {
                if b_files.is_some() || b_syms.is_some() || suspect_opt.is_some() {
                    ctrl.update_blast_context(b_syms, b_files, suspect_opt);
                }
                if prop > 0 {
                    ctrl.record_acceptance(prop, acc);
                }
                (ctrl.ewma_alpha(), ctrl.current_gamma())
            });
            let resp =
                format!("{{\"ok\":true,\"ewma_alpha\":{ewma:.4},\"current_gamma\":{gamma}}}");
            let _ = write_json_response(stream, 200, &resp);
        }
        ("POST", "/augment") => {
            let parsed_opt = JsonVal::parse(&body).ok();
            let prompt = parsed_opt
                .as_ref()
                .and_then(|v| v.get_str("prompt").map(ToOwned::to_owned))
                .or_else(|| json_extract_string(&body, "prompt"))
                .unwrap_or_default();
            let prefixes = parsed_opt
                .as_ref()
                .map(|v| v.get_str_vec("prefixes"))
                .filter(|v| !v.is_empty())
                .or_else(|| json_extract_string_array(&body, "prefixes"))
                .unwrap_or_default();
            let epoch = parsed_opt
                .as_ref()
                .and_then(|v| v.get_i64("epoch"))
                .or_else(|| json_extract_i64(&body, "epoch"))
                .unwrap_or(0);
            let filter = EpochFilter::new(epoch);
            if let Some(ref parsed) = parsed_opt {
                let qpats = parsed.get_str_vec("quarantine_patterns");
                if !qpats.is_empty() {
                    let mut bb = state.blackboard.write().expect("blackboard write");
                    for pat in &qpats {
                        let _ = bb.quarantine_pattern(pat, 2.5);
                    }
                }
            }

            let probe_refs: Vec<&str> = prefixes.iter().map(String::as_str).collect();
            let t0 = Instant::now();
            let (augmented, decisions) = {
                let g = state.engine.read().expect("engine read");
                let bb = state.blackboard.read().expect("blackboard read");
                g.augment_user_prompt_with_blackboard(&prompt, &probe_refs, &filter, Some(&*bb))
            };
            let engine_us = t0.elapsed().as_nanos() as f64 / 1000.0;
            let fired_count = decisions
                .iter()
                .filter(|d| matches!(d, GateDecision::Fire { .. }))
                .count();
            state
                .queries_served
                .fetch_add(probe_refs.len().max(1) as u64, Ordering::Relaxed);
            state
                .fires_total
                .fetch_add(fired_count as u64, Ordering::Relaxed);

            let resp = format!(
                "{{\"ok\":true,\"fired_count\":{fired_count},\"engine_latency_us\":{engine_us:.2},\"augmented_prompt\":\"{}\"}}",
                escape_json(&augmented)
            );
            let _ = write_json_response(stream, 200, &resp);
        }
        ("POST", "/invalidate") => {
            let Some(span_id) = json_extract_i64(&body, "span_id") else {
                let _ = write_json_response(
                    stream,
                    400,
                    "{\"ok\":false,\"error\":\"missing_span_id\"}",
                );
                return;
            };
            let invalid_at = json_extract_i64(&body, "invalid_at").unwrap_or(0);
            let updated = {
                let mut g = state.engine.write().expect("engine write");
                g.index_mut().invalidate_span(span_id as u64, invalid_at)
            };
            let resp = format!("{{\"ok\":true,\"updated_spans\":{updated}}}");
            let _ = write_json_response(stream, 200, &resp);
        }
        ("POST", "/reload") => {
            let target_path = match json_extract_string(&body, "index_path") {
                Some(p) if !p.is_empty() => PathBuf::from(p),
                _ => state.index_path.read().expect("path read").clone(),
            };
            match load_engine_from_file(&target_path) {
                Ok(new_engine) => {
                    let tokens = new_engine.index().num_tokens();
                    let spans = new_engine.index().num_spans();
                    *state.engine.write().expect("engine write") = new_engine;
                    *state.index_path.write().expect("path write") = target_path.clone();
                    state
                        .blackboard
                        .write()
                        .expect("blackboard write")
                        .reset_for_index_reload();
                    let resp = format!(
                        "{{\"ok\":true,\"tokens\":{tokens},\"spans\":{spans},\"index_path\":\"{}\"}}",
                        escape_json(&target_path.display().to_string())
                    );
                    let _ = write_json_response(stream, 200, &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e));
                    let _ = write_json_response(stream, 400, &resp);
                }
            }
        }
        ("POST", "/graft") => {
            let parsed = match JsonVal::parse(&body) {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!(
                        "{{\"ok\":false,\"error\":\"invalid_json: {}\"}}",
                        escape_json(&e)
                    );
                    let _ = write_json_response(stream, 400, &msg);
                    return;
                }
            };
            let prompt = parsed.get_str("prompt").unwrap_or_default();
            let epoch = parsed.get_i64("epoch").unwrap_or(0);
            let filter = EpochFilter::new(epoch);

            let prefix_tokens: Vec<u32> = if let Some(arr) =
                parsed.get("prefix_tokens").and_then(JsonVal::as_arr)
            {
                arr.iter()
                    .filter_map(|v| v.as_u64().map(|x| x as u32))
                    .collect()
            } else if let Some(pfx) = parsed.get_str("prefix") {
                state
                    .engine
                    .read()
                    .expect("engine read")
                    .tokenizer()
                    .encode(pfx)
            } else {
                let _ =
                    write_json_response(stream, 400, "{\"ok\":false,\"error\":\"missing_prefix\"}");
                return;
            };

            let mut mtp_branches = Vec::new();
            if let Some(marr) = parsed.get("mtp_branches").and_then(JsonVal::as_arr) {
                for item in marr {
                    if let Some(tarr) = item.get("tokens").and_then(JsonVal::as_arr) {
                        let toks: Vec<u32> = tarr
                            .iter()
                            .filter_map(|v| v.as_u64().map(|x| x as u32))
                            .collect();
                        let conf_q16 = item.get_u64("confidence_q16").unwrap_or(49_152) as u32;
                        if !toks.is_empty() {
                            mtp_branches.push(MtpLookaheadBranch::new(&toks, conf_q16));
                        }
                    }
                }
            }

            let qpats = parsed.get_str_vec("quarantine_patterns");
            if !qpats.is_empty() {
                let mut bb = state.blackboard.write().expect("blackboard write");
                for pat in &qpats {
                    let _ = bb.quarantine_pattern(pat, 2.5);
                }
            }
            let adaptive_flag = parsed.get_bool("adaptive").unwrap_or(false);
            let logit_margin = match parsed.get("logit_margin") {
                Some(JsonVal::Num(n)) => Some(*n as f32),
                _ => None,
            };
            let blast_files = parsed.get_u64("blast_files").map(|x| x as usize);
            let blast_symbols = parsed.get_u64("blast_symbols").map(|x| x as usize);
            let touches_suspect_opt = parsed.get_bool("touches_suspect_span");
            let fb_prop = parsed.get_u64("feedback_proposed_gamma");
            let fb_acc = parsed.get_u64("feedback_accepted_tokens");
            let use_adaptive = adaptive_flag
                || logit_margin.is_some()
                || blast_files.is_some()
                || blast_symbols.is_some()
                || touches_suspect_opt.is_some()
                || fb_prop.is_some();
            let agent_id = parsed.get_str("agent_id").unwrap_or("default");

            let t0 = Instant::now();
            let mut tree = GraftedDraftTree::empty();
            let adaptive_step = {
                let g = state.engine.read().expect("engine read");
                let bb = state.blackboard.read().expect("blackboard read");
                if use_adaptive {
                    let decoded_pfx = match parsed.get_str("prefix") {
                        Some(p) => p.to_string(),
                        None => g.tokenizer().decode(&prefix_tokens),
                    };
                    let mut sessions = state.adaptive_sessions.write().expect("adaptive write");
                    let step = sessions.with_session(agent_id, |ctrl| {
                        if blast_files.is_some()
                            || blast_symbols.is_some()
                            || touches_suspect_opt.is_some()
                        {
                            ctrl.update_blast_context(
                                blast_symbols,
                                blast_files,
                                touches_suspect_opt,
                            );
                        }
                        if let Some(pg) = fb_prop {
                            ctrl.record_acceptance(pg as usize, fb_acc.unwrap_or(0) as usize);
                        }
                        g.graft_for_prefix_adaptive(
                            prompt,
                            &decoded_pfx,
                            &prefix_tokens,
                            &mtp_branches,
                            &filter,
                            Some(&*bb),
                            ctrl,
                            logit_margin,
                            &mut tree,
                        )
                    });
                    Some(step)
                } else {
                    g.graft_for_prefix(
                        prompt,
                        &prefix_tokens,
                        &mtp_branches,
                        &filter,
                        Some(&*bb),
                        &MtpGraftConfig::default(),
                        &mut tree,
                    );
                    None
                }
            };
            let engine_us = t0.elapsed().as_nanos() as f64 / 1000.0;
            state.queries_served.fetch_add(1, Ordering::Relaxed);
            if !tree.is_empty() {
                state.fires_total.fetch_add(1, Ordering::Relaxed);
            }

            let mut fields = vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("engine_latency_us".to_string(), JsonVal::Num(engine_us)),
                ("tree".to_string(), tree.to_json_val()),
            ];
            if let Some(step) = adaptive_step {
                fields.push(("adaptive".to_string(), step.to_json_val()));
            }
            let out = JsonVal::Obj(fields);
            let _ = write_json_response(stream, 200, &out.to_json_string());
        }
        ("POST", "/dfa-mask") => {
            let parsed = match JsonVal::parse(&body) {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!(
                        "{{\"ok\":false,\"error\":\"invalid_json: {}\"}}",
                        escape_json(&e)
                    );
                    let _ = write_json_response(stream, 400, &msg);
                    return;
                }
            };
            let Some(space) = state.space.read().expect("space read").clone() else {
                let _ = write_json_response(
                    stream,
                    400,
                    "{\"ok\":false,\"error\":\"no_space_attached\"}",
                );
                return;
            };
            let Some(agent_id) = parsed.get_str("agent_id") else {
                let _ = write_json_response(
                    stream,
                    400,
                    "{\"ok\":false,\"error\":\"missing_agent_id\"}",
                );
                return;
            };
            let dfa_state = parsed
                .get_str("state")
                .and_then(ContractDfaState::from_label)
                .unwrap_or(ContractDfaState::FreeBody);
            let prompt = parsed.get_str("prompt").unwrap_or_default();
            let epoch = parsed.get_i64("epoch").unwrap_or(0);

            let t0 = Instant::now();
            let res = {
                let g = state.engine.read().expect("engine read");
                let recent_toks = match parsed.get_str("recent") {
                    Some(r) if !r.is_empty() => g.tokenizer().encode(r),
                    _ => Vec::new(),
                };
                space
                    .compile_agent_dfa(
                        agent_id,
                        g.tokenizer(),
                        g.tokenizer().vocab_size().clamp(256, VOCAB_200K_SIZE),
                        Some(&*g),
                        epoch,
                    )
                    .map(|dfa| {
                        let mut mask = VocabBitmask200k::new_empty();
                        dfa.compute_allowed_vocab_bitmask(
                            prompt,
                            dfa_state,
                            &recent_toks,
                            &mut mask,
                        );
                        (
                            mask.count_allowed(),
                            dfa.quarantined_token_count(),
                            mask.sample_allowed_ids(16),
                        )
                    })
            };
            let engine_us = t0.elapsed().as_nanos() as f64 / 1000.0;
            match res {
                Ok((allowed_cnt, quarantined_cnt, sample)) => {
                    let out = JsonVal::Obj(vec![
                        ("ok".to_string(), JsonVal::Bool(true)),
                        ("engine_latency_us".to_string(), JsonVal::Num(engine_us)),
                        (
                            "allowed_count".to_string(),
                            JsonVal::Num(allowed_cnt as f64),
                        ),
                        (
                            "quarantined_count".to_string(),
                            JsonVal::Num(quarantined_cnt as f64),
                        ),
                        (
                            "sample_allowed_ids".to_string(),
                            JsonVal::Arr(
                                sample.into_iter().map(|t| JsonVal::Num(t as f64)).collect(),
                            ),
                        ),
                    ]);
                    let _ = write_json_response(stream, 200, &out.to_json_string());
                }
                Err(e) => {
                    let msg = format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e));
                    let _ = write_json_response(stream, 400, &msg);
                }
            }
        }
        ("POST", "/shutdown") => {
            state.shutdown.store(true, Ordering::Release);
            let _ = write_json_response(stream, 200, "{\"ok\":true,\"status\":\"shutting_down\"}");
        }
        _ => {
            let _ = write_json_response(stream, 404, "{\"ok\":false,\"error\":\"not_found\"}");
        }
    }
}

fn handle_space_route(
    stream: &mut TcpStream,
    state: &DaemonState,
    method: &str,
    path: &str,
    body: &str,
    is_authenticated: bool,
) {
    let space_arc = {
        let g = state.space.read().expect("space read");
        g.clone()
    };
    let Some(space) = space_arc else {
        let _ = write_json_response(
            stream,
            400,
            "{\"ok\":false,\"error\":\"no_space_attached\"}",
        );
        return;
    };

    if method == "GET" && path == "/space/status" {
        let _ = write_json_response(stream, 200, &space.status_json().to_json_string());
        return;
    }

    let parsed = if body.trim().is_empty() {
        JsonVal::Obj(Vec::new())
    } else {
        match JsonVal::parse(body) {
            Ok(v) => v,
            Err(e) => {
                let err = format!(
                    "{{\"ok\":false,\"error\":\"invalid_json: {}\"}}",
                    escape_json(&e)
                );
                let _ = write_json_response(stream, 400, &err);
                return;
            }
        }
    };

    if !is_authenticated && method == "POST" {
        let wants_exec = (path == "/space/verify-mux"
            && !parsed.get_bool("metadata_only").unwrap_or(false))
            || (path == "/space/integrate"
                && parsed
                    .get_str("verify_cmd")
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false));
        if wants_exec {
            let _ = write_json_response(
                stream,
                403,
                "{\"ok\":false,\"error\":\"code_execution_requires_auth_token\"}",
            );
            return;
        }
    }

    let res: Result<JsonVal, String> = match (method, path) {
        ("POST", "/space/crystallize") => (|| {
            let module_id = parsed.get_str("module_id").ok_or("missing `module_id`")?;
            let single_sig = parsed.get_str("signature").map(ToOwned::to_owned);
            let multi_sigs = parsed.get_str_vec("signatures");
            if single_sig.is_none() && multi_sigs.is_empty() {
                return Err("missing `signature` or `signatures`".to_string());
            }
            let count = space.atomic_mutate_and_flush(|sp| {
                let mut cnt = 0usize;
                if let Some(ref sig) = single_sig {
                    sp.crystallize_contract(module_id, sig)?;
                    cnt += 1;
                }
                for sig in &multi_sigs {
                    sp.crystallize_contract(module_id, sig)?;
                    cnt += 1;
                }
                Ok(cnt)
            })?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("crystallized".to_string(), JsonVal::Num(count as f64)),
            ]))
        })(),
        ("POST", "/space/claim") => (|| {
            let agent_id = parsed.get_str("agent_id").ok_or("missing `agent_id`")?;
            let module_id = parsed.get_str("module_id").ok_or("missing `module_id`")?;
            let goal = parsed
                .get_str("task_goal")
                .unwrap_or("Implement leased module");
            let file_paths = parsed.get_str_vec("file_paths");
            let owned_symbols = parsed.get_str_vec("owned_symbols");
            let imports = parsed.get_str_vec("imports");
            let focus = space.atomic_mutate_and_flush(|sp| {
                sp.claim_and_focus(
                    agent_id,
                    module_id,
                    goal,
                    file_paths,
                    owned_symbols,
                    imports,
                )
                .map_err(|c| c.to_string())
            })?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                (
                    "fencing_token".to_string(),
                    JsonVal::Num(focus.fencing_token as f64),
                ),
                ("wave_id".to_string(), JsonVal::Num(focus.wave_id as f64)),
                ("base_commit".to_string(), JsonVal::Str(focus.base_commit)),
                (
                    "rendered_prompt".to_string(),
                    JsonVal::Str(focus.rendered_prompt),
                ),
            ]))
        })(),
        ("POST", "/space/propose-delta") => (|| {
            let agent_id = parsed.get_str("agent_id").ok_or("missing `agent_id`")?;
            let symbol = parsed.get_str("symbol").ok_or("missing `symbol`")?;
            let new_sig = parsed
                .get_str("new_signature")
                .ok_or("missing `new_signature`")?;
            let notified = space.atomic_mutate_and_flush(|sp| {
                sp.propose_contract_delta(agent_id, symbol, new_sig)
            })?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                (
                    "notified_agents".to_string(),
                    JsonVal::Arr(notified.into_iter().map(JsonVal::Str).collect()),
                ),
            ]))
        })(),
        ("POST", "/space/events") => (|| {
            let agent_id = parsed.get_str("agent_id").ok_or("missing `agent_id`")?;
            let evs: Vec<JsonVal> = space
                .poll_agent_events(agent_id)
                .into_iter()
                .map(|e| {
                    JsonVal::Obj(vec![
                        ("seq".to_string(), JsonVal::Num(e.seq as f64)),
                        ("kind".to_string(), JsonVal::Str(e.kind)),
                        ("source".to_string(), JsonVal::Str(e.source)),
                        ("subject".to_string(), JsonVal::Str(e.subject)),
                        ("detail".to_string(), JsonVal::Str(e.detail)),
                    ])
                })
                .collect();
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("events".to_string(), JsonVal::Arr(evs)),
            ]))
        })(),
        ("POST", "/space/submit") => (|| {
            let agent_id = parsed.get_str("agent_id").ok_or("missing `agent_id`")?;
            let token = parsed
                .get_u64("fencing_token")
                .ok_or("missing `fencing_token`")?;
            let msg = parsed.get_str("message").unwrap_or("");
            let arr = parsed
                .get("files")
                .and_then(JsonVal::as_arr)
                .ok_or("missing `files`")?;
            let mut files = Vec::with_capacity(arr.len());
            for item in arr {
                let rel = item.get_str("path").ok_or("missing `path`")?.to_string();
                let content = if let Some(c) = item.get_str("content") {
                    c.to_string()
                } else if let Some(sp) = item.get_str("src_path") {
                    let safe_path = space.validate_staging_src_path(Path::new(sp))?;
                    fs::read_to_string(&safe_path)
                        .map_err(|e| format!("failed to read `src_path` `{sp}`: {e}"))?
                } else {
                    return Err("each file requires `content` or `src_path`".to_string());
                };
                files.push(FileArtifact { path: rel, content });
            }
            let receipt = space.atomic_mutate_and_flush(|sp| {
                sp.submit_worker_changes(agent_id, token, &files, msg)
            })?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("git_ref".to_string(), JsonVal::Str(receipt.git_ref)),
                ("commit_oid".to_string(), JsonVal::Str(receipt.commit_oid)),
            ]))
        })(),
        ("POST", "/space/integrate") => (|| {
            let verify_cmd = parsed.get_str("verify_cmd");
            let sync_wt = parsed.get_bool("sync_worktree").unwrap_or(false);
            let partial = parsed.get_bool("partial").unwrap_or(false);
            let strict_clean = parsed.get_bool("strict_clean_worktree").unwrap_or(false);
            let rep = space.integrate_wave_full(verify_cmd, sync_wt, partial, strict_clean)?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(rep.passed)),
                ("passed".to_string(), JsonVal::Bool(rep.passed)),
                (
                    "partial_promotion".to_string(),
                    JsonVal::Bool(rep.partial_promotion),
                ),
                (
                    "semantic_short_circuit".to_string(),
                    JsonVal::Bool(rep.semantic_short_circuit),
                ),
                ("wave_id".to_string(), JsonVal::Num(rep.wave_id as f64)),
                (
                    "promoted_commit_oid".to_string(),
                    match rep.promoted_commit_oid {
                        Some(oid) => JsonVal::Str(oid),
                        None => JsonVal::Null,
                    },
                ),
                (
                    "integrated_agents".to_string(),
                    JsonVal::Arr(
                        rep.integrated_agents
                            .into_iter()
                            .map(JsonVal::Str)
                            .collect(),
                    ),
                ),
                (
                    "culprit_agents".to_string(),
                    JsonVal::Arr(rep.culprit_agents.into_iter().map(JsonVal::Str).collect()),
                ),
                ("diagnostic".to_string(), JsonVal::Str(rep.diagnostic)),
            ]))
        })(),
        ("POST", "/space/verify-mux") => (|| {
            let run_tests = !parsed.get_bool("metadata_only").unwrap_or(false);
            let arr = parsed
                .get("candidates")
                .and_then(JsonVal::as_arr)
                .ok_or("missing `candidates` array")?;
            let mut cands = Vec::with_capacity(arr.len());
            for item in arr {
                let id = item.get_str("id").ok_or("missing `id`")?.to_string();
                let code = if let Some(c) = item.get_str("content") {
                    c.to_string()
                } else if let Some(sp) = item.get_str("src_path") {
                    let safe_path = space.validate_staging_src_path(Path::new(sp))?;
                    fs::read_to_string(&safe_path)
                        .map_err(|e| format!("failed to read `{sp}`: {e}"))?
                } else {
                    return Err("each candidate requires `content` or `src_path`".to_string());
                };
                cands.push((id, code));
            }
            let rep = verify_multiplexed_rust_candidates(&cands, run_tests)?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                (
                    "rustc_invocations".to_string(),
                    JsonVal::Num(rep.rustc_invocations as f64),
                ),
                ("elapsed_ms".to_string(), JsonVal::Num(rep.elapsed_ms)),
                (
                    "passed_candidates".to_string(),
                    JsonVal::Arr(
                        rep.passed_candidates
                            .into_iter()
                            .map(JsonVal::Str)
                            .collect(),
                    ),
                ),
                (
                    "rejected_candidates".to_string(),
                    JsonVal::Arr(
                        rep.rejected_candidates
                            .into_iter()
                            .map(|(id, diag)| {
                                JsonVal::Obj(vec![
                                    ("id".to_string(), JsonVal::Str(id)),
                                    ("diagnostic".to_string(), JsonVal::Str(diag)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]))
        })(),
        ("POST", "/space/register-oracle") => (|| {
            let slot_id = parsed.get_str("slot_id").ok_or("missing `slot_id`")?;
            let module_id = parsed.get_str("module_id").ok_or("missing `module_id`")?;
            let target_path = parsed
                .get_str("target_path")
                .ok_or("missing `target_path`")?;
            let placeholder = parsed
                .get_str("placeholder")
                .unwrap_or("DEFERRED_ORACLE_SLOT");
            let slot = space.atomic_mutate_and_flush(|sp| {
                sp.register_oracle_slot(slot_id, module_id, target_path, placeholder)
            })?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("slot_id".to_string(), JsonVal::Str(slot.slot_id)),
                (
                    "fencing_token".to_string(),
                    JsonVal::Num(slot.fencing_token as f64),
                ),
            ]))
        })(),
        ("POST", "/space/bind-oracle") => (|| {
            let slot_id = parsed.get_str("slot_id").ok_or("missing `slot_id`")?;
            let val = parsed.get_str("value");
            let full_override = match parsed.get_str("src_path") {
                Some(sp) => {
                    let safe_path = space.validate_staging_src_path(Path::new(sp))?;
                    Some(
                        fs::read_to_string(&safe_path)
                            .map_err(|e| format!("failed to read `src_path` `{sp}`: {e}"))?,
                    )
                }
                None => parsed.get_str("content").map(ToOwned::to_owned),
            };
            let receipt = space.atomic_mutate_and_flush(|sp| {
                sp.bind_oracle_slot(slot_id, val, full_override.as_deref())
            })?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("git_ref".to_string(), JsonVal::Str(receipt.git_ref)),
                ("commit_oid".to_string(), JsonVal::Str(receipt.commit_oid)),
            ]))
        })(),
        ("POST", "/space/what-if") => (|| {
            let change_str = parsed.get_str("change").ok_or("missing `change`")?;
            let budget = parsed.get_u64("budget_tokens").unwrap_or(250) as usize;
            let max_hops = parsed.get_u64("max_caller_hops").unwrap_or(3) as usize;
            let cfg = WhatIfConfig {
                budget_tokens: budget,
                max_caller_hops: max_hops,
                include_direct_callees: true,
            };
            let change = HypotheticalChange::parse_cli_change(change_str);
            let report = space.evaluate_what_if(&change, &cfg)?;
            Ok(report.to_json_val())
        })(),
        ("POST", "/space/add-constraint") => (|| {
            let module_id = parsed.get_str("module_id").unwrap_or("global");
            let statement = parsed.get_str("statement").ok_or("missing `statement`")?;
            let total = space
                .atomic_mutate_and_flush(|sp| sp.register_spec_constraint(module_id, statement))?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("constraints_count".to_string(), JsonVal::Num(total as f64)),
            ]))
        })(),
        ("POST", "/space/abort") => (|| {
            let slot_id = parsed.get_str("slot_id").map(ToOwned::to_owned);
            let agent_id = parsed.get_str("agent_id").map(ToOwned::to_owned);
            let aborted = space.atomic_mutate_and_flush(|sp| {
                if let Some(ref sid) = slot_id {
                    sp.abort_oracle_slot(sid)
                } else if let Some(ref aid) = agent_id {
                    sp.abort_worker(aid)
                } else {
                    Err("missing `agent_id` or `slot_id`".to_string())
                }
            })?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("aborted".to_string(), JsonVal::Bool(aborted)),
            ]))
        })(),
        _ => Err(format!("unknown space route `{method} {path}`")),
    };

    match res {
        Ok(val) => {
            let _ = write_json_response(stream, 200, &val.to_json_string());
        }
        Err(e) => {
            let err = format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e));
            let _ = write_json_response(stream, 400, &err);
        }
    }
}

/// Load a [`LunasenseEngine`] from a `.lsidx` path on disk.
pub fn load_engine_from_file(path: &Path) -> Result<LunasenseEngine<SubwordTokenizer>, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    LunasenseEngine::from_lsidx_bytes(&bytes, GateConfig::default())
        .map_err(|e| format!("corrupt index {}: {e}", path.display()))
}

/// Issue a single HTTP/1.1 request (`GET` or `POST` JSON) to a loopback daemon and return `(status_code, body)`.
pub fn send_daemon_request(
    addr: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<(u16, String), String> {
    send_daemon_request_with_token(addr, method, path, json_body, None)
}

/// Issue a single HTTP/1.1 request (`GET` or `POST` JSON) with an optional Bearer token to a loopback daemon.
pub fn send_daemon_request_with_token(
    addr: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    bearer_token: Option<&str>,
) -> Result<(u16, String), String> {
    if method.is_empty()
        || method.bytes().any(|b| b <= b' ')
        || addr.bytes().any(|b| b <= b' ')
        || path.is_empty()
        || path.bytes().any(|b| b <= b' ')
    {
        return Err("invalid whitespace or control character in daemon request line".to_string());
    }
    let sock_addr: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid daemon address `{addr}`: {e}"))?;
    let auth_hdr = match bearer_token {
        Some(raw_tok) => {
            let tok = raw_tok.trim();
            if tok.is_empty() || tok.contains('\r') || tok.contains('\n') {
                return Err("invalid empty or control-char bearer token".to_string());
            }
            if !is_loopback_ip(sock_addr.ip()) {
                return Err(format!(
                    "refusing to transmit plaintext Bearer token over unencrypted HTTP to non-loopback address `{}`",
                    sock_addr.ip()
                ));
            }
            format!("Authorization: Bearer {tok}\r\n")
        }
        None => String::new(),
    };
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(1200))
        .map_err(|e| format!("connect {sock_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_nodelay(true);

    let body = json_body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write {sock_addr}: {e}"))?;

    let mut resp_bytes = Vec::with_capacity(1024);
    stream
        .read_to_end(&mut resp_bytes)
        .map_err(|e| format!("read {sock_addr}: {e}"))?;
    let raw = String::from_utf8_lossy(&resp_bytes);
    let Some(split_idx) = raw.find("\r\n\r\n") else {
        return Err("malformed HTTP response from daemon".to_string());
    };
    let head = &raw[..split_idx];
    let payload = raw[split_idx + 4..].to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status, payload))
}

fn handle_graft_bin_route(stream: &mut TcpStream, state: &DaemonState, raw_body: &[u8]) {
    if raw_body.len() < 24 || raw_body[0..4] != GRAFT_BIN_REQ_MAGIC {
        let _ = write_binary_response(stream, 400, b"ERR_BAD_LGBQ_HEADER");
        return;
    }
    let version = u16::from_le_bytes([raw_body[4], raw_body[5]]);
    if version != 1 {
        let _ = write_binary_response(stream, 400, b"ERR_LGBQ_VERSION");
        return;
    }
    let dfa_state_raw = u16::from_le_bytes([raw_body[6], raw_body[7]]) as u32;
    let epoch = i64::from_le_bytes([
        raw_body[8],
        raw_body[9],
        raw_body[10],
        raw_body[11],
        raw_body[12],
        raw_body[13],
        raw_body[14],
        raw_body[15],
    ]);
    let prefix_len = u16::from_le_bytes([raw_body[16], raw_body[17]]) as usize;
    let mtp_count = raw_body[18] as usize;
    let flags = raw_body[19];
    let prompt_len =
        u32::from_le_bytes([raw_body[20], raw_body[21], raw_body[22], raw_body[23]]) as usize;

    let expected_len = 24usize
        .saturating_add(prefix_len.saturating_mul(4))
        .saturating_add(mtp_count.saturating_mul(24))
        .saturating_add(prompt_len);
    if raw_body.len() != expected_len {
        let _ = write_binary_response(stream, 400, b"ERR_LGBQ_LEN_MISMATCH");
        return;
    }

    let mut pos = 24usize;
    let mut prefix_tokens = Vec::with_capacity(prefix_len.min(1024));
    for _ in 0..prefix_len {
        prefix_tokens.push(u32::from_le_bytes([
            raw_body[pos],
            raw_body[pos + 1],
            raw_body[pos + 2],
            raw_body[pos + 3],
        ]));
        pos += 4;
    }
    let mut mtp_branches = Vec::with_capacity(mtp_count.min(8));
    for _ in 0..mtp_count {
        let mut toks = [0u32; 4];
        for slot in &mut toks {
            *slot = u32::from_le_bytes([
                raw_body[pos],
                raw_body[pos + 1],
                raw_body[pos + 2],
                raw_body[pos + 3],
            ]);
            pos += 4;
        }
        let blen = raw_body[pos] as usize;
        pos += 4;
        let conf_q16 = u32::from_le_bytes([
            raw_body[pos],
            raw_body[pos + 1],
            raw_body[pos + 2],
            raw_body[pos + 3],
        ]);
        pos += 4;
        if (1..=4).contains(&blen) {
            mtp_branches.push(MtpLookaheadBranch::new(&toks[..blen], conf_q16));
        }
    }
    let Ok(prompt_str) = std::str::from_utf8(&raw_body[pos..pos + prompt_len]) else {
        let _ = write_binary_response(stream, 400, b"ERR_LGBQ_UTF8");
        return;
    };

    let t0 = Instant::now();
    let filter = EpochFilter::new(epoch);
    let mut tree = GraftedDraftTree::empty();
    let include_mask = (flags & GRAFT_BIN_FLAG_INCLUDE_BITMASK) != 0;
    let mut bitmask = VocabBitmask200k::new_all_allowed();

    {
        let g = state.engine.read().expect("engine read");
        let bb = state.blackboard.read().expect("blackboard read");
        g.graft_for_prefix(
            prompt_str,
            &prefix_tokens,
            &mtp_branches,
            &filter,
            Some(&*bb),
            &MtpGraftConfig::default(),
            &mut tree,
        );
        if include_mask {
            let vocab_cap = g.tokenizer().vocab_size().clamp(256, VOCAB_200K_SIZE);
            let _ = ContractDfaState::from_u32(dfa_state_raw).unwrap_or_default();
            bitmask.clear_above(vocab_cap);
        }
    }
    let latency_ns = t0.elapsed().as_nanos() as u64;
    state.queries_served.fetch_add(1, Ordering::Relaxed);
    if !tree.is_empty() {
        state.fires_total.fetch_add(1, Ordering::Relaxed);
    }

    let mut payload = Vec::with_capacity(3_592 + if include_mask { 25_000 } else { 0 });
    tree.write_le_into(&mut payload);
    if include_mask {
        bitmask.write_le_into(&mut payload);
    }
    let payload_crc = crc32_ieee(&payload);

    let mut resp = Vec::with_capacity(32 + payload.len());
    resp.extend_from_slice(&GRAFT_BIN_RESP_MAGIC);
    resp.extend_from_slice(&1u16.to_le_bytes());
    resp.extend_from_slice(&(flags as u16).to_le_bytes());
    resp.extend_from_slice(&latency_ns.to_le_bytes());
    resp.extend_from_slice(&payload_crc.to_le_bytes());
    resp.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    resp.extend_from_slice(&0u64.to_le_bytes());
    resp.extend_from_slice(&payload);

    let _ = write_binary_response(stream, 200, &resp);
}

/// Issue a single binary HTTP/1.1 `POST` (e.g. `/graft-bin`) to a loopback daemon and return `(status_code, raw_body)`.
pub fn send_daemon_binary_request(
    addr: &str,
    path: &str,
    raw_body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    send_daemon_binary_request_with_token(addr, path, raw_body, None)
}

/// Issue a single binary HTTP/1.1 `POST` (e.g. `/graft-bin`) with an optional Bearer token to a loopback daemon.
pub fn send_daemon_binary_request_with_token(
    addr: &str,
    path: &str,
    raw_body: &[u8],
    bearer_token: Option<&str>,
) -> Result<(u16, Vec<u8>), String> {
    if addr.bytes().any(|b| b <= b' ') || path.is_empty() || path.bytes().any(|b| b <= b' ') {
        return Err(
            "invalid whitespace or control character in daemon binary request line".to_string(),
        );
    }
    let sock_addr: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid daemon address `{addr}`: {e}"))?;
    let auth_hdr = match bearer_token {
        Some(raw_tok) => {
            let tok = raw_tok.trim();
            if tok.is_empty() || tok.contains('\r') || tok.contains('\n') {
                return Err("invalid empty or control-char bearer token".to_string());
            }
            if !is_loopback_ip(sock_addr.ip()) {
                return Err(format!(
                    "refusing to transmit plaintext Bearer token over unencrypted HTTP to non-loopback address `{}`",
                    sock_addr.ip()
                ));
            }
            format!("Authorization: Bearer {tok}\r\n")
        }
        None => String::new(),
    };
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(1200))
        .map_err(|e| format!("connect {sock_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_nodelay(true);

    let hdr = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        raw_body.len()
    );
    stream
        .write_all(hdr.as_bytes())
        .map_err(|e| format!("write header {sock_addr}: {e}"))?;
    stream
        .write_all(raw_body)
        .map_err(|e| format!("write body {sock_addr}: {e}"))?;

    let mut resp_bytes = Vec::with_capacity(4096);
    stream
        .read_to_end(&mut resp_bytes)
        .map_err(|e| format!("read {sock_addr}: {e}"))?;
    let Some(split_idx) = find_double_crlf(&resp_bytes) else {
        return Err("malformed HTTP response from daemon".to_string());
    };
    let head = String::from_utf8_lossy(&resp_bytes[..split_idx]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status, resp_bytes[split_idx + 4..].to_vec()))
}

fn write_binary_response(
    stream: &mut TcpStream,
    status: u16,
    raw_body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        raw_body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(raw_body)?;
    stream.flush()
}

fn read_http_request_bytes(
    stream: &mut TcpStream,
) -> Option<(String, String, Option<String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let mut header_end: Option<usize> = None;

    while header_end.is_none() {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HTTP_REQUEST_BYTES {
            return None;
        }
        header_end = find_double_crlf(&buf);
    }

    let h_end = header_end?;
    let header_str = std::str::from_utf8(&buf[..h_end]).ok()?;
    let mut lines = header_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut content_len = 0usize;
    let mut bearer_token: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok()?;
            } else if kt.eq_ignore_ascii_case("authorization") {
                let vt = v.trim();
                let vb = vt.as_bytes();
                if vb.len() >= 7 && vb[..7].eq_ignore_ascii_case(b"bearer ") {
                    let tok = vt[7..].trim();
                    if !tok.is_empty() {
                        bearer_token = Some(tok.to_string());
                    }
                }
            }
        }
    }
    if content_len > MAX_HTTP_REQUEST_BYTES {
        return None;
    }

    let body_start = h_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    if buf.len() < body_start + content_len {
        return None;
    }
    let body = buf[body_start..body_start + content_len].to_vec();
    Some((method, path, bearer_token, body))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    json_body: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let pkt = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    stream.write_all(pkt.as_bytes())?;
    stream.flush()
}

/// Minimal zero-dependency JSON field extractor for `"key": "string"`.
pub fn json_extract_string(json: &str, key: &str) -> Option<String> {
    JsonVal::parse(json)
        .ok()
        .and_then(|v| v.get_str(key).map(ToOwned::to_owned))
}

/// Minimal zero-dependency JSON field extractor for `"key": 123` (signed `i64`).
pub fn json_extract_i64(json: &str, key: &str) -> Option<i64> {
    JsonVal::parse(json).ok().and_then(|v| v.get_i64(key))
}

/// Minimal zero-dependency JSON field extractor for `"key": ["a", "b"]`.
pub fn json_extract_string_array(json: &str, key: &str) -> Option<Vec<String>> {
    let parsed = JsonVal::parse(json).ok()?;
    parsed.get(key)?.as_arr().map(|arr| {
        arr.iter()
            .filter_map(|x| x.as_str().map(ToOwned::to_owned))
            .collect()
    })
}
