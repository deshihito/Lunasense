//! Zero-dependency resident loopback HTTP/JSON daemon (`127.0.0.1:18765`) keeping
//! [`LunasenseEngine`] AND [`AgentGitSpace`] hot in RAM (`0` disk I/O per query, shared
//! multi-process Stigmergic Space across concurrent coding agents).

use crate::gate::{GateConfig, GateDecision};
use crate::json::JsonVal;
use crate::oracle::EpochFilter;
use crate::space::{AgentGitSpace, FileArtifact};
use crate::tokenizer::SubwordTokenizer;
use crate::LunasenseEngine;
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

/// Shared hot-resident state served by [`DaemonServer`].
pub struct DaemonState {
    engine: RwLock<LunasenseEngine<SubwordTokenizer>>,
    index_path: RwLock<PathBuf>,
    space: RwLock<Option<Arc<AgentGitSpace>>>,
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
        Ok(Self {
            listener,
            local_addr,
            state: Arc::new(DaemonState::new(engine, index_path)),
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
    let Some((method, path, body)) = read_http_request(stream) else {
        let _ = write_json_response(stream, 400, "{\"ok\":false,\"error\":\"malformed_http\"}");
        return;
    };

    if path.starts_with("/space/") {
        handle_space_route(stream, state, &method, &path, &body);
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
            let Some(prefix) = json_extract_string(&body, "prefix") else {
                let _ =
                    write_json_response(stream, 400, "{\"ok\":false,\"error\":\"missing_prefix\"}");
                return;
            };
            let prompt = json_extract_string(&body, "prompt").unwrap_or_default();
            let epoch = json_extract_i64(&body, "epoch").unwrap_or(0);
            let filter = EpochFilter::new(epoch);

            let t0 = Instant::now();
            let decision = {
                let g = state.engine.read().expect("engine read");
                g.draft_for_prefix(&prompt, &prefix, &filter)
            };
            let engine_us = t0.elapsed().as_nanos() as f64 / 1000.0;
            state.queries_served.fetch_add(1, Ordering::Relaxed);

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
                        "{{\"ok\":true,\"status\":\"fire\",\"engine_latency_us\":{engine_us:.2},\"bayesian_lcb\":{bayesian_lcb:.4},\"matched_suffix_len\":{matched_suffix_len},\"used_bpe_healing\":{used_bpe_healing},\"continuation\":\"{}\",\"full_reference\":\"{}\"}}",
                        escape_json(&continuation),
                        escape_json(&full_reference)
                    );
                    let _ = write_json_response(stream, 200, &resp);
                }
                GateDecision::Passthrough { reason } => {
                    let resp = format!(
                        "{{\"ok\":true,\"status\":\"passthrough\",\"reason\":\"{reason}\",\"engine_latency_us\":{engine_us:.2}}}"
                    );
                    let _ = write_json_response(stream, 200, &resp);
                }
            }
        }
        ("POST", "/augment") => {
            let prompt = json_extract_string(&body, "prompt").unwrap_or_default();
            let prefixes = json_extract_string_array(&body, "prefixes").unwrap_or_default();
            let epoch = json_extract_i64(&body, "epoch").unwrap_or(0);
            let filter = EpochFilter::new(epoch);

            let probe_refs: Vec<&str> = prefixes.iter().map(String::as_str).collect();
            let t0 = Instant::now();
            let (augmented, decisions) = {
                let g = state.engine.read().expect("engine read");
                g.augment_user_prompt(&prompt, &probe_refs, &filter)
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

    let res: Result<JsonVal, String> = match (method, path) {
        ("POST", "/space/crystallize") => (|| {
            let module_id = parsed.get_str("module_id").ok_or("missing `module_id`")?;
            let mut count = 0usize;
            if let Some(sig) = parsed.get_str("signature") {
                space.crystallize_contract(module_id, sig)?;
                count += 1;
            }
            for sig in parsed.get_str_vec("signatures") {
                space.crystallize_contract(module_id, &sig)?;
                count += 1;
            }
            if count == 0 {
                return Err("missing `signature` or `signatures`".to_string());
            }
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
            let focus = space
                .claim_and_focus(
                    agent_id,
                    module_id,
                    goal,
                    parsed.get_str_vec("file_paths"),
                    parsed.get_str_vec("owned_symbols"),
                    parsed.get_str_vec("imports"),
                )
                .map_err(|c| c.to_string())?;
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
            let notified = space.propose_contract_delta(agent_id, symbol, new_sig)?;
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
                    fs::read_to_string(sp)
                        .map_err(|e| format!("failed to read `src_path` `{sp}`: {e}"))?
                } else {
                    return Err("each file requires `content` or `src_path`".to_string());
                };
                files.push(FileArtifact { path: rel, content });
            }
            let receipt = space.submit_worker_changes(agent_id, token, &files, msg)?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("git_ref".to_string(), JsonVal::Str(receipt.git_ref)),
                ("commit_oid".to_string(), JsonVal::Str(receipt.commit_oid)),
            ]))
        })(),
        ("POST", "/space/integrate") => (|| {
            let verify_cmd = parsed.get_str("verify_cmd");
            let sync_wt = parsed.get_bool("sync_worktree").unwrap_or(false);
            let rep = space.integrate_wave(verify_cmd, sync_wt)?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(rep.passed)),
                ("passed".to_string(), JsonVal::Bool(rep.passed)),
                ("wave_id".to_string(), JsonVal::Num(rep.wave_id as f64)),
                (
                    "promoted_commit_oid".to_string(),
                    match rep.promoted_commit_oid {
                        Some(oid) => JsonVal::Str(oid),
                        None => JsonVal::Null,
                    },
                ),
                (
                    "culprit_agents".to_string(),
                    JsonVal::Arr(rep.culprit_agents.into_iter().map(JsonVal::Str).collect()),
                ),
                ("diagnostic".to_string(), JsonVal::Str(rep.diagnostic)),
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
            let slot = space.register_oracle_slot(slot_id, module_id, target_path, placeholder)?;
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
                Some(sp) => Some(
                    fs::read_to_string(sp)
                        .map_err(|e| format!("failed to read `src_path` `{sp}`: {e}"))?,
                ),
                None => parsed.get_str("content").map(ToOwned::to_owned),
            };
            let receipt = space.bind_oracle_slot(slot_id, val, full_override.as_deref())?;
            Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                ("git_ref".to_string(), JsonVal::Str(receipt.git_ref)),
                ("commit_oid".to_string(), JsonVal::Str(receipt.commit_oid)),
            ]))
        })(),
        ("POST", "/space/abort") => (|| {
            let aborted = if let Some(sid) = parsed.get_str("slot_id") {
                space.abort_oracle_slot(sid)?
            } else if let Some(aid) = parsed.get_str("agent_id") {
                space.abort_worker(aid)?
            } else {
                return Err("missing `agent_id` or `slot_id`".to_string());
            };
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
    let sock_addr: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid daemon address `{addr}`: {e}"))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(1200))
        .map_err(|e| format!("connect {sock_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_nodelay(true);

    let body = json_body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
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
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok()?;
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
    let body = std::str::from_utf8(&buf[body_start..body_start + content_len])
        .ok()?
        .to_string();
    Some((method, path, body))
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
