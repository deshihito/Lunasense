//! **Zero-Dependency Model Context Protocol (MCP) Server (`v0.4.0`)** — Fuses `AgentGithub`'s
//! `agh-mcp` & `agh setup` directly with `Lunasense`'s Push-MTP engine and [`AgentGitSpace`].
//!
//! Supports both newline-delimited JSON-RPC 2.0 (MCP `2024-11-05` / `2025-03-26` stdio standard)
//! and `Content-Length` framed JSON-RPC automatically, enabling Claude Code, Gemini CLI, Cursor,
//! and OpenAI Codex CLI agents to coordinate simultaneously on one shared Stigmergic Space.

use crate::blast::{HypotheticalChange, WhatIfConfig};
use crate::blitz::{
    blitz_report_to_json, pack_report_to_json_with_options, parse_luna_patches,
    parse_luna_response_stream, resolve_default_sync_worktree, run_blitz, run_list_symbols,
    run_pack, symbol_list_report_to_json, BlitzConfig, BlitzResponseInput, PackTarget,
};
use crate::dfa::{ContractDfaState, VocabBitmask200k, VOCAB_200K_SIZE};
use crate::gate::GateDecision;
use crate::graft::{AdaptiveSessionStore, GraftedDraftTree, MtpGraftConfig, MtpLookaheadBranch};
use crate::json::JsonVal;
use crate::oracle::EpochFilter;
use crate::space::{AgentGitSpace, FileArtifact};
use crate::swarm::StigmergicBlackboard;
use crate::tokenizer::{SubwordTokenizer, Tokenizer};
use crate::verify::verify_multiplexed_rust_candidates;
use crate::LunasenseEngine;
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Unified MCP server exposing both `< 5 µs` Epistemic Push-MTP (`lunasense_draft`) and
/// multi-agent Stigmergic Shared Space coordination (`space_*` tools).
pub struct McpServer {
    space: Arc<AgentGitSpace>,
    engine: Option<Arc<RwLock<LunasenseEngine<SubwordTokenizer>>>>,
    adaptive_sessions: RwLock<AdaptiveSessionStore>,
    blackboard: RwLock<Option<StigmergicBlackboard>>,
}

impl McpServer {
    /// Construct an [`McpServer`] bound to an [`AgentGitSpace`] and optional [`LunasenseEngine`].
    pub const fn new(
        space: Arc<AgentGitSpace>,
        engine: Option<Arc<RwLock<LunasenseEngine<SubwordTokenizer>>>>,
    ) -> Self {
        Self {
            space,
            engine,
            adaptive_sessions: RwLock::new(AdaptiveSessionStore::new()),
            blackboard: RwLock::new(None),
        }
    }

    /// Borrow the underlying [`AgentGitSpace`].
    pub fn space(&self) -> &Arc<AgentGitSpace> {
        &self.space
    }

    /// Run the blocking MCP stdio transport loop over `reader` and `writer`.
    pub fn run_stdio<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), String> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("MCP stdin read error: {e}"))?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if trimmed
                .get(..15)
                .is_some_and(|p| p.eq_ignore_ascii_case("content-length:"))
            {
                let len_str = trimmed[15..].trim();
                let content_len: usize = len_str
                    .parse()
                    .map_err(|_| format!("invalid Content-Length `{len_str}`"))?;
                loop {
                    line.clear();
                    let hn = reader
                        .read_line(&mut line)
                        .map_err(|e| format!("MCP header read error: {e}"))?;
                    if hn == 0 || line.trim().is_empty() {
                        break;
                    }
                }
                let mut payload_buf = vec![0u8; content_len];
                reader
                    .read_exact(&mut payload_buf)
                    .map_err(|e| format!("MCP body read error: {e}"))?;
                let body = String::from_utf8(payload_buf)
                    .map_err(|_| "invalid UTF-8 in MCP payload".to_string())?;
                if let Some(resp) = self.handle_jsonrpc_str(&body) {
                    write!(writer, "Content-Length: {}\r\n\r\n{}", resp.len(), resp)
                        .map_err(|e| format!("MCP stdout write error: {e}"))?;
                    writer
                        .flush()
                        .map_err(|e| format!("MCP stdout flush error: {e}"))?;
                }
            } else if let Some(resp) = self.handle_jsonrpc_str(trimmed) {
                writeln!(writer, "{resp}").map_err(|e| format!("MCP stdout write error: {e}"))?;
                writer
                    .flush()
                    .map_err(|e| format!("MCP stdout flush error: {e}"))?;
            }
        }
        Ok(())
    }

    /// Process a single JSON-RPC 2.0 request string. Returns `None` for notifications (`id` omitted).
    pub fn handle_jsonrpc_str(&self, raw_json: &str) -> Option<String> {
        let parsed = match JsonVal::parse(raw_json) {
            Ok(v) => v,
            Err(e) => {
                return Some(jsonrpc_error(
                    JsonVal::Null,
                    -32700,
                    &format!("parse error: {e}"),
                ));
            }
        };

        let id_opt = parsed.get("id").cloned();
        let method = parsed.get_str("method").unwrap_or_default();

        // Notifications (no `id`) receive no response frame per JSON-RPC 2.0.
        let id = id_opt?;

        let params = parsed
            .get("params")
            .cloned()
            .unwrap_or(JsonVal::Obj(Vec::new()));

        match method {
            "initialize" => {
                let result = JsonVal::Obj(vec![
                    (
                        "protocolVersion".to_string(),
                        JsonVal::Str("2024-11-05".to_string()),
                    ),
                    (
                        "capabilities".to_string(),
                        JsonVal::Obj(vec![("tools".to_string(), JsonVal::Obj(Vec::new()))]),
                    ),
                    (
                        "serverInfo".to_string(),
                        JsonVal::Obj(vec![
                            (
                                "name".to_string(),
                                JsonVal::Str("lunasense-space-mcp".to_string()),
                            ),
                            (
                                "version".to_string(),
                                JsonVal::Str(env!("CARGO_PKG_VERSION").to_string()),
                            ),
                        ]),
                    ),
                    (
                        "instructions".to_string(),
                        JsonVal::Str(zero_shot_orchestration_instructions().to_string()),
                    ),
                ]);
                Some(jsonrpc_ok(id, result))
            }
            "ping" => Some(jsonrpc_ok(id, JsonVal::Obj(Vec::new()))),
            "tools/list" => Some(jsonrpc_ok(id, build_tools_list())),
            "tools/call" => {
                let Some(tool_name) = params.get_str("name") else {
                    return Some(jsonrpc_error(id, -32602, "missing `params.name`"));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or(JsonVal::Obj(Vec::new()));
                match self.dispatch_tool_call(tool_name, &args) {
                    Ok(payload) => Some(jsonrpc_ok(id, wrap_mcp_tool_content(payload, false))),
                    Err(err_msg) => Some(jsonrpc_ok(
                        id,
                        wrap_mcp_tool_content(
                            JsonVal::Obj(vec![
                                ("ok".to_string(), JsonVal::Bool(false)),
                                ("error".to_string(), JsonVal::Str(err_msg)),
                            ]),
                            true,
                        ),
                    )),
                }
            }
            other => Some(jsonrpc_error(
                id,
                -32601,
                &format!("method not found: `{other}`"),
            )),
        }
    }

    fn dispatch_tool_call(&self, name: &str, args: &JsonVal) -> Result<JsonVal, String> {
        match name {
            "space_status" => Ok(self.space.status_json()),
            "space_guide" => Ok(JsonVal::Obj(vec![
                ("ok".to_string(), JsonVal::Bool(true)),
                (
                    "instructions".to_string(),
                    JsonVal::Str(zero_shot_orchestration_instructions().to_string()),
                ),
                (
                    "agh_compat_state_ref".to_string(),
                    JsonVal::Str(crate::space::AGH_COMPAT_STATE_REF.to_string()),
                ),
            ])),
            "space_intent_create" => {
                let title = args.get_str("title").ok_or("missing `title`")?;
                let module_id = args.get_str("module_id").ok_or("missing `module_id`")?;
                let target_paths = args.get_str_vec("target_paths");
                let owned_symbols = args.get_str_vec("owned_symbols");
                let it = self.space.atomic_mutate_and_flush(|sp| {
                    sp.create_intent(title, module_id, target_paths, owned_symbols)
                })?;
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("intent_id".to_string(), JsonVal::Num(it.intent_id as f64)),
                    ("module_id".to_string(), JsonVal::Str(it.module_id)),
                    (
                        "status".to_string(),
                        JsonVal::Str(it.status.as_str().to_string()),
                    ),
                ]))
            }
            "space_crystallize" => {
                let module_id = args.get_str("module_id").ok_or("missing `module_id`")?;
                let single_sig = args.get_str("signature").map(ToOwned::to_owned);
                let multi_sigs = args.get_str_vec("signatures");
                if single_sig.is_none() && multi_sigs.is_empty() {
                    return Err("provide `signature` or `signatures`".to_string());
                }
                let crystallized = self.space.atomic_mutate_and_flush(|sp| {
                    let mut out = Vec::new();
                    if let Some(ref sig) = single_sig {
                        let c = sp.crystallize_contract(module_id, sig)?;
                        out.push(JsonVal::Obj(vec![
                            ("symbol".to_string(), JsonVal::Str(c.symbol)),
                            ("signature".to_string(), JsonVal::Str(c.signature)),
                        ]));
                    }
                    for sig in &multi_sigs {
                        let c = sp.crystallize_contract(module_id, sig)?;
                        out.push(JsonVal::Obj(vec![
                            ("symbol".to_string(), JsonVal::Str(c.symbol)),
                            ("signature".to_string(), JsonVal::Str(c.signature)),
                        ]));
                    }
                    Ok(out)
                })?;
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("module_id".to_string(), JsonVal::Str(module_id.to_string())),
                    ("count".to_string(), JsonVal::Num(crystallized.len() as f64)),
                    ("contracts".to_string(), JsonVal::Arr(crystallized)),
                ]))
            }
            "space_claim" => {
                let agent_id = args.get_str("agent_id").ok_or("missing `agent_id`")?;
                let module_id = args.get_str("module_id").ok_or("missing `module_id`")?;
                let task_goal = args
                    .get_str("task_goal")
                    .unwrap_or("Implement leased module");
                let file_paths = args.get_str_vec("file_paths");
                let owned_symbols = args.get_str_vec("owned_symbols");
                let imports = args.get_str_vec("imports");

                let focus = self.space.atomic_mutate_and_flush(|sp| {
                    sp.claim_and_focus(
                        agent_id,
                        module_id,
                        task_goal,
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
                    ("module_id".to_string(), JsonVal::Str(focus.module_id)),
                    (
                        "neighbor_modules".to_string(),
                        JsonVal::Arr(
                            focus
                                .neighbor_modules
                                .into_iter()
                                .map(JsonVal::Str)
                                .collect(),
                        ),
                    ),
                    (
                        "owned_contracts".to_string(),
                        JsonVal::Arr(
                            focus
                                .owned_contracts
                                .into_iter()
                                .map(|c| JsonVal::Str(c.signature))
                                .collect(),
                        ),
                    ),
                    (
                        "neighbor_contracts".to_string(),
                        JsonVal::Arr(
                            focus
                                .neighbor_contracts
                                .into_iter()
                                .map(|c| {
                                    JsonVal::Obj(vec![
                                        ("module_id".to_string(), JsonVal::Str(c.module_id)),
                                        ("symbol".to_string(), JsonVal::Str(c.symbol)),
                                        ("signature".to_string(), JsonVal::Str(c.signature)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "rendered_prompt".to_string(),
                        JsonVal::Str(focus.rendered_prompt),
                    ),
                ]))
            }
            "space_propose_delta" => {
                let agent_id = args.get_str("agent_id").ok_or("missing `agent_id`")?;
                let symbol = args.get_str("symbol").ok_or("missing `symbol`")?;
                let new_sig = args
                    .get_str("new_signature")
                    .ok_or("missing `new_signature`")?;
                let notified = self.space.atomic_mutate_and_flush(|sp| {
                    sp.propose_contract_delta(agent_id, symbol, new_sig)
                })?;
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("symbol".to_string(), JsonVal::Str(symbol.to_string())),
                    (
                        "notified_agents".to_string(),
                        JsonVal::Arr(notified.into_iter().map(JsonVal::Str).collect()),
                    ),
                ]))
            }
            "space_poll_events" => {
                let agent_id = args.get_str("agent_id").ok_or("missing `agent_id`")?;
                let events = self.space.poll_agent_events(agent_id);
                let arr: Vec<JsonVal> = events
                    .into_iter()
                    .map(|ev| {
                        JsonVal::Obj(vec![
                            ("seq".to_string(), JsonVal::Num(ev.seq as f64)),
                            ("kind".to_string(), JsonVal::Str(ev.kind)),
                            ("source".to_string(), JsonVal::Str(ev.source)),
                            ("subject".to_string(), JsonVal::Str(ev.subject)),
                            ("detail".to_string(), JsonVal::Str(ev.detail)),
                        ])
                    })
                    .collect();
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("events".to_string(), JsonVal::Arr(arr)),
                ]))
            }
            "space_submit" => {
                let agent_id = args.get_str("agent_id").ok_or("missing `agent_id`")?;
                let fencing_token = args
                    .get_u64("fencing_token")
                    .ok_or("missing `fencing_token`")?;
                let message = args.get_str("message").unwrap_or("");
                let files_val = args
                    .get("files")
                    .and_then(JsonVal::as_arr)
                    .ok_or("missing `files` array")?;
                let mut artifacts = Vec::with_capacity(files_val.len());
                for item in files_val {
                    let path = item
                        .get_str("path")
                        .ok_or("each file entry requires `path`")?
                        .to_string();
                    let content = if let Some(c) = item.get_str("content") {
                        c.to_string()
                    } else if let Some(sp) = item.get_str("src_path") {
                        let safe_path = self.space.validate_staging_src_path(Path::new(sp))?;
                        fs::read_to_string(&safe_path)
                            .map_err(|e| format!("failed to read `src_path` `{sp}`: {e}"))?
                    } else {
                        return Err("each file entry requires `content` or `src_path`".to_string());
                    };
                    artifacts.push(FileArtifact { path, content });
                }
                let receipt = self.space.atomic_mutate_and_flush(|sp| {
                    sp.submit_worker_changes(agent_id, fencing_token, &artifacts, message)
                })?;
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("agent_id".to_string(), JsonVal::Str(receipt.agent_id)),
                    ("git_ref".to_string(), JsonVal::Str(receipt.git_ref)),
                    ("tree_oid".to_string(), JsonVal::Str(receipt.tree_oid)),
                    ("commit_oid".to_string(), JsonVal::Str(receipt.commit_oid)),
                    (
                        "files_staged".to_string(),
                        JsonVal::Num(receipt.files_staged as f64),
                    ),
                ]))
            }
            "space_integrate" => {
                let verify_cmd = args.get_str("verify_cmd");
                let sync_wt = args.get_bool("sync_worktree").unwrap_or(false);
                let partial = args.get_bool("partial").unwrap_or(false);
                let strict_clean = args.get_bool("strict_clean_worktree").unwrap_or(false);
                let report =
                    self.space
                        .integrate_wave_full(verify_cmd, sync_wt, partial, strict_clean)?;
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(report.passed)),
                    ("passed".to_string(), JsonVal::Bool(report.passed)),
                    (
                        "partial_promotion".to_string(),
                        JsonVal::Bool(report.partial_promotion),
                    ),
                    (
                        "semantic_short_circuit".to_string(),
                        JsonVal::Bool(report.semantic_short_circuit),
                    ),
                    ("wave_id".to_string(), JsonVal::Num(report.wave_id as f64)),
                    ("target_ref".to_string(), JsonVal::Str(report.target_ref)),
                    ("base_commit".to_string(), JsonVal::Str(report.base_commit)),
                    (
                        "promoted_commit_oid".to_string(),
                        match report.promoted_commit_oid {
                            Some(oid) => JsonVal::Str(oid),
                            None => JsonVal::Null,
                        },
                    ),
                    (
                        "integrated_agents".to_string(),
                        JsonVal::Arr(
                            report
                                .integrated_agents
                                .into_iter()
                                .map(JsonVal::Str)
                                .collect(),
                        ),
                    ),
                    (
                        "culprit_agents".to_string(),
                        JsonVal::Arr(
                            report
                                .culprit_agents
                                .into_iter()
                                .map(JsonVal::Str)
                                .collect(),
                        ),
                    ),
                    ("diagnostic".to_string(), JsonVal::Str(report.diagnostic)),
                    ("elapsed_ms".to_string(), JsonVal::Num(report.elapsed_ms)),
                ]))
            }
            "space_register_oracle" => {
                let slot_id = args.get_str("slot_id").ok_or("missing `slot_id`")?;
                let module_id = args.get_str("module_id").ok_or("missing `module_id`")?;
                let target_path = args.get_str("target_path").ok_or("missing `target_path`")?;
                let placeholder = args
                    .get_str("placeholder")
                    .unwrap_or("DEFERRED_ORACLE_SLOT");
                let slot = self.space.atomic_mutate_and_flush(|sp| {
                    sp.register_oracle_slot(slot_id, module_id, target_path, placeholder)
                })?;
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("slot_id".to_string(), JsonVal::Str(slot.slot_id)),
                    ("target_path".to_string(), JsonVal::Str(slot.target_path)),
                    (
                        "holder_agent_id".to_string(),
                        JsonVal::Str(slot.holder_agent_id),
                    ),
                    (
                        "fencing_token".to_string(),
                        JsonVal::Num(slot.fencing_token as f64),
                    ),
                ]))
            }
            "space_bind_oracle" => {
                let slot_id = args.get_str("slot_id").ok_or("missing `slot_id`")?;
                let val = args.get_str("value");
                let full_override = match args.get_str("src_path") {
                    Some(sp) => {
                        let safe_path = self.space.validate_staging_src_path(Path::new(sp))?;
                        Some(
                            fs::read_to_string(&safe_path)
                                .map_err(|e| format!("failed to read `src_path` `{sp}`: {e}"))?,
                        )
                    }
                    None => args.get_str("content").map(ToOwned::to_owned),
                };
                let receipt = self.space.atomic_mutate_and_flush(|sp| {
                    sp.bind_oracle_slot(slot_id, val, full_override.as_deref())
                })?;
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("slot_id".to_string(), JsonVal::Str(slot_id.to_string())),
                    ("git_ref".to_string(), JsonVal::Str(receipt.git_ref)),
                    ("commit_oid".to_string(), JsonVal::Str(receipt.commit_oid)),
                ]))
            }
            "space_abort" => {
                let slot_id = args.get_str("slot_id").map(ToOwned::to_owned);
                let agent_id = args.get_str("agent_id").map(ToOwned::to_owned);
                let aborted = self.space.atomic_mutate_and_flush(|sp| {
                    if let Some(ref sid) = slot_id {
                        sp.abort_oracle_slot(sid)
                    } else if let Some(ref aid) = agent_id {
                        sp.abort_worker(aid)
                    } else {
                        Err("provide `agent_id` or `slot_id`".to_string())
                    }
                })?;
                Ok(JsonVal::Obj(vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("aborted".to_string(), JsonVal::Bool(aborted)),
                ]))
            }
            "space_pack" => {
                if let Some(list_file) = args.get_str("list_file") {
                    if args.get("targets").is_some() {
                        return Err("cannot combine `list_file` with `targets`".to_string());
                    }
                    let filter = args.get_str("filter");
                    let rep =
                        run_list_symbols(self.space.repo_root(), &[list_file.to_string()], filter)?;
                    return Ok(symbol_list_report_to_json(&rep));
                }
                let compact = args.get_bool("compact").unwrap_or(false);
                let include_contracts = args.get_bool("include_contracts").unwrap_or(true);
                let arr = args
                    .get("targets")
                    .and_then(JsonVal::as_arr)
                    .ok_or("missing `targets` array (or `list_file`)")?;
                let mut targets = Vec::with_capacity(arr.len());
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
                    targets.push(PackTarget {
                        agent_id,
                        file_path,
                        symbol,
                        instruction,
                    });
                }
                let rep = run_pack(self.space.repo_root(), &targets)?;
                Ok(pack_report_to_json_with_options(
                    &rep,
                    compact,
                    include_contracts,
                ))
            }
            "space_blitz" => {
                // Enforce active Space leases and fencing tokens so MCP callers cannot bypass
                // exclusive worker ownership held in `AgentGitSpace` (via either `responses` or `raw_stream`).
                let status = self.space.status_json();
                let active_leases: Vec<(String, u64, Vec<String>)> = status
                    .get("leases")
                    .and_then(JsonVal::as_arr)
                    .map(|leases| {
                        leases
                            .iter()
                            .filter_map(|l| {
                                let owner = l.get_str("agent_id")?.to_string();
                                let tok = l.get_u64("fencing_token").unwrap_or(0);
                                let paths = l.get_str_vec("file_paths");
                                Some((owner, tok, paths))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let check_lease_for_entry = |agent_id: &str,
                                             raw_text: &str,
                                             provided_token: Option<u64>|
                 -> Result<(), String> {
                    if !active_leases.is_empty() {
                        if let Ok(parsed) = parse_luna_patches(agent_id, raw_text) {
                            for ap in &parsed {
                                let target_path = ap.op.file_path();
                                for (owner, lease_tok, leased_paths) in &active_leases {
                                    if leased_paths.iter().any(|p| p == target_path) {
                                        if owner != agent_id {
                                            return Err(format!(
                                                    "lease violation: `{target_path}` is exclusively leased by `{owner}` (rejected `{agent_id}`)"
                                                ));
                                        }
                                        if provided_token != Some(*lease_tok) {
                                            return Err(format!(
                                                    "fencing token mismatch for `{agent_id}` on leased `{target_path}` (expected {lease_tok})"
                                                ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(())
                };

                let mut responses = Vec::new();
                if let Some(raw_stream) = args.get_str("raw_stream") {
                    if args.get("responses").is_some() {
                        return Err("cannot combine `raw_stream` with `responses`".to_string());
                    }
                    let default_aid = args.get_str("default_agent_id").unwrap_or("self");
                    let top_token = args.get_u64("fencing_token");
                    let tokens_map = args.get("fencing_tokens");
                    for entry in parse_luna_response_stream(raw_stream, default_aid)? {
                        let tok = tokens_map
                            .and_then(|obj| obj.get_u64(&entry.agent_id))
                            .or(top_token);
                        check_lease_for_entry(&entry.agent_id, &entry.raw_text, tok)?;
                        responses.push(entry);
                    }
                } else {
                    let arr = args
                        .get("responses")
                        .and_then(JsonVal::as_arr)
                        .ok_or("missing `responses` array (or `raw_stream`)")?;
                    responses.reserve(arr.len());
                    for item in arr {
                        let agent_id = item
                            .get_str("agent_id")
                            .ok_or("missing `agent_id`")?
                            .to_string();
                        let provided_token = item.get_u64("fencing_token");
                        let raw_text = item
                            .get_str("raw_text")
                            .or_else(|| item.get_str("patch"))
                            .ok_or("missing `raw_text`")?
                            .to_string();
                        check_lease_for_entry(&agent_id, &raw_text, provided_token)?;
                        responses.push(BlitzResponseInput { agent_id, raw_text });
                    }
                }
                let branch = args.get_str("branch").unwrap_or("HEAD").to_string();
                let default_sync = resolve_default_sync_worktree(self.space.repo_root(), &branch);
                let cfg = BlitzConfig {
                    branch,
                    partial: args.get_bool("partial").unwrap_or(true),
                    fast_rmeta: args.get_bool("fast_rmeta").unwrap_or(true),
                    verify_cmd: args.get_str("verify_cmd").map(|s| s.to_string()),
                    sync_worktree: args.get_bool("sync_worktree").unwrap_or(default_sync),
                    strict_clean_worktree: args.get_bool("strict_clean_worktree").unwrap_or(true),
                    commit_message: args.get_str("commit_message").map(|s| s.to_string()),
                };
                let rep = run_blitz(self.space.repo_root(), &responses, &cfg)?;
                Ok(blitz_report_to_json(&rep))
            }
            "lunasense_verify_mux" => {
                let run_tests = !args.get_bool("metadata_only").unwrap_or(false);
                let arr = args
                    .get("candidates")
                    .and_then(JsonVal::as_arr)
                    .ok_or("missing `candidates` array")?;
                let mut cands = Vec::with_capacity(arr.len());
                for item in arr {
                    let id = item.get_str("id").ok_or("missing `id`")?.to_string();
                    let code = if let Some(c) = item.get_str("content") {
                        c.to_string()
                    } else if let Some(sp) = item.get_str("src_path") {
                        let safe_path = self.space.validate_staging_src_path(Path::new(sp))?;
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
            }
            "lunasense_draft" => {
                let Some(ref eng_lock) = self.engine else {
                    return Err("no `.lsidx` Push-MTP index loaded into MCP server".to_string());
                };
                let prefix = args.get_str("prefix").ok_or("missing `prefix`")?;
                let prompt = args.get_str("prompt").unwrap_or("");
                let epoch = args.get_i64("epoch").unwrap_or(0);
                let filter = EpochFilter::new(epoch);

                let qpats = args.get_str_vec("quarantine_patterns");
                if !qpats.is_empty() {
                    let mut bb_opt = self.blackboard.write().expect("blackboard write");
                    let bb = bb_opt.get_or_insert_with(StigmergicBlackboard::new);
                    for pat in &qpats {
                        let _ = bb.quarantine_pattern(pat, 2.5);
                    }
                }

                let adaptive_flag = args.get_bool("adaptive").unwrap_or(false);
                let logit_margin = match args.get("logit_margin") {
                    Some(JsonVal::Num(n)) => Some(*n as f32),
                    _ => None,
                };
                let blast_files = args.get_u64("blast_files").map(|x| x as usize);
                let blast_symbols = args.get_u64("blast_symbols").map(|x| x as usize);
                let touches_suspect_opt = args.get_bool("touches_suspect_span");
                let fb_prop = args.get_u64("feedback_proposed_gamma");
                let fb_acc = args.get_u64("feedback_accepted_tokens");
                let use_adaptive = adaptive_flag
                    || logit_margin.is_some()
                    || blast_files.is_some()
                    || blast_symbols.is_some()
                    || touches_suspect_opt.is_some()
                    || fb_prop.is_some();
                let agent_id = args.get_str("agent_id").unwrap_or("default");

                let g = eng_lock.read().expect("engine read");
                let bb_guard = self.blackboard.read().expect("blackboard read");
                let (dec, adaptive_step) = if use_adaptive {
                    let mut sessions = self.adaptive_sessions.write().expect("adaptive write");
                    let (d, step) = sessions.with_session(agent_id, |ctrl| {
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
                        g.draft_for_prefix_adaptive(
                            prompt,
                            prefix,
                            &filter,
                            bb_guard.as_ref(),
                            ctrl,
                            logit_margin,
                        )
                    });
                    (d, Some(step))
                } else {
                    let d = g.draft_for_prefix_with_blackboard(
                        prompt,
                        prefix,
                        &filter,
                        bb_guard.as_ref(),
                    );
                    (d, None)
                };

                match dec {
                    GateDecision::Fire {
                        continuation,
                        full_reference,
                        bayesian_lcb,
                        matched_suffix_len,
                        used_bpe_healing,
                    } => {
                        let mut fields = vec![
                            ("ok".to_string(), JsonVal::Bool(true)),
                            ("status".to_string(), JsonVal::Str("fire".to_string())),
                            ("continuation".to_string(), JsonVal::Str(continuation)),
                            ("full_reference".to_string(), JsonVal::Str(full_reference)),
                            ("bayesian_lcb".to_string(), JsonVal::Num(bayesian_lcb)),
                            (
                                "matched_suffix_len".to_string(),
                                JsonVal::Num(matched_suffix_len as f64),
                            ),
                            (
                                "used_bpe_healing".to_string(),
                                JsonVal::Bool(used_bpe_healing),
                            ),
                        ];
                        if let Some(step) = adaptive_step {
                            fields.push(("adaptive".to_string(), step.to_json_val()));
                        }
                        Ok(JsonVal::Obj(fields))
                    }
                    GateDecision::Passthrough { reason } => {
                        let mut fields = vec![
                            ("ok".to_string(), JsonVal::Bool(true)),
                            (
                                "status".to_string(),
                                JsonVal::Str("passthrough".to_string()),
                            ),
                            ("reason".to_string(), JsonVal::Str(reason.to_string())),
                        ];
                        if let Some(step) = adaptive_step {
                            fields.push(("adaptive".to_string(), step.to_json_val()));
                        }
                        Ok(JsonVal::Obj(fields))
                    }
                }
            }
            "lunasense_graft" => {
                let Some(ref eng_lock) = self.engine else {
                    return Err("no `.lsidx` Push-MTP index loaded into MCP server".to_string());
                };
                let prompt = args.get_str("prompt").unwrap_or("");
                let epoch = args.get_i64("epoch").unwrap_or(0);
                let filter = EpochFilter::new(epoch);

                let qpats = args.get_str_vec("quarantine_patterns");
                if !qpats.is_empty() {
                    let mut bb_opt = self.blackboard.write().expect("blackboard write");
                    let bb = bb_opt.get_or_insert_with(StigmergicBlackboard::new);
                    for pat in &qpats {
                        let _ = bb.quarantine_pattern(pat, 2.5);
                    }
                }

                let adaptive_flag = args.get_bool("adaptive").unwrap_or(false);
                let logit_margin = match args.get("logit_margin") {
                    Some(JsonVal::Num(n)) => Some(*n as f32),
                    _ => None,
                };
                let blast_files = args.get_u64("blast_files").map(|x| x as usize);
                let blast_symbols = args.get_u64("blast_symbols").map(|x| x as usize);
                let touches_suspect_opt = args.get_bool("touches_suspect_span");
                let fb_prop = args.get_u64("feedback_proposed_gamma");
                let fb_acc = args.get_u64("feedback_accepted_tokens");
                let use_adaptive = adaptive_flag
                    || logit_margin.is_some()
                    || blast_files.is_some()
                    || blast_symbols.is_some()
                    || touches_suspect_opt.is_some()
                    || fb_prop.is_some();
                let agent_id = args.get_str("agent_id").unwrap_or("default");

                let g = eng_lock.read().expect("engine read");
                let prefix_tokens: Vec<u32> =
                    if let Some(arr) = args.get("prefix_tokens").and_then(JsonVal::as_arr) {
                        arr.iter()
                            .filter_map(|v| v.as_u64().map(|x| x as u32))
                            .collect()
                    } else if let Some(pfx) = args.get_str("prefix") {
                        g.tokenizer().encode(pfx)
                    } else {
                        return Err("provide `prefix` or `prefix_tokens`".to_string());
                    };

                let mut mtp_branches = Vec::new();
                if let Some(marr) = args.get("mtp_branches").and_then(JsonVal::as_arr) {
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

                let bb_guard = self.blackboard.read().expect("blackboard read");
                let mut tree = GraftedDraftTree::empty();
                let adaptive_step = if use_adaptive {
                    let decoded_pfx = match args.get_str("prefix") {
                        Some(p) => p.to_string(),
                        None => g.tokenizer().decode(&prefix_tokens),
                    };
                    let mut sessions = self.adaptive_sessions.write().expect("adaptive write");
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
                            bb_guard.as_ref(),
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
                        bb_guard.as_ref(),
                        &MtpGraftConfig::default(),
                        &mut tree,
                    );
                    None
                };

                let mut fields = vec![
                    ("ok".to_string(), JsonVal::Bool(true)),
                    ("tree".to_string(), tree.to_json_val()),
                ];
                if let Some(step) = adaptive_step {
                    fields.push(("adaptive".to_string(), step.to_json_val()));
                }
                Ok(JsonVal::Obj(fields))
            }
            "lunasense_dfa_mask" => {
                let agent_id = args.get_str("agent_id").ok_or("missing `agent_id`")?;
                let state = args
                    .get_str("state")
                    .and_then(ContractDfaState::from_label)
                    .unwrap_or(ContractDfaState::FreeBody);
                let prompt = args.get_str("prompt").unwrap_or("");
                let recent = args.get_str("recent").unwrap_or("");
                let epoch = args.get_i64("epoch").unwrap_or(0);

                if let Some(ref eng_lock) = self.engine {
                    let g = eng_lock.read().expect("engine read");
                    let recent_toks = if recent.is_empty() {
                        Vec::new()
                    } else {
                        g.tokenizer().encode(recent)
                    };
                    let dfa = self.space.compile_agent_dfa(
                        agent_id,
                        g.tokenizer(),
                        g.tokenizer().vocab_size().clamp(256, VOCAB_200K_SIZE),
                        Some(&*g),
                        epoch,
                    )?;
                    let mut mask = VocabBitmask200k::new_empty();
                    dfa.compute_allowed_vocab_bitmask(prompt, state, &recent_toks, &mut mask);
                    Ok(JsonVal::Obj(vec![
                        ("ok".to_string(), JsonVal::Bool(true)),
                        (
                            "allowed_count".to_string(),
                            JsonVal::Num(mask.count_allowed() as f64),
                        ),
                        (
                            "quarantined_count".to_string(),
                            JsonVal::Num(dfa.quarantined_token_count() as f64),
                        ),
                        (
                            "sample_allowed_ids".to_string(),
                            JsonVal::Arr(
                                mask.sample_allowed_ids(16)
                                    .into_iter()
                                    .map(|t| JsonVal::Num(t as f64))
                                    .collect(),
                            ),
                        ),
                    ]))
                } else {
                    let fallback_tok = SubwordTokenizer::new();
                    let dfa = self.space.compile_agent_dfa(
                        agent_id,
                        &fallback_tok,
                        fallback_tok.vocab_size().max(512),
                        None,
                        epoch,
                    )?;
                    let recent_toks = if recent.is_empty() {
                        Vec::new()
                    } else {
                        fallback_tok.encode(recent)
                    };
                    let mut mask = VocabBitmask200k::new_empty();
                    dfa.compute_allowed_vocab_bitmask(prompt, state, &recent_toks, &mut mask);
                    Ok(JsonVal::Obj(vec![
                        ("ok".to_string(), JsonVal::Bool(true)),
                        (
                            "allowed_count".to_string(),
                            JsonVal::Num(mask.count_allowed() as f64),
                        ),
                        (
                            "quarantined_count".to_string(),
                            JsonVal::Num(dfa.quarantined_token_count() as f64),
                        ),
                    ]))
                }
            }
            "space_what_if" => {
                let change_str = args.get_str("change").ok_or("missing `change`")?;
                let budget = args.get_u64("budget_tokens").unwrap_or(250) as usize;
                let max_hops = args.get_u64("max_caller_hops").unwrap_or(3) as usize;
                let cfg = WhatIfConfig {
                    budget_tokens: budget,
                    max_caller_hops: max_hops,
                    include_direct_callees: true,
                };
                let change = HypotheticalChange::parse_cli_change(change_str);
                let report = self.space.evaluate_what_if(&change, &cfg)?;
                Ok(report.to_json_val())
            }
            other => Err(format!("unknown MCP tool `{other}`")),
        }
    }
}

/// Write ready-to-use MCP configuration files (`.mcp.json` for Claude Code / Cursor and
/// `.gemini/settings.json` for Gemini CLI) into `repo_root` (`agh setup` port).
pub fn write_agent_mcp_configs(
    repo_root: &Path,
    lunasense_bin: &str,
) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(repo_root)
        .map_err(|e| format!("failed to create {}: {e}", repo_root.display()))?;
    let repo_abs = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let repo_str = repo_abs.display().to_string();

    let server_entry = JsonVal::Obj(vec![
        (
            "command".to_string(),
            JsonVal::Str(lunasense_bin.to_string()),
        ),
        (
            "args".to_string(),
            JsonVal::Arr(vec![
                JsonVal::Str("mcp".to_string()),
                JsonVal::Str("serve".to_string()),
                JsonVal::Str("--repo".to_string()),
                JsonVal::Str(repo_str),
            ]),
        ),
    ]);
    let mcp_doc = JsonVal::Obj(vec![(
        "mcpServers".to_string(),
        JsonVal::Obj(vec![("lunasense-space".to_string(), server_entry)]),
    )])
    .to_json_string();

    let mut written = Vec::with_capacity(2);
    let mcp_json_path = repo_root.join(".mcp.json");
    fs::write(&mcp_json_path, format!("{mcp_doc}\n"))
        .map_err(|e| format!("failed to write .mcp.json: {e}"))?;
    written.push(mcp_json_path);

    let gemini_dir = repo_root.join(".gemini");
    fs::create_dir_all(&gemini_dir).map_err(|e| format!("failed to create .gemini dir: {e}"))?;
    let gemini_path = gemini_dir.join("settings.json");
    fs::write(&gemini_path, format!("{mcp_doc}\n"))
        .map_err(|e| format!("failed to write .gemini/settings.json: {e}"))?;
    written.push(gemini_path);

    Ok(written)
}

fn wrap_mcp_tool_content(payload: JsonVal, is_error: bool) -> JsonVal {
    let text = payload.to_json_string();
    JsonVal::Obj(vec![
        (
            "content".to_string(),
            JsonVal::Arr(vec![JsonVal::Obj(vec![
                ("type".to_string(), JsonVal::Str("text".to_string())),
                ("text".to_string(), JsonVal::Str(text)),
            ])]),
        ),
        ("isError".to_string(), JsonVal::Bool(is_error)),
    ])
}

fn jsonrpc_ok(id: JsonVal, result: JsonVal) -> String {
    JsonVal::Obj(vec![
        ("jsonrpc".to_string(), JsonVal::Str("2.0".to_string())),
        ("id".to_string(), id),
        ("result".to_string(), result),
    ])
    .to_json_string()
}

fn jsonrpc_error(id: JsonVal, code: i64, message: &str) -> String {
    JsonVal::Obj(vec![
        ("jsonrpc".to_string(), JsonVal::Str("2.0".to_string())),
        ("id".to_string(), id),
        (
            "error".to_string(),
            JsonVal::Obj(vec![
                ("code".to_string(), JsonVal::Num(code as f64)),
                ("message".to_string(), JsonVal::Str(message.to_string())),
            ]),
        ),
    ])
    .to_json_string()
}

fn tool_descriptor(name: &str, description: &str, required: &[&str]) -> JsonVal {
    JsonVal::Obj(vec![
        ("name".to_string(), JsonVal::Str(name.to_string())),
        (
            "description".to_string(),
            JsonVal::Str(description.to_string()),
        ),
        (
            "inputSchema".to_string(),
            JsonVal::Obj(vec![
                ("type".to_string(), JsonVal::Str("object".to_string())),
                ("properties".to_string(), JsonVal::Obj(Vec::new())),
                (
                    "required".to_string(),
                    JsonVal::Arr(
                        required
                            .iter()
                            .map(|r| JsonVal::Str((*r).to_string()))
                            .collect(),
                    ),
                ),
            ]),
        ),
    ])
}

fn build_tools_list() -> JsonVal {
    JsonVal::Obj(vec![(
        "tools".to_string(),
        JsonVal::Arr(vec![
            tool_descriptor(
                "space_status",
                "Inspect active wave, crystallized contracts, exclusive leases, and intents in the shared Lunasense AgentGit Space.",
                &[],
            ),
            tool_descriptor(
                "space_intent_create",
                "Register a parallel work intent bound to a module, file paths, and owned symbols.",
                &["title", "module_id"],
            ),
            tool_descriptor(
                "space_crystallize",
                "Crystallize public struct/enum/trait/fn interface contracts onto the shared Stigmergic Blackboard before Wave-0 codegen.",
                &["module_id"],
            ),
            tool_descriptor(
                "space_claim",
                "Atomically acquire an exclusive module/file/symbol lease and receive a 1-hop receptive-field prompt.",
                &["agent_id", "module_id"],
            ),
            tool_descriptor(
                "space_propose_delta",
                "Propose an interface signature update on an owned symbol and notify 1-hop dependent agents.",
                &["agent_id", "symbol", "new_signature"],
            ),
            tool_descriptor(
                "space_poll_events",
                "Drain pending 1-hop contract delta or verification feedback notifications for an agent.",
                &["agent_id"],
            ),
            tool_descriptor(
                "space_submit",
                "Stage generated files directly into Git object store (refs/lunasense/space/workers/<agent_id>) with zero working-tree locks.",
                &["agent_id", "fencing_token", "files"],
            ),
            tool_descriptor(
                "space_register_oracle",
                "Reserve a target file with a DeferredOracleSlot placeholder while slow Computer Use or human confirmation runs in parallel with Wave-0 workers.",
                &["slot_id", "module_id", "target_path"],
            ),
            tool_descriptor(
                "space_bind_oracle",
                "Bind the resolved live value (or external file) into a DeferredOracleSlot directly inside Git's object store with zero working-tree touches.",
                &["slot_id"],
            ),
            tool_descriptor(
                "space_abort",
                "Abort a speculative worker or oracle slot in < 1ms with zero working-tree cleanup when an external check or confirmation is cancelled.",
                &[],
            ),
            tool_descriptor(
                "space_integrate",
                "Synthesize all staged worker refs in-memory via git merge-tree --write-tree, run clean-room verification, and advance target branch fail-closed. Accepts optional strict_clean_worktree (bool) to reject dirty tracked files.",
                &[],
            ),
            tool_descriptor(
                "space_pack",
                "Scan Rust source files (accepting unique trailing path suffixes, `compact: true` to omit duplicate prompt text, or `list_file` + `filter` for fast symbol discovery) for Symbol-Blitz.",
                &[],
            ),
            tool_descriptor(
                "space_blitz",
                "Merge disjoint intra-file @replace/@insert_after/@file_header/@new_file patches from `responses` or unescaped `raw_stream` (with optional `@agent <id>` sections), isolate culprits, and commit via Git object store.",
                &[],
            ),
            tool_descriptor(
                "lunasense_verify_mux",
                "Compile and test K independent Rust candidate modules in a single Namespace-Multiplexed Super-Crate pass (~7.5ms/candidate) and pinpoint all broken culprits simultaneously.",
                &["candidates"],
            ),
            tool_descriptor(
                "lunasense_draft",
                "Query < 5us G4 safety-gated Epistemic Push-MTP continuation (supporting `adaptive: true`, `logit_margin`, `blast_files`, `blast_symbols`, `feedback_*`, and `quarantine_patterns`).",
                &["prefix"],
            ),
            tool_descriptor(
                "lunasense_graft",
                "Synthesize a <= 128-node MTP x Lunasense Healed Lookahead GraftedDraftTree with closed-loop dynamic Thinking-MTP control (`adaptive: true`, `logit_margin`, `blast_files`, `quarantine_patterns`).",
                &[],
            ),
            tool_descriptor(
                "lunasense_dfa_mask",
                "Evaluate the < 15us 25,000-byte ContractDecodingDfa allowed-vocabulary bitmask and negative anti-pheromone quarantine for an active agent lease.",
                &["agent_id"],
            ),
            tool_descriptor(
                "space_what_if",
                "Run a non-destructive < 150us counterfactual What-If caller blast-radius & < 10us Minimal Unsatisfiable Core (MUC) analysis.",
                &["change"],
            ),
            tool_descriptor(
                "space_guide",
                "Return the zero-shot multi-agent Wave-0 orchestration protocol and AgentGithub (agh) outer-loop interop guide.",
                &[],
            ),
        ]),
    )])
}

/// Concise, dense zero-shot multi-agent orchestration contract auto-delivered during
/// MCP `initialize` (`result.instructions`), `space_guide`, and `lunasense space guide`.
pub fn zero_shot_orchestration_instructions() -> &'static str {
    concat!(
        "LUNASENSE ZERO-SHOT MULTI-AGENT PROTOCOL (Wave-0 + AgentGithub interop):\n",
        "1. NO FAKE PARALLELISM: When a task spans >= 2 orthogonal modules, DO NOT roleplay workers sequentially in 1 process. Spawn real parallel subagents/sessions (one per exclusive module lease).\n",
        "2. RUNTIME-AGNOSTIC CLI SUPPORT: Works identically across Claude Code (`CLAUDE.md` + `@AGENTS.md`), Codex (`AGENTS.md`), Cursor, and Gemini CLI via the shared `lunasense space` CLI & MCP tools.\n",
        "3. WAVE-0 LOOP: (a) space_crystallize public signatures onto the Stigmergic Blackboard before codegen; ",
        "(b) space_claim an exclusive module/file/symbol lease (returns fencing_token + 1-hop receptive-field prompt); ",
        "(c) write code only in isolated scratch storage and stage via space_submit using src_path or CLI --map <rel_path>=<src_file> (zero direct edits to the shared working tree); ",
        "(d) run space_what_if for counterfactual blast-radius & UNSAT MUC checks before breaking signatures; ",
        "(e) call space_integrate (with --strict-clean-worktree --sync-worktree / strict_clean_worktree: true, sync_worktree: true to enforce zero dirty tracked files and keep worktree synced across waves; --sync-worktree requires checked-out HEAD to match target --branch, so pass --branch <current_branch> or ensure HEAD is on main) to N-way merge in-memory via git merge-tree --write-tree and promote fail-closed.\n",
        "4. AGENTGITHUB (agh) OUTER-LOOP INTEROP: Lunasense mirrors swarm state to refs/agh/swarm/state. ",
        "Use .git/agh/hooks.toml for local lifecycle hooks with circuit breaking, ",
        "`agh verify gate` for Admin-isolated clean-room verification, and ",
        "`agh promote` to squash a verified local PR into a single upstream commit."
    )
}

/// Render a ready-to-commit `AGENTS.md` zero-shot multi-agent playbook for `repo_name`.
pub fn render_zero_shot_agents_md(repo_name: &str, lunasense_bin: &str) -> String {
    let instructions = zero_shot_orchestration_instructions();
    format!(
        "# AGENTS.md — Zero-Shot Multi-Agent Playbook ({repo_name})\n\n\
         This repository uses **Lunasense AgentGit Shared Space** for conflict-free Wave-0 parallel\n\
         execution and **AgentGithub (`agh`)** for local Git-native outer-loop verification and promotion.\n\n\
         ## Orchestration Contract\n\n\
         {instructions}\n\n\
         ## CLI Quick Reference\n\n\
         ```bash\n\
         # Print this orchestration contract\n\
         {lunasense_bin} space guide\n\n\
         # Initialize shared space (mirrors state to refs/agh/swarm/state; ensure --branch matches checked-out HEAD when using --sync-worktree)\n\
         {lunasense_bin} space init --repo . --branch main\n\n\
         # Crystallize interface contracts before spawning parallel subagents\n\
         {lunasense_bin} space crystallize --module <mod> --sig \"<public signature>\" --repo .\n\n\
         # Claim an exclusive lease (one real subagent/session per orthogonal module)\n\
         {lunasense_bin} space claim --agent <agent_id> --module <mod> --path <rel_path> --repo .\n\n\
         # Stage files from isolated scratch storage (never edit shared working tree directly)\n\
         {lunasense_bin} space submit --agent <agent_id> --token <N> --map <rel_path>=<scratch_file> -m \"<msg>\" --repo .\n\n\
         # Check counterfactual blast radius & UNSAT constraints before changing signatures\n\
         {lunasense_bin} space what-if --change \"sig:<sym>=<new_sig>\" --repo .\n\n\
         # Synthesize all staged worker refs in-memory and advance target branch fail-closed\n\
         # Note: --sync-worktree requires checked-out HEAD to match target --branch (e.g. pass --branch <current_branch> or checkout main)\n\
         {lunasense_bin} space integrate --verify \"<test_cmd>\" --strict-clean-worktree --sync-worktree --repo .\n\
         ```\n\n\
         ## AgentGithub (`agh`) Outer-Loop Interop\n\n\
         ```bash\n\
         # Initialize Git-native forge metadata and optional lifecycle hooks\n\
         agh init\n\
         agh setup --hooks-example > .git/agh/hooks.toml\n\n\
         # Run clean-room verification gate & promote verified single-commit PR upstream\n\
         agh verify gate <branch> --base main\n\
         agh promote <pr_number> --dry-run\n\
         ```\n"
    )
}

/// Render a ready-to-commit `CLAUDE.md` zero-shot playbook that imports `AGENTS.md`
/// via `@AGENTS.md` on Turn 0 and adds concise Claude Code parallel `Task` guidance.
pub fn render_zero_shot_claude_md(repo_name: &str, lunasense_bin: &str) -> String {
    format!(
        "@AGENTS.md\n\n\
         ## Claude Code Wave-0 Parallel Execution ({repo_name})\n\n\
         1. **Parallel `Task` Subagents**: For >= 2 orthogonal modules, spawn parallel Claude Code\n\
            `Task` subagents in a single turn (one exclusive module/file lease per subagent).\n\
         2. **Isolated Scratch Staging (No Shared-Worktree Edits)**: Subagents must NEVER edit\n\
            leased files directly in the shared working tree. Write to an isolated scratch file\n\
            and stage via:\n\
            ```bash\n\
            {lunasense_bin} space submit --agent <agent_id> --token <N> --map <rel_path>=<scratch_file> -m \"<msg>\" --repo .\n\
            ```\n\
            (or MCP `space_submit` with `src_path`).\n\
         3. **Strict Clean-Worktree Integration Gate**:\n\
            ```bash\n\
            {lunasense_bin} space integrate --verify \"<test_cmd>\" --strict-clean-worktree --sync-worktree --repo .\n\
            ```\n\
            Note: `--sync-worktree` requires the working tree's checked-out branch (`HEAD`) to match target `--branch` (pass `--branch <current_branch>` or ensure `HEAD` is on `main`). Direct edits on leased/tracked paths fail closed with `shared worktree violation`.\n\
         4. **AgentGithub (`agh`) Outer-Loop**: Lunasense mirrors swarm state to `refs/agh/swarm/state`;\n\
            use `agh verify gate <branch> --base main` and `agh promote <pr_number>` for upstream promotion.\n"
    )
}
