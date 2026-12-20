//! **Lunasense (`v0.7.0`)** — Zero-dependency client-side Epistemic Push-MTP, Stigmergic Swarm,
//! Integrated **AgentGit Native Shared Space**, **`MTP × Lunasense` Healed Lookahead Tree Grafting**,
//! **Closed-Loop Dynamic Thinking-MTP Control (`AdaptiveMtpController`)**, **`25,000B` Contract Bitmask DFA**,
//! and **`< 150 µs` Counterfactual What-If + `< 10 µs` UNSAT** engine.
//!
//! Shortcuts black-box cloud LLM internal reasoning (`Thinking`) tokens, dynamically prevents
//! speculative latency inversion and systemic-bug corpus inertia across `<think>` pivots and OOD
//! designs, accelerates local LLM tree-attention speculative decoding, and eliminates multi-agent
//! text/ABI/spec conflicts via **Stigmergic Contract Crystallization**, **Ant-Colony Pheromone
//! Routing**, **Canonical Pattern-Hash Quarantine**, **Honeybee Quorum Consensus**, **Exclusive
//! Multi-Granularity Symbol/File Leases**, **Zero-Worktree Git Object Staging (`refs/lunasense/space/*`)**,
//! **N-Way In-Memory `git merge-tree` Synthesis**, and a built-in **JSON-RPC 2.0 MCP Server**.

#![forbid(unsafe_code)]

pub mod blast;
pub mod blitz;
pub mod bvocab;
pub mod daemon;
pub mod dfa;
pub mod gate;
pub mod graft;
pub mod json;
pub mod mcp;
pub mod oracle;
pub mod space;
pub mod suffix;
pub mod swarm;
pub mod tokenizer;
pub mod verify;

pub use blast::{
    analyze_counterfactual_what_if, check_neighborhood_satisfiability,
    extract_constraints_from_source, extract_minimal_unsat_core, BlastRadiusReport, ConstraintOp,
    CounterfactualWorkspace, DifferenceConstraint, HypotheticalChange, ImpactedSpecSpan,
    ImpactedSymbolSpan, MinimalUnsatCore, SatResult, SpecConstraintRecord, SymbolMaskBank,
    TypedConstraintAtom, UnsatKind, UnsatWitness, WhatIfConfig, WorkspaceSymbol,
    INLINE_BITSET_SYMBOLS, MAX_NEIGHBORHOOD_VARS, MAX_WHAT_IF_BUDGET_TOKENS,
    MIN_WHAT_IF_BUDGET_TOKENS, PROP_SIGNATURE_ARITY,
};
pub use blitz::{
    blitz_report_to_json, extract_symbol_spans, find_symbol_span, find_symbol_span_in_source,
    format_blitz_error_json, format_blitz_report_json_string, format_pack_report_json_string,
    format_pack_report_json_string_with_options, format_symbol_list_report_json_string,
    pack_report_to_json, pack_report_to_json_with_options, parse_luna_patches,
    parse_luna_response_stream, read_repo_file_no_symlink, resolve_default_sync_worktree,
    resolve_unique_repo_file_path, run_blitz, run_list_symbols, run_pack,
    symbol_list_report_to_json, validate_blitz_patch_path, validate_repo_rel_path, AgentPatch,
    BlitzConfig, BlitzPatchOp, BlitzReport, BlitzResponseInput, LineAttribution, MicroRepairPacket,
    PackReport, PackTarget, SymbolListEntry, SymbolListReport, SymbolSpan, ZeroToolPacket,
};
pub use bvocab::{
    fnv1a_64_raw, BvocabTokenizer, PreTokenizerMode, VocabBridge, BVOCAB_MAGIC, BVOCAB_VERSION,
};
pub use daemon::{
    escape_json, generate_daemon_auth_token, load_engine_from_file, send_daemon_binary_request,
    send_daemon_binary_request_with_token, send_daemon_request, send_daemon_request_with_token,
    try_generate_daemon_auth_token, DaemonServer, DaemonState, DEFAULT_DAEMON_ADDR,
    GRAFT_BIN_FLAG_INCLUDE_BITMASK, GRAFT_BIN_REQ_MAGIC, GRAFT_BIN_RESP_MAGIC,
};
pub use dfa::{
    ContractDecodingDfa, ContractDfaState, FlatTokenTrie, VocabBitmask200k, DEFAULT_BAN_ANTI_ETA,
    VOCAB_200K_BYTES, VOCAB_200K_SIZE, VOCAB_200K_WORDS,
};
pub use gate::{
    compute_bayesian_lcb, detect_bug_investigation_intent, detect_novelty_intent,
    detect_override_intent, detect_reasoning_pivot_tail, format_tail_push,
    is_unclosed_thinking_prefix, truncate_to_syntactic_boundary, GateConfig, GateDecision,
    SafetyGate,
};
pub use graft::{
    synthesize_healed_mtp_graft, AdaptiveMtpController, AdaptiveMtpSignals, AdaptiveSessionStore,
    AdaptiveStepDecision, DraftTreeNode, GraftedDraftTree, LunasenseSuffixSource, MtpControlRegime,
    MtpGraftConfig, MtpLookaheadBranch, SuffixContinuationSource, SuffixProposalBuf,
    SuffixQueryLimits, DEFAULT_MIN_MTP_GRAFT_CONFIDENCE_Q16, DEFAULT_TAU_SCORE_Q16,
    GRAFTED_TREE_WIRE_BYTES, GRAFT_ORIGIN_HEALED_LOOKAHEAD, GRAFT_ORIGIN_NEURAL_MTP,
    GRAFT_ORIGIN_SUFFIX_ARENA, MAX_ADAPTIVE_SESSIONS, MAX_GRAFT_BRANCH_DEGREE,
    MAX_GRAFT_LOOKAHEAD_K, MAX_MTP_BRANCHES, MAX_MTP_LOOKAHEAD_TOKENS, MAX_TOTAL_GRAFT_DEPTH,
    MAX_TREE_NODES, MTP_ONLY_SPAN_ORD,
};
pub use json::JsonVal;
pub use mcp::{
    render_zero_shot_agents_md, render_zero_shot_claude_md, write_agent_mcp_configs,
    zero_shot_orchestration_instructions, McpServer,
};
pub use oracle::{EpochFilter, SpanMeta, ValidityOracle, VerificationTier};
pub use space::{
    benchmark_space_vs_worktrees, AgentFocusPacket, AgentGitSpace, DeferredOracleSlot,
    DeltaDisposition, FileArtifact, IntentStatus, LeaseConflict, SpaceBenchReport, SpaceEvent,
    SpaceIntent, SpaceLease, WaveIntegrationReport, WorkerStageReceipt, AGH_COMPAT_STATE_REF,
    SPACE_STATE_REF, VERIFY_LINEAGE_PREFIX, WORKER_REF_PREFIX,
};
pub use suffix::{
    crc32_ieee, InputSpan, RawDraftResult, RootCandidate, SuffixIndex, MAX_DRAFT_DEPTH, Q16_ONE,
};
pub use swarm::{
    extract_primary_symbol, normalize_code_pattern_hash, CompactForageHit, ContractCrystal,
    ForageHit, PheromoneEntry, StigmergicBlackboard, SwarmConfig, SwarmCoordinator,
    SwarmExecutionPlan, SwarmModuleSpec, SwarmWorkerAssignment,
};
pub use tokenizer::{SubwordTokenizer, TokenId, Tokenizer};
pub use verify::{
    is_semantic_short_circuit_safe_cmd, read_git_blobs_batch, rust_semantic_fingerprint_hex,
    save_cleanroom_manifest, sync_warm_delta_cleanroom, try_rust_semantic_fingerprint_hex,
    verify_multiplexed_rust_candidates, DeltaCleanroomSync, MultiplexVerifyReport,
};

/// High-level standalone Push-MTP & Tree-Grafting engine bundling a [`Tokenizer`], [`SuffixIndex`], and [`SafetyGate`].
#[derive(Debug)]
pub struct LunasenseEngine<T: Tokenizer = SubwordTokenizer> {
    tokenizer: T,
    index: SuffixIndex,
    gate: SafetyGate,
}

impl LunasenseEngine<SubwordTokenizer> {
    /// Build a [`LunasenseEngine`] directly from `(text, SpanMeta)` slices using the built-in
    /// zero-dependency [`SubwordTokenizer`].
    pub fn from_texts(documents: &[(&str, SpanMeta)], gate_cfg: GateConfig) -> Self {
        let tokenizer = SubwordTokenizer::new();
        let encoded: Vec<(Vec<TokenId>, SpanMeta)> = documents
            .iter()
            .map(|(txt, meta)| (tokenizer.encode(txt), *meta))
            .collect();
        let borrowed: Vec<InputSpan<'_>> = encoded
            .iter()
            .map(|(toks, meta)| InputSpan::new(toks.as_slice(), *meta))
            .collect();
        let index = SuffixIndex::build(&borrowed);
        Self {
            tokenizer,
            index,
            gate: SafetyGate::new(gate_cfg),
        }
    }

    /// Save the vocabulary and suffix index to `.lsidx` bytes.
    pub fn to_lsidx_bytes(&self) -> Vec<u8> {
        self.index.to_lsidx_bytes(&self.tokenizer)
    }

    /// Load a [`LunasenseEngine`] from `.lsidx` bytes with CRC-32 verification.
    pub fn from_lsidx_bytes(bytes: &[u8], gate_cfg: GateConfig) -> Result<Self, &'static str> {
        let (tokenizer, index) = SuffixIndex::from_lsidx_bytes(bytes)?;
        Ok(Self {
            tokenizer,
            index,
            gate: SafetyGate::new(gate_cfg),
        })
    }
}

impl LunasenseEngine<BvocabTokenizer> {
    /// Build a [`LunasenseEngine`] directly in a shared `.bvocab` BPE token space (`0 ns` ID translation).
    pub fn from_texts_with_bvocab(
        bvocab: BvocabTokenizer,
        documents: &[(&str, SpanMeta)],
        gate_cfg: GateConfig,
    ) -> Self {
        let encoded: Vec<(Vec<TokenId>, SpanMeta)> = documents
            .iter()
            .map(|(txt, meta)| (bvocab.encode(txt), *meta))
            .collect();
        let borrowed: Vec<InputSpan<'_>> = encoded
            .iter()
            .map(|(toks, meta)| InputSpan::new(toks.as_slice(), *meta))
            .collect();
        let index = SuffixIndex::build(&borrowed);
        Self {
            tokenizer: bvocab,
            index,
            gate: SafetyGate::new(gate_cfg),
        }
    }
}

impl<T: Tokenizer> LunasenseEngine<T> {
    /// Construct from custom [`Tokenizer`], [`SuffixIndex`], and [`GateConfig`].
    pub const fn new(tokenizer: T, index: SuffixIndex, gate_cfg: GateConfig) -> Self {
        Self {
            tokenizer,
            index,
            gate: SafetyGate::new(gate_cfg),
        }
    }

    /// Borrow the underlying [`SuffixIndex`].
    pub const fn index(&self) -> &SuffixIndex {
        &self.index
    }

    /// Mutably borrow the underlying [`SuffixIndex`] (e.g., to call [`SuffixIndex::invalidate_span`]).
    pub fn index_mut(&mut self) -> &mut SuffixIndex {
        &mut self.index
    }

    /// Borrow the underlying [`Tokenizer`].
    pub const fn tokenizer(&self) -> &T {
        &self.tokenizer
    }

    /// Borrow active [`GateConfig`].
    pub const fn gate_config(&self) -> &GateConfig {
        self.gate.config()
    }

    /// Decode up to `max_tokens` from the start of `span_idx` (used for symbol extraction & quarantine).
    pub fn decode_span_preview(&self, span_idx: usize, max_tokens: usize) -> Option<String> {
        let (start, end) = self.index.span_token_range(span_idx)?;
        let take_end = end.min(start.saturating_add(max_tokens));
        let mut toks = Vec::with_capacity(take_end.saturating_sub(start));
        for pos in start..take_end {
            toks.push(self.index.token_at(pos));
        }
        Some(self.tokenizer.decode(&toks))
    }

    /// Propose a single safety-gated Push-MTP continuation for `(user_prompt, prefix_text)`.
    pub fn draft_for_prefix<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        prefix_text: &str,
        oracle: &O,
    ) -> GateDecision {
        self.draft_for_prefix_with_blackboard(user_prompt, prefix_text, oracle, None)
    }

    /// Propose a single safety-gated Push-MTP continuation consulting an optional
    /// [`StigmergicBlackboard`] for span-level and canonical pattern-hash `anti_eta` quarantine.
    pub fn draft_for_prefix_with_blackboard<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        prefix_text: &str,
        oracle: &O,
        blackboard: Option<&StigmergicBlackboard>,
    ) -> GateDecision {
        let gcfg = self.gate.config();
        if gcfg.enable_override_intent_guard && detect_override_intent(user_prompt) {
            return GateDecision::Passthrough {
                reason: "override_intent_detected",
            };
        }
        if gcfg.enable_bug_inertia_guard && detect_bug_investigation_intent(user_prompt) {
            return GateDecision::Passthrough {
                reason: "bug_investigation_quarantine",
            };
        }
        if gcfg.suppress_in_thinking_block && is_unclosed_thinking_prefix(prefix_text) {
            return GateDecision::Passthrough {
                reason: "active_thinking_block",
            };
        }

        let min_sfx = gcfg.min_matched_suffix_tokens;
        let raw = if gcfg.enable_bpe_healing {
            self.index
                .propose_healed(&self.tokenizer, prefix_text, oracle, min_sfx, 49_152)
        } else {
            let toks = self.tokenizer.encode(prefix_text);
            self.index.propose(&toks, oracle)
        };

        let decoded = match &raw.healed_utf8 {
            Some(s) => s.clone(),
            None => self.tokenizer.decode(&raw.tokens),
        };

        let suspect_span = blackboard.is_some_and(|bb| {
            bb.pheromone_entry(raw.primary_span_id)
                .is_some_and(|e| e.anti_eta >= DEFAULT_BAN_ANTI_ETA)
        });
        if suspect_span {
            return GateDecision::Passthrough {
                reason: "suspect_pattern_quarantined",
            };
        }

        let mut dec = self.gate.evaluate(user_prompt, prefix_text, &raw, &decoded);
        if let (
            Some(bb),
            GateDecision::Fire {
                ref continuation, ..
            },
        ) = (blackboard, &dec)
        {
            if bb.is_pattern_quarantined(prefix_text, continuation, DEFAULT_BAN_ANTI_ETA) {
                dec = GateDecision::Passthrough {
                    reason: "suspect_pattern_quarantined",
                };
            }
        }
        dec
    }

    /// Propose a closed-loop adaptive Push-MTP continuation governed by [`AdaptiveMtpController`]
    /// and optional [`StigmergicBlackboard`] span + canonical pattern-hash quarantine.
    pub fn draft_for_prefix_adaptive<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        prefix_text: &str,
        oracle: &O,
        blackboard: Option<&StigmergicBlackboard>,
        controller: &mut AdaptiveMtpController,
        logit_margin: Option<f32>,
    ) -> (GateDecision, AdaptiveStepDecision) {
        let gcfg = self.gate.config();
        let min_sfx = gcfg.min_matched_suffix_tokens;
        let raw = if gcfg.enable_bpe_healing {
            self.index
                .propose_healed(&self.tokenizer, prefix_text, oracle, min_sfx, 49_152)
        } else {
            let toks = self.tokenizer.encode(prefix_text);
            self.index.propose(&toks, oracle)
        };
        let decoded = match &raw.healed_utf8 {
            Some(s) => s.clone(),
            None => self.tokenizer.decode(&raw.tokens),
        };
        let touches_suspect = blackboard.is_some_and(|bb| {
            let span_bad = bb
                .pheromone_entry(raw.primary_span_id)
                .is_some_and(|e| e.anti_eta >= DEFAULT_BAN_ANTI_ETA);
            let pat_bad = match truncate_to_syntactic_boundary(prefix_text, &decoded) {
                Some(closed) => {
                    bb.is_pattern_quarantined(prefix_text, &closed, DEFAULT_BAN_ANTI_ETA)
                }
                None => bb.is_pattern_quarantined(prefix_text, &decoded, DEFAULT_BAN_ANTI_ETA),
            };
            span_bad || pat_bad
        });

        let sig = AdaptiveMtpSignals::from_prefix(
            prefix_text,
            raw.matched_suffix_len,
            logit_margin,
            touches_suspect,
        );
        let step = controller.decide(user_prompt, sig);

        if gcfg.enable_override_intent_guard && detect_override_intent(user_prompt) {
            return (
                GateDecision::Passthrough {
                    reason: "override_intent_detected",
                },
                step,
            );
        }
        if gcfg.enable_bug_inertia_guard && detect_bug_investigation_intent(user_prompt) {
            return (
                GateDecision::Passthrough {
                    reason: "bug_investigation_quarantine",
                },
                step,
            );
        }
        if gcfg.suppress_in_thinking_block && sig.in_thinking_block {
            return (
                GateDecision::Passthrough {
                    reason: "active_thinking_block",
                },
                step,
            );
        }
        if touches_suspect {
            return (
                GateDecision::Passthrough {
                    reason: "suspect_pattern_quarantined",
                },
                step,
            );
        }
        if !step.allow_corpus_push_draft {
            return (
                GateDecision::Passthrough {
                    reason: step.regime.as_str(),
                },
                step,
            );
        }

        let dec = self.gate.evaluate_with_overrides(
            user_prompt,
            prefix_text,
            &raw,
            &decoded,
            step.min_matched_suffix_tokens,
            step.min_bayesian_lcb,
            touches_suspect,
        );
        (dec, step)
    }

    /// Synthesize a unified `<= 128`-node [`GraftedDraftTree`] combining neural `mtp_branches`
    /// with BPE-healed long-range `u24` suffix subtrees and `128`-bit causal tree-attention masks.
    #[allow(clippy::too_many_arguments)]
    pub fn graft_for_prefix<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        prefix_tokens: &[TokenId],
        mtp_branches: &[MtpLookaheadBranch],
        oracle: &O,
        blackboard: Option<&StigmergicBlackboard>,
        cfg: &MtpGraftConfig,
        out_tree: &mut GraftedDraftTree,
    ) {
        let src = LunasenseSuffixSource {
            engine: self,
            oracle,
            blackboard,
            user_prompt,
        };
        synthesize_healed_mtp_graft(
            user_prompt,
            prefix_tokens,
            mtp_branches,
            &src,
            cfg,
            out_tree,
        );
    }

    /// Synthesize a unified [`GraftedDraftTree`] governed dynamically by [`AdaptiveMtpController`]
    /// (`gamma_t` neural lookahead truncation, OOD suffix elevation, `<think>` pivot gating, and
    /// cross-module bug / canonical pattern-hash quarantine).
    #[allow(clippy::too_many_arguments)]
    pub fn graft_for_prefix_adaptive<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        prefix_text: &str,
        prefix_tokens: &[TokenId],
        mtp_branches: &[MtpLookaheadBranch],
        oracle: &O,
        blackboard: Option<&StigmergicBlackboard>,
        controller: &mut AdaptiveMtpController,
        logit_margin: Option<f32>,
        out_tree: &mut GraftedDraftTree,
    ) -> AdaptiveStepDecision {
        let raw = self.index.propose(prefix_tokens, oracle);
        let decoded = self.tokenizer.decode(&raw.tokens);
        let touches_suspect = blackboard.is_some_and(|bb| {
            let span_bad = bb
                .pheromone_entry(raw.primary_span_id)
                .is_some_and(|e| e.anti_eta >= DEFAULT_BAN_ANTI_ETA);
            let pat_bad = match truncate_to_syntactic_boundary(prefix_text, &decoded) {
                Some(closed) => {
                    bb.is_pattern_quarantined(prefix_text, &closed, DEFAULT_BAN_ANTI_ETA)
                }
                None => bb.is_pattern_quarantined(prefix_text, &decoded, DEFAULT_BAN_ANTI_ETA),
            };
            span_bad || pat_bad
        });
        let sig = AdaptiveMtpSignals::from_prefix(
            prefix_text,
            raw.matched_suffix_len,
            logit_margin,
            touches_suspect,
        );
        let step = controller.decide(user_prompt, sig);
        self.graft_for_prefix(
            user_prompt,
            prefix_tokens,
            mtp_branches,
            oracle,
            blackboard,
            &step.graft_config,
            out_tree,
        );
        step
    }

    /// Transform a user prompt by appending verified continuations for any probes that pass [`SafetyGate`],
    /// preserving byte-exact prefix stability for Prompt Caching.
    pub fn augment_user_prompt<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        probe_prefixes: &[&str],
        oracle: &O,
    ) -> (String, Vec<GateDecision>) {
        self.augment_user_prompt_with_blackboard(user_prompt, probe_prefixes, oracle, None)
    }

    /// Transform a user prompt by appending verified continuations while enforcing span-level and
    /// canonical pattern-hash quarantine from an optional [`StigmergicBlackboard`].
    pub fn augment_user_prompt_with_blackboard<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        probe_prefixes: &[&str],
        oracle: &O,
        blackboard: Option<&StigmergicBlackboard>,
    ) -> (String, Vec<GateDecision>) {
        let mut decisions = Vec::with_capacity(probe_prefixes.len());
        let mut refs = Vec::new();
        for &pfx in probe_prefixes {
            let dec = self.draft_for_prefix_with_blackboard(user_prompt, pfx, oracle, blackboard);
            if let GateDecision::Fire {
                ref full_reference, ..
            } = dec
            {
                if !refs.contains(full_reference) {
                    refs.push(full_reference.clone());
                }
            }
            decisions.push(dec);
        }
        let augmented = format_tail_push(user_prompt, &refs);
        (augmented, decisions)
    }
}
