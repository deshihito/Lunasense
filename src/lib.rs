//! **Lunasense (`v0.4.0`)** — Zero-dependency client-side Epistemic Push-MTP, Stigmergic Swarm,
//! and Integrated **AgentGit Native Shared Space** (`AgentGithub` unified) engine.
//!
//! Shortcuts black-box cloud LLM internal reasoning (`Thinking`) tokens and eliminates multi-agent
//! text/ABI conflicts via **Stigmergic Contract Crystallization**, **Ant-Colony Pheromone Routing**,
//! **Honeybee Quorum Consensus**, **Exclusive Multi-Granularity Symbol/File Leases**, **Zero-Worktree
//! Git Object Staging (`refs/lunasense/space/*`)**, **N-Way In-Memory `git merge-tree` Synthesis**,
//! and a built-in **JSON-RPC 2.0 MCP Server**.

#![forbid(unsafe_code)]

pub mod daemon;
pub mod gate;
pub mod json;
pub mod mcp;
pub mod oracle;
pub mod space;
pub mod suffix;
pub mod swarm;
pub mod tokenizer;

pub use daemon::{
    escape_json, load_engine_from_file, send_daemon_request, DaemonServer, DaemonState,
    DEFAULT_DAEMON_ADDR,
};
pub use gate::{
    compute_bayesian_lcb, detect_override_intent, format_tail_push, truncate_to_syntactic_boundary,
    GateConfig, GateDecision, SafetyGate,
};
pub use json::JsonVal;
pub use mcp::{write_agent_mcp_configs, McpServer};
pub use oracle::{EpochFilter, SpanMeta, ValidityOracle, VerificationTier};
pub use space::{
    benchmark_space_vs_worktrees, AgentFocusPacket, AgentGitSpace, DeferredOracleSlot,
    FileArtifact, IntentStatus, LeaseConflict, SpaceBenchReport, SpaceEvent, SpaceIntent,
    SpaceLease, WaveIntegrationReport, WorkerStageReceipt, AGH_COMPAT_STATE_REF, SPACE_STATE_REF,
    VERIFY_LINEAGE_PREFIX, WORKER_REF_PREFIX,
};
pub use suffix::{crc32_ieee, InputSpan, RawDraftResult, SuffixIndex, MAX_DRAFT_DEPTH, Q16_ONE};
pub use swarm::{
    extract_primary_symbol, CompactForageHit, ContractCrystal, ForageHit, PheromoneEntry,
    StigmergicBlackboard, SwarmConfig, SwarmCoordinator, SwarmExecutionPlan, SwarmModuleSpec,
    SwarmWorkerAssignment,
};
pub use tokenizer::{SubwordTokenizer, TokenId, Tokenizer};

/// High-level standalone Push-MTP engine bundling a [`Tokenizer`], [`SuffixIndex`], and [`SafetyGate`].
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

    /// Propose a single safety-gated Push-MTP continuation for `(user_prompt, prefix_text)`.
    pub fn draft_for_prefix<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        prefix_text: &str,
        oracle: &O,
    ) -> GateDecision {
        if self.gate.config().enable_override_intent_guard && detect_override_intent(user_prompt) {
            return GateDecision::Passthrough {
                reason: "override_intent_detected",
            };
        }

        let min_sfx = self.gate.config().min_matched_suffix_tokens;
        let raw = if self.gate.config().enable_bpe_healing {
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

        self.gate.evaluate(user_prompt, prefix_text, &raw, &decoded)
    }

    /// Transform a user prompt by appending verified continuations for any probes that pass [`SafetyGate`],
    /// preserving byte-exact prefix stability for Prompt Caching.
    pub fn augment_user_prompt<O: ValidityOracle>(
        &self,
        user_prompt: &str,
        probe_prefixes: &[&str],
        oracle: &O,
    ) -> (String, Vec<GateDecision>) {
        let mut decisions = Vec::with_capacity(probe_prefixes.len());
        let mut refs = Vec::new();
        for &pfx in probe_prefixes {
            let dec = self.draft_for_prefix(user_prompt, pfx, oracle);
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
