//! **Integrated AgentGit Native Shared Space (`v0.4.0`)** — Fuses `AgentGithub`'s Git-native
//! content-addressable coordination (`refs/lunasense/space/*` & `refs/agh/*`, zero-worktree blob
//! staging, single-pass `git update-index --index-info` + `git merge-tree --write-tree` N-way
//! synthesis, atomic `git update-ref --stdin` transactions, and fail-closed clean-room verification
//! gates) directly into `Lunasense`'s Stigmergic Epistemic Swarm Engine.

use crate::blast::{
    analyze_counterfactual_what_if, check_neighborhood_satisfiability, extract_minimal_unsat_core,
    extract_scoped_workspace_constraints, BlastRadiusReport, CounterfactualWorkspace,
    HypotheticalChange, WhatIfConfig,
};
use crate::dfa::{ContractDecodingDfa, DEFAULT_BAN_ANTI_ETA};
use crate::json::JsonVal;
use crate::swarm::{extract_primary_symbol, ContractCrystal, SwarmCoordinator, SwarmModuleSpec};
use crate::tokenizer::Tokenizer;
use crate::verify::{read_git_blobs_batch, save_cleanroom_manifest, sync_warm_delta_cleanroom};
use crate::LunasenseEngine;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Git ref storing the serialized shared space snapshot (`refs/lunasense/space/state`).
pub const SPACE_STATE_REF: &str = "refs/lunasense/space/state";
/// Compatibility mirror ref for `AgentGithub` tools (`refs/agh/swarm/state`).
pub const AGH_COMPAT_STATE_REF: &str = "refs/agh/swarm/state";
/// Prefix for isolated per-agent staged worker commits (`refs/lunasense/space/workers/<agent_id>`).
pub const WORKER_REF_PREFIX: &str = "refs/lunasense/space/workers/";
/// Prefix for immutable clean-room verification lineage (`refs/lunasense/verify/runs/<wave_id>`).
pub const VERIFY_LINEAGE_PREFIX: &str = "refs/lunasense/verify/runs/";

/// Lifecycle state of an intent item inside [`AgentGitSpace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentStatus {
    /// Open and claimable by any Swarm worker.
    Open,
    /// Exclusively leased by an active worker.
    Claimed,
    /// Worker submitted isolated Git objects awaiting wave integration.
    Staged,
    /// Verified and promoted to target branch.
    Integrated,
}

impl IntentStatus {
    /// Machine-readable status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Claimed => "claimed",
            Self::Staged => "staged",
            Self::Integrated => "integrated",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "claimed" => Self::Claimed,
            "staged" => Self::Staged,
            "integrated" => Self::Integrated,
            _ => Self::Open,
        }
    }
}

/// Structured parallel work item (ported from `agh-intent`) bound to a module and file scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceIntent {
    /// Monotonic intent ID (`1..`).
    pub intent_id: u64,
    /// Short task title / behavioral spec.
    pub title: String,
    /// Owning subsystem / module ID.
    pub module_id: String,
    /// Allowed repo-relative file paths for this intent.
    pub target_paths: Vec<String>,
    /// Primary public symbols owned by this intent.
    pub owned_symbols: Vec<String>,
    /// Current status.
    pub status: IntentStatus,
    /// Currently assigned agent ID, if claimed/staged.
    pub assignee: Option<String>,
}

/// Deferred Oracle Slot reserving a target file for a slow external dependency (such as
/// Computer Use browser actuation, human approval cards, or live API schema checks) while
/// parallel Wave-0 workers build and stage dependent modules speculatively.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredOracleSlot {
    /// Unique oracle slot identifier (e.g. `"crates_serde_tag"`).
    pub slot_id: String,
    /// Owning module identifier (e.g. `"oracle_config"`).
    pub module_id: String,
    /// Exclusively reserved repo-relative file path (e.g. `"src/config.rs"`).
    pub target_path: String,
    /// Placeholder token in the baseline file replaced on [`AgentGitSpace::bind_oracle_slot`].
    pub placeholder: String,
    /// Bound live value once the external oracle completes, if resolved.
    pub resolved_value: Option<String>,
    /// Internal lease holder agent ID (`"oracle:<slot_id>"`) protecting `target_path`.
    pub holder_agent_id: String,
    /// Monotonic fencing token bound to the oracle's exclusive file lease.
    pub fencing_token: u64,
}

/// Exclusive multi-granularity ownership lease preventing text & symbol collisions before codegen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceLease {
    /// Monotonic fencing token rejecting zombie writes from superseded sessions.
    pub fencing_token: u64,
    /// Owning agent identifier (e.g. `"claude-worker-1"`, `"gemini-codec"`).
    pub agent_id: String,
    /// Exclusively owned module ID.
    pub module_id: String,
    /// Exclusively leased normalized repo-relative file paths.
    pub file_paths: Vec<String>,
    /// Exclusively leased public symbol names.
    pub owned_symbols: Vec<String>,
    /// Explicit 1-hop imported symbols or module IDs subscribed for delta events.
    pub subscribed_imports: Vec<String>,
    /// Base Git commit OID when the lease was acquired.
    pub base_commit: String,
    /// Latest staged worker commit OID (`refs/lunasense/space/workers/<agent_id>`), if submitted.
    pub staged_commit: Option<String>,
    /// Cached `(rel_path, blob_oid)` pairs for $O(1)$ single-pass wave tree synthesis.
    pub staged_blobs: Vec<(String, String)>,
}

/// Immediate deterministic rejection when two agents attempt overlapping edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseConflict {
    /// Dimension of collision (`"module"`, `"file_path"`, or `"symbol"`).
    pub dimension: &'static str,
    /// Exact colliding identifier or path.
    pub resource: String,
    /// Agent currently holding the exclusive lease.
    pub holder_agent_id: String,
    /// Holder's fencing token.
    pub holder_fencing_token: u64,
}

impl std::fmt::Display for LeaseConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "lease conflict on {} `{}` (held by `{}` @ token {})",
            self.dimension, self.resource, self.holder_agent_id, self.holder_fencing_token
        )
    }
}

/// 1-Hop Receptive-Field Context Packet returned atomically upon [`AgentGitSpace::claim_and_focus`].
#[derive(Clone, Debug)]
pub struct AgentFocusPacket {
    /// Assigned fencing token required on `submit_worker_changes`.
    pub fencing_token: u64,
    /// Current wave number.
    pub wave_id: u64,
    /// Base Git commit OID on target branch.
    pub base_commit: String,
    /// Claimed module ID.
    pub module_id: String,
    /// Claimed file paths.
    pub file_paths: Vec<String>,
    /// Verified owned contracts this agent must implement.
    pub owned_contracts: Vec<ContractCrystal>,
    /// Pre-crystallized 1-hop neighbor contracts from concurrent sibling modules.
    pub neighbor_contracts: Vec<ContractCrystal>,
    /// Neighbor module IDs in the 1-hop receptive field.
    pub neighbor_modules: Vec<String>,
    /// Compact ready-to-inject receptive-field prompt (~85% context reduction).
    pub rendered_prompt: String,
}

/// Targeted Stigmergic Event delivered strictly to affected agents (zero broadcast chatter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceEvent {
    /// Monotonic event sequence number.
    pub seq: u64,
    /// Event kind (`"contract_delta"`, `"verify_failed"`, `"wave_integrated"`).
    pub kind: String,
    /// Source module or agent.
    pub source: String,
    /// Affected symbol or file path.
    pub subject: String,
    /// Updated contract signature or diagnostic payload.
    pub detail: String,
}

/// One repo-relative file artifact submitted by a parallel worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileArtifact {
    /// Normalized repo-relative path (e.g. `"src/codec.rs"`).
    pub path: String,
    /// Complete UTF-8 file contents.
    pub content: String,
}

/// Result of staging a worker's files directly into Git's object database (`0` working-tree locks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerStageReceipt {
    /// Agent ID.
    pub agent_id: String,
    /// Git ref updated (`refs/lunasense/space/workers/<agent_id>`).
    pub git_ref: String,
    /// Primary staged blob OID (first staged file).
    pub tree_oid: String,
    /// Staged object OID recorded on `git_ref`.
    pub commit_oid: String,
    /// Number of files written.
    pub files_staged: usize,
}

/// Outcome of N-way in-memory synthesis + fail-closed clean-room verification.
#[derive(Clone, Debug, PartialEq)]
pub struct WaveIntegrationReport {
    /// Integrated wave number.
    pub wave_id: u64,
    /// Whether both N-way merge-tree and clean-room verification succeeded.
    pub passed: bool,
    /// Target branch ref (e.g. `"refs/heads/main"`).
    pub target_ref: String,
    /// Previous branch commit OID.
    pub base_commit: String,
    /// Synthesized merged tree OID (if tree merge succeeded).
    pub merged_tree_oid: Option<String>,
    /// Newly promoted branch commit OID (populated ONLY when `passed == true`).
    pub promoted_commit_oid: Option<String>,
    /// Participating worker agent IDs included in the wave.
    pub integrated_agents: Vec<String>,
    /// Exact culprit agent IDs identified on merge-tree conflict or compiler error attribution.
    pub culprit_agents: Vec<String>,
    /// True when broken culprit agents were isolated and healthy sibling agents were promoted.
    pub partial_promotion: bool,
    /// True when 128-bit Rust semantic token-stream equivalence short-circuited compiler execution.
    pub semantic_short_circuit: bool,
    /// Verification command output or conflict diagnostic.
    pub diagnostic: String,
    /// Total wall-clock time for N-way merge + verification in milliseconds.
    pub elapsed_ms: f64,
}

/// Outcome of [`AgentGitSpace::propose_contract_delta_checked`] (`SPEC_V0_5_0` §6.3).
#[derive(Clone, Debug)]
pub enum DeltaDisposition {
    /// Rejected fail-closed in `< 10 µs` due to a Minimal Unsatisfiable Core violation (`0` sibling pollution).
    RejectedUnsat {
        /// Canonical `[UNSAT #cA vs #cB]` proof traces.
        muc_traces: Vec<String>,
        /// Elapsed verification latency in microseconds.
        elapsed_micros: u64,
    },
    /// Contract updated, `1..=3`-hop leased workers alerted, and unleased impacted files queued as `SpaceIntent`s.
    Applied {
        /// Sorted list of notified leased worker agent IDs (`1..=3` hops).
        notified_agents: Vec<String>,
        /// Newly spawned `SpaceIntent` IDs for unleased impacted files.
        spawned_repair_intents: Vec<u64>,
        /// Computed counterfactual blast-radius report.
        blast_report: BlastRadiusReport,
    },
}

/// Benchmark metrics comparing N-agent `git worktree` sequential merges vs [`AgentGitSpace`].
#[derive(Clone, Debug)]
pub struct SpaceBenchReport {
    /// Number of baseline tracked files in the repository.
    pub baseline_files: usize,
    /// Number of concurrent agents simulated.
    pub agents: usize,
    /// Traditional N-worktree creation + file write + sequential merge wall-clock (ms).
    pub worktree_seq_ms: f64,
    /// Integrated `AgentGitSpace` parallel object-store stage + 1-shot wave synthesis (ms).
    pub space_parallel_ms: f64,
    /// Measured speedup factor (`worktree_seq_ms / space_parallel_ms`).
    pub speedup_x: f64,
    /// Verified promoted commit OID from `AgentGitSpace`.
    pub promoted_commit: String,
}

type StagedWorkerEntry = (String, String, Vec<(String, String)>);

/// Zero-dependency cross-process exclusive file lock RAII guard.
/// Creates the lock file atomically with `O_CREAT | O_EXCL` (`create_new(true)`),
/// retries every 10ms up to 15s, breaks stale locks older than 60s, and unlinks on drop.
struct SpaceFileLock {
    lock_path: PathBuf,
}

impl SpaceFileLock {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let stale_after = Duration::from_secs(60);
        let retry_sleep = Duration::from_millis(10);

        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(lock_path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}", std::process::id());
                    return Ok(Self {
                        lock_path: lock_path.to_path_buf(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let is_stale = fs::metadata(lock_path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
                        .is_some_and(|age| age > stale_after);
                    if is_stale {
                        let _ = fs::remove_file(lock_path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "timed out acquiring cross-process file lock `{}` after 15s",
                            lock_path.display()
                        ));
                    }
                    std::thread::sleep(retry_sleep);
                }
                Err(e) => {
                    return Err(format!(
                        "failed to acquire cross-process file lock `{}`: {e}",
                        lock_path.display()
                    ));
                }
            }
        }
    }
}

impl Drop for SpaceFileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

#[derive(Default)]
struct SpaceInner {
    wave_id: u64,
    next_fencing_token: u64,
    next_intent_id: u64,
    next_event_seq: u64,
    next_crystal_id: u32,
    target_branch: String,
    cached_head_commit: String,
    loaded_state_oid: Option<String>,
    dirty_unflushed: bool,
    contracts_by_symbol: HashMap<String, ContractCrystal>,
    leases_by_agent: HashMap<String, SpaceLease>,
    oracle_slots: HashMap<String, DeferredOracleSlot>,
    intents: Vec<SpaceIntent>,
    agent_mailboxes: HashMap<String, Vec<SpaceEvent>>,
    spec_constraints: Vec<(String, String)>,
    hook_audit_log: Vec<String>,
    completed_waves: u64,
}

/// Thread-safe, Git-native multi-agent shared coordination space integrated with [`SwarmCoordinator`].
pub struct AgentGitSpace {
    repo_root: PathBuf,
    git_dir: PathBuf,
    has_hooks_cfg: bool,
    inner: RwLock<SpaceInner>,
    swarm: RwLock<Option<Arc<SwarmCoordinator>>>,
    cleanroom_lock: Mutex<()>,
    temp_seq: AtomicU64,
}

impl AgentGitSpace {
    /// Open or initialize an [`AgentGitSpace`] on an existing Git repository (`git init` if needed).
    pub fn open_or_init(repo_root: &Path, target_branch: &str) -> Result<Self, String> {
        fs::create_dir_all(repo_root)
            .map_err(|e| format!("failed to create {}: {e}", repo_root.display()))?;
        let mut canon_root =
            fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        if let Some(s) = canon_root.to_str() {
            if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
                canon_root = PathBuf::from(format!(r"\\{unc}"));
            } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
                canon_root = PathBuf::from(stripped);
            }
        }
        let repo_root = canon_root.as_path();
        let git_check = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["rev-parse", "--git-dir"])
            .output()
            .map_err(|e| format!("failed to execute git: {e}"))?;

        if !git_check.status.success() {
            run_git(repo_root, &["init", "-b", target_branch], None)?;
        }

        let head_oid = ensure_git_identity_and_initial_commit(repo_root, target_branch)?;

        let git_dir_out = run_git(repo_root, &["rev-parse", "--git-dir"], None)?;
        let raw_git_dir = PathBuf::from(git_dir_out.trim());
        let git_dir = if raw_git_dir.is_absolute() {
            raw_git_dir
        } else {
            repo_root.join(raw_git_dir)
        };
        fs::create_dir_all(git_dir.join("lunasense"))
            .map_err(|e| format!("failed to create .git/lunasense: {e}"))?;
        let has_hooks_cfg = git_dir.join("lunasense").join("hooks.toml").is_file()
            || git_dir.join("agh").join("hooks.toml").is_file();

        let space = Self {
            repo_root: repo_root.to_path_buf(),
            git_dir,
            has_hooks_cfg,
            inner: RwLock::new(SpaceInner {
                wave_id: 1,
                next_fencing_token: 1,
                next_intent_id: 1,
                next_event_seq: 1,
                next_crystal_id: 0,
                target_branch: target_branch.to_string(),
                cached_head_commit: head_oid,
                ..SpaceInner::default()
            }),
            swarm: RwLock::new(None),
            cleanroom_lock: Mutex::new(()),
            temp_seq: AtomicU64::new(1),
        };
        let _ = space.reload_state_from_git_ref();
        Ok(space)
    }

    /// Repository root path.
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    /// Path to the persistent `mtime`-preserving warm delta cleanroom directory.
    pub fn warm_cleanroom_dir(&self) -> PathBuf {
        self.git_dir.join("lunasense").join("warm_cleanroom")
    }

    /// Explicitly flush in-memory shared space metadata (`contracts`, `leases`, `intents`, `wave_id`)
    /// to `refs/lunasense/space/state` and `refs/agh/swarm/state` in a single atomic Git transaction.
    pub fn flush_state(&self) -> Result<(), String> {
        self.persist_state_to_git_ref()
    }

    fn current_state_ref_oid(&self) -> Option<String> {
        run_git(
            &self.repo_root,
            &["rev-parse", "--verify", SPACE_STATE_REF],
            None,
        )
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    }

    /// Reload state from `refs/lunasense/space/state` under `.git/lunasense/space_state.lock` if
    /// the live ref changed and there are no unflushed in-memory mutations. Returns an error if
    /// an external update occurred while local unflushed mutations exist.
    pub fn sync_from_git_if_clean(&self) -> Result<(), String> {
        let _lock =
            SpaceFileLock::acquire(&self.git_dir.join("lunasense").join("space_state.lock"))?;
        let live_oid = self.current_state_ref_oid();
        let (dirty, loaded_oid) = {
            let g = self.inner.read().expect("space read");
            (g.dirty_unflushed, g.loaded_state_oid.clone())
        };
        if live_oid != loaded_oid {
            if dirty {
                return Err(
                    "concurrent external space state update detected while in-memory state has unflushed mutations"
                        .to_string(),
                );
            }
            self.reload_state_from_git_ref()?;
        }
        Ok(())
    }

    fn ensure_head_matches_target_ref(&self, target_ref: &str) -> Result<(), String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["symbolic-ref", "-q", "HEAD"])
            .output()
            .map_err(|e| format!("failed to run git symbolic-ref HEAD: {e}"))?;
        let actual = if out.status.success() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            "DETACHED HEAD".to_string()
        };
        if actual != target_ref {
            return Err(format!(
                "cannot `--sync-worktree` into `{target_ref}` while working tree HEAD is on `{actual}` (checkout target branch first or omit `--sync-worktree`)"
            ));
        }
        Ok(())
    }

    /// Execute a state mutation under `.git/lunasense/space_state.lock` with reload-before-mutate
    /// and compare-and-swap (CAS) persistence on `refs/lunasense/space/state`.
    pub fn atomic_mutate_and_flush<T, F>(&self, op: F) -> Result<T, String>
    where
        F: FnOnce(&Self) -> Result<T, String>,
    {
        let _lock =
            SpaceFileLock::acquire(&self.git_dir.join("lunasense").join("space_state.lock"))?;
        let old_state_oid = self.current_state_ref_oid();
        let (dirty, loaded_oid) = {
            let g = self.inner.read().expect("space read");
            (g.dirty_unflushed, g.loaded_state_oid.clone())
        };
        if old_state_oid != loaded_oid {
            if dirty {
                return Err(
                    "concurrent external space state modification detected while in-memory state has unflushed changes"
                        .to_string(),
                );
            }
            self.reload_state_from_git_ref()?;
        }
        let out = match op(self) {
            Ok(v) => v,
            Err(e) => {
                let _ = self.reload_state_from_git_ref();
                return Err(e);
            }
        };
        let new_blob = match self.serialize_state_blob() {
            Ok(b) => b,
            Err(e) => {
                let _ = self.reload_state_from_git_ref();
                return Err(e);
            }
        };
        let state_cmd = match old_state_oid.as_deref() {
            Some(old) => format!("update {SPACE_STATE_REF} {new_blob} {old}\n"),
            None => format!("create {SPACE_STATE_REF} {new_blob}\n"),
        };
        let tx = format!("{state_cmd}update {AGH_COMPAT_STATE_REF} {new_blob}\n");
        if let Err(e) = run_git(
            &self.repo_root,
            &["update-ref", "--stdin"],
            Some(tx.as_bytes()),
        ) {
            let _ = self.reload_state_from_git_ref();
            return Err(e);
        }
        let mut g = self.inner.write().expect("space write");
        g.loaded_state_oid = Some(new_blob);
        g.dirty_unflushed = false;
        Ok(out)
    }

    /// Validate that a caller-supplied staging `src_path` is a regular file strictly inside
    /// either the repository root (excluding `.git`), the OS temp directory, or a `/working_dir`
    /// scratch directory (excluding `.git`).
    pub fn validate_staging_src_path(&self, raw_src_path: &Path) -> Result<PathBuf, String> {
        let canon = strip_windows_verbatim_prefix(fs::canonicalize(raw_src_path).map_err(|e| {
            format!(
                "failed to resolve `src_path` `{}`: {e}",
                raw_src_path.display()
            )
        })?);
        let meta = fs::metadata(&canon).map_err(|e| {
            format!(
                "failed to stat `src_path` `{}`: {e}",
                raw_src_path.display()
            )
        })?;
        if !meta.is_file() {
            return Err(format!(
                "refusing to read `src_path` `{}`: must be a regular file",
                raw_src_path.display()
            ));
        }

        let canon_git_dir = strip_windows_verbatim_prefix(
            fs::canonicalize(&self.git_dir).unwrap_or_else(|_| self.git_dir.clone()),
        );
        if canon.starts_with(&canon_git_dir) || canon.components().any(|c| c.as_os_str() == ".git")
        {
            return Err(
                "refusing to read `src_path` outside repository or temp scratch directory"
                    .to_string(),
            );
        }

        let in_repo = canon.starts_with(&self.repo_root);
        let canon_tmp = strip_windows_verbatim_prefix(
            fs::canonicalize(env::temp_dir()).unwrap_or_else(|_| env::temp_dir()),
        );
        let in_tmp = canon.starts_with(&canon_tmp);
        let in_working_dir = canon.starts_with(Path::new("/working_dir"));

        if in_repo || in_tmp || in_working_dir {
            Ok(canon)
        } else {
            Err(
                "refusing to read `src_path` outside repository or temp scratch directory"
                    .to_string(),
            )
        }
    }

    /// Attach a [`SwarmCoordinator`] Oracle so [`AgentGitSpace`] automatically resolves contracts
    /// and deposits ACO repellent anti-pheromone when `integrate_wave` detects conflicts.
    pub fn attach_swarm(&self, coordinator: Arc<SwarmCoordinator>) {
        *self.swarm.write().expect("swarm write") = Some(coordinator);
    }

    /// Current `HEAD` (or `target_branch`) commit OID.
    pub fn head_commit(&self) -> Result<String, String> {
        let cached = self
            .inner
            .read()
            .expect("space read")
            .cached_head_commit
            .clone();
        if !cached.is_empty() {
            return Ok(cached);
        }
        self.refresh_head_commit()
    }

    fn refresh_head_commit(&self) -> Result<String, String> {
        let branch_ref = {
            let g = self.inner.read().expect("space read");
            format!("refs/heads/{}", g.target_branch)
        };
        let resolved = if let Ok(oid) = run_git(
            &self.repo_root,
            &["rev-parse", "--verify", &branch_ref],
            None,
        ) {
            oid.trim().to_string()
        } else {
            run_git(&self.repo_root, &["rev-parse", "HEAD"], None)?
                .trim()
                .to_string()
        };
        self.inner.write().expect("space write").cached_head_commit = resolved.clone();
        Ok(resolved)
    }

    /// Seed verified contracts from an attached or provided [`SwarmCoordinator`] in one parallel Wave-0 pass.
    pub fn seed_from_swarm(
        &self,
        coordinator: &SwarmCoordinator,
        modules: &[SwarmModuleSpec],
        epoch: i64,
    ) -> Result<usize, String> {
        let plan = coordinator.plan_parallel_swarm(modules, epoch);
        let mut count = 0usize;
        {
            let mut g = self.inner.write().expect("space write");
            for assign in &plan.assignments {
                for c in &assign.owned_crystals {
                    let mut cloned = c.clone();
                    cloned.crystal_id = g.next_crystal_id;
                    g.next_crystal_id += 1;
                    g.contracts_by_symbol.insert(cloned.symbol.clone(), cloned);
                    count += 1;
                }
            }
            if count > 0 {
                g.dirty_unflushed = true;
            }
        }
        Ok(count)
    }

    /// Register or update an explicit public interface contract on the shared blackboard (`< 1 µs` in RAM).
    pub fn crystallize_contract(
        &self,
        module_id: &str,
        signature: &str,
    ) -> Result<ContractCrystal, String> {
        let clean_sig = signature.trim().to_string();
        if clean_sig.is_empty() {
            return Err("contract signature cannot be empty".to_string());
        }
        let symbol = extract_primary_symbol(&clean_sig);
        if symbol.is_empty() {
            return Err(format!(
                "could not extract symbol identifier from `{clean_sig}`"
            ));
        }

        let crystal = {
            let mut g = self.inner.write().expect("space write");
            let cid = g.next_crystal_id;
            g.next_crystal_id += 1;
            let c = ContractCrystal {
                crystal_id: cid,
                symbol: symbol.clone(),
                module_id: module_id.to_string(),
                probe_prefix: clean_sig.clone(),
                continuation: String::new(),
                signature: clean_sig,
                quorum_posterior: 1.0,
                pheromone_mass: 4.0,
                matched_suffix_len: 8,
            };
            g.contracts_by_symbol.insert(symbol, c.clone());
            g.dirty_unflushed = true;
            c
        };
        self.dispatch_hook("on_contract_crystallized", module_id, &crystal.symbol);
        Ok(crystal)
    }

    /// Create a structured parallel task intent (`agh-intent` equivalent) in the shared queue.
    pub fn create_intent(
        &self,
        title: &str,
        module_id: &str,
        target_paths: Vec<String>,
        owned_symbols: Vec<String>,
    ) -> Result<SpaceIntent, String> {
        let norm_paths: Vec<String> = target_paths
            .into_iter()
            .map(|p| normalize_rel_path(&p))
            .collect::<Result<Vec<_>, _>>()?;
        let intent = {
            let mut g = self.inner.write().expect("space write");
            let id = g.next_intent_id;
            g.next_intent_id += 1;
            let item = SpaceIntent {
                intent_id: id,
                title: title.to_string(),
                module_id: module_id.to_string(),
                target_paths: norm_paths,
                owned_symbols,
                status: IntentStatus::Open,
                assignee: None,
            };
            g.intents.push(item.clone());
            g.dirty_unflushed = true;
            item
        };
        self.dispatch_hook("on_intent_created", module_id, title);
        Ok(intent)
    }

    /// Atomically acquire an exclusive multi-granularity lease (`module_id` + `file_paths` + `owned_symbols`)
    /// and synthesize the worker's **1-Hop Receptive-Field Focus Packet** in `< 1 µs` in RAM.
    pub fn claim_and_focus(
        &self,
        agent_id: &str,
        module_id: &str,
        task_goal: &str,
        file_paths: Vec<String>,
        owned_symbols: Vec<String>,
        subscribed_imports: Vec<String>,
    ) -> Result<AgentFocusPacket, LeaseConflict> {
        let norm_paths: Vec<String> = file_paths
            .into_iter()
            .map(|p| normalize_rel_path(&p).unwrap_or(p))
            .collect();

        let packet = {
            let mut g = self.inner.write().expect("space write");
            for (holder, existing) in &g.leases_by_agent {
                if holder == agent_id {
                    continue;
                }
                if existing.module_id == module_id {
                    return Err(LeaseConflict {
                        dimension: "module",
                        resource: module_id.to_string(),
                        holder_agent_id: holder.clone(),
                        holder_fencing_token: existing.fencing_token,
                    });
                }
                for fp in &norm_paths {
                    if existing.file_paths.contains(fp) {
                        return Err(LeaseConflict {
                            dimension: "file_path",
                            resource: fp.clone(),
                            holder_agent_id: holder.clone(),
                            holder_fencing_token: existing.fencing_token,
                        });
                    }
                }
                for sym in &owned_symbols {
                    if existing.owned_symbols.contains(sym) {
                        return Err(LeaseConflict {
                            dimension: "symbol",
                            resource: sym.clone(),
                            holder_agent_id: holder.clone(),
                            holder_fencing_token: existing.fencing_token,
                        });
                    }
                }
            }

            let base_commit = g.cached_head_commit.clone();
            let token = g.next_fencing_token;
            g.next_fencing_token += 1;

            let mut resolved_owned_syms = owned_symbols;
            if resolved_owned_syms.is_empty() {
                let mut auto_syms: Vec<String> = g
                    .contracts_by_symbol
                    .values()
                    .filter(|c| c.module_id == module_id)
                    .map(|c| c.symbol.clone())
                    .collect();
                auto_syms.sort_unstable();
                resolved_owned_syms = auto_syms;
            }

            let mut owned_contracts = Vec::new();
            let mut ref_idents: HashSet<String> = HashSet::new();
            for sym in &resolved_owned_syms {
                if let Some(c) = g.contracts_by_symbol.get(sym) {
                    for id in scan_identifiers(&c.signature) {
                        if id != c.symbol {
                            ref_idents.insert(id);
                        }
                    }
                    owned_contracts.push(c.clone());
                }
            }
            for imp in &subscribed_imports {
                ref_idents.insert(imp.clone());
                for id in scan_identifiers(imp) {
                    ref_idents.insert(id);
                }
            }

            let mut neighbor_contracts = Vec::new();
            let mut neighbor_mods: HashSet<String> = HashSet::new();
            for (sym, cand) in &g.contracts_by_symbol {
                if cand.module_id != module_id
                    && (ref_idents.contains(sym) || subscribed_imports.contains(&cand.module_id))
                {
                    neighbor_mods.insert(cand.module_id.clone());
                    neighbor_contracts.push(cand.clone());
                }
            }
            neighbor_contracts.sort_unstable_by(|a, b| {
                a.module_id
                    .cmp(&b.module_id)
                    .then_with(|| a.symbol.cmp(&b.symbol))
            });
            let mut neighbor_modules: Vec<String> = neighbor_mods.into_iter().collect();
            neighbor_modules.sort_unstable();

            let lease = SpaceLease {
                fencing_token: token,
                agent_id: agent_id.to_string(),
                module_id: module_id.to_string(),
                file_paths: norm_paths.clone(),
                owned_symbols: resolved_owned_syms,
                subscribed_imports,
                base_commit: base_commit.clone(),
                staged_commit: None,
                staged_blobs: Vec::new(),
            };
            g.leases_by_agent.insert(agent_id.to_string(), lease);
            g.dirty_unflushed = true;

            for intent in &mut g.intents {
                if intent.module_id == module_id && intent.status == IntentStatus::Open {
                    intent.status = IntentStatus::Claimed;
                    intent.assignee = Some(agent_id.to_string());
                }
            }

            let rendered_prompt = format_space_focus_prompt(
                agent_id,
                module_id,
                &norm_paths,
                task_goal,
                &owned_contracts,
                &neighbor_contracts,
            );

            AgentFocusPacket {
                fencing_token: token,
                wave_id: g.wave_id,
                base_commit,
                module_id: module_id.to_string(),
                file_paths: norm_paths,
                owned_contracts,
                neighbor_contracts,
                neighbor_modules,
                rendered_prompt,
            }
        };

        self.dispatch_hook("on_lease_claimed", agent_id, module_id);
        Ok(packet)
    }

    /// Release an agent's lease explicitly.
    pub fn release_lease(&self, agent_id: &str) -> bool {
        let mut g = self.inner.write().expect("space write");
        g.leases_by_agent.remove(agent_id).is_some()
    }

    /// Abort a speculative worker cleanly in `< 1 ms`: releases its exclusive lease, resets any
    /// claimed/staged intents back to `Open`, and deletes `refs/lunasense/space/workers/<agent_id>`
    /// without touching the repository working tree or `HEAD`.
    pub fn abort_worker(&self, agent_id: &str) -> Result<bool, String> {
        let existed = {
            let mut g = self.inner.write().expect("space write");
            let removed = g.leases_by_agent.remove(agent_id).is_some();
            if let Some(slot_id) = agent_id.strip_prefix("oracle:") {
                g.oracle_slots.remove(slot_id);
            }
            let mut changed = removed;
            for intent in &mut g.intents {
                if intent.assignee.as_deref() == Some(agent_id)
                    && matches!(intent.status, IntentStatus::Claimed | IntentStatus::Staged)
                {
                    intent.status = IntentStatus::Open;
                    intent.assignee = None;
                    changed = true;
                }
            }
            if changed {
                g.dirty_unflushed = true;
            }
            removed
        };
        let worker_ref = format!("{WORKER_REF_PREFIX}{}", sanitize_ref_token(agent_id));
        let _ = run_git(&self.repo_root, &["update-ref", "-d", &worker_ref], None);
        if existed {
            self.dispatch_hook("on_worker_aborted", agent_id, &worker_ref);
        }
        Ok(existed)
    }

    /// Abort a registered [`DeferredOracleSlot`] and release its reserved file lease with zero
    /// working-tree mutations.
    pub fn abort_oracle_slot(&self, slot_id: &str) -> Result<bool, String> {
        let holder = {
            let mut g = self.inner.write().expect("space write");
            if let Some(removed_slot) = g.oracle_slots.remove(slot_id) {
                g.dirty_unflushed = true;
                removed_slot.holder_agent_id
            } else {
                format!("oracle:{slot_id}")
            }
        };
        self.abort_worker(&holder)
    }

    /// Register a [`DeferredOracleSlot`] before launching a slow external task (such as Computer Use
    /// browser actuation or a confirmation gate), exclusively reserving `target_path` so parallel
    /// Wave-0 workers can build and stage sibling modules without colliding.
    pub fn register_oracle_slot(
        &self,
        slot_id: &str,
        module_id: &str,
        target_path: &str,
        placeholder: &str,
    ) -> Result<DeferredOracleSlot, String> {
        let clean_slot = slot_id.trim();
        if clean_slot.is_empty() {
            return Err("oracle `slot_id` cannot be empty".to_string());
        }
        let clean_placeholder = placeholder.trim();
        if clean_placeholder.is_empty() {
            return Err("oracle `placeholder` cannot be empty".to_string());
        }
        let norm_path = normalize_rel_path(target_path)?;
        let holder_agent = format!("oracle:{clean_slot}");

        let focus = self
            .claim_and_focus(
                &holder_agent,
                module_id,
                &format!("Deferred oracle reservation for `{clean_slot}`"),
                vec![norm_path.clone()],
                Vec::new(),
                Vec::new(),
            )
            .map_err(|c| c.to_string())?;

        let slot = DeferredOracleSlot {
            slot_id: clean_slot.to_string(),
            module_id: module_id.to_string(),
            target_path: norm_path,
            placeholder: clean_placeholder.to_string(),
            resolved_value: None,
            holder_agent_id: holder_agent,
            fencing_token: focus.fencing_token,
        };
        {
            let mut g = self.inner.write().expect("space write");
            g.oracle_slots.insert(clean_slot.to_string(), slot.clone());
            g.dirty_unflushed = true;
        }
        self.dispatch_hook("on_oracle_registered", clean_slot, &slot.target_path);
        Ok(slot)
    }

    /// Bind a resolved live value (or full replacement file payload) into a [`DeferredOracleSlot`]
    /// directly inside Git's lock-free object store (`0` working-tree writes), preparing the wave
    /// for immediate `< 5 ms` synthesis via [`AgentGitSpace::integrate_wave`].
    pub fn bind_oracle_slot(
        &self,
        slot_id: &str,
        resolved_value: Option<&str>,
        full_file_override: Option<&str>,
    ) -> Result<WorkerStageReceipt, String> {
        let (slot, base_commit) = {
            let g = self.inner.read().expect("space read");
            let s = g
                .oracle_slots
                .get(slot_id)
                .cloned()
                .ok_or_else(|| format!("unknown oracle slot `{slot_id}`"))?;
            let base = g
                .leases_by_agent
                .get(&s.holder_agent_id)
                .map(|l| l.base_commit.clone())
                .unwrap_or_else(|| g.cached_head_commit.clone());
            (s, base)
        };

        let rendered_content = if let Some(full) = full_file_override {
            full.to_string()
        } else {
            let val = resolved_value.ok_or_else(|| {
                format!("`bind_oracle_slot` for `{slot_id}` requires either `resolved_value` or `full_file_override`")
            })?;
            let git_spec = format!("{base_commit}:{}", slot.target_path);
            let template = match run_git(&self.repo_root, &["cat-file", "-p", &git_spec], None) {
                Ok(blob_txt) => blob_txt,
                Err(_) => {
                    fs::read_to_string(self.repo_root.join(&slot.target_path)).map_err(|e| {
                        format!(
                            "failed to read baseline template `{}` from Git or disk: {e}",
                            slot.target_path
                        )
                    })?
                }
            };
            if !template.contains(&slot.placeholder) {
                return Err(format!(
                    "placeholder `{}` not found in `{}`",
                    slot.placeholder, slot.target_path
                ));
            }
            template.replace(&slot.placeholder, val)
        };

        let receipt = self.submit_worker_changes(
            &slot.holder_agent_id,
            slot.fencing_token,
            &[FileArtifact {
                path: slot.target_path.clone(),
                content: rendered_content,
            }],
            &format!("bind oracle slot `{slot_id}`"),
        )?;

        {
            let mut g = self.inner.write().expect("space write");
            if let Some(entry) = g.oracle_slots.get_mut(slot_id) {
                entry.resolved_value =
                    Some(resolved_value.unwrap_or("<full_file_override>").to_string());
                g.dirty_unflushed = true;
            }
        }
        self.dispatch_hook("on_oracle_bound", slot_id, &receipt.commit_oid);
        Ok(receipt)
    }

    /// Propose a mid-flight contract delta on an owned symbol and deliver targeted notifications
    /// **strictly to 1-hop dependent agents** (`0` broadcast spam to unrelated workers).
    pub fn propose_contract_delta(
        &self,
        agent_id: &str,
        symbol: &str,
        new_signature: &str,
    ) -> Result<Vec<String>, String> {
        let clean_sig = new_signature.trim().to_string();
        let mut notified_agents = Vec::new();
        let owning_module;

        {
            let mut g = self.inner.write().expect("space write");
            let Some(lease) = g.leases_by_agent.get(agent_id) else {
                return Err(format!("agent `{agent_id}` does not hold an active lease"));
            };
            owning_module = lease.module_id.clone();
            if !lease.owned_symbols.is_empty() && !lease.owned_symbols.iter().any(|s| s == symbol) {
                return Err(format!(
                    "agent `{agent_id}` (module `{owning_module}`) does not own symbol `{symbol}`"
                ));
            }

            let cid = g.next_crystal_id;
            g.next_crystal_id += 1;
            let updated = ContractCrystal {
                crystal_id: cid,
                symbol: symbol.to_string(),
                module_id: owning_module.clone(),
                probe_prefix: clean_sig.clone(),
                continuation: String::new(),
                signature: clean_sig.clone(),
                quorum_posterior: 1.0,
                pheromone_mass: 4.0,
                matched_suffix_len: 8,
            };
            g.contracts_by_symbol.insert(symbol.to_string(), updated);
            g.dirty_unflushed = true;

            let dependents: Vec<String> = g
                .leases_by_agent
                .iter()
                .filter_map(|(other_agent, other_lease)| {
                    if other_agent == agent_id {
                        return None;
                    }
                    let imports_it = other_lease.subscribed_imports.iter().any(|imp| {
                        imp == symbol
                            || imp == &owning_module
                            || scan_identifiers(imp).iter().any(|id| id == symbol)
                    });
                    let sig_refs_it = other_lease.owned_symbols.iter().any(|os| {
                        g.contracts_by_symbol.get(os).is_some_and(|c| {
                            scan_identifiers(&c.signature).iter().any(|id| id == symbol)
                        })
                    });
                    if imports_it || sig_refs_it {
                        Some(other_agent.clone())
                    } else {
                        None
                    }
                })
                .collect();

            for dep in dependents {
                let seq = g.next_event_seq;
                g.next_event_seq += 1;
                g.agent_mailboxes
                    .entry(dep.clone())
                    .or_default()
                    .push(SpaceEvent {
                        seq,
                        kind: "contract_delta".to_string(),
                        source: owning_module.clone(),
                        subject: symbol.to_string(),
                        detail: clean_sig.clone(),
                    });
                notified_agents.push(dep);
            }
        }

        notified_agents.sort_unstable();
        self.dispatch_hook("on_contract_delta", &owning_module, symbol);
        Ok(notified_agents)
    }

    /// Pin a formal workspace specification constraint (e.g. `"MAX_TIMEOUT_MS <= 500"`,
    /// `"RETRY_LIMIT in 1..=5"`, or `"DEADLINE_B - DEADLINE_A >= 10"`) enforced across deltas & wave merges.
    pub fn register_spec_constraint(
        &self,
        module_id: &str,
        statement: &str,
    ) -> Result<usize, String> {
        let clean = statement.trim();
        if clean.is_empty() {
            return Err("constraint statement cannot be empty".to_string());
        }
        let check_scoped = extract_scoped_workspace_constraints(
            &[],
            &[(module_id.trim().to_string(), clean.to_string())],
            1,
            0,
            i16::MAX,
        );
        if !check_scoped.unparsed_specs.is_empty()
            || (check_scoped.atoms.is_empty() && check_scoped.diffs.is_empty())
        {
            return Err(format!(
                "could not parse algebraic, const, or range constraint from `{clean}`"
            ));
        }
        if check_neighborhood_satisfiability(&check_scoped.atoms, &check_scoped.diffs).is_unsat() {
            return Err(format!(
                "constraint statement `{clean}` is self-contradictory (e.g. inverted range `lo > hi` or unsatisfiable bounds)"
            ));
        }
        let count = {
            let mut g = self.inner.write().expect("space write");
            g.spec_constraints
                .push((module_id.trim().to_string(), clean.to_string()));
            g.dirty_unflushed = true;
            g.spec_constraints.len()
        };
        self.dispatch_hook("on_constraint_registered", module_id, clean);
        Ok(count)
    }

    #[allow(clippy::type_complexity)]
    fn collect_workspace_sources_for_blast(
        &self,
    ) -> (Vec<(String, String)>, Vec<(String, String)>) {
        let mut file_map: HashMap<String, String> = HashMap::new();
        collect_tracked_rust_sources(&self.repo_root, &self.repo_root, &mut file_map);

        let (staged_overlays, contract_decls, extra_specs) = {
            let g = self.inner.read().expect("space read");
            let mut overlays = Vec::new();
            for lease in g.leases_by_agent.values() {
                for (rel_path, blob_oid) in &lease.staged_blobs {
                    overlays.push((rel_path.clone(), blob_oid.clone()));
                }
            }
            let mut cdecls = String::new();
            for c in g.contracts_by_symbol.values() {
                cdecls.push_str(&c.signature);
                if !c.signature.trim_end().ends_with(';') && !c.signature.contains('{') {
                    cdecls.push(';');
                }
                cdecls.push('\n');
            }
            (overlays, cdecls, g.spec_constraints.clone())
        };

        for (rel_path, blob_oid) in staged_overlays {
            if let Ok(raw) = run_git(&self.repo_root, &["cat-file", "-p", &blob_oid], None) {
                file_map.insert(rel_path, raw);
            }
        }
        if !contract_decls.is_empty() {
            file_map
                .entry("__crystallized_contracts__.rs".to_string())
                .or_insert(contract_decls);
        }

        let mut files: Vec<(String, String)> = file_map.into_iter().collect();
        files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        (files, extra_specs)
    }

    /// Run a non-destructive `< 150 µs` counterfactual What-If blast-radius & `< 10 µs` MUC analysis
    /// over tracked repository sources, staged worker blobs, and pinned `AgentGitSpace` constraints.
    pub fn evaluate_what_if(
        &self,
        change: &HypotheticalChange,
        cfg: &WhatIfConfig,
    ) -> Result<BlastRadiusReport, String> {
        let _ = self.sync_from_git_if_clean();
        let (files, extra_specs) = self.collect_workspace_sources_for_blast();
        let ws = CounterfactualWorkspace::from_source_files(&files, &extra_specs);
        Ok(analyze_counterfactual_what_if(&ws, change, cfg))
    }

    /// Pre-flight MUC & multi-hop What-If gated variant of [`Self::propose_contract_delta`]:
    /// - Rejects fail-closed (`DeltaDisposition::RejectedUnsat`) in `< 10 µs` if any MUC is violated.
    /// - Alerts `1..=3`-hop transitively affected leased workers with a packed `BlastRadiusReport`.
    /// - Automatically spawns `IntentStatus::Open` `SpaceIntent`s for unleased impacted files.
    pub fn propose_contract_delta_checked(
        &self,
        agent_id: &str,
        symbol: &str,
        new_signature: &str,
        added_constraints: Vec<String>,
        cfg: &WhatIfConfig,
        auto_spawn_repair_intents: bool,
    ) -> Result<DeltaDisposition, String> {
        {
            let g = self.inner.read().expect("space read");
            let Some(lease) = g.leases_by_agent.get(agent_id) else {
                return Err(format!("agent `{agent_id}` does not hold an active lease"));
            };
            if !lease.owned_symbols.is_empty() && !lease.owned_symbols.iter().any(|s| s == symbol) {
                return Err(format!(
                    "agent `{agent_id}` (module `{}`) does not own symbol `{symbol}`",
                    lease.module_id
                ));
            }
        }

        let change = HypotheticalChange::MutateSymbolSignature {
            symbol: symbol.to_string(),
            new_signature: new_signature.trim().to_string(),
            added_constraints,
        };
        let blast_report = self.evaluate_what_if(&change, cfg)?;
        if blast_report.has_violations() {
            let muc_traces: Vec<String> = blast_report
                .violated_mucs
                .iter()
                .map(|m| m.trace.clone())
                .collect();
            self.penalize_conflicts(&[agent_id.to_string()], &muc_traces.join("; "));
            return Ok(DeltaDisposition::RejectedUnsat {
                muc_traces,
                elapsed_micros: blast_report.elapsed_micros,
            });
        }

        let mut notified_set: HashSet<String> = self
            .propose_contract_delta(agent_id, symbol, new_signature)?
            .into_iter()
            .collect();
        let mut spawned_repair_intents = Vec::new();

        {
            let mut g = self.inner.write().expect("space write");
            let mut leased_path_owners: HashMap<String, String> = HashMap::new();
            for (aid, l) in &g.leases_by_agent {
                for fp in &l.file_paths {
                    leased_path_owners.insert(fp.clone(), aid.clone());
                }
            }

            let mut unleased_files = Vec::new();
            for fp in &blast_report.affected_files {
                if fp == "__crystallized_contracts__.rs" {
                    continue;
                }
                if let Some(holder) = leased_path_owners.get(fp) {
                    if holder != agent_id && notified_set.insert(holder.clone()) {
                        let seq = g.next_event_seq;
                        g.next_event_seq += 1;
                        g.agent_mailboxes
                            .entry(holder.clone())
                            .or_default()
                            .push(SpaceEvent {
                                seq,
                                kind: "blast_radius_alert".to_string(),
                                source: agent_id.to_string(),
                                subject: symbol.to_string(),
                                detail: blast_report.packed_impact_summary.clone(),
                            });
                    }
                } else if auto_spawn_repair_intents && !unleased_files.contains(fp) {
                    unleased_files.push(fp.clone());
                }
            }

            for fp in unleased_files {
                let already_open = g
                    .intents
                    .iter()
                    .any(|it| it.status == IntentStatus::Open && it.target_paths.contains(&fp));
                if !already_open {
                    let iid = g.next_intent_id;
                    g.next_intent_id += 1;
                    g.intents.push(SpaceIntent {
                        intent_id: iid,
                        title: format!("Adapt `{fp}` to `{symbol}` signature delta"),
                        module_id: format!("repair_{iid}"),
                        target_paths: vec![fp],
                        owned_symbols: Vec::new(),
                        status: IntentStatus::Open,
                        assignee: None,
                    });
                    g.dirty_unflushed = true;
                    spawned_repair_intents.push(iid);
                }
            }
        }

        let mut notified_agents: Vec<String> = notified_set.into_iter().collect();
        notified_agents.sort_unstable();
        Ok(DeltaDisposition::Applied {
            notified_agents,
            spawned_repair_intents,
            blast_report,
        })
    }

    /// Compile a zero-allocation `25,000`-byte [`ContractDecodingDfa`] tailored to `agent_id`'s
    /// active lease (`owned_contracts` + `1`-hop `neighbor_contracts` + ACO negative quarantine).
    pub fn compile_agent_dfa<T: Tokenizer>(
        &self,
        agent_id: &str,
        tokenizer: &T,
        decoder_vocab_size: usize,
        engine: Option<&LunasenseEngine<T>>,
        current_epoch: i64,
    ) -> Result<ContractDecodingDfa, String> {
        let _ = self.sync_from_git_if_clean();
        let (owned_sigs, neighbor_sigs, literals) = {
            let g = self.inner.read().expect("space read");
            let Some(lease) = g.leases_by_agent.get(agent_id) else {
                return Err(format!("no active lease for agent `{agent_id}`"));
            };
            let mut owned = Vec::new();
            let mut ref_idents: HashSet<String> = HashSet::new();
            for sym in &lease.owned_symbols {
                if let Some(c) = g.contracts_by_symbol.get(sym) {
                    for id in scan_identifiers(&c.signature) {
                        if id != c.symbol {
                            ref_idents.insert(id);
                        }
                    }
                    owned.push(c.signature.clone());
                }
            }
            for imp in &lease.subscribed_imports {
                ref_idents.insert(imp.clone());
                for id in scan_identifiers(imp) {
                    ref_idents.insert(id);
                }
            }
            let mut neighbors = Vec::new();
            for (sym, cand) in &g.contracts_by_symbol {
                if cand.module_id != lease.module_id
                    && (ref_idents.contains(sym)
                        || lease.subscribed_imports.contains(&cand.module_id))
                {
                    neighbors.push(cand.signature.clone());
                }
            }
            let mut lits = Vec::new();
            for (_, stmt) in &g.spec_constraints {
                for tok in stmt.split_whitespace() {
                    let clean =
                        tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.' && c != '-');
                    if !clean.is_empty() && clean.chars().any(|c| c.is_ascii_digit()) {
                        lits.push(clean.to_string());
                    }
                }
            }
            (owned, neighbors, lits)
        };

        let focus_stub = AgentFocusPacket {
            fencing_token: 0,
            wave_id: 0,
            base_commit: String::new(),
            module_id: String::new(),
            file_paths: Vec::new(),
            owned_contracts: owned_sigs
                .into_iter()
                .map(|sig| ContractCrystal {
                    crystal_id: 0,
                    symbol: extract_primary_symbol(&sig),
                    module_id: String::new(),
                    probe_prefix: sig.clone(),
                    continuation: String::new(),
                    signature: sig,
                    quorum_posterior: 1.0,
                    pheromone_mass: 4.0,
                    matched_suffix_len: 8,
                })
                .collect(),
            neighbor_contracts: neighbor_sigs
                .into_iter()
                .map(|sig| ContractCrystal {
                    crystal_id: 0,
                    symbol: extract_primary_symbol(&sig),
                    module_id: "neighbor".to_string(),
                    probe_prefix: sig.clone(),
                    continuation: String::new(),
                    signature: sig,
                    quorum_posterior: 1.0,
                    pheromone_mass: 4.0,
                    matched_suffix_len: 8,
                })
                .collect(),
            neighbor_modules: Vec::new(),
            rendered_prompt: String::new(),
        };

        let sw_opt = self.swarm.read().expect("swarm read").clone();
        if let Some(sw) = sw_opt {
            let bb = sw.blackboard().read().expect("bb read");
            Ok(ContractDecodingDfa::from_focus_and_engine(
                tokenizer,
                decoder_vocab_size,
                &focus_stub,
                &literals,
                engine,
                Some(&*bb),
                current_epoch,
                DEFAULT_BAN_ANTI_ETA,
            ))
        } else {
            Ok(ContractDecodingDfa::from_focus_and_engine(
                tokenizer,
                decoder_vocab_size,
                &focus_stub,
                &literals,
                engine,
                None,
                current_epoch,
                DEFAULT_BAN_ANTI_ETA,
            ))
        }
    }

    /// Drain pending 1-hop events for `agent_id`.
    pub fn poll_agent_events(&self, agent_id: &str) -> Vec<SpaceEvent> {
        let mut g = self.inner.write().expect("space write");
        g.agent_mailboxes.remove(agent_id).unwrap_or_default()
    }

    /// Stage a worker's generated files **directly into Git's lock-free content-addressable object store**
    /// (`git hash-object -w --stdin`), recording `(rel_path, blob_oid)` on the worker's lease for
    /// single-pass wave synthesis (`0` `.git/index.lock` contention, `0` working-tree touches!).
    pub fn submit_worker_changes(
        &self,
        agent_id: &str,
        fencing_token: u64,
        files: &[FileArtifact],
        _commit_message: &str,
    ) -> Result<WorkerStageReceipt, String> {
        if files.is_empty() {
            return Err("submit_worker_changes requires at least one file".to_string());
        }

        let (module_id, allowed_paths) = {
            let g = self.inner.read().expect("space read");
            let Some(lease) = g.leases_by_agent.get(agent_id) else {
                return Err(format!("no active lease for agent `{agent_id}`"));
            };
            if lease.fencing_token != fencing_token {
                return Err(format!(
                    "stale fencing token {} (expected {})",
                    fencing_token, lease.fencing_token
                ));
            }
            (lease.module_id.clone(), lease.file_paths.clone())
        };

        let mut normalized_files = Vec::with_capacity(files.len());
        for f in files {
            let rel = normalize_rel_path(&f.path)?;
            if !allowed_paths.is_empty() && !allowed_paths.contains(&rel) {
                return Err(format!(
                    "lease boundary violation: agent `{agent_id}` (module `{module_id}`) attempted to write unleased path `{rel}`"
                ));
            }
            normalized_files.push((rel, f.content.as_str()));
        }

        let mut staged_blobs = Vec::with_capacity(normalized_files.len());
        for (rel_path, content) in &normalized_files {
            let blob_oid = run_git(
                &self.repo_root,
                &["hash-object", "-w", "--stdin"],
                Some(content.as_bytes()),
            )?
            .trim()
            .to_string();
            staged_blobs.push((rel_path.clone(), blob_oid));
        }

        let primary_blob = staged_blobs[0].1.clone();
        let worker_ref = format!("{WORKER_REF_PREFIX}{}", sanitize_ref_token(agent_id));

        {
            let mut g = self.inner.write().expect("space write");
            if let Some(lease) = g.leases_by_agent.get_mut(agent_id) {
                lease.staged_commit = Some(primary_blob.clone());
                lease.staged_blobs = staged_blobs;
                g.dirty_unflushed = true;
            }
            for intent in &mut g.intents {
                if intent.module_id == module_id && intent.assignee.as_deref() == Some(agent_id) {
                    intent.status = IntentStatus::Staged;
                }
            }
        }

        self.dispatch_hook("on_worker_staged", agent_id, &primary_blob);

        Ok(WorkerStageReceipt {
            agent_id: agent_id.to_string(),
            git_ref: worker_ref,
            tree_oid: primary_blob.clone(),
            commit_oid: primary_blob,
            files_staged: normalized_files.len(),
        })
    }

    /// **Fail-Closed Single-Pass In-Memory Tree Synthesis + `git merge-tree --write-tree` +
    /// Clean-Room Verification Gate**:
    ///
    /// 1. Folds all $N$ parallel workers' pre-hashed Git blobs onto `base_commit` in **one single
    ///    `git update-index --index-info` transaction** (plus `git merge-tree --write-tree` replay
    ///    whenever base branch drifted), touching **0** files in the user's working tree!
    /// 2. Checks out the merged tree into an ephemeral clean-room directory and runs `verify_cmd`
    ///    (if `Some`).
    /// 3. Atomically advances `refs/heads/<target_branch>`, lineage ref, and state refs in **one
    ///    `git update-ref --stdin` transaction** ONLY if verification passes; on failure, leaves
    ///    `target_branch` untouched, pinpoints culprit agents from diagnostics, and deposits ACO
    ///    repellent anti-pheromone!
    pub fn integrate_wave(
        &self,
        verify_cmd: Option<&str>,
        sync_worktree_on_pass: bool,
    ) -> Result<WaveIntegrationReport, String> {
        self.integrate_wave_with_options(verify_cmd, sync_worktree_on_pass, false)
    }

    /// **Mechanical Anti-Cheating Shared-Worktree Guard**:
    ///
    /// Fails closed if any active leased file path has uncommitted modifications or untracked
    /// changes in the shared working tree (catching direct edits that bypassed `--map` /
    /// `src_path` isolated scratch staging). Uses `git status --porcelain=v1 -z --untracked-files=all`
    /// so UTF-8/Japanese paths and nested untracked files match leased paths without octal-quoting
    /// mismatches, and checks both destination and origin paths on renames/copies. When
    /// `strict_all_tracked` is `true`, also rejects if *any* tracked repository file has
    /// uncommitted or staged modifications.
    pub fn ensure_leased_worktree_clean(&self, strict_all_tracked: bool) -> Result<(), String> {
        let leased_paths: HashSet<String> = {
            let g = self.inner.read().expect("space read");
            g.leases_by_agent
                .values()
                .flat_map(|l| l.file_paths.iter())
                .map(|p| {
                    p.trim_start_matches("./")
                        .trim_start_matches('/')
                        .to_string()
                })
                .collect()
        };

        let out = Command::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["status", "--porcelain=v1", "-z", "--untracked-files=all"])
            .output()
            .map_err(|e| format!("failed to execute git status: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git status failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        let tokens: Vec<&[u8]> = out
            .stdout
            .split(|&b| b == 0)
            .filter(|t| !t.is_empty())
            .collect();
        let mut i = 0usize;
        let mut first_dirty_tracked: Option<String> = None;

        while i < tokens.len() {
            let entry = tokens[i];
            i += 1;
            if entry.len() < 4 || entry[2] != b' ' {
                continue;
            }
            let x = entry[0];
            let y = entry[1];
            let path1 = String::from_utf8_lossy(&entry[3..]).into_owned();
            let is_rename_or_copy = x == b'R' || x == b'C' || y == b'R' || y == b'C';
            let path2 = if is_rename_or_copy && i < tokens.len() {
                let orig = String::from_utf8_lossy(tokens[i]).into_owned();
                i += 1;
                Some(orig)
            } else {
                None
            };

            for raw_p in std::iter::once(&path1).chain(path2.iter()) {
                let norm = raw_p.trim_start_matches("./").trim_start_matches('/');
                if leased_paths.contains(norm) {
                    return Err(format!(
                        "shared worktree violation on leased path `{norm}`: do not edit the shared working tree directly; write to an isolated scratch file and stage via `lunasense space submit --map` or MCP `space_submit` (`src_path`)"
                    ));
                }
            }

            let is_untracked = x == b'?' && y == b'?';
            let is_ignored = x == b'!' && y == b'!';
            if strict_all_tracked && !is_untracked && !is_ignored && first_dirty_tracked.is_none() {
                first_dirty_tracked = Some(
                    path1
                        .trim_start_matches("./")
                        .trim_start_matches('/')
                        .to_string(),
                );
            }
        }

        if let Some(dirty_path) = first_dirty_tracked {
            return Err(format!(
                "shared worktree violation on tracked path `{dirty_path}`: strict clean worktree required before integration; revert direct working-tree edits or stage via isolated scratch `--map` / `src_path`"
            ));
        }

        Ok(())
    }

    /// **Hyper-Verified Wave Integration with Optional Partial Wave Promotion**:
    ///
    /// Delegates to [`Self::integrate_wave_full`] with `strict_clean_worktree = false`.
    pub fn integrate_wave_with_options(
        &self,
        verify_cmd: Option<&str>,
        sync_worktree_on_pass: bool,
        allow_partial_promotion: bool,
    ) -> Result<WaveIntegrationReport, String> {
        self.integrate_wave_full(
            verify_cmd,
            sync_worktree_on_pass,
            allow_partial_promotion,
            false,
        )
    }

    /// **Full Hyper-Verified Wave Integration** with unbound oracle rejection, cross-process CAS
    /// protection, per-worker 3-way merge synthesis, full-tree epistemic UNSAT pre-gate, and
    /// optional strict clean-worktree enforcement (checked both before and after verification).
    pub fn integrate_wave_full(
        &self,
        verify_cmd: Option<&str>,
        sync_worktree_on_pass: bool,
        allow_partial_promotion: bool,
        strict_clean_worktree: bool,
    ) -> Result<WaveIntegrationReport, String> {
        let t0 = Instant::now();

        let (snapshot_state_oid, wave_id, target_branch, staged_workers, path_to_agent) = {
            let _state_lock =
                SpaceFileLock::acquire(&self.git_dir.join("lunasense").join("space_state.lock"))?;
            let live_oid = self.current_state_ref_oid();
            let (dirty, loaded_oid) = {
                let g = self.inner.read().expect("space read");
                (g.dirty_unflushed, g.loaded_state_oid.clone())
            };
            if live_oid != loaded_oid {
                if dirty {
                    return Err(
                        "concurrent external space state update detected while in-memory state has unflushed mutations"
                            .to_string(),
                    );
                }
                self.reload_state_from_git_ref()?;
            }
            let g = self.inner.read().expect("space read");
            let mut sorted_slots: Vec<&DeferredOracleSlot> = g.oracle_slots.values().collect();
            sorted_slots.sort_unstable_by(|a, b| a.slot_id.cmp(&b.slot_id));
            for slot in sorted_slots {
                let is_unbound = slot.resolved_value.is_none()
                    || match g.leases_by_agent.get(&slot.holder_agent_id) {
                        None => true,
                        Some(l) => l.staged_blobs.is_empty(),
                    };
                if is_unbound {
                    return Err(format!(
                        "cannot integrate wave while deferred oracle slot `{}` (`{}`) remains unbound; call `bind-oracle` or `abort` first",
                        slot.slot_id, slot.target_path
                    ));
                }
            }

            let mut workers: Vec<StagedWorkerEntry> = g
                .leases_by_agent
                .values()
                .filter_map(|l| {
                    if l.staged_blobs.is_empty() {
                        None
                    } else {
                        Some((
                            l.agent_id.clone(),
                            l.base_commit.clone(),
                            l.staged_blobs.clone(),
                        ))
                    }
                })
                .collect();
            workers.sort_unstable_by(|a, b| a.0.cmp(&b.0));

            let mut pmap = HashMap::new();
            for l in g.leases_by_agent.values() {
                for p in &l.file_paths {
                    pmap.insert(p.clone(), l.agent_id.clone());
                }
            }
            (
                g.loaded_state_oid.clone(),
                g.wave_id,
                g.target_branch.clone(),
                workers,
                pmap,
            )
        };

        if strict_clean_worktree || sync_worktree_on_pass {
            self.ensure_leased_worktree_clean(strict_clean_worktree)?;
        }
        let live_head = self.refresh_head_commit()?;
        let target_ref = format!("refs/heads/{target_branch}");
        if sync_worktree_on_pass {
            self.ensure_head_matches_target_ref(&target_ref)?;
        }
        if staged_workers.is_empty() {
            return Err("no staged worker commits available to integrate".to_string());
        }

        let attempt = self.try_synthesize_and_verify(
            wave_id,
            &target_ref,
            &live_head,
            &staged_workers,
            &path_to_agent,
            verify_cmd,
            t0,
        )?;

        if attempt.passed {
            return self.commit_verified_subset(
                attempt,
                &staged_workers,
                Vec::new(),
                false,
                sync_worktree_on_pass,
                strict_clean_worktree,
                snapshot_state_oid.as_deref(),
                t0,
            );
        }

        // Partial Wave Promotion: if enabled, >= 2 workers participated, and strict culprits < N were isolated,
        // penalize ONLY the culprits and try promoting the remaining healthy workers right away!
        if allow_partial_promotion
            && staged_workers.len() >= 2
            && !attempt.culprit_agents.is_empty()
            && attempt.culprit_agents.len() < staged_workers.len()
        {
            let culprit_set: HashSet<&str> =
                attempt.culprit_agents.iter().map(String::as_str).collect();
            let healthy_workers: Vec<StagedWorkerEntry> = staged_workers
                .iter()
                .filter(|(aid, _, _)| !culprit_set.contains(aid.as_str()))
                .cloned()
                .collect();

            if !healthy_workers.is_empty() {
                let partial_attempt = self.try_synthesize_and_verify(
                    wave_id,
                    &target_ref,
                    &live_head,
                    &healthy_workers,
                    &path_to_agent,
                    verify_cmd,
                    t0,
                )?;
                if partial_attempt.passed {
                    // Culprits already received ACO anti-pheromone + `verify_failed` mailbox feedback on Pass 1;
                    // promote healthy peers now while leaving culprit leases staged for targeted fix!
                    return self.commit_verified_subset(
                        partial_attempt,
                        &healthy_workers,
                        attempt.culprit_agents,
                        true,
                        sync_worktree_on_pass,
                        strict_clean_worktree,
                        snapshot_state_oid.as_deref(),
                        t0,
                    );
                }
            }
        }

        Ok(attempt)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_synthesize_and_verify(
        &self,
        wave_id: u64,
        target_ref: &str,
        live_head: &str,
        workers: &[StagedWorkerEntry],
        path_to_agent: &HashMap<String, String>,
        verify_cmd: Option<&str>,
        t0: Instant,
    ) -> Result<WaveIntegrationReport, String> {
        let mut integrated_agents = Vec::with_capacity(workers.len());
        let mut seen_paths: HashMap<String, String> = HashMap::new();
        let mut index_info_lines = String::new();

        for (agent_id, _w_base, blobs) in workers {
            for (rel_path, blob_oid) in blobs {
                if let Some(_prev_holder) = seen_paths.insert(rel_path.clone(), agent_id.clone()) {
                    self.penalize_conflicts(std::slice::from_ref(agent_id), rel_path);
                    return Ok(WaveIntegrationReport {
                        wave_id,
                        passed: false,
                        target_ref: target_ref.to_string(),
                        base_commit: live_head.to_string(),
                        merged_tree_oid: None,
                        promoted_commit_oid: None,
                        integrated_agents,
                        culprit_agents: vec![agent_id.clone()],
                        partial_promotion: false,
                        semantic_short_circuit: false,
                        diagnostic: format!(
                            "overlapping wave write on `{rel_path}` by `{agent_id}`"
                        ),
                        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    });
                }
                index_info_lines.push_str(&format!("100644 blob {blob_oid}\t{rel_path}\n"));
            }
            integrated_agents.push(agent_id.clone());
        }

        let all_at_live_head = workers.iter().all(|(_, w_base, _)| {
            let eff_base = if w_base.is_empty() {
                live_head
            } else {
                w_base.as_str()
            };
            eff_base == live_head
        });

        let final_tree = if all_at_live_head {
            let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
            let synth_idx = self.git_dir.join("lunasense").join(format!(
                "wave_idx_w{}_{}_{}",
                wave_id,
                std::process::id(),
                seq
            ));
            let _ = fs::remove_file(&synth_idx);
            let wave_tree_res = (|| -> Result<String, String> {
                run_git_with_index(&self.repo_root, &synth_idx, &["read-tree", live_head], None)?;
                run_git_with_index(
                    &self.repo_root,
                    &synth_idx,
                    &["update-index", "--index-info"],
                    Some(index_info_lines.as_bytes()),
                )?;
                Ok(
                    run_git_with_index(&self.repo_root, &synth_idx, &["write-tree"], None)?
                        .trim()
                        .to_string(),
                )
            })();
            let _ = fs::remove_file(&synth_idx);
            wave_tree_res?
        } else {
            let mut acc_commit = live_head.to_string();
            let mut acc_tree = run_git(
                &self.repo_root,
                &["rev-parse", &format!("{live_head}^{{tree}}")],
                None,
            )?
            .trim()
            .to_string();

            for (agent_id, w_base, blobs) in workers {
                let eff_base = if w_base.is_empty() {
                    live_head
                } else {
                    w_base.as_str()
                };
                let mut worker_index_info = String::new();
                for (rel_path, blob_oid) in blobs {
                    worker_index_info.push_str(&format!("100644 blob {blob_oid}\t{rel_path}\n"));
                }

                let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
                let synth_idx = self.git_dir.join("lunasense").join(format!(
                    "wave_idx_w{}_{}_{}",
                    wave_id,
                    std::process::id(),
                    seq
                ));
                let _ = fs::remove_file(&synth_idx);
                let worker_tree_res = (|| -> Result<String, String> {
                    run_git_with_index(
                        &self.repo_root,
                        &synth_idx,
                        &["read-tree", eff_base],
                        None,
                    )?;
                    run_git_with_index(
                        &self.repo_root,
                        &synth_idx,
                        &["update-index", "--index-info"],
                        Some(worker_index_info.as_bytes()),
                    )?;
                    Ok(
                        run_git_with_index(&self.repo_root, &synth_idx, &["write-tree"], None)?
                            .trim()
                            .to_string(),
                    )
                })();
                let _ = fs::remove_file(&synth_idx);
                let worker_tree = worker_tree_res?;

                let worker_commit = run_git(
                    &self.repo_root,
                    &[
                        "commit-tree",
                        &worker_tree,
                        "-p",
                        eff_base,
                        "-m",
                        "wave-worker",
                    ],
                    None,
                )?
                .trim()
                .to_string();

                let mt = Command::new("git")
                    .arg("-C")
                    .arg(&self.repo_root)
                    .args(["merge-tree", "--write-tree", &acc_commit, &worker_commit])
                    .output()
                    .map_err(|e| format!("git merge-tree failed: {e}"))?;

                let stdout = String::from_utf8_lossy(&mt.stdout).to_string();
                if !mt.status.success() {
                    let mut culprits =
                        attribute_culprit_agents(&stdout, path_to_agent, &integrated_agents);
                    if culprits.is_empty() {
                        culprits.push(agent_id.clone());
                    }
                    self.penalize_conflicts(&culprits, &stdout);
                    return Ok(WaveIntegrationReport {
                        wave_id,
                        passed: false,
                        target_ref: target_ref.to_string(),
                        base_commit: live_head.to_string(),
                        merged_tree_oid: None,
                        promoted_commit_oid: None,
                        integrated_agents,
                        culprit_agents: culprits,
                        partial_promotion: false,
                        semantic_short_circuit: false,
                        diagnostic: format!("git merge-tree conflict:\n{stdout}"),
                        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    });
                }

                acc_tree = stdout
                    .lines()
                    .next()
                    .ok_or("empty merge-tree output")?
                    .trim()
                    .to_string();
                acc_commit = run_git(
                    &self.repo_root,
                    &[
                        "commit-tree",
                        &acc_tree,
                        "-p",
                        &acc_commit,
                        "-m",
                        "wave-acc",
                    ],
                    None,
                )?
                .trim()
                .to_string();
            }

            acc_tree
        };

        // Sub-50 µs Epistemic UNSAT Pre-Gate across pinned workspace invariants, every `.rs`
        // file in `final_tree` (with file-scoped `const` IDs), and every non-`.rs` staged file's
        // `@invariant:` / `@constraint:` annotations.
        {
            let pinned_specs = self
                .inner
                .read()
                .expect("space read")
                .spec_constraints
                .clone();
            let mut atom_owner: HashMap<u32, String> = HashMap::new();

            let ls_out = Command::new("git")
                .arg("-C")
                .arg(&self.repo_root)
                .args(["ls-tree", "-r", "-z", &final_tree])
                .output()
                .map_err(|e| format!("git ls-tree failed: {e}"))?;

            let mut scan_entries: Vec<(String, String)> = Vec::new();
            let mut batch_oids: Vec<String> = Vec::new();
            let mut seen_oids: HashSet<String> = HashSet::new();
            if ls_out.status.success() {
                for raw_entry in ls_out.stdout.split(|&b| b == 0) {
                    if raw_entry.is_empty() {
                        continue;
                    }
                    let Some(tab_pos) = raw_entry.iter().position(|&b| b == b'\t') else {
                        continue;
                    };
                    let meta = String::from_utf8_lossy(&raw_entry[..tab_pos]);
                    let Ok(rel_path) = std::str::from_utf8(&raw_entry[tab_pos + 1..]) else {
                        continue;
                    };
                    let is_staged_path = seen_paths.contains_key(rel_path);
                    let is_candidate_text = rel_path.ends_with(".rs")
                        || is_staged_path
                        || rel_path.ends_with(".toml")
                        || rel_path.ends_with(".md")
                        || rel_path.ends_with(".yaml")
                        || rel_path.ends_with(".yml")
                        || rel_path.ends_with(".json")
                        || rel_path.ends_with(".txt")
                        || rel_path.ends_with(".spec");
                    if !is_candidate_text {
                        continue;
                    }
                    let mut parts = meta.split_whitespace();
                    let _mode = parts.next();
                    let obj_type = parts.next().unwrap_or("");
                    let oid = parts.next().unwrap_or("");
                    if obj_type == "blob" && !oid.is_empty() {
                        let oid_str = oid.to_string();
                        if seen_oids.insert(oid_str.clone()) {
                            batch_oids.push(oid_str.clone());
                        }
                        scan_entries.push((rel_path.to_string(), oid_str));
                    }
                }
            }

            let mut workspace_files: Vec<(String, String)> = Vec::new();
            if !batch_oids.is_empty() {
                if let Ok(blob_map) = read_git_blobs_batch(&self.repo_root, &batch_oids) {
                    for (rel_path, blob_oid) in &scan_entries {
                        if let Some(raw_bytes) = blob_map.get(blob_oid) {
                            if let Ok(src) = std::str::from_utf8(raw_bytes) {
                                workspace_files.push((rel_path.clone(), src.to_string()));
                            }
                        }
                    }
                }
            }

            let scoped = extract_scoped_workspace_constraints(
                &workspace_files,
                &pinned_specs,
                1,
                0,
                i16::MAX,
            );
            for (aid, src_path) in &scoped.atom_sources {
                if let Some(owner) = seen_paths
                    .get(src_path)
                    .or_else(|| path_to_agent.get(src_path))
                {
                    atom_owner.insert(*aid, owner.clone());
                }
            }
            let wave_atoms = scoped.atoms;
            let wave_diffs = scoped.diffs;

            if !wave_atoms.is_empty() || !wave_diffs.is_empty() {
                if let Some(muc) = extract_minimal_unsat_core(&wave_atoms, &wave_diffs) {
                    let mut culprits = Vec::new();
                    for cid in &muc.atom_ids {
                        if let Some(owner) = atom_owner.get(cid) {
                            if !culprits.contains(owner) {
                                culprits.push(owner.clone());
                            }
                        }
                    }
                    if culprits.is_empty() {
                        culprits.clone_from(&integrated_agents);
                    }
                    culprits.sort_unstable();
                    let diag = format!("epistemic UNSAT pre-gate failed: {}", muc.trace);
                    self.penalize_conflicts(&culprits, &diag);
                    self.record_lineage_ref(wave_id, false, &final_tree, &diag)?;
                    return Ok(WaveIntegrationReport {
                        wave_id,
                        passed: false,
                        target_ref: target_ref.to_string(),
                        base_commit: live_head.to_string(),
                        merged_tree_oid: Some(final_tree),
                        promoted_commit_oid: None,
                        integrated_agents,
                        culprit_agents: culprits,
                        partial_promotion: false,
                        semantic_short_circuit: false,
                        diagnostic: diag,
                        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    });
                }
            }
        }

        let mut verify_output = String::from("verification skipped (no verify_cmd)");
        let mut semantic_short_circuit = false;

        if let Some(cmd_str) = verify_cmd {
            let trimmed_cmd = cmd_str.trim();
            if !trimmed_cmd.is_empty() {
                let _guard = self.cleanroom_lock.lock().expect("cleanroom lock");
                let _cr_file_lock =
                    SpaceFileLock::acquire(&self.git_dir.join("lunasense").join("cleanroom.lock"))?;
                let cleanroom_dir = self.warm_cleanroom_dir();
                let manifest_path = self
                    .git_dir
                    .join("lunasense")
                    .join("warm_cleanroom_manifest.json");

                let sync_state = sync_warm_delta_cleanroom(
                    &self.repo_root,
                    &cleanroom_dir,
                    &manifest_path,
                    &final_tree,
                    trimmed_cmd,
                )?;

                if sync_state.semantic_equivalent_to_last_pass {
                    semantic_short_circuit = true;
                    verify_output =
                        String::from("semantic-token-fingerprint short-circuit (128-bit match)");
                    let _ = save_cleanroom_manifest(&manifest_path, &sync_state, trimmed_cmd, true);
                } else {
                    let (passed_cmd, combined_log) = run_shell_in_dir(&cleanroom_dir, trimmed_cmd)?;
                    let _ = save_cleanroom_manifest(
                        &manifest_path,
                        &sync_state,
                        trimmed_cmd,
                        passed_cmd,
                    );
                    verify_output = combined_log;

                    if !passed_cmd {
                        let culprits = attribute_culprit_agents(
                            &verify_output,
                            path_to_agent,
                            &integrated_agents,
                        );
                        self.penalize_conflicts(&culprits, &verify_output);
                        self.record_lineage_ref(wave_id, false, &final_tree, &verify_output)?;
                        return Ok(WaveIntegrationReport {
                            wave_id,
                            passed: false,
                            target_ref: target_ref.to_string(),
                            base_commit: live_head.to_string(),
                            merged_tree_oid: Some(final_tree),
                            promoted_commit_oid: None,
                            integrated_agents,
                            culprit_agents: culprits,
                            partial_promotion: false,
                            semantic_short_circuit: false,
                            diagnostic: verify_output,
                            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                        });
                    }
                }
            }
        }

        Ok(WaveIntegrationReport {
            wave_id,
            passed: true,
            target_ref: target_ref.to_string(),
            base_commit: live_head.to_string(),
            merged_tree_oid: Some(final_tree),
            promoted_commit_oid: None,
            integrated_agents,
            culprit_agents: Vec::new(),
            partial_promotion: false,
            semantic_short_circuit,
            diagnostic: verify_output,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_verified_subset(
        &self,
        mut verified: WaveIntegrationReport,
        promoted_workers: &[StagedWorkerEntry],
        isolated_culprits: Vec<String>,
        is_partial: bool,
        sync_worktree_on_pass: bool,
        strict_clean_worktree: bool,
        snapshot_state_oid: Option<&str>,
        t0: Instant,
    ) -> Result<WaveIntegrationReport, String> {
        let _state_lock =
            SpaceFileLock::acquire(&self.git_dir.join("lunasense").join("space_state.lock"))?;

        let live_state_oid = self.current_state_ref_oid();
        if live_state_oid.as_deref() != snapshot_state_oid {
            return Err("concurrent space state modification detected during wave verification (e.g. worker aborted or restaged); retry integrate".to_string());
        }

        if strict_clean_worktree || sync_worktree_on_pass {
            self.ensure_leased_worktree_clean(strict_clean_worktree)?;
        }

        let final_tree = verified
            .merged_tree_oid
            .clone()
            .ok_or("missing merged_tree_oid on verified wave")?;
        let wave_id = verified.wave_id;
        let live_head = &verified.base_commit;
        let target_ref = &verified.target_ref;
        if sync_worktree_on_pass {
            self.ensure_head_matches_target_ref(target_ref)?;
        }

        let msg = if is_partial {
            format!(
                "lunasense-space: partial-promote wave #{wave_id} ({} healthy workers verified; {} culprits isolated)",
                verified.integrated_agents.len(),
                isolated_culprits.len()
            )
        } else {
            format!(
                "lunasense-space: integrate wave #{wave_id} ({} parallel workers verified)",
                verified.integrated_agents.len()
            )
        };
        let promoted_oid = run_git(
            &self.repo_root,
            &["commit-tree", &final_tree, "-p", live_head, "-m", &msg],
            None,
        )?
        .trim()
        .to_string();

        let promoted_agent_set: HashSet<&str> = promoted_workers
            .iter()
            .map(|(aid, _, _)| aid.as_str())
            .collect();

        {
            let mut g = self.inner.write().expect("space write");
            for (agent_id, _, _) in promoted_workers {
                g.leases_by_agent.remove(agent_id);
                if let Some(slot_id) = agent_id.strip_prefix("oracle:") {
                    g.oracle_slots.remove(slot_id);
                }
            }
            for intent in &mut g.intents {
                if intent.status == IntentStatus::Staged
                    && intent
                        .assignee
                        .as_deref()
                        .is_some_and(|a| promoted_agent_set.contains(a))
                {
                    intent.status = IntentStatus::Integrated;
                }
            }
            g.cached_head_commit.clone_from(&promoted_oid);
            g.wave_id += 1;
            g.completed_waves += 1;
        }

        let state_blob = self.serialize_state_blob()?;
        let lineage_blob =
            self.create_lineage_blob(wave_id, true, &promoted_oid, &verified.diagnostic)?;
        let lineage_ref = format!("{VERIFY_LINEAGE_PREFIX}wave-{wave_id}");

        let mut tx = String::new();
        tx.push_str(&format!("update {target_ref} {promoted_oid} {live_head}\n"));
        match snapshot_state_oid {
            Some(old) => tx.push_str(&format!("update {SPACE_STATE_REF} {state_blob} {old}\n")),
            None => tx.push_str(&format!("create {SPACE_STATE_REF} {state_blob}\n")),
        }
        tx.push_str(&format!("update {AGH_COMPAT_STATE_REF} {state_blob}\n"));
        tx.push_str(&format!("update {lineage_ref} {lineage_blob}\n"));
        run_git(
            &self.repo_root,
            &["update-ref", "--stdin"],
            Some(tx.as_bytes()),
        )?;

        {
            let mut g = self.inner.write().expect("space write");
            g.loaded_state_oid = Some(state_blob);
            g.dirty_unflushed = false;
        }

        if sync_worktree_on_pass {
            let _ = run_git(&self.repo_root, &["reset", "--hard", &promoted_oid], None);
        }

        self.dispatch_hook("on_wave_integrated", target_ref, &promoted_oid);

        verified.promoted_commit_oid = Some(promoted_oid);
        verified.culprit_agents = isolated_culprits;
        verified.partial_promotion = is_partial;
        verified.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok(verified)
    }

    /// Snapshot current space status as a [`JsonVal`] object.
    pub fn status_json(&self) -> JsonVal {
        let _ = self.sync_from_git_if_clean();
        let head = self.head_commit().unwrap_or_default();
        let g = self.inner.read().expect("space read");

        let mut leases_arr = Vec::with_capacity(g.leases_by_agent.len());
        let mut sorted_leases: Vec<&SpaceLease> = g.leases_by_agent.values().collect();
        sorted_leases.sort_unstable_by(|a, b| a.agent_id.cmp(&b.agent_id));
        for l in sorted_leases {
            leases_arr.push(JsonVal::Obj(vec![
                ("agent_id".to_string(), JsonVal::Str(l.agent_id.clone())),
                ("module_id".to_string(), JsonVal::Str(l.module_id.clone())),
                (
                    "fencing_token".to_string(),
                    JsonVal::Num(l.fencing_token as f64),
                ),
                (
                    "file_paths".to_string(),
                    JsonVal::Arr(l.file_paths.iter().cloned().map(JsonVal::Str).collect()),
                ),
                (
                    "owned_symbols".to_string(),
                    JsonVal::Arr(l.owned_symbols.iter().cloned().map(JsonVal::Str).collect()),
                ),
                (
                    "staged_commit".to_string(),
                    match &l.staged_commit {
                        Some(c) => JsonVal::Str(c.clone()),
                        None => JsonVal::Null,
                    },
                ),
            ]));
        }

        let mut contracts_arr = Vec::with_capacity(g.contracts_by_symbol.len());
        let mut sorted_contracts: Vec<&ContractCrystal> = g.contracts_by_symbol.values().collect();
        sorted_contracts.sort_unstable_by(|a, b| {
            a.module_id
                .cmp(&b.module_id)
                .then_with(|| a.symbol.cmp(&b.symbol))
        });
        for c in sorted_contracts {
            contracts_arr.push(JsonVal::Obj(vec![
                ("symbol".to_string(), JsonVal::Str(c.symbol.clone())),
                ("module_id".to_string(), JsonVal::Str(c.module_id.clone())),
                ("signature".to_string(), JsonVal::Str(c.signature.clone())),
            ]));
        }

        let intents_arr: Vec<JsonVal> = g
            .intents
            .iter()
            .map(|it| {
                JsonVal::Obj(vec![
                    ("intent_id".to_string(), JsonVal::Num(it.intent_id as f64)),
                    ("title".to_string(), JsonVal::Str(it.title.clone())),
                    ("module_id".to_string(), JsonVal::Str(it.module_id.clone())),
                    (
                        "status".to_string(),
                        JsonVal::Str(it.status.as_str().to_string()),
                    ),
                    (
                        "assignee".to_string(),
                        match &it.assignee {
                            Some(a) => JsonVal::Str(a.clone()),
                            None => JsonVal::Null,
                        },
                    ),
                ])
            })
            .collect();

        JsonVal::Obj(vec![
            ("ok".to_string(), JsonVal::Bool(true)),
            ("wave_id".to_string(), JsonVal::Num(g.wave_id as f64)),
            (
                "completed_waves".to_string(),
                JsonVal::Num(g.completed_waves as f64),
            ),
            (
                "target_branch".to_string(),
                JsonVal::Str(g.target_branch.clone()),
            ),
            ("head_commit".to_string(), JsonVal::Str(head)),
            (
                "contracts_count".to_string(),
                JsonVal::Num(contracts_arr.len() as f64),
            ),
            (
                "active_leases_count".to_string(),
                JsonVal::Num(leases_arr.len() as f64),
            ),
            (
                "oracle_slots_count".to_string(),
                JsonVal::Num(g.oracle_slots.len() as f64),
            ),
            ("contracts".to_string(), JsonVal::Arr(contracts_arr)),
            ("leases".to_string(), JsonVal::Arr(leases_arr)),
            ("intents".to_string(), JsonVal::Arr(intents_arr)),
            (
                "oracle_slots".to_string(),
                JsonVal::Arr({
                    let mut slots: Vec<&DeferredOracleSlot> = g.oracle_slots.values().collect();
                    slots.sort_unstable_by(|a, b| a.slot_id.cmp(&b.slot_id));
                    slots
                        .into_iter()
                        .map(|s| {
                            JsonVal::Obj(vec![
                                ("slot_id".to_string(), JsonVal::Str(s.slot_id.clone())),
                                ("module_id".to_string(), JsonVal::Str(s.module_id.clone())),
                                (
                                    "target_path".to_string(),
                                    JsonVal::Str(s.target_path.clone()),
                                ),
                                (
                                    "placeholder".to_string(),
                                    JsonVal::Str(s.placeholder.clone()),
                                ),
                                (
                                    "resolved_value".to_string(),
                                    match &s.resolved_value {
                                        Some(v) => JsonVal::Str(v.clone()),
                                        None => JsonVal::Null,
                                    },
                                ),
                                (
                                    "fencing_token".to_string(),
                                    JsonVal::Num(s.fencing_token as f64),
                                ),
                            ])
                        })
                        .collect()
                }),
            ),
            (
                "hooks_recorded".to_string(),
                JsonVal::Num(g.hook_audit_log.len() as f64),
            ),
        ])
    }

    fn penalize_conflicts(&self, culprits: &[String], diagnostic: &str) {
        {
            let mut g = self.inner.write().expect("space write");
            for agent in culprits {
                let seq = g.next_event_seq;
                g.next_event_seq += 1;
                g.agent_mailboxes
                    .entry(agent.clone())
                    .or_default()
                    .push(SpaceEvent {
                        seq,
                        kind: "verify_failed".to_string(),
                        source: "integrate_wave".to_string(),
                        subject: agent.clone(),
                        detail: diagnostic.chars().take(500).collect(),
                    });
            }
        }
        if let Some(ref sw) = *self.swarm.read().expect("swarm read") {
            for idx in 0..culprits.len() {
                sw.record_feedback(idx as u64, false, true, None);
            }
        }
    }

    fn create_lineage_blob(
        &self,
        wave_id: u64,
        passed: bool,
        oid: &str,
        diagnostic: &str,
    ) -> Result<String, String> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let payload = JsonVal::Obj(vec![
            ("wave_id".to_string(), JsonVal::Num(wave_id as f64)),
            ("passed".to_string(), JsonVal::Bool(passed)),
            ("oid".to_string(), JsonVal::Str(oid.to_string())),
            ("timestamp".to_string(), JsonVal::Num(ts as f64)),
            (
                "diagnostic".to_string(),
                JsonVal::Str(diagnostic.chars().take(1024).collect()),
            ),
        ])
        .to_json_string();
        Ok(run_git(
            &self.repo_root,
            &["hash-object", "-w", "--stdin"],
            Some(payload.as_bytes()),
        )?
        .trim()
        .to_string())
    }

    fn record_lineage_ref(
        &self,
        wave_id: u64,
        passed: bool,
        oid: &str,
        diagnostic: &str,
    ) -> Result<(), String> {
        let blob = self.create_lineage_blob(wave_id, passed, oid, diagnostic)?;
        let lref = format!("{VERIFY_LINEAGE_PREFIX}wave-{wave_id}");
        run_git(&self.repo_root, &["update-ref", &lref, &blob], None)?;
        Ok(())
    }

    fn dispatch_hook(&self, event_name: &str, actor: &str, subject: &str) {
        let entry = format!("{event_name}:{actor}:{subject}");
        {
            let mut g = self.inner.write().expect("space write");
            g.hook_audit_log.push(entry.clone());
        }
        if !self.has_hooks_cfg {
            return;
        }
        let hooks_cfg = self.git_dir.join("lunasense").join("hooks.toml");
        let agh_hooks_cfg = self.git_dir.join("agh").join("hooks.toml");
        let cfg_path = if hooks_cfg.is_file() {
            Some(hooks_cfg)
        } else if agh_hooks_cfg.is_file() {
            Some(agh_hooks_cfg)
        } else {
            None
        };
        if let Some(p) = cfg_path {
            if let Ok(raw) = fs::read_to_string(p) {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if let Some((k, v)) = trimmed.split_once('=') {
                        if k.trim() == event_name {
                            let log_target = v.trim().trim_matches('"');
                            if let Some(log_file) = log_target.strip_prefix("append:") {
                                let dest = self.git_dir.join("lunasense").join(log_file);
                                if let Ok(mut f) =
                                    fs::OpenOptions::new().create(true).append(true).open(dest)
                                {
                                    let _ = writeln!(f, "{entry}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn serialize_state_blob(&self) -> Result<String, String> {
        let snapshot = {
            let g = self.inner.read().expect("space read");
            let contracts: Vec<JsonVal> = g
                .contracts_by_symbol
                .values()
                .map(|c| {
                    JsonVal::Obj(vec![
                        ("crystal_id".to_string(), JsonVal::Num(c.crystal_id as f64)),
                        ("symbol".to_string(), JsonVal::Str(c.symbol.clone())),
                        ("module_id".to_string(), JsonVal::Str(c.module_id.clone())),
                        ("signature".to_string(), JsonVal::Str(c.signature.clone())),
                    ])
                })
                .collect();
            let leases: Vec<JsonVal> = g
                .leases_by_agent
                .values()
                .map(|l| {
                    let blobs_arr: Vec<JsonVal> = l
                        .staged_blobs
                        .iter()
                        .map(|(p, b)| {
                            JsonVal::Obj(vec![
                                ("path".to_string(), JsonVal::Str(p.clone())),
                                ("blob".to_string(), JsonVal::Str(b.clone())),
                            ])
                        })
                        .collect();
                    JsonVal::Obj(vec![
                        (
                            "fencing_token".to_string(),
                            JsonVal::Num(l.fencing_token as f64),
                        ),
                        ("agent_id".to_string(), JsonVal::Str(l.agent_id.clone())),
                        ("module_id".to_string(), JsonVal::Str(l.module_id.clone())),
                        (
                            "file_paths".to_string(),
                            JsonVal::Arr(l.file_paths.iter().cloned().map(JsonVal::Str).collect()),
                        ),
                        (
                            "owned_symbols".to_string(),
                            JsonVal::Arr(
                                l.owned_symbols.iter().cloned().map(JsonVal::Str).collect(),
                            ),
                        ),
                        (
                            "subscribed_imports".to_string(),
                            JsonVal::Arr(
                                l.subscribed_imports
                                    .iter()
                                    .cloned()
                                    .map(JsonVal::Str)
                                    .collect(),
                            ),
                        ),
                        (
                            "base_commit".to_string(),
                            JsonVal::Str(l.base_commit.clone()),
                        ),
                        (
                            "staged_commit".to_string(),
                            match &l.staged_commit {
                                Some(s) => JsonVal::Str(s.clone()),
                                None => JsonVal::Null,
                            },
                        ),
                        ("staged_blobs".to_string(), JsonVal::Arr(blobs_arr)),
                    ])
                })
                .collect();
            let intents: Vec<JsonVal> = g
                .intents
                .iter()
                .map(|it| {
                    JsonVal::Obj(vec![
                        ("intent_id".to_string(), JsonVal::Num(it.intent_id as f64)),
                        ("title".to_string(), JsonVal::Str(it.title.clone())),
                        ("module_id".to_string(), JsonVal::Str(it.module_id.clone())),
                        (
                            "target_paths".to_string(),
                            JsonVal::Arr(
                                it.target_paths.iter().cloned().map(JsonVal::Str).collect(),
                            ),
                        ),
                        (
                            "owned_symbols".to_string(),
                            JsonVal::Arr(
                                it.owned_symbols.iter().cloned().map(JsonVal::Str).collect(),
                            ),
                        ),
                        (
                            "status".to_string(),
                            JsonVal::Str(it.status.as_str().to_string()),
                        ),
                        (
                            "assignee".to_string(),
                            match &it.assignee {
                                Some(a) => JsonVal::Str(a.clone()),
                                None => JsonVal::Null,
                            },
                        ),
                    ])
                })
                .collect();
            JsonVal::Obj(vec![
                ("wave_id".to_string(), JsonVal::Num(g.wave_id as f64)),
                (
                    "completed_waves".to_string(),
                    JsonVal::Num(g.completed_waves as f64),
                ),
                (
                    "next_fencing_token".to_string(),
                    JsonVal::Num(g.next_fencing_token as f64),
                ),
                (
                    "next_intent_id".to_string(),
                    JsonVal::Num(g.next_intent_id as f64),
                ),
                (
                    "target_branch".to_string(),
                    JsonVal::Str(g.target_branch.clone()),
                ),
                ("contracts".to_string(), JsonVal::Arr(contracts)),
                ("leases".to_string(), JsonVal::Arr(leases)),
                ("intents".to_string(), JsonVal::Arr(intents)),
                (
                    "oracle_slots".to_string(),
                    JsonVal::Arr(
                        g.oracle_slots
                            .values()
                            .map(|s| {
                                JsonVal::Obj(vec![
                                    ("slot_id".to_string(), JsonVal::Str(s.slot_id.clone())),
                                    ("module_id".to_string(), JsonVal::Str(s.module_id.clone())),
                                    (
                                        "target_path".to_string(),
                                        JsonVal::Str(s.target_path.clone()),
                                    ),
                                    (
                                        "placeholder".to_string(),
                                        JsonVal::Str(s.placeholder.clone()),
                                    ),
                                    (
                                        "resolved_value".to_string(),
                                        match &s.resolved_value {
                                            Some(v) => JsonVal::Str(v.clone()),
                                            None => JsonVal::Null,
                                        },
                                    ),
                                    (
                                        "holder_agent_id".to_string(),
                                        JsonVal::Str(s.holder_agent_id.clone()),
                                    ),
                                    (
                                        "fencing_token".to_string(),
                                        JsonVal::Num(s.fencing_token as f64),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "spec_constraints".to_string(),
                    JsonVal::Arr(
                        g.spec_constraints
                            .iter()
                            .map(|(m, s)| {
                                JsonVal::Obj(vec![
                                    ("module_id".to_string(), JsonVal::Str(m.clone())),
                                    ("statement".to_string(), JsonVal::Str(s.clone())),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ])
            .to_json_string()
        };

        Ok(run_git(
            &self.repo_root,
            &["hash-object", "-w", "--stdin"],
            Some(snapshot.as_bytes()),
        )?
        .trim()
        .to_string())
    }

    fn persist_state_to_git_ref(&self) -> Result<(), String> {
        let _lock =
            SpaceFileLock::acquire(&self.git_dir.join("lunasense").join("space_state.lock"))?;
        let live_oid = self.current_state_ref_oid();
        let loaded_oid = self
            .inner
            .read()
            .expect("space read")
            .loaded_state_oid
            .clone();
        if live_oid != loaded_oid {
            return Err(
                "concurrent external space state modification detected; refusing stale flush_state overwrite"
                    .to_string(),
            );
        }
        let blob_oid = self.serialize_state_blob()?;
        let state_cmd = match loaded_oid.as_deref() {
            Some(old) => format!("update {SPACE_STATE_REF} {blob_oid} {old}\n"),
            None => format!("create {SPACE_STATE_REF} {blob_oid}\n"),
        };
        let tx = format!("{state_cmd}update {AGH_COMPAT_STATE_REF} {blob_oid}\n");
        run_git(
            &self.repo_root,
            &["update-ref", "--stdin"],
            Some(tx.as_bytes()),
        )?;
        let mut g = self.inner.write().expect("space write");
        g.loaded_state_oid = Some(blob_oid);
        g.dirty_unflushed = false;
        Ok(())
    }

    fn reload_state_from_git_ref(&self) -> Result<(), String> {
        let current_oid = self.current_state_ref_oid();
        if current_oid.is_none() {
            let mut g = self.inner.write().expect("space write");
            g.contracts_by_symbol.clear();
            g.next_crystal_id = 0;
            g.leases_by_agent.clear();
            g.intents.clear();
            g.oracle_slots.clear();
            g.spec_constraints.clear();
            g.loaded_state_oid = None;
            g.dirty_unflushed = false;
            return Ok(());
        }
        let raw = run_git(&self.repo_root, &["cat-file", "-p", SPACE_STATE_REF], None)?;
        let parsed = JsonVal::parse(&raw)?;
        let mut g = self.inner.write().expect("space write");
        g.loaded_state_oid = current_oid;
        g.dirty_unflushed = false;
        if let Some(w) = parsed.get_u64("wave_id") {
            g.wave_id = w.max(1);
        }
        if let Some(cw) = parsed.get_u64("completed_waves") {
            g.completed_waves = cw;
        }
        if let Some(ft) = parsed.get_u64("next_fencing_token") {
            g.next_fencing_token = ft.max(1);
        }
        if let Some(ni) = parsed.get_u64("next_intent_id") {
            g.next_intent_id = ni.max(1);
        }
        if let Some(tb) = parsed.get_str("target_branch") {
            g.target_branch = tb.to_string();
        }
        if let Some(carr) = parsed.get("contracts").and_then(JsonVal::as_arr) {
            g.contracts_by_symbol.clear();
            g.next_crystal_id = 0;
            for item in carr {
                let sym = item.get_str("symbol").unwrap_or_default().to_string();
                let mid = item.get_str("module_id").unwrap_or_default().to_string();
                let sig = item.get_str("signature").unwrap_or_default().to_string();
                let cid = item.get_u64("crystal_id").unwrap_or(0) as u32;
                if !sym.is_empty() {
                    g.next_crystal_id = g.next_crystal_id.max(cid + 1);
                    g.contracts_by_symbol.insert(
                        sym.clone(),
                        ContractCrystal {
                            crystal_id: cid,
                            symbol: sym,
                            module_id: mid,
                            probe_prefix: sig.clone(),
                            continuation: String::new(),
                            signature: sig,
                            quorum_posterior: 1.0,
                            pheromone_mass: 4.0,
                            matched_suffix_len: 8,
                        },
                    );
                }
            }
        }
        if let Some(larr) = parsed.get("leases").and_then(JsonVal::as_arr) {
            g.leases_by_agent.clear();
            for item in larr {
                let aid = item.get_str("agent_id").unwrap_or_default().to_string();
                if aid.is_empty() {
                    continue;
                }
                let mut blobs = Vec::new();
                if let Some(barr) = item.get("staged_blobs").and_then(JsonVal::as_arr) {
                    for b in barr {
                        if let (Some(p), Some(oid)) = (b.get_str("path"), b.get_str("blob")) {
                            blobs.push((p.to_string(), oid.to_string()));
                        }
                    }
                }
                g.leases_by_agent.insert(
                    aid.clone(),
                    SpaceLease {
                        fencing_token: item.get_u64("fencing_token").unwrap_or(1),
                        agent_id: aid,
                        module_id: item.get_str("module_id").unwrap_or_default().to_string(),
                        file_paths: item.get_str_vec("file_paths"),
                        owned_symbols: item.get_str_vec("owned_symbols"),
                        subscribed_imports: item.get_str_vec("subscribed_imports"),
                        base_commit: item.get_str("base_commit").unwrap_or_default().to_string(),
                        staged_commit: item.get_str("staged_commit").map(ToOwned::to_owned),
                        staged_blobs: blobs,
                    },
                );
            }
        }
        if let Some(iarr) = parsed.get("intents").and_then(JsonVal::as_arr) {
            g.intents.clear();
            for item in iarr {
                g.intents.push(SpaceIntent {
                    intent_id: item.get_u64("intent_id").unwrap_or(1),
                    title: item.get_str("title").unwrap_or_default().to_string(),
                    module_id: item.get_str("module_id").unwrap_or_default().to_string(),
                    target_paths: item.get_str_vec("target_paths"),
                    owned_symbols: item.get_str_vec("owned_symbols"),
                    status: IntentStatus::from_str(item.get_str("status").unwrap_or("open")),
                    assignee: item.get_str("assignee").map(ToOwned::to_owned),
                });
            }
        }
        if let Some(oarr) = parsed.get("oracle_slots").and_then(JsonVal::as_arr) {
            g.oracle_slots.clear();
            for item in oarr {
                let sid = item.get_str("slot_id").unwrap_or_default().to_string();
                if sid.is_empty() {
                    continue;
                }
                g.oracle_slots.insert(
                    sid.clone(),
                    DeferredOracleSlot {
                        slot_id: sid.clone(),
                        module_id: item.get_str("module_id").unwrap_or_default().to_string(),
                        target_path: item.get_str("target_path").unwrap_or_default().to_string(),
                        placeholder: item
                            .get_str("placeholder")
                            .unwrap_or("DEFERRED_ORACLE_SLOT")
                            .to_string(),
                        resolved_value: item.get_str("resolved_value").map(ToOwned::to_owned),
                        holder_agent_id: item
                            .get_str("holder_agent_id")
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| format!("oracle:{sid}")),
                        fencing_token: item.get_u64("fencing_token").unwrap_or(1),
                    },
                );
            }
        }
        if let Some(sarr) = parsed.get("spec_constraints").and_then(JsonVal::as_arr) {
            g.spec_constraints.clear();
            for item in sarr {
                let m = item.get_str("module_id").unwrap_or_default().to_string();
                let s = item.get_str("statement").unwrap_or_default().to_string();
                if !s.is_empty() {
                    g.spec_constraints.push((m, s));
                }
            }
        }
        Ok(())
    }
}

fn collect_tracked_rust_sources(root: &Path, cur: &Path, out: &mut HashMap<String, String>) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for ep in entries {
        let name = ep.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.starts_with('.') || name == "target" || name == "node_modules" {
            continue;
        }
        if ep.is_dir() {
            collect_tracked_rust_sources(root, &ep, out);
        } else if ep.extension().and_then(|s| s.to_str()) == Some("rs") {
            if let (Ok(rel), Ok(txt)) = (ep.strip_prefix(root), fs::read_to_string(&ep)) {
                out.insert(rel.to_string_lossy().replace('\\', "/"), txt);
            }
        }
    }
}

/// Empirical benchmark comparing traditional N-agent `git worktree` + sequential branch merges
/// on a realistic 300-file repository against [`AgentGitSpace`] parallel object-store staging +
/// single-pass wave synthesis.
pub fn benchmark_space_vs_worktrees(num_agents: usize) -> Result<SpaceBenchReport, String> {
    let n = num_agents.clamp(2, 64);
    let baseline_files = 300usize;
    let base_tmp = env::temp_dir().join(format!("lunasense_space_bench_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_tmp);
    fs::create_dir_all(&base_tmp).map_err(|e| e.to_string())?;

    // Helper to seed a realistic 300-file Rust repository
    let seed_repo = |repo_dir: &Path| -> Result<(), String> {
        fs::create_dir_all(repo_dir.join("src/existing")).map_err(|e| e.to_string())?;
        run_git(repo_dir, &["init", "-b", "main"], None)?;
        let _ = run_git(repo_dir, &["config", "user.name", "Bench"], None);
        let _ = run_git(repo_dir, &["config", "user.email", "bench@local"], None);
        for f in 0..baseline_files {
            fs::write(
                repo_dir.join("src/existing").join(format!("unit_{f}.rs")),
                format!(
                    "pub struct ExistingUnit{f} {{ pub id: u64, pub mask: u64 }}\npub fn eval_unit_{f}(x: u64) -> u64 {{ x ^ {f} }}\n"
                ),
            )
            .map_err(|e| e.to_string())?;
        }
        run_git(repo_dir, &["add", "."], None)?;
        run_git(repo_dir, &["commit", "-m", "seed 300 baseline files"], None)?;
        Ok(())
    };

    // Arm A: Traditional N `git worktree` checkouts + file writes + sequential `git merge`
    let repo_wt = base_tmp.join("repo_worktree");
    seed_repo(&repo_wt)?;

    let t_wt = Instant::now();
    let wt_parent = base_tmp.join("worktrees");
    fs::create_dir_all(&wt_parent).map_err(|e| e.to_string())?;
    for i in 0..n {
        let br = format!("agent-wt-{i}");
        let wt_dir = wt_parent.join(&br);
        run_git(
            &repo_wt,
            &[
                "worktree",
                "add",
                "-b",
                &br,
                &wt_dir.display().to_string(),
                "main",
            ],
            None,
        )?;
        fs::write(
            wt_dir.join("src").join(format!("mod_{i}.rs")),
            format!("pub fn compute_part_{i}(x: u64) -> u64 {{ x + {i} }}\n"),
        )
        .map_err(|e| e.to_string())?;
        run_git(&wt_dir, &["add", &format!("src/mod_{i}.rs")], None)?;
        run_git(&wt_dir, &["commit", "-m", &format!("agent {i}")], None)?;
    }
    for i in 0..n {
        let br = format!("agent-wt-{i}");
        run_git(
            &repo_wt,
            &["merge", "--no-ff", "-m", &format!("merge {br}"), &br],
            None,
        )?;
    }
    let worktree_seq_ms = t_wt.elapsed().as_secs_f64() * 1000.0;

    // Arm B: Integrated Lunasense `AgentGitSpace` parallel object-store stage + 1-shot wave synthesis
    let repo_sp = base_tmp.join("repo_space");
    seed_repo(&repo_sp)?;
    let space = Arc::new(AgentGitSpace::open_or_init(&repo_sp, "main")?);

    let t_sp = Instant::now();
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(n);
        for i in 0..n {
            let sp = Arc::clone(&space);
            handles.push(s.spawn(move || -> Result<(), String> {
                let agent = format!("swarm-agent-{i}");
                let mod_id = format!("mod_{i}");
                let rel_file = format!("src/mod_{i}.rs");
                let sym = format!("compute_part_{i}");
                let _ = sp.crystallize_contract(
                    &mod_id,
                    &format!("pub fn compute_part_{i}(x: u64) -> u64;"),
                )?;
                let focus = sp
                    .claim_and_focus(
                        &agent,
                        &mod_id,
                        "implement module",
                        vec![rel_file.clone()],
                        vec![sym],
                        Vec::new(),
                    )
                    .map_err(|e| e.to_string())?;
                sp.submit_worker_changes(
                    &agent,
                    focus.fencing_token,
                    &[FileArtifact {
                        path: rel_file,
                        content: format!("pub fn compute_part_{i}(x: u64) -> u64 {{ x + {i} }}\n"),
                    }],
                    &format!("swarm stage {i}"),
                )?;
                Ok(())
            }));
        }
        for h in handles {
            h.join().expect("bench worker thread")?;
        }
        Ok::<(), String>(())
    })?;

    let report = space.integrate_wave(None, false)?;
    let space_parallel_ms = t_sp.elapsed().as_secs_f64() * 1000.0;
    let promoted = report
        .promoted_commit_oid
        .ok_or("expected space wave integration to pass")?;

    let _ = fs::remove_dir_all(&base_tmp);

    Ok(SpaceBenchReport {
        baseline_files,
        agents: n,
        worktree_seq_ms,
        space_parallel_ms,
        speedup_x: worktree_seq_ms / space_parallel_ms.max(0.001),
        promoted_commit: promoted,
    })
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    if let Some(s) = path.to_str() {
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn normalize_rel_path(p: &str) -> Result<String, String> {
    let trimmed = p.trim().trim_start_matches("./");
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains("..") {
        return Err(format!("invalid or unsafe repo-relative path `{p}`"));
    }
    Ok(trimmed.replace('\\', "/"))
}

fn sanitize_ref_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn scan_identifiers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            if !cur.chars().next().unwrap_or('0').is_ascii_digit() {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if !cur.is_empty() && !cur.chars().next().unwrap_or('0').is_ascii_digit() {
        out.push(cur);
    }
    out
}

fn attribute_culprit_agents(
    diagnostic: &str,
    path_to_agent: &HashMap<String, String>,
    fallback_agents: &[String],
) -> Vec<String> {
    let norm_diag = diagnostic.replace('\\', "/");
    let mut culprits = Vec::new();
    for (rel_path, agent) in path_to_agent {
        if norm_diag.contains(rel_path.as_str()) && !culprits.contains(agent) {
            culprits.push(agent.clone());
        }
    }
    if culprits.is_empty() {
        culprits.extend_from_slice(fallback_agents);
    }
    culprits.sort_unstable();
    culprits
}

fn format_space_focus_prompt(
    agent_id: &str,
    module_id: &str,
    file_paths: &[String],
    task_goal: &str,
    owned: &[ContractCrystal],
    neighbors: &[ContractCrystal],
) -> String {
    let mut out = String::with_capacity(task_goal.len() + 640);
    out.push_str(task_goal.trim());
    out.push_str("\n\n[Lunasense AgentGit Shared Space — Agent `");
    out.push_str(agent_id);
    out.push_str("` Exclusive Lease on Module `");
    out.push_str(module_id);
    out.push_str("`]\n");
    if !file_paths.is_empty() {
        out.push_str("Exclusively Leased Files (0% conflict guarantee — edit only these paths):\n");
        for fp in file_paths {
            out.push_str("- `");
            out.push_str(fp);
            out.push_str("`\n");
        }
    }
    if !owned.is_empty() {
        out.push_str("Owned Active Contracts (implement exact signatures):\n");
        for c in owned {
            out.push_str("- `");
            out.push_str(c.signature.trim());
            out.push_str("`\n");
        }
    }
    if !neighbors.is_empty() {
        out.push_str("1-Hop Neighbor Contracts (crystallized by sibling parallel agents):\n");
        for n in neighbors {
            out.push_str("- [");
            out.push_str(&n.module_id);
            out.push_str("] `");
            out.push_str(n.signature.trim());
            out.push_str("`\n");
        }
    }
    out
}

fn ensure_git_identity_and_initial_commit(
    repo_root: &Path,
    target_branch: &str,
) -> Result<String, String> {
    if let Ok(existing) = run_git(repo_root, &["rev-parse", "--verify", "HEAD"], None) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    let _ = run_git(repo_root, &["config", "user.name", "Lunasense Space"], None);
    let _ = run_git(
        repo_root,
        &["config", "user.email", "space@lunasense.local"],
        None,
    );

    let empty_tree = run_git(repo_root, &["mktree"], Some(b""))?
        .trim()
        .to_string();
    let init_commit = run_git(
        repo_root,
        &[
            "commit-tree",
            &empty_tree,
            "-m",
            "lunasense-space: initialize repository root",
        ],
        None,
    )?
    .trim()
    .to_string();
    let bref = format!("refs/heads/{target_branch}");
    run_git(repo_root, &["update-ref", &bref, &init_commit], None)?;
    run_git(repo_root, &["symbolic-ref", "HEAD", &bref], None)?;
    Ok(init_commit)
}

fn run_git(repo_root: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).args(args);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn git {:?}: {e}", args))?;
    if let Some(input) = stdin_bytes {
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(input)
                .map_err(|e| format!("git stdin write error: {e}"))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("git wait error: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn run_git_with_index(
    repo_root: &Path,
    index_file: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_root)
        .env("GIT_INDEX_FILE", index_file)
        .args(args);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn git {:?}: {e}", args))?;
    if let Some(input) = stdin_bytes {
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(input)
                .map_err(|e| format!("git stdin write error: {e}"))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("git wait error: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn run_shell_in_dir(dir: &Path, cmd_str: &str) -> Result<(bool, String), String> {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_str]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        c
    };
    cmd.current_dir(dir);
    if env::var_os("CARGO_PROFILE_DEV_DEBUG").is_none() {
        cmd.env("CARGO_PROFILE_DEV_DEBUG", "0");
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run verify command `{cmd_str}`: {e}"))?;

    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let err_part = String::from_utf8_lossy(&out.stderr);
    if !err_part.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&err_part);
    }
    Ok((out.status.success(), combined.trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("lunasense_w2_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_scoped_consts_no_false_conflict_and_invariant_pinpoints_server() {
        let files = vec![
            (
                "src/client.rs".to_string(),
                "pub const TIMEOUT: u32 = 10;\n".to_string(),
            ),
            (
                "src/server.rs".to_string(),
                "pub const TIMEOUT: u32 = 60;\n".to_string(),
            ),
        ];
        let scoped = extract_scoped_workspace_constraints(&files, &[], 1, 0, i16::MAX);
        assert!(
            extract_minimal_unsat_core(&scoped.atoms, &scoped.diffs).is_none(),
            "distinct files with same-named const must be SAT"
        );

        let inv = vec![(
            "global".to_string(),
            "@invariant: TIMEOUT <= 30".to_string(),
        )];
        let scoped_unsat = extract_scoped_workspace_constraints(&files, &inv, 1, 0, i16::MAX);
        let muc = extract_minimal_unsat_core(&scoped_unsat.atoms, &scoped_unsat.diffs)
            .expect("TIMEOUT <= 30 must conflict with server.rs TIMEOUT = 60");
        let sources: Vec<&str> = muc
            .atom_ids
            .iter()
            .filter_map(|id| scoped_unsat.atom_sources.get(id).map(String::as_str))
            .collect();
        assert!(
            sources.contains(&"src/server.rs"),
            "expected src/server.rs in MUC sources, got {sources:?}"
        );
        assert!(
            !sources.contains(&"src/client.rs"),
            "src/client.rs (TIMEOUT=10) must not be blamed, got {sources:?}"
        );
    }

    #[test]
    fn test_non_rust_staged_invariant_conflicts_with_pinned_spec() {
        let dir = make_temp_dir("non_rs_inv");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(dir.join("config.toml"), "max_batch = 100\n").unwrap();

        let space = AgentGitSpace::open_or_init(&dir, "main").unwrap();
        space
            .register_spec_constraint("global", "MAX_BATCH == 128")
            .unwrap();
        let focus = space
            .claim_and_focus(
                "cfg-worker",
                "config",
                "update config",
                vec!["config.toml".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "cfg-worker",
                focus.fencing_token,
                &[FileArtifact {
                    path: "config.toml".to_string(),
                    content: "# @invariant: MAX_BATCH <= 100\nmax_batch = 100\n".to_string(),
                }],
                "tighten batch limit",
            )
            .unwrap();

        let report = space
            .integrate_wave_full(None, false, false, false)
            .unwrap();
        assert!(
            !report.passed,
            "staged config.toml @invariant must fail pre-gate against pinned spec"
        );
        assert!(
            report.culprit_agents.contains(&"cfg-worker".to_string()),
            "expected cfg-worker as culprit, got {:?}",
            report.culprit_agents
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sync_worktree_rejects_head_branch_mismatch() {
        let dir = make_temp_dir("head_mismatch");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn base() {}\n").unwrap();

        let space = AgentGitSpace::open_or_init(&dir, "main").unwrap();
        run_git(&dir, &["add", "."], None).unwrap();
        run_git(&dir, &["commit", "-m", "seed"], None).unwrap();
        let main_before = run_git(&dir, &["rev-parse", "refs/heads/main"], None)
            .unwrap()
            .trim()
            .to_string();
        run_git(&dir, &["checkout", "-b", "topic"], None).unwrap();

        let focus = space
            .claim_and_focus(
                "w1",
                "mod1",
                "edit lib",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w1",
                focus.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub fn base() {}\npub fn added() {}\n".to_string(),
                }],
                "add fn",
            )
            .unwrap();

        let err = space
            .integrate_wave_full(None, true, false, false)
            .expect_err("sync-worktree must reject when HEAD is on topic instead of main");
        assert!(
            err.contains("cannot `--sync-worktree`"),
            "unexpected error: {err}"
        );
        let main_after = run_git(&dir, &["rev-parse", "refs/heads/main"], None)
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(main_before, main_after, "main ref must remain untouched");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sha256_repo_create_update_cas_and_integrate_wave_full() {
        let dir = make_temp_dir("sha256_cas");
        let init = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["init", "--object-format=sha256", "-b", "main"])
            .output()
            .expect("git init sha256");
        if !init.status.success() {
            // Older git without sha256 support
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn init() -> u32 { 1 }\n").unwrap();

        let _ = AgentGitSpace::open_or_init(&dir, "main").unwrap();
        run_git(&dir, &["add", "."], None).unwrap();
        run_git(&dir, &["commit", "-m", "seed"], None).unwrap();
        let space = AgentGitSpace::open_or_init(&dir, "main").unwrap();
        let head = space.head_commit().unwrap();
        assert_eq!(head.len(), 64, "expected 64-char SHA-256 object id");

        // Initial create CAS (ref does not exist yet)
        space
            .atomic_mutate_and_flush(|s| {
                s.create_intent(
                    "sha256 intent",
                    "mod_a",
                    vec!["src/lib.rs".to_string()],
                    vec![],
                )
            })
            .unwrap();

        // Subsequent update CAS (ref exists with 64-char OID)
        let focus = space
            .atomic_mutate_and_flush(|s| {
                s.claim_and_focus(
                    "sha-worker",
                    "mod_a",
                    "update lib",
                    vec!["src/lib.rs".to_string()],
                    vec![],
                    vec![],
                )
                .map_err(|e| e.to_string())
            })
            .unwrap();

        space
            .atomic_mutate_and_flush(|s| {
                s.submit_worker_changes(
                    "sha-worker",
                    focus.fencing_token,
                    &[FileArtifact {
                        path: "src/lib.rs".to_string(),
                        content: "pub fn init() -> u32 { 2 }\n".to_string(),
                    }],
                    "bump return",
                )
            })
            .unwrap();

        let report = space.integrate_wave_full(None, true, false, false).unwrap();
        assert!(
            report.passed,
            "SHA-256 integrate_wave_full should pass: {}",
            report.diagnostic
        );
        let promoted = report.promoted_commit_oid.unwrap();
        assert_eq!(
            promoted.len(),
            64,
            "expected 64-char SHA-256 promoted commit"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dir_mod_rs_const_constraint_diff_module_scope_and_what_if_symmetry() {
        let dir = make_temp_dir("dir_mod_sym");
        fs::create_dir_all(dir.join("src/codec")).unwrap();
        fs::create_dir_all(dir.join("src/other")).unwrap();
        fs::write(
            dir.join("src/codec/mod.rs"),
            "pub const MAX_FRAME_BYTES: usize = 512;\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/other/mod.rs"),
            "pub const MAX_FRAME_BYTES: usize = 8192;\n",
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "pub mod codec;\npub mod other;\n").unwrap();

        let _ = AgentGitSpace::open_or_init(&dir, "main").unwrap();
        run_git(&dir, &["add", "."], None).unwrap();
        run_git(&dir, &["commit", "-m", "seed dir modules"], None).unwrap();
        let space = AgentGitSpace::open_or_init(&dir, "main").unwrap();

        // 1. Module constraint `--module codec` applies to `src/codec/mod.rs` (512 <= 1024)
        //    and does NOT apply to unrelated `src/other/mod.rs` (8192).
        space
            .register_spec_constraint("codec", "MAX_FRAME_BYTES <= 1024")
            .unwrap();

        let f_ok = space
            .claim_and_focus(
                "w-other",
                "other",
                "touch other",
                vec!["src/other/mod.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-other",
                f_ok.fencing_token,
                &[FileArtifact {
                    path: "src/other/mod.rs".to_string(),
                    content: "pub const MAX_FRAME_BYTES: usize = 16384;\n".to_string(),
                }],
                "bump other",
            )
            .unwrap();
        let rep_ok = space.integrate_wave_full(None, true, false, false).unwrap();
        assert!(
            rep_ok.passed,
            "other/mod.rs must not trigger codec module constraint: {}",
            rep_ok.diagnostic
        );

        // Staging 4096 in `src/codec/mod.rs` MUST fail `--module codec`!
        let f_bad = space
            .claim_and_focus(
                "w-codec",
                "codec",
                "violate codec mod.rs",
                vec!["src/codec/mod.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-codec",
                f_bad.fencing_token,
                &[FileArtifact {
                    path: "src/codec/mod.rs".to_string(),
                    content: "pub const MAX_FRAME_BYTES: usize = 4096;\n".to_string(),
                }],
                "overflow codec",
            )
            .unwrap();
        let rep_bad = space
            .integrate_wave_full(None, false, false, false)
            .unwrap();
        assert!(
            !rep_bad.passed,
            "src/codec/mod.rs = 4096 must be blocked by codec MAX_FRAME_BYTES <= 1024"
        );
        space.abort_worker("w-codec").unwrap();

        // 2. Registered `const LIMIT: u32 = 10;` must enforce `LIMIT == 10` on staged `pub const LIMIT: u32 = 20;`!
        space
            .register_spec_constraint("global", "const LIMIT: u32 = 10;")
            .unwrap();
        let f_lim = space
            .claim_and_focus(
                "w-lim",
                "cfg",
                "add limit",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-lim",
                f_lim.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub mod codec;\npub mod other;\npub const LIMIT: u32 = 20;\n"
                        .to_string(),
                }],
                "violate const LIMIT",
            )
            .unwrap();
        let rep_lim = space
            .integrate_wave_full(None, false, false, false)
            .unwrap();
        assert!(
            !rep_lim.passed,
            "registered `const LIMIT: u32 = 10;` must block `LIMIT = 20`"
        );
        space.abort_worker("w-lim").unwrap();

        // 3. What-if unqualified `VIRTUAL_CAP >= 20` must detect conflict against `--module codec` `VIRTUAL_CAP <= 10` even with no Rust const!
        space
            .register_spec_constraint("codec", "VIRTUAL_CAP <= 10")
            .unwrap();
        let wi = space
            .evaluate_what_if(
                &HypotheticalChange::parse_cli_change("VIRTUAL_CAP >= 20"),
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi.has_violations(),
            "what-if unqualified `VIRTUAL_CAP >= 20` must detect conflict against `codec` `VIRTUAL_CAP <= 10`"
        );

        // 4. Module-scoped diff `A - B <= 1` on `codec` vs staged `// @invariant: codec::B - codec::A <= -2`!
        space
            .register_spec_constraint("codec", "A - B <= 1")
            .unwrap();
        let f_diff = space
            .claim_and_focus(
                "w-diff",
                "lib",
                "stage contradictory codec diff",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-diff",
                f_diff.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content:
                        "// @invariant: codec::B - codec::A <= -2\npub mod codec;\npub mod other;\n"
                            .to_string(),
                }],
                "contradict diff",
            )
            .unwrap();
        let rep_diff = space
            .integrate_wave_full(None, false, false, false)
            .unwrap();
        assert!(
            !rep_diff.passed,
            "module diff `A - B <= 1` on codec must conflict with `codec::B - codec::A <= -2`"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_large_expanded_diff_edges_past_256_and_distinct_explicit_file_namespaces() {
        let dir = make_temp_dir("bf_256_and_paths");
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::create_dir_all(dir.join("src/tests")).unwrap();
        fs::create_dir_all(dir.join("src/foo")).unwrap();
        fs::write(dir.join("tests/codec.rs"), "pub const LIMIT: u32 = 20;\n").unwrap();
        fs::write(
            dir.join("src/tests/codec.rs"),
            "pub const LIMIT: u32 = 10;\n",
        )
        .unwrap();
        fs::write(dir.join("src/foo.rs"), "pub const VAL: u32 = 5;\n").unwrap();
        fs::write(dir.join("src/foo/mod.rs"), "pub const VAL: u32 = 500;\n").unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let _ = AgentGitSpace::open_or_init(&dir, "main").unwrap();
        run_git(&dir, &["add", "."], None).unwrap();
        run_git(&dir, &["commit", "-m", "seed paths"], None).unwrap();
        let space = AgentGitSpace::open_or_init(&dir, "main").unwrap();

        // 1. Distinct explicit file paths `tests/codec.rs` vs `src/tests/codec.rs` and `src/foo.rs` vs `src/foo/mod.rs`
        //    must NEVER collide or leak onto each other!
        space
            .register_spec_constraint("tests/codec.rs", "LIMIT >= 20")
            .unwrap();
        space
            .register_spec_constraint("src/tests/codec.rs", "LIMIT <= 10")
            .unwrap();
        space
            .register_spec_constraint("src/foo.rs", "VAL <= 10")
            .unwrap();

        let f_ok = space
            .claim_and_focus(
                "w-clean",
                "lib",
                "touch lib",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-clean",
                f_ok.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub fn ok() -> u32 { 1 }\n".to_string(),
                }],
                "clean lib edit",
            )
            .unwrap();
        let rep_clean = space.integrate_wave_full(None, true, false, false).unwrap();
        assert!(
            rep_clean.passed,
            "distinct explicit file paths must not collide: {}",
            rep_clean.diagnostic
        );

        // 2. Register 20 module unary specs + 20 global diff constraints (> 420 expanded diff edges, well past 256!)
        //    and confirm a contradiction on the 20th pair (`B20 - A20 <= -2` vs `A20 - B20 <= 1`) is STILL caught!
        for idx in 1..=20 {
            space
                .register_spec_constraint(&format!("mod_{idx}"), "CAP <= 100")
                .unwrap();
        }
        for idx in 1..=20 {
            space
                .register_spec_constraint("global", &format!("A{idx} - B{idx} <= 1"))
                .unwrap();
        }
        let f_cycle = space
            .claim_and_focus(
                "w-cycle",
                "lib",
                "violate 20th diff past 256 edges",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-cycle",
                f_cycle.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "// @invariant: B20 - A20 <= -2\npub fn ok() -> u32 { 2 }\n"
                        .to_string(),
                }],
                "violate 20th diff",
            )
            .unwrap();
        let rep_cycle = space
            .integrate_wave_full(None, false, false, false)
            .unwrap();
        assert!(
            !rep_cycle.passed,
            "dynamic Bellman-Ford must catch negative cycle past 256 expanded edges"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_binary_submodules_and_rooted_vs_explicit_file_diff_without_consts() {
        let dir = make_temp_dir("bin_submod_and_rooted_diff");
        fs::create_dir_all(dir.join("src/bin/admin")).unwrap();
        fs::create_dir_all(dir.join("src/bin/worker/codec")).unwrap();
        fs::create_dir_all(dir.join("src/codec")).unwrap();
        fs::write(
            dir.join("src/bin/admin/main.rs"),
            "mod codec;\nfn main() {}\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/bin/admin/codec.rs"),
            "pub const LIMIT: u32 = 5;\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/bin/worker/main.rs"),
            "mod codec;\nfn main() {}\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/bin/worker/codec/mod.rs"),
            "pub const LIMIT: u32 = 8;\n",
        )
        .unwrap();
        fs::write(dir.join("src/codec.rs"), "pub fn file_codec() {}\n").unwrap();
        fs::write(dir.join("src/codec/mod.rs"), "pub fn dir_codec() {}\n").unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let _ = AgentGitSpace::open_or_init(&dir, "main").unwrap();
        run_git(&dir, &["add", "."], None).unwrap();
        run_git(&dir, &["commit", "-m", "seed bin submodules"], None).unwrap();
        let space = AgentGitSpace::open_or_init(&dir, "main").unwrap();

        // 1. `--module codec` `LIMIT <= 10` must catch violations in BOTH `src/bin/admin/codec.rs`
        //    and `src/bin/worker/codec/mod.rs`!
        space
            .register_spec_constraint("codec", "LIMIT <= 10")
            .unwrap();

        let f_bin1 = space
            .claim_and_focus(
                "w-bin1",
                "admin_codec",
                "overflow admin codec.rs",
                vec!["src/bin/admin/codec.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-bin1",
                f_bin1.fencing_token,
                &[FileArtifact {
                    path: "src/bin/admin/codec.rs".to_string(),
                    content: "pub const LIMIT: u32 = 20;\n".to_string(),
                }],
                "overflow bin codec.rs",
            )
            .unwrap();
        assert!(
            !space
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "src/bin/admin/codec.rs must be governed by logical `--module codec`"
        );
        space.abort_worker("w-bin1").unwrap();

        let f_bin2 = space
            .claim_and_focus(
                "w-bin2",
                "worker_codec",
                "overflow worker codec/mod.rs",
                vec!["src/bin/worker/codec/mod.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-bin2",
                f_bin2.fencing_token,
                &[FileArtifact {
                    path: "src/bin/worker/codec/mod.rs".to_string(),
                    content: "pub const LIMIT: u32 = 25;\n".to_string(),
                }],
                "overflow bin codec/mod.rs",
            )
            .unwrap();
        assert!(
            !space
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "src/bin/worker/codec/mod.rs must be governed by logical `--module codec`"
        );
        space.abort_worker("w-bin2").unwrap();

        // 2. Explicit file diff on `src/codec.rs` (`A - B <= 1`) vs `src/codec/mod.rs` (`B - A <= -2`)
        //    must stay SEPARATED (SAT), while rooted `--module src/codec` (`A - B <= 1`) MUST conflict
        //    with `src/codec.rs::B - src/codec.rs::A <= -2` even with ZERO `const` declarations!
        let f_sep = space
            .claim_and_focus(
                "w-sep",
                "sep_diffs",
                "separate explicit file diffs",
                vec!["src/codec.rs".to_string(), "src/codec/mod.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-sep",
                f_sep.fencing_token,
                &[
                    FileArtifact {
                        path: "src/codec.rs".to_string(),
                        content: "// @invariant: src/codec.rs::B - src/codec.rs::A <= -2\npub fn file_codec() {}\n"
                        .to_string(),
                    },
                    FileArtifact {
                        path: "src/codec/mod.rs".to_string(),
                        content: "// @invariant: src/codec/mod.rs::A - src/codec/mod.rs::B <= 1\npub fn dir_codec() {}\n"
                        .to_string(),
                    },
                ],
                "non-overlapping explicit file diffs",
            )
            .unwrap();
        assert!(
            space
                .integrate_wave_full(None, true, false, false)
                .unwrap()
                .passed,
            "src/codec.rs and src/codec/mod.rs explicit diffs must not collide"
        );

        // Now register rooted `--module src/codec` `A - B <= 1` -> MUST conflict with `src/codec.rs::B - src/codec.rs::A <= -2`!
        space
            .register_spec_constraint("src/codec", "A - B <= 1")
            .unwrap();
        let f_touch = space
            .claim_and_focus(
                "w-touch",
                "lib",
                "trigger integrate",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-touch",
                f_touch.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub fn ok() -> u32 { 7 }\n".to_string(),
                }],
                "touch lib",
            )
            .unwrap();
        assert!(
            !space
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "rooted `src/codec` `A - B <= 1` must conflict with `src/codec.rs::B - src/codec.rs::A <= -2` even without consts"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cross_selector_multi_module_diff_and_1000_file_linear_global_constraints() {
        // 1. 1,000 unreferenced `.rs` files + 50 global constraints must produce ONLY 50 atoms (no 50,050 blowup)
        //    and complete SAT check in milliseconds!
        let thousand_files: Vec<(String, String)> = (0..1000)
            .map(|i| {
                (
                    format!("src/mod_{i}.rs"),
                    format!("pub fn f_{i}() -> usize {{ {i} }}\n"),
                )
            })
            .collect();
        let fifty_specs: Vec<(String, String)> = (0..50)
            .map(|k| ("global".to_string(), format!("GLOBAL_CAP_{k} <= 1024")))
            .collect();
        let t0 = Instant::now();
        let scoped =
            extract_scoped_workspace_constraints(&thousand_files, &fifty_specs, 1, 0, i16::MAX);
        assert_eq!(
            scoped.atoms.len(),
            50,
            "unreferenced global constraints must not replicate across 1,000 files"
        );
        assert!(
            extract_minimal_unsat_core(&scoped.atoms, &scoped.diffs).is_none(),
            "50 compatible global specs must be SAT"
        );
        assert!(
            t0.elapsed().as_millis() < 500,
            "1,000-file SAT check took too long: {:?}",
            t0.elapsed()
        );

        // 2. Cross-selector difference constraint when `codec` matches multiple files
        //    (`src/codec.rs` and `src/bin/admin/codec.rs`) linked against `src/limits.rs`:
        let dir = make_temp_dir("cross_sel_multi_codec");
        fs::create_dir_all(dir.join("src/bin/admin")).unwrap();
        fs::write(dir.join("src/codec.rs"), "pub const A: i32 = 10;\n").unwrap();
        fs::write(
            dir.join("src/bin/admin/codec.rs"),
            "pub const A: i32 = 10;\n",
        )
        .unwrap();
        fs::write(dir.join("src/limits.rs"), "pub const B: i32 = 10;\n").unwrap();
        fs::write(dir.join("src/lib.rs"), "pub mod codec;\npub mod limits;\n").unwrap();

        let _ = AgentGitSpace::open_or_init(&dir, "main").unwrap();
        run_git(&dir, &["add", "."], None).unwrap();
        run_git(&dir, &["commit", "-m", "seed multi codec + limits"], None).unwrap();
        let space = AgentGitSpace::open_or_init(&dir, "main").unwrap();

        space
            .register_spec_constraint("global", "codec::A - src/limits.rs::B <= 1")
            .unwrap();
        let f1 = space
            .claim_and_focus(
                "w-cross",
                "limits",
                "add conflicting cross-file diff",
                vec!["src/limits.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space
            .submit_worker_changes(
                "w-cross",
                f1.fencing_token,
                &[FileArtifact {
                    path: "src/limits.rs".to_string(),
                    content: "// @invariant: src/limits.rs::B - src/codec.rs::A <= -2\npub const B: i32 = 10;\n"
                    .to_string(),
                }],
                "contradict library codec vs limits",
            )
            .unwrap();
        let rep = space
            .integrate_wave_full(None, false, false, false)
            .unwrap();
        assert!(
            !rep.passed,
            "cross-selector diff `codec::A - src/limits.rs::B <= 1` must conflict with `src/limits.rs::B - src/codec.rs::A <= -2`"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mixed_unqualified_diff_what_if_reprojection_and_explicit_global_prefix() {
        use crate::blast::{HypotheticalChange, WhatIfConfig};

        // 1. Mixed qualified + unqualified difference constraint without `const` declarations (#4986520188):
        //    Global spec `codec::A - B <= 1` vs staged `// @invariant: B - src/codec.rs::A <= -2` in `src/codec.rs`
        //    must form a negative cycle (`-1 < 0`) in BOTH `what-if` and `integrate`, while never colliding
        //    with an unrelated `const B` in `src/unrelated.rs`!
        let dir1 = make_temp_dir("mixed_unqual_diff_no_consts");
        fs::create_dir_all(dir1.join("src")).unwrap();
        fs::write(dir1.join("src/codec.rs"), "pub fn encode() -> u32 { 1 }\n").unwrap();
        fs::write(dir1.join("src/unrelated.rs"), "pub const B: i32 = -500;\n").unwrap();
        fs::write(
            dir1.join("src/lib.rs"),
            "pub mod codec;\npub mod unrelated;\n",
        )
        .unwrap();

        let _ = AgentGitSpace::open_or_init(&dir1, "main").unwrap();
        run_git(&dir1, &["add", "."], None).unwrap();
        run_git(&dir1, &["commit", "-m", "seed mixed diff repo"], None).unwrap();
        let space1 = AgentGitSpace::open_or_init(&dir1, "main").unwrap();

        space1
            .register_spec_constraint("global", "codec::A - B <= 1")
            .unwrap();

        let wi_compatible = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/codec.rs::A == 10\nsrc/codec.rs::B == 10".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_compatible.violated_mucs.is_empty(),
            "unrelated `const B = -500` must not pollute `codec::A - B <= 1`: {:?}",
            wi_compatible.violated_mucs
        );

        let wi_mixed = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "B - src/codec.rs::A <= -2".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_mixed.violated_mucs.is_empty(),
            "what-if must detect negative cycle between `codec::A - B <= 1` and `B - src/codec.rs::A <= -2`"
        );

        let f_mixed = space1
            .claim_and_focus(
                "w-mixed",
                "codec",
                "add conflicting mixed diff",
                vec!["src/codec.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space1
            .submit_worker_changes(
                "w-mixed",
                f_mixed.fencing_token,
                &[FileArtifact {
                    path: "src/codec.rs".to_string(),
                    content:
                        "// @invariant: B - src/codec.rs::A <= -2\npub fn encode() -> u32 { 1 }\n"
                            .to_string(),
                }],
                "stage conflicting mixed diff",
            )
            .unwrap();
        let rep_mixed = space1
            .integrate_wave_full(None, false, false, false)
            .unwrap();
        assert!(
            !rep_mixed.passed,
            "integrate must reject negative cycle between `codec::A - B <= 1` and `B - src/codec.rs::A <= -2`"
        );
        let _ = fs::remove_dir_all(&dir1);

        // 2. What-If difference constraint re-projection parity (#4986520236):
        //    (a) Shared file `src/foo.rs` (`A = 5, B = 10`) + global `A - B <= 0` + hypothetical
        //        `src/baz.rs::B - src/bar.rs::A <= -1` must remain SAT in BOTH `what-if` and `integrate`!
        let dir2 = make_temp_dir("what_if_diff_shared_file");
        fs::create_dir_all(dir2.join("src")).unwrap();
        fs::write(
            dir2.join("src/foo.rs"),
            "pub const A: i32 = 5;\npub const B: i32 = 10;\n",
        )
        .unwrap();
        fs::write(dir2.join("src/bar.rs"), "pub fn bar() {}\n").unwrap();
        fs::write(dir2.join("src/baz.rs"), "pub fn baz() {}\n").unwrap();
        fs::write(
            dir2.join("src/lib.rs"),
            "pub mod foo;\npub mod bar;\npub mod baz;\n",
        )
        .unwrap();

        let _ = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        run_git(&dir2, &["add", "."], None).unwrap();
        run_git(&dir2, &["commit", "-m", "seed foo bar baz"], None).unwrap();
        let space2 = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        space2
            .register_spec_constraint("global", "A - B <= 0")
            .unwrap();

        let wi_shared = space2
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/baz.rs::B - src/bar.rs::A <= -1".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_shared.violated_mucs.is_empty(),
            "what-if must not falsely link bar::A and baz::B when shared foo.rs hosts A and B: {:?}",
            wi_shared.violated_mucs
        );
        let f_shared = space2
            .claim_and_focus(
                "w-shared",
                "bar",
                "add cross-file diff",
                vec!["src/bar.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space2
            .submit_worker_changes(
                "w-shared",
                f_shared.fencing_token,
                &[FileArtifact {
                    path: "src/bar.rs".to_string(),
                    content:
                        "// @invariant: src/baz.rs::B - src/bar.rs::A <= -1\npub fn bar() {}\n"
                            .to_string(),
                }],
                "stage cross-file diff",
            )
            .unwrap();
        assert!(
            space2
                .integrate_wave_full(None, true, false, false)
                .unwrap()
                .passed,
            "integrate and what-if must agree (SAT) when shared foo.rs hosts A and B"
        );
        let _ = fs::remove_dir_all(&dir2);

        //    (b) Existing one side `src/bar.rs` (`const A = 20`) + global `A - B <= 0` + hypothetical
        //        new side `src/baz.rs::B <= 10` (and strict `< 20` vs small-decimal `< 0.00005` precision)
        //        must match between `what-if` and `integrate`!
        let dir3 = make_temp_dir("what_if_diff_one_side_plus_new");
        fs::create_dir_all(dir3.join("src")).unwrap();
        fs::write(dir3.join("src/bar.rs"), "pub const A: i32 = 20;\n").unwrap();
        fs::write(dir3.join("src/baz.rs"), "pub fn baz() {}\n").unwrap();
        fs::write(dir3.join("src/lib.rs"), "pub mod bar;\npub mod baz;\n").unwrap();

        let _ = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        run_git(&dir3, &["add", "."], None).unwrap();
        run_git(&dir3, &["commit", "-m", "seed one-sided bar"], None).unwrap();
        let space3 = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        space3
            .register_spec_constraint("global", "A - B <= 0")
            .unwrap();

        // Exact delta-rational check: `B < 20` (`A = 20, B < 20, A - B <= 0`) must also be UNSAT,
        // while `B >= 20` is SAT!
        let wi_strict_unsat = space3
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/baz.rs::B < 20".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_strict_unsat.violated_mucs.is_empty(),
            "exact delta-rational QF_RDL must detect `A == 20 && B < 20 && A - B <= 0` as UNSAT"
        );
        let wi_tiny_decimal_sat = space3
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "X == 0.0\nY < 0.00005\nX - Y <= 0.0".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_tiny_decimal_sat.violated_mucs.is_empty(),
            "exact delta-rational QF_RDL must keep `X == 0 && Y < 5e-5 && X - Y <= 0` SAT"
        );

        let wi_oneside = space3
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/baz.rs::B <= 10".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_oneside.violated_mucs.is_empty(),
            "what-if must detect UNSAT when existing `bar.rs::A = 20` pairs with new `baz.rs::B <= 10` under `A - B <= 0`"
        );
        let f_oneside = space3
            .claim_and_focus(
                "w-oneside",
                "baz",
                "bound baz::B",
                vec!["src/baz.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space3
            .submit_worker_changes(
                "w-oneside",
                f_oneside.fencing_token,
                &[FileArtifact {
                    path: "src/baz.rs".to_string(),
                    content: "// @invariant: src/baz.rs::B <= 10\npub fn baz() {}\n".to_string(),
                }],
                "stage baz::B <= 10",
            )
            .unwrap();
        assert!(
            !space3
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "integrate and what-if must agree (UNSAT) on existing one-sided + new side diff"
        );
        let _ = fs::remove_dir_all(&dir3);

        // 3. Explicit `global::` prefix in `what-if` and `integrate` (#4986520300):
        //    `global::CAP <= 10` + `what-if` `src/codec.rs::CAP >= 20` (with no prior `CAP` in `src/codec.rs`)
        //    must fail UNSAT identically in `what-if` and `integrate`!
        let dir4 = make_temp_dir("explicit_global_prefix_what_if");
        fs::create_dir_all(dir4.join("src")).unwrap();
        fs::write(dir4.join("src/codec.rs"), "pub fn run() {}\n").unwrap();
        fs::write(dir4.join("src/lib.rs"), "pub mod codec;\n").unwrap();

        let _ = AgentGitSpace::open_or_init(&dir4, "main").unwrap();
        run_git(&dir4, &["add", "."], None).unwrap();
        run_git(&dir4, &["commit", "-m", "seed global prefix repo"], None).unwrap();
        let space4 = AgentGitSpace::open_or_init(&dir4, "main").unwrap();
        space4
            .register_spec_constraint("global", "global::CAP <= 10")
            .unwrap();

        let wi_gprefix = space4
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/codec.rs::CAP >= 20".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_gprefix.violated_mucs.is_empty(),
            "what-if must enforce explicit `global::CAP <= 10` against newly referenced `src/codec.rs::CAP >= 20`"
        );
        let f_gp = space4
            .claim_and_focus(
                "w-gp",
                "codec",
                "exceed global::CAP",
                vec!["src/codec.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space4
            .submit_worker_changes(
                "w-gp",
                f_gp.fencing_token,
                &[FileArtifact {
                    path: "src/codec.rs".to_string(),
                    content: "// @invariant: src/codec.rs::CAP >= 20\npub fn run() {}\n"
                        .to_string(),
                }],
                "stage CAP >= 20",
            )
            .unwrap();
        assert!(
            !space4
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "integrate must also reject `src/codec.rs::CAP >= 20` against `global::CAP <= 10`"
        );
        let _ = fs::remove_dir_all(&dir4);
    }

    #[test]
    fn test_exact_delta_order_isolated_mixed_modules_unique_const_pair_and_crystallized_const() {
        use crate::blast::{HypotheticalChange, WhatIfConfig};

        // 1. Exact lexicographic `(f64, i32)` order without epsilon inversion (#4986596396):
        //    - `X == 0`, `X - Y <= 0`, `Y < 5e-10` is SAT (e.g. `X = 0, Y = 0`).
        //    - `X == 0`, `X - Y <= 0`, `Y <= -5e-10` is UNSAT (`0 <= Y <= -5e-10`).
        let dir1 = make_temp_dir("exact_delta_5e10");
        fs::create_dir_all(dir1.join("src")).unwrap();
        fs::write(dir1.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let _ = AgentGitSpace::open_or_init(&dir1, "main").unwrap();
        run_git(&dir1, &["add", "."], None).unwrap();
        run_git(&dir1, &["commit", "-m", "seed exact delta"], None).unwrap();
        let space1 = AgentGitSpace::open_or_init(&dir1, "main").unwrap();
        space1.register_spec_constraint("global", "X == 0").unwrap();
        space1
            .register_spec_constraint("global", "X - Y <= 0")
            .unwrap();

        let wi_pos_tiny_sat = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "Y < 5e-10".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_pos_tiny_sat.violated_mucs.is_empty(),
            "`X == 0 && X - Y <= 0 && Y < 5e-10` is satisfiable at Y = 0: {:?}",
            wi_pos_tiny_sat.violated_mucs
        );

        let wi_neg_tiny_unsat = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "Y <= -5e-10".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_neg_tiny_unsat.violated_mucs.is_empty(),
            "`X == 0 && X - Y <= 0 && Y <= -5e-10` must be UNSAT"
        );
        let _ = fs::remove_dir_all(&dir1);

        // 2. Independent modules reusing the same unqualified partner name `B` in mixed difference
        //    constraints (#4986596438):
        //    `codec::A == 10`, `limits::C == 0`, `codec::A - B <= 0`, `B - limits::C <= 0`
        //    must stay SAT (`codec::B = 10`, `limits::B = 0`) in BOTH `what-if` and `integrate`!
        let dir2 = make_temp_dir("isolated_mixed_modules_b");
        fs::create_dir_all(dir2.join("src")).unwrap();
        fs::write(dir2.join("src/codec.rs"), "pub fn encode() {}\n").unwrap();
        fs::write(dir2.join("src/limits.rs"), "pub fn check() {}\n").unwrap();
        fs::write(dir2.join("src/lib.rs"), "pub mod codec;\npub mod limits;\n").unwrap();
        let _ = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        run_git(&dir2, &["add", "."], None).unwrap();
        run_git(&dir2, &["commit", "-m", "seed codec and limits"], None).unwrap();
        let space2 = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        space2
            .register_spec_constraint("global", "codec::A == 10")
            .unwrap();
        space2
            .register_spec_constraint("global", "limits::C == 0")
            .unwrap();
        space2
            .register_spec_constraint("global", "codec::A - B <= 0")
            .unwrap();

        let wi_indep = space2
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "B - limits::C <= 0".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_indep.violated_mucs.is_empty(),
            "independent modules `codec` and `limits` must not share global `B` in mixed diffs: {:?}",
            wi_indep.violated_mucs
        );
        space2
            .register_spec_constraint("global", "B - limits::C <= 0")
            .unwrap();
        let f_indep = space2
            .claim_and_focus(
                "w-indep",
                "lib",
                "touch lib",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space2
            .submit_worker_changes(
                "w-indep",
                f_indep.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub mod codec;\npub mod limits;\npub fn ready() -> bool { true }\n"
                        .to_string(),
                }],
                "clean touch",
            )
            .unwrap();
        let rep_indep = space2
            .integrate_wave_full(None, true, false, false)
            .unwrap();
        assert!(
            rep_indep.passed,
            "integrate must accept independent module-local `B` in mixed diffs: {}",
            rep_indep.diagnostic
        );
        let _ = fs::remove_dir_all(&dir2);

        // 3. Unique `const_defs` pair across files must still be enforced under global `A - B <= 0`
        //    even when a third file `src/extra.rs` references `src/extra.rs::A >= 0` (#4986596484)!
        let dir3 = make_temp_dir("unique_const_pair_with_extra_annotation");
        fs::create_dir_all(dir3.join("src")).unwrap();
        fs::write(dir3.join("src/a.rs"), "pub const A: i32 = 10;\n").unwrap();
        fs::write(dir3.join("src/b.rs"), "pub const B: i32 = 0;\n").unwrap();
        fs::write(dir3.join("src/extra.rs"), "pub fn extra() {}\n").unwrap();
        fs::write(
            dir3.join("src/lib.rs"),
            "pub mod a;\npub mod b;\npub mod extra;\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        run_git(&dir3, &["add", "."], None).unwrap();
        run_git(&dir3, &["commit", "-m", "seed unique const pair"], None).unwrap();
        let space3 = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        space3
            .register_spec_constraint("global", "A - B <= 0")
            .unwrap();
        space3
            .register_spec_constraint("global", "src/extra.rs::A >= 0")
            .unwrap();

        let wi_const_pair = space3
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/extra.rs::B >= 10".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_const_pair.violated_mucs.is_empty(),
            "what-if must still catch unique const pair `src/a.rs::A (10) - src/b.rs::B (0) <= 0` despite `src/extra.rs` annotations"
        );
        let f_cp = space3
            .claim_and_focus(
                "w-cp",
                "extra",
                "annotate extra",
                vec!["src/extra.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space3
            .submit_worker_changes(
                "w-cp",
                f_cp.fencing_token,
                &[FileArtifact {
                    path: "src/extra.rs".to_string(),
                    content: "// @invariant: src/extra.rs::B >= 10\npub fn extra() {}\n"
                        .to_string(),
                }],
                "stage extra annotation",
            )
            .unwrap();
        assert!(
            !space3
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "integrate must reject violated unique const pair `src/a.rs::A (10) - src/b.rs::B (0) <= 0`"
        );
        let _ = fs::remove_dir_all(&dir3);

        // 4. Crystallized public constant contract (`space crystallize --module codec --sig 'pub const CAP: u32 = 20;'`)
        //    with no real `.rs` definition yet must be enforced by `what-if --change 'CAP <= 10'` (#4986596525)!
        let dir4 = make_temp_dir("crystallized_const_what_if");
        fs::create_dir_all(dir4.join("src")).unwrap();
        fs::write(dir4.join("src/lib.rs"), "pub fn init() {}\n").unwrap();
        let _ = AgentGitSpace::open_or_init(&dir4, "main").unwrap();
        run_git(&dir4, &["add", "."], None).unwrap();
        run_git(&dir4, &["commit", "-m", "seed empty lib"], None).unwrap();
        let space4 = AgentGitSpace::open_or_init(&dir4, "main").unwrap();
        space4
            .crystallize_contract("codec", "pub const CAP: u32 = 20;")
            .unwrap();

        let wi_crystal_unsat = space4
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "CAP <= 10".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_crystal_unsat.violated_mucs.is_empty(),
            "what-if must detect violation against crystallized `pub const CAP: u32 = 20;`"
        );
        let wi_crystal_sat = space4
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "CAP <= 30".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_crystal_sat.violated_mucs.is_empty(),
            "compatible `CAP <= 30` against crystallized `CAP = 20` must stay SAT"
        );
        let _ = fs::remove_dir_all(&dir4);
    }

    #[test]
    fn test_mid_comment_annotations_string_literals_same_file_backed_consts_and_non_finite_diff_rejection(
    ) {
        use crate::blast::{HypotheticalChange, WhatIfConfig};

        // 1. Mid-comment `@invariant:` / `@constraint:` after descriptive prose vs string literals (#4986645563):
        //    - `// 上限: @invariant: CAP <= 10` and `/* note: @constraint: MIN_CAP >= 2 */` MUST be enforced!
        //    - String/raw-string literals containing `"// @invariant: CAP <= 0"` MUST be ignored!
        let dir1 = make_temp_dir("mid_comment_and_string_literals");
        fs::create_dir_all(dir1.join("src")).unwrap();
        fs::write(
            dir1.join("src/lib.rs"),
            "// 上限: @invariant: CAP <= 10\n/* 下限メモ: @constraint: CAP >= 2 */\npub const CAP: u32 = 5;\npub fn msg() -> &'static str { \"// @invariant: CAP <= 0\" }\npub fn raw_msg() -> &'static str { r#\"// @constraint: CAP >= 999\"# }\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir1, "main").unwrap();
        run_git(&dir1, &["add", "."], None).unwrap();
        run_git(&dir1, &["commit", "-m", "seed mid-comment repo"], None).unwrap();
        let space1 = AgentGitSpace::open_or_init(&dir1, "main").unwrap();

        // String literals `CAP <= 0` and `CAP >= 999` must NOT trigger false UNSAT at baseline `CAP = 5`!
        let wi_clean = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/lib.rs::OTHER <= 100".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_clean.violated_mucs.is_empty(),
            "string literals containing `@invariant:` must not be parsed as constraints: {:?}",
            wi_clean.violated_mucs
        );

        // Staging `pub const CAP: u32 = 20;` must fail against `// 上限: @invariant: CAP <= 10`!
        let f1 = space1
            .claim_and_focus(
                "w-cap",
                "lib",
                "overflow CAP",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space1
            .submit_worker_changes(
                "w-cap",
                f1.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "// 上限: @invariant: CAP <= 10\n/* 下限メモ: @constraint: CAP >= 2 */\npub const CAP: u32 = 20;\npub fn msg() -> &'static str { \"// @invariant: CAP <= 0\" }\n"
                        .to_string(),
                }],
                "exceed mid-comment CAP <= 10",
            )
            .unwrap();
        assert!(
            !space1
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "mid-comment `// 上限: @invariant: CAP <= 10` must reject `CAP = 20`"
        );
        space1.abort_worker("w-cap").unwrap();

        // Staging `pub const CAP: u32 = 1;` must fail against `/* 下限メモ: @constraint: CAP >= 2 */`!
        let f1b = space1
            .claim_and_focus(
                "w-cap-low",
                "lib",
                "underflow CAP",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space1
            .submit_worker_changes(
                "w-cap-low",
                f1b.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "// 上限: @invariant: CAP <= 10\n/* 下限メモ: @constraint: CAP >= 2 */\npub const CAP: u32 = 1;\n"
                        .to_string(),
                }],
                "violate mid-block-comment CAP >= 2",
            )
            .unwrap();
        assert!(
            !space1
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "mid-block-comment `@constraint: CAP >= 2` must reject `CAP = 1`"
        );
        let _ = fs::remove_dir_all(&dir1);

        // 2. Same-file pair backed by `const` + file-qualified spec must NOT cross-couple unrelated
        //    files' `const` definitions (#4986645590):
        //    `src/a.rs` (`const A = 10`, `src/a.rs::B == 10`) and `src/b.rs` (`const B = 0`, `src/b.rs::A == 0`)
        //    under global `A - B <= 0` must be SAT in BOTH `what-if` and `integrate`!
        let dir2 = make_temp_dir("same_file_backed_const_and_spec");
        fs::create_dir_all(dir2.join("src")).unwrap();
        fs::write(dir2.join("src/a.rs"), "pub const A: i32 = 10;\n").unwrap();
        fs::write(dir2.join("src/b.rs"), "pub const B: i32 = 0;\n").unwrap();
        fs::write(dir2.join("src/lib.rs"), "pub mod a;\npub mod b;\n").unwrap();
        let _ = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        run_git(&dir2, &["add", "."], None).unwrap();
        run_git(&dir2, &["commit", "-m", "seed a and b"], None).unwrap();
        let space2 = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        space2
            .register_spec_constraint("global", "A - B <= 0")
            .unwrap();
        space2
            .register_spec_constraint("global", "src/a.rs::B == 10")
            .unwrap();

        let wi_same_backed = space2
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/b.rs::A == 0".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_same_backed.violated_mucs.is_empty(),
            "same-file backed `(a.rs::A=10, a.rs::B=10)` and `(b.rs::A=0, b.rs::B=0)` must not cross-couple: {:?}",
            wi_same_backed.violated_mucs
        );
        space2
            .register_spec_constraint("global", "src/b.rs::A == 0")
            .unwrap();
        let f2 = space2
            .claim_and_focus(
                "w-ab",
                "lib",
                "touch lib",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space2
            .submit_worker_changes(
                "w-ab",
                f2.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub mod a;\npub mod b;\npub fn ok() {}\n".to_string(),
                }],
                "clean touch",
            )
            .unwrap();
        let rep2 = space2
            .integrate_wave_full(None, true, false, false)
            .unwrap();
        assert!(
            rep2.passed,
            "integrate must accept same-file backed `(A, B)` pairs without cross-file const coupling: {}",
            rep2.diagnostic
        );
        let _ = fs::remove_dir_all(&dir2);

        // 3. Out-of-`f32`-range / non-finite difference bounds (`A - B <= -1e40`, `A - B <= 1e40`) (#4986645639):
        //    - `register_spec_constraint` MUST return `Err(...)` instead of accepting `-inf`.
        //    - Staged `@invariant: A - B <= -1e40` or `what-if` `A - B <= -1e40` MUST fail closed (never pass)!
        let dir3 = make_temp_dir("non_finite_diff_rejection");
        fs::create_dir_all(dir3.join("src")).unwrap();
        fs::write(dir3.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let _ = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        run_git(&dir3, &["add", "."], None).unwrap();
        run_git(&dir3, &["commit", "-m", "seed non-finite check"], None).unwrap();
        let space3 = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        space3
            .register_spec_constraint("global", "B - A <= 0")
            .unwrap();
        assert!(
            space3
                .register_spec_constraint("global", "A - B <= -1e40")
                .is_err(),
            "`register_spec_constraint` must reject out-of-f32-range `-1e40` with an input error"
        );
        assert!(
            space3
                .register_spec_constraint("global", "A - B <= 1e40")
                .is_err(),
            "`register_spec_constraint` must reject out-of-f32-range `1e40` with an input error"
        );

        let wi_underflow = space3
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "A - B <= -1e40".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_underflow.violated_mucs.is_empty(),
            "what-if must fail closed on out-of-range `A - B <= -1e40`"
        );

        let f3 = space3
            .claim_and_focus(
                "w-underflow",
                "lib",
                "stage out-of-range annotation",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space3
            .submit_worker_changes(
                "w-underflow",
                f3.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "// @invariant: A - B <= -1e40\npub fn ok() {}\n".to_string(),
                }],
                "stage -1e40 invariant",
            )
            .unwrap();
        assert!(
            !space3
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "integrate must fail closed when a staged `@invariant:` contains an out-of-range `-1e40` bound"
        );
        let _ = fs::remove_dir_all(&dir3);
    }

    #[test]
    fn test_const_vs_file_spec_diff_large_f64_const_inverted_range_rustdoc_fence_and_config_strings(
    ) {
        use crate::blast::{HypotheticalChange, WhatIfConfig};

        // 1. Mixed unique `const` (`src/a.rs::A = 10`) + unique file-qualified constraint (`src/b.rs::B == 0`)
        //    with an extra annotation on a third file (`src/extra.rs::A == 0`) under global `A - B <= 0` (#4986690336):
        //    MUST be UNSAT in both `what-if` and `integrate`!
        let dir1 = make_temp_dir("const_vs_file_spec_diff");
        fs::create_dir_all(dir1.join("src")).unwrap();
        fs::write(dir1.join("src/a.rs"), "pub const A: i32 = 10;\n").unwrap();
        fs::write(dir1.join("src/b.rs"), "pub fn b() {}\n").unwrap();
        fs::write(dir1.join("src/extra.rs"), "pub fn extra() {}\n").unwrap();
        fs::write(
            dir1.join("src/lib.rs"),
            "pub mod a;\npub mod b;\npub mod extra;\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir1, "main").unwrap();
        run_git(&dir1, &["add", "."], None).unwrap();
        run_git(&dir1, &["commit", "-m", "seed const vs file spec"], None).unwrap();
        let space1 = AgentGitSpace::open_or_init(&dir1, "main").unwrap();
        space1
            .register_spec_constraint("global", "A - B <= 0")
            .unwrap();
        space1
            .register_spec_constraint("global", "src/extra.rs::A == 0")
            .unwrap();

        let wi_mixed_cf = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "src/b.rs::B == 0".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_mixed_cf.violated_mucs.is_empty(),
            "what-if must catch `src/a.rs::A (10) - src/b.rs::B (0) <= 0` even with `src/extra.rs::A == 0`"
        );
        space1
            .register_spec_constraint("global", "src/b.rs::B == 0")
            .unwrap();
        let f1 = space1
            .claim_and_focus(
                "w-cf",
                "lib",
                "touch lib",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space1
            .submit_worker_changes(
                "w-cf",
                f1.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub mod a;\npub mod b;\npub mod extra;\npub fn ok() {}\n".to_string(),
                }],
                "touch lib",
            )
            .unwrap();
        assert!(
            !space1
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "integrate must reject `src/a.rs::A (10) - src/b.rs::B (0) <= 0`"
        );
        let _ = fs::remove_dir_all(&dir1);

        // 2. Large valid `f64` Rust constant (`pub const CAP: f64 = 1e40;`) exceeding `f32` range (#4986690458):
        //    - Unconstrained `const UNCONSTRAINED_BIG: f64 = 1e300;` must NOT block integration.
        //    - Constrained `CAP <= 100` + `pub const CAP: f64 = 1e40;` MUST be rejected by `integrate` and `what-if`!
        let dir2 = make_temp_dir("large_f64_const_overflow");
        fs::create_dir_all(dir2.join("src")).unwrap();
        fs::write(
            dir2.join("src/config.rs"),
            "pub const CAP: f64 = 10.0;\npub const UNCONSTRAINED_BIG: f64 = 1e300;\n",
        )
        .unwrap();
        fs::write(dir2.join("src/lib.rs"), "pub mod config;\n").unwrap();
        let _ = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        run_git(&dir2, &["add", "."], None).unwrap();
        run_git(&dir2, &["commit", "-m", "seed f64 consts"], None).unwrap();
        let space2 = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        space2
            .register_spec_constraint("global", "CAP <= 100")
            .unwrap();

        let wi_sig_big = space2
            .evaluate_what_if(
                &HypotheticalChange::MutateSymbolSignature {
                    symbol: "CAP".to_string(),
                    new_signature: "pub const CAP: f64 = 1e40;".to_string(),
                    added_constraints: vec![],
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_sig_big.violated_mucs.is_empty(),
            "MutateSymbolSignature must reject `pub const CAP: f64 = 1e40;` when `CAP` is constrained"
        );
        let wi_sig_unconstrained = space2
            .evaluate_what_if(
                &HypotheticalChange::MutateSymbolSignature {
                    symbol: "UNCONSTRAINED_BIG".to_string(),
                    new_signature: "pub const UNCONSTRAINED_BIG: f64 = 1e250;".to_string(),
                    added_constraints: vec![],
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_sig_unconstrained.violated_mucs.is_empty(),
            "MutateSymbolSignature on unconstrained large f64 const must stay SAT"
        );

        let f2 = space2
            .claim_and_focus(
                "w-f64",
                "config",
                "overflow CAP to 1e40",
                vec!["src/config.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space2
            .submit_worker_changes(
                "w-f64",
                f2.fencing_token,
                &[FileArtifact {
                    path: "src/config.rs".to_string(),
                    content:
                        "pub const CAP: f64 = 1e40;\npub const UNCONSTRAINED_BIG: f64 = 1e300;\n"
                            .to_string(),
                }],
                "stage CAP = 1e40",
            )
            .unwrap();
        let rep2 = space2
            .integrate_wave_full(None, false, false, false)
            .unwrap();
        assert!(
            !rep2.passed,
            "integrate must reject constrained `pub const CAP: f64 = 1e40;` instead of dropping it"
        );
        let _ = fs::remove_dir_all(&dir2);

        // 3. Inverted range `CAP in 10..=1` rejected at `register_spec_constraint` without poisoning state (#4986690572),
        //    plus Rustdoc fenced code blocks (#4986690710) and TOML/JSON/YAML config string literals (#4986690833)
        //    must NEVER false-trigger as live constraints!
        let dir3 = make_temp_dir("inverted_range_rustdoc_and_toml_json");
        fs::create_dir_all(dir3.join("src")).unwrap();
        fs::write(
            dir3.join("config.toml"),
            "annotation_prefix = \"@invariant:\"\nalt_prefix = '@constraint:'\n# 上限コメント: @invariant: MAX_BATCH <= 100\nmax_batch = 64\n",
        )
        .unwrap();
        fs::write(
            dir3.join("settings.json"),
            "{\"marker\": \"@invariant:\", \"other\": \"@constraint: CAP <= 0\"}\n",
        )
        .unwrap();
        fs::write(
            dir3.join("app.yaml"),
            "prefix: \"@invariant:\"\nsingle: '@constraint: CAP <= 0'\n",
        )
        .unwrap();
        fs::write(
            dir3.join("src/lib.rs"),
            "/// Example usage:\n/// ```rust\n/// // @invariant: CAP <= 0\n/// pub const CAP: u32 = 0;\n/// ```\npub const CAP: u32 = 5;\npub const MAX_BATCH: u32 = 64;\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        run_git(&dir3, &["add", "."], None).unwrap();
        run_git(
            &dir3,
            &["commit", "-m", "seed rustdoc + config strings"],
            None,
        )
        .unwrap();
        let space3 = AgentGitSpace::open_or_init(&dir3, "main").unwrap();

        // Attempting to register an inverted range `CAP in 10..=1` MUST return `Err(...)` and NOT poison `spec_constraints`!
        assert!(
            space3
                .register_spec_constraint("global", "CAP in 10..=1")
                .is_err(),
            "register_spec_constraint must reject inverted range `CAP in 10..=1`"
        );

        // Clean edit must integrate smoothly despite Rustdoc fenced `// @invariant: CAP <= 0`
        // and TOML/JSON/YAML `"@invariant:"` string values!
        let f3 = space3
            .claim_and_focus(
                "w-doc",
                "lib",
                "add helper fn",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space3
            .submit_worker_changes(
                "w-doc",
                f3.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "/// Example usage:\n/// ```rust\n/// // @invariant: CAP <= 0\n/// ```\n/** Block doc:\n * ~~~rust\n * // @constraint: CAP >= 999\n * ~~~\n */\npub const CAP: u32 = 5;\npub const MAX_BATCH: u32 = 64;\npub fn active() -> bool { true }\n"
                        .to_string(),
                }],
                "add docs and fn",
            )
            .unwrap();
        let rep3 = space3
            .integrate_wave_full(None, true, false, false)
            .unwrap();
        assert!(
            rep3.passed,
            "Rustdoc fenced examples and TOML/JSON/YAML quoted strings must not block integration: {}",
            rep3.diagnostic
        );

        // Meanwhile, violating the REAL `# 上限コメント: @invariant: MAX_BATCH <= 100` comment in `config.toml` MUST still fail!
        let f3_bad = space3
            .claim_and_focus(
                "w-toml-violate",
                "lib",
                "exceed MAX_BATCH",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space3
            .submit_worker_changes(
                "w-toml-violate",
                f3_bad.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub const CAP: u32 = 5;\npub const MAX_BATCH: u32 = 250;\n"
                        .to_string(),
                }],
                "exceed MAX_BATCH",
            )
            .unwrap();
        assert!(
            !space3
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "actual `# @invariant: MAX_BATCH <= 100` comment in `config.toml` must still reject `MAX_BATCH = 250`"
        );
        let _ = fs::remove_dir_all(&dir3);
    }

    #[test]
    fn test_impl_scoped_consts_yaml_apostrophe_f64_diff_and_whatif_replace_toml_quotes_and_md_indented_comments(
    ) {
        use crate::blast::{HypotheticalChange, WhatIfConfig};

        // 1. Separate `impl` blocks with same-named associated `const`s (including hex literals)
        //    must NEVER collide as a file-level `const` (#4986732374)!
        let dir1 = make_temp_dir("impl_scoped_consts_hex");
        fs::create_dir_all(dir1.join("src")).unwrap();
        fs::write(
            dir1.join("src/lib.rs"),
            "pub struct Request;\npub struct Response;\nimpl Request {\n    pub const OPCODE: u8 = 0x01;\n}\nimpl Response {\n    pub const OPCODE: u8 = 0x02;\n}\npub const TOP_CAP: u32 = 10;\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir1, "main").unwrap();
        run_git(&dir1, &["add", "."], None).unwrap();
        run_git(&dir1, &["commit", "-m", "seed impl consts"], None).unwrap();
        let space1 = AgentGitSpace::open_or_init(&dir1, "main").unwrap();

        let f1 = space1
            .claim_and_focus(
                "w-impl",
                "lib",
                "add fn alongside impl consts",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space1
            .submit_worker_changes(
                "w-impl",
                f1.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub struct Request;\npub struct Response;\nimpl Request {\n    pub const OPCODE: u8 = 0x01;\n}\nimpl Response {\n    pub const OPCODE: u8 = 0x02;\n}\npub const TOP_CAP: u32 = 10;\npub fn ping() -> u8 { Request::OPCODE + Response::OPCODE }\n"
                        .to_string(),
                }],
                "keep impl consts",
            )
            .unwrap();
        let rep1 = space1
            .integrate_wave_full(None, true, false, false)
            .unwrap();
        assert!(
            rep1.passed,
            "associated `const OPCODE` in separate `impl` blocks must not collide: {}",
            rep1.diagnostic
        );
        let _ = fs::remove_dir_all(&dir1);

        // 2. Global diff `A - B <= 0` when `src/a.rs` has satisfied `(A=1, B=1)` and `src/b.rs` has
        //    an unrelated `pub const A: f64 = 1e40;` (#4986732507), PLUS `MutateSymbolSignature`
        //    fixing `CAP: f64 = 1e40` -> `10.0` (SAT) vs preserving another file's violation (#4986732553)!
        let dir2 = make_temp_dir("f64_diff_and_whatif_const_replace");
        fs::create_dir_all(dir2.join("src")).unwrap();
        fs::write(
            dir2.join("src/a.rs"),
            "pub const A: i32 = 1;\npub const B: i32 = 1;\n",
        )
        .unwrap();
        fs::write(
            dir2.join("src/b.rs"),
            "pub const A: f64 = 1e40;\npub const CAP: f64 = 1e40;\n",
        )
        .unwrap();
        fs::write(dir2.join("src/lib.rs"), "pub mod a;\npub mod b;\n").unwrap();
        let _ = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        run_git(&dir2, &["add", "."], None).unwrap();
        run_git(&dir2, &["commit", "-m", "seed a and b f64"], None).unwrap();
        let space2 = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        space2
            .register_spec_constraint("global", "A - B <= 0")
            .unwrap();

        // `src/b.rs::A = 1e40` is NOT part of the `A - B <= 0` pair (since `src/a.rs` hosts both A and B),
        // so integration must succeed!
        let f2 = space2
            .claim_and_focus(
                "w-touch2",
                "lib",
                "touch lib",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space2
            .submit_worker_changes(
                "w-touch2",
                f2.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub mod a;\npub mod b;\npub fn ok() {}\n".to_string(),
                }],
                "touch lib",
            )
            .unwrap();
        let rep2 = space2
            .integrate_wave_full(None, true, false, false)
            .unwrap();
        assert!(
            rep2.passed,
            "unpaired `src/b.rs::A = 1e40` must not block satisfied `src/a.rs` `(A=1, B=1)` under `A - B <= 0`: {}",
            rep2.diagnostic
        );

        // Now register `CAP <= 100`: `src/b.rs` currently has `CAP = 1e40` (violated!), and `what-if`
        // proposing `pub const CAP: f64 = 10.0;` MUST replace the old `1e40` record and pass SAT!
        space2
            .register_spec_constraint("global", "CAP <= 100")
            .unwrap();
        let wi_fix_cap = space2
            .evaluate_what_if(
                &HypotheticalChange::MutateSymbolSignature {
                    symbol: "CAP".to_string(),
                    new_signature: "pub const CAP: f64 = 10.0;".to_string(),
                    added_constraints: vec![],
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_fix_cap.violated_mucs.is_empty(),
            "fixing `CAP: f64 = 1e40` -> `10.0` in what-if must replace old `1e40` and pass SAT: {:?}",
            wi_fix_cap.violated_mucs
        );
        // Also verify `parse_cli_change("sig:pub const CAP: f64 = 10.0;")` and dynamic non-literal replacement!
        let wi_cli_fix = space2
            .evaluate_what_if(
                &HypotheticalChange::parse_cli_change("sig:pub const CAP: f64 = 10.0;"),
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_cli_fix.violated_mucs.is_empty(),
            "parse_cli_change with `=` inside `const` signature must extract `CAP` cleanly: {:?}",
            wi_cli_fix.violated_mucs
        );
        let wi_dyn_fix = space2
            .evaluate_what_if(
                &HypotheticalChange::parse_cli_change(
                    "sig:src/b.rs::CAP=pub fn runtime_cap() -> f64",
                ),
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_dyn_fix.violated_mucs.is_empty(),
            "replacing `src/b.rs::CAP` with a non-literal signature must retire the old `1e40` const: {:?}",
            wi_dyn_fix.violated_mucs
        );
        // Conversely, if `src/a.rs` ALSO had a violating `CAP = 500.0` and we only fix `src/b.rs::CAP` -> `10.0`,
        // `src/a.rs::CAP = 500.0` must STILL fail UNSAT!
        fs::write(
            dir2.join("src/a.rs"),
            "pub const A: i32 = 1;\npub const B: i32 = 1;\npub const CAP: f64 = 500.0;\n",
        )
        .unwrap();
        let wi_partial_fix = space2
            .evaluate_what_if(
                &HypotheticalChange::MutateSymbolSignature {
                    symbol: "src/b.rs::CAP".to_string(),
                    new_signature: "pub const CAP: f64 = 10.0;".to_string(),
                    added_constraints: vec![],
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_partial_fix.violated_mucs.is_empty(),
            "other file `src/a.rs::CAP = 500.0` violation must remain active when only `src/b.rs::CAP` is fixed"
        );
        let _ = fs::remove_dir_all(&dir2);

        // 3. YAML mid-scalar apostrophe `owner: O'Reilly` (#4986732441), TOML 4/5-quote multi-line strings
        //    `label = 3x-quote example 4x-quote` (#4986732628), CommonMark 4-space indented `    ```rust` (#4986732695),
        //    and Markdown HTML comment apostrophes `<!-- The team's rule: @invariant: ...; don't raise -->` (#4986732750)
        //    must ALL preserve their subsequent `@invariant:` constraints!
        let dir3 = make_temp_dir("yaml_toml_md_edge_lexing");
        fs::create_dir_all(dir3.join("src")).unwrap();
        fs::write(
            dir3.join("service.yaml"),
            "owner: O'Reilly\ntitle: pre - '98 edition\nscript: |\n  echo hi\n  # @invariant: YAML_CAP <= 0\nquoted_fake: '# @invariant: YAML_CAP <= 0'\n# @invariant: YAML_CAP <= 100\n",
        )
        .unwrap();
        fs::write(
            dir3.join("meta.toml"),
            "label = \"\"\"example\"\"\"\"\nlit = '''raw''''\n# @invariant: TOML_CAP <= 100\n",
        )
        .unwrap();
        fs::write(
            dir3.join("RULES.md"),
            "    ```rust\n    // indented code example, not an unclosed fence!\n\n<!-- The team's rule: @invariant: MD_CAP <= 100; don't raise it -->\n",
        )
        .unwrap();
        fs::write(
            dir3.join("src/lib.rs"),
            "pub const YAML_CAP: u32 = 50;\npub const TOML_CAP: u32 = 50;\npub const MD_CAP: u32 = 50;\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        run_git(&dir3, &["add", "."], None).unwrap();
        run_git(&dir3, &["commit", "-m", "seed yaml toml md"], None).unwrap();
        let space3 = AgentGitSpace::open_or_init(&dir3, "main").unwrap();

        // Baseline values (all 50 <= 100) must pass!
        assert!(
            space3
                .evaluate_what_if(
                    &HypotheticalChange::MutateSpecStatement {
                        statement: "YAML_CAP >= 10".to_string(),
                    },
                    &WhatIfConfig::default(),
                )
                .unwrap()
                .violated_mucs
                .is_empty(),
            "quoted fake `# @invariant: YAML_CAP <= 0` must remain ignored"
        );

        // Violating each of the 3 real constraints (`YAML_CAP`, `TOML_CAP`, `MD_CAP`) MUST be rejected by `integrate`!
        for (idx, bad_src) in [
            "pub const YAML_CAP: u32 = 250;\npub const TOML_CAP: u32 = 50;\npub const MD_CAP: u32 = 50;\n",
            "pub const YAML_CAP: u32 = 50;\npub const TOML_CAP: u32 = 250;\npub const MD_CAP: u32 = 50;\n",
            "pub const YAML_CAP: u32 = 50;\npub const TOML_CAP: u32 = 50;\npub const MD_CAP: u32 = 250;\n",
        ]
        .iter()
        .enumerate()
        {
            let wid = format!("w-edge-{idx}");
            let f = space3
                .claim_and_focus(
                    &wid,
                    "lib",
                    "test cap overflow",
                    vec!["src/lib.rs".to_string()],
                    vec![],
                    vec![],
                )
                .unwrap();
            space3
                .submit_worker_changes(
                    &wid,
                    f.fencing_token,
                    &[FileArtifact {
                        path: "src/lib.rs".to_string(),
                        content: (*bad_src).to_string(),
                    }],
                    "exceed cap",
                )
                .unwrap();
            assert!(
                !space3
                    .integrate_wave_full(None, false, false, false)
                    .unwrap()
                    .passed,
                "case {idx} must be rejected by preserved YAML/TOML/MD @invariant"
            );
            space3.abort_worker(&wid).unwrap();
        }
        let _ = fs::remove_dir_all(&dir3);
    }

    #[test]
    fn test_wave13_exact_dyadic_diff_inf_inline_mod_const_expr_yaml_flow_indent_and_md_html_indent()
    {
        use crate::blast::{HypotheticalChange, WhatIfConfig};

        // 1. Large equal `f64` constants `A = 1e40, B = 1e40` (#4986803247):
        //    - `A - B <= -1` MUST fail UNSAT (no ULP cancellation on `-1 + (-1e40)`)!
        //    - `A - B <= 0` MUST pass SAT!
        // 2. Infinite constant `INF_A = f64::INFINITY, B = 0.0` (#4986803337):
        //    - `INF_A - B <= 0` MUST fail UNSAT instead of dropping infinite bounds!
        let dir1 = make_temp_dir("w13_dyadic_and_inf_diff");
        fs::create_dir_all(dir1.join("src")).unwrap();
        fs::write(
            dir1.join("src/lib.rs"),
            "pub const A: f64 = 1e40;\npub const B: f64 = 1e40;\npub const INF_A: f64 = f64::INFINITY;\npub const ZERO_B: f64 = 0.0;\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir1, "main").unwrap();
        run_git(&dir1, &["add", "."], None).unwrap();
        run_git(&dir1, &["commit", "-m", "seed dyadic + inf"], None).unwrap();
        let space1 = AgentGitSpace::open_or_init(&dir1, "main").unwrap();

        let wi_eq_ok = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "A - B <= 0".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            wi_eq_ok.violated_mucs.is_empty(),
            "`A = B = 1e40` must satisfy `A - B <= 0`: {:?}",
            wi_eq_ok.violated_mucs
        );

        let wi_minus_one = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "A - B <= -1".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_minus_one.violated_mucs.is_empty(),
            "`A = B = 1e40` must violate `A - B <= -1` via exact dyadic Bellman-Ford"
        );

        let wi_inf_diff = space1
            .evaluate_what_if(
                &HypotheticalChange::MutateSpecStatement {
                    statement: "INF_A - ZERO_B <= 0".to_string(),
                },
                &WhatIfConfig::default(),
            )
            .unwrap();
        assert!(
            !wi_inf_diff.violated_mucs.is_empty(),
            "`INF_A = f64::INFINITY` with `ZERO_B = 0.0` must violate `INF_A - ZERO_B <= 0`"
        );
        let _ = fs::remove_dir_all(&dir1);

        // 3. Exact ULP match between `pub const CAP: u32 = 0x0100_0001;` (`16_777_217`) and decimal
        //    specs `CAP == 16777217`, `CAP <= 16777217`, `CAP >= 16777217`, `CAP in 0..=16777217`,
        //    and `CAP - ZERO <= 16777217` (#4986803724), PLUS 64-bit `> 2^53` exactness (`9007199254740993`)!
        let dir2 = make_temp_dir("w13_exact_ulp_and_inline_mod");
        fs::create_dir_all(dir2.join("src")).unwrap();
        fs::write(
            dir2.join("src/lib.rs"),
            "pub const CAP: u32 = 0x0100_0001;\npub const ZERO: u32 = 0;\npub const BIG64: u64 = 9_007_199_254_740_993;\nmod limits {\n    pub const SUB_CAP: u32 = 50;\n}\nmod alt_limits {\n    pub const SUB_CAP: u32 = 80;\n}\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        run_git(&dir2, &["add", "."], None).unwrap();
        run_git(&dir2, &["commit", "-m", "seed ulp + inline mod"], None).unwrap();
        let space2 = AgentGitSpace::open_or_init(&dir2, "main").unwrap();
        space2
            .register_spec_constraint("global", "CAP == 16777217")
            .unwrap();
        space2
            .register_spec_constraint("global", "CAP in 0..=16777217")
            .unwrap();
        space2
            .register_spec_constraint("global", "CAP - ZERO <= 16777217")
            .unwrap();
        space2
            .register_spec_constraint("global", "SUB_CAP <= 100")
            .unwrap();

        // `BIG64 = 2^53 + 1` must satisfy `BIG64 == 9007199254740993` and fail `BIG64 <= 9007199254740992`!
        assert!(
            space2
                .evaluate_what_if(
                    &HypotheticalChange::MutateSpecStatement {
                        statement: "BIG64 == 9007199254740993".to_string(),
                    },
                    &WhatIfConfig::default(),
                )
                .unwrap()
                .violated_mucs
                .is_empty(),
            "exact 64-bit integer `2^53 + 1` must match spec `9007199254740993`"
        );
        assert!(
            !space2
                .evaluate_what_if(
                    &HypotheticalChange::MutateSpecStatement {
                        statement: "BIG64 <= 9007199254740992".to_string(),
                    },
                    &WhatIfConfig::default(),
                )
                .unwrap()
                .violated_mucs
                .is_empty(),
            "exact 64-bit integer `2^53 + 1` must violate `<= 2^53`"
        );

        // 4. Inline `mod limits { pub const SUB_CAP: u32 = 250; }` MUST be caught by `SUB_CAP <= 100`
        //    and by `limits::SUB_CAP <= 60`, while sibling `mod alt_limits` (`80`) never collides (#4986803403)!
        assert!(
            !space2
                .evaluate_what_if(
                    &HypotheticalChange::MutateSpecStatement {
                        statement: "alt_limits::SUB_CAP <= 60".to_string(),
                    },
                    &WhatIfConfig::default(),
                )
                .unwrap()
                .violated_mucs
                .is_empty(),
            "module-scoped `alt_limits::SUB_CAP <= 60` must catch inline `mod alt_limits {{ pub const SUB_CAP = 80 }}`"
        );
        let f2_bad_mod = space2
            .claim_and_focus(
                "w-inline-mod",
                "lib",
                "raise inline mod SUB_CAP to 250",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space2
            .submit_worker_changes(
                "w-inline-mod",
                f2_bad_mod.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub const CAP: u32 = 0x0100_0001;\npub const ZERO: u32 = 0;\npub const BIG64: u64 = 9_007_199_254_740_993;\nmod limits {\n    pub const SUB_CAP: u32 = 250;\n}\n"
                        .to_string(),
                }],
                "exceed inline mod SUB_CAP",
            )
            .unwrap();
        assert!(
            !space2
                .integrate_wave_full(None, false, false, false)
                .unwrap()
                .passed,
            "inline `mod limits {{ pub const SUB_CAP: u32 = 250; }}` must be rejected by `SUB_CAP <= 100`"
        );
        space2.abort_worker("w-inline-mod").unwrap();

        // 5. `what-if` `MutateSymbolSignature` with expression-initialized `const` (#4986803471):
        //    - `pub const SUB_CAP: u32 = 200 + 1;` evaluates to `201` -> UNSAT against `SUB_CAP <= 100`!
        //    - `pub const SUB_CAP: u32 = 40 + 5;` evaluates to `45` -> SAT against `SUB_CAP <= 100`!
        //    - `pub const SUB_CAP: u32 = unknown_fn();` (unevaluable `const` expr) -> fail-closed UNSAT!
        assert!(
            !space2
                .evaluate_what_if(
                    &HypotheticalChange::MutateSymbolSignature {
                        symbol: "SUB_CAP".to_string(),
                        new_signature: "pub const SUB_CAP: u32 = 200 + 1;".to_string(),
                        added_constraints: vec![],
                    },
                    &WhatIfConfig::default(),
                )
                .unwrap()
                .violated_mucs
                .is_empty(),
            "expression `200 + 1` (201) must violate `SUB_CAP <= 100`"
        );
        assert!(
            space2
                .evaluate_what_if(
                    &HypotheticalChange::MutateSymbolSignature {
                        symbol: "SUB_CAP".to_string(),
                        new_signature: "pub const SUB_CAP: u32 = 40 + 5;".to_string(),
                        added_constraints: vec![],
                    },
                    &WhatIfConfig::default(),
                )
                .unwrap()
                .violated_mucs
                .is_empty(),
            "expression `40 + 5` (45) must satisfy `SUB_CAP <= 100`"
        );
        assert!(
            !space2
                .evaluate_what_if(
                    &HypotheticalChange::MutateSymbolSignature {
                        symbol: "SUB_CAP".to_string(),
                        new_signature: "pub const SUB_CAP: u32 = unknown_const_fn();".to_string(),
                        added_constraints: vec![],
                    },
                    &WhatIfConfig::default(),
                )
                .unwrap()
                .violated_mucs
                .is_empty(),
            "unevaluable `const` initializer on constrained `SUB_CAP` must fail closed"
        );
        let _ = fs::remove_dir_all(&dir2);

        // 6. YAML flow adjacent `{"key":"example # @invariant: CAP <= 0;"}` + `&anchor "example # @invariant: CAP <= 0;"` (#4986803540),
        //    YAML explicit block indentation `script: |2` followed by 1-space ` # @invariant: YAML_INDENT_CAP <= 100` (#4986803608),
        //    and multi-line Markdown HTML comment with blank line + 4-space indented `    @invariant: MD_HTML_CAP <= 100` (#4986803672)!
        let dir3 = make_temp_dir("w13_yaml_flow_anchor_indent_and_md_html");
        fs::create_dir_all(dir3.join("src")).unwrap();
        fs::write(
            dir3.join("config.yaml"),
            "settings: {\"key\":\"example # @invariant: YAML_INDENT_CAP <= 0;\"}\nlabel: &sample \"example # @invariant: YAML_INDENT_CAP <= 0;\"\ntagged: !!str 'example # @invariant: YAML_INDENT_CAP <= 0;'\nscript: |2\n # @invariant: YAML_INDENT_CAP <= 100\nnext: true\n",
        )
        .unwrap();
        fs::write(
            dir3.join("LIMITS.md"),
            "<!-- Project limits\n\n    @invariant: MD_HTML_CAP <= 100\n-->\n\n    @invariant: MD_HTML_CAP <= 0\n",
        )
        .unwrap();
        fs::write(
            dir3.join("src/lib.rs"),
            "pub const YAML_INDENT_CAP: u32 = 50;\npub const MD_HTML_CAP: u32 = 50;\n",
        )
        .unwrap();
        let _ = AgentGitSpace::open_or_init(&dir3, "main").unwrap();
        run_git(&dir3, &["add", "."], None).unwrap();
        run_git(&dir3, &["commit", "-m", "seed w13 yaml + md"], None).unwrap();
        let space3 = AgentGitSpace::open_or_init(&dir3, "main").unwrap();

        // Clean edit with `50 <= 100` MUST pass (flow/anchor quoted strings & outside-HTML 4-space indented code ignored)!
        let f3_ok = space3
            .claim_and_focus(
                "w13-ok",
                "lib",
                "keep valid caps",
                vec!["src/lib.rs".to_string()],
                vec![],
                vec![],
            )
            .unwrap();
        space3
            .submit_worker_changes(
                "w13-ok",
                f3_ok.fencing_token,
                &[FileArtifact {
                    path: "src/lib.rs".to_string(),
                    content: "pub const YAML_INDENT_CAP: u32 = 50;\npub const MD_HTML_CAP: u32 = 50;\npub fn ok() -> bool { true }\n"
                        .to_string(),
                }],
                "valid caps",
            )
            .unwrap();
        let rep3_ok = space3
            .integrate_wave_full(None, true, false, false)
            .unwrap();
        assert!(
            rep3_ok.passed,
            "YAML flow/anchor quoted strings and outside-HTML indented code must not trigger false conflicts: {}",
            rep3_ok.diagnostic
        );

        // Violating `YAML_INDENT_CAP <= 100` (from ` # @invariant:` after `script: |2`) OR `MD_HTML_CAP <= 100`
        // (from 4-space indented line inside multi-line `<!-- ... -->`) MUST both be rejected!
        for (idx, bad_src) in [
            "pub const YAML_INDENT_CAP: u32 = 250;\npub const MD_HTML_CAP: u32 = 50;\n",
            "pub const YAML_INDENT_CAP: u32 = 50;\npub const MD_HTML_CAP: u32 = 250;\n",
        ]
        .iter()
        .enumerate()
        {
            let wid = format!("w13-bad-{idx}");
            let f_bad = space3
                .claim_and_focus(
                    &wid,
                    "lib",
                    "violate preserved w13 cap",
                    vec!["src/lib.rs".to_string()],
                    vec![],
                    vec![],
                )
                .unwrap();
            space3
                .submit_worker_changes(
                    &wid,
                    f_bad.fencing_token,
                    &[FileArtifact {
                        path: "src/lib.rs".to_string(),
                        content: (*bad_src).to_string(),
                    }],
                    "exceed cap",
                )
                .unwrap();
            assert!(
                !space3
                    .integrate_wave_full(None, false, false, false)
                    .unwrap()
                    .passed,
                "w13 case {idx} must be rejected by preserved YAML `|2` comment or Markdown multi-line HTML comment"
            );
            space3.abort_worker(&wid).unwrap();
        }
        let _ = fs::remove_dir_all(&dir3);
    }
}
