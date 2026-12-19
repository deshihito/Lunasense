# Lunasense v0.5.0 Architecture & Integration Specification

**Babelea Fusion Edition: `MTP × Lunasense` Healed Lookahead Tree Grafting, `25,000B` Contract Bitmask DFA, and `< 150 µs` Counterfactual What-If Blast-Radius Gate**

- **Status**: Implemented & Verified in `v0.5.0` (`22/22` E2E suites + Ring-1 FFI green)
- **Target Crate**: `lunasense` (`edition = "2021"`, `rust-version = "1.80"`)
- **Companion Japanese Specification**: [`docs/SPEC_V0_5_0.ja.md`](./SPEC_V0_5_0.ja.md)

---

## 1. Scope & Non-Negotiable Invariants

Lunasense `v0.4.0` unifies three client-side acceleration layers—Epistemic Push-MTP (`u24` Reversed-Context Suffix Index + 1-Token BPE Subword Boundary Healing + `G4` Safety Gate), Stigmergic Epistemic Swarm (`StigmergicBlackboard` + ACO Pheromones + Honeybee Quorum), and AgentGit Native Shared Space (`AgentGitSpace` + 9-tool MCP Server)—primarily targeting black-box cloud LLM prompts and Git object-store coordination.

Lunasense `v0.5.0` fuses three deterministic subsystems excavated from `Babelea` (`v0.4.0`–`v0.6.0`) directly around `StigmergicBlackboard`:

1. **`MTP × Lunasense` Healed Lookahead Tree Grafting (`src/bvocab.rs`, `src/graft.rs`)**: Grafts short-horizon neural Multi-Token Prediction (`1..=4` lookahead tokens) onto Lunasense's bi-temporal, BPE-healed `u24` suffix continuations to emit a single topologically ordered `<= 128`-node `GraftedDraftTree` and `128`-bit causal tree-attention mask in `< 20 µs`.
2. **Contract-Driven `25,000`-Byte Allowed-Vocab Bitmask DFA (`src/dfa.rs`)**: Compiles active `AgentFocusPacket` contracts (`owned_contracts` + `1`-hop `neighbor_contracts`) and ACO repellent anti-pheromone tables into a `200,000`-token bitmask (`[u64; 3125]` = `25,000` bytes) evaluated in `< 15 µs` with `0` heap allocations per decode step.
3. **Sub-150 µs Counterfactual What-If Blast-Radius & Sub-10 µs UNSAT Pre-Gate (`src/blast.rs`)**: Couples stack-allocated Difference-Logic / Allen-Interval unsatisfiability detection (`< 10 µs` Minimal Unsatisfiable Core extraction) with 64-way bit-parallel call-graph propagation (`SymbolMaskBank`) inside `AgentGitSpace::propose_contract_delta` and `AgentGitSpace::integrate_wave`.

### 1.1 Hard Invariants Preserved from `v0.4.0`

| Invariant | Enforcement Rule in `v0.5.0` |
| :--- | :--- |
| **Zero External Crate Dependencies** | `[dependencies]` in `Cargo.toml` remains completely empty (`cargo tree --prefix none` == `1` line). |
| **`#![forbid(unsafe_code)]` Core** | The `lunasense` library and CLI binary retain crate-level `#![forbid(unsafe_code)]`. Raw-pointer C-ABI exports are isolated in an opt-in thin wrapper crate (`crates/lunasense-ffi`) delegating to safe slice APIs. |
| **3-OS Bit-Exact Determinism** | Pure integer / fixed-point (`Q16.16`, `Q8.8`) scoring and tie-breaking across `ubuntu-latest`, `macos-latest`, and `windows-latest`. |
| **100% Backward Compatibility** | Existing `.lsidx` (`LSNS\x00\x01\x00\x00`), CLI flags, HTTP JSON routes, 9 MCP tools, and `refs/lunasense/space/*` (`refs/agh/swarm/state` mirror) remain unchanged. |

---

## 2. Two-Ring Crate & Module Topology

To serve both cloud/MCP agents (100% safe Rust) and in-process C/C++/Python local LLM decoders (`llama.cpp`, `vLLM`, `SGLang`, `Candle`, `MLX`) without introducing `unsafe` into `lunasense`, `v0.5.0` adopts a Two-Ring boundary:

```text
Lunasense/
├── Cargo.toml                     # Ring 0: Core package (`#![forbid(unsafe_code)]`, 0 dependencies)
├── docs/
│   ├── SPEC_V0_5_0.md             # Canonical English v0.5.0 specification
│   └── SPEC_V0_5_0.ja.md          # Canonical Japanese v0.5.0 specification
├── src/
│   ├── lib.rs                     # Public safe Rust API re-exports
│   ├── main.rs                    # CLI (`graft`, `dfa-mask`, `space what-if` added)
│   ├── oracle.rs                  # ValidityOracle, SpanMeta, VerificationTier
│   ├── tokenizer.rs               # Tokenizer trait & SubwordTokenizer
│   ├── bvocab.rs                  # [NEW] Zero-copy `.bvocab` BPE codec & VocabBridge
│   ├── suffix.rs                  # u24 SuffixIndex (+ multi-branch `propose_multi_healed`)
│   ├── gate.rs                    # G4 SafetyGate (< 30 ns Override-Intent, Bayesian LCB)
│   ├── graft.rs                   # [NEW] MTP x Lunasense Healed Tree Grafting & u128 mask
│   ├── dfa.rs                     # [NEW] 25,000B VocabBitmask200k & ContractDecodingDfa
│   ├── blast.rs                   # [NEW] < 10us UNSAT/MUC solver & < 150us Tiled What-If
│   ├── swarm.rs                   # StigmergicBlackboard, ACO Pheromones, SwarmCoordinator
│   ├── space.rs                   # AgentGitSpace (+ pre-flight What-If & UNSAT wave gate)
│   ├── daemon.rs                  # HTTP/1.1 JSON + zero-JSON `/graft-bin` binary IPC
│   ├── mcp.rs                     # JSON-RPC 2.0 MCP stdio server (9 -> 12 tools)
│   └── json.rs                    # Zero-dep RFC 8259 JSON parser/serializer
└── crates/
    └── lunasense-ffi/             # Ring 1 [OPTIONAL]: Thin C-ABI cdylib/staticlib + include/lunasense.h
        ├── Cargo.toml             # Depends only on `lunasense = { path = "../.." }`
        ├── include/lunasense.h    # Zero-alloc C99/C++17 header
        └── src/lib.rs             # Pointer-to-slice validation + `catch_unwind` only
```

---

## 3. Subsystem A: `.bvocab` Codec & Dual-Space `VocabBridge` (`src/bvocab.rs`)

### 3.1 Motivation

`Lunasense v0.4.0`'s `SubwordTokenizer` assigns dynamic per-corpus `u24` IDs, whereas neural MTP heads and logit bitmasks operate in a frozen model vocabulary space (e.g., `o200k_base` `0..200,000` or `151,936`-token code BPEs, all fitting inside `U24_MAX = 16,777,215`).

### 3.2 Two Operating Modes

1. **Mode 1 — Native Shared-BPE `.bvocab` Mode (Zero-Translation Fast Path)**:
   - Implements a zero-copy reader for Babelea `.bvocab` binary vocabulary tables (`BVOCB` magic + CRC/FNV-1a integrity verification + byte-level BPE merge ranks) as `pub struct BvocabTokenizer`.
   - `BvocabTokenizer` implements `crate::tokenizer::Tokenizer`. When indexing with `lunasense index --bvocab <model.bvocab>`, `SuffixIndex.arena_u24` stores the exact decoder BPE token IDs (`3 B/token`).
   - Result: `MtpLookaheadBranch.tokens` probe `SuffixIndex` directly with **zero** ID translation, and `SuffixIndex` continuations write directly into `GraftedDraftTree` and `VocabBitmask200k`.
2. **Mode 2 — Dynamic `VocabBridge` Fallback (Existing `.lsidx` Compatibility)**:
   - When loading an existing `SubwordTokenizer`-backed `.lsidx` alongside a target `.bvocab`, `VocabBridge` builds an immutable flat lookup table `decoder_to_ls: Vec<u32>` (`u32::MAX` if unmapped) and `ls_to_decoder` token slices once at load time.
   - Any unmapped boundary subword falls back transparently to UTF-8 `propose_healed` re-encoding.

### 3.3 Core Rust Interfaces (`src/bvocab.rs`)

```rust
use crate::tokenizer::{TokenId, Tokenizer};

/// Zero-dependency Byte-Level BPE tokenizer backed by a `.bvocab` binary table.
#[derive(Debug)]
pub struct BvocabTokenizer {
    vocab_size: usize,
    id_to_bytes: Vec<Box<[u8]>>,
    piece_slots: Vec<BpeSlot>,
    piece_mask: usize,
}

impl BvocabTokenizer {
    /// Parse and validate a `.bvocab` binary image with fail-closed bounds & checksum checks.
    pub fn from_bvocab_bytes(bytes: &[u8]) -> Result<Self, &'static str>;

    /// Total vocabulary cardinality (e.g., `200_000` for `o200k_base`).
    pub const fn vocab_size(&self) -> usize;

    /// Raw byte slice for `token_id`.
    pub fn token_bytes(&self, token_id: TokenId) -> Option<&[u8]>;
}

impl Tokenizer for BvocabTokenizer {
    fn encode(&self, text: &str) -> Vec<TokenId>;
    fn decode(&self, tokens: &[TokenId]) -> String;
}

/// Bidirectional token-space bridge between external decoder BPE IDs and `.lsidx` `u24` IDs.
#[derive(Debug)]
pub struct VocabBridge {
    identity_mode: bool,
    decoder_vocab_size: usize,
    decoder_to_ls: Vec<TokenId>,
    ls_to_decoder: Vec<Box<[TokenId]>>,
}
```

---

## 4. Subsystem B: `MTP × Lunasense` Healed Lookahead Tree Grafting (`src/graft.rs`)

### 4.1 Fixed-Size Memory Layout (`0` Heap Allocations in Hot Path)

All tree synthesis structures reside on the stack or in caller-reused fixed buffers:

```rust
pub const MAX_TREE_NODES: usize = 128;
pub const MAX_MTP_BRANCHES: usize = 8;
pub const MAX_MTP_LOOKAHEAD_TOKENS: usize = 4;
pub const MAX_GRAFT_LOOKAHEAD_K: usize = 2;
pub const MAX_TOTAL_GRAFT_DEPTH: usize = 32;
pub const DEFAULT_TAU_SCORE_Q16: u32 = 24_576;                // ~0.375 Q16
pub const DEFAULT_MIN_MTP_GRAFT_CONFIDENCE_Q16: u32 = 16_384; //  0.250 Q16

pub const GRAFT_ORIGIN_SUFFIX_ARENA: u8 = 0;
pub const GRAFT_ORIGIN_NEURAL_MTP: u8 = 1;
pub const GRAFT_ORIGIN_HEALED_LOOKAHEAD: u8 = 2;

/// 12-byte C-ABI-compatible speculative tree node (`#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DraftTreeNode {
    /// Candidate decoder BPE token ID.
    pub token: u32,
    /// 0-based parent index in `GraftedDraftTree.nodes`, or `-1` for virtual-root children.
    pub parent: i16,
    /// 1-based continuation depth (`1..=32`).
    pub depth: u8,
    /// Origin tag (`GRAFT_ORIGIN_*`).
    pub origin: u8,
    /// Active corpus support count (or `0` for pure neural MTP nodes).
    pub support_count: u16,
    /// Truncated primary `span_id` ordinal (`u16::MAX` for pure neural MTP nodes).
    pub span_ord: u16,
}

/// Short-horizon neural MTP lookahead branch (`1..=4` tokens).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtpLookaheadBranch {
    pub tokens: [u32; MAX_MTP_LOOKAHEAD_TOKENS],
    pub len: u8,
    pub reserved: u8,
    /// Aggregate branch confidence in `Q16` (`0..=65_536`).
    pub confidence_q16: u32,
    pub step_confidences_q16: [u32; MAX_MTP_LOOKAHEAD_TOKENS],
}

/// 4,744-byte stack-resident grafted draft tree with 128-bit causal attention masks (`#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Debug)]
pub struct GraftedDraftTree {
    pub nodes: [DraftTreeNode; MAX_TREE_NODES],
    /// Lower 64 bits (`node_idx 0..64`) of each node's reflexive ancestor mask.
    pub causal_mask_lo: [u64; MAX_TREE_NODES],
    /// Upper 64 bits (`node_idx 64..128`) of each node's reflexive ancestor mask.
    pub causal_mask_hi: [u64; MAX_TREE_NODES],
    pub len: u16,
    pub direct_matched_suffix_len: u8,
    pub max_depth_reached: u8,
    pub mtp_seed_nodes: u16,
    pub grafted_lookahead_nodes: u16,
}
```

### 4.2 Cooperative 4-Stage Grafting Algorithm

Given `(user_prompt, prefix_tokens, mtp_branches, oracle, blackboard, cfg)`:

1. **Stage 1 — `G4` Override-Intent Fast-Exit (`< 30 ns`)**:
   - Evaluate `crate::gate::detect_override_intent(user_prompt)`.
   - When `true` (intentional breaking redesign), bypass all suffix queries (`direct_score_q16 = 0`) and populate `GraftedDraftTree` strictly from deduplicated `mtp_branches` (`GRAFT_ORIGIN_NEURAL_MTP`). Stale signature anchoring is mathematically `0%`.
2. **Stage 2 — ACO-Weighted Bayesian LCB Direct Suffix Probe**:
   - Query `SuffixIndex::propose_multi_healed` on `prefix_tokens`.
   - Compute Dirichlet Lower Confidence Bound $p_{\text{LCB}}$ (`crate::gate::compute_bayesian_lcb`) and multiply by the primary span's normalized ACO trail weight $\min(1.0, \tau_s e^{-\eta_s})$ from `StigmergicBlackboard` to obtain `direct_score_q16`.
   - If `direct_score_q16 >= cfg.tau_score_q16`, insert verified syntactically closed suffix chains first (`GRAFT_ORIGIN_SUFFIX_ARENA`), then merge non-colliding `mtp_branches` as deduplicated root siblings.
   - Otherwise (prose or novel logic), allocate primary root slots to `mtp_branches`.
3. **Stage 3 — BPE-Healed Lookahead Tree Grafting (`k in {1, 2}`)**:
   - For each inserted MTP branch with `confidence_q16 >= cfg.min_mtp_graft_confidence_q16`:
     - Copy up to the trailing 64 `prefix_tokens` plus `mtp.tokens[0..k]` into a fixed stack scratch buffer `[u32; 68]`.
     - Probe `SuffixIndex::propose_multi_healed`. If direct token-ID match falls below `cfg.graft_tau_score_q16`, **1-Token BPE Subword Boundary Healing** backs off `mtp.tokens[k - 1]`, checks whether any active continuation token's decoded bytes start with `mtp.tokens[k - 1]`'s byte slice, strips the prefix bytes, re-tokenizes the remainder, and grafts the discovered long-range signature/identifier subtree directly beneath the `k`-th MTP node (`GRAFT_ORIGIN_HEALED_LOOKAHEAD`).
4. **Stage 4 — Topological `128`-Bit Causal Mask Generation**:
   - Because every inserted node satisfies `parent < idx`, a single linear pass computes the exact tree-attention mask in `< 300 ns`:
     - Root child (`parent == -1`): `mask(i) = 1u128 << i`.
     - Internal child (`parent = p >= 0`): `mask(i) = mask(p) | (1u128 << i)`.
   - Split `mask(i)` into `(causal_mask_lo[i], causal_mask_hi[i])` for direct GPU/SIMD attention kernel consumption.

---

## 5. Subsystem C: Contract-Driven `25,000B` Bitmask DFA (`src/dfa.rs`)

### 5.1 Bitmask Representation

```rust
pub const VOCAB_200K_WORDS: usize = 3_125;
pub const VOCAB_200K_SIZE: usize = 200_000;
pub const VOCAB_200K_BYTES: usize = 25_000;

/// Stack/arena-friendly 25,000-byte allowed-token bitmask covering up to 200,000 BPE tokens.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct VocabBitmask200k {
    pub words: [u64; VOCAB_200K_WORDS],
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractDfaState {
    /// Unconstrained implementation body, minus negatively quarantined stale tokens.
    FreeBody = 0,
    /// Leased module's owned `pub fn` / `pub struct` / `pub trait` signature header.
    OwnedSignatureHeader = 1,
    /// 1-hop neighbor contract call-site or imported type identifier slot.
    NeighborCallOrType = 2,
    /// Grounded numeric/constant invariant bound by `TypedConstraintAtom`.
    GroundedConstraintLiteral = 3,
}
```

### 5.2 Precompilation from `AgentFocusPacket` & Negative Anti-Pheromone Quarantine

When an agent acquires a lease via `AgentGitSpace::claim_and_focus`, `ContractDecodingDfa::compile_for_focus` pre-indexes:

1. **`owned_trie` (`FlatTokenTrie`)**: Exact token sequences of `focus.owned_contracts`.
2. **`neighbor_trie` (`FlatTokenTrie`)**: Public symbols, parameter types, and return types from `focus.neighbor_contracts`.
3. **`literal_trie` (`FlatTokenTrie`)**: Pinned numeric/protocol constants extracted from active `TypedConstraintAtom`s.
4. **`quarantine_ban_mask` (`Box<VocabBitmask200k>`)**: Tokens that appear *exclusively* as primary identifier roots in superseded spans (`invalid_at <= current_epoch`), `VerificationTier::Quarantined` spans, or spans penalized with ACO anti-pheromone `anti_eta >= cfg.ban_anti_eta` (and absent from all active `Verified` / `Corroborated` spans).

At decode time:
- In `ContractDfaState::FreeBody` (unless `detect_override_intent` is active), `compute_allowed_vocab_bitmask` initializes all bits up to `decoder_vocab_size` to `1` and clears `quarantine_ban_mask` via 3,125 `u64` `dst &= !ban` operations (`< 1.5 µs`), achieving `0.0%` stale-identifier hallucination without restricting ordinary syntax or local variable names.
- In states `1..=3`, `FlatTokenTrie` advances along `recent_tokens` and populates exact allowed next-token bits in `< 15 µs` (falling back to `FreeBody` cleanly once a syntactic delimiter closes the slot).

---

## 6. Subsystem D: `< 150 µs` Counterfactual What-If & `< 10 µs` UNSAT Pre-Gate (`src/blast.rs`)

### 6.1 Stack-Friendly Difference-Logic & Allen Temporal Interval UNSAT Solver

Ported and adapted to epoch bi-temporality from Babelea Phase 7A (`unsat_engine.rs` + `muc_trace.rs`):

```rust
/// 24-byte fixed-width typed constraint atom (`#[repr(C)]`) extracted from specs, `const` bounds, or doc contracts.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypedConstraintAtom {
    pub atom_id: u32,
    pub subj_hash32: u32,
    pub prop_id: u16,
    pub op: ConstraintOp, // Eq, Ne, Le, Lt, Ge, Gt, InRange
    pub flags: u8,
    pub val_min: f32,
    pub val_max: f32,
    pub valid_from_epoch: i16,
    pub valid_to_epoch: i16,
}

/// Difference-logic edge `x_u - x_v <= max_diff` active on `[valid_from_epoch, valid_to_epoch)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DifferenceConstraint {
    pub atom_id: u32,
    pub var_u: u32,
    pub var_v: u32,
    pub max_diff: f32,
    pub valid_from_epoch: i16,
    pub valid_to_epoch: i16,
}
```

- `check_neighborhood_satisfiability(atoms, diff_edges) -> SatResult` checks pairwise Allen temporal interval intersection (`max(from_a, from_b) < min(to_a, to_b)`) for disjoint numeric value intervals / `Ne` clashes and runs fixed-buffer Bellman-Ford negative-cycle detection over up to `256` neighborhood variables in **`< 10 µs`**.
- On `SatResult::Unsat(witness)`, `extract_minimal_unsat_core` bisects/filters to an irreducible Minimal Unsatisfiable Core (`[UNSAT #c14 vs #c88]`).

### 6.2 `SymbolMaskBank`: Scaling Bit-Parallel Call-Graph BFS Past 512 Symbols

Babelea's `SymbolMask512([u64; 8])` caps workspaces at 512 symbols. Lunasense generalizes this into `SymbolMaskBank` with zero heap overhead for `<= 512` symbols and seamless multi-slab tiling for large repositories:

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolMaskBank {
    /// Zero-allocation stack fast-path for `<= 512` indexed workspace symbols.
    Inline512([u64; 8]),
    /// Tiled 512-bit slabs (`64 * 8 * K` bits) for repositories with `513..=65,536` symbols.
    Tiled(Vec<[u64; 8]>),
}
```

Transitive `max_caller_hops` (`default = 3`) propagation executes word-parallel bitwise `OR` / `AND-NOT` across caller adjacency rows (`caller_adj[sym]`), computing the complete multi-hop blast radius in **`< 150 µs`**.

### 6.3 Three-Point Wiring into `AgentGitSpace` (`src/space.rs`)

1. **Pre-Flight Gate on `propose_contract_delta`**:
   - Evaluates `analyze_counterfactual_what_if` on `HypotheticalChange::MutateSymbolSignature { symbol, new_signature, .. }`:
     - **MUC Violation (`< 10 µs`)**: Rejects the delta **fail-closed** (`DeltaDisposition::RejectedUnsat`) before mutating `contracts_by_symbol` or polluting sibling agent mailboxes, returning exact `[UNSAT ...]` proof traces.
     - **Transitive Lease Routing (`1..=3` hops)**: Matches every `ImpactedSymbolSpan.file` against active `leases_by_agent`. Delivers a budget-clamped (`100..=500` tokens) `BlastRadiusReport` (`SpaceEvent { kind: "blast_radius_alert", .. }`) to every affected leased worker, and automatically enqueues `IntentStatus::Open` `SpaceIntent` repair items for impacted files not currently leased in Wave `w`.
2. **Pre-Cleanroom Fast-Fail Gate in `integrate_wave` (`< 50 µs`)**:
   - Before materializing `lunasense_cleanroom_w*` on disk or spawning `verify_cmd` (`cargo test`), scans constraint atoms across all `staged_blobs` in the wave.
   - If `check_neighborhood_satisfiability` returns `Unsat`, aborts immediately (leaving `refs/heads/<target_branch>` untouched), maps conflicting `atom_id`s back to `culprit_agents`, deposits ACO `repellent_gamma` anti-pheromone, and logs the MUC receipt to `refs/lunasense/verify/runs/wave-<N>`.
3. **Dry-Run Counterfactual Probe (`space_what_if`)**:
   - Read-only API/CLI/MCP query allowing agents or humans to inspect the exact MUC & transitive caller blast radius of a proposed signature or spec change with zero state mutation.

---

## 7. Wire Protocols, CLI, MCP (12 Tools) & Optional C-ABI FFI

### 7.1 Zero-JSON Binary Loopback Frame (`POST /graft-bin` on `127.0.0.1:18765`)

For local inference servers written in Python, Go, or Rust that prefer socket IPC over linking `cdylib` FFI:

- **Request Payload (`LGBQ` magic, little-endian)**:
  - `magic: [u8; 4] = *b"LGBQ"`, `version: u16 = 1`, `dfa_state: u16`, `epoch: i64`, `prefix_len: u16`, `mtp_count: u8`, `flags: u8`, `prompt_len: u32`
  - `prefix_tokens: [u32; prefix_len]`, `mtp_branches: [MtpLookaheadBranch; mtp_count]`, `prompt_utf8: [u8; prompt_len]`
- **Response Payload (`LGBR` magic, fixed `29,776` bytes or `4,776` bytes when `FLAG_SKIP_BITMASK` is set)**:
  - `32`-byte header (`magic = *b"LGBR"`, `status: u16`, `reserved: u16`, `latency_ns: u64`, `crc32: u32`, ...)
  - `GraftedDraftTree` (`4,744` bytes `#[repr(C)]`)
  - Optional `VocabBitmask200k` (`25,000` bytes `#[repr(C, align(64))]`)

### 7.2 New CLI Subcommands

```bash
# 1. Single-shot or daemon-backed MTP x Lunasense tree grafting probe
lunasense graft --index repo.lsidx [--bvocab o200k.bvocab] --prefix "pub fn integrate_wave(" \
  [--mtp "1042,8819:0.82"] [--epoch 1] [--json]

# 2. Inspect allowed-token count & sample transitions from ContractDecodingDfa
lunasense dfa-mask --repo . --agent worker-1 --state neighbor --recent "space." [--bvocab o200k.bvocab]

# 3. Dry-run < 150us counterfactual What-If blast-radius & < 10us UNSAT check on a repository
lunasense space what-if --repo . --change "sig:propose_contract_delta=pub fn propose_contract_delta(&self, agent_id: &str, symbol: &str, new_sig: &str, strict: bool) -> Result<DeltaDisposition, String>"
```

### 7.3 MCP Server Expansion (`+3` Tools in `src/mcp.rs`, Compatible with `DeferredOracleSlot` / `--map`)

In addition to the 9 `v0.4.0` tools (`space_status`, `space_intent_create`, `space_crystallize`, `space_claim`, `space_propose_delta`, `space_poll_events`, `space_submit`, `space_integrate`, `lunasense_draft`), `McpServer` exposes:

| MCP Tool Name | Required Arguments | Purpose | Latency Budget |
| :--- | :--- | :--- | :--- |
| `lunasense_graft` | `prefix_tokens` (or `prefix`) | Synthesize `<= 128`-node `GraftedDraftTree` + `128`-bit causal mask from neural `mtp_branches` & `.lsidx`. | `< 20 µs` |
| `lunasense_dfa_mask` | `agent_id`, `state` | Compute allowed next-token summary or base64/RLE `VocabBitmask200k` for an active `AgentGitSpace` lease. | `< 15 µs` |
| `space_what_if` | `change` | Non-destructive counterfactual MUC & `1..=3`-hop caller blast-radius report (`100..=500` tokens). | `< 150 µs` |

### 7.4 Opt-In C-ABI Header (`crates/lunasense-ffi/include/lunasense.h`)

```c
#ifndef LUNASENSE_H
#define LUNASENSE_H

#include <stdint.h>
#include <stddef.h>

#define LUNASENSE_OK                     0
#define LUNASENSE_ERR_NULL_PTR          -1
#define LUNASENSE_ERR_INVALID_LEN       -2
#define LUNASENSE_ERR_BUFFER_TOO_SMALL  -3
#define LUNASENSE_ERR_INVALID_STATE     -4
#define LUNASENSE_ERR_INTERNAL_PANIC    -7

int32_t lunasense_mtp_graft_propose(
    const struct LunasenseHandle *handle,
    const char *prompt_utf8,
    size_t prompt_len,
    const uint32_t *prefix_tokens,
    size_t prefix_len,
    const struct MtpLookaheadBranch *mtp_branches,
    size_t mtp_len,
    int64_t current_epoch,
    struct GraftedDraftTree *out_tree
);

int32_t lunasense_dfa_fill_bitmask(
    const struct LunasenseDfaHandle *dfa,
    uint32_t dfa_state,
    const uint32_t *recent_tokens,
    size_t recent_len,
    uint64_t out_words_3125[3125]
);

#endif /* LUNASENSE_H */
```

---

## 8. Self-Hosted Wave-0 Implementation Plan & Acceptance Gates

Because `src/bvocab.rs`, `src/graft.rs`, `src/dfa.rs`, and `src/blast.rs` partition cleanly along disjoint file and symbol leases, `v0.5.0` is structured for **one Wave-0 parallel pass** coordinated by `lunasense space`:

| Wave-0 Worker | Leased Paths | Crystallized Entry Contracts | Verification & Latency Gate |
| :--- | :--- | :--- | :--- |
| **`w1-bvocab`** | `src/bvocab.rs` | `BvocabTokenizer::from_bvocab_bytes`, `VocabBridge::new` | Lossless round-trip on ASCII/CJK/code + fail-closed corrupt header fuzzing. |
| **`w2-graft`** | `src/graft.rs`, `src/suffix.rs` | `synthesize_healed_mtp_graft`, `SuffixIndex::propose_multi_healed` | `p95 < 20 µs` (`128` nodes), `0%` stale leaks on `G4` override prompts, valid topological `u128` masks. |
| **`w3-dfa`** | `src/dfa.rs` | `VocabBitmask200k`, `ContractDecodingDfa::compute_allowed_vocab_bitmask` | `p95 < 15 µs`, `0` heap allocs per step, `0.0%` quarantined/superseded token leakage. |
| **`w4-blast`** | `src/blast.rs` | `check_neighborhood_satisfiability`, `analyze_counterfactual_what_if` | `p95 < 10 µs` UNSAT MUC extraction, `p95 < 150 µs` 3-hop `SymbolMaskBank` blast radius (`> 1,000` symbols). |
| **`w5-space-mcp`** | `src/space.rs`, `src/mcp.rs`, `src/daemon.rs`, `src/main.rs` | `DeltaDisposition`, `/graft-bin`, `lunasense_graft`, `space_what_if` | `cargo tree --prefix none` == 1 line, `0` Clippy/Rustdoc warnings, 3-OS CI green. |
