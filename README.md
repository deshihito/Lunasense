# Lunasense

**Zero-dependency client-side Epistemic Push-MTP, Stigmergic Swarm, and Integrated AgentGit Native Shared Space (`AgentGithub` unified) engine (`v0.5.0`, `#![forbid(unsafe_code)]`).**

**100% Runtime-Agnostic CLI Design (Zero Vendor / Cloud Lock-In):** Lunasense + [`deshihito/AgentGithub`](https://github.com/deshihito/AgentGithub) (`agh` `v0.2.1`) works identically across **Claude Code** (`CLAUDE.md` + `.mcp.json`), **OpenAI Codex CLI** (`AGENTS.md`), **Cursor** (`.mcp.json` + `AGENTS.md`), and **Gemini CLI** (`.gemini/settings.json` + `AGENTS.md`). Built in `0`-dependency Pure Rust (`edition = "2021"`, `rust-version = "1.80"`), Lunasense unifies four deterministic acceleration layers in a single binary:

1. **Epistemic Push-MTP Engine (`src/oracle.rs`, `src/suffix.rs`, `src/gate.rs`)**:
   - Packed `u24` Reversed-Context Suffix Index (`~8.13 B/token`) + **1-Token BPE Subword Boundary Healing** (`21.9% → 92.1%` arbitrary-cursor hit rate = **`4.21×`**).
   - Pluggable **`ValidityOracle`** (`[valid_from, invalid_at)` bi-temporal supersession + `VerificationTier` Biba quarantine hard-masking).
   - Zero-allocation **`G4` Safety Gate** (Dirichlet LCB `p_LCB >= 0.80` + `< 30 ns` EN/JA Override-Intent Guard + Balanced-Bracket Syntactic Closure + Prefix-Cache-Safe tail framing).
2. **Stigmergic Epistemic Swarm Engine (`src/swarm.rs`)**:
   - **Dorigo Ant-Colony Optimization (ACO) Pheromone Trails**: Authority-seeded trails (`Verified L2 = 4.0`, `Corroborated L1 = 1.0`, `Quarantined L0 = 0.0`), evaporation, and repellent anti-pheromone `w(s) = tau * exp(-eta)` on compile/gate conflict feedback.
   - **Honeybee Distributed Quorum Consensus**: Global longest-suffix equivalence-class voting across shards (`P_quorum >= 0.80`).
   - **Grassé Stigmergic Blackboard**: FNV-1a open-addressed $O(1)$ crystal table (`~93.2 ns/query`, **`10.73M queries/sec`**, **`329.34×`** speedup at `2.02M` tokens).
3. **Integrated AgentGit Native Shared Space & MCP Server (`v0.4.0`, `src/space.rs`, `src/mcp.rs`, `src/daemon.rs`)**:
   - **Multi-Granularity Exclusive Leases (`< 1 µs` in RAM)**: Prevents overlapping edits across `module_id`, `file_paths`, and `owned_symbols` before a single LLM token is generated (`0%` text merge conflicts).
   - **1-Hop Receptive-Field Focus & Targeted Delta Events**: Delivers only owned contracts + 1-hop neighbor contracts (`~86.4%` prompt context reduction per agent) and routes mid-flight `propose_contract_delta` notifications strictly to 1-hop dependent workers.
   - **Zero-Worktree Git Object Staging + Single-Pass Wave Synthesis**: Writes parallel agent artifacts directly to Git's content-addressable object store (`git hash-object -w`, `refs/lunasense/space/*` & `refs/agh/swarm/state` mirror), synthesizes all $N$ workers in memory via `git update-index --index-info` + `git merge-tree --write-tree` (**`9.43×–42.50×` faster** than `git worktree` + sequential PR merges), runs fail-closed clean-room verification with mechanical dirty-worktree rejection (`ensure_leased_worktree_clean` / `--strict-clean-worktree`), and pinpoints culprit agents on compile failure with automatic ACO anti-pheromone deposition.
   - **Native MCP JSON-RPC 2.0 Server (`lunasense mcp serve`) & HTTP `/space/*` Daemon**: Connects multiple Claude Code, OpenAI Codex CLI, Cursor, and Gemini CLI sessions simultaneously (`lunasense space setup --zero-shot --repo .` scaffolds `.mcp.json`, `.gemini/settings.json`, `AGENTS.md`, and `CLAUDE.md`, preserving existing files unless `--force-agents-md` is passed).
4. **Babelea-Fusion Decoder & Pre-Gate Layer (`v0.5.0`, `src/bvocab.rs`, `src/graft.rs`, `src/dfa.rs`, `src/blast.rs`, `crates/lunasense-ffi`)**:
   - **`.bvocab` Shared-BPE Codec & `VocabBridge`**: Format-compatible Babelea `.bvocab` v1 (`BVOC\x00\x01\x00\x00`) Byte-Level BPE reader/builder enabling `0 ns` shared-token-space indexing and dynamic cross-vocabulary bridging.
   - **`MTP × Lunasense` Healed Lookahead Tree Grafting (`< 20 µs`)**: Grafts short-horizon neural MTP branches (`1..=4` tokens) with BPE-healed `u24` suffix continuations into a `<= 128`-node `GraftedDraftTree` + `128`-bit causal tree-attention mask (`POST /graft-bin` binary IPC, `lunasense graft`, MCP `lunasense_graft`, & opt-in C-ABI `crates/lunasense-ffi`).
   - **`25,000B` Contract Bitmask DFA & Negative Anti-Pheromone Quarantine (`< 15 µs`)**: Precompiles active `AgentFocusPacket` contracts into `[u64; 3125]` (`VocabBitmask200k`) while bit-clearing superseded and ACO anti-pheromone-penalized tokens (`lunasense dfa-mask`, MCP `lunasense_dfa_mask`).
   - **Sub-150 µs `SymbolMaskBank` Counterfactual What-If & Sub-10 µs UNSAT Pre-Gate**: Rejects MUC-violating contract deltas fail-closed before sibling mailbox pollution, propagates `1..=3`-hop blast-radius alerts (`SymbolMaskBank::Inline512` / `Tiled`), auto-spawns repair `SpaceIntent`s for unleased files, and blocks conflicting wave merges before cleanroom `rustc` (`lunasense space what-if`, MCP `space_what_if`).

## Empirical Benchmark Summary

### 1. Multi-Agent Git Coordination: `AgentGitSpace` vs. `git worktree` + Sequential Merge (`lunasense space-bench`, 300-File Repo)

| Concurrent Agents ($N$) | `git worktree` + Sequential Merge | Integrated `AgentGitSpace` (Wave-0 + In-Memory Synthesis) | Coordination Speedup | Worktree Duplicate Files Created |
| :--- | :--- | :--- | :--- | :--- |
| **`4` agents** | `151.49 ms` | **`16.06 ms`** | **`9.43×`** | `1,200` → **`0`** |
| **`8` agents** | `331.20 ms` | **`18.82 ms`** | **`17.60×`** | `2,400` → **`0`** |
| **`16` agents** | `636.45 ms` | **`28.33 ms`** | **`22.46×`** | `4,800` → **`0`** |
| **`32` agents** | `1,317.98 ms` | **`38.83 ms`** | **`33.94×`** | `9,600` → **`0`** |
| **`64` agents** | `2,805.98 ms` | **`66.03 ms`** (`1.03 ms/agent`) | **`42.50×`** | `19,200` → **`0`** |

### 2. Stigmergic Swarm CPU Scaling (`lunasense swarm-bench`, 100,000 Queries · 8 Shards · 2 vCPUs)

| Corpus Tokens (`Spans`) | Index Build (`Mono → Swarm`) | Monolithic `100K` Queries | Swarm Cold (Scout + Forager) | Swarm Hot Crystallized | Cold Speedup | Hot Crystallized Speedup |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`50,595` (`1,429`)** | `18.10 ms → 6.75 ms` (`2.68×`) | `766.01 ms` | `23.05 ms` | **`10.43 ms`** | **`33.23×`** | **`73.43×`** |
| **`252,867` (`7,143`)** | `91.85 ms → 38.41 ms` (`2.39×`) | `926.02 ms` | `23.64 ms` | **`8.74 ms`** | **`39.18×`** | **`105.99×`** |
| **`505,722` (`14,286`)** | `227.49 ms → 82.02 ms` (`2.77×`) | `1,125.22 ms` | `27.42 ms` | **`10.87 ms`** | **`41.04×`** | **`103.52×`** |
| **`1,011,444` (`28,572`)** | `541.60 ms → 188.94 ms` (`2.87×`) | `1,750.64 ms` | `25.87 ms` | **`10.31 ms`** | **`67.67×`** | **`169.75×`** |
| **`2,022,867` (`57,143`)** | `1,142.76 ms → 422.07 ms` (`2.71×`) | `3,068.69 ms` | `35.25 ms` | **`9.32 ms`** (`93.2 ns/q`) | **`87.06×`** | **`329.34×`** |

### 3. Live Cloud Reasoning LLM Benchmarks (32 Independent Cloud Sessions)

- **Single-Module High-Conflict Deliberation**: **`194.0 s → 13.0 s` (`14.92×` speedup, `22 → 1` Thinking blocks, `100%` accuracy)**; **`1.00×` (`0` leaks)** on intentional breaking redesigns.
- **8-Module Coupled Crate Wave-0 Parallel Swarm (`pulse_mesh`, `52` mixed RAG chunks)**: `17/17` active contracts crystallized & `35/35` stale/quarantined chunks pruned in **`1.28 ms`**; per-worker context reduced **`86.4%`** (`13,274 B → mean 1,801 B`); all 8 parallel cloud agents completed in one wave (`12.0–25.0 s`, mean **`18.88 s`**) and passed **`rustc --edition 2021 --test` (`1/1`) on first compile with `0` edits** (scaling past **`100×`** at $M \ge 10$ coupled modules).

## Zero-Shot Multi-Agent & `AgentGithub` (`agh`) Quickstart

> **Agent Entrypoints (100% Runtime-Agnostic)**: **Claude Code** auto-loads **[`CLAUDE.md`](./CLAUDE.md)** (`@AGENTS.md` + `.mcp.json`); **OpenAI Codex CLI** reads **[`AGENTS.md`](./AGENTS.md)**; **Cursor** uses `.mcp.json` + **[`AGENTS.md`](./AGENTS.md)**; **Gemini CLI** uses `.gemini/settings.json` + **[`AGENTS.md`](./AGENTS.md)**. Full bilingual playbooks: **[`docs/ZERO_SHOT_MULTI_AGENT.md`](./docs/ZERO_SHOT_MULTI_AGENT.md)** | **[`docs/ZERO_SHOT_MULTI_AGENT.ja.md`](./docs/ZERO_SHOT_MULTI_AGENT.ja.md)**.

No solo roleplay: when a task touches **`>= 2` orthogonal modules**, spawn **real parallel workers** in Wave 0, write to isolated scratch directories, stage directly into `.git/objects` via `--map`, enforce clean-worktree isolation (`--strict-clean-worktree` / automatic leased-path dirty-worktree rejection on `--sync-worktree`), verify atomically in a clean room, and govern upstream PR promotion with [`deshihito/AgentGithub`](https://github.com/deshihito/AgentGithub) (`agh` v0.2.1):

```bash
# 1. Scaffold .mcp.json, .gemini/settings.json, AGENTS.md & CLAUDE.md (non-clobber unless --force-agents-md)
lunasense space setup --zero-shot --repo .
lunasense space guide

# 2. Inner loop — Claim exclusive leases & run parallel Wave-0 workers via --map
lunasense space init --repo . --branch feat/wave0
lunasense space claim --agent wave0-a --module mod_a --path src/mod_a.rs
lunasense space claim --agent wave0-b --module mod_b --path src/mod_b.rs
# (Each spawned worker writes to its own scratch dir and stages into .git/objects:)
lunasense space submit --agent wave0-a --token 1 --map src/mod_a.rs=/tmp/ls_worker_wave0-a/mod_a.rs
lunasense space submit --agent wave0-b --token 2 --map src/mod_b.rs=/tmp/ls_worker_wave0-b/mod_b.rs
lunasense space integrate --branch feat/wave0 --verify "cargo test --all-targets" \
  --strict-clean-worktree --sync-worktree

# 3. Outer loop — Install AgentGithub (agh v0.2.1) with automatic glibc/arch fallback (Ubuntu 22.04 glibc 2.35+)
TAG="$(gh release view --repo deshihito/AgentGithub --json tagName -q .tagName)"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  ARCH="x86_64-unknown-linux-gnu";  SUM="sha256sum -c -" ;;
  Darwin-arm64)  ARCH="aarch64-apple-darwin";      SUM="shasum -a 256 -c -" ;;
  *)             ARCH="" ;;
esac
if [ -n "$ARCH" ] && gh release download "$TAG" --repo deshihito/AgentGithub \
    --pattern "agh-${TAG}-${ARCH}.tar.gz" --pattern "SHA256SUMS.txt"; then
  grep "$ARCH" SHA256SUMS.txt | $SUM
  tar -xzf "agh-${TAG}-${ARCH}.tar.gz" && install -m 0755 agh ~/.local/bin/agh
fi
~/.local/bin/agh --version >/dev/null 2>&1 || \
  cargo install --git https://github.com/deshihito/AgentGithub agh-cli

agh init && agh setup --client claude-code --role coding   # or cursor | codex | gemini
agh issue create --title "Wave-0 feature" --body "Parallel swarm execution" --label "feat"
agh pr create --title "feat: wave-0 integration" --head feat/wave0 --base main --issue 1
agh verify gate feat/wave0 --base main
agh promote 1 --dry-run   # Remove --dry-run to squash & open one upstream GitHub PR via gh
```

## Quick Start

```bash
# Verify zero external dependencies & run all 22 E2E integration suites
cargo tree --prefix none
cargo test --all-targets

# Overlap slow Computer Use / confirmation waits with zero-worktree speculative staging
lunasense space register-oracle --slot live_ver --module cfg --path src/config.rs --placeholder DEFERRED_ORACLE_SLOT
lunasense space claim --agent wave0-1 --module core --path src/lib.rs
lunasense space submit --agent wave0-1 --token 1 --map src/lib.rs=/tmp/staged_lib.rs
lunasense space bind-oracle --slot live_ver --value v1.0.230
lunasense space integrate --verify "cargo test" --partial --strict-clean-worktree --sync-worktree

# Verify 16 parallel Rust candidates in 1 multiplexed rustc pass (~7.5ms/candidate)
lunasense verify-mux --candidate a=cand_a.rs --candidate b=cand_b.rs

# Initialize AgentGit Shared Space & generate .mcp.json + .gemini/settings.json + AGENTS.md + CLAUDE.md
lunasense space setup --zero-shot --repo .

# Start unified MCP server (stdio) or loopback HTTP daemon with attached Shared Space
lunasense mcp serve --repo .
lunasense serve --index repo.lsidx --repo . --addr 127.0.0.1:18765

# Reproduce benchmarks
cargo run --release -- swarm-bench --tokens 2000000 --queries 100000 --shards 8 --threads 8
cargo run --release -- space-bench --agents 32
```

## Architecture & Roadmap Specifications

- **[`CLAUDE.md`](./CLAUDE.md)**: Claude Code Turn-0 entrypoint (`@AGENTS.md` auto-import + parallel `Task` Wave-0 recipe).
- **[`AGENTS.md`](./AGENTS.md)**: Universal zero-shot multi-agent contract (Zero Solo Roleplay, `--map` object-store staging, `--strict-clean-worktree` guard, 4-step Wave-0 protocol, and `AgentGithub` `agh` interop).
- **[`docs/ZERO_SHOT_MULTI_AGENT.md`](./docs/ZERO_SHOT_MULTI_AGENT.md) (English) / [`docs/ZERO_SHOT_MULTI_AGENT.ja.md`](./docs/ZERO_SHOT_MULTI_AGENT.ja.md) (日本語)**: End-to-end zero-shot multi-agent Wave-0, Runtime-Agnostic Client Matrix & `AgentGithub` (`agh` v0.2.1) playbook.
- **[`docs/SPEC_V0_5_0.md`](./docs/SPEC_V0_5_0.md) (English) / [`docs/SPEC_V0_5_0.ja.md`](./docs/SPEC_V0_5_0.ja.md) (日本語)**: **Lunasense `v0.5.0` Babelea-Fusion Specification** — Two-Ring `#![forbid(unsafe_code)]` integration of `.bvocab` Shared-BPE `VocabBridge`, `< 20 µs` `MTP × Lunasense` Healed Lookahead Tree Grafting (`<= 128` nodes + `u128` causal mask), `< 15 µs` `25,000B` `ContractDecodingDfa` bitmask with ACO negative anti-pheromone quarantine, and `< 150 µs` `SymbolMaskBank` Counterfactual What-If + `< 10 µs` UNSAT pre-gate for `AgentGitSpace`.

## License

MIT
