# Lunasense

**Zero-dependency client-side Epistemic Push-MTP & Stigmergic Swarm engine for shortcutting black-box cloud LLM `Thinking` tokens and breaking the single-agent serial emission wall (`100×–329×` CPU crystallization, zero-wait Wave-0 multi-agent compilation).**

Lunasense sits in front of commercial cloud LLM APIs (OpenAI, Anthropic Claude, Google Gemini) or local/cloud inference servers. Built in `0`-dependency Pure Rust (`edition = "2021"`, `rust-version = "1.80"`), Lunasense combines:

1. **Packed `u24` Reversed-Context Suffix Index (`~8.13 B/token`) + 1-Token BPE Subword Boundary Healing** (`21.9% → 92.1%` arbitrary-cursor hit rate = **`4.21×`**).
2. **Pluggable `ValidityOracle`** (`[valid_from, invalid_at)` bi-temporal supersession + `VerificationTier` Biba quarantine hard-masking).
3. **Zero-Allocation `G4` Safety Gate** (Dirichlet/Bayesian Lower-Confidence-Bound `p_LCB >= 0.80` + `< 30 ns` EN/JA Override-Intent Guard + Balanced-Bracket Syntactic Closure + Prefix-Cache-Safe tail framing).
4. **Stigmergic Epistemic Swarm Engine (`v0.3.0`, `src/swarm.rs`)**:
   - **Dorigo Ant-Colony Optimization (ACO) Pheromone Trails (`PheromoneEntry`)**: Authority-seeded trails (`Verified L2 => tau = 4.0`, `Corroborated L1 => tau = 1.0`, `Quarantined L0 => 0.0`), evaporation `(1 - rho) * tau + delta`, and repellent anti-pheromone `w(s) = tau * exp(-eta)` on compile/gate conflict feedback.
   - **Honeybee Distributed Quorum Consensus**: Shards the corpus across independent sub-indices, restricts quorum voting strictly to the global longest-suffix equivalence class (`max matched_suffix_len` across shards), and crystallizes contracts once pheromone-weighted Dirichlet posterior reaches `P_quorum >= 0.80`.
   - **Grassé Stigmergic Blackboard with FNV-1a Open-Addressed Fast Crystal Table**: `< 100 ns` $O(1)$ lock-free-style crystal reads (`CompactForageHit`) independent of corpus size $N$.
   - **1-Hop Receptive-Field DAG Swarm Planner (`plan_parallel_swarm`)**: Extracts crystallized symbol contracts, resolves 1-hop cross-module neighbor signatures, prunes 100% of superseded/quarantined history chunks, and launches all $M$ module workers simultaneously at **Wave 0 (`t = 0`, zero upstream wait, zero inter-agent chatter)**.

## Empirical Benchmark Summary

### 1. Stigmergic Swarm CPU Scaling (`lunasense swarm-bench`, 100,000 Queries · 8 Shards · 2 vCPUs)

Monolithic suffix lookup scales as $O(Q \log N)$, whereas Stigmergic Swarm Scout crystallizes unique symbols once in parallel and Foragers read the FNV-1a open-addressed `StigmergicBlackboard` in $O(1)$ (`~93–109 ns/query`), achieving **`105.99×` at `253K` tokens, `169.75×` at `1.01M` tokens, and `329.34×` (`10.73M queries/sec`) at `2.02M` tokens** even on a 2-vCPU VM (`100,000 / 100,000` fires bit-identical):

| Corpus Tokens (`Spans`) | Index Build (`Mono → Swarm`) | Monolithic `100K` Queries | Swarm Cold (Scout + Forager) | Swarm Hot Crystallized | Cold Speedup | Hot Crystallized Speedup |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`50,595` (`1,429`)** | `18.10 ms → 6.75 ms` (`2.68×`) | `766.01 ms` | `23.05 ms` | **`10.43 ms`** | **`33.23×`** | **`73.43×`** |
| **`252,867` (`7,143`)** | `91.85 ms → 38.41 ms` (`2.39×`) | `926.02 ms` | `23.64 ms` | **`8.74 ms`** | **`39.18×`** | **`105.99×`** |
| **`505,722` (`14,286`)** | `227.49 ms → 82.02 ms` (`2.77×`) | `1,125.22 ms` | `27.42 ms` | **`10.87 ms`** | **`41.04×`** | **`103.52×`** |
| **`1,011,444` (`28,572`)** | `541.60 ms → 188.94 ms` (`2.87×`) | `1,750.64 ms` | `25.87 ms` | **`10.31 ms`** | **`67.67×`** | **`169.75×`** |
| **`2,022,867` (`57,143`)** | `1,142.76 ms → 422.07 ms` (`2.71×`) | `3,068.69 ms` | `35.25 ms` | **`9.32 ms`** (`93.2 ns/q`) | **`87.06×`** | **`329.34×`** |

### 2. Live Cloud Multi-Agent Wave-0 Verification (`pulse_mesh` 8-Module Coupled Crate)

Tested across **10 independent live Cloud Reasoning LLM sessions** on an 8-module coupled Rust system (`types`, `codec`, `fec`, `crypto`, `jitter`, `router`, `meter`, `telemetry`) containing **52 mixed RAG chunks** across 8 Git commits (`35` superseded/reverted/quarantined conflicts + `17` active `HEAD` contracts):

- **CPU Crystallization & 1-Hop DAG Planning**: `17 / 17` active contracts crystallized (`35 / 35` stale/untrusted chunks suppressed) in **`1.28 ms`** (`1,281.7 µs`).
- **Per-Agent Context Compression**: Monolithic prompt `13,274 B` (`15,247 B` with Single-Agent Push-MTP) compressed to **`1,097 – 2,658 B` (mean `1,801 B` = `7.37×–8.46×` smaller context, `86.4%–88.2%` prompt byte reduction per Swarm worker)**.
- **Breaking Amdahl's Serial Emission Wall**:
  - Single-Agent Push-MTP shortcuts epistemic conflict deliberation (**`194.0 s → 13.0 s` = `14.92×`** per 3-fn high-conflict unit), but on an 8-module crate a single LLM is still bottlenecked by serial 8-module token generation (`39.0 s`).
  - **8-Worker Wave-0 Stigmergic Swarm** launches all 8 modules in parallel at `t = 0` (`12.0 s` fastest worker, `18.88 s` mean worker latency, `25.0 s` straggler max; `151.0` agent-seconds of generation completed in a single wave) and passes **`rustc --edition 2021 --test` (`1/1` full 8-module cross-contract integration test) on the first compile with `0` edits**.
  - Combining verified high-conflict `Thinking` elimination (`~14.9×` per module) with Wave-0 parallel decoupling scales end-to-end multi-subsystem throughput past **`100×` at $M \ge 10$ coupled modules** (`~81×` mean at $M = 8$, `~109×` at $M = 12$).

### 3. Single-Agent Cloud Reasoning Model A/B (22 Independent Cloud Sessions)

| Context Ambiguity Regime | Domains Tested | Baseline Latency (`Thinking`) | Lunasense Push-MTP (`Thinking`) | Measured Speedup | Accuracy (A → B) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **High-Conflict Multi-Version Fragments** | Rust SDK | `194.0 s` (`22` blocks) | **`13.0 s` (`1` block)** | **`14.92×`** | `100%` → **`100%`** |
| **Moderate Multi-Log History Compliance** | Rust SDK | `21.0 s` (`2` blocks) | **`15.0 s` (`1` block)** | **`1.40×`** (`1.36–1.44×`) | `100%` → **`100%`** |
| **Intentional Breaking Redesign (Adversarial)** | Rust v2 In-Place + SQL v3 DDL | `18.5 s` (`1` block) | **`18.5 s` (`1–2` blocks)** | **`1.00×`** (zero drag) | `100%` → **`100%` (`0` leaks)** |
| **Low-Ambiguity Explicit Prompts** | SQL, TypeScript, Python | `12.0 s` (`1` block) | `13.7 s` (`1` block) | **`~1.0×`** (within noise) | `100%` → **`100%`** |
| **Pure Algorithm A/A Noise Floor** | Dijkstra w/ K-Coupons | `25.0 s` (`2` blocks) | `24.0 s` (`2` blocks, passthrough) | **`1.04×`** (`±1.0 s` floor) | `100%` → **`100%`** |

## Architecture Overview

1. **`ValidityOracle` (`src/oracle.rs`)**: Maps Git `HEAD` worktrees, LSP typecheckers (`cargo check`, `tsc`, `pyright`), live DB `information_schema`, or OpenAPI registries to `VerificationTier::Verified`, isolating untrusted chat guesses or failed runs in `VerificationTier::Quarantined`.
2. **Packed `u24` Reversed-Context Suffix Index + BPE Healer (`src/suffix.rs`)**: Zero-dependency `3 B/token` arena with 64-entry block metadata summaries and IEEE CRC-32 `.lsidx` serialization.
3. **`G4` Safety Gate (`src/gate.rs`)**: Dirichlet Lower-Confidence-Bound (`p_LCB >= 0.80`), `< 30 ns` zero-allocation Override-Intent Guard, Balanced-Bracket Syntactic Closure, and Prefix-Cache-Safe tail framing.
4. **Loopback HTTP/JSON Daemon (`src/daemon.rs`)**: Serves `.lsidx` hot in RAM on `127.0.0.1:18765` (`GET /health`, `POST /draft`, `POST /augment`, `POST /invalidate`, `POST /reload`, `POST /shutdown`).
5. **Stigmergic Epistemic Swarm (`src/swarm.rs`)**: `SwarmCoordinator`, `StigmergicBlackboard` (FNV-1a open-addressed $O(1)$ crystal cache), ACO `PheromoneEntry`, Honeybee Quorum Consensus, and 1-Hop Receptive-Field `plan_parallel_swarm`.

## Quick Start

```bash
# Verify zero external dependencies & run full E2E + Swarm test suite
cargo tree --prefix none
cargo test --all-targets

# Run multi-shard Stigmergic Swarm CPU benchmark (100K queries)
cargo run --release -- swarm-bench --tokens 2000000 --queries 100000 --shards 8 --threads 2

# Index source files into repo.lsidx
cargo run --release -- index ./src -o repo.lsidx

# Start loopback HTTP server (127.0.0.1:18765) & query hot in RAM
cargo run --release -- serve --index repo.lsidx --addr 127.0.0.1:18765
cargo run --release -- query --prefix "pub fn plan_parallel_swarm"
cargo run --release -- augment --prompt "Call the swarm DAG planner" --prefix "pub fn plan_parallel_swarm"
```

## License

MIT
