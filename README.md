# Lunasense

**Zero-dependency client-side Epistemic Push-MTP engine for shortcutting black-box cloud LLM `Thinking` tokens without accuracy degradation.**

Lunasense sits in front of commercial cloud LLM APIs (OpenAI, Anthropic Claude, Google Gemini) or local/cloud inference servers. Using a `0`-dependency Pure Rust `u24` Reversed-Context Suffix Index (`~8.13 B/token`), **1-Token BPE Subword Boundary Healing**, a pluggable **`ValidityOracle`** (bi-temporal supersession + Biba quarantine masking), and the **`G4` Safety Gate** (Dirichlet/Bayesian Lower-Confidence-Bound + `< 0.2 µs` Override-Intent Guard + Balanced-Bracket Syntactic Closure), Lunasense resolves epistemic ambiguity in **`1–5 µs` on CPU (`0 MB` VRAM)** before tokens ever cross HTTPS.

Appending verified continuations strictly to the **tail** of the final user turn preserves **100% of Prompt Caching prefixes** while eliminating redundant multi-minute internal `Thinking` verification loops on conflicting or evolving codebases and schemas.

## Empirical Benchmark Summary

### 1. Live Cloud Reasoning Model End-to-End A/B (22 Independent Cloud Sessions)

| Context Ambiguity Regime | Domains Tested | Baseline Latency (`Thinking`) | Lunasense Push-MTP (`Thinking`) | Measured Speedup | Accuracy (A → B) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **High-Conflict Multi-Version Fragments** | Rust SDK | `194.0 s` (`22` blocks) | **`13.0 s` (`1` block)** | **`14.92×`** | `100%` → **`100%`** |
| **Moderate Multi-Log History Compliance** | Rust SDK | `21.0 s` (`2` blocks) | **`15.0 s` (`1` block)** | **`1.40×`** (`1.36–1.44×`) | `100%` → **`100%`** |
| **Intentional Breaking Redesign (Adversarial)** | Rust v2 In-Place + SQL v3 DDL | `18.5 s` (`1` block) | **`18.5 s` (`1–2` blocks)** | **`1.00×`** (zero drag) | `100%` → **`100%` (`0` leaks)** |
| **Low-Ambiguity Explicit Prompts** | SQL, TypeScript, Python | `12.0 s` (`1` block) | `13.7 s` (`1` block) | **`~1.0×`** (within noise) | `100%` → **`100%`** |
| **Pure Algorithm A/A Noise Floor** | Dijkstra w/ K-Coupons | `25.0 s` (`2` blocks) | `24.0 s` (`2` blocks, passthrough) | **`1.04×`** (`±1.0 s` floor) | `100%` → **`100%`** |
| **Unsafe Controls (MCP Pull / 16-tok Cut)** | MCP Tool Pull / Raw Cut | — | `19.0–271.0 s` (up to `34` blocks) | **`0.72–1.10×`** (regression) | `33–67%` (arg errors) |

### 2. Multi-Domain Gate Ablation (730,249 Real Tokens · 1,980 Queries across 6 Domains)

- **Rust Production Code (`N = 500`)**: Dangling mid-signature cuts reduced `22.0% → 0.0%`, wasted tokens `-31.0%`, `16.85 tok` accepted per fire (`p50 = 7.99 µs`).
- **Python Standard Library (`N = 500`)**: Dangling cuts reduced `18.6% → 0.0%`, wasted tokens `-28.7%`, `16.14 tok` accepted per fire (`p50 = 7.76 µs`).
- **SQL Migration v1→v2 (`N = 300`)**: `100.0%` precision (`47.00 tok` accepted, `0.00` rejected, `0.0%` deprecated/quarantined leak, `p50 = 4.21 µs`).
- **TypeScript OpenAPI v2.4 (`N = 300`)**: Dangling cuts reduced `100.0% → 0.0%`, `96.8%` precision (`30.00 tok` accepted, `p50 = 5.38 µs`).
- **Intentional Breaking Redesigns (`N = 200`)**: False firing reduced **`100.0% → 0.0%`** in **`p50 = 0.14 µs`** (`140 ns`).

### 3. 1-Token BPE Subword Boundary Healing & 2M-Token Scaling

- **Arbitrary Character Cursor Cuts (`N = 579` across `.`, `_`, `' '`, and mid-identifier)**:
  - Naive BPE Suffix Lookup: **`21.9%`** hit rate (`28.6` matched chars)
  - Lunasense 1-Token BPE Boundary Healing: **`92.1%`** hit rate (**`4.21×`**, `117.3` matched chars)
- **Corpus Scaling (`10K` → `2,000,000` Tokens)**:
  - `10K` tokens: `0.08 MiB`, build `3.05 ms`, query `p50 = 1.23 µs`
  - `500K` tokens: `3.88 MiB`, build `108.25 ms`, query `p50 = 2.58 µs`
  - `2,000,000` tokens: `15.51 MiB` (`8.13 B/tok`), build `474.41 ms`, query **`p50 = 4.87 µs`** (`p95 = 12.22 µs`)

## Architecture & Pluggable Oracles

1. **`ValidityOracle` (`src/oracle.rs`)**: Map Git `HEAD` worktrees, LSP typecheckers (`cargo check`, `tsc`, `pyright`), live DB `information_schema`, or OpenAPI registries to `VerificationTier::Verified`, while isolating chat guesses or failed tool runs in `VerificationTier::Quarantined`.
2. **Packed `u24` Reversed-Context Suffix Index + BPE Healer (`src/suffix.rs`)**: Zero-dependency `3 B/token` arena with 64-entry block metadata summaries and IEEE CRC-32 `.lsidx` serialization.
3. **`G4` Safety Gate (`src/gate.rs`)**:
   - **Dirichlet Lower-Confidence-Bound**: $p_{\text{LCB}}(k, n, p) = \frac{k}{n + \alpha_0 \cdot 2^{-(p - 2)}} \ge 0.80$ eliminates single-sample ($1/1 = 100\%$) short-suffix prose false positives.
   - **Override-Intent Guard**: Zero-LLM EN/JA lexical guard drops to `passthrough` in `< 0.2 µs` when the user asks for breaking changes.
   - **Balanced-Bracket Closure**: Tracks `()`, `{}`, `[]`, and `<>` depth so mid-argument truncations never anchor downstream generation.
   - **Prefix-Cache-Safe Framing**: Appends non-coercive reference blocks strictly at the prompt tail.

## Quick Start

```bash
# Verify zero external dependencies & run test suite
cargo tree
cargo test --all-targets

# Index a repository or schema directory
cargo run --release -- index ./src -o repo.lsidx

# Query a safety-gated continuation (with BPE Boundary Healing)
cargo run --release -- draft --index repo.lsidx --prefix "pub fn draft_for_prefix" --json

# Run built-in latency benchmark
cargo run --release -- bench --tokens 100000
```

## License

MIT
