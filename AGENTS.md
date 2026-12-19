# AGENTS.md — Lunasense `v0.5.0` Universal Multi-Agent Contract

> **100% Runtime-Agnostic CLI Design (Zero Vendor / Cloud Lock-In)**: `Lunasense` + `deshihito/AgentGithub` (`agh` `v0.2.1`) works identically across **Claude Code** (`CLAUDE.md` + `.mcp.json`), **OpenAI Codex CLI** (`AGENTS.md`), **Cursor** (`.mcp.json` + `AGENTS.md`), and **Gemini CLI** (`.gemini/settings.json` + `AGENTS.md`).
> Running `lunasense space setup --zero-shot --repo .` automatically scaffolds `.mcp.json`, `.gemini/settings.json`, `AGENTS.md`, and `CLAUDE.md` (via `render_zero_shot_claude_md` / `render_zero_shot_agents_md`), preserving existing files unless `--force-agents-md` is passed.
> Every AI coding agent inspecting this repository MUST follow these rules on the first turn to reproduce genuine parallel Wave-0 execution with `Lunasense AgentGitSpace` (inner loop) and `deshihito/AgentGithub` `agh` v0.2.1 (outer loop).

---

## Hard Rule #1 — Zero Solo Roleplay (`>= 2` Orthogonal Modules = Mandatory Real Parallelism)

- **FORBIDDEN**: Simulating multiple workers (`worker-1`, `worker-2`, …) sequentially inside a single agent turn or single process and labeling the output as "parallel multi-agent execution".
- **MANDATORY**: Whenever a task touches **`>= 2` orthogonal modules or disjoint file sets**, the orchestrator **MUST**:
  1. Acquire exclusive pre-write leases via `lunasense space claim` (one lease per worker, receiving a monotonic `fencing_token`).
  2. Spawn **real parallel subagents / independent worker processes** in Wave 0 (e.g., Claude Code parallel `Task` tool calls, OpenAI Codex CLI parallel background sessions, Cursor parallel agent panes, or Gemini CLI parallel subagent invocations).
  3. Pass each worker **only** its assigned `fencing_token`, leased file list, and 1-hop `rendered_prompt` — never dumping the whole repo.

## Hard Rule #2 — Zero Shared-Worktree Contention (`--map` / `src_path` Object-Store Staging + Mechanical Guard)

- **FORBIDDEN**: Parallel workers editing files directly inside the shared repository working tree (causes dirty-tree races, partial reads, and merge conflicts).
- **MANDATORY**: Every worker writes its edited files into its own **isolated scratch directory** (e.g., `/tmp/ls_worker_<agent_id>/` or its harness sandbox directory) and stages directly into `.git/objects` via:
  - **CLI**: `lunasense space submit --agent <id> --token <N> --map <repo_rel_path>=<isolated_scratch_file>`
  - **MCP**: `space_submit` with `src_path` pointing at the isolated scratch file.
- **Mechanical Anti-Cheating Worktree Guard**: `AgentGitSpace::ensure_leased_worktree_clean(strict_all_tracked: bool)` enforces isolation mechanically at integration time:
  - Any `--sync-worktree` integration **automatically rejects** dirty working-tree modifications on leased file paths.
  - Passing `--strict-clean-worktree` (MCP: `strict_clean_worktree: true`) rejects integration if **any tracked file** in the repository worktree is dirty.
- All staging goes straight into Git's content-addressable object store (`git hash-object -w`, `refs/lunasense/space/*`, mirrored to `refs/agh/swarm/state`). Only the orchestrator updates the working tree via `--sync-worktree` after clean-room verification passes.

---

## Exact 4-Step Wave-0 Execution Protocol

Copy and run these exact steps verbatim (replace `<repo>` with `.` or your repository path, and `<branch>` with your target feature branch).

### Step 1 — Orchestrator Setup, Crystallize & Exclusive Leases

```bash
# Emit .mcp.json, .gemini/settings.json, AGENTS.md, and CLAUDE.md (non-clobber unless --force-agents-md)
lunasense space setup --zero-shot --repo <repo>
lunasense space guide

# Build the local Epistemic Push-MTP index and initialize the shared space
lunasense index src/ -o /tmp/repo.lsidx --tier verified
lunasense space init --repo <repo> --branch <branch>

# Crystallize shared cross-module public signatures (1-hop neighbor contracts)
lunasense space crystallize --repo <repo> --module core \
  --sig "pub fn zero_shot_orchestration_instructions() -> &'static str;"

# Claim one exclusive lease per orthogonal module (note each returned fencing_token)
lunasense space claim --repo <repo> --branch <branch> \
  --agent wave0-a --module mod_a --path src/mod_a.rs --goal "Implement mod_a"
lunasense space claim --repo <repo> --branch <branch> \
  --agent wave0-b --module mod_b --path src/mod_b.rs --goal "Implement mod_b"
```

### Step 2 — Parallel Wave-0 Workers (Isolated Scratch + `--map` Staging)

Spawn `wave0-a`, `wave0-b`, … **concurrently** in Wave 0. Each worker:
1. Reads **only** its leased files and its 1-hop `rendered_prompt` (plus `fencing_token = N`).
2. Writes edits exclusively to `/tmp/ls_worker_<id>/...` (never touching `<repo>`).
3. If a public signature must change mid-flight, runs the counterfactual pre-check **before** staging:
   ```bash
   lunasense space what-if --repo <repo> \
     --change "sig:my_fn=pub fn my_fn(x: u64) -> Result<()>"
   ```
   (or calls MCP `propose_contract_delta` / `space_what_if` so only 1-hop dependent workers receive targeted delta notices).
4. Stages directly into `.git/objects`:
   ```bash
   lunasense space submit --repo <repo> --branch <branch> \
     --agent wave0-a --token 1 \
     --map src/mod_a.rs=/tmp/ls_worker_wave0-a/mod_a.rs \
     -m "feat(mod_a): implement wave-0 changes"
   ```
5. **Overlapping slow external checks (oracles / Computer Use / CI waits)**: Do not block Wave-0 workers. Register a placeholder slot before staging, bind the resolved value later, or abort cleanly on failure:
   ```bash
   lunasense space register-oracle --repo <repo> --slot live_ver --module cfg \
     --path src/config.rs --placeholder DEFERRED_ORACLE_SLOT
   # ... Wave-0 workers continue staging in parallel ...
   lunasense space bind-oracle --repo <repo> --slot live_ver --value v0.5.0
   # If an oracle or worker must be discarded:
   lunasense space abort --repo <repo> --slot live_ver   # or --agent wave0-a
   ```

### Step 3 — Orchestrator Clean-Room Synthesis Gate

Once all Wave-0 workers return their `WorkerStageReceipt` JSON (`commit_oid`, `git_ref`, `files_staged`), run the single-pass atomic integration gate:

```bash
lunasense space integrate --repo <repo> --branch <branch> \
  --verify "cargo test --all-targets" \
  --strict-clean-worktree \
  --sync-worktree
```

What `integrate` executes atomically:
1. **Mechanical Worktree Guard (`ensure_leased_worktree_clean`)**: Automatic dirty-worktree rejection on leased paths during `--sync-worktree`, plus full tracked-file check when `--strict-clean-worktree` is set (MCP: `strict_clean_worktree: true`).
2. **`< 50 µs` UNSAT Pre-Gate**: Checks leased path/symbol disjointness and contract constraints before touching Git or `rustc`.
3. **In-Memory Tree Synthesis**: Merges all $N$ worker commits via `git update-index --index-info` and `git merge-tree --write-tree` (no duplicate worktrees).
4. **Clean-Room Verification**: Runs `--verify` against the synthesized tree; on compile/test failure, pinpoints the culprit worker and deposits ACO anti-pheromone.
5. **Atomic Ref Advance**: Commits via `git update-ref --stdin` and syncs the working tree only after verification passes.

### Step 4 — `AgentGithub` (`agh` v0.2.1) Outer-Loop Governance Interop

`Lunasense AgentGitSpace` is the **sub-millisecond Wave-0 inner loop** (leases, 1-hop context crystallization, `--map` object staging, in-memory wave synthesis). It mirrors swarm state to `refs/agh/swarm/state` and fires `.git/agh/hooks.toml`.

[`deshihito/AgentGithub`](https://github.com/deshihito/AgentGithub) (`agh` v0.2.1) is the **local-first outer-loop governance forge** (`refs/agh/*`, `.git/agh/cache.redb`):

```bash
# 1. Install agh v0.2.1 (glibc-safe / architecture fallback for Ubuntu 22.04 glibc 2.35+)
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
# Automatic fallback if binary fails on older glibc (e.g., Ubuntu 22.04 glibc 2.35 vs GLIBC_2.39) or unsupported arch:
~/.local/bin/agh --version >/dev/null 2>&1 || \
  cargo install --git https://github.com/deshihito/AgentGithub agh-cli

# 2. Initialize refs/agh/* and configure your coding client MCP server + hooks
agh init
agh setup --client claude-code --role coding   # or cursor | codex | gemini
agh setup --hooks-example > .git/agh/hooks.toml

# 3. Track work as local Git-native Issues & PRs (zero GitHub API rate limits)
agh issue create --title "Wave-0 feature" --body "Track parallel swarm wave" --label "feat"
agh pr create --title "feat: wave-0 integration" --head <branch> --base main --issue 1

# 4. Replay conflicts, plan waves & enforce Admin-isolated clean-room gate (refs/agh/verify/suite)
agh verify replay-all
agh plan-queue --base main
agh verify register-suite --name "workspace-tests" --cmd "cargo test --all-targets"
agh verify gate <branch> --base main

# 5. Squash local exploration into ONE clean upstream GitHub PR
agh promote 1 --dry-run   # Remove --dry-run to push & open upstream PR via gh
```

---

## Repository Invariants (Mandatory Gate Criteria)

Every commit and Wave-0 integration MUST satisfy all three invariants:

1. **`#![forbid(unsafe_code)]`**: Enabled on core `lunasense` crate — no `unsafe` blocks allowed anywhere outside opt-in FFI (`crates/lunasense-ffi`).
2. **`0` External Cargo Dependencies**: `cargo tree --prefix none` MUST output exactly **1 line** (`lunasense v0.5.0 ...`).
3. **`0` Clippy / Rustdoc Warnings**: Verify clean builds with:
   ```bash
   cargo tree --prefix none
   cargo test --all-targets
   cargo clippy --all-targets -- -D warnings
   cargo doc --no-deps
   ```

---

## Related Documentation

- [`CLAUDE.md`](./CLAUDE.md) — Claude Code Turn-0 entrypoint (`@AGENTS.md` + parallel `Task` recipe)
- [`README.md`](./README.md) — Overview, benchmarks, and quick start
- [`docs/ZERO_SHOT_MULTI_AGENT.md`](./docs/ZERO_SHOT_MULTI_AGENT.md) / [`docs/ZERO_SHOT_MULTI_AGENT.ja.md`](./docs/ZERO_SHOT_MULTI_AGENT.ja.md) — Full zero-shot multi-agent playbook (EN / JA)
- [`docs/SPEC_V0_5_0.md`](./docs/SPEC_V0_5_0.md) / [`docs/SPEC_V0_5_0.ja.md`](./docs/SPEC_V0_5_0.ja.md) — `v0.5.0` Babelea-Fusion specification (EN / JA)
