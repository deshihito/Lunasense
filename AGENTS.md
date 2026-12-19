# AGENTS.md — Lunasense `v0.6.0` Universal Multi-Agent Contract

> **100% Runtime-Agnostic CLI Design**: Works identically across **Claude Code** (`CLAUDE.md` + `.mcp.json`), **OpenAI Codex CLI** (`AGENTS.md`), **Cursor** (`.mcp.json` + `AGENTS.md`), and **Gemini CLI** (`.gemini/settings.json` + `AGENTS.md`) via the local `lunasense` CLI and MCP stdio server (`19` tools).

## Hard Rule #0 — Adaptive Fast-Path (`<= 2` Symbols = Direct Edit)

- For tasks touching **`<= 2` symbols** or a single small file, skip subagent spawning and edit directly to avoid orchestration overhead.

## Hard Rule #1 — Zero Solo Roleplay (`>= 3` Symbols or `>= 2` Orthogonal Modules = Real Parallelism)

- **FORBIDDEN**: Simulating multiple workers (`worker-1`, `worker-2`, …) sequentially inside a single agent turn.
- **MANDATORY**: Spawn **real parallel subagents / independent worker processes** in a single wave.

## Hard Rule #2 — Zero Shared-Worktree Contention

- **Symbol-Blitz (`pack` / `blitz`)**: Parallel workers run **zero-tool 1-turn** pure-text generation and return only `@replace <path>::<symbol> ... @end` blocks; the orchestrator merges and verifies via `lunasense blitz --partial --fast-rmeta --strict-clean-worktree --sync-worktree`.
- **Shared Space (`space submit --map`)**: File-level workers write **only** to `/tmp/ls_worker_<agent_id>/` and stage directly into `.git/objects` via `--map`. Never edit files directly in the shared repository worktree during parallel execution.

## Mode A — Zero-Tool 1-Turn Symbol-Blitz (Preferred for `>= 3` Symbols / Hub-File Parallel Edits)

```bash
# 1. Extract compact symbol-level context packs
lunasense pack --repo . \
  --target w1=src/mod_a.rs::fn_one::"Update fn_one" \
  --target w2=src/mod_a.rs::fn_two::"Update fn_two" \
  -o /tmp/pack.json

# 2. Dispatch parallel zero-tool subagents returning @replace blocks -> save to /tmp/responses.json

# 3. Merge intra-file edits, run fast .rmeta verification, isolate failing symbols, and sync worktree
lunasense blitz --repo . \
  --responses /tmp/responses.json \
  --partial \
  --fast-rmeta \
  --strict-clean-worktree \
  --sync-worktree
```

## Mode B — AgentGit Shared Space Wave-0 (File-Level Parallelism & Deferred Oracles)

```bash
# 1. Initialize, crystallize shared signatures, and claim exclusive leases
lunasense space init --repo . --branch <branch>
lunasense space crystallize --repo . --branch <branch> --module core \
  --sig "pub fn run() -> Result<(), String>;"
lunasense space claim --repo . --branch <branch> --agent w1 --module mod_a --path src/mod_a.rs
lunasense space claim --repo . --branch <branch> --agent w2 --module mod_b --path src/mod_b.rs

# 2. Workers write to /tmp/ls_worker_<id>/ and stage directly into .git/objects
lunasense space submit --repo . --branch <branch> --agent w1 --token 1 \
  --map src/mod_a.rs=/tmp/ls_worker_w1/mod_a.rs -m "feat(mod_a)"

# 3. Clean-room synthesis & atomic worktree sync
lunasense space integrate --repo . --branch <branch> \
  --verify "cargo test --all-targets" \
  --strict-clean-worktree \
  --sync-worktree
```

## Repository Invariants

1. `#![forbid(unsafe_code)]` on core `lunasense` crate.
2. `0` external Cargo dependencies (`cargo tree --prefix none` outputs exactly 1 line: `lunasense v0.6.0 ...`).
3. Clean verification gate before merge:
   ```bash
   cargo fmt --check
   cargo tree --prefix none
   cargo test --all-targets
   cargo clippy --all-targets -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
   ```
