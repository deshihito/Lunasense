@AGENTS.md

# CLAUDE.md — Lunasense `v0.5.0` Claude Code Wave-0 Entrypoint

> **100% Runtime-Agnostic CLI Design**: `Lunasense` + `deshihito/AgentGithub` (`agh` `v0.2.1`) is completely vendor- and cloud-agnostic — zero Gemini or proprietary lock-in. It runs identically in **Claude Code** (`CLAUDE.md` + `.mcp.json`), **OpenAI Codex CLI** (`AGENTS.md`), **Cursor** (`.mcp.json` + `AGENTS.md`), and **Gemini CLI** (`.gemini/settings.json` + `AGENTS.md`) via the local `lunasense` CLI and MCP stdio server.

The `@AGENTS.md` import above automatically loads the full universal Wave-0 & `AgentGithub` contract on Turn 0. Below is the concise **Claude Code-specific Wave-0 recipe**.

## Claude Code Wave-0 Parallel Execution Recipe

1. **Pre-Flight Contracts & Exclusive Leases (Orchestrator — single turn)**
   - Initialize the shared space and crystallize shared public signatures (`struct`, `enum`, `trait`, `fn`) before spawning any worker.
   - Run `lunasense space claim` once per orthogonal module (`>= 2` modules) and capture each returned `fencing_token`, leased path list, and 1-hop `rendered_prompt`:
     ```bash
     lunasense space init --repo . --branch feat/wave0
     lunasense space crystallize --repo . --branch feat/wave0 --module mod_a \
       --sig "pub fn run_a() -> Result<(), String>;"
     lunasense space claim --repo . --branch feat/wave0 \
       --agent wave0-a --module mod_a --path src/mod_a.rs --goal "Implement mod_a"
     lunasense space claim --repo . --branch feat/wave0 \
       --agent wave0-b --module mod_b --path src/mod_b.rs --goal "Implement mod_b"
     ```
2. **Spawn Parallel `Task` Subagents in ONE Turn (Zero Solo Roleplay)**
   - **FORBIDDEN**: Playing `worker-1`, `worker-2`, … sequentially in one Claude Code turn or single process.
   - **MANDATORY**: Emit **`>= 2` parallel Claude Code `Task` tool calls in a single assistant turn**, giving each `Task` subagent only its `agent_id`, `fencing_token`, leased paths, isolated scratch directory `/tmp/ls_worker_<agent_id>/`, and 1-hop `rendered_prompt`.
3. **Isolated Scratch & Object-Store Staging (Inside Each `Task` Subagent)**
   - Write **ONLY** to `/tmp/ls_worker_<agent_id>/`. **NEVER** edit files inside the shared repository worktree.
   - Mechanical enforcement: `ensure_leased_worktree_clean` (`--strict-clean-worktree` / automatic leased-path dirty-worktree rejection on `--sync-worktree`) rejects integration if any leased or tracked file in the shared worktree was modified directly.
   - Stage straight into Git's object store (CLI or MCP `space_submit` with `src_path`):
     ```bash
     lunasense space submit --repo . --branch feat/wave0 \
       --agent wave0-a --token 1 \
       --map src/mod_a.rs=/tmp/ls_worker_wave0-a/mod_a.rs \
       -m "feat(mod_a): implement wave-0 changes"
     ```
   - Each `Task` subagent returns its JSON `WorkerStageReceipt` (`git_ref`, `commit_oid`, `files_staged`).
4. **Atomic Integration & `AgentGithub` Promotion (Orchestrator)**
   - Run the fail-closed clean-room synthesis gate with mechanical worktree-cleanliness enforcement:
     ```bash
     lunasense space integrate --repo . --branch feat/wave0 \
       --verify "cargo test --all-targets" \
       --strict-clean-worktree \
       --sync-worktree
     ```
   - Promote via `deshihito/AgentGithub` (`agh` `v0.2.1`):
     ```bash
     agh pr create --title "feat: wave-0 integration" --head feat/wave0 --base main --issue 1
     agh verify gate feat/wave0 --base main
     agh promote 1 --dry-run   # Remove --dry-run to push & open upstream PR via gh
     ```

## Repository Invariants

- `#![forbid(unsafe_code)]` on core `lunasense` crate
- `0` external Cargo dependencies (`cargo tree --prefix none` outputs exactly 1 line)
- `cargo test --all-targets && cargo clippy --all-targets -- -D warnings && cargo doc --no-deps`
