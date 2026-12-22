@AGENTS.md

# CLAUDE.md — Lunasense `v0.7.1` Claude Code Entrypoint

The `@AGENTS.md` import above loads the universal `v0.7.1` contract on Turn 0.

## Claude Code Execution Recipe

1. **`<= 2` Symbols (Fast-Path)**: Edit directly without spawning subagents.
2. **`>= 3` Symbols or Hub-File Parallel Edits (Zero-Tool Symbol-Blitz)**:
   - Run `lunasense pack --repo . --target ... -o /tmp/pack.json`.
   - Emit parallel `Task` tool calls in **one turn** instructing each worker to use **zero tools** and return only `@replace <path>::<symbol> ... @end`.
   - Save collected responses to `/tmp/responses.json` and run:
     ```bash
     lunasense blitz --repo . \
       --responses /tmp/responses.json \
       --partial \
       --fast-rmeta \
       --strict-clean-worktree \
       --sync-worktree
     ```
3. **File-Level Parallel Modules (AgentGit Shared Space)**:
   - Claim exclusive leases (`lunasense space claim`), spawn parallel `Task` workers writing only to `/tmp/ls_worker_<agent_id>/` and staging via `lunasense space submit --map`, then finalize with:
     ```bash
     lunasense space integrate --repo . --branch <branch> \
       --verify "cargo test --all-targets" \
       --strict-clean-worktree \
       --sync-worktree
     ```

## Repository Invariants

- `#![forbid(unsafe_code)]` on core `lunasense` crate
- `0` external Cargo dependencies (`cargo tree --prefix none` outputs 1 line: `lunasense v0.7.1 ...`)
- `cargo fmt --check && cargo test --all-targets && cargo clippy --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`
