# Lunasense v0.5.0 Zero-Shot Multi-Agent Subagent & `AgentGithub` (`agh`) Interop Playbook

**[English](./ZERO_SHOT_MULTI_AGENT.md) | [日本語](./ZERO_SHOT_MULTI_AGENT.ja.md)**

- **Target Release**: `deshihito/Lunasense` `v0.5.0` (`#![forbid(unsafe_code)]`, 0 external dependencies)
- **Companion Forge**: `deshihito/AgentGithub` (`agh` `v0.2.1`)
- **Related Specifications**: [`docs/SPEC_V0_5_0.md`](./SPEC_V0_5_0.md) | [`docs/SPEC_V0_5_0.ja.md`](./SPEC_V0_5_0.ja.md)

This playbook enables any local or cloud CLI coding agent (**Claude Code**, **OpenAI Codex CLI**, **Cursor**, **Gemini CLI**, or multi-process shell workers — **100% runtime-agnostic, zero vendor/cloud lock-in**) to execute genuine **Wave-0 parallel multi-agent development** with **0% working-tree conflict**, **sub-150 µs counterfactual blast-radius checks**, and **two-tier interoperability with `AgentGithub` (`agh`)**—without human micromanagement.

---

## 0. Canonical Git Ref & State Layout

All Lunasense and `AgentGithub` coordination metadata lives inside Git's immutable object database. Working trees stay clean during parallel synthesis.

| Git Ref / Local Path | Owner | Purpose |
| :--- | :--- | :--- |
| `refs/lunasense/space/state` | `lunasense space` | Serialized `AgentGitSpace` snapshot (wave ID, crystallized contracts, active leases, intents, oracle slots, constraints). |
| `refs/agh/swarm/state` | `lunasense space` (mirror) | Live atomic compatibility mirror updated alongside `refs/lunasense/space/state` so `agh` tooling observes swarm state. |
| `refs/lunasense/space/workers/<agent>` | Parallel Worker | Isolated staged commit/blob ref per worker (`0` working-tree locks, `0` worktrees needed). |
| `refs/lunasense/verify/runs/wave-<N>` | `lunasense space integrate` | Immutable clean-room verification & UNSAT/MUC audit receipt for Wave `<N>`. |
| `refs/agh/issues/*` | `agh issue` | Local Git-native Issues (zero GitHub API rate limits). |
| `refs/agh/prs/*` | `agh pr` | Worktree-isolated local Pull Requests. |
| `refs/agh/verify/suite` | `agh verify` | Admin-isolated clean-room verification test suite (anti-reward-hacking overlay). |
| `refs/agh/lineage/*` | `agh lineage` | Conflict and verification lineage records for `agh plan-queue`. |
| `.git/lunasense/hooks.toml` or `.git/agh/hooks.toml` | Shared Hook Dispatch | Optional local lifecycle hook config triggered on `on_contract_crystallized`, `on_intent_created`, `on_lease_claimed`, `on_worker_aborted`, `on_oracle_registered`, `on_oracle_bound`, `on_contract_delta`, `on_constraint_registered`, `on_worker_staged`, and `on_wave_integrated`. |

> **Atomicity & Fencing Guarantee**: Every `space claim` issues a strictly monotonic `fencing_token`. `space submit` rejects zombie writes carrying a stale token, and `space integrate` advances `refs/heads/<target_branch>` only when `ensure_leased_worktree_clean` (`--strict-clean-worktree` / leased-path dirty check), in-memory `git merge-tree --write-tree`, and the clean-room verification command all succeed.

### 0.1 Runtime-Agnostic Client Matrix (Zero Lock-In)

`lunasense space setup --zero-shot --repo .` scaffolds `.mcp.json`, `.gemini/settings.json`, `AGENTS.md`, and `CLAUDE.md` (via `render_zero_shot_claude_md(repo_name, lunasense_bin)` and `render_zero_shot_agents_md()`), preserving existing files unless `--force-agents-md` is passed.

| Coding Client | Auto-Loaded Entrypoint File | MCP Config Path | Parallel Worker Mechanism | Expected Local Speedup & Promotion |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `CLAUDE.md` (`@AGENTS.md` auto-import) | `.mcp.json` | Parallel `Task` subagent tool calls in one turn | `4×–8×` local speedup + native `git push` / `agh promote` |
| **OpenAI Codex CLI** | `AGENTS.md` | CLI (`lunasense` / `mcp`) | Parallel background Codex CLI sessions | `4×–8×` local speedup + native `git push` / `agh promote` |
| **Cursor** | `AGENTS.md` | `.mcp.json` | Parallel Cursor agent panes / background agents | `4×–8×` local speedup + native `git push` / `agh promote` |
| **Gemini CLI** | `AGENTS.md` | `.gemini/settings.json` | Parallel subagent invocations / multi-process shell | `4×–8×` local speedup + native `git push` / `agh promote` |

---

## 1. Why Agents Drift into Single-Process "Solo Roleplay" & How to Prevent It

### 1.1 The Anti-Pattern: Sequential Solo Roleplay

Without explicit multi-process boundaries, LLMs frequently simulate multi-agent execution inside **one context window and one shell**:

| Anti-Pattern ("Solo Roleplay") | Failure Mode | Genuine Wave-0 Multi-Agent Execution |
| :--- | :--- | :--- |
| One agent calls `space claim` sequentially for `worker-a`, `worker-b`, and `worker-c` in one shell | Zero wall-clock speedup; shared context pollutes modules; all 3 modules inherit one agent's blind spots | `1` Parent Orchestrator calls `crystallize` + `claim`, then dispatches **`N >= 2` separate Subagent / MCP processes** in parallel |
| Multiple workers edit files directly inside the shared repository working tree | Race conditions, partial writes, `index.lock` contention, dirty `git diff` | Each worker writes ONLY to its **own isolated scratch directory** and stages via `--map <rel_path>=<isolated_scratch_file>` (or MCP `src_path`) |
| Workers dump full sibling source files into every prompt | Context bloat, prompt-cache invalidation, stale-signature drift | Inject only the compact **1-hop `rendered_prompt` tail block** (`[Lunasense AgentGit Shared Space ...]`) after the stable task prefix |
| Agent checks `cargo test` inside the live working tree with modified test files | Reward hacking or false positives from untracked edits | Clean-room `space integrate --strict-clean-worktree --verify "..."` (inner loop, enforced by `ensure_leased_worktree_clean`) + Admin-isolated `agh verify gate` (outer loop) |

### 1.2 Hard Anti-Roleplay Rules for Orchestrators

1. **Disjoint Ownership First**: Never spawn workers before `lunasense space crystallize` defines shared public signatures (`struct`, `enum`, `trait`, `fn`).
2. **One Process = One Lease = One `fencing_token`**: Pass each spawned subagent *only* its own `agent_id`, `fencing_token`, leased file list, and isolated scratch directory.
3. **Never Edit `<shared_repo>` Directly Inside Workers**: Workers write to `<scratch>/<agent_id>/...` and submit exclusively through `lunasense space submit --map` or MCP `space_submit` (`src_path`). Enforced mechanically by `AgentGitSpace::ensure_leased_worktree_clean(strict_all_tracked: bool)` (`--strict-clean-worktree` / MCP `strict_clean_worktree: true`, plus automatic leased-path dirty-worktree rejection on `--sync-worktree`).
4. **Integrate Once Per Wave**: Only the Parent Orchestrator (or Review-role MCP agent) invokes `lunasense space integrate`.

---

## 2. Recipe A — Subagent Harness Orchestration (Claude Code `Task` / Codex / Cursor / Gemini Subagents)

Use this recipe when a Parent Orchestrator spawns `N >= 2` isolated subagent processes (such as Claude Code parallel `Task` subagents, Codex background CLI agents, Cursor parallel agents, Gemini subagents, or parallel CI runners) sharing one Git repository on disk.

### Step 1: Parent Orchestrator Initializes Space, Contracts & Constraints

```bash
REPO="/abs/path/to/my-repo"
BRANCH="feat/wave0-pipeline"
LUNASENSE="${LUNASENSE:-$HOME/.local/bin/lunasense}"

# 1. Initialize AgentGitSpace (flushes refs/lunasense/space/state + refs/agh/swarm/state mirror)
"$LUNASENSE" space init --repo "$REPO" --branch "$BRANCH"

# 2. Crystallize public interface contracts BEFORE any worker writes code
"$LUNASENSE" space crystallize --repo "$REPO" --branch "$BRANCH" \
  --module codec \
  --sig "pub fn encode_frame(payload: &[u8]) -> Vec<u8>;"

"$LUNASENSE" space crystallize --repo "$REPO" --branch "$BRANCH" \
  --module router \
  --sig "pub fn dispatch_packet(raw: &[u8]) -> Result<usize, String>;"

# 3. Register typed invariants enforced by the < 10 µs UNSAT pre-gate
"$LUNASENSE" space add-constraint --repo "$REPO" --branch "$BRANCH" \
  --module codec \
  --statement "max_frame_bytes <= 65536"
```

### Step 2: Claim Exclusive Leases & Extract `fencing_token` + 1-Hop `rendered_prompt`

Each `claim` atomically checks module/file/symbol disjointness and returns JSON containing `fencing_token`, `wave_id`, `base_commit`, and the 1-hop `rendered_prompt`:

```bash
# Worker 1 lease (codec)
"$LUNASENSE" space claim --repo "$REPO" --branch "$BRANCH" \
  --agent worker-codec \
  --module codec \
  --path src/codec.rs \
  --goal "Implement encode_frame with length prefix framing"

# Worker 2 lease (router, imports codec::encode_frame)
"$LUNASENSE" space claim --repo "$REPO" --branch "$BRANCH" \
  --agent worker-router \
  --module router \
  --path src/router.rs \
  --import encode_frame \
  --goal "Implement dispatch_packet calling codec::encode_frame"
```

Example JSON output from `space claim`:

```json
{
  "ok": true,
  "fencing_token": 2,
  "wave_id": 1,
  "base_commit": "0123456789abcdef0123456789abcdef01234567",
  "rendered_prompt": "Implement dispatch_packet calling codec::encode_frame\n\n[Lunasense AgentGit Shared Space — Agent `worker-router` Exclusive Lease on Module `router`]\nExclusively Leased Files (0% conflict guarantee — edit only these paths):\n- `src/router.rs`\nOwned Active Contracts (implement exact signatures):\n- `pub fn dispatch_packet(raw: &[u8]) -> Result<usize, String>;`\n1-Hop Neighbor Contracts (crystallized by sibling parallel agents):\n- [codec] `pub fn encode_frame(payload: &[u8]) -> Vec<u8>;`\n"
}
```

> **Note**: In `v0.5.0` `src/space.rs`, `format_space_focus_prompt` appends the exact `[Lunasense AgentGit Shared Space — ...]` block to the end of `task_goal` so the upstream system/user prefix remains **Prompt-Cache-Safe** (KV-cache hit rate preserved across workers).

### Step 3: Dispatch Parallel Subagents with Prompt-Cache-Safe Tail Block & `--map`

Spawn **both** subagents **concurrently** (never sequentially in one shell). Give each subagent:
1. Its isolated scratch directory (e.g., `/tmp/ls_worker_worker-codec` and `/tmp/ls_worker_worker-router`).
2. The exact `[Lunasense AgentGit Shared Space ...]` tail block from `rendered_prompt`.
3. The exact `lunasense space submit --map` command to stage blobs directly into Git's object store (`refs/lunasense/space/workers/<agent_id>`).

Example prompt dispatched to **Subagent 2 (`worker-router`)**:

```text
Write ONLY to your isolated scratch directory `/tmp/ls_worker_worker-router/`.
Do NOT modify `/abs/path/to/my-repo` directly.

Create `/tmp/ls_worker_worker-router/router.rs` implementing `dispatch_packet`,
then stage it directly into Lunasense's lock-free Git object store with:

  ~/.local/bin/lunasense space submit \
    --repo /abs/path/to/my-repo \
    --branch feat/wave0-pipeline \
    --agent worker-router \
    --token 2 \
    --map src/router.rs=/tmp/ls_worker_worker-router/router.rs \
    -m "feat(router): implement dispatch_packet against codec contract"

Report back the returned JSON receipt (`git_ref`, `commit_oid`, `files_staged`).

[Lunasense AgentGit Shared Space — Agent `worker-router` Exclusive Lease on Module `router`]
Exclusively Leased Files (0% conflict guarantee — edit only these paths):
- `src/router.rs`
Owned Active Contracts (implement exact signatures):
- `pub fn dispatch_packet(raw: &[u8]) -> Result<usize, String>;`
1-Hop Neighbor Contracts (crystallized by sibling parallel agents):
- [codec] `pub fn encode_frame(payload: &[u8]) -> Vec<u8>;`
```

### Step 4: Overlap Slow External / Browser Tasks with `DeferredOracleSlot`

When one file depends on a slow external task (Computer Use browser lookup, live API schema check, or human confirmation), reserve it up front so Wave-0 workers proceed without waiting:

```bash
# 1. Reserve target file with placeholder (creates internal lease `oracle:<slot_id>`)
"$LUNASENSE" space register-oracle --repo "$REPO" --branch "$BRANCH" \
  --slot crates_serde_tag \
  --module oracle_config \
  --path src/config.rs \
  --placeholder DEFERRED_ORACLE_SLOT

# 2. Launch parallel Wave-0 workers (they CANNOT collide with src/config.rs)
#    ... worker-codec and worker-router execute concurrently ...

# 3A. Happy path: external oracle finishes -> bind live value (or --from-file <path>) in Git object store
"$LUNASENSE" space bind-oracle --repo "$REPO" --branch "$BRANCH" \
  --slot crates_serde_tag \
  --value "1.0.219"

# 3B. Cancellation path: external task cancelled -> abort in < 1 ms (zero working-tree cleanup)
"$LUNASENSE" space abort --repo "$REPO" --branch "$BRANCH" \
  --slot crates_serde_tag
# (Or abort a speculative coding worker: `space abort --agent worker-router`)
```

### Step 5: Check Mid-Flight Signature Changes in `< 150 µs` (`space what-if`)

Before mutating a crystallized contract or integrating a wave, run a non-destructive counterfactual blast-radius & `< 10 µs` UNSAT/MUC check:

```bash
"$LUNASENSE" space what-if --repo "$REPO" --branch "$BRANCH" \
  --change "sig:encode_frame=pub fn encode_frame(payload: &[u8], strict_crc: bool) -> Vec<u8>" \
  --budget 250
```

- Returns exact `1..=3`-hop impacted caller symbols (`SymbolMaskBank`) and any `[UNSAT #cA vs #cB]` Minimal Unsatisfiable Core violations without mutating `refs/lunasense/space/state` or notifying sibling agents.
- Use `--budget` (`100..=500` tokens) to keep alerts bounded for downstream workers.

### Step 6: Orchestrator Wave Integration (`integrate --verify --strict-clean-worktree --sync-worktree`)

Once all Wave-0 workers (and any oracle slots) have staged their refs, run single-pass N-way in-memory merge + clean-room verification:

```bash
"$LUNASENSE" space integrate --repo "$REPO" --branch "$BRANCH" \
  --verify "cargo test --all-targets" \
  --strict-clean-worktree \
  --sync-worktree
```

Behavior:
1. **Mechanical dirty-worktree rejection (`ensure_leased_worktree_clean`)**: Rejects `--sync-worktree` automatically if any leased path in the shared working tree is dirty; with `--strict-clean-worktree` (MCP: `strict_clean_worktree: true`), rejects if **any tracked file** is dirty.
2. **Pre-cleanroom fast-fail gate (`< 50 µs`)**: Checks neighborhood satisfiability across all `staged_blobs`. On `UNSAT`, aborts immediately with `refs/heads/<branch>` untouched and logs the MUC trace to `refs/lunasense/verify/runs/wave-<N>`.
3. **In-memory N-way synthesis**: Combines all `refs/lunasense/space/workers/*` blobs via `git update-index --index-info` + `git merge-tree --write-tree`.
4. **Fail-closed clean-room verification**: Extracts merged tree into an isolated temp directory and executes `--verify`. Promotes `refs/heads/<branch>` and updates the working tree (`--sync-worktree`) **only if `passed == true`**.

---

## 3. Recipe B — Multi-Client MCP Swarm (Claude Code + OpenAI Codex CLI + Cursor + Gemini CLI Simultaneously)

Use this recipe when heterogeneous AI coding clients connect concurrently to the same repository.

### 3.1 One-Command Client Configuration (`space setup`)

```bash
# Writes .mcp.json (Claude Code / Cursor), .gemini/settings.json (Gemini CLI),
# AGENTS.md (universal contract), and CLAUDE.md (`@AGENTS.md` Claude Code entrypoint)
lunasense space setup --zero-shot --repo .
```

> **Non-Clobber Safety (`--zero-shot` vs `--force-agents-md`)**:
> `lunasense space setup --zero-shot --repo .` calls `render_zero_shot_agents_md()` and `render_zero_shot_claude_md(repo_name, lunasense_bin)` (`src/mcp.rs`) to scaffold `AGENTS.md` and `CLAUDE.md` **only if they do not already exist**, preserving custom repository instructions. Pass `--force-agents-md` to overwrite existing files, or run `lunasense space guide [--json]` to print `zero_shot_orchestration_instructions()` directly.

Generated `.mcp.json` / `.gemini/settings.json` structure (from `write_agent_mcp_configs` in `src/mcp.rs`):

```json
{
  "mcpServers": {
    "lunasense-space": {
      "command": "lunasense",
      "args": ["mcp", "serve", "--repo", "/abs/path/to/my-repo"]
    }
  }
}
```

To enable Push-MTP (`lunasense_draft`) and Lookahead Tree Grafting (`lunasense_graft`) inside MCP clients, append `"--index", "/abs/path/to/repo.lsidx"` to `args`:

```bash
lunasense mcp serve --repo . --index repo.lsidx
```

### 3.2 Sharing One Hot In-RAM `AgentGitSpace` Across Independent OS Processes

When running **multiple separate OS processes** (e.g., Claude Code + Gemini CLI + Codex CLI + Cursor simultaneously), launch one shared loopback daemon so all clients hit the same hot in-RAM `AgentGitSpace` and `.lsidx` index over `127.0.0.1:18765`:

```bash
# Terminal 1: Start hot daemon with shared AgentGitSpace on 127.0.0.1:18765
lunasense index src/ -o repo.lsidx
lunasense serve --index repo.lsidx --repo . --branch main --addr 127.0.0.1:18765
```

Available HTTP endpoints on `127.0.0.1:18765`:
- `GET  /space/status`
- `POST /space/crystallize`
- `POST /space/claim`
- `POST /space/propose-delta`
- `POST /space/events`
- `POST /space/submit`
- `POST /space/register-oracle`
- `POST /space/bind-oracle`
- `POST /space/abort`
- `POST /space/what-if`
- `POST /space/add-constraint`
- `POST /space/integrate` (supports `partial: true` and `strict_clean_worktree: true`)
- `POST /space/verify-mux` (super-crate K-candidate multiplexed verifier)
- `POST /graft-bin` (zero-JSON binary IPC frame: `LGBQ` request -> `LGBR` response)

### 3.3 Zero-Shot Discovery via MCP `initialize` (`result.instructions`)

When an MCP client connects to `lunasense mcp serve`, the server handles JSON-RPC 2.0 `initialize` (supporting both newline-delimited stdio and `Content-Length` framing). With `mcp_guide`'s `zero_shot_orchestration_instructions()`, `result.instructions` teaches the client the exact **lease -> isolated `src_path` submit -> integrate** protocol automatically on turn 0:

```json
// Client -> Server
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"claude-code","version":"1.0"}}}

// Server -> Client (with zero_shot_orchestration_instructions() wired)
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "protocolVersion": "2024-11-05",
    "capabilities": {"tools": {}},
    "serverInfo": {"name": "lunasense-space-mcp", "version": "0.5.0"},
    "instructions": "<zero_shot_orchestration_instructions() payload: claim exclusive lease -> write isolated scratch file -> submit via src_path + fencing_token -> integrate once per wave>"
  }
}
```

### 3.4 Complete 17-Tool MCP Surface (`src/mcp.rs`)

| # | MCP Tool Name | Required Args | Purpose | Latency / Scope |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `space_status` | *(none)* | Inspect active wave, crystallized contracts, exclusive leases, and intents. | `< 1 ms` |
| 2 | `space_intent_create` | `title`, `module_id` | Register a parallel work intent bound to module, `target_paths`, and `owned_symbols`. | `< 1 µs` RAM |
| 3 | `space_crystallize` | `module_id` (+ `signature`/`signatures`) | Crystallize public interface contracts onto the shared blackboard before Wave-0 codegen. | `< 1 µs` RAM |
| 4 | `space_claim` | `agent_id`, `module_id` | Atomically acquire exclusive module/file/symbol lease and return `fencing_token` + 1-hop `rendered_prompt`. | `< 1 µs` RAM |
| 5 | `space_propose_delta` | `agent_id`, `symbol`, `new_signature` | Propose a contract signature update on an owned symbol and notify 1-hop dependent agents. | `< 150 µs` |
| 6 | `space_poll_events` | `agent_id` | Drain pending 1-hop contract delta or verification feedback events. | `< 1 µs` RAM |
| 7 | `space_submit` | `agent_id`, `fencing_token`, `files` | Stage files (`content` or **`src_path`**) directly into `refs/lunasense/space/workers/<agent_id>`. | Zero worktree |
| 8 | `space_register_oracle` | `slot_id`, `module_id`, `target_path` | Reserve a file with a `DeferredOracleSlot` placeholder during slow external tasks. | `< 1 µs` RAM |
| 9 | `space_bind_oracle` | `slot_id` (+ `value` / `src_path` / `content`) | Bind resolved oracle value directly into Git's object store. | Zero worktree |
| 10 | `space_abort` | `agent_id` or `slot_id` | Abort a speculative worker or oracle slot and delete its worker ref. | `< 1 ms` |
| 11 | `space_integrate` | *(none; opt `verify_cmd`, `strict_clean_worktree`, `sync_worktree`)* | Reject dirty leased/tracked worktree files, synthesize all staged refs via `git merge-tree --write-tree`, run clean-room verify, advance target ref fail-closed. | Wave gate |
| 12 | `lunasense_draft` | `prefix` | Query `G4` safety-gated Epistemic Push-MTP continuation from `.lsidx`. | `< 5 µs` |
| 13 | `lunasense_graft` | *(opt `prefix` / `prefix_tokens`, `mtp_branches`)* | Synthesize `<= 128`-node `GraftedDraftTree` + `128`-bit causal tree-attention masks. | `< 20 µs` |
| 14 | `lunasense_dfa_mask` | `agent_id` (+ opt `state`, `recent`) | Evaluate `25,000B` `ContractDecodingDfa` allowed-vocabulary bitmask & anti-pheromone quarantine. | `< 15 µs` |
| 15 | `space_what_if` | `change` (+ opt `budget_tokens`, `max_caller_hops`) | Dry-run counterfactual caller blast-radius (`SymbolMaskBank`) & Minimal Unsatisfiable Core (`MUC`). | `< 150 µs` |
| 16 | `lunasense_verify_mux` | `candidates` (+ opt `run_tests`) | Compile & test `K` independent Rust candidates in 1 multiplexed `rustc` super-crate pass (`~11.4×` faster at `K=16`). | `1-pass` mux |
| 17 | `space_guide` | *(none)* | Return zero-shot multi-agent Wave-0 & `AgentGithub` (`refs/agh/swarm/state`) orchestration contract (`zero_shot_orchestration_instructions()`). | `< 1 µs` RAM |

### 3.5 Copy-Pasteable MCP JSON-RPC 2.0 Examples

```json
// 1. Claim exclusive lease (returns fencing_token + 1-hop rendered_prompt)
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"space_claim","arguments":{"agent_id":"cursor-ui","module_id":"ui","task_goal":"Add status badge component","file_paths":["src/ui.rs"],"imports":["space_status"]}}}

// 2. Dry-run counterfactual What-If before modifying a public signature (< 150 µs)
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"space_what_if","arguments":{"change":"sig:encode_frame=pub fn encode_frame(payload: &[u8], strict_crc: bool) -> Vec<u8>","budget_tokens":250,"max_caller_hops":3}}}

// 3. Submit isolated scratch file via `src_path` (preferred over huge inline `content` strings)
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"space_submit","arguments":{"agent_id":"cursor-ui","fencing_token":3,"message":"feat(ui): render status badge","files":[{"path":"src/ui.rs","src_path":"/tmp/ls_worker_cursor-ui/ui.rs"}]}}}

// 4. Orchestrator integrates wave fail-closed (with mechanical dirty-worktree rejection)
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"space_integrate","arguments":{"verify_cmd":"cargo test --all-targets","strict_clean_worktree":true,"sync_worktree":true}}}
```

---

## 4. Recipe C — Two-Tier Synergy with `deshihito/AgentGithub` (`agh` v0.2.1)

Pair `lunasense space` (inner microsecond Wave-0 synthesis) with `deshihito/AgentGithub` (`agh` `v0.2.1`, outer Git-native forge governance) for end-to-end autonomous engineering with zero GitHub API rate limits and anti-reward-hacking guarantees.

### 4.1 One-Command `agh` v0.2.1 Installation (with `SHA256SUMS.txt` & `glibc` Fallback)

Prebuilt archives are published on `deshihito/AgentGithub` GitHub Releases for Linux (`x86_64-unknown-linux-gnu`), macOS Apple Silicon (`aarch64-apple-darwin`), and Windows (`x86_64-pc-windows-msvc`). On older Linux containers such as Ubuntu 22.04 (`glibc 2.35`), the snippet below automatically falls back to building from source if the downloaded binary hits a `GLIBC_2.39` mismatch:

```bash
# Auto-detect Linux x86_64 or macOS Apple Silicon (aarch64-apple-darwin)
TAG="$(gh release view --repo deshihito/AgentGithub --json tagName -q .tagName)"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  ARCH="x86_64-unknown-linux-gnu";  SUM="sha256sum -c -" ;;
  Darwin-arm64)  ARCH="aarch64-apple-darwin";      SUM="shasum -a 256 -c -" ;;
  *)             ARCH="" ;;
esac
if [ -n "$ARCH" ] && gh release download "$TAG" --repo deshihito/AgentGithub \
    --pattern "agh-${TAG}-${ARCH}.tar.gz" --pattern "SHA256SUMS.txt"; then
  grep "$ARCH" SHA256SUMS.txt | $SUM
  tar -xzf "agh-${TAG}-${ARCH}.tar.gz"
  install -m 0755 agh ~/.local/bin/agh
fi
# Automatic glibc / architecture fallback (requires Rust 1.85+ / Git 2.38+):
~/.local/bin/agh --version >/dev/null 2>&1 || \
  cargo install --git https://github.com/deshihito/AgentGithub agh-cli
~/.local/bin/agh --version
```

### 4.2 Clear Division of Responsibilities

| Tier | Tool | Responsibilities | Git Refs / Artifacts |
| :--- | :--- | :--- | :--- |
| **Outer Forge Loop** | `agh` (`v0.2.1`) | • Local Git-native Issues (`agh issue create`)<br>• Worktree-isolated local PRs (`agh pr create`)<br>• Admin-isolated anti-reward-hacking test gates (`agh verify gate` with `env_clear()` + immutable test overlay)<br>• Pairwise conflict replay & wave scheduling (`agh verify replay-all`, `agh plan-queue`)<br>• Single-commit upstream GitHub PR promotion (`agh promote`) | `refs/agh/issues/*`<br>`refs/agh/prs/*`<br>`refs/agh/verify/suite`<br>`refs/agh/lineage/*`<br>`.git/agh/cache.redb` |
| **Inner Microsecond Wave-0 Loop** | `lunasense space` (`v0.5.0`) | • Sub-20 µs Push-MTP / Tree Grafting (`lunasense_draft`, `lunasense_graft`)<br>• `25,000B` `ContractDecodingDfa` bitmask & negative anti-pheromone quarantine (`lunasense_dfa_mask`)<br>• `< 10 µs` UNSAT/MUC + `< 150 µs` `SymbolMaskBank` What-If (`space_what_if`)<br>• Mechanical dirty-worktree guard (`ensure_leased_worktree_clean` / `--strict-clean-worktree`)<br>• Zero-worktree N-worker blob staging & N-way `git merge-tree --write-tree` synthesis | `refs/lunasense/space/state`<br>**Mirrored live to `refs/agh/swarm/state`**<br>`refs/lunasense/space/workers/<agent>`<br>`refs/lunasense/verify/runs/wave-<N>` |

### 4.3 End-to-End Two-Tier Workflow

```bash
# ── Outer Forge Setup (once per repo) ────────────────────────────────────────
agh init
agh setup --hooks-example > .git/agh/hooks.toml
agh verify register-suite --name "workspace-tests" --cmd "cargo test --workspace"
agh issue create --title "Wave-0: codec & router" --body "Implement framed protocol" --label "feat"

# ── Inner Wave-0 Synthesis (parallel subagents / MCP swarm) ──────────────────
lunasense space init --repo . --branch feat/wave0-protocol
lunasense space crystallize --repo . --branch feat/wave0-protocol --module codec \
  --sig "pub fn encode_frame(payload: &[u8]) -> Vec<u8>;"
lunasense space crystallize --repo . --branch feat/wave0-protocol --module router \
  --sig "pub fn dispatch_packet(raw: &[u8]) -> Result<usize, String>;"
# ... parallel workers claim leases, write isolated scratch files, submit via --map / src_path ...
lunasense space what-if --repo . --branch feat/wave0-protocol \
  --change "sig:encode_frame=pub fn encode_frame(payload: &[u8]) -> Vec<u8>"
lunasense space integrate --repo . --branch feat/wave0-protocol \
  --verify "cargo test --all-targets" --strict-clean-worktree --sync-worktree

# ── Outer Forge Verification, Queueing & Upstream Promotion ──────────────────
agh pr create --title "feat: framed codec & router" --head feat/wave0-protocol --base main --issue 1
agh plan-queue --base main --json
agh verify gate feat/wave0-protocol --base main
agh pr review 1 --approve --body "Clean-room Admin suite passed"
agh promote 1 --dry-run   # Remove --dry-run to squash & open upstream GitHub PR via `gh`
```

### 4.4 Shared Hook Interop (`.git/agh/hooks.toml`)

`AgentGitSpace::dispatch_hook` checks `.git/lunasense/hooks.toml` first and falls back to `.git/agh/hooks.toml`. It supports `append:<filename>` audit logging under `.git/lunasense/` for these exact lifecycle events:

```toml
# Example snippet appended to .git/agh/hooks.toml for Lunasense Wave-0 audit logging
on_contract_crystallized = "append:events.log"
on_intent_created        = "append:events.log"
on_lease_claimed         = "append:events.log"
on_worker_aborted        = "append:events.log"
on_oracle_registered     = "append:events.log"
on_oracle_bound          = "append:events.log"
on_contract_delta        = "append:events.log"
on_constraint_registered = "append:events.log"
on_worker_staged         = "append:events.log"
on_wave_integrated       = "append:events.log"
```

---

## 5. Quick Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `lease conflict on file_path '...' (held by '...' @ token N)` | Another active worker (or `oracle:<slot_id>`) exclusively owns that file. | Choose disjoint paths, wait for wave integration, or abort the stale holder with `lunasense space abort --agent <id>`. |
| `fencing token mismatch` / stale write rejected | A newer lease superseded the worker session. | Re-claim a fresh lease via `space claim` and resubmit with the new `fencing_token`. |
| Dirty worktree rejected by `ensure_leased_worktree_clean` / `--strict-clean-worktree` | A worker edited the shared repository worktree directly instead of writing to `/tmp/ls_worker_<agent_id>/`. | Restore/revert the modified worktree path (`git checkout -- <path>`) and re-stage from an isolated scratch directory via `--map` or MCP `src_path`. |
| `GLIBC_2.39 not found` when running prebuilt `agh` on Ubuntu 22.04 | Host container ships `glibc 2.35`. | Run `~/.local/bin/agh --version >/dev/null 2>&1 || cargo install --git https://github.com/deshihito/AgentGithub agh-cli`. |
| `wave verification gate failed (target branch unchanged)` | Clean-room `--verify` or `< 50 µs` UNSAT pre-gate failed. | Inspect `refs/lunasense/verify/runs/wave-<N>` or `culprit_agents` JSON output; fix only the culprit module and re-stage. |
| `no .lsidx Push-MTP index loaded into MCP server` | `lunasense_draft` / `lunasense_graft` called without `--index`. | Run `lunasense index src/ -o repo.lsidx` and launch `lunasense mcp serve --repo . --index repo.lsidx`. |
