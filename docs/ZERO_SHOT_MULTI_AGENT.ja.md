# Lunasense v0.5.0 ゼロショット・マルチエージェント & `AgentGithub` (`agh`) 相互運用プレイブック

**[English](./ZERO_SHOT_MULTI_AGENT.md) | [日本語](./ZERO_SHOT_MULTI_AGENT.ja.md)**

- **対象リリース**: `deshihito/Lunasense` `v0.5.0`（`#![forbid(unsafe_code)]`、外部クレート依存 0）
- **連携フォージ**: `deshihito/AgentGithub`（`agh` `v0.2.1`）
- **関連仕様書**: [`docs/SPEC_V0_5_0.md`](./SPEC_V0_5_0.md) | [`docs/SPEC_V0_5_0.ja.md`](./SPEC_V0_5_0.ja.md)

本プレイブックは、任意のローカルまたはクラウド CLI コーディング・エージェント（**Claude Code**、**OpenAI Codex CLI**、**Cursor**、**Gemini CLI**、またはマルチプロセス CLI ワーカー — **100% ランタイム非依存・特定ベンダー／クラウドへのロックインなし**）が、人間の細かな介入なしに **ワーキングツリー競合 0%**、**150 µs 未満の反実仮想ブラスト半径検査**、および **`AgentGithub`（`agh`）との 2 層連携** を備えた **本物の Wave-0 並列マルチエージェント開発** をゼロショットで実行するための手順書です。

---

## 0. 正規 Git Ref・状態レイアウト

Lunasense および `AgentGithub` のすべての協調メタデータは Git の不変オブジェクトストアに保存されます。並列合成中もワーキングツリーは汚染されません。

| Git Ref / ローカルパス | 所有元 | 役割 |
| :--- | :--- | :--- |
| `refs/lunasense/space/state` | `lunasense space` | シリアライズ済み `AgentGitSpace` スナップショット（Wave ID、結晶化契約、排他リース、インテント、オラクル・スロット、制約）。 |
| `refs/agh/swarm/state` | `lunasense space`（ミラー） | `refs/lunasense/space/state` と同時にアトミック更新される互換ミラー ref。`agh` ツール側からスウォーム状態を参照可能。 |
| `refs/lunasense/space/workers/<agent>` | 並列ワーカー | ワーカーごとの分離ステージング commit/blob ref（ワーキングツリーロック 0、worktree 不要）。 |
| `refs/lunasense/verify/runs/wave-<N>` | `lunasense space integrate` | Wave `<N>` の不変クリーンルーム検証・UNSAT/MUC 監査レシート。 |
| `refs/agh/issues/*` | `agh issue` | ローカル Git ネイティブ Issue（GitHub API レート制限 0）。 |
| `refs/agh/prs/*` | `agh pr` | worktree 分離型のローカル Pull Request。 |
| `refs/agh/verify/suite` | `agh verify` | Admin 分離型クリーンルーム検証テストスイート（報酬ハッキング防止オーバーレイ）。 |
| `refs/agh/lineage/*` | `agh lineage` | `agh plan-queue` が参照する競合・検証リネージ記録。 |
| `.git/lunasense/hooks.toml` または `.git/agh/hooks.toml` | 共通フック・ディスパッチ | `on_contract_crystallized`、`on_intent_created`、`on_lease_claimed`、`on_worker_aborted`、`on_oracle_registered`、`on_oracle_bound`、`on_contract_delta`、`on_constraint_registered`、`on_worker_staged`、`on_wave_integrated` の各イベントで発火するローカルフック設定。 |

> **原子性・フェンシング保証**: `space claim` は毎回単調増加する `fencing_token` を発行します。`space submit` は古いトークンによるゾンビ書き込みを拒否し、`space integrate` は `ensure_leased_worktree_clean`（`--strict-clean-worktree` / リース対象パスの汚れ検知）、メモリ内 `git merge-tree --write-tree`、およびクリーンルーム検証コマンドのすべてが成功した場合にのみ `refs/heads/<target_branch>` を前進させます。

### 0.1 ランタイム非依存クライアント対応マトリクス（ロックインなし）

`lunasense space setup --zero-shot --repo .` は `.mcp.json`・`.gemini/settings.json`・`AGENTS.md`・`CLAUDE.md`（`render_zero_shot_claude_md(repo_name, lunasense_bin)` および `render_zero_shot_agents_md()`）を一括生成します（既存ファイルは `--force-agents-md` 指定時を除き保護）。

| コーディング・クライアント | 自動読み込みエントリポイント | MCP 設定パス | 並列ワーカー実行機構 | 期待ローカル高速化・昇格 |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `CLAUDE.md`（`@AGENTS.md` 自動取り込み） | `.mcp.json` | 同一ターン内での並列 `Task` サブエージェント呼び出し | `4×–8×` 高速化 + ネイティブ `git push` / `agh promote` |
| **OpenAI Codex CLI** | `AGENTS.md` | CLI（`lunasense` / `mcp`） | 並列バックグラウンド Codex CLI セッション | `4×–8×` 高速化 + ネイティブ `git push` / `agh promote` |
| **Cursor** | `AGENTS.md` | `.mcp.json` | 並列 Cursor エージェントペイン / バックグラウンド実行 | `4×–8×` 高速化 + ネイティブ `git push` / `agh promote` |
| **Gemini CLI** | `AGENTS.md` | `.gemini/settings.json` | 並列サブエージェント起動 / マルチプロセス・シェル | `4×–8×` 高速化 + ネイティブ `git push` / `agh promote` |

---

## 1. なぜエージェントは単一プロセスの「一人芝居」に陥るのか＆防止策

### 1.1 アンチパターン: 直列の一人芝居（Solo Roleplay）

明示的なマルチプロセス境界がないと、LLM は **1 つのコンテキストウィンドウ・1 つのシェル内** でマルチエージェントを擬似実行しがちです。

| アンチパターン（「一人芝居」） | 発生しやすい障害 | 本物の Wave-0 並列マルチエージェント実行 |
| :--- | :--- | :--- |
| 1 つのエージェントが同じシェル内で `worker-a` / `worker-b` / `worker-c` の `claim` を直列実行する | 実行時間が短縮されず、共有コンテキストが他モジュールへ混入し、単一エージェントの盲点を全モジュールが共有する | `1` つの親オーケストレーターが `crystallize` + `claim` を行い、**`N >= 2` 個の独立した Subagent / MCP プロセス** を並列起動する |
| 複数ワーカーが共有リポジトリのワーキングツリーを直接編集する | レースコンディション、途中書き込み、`index.lock` 競合、`git diff` の汚染 | 各ワーカーは **自分専用の隔離スクラッチディレクトリのみ** に書き込み、`--map <rel_path>=<isolated_scratch_file>`（または MCP `src_path`）でステージングする |
| 兄弟モジュールのソース全文を毎回のプロンプトに貼り付ける | コンテキスト肥大化、プロンプトキャッシュ無効化、古いシグネチャへのドリフト | 安定したタスク接頭辞の末尾に、コンパクトな **1-hop `rendered_prompt` ブロック**（`[Lunasense AgentGit Shared Space ...]`）のみを注入する |
| テストファイルが書き換えられた実ワーキングツリー上で `cargo test` を実行する | 報酬ハッキングや未追跡ファイルによる偽陽性 | クリーンルーム `space integrate --strict-clean-worktree --verify "..."`（内側ループ、`ensure_leased_worktree_clean` で機械的強制）＋ Admin 分離 `agh verify gate`（外側ループ）で検証する |

### 1.2 オーケストレーター向け一人芝居防止ルール

1. **所有境界を先に結晶化する**: 共有公開シグネチャ（`struct` / `enum` / `trait` / `fn`）を `lunasense space crystallize` で確定する前にワーカーを起動しない。
2. **1 プロセス = 1 リース = 1 `fencing_token`**: 各サブエージェントには自身の `agent_id`、`fencing_token`、リース対象ファイル一覧、隔離スクラッチパスのみを渡す。
3. **ワーカーから `<shared_repo>` を直接編集させない**: ワーカーは `<scratch>/<agent_id>/...` に出力し、`lunasense space submit --map` または MCP `space_submit`（`src_path`）経由のみで提出する。これは `AgentGitSpace::ensure_leased_worktree_clean(strict_all_tracked: bool)`（`--strict-clean-worktree` / MCP `strict_clean_worktree: true`、および `--sync-worktree` 時のリース対象パス自動汚れ検知）で機械的に強制される。
4. **Wave ごとの統合は 1 回だけ**: `lunasense space integrate` を実行できるのは親オーケストレーター（または Review ロールの MCP エージェント）のみ。

---

## 2. レシピ A — サブエージェント・ハーネス協調（Claude Code `Task` / Codex / Cursor / Gemini Subagents）

1 つの親オーケストレーターが、同一ディスク上の Git リポジトリを共有する `N >= 2` 個の独立サブエージェントプロセス（Claude Code 並列 `Task` サブエージェント、Codex バックグラウンド CLI、Cursor 並列エージェント、Gemini サブエージェント、並列 CI ランナーなど）を起動する場合の手順です。

### Step 1: 親オーケストレーターによる初期化・契約結晶化・制約登録

```bash
REPO="/abs/path/to/my-repo"
BRANCH="feat/wave0-pipeline"
LUNASENSE="${LUNASENSE:-$HOME/.local/bin/lunasense}"

# 1. AgentGitSpace を初期化（refs/lunasense/space/state と refs/agh/swarm/state を同時更新）
"$LUNASENSE" space init --repo "$REPO" --branch "$BRANCH"

# 2. ワーカーがコードを書く前に公開インターフェース契約を結晶化
"$LUNASENSE" space crystallize --repo "$REPO" --branch "$BRANCH" \
  --module codec \
  --sig "pub fn encode_frame(payload: &[u8]) -> Vec<u8>;"

"$LUNASENSE" space crystallize --repo "$REPO" --branch "$BRANCH" \
  --module router \
  --sig "pub fn dispatch_packet(raw: &[u8]) -> Result<usize, String>;"

# 3. < 10 µs UNSAT 事前ゲートで検査する型付き不変条件を登録
"$LUNASENSE" space add-constraint --repo "$REPO" --branch "$BRANCH" \
  --module codec \
  --statement "max_frame_bytes <= 65536"
```

### Step 2: 排他リース取得と `fencing_token`・1-hop `rendered_prompt` の抽出

`claim` はモジュール／ファイル／シンボルの非重複性をアトミックに検証し、`fencing_token`、`wave_id`、`base_commit`、および 1-hop `rendered_prompt` を JSON で返します。

```bash
# ワーカー 1 リース（codec）
"$LUNASENSE" space claim --repo "$REPO" --branch "$BRANCH" \
  --agent worker-codec \
  --module codec \
  --path src/codec.rs \
  --goal "Implement encode_frame with length prefix framing"

# ワーカー 2 リース（router、codec::encode_frame を参照）
"$LUNASENSE" space claim --repo "$REPO" --branch "$BRANCH" \
  --agent worker-router \
  --module router \
  --path src/router.rs \
  --import encode_frame \
  --goal "Implement dispatch_packet calling codec::encode_frame"
```

`space claim` の JSON 応答例:

```json
{
  "ok": true,
  "fencing_token": 2,
  "wave_id": 1,
  "base_commit": "0123456789abcdef0123456789abcdef01234567",
  "rendered_prompt": "Implement dispatch_packet calling codec::encode_frame\n\n[Lunasense AgentGit Shared Space — Agent `worker-router` Exclusive Lease on Module `router`]\nExclusively Leased Files (0% conflict guarantee — edit only these paths):\n- `src/router.rs`\nOwned Active Contracts (implement exact signatures):\n- `pub fn dispatch_packet(raw: &[u8]) -> Result<usize, String>;`\n1-Hop Neighbor Contracts (crystallized by sibling parallel agents):\n- [codec] `pub fn encode_frame(payload: &[u8]) -> Vec<u8>;`\n"
}
```

> **補足**: `v0.5.0` の `src/space.rs` にある `format_space_focus_prompt` は、`[Lunasense AgentGit Shared Space — ...]` ブロックを `task_goal` の末尾に連結するため、先頭のシステム／ユーザープロンプトは **Prompt-Cache-Safe**（KV キャッシュ命中率を維持）なまま運用できます。

### Step 3: Prompt-Cache-Safe 末尾ブロックと `--map` を用いた並列ディスパッチ

両サブエージェントを **同時に並列起動** します（1 シェル内での直列実行は禁止）。各サブエージェントへ以下を渡します:
1. 隔離スクラッチディレクトリ（例: `/tmp/ls_worker_worker-codec`、`/tmp/ls_worker_worker-router`）。
2. `rendered_prompt` 内の `[Lunasense AgentGit Shared Space ...]` 末尾ブロック。
3. Git オブジェクトストア（`refs/lunasense/space/workers/<agent_id>`）へ直接ステージングするための `lunasense space submit --map` コマンド。

**サブエージェント 2（`worker-router`）** へのディスパッチプロンプト例:

```text
隔離スクラッチディレクトリ `/tmp/ls_worker_worker-router/` のみに書き込んでください。
`/abs/path/to/my-repo` を直接編集しないでください。

`/tmp/ls_worker_worker-router/router.rs` に `dispatch_packet` を実装し、
以下のコマンドで Lunasense のロックフリー Git オブジェクトストアへステージングしてください:

  ~/.local/bin/lunasense space submit \
    --repo /abs/path/to/my-repo \
    --branch feat/wave0-pipeline \
    --agent worker-router \
    --token 2 \
    --map src/router.rs=/tmp/ls_worker_worker-router/router.rs \
    -m "feat(router): implement dispatch_packet against codec contract"

返却された JSON レシート（`git_ref`、`commit_oid`、`files_staged`）を報告してください。

[Lunasense AgentGit Shared Space — Agent `worker-router` Exclusive Lease on Module `router`]
Exclusively Leased Files (0% conflict guarantee — edit only these paths):
- `src/router.rs`
Owned Active Contracts (implement exact signatures):
- `pub fn dispatch_packet(raw: &[u8]) -> Result<usize, String>;`
1-Hop Neighbor Contracts (crystallized by sibling parallel agents):
- [codec] `pub fn encode_frame(payload: &[u8]) -> Vec<u8>;`
```

### Step 4: `DeferredOracleSlot` による低速ブラウザ／確認タスクとのオーバーラップ

特定ファイルが低速な外部タスク（Computer Use ブラウザ確認、外部 API スキーマ取得、人間の承認など）に依存する場合は、事前予約して Wave-0 コーディングを待たせずに並列進行させます。

```bash
# 1. プレースホルダー付きで対象ファイルを排他予約（内部リース `oracle:<slot_id>` を作成）
"$LUNASENSE" space register-oracle --repo "$REPO" --branch "$BRANCH" \
  --slot crates_serde_tag \
  --module oracle_config \
  --path src/config.rs \
  --placeholder DEFERRED_ORACLE_SLOT

# 2. 並列 Wave-0 ワーカーを起動（src/config.rs とは競合しない）
#    ... worker-codec と worker-router が並列実行 ...

# 3A. 正常系: 外部オラクル完了後にライブ値（または --from-file <path>）を Git オブジェクトストアへバインド
"$LUNASENSE" space bind-oracle --repo "$REPO" --branch "$BRANCH" \
  --slot crates_serde_tag \
  --value "1.0.219"

# 3B. 中止系: 外部タスクがキャンセルされた場合は < 1 ms でアボート（ワーキングツリー清掃不要）
"$LUNASENSE" space abort --repo "$REPO" --branch "$BRANCH" \
  --slot crates_serde_tag
# （投機ワーカー自体の中止: `space abort --agent worker-router`）
```

### Step 5: 統合前のシグネチャ変更を `< 150 µs` で事前検査（`space what-if`）

結晶化済み契約の変更や Wave 統合の前に、非破壊の反実仮想ブラスト半径＆`< 10 µs` UNSAT/MUC チェックを実行します。

```bash
"$LUNASENSE" space what-if --repo "$REPO" --branch "$BRANCH" \
  --change "sig:encode_frame=pub fn encode_frame(payload: &[u8], strict_crc: bool) -> Vec<u8>" \
  --budget 250
```

- `refs/lunasense/space/state` を一切変更せず、また兄弟エージェントへノイズを送らずに、`1..=3` ホップの影響呼び出し元シンボル（`SymbolMaskBank`）と `[UNSAT #cA vs #cB]` 最小充足不能コア（MUC）を返します。
- `--budget`（`100..=500` トークン）で下流ワーカーへの通知量を上限管理できます。

### Step 6: オーケストレーターによる Wave 統合（`integrate --verify --strict-clean-worktree --sync-worktree`）

全 Wave-0 ワーカー（およびオラクル・スロット）のステージング完了後、単一パス N-way メモリ内マージ＋クリーンルーム検証を実行します。

```bash
"$LUNASENSE" space integrate --repo "$REPO" --branch "$BRANCH" \
  --verify "cargo test --all-targets" \
  --strict-clean-worktree \
  --sync-worktree
```

動作フロー:
1. **機械的ダーティ・ワーキングツリー拒否（`ensure_leased_worktree_clean`）**: `--sync-worktree` 時はリース対象パスの変更を自動拒否し、`--strict-clean-worktree`（MCP: `strict_clean_worktree: true`）指定時は **全追跡ファイル** の変更を拒否します。
2. **クリーンルーム前高速失敗ゲート（`< 50 µs`）**: 全 `staged_blobs` に跨がる制約の充足可能性を検査。`UNSAT` 時は `refs/heads/<branch>` を一切触らず即中断し、MUC トレースを `refs/lunasense/verify/runs/wave-<N>` に記録します。
3. **メモリ内 N-way 合成**: `git update-index --index-info` ＋ `git merge-tree --write-tree` で全 `refs/lunasense/space/workers/*` の blob を統合。
4. **フェイルクローズ・クリーンルーム検証**: 隔離一時ディレクトリへマージツリーを展開し、`--verify` を実行。**`passed == true` の場合のみ** `refs/heads/<branch>` を前進させ、`--sync-worktree` でワーキングツリーを同期します。

---

## 3. レシピ B — マルチクライアント MCP スウォーム（Claude Code + OpenAI Codex CLI + Cursor + Gemini CLI 同時接続）

異種の AI コーディングクライアントを同一リポジトリへ同時接続する場合の手順です。

### 3.1 ワンコマンド・クライアント設定（`space setup`）

```bash
# .mcp.json（Claude Code / Cursor）、.gemini/settings.json（Gemini CLI）、
# AGENTS.md（共通契約）、および CLAUDE.md（@AGENTS.md 自動取り込み）を生成
lunasense space setup --zero-shot --repo .
```

> **既存ファイル保護（`--zero-shot` と `--force-agents-md`）**:
> `lunasense space setup --zero-shot --repo .` は `render_zero_shot_agents_md()` および `render_zero_shot_claude_md(repo_name, lunasense_bin)`（`src/mcp.rs`）を呼び出し、**`AGENTS.md` / `CLAUDE.md` が未作成の場合のみ** 新規生成して既存リポジトリの規約を保護します。既存ファイルを上書き再生成する場合は `--force-agents-md` を追加し、標準出力や JSON で規約全文を参照する場合は `lunasense space guide [--json]` を実行してください。

生成される `.mcp.json` / `.gemini/settings.json`（`src/mcp.rs` の `write_agent_mcp_configs` 出力）:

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

MCP クライアント内で Push-MTP（`lunasense_draft`）と Tree Grafting（`lunasense_graft`）を使う場合は、`args` に `"--index", "/abs/path/to/repo.lsidx"` を追加します:

```bash
lunasense mcp serve --repo . --index repo.lsidx
```

### 3.2 複数 OS プロセス間で単一ホット RAM `AgentGitSpace` を共有する

Claude Code・Gemini CLI・Codex CLI・Cursor など **複数の独立 OS プロセス** を同時稼働させる場合は、`127.0.0.1:18765` 上で共有デーモンを 1 つ起動し、全クライアントから同一のインメモリ `AgentGitSpace` と `.lsidx` へアクセスします。

```bash
# ターミナル 1: 共有 AgentGitSpace 付きホットデーモンを起動
lunasense index src/ -o repo.lsidx
lunasense serve --index repo.lsidx --repo . --branch main --addr 127.0.0.1:18765
```

`127.0.0.1:18765` で提供される HTTP エンドポイント:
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
- `POST /space/integrate`（`partial: true` と `strict_clean_worktree: true` に対応）
- `POST /space/verify-mux`（K候補を単一 `rustc` で一括検証する Super-Crate 多重検証器）
- `POST /graft-bin`（ゼロ JSON バイナリ IPC フレーム: `LGBQ` リクエスト -> `LGBR` レスポンス）

### 3.3 MCP `initialize` の `result.instructions` によるゼロショット学習

MCP クライアントが `lunasense mcp serve` に接続すると、サーバーは JSON-RPC 2.0 の `initialize`（改行区切り stdio / `Content-Length` フレーミング両対応）を処理します。`mcp_guide` の `zero_shot_orchestration_instructions()` が `result.instructions` に自動注入されることで、接続クライアントは 0 ターン目から **リース取得 -> `src_path` ステージング提出 -> 統合** のプロトコルをゼロショットで理解します。

```json
// Client -> Server
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"claude-code","version":"1.0"}}}

// Server -> Client（zero_shot_orchestration_instructions() 配線時）
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "protocolVersion": "2024-11-05",
    "capabilities": {"tools": {}},
    "serverInfo": {"name": "lunasense-space-mcp", "version": "0.5.0"},
    "instructions": "<zero_shot_orchestration_instructions() の内容: 排他リース取得 -> 隔離スクラッチ出力 -> src_path + fencing_token で提出 -> Wave ごとに 1 回統合>"
  }
}
```

### 3.4 MCP 全 17 ツール一覧（`src/mcp.rs`）

| # | MCP ツール名 | 必須引数 | 役割 | レイテンシ / スコープ |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `space_status` | *(なし)* | アクティブ Wave・結晶化契約・排他リース・インテントを参照。 | `< 1 ms` |
| 2 | `space_intent_create` | `title`, `module_id` | モジュール・`target_paths`・`owned_symbols` に紐付く並列作業インテントを登録。 | `< 1 µs` RAM |
| 3 | `space_crystallize` | `module_id`（+ `signature`/`signatures`） | Wave-0 コード生成前に公開契約を共有ブラックボードへ結晶化。 | `< 1 µs` RAM |
| 4 | `space_claim` | `agent_id`, `module_id` | 排他リースをアトミック取得し、`fencing_token` ＋ 1-hop `rendered_prompt` を返却。 | `< 1 µs` RAM |
| 5 | `space_propose_delta` | `agent_id`, `symbol`, `new_signature` | 所有シンボルの契約更新を提案し、1-hop 依存エージェントへ通知。 | `< 150 µs` |
| 6 | `space_poll_events` | `agent_id` | 未処理の 1-hop 契約変更・検証フィードバックイベントを取得。 | `< 1 µs` RAM |
| 7 | `space_submit` | `agent_id`, `fencing_token`, `files` | `content` または **`src_path`** を `refs/lunasense/space/workers/<agent_id>` へ直接ステージング。 | worktree ゼロ |
| 8 | `space_register_oracle` | `slot_id`, `module_id`, `target_path` | 低速外部タスク中に対象ファイルを `DeferredOracleSlot` で排他予約。 | `< 1 µs` RAM |
| 9 | `space_bind_oracle` | `slot_id`（+ `value` / `src_path` / `content`） | 解決済みオラクル値を Git オブジェクトストアへ直接バインド。 | worktree ゼロ |
| 10 | `space_abort` | `agent_id` または `slot_id` | 投機ワーカーまたはオラクル・スロットを中止し、worker ref を削除。 | `< 1 ms` |
| 11 | `space_integrate` | *(なし; 任意 `verify_cmd`, `strict_clean_worktree`, `sync_worktree`)* | ダーティ・ワーキングツリーを拒否し、全ステージ ref を `git merge-tree --write-tree` で合成、クリーンルーム検証通過時のみ target ref を前進。 | Wave ゲート |
| 12 | `lunasense_draft` | `prefix` | `.lsidx` から `G4` 安全ゲート付き Epistemic Push-MTP 継続を取得。 | `< 5 µs` |
| 13 | `lunasense_graft` | *(任意 `prefix` / `prefix_tokens`, `mtp_branches`)* | `<= 128` ノード `GraftedDraftTree` ＋ `128` ビット因果ツリーマスクを合成。 | `< 20 µs` |
| 14 | `lunasense_dfa_mask` | `agent_id`（+ 任意 `state`, `recent`） | `25,000B` `ContractDecodingDfa` 許可語彙ビットマスクと負の抗フェロモン隔離を評価。 | `< 15 µs` |
| 15 | `space_what_if` | `change`（+ 任意 `budget_tokens`, `max_caller_hops`） | 非破壊の反実仮想ブラスト半径（`SymbolMaskBank`）＆最小充足不能コア（`MUC`）解析。 | `< 150 µs` |
| 16 | `lunasense_verify_mux` | `candidates`（+ 任意 `run_tests`） | `K` 個の独立 Rust 候補を単一 `rustc` Super-Crate パスで一括コンパイル・テスト・犯人特定（`K=16` で約 `11.4×` 高速）。 | `1-pass` 多重検証 |
| 17 | `space_guide` | *(なし)* | ゼロショット Wave-0 並列オーケストレーション規約と `AgentGithub`（`refs/agh/swarm/state`）連携手順を返却。 | `< 1 µs` RAM |

### 3.5 コピー＆ペースト可能な MCP JSON-RPC 2.0 例

```json
// 1. 排他リース取得（fencing_token と 1-hop rendered_prompt を取得）
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"space_claim","arguments":{"agent_id":"cursor-ui","module_id":"ui","task_goal":"Add status badge component","file_paths":["src/ui.rs"],"imports":["space_status"]}}}

// 2. 公開シグネチャ変更前の反実仮想 What-If 検査（< 150 µs）
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"space_what_if","arguments":{"change":"sig:encode_frame=pub fn encode_frame(payload: &[u8], strict_crc: bool) -> Vec<u8>","budget_tokens":250,"max_caller_hops":3}}}

// 3. 隔離スクラッチファイルを `src_path` で提出（巨大な inline `content` 文字列より推奨）
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"space_submit","arguments":{"agent_id":"cursor-ui","fencing_token":3,"message":"feat(ui): render status badge","files":[{"path":"src/ui.rs","src_path":"/tmp/ls_worker_cursor-ui/ui.rs"}]}}}

// 4. オーケストレーターによるフェイルクローズ Wave 統合（機械的ダーティ・ワーキングツリー拒否付き）
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"space_integrate","arguments":{"verify_cmd":"cargo test --all-targets","strict_clean_worktree":true,"sync_worktree":true}}}
```

---

## 4. レシピ C — `deshihito/AgentGithub`（`agh` v0.2.1）との 2 層連携

`lunasense space`（内側マイクロ秒 Wave-0 合成）と `deshihito/AgentGithub`（`agh` `v0.2.1`、外側 Git ネイティブフォージ統治）を組み合わせることで、GitHub API レート制限 0 かつ報酬ハッキング耐性のある自律開発ループを実現できます。

### 4.1 `agh` v0.2.1 ワンコマンド導入（`SHA256SUMS.txt` 検証＋`glibc` 自動フォールバック）

`deshihito/AgentGithub` GitHub Releases にて Linux（`x86_64-unknown-linux-gnu`）、macOS Apple Silicon（`aarch64-apple-darwin`）、Windows（`x86_64-pc-windows-msvc`）向けバイナリが配布されています。Ubuntu 22.04（`glibc 2.35`）等の古いコンテナで `GLIBC_2.39` エラーが出た場合は自動的にソースビルドへフォールバックします:

```bash
# Linux x86_64 / macOS Apple Silicon (aarch64-apple-darwin) 自動判定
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
# glibc / アーキテクチャ自動フォールバック（要 Rust 1.85+ / Git 2.38+）:
~/.local/bin/agh --version >/dev/null 2>&1 || \
  cargo install --git https://github.com/deshihito/AgentGithub agh-cli
~/.local/bin/agh --version
```

### 4.2 責務分担と共有 Git 状態

| 層 | ツール | 担当責務 | Git Ref / 生成物 |
| :--- | :--- | :--- | :--- |
| **外側フォージループ** | `agh` (`v0.2.1`) | • ローカル Git ネイティブ Issue（`agh issue create`）<br>• worktree 分離ローカル PR（`agh pr create`）<br>• Admin 分離型・報酬ハッキング防止テストゲート（`agh verify gate`、`env_clear()` ＋ 不変テストオーバーレイ）<br>• ペアワイズ競合リプレイ＆ Wave スケジューリング（`agh verify replay-all`、`agh plan-queue`）<br>• 単一コミットでの上流 GitHub PR 昇格（`agh promote`） | `refs/agh/issues/*`<br>`refs/agh/prs/*`<br>`refs/agh/verify/suite`<br>`refs/agh/lineage/*`<br>`.git/agh/cache.redb` |
| **内側マイクロ秒 Wave-0 ループ** | `lunasense space` (`v0.5.0`) | • 20 µs 未満 Push-MTP / Tree Grafting（`lunasense_draft`, `lunasense_graft`）<br>• `25,000B` `ContractDecodingDfa` ビットマスク＆負の抗フェロモン隔離（`lunasense_dfa_mask`）<br>• `< 10 µs` UNSAT/MUC ＋ `< 150 µs` `SymbolMaskBank` What-If（`space_what_if`）<br>• 機械的ダーティ・ワーキングツリー拒否（`ensure_leased_worktree_clean` / `--strict-clean-worktree`）<br>• worktree ゼロの N ワーカー blob ステージング＆ N-way `git merge-tree --write-tree` 合成 | `refs/lunasense/space/state`<br>**`refs/agh/swarm/state` へライブミラー**<br>`refs/lunasense/space/workers/<agent>`<br>`refs/lunasense/verify/runs/wave-<N>` |

### 4.3 エンドツーエンド 2 層ワークフロー

```bash
# ── 外側フォージ初期設定（リポジトリごとに 1 回） ─────────────────────────────
agh init
agh setup --hooks-example > .git/agh/hooks.toml
agh verify register-suite --name "workspace-tests" --cmd "cargo test --workspace"
agh issue create --title "Wave-0: codec & router" --body "Implement framed protocol" --label "feat"

# ── 内側 Wave-0 合成（並列サブエージェント / MCP スウォーム） ──────────────────
lunasense space init --repo . --branch feat/wave0-protocol
lunasense space crystallize --repo . --branch feat/wave0-protocol --module codec \
  --sig "pub fn encode_frame(payload: &[u8]) -> Vec<u8>;"
lunasense space crystallize --repo . --branch feat/wave0-protocol --module router \
  --sig "pub fn dispatch_packet(raw: &[u8]) -> Result<usize, String>;"
# ... 並列ワーカーがリース取得・隔離スクラッチ出力・--map / src_path で提出 ...
lunasense space what-if --repo . --branch feat/wave0-protocol \
  --change "sig:encode_frame=pub fn encode_frame(payload: &[u8]) -> Vec<u8>"
lunasense space integrate --repo . --branch feat/wave0-protocol \
  --verify "cargo test --all-targets" --strict-clean-worktree --sync-worktree

# ── 外側フォージ検証・キュー計画・上流 PR 昇格 ────────────────────────────────
agh pr create --title "feat: framed codec & router" --head feat/wave0-protocol --base main --issue 1
agh plan-queue --base main --json
agh verify gate feat/wave0-protocol --base main
agh pr review 1 --approve --body "Clean-room Admin suite passed"
agh promote 1 --dry-run   # --dry-run を外すと単一コミットへ squash し `gh` で上流 PR 作成
```

### 4.4 共通フック連携（`.git/agh/hooks.toml`）

`AgentGitSpace::dispatch_hook` は `.git/lunasense/hooks.toml` を優先し、存在しない場合は `.git/agh/hooks.toml` を参照します。以下のイベントで `.git/lunasense/` 配下への `append:<filename>` 監査ログ記録に対応しています。

```toml
# .git/agh/hooks.toml に追記する Lunasense Wave-0 監査ログ設定例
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

## 5. トラブルシューティング

| 症状 | 原因 | 対処 |
| :--- | :--- | :--- |
| `lease conflict on file_path '...' (held by '...' @ token N)` | 別のアクティブワーカー（または `oracle:<slot_id>`）がそのファイルを排他保持している。 | 非重複ファイルを選ぶか、Wave 統合を待つか、古い保持者を `lunasense space abort --agent <id>` で解放する。 |
| `fencing token mismatch` / 古い書き込みの拒否 | 新しいリースによって旧セッションが失効している。 | `space claim` で新しいリースを取得し、新しい `fencing_token` で再提出する。 |
| `ensure_leased_worktree_clean` / `--strict-clean-worktree` による拒否 | ワーカーが `/tmp/ls_worker_<agent_id>/` ではなく共有ワーキングツリーを直接編集した。 | `git checkout -- <path>` 等で変更を戻し、隔離スクラッチから `--map` または MCP `src_path` で再提出する。 |
| Ubuntu 22.04 で `agh` 実行時に `GLIBC_2.39 not found` | ホストコンテナの `glibc` が `2.35`。 | `~/.local/bin/agh --version >/dev/null 2>&1 || cargo install --git https://github.com/deshihito/AgentGithub agh-cli` を実行する。 |
| `wave verification gate failed (target branch unchanged)` | クリーンルーム `--verify` または `< 50 µs` UNSAT 事前ゲートが失敗した。 | `refs/lunasense/verify/runs/wave-<N>` または JSON の `culprit_agents` を確認し、原因モジュールのみ修正・再提出する。 |
| `no .lsidx Push-MTP index loaded into MCP server` | `--index` なしで `lunasense_draft` / `lunasense_graft` を呼び出した。 | `lunasense index src/ -o repo.lsidx` を実行し、`lunasense mcp serve --repo . --index repo.lsidx` で起動する。 |
