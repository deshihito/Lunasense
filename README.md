# Lunasense

Lunasense `v0.7.1` — 外部依存ゼロの Pure Rust (`#![forbid(unsafe_code)]`, MSRV `1.80`) マルチエージェント並列実装・検証・コンテキスト最適化 CLI / MCP サーバー。

## 実測結果

### 1. Zero-Tool Symbol-Blitz (`lunasense pack` / `lunasense blitz`, v0.6.0)

対象: 16 ファイル・22,966 LOC・476 関数（release ビルド実測）

| 計測項目 | ベースライン | Lunasense v0.6.0 | 効果 |
| :--- | :--- | :--- | :--- |
| `lunasense pack` コンテキスト抽出 | 全ファイル読み込み (`405,872 B`) | **`10.99 ms`** (`2,663 B`) | 入力 **`152.4×`** 圧縮 |
| ワーカー出力サイズ (`@replace`) | 全ファイル書き戻し (`405,872 B`) | **`1,451 B`** | 出力 **`279.7×`** 圧縮 |
| 高速検証 (`--fast-rmeta` / `/dev/shm/lib*.rmeta`) | クリーンルーム `cargo check` (`3,061.52 ms`) | **`1,754.87 ms`** (昇格後 `cargo check` **`15.83 ms`**) | **`1.74×`** 高速化 |
| 8 エージェント同一ファイル並列マージ＋行範囲故障隔離 | 1 シンボル失敗で全体ロールバック | **`2,702.10 ms`** (壊れた 1 シンボルのみ隔離・他 7 本昇格) | 部分失敗の即時昇格 |

### 2. AgentGit Shared Space 並列統合 (`lunasense space-bench`, 300 ファイル)

| 並列エージェント数 | `git worktree` + 逐次マージ | `AgentGitSpace` (メモリ内合成) | 高速化倍率 | 重複作成ファイル数 |
| :--- | :--- | :--- | :--- | :--- |
| **4 agents** | `151.49 ms` | **`16.06 ms`** | **`9.43×`** | `1,200` → **`0`** |
| **8 agents** | `331.20 ms` | **`18.82 ms`** | **`17.60×`** | `2,400` → **`0`** |
| **16 agents** | `636.45 ms` | **`28.33 ms`** | **`22.46×`** | `4,800` → **`0`** |
| **32 agents** | `1,317.98 ms` | **`38.83 ms`** | **`33.94×`** | `9,600` → **`0`** |
| **64 agents** | `2,805.98 ms` | **`66.03 ms`** (`1.03 ms/agent`) | **`42.50×`** | `19,200` → **`0`** |

### 3. Stigmergic Swarm 検索 (`lunasense swarm-bench`, 100,000 クエリ・8 シャード・2 vCPU)

| コーパス規模 (Tokens / Spans) | インデックス構築 (Mono → Swarm) | Monolithic 100K クエリ | Swarm Cold | Swarm Hot | Cold 倍率 | Hot 倍率 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `50,595` (`1,429`) | `18.10 ms → 6.75 ms` | `766.01 ms` | `23.05 ms` | **`10.43 ms`** | `33.23×` | **`73.43×`** |
| `252,867` (`7,143`) | `91.85 ms → 38.41 ms` | `926.02 ms` | `23.64 ms` | **`8.74 ms`** | `39.18×` | **`105.99×`** |
| `505,722` (`14,286`) | `227.49 ms → 82.02 ms` | `1,125.22 ms` | `27.42 ms` | **`10.87 ms`** | `41.04×` | **`103.52×`** |
| `1,011,444` (`28,572`) | `541.60 ms → 188.94 ms` | `1,750.64 ms` | `25.87 ms` | **`10.31 ms`** | `67.67×` | **`169.75×`** |
| `2,022,867` (`57,143`) | `1,142.76 ms → 422.07 ms` | `3,068.69 ms` | `35.25 ms` | **`9.32 ms`** (`93.2 ns/q`) | `87.06×` | **`329.34×`** |

### 4. クラウド推論 LLM 実測（32 セッション）

| シナリオ | ベースライン | Lunasense 適用後 | 結果 |
| :--- | :--- | :--- | :--- |
| 競合仕様コード（単一モジュール） | `194.0 s` (Thinking 22 ブロック) | **`13.0 s`** (Thinking 1 ブロック) | **`14.92×`** 高速化・精度 100% |
| 破壊的再設計（意図的な仕様変更） | `18.5 s` | **`18.5 s`** | **`1.00×`** (旧仕様汚染 `0` 件) |
| 8 結合モジュール Wave-0 並列 (`pulse_mesh`) | コンテキスト `13,274 B`/worker | 平均 **`1,801 B`** (`86.4%` 削減)・平均 **`18.88 s`** | 一発コンパイル合格 (`1/1`, 手動修正 `0` 回) |

この表はクラウド LLM のセッション単位の実測値で、Thinking-MTP によるデコード高速化の値ではありません（[Thinking-MTP の適用範囲](#thinking-mtp-の適用範囲)）。

## 導入手順

### 前提環境

- Git
- Rust `1.80` 以上（ソースからのビルドと、`cargo` / `rustc` を使う検証機能に必要。外部クレート依存 `0`）

### ビルド済みバイナリのインストール

[Releases](https://github.com/deshihito/Lunasense/releases/latest) で次のバイナリと `SHA256SUMS.txt` を配布しています。

| 環境 | ファイル名 |
| :--- | :--- |
| Linux x86_64 (glibc) | `lunasense-linux-x86_64` |
| macOS (Apple Silicon) | `lunasense-macos-arm64` |
| Windows x86_64 | `lunasense-windows-x86_64.exe` |

Linux x86_64 の例:

```bash
BASE=https://github.com/deshihito/Lunasense/releases/latest/download
curl -fLO "$BASE/lunasense-linux-x86_64"
curl -fLO "$BASE/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt
install -Dm755 lunasense-linux-x86_64 ~/.local/bin/lunasense
```

### ソースからビルド

```bash
git clone https://github.com/deshihito/Lunasense.git
cd Lunasense
cargo build --release
install -Dm755 target/release/lunasense ~/.local/bin/lunasense
```

`~/.local/bin` に PATH が通っていれば完了です。

### 動作確認

```bash
lunasense --version
```

ソースツリーでの検証:

```bash
cargo fmt --check
cargo tree --prefix none   # lunasense v0.7.1 の 1 行のみ出力
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

### プロジェクトへの初期設定（任意）

`.mcp.json`・`.gemini/settings.json`・`AGENTS.md`・`CLAUDE.md` を対象リポジトリへ自動生成します（既存ファイルは `--force-agents-md` を付けない限り上書きされません）。

```bash
lunasense space setup --zero-shot --repo /path/to/your-repo
```

## ツールの使い方

### 1. Zero-Tool Symbol-Blitz（推奨: 3 シンボル以上 / 同一ファイル並列編集）

2 シンボル以下の小規模改修は直接編集を推奨します。3 シンボル以上や同一ハブファイルへの並列改修では、`pack` で必要シンボルだけを抽出し、並列ワーカーから `@replace` ブロックを回収して `blitz` で一括合成・検証します。

```bash
# 0. シンボル一覧・行番号の高速検索（ファイル名サフィックス解決対応）
lunasense pack --repo . --list blitz.rs --filter cleanroom

# 1. 対象シンボルだけの軽量コンテキストパックを生成（--compact で重複プロンプトを省略しトークン約60%削減）
lunasense pack --repo . --compact \
  --target w1=daemon.rs::escape_json::"制御文字のエスケープを追加" \
  --target w2=daemon.rs::is_loopback_ip::"IPv6ループバック判定を厳格化"

# 2. JSONエスケープ・一時ファイル不要の --stdin ストリーム（@agent セクションまたは --responses JSON）で一括マージ・検証
lunasense blitz --repo . --stdin --partial --fast-rmeta --strict-clean-worktree --sync-worktree << 'LUNA'
@agent w1
@replace src/daemon.rs::escape_json {
pub fn escape_json(s: &str) -> String { /* ... */ s.to_string() }
}

@agent w2
@replace src/daemon.rs::is_loopback_ip {
pub fn is_loopback_ip(ip: std::net::IpAddr) -> bool { ip.is_loopback() }
}
LUNA
```

テストまで通す場合は `--verify "cargo test --all-targets"` を追加します。

### 2. AgentGit Shared Space（ファイル単位並列・契約固定・遅延オラクル）

複数ファイルにまたがる並列実装を、共有ワークツリーを汚さずに `.git/objects` へ直接ステージして一括統合します。

```bash
# 1. 共有スペース初期化と公開シグネチャ契約の固定
lunasense space init --repo . --branch feat/wave0
lunasense space crystallize --repo . --branch feat/wave0 \
  --module mod_a --sig "pub fn run_a() -> Result<(), String>;"

# 2. モジュールごとの排他リース取得（fencing_token が返る）
lunasense space claim --repo . --branch feat/wave0 \
  --agent w1 --module mod_a --path src/mod_a.rs --goal "mod_aを実装"
lunasense space claim --repo . --branch feat/wave0 \
  --agent w2 --module mod_b --path src/mod_b.rs --goal "mod_bを実装"

# 3. 各ワーカーは隔離ディレクトリ（/tmp/ls_worker_<id>/）へ書き出し、--map で直接ステージ
lunasense space submit --repo . --branch feat/wave0 \
  --agent w1 --token 1 --map src/mod_a.rs=/tmp/ls_worker_w1/mod_a.rs -m "feat(mod_a)"
lunasense space submit --repo . --branch feat/wave0 \
  --agent w2 --token 2 --map src/mod_b.rs=/tmp/ls_worker_w2/mod_b.rs -m "feat(mod_b)"

# 4. クリーンルーム検証を通して一括統合・ワークツリー反映
lunasense space integrate --repo . --branch feat/wave0 \
  --verify "cargo test --all-targets" \
  --strict-clean-worktree \
  --sync-worktree
```

途中でのシグネチャ変更の影響確認（What-If）や遅延値の差し込み（Oracle）も CLI から実行できます。

```bash
# シグネチャ変更の 1〜3 hop 影響範囲チェック
lunasense space what-if --repo . --change "sig:run_a=pub fn run_a(id: u64) -> Result<(), String>"

# 外部確定値の遅延バインド
lunasense space register-oracle --repo . --slot ver --module cfg --path src/cfg.rs --placeholder VER_SLOT
lunasense space bind-oracle --repo . --slot ver --value v0.7.1
```

### 3. 並列コンパイル検証・インデックス・MCP サーバー・ベンチマーク

```bash
# 複数の Rust 候補ファイルを 1 回の rustc 起動で一括チェック
lunasense verify-mux --candidate a=/tmp/a.rs --candidate b=/tmp/b.rs --metadata-only

# インデックス作成・動的 Thinking-MTP 制御 (--adaptive) & パターンハッシュ隔離・契約 DFA マスク
lunasense index src/ -o /tmp/repo.lsidx --tier verified
lunasense draft --index /tmp/repo.lsidx --prefix "pub fn " --adaptive --logit-margin 2.4 --quarantine-pattern "broken_call(x);" --json
lunasense graft --index /tmp/repo.lsidx --prefix "pub fn " --mtp "run,(:0.9" --adaptive --logit-margin 2.4 --blast-file src/core.rs --json
lunasense dfa-mask --agent w1 --repo . --index /tmp/repo.lsidx

# MCP サーバー起動（stdio / 19 ツール: space_pack, space_blitz 含む）
lunasense mcp serve --repo .

# ローカル HTTP デーモン起動（127.0.0.1 専用）
lunasense serve --index /tmp/repo.lsidx --repo . --addr 127.0.0.1:18765

# ベンチマーク再現
lunasense swarm-bench --tokens 2000000 --queries 100000 --shards 8 --threads 8
lunasense space-bench --agents 32
```

#### Thinking-MTP の適用範囲

`draft` / `graft` の `--adaptive` が返すのは、先読みトークン数の推奨値（`recommended_gamma`）と候補です。Lunasense 自体はモデルのデコードを実行しません。

| 利用環境 | 使える機能 | デコード高速化 |
| :--- | :--- | :--- |
| 自前の推論エンジン（vLLM・SGLang・llama.cpp など） | デコードループに組み込み、ステップごとに `logit_margin` を渡して推奨値と候補ツリーを適用 | 対象（エンジン側の統合実装が必要） |
| クラウド LLM（Claude Code などの CLI エージェントを含む） | `augment` による検証済みコードのプロンプト追記、`pack` によるコンテキスト削減 | 対象外（デコード処理に介入できないため） |
