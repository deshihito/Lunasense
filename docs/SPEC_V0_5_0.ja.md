# Lunasense v0.5.0 アーキテクチャ・統合技術仕様書

**Babelea 融合エディション：`MTP × Lunasense` BPE修復付き先読み木接ぎ木（Tree Grafting）・`25,000B` 契約ビットマスク DFA・サブ150µs 反事実 What-If 影響範囲防壁**

- **ステータス**: `v0.5.0` 実装・検証完了（`22/22` E2E テストスイート＋Ring-1 FFI 全通過）
- **対象クレート**: `lunasense`（`edition = "2021"`, `rust-version = "1.80"`）
- **英語版仕様書**: [`docs/SPEC_V0_5_0.md`](./SPEC_V0_5_0.md)

---

## 1. 目的と絶対不変条件（Invariants）

Lunasense `v0.4.0` は、① **Epistemic Push-MTP**（`u24` 逆文脈接尾辞インデックス＋1トークンBPEサブワード境界修復＋`G4` 安全ゲート）、② **Stigmergic Epistemic Swarm**（`StigmergicBlackboard`＋ACOフェロモン＋ミツバチ定足数合意）、③ **AgentGit Native Shared Space**（`AgentGitSpace`＋9ツール内蔵 MCP サーバ）を単一バイナリに統合し、主にクラウドLLMプロンプト加速とマルチエージェント Git 協調を実現している。

Lunasense `v0.5.0` では、`Babelea`（`v0.4.0`〜`v0.6.0`）内部から発掘された3つの決定論的コア技術を `StigmergicBlackboard` を中核として直結し、**ローカル推論デコーダのサンプリング直前（25µs以下）からマルチエージェント契約変更の事前検証（150µs以下）までを一気通貫で保護・加速する閉ループ**を構築する。

1. **`MTP × Lunasense` BPE境界修復付き先読み木接ぎ木（`src/bvocab.rs`, `src/graft.rs`）**: ニューラル Multi-Token Prediction（`1..=4` トークン先読み枝）の先端に、Lunasense の双時間・BPE境界修復付き `u24` 接尾辞ドラフト部分木を接ぎ木し、最大 `128` ノードの `GraftedDraftTree` と `128` ビット Causal Tree-Attention マスクを **`20 µs` 未満**で合成する。
2. **`StigmergicBlackboard` 契約駆動 `25,000` バイト許容語彙ビットマスク DFA（`src/dfa.rs`）**: `AgentFocusPacket` の担当契約（`owned_contracts`）・1-hop 隣接契約（`neighbor_contracts`）・ACO 反フェロモン検疫リストを `200,000` 語彙ビットマスク（`[u64; 3125]` ＝ `25,000` バイト）へ事前コンパイルし、デコード1ステップあたり **ヒープ確保ゼロ・`15 µs` 未満**で評価する。
3. **サブ150 µs 反事実 What-If 影響範囲計算機 & サブ10 µs UNSAT 事前防壁（`src/blast.rs`）**: 差分論理（Difference Logic）および Allen 時間区間代数による矛盾・極小充足不能コア（MUC）検出（**`10 µs` 未満**）と、64シンボル並列ビット演算による多段呼び出し影響伝播（`SymbolMaskBank`、**`150 µs` 未満**）を `AgentGitSpace::propose_contract_delta` と `integrate_wave` の事前ゲートに組み込む。

### 1.1 `v0.4.0` から厳守する4大不変条件

| 不変条件 | `v0.5.0` における保証ルール |
| :--- | :--- |
| **外部クレート依存ゼロ** | `Cargo.toml` の `[dependencies]` は空を維持する（CI 上で `cargo tree --prefix none` が1行であることを強制検証）。 |
| **コア全体の `#![forbid(unsafe_code)]`** | `lunasense` ライブラリおよび CLI バイナリは `#![forbid(unsafe_code)]` を維持する。生ポインタを扱う C-ABI 層は任意選択の薄層クレート `crates/lunasense-ffi` に完全隔離する。 |
| **3-OS ビット完全決定論** | スコア計算・タイブレークは固定小数点（`Q16.16`, `Q8.8`）と辞書順比較で統一し、Linux / macOS / Windows 間で同一出力を保証する。 |
| **100% 後方互換** | 既存の `.lsidx` バイナリ形式、CLI 引数、HTTP JSON エンドポイント、既存9個の MCP ツール、`refs/lunasense/space/*`（`refs/agh/swarm/state` 互換ミラー含む）を無変更で維持する。 |

---

## 2. 二層リング・モジュール構成（Two-Ring Safety Topology）

クラウドエージェント／MCP 利用時の完全メモリ安全性と、C/C++/Python 製ローカル LLM ランタイム（`llama.cpp`、`vLLM`、`SGLang`、`Candle` 等）とのゼロアロケーション結合を両立するため、以下の二層構成を採る。

```text
Lunasense/
├── Cargo.toml                     # Ring 0: コアパッケージ (`#![forbid(unsafe_code)]`, 外部依存 0)
├── docs/
│   ├── SPEC_V0_5_0.md             # 英語版 v0.5.0 仕様書
│   └── SPEC_V0_5_0.ja.md          # 日本語版 v0.5.0 仕様書（本書）
├── src/
│   ├── lib.rs                     # 安全な公開 Rust API 再エクスポート
│   ├── main.rs                    # CLI (`graft`, `dfa-mask`, `space what-if` を追加)
│   ├── oracle.rs                  # ValidityOracle, SpanMeta, VerificationTier
│   ├── tokenizer.rs               # Tokenizer トレイト & SubwordTokenizer
│   ├── bvocab.rs                  # [新規] ゼロコピー `.bvocab` BPE コーデック & VocabBridge
│   ├── suffix.rs                  # u24 SuffixIndex (+ 多分岐 `propose_multi_healed`)
│   ├── gate.rs                    # G4 SafetyGate (< 30 ns Override-Intent, Bayesian LCB)
│   ├── graft.rs                   # [新規] MTP × Lunasense 先読み木接ぎ木 & u128 Causal Mask
│   ├── dfa.rs                     # [新規] 25,000B VocabBitmask200k & ContractDecodingDfa
│   ├── blast.rs                   # [新規] < 10us UNSAT/MUC ソルバ & < 150us Tiled What-If
│   ├── swarm.rs                   # StigmergicBlackboard, ACO フェロモン, SwarmCoordinator
│   ├── space.rs                   # AgentGitSpace (+ What-If デルタ防壁 & UNSAT Wave 事前ゲート)
│   ├── daemon.rs                  # HTTP/1.1 JSON + JSONレス高速バイナリ IPC (`POST /graft-bin`)
│   ├── mcp.rs                     # JSON-RPC 2.0 MCP サーバ (9 → 12 ツールへ拡張)
│   └── json.rs                    # ゼロ依存 RFC 8259 JSON パーサ・シリアライザ
└── crates/
    └── lunasense-ffi/             # Ring 1 [任意]: C-ABI cdylib/staticlib + include/lunasense.h
        ├── Cargo.toml             # `lunasense = { path = "../.." }` のみに依存
        ├── include/lunasense.h    # ゼロアロケーション C99/C++17 ヘッダ
        └── src/lib.rs             # ポインタ検査・スライス変換・`catch_unwind` のみに限定
```

---

## 3. サブシステム A：`.bvocab` 共有 BPE コーデックと `VocabBridge`（`src/bvocab.rs`）

### 3.1 解決する課題

`Lunasense v0.4.0` 標準の `SubwordTokenizer` はインデックス構築時に動的な `u24` ID を採番するが、ローカル LLM の MTP ヘッドやロジットビットマスクはモデル固有の固定 BPE ID 空間（`o200k_base` の `0..200,000` 等。いずれも `U24_MAX = 16,777,215` 内に余裕で収まる）で動作する。

### 3.2 デュアル動作モード

1. **モード 1 — ネイティブ `.bvocab` 共有モード（ID変換コスト完全ゼロ）**:
   - Babelea の `.bvocab` バイナリ語彙フォーマット（`BVOCB` マジック＋整合性チェックサム＋Byte-Level BPE マージランク表）を外部クレートゼロで読み込む `BvocabTokenizer` を `Tokenizer` トレイト実装として追加する。
   - `lunasense index --bvocab <model.bvocab>` でインデックス化すると、`SuffixIndex.arena_u24`（`3 B/token`）にデコーダと同一の BPE ID が直接格納されるため、`MtpLookaheadBranch` からの検索も `VocabBitmask200k` への出力も **ID 変換オーバーヘッド `0 ns`** で直結する。
2. **モード 2 — 動的 `VocabBridge` ブリッジモード（既存 `.lsidx` 互換）**:
   - `SubwordTokenizer` で構築済みの既存 `.lsidx` に対して外部 `.bvocab` を組み合わせる場合、起動時に双方向フラット配列（`decoder_to_ls: Vec<TokenId>` / `ls_to_decoder`）を1回だけ構築し、未対応境界トークンは UTF-8 デコード経由の `propose_healed` で透過的に吸収する。

---

## 4. サブシステム B：`MTP × Lunasense` BPE修復付き先読み木接ぎ木（`src/graft.rs`）

### 4.1 固定長メモリレイアウト（ホットループでのヒープ確保ゼロ）

- **`DraftTreeNode`（12バイト、`#[repr(C)]`）**: `token: u32`、`parent: i16`（仮想ルート直下は `-1`）、`depth: u8`（`1..=32`）、`origin: u8`（`0: SuffixArena`, `1: NeuralMtp`, `2: HealedLookahead`）、`support_count: u16`、`span_ord: u16`。
- **`GraftedDraftTree`（4,744バイト、`#[repr(C)]`）**: 最大 `128` 個の `DraftTreeNode` 配列に加え、各ノードの反射的祖先ビット集合を保持する `causal_mask_lo: [u64; 128]`・`causal_mask_hi: [u64; 128]`（計128ビット Tree-Attention マスク）をインライン保持する。

### 4.2 4段階協調接ぎ木アルゴリズム

1. **Stage 1 — `G4` Override-Intent 高速退避（`30 ns` 未満）**:
   - `detect_override_intent(user_prompt)` が真（`破壊的変更`・`新規設計`・`change signature` 等）の場合、接尾辞インデックスからの提案を完全抑止（`score_q16 = 0`）し、重複除去したニューラル MTP 枝のみを100%そのまま出力する。これにより意図的な設計刷新時に旧シグネチャへ引き戻される事故をゼロにする。
2. **Stage 2 — ACO フェロモン重み付きベイズ下限（Bayesian LCB）直接照合**:
   - `prefix_tokens` に対して多分岐版の `SuffixIndex::propose_multi_healed` を実行し、Dirichlet 下限確率 $p_{\text{LCB}}$ に `StigmergicBlackboard` の実効フェロモン重み $\min(1.0, \tau_s e^{-\eta_s})$ を乗じて `direct_score_q16` を算出する。
   - `direct_score_q16 >= tau_score_q16`（既定 `24,576`）なら構文閉包済み（`truncate_to_syntactic_boundary`）の長距離接尾辞チェーンを優先配置し、衝突しない MTP 枝をルート兄弟として併存させる。閾値未満（自由文・新規ロジック）なら MTP 枝へノード予算を100%割り当てる。
3. **Stage 3 — BPE境界修復付き先読み接ぎ木（Healed Lookahead Grafting, `k in {1, 2}`）**:
   - `confidence_q16 >= min_mtp_graft_confidence_q16`（既定 `16,384`）を満たす MTP 枝について、末尾64トークンの `prefix_tokens` に `mtp.tokens[0..k]` を固定スタックバッファ `[u32; 68]` 上で仮想連結して接尾辞木を検索する。
   - 直接トークン一致が閾値に届かない場合（MTP の先端トークンが `check_neigh` のように識別子途中で切れているケース）、Lunasense の **1-Token BPE Subword Boundary Healing** が自動で1トークン後退＋バイト前方一致検査＋残余文字列の再トークン化を行い、発見された長距離シグネチャ／識別子部分木を MTP 先読みノード直下へ接ぎ木（`GRAFT_ORIGIN_HEALED_LOOKAHEAD`）する。
4. **Stage 4 — トポロジカル `128` ビット Causal Mask 合成（`300 ns` 未満）**:
   - すべてのノードが `parent < idx` のトポロジカル順で挿入されるため、単一線形ループ `mask[i] = (if p < 0 { 0 } else { mask[p] }) | (1u128 << i)` で1パス並列検証用の Attention マスクを確定する。

---

## 5. サブシステム C：契約駆動 `25,000B` 許容語彙ビットマスク DFA（`src/dfa.rs`）

### 5.1 4状態 `ContractDfaState` と `AgentFocusPacket` 事前コンパイル

`AgentGitSpace::claim_and_focus` でワーカーがモジュール排他リースを取得した瞬間、そのワーカー専用の1-Hop受容野（`owned_contracts`＋`neighbor_contracts`）から `FlatTokenTrie` と `VocabBitmask200k`（`[u64; 3125]` ＝ `25,000` バイト）を事前構築する。

1. **`OwnedSignatureHeader` (`1`)**: 自身が実装責務を持つ公開シグネチャ宣言部。結晶化済み契約と1トークンでも乖離する引数型・戻り値型をマスクで遮断し、Wave-0 並列ワーカー間の ABI 不整合をゼロにする。
2. **`NeighborCallOrType` (`2`)**: 1-hop 隣接モジュールの関数呼び出し・型参照スロット。並列実装中の他ワーカーが公開した結晶化シンボル遷移のみを **`15 µs` 未満**でビット展開する。
3. **`GroundedConstraintLiteral` (`3`)**: `TypedConstraintAtom` で固定された定数・プロトコル境界値スロット。
4. **`FreeBody` (`0`) ＋ 負フェロモン検疫（Negative Quarantine Masking）**:
   - 関数本体の自由記述中は原則として全語彙ビットを `1` にするが、**「旧エポックで失効済み（`invalid_at <= current_epoch`）、`Quarantined` 隔離層のみに存在、またはコンパイル失敗で強い反フェロモン（`anti_eta >= ban_anti_eta`）が付与された廃止シンボル固有トークン」**（かつ現行 `Verified` / `Corroborated` スパンに一度も出現しないトークン）だけを `quarantine_ban_mask` として事前抽出し、`3,125` ワードのビット否定積 `dst &= !ban`（**`1.5 µs` 未満**）で一括マスクする。

---

## 6. サブシステム D：サブ150 µs 反事実 What-If & サブ10 µs UNSAT 事前防壁（`src/blast.rs`）

### 6.1 差分論理・Allen時間区間 UNSAT ソルバ（`10 µs` 未満）

仕様コメント・`const` 境界・契約アノテーションから24バイト固定長の `TypedConstraintAtom` と差分制約 `DifferenceConstraint`（$x_u - x_v \le c$）を抽出し、`check_neighborhood_satisfiability` がスタック上の固定長配列のみで以下を検査する：

- 同一主語・属性に対する Allen 時間区間オーバーラップ上の値域不交差（`DisjointValueInterval`）および不等号点衝突
- 差分制約グラフ上の負閉路検出（Bellman-Ford、`NegativeDifferenceCycle`）
- 矛盾検出時は `extract_minimal_unsat_core` により極小充足不能コア（例：`[UNSAT #c14 vs #c88]`）を即時生成する。

### 6.2 `SymbolMaskBank`：512シンボル上限を超えるビット並列呼び出しグラフ BFS

Babelea の `SymbolMask512([u64; 8])` を拡張し、512シンボル以下のリポジトリではヒープ確保ゼロの `Inline512([u64; 8])` として動作し、513シンボル超の大規模リポジトリでは自動的に512ビット単位のスラブ配列 `Tiled(Vec<[u64; 8]>)` へスケールする `SymbolMaskBank` を採用する。64シンボル同時のビット論理演算 BFS により、数千シンボル規模でも **`150 µs` 未満**で `1..=3` hop の推移的呼び出し影響範囲（`BlastRadiusReport`）を算出する。

### 6.3 `AgentGitSpace`（`src/space.rs`）への3点統合

1. **`propose_contract_delta` の3段階事前ゲート化**:
   - **MUC 矛盾時の即時 Fail-Closed 却下（`10 µs` 未満）**: 提案されたシグネチャ／制約変更が既存仕様アトムと `Unsat` を起こした場合、共有黒板や他エージェントのメールボックスを一切汚さず `DeltaDisposition::RejectedUnsat` で即座に却下する。
   - **リース保有ワーカーへの推移的（`1..=3` hop）精密通知**: 影響を受ける `ImpactedSymbolSpan` のファイルパスをアクティブリース表と照合し、1-hop だけでなく 2〜3 hop 先のワーカーにも `100..=500` トークン予算内の `BlastRadiusReport` を `SpaceEvent`（`kind: "blast_radius_alert"`）として配信する。
   - **未リース影響ファイルへの自動 `SpaceIntent` 起票**: 現在どのエージェントもリースしていないファイルに破壊的影響が波及する場合、次 Wave 用の修復 `SpaceIntent`（`IntentStatus::Open`）を自動起票する。
2. **`integrate_wave` クリーンルーム起動前の早期遮断（`50 µs` 未満）**:
   - 一時ディレクトリへの `git checkout-index` や数秒を要する `cargo test` 実行の前に、全ワーカーの `staged_blobs` から抽出した制約アトム群を一括 UNSAT 検査する。論理矛盾があればサブミリ秒で昇格を中止し、`UnsatWitness` から原因エージェント（`culprit_agents`）を特定して ACO 反フェロモン（`repellent_gamma`）を自動付与する。
3. **非破壊ドライラン（`space_what_if`）**:
   - 黒板状態を一切書き換えずに任意のシグネチャ変更・定数変更の破壊範囲と MUC 有無を **`150 µs` 未満**で事前試算する。

---

## 7. 拡張プロトコル・CLI・MCP（12ツール）・C-ABI FFI 仕様

### 7.1 JSONレス高速バイナリ IPC（`POST /graft-bin` on `127.0.0.1:18765`）

FFI リンクを使わずに Python / Rust / Go 製ローカル推論ランタイムから毎ステップ呼び出せる固定長リトルエンディアンフレームを追加する（リクエスト：`LGBQ` マジック＋プレフィックスID列＋MTP枝配列、レスポンス：`LGBR` マジック32Bヘッダ＋4,744B `GraftedDraftTree`＋任意25,000B `VocabBitmask200k`）。

### 7.2 新規 CLI サブコマンド & MCP ツール（+3 ツール、`DeferredOracleSlot` / `--map` 完全互換）

| 種別 | 名前 | 入力の要旨 | 出力の要旨 | レイテンシ目標 |
| :--- | :--- | :--- | :--- | :--- |
| **CLI / MCP** | `lunasense graft` / `lunasense_graft` | `prefix`（または `prefix_tokens`）＋`mtp_branches` | `GraftedDraftTree`（最大128ノード＋`u128`マスク） | **`20 µs` 未満** |
| **CLI / MCP / FFI** | `lunasense dfa-mask` / `lunasense_dfa_mask` / `lunasense_dfa_fill_bitmask` | `agent_id`＋`ContractDfaState`＋`recent_tokens` | `25,000B` `VocabBitmask200k`（または許容トークン統計） | **`15 µs` 未満** |
| **CLI / MCP** | `lunasense space what-if` / `space_what_if` | `sig:<symbol>=<new_sig>` または制約変更式 | MUC矛盾証明＋`1..=3` hop影響シンボル＋圧縮影響要約 | **`150 µs` 未満** |

---

## 8. セルフホスティング Wave-0 並列実装計画と検収基準

本仕様の新規4モジュールと統合層はファイル・シンボル境界が完全に直交しているため、**Lunasense `v0.4.0` 自身の `AgentGitSpace` を用いた5ワーカー並列 Wave-0 実装**で構築する。

1. **`w1-bvocab`（`src/bvocab.rs`）**: `.bvocab` ゼロコピー読込・Byte-Level BPE エンコード/デコード・破損バイナリに対する Fail-Closed 境界テスト。
2. **`w2-graft`（`src/graft.rs`, `src/suffix.rs`）**: `propose_multi_healed` 多分岐化、BPE修復付き先読み接ぎ木、`G4` Override-Intent 退避（旧シグネチャ漏洩 `0%`）、`p95 < 20 µs` ベンチマーク。
3. **`w3-dfa`（`src/dfa.rs`）**: `VocabBitmask200k`、`FlatTokenTrie`、負フェロモン検疫マスク、ステップ毎ヒープ確保 `0`・`p95 < 15 µs` 検証。
4. **`w4-blast`（`src/blast.rs`）**: `check_neighborhood_satisfiability`（`p95 < 10 µs`）、MUC 抽出、`SymbolMaskBank`（1,000超シンボルで `p95 < 150 µs`）。
5. **`w5-space-mcp`（`src/space.rs`, `src/mcp.rs`, `src/daemon.rs`, `src/main.rs`, `crates/lunasense-ffi`）**: `DeltaDisposition`、`integrate_wave` 早期遮断、MCP 12ツール、`/graft-bin`、`cargo tree --prefix none` == 1行、Clippy / Rustdoc 警告ゼロ、Ubuntu / macOS / Windows 3-OS CI 全通過。
