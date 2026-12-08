# セットアップ・クイックマスク・更新・検出精度 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task.
> Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 利用者の声 4 件 — (1) セットアップが面倒、(2) `mask <ファイル|文字列>`
でマスク済み結果をクイック生成したい、(3) `cargo install` してもバージョンが
更新されない、(4) 検出精度が悪い — に対して、mask の保証（実名は上流へ出ない、
フェイルクローズド、エージェントはクライアントに限る）を一切緩めずに答える。

**Architecture:** (1)(2)(3) は `src/cli.rs` を中心とした CLI 拡張。既存の検出器
（rules / dictionary / NER）と `GatewayConfig::load` の解決順序をそのまま再利用する。
(4) は sandtiger 作業ブランチで設計済み・実装中の画像 OCR マスキング
（feature `ocr`、`gateway.images` 設定）の取り込みが本丸で、テキスト検出の
精度改善は別軸として canary コーパスと `dict add` ループで固める。

**Tech Stack:** Rust（既存依存のみ: clap / reqwest / serde / sha2）。OCR は
tract-onnx + PP-OCRv4（すべて optional、feature `ocr` のみ）。

**Spec:** OCR 部分は sandtiger の
`docs/superpowers/specs/2026-12-05-image-ocr-masking-design.md` と
`docs/superpowers/plans/2026-12-05-image-ocr-masking.md` を正とする。

## 調査で判明したこと（2026-12-05 時点）

- **sandtiger と本リポジトリの `src/detect/` はバイト単位で同一。**
  sandtiger の差分は画像 OCR マスキング（`src/images/`、feature `ocr`、
  `gateway.images` 設定、indicators、テスト）であり、テキストの NER 精度に
  関する差分はない。「sandtiger の実装が使えるかも」の正体はこれ:
  **OpenAI 入口の `image_url` が無検査で通過するという検出の穴を塞ぐ機能**。
- `mask check`（文字列のドライラン）と `mask audit`（ファイルのドライラン）は
  すでに存在し、検出・集計・「疑わしい取りこぼし」報告までは揃っている。
  不足しているのは (a) サブコマンドを打たずに済むクイック経路、
  (b) ファイルへの**書き出し**（`_masked` ファイル生成）。
- オフラインのマスクはセッションテーブルをプロセス内にしか作らないため、
  CLI で生成したマスク済みファイルは**復元できない（片道）**。これは audit と
  同じ性質で、クイックマスクの設計にも明示する必要がある（→ 課題 2 の Decision）。
- バージョン更新: `release.yml` はタグ == Cargo.toml を強制し crates.io へ publish
  するが、crates.io の最新は 1.0.1（2026-12-05）。main にそれ以降のコミットが
  あっても**リリースされなければ `cargo install` は古いまま**。加えて、
  パッケージ名 `mask-gateway` に対してバイナリ名が `mask` であるため、
  `~/.cargo/bin/mask` が既に存在する場合（旧版、あるいは crates.io の別プロジェクト
  `mask` 由来）cargo は「already installed / use --force」で置き換えを拒む。
  `.deb` で `/usr/bin` に入れた場合の PATH の影 (shadowing) もある。
  **実環境で再現済み（2026-12-05）**: `~/.local/bin/mask` に 1.0.0 が残り
  （`cargo install --path . --root "$HOME/.local"` の産物）、PATH の先頭にあるため
  パス指定で叩いた 1.0.1 と bare `mask` でバージョンが割れる。
- 上流プロキシ: reqwest 0.12 は system proxy が既定で有効（feature 不問）で、
  `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` 環境変数を
  `mask serve` の環境から読む。`mask.toml` にプロキシ設定キーはない
  （`GatewayConfig` の reqwest クライアントは `Client::builder()` の既定のまま）。
- セットアップの現状: `mask.toml.example` を手で `~/.config/mask/` にコピーし、
  mode 600 にし、上流キーをエディタで書き、`dictionary.tsv` を作る。
  これを1コマンドにする `mask setup` は存在しない。

## Global Constraints

- **AGENTS.md 契約を守る**: 稼働中の `mask serve`・実 `mask.toml`・
  `dictionary.tsv`・8080 番には触れない。実装・テストは cargo test の
  モック上流で完結させる。
- **フェイルクローズドを維持**: 可用性 vs 厳格さで迷ったら厳格さ。
  新コマンドも leak gate / guard / canary の保証テストを削らない
  （`tests/guard.rs`、`tests/leak*`、`tests/sharing.rs`）。
- **エージェントはクライアント**: `mask setup` は上流キーを書くファイルを
  作るため `mask serve` と同じエージェントホストガード
  （`refuse_agent_host` 相当）を課す。実行は人間の端末から。
- **ログ・出力の原則**: ネットワーク経路（インジケータ、ログ）は数値のみ。
  生値を出すのは `check --explain` / `session --values` と同じ
  「ローカル・オプトイン」の形だけ。
- **保証を緩める既定値を作らない**: OCR の `gateway.images` 既定は `"drop"`。
  `"pass"` は人間が mask.toml に書く明示的例外（`leak_gate = "warn"` と同じ位置づけ）。
- **公開は人間の仕事**: `cargo publish` / `git push` は計画書の対象外。
  エージェントはコミットまで。

## Review Focus

- 4 課題とも、feature オフ・新コマンドなしの既存フロー（serve / chat /
  check / audit / dict）の挙動が1バイトも変わらないこと。
- 新 CLI の出力はパイプで汚れない（結果は stdout、インジケータは stderr）。
- `mask setup` がエージェントのシェルから拒否されること。
- `mask update` がネットワークがなくても `--check` 相当の案内で落ちないこと。
- OCR: feature オフで `gateway.images = "ocr"` 指定時に起動エラー（黙って
  無検査通過にしない）。URL 画像はどの設定でも破棄。`X-Mask-*` は数値のみ。

---

## Phase 1 — 課題 3: `cargo install` でバージョンが更新されない（小）

**問題の切り分け（実装前に確認する）:**

- [ ] 手元で `cargo install mask-gateway` を実行し、どの拒否メッセージが出るか記録
      （already installed / --force 要求、PATH の影、crates.io のバージョン滞留の
      いずれかを特定する。`which -a mask` と `mask --version` をセットで）

**Tasks:**

- [x] **Task 1.1: `mask update` サブコマンド（照会）**
  - Files: `src/cli.rs`, `tests/cli.rs`
  - **PATH 診断を最初に**: PATH 上のすべての `mask` 実行可能ファイルを列挙し
    （`which -a mask` 相当を自力で行う）、それぞれのバージョンと解決順位を表示
    する。「1.0.0 が `~/.local/bin` に残って 1.0.1 を隠している」のような実環境で
    再現済みの失敗モードは、これで1コマンドで見える。
  - crates.io API（`https://crates.io/api/v1/crates/mask-gateway`）へ reqwest で
    latest バージョンを問い合わせ、自己バージョン（`env!("CARGO_PKG_VERSION")`）
    と比較する。差があれば、環境に応じた更新コマンドを**文字列で**案内する:
    - cargo 経路: `cargo install mask-gateway --force`（バイナリ名衝突の既定の解決法）
    - リリースバイナリ経路: 既存 `scripts/install.sh` の呼び出し方
    - `.deb` 経路: 該当リリースの asset 名
  - `--json` で `{"installed": "...", "latest": "...", "up_to_date": false}` を返す。
  - User-Agent を必ず付ける（crates.io のポリシー）。
  - ネットワーク不可時もスタックしない: 既定タイムアウト 5s（他サブコマンドと
    同一）、失敗時は「照会できず」の案内と exit 1 でフェイルクローズド。
  - **自動適用（self-update）は Phase 1 では作らない** — 照会と案内のみ。
    `--apply` は別課題（下記 Open Questions）。
- [x] **Task 1.2: インストールドキュメントの整備**
  - Files: `README.md`, `README.ja.md`
  - 「更新」節: `cargo install mask-gateway --force` が必要なケース
    （旧バイナリ・名前衝突）、`which -a mask` による PATH の影の診断
    （`/usr/local/bin` の .deb 由来など）、crates.io 最新版の確認方法。
  - トラブルシューティング表に「`mask --version` が変わらない」行を追加。
- [x] **Task 1.3: リリース衛生チェック**
  - Files: `.github/workflows/ci.yml`（または release.yml）
  - CI で「Cargo.toml の version と CHANGELOG.md の先頭見出しが一致する」
    ことを検査する小さなステップを追加（release.yml はタグ==Cargo.tomlを
    既に強制しているため、取りこぼしは「CHANGELOG に書いたのにバージョンを
    立てていない」ケース）。

## Phase 2 — 課題 1: セットアップの自動化 — `mask setup`（中）

**Decision:** 対話は「人間の端末」で行う。エージェントのシェルからは拒否。
既存ファイルは上書きしない（`--force` でのみ上書き）。ゲートウェイの起動は
セットアップに含めない（人間の行為のまま）。

- [x] **Task 2.1: `mask setup` サブコマンド**
  - Files: `src/cli.rs`, `src/gateway/config.rs`, `tests/cli.rs`
  - `GatewayConfig::load` と同じ解決順序で、**存在しない**設定だけを書く:
    1. 設定パスを表示（`$MASK_CONFIG` > `$XDG_CONFIG_HOME/mask/mask.toml` > `./mask.toml`）
    2. 上流 `base_url`（既定 `https://api.openai.com/v1`、Enter で確定）
    3. 上流 `api_key`（エコーバックなし、tty から直接読む — `rpassword` は
       追加せず termios 相当の最小実装または「エディタで書いてね」フォールバック。
       依存を増やしたくない場合は setup は雛形生成 + キー欄空欄 + 「次の1行を
       編集せよ」案内の形に簡素化してもよい — 実装時に決める）
    4. `gateway.token`（getrandom で32バイト生成、base64 で表示 — クライアント配布用）
    5. その他の項目は `mask.toml.example` の既定をそのまま書き出し
    6. ファイルは mode 600 で**原子的に**作成（tmp + rename、`dict add` と同じ作法）
    7. `dictionary.tsv` が設定参照先に存在しなければ空ファイル（コメント行のみ）を作成
  - **上流プロキシは環境変数経路のまま setup に「見せる」だけにする**:
    `mask serve` の環境に `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` /
    `NO_PROXY` があるかを検出し、**set / unset のみ**（URL 本体は出さない —
    プロキシ URL は資格情報を含みうる）を表示。reqwest の system proxy は
    既定で有効なので、`mask.toml` に `[upstream] proxy` キーを新設しない
    （シークレットを抱く設定面を増やさない、fail-closed の精神）。
  - 書き出し後、次の一手を表示: `mask serve`、Claude Code / OpenAI 系 harness の
    base URL 設定例（README の「Three entrances」表から引用）。
    `--print-env` を付けると harness 向けの export 行
    （`ANTHROPIC_BASE_URL=...` 等）を stdout に出す（コピペ用。**設定ファイルの
    自動編集はしない** — クライアント側の設定は利用者のもの）。
  - 既存の mask.toml / dictionary.tsv があったら「触らない」旨と `--force` の
    案内のみ（fail-closed: 既定では何も書かない）。
- [x] **Task 2.2: `mask setup` のエージェントガード**
  - Files: `src/cli.rs`, `src/gateway/agent.rs`, `tests/guard.rs`
  - `mask serve` と同じ `refuse_agent_host` を setup に適用（上流キーの入った
    ファイルを作る経路だから）。`--allow-agent-host` のオーバーライドも同形に。
  - `tests/guard.rs` に「エージェント環境変数下では setup が exit 1」の
    ケースを追加（保証テストを増やす方向の変更）。
- [x] **Task 2.3: `mask setup --check`（ドラフト検証）**
  - Files: `src/cli.rs`, `tests/cli.rs`
  - いわゆる doctor: 設定ファイルの読み込み可否、mode、上流 URL の形式、
    gateway.token の有無、辞書の `dict check` 相当、を**値を出さずに**確認して
    一覧表示。`/status` と同じ「数値のみ」の原則。
- [x] **Task 2.4: ドキュメント**
  - Files: `README.md`, `README.ja.md`, `CHANGELOG.md`
  - インストール直後の「クイックスタート」を `mask setup` 中心に書き直す。

## Phase 3 — 課題 2: クイックマスク — `mask <path>` / `mask "文字列"`（中）

**Decision:**

- サブコマンドの**Positional 引数がない場合のみ**クイックマスクとして解釈する
  （`Command: Option<Command>` 化）。`mask check` 等の既存サブコマンド名は
  常にサブコマンドが優先（ファイル名との衝突は `./check` のように明示的に
  パス指定すればファイルモードになる、という規則を明文化）。
- 解釈規則: 引数がすべて既存パス → ファイルモード。1 引数でパスが存在しない →
  文字列モード。stdin がパイプで引数なし → stdin モード。
- **片道（one-way）であることを UI に明示する**: クイックマスクのマッピングは
  プロセス内テーブルで終わり、`_masked` ファイルは復元できない（audit と同じ）。
  目的は「共有用・貼り付け用のマスク済みテキスト生成」。stderr の案内に
  1 行添える。「復元まで必要なら `mask chat` / ゲートウェイ経路を使う」と導く。
  （gateway 経由の復元可能クイックマスク = `/mask` エンドポイント新設は
  攻撃面を広げるので本計画ではやらない。→ Open Questions）
- ファイルモード: `notes.md` → 同ディレクトリの `notes_masked.md`
  （`<stem>_masked<ext>`）。既に存在したら既定では拒否（`--force` で上書き、
  `--stdout` で書き出さず stdout）。audit と同じ検出器・同じ「疑わしい
  取りこぼし行番号」報告を stderr へ。**元ファイルは絶対に書き換えない。**
- 文字列モード: `mask check` と同じ出力契約（マスク済みテキスト=stdout、
  インジケータ=stderr）。実質 `check` の別名ではなく「位置引数からの簡易呼び出し」
  として cmd_check を再利用する。

- [x] **Task 3.1: CLI の Option<Command> 化と経路分岐**
  - Files: `src/cli.rs`, `tests/cli.rs`
  - 上記の解釈規則・終了コード（成功 0 / PII ありでも 0、書き込み拒否 1、
    引数解決不能 2）をテストで固定。
- [x] **Task 3.2: ファイルモードの `_masked` 書き出し**
  - Files: `src/cli.rs`, `tests/cli.rs`
  - 原子書き込み（tmp + rename）、上書き拒否、`--stdout`、stdin モード
    （`mask < redaction.txt` → stdout）。exit code を audit と揃える
    （`--strict` 相当は audit に任せ、クイックマスクには付けない）。
- [x] **Task 3.3: ドキュメント**
  - Files: `README.md`, `README.ja.md`
  - 「Shell entrance」の冒頭にクイックマスクの例を追加
    （`mask notes.md` → `notes_masked.md`、`mask "090-…"`）。

## Phase 4 — 課題 4: 検出精度 — sandtiger の画像 OCR マスキング取り込み（大）

**問題の切り分け:**

- 「精度が悪い」には 2 つの異なる穴がある:
  1. **画像**: OpenAI 入口の `image_url` が無検査で通過（保証に対する穴）。
     → sandtiger の OCR 実装で塞ぐ。これが本 Phase。
  2. **テキスト NER**: 辞書にない人名の取りこぼし。既存の設計思想は
     「取りこぼしは `mask audit` で見つけて `mask dict add` で登録する」であり、
     ここを統計モデルに置き換える計画は本計画に含めない（依存と看板
     「モデルダウンロードなし」を守る）。改善は lexicon 充実と canary 拡充で行う。

- [x] **Task 4.1: sandtiger の OCR 作業の取り込み**
  - Source: `/home/yuta/orca/workspaces/mask/sandtiger` の working tree
    （`git diff` + 未追跡 `src/images/`）。
  - Files: `Cargo.toml`（feature `ocr` と optional 依存）、`src/images/`
    （mod / decode / pp_ocr）、`src/gateway/{mod,agent,config,indicators}.rs`、
    `src/lib.rs`、`mask.toml.example`（`gateway.images`）、`tests/`
    （`cli.rs`、`indicators.rs`）、`README.md` / `README.ja.md` / `SECURITY.md` /
    `CHANGELOG.md`
  - sandtiger の設計判断をそのまま引き継ぐ:
    - feature `ocr` は既定オフ。feature オフのビルドの依存・サイズ・挙動は不変
      （Anthropic 入口の画像は既定 drop のまま）。
    - `gateway.images = "drop"`（既定）| `"ocr"` | `"pass"`。`"pass"` は
      人間が mask.toml に書く明示的弱体化。
    - feature オフで `"ocr"` 指定時は起動エラー（黙って通過しない）。
    - PII 検出時は画像全体破棄 + 認識テキストのマスク済み差し替え
      （部分黒塗りはしない）。
    - URL 画像は破棄（SSRF 経路を作らない）。OCR 失敗・過大も破棄。
    - モデルはデータファイル（`ocr-models/`）、バイナリに埋め込まない。
  - 作業手順: sandtiger 側で `git diff` をパッチとして本リポジトリへ適用 →
    コンフリクト解消 → feature 両系統の `cargo test` を緑に。
    sandtiger 側の未コミット作業は**変更しない**（読み取りのみ）。
- [x] **Task 4.2: 保証テストの拡充**
  - `tests/gateway.rs` に「`gateway.images = "ocr"` で PII 入り画像のピクセルが
    モック上流に届かない」canary を追加（フェイクエンジン使用）。
  - `X-Mask-Images` 系インジケータが数値のみであることを `tests/indicators.rs`
    で固定。
- [x] **Task 4.3: テキスト検出の canary 拡充（継続課題として明文化）**
  - Files: `tests/corpus/`, `tests/pipeline.rs`
  - 利用者の実際の取りころし（実ファイルから、**値そのものはテストに
    固定せず形状のみ**）を canary コーパスに追加していく、という運用を
    README の「How detection works」に追記。
  - 語彙の拡充（`src/detect/surnames.txt` の追記、停用条件の調整）は
    個別 PR で少しずつ。機械学習モデルの同梱は Anti-goal。

## Open Questions（実装着手前に人間に確認する）

**回答（実装後に確定）:** 1 → 片道のまま。2 → 照会のみ（`--apply` は作らない）。
3 → **端末で隠し入力**（`stty -echo` + `/dev/tty` の最小実装、依存追加なし。端末が無い
場合のみ雛形 + 編集案内に落ちる）。4 → sandtiger 分は PR #39 で取り込み済み。
CLI の契約（stdout/stderr/exit 0·1·2）は README の1枚の表に固定し、`tests/cli.rs` が対応。

1. **クイックマスクの片道で良いか**: `_masked` ファイルは復元不可で良いか
   （推奨: 良い。復元が必要なら gateway 経路を使う）。ゲートウェイ経由の
   復元可能マスク（`/mask` エンドポイント新設）は攻撃面を増やすので推奨しない。
2. **`mask update --apply`（自己更新）を作るか**: 推奨は Phase 1 では照会のみ。
   自己適用を入れるなら GitHub Releases から検証付きダウンロード
   （`scripts/install.sh` の再利用）になる。
3. **`mask setup` の api_key 入力の形**: 隠し入力のために依存を1つ増やすか
   （`rpassword`）、雛形生成+編集案内にするか（推奨: 後者。依存なしを維持）。
4. **OCR の取り込みタイミング**: sandtiger の作業が完了してから取り込むか、
   現在の WIP のまま本リポジトリで仕上げるか。

## 実行順序と依存

Phase 1（小）→ Phase 2（中）→ Phase 3（中）→ Phase 4（大）。
Phase 1〜3 は `src/cli.rs` に集中するため順番に実施し、各 Phase 完了ごとに
`cargo fmt` / `cargo clippy --all-targets` / `cargo test`（feature 両系統は
Phase 4 以降）を通してコミット。Phase 4 は独立しており、先に sandtiger の
完了を待ってもよい。
