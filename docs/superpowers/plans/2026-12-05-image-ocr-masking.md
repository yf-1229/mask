# 画像 OCR マスキング Implementation Plan

**Goal:** 追加機能 `ocr`（feature + `gateway.images = "ocr"`）で、両入口の画像を
OCR で走査し、PII を含む画像のピクセルを上流へ出さずマスク済みテキストに差し替える。
既定（feature オフ・`gateway.images` 未指定）は両入口とも画像破棄で、保証の穴
（OpenAI 入口の無検査通過）を塞ぐ。

**Architecture:** `src/ocr/`（feature-gated）にパイプライン、`src/gateway/images.rs`
に入口変換、`ImagePolicy` を両入口のマスク処理に挿む。OCR エンジンはトレイトで
抽象化し、通常テストはフェイクエンジン、実モデル検証は `#[ignore]` テスト。

**Tech Stack:** Rust（tract-onnx による pure Rust ONNX 推論、PP-OCRv4 det/rec モデル）

**Spec:** `docs/superpowers/specs/2026-12-05-image-ocr-masking-design.md`

## Global Constraints

- 既定ビルドの依存・バイナリサイズを増やさない（`ocr` feature の依存はすべて optional）。
- `gateway.images` の既定は `"drop"`。`"pass"` は人間が mask.toml に書く明示的例外。
- ログ・インジケータは数値のみ。
- feature オフで `gateway.images = "ocr"` を指定した場合は起動時にエラー（黙って
  無検査通過にしない）。
- guard / canary / leak / sharing の保証テストを削らない。

## Review Focus

- feature オフの `cargo test` が全緑。`--features ocr` でも全緑（実モデルテストは ignore）。
- OpenAI 入口: `gateway.images` 未指定のとき `image_url` が破棄され、
  `X-Mask-Images` で件数が報告される。
- Anthropic 入口: base64 画像が `"ocr"` で通過（クリーン時）／テキスト差し替え
  （PII 検出時）、`"drop"` で破棄。
- URL 画像はどの設定でも破棄される。
- `leak_gate` は差し替えテキストに対しても機能する。

---

### Task 1: `src/ocr/` モジュール（feature `ocr`）

**Files:**
- Create: `src/ocr/mod.rs`, `src/ocr/decode.rs`, `src/ocr/engine.rs`, `src/ocr/pp_ocr.rs`
- Modify: `src/lib.rs`, `Cargo.toml`

**Interfaces:**
- `ImagePolicy { Drop, Ocr { engine }, Pass }`
- `ImageVerdict { Passed(data-url), Replaced(text), Dropped(reason) }`
- `OcrEngine::read_text(&[u8]) -> Result<Vec<String>, OcrError>`

- [ ] `decode.rs`: PNG/JPEG デコード・25MP/32MB 上限・RGB 変換・bilinear リサイズ
- [ ] `pp_ocr.rs`: det 入力 960² 正規化 `(x-123.675..)/58.395..`、確率図 0.3 閾値、
      連結成分→軸平行枠、認識は 48px 高さ・幅16倍数、`(x/255-0.5)/0.5`、CTC greedy
- [ ] `engine.rs`: トレイト + `PpOcrEngine`（tract 実装、幅バケットごとに runnable をキャッシュ）
- [ ] `mod.rs`: ゲート。OCR テキストを検出器に通し、エンティティがあれば
      差し替えテキスト生成（マスク済み本文）、なければ Pass

### Task 2: 設定

**Files:**
- Modify: `src/gateway/config.rs`, `mask.toml.example`

- [ ] `ImageMode { Drop, Ocr, Pass }`、`gateway.images`、`gateway.ocr_models`（パス）
- [ ] feature オフで `"ocr"` 指定時に bail!

### Task 3: ゲートウェイ接続

**Files:**
- Modify: `src/gateway/mod.rs`, `src/gateway/agent.rs`, `src/gateway/indicators.rs`
- Create: `src/gateway/images.rs`（feature 時のみ中身、それ以外空モジュール）

- [ ] OpenAI `mask_content`: `image_url` パート → ImagePolicy
- [ ] Anthropic 変換: `{"type":"image","source":{"type":"base64"}}` → OpenAI
      `image_url`（data URL）／テキストパート（差し替え時）／破棄
- [ ] URL ソースは常に破棄
- [ ] インジケータ `X-Mask-Images: seen=N; passed=N; replaced=N; dropped=N`
- [ ] 差し替えテキストは leak gate を通る

### Task 4: テスト

**Files:**
- Create: `tests/image_gate.rs`
- Modify: 必要に応じて既存テストの期待値（OpenAI 入口の画像通過を前提にした箇所）

- [ ] フェイクエンジン: clean→通過、PII→差し替え、OCR エラー→破棄、URL→破棄、
      `"drop"`/`"pass"`/未指定の挙動、feature オフ+`"ocr"` は起動エラー
- [ ] 実モデル `#[ignore]` テスト: 山田太郎入り PNG で「認識→検出→差し替え」を検証
- [ ] インジケータ数値の検証（値そのものは出ない）

### Task 5: ドキュメントと仕上げ

**Files:**
- Modify: `README.md`, `README.ja.md`, `CHANGELOG.md`, `SECURITY.md`, `mask.toml.example`
- Create: `packaging/ocr-models.txt` または README 内にモデル取得手順
  （Apache-2.0 出典と `ocr-models/` 配置指示）

- [ ] README 両語: feature・設定・モデル配置・所要時間・`"pass"` の意味
- [ ] CHANGELOG: 既定挙動変更（OpenAI 入口の画像無検査通過→破棄）を明記
- [ ] `cargo fmt` / `cargo clippy --all-targets --all-features` / 両 feature で `cargo test`
