# Design — 画像 OCR マスキング（追加機能 `ocr`）

## Intent / Why

`mask` の保証は「実名は絶対に上流へ行かない」だが、画像はテキストと違い検出器を
通せない。現状は入口ごとに不整合な手当たりになっている:

- Anthropic 入口 (`/v1/messages`): 画像ブロックは無条件で破棄（deny by default）
- OpenAI 入口 (`/v1/chat/completions`): `image_url` パートは無検査でそのまま通過
  ——保証に対する穴であり、スクリーンショットに写った実名がそのまま上流へ行く

画像を「読めるようにしつつ保証を守る」には、画像内テキストを OCR で読み、
既存の検出器（dictionary.tsv + NER）と同じ基準で PII を判断し、
PII を含む画像の**ピクセルを上流へ出さない**のが唯一の一貫した道である。

## Decisions (approved)

- **追加機能として分離する**: Cargo feature `ocr`（既定オフ）。feature なしのビルドは
  画像まわりの動作が一切変わらない（既定 drop）。
- **設定は人間が記録する**: `gateway.images = "drop"（既定）| "ocr" | "pass"`。
  `"ocr"` は OCR で走査し PII あれば破棄、`"pass"` は無検査通過
  （`leak_gate = "warn"` と同じ「人間が mask.toml に書く弱体化」の位置づけ）。
- **エンジンは pure Rust**: ONNX 推論を tract で行い、PP-OCRv4
  （検出: `ch_PP-OCRv4_det`、認識: `japan_PP-OCRv4_rec`、いずれも Apache-2.0）
  を動かす。onnxruntime 等のネイティブ依存は追加しない。
- **モデルはデータファイル**: `dictionary.tsv` と同じ扱い。config の
  `gateway.ocr_models` → バイナリ横の `ocr-models/` → `~/.config/mask/ocr-models/`
  の順に探索する。モデルをバイナリに埋め込まない（crates.io パッケージと
  リポジトリを膨らませない。単一バイナリの看板は「データファイルを必要とする
  追加機能」として保たれる）。
- **PII 検出時は画像全体を破棄する**: 検出ピクセルの部分黒塗りはしない。
  認識テキストをマスクした上でテキストパートに差し替える
  （モデルは内容を把握できるが実ピクセルは届かない）。部分塗りは検出枠の
  誤差から漏れるリスクがあり、fail-closed に反する。
- **URL 画像は破棄**: base64 のみ処理する。ゲートウェイが任意 URL を fetch すると
  SSRF 経路になる。
- **OCR 失敗・低下・過大は破棄**: 画像サイズ上限（デコード後 25 メガピクセル、
  base64 32MB）、OCR エラー、認識行ゼロ、いずれも画像破棄 + インジケータで報告。
  「読めなかったものだけ通す」は作らない。

## Goals / Non-goals / Anti-goals

- Goals: `gateway.images = "ocr"` で、両入口の画像が同じ OCR ゲートを通ること。
  PII を含む画像のピクセルが上流へ出ないこと。`X-Mask-*` インジケータで
  画像件数（処理/破棄/通過）が数値のみ報告されること。
- Non-goals: 手書き文字・回転文書への高精度対応（v1 はスクリーンショット・
  文書画像の横書き印刷テキストが対象）。部分黒塗り。動画・音声。
  `mask check` / `mask audit` の画像対応（テキスト経路は既存のまま）。
- Anti-goals: 検出漏れを「通す」方向に倒すこと。URL fetch の導入。
  feature オフのビルドのバイナリサイズ・依存を増やすこと。
  保証を緩める既定値（`"pass"` や `"ocr"` を既定にすること）。

## Structure（実装の最終形）

```
src/images/
  mod.rs        … ImageMode, ImageGate, ImageVerdict, OcrEngine トレイト,
                   data URL 分解、差し替えパート構築（feature なしでも常駐）
  decode.rs     … PNG/JPEG デコード（png / zune-jpeg）、25MP/32MiB 上限、
                   bilinear リサイズ（feature `ocr` のみ）
  pp_ocr.rs     … tract + PP-OCRv4: 検出（≤960・アスペクト保持・32px バケット、
                   確率図 0.3 閾値、連結成分 + unclip 拡張）、認識（48px 高さ・
                   幅16倍数バケット、[-1,1] 正規化、CTC greedy、
                   blank+辞書+追加space のクラス対応）（feature `ocr` のみ）
```

- Anthropic 画像ブロック → OpenAI `image_url` への変換は `gateway/agent.rs`。
  ポリシー適用は両入口とも既存の `mask_content` に挿し、経路は1つ。
- エンジンはトレイトで差し替え可能: 通常テストはフェイク、実モデルは
  `tests/image_gate.rs` の `#[ignore]` テスト（`MASK_OCR_MODELS` + release）。

## Constraints

- 既定のビルド（feature オフ）はゼロ挙動変更。`gateway.images` 未指定は
  OpenAI 入口の従来挙動（無検査通過）を維持するのではなく **両入口とも破棄** に
  統一する。これは破壊的変更として CHANGELOG に明記する（保証の穴を塞ぐ方向の
  変更であるため fail-closed の原則が優先する）。
- OCR 実行はリクエスト経路の同期処理（ローカルゲートウェイ向け。所要は画像1枚
  CPU 数百 ms〜数秒、README に明記）。
- インジケータ・ログは数値のみ。認識テキスト・パス・値をログに出さない。
- `tests/guard.rs`・canary・leak・sharing のロックアウト系テストは削らない。

## What's left to the builder

- `Cargo.toml` に `[features] ocr` と optional 依存（`tract-onnx`, `png`,
  `zune-jpeg`）。
- `mask.toml.example` と README / README.ja / CHANGELOG / SECURITY の記述。
- 実モデルを必要とするテストは `#[ignore]`（`MASK_OCR_MODELS` が通りのモデルで
  動く）とし、通常の `cargo test` はフェイクエンジンで完了する。
