# mask — LLM API の前に置く PII 匿名化ゲートウェイ

[![CI](https://github.com/yf-1229/mask/actions/workflows/ci.yml/badge.svg)](https://github.com/yf-1229/mask/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-35d0ba.svg)](https://github.com/yf-1229/mask/blob/main/LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-35d0ba.svg)](https://github.com/yf-1229/mask/blob/main/Cargo.toml)
[![Windows · macOS · Linux](https://img.shields.io/badge/native-Windows%20%C2%B7%20macOS%20%C2%B7%20Linux-35d0ba.svg)](#セットアップ)

**実名は、LLMに渡らない。mask が帰り道も保証する。**

`mask` は LLM API の前に置くネイティブなゲートウェイです。ユーザーは普段どおり
名前・電話番号・住所を入力し、外部に出るのは `⟦人名7⟧` のような不透明な疑似名だけ。
応答は自動的に実名へ復元して戻ります。

```
LLMクライアント ──(実名入り)──> mask gateway ──(疑似名のみ)──> LLM API
LLMクライアント <──(実名に復元)── mask gateway <──(疑似名)── LLM API
```

- **Windows / macOS (Intel・Apple silicon) / Linux (x86_64・aarch64) の
  単一実行ファイル** — Python もインタプリタも OpenSSL も cmake も不要
- OpenAI 互換 (`/v1/chat/completions`) と **Anthropic 互換 (`/v1/messages`)** の
  両プロトコルでエージェントを受け付けます (Claude Code は base URL を変えるだけ)
- 本物の API キーはゲートウェイだけが持つ (クライアントにはダミーキーを配る)
- マッピングテーブルはプロセス内メモリのみ。LLM には疑似名しか渡らない
- シェルからは `mask` CLI、人間向けにも同じ保証の入口を提供
- **信頼性インジケータ**: リクエスト毎の `X-Mask-*` ヘッダ、`/status` スナップショット、
  `mask status` パネル — 「守れている」ことを見える化 (数値のみ、実値なし)

**branchead** シリーズの一員です — シリーズの認証ポリシー: **https://github.com/yf-1229/branchead/blob/main/series/AUTH.md**

English README: [README.md](https://github.com/yf-1229/mask/blob/main/README.md) ／ 公式サイト: **https://mask.branchead.com/** ／
質問・利用相談: **[Discussions](https://github.com/yf-1229/mask/discussions)**

## 三つの入口、一つの保証

どの入口から入っても、マスク層・リークゲート・インジケータは同じ経路で効きます。
弱い経路は存在しません。

| 入口 | 対象 | 使い方 |
|---|---|---|
| プロキシ (OpenAI互換) | OpenAI 系ハーネス/エージェント | `base URL = http://127.0.0.1:8080/v1` |
| プロキシ (Anthropic互換) | Claude Code など | `ANTHROPIC_BASE_URL=http://127.0.0.1:8080`、`ANTHROPIC_API_KEY=<gateway.token>` |
| シェル (CLI) | 人間 | `mask chat` / `mask check` / `mask audit` / `mask status` / `mask session` / `mask dict` / `mask serve` |

### Anthropic 互換入口 (`/v1/messages`)

エージェントハーネスの Anthropic Messages プロトコルを
モデルに依存しない形で受け付けます:

- リクエストは OpenAI chat 形式に翻訳してからマスク・リークゲートを通ります
  (低い経路を作らない)。未対応ブロック (thinking 等) は破棄 — デフォルト拒否。
  base64 画像ブロックは OpenAI の `image_url` に変換され、OpenAI 入口と同じ
  画像ポリシー (下記) を通ります
- `tools` / `tool_use` / `tool_result` を含むエージェントループを翻訳。
  ツール引数はローカル実行のため**復元して**返します。ツール結果は
  次のターンで他の入力と同様にマスクされます
- `stream: true` は上流のテキスト差分を到着ごとに復元し、Anthropic SSE
  イベント列を逐次返します。チャンク境界で分かれたトークンは次チャンクで
  完成するまで保持し、上流終了時に残りをフラッシュしてから `message_stop`
  (OpenAI 経路は `finish_reason`) で閉じます
- 認証は `Authorization: Bearer` と `x-api-key` の両スロットで受け付けます

### シェル入口 (`mask` コマンド)

```sh
mask notes.md                         # クイックマスク: 同じ場所に notes_masked.md
mask "090-1234-5678 です"             # 文字列をその場でマスク (結果は stdout)
mask < notes.md                       # …または stdin
mask chat "山田太郎さんに連絡して"     # 1往復。応答は復元済み
mask check "090-1234-5678 です"       # 事前確認: 何がマスクされるか (ネット不要)
mask audit notes.md                   # 文書をまとめて点検 (取りこぼし候補を行番号で)
mask status                           # 信頼性インジケータパネル
mask status --json                    # /status の生スナップショット
mask session                          # このセッションで何をマスクしたか (既定はハッシュ)
mask session --values                 # …実値つき (ローカル stdout のみ)
mask dict add 山田太郎                 # 用語を登録 (稼働中のゲートウェイが即座に拾う)
mask dict list                        # 登録済みの用語 (用語<TAB>タイプ)
mask dict check                       # ファイル検証 (件数と行番号のみ)
mask setup                            # 初回の設定を書く / --check で現状を点検
mask setup --vault                    # ヴォールトを作成 (--import DIR で元データも封入)
mask RAW/ WORK/                       # cp 的なエクスポート: WORK/ はマスク済みだけ
mask restore WORK/notes.txt           # 擬似名を復元 (ヴォールトのパスフレーズ、人間の端末)
mask update                           # このバイナリは最新か、PATH 上のどれが勝つか
mask serve                            # ゲートウェイ起動
```

- `mask ファイル` がクイックマスクです。同じ検出器を通し、マスク済みの本文を
  `<元の名前>_masked<拡張子>` に書き出し (元ファイルは絶対に書き換えません)、
  検出数と取りこぼし候補の行番号を stderr に出します。既存の `_masked` は
  既定で拒否し (`--force` で上書き)、`--stdout` ならファイルを作らず stdout へ
  出します。文字列1つ (`mask "090-1234-5678 です"`) と stdin
  (`mask < notes.md`) は `mask check` と同じ挙動です。存在しない1引数は
  文字列として扱いますが、`no such file …` と必ず言うので、打ち間違えた
  パスが「マスクできた」ように見えることはありません (明示は `--text`)。
  `--strict` は取りこぼし候補があれば exit 1 — `mask audit --strict` と同じ
  ゲートです。サブコマンド名と同名の第1引数は常にサブコマンドなので、
  `check` という名前のファイルは `mask ./check` とパスで指定します
- **クイックマスクは片道です。** 対応表はそのプロセスのメモリにしか無く、
  プロセスと一緒に消えるため `notes_masked.md` は復元できません (`mask audit` と
  同じ性質です)。だからこそディスクに対応表を持たせず、残しもしません。
  復元まで必要なときは `mask chat`、あるいは `mask serve` に繋いだ harness を
  使ってください
- `check` は検出のドライラン。stdout にマスク済みテキスト、stderr に
  インジケータ (検出数・タイプ)。パイプで繋げます。`check --explain` は
  検出した実値を stderr に追加します (ローカル限定のオプトイン)。ゲートウェイの
  遮断応答と WARN ログは常に `key#<sha256先頭8>` のパスと値のハッシュ接頭辞のみで、
  生値も生キーも出しません
- `chat` は稼働中のゲートウェイに繋ぎ、応答本文を stdout へ。
  `X-Mask-*` ヘッダから信頼性フッタも表示
- **シェルの入口は「保証できないもの」もマスクします。** 検出器の上に、
  `check`・クイックマスク・`mask RAW/ WORK/` は検出器が拾わなかった2つの形を
  マスクします: 敬称の直前にある未マスクの漢字2〜4文字 (`鈴木一郎様`) と、
  文章とは思えないほどランダムな文字列 — 英字と数字を混ぜ、12種類以上の文字を
  使う32文字以上 (鍵・トークンの形) — です。出力は `⟦人名…⟧` / `⟦秘密…⟧` に
  なります。過剰マスクはこのプロジェクトが選ぶ失敗の向きで、しかも可視です:
  レポートが件数を出し、`--strict` が exit 1 になるので用語を登録できます。
  `mask audit` は従来どおり報告のみ、ゲートウェイは検出器自身の出力のままです
  (会話では不要な擬似名がモデルの理解を損ない、漏洩ゲートが fail-closed の層)
- `audit` は同じ検出器をファイル全体 (または stdin) に通し、マスク済み本文を
  stdout に出します。stderr には検出数と、**取りこぼし候補の行番号**を出します
  (敬称の直前にある未マスクの漢字2〜4文字 = 辞書が知らない姓・名の形、および
  鍵の形をした文字列)。
  レポートに実値は含めず、件数と行番号だけです。`--strict` は候補が1件でも
  あれば exit 1 なので、文書の CI ゲートに使えます。かな表記の名前や5文字以上の
  名前はこのヒントの対象外です
- `dict add` は「取りこぼし → 登録」の一本道です。用語を検証し、コメントと
  改行コードを保ったまま `dictionary.tsv` をアトミックに置き換えます。稼働中の
  ゲートウェイは次のリクエストから追加分をマージし、**再起動も対応表のロストも
  ありません**。
  `dict check` は読み飛ばされた行を番号だけで報告するので、タイプミスが
  再現率の静かな低下にならず、その場で失敗します
- `session` は「このセッションで何がマスクされたか」をゲートウェイの生きた
  対応表から答えます。読むのは `GET /admin/session` で、export/import と同じ
  オペレータトークンと loopback クライアントだけを受け付けます (`/status` は
  従来どおり数値のみ)。実値は既定では sha256 接頭辞で、`--values` を明示した
  ときだけ stdout に出ます (ログと `/status` には出ません)。長いセルは
  `--full` まで切り詰め、`--json` は同じ内容を `jq` 向けに出します。
  `--admin-token` はゲートウェイの端末に表示されたトークンです:

  ```
  $ mask session --admin-token "<ゲートウェイ端末のトークン>"
  mask session — global  (2 entities, 3 occurrences · id pool 254/256 left)
    kind    token        occurrences  value
    person  ⟦人名17⟧   2            sha256:1a2b3c4d
    phone   ⟦電話201⟧  1            sha256:9f8e7d6c
  ```

  JSON の `remaining` / `capacity` (表の "id pool … left") は `SessionFull` が
  失敗するのと同じプールなので、mask#10 のトークン枯渇をリクエストが拒否される
  前に確認できます
- API キー Spoofing の心配なし: CLI は `gateway.token` を Bearer に使うだけ

## 信頼性インジケータ

「絶対に外に出さない」は、見えなければ検証できません。三つの面で常時表示します。
いずれも**数値のみ** — 実値・トークン・エンティティパスは決して含みません。

1. **レスポンスヘッダ (1リクエスト毎)** — すべての応答に付加:

   ```
   X-Mask: on
   X-Mask-In: v1/messages          # どの入口を通ったか
   X-Mask-Leak-Gate: block
   X-Mask-Masked: 3                # 置換した実値の数
   X-Mask-Restored: 2              # 復元したトークン数
   X-Mask-Fuzzy-Repaired: 0        # 破損トークンの修復数
   X-Mask-Unresolved: 0            # 復元できなかったトークン (要注目)
   X-Mask-Nonce: 734dc18c9d7a      # この応答用に鋳造 (キャッシュ検出用)
   ```

   リークゲート遮断時は `X-Mask-Leak-Blocked: true` も付きます。

2. **`GET /status`** — 姿勢 (leak gate モード、session scope、NER、辞書語数、
   マッピングテーブル件数、トークン設定、upstream) とプロセス累積カウンタ
   (リクエスト数、マスク/復元数、リーク遮断数、パス拒否数、認証拒否数、
   封筒統計、uptime)。`gateway.token` 設定時は他の入口と同じくトークンが必要。
   `gateway.status_public = true` を明示すると公開スナップショット (数字のみ)
   になります。fail-closed 既定: false。

3. **CLI パネル (`mask status`)** — `/status` を引いてランプ付きで表示:

   ```
   ● leak gate        block  (fail-closed)
   ● session          global  (mapping table: 2 records)
   ● ner              built-in name detection on
   ● dictionary       0 terms
   ● gateway token    required (both entrances)
     requests         2 / entities masked 2 / tokens restored 2 / unresolved 0
   ```

## リーク防止の多層防御

「絶対に外に出さない」を、マスクの出来不出来に依存しない構造で保証します。

1. **マスク層** — `messages[].content` (文字列/パーツ) と
   `tool_calls[].function.arguments` (JSON 文字列を再帰的にマスク) を置換。
   NFKC 正規化で全角/半角の変種も同じ実体に束ねます。
2. **デフォルト拒否のルーティング** — 上流に転送するのは `/v1/chat/completions`
   (OpenAI互換入口からの内部変換後のリクエストを含む) と
   `gateway.passthrough_allowlist` に列挙したパスのみ。他は 403 で拒否
   (embeddings 等の未対応スキーマに PII が流れることを構造的に防ぐ)。
3. **送信前リークゲート** — 送信直前にペイロード全体 (キー含む) と転送ヘッダを
   ウォークし、セッションが一度でも検出した実値 (NFKC 正規化、語単位一致) が
   残っていればリクエストを破棄 (fail-closed)。マスク漏れ・未知のフィールド・
   検出取りこぼしの再出現すべて、同じ失敗 (送信されない) に収束する。
   一致は語単位なので、より長い語の一部は再言及とみなさない (`田中町` の
   `田中`)。2 文字の値は本文 (`content`、`prompt` など) でのみ判定し、キー・
   ヘッダ・`model`/`stop` などのメタデータでは判定しない。
4. **ゲートウェイトークン** — `gateway.token` を設定すれば、クライアントは
   それを API キーとして送る必要がある。LAN 公開時の保護。照合は定数時間比較。
5. **カナリアテスト** — モック上流が受け取った全バイトに既知 PII が含まれない
   ことを検証する結合テスト (`tests/gateway.rs`、`tests/agent_entry.rs`)。
   回帰は CI (Linux / macOS / Windows) で止まります。

保証されること: セッションが検出した値は、どのフィールド・パス・ヘッダ経由でも
外部に出ない。保証できないこと: 一度も検出されていない値 (未知の未知)。
これは検出層の担当で、カナリアコーパスが回帰ゲートになる。
ログとリーク遮断応答には実値を書かない (オブジェクトキーは `key#<sha256先頭8>`、
各リークは値のハッシュ接頭辞)。実値を見られるのはローカルで明示的に選んだ
`mask check --explain` だけです。

## 稼働中のゲートウェイを AI エージェントから守る

mask はエージェントを*クライアント*として迎える設計です (ハーネスの base URL を
向けるのが本来の使い方)。逆方向には壁が要ります。人間が起動したプロセスこそ、
上流 API キーと生きた対応表が交わる場所だからです。

4つのゲートのうち、オペレータトークン・`Host` 検査・リポジトリ側フックは
それ単体で fail-closed。エージェント起動ガードは既定ケースを拒否し、解除時は
解除したことを明示します:

| ゲート | 何を止めるか |
|---|---|
| `mask serve` がエージェントのシェルを拒否 | エージェントがあなたの資格情報で勝手に起動すること。`VIBE_SESSION` / `CLAUDECODE` / `CODEX_SANDBOX` 等を検出し、`--allow-agent-host` が明示的な解除手段 |
| `/admin/*` のオペレータトークン | 任意のローカルプロセス (エージェント、スクリプト、別ユーザのシェル) が対応表を持ち出すこと。トークンは起動端末にしか現れず、端末がなければ存在しない |
| ループバック `Host` 検査 | DNS リバインディングのページが `evil.example` として管理チャネルを叩くこと (名前はアドレスとして解釈し、`Host` 欠落も拒否) |
| リポジトリ契約 (`AGENTS.md`) + `scripts/agent-guard.sh` | このリポジトリで作業するエージェントが `mask serve`・`curl :8080`・`cat mask.toml`・`/admin/export` を実行すること。コマンド実行前に拒否 (Vibe / Claude Code のフック) |

状態は何も開かずに確認できます: `/status` の `posture.admin_channel`
(`human` / `closed` / `off`)、`posture.agent_host_guard`、
`admin_gate_refusals` カウンタ (いずれも数値のみ)。

## 対応表の共有 (暗号化ハンドオフ)

マッピングテーブルは再識別の鍵。共有は**暗号文 (封筒)** でのみ行い、
受け手のゲートウェイで復号まで完了する。

```sh
# 送り手: 対応表をパスフレーズで封緘 (gateway.token + 端末のオペレータトークン)
curl -s -X POST http://127.0.0.1:8080/admin/export \
  -H "Authorization: Bearer <gateway.token>" -H "x-mask-admin: <起動端末に出たトークン>" \
  -H "Content-Type: application/json" \
  -d '{"passphrase": "<チームのパスフレーズ>"}' > handoff.maskbox

# 受け手: 復号して自セッションに取り込み — これで完了
curl -s -X POST http://127.0.0.1:8080/admin/import \
  -H "Authorization: Bearer <gateway.token>" -H "x-mask-admin: <起動端末に出たトークン>" \
  -H "Content-Type: application/json" \
  -d "$(jq '. + {passphrase: "<パスフレーズ>"}' handoff.maskbox)"
```

- **人間が輪の中にいる**: `mask serve` は起動時にオペレータトークンを発行し、
  **起動した端末にだけ**表示する (stdout・ログ・`/status` には出さない)。
  export/import はこれを `x-mask-admin` として要求するので、`mask.toml` の
  コピーやシェル履歴、同じマシンの資格情報を持つエージェントからは
  対応表を引き出せない。端末を持たない起動 (systemd・CI) ではトークンが
  存在せず、管理チャネルは**閉じたまま**になる

- 暗号: argon2id (パスフレーズ→鍵、256MiB/回のMODERATEグレード) +
  XSalsa20-Poly1305 (認証付き)。封筒は暗号文なのでどんな経路で渡しても
  安全。パスフレーズは別経路 (パスワードマネージャ等) で共有する
- **時間切れ**: 封筒には有効期限 (既定1時間、export 時に `ttl_seconds`
  で変更可) が暗号化ペイロード内に封印される。期限を過ぎると正しい
  パスフレーズでも復号不可能 (410 Gone)
- **認証失敗**: パスフレーズ誤りは封筒単位でカウントされ、規定回数
  (既定3回、`handoff_max_attempts`) に達するとその封筒は恒久的に
  ロック (423 Locked)。正しいパスフレーズでも以後不可能。再発行
  (再 export) が必要。試行カウンタはプロセス内メモリのみ
- **使い捨て**: import に成功した封筒は消費済みになり、二度と
  import できない (410)。渡し先が複数ならその人数分 export する
- KDF コストは `gateway.handoff_kdf_opslimit` / `handoff_kdf_memlimit` で調整可
  (256MiB/回を払えないホスト向け)。復号は封筒に記録されたコストを使うので、
  他所で封緘された対応表もそのまま開けます
- **管理APIはループバック限定** (既定): `gateway.admin_allow_remote = true`
  を明示しない限り、export/import は localhost からのみ受け付ける。
  ネットワークを渡るのは封筒ファイルだけ
- 取り込み後、同じ値は同じトークンにマスクされ、送り手の成果物が
  受け手のゲートウェイでそのまま復元される
- トークンIDの衝突 (別の値が同じID) は上書きしない: `conflict` として
  報告されローカルの束縛が優先 (誤った人物への復元を構造的に防止)
- 取り込んだ値はリークゲートの対象にもなる (実値の送出は引き続き拒否)
- 管理エンドポイントは `gateway.token` 未設定なら 403 (fail-closed)。
  トークン照合は定数時間比較

方針: ハンドオフは「壊れたらやり直せばいい」便利機能。封筒の失効・
ロック・使い捨てで困ったら、再マスク→LLM→復元を最初から実行するか、
封筒を再発行する。可用性をセキュリティに譲る設計。

注意: ロック・消費・期限はゲートウェイ経由の復号を封じるもの。封筒の
コピーとパスフレーズを持つ者が独自ソフトでオフライン総当たりする
可能性は、argon2id のコスト (1回あたり256MiB)・パスフレーズ強度・
有効期限の短さで抑える。

### ヴォールトのワークフロー (`mask RAW/ WORK/` と `mask restore`)

ゲートウェイを要さない境界です。LLM やエージェントが読むディレクトリには
擬似名だけを置き、戻り道は人間の端末からしか開けない暗号化ヴォールトに
置きます。

```sh
mask setup --vault                      # ヴォールト作成 (パスフレーズは2回・エコーなしで入力)
mask setup --vault --import RAW/        # …元データも封入 (コピー。削除はしません)
mask RAW/ WORK/                         # cp 的なエクスポート: WORK/ はマスク済みだけ
mask restore WORK/notes.txt             # 擬似名を復元 (人間の端末)
mask restore --original list.txt -o /tmp/list.txt   # ヴォールトの元データを1つ開ける
```

- **`mask <src> <dst>` がエクスポートです。** `src` はディレクトリ、`dst` は
  新規または空のみ (既存ツリーへのマージは `--force` 無しで拒否。半分だけ
  マスクされた混在ツリーは「完成して見えて完成していない」唯一の出力だから)。
  元ツリーは絶対に変更しません。
- **ファイル種別ごとに fail-closed。** UTF-8 テキストはマスクして出力。
  画像は既定で除外 (feature `ocr` とモデルがあれば中のテキストを抽出して
  マスクし、ピクセルは絶対にコピーしません)。それ以外は除外して件数報告、
  `--copy-unknown` は人間の記録された選択としてそのままコピー。シンボリック
  リンクは辿りません。レポートは件数・相対パス・保守的な層がマスクした行番号
  のみで、実値は出しません。`--strict` はそれが1件でもあれば exit 1。
- **エクスポートは復元可能、クイックマスクは片道。** `mask <src> <dst>` は
  対応表をヴォールトに記録するので、後日 `mask restore` で戻せます。
  `mask ファイル` / `mask '…'` は従来どおり片道で、ディスクに対応表を残しません。
- **パスフレーズは端末からの入力のみ。** フラグ・環境変数・ファイルの形は
  ありません。スクリプトから渡せるパスフレーズはエージェントからも渡せる、
  ということだからです。10回間違えるとヴォールトは施錠され、`attempts.json`
  を手で消すのが唯一の解除手段です (CLI に解除コマンドはありません)。
  **パスフレーズを失うとヴォールトは失われます** — 復旧経路は作りません。
  復旧経路は2本目の鍵だからです。
- `mask setup --vault` / `mask RAW/ WORK/` / `mask restore` は `mask serve` と
  同じく AI エージェントのシェルを拒否します (`--allow-agent-host` が明示的な
  上書き)。
- **`mask-guard`** (`harness/mask-guard/`、Vibe プラグイン) が最後の網です。
  プロンプトを `mask check --json` (オフライン、件数のみ) で走査し、`mask` の
  うち `check`/`audit` 以外のコマンドを拒否します。`on_violation = "halt"`
  (既定) はメッセージを止めて人間に確認を求め、`"deny"` はメッセージを
  マスク済み本文に置き換えて作業を続けます。

### CLI 契約

シェル入口の約束を1枚にまとめます。どのコマンドがどこへ書き、終了コードが
何を意味するか。テスト (`tests/cli.rs`) がこの表を1マスずつ固定しています。

| コマンド | stdout | stderr | 0 | 1 | 2 |
|---|---|---|---|---|---|
| `mask ファイル…` | — (`--stdout` ならマスク済み本文) | レポート、片道の注意 | 書き出し/出力した | 出力先が既にある、または `--strict` で取りこぼしをマスク | 引数が曖昧、未知のフラグ |
| `mask '…'` / `mask --text '…'` | マスク済み本文 | レポート、片道の注意、`no such file` の注記 | 常に (PII を検出するのは正常動作) | `--strict` で取りこぼしをマスク | 文字列に `--force` / `--stdout` |
| `mask < ファイル` | マスク済み本文 | レポート、片道の注意 | 常に | `--strict` で取りこぼしをマスク | stdin に入力が無い |
| `mask setup` | パネル (`--print-env` なら export 行のみ) | プロンプト、次の一手 | 書き出した | 設定が既にあり `--force` 無し | `--upstream` が http(s) でない |
| `mask setup --check` | doctor パネル (canary 込み) | — | 直すところが無い | 直すところがある、または設定が無い | — |
| `mask setup --print-env` | export 行のみ | `left untouched` | 出力した | — | `--check` と併用 |
| `mask setup --vault` | — | 作成/既存の案内、次の一手 | 作成した、または既存を維持 | パスフレーズが一致しない | `--check`/`--upstream`/`--no-prompt` と併用 |
| `mask RAW/ WORK/` | — | 件数・除外理由・マスクした取りこぼしの行番号・ヴォールト要約 | 書き出した | 出力先が空でない、ヴォールトが無い、`--strict` で取りこぼしをマスク | ディレクトリでない、出力先がソース内 |
| `mask restore ファイル` | 復元済み本文 (または封入した元データ) | 件数のみ | 復元した | — | 入力が無い |
| `mask update` | PATH 表、または `--json` | 次の一手 | やることが無い (または `--offline`) | 新しい版・影を作るコピー・照会失敗 | — |

裏にある規則は2つだけです:

- **stdout は結果、stderr は説明。** マスク済み本文と export 行はパイプ・
  リダイレクトできます。件数・プロンプト・ヒントはそこに混ざりません
- **拒否は成功ではない。** exit 1 は「読んで対処してください」、exit 2 は
  「引数が意味を成していません」。どちらも何も書きません

## 検出の仕組み (モデルダウンロードなし)

Python 版の spaCy/ja_ginza パイプラインは、バイナリに同梱した依存なしの
検出器に置き換わりました:

1. **ルール** — メール、電話番号 (ハイフン・括弧・全角)、郵便住所、口座・
   カード番号。境界ガードを明示しているので `2019-04-01` のような日付が
   電話番号として拾われることはありません。
2. **ユーザー辞書** — `dictionary.tsv` (`用語<TAB>タイプ`)。最長一致優先。
   業務で重要な名前はここに入れます。`mask dict add 山田太郎` で追記でき、
   稼働中のゲートウェイはファイルを読み直して追加分をマージします
   (追加のみ。削除は再起動待ち — 再起動は対応表も消すため)。
3. **組み込みの人名検出** — 540語超の姓辞書 (`src/detect/surnames.txt`) +
   敬称・機能語で止まる名前拡張。
   モデルファイル不要で起動は即時です。

トレードオフも明記します: 統計的 NER モデルの方が未知の名前への再現率は高い。
このツールが主張する再現率はカナリアコーパス (`tests/pipeline.rs`、
`tests/gateway.rs`、`tests/dictionary.rs`) で固定されており、取りこぼした名前は
`dictionary.tsv` に入れるのが正解です (最高信頼の層で、同じスパンなら組み込み
検出より優先)。`mask audit` が自分の文書の取りこぼし候補を指し、登録は `mask dict add` の
1 コマンドで済み、稼働中のゲートウェイも対応表を失わずに受け取ります。

再現率は意図して広げます。**自分の文書**の取りこぼしは `dictionary.tsv` に、
mask が拾うべきだった取りこぼしはカナリアコーパス (`tests/corpus/`) に
**形だけ** — 値を伏せた前後の文 — で足します。値そのものはテストに固定しません。
辞書 (`src/detect/surnames.txt`) の拡充とコーパスの追記は別々の小さな変更で、
統計モデルの同梱はアンチゴールです (初回起動のモデルダウンロードは、この
ツールが無くそうとしている依存そのもの)。

## 画像 (`gateway.images`)

画像はテキスト検出器が読めない唯一のコンテンツ経路です。両入口は同じ
1つのポリシーを共有します。設定は `mask.toml`、報告は `/status` と応答ヘッダ
`X-Mask-Images` (件数のみ、内容は出ません):

| `gateway.images` | 挙動 |
|---|---|
| `"drop"` (既定) | 画像のピクセルは絶対に上流へ出ない。モデルが画像の存在を知れるよう、中立的な注記に差し替え |
| `"ocr"` | 追加機能: 画像内テキストを OCR して他のテキストと同じ検出器に通す。エンティティを検出したらピクセルはやはり破棄し、**マスク済み OCR テキスト**を代わりに送る (内容は渡り、値は渡らない)。読み取れない・25MP/32MiB 超過・テキストなしはすべて破棄 |
| `"pass"` | 無検査で通す — 明示的な、人間が mask.toml に記録する保証の放棄 |

URL 画像はゲートウェイが取得しない (SSRF 経路になるため) ので、どの設定でも破棄します。

### `ocr` 機能 (追加機能・opt-in)

既定のビルドに OCR はありません: `cargo install mask-gateway` は `drop` / `pass`
のみです。`--features ocr` でビルドすると、pure Rust の ONNX 推論 (tract —
onnxruntime も Python も不要、単一バイナリの看板は維持) で PP-OCRv4
(検出: `ch_PP-OCRv4_det`、認識: `japan_PP-OCRv4_rec`、いずれも Apache-2.0) が
動きます。

モデルは `dictionary.tsv` と同じ位置づけのデータファイルです。`det.onnx`、
`rec.onnx`、`japan_dict.txt` を1つのディレクトリに置き、`gateway.ocr_models = "…"`
で指定するか、既定の探索順 (バイナリ横の `ocr-models/` →
`~/.config/mask/ocr-models/`) に置いてください。初回の取得は1回だけ
(公式 PP-OCRv4 モデルの Apache-2.0 ミラー):

```sh
mkdir ocr-models
curl -sL -o ocr-models/det.onnx \
  https://huggingface.co/cycloneboy/ch_PP-OCRv4_det_infer/resolve/main/model.onnx
curl -sL -o ocr-models/rec.onnx \
  https://huggingface.co/cycloneboy/japan_PP-OCRv4_rec_infer/resolve/main/model.onnx
curl -sL -o ocr-models/japan_dict.txt \
  https://huggingface.co/cycloneboy/japan_PP-OCRv4_rec_infer/resolve/main/japan_dict.txt
```

機能なしのビルドで
`gateway.images = "ocr"` を指定すると黙って通さず起動時に拒否します。
機能ありのビルドでモデルが見つからない・壊れている場合は `pass` ではなく
`drop` に落ちて、起動ログと posture で知らせます。

コストも明記します: OCR はリクエスト経路で動き、CPU で画像1枚あたり
数百ミリ秒〜数秒です。また、読めるテキストがない写真は保証できないので、
`"ocr"` でも破棄します (通しません)。

## セットアップ

入り口は4つ。上の2つはツールチェーン不要です。

### Debian / Ubuntu — ファイル1つ

```sh
curl -fsSLO https://github.com/yf-1229/mask/releases/latest/download/mask_amd64.deb
sudo apt install ./mask_amd64.deb
```

`dpkg -i` ではなく `apt install ./…`。依存は `libc6` と CA 証明書 (rustls は
システムのルート証明書を読む) だけなので apt が解決します。
ARM は `mask_arm64.deb`。apt が記録するのはバージョン付きの名前
(`mask_1.0.0_amd64.deb`) なので、`apt show mask` / `apt remove mask` はそのまま使えます。

パッケージが入れるのはバイナリ、`man mask`、`/usr/share/doc/mask/` の文書だけです。
**サービスも `/etc` の設定も入れません。** ゲートウェイの起動は人間の操作で、
オペレータトークンは起動した端末に出るためです。設定は上流の API キーを持つので、
エージェントが動くチェックアウトの外、`~/.config/mask/mask.toml` (mode 600) に
置きます。

glibc の下限は、バイナリが実際に要求するシンボルから `Depends` に入ります
(現行ビルドなら `libc6 (>= 2.34)`)。古いディストリでは、起動できないバイナリが
入ってしまうのではなく、apt がパッケージ自体を断ります。

### Linux / macOS — 1行

```sh
curl -fsSL https://mask.branchead.com/install.sh | sh
```

このマシン用のビルドを選び、リリースの `SHA256SUMS` と照合してから `~/.local/bin`
に入れます (root なら `/usr/local/bin`、`--prefix DIR` も可)。設定は書かず、何も
起動せず、キーも読みません。再実行がアップグレード、`--uninstall` はバイナリだけ
消して設定と辞書は残します。

先に中身を読みたい場合、バージョンを固定したい場合:

```sh
curl -fsSL https://mask.branchead.com/install.sh -o install.sh && less install.sh
sh install.sh --dry-run
curl -fsSL https://mask.branchead.com/install.sh | sh -s -- --version 1.0.0
```

リリースの全アセットは 1 つの `SHA256SUMS` で覆われているので、手で落とした
パッケージも同じように検算できます:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Windows x86_64 と素の `mask-<target>` も同じリリースに添付しています。

### Rust — `cargo install`

```sh
cargo install mask-gateway   # -> ~/.cargo/bin/mask
mask --version
```

crates.io の `mask` は別プロジェクトなのでパッケージ名は `mask-gateway` です。
入るバイナリは `mask` のままです。必要なのは
[Rust ツールチェーン](https://rustup.rs) (1.88+) だけ。

### 最初の設定 — `mask setup`

設定ファイルは上流キーを持つので、mask が勝手に書かない唯一のファイルです。
その周辺を1コマンドにまとめたのが `mask setup` で、人間のターミナルから実行します:

```sh
mask setup                 # 上流 URL とキー (エコーなし) を聞いて設定 (600) と辞書を作る
mask setup --check         # 何が足りないかを値なしで点検 (doctor)
mask setup --print-env     # harness 用の export 行 (パイプ可能)
```

- **無いものだけ**書きます。既存の設定も辞書も触らないので、何度実行しても安全です。
  `--force` は設定を作り直しますが、既存の上流キーと `gateway.token` は引き継ぎます
  — 作り直しで手元の秘密を失うことはありません
- 上流の2値は**端末で聞きます**。base URL は既定値を出して Enter で確定、キーは
  **エコーを切って** `/dev/tty` から読みます — stdin ではないので、パイプ・引数
  リスト・`ps`・シェル履歴・ログのどこにも乗りません。エコーを切れない環境では
  読み取り自体を拒否します (エコーされたキーは残るから)。端末が無い場合 (パイプ、
  CI、Windows) はキー空欄の雛形を書き、追加の方法を表示します (`--no-prompt` は
  その明示形)
- `gateway.token` は 32 バイトの CSPRNG から base64 で生成し、一度だけ表示します。
  クライアントには上流キーの代わりにこれを配ります
- ファイルは mode 600 でアトミックに作ります。一時ファイルも作られた瞬間から 600
  なので、キーが読める状態のファイルに載ることはありません。`mask.toml.example` を
  手でコピーして `chmod` する手順の置き換えです。`mask setup --check` は
  set/unset・スキーム・件数だけを報告し、値は出しません (`/status` と同じ原則)
- 最後に**約束ではなく実演**を出します。ゲートウェイと同じ検出器を固定のサンプルに
  通し、マスク結果を表示します
  (`masking works — 「山田太郎さんに …」→「⟦人名1⟧さんに ⟦電話1⟧ …」`)。ネットワーク
  も上流キーも稼働中のゲートウェイも使いません。`mask setup --check` も同じ実演を
  行い、サンプルが素通りしたら失敗として報告します
- 上流プロキシは環境変数のままです。`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` /
  `NO_PROXY` が **set か unset か** だけを表示します (URL は資格情報を含みうるので
  出しません)。reqwest が上流呼び出しで読むためで、`mask.toml` に proxy キーは
  作りません
- `mask serve` と同じく、AI エージェントのシェルからは拒否します
  (`--allow-agent-host` が明示的な解除)。上流キーの入ったファイルを作る経路だからです

ゲートウェイの起動も、harness 設定の書き換えも行いません。

### 更新

`cargo install mask-gateway` は既にあるバイナリを置き換えません
(`already installed` と言って古いものを残します)。さらに、`PATH` の先頭にある
コピー (`cargo install --path . --root` が入れた `~/.local/bin`、`.deb` が入れた
`/usr/local/bin`) は、新しいのを入れたあとも勝ち続けます。どちらも「バージョンが
変わらない」という同じ症状になります。

```sh
mask update         # 入っている版 / 公開されている版 / PATH でどれが勝つか
mask update --json  # {"installed", "latest", "up_to_date", …} をスクリプト向けに
```

`mask update` は `PATH` 上の `mask` を全部並べ、それぞれの `--version` を表示し、
crates.io に最新版を問い合わせます。やることがあるとき (影を作っているコピー、
または新しいリリース) は exit 1、無ければ 0。失敗時はフェイルクローズドで、
到達できなければ「照会できず」と出し、「最新です」とは絶対に言いません。
`--offline` は問い合わせを省き `PATH` の解決だけを行います。

入れた経路に合わせて更新します:

| 入れた方法 | 更新方法 |
|---|---|
| `cargo install mask-gateway` | `cargo install mask-gateway --force` (`~/.cargo/bin/mask` を置換) |
| `install.sh` | `curl -fsSL https://mask.branchead.com/install.sh \| sh` を再実行 |
| `.deb` | 新しい `mask_amd64.deb` を取得して `sudo apt install ./mask_amd64.deb` |
| チェックアウトからビルド | `git pull && cargo install --path . --root "$HOME/.local"` |

そのうえで、実際にどのファイルが起動されるかを確認します:

```sh
which -a mask     # PATH が試す順に全部
mask --version    # 裸の名前が解決する先
```

古いコピーが先頭に出るなら削除するか (`rm ~/.local/bin/mask`)、新しい方を勝たせて
ください。`mask update` はこの状態を「a stale copy wins」と名指しします。

### ソースから

```sh
git clone https://github.com/yf-1229/mask.git && cd mask
cargo build --release              # target/release/mask(.exe)
./target/release/mask setup        # ~/.config/mask/mask.toml を mode 600 で作成
$EDITOR ~/.config/mask/mask.toml   # upstream.api_key を貼る
./target/release/mask serve        # 自分のターミナルで
```

設定をチェックアウトの外に置くのは、そこがエージェントの動く場所だからです。
`mask setup` は `cp mask.toml.example …` + `chmod 600` + 辞書の作成を1コマンドに
したもので、キーの一覧は `mask.toml.example` が正です (手書きの設定も同じように
読まれます)。

必要なのは [Rust ツールチェーン](https://rustup.rs) (1.88+) だけ。TLS は rustls、
暗号は pure Rust、release プロファイルは LTO + strip 済み (約7MB)。

ビルドしても `mask` は `PATH` に入りません — バイナリは `target/` に残ります。
この README に出てくる `mask …` をそのまま使いたい場合は一度だけ:

```sh
cargo install --path . --root "$HOME/.local"   # -> ~/.local/bin/mask
mask --version
```

多くのディストリビューションでは `~/.local/bin` が `PATH` に入っています。
それでも `mask: コマンドが見つかりません` と出る場合は `./target/release/mask`
を使うか、シェルの設定にディレクトリを追加してください。

### クライアント側の設定 (一度だけ)

| クライアント | 設定 |
|---|---|
| OpenAI 互換ハーネス | base URL `http://127.0.0.1:8080/v1`、API key = `gateway.token` (未設定なら任意のダミー) |
| Claude Code (Anthropic互換) | `ANTHROPIC_BASE_URL=http://127.0.0.1:8080`、`ANTHROPIC_API_KEY=gateway.token` |
| シェル | `mask ファイル` / `mask "…"` (クイックマスク) / `mask check` / `mask audit` / `mask chat` / `mask status` / `mask session` / `mask dict` / `mask setup` / `mask update` / `mask serve` |

## 最初のつまずきどころ (実際に起きること)

どれも「壊れた」のではなく理由が返ります。メッセージと対処の対応表です。

| 症状 | 理由 | 対処 |
|---|---|---|
| `mask: コマンドが見つかりません` | ビルドしたが `PATH` に入れていない | `cargo install --path . --root "$HOME/.local"` |
| `mask status` → `gateway … unreachable` | ゲートウェイが起動していない | `mask serve` を実行 (自分のターミナルで) |
| `mask serve` → `refusing to start the gateway: this shell belongs to an AI agent` | AI エージェントのシェル内 (`VIBE_SESSION` / `CLAUDECODE` 等) — 上の節のガード | 通常のターミナルから起動する。意思があるなら `--allow-agent-host` |
| `admin channel closed — no operator terminal` | `mask serve` に tty が無く、オペレータトークンが発行されていない (`/admin/*` は拒否) | 対話ターミナルから `mask serve`、または `gateway.admin_require_human = false` |
| `mask chat` / `mask status` → `error: gateway at http://127.0.0.1:8080 unreachable (…)` | そのアドレスで誰も待っていない。起動していないか、`server.port` が違う | `mask serve` で起動する。別ポートなら `mask status --url http://127.0.0.1:<port>` で合わせる |
| `error: gateway returned 401: gateway token required (send it as the API key)` | ゲートウェイは `gateway.token` を持っているが、クライアントが別の値を送った | ゲートウェイと同じ値を送る (`mask.toml` の `gateway.token`) |
| `error: no prompt given` / `error: no text given (pass it as an argument or pipe via stdin)` | 引数も標準入力も空。端末からは標準入力を読まないので、引数なしだとこの形で返る | 引用符で囲んで引数に渡す: `mask chat "…"`、`mask check "…"` |
| `error: unknown type "…"; expected one of person, org, …` | `mask dict add --type` に実体種別でない名前を渡した | `person` / `org` / `location` / `address` / `phone` / `email` / `account` / `card` のいずれか |
| `error: dictionary … not found (nothing registered yet)` | `mask dict list` / `check` の対象ファイルがまだ存在しない | 最初の 1 語を `mask dict add "…"` で登録する、または `--file <path>` で場所を指定する |
| `download failed: https://…` / `cannot fetch … — refusing to install an unverified binary` | リリースのアセットが届かない。リリースホストへの通信、間に入るプロキシ、そのタグにアセットが無い、のいずれか | `https` で再実行する。ダウンローダーを使わないなら `cargo install mask-gateway` か `.deb` |
| `checksum mismatch for mask-… — expected …, got …; nothing was installed` | 届いたものがリリースの `SHA256SUMS` と違う。途中で切れた通信、または別のものを返すミラー | もう一度ダウンロードする。`--no-verify` で通さない — 繰り返すなら `.deb` かソースビルド |
| `neither curl nor wget is installed` / `no SHA-256 tool (sha256sum, shasum or openssl) — pass --no-verify to skip the check` | ダウンローダーもハッシュ工具も入っていない最小構成のイメージ | 導入する (`apt install curl coreutils`)、または Debian/Ubuntu なら `.deb` |
| `no prebuilt binary for Linux/riscv64 — build from source: cargo install --path . (or use the .deb)` | リリースは x86_64 と aarch64 のみ | `cargo install mask-gateway`、またはチェックアウト元でソースビルド |
| `… is not writable — use --prefix DIR you own, or sudo for --system` | 入れようとした前綴ディレクトリが他ユーザーのもの | `sh install.sh --prefix "$HOME/.local"`、または `sudo sh install.sh --system` |
| 入れたのに `mask --version` が変わらない / cargo が `already installed` と言う | cargo は既存バイナリを置き換えず、`PATH` の先頭にある古いコピーが新しい方を隠す | `mask update` (全部のコピーを表示) のあと `cargo install mask-gateway --force`。それが指した古いファイルを消すのでも可 |
| `error: could not be queried: crates.io unreachable` | `mask update` が crates.io に届かない (経路なし、応答しないプロキシ) | 再試行する。`PATH` の診断だけなら `mask update --offline` |
| `mask setup` → `refusing to write the config: this shell belongs to an AI agent` | `mask serve` と同じガード。setup は上流キーの入ったファイルを作る | 通常のターミナルで実行する。意図的なら `--allow-agent-host` |
| `mask notes.md` → `notes_masked.md already exists` | クイックマスクは自分の出力を上書きせず、元ファイルも触らない | `mask notes.md --force` で置換、または `mask notes.md --stdout` で表示 |
| `check` という名前のファイルを渡したのにサブコマンドが動く | サブコマンド名と同名の第1引数はサブコマンドが優先 | パスで指定する: `mask ./check` |

## 設定 (mask.toml)

このファイルは `mask setup` が (設定ディレクトリに mode 600 で) 書きます。
何ができて何ができないかは `mask setup --check` が値を出さずに報告します。
以下は書き出される形と、持ちうるキーの一覧です。

```toml
[server]
host = "127.0.0.1"
port = 8080

[upstream]
base_url = "https://api.openai.com/v1"
api_key = "sk-..."          # 環境変数 MASK_UPSTREAM_API_KEY でも可

[mask]
use_ner = true              # 組み込みの人名検出 (モデルダウンロードなし)
dictionary = "dictionary.tsv" # 追加辞書 (TSV: 用語<TAB>タイプ)
                             # 追加は稼働中にマージ、削除は再起動で反映

[session]
scope = "global"            # "global": 会話を通じて疑似名を安定させる
                            # "request": リクエストごとに新しいテーブル
capacity = 256              # 1セッションが割り当てられる実体数。超過した
                            # リクエストだけが mask_session_full (400) で失敗する

[gateway]
token = ""                   # クライアントに配るトークン (空なら認証なし=localhost限定)
                            # Bearer (OpenAI式) と x-api-key (Anthropic式) の両方で受付
passthrough_allowlist = ["/v1/models"]  # この他に通すパス。他はすべて 403
leak_gate = "block"          # "block": 実値残存で送信拒否 / "warn": ログのみ
handoff_ttl_seconds = 3600   # 封筒の有効期限 (秒)。期限後は復号不可能
handoff_max_attempts = 3     # パスフレーズ誤り回数。超えたらその封筒は恒久ロック
handoff_kdf_opslimit = 3     # argon2id の反復回数 (余力のあるホストでは上げる方向で)
handoff_kdf_memlimit = 268435456  # argon2id のメモリ (バイト、256MiB)
admin_allow_remote = false   # export/import は localhost からのみ (true で解除)
admin_require_human = true   # export/import は起動端末に出たトークンも必須
agent_host_guard = true      # AI エージェントのシェルからの `mask serve` を拒否
status_public = false        # /status インジケータの公開 (数字のみ)
                             # false なら /status は他の入口と同じく gateway.token 必須
# images = "drop"             # 画像ポリシー。"drop"(既定) / "ocr"(要 ocr 機能+モデル) /
                             # "pass"(無検査通過=明示的な保証の放棄)。上の「画像」節参照
# ocr_models = "..."          # OCR モデルのディレクトリ (未指定: バイナリ横の ocr-models/
                             # → ~/.config/mask/ocr-models/)
```

環境変数がファイルを上書きします: `MASK_SERVER_HOST` / `MASK_SERVER_PORT` /
`MASK_UPSTREAM_BASE_URL` / `MASK_UPSTREAM_API_KEY` / `MASK_GATEWAY_TOKEN` /
`MASK_LEAK_GATE` / `MASK_HANDOFF_TTL_SECONDS` / `MASK_HANDOFF_MAX_ATTEMPTS` /
`MASK_HANDOFF_KDF_OPSLIMIT` / `MASK_HANDOFF_KDF_MEMLIMIT` /
`MASK_ADMIN_ALLOW_REMOTE` / `MASK_ADMIN_REQUIRE_HUMAN` / `MASK_AGENT_HOST_GUARD` /
`MASK_ALLOW_AGENT_HOST` / `MASK_STATUS_PUBLIC`

`mask update` は既定で crates.io に問い合わせます。`MASK_UPDATE_URL` はその宛先を
ミラー (またはテスト用サーバー) に向けるもので、返るのはバージョン番号だけです。

設定ファイルの探索順: `--config <path>` → `$MASK_CONFIG` →
`$XDG_CONFIG_HOME/mask/mask.toml` (`~/.config/mask/mask.toml`) → `./mask.toml`。
実体は設定ディレクトリ (mode 600) に置くのが推奨です。チェックアウトの外なので、
このリポジトリで作業するコーディングエージェントが `read_file` 一発で
上流キーに届くことはありません。

辞書タイプ: `person` / `org` / `location` / `address` / `phone` / `email` / `account`

## 現在の制限

- Anthropic互換入口はテキスト・ツール系ブロックを翻訳。thinking 等の未対応
  ブロックは破棄します (デフォルト拒否)。画像は `gateway.images` のポリシー
  (既定 `drop`、追加機能の `ocr`、明示的な `pass`) に従います。上の「画像」節参照。
- allowlist に追加したパスはマスクされずそのまま通る (リークゲートは効く)。
  PII を含みうるスキーマ (embeddings 等) を足す場合は注意。
- base URL を変更できないクラウドサービス (ChatGPT web 等) は対象外。
- 組み込みの人名検出は統計モデルではなく辞書ベースです。珍しい名前・
  表記は `dictionary.tsv` への登録が必要です (`mask dict add`)。追加は
  稼働中にマージされますが、削除・撤回は再起動まで反映されません
  (リロードで再現率を下げられないようにするための規則です)。`mask audit` の
  取りこぼしヒントは敬称前の漢字2〜4文字だけで、かな表記や5文字以上の名前は
  指しません。

## テスト

```sh
cargo test          # 273 テスト (実モデルOCRテストは #[ignore] — `--features ocr` + モデル置き場 + `cargo test --release … -- --ignored` で実行)
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

検出ルール・辞書・復元層、組み込み人名検出、OpenAI/Anthropic 両入口
(実ループバックのモック上流に対して)、リークゲート、デフォルト拒否ルーティング、
インジケータ、暗号化ハンドオフ (暗号・期限・ロック・使い捨て・管理フロー)、
TOML/環境変数設定、CLI を網羅。上流に実値が出ないことを証明する
カナリアスイートを含みます。コーパスはデータ (`tests/corpus/canary.txt`) なので
Rust を書かずにケースを追加でき、`tests/corpus.rs` が期待値の綴りと本文の一致を
検証します。CI は Linux・macOS・Windows で実行します。

## 公式ウェブサイト

`site/index.html` — 静的・単一ファイルの1ページ。mask が何をするのか、
3つの設定手順、そして「できないこと」まで書いてあります。JavaScript なし、
CDN なし、外部フォントなし (`site/_headers` の `default-src 'none'` で強制)。

OGP カード (`site/og.png`) は `docs/og-card.html` から生成します:

```sh
google-chrome --headless=new --hide-scrollbars --window-size=1200,630 \
  --force-device-scale-factor=1 --screenshot=site/og.png \
  "file://$PWD/docs/og-card.html"
```

確認は任意の静的ファイルサーバで:

```sh
python3 -m http.server 8877 -d site     # http://127.0.0.1:8877
```

公開先は **https://mask.branchead.com/** — 専用サブドメイン上の assets-only
Cloudflare Worker (`wrangler.jsonc`):

```sh
npx wrangler deploy
```

`site/_headers` が厳格な CSP (`default-src 'none'`) を配信し、外部リクエストを
すべて遮断します。Cloudflare のエッジが HTML に差し込む RUM ビーコンも遮断対象です
— 「外部リクエストなし」は約束ではなく強制です。

## セキュリティ

脅威モデルと脆弱性の報告方法は [SECURITY.md](https://github.com/yf-1229/mask/blob/main/SECURITY.md) を参照してください。
セキュリティ報告は公開 issue に書かないでください。

## ライセンス

[MIT](https://github.com/yf-1229/mask/blob/main/LICENSE) © 2026 Yuta Fujiwara
