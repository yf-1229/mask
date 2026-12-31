# mask — 実名を渡さずに、使えるデータにする PII 疑似名化 CLI

[![CI](https://github.com/yf-1229/mask/actions/workflows/ci.yml/badge.svg)](https://github.com/yf-1229/mask/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-35d0ba.svg)](https://github.com/yf-1229/mask/blob/main/LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-35d0ba.svg)](https://github.com/yf-1229/mask/blob/main/Cargo.toml)
[![Windows · macOS · Linux](https://img.shields.io/badge/native-Windows%20%C2%B7%20macOS%20%C2%B7%20Linux-35d0ba.svg)](#インストール)

**実名は、モデルにもエージェントにも渡らない。mask が帰り道も保つ。**

`mask` は、検出した個人情報を `⟦人名7⟧` のような不透明な疑似名に置き換えてから、
テキストをモデルやエージェントに渡せる形にする CLI です。目的は 1.x と同じ —
実値がモデルに届かないこと — で、その手段だった中継は無くなりました。起動する
サーバも、待ち受けるポートも、こちらが預かる鍵もありません。入口は CLI ひとつです。

```
実データ ──▶ mask ──▶ 疑似名 ──▶ モデル / エージェント
notes.md / RAW/ / 貼る前のテキスト        ⟦人名7⟧ ⟦電話12⟧

成果物（疑似名） ──▶ mask restore ──▶ 実値
                    ▲
                    パスフレーズは人の端末で打つ（フラグ・環境変数・ファイルの形は無い）
```

- **Windows / macOS (Intel・Apple silicon) / Linux (x86_64・aarch64) の
  単一ネイティブバイナリ** — Python もインタプリタも OpenSSL も cmake も不要
- サーバもポートも上流キーも無い。常駐するプロセスが無いので、状態を問い合わせる
  相手もいない
- 帰り道は暗号化された vault に置く。パスフレーズは人の端末で打ち、対応表は
  argon2id (256MiB/回) + XSalsa20-Poly1305 で封緘される
- 報告は**数値と行番号だけ**。実値も、対応表の中身も、ログやレポートに出ない
- **判定 AI は任意で、ローカルのみ。** ルールで決まらない候補だけを、このマシン上の
  モデルかコマンドに尋ねる。無くても正しく動く
- **取りこぼしが許されない文書には、別の問いを。** `mask structure`
  （既定ビルドに含まれます）は**名詞を全部**伏せ、述語の骨格だけを残します。
  辞書が見たことのない名前も「名詞だから」伏せられます — 検出器が認識したからでは
  ありません。詳しくは[構造化モード](#構造化モード--名詞を全部マスクする)

**branchead** シリーズの一員です — シリーズの認証ポリシー: **https://github.com/yf-1229/branchead/blob/main/series/AUTH.md**

English README: [README.md](https://github.com/yf-1229/mask/blob/main/README.md) ／ 公式サイト: **https://mask.branchead.com/** ／
質問・利用相談: **[Discussions](https://github.com/yf-1229/mask/discussions)**

## 入口はひとつ — CLI

mask 2.0 が提供するのは 6 つのコマンドと、サブコマンドを書かないクイックマスクです。
どれも同じ検出器を使い、同じ出力ゲートを通ります。弱い経路はありません。

| コマンド | 用途 |
|---|---|
| `mask check` | テキストをドライラン。何が疑似名化されるかを出す。ネットワーク不要 |
| `mask audit` | ファイル（または stdin）をまとめて点検し、取りこぼし候補を行番号で指す |
| `mask dict` | 用語の登録 (`add`)、一覧 (`list`)、辞書ファイルの検証 (`check`) |
| `mask structure` | 名詞を全部マスクし、述語の骨格を残す（既定ビルドに含まれる。`--no-default-features` ビルドでは拒否される）。テキストを入れるとマスク済みテキストが出る。片道 — 戻せない |
| `mask constitutive` | 言語に依らない全コンテンツ置換 — content を全部トークンにする。stdin のバイト列を受け、マスク済みを stdout へ。片道 — 戻せない |
| `mask setup` | 初回の設定を書く。`--check` は現状の点検、`--vault` は vault の作成 |
| `mask update` | このバイナリが最新か、`PATH` 上のどの `mask` が勝つか |
| `mask restore` | 疑似名を実値に戻す（vault のパスフレーズ、人間の端末） |

サブコマンドを書かなければクイックマスクです。引数が 2 つで第 1 引数がディレクトリ
なら、エクスポートになります。

```sh
mask notes.md                 # クイックマスク: 同じ場所に notes_masked.md
mask '090-1234-5678 です'     # 文字列をその場でマスク（結果は stdout）
mask < notes.md               # …または stdin
mask check '090-1234-5678'    # 事前確認（ネット不要、ファイルは作らない）
mask audit notes.md           # 文書の点検（取りこぼし候補は行番号で）
mask setup                    # 初回の設定 / --check で点検 / --vault で vault 作成
mask RAW/ WORK/               # エクスポート: WORK/ はマスク済みだけ（vault が要る）
mask restore WORK/notes.txt   # 擬似名を復元（人間の端末、vault のパスフレーズ）
mask update                   # このバイナリは最新か、PATH 上のどれが勝つか
```

`mask check --explain` は検出した実値を stderr に足します（ローカル限定の
オプトイン）。`mask check --json` は件数だけの 1 行を stderr に出し、stdout は
マスク済み本文のままです。ログ・レポート・件数表示に実値が出ることはありません。

### クイックマスク

```sh
mask notes.md                 # → notes_masked.md（元ファイルは絶対に書き換えない）
mask '090-1234-5678 です'     # → マスク済みテキストを stdout へ
mask < notes.md               # → stdin から読んで stdout へ
mask ./check                  # サブコマンド名と同名のファイルはパスで指定する
```

- 書き出すのは `<元の名前>_masked<拡張子>` で、元ファイルは触りません。書き込みは
  アトミックで、mode 600（作られた瞬間から owner-only）
- 既存の `_masked` は既定で拒否します（`error: … already exists` と「元ファイルは
  書き換えない」という注記が出て exit 1）。`--force` で上書き、`--stdout` で
  ファイルを作らず stdout へ。`--force` と `--stdout` はファイル専用で、文字列や
  stdin に付けると exit 2 です
- 1 引数が実在しないときは文字列として扱います。パスの形をしていれば
  `note: no such file … — masked it as text` と必ず言うので、打ち間違えたパスが
  「マスクできた」ように見えることはありません。明示は `--text`
  (`mask --text '…'`)
- `--strict` は取りこぼし候補が 1 件でもあれば exit 1 — `mask audit --strict` と
  同じゲートです。文書の CI に使えます
- `mask check --strict` は同じゲートを単発のテキストに適用します。取りこぼし
  候補があれば exit 1 になります（マスク済み本文はそのまま stdout へ出ます）
- ディレクトリを 1 つだけ渡すと exit 2 で宛先を促します（クイックマスクは
  ディレクトリを扱いません）
- **クイックマスクは片道です。** 対応表はそのプロセスのメモリにしか無く、プロセスと
  一緒に消えるため `notes_masked.md` は復元できません。だからこそディスクに対応表を
  持たせず、残しもしません。復元まで必要なら `mask RAW/ WORK/` でエクスポートして
  ください（対応表は vault に記録されます）

### vault のワークフロー

LLM やエージェントが読むディレクトリには疑似名だけを置き、戻り道は人間の端末からしか
開けない暗号化 vault に置きます。

```sh
mask setup --vault                                 # vault 作成（パスフレーズは2回・エコーなし）
mask setup --vault --import RAW/                   # …元データも封入（コピー。削除はしない）
mask RAW/ WORK/                                     # エクスポート: WORK/ はマスク済みだけ
mask restore WORK/notes.txt                         # 擬似名を復元（人間の端末）
mask restore --original list.txt -o /tmp/list.txt   # 封入した原本を1つ開ける
```

- **`mask SRC/ DST/` がエクスポートです。** `SRC` はディレクトリ、`DST` は新規または
  空のみ（既存ツリーへのマージは `--force` 無しで拒否。半分だけマスクされた混在
  ツリーは「完成して見えて完成していない」唯一の出力だから）。元ツリーは絶対に
  変更しません。vault が無ければ exit 1 で、作り方を言います
- **ファイル種別ごとに fail-closed。** UTF-8 テキストはマスクして出力。画像は既定で
  除外（`ocr` フィーチャとモデルがあれば中のテキストを抽出してマスクし、`.txt` として
  書く。ピクセルは絶対にコピーしません）。それ以外は除外して理由を 1 行ずつ報告、
  `--copy-unknown` は人間の記録された選択としてそのままコピー。**シンボリックリンクは
  辿りません**（`symlink (never followed)` として除外）。`DST` の中のシンボリック
  サブディレクトリも拒否します
- レポートは件数・相対パス・除外理由・取りこぼし候補の行番号だけで、実値は出しません。
  `--strict` はそれが 1 件でもあれば exit 1
- **エクスポートは復元可能、クイックマスクは片道。** エクスポートは対応表を vault に
  記録するので、後日 `mask restore` で戻せます。トークン id は vault の既存の束縛に
  対して割り当てるので、別の人物に同じ疑似名が渡ることはありません（id が尽きたら
  エクスポートは失敗します。黙って再利用はしません）
- **`--vault-path DIR`** で vault の場所を指定できます。既定は
  `$XDG_CONFIG_HOME/mask/vault`（`~/.config/mask/vault`）
- **パスフレーズは端末からの入力のみ。** フラグ・環境変数・ファイルの形はありません。
  スクリプトから渡せるパスフレーズはエージェントからも渡せる、ということだからです。
  Unix では `/dev/tty` からエコーを切って読みます。Windows には `/dev/tty` が無いので
  stdin が端末のときだけ読み、エコーは切れません（この違いはここに書いておきます）
- 10 回間違えると vault は施錠され、`attempts.json` を手で消すのが唯一の解除手段です
  （CLI に解除コマンドはありません）。**パスフレーズを失うと vault は失われます** —
  復旧経路は作りません。復旧経路は 2 本目の鍵だからです
- 解錠は 1 コマンドの間だけです。時間が切れると「もう一度入力してください」と
  聞き直します（この再入力は、綴りを間違えたまま保存しないための確認も兼ねます）
- `mask setup --vault` / `mask SRC/ DST/` / `mask restore` は AI エージェントのシェルを
  拒否します（`--allow-agent-host` が明示的な上書き）。下の「vault を AI エージェントの
  手の届かないところに置く」を参照

### 出力ゲート

mask が**書き出す**バイトは、書く直前に必ず読み直されます。1.x では上流へ出る手前に
ゲートがありました。外へ出る HTTP が無くなったので、同じ制御が反対側の端に移りました。

- 読み直す対象: クイックマスクが書く `_masked` ファイル、`mask check` / `mask audit` の
  stdout、エクスポートの各ファイル
- 比較は NFKC 正規化したうえでの**語単位**一致。セッションが束縛した実値が残っていれば
  ヒットです（`田中` は `田中様` に当たり、`田中町` には当たりません）
- ヒットしたら: その出力は書きません。エクスポートはそこで停止し、vault も更新しません
  （復元できない中途半端なツリーを「完成」に見せないため）。コマンドは exit 1
- レポートは**行番号と `sha256:<prefix>` だけ**。実値は出しません。実値を繰り返す
  レポートは、報告している漏洩そのものになるからです
- `warn` モードはありません。追加するフラグもありません。マスクをすり抜けた値は、
  設定で黙らせるものではなく、見たい不具合です

### 判定 AI（任意・ローカルのみ）

`[judge]` は、**ルールで決まらない候補だけ**をローカルの AI に尋ねます。ルールと辞書の
ヒットは決着済みなので通りません（正確なはずの層に推測を混ぜないため）。

- 尋ね方は 2 形態。このマシン上の OpenAI 互換 `endpoint` + `model`、または任意の
  ローカル `command`（候補が stdin、判定 1 語が stdout）
- endpoint は loopback（`127.0.0.1`、`::1`、`localhost`）に限ります。候補は実値を運ぶ
  ので、マシンの外に置くと本末転倒です。設定読み込み時に拒否されます。
  `allow_remote = true` は「外に出す」ことを人間が記録する例外です
- 判定は `confirm` / `reject` / `ambiguous`。**タイムアウト・異常終了・答えなし・
  解釈できない答えはすべて `ambiguous`** で、これはマスクします。黙って `reject`
  になる経路はありません
- `ambiguous` のものは端末（`/dev/tty`）で人間に確認します:

  ```
    value      山田太郎
    as         person name (lexicon surname in a name position)
    context    山田太郎さんに確認。佐藤花子も来る。
    [y] mask  [n] skip  [a] always mask  [d] register in dictionary >
  ```

  `[y]` マスクする / `[n]` そのまま / `[a]` この実行の残りでは聞かずにマスクする /
  `[d]` 用語として登録する（`mask dict add` と同じ検証）
- 端末が無いとき（パイプ、CI、リダイレクト）、または `-y` / `--yes`
  （`--no-interactive`）のときは何も聞かず、候補をマスクします
- 判定 AI を設定しなければ、`ambiguous` はすべてマスクされ、報告されます。
  **判定 AI 無しも正しい運用です**（保守的な層と人間の確認が、その選択を安全側に
  保ちます）
- stderr のレポートに数値だけの 1 行が増えます:

  ```
  judge           confirm=0 reject=0 ambiguous=1 / answered=0 (masked fail-closed: 1)
  ```

- `mask setup --check` は、設定された判定 AI に合成の候補を 1 回だけ投げて疎通を
  確かめます（あなたのデータは使いません）

### 構造化モード — 名詞を全部マスクする

検出器は「これは PII か」を答えます。開いた集合なので、再現率は原理的に完成しません。
`mask structure` は問いを反転します: **名詞を全部**伏せ、残りはそのまま残す。
「これは名詞か」は決定論的な形態素解析で解ける閉じた問いなので、判断は意味論から
品詞へ移り、出力は機械が読み直して検証できます。

```sh
mask structure '山田太郎が契約書を確認した。'    # 引数でテキストを渡す
mask structure < notes.md                      # …または stdin
```

```
● structure      18 chars
  nouns          1  (人名 1)
  one-way: this table lives in this process only — the masked text cannot be restored.
⟦人名jwf6dmbh⟧が契約書を確認した。
```

- **既定ビルドに入ります（フラグではなく、外せるビルドの話です）。**構造化モードは
  `--no-default-features` を外した既定ビルドに含まれ、純 Rust の
  形態素解析器（Lindera + IPADIC）を使います。このリポジトリからのビルドは
  `packaging/vendor/ipadic/` に vendor した辞書（`SHA256SUMS` で sha256 固定、約46MB）を
  バイナリに埋め込むので、モデルのダウンロードもネットワークも実行時依存も無く、
  単一バイナリの約束は保たれます（`--offline` のコールドビルドがリポジトリだけで
  完了します）。代償はサイズです — 埋め込んだ辞書の分、リリースバイナリは
  `--no-default-features` ビルドより約46MB 大きくなります。`packaging/` を含まない
  パッケージ（crates.io 版）には辞書が入らないため、`cargo install mask-gateway` で
  入れたバイナリは構造化モードのコードを持ちながら辞書を持たず、`mask structure` は
  環境変数 `MASK_STRUCTURE_DICTIONARY` が指すディレクトリから読み込み、未設定なら
  明示的に拒否します。`--no-default-features` のビルドは
  `error: this build has no structure mode` を出して exit 1 —
  黙ってマスクを減らすことはしません
- **残すもの（意図的）**: 述語とその名詞語幹（`退院` `解雇` `確認`）、指示詞（`それ`
  `その`）、接尾辞と非自立名詞（`さん` `こと` `ため`）、副詞的名詞（`来週` `今日`）。
  地名の接尾辞は名前側に畳むので、`東京都港区` は `⟦場所…⟧都⟦場所…⟧区` ではなく
  1 トークンになります
- **伏せるもの**: 固有名詞（`人名` `組織` `場所` `その他名詞`）、一般名詞
  （`その他名詞`）、数（`数`）。型表に無いラベルは `その他名詞` に落ちるので、
  構造化器が混乱しても被覆は増えるだけで、減ることはありません
- **登録語は解析より強い。** 辞書の語は品詞に関係なくマスクされます — `退院` を
  person として登録すれば `退院した` の中でも消えます — そして**登録ゲート**が、
  登録語が出力に残っていれば（完全一致・NFKC 正規化一致を行単位で）行番号と
  ラベルだけを示して exit 1。検出は「まだ登録していない名前」の網で、登録が保証です
- **タガーの盲点に対する 3 つの規則。** *敬称アンカー* はタガーが保持クラスに
  分解したかな名前（`の`+`の`+`か`+`ちゃん`）を 1 スパンに畳むので、
  `ののかちゃん` はモデル無しでもマスクされます。*かなゲート* はかな連を閉じた
  機能語リストに完全分解できるときだけ残します — `来たのか` は残り、`まあちゃん`
  は消える — 機能語だけで書ける文字列（`ののか` = 文法でもあり名前でもある）は
  推測せずテストで全列挙します。*frame ゲート* はモデルの句の答えが述語を
  飲み込まないようにします: `を確認する` は何もマスクせず、`退院`+`した` は読める
  まま、`山田と佐藤` は 2 つの名前のまま
- **`mask structure --calibrate`** は設定した構造化器が規則の届かない合成名に
  対して何を足すかを数値だけで測ります（何も書きません）。
  `[structure] verify_pass = true` は第 1 の答えに欠けていたものを 2 回目に問い、
  和集合します（既定オフ: 呼び出し 2 倍、拒否の機会も 2 倍）
- **ゲートは 2 つ、どちらも fail-closed。** 既存の出力ゲートと、**名詞ゲート**:
  出力を再分割し、`⟦…⟧` の外にマスク対象の名詞が残っていれば、行番号とラベルだけを
  示して exit 1。マスク側の取りこぼしは黙って残れません。マスクは隣接トークンの品詞を
  変えうる（`⟦数…⟧件` で `件` が普通名詞になる）ため、ゲートは最大 4 パスの不動点まで
  再マスクし、収束しないテキストは拒否します
- **片道です（クイックマスクと同じ）。** 対応表はそのプロセスにしか存在せず、
  プロセスと一緒に消えます。vault にも何も書かず、戻すものもありません。出力は
  モデルに読ませるためのもので、翌週に同僚が戻すためのものではありません
- **任意の構造化器**（`[structure] command`）は、tokenizer の固定された盲点
  （保持クラスだけで出来た複合語。`契約書` = サ変接続 + 接尾）に対する第二の意見です。
  テキストは **stdin** へ、返るのは **stdout** の JSON 1 個
  （`{"nouns":[{"surface":"…","label":"…"}]}`）、stderr は無視、シェルは介さず、
  タイムアウトで子プロセスを殺します。2 層は**和集合**なので、どちらかが挙げたスパンは
  マスクされます。設定したのに答えが返らない場合はフォールバックではなくエラーです —
  黙って消える安全層は、このモードが許さない唯一の失敗です
- **レポートは数値だけ**: ラベル別の件数と、構造化器を尋ねたときは
  `union tokenizer N, model M, new K, missed_by_model L`。実値は出ません

型表は閉じています（`[structure] types` で追加、`[structure] coarsen` で組み込み
ラベルを `その他名詞` に粗くする、プロジェクト単位の `mask.types.toml` は追加と粗化
だけ）。キーごとの説明は
[`mask.toml.example`](https://github.com/yf-1229/mask/blob/main/mask.toml.example) に
あります。

### 構成的モード — content を全部マスクする

`mask constitutive` は、取りこぼしが許されず、言語依存のモデルも要らない
文書のための戦略です。ASCII 空白 4 バイト（TAB / LF / CR / SPACE）以外は
すべて **content** で、content の最大連続 run がそれぞれ 1 つの不透明な
トークン `⟦T<n>⟧` / `⟦B<n>⟧` / `⟦V<n>⟧` になります。保証は構成的です —
出力は allowlist の空白とトークンマーカーだけから成るよう構成されている
ので、content 文字を 1 つでも含む機微値は平文では残りません。過剰マスクは
許容し、取りこぼしは許しません。

```sh
printf 'Call Alice now' | mask constitutive a      # トークン 3 つ、空白は残る
mask constitutive auto < notes.md                  # 経路を自動判定し stderr に出す
mask constitutive f < data.csv                     # 構造化リテラル（キー含む）
mask constitutive b < blob.bin --capacity 1000000  # 生バイト、容量指定つき
```

- **辞書もモデルも言語データも不要。** `--no-default-features` ビルドを含め、
  すべてのビルドにコンパイルされます
- **モード。** `a` は valid UTF-8 を要求します（不正 UTF-8 は拒否され、何も
  書き出しません）。`b` は生バイトで動き、不正 UTF-8 も他の content と同じ
  ようにマスクします。`f` は JSON / CSV / TSV / logfmt の全リテラルを
  マスクし、入力がそれらの形式だと確実でない場合は `a` へ（不正 UTF-8
  なら `b` へ）フォールバックします。`auto` は不正 UTF-8 なら `b`、確実に
  構造化形式なら `f`、それ以外は `a`。選んだ経路は stderr に出ます
- **トークンの同一性は完全一致のみ。** 同じバイト列には常に同じ
  トークンが、別の表記（NFKC で同じ形に畳まれるものであっても）には別の
  トークンが振られます。トークン id は実行ごとの CSPRNG プールから重複なく
  引かれます（遅延 Fisher-Yates: 発行時に1回ずつ、起動時はゼロ回）ので、
  位置や順序を漏らしません。入力中の `⟦…⟧` 形の文字列も
  他の content と同じくマスクされ、発行済みトークンと混同されることは
  ありません
- **`f` の詳細。** 生き残るのは構文文字だけです。JSON では引用符・括弧・
  コロン・カンマが残り、文字列の生の中身（エスケープ列を含む）は引用符の
  中で `⟦V<n>⟧` になり、数値・`true`・`false`・`null` は出力が依然 JSON として
  パースできるよう引用符付きトークン `"⟦V<n>⟧"` になります。空文字列・空の
  CSV/TSV セル・空の logfmt 値は情報を持たないのでそのままです。形式判定は
  意図的に保守的です — JSON は入力全体が 1 つの JSON 値の場合のみ、logfmt は
  空でない行の半数超が `key=…` 形の場合のみ、CSV/TSV は複数レコードで
  フィールド数が揃い 2 以上の場合のみ — ので、散文が表と誤認されることは
  ありません（たとえ誤認されても全セルがマスクされます）
- **容量。** 固有トークン数は最大 `--capacity`（既定 65536、上限 1000000。
  `0` やそれ超は拒否）。容量超過はエラーです — stdout には何も書かれず
  exit 1 になります。fail-closed で、部分出力はありません
- **限界をそのまま書くと。** allowlist の空白だけで出来た値はそのまま
  残ります。空白の位置 — そしてトークン数・繰り返し — は構造として漏れます。
  そして `mask structure` と同じくこのモードも**片道**です — トークン表は
  このプロセスの中だけにあり、CLI は出力を復元できません（コア API は
  写像を返し、それで復元すると入力がバイト列一致で再現されます）。vault
  への記録は行われません

### CLI 契約

どのコマンドがどこへ書き、終了コードが何を意味するか。テスト
（`tests/cli.rs`、`tests/export.rs`）がこの表を 1 マスずつ固定しています。

| コマンド | stdout | stderr | 0 | 1 | 2 |
|---|---|---|---|---|---|
| `mask ファイル…` | —（`--stdout` ならマスク済み本文） | 件数、取りこぼしの行番号、judge 行、片道の注意 | 書き出した | `_masked` が既にある、出力ゲートが拒否、`--strict` で取りこぼし | 引数を解決できない、未知のフラグ |
| `mask '…'` | マスク済み本文 | 同上（出力先は stdout） | 常に（検出は正常動作） | 出力ゲート、`--strict` | `--force`／`--stdout` を付けた、`--text` に本文が無い |
| `mask < ファイル` | マスク済み本文 | 同上 | 常に | 出力ゲート、`--strict` | 入力が無い（端末からは読まない） |
| `mask SRC/ DST/` | — | マスク件数、除外理由、取りこぼし、vault の要約 | 書き出した | vault が無い、DST が空でない、DST が SRC の中、出力ゲートが停止、id が衝突、`--strict` | 宛先を書かずにディレクトリを 1 つ渡した |
| `mask check` | マスク済み本文 | パネル（件数・タイプ）、judge 行、`--explain` の内訳、`--json` の 1 行 | 検出してもしなくても 0 | テキストが無い、出力ゲート、`--strict` で取りこぼし候補あり | — |
| `mask audit` | マスク済み本文（`--no-output` なら出さない） | ファイルごとの件数と取りこぼしの行番号 | 点検した | 出力ゲート、`--strict` で取りこぼし | — |
| `mask dict add` | 1 行（`added person <用語>` と件数） | 注意（設定が別ファイルを指している等） | 登録した | 書き込めない | タイプ名が不正、用語が不正 |
| `mask dict list` | `用語<TAB>タイプ` の行 | 件数のみ | 常に | — | — |
| `mask dict check` | 検証レポート（件数と行番号） | 飛ばした行があるときの注記 | 問題なし | ファイルが無い、飛ばした行がある | — |
| `mask structure` | マスク済み本文 | `● structure`、ラベル別の件数、構造化器を尋ねたときの union 行、片道の注意 | 出した（名詞が見つかるのは正常動作） | テキストが無い、出力ゲート、名詞ゲート（残った名詞の行番号とラベルのみ）、構造化器が答えない、`structure` フィーチャの無いビルド | 未知のフラグ |
| `mask constitutive` | マスク済みバイト列 | 1 行の要約 — モード、トークン数、選んだ経路、片道の注意 | マスクした | mode `a` で不正 UTF-8、容量超過または `--capacity` 範囲外、出力前の不変条件チェック失敗、入力が無い（stdin が端末） | 未知のモード、未知のフラグ、不正な `--capacity` |
| `mask setup` | パネル（設定・辞書・proxy env・マスクの実演・judge） | 次の一手 | 書いた | 既にあり `--force` 無し、エージェントのシェルを拒否、パスフレーズ不一致 | — |
| `mask setup --check` | doctor パネル | — | 直すところが無い | 直すところがある、設定が無い | — |
| `mask setup --vault` | — | 作成・封入の案内、次の一手 | 作成した、または既存を維持 | パスフレーズが一致しない、エージェントのシェルを拒否 | `--check` との併用 |
| `mask restore` | 復元済み本文（`--original` はバイト列） | 件数のみ | 復元した | vault が無い、パスフレーズが違う、施錠されている | 入力が無い |
| `mask update` | PATH 表、または `--json` | 次の一手（やることがあるとき） | やることが無い、または `--offline` | 新しい版がある、新しい方を隠しているコピーがある、照会できない | — |

裏にある規則は 2 つだけです:

- **stdout は結果、stderr は説明。** マスク済み本文はパイプ・リダイレクトできます。
  件数・プロンプト・ヒントはそこに混ざりません
- **拒否は成功ではない。** exit 1 は「読んで対処してください」、exit 2 は「引数が
  意味を成していません」。どちらも何も書きません

## 検出の仕組み（モデル配布なし）

Python 版の spaCy/ja_ginza パイプラインは、バイナリに同梱した依存なしの検出器に
置き換わりました。層は 4 つです。

1. **ルール** — メール、電話番号（ハイフン・括弧・全角）、郵便住所、口座・カード番号。
   境界ガードを明示しているので `2019-04-01` のような日付が電話番号として拾われる
   ことはありません。
2. **ユーザー辞書** — `dictionary.tsv`（`用語<TAB>タイプ`）。最長一致優先で、同じ
   スパンなら最も信頼の高い層が勝ちます。業務で重要な名前はここに入れます。
   同じファイルが逆方向も持ちます: タイプ `keep` は「これは機密ではない」という
   人間の主張で（製品名、役職名、組み込み検出が人名と読み違え続ける語）、出力には
   そのまま残ります。keep が免除するのは**完全に覆う範囲だけ**です（`山田` を keep
   しても `山田太郎` の `太郎` は伏せたまま）。しかも全層の後に適用するので、
   `mask structure` の union も同じ判断に従います。
   `mask dict add` が書き、**コマンドは開始時に一度だけ読みます** — 常駐プロセスが
   無いので、読み直し（ライブリロード）という概念自体がありません。
   **設定された辞書が読めないのは、空の辞書ではなくエラーです**（fail-closed:
   黙ってマスクが減るのが最悪の結果だから）。
3. **組み込みの人名検出** — 540 語超の姓辞書（`src/detect/surnames.txt`）+
   敬称・機能語で止まる名前拡張。モデルのダウンロードは無く、起動は即時です。
4. **疑惑層（保守的）** — どのルールも取らなかったスパンに `Source::Suspect` を
   付けます。敬称の直前にある未マスクの漢字 2〜4 文字（`鈴木一郎様`）と、文章とは
   思えないほどランダムな文字列 — 英字と数字を混ぜ、12 種類以上の文字を使う 32 文字
   以上（鍵・トークンの形）です。

過剰マスクはこのプロジェクトが選ぶ失敗の向きで、しかも可視です。レポートが件数を
出し、`--strict` が exit 1 になり、判定 AI はまさにこの層の候補にだけ尋ねます。

トレードオフも明記します: 統計的 NER モデルの方が未知の名前への再現率は高い。この
ツールが主張する再現率はカナリアコーパス（`tests/corpus/`、`tests/pipeline.rs`、
`tests/dictionary.rs`）で固定されており、取りこぼした名前は `dictionary.tsv` に
入れるのが正解です。`mask audit` が自分の文書の取りこぼし候補を指し、登録は
`mask dict add` の 1 コマンドで済みます。

再現率は意図して広げます。**自分の文書**の取りこぼしは `dictionary.tsv` に、mask が
拾うべきだった取りこぼしはカナリアコーパス（`tests/corpus/`）に**形だけ** — 値を
伏せた前後の文 — で足します。値そのものはテストに固定しません。辞書
（`src/detect/surnames.txt`）の拡充とコーパスの追記は別々の小さな変更で、統計モデル
の同梱はアンチゴールです（初回起動のモデルダウンロードは、このツールが無くそうと
している依存そのもの）。

この節が答えているのは「これは PII か」という開いた問いです。取りこぼしが許されない
テキストには、もう一方の戦略があります —
[構造化モード](#構造化モード--名詞を全部マスクする) は PII を探すのをやめ、
名詞を全部伏せます。

## 画像

画像はテキスト検出器が読めない唯一のコンテンツ経路です。ポリシーは 1 つで、切り替えは
ありません。

- **ピクセルは外に出ず、コピーされません。** マスクできない画像は届けません
- `--features ocr` とモデルディレクトリがある場合だけ、画像内のテキストを抽出し、
  他のテキストと同じ検出器に通します。値が入っていれば**マスク済みのテキスト**を
  `<名前>.txt` として画像の隣に書き、ピクセルは破棄します（内容は渡り、値は渡らない）
- 読めない、25MP / 32MiB を超える、テキストが無い画像は除外して件数で報告します。
  通しません
- モデルディレクトリの指定は `[mask] ocr_models`、または既定の探索順（バイナリ横の
  `ocr-models/` → `~/.config/mask/ocr-models/`）。`mask setup --check` は
  「モデルディレクトリがあるか」だけを報告します
- **`pass` モードはありません。** 持てるのは「除外」か「中のテキストを出して
  ピクセルを捨てる」かだけです

`ocr` フィーチャは追加機能（既定のビルドには入りません）。有効にすると pure Rust の
ONNX 推論（tract — onnxruntime も Python も不要、単一バイナリの看板は維持）で
PP-OCRv4（検出: `ch_PP-OCRv4_det`、認識: `japan_PP-OCRv4_rec`、いずれも Apache-2.0）が
動きます。モデルは `dictionary.tsv` と同じ位置づけのデータファイルです。
`det.onnx`、`rec.onnx`、`japan_dict.txt` を 1 つのディレクトリに置き、`[mask] ocr_models`
で指定するか、既定の探索順に置いてください。初回の取得は 1 回だけ:

```sh
mkdir ocr-models
curl -sL -o ocr-models/det.onnx \
  https://huggingface.co/cycloneboy/ch_PP-OCRv4_det_infer/resolve/main/model.onnx
curl -sL -o ocr-models/rec.onnx \
  https://huggingface.co/cycloneboy/japan_PP-OCRv4_rec_infer/resolve/main/model.onnx
curl -sL -o ocr-models/japan_dict.txt \
  https://huggingface.co/cycloneboy/japan_PP-OCRv4_rec_infer/resolve/main/japan_dict.txt
```

コストも明記します: OCR はエクスポートの経路で動き、CPU で画像 1 枚あたり数百
ミリ秒〜数秒です。読めるテキストがない写真は保証できないので、`ocr` でも除外します。

## なぜ fail-closed なのか

このツールの主張は「検出した値は、書き出された成果物に残らない」です。その主張を、
マスクの出来不出来に依存しない構造で支えています。

1. **検出** — 設定された辞書が読めなければエラー。判定 AI の答えが読めなければ
   `ambiguous`（＝マスク）。迷ったらマスクする側に倒します
2. **出力ゲート** — 書き出すバイトを、書く直前に NFKC 正規化 + 語単位で読み直す。
   実値が残っていれば書かない（エクスポートなら停止し、vault も更新しない）
3. **vault の暗号** — argon2id（256MiB/回、MODERATE）+ XSalsa20-Poly1305。復号は
   改竄を検出して中途半端に開かず、認証に失敗します。解錠できるのは人の端末だけで、
   パスフレーズにフラグ・環境変数・ファイルの形はありません。10 回失敗で施錠され、
   解除は `attempts.json` を手で消すという人間の行為だけです
4. **アトミックで owner-only の書き込み** — 設定・辞書・マスク済みファイル・
   復元出力は、一時ファイル + rename で書き、mode 600 を作った瞬間から適用します。
   復元の一時名は推測できない乱数で排他作成するので、先に置かれたファイルや
   シンボリックリンクに実値が流れることはありません
5. **カナリアテスト** — 既知の PII がマスク済みの成果物に残らないことを検証する
   結合テスト（`tests/pipeline.rs`、`tests/corpus/`）と、出力ゲートのテスト
   （`tests/cli.rs`、`tests/export.rs`）

**保証すること**: セッションが検出した値は、書き出された成果物に残らない。**保証
しないこと**: 一度も検出されなかった値（未知の未知）。これは検出層の担当で、カナリア
コーパスが回帰ゲートになります。詳しい一覧は
[SECURITY.md](https://github.com/yf-1229/mask/blob/main/SECURITY.md) にあります。

構造化モードも同じ構造の内側にあり、境界を消すのではなく動かします: 上の 2 番目の
ゲートを「名詞を全部伏せた」テキストに適用し、さらに**名詞ゲート**が出力を読み直して、
マスクされずに残った名詞を探します。`⟦…⟧` の外にマスク対象の名詞があればその実行は
拒否されるので、モード自身の取りこぼしも黙って残れません。検証できないものは今までと
同じ — 分割器が見なかった名詞です。

## vault を AI エージェントの手の届かないところに置く

mask はエージェントに*使われる*ツールです。境界は道具ではなく、人間の席のまわりに
引きます。エージェントがコードを書き、ビルドし、テストし、`mask check` /
`mask audit` を自分のテキストに対して使うのは自由です。邪魔なのは、vault を書ける
ことと、原本を解錠できることです。

ランタイム（バイナリ内）が拒否するコマンドは 4 つです。環境変数（`VIBE_SESSION`、
`CLAUDECODE`、`CODEX_SANDBOX` など）か、親プロセスの連鎖（Linux では `/proc`）が
AI エージェントのシェルだと答えたとき、何も書かずに拒否します。

| 拒否するコマンド | 理由 |
|---|---|
| `mask setup` | 設定を書く — 辞書と判定 AI の場所を決めるファイル |
| `mask setup --vault`（`--import DIR` を含む） | すべての対応表への帰り道であるパスフレーズを決め、原本をその下に封入する |
| `mask SRC/ DST/`（エクスポート） | vault に書ける唯一のマスク経路。対応表を増やせる |
| `mask restore` | 実値そのものを出す。人間の席は人間の端末にある |

- `--allow-agent-host` が明示的な上書きです。**フラグだけ**で、1.x にあった「同じ
  ことを環境変数で行う」形は削除されました（変数の方がスクリプトから設定しやすい
  からです）
- **マスク系はどこでも動きます**: `mask check`、`mask audit`、`mask dict`、クイック
  マスク。データを読むことはできますが、vault を書けず、原本を解錠できず、マシンの
  外へ何も出しません

この拒否は制限というより助言として読むのが実用的です。設定・辞書・vault は
`~/.config/mask` に置き、エージェントが書き込むディレクトリの外に保ち、エージェント
にはマスク済みのファイルで作業させてください。

## インストール

インストール経路は 4 つ。上の 2 つはツールチェーン不要です。どの経路もサービスユニットを
入れず、`/etc` に設定を書かず、鍵をどこにも置きません。

### Debian / Ubuntu — ファイル1つ

```sh
curl -fsSLO https://github.com/yf-1229/mask/releases/latest/download/mask_amd64.deb
sudo apt install ./mask_amd64.deb
```

`dpkg -i` ではなく `apt install ./…`。依存は `libc6` と CA 証明書（rustls は
システムのルート証明書を読む）だけなので apt が解決します。ARM は `mask_arm64.deb`。
apt が記録するのはバージョン付きの名前（`mask_2.0.0_amd64.deb`）なので、
`apt show mask` / `apt remove mask` はそのまま使えます。

パッケージが入れるのはバイナリ、`man mask`、`/usr/share/doc/mask/` の文書
（README、CHANGELOG、`mask.toml.example`）だけです。**サービスも `/etc` の設定も
入れません** — 起動するサーバが無いからです。設定は辞書の場所と（任意で）judge を
指すので、エージェントが動くチェックアウトの外、`~/.config/mask/mask.toml`
（mode 600）に置きます。

glibc の下限は、バイナリが実際に要求するシンボルから `Depends` に入ります。古い
ディストリでは、起動できないバイナリが入ってしまうのではなく、apt がパッケージ自体を
断ります。

### Linux / macOS — 1行

```sh
curl -fsSL https://mask.branchead.com/install.sh | sh
```

このマシン用のビルドを選び、リリースの `SHA256SUMS` と照合してから `~/.local/bin`
に入れます（root なら `/usr/local/bin`、`--prefix DIR` も可）。設定は書かず、何も
起動せず、キーも読みません。再実行がアップグレード、`--uninstall` はバイナリだけ
消して設定と辞書は残します。

先に中身を読みたい場合、バージョンを固定したい場合:

```sh
curl -fsSL https://mask.branchead.com/install.sh -o install.sh && less install.sh
sh install.sh --dry-run
curl -fsSL https://mask.branchead.com/install.sh | sh -s -- --version 2.0.0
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

`mask setup` は人間のターミナルから一度だけ実行します。書くのは設定ファイルと辞書
だけで、秘密は書きません（預かる鍵が無いからです）。

```sh
mask setup          # 設定 (mode 600) と辞書を作る。既存のファイルは触らない
mask setup --check  # 何ができて何ができないかを、値を出さずに点検する (doctor)
mask setup --vault  # vault を作る (--import DIR で元データも封入)
```

- **無いものだけ**書きます。既存の設定は `--force` を明示しない限り触らず
  （`already exists — nothing written`、exit 1）、辞書は `--force` でも上書きしません
  （そこには運用者の用語が入っているからです）。何度実行しても安全です
- 設定は mode 600 でアトミックに作り、一時ファイルも作られた瞬間から 600 です。
  `mask.toml.example` を手でコピーして `chmod` する手順の置き換えです
- 最後に**約束ではなく実演**を出します。同じ検出器を固定のサンプルに通し、結果を
  表示します:

  ```
  ● config          /home/you/.config/mask/mask.toml  (mode 600)
  ● dictionary      /home/you/.config/mask/dictionary.tsv  (created, 0 terms)
    proxy env       none set (outbound calls go direct)
  ● masking         works — 「山田太郎さんに 090-1234-5678 で連絡する」→「⟦人名162⟧さんに ⟦電話199⟧ で連絡する」  (2 replacements, local)
  ● judge           not configured — ambiguous candidates are masked and reported
  ```

  ネットワークも鍵も使いません。サンプルが素通りしたら失敗として報告します
- `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` は **set か unset か**だけを
  表示します（URL は資格情報を含みうるので出しません）
- `--vault` も同じく、AI エージェントのシェルからは拒否します
  （`--allow-agent-host` が明示的な上書き）
- `mask setup --check` は何も書きません。設定・辞書・マスクの実演・判定 AI・画像・
  proxy env・`MASK_*` の上書きの有無を 1 行ずつ出し、直すところが無ければ
  `nothing to fix — every command reads this file` で exit 0、あれば exit 1 です:

  ```
  mask setup --check — /home/you/.config/mask/mask.toml
  ● file          mode 600 — owner only
  ● dictionary    not configured — rules and the built-in name detector only
  ● masking       works — sample → 「⟦人名162⟧さんに ⟦電話199⟧ で連絡する」  (2 entities, no network)
  ● judge         not configured — ambiguous candidates are masked and reported
  ● images        no model directory — images are excluded, pixels are never copied
  ● proxy env     none set (outbound calls go direct)
  ● env           no MASK_* override in this shell
  ● nothing to fix — every command reads this file
  ```

### 更新

`cargo install mask-gateway` は既にあるバイナリを置き換えません
（`already installed` と言って古いものを残します）。さらに、`PATH` の先頭にある
コピー（`cargo install --path . --root` が入れた `~/.local/bin`、`.deb` が入れた
`/usr/local/bin`）は、新しいのを入れたあとも勝ち続けます。どちらも「バージョンが
変わらない」という同じ症状になります。

```sh
mask update         # 入っている版 / 公開されている版 / PATH でどれが勝つか
mask update --json  # {"installed", "latest", "up_to_date", …} をスクリプト向けに
```

`mask update` は `PATH` 上の `mask` を全部並べ、それぞれの `--version` を表示し、
crates.io に最新版を問い合わせます。やることがあるとき（新しい方を隠しているコピー、
または新しいリリース）は exit 1、無ければ 0。失敗時はフェイルクローズドで、到達
できなければ `could not be queried: …` と出し、「最新です」とは絶対に言いません。
`--offline` は問い合わせを省き `PATH` の解決だけを行います（0）。`MASK_UPDATE_URL` は
照会先をミラーやテスト用サーバーに向けるもので、返るのはバージョン番号だけです。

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

古いコピーが先頭に出るなら削除するか（`rm ~/.local/bin/mask`）、新しい方を勝たせて
ください。`mask update` はこの状態を `a stale copy wins` と名指しします。

### ソースから

```sh
git clone https://github.com/yf-1229/mask.git && cd mask
cargo build --release              # target/release/mask(.exe)
./target/release/mask setup        # ~/.config/mask/mask.toml を mode 600 で作成
$EDITOR ~/.config/mask/mask.toml   # 辞書の場所、必要なら [judge] を書く
./target/release/mask check "山田太郎さんに 090-1234-5678 で連絡する"
```

書くのは辞書のパス（`mask setup` が絶対パスで入れてくれます）と、任意で `[judge]`
だけです。起動する手順はありません — 設定を保存した時点で、すべてのコマンドがその
ファイルを読みます。設定をチェックアウトの外に置くのは、そこがエージェントの動く
場所だからです。キーの一覧は `mask.toml.example` が正です（手書きの設定も同じように
読まれます）。

必要なのは [Rust ツールチェーン](https://rustup.rs) (1.88+) だけ。TLS は rustls、
暗号は pure Rust、release プロファイルは LTO + strip 済みです。

構造化モード（`mask structure`、名詞全マスク）は既定ビルドに含まれます。
`cargo build --release` も `cargo install mask-gateway` も `mask structure` を持ちます —
release・deb・install.sh のバイナリは vendor IPADIC 辞書（約 46 MB、バイナリサイズ換算）
を埋め込みます。`--no-default-features` でビルドすると構造化モードは外れ、
`mask structure` は明確に拒否して exit 1 になります。`--features structure` は互換の
ため有効で、既定の上では no-op です。残ったオプトインの Cargo フィーチャは
`--features ocr`（画像の経路）だけで、既定ビルドのそれ以外の挙動は変えません。

ビルドしても `mask` は `PATH` に入りません — バイナリは `target/` に残ります。この
README に出てくる `mask …` をそのまま使いたい場合は一度だけ:

```sh
cargo install --path . --root "$HOME/.local"   # -> ~/.local/bin/mask
mask --version
```

多くのディストリビューションでは `~/.local/bin` が `PATH` に入っています。それでも
`mask: コマンドが見つかりません` と出る場合は `./target/release/mask` を使うか、
シェルの設定にディレクトリを追加してください。

## 1.x からの移行

変わらないもの、名前で拒否されるもの、消えたものを順に書きます。

**変わらないもの** — vault の形式、`dictionary.tsv` の形式、カナリアコーパス。既存の
vault と辞書はそのまま動きます。移行作業はありません。

**名前で拒否されるもの** — 1.x の設定ファイルにある `[server]`、`[upstream]`、
`[gateway]` は、黙って無視されず**名前で拒否**されます（古い姿勢が現在の姿勢に
見えないようにするため）。`[session]` の `scope = "request"` も同じです（1 つの CLI
プロセスは 1 つのコマンドで、テーブルを戻すリクエスト境界がありません）。
`mask.toml` から `[gateway]` の `ocr_models` を使っていた場合は `[mask] ocr_models` に
移してください。環境変数は `MASK_SERVER_*`、`MASK_UPSTREAM_*`、`MASK_GATEWAY_*`
など、中継・管理チャネル・状態公開・出口側のゲート・封筒・ガード解除に対応していた
ものがすべて削除されました。残っているのは下の「設定」に挙げた変数だけです。

**中継が要るなら、1.x に留まってください。** 接続先を差し替えられないハーネス、
1 台のホストでトラフィックを中継しなければならないプロセスがあるなら、この版は
その用途を持ちません。互換フラグも用意する予定もありません。中継は別の脅威モデルで、
この版の機能ではないからです。1.x は保守されません — 1.1.x を使って、その版の文書を
読んでください。

## 最初の実行でつまずくところ

どれも「壊れた」のではなく理由が返ります。メッセージと対処の対応表です。

| 症状 | 理由 | 対処 |
|---|---|---|
| `mask: コマンドが見つかりません` | ビルドしたが `PATH` に入れていない | `cargo install --path . --root "$HOME/.local"`、または `./target/release/mask` |
| 1.x のサブコマンド名を打った → ``error: `mask <名前>` was removed in 2.0 — <理由>`` と ``hint: `mask --help` lists what is left``、終了コード 2 | その名前はもう存在しない。2.0 は何も中継せず、動いているプロセスも無い | 残っているコマンドに置き換える（`mask '…'` で文字列、`mask SRC/ DST/` で作業コピー） |
| 設定が名前で拒否された → `[server] was removed in 2.0: …` / `[upstream] was removed in 2.0: …` / `[gateway] was removed in 2.0: …` | 1.x の設定をそのまま読ませた。古い姿勢が現在の姿勢に見えないようにするための拒否 | その節を消す。`ocr_models` は `[mask]` に移す。`scope = "request"` も消す |
| 辞書が無い・読めない → `error: cannot load dictionary <path>: …` | `[mask] dictionary` が指すファイルが無い、または読めない。2.0 は空の辞書に落ちず、エラーにする | パスを直す。最初の 1 語を `mask dict add "…"` で登録する。組み込みの検出だけに戻すなら `[mask] dictionary` を消す |
| 判定 AI の endpoint が拒否された → `judge.endpoint "http://…" is not on this machine (<host>) …` | 候補は実値を運ぶので、マシンの外の endpoint は設定読み込みの時点で拒否される | loopback（`127.0.0.1`、`::1`、`localhost`）にする。それが本当に自分のマシンのアドレスなら `allow_remote = true` を人間が記録する |
| 判定 AI が理由もなく遅い／答えない → `ambiguous` 扱いでマスクされ、`(masked fail-closed: n)` が増える | タイムアウト・異常終了・解釈できない答えは `ambiguous`。マスクする側に倒す | `timeout_seconds` を伸ばす。安全側なので放置しても構わない |
| 端末が無いので何も聞かれない | 仕様です。パイプ・CI・リダイレクトでは確認をせず、候補をマスクする | 端末から実行する。意思を持って非対話にするなら `-y` を明示する |
| `[output gate] refusing to write` と、行番号 + `sha256:<prefix>` | マスクをすり抜けた実値が出力に残った。または、これから作るファイル名に実値が入っている。書かずに exit 1（エクスポートは停止し、vault も更新しない） | その値を `mask dict add` で登録し、コマンドをやり直す。何も書かれていないので、消すものは無い |
| `mask notes.md` → `<path> already exists (the original file is never modified)` | クイックマスクは自分の出力を上書きせず、元ファイルも触らない | `--force` で置換、または `--stdout` で表示 |
| ``note: no such file `…` — masked it as text`` | 1 引数が実在せず、文字列として扱われた。パスの形をしているときだけ注記する | パスを直す。意図して文字列なら `mask --text '…'` |
| `check` という名前のファイルを渡したのにサブコマンドが動く | サブコマンド名と同名の第 1 引数は常にサブコマンド | パスで指定する: `mask ./check` |
| `mask setup` → `refusing to write the config: this shell belongs to an AI agent (…)` | エージェントのシェルから設定を書こうとした。vault 側のコマンドも同じく拒否する | 自分のターミナルで実行する。意図的なら `--allow-agent-host` |
| `mask update` → `could not be queried: crates.io unreachable` | crates.io に届かない（経路なし、応答しないプロキシ） | 再試行する。`PATH` の診断だけなら `mask update --offline` |
| `error: this build has no structure mode …` | このバイナリは `--no-default-features` でビルドされた。構造化モードは既定ビルドに含まれる | `--no-default-features` 無しでビルドし直す（または `--features structure` を付ける）。または同じテキストを検出ベースのコマンドに渡す |
| `error: structure mode: the structurer … did not answer (…)` | `[structure] command` は設定されているのに答えが返らない（終了コードが非 0、JSON が無い、タイムアウト） | コマンドを直す。tokenizer だけで走らせたいならキーを消す。何も書かれていない |
| `[noun gate] refusing to write` と `noun survived  line N  (label)` | マスク側の出力にマスク対象の名詞が残り、ゲートが捕まえた。書かずに exit 1 | 何も書かれていない。その行とラベルを報告する（レポートが運ぶのはそこまで）。多くの場合 `[structure] command` で塞がる |

## 設定

`mask.toml` は `mask setup` が（設定ディレクトリに mode 600 で）書きます。何ができて
何ができないかは `mask setup --check` が値を出さずに報告します。以下は持ちうるキーの
一覧で、`mask.toml.example` が正です。

```toml
[mask]
use_ner = true                   # 組み込みの人名検出 (辞書ベース、モデル取得なし)
# dictionary = "dictionary.tsv"   # TSV: <用語>\t<タイプ>。無ければ規則と組み込み検出だけ
# ocr_models = "/path/to/ocr-models"  # --features ocr のビルドだけ。未指定なら画像は
                                      # エクスポートから除外され、ピクセルはコピーされない

[session]
capacity = 256     # 1 コマンドが束縛できる実体数。超えたらそのコマンドは失敗する
                   # (id を再利用することはない)

[judge]
# ルールで決まらない候補だけを尋ねるローカルの判定 AI。任意。
# endpoint と command はどちらか一方だけ。
# endpoint = "http://127.0.0.1:11434/v1"   # このマシン上の OpenAI 互換サーバー
# model = "qwen2.5:7b"                     # そのサーバーのモデル名
# command = ["my-local-judge", "--one-shot"]  # 任意のローカル CLI (候補は stdin、
                                              # 判定 1 語は stdout)
# timeout_seconds = 10     # 候補ごと。タイムアウトは ambiguous なのでマスクする
# context_chars = 64       # 候補の前後何文字を渡すか
# allow_remote = false     # 本当に自分のマシンのアドレスのときだけ true

[structure]
# `mask structure` だけが読みます（既定ビルドで効きます。`--no-default-features`
# ビルドではコマンド自体が拒否されます）。
# 組み込みのラベルは固定です: 人名 / 組織 / 場所 / 数 / その他名詞。
# command = ["my-local-structurer", "--one-shot"]
#   テキストは stdin へ、JSON 1 個（{"nouns":[{"surface":"…","label":"…"}]}）が
#   stdout へ。2 層は和集合でマスクされます
# timeout_seconds = 10     # 1 回の呼び出しごと。答えなければ実行は失敗します
# types = ["疾患", "検査"]  # このプロジェクトが閉じたラベル一覧に足すもの
# coarsen = ["組織"]       # 組み込みラベルを その他名詞 に粗くする（開示は減るだけ）
```

- 解決順（最初に見つかったもの）: `--config <path>` → `$MASK_CONFIG` →
  `$XDG_CONFIG_HOME/mask/mask.toml`（`~/.config/mask/mask.toml`）。
  作業ディレクトリにある設定ファイルは**読みません（拒否します）**:
  チェックアウトはエージェントが書く場所で、植え付けられた設定が辞書
  （`keep` 行は実値を見えたままにする）や judge コマンド（実値を stdin で受け取る）
  を選べてしまうからです。拒否メッセージに移行パスが示されます — ファイルを
  信頼するなら `--config <path>` を明示するか、`mask setup` で設定ディレクトリに
  書いてください。設定ディレクトリが優先なのは、チェックアウトがエージェントの
  動く場所だからです
- 有効な環境変数: `MASK_CONFIG`（読むファイルを選ぶ）。以下はファイルの値を
  上書きします — `MASK_USE_NER`、`MASK_DICTIONARY`、`MASK_SESSION_CAPACITY`、
  `MASK_OCR_MODELS`、`MASK_JUDGE_ENDPOINT`、`MASK_JUDGE_MODEL`、
  `MASK_JUDGE_COMMAND`、`MASK_JUDGE_TIMEOUT_SECONDS`、`MASK_JUDGE_CONTEXT_CHARS`、
  `MASK_JUDGE_ALLOW_REMOTE`、`MASK_STRUCTURE_COMMAND`、
  `MASK_STRUCTURE_TIMEOUT_SECONDS`、`MASK_STRUCTURE_DICTIONARY`（vendor 辞書を
  含まないパッケージで `mask structure` が読む辞書ディレクトリ）、
  `MASK_UPDATE_URL`（`mask update` の照会先）
- 1.x のファイルにある `[server]`、`[upstream]`、`[gateway]` は名前で拒否されます。
  `[gateway]` の `ocr_models` は `[mask] ocr_models` に移しました
- 辞書のタイプ: `person` / `org` / `location` / `address` / `phone` / `email` /
  `account` / `card`。`secret` も受け付けます（鍵の形をした文字列が使うタイプです）
- `[judge]` で endpoint と command の両方を書くと拒否されます。`model` だけ書いて
  `endpoint` が無い場合も拒否されます。迷ったら「片方だけ、loopback だけ」です

## 現在の制限

- 組み込みの人名検出は統計モデルではなく辞書ベースです。珍しい名前・かな表記・
  5 文字以上の名前は `dictionary.tsv` への登録が必要です（`mask dict add`、
  `mask audit` が候補を行番号で指します）
- **中継はしません。** 実値をモデルに渡さないために mask がするのは、マスク済みの
  成果物を作ることと、帰り道を vault に置くことです。モデルへの送信は、あなたが
  いつものクライアントで行います。中継そのものが要るなら 1.x を使ってください
- 画像は `ocr` フィーチャとモデルファイルが要ります。無いビルドでは画像は
  エクスポートから除外され、ピクセルはコピーされません
- 判定 AI にはローカルのモデルかローカルのコマンドが要ります。クラウドの API は
  既定で拒否されます（`allow_remote = true` は「候補を外に出す」と人間が記録する
  例外です）
- 復元は人の端末での操作です。パスフレーズをスクリプトから渡す形はありません
  （渡せるならエージェントからも渡せるからです）
- 接続先を差し替えられないサービス（ChatGPT の Web UI など）は対象外です。mask が
  作るのは成果物なので、その成果物を貼り付ける先が自由に選べる必要があります
- 構造化モードは辞書を必要とします。`--no-default-features` ビルドはコマンドを
  拒否します（動いたように見せません）。crates.io から入れたバイナリ
  （`cargo install mask-gateway`）は埋め込み辞書を持たず、`MASK_STRUCTURE_DICTIONARY`
  が辞書を指さない限り拒否します
- 構造化モードは述語の骨格を残します。`解雇された` `退院した` `離婚した` は読め、
  部署・役職・日付・順序と組み合わされば 10 人のチームを 1 人に絞り込めます。名詞を
  全部伏せるのは大きな前進ですが、文書を匿名にするものではありません
- tokenizer の盲点は固定です。保持クラスだけで出来た複合語（`契約書`）は
  `[structure] command` が要りますし、埋め込み辞書に無い語は 2 層とも見えません
- 型ラベルは「その型がある」ことを開示します。`⟦疾患2⟧` は値を出しませんが、疾患が
  あることは告げます。カテゴリ自体が sensitive な運用では `coarsen` でつぶせます

## コントリビュート

テスト一式、パッケージング、サイトといった開発者向けの話は
[CONTRIBUTING.md](https://github.com/yf-1229/mask/blob/main/CONTRIBUTING.md) にあります。
mask を使うのに必要なものは何もありません。

## セキュリティ

脅威モデル（保証すること・保証しないこと）と脆弱性の報告方法は
[SECURITY.md](https://github.com/yf-1229/mask/blob/main/SECURITY.md) を参照してください。
セキュリティ報告は公開 issue に書かないでください。

## ライセンス

[MIT](https://github.com/yf-1229/mask/blob/main/LICENSE) © 2026 Yuta Fujiwara

既定ビルドに同梱されるIPADIC辞書はMITライセンスの対象外です（© 2000–2003
Nara Institute of Science and Technology。ICOT Free Softwareの条項を含みます）。
詳細は [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) を参照してください。
