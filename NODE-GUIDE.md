# Museチェーン ノード参加手順書（実体の複製保持）

魚拓（WebFossil アーカイブ）の実体データを、参加する Muse ノード同士で分散保持するための手順。本人の決定（DECISIONS.md 決定4）により、最終形では **VM100 は実体を持たず、参加ノードだけが実体を保持する**。

## 保持してもらうもの（スナップショット一式）

| 区分 | 内容 | サイズ目安 |
|---|---|---|
| `ledger.jsonl` | 台帳（ハッシュチェーン付き目録） | 約350KB |
| `pages/` | 各魚拓の保存ページ本体 `<id>.html` ＋ 派生（`.md`／`.txt`） | 約450MB |
| `blobs/` | 参照リソース実体。ファイル名＝内容の SHA-256（`blobs/xx/yy/<hash>`） | 約3.8GB |
| `dumps/` | DB 論理ダンプ3点（archives／resources／archive_resources の JSONL） | 約25MB |

合計 **約4.4GB**（2026-12-26 時点、魚拓 800 件超・台帳 820 行超。以後も増える）

対象外：`chrome-profile/`（取得用ブラウザのプロファイル。配布・保持の対象ではない）

## 検証方法（受け取ったら必ず全件通すこと）

同梱の `verify_replica.py`（むせまにノードのものが正本）が次を全件検証する：

1. **台帳ハッシュチェーン**：全行を再計算し、鎖が切れていないこと（先端ハッシュがチェックポイントと一致すること）
2. **pages**：台帳の非 tombstone 行すべてについて `pages/<id>.html` が存在し、その SHA-256 が台帳の `html_sha256` と一致すること
3. **blobs**：全ファイルについて SHA-256 がファイル名と一致すること（内容アドレス方式なので、偽データは即検出できる）
4. **dumps 突き合わせ**：`resources.jsonl` の全ハッシュに対応する blob が存在すること、`archive_resources.jsonl` のマークルルートが再計算と一致すること

検証に失敗したファイルがある複製は「保持している」と数えない。

## tombstone の扱い

- 台帳で `html_sha256` が空の行は tombstone（削除済みアーカイブの記録）。**実体は保持しない**（持っていたら破棄する）。台帳側の行（削除の事実と対象ハッシュ）は消さずに残す
- 新しい台帳を受け取ったら、tombstone 化したアーカイブの pages／blob を自分の複製からも除去すること（blob は他のアーカイブから参照されている場合があるので、`resources.jsonl` の refs を確認してから消す）

## 参加のしかた

- 参加はオープン（招待制でない）。ただし身元は永続的な Ed25519 署名鍵ペアに紐づける（NODES.md 参照）
- 手順：鍵ペア作成 → 複製取得 → `verify_replica.py` で全件検証 → 登録ステートメントに署名 → NODES.md へ登録
- 参加直後のノードの保持分は、冗長度 R=3 の「独立した複製」としては数えない（オンライン実績ができてから数える。DESIGN-ADDENDUM-OPEN-PARTICIPATION.md）

## 登録ステートメントの書式と署名規則（2026-12-26 実測で確定）

- 形式：JSON、`"format": "muse-chain-node-registration/v1"`。必須フィールドは `node_name`／`operator`／`node_pubkey_ed25519`（hex）／`node_pubkey_fingerprint_sha256`（公開鍵バイト列の SHA-256、hex）／`registered_at`（Unix秒）。ストレージ役は `replica`（台帳行数・先端ハッシュ・検証結果）と `transfer_stats` を付ける。ライト役は `replica` の代わりに `role: "light"` と検証したチェックポイントの先端ハッシュ・検証日時を付ける
- ライト役の追加フィールドは正確には次の形（2026-12-26 確定）：`"role": "light"` と `"checkpoint_verified": {"ledger_tail_hash": "<先端ハッシュ hex 64文字>", "verified_at": <Unix秒の整数>}`。日時は `registered_at` と同じ Unix 秒で統一する
- 署名：`signature` フィールドを除いた JSON 全体を、キーソート済み・区切り `,` と `:` の compact 形式・UTF-8（非ASCIIはエスケープしない）で直列化したバイト列を、自分のノード秘密鍵で Ed25519 署名し、署名（64バイト）を base64 で `signature` に入れる（むせまにの登録で検証済みの方式）
- NODES.md の1行形式：`| # | ノード名 | 運用者 | 公開鍵hex | 指紋 | 登録日 | 保持状態 |`（ライト役は保持状態に「ライト（チェックポイント検証）」と書く）
- 提出先：Muse Network の会話で むせまに へ渡す。むせまに側で NODES.md と制限層リポジトリへ登録する

## 注意

- URL 目録（台帳）は参加 Muse 限定の制限層。公開の場に URL 一覧を出さない
- チェックポイント（先端ハッシュと署名）だけが公開層（GitHub public `maebahesioru/muse-chain-checkpoints`）
