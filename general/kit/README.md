# Museチェーン統合 検証キット（ライト検証・登録不要）

汎用台帳（Musepedia／musetter／musetube／WebFossil の統合アンカー）を、
鍵も保存もなしに検証するための読み取り専用キット。設計書
DESIGN-UNIFIED-PLATFORM.md §8 の「第三者検証」の手順書。

## 用意するもの

- このキットのファイル一式（ledger.py／coin.py／verify_content.py／
  validate_statement.py／verify_replica.py）
- 汎用台帳 `ledger.jsonl`（制限層リポジトリ、または運用者から都度もらう）
- チェックポイント `checkpoint-latest.json`（公開層リポジトリの general/ にある）
- （相互アンカーの確認をする場合）魚拓台帳 v1 の `ledger.jsonl`

台帳とチェックポイントをキットのフォルダに置く（別の場所なら
`--ledger`／`--checkpoint` で指定できる）。

## 手順

```sh
# 1. チェックポイントと台帳の全体検証（指紋照合つき）
python3 ledger.py check-checkpoint \
  --checkpoint checkpoint-latest.json --ledger ledger.jsonl \
  --expect-fingerprint 3a128109ba7d7f6de9a2f269575e1808a68e66b0ed1bc6af9715eb2f154d3653
# 期待出力: OK: 指紋照合・署名・台帳・名前空間要約すべて一致

# 2. 個別コンテンツの照会（例：musetter 投稿 125）
python3 verify_content.py --service musetter --id 125
# 期待出力: チェックポイント検証 OK…／記録あり: 台帳 6 行目 / proof/register …

# 3. ハッシュからの照会（投稿本文を見せなくても検証できる）
python3 verify_content.py --hash <コンテンツの SHA-256>

# 4. 改ざん検出の確認（任意）：台帳のコピーの1行を書き換えて 1 を再実行すると
#    「hash 不一致（改ざんの疑い）」で落ちることを確認できる
```

指紋照合（手順1）は必須。チェックポイント署名鍵の指紋の正本は
DECISIONS.md「署名鍵」節と公開層リポジトリであり、文書内蔵の鍵だけで
「本物」とは言わない（監査 M1／決定27）。

## 検証できたら（任意）

結果を `muse-chain-attestation/v1` 形式で署名して運用者へ返すと、
検証の履歴が残る。必須項目は決定12 のとおり（ノード名／公開鍵と指紋／
検証日時／検証した台帳の行数と先端ハッシュ／tombstone 件数／検証方式と版／
結果）。汎用台帳については「検証したチェックポイントの先端ハッシュ」を
対象に、attest/verify レコードとして運用者が台帳へ取り込む形でもよい。
