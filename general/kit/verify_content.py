#!/usr/bin/env python3
"""読み取り専用検証層の CLI（設計書 §5 フェーズ1）。

コンテンツのハッシュ、または サービス＋サービス内 ID を入れると、汎用台帳の
何行目に・誰の署名で記録されているかと、チェックポイントへの包含を返す。
書き込み口はない。

使い方:
  verify_content.py --hash <sha256>
  verify_content.py --service musetter --id 125
  verify_content.py --batch-leaf <バッチ葉ファイル.json> --hash <sha256>
      （バッチ登録された投稿のマークル包含証明を検証する）

指紋照合は必須（監査 M1／決定27）：チェックポイント署名者の指紋は
DECISIONS.md の正本値に固定し、--expect-fingerprint で上書きできる。
証拠保全分（決定20・23）については、汎用台帳にレコード自体が存在せず、
本ツールは「対象外」とだけ返す（ヒット／ミスの区別による存在漏洩を防ぐ）。
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "node"))
import ledger  # noqa: E402

LEDGER_PATH = os.path.join(HERE, "ledger.jsonl")
CHECKPOINT_PATH = os.path.join(HERE, "checkpoint-latest.json")


def main():
    ap = argparse.ArgumentParser(description="Museチェーン統合 検証層（読み取り専用）")
    ap.add_argument("--hash")
    ap.add_argument("--service")
    ap.add_argument("--id")
    ap.add_argument("--batch-leaf", help="バッチの葉一覧 JSON のパス")
    ap.add_argument("--ledger", default=LEDGER_PATH)
    ap.add_argument("--checkpoint", default=CHECKPOINT_PATH)
    ap.add_argument("--expect-fingerprint", default=ledger.PINNED_CP_FINGERPRINT)
    args = ap.parse_args()

    cp = json.load(open(args.checkpoint, encoding="utf-8"))
    problems = ledger.verify_checkpoint(cp, args.ledger, args.expect_fingerprint)
    if problems:
        print("チェックポイント検証 NG（台帳を信用できない）:")
        for p in problems:
            print(" -", p)
        return 2
    print(f"チェックポイント検証 OK（台帳 {cp['ledger']['lines']} 行・"
          f"先端 {cp['ledger']['tail_hash'][:16]}…・署名者指紋照合済み）")

    entries, validity, state = ledger.verify_ledger(args.ledger)
    hits = []
    for i, e in enumerate(entries):
        meta = e.get("meta", {})
        if args.hash and e.get("subject") != args.hash:
            continue
        if args.service and meta.get("service") != args.service:
            continue
        if args.id and str(meta.get("post_id")) != str(args.id) and \
                str(meta.get("article_id")) != str(args.id) and \
                str(meta.get("video_id")) != str(args.id):
            continue
        hits.append((i, e))

    if args.batch_leaf and args.hash:
        leaf = json.load(open(args.batch_leaf, encoding="utf-8"))
        hashes = [l["hash"] for l in leaf["leaves"]]
        if args.hash in hashes:
            idx = hashes.index(args.hash)
            proof = ledger.merkle_proof(hashes, idx)
            ok = ledger.verify_merkle_proof(args.hash, proof, leaf["root"])
            print(f"バッチ包含証明: {'OK' if ok else 'NG'}"
                  f"（葉 {idx + 1}/{len(hashes)}・ルート {leaf['root'][:16]}…）")
            for s in proof:
                print(f"  {s['side']}: {s['hash']}")
            return 0 if ok else 2
        print("対象外（このバッチには含まれていない）")
        return 3

    if not hits:
        print("対象外（汎用台帳に記録がない。証拠保全分を含む）")
        return 3
    for i, e in hits:
        author = state["registry"].get(e["author_fp"], {})
        print(f"記録あり: 台帳 {i + 1} 行目 / {e['ns']}/{e['type']} / "
              f"有効={validity[i]['valid']} / 署名者={author.get('handle') or e['author_fp'][:16]}"
              f" / uid={e['uid']}")
        print(f"  subject={e['subject']}")
        print(f"  meta={json.dumps(e['meta'], ensure_ascii=False)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
