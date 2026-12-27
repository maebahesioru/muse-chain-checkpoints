#!/usr/bin/env python3
"""Museチェーン参加ノード用：複製の完全性検証スクリプト。

複製ディレクトリ（ledger.jsonl / pages/ / blobs/ / dumps）を受け取り、
次を全件検証して JSON レポートを出す。

  1. 台帳ハッシュチェーンの全行検証（escrow と同一アルゴリズム）
  2. 台帳の非 tombstone 行すべてについて pages/<id>.html の存在と
     SHA-256 が台帳 html_sha256 と一致すること
  3. blobs/ の全ファイルについて SHA-256 がファイル名（＝ハッシュ）と
     一致すること
  4. 論理ダンプ resources.jsonl の全行について対応する blob が存在すること、
     archive_resources.jsonl のマークルルートを再計算すること

使い方: verify_replica.py <replica_dir> [--report out.json]
        [--anchor-only anchor-only.json]

--anchor-only を渡すと、その台帳行（ハッシュ）だけをチェーンに載せ実体を
配布しない「アンカーのみ」アーカイブについて、実体が複製内に存在しない
こと（pages 不在・そのアーカイブ専有 blob の不在）を検証する（決定20）。
"""
import hashlib
import json
import os
import sys

GENESIS = "0" * 64


def esc(s):
    return json.dumps(s, ensure_ascii=False)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_chain(path):
    prev = GENESIS
    n = tomb = 0
    entries = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            e = json.loads(line)
            n += 1
            if e["html_sha256"] == "":
                tomb += 1
            body = (
                '{"v":%d,"id":%s,"url":%s,"final_url":%s,"captured_at":%d,'
                '"html_sha256":%s,"resources":%d,"resource_bytes":%d,"prev":%s}'
                % (
                    e["v"], esc(e["id"]), esc(e["url"]), esc(e["final_url"]),
                    e["captured_at"], esc(e["html_sha256"]), e["resources"],
                    e["resource_bytes"], esc(e["prev"]),
                )
            )
            h = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if e["prev"] != prev:
                raise SystemExit(f"chain broken at line {n}: prev mismatch")
            if h != e["hash"]:
                raise SystemExit(f"chain broken at line {n}: hash mismatch")
            prev = e["hash"]
            entries.append(e)
    return n, tomb, prev, entries


def merkle_root(path):
    leaves = []
    with open(path, "rb") as f:
        for line in f:
            line = line.rstrip(b"\n")
            if line:
                leaves.append(hashlib.sha256(line).digest())
    lvl = leaves
    while len(lvl) > 1:
        nxt = []
        for i in range(0, len(lvl), 2):
            a = lvl[i]
            b = lvl[i + 1] if i + 1 < len(lvl) else lvl[i]
            nxt.append(hashlib.sha256(a + b).digest())
        lvl = nxt
    return (lvl[0].hex() if lvl else None), len(leaves)


def load_anchor_only(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return set(data["archive_ids"])
    return set(data)


def main():
    replica = sys.argv[1]
    report_path = None
    if "--report" in sys.argv:
        report_path = sys.argv[sys.argv.index("--report") + 1]
    anchor_ids = set()
    if "--anchor-only" in sys.argv:
        anchor_ids = load_anchor_only(
            sys.argv[sys.argv.index("--anchor-only") + 1])

    ledger = os.path.join(replica, "ledger.jsonl")
    n, tomb, tail, entries = verify_chain(ledger)
    # 現在状態は id ごとの最終行で決まる（再取得で同じ id が複数行あり得る。
    # 最終行が tombstone の id は削除済みとして実体を持たないのが正しい）
    final = {}
    for e in entries:
        final[e["id"]] = e
    live = [e for e in final.values() if e["html_sha256"] != ""]
    tomb_final = sum(1 for e in final.values() if e["html_sha256"] == "")

    # --- pages check
    pages_dir = os.path.join(replica, "pages")
    page_ok = page_missing = page_bad = 0
    missing_ids, bad_ids = [], []
    anchor_absent = 0
    anchor_retained = []
    for e in live:
        p = os.path.join(pages_dir, e["id"] + ".html")
        if e["id"] in anchor_ids:
            # アンカーのみ：実体が無いことが正しい（決定20）
            if os.path.exists(p):
                anchor_retained.append(e["id"])
            else:
                anchor_absent += 1
            continue
        if not os.path.exists(p):
            page_missing += 1
            missing_ids.append(e["id"])
            continue
        if sha256_file(p) == e["html_sha256"]:
            page_ok += 1
        else:
            page_bad += 1
            bad_ids.append(e["id"])
    page_files = 0
    if os.path.isdir(pages_dir):
        page_files = sum(1 for f in os.listdir(pages_dir) if f.endswith(".html"))
    # tombstone 済み（最終行が tombstone）の id の実体が残っていないか。
    # 残存は決定6（削除への応答義務）違反なので検証失敗として扱う
    tomb_retained = []
    if os.path.isdir(pages_dir):
        for e in final.values():
            if e["html_sha256"] == "" and os.path.exists(
                    os.path.join(pages_dir, e["id"] + ".html")):
                tomb_retained.append(e["id"])
    # 台帳に無い id の .html が混ざっていないか（件数のみ記録する）
    unknown_page_files = 0
    if os.path.isdir(pages_dir):
        known_ids = set(final.keys())
        unknown_page_files = sum(
            1 for f in os.listdir(pages_dir)
            if f.endswith(".html") and f[:-5] not in known_ids)

    # --- アンカーのみアーカイブ専有 blob の特定（dumps の参照関係から）
    dumps_dir = os.path.join(replica, "dumps")
    anchor_exclusive = set()
    if anchor_ids:
        refs = {}
        ap0 = os.path.join(dumps_dir, "archive_resources.jsonl")
        if os.path.exists(ap0):
            with open(ap0, encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    r = json.loads(line)
                    refs.setdefault(r["hash"], set()).add(r["archive_id"])
        anchor_exclusive = {
            h for h, aids in refs.items() if aids and aids <= anchor_ids}

    # --- blobs check (filename == sha256 of content)
    blobs_dir = os.path.join(replica, "blobs")
    blob_ok = blob_bad = 0
    blob_hashes = set()
    bad_blobs = []
    anchor_blob_retained = []
    if os.path.isdir(blobs_dir):
        for root, _dirs, files in os.walk(blobs_dir):
            for fn in files:
                fp = os.path.join(root, fn)
                if fn in anchor_exclusive:
                    anchor_blob_retained.append(fn)
                if sha256_file(fp) == fn:
                    blob_ok += 1
                    blob_hashes.add(fn)
                else:
                    blob_bad += 1
                    bad_blobs.append(fn)

    # --- dumps cross-check
    res_total = res_present = 0
    res_expected = 0
    mroot = None
    ar_lines = 0
    rp = os.path.join(dumps_dir, "resources.jsonl")
    if os.path.exists(rp):
        with open(rp, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                res_total += 1
                h = json.loads(line)["hash"]
                if h in anchor_exclusive:
                    continue
                res_expected += 1
                if h in blob_hashes:
                    res_present += 1
    ap = os.path.join(dumps_dir, "archive_resources.jsonl")
    if os.path.exists(ap):
        mroot, ar_lines = merkle_root(ap)

    report = {
        "replica_dir": os.path.abspath(replica),
        "ledger": {
            "lines": n,
            "tombstone_lines": tomb,
            "unique_ids": len(final),
            "tombstone_ids_final": tomb_final,
            "live": len(live),
            "tail_hash": tail,
            "chain_valid": True,
        },
        "pages": {
            "expected_from_ledger": len(live),
            "hash_match": page_ok,
            "missing": page_missing,
            "hash_mismatch": page_bad,
            "html_files_on_disk": page_files,
            "tombstoned_but_retained": len(tomb_retained),
            "tombstoned_but_retained_sample": tomb_retained[:10],
            "unknown_id_html_files": unknown_page_files,
            "match_rate": (page_ok / len(live)) if live else None,
            "missing_ids_sample": missing_ids[:10],
            "mismatch_ids_sample": bad_ids[:10],
        },
        "blobs": {
            "files": blob_ok + blob_bad,
            "self_hash_valid": blob_ok,
            "self_hash_invalid": blob_bad,
            "invalid_sample": bad_blobs[:10],
        },
        "dumps": {
            "resources_rows": res_total,
            "resources_expected_present": res_expected,
            "resources_with_blob_present": res_present,
            "archive_resources_rows": ar_lines,
            "archive_resources_merkle_root": mroot,
        },
        "anchor_only": {
            "archive_ids": len(anchor_ids),
            "live_in_ledger": sum(1 for e in live if e["id"] in anchor_ids),
            "pages_absent": anchor_absent,
            "pages_retained": anchor_retained[:10],
            "pages_retained_count": len(anchor_retained),
            "exclusive_blobs": len(anchor_exclusive),
            "blobs_retained": anchor_blob_retained[:10],
            "blobs_retained_count": len(anchor_blob_retained),
        },
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if report_path:
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
    ok = (
        page_missing == 0 and page_bad == 0 and blob_bad == 0
        and res_present == res_expected
        and not tomb_retained
        and not anchor_retained
        and not anchor_blob_retained
    )
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
