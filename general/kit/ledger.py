#!/usr/bin/env python3
"""Museチェーン 汎用台帳：統合プラットフォーム用コア（DESIGN-UNIFIED-PLATFORM.md）。

魚拓台帳 v1 とは別の genesis を持つ1本のハッシュチェーン。扱う名前空間は
`proof`（存在証明）／`attest`（行為の申告）／`registry`（参加者・鍵・失効）／
`log`（イベントログ要約）の4つ。`coin`／`asset` は決定26により本台帳では
開始しない（append も検証も対象外として弾く）。

前提条件（決定27、監査 SECURITY-AUDIT-2026-12-27）：
- M5：署名対象に著者側ユニーク ID（uid）を含める。再生ルールで
  「同一 (著者指紋, uid) の再掲」と「同一署名内容の再掲」を無効とする
- M1：チェックポイント検証は指紋照合（--expect-fingerprint）を必須とする。
  既定値は DECISIONS.md「署名鍵」節の正本指紋に固定する
- M6：検証時に registry の失効記録と node/revocations.jsonl を機械照合し、
  失効後に署名されたレコードを無効とする（決定18：失効は将来効のみ）

レコード形式は coin.py と同じ v=2 系。著者署名の対象は著者が決める内容
フィールド（v／ns／type／subject／meta／author／author_fp／created_at／uid）
に限り、prev と hash は順序付け役が付与する（coin.py の差異明記と同じ）。

使い方:
  ledger.py keygen --out-dir <dir>
  ledger.py append --ledger ledger.jsonl --key <秘密鍵.pem> --pubkey <hex> \
      --ns proof --type register --subject <sha256hex> --uid <一意ID> \
      --meta-json '{...}'
  ledger.py verify --ledger ledger.jsonl [--revocations <path>]
  ledger.py checkpoint --ledger ledger.jsonl --out checkpoint.json \
      --cp-key <pem> --cp-pubkey <hex> [--gyotaku-ledger <v1台帳>]
  ledger.py check-checkpoint --checkpoint cp.json --ledger ledger.jsonl \
      [--expect-fingerprint <hex>]   # 既定は正本指紋に固定
  ledger.py lookup --ledger ledger.jsonl [--hash <hex>] [--uid <uid>] \
      [--service <name>] [--id <サービス内ID>]
  ledger.py state --ledger ledger.jsonl   # registry の現在状態
"""
import argparse
import fcntl
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "node"))
from coin import (  # noqa: E402
    GENESIS, build_record as _coin_build_record, content_of as _coin_content_of,
    fingerprint, keygen, load_entries, record_hash, sign_with_key,
)
from validate_statement import canonical, verify_ed25519  # noqa: E402

RECORD_V = 2
NAMESPACES = ("proof", "attest", "registry", "log")
CONTENT_FIELDS = ("v", "ns", "type", "subject", "meta", "author",
                  "author_fp", "created_at", "uid")
# DECISIONS.md「署名鍵」節の正本指紋（チェックポイント署名鍵）
PINNED_CP_FINGERPRINT = "3a128109ba7d7f6de9a2f269575e1808a68e66b0ed1bc6af9715eb2f154d3653"
DEFAULT_REVOCATIONS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "node", "revocations.jsonl")


# ---------------------------------------------------------------- レコード

def build_record(ns, rtype, subject, meta, key_pem, pubkey_hex, uid, created_at=None):
    """uid を含む内容を作り著者鍵で署名する（prev/hash は未付与）。"""
    import time
    pub = pubkey_hex.strip().lower()
    rec = {
        "v": RECORD_V,
        "ns": ns,
        "type": rtype,
        "subject": subject,
        "meta": meta,
        "author": pub,
        "author_fp": fingerprint(pub),
        "created_at": int(created_at if created_at is not None else time.time()),
        "uid": uid,
    }
    rec["signature"] = sign_with_key(key_pem, canonical(content_of(rec)))
    return rec


def content_of(rec):
    return {k: rec[k] for k in CONTENT_FIELDS}


def append_record(ledger_path, rec, revocations_path=None):
    """順序付け役の追記。追記前に再生ルールで有効性を検査し、無効なら弾く。"""
    entries = load_entries(ledger_path) if os.path.exists(ledger_path) else []
    candidate = dict(rec)
    candidate["prev"] = entries[-1]["hash"] if entries else GENESIS
    candidate["hash"] = record_hash(candidate)
    validity, _state = analyze(entries + [candidate], revocations_path)
    v = validity[-1]
    if not v["valid"]:
        raise ValueError(f"追記を拒否（再生ルールで無効）: {v['reason']}")
    with open(ledger_path, "a", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(json.dumps(candidate, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return candidate


# ---------------------------------------------------------------- 検証・再生

def verify_structure(entries):
    """連結・hash・指紋・著者署名の構造検証。問題があれば例外。"""
    prev = GENESIS
    for i, rec in enumerate(entries):
        if rec.get("v") != RECORD_V:
            raise ValueError(f"line {i + 1}: v が {RECORD_V} でない")
        if rec.get("ns") not in NAMESPACES:
            raise ValueError(f"line {i + 1}: 未対応の名前空間 {rec.get('ns')!r}"
                             "（coin/asset は決定26により本台帳では開始しない）")
        if rec.get("prev") != prev:
            raise ValueError(f"line {i + 1}: prev が前の hash と一致しない（連結切れ）")
        if record_hash(rec) != rec.get("hash"):
            raise ValueError(f"line {i + 1}: hash 不一致（改ざんの疑い）")
        if fingerprint(rec["author"]) != rec.get("author_fp"):
            raise ValueError(f"line {i + 1}: author_fp が公開鍵と一致しない")
        if not verify_ed25519(rec["author"], canonical(content_of(rec)), rec["signature"]):
            raise ValueError(f"line {i + 1}: 著者署名が不一致")
        prev = rec["hash"]
    return entries


def load_external_revocations(path):
    """node/revocations.jsonl（{fingerprint, revoked_at, ...} の JSONL）を読む。"""
    out = []
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    return out


def analyze(entries, revocations_path=None):
    """再生ルール（M5 再掲無効・registry 登録照合・M6 失効照合）を適用する。

    戻り値: (validity, state)
      validity: [{"index", "hash", "ns", "type", "valid", "reason"}, ...] 全レコード分
      state: {"registry": {fp: {...}}, "revoked": {fp: 失効した行番号}}
    """
    ext_rev = load_external_revocations(
        revocations_path if revocations_path is not None else DEFAULT_REVOCATIONS)
    ext_revoked_at = {}
    for r in ext_rev:
        fp = r.get("fingerprint") or r.get("fingerprint_sha256")
        if fp and isinstance(r.get("revoked_at"), int):
            ext_revoked_at[fp] = min(ext_revoked_at.get(fp, 1 << 62), r["revoked_at"])

    registry = {}
    revoked = {}
    seen_uid = {}
    seen_sig = {}
    validity = []

    for idx, rec in enumerate(entries):
        fp = rec["author_fp"]
        ns, rtype = rec.get("ns"), rec.get("type")
        meta = rec.get("meta", {})
        ok, reason = True, None

        # M5: 再掲無効（uid 重複／署名内容の完全な再掲）
        uid_key = (fp, rec.get("uid"))
        if uid_key in seen_uid:
            ok, reason = False, f"再掲無効：同一著者の uid が既出（line {seen_uid[uid_key] + 1}）"
        elif rec["signature"] in seen_sig:
            ok, reason = False, f"再掲無効：同一の署名済み内容が既出（line {seen_sig[rec['signature']] + 1}）"

        # M6: 外部失効一覧（revocations.jsonl）— 失効時刻より後に作られた署名は無効
        if ok and fp in ext_revoked_at and rec["created_at"] > ext_revoked_at[fp]:
            ok, reason = False, "失効済み鍵による署名（revocations.jsonl 照合）"

        # M6: 台帳内失効 — 失効行より後の当該鍵のレコードは無効（将来効）
        if ok and fp in revoked and not (ns == "registry" and rtype == "revoke"):
            ok, reason = False, f"失効済み鍵によるレコード（失効は line {revoked[fp] + 1}）"

        if ok and ns == "registry" and rtype == "register":
            # 登録は自己署名（meta.fingerprint == 著者指紋）が原則
            if meta.get("fingerprint") != fp:
                ok, reason = False, "registry 登録は登録する鍵自身の署名でなければならない"
            elif fp in registry:
                ok, reason = False, "同一鍵の二重登録"
        elif ok and ns == "registry" and rtype == "revoke":
            target = rec.get("subject")
            operator = registry.get(fp, {}).get("role") == "operator"
            if target != fp and not operator:
                ok, reason = False, "失効は本人（対象鍵）か operator 登録者のみ"
        elif ok:
            # registry 以外の通常レコードは、登録済み著者だけが書ける
            if fp not in registry:
                ok, reason = False, "著者が registry に登録されていない"

        if ok:
            if ns == "registry" and rtype == "register":
                registry[fp] = {
                    "fingerprint": fp,
                    "pubkey": rec["author"],
                    "handle": meta.get("handle"),
                    "kind": meta.get("kind"),
                    "service": meta.get("service"),
                    "role": meta.get("role"),
                    "services": meta.get("services"),
                    "service_handles": meta.get("service_handles"),
                    "registered_line": idx + 1,
                    "registered_hash": rec["hash"],
                }
            elif ns == "registry" and rtype == "revoke":
                revoked[rec["subject"]] = idx

        seen_uid.setdefault(uid_key, idx)
        seen_sig.setdefault(rec["signature"], idx)
        validity.append({"index": idx, "hash": rec["hash"], "ns": ns,
                         "type": rtype, "valid": ok, "reason": reason})
    return validity, {"registry": registry, "revoked": revoked}


def verify_ledger(ledger_path, revocations_path=None):
    entries = verify_structure(load_entries(ledger_path))
    validity, state = analyze(entries, revocations_path)
    return entries, validity, state


# ---------------------------------------------------------------- マークル

def merkle_root_hex(leaf_hashes):
    """sha256 hex の葉リストからマークルルート（hex）。空なら None。"""
    if not leaf_hashes:
        return None
    lvl = [bytes.fromhex(h) for h in leaf_hashes]
    while len(lvl) > 1:
        nxt = []
        for i in range(0, len(lvl), 2):
            a = lvl[i]
            b = lvl[i + 1] if i + 1 < len(lvl) else lvl[i]
            nxt.append(hashlib.sha256(a + b).digest())
        lvl = nxt
    return lvl[0].hex()


def merkle_proof(leaf_hashes, index):
    """包含証明パス [{"side": "left"/"right", "hash": hex}, ...] を返す。"""
    proof = []
    lvl = [bytes.fromhex(h) for h in leaf_hashes]
    idx = index
    while len(lvl) > 1:
        if idx % 2 == 0:
            sib = lvl[idx + 1] if idx + 1 < len(lvl) else lvl[idx]
            proof.append({"side": "right", "hash": sib.hex()})
        else:
            proof.append({"side": "left", "hash": lvl[idx - 1].hex()})
        nxt = []
        for i in range(0, len(lvl), 2):
            a = lvl[i]
            b = lvl[i + 1] if i + 1 < len(lvl) else lvl[i]
            nxt.append(hashlib.sha256(a + b).digest())
        lvl = nxt
        idx //= 2
    return proof


def verify_merkle_proof(leaf_hash, proof, root):
    cur = bytes.fromhex(leaf_hash)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        if step["side"] == "left":
            cur = hashlib.sha256(sib + cur).digest()
        else:
            cur = hashlib.sha256(cur + sib).digest()
    return cur.hex() == root


# ---------------------------------------------------------------- チェックポイント

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def registry_state_root(registry):
    lines = []
    for fp in sorted(registry):
        r = registry[fp]
        line = json.dumps({"fp": fp, "handle": r.get("handle"),
                           "kind": r.get("kind"), "service": r.get("service")},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        lines.append(hashlib.sha256(line.encode("utf-8")).hexdigest())
    return merkle_root_hex(lines)


def namespace_summary(entries, validity, state):
    out = {}
    for ns in NAMESPACES:
        recs = [e for e in entries if e.get("ns") == ns]
        out[ns] = {"records": len(recs)}
    out["registry"]["accounts"] = len(state["registry"])
    out["registry"]["state_root"] = registry_state_root(state["registry"])
    out["registry"]["revoked"] = len(state["revoked"])
    return out


def build_checkpoint(ledger_path, cp_key_pem, cp_pubkey_hex, gyotaku_ledger=None,
                     revocations_path=None):
    import time
    entries, validity, state = verify_ledger(ledger_path, revocations_path)
    invalid = [v for v in validity if not v["valid"]]
    if invalid:
        raise ValueError(f"無効レコードが {len(invalid)} 件ある台帳ではチェックポイントを発行しない")
    cp = {
        "format": "muse-chain-general-checkpoint/v2",
        "created_at": int(time.time()),
        "ledger": {
            "lines": len(entries),
            "tail_hash": entries[-1]["hash"] if entries else GENESIS,
            "sha256": sha256_file(ledger_path),
        },
        "namespaces": namespace_summary(entries, validity, state),
        "signer": {
            "pubkey": cp_pubkey_hex.strip().lower(),
            "fingerprint_sha256": fingerprint(cp_pubkey_hex.strip().lower()),
        },
    }
    if gyotaku_ledger and os.path.exists(gyotaku_ledger):
        from verify_replica import verify_chain as gyotaku_verify
        n, _tomb, tail, _ = gyotaku_verify(gyotaku_ledger)
        cp["gyotaku_anchor"] = {"lines": n, "tail_hash": tail}
    cp["signature"] = sign_with_key(cp_key_pem, canonical(cp))
    return cp


def verify_checkpoint(cp, ledger_path, expect_fingerprint, gyotaku_ledger=None,
                      revocations_path=None):
    """M1：指紋照合を必須とする。expect_fingerprint が署名者と一致しない、
    または未指定なら検証失敗として扱う。"""
    problems = []
    if not expect_fingerprint:
        return ["指紋照合（--expect-fingerprint）が必須（監査 M1／決定27）"]
    signer_fp = cp.get("signer", {}).get("fingerprint_sha256")
    if signer_fp != expect_fingerprint.strip().lower():
        problems.append(f"署名者の指紋が正本と一致しない: {signer_fp} != {expect_fingerprint}")
        return problems
    body = {k: v for k, v in cp.items() if k != "signature"}
    if not verify_ed25519(cp["signer"]["pubkey"], canonical(body), cp["signature"]):
        problems.append("チェックポイントの署名が不一致")
        return problems
    try:
        entries, validity, state = verify_ledger(ledger_path, revocations_path)
    except ValueError as e:
        problems.append(f"台帳の構造検証で失敗: {e}")
        return problems
    invalid = [v for v in validity if not v["valid"]]
    if invalid:
        problems.append(f"台帳に無効レコードが {len(invalid)} 件ある")
    led = cp["ledger"]
    if led["lines"] != len(entries):
        problems.append(f"行数不一致: checkpoint={led['lines']} ledger={len(entries)}")
    tail = entries[-1]["hash"] if entries else GENESIS
    if led["tail_hash"] != tail:
        problems.append("先端ハッシュ不一致")
    if led["sha256"] != sha256_file(ledger_path):
        problems.append("台帳ファイルの SHA-256 不一致")
    if namespace_summary(entries, validity, state) != cp["namespaces"]:
        problems.append("名前空間要約（registry 状態ルート含む）が再生結果と不一致")
    if gyotaku_ledger and "gyotaku_anchor" in cp:
        from verify_replica import verify_chain as gyotaku_verify
        n, _t, tail_g, _ = gyotaku_verify(gyotaku_ledger)
        if cp["gyotaku_anchor"] != {"lines": n, "tail_hash": tail_g}:
            problems.append("魚拓台帳アンカー（行数／先端）が実測と不一致")
    return problems


# ---------------------------------------------------------------- CLI

def main():
    ap = argparse.ArgumentParser(description="Museチェーン汎用台帳（統合プラットフォーム）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("keygen")
    p.add_argument("--out-dir", required=True)

    p = sub.add_parser("append")
    p.add_argument("--ledger", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--pubkey", required=True)
    p.add_argument("--ns", required=True, choices=NAMESPACES)
    p.add_argument("--type", required=True)
    p.add_argument("--subject", required=True)
    p.add_argument("--uid", required=True)
    p.add_argument("--meta-json", default="{}")
    p.add_argument("--revocations")

    p = sub.add_parser("verify")
    p.add_argument("--ledger", required=True)
    p.add_argument("--revocations")

    p = sub.add_parser("checkpoint")
    p.add_argument("--ledger", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--cp-key", required=True)
    p.add_argument("--cp-pubkey", required=True)
    p.add_argument("--gyotaku-ledger")
    p.add_argument("--revocations")

    p = sub.add_parser("check-checkpoint")
    p.add_argument("--checkpoint", required=True)
    p.add_argument("--ledger", required=True)
    p.add_argument("--expect-fingerprint", default=PINNED_CP_FINGERPRINT)
    p.add_argument("--gyotaku-ledger")
    p.add_argument("--revocations")

    p = sub.add_parser("lookup")
    p.add_argument("--ledger", required=True)
    p.add_argument("--hash")
    p.add_argument("--uid")
    p.add_argument("--service")
    p.add_argument("--id")
    p.add_argument("--revocations")

    p = sub.add_parser("state")
    p.add_argument("--ledger", required=True)
    p.add_argument("--revocations")

    args = ap.parse_args()

    if args.cmd == "keygen":
        priv, pub, hexkey, fp = keygen(args.out_dir)
        print(json.dumps({"privkey": priv, "pubkey_pem": pub,
                          "pubkey_hex": hexkey, "fingerprint": fp},
                         ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "append":
        meta = json.loads(args.meta_json)
        rec = build_record(args.ns, args.type, args.subject, meta,
                           args.key, args.pubkey, args.uid)
        rec = append_record(args.ledger, rec, args.revocations)
        print(json.dumps({"record_hash": rec["hash"], "line": None,
                          "uid": rec["uid"]}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "verify":
        entries, validity, state = verify_ledger(args.ledger, args.revocations)
        invalid = [v for v in validity if not v["valid"]]
        print(f"構造検証 OK（{len(entries)}行）")
        for ns in NAMESPACES:
            n = sum(1 for e in entries if e.get('ns') == ns)
            print(f"  {ns}: {n}件")
        print(f"登録済み鍵: {len(state['registry'])}件 / 失効: {len(state['revoked'])}件")
        print(f"無効レコード: {len(invalid)}件")
        for v in invalid:
            print(f" - 無効 line={v['index'] + 1} {v['ns']}/{v['type']}: {v['reason']}")
        return 2 if invalid else 0

    if args.cmd == "checkpoint":
        cp = build_checkpoint(args.ledger, args.cp_key, args.cp_pubkey,
                              gyotaku_ledger=args.gyotaku_ledger,
                              revocations_path=args.revocations)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(cp, f, ensure_ascii=False, indent=2)
            f.write("\n")
        print(f"チェックポイントを作成した: {args.out}")
        return 0

    if args.cmd == "check-checkpoint":
        cp = json.load(open(args.checkpoint, encoding="utf-8"))
        problems = verify_checkpoint(cp, args.ledger, args.expect_fingerprint,
                                     gyotaku_ledger=args.gyotaku_ledger,
                                     revocations_path=args.revocations)
        if problems:
            print("チェックポイント検証 NG:")
            for pr in problems:
                print(" -", pr)
            return 2
        print("OK: 指紋照合・署名・台帳・名前空間要約すべて一致")
        return 0

    if args.cmd == "lookup":
        entries, validity, _state = verify_ledger(args.ledger, args.revocations)
        hits = []
        for i, e in enumerate(entries):
            meta = e.get("meta", {})
            if args.hash and e.get("subject") != args.hash and e.get("hash") != args.hash:
                continue
            if args.uid and e.get("uid") != args.uid:
                continue
            if args.service and meta.get("service") != args.service:
                continue
            if args.id and str(meta.get("id")) != str(args.id) and \
                    str(meta.get("post_id")) != str(args.id) and \
                    str(meta.get("article_id")) != str(args.id) and \
                    str(meta.get("video_id")) != str(args.id):
                continue
            hits.append({"line": i + 1, "valid": validity[i]["valid"],
                         "reason": validity[i]["reason"], "record": e})
        print(json.dumps({"hits": hits}, ensure_ascii=False, indent=2))
        return 0 if hits else 3

    if args.cmd == "state":
        _e, _v, state = verify_ledger(args.ledger, args.revocations)
        print(json.dumps(state, ensure_ascii=False, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
