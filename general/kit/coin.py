#!/usr/bin/env python3
"""Museチェーン 汎用台帳：coin 名前空間の最小実装（DESIGN-GENERALIZATION.md §5）。

設計の要点（§5）：
- 通貨は `issue` レコードで定義し、通貨 ID は発行レコードのハッシュ
- 残高は台帳の派生状態。各ノードが coin レコードを台帳の順序どおりに
  再生（リプレイ）して計算する。権威ある残高表は別に置かない
- 二重支払いは「台帳の順序を唯一の直列化点にする」ことで防ぐ。
  残高不足の送金は台帳に残るが無効として残高に影響しない
- チェックポイントには通貨ごとの発行総量と残高表のマークルルートを含める

台帳形式は §2.2 の汎用レコード（v=2）。魚拓チェーン（v1）とは別の
genesis を持つ独立した1本の鎖であり、v1 には一切触れない。

【設計との差異（意図的に明記）】
§2.2 は signature の対象を「signature を除いた全体」とするが、§2.4 の
提出→順序付けの流れでは、書き手が署名する時点で prev／hash はまだ
決まっていない（prev は順序付け役が追記時に付ける）。そのため本実装では
著者署名の対象を「著者が決める内容フィールド（v／ns／type／subject／
meta／author／author_fp／created_at）」に限り、prev と hash は順序付け役が
付与し、hash は signature を含むレコード全体（hash 自身を除く）を覆う。
この差異は設計の批准待ちとして README にも明記する。

署名・検証は既存ツールと同じく openssl に委ね、正規化は
node/validate_statement.py の canonical() をそのまま使う。

使い方（詳細は README.md）:
  coin.py keygen --out-dir <dir>
  coin.py issue --ledger ledger.jsonl --key <秘密鍵.pem> --pubkey <hex> \
      --name "テストコイン" --ticker TST --total-supply 1000000 \
      --alloc <指紋>=<量> [--alloc ...]
  coin.py transfer --ledger ledger.jsonl --key <秘密鍵.pem> --pubkey <hex> \
      --currency <通貨ID> --to <相手の指紋> --amount 1000
  coin.py balances --ledger ledger.jsonl [--currency <通貨ID>]
  coin.py verify --ledger ledger.jsonl
  coin.py checkpoint --ledger ledger.jsonl --out checkpoint.json \
      --cp-key <チェックポイント署名鍵.pem> --cp-pubkey <hex> \
      [--gyotaku-ledger <魚拓台帳へのパス>]
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "node"))
from validate_statement import canonical, verify_ed25519  # noqa: E402

GENESIS = "0" * 64
RECORD_V = 2
NS_COIN = "coin"
CONTENT_FIELDS = ("v", "ns", "type", "subject", "meta", "author", "author_fp", "created_at")
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


# ---------------------------------------------------------------- 鍵まわり

def fingerprint(pubkey_hex):
    return hashlib.sha256(bytes.fromhex(pubkey_hex)).hexdigest()


def pubkey_hex_from_pem(pub_pem_path):
    r = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", pub_pem_path, "-outform", "DER"],
        capture_output=True)
    if r.returncode != 0:
        raise SystemExit("公開鍵を読み込めない: " + r.stderr.decode()[-200:])
    der = r.stdout
    if not der.startswith(SPKI_PREFIX) or len(der) != len(SPKI_PREFIX) + 32:
        raise SystemExit("Ed25519 の SPKI 形式でない公開鍵")
    return der[len(SPKI_PREFIX):].hex()


def keygen(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    priv = os.path.join(out_dir, "key.pem")
    pub = os.path.join(out_dir, "pub.pem")
    r = subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", priv],
                       capture_output=True)
    if r.returncode != 0:
        raise SystemExit("鍵生成に失敗: " + r.stderr.decode()[-200:])
    os.chmod(priv, 0o600)
    r = subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub],
                       capture_output=True)
    if r.returncode != 0:
        raise SystemExit("公開鍵の書き出しに失敗: " + r.stderr.decode()[-200:])
    hexkey = pubkey_hex_from_pem(pub)
    return priv, pub, hexkey, fingerprint(hexkey)


def sign_with_key(key_pem, payload_bytes):
    with tempfile.TemporaryDirectory() as td:
        inpath = os.path.join(td, "p.bin")
        with open(inpath, "wb") as f:
            f.write(payload_bytes)
        r = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", key_pem, "-rawin", "-in", inpath],
            capture_output=True)
        if r.returncode != 0:
            raise SystemExit("署名に失敗: " + r.stderr.decode()[-300:])
        return base64.b64encode(r.stdout).decode()


# ---------------------------------------------------------------- レコード

def build_record(ns, rtype, subject, meta, key_pem, pubkey_hex, created_at=None):
    """著者が決める内容を作り、著者鍵で署名したレコード（prev/hash は未付与）。"""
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
    }
    rec["signature"] = sign_with_key(key_pem, canonical(content_of(rec)))
    return rec


def content_of(rec):
    return {k: rec[k] for k in CONTENT_FIELDS}


def record_hash(rec):
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


def append_record(ledger_path, rec):
    """順序付け役の追記：prev を付け、hash を計算して1行追記する。"""
    entries = load_entries(ledger_path) if os.path.exists(ledger_path) else []
    prev = entries[-1]["hash"] if entries else GENESIS
    rec = dict(rec)
    rec["prev"] = prev
    rec["hash"] = record_hash(rec)
    with open(ledger_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def load_entries(ledger_path):
    entries = []
    with open(ledger_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def verify_chain(ledger_path):
    """共通ルール検証：連結・hash・指紋・著者署名。問題があれば例外。"""
    entries = load_entries(ledger_path)
    prev = GENESIS
    for i, rec in enumerate(entries):
        if rec.get("v") != RECORD_V:
            raise ValueError(f"line {i + 1}: v が {RECORD_V} でない")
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


# ---------------------------------------------------------------- coin 再生

def _is_pos_int(x):
    return isinstance(x, int) and not isinstance(x, bool) and x > 0


def replay_coin(entries):
    """coin 名前空間を台帳順に再生し、残高と各レコードの有効性を返す。

    戻り値: {
      "currencies": {通貨ID: {name, ticker, decimals, rule, issuer_fp,
                              total_supply, minted_total, burned_total}},
      "balances": {通貨ID: {指紋: 残高}},
      "validity": [{"index": 台帳内の位置, "hash": ..., "valid": bool,
                    "reason": 無効理由 or None}, ...]  # coin レコード分のみ
    }
    無効なレコードは台帳に残るが残高に影響しない（§2.3／§5.3）。
    """
    currencies = {}
    balances = {}
    validity = []

    def bal(cid, fp):
        return balances.get(cid, {}).get(fp, 0)

    def add(cid, fp, delta):
        balances.setdefault(cid, {})
        balances[cid][fp] = balances[cid].get(fp, 0) + delta

    for idx, rec in enumerate(entries):
        if rec.get("ns") != NS_COIN:
            continue
        meta = rec.get("meta", {})
        rtype = rec.get("type")
        ok, reason = True, None

        if rtype == "issue":
            cid = rec["hash"]
            rule = meta.get("supply_rule")
            allocs = meta.get("allocations", {})
            if cid in currencies:
                ok, reason = False, "通貨IDが既存と重複"
            elif rule not in ("fixed", "mintable"):
                ok, reason = False, "supply_rule が fixed / mintable のどちらでもない"
            elif not isinstance(meta.get("total_supply"), int) or meta["total_supply"] <= 0:
                ok, reason = False, "total_supply が正の整数でない"
            elif not all(_is_pos_int(v) for v in allocs.values()):
                ok, reason = False, "初期配分に正の整数でない量がある"
            elif rule == "fixed" and sum(allocs.values()) != meta["total_supply"]:
                ok, reason = False, "固定総量型で初期配分の合計が総量と一致しない"
            elif rule == "mintable" and sum(allocs.values()) > meta["total_supply"]:
                ok, reason = False, "初期配分の合計が総量（上限）を超える"
            if ok:
                currencies[cid] = {
                    "name": meta.get("name"),
                    "ticker": meta.get("ticker"),
                    "decimals": meta.get("decimals", 0),
                    "rule": rule,
                    "issuer_fp": rec["author_fp"],
                    "total_supply": meta["total_supply"],
                    "minted_total": sum(allocs.values()),
                    "burned_total": 0,
                }
                for fp, amt in allocs.items():
                    add(cid, fp, amt)

        elif rtype == "mint":
            cid = meta.get("currency")
            cur = currencies.get(cid)
            allocs = meta.get("allocations", {})
            if cur is None:
                ok, reason = False, "通貨が存在しない"
            elif cur["rule"] != "mintable":
                ok, reason = False, "固定総量型に追加発行はない"
            elif rec["author_fp"] != cur["issuer_fp"]:
                ok, reason = False, "追加発行は発行者だけができる"
            elif not all(_is_pos_int(v) for v in allocs.values()):
                ok, reason = False, "配分に正の整数でない量がある"
            elif cur["minted_total"] + sum(allocs.values()) > cur["total_supply"]:
                ok, reason = False, "総量（上限）を超える追加発行"
            if ok:
                cur["minted_total"] += sum(allocs.values())
                for fp, amt in allocs.items():
                    add(cid, fp, amt)

        elif rtype == "transfer":
            cid = meta.get("currency")
            cur = currencies.get(cid)
            frm, to, amt = meta.get("from"), meta.get("to"), meta.get("amount")
            if cur is None:
                ok, reason = False, "通貨が存在しない"
            elif rec["author_fp"] != frm:
                ok, reason = False, "送金は送り手本人の署名でなければならない"
            elif not _is_pos_int(amt):
                ok, reason = False, "amount が正の整数でない"
            elif not isinstance(to, str) or len(to) != 64:
                ok, reason = False, "to が指紋（hex 64文字）でない"
            elif bal(cid, frm) < amt:
                ok, reason = False, "残高不足（二重支払い・過大送金は台帳順序で無効）"
            if ok:
                add(cid, frm, -amt)
                add(cid, to, amt)

        elif rtype == "burn":
            cid = meta.get("currency")
            cur = currencies.get(cid)
            amt = meta.get("amount")
            if cur is None:
                ok, reason = False, "通貨が存在しない"
            elif not _is_pos_int(amt):
                ok, reason = False, "amount が正の整数でない"
            elif bal(cid, rec["author_fp"]) < amt:
                ok, reason = False, "残高不足"
            if ok:
                add(cid, rec["author_fp"], -amt)
                cur["burned_total"] += amt

        else:
            ok, reason = False, f"未知の type: {rtype}"

        validity.append({"index": idx, "hash": rec["hash"], "type": rtype,
                         "valid": ok, "reason": reason})
    return {"currencies": currencies, "balances": balances, "validity": validity}


def balances_merkle_root(balances_for_currency):
    """1通貨分の残高表（{指紋: 残高}）のマークルルート。verify_replica と同じ型。"""
    leaves = []
    for fp in sorted(balances_for_currency):
        amt = balances_for_currency[fp]
        if amt == 0:
            continue
        line = json.dumps({"account": fp, "amount": amt},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        leaves.append(hashlib.sha256(line.encode("utf-8")).digest())
    if not leaves:
        return None
    lvl = leaves
    while len(lvl) > 1:
        nxt = []
        for i in range(0, len(lvl), 2):
            a = lvl[i]
            b = lvl[i + 1] if i + 1 < len(lvl) else lvl[i]
            nxt.append(hashlib.sha256(a + b).digest())
        lvl = nxt
    return lvl[0].hex()


def coin_state_summary(state):
    """チェックポイント用の coin 状態要約（§5.5）。"""
    out = {}
    for cid, cur in state["currencies"].items():
        out[cid] = {
            "name": cur["name"],
            "ticker": cur["ticker"],
            "total_supply": cur["total_supply"],
            "minted_total": cur["minted_total"],
            "burned_total": cur["burned_total"],
            "balances_merkle_root": balances_merkle_root(state["balances"].get(cid, {})),
        }
    return out


# ---------------------------------------------------------------- チェックポイント

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_checkpoint(ledger_path, cp_key_pem, cp_pubkey_hex, gyotaku_ledger=None):
    entries = verify_chain(ledger_path)
    state = replay_coin(entries)
    cp = {
        "format": "muse-chain-general-checkpoint/v1",
        "created_at": int(time.time()),
        "ledger": {
            "lines": len(entries),
            "tail_hash": entries[-1]["hash"] if entries else GENESIS,
            "sha256": sha256_file(ledger_path),
        },
        "namespaces": {
            "coin": {
                "records": sum(1 for e in entries if e.get("ns") == NS_COIN),
                "currencies": coin_state_summary(state),
            }
        },
        "signer": {
            "pubkey": cp_pubkey_hex.strip().lower(),
            "fingerprint_sha256": fingerprint(cp_pubkey_hex.strip().lower()),
        },
    }
    if gyotaku_ledger and os.path.exists(gyotaku_ledger):
        # §3：汎用側チェックポイントに魚拓台帳の先端を含めて相互アンカーする
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "node"))
        from verify_replica import verify_chain as gyotaku_verify
        n, _tomb, tail, _ = gyotaku_verify(gyotaku_ledger)
        cp["gyotaku_anchor"] = {"lines": n, "tail_hash": tail}
    cp["signature"] = sign_with_key(cp_key_pem, canonical(cp))
    return cp


def verify_checkpoint(cp, ledger_path):
    """チェックポイントの署名と、台帳再生結果との一致を検証する。"""
    body = {k: v for k, v in cp.items() if k != "signature"}
    if not verify_ed25519(cp["signer"]["pubkey"], canonical(body), cp["signature"]):
        return ["チェックポイントの署名が不一致"]
    problems = []
    entries = verify_chain(ledger_path)
    led = cp["ledger"]
    if led["lines"] != len(entries):
        problems.append(f"行数不一致: checkpoint={led['lines']} ledger={len(entries)}")
    tail = entries[-1]["hash"] if entries else GENESIS
    if led["tail_hash"] != tail:
        problems.append("先端ハッシュ不一致")
    if led["sha256"] != sha256_file(ledger_path):
        problems.append("台帳ファイルの SHA-256 不一致")
    state = replay_coin(entries)
    summary = coin_state_summary(state)
    if summary != cp["namespaces"]["coin"]["currencies"]:
        problems.append("coin 状態要約（総量／残高マークルルート）が再生結果と不一致")
    return problems


# ---------------------------------------------------------------- CLI

def _parse_allocs(items):
    allocs = {}
    for it in items or []:
        fp, _, amt = it.partition("=")
        allocs[fp.strip()] = int(amt)
    return allocs


def main():
    ap = argparse.ArgumentParser(description="Museチェーン汎用台帳 coin 名前空間")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("keygen")
    p.add_argument("--out-dir", required=True)

    for name in ("issue", "mint", "transfer", "burn"):
        p = sub.add_parser(name)
        p.add_argument("--ledger", required=True)
        p.add_argument("--key", required=True)
        p.add_argument("--pubkey", required=True)
    p_issue = sub.choices["issue"]
    p_issue.add_argument("--name", required=True)
    p_issue.add_argument("--ticker", required=True)
    p_issue.add_argument("--decimals", type=int, default=0)
    p_issue.add_argument("--supply-rule", choices=("fixed", "mintable"), default="fixed")
    p_issue.add_argument("--total-supply", type=int, required=True)
    p_issue.add_argument("--alloc", action="append", default=[])
    p_mint = sub.choices["mint"]
    p_mint.add_argument("--currency", required=True)
    p_mint.add_argument("--alloc", action="append", default=[])
    p_tr = sub.choices["transfer"]
    p_tr.add_argument("--currency", required=True)
    p_tr.add_argument("--to", required=True)
    p_tr.add_argument("--amount", type=int, required=True)
    p_bn = sub.choices["burn"]
    p_bn.add_argument("--currency", required=True)
    p_bn.add_argument("--amount", type=int, required=True)

    p = sub.add_parser("balances")
    p.add_argument("--ledger", required=True)
    p.add_argument("--currency")

    p = sub.add_parser("verify")
    p.add_argument("--ledger", required=True)

    p = sub.add_parser("checkpoint")
    p.add_argument("--ledger", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--cp-key", required=True)
    p.add_argument("--cp-pubkey", required=True)
    p.add_argument("--gyotaku-ledger")

    p = sub.add_parser("check-checkpoint")
    p.add_argument("--checkpoint", required=True)
    p.add_argument("--ledger", required=True)

    args = ap.parse_args()

    if args.cmd == "keygen":
        priv, pub, hexkey, fp = keygen(args.out_dir)
        print(json.dumps({"privkey": priv, "pubkey_pem": pub,
                          "pubkey_hex": hexkey, "fingerprint": fp},
                         ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "issue":
        meta = {
            "name": args.name,
            "ticker": args.ticker,
            "decimals": args.decimals,
            "supply_rule": args.supply_rule,
            "total_supply": args.total_supply,
            "allocations": _parse_allocs(args.alloc),
        }
        subject = hashlib.sha256(canonical(
            {"name": args.name, "ticker": args.ticker})).hexdigest()
        rec = build_record(NS_COIN, "issue", subject, meta, args.key, args.pubkey)
        rec = append_record(args.ledger, rec)
        print(json.dumps({"currency_id": rec["hash"], "record_hash": rec["hash"],
                          "ticker": args.ticker, "total_supply": args.total_supply},
                         ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "mint":
        meta = {"currency": args.currency, "allocations": _parse_allocs(args.alloc)}
        rec = build_record(NS_COIN, "mint", args.currency, meta, args.key, args.pubkey)
        rec = append_record(args.ledger, rec)
        print(json.dumps({"record_hash": rec["hash"]}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "transfer":
        author_fp = fingerprint(args.pubkey.strip().lower())
        meta = {"currency": args.currency, "from": author_fp,
                "to": args.to.strip(), "amount": args.amount}
        rec = build_record(NS_COIN, "transfer", args.currency, meta, args.key, args.pubkey)
        rec = append_record(args.ledger, rec)
        print(json.dumps({"record_hash": rec["hash"]}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "burn":
        meta = {"currency": args.currency, "amount": args.amount}
        rec = build_record(NS_COIN, "burn", args.currency, meta, args.key, args.pubkey)
        rec = append_record(args.ledger, rec)
        print(json.dumps({"record_hash": rec["hash"]}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "balances":
        entries = verify_chain(args.ledger)
        state = replay_coin(entries)
        out = {"currencies": state["currencies"], "balances": state["balances"],
               "validity": state["validity"]}
        if args.currency:
            out = {"currency": state["currencies"].get(args.currency),
                   "balances": state["balances"].get(args.currency, {}),
                   "validity": state["validity"]}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "verify":
        entries = verify_chain(args.ledger)
        state = replay_coin(entries)
        invalid = [v for v in state["validity"] if not v["valid"]]
        print(f"OK: チェーン・署名すべて一致（{len(entries)}行）")
        print(f"coin通貨: {len(state['currencies'])}件 / 無効レコード: {len(invalid)}件")
        for v in invalid:
            print(f" - 無効 index={v['index']} type={v['type']}: {v['reason']}")
        return 0

    if args.cmd == "checkpoint":
        cp = build_checkpoint(args.ledger, args.cp_key, args.cp_pubkey,
                              gyotaku_ledger=args.gyotaku_ledger)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(cp, f, ensure_ascii=False, indent=2)
            f.write("\n")
        print(f"チェックポイントを作成した: {args.out}")
        return 0

    if args.cmd == "check-checkpoint":
        cp = json.load(open(args.checkpoint, encoding="utf-8"))
        problems = verify_checkpoint(cp, args.ledger)
        if problems:
            print("チェックポイントと台帳が一致しない:")
            for pr in problems:
                print(" -", pr)
            return 2
        print("OK: チェックポイントの署名・台帳・残高ルートすべて一致")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
