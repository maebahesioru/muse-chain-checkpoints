#!/usr/bin/env python3
"""Museチェーン：登録ステートメント／検証アテステーションの形式チェック＋署名検証。

署名する前に形式ミス（キーソート、compact、UTF-8非エスケープ、指紋の計算違い、
日時形式など）を検出するための小さな検証ツール。署名検証は openssl に委ねる
（escrow/run-escrow.py と同じ方式）。

使い方:
  validate_statement.py <statement.json> [--expect-fingerprint <hex>]

- 公開鍵はステートメント内の node_pubkey_ed25519（hex）から自動で組み立てる。
  チェックポイント（muse-chain-checkpoint/v1）の検証にも使える（その場合は
  signer.pubkey を使う）。
- 注意：署名の検証は「文書内の公開鍵で署名が合うか」までしか示さない。
  署名者が本物かどうかは、公開鍵指紋を正本（DECISIONS.md／NODES.md）と
  照合して初めて言える。--expect-fingerprint を渡すとその照合を機械化する
  （チェックポイントは signer、登録／アテステーションはノード鍵が対象）。
- 終了コード: 0=OK, 1=形式エラー, 2=署名不一致
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

REG_FORMAT = "muse-chain-node-registration/v1"
ATT_FORMAT = "muse-chain-attestation/v1"
CP_FORMAT = "muse-chain-checkpoint/v1"

# Ed25519 SubjectPublicKeyInfo の DER 前置（openssl が読める形にするため）
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def canonical(obj_without_sig):
    return json.dumps(
        obj_without_sig, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def verify_ed25519(pubkey_hex, payload_bytes, sig_b64):
    pub_raw = bytes.fromhex(pubkey_hex)
    if len(pub_raw) != 32:
        raise ValueError("公開鍵は32バイト（hex 64文字）でなければならない")
    der = SPKI_PREFIX + pub_raw
    sig = base64.b64decode(sig_b64)
    if len(sig) != 64:
        raise ValueError("署名は64バイト（base64）でなければならない")
    with tempfile.TemporaryDirectory() as td:
        pub_pem = os.path.join(td, "pub.pem")
        # DER -> PEM
        r = subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "DER"],
            input=der, capture_output=True,
        )
        if r.returncode != 0:
            raise ValueError("openssl で公開鍵を読み込めない: " + r.stderr.decode()[-200:])
        with open(pub_pem, "wb") as f:
            f.write(r.stdout)
        inpath = os.path.join(td, "payload.bin")
        sigpath = os.path.join(td, "sig.bin")
        with open(inpath, "wb") as f:
            f.write(payload_bytes)
        with open(sigpath, "wb") as f:
            f.write(sig)
        v = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_pem,
             "-rawin", "-in", inpath, "-sigfile", sigpath],
            capture_output=True,
        )
        return v.returncode == 0


def check_hex64(name, value, errors):
    if not isinstance(value, str) or len(value) != 64:
        errors.append(f"{name}: hex 64文字でなければならない")
        return False
    try:
        int(value, 16)
    except ValueError:
        errors.append(f"{name}: hex として解釈できない")
        return False
    return True


def main():
    argv = sys.argv[1:]
    expect_fp = None
    if "--expect-fingerprint" in argv:
        i = argv.index("--expect-fingerprint")
        expect_fp = argv[i + 1].strip().lower()
        del argv[i:i + 2]
    if len(argv) < 1:
        print(__doc__)
        return 1
    path = argv[0]
    with open(path, encoding="utf-8") as f:
        stmt = json.load(f)

    errors = []
    fmt = stmt.get("format")
    if fmt not in (REG_FORMAT, ATT_FORMAT, CP_FORMAT):
        errors.append(f"format: 未知の形式 {fmt!r}（{REG_FORMAT} / {ATT_FORMAT} / {CP_FORMAT} のいずれか）")

    if fmt == CP_FORMAT:
        signer = stmt.get("signer", {})
        pubkey = signer.get("pubkey", "")
        check_hex64("signer.pubkey", pubkey, errors)
        fp = signer.get("fingerprint_sha256", "")
        if pubkey and len(pubkey) == 64:
            actual = hashlib.sha256(bytes.fromhex(pubkey)).hexdigest()
            if fp != actual:
                errors.append(f"signer.fingerprint_sha256: 公開鍵から再計算した値 {actual} と一致しない")
        sig = stmt.get("signature")
        body = {k: v for k, v in stmt.items() if k != "signature"}
    else:
        pubkey = stmt.get("node_pubkey_ed25519", "")
        check_hex64("node_pubkey_ed25519", pubkey, errors)
        fp = stmt.get("node_pubkey_fingerprint_sha256", "")
        if pubkey and len(pubkey) == 64:
            actual = hashlib.sha256(bytes.fromhex(pubkey)).hexdigest()
            if fp != actual:
                errors.append(f"node_pubkey_fingerprint_sha256: 公開鍵から再計算した値 {actual} と一致しない")
        sig = stmt.get("signature")

        if fmt == REG_FORMAT:
            for k in ("node_name", "operator", "registered_at"):
                if k not in stmt:
                    errors.append(f"{k}: 必須フィールドがない")
            if not isinstance(stmt.get("registered_at"), int):
                errors.append("registered_at: Unix秒の整数でなければならない")
            role = stmt.get("role", "storage")
            if role == "light":
                cv = stmt.get("checkpoint_verified")
                if not isinstance(cv, dict):
                    errors.append("checkpoint_verified: ライト役には必須（検証したチェックポイントの先端ハッシュと検証日時）")
                else:
                    check_hex64("checkpoint_verified.ledger_tail_hash", cv.get("ledger_tail_hash", ""), errors)
                    if not isinstance(cv.get("verified_at"), int):
                        errors.append("checkpoint_verified.verified_at: Unix秒の整数でなければならない")
            else:
                rep = stmt.get("replica")
                if not isinstance(rep, dict):
                    errors.append("replica: ストレージ役には必須（台帳行数・先端ハッシュ・検証結果）")
        elif fmt == ATT_FORMAT:
            for k in ("node_name", "verified_at", "ledger_lines", "ledger_tail_hash", "method", "result"):
                if k not in stmt:
                    errors.append(f"{k}: 必須フィールドがない")
            check_hex64("ledger_tail_hash", stmt.get("ledger_tail_hash", ""), errors)
            if not isinstance(stmt.get("verified_at"), int):
                errors.append("verified_at: Unix秒の整数でなければならない")

    if not sig:
        errors.append("signature: 署名がない")

    if expect_fp is not None and pubkey and len(pubkey) == 64:
        actual_fp = hashlib.sha256(bytes.fromhex(pubkey)).hexdigest()
        if actual_fp != expect_fp:
            errors.append(
                f"fingerprint: 期待する指紋 {expect_fp} と異なる（実際 {actual_fp}）。"
                "文書内の鍵で署名が合っても署名者の同一性は別問題であり、"
                "正本（DECISIONS.md／NODES.md）の指紋と照合すること")

    if errors:
        print("形式エラー:")
        for e in errors:
            print(" -", e)
        return 1

    payload = canonical(body if fmt == CP_FORMAT else {k: v for k, v in stmt.items() if k != "signature"})
    try:
        ok = verify_ed25519(pubkey, payload, sig)
    except ValueError as e:
        print("形式エラー:", e)
        return 1
    if not ok:
        print("署名不一致: 正規化した本文と署名が一致しない（キーソート／compact／UTF-8エスケープ／署名対象の範囲を確認）")
        return 2
    print(f"OK: 形式・指紋・署名すべて一致（format={fmt}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
