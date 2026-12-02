#!/usr/bin/env python3
"""限次引文许可交付物的独立核验程序。

设计原则与主工程的 verify_independent.py 一致：
  * 不 import 合作社任何私有库，只信任本目录 trust/anchors.json 列出的公钥；
  * 签名用系统 openssl 复核 Ed25519；
  * 重算全部指纹与绑定关系，检出任何未重签的字节篡改；
  * 旧 v1 包必须由 legacy_only 公钥签发，新 v2 文书不得出现旧钥匙。

用法：
  python3 verify_quota.py [deliverables/quota]
  python3 verify_quota.py <dir> --json
"""
from __future__ import annotations

import argparse
import base64
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA_V2 = "excerpt-license-envelope/2"
SCHEMA_V1 = "archive-coop-envelope/1"
EXPECTED_ORDER = ["1-owner-materials", "2-transcription", "3-clerk-seal"]


def canonical_bytes(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def csha(obj) -> str:
    import hashlib
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def openssl_verify(data: dict, signature_b64: str, pub_path: Path) -> tuple[bool, str]:
    exe = shutil.which("openssl")
    if not exe:
        return False, "openssl not found"
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:  # noqa: BLE001
        return False, f"bad base64 signature: {exc}"
    with tempfile.TemporaryDirectory() as td:
        d, s = Path(td) / "data", Path(td) / "sig"
        d.write_bytes(canonical_bytes(data))
        s.write_bytes(sig)
        proc = subprocess.run(
            [exe, "pkeyutl", "-verify", "-pubin", "-inkey", pub_path,
             "-rawin", "-in", d, "-sigfile", s],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode == 0:
            return True, "ok"
        return False, (proc.stderr or proc.stdout).decode(errors="replace").strip()


class IndependentVerifier:
    def __init__(self, root: Path):
        self.root = root
        self.anchors = json.loads((root / "trust" / "anchors.json").read_text("utf-8"))
        self.findings: list[dict] = []

    def record(self, name: str, ok: bool, detail: str = "") -> None:
        self.findings.append({"name": name, "ok": ok, "detail": detail})

    def pub_for(self, key_id: str) -> Path | None:
        meta = self.anchors.get(key_id)
        if meta is None:
            return None
        return self.root / "trust" / meta["public_key"]

    def verify_envelope(self, label: str, env: dict) -> bool:
        key_id = env.get("key_id", "")
        pub = self.pub_for(key_id)
        if pub is None or not pub.exists():
            self.record(f"{label}:信任锚", False, f"未知 key_id {key_id}")
            return False
        ok, detail = openssl_verify(env.get("data", {}),
                                    env.get("signature_b64", ""), pub)
        if not ok:
            self.record(f"{label}:Ed25519", False, detail)
            return False
        schema = env.get("schema")
        anchor = self.anchors[key_id]
        if schema == SCHEMA_V1:
            ok = bool(anchor.get("legacy_only"))
            self.record(f"{label}:旧钥匙仅限v1旧包", ok,
                        "" if ok else f"{key_id} 不是 legacy_only 锚点")
            return ok
        if schema != SCHEMA_V2:
            self.record(f"{label}:schema", False, str(schema))
            return False
        if anchor.get("legacy_only"):
            self.record(f"{label}:旧钥匙禁签v2", False, key_id)
            return False
        role_ok = env.get("signing_role") == anchor.get("role")
        self.record(f"{label}:角色与锚点一致", role_ok,
                    f"{env.get('signing_role')} vs {anchor.get('role')}")
        return role_ok

    def verify_package(self, rel_path: str, *, expect_fail: bool = False) -> bool:
        pkg = json.loads((self.root / rel_path).read_text("utf-8"))
        label = Path(rel_path).name
        envelopes = pkg.get("envelopes", {})
        order = pkg.get("sealing_order", list(envelopes))
        env_ok = all(self.verify_envelope(f"{label}/{name}", env)
                     for name, env in envelopes.items())
        problems: list[str] = []
        is_legacy = any(e.get("schema") == SCHEMA_V1 for e in envelopes.values())
        if not is_legacy and order[:3] != EXPECTED_ORDER:
            problems.append(f"封签次序错误: {order}")
        # 明文与信封所签内容逐字节比对
        owner_data = envelopes.get("1-owner-materials", {}).get("data")
        if owner_data is not None:
            rebuilt_owner = {
                "package_id": pkg["package_id"],
                "fragments": pkg["fragments"],
                "clauses": pkg["clauses"],
            }
            if csha(rebuilt_owner) != csha(owner_data):
                problems.append("档主信封内容与明文不一致（篡改）")
        scribe_data = envelopes.get("2-transcription", {}).get("data")
        if scribe_data is not None:
            rebuilt_scribe = {"package_id": pkg["package_id"], "pages": pkg["pages"]}
            if csha(rebuilt_scribe) != csha(scribe_data):
                problems.append("转录人信封内容与明文不一致（篡改）")
        # 绑定：条目指纹必须真实存在且落在条款获准清单内（不看标题）
        fps = {csha({"fragment_id": f["fragment_id"], "text": f["text"]})
               for f in pkg["fragments"]}
        clauses = {c["clause_id"]: c for c in pkg["clauses"]}
        for page in pkg["pages"]:
            for entry in page["entries"]:
                if entry["original_fingerprint"] not in fps:
                    problems.append(f"{page['page_id']}#{entry['entry_no']}: 指纹无原版")
                clause = clauses.get(entry["source_clause_id"])
                if clause is None:
                    problems.append(f"{page['page_id']}: 条款不存在")
                elif entry["original_fingerprint"] not in clause["fragment_fingerprints"]:
                    problems.append(
                        f"{page['page_id']}#{entry['entry_no']}: 越出条款获准清单")
        binding_ok = not problems
        if expect_fail:
            # 负面用例：检出问题才是正确行为，记为 PASS 并附检出原因
            self.record(f"{label}:成功检出问题", not binding_ok,
                        "; ".join(problems[:3]))
            return env_ok and not binding_ok
        self.record(f"{label}:绑定与防篡改", binding_ok, "; ".join(problems[:3]))
        overall = env_ok and binding_ok
        self.record(f"{label}:整体通过", overall)
        return overall

    def verify_registry(self) -> bool:
        env = json.loads((self.root / "identity" / "registry.json").read_text("utf-8"))
        ok = self.verify_envelope("身份对照登记处", env)
        links = env["data"]["links"]
        jia_yi = {l["private_id"] for l in links
                  if l["local_reader_id"] in ("reader-jia", "reader-yi")}
        ok2 = jia_yi == {"PRIV-JIAYI"}
        self.record("身份对照: 甲乙同一私有身份", ok2, str(sorted(jia_yi)))
        bing = {l["private_id"] for l in links if l["local_reader_id"] == "reader-bing"}
        ok3 = bing == {"PRIV-BING"} and bing.isdisjoint(jia_yi)
        self.record("身份对照: 丙为另一位", ok3)
        return ok and ok2 and ok3

    def verify_receipts(self) -> bool:
        ok_all = True
        for rel in ("receipts/jia-first-receipt.json",
                    "receipts/yi-offline-renewal.json"):
            path = self.root / rel
            if not path.exists():
                self.record(rel, False, "缺失")
                ok_all = False
                continue
            env = json.loads(path.read_text("utf-8"))
            ok_all = self.verify_envelope(Path(rel).name, env) and ok_all
        return ok_all

    def verify_negative_cases(self) -> bool:
        # 篡改包必须整体失败
        tamper_ok = self.verify_package(
            "packages/PKG-TAMPERED-NEGATIVE.json", expect_fail=True)
        # 运行报告中全部检查必须 PASS
        report = json.loads((self.root / "RUN-REPORT.json").read_text("utf-8"))
        failed = [c for c in report["checks"] if not c["ok"]]
        self.record("RUN-REPORT 全部检查通过", not failed,
                    f"{report['summary']['passed']}/{report['summary']['total']}")
        return tamper_ok and not failed

    def run(self) -> bool:
        results = [
            self.verify_package("packages/PKG-MAIN-2026.json"),
            self.verify_package("packages/PKG-LEGACY-2023.json"),
            self.verify_registry(),
            self.verify_receipts(),
            self.verify_negative_cases(),
        ]
        return all(results)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", nargs="?",
                    default=str(Path(__file__).resolve().parent / "quota"))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    verifier = IndependentVerifier(Path(args.root))
    ok = verifier.run()
    if args.json:
        print(json.dumps({"ok": ok, "findings": verifier.findings},
                         ensure_ascii=False, indent=2))
    else:
        for f in verifier.findings:
            print(f"[{'PASS' if f['ok'] else 'FAIL'}] {f['name']}"
                  + (f" — {f['detail']}" if f["detail"] else ""))
        passed = sum(1 for f in verifier.findings if f["ok"])
        print(f"\n独立核验: {passed}/{len(verifier.findings)}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
