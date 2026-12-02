"""限次引文许可子系统的单元/不变量测试。

运行：python3 -m unittest tests.test_quota -v
"""
from __future__ import annotations

import copy
import sys
import threading
import unittest
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKSPACE))

from cooplib.quota import (  # noqa: E402
    Auditor,
    Branch,
    CentralService,
    Clock,
    Clause,
    Fragment,
    IdentityRegistry,
    KeyRing,
    LicenseError,
    PageEntry,
    TranscriptionPage,
    build_package,
    verify_package,
    ROLE_BRANCH,
    ROLE_CLERK,
    ROLE_GOVERNANCE,
    ROLE_OWNER,
    ROLE_TRANSCRIBER,
    ISSUED,
    DENIED,
    DEFERRED_OFFLINE,
    LATE_WITHDRAWN,
    R_CAP_EXHAUSTED,
    R_UNKNOWN_READER,
    R_PURPOSE_NOT_ALLOWED,
)

STUDY = "academic-study"
PRINT = "commercial-printing"


class QuotaTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = WORKSPACE / "cabinet" / "test-quota" / self._testMethodName
        self.ring = KeyRing(self.tmp)
        for kid, role in [
            ("owner", ROLE_OWNER), ("scribe", ROLE_TRANSCRIBER),
            ("clerk", ROLE_CLERK), ("gov", ROLE_GOVERNANCE),
            ("b-a", ROLE_BRANCH), ("b-b", ROLE_BRANCH),
        ]:
            self.ring.issue(kid, role)
        self.ring.issue("legacy", "legacy-witness-2023", legacy=True)
        self.clock = Clock("2026-03-01T09:00:00Z")
        self.f1 = Fragment("F1", "原文甲", "owner")
        self.f2 = Fragment("F2", "原文乙", "owner")
        self.fp1, self.fp2 = self.f1.fingerprint(), self.f2.fingerprint()
        self.c1 = Clause("C1", 1, [self.fp1], 2, "2026-01-01T00:00:00Z",
                         "2026-12-31T23:59:59Z", [STUDY], "owner")
        self.c2 = Clause("C2", 1, [self.fp2], 1, "2026-01-01T00:00:00Z",
                         "2026-12-31T23:59:59Z", [STUDY], "owner")
        self.page1 = TranscriptionPage(
            "PG1", "同标题", [PageEntry(1, "排版甲", "C1", self.fp1)], "scribe")
        self.page2 = TranscriptionPage(
            "PG2", "同标题", [PageEntry(1, "排版乙", "C2", self.fp2)], "scribe")
        self.pkg = build_package(
            self.ring, "PKG", [self.f1, self.f2], [self.c1, self.c2],
            [self.page1, self.page2], self.clock)
        registry = IdentityRegistry(self.ring, "gov", self.clock)
        registry.add("P1", "A", "a1")
        registry.add("P1", "B", "b1")   # 同一人跨馆
        registry.add("P2", "A", "a2")
        registry.add("P3", "A", "a3")
        registry.seal()
        self.registry = registry
        self.center = CentralService(self.ring, registry, self.clock)
        self.center.register_package(self.pkg)
        self.branch_a = Branch("A", self.ring, self.center, self.clock)
        self.branch_b = Branch("B", self.ring, self.center, self.clock)
        for local in ("a1", "a2", "a3"):
            self.branch_a.enroll_local(local)
        self.branch_b.enroll_local("b1")


class TestCoreRules(QuotaTestBase):
    def test_third_distinct_reader_denied_and_no_slot_used(self):
        self.assertEqual(self.branch_a.apply("a1", "PKG", "PG1", STUDY).status, ISSUED)
        # 同人异馆异版不增计
        d = self.branch_b.apply("b1", "PKG", "PG1", STUDY)
        self.assertEqual(d.status, ISSUED)
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 1)
        # 第二位独立读者占满
        self.assertEqual(self.branch_a.apply("a2", "PKG", "PG1", STUDY).status, ISSUED)
        # 第三位被拒
        d3 = self.branch_a.apply("a3", "PKG", "PG1", STUDY)
        self.assertEqual(d3.status, DENIED)
        self.assertTrue(any(R_CAP_EXHAUSTED in r for r in d3.reasons))
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 2)

    def test_unknown_reader(self):
        d = self.branch_a.apply("ghost", "PKG", "PG1", STUDY)
        self.assertEqual(d.status, DENIED)
        self.assertTrue(any(R_UNKNOWN_READER in r for r in d.reasons))
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 0)

    def test_purpose_not_allowed_consumes_nothing(self):
        d = self.branch_a.apply("a1", "PKG", "PG1", PRINT)
        self.assertEqual(d.status, DENIED)
        self.assertTrue(any(R_PURPOSE_NOT_ALLOWED in r for r in d.reasons))
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 0)

    def test_all_or_nothing_multi_clause_page(self):
        # 一页同时挂 C1（有名额）与 C2（稍后占满）：整页拒，C1 也不占
        multi = TranscriptionPage("PGM", "合页", [
            PageEntry(1, "甲", "C1", self.fp1),
            PageEntry(2, "乙", "C2", self.fp2)], "scribe")
        pkg2 = build_package(self.ring, "PKG2", [self.f1, self.f2],
                             [self.c1, self.c2], [multi], self.clock)
        self.center.register_package(pkg2)
        # 先把 C2 唯一名额用掉
        self.assertEqual(self.branch_a.apply("a2", "PKG", "PG2", STUDY).status, ISSUED)
        before = self.center.ledger("C1")["occupied_count"]
        d = self.branch_a.apply("a3", "PKG2", "PGM", STUDY)
        self.assertEqual(d.status, DENIED)
        self.assertTrue(any(R_CAP_EXHAUSTED in r for r in d.reasons))
        self.assertEqual(self.center.ledger("C1")["occupied_count"], before)

    def test_binding_mismatch_never_sealed(self):
        bad_page = TranscriptionPage(
            "BAD", "坏页", [PageEntry(1, "甲", "C1", self.fp2)], "scribe")
        with self.assertRaises(LicenseError):
            build_package(self.ring, "PBAD", [self.f1, self.f2],
                          [self.c1, self.c2], [bad_page], self.clock)

    def test_tamper_detection(self):
        tampered = copy.deepcopy(self.pkg.to_dict())
        tampered["fragments"][0]["text"] = "被改"
        ok, problems = verify_package(self.ring, tampered)
        self.assertFalse(ok)
        self.assertTrue(problems)

    def test_legacy_key_cannot_sign_new(self):
        with self.assertRaises(LicenseError):
            self.ring.sign({"x": 1}, "legacy")

    def test_withdraw_keeps_audit_trail(self):
        d = self.branch_a.apply("a1", "PKG", "PG1", STUDY)
        w = self.center.withdraw(d.request_id)
        self.assertEqual(w.status, LATE_WITHDRAWN)
        # 迟后撤回保留实发记录与占用留痕
        self.assertEqual(len(self.center.grants_for("P1")), 1)
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 1)
        # 撤回幂等
        self.assertEqual(self.center.withdraw(d.request_id).status, LATE_WITHDRAWN)

    def test_concurrent_cap_never_exceeded(self):
        barrier = threading.Barrier(6)
        locals_ = ["a1", "a2", "a3"]
        results: list = []

        def worker(local: str) -> None:
            barrier.wait()
            results.append(self.branch_a.apply(local, "PKG", "PG1", STUDY).status)

        # 6 次申请：3 个不同读者各重复一次，验证重复不二次计、 cap 永不超
        threads = []
        for _ in range(2):
            for local in locals_:
                threads.append(
                    threading.Thread(target=worker, args=(local,)))
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 2)
        self.assertEqual(results.count(ISSUED), 4)  # 每人各两次，共 4 次幂等签发
        self.assertEqual(results.count(DENIED), 2)   # a3 两次都满额被拒

    def test_offline_renewal_only_for_confirmed_reader(self):
        # 老客先在线领过
        self.assertEqual(self.branch_a.apply("a1", "PKG", "PG1", STUDY).status, ISSUED)
        self.branch_a.go_offline()
        # 老客续发
        d = self.branch_a.apply("a1", "PKG", "PG1", STUDY)
        self.assertEqual(d.status, ISSUED)
        self.assertTrue(any("OFFLINE_RENEWAL" in r for r in d.reasons))
        # 新客（已在登记处但分馆无确认授权）暂缓
        d_new = self.branch_a.apply("a3", "PKG", "PG1", STUDY)
        self.assertEqual(d_new.status, DEFERRED_OFFLINE)
        self.assertEqual(len(self.branch_a.pending), 1)

    def test_offline_bad_purpose_held(self):
        self.branch_a.apply("a1", "PKG", "PG1", STUDY)
        self.branch_a.go_offline()
        d = self.branch_a.apply("a1", "PKG", "PG1", PRINT)
        self.assertEqual(d.status, DEFERRED_OFFLINE)

    def test_reconnect_replay_and_no_double_count(self):
        self.branch_a.apply("a1", "PKG", "PG1", STUDY)
        # 同人跨馆再领：仍只计一次
        d_cross = self.branch_b.apply("b1", "PKG", "PG1", STUDY)
        self.assertEqual(d_cross.status, ISSUED)
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 1)
        self.branch_a.go_offline()
        held = self.branch_a.apply("a3", "PKG", "PG1", STUDY)
        self.assertEqual(held.status, DEFERRED_OFFLINE)
        # 离线期间第二位独立读者把最后名额用满
        self.assertEqual(self.branch_a.online, False)
        # a2 经中心在线裁决（branch_a 离线只影响它自己的申请入口）
        from cooplib.quota import DispatchRequest
        req = DispatchRequest("R-direct", "A", "a2", "PKG", "PG1", STUDY,
                              self.clock.iso())
        self.assertEqual(self.center.dispatch(req).status, ISSUED)
        self.branch_a.go_online()
        ledger = self.center.ledger("C1")
        self.assertEqual(ledger["occupied_count"], 2)  # P1、P2 各一，无重复
        # 排队重放的 a3 仍被限额拒绝，且不占名额
        final = self.center.decisions[held.request_id]
        self.assertEqual(final.status, DENIED)
        self.assertTrue(any(R_CAP_EXHAUSTED in r for r in final.reasons))
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 2)

    def test_clause_update_chain_keeps_old_receipt_verifiable(self):
        d = self.branch_a.apply("a1", "PKG", "PG1", STUDY)
        env = self.center.issue_receipt_envelope(d)
        ok, _ = self.ring.verify(env)
        self.assertTrue(ok)
        # 档主发布更新条款
        c1_v2 = Clause("C1", 2, [self.fp1, self.fp2], 3,
                       "2026-06-01T00:00:00Z", "2027-12-31T23:59:59Z",
                       [STUDY], "owner", supersedes="C1")
        self.assertNotEqual(c1_v2.fingerprint(), self.c1.fingerprint())
        # 旧回条仍可验，旧占用仍在
        ok2, _ = self.ring.verify(env)
        self.assertTrue(ok2)
        self.assertEqual(self.center.ledger("C1")["occupied_count"], 1)

    def test_auditor_reader_privacy(self):
        self.branch_a.apply("a1", "PKG", "PG1", STUDY)
        auditor = Auditor(self.center)
        view = auditor.reader_view("P2", viewer_private_id="P2")
        self.assertNotIn("occupied_private_ids",
                         next(iter(view["ledgers_public"].values())))
        self.assertEqual(view["grants"], [])
        full = auditor.reader_view("P2", is_auditor=True)
        self.assertIn("occupied_private_ids",
                      full["all_ledgers"]["C1"])

    def test_same_title_not_merged(self):
        self.assertEqual(self.page1.title, self.page2.title)
        self.assertNotEqual(
            self.page1.entries[0].rendered_fingerprint(),
            self.page2.entries[0].rendered_fingerprint())
        auditor = Auditor(self.center)
        src = auditor.sources_of_page("PKG", "PG1")
        self.assertEqual({s["source_clause_id"] for s in src["sources"]}, {"C1"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
