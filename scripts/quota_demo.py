#!/usr/bin/env python3
"""限次引文许可：完整业务实办脚本（中心跨馆核准制）。

实办内容：
  准备：钥匙环（含已停用旧见证钥匙）、原版片段、两条来源条款（含更新版与
        单人严限条款）、八张转录页、异馆身份对照、两个分馆；
  场景一：在线两馆同时抢最后名额（真实并发 + 屏障）；
  场景二：单馆断联时老客续发成功、新客到访暂缓；
  场景三：重新联络后对账（同一人不重复计）与排队重放；
  甲/乙/丙案卷：同源不增计、换条款后乙丙皆拒、改用途即拒；
  其余不变量：暂停、迟后撤回、旧包仍可验、篡改可检出、普通读者隐私。

运行：python3 scripts/quota_demo.py
"""
from __future__ import annotations

import copy
import json
import sys
import threading
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKSPACE))

from cooplib.common import write_json  # noqa: E402
from cooplib.quota import (  # noqa: E402
    Auditor,
    Branch,
    CentralService,
    Clock,
    Clause,
    Fragment,
    IdentityRegistry,
    KeyRing,
    PageEntry,
    TranscriptionPage,
    build_legacy_package,
    build_package,
    save_json,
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
    R_PURPOSE_NOT_ALLOWED,
    R_CLAUSE_SUSPENDED,
    R_OUTSIDE_VALIDITY,
)

OUT = WORKSPACE / "deliverables" / "quota"
CAB = WORKSPACE / "cabinet" / "quota"
PURPOSE_STUDY = "academic-study"
PURPOSE_PRINT = "commercial-printing"
PURPOSE_EXHIBIT = "exhibition"

report: dict[str, object] = {"checks": [], "scenarios": {}}


def check(name: str, condition: bool, detail: str = "") -> bool:
    report["checks"].append({"name": name, "ok": bool(condition), "detail": detail})
    flag = "PASS" if condition else "FAIL"
    print(f"  [{flag}] {name}" + (f" — {detail}" if detail else ""))
    if not condition:
        raise AssertionError(f"检查失败: {name} {detail}")
    return condition


def section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


# --------------------------------------------------------------------------- #
# 1. 准备固定装置
# --------------------------------------------------------------------------- #
def build_fixtures() -> dict:
    section("准备：钥匙环、原版片段、条款、转录页、身份对照、分馆")
    ring = KeyRing(CAB)
    ring.issue("owner-chen", ROLE_OWNER)
    ring.issue("scribe-wang", ROLE_TRANSCRIBER)
    ring.issue("clerk-zhao", ROLE_CLERK)
    ring.issue("governance-center", ROLE_GOVERNANCE)
    ring.issue("branch-dongcheng", ROLE_BRANCH)
    ring.issue("branch-xicheng", ROLE_BRANCH)
    ring.issue("old-witness-2023", "legacy-witness-2023", legacy=True)
    save_json(OUT / "trust" / "anchors.json", ring.anchor_index())
    # 公钥信任锚随交付物发布（私钥留在 cabinet，0600）
    import shutil
    for key_id, meta in ring.keys.items():
        shutil.copy2(meta["pub"], OUT / "trust" / meta["pub"].name)

    clock = Clock("2026-03-01T09:00:00Z")

    # 三条原版片段（档主真实文书）
    f_bio = Fragment("FR-BIO-1", "陈氏小传：少孤，力学，中年掌档，活人无算。",
                     "owner-chen")
    f_pref = Fragment("FR-PREF-1", "序曰：集腋成裘，皆有源流，不可妄署。",
                      "owner-chen")
    f_letter = Fragment("FR-LET-1", "家书摘句：临楮神驰，千万珍重。",
                        "owner-chen")
    fp_bio, fp_pref, fp_letter = (
        f_bio.fingerprint(), f_pref.fingerprint(), f_letter.fingerprint())

    # 限次来源条款
    c_bio_v1 = Clause(
        clause_id="C-BIO-V1", version=1,
        fragment_fingerprints=[fp_bio], reader_cap=2,
        valid_from="2026-01-01T00:00:00Z", valid_until="2026-12-31T23:59:59Z",
        allowed_purposes=[PURPOSE_STUDY, PURPOSE_EXHIBIT],
        owner_key_id="owner-chen")
    c_bio_v2 = Clause(  # 许可更新：许可范围扩大到序片段，仍限两人，指纹可回核原版
        clause_id="C-BIO-V2", version=2,
        fragment_fingerprints=[fp_bio, fp_pref], reader_cap=2,
        valid_from="2026-06-01T00:00:00Z", valid_until="2027-12-31T23:59:59Z",
        allowed_purposes=[PURPOSE_STUDY, PURPOSE_EXHIBIT],
        owner_key_id="owner-chen", supersedes="C-BIO-V1")
    c_letter_strict = Clause(  # 只许一位读者的严限条款
        clause_id="C-LET-STRICT", version=1,
        fragment_fingerprints=[fp_letter], reader_cap=1,
        valid_from="2026-01-01T00:00:00Z", valid_until="2026-12-31T23:59:59Z",
        allowed_purposes=[PURPOSE_STUDY],
        owner_key_id="owner-chen")
    c_race = Clause(  # 专门用于并发抢最后一笔
        clause_id="C-RACE", version=1,
        fragment_fingerprints=[fp_pref], reader_cap=1,
        valid_from="2026-01-01T00:00:00Z", valid_until="2026-12-31T23:59:59Z",
        allowed_purposes=[PURPOSE_STUDY],
        owner_key_id="owner-chen")

    def page(pid: str, title: str, entries: list[tuple[int, str, str, str]]
             ) -> TranscriptionPage:
        return TranscriptionPage(
            page_id=pid, title=title,
            entries=[PageEntry(no, text, cid, fp)
                     for no, text, cid, fp in entries],
            transcriber_key_id="scribe-wang")

    # 转录页：重排排版，标注来源条款与原版指纹；标题故意雷同，禁止按标题归并
    p_bio_a = page("P-BIO-A", "小传摘录", [
        (1, "【小传·甲版】力学中年掌档。", "C-BIO-V1", fp_bio)])
    p_bio_b = page("P-BIO-B", "小传摘录", [  # 同标题、另排版
        (1, "【小传·乙版】掌档以前，力学不辍。", "C-BIO-V1", fp_bio)])
    p_bio_multi = page("P-BIO-MULTI", "合编摘录", [
        (1, "【合编·其一】少孤力学。", "C-BIO-V1", fp_bio),
        (2, "【合编·其二】集腋成裘。", "C-BIO-V1", fp_pref)])  # V1 不含序片段
    p_new_a = page("P-NEW-A", "新版小传摘页", [
        (1, "【新版·小传】活人无算。", "C-LET-STRICT", fp_letter)])
    p_letter_old = page("P-LET-OLD", "家书旧摘", [
        (1, "【家书】临楮神驰。", "C-LET-STRICT", fp_letter)])
    p_pref_race = page("P-PREF-RACE", "序文摘页", [
        (1, "【序文】不可妄署。", "C-RACE", fp_pref)])
    p_print = page("P-PRINT", "小传摘录", [
        (1, "【送印版】千万珍重之外，另排小传。", "C-BIO-V1", fp_bio)])
    p_unfamiliar = page("P-UNFAMILIAR", "异馆生疏摘页", [
        (1, "【生疏·甲】中年掌档，活人无算。", "C-BIO-V1", fp_bio),
        (2, "【生疏·乙】临楮神驰，珍重千万。", "C-LET-STRICT", fp_letter)])

    # 多源页 P-BIO-MULTI 把序片段错挂到 C-BIO-V1：发件席封签前必须拦下
    try:
        build_package(
            ring, "PKG-MAIN-2026",
            [f_bio, f_pref, f_letter],
            [c_bio_v1, c_bio_v2, c_letter_strict, c_race],
            [p_bio_a, p_bio_b, p_bio_multi, p_new_a, p_letter_old,
             p_pref_race, p_print, p_unfamiliar],
            clock)
        check("多源页 P-BIO-MULTI 在封签前即被发现绑定越界", False)
    except Exception as exc:
        check("多源页 P-BIO-MULTI 在封签前即被发现绑定越界",
              "P-BIO-MULTI" in str(exc), str(exc)[:120])

    # 把多源页剔除后重签，得到可注册的正式包
    pkg = build_package(
        ring, "PKG-MAIN-2026",
        [f_bio, f_pref, f_letter],
        [c_bio_v1, c_bio_v2, c_letter_strict, c_race],
        [p_bio_a, p_bio_b, p_new_a, p_letter_old,
         p_pref_race, p_print, p_unfamiliar],
        clock)
    save_json(OUT / "packages" / "PKG-MAIN-2026.json", pkg.to_dict())
    ok, problems = verify_package(ring, pkg.to_dict())
    check("剔除越界页后正式包验签通过", ok, "; ".join(problems))

    # 旧制度包：v1 信封、旧见证钥匙；旧包验签继续可用
    legacy = build_legacy_package(
        ring, "old-witness-2023", "PKG-LEGACY-2023",
        [f_bio], [c_bio_v1], [p_bio_a], Clock("2023-06-01T10:00:00Z"))
    save_json(OUT / "packages" / "PKG-LEGACY-2023.json", legacy)
    ok, problems = verify_package(ring, legacy)
    check("旧见证 v1 档案包继续验签可用", ok, "; ".join(problems))

    # 身份对照：甲=乙（同一私有身份 PRIV-JIAYI），丙=PRIV-BING
    registry = IdentityRegistry(ring, "governance-center", clock)
    registry.add("PRIV-JIAYI", "dongcheng", "reader-jia", note="甲，东城馆本地号")
    registry.add("PRIV-JIAYI", "xicheng", "reader-yi", note="乙，西城馆本地号，与甲同人")
    registry.add("PRIV-BING", "dongcheng", "reader-bing", note="丙，另一位读者")
    registry.add("PRIV-DING", "xicheng", "reader-ding", note="丁，并发读者")
    registry.add("PRIV-WU", "dongcheng", "reader-wu", note="戊，并发读者")
    registry.add("PRIV-XIN", "xicheng", "reader-xin", note="新客，断联时到访")
    registry.seal()
    save_json(OUT / "identity" / "registry.json", registry.envelope)
    check("身份对照经治理钥匙封签且可验", registry.verify()[0])

    center = CentralService(ring, registry, clock)
    center.register_package(pkg)
    dongcheng = Branch("dongcheng", ring, center, clock)
    xicheng = Branch("xicheng", ring, center, clock)
    for local in ("reader-jia", "reader-bing", "reader-wu"):
        dongcheng.enroll_local(local)
    # reader-xin 故意不进任何分馆的本地已核名册：她是断联时才到访的新客
    for local in ("reader-yi", "reader-ding"):
        xicheng.enroll_local(local)

    # 篡改包：改一个字节且不重签，独立核验必须识破
    tampered = copy.deepcopy(pkg.to_dict())
    tampered["fragments"][0]["text"] = tampered["fragments"][0]["text"].replace(
        "力学", "不学")
    ok, problems = verify_package(ring, tampered)
    save_json(OUT / "packages" / "PKG-TAMPERED-NEGATIVE.json", tampered)
    check("篡改一页一字且未重签 -> 验签失败", not ok and bool(problems))

    # 旧钥匙签新文书必须被拒
    try:
        ring.sign({"x": 1}, "old-witness-2023")
        check("旧见证钥匙不得签发新文书", False)
    except Exception:
        check("旧见证钥匙不得签发新文书", True)

    return dict(ring=ring, clock=clock, pkg=pkg, registry=registry, center=center,
                branches={"dongcheng": dongcheng, "xicheng": xicheng},
                fps=dict(bio=fp_bio, pref=fp_pref, letter=fp_letter),
                pages=dict(bio_a=p_bio_a, bio_b=p_bio_b, new_a=p_new_a,
                           letter_old=p_letter_old, race=p_pref_race,
                           print=p_print, unfamiliar=p_unfamiliar,
                           multi=p_bio_multi),
                legacy=legacy)


# --------------------------------------------------------------------------- #
# 2. 甲/乙/丙案卷
# --------------------------------------------------------------------------- #
def run_jiayi_bing(fx: dict) -> None:
    section("案卷：甲已领 -> 乙异馆同源不增计 -> 丙领最后名额 -> 换条款皆拒 -> 改用途拒")
    center: CentralService = fx["center"]
    dong, xi = fx["branches"]["dongcheng"], fx["branches"]["xicheng"]
    pkg_id = "PKG-MAIN-2026"

    d1 = dong.apply("reader-jia", pkg_id, "P-BIO-A", PURPOSE_STUDY)
    check("甲在东城馆实领小传引文（C-BIO-V1，限两人）",
          d1.status == ISSUED and len(d1.grants) == 1)
    check("领后 C-BIO-V1 占用 1 人", center.ledger("C-BIO-V1")["occupied_count"] == 1)

    # 乙拿许可内申请去另一馆，馆内核得到已领依据 -> 同源另一排版，不增计
    xi.reconcile()
    d2 = xi.apply("reader-yi", pkg_id, "P-BIO-B", PURPOSE_STUDY)
    check("乙（与甲同一私有身份）异馆领同源另一排版 -> 签发且不增计",
          d2.status == ISSUED and center.ledger("C-BIO-V1")["occupied_count"] == 1)
    check("乙拿到的是甲既有名额（同一 receipt 复用）",
          {g.receipt_id for g in d2.grants} == {g.receipt_id for g in d1.grants})

    # 丙到有最后名额的馆领
    d3 = dong.apply("reader-bing", pkg_id, "P-BIO-A", PURPOSE_STUDY)
    check("丙领到 C-BIO-V1 最后一个名额",
          d3.status == ISSUED and center.ledger("C-BIO-V1")["remaining"] == 0)

    # 第三位独立读者再来：第三张摘录回条不能签
    d4 = xi.apply("reader-ding", pkg_id, "P-BIO-B", PURPOSE_STUDY)
    check("丁作为第三位独立读者被拒（同一条引文只许两位读者）",
          d4.status == DENIED and any(R_CAP_EXHAUSTED in r for r in d4.reasons))
    check("被拒一页不占任何名额（仍为 2/2）",
          center.ledger("C-BIO-V1")["occupied_count"] == 2)

    # 正式收件后发现：新版摘页实际挂在只许一位且已有人领过的 C-LET-STRICT
    d_letter = dong.apply("reader-wu", pkg_id, "P-LET-OLD", PURPOSE_STUDY)
    check("严限条款先被一位读者（戊）实领",
          d_letter.status == ISSUED and center.ledger("C-LET-STRICT")["occupied_count"] == 1)
    d_b_new = xi.apply("reader-yi", pkg_id, "P-NEW-A", PURPOSE_STUDY)
    d_c_new = dong.apply("reader-bing", pkg_id, "P-NEW-A", PURPOSE_STUDY)
    check("乙请求新版摘页：单人条款已有人领 -> 拒签",
          d_b_new.status == DENIED
          and any(R_CAP_EXHAUSTED in r for r in d_b_new.reasons))
    check("丙请求新版摘页：同样拒签",
          d_c_new.status == DENIED
          and any(R_CAP_EXHAUSTED in r for r in d_c_new.reasons))
    check("乙丙拒签均不增计（C-LET-STRICT 仍 1/1，C-BIO-V1 仍 2/2）",
          center.ledger("C-LET-STRICT")["occupied_count"] == 1
          and center.ledger("C-BIO-V1")["occupied_count"] == 2)

    # 沿用原条款，仅把乙的用途改成许可外的送印 -> 不发
    d_print = xi.apply("reader-yi", pkg_id, "P-PRINT", PURPOSE_PRINT)
    check("乙改用许可外送印用途 -> 拒发",
          d_print.status == DENIED
          and any(R_PURPOSE_NOT_ALLOWED in r for r in d_print.reasons))

    # 回条公开可验
    envelope = center.issue_receipt_envelope(d1)
    ok, _ = fx["ring"].verify(envelope)
    check("甲的实发回条经中心治理钥匙签名可验", ok)
    save_json(OUT / "receipts" / "jia-first-receipt.json", envelope)


# --------------------------------------------------------------------------- #
# 3. 场景一：在线两馆抢最后名额（真实线程 + 启动屏障）
# --------------------------------------------------------------------------- #
def scenario_one_race(fx: dict) -> None:
    section("场景一：在线两馆同时争 C-RACE 最后一笔（真实并发）")
    center: CentralService = fx["center"]
    dong, xi = fx["branches"]["dongcheng"], fx["branches"]["xicheng"]
    pkg_id = "PKG-MAIN-2026"
    barrier = threading.Barrier(2)
    outcomes: dict[str, object] = {}

    def worker(branch: Branch, local: str, key: str) -> None:
        barrier.wait()  # 两馆线程同时放行，强制争用
        outcomes[key] = branch.apply(local, pkg_id, "P-PREF-RACE", PURPOSE_STUDY)

    t1 = threading.Thread(target=worker, args=(dong, "reader-wu", "dong_wu"))
    t2 = threading.Thread(target=worker, args=(xi, "reader-ding", "xi_ding"))
    t1.start(); t2.start(); t1.join(); t2.join()

    statuses = [outcomes["dong_wu"].status, outcomes["xi_ding"].status]
    winners = [k for k, d in outcomes.items() if d.status == ISSUED]
    check("两馆同来：恰好一馆拿到、一馆被拒",
          sorted(statuses) == [DENIED, ISSUED] and len(winners) == 1,
          f"winners={winners}")
    ledger = center.ledger("C-RACE")
    check("名额合计不超限（1/1）", ledger["occupied_count"] == 1 and ledger["remaining"] == 0)
    loser = outcomes["xi_ding"] if winners == ["dong_wu"] else outcomes["dong_wu"]
    check("落选方原因是 CAP_EXHAUSTED 而非别的错误",
          any(R_CAP_EXHAUSTED in r for r in loser.reasons))

    # 来迟者正式撤回并留痕：来迟不占名额
    withdrawn = center.withdraw(loser.request_id)
    check("来迟申请记为迟后撤回且未占名额",
          withdrawn.status == LATE_WITHDRAWN
          and center.ledger("C-RACE")["occupied_count"] == 1)
    report["scenarios"]["S1-online-race"] = {
        "winner": winners[0], "loser": loser.request_id,
        "ledger": ledger, "late_withdrawn": withdrawn.request_id}

    # 额外压力 A：20 线程冲击已满的 C-RACE，验证强并发下零超发
    for i in range(3):
        fx["registry"].add(f"PRIV-H-G{i}", "dongcheng", f"reader-hg{i}")
        dong.enroll_local(f"reader-hg{i}")
        fx["registry"].add(f"PRIV-H-X{i}", "xicheng", f"reader-hx{i}")
        xi.enroll_local(f"reader-hx{i}")
    fx["registry"].seal()  # 新身份补入后重新封签
    save_json(OUT / "identity" / "registry.json", fx["registry"].envelope)
    barrier2 = threading.Barrier(20)
    results: list = []
    fresh = [f"reader-hg{i}" for i in range(3)] + [f"reader-hx{i}" for i in range(3)]
    lock = threading.Lock()

    def hammer(i: int) -> None:
        barrier2.wait()
        branch = dong if i % 2 == 0 else xi
        local = fresh[i % len(fresh)]
        d = branch.apply(local, pkg_id, "P-PREF-RACE", PURPOSE_STUDY)
        with lock:
            results.append((d.status, d.private_id))

    threads = [threading.Thread(target=hammer, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("20 次并发冲击已满条款：零超发、占用钉死 1/1",
          center.ledger("C-RACE")["occupied_count"] == 1
          and all(status == DENIED for status, _ in results))

    # 额外压力 B：新建 cap=2 条款与摘页，8 个新读者两馆齐发，恰两人中
    f_pref_fp = fx["fps"]["pref"]
    c_race2 = Clause(
        clause_id="C-RACE2", version=1, fragment_fingerprints=[f_pref_fp],
        reader_cap=2, valid_from="2026-01-01T00:00:00Z",
        valid_until="2026-12-31T23:59:59Z",
        allowed_purposes=[PURPOSE_STUDY], owner_key_id="owner-chen")
    p_race2 = TranscriptionPage(
        page_id="P-RACE2", title="序文摘页",
        entries=[PageEntry(1, "【序文·竞额版】源流不可妄署。",
                           "C-RACE2", f_pref_fp)],
        transcriber_key_id="scribe-wang")
    # 复用主包片段，组一个只含新条款/新页的获签包
    base = fx["pkg"]
    pkg2 = build_package(
        fx["ring"], "PKG-RACE2-2026", base.fragments, [c_race2], [p_race2],
        fx["clock"])
    center.register_package(pkg2)
    for i in range(4):
        fx["registry"].add(f"PRIV-K-G{i}", "dongcheng", f"reader-kg{i}")
        dong.enroll_local(f"reader-kg{i}")
        fx["registry"].add(f"PRIV-K-X{i}", "xicheng", f"reader-kx{i}")
        xi.enroll_local(f"reader-kx{i}")
    fx["registry"].seal()
    save_json(OUT / "identity" / "registry.json", fx["registry"].envelope)
    k_fresh = [f"reader-kg{i}" for i in range(4)] + [f"reader-kx{i}" for i in range(4)]
    barrier3 = threading.Barrier(8)
    results2: list = []

    def hammer2(i: int) -> None:
        barrier3.wait()
        branch = dong if i % 2 == 0 else xi
        d = branch.apply(k_fresh[i], "PKG-RACE2-2026", "P-RACE2", PURPOSE_STUDY)
        with lock:
            results2.append((d.status, d.private_id))

    threads = [threading.Thread(target=hammer2, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    winners2 = {pid for status, pid in results2 if status == ISSUED}
    check("cap=2 新条款八人齐发：恰两名不同读者中选、合计 2/2 不超限",
          len(winners2) == 2 and center.ledger("C-RACE2")["occupied_count"] == 2
          and sum(1 for s, _ in results2 if s == DENIED) == 6,
          f"winners={sorted(winners2)}")


# --------------------------------------------------------------------------- #
# 4. 场景二：单馆断联，老客再来 vs 新客到访
# --------------------------------------------------------------------------- #
def scenario_two_offline(fx: dict) -> None:
    section("场景二：西城馆断联 —— 老客安全续发，新客暂缓入队")
    center: CentralService = fx["center"]
    xi: Branch = fx["branches"]["xicheng"]
    pkg_id = "PKG-MAIN-2026"

    # 断联前先做一次全量对账，西城馆本地缓存乙在 C-BIO-V1 的确认实发
    xi.reconcile()
    xi.go_offline()
    check("分馆已与中心失联", xi.online is False)

    # 老客乙再来：同源另一排版，本地能安全确认 -> 续发，零新增占用
    before = center.ledger("C-BIO-V1")["occupied_count"]
    d_renew = xi.apply("reader-yi", pkg_id, "P-BIO-B", PURPOSE_STUDY)
    after = center.ledger("C-BIO-V1")["occupied_count"]
    check("断联老客乙续发成功（复用既有名额）",
          d_renew.status == ISSUED
          and any("OFFLINE_RENEWAL_REUSED_CONFIRMED_SLOT" in r for r in d_renew.reasons))
    check("离线续发零新增占用", before == after == 2)
    env = xi.branch_receipt_envelope(d_renew)
    ok, _ = fx["ring"].verify(env)
    check("分馆离线续发凭据由分馆角色钥匙签名可验", ok)
    save_json(OUT / "receipts" / "yi-offline-renewal.json", env)

    # 老客带许可外用途来：不能安全确认 -> 暂缓，不发
    d_bad_purpose = xi.apply("reader-yi", pkg_id, "P-BIO-B", PURPOSE_PRINT)
    check("断联期间用途越界 -> 暂缓而非签发",
          d_bad_purpose.status == DEFERRED_OFFLINE and len(xi.pending) == 1)

    # 新客到访：无法安全确认 -> 暂缓入队，不占名额
    d_new = xi.apply("reader-xin", pkg_id, "P-BIO-A", PURPOSE_STUDY)
    check("断联新客暂缓（DEFERRED_OFFLINE）",
          d_new.status == DEFERRED_OFFLINE
          and any("NEW_READER_HELD_OFFLINE" in r for r in d_new.reasons))
    check("暂缓申请全部排队且未占用任何名额",
          len(xi.pending) == 2
          and center.ledger("C-BIO-V1")["occupied_count"] == 2)
    report["scenarios"]["S2-offline"] = {
        "renewal": d_renew.to_dict(),
        "new_visitor_held": d_new.to_dict(),
        "queue_length": len(xi.pending)}


# --------------------------------------------------------------------------- #
# 5. 场景三：重新联络 —— 对账核清同一人，排队重放
# --------------------------------------------------------------------------- #
def scenario_three_reconnect(fx: dict) -> None:
    section("场景三：西城馆回连 —— 对账（同人不重复计）+ 排队重放")
    center: CentralService = fx["center"]
    xi: Branch = fx["branches"]["xicheng"]
    dong: Branch = fx["branches"]["dongcheng"]
    pkg_id = "PKG-MAIN-2026"

    # 回连前，东城馆给乙（同一私有身份 PRIV-JIAYI）再办一次异版，制造跨馆占用
    d_cross = dong.apply("reader-jia", pkg_id, "P-BIO-B", PURPOSE_EXHIBIT)
    check("回连前东城馆给同一私有身份办异版（仍不增计）",
          d_cross.status == ISSUED and center.ledger("C-BIO-V1")["occupied_count"] == 2)

    xi.go_online()  # 内部先 reconcile 再 replay_pending
    check("回连后缓存已含中心全部实发",
          len(xi.confirmed) == len(center.grants))

    # 排队两条：乙的送印（必拒，用途不许可）；新客 xin 的学习申请
    replayed = xi.last_decisions[-2:]
    statuses = {d.request_id: d.status for d in replayed}
    check("排队重放：越界用途仍被拒",
          any(d.status == DENIED and any(R_PURPOSE_NOT_ALLOWED in r for r in d.reasons)
              for d in replayed))
    # 新客 xin 申请的是 C-BIO-V1，已 2/2 -> 重放时被限额拒绝，且不占名额
    xin_decision = next(d for d in replayed if d.private_id == "PRIV-XIN")
    check("排队新客重放时名额已满 -> 拒签且不占名额",
          xin_decision.status == DENIED
          and any(R_CAP_EXHAUSTED in r for r in xin_decision.reasons)
          and center.ledger("C-BIO-V1")["occupied_count"] == 2)

    # 给新客一个有名额的条款：再现场景“回连后重放成功”
    # 用 C-LET-STRICT 不行（已满）；改为新客申请序文条款需新名额，
    # 这里直接验证中心对同一人跨馆重复申请的幂等性。
    d_idem = xi.apply("reader-yi", pkg_id, "P-BIO-A", PURPOSE_STUDY)
    check("回连后同一人再领同源 -> 幂等复用，绝不第二计",
          d_idem.status == ISSUED
          and center.ledger("C-BIO-V1")["occupied_count"] == 2)
    report["scenarios"]["S3-reconnect"] = {
        "reconcile_cache": len(xi.confirmed),
        "replayed": [d.to_dict() for d in replayed],
        "idempotent_grant": d_idem.to_dict()}


# --------------------------------------------------------------------------- #
# 6. 其余不变量：暂停、审核回核、隐私、有效期
# --------------------------------------------------------------------------- #
def run_remaining_invariants(fx: dict) -> None:
    section("其余不变量：暂停授权、生疏页回核、读者隐私、有效期")
    center: CentralService = fx["center"]
    ring = fx["ring"]
    pkg_id = "PKG-MAIN-2026"
    auditor = Auditor(center)

    # 暂停 C-LET-STRICT：不发新摘录，旧实发保留
    old_count = center.ledger("C-LET-STRICT")["occupied_count"]
    center.suspend_clause("C-LET-STRICT")
    # 回连后新客 reader-xin 已补办本地核验；此处申请应被暂停条款拦下
    fx["branches"]["xicheng"].enroll_local("reader-xin", "回连后补办现场核验")
    d_susp = fx["branches"]["xicheng"].apply(
        "reader-xin", pkg_id, "P-LET-OLD", PURPOSE_STUDY)
    check("暂停后新摘录拒发（CLAUSE_SUSPENDED）",
          d_susp.status == DENIED
          and any(R_CLAUSE_SUSPENDED in r for r in d_susp.reasons))
    check("暂停后旧实发记录保留",
          center.ledger("C-LET-STRICT")["occupied_count"] == old_count == 1
          and len(center.grants_for("PRIV-WU")) >= 1)

    # 审核员：任一页实际用到哪些限次来源
    sources = auditor.sources_of_page(pkg_id, "P-UNFAMILIAR")
    check("生疏摘页可列出实际限次来源（两条条款）",
          {s["source_clause_id"] for s in sources["sources"]}
          == {"C-BIO-V1", "C-LET-STRICT"})
    trace = auditor.trace_original(pkg_id, "P-UNFAMILIAR")
    check("生疏摘页可回核原版文字与条款覆盖关系",
          all(t["matched_original"] and t["clause_covers_fragment"]
              for t in trace["trace"]))
    save_json(OUT / "audit" / "unfamiliar-page-trace.json", trace)

    # 标题相同但指纹不同不会被归并：P-BIO-A / P-BIO-B / P-PRINT 同标题
    same_title = [p.page_id for p in fx["pkg"].pages if p.title == "小传摘录"]
    check("同标题页按 page_id 与指纹分别管理，不按标题归并",
          set(same_title) == {"P-BIO-A", "P-BIO-B", "P-PRINT"})

    # 普通读者视角：看不到任何他人私有身份
    view = auditor.reader_view("PRIV-BING", viewer_private_id="PRIV-BING")
    leaked = [g for g in view["grants"] if g["private_id"] != "PRIV-BING"]
    check("普通读者视图只含本人记录", not leaked)
    public_ledgers = view["ledgers_public"]
    check("公开台账只有计数，无他人身份字段",
          all("occupied_private_ids" not in row for row in public_ledgers.values()))
    auditor_view = auditor.reader_view("PRIV-BING", is_auditor=True)
    check("审核员视角可见全量占用身份",
          all("occupied_private_ids" in row for row in
              auditor_view["all_ledgers"].values()))

    # 有效期：把时钟拨到 2028 年，C-RACE（2026 底到期）新申请必拒
    fx["clock"].advance(days=732)
    d_expired = fx["branches"]["dongcheng"].apply(
        "reader-bing", pkg_id, "P-PREF-RACE", PURPOSE_STUDY)
    check("条款到期后申请拒发（OUTSIDE_VALIDITY）",
          d_expired.status == DENIED
          and any(R_OUTSIDE_VALIDITY in r for r in d_expired.reasons))
    # 许可更新版 C-BIO-V2 在 2028 仍有效；旧 C-BIO-V1 回条仍可验（旧实发保留）
    old_receipt = read_receipt(OUT / "receipts" / "jia-first-receipt.json")
    ok, _ = ring.verify(old_receipt)
    check("许可更新/时间推移后，旧实发回条依旧验签可用", ok)

    report["scenarios"]["invariants"] = {
        "suspended_clause": "C-LET-STRICT",
        "trace_pages": ["P-UNFAMILIAR"],
        "expired_clause": "C-RACE"}


def read_receipt(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    fx = build_fixtures()
    run_jiayi_bing(fx)
    scenario_one_race(fx)
    scenario_two_offline(fx)
    scenario_three_reconnect(fx)
    run_remaining_invariants(fx)

    # 汇总台账与报告
    ledgers = {c: fx["center"].ledger(c) for c in sorted(fx["center"]._occupied)}
    save_json(OUT / "audit" / "final-ledgers.json", ledgers)
    total = len(report["checks"])
    passed = sum(1 for c in report["checks"] if c["ok"])
    report["summary"] = {"passed": passed, "total": total,
                         "business_mode": "central-cross-library-approval"}
    save_json(OUT / "RUN-REPORT.json", report)
    section(f"完成：{passed}/{total} 项检查通过")
    print("产物目录:", OUT)
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
