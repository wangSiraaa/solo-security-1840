"""限次引文许可子系统（中心跨馆核准制）。

业务方式（题目二选一，本实现选第一种）：
  中心按「读者 × 来源条款」作本次办理的跨馆核准。多个分馆同时争最后一笔
  名额时，由中心在一把锁内原子裁决，保证名额合计永不超限；分馆与中心
  失联时，新客暂缓入队，只给本地能安全确认的老客续发；回连后先对账再
  重放排队申请。

与旧见证制度的关系：
  本系统复用 ``cooplib.common`` 的 Ed25519 信封工具。旧包（schema v1，
  旧见证钥匙）继续可验，旧钥匙不允许签发新文书。新文书一律带角色 key_id。

关键不变量：
  1. 发件席只承认「实际获签档案 + 生效条款」里的绑定关系，转录页标题相同
     但指纹/条款对不上即拒；
  2. 同一条款下同一私有读者身份只计一次，跨馆、跨摘录版均然；
  3. 一页所需条款、用途、有效期、身份全部满足才交文件（整页全有或全无），
     无权或来迟的一页不占任何名额；
  4. 条款暂停后不发新摘录，旧实发记录保留可审。
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from .common import (
    canonical_sha256,
    make_envelope,
    verify_signature,
    write_json,
    read_json,
    generate_ed25519_key,
    export_public_key,
    parse_iso,
    utc_now_iso,
)

SCHEMA_V2 = "excerpt-license-envelope/2"
SCHEMA_V1 = "archive-coop-envelope/1"

# 签名角色（题目：检查真实的文书、签名角色和生效次序）
ROLE_OWNER = "archive-owner"          # 档主：原版片段、限次条款
ROLE_TRANSCRIBER = "transcriber"      # 转录人：转录页与来源标注
ROLE_CLERK = "dispatch-clerk"         # 发件席：整包次序封签
ROLE_GOVERNANCE = "coop-governance"   # 中心治理：身份对照、回条
ROLE_BRANCH = "branch-desk"           # 分馆：现场申请、离线续发
ROLE_LEGACY = "legacy-witness-2023"   # 旧见证：只能验旧，不许签新

ALLOWED_ROLES = {
    ROLE_OWNER,
    ROLE_TRANSCRIBER,
    ROLE_CLERK,
    ROLE_GOVERNANCE,
    ROLE_BRANCH,
}
# 哪些角色允许出现在 v2 新文书上；旧钥匙被显式排除。
KEY_ROLE: dict[str, str] = {}


class LicenseError(Exception):
    """领域规则违例。"""


# --------------------------------------------------------------------------- #
# 时钟：测试用可控时钟，生产用系统时钟。
# --------------------------------------------------------------------------- #
class Clock:
    def __init__(self, start: str | datetime | None = None):
        if start is None:
            self._now: Optional[datetime] = None
        elif isinstance(start, str):
            self._now = parse_iso(start)
        else:
            self._now = start.astimezone(timezone.utc)

    def now(self) -> datetime:
        return self._now if self._now is not None else parse_iso(utc_now_iso())

    def iso(self) -> str:
        return self.now().isoformat().replace("+00:00", "Z")

    def advance(self, **kwargs: Any) -> None:
        base = self._now if self._now is not None else parse_iso(utc_now_iso())
        self._now = base + timedelta(**kwargs)


# --------------------------------------------------------------------------- #
# 钥匙环：key_id -> 私钥路径/公钥路径/角色。私钥 0600，公钥可作信任锚。
# --------------------------------------------------------------------------- #
class KeyRing:
    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)
        self.private_dir = self.base_dir / "keys"
        self.public_dir = self.base_dir / "anchors"
        self.private_dir.mkdir(parents=True, exist_ok=True)
        self.public_dir.mkdir(parents=True, exist_ok=True)
        # key_id -> {"priv": Path, "pub": Path, "role": str, "legacy": bool}
        self.keys: dict[str, dict[str, Any]] = {}

    def issue(self, key_id: str, role: str, *, legacy: bool = False) -> str:
        if not legacy and role not in ALLOWED_ROLES:
            raise LicenseError(f"未知签名角色: {role}")
        priv = self.private_dir / f"{key_id}.key.pem"
        pub = self.public_dir / f"{key_id}.pub.pem"
        generate_ed25519_key(priv)
        export_public_key(priv, pub)
        self.keys[key_id] = {"priv": priv, "pub": pub, "role": role, "legacy": legacy}
        if not legacy:
            KEY_ROLE[key_id] = role
        return key_id

    def priv(self, key_id: str) -> Path:
        return self._require(key_id)["priv"]

    def pub(self, key_id: str) -> Path:
        return self._require(key_id)["pub"]

    def role_of(self, key_id: str) -> str:
        return self._require(key_id)["role"]

    def is_legacy(self, key_id: str) -> bool:
        return self._require(key_id).get("legacy", False)

    def _require(self, key_id: str) -> dict[str, Any]:
        if key_id not in self.keys:
            raise LicenseError(f"钥匙环中没有 key_id={key_id}")
        return self.keys[key_id]

    def anchor_index(self) -> dict[str, dict[str, str]]:
        """导出信任锚索引（公开物，给独立核验程序用）。"""
        index: dict[str, dict[str, str]] = {}
        for key_id, meta in sorted(self.keys.items()):
            index[key_id] = {
                "public_key": meta["pub"].name,
                "role": meta["role"],
                "legacy_only": bool(meta.get("legacy", False)),
            }
        return index

    def sign(self, data: dict[str, Any], key_id: str) -> dict[str, Any]:
        if self.is_legacy(key_id):
            # 旧制度已停用：旧钥匙只能验证旧包，不能签任何新文书。
            raise LicenseError(f"旧见证钥匙 {key_id} 已停用，不得签发新文书")
        role = self.role_of(key_id)
        if role not in ALLOWED_ROLES:
            raise LicenseError(f"角色 {role} 无权签发")
        envelope = make_envelope(data, key_id, self.priv(key_id))
        envelope["schema"] = SCHEMA_V2
        envelope["signing_role"] = role
        return envelope

    def verify(self, envelope: dict[str, Any]) -> tuple[bool, str]:
        key_id = envelope.get("key_id", "")
        if key_id not in self.keys:
            return False, f"信任锚中无此 key_id: {key_id}"
        ok, detail = verify_signature(
            envelope.get("data", {}), envelope.get("signature_b64", ""), self.pub(key_id)
        )
        if not ok:
            return False, detail
        schema = envelope.get("schema")
        if schema == SCHEMA_V1:
            if not self.is_legacy(key_id):
                return False, "v1 旧包必须由旧见证钥匙签发"
            return True, "旧制度信封验签通过（仅限旧包）"
        if schema != SCHEMA_V2:
            return False, f"未知 schema: {schema}"
        claimed_role = envelope.get("signing_role")
        if claimed_role != self.role_of(key_id):
            return False, f"签名角色与钥匙不符: {claimed_role} != {self.role_of(key_id)}"
        if self.is_legacy(key_id):
            return False, "旧见证钥匙不得出现在 v2 文书上"
        return True, "v2 信封验签通过"


# --------------------------------------------------------------------------- #
# 领域对象
# --------------------------------------------------------------------------- #
@dataclass
class Fragment:
    """原版引文片段（档主保管的真实文书内容）。"""
    fragment_id: str
    text: str
    owner_key_id: str

    def fingerprint(self) -> str:
        return canonical_sha256(
            {"fragment_id": self.fragment_id, "text": self.text}
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Clause:
    """限次来源条款：有效期 + 获准片段 + 读者人数上限。"""
    clause_id: str
    version: int
    fragment_fingerprints: list[str]   # 获准对外提供的原版片段
    reader_cap: int
    valid_from: str
    valid_until: str
    allowed_purposes: list[str]
    owner_key_id: str
    supersedes: Optional[str] = None   # 条款更新链：旧版 id
    suspended: bool = False

    def fingerprint(self) -> str:
        return canonical_sha256(
            {
                "clause_id": self.clause_id,
                "version": self.version,
                "fragment_fingerprints": sorted(self.fragment_fingerprints),
                "reader_cap": self.reader_cap,
                "valid_from": self.valid_from,
                "valid_until": self.valid_until,
                "allowed_purposes": sorted(self.allowed_purposes),
            }
        )

    def active_at(self, moment: datetime) -> bool:
        return parse_iso(self.valid_from) <= moment <= parse_iso(self.valid_until)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PageEntry:
    """转录页中的一条重排引文：转录人标注来源条款与原版指纹。"""
    entry_no: int
    rendered_text: str                 # 重排后的引文（排版可变）
    source_clause_id: str
    original_fingerprint: str          # 必须能回核到档主原版片段

    def rendered_fingerprint(self) -> str:
        return canonical_sha256(
            {"entry_no": self.entry_no, "rendered_text": self.rendered_text}
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TranscriptionPage:
    page_id: str
    title: str                         # 标题可能与别页相同，不能据此归并
    entries: list[PageEntry]
    transcriber_key_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "page_id": self.page_id,
            "title": self.title,
            "transcriber_key_id": self.transcriber_key_id,
            "entries": [e.to_dict() for e in self.entries],
        }


@dataclass
class ArchivePackage:
    """获签档案包：原版片段 + 条款 + 转录页 + 各角色签名 + 次序。"""
    package_id: str
    fragments: list[Fragment]
    clauses: list[Clause]
    pages: list[TranscriptionPage]
    clerk_key_id: str
    created_at: str
    envelopes: dict[str, dict[str, Any]] = field(default_factory=dict)

    def fragment_by_fp(self, fp: str) -> Optional[Fragment]:
        for frag in self.fragments:
            if frag.fingerprint() == fp:
                return frag
        return None

    def clause(self, clause_id: str) -> Optional[Clause]:
        for c in self.clauses:
            if c.clause_id == clause_id:
                return c
        return None

    def page(self, page_id: str) -> Optional[TranscriptionPage]:
        for p in self.pages:
            if p.page_id == page_id:
                return p
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_id": self.package_id,
            "created_at": self.created_at,
            "fragments": [f.to_dict() for f in self.fragments],
            "clauses": [c.to_dict() for c in self.clauses],
            "pages": [p.to_dict() for p in self.pages],
            "envelopes": self.envelopes,
            "sealing_order": list(self.envelopes.keys()),
        }


def build_package(
    ring: KeyRing,
    package_id: str,
    fragments: list[Fragment],
    clauses: list[Clause],
    pages: list[TranscriptionPage],
    clock: Clock,
) -> ArchivePackage:
    """档主/转录人/发件席按角色与生效次序实际签署一个档案包。"""
    pkg = ArchivePackage(
        package_id=package_id,
        fragments=fragments,
        clauses=clauses,
        pages=pages,
        clerk_key_id=next(iter({p.transcriber_key_id for p in pages})),  # placeholder
        created_at=clock.iso(),
    )
    # 次序 1：档主签原版片段与条款（真实文书来源）。
    owner_ids = {f.owner_key_id for f in fragments} | {c.owner_key_id for c in clauses}
    if len(owner_ids) != 1:
        raise LicenseError("一个档案包内档主钥匙必须一致")
    owner_key = owner_ids.pop()
    if ring.role_of(owner_key) != ROLE_OWNER:
        raise LicenseError("片段/条款必须由档主角色钥匙签发")
    pkg.envelopes["1-owner-materials"] = ring.sign(
        {
            "package_id": package_id,
            "fragments": [f.to_dict() for f in fragments],
            "clauses": [c.to_dict() for c in clauses],
        },
        owner_key,
    )
    # 次序 2：转录人签转录页及其来源标注。
    scribe_ids = {p.transcriber_key_id for p in pages}
    if len(scribe_ids) != 1:
        raise LicenseError("一个档案包内转录人钥匙必须一致")
    scribe_key = scribe_ids.pop()
    if ring.role_of(scribe_key) != ROLE_TRANSCRIBER:
        raise LicenseError("转录页必须由转录人角色钥匙签发")
    pkg.envelopes["2-transcription"] = ring.sign(
        {"package_id": package_id, "pages": [p.to_dict() for p in pages]},
        scribe_key,
    )
    # 次序 3：发件席核对绑定关系后封签整包。
    problems = verify_bindings(pkg)
    if problems:
        raise LicenseError("发件席封签前发现绑定问题: " + "; ".join(problems))
    clerk_candidates = [k for k, m in ring.keys.items() if m["role"] == ROLE_CLERK]
    if not clerk_candidates:
        raise LicenseError("钥匙环中无发件席钥匙")
    clerk_key = clerk_candidates[0]
    pkg.clerk_key_id = clerk_key
    pkg.envelopes["3-clerk-seal"] = ring.sign(
        {
            "package_id": package_id,
            "owner_envelope_fp": canonical_sha256(pkg.envelopes["1-owner-materials"]),
            "transcription_envelope_fp": canonical_sha256(
                pkg.envelopes["2-transcription"]
            ),
            "created_at": pkg.created_at,
        },
        clerk_key,
    )
    return pkg


def verify_bindings(pkg: ArchivePackage) -> list[str]:
    """只按实际指纹与条款绑定核对，绝不按标题相同归并。"""
    problems: list[str] = []
    known_fps = {f.fingerprint() for f in pkg.fragments}
    clause_map = {c.clause_id: c for c in pkg.clauses}
    for page in pkg.pages:
        for entry in page.entries:
            if entry.original_fingerprint not in known_fps:
                problems.append(
                    f"{page.page_id}#{entry.entry_no}: 原版指纹在包内无对应片段"
                )
                continue
            clause = clause_map.get(entry.source_clause_id)
            if clause is None:
                problems.append(
                    f"{page.page_id}#{entry.entry_no}: 来源条款 {entry.source_clause_id} 不存在"
                )
                continue
            if entry.original_fingerprint not in clause.fragment_fingerprints:
                problems.append(
                    f"{page.page_id}#{entry.entry_no}: 片段不在条款 "
                    f"{clause.clause_id} 的获准清单内"
                )
    return problems


def verify_package(ring: KeyRing, pkg_dict: dict[str, Any]) -> tuple[bool, list[str]]:
    """独立核验：信封签名、角色、次序、指纹绑定、内容防篡改。"""
    problems: list[str] = []
    envelopes = pkg_dict.get("envelopes", {})
    order = pkg_dict.get("sealing_order", list(envelopes.keys()))
    if order != list(envelopes.keys()):
        problems.append("封签次序字段与实际信封顺序不一致")
    expected_order = ["1-owner-materials", "2-transcription", "3-clerk-seal"]
    legacy = any(env.get("schema") == SCHEMA_V1 for env in envelopes.values())
    if not legacy and order[:3] != expected_order:
        problems.append(f"生效次序错误，应为 {expected_order}，实为 {order}")
    for name, envelope in envelopes.items():
        ok, detail = ring.verify(envelope)
        if not ok:
            problems.append(f"信封 {name} 验签失败: {detail}")
    # 重建领域对象并核对绑定与内容指纹（任何字节被改都会在这里暴露）。
    fragments = [Fragment(**f) for f in pkg_dict.get("fragments", [])]
    clauses = [Clause(**c) for c in pkg_dict.get("clauses", [])]
    pages = [
        TranscriptionPage(
            page_id=p["page_id"],
            title=p["title"],
            entries=[PageEntry(**e) for e in p["entries"]],
            transcriber_key_id=p["transcriber_key_id"],
        )
        for p in pkg_dict.get("pages", [])
    ]
    rebuilt = ArchivePackage(
        package_id=pkg_dict["package_id"],
        fragments=fragments,
        clauses=clauses,
        pages=pages,
        clerk_key_id=pkg_dict.get("clerk_key_id", ""),
        created_at=pkg_dict.get("created_at", ""),
        envelopes=envelopes,
    )
    # 信封里签的内容必须与包内明文逐字节一致（canonical 哈希比对）。
    owner_env_data = envelopes.get("1-owner-materials", {}).get("data", {})
    if owner_env_data:
        if canonical_sha256(
            {
                "package_id": pkg_dict["package_id"],
                "fragments": [f.to_dict() for f in fragments],
                "clauses": [c.to_dict() for c in clauses],
            }
        ) != canonical_sha256(owner_env_data):
            problems.append("片段/条款明文与档主信封所签内容不一致（疑似篡改）")
    scribe_env_data = envelopes.get("2-transcription", {}).get("data", {})
    if scribe_env_data:
        if canonical_sha256(
            {"package_id": pkg_dict["package_id"],
             "pages": [p.to_dict() for p in pages]}
        ) != canonical_sha256(scribe_env_data):
            problems.append("转录页明文与转录人信封所签内容不一致（疑似篡改）")
    problems.extend(verify_bindings(rebuilt))
    return (not problems), problems


# --------------------------------------------------------------------------- #
# 身份对照登记处（中心治理角色签发）
# --------------------------------------------------------------------------- #
@dataclass
class IdentityLink:
    """异馆本地身份 -> 全合作社唯一私有读者身份。"""
    private_id: str
    branch_id: str
    local_reader_id: str
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class IdentityRegistry:
    def __init__(self, ring: KeyRing, governance_key_id: str, clock: Clock):
        self.ring = ring
        self.key_id = governance_key_id
        self.clock = clock
        self.links: list[IdentityLink] = []
        self.envelope: Optional[dict[str, Any]] = None

    def add(self, private_id: str, branch_id: str, local_reader_id: str,
            note: str = "") -> IdentityLink:
        for link in self.links:
            if link.branch_id == branch_id and link.local_reader_id == local_reader_id:
                if link.private_id != private_id:
                    raise LicenseError(
                        f"同一本地身份 {branch_id}/{local_reader_id} 被对照给两个私有身份"
                    )
        link = IdentityLink(private_id, branch_id, local_reader_id, note)
        self.links.append(link)
        return link

    def seal(self) -> dict[str, Any]:
        payload = {
            "issued_at": self.clock.iso(),
            "links": [l.to_dict() for l in self.links],
        }
        self.envelope = self.ring.sign(payload, self.key_id)
        return self.envelope

    def resolve(self, branch_id: str, local_reader_id: str) -> Optional[str]:
        for link in self.links:
            if link.branch_id == branch_id and link.local_reader_id == local_reader_id:
                return link.private_id
        return None

    def verify(self) -> tuple[bool, str]:
        if self.envelope is None:
            return False, "身份对照尚未封签"
        return self.ring.verify(self.envelope)


# --------------------------------------------------------------------------- #
# 裁决结果与实发回条
# --------------------------------------------------------------------------- #
ISSUED = "ISSUED"
DENIED = "DENIED"
LATE_WITHDRAWN = "LATE_WITHDRAWN"
DEFERRED_OFFLINE = "DEFERRED_OFFLINE"

# 拒绝原因码
R_UNKNOWN_READER = "UNKNOWN_READER"
R_BAD_PACKAGE = "BAD_PACKAGE"
R_PAGE_NOT_FOUND = "PAGE_NOT_FOUND"
R_BINDING_MISMATCH = "BINDING_MISMATCH"
R_CLAUSE_NOT_FOUND = "CLAUSE_NOT_FOUND"
R_OUTSIDE_VALIDITY = "OUTSIDE_VALIDITY"
R_CLAUSE_SUSPENDED = "CLAUSE_SUSPENDED"
R_PURPOSE_NOT_ALLOWED = "PURPOSE_NOT_ALLOWED"
R_CAP_EXHAUSTED = "CAP_EXHAUSTED"
R_REGISTRY_SIGNATURE = "REGISTRY_SIGNATURE"


@dataclass
class DispatchRequest:
    request_id: str
    branch_id: str
    local_reader_id: str
    package_id: str
    page_id: str
    purpose: str
    requested_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Grant:
    """一条实发记录：同一条款同一私有身份全局只允许一条。"""
    clause_id: str
    private_id: str
    request_id: str
    branch_id: str
    package_id: str
    page_id: str
    entry_no: int
    original_fingerprint: str
    purpose: str
    granted_at: str
    receipt_id: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Decision:
    status: str
    request_id: str
    branch_id: str
    private_id: Optional[str]
    page_id: str
    reasons: list[str] = field(default_factory=list)
    grants: list[Grant] = field(default_factory=list)
    decided_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "request_id": self.request_id,
            "branch_id": self.branch_id,
            "private_id": self.private_id,
            "page_id": self.page_id,
            "reasons": self.reasons,
            "grants": [g.to_dict() for g in self.grants],
            "decided_at": self.decided_at,
        }


# --------------------------------------------------------------------------- #
# 中心：总账、原子裁决、暂停、迟到撤回、跨馆对账
# --------------------------------------------------------------------------- #
class CentralService:
    def __init__(self, ring: KeyRing, registry: IdentityRegistry, clock: Clock):
        self.ring = ring
        self.registry = registry
        self.clock = clock
        self._lock = threading.RLock()
        self.packages: dict[str, ArchivePackage] = {}
        # clause_id -> set(private_id)；同一身份跨馆跨版只计一次
        self._occupied: dict[str, set[str]] = {}
        self.grants: list[Grant] = []
        self.decisions: dict[str, Decision] = {}
        self.suspended: set[str] = set()
        self._seq = 0
        self._governance_key = next(
            k for k, m in ring.keys.items() if m["role"] == ROLE_GOVERNANCE
        )

    # -- 档案包注册（分馆只传 package_id，内容以中心留存的获签包为准） -- #
    def register_package(self, pkg: ArchivePackage) -> None:
        ok, problems = verify_package(self.ring, pkg.to_dict())
        if not ok:
            raise LicenseError("档案包验签失败，拒绝注册: " + "; ".join(problems))
        with self._lock:
            self.packages[pkg.package_id] = pkg
            for clause in pkg.clauses:
                self._occupied.setdefault(clause.clause_id, set())

    def suspend_clause(self, clause_id: str) -> None:
        """暂停授权：不发新摘录，旧实发记录保留。"""
        with self._lock:
            if clause_id not in self._occupied:
                raise LicenseError(f"未知条款 {clause_id}")
            self.suspended.add(clause_id)
            for pkg in self.packages.values():
                clause = pkg.clause(clause_id)
                if clause is not None:
                    clause.suspended = True

    def ledger(self, clause_id: str) -> dict[str, Any]:
        with self._lock:
            occupied = sorted(self._occupied.get(clause_id, set()))
            cap = None
            for pkg in self.packages.values():
                clause = pkg.clause(clause_id)
                if clause is not None:
                    cap = clause.reader_cap
            return {
                "clause_id": clause_id,
                "reader_cap": cap,
                "occupied_count": len(occupied),
                "remaining": None if cap is None else cap - len(occupied),
                "suspended": clause_id in self.suspended,
                "occupied_private_ids": occupied,
            }

    def grants_for(self, private_id: str) -> list[Grant]:
        with self._lock:
            return [g for g in self.grants if g.private_id == private_id]

    def find_grant(self, clause_id: str, private_id: str) -> Optional[Grant]:
        with self._lock:
            for g in self.grants:
                if g.clause_id == clause_id and g.private_id == private_id:
                    return g
        return None

    def _next_receipt_id(self) -> str:
        self._seq += 1
        return f"RCP-{self.clock.now().strftime('%Y%m%d')}-{self._seq:05d}"

    # -- 核心裁决（整页全有或全无；锁内原子，保证跨馆合计不超限） -- #
    def dispatch(self, req: DispatchRequest) -> Decision:
        with self._lock:
            moment = self.clock.now()
            decision = self._evaluate_locked(req, moment)
            self.decisions[req.request_id] = decision
            return decision

    def _evaluate_locked(self, req: DispatchRequest, moment: datetime) -> Decision:
        def deny(reason: str, *extra: str) -> Decision:
            reasons = [reason, *extra]
            return Decision(
                DENIED, req.request_id, req.branch_id, None, req.page_id,
                reasons=reasons, decided_at=self.clock.iso(),
            )

        # 1) 身份对照必须来自有效治理签名，且能查到本馆本地身份。
        ok, detail = self.registry.verify()
        if not ok:
            return deny(R_REGISTRY_SIGNATURE, detail)
        private_id = self.registry.resolve(req.branch_id, req.local_reader_id)
        if private_id is None:
            return deny(R_UNKNOWN_READER, f"{req.branch_id}/{req.local_reader_id}")

        # 2) 档案包必须是中心留存且验签通过的真实获签包。
        pkg = self.packages.get(req.package_id)
        if pkg is None:
            d = deny(R_BAD_PACKAGE, f"中心未注册档案包 {req.package_id}")
            d.private_id = private_id
            return d
        page = pkg.page(req.page_id)
        if page is None:
            d = deny(R_PAGE_NOT_FOUND, req.page_id)
            d.private_id = private_id
            return d

        # 3) 逐条核对实际绑定（不看标题），并预演全部条件。
        staged: list[tuple[Clause, PageEntry, Optional[Grant]]] = []
        reasons: list[str] = []
        for entry in page.entries:
            clause = pkg.clause(entry.source_clause_id)
            if clause is None:
                reasons.append(f"{R_CLAUSE_NOT_FOUND}:{entry.source_clause_id}")
                continue
            # 发件席关系认可：条目指纹必须真实落在条款获准清单内。
            if entry.original_fingerprint not in clause.fragment_fingerprints:
                reasons.append(
                    f"{R_BINDING_MISMATCH}:{page.page_id}#{entry.entry_no}"
                )
                continue
            if not clause.active_at(moment):
                reasons.append(f"{R_OUTSIDE_VALIDITY}:{clause.clause_id}")
                continue
            if clause.clause_id in self.suspended:
                reasons.append(f"{R_CLAUSE_SUSPENDED}:{clause.clause_id}")
                continue
            if req.purpose not in clause.allowed_purposes:
                reasons.append(f"{R_PURPOSE_NOT_ALLOWED}:{clause.clause_id}")
                continue
            existing = self.find_grant(clause.clause_id, private_id)
            if existing is None:
                occupied = self._occupied.setdefault(clause.clause_id, set())
                if len(occupied) >= clause.reader_cap:
                    reasons.append(f"{R_CAP_EXHAUSTED}:{clause.clause_id}")
                    continue
            staged.append((clause, entry, existing))

        if reasons:
            # 整页拒绝：一条都不写入，不占任何名额。
            d = Decision(
                DENIED, req.request_id, req.branch_id, private_id, req.page_id,
                reasons=sorted(reasons), decided_at=self.clock.iso(),
            )
            return d

        # 4) 全部满足 → 原子落账。老名额续领复用既有 Grant，不增计。
        grants: list[Grant] = []
        for clause, entry, existing in staged:
            if existing is not None:
                grants.append(existing)  # 续领/异版：同一读者同一条款只计一次
                continue
            receipt_id = self._next_receipt_id()
            grant = Grant(
                clause_id=clause.clause_id,
                private_id=private_id,
                request_id=req.request_id,
                branch_id=req.branch_id,
                package_id=req.package_id,
                page_id=req.page_id,
                entry_no=entry.entry_no,
                original_fingerprint=entry.original_fingerprint,
                purpose=req.purpose,
                granted_at=self.clock.iso(),
                receipt_id=receipt_id,
            )
            self._occupied[clause.clause_id].add(private_id)
            self.grants.append(grant)
            grants.append(grant)

        return Decision(
            ISSUED, req.request_id, req.branch_id, private_id, req.page_id,
            grants=grants, decided_at=self.clock.iso(),
        )

    def withdraw(self, request_id: str) -> Decision:
        """正式收件后撤回：来迟的一页不能占名额；已实发则记迟后撤回。"""
        with self._lock:
            decision = self.decisions.get(request_id)
            if decision is None:
                raise LicenseError(f"无此申请 {request_id}，无从撤回")
            if decision.status == LATE_WITHDRAWN:
                return decision
            if decision.status == ISSUED:
                # 迟后撤回：实发记录保留（题目要求记录迟后撤回），
                # 名额是否释放由档主政策决定；本实现保留占用并留痕。
                decision.status = LATE_WITHDRAWN
                decision.reasons.append("WITHDRAWN_AFTER_DELIVERY:GRANT_KEPT_FOR_AUDIT")
            else:
                decision.status = LATE_WITHDRAWN
                decision.reasons.append("WITHDRAWN_BEFORE_DELIVERY:NO_SLOT_USED")
            return decision

    def issue_receipt_envelope(self, decision: Decision) -> dict[str, Any]:
        """中心治理钥匙对实发结果签回条（公开可验）。"""
        if decision.status not in (ISSUED, LATE_WITHDRAWN):
            raise LicenseError("只有实发裁决可以出回条")
        payload = {
            "decision": decision.to_dict(),
            "ledger_snapshot": {
                c: self.ledger(c) for c in {g.clause_id for g in decision.grants}
            },
        }
        return self.ring.sign(payload, self._governance_key)

    def reconcile_state(self) -> dict[str, Any]:
        """供分馆回连后拉取的全量对账视图。"""
        with self._lock:
            return {
                "grants": [g.to_dict() for g in self.grants],
                "occupied": {c: sorted(ids) for c, ids in self._occupied.items()},
                "suspended": sorted(self.suspended),
                "decisions": {rid: d.to_dict() for rid, d in self.decisions.items()},
            }


# --------------------------------------------------------------------------- #
# 分馆：本地身份、现场用途申请、离线续发老客、回连重放
# --------------------------------------------------------------------------- #
class Branch:
    def __init__(self, branch_id: str, ring: KeyRing, center: CentralService,
                 clock: Clock):
        self.branch_id = branch_id
        self.ring = ring
        self.center = center
        self.clock = clock
        self.online = True
        # 本地已核身份：local_reader_id -> 备注
        self.verified_locals: dict[str, str] = {}
        # 从中心对账得到的确认实发缓存：(clause_id, private_id) -> Grant
        self.confirmed: dict[tuple[str, str], Grant] = {}
        self.pending: list[DispatchRequest] = []
        self.last_decisions: list[Decision] = []
        self._req_seq = 0

    def enroll_local(self, local_reader_id: str, note: str = "") -> None:
        self.verified_locals[local_reader_id] = note

    def _request_id(self) -> str:
        self._req_seq += 1
        return f"REQ-{self.branch_id}-{self._req_seq:04d}"

    def go_offline(self) -> None:
        self.online = False

    def go_online(self) -> None:
        if self.online:
            return
        self.online = True
        self.reconcile()
        self.replay_pending()

    def reconcile(self) -> dict[str, Any]:
        """回连对账：拉中心总账，核清同一人在别馆已占名额。"""
        state = self.center.reconcile_state()
        before = len(self.confirmed)
        for g_dict in state["grants"]:
            grant = Grant(**g_dict)
            self.confirmed[(grant.clause_id, grant.private_id)] = grant
        return {"pulled_grants": len(state["grants"]), "cached_before": before,
                "cached_after": len(self.confirmed)}

    def replay_pending(self) -> list[Decision]:
        outcomes: list[Decision] = []
        queued = list(self.pending)
        self.pending.clear()
        for req in queued:
            outcomes.append(self.center.dispatch(req))
        self.last_decisions.extend(outcomes)
        return outcomes

    def apply(self, local_reader_id: str, package_id: str, page_id: str,
              purpose: str) -> Decision:
        """现场借阅申请入口。"""
        req = DispatchRequest(
            request_id=self._request_id(),
            branch_id=self.branch_id,
            local_reader_id=local_reader_id,
            package_id=package_id,
            page_id=page_id,
            purpose=purpose,
            requested_at=self.clock.iso(),
        )
        if self.online:
            decision = self.center.dispatch(req)
            self.last_decisions.append(decision)
            if decision.status == ISSUED:
                for g in decision.grants:
                    self.confirmed[(g.clause_id, g.private_id)] = g
            return decision

        # 失联模式：只给能安全确认的老客续发，新客暂缓。
        private_id = self.center.registry.resolve(self.branch_id, local_reader_id)
        if private_id is None or local_reader_id not in self.verified_locals:
            self.pending.append(req)
            return Decision(
                DEFERRED_OFFLINE, req.request_id, self.branch_id, private_id,
                page_id, reasons=["NEW_READER_HELD_OFFLINE"],
                decided_at=self.clock.iso(),
            )
        pkg = self.center.packages.get(package_id)
        if pkg is None or pkg.page(page_id) is None:
            self.pending.append(req)
            return Decision(
                DEFERRED_OFFLINE, req.request_id, self.branch_id, private_id,
                page_id, reasons=["PACKAGE_UNAVAILABLE_OFFLINE_HELD"],
                decided_at=self.clock.iso(),
            )
        page = pkg.page(page_id)
        # 老客续发的安全条件：本页每条条目所涉条款，此人都已有确认实发，
        # 且用途仍在条款许可内、条款未暂停、仍在有效期。
        needed = [(e.source_clause_id, e.original_fingerprint, e.entry_no)
                  for e in page.entries]
        cached_grants: list[Grant] = []
        for clause_id, fp, entry_no in needed:
            grant = self.confirmed.get((clause_id, private_id))
            clause = pkg.clause(clause_id)
            if grant is None or clause is None:
                self.pending.append(req)
                return self._defer(req, private_id, "NO_CONFIRMED_GRANT_FOR_CLAUSE")
            if clause.clause_id in self.center.suspended or not clause.active_at(
                self.clock.now()
            ) or purpose not in clause.allowed_purposes:
                self.pending.append(req)
                return self._defer(req, private_id, "TERMS_NO_LONGER_SATISFIED")
            cached_grants.append(grant)
        # 安全续发：复用既有名额，零新增占用，分馆钥匙出本地续发凭据。
        decision = Decision(
            ISSUED, req.request_id, self.branch_id, private_id, page_id,
            grants=cached_grants, decided_at=self.clock.iso(),
        )
        decision.reasons.append("OFFLINE_RENEWAL_REUSED_CONFIRMED_SLOT")
        self.last_decisions.append(decision)
        return decision

    def _defer(self, req: DispatchRequest, private_id: Optional[str],
               reason: str) -> Decision:
        return Decision(
            DEFERRED_OFFLINE, req.request_id, self.branch_id, private_id,
            req.page_id, reasons=[reason], decided_at=self.clock.iso(),
        )

    def branch_receipt_envelope(self, decision: Decision) -> dict[str, Any]:
        branch_key = next(
            k for k, m in self.ring.keys.items() if m["role"] == ROLE_BRANCH
            and k.endswith(self.branch_id)
        )
        return self.ring.sign(
            {"branch_id": self.branch_id, "decision": decision.to_dict()},
            branch_key,
        )


# --------------------------------------------------------------------------- #
# 审核员视角：页用了哪些限次来源、回核原文、隐私过滤
# --------------------------------------------------------------------------- #
class Auditor:
    def __init__(self, center: CentralService):
        self.center = center

    def sources_of_page(self, package_id: str, page_id: str) -> dict[str, Any]:
        """任一页实际用到哪些限次来源（按实际绑定，不按标题）。"""
        pkg = self.center.packages[package_id]
        page = pkg.page(page_id)
        if page is None:
            raise LicenseError(f"包内无此页 {page_id}")
        rows = []
        for entry in page.entries:
            clause = pkg.clause(entry.source_clause_id)
            fragment = pkg.fragment_by_fp(entry.original_fingerprint)
            ledger = self.center.ledger(entry.source_clause_id)
            rows.append({
                "entry_no": entry.entry_no,
                "rendered_fingerprint": entry.rendered_fingerprint(),
                "source_clause_id": entry.source_clause_id,
                "clause_version": None if clause is None else clause.version,
                "original_fingerprint": entry.original_fingerprint,
                "original_fragment_id": None if fragment is None else fragment.fragment_id,
                "reader_cap": None if clause is None else clause.reader_cap,
                "occupied": ledger["occupied_count"],
                "remaining": ledger["remaining"],
                "suspended": ledger["suspended"],
            })
        return {"package_id": package_id, "page_id": page_id, "title": page.title,
                "sources": rows}

    def trace_original(self, package_id: str, page_id: str) -> dict[str, Any]:
        """生疏摘页回核：排版指纹 → 原版片段文字与条款获准清单。"""
        pkg = self.center.packages[package_id]
        page = pkg.page(page_id)
        chain = []
        for entry in page.entries:
            fragment = pkg.fragment_by_fp(entry.original_fingerprint)
            clause = pkg.clause(entry.source_clause_id)
            chain.append({
                "entry_no": entry.entry_no,
                "rendered_text": entry.rendered_text,
                "rendered_fingerprint": entry.rendered_fingerprint(),
                "original_fingerprint": entry.original_fingerprint,
                "original_text": None if fragment is None else fragment.text,
                "matched_original": fragment is not None,
                "clause_id": entry.source_clause_id,
                "clause_covers_fragment": (
                    clause is not None
                    and entry.original_fingerprint in clause.fragment_fingerprints
                ),
            })
        return {"package_id": package_id, "page_id": page_id, "trace": chain}

    def reader_view(self, private_id: str, *, is_auditor: bool = False,
                    viewer_private_id: Optional[str] = None) -> dict[str, Any]:
        """普通读者视角不得公布他人身份；审核员可见全量占用。"""
        grants = self.center.grants_for(private_id)
        view: dict[str, Any] = {
            "viewer": ("AUDITOR" if is_auditor else "READER"),
            "private_id": private_id,
            "grants": [g.to_dict() for g in grants],
        }
        if is_auditor:
            view["all_ledgers"] = {
                c: self.center.ledger(c) for c in sorted(self.center._occupied)
            }
        else:
            # 普通读者只能看名额计数，不暴露任何他人私有身份。
            view["ledgers_public"] = {
                c: {k: v for k, v in self.center.ledger(c).items()
                    if k != "occupied_private_ids"}
                for c in sorted(self.center._occupied)
            }
            if viewer_private_id is not None and viewer_private_id != private_id:
                view["warning"] = "不得查询他人身份记录"
        return view


# --------------------------------------------------------------------------- #
# 旧包构造器：用旧见证钥匙按 v1 schema 签一个历史包，验证旧包继续可用。
# --------------------------------------------------------------------------- #
def build_legacy_package(ring: KeyRing, legacy_key_id: str,
                         package_id: str, fragments: list[Fragment],
                         clauses: list[Clause], pages: list[TranscriptionPage],
                         clock: Clock) -> dict[str, Any]:
    """模拟旧制度当年签发的档案包（v1 信封，无角色字段）。"""
    from .common import sign_canonical  # 直接调用以绕过 v2 角色限制

    pkg = ArchivePackage(
        package_id=package_id, fragments=fragments, clauses=clauses, pages=pages,
        clerk_key_id=legacy_key_id, created_at=clock.iso(),
    )
    owner_payload = {
        "package_id": package_id,
        "fragments": [f.to_dict() for f in fragments],
        "clauses": [c.to_dict() for c in clauses],
    }
    scribe_payload = {
        "package_id": package_id,
        "pages": [p.to_dict() for p in pages],
    }
    pkg.envelopes["1-owner-materials"] = {
        "schema": SCHEMA_V1,
        "algorithm": "Ed25519",
        "key_id": legacy_key_id,
        "data": owner_payload,
        "signature_b64": sign_canonical(owner_payload, ring.priv(legacy_key_id)),
    }
    pkg.envelopes["2-transcription"] = {
        "schema": SCHEMA_V1,
        "algorithm": "Ed25519",
        "key_id": legacy_key_id,
        "data": scribe_payload,
        "signature_b64": sign_canonical(scribe_payload, ring.priv(legacy_key_id)),
    }
    return pkg.to_dict()


def save_json(path: str | Path, obj: Any) -> Path:
    return write_json(path, obj)


def load_json(path: str | Path) -> Any:
    return read_json(path)
