"""
idor_agent.py
================
CyberMind X - IDOR & Parameter Tampering Agent
يكتشف Insecure Direct Object References عبر:
1) تجميع قوالب المسارات من Knowledge Graph (استبدال المعرّفات الرقمية/UUID بـ {ID})
2) اختبار الوصول المتقاطع بين الأدوار لنفس القيمة الفعلية (Horizontal/Vertical IDOR)
3) اختبار التحوير التسلسلي (Sequential ID Guessing) للمعرّفات الرقمية
4) استخدام "تحكم سلبي" (قيمة غير موجودة) لتمييز البيانات الحقيقية عن الصفحات العامة

كل قرار حتمي - لا يعتمد على LLM. كل طلب يمر عبر PolicyEngine (ActionType.AUTH_TEST).
"""

from __future__ import annotations
import re
import json
import time
import random
import hashlib
import sqlite3
import argparse
from dataclasses import dataclass, field
from typing import Optional
from collections import defaultdict

from policy_engine import Action, ActionType, PolicyEngine, Decision
from auth_crawler import AuthenticatedCrawler, Credential
from auth_session import Session, ANONYMOUS_SESSION
from validation_agent import DENIAL_KEYWORDS, SENSITIVE_DATA_MARKERS, contains_any
from feedback_store import FeedbackStore


# ============================================================
# 1) أنماط اكتشاف المعرّفات داخل المسار (Path & Query)
# ============================================================

PATH_NUMERIC_RE = re.compile(r'/(\d{1,12})(?=/|$|\?)')
PATH_UUID_RE = re.compile(
    r'/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?=/|$|\?)'
)
ID_LIKE_KEY_RE = re.compile(r'(?i)(^|_)id(s)?$')


@dataclass
class IDCandidate:
    kind: str            # path_numeric | path_uuid | query_numeric
    value: str
    span: tuple           # (start, end) داخل السلسلة الكاملة للمسار
    query_key: Optional[str] = None


def find_id_candidate(path: str) -> Optional[IDCandidate]:
    """يبحث عن أرجح معرّف قابل للتلاعب في المسار - يفضّل آخر segment في الـ path"""
    query_pos = path.find("?")
    base = path if query_pos == -1 else path[:query_pos]

    uuid_matches = list(PATH_UUID_RE.finditer(base))
    if uuid_matches:
        m = uuid_matches[-1]
        return IDCandidate(kind="path_uuid", value=m.group(1), span=m.span(1))

    numeric_matches = list(PATH_NUMERIC_RE.finditer(base))
    if numeric_matches:
        m = numeric_matches[-1]
        return IDCandidate(kind="path_numeric", value=m.group(1), span=m.span(1))

    if query_pos != -1:
        query = path[query_pos + 1:]
        for kv in query.split("&"):
            if "=" not in kv:
                continue
            k, v = kv.split("=", 1)
            if ID_LIKE_KEY_RE.search(k) and v.isdigit():
                idx = path.rfind(f"{k}={v}")
                if idx != -1:
                    start = idx + len(k) + 1
                    end = start + len(v)
                    return IDCandidate(kind="query_numeric", value=v, span=(start, end), query_key=k)
    return None


def build_template(path: str, candidate: IDCandidate) -> str:
    s, e = candidate.span
    return path[:s] + "{ID}" + path[e:]


def substitute_id(path: str, candidate: IDCandidate, new_value) -> str:
    s, e = candidate.span
    return path[:s] + str(new_value) + path[e:]


# ============================================================
# 2) توليد قيم تحوير للمعرّفات الرقمية
# ============================================================

def generate_numeric_mutations(value: str) -> list[str]:
    n = int(value)
    candidates = {n - 1, n + 1, n - 10, n + 10}
    candidates = {c for c in candidates if c > 0}
    return [str(c) for c in candidates]


def generate_negative_control(candidate: IDCandidate) -> str:
    """يولّد قيمة يُفترض قطعًا أنها غير موجودة - لتمييز الرد العام عن رد فعلي خاص بمورد"""
    if candidate.kind == "path_uuid":
        import uuid as uuid_lib
        return str(uuid_lib.uuid4())
    else:
        return str(random.randint(900_000_000, 999_999_999))


# ============================================================
# 3) نموذج بيانات نتيجة الاختبار
# ============================================================

@dataclass
class ProbeResult:
    role: str
    value: str
    status: Optional[int]
    body: str
    content_hash: str = ""

    def __post_init__(self):
        self.content_hash = hashlib.md5((self.body or "").encode(errors="ignore")).hexdigest()

    @property
    def looks_like_denial(self) -> bool:
        return bool(contains_any(self.body, DENIAL_KEYWORDS))

    @property
    def has_sensitive_data(self) -> bool:
        return bool(contains_any(self.body, SENSITIVE_DATA_MARKERS))

    @property
    def is_success(self) -> bool:
        return self.status == 200 and not self.looks_like_denial and bool(self.body)


@dataclass
class IDORFinding:
    h_type: str
    title: str
    description: str
    confidence: str
    target: str
    evidence: dict
    status: str


# ============================================================
# 4) الوكيل الرئيسي
# ============================================================

class IDORAgent:
    AGENT_NAME = "IDORAgent"
    MAX_TEMPLATES_PER_RUN = 60     # حماية من إغراق الهدف بطلبات كثيرة جدًا
    SNIPPET_LEN = 500

    def __init__(self, db_path: str, policy_engine: PolicyEngine,
                 crawler: AuthenticatedCrawler, role_credentials: dict[str, Credential],
                 feedback_store: Optional[FeedbackStore] = None,
                 engagement_id: str = "unknown"):
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self.engine = policy_engine
        self.crawler = crawler
        self.role_credentials = role_credentials
        self.feedback_store = feedback_store
        self.engagement_id = engagement_id
        self._session_cache: dict[str, Session] = {}

    # --------------------------------------------------------
    def _get_session(self, role_name: str) -> Optional[Session]:
        if role_name == "anonymous":
            return ANONYMOUS_SESSION
        if role_name in self._session_cache:
            return self._session_cache[role_name]
        credential = self.role_credentials.get(role_name)
        if not credential:
            return None
        session = self.crawler.login(credential)
        if session is not None:
            self._session_cache[role_name] = session
        return session

    def _privilege_of(self, role_name: str) -> int:
        cred = self.role_credentials.get(role_name)
        return cred.privilege_level if cred else 0

    # --------------------------------------------------------
    def _probe(self, path: str, role_name: str, session: Session) -> Optional[ProbeResult]:
        target = f"{self.crawler.scheme}://{self.crawler.host}{path}"
        action = Action(agent_name=self.AGENT_NAME, action_type=ActionType.AUTH_TEST,
                         target=target, description=f"IDOR probe: {path} as {role_name}")
        decision = self.engine.evaluate(action)
        if decision.decision != Decision.ALLOW:
            return None
        status, _, body = self.crawler._raw_request("GET", path, session=session)
        return ProbeResult(role=role_name, value="", status=status, body=body or "")

    # --------------------------------------------------------
    # الخطوة 1: بناء قوالب المسارات من قاعدة المعرفة
    # --------------------------------------------------------
    def _extract_templates(self) -> dict[str, dict]:
        rows = self.conn.execute("""
            SELECT e.path, r.name as role, ea.status_code
            FROM endpoints e
            JOIN endpoint_access ea ON ea.endpoint_id = e.id
            JOIN roles r ON r.id = ea.role_id
            WHERE ea.status_code = 200
        """).fetchall()

        templates: dict[str, dict] = {}

        for row in rows:
            path, role, status = row["path"], row["role"], row["status_code"]
            candidate = find_id_candidate(path)
            if not candidate:
                continue

            template = build_template(path, candidate)
            entry = templates.setdefault(template, {"candidates": {}, "sample_candidate": candidate})
            value_entry = entry["candidates"].setdefault(
                candidate.value, {"roles": set(), "candidate_obj": candidate}
            )
            value_entry["roles"].add(role)

        return templates

    # --------------------------------------------------------
    # الخطوة 2: اختبار كل قالب
    # --------------------------------------------------------
    def run(self) -> list[IDORFinding]:
        templates = self._extract_templates()
        print(f"🎯 تم استخراج {len(templates)} قالب مسار قابل للتلاعب من قاعدة المعرفة")
        print("=" * 70)

        # نستبعد القوالب المتاحة أصلًا لـ anonymous (بيانات عامة، لا علاقة لها بـ IDOR)
        eligible_templates = {}
        for template, data in templates.items():
            all_roles = set()
            for v in data["candidates"].values():
                all_roles |= v["roles"]
            if "anonymous" in all_roles:
                continue
            eligible_templates[template] = data

        eligible_templates = dict(list(eligible_templates.items())[:self.MAX_TEMPLATES_PER_RUN])
        print(f"🔬 سيتم اختبار {len(eligible_templates)} قالب (بعد استبعاد الموارد العامة)")

        findings: list[IDORFinding] = []
        tested_count, positive_count = 0, 0

        for template, data in eligible_templates.items():
            result = self._test_template(template, data)
            tested_count += 1
            if result:
                findings.append(result)
                positive_count += 1
                self._persist(result)
                self._print_finding(result)

        print("=" * 70)
        print(f"✅ انتهى الفحص. اختُبر {tested_count} قالب، اكتُشف {positive_count} احتمال IDOR")
        return findings

    # --------------------------------------------------------
    def _test_template(self, template: str, data: dict) -> Optional[IDORFinding]:
        candidates_map: dict = data["candidates"]
        sample_candidate: IDCandidate = data["sample_candidate"]

        # كل الأدوار المتاحة للاختبار
        discovered_roles = set()
        for v in candidates_map.values():
            discovered_roles |= v["roles"]
        all_test_roles = discovered_roles | set(self.role_credentials.keys())

        # ---------- المسار 1: اختبار الوصول المتقاطع بين الهويات ----------
        cross_identity_evidence = []
        for value, meta in candidates_map.items():
            owner_roles = meta["roles"]
            test_path = template.replace("{ID}", value)

            for tester_role in all_test_roles:
                if tester_role in owner_roles:
                    continue
                if self._privilege_of(tester_role) > max((self._privilege_of(r) for r in owner_roles), default=99):
                    continue

                session = self._get_session(tester_role)
                if session is None:
                    continue

                probe = self._probe(test_path, tester_role, session)
                if probe and probe.is_success:
                    cross_identity_evidence.append({
                        "value": value, "original_role": sorted(owner_roles),
                        "tester_role": tester_role, "status": probe.status,
                        "has_sensitive_data": probe.has_sensitive_data,
                        "content_hash": probe.content_hash,
                        "snippet": probe.body[:self.SNIPPET_LEN],
                    })

        if cross_identity_evidence:
            confidence = "High" if any(e["has_sensitive_data"] for e in cross_identity_evidence) else "Medium"
            return IDORFinding(
                h_type="idor_cross_identity_access",
                title=f"احتمال IDOR: وصول متقاطع بين الهويات على القالب {template}",
                description=(
                    f"تم رصد إمكانية وصول دور/هوية لمورد تم اكتشافه أصلًا تحت هوية أخرى، "
                    f"على القالب '{template}'. عدد الحالات المؤكدة حيًا: {len(cross_identity_evidence)}. "
                    f"هذا يشير لاحتمال غياب فحص ملكية المورد (Object Ownership Check) على مستوى الخادم."
                ),
                confidence=confidence,
                target=f"{self.crawler.host}{template}",
                evidence={"template": template, "cross_identity_matches": cross_identity_evidence},
                status="validated" if confidence == "High" else "needs_human_review",
            )

        # ---------- المسار 2: التحوير التسلسلي (Sequential ID Guessing) ----------
        if sample_candidate.kind == "path_numeric" and len(candidates_map) >= 1:
            return self._test_sequential_mutation(template, sample_candidate, candidates_map, all_test_roles)

        return None

    # --------------------------------------------------------
    def _test_sequential_mutation(self, template: str, sample_candidate: IDCandidate,
                                    candidates_map: dict, all_test_roles: set) -> Optional[IDORFinding]:
        test_roles_sorted = sorted(all_test_roles, key=lambda r: self._privilege_of(r))
        if not test_roles_sorted:
            return None
        tester_role = test_roles_sorted[0]
        session = self._get_session(tester_role)
        if session is None:
            return None

        original_value = list(candidates_map.keys())[0]
        mutations = generate_numeric_mutations(original_value)
        negative_value = generate_negative_control(sample_candidate)

        negative_path = template.replace("{ID}", negative_value)
        negative_probe = self._probe(negative_path, tester_role, session)

        successful_mutations = []
        content_hashes = set()

        for mutated_value in mutations:
            mutated_path = template.replace("{ID}", mutated_value)
            probe = self._probe(mutated_path, tester_role, session)
            if probe and probe.is_success:
                successful_mutations.append({
                    "value": mutated_value, "status": probe.status,
                    "has_sensitive_data": probe.has_sensitive_data,
                    "content_hash": probe.content_hash,
                    "snippet": probe.body[:self.SNIPPET_LEN],
                })
                content_hashes.add(probe.content_hash)

        if not successful_mutations:
            return None

        negative_differs = (
            negative_probe is None or not negative_probe.is_success or
            negative_probe.content_hash not in content_hashes
        )
        content_varies = len(content_hashes) >= 1 and (
            len(content_hashes) > 1 or
            (negative_probe and negative_probe.content_hash not in content_hashes)
        )
        has_sensitive = any(m["has_sensitive_data"] for m in successful_mutations)

        if negative_differs and (content_varies or has_sensitive):
            confidence = "High" if has_sensitive and len(successful_mutations) >= 2 else "Medium"
            return IDORFinding(
                h_type="idor_sequential_enumeration",
                title=f"احتمال IDOR: تعداد تسلسلي محتمل على القالب {template}",
                description=(
                    f"الدور '{tester_role}' تمكّن من الوصول بنجاح إلى {len(successful_mutations)} "
                    f"قيمة معرّف مجاورة ({[m['value'] for m in successful_mutations]}) لم يُكتشف أي منها "
                    f"أصلًا ضمن جلسته الخاصة، بينما قيمة تحكم سلبية عشوائية ({negative_value}) "
                    f"أعطت نتيجة مختلفة. هذا يشير لاحتمال عدم وجود فحص ملكية للمورد."
                ),
                confidence=confidence,
                target=f"{self.crawler.host}{template}",
                evidence={
                    "template": template, "tester_role": tester_role,
                    "original_value": original_value, "successful_mutations": successful_mutations,
                    "negative_control_value": negative_value,
                    "negative_control_status": negative_probe.status if negative_probe else None,
                },
                status="validated" if confidence == "High" else "needs_human_review",
            )

        return None

    # --------------------------------------------------------
    def _persist(self, finding: IDORFinding):
        cur = self.conn.execute(
            """INSERT INTO hypotheses (h_type, title, description, confidence, evidence, target, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (finding.h_type, finding.title, finding.description, finding.confidence,
             json.dumps(finding.evidence, ensure_ascii=False), finding.target,
             finding.status, time.time())
        )
        hypothesis_id = cur.lastrowid

        self.conn.execute(
            """INSERT INTO validation_evidence (hypothesis_id, verdict, details, created_at)
               VALUES (?, ?, ?, ?)""",
            (hypothesis_id, "confirmed" if finding.status == "validated" else "needs_human",
             json.dumps(finding.evidence, ensure_ascii=False), time.time())
        )
        self.conn.commit()

        # تغذية مخزن التعلّم المركزي
        if self.feedback_store is not None:
            system_verdict = "confirmed" if finding.status == "validated" else "rejected"
            self.feedback_store.record_system_verdict(
                engagement_id=self.engagement_id, hypothesis_id=hypothesis_id,
                h_type=finding.h_type, target=finding.target, verdict=system_verdict,
                source_agent="IDORAgent",
            )

    def _print_finding(self, finding: IDORFinding):
        icon = "🔴" if finding.confidence == "High" else "🟡"
        print(f"{icon} [{finding.confidence:6}] ({finding.h_type}) {finding.title}")

    def close(self):
        self.conn.close()


# ============================================================
# 5) نقطة التشغيل المستقلة
# ============================================================

def main():
    from policy_engine import Scope

    parser = argparse.ArgumentParser(description="CyberMind X - IDOR & Parameter Tampering Agent")
    parser.add_argument("--db", required=True, help="مسار knowledge_graph.db")
    parser.add_argument("--host", required=True)
    parser.add_argument("--scheme", default="https", choices=["http", "https"])
    args = parser.parse_args()

    scope = Scope(
        engagement_id="ENG-IDOR-SCAN",
        allowed_domains=[args.host, f"*.{args.host.split('.', 1)[-1]}"],
        allowed_ip_ranges=[], denied_patterns=[],
        allow_active_recon=True, allow_mutating_requests=False, allow_exploit_attempts=False,
        max_requests_per_minute=150, requires_human_approval_above_risk=4,
    )
    engine = PolicyEngine(scope, audit_log_path="idor_scan_audit.jsonl")

    base_url = f"{args.scheme}://{args.host}"
    crawler = AuthenticatedCrawler(engine, engagement_id=scope.engagement_id, base_url=base_url)

    role_credentials = {}

    agent = IDORAgent(args.db, engine, crawler, role_credentials)
    agent.run()
    agent.close()

    print(f"\n🔒 سلامة سجل التدقيق: "
          f"{'✅ سليم' if engine.audit_logger.verify_integrity() else '❌ تم العبث به'}")


if __name__ == "__main__":
    main()

