"""
validation_agent.py
=====================
CyberMind X - Safe Validation Agent
يتحقق آليًا وحتميًا من الفرضيات المخزّنة في Knowledge Graph
لا يعتمد على أي LLM - كل قرار مبني على أدلة قابلة للتكرار (Deterministic)

يعالج مباشرة:
- هلوسة النموذج اللغوي (لا يوجد نموذج هنا أصلًا)
- التنفيذ الأعمى لاقتراحات (يعيد التحقق فعليًا قبل التصديق)
- الإيجابيات الكاذبة (False Positives)

يدعم Session المتكامل (Cookie + Bearer + CSRF) والتعلّم التراكمي عبر FeedbackStore.
"""

from __future__ import annotations
import json
import re
import time
import argparse
import sqlite3
from dataclasses import dataclass, field
from typing import Optional
from collections import Counter

from policy_engine import Scope, Action, ActionType, PolicyEngine, Decision
from auth_crawler import AuthenticatedCrawler, Credential
from auth_session import Session, ANONYMOUS_SESSION
from feedback_store import FeedbackStore


# ============================================================
# 1) مؤشرات نصية حتمية (Deterministic Signals)
# ============================================================

DENIAL_KEYWORDS = [
    "access denied", "unauthorized", "forbidden", "please log in",
    "login required", "you do not have permission", "not authorized",
    "session expired", "غير مصرح", "يجب تسجيل الدخول", "ممنوع الوصول",
]

SENSITIVE_DATA_MARKERS = [
    r"\b[\w.-]+@[\w.-]+\.\w+\b",          # email
    r"\bpassword\b", r"\bssn\b", r"\bcredit_card\b", r"\bapi_key\b",
    r"\btoken\b", r"\buser_id\b", r"\baccount_number\b",
    r'"balance"\s*:', r'"salary"\s*:',
]

DIRECTORY_LISTING_MARKERS = [r"Index of /", r"<title>Index of", r"Parent Directory</a>"]

DEBUG_INFO_MARKERS = [
    r"Traceback \(most recent call last\)", r"Fatal error:", r"Warning: mysql_",
    r"Whoops!", r"Exception in thread", r"stacktrace",
]


def contains_any(text: str, patterns: list[str]) -> list[str]:
    if not isinstance(text, str):
        return []
    return [p for p in patterns if re.search(p, text, re.IGNORECASE)]


# ============================================================
# 2) نموذج نتيجة التحقق
# ============================================================

@dataclass
class ValidationVerdict:
    hypothesis_id: int
    verdict: str                 # confirmed | rejected | inconclusive | needs_human
    new_confidence: str
    details: dict = field(default_factory=dict)
    evidence_snippets: dict = field(default_factory=dict)


# ============================================================
# 3) وكيل التحقق الرئيسي
# ============================================================

class ValidationAgent:
    AGENT_NAME = "ValidationAgent"
    MAX_CONTENT_SAMPLE = 2000

    def __init__(self, db_path: str, policy_engine: PolicyEngine,
                 crawler: AuthenticatedCrawler,
                 role_credentials: dict[str, Credential],
                 feedback_store: Optional[FeedbackStore] = None,
                 engagement_id: str = "unknown"):
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._ensure_schema()
        self.engine = policy_engine
        self.crawler = crawler
        self.role_credentials = role_credentials
        self.feedback_store = feedback_store
        self.engagement_id = engagement_id
        self._session_cache: dict[str, Session] = {}

    def _ensure_schema(self):
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS validation_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hypothesis_id INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            details TEXT,
            created_at REAL
        );
        """)
        self.conn.commit()

    # --------------------------------------------------------
    def _get_session_for_role(self, role_name: str) -> Optional[Session]:
        if role_name in ("anonymous", "guest", "public"):
            return ANONYMOUS_SESSION
        if role_name in self._session_cache:
            return self._session_cache[role_name]

        credential = self.role_credentials.get(role_name)
        if not credential:
            print(f"  ⚠️ لا توجد بيانات اعتماد للدور '{role_name}' - تخطي التحقق الحي")
            return None

        session = self.crawler.login(credential)
        if session is not None:
            self._session_cache[role_name] = session
        return session

    def _safe_get(self, path: str, session: Optional[Session]) -> tuple[Optional[int], str]:
        target = f"{self.crawler.scheme}://{self.crawler.host}{path}"
        action = Action(agent_name=self.AGENT_NAME, action_type=ActionType.HTTP_REQUEST_SAFE,
                         target=target, description=f"Validation re-fetch of {path}")
        decision = self.engine.evaluate(action)
        if decision.decision != Decision.ALLOW:
            return None, f"__POLICY_DENIED__:{decision.reason}"

        status, _, data = self.crawler._raw_request("GET", path, session=session)
        return status, data

    # --------------------------------------------------------
    def fetch_pending_hypotheses(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM hypotheses WHERE status = 'new' ORDER BY confidence DESC"
        ).fetchall()

    # --------------------------------------------------------
    def validate_all(self) -> list[ValidationVerdict]:
        pending = self.fetch_pending_hypotheses()
        print(f"🔬 بدء التحقق من {len(pending)} فرضية معلّقة")
        print("=" * 70)

        verdicts = []
        for row in pending:
            h_type = row["h_type"]
            evidence = json.loads(row["evidence"])

            if h_type == "broken_access_control":
                verdict = self._validate_broken_access_control(row, evidence)
            elif h_type == "hidden_endpoint":
                verdict = self._validate_hidden_endpoint(row, evidence)
            elif h_type == "privilege_inversion":
                verdict = self._validate_privilege_inversion(row, evidence)
            elif h_type == "exposed_risky_environment":
                verdict = self._validate_exposed_environment(row, evidence)
            else:
                verdict = ValidationVerdict(row["id"], "needs_human", row["confidence"],
                                             details={"reason": "لا يوجد محقق آلي لهذا النوع"})

            self._persist_verdict(verdict, row["id"])
            self._print_verdict(row, verdict)
            verdicts.append(verdict)

        print("=" * 70)
        self._print_summary(verdicts)
        return verdicts

    # ============================================================
    # المحقق 1: Broken Access Control
    # ============================================================
    def _validate_broken_access_control(self, row, evidence: dict) -> ValidationVerdict:
        target = row["target"]
        path = "/" + target.split("/", 1)[1] if "/" in target else "/"

        accesses = evidence.get("accesses", [])
        low_priv_roles = [a["role"] for a in accesses if a.get("privilege_level", 3) < 5]
        if not low_priv_roles:
            return ValidationVerdict(row["id"], "inconclusive", row["confidence"],
                                      details={"reason": "لا يوجد دور منخفض صلاحية واضح للتحقق"})

        role_name = low_priv_roles[0]
        session = self._get_session_for_role(role_name)
        if session is None:
            return ValidationVerdict(row["id"], "needs_human", row["confidence"],
                                      details={"reason": f"تعذر الحصول على جلسة صالحة للدور {role_name}"})

        status_auth, body_auth = self._safe_get(path, session)
        if status_auth is None:
            return ValidationVerdict(row["id"], "needs_human", row["confidence"],
                                      details={"reason": body_auth})

        status_anon, body_anon = self._safe_get(path, ANONYMOUS_SESSION)

        details = {
            "path": path, "role_tested": role_name,
            "status_authenticated": status_auth, "status_anonymous": status_anon,
        }

        # فحص 1: هل الحالة فعليًا 200 عند إعادة الطلب الحي؟
        if status_auth != 200:
            return ValidationVerdict(row["id"], "rejected", "Low",
                                      details={**details, "reason": "الحالة الفعلية ليست 200"})

        # فحص 2: هل هناك رفض ضمني رغم status=200 (Soft Denial)؟
        denial_hits = contains_any(body_auth, DENIAL_KEYWORDS)
        if denial_hits:
            return ValidationVerdict(row["id"], "rejected", "Low",
                                      details={**details, "reason": "رفض ضمني رغم status=200",
                                                "denial_keywords_found": denial_hits})

        # فحص 3: هل تختلف الاستجابة جوهريًا عن anonymous؟
        len_auth, len_anon = len(body_auth or ""), len(body_anon or "")
        similar_length = abs(len_auth - len_anon) < max(50, 0.05 * max(len_auth, 1))
        if status_anon == status_auth and similar_length:
            return ValidationVerdict(row["id"], "rejected", "Low",
                                      details={**details, "reason":
                                                "تطابق شبه كامل مع استجابة anonymous - غالبًا صفحة عامة"})

        # فحص 4: هل توجد مؤشرات بيانات حساسة فعلية؟
        data_markers = contains_any(body_auth, SENSITIVE_DATA_MARKERS)
        snippet = self._safe_snippet(body_auth)

        if data_markers:
            return ValidationVerdict(row["id"], "confirmed", "High",
                                      details={**details, "sensitive_markers_found": data_markers},
                                      evidence_snippets={"authenticated_response": snippet})
        return ValidationVerdict(row["id"], "needs_human", "Medium",
                                  details={**details, "reason":
                                            "محتوى مختلف عن anonymous لكن دون مؤشر بيانات حساسة واضح"},
                                  evidence_snippets={"authenticated_response": snippet})

    # ============================================================
    # المحقق 2: Hidden Endpoint
    # ============================================================
    def _validate_hidden_endpoint(self, row, evidence: dict) -> ValidationVerdict:
        path = evidence.get("path")
        results_by_role = {}

        status_anon, body_anon = self._safe_get(path, ANONYMOUS_SESSION)
        results_by_role["anonymous"] = status_anon
        if status_anon == 200 and not contains_any(body_anon, DENIAL_KEYWORDS):
            return ValidationVerdict(row["id"], "confirmed", "Medium",
                                      details={"path": path, "results_by_role": results_by_role,
                                                "reason": "متاح فعليًا حتى بدون مصادقة"},
                                      evidence_snippets={"anonymous_response": self._safe_snippet(body_anon)})

        for role_name in self.role_credentials:
            session = self._get_session_for_role(role_name)
            if session is None:
                continue
            status, body = self._safe_get(path, session)
            results_by_role[role_name] = status
            if status == 200 and not contains_any(body, DENIAL_KEYWORDS):
                return ValidationVerdict(row["id"], "confirmed", "Medium",
                                          details={"path": path, "results_by_role": results_by_role,
                                                    "reason": f"متاح فعليًا للدور {role_name}"},
                                          evidence_snippets={f"{role_name}_response": self._safe_snippet(body)})

        return ValidationVerdict(row["id"], "rejected", "Low",
                                  details={"path": path, "results_by_role": results_by_role,
                                            "reason": "غير متاح لأي دور - على الأغلب كود ميت (dead code)"})

    # ============================================================
    # المحقق 3: Privilege Inversion
    # ============================================================
    def _validate_privilege_inversion(self, row, evidence: dict) -> ValidationVerdict:
        accesses = evidence.get("accesses", [])
        if len(accesses) < 2:
            return ValidationVerdict(row["id"], "inconclusive", row["confidence"],
                                      details={"reason": "أدلة غير كافية لإعادة الاختبار"})

        max_priv = max(accesses, key=lambda a: a.get("privilege_level", 0))
        min_priv = min(accesses, key=lambda a: a.get("privilege_level", 0))
        path = accesses[0]["path"]

        fresh = {}
        for entry, label in [(max_priv, "high_priv"), (min_priv, "low_priv")]:
            session = self._get_session_for_role(entry["role"])
            if session is None:
                fresh[label] = {"role": entry["role"], "status": None}
                continue
            status, _ = self._safe_get(path, session)
            fresh[label] = {"role": entry["role"], "status": status}

        pattern_confirmed = (
            fresh.get("high_priv", {}).get("status") in (401, 403, 404) and
            fresh.get("low_priv", {}).get("status") == 200
        )
        details = {"path": path, "fresh_check": fresh, "original_evidence": accesses}

        if pattern_confirmed:
            return ValidationVerdict(row["id"], "confirmed", "High", details=details)
        return ValidationVerdict(row["id"], "rejected", "Low",
                                  details={**details, "reason":
                                            "النمط لم يتكرر عند إعادة الاختبار الحي - قد يكون كان flaky"})

    # ============================================================
    # المحقق 4: Exposed Risky Environment
    # ============================================================
    def _validate_exposed_environment(self, row, evidence: dict) -> ValidationVerdict:
        domain = evidence.get("domain") or row["target"]
        scheme = evidence.get("scheme", "https")
        target_url = f"{scheme}://{domain}/"

        action = Action(agent_name=self.AGENT_NAME, action_type=ActionType.HTTP_REQUEST_SAFE,
                         target=target_url, description="Re-verify risky environment exposure")
        decision = self.engine.evaluate(action)
        if decision.decision != Decision.ALLOW:
            return ValidationVerdict(row["id"], "needs_human", row["confidence"],
                                      details={"reason": f"مرفوض من السياسة: {decision.reason}"})

        try:
            import http.client, ssl
            if scheme == "https":
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(domain, 443, timeout=5, context=ctx)
            else:
                conn = http.client.HTTPConnection(domain, 80, timeout=5)
            conn.request("GET", "/", headers={"User-Agent": self.crawler.user_agent})
            resp = conn.getresponse()
            status = resp.status
            body = resp.read(200_000).decode(errors="ignore")
            conn.close()
        except Exception as e:
            return ValidationVerdict(row["id"], "needs_human", row["confidence"],
                                      details={"reason": f"تعذر الاتصال: {e}"})

        details = {"domain": domain, "status": status}
        if status != 200:
            return ValidationVerdict(row["id"], "rejected", "Low",
                                      details={**details, "reason": "البيئة لم تعد متاحة"})

        dir_listing = contains_any(body, DIRECTORY_LISTING_MARKERS)
        debug_info = contains_any(body, DEBUG_INFO_MARKERS)
        has_login_form = "password" in body.lower() and "<form" in body.lower()

        if dir_listing or debug_info:
            return ValidationVerdict(row["id"], "confirmed", "High",
                                      details={**details, "directory_listing": bool(dir_listing),
                                                "debug_info_found": bool(debug_info)},
                                      evidence_snippets={"body": self._safe_snippet(body)})
        if not has_login_form:
            return ValidationVerdict(row["id"], "confirmed", "Medium",
                                      details={**details, "reason": "لا يوجد نموذج دخول ظاهر"},
                                      evidence_snippets={"body": self._safe_snippet(body)})
        return ValidationVerdict(row["id"], "needs_human", "Low",
                                  details={**details, "reason": "متاحة لكن يوجد نموذج دخول - قد تكون محمية"},
                                  evidence_snippets={"body": self._safe_snippet(body)})

    # --------------------------------------------------------
    def _safe_snippet(self, body) -> str:
        return body[:self.MAX_CONTENT_SAMPLE] if isinstance(body, str) else ""

    def _persist_verdict(self, verdict: ValidationVerdict, hypothesis_id: int):
        status_map = {"confirmed": "validated", "rejected": "rejected",
                      "needs_human": "needs_human_review", "inconclusive": "needs_human_review"}
        self.conn.execute(
            "UPDATE hypotheses SET status = ?, confidence = ? WHERE id = ?",
            (status_map.get(verdict.verdict, "needs_human_review"), verdict.new_confidence, hypothesis_id)
        )
        self.conn.execute(
            """INSERT INTO validation_evidence (hypothesis_id, verdict, details, created_at)
               VALUES (?, ?, ?, ?)""",
            (hypothesis_id, verdict.verdict,
             json.dumps({**verdict.details, "evidence_snippets": verdict.evidence_snippets}, ensure_ascii=False),
             time.time())
        )
        self.conn.commit()

        # تغذية مخزن التعلّم المركزي
        if self.feedback_store is not None:
            h_row = self.conn.execute("SELECT h_type, target FROM hypotheses WHERE id = ?",
                                       (hypothesis_id,)).fetchone()
            if h_row:
                self.feedback_store.record_system_verdict(
                    engagement_id=self.engagement_id, hypothesis_id=hypothesis_id,
                    h_type=h_row["h_type"], target=h_row["target"],
                    verdict=verdict.verdict, source_agent="ValidationAgent",
                )

    def _print_verdict(self, row, verdict: ValidationVerdict):
        icon = {"confirmed": "✅", "rejected": "❌", "needs_human": "🟡", "inconclusive": "⚪"}
        print(f"{icon.get(verdict.verdict, '•')} [{verdict.verdict.upper():12}] "
              f"({row['h_type']}) {row['title'][:60]}")
        if verdict.details.get("reason"):
            print(f"     └─ {verdict.details['reason']}")

    def _print_summary(self, verdicts: list[ValidationVerdict]):
        counts = Counter(v.verdict for v in verdicts)
        print("\n📊 ملخص التحقق:")
        for k, v in counts.items():
            print(f"   {k}: {v}")

    def close(self):
        self.conn.close()


# ============================================================
# 4) نقطة التشغيل
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="CyberMind X - Safe Validation Agent")
    parser.add_argument("--db", default="cybermindx.db")
    parser.add_argument("--host", required=True)
    parser.add_argument("--scheme", default="https", choices=["http", "https"])
    args = parser.parse_args()

    scope = Scope(
        engagement_id="ENG-DEMO-003",
        allowed_domains=[args.host, f"*.{args.host.split('.', 1)[-1]}"],
        allowed_ip_ranges=[], denied_patterns=[],
        allow_active_recon=True, allow_mutating_requests=False, allow_exploit_attempts=False,
        max_requests_per_minute=200, requires_human_approval_above_risk=4,
    )
    engine = PolicyEngine(scope, audit_log_path="validation_audit.jsonl")

    base_url = f"{args.scheme}://{args.host}"
    crawler = AuthenticatedCrawler(engine, engagement_id=scope.engagement_id, base_url=base_url)

    role_credentials = {
        "admin": Credential(role_name="admin", login_url=f"{base_url}/login",
                            username_field="username", password_field="password",
                            username="admin_test_account", password="REPLACE_ME",
                            failure_indicator="invalid credentials", privilege_level=10),
        "regular_user": Credential(role_name="regular_user", login_url=f"{base_url}/login",
                                    username_field="username", password_field="password",
                                    username="normal_test_account", password="REPLACE_ME",
                                    failure_indicator="invalid credentials", privilege_level=1),
    }

    agent = ValidationAgent(args.db, engine, crawler, role_credentials)
    agent.validate_all()
    agent.close()

    print(f"\n🔒 سلامة سجل التدقيق: "
          f"{'✅ سليم' if engine.audit_logger.verify_integrity() else '❌ تم العبث به'}")


if __name__ == "__main__":
    main()

