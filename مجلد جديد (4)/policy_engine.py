"""
policy_engine.py
=================
CyberMind X - Core Safety Layer
يتضمن: Scope Guard, Rate Limiter, Policy Engine, Audit Logger
لا يعتمد على أي مكتبة خارجية - يعمل مباشرة.
"""

from __future__ import annotations
import ipaddress
import json
import time
import hashlib
import fnmatch
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from collections import defaultdict, deque

from anomaly_detector import AnomalyDetector


# ============================================================
# 1) نماذج البيانات الأساسية
# ============================================================

class ActionType(Enum):
    RECON_PASSIVE = "recon_passive"          # مثل: DNS lookup, whois
    RECON_ACTIVE = "recon_active"            # مثل: port scan, subdomain brute-force
    HTTP_REQUEST_SAFE = "http_get"           # طلب GET عادي
    HTTP_REQUEST_MUTATING = "http_mutating"  # POST/PUT/DELETE قد يغيّر بيانات
    AUTH_TEST = "auth_test"                  # اختبار صلاحيات / IDOR
    EXPLOIT_ATTEMPT = "exploit_attempt"      # محاولة استغلال فعلية
    DATA_EXFIL_TEST = "data_exfil_test"      # اختبار تسريب بيانات


class Decision(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ApprovalStatus(Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


# مستوى الخطورة لكل نوع إجراء (يُستخدم في القرار)
ACTION_RISK_LEVEL = {
    ActionType.RECON_PASSIVE: 1,
    ActionType.RECON_ACTIVE: 2,
    ActionType.HTTP_REQUEST_SAFE: 1,
    ActionType.HTTP_REQUEST_MUTATING: 3,
    ActionType.AUTH_TEST: 3,
    ActionType.EXPLOIT_ATTEMPT: 5,
    ActionType.DATA_EXFIL_TEST: 5,
}


@dataclass
class Scope:
    """يمثل نطاق الاختبار المصرح به (Rules of Engagement)"""
    engagement_id: str
    allowed_domains: list[str]       # يدعم wildcard مثل *.example.com
    allowed_ip_ranges: list[str]     # CIDR مثل 10.0.0.0/24
    denied_patterns: list[str] = field(default_factory=list)  # استثناءات صريحة
    allow_active_recon: bool = False
    allow_mutating_requests: bool = False
    allow_exploit_attempts: bool = False
    max_requests_per_minute: int = 60
    requires_human_approval_above_risk: int = 3   # أي إجراء بخطورة >= هذا الرقم يحتاج موافقة بشرية


@dataclass
class Action:
    """إجراء يطلب الوكيل تنفيذه"""
    agent_name: str
    action_type: ActionType
    target: str                      # domain أو IP أو URL
    description: str = ""
    metadata: dict = field(default_factory=dict)


@dataclass
class PolicyResult:
    decision: Decision
    reason: str
    risk_level: int
    timestamp: float = field(default_factory=time.time)


# ============================================================
# 2) Scope Guard - حارس النطاق
# ============================================================

class ScopeGuard:
    def __init__(self, scope: Scope):
        self.scope = scope

    def _extract_host(self, target: str) -> str:
        """استخراج الـ host من URL أو إرجاع القيمة كما هي إن كانت domain/IP"""
        t = target.strip()
        for prefix in ("https://", "http://"):
            if t.startswith(prefix):
                t = t[len(prefix):]
        t = t.split("/")[0]
        t = t.split(":")[0]  # إزالة البورت
        return t.lower()

    def _is_ip(self, host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def is_in_scope(self, target: str) -> tuple[bool, str]:
        host = self._extract_host(target)

        # 1) تحقق من الاستثناءات الصريحة أولًا (لها أولوية قصوى)
        for pattern in self.scope.denied_patterns:
            if fnmatch.fnmatch(host, pattern):
                return False, f"الهدف '{host}' مطابق لنمط محظور صراحةً: {pattern}"

        # 2) تحقق من IP ranges
        if self._is_ip(host):
            for cidr in self.scope.allowed_ip_ranges:
                try:
                    if ipaddress.ip_address(host) in ipaddress.ip_network(cidr, strict=False):
                        return True, "ضمن نطاق IP المصرح به"
                except ValueError:
                    continue
            return False, f"العنوان {host} خارج نطاقات IP المصرح بها"

        # 3) تحقق من الدومينات (يدعم wildcard)
        for pattern in self.scope.allowed_domains:
            if fnmatch.fnmatch(host, pattern):
                return True, f"مطابق للنطاق المصرح به: {pattern}"

        return False, f"الدومين '{host}' غير موجود في allowlist"


# ============================================================
# 3) Rate Limiter - حماية من الضغط على الخدمة
# ============================================================

class RateLimiter:
    def __init__(self, max_per_minute: int):
        self.max_per_minute = max_per_minute
        self._history: dict[str, deque] = defaultdict(deque)

    def allow(self, target: str) -> bool:
        now = time.time()
        window_start = now - 60
        history = self._history[target]

        # إزالة الطلبات القديمة خارج النافذة الزمنية
        while history and history[0] < window_start:
            history.popleft()

        if len(history) >= self.max_per_minute:
            return False

        history.append(now)
        return True


# ============================================================
# 4) Audit Logger - سجل تدقيق مقاوم للتلاعب (Hash Chain)
# ============================================================

class AuditLogger:
    def __init__(self, log_path: str = "audit_log.jsonl"):
        self.log_path = log_path
        self._last_hash = self._get_last_hash()

    def _get_last_hash(self) -> str:
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
                if lines:
                    last_entry = json.loads(lines[-1])
                    return last_entry["entry_hash"]
        except FileNotFoundError:
            pass
        return "0" * 64  # genesis hash

    def log(self, action: Action, result: PolicyResult):
        entry = {
            "timestamp": result.timestamp,
            "agent": action.agent_name,
            "action_type": action.action_type.value,
            "target": action.target,
            "description": action.description,
            "decision": result.decision.value,
            "reason": result.reason,
            "risk_level": result.risk_level,
            "prev_hash": self._last_hash,
        }
        raw = json.dumps(entry, sort_keys=True, ensure_ascii=False)
        entry_hash = hashlib.sha256((raw + self._last_hash).encode()).hexdigest()
        entry["entry_hash"] = entry_hash
        self._last_hash = entry_hash

        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        return entry_hash

    def verify_integrity(self) -> bool:
        """التحقق من أن السجل لم يُعبث به"""
        prev_hash = "0" * 64
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                for line in f:
                    entry = json.loads(line)
                    stored_hash = entry.pop("entry_hash")
                    raw = json.dumps(entry, sort_keys=True, ensure_ascii=False)
                    computed = hashlib.sha256((raw + prev_hash).encode()).hexdigest()
                    if computed != stored_hash:
                        return False
                    prev_hash = stored_hash
        except FileNotFoundError:
            return True
        return True


# ============================================================
# 5) Policy Engine - المحرك المركزي لاتخاذ القرار
#    (مدمج مع AnomalyDetector للكشف عن الشذوذ وحماية الاستهداف)
# ============================================================

class PolicyEngine:
    def __init__(self, scope: Scope, audit_log_path: str = "audit_log.jsonl"):
        self.scope = scope
        self.scope_guard = ScopeGuard(scope)
        self.rate_limiter = RateLimiter(scope.max_requests_per_minute)
        self.audit_logger = AuditLogger(audit_log_path)
        self.anomaly_detector = AnomalyDetector()  # مدمج دائمًا
        self._pending_approvals: dict[str, tuple[Action, PolicyResult]] = {}

    def record_outcome(self, target: str, status_code: Optional[int],
                        latency_ms: float, error: Optional[str] = None):
        """يُستدعى من أي وكيل (ReconAgent, AuthCrawler...) بعد كل طلب شبكة"""
        self.anomaly_detector.record_outcome(target, status_code, latency_ms, error)

    def evaluate(self, action: Action) -> PolicyResult:
        risk = ACTION_RISK_LEVEL[action.action_type]

        # 0) فحص Anomaly Detector - أولوية قصوى (قبل أي شيء)
        access_allowed, anomaly_reason = self.anomaly_detector.check_access(action.target)
        if not access_allowed:
            result = PolicyResult(Decision.DENY, anomaly_reason, risk)
            self.audit_logger.log(action, result)
            return result

        # 1) فحص النطاق - أولوية قصوى
        in_scope, reason = self.scope_guard.is_in_scope(action.target)
        if not in_scope:
            result = PolicyResult(Decision.DENY, reason, risk)
            self.audit_logger.log(action, result)
            return result

        # 2) فحص قدرات محددة حسب نوع الإجراء
        if action.action_type == ActionType.RECON_ACTIVE and not self.scope.allow_active_recon:
            result = PolicyResult(Decision.DENY, "الفحص الفعّال (Active Recon) غير مصرح به في هذا الاتفاق", risk)
            self.audit_logger.log(action, result)
            return result

        if action.action_type == ActionType.HTTP_REQUEST_MUTATING and not self.scope.allow_mutating_requests:
            result = PolicyResult(Decision.DENY, "الطلبات المغيّرة للبيانات (POST/PUT/DELETE) غير مصرح بها", risk)
            self.audit_logger.log(action, result)
            return result

        if action.action_type == ActionType.EXPLOIT_ATTEMPT and not self.scope.allow_exploit_attempts:
            result = PolicyResult(Decision.DENY, "محاولات الاستغلال الفعلي غير مصرح بها", risk)
            self.audit_logger.log(action, result)
            return result

        # 3) فحص Rate Limiting
        if not self.rate_limiter.allow(action.target):
            result = PolicyResult(Decision.DENY, "تم تجاوز الحد المسموح من الطلبات في الدقيقة (Rate Limit)", risk)
            self.audit_logger.log(action, result)
            return result

        # 4) فحص الحاجة لموافقة بشرية
        if risk >= self.scope.requires_human_approval_above_risk:
            result = PolicyResult(Decision.REQUIRE_APPROVAL, f"مستوى الخطورة ({risk}) يتطلب موافقة بشرية", risk)
            self.audit_logger.log(action, result)
            approval_id = f"{action.agent_name}:{action.target}:{time.time()}"
            self._pending_approvals[approval_id] = (action, result)
            return result

        # 5) السماح
        result = PolicyResult(Decision.ALLOW, "الإجراء ضمن السياسة المسموحة", risk)
        self.audit_logger.log(action, result)
        return result

    def approve_pending(self, approval_id: str, approver: str) -> Optional[PolicyResult]:
        """يستخدمها إنسان لاعتماد إجراء معلّق"""
        if approval_id not in self._pending_approvals:
            return None
        action, _ = self._pending_approvals.pop(approval_id)
        result = PolicyResult(Decision.ALLOW, f"تمت الموافقة يدويًا من قِبل {approver}", 
                               ACTION_RISK_LEVEL[action.action_type])
        self.audit_logger.log(action, result)
        return result


# ============================================================
# 6) تجربة عملية (Demo)
# ============================================================

if __name__ == "__main__":

    # تعريف نطاق اختبار حقيقي
    scope = Scope(
        engagement_id="ENG-2024-001",
        allowed_domains=["*.example.com", "test.myapp.io"],
        allowed_ip_ranges=["10.0.0.0/24"],
        denied_patterns=["admin.example.com"],   # ممنوع صراحةً حتى لو مطابق للـ wildcard
        allow_active_recon=True,
        allow_mutating_requests=False,
        allow_exploit_attempts=False,
        max_requests_per_minute=5,
        requires_human_approval_above_risk=3,
    )

    engine = PolicyEngine(scope, audit_log_path="demo_audit.jsonl")

    test_actions = [
        Action("ReconAgent", ActionType.RECON_PASSIVE, "https://app.example.com/login"),
        Action("ReconAgent", ActionType.RECON_ACTIVE, "https://evil.com"),          # خارج النطاق
        Action("ReconAgent", ActionType.RECON_ACTIVE, "admin.example.com"),          # محظور صراحةً
        Action("AuthAgent", ActionType.AUTH_TEST, "https://app.example.com/api/user/1"),  # يحتاج موافقة
        Action("ExploitAgent", ActionType.EXPLOIT_ATTEMPT, "https://app.example.com"),   # ممنوع بالسياسة
    ]

    print("=" * 70)
    for action in test_actions:
        result = engine.evaluate(action)
        print(f"[{result.decision.value:16}] agent={action.agent_name:15} "
              f"target={action.target:35} | {result.reason}")
    print("=" * 70)

    # اختبار Rate Limiting - نطلق 8 طلبات على نفس الهدف (الحد 5/دقيقة)
    print("\nاختبار Rate Limiting:")
    for i in range(8):
        r = engine.evaluate(Action("ReconAgent", ActionType.HTTP_REQUEST_SAFE, "app.example.com"))
        print(f"  طلب {i+1}: {r.decision.value} - {r.reason}")

    # التحقق من سلامة سجل التدقيق
    print("\nسلامة سجل التدقيق:", "✅ سليم" if engine.audit_logger.verify_integrity() else "❌ تم العبث به")

