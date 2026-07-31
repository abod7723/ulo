"""
secrets_detector.py
======================
CyberMind X - Secrets Detection Agent
يفحص المحتوى الحي (صفحات، ملفات JS، استجابات API) بحثًا عن أسرار مسرّبة:
مفاتيح AWS، Google API، Stripe، GitHub، JWT، مفاتيح خاصة، سلاسل اتصال قواعد بيانات...

مبادئ أمان مطبّقة:
- Data Minimization: لا يُخزَّن السر الحقيقي أبدًا، فقط hash + قيمة مموّهة.
- Redaction: أي مقتطف سياق يُخزَّن يُموَّه السر بداخله.
- كل طلب شبكة يمر عبر PolicyEngine (لا استثناء).
- فحص إنتروبيا (Shannon Entropy) لتقليل الإيجابيات الكاذبة على الأنماط العامة.
"""

from __future__ import annotations
import re
import math
import json
import time
import base64
import hashlib
import sqlite3
import argparse
from dataclasses import dataclass, field
from collections import Counter
from pathlib import Path
from typing import Optional

from policy_engine import Action, ActionType, PolicyEngine, Decision
from auth_crawler import AuthenticatedCrawler, Credential
from auth_session import Session, ANONYMOUS_SESSION


# ============================================================
# 1) قائمة القيم الوهمية (Placeholders) - نستبعدها فورًا
# ============================================================

PLACEHOLDER_MARKERS = [
    "your_api_key", "your-api-key", "xxxxxxxx", "example", "changeme",
    "placeholder", "insert_key_here", "test123", "replace_me", "replace-me",
    "dummy", "sample", "null", "undefined", "0000000000", "1234567890",
    "<key>", "<secret>", "***", "abcdef", "todo", "fixme",
]


def is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def shannon_entropy(s: str) -> float:
    """يحسب إنتروبيا شانون - كلما زادت، زاد احتمال أن تكون القيمة عشوائية حقيقية"""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ============================================================
# 2) أنماط الأسرار (Regex Patterns) - معرفة حتمية، بدون LLM
# ============================================================

@dataclass
class SecretPattern:
    name: str
    category: str
    regex: re.Pattern
    severity: str                 # Critical | High | Medium | Low
    group_index: int = 1           # أي مجموعة في الـ regex تمثل السر الفعلي
    requires_entropy_check: bool = False
    min_entropy: float = 3.2


SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(
        "AWS Access Key ID", "cloud_credentials",
        re.compile(r'\b(AKIA[0-9A-Z]{16})\b'),
        severity="Critical",
    ),
    SecretPattern(
        "AWS Secret Access Key", "cloud_credentials",
        re.compile(r'(?i)aws_secret_access_key["\']?\s*[:=]\s*["\']([A-Za-z0-9/+=]{40})["\']'),
        severity="Critical",
    ),
    SecretPattern(
        "Google API Key", "cloud_credentials",
        re.compile(r'\b(AIza[0-9A-Za-z\-_]{35})\b'),
        severity="High",
    ),
    SecretPattern(
        "Slack Token", "third_party_service",
        re.compile(r'\b(xox[baprs]-[0-9A-Za-z-]{10,72})\b'),
        severity="High",
    ),
    SecretPattern(
        "Stripe Live Secret Key", "payment_credentials",
        re.compile(r'\b(sk_live_[0-9a-zA-Z]{20,})\b'),
        severity="Critical",
    ),
    SecretPattern(
        "GitHub Token", "vcs_credentials",
        re.compile(r'\b(gh[pousr]_[A-Za-z0-9]{30,255})\b'),
        severity="Critical",
    ),
    SecretPattern(
        "JSON Web Token (JWT)", "session_token",
        re.compile(r'\b(eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,})\b'),
        severity="Medium",
    ),
    SecretPattern(
        "Private Key Block", "cryptographic_key",
        re.compile(r'(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)'),
        severity="Critical",
    ),
    SecretPattern(
        "Database Connection String with Credentials", "database_credentials",
        re.compile(r'(?i)((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^:\s\'"]+:[^@\s\'"]+@[^\s\'"]+)'),
        severity="Critical",
    ),
    SecretPattern(
        "Generic API Key / Secret Assignment", "generic_secret",
        re.compile(r'(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)["\']?\s*[:=]\s*["\']([A-Za-z0-9\-_/+=]{16,64})["\']'),
        severity="Medium",
        requires_entropy_check=True,
        min_entropy=3.4,
    ),
    SecretPattern(
        "Generic Password in Source", "generic_secret",
        re.compile(r'(?i)password["\']?\s*[:=]\s*["\']([^"\']{8,64})["\']'),
        severity="Low",
        requires_entropy_check=True,
        min_entropy=3.0,
    ),
]


# ============================================================
# 3) نموذج نتيجة الاكتشاف (مع تطبيق Redaction فورًا)
# ============================================================

@dataclass
class SecretMatch:
    pattern_name: str
    category: str
    severity: str
    fingerprint: str              # sha256(raw_value) - لا نخزّن القيمة الحقيقية أبدًا
    masked_value: str             # مثل: AKIA****************XYZQ
    entropy: float
    context_snippet: str          # مقتطف السياق بعد تمويه السر بداخله
    source_url: str
    role_context: str = "anonymous"
    decoded_jwt_claims: Optional[dict] = None


def mask_value(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


def try_decode_jwt(token: str) -> Optional[dict]:
    """محاولة فك تشفير الـ payload فقط (بدون تحقق توقيع) لاستخراج سياق مفيد مثل role/admin"""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload = parts[1]
        padding = "=" * (-len(payload) % 4)
        decoded = base64.urlsafe_b64decode(payload + padding)
        claims = json.loads(decoded)
        # نُبقي فقط مفاتيح غير حساسة مفيدة للتحليل (لا نخزّن التوكن نفسه)
        safe_keys = {"role", "admin", "iss", "exp", "aud", "scope", "permissions", "is_admin"}
        return {k: v for k, v in claims.items() if k in safe_keys}
    except Exception:
        return None


# ============================================================
# 4) محرك الفحص الأساسي
# ============================================================

class SecretsScanner:
    def __init__(self, patterns: list[SecretPattern] = None):
        self.patterns = patterns or SECRET_PATTERNS

    def scan_text(self, text: str, source_url: str, role_context: str = "anonymous") -> list[SecretMatch]:
        if not text:
            return []

        matches: list[SecretMatch] = []
        seen_fingerprints_in_text = set()   # تفادي تكرار نفس السر عدة مرات في نفس الاستجابة

        for pattern in self.patterns:
            for m in pattern.regex.finditer(text):
                try:
                    raw_value = m.group(pattern.group_index)
                except (IndexError, AttributeError):
                    raw_value = m.group(0)

                if not raw_value or is_placeholder(raw_value):
                    continue

                entropy = shannon_entropy(raw_value)
                if pattern.requires_entropy_check and entropy < pattern.min_entropy:
                    continue

                fingerprint = hashlib.sha256(raw_value.encode()).hexdigest()
                if fingerprint in seen_fingerprints_in_text:
                    continue
                seen_fingerprints_in_text.add(fingerprint)

                # بناء سياق مُموَّه (Redacted Context) - لا نخزّن السر الحقيقي إطلاقًا
                start, end = max(0, m.start() - 40), min(len(text), m.end() + 40)
                raw_context = text[start:end]
                masked = mask_value(raw_value)
                redacted_context = raw_context.replace(raw_value, f"[REDACTED:{masked}]")

                decoded_claims = None
                if pattern.name == "JSON Web Token (JWT)":
                    decoded_claims = try_decode_jwt(raw_value)

                matches.append(SecretMatch(
                    pattern_name=pattern.name,
                    category=pattern.category,
                    severity=pattern.severity,
                    fingerprint=fingerprint,
                    masked_value=masked,
                    entropy=round(entropy, 2),
                    context_snippet=redacted_context.strip(),
                    source_url=source_url,
                    role_context=role_context,
                    decoded_jwt_claims=decoded_claims,
                ))

        return matches


# ============================================================
# 5) وكيل الفحص الحي (Live Agent) - يتكامل مع PolicyEngine و KnowledgeGraph
# ============================================================

class SecretsDetectionAgent:
    AGENT_NAME = "SecretsDetectionAgent"

    def __init__(self, db_path: str, policy_engine: PolicyEngine,
                 crawler: AuthenticatedCrawler,
                 role_credentials: dict[str, Credential]):
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._ensure_schema()
        self.engine = policy_engine
        self.crawler = crawler
        self.role_credentials = role_credentials
        self.scanner = SecretsScanner()
        self._session_cache: dict[str, Session] = {}

    def _ensure_schema(self):
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS secret_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pattern_name TEXT NOT NULL,
            category TEXT,
            severity TEXT,
            masked_value TEXT,
            fingerprint TEXT NOT NULL,
            entropy REAL,
            context_snippet TEXT,
            source_url TEXT,
            role_context TEXT,
            decoded_jwt_claims TEXT,
            status TEXT DEFAULT 'new',
            created_at REAL,
            UNIQUE(fingerprint, source_url, role_context)
        );
        """)
        self.conn.commit()

    # --------------------------------------------------------
    def _get_session_for_role(self, role_name: str) -> Optional[Session]:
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

    def _fetch(self, path: str, session: Optional[Session]) -> tuple[Optional[int], str]:
        target = f"{self.crawler.scheme}://{self.crawler.host}{path}"
        action = Action(agent_name=self.AGENT_NAME, action_type=ActionType.HTTP_REQUEST_SAFE,
                         target=target, description=f"Secrets scan fetch: {path}")
        decision = self.engine.evaluate(action)
        if decision.decision != Decision.ALLOW:
            return None, ""
        status, _, body = self.crawler._raw_request("GET", path, session=session)
        return status, body if isinstance(body, str) else ""

    def _get_target_paths(self) -> list[tuple[str, str]]:
        """يجلب كل المسارات المكتشفة (مزحوفة + مستخرجة من JS) من قاعدة المعرفة"""
        rows = self.conn.execute(
            "SELECT DISTINCT host, path FROM endpoints WHERE source IN ('crawled', 'js_extracted')"
        ).fetchall()
        return [(r["host"], r["path"]) for r in rows]

    # --------------------------------------------------------
    def run(self) -> list[SecretMatch]:
        paths = self._get_target_paths()
        if not paths:
            print("⚠️  لا توجد مسارات مسجّلة في قاعدة المعرفة - شغّل AuthCrawler أولًا")
            return []

        roles_to_test = ["anonymous"] + list(self.role_credentials.keys())
        print(f"🔍 فحص {len(paths)} مسار عبر {len(roles_to_test)} سياق دور بحثًا عن أسرار مسرّبة")
        print("=" * 70)

        all_matches: list[SecretMatch] = []
        seen_body_hashes: dict[str, str] = {}   # (key) -> hash آخر محتوى مفحوص لتفادي التكرار

        for host, path in paths:
            for role_name in roles_to_test:
                session = self._get_session_for_role(role_name)
                if session is None:
                    continue

                status, body = self._fetch(path, session)
                if status != 200 or not body:
                    continue

                body_hash = hashlib.md5(body.encode(errors="ignore")).hexdigest()
                cache_key = f"{path}:{role_name}"
                if seen_body_hashes.get(cache_key) == body_hash:
                    continue
                seen_body_hashes[cache_key] = body_hash

                matches = self.scanner.scan_text(body, source_url=f"{host}{path}", role_context=role_name)
                for match in matches:
                    self._persist(match)
                    all_matches.append(match)
                    self._print_match(match)

        print("=" * 70)
        print(f"✅ انتهى الفحص. تم اكتشاف {len(all_matches)} سر محتمل (بعد إزالة التكرار والقيم الوهمية)")
        return all_matches

    # --------------------------------------------------------
    def _persist(self, match: SecretMatch):
        try:
            self.conn.execute(
                """INSERT OR IGNORE INTO secret_findings
                   (pattern_name, category, severity, masked_value, fingerprint,
                    entropy, context_snippet, source_url, role_context,
                    decoded_jwt_claims, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (match.pattern_name, match.category, match.severity, match.masked_value,
                 match.fingerprint, match.entropy, match.context_snippet, match.source_url,
                 match.role_context,
                 json.dumps(match.decoded_jwt_claims, ensure_ascii=False) if match.decoded_jwt_claims else None,
                 time.time())
            )
            self.conn.commit()
        except sqlite3.Error as e:
            print(f"  ⚠️ خطأ حفظ نتيجة: {e}")

    def _print_match(self, match: SecretMatch):
        icon = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵"}.get(match.severity, "•")
        print(f"{icon} [{match.severity:8}] {match.pattern_name:35} "
              f"@ {match.source_url} (role={match.role_context})")
        print(f"     القيمة المموّهة: {match.masked_value} | entropy={match.entropy}")
        if match.decoded_jwt_claims:
            print(f"     محتوى JWT مستخرج (آمن): {match.decoded_jwt_claims}")

    def print_report(self):
        rows = self.conn.execute(
            "SELECT * FROM secret_findings ORDER BY "
            "CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
            "WHEN 'Medium' THEN 2 ELSE 3 END"
        ).fetchall()

        if not rows:
            print("لا توجد أسرار مسجّلة في قاعدة البيانات.")
            return

        print("\n" + "=" * 75)
        print("🔑 تقرير الأسرار المكتشفة (القيم الحقيقية غير مخزّنة - Redacted)")
        print("=" * 75)
        icon = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵"}
        for row in rows:
            print(f"{icon.get(row['severity'],'•')} [{row['severity']:8}] {row['pattern_name']:35} "
                  f"@ {row['source_url']} (role={row['role_context']})")
        print("=" * 75)

    def close(self):
        self.conn.close()


# ============================================================
# 6) وضع مستقل: فحص ملفات/مجلدات محلية (بدون شبكة) - مفيد لفحص كود مصدري
# ============================================================

def scan_local_path(path: str, extensions: tuple = (".js", ".py", ".env", ".json", ".yml", ".yaml", ".txt")):
    """
    فحص سريع بدون أي اتصال شبكة - مفيد لفحص كود مصدري منسوخ محليًا
    أو ملفات JS تم تنزيلها يدويًا. لا يحتاج PolicyEngine لأنه لا يلمس الشبكة إطلاقًا.
    """
    scanner = SecretsScanner()
    target_path = Path(path)
    files = [target_path] if target_path.is_file() else list(target_path.rglob("*"))

    total_matches = 0
    print(f"🔍 فحص محلي لـ: {path}")
    print("=" * 70)

    for file_path in files:
        if not file_path.is_file() or file_path.suffix.lower() not in extensions:
            continue
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        matches = scanner.scan_text(text, source_url=str(file_path))
        for match in matches:
            total_matches += 1
            icon = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵"}.get(match.severity, "•")
            print(f"{icon} [{match.severity:8}] {match.pattern_name:35} @ {file_path}")
            print(f"     القيمة المموّهة: {match.masked_value} | entropy={match.entropy}")

    print("=" * 70)
    print(f"✅ انتهى الفحص المحلي. إجمالي الأسرار المكتشفة: {total_matches}")


# ============================================================
# 7) نقطة التشغيل
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="CyberMind X - Secrets Detection Agent")
    parser.add_argument("--mode", choices=["live", "local"], default="live")

    # وضع live
    parser.add_argument("--db", help="مسار knowledge_graph.db (مطلوب لوضع live)")
    parser.add_argument("--host", help="اسم المضيف (مطلوب لوضع live)")
    parser.add_argument("--scheme", default="https", choices=["http", "https"])

    # وضع local
    parser.add_argument("--path", help="مسار ملف أو مجلد للفحص المحلي (مطلوب لوضع local)")

    args = parser.parse_args()

    if args.mode == "local":
        if not args.path:
            print("❌ يجب تحديد --path في الوضع المحلي")
            return
        scan_local_path(args.path)
        return

    # ---- وضع live ----
    if not args.db or not args.host:
        print("❌ يجب تحديد --db و --host في الوضع الحي")
        return

    from policy_engine import Scope

    scope = Scope(
        engagement_id="ENG-SECRETS-SCAN",
        allowed_domains=[args.host, f"*.{args.host.split('.', 1)[-1]}"],
        allowed_ip_ranges=[], denied_patterns=[],
        allow_active_recon=True, allow_mutating_requests=False, allow_exploit_attempts=False,
        max_requests_per_minute=200, requires_human_approval_above_risk=4,
    )
    engine = PolicyEngine(scope, audit_log_path="secrets_scan_audit.jsonl")

    base_url = f"{args.scheme}://{args.host}"
    crawler = AuthenticatedCrawler(engine, engagement_id=scope.engagement_id, base_url=base_url)

    # يجب تعديل بيانات الاعتماد هنا حسب بيئتك الفعلية
    role_credentials = {}  # مثال: {"admin": Credential(...)}

    agent = SecretsDetectionAgent(args.db, engine, crawler, role_credentials)
    agent.run()
    agent.print_report()
    agent.close()


if __name__ == "__main__":
    main()

