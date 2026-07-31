"""
recon_agent.py
================
CyberMind X - Reconnaissance Agent
اكتشاف Subdomains + فحص HTTP/HTTPS + بصمة تقنية
كل عملية شبكة تمر أولًا عبر PolicyEngine (Defense in Depth)
"""

from __future__ import annotations
import socket
import ssl
import http.client
import re
import json
import time
import argparse
from dataclasses import dataclass, field, asdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

# استيراد طبقة الأمان التي بنيناها سابقًا
from policy_engine import (
    Scope, Action, ActionType, PolicyEngine, Decision
)


# ============================================================
# 1) قائمة كلمات افتراضية لاكتشاف Subdomains (يمكن استبدالها بملف)
# ============================================================

DEFAULT_WORDLIST = [
    "www", "api", "dev", "staging", "test", "admin", "portal", "app",
    "mail", "webmail", "ftp", "vpn", "cdn", "static", "assets",
    "blog", "shop", "store", "support", "help", "docs", "status",
    "dashboard", "auth", "login", "sso", "internal", "beta", "demo",
    "mobile", "m", "secure", "payments", "api-dev", "api-staging",
]

# توقيعات بسيطة لاكتشاف التقنيات المستخدمة (Header/Body patterns)
TECH_SIGNATURES = {
    "WordPress": [r"wp-content", r"wp-includes", r"X-Powered-By:\s*WordPress"],
    "Nginx": [r"Server:\s*nginx"],
    "Apache": [r"Server:\s*Apache"],
    "IIS": [r"Server:\s*Microsoft-IIS"],
    "Cloudflare": [r"Server:\s*cloudflare", r"cf-ray"],
    "PHP": [r"X-Powered-By:\s*PHP"],
    "React": [r'id="root"', r"react-dom"],
    "jQuery": [r"jquery(\.min)?\.js"],
    "AWS S3": [r"amazonaws\.com", r"x-amz-"],
    "Express.js": [r"X-Powered-By:\s*Express"],
    "Django": [r"csrfmiddlewaretoken", r"Server:\s*.*WSGIServer"],
}


# ============================================================
# 2) نموذج بيانات الأصل المكتشف (Asset) - متوافق مع Knowledge Graph لاحقًا
# ============================================================

@dataclass
class HTTPResult:
    scheme: str
    status_code: Optional[int] = None
    title: Optional[str] = None
    server_header: Optional[str] = None
    redirect_to: Optional[str] = None
    technologies: list[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class Asset:
    domain: str
    ip: Optional[str] = None
    http: Optional[HTTPResult] = None
    https: Optional[HTTPResult] = None
    discovered_by: str = "ReconAgent"
    discovered_at: float = field(default_factory=time.time)
    policy_notes: list[str] = field(default_factory=list)


# ============================================================
# 3) محلل DNS - يحل الأسماء إلى IP
# ============================================================

class DNSResolver:
    @staticmethod
    def resolve(domain: str, timeout: float = 3.0) -> Optional[str]:
        try:
            socket.setdefaulttimeout(timeout)
            return socket.gethostbyname(domain)
        except (socket.gaierror, socket.timeout):
            return None


# ============================================================
# 4) فاحص HTTP/HTTPS - يرسل طلب GET ويحلل الاستجابة
# ============================================================

class HTTPProber:
    TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

    def __init__(self, engagement_id: str, timeout: float = 5.0, max_bytes: int = 100_000):
        self.timeout = timeout
        self.max_bytes = max_bytes
        # هوية شفافة للوكيل - ممارسة مهنية سليمة تسمح للفريق الأزرق بالتعرف على مصدر الطلب
        self.user_agent = f"CyberMindX-ReconAgent/1.0 (Authorized-Pentest; engagement={engagement_id})"

    def probe(self, host: str, scheme: str, port: int, engine=None) -> HTTPResult:
        """
        فحص HTTP/HTTPS مع إمكانية تسجيل النتائج في AnomalyDetector عبر policy engine.
        engine: يمكن تمرير PolicyEngine لتسجيل outcome (للكشف عن الشذوذ)
        """
        result = HTTPResult(scheme=scheme)
        target_url = f"{scheme}://{host}:{port}"
        start_time = time.time()
        try:
            if scheme == "https":
                # ملاحظة أمنية: نتجاهل تحقق الشهادة عمدًا لأننا نفحص فقط -
                # الهدف استكشاف وليس اتصال إنتاجي. لا تستخدم هذا خارج سياق الاختبار.
                context = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=context)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=self.timeout)

            conn.request("GET", "/", headers={
                "User-Agent": self.user_agent,
                "Accept": "*/*",
                "Connection": "close",
            })
            response = conn.getresponse()
            result.status_code = response.status
            result.server_header = response.getheader("Server")

            body = response.read(self.max_bytes).decode(errors="ignore")
            headers_raw = "\n".join(f"{k}: {v}" for k, v in response.getheaders())

            # استخراج العنوان
            match = self.TITLE_RE.search(body)
            if match:
                result.title = match.group(1).strip()[:150]

            # التقاط إعادة التوجيه
            if response.status in (301, 302, 303, 307, 308):
                result.redirect_to = response.getheader("Location")

            # بصمة التقنية
            result.technologies = self._detect_tech(headers_raw + "\n" + body)

            conn.close()

            # تسجيل النتيجة في AnomalyDetector إن وُجد
            if engine:
                latency_ms = (time.time() - start_time) * 1000
                engine.record_outcome(target_url, result.status_code, latency_ms)

        except ssl.SSLError as e:
            result.error = f"SSL error: {e}"
            if engine:
                engine.record_outcome(target_url, None, (time.time()-start_time)*1000, error=str(e))
        except (http.client.HTTPException, ConnectionRefusedError, OSError, TimeoutError) as e:
            result.error = f"Connection error: {e}"
            if engine:
                engine.record_outcome(target_url, None, (time.time()-start_time)*1000, error=str(e))

        return result

    def _detect_tech(self, blob: str) -> list[str]:
        found = []
        for tech, patterns in TECH_SIGNATURES.items():
            for pattern in patterns:
                if re.search(pattern, blob, re.IGNORECASE):
                    found.append(tech)
                    break
        return found


# ============================================================
# 5) وكيل Recon الرئيسي - يربط كل شيء عبر PolicyEngine
# ============================================================

class ReconAgent:
    AGENT_NAME = "ReconAgent"

    def __init__(self, policy_engine: PolicyEngine, engagement_id: str, max_workers: int = 10):
        self.engine = policy_engine
        self.prober = HTTPProber(engagement_id=engagement_id)
        self.max_workers = max_workers
        self.results: list[Asset] = []

    # --------------------------------------------------------
    def _check_policy(self, action_type: ActionType, target: str, description: str) -> tuple[bool, str]:
        """بوابة إلزامية قبل أي عملية شبكة"""
        action = Action(
            agent_name=self.AGENT_NAME,
            action_type=action_type,
            target=target,
            description=description,
        )
        decision = self.engine.evaluate(action)

        if decision.decision == Decision.ALLOW:
            return True, decision.reason
        elif decision.decision == Decision.REQUIRE_APPROVAL:
            return False, f"يتطلب موافقة بشرية: {decision.reason}"
        else:
            return False, f"مرفوض بواسطة السياسة: {decision.reason}"

    # --------------------------------------------------------
    def investigate_subdomain(self, base_domain: str, sub: str) -> Optional[Asset]:
        candidate = f"{sub}.{base_domain}"

        # البوابة 1: هل يُسمح بفحص هذا الهدف أصلًا (Active Recon)؟
        allowed, reason = self._check_policy(
            ActionType.RECON_ACTIVE, candidate, f"DNS resolution for {candidate}"
        )
        if not allowed:
            return None  # لا نسجل حتى محاولة - النطاق محترم بصرامة

        # حل DNS
        ip = DNSResolver.resolve(candidate)
        if not ip:
            return None  # الدومين غير موجود - لا قيمة من المتابعة

        asset = Asset(domain=candidate, ip=ip)
        asset.policy_notes.append(f"RECON_ACTIVE: {reason}")

        # البوابة 2: هل يُسمح بإرسال طلب HTTP فعلي؟
        for scheme, port in [("https", 443), ("http", 80)]:
            allowed, reason = self._check_policy(
                ActionType.HTTP_REQUEST_SAFE, candidate, f"{scheme.upper()} probe on {candidate}"
            )
            if not allowed:
                asset.policy_notes.append(f"{scheme}: DENIED - {reason}")
                continue

            http_result = self.prober.probe(candidate, scheme, port, engine=self.engine)
            setattr(asset, scheme, http_result)
            asset.policy_notes.append(f"{scheme}: ALLOWED - {reason}")

        return asset

    # --------------------------------------------------------
    def run(self, base_domain: str, wordlist: list[str] = None) -> list[Asset]:
        wordlist = wordlist or DEFAULT_WORDLIST
        print(f"🔍 بدء اكتشاف الأصول لـ: {base_domain}  ({len(wordlist)} احتمال)")
        print("-" * 70)

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self.investigate_subdomain, base_domain, sub): sub
                for sub in wordlist
            }
            for future in as_completed(futures):
                sub = futures[future]
                try:
                    asset = future.result()
                    if asset:
                        self.results.append(asset)
                        self._print_asset(asset)
                except Exception as e:
                    print(f"  ⚠️  خطأ غير متوقع في {sub}: {e}")

        print("-" * 70)
        print(f"✅ انتهى الفحص. تم اكتشاف {len(self.results)} أصل حي.")
        return self.results

    # --------------------------------------------------------
    def _print_asset(self, asset: Asset):
        line = f"  ✔ {asset.domain:35} -> {asset.ip}"
        if asset.https and asset.https.status_code:
            line += f"  [HTTPS:{asset.https.status_code}]"
            if asset.https.technologies:
                line += f" ({', '.join(asset.https.technologies)})"
        if asset.http and asset.http.status_code:
            line += f"  [HTTP:{asset.http.status_code}]"
        print(line)

    # --------------------------------------------------------
    def export_json(self, filepath: str = "recon_results.json"):
        data = [asdict(a) for a in self.results]
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print(f"📁 تم حفظ النتائج في: {filepath}")


# ============================================================
# 6) نقطة التشغيل
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="CyberMind X - Recon Agent")
    parser.add_argument("--domain", required=True, help="النطاق الأساسي المستهدف (مثل example.com)")
    parser.add_argument("--wordlist", help="مسار ملف يحتوي subdomains مرشحة (سطر لكل كلمة)")
    parser.add_argument("--workers", type=int, default=10, help="عدد الخيوط المتوازية")
    args = parser.parse_args()

    # -------- تعريف نطاق الاختبار (يجب أن يأتي من عقد رسمي حقيقي) --------
    scope = Scope(
        engagement_id="ENG-DEMO-001",
        allowed_domains=[f"*.{args.domain}", args.domain],
        allowed_ip_ranges=[],
        denied_patterns=[],           # أضف أي نطاقات فرعية محظورة صراحةً هنا
        allow_active_recon=True,
        allow_mutating_requests=False,
        allow_exploit_attempts=False,
        max_requests_per_minute=200,  # مرتفع لأن Recon يحتاج فحص عدة أهداف
        requires_human_approval_above_risk=3,  # RECON_ACTIVE=2, HTTP_SAFE=1 -> تلقائي
    )

    engine = PolicyEngine(scope, audit_log_path="recon_audit.jsonl")

    wordlist = None
    if args.wordlist:
        with open(args.wordlist, "r", encoding="utf-8") as f:
            wordlist = [line.strip() for line in f if line.strip()]

    agent = ReconAgent(engine, engagement_id=scope.engagement_id, max_workers=args.workers)
    agent.run(args.domain, wordlist)
    agent.export_json()

    print(f"\n🔒 سلامة سجل التدقيق: "
          f"{'✅ سليم' if engine.audit_logger.verify_integrity() else '❌ تم العبث به'}")


if __name__ == "__main__":
    main()

