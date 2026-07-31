"""
auth_crawler.py
================
CyberMind X - Authenticated Crawler Agent
تسجيل دخول متعدد الأدوار + زحف + استخراج Endpoints + بناء مصفوفة صلاحيات أولية
يعتمد على policy_engine.py (يجب أن يكون في نفس المجلد)

يدعم:
- Cookie-based sessions و Bearer/JWT tokens عبر auth_session.Session
- استخراج CSRF Token تلقائيًا
- تسجيل outcomes في AnomalyDetector
"""

from __future__ import annotations
import http.client
import ssl
import re
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Optional
from collections import deque
from urllib.parse import urlparse, urljoin, urlencode
from html.parser import HTMLParser

from policy_engine import Scope, Action, ActionType, PolicyEngine, Decision
from auth_session import Session, ANONYMOUS_SESSION, extract_csrf_token, extract_json_field


# ============================================================
# 1) أنماط استخراج ثابتة
# ============================================================

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
# يلتقط أي مسار يشبه endpoint داخل نصوص JS: "/api/users/1" أو '/v2/orders'
ENDPOINT_PATTERN = re.compile(r'''["'`](/[a-zA-Z0-9_\-/\.]{1,200})["'`]''')


# ============================================================
# 2) نماذج البيانات
# ============================================================

@dataclass
class Credential:
    role_name: str
    login_url: str
    username_field: str
    password_field: str
    username: str
    password: str
    extra_fields: dict = field(default_factory=dict)
    failure_indicator: Optional[str] = None   # نص يظهر عند فشل تسجيل الدخول
    privilege_level: int = 0                  # اختياري: للترتيب لاحقًا في تحليل الصلاحيات
    auth_type: str = "form"                   # form | json
    csrf_fetch_url: Optional[str] = None      # URL لجلب CSRF token قبل الدخول
    csrf_field_name: Optional[str] = None     # اسم حقل CSRF (مثل: csrf_token)
    csrf_header_name: Optional[str] = None    # اسم header CSRF (مثل: X-CSRF-Token)
    token_response_field: Optional[str] = None # مسار الحقل في JSON response (مثل: data.token)


@dataclass
class FormInfo:
    action: str
    method: str
    inputs: list = field(default_factory=list)


@dataclass
class PageRecord:
    url: str
    title: Optional[str] = None
    status_by_role: dict = field(default_factory=dict)
    content_length_by_role: dict = field(default_factory=dict)
    forms: list = field(default_factory=list)
    api_endpoints_found: list = field(default_factory=list)


# ============================================================
# 3) محلل HTML - يستخرج الروابط والنماذج والسكربتات
# ============================================================

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.scripts_src: list[str] = []
        self.script_data: list[str] = []
        self._current_form: Optional[dict] = None
        self._in_script = False

    def handle_starttag(self, tag, attrs_list):
        attrs = dict(attrs_list)
        if tag == "a" and "href" in attrs:
            self.links.append(attrs["href"])
        elif tag == "form":
            self._current_form = {
                "action": attrs.get("action", ""),
                "method": attrs.get("method", "GET").upper(),
                "inputs": [],
            }
        elif tag == "input" and self._current_form is not None:
            name = attrs.get("name")
            if name:
                self._current_form["inputs"].append(name)
        elif tag == "script":
            src = attrs.get("src")
            if src:
                self.scripts_src.append(src)
            else:
                self._in_script = True

    def handle_endtag(self, tag):
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.script_data.append(data)


# ============================================================
# 4) الزاحف المصادق عليه - المكوّن الرئيسي
# ============================================================

class AuthenticatedCrawler:
    AGENT_NAME = "AuthCrawlerAgent"
    STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css",
                  ".woff", ".woff2", ".ico", ".ttf", ".map", ".pdf")

    def __init__(self, policy_engine: PolicyEngine, engagement_id: str,
                 base_url: str, max_pages: int = 150, timeout: float = 6.0):
        self.engine = policy_engine
        self.base_url = base_url.rstrip("/")
        parsed = urlparse(self.base_url)
        self.scheme = parsed.scheme or "https"
        self.host = (parsed.hostname or "").lower()
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.max_pages = max_pages
        self.timeout = timeout
        self.user_agent = f"CyberMindX-AuthCrawler/1.0 (Authorized-Pentest; engagement={engagement_id})"

        self.pages: dict[str, PageRecord] = {}
        self.discovered_order: list[str] = []

    # --------------------------------------------------------
    # طبقة السياسة - بوابة إلزامية لكل عملية شبكة
    # --------------------------------------------------------
    def _check_policy(self, action_type: ActionType, target: str, description: str) -> tuple[bool, str]:
        action = Action(agent_name=self.AGENT_NAME, action_type=action_type,
                         target=target, description=description)
        result = self.engine.evaluate(action)
        return result.decision == Decision.ALLOW, result.reason

    # --------------------------------------------------------
    # طبقة النقل الخام (HTTP) - مع دعم Session كامل + AnomalyDetector
    # --------------------------------------------------------
    def _raw_request(self, method: str, path: str, session: Optional[Session] = None,
                      cookies: Optional[dict] = None, body: Optional[str] = None,
                      extra_headers: Optional[dict] = None):
        headers = {"User-Agent": self.user_agent, "Accept": "*/*", "Connection": "close"}

        # أولوية: Session كامل > cookies قديمة (توافقية للخلف) > لا شيء
        if session is not None:
            headers.update(session.build_headers())
        elif cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())

        if extra_headers:
            headers.update(extra_headers)   # قد تتضمن Content-Type لطلب POST

        if body is not None and "Content-Type" not in headers:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if body is not None:
            headers["Content-Length"] = str(len(body))

        start_time = time.time()
        target_url = f"{self.scheme}://{self.host}{path}"

        try:
            if self.scheme == "https":
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = resp.getheaders()
            data = resp.read(300_000).decode(errors="ignore")
            conn.close()

            latency_ms = (time.time() - start_time) * 1000
            self.engine.record_outcome(target_url, status, latency_ms)

            return status, resp_headers, data
        except Exception as e:
            latency_ms = (time.time() - start_time) * 1000
            self.engine.record_outcome(target_url, None, latency_ms, error=str(e))
            return None, [], f"__ERROR__:{e}"

    def _extract_cookies(self, resp_headers) -> dict:
        cookies = {}
        for k, v in resp_headers:
            if k.lower() == "set-cookie":
                pair = v.split(";")[0]
                if "=" in pair:
                    name, val = pair.split("=", 1)
                    cookies[name.strip()] = val.strip()
        return cookies

    def _get_header(self, headers_list, name, default=""):
        for k, v in headers_list:
            if k.lower() == name.lower():
                return v
        return default

    # --------------------------------------------------------
    # تسجيل الدخول - إصدار متقدم مع دعم Session + CSRF + Bearer Token
    # --------------------------------------------------------
    def login(self, credential: Credential) -> Optional[Session]:
        allowed, reason = self._check_policy(
            ActionType.AUTH_TEST, self.host, f"Login attempt for role '{credential.role_name}'"
        )
        if not allowed:
            print(f"  ⛔ تسجيل الدخول مرفوض للدور {credential.role_name}: {reason}")
            return None

        session = Session(role_name=credential.role_name)

        # ---- الخطوة 1 (اختيارية): جلب صفحة تحتوي CSRF Token قبل تسجيل الدخول ----
        if credential.csrf_fetch_url:
            parsed = urlparse(credential.csrf_fetch_url)
            csrf_path = parsed.path or "/"

            allowed, _ = self._check_policy(
                ActionType.HTTP_REQUEST_SAFE, credential.csrf_fetch_url, "Fetch CSRF token page"
            )
            if not allowed:
                print(f"  ⛔ جلب صفحة CSRF مرفوض للدور {credential.role_name}")
                return None

            status, headers, body = self._raw_request("GET", csrf_path)
            if status is None:
                print(f"  ⚠️ تعذر جلب صفحة CSRF: {body}")
                return None

            # نحتفظ بأي Cookie ظهرت في هذه المرحلة (بعض الأنظمة تربط CSRF بجلسة مبدئية)
            session.cookies.update(self._extract_cookies(headers))

            csrf_value = extract_csrf_token(body, credential.csrf_field_name or "csrf_token")
            if not csrf_value:
                print(f"  ⚠️ لم يتم العثور على CSRF Token في {credential.csrf_fetch_url}")
            else:
                session.csrf_token = csrf_value
                session.csrf_header_name = credential.csrf_header_name
                print(f"  🔑 تم استخراج CSRF token بنجاح لدور {credential.role_name}")

        # ---- الخطوة 2: بناء طلب تسجيل الدخول (form أو JSON) ----
        parsed = urlparse(credential.login_url)
        login_path = parsed.path or "/"

        fields = {credential.username_field: credential.username,
                  credential.password_field: credential.password}
        fields.update(credential.extra_fields)
        if session.csrf_token and credential.csrf_field_name and not credential.csrf_header_name:
            # بعض الأنظمة تتوقع الـ CSRF ضمن جسم الطلب نفسه وليس كـ header
            fields[credential.csrf_field_name] = session.csrf_token

        extra_login_headers = {}
        if credential.auth_type == "json":
            body_str = json.dumps(fields)
            extra_login_headers["Content-Type"] = "application/json"
        else:
            body_str = urlencode(fields)
            extra_login_headers["Content-Type"] = "application/x-www-form-urlencoded"

        if session.csrf_token and session.csrf_header_name:
            extra_login_headers[session.csrf_header_name] = session.csrf_token
        if session.cookies:
            extra_login_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in session.cookies.items())

        status, headers, data = self._raw_request(
            "POST", login_path, body=body_str, extra_headers=extra_login_headers
        )

        if status is None:
            print(f"  ⚠️ خطأ اتصال أثناء تسجيل الدخول: {data}")
            return None

        if credential.failure_indicator and credential.failure_indicator.lower() in data.lower():
            print(f"  ❌ فشل تسجيل الدخول للدور {credential.role_name} (تم رصد مؤشر فشل)")
            return None

        # ---- الخطوة 3: استخراج نتيجة الجلسة (Cookie و/أو Bearer Token) ----
        new_cookies = self._extract_cookies(headers)
        session.cookies.update(new_cookies)

        if credential.token_response_field:
            token = extract_json_field(data, credential.token_response_field)
            if token:
                session.bearer_token = token

        if session.is_empty():
            print(f"  ⚠️ لا توجد Cookies ولا Bearer Token بعد تسجيل الدخول (status={status})")
            return None

        auth_method = "Bearer Token" if session.bearer_token else "Cookie Session"
        print(f"  ✅ دخول ناجح: '{credential.role_name}' عبر {auth_method} (status={status})")
        return session

    # --------------------------------------------------------
    # الزحف العميق (BFS) - يُستخدم مرة واحدة للاكتشاف
    # --------------------------------------------------------
    def discover(self, start_paths: list[str], session: Optional[Session] = None,
                 role_name: str = "discovery") -> None:
        queue = deque(start_paths)
        visited = set()
        count = 0

        while queue and count < self.max_pages:
            path = queue.popleft()
            norm = self._normalize(path)
            if norm in visited:
                continue
            visited.add(norm)

            full_url = f"{self.scheme}://{self.host}{path}"
            allowed, reason = self._check_policy(ActionType.HTTP_REQUEST_SAFE, full_url, f"Crawl {path}")
            if not allowed:
                continue

            status, headers, data = self._raw_request("GET", path, session=session)
            count += 1

            record = self.pages.setdefault(norm, PageRecord(url=norm))
            if status is None:
                continue

            record.status_by_role[role_name] = status
            record.content_length_by_role[role_name] = len(data)
            if norm not in self.discovered_order:
                self.discovered_order.append(norm)

            content_type = self._get_header(headers, "Content-Type", "")
            if "text/html" in content_type or "<html" in data.lower():
                title_match = TITLE_RE.search(data)
                if title_match:
                    record.title = title_match.group(1).strip()[:150]

                parser = PageParser()
                try:
                    parser.feed(data)
                except Exception:
                    pass

                for href in parser.links:
                    new_path = self._resolve_same_host(path, href)
                    if new_path and self._normalize(new_path) not in visited:
                        queue.append(new_path)

                for form in parser.forms:
                    action_path = self._resolve_same_host(path, form["action"]) or path
                    record.forms.append(FormInfo(action=action_path, method=form["method"],
                                                  inputs=form["inputs"]))

                for src in parser.scripts_src:
                    script_path = self._resolve_same_host(path, src)
                    if script_path and script_path.endswith(".js"):
                        self._fetch_and_scan_script(script_path, session, record)

                script_text = "\n".join(parser.script_data)
                record.api_endpoints_found.extend(self._extract_api_endpoints(script_text))
                record.api_endpoints_found = sorted(set(record.api_endpoints_found))

        print(f"  📄 تمت زيارة {len(visited)} صفحة تحت دور '{role_name}'")

    def _fetch_and_scan_script(self, script_path: str, session: Optional[Session], record: PageRecord):
        target = f"{self.scheme}://{self.host}{script_path}"
        allowed, _ = self._check_policy(ActionType.HTTP_REQUEST_SAFE, target, "Fetch JS for endpoint extraction")
        if not allowed:
            return
        status, _, data = self._raw_request("GET", script_path, session=session)
        if status == 200:
            record.api_endpoints_found.extend(self._extract_api_endpoints(data))
            record.api_endpoints_found = sorted(set(record.api_endpoints_found))

    # --------------------------------------------------------
    # إعادة التشغيل بدور مختلف - بناء مصفوفة الصلاحيات (تقنية Autorize)
    # --------------------------------------------------------
    def replay_for_role(self, role_name: str, session: Session) -> None:
        print(f"  🔁 إعادة فحص {len(self.discovered_order)} رابط بصلاحية: {role_name}")
        for norm_url in list(self.discovered_order):
            target = f"{self.scheme}://{self.host}{norm_url}"
            allowed, _ = self._check_policy(ActionType.HTTP_REQUEST_SAFE, target, f"Replay for {role_name}")
            if not allowed:
                continue
            status, _, data = self._raw_request("GET", norm_url, session=session)
            record = self.pages.get(norm_url)
            if record and status is not None:
                record.status_by_role[role_name] = status
                record.content_length_by_role[role_name] = len(data)

    # --------------------------------------------------------
    # دوال مساعدة
    # --------------------------------------------------------
    def _normalize(self, path: str) -> str:
        p = path.split("#")[0]
        if not p.startswith("/"):
            p = "/" + p
        if len(p) > 1 and p.endswith("/"):
            p = p[:-1]
        return p or "/"

    def _resolve_same_host(self, current_path: str, href: str) -> Optional[str]:
        if not href:
            return None
        href = href.strip()
        if href.startswith(("mailto:", "tel:", "javascript:", "#")):
            return None
        joined = urljoin(f"{self.scheme}://{self.host}{current_path}", href)
        parsed = urlparse(joined)
        if (parsed.hostname or "").lower() != self.host:
            return None
        if parsed.path.lower().endswith(self.STATIC_EXT):
            return None
        full_path = parsed.path or "/"
        if parsed.query:
            full_path += "?" + parsed.query
        return full_path

    def _extract_api_endpoints(self, text: str) -> list[str]:
        found = set()
        for m in ENDPOINT_PATTERN.finditer(text):
            ep = m.group(1)
            if any(ep.lower().endswith(ext) for ext in self.STATIC_EXT):
                continue
            if len(ep) < 2:
                continue
            found.add(ep)
        return sorted(found)

    # --------------------------------------------------------
    # التشغيل الكامل
    # --------------------------------------------------------
    def run(self, start_paths: list[str], credentials: list[Credential]) -> None:
        print(f"🕷️  بدء الزحف المصادق عليه على: {self.host}")
        print("=" * 70)

        if credentials:
            primary = credentials[0]
            primary_session = self.login(primary)
            self.discover(start_paths, session=primary_session, role_name=primary.role_name)

            for cred in credentials[1:]:
                role_session = self.login(cred)
                if role_session is not None:
                    self.replay_for_role(cred.role_name, role_session)

            # فحص أساسي بدون أي جلسة - لمعرفة ما هو متاح للعامة أصلًا
            self.replay_for_role("anonymous", ANONYMOUS_SESSION)
        else:
            self.discover(start_paths, session=None, role_name="anonymous")

        print("=" * 70)
        print(f"✅ انتهى الزحف. إجمالي الصفحات المكتشفة: {len(self.pages)}")

    # --------------------------------------------------------
    # تصدير + تحليل أولي
    # --------------------------------------------------------
    def export_json(self, filepath: str = "crawl_results.json"):
        data = []
        for record in self.pages.values():
            data.append({
                "url": record.url,
                "title": record.title,
                "status_by_role": record.status_by_role,
                "content_length_by_role": record.content_length_by_role,
                "forms": [asdict(f) for f in record.forms],
                "api_endpoints_found": record.api_endpoints_found,
            })
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print(f"📁 تم حفظ نتائج الزحف في: {filepath}")

    def flag_access_control_anomalies(self) -> list[dict]:
        """
        فحص أولي بسيط جدًا (ليس تحليلًا نهائيًا):
        يرصد الصفحات التي حصل فيها 'anonymous' أو دور منخفض الصلاحية
        على نفس استجابة الدور الأعلى صلاحية.
        """
        anomalies = []
        for record in self.pages.values():
            statuses = record.status_by_role
            if "anonymous" in statuses and statuses.get("anonymous") == 200:
                other_success = any(
                    v == 200 for k, v in statuses.items() if k != "anonymous"
                )
                if other_success:
                    anomalies.append({
                        "url": record.url,
                        "roles": statuses,
                        "note": "صفحة مصادق عليها أيضًا متاحة بدون جلسة - يستحق مراجعة يدوية"
                    })
        return anomalies


# ============================================================
# 5) تشغيل تجريبي
# ============================================================

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="CyberMind X - Authenticated Crawler")
    parser.add_argument("--host", required=True, help="اسم المضيف (مثل app.example.com)")
    parser.add_argument("--scheme", default="https", choices=["http", "https"])
    parser.add_argument("--start", default="/", help="نقطة بداية الزحف")
    parser.add_argument("--max-pages", type=int, default=100)
    args = parser.parse_args()

    # ---- نطاق الاختبار (يجب أن يعكس اتفاقية العمل الموقّعة فعليًا) ----
    scope = Scope(
        engagement_id="ENG-DEMO-002",
        allowed_domains=[args.host],
        allowed_ip_ranges=[],
        denied_patterns=[],
        allow_active_recon=True,
        allow_mutating_requests=False,   # لا إرسال Forms تلقائيًا
        allow_exploit_attempts=False,
        max_requests_per_minute=300,
        # AUTH_TEST خطورته 3 - نعتبره معتمدًا مسبقًا لأن العميل زوّدنا ببيانات الدخول ضمن نطاق العمل
        requires_human_approval_above_risk=4,
    )
    engine = PolicyEngine(scope, audit_log_path="crawl_audit.jsonl")

    base_url = f"{args.scheme}://{args.host}"
    crawler = AuthenticatedCrawler(engine, engagement_id=scope.engagement_id,
                                    base_url=base_url, max_pages=args.max_pages)

    # ---- بيانات الاعتماد التجريبية (يجب أن تأتي من العميل ضمن RoE موقّع) ----
    credentials = [
        Credential(
            role_name="admin",
            login_url=f"{base_url}/login",
            username_field="username",
            password_field="password",
            username="admin_test_account",
            password="REPLACE_ME",
            failure_indicator="invalid credentials",
            privilege_level=10,
        ),
        Credential(
            role_name="regular_user",
            login_url=f"{base_url}/login",
            username_field="username",
            password_field="password",
            username="normal_test_account",
            password="REPLACE_ME",
            failure_indicator="invalid credentials",
            privilege_level=1,
        ),
    ]

    crawler.run(start_paths=[args.start], credentials=credentials)
    crawler.export_json()

    anomalies = crawler.flag_access_control_anomalies()
    if anomalies:
        print(f"\n⚠️  تم رصد {len(anomalies)} حالة تستحق مراجعة يدوية:")
        for a in anomalies[:10]:
            print(f"  - {a['url']}  | roles={a['roles']}")

    print(f"\n🔒 سلامة سجل التدقيق: "
          f"{'✅ سليم' if engine.audit_logger.verify_integrity() else '❌ تم العبث به'}")

