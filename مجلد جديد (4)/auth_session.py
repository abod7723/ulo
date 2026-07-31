"""
auth_session.py
==================
CyberMind X - Unified Authentication Session
يدعم: Cookie-based sessions, Bearer/JWT tokens, CSRF token extraction والحقن التلقائي
"""

from __future__ import annotations
import re
import json
from dataclasses import dataclass, field
from typing import Optional


# ============================================================
# 1) نموذج الجلسة الموحّد
# ============================================================

@dataclass
class Session:
    role_name: str
    cookies: dict = field(default_factory=dict)
    bearer_token: Optional[str] = None
    csrf_token: Optional[str] = None
    csrf_header_name: Optional[str] = None   # مثل: X-CSRF-Token
    extra_headers: dict = field(default_factory=dict)

    def is_empty(self) -> bool:
        return not self.cookies and not self.bearer_token

    def build_headers(self) -> dict:
        """يبني الترويسات النهائية لأي طلب HTTP يستخدم هذه الجلسة"""
        headers = {}
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        if self.csrf_token and self.csrf_header_name:
            headers[self.csrf_header_name] = self.csrf_token
        headers.update(self.extra_headers)
        return headers


ANONYMOUS_SESSION = Session(role_name="anonymous")


# ============================================================
# 2) استخراج CSRF Token من HTML أو JSON (استراتيجيات متعددة)
# ============================================================

def extract_csrf_token(body: str, field_name: str = "csrf_token") -> Optional[str]:
    """
    يحاول عدة استراتيجيات بالترتيب:
    1) حقل input مخفي في نموذج HTML
    2) وسم meta (شائع في Laravel/Rails/Django)
    3) قيمة JSON مباشرة (لتطبيقات SPA تُرجع التوكن عبر API)
    """
    if not body:
        return None

    # الاستراتيجية 1: <input name="csrf_token" value="XXXX">  (بأي ترتيب للخصائص)
    patterns = [
        rf'<input[^>]+name=["\']{re.escape(field_name)}["\'][^>]+value=["\']([^"\']+)["\']',
        rf'<input[^>]+value=["\']([^"\']+)["\'][^>]+name=["\']{re.escape(field_name)}["\']',
    ]
    for p in patterns:
        m = re.search(p, body, re.IGNORECASE)
        if m:
            return m.group(1)

    # الاستراتيجية 2: <meta name="csrf-token" content="XXXX">
    meta_patterns = [
        rf'<meta[^>]+name=["\']{re.escape(field_name)}["\'][^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)["\']',
    ]
    for p in meta_patterns:
        m = re.search(p, body, re.IGNORECASE)
        if m:
            return m.group(1)

    # الاستراتيجية 3: "csrf_token":"XXXX" داخل JSON
    json_pattern = rf'["\']{re.escape(field_name)}["\']\s*:\s*["\']([^"\']+)["\']'
    m = re.search(json_pattern, body, re.IGNORECASE)
    if m:
        return m.group(1)

    return None


# ============================================================
# 3) استخراج قيمة متداخلة من استجابة JSON بصيغة "data.token" (Dot Notation)
# ============================================================

def extract_json_field(raw_body: str, field_path: str) -> Optional[str]:
    """
    field_path مثل: 'token' أو 'data.access_token' أو 'result.auth.jwt'
    """
    try:
        data = json.loads(raw_body)
    except (json.JSONDecodeError, TypeError):
        return None

    current = data
    for part in field_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None

    return current if isinstance(current, str) else None

