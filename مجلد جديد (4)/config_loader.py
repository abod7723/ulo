"""
config_loader.py
==================
تحميل والتحقق من ملف إعدادات المشروع (Engagement Configuration)
يدعم فك تشفير الحقول الحساسة (username/password) باستخدام SecretsVault
"""

from __future__ import annotations
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from policy_engine import Scope
from auth_crawler import Credential
from secrets_vault import VaultKeyManager, SecretsVault, ConfigCrypto


@dataclass
class EngagementConfig:
    engagement_id: str
    target_domain: str          # للاستطلاع (مثل: example.com)
    app_host: str                # للزحف المصادق عليه (مثل: app.example.com)
    scheme: str = "https"

    allowed_domains: list = field(default_factory=list)
    allowed_ip_ranges: list = field(default_factory=list)
    denied_patterns: list = field(default_factory=list)

    allow_active_recon: bool = True
    allow_mutating_requests: bool = False
    allow_exploit_attempts: bool = False
    max_requests_per_minute: int = 200
    requires_human_approval_above_risk: int = 4

    recon_wordlist_file: str | None = None
    recon_max_workers: int = 10

    crawl_start_paths: list = field(default_factory=lambda: ["/"])
    crawl_max_pages: int = 100

    credentials: list = field(default_factory=list)   # list[dict]

    def to_scope(self) -> Scope:
        return Scope(
            engagement_id=self.engagement_id,
            allowed_domains=self.allowed_domains or [self.target_domain, f"*.{self.target_domain}"],
            allowed_ip_ranges=self.allowed_ip_ranges,
            denied_patterns=self.denied_patterns,
            allow_active_recon=self.allow_active_recon,
            allow_mutating_requests=self.allow_mutating_requests,
            allow_exploit_attempts=self.allow_exploit_attempts,
            max_requests_per_minute=self.max_requests_per_minute,
            requires_human_approval_above_risk=self.requires_human_approval_above_risk,
        )

    def to_credentials(self) -> list[Credential]:
        result = []
        base_url = f"{self.scheme}://{self.app_host}"
        for c in self.credentials:
            result.append(Credential(
                role_name=c["role_name"],
                login_url=c.get("login_url", f"{base_url}/login"),
                username_field=c.get("username_field", "username"),
                password_field=c.get("password_field", "password"),
                username=c["username"],
                password=c["password"],
                extra_fields=c.get("extra_fields", {}),
                failure_indicator=c.get("failure_indicator"),
                privilege_level=c.get("privilege_level", 3),
            ))
        return result


def load_config(path: str, key_file: str = "vault.key") -> EngagementConfig:
    file_path = Path(path)
    if not file_path.exists():
        print(f"❌ ملف الإعدادات غير موجود: {path}")
        sys.exit(1)

    with open(file_path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    required = ["engagement_id", "target_domain", "app_host"]
    missing = [k for k in required if k not in raw]
    if missing:
        print(f"❌ حقول مطلوبة مفقودة في ملف الإعدادات: {missing}")
        sys.exit(1)

    # ---- فك تشفير الحقول الحساسة في الذاكرة فقط (إن كانت مشفّرة) ----
    credentials = raw.get("credentials", [])
    has_encrypted = any(
        SecretsVault.is_encrypted(c.get("password", "")) or
        SecretsVault.is_encrypted(c.get("username", ""))
        for c in credentials
    )

    if has_encrypted:
        try:
            manager = VaultKeyManager(key_file)
            key = manager.load_key_file()
            vault = SecretsVault(key)
            crypto = ConfigCrypto(vault)
            raw = crypto.decrypt_config_in_memory(raw)
            print("🔓 تم فك تشفير بيانات الاعتماد في الذاكرة بنجاح")
        except (FileNotFoundError, ValueError) as e:
            print(f"❌ فشل فك تشفير بيانات الاعتماد: {e}")
            sys.exit(1)

    return EngagementConfig(**raw)


def write_example_config(path: str = "config.example.json"):
    example = {
        "engagement_id": "ENG-2024-CLIENT-001",
        "target_domain": "example.com",
        "app_host": "app.example.com",
        "scheme": "https",

        "allowed_domains": ["example.com", "*.example.com"],
        "allowed_ip_ranges": [],
        "denied_patterns": ["billing.example.com"],

        "allow_active_recon": True,
        "allow_mutating_requests": False,
        "allow_exploit_attempts": False,
        "max_requests_per_minute": 150,
        "requires_human_approval_above_risk": 4,

        "recon_wordlist_file": None,
        "recon_max_workers": 10,

        "crawl_start_paths": ["/", "/dashboard"],
        "crawl_max_pages": 150,

        "credentials": [
            {
                "role_name": "admin",
                "username": "admin_test_account",
                "password": "REPLACE_ME",
                "failure_indicator": "invalid credentials",
                "privilege_level": 10
            },
            {
                "role_name": "regular_user",
                "username": "normal_test_account",
                "password": "REPLACE_ME",
                "failure_indicator": "invalid credentials",
                "privilege_level": 1
            }
        ]
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(example, f, ensure_ascii=False, indent=2)
    print(f"✅ تم إنشاء ملف إعدادات نموذجي: {path}")
    print("   عدّله ببيانات الاستهداف الحقيقية قبل التشغيل.")

