"""
secrets_vault.py
==================
CyberMind X - Credentials Vault
تشفير بيانات الاعتماد الحساسة (username/password) قبل تخزينها في config.json
باستخدام Fernet (AES-128 في وضع CBC + HMAC للتحقق من السلامة)

المبدأ: المفتاح (vault.key) يُخزَّن منفصلًا تمامًا عن ملف الإعدادات المشفّر،
ويجب أن يُحمى بنفس مستوى حماية بيانات الدخول الحقيقية (لا يُرفع لـ Git أبدًا).
"""

from __future__ import annotations
import os
import json
import base64
import getpass
import argparse
from pathlib import Path
from typing import Optional

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    raise SystemExit(
        "❌ مكتبة cryptography غير مثبّتة. ثبّتها عبر: pip install cryptography"
    )


# ============================================================
# 1) بادئة تمييز القيم المشفّرة داخل ملف JSON
# ============================================================

ENC_PREFIX = "ENC::"


# ============================================================
# 2) إدارة المفتاح
# ============================================================

class VaultKeyManager:
    """
    يدعم أسلوبين لتوليد/تحميل المفتاح:
    1) مفتاح عشوائي مخزّن في ملف (vault.key) - الأسهل للاستخدام المحلي.
    2) مفتاح مشتق من passphrase يدخلها المستخدم في كل تشغيل - أكثر أمانًا،
       لأن المفتاح لا يُخزَّن على القرص إطلاقًا.
    """

    def __init__(self, key_file: str = "vault.key"):
        self.key_file = Path(key_file)

    # -------------------- أسلوب 1: مفتاح ملف --------------------
    def generate_key_file(self) -> bytes:
        if self.key_file.exists():
            raise FileExistsError(
                f"⚠️ ملف المفتاح موجود بالفعل: {self.key_file}. "
                f"احذفه يدويًا فقط إذا كنت متأكدًا (سيفقد كل شيء مشفّر سابقًا الوصول)."
            )
        key = Fernet.generate_key()
        # صلاحيات وصول مقيّدة (قراءة/كتابة للمالك فقط) - أهم إجراء أمني هنا
        with open(self.key_file, "wb") as f:
            f.write(key)
        os.chmod(self.key_file, 0o600)
        print(f"🔑 تم إنشاء مفتاح جديد: {self.key_file}")
        print(f"   ⚠️  احتفظ بنسخة احتياطية آمنة منه. لا تضفه إلى Git أبدًا.")
        return key

    def load_key_file(self) -> bytes:
        if not self.key_file.exists():
            raise FileNotFoundError(
                f"❌ ملف المفتاح غير موجود: {self.key_file}\n"
                f"   شغّل: python secrets_vault.py init-key"
            )
        return self.key_file.read_bytes()

    # -------------------- أسلوب 2: مفتاح مشتق من Passphrase --------------------
    @staticmethod
    def derive_key_from_passphrase(passphrase: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=390_000,   # توصية OWASP الحالية لـ PBKDF2-SHA256
        )
        derived = kdf.derive(passphrase.encode())
        return base64.urlsafe_b64encode(derived)

    def prompt_passphrase_key(self, salt_file: str = "vault.salt") -> bytes:
        salt_path = Path(salt_file)
        if not salt_path.exists():
            salt = os.urandom(16)
            salt_path.write_bytes(salt)
            os.chmod(salt_path, 0o600)
            print(f"🧂 تم إنشاء ملف salt جديد: {salt_file}")
        else:
            salt = salt_path.read_bytes()

        passphrase = getpass.getpass("🔒 أدخل عبارة المرور الرئيسية (Master Passphrase): ")
        if not passphrase:
            raise ValueError("عبارة المرور لا يمكن أن تكون فارغة")
        return self.derive_key_from_passphrase(passphrase, salt)


# ============================================================
# 3) القبو الرئيسي - يشفّر/يفك تشفير قيم فردية
# ============================================================

class SecretsVault:
    def __init__(self, key: bytes):
        self.fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        token = self.fernet.encrypt(plaintext.encode())
        return ENC_PREFIX + token.decode()

    def decrypt(self, value: str) -> str:
        if not self.is_encrypted(value):
            raise ValueError("القيمة ليست مشفّرة (لا تحمل البادئة المتوقعة)")
        token = value[len(ENC_PREFIX):].encode()
        try:
            return self.fernet.decrypt(token).decode()
        except InvalidToken:
            raise ValueError(
                "❌ فشل فك التشفير - المفتاح خاطئ أو الملف تالف أو تم التلاعب به"
            )

    @staticmethod
    def is_encrypted(value: str) -> bool:
        return isinstance(value, str) and value.startswith(ENC_PREFIX)


# ============================================================
# 4) معالجة ملف config.json كاملًا - تشفير/فك تشفير الحقول الحساسة
# ============================================================

SENSITIVE_FIELDS = {"username", "password"}   # الحقول التي يجب تشفيرها ضمن credentials


class ConfigCrypto:
    def __init__(self, vault: SecretsVault):
        self.vault = vault

    def encrypt_config_file(self, config_path: str, output_path: Optional[str] = None):
        with open(config_path, "r", encoding="utf-8") as f:
            config = json.load(f)

        credentials = config.get("credentials", [])
        encrypted_count = 0

        for cred in credentials:
            for field_name in SENSITIVE_FIELDS:
                value = cred.get(field_name)
                if value and not SecretsVault.is_encrypted(value):
                    cred[field_name] = self.vault.encrypt(value)
                    encrypted_count += 1

        out_path = output_path or config_path
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)

        print(f"✅ تم تشفير {encrypted_count} حقل حساس")
        print(f"   الملف المحدَّث: {out_path}")

    def decrypt_config_in_memory(self, config: dict) -> dict:
        """
        يُستخدم في وقت التشغيل فقط - يرجع نسخة مؤقتة في الذاكرة
        لا يُكتب فك التشفير أبدًا مجددًا إلى القرص.
        """
        credentials = config.get("credentials", [])
        for cred in credentials:
            for field_name in SENSITIVE_FIELDS:
                value = cred.get(field_name)
                if value and SecretsVault.is_encrypted(value):
                    cred[field_name] = self.vault.decrypt(value)
        return config

    def verify_config_file(self, config_path: str) -> bool:
        """يتحقق من إمكانية فك تشفير كل الحقول دون طباعة القيم الحقيقية"""
        with open(config_path, "r", encoding="utf-8") as f:
            config = json.load(f)

        credentials = config.get("credentials", [])
        all_ok = True
        for cred in credentials:
            role = cred.get("role_name", "unknown")
            for field_name in SENSITIVE_FIELDS:
                value = cred.get(field_name)
                if value and SecretsVault.is_encrypted(value):
                    try:
                        self.vault.decrypt(value)
                        print(f"  ✅ {role}.{field_name}: فك التشفير ناجح")
                    except ValueError as e:
                        print(f"  ❌ {role}.{field_name}: {e}")
                        all_ok = False
                elif value:
                    print(f"  ⚠️  {role}.{field_name}: غير مشفّر (نص صريح!)")
                    all_ok = False
        return all_ok


# ============================================================
# 5) واجهة سطر الأوامر
# ============================================================

def cmd_init_key(args):
    manager = VaultKeyManager(args.key_file)
    manager.generate_key_file()


def cmd_encrypt(args):
    manager = VaultKeyManager(args.key_file)
    key = manager.load_key_file()
    vault = SecretsVault(key)
    crypto = ConfigCrypto(vault)
    crypto.encrypt_config_file(args.config, args.output)


def cmd_verify(args):
    manager = VaultKeyManager(args.key_file)
    key = manager.load_key_file()
    vault = SecretsVault(key)
    crypto = ConfigCrypto(vault)
    print(f"🔍 التحقق من: {args.config}")
    print("-" * 60)
    ok = crypto.verify_config_file(args.config)
    print("-" * 60)
    print("✅ كل الحقول سليمة وقابلة لفك التشفير" if ok else "❌ توجد مشاكل - راجع الأعلى")


def main():
    parser = argparse.ArgumentParser(description="CyberMind X - Secrets Vault CLI")
    parser.add_argument("--key-file", default="vault.key", help="مسار ملف المفتاح")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_init = subparsers.add_parser("init-key", help="إنشاء مفتاح تشفير جديد")
    p_init.set_defaults(func=cmd_init_key)

    p_encrypt = subparsers.add_parser("encrypt", help="تشفير الحقول الحساسة في ملف إعدادات")
    p_encrypt.add_argument("--config", required=True, help="مسار config.json")
    p_encrypt.add_argument("--output", help="مسار الحفظ (افتراضيًا: يعدّل نفس الملف)")
    p_encrypt.set_defaults(func=cmd_encrypt)

    p_verify = subparsers.add_parser("verify", help="التحقق من صحة التشفير دون كشف القيم")
    p_verify.add_argument("--config", required=True)
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

