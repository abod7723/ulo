"""
knowledge_graph.py
====================
CyberMind X - Knowledge Graph Builder & Hypothesis Generator
يدمج مخرجات ReconAgent و AuthenticatedCrawler في قاعدة بيانات SQLite واحدة،
ثم يولّد فرضيات أولية للثغرات المنطقية (Broken Access Control, Hidden Endpoints...)

لا يعتمد على أي مكتبة خارجية - sqlite3 مدمجة في بايثون.
يدعم التعلّم التراكمي عبر FeedbackStore لتعديل مستويات الثقة.
"""

from __future__ import annotations
import sqlite3
import json
import time
import argparse
from dataclasses import dataclass
from typing import Optional

from feedback_store import FeedbackStore


# ============================================================
# 1) تخمين مستوى الصلاحية من اسم الدور (يُستخدم في تحليل الفرضيات)
# ============================================================

PRIVILEGE_HINTS = {
    "admin": 10, "administrator": 10, "root": 10, "superuser": 10, "owner": 10,
    "manager": 5, "staff": 5, "moderator": 5,
    "regular_user": 1, "user": 1, "member": 1, "customer": 1,
    "anonymous": 0, "guest": 0, "public": 0,
}


def guess_privilege(role_name: str) -> int:
    key = role_name.lower().strip()
    return PRIVILEGE_HINTS.get(key, 3)  # افتراضي: صلاحية متوسطة إن لم نعرفه


# ============================================================
# 2) هياكل بيانات مساعدة لنتائج الفرضيات
# ============================================================

@dataclass
class Hypothesis:
    h_type: str
    title: str
    description: str
    confidence: str          # Low / Medium / High
    evidence: dict
    target: str               # endpoint or asset متأثر


# ============================================================
# 3) الفئة الرئيسية - Knowledge Graph
# ============================================================

class KnowledgeGraph:

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT UNIQUE NOT NULL,
        ip TEXT,
        discovered_by TEXT,
        discovered_at REAL
    );

    CREATE TABLE IF NOT EXISTS asset_http_info (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_id INTEGER NOT NULL,
        scheme TEXT NOT NULL,
        status_code INTEGER,
        title TEXT,
        server_header TEXT,
        redirect_to TEXT,
        error TEXT,
        FOREIGN KEY(asset_id) REFERENCES assets(id)
    );

    CREATE TABLE IF NOT EXISTS asset_technologies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_id INTEGER NOT NULL,
        technology TEXT NOT NULL,
        scheme TEXT,
        FOREIGN KEY(asset_id) REFERENCES assets(id),
        UNIQUE(asset_id, technology, scheme)
    );

    CREATE TABLE IF NOT EXISTS roles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        privilege_level INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS endpoints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host TEXT NOT NULL,
        path TEXT NOT NULL,
        title TEXT,
        source TEXT DEFAULT 'crawled',   -- crawled | js_extracted
        UNIQUE(host, path)
    );

    CREATE TABLE IF NOT EXISTS endpoint_access (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        endpoint_id INTEGER NOT NULL,
        role_id INTEGER NOT NULL,
        status_code INTEGER,
        content_length INTEGER,
        FOREIGN KEY(endpoint_id) REFERENCES endpoints(id),
        FOREIGN KEY(role_id) REFERENCES roles(id),
        UNIQUE(endpoint_id, role_id)
    );

    CREATE TABLE IF NOT EXISTS forms (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        endpoint_id INTEGER NOT NULL,
        action TEXT,
        method TEXT,
        FOREIGN KEY(endpoint_id) REFERENCES endpoints(id)
    );

    CREATE TABLE IF NOT EXISTS form_inputs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        form_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        FOREIGN KEY(form_id) REFERENCES forms(id)
    );

    CREATE TABLE IF NOT EXISTS hypotheses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        h_type TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        confidence TEXT,
        evidence TEXT,
        target TEXT,
        status TEXT DEFAULT 'new',       -- new | validated | rejected
        created_at REAL
    );
    """

    def __init__(self, db_path: str = "cybermindx.db"):
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(self.SCHEMA)
        self.conn.commit()

    # --------------------------------------------------------
    # دوال Get-or-Create أساسية
    # --------------------------------------------------------
    def _get_or_create_asset(self, domain: str, ip: Optional[str] = None,
                              discovered_by: str = "unknown",
                              discovered_at: Optional[float] = None) -> int:
        cur = self.conn.execute("SELECT id, ip FROM assets WHERE domain = ?", (domain,))
        row = cur.fetchone()
        if row:
            if ip and not row["ip"]:
                self.conn.execute("UPDATE assets SET ip = ? WHERE id = ?", (ip, row["id"]))
                self.conn.commit()
            return row["id"]
        cur = self.conn.execute(
            "INSERT INTO assets (domain, ip, discovered_by, discovered_at) VALUES (?, ?, ?, ?)",
            (domain, ip, discovered_by, discovered_at or time.time())
        )
        self.conn.commit()
        return cur.lastrowid

    def _get_or_create_role(self, name: str) -> int:
        cur = self.conn.execute("SELECT id FROM roles WHERE name = ?", (name,))
        row = cur.fetchone()
        if row:
            return row["id"]
        cur = self.conn.execute(
            "INSERT INTO roles (name, privilege_level) VALUES (?, ?)",
            (name, guess_privilege(name))
        )
        self.conn.commit()
        return cur.lastrowid

    def _get_or_create_endpoint(self, host: str, path: str,
                                 source: str = "crawled",
                                 title: Optional[str] = None) -> int:
        cur = self.conn.execute(
            "SELECT id, source, title FROM endpoints WHERE host = ? AND path = ?", (host, path)
        )
        row = cur.fetchone()
        if row:
            updates = {}
            # ترقية المصدر: إذا كان مكتشفًا فقط عبر JS ثم تأكدنا أنه زُحف فعليًا
            if row["source"] == "js_extracted" and source == "crawled":
                updates["source"] = "crawled"
            if title and not row["title"]:
                updates["title"] = title
            if updates:
                set_clause = ", ".join(f"{k} = ?" for k in updates)
                self.conn.execute(f"UPDATE endpoints SET {set_clause} WHERE id = ?",
                                   (*updates.values(), row["id"]))
                self.conn.commit()
            return row["id"]

        cur = self.conn.execute(
            "INSERT INTO endpoints (host, path, title, source) VALUES (?, ?, ?, ?)",
            (host, path, title, source)
        )
        self.conn.commit()
        return cur.lastrowid

    # --------------------------------------------------------
    # استيراد نتائج ReconAgent
    # --------------------------------------------------------
    def ingest_recon_file(self, filepath: str) -> int:
        with open(filepath, "r", encoding="utf-8") as f:
            assets = json.load(f)

        count = 0
        for a in assets:
            asset_id = self._get_or_create_asset(
                domain=a["domain"], ip=a.get("ip"),
                discovered_by=a.get("discovered_by", "ReconAgent"),
                discovered_at=a.get("discovered_at")
            )
            for scheme in ("http", "https"):
                info = a.get(scheme)
                if not info:
                    continue
                self.conn.execute(
                    """INSERT INTO asset_http_info
                       (asset_id, scheme, status_code, title, server_header, redirect_to, error)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (asset_id, scheme, info.get("status_code"), info.get("title"),
                     info.get("server_header"), info.get("redirect_to"), info.get("error"))
                )
                for tech in info.get("technologies", []):
                    self.conn.execute(
                        """INSERT OR IGNORE INTO asset_technologies (asset_id, technology, scheme)
                           VALUES (?, ?, ?)""",
                        (asset_id, tech, scheme)
                    )
            count += 1
        self.conn.commit()
        print(f"✅ تم استيراد {count} أصل من {filepath}")
        return count

    # --------------------------------------------------------
    # استيراد نتائج AuthenticatedCrawler
    # --------------------------------------------------------
    def ingest_crawl_file(self, filepath: str, host: str) -> int:
        with open(filepath, "r", encoding="utf-8") as f:
            pages = json.load(f)

        # نضمن وجود عقدة Asset لهذا المضيف حتى لو لم يأتِ من Recon
        self._get_or_create_asset(host, discovered_by="AuthCrawlerAgent")

        count = 0
        for page in pages:
            endpoint_id = self._get_or_create_endpoint(
                host, page["url"], source="crawled", title=page.get("title")
            )

            for role_name, status in page.get("status_by_role", {}).items():
                role_id = self._get_or_create_role(role_name)
                content_length = page.get("content_length_by_role", {}).get(role_name)
                self.conn.execute(
                    """INSERT INTO endpoint_access (endpoint_id, role_id, status_code, content_length)
                       VALUES (?, ?, ?, ?)
                       ON CONFLICT(endpoint_id, role_id)
                       DO UPDATE SET status_code=excluded.status_code,
                                     content_length=excluded.content_length""",
                    (endpoint_id, role_id, status, content_length)
                )

            for form in page.get("forms", []):
                cur = self.conn.execute(
                    "INSERT INTO forms (endpoint_id, action, method) VALUES (?, ?, ?)",
                    (endpoint_id, form.get("action"), form.get("method"))
                )
                form_id = cur.lastrowid
                for input_name in form.get("inputs", []):
                    self.conn.execute(
                        "INSERT INTO form_inputs (form_id, name) VALUES (?, ?)",
                        (form_id, input_name)
                    )

            # Endpoints المكتشفة داخل JS فقط - قد لا تكون زُحفت مباشرة
            for api_ep in page.get("api_endpoints_found", []):
                self._get_or_create_endpoint(host, api_ep, source="js_extracted")

            count += 1

        self.conn.commit()
        print(f"✅ تم استيراد {count} صفحة من {filepath} (host={host})")
        return count

    # --------------------------------------------------------
    # استعلامات تحليلية
    # --------------------------------------------------------
    def get_access_matrix(self, host: Optional[str] = None) -> list[dict]:
        query = """
        SELECT e.path, e.host, r.name as role, ea.status_code, ea.content_length
        FROM endpoint_access ea
        JOIN endpoints e ON e.id = ea.endpoint_id
        JOIN roles r ON r.id = ea.role_id
        """
        params = ()
        if host:
            query += " WHERE e.host = ?"
            params = (host,)
        query += " ORDER BY e.path"
        rows = self.conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def summary(self) -> dict:
        def count(table):
            return self.conn.execute(f"SELECT COUNT(*) as c FROM {table}").fetchone()["c"]

        return {
            "assets": count("assets"),
            "endpoints": count("endpoints"),
            "roles": count("roles"),
            "technologies": count("asset_technologies"),
            "forms": count("forms"),
            "hypotheses": count("hypotheses"),
        }

    # --------------------------------------------------------
    # مولّد الفرضيات - القلب التحليلي للنظام
    # --------------------------------------------------------
    def _save_hypothesis(self, h: Hypothesis):
        self.conn.execute(
            """INSERT INTO hypotheses (h_type, title, description, confidence, evidence, target, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (h.h_type, h.title, h.description, h.confidence,
             json.dumps(h.evidence, ensure_ascii=False), h.target, time.time())
        )

    def generate_hypotheses(self, feedback_store: Optional[FeedbackStore] = None) -> list[Hypothesis]:
        """يشغّل كل محركات الفرضيات ويحفظ النتائج في قاعدة البيانات"""
        # تنظيف الفرضيات القديمة من نفس النوع لتفادي التكرار عند إعادة التشغيل
        self.conn.execute("DELETE FROM hypotheses")
        self.conn.commit()

        hypotheses = []
        hypotheses += self._find_broken_access_control()
        hypotheses += self._find_hidden_endpoints()
        hypotheses += self._find_privilege_inversion()
        hypotheses += self._find_unprotected_high_risk_assets()

        # ---- تعديل الثقة بناءً على التعلّم التراكمي ----
        if feedback_store is not None:
            for h in hypotheses:
                adjusted, explanation = feedback_store.adjust_confidence(h.h_type, h.confidence)
                if adjusted != h.confidence:
                    print(f"  🧠 {h.h_type}: {explanation}")
                    h.confidence = adjusted

        for h in hypotheses:
            self._save_hypothesis(h)
        self.conn.commit()

        print(f"🧠 تم توليد {len(hypotheses)} فرضية وحفظها في قاعدة البيانات")
        return hypotheses

    # ---- محرك 1: Broken Access Control عبر كلمات مفتاحية حساسة ----
    def _find_broken_access_control(self) -> list[Hypothesis]:
        SENSITIVE_KEYWORDS = ("admin", "manage", "internal", "config", "settings",
                               "dashboard", "backup", "debug", "console", "private")
        results = []
        rows = self.conn.execute("""
            SELECT e.id, e.host, e.path, r.name as role, r.privilege_level, ea.status_code
            FROM endpoints e
            JOIN endpoint_access ea ON ea.endpoint_id = e.id
            JOIN roles r ON r.id = ea.role_id
        """).fetchall()

        by_endpoint: dict[int, list] = {}
        for row in rows:
            by_endpoint.setdefault(row["id"], []).append(dict(row))

        for endpoint_id, accesses in by_endpoint.items():
            path_lower = accesses[0]["path"].lower()
            if not any(kw in path_lower for kw in SENSITIVE_KEYWORDS):
                continue

            low_priv_success = [a for a in accesses if a["privilege_level"] < 5 and a["status_code"] == 200]
            if low_priv_success:
                results.append(Hypothesis(
                    h_type="broken_access_control",
                    title=f"احتمال Broken Access Control على {accesses[0]['path']}",
                    description=(
                        f"المسار '{accesses[0]['path']}' يحتوي كلمة حساسة ويُرجع status=200 "
                        f"لأدوار منخفضة الصلاحية: {[a['role'] for a in low_priv_success]}. "
                        f"يستحق تحققًا يدويًا للتأكد أن المحتوى المُعاد فعليًا حسّاس."
                    ),
                    confidence="Medium",
                    evidence={"accesses": accesses},
                    target=f"{accesses[0]['host']}{accesses[0]['path']}"
                ))
        return results

    # ---- محرك 2: Endpoints موجودة في JS لكن غير مزحوفة فعليًا (وظائف مخفية) ----
    def _find_hidden_endpoints(self) -> list[Hypothesis]:
        rows = self.conn.execute("""
            SELECT e.id, e.host, e.path
            FROM endpoints e
            WHERE e.source = 'js_extracted'
            AND e.id NOT IN (SELECT DISTINCT endpoint_id FROM endpoint_access)
        """).fetchall()

        results = []
        for row in rows:
            results.append(Hypothesis(
                h_type="hidden_endpoint",
                title=f"مسار مخفي محتمل: {row['path']}",
                description=(
                    f"تم العثور على المسار '{row['path']}' داخل كود JavaScript "
                    f"لكنه غير مرتبط بأي رابط ظاهر في الواجهة. قد يكون وظيفة إدارية "
                    f"أو API غير موثّق يستحق فحصًا يدويًا مباشرًا."
                ),
                confidence="Low",
                evidence={"host": row["host"], "path": row["path"]},
                target=f"{row['host']}{row['path']}"
            ))
        return results

    # ---- محرك 3: انعكاس الصلاحيات (دور أقل ينجح بينما دور أعلى يفشل) ----
    def _find_privilege_inversion(self) -> list[Hypothesis]:
        rows = self.conn.execute("""
            SELECT e.id, e.host, e.path, r.name as role, r.privilege_level, ea.status_code
            FROM endpoints e
            JOIN endpoint_access ea ON ea.endpoint_id = e.id
            JOIN roles r ON r.id = ea.role_id
        """).fetchall()

        by_endpoint: dict[int, list] = {}
        for row in rows:
            by_endpoint.setdefault(row["id"], []).append(dict(row))

        results = []
        for endpoint_id, accesses in by_endpoint.items():
            if len(accesses) < 2:
                continue
            max_priv = max(accesses, key=lambda a: a["privilege_level"])
            min_priv = min(accesses, key=lambda a: a["privilege_level"])

            if (max_priv["status_code"] in (401, 403, 404) and
                    min_priv["status_code"] == 200 and
                    max_priv["role"] != min_priv["role"]):
                results.append(Hypothesis(
                    h_type="privilege_inversion",
                    title=f"انعكاس صلاحيات محتمل على {accesses[0]['path']}",
                    description=(
                        f"الدور منخفض الصلاحية '{min_priv['role']}' حصل على status="
                        f"{min_priv['status_code']} بينما الدور الأعلى '{max_priv['role']}' "
                        f"حصل على status={max_priv['status_code']} لنفس المسار. "
                        f"هذا نمط غير طبيعي يستحق تحققًا فوريًا - قد يشير لخطأ في منطق "
                        f"الصلاحيات أو مشكلة في الجلسة."
                    ),
                    confidence="High",
                    evidence={"accesses": accesses},
                    target=f"{accesses[0]['host']}{accesses[0]['path']}"
                ))
        return results

    # ---- محرك 4: أصول عالية الخطورة بدون حماية ظاهرة (staging/dev مكشوفة) ----
    def _find_unprotected_high_risk_assets(self) -> list[Hypothesis]:
        RISKY_PREFIXES = ("dev", "staging", "test", "internal", "backup", "debug", "old", "beta")
        rows = self.conn.execute("""
            SELECT a.domain, h.status_code, h.scheme
            FROM assets a
            JOIN asset_http_info h ON h.asset_id = a.id
            WHERE h.status_code = 200
        """).fetchall()

        results = []
        for row in rows:
            subdomain_part = row["domain"].split(".")[0].lower()
            if any(subdomain_part.startswith(p) for p in RISKY_PREFIXES):
                results.append(Hypothesis(
                    h_type="exposed_risky_environment",
                    title=f"بيئة حساسة مكشوفة: {row['domain']}",
                    description=(
                        f"النطاق '{row['domain']}' يبدو أنه بيئة {subdomain_part} "
                        f"(تطوير/اختبار/داخلية) وهو متاح فعليًا (status=200). "
                        f"هذه البيئات غالبًا أقل حماية وقد تحتوي بيانات حقيقية أو ثغرات غير مُصلحة."
                    ),
                    confidence="Medium",
                    evidence=dict(row),
                    target=row["domain"]
                ))
        return results

    # --------------------------------------------------------
    # عرض تقرير مقروء
    # --------------------------------------------------------
    def print_hypotheses_report(self):
        rows = self.conn.execute(
            "SELECT h_type, title, confidence, target FROM hypotheses ORDER BY confidence DESC"
        ).fetchall()

        if not rows:
            print("لا توجد فرضيات مسجّلة بعد. شغّل generate_hypotheses() أولًا.")
            return

        confidence_icon = {"High": "🔴", "Medium": "🟡", "Low": "⚪"}
        print("\n" + "=" * 75)
        print("تقرير الفرضيات المولّدة (يحتاج تحقق بشري قبل اعتباره نتيجة نهائية)")
        print("=" * 75)
        for row in rows:
            icon = confidence_icon.get(row["confidence"], "•")
            print(f"{icon} [{row['confidence']:6}] ({row['h_type']}) {row['title']}")
            print(f"     الهدف: {row['target']}")
        print("=" * 75)

    def close(self):
        self.conn.close()


# ============================================================
# 4) نقطة التشغيل
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="CyberMind X - Knowledge Graph Builder")
    parser.add_argument("--db", default="cybermindx.db", help="مسار قاعدة البيانات")
    parser.add_argument("--recon", help="ملف recon_results.json")
    parser.add_argument("--crawl", help="ملف crawl_results.json")
    parser.add_argument("--crawl-host", help="اسم المضيف المرتبط بملف الزحف (مطلوب مع --crawl)")
    args = parser.parse_args()

    kg = KnowledgeGraph(args.db)

    if args.recon:
        kg.ingest_recon_file(args.recon)

    if args.crawl:
        if not args.crawl_host:
            raise SystemExit("❌ يجب تحديد --crawl-host عند استخدام --crawl")
        kg.ingest_crawl_file(args.crawl, args.crawl_host)

    print("\n📊 ملخص قاعدة المعرفة:")
    for k, v in kg.summary().items():
        print(f"   {k}: {v}")

    kg.generate_hypotheses()
    kg.print_hypotheses_report()

    kg.close()


if __name__ == "__main__":
    main()

