"""
report_generator.py
======================
CyberMind X - Professional Report Generator
يقرأ من قاعدة المعرفة (hypotheses + validation_evidence) وينتج تقرير Markdown
جاهز للتسليم للعميل، متوافق مع مؤشرات النجاح المذكورة.

لا يعتمد على أي مكتبة خارجية.
"""

from __future__ import annotations
import sqlite3
import json
import argparse
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


# ============================================================
# 1) خريطة الخطورة والإصلاح لكل نوع فرضية (معرفة حتمية - Domain Knowledge)
# ============================================================

SEVERITY_MAP = {
    ("privilege_inversion", "High"): "Critical",
    ("privilege_inversion", "Medium"): "High",
    ("broken_access_control", "High"): "High",
    ("broken_access_control", "Medium"): "Medium",
    ("exposed_risky_environment", "High"): "High",
    ("exposed_risky_environment", "Medium"): "Medium",
    ("hidden_endpoint", "High"): "Medium",
    ("hidden_endpoint", "Medium"): "Low",
}

REMEDIATION_TEMPLATES = {
    "broken_access_control": {
        "title_ar": "التحكم في الوصول المكسور (Broken Access Control)",
        "impact": "قد يتمكن مستخدم بصلاحيات منخفضة أو بدون مصادقة من الوصول إلى وظائف "
                  "أو بيانات مخصصة لأدوار أعلى، مما يؤدي لتسريب بيانات أو تنفيذ عمليات غير مصرح بها.",
        "remediation": [
            "تطبيق فحص صلاحيات (Authorization Check) على مستوى الخادم لكل endpoint حساس، "
            "وعدم الاعتماد على إخفاء الرابط في الواجهة فقط (Security through obscurity).",
            "استخدام نموذج تحكم وصول مركزي (Centralized Authorization Middleware) بدل التحقق "
            "المتناثر في كل دالة.",
            "إضافة اختبارات آلية (Regression Tests) تتحقق من رفض الأدوار غير المصرح لها بعد كل تعديل.",
        ],
        "references": ["OWASP Top 10 - A01:2021 Broken Access Control"],
    },
    "privilege_inversion": {
        "title_ar": "انعكاس الصلاحيات (Privilege Inversion)",
        "impact": "نمط غير طبيعي يشير لخطأ منطقي في نظام الصلاحيات، حيث ينجح مستخدم أقل صلاحية "
                  "بينما يفشل مستخدم أعلى صلاحية - قد يعكس خطأ في الجلسات أو منطق الأدوار.",
        "remediation": [
            "مراجعة فورية لمنطق التحقق من الأدوار (Role Resolution Logic) في هذا الـ endpoint تحديدًا.",
            "التأكد من عدم وجود تضارب بين قواعد صلاحيات متعددة (Policy Conflicts).",
            "إضافة تسجيل (Logging) مفصّل لقرارات الصلاحيات لتسهيل تتبع أخطاء مشابهة مستقبلًا.",
        ],
        "references": ["OWASP Top 10 - A01:2021 Broken Access Control"],
    },
    "exposed_risky_environment": {
        "title_ar": "بيئة حساسة مكشوفة (Exposed Risky Environment)",
        "impact": "بيئات التطوير/الاختبار غالبًا تحتوي بيانات حقيقية أو تكوينات ضعيفة الحماية، "
                  "وقد تكون نقطة دخول للمهاجم لاكتشاف معلومات حساسة عن البنية الداخلية.",
        "remediation": [
            "تقييد الوصول لهذه البيئة عبر VPN أو IP Allowlist بدل إتاحتها على الإنترنت العام.",
            "التأكد من عدم استخدام بيانات إنتاج حقيقية (Production Data) في بيئات الاختبار.",
            "تعطيل رسائل الأخطاء التفصيلية (Debug Mode) في أي بيئة يمكن الوصول لها خارجيًا.",
        ],
        "references": ["OWASP Testing Guide - Configuration Management"],
    },
    "hidden_endpoint": {
        "title_ar": "نقطة نهاية مخفية (Hidden / Undocumented Endpoint)",
        "impact": "وظائف غير موثّقة قد تفتقر لنفس مستوى المراجعة الأمنية المطبّق على الواجهات الرسمية.",
        "remediation": [
            "توثيق جميع الـ endpoints ضمن مواصفة API رسمية (OpenAPI/Swagger) لضمان مراجعتها أمنيًا.",
            "إزالة أي كود ميت (Dead Code) أو endpoints تجريبية من بيئة الإنتاج.",
            "تطبيق نفس ضوابط المصادقة والصلاحيات على كل endpoint، موثقًا كان أم لا.",
        ],
        "references": ["OWASP API Security Top 10 - API9:2023 Improper Inventory Management"],
    },
}

DEFAULT_REMEDIATION = {
    "title_ar": "نتيجة تحتاج تصنيفًا",
    "impact": "لم يتم تعريف قالب أثر لهذا النوع بعد.",
    "remediation": ["مراجعة يدوية مطلوبة لتحديد الإجراء المناسب."],
    "references": [],
}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
SEVERITY_ICON = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Informational": "⚪"}


# ============================================================
# 2) نموذج بيانات موحّد للنتيجة النهائية
# ============================================================

@dataclass
class Finding:
    id: int
    h_type: str
    title: str
    description: str
    confidence: str
    status: str                    # validated | rejected | needs_human_review
    target: str
    severity: str
    evidence: dict
    validation_details: dict = field(default_factory=dict)
    evidence_snippets: dict = field(default_factory=dict)


# ============================================================
# 3) مولّد التقرير
# ============================================================

class ReportGenerator:
    def __init__(self, db_path: str):
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row

    # --------------------------------------------------------
    def _load_findings(self) -> list[Finding]:
        rows = self.conn.execute("SELECT * FROM hypotheses ORDER BY id").fetchall()
        findings = []

        for row in rows:
            evidence = json.loads(row["evidence"]) if row["evidence"] else {}

            # جلب آخر دليل تحقق مرتبط بهذه الفرضية (إن وُجد)
            v_row = self.conn.execute(
                """SELECT * FROM validation_evidence
                   WHERE hypothesis_id = ? ORDER BY created_at DESC LIMIT 1""",
                (row["id"],)
            ).fetchone()

            validation_details, evidence_snippets = {}, {}
            if v_row:
                v_data = json.loads(v_row["details"]) if v_row["details"] else {}
                evidence_snippets = v_data.pop("evidence_snippets", {}) or {}
                validation_details = v_data

            severity = SEVERITY_MAP.get((row["h_type"], row["confidence"]), "Informational")

            findings.append(Finding(
                id=row["id"], h_type=row["h_type"], title=row["title"],
                description=row["description"], confidence=row["confidence"],
                status=row["status"], target=row["target"], severity=severity,
                evidence=evidence, validation_details=validation_details,
                evidence_snippets=evidence_snippets,
            ))
        return findings

    # --------------------------------------------------------
    def _load_kg_summary(self) -> dict:
        def count(table):
            try:
                return self.conn.execute(f"SELECT COUNT(*) c FROM {table}").fetchone()["c"]
            except sqlite3.OperationalError:
                return 0

        endpoints_total = count("endpoints")
        endpoints_tested = self.conn.execute(
            "SELECT COUNT(DISTINCT endpoint_id) c FROM endpoint_access"
        ).fetchone()["c"]

        return {
            "assets": count("assets"),
            "endpoints_total": endpoints_total,
            "endpoints_tested": endpoints_tested,
            "coverage_pct": round((endpoints_tested / endpoints_total * 100), 1) if endpoints_total else 0,
            "roles": count("roles"),
            "technologies": count("asset_technologies"),
            "forms": count("forms"),
        }

    def _load_tech_stack(self) -> list[dict]:
        rows = self.conn.execute("""
            SELECT a.domain, t.technology, GROUP_CONCAT(DISTINCT t.scheme) as schemes
            FROM asset_technologies t
            JOIN assets a ON a.id = t.asset_id
            GROUP BY a.domain, t.technology
            ORDER BY a.domain
        """).fetchall()
        return [dict(r) for r in rows]

    def _load_asset_inventory(self) -> list[dict]:
        rows = self.conn.execute("""
            SELECT a.domain, a.ip,
                   MAX(CASE WHEN h.scheme='https' THEN h.status_code END) as https_status,
                   MAX(CASE WHEN h.scheme='http' THEN h.status_code END) as http_status
            FROM assets a
            LEFT JOIN asset_http_info h ON h.asset_id = a.id
            GROUP BY a.domain
            ORDER BY a.domain
        """).fetchall()
        return [dict(r) for r in rows]

    # --------------------------------------------------------
    def _severity_stats(self, findings: list[Finding]) -> dict:
        confirmed = [f for f in findings if f.status == "validated"]
        stats = {s: 0 for s in SEVERITY_ORDER}
        for f in confirmed:
            stats[f.severity] = stats.get(f.severity, 0) + 1
        return stats

    def _metrics(self, findings: list[Finding], kg: dict) -> dict:
        total = len(findings)
        confirmed = len([f for f in findings if f.status == "validated"])
        rejected = len([f for f in findings if f.status == "rejected"])
        needs_review = len([f for f in findings if f.status == "needs_human_review"])

        false_positive_rate = round((rejected / total * 100), 1) if total else 0

        return {
            **kg,
            "hypotheses_generated": total,
            "confirmed_findings": confirmed,
            "needs_human_review": needs_review,
            "false_positive_rate_pct": false_positive_rate,
        }

    # --------------------------------------------------------
    # بناء التقرير الكامل (Markdown)
    # --------------------------------------------------------
    def generate_markdown(self, client_name: str = "العميل",
                           engagement_id: str = "N/A",
                           tester_name: str = "CyberMind X") -> str:
        findings = self._load_findings()
        kg = self._load_kg_summary()
        metrics = self._metrics(findings, kg)
        severity_stats = self._severity_stats(findings)

        confirmed = sorted([f for f in findings if f.status == "validated"],
                            key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        needs_review = [f for f in findings if f.status == "needs_human_review"]
        rejected = [f for f in findings if f.status == "rejected"]

        lines = []
        lines += self._section_header(client_name, engagement_id, tester_name)
        lines += self._section_executive_summary(metrics, severity_stats, confirmed)
        lines += self._section_methodology()
        lines += self._section_metrics_dashboard(metrics)
        lines += self._section_confirmed_findings(confirmed)
        lines += self._section_needs_review(needs_review)
        lines += self._section_rejected_summary(rejected)
        lines += self._section_appendix_assets()
        lines += self._section_appendix_tech()
        lines += self._section_disclaimer()

        return "\n".join(lines)

    # --------------------------------------------------------
    def _section_header(self, client_name, engagement_id, tester_name) -> list[str]:
        return [
            f"# تقرير اختبار الاختراق — CyberMind X",
            "",
            f"| | |",
            f"|---|---|",
            f"| **العميل** | {client_name} |",
            f"| **رقم الاتفاقية** | {engagement_id} |",
            f"| **الجهة المنفّذة** | {tester_name} |",
            f"| **تاريخ التقرير** | {datetime.now().strftime('%Y-%m-%d')} |",
            f"| **تصنيف السرية** | سري - للتداول الداخلي فقط |",
            "",
            "---",
            "",
        ]

    def _section_executive_summary(self, metrics, severity_stats, confirmed) -> list[str]:
        lines = ["## 1. الملخص التنفيذي", ""]

        if not confirmed:
            lines.append(
                "لم يتم تأكيد أي ثغرة عالية الخطورة خلال هذا الاختبار الآلي. "
                "هذا لا يعني خلو النظام من الثغرات بشكل مطلق، بل يعكس نتائج الفحص "
                "ضمن النطاق والوقت المحددين."
            )
        else:
            crit = severity_stats.get("Critical", 0)
            high = severity_stats.get("High", 0)
            lines.append(
                f"تم خلال هذا الاختبار اكتشاف والتحقق من **{len(confirmed)}** نتيجة مؤكدة، "
                f"منها **{crit}** بخطورة حرجة (Critical) و **{high}** بخطورة عالية (High). "
                f"تم توليد هذه النتائج عبر تحليل آلي لبنية التطبيق وأدوار المستخدمين، "
                f"ثم التحقق منها حيًا وحتميًا (وليس اعتمادًا على تخمين نموذج لغوي) "
                f"لضمان دقة الإيجابيات المُبلّغ عنها."
            )

        lines.append("")
        lines.append("### توزيع النتائج المؤكدة حسب الخطورة")
        lines.append("")
        lines.append("| الخطورة | العدد |")
        lines.append("|---|---|")
        for sev in ["Critical", "High", "Medium", "Low", "Informational"]:
            count = severity_stats.get(sev, 0)
            if count > 0:
                lines.append(f"| {SEVERITY_ICON.get(sev,'')} {sev} | {count} |")
        lines += ["", "---", ""]
        return lines

    def _section_methodology(self) -> list[str]:
        return [
            "## 2. المنهجية",
            "",
            "اعتمد هذا الاختبار على منظومة CyberMind X الآلية التي تمر عبر المراحل التالية:",
            "",
            "1. **الاستطلاع (Recon):** اكتشاف الأصول الفرعية والتقنيات المستخدمة ضمن النطاق المصرح به فقط.",
            "2. **الزحف المصادق عليه (Authenticated Crawling):** تسجيل الدخول بأدوار متعددة "
            "وتوثيق كل نقاط النهاية (Endpoints) والنماذج المتاحة.",
            "3. **بناء قاعدة المعرفة (Knowledge Graph):** ربط الأصول بالأدوار والصلاحيات في قاعدة بيانات موحدة.",
            "4. **توليد الفرضيات:** تحليل أنماط الوصول لاكتشاف احتمالات ثغرات منطقية "
            "(تحكم وصول مكسور، انعكاس صلاحيات، بيئات مكشوفة، endpoints مخفية).",
            "5. **التحقق الآمن والحتمي:** إعادة اختبار كل فرضية حيًا، دون الاعتماد على نموذج لغوي "
            "كمصدر حقيقة نهائي، لتقليل الإيجابيات الكاذبة.",
            "",
            "> كل إجراء تم تنفيذه ضمن نطاق مصرّح به صراحةً، وسُجِّل في سجل تدقيق "
            "(Audit Log) محمي ضد التلاعب (Hash Chain).",
            "",
            "---",
            "",
        ]

    def _section_metrics_dashboard(self, m: dict) -> list[str]:
        return [
            "## 3. لوحة المؤشرات",
            "",
            "| المؤشر | القيمة |",
            "|---|---|",
            f"| عدد الأصول المكتشفة | {m['assets']} |",
            f"| إجمالي نقاط النهاية (Endpoints) | {m['endpoints_total']} |",
            f"| نقاط النهاية التي تم اختبار صلاحياتها | {m['endpoints_tested']} |",
            f"| نسبة تغطية الاختبار | {m['coverage_pct']}% |",
            f"| عدد الأدوار المختبرة | {m['roles']} |",
            f"| عدد النماذج (Forms) المكتشفة | {m['forms']} |",
            f"| عدد الفرضيات المولّدة | {m['hypotheses_generated']} |",
            f"| عدد النتائج المؤكدة | {m['confirmed_findings']} |",
            f"| عدد النتائج التي تحتاج مراجعة بشرية | {m['needs_human_review']} |",
            f"| نسبة الإيجابيات الكاذبة (بعد التحقق) | {m['false_positive_rate_pct']}% |",
            "",
            "---",
            "",
        ]

    def _section_confirmed_findings(self, findings: list[Finding]) -> list[str]:
        lines = ["## 4. النتائج المؤكدة (تتطلب إجراءً)", ""]

        if not findings:
            lines += ["لا توجد نتائج مؤكدة في هذه الدورة.", "", "---", ""]
            return lines

        for i, f in enumerate(findings, 1):
            template = REMEDIATION_TEMPLATES.get(f.h_type, DEFAULT_REMEDIATION)
            icon = SEVERITY_ICON.get(f.severity, "")

            lines += [
                f"### 4.{i} {icon} [{f.severity}] {f.title}",
                "",
                f"**المعرّف الداخلي:** `#{f.id}` | **النوع:** `{f.h_type}` | "
                f"**مستوى الثقة:** {f.confidence} | **الهدف:** `{f.target}`",
                "",
                "**الوصف:**",
                f"> {f.description}",
                "",
                f"**الأثر المحتمل:**",
                f"> {template['impact']}",
                "",
            ]

            if f.validation_details:
                lines.append("**تفاصيل التحقق الفعلي:**")
                lines.append("")
                lines.append("```json")
                lines.append(json.dumps(f.validation_details, ensure_ascii=False, indent=2))
                lines.append("```")
                lines.append("")

            if f.evidence_snippets:
                lines.append("**دليل مقتطف من الاستجابة الفعلية:**")
                lines.append("")
                for label, snippet in f.evidence_snippets.items():
                    safe_snippet = snippet[:800] if isinstance(snippet, str) else str(snippet)
                    lines.append(f"*{label}:*")
                    lines.append("```")
                    lines.append(safe_snippet)
                    lines.append("```")
                lines.append("")

            lines.append("**التوصيات:**")
            for rec in template["remediation"]:
                lines.append(f"- {rec}")
            lines.append("")

            if template.get("references"):
                lines.append("**مراجع:**")
                for ref in template["references"]:
                    lines.append(f"- {ref}")
                lines.append("")

            lines.append("---")
            lines.append("")

        return lines

    def _section_needs_review(self, findings: list[Finding]) -> list[str]:
        lines = ["## 5. نتائج تحتاج مراجعة بشرية", ""]
        if not findings:
            lines += ["لا توجد نتائج معلّقة تحتاج مراجعة.", "", "---", ""]
            return lines

        lines.append(
            "هذه النتائج لم يستطع النظام تصنيفها آليًا بثقة كافية، "
            "وتحتاج فحصًا يدويًا من محلل أمني قبل اعتبارها ثغرة فعلية أو استبعادها."
        )
        lines.append("")
        lines.append("| المعرّف | النوع | العنوان | الهدف | السبب |")
        lines.append("|---|---|---|---|---|")
        for f in findings:
            reason = f.validation_details.get("reason", "-") if f.validation_details else "-"
            lines.append(f"| #{f.id} | {f.h_type} | {f.title[:40]} | `{f.target}` | {reason[:60]} |")
        lines += ["", "---", ""]
        return lines

    def _section_rejected_summary(self, findings: list[Finding]) -> list[str]:
        lines = ["## 6. فرضيات مرفوضة (إيجابيات كاذبة تم استبعادها)", ""]
        if not findings:
            lines += ["لا توجد فرضيات مرفوضة.", "", "---", ""]
            return lines

        lines.append(
            "> تُعرض هذه القائمة لأغراض الشفافية فقط، لإثبات أن النظام لا يبلّغ "
            "عن كل ما يكتشفه دون تحقق، بل يستبعد الإيجابيات الكاذبة صراحةً."
        )
        lines.append("")
        lines.append("| المعرّف | النوع | الهدف | سبب الاستبعاد |")
        lines.append("|---|---|---|---|")
        for f in findings:
            reason = f.validation_details.get("reason", "-") if f.validation_details else "-"
            lines.append(f"| #{f.id} | {f.h_type} | `{f.target}` | {reason[:60]} |")
        lines += ["", "---", ""]
        return lines

    def _section_appendix_assets(self) -> list[str]:
        assets = self._load_asset_inventory()
        lines = ["## 7. الملحق أ: جرد الأصول المكتشفة", ""]
        if not assets:
            lines += ["لا توجد بيانات أصول.", "", "---", ""]
            return lines

        lines.append("| النطاق | IP | HTTPS Status | HTTP Status |")
        lines.append("|---|---|---|---|")
        for a in assets:
            lines.append(f"| {a['domain']} | {a['ip'] or '-'} | "
                          f"{a['https_status'] or '-'} | {a['http_status'] or '-'} |")
        lines += ["", "---", ""]
        return lines

    def _section_appendix_tech(self) -> list[str]:
        tech = self._load_tech_stack()
        lines = ["## 8. الملحق ب: التقنيات المكتشفة", ""]
        if not tech:
            lines += ["لا توجد بيانات تقنية.", "", "---", ""]
            return lines

        lines.append("| النطاق | التقنية | البروتوكول |")
        lines.append("|---|---|---|")
        for t in tech:
            lines.append(f"| {t['domain']} | {t['technology']} | {t['schemes']} |")
        lines += ["", "---", ""]
        return lines

    def _section_disclaimer(self) -> list[str]:
        return [
            "## 9. إخلاء مسؤولية",
            "",
            "تم إجراء هذا الاختبار ضمن نطاق مصرّح به صراحةً وفق اتفاقية عمل موقّعة. "
            "النتائج تعكس حالة النظام وقت إجراء الاختبار فقط، ولا تُغني عن المراجعة "
            "الأمنية الدورية. التوصيات المذكورة استرشادية ويجب التحقق من ملاءمتها "
            "لبيئة الإنتاج قبل التطبيق.",
            "",
            f"*تم إصدار هذا التقرير آليًا بواسطة CyberMind X بتاريخ "
            f"{datetime.now().strftime('%Y-%m-%d %H:%M')}*",
        ]

    def close(self):
        self.conn.close()


# ============================================================
# 4) نقطة التشغيل
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="CyberMind X - Report Generator")
    parser.add_argument("--db", required=True, help="مسار قاعدة بيانات knowledge_graph.db")
    parser.add_argument("--output", default="report.md", help="مسار ملف التقرير الناتج")
    parser.add_argument("--client", default="العميل", help="اسم العميل")
    parser.add_argument("--engagement-id", default="N/A")
    parser.add_argument("--tester", default="CyberMind X Team")
    args = parser.parse_args()

    if not Path(args.db).exists():
        print(f"❌ قاعدة البيانات غير موجودة: {args.db}")
        return

    generator = ReportGenerator(args.db)
    markdown = generator.generate_markdown(
        client_name=args.client,
        engagement_id=args.engagement_id,
        tester_name=args.tester,
    )
    generator.close()

    with open(args.output, "w", encoding="utf-8") as f:
        f.write(markdown)

    print(f"✅ تم إصدار التقرير بنجاح: {args.output}")
    print(f"   حجم التقرير: {len(markdown):,} حرف")


if __name__ == "__main__":
    main()

