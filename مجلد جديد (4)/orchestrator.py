"""
orchestrator.py
=================
CyberMind X - Main Orchestrator
يشغّل دورة العمل الكاملة بأمر واحد:
Recon -> Authenticated Crawl -> Knowledge Graph -> Hypothesis Generation -> Validation

الأمان أولًا: يتطلب تأكيدًا بشريًا صريحًا قبل بدء أي عملية فعلية.
يدعم التعلّم التراكمي عبر FeedbackStore.
"""

from __future__ import annotations
import sys
import time
import argparse
import traceback
from pathlib import Path
from datetime import datetime

from config_loader import load_config, write_example_config, EngagementConfig
from policy_engine import PolicyEngine
from recon_agent import ReconAgent
from auth_crawler import AuthenticatedCrawler
from knowledge_graph import KnowledgeGraph
from validation_agent import ValidationAgent
from feedback_store import FeedbackStore


# ============================================================
# ألوان بسيطة للطرفية (اختياري - يعمل بدونها أيضًا)
# ============================================================

class C:
    HEADER = "\033[95m"
    BLUE = "\033[94m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    END = "\033[0m"


def banner(text: str):
    print(f"\n{C.BOLD}{C.HEADER}{'═' * 70}{C.END}")
    print(f"{C.BOLD}{C.HEADER}  {text}{C.END}")
    print(f"{C.BOLD}{C.HEADER}{'═' * 70}{C.END}\n")


def stage_header(number: int, total: int, name: str):
    print(f"\n{C.BOLD}{C.BLUE}[مرحلة {number}/{total}] {name}{C.END}")
    print(f"{C.BLUE}{'-' * 70}{C.END}")


def ok(msg: str):
    print(f"{C.GREEN}✔ {msg}{C.END}")


def warn(msg: str):
    print(f"{C.YELLOW}⚠ {msg}{C.END}")


def fail(msg: str):
    print(f"{C.RED}✘ {msg}{C.END}")


# ============================================================
# بوابة التفويض البشري - إلزامية قبل أي تشغيل فعلي
# ============================================================

def require_human_authorization(config: EngagementConfig, auto_yes: bool = False) -> bool:
    banner("⚠️  تأكيد التفويض القانوني مطلوب  ⚠️")
    print(f"  رقم الاتفاقية (Engagement ID) : {config.engagement_id}")
    print(f"  النطاق المستهدف للاستطلاع    : {config.target_domain}")
    print(f"  التطبيق المستهدف للزحف       : {config.app_host}")
    print(f"  فحص فعّال (Active Recon)      : {config.allow_active_recon}")
    print(f"  طلبات مغيّرة (Mutating)       : {config.allow_mutating_requests}")
    print(f"  محاولات استغلال (Exploit)     : {config.allow_exploit_attempts}")
    print()
    print("  بتشغيل هذه الأداة، أنت تقر بأن:")
    print("  1) لديك تفويض كتابي صريح لاختبار هذا الهدف.")
    print("  2) النطاق أعلاه مطابق تمامًا لاتفاقية العمل (Rules of Engagement) الموقّعة.")
    print("  3) أنت مسؤول قانونيًا وأخلاقيًا عن أي نشاط يصدر عن هذه الجلسة.")

    if auto_yes:
        warn("تم تفعيل --yes: تخطي التأكيد اليدوي (استخدم بحذر).")
        return True

    print()
    response = input(f"{C.BOLD}اكتب 'أؤكد التفويض' للمتابعة: {C.END}").strip()
    if response != "أؤكد التفويض":
        fail("لم يتم التأكيد. تم إيقاف التشغيل حفاظًا على السلامة القانونية.")
        return False
    return True


# ============================================================
# المُنسّق الرئيسي
# ============================================================

class Orchestrator:
    STAGES_TOTAL = 5  # recon + crawl + knowledge_graph + validation + report

    def __init__(self, config: EngagementConfig, output_dir: str = "output",
                 feedback_db_path: str = "feedback_store.db"):
        self.config = config
        self.output_dir = Path(output_dir) / config.engagement_id
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.scope = config.to_scope()
        self.audit_log_path = str(self.output_dir / "audit_log.jsonl")
        self.engine = PolicyEngine(self.scope, audit_log_path=self.audit_log_path)

        self.recon_output = str(self.output_dir / "recon_results.json")
        self.crawl_output = str(self.output_dir / "crawl_results.json")
        self.db_path = str(self.output_dir / "knowledge_graph.db")

        self.feedback_store = FeedbackStore(feedback_db_path)

        self.stage_timings: dict[str, float] = {}
        self.stage_status: dict[str, str] = {}
        self.crawler: AuthenticatedCrawler | None = None

    # --------------------------------------------------------
    def _run_stage(self, name: str, func, *args, **kwargs):
        start = time.time()
        try:
            result = func(*args, **kwargs)
            self.stage_status[name] = "success"
            return result
        except Exception as e:
            self.stage_status[name] = "failed"
            fail(f"فشلت مرحلة '{name}': {e}")
            traceback.print_exc(limit=3)
            return None
        finally:
            self.stage_timings[name] = time.time() - start

    # --------------------------------------------------------
    def stage_recon(self):
        stage_header(1, self.STAGES_TOTAL, "الاستطلاع واكتشاف الأصول (Recon)")

        wordlist = None
        if self.config.recon_wordlist_file:
            with open(self.config.recon_wordlist_file, "r", encoding="utf-8") as f:
                wordlist = [line.strip() for line in f if line.strip()]

        agent = ReconAgent(self.engine, engagement_id=self.config.engagement_id,
                            max_workers=self.config.recon_max_workers)
        results = agent.run(self.config.target_domain, wordlist)
        agent.export_json(self.recon_output)

        if not results:
            warn("لم يُكتشف أي أصل - سيتم المتابعة لكن نتائج المراحل التالية قد تكون محدودة.")
        else:
            ok(f"تم اكتشاف {len(results)} أصل حي")
        return results

    # --------------------------------------------------------
    def stage_crawl(self):
        stage_header(2, self.STAGES_TOTAL, "الزحف المصادق عليه (Authenticated Crawl)")

        base_url = f"{self.config.scheme}://{self.config.app_host}"
        credentials = self.config.to_credentials()

        if not credentials:
            warn("لا توجد بيانات اعتماد في الإعدادات - سيتم الزحف كزائر مجهول فقط")

        self.crawler = AuthenticatedCrawler(
            self.engine, engagement_id=self.config.engagement_id,
            base_url=base_url, max_pages=self.config.crawl_max_pages,
        )
        self.crawler.run(self.config.crawl_start_paths, credentials)
        self.crawler.export_json(self.crawl_output)

        ok(f"تم زحف {len(self.crawler.pages)} صفحة/endpoint")
        return self.crawler.pages

    # --------------------------------------------------------
    def stage_knowledge_graph(self):
        stage_header(3, self.STAGES_TOTAL, "بناء قاعدة المعرفة وتوليد الفرضيات")

        kg = KnowledgeGraph(self.db_path)

        if Path(self.recon_output).exists():
            kg.ingest_recon_file(self.recon_output)
        else:
            warn("لا يوجد ملف recon_results.json - تم تخطي دمج بيانات الاستطلاع")

        if Path(self.crawl_output).exists():
            kg.ingest_crawl_file(self.crawl_output, self.config.app_host)
        else:
            warn("لا يوجد ملف crawl_results.json - تم تخطي دمج بيانات الزحف")

        summary = kg.summary()
        print("\n📊 ملخص قاعدة المعرفة:")
        for k, v in summary.items():
            print(f"   {k}: {v}")

        hypotheses = kg.generate_hypotheses(feedback_store=self.feedback_store)
        kg.close()

        ok(f"تم توليد {len(hypotheses)} فرضية")
        return hypotheses

    # --------------------------------------------------------
    def stage_validation(self):
        stage_header(4, self.STAGES_TOTAL, "التحقق الآمن من الفرضيات (Safe Validation)")

        if self.crawler is None:
            base_url = f"{self.config.scheme}://{self.config.app_host}"
            self.crawler = AuthenticatedCrawler(
                self.engine, engagement_id=self.config.engagement_id, base_url=base_url
            )

        role_credentials = {c.role_name: c for c in self.config.to_credentials()}

        agent = ValidationAgent(self.db_path, self.engine, self.crawler, role_credentials,
                                 feedback_store=self.feedback_store,
                                 engagement_id=self.config.engagement_id)
        verdicts = agent.validate_all()
        agent.close()

        return verdicts

    # --------------------------------------------------------
    def print_final_report(self, verdicts):
        banner("📋 التقرير النهائي الموجز")

        print(f"  رقم الاتفاقية : {self.config.engagement_id}")
        print(f"  وقت التشغيل   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  مجلد المخرجات : {self.output_dir}\n")

        print("  ⏱  توقيت المراحل:")
        for name, duration in self.stage_timings.items():
            status_icon = "✔" if self.stage_status.get(name) == "success" else "✘"
            print(f"     {status_icon} {name:20} {duration:6.1f} ثانية")

        if verdicts:
            confirmed = [v for v in verdicts if v.verdict == "confirmed"]
            needs_review = [v for v in verdicts if v.verdict in ("needs_human", "inconclusive")]
            rejected = [v for v in verdicts if v.verdict == "rejected"]

            print(f"\n  🔎 نتائج التحقق:")
            print(f"     ✅ مؤكدة (تحتاج تقرير فعلي)  : {len(confirmed)}")
            print(f"     🟡 تحتاج مراجعة بشرية        : {len(needs_review)}")
            print(f"     ❌ مرفوضة (إيجابية كاذبة)     : {len(rejected)}")

        integrity_ok = self.engine.audit_logger.verify_integrity()
        print(f"\n  🔒 سلامة سجل التدقيق: {'✅ سليم' if integrity_ok else '❌ تم العبث به!'}")
        print(f"\n  📁 قاعدة المعرفة الكاملة: {self.db_path}")
        print(f"     (استخدمها لاحقًا مع report_generator.py لإصدار تقرير عميل احترافي)\n")

    # --------------------------------------------------------
    def run_full_pipeline(self, skip_validation: bool = False):
        banner(f"🧠 CyberMind X — بدء دورة العمل الكاملة")
        overall_start = time.time()

        self._run_stage("recon", self.stage_recon)
        self._run_stage("crawl", self.stage_crawl)
        self._run_stage("knowledge_graph", self.stage_knowledge_graph)

        verdicts = []
        if not skip_validation:
            verdicts = self._run_stage("validation", self.stage_validation) or []
        else:
            warn("تم تخطي مرحلة التحقق (--skip-validation)")

        total_time = time.time() - overall_start
        self.print_final_report(verdicts)

        # تقرير التعلّم التراكمي
        self.feedback_store.print_learning_report()
        self.feedback_store.close()

        print(f"{C.BOLD}⏱  الوقت الإجمالي: {total_time:.1f} ثانية{C.END}\n")


# ============================================================
# نقطة الدخول
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="CyberMind X - Orchestrator: يدير دورة العمل الكاملة لاختبار الاختراق المدعوم بالذكاء"
    )
    parser.add_argument("--config", help="مسار ملف إعدادات الاتفاقية (JSON)")
    parser.add_argument("--init", action="store_true", help="إنشاء ملف إعدادات نموذجي والخروج")
    parser.add_argument("--output-dir", default="output", help="مجلد حفظ المخرجات")
    parser.add_argument("--skip-validation", action="store_true", help="تخطي مرحلة التحقق الآلي")
    parser.add_argument("--yes", action="store_true", help="تخطي تأكيد التفويض اليدوي (استخدم بحذر)")
    args = parser.parse_args()

    if args.init:
        write_example_config()
        sys.exit(0)

    if not args.config:
        fail("يجب تحديد --config أو استخدام --init لإنشاء ملف نموذجي أولًا")
        sys.exit(1)

    config = load_config(args.config)

    if not require_human_authorization(config, auto_yes=args.yes):
        sys.exit(1)

    orchestrator = Orchestrator(config, output_dir=args.output_dir)
    orchestrator.run_full_pipeline(skip_validation=args.skip_validation)


if __name__ == "__main__":
    main()

