"""
review_findings.py
=====================
CyberMind X - Human Analyst Review Tool
واجهة CLI تفاعلية تعرض الفرضيات المعلّقة (new / needs_human_review) لمحلل بشري،
وتُسجّل قراره في hypotheses (محليًا) و feedback_store (مركزيًا للتعلّم المستقبلي).
"""

from __future__ import annotations
import sqlite3
import json
import argparse

from feedback_store import FeedbackStore


VERDICT_MAP = {
    "1": ("true_positive", "validated"),
    "2": ("false_positive", "rejected"),
    "3": ("not_applicable", "not_applicable"),
}


def review_session(db_path: str, feedback_db_path: str, engagement_id: str, analyst_name: str):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    feedback = FeedbackStore(feedback_db_path)

    rows = conn.execute(
        "SELECT * FROM hypotheses WHERE status IN ('new', 'needs_human_review') ORDER BY id"
    ).fetchall()

    if not rows:
        print("✅ لا توجد فرضيات معلّقة تحتاج مراجعة.")
        return

    print(f"📋 عدد الفرضيات المعلّقة: {len(rows)}\n")

    for row in rows:
        print("=" * 70)
        print(f"#{row['id']} [{row['h_type']}] ثقة النظام: {row['confidence']}")
        print(f"العنوان: {row['title']}")
        print(f"الهدف: {row['target']}")
        print(f"الوصف: {row['description']}")

        evidence = json.loads(row["evidence"]) if row["evidence"] else {}
        if evidence:
            print(f"الأدلة: {json.dumps(evidence, ensure_ascii=False, indent=2)[:600]}")

        print("\nما هو تقييمك؟")
        print("  1) إيجابية حقيقية (True Positive)")
        print("  2) إيجابية كاذبة (False Positive)")
        print("  3) غير قابل للتطبيق / تخطي (Not Applicable)")
        print("  s) تخطي الآن، اسأل لاحقًا")
        print("  q) إنهاء جلسة المراجعة")

        choice = input("اختيارك: ").strip().lower()

        if choice == "q":
            print("👋 تم إنهاء جلسة المراجعة.")
            break
        if choice == "s":
            continue
        if choice not in VERDICT_MAP:
            print("⚠️ اختيار غير صالح - تم تخطي هذه الفرضية.")
            continue

        verdict, new_status = VERDICT_MAP[choice]
        notes = input("ملاحظات (اختياري): ").strip()

        # تحديث محلي
        conn.execute("UPDATE hypotheses SET status = ? WHERE id = ?", (new_status, row["id"]))
        conn.commit()

        # تحديث مركزي (للتعلّم المستقبلي)
        feedback.record_human_feedback(
            engagement_id=engagement_id, hypothesis_id=row["id"],
            h_type=row["h_type"], target=row["target"],
            verdict=verdict, analyst_name=analyst_name, notes=notes,
        )
        print(f"✅ تم تسجيل التقييم: {verdict}")

    conn.close()
    feedback.print_learning_report()
    feedback.close()


def main():
    parser = argparse.ArgumentParser(description="CyberMind X - Human Review Tool")
    parser.add_argument("--db", required=True, help="مسار knowledge_graph.db الخاص بالاتفاقية")
    parser.add_argument("--feedback-db", default="feedback_store.db",
                         help="مسار مخزن التعلّم المركزي (مشترك بين كل الاتفاقيات)")
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--analyst", required=True, help="اسم المحلل القائم بالمراجعة")
    args = parser.parse_args()

    review_session(args.db, args.feedback_db, args.engagement_id, args.analyst)


if __name__ == "__main__":
    main()

