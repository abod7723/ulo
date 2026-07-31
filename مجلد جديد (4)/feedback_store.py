"""
feedback_store.py
====================
CyberMind X - Central Feedback & Learning Store
مخزن تعلّم مركزي يعيش خارج مجلدات الاتفاقيات الفردية، يتغذّى من:
1) تحقق النظام الآلي (ValidationAgent, IDORAgent) - وزن أقل
2) مراجعة المحلل البشري - وزن أعلى (Ground Truth)

يُستخدم لاحقًا لتعديل مستوى الثقة الافتراضي لأنواع الفرضيات في التوليد المستقبلي.
تعلّم إحصائي حتمي (Frequency-based) - لا يوجد أي LLM هنا.
"""

from __future__ import annotations
import sqlite3
import time
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


# ============================================================
# 1) أوزان المصادر - المحلل البشري له ثقة أعلى من التحقق الآلي
# ============================================================

SOURCE_WEIGHTS = {
    "human": 3.0,
    "system_validation": 1.0,
}

# عتبات تعديل الثقة بناءً على الدقة التاريخية (Precision)
CONFIDENCE_ADJUSTMENT_RULES = [
    # (min_precision, max_precision, min_samples, adjustment)
    (0.0, 0.25, 5, -2),   # دقة ضعيفة جدًا مع عيّنة كافية -> خفض حاد
    (0.25, 0.5, 5, -1),   # دقة ضعيفة -> خفض بسيط
    (0.5, 0.8, 5, 0),     # دقة متوسطة -> بدون تعديل
    (0.8, 1.01, 8, +1),   # دقة عالية مع عيّنة موثوقة -> رفع بسيط
]

CONFIDENCE_LEVELS = ["Low", "Medium", "High"]


@dataclass
class ReliabilityStats:
    h_type: str
    total_weighted_samples: float
    weighted_true_positives: float
    precision: float
    sample_count: int
    recommended_adjustment: int   # -2..+1 (خطوات على مقياس Low/Medium/High)


class FeedbackStore:
    def __init__(self, db_path: str = "feedback_store.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._ensure_schema()

    def _ensure_schema(self):
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS feedback_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id TEXT,
            hypothesis_id INTEGER,
            h_type TEXT NOT NULL,
            target_pattern TEXT,
            verdict TEXT NOT NULL,        -- true_positive | false_positive | not_applicable
            source TEXT NOT NULL,         -- human | system_validation
            source_agent TEXT,
            analyst_name TEXT,
            notes TEXT,
            created_at REAL
        );

        CREATE TABLE IF NOT EXISTS pattern_reliability_cache (
            h_type TEXT PRIMARY KEY,
            precision REAL,
            sample_count INTEGER,
            recommended_adjustment INTEGER,
            last_updated REAL
        );
        """)
        self.conn.commit()

    # --------------------------------------------------------
    def _normalize_target(self, target: str) -> str:
        """يزيل الجزء الخاص بالنطاق ليصبح النمط قابلًا للمقارنة عبر اتفاقيات مختلفة"""
        import re
        no_host = re.sub(r'^[a-zA-Z0-9.\-]+', '', target) if "/" in target else target
        generic = re.sub(r'\d+', '{N}', no_host)
        return generic

    # --------------------------------------------------------
    def record_system_verdict(self, engagement_id: str, hypothesis_id: int,
                                h_type: str, target: str, verdict: str,
                                source_agent: str):
        """يُستدعى من ValidationAgent أو IDORAgent بعد كل تحقق آلي"""
        mapped_verdict = {"confirmed": "true_positive", "rejected": "false_positive"}.get(verdict)
        if mapped_verdict is None:
            return  # needs_human/inconclusive لا تُحسب كإشارة تعلّم بعد

        self._insert_event(engagement_id, hypothesis_id, h_type, target,
                            mapped_verdict, source="system_validation",
                            source_agent=source_agent, analyst_name=None, notes=None)

    def record_human_feedback(self, engagement_id: str, hypothesis_id: int,
                                h_type: str, target: str, verdict: str,
                                analyst_name: str, notes: str = ""):
        """يُستدعى من أداة المراجعة البشرية (review_findings.py)"""
        assert verdict in ("true_positive", "false_positive", "not_applicable"), \
            "verdict يجب أن يكون: true_positive | false_positive | not_applicable"

        self._insert_event(engagement_id, hypothesis_id, h_type, target,
                            verdict, source="human", source_agent=None,
                            analyst_name=analyst_name, notes=notes)

    def _insert_event(self, engagement_id, hypothesis_id, h_type, target,
                       verdict, source, source_agent, analyst_name, notes):
        target_pattern = self._normalize_target(target)
        self.conn.execute(
            """INSERT INTO feedback_events
               (engagement_id, hypothesis_id, h_type, target_pattern, verdict,
                source, source_agent, analyst_name, notes, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (engagement_id, hypothesis_id, h_type, target_pattern, verdict,
             source, source_agent, analyst_name, notes, time.time())
        )
        self.conn.commit()
        self._recompute_reliability(h_type)

    # --------------------------------------------------------
    def _recompute_reliability(self, h_type: str):
        rows = self.conn.execute(
            "SELECT verdict, source FROM feedback_events WHERE h_type = ?", (h_type,)
        ).fetchall()

        if not rows:
            return

        weighted_tp, weighted_total = 0.0, 0.0
        for row in rows:
            if row["verdict"] == "not_applicable":
                continue
            weight = SOURCE_WEIGHTS.get(row["source"], 1.0)
            weighted_total += weight
            if row["verdict"] == "true_positive":
                weighted_tp += weight

        if weighted_total == 0:
            return

        precision = weighted_tp / weighted_total
        sample_count = len(rows)
        adjustment = self._compute_adjustment(precision, sample_count)

        self.conn.execute(
            """INSERT INTO pattern_reliability_cache (h_type, precision, sample_count, recommended_adjustment, last_updated)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(h_type) DO UPDATE SET
                   precision=excluded.precision, sample_count=excluded.sample_count,
                   recommended_adjustment=excluded.recommended_adjustment, last_updated=excluded.last_updated""",
            (h_type, precision, sample_count, adjustment, time.time())
        )
        self.conn.commit()

    def _compute_adjustment(self, precision: float, sample_count: int) -> int:
        for min_p, max_p, min_samples, adj in CONFIDENCE_ADJUSTMENT_RULES:
            if min_p <= precision < max_p and sample_count >= min_samples:
                return adj
        return 0  # عيّنة غير كافية بعد للحكم - لا نغيّر شيئًا

    # --------------------------------------------------------
    def get_reliability(self, h_type: str) -> Optional[ReliabilityStats]:
        row = self.conn.execute(
            "SELECT * FROM pattern_reliability_cache WHERE h_type = ?", (h_type,)
        ).fetchone()
        if not row:
            return None
        return ReliabilityStats(
            h_type=h_type, total_weighted_samples=0, weighted_true_positives=0,
            precision=row["precision"], sample_count=row["sample_count"],
            recommended_adjustment=row["recommended_adjustment"],
        )

    def adjust_confidence(self, h_type: str, base_confidence: str) -> tuple[str, str]:
        """
        يرجع (الثقة المعدَّلة، شرح التعديل)
        يُستدعى من KnowledgeGraph.generate_hypotheses قبل حفظ كل فرضية جديدة
        """
        stats = self.get_reliability(h_type)
        if stats is None or stats.recommended_adjustment == 0:
            return base_confidence, "لا توجد بيانات تعلّم كافية - لم يُعدَّل شيء"

        try:
            idx = CONFIDENCE_LEVELS.index(base_confidence)
        except ValueError:
            return base_confidence, "مستوى ثقة غير معروف"

        new_idx = max(0, min(len(CONFIDENCE_LEVELS) - 1, idx + stats.recommended_adjustment))
        new_confidence = CONFIDENCE_LEVELS[new_idx]

        explanation = (
            f"عُدِّلت من {base_confidence} إلى {new_confidence} بناءً على دقة تاريخية "
            f"{stats.precision:.0%} عبر {stats.sample_count} حالة سابقة من هذا النوع"
        )
        return new_confidence, explanation

    # --------------------------------------------------------
    def print_learning_report(self):
        rows = self.conn.execute(
            "SELECT * FROM pattern_reliability_cache ORDER BY precision DESC"
        ).fetchall()

        print("\n" + "=" * 75)
        print("🧠 تقرير التعلّم التراكمي (Cross-Engagement Learning Report)")
        print("=" * 75)

        if not rows:
            print("لا توجد بيانات تعلّم مسجّلة بعد. راجع نتائج مزيد من الاختبارات لبناء التاريخ.")
            print("=" * 75)
            return

        for row in rows:
            trend_icon = "📈" if row["recommended_adjustment"] > 0 else \
                         "📉" if row["recommended_adjustment"] < 0 else "➖"
            print(f"{trend_icon} {row['h_type']:30} دقة تاريخية: {row['precision']:.0%} "
                  f"({row['sample_count']} عيّنة) | تعديل موصى به: {row['recommended_adjustment']:+d}")
        print("=" * 75)

    def close(self):
        self.conn.close()

