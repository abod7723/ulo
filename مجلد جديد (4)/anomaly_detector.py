"""
anomaly_detector.py
======================
CyberMind X - Anomaly Detection & Circuit Breaker
يراقب صحة الأهداف أثناء الفحص الفعلي، ويقطع الاتصال تلقائيًا عند اكتشاف:
- ارتفاع معدل الأخطاء (5xx, timeouts, connection errors)
- تباطؤ غير طبيعي في زمن الاستجابة
- فشل متتالي (Consecutive Failures)
- شذوذ عام على مستوى المشروع بأكمله (WAF/IDS تفعّل على الأغلب)

لا يعتمد على أي مكتبة خارجية.
"""

from __future__ import annotations
import time
import statistics
from dataclasses import dataclass, field
from enum import Enum
from collections import deque
from typing import Optional


# ============================================================
# 1) حالات القاطع (Circuit Breaker States)
# ============================================================

class CircuitState(Enum):
    CLOSED = "CLOSED"          # طبيعي - يُسمح بالمرور
    OPEN = "OPEN"              # مقطوع - يُرفض كل شيء لهذا الهدف
    HALF_OPEN = "HALF_OPEN"    # تجريبي - يُسمح بطلب واحد للاختبار بعد فترة تهدئة


@dataclass
class CircuitBreakerConfig:
    error_rate_threshold: float = 0.5        # 50% أخطاء ضمن النافذة تعتبر شذوذًا
    consecutive_failure_threshold: int = 5    # 5 فشل متتالي = قطع فوري
    latency_multiplier_threshold: float = 4.0 # 4× متوسط زمن الاستجابة الأساسي = شذوذ
    min_samples_before_judging: int = 8       # لا تحكم قبل جمع عيّنات كافية
    window_size: int = 30                     # حجم النافذة المنزلقة (آخر N طلب)
    cooldown_seconds: float = 60.0            # مدة الانتظار قبل تجربة HALF_OPEN
    global_error_rate_threshold: float = 0.7  # شذوذ عام يشمل كل الأهداف (WAF محتمل)
    global_min_samples: int = 20


@dataclass
class RequestOutcome:
    target: str
    status_code: Optional[int]
    latency_ms: float
    error: Optional[str] = None
    timestamp: float = field(default_factory=time.time)

    @property
    def is_failure(self) -> bool:
        if self.error is not None:
            return True
        if self.status_code is None:
            return True
        return self.status_code >= 500


# ============================================================
# 2) إحصاءات صحة هدف واحد
# ============================================================

class TargetHealth:
    def __init__(self, config: CircuitBreakerConfig):
        self.config = config
        self.outcomes: deque[RequestOutcome] = deque(maxlen=config.window_size)
        self.consecutive_failures = 0
        self.state = CircuitState.CLOSED
        self.opened_at: Optional[float] = None
        self.baseline_latency_ms: Optional[float] = None
        self.trip_reason: Optional[str] = None
        self.trip_count = 0

    # --------------------------------------------------------
    def record(self, outcome: RequestOutcome):
        self.outcomes.append(outcome)

        if outcome.is_failure:
            self.consecutive_failures += 1
        else:
            self.consecutive_failures = 0
            # نحدّث الخط الأساسي لزمن الاستجابة فقط من الطلبات الناجحة والمستقرة
            self._update_baseline(outcome.latency_ms)

        self._evaluate_state()

    def _update_baseline(self, latency_ms: float):
        if self.baseline_latency_ms is None:
            self.baseline_latency_ms = latency_ms
        else:
            # متوسط متحرك بسيط (Exponential Moving Average)
            alpha = 0.2
            self.baseline_latency_ms = alpha * latency_ms + (1 - alpha) * self.baseline_latency_ms

    def _error_rate(self) -> float:
        if not self.outcomes:
            return 0.0
        failures = sum(1 for o in self.outcomes if o.is_failure)
        return failures / len(self.outcomes)

    def _latency_anomaly(self) -> bool:
        if self.baseline_latency_ms is None or len(self.outcomes) < 3:
            return False
        recent = [o.latency_ms for o in list(self.outcomes)[-3:] if not None]
        if not recent:
            return False
        recent_avg = statistics.mean(recent)
        return recent_avg > self.baseline_latency_ms * self.config.latency_multiplier_threshold

    # --------------------------------------------------------
    def _evaluate_state(self):
        cfg = self.config

        # 1) فشل متتالي = قطع فوري بغض النظر عن حجم العيّنة
        if self.consecutive_failures >= cfg.consecutive_failure_threshold:
            self._trip(f"فشل متتالي {self.consecutive_failures} مرة (الحد: {cfg.consecutive_failure_threshold})")
            return

        # لا نحكم على معدل الخطأ/الكمون قبل جمع عيّنات كافية
        if len(self.outcomes) < cfg.min_samples_before_judging:
            return

        error_rate = self._error_rate()
        if error_rate >= cfg.error_rate_threshold:
            self._trip(f"معدل خطأ {error_rate:.0%} تجاوز الحد ({cfg.error_rate_threshold:.0%})")
            return

        if self._latency_anomaly():
            self._trip(
                f"زمن الاستجابة الأخير أعلى من الأساسي بـ {cfg.latency_multiplier_threshold}× "
                f"(أساسي={self.baseline_latency_ms:.0f}ms)"
            )
            return

    def _trip(self, reason: str):
        if self.state != CircuitState.OPEN:
            self.trip_count += 1
        self.state = CircuitState.OPEN
        self.opened_at = time.time()
        self.trip_reason = reason

    # --------------------------------------------------------
    def check_access(self) -> tuple[bool, str]:
        """يُستدعى قبل السماح بأي طلب جديد لهذا الهدف"""
        if self.state == CircuitState.CLOSED:
            return True, "الدائرة مغلقة (طبيعي)"

        if self.state == CircuitState.OPEN:
            elapsed = time.time() - (self.opened_at or 0)
            if elapsed >= self.config.cooldown_seconds:
                self.state = CircuitState.HALF_OPEN
                return True, f"دخول وضع الاختبار (HALF_OPEN) بعد {elapsed:.0f}ث من التهدئة"
            remaining = self.config.cooldown_seconds - elapsed
            return False, f"القاطع مفتوح: {self.trip_reason} — إعادة المحاولة بعد {remaining:.0f}ث"

        if self.state == CircuitState.HALF_OPEN:
            return True, "وضع اختبار (HALF_OPEN) - طلب تجريبي واحد مسموح"

        return True, "غير معروف"

    def half_open_result(self, success: bool):
        """يُستدعى بعد نتيجة الطلب التجريبي في HALF_OPEN"""
        if success:
            self.state = CircuitState.CLOSED
            self.consecutive_failures = 0
            self.trip_reason = None
        else:
            self._trip(f"فشل طلب الاختبار بعد التهدئة - إعادة فتح القاطع")

    def reset(self):
        """إعادة تعيين يدوية - تستخدم بعد تدخل بشري"""
        self.state = CircuitState.CLOSED
        self.consecutive_failures = 0
        self.trip_reason = None
        self.outcomes.clear()

    def summary(self) -> dict:
        return {
            "state": self.state.value,
            "error_rate": round(self._error_rate(), 2),
            "consecutive_failures": self.consecutive_failures,
            "baseline_latency_ms": round(self.baseline_latency_ms, 1) if self.baseline_latency_ms else None,
            "trip_count": self.trip_count,
            "trip_reason": self.trip_reason,
            "samples": len(self.outcomes),
        }


# ============================================================
# 3) كاشف الشذوذ الرئيسي - يدير كل الأهداف + الحالة العامة
# ============================================================

class AnomalyDetector:
    def __init__(self, config: Optional[CircuitBreakerConfig] = None):
        self.config = config or CircuitBreakerConfig()
        self._targets: dict[str, TargetHealth] = {}
        self._global_outcomes: deque[RequestOutcome] = deque(maxlen=200)
        self._global_kill_switch = False
        self._global_kill_reason: Optional[str] = None

    # --------------------------------------------------------
    def _get_target_health(self, target: str) -> TargetHealth:
        if target not in self._targets:
            self._targets[target] = TargetHealth(self.config)
        return self._targets[target]

    # --------------------------------------------------------
    def record_outcome(self, target: str, status_code: Optional[int],
                        latency_ms: float, error: Optional[str] = None):
        outcome = RequestOutcome(target=target, status_code=status_code,
                                  latency_ms=latency_ms, error=error)

        health = self._get_target_health(target)

        # إن كنا في وضع HALF_OPEN، هذه النتيجة تحدد إن كنا نُغلق أو نعيد الفتح
        was_half_open = health.state == CircuitState.HALF_OPEN
        health.record(outcome)
        if was_half_open:
            health.half_open_result(success=not outcome.is_failure)

        # تحديث الحالة العامة على مستوى المشروع بأكمله
        self._global_outcomes.append(outcome)
        self._evaluate_global_anomaly()

    # --------------------------------------------------------
    def _evaluate_global_anomaly(self):
        if len(self._global_outcomes) < self.config.global_min_samples:
            return

        failures = sum(1 for o in self._global_outcomes if o.is_failure)
        rate = failures / len(self._global_outcomes)

        if rate >= self.config.global_error_rate_threshold and not self._global_kill_switch:
            self._global_kill_switch = True
            self._global_kill_reason = (
                f"معدل خطأ عام {rate:.0%} عبر كل الأهداف خلال آخر "
                f"{len(self._global_outcomes)} طلب — احتمال تفعيل WAF/IDS أو مشكلة شبكة عامة. "
                f"تم إيقاف كل العمليات احترازيًا."
            )

    # --------------------------------------------------------
    def check_access(self, target: str) -> tuple[bool, str]:
        """البوابة الرئيسية - تُستدعى من PolicyEngine قبل كل قرار ALLOW"""
        if self._global_kill_switch:
            return False, f"⛔ إيقاف عام للمشروع: {self._global_kill_reason}"

        health = self._get_target_health(target)
        return health.check_access()

    # --------------------------------------------------------
    def reset_target(self, target: str):
        if target in self._targets:
            self._targets[target].reset()

    def reset_global(self, approver: str):
        """يجب أن تُستدعى فقط بعد تدخل بشري صريح يتحقق من سلامة الوضع"""
        self._global_kill_switch = False
        self._global_kill_reason = None
        print(f"🔓 تمت إعادة تعيين الإيقاف العام يدويًا بواسطة: {approver}")

    # --------------------------------------------------------
    def summary(self) -> dict:
        return {
            "global_kill_switch": self._global_kill_switch,
            "global_kill_reason": self._global_kill_reason,
            "global_samples": len(self._global_outcomes),
            "targets": {t: h.summary() for t, h in self._targets.items()},
        }

    def print_report(self):
        print("\n" + "=" * 70)
        print("🩺 تقرير كاشف الشذوذ (Anomaly Detector)")
        print("=" * 70)

        if self._global_kill_switch:
            print(f"⛔ إيقاف عام نشط: {self._global_kill_reason}")

        if not self._targets:
            print("لا توجد بيانات مسجّلة بعد.")
        for target, health in self._targets.items():
            s = health.summary()
            icon = {"CLOSED": "✅", "OPEN": "🔴", "HALF_OPEN": "🟡"}[s["state"]]
            print(f"{icon} {target:40} state={s['state']:10} "
                  f"error_rate={s['error_rate']:.0%} "
                  f"consecutive_fail={s['consecutive_failures']} "
                  f"trips={s['trip_count']}")
            if s["trip_reason"]:
                print(f"     └─ آخر سبب قطع: {s['trip_reason']}")
        print("=" * 70)

