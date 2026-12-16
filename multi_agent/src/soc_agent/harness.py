"""Defentra Anti-Exhaustion & Long-Run Reliability Harness.

Prevents AI/LLM/API exhaustion, alert-storm overload, and runaway agent loops in 24/7 SOC operations:
1. Alert-Storm Deduplication (600s window) — coalesces repeated identical alerts without re-running agents.
2. Sliding-Window Rate Limiter & Hourly AI Budget Guard — automatically degrades to Zero-Token
   Deterministic Mode if external LLM/API budgets approach exhaustion (processing never stalls).
3. Circuit Breaker (CLOSED -> OPEN -> HALF_OPEN) — isolates degraded upstream APIs and auto-recovers.
4. Bounded Sub-Agent Roster Cap — prevents unbounded recursive agent spawning.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any


class AgentExecutionHarness:
    """Thread-safe reliability, anti-exhaustion, and rate/budget governor for Defentra SOC."""

    def __init__(
        self,
        *,
        dedup_window_s: int = 600,
        max_alerts_per_min: int = 60,
        max_llm_calls_per_hour: int = 120,
        max_sub_agents_per_alert: int = 8,
        circuit_failure_threshold: int = 3,
        circuit_cooldown_s: int = 60,
    ) -> None:
        self.dedup_window_s = dedup_window_s
        self.max_alerts_per_min = max_alerts_per_min
        self.max_llm_calls_per_hour = max_llm_calls_per_hour
        self.max_sub_agents_per_alert = max_sub_agents_per_alert
        self.circuit_failure_threshold = circuit_failure_threshold
        self.circuit_cooldown_s = circuit_cooldown_s

        self._lock = threading.Lock()
        self._dedup_cache: dict[tuple[str, str, str], tuple[float, int, str]] = {}
        self._alert_ts: deque[float] = deque()
        self._llm_ts: deque[float] = deque()

        self._consecutive_failures = 0
        self._circuit_opened_at: float | None = None

        self.total_alerts_processed = 0
        self.total_deduped_saved = 0
        self.total_deterministic_fallbacks = 0
        self.total_llm_calls = 0

    def check_deduplicate(self, *, hostname: str, title: str, process_name: str, alert_id: str) -> dict[str, Any]:
        """Return {'deduplicated': True, 'existing_alert_id': ..., 'occurrences': N} if seen within window."""
        now = time.time()
        key = (hostname.strip().lower(), title.strip().lower(), process_name.strip().lower())
        with self._lock:
            # Prune expired entries lazily
            expired = [k for k, (ts, _, _) in self._dedup_cache.items() if (now - ts) > self.dedup_window_s]
            for k in expired:
                del self._dedup_cache[k]

            prev = self._dedup_cache.get(key)
            if prev is not None:
                first_ts, count, existing_id = prev
                self._dedup_cache[key] = (first_ts, count + 1, existing_id)
                self.total_deduped_saved += 1
                return {"deduplicated": True, "existing_alert_id": existing_id, "occurrences": count + 1}

            self._dedup_cache[key] = (now, 1, alert_id)
            return {"deduplicated": False, "existing_alert_id": alert_id, "occurrences": 1}

    def record_alert_run(self) -> dict[str, Any]:
        """Track alert throughput and signal whether deterministic fast-path should be enforced."""
        now = time.time()
        with self._lock:
            while self._alert_ts and (now - self._alert_ts[0]) > 60.0:
                self._alert_ts.popleft()
            self._alert_ts.append(now)
            self.total_alerts_processed += 1
            rate_exceeded = len(self._alert_ts) > self.max_alerts_per_min
            if rate_exceeded:
                self.total_deterministic_fallbacks += 1
            return {
                "alerts_last_min": len(self._alert_ts),
                "rate_exceeded": rate_exceeded,
                "mode": "deterministic_burst_guard" if rate_exceeded else "normal",
            }

    def can_use_external_ai(self) -> tuple[bool, str]:
        """Check circuit breaker + hourly LLM call budget before invoking any external AI model."""
        now = time.time()
        with self._lock:
            # Check circuit breaker
            if self._circuit_opened_at is not None:
                if (now - self._circuit_opened_at) < self.circuit_cooldown_s:
                    self.total_deterministic_fallbacks += 1
                    return False, "circuit_open_deterministic_fallback"
                # Half-open probe allowed
                self._circuit_opened_at = None

            while self._llm_ts and (now - self._llm_ts[0]) > 3600.0:
                self._llm_ts.popleft()
            if len(self._llm_ts) >= self.max_llm_calls_per_hour:
                self.total_deterministic_fallbacks += 1
                return False, "hourly_ai_budget_reached_deterministic_fallback"

            self._llm_ts.append(now)
            self.total_llm_calls += 1
            return True, "ok"

    def record_upstream_failure(self) -> str:
        """Record an upstream AI/API failure; opens circuit breaker after threshold."""
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.circuit_failure_threshold:
                self._circuit_opened_at = time.time()
                return "OPEN"
            return "CLOSED"

    def record_upstream_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._circuit_opened_at = None

    def clamp_sub_agents(self, specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Enforce bounded sub-agent count so no alert can trigger unbounded agent expansion."""
        return specs[: self.max_sub_agents_per_alert]

    def circuit_state(self) -> str:
        now = time.time()
        with self._lock:
            if self._circuit_opened_at is None:
                return "CLOSED"
            if (now - self._circuit_opened_at) < self.circuit_cooldown_s:
                return "OPEN"
            return "HALF_OPEN"

    def status(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            while self._alert_ts and (now - self._alert_ts[0]) > 60.0:
                self._alert_ts.popleft()
            while self._llm_ts and (now - self._llm_ts[0]) > 3600.0:
                self._llm_ts.popleft()
            state = "CLOSED"
            if self._circuit_opened_at is not None:
                state = "OPEN" if (now - self._circuit_opened_at) < self.circuit_cooldown_s else "HALF_OPEN"
            return {
                "healthy": state != "OPEN",
                "circuit_state": state,
                "execution_engine": "Zero-Exhaustion Deterministic + Bounded Multi-Agent",
                "alerts_processed_total": self.total_alerts_processed,
                "alerts_last_min": len(self._alert_ts),
                "max_alerts_per_min": self.max_alerts_per_min,
                "deduped_alerts_saved": self.total_deduped_saved,
                "dedup_window_s": self.dedup_window_s,
                "llm_calls_last_hour": len(self._llm_ts),
                "max_llm_calls_per_hour": self.max_llm_calls_per_hour,
                "deterministic_fallbacks": self.total_deterministic_fallbacks,
                "max_sub_agents_per_alert": self.max_sub_agents_per_alert,
            }
