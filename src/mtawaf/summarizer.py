"""Prompt-injection-safe async control-plane campaign summarizer (Milestone 4)."""

from __future__ import annotations

import json
import queue
import threading
import time
import urllib.request
from collections import deque
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class CampaignBrief:
    """Strictly structural campaign brief (NEVER holds raw paths, queries, headers, UAs, or bodies)."""

    ts: float
    host: str
    cohort_label: str
    trigger_reason: str
    distinct_ips: int
    total_events: int
    err_4xx: int
    err_5xx: int
    bad_signals: int
    dominant_path_prefix: str
    dominant_method: str
    predicate: dict[str, Any]
    backtest_benign_matches: int
    backtest_benign_total: int
    backtest_narrowed: bool
    recommended_action: str

    def render_text(self) -> str:
        pred_parts = [f"{k}={v}" for k, v in sorted(self.predicate.items()) if v is not None and k != "exclude_internal"]
        pred_s = ", ".join(pred_parts) or "*"
        narrow_s = " (auto-narrowed)" if self.backtest_narrowed else ""
        return (
            f"[mtawaf campaign] host={self.host} cohort={self.cohort_label} "
            f"action={self.recommended_action}{narrow_s} | {self.trigger_reason} | "
            f"ips={self.distinct_ips} events={self.total_events} 4xx={self.err_4xx} 5xx={self.err_5xx} "
            f"bad={self.bad_signals} dom={self.dominant_method} {self.dominant_path_prefix} | "
            f"backtest={self.backtest_benign_matches}/{self.backtest_benign_total} benign | pred=({pred_s})"
        )

    def to_payload(self) -> dict[str, Any]:
        return {
            "text": self.render_text(),
            "mtawaf_campaign": {
                "ts": self.ts,
                "host": self.host,
                "cohort_label": self.cohort_label,
                "trigger_reason": self.trigger_reason,
                "distinct_ips": self.distinct_ips,
                "total_events": self.total_events,
                "err_4xx": self.err_4xx,
                "err_5xx": self.err_5xx,
                "bad_signals": self.bad_signals,
                "dominant_path_prefix": self.dominant_path_prefix,
                "dominant_method": self.dominant_method,
                "predicate": dict(self.predicate),
                "backtest": {
                    "benign_matches": self.backtest_benign_matches,
                    "benign_total": self.backtest_benign_total,
                    "narrowed": self.backtest_narrowed,
                },
                "recommended_action": self.recommended_action,
            },
        }


class AsyncCampaignSummarizer:
    """Non-blocking background webhook/buffer emitter for anonymized structural CampaignBriefs."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        c = cfg or {}
        self.enabled: bool = bool(c.get("enabled", True))
        self.webhook_url: str = str(c.get("webhook_url") or "").strip()
        self.timeout_sec: float = float(c.get("timeout_sec", 3.0))
        self.max_queue: int = max(4, int(c.get("max_queue", 64)))
        self.max_recent: int = max(4, int(c.get("max_recent", 64)))

        self.recent_briefs: deque[CampaignBrief] = deque(maxlen=self.max_recent)
        self.briefs_total: int = 0
        self.webhooks_sent_total: int = 0
        self.webhooks_failed_total: int = 0

        self._queue: queue.Queue[CampaignBrief | None] | None = None
        self._thread: threading.Thread | None = None
        if self.enabled and self.webhook_url:
            self._queue = queue.Queue(maxsize=self.max_queue)
            self._thread = threading.Thread(target=self._worker, name="mtawaf-summarizer", daemon=True)
            self._thread.start()

    def _worker(self) -> None:
        assert self._queue is not None
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                body = json.dumps(item.to_payload()).encode("utf-8")
                req = urllib.request.Request(
                    self.webhook_url,
                    data=body,
                    headers={"Content-Type": "application/json", "User-Agent": "mtawaf-summarizer/0.5"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=self.timeout_sec):
                    self.webhooks_sent_total += 1
            except Exception:
                self.webhooks_failed_total += 1
            finally:
                self._queue.task_done()

    def submit(self, brief: CampaignBrief) -> None:
        if not self.enabled:
            return
        self.recent_briefs.append(brief)
        self.briefs_total += 1
        if self._queue is not None:
            try:
                self._queue.put_nowait(brief)
            except queue.Full:
                self.webhooks_failed_total += 1

    def close(self) -> None:
        if self._queue is not None and self._thread is not None:
            try:
                self._queue.put(None, timeout=1.0)
            except queue.Full:
                pass
            self._thread.join(timeout=max(1.0, self.timeout_sec))
            self._thread = None
            self._queue = None
        _ = time.time
