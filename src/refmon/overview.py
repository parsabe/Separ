"""Time-window counters projected from the existing post-Observe daemon logs."""

from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock

HOUR = 3600
DAY = HOUR * 24
WINDOWS = {"24h": (DAY, HOUR), "7d": (7 * DAY, DAY), "30d": (30 * DAY, DAY)}
DECISIONS = ("allow", "hold", "block")


@dataclass
class _Timeline:
    path: Path
    verdicts: bool = False
    offset: int = 0
    file_id: tuple[int, int] | None = None
    hours: dict[int, Counter[str]] = field(default_factory=dict)
    first: float | None = None

    def update(self, earliest: float, now: float) -> None:
        try:
            stream = self.path.open("rb")
        except FileNotFoundError:
            return
        with stream:
            st = os.fstat(stream.fileno())
            identity = (st.st_dev, st.st_ino)
            if identity != self.file_id or st.st_size < self.offset:
                self.file_id = identity
                self.offset = 0
                self.hours.clear()
                self.first = None
            stream.seek(self.offset)
            while line := stream.readline():
                if not line.endswith(b"\n"):
                    break
                self.offset = stream.tell()
                try:
                    row = json.loads(line)
                    ts = datetime.fromisoformat(row["ts"]).timestamp()
                    metric = row.get("decision") if self.verdicts else "events"
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
                if metric in (*DECISIONS, "events") and ts <= now:
                    self.first = ts if self.first is None else min(self.first, ts)
                    if ts >= earliest:
                        hour = int(ts) // HOUR * HOUR
                        self.hours.setdefault(hour, Counter())[metric] += 1
        for hour in list(self.hours):
            if hour < earliest:
                del self.hours[hour]


class OverviewHistory:
    """Track only counts in memory. Rebuild them lazily across daemon restarts."""

    def __init__(self, events: Path, verdicts: Path):
        self.events = _Timeline(events)
        self.verdicts = _Timeline(verdicts, verdicts=True)
        self.lock = Lock()

    def snapshot(self, range_key: str, now: float) -> dict:
        window, step = WINDOWS[range_key]
        end = (int(now) // step + 1) * step
        start = end - window
        previous = start - window
        earliest = end - (2 * WINDOWS["30d"][0] + WINDOWS["30d"][1])
        with self.lock:
            self.events.update(earliest, now)
            self.verdicts.update(earliest, now)
            first = self.events.first
            first_visible = max(start, int(first or now) // step * step)
            buckets = {ts: dict.fromkeys(DECISIONS, 0) for ts in range(first_visible, end, step)}
            current, prior = Counter(), Counter()
            for hour, counts in self.events.hours.items():
                if start <= hour < end:
                    current.update(counts)
                elif previous <= hour < start:
                    prior.update(counts)
            for hour, counts in self.verdicts.hours.items():
                if start <= hour < end:
                    current.update(counts)
                    bucket = buckets.get(hour // step * step)
                    if bucket is not None:
                        for decision, count in counts.items():
                            bucket[decision] += count
                elif previous <= hour < start:
                    prior.update(counts)
        return {
            "current": {key: current[key] for key in ("events", "hold", "block")},
            "previous": {key: prior[key] for key in ("events", "hold", "block")}
            if first is not None and first <= previous
            else None,
            "buckets": [
                {"timestamp": datetime.fromtimestamp(ts, UTC).isoformat(), **values}
                for ts, values in buckets.items()
            ],
            "retention_seconds": min(now - first, now - earliest) if first is not None else 0,
        }
