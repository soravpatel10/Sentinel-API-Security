"""In-memory event store. Replace with PostgreSQL for production-like persistence."""
from collections import deque
from datetime import datetime, timezone

_events = deque(maxlen=500)

def add_event(client: str, path: str, findings: list[dict], action: str):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "client": client,
        "path": path,
        "findings": findings,
        "action": action,
    }
    _events.appendleft(event)
    return event

def list_events(limit: int = 50):
    return list(_events)[:limit]

def summary():
    events = list(_events)
    blocked = sum(1 for e in events if e["action"] == "blocked")
    monitored = sum(1 for e in events if e["action"] == "allowed")
    return {
        "total_events": len(events),
        "blocked_requests": blocked,
        "allowed_requests": monitored,
        "top_categories": _top_categories(events),
    }

def _top_categories(events):
    counts = {}
    for event in events:
        for finding in event["findings"]:
            counts[finding["category"]] = counts.get(finding["category"], 0) + 1
    return sorted(
        [{"category": k, "count": v} for k, v in counts.items()],
        key=lambda x: x["count"], reverse=True
    )
