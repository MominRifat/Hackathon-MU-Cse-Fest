"""Domain events -> notifications (Observer, Section 19).

No stage calls a notifier. The incident service and the Git saga publish domain events; this
module decides which of them people must hear about and turns each into an outbox message,
written in the same transaction as the events. The worker hands them to the Notification port
(file, webhook, ...), so a notifier outage delays a message but never loses or doubles it.
"""
from __future__ import annotations

import uuid
from typing import Iterable

from chabagan.core.ports import NewEvent, Notification, OutboxMessage

# event type or target status -> (notification kind, severity)
_BY_STATUS = {
    "AWAITING_APPROVAL": ("approval_needed", "page"),
    "ESCALATED": ("escalated", "page"),
    "NEEDS_REVIEW": ("needs_review", "ticket"),
    "RESOLVED": ("resolved", "info"),
}
_BY_EVENT = {
    "action_executed": ("action_executed", "info"),
    "action_refused": ("action_refused", "ticket"),
    "processing_failed": ("processing_failed", "page"),
    "agent_escalated": ("escalated", "page"),
    "saga_waiting": ("saga_waiting", "page"),
    "owner_paged": ("owner_paged", "page"),
    "saga_compensated": ("saga_compensated", "page"),
    "saga_completed": ("saga_completed", "info"),
    "saga_failed": ("saga_failed", "page"),
    "alert_firing": ("alert_firing", "page"),
    "alert_cleared": ("alert_cleared", "info"),
}


def notifications_for(stream_id: str, events: Iterable[NewEvent]) -> list[OutboxMessage]:
    out = []
    for e in events:
        hit = _BY_STATUS.get(e.to_status or "") or _BY_EVENT.get(e.event_type)
        if not hit:
            continue
        kind, severity = hit
        n = Notification(stream_id, kind, severity, e.note[:300],
                         {"event_type": e.event_type, "actor": e.actor, "role": e.role, "to_status": e.to_status})
        out.append(OutboxMessage("notify", n.__dict__, f"notify:{stream_id}:{kind}:{uuid.uuid4().hex}"))
    return out


def from_payload(payload: dict) -> Notification:
    return Notification(**{k: payload[k] for k in ("stream_id", "kind", "severity", "summary", "data")})
