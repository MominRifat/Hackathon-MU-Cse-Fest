"""OTLP/HTTP JSON exporter for the platform's own spans (R13), with no SDK dependency.

Spans are queued and flushed by a background thread to <endpoint>/v1/traces (the Collector in
pset_final/stack listens on 4318). The exporter is behind its own circuit breaker: a Collector
outage drops the platform's spans after the queue bound and counts them; it never slows a request
or the worker. Set CHABAGAN_OTLP_ENDPOINT (e.g. http://127.0.0.1:4318) to enable it.
"""
from __future__ import annotations

import json
import threading
import urllib.request
from collections import deque

from chabagan.core.resilience import BackendUnavailable, CircuitBreaker
from chabagan.core.selfobs import SpanRec


def _attr(k, v) -> dict:
    if isinstance(v, bool):
        return {"key": k, "value": {"boolValue": v}}
    if isinstance(v, int):
        return {"key": k, "value": {"intValue": str(v)}}
    if isinstance(v, float):
        return {"key": k, "value": {"doubleValue": v}}
    return {"key": k, "value": {"stringValue": str(v)}}


class OtlpSpanExporter:
    def __init__(self, endpoint: str, service: str, instance: str, breaker: CircuitBreaker, max_queue: int = 5000,
                 flush_seconds: float = 2.0):
        self.url = endpoint.rstrip("/") + "/v1/traces"
        self.service, self.instance = service, instance
        self.breaker = breaker
        self.queue: deque[SpanRec] = deque(maxlen=max_queue)
        self.sent = self.dropped = 0
        self._wake = threading.Event()
        threading.Thread(target=self._loop, args=(flush_seconds,), daemon=True, name="otlp-export").start()

    def __call__(self, spans: list[SpanRec]) -> None:
        if len(self.queue) + len(spans) > (self.queue.maxlen or 0):
            self.dropped += len(spans)
        self.queue.extend(spans)

    def body(self, batch: list[SpanRec]) -> dict:
        return {"resourceSpans": [{
            "resource": {"attributes": [_attr("service.name", self.service),
                                        _attr("service.instance.id", self.instance)]},
            "scopeSpans": [{"scope": {"name": "chabagan.selfobs"}, "spans": [{
                "traceId": s.trace_id, "spanId": s.span_id, **({"parentSpanId": s.parent_id} if s.parent_id else {}),
                "name": s.name, "kind": 1, "startTimeUnixNano": str(s.start_ns), "endTimeUnixNano": str(s.end_ns),
                "attributes": [_attr(k, v) for k, v in s.attributes.items()],
                "status": {"code": 2 if s.status == "error" else 1, "message": s.error}} for s in batch]}]}]}

    def flush(self) -> int:
        batch = []
        while self.queue and len(batch) < 500:
            batch.append(self.queue.popleft())
        if not batch:
            return 0
        data = json.dumps(self.body(batch)).encode()

        def post():
            req = urllib.request.Request(self.url, data=data, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=3) as r:
                return r.status

        try:
            self.breaker.call(post, retries=0)
            self.sent += len(batch)
        except BackendUnavailable:
            self.dropped += len(batch)  # bounded: the platform does not buffer forever for its own telemetry
        return len(batch)

    def _loop(self, every: float) -> None:
        while True:
            self._wake.wait(every)
            self._wake.clear()
            try:
                self.flush()
            except Exception:
                pass

    def status(self) -> dict:
        return {"endpoint": self.url, "sent": self.sent, "dropped": self.dropped, "queued": len(self.queue),
                "breaker": self.breaker.record()}
