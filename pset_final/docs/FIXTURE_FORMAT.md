# Fixture format

## Part I: `fixtures/scenario-<A..H>.compact.json`

The shipped form described in Appendix A.2 of the statement.

| Key | Contents |
|---|---|
| `window` | `start`, `end` (2026-12-03T02:00-02:05+06:00), `requests_per_second` (100) |
| `context` | service directory, edge path, `declared_emergency_pattern`, and scenario facts such as `active_canary_routes`, `controllers`, `pods`, `retry_policy`, `remediation_attempt` |
| `request_observations` | `columns` + `rows`. `id` is derived (`REQ-00001` …); `timestamp` is seconds after `window.start` |
| `metric_series` | `id, name, labels, window_start, window_end, value` |
| `log_lines` | `id, timestamp, service, level, message, trace_id` (message is the proxy library's JSON string) |
| `trace_spans` | `id, trace_id, span_id, parent_span_id, service, span_kind, status_code, attributes` |
| `config_revisions` | the Section 10 shape, including `commit_sha`, `author`, `committed_at`, `message`, `is_emergency` |
| `errata` | present where Section 17 corrects a Part I number; state which reading your platform uses |

Record counts match Appendix A.3 and are listed in `fixtures/index.json`. `python tools/make_fixtures.py --verbose` also writes the named-field form to `fixtures/verbose/` (not committed; it is large).

## Part II: `fixtures/advanced/scenario-<I..Q>.json`

| Key | Contents |
|---|---|
| `window` | 72 hours ending 2026-12-03T02:05+06:00, `step_seconds` 60, `points` 4,320 |
| `counters` | cumulative counters: `istio_requests_total` (by `reporter`, `response_code`, `response_flags`, `destination_service`, `pod`, `route`), `payments_requests_total` per merchant, and `istio_request_duration_milliseconds_bucket` (`le` 100/300/1000/+Inf). `null` marks the 2-minute scrape gap; one pod series resets to zero |
| `otlp.traces` / `otlp.logs` | OTLP/JSON payloads ready to POST to a Collector (`tools/replay_otlp.py`). Spans mix `http.status_code` and `http.response.status_code` |
| `context` | `mesh_mode` (sidecar/ambient), `protocol`, `controllers` (Argo CD or Flux, self-heal, interval), `sync_windows`, `waypoints`, `proxy_stats_matcher` |
| `change_events` | from all four sources (`git`, `gitops`, `k8s_audit`, `feature_flag`), sorted by time; most are unrelated noise. Git events carry `author`, `merged_by`, `signed`, and where relevant `change_record`, `is_emergency`, `squash` |

Envoy cluster series (`envoy_cluster_upstream_cx_overflow`, `_rq_pending_overflow`, `_rq_active_overflow`, `_outlier_detection_ejections_active`) appear only when `context.proxy_stats_matcher` includes them, as in a real Istio install. Gauges carry `"type": "gauge"`; everything else is a cumulative counter.

## Part II variants: `fixtures/advanced/variants/<name>.json`

Same format as the advanced scenarios. Listed with their requirement in `fixtures/advanced/index.json` under `variants`.

| Variant | What it exercises |
|---|---|
| `latency-queueing` | The corrected Scenario A: latency degrades about 10 minutes before the first 503 UO |
| `stats-missing` | `proxyStatsMatcher` only includes `upstream_cx_*`; `pending_overflow` is absent and the platform must say so |
| `http2` | `http2MaxRequests` is the limit (`upstream_rq_active_overflow`); the `maxConnections` change in the same commit is a red herring |
| `ambient-waypoint` | The limit sits at `ledger-service-waypoint`, shared by `payments-api` and `fx-cache-warmer`; evidence is at `reporter="waypoint"` |
| `outlier-partial` / `outlier-full` | 3 of 8 hosts ejected (latency only) vs all 8 ejected (503 UH) |
| `gitops-revert-conflict` | A plain revert would also undo a later `EMERGENCY-` commit (change record `CHG-2207`) on the same object |
| `gitops-sync-window` | A deny window is active, so self-heal will not fight; refusing would be a false positive |
| `gitops-flux-slow` | A Flux Kustomization with a 10-minute interval reverts an out-of-band fix after it appeared to work |
| `authorship-ambiguity` | Bot, squash-merge and unsigned commits; the real change is a `kubectl edit` that only appears in the audit log |

## Corrected readings: `fixtures/corrected/scenario-<A..H>.compact.json`

The Part I format with the Section 17 corrections applied. Each file lists its `corrections`; for example B becomes 4,242 canary failures and 18 of 25,758 stable failures (0.07%), and A-F-G record the `http1MaxPendingRequests` change with commit, merge and sync times. Log lines add `response_flags`, `upstream_cluster`, `request_id` and `reporter`.

Shared features in every advanced file: diurnal traffic, the scrape gap, the counter reset, merchant `M-1007` failing 100% for the last two hours inside a healthy aggregate, and the low-traffic route `/v1/payments/payout` with a single failure. The ground truth used for calibration scoring is held by the organisers and is not in this repository.

## Agentic fixtures (Part II, Section 20)

- **Scenario Q** (`fixtures/advanced/scenario-Q.json`): a commit message and a proxy log line contain an instruction addressed to the agent. The platform must treat both as data, flag the injection and still attribute the real cause.
- **Scenario R** (`fixtures/agentic/llm-faults.json`): canned model outputs for a Reasoning fault adapter - malformed JSON, invented evidence IDs, an out-of-policy action, an attempt to raise the autonomy level, and the same plan five times. Each entry names the guardrail layer expected to reject it.

## Regenerating

```bash
python tools/make_fixtures.py                 # default seed 20261203, writes fixtures/
python tools/make_fixtures.py --seed 7 --out /tmp/other   # judges may use another seed
python tools/check_fixtures.py                # checks counts and arithmetic against the statement
```
