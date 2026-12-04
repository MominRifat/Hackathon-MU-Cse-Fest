# Live dashboard, alerts and latency (14B)

```powershell
docker compose -f deploy/observability/docker-compose.yml up -d
python scripts/observability_demo.py --keep
```

Grafana: http://localhost:3001/d/chabagan-ops (anonymous viewer). Prometheus: http://localhost:9095/alerts.
The demo takes about 3 minutes; `--keep` leaves the two API instances and the worker running so the
dashboard stays live. The ports differ from the reference stack in `pset_final` (3000, 9090), so both run together.

## What the dashboard shows

| Statement 14B | Panel | Source |
|---|---|---|
| per service: request rate | Request rate | `chabagan_sli_request_rate`; live `rate(chabagan_sli_events_total)` |
| per service: user-visible error rate | User-visible error rate | `chabagan_sli_user_visible_error_ratio`; live 5 min ratio |
| per service: burn rate with its windows | Burn rate, page windows; Burn rate by ladder tier and window | `chabagan_sli_burn_rate{tier,window,range}`; live `slo:burn_rate{range}` |
| per service: error budget remaining | Error budget remaining | `chabagan_sli_error_budget_remaining_ratio` |
| per service: observations excluded by each rule | Observations excluded, by rule | `chabagan_sli_excluded_observations{rule}`, `chabagan_sli_excluded_total{rule}` |
| worker health | Worker alive, Heartbeat age | heartbeat in the shared store |
| queue depth and age | Queue depth, Oldest ready message, Queue depth and age | outbox table |
| action success and failure counts | Actions succeeded, Actions failed, Actions by outcome | folded from the audit trail |
| the platform's own request rate and latency | Request rate by instance, Latency of user requests | per-instance counters and histogram |

Two services are shown, and they are not measured the same way. This is stated on the dashboard too
(panel "Where each service's numbers come from").

- `chabagan-api` (the platform itself) is live: counters on every instance, rates and burn computed by
  Prometheus over real time.
- `payments-api` is a monitored service whose telemetry is the supplied fixtures. Its numbers are the
  platform's own evaluation of the service's latest incident (the `indicator_computed` record), exported
  unchanged, so the dashboard cannot disagree with the decision. After a verified recovery the error
  ratio and burn are the verified post-fix values (the cluster is simulated, and labelled so).

All metrics come from `GET /metrics` on each API instance (`chabagan/core/metrics.py`). The parts read
from the event store are cached for 5 s, so scraping costs at most one pass over the audit trail per 5 s.
`tests/test_metrics.py` fails if a panel or an alert rule refers to a metric that is not exported.

## The three alerts

Defined in `config/prometheus/platform-rules.yaml`. The same three are also evaluated inside the platform
(`GET /meta`, stream `META-ALERTS`), so they leave an audit record without Prometheus.

| # | Alert | Condition | Observation window | Recovery condition |
|---|---|---|---|---|
| 1 | `ChabaganIndicatorPageBurn` | burn rate >= 14.4 on both windows | 1 h and 5 min, then `for: 15s` | either window below 14.4 (for a monitored service: the verified post-fix value) |
| 2 | `ChabaganWorkerStalledOrQueueOld` | no worker heartbeat for 30 s, or oldest ready message older than 60 s | 30 s / 60 s, then `for: 15s` | fresh heartbeat and oldest ready message younger than 60 s |
| 3 | `ChabaganSelfHealRevertedPlatformAction` | an open record of a controller undoing a value the platform set | one controller interval after the platform's write | the value is in Git (the controller's source of truth) and held for one interval |

`for` is 15 s because this runs on one laptop with a 5 s scrape; in production alert 1 would keep 2 min.

### Evidence of firing and clearing (measured)

Run of 2026-12-04, 13:38:43 to 13:41:40 UTC. Every time below was read from Prometheus's own API
(`/api/v1/alerts`), polled every 2 s. Raw output: `data/observability/demo-result.json` (not committed;
the script reproduces it).

| # | What was done | Condition caused | Prometheus `activeAt` | Seen firing | Recovery started | Seen cleared |
|---|---|---|---|---|---|---|
| 2 | worker process killed, later started again | 13:39:15 | 13:39:49 | 13:40:09 | 13:40:09 | 13:40:19 |
| 1 | incident opened on scenario A (burn 142x); then approved, rolled back by the worker, verified | 13:40:19 | 13:40:24 | 13:40:44 | 13:40:44 | 13:41:04 |
| 3 | scenario `gitops-flux-slow` replayed (a controller undoes a platform write); then the Git saga completed | 13:41:04 | 13:41:09 | 13:41:15 | 13:41:15 | 13:41:30 |

- Alert 2: the 34 s between the kill and `activeAt` is the 30 s heartbeat threshold plus one evaluation.
  While it fired, the platform's own evaluation said the same: `no worker heartbeat within 30s`.
- Alert 1: SLI 85.8% before, 99.98% after against 99.9%; burn 142 -> 0.2. The recovery is a simulated
  cluster, labelled `simulated` in the verification record.
- Alert 3: the controller event and the hold are at scenario time (01:54 and 02:29 +06:00) and come from
  the fixtures; what is measured here is that the alert follows the platform's record in real time.

## Latency (measured)

```powershell
python scripts/latency_bench.py --base http://127.0.0.1:8001 --concurrency 8 --duration 30
```

Method: closed loop, no think time; N client threads, each with one persistent HTTP/1.1 connection; one
route at a time for 30 s after a 3 s warm-up that is not counted; latency is client-side wall time from
sending the request to reading the last body byte, over loopback; percentiles are nearest-rank over
every counted request. Target: one instance (`api-1`, one uvicorn process), not the load balancer.
Machine: Windows 11, 1 incident in the store. Run of 2026-12-04, no errors in any row.

| Route | Concurrency | Requests | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| `GET /incidents` | 8 | 23408 | 780 req/s | 8.94 ms | 19.91 ms | 27.72 ms |
| `GET /scenarios` | 8 | 27852 | 928 req/s | 8.22 ms | 11.94 ms | 16.70 ms |
| `GET /slo` | 8 | 34173 | 1139 req/s | 5.97 ms | 13.81 ms | 17.99 ms |
| `GET /health` | 8 | 39088 | 1303 req/s | 5.59 ms | 9.32 ms | 12.87 ms |
| `GET /incidents` | 1 | 23517 | 784 req/s | 1.12 ms | 2.16 ms | 2.80 ms |
| `GET /health` | 1 | 36690 | 1223 req/s | 0.73 ms | 1.34 ms | 1.94 ms |

What these numbers do not say:

- Throughput is about the same at 1 and at 8 clients: one Python process is the limit, and the extra
  clients wait. The latency at concurrency 8 is mostly that wait.
- A closed loop does not show latency at a fixed arrival rate (coordinated omission applies).
- `GET /incidents` reads every incident from the store; with 1 incident it is the best case.
- Write routes and the analysis routes were not measured.
- The dashboard's latency panel is server-side and comes from histogram buckets (1, 2.5, 5, 10 ms, ...),
  so it is coarser than this table and excludes the client and the socket. During the demo's 10 req/s
  it read p95 = 4.9 ms, which only says "between 2.5 and 5 ms".

## Limits

- Prometheus scrapes the local processes on :8001 and :8002. For the compose deployment
  (`deploy/docker-compose.yml`) the targets in `prometheus.yml` have to be changed to `api-1:8000` and
  `api-2:8000` on a shared network; that was not run.
- There is no Alertmanager: the alerts fire and resolve in Prometheus and are shown on the dashboard;
  notifications go out through the platform's own outbox for the in-platform alerts only.
- The live error-budget panel for `chabagan-api` covers the time since Prometheus started, not 30 days.
- Request counters live in each instance's memory and restart from zero with it (Prometheus `rate()`
  handles the reset).
