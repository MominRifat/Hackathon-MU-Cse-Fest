# Live adapters against the free stack (R7)

The same analysis runs from fixtures or from Prometheus, Loki and Tempo: only `config/telemetry.yaml`
(or `CHABAGAN_<PORT>_ADAPTER`) changes. To check that on a real stack:

```powershell
docker compose -f pset_final/stack/docker-compose.yml -f deploy/live/docker-compose.live.yml up -d
python scripts/live_load.py I        # traces + logs via the Collector, counters into a Prometheus on :9091
python scripts/live_compare.py I     # fixture vs live: same verdict, evidence differences listed
```

Scenario I, checked on this stack: the same attribution (`d41c9e0`, pool_overflow, high confidence), the
same paging SLIs, the same onset, the same recommendation and verification state. Of 1032 evidence
fields, 6 differ, all span counts: the Collector's tail sampler keeps every error trace and samples the
rest, so error spans and evidence ids are the same but there are fewer spans.

## What it took (each one a real backend behaviour, not a fixture artefact)

| Problem on the live stack | Fix |
|---|---|
| Loki and Tempo never return data with the fixture's old timestamps (they search recent ranges in the ingesters only) | `live_load.py` moves the scenario forward by whole grid steps; the offset goes to `data/live/shift.json` and the live adapters undo it (an Anti-Corruption Layer: the core always sees scenario time) |
| Tempo stamps a block with ingestion time when span times are outside now ± 2 min, so a time-bounded search misses replayed traces | `deploy/live/tempo.yaml`: `wal.ingestion_time_range_slack: 96h`, `query_ingesters_until: 72h` (the organisers' stack files are untouched) |
| A trace loaded twice at different offsets is merged by Tempo (same span ids) and keeps the first copy's times | `live_load.py` reuses the offset for a reload, so a second copy lands on the same times; after a load at another offset, recreate Tempo (`up -d --force-recreate tempo`). The adapter also bounds `/api/traces/{id}` to the window searched |
| Prometheus' 5 min staleness lookback repeats the last sample across a scrape gap, so the no-data alert (R8) vanished | the adapter queries `last_over_time(sel[step - 1s])`: a missing scrape stays missing (2.x range selectors include their left edge) |
| A real Prometheus holds hundreds of metric names (its own, the Collector's); the reset/gap scan of every name spent the R9 query budget and ended the analysis at observe | the scan covers the metric families the SLIs measure (all their series, labels ignored) |
| Loki returns streams in its own order, so log evidence ids changed between backends | lines are numbered in a canonical order (time, service, text) |
| Backend series order changed which five gaps were reported | resets and gaps are sorted before they are cut |

Reloading the same scenario within the hour reuses its offset, so Loki and Tempo deduplicate the second
copy; `--fresh` forces a new one. `docker rm -f chabagan-prom-i chabagan-prom-i-replica` stops the extra Prometheus servers.

## Independent paths and failover (14C)

`live_load.py` starts two independent Prometheus servers for the scenario: a primary on :9091 and a
replica on :9092, each with its own copy of the blocks. A port lists its paths in order
(`metrics: [prometheus, prometheus_replica, fixture]` in `config/telemetry.yaml`); `fixture` is the
platform's own telemetry archive, which needs no network. `core/failover.py` tries them in order, each
behind its own circuit breaker, and records every switch; the analysis output carries `paths` and the
operator UI shows which path served each port.

```powershell
python scripts/failover_demo.py I    # stops the containers itself and starts them again at the end
```

Measured on this machine (scenario I, measured, raw output in `data/live/failover-I.json`):

| Step | Metrics served by | Verdict | Platform load on the backends during one full analysis |
|---|---|---|---|
| both paths up | primary :9091 | attributed d41c9e0, pool_overflow | 43 requests to Prometheus, 17 to Tempo, 3 to Loki in 3.0 s |
| primary stopped | replica :9092 (switch after 3 failed calls, then the breaker fails fast) | same | 3 to the dead primary, 43 to the replica |
| primary and replica stopped | telemetry archive | same | 3 + 3 to the dead servers |
| both stopped, no archive | none | analysis ends at collect, read-only | 2 + 2 |

Bounded amplification: an analysis is capped at 80 budgeted queries (`analysis.max_queries`); one full
cycle used 39, which is 63 HTTP requests across all backends (exemplar and trace lookups included),
about 21 per second for 3 seconds, once per analysis, never a polling loop.
