# Free telemetry stack (Part II)

A free, local observability stack for the advanced track (R7, R9, R13): OpenTelemetry Collector, Prometheus, Loki, Tempo and Grafana.
It is a reference, not a requirement: any backend per port is acceptable (statement, Section 19).

```bash
docker compose -f stack/docker-compose.yml up -d
python tools/replay_otlp.py I --shift-to-now      # traces + logs for scenario I into the Collector
```

| Service | URL | Notes |
|---|---|---|
| Collector | `localhost:4317` (gRPC), `localhost:4318` (HTTP) | `otel-collector.yaml`: memory_limiter, resource, transform (copies `http.status_code` to `http.response.status_code`), tail_sampling (keeps every error trace), batch |
| Prometheus | http://localhost:9090 | remote-write receiver enabled; scrapes the Collector |
| Loki | http://localhost:3100 | receives OTLP logs at `/otlp` |
| Tempo | http://localhost:3200 | TraceQL search, e.g. `{status=error}` |
| Grafana | http://localhost:3000 | anonymous admin, local use only; data sources pre-provisioned |

**72-hour counters into Prometheus** (backfill, so the long burn-rate windows have data):

```bash
python tools/counters_to_openmetrics.py I > scenario-I.om
docker run --rm --user root -v "$PWD":/w --entrypoint promtool prom/prometheus:v2.54.1 \
  tsdb create-blocks-from openmetrics /w/scenario-I.om /w/tsdb-I
# start a Prometheus on /w/tsdb-I with a long --storage.tsdb.retention.time, then query, e.g.
#   sum(increase(istio_requests_total{response_flags="UO"}[30m]))
#   resets(istio_requests_total{pod!=""}[72h])
```

The scrape-gap points are left out on purpose, so a no-data rule can fire on them.

## Pipeline faults (R7)

```bash
docker compose -f stack/docker-compose.yml -f stack/faults/docker-compose.faults.yml up -d
python tools/replay_otlp.py --variant http2 --shift-to-now --split   # split tail sampler: error traces arrive incomplete
bash stack/faults/collector_outage.sh 90                              # Collector down for 90 s
```

- **Split tail sampler:** the override starts `otel-collector-b` (ports 14317/14318). `--split` sends alternate spans of each trace to the two replicas, so each samples half a trace. With one Collector every error trace arrives complete; with `--split` they arrive partial.
- **Collector outage:** `collector_outage.sh SECONDS` stops and restarts the Collector.
- **Dropped exemplars:** Prometheus here runs without `--enable-feature=exemplar-storage`, so exemplars are discarded. Add the flag to see them kept.
- **Broken propagation:** scenario I contains a trace whose CLIENT span has lost its parent.

## Load balancer (R17)

`stack/lb/nginx.conf` puts two platform API instances (ports 8001 and 8002 on your machine) behind nginx on port 8080, with passive health checks and retry on the other instance. Replace the ports with your own; HAProxy, Traefik or Envoy are equally acceptable.

```bash
docker run --rm -p 8080:8080 -v "$PWD/stack/lb/nginx.conf:/etc/nginx/nginx.conf:ro" \
  --add-host=host.docker.internal:host-gateway nginx:1.27.2-alpine
```

Needs roughly 6-8 GB of free RAM with your own platform running alongside. The images are pinned to exact versions.
