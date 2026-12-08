# NetGuard — Network Anomaly Detection & Monitoring System

NetGuard is a stream-oriented network traffic monitoring and anomaly detection platform. It validates and extracts flow-level telemetry from PCAP captures or a synthetic traffic simulator, streams flows over sharded Redis Streams, evaluates time windows with hybrid rule-based and statistical (EWMA z-score) detectors, persists flows and alerts in PostgreSQL, and exposes a secured REST API with a live web dashboard.

---

## Key Capabilities

* **PCAP Ingestion & Sharded Streaming:** PCAP header validation (`src.importer`), flow extraction (`src.extractor`), and sharded delivery via Redis Streams (`src.broker`, configured via `NETGUARD_SHARDS`).
* **Multi-Window Aggregation:** Source-IP and destination-IP time windows (`1 s`, `10 s`, `60 s` by default, configurable in `config/default.yaml`) with late-arrival tolerance and `flow_id` deduplication (`src.stream_processor`).
* **Hybrid Detection Engine (`src.detection`):**
  * **Rule-Based (`RuleDetector`):**
    * `PORT_SCAN` — excessive unique destination ports per window, ports-per-host ratio check, optional broadcast filtering.
    * `DOS_LIKE` — connection and packet-rate spikes targeting a destination IP.
    * `BRUTE_FORCE` — repeated connection attempts to monitored service ports (default: `21, 22, 23, 3389`).
    * `ABNORMAL_CONN_PATTERN` — deviations from a learned traffic baseline with configurable multiplier, minimum thresholds (`min_values`), and per-host/CIDR override groups (`abnormal.groups`).
  * **Statistical / ML (`ZScoreDetector`):** online EWMA mean/variance z-score detection (default `10 s` windows, `z_score_threshold=15.0`, `min_samples=30`), protected against baseline poisoning on anomalous windows and equipped with stale-key TTL cleanup.
* **Baseline Calibration (`scripts.build_baseline`):** Computes typical network host profiles (`p95`/`p99`/`max`) from clean PCAP/JSONL captures, flags potentially contaminated sources (`--exclude-ip`), suggests outlier host groups (`--with-groups`), and updates `config/default.yaml` (`--update-config`).
* **Alert Management & Event-Time Filtering (F13):** Cooldown-based alert merging, ratio-based severity (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) and confidence scoring (`src.alerts`), and querying by actual event activity time (`window_start` / `window_end`).
* **End-to-End Traceability (F15):** Every alert stores linked `flow_ids` (up to 500) inspectable via `GET /alerts/{detection_id}/flows` and directly inside the dashboard's **Detection details** panel.
* **API Security (NFR06):** Optional API key authentication (`X-API-Key`), role-based access control (`X-Admin-Key` for `/admin/status`), constant-time key verification, strict parameter validation (`422`), and per-client rate limiting (`429` with `Retry-After`).
* **Simulator & Quality Evaluation:** Synthetic traffic generator using RFC 1918 / RFC 5737 addresses (`src.simulator`) with ground truth and automated calculation of **Precision, Recall, F1, FPR, FNR, throughput (`flows/s`), and latency (`p50`/`p95`/`max`)** (`src.evaluation`).

---

## Architecture Overview

```text
PCAP / Simulator
       │
       ▼
  Producer (src.main) ──► Redis Streams (sharded: src / dst)
                                │
             ┌──────────────────┴──────────────────┐
             ▼                                     ▼
  Detection Workers (src / dst)           Flow Persisters
  (WindowProcessor -> DetectionEngine     (batch insert)
   -> AlertService)                                │
             │                                     │
             └──────────────► PostgreSQL ◄─────────┘
                                  │
                                  ▼
                    FastAPI REST API & Dashboard
                    ([http://127.0.0.1:8000/dashboard](http://127.0.0.1:8000/dashboard))
```

---

## Project Structure

```text
.
├── config/
│   └── default.yaml         # Window sizes, rule thresholds, abnormal baseline/groups, z-score & alert settings
├── data/                    # Input PCAP captures mounted read-only into the producer container
├── scripts/
│   ├── build_baseline.py    # Calibrates abnormal.baseline & abnormal.groups from clean PCAP/JSONL traffic
│   ├── corrupt_file.py      # Utility script for corrupted-file tests
│   └── windows_demo.py      # Windowing demonstration script
├── src/
│   ├── api.py               # FastAPI REST API, RBAC, rate limiter, input validation
│   ├── dashboard.html       # Web UI (Chart.js, event-time filters, linked flows table, API key bar)
│   ├── database.py          # SQLAlchemy models (flows, alerts, config) & query helpers
│   ├── broker.py            # Sharded Redis Streams producer/consumer
│   ├── importer.py          # PCAP file loader & header validator (dpkt)
│   ├── extractor.py         # PCAP to Flow extractor
│   ├── models.py            # Flow data model
│   ├── messages.py          # WindowFeatures, RawDetection, DetectionResults schemas
│   ├── config.py            # YAML configuration loader & Pydantic validation
│   ├── baseline.py          # Per-host & typical network baseline computation
│   ├── pipeline.py          # Offline runner (run_flows) & Redis worker loop (run_detection_worker)
│   ├── persister.py         # Redis -> PostgreSQL flow persister
│   ├── main.py              # CLI entrypoint (producer / worker / persister)
│   ├── evaluation.py        # Detection quality & performance benchmark CLI
│   ├── alerts/              # Alert service, cooldown merging, severity & confidence classification
│   ├── detection/           # DetectionEngine, RuleDetector, ZScoreDetector
│   ├── stream_processor/    # Time-window aggregation & deduplication
│   └── simulator/           # Synthetic traffic & anomaly scenario generator
├── tests/                   # Automated pytest test suite (122 tests)
├── Dockerfile               # Application container image
├── docker-compose.yml       # PostgreSQL, Redis, sharded workers, persisters, API, producer
├── requirements.txt         # Python dependencies
└── .env.example             # Environment variables template (copy to .env locally)
```

---

## Prerequisites

* **Docker & Docker Compose** (for PostgreSQL, Redis, or running the full containerized stack)
* **Python 3.11+** (tested on Python 3.14) for local development, baseline calibration, evaluation, and running `pytest`

---

## Configuration

### 1. Environment Variables (`.env`)

Create your local `.env` file by copying the template and replacing all `<...>` placeholders with your own secrets. **Never commit `.env` to version control.**

```powershell
Copy-Item .env.example .env
```

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `POSTGRES_USER` | Yes | `netguard` | PostgreSQL username. |
| `POSTGRES_PASSWORD` | Yes | — | PostgreSQL password (required by `docker-compose.yml`). |
| `POSTGRES_DB` | Yes | `netguard` | PostgreSQL database name. |
| `DATABASE_URL` | Local dev | — | SQLAlchemy URL for local Python runs (`localhost:5432`). Overridden inside Docker to `@db:5432`. |
| `REDIS_URL` | Local dev | — | Redis URL for local runs (`localhost:6379/0`). Overridden inside Docker to `redis:6379/0`. |
| `NETGUARD_SHARDS` | Optional | `2` (Compose) | Number of Redis Stream shards for `src` and `dst` pipelines. |
| `NETGUARD_CONFIG` | Optional | `config/default.yaml` | Path to a custom YAML detection/window configuration file. |
| `NETGUARD_ADMIN_KEY` | Recommended | — | Secret key granting access to `GET /admin/status` (returns `503` if unset). |
| `NETGUARD_USER_KEY` | Optional | — | If set, all user endpoints and the dashboard require `X-API-Key`. |
| `NETGUARD_REQUIRE_USER_AUTH` | Optional | `false` | Set to `true` to enforce auth even when `NETGUARD_USER_KEY` is unset (returns `503` instead of open mode). |
| `NETGUARD_RATE_LIMIT_PER_MIN` | Optional | `120` | Maximum API requests per 60 s per client key/IP. |

### 2. Detection Configuration (`config/default.yaml`)

All window sizes (`windows.sizes_s`), rule thresholds (`detection.rules`), abnormal baseline profiles (`detection.rules.abnormal`), online z-score parameters (`detection.ml`), and alert cooldown/severity bands (`alerts`) are defined in `config/default.yaml` and validated on startup via Pydantic (`src.config`).

---

## Quick Start

### Option A: Full Stack with Docker Compose

Build and start PostgreSQL, Redis, sharded detection workers, flow persisters, and the API:

```bash
docker compose up -d --build
```

Ingest a PCAP capture placed in `./data/` using the on-demand `producer` profile:

```bash
docker compose --profile tools run --rm producer /data/http.cap
```

Open in your browser:
* **Dashboard:** `http://127.0.0.1:8000/dashboard`
* **Swagger / OpenAPI Docs:** `http://127.0.0.1:8000/docs`

### Option B: Local Development (Windows PowerShell)

1. Create a virtual environment and install dependencies:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\pip install -r requirements.txt
   ```
2. Start only PostgreSQL in Docker so port `8000` stays free for local Uvicorn:
   ```powershell
   docker compose up -d db
   ```
3. Run the FastAPI server with auto-reload:
   ```powershell
   .\.venv\Scripts\python -m uvicorn src.api:app --reload
   ```
4. *(Optional)* Populate the local database with synthetic traffic and alerts from the simulator:
   ```powershell
   .\.venv\Scripts\python -c "import time; from src.simulator.simulator import TrafficSimulator; from src.simulator.scenarios import SCENARIOS; from src.pipeline import run_flows; from src.database import save_flows, save_alerts; sim = TrafficSimulator(scenarios=list(SCENARIOS), rate=10, anomaly_scale=2.0, seed=42, start_time=time.time() - 300); flows = [sf.flow.to_dict() for sf in sim.flows()]; save_flows(flows); alerts = run_flows(flows); save_alerts(alerts); print(f'Saved {len(flows)} flows and {len(alerts)} alerts')"
   ```

---

## REST API & Security (NFR06)

| Endpoint | Access | Description |
| :--- | :--- | :--- |
| `GET /` | Public | Service status and list of available endpoints. |
| `GET /dashboard` | Public (HTML) | Live monitoring dashboard; sends `X-API-Key` when entered in the top bar (`sessionStorage`). |
| `GET /docs` | Public | Interactive Swagger UI with **Authorize** support for `X-API-Key` and `X-Admin-Key`. |
| `GET /traffic/current` | User / Open | Current traffic metrics (last 60 s: flows, packets/s, bytes/s, unique destinations, alert counts). |
| `GET /alerts` | User / Open | Filter alerts by `type`, `severity`, `source`, `destination`, `start`, `end` (event time), and `limit` (`1..1000`). |
| `GET /alerts/{detection_id}` | User / Open | Full details of a single alert. |
| `GET /alerts/{detection_id}/flows` | User / Open | Linked flow records for alert traceability (F15, `limit` `1..500`). |
| `GET /admin/status` | **Admin only** | Administrative status, active rate limit, and traffic stats (`401` missing key, `403` non-admin key). |

* **Input Validation:** Invalid IPs, unknown severity/type values, inverted time ranges (`start > end`), out-of-range limits, or malformed `detection_id` values return HTTP `422`.
* **Rate Limiting:** Requests are throttled per hashed API key or client IP (`NETGUARD_RATE_LIMIT_PER_MIN`, default `120/min`); excess requests return HTTP `429` with `Retry-After`. Static `/dashboard` loads are exempt.

---

## Baseline Calibration, Simulation & Metrics Evaluation

### Baseline Calibration (`scripts.build_baseline`)
Inspect the calculated normal traffic profile from one or more clean PCAP/JSONL files:

```powershell
.\.venv\Scripts\python -m scripts.build_baseline data/normal_1h.pcap
```

Write the computed `abnormal.baseline` (and optionally suggested outlier host groups) directly into `config/default.yaml`:

```powershell
.\.venv\Scripts\python -m scripts.build_baseline data/normal_1h.pcap --update-config --with-groups
```

If cleanliness checks flag a suspicious source during the baseline capture, re-run with `--exclude-ip <IP>`.

### Standalone Traffic Simulator (`src.simulator`)
Generate synthetic JSONL flows and a matching `ground_truth.json` file:

```powershell
.\.venv\Scripts\python -m src.simulator --scenario all --rate 50 --seed 42
```

### Automated Metrics Evaluation (`src.evaluation`)
Run all four anomaly scenarios through the detection pipeline and compute Precision, Recall, F1, FPR, FNR, throughput, and latency:

```powershell
.\.venv\Scripts\python -m src.evaluation --scenario all --rate 50 --seed 42
```

Measure false positives on pure normal traffic:

```powershell
.\.venv\Scripts\python -m src.evaluation --normal-only --rate 50 --duration 120 --seed 42 --output output/normal_report.json
```

Reports are printed to the console and saved as JSON to `output/evaluation_report.json` by default.

---

## Testing

Run the full automated pytest suite (122 tests covering ingestion, windowing, baseline, rules, z-score ML, alert service, database, dashboard, API security/RBAC/rate limiting, simulator, and evaluation):

```powershell
.\.venv\Scripts\python -m pytest
```

---

## Troubleshooting

* **`password authentication failed for user "netguard"`:** The Docker volume `postgres_data` retains the password from its initial creation. Restore the previous password in `.env` or reset the local volume:
  ```powershell
  docker compose down -v
  docker compose up -d db
  ```
* **Dashboard shows `HTTP 401 — authentication required`:** `NETGUARD_USER_KEY` is configured in `.env`. Enter the key in the **API Key** bar at the top of `/dashboard` and click **Save key**.
* **Port `8000` already in use:** Stop the containerized API (`docker compose stop api`) before running local `uvicorn`.