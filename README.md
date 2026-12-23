![Tests](https://github.com/rangga-jakti/secure-log-siem/actions/workflows/tests.yml/badge.svg)

# Secure Log SIEM

A minimal SIEM-style backend: security/log events come in through a REST
API, get checked against a real-time rule engine, and can also be scanned
in batch by an IsolationForest anomaly model. Built to be small enough to
read end-to-end in one sitting, but structured the way a real detection
pipeline is structured.

## Demo

Short terminal run: start the API, seed normal traffic from two dozen
hosts plus a brute-force burst, a port scan, and a suspicious process,
then read the alerts back. The seed is fixed, so every run produces the
same numbers: 263 events and 4 rule-engine alerts, one each of
brute_force_login, port_scan, suspicious_process, and
privilege_escalation. Repeat alerts for the same rule and source IP are
suppressed inside a five-minute window, so one burst is one incident in
the queue, not one alert per attempt past the threshold.

![Terminal demo](docs/demo.gif)

The anomaly scan is statistical, not a verdict, which is why its alerts
are medium severity and meant for analyst review while the rule engine
carries the high-confidence detections. On this demo it flags exactly
the two attacker sources and no normal host. That is not a claim that
the scan is free of false positives: its contamination value (0.08)
was chosen to match the attacker share in this demo population, and
IsolationForest always flags roughly that share of sources, so on a
quiet day with no attack it would still flag some normal hosts. Treat
its output as a review queue, not a verdict. Sources with fewer than
three events in the window are not scored at all, since one event is not
a behavior pattern.

![Anomaly scan result](docs/anomaly-scan-demo.png)

## Dashboard

A companion Next.js SOC console, see
[siem-dashboard](https://github.com/rangga-jakti/siem-dashboard): severity
donut, real-time alerts, global threat map, agent status, 24-hour timeline,
and top threat sources in a dark green console theme. Its `/demo` page uses
simulated traffic labeled as demo in the UI, never presented as live data.
The backend serves the aggregates from `GET /stats/soc`, computed in SQL so
the dashboard does not download raw events to count them in the browser.

## Why this exists

Most backend portfolio projects are CRUD apps with auth bolted on. This one
is built around an actual security problem: given a stream of events from
things like auth servers, firewalls, and endpoint agents, decide which ones
matter. It combines three things in one codebase, a production-shaped
FastAPI backend, a rule-based detection engine, and a scikit-learn anomaly
model, instead of demoing them separately.

## Architecture

```
                    ┌─────────────────┐
  agents/scripts ──▶│  POST /ingest    │──▶ rule engine (real-time, per-event)
  (log sources)      │  (API-key auth)  │        │
                    └─────────────────┘        ▼
                             │            events + alerts
                             ▼                  table
                        Postgres/SQLite ◀───────┘
                             ▲
              ┌──────────────┼───────────────┐
              │              │               │
       GET /events    GET /alerts    POST /alerts/scan-anomalies
       (JWT auth)     (JWT auth)     (admin-only, batch IsolationForest)
```

**Two detection layers, on purpose, not by accident:**

- **Rule engine** (`app/detection/rules.py`) runs synchronously on every
  ingested event. Rules like "5+ failed logins from one IP in 60s" are
  meaningful with zero surrounding context, so they run in real time and
  every alert is traceable to one plain-English condition.
- **Anomaly model** (`app/detection/anomaly.py`) runs as a batch scan, not
  per-event. An IsolationForest score is only meaningful *relative to a
  population* of other sources' behavior in the same window, there's no
  such thing as "this one event is 0.6 anomalous" in isolation. So it's
  exposed as an on-demand/admin endpoint (and in production would also run
  on a schedule), not wired into the ingest path.

This split is the main design decision in the project and the one worth
being able to explain in an interview.

## Stack

- **FastAPI** + Pydantic v2 for the API and validation
- **SQLAlchemy 2.0** ORM, SQLite for local dev / Postgres for docker-compose
- **PyJWT** + **bcrypt** for JWT auth (users) and a separate
  API-key header (machine agents): different auth models for different
  callers, not one-size-fits-all
- **scikit-learn** (IsolationForest) + **pandas** for the anomaly scan
- **pytest** + FastAPI's `TestClient` for tests

## Running it

### Option A, local, sqlite, fastest path

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then fill in SECRET_KEY and INGEST_API_KEY
alembic upgrade head
uvicorn app.main:app --reload
```

The app refuses to start until `SECRET_KEY` (32+ random characters) and
`INGEST_API_KEY` (16+ random characters) are set. There are no default
secrets anywhere in the repo.

API docs: http://localhost:8000/docs

### Option B, docker-compose, Postgres, closer to production

```bash
cp .env.example .env   # fill in SECRET_KEY, INGEST_API_KEY, POSTGRES_PASSWORD
docker compose up --build
```

Compose also refuses to start while any of those three values is unset or
empty, and the Postgres password has no default. Use a URL-safe
`POSTGRES_PASSWORD` (letters, digits, `-`, `_`).

### Try it end-to-end

```bash
# Populate normal traffic + a simulated brute-force attack, port scan,
# and suspicious-process event, then trigger alerts:
python scripts/seed_demo_data.py

# Register a user (first user registered becomes admin, see Security),
# get a token, and browse. DemoPass-2026-local is a local demo password
# only, never reuse it anywhere real:
curl -X POST localhost:8000/auth/register -H "Content-Type: application/json" \
  -d '{"username":"me","password":"DemoPass-2026-local"}'
curl -X POST localhost:8000/auth/login -d "username=me&password=DemoPass-2026-local"
curl localhost:8000/alerts -H "Authorization: Bearer <token>"

# Run the batch anomaly scan (admin token required):
curl -X POST localhost:8000/alerts/scan-anomalies -H "Authorization: Bearer <token>"
```

### Tests

```bash
pytest tests/ -v --cov=app --cov-report=term-missing
```

CI runs the same suite with a coverage floor, so a change that drops
critical-path coverage fails the build instead of slipping through.
Current suite: 58 tests. CI enforces an 80% coverage floor on every run.

## Ingestion

- **JSON** (`POST /ingest`): one event or a batch list, capped by
  `INGEST_MAX_BATCH_SIZE`.
- **Syslog** (`POST /ingest/syslog`): RFC 5424 and RFC 3164 lines as
  `text/plain`. Recognized auth messages become typed events
  (`login_failed`, `login_success`, `privilege_escalation`); unparseable
  lines are rejected with the line number instead of silently dropped.
- **Deduplication:** every event is fingerprinted (SHA-256 of its canonical
  fields). An identical event re-sent inside `INGEST_DEDUP_WINDOW_SECONDS`
  is counted in the response `duplicates` field and skipped, so agent
  retries do not create duplicate events or alerts. Senders with genuinely
  repeated events should include a unique `raw_payload.event_id` per event.

## Detection library

Every alert carries a MITRE ATT&CK technique mapping for triage.

| Rule | Signal | MITRE |
|---|---|---|
| `brute_force_login` | Repeated failed logins from one IP | T1110 Brute Force |
| `credential_stuffing` | Many distinct usernames failing from one IP | T1110.004 Credential Stuffing |
| `port_scan` | Many distinct destination ports from one IP | T1046 Network Service Discovery |
| `suspicious_process` | Watched process names (mimikatz, psexec, ...) | T1059 Command and Scripting Interpreter |
| `privilege_escalation` | Admin-group adds, sudo, escalation events | T1068 Exploitation for Privilege Escalation |
| `data_exfiltration` | Large outbound bytes, single event or window sum | T1048 Exfiltration Over Alternative Protocol |
| `impossible_travel` | Same user, two places, faster than a plane | T1078 Valid Accounts |
| `beaconing` | Regular-interval connections to one destination | T1071 Application Layer Protocol |
| `brute_force_then_success` | Correlation: failures then a success, same IP | T1110 Brute Force |
| `recon_then_execution` | Correlation: scanning then a watched process | T1046 Network Service Discovery |
| `dns_tunneling` | Burst of DNS queries carrying long labels | T1071.004 DNS |
| `mass_file_change` | Burst of file renames, deletes, or writes on one host | T1486 Data Encrypted for Impact |

Thresholds are environment-configurable; see `.env.example`. Events may
carry `destination_ip`, `bytes_out`, `country`, `latitude`, `longitude`,
and `occurred_at` to feed the geo, volume, and timing rules.

Alert suppression keys on the source IP when an event has one and on the
reporting host when it does not, so host-based rules like mass file
change produce one alert per burst instead of one per file past the
threshold. The anomaly scan uses the same window, so re-running it over
the same population does not restack the same alerts. DNS tunneling
counts only queries that actually carry a long label, and the recon
correlation only fires when the process that follows a scan is a watched
tool, not any process at all.

## Alert investigation and webhooks

Alerts move through `new -> acknowledged -> investigating -> resolved /
closed` via `PATCH /alerts/{id}` (status and assignee), with analyst notes
at `POST /alerts/{id}/notes`. Acknowledging auto-assigns the alert to the
analyst when no assignee is set.

Set `WEBHOOK_URL` to receive new alerts as signed JSON POSTs
(`X-Siem-Signature: sha256=<hmac>` when `WEBHOOK_SECRET` is set). Delivery
is best-effort: a failing webhook is logged and never fails ingestion.

## Anomaly evaluation

Measured with `python scripts/evaluate_anomaly.py` on a seeded synthetic
dataset (440 labeled sources, 308 train / 132 test, 12 attackers in test).
Synthetic means this validates the pipeline, not real-world detection
rates, and the table says so plainly:

| Model | Precision | Recall | False positive rate |
|---|---|---|---|
| IsolationForest | 1.000 | 1.000 | 0.000 |
| Rule baseline (distinct ports >= 20) | 1.000 | 1.000 | 0.000 |

Both models score perfectly here because attacker behavior is separable
by construction in synthetic data, so treat this as a pipeline sanity
check, not a detection-rate claim. The evaluation uses the same
contamination value the live detector ships with, so the table measures
the detector that actually runs. The anomaly layer earns its keep on
behavior no single threshold describes; it does not replace the rules.

A full walkthrough from a clean clone is in [docs/demo.md](docs/demo.md),
with sample payloads in `examples/`.

## Security

- **No default secrets.** `SECRET_KEY`, `INGEST_API_KEY`, and (for
  docker-compose) `POSTGRES_PASSWORD` must be set in `.env`; the app and
  Compose both refuse to start without them. `.env.example` lists every
  variable with empty values.
- **Passwords** are hashed with bcrypt. Passwords are pre-hashed with
  SHA-256 so long passwords are not silently truncated at bcrypt's 72-byte
  limit. Hashes created by the older passlib-based code still verify and
  are transparently upgraded on the next successful login.
- **Rate limiting:** `/auth/login` and `/ingest` are limited per client IP
  (defaults: 10 and 120 requests per minute, configurable in `.env`).
  The limiter is in-memory and per-process, which fits a single-instance
  deployment; it is not shared across replicas.
- **Security headers** (`X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, and HSTS on HTTPS) are set on
  every response.
- **Ingest API key** is compared in constant time.
- **Login timing** does not reveal registered usernames: an unknown
  username still spends a bcrypt verification against a dummy hash.
- **Input bounds.** Event messages and raw payloads are size-capped,
  syslog bodies are capped at 1 MiB, pagination parameters are range
  checked, and the JWT algorithm is allowlisted to HMAC variants so a
  bad `.env` value cannot weaken token verification.
- **Container** runs as a non-root user with a healthcheck, and
  `.dockerignore` keeps `.env` out of image layers. Deployment notes
  are in [SECURITY.md](SECURITY.md).
- **Admin bootstrap.** While the users table is completely empty, the
  first registered user becomes admin (`is_admin: true`), so a fresh
  install has an account that can run admin-only endpoints without
  hand-editing the database. It can never apply again once any user
  exists. In production, create that first admin through a controlled
  path, then set `BOOTSTRAP_FIRST_USER_ADMIN=false` and close public
  registration.
- **Tests** cover auth success and failure, expired tokens, valid and
  invalid event ingestion, rule-triggered alerts, rate limits, headers,
  and legacy hash migration. CI enforces a coverage floor.
- **Rule-engine queries** stop counting at their alert threshold and use a
  composite index on `(event_type, source_ip, received_at,
  destination_port)`, so detection stays fast while an attack is flooding
  the events table.

## API surface

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /health` | none | Liveness check |
| `POST /auth/register` | none | Create a user (first user = admin while no users exist, see Security) |
| `POST /auth/login` | none | Get a JWT |
| `POST /ingest` | API key header | Push one event or a batch; runs rule engine inline |
| `POST /ingest/syslog` | API key header | Push RFC 5424 / RFC 3164 syslog lines as text/plain |
| `GET /events` | JWT | Query/filter stored events, paginated with `limit`/`offset` |
| `GET /alerts` | JWT | Query alerts, filter by resolved/status/severity, paginated |
| `GET /alerts/{id}` | JWT | Read one alert |
| `PATCH /alerts/{id}` | JWT | Investigation workflow: status and assignee |
| `PATCH /alerts/{id}/resolve` | JWT | Mark an alert resolved |
| `POST /alerts/{id}/notes` | JWT | Add an analyst note |
| `GET /alerts/{id}/notes` | JWT | List analyst notes |
| `POST /alerts/scan-anomalies` | JWT (admin) | Run the IsolationForest batch scan |
| `GET /stats/soc` | JWT | Server-side SOC aggregates for the dashboard |

## What's deliberately out of scope for this MVP

- **Async queue for ingest.** Right now `/ingest` runs the rule engine
  synchronously before responding. That's fine at low-to-moderate volume
  and keeps the system trivial to reason about. At real production log
  volume, the first change would be to push raw events onto a queue
  (Redis Streams / Kafka) and have a worker run detection, so ingest
  latency doesn't depend on detection latency.
- **Async webhook delivery.** Webhooks are sent synchronously after
  the ingest commit, one POST per alert with a short timeout. A slow
  receiver adds latency to that ingest response; a queue with retries
  is the production shape.
- **Distributed rate limiting / IP reputation feeds.** Login and ingest
  have a per-process, per-IP rate limit (see Security below), but it is not
  shared across replicas and there is no IP reputation feed. The rule
  engine stays intentionally simple and self-contained so it doesn't depend
  on external threat-intel services.
- **Frontend in this repo.** The SOC console lives in its own repo
  (see Dashboard above); this backend stays inspectable through
  `/docs` (Swagger UI) and the `/stats/soc` aggregates.

## Project layout

```
app/
  main.py              FastAPI app, router wiring
  config.py            Settings (env-driven)
  database.py           SQLAlchemy engine/session
  models.py             ORM models: User, Event, Alert
  schemas.py             Pydantic request/response models
  auth.py                JWT + API-key auth dependencies
  ingestion.py           Syslog parsing, event fingerprint, dedup
  detection/
    rules.py             Real-time rule engine
    anomaly.py            Batch IsolationForest scan
  routers/
    auth_router.py, ingest.py, events.py, alerts.py, stats.py
scripts/
  seed_demo_data.py       Simulates an attack against a running instance
tests/
  conftest.py             Test settings, client fixture, schema setup
  test_ingest.py          End-to-end auth + ingest + alert tests
  test_ingestion.py       Syslog parsing and deduplication tests
  test_detection.py       Detection library and correlation tests
  test_soc.py             SOC stats endpoint, DNS tunneling, mass file change
  test_security.py        Auth failure, expired token, validation, rate
                          limits, headers, legacy hash migration
  test_hardening.py       Detection precision and API hardening regressions
```
## Real-world integration
This backend also ingests live events from [windows-security-monitor](https://github.com/rangga-jakti/windows-security-monitor),
a Windows security monitoring tool with 8 parallel detectors (process, service,
file, network, registry, USB, startup, login). A small reporter module
(`siem_reporter.py`) forwards every alert it raises to this API's `/ingest`
endpoint alongside its existing console/dashboard/Telegram/email outputs, so this isn't just tested against simulated traffic, it receives real
detections from a tool actively monitoring a live machine.
