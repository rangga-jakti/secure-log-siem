# Demo from a clean clone

```bash
git clone https://github.com/rangga-jakti/secure-log-siem.git
cd secure-log-siem
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Fill SECRET_KEY and INGEST_API_KEY in .env, for example:
#   python -c "import secrets; print(secrets.token_urlsafe(48))"
alembic upgrade head
uvicorn app.main:app --port 8000
```

In a second terminal, load the demo traffic (normal noise plus a
brute-force burst, a port scan, and a suspicious process):

```bash
export INGEST_API_KEY=<the value from your .env>
python scripts/seed_demo_data.py
curl -X POST localhost:8000/ingest/syslog \
  -H "x-api-key: $INGEST_API_KEY" -H "content-type: text/plain" \
  --data-binary @examples/sample-syslog.log
```

Register the first user (becomes admin while no users exist yet, see the
Security section of the README), log in, and read the alerts.
DemoPass-2026-local is a local demo password only, never reuse it
anywhere real:

```bash
curl -X POST localhost:8000/auth/register -H "Content-Type: application/json" \
  -d '{"username":"me","password":"DemoPass-2026-local"}'
TOKEN=$(curl -s -X POST localhost:8000/auth/login \
  -d "username=me&password=DemoPass-2026-local" | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
curl localhost:8000/alerts -H "Authorization: Bearer $TOKEN"
curl -X POST localhost:8000/alerts/scan-anomalies -H "Authorization: Bearer $TOKEN"
```

Reproduce the anomaly evaluation table:

```bash
python scripts/evaluate_anomaly.py
```
