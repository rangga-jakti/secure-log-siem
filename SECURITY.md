# Security

## Reporting

If you find a security issue in this project, please open a GitHub issue
with a clear description and steps to reproduce. Do not include real
secrets, tokens, or production log data in the report.

## Deployment notes

- Set `SECRET_KEY` and `INGEST_API_KEY` to long random values in `.env`.
  The app refuses to start without them, and there are no defaults.
- Never commit `.env`. It is gitignored and dockerignored so it cannot
  be baked into an image layer either.
- The first registered user becomes admin only while the users table is
  empty. Create that account through a controlled path, then set
  `BOOTSTRAP_FIRST_USER_ADMIN=false`. Public registration is a demo
  convenience, not a production signup flow.
- Serve the API behind HTTPS in any real deployment. HSTS is only sent
  on HTTPS responses, and JWTs and the ingest API key are bearer
  credentials that must not travel over plain HTTP outside localhost.
- Rate limiting is in-memory and per-process. It fits a single-instance
  deployment; behind multiple replicas, put a shared limiter in front.
- Set `CORS_ALLOW_ORIGINS` to your dashboard origin only. The default
  allows the local dashboard dev server and nothing else.
- Webhook delivery is best-effort and synchronous with ingestion. Set
  `WEBHOOK_SECRET` so the receiver can verify the HMAC signature, and
  point `WEBHOOK_URL` only at endpoints you control.
