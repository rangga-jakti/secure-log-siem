from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.routers import auth_router, ingest, events, alerts, stats

# Schema is managed by Alembic migrations (see alembic/), not create_all().
# Run `alembic upgrade head` before starting the app for the first time.

app = FastAPI(
    title="Secure Log SIEM",
    description=(
        "Minimal SIEM-style backend: ingest security/log events, detect threats "
        "via a real-time rule engine plus a periodic IsolationForest anomaly scan, "
        "and query events/alerts through a REST API."
    ),
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    if request.url.scheme == "https":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


app.include_router(auth_router.router)
app.include_router(ingest.router)
app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(stats.router)


@app.get("/health", tags=["meta"])
def health_check():
    return {"status": "ok"}
