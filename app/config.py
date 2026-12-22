"""
Central configuration. Values are pulled from environment variables / .env,
so nothing sensitive is hardcoded and the same codebase works in dev,
docker-compose, and a real deployment just by swapping env vars.
"""
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.detection.params import ANOMALY_CONTAMINATION


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # sqlite by default so `git clone && pip install -r requirements.txt && run` just works.
    # Point DATABASE_URL at postgres in docker-compose / production.
    database_url: str = "sqlite:///./siem.db"

    # Required: set SECRET_KEY in the environment or .env (see .env.example).
    # There is deliberately no default, so the app refuses to start with a
    # known signing key.
    secret_key: str
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # Shared-secret key required on the /ingest endpoint. Separate from user JWT
    # auth because log-shipping agents are machines, not humans with passwords.
    # Required: set INGEST_API_KEY in the environment or .env.
    ingest_api_key: str

    # Bootstrap admin: on a fresh install with no users at all, the first
    # registered user becomes admin so there is an account able to run
    # admin-only endpoints without hand-editing the database. This only
    # ever applies while the users table is empty. In production, register
    # the first admin through a controlled path, then set
    # BOOTSTRAP_FIRST_USER_ADMIN=false (and ideally close public
    # registration) so no later signup can claim admin this way.
    bootstrap_first_user_admin: bool = True

    # Per-client-IP fixed-window rate limits.
    login_rate_limit_per_minute: int = 10
    ingest_rate_limit_per_minute: int = 120

    # Rule engine thresholds
    brute_force_attempt_threshold: int = 5
    brute_force_window_seconds: int = 60
    port_scan_port_threshold: int = 10
    port_scan_window_seconds: int = 30

    # Anomaly detector only scores a source once it has at least this many
    # events in the lookback window. Below that there is no behavior to
    # judge, and a one-event source would be flagged on noise alone. The
    # value is deliberately small: it is a per-source floor, not a total,
    # so anything like 50 would exclude every source in a small deployment
    # and the scan would silently return nothing.
    anomaly_min_events_for_scoring: int = 3

    # Expected share of outlier sources, shared with the offline evaluation
    # (see app/detection/params.py) so the measured precision/recall table
    # describes the detector that actually runs.
    anomaly_contamination: float = ANOMALY_CONTAMINATION

    # Alert suppression: once a rule fires for a source IP, repeats of the
    # same rule for the same IP inside this window are held back. One
    # brute-force burst is one incident, not one alert per attempt past
    # the threshold. This is the standard guard against alert fatigue.
    alert_suppression_window_seconds: int = 300

    # Ingestion guards: identical events re-sent inside the dedup window are
    # counted as duplicates instead of being stored and re-alerted.
    ingest_dedup_window_seconds: int = 300
    ingest_max_batch_size: int = 500

    # Detection library thresholds
    credential_stuffing_user_threshold: int = 10
    credential_stuffing_window_seconds: int = 300
    exfiltration_bytes_threshold: int = 100_000_000
    exfiltration_window_seconds: int = 3600
    impossible_travel_speed_kmh: float = 900.0
    beaconing_min_events: int = 8
    beaconing_window_seconds: int = 3600
    correlation_window_seconds: int = 1800
    dns_tunneling_label_length: int = 50
    dns_tunneling_query_threshold: int = 20
    dns_tunneling_window_seconds: int = 300
    mass_file_change_threshold: int = 30
    mass_file_change_window_seconds: int = 300

    # Optional alert webhook. When set, new alerts are POSTed as JSON with
    # an HMAC-SHA256 signature header (X-Siem-Signature) if a secret is set.
    webhook_url: str = ""
    webhook_secret: str = ""
    webhook_timeout_seconds: float = 5.0

    @field_validator("secret_key")
    @classmethod
    def secret_key_must_be_strong(cls, value: str) -> str:
        if len(value) < 32 or "replace-with" in value or "change-me" in value:
            raise ValueError(
                "SECRET_KEY must be set to a random string of at least 32 characters"
            )
        return value

    @field_validator("ingest_api_key")
    @classmethod
    def ingest_api_key_must_be_set(cls, value: str) -> str:
        if len(value) < 16 or "replace-with" in value or "change-me" in value:
            raise ValueError(
                "INGEST_API_KEY must be set to a random string of at least 16 characters"
            )
        return value


settings = Settings()
