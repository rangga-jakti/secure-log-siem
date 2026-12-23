FROM python:3.12-slim

WORKDIR /app

# System deps needed to build some scientific python wheels on slim images
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as a non-root user: the API only needs to read its own code and
# talk to Postgres, it never needs to write to the image filesystem.
RUN useradd --create-home --uid 10001 siem && chown -R siem:siem /app
USER siem

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=4)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
