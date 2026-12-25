FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off

RUN apt-get update && apt-get install -y --no-install-recommends \
      curl git ca-certificates dnsutils \
    && rm -rf /var/lib/apt/lists/*

# Install Gitleaks and OSV-Scanner
ARG GITLEAKS_VERSION=8.30.1
ARG OSV_VERSION=2.8.1
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks \
    && curl -sSL "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64" \
      -o /usr/local/bin/osv-scanner \
    && chmod +x /usr/local/bin/gitleaks /usr/local/bin/osv-scanner

RUN groupadd -g 10001 appuser && useradd -u 10001 -g appuser -m -s /usr/sbin/nologin appuser

WORKDIR /app
COPY requirements.txt requirements-scanners.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-scanners.txt

COPY app ./app
COPY rules ./rules
RUN mkdir -p /app/tmp_scans && chown -R appuser:appuser /app

USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
