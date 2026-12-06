FROM aquasec/trivy:0.77.0 AS trivy_source

FROM python:3.12-slim

LABEL maintainer="Muhammad Osama Ramay"
LABEL description="AegisSOC AI-Assisted Security Operations Platform"

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PIP_NO_CACHE_DIR=1
ENV TRIVY_CACHE_DIR=/app/trivy-cache

WORKDIR /app

COPY --from=trivy_source /usr/local/bin/trivy /usr/local/bin/trivy

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

RUN groupadd --system aegis && \
    useradd --system --gid aegis aegis

COPY --chown=aegis:aegis . .

RUN mkdir -p /app/reports /app/trivy-cache && \
    chown -R aegis:aegis /app/reports /app/trivy-cache

USER aegis

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3)"

CMD ["python", "-m", "streamlit", "run", "dashboard.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]