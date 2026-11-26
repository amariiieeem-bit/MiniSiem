# Mini-SIEM server and dashboard image (the Windows agent runs on the monitored hosts)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MINISIEM_DB_PATH=/app/data/siem.db

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY minisiem/ minisiem/
COPY .streamlit/ .streamlit/

# Run as an unprivileged user; /app/data holds the SQLite database (mount a volume)
RUN useradd --create-home --uid 10001 siem && mkdir -p /app/data && chown siem /app/data
USER siem

EXPOSE 8000 8501
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["python", "-m", "minisiem", "server", "--host", "0.0.0.0", "--port", "8000"]
