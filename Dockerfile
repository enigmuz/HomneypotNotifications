FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY sentinel ./sentinel

RUN useradd --system --uid 10001 --home /app sentinel \
 && mkdir -p /data /logs \
 && chown -R sentinel:sentinel /data

USER sentinel
VOLUME ["/data"]
EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,sys,urllib.request; \
e=os.getenv('DASHBOARD_ENABLED','true').lower() in ('1','true','yes','on'); \
sys.exit(0) if not e else urllib.request.urlopen('http://127.0.0.1:8088/healthz', timeout=4)"

ENTRYPOINT ["python", "-m", "sentinel"]
CMD ["run"]
