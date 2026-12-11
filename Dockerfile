FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml config.yaml config.production.yaml ./
COPY tde ./tde
COPY rules ./rules
COPY data/intel ./data/intel
RUN pip install --no-cache-dir . \
    && useradd --system --create-home tde \
    && install -d -o tde -g tde /var/lib/tde
ENV TDE_HOST=127.0.0.1 \
    TDE_DATABASE=/var/lib/tde/tde.sqlite3 \
    TDE_DEAD_LETTER=/var/lib/tde/dead-letter.ndjson \
    PYTHONUNBUFFERED=1
USER tde
EXPOSE 8000
CMD ["python", "-m", "tde", "--config", "/app/config.production.yaml", "run", "--service"]
