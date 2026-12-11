"""Structured logging for the engine and its collectors."""

import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from tde.schema import iso_utc, utc_now


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        result = {"time": iso_utc(utc_now()), "level": record.levelname,
                  "logger": record.name, "message": record.getMessage()}
        for field in ("count", "reason", "rule_id", "path", "provider", "dropped"):
            if field in record.__dict__:
                result[field] = record.__dict__[field]
        if record.exc_info:
            result["error"] = self.formatException(record.exc_info)
        return json.dumps(result)


def configure_logging(path: Path | None = None) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
    handler = (RotatingFileHandler(path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
               if path else logging.StreamHandler())
    handler.setFormatter(JsonFormatter())
    log = logging.getLogger("tde")
    log.addHandler(handler)
    log.setLevel(logging.INFO)
