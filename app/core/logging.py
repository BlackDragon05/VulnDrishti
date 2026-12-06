"""Structured logging configuration with automatic secret redaction."""

from __future__ import annotations

import logging
import sys
from typing import Any

from app.core.security import redact_secrets


class SecretRedactionFilter(logging.Filter):
    """Logging filter that scrubs secrets, cookies, and API keys from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: redact_secrets(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                sanitized_args: list[Any] = []
                for arg in record.args:
                    if isinstance(arg, str):
                        sanitized_args.append(redact_secrets(arg))
                    else:
                        sanitized_args.append(arg)
                record.args = tuple(sanitized_args)
        return True


def configure_logging(level_name: str = "INFO") -> None:
    """Configure root and application loggers with the secret-redaction filter."""
    level = getattr(logging, level_name.upper(), logging.INFO)
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    redaction_filter = SecretRedactionFilter()
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )

    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(formatter)
        handler.addFilter(redaction_filter)
        root_logger.addHandler(handler)
    else:
        for handler in root_logger.handlers:
            handler.setFormatter(formatter)
            if not any(isinstance(f, SecretRedactionFilter) for f in handler.filters):
                handler.addFilter(redaction_filter)

    # Suppress verbose third-party transport logs that may contain headers.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
