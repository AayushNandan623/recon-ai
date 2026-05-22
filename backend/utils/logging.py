import logging
import sys
from collections.abc import Mapping
from typing import Any

import structlog


def configure_logging(log_level: str = "INFO", debug: bool = False) -> None:
    timestamper = structlog.processors.TimeStamper(fmt="iso", utc=True)
    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        timestamper,
        structlog.processors.StackInfoRenderer(),
    ]
    if debug:
        shared_processors.append(structlog.processors.CallsiteParameterAdder())
    shared_processors.extend(
        [
            structlog.processors.format_exc_info,
            structlog.processors.UnicodeDecoder(),
            structlog.processors.JSONRenderer(),
        ]
    )

    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=getattr(logging, log_level.upper(), logging.INFO),
        force=True,
    )
    structlog.configure(
        processors=shared_processors,
        wrapper_class=structlog.stdlib.BoundLogger,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )


def bind_log_context(**values: Any) -> None:
    structlog.contextvars.bind_contextvars(**values)


def clear_log_context() -> None:
    structlog.contextvars.clear_contextvars()


def safe_log_fields(values: Mapping[str, Any]) -> dict[str, Any]:
    redacted_fragments = ("token", "secret", "password", "api_key", "authorization")
    safe: dict[str, Any] = {}
    for key, value in values.items():
        if any(fragment in key.lower() for fragment in redacted_fragments):
            safe[key] = "[redacted]" if value else ""
        else:
            safe[key] = value
    return safe
