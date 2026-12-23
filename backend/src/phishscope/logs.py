"""Structured logs: one event per line, JSON in production, readable text at home."""

import logging
import sys

import structlog


def configure_logging(level: str = "INFO", json: bool = False) -> None:
    level_no = logging.getLevelNamesMapping()[level.upper()]
    renderer: structlog.typing.Processor = (
        structlog.processors.JSONRenderer() if json else structlog.dev.ConsoleRenderer()
    )
    processors: list[structlog.typing.Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]
    if json:
        processors.append(structlog.processors.format_exc_info)
    structlog.configure(
        processors=[*processors, renderer],
        wrapper_class=structlog.make_filtering_bound_logger(level_no),
        logger_factory=structlog.PrintLoggerFactory(sys.stdout),
    )
    logging.basicConfig(level=level_no, stream=sys.stdout, format="%(levelname)s %(name)s %(message)s")
    # httpx logs every URL it requests. Those URLs contain our Telegram bot token,
    # our Google API key and the private links people paste, so keep it quiet.
    logging.getLogger("httpx").setLevel(logging.WARNING)
