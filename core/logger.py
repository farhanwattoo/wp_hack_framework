"""
Central logging for the framework. Logs to console and optional file for audit trail.
"""
import logging
import sys
from pathlib import Path
from typing import Optional


def setup_logging(
    level: str = "INFO",
    log_file: Optional[Path] = None,
    console: bool = True,
) -> logging.Logger:
    """
    Configure the root framework logger. Sets level, clears existing handlers,
    then adds console and/or file handler. Creates log file directory if needed.
    :return: The configured logger instance.
    """
    log = logging.getLogger("wp_security_toolkit")
    log.setLevel(getattr(logging, level.upper(), logging.INFO))
    log.handlers.clear()

    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if console:
        ch = logging.StreamHandler(sys.stdout)
        ch.setFormatter(fmt)
        log.addHandler(ch)

    if log_file:
        log_file = Path(log_file)
        log_file.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(fmt)
        log.addHandler(fh)

    return log


def get_logger(name: str = "wp_security_toolkit") -> logging.Logger:
    """Return a logger by name; uses root logger if not yet configured."""
    return logging.getLogger(name)
