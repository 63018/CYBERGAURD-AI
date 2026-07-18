"""
backend/logger.py
==================
Centralized, color-coded logging for the entire platform.

Every module imports `get_logger(__name__)` instead of configuring its own
handlers. This keeps log formatting consistent and guarantees every log line
is written both to the console (with color) and to a persistent log file on
disk (data/cyberguard.log), which the dashboard's "System Health" page can
tail.
"""

import logging
import sys
from logging.handlers import RotatingFileHandler

from colorama import Fore, Style, init as colorama_init

import config

colorama_init(autoreset=True)

_LEVEL_COLORS = {
    logging.DEBUG: Fore.CYAN,
    logging.INFO: Fore.GREEN,
    logging.WARNING: Fore.YELLOW,
    logging.ERROR: Fore.RED,
    logging.CRITICAL: Fore.MAGENTA + Style.BRIGHT,
}


class ColorFormatter(logging.Formatter):
    """Formatter that prefixes each console line with a level-based color."""

    def format(self, record: logging.LogRecord) -> str:
        color = _LEVEL_COLORS.get(record.levelno, "")
        message = super().format(record)
        return f"{color}{message}{Style.RESET_ALL}"


_CONFIGURED = False


def _configure_root() -> None:
    """Attach console + rotating file handlers to the root logger once."""
    global _CONFIGURED
    if _CONFIGURED:
        return

    root = logging.getLogger("cyberguard")
    root.setLevel(getattr(logging, config.LOG_LEVEL.upper(), logging.INFO))

    fmt = "%(asctime)s | %(levelname)-8s | %(name)-28s | %(message)s"
    datefmt = "%Y-%m-%d %H:%M:%S"

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(ColorFormatter(fmt, datefmt=datefmt))
    root.addHandler(console_handler)

    file_handler = RotatingFileHandler(
        config.LOG_FILE_PATH, maxBytes=2_000_000, backupCount=3, encoding="utf-8"
    )
    file_handler.setFormatter(logging.Formatter(fmt, datefmt=datefmt))
    root.addHandler(file_handler)

    root.propagate = False
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced logger (e.g. 'cyberguard.backend.traffic_generator')."""
    _configure_root()
    return logging.getLogger(f"cyberguard.{name}")
