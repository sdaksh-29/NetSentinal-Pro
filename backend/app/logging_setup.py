"""
NetSentinel Pro — logging configuration (console + rotating file).
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler

from .config import Settings

_CONFIGURED = False


def setup_logging(settings: Settings) -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return
    level = getattr(logging, settings.log_level, logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")
    for stream in (sys.stdout, sys.stderr):
        try:  # never crash on consoles that cannot print some characters (Windows code pages)
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    root = logging.getLogger("netsentinel")
    root.setLevel(level)
    root.propagate = False
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(formatter)
    root.addHandler(console)
    try:
        settings.log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            settings.log_dir / "netsentinel.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    except OSError as exc:  # pragma: no cover - read-only folders
        root.warning("File logging disabled: %s", exc)
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    _CONFIGURED = True
