import asyncio
import logging
import os
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from logging.handlers import RotatingFileHandler
from pathlib import Path

import config


class PrivateLog(RotatingFileHandler):
    def _open(self):
        def private_open(path, flags):
            return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)

        return open(self.baseFilename, "a", encoding="utf-8", opener=private_open)

    def handleError(self, record):
        print("Ollama log: cannot write or rotate file")


logger = logging.getLogger("signal_bot.ollama")
logger.setLevel(logging.INFO)
logger.propagate = False
request_id = ContextVar("ollama_request_id", default="-")


def log_event(event, **fields):
    try:
        if not logger.handlers:
            path = Path(os.getenv("OLLAMA_LOG_FILE") or Path(config.MEMORY_DIR) / "ollama.log")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            handler = PrivateLog(path, maxBytes=5 * 1024 * 1024, backupCount=3)
            handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
            logger.addHandler(handler)
        details = " ".join(f"{key}={value}" for key, value in fields.items())
        logger.info("id=%s %s %s", request_id.get(), event, details)
    except (OSError, ValueError) as exc:
        print(f"Ollama log unavailable: {type(exc).__name__}")


@contextmanager
def trace_request(operation):
    token = request_id.set(uuid.uuid4().hex[:12])
    start = time.monotonic()
    try:
        log_event("START", operation=operation)
        yield
    except asyncio.CancelledError:
        log_event("CANCELLED", elapsed_ms=round((time.monotonic() - start) * 1000))
        raise
    except Exception as exc:
        log_event("FAILED", error=type(exc).__name__, elapsed_ms=round((time.monotonic() - start) * 1000))
        raise
    else:
        log_event("DONE", elapsed_ms=round((time.monotonic() - start) * 1000))
    finally:
        request_id.reset(token)
