from datetime import datetime
import os
import unicodedata

from config import UNKNOWN_MESSAGES_FILE


def _safe_log_field(value):
    if value is None:
        return ""

    return "".join(
        "\\\\" if ch == "\\" else
        f"\\u{ord(ch):04x}" if unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"} else ch
        for ch in str(value)
    )


def _private_append(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def log_unknown_private_message(source, source_name, message):
    """Append an unauthorized private Signal message to the audit log.

    This file is intentionally isolated from conversation memory and is never
    loaded by Ollama.
    """

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    safe_source = _safe_log_field(source) or "Unknown"
    safe_sender = _safe_log_field(source_name) or "Unknown"
    safe_message = _safe_log_field(message)

    # Every Signal message stays on exactly one physical line. Sender/profile
    # fields are escaped too, so a crafted profile name cannot forge entries.
    line = (
        f"[{timestamp}] {safe_sender} ({safe_source}): "
        f"{safe_message}\n"
    )

    try:
        with open(UNKNOWN_MESSAGES_FILE, "a", encoding="utf-8", opener=_private_append) as f:
            f.write(line)
    except Exception as e:
        print(
            f"Unknown-message log error: "
            f"{type(e).__name__}: {repr(e)}"
        )
