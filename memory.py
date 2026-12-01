from datetime import datetime
from pathlib import Path
import hashlib
import re
import os
from collections import deque

from config import (
    MEMORY_DIR,
    ALLOWED_GROUPS,
    MEMORY_LINES,
    SIGNAL_NUMBER,
    SYSTEM_MEMORY_FILE,
    SYSTEM_PROMPT_FILE,
)


def _ensure_memory_dir():
    path = Path(MEMORY_DIR)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def _sanitize_key(value):
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(value))


def get_private_memory_key(number):
    # Phone numbers have a simple canonical representation, so keeping the
    # sanitized number in the filename is both safe and human-readable.
    return f"private_{_sanitize_key(number)}"


def get_group_memory_key(group_id):
    # Signal group IDs are base64-like. Replacing characters such as +, / and
    # = with underscores can make different IDs collapse to the same filename.
    # A SHA-256 digest preserves strict isolation between group memories.
    group_id_text = str(group_id)
    digest = hashlib.sha256(
        group_id_text.encode("utf-8")
    ).hexdigest()

    new_key = f"group_{digest}"

    # Backward-compatible one-time migration from the previous sanitized
    # filename format. This preserves existing group history when upgrading.
    # The new hash-based filename is used from that point onward.
    memory_dir = _ensure_memory_dir()
    legacy_key = f"group_{_sanitize_key(group_id_text)}"
    legacy_path = memory_dir / f"{legacy_key}.txt"
    new_path = memory_dir / f"{new_key}.txt"

    same_legacy = [g for g in ALLOWED_GROUPS if _sanitize_key(g) == _sanitize_key(group_id_text)]
    if len(set(same_legacy)) > 1 and legacy_path.exists():
        print("Ambiguous legacy group memory; manual review required; not migrating")
        return new_key
    if legacy_path != new_path and legacy_path.exists() and not new_path.exists():
        try:
            legacy_path.rename(new_path)
            print(
                f"Migrated group memory file: "
                f"{legacy_path.name} -> {new_path.name}"
            )
        except Exception as e:
            print(
                f"Group memory migration error: "
                f"{type(e).__name__}: {repr(e)}"
            )

    return new_key


def get_memory_path(memory_key):
    if not isinstance(memory_key, str) or not re.fullmatch(r"(?:private_[A-Za-z0-9._-]+|group_[0-9a-f]{64})", memory_key):
        raise ValueError("Invalid memory key")
    return _ensure_memory_dir() / f"{memory_key}.txt"


def _private_append(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def save_to_memory(memory_key, source, source_name, group_name, message):
    if source == SIGNAL_NUMBER:
        return

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sender = source_name or source

    if group_name:
        line = (
            f"[{timestamp}] {sender} ({source}) "
            f"[{group_name}]: {message}\n"
        )
    else:
        line = f"[{timestamp}] {sender} ({source}): {message}\n"

    try:
        with open(get_memory_path(memory_key), "a", encoding="utf-8", opener=_private_append) as f:
            f.write(line)
    except Exception as e:
        print(f"Memory write error: {type(e).__name__}: {repr(e)}")


def save_bot_to_memory(memory_key, group_name, message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if group_name:
        line = f"[{timestamp}] Bot [{group_name}]: {message}\n"
    else:
        line = f"[{timestamp}] Bot: {message}\n"

    try:
        with open(get_memory_path(memory_key), "a", encoding="utf-8", opener=_private_append) as f:
            f.write(line)
    except Exception as e:
        print(f"Memory write error: {type(e).__name__}: {repr(e)}")


def load_memory(memory_key):
    try:
        if MEMORY_LINES <= 0:
            return ""
        with open(get_memory_path(memory_key), "r", encoding="utf-8", opener=_private_append) as f:
            return "".join(deque(f, maxlen=MEMORY_LINES))
    except FileNotFoundError:
        return ""
    except Exception as e:
        print(f"Memory read error: {type(e).__name__}: {repr(e)}")
        return ""


def load_system_prompt():
    try:
        with open(SYSTEM_PROMPT_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except FileNotFoundError:
        print(f"ERROR: System prompt file not found: {SYSTEM_PROMPT_FILE}")
        return ""
    except Exception as e:
        print(f"System prompt read error: {type(e).__name__}: {repr(e)}")
        return ""


def load_system_memory():
    try:
        with open(SYSTEM_MEMORY_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""
    except Exception as e:
        print(f"System memory read error: {type(e).__name__}: {repr(e)}")
        return ""
