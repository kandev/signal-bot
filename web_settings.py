"""Optional web settings with backward-compatible, disabled-by-default values."""
import config

WEB_ENABLED = getattr(config, "WEB_ENABLED", False)
WEB_SEARCH_ENABLED = getattr(config, "WEB_SEARCH_ENABLED", True)
WEB_SEARCH_KEYWORDS = getattr(config, "WEB_SEARCH_KEYWORDS", [])
if not isinstance(WEB_SEARCH_KEYWORDS, (list, tuple)) or any(
    not isinstance(keyword, str) or not keyword.strip()
    for keyword in WEB_SEARCH_KEYWORDS
):
    raise ValueError("WEB_SEARCH_KEYWORDS must be a list of nonempty strings")
WEB_SEARCH_URL = getattr(config, "WEB_SEARCH_URL", "http://127.0.0.1:8888")
WEB_TIMEOUT = getattr(config, "WEB_TIMEOUT", 25.0)
WEB_MAX_RESULTS = getattr(config, "WEB_MAX_RESULTS", 5)
WEB_MAX_CONTENT_LENGTH = getattr(config, "WEB_MAX_CONTENT_LENGTH", 16000)
WEB_MAX_RESPONSE_BYTES = getattr(config, "WEB_MAX_RESPONSE_BYTES", 2 * 1024 * 1024)
WEB_MAX_REDIRECTS = getattr(config, "WEB_MAX_REDIRECTS", 3)
WEB_MAX_TOOL_ROUNDS = getattr(config, "WEB_MAX_TOOL_ROUNDS", 3)
WEB_MAX_TOOL_CALLS = getattr(config, "WEB_MAX_TOOL_CALLS", 5)
