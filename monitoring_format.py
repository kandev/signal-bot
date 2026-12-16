def literal(text):
    """Escape Signal styling markers in monitoring data."""
    for marker in ("*", "~", "|", "`"):
        text = text.replace(marker, "\\" + marker)
    return text


def instance_header(name, count=None, error=None):
    if error:
        return f"**{literal(name)}** · ⚫ {literal(error)}"
    noun = "инцидент" if count == 1 else "инцидента"
    return f"**{literal(name)}** · {count} {noun}"
