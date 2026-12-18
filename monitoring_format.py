SEVERITY_ICONS = ("⚪", "🔵", "🟣", "🟡", "🟠", "🔴")


def host_lines(alarms):
    grouped = {}
    for severity, host, title in sorted(alarms, key=lambda alarm: alarm[0], reverse=True):
        grouped.setdefault(host, []).append((severity, title))
    for host, entries in grouped.items():
        icon = SEVERITY_ICONS[entries[0][0]]
        titles = " • ".join(title for _, title in entries)
        yield f"{icon} {literal(host)} · {literal(titles)}"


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
