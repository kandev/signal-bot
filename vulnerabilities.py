"""Product advisory checks and persistent, per-group alert delivery. No LLM calls."""
import asyncio
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sqlite3

from defusedxml import ElementTree
import httpx
import config


DEFAULT_SOURCES = [
    {"name": "CISA KEV", "type": "kev",
     "url": "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"},
    {"name": "CERT-EU", "type": "rss",
     "url": "https://cert.europa.eu/publications/security-advisories-rss"},
]
DEFAULT_KEYWORDS = ["/vuln", "провери уязвимости", "нови уязвимости"]
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
MAX_BYTES = 8 * 1024 * 1024
MAX_ITEMS = 20000


def strings(value, name):
    if not isinstance(value, (list, tuple)) or any(
        not isinstance(x, str) or not x.strip() for x in value
    ):
        raise ValueError(f"{name} must be a list of nonempty strings")
    return list(dict.fromkeys(x.strip() for x in value))


def matches_phrase(text, phrase):
    pattern = r"\s+".join(re.escape(word) for word in phrase.split())
    return re.search(r"(?<!\w)" + pattern + r"(?!\w)", text, re.I) is not None


def is_vulnerability_request(text):
    keywords = strings(getattr(config, "VULN_KEYWORDS", DEFAULT_KEYWORDS), "VULN_KEYWORDS")
    return any(matches_phrase(text, word) for word in keywords)


def safe_url(value):
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 33 for c in value):
        raise ValueError("Invalid advisory URL")
    url = httpx.URL(value)
    if url.scheme != "https" or not url.host or url.userinfo:
        raise ValueError("Advisory URLs must use HTTPS without credentials")
    return str(url.copy_with(fragment=None))


def clean(value, limit=120):
    text = re.sub(r"<[^>]*>", " ", str(value or ""))
    text = html.unescape(text)
    text = " ".join(text.split())
    return "".join(c for c in text if c.isprintable())[:limit]


def date_value(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Missing advisory date")
    try:
        result = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        result = parsedate_to_datetime(value)
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc)


@dataclass(frozen=True)
class Advisory:
    key: str
    title: str
    text: str
    date: datetime
    rank: int  # 2=high, 3=critical, 4=CISA-confirmed exploitation
    url: str
    cves: tuple = ()
    products: tuple = ()
    description: str = ""


@dataclass(frozen=True)
class Scan:
    items: tuple = ()
    failed: tuple = ()


class Settings:
    def __init__(self):
        self.enabled = getattr(config, "VULN_ENABLED", False)
        if type(self.enabled) is not bool:
            raise ValueError("VULN_ENABLED must be boolean")
        self.products = strings(getattr(config, "VULN_PRODUCTS", []), "VULN_PRODUCTS")
        self.groups = strings(getattr(config, "VULN_ALERT_GROUPS", []), "VULN_ALERT_GROUPS")
        self.interval = self.number("VULN_CHECK_INTERVAL", 3600, 60, 604800)
        self.days = self.number("VULN_LOOKBACK_DAYS", 14, 1, 120)
        self.limit = self.number("VULN_MAX_ITEMS", 5, 1, 10)
        self.timeout = self.number("VULN_TIMEOUT", 30, 1, 120)
        self.min_rank = {"high": 2, "critical": 3}.get(
            getattr(config, "VULN_MIN_SEVERITY", "high"))
        if self.min_rank is None:
            raise ValueError("VULN_MIN_SEVERITY must be high or critical")
        self.state = Path(getattr(config, "VULN_STATE_FILE",
            str(Path(getattr(config, "MEMORY_DIR", "/opt/signal-bot/memory")).parent
                / "vulnerability-state.sqlite3")))
        self.sources = getattr(config, "VULN_SOURCES", DEFAULT_SOURCES)
        if not isinstance(self.sources, (list, tuple)) or not self.sources or len(self.sources) > 20:
            raise ValueError("VULN_SOURCES must contain 1 to 20 sources")
        names = []
        for source in self.sources:
            if not isinstance(source, dict) or source.get("type") not in ("kev", "rss"):
                raise ValueError("Source type must be kev or rss (RSS/Atom)")
            name = source.get("name")
            if not isinstance(name, str) or not name.strip() or clean(name) != name:
                raise ValueError("Invalid vulnerability source name")
            names.append(name)
            safe_url(source.get("url"))
        if len(set(names)) != len(names):
            raise ValueError("Vulnerability source names must be unique")

    @staticmethod
    def number(name, default, low, high):
        value = getattr(config, name, default)
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"{name} must be an integer from {low} to {high}")
        return value


def parse_kev(raw):
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("Invalid KEV catalog")
    records = data["vulnerabilities"]
    if len(records) > MAX_ITEMS:
        raise ValueError("Too many advisories")
    result = []
    for row in records:
        if not isinstance(row, dict):
            raise ValueError("Invalid KEV record")
        cve = str(row.get("cveID", "")).upper()
        if not CVE.fullmatch(cve):
            raise ValueError("Invalid KEV CVE")
        title = clean(f"{row.get('vendorProject', '')} {row.get('product', '')}")
        text = f"{title} {row.get('vulnerabilityName', '')} {row.get('shortDescription', '')}"
        result.append(Advisory(cve, title, clean(text, 16000), date_value(row.get("dateAdded")),
                              4, f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}", (cve,),
                              description=clean(row.get("shortDescription") or row.get("vulnerabilityName"), 16000)))
    return result


def child_text(element, names):
    for name in names:
        for child in element:
            if child.tag.rsplit("}", 1)[-1] == name:
                return "".join(child.itertext())
    return ""


def rss_rank(title, body, explicit):
    # Never infer exploitation from prose ("not actively exploited" is common).
    rank = {"high": 2, "critical": 3}.get(explicit.strip().lower(), 0)
    for severity, value in (("critical", 3), ("high", 2)):
        if re.search(r"\b" + severity + r"(?:[- ]severity)?\s+vulnerabilit", title, re.I):
            rank = max(rank, value)
    scores = re.findall(r"\bCVSS(?:\s*v?[234](?:\.\d)?)?(?:\s+(?:base\s+)?score)?\s*[:=()\s]\s*(10(?:\.0)?|[0-9](?:\.\d)?)\b", body, re.I)
    for score in scores:
        rank = max(rank, 3 if float(score) >= 9 else 2 if float(score) >= 7 else 0)
    return rank


def parse_rss(raw):
    root = ElementTree.fromstring(raw)
    kind = root.tag.rsplit("}", 1)[-1]
    if kind == "rss":
        if root.find("channel") is None:
            raise ValueError("Invalid RSS channel")
        entries = root.findall("./channel/item")
    elif kind == "feed":
        entries = root.findall("{http://www.w3.org/2005/Atom}entry")
    elif kind == "RDF":
        entries = root.findall("{http://purl.org/rss/1.0/}item")
    else:
        raise ValueError("Invalid RSS/Atom feed")
    if len(entries) > MAX_ITEMS:
        raise ValueError("Too many advisories")
    result = []
    for entry in entries:
        title = clean(child_text(entry, ["title"]))
        body = clean(child_text(entry, ["description", "summary", "content", "encoded"]), 16000)
        link = child_text(entry, ["link"]).strip()
        if not link:
            for child in entry:
                if child.tag.rsplit("}", 1)[-1] == "link" and child.get("rel", "alternate") == "alternate":
                    link = child.get("href", "")
                    break
        try:
            url = safe_url(link)
            date = date_value(child_text(entry, ["updated", "pubDate", "published", "date"]))
        except (ValueError, TypeError, httpx.InvalidURL):
            continue  # Undated/unlinked entries cannot be called recent advisories.
        cves = tuple(sorted(set(x.upper() for x in CVE.findall(title + " " + body))))
        key = cves[0] if len(cves) == 1 else "advisory:" + hashlib.sha256(url.encode()).hexdigest()
        rank = rss_rank(title, body, child_text(entry, ["severity"]))
        result.append(Advisory(key, title, title + " " + body, date, rank, url, cves, description=body))
    return result


async def fetch_source(source, timeout):
    async with httpx.AsyncClient(timeout=timeout, trust_env=False, follow_redirects=False) as client:
        async with client.stream("GET", source["url"], headers={
            "User-Agent": "SignalBot-Advisories/1.0", "Accept-Encoding": "identity",
        }) as response:
            response.raise_for_status()
            if response.headers.get("content-encoding", "identity").lower() not in ("", "identity"):
                raise ValueError("Compressed feed refused")
            raw = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=65536):
                if len(raw) + len(chunk) > MAX_BYTES:
                    raise ValueError("Feed too large")
                raw.extend(chunk)
    parser = parse_kev if source["type"] == "kev" else parse_rss
    return await asyncio.to_thread(parser, bytes(raw))


def select_advisories(items, settings, now):
    cutoff = now - timedelta(days=settings.days)
    selected = {}
    for item in items:
        if not cutoff <= item.date <= now or item.rank < settings.min_rank:
            continue
        products = tuple(p for p in settings.products if matches_phrase(item.text, p))
        if not products:
            continue
        item = replace(item, products=products)
        old = selected.get(item.key)
        if old is None or (item.rank, item.date) > (old.rank, old.date):
            selected[item.key] = item
    return tuple(sorted(selected.values(), key=lambda x: (x.rank, x.date, x.key), reverse=True))


def brief_description(item):
    for source in (item.description, item.title):
        text = re.sub(r"(?:https?://|www\.)\S+", "", source, flags=re.I)
        text = " ".join(text.split()).strip(" |:-")
        if not text or CVE.fullmatch(text):
            continue
        sentences = re.split(r"(?<=[.!?])\s+", text, maxsplit=2)
        summary = " ".join(sentences[:2]) if len(" ".join(sentences[:2])) <= 240 else sentences[0]
        if len(summary) > 240:
            return summary[:239].rsplit(" ", 1)[0] + "…"
        return summary if summary.endswith((".", "!", "?")) else summary + "."
    return "Източникът не предоставя описание."


def format_report(scan, settings, alert=False):
    heading = "Нови важни уязвимости:" if alert else f"Уязвимости · последни {settings.days} дни:"
    if scan.items:
        lines = [heading]
    elif scan.failed:
        lines = ["Няма потвърдени резултати."]
    else:
        lines = ["Няма намерени важни уязвимости за избраните продукти."]
    for item in scan.items[:settings.limit]:
        icon = "🟠" if item.rank == 2 else "🔴"
        labels = [", ".join(clean(p, 40) for p in item.products[:3]), *item.cves[:3]]
        if item.rank == 4:
            labels.append("CISA KEV")
        lines += [f"{icon} {' · '.join(labels)}", brief_description(item)]
    if len(scan.items) > settings.limit:
        lines.append(f"Още: {len(scan.items) - settings.limit}.")
    if scan.failed:
        lines.append("Непълна проверка: " + ", ".join(scan.failed) + ".")
    return "\n".join(lines)


class DeliveryState:
    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Refuse symlinks, create private state, and let SQLite commit atomically.
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        self.db = sqlite3.connect(path)
        try:
            self.db.execute("CREATE TABLE IF NOT EXISTS sent (recipient TEXT, item TEXT, rank INTEGER, PRIMARY KEY(recipient, item))")
            self.db.commit()
        except Exception:
            self.db.close()
            raise

    @staticmethod
    def recipient(group):
        return hashlib.sha256(group.encode()).hexdigest()

    def pending(self, group, items):
        rows = dict(self.db.execute("SELECT item, rank FROM sent WHERE recipient=?", (self.recipient(group),)))
        return tuple(item for item in items if item.rank > rows.get(item.key, 0))

    def delivered(self, group, items):
        with self.db:
            self.db.executemany("INSERT INTO sent VALUES (?, ?, ?) ON CONFLICT(recipient,item) DO UPDATE SET rank=MAX(rank, excluded.rank)",
                [(self.recipient(group), item.key, item.rank) for item in items])

    def close(self):
        self.db.close()


class VulnerabilityMonitor:
    def __init__(self):
        self.lock = asyncio.Lock()

    async def scan(self, settings):
        async def one(source):
            try:
                return await asyncio.wait_for(fetch_source(source, settings.timeout), settings.timeout), None
            except Exception as exc:
                print(f"Vulnerability source {source['name']}: {type(exc).__name__}")
                return [], source["name"]
        results = await asyncio.gather(*(one(s) for s in settings.sources))
        items = [item for records, _ in results for item in records]
        failed = tuple(name for _, name in results if name)
        return Scan(select_advisories(items, settings, datetime.now(timezone.utc)), failed)

    async def report(self):
        settings = Settings()
        if not settings.enabled:
            return "Проверката за уязвимости е изключена."
        if not settings.products:
            return "Няма настроени продукти за проверка."
        async with self.lock:
            return format_report(await self.scan(settings), settings)

    async def notify_once(self, send):
        settings = Settings()
        allowed = set(getattr(config, "ALLOWED_GROUPS", []))
        groups = [g for g in settings.groups if g in allowed]
        if not settings.enabled or not settings.products or not groups:
            return
        async with self.lock:
            state = DeliveryState(settings.state)
            try:
                scan = await self.scan(settings)
                for group in groups:
                    pending = state.pending(group, scan.items)
                    # Send only one short batch per check; unsent entries remain pending.
                    batch = pending[:settings.limit]
                    if not batch:
                        continue
                    try:
                        await send(format_report(Scan(batch, scan.failed), settings, alert=True), group_id=group)
                    except Exception as exc:
                        print(f"Vulnerability alert delivery: {type(exc).__name__}")
                        continue
                    state.delivered(group, batch)
            finally:
                state.close()

    async def run(self, send):
        while True:
            try:
                await self.notify_once(send)
            except Exception as exc:
                print(f"Vulnerability monitor: {type(exc).__name__}")
            interval = getattr(config, "VULN_CHECK_INTERVAL", 3600)
            if type(interval) is not int or interval < 60:
                interval = 3600
            await asyncio.sleep(interval)
