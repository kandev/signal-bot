import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import bot
import config
from intent_router import detect_intent
import vulnerabilities as v


NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


def item(key="CVE-2026-12345", rank=3, text="Grafana vulnerability", date=NOW):
    return v.Advisory(key, text, text, date, rank,
                      "https://example.com/advisory", (key,), ("Grafana",))


def kev():
    return json.dumps({"vulnerabilities": [{
        "cveID": "CVE-2026-12345", "vendorProject": "Grafana Labs",
        "product": "Grafana", "dateAdded": "2026-11-30",
        "vulnerabilityName": "Access control issue", "shortDescription": "Details",
    }]}).encode()


def rss(title="Critical vulnerabilities in Grafana", body="CVE-2026-12345", date="Mon, 30 Nov 2026 10:00:00 GMT"):
    return f'''<rss version="2.0"><channel><item>
        <title>{title}</title><description>{body}</description>
        <link>https://example.com/advisory</link><pubDate>{date}</pubDate>
        </item></channel></rss>'''.encode()


class ParserTests(unittest.TestCase):
    def test_kev_is_exploited_not_invented_cvss(self):
        result = v.parse_kev(kev())
        self.assertEqual(result[0].rank, 4)
        self.assertEqual(result[0].cves, ("CVE-2026-12345",))
        self.assertEqual(result[0].date, NOW.replace(day=30, month=11, hour=0))

    def test_invalid_kev_fails_source(self):
        for raw in (b'{}', b'not json', b'{"vulnerabilities": [null]}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                v.parse_kev(raw)

    def test_rss_severity_and_no_exploitation_inference(self):
        result = v.parse_rss(rss(body="CVE-2026-12345 is not actively exploited"))
        self.assertEqual(result[0].rank, 3)
        self.assertEqual(result[0].key, "CVE-2026-12345")
        self.assertEqual(v.parse_rss(rss(title="High Severity Vulnerability in Grafana"))[0].rank, 2)
        self.assertEqual(v.parse_rss(rss(title="Grafana update", body="CVSS: 9.8"))[0].rank, 3)
        self.assertEqual(v.parse_rss(rss(title="Grafana update", body="CVSS v3.1: 7.5"))[0].rank, 2)
        self.assertEqual(v.parse_rss(rss(title="Grafana update", body="Important update"))[0].rank, 0)

    def test_atom_and_multi_cve_advisory_identity(self):
        raw = b'''<feed xmlns="http://www.w3.org/2005/Atom"><entry>
            <title>Critical vulnerabilities in Grafana</title>
            <summary>CVE-2026-12345 and CVE-2026-56789</summary>
            <updated>2026-11-30T10:00:00Z</updated>
            <link href="https://example.com/advisory"/>
            </entry></feed>'''
        record = v.parse_rss(raw)[0]
        self.assertEqual(record.cves, ("CVE-2026-12345", "CVE-2026-56789"))
        self.assertTrue(record.key.startswith("advisory:"))

    def test_unsafe_undated_and_non_feeds(self):
        self.assertEqual(v.parse_rss(rss(date="")), [])
        self.assertEqual(v.parse_rss(rss().replace(b"https://example.com", b"javascript:example")), [])
        for raw in (b'<html/>', b'<rss/>', b'not XML',
                    b'<!DOCTYPE rss [<!ENTITY x "boom">]><rss><channel><item>&x;</item></channel></rss>'):
            with self.subTest(raw=raw), self.assertRaises(Exception):
                v.parse_rss(raw)

    def test_filter_product_severity_dates_and_dedup(self):
        with patch.multiple(config, VULN_PRODUCTS=["Grafana"], VULN_MIN_SEVERITY="high", create=True):
            settings = v.Settings()
        records = [item(rank=2), item(rank=4), item("old", date=NOW-timedelta(days=30)),
                   item("future", date=NOW+timedelta(days=1)), item("low", rank=0),
                   item("other", text="Nagios"), item("substring", text="GrafanaPlus")]
        selected = v.select_advisories(records, settings, NOW)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].rank, 4)

        ordered = v.select_advisories([
            item("high", rank=2),
            item("critical-new", rank=3),
            item("exploited", rank=4, date=NOW-timedelta(days=5)),
            item("critical-old", rank=3, date=NOW-timedelta(days=1)),
        ], settings, NOW)
        self.assertEqual([x.key for x in ordered],
                         ["exploited", "critical-new", "critical-old", "high"])
        text = v.format_report(v.Scan(ordered), settings)
        icons = [line[0] for line in text.splitlines() if line.startswith(("🔴", "🟠", "🟡"))]
        self.assertEqual(icons, ["🔴", "🔴", "🔴", "🟠"])

    def test_routing_literal_phrases_and_priority(self):
        with patch.object(config, 'VULN_KEYWORDS', ["/vuln", "провери уязвимости"], create=True):
            for query in ("/vuln", "ПРОВЕРИ   УЯЗВИМОСТИ", "провери уязвимости latest news"):
                self.assertEqual(detect_intent(query), "vulnerabilities")
            self.assertEqual(detect_intent("/vulnerability"), "normal")
            self.assertEqual(detect_intent("what is a vulnerability?"), "normal")

    def test_format_short_and_partial_not_healthy(self):
        settings = v.Settings()
        text = v.format_report(v.Scan((item(),), ("CERT-EU",)), settings)
        self.assertIn("CVE-2026-12345", text)
        self.assertIn("Grafana vulnerability.", text)
        self.assertNotIn("https://", text)
        self.assertIn("Непълна проверка", text)
        self.assertLess(len(text), 400)
        failed = v.format_report(v.Scan(failed=("CISA KEV", "CERT-EU")), settings)
        self.assertIn("Непълна проверка", failed)
        self.assertNotIn("Няма намерени важни", failed)

    def test_settings_validate_sources_and_limits(self):
        for overrides in ({"VULN_CHECK_INTERVAL": 0}, {"VULN_PRODUCTS": "Grafana"},
                          {"VULN_SOURCES": []}, {"VULN_MIN_SEVERITY": "anything"},
                          {"VULN_SOURCES": [{"name": "x", "type": "kev", "url": "http://example.com"}]}):
            with self.subTest(overrides=overrides), patch.multiple(config, **overrides, create=True), self.assertRaises(ValueError):
                v.Settings()


class MonitorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "state.sqlite3"
        p = patch.multiple(config, VULN_ENABLED=True, VULN_PRODUCTS=["Grafana"],
            VULN_ALERT_GROUPS=["allowed", "unauthorized"], ALLOWED_GROUPS=["allowed"],
            VULN_STATE_FILE=str(self.path), create=True)
        p.start()
        self.addCleanup(p.stop)
        self.monitor = v.VulnerabilityMonitor()

    async def test_source_partial_failure_and_real_http_parse(self):
        sources = [{"name": "KEV", "type": "kev", "url": "https://example.com/kev"},
                   {"name": "RSS", "type": "rss", "url": "https://example.com/rss"}]
        real = httpx.AsyncClient
        def handler(req):
            if req.url.path == "/kev":
                return httpx.Response(200, content=kev())
            return httpx.Response(503)
        with patch.object(config, "VULN_SOURCES", sources, create=True), \
             patch.object(v, "datetime", wraps=datetime) as clock, \
             patch.object(v.httpx, "AsyncClient", side_effect=lambda **kw: real(transport=httpx.MockTransport(handler), **kw)):
            clock.now.return_value = NOW
            result = await self.monitor.scan(v.Settings())
        self.assertEqual(result.failed, ("RSS",))
        self.assertEqual(len(result.items), 1)

    async def test_http_size_limit_and_compression(self):
        real = httpx.AsyncClient
        source = {"name": "KEV", "type": "kev", "url": "https://example.com/kev"}
        for headers in ({}, {"content-encoding": "gzip"}):
            def handler(req):
                return httpx.Response(200, content=b"123456", headers=headers)
            with patch.object(v, "MAX_BYTES", 4), patch.object(v.httpx, "AsyncClient", side_effect=lambda **kw: real(transport=httpx.MockTransport(handler), **kw)), self.assertRaises((ValueError, httpx.DecodingError)):
                await v.fetch_source(source, 1)

    async def test_per_group_restart_dedup_and_escalation(self):
        send = AsyncMock()
        with patch.object(self.monitor, "scan", new=AsyncMock(return_value=v.Scan((item(rank=2),)))):
            await self.monitor.notify_once(send)
            await self.monitor.notify_once(send)
        send.assert_awaited_once()
        self.assertEqual(send.await_args.kwargs, {"group_id": "allowed"})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        fresh = v.VulnerabilityMonitor()
        with patch.object(fresh, "scan", new=AsyncMock(return_value=v.Scan((item(rank=2),)))):
            await fresh.notify_once(send)
        self.assertEqual(send.await_count, 1)
        with patch.object(fresh, "scan", new=AsyncMock(return_value=v.Scan((item(rank=4),)))):
            await fresh.notify_once(send)
        self.assertEqual(send.await_count, 2)

    async def test_failed_delivery_retried_and_second_group_independent(self):
        send = AsyncMock(side_effect=[RuntimeError("Signal down"), None, None])
        with patch.object(self.monitor, "scan", new=AsyncMock(return_value=v.Scan((item(),)))):
            await self.monitor.notify_once(send)
            await self.monitor.notify_once(send)
            with patch.multiple(config, VULN_ALERT_GROUPS=["second"], ALLOWED_GROUPS=["second"]):
                await self.monitor.notify_once(send)
        self.assertEqual(send.await_count, 3)
        self.assertEqual(send.await_args.kwargs, {"group_id": "second"})

    async def test_unsent_overflow_not_marked_and_manual_does_not_consume(self):
        scan = v.Scan((item("CVE-2026-10001"), item("CVE-2026-10002")))
        send = AsyncMock()
        with patch.object(config, "VULN_MAX_ITEMS", 1, create=True), patch.object(self.monitor, "scan", new=AsyncMock(return_value=scan)):
            text = await self.monitor.report()
            self.assertIn("Още: 1", text)
            await self.monitor.notify_once(send)
            await self.monitor.notify_once(send)
            await self.monitor.notify_once(send)
        self.assertEqual(send.await_count, 2)
        self.assertIn("CVE-2026-10001", send.await_args_list[0].args[0])
        self.assertIn("CVE-2026-10002", send.await_args_list[1].args[0])

    async def test_disabled_no_products_or_no_allowed_groups_no_fetch(self):
        for overrides in ({"VULN_ENABLED": False}, {"VULN_PRODUCTS": []}, {"ALLOWED_GROUPS": []}):
            with patch.multiple(config, **overrides), patch.object(self.monitor, "scan", new=AsyncMock()) as scan:
                await self.monitor.notify_once(AsyncMock())
                scan.assert_not_awaited()

    async def test_corrupt_state_prevents_sending(self):
        self.path.write_bytes(b"corrupt database")
        send = AsyncMock()
        with self.assertRaises(Exception):
            await self.monitor.notify_once(send)
        send.assert_not_awaited()

    async def test_monitor_interval_and_main_cancellation(self):
        with patch.object(self.monitor, "notify_once", new=AsyncMock()) as notify, \
             patch.object(v.asyncio, "sleep", new=AsyncMock(side_effect=asyncio.CancelledError)) as sleep:
            with self.assertRaises(asyncio.CancelledError):
                await self.monitor.run(AsyncMock())
            notify.assert_awaited_once()
            sleep.assert_awaited_once_with(v.Settings().interval)

        started = asyncio.Event()
        stopped = []
        async def watch(send):
            started.set()
            try:
                await asyncio.Future()
            finally:
                stopped.append(True)
        async def receive():
            await started.wait()
            raise RuntimeError("receive stopped")
        with patch.object(bot.vulnerability_monitor, "run", side_effect=watch), \
             patch.object(bot, "receive_messages", side_effect=receive), self.assertRaises(RuntimeError):
            await bot.main()
        self.assertEqual(stopped, [True])

    async def test_bot_authorization_and_no_ollama_for_advisories(self):
        def frame(sender, group=None, mentions=None):
            data = {"message": "/vuln"}
            if group:
                data.update(groupInfo={"groupId": "internal"}, mentions=mentions or [])
            return json.dumps({"envelope": {"source": sender, "dataMessage": data}})
        async def frames():
            for value in (frame("stranger"), frame("user"), frame("stranger", "group")):
                yield value
        socket = MagicMock()
        socket.__aiter__.side_effect = frames
        cm = MagicMock()
        cm.__aenter__ = AsyncMock(return_value=socket)
        cm.__aexit__ = AsyncMock(return_value=False)
        with patch.multiple(bot, ALLOWED_USERS=["user"], ALLOWED_GROUPS=["allowed"],
                save_to_memory=MagicMock(), save_bot_to_memory=MagicMock(),
                get_group_memory_key=MagicMock(return_value="group-test"), log_unknown_private_message=MagicMock()), \
             patch.object(bot.websockets, "connect", return_value=cm), \
             patch.object(bot, "find_group", new=AsyncMock(return_value={"id": "allowed"})), \
             patch.object(bot.vulnerability_monitor, "report", new=AsyncMock(return_value="Кратка справка")) as report, \
             patch.object(bot, "ask_ollama", new=AsyncMock()) as llm, \
             patch.object(bot, "send_signal", new=AsyncMock()) as send, \
             patch.object(bot.asyncio, "sleep", new=AsyncMock(side_effect=asyncio.CancelledError)):
            with self.assertRaises(asyncio.CancelledError):
                await bot.receive_messages()
        report.assert_awaited_once()
        llm.assert_not_awaited()
        send.assert_awaited_once_with("Кратка справка", recipient="user")
