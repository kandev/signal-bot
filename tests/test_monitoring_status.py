import unittest
from unittest.mock import AsyncMock, patch

import httpx

import bot
import monitoring
from intent_router import detect_intent
from monitoring_errors import monitoring_error


class MonitoringStatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_analysis_uses_both_systems(self):
        for question in ("анализирай алармите", "проблеми в Забикс", "Zabbix alarms"):
            self.assertEqual(detect_intent(question), "nagios")
        nagios = {"servers": [{"server": "A", "ok": True}],
                  "incidents": [{"server": "A", "host": "web", "state": "DOWN"}]}
        zabbix = [("B", ([(5, 1, ["web"], "Offline")], None)), ("C", (None, "HTTP 403"))]
        with patch.object(monitoring.config, "NAGIOS_SERVERS", [{"name": "A"}]), \
             patch.object(monitoring, "get_nagios_problems", return_value=nagios), \
             patch.object(monitoring, "zabbix_results", return_value=zabbix):
            data = await monitoring.get_monitoring_problems()
        for system in ("Nagios", "Zabbix"):
            instance = data["systems"][system][0]
            self.assertEqual(instance["count"], 1)
            self.assertEqual(instance["incidents"][0]["checks"][0]["severity"], 5)
        self.assertEqual(data["systems"]["Zabbix"][1]["error"], "HTTP 403")

    async def test_one_system_failure_keeps_other_report(self):
        with patch.object(bot, "get_nagios_problems", new=AsyncMock(side_effect=ValueError)), \
             patch.object(bot, "zabbix_results", return_value=[("Zabbix", ([], None))]), \
             patch.object(bot, "summarize_status") as summary:
            report = await bot.combined_status()
        summary.assert_not_awaited()
        self.assertIn("Nagios · проверката не успя", report)
        self.assertIn("**Zabbix** · 0 инцидента", report)
        self.assertIn("Непълна проверка", report)

    async def test_disabled_summary_returns_only_report(self):
        with patch.object(bot.config, "NAGIOS_SERVERS", []), \
             patch.object(bot.config, "OLLAMA_SUMMARY_ENABLED", False), \
             patch.object(bot, "zabbix_results", return_value=[("A", ([], None))]), \
             patch.object(bot, "summarize_status") as summary:
            self.assertEqual(await bot.combined_status(), "**A** · 0 инцидента")
        summary.assert_not_awaited()

    async def test_summary_uses_current_report_once(self):
        with patch.object(bot.config, "NAGIOS_SERVERS", []), \
             patch.object(bot, "zabbix_results", return_value=[("A", ([], None))]) as fetch, \
             patch("ollama.post_ollama", return_value={"message": {"content": "Няма аларми! Браво!"}}) as model:
            report = await bot.combined_status()
        fetch.assert_awaited_once()
        self.assertEqual(report, "**A** · 0 инцидента\n\nНяма аларми! Браво!")
        self.assertIn("Поздрави", model.await_args.args[0]["messages"][0]["content"])

    async def test_incident_survives_summary_failure(self):
        alarms = [(5, 1, ["web"], "Offline")]
        with patch.object(bot.config, "NAGIOS_SERVERS", []), \
             patch.object(bot, "zabbix_results", return_value=[("A", (alarms, None))]), \
             patch("ollama.post_ollama", side_effect=TimeoutError) as model:
            report = await bot.combined_status()
        self.assertIn("🔴 web · Offline", report)
        self.assertIn("Активни инциденти: 1", report)
        self.assertIn("Offline", model.await_args.args[0]["messages"][1]["content"])

    def test_errors_distinguish_auth_connection_and_timeout(self):
        request = httpx.Request("GET", "https://monitor.example.com/private")
        for code, expected in ((401, "автентикация"), (403, "отказан достъп")):
            response = httpx.Response(code, request=request)
            exc = httpx.HTTPStatusError("private", request=request, response=response)
            self.assertIn(expected, monitoring_error(exc, "request"))
            self.assertNotIn("private", monitoring_error(exc, "request"))
        self.assertIn("няма връзка", monitoring_error(httpx.ConnectError("private"), "request"))
        self.assertIn("изтекло време", monitoring_error(httpx.ReadTimeout("private"), "request"))
