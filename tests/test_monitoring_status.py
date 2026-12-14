import unittest
from unittest.mock import AsyncMock, patch

import httpx

import bot
from monitoring_errors import monitoring_error


class MonitoringStatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_one_system_failure_keeps_other_report(self):
        with patch.object(bot, "get_nagios_problems", new=AsyncMock(side_effect=ValueError)), \
             patch.object(bot, "zabbix_status", new=AsyncMock(return_value="Zabbix · 2 аларми")):
            report = await bot.combined_status()
        self.assertIn("Nagios · проверката не успя", report)
        self.assertIn("Zabbix · 2 аларми", report)

    def test_errors_distinguish_auth_connection_and_timeout(self):
        request = httpx.Request("GET", "https://monitor.example.com/private")
        for code, expected in ((401, "автентикация"), (403, "отказан достъп")):
            response = httpx.Response(code, request=request)
            exc = httpx.HTTPStatusError("private", request=request, response=response)
            self.assertIn(expected, monitoring_error(exc, "request"))
            self.assertNotIn("private", monitoring_error(exc, "request"))
        self.assertIn("няма връзка", monitoring_error(httpx.ConnectError("private"), "request"))
        self.assertIn("изтекло време", monitoring_error(httpx.ReadTimeout("private"), "request"))
