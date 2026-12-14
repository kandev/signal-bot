import json
import unittest
from unittest.mock import patch

import httpx

import zabbix


class ZabbixTests(unittest.IsolatedAsyncioTestCase):
    async def test_report_sorts_alarms_and_shows_partial_failure(self):
        servers = [
            {"name": "A", "url": "https://a.example.com/api_jsonrpc.php", "api_token": "fixture-a"},
            {"name": "B", "url": "https://b.example.com/api_jsonrpc.php", "api_token": "fixture-b"},
        ]
        client = httpx.AsyncClient

        def respond(request):
            payload = json.loads(request.content)
            self.assertEqual(payload["method"], "problem.get")
            self.assertIs(payload["params"]["recent"], False)
            if request.url.host == "b.example.com":
                self.assertEqual(request.headers["Authorization"], "Bearer fixture-b")
                return httpx.Response(200, json={"error": {"message": "fixture-b"}})
            self.assertEqual(request.headers["Authorization"], "Bearer fixture-a")
            return httpx.Response(200, json={"result": [
                {"name": "Disk warning", "severity": "2", "eventid": "12"},
                {"name": "Service down", "severity": "5", "eventid": "11"},
            ]})

        with patch.object(zabbix.config, "ZABBIX_SERVERS", servers, create=True), patch.object(
            zabbix.httpx, "AsyncClient",
            side_effect=lambda **kwargs: client(transport=httpx.MockTransport(respond), **kwargs),
        ):
            report = await zabbix.zabbix_status()

        self.assertIn("1/2", report)
        self.assertIn("2 активни аларми", report)
        self.assertIn("B · недостъпен", report)
        self.assertLess(report.index("Service down"), report.index("Disk warning"))
        self.assertNotIn("fixture-b", report)
