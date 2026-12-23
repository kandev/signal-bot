import json
import ssl
import unittest
from unittest.mock import patch

import httpx

import zabbix


class ZabbixTests(unittest.IsolatedAsyncioTestCase):
    async def test_report_sorts_alarms_and_shows_partial_failure(self):
        servers = [
            {"name": "A", "url": "https://a.example.com/api_jsonrpc.php", "api_token": "fixture-a"},
            {"name": "B", "url": "https://b.example.com/api_jsonrpc.php", "api_token": "fixture-b",
             "verify_tls": False},
            {"name": "C", "url": "http://c.example.com/zabbix/api_jsonrpc.php", "api_token": "fixture-c",
             "ca_file": "/unused.pem"},
        ]
        client = httpx.AsyncClient

        def respond(request):
            payload = json.loads(request.content)
            if payload["method"] == "trigger.get":
                self.assertIs(payload["params"]["monitored"], True)
                self.assertEqual(payload["params"]["triggerids"], ["21", "22", "23", "26"])
                return httpx.Response(200, json={"result": [
                    {"triggerid": "26", "hosts": [{"host": "maintenance", "maintenance_status": "1"}]},
                    {"triggerid": "22", "hosts": [{"host": "disk-01"}, {"name": "Web node"}]},
                    {"triggerid": "21", "hosts": [{"name": "Web node", "host": "web-01"}]},
                ]})
            self.assertEqual(payload["method"], "problem.get")
            self.assertIs(payload["params"]["recent"], False)
            self.assertIs(payload["params"]["suppressed"], False)
            self.assertIs(payload["params"]["acknowledged"], False)
            if request.url.host == "c.example.com":
                self.assertEqual(request.url.scheme, "http")
                return httpx.Response(200, json={"result": []})
            if request.url.host == "b.example.com":
                self.assertEqual(request.headers["Authorization"], "Bearer fixture-b")
                return httpx.Response(200, json={"error": {"message": "fixture-b"}})
            self.assertEqual(request.headers["Authorization"], "Bearer fixture-a")
            return httpx.Response(200, json={"result": [
                {"name": "Disk warning", "severity": "2", "eventid": "12", "objectid": "22"},
                {"name": "Service down", "severity": "5", "eventid": "11", "objectid": "21"},
                {"name": "Disabled", "severity": "5", "eventid": "13", "objectid": "23"},
                {"name": "Muted", "severity": "5", "eventid": "14", "objectid": "24", "suppressed": "1"},
                {"name": "Ack", "severity": "5", "eventid": "15", "objectid": "25", "acknowledged": 1},
                {"name": "Maintenance", "severity": "5", "eventid": "16", "objectid": "26"},
            ]})

        with patch.object(zabbix.config, "ZABBIX_SERVERS", servers, create=True), patch.object(
            zabbix.httpx, "AsyncClient",
            side_effect=lambda **kwargs: client(transport=httpx.MockTransport(respond), **kwargs),
        ) as make_client:
            report = await zabbix.zabbix_status()

        verification = [call.kwargs["verify"] for call in make_client.call_args_list]
        self.assertIsInstance(verification[0], ssl.SSLContext)
        self.assertEqual(verification[0].verify_mode, ssl.CERT_REQUIRED)
        self.assertIs(verification[1], False)
        self.assertIs(verification[2], False)
        self.assertTrue(report.startswith("**A** · 2 инцидента\n"))
        self.assertTrue(report.endswith("**C** · 0 инцидента"))
        self.assertIn("**B** · ⚫ недостъпен", report)
        self.assertLess(report.index("Service down"), report.index("Disk warning"))
        self.assertIn("🔴 Web node · Service down • Disk warning", report.splitlines())
        self.assertEqual(report.count("Web node"), 1)
        self.assertIn("🟣 disk-01 · Disk warning", report.splitlines())
        self.assertNotIn("fixture-b", report)
        self.assertNotIn("Disabled", report)
