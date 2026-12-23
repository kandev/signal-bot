import unittest
from unittest.mock import patch
import httpx
import config
import nagios


class MultiNagiosTests(unittest.IsolatedAsyncioTestCase):
    def test_ignored_hosts_and_services(self):
        for flag, value in (("problem_has_been_acknowledged", True), ("checks_enabled", False),
                            ("notifications_enabled", "0"), ("scheduled_downtime_depth", "2")):
            with self.subTest(flag=flag):
                hosts = {"a": {"status": 4, flag: value}, "b": {"status": 2}}
                services = {"a": {"ping": {"status": 16}},
                            "b": {"disk": {"status": 16, flag: value}, "cpu": {"status": 4}}}
                report = nagios.parse_lists({"data": {"servicelist": services}},
                                            {"data": {"hostlist": hosts}}, "test")
                self.assertEqual(report["total_incidents"], 1)
                self.assertEqual(report["incidents"][0]["service"], "cpu")

    def test_freshness(self):
        now = 1800000000
        data = {'result': {'query_time': now * 1000, 'last_data_update': (now - 301) * 1000}}
        self.assertIn('стари данни', nagios.freshness_warning(data, now))
        self.assertIn('стар API', nagios.freshness_warning(data, now + 301))
        self.assertFalse(nagios.freshness_warning({}, now))

    async def test_parallel_aggregation_and_partial_failure(self):
        servers = [dict(name='A', host='192.0.2.1', auth='basic', username='monitor', password='test'),
                   dict(name='B', host='192.0.2.2', auth='digest', username='monitor', password='test', cgi_path='/nagios/statusjson.cgi'),
                   dict(name='C', host='192.0.2.3')]
        real = httpx.AsyncClient
        seen = []
        def handler(req):
            self.assertIn('no-cache', req.headers['cache-control'])
            host = req.url.host
            auth = req.headers.get('authorization', '')
            seen.append((host, req.url.path, auth))
            if host == '192.0.2.3':
                return httpx.Response(503)
            if host == '192.0.2.1':
                assert auth == 'Basic bW9uaXRvcjp0ZXN0'
            if host == '192.0.2.2' and not auth:
                return httpx.Response(401, headers={'WWW-Authenticate':'Digest realm="test", nonce="nonce", algorithm=MD5, qop="auth"'})
            if host == '192.0.2.2':
                assert auth.startswith('Digest ') and req.url.path == '/nagios/statusjson.cgi'
            key = req.url.params['query']
            value = {'same-host': {'status':4}} if key == 'hostlist' else {'same-host':{'ping':{'status':16}}}
            return httpx.Response(200, json={'data':{key:value}})
        with patch.object(config, 'NAGIOS_SERVERS', servers), patch.object(nagios.httpx, 'AsyncClient', side_effect=lambda **kw:real(transport=httpx.MockTransport(handler), **kw)):
            result = await nagios.get_nagios_problems()
        self.assertEqual(result['servers_ok'], 2)
        self.assertEqual(result['servers_failed'], 1)
        self.assertEqual(result['total_incidents'], 2)
        self.assertEqual(result['problem_services'], 2)
        self.assertEqual(result['total_hosts'], 2)
        self.assertEqual({p['server'] for p in result['incidents']}, {'A','B'})
        self.assertFalse(result['complete'])
        report = nagios.format_status_report(result)
        self.assertTrue(report.startswith('**A** · 1 инцидент\n'))
        self.assertIn('**C** · ⚫ недостъпен (HTTP 503)', report)
        self.assertEqual(report.count('🔴 same-host · отпаднал • ping'), 2)
        self.assertNotIn('Отговорили сървъри', report)
        self.assertNotIn('Всички хостове и услуги работят.', report)
        self.assertTrue(any(x[2].startswith('Digest ') for x in seen))

    async def test_all_failed_not_healthy(self):
        with patch.object(config,'NAGIOS_SERVERS',[{'name':'A','host':'bad/host'}]):
            result = await nagios.get_nagios_problems()
        self.assertFalse(result['complete'])
        self.assertEqual(result['servers_ok'],0)
        self.assertNotIn('Всички хостове и услуги работят.', nagios.format_status_report(result))

    async def test_all_ok(self):
        server={'name':'A','host':'192.0.2.1'}
        real=httpx.AsyncClient
        def handler(req):
            key=req.url.params['query']
            return httpx.Response(200,json={'data':{key: {'h':{'status':2}} if key=='hostlist' else {'h':{'ping':{'status':2}}}}})
        with patch.object(config,'NAGIOS_SERVERS',[server]), patch.object(nagios.httpx,'AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(handler),**kw)):
            result=await nagios.get_nagios_problems()
        self.assertTrue(result['complete'])
        self.assertEqual('**A** · 0 инцидента', nagios.format_status_report(result))

    def test_invalid_auth_and_path(self):
        base={'name':'A','host':'192.0.2.1'}
        for extra in ({'auth':'basic'}, {'auth':'invalid'}, {'cgi_path':'//evil.example'}, {'cgi_path':'/x/../y'}, {'ssl_verify':'false'}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                nagios.connection({**base, **extra})

    def test_unique_server_names(self):
        with patch.object(config,'NAGIOS_SERVERS',[{'name':'A'},{'name':'A'}]), self.assertRaises(ValueError):
            nagios.configured_servers()

    def test_legacy_config(self):
        with patch.object(config,'NAGIOS_SERVERS',None), patch.object(config,'NAGIOS_HOST','192.0.2.50',create=True):
            self.assertEqual(nagios.configured_servers()[0]['host'],'192.0.2.50')
