import asyncio
import json
import os
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import bot
import config
import ollama
import memory
import audit
import nagios
import weather
from intent_router import detect_intent


def response(content='', calls=None):
    return {'message': {'role':'assistant', 'content':content, 'tool_calls':calls or []}}


def call(name, args=None):
    return {'function': {'name':name, 'arguments':{} if args is None else args}}


class RouterTests(unittest.TestCase):
    def test_examples(self):
        for query, want in [
            ('should i drink coffee?', 'normal'), ('what is OSPF?', 'normal'),
            ('what is Nagios?', 'normal'), ('какво е Nagios?', 'normal'),
            ('forecast for sales tomorrow', 'normal'), ('sales forecast tomorrow', 'normal'),
            ('what is the CPU temperature?', 'normal'), ('нямам време днес','normal'),
            ('каква е температурата на процесора?', 'normal'),
            ('what is the weather today?', 'weather'), ('каква е температурата навън?', 'weather'),
            ('will it rain in Sofia?', 'weather'), ('forecast for tomorrow','weather'),
            ('are there any problems?', 'nagios'), ('има ли проблеми?', 'nagios'),
            ('which hosts are down?', 'nagios'), ('weather and Nagios status', 'normal'),
        ]:
            with self.subTest(query=query):
                self.assertEqual(detect_intent(query), want)


class AuthTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.stack = patch.multiple(ollama, OLLAMA_PROTOCOL='https', OLLAMA_HOST='ai-core.example.com', OLLAMA_PORT=443, OLLAMA_USERNAME='test', OLLAMA_PASSWORD='test-secret', OLLAMA_CA_FILE='', OLLAMA_SSL_VERIFY=True)
        self.stack.start(); self.addCleanup(self.stack.stop)

    def test_tls_and_auth(self):
        url, auth, verify = ollama.ollama_connection()
        self.assertEqual(url, 'https://ai-core.example.com:443/api/chat')
        self.assertIsInstance(auth, httpx.BasicAuth)
        self.assertEqual(verify.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(verify.check_hostname)

    def test_ssl_verify_disabled_ignores_ca(self):
        with patch.multiple(ollama, OLLAMA_SSL_VERIFY=False, OLLAMA_CA_FILE='/nonexistent.pem'):
            with patch.object(ollama.ssl, 'create_default_context') as context:
                url, auth, verify = ollama.ollama_connection()
                self.assertIs(verify, False)
                self.assertIsInstance(auth, httpx.BasicAuth)
                context.assert_not_called()

    def test_custom_ca_when_enabled(self):
        with patch.object(ollama, 'OLLAMA_CA_FILE', '/custom-ca.pem'):
            with patch.object(ollama.ssl, 'create_default_context') as context:
                self.assertIs(ollama.ollama_connection()[2], context.return_value)
                context.assert_called_once_with(cafile='/custom-ca.pem')

    def test_invalid_ssl_verify_rejected(self):
        with patch.object(ollama, 'OLLAMA_SSL_VERIFY', 'false'), self.assertRaises(ValueError):
            ollama.ollama_connection()

    def test_env_boolean_parsing(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIs(config._env_bool('OLLAMA_SSL_VERIFY', True), True)
        for value, expected in [('false', False), ('0', False), ('NO', False), ('off', False), (' true ', True), ('1', True), ('yes', True), ('on', True)]:
            with self.subTest(value=value), patch.dict(os.environ, {'OLLAMA_SSL_VERIFY':value}):
                self.assertIs(config._env_bool('OLLAMA_SSL_VERIFY', True), expected)
        with patch.dict(os.environ, {'OLLAMA_SSL_VERIFY':'typo'}), self.assertRaises(ValueError):
            config._env_bool('OLLAMA_SSL_VERIFY', True)

    async def test_ssl_verify_disabled_on_both_requests(self):
        requests = []
        def handler(req):
            requests.append(req)
            self.assertEqual(req.headers['Authorization'], 'Basic dGVzdDp0ZXN0LXNlY3JldA==')
            return httpx.Response(200, json=response(calls=[call('get_default_weather')]) if len(requests)==1 else response('22 C'))
        real_client = httpx.AsyncClient
        def factory(**kwargs):
            self.assertIs(kwargs['verify'], False)
            return real_client(transport=httpx.MockTransport(handler), **kwargs)
        with patch.object(ollama, 'OLLAMA_SSL_VERIFY', False), patch.object(ollama.httpx,'AsyncClient',side_effect=factory), patch.object(ollama,'build_messages',return_value=[]), patch.object(ollama,'get_weather',new=AsyncMock(return_value={'current':{'temperature':22}})):
            self.assertEqual(await ollama.ask_ollama('weather today','key','weather'),'22 C')
        self.assertEqual(len(requests),2)

    def test_refuse_plaintext_password(self):
        with patch.object(ollama,'OLLAMA_PROTOCOL','http'), self.assertRaises(ValueError):
            ollama.ollama_connection()

    def test_refuse_partial_credentials(self):
        with patch.object(ollama,'OLLAMA_PASSWORD',''), self.assertRaises(ValueError):
            ollama.ollama_connection()

    def test_refuse_injected_host(self):
        with patch.object(ollama,'OLLAMA_HOST','a.example@evil.example/path'), self.assertRaises(ValueError):
            ollama.ollama_connection()

    async def test_real_httpx_auth_on_both_requests(self):
        requests = []
        def handler(req):
            requests.append(req)
            self.assertEqual(req.headers['Authorization'], 'Basic dGVzdDp0ZXN0LXNlY3JldA==')
            self.assertEqual(req.url.scheme,'https')
            if len(requests)==1:
                return httpx.Response(200,json=response(calls=[call('get_default_weather')]))
            return httpx.Response(200,json=response('22 C'))
        real_client = httpx.AsyncClient
        def factory(**kwargs):
            self.assertFalse(kwargs['follow_redirects'])
            self.assertFalse(kwargs['trust_env'])
            self.assertTrue(kwargs['verify'].check_hostname)
            return real_client(transport=httpx.MockTransport(handler), **kwargs)
        with patch.object(ollama.httpx,'AsyncClient',side_effect=factory), patch.object(ollama,'build_messages',return_value=[]), patch.object(ollama,'get_weather',new=AsyncMock(return_value={'current':{'temperature':22}})):
            self.assertEqual(await ollama.ask_ollama('weather today','key','weather'),'22 C')
        self.assertEqual(len(requests),2)
        self.assertEqual(json.loads(requests[1].content)['messages'][-1]['tool_name'],'get_default_weather')


class ToolTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        p=patch.object(ollama,'build_messages',side_effect=lambda *a:[{'role':'user','content':'question'}]);p.start();self.addCleanup(p.stop)
        self.post=AsyncMock();p=patch.object(ollama,'post_ollama',self.post);p.start();self.addCleanup(p.stop)
        self.weather=AsyncMock(return_value={'current':{'temperature':22}});p=patch.object(ollama,'get_weather',self.weather);p.start();self.addCleanup(p.stop)
        self.nagios=AsyncMock(return_value={'systems':{}});p=patch.object(ollama,'get_monitoring_problems',self.nagios);p.start();self.addCleanup(p.stop)

    async def test_normal_has_no_tools(self):
        self.post.return_value=response('coffee')
        self.assertEqual(await ollama.ask_ollama('coffee','key','normal'),'coffee')
        self.assertNotIn('tools',self.post.call_args.args[0]);self.weather.assert_not_awaited()

    async def test_normal_rejects_tool(self):
        self.post.return_value=response(calls=[call('get_default_weather')])
        with self.assertRaises(RuntimeError): await ollama.ask_ollama('coffee','key','normal')
        self.weather.assert_not_awaited()

    async def test_required_tool(self):
        self.post.return_value=response('made up')
        with self.assertRaises(RuntimeError): await ollama.ask_ollama('weather','key','weather')

    async def test_wrong_family_no_partial_execution(self):
        self.post.return_value=response(calls=[call('get_default_weather'),call('get_monitoring_problems')])
        with self.assertRaises(RuntimeError): await ollama.ask_ollama('weather','key','weather')
        self.weather.assert_not_awaited(); self.nagios.assert_not_awaited()

    async def test_invalid_args(self):
        self.post.return_value=response(calls=[call('get_weather',{'location':123})])
        with self.assertRaises(RuntimeError): await ollama.ask_ollama('weather','key','weather')
        self.weather.assert_not_awaited()

    async def test_failed_weather_not_forwarded(self):
        self.post.return_value=response(calls=[call('get_default_weather')]); self.weather.return_value={'error':'not found'}
        with self.assertRaises(RuntimeError): await ollama.ask_ollama('weather','key','weather')
        self.assertEqual(self.post.await_count,1)

    async def test_tool_limit(self):
        self.post.return_value=response(calls=[call('get_default_weather')]*5)
        with self.assertRaises(RuntimeError): await ollama.ask_ollama('weather','key','weather')
        self.weather.assert_not_awaited()

    async def test_second_round_rejected(self):
        self.post.return_value=response(calls=[call('get_default_weather')])
        with self.assertRaises(RuntimeError): await ollama.ask_ollama('weather','key','weather')
        self.assertEqual(self.weather.await_count,1)

    async def test_successful_nagios(self):
        self.post.side_effect=[response(calls=[call('get_monitoring_problems')]),response('OK')]
        self.assertEqual(await ollama.ask_ollama('any problems','key','nagios'),'OK')
        self.nagios.assert_awaited_once();self.weather.assert_not_awaited()
        for c in self.post.call_args_list:
            self.assertIs(c.args[0]['think'],config.OLLAMA_THINK)
            self.assertEqual(c.args[0]['keep_alive'],-1)


class MemoryTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup); self.root=Path(t.name)
        p=patch.object(memory,'MEMORY_DIR',str(self.root/'memory'));p.start();self.addCleanup(p.stop)

    def test_isolation_and_permissions(self):
        a=memory.get_private_memory_key('+123');b=memory.get_group_memory_key('group.X')
        memory.save_to_memory(a,'+123','A',None,'private'); memory.save_bot_to_memory(b,'G','group')
        self.assertIn('private',memory.load_memory(a));self.assertNotIn('group',memory.load_memory(a))
        self.assertNotIn('private',memory.load_memory(b)); self.assertEqual(memory.get_memory_path(a).stat().st_mode & 0o777,0o600)

    def test_migration_collision(self):
        g1,g2='group.A+B=','group.A/B='
        with patch.object(memory,'ALLOWED_GROUPS',[g1,g2]):
            root=memory._ensure_memory_dir();old=root/'group_group.A_B_.txt';old.write_text('ambiguous')
            a=memory.get_group_memory_key(g1);b=memory.get_group_memory_key(g2)
            self.assertNotEqual(a,b);self.assertEqual(memory.load_memory(a),'');self.assertTrue(old.exists())

    def test_no_traversal(self):
        with self.assertRaises(ValueError):memory.get_memory_path('../evil')

    def test_line_limit(self):
        key=memory.get_private_memory_key('+123');memory.get_memory_path(key).write_text('1\n2\n3\n')
        with patch.object(memory,'MEMORY_LINES',2):self.assertEqual(memory.load_memory(key),'2\n3\n')
        with patch.object(memory,'MEMORY_LINES',0):self.assertEqual(memory.load_memory(key),'')

    def test_context_boundaries(self):
        with patch.object(ollama,'load_system_prompt',return_value='rules'),patch.object(ollama,'load_system_memory',return_value='facts'),patch.object(ollama,'load_memory',return_value='private fake marker'):
            m=ollama.build_messages('coffee','key')
        self.assertEqual([x['role'] for x in m],['system','user']);self.assertNotIn('private',m[0]['content']); self.assertEqual(json.loads(m[1]['content'])['CURRENT USER REQUEST'],'coffee')

    def test_audit_escapes(self):
        path=self.root/'audit.log'
        with patch.object(audit,'UNKNOWN_MESSAGES_FILE',str(path)):
            audit.log_unknown_private_message('x\r\ny','name\u202e','first\nsecond\x1b')
        self.assertEqual(len(path.read_text().splitlines()),1);self.assertNotIn('\x1b',path.read_text());self.assertEqual(path.stat().st_mode & 0o777,0o600)


class ExternalTests(unittest.IsolatedAsyncioTestCase):
    async def test_nagios_numeric_state(self):
        def handler(req):
            if 'servicelist' in str(req.url):
                return httpx.Response(200,json={'data':{'servicelist':{'h':{'ping':{'status':16,'plugin_output':'test'}},'up':{'pending':{'status':1}}}}})
            return httpx.Response(200,json={'data':{'hostlist':{'h':{'status':4,'plugin_output':'OK misleading'},'up':{'status':2},'lost':{'status':8,'plugin_output':'DOWN misleading'}}}})
        real=httpx.AsyncClient
        with patch.object(config, 'NAGIOS_SERVERS', [{'name':'test', 'host':'192.0.2.1'}], create=True), patch.object(nagios.httpx,'AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(handler),**kw)):
            r=await nagios.get_nagios_problems()
        self.assertEqual(r['total_incidents'],3);self.assertEqual(r['critical'],1);self.assertEqual(r['unknown'],2);self.assertEqual(r['incidents'][0]['state'],'DOWN')

    async def test_weather_missing_data(self):
        def handler(req):
            if 'search' in str(req.url):return httpx.Response(200,json={'results':[{'name':'Plovdiv','country':'Bulgaria','latitude':42,'longitude':24}]})
            return httpx.Response(200,json={})
        real=httpx.AsyncClient
        with patch.object(weather.httpx,'AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(handler),**kw)):
            with self.assertRaises(RuntimeError): await weather.get_weather('Plovdiv')


class SignalTests(unittest.IsolatedAsyncioTestCase):
    async def test_authorization_and_delivery(self):
        from unittest.mock import MagicMock
        allowed = "+15550100001"
        group_id = "group.test-group"
        stranger = '+999000'
        def msg(source, text, group=None, mentions=None):
            dm = {'message': text}
            if group is not None:
                dm['groupInfo'] = {'groupId': group, 'groupName': 'Group'}
                dm['mentions'] = mentions
            return json.dumps({'envelope': {'source': source, 'dataMessage': dm}})
        frames = [
            'null', json.dumps({'envelope':None}),
            msg('+15550100002','echo','allowed',[{'number':'+15550100002'}]),
            msg(stranger,'unauthorized'),
            msg(allowed,'unknown group','unknown',[{'number':'+15550100002'}]),
            msg(stranger,'passive','allowed',None),
            msg(stranger,'group question','allowed',[{'number':'+15550100002'}]),
            msg(allowed,'coffee'),
        ]
        async def frames_iter():
            for f in frames: yield f
        socket = MagicMock(); socket.__aiter__.side_effect = frames_iter
        cm = MagicMock(); cm.__aenter__ = AsyncMock(return_value=socket); cm.__aexit__ = AsyncMock(return_value=False)
        with tempfile.TemporaryDirectory() as root:
            with patch.object(memory,'MEMORY_DIR',root), patch.object(bot,'ALLOWED_USERS',[allowed]), patch.object(bot,'ALLOWED_GROUPS',[group_id]), patch.object(bot,'SIGNAL_NUMBER',"+15550100002"), patch.object(bot.websockets,'connect',return_value=cm), patch.object(bot.asyncio,'sleep',new=AsyncMock(side_effect=asyncio.CancelledError)), patch.object(bot,'find_group',new=AsyncMock(side_effect=lambda gid: {'id':group_id} if gid=='allowed' else {'id':'not-allowed'})), patch.object(bot,'ask_ollama',new=AsyncMock(return_value='reply')) as ask, patch.object(bot,'send_signal',new=AsyncMock()) as send, patch.object(bot,'log_unknown_private_message') as log:
                with self.assertRaises(asyncio.CancelledError): await bot.receive_messages()
                self.assertEqual(ask.await_count,2);self.assertEqual(send.await_count,2)
                log.assert_called_once()
                self.assertEqual(send.await_args_list[0].kwargs, {'group_id':group_id})
                self.assertEqual(send.await_args_list[1].kwargs, {'recipient':allowed})
                group = memory.load_memory(memory.get_group_memory_key(group_id))
                private = memory.load_memory(memory.get_private_memory_key(allowed))
                self.assertIn('passive',group); self.assertIn('group question',group); self.assertIn('Bot',group)
                self.assertIn('coffee',private); self.assertNotIn('group question',private)
                self.assertNotIn('echo',group);self.assertNotIn('unknown group',group)


if __name__ == '__main__': unittest.main()
