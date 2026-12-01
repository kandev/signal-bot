import unittest
from unittest.mock import AsyncMock, patch
import httpx
import web_tools
import ollama
import intent_router
from intent_router import detect_intent

class WebTests(unittest.IsolatedAsyncioTestCase):
    def test_public_urls_only(self):
        for url in ('http://127.0.0.1/', 'http://169.254.169.254/', 'http://192.168.1.1/', 'http://[::1]/', 'http://[::ffff:8.8.8.8]/', 'http://example.com:8080/', 'http://user:pass@example.com/', 'http://test.local/'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                web_tools.parse_public_url(url)
        self.assertEqual(str(web_tools.parse_public_url('https://example.com/a#x')), 'https://example.com/a')

    async def test_dns_private_or_mixed_rejected(self):
        loop=__import__('asyncio').get_running_loop()
        records=[(2,1,6,'',('8.8.8.8',443)),(2,1,6,'',('10.0.0.1',443))]
        with patch.object(loop,'getaddrinfo',new=AsyncMock(return_value=records)):
            with self.assertRaises(ValueError):
                await web_tools.resolve_public(httpx.URL('https://example.com'))

    def test_routing(self):
        self.assertEqual(detect_intent('/web latest news'), 'web')
        self.assertEqual(detect_intent('read https://example.com'), 'web')

    def test_configured_search_keywords(self):
        with patch.object(intent_router, 'WEB_SEARCH_KEYWORDS',
                          ['потърси', 'провери онлайн', 'lookup', 'c++']):
            for query in ('ПОТЪРСИ Debian', 'Моля, потърси Debian',
                          'Провери   онлайн Debian', 'lookup Debian',
                          'c++ documentation', 'потърси Nagios status'):
                with self.subTest(query=query):
                    self.assertEqual(detect_intent(query), 'web')
            for query in ('потърсих Debian', 'lookups', 'c documentation'):
                with self.subTest(query=query):
                    self.assertEqual(detect_intent(query), 'normal')

    def test_empty_keywords_preserve_existing_routes(self):
        with patch.object(intent_router, 'WEB_SEARCH_KEYWORDS', []):
            self.assertEqual(detect_intent('потърси Debian'), 'normal')
            self.assertEqual(detect_intent('/web Debian'), 'web')
            self.assertEqual(detect_intent('https://example.com'), 'web')
            self.assertEqual(detect_intent('search the web for Debian'), 'web')

    async def test_web_disabled(self):
        with patch.object(ollama,'WEB_ENABLED',False):
            with self.assertRaises(RuntimeError):
                await ollama.ask_web('read https://example.com', [{'role':'system','content':'rules'}])

    async def test_unauthorized_url_rejected(self):
        reply={'message':{'tool_calls':[{'function':{'name':'fetch_webpage','arguments':{'url':'https://example.org/'}}}]}}
        with patch.object(ollama,'WEB_ENABLED',True), patch.object(ollama,'post_ollama',new=AsyncMock(return_value=reply)), patch.object(ollama,'fetch_webpage',new=AsyncMock()) as fetch:
            with self.assertRaises(RuntimeError):
                await ollama.ask_web('read https://example.com/', [{'role':'system','content':'rules'}])
            fetch.assert_not_awaited()

    async def test_search_then_fetch(self):
        replies=[{'message':{'tool_calls':[{'function':{'name':'search_web','arguments':{}}}]}}, {'message':{'tool_calls':[{'function':{'name':'fetch_webpage','arguments':{'url':'https://example.com/'}}}]}}, {'message':{'content':'answer'}}]
        with patch.object(ollama,'WEB_ENABLED',True), patch.object(ollama,'WEB_SEARCH_ENABLED',True), patch.object(ollama,'post_ollama',new=AsyncMock(side_effect=replies)), patch.object(ollama,'search_web',new=AsyncMock(return_value={'results':[{'url':'https://example.com/'}]})) as search, patch.object(ollama,'fetch_webpage',new=AsyncMock(return_value={'url':'https://example.com/','text':'public text'})):
            answer=await ollama.ask_web('/web search term', [{'role':'system','content':'rules'}])
            search.assert_awaited_once_with('search term')
            self.assertIn('https://example.com/',answer)
