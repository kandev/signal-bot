import logging
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import httpx
import ollama
import ollama_log


class OllamaLogTests(unittest.IsolatedAsyncioTestCase):
    async def test_private_diagnostics(self):
        logger = logging.Logger("test")
        client = httpx.AsyncClient
        replies = iter([httpx.Response(200, json={"message": {"content": "private reply"}}),
                        httpx.Response(401, text="private error")])
        transport = httpx.MockTransport(lambda request: next(replies))
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "ollama.log"
            with patch.dict(os.environ, OLLAMA_LOG_FILE=str(path)), patch.object(ollama_log, "logger", logger), \
                 patch.object(ollama, "build_messages", return_value=[{"content": "private prompt"}]), \
                 patch.object(ollama, "ollama_connection", return_value=("https://example.com/api/chat", None, True)), \
                 patch.object(httpx, "AsyncClient", side_effect=lambda **kw: client(transport=transport, **kw)):
                self.assertEqual(await ollama.ask_ollama("private", "key", "normal"), "private reply")
                with self.assertRaises(httpx.HTTPStatusError):
                    await ollama.ask_ollama("private", "key", "normal")
                for handler in logger.handlers:
                    handler.close()
            text = path.read_text(encoding="utf-8")
            self.assertIn("HTTP status=401", text)
            self.assertIn("RESPONSE chars=13", text)
            self.assertIn("FAILED error=HTTPStatusError", text)
            self.assertNotIn("private", text)

    def test_unwritable_file(self):
        with patch.object(ollama_log, "logger", logging.Logger("test")), \
             patch.object(ollama_log, "PrivateLog", side_effect=PermissionError):
            ollama_log.log_event("START")
