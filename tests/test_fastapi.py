"""FastAPI/Starlette middleware: pure ASGI, so no framework import ever
happens -- these tests drive it with plain scope/receive/send doubles,
mirroring tests/test_middleware.py's WSGI/ASGI style for the core SDK."""

import asyncio
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "adapters"))
import realuptime_errors  # noqa: E402
from realuptime_errors_fastapi import FastApiMiddleware  # noqa: E402


class FakeRoute:
    def __init__(self, path):
        self.path = path


class TestFastApiMiddleware(unittest.TestCase):
    def setUp(self):
        self.batches = []

        def opener(url, body):
            self.batches.append(json.loads(body))
            return 200, json.dumps(
                {"accepted": 1, "droppedOverQuota": 0, "overQuota": False, "quota": {"used": 1, "limit": 10000, "resetsAt": "2026-09-01T00:00:00.000Z"}}
            ).encode()

        realuptime_errors.init(dsn="https://x/api/errors/v1/ingest/rue_a", capture_unhandled=False, background=False, _opener=opener, _log=lambda m: None)

    def tearDown(self):
        realuptime_errors._close()

    def test_passes_through_a_successful_call(self):
        calls = []

        async def app(scope, receive, send):
            calls.append(scope)

        wrapped = FastApiMiddleware(app)
        asyncio.run(wrapped({"type": "http", "method": "GET", "path": "/ok"}, None, None))
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.batches, [])

    def test_captures_method_and_raw_path_and_reraises(self):
        async def app(scope, receive, send):
            raise RuntimeError("endpoint boom")

        wrapped = FastApiMiddleware(app)
        with self.assertRaises(RuntimeError):
            asyncio.run(wrapped({"type": "http", "method": "GET", "path": "/orders/42"}, None, None))
        event = self.batches[0]["events"][0]
        self.assertEqual(event["request"], {"method": "GET", "path": "/orders/42"})

    def test_prefers_the_resolved_route_template_over_the_raw_path(self):
        async def app(scope, receive, send):
            raise RuntimeError("boom")

        wrapped = FastApiMiddleware(app)
        scope = {"type": "http", "method": "DELETE", "path": "/orders/42", "route": FakeRoute("/orders/{id}")}
        with self.assertRaises(RuntimeError):
            asyncio.run(wrapped(scope, None, None))
        event = self.batches[0]["events"][0]
        # Grouping by the route TEMPLATE, not every distinct id.
        self.assertEqual(event["request"]["path"], "/orders/{id}")

    def test_non_http_scopes_are_passed_through_without_capture(self):
        calls = []

        async def app(scope, receive, send):
            calls.append(scope["type"])
            raise RuntimeError("should not be captured")

        wrapped = FastApiMiddleware(app)
        with self.assertRaises(RuntimeError):
            asyncio.run(wrapped({"type": "lifespan"}, None, None))
        self.assertEqual(calls, ["lifespan"])
        self.assertEqual(self.batches, [])

    def test_accepts_and_ignores_add_middleware_style_kwargs(self):
        async def app(scope, receive, send):
            pass

        # Starlette's add_middleware calls Cls(app, **options); must not raise.
        wrapped = FastApiMiddleware(app, some_option=True)
        asyncio.run(wrapped({"type": "http", "method": "GET", "path": "/x"}, None, None))


if __name__ == "__main__":
    unittest.main()
