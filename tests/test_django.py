"""Django middleware: feature-detection (Django genuinely absent in this
test environment -- the ImportError path is exercised for real, not
mocked) plus process_exception behavior against a faked `django` package
injected into sys.modules (mirrors the JS suite's "mocked framework
surfaces" approach without an actual Django install)."""

import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "adapters"))
import realuptime_errors  # noqa: E402


def _install_fake_django():
    """Injects a minimal fake `django` package into sys.modules with real,
    usable Http404/PermissionDenied classes, so the adapter's lazy imports
    succeed without an actual Django install."""
    django_pkg = types.ModuleType("django")
    django_core = types.ModuleType("django.core")
    django_core_exceptions = types.ModuleType("django.core.exceptions")
    django_http = types.ModuleType("django.http")

    class PermissionDenied(Exception):
        pass

    class Http404(Exception):
        pass

    django_core_exceptions.PermissionDenied = PermissionDenied
    django_http.Http404 = Http404
    sys.modules["django"] = django_pkg
    sys.modules["django.core"] = django_core
    sys.modules["django.core.exceptions"] = django_core_exceptions
    sys.modules["django.http"] = django_http
    return Http404, PermissionDenied


def _remove_fake_django():
    for name in ("django", "django.core", "django.core.exceptions", "django.http"):
        sys.modules.pop(name, None)


class FakeRequest:
    def __init__(self, method, path):
        self.method = method
        self.path = path


class TestDjangoFeatureDetection(unittest.TestCase):
    def test_raises_a_clear_error_when_django_is_not_installed(self):
        # Django's ABSENCE is simulated, not assumed. A `None` entry in
        # sys.modules is the import system's own way to say "this import must
        # fail", so this exercises the adapter's ImportError path on every
        # machine instead of only on machines that happen to lack Django.
        # See test_flask.py for the gate failure that motivated the change.
        self.addCleanup(_remove_fake_django)
        _remove_fake_django()
        sys.modules["django"] = None
        import realuptime_errors_django

        with self.assertRaises(RuntimeError) as ctx:
            realuptime_errors_django.RealuptimeErrorsMiddleware(get_response=lambda r: None)
        self.assertIn("Django", str(ctx.exception))
        self.assertIn("pip install", str(ctx.exception))


class TestDjangoMiddleware(unittest.TestCase):
    def setUp(self):
        self.Http404, self.PermissionDenied = _install_fake_django()
        import importlib

        import realuptime_errors_django

        importlib.reload(realuptime_errors_django)
        self.module = realuptime_errors_django

        self.batches = []

        def opener(url, body):
            self.batches.append(json.loads(body))
            return 200, json.dumps(
                {"accepted": 1, "droppedOverQuota": 0, "overQuota": False, "quota": {"used": 1, "limit": 10000, "resetsAt": "2026-09-01T00:00:00.000Z"}}
            ).encode()

        realuptime_errors.init(dsn="https://x/api/errors/v1/ingest/rue_a", capture_unhandled=False, background=False, _opener=opener, _log=lambda m: None)

    def tearDown(self):
        realuptime_errors._close()
        _remove_fake_django()

    def test_constructs_when_django_is_present(self):
        middleware = self.module.RealuptimeErrorsMiddleware(get_response=lambda r: "response")
        self.assertEqual(middleware(FakeRequest("GET", "/x")), "response")

    def test_process_exception_captures_method_and_path(self):
        middleware = self.module.RealuptimeErrorsMiddleware(get_response=lambda r: None)
        middleware.process_exception(FakeRequest("POST", "/checkout"), RuntimeError("boom"))
        event = self.batches[0]["events"][0]
        self.assertEqual(event["request"], {"method": "POST", "path": "/checkout"})
        self.assertEqual(event["exceptionType"], "RuntimeError")

    def test_http404_is_not_captured(self):
        middleware = self.module.RealuptimeErrorsMiddleware(get_response=lambda r: None)
        middleware.process_exception(FakeRequest("GET", "/missing"), self.Http404("not found"))
        self.assertEqual(self.batches, [])

    def test_permission_denied_is_not_captured(self):
        middleware = self.module.RealuptimeErrorsMiddleware(get_response=lambda r: None)
        middleware.process_exception(FakeRequest("GET", "/admin"), self.PermissionDenied())
        self.assertEqual(self.batches, [])

    def test_process_exception_never_raises_even_if_capture_fails(self):
        middleware = self.module.RealuptimeErrorsMiddleware(get_response=lambda r: None)
        # A request missing the attributes we read must not blow up the hook.
        result = middleware.process_exception(object(), RuntimeError("boom"))
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
