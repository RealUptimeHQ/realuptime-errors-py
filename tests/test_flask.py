"""Flask extension: feature-detection (Flask genuinely absent in this test
environment) plus the signal's and teardown_request's behavior against a fake
Flask app object and a fake `flask` module injected into sys.modules."""

import json
import os
import sys
import types
import unittest
import weakref

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "adapters"))
import realuptime_errors  # noqa: E402


class FakeUrlRule:
    """Werkzeug's matched Rule, as far as this adapter reads it: v2
    (REA-182) forwards `rule`, the route TEMPLATE."""

    def __init__(self, rule):
        self.rule = rule


class FakeRequest:
    def __init__(self, method, path, rule=None):
        self.method = method
        self.path = path
        self.url_rule = FakeUrlRule(rule) if rule else None
        self.environ = {}


class FakeSignal:
    """blinker's Signal: receivers per sender, held weakly."""

    def __init__(self, available=True):
        self.available = available
        self.receivers = []

    def connect(self, fn, sender):
        if not self.available:
            raise RuntimeError("Signalling support is unavailable because the blinker library is not installed.")
        self.receivers.append((weakref.ref(fn), sender))

    def send(self, sender, **kwargs):
        for ref, wanted in self.receivers:
            if wanted is sender and ref() is not None:
                ref()(sender, **kwargs)


class FakeFlaskApp:
    """Duck-typed stand-in for Flask's app object. `fail` is Flask's way
    through an unhandled exception: the signal, then the teardown."""

    def __init__(self):
        self.extensions = {}
        self.teardown_funcs = []

    def wsgi_app(self, environ, start_response):
        return []

    def teardown_request(self, fn):
        self.teardown_funcs.append(fn)
        return fn

    def teardown(self, exc):
        for fn in self.teardown_funcs:
            fn(exc)

    def fail(self, exc):
        sys.modules["flask"].got_request_exception.send(self, exception=exc)
        self.teardown(exc)


def _install_fake_flask_module(current_request, signals=True):
    flask_module = types.ModuleType("flask")
    flask_module.request = current_request
    flask_module.got_request_exception = FakeSignal(signals)
    sys.modules["flask"] = flask_module
    return flask_module


def _remove_fake_flask_module():
    sys.modules.pop("flask", None)


class TestFlaskFeatureDetection(unittest.TestCase):
    def tearDown(self):
        _remove_fake_flask_module()

    def test_rejects_an_object_that_is_not_flask_shaped(self):
        import realuptime_errors_flask

        with self.assertRaises(RuntimeError) as ctx:
            realuptime_errors_flask.FlaskErrors(app=object())
        self.assertIn("Flask app", str(ctx.exception))

    def test_raises_a_clear_error_when_flask_is_not_installed(self):
        # Flask's ABSENCE is simulated here, deliberately, rather than assumed.
        #
        # This test used to say "Flask is genuinely not installed here" and
        # rely on it, which made it a test of the runner's site-packages
        # instead of a test of this adapter. On the gate box (Orion) Flask
        # 3.1.3 is installed globally for unrelated reasons, so the lazy
        # `import flask` inside init_app SUCCEEDED, no RuntimeError was
        # raised, and the whole local gate failed 2026-08-27 on a fact about
        # the machine rather than about any change.
        #
        # `sys.modules["flask"] = None` is the import system's own way to say
        # "this import must fail": a None entry raises ImportError, which is
        # exactly what init_app catches. tearDown pops the key again.
        _remove_fake_flask_module()
        sys.modules["flask"] = None
        import realuptime_errors_flask

        with self.assertRaises(RuntimeError) as ctx:
            realuptime_errors_flask.FlaskErrors(app=FakeFlaskApp())
        self.assertIn("Flask", str(ctx.exception))
        self.assertIn("pip install", str(ctx.exception))


class TestFlaskExtension(unittest.TestCase):
    def setUp(self):
        self.request = FakeRequest("POST", "/charge")
        _install_fake_flask_module(self.request)
        import importlib

        import realuptime_errors_flask

        importlib.reload(realuptime_errors_flask)
        self.module = realuptime_errors_flask

        self.batches = []

        def opener(url, body):
            self.batches.append(json.loads(body))
            return 200, json.dumps(
                {"accepted": 1, "droppedOverQuota": 0, "overQuota": False, "quota": {"used": 1, "limit": 10000, "resetsAt": "2026-09-01T00:00:00.000Z"}}
            ).encode()

        realuptime_errors.init(dsn="https://x/api/errors/v1/ingest/rue_a", capture_unhandled=False, background=False, _opener=opener, _log=lambda m: None)

    def tearDown(self):
        realuptime_errors._close()
        _remove_fake_flask_module()

    def _events(self):
        return [event for batch in self.batches for event in batch["events"]]

    def test_reports_an_unhandled_exception_once(self):
        app = FakeFlaskApp()
        self.module.FlaskErrors(app)
        app.fail(RuntimeError("view boom"))
        self.assertEqual([event["request"] for event in self._events()], [{"method": "POST", "path": "/charge"}])

    def test_registers_no_error_handler(self):
        app = FakeFlaskApp()
        app.errorhandler = lambda _exc_class: self.fail("an error handler changes what the client gets")
        self.module.FlaskErrors(app)

    def test_forwards_the_matched_route_template_and_a_framework_tag(self):
        # v2 (REA-182) adapter forwarding: the route template and a constant
        # framework label, and nothing else new. No headers, no cookies, no
        # body -- the rule did not loosen, it gained exactly one field.
        _install_fake_flask_module(FakeRequest("GET", "/orders/8842", rule="/orders/<int:order_id>"))
        app = FakeFlaskApp()
        self.module.FlaskErrors(app)
        app.fail(RuntimeError("view boom"))
        event = self._events()[0]
        self.assertEqual(
            event["request"],
            {"method": "GET", "path": "/orders/8842", "route": "/orders/<int:order_id>"},
        )
        self.assertEqual(event["tags"], {"framework": "flask"})
        self.assertNotIn("headers", event["request"])

    def test_omits_the_route_when_routing_never_matched(self):
        # A 404 has no route to name, and guessing one would be a lie about
        # which handler failed.
        _install_fake_flask_module(FakeRequest("GET", "/nope"))
        app = FakeFlaskApp()
        self.module.FlaskErrors(app)
        app.fail(RuntimeError("boom"))
        self.assertNotIn("route", self._events()[0]["request"])

    def test_reports_the_same_exception_object_of_the_next_request_again(self):
        app = FakeFlaskApp()
        self.module.FlaskErrors(app)
        shared = RuntimeError("not configured")
        for _ in range(2):
            sys.modules["flask"].request = FakeRequest("GET", "/")
            app.fail(shared)
        self.assertEqual(len(self._events()), 2)

    def test_teardown_alone_reports_what_the_signal_missed(self):
        app = FakeFlaskApp()
        self.module.FlaskErrors(app)
        app.teardown(RuntimeError("streamed response boom"))
        self.assertEqual(len(self._events()), 1)

    def test_teardown_reports_when_flask_has_no_signals(self):
        _install_fake_flask_module(self.request, signals=False)
        app = FakeFlaskApp()
        self.module.FlaskErrors(app)
        app.teardown(RuntimeError("boom"))
        self.assertEqual(len(self._events()), 1)

    def test_teardown_ignores_success_and_a_client_that_left(self):
        app = FakeFlaskApp()
        self.module.FlaskErrors(app)
        app.teardown(None)
        app.teardown(GeneratorExit())
        self.assertEqual(self.batches, [])

    def test_init_app_two_step_pattern_reports_once_when_called_twice(self):
        app = FakeFlaskApp()
        errors = self.module.FlaskErrors()
        errors.init_app(app)
        wsgi_app = app.wsgi_app
        errors.init_app(app)
        self.assertIs(app.wsgi_app, wsgi_app)
        app.fail(RuntimeError("boom"))
        self.assertEqual(len(self._events()), 1)

    def test_keyword_arguments_set_the_sdk_up(self):
        realuptime_errors._close()
        self.module.FlaskErrors(
            FakeFlaskApp(), dsn="https://x/api/errors/v1/ingest/rue_b", capture_unhandled=False, fetch_scrub_rules=False
        )
        self.assertTrue(realuptime_errors.is_enabled())
        self.assertEqual(realuptime_errors._state.dsn, "https://x/api/errors/v1/ingest/rue_b")


if __name__ == "__main__":
    unittest.main()
