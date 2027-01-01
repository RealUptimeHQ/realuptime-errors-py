"""Celery signal hooks: feature-detection (Celery genuinely absent in this
test environment) plus task_failure handling against a fake
`celery.signals` module injected into sys.modules."""

import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "adapters"))
import realuptime_errors  # noqa: E402


class FakeSignal:
    """Minimal stand-in for celery.utils.dispatch.Signal: just enough to
    exercise `.connect(fn, weak=False)` and fire receivers manually. Like
    Celery's, it keeps the first receiver of a `dispatch_uid`."""

    def __init__(self):
        self.receivers = []
        self.uids = set()

    def connect(self, fn, weak=True, dispatch_uid=None):
        uid = dispatch_uid or id(fn)
        if uid not in self.uids:
            self.uids.add(uid)
            self.receivers.append(fn)

    def send(self, **kwargs):
        for fn in self.receivers:
            fn(**kwargs)


class FakeTask:
    def __init__(self, name):
        self.name = name


def _install_fake_celery():
    celery_pkg = types.ModuleType("celery")
    celery_signals = types.ModuleType("celery.signals")
    celery_signals.task_prerun = FakeSignal()
    celery_signals.task_failure = FakeSignal()
    celery_signals.task_postrun = FakeSignal()
    celery_signals.worker_process_shutdown = FakeSignal()
    sys.modules["celery"] = celery_pkg
    sys.modules["celery.signals"] = celery_signals
    return celery_signals.task_failure


def _remove_fake_celery():
    for name in ("celery", "celery.signals"):
        sys.modules.pop(name, None)


class TestCeleryFeatureDetection(unittest.TestCase):
    def tearDown(self):
        _remove_fake_celery()

    def test_raises_a_clear_error_when_celery_is_not_installed(self):
        # Celery's ABSENCE is simulated, not assumed. A `None` entry in
        # sys.modules is the import system's own way to say "this import must
        # fail", so this exercises the adapter's ImportError path on every
        # machine instead of only on machines that happen to lack Celery.
        # See test_flask.py for the gate failure that motivated the change.
        _remove_fake_celery()
        sys.modules["celery"] = None
        import realuptime_errors_celery

        with self.assertRaises(RuntimeError) as ctx:
            realuptime_errors_celery.install_celery_signal_handlers()
        self.assertIn("Celery", str(ctx.exception))
        self.assertIn("pip install", str(ctx.exception))


class TestCeleryTaskFailure(unittest.TestCase):
    def setUp(self):
        self.signal = _install_fake_celery()
        import importlib

        import realuptime_errors_celery

        importlib.reload(realuptime_errors_celery)
        self.module = realuptime_errors_celery

        self.batches = []

        def opener(url, body):
            self.batches.append(json.loads(body))
            return 200, json.dumps(
                {"accepted": 1, "droppedOverQuota": 0, "overQuota": False, "quota": {"used": 1, "limit": 10000, "resetsAt": "2026-09-01T00:00:00.000Z"}}
            ).encode()

        realuptime_errors.init(dsn="https://x/api/errors/v1/ingest/rue_a", capture_unhandled=False, background=False, _opener=opener, _log=lambda m: None)

    def tearDown(self):
        realuptime_errors._close()
        _remove_fake_celery()

    def test_connects_a_receiver_to_task_failure(self):
        self.module.install_celery_signal_handlers()
        self.module.install_celery_signal_handlers()
        self.assertEqual(len(self.signal.receivers), 1)

    def test_captures_the_task_exception_with_a_task_scoped_fingerprint(self):
        self.module.install_celery_signal_handlers()
        self.signal.send(
            sender=FakeTask("app.tasks.process_payment"),
            task_id="abc-123",
            exception=ValueError("card declined"),
            traceback=None,
            einfo=None,
        )
        event = self.batches[0]["events"][0]
        self.assertEqual(event["exceptionType"], "ValueError")
        self.assertEqual(event["fingerprint"], ["celery", "app.tasks.process_payment", "ValueError"])

    def test_handles_a_missing_sender_or_exception_without_raising(self):
        self.module.install_celery_signal_handlers()
        self.signal.send(sender=None, task_id="x", exception=None, traceback=None, einfo=None)
        event = self.batches[0]["events"][0]
        self.assertEqual(event["fingerprint"], ["celery", "unknown-task", "Unknown"])


if __name__ == "__main__":
    unittest.main()
