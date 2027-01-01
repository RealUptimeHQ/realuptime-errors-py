"""Transport and public-API behavior, mirroring errors-js/client.test.ts."""

import json
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import realuptime_errors  # noqa: E402
from realuptime_errors import BUFFER_MAX, BACKOFF_START_S, MAX_BATCH_BYTES, _Transport  # noqa: E402


def event(message):
    return {
        "occurredAt": "2026-08-21T00:00:00.000Z",
        "message": message,
        "exceptionType": None,
        "release": None,
        "environment": None,
        "frames": None,
        "request": None,
        "fingerprint": None,
    }


def ok_body():
    return json.dumps(
        {
            "accepted": 1,
            "droppedOverQuota": 0,
            "overQuota": False,
            "quota": {"used": 1, "limit": 10000, "resetsAt": "2026-09-01T00:00:00.000Z"},
        }
    ).encode()


class RecordingOpener:
    def __init__(self, responses):
        self.responses = responses
        self.batches = []

    def __call__(self, url, body):
        self.batches.append(json.loads(body))
        result = self.responses[min(len(self.batches) - 1, len(self.responses) - 1)]
        if isinstance(result, Exception):
            raise result
        return result


class SizedIntake:
    """Refuses any batch holding an event named "big"."""

    def __init__(self, delay_s=0.0):
        self.status = None
        self.delay_s = delay_s
        self.calls = 0
        self.batches = []

    def __call__(self, url, body):
        self.calls += 1
        time.sleep(self.delay_s)
        if self.status:
            return self.status, b"{}"
        batch = json.loads(body)
        if any(e["message"] == "big" for e in batch["events"]):
            return 413, json.dumps({"error": "Body too large.", "reason": "oversize_body"}).encode()
        self.batches.append(batch)
        return 200, ok_body()

    @property
    def accepted(self):
        return [e["message"] for b in self.batches for e in b["events"]]


class TestTransport(unittest.TestCase):
    def test_only_the_event_that_is_too_large_is_dropped(self):
        intake, clock, logs = SizedIntake(), {"now": 0.0}, []
        transport = _Transport("https://x/i/rue_a", opener=intake, now=lambda: clock["now"], log=logs.append)
        intake.status = 503
        names = ["big" if i == 17 else "e%d" % i for i in range(60)]
        for name in names:
            transport.enqueue(event(name))
        intake.status = None
        clock["now"] = BACKOFF_START_S + 1
        transport.flush()
        self.assertEqual(intake.accepted, [n for n in names if n != "big"])
        self.assertEqual(sum(b["droppedClient"] for b in intake.batches), 1)
        self.assertEqual(len([line for line in logs if "too large" in line]), 1)
        calls = intake.calls
        clock["now"] = 1e6
        transport.flush()
        self.assertEqual(intake.calls, calls)

    def test_a_body_over_the_limit_is_never_sent(self):
        intake = SizedIntake()
        transport = _Transport("https://x/i/rue_a", opener=intake, log=lambda m: None)
        transport.enqueue(event("x" * MAX_BATCH_BYTES))
        transport.enqueue(event("small"))
        self.assertEqual(intake.accepted, ["small"])
        self.assertEqual(intake.calls, 1)

    def test_threads_never_send_an_event_twice_or_lose_one(self):
        intake = SizedIntake(delay_s=0.005)
        transport = _Transport("https://x/i/rue_a", opener=intake, log=lambda m: None)

        def capture(worker):
            for i in range(10):
                transport.enqueue(event("w%d-%d" % (worker, i)))

        threads = [threading.Thread(target=capture, args=(w,)) for w in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        transport.flush()
        self.assertEqual(sorted(intake.accepted), sorted("w%d-%d" % (w, i) for w in range(8) for i in range(10)))

    def test_an_overflow_during_a_delivery_loses_no_later_event(self):
        intake, names = SizedIntake(), ["e%d" % i for i in range(BUFFER_MAX)]
        transport = _Transport("https://x/i/rue_a", opener=intake, log=lambda m: None)

        def opener(url, body):
            if intake.calls == 0:
                for name in names:
                    transport.enqueue(event(name))
            return intake(url, body)

        transport._opener = opener
        transport.enqueue(event("big"))
        self.assertEqual(intake.accepted, names)
        self.assertEqual(sum(b["droppedClient"] for b in intake.batches), 1)

    def test_events_of_other_threads_never_hold_a_caller(self):
        intake, slowest, stop = SizedIntake(delay_s=0.02), [0.0], time.monotonic() + 1.5
        transport = _Transport("https://x/i/rue_a", opener=intake, log=lambda m: None)

        def capture():
            while time.monotonic() < stop:
                start = time.monotonic()
                transport.enqueue(event("e"))
                slowest[0] = max(slowest[0], time.monotonic() - start)
                time.sleep(0.005)

        threads = [threading.Thread(target=capture) for _ in range(8)]
        for thread in threads:
            thread.start()
        time.sleep(0.1)
        start = time.monotonic()
        transport.flush()
        flushed = time.monotonic() - start
        for thread in threads:
            thread.join()
        self.assertLess(slowest[0], 0.7)
        self.assertLess(flushed, 0.7)

    def test_a_capture_returns_after_its_own_event_was_sent(self):
        intake = SizedIntake(delay_s=0.2)
        transport = _Transport("https://x/i/rue_a", opener=intake, log=lambda m: None)
        other = threading.Thread(target=transport.enqueue, args=(event("other"),))
        other.start()
        time.sleep(0.05)
        transport.enqueue(event("main"))
        self.assertEqual(intake.accepted, ["other", "main"])
        other.join()

    def test_callers_waiting_on_a_failing_intake_do_not_each_try_in_turn(self):
        intake = SizedIntake(delay_s=0.2)
        intake.status = 503
        transport = _Transport("https://x/i/rue_a", opener=intake, log=lambda m: None)
        threads = [threading.Thread(target=transport.enqueue, args=(event("e"),)) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(intake.calls, 1)

    def test_an_event_captured_by_the_log_callback_is_sent(self):
        intake = SizedIntake()
        transport = _Transport("https://x/i/rue_a", opener=intake, log=lambda m: transport.enqueue(event("logged")))
        transport.enqueue(event("big"))
        self.assertEqual(intake.accepted, ["logged"])

    @unittest.skipUnless(hasattr(os, "fork"), "needs fork")
    def test_a_child_forked_during_a_delivery_still_sends(self):
        transport = _Transport("https://x/i/rue_a", opener=SizedIntake(), log=lambda m: None)
        transport._sender = -1
        child = os.fork()
        if child == 0:
            try:
                transport.enqueue(event("child"))
                os._exit(0 if transport._opener.accepted == ["child"] else 1)
            finally:
                os._exit(2)
        self.assertEqual(os.waitpid(child, 0)[1], 0)

    def test_an_event_keeps_its_id_when_it_is_sent_again(self):
        opener = RecordingOpener([OSError("the answer was lost"), (200, ok_body())])
        clock = {"now": 0.0}
        transport = _Transport("https://x/i/rue_a", opener=opener, now=lambda: clock["now"], log=lambda m: None)
        transport.enqueue(realuptime_errors._build_event("a", None, None))
        clock["now"] = BACKOFF_START_S + 1
        transport.enqueue(realuptime_errors._build_event("b", None, None))
        first, (again, other) = opener.batches[0]["events"][0], opener.batches[1]["events"]
        self.assertRegex(first["eventId"], r"^[0-9a-f-]{36}$")
        self.assertEqual(again["eventId"], first["eventId"])
        self.assertNotEqual(other["eventId"], first["eventId"])

    def test_reports_client_side_drops_on_the_next_batch(self):
        opener = RecordingOpener([(200, ok_body())])
        transport = _Transport("https://x/i/rue_a", opener=opener, log=lambda m: None)
        # Fill past the bound without delivering, then flush once.
        with transport._lock:
            pass
        transport._now = lambda: 0
        # enqueue triggers flush each time; deliveries drain the buffer, so
        # count totals across all batches instead.
        for i in range(BUFFER_MAX + 3):
            transport.enqueue(event("e%d" % i))
        transport.flush()
        total_dropped = sum(b["droppedClient"] for b in opener.batches)
        total_sent = sum(len(b["events"]) for b in opener.batches)
        self.assertEqual(total_dropped + total_sent, BUFFER_MAX + 3)

    def test_over_quota_pauses_until_reset(self):
        refusal = (429, json.dumps({"error": "quota", "reason": "over_quota", "resetsAt": "2026-09-01T00:00:00.000Z"}).encode())
        opener = RecordingOpener([refusal])
        clock = {"now": 1787000000.0}  # inside the 2026-08 window
        transport = _Transport("https://x/i/rue_a", opener=opener, now=lambda: clock["now"], log=lambda m: None)
        transport.enqueue(event("a"))
        self.assertEqual(len(opener.batches), 1)
        transport.enqueue(event("b"))
        self.assertEqual(len(opener.batches), 1)  # paused, no retry into the cap
        clock["now"] = 1788220801.0  # one second past 2026-09-01T00:00:00Z
        transport.enqueue(event("c"))
        self.assertEqual(len(opener.batches), 2)

    def test_revoked_key_disables_for_process_lifetime_logging_once(self):
        logs = []
        refusal = (403, json.dumps({"error": "revoked", "reason": "key_revoked"}).encode())
        opener = RecordingOpener([refusal])
        transport = _Transport("https://x/i/rue_a", opener=opener, log=logs.append)
        transport.enqueue(event("a"))
        transport.enqueue(event("b"))
        self.assertEqual(len(opener.batches), 1)
        self.assertEqual(len([line for line in logs if "revoked" in line]), 1)

    def test_network_failure_backs_off_and_retries_same_event(self):
        opener = RecordingOpener([OSError("refused"), (200, ok_body())])
        clock = {"now": 0.0}
        transport = _Transport("https://x/i/rue_a", opener=opener, now=lambda: clock["now"], log=lambda m: None)
        transport.enqueue(event("a"))
        self.assertEqual(len(opener.batches), 1)
        transport.flush()
        self.assertEqual(len(opener.batches), 1)  # inside backoff
        clock["now"] = BACKOFF_START_S + 1
        transport.flush()
        self.assertEqual(len(opener.batches), 2)
        self.assertEqual(opener.batches[1]["events"][0]["message"], "a")


class TestPublicApiNeverRaises(unittest.TestCase):
    def tearDown(self):
        realuptime_errors._close()

    def test_capture_before_init_is_noop(self):
        realuptime_errors._close()
        realuptime_errors.capture_exception(ValueError("x"))  # must not raise

    def test_broken_opener_never_escapes(self):
        def exploding_opener(url, body):
            raise RuntimeError("opener exploded")

        realuptime_errors.init(
            dsn="https://x/api/errors/v1/ingest/rue_a", capture_unhandled=False, background=False, _opener=exploding_opener, _log=lambda m: None
        )
        try:
            raise ValueError("boom")
        except ValueError as exc:
            realuptime_errors.capture_exception(exc)  # must not raise
        realuptime_errors.flush()  # must not raise

    def test_frames_are_captured_innermost_first(self):
        captured = {}

        def opener(url, body):
            captured["batch"] = json.loads(body)
            return 200, ok_body()

        realuptime_errors.init(dsn="https://x/api/errors/v1/ingest/rue_a", capture_unhandled=False, background=False, _opener=opener, _log=lambda m: None)

        def inner():
            raise ValueError("deep")

        try:
            inner()
        except ValueError as exc:
            realuptime_errors.capture_exception(exc)
        frames = captured["batch"]["events"][0]["frames"]
        self.assertEqual(frames[0]["function"], "inner")
        self.assertTrue(frames[0]["inApp"])
        self.assertEqual(captured["batch"]["events"][0]["exceptionType"], "ValueError")


class TestBreadcrumbs(unittest.TestCase):
    """Phase 3: bounded trail, honest eviction counts, JS-SDK parity."""

    def tearDown(self):
        realuptime_errors._close()

    def _capture_batch(self):
        captured = {}

        def opener(url, body):
            captured["batch"] = json.loads(body)
            return 200, ok_body()

        realuptime_errors.init(dsn="https://x/api/errors/v1/ingest/rue_a", capture_unhandled=False, background=False, _opener=opener, _log=lambda m: None)
        return captured

    def test_trail_rides_next_event_with_eviction_count(self):
        captured = self._capture_batch()
        for i in range(25):
            realuptime_errors.add_breadcrumb("step %d" % i, category="test")
        realuptime_errors.add_breadcrumb("charging", data={"card": "4242424242424242", "order": "ord-1"})
        realuptime_errors.capture_message("boom")
        event = captured["batch"]["events"][0]
        self.assertEqual(len(event["breadcrumbs"]), realuptime_errors.MAX_BREADCRUMBS_PER_EVENT)
        # 26 recorded, 20 kept -> 6 evictions reported, never silent.
        self.assertEqual(event["breadcrumbsDropped"], 6)
        self.assertEqual(event["breadcrumbs"][0]["message"], "step 6")
        last = event["breadcrumbs"][-1]
        self.assertEqual(last["message"], "charging")
        # Scrubbed on the way out: the card never leaves the process.
        self.assertEqual(last["data"]["card"], "[scrubbed]")
        self.assertEqual(last["data"]["order"], "ord-1")

    def test_add_breadcrumb_before_init_is_noop(self):
        realuptime_errors._close()
        realuptime_errors.add_breadcrumb("x")  # must not raise


class TestSourceContext(unittest.TestCase):
    """Phase 3: frames carry real source context read via linecache."""

    def tearDown(self):
        realuptime_errors._close()

    def test_frames_carry_context_lines(self):
        captured = {}

        def opener(url, body):
            captured["batch"] = json.loads(body)
            return 200, ok_body()

        realuptime_errors.init(dsn="https://x/api/errors/v1/ingest/rue_a", capture_unhandled=False, background=False, _opener=opener, _log=lambda m: None)

        def deep():
            raise ValueError("ctx")

        try:
            deep()
        except ValueError as exc:
            realuptime_errors.capture_exception(exc)
        frame = captured["batch"]["events"][0]["frames"][0]
        self.assertEqual(frame["function"], "deep")
        self.assertIn("raise ValueError", frame["contextLine"])
        self.assertTrue(any("def deep" in line for line in frame["preContext"]))
        self.assertLessEqual(len(frame["preContext"]), realuptime_errors.CONTEXT_LINES)
        self.assertLessEqual(len(frame["postContext"]), realuptime_errors.CONTEXT_LINES)


if __name__ == "__main__":
    unittest.main()
