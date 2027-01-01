"""Drives the SHARED scrub vectors through the Python SDK.

The vectors file (errors-js/scrub-vectors.json) is the single
source of truth for scrub semantics across the JS SDK, this SDK, and the
server's second net; this suite must never grow expectations of its own.
"""

import hashlib
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import realuptime_errors  # noqa: E402

VECTORS_PATH = os.path.join(os.path.dirname(__file__), "..", "scrub-vectors.json")

BASE = {
    "occurredAt": "2026-08-21T00:00:00.000Z",
    "message": "",
    "exceptionType": None,
    "release": None,
    "environment": None,
    "frames": None,
    "request": None,
    "fingerprint": None,
    "breadcrumbs": None,
    "breadcrumbsDropped": 0,
}


def load_vectors():
    with open(VECTORS_PATH, encoding="utf-8") as fh:
        return json.load(fh)["vectors"]


def load_formats():
    with open(VECTORS_PATH, encoding="utf-8") as fh:
        return json.load(fh)["secretFormats"]


class TestScrubVectors(unittest.TestCase):
    def test_has_enough_vectors_to_mean_something(self):
        self.assertGreaterEqual(len(load_vectors()), 15)

    def test_all_vectors(self):
        for vector in load_vectors():
            with self.subTest(vector["name"]):
                event = dict(BASE)
                event.update(vector["event"])
                expected = dict(BASE)
                expected.update(vector["expected"])
                output = realuptime_errors.scrub_event(event, vector.get("allowFields"))
                self.assertEqual(output, expected)

    def test_never_mutates_the_input(self):
        event = dict(BASE)
        event.update(
            {
                "message": "sk_live_abcdefgh12345678",
                "request": {"method": "GET", "path": "/x", "status": 500, "headers": {"cookie": "sid=1"}},
            }
        )
        snapshot = json.loads(json.dumps(event))
        realuptime_errors.scrub_event(event)
        self.assertEqual(event, snapshot)


class TestSecretFormats(unittest.TestCase):
    """The secrets known by their shape, shared with every SDK."""

    formats = load_formats()

    def values(self):
        for kind in ("tokens", "addresses"):
            for entry in self.formats[kind]:
                for head, tail in entry["values"]:
                    yield entry["name"], head, tail

    def test_carries_exactly_the_shared_patterns(self):
        self.assertEqual(realuptime_errors._SECRET_BEFORE, self.formats["before"])
        self.assertEqual(realuptime_errors._SECRET_AFTER, self.formats["after"])
        for kind, patterns in (
            ("tokens", realuptime_errors._SECRET_TOKENS),
            ("addresses", realuptime_errors._SECRET_ADDRESSES),
        ):
            self.assertEqual(list(patterns), [entry["pattern"] for entry in self.formats[kind]])

    def test_hides_every_value_in_every_frame(self):
        results = []
        for name, head, tail in self.values():
            for frame in self.formats["frames"]:
                out = realuptime_errors.scrub_string(frame.replace("{}", head + tail))
                left = [tail[i : i + 8] for i in range(len(tail) - 7) if tail[i : i + 8] in out]
                self.assertEqual(left, [], "%s in %s" % (name, frame))
                self.assertEqual(realuptime_errors.scrub_string(out), out)
                results.append(out)
        digest = hashlib.sha256("\n".join(results).encode("utf-8")).hexdigest()
        self.assertEqual(digest, self.formats["digest"])

    def test_hides_one_in_every_field_of_an_event(self):
        value = "".join(self.formats["tokens"][0]["values"][0])
        template = json.dumps(dict(BASE, **self.formats["event"]))
        event = json.loads(template.replace("{}", value))
        expected = json.loads(template.replace("{}", "[scrubbed]"))
        self.assertEqual(realuptime_errors.scrub_event(event), expected)

    def test_leaves_ordinary_text_alone(self):
        for text in self.formats["stays"]:
            self.assertEqual(realuptime_errors.scrub_string(text), text)

    def test_stays_fast_on_a_long_text_made_of_beginnings(self):
        for name, head, tail in self.values():
            hostile = ((head + tail[:6]) * 400)[:4000]
            started = time.perf_counter()
            realuptime_errors.scrub_string(hostile)
            self.assertLess(time.perf_counter() - started, 0.25, name)


if __name__ == "__main__":
    unittest.main()


class TestScrubLinearTime(unittest.TestCase):
    """Error messages often carry user input, and this runs in the
    customer's own process: a pattern that backtracks on it stalls their app."""

    def test_hostile_scheme_and_colon_run_is_fast(self):
        hostile = "a." * 300 + "://" + ":" * 2000
        started = time.perf_counter()
        realuptime_errors.scrub_string(hostile)
        self.assertLess(time.perf_counter() - started, 0.25)
