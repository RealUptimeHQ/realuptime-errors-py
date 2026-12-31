"""realuptime-errors: minimal Python error tracking SDK, Phase 1
(the internal-docs repo's errors-plan.md, Linear REA-57).

One wire contract with the JS SDK (errors-js/types.ts); the shared
scrub vectors (errors-js/scrub-vectors.json) pin both SDKs and the
server's second net to byte-identical scrubbing. Python 3 stdlib only, no
dependencies, same rule as deploy/vps: this file runs inside customer
processes and its dependency graph must be auditable at a glance.

Contract with the host app, non-negotiable: THIS SDK NEVER RAISES out of a
public function. A broken SDK logs once and goes quiet; an error tracker
that crashes the app it watches is worse than none.

Usage:

    import realuptime_errors
    realuptime_errors.init(dsn="https://ingest.realuptime.io/api/errors/v1/ingest/rue_...",
                           release="v2.4.1", environment="production")
    ...
    realuptime_errors.capture_exception(exc)

WSGI:  app = realuptime_errors.WsgiMiddleware(app)
ASGI:  app = realuptime_errors.AsgiMiddleware(app)
"""

from __future__ import annotations

import atexit
import contextvars
import json
import linecache
import os
import platform
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

SDK_NAME = "realuptime-errors-py"
SDK_VERSION = "0.4.5"  # x-release-please-version

# Mirrored from errors-js/types.ts and pinned by
# tests/test_wire_contract.py.
MAX_EVENTS_PER_BATCH = 50
MAX_MESSAGE_LENGTH = 4000
MAX_FRAMES_PER_EVENT = 50
MAX_STRING_LENGTH = 512
MAX_BREADCRUMBS_PER_EVENT = 20
MAX_BREADCRUMB_DATA_ENTRIES = 10
BUFFER_MAX = 200

# v2 caps (REA-182), mirrored from errors-js/types.ts.
MAX_TAGS_PER_EVENT = 20
MAX_CONTEXT_ENTRIES = 20
MAX_CONTEXT_KEY_LENGTH = 64
MAX_LOCAL_VARS_PER_FRAME = 20
MAX_LOCAL_VAR_LENGTH = 256

# Context lines captured either side of each frame's own line (Phase 3:
# "Python symbolication depth" -- Python needs no source maps; the depth is
# real source context read IN the customer's process, where the source is).
CONTEXT_LINES = 3

SEND_TIMEOUT_S = 10.0
# The intake's body limit (maxErrorsIngestBodyBytes in its errors_parse.go).
# Checked before sending because the intake refuses a declared length without
# reading the body, which urllib reports as a broken pipe, not as a 413.
MAX_BATCH_BYTES = 16 * 1024 * 1024
BACKOFF_START_S = 5.0
BACKOFF_MAX_S = 300.0

SCRUBBED = "[scrubbed]"

_REMOVED_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie"}

# v2 (REA-182): identity fields removed whole unless allow-listed by these
# exact dotted names. "user.id" is deliberately absent -- an opaque
# identifier in the customer's own key space is the field that makes "how
# many users hit this" answerable, and it is not contact data.
_REMOVED_USER_FIELDS = ("user.email", "user.username")

_URL_CREDS_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]{0,31})://[^\s/@:]+:[^\s/@]+@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
_PREFIXED_KEY_RE = re.compile(r"\b(?:sk|pk|rk|ghp|gho|ghs|xox[a-z]|rua|rue|ru_live|whsec)_[A-Za-z0-9_-]{8,}")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+_=-])[A-Za-z0-9+_-]{40,}={0,2}")
# Key-name denylist (REA-474): see errors-js/scrub.ts's module doc
# for the full rationale. Matched against whole camelCase/snake_case
# segments (and contiguous joins of them) so "tokenizer" and "authentic"
# never match "token" / "auth".
_KEY_DENYLIST = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "privatekey",
        "accesskey",
        "session",
        # REA-1260: names that carry credentials in query strings and form text.
        "pw",
        "pwd",
        "passphrase",
        "sig",
        "signature",
        "sid",
        "otp",
    }
)

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_SEPARATOR_RE = re.compile(r"[^a-zA-Z0-9]+")


def _key_segments(key: str) -> "list[str]":
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key)
    return [s.lower() for s in _SEPARATOR_RE.split(spaced) if s]


def is_key_denylisted(key: str) -> bool:
    return _segments_denylisted(_key_segments(key))


def _segments_denylisted(segments: "list[str]") -> bool:
    for i in range(len(segments)):
        joined = ""
        for j in range(i, len(segments)):
            joined += segments[j]
            if joined in _KEY_DENYLIST:
                return True
    return False


# The named-value rule: the value after a credential name is replaced, however
# the pair is written. The port of scrubNamed in errors-js/scrub.ts, which has
# the full rationale: the same steps in the same order.
_WEAK_NAMES = frozenset("auth session sig signature sid".split())
_ERROR_TAILS = frozenset("error errors exception".split())
_MESSAGE_TAILS = frozenset(
    (
        "error errors exception exceptions warning failure failures failed expired invalid "
        "missing required rejected denied revoked mismatch malformed unauthorized unsupported unknown disabled found"
    ).split()
)
_PROSE_WORDS = frozenset(
    (
        "null none nil undefined true false nan string number boolean bool str int bytes any object "
        "expired invalid missing required empty blank malformed revoked rejected denied failed incorrect wrong "
        "mismatch unexpected unauthorized unsupported unknown disabled optional not no is are was has have must "
        "should cannot can could may the a an"
    ).split()
)
_SCHEMES = frozenset("bearer basic negotiate ntlm token apikey jwt dpop".split())
_PARAM_SCHEMES = frozenset("digest hawk oauth signature aws4-hmac-sha256".split())
_PAIR_HEAD_RE = re.compile(
    r"([A-Za-z0-9_.\[\]-]{1,64})(?![A-Za-z0-9_.\[\]-])(\\{0,7}[\"'`])?([ \t]{0,32})(=>|:=|={1,3}|:)([ \t]{0,32})"
)
_QUOTE_OPEN_RE = re.compile(r"(?:[bBuUrRfFnN]|[bB][rR]|[rR][bB]|(\\{1,7}))?[\"'`]")
_SCHEME_RE = re.compile(r"([A-Za-z0-9-]{1,20})[ \t]{1,32}")
_PORT_RE = re.compile(r"[0-9]{1,5}(?:[^A-Za-z0-9]|\Z)")
_WORD_BEFORE_RE = re.compile(r"([A-Za-z]{1,16}) \Z")
_WORD_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_BARE_STOPS = frozenset("&#;,\"'<>")
# JavaScript's \s, spelled out so every SDK ends a value at the same characters.
_JS_SPACES = frozenset(
    "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def _credential_in(segments: "list[str]") -> "tuple[bool, bool]":
    """Weak: only everyday words mark this name. Last: its last segment does."""
    weak, last = True, False
    for i in range(len(segments)):
        joined = ""
        for j in range(i, len(segments)):
            joined += segments[j]
            if joined in _KEY_DENYLIST:
                weak = weak and joined in _WEAK_NAMES
                last = last or j == len(segments) - 1
    return weak, last


def _quoted_end(s: str, i: int, size: int, slashes: int, quote: str) -> "tuple[int, int]":
    run = 0
    while i < size:
        if s[i] == "\\":
            run += 1
            i += 1
            continue
        if s[i] == quote:
            if run < slashes:
                return i - run, i - run
            following = s[i + 1] if i + 1 < size else ""
            if run % (2 * slashes + 2) == slashes and following not in _WORD_CHARS:
                if slashes != 0 or following != quote:
                    return i - slashes, i + 1
                i += 1
        run = 0
        i += 1
    return size, size


def _group_end(s: str, i: int) -> int:
    depth = 0
    run = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            run += 1
            i += 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        elif c in "\"'`":
            i = _quoted_end(s, i + 1, len(s), run, c)[1]
            run = 0
            continue
        run = 0
        i += 1
    return len(s)


def _bare_end(s: str, i: int, trim: bool) -> int:
    core = i
    while i < len(s):
        c = s[i]
        if c in _BARE_STOPS or c in _JS_SPACES:
            return core
        if c in "([{":
            i = _group_end(s, i)
        else:
            i += 1
            if trim and c in ")]}\\":
                continue
        core = i
    return core


def _prose_at(s: str, i: int) -> bool:
    end = i
    while end < len(s) and end - i < 16 and s[end] in _WORD_CHARS:
        end += 1
    if s[i:end].lower() not in _PROSE_WORDS:
        return False
    limit = end + 8
    while end < len(s) and end < limit and s[end] in ".!?:)]}":
        end += 1
    return end == len(s) or s[end] <= " " or s[end] == "\\" or s[end] in _BARE_STOPS


def _weak_at(s: str, i: int) -> bool:
    if s.startswith(SCRUBBED, i):
        return True
    end = i
    while end < len(s) and end - i < 64 and " " < s[end] < "\x80" and s[end] not in _BARE_STOPS:
        end += 1
    value = s[i:end]
    return len(value) >= 6 and any(c in "0123456789+=" for c in value) and not _PORT_RE.match(value)


def _line_end(s: str, start: int, value: int, quoted: bool) -> int:
    """The end of an Authorization value: its line, or the quotes around it."""
    size = value
    while size < len(s) and s[size] not in "\r\n":
        size += 1
    if start > 0 and not quoted and s[start - 1] in "\"'`":
        slashes = 0
        while slashes < 7 and start - 2 - slashes >= 0 and s[start - 2 - slashes] == "\\":
            slashes += 1
        return _quoted_end(s, value, size, slashes, s[start - 1])[0]
    run = 0
    i = value
    while i < size:
        c = s[i]
        if c == "\\":
            run += 1
            i += 1
            continue
        if c in "\"'`":
            at = i - run
            if at > value and (s[at - 1] not in " \t,(=" or s[at - 2 : at] == "=="):
                return at
            i = _quoted_end(s, i + 1, size, run, c)[1]
            run = 0
            continue
        run = 0
        i += 1
    return size


def _token_end(s: str, i: int, colon: bool) -> int:
    end = _bare_end(s, i, colon)
    if end == i or s[end - 1] == "=":
        opened = _QUOTE_OPEN_RE.match(s, end)
        if opened:
            return _quoted_end(s, opened.end(), len(s), len(opened.group(1) or ""), s[opened.end() - 1])[1]
    return end


def _bare_value_end(s, start, i, quoted, colon, weak, authorization):
    if colon and _prose_at(s, i):
        return i
    match = _SCHEME_RE.match(s, i)
    if match and match.end() < len(s):
        scheme, at = match.group(1).lower(), match.end()
        if scheme in _SCHEMES or scheme in _PARAM_SCHEMES:
            if colon and _prose_at(s, at):
                return i
            if authorization or scheme in _PARAM_SCHEMES:
                return _line_end(s, start, i, quoted)
            end = _token_end(s, at, colon)
            if end > at:
                return end
    if authorization and colon:
        return _line_end(s, start, i, quoted)
    if weak and not _weak_at(s, i):
        return i
    return _bare_end(s, i, colon)


def _scrub_named(s: str) -> str:
    out = []
    last = 0
    match = _PAIR_HEAD_RE.search(s)
    while match:
        start, value, pos = match.start(), match.end(), match.end(4)
        name, quote, sep = match.group(1), match.group(2), match.group(4)
        head_spaced = bool(match.group(3) or match.group(5))
        span = _named_value(s, start, value, name, quote, sep, head_spaced, last)
        if span is not None:
            begin, end, pos = span
            if end > begin:
                out.append(s[last:begin])
                out.append(SCRUBBED)
                last = end
        match = _PAIR_HEAD_RE.search(s, pos)
    if not out:
        return s
    out.append(s[last:])
    return "".join(out)


def _named_value(s, start, value, name, quote, sep, spaced, last):
    """The value to replace and where to go on, or None when it is no pair."""
    segments = _key_segments(name)
    if segments in (["key"], ["id"]):
        # "API key: x", "Session ID: x": the word before belongs to the name.
        word = _WORD_BEFORE_RE.search(s[max(last, start - 17) : start])
        if word:
            segments.insert(0, word.group(1).lower())
    if not _segments_denylisted(segments):
        return None
    colon = sep == ":"
    opened = _QUOTE_OPEN_RE.match(s, value)
    if opened:
        if colon and not quote and segments[-1] in _ERROR_TAILS:
            return None
        begin = opened.end()
        end, following = _quoted_end(s, begin, len(s), len(opened.group(1) or ""), s[begin - 1])
        return begin, end, following
    weak = False
    if colon:
        if not quote:
            if s.startswith(":", value) or (not spaced and s.startswith("//", value)):
                return None
            if segments[-1] in _MESSAGE_TAILS:
                return None
            weak, whole = _credential_in(segments)
            if not whole and not spaced and ("." in name or "-" in name) and _PORT_RE.match(s, value):
                return None
    elif sep == "=>":
        if not quote and name[0] != "[" and (start == 0 or s[start - 1] != ":"):
            return None
    elif spaced:
        return None
    end = _bare_value_end(s, start, value, bool(quote), colon or sep == "=>", weak, segments[-1] == "authorization")
    return (value, end, end) if end > value else None


def _luhn_valid(digits: str) -> bool:
    total = 0
    double = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


def _scrub_card(match: "re.Match[str]") -> str:
    run = match.group(0)
    digits = run.replace(" ", "").replace("-", "")
    if 13 <= len(digits) <= 19 and _luhn_valid(digits):
        return SCRUBBED
    return run


def _scrub_url_creds(match: "re.Match[str]") -> str:
    return "%s://%s@" % (match.group(1), SCRUBBED)


def scrub_string(value: str) -> str:
    """The pattern rules, in the shared order (see scrub-vectors.json)."""
    out = _URL_CREDS_RE.sub(_scrub_url_creds, value)
    out = _JWT_RE.sub(SCRUBBED, out)
    out = _PREFIXED_KEY_RE.sub(SCRUBBED, out)
    out = _AWS_KEY_RE.sub(SCRUBBED, out)
    out = _CARD_RE.sub(_scrub_card, out)
    out = _HEX_RE.sub(SCRUBBED, out)
    out = _BASE64_RE.sub(SCRUBBED, out)
    return _scrub_named(out)


def _scrub_breadcrumb(crumb: dict) -> dict:
    out = dict(crumb)
    if isinstance(out.get("message"), str):
        out["message"] = scrub_string(out["message"])
    data = out.get("data")
    if isinstance(data, dict):
        out["data"] = {
            name: (SCRUBBED if is_key_denylisted(name) else scrub_string(value)) if isinstance(value, str) else value
            for name, value in data.items()
        }
    return out


def _scrub_string_map(value):
    """v2: a flat string map (tags, custom context, device, frame locals).
    Values pass the pattern rules unless the KEY itself is denylisted by
    name (REA-474: password/secret/token/... -- see is_key_denylisted),
    in which case the value is replaced whole regardless of shape."""
    if not isinstance(value, dict):
        return value
    return {
        name: (SCRUBBED if is_key_denylisted(name) else scrub_string(entry)) if isinstance(entry, str) else entry
        for name, entry in value.items()
    }


def _scrub_user(user, allowed):
    """v2: `id` passes the pattern rules; `email` and `username` are removed
    whole unless the customer opted that exact dotted name in. An opted-in
    value still passes the pattern rules, so opting one back in can never
    smuggle a raw token through."""
    if not isinstance(user, dict):
        return user
    out = dict(user)
    if isinstance(out.get("id"), str):
        out["id"] = scrub_string(out["id"])
    for field in _REMOVED_USER_FIELDS:
        key = field[len("user.") :]
        value = out.get(key)
        if not isinstance(value, str):
            continue
        out[key] = scrub_string(value) if field in allowed else SCRUBBED
    return out


def _scrub_frame_context(frame: dict) -> dict:
    if not isinstance(frame, dict):
        return frame
    if not (
        frame.get("contextLine")
        or frame.get("preContext")
        or frame.get("postContext")
        or frame.get("vars")
    ):
        return frame
    out = dict(frame)
    if isinstance(out.get("contextLine"), str):
        out["contextLine"] = scrub_string(out["contextLine"])
    for key in ("preContext", "postContext"):
        lines = out.get(key)
        if isinstance(lines, list):
            out[key] = [scrub_string(line) if isinstance(line, str) else line for line in lines]
    if isinstance(out.get("vars"), dict):
        out["vars"] = _scrub_string_map(out["vars"])
    return out


def scrub_event(event: dict, allow_fields: "list[str] | None" = None) -> dict:
    """Scrubs one wire event. Returns a new dict; never mutates the input."""
    allowed = {f.lower() for f in (allow_fields or [])}
    out = dict(event)
    if isinstance(out.get("message"), str):
        out["message"] = scrub_string(out["message"])
    breadcrumbs = out.get("breadcrumbs")
    if isinstance(breadcrumbs, list):
        out["breadcrumbs"] = [_scrub_breadcrumb(c) if isinstance(c, dict) else c for c in breadcrumbs]
    frames = out.get("frames")
    if isinstance(frames, list):
        out["frames"] = [_scrub_frame_context(f) for f in frames]
    for key in ("tags", "context", "device"):
        if isinstance(out.get(key), dict):
            out[key] = _scrub_string_map(out[key])
    if isinstance(out.get("user"), dict):
        out["user"] = _scrub_user(out["user"], allowed)
    request = out.get("request")
    if isinstance(request, dict):
        request = dict(request)
        if isinstance(request.get("path"), str):
            request["path"] = scrub_string(request["path"])
        if isinstance(request.get("route"), str):
            request["route"] = scrub_string(request["route"])
        headers = request.get("headers")
        if isinstance(headers, dict):
            scrubbed_headers = {}
            for name, value in headers.items():
                lower = name.lower()
                if (lower in _REMOVED_HEADERS or is_key_denylisted(lower)) and lower not in allowed:
                    scrubbed_headers[name] = SCRUBBED
                else:
                    scrubbed_headers[name] = scrub_string(value) if isinstance(value, str) else value
            request["headers"] = scrubbed_headers
        out["request"] = request
    return out


# ---------------------------------------------------------------------------
# REA-264: customer-defined ADDITIONAL scrub rules. Mirrors
# packages/db/error-scrub-rules.ts and errors-js/custom-scrub.ts;
# errors-js/custom-scrub-vectors.json pins the three to identical
# output (tests/test_custom_scrub.py). Applied AFTER scrub_event, never
# instead of it: nothing here can relax a default. Rules arrive from the
# project's settings via GET /api/errors/v1/scrub-rules/<key> at init, or
# inline through init(scrub_rules=[...]); either way they only add.
# ---------------------------------------------------------------------------

CUSTOM_SCRUB_RULE_KINDS = ("field_name", "key_glob", "value_regex")
MAX_CUSTOM_SCRUB_RULES = 50
MAX_CUSTOM_SCRUB_PATTERN_LENGTH = 200
SCRUB_RULES_TIMEOUT_S = 5.0
_EMPTY_CUSTOM_SCRUB = {"names": frozenset(), "globs": (), "values": (), "count": 0}

# The single background thread that fetches the project's rules, and the two
# bounded waits that retire it. _close() uses the short one (it is called
# between tests, where a leftover thread compounds); the interpreter's exit
# hook uses the longer one, capped at a second, because a host process must
# never pay a visible shutdown delay for a best-effort fetch.
SCRUB_FETCH_THREAD_NAME = "realuptime-errors-scrub-rules"
SCRUB_FETCH_JOIN_S = 0.2
SCRUB_FETCH_EXIT_JOIN_S = min(SCRUB_RULES_TIMEOUT_S, 1.0)


def _glob_to_regex(glob: str) -> "re.Pattern[str]":
    out = "^"
    for ch in glob:
        if ch == "*":
            out += ".*"
        elif ch == "?":
            out += "."
        else:
            out += re.escape(ch)
    return re.compile(out + "$", re.IGNORECASE)


def validate_custom_scrub_rule(rule) -> bool:
    """The server validates every rule it stores with the full safe-subset
    check (no lookaround, backreferences, nested quantifiers, large repeats);
    this SDK only ever receives rules that passed it, so it carries the cheap
    half: shape, bounds, engine-portable syntax, compiles, non-empty match.
    Anything failing is skipped, never raised on."""
    if not isinstance(rule, dict):
        return False
    kind = rule.get("kind")
    pattern = rule.get("pattern")
    if kind not in CUSTOM_SCRUB_RULE_KINDS or not isinstance(pattern, str):
        return False
    if not pattern.strip() or len(pattern) > MAX_CUSTOM_SCRUB_PATTERN_LENGTH or "\n" in pattern or "\r" in pattern:
        return False
    if kind in ("field_name", "key_glob"):
        if pattern != pattern.strip():
            return False
        has_wildcard = "*" in pattern or "?" in pattern
        return has_wildcard if kind == "key_glob" else not has_wildcard
    # value_regex: portability guards the server also applies.
    if re.search(r"(?<!\\)\(\?(?!:)", pattern):
        return False
    if re.search(r"\\[1-9kpPuc]", pattern):
        return False
    try:
        compiled = re.compile(pattern)
    except re.error:
        return False
    return compiled.match("") is None


def compile_custom_scrub_rules(rules) -> dict:
    """Compiles rules, skipping invalid ones. Never raises."""
    names = set()
    globs = []
    values = []
    count = 0
    if not isinstance(rules, (list, tuple)):
        return dict(_EMPTY_CUSTOM_SCRUB)
    for rule in list(rules)[:MAX_CUSTOM_SCRUB_RULES]:
        if not validate_custom_scrub_rule(rule):
            continue
        count += 1
        kind = rule["kind"]
        pattern = rule["pattern"]
        if kind == "field_name":
            names.add(pattern.lower())
        elif kind == "key_glob":
            globs.append(_glob_to_regex(pattern))
        else:
            values.append(re.compile(pattern))
    return {"names": frozenset(names), "globs": tuple(globs), "values": tuple(values), "count": count}


def _custom_matches_key(name: str, compiled: dict) -> bool:
    lower = name.lower()
    if lower in compiled["names"]:
        return True
    for glob in compiled["globs"]:
        if glob.match(lower):
            return True
    return False


def _custom_value(value: str, compiled: dict) -> str:
    out = value
    for pattern in compiled["values"]:
        out = pattern.sub(SCRUBBED, out)
    return out


def _custom_entry(name: str, value: str, compiled: dict) -> str:
    if _custom_matches_key(name, compiled):
        return SCRUBBED
    return _custom_value(value, compiled)


def _custom_map(mapping, compiled: dict, prefix: str = ""):
    if not isinstance(mapping, dict):
        return mapping
    return {
        name: _custom_entry(prefix + name, value, compiled) if isinstance(value, str) else value
        for name, value in mapping.items()
    }


def apply_custom_scrub_rules(event: dict, compiled: dict) -> dict:
    """Applies compiled rules to an event that has ALREADY been through
    scrub_event. Returns a new dict; never mutates the input."""
    if not compiled or compiled.get("count", 0) == 0:
        return event
    out = dict(event)
    if isinstance(out.get("message"), str):
        out["message"] = _custom_value(out["message"], compiled)
    request = out.get("request")
    if isinstance(request, dict):
        request = dict(request)
        for key in ("path", "route"):
            if isinstance(request.get(key), str):
                request[key] = _custom_value(request[key], compiled)
        if isinstance(request.get("headers"), dict):
            request["headers"] = _custom_map(request["headers"], compiled)
        out["request"] = request
    breadcrumbs = out.get("breadcrumbs")
    if isinstance(breadcrumbs, list):
        next_crumbs = []
        for crumb in breadcrumbs:
            if not isinstance(crumb, dict):
                next_crumbs.append(crumb)
                continue
            c = dict(crumb)
            if isinstance(c.get("message"), str):
                c["message"] = _custom_value(c["message"], compiled)
            if isinstance(c.get("data"), dict):
                c["data"] = _custom_map(c["data"], compiled)
            next_crumbs.append(c)
        out["breadcrumbs"] = next_crumbs
    frames = out.get("frames")
    if isinstance(frames, list):
        next_frames = []
        for frame in frames:
            if not isinstance(frame, dict) or not (
                frame.get("contextLine") or frame.get("preContext") or frame.get("postContext") or frame.get("vars")
            ):
                next_frames.append(frame)
                continue
            f = dict(frame)
            if isinstance(f.get("contextLine"), str):
                f["contextLine"] = _custom_value(f["contextLine"], compiled)
            for key in ("preContext", "postContext"):
                if isinstance(f.get(key), list):
                    f[key] = [_custom_value(line, compiled) if isinstance(line, str) else line for line in f[key]]
            if isinstance(f.get("vars"), dict):
                f["vars"] = _custom_map(f["vars"], compiled)
            next_frames.append(f)
        out["frames"] = next_frames
    if isinstance(out.get("user"), dict):
        out["user"] = _custom_map(out["user"], compiled, "user.")
    for key in ("tags", "context", "device"):
        if isinstance(out.get(key), dict):
            out[key] = _custom_map(out[key], compiled)
    return out


def scrub_rules_url_for(dsn: str):
    """The rules endpoint for a DSN, or None for a DSN that is not
    ingest-shaped (no fetch is attempted then)."""
    marker = "/api/errors/v1/ingest/"
    at = dsn.find(marker)
    if at == -1:
        return None
    return dsn[:at] + "/api/errors/v1/scrub-rules/" + dsn[at + len(marker):]


def _http_get(url: str):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=SCRUB_RULES_TIMEOUT_S) as res:
            return res.status, res.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _clip(value: str, limit: int) -> str:
    return value[:limit] if len(value) > limit else value


def _source_context(filename: str, lineno: "int | None") -> dict:
    """Reads CONTEXT_LINES either side of the frame's line via linecache
    (Phase 3). Best-effort: an unreadable file yields no context rather than
    an error, and the lines are pattern-scrubbed with the event."""
    if not lineno or not filename or filename.startswith("<"):
        return {}
    try:
        context_line = linecache.getline(filename, lineno).rstrip("\n")
        if not context_line:
            return {}
        pre = [
            linecache.getline(filename, n).rstrip("\n")
            for n in range(max(1, lineno - CONTEXT_LINES), lineno)
        ]
        post = [linecache.getline(filename, n).rstrip("\n") for n in range(lineno + 1, lineno + 1 + CONTEXT_LINES)]
        while post and post[-1] == "":
            post.pop()
        return {
            "contextLine": _clip(context_line, MAX_STRING_LENGTH),
            "preContext": [_clip(line, MAX_STRING_LENGTH) for line in pre],
            "postContext": [_clip(line, MAX_STRING_LENGTH) for line in post],
        }
    except Exception:
        return {}


def _local_vars(frame_obj) -> dict:
    """v2 (REA-182): this frame's locals, stringified, bounded hard.

    OFF BY DEFAULT (init(include_local_variables=True) turns it on), because
    locals are the leakiest thing an error tracker can capture: the variable
    holding the password is, definitionally, in scope at the frame that
    failed to use it. The values pass the pattern scrub with everything
    else, but a regex net is not a guarantee, which is why the switch
    defaults to off rather than to "trust the patterns".

    Bounds: MAX_LOCAL_VARS_PER_FRAME entries, MAX_LOCAL_VAR_LENGTH
    characters each. Dunder names are skipped (they are interpreter
    bookkeeping, never the customer's data). A value whose repr() raises is
    reported as <unrepresentable> rather than swallowing the whole frame."""
    out = {}
    try:
        for name, value in list(frame_obj.f_locals.items()):
            if len(out) >= MAX_LOCAL_VARS_PER_FRAME:
                break
            if not isinstance(name, str) or name.startswith("__"):
                continue
            try:
                text = repr(value)
            except Exception:
                text = "<unrepresentable>"
            out[_clip(name, MAX_CONTEXT_KEY_LENGTH)] = _clip(text, MAX_LOCAL_VAR_LENGTH)
    except Exception:
        return {}
    return out


def _frames_from_exception(exc: BaseException, include_locals: bool = False) -> "list[dict] | None":
    """Walks the traceback directly rather than via traceback.extract_tb, so
    each wire frame can be paired with its own frame OBJECT when local-
    variable capture is on. The file/function/line values are identical to
    what extract_tb produced before (same co_filename, co_name, tb_lineno)."""
    frames = []
    tb = exc.__traceback__
    while tb is not None:
        frame_obj = tb.tb_frame
        filename = frame_obj.f_code.co_filename or ""
        name = frame_obj.f_code.co_name
        lineno = tb.tb_lineno
        in_app = "site-packages" not in filename and "dist-packages" not in filename and not filename.startswith("<")
        entry = {
            "file": _clip(filename, MAX_STRING_LENGTH),
            "function": _clip(name, MAX_STRING_LENGTH) if name else None,
            "line": lineno,
            "inApp": in_app,
        }
        entry.update(_source_context(filename, lineno))
        if include_locals:
            captured = _local_vars(frame_obj)
            if captured:
                entry["vars"] = captured
        frames.append(entry)
        if len(frames) >= MAX_FRAMES_PER_EVENT:
            break
        tb = tb.tb_next
    # Innermost first on the wire, matching the JS SDK's stack order.
    frames.reverse()
    return frames or None


def _detect_device() -> "dict | None":
    """v2: the runtime facts, read out of this process. Never the hostname,
    the local IP or a container id: those identify a MACHINE rather than a
    runtime and add nothing `release` + `environment` does not already say."""
    try:
        info = sys.version_info
        device = {
            "runtime": "python",
            "runtimeVersion": "%d.%d.%d" % (info[0], info[1], info[2]),
            "platform": _clip(str(sys.platform), MAX_STRING_LENGTH),
        }
        try:
            machine = platform.machine()
            if machine:
                device["arch"] = _clip(str(machine), MAX_STRING_LENGTH)
        except Exception:
            pass
        return device
    except Exception:
        return None


class _Transport:
    """Batched, buffered, backed-off delivery. Mirrors
    errors-js/client.ts: over_quota pauses until the reset instant,
    key_revoked disables for the process lifetime, transient failures back
    off exponentially, and client-side drops ride the next successful batch
    as droppedClient so they reach the product's visible drop counters. A
    batch that is too large is halved until it fits, and an event that is too
    large on its own is dropped and counted.

    One thread sends at a time, one batch per turn, so no event is sent twice
    side by side. A caller sends or waits only until the events that were
    there when it called are gone or delivery backs off, so events that other
    threads add meanwhile never hold it."""

    def __init__(self, endpoint, opener=None, now=None, log=None):
        self._endpoint = endpoint
        self._opener = opener or self._http_post
        self._now = now or time.time
        self._log_fn = log or (lambda message: print(message, file=sys.stderr))
        self._lock = threading.Lock()
        self._events: "list[dict]" = []
        self._dropped_since_report = 0
        self._in_flight = 0
        self._evicted_in_flight = 0
        self._batch_size = MAX_EVENTS_PER_BATCH
        self._enqueued = 0
        self._turn = threading.Condition(self._lock)
        self._sender = None
        self._nested_target = 0
        self._pid = os.getpid()
        self._backoff_s = 0.0
        self._next_attempt_at = 0.0
        self._paused_until = 0.0
        self._disabled = False
        self._logged_kinds: "set[str]" = set()

    def _http_post(self, url: str, body: bytes):
        req = urllib.request.Request(
            url, data=body, headers={"content-type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=SEND_TIMEOUT_S) as res:
                return res.status, res.read()
        except urllib.error.HTTPError as err:
            return err.code, err.read()

    def _log_once(self, kind: str, message: str) -> None:
        if kind in self._logged_kinds:
            return
        self._logged_kinds.add(kind)
        try:
            self._log_fn("[realuptime-errors] " + message)
        except Exception:
            pass

    def enqueue(self, event: dict) -> None:
        with self._lock:
            if self._disabled:
                return
            if len(self._events) >= BUFFER_MAX:
                self._events.pop(0)
                if self._evicted_in_flight < self._in_flight:
                    self._evicted_in_flight += 1
                else:
                    self._dropped_since_report += 1
            self._events.append(event)
            self._enqueued += 1
            target = self._enqueued
        self._send_until(target)

    def flush(self) -> None:
        """Sends what is due. Never raises."""
        self._send_until(self._enqueued)

    def _send_until(self, target: int) -> None:
        """Returns once the first `target` events ever enqueued are gone, or
        nothing is due."""
        try:
            if self._pid != os.getpid():
                # The thread that was sending does not exist after a fork.
                self._turn, self._sender, self._pid = threading.Condition(self._lock), None, os.getpid()
            me = threading.get_ident()
            if self._sender == me:
                # Called from the log callback or a signal handler inside this
                # thread's own turn, which sends the event after this batch.
                self._nested_target = target
                return
            going = True
            while going:
                try:
                    with self._turn:
                        while self._sender is not None and self._pending(target):
                            self._turn.wait()
                        if not self._pending(target):
                            return
                        self._sender = me
                    going = self._send_batch()
                finally:
                    with self._turn:
                        if self._sender == me:
                            self._settle()
                            self._sender = None
                            target = max(target, self._nested_target)
                            self._nested_target = 0
                            self._turn.notify_all()
        except Exception as failure:  # belt and braces: never crash the host
            self._log_once("internal", "delivery failed internally: %r" % (failure,))

    def _pending(self, target: int) -> bool:
        return self._enqueued - len(self._events) < target and self._due()

    def _due(self) -> bool:
        now = self._now()
        return not self._disabled and bool(self._events) and now >= self._next_attempt_at and now >= self._paused_until

    def _settle(self) -> None:
        """Counts what was evicted from a batch that did not arrive. Call with
        the lock held."""
        self._dropped_since_report += self._evicted_in_flight
        self._in_flight = 0
        self._evicted_in_flight = 0

    def _commit(self, count: int) -> None:
        """Removes the sent events. Call with the lock held."""
        del self._events[: max(0, count - self._evicted_in_flight)]
        self._in_flight = 0
        self._evicted_in_flight = 0

    def _shrink_or_drop(self, count: int, dropped_client: int) -> None:
        with self._lock:
            self._dropped_since_report += dropped_client
            if count > 1:
                self._batch_size = count // 2
                return
            self._commit(count)
            self._dropped_since_report += 1
        self._log_once(
            "oversize",
            "an event is too large for the ingest endpoint and was dropped; the events after it are still sent.",
        )

    def _send_batch(self) -> bool:
        """Sends one batch. False when the answer says to stop for now."""
        with self._lock:
            self._settle()
            if not self._due():
                return False
            events = self._events[: self._batch_size]
            self._in_flight = len(events)
            dropped_client = self._dropped_since_report
            self._dropped_since_report = 0
        batch = {"sdk": "%s/%s" % (SDK_NAME, SDK_VERSION), "droppedClient": dropped_client, "events": events}
        try:
            payload = json.dumps(batch).encode("utf-8")
            if len(payload) > MAX_BATCH_BYTES:
                self._shrink_or_drop(len(events), dropped_client)
                return True
            status, raw = self._opener(self._endpoint, payload)
        except Exception:
            with self._lock:
                self._dropped_since_report += dropped_client
            self._back_off("network", "cannot reach the ingest endpoint; buffering and retrying")
            return False
        try:
            body = json.loads(raw) if raw else {}
        except Exception:
            body = {}

        if 200 <= status < 300:
            with self._lock:
                self._commit(len(events))
                self._batch_size = min(self._batch_size * 2, MAX_EVENTS_PER_BATCH)
                self._backoff_s = 0.0
                self._next_attempt_at = 0.0
            if body.get("overQuota"):
                self._pause_until((body.get("quota") or {}).get("resetsAt"))
                self._log_once(
                    "over-quota",
                    "monthly event quota reached; pausing until the window resets. "
                    "Dropped events are counted and shown on your realuptime Errors dashboard.",
                )
                return False
            return True

        reason = body.get("reason")
        if status == 403 and reason == "key_revoked":
            with self._lock:
                self._disabled = True
            self._log_once(
                "revoked",
                "this project's ingest key was revoked; error reporting is disabled for this process. "
                "Rotate the key in realuptime Errors settings and redeploy with the new DSN.",
            )
            return False
        if status == 429 and reason == "over_quota":
            with self._lock:
                self._commit(len(events))
            self._pause_until(body.get("resetsAt"))
            self._log_once(
                "over-quota",
                "monthly event quota reached; pausing until the window resets. "
                "Dropped events are counted and shown on your realuptime Errors dashboard.",
            )
            return False
        if status == 400:
            with self._lock:
                self._commit(len(events))
                self._dropped_since_report += dropped_client
            self._log_once(
                "malformed",
                "the server refused a batch as malformed: %s. This is an SDK bug worth reporting."
                % (body.get("error") or "no detail",),
            )
            return True
        if status == 413:
            self._shrink_or_drop(len(events), dropped_client)
            return True

        with self._lock:
            self._dropped_since_report += dropped_client
        self._back_off("transient", "ingest endpoint answered %d; buffering and retrying" % status)
        return False

    def _pause_until(self, resets_at) -> None:
        parsed = None
        if isinstance(resets_at, str):
            try:
                import datetime

                parsed = datetime.datetime.fromisoformat(resets_at.replace("Z", "+00:00")).timestamp()
            except Exception:
                parsed = None
        with self._lock:
            self._paused_until = parsed if parsed is not None else self._now() + 3600.0

    def _back_off(self, kind: str, message: str) -> None:
        with self._lock:
            self._backoff_s = BACKOFF_START_S if self._backoff_s <= 0 else min(self._backoff_s * 2, BACKOFF_MAX_S)
            self._next_attempt_at = self._now() + self._backoff_s
        self._log_once(kind, message + " (backing off).")


class _Scope:
    """The user, tags, context and breadcrumbs of one unit of work. Bounded at
    WRITE time so a long-lived scope cannot grow without limit.

    While `shared` is set, everything that runs for the unit (its tasks and
    its thread-pool calls) reads and writes this one object. In every other
    case a write goes to a copy that only the writing context sees."""

    def __init__(self, state, source=None, shared=False):
        self.state = state
        self.lock = threading.Lock()
        self.shared = shared
        self.user: "dict | None" = None
        self.tags: "dict[str, str]" = {}
        self.context: "dict[str, str]" = {}
        self.breadcrumbs: "list[dict]" = []
        self.breadcrumbs_evicted = 0
        if source is not None:
            with source.lock:
                self.user = source.user
                self.tags = dict(source.tags)
                self.context = dict(source.context)
                self.breadcrumbs = list(source.breadcrumbs)
                self.breadcrumbs_evicted = source.breadcrumbs_evicted


class _State:
    def __init__(self, dsn, release, environment, allow_fields, transport, device=None, include_local_variables=False):
        self.dsn = dsn
        self.release = release
        self.environment = environment
        self.allow_fields = allow_fields
        self.transport = transport
        self.defaults = _Scope(self)
        self.device = device
        self.include_local_variables = include_local_variables
        # REA-264: compiled additional rules; inline ones now, the project's
        # fetched ones once the background GET lands.
        self.custom_scrub = dict(_EMPTY_CUSTOM_SCRUB)
        self._inline_scrub_rules: "list" = []


_state: "_State | None" = None
_scope_var: "contextvars.ContextVar[tuple | None]" = contextvars.ContextVar("realuptime_errors_scope", default=None)
_context_probe: "contextvars.ContextVar" = contextvars.ContextVar("realuptime_errors_context_probe", default=None)
_thread_local = threading.local()
_startup_task: "contextvars.ContextVar" = contextvars.ContextVar("realuptime_errors_startup_task", default=None)
_SCOPE_KEY = "realuptime_errors.scope"
_hook_installed = False
_previous_excepthook = None

# The ingest route's path shape: /api/errors/v1/ingest/<key>, an optional
# trailing slash, nothing else. Mirrors errors-js/index.ts's
# INGEST_PATH_RE and the marker checks in scrub_rules_url_for above.
_INGEST_PATH_RE = re.compile(r"^/api/errors/v1/ingest/[^/?#]+/?$")


def _is_ingest_url(dsn) -> bool:
    """REA-575: a dsn must be the full ingest URL the server hands out at
    project creation, not the bare rue_... key alone. Before this check,
    init() accepted any non-empty string and handed it straight to the
    transport as the fetch endpoint: a bare key is not a fetchable URL, so
    every send failed silently inside the transport's own never-raise
    handling, forever, with no signal anywhere."""
    try:
        parsed = urllib.parse.urlsplit(dsn)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return bool(_INGEST_PATH_RE.match(parsed.path))


def is_enabled() -> bool:
    """Whether error reporting is actually on: init() was called with a dsn
    that passed _is_ingest_url. A host process should log this once at
    startup rather than assume that wiring init() into the code means
    events are flowing."""
    return _state is not None


def init(
    dsn,
    release=None,
    environment=None,
    allow_fields=None,
    capture_unhandled=True,
    send_device_info=True,
    include_local_variables=False,
    scrub_rules=None,
    fetch_scrub_rules=True,
    _opener=None,
    _now=None,
    _log=None,
    _rules_fetcher=None,
):
    """Initializes the SDK. Safe to call twice (last call wins); a missing
    DSN logs once and stays inert. Never raises.

    v2 (REA-182) options:

      allow_fields            adds the dotted identity names "user.email"
                              and "user.username" to the existing per-field
                              header opt-back-in. Never a global switch.
      send_device_info        runtime/platform facts about THIS process
                              (never hostname or IP). Default on.
      include_local_variables per-frame locals. Default OFF, hard-capped
                              when on; see _local_vars for why.

    REA-264 options:

      scrub_rules             ADDITIONAL scrub rules for this process, each
                              {"kind": "field_name"|"key_glob"|"value_regex",
                              "pattern": ...}, applied after the defaults. An
                              invalid one is skipped. Nothing relaxes a
                              default.
      fetch_scrub_rules       fetch the project's additional rules (set in
                              realuptime Errors settings) once, on the SDK's
                              single background thread, and apply them
                              client-side too. Default True. Fails open to
                              the defaults; the server applies the same rules
                              at ingest regardless. The thread retires as
                              soon as the fetch lands, calling init() again
                              re-uses it rather than starting a second one,
                              and an interpreter-exit hook stops and joins it
                              for at most SCRUB_FETCH_EXIT_JOIN_S so process
                              shutdown is never delayed by more than that."""
    global _state
    try:
        log_fn = _log or (lambda message: print(message, file=sys.stderr))
        if not dsn or not isinstance(dsn, str):
            log_fn("[realuptime-errors] init called without a dsn; error reporting is disabled.")
            return
        if not _is_ingest_url(dsn):
            log_fn(
                "[realuptime-errors] dsn must be the full ingest URL, got a bare key (or a malformed URL); "
                "expected https://<host>/api/errors/v1/ingest/<key>. Error reporting is disabled."
            )
            return
        transport = _Transport(dsn, opener=_opener, now=_now, log=_log)
        _state = _State(
            dsn,
            release,
            environment,
            list(allow_fields or []),
            transport,
            device=_detect_device() if send_device_info else None,
            include_local_variables=bool(include_local_variables),
        )
        _state._inline_scrub_rules = list(scrub_rules or [])
        if scrub_rules:
            _state.custom_scrub = compile_custom_scrub_rules(scrub_rules)
        if capture_unhandled:
            _install_excepthook()
        if fetch_scrub_rules:
            _start_scrub_fetch(_state, _rules_fetcher or _http_get)
    except Exception as failure:
        try:
            print("[realuptime-errors] init failed: %r" % (failure,), file=sys.stderr)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Shutdown discipline: the scrub-rules fetch runs on ONE thread per process,
# and that thread is stopped and joined on _close() and at interpreter exit.
#
# Before this, every init() started its own daemon thread and _close() simply
# dropped the state, so a process that called init() repeatedly (a test suite
# is the obvious one, but so is any host that re-inits per worker or per
# config reload) finalized the interpreter with a pile of daemon threads
# parked inside urllib/ssl/getaddrinfo. CPython 3.11 kills daemon threads at
# an arbitrary point during finalization; killing several that are inside a
# C call segfaults the process AFTER the useful work is done. The RealUptime
# gate hit exactly that: 83 tests pass, then exit 139.
#
# Why the thread stays a DAEMON thread plus an atexit join, rather than
# becoming non-daemon: a non-daemon thread is joined by threading._shutdown
# with NO timeout, and this thread's worst case is not bounded by
# SCRUB_RULES_TIMEOUT_S. urlopen's timeout covers connect and read but not
# name resolution, and getaddrinfo against a dead resolver can block for tens
# of seconds. Making it non-daemon would trade a rare crash for a routine
# multi-second hang on every host process exit, so the thread stays a daemon
# and the atexit hook joins it for at most SCRUB_FETCH_EXIT_JOIN_S. Worst
# case that adds one second to process exit; the common case (the fetch has
# already finished and the thread has retired) adds nothing at all.
# ---------------------------------------------------------------------------

_scrub_fetch_lock = threading.Lock()
_scrub_fetch_thread: "threading.Thread | None" = None
_scrub_fetch_stop = threading.Event()
# At most one job waits here: a second init() replaces the pending fetch
# rather than queueing behind it, because only the newest state matters.
_scrub_fetch_job: "list" = []
_scrub_fetch_atexit_registered = False


def _start_scrub_fetch(for_state, fetcher) -> None:
    """Hands the fetch to the process's one fetch thread, starting it if it
    is not already running. Never raises."""
    global _scrub_fetch_thread, _scrub_fetch_atexit_registered
    try:
        with _scrub_fetch_lock:
            _scrub_fetch_stop.clear()
            del _scrub_fetch_job[:]
            _scrub_fetch_job.append((for_state, fetcher))
            # A fetch already in flight picks this up when it returns. Never
            # stack a second thread on top of a stuck one.
            if _scrub_fetch_thread is not None and _scrub_fetch_thread.is_alive():
                return
            if not _scrub_fetch_atexit_registered:
                atexit.register(_stop_scrub_fetch, SCRUB_FETCH_EXIT_JOIN_S)
                _scrub_fetch_atexit_registered = True
            _scrub_fetch_thread = threading.Thread(
                target=_scrub_fetch_worker, name=SCRUB_FETCH_THREAD_NAME, daemon=True
            )
            _scrub_fetch_thread.start()
    except Exception:
        # init() never raises, and reporting still works on the defaults.
        pass


def _scrub_fetch_worker() -> None:
    """Drains the pending fetch, then retires. Nothing idles: a process that
    inits once ends up with no SDK thread at all once the rules land."""
    global _scrub_fetch_thread
    while True:
        with _scrub_fetch_lock:
            if _scrub_fetch_stop.is_set() or not _scrub_fetch_job:
                if _scrub_fetch_thread is threading.current_thread():
                    _scrub_fetch_thread = None
                return
            for_state, fetcher = _scrub_fetch_job.pop()
            del _scrub_fetch_job[:]
        _fetch_scrub_rules(for_state, fetcher)


def _stop_scrub_fetch(join_timeout_s: float) -> None:
    """Tells the fetch thread to drop its result and waits a bounded time for
    it to end. A thread still inside a socket call cannot be interrupted, so
    this is a bounded wait, not a guarantee; what it does guarantee is that
    the result is discarded and that no second thread is ever started behind
    this one. Never raises."""
    try:
        with _scrub_fetch_lock:
            del _scrub_fetch_job[:]
            _scrub_fetch_stop.set()
            thread = _scrub_fetch_thread
        # Joined OUTSIDE the lock: the worker needs it to retire.
        if thread is not None and thread is not threading.current_thread():
            thread.join(join_timeout_s)
    except Exception:
        pass


def _fetch_scrub_rules(for_state, fetcher):
    """Best-effort, bounded, never raises, never blocks capture: an event
    sent before the response lands gets the defaults plus inline rules here
    and the project's rules at ingest."""
    try:
        url = scrub_rules_url_for(for_state.dsn)
        if not url:
            return
        status, body = fetcher(url)
        if status != 200:
            return
        parsed = json.loads(body.decode("utf-8") if isinstance(body, bytes) else body)
        rules = parsed.get("rules") if isinstance(parsed, dict) else None
        if not isinstance(rules, list):
            return
        # _close() or the exit hook ran while this was in flight; the result
        # belongs to a process that is done with us.
        if _scrub_fetch_stop.is_set():
            return
        # init may have been called again while this was in flight; only the
        # state this fetch was started for is updated.
        if _state is not for_state:
            return
        for_state.custom_scrub = compile_custom_scrub_rules(list(for_state._inline_scrub_rules) + rules)
    except Exception:
        # Fail open to the defaults. Silent by design; the server still
        # applies them.
        pass


def _scrub_for(state, event: dict) -> dict:
    """Defaults first, always; the customer's additional rules on the result."""
    return apply_custom_scrub_rules(scrub_event(event, state.allow_fields), state.custom_scrub)


def _install_excepthook():
    global _hook_installed, _previous_excepthook
    if _hook_installed:
        return
    _previous_excepthook = sys.excepthook

    def hook(exc_type, exc, tb):
        try:
            capture_exception(exc)
            flush()
        except Exception:
            pass
        if _previous_excepthook:
            _previous_excepthook(exc_type, exc, tb)

    sys.excepthook = hook
    _hook_installed = True


def _thread_token():
    """An object that stands for the running thread and is never reused."""
    token = getattr(_thread_local, "token", None)
    if token is None:
        token = _thread_local.token = object()
    return token


def _activate(scope) -> None:
    _scope_var.set((scope, _thread_token()))


def _active_scope() -> "_Scope | None":
    """The scope of the running context. Where Python starts a thread with a
    copy of its starter's context (`thread_inherit_context`), the scope in
    that copy belongs to the starter, not to the work the thread does."""
    entry = _scope_var.get()
    if entry is None:
        return None
    scope, token = entry
    if token is _thread_token() or not getattr(sys.flags, "thread_inherit_context", 0):
        return scope
    inherited = getattr(threading.current_thread(), "_context", None)
    if inherited is None or inherited.get(_scope_var) is not entry:
        return scope
    probe = object()
    reset = _context_probe.set(probe)
    try:
        if inherited.get(_context_probe) is probe:
            return None
    finally:
        _context_probe.reset(reset)
    aio = sys.modules.get("asyncio")
    in_loop = aio is not None and aio._get_running_loop() is not None
    return None if in_loop and not scope.shared else scope


def _current_scope(state) -> "_Scope | None":
    scope = _active_scope()
    return scope if scope is not None and scope.state is state else None


def _change_scope(state, change, everywhere=False) -> None:
    """Applies `change` to the current scope. `everywhere` also applies it to
    the defaults of every other scope when the caller is startup code."""
    scope = _current_scope(state)
    if scope is None or not scope.shared:
        scope = _Scope(state, scope or state.defaults)
        _activate(scope)
        if everywhere and _is_startup():
            with state.defaults.lock:
                change(state.defaults)
    with scope.lock:
        change(scope)


def _is_startup() -> bool:
    """The main thread outside an event loop, or the ASGI lifespan's own task."""
    aio = sys.modules.get("asyncio")
    if aio is not None and aio._get_running_loop() is not None:
        task = aio.current_task()
        return task is not None and task is _startup_task.get()
    return threading.current_thread() is threading.main_thread()


class _Unit:
    """One entry into a scope: what to put back, and whether to end it."""

    def __init__(self, scope, previous, owner):
        self.scope = scope
        self.previous = previous
        self.owner = owner


def _open_scope(carrier=None, inherit=False) -> "_Unit | None":
    """Starts a unit of work. When `carrier` (the request's environ or ASGI
    scope) already belongs to one, joins it, or returns None when it is the
    current one. Never raises."""
    try:
        state = _state
        if state is None:
            return None
        previous = _scope_var.get()
        scope = carrier.get(_SCOPE_KEY) if carrier is not None else None
        joined = scope is not None and scope.shared
        if joined and scope is _active_scope():
            return None
        if not joined:
            source = (_current_scope(state) if inherit else None) or state.defaults
            scope = _Scope(state, source, shared=True)
            if carrier is not None:
                carrier[_SCOPE_KEY] = scope
        _activate(scope)
        return _Unit(scope, previous, not joined)
    except Exception:
        return None


def _open_asgi_scope(scope) -> "_Unit | None":
    """_open_scope for one ASGI call. The lifespan is startup, not a unit."""
    if scope.get("type") != "lifespan":
        return _open_scope(scope)
    try:
        _startup_task.set(sys.modules["asyncio"].current_task())
    except Exception:
        pass
    return None


def _close_scope(unit, restore=True) -> None:
    if unit is None:
        return
    if unit.owner:
        unit.scope.shared = False
    _scope_var.set(unit.previous if restore else None)


class _ScopedBody:
    """A WSGI response that is produced while the server reads it. The
    request's scope is current during each step and ends with close()."""

    def __init__(self, body, scope):
        self._body = body
        self._scope = scope
        self._iterator = None

    def __iter__(self):
        return self

    def __next__(self):
        previous = _scope_var.get()
        _activate(self._scope)
        try:
            if self._iterator is None:
                self._iterator = iter(self._body)
            return next(self._iterator)
        finally:
            _scope_var.set(previous)

    def close(self):
        previous = _scope_var.get()
        _activate(self._scope)
        try:
            close = getattr(self._body, "close", None)
            if close is not None:
                close()
        finally:
            self._scope.shared = False
            _scope_var.set(previous)


def _is_complete_body(body, environ) -> bool:
    """A list, or a file for the server's own sendfile path, which the server
    recognizes by type."""
    file_wrapper = environ.get("wsgi.file_wrapper")
    return hasattr(body, "__len__") or (isinstance(file_wrapper, type) and isinstance(body, file_wrapper))


def _call_wsgi(app, environ, start_response):
    """Runs one WSGI call, and the reading of its response, as one unit."""
    unit = _open_scope(environ)
    try:
        body = app(environ, start_response)
        if unit is not None and unit.owner and not _is_complete_body(body, environ):
            body = _ScopedBody(body, unit.scope)
            unit.owner = False
        return body
    finally:
        _close_scope(unit)


def add_breadcrumb(message, category=None, data=None):
    """Records one breadcrumb onto the current request's, job's, task's or
    thread's bounded trail (Phase 3). The trail rides the NEXT captured event,
    newest last, at most
    MAX_BREADCRUMBS_PER_EVENT; older entries are evicted and the eviction
    count rides the event as breadcrumbsDropped, so a truncated trail is
    never presented as the whole story. Never raises."""
    try:
        state = _state
        if state is None or not isinstance(message, str):
            return
        crumb_data = None
        if isinstance(data, dict):
            crumb_data = {}
            for name, value in list(data.items())[:MAX_BREADCRUMB_DATA_ENTRIES]:
                if isinstance(value, str):
                    crumb_data[_clip(str(name), MAX_STRING_LENGTH)] = _clip(value, MAX_STRING_LENGTH)
        now = state.transport._now()
        crumb = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + ".000Z",
            "category": _clip(category, 100) if isinstance(category, str) else None,
            "message": _clip(message, MAX_STRING_LENGTH),
            "data": crumb_data,
        }

        def change(scope):
            scope.breadcrumbs.append(crumb)
            if len(scope.breadcrumbs) > MAX_BREADCRUMBS_PER_EVENT:
                scope.breadcrumbs.pop(0)
                scope.breadcrumbs_evicted += 1

        _change_scope(state, change)
    except Exception:
        pass


def set_user(user):
    """v2 (REA-182): sets the sticky identity applied to every subsequent
    event of the current request, job, task or thread. None clears it
    (sign-out).

    Only id / email / username are carried; anything else on the mapping is
    ignored rather than forwarded, so handing this the whole user record
    does not ship its address book. email and username are "[scrubbed]"
    before serialization unless the matching allow_fields entry is set.
    Never raises."""
    try:
        state = _state
        if state is None:
            return
        next_user = {}
        if isinstance(user, dict):
            for key in ("id", "email", "username"):
                value = user.get(key)
                if isinstance(value, str):
                    next_user[key] = _clip(value, MAX_STRING_LENGTH)

        def change(scope):
            scope.user = next_user or None

        _change_scope(state, change)
    except Exception:
        pass


def set_tag(key, value):
    """v2: sets one sticky tag on the current request, job, task or thread; a
    None value removes it. A tag set at startup, on the main thread or in the
    ASGI lifespan, applies everywhere. Tags past
    MAX_TAGS_PER_EVENT are ignored rather than evicting an existing one --
    silently replacing what the integrator set earlier is the worse
    surprise. Never raises."""
    try:
        state = _state
        if state is None or not isinstance(key, str) or not key:
            return
        name = _clip(key, MAX_CONTEXT_KEY_LENGTH)
        if value is not None and not isinstance(value, str):
            return

        def change(scope):
            if value is None:
                scope.tags.pop(name, None)
            elif name in scope.tags or len(scope.tags) < MAX_TAGS_PER_EVENT:
                scope.tags[name] = _clip(value, MAX_STRING_LENGTH)

        _change_scope(state, change, everywhere=True)
    except Exception:
        pass


def set_tags(tags):
    """v2: merges several sticky tags at once. Never raises."""
    try:
        if not isinstance(tags, dict):
            return
        for name, value in tags.items():
            set_tag(name, value)
    except Exception:
        pass


def set_context(key, value=None):
    """v2: sets one sticky custom-context entry, or merges a whole mapping:

        set_context("tenant", "acme")
        set_context({"tenant": "acme", "shard": "eu-1"})

    A None value removes the named entry; set_context(None) clears the whole
    context. It applies where set_tag applies. Never raises."""
    try:
        state = _state
        if state is None:
            return
        if key is None:
            _change_scope(state, lambda scope: scope.context.clear(), everywhere=True)
            return
        if isinstance(key, dict):
            for name, entry in key.items():
                set_context(name, entry)
            return
        if not isinstance(key, str) or not key:
            return
        name = _clip(key, MAX_CONTEXT_KEY_LENGTH)
        if value is not None and not isinstance(value, str):
            return

        def change(scope):
            if value is None:
                scope.context.pop(name, None)
            elif name in scope.context or len(scope.context) < MAX_CONTEXT_ENTRIES:
                scope.context[name] = _clip(value, MAX_STRING_LENGTH)

        _change_scope(state, change, everywhere=True)
    except Exception:
        pass


def _bounded_map(value, limit):
    """Bounds a caller-supplied per-capture override the same way the sticky
    setters bound the scope."""
    out = {}
    if not isinstance(value, dict):
        return out
    for name, entry in value.items():
        if len(out) >= limit:
            break
        if not isinstance(name, str) or not name or not isinstance(entry, str):
            continue
        out[_clip(name, MAX_CONTEXT_KEY_LENGTH)] = _clip(entry, MAX_STRING_LENGTH)
    return out


def _build_event(
    message,
    exception_type,
    frames,
    request=None,
    fingerprint=None,
    release=None,
    environment=None,
    user=None,
    tags=None,
    context=None,
):
    state = _state
    now = state.transport._now() if state else time.time()
    breadcrumbs = None
    breadcrumbs_dropped = 0
    scope_user = None
    scope_tags = {}
    scope_context = {}
    device = None
    if state is not None:
        scope = _Scope(state, _current_scope(state) or state.defaults)
        breadcrumbs = scope.breadcrumbs or None
        breadcrumbs_dropped = scope.breadcrumbs_evicted
        scope_user = dict(scope.user) if scope.user else None
        scope_tags = scope.tags
        scope_context = scope.context
        device = dict(state.device) if state.device else None
    event = {
        "occurredAt": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + ".000Z",
        "message": _clip(message, MAX_MESSAGE_LENGTH),
        "exceptionType": _clip(exception_type, MAX_STRING_LENGTH) if exception_type else None,
        "release": release or (state.release if state else None),
        "environment": environment or (state.environment if state else None),
        "frames": frames,
        "request": request,
        "fingerprint": fingerprint,
        "breadcrumbs": breadcrumbs,
        "breadcrumbsDropped": breadcrumbs_dropped,
        # Kept when a batch is sent again, so the intake can tell a repeat
        # from a new event (REA-2348).
        "eventId": str(uuid.uuid4()),
    }
    # v2 fields are emitted only when NON-EMPTY, so an integration that
    # never touches the v2 API keeps producing byte-identical v1 payloads.
    merged_user = scope_user
    if isinstance(user, dict):
        merged_user = dict(scope_user or {})
        merged_user.update({k: v for k, v in user.items() if k in ("id", "email", "username")})
    if merged_user:
        event["user"] = merged_user
    merged_tags = dict(scope_tags)
    merged_tags.update(_bounded_map(tags, MAX_TAGS_PER_EVENT))
    if merged_tags:
        event["tags"] = merged_tags
    merged_context = dict(scope_context)
    merged_context.update(_bounded_map(context, MAX_CONTEXT_ENTRIES))
    if merged_context:
        event["context"] = merged_context
    if device:
        event["device"] = device
    return event


def capture_exception(exc, request=None, fingerprint=None, release=None, environment=None, user=None, tags=None, context=None):
    """Reports an exception. Never raises.

    v2: user / tags / context are per-capture overrides merged OVER the
    sticky scope set by set_user / set_tag / set_context."""
    try:
        state = _state
        if state is None:
            return
        extra = {"user": user, "tags": tags, "context": context}
        if isinstance(exc, BaseException):
            event = _build_event(
                str(exc) or type(exc).__name__,
                type(exc).__name__,
                _frames_from_exception(exc, include_locals=state.include_local_variables),
                request=request,
                fingerprint=fingerprint,
                release=release,
                environment=environment,
                **extra,
            )
        else:
            event = _build_event(
                str(exc), None, None, request=request, fingerprint=fingerprint, release=release, environment=environment, **extra
            )
        state.transport.enqueue(_scrub_for(state, event))
    except Exception as failure:
        try:
            print("[realuptime-errors] capture_exception failed: %r" % (failure,), file=sys.stderr)
        except Exception:
            pass


def capture_message(message, request=None, fingerprint=None, release=None, environment=None, user=None, tags=None, context=None):
    """Reports a plain message. Never raises."""
    try:
        state = _state
        if state is None:
            return
        event = _build_event(
            str(message),
            None,
            None,
            request=request,
            fingerprint=fingerprint,
            release=release,
            environment=environment,
            user=user,
            tags=tags,
            context=context,
        )
        state.transport.enqueue(_scrub_for(state, event))
    except Exception:
        pass


def flush():
    """Delivers anything buffered. Never raises."""
    try:
        if _state is not None:
            _state.transport.flush()
    except Exception:
        pass


def _close():
    """Test seam: drops state, stops the scrub-rules fetch, and restores the
    excepthook. The fetch join is what keeps repeated init()/_close() cycles
    from leaving live threads behind; see the shutdown note above."""
    global _state, _hook_installed
    _stop_scrub_fetch(SCRUB_FETCH_JOIN_S)
    _state = None
    if _hook_installed and _previous_excepthook is not None:
        sys.excepthook = _previous_excepthook
        _hook_installed = False


class WsgiMiddleware:
    """Captures unhandled exceptions from a WSGI app, with the default
    minimal request context (method, path; status is unknown mid-flight and
    omitted rather than guessed). Re-raises: the middleware reports, the
    server keeps deciding what a 500 looks like. Every request gets its own
    user, tags, context and breadcrumbs, until its response is read."""

    def __init__(self, app):
        self._app = app

    def __call__(self, environ, start_response):
        return _call_wsgi(self._call_and_report, environ, start_response)

    def _call_and_report(self, environ, start_response):
        try:
            return self._app(environ, start_response)
        except Exception as exc:
            try:
                request = {
                    "method": environ.get("REQUEST_METHOD"),
                    "path": environ.get("PATH_INFO"),
                }
                capture_exception(exc, request=request)
            except Exception:
                pass
            raise


class AsgiMiddleware:
    """ASGI counterpart of WsgiMiddleware, http scope only."""

    def __init__(self, app):
        self._app = app

    async def __call__(self, scope, receive, send):
        unit = _open_asgi_scope(scope)
        try:
            await self._app(scope, receive, send)
        except Exception as exc:
            try:
                if scope.get("type") == "http":
                    request = {"method": scope.get("method"), "path": scope.get("path")}
                    capture_exception(exc, request=request)
                else:
                    capture_exception(exc)
            except Exception:
                pass
            raise
        finally:
            _close_scope(unit)
