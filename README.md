# realuptime-errors

Zero-dependency error tracking SDK for Python, with Django, Flask,
FastAPI/Starlette, Celery, WSGI and ASGI integrations: part of
[RealUptime Errors](https://realuptime.io/errors).

This is a **mirror**. Open issues here. Changes are made in our source
repository and published to this one after each merge.

The Free plan has 10,000 error events a month and needs no card:
[plans and prices](https://realuptime.io/pricing).

## Install

Installable from the package registry (primary) or straight from this mirror's git history (e.g. to pin an exact commit).

```bash
pip install realuptime-errors
```

```bash
# or, straight from this mirror
pip install "git+https://github.com/RealUptimeHQ/realuptime-errors-py"
```

## Usage

```python
import realuptime_errors

realuptime_errors.init(
    dsn="https://realuptime.io/api/errors/v1/ingest/rue_...",  # from your project's dashboard
    release="v2.4.1",
    environment="production",
)

realuptime_errors.capture_exception(some_exception)
```

### Django

```python
# settings.py
import realuptime_errors

realuptime_errors.init(dsn=os.environ["REALUPTIME_ERRORS_DSN"])

MIDDLEWARE = [
    # ... your other middleware ...
    "realuptime_errors_django.RealuptimeErrorsMiddleware",  # last
]
```

### Flask

```python
from realuptime_errors_flask import FlaskErrors

app = Flask(__name__)
FlaskErrors(app, dsn=os.environ["REALUPTIME_ERRORS_DSN"])
```

With an application factory, make `errors = FlaskErrors(dsn=...)` once and
call `errors.init_app(app)` in the factory. An exception that one of your
error handlers takes is not reported.

### FastAPI and Starlette

```python
import realuptime_errors
from realuptime_errors_fastapi import FastApiMiddleware

realuptime_errors.init(dsn=os.environ["REALUPTIME_ERRORS_DSN"])

app = FastAPI()
app.add_middleware(FastApiMiddleware)
```

### Celery

```python
import realuptime_errors
from realuptime_errors_celery import install_celery_signal_handlers

realuptime_errors.init(dsn=os.environ["REALUPTIME_ERRORS_DSN"])

app = Celery("myapp")
install_celery_signal_handlers()
```

### Any other WSGI or ASGI app

WSGI: `app = realuptime_errors.WsgiMiddleware(app)`
ASGI: `app = realuptime_errors.AsgiMiddleware(app)`

## What this SDK actually does

- **Never raises out of a public function.** Every entry point catches
  everything; a broken SDK logs once to stderr (prefixed
  `[realuptime-errors]`) and goes quiet. An error tracker that crashes the
  app it watches is worse than none.
- **Scrubs PII by default, client-side**, before anything serializes:
  `Authorization`/`Proxy-Authorization`/`Cookie`/`Set-Cookie` headers are
  replaced whole; card-shaped digit runs (Luhn-checked), JWTs, prefixed API
  keys, and long hex/base64 runs are pattern-scrubbed anywhere they appear
  in the message, request context, breadcrumbs, or captured source lines.
  Opt one field back in with `allow_fields=["x-request-id"]`; there is no
  global "disable scrubbing" switch, by design.
- **Never silently drops.** The in-memory buffer (200 events) evicts the
  oldest event when full, counts every eviction, and reports the count on
  the next successful batch, so drops show up on your dashboard instead of
  disappearing.
- **Never holds your app.** One background thread per process sends, and tries
  again later when our endpoint can't be reached. The end of a program waits
  for the last reports, for at most 3 seconds, also when it ends with
  `os._exit()`, as an RQ job's process does: `init()` replaces that function
  with one that waits first. Where no thread runs between two calls, a capture
  sends inside the call, for at most 3 seconds: in AWS Lambda, and in uWSGI
  unless it has `enable-threads` together with `lazy-apps` or
  `py-call-uwsgi-fork-hooks`. In a daemon child of `multiprocessing`, such as a
  `Pool` worker, which its parent kills, it waits as long, unless it is called
  from an asyncio event loop.
- **Standard library only.** Installing it installs nothing else. The Flask,
  Django and Celery integrations import their framework only when you use them.

## API

| Function | Notes |
| --- | --- |
| `init(dsn, release=None, environment=None, allow_fields=None, capture_unhandled=True, background=True)` | Installs a `sys.excepthook` for unhandled exceptions unless `capture_unhandled=False`. Ctrl-C is not reported. `background=False` sends inside every capture, for at most 10 seconds. An exception that `capture_exception` already reported is not reported again, also not when another is raised `from` it. An exception in another thread, or in an asyncio task nobody awaits, is not reported by itself: capture it there. Safe to call twice; a missing DSN logs once and stays inert. |
| `capture_exception(exc, request=None, fingerprint=None, release=None, environment=None)` | Reports an exception. |
| `capture_message(message, ...)` | Reports a plain message. |
| `add_breadcrumb(message, category=None, data=None)` | Bounded trail (last 20), rides the next event. |
| `flush()` | Returns when everything buffered is sent, or after 10 seconds. |
| `WsgiMiddleware(app)` / `AsgiMiddleware(app)` | Captures unhandled exceptions with minimal request context (method, path), then re-raises. |

## Version

This mirror tracks SDK_VERSION `0.5.0` in `realuptime_errors.py`, the
string every event actually carries on the wire.

## Running the tests

The suite is in `tests/` and needs only Python 3 (no test dependencies):

```bash
python3 -m unittest discover -s tests
```

## License

MIT, see [LICENSE](./LICENSE).
