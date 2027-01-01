"""Flask extension for realuptime-errors (REA-184).

Ships in the realuptime-errors package on PyPI.

Feature-detected: Flask is imported lazily, at `init_app()` time, so
importing this module never requires Flask to be installed. Shares the ONE
existing capture/scrub/transport path in realuptime_errors.py.

Usage:

    from flask import Flask
    from realuptime_errors_flask import FlaskErrors

    app = Flask(__name__)
    FlaskErrors(app, dsn="https://ingest.realuptime.io/api/errors/v1/ingest/rue_...")
    # or the two-step application-factory pattern:
    #   errors = FlaskErrors(dsn=...)
    #   errors.init_app(app)
"""

from __future__ import annotations

import realuptime_errors
from realuptime_errors import _call_wsgi, capture_exception

_REPORTED = "realuptime_errors.reported"


class FlaskErrors:
    """Standard Flask extension shape (`__init__(app=None)` /
    `init_app(app)`). Keyword arguments go to `realuptime_errors.init()`;
    leave them out when you call `init()` yourself.

    Two hooks report an unhandled exception exactly once:

      - `flask.got_request_exception`: the signal Flask sends for an
        exception no error handler took, before it builds the 500 response.
        A receiver only observes, so error handlers, `abort()`, debug pages
        and the 500 response stay as they are.
      - `app.teardown_request`: the safety net for what the signal does not
        cover, such as a response streamed with `stream_with_context`.

    It also wraps `app.wsgi_app`, so every request gets its own user, tags,
    context and breadcrumbs.
    """

    def __init__(self, app=None, **errors_init_kwargs):
        self._errors_init_kwargs = errors_init_kwargs
        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        if not hasattr(app, "wsgi_app") or not hasattr(app, "teardown_request"):
            raise RuntimeError(
                "realuptime_errors_flask.FlaskErrors requires a Flask app "
                "(no wsgi_app/teardown_request found); install Flask "
                "or check you're passing the right object."
            )
        try:
            import flask
        except ImportError as exc:
            raise RuntimeError(
                "realuptime_errors_flask.FlaskErrors requires Flask to be "
                "installed (pip install flask)."
            ) from exc

        if self._errors_init_kwargs:
            realuptime_errors.init(**{"dsn": None, **self._errors_init_kwargs})
        if "realuptime_errors" in app.extensions:
            return

        def _request_context():
            try:
                request = flask.request
                payload = {"method": request.method, "path": request.path}
                # v2 (REA-182): url_rule is the matched RULE
                # ("/orders/<int:order_id>"), populated only once routing
                # succeeded -- a 404 legitimately has no route to name.
                rule = getattr(getattr(request, "url_rule", None), "rule", None)
                if isinstance(rule, str) and rule:
                    payload["route"] = rule
                return payload
            except Exception:
                return None

        def _report(exc):
            capture_exception(exc, request=_request_context(), tags={"framework": "flask"})

        def _on_request_exception(_sender, exception=None, **_kwargs):
            _report(exception)
            try:
                flask.request.environ[_REPORTED] = exception
            except Exception:
                pass

        try:
            flask.got_request_exception.connect(_on_request_exception, app)
        except RuntimeError:
            pass
        app.extensions["realuptime_errors"] = _on_request_exception

        wsgi_app = app.wsgi_app

        def _scoped_wsgi_app(environ, start_response):
            return _call_wsgi(wsgi_app, environ, start_response)

        app.wsgi_app = _scoped_wsgi_app

        @app.teardown_request
        def _realuptime_teardown_request(exc):
            try:
                reported = flask.request.environ.pop(_REPORTED, None)
            except Exception:
                reported = None
            if isinstance(exc, Exception) and exc is not reported:
                _report(exc)
