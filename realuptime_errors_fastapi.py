"""FastAPI/Starlette middleware for realuptime-errors (REA-184).

Ships in the realuptime-errors package on PyPI.

True zero-dependency: this file never imports "fastapi" or "starlette".
FastAPI IS Starlette, and Starlette's `add_middleware` accepts any class
implementing the raw ASGI protocol (`__init__(app, **options)` plus an
async `__call__(scope, receive, send)`) -- the exact shape
`realuptime_errors.AsgiMiddleware` already has. This module is that same
shape with one addition: when Starlette has resolved a route, it reads the
route's declared PATH TEMPLATE (e.g. "/orders/{id}") off the ASGI scope
instead of the raw request path, so occurrences group by endpoint rather
than by every distinct id that ever 500'd. That's duck-typed on the scope
dict Starlette already populates -- still nothing to import.

Usage:

    from realuptime_errors_fastapi import FastApiMiddleware

    app = FastAPI()
    app.add_middleware(FastApiMiddleware)

    # or, wrapped directly like any ASGI app:
    app = FastApiMiddleware(app)
"""

from __future__ import annotations

from realuptime_errors import _close_scope, _Lifespan, _open_asgi_scope, capture_exception


class FastApiMiddleware:
    """ASGI middleware, HTTP scope only (matches
    `realuptime_errors.AsgiMiddleware`'s convention). Re-raises after
    capture: this middleware only observes, Starlette's own exception
    handling and response generation are unaffected."""

    def __init__(self, app, **_options):
        self._app = app

    async def __call__(self, scope, receive, send):
        unit = _open_asgi_scope(scope)
        if scope.get("type") != "http":
            if scope.get("type") == "lifespan":
                lifespan = _Lifespan(receive, send)
                receive, send = lifespan.receive, lifespan.send
            try:
                await self._app(scope, receive, send)
            finally:
                _close_scope(unit)
            return
        try:
            await self._app(scope, receive, send)
        except Exception as exc:
            try:
                route = scope.get("route")
                template = getattr(route, "path", None)
                path = template or scope.get("path")
                payload = {"method": scope.get("method"), "path": path}
                # v2 (REA-182): the route TEMPLATE reported in its own
                # field. Starlette puts `route` in the scope only once
                # routing matched, so its absence here is honest rather
                # than a guess, and `path` keeps exactly what it always had.
                if isinstance(template, str) and template:
                    payload["route"] = template
                capture_exception(exc, request=payload, tags={"framework": "fastapi"})
            except Exception:
                pass
            raise
        finally:
            _close_scope(unit)
