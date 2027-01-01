"""Django middleware for realuptime-errors (REA-184).

Ships in the realuptime-errors package on PyPI.

Feature-detected: Django is imported lazily, at middleware construction
time, so importing this module never requires Django to be installed --
only actually wiring it into MIDDLEWARE does. Shares the ONE existing
capture/scrub/transport path in realuptime_errors.py; this file adds no
second pipe.

Usage (settings.py):

    MIDDLEWARE = [
        ...,
        "realuptime_errors_django.RealuptimeErrorsMiddleware",  # last
    ]

Mount it LAST in the list: Django calls middleware `process_exception`
hooks in the reverse of MIDDLEWARE's declared order, so a middleware
listed last sees an exception FIRST, before any other middleware's own
exception handling has a chance to swallow it.
"""

from __future__ import annotations

import contextvars

from realuptime_errors import _close_scope, _open_scope, capture_exception

_unit = contextvars.ContextVar("realuptime_errors_django_unit", default=None)


def _on_request_started(environ=None, scope=None, **_kwargs):
    _unit.set(_open_scope(environ if environ is not None else scope))


def _on_request_finished(**_kwargs):
    _close_scope(_unit.get())
    _unit.set(None)


class RealuptimeErrorsMiddleware:
    """New-style Django middleware (`__init__(get_response)` /
    `__call__(request)`), capturing via `process_exception` -- the hook
    Django calls with the exception BEFORE converting it into a response,
    so this middleware only observes and never changes what the client
    receives.

    `Http404` and `PermissionDenied` are routing/access outcomes, not
    application bugs (the same exclusion Django's own admin, and every
    mainstream error tracker's Django integration, makes), and are not
    captured.

    Django's `request_started` and `request_finished` signals give every
    request its own user, tags, context and breadcrumbs, whatever middleware
    sets them.
    """

    def __init__(self, get_response):
        try:
            import django  # noqa: F401
        except ImportError as exc:
            raise RuntimeError(
                "realuptime_errors_django.RealuptimeErrorsMiddleware requires "
                "Django to be installed (pip install django); this middleware "
                "is Django-only."
            ) from exc
        self.get_response = get_response
        try:
            from django.core.signals import request_finished, request_started

            request_started.connect(_on_request_started, dispatch_uid="realuptime_errors_started")
            request_finished.connect(_on_request_finished, dispatch_uid="realuptime_errors_finished")
        except ImportError:  # pragma: no cover -- every Django has them
            pass

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        try:
            from django.core.exceptions import PermissionDenied
            from django.http import Http404

            excluded = (Http404, PermissionDenied)
        except ImportError:  # pragma: no cover -- Django was present at __init__
            excluded = ()
        if excluded and isinstance(exception, excluded):
            return None
        try:
            # v2 (REA-182): the resolved URLconf ROUTE is the matched
            # template ("orders/<int:pk>/"), not the concrete path, so it
            # groups and carries no user-supplied bytes. Django sets
            # resolver_match only once routing succeeded; before that there
            # is honestly no route to name, and none is sent.
            payload = {
                "method": getattr(request, "method", None),
                "path": getattr(request, "path", None),
            }
            match = getattr(request, "resolver_match", None)
            route = getattr(match, "route", None) if match is not None else None
            if isinstance(route, str) and route:
                payload["route"] = route
            capture_exception(exception, request=payload, tags={"framework": "django"})
        except Exception:
            pass
        return None  # let Django's own exception handling continue unchanged
