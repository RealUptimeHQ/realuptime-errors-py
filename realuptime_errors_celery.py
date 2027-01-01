"""Celery signal hooks for realuptime-errors (REA-184).

Ships in the realuptime-errors package on PyPI.

Feature-detected: `celery.signals` is imported lazily, inside
`install_celery_signal_handlers()`, so importing this module never requires
Celery to be installed -- only actually calling that function does. Shares
the ONE existing capture/scrub/transport path in realuptime_errors.py.

Usage (in your Celery app's setup, e.g. celery.py, once per worker
process):

    from realuptime_errors_celery import install_celery_signal_handlers

    app = Celery("myapp")
    install_celery_signal_handlers()
"""

from __future__ import annotations

from realuptime_errors import _close_scope, _finish, _open_scope, capture_exception


def install_celery_signal_handlers():
    """Connects to Celery's `task_failure` signal, so a worker task's
    unhandled exception is captured the same way a web request's is, and to
    `task_prerun` and `task_postrun`, so every task gets its own user, tags,
    context and breadcrumbs. An eager task starts with those of its caller.
    Connect your own `task_prerun` handlers after this call: what they set
    then belongs to the task. `worker_process_shutdown` delivers what a pool
    process has not sent yet when it ends.
    Idempotent: calling it more than once keeps the first handlers rather
    than double-firing (Celery signals dedupe by `dispatch_uid`).

    Raises a clear `RuntimeError` naming the fix if Celery isn't installed,
    rather than failing this module's own import.
    """
    try:
        from celery.signals import task_failure, task_postrun, task_prerun, worker_process_shutdown
    except ImportError as exc:
        raise RuntimeError(
            "realuptime_errors_celery.install_celery_signal_handlers() "
            "requires Celery to be installed (pip install celery)."
        ) from exc

    def _on_task_prerun(task=None, **kwargs):
        try:
            request = task.request
            unit = _open_scope(inherit=bool(getattr(request, "is_eager", False)))
            if unit is not None:
                request.realuptime_errors_unit = unit
        except Exception:
            pass

    def _on_task_postrun(task=None, **kwargs):
        try:
            request = task.request
            unit = getattr(request, "realuptime_errors_unit", None)
            _close_scope(unit, restore=bool(getattr(request, "is_eager", False)))
        except Exception:
            pass

    def _on_task_failure(sender=None, task_id=None, exception=None, traceback=None, einfo=None, **kwargs):
        task_name = getattr(sender, "name", None) or "unknown-task"
        try:
            capture_exception(
                exception if isinstance(exception, BaseException) else RuntimeError(str(exception)),
                request=None,
                # A task's own type+message already carries the interesting
                # signal; the fingerprint pins occurrences to the TASK too,
                # so "ValueError in process_payment" and "ValueError in
                # send_email" never collapse into one issue.
                fingerprint=["celery", task_name, type(exception).__name__ if exception is not None else "Unknown"],
                # v2 (REA-182): the task NAME is a fixed vocabulary the
                # customer declared in their own code, so it filters the
                # issues list without exploding cardinality. The task's
                # ARGUMENTS stay uncaptured -- that is where their users'
                # data lives, and no amount of usefulness changes that.
                tags={"framework": "celery", "task": task_name},
            )
        except Exception:
            pass

    def _on_process_shutdown(**kwargs):
        # A pool process ends without running atexit hooks.
        _finish()

    task_prerun.connect(_on_task_prerun, weak=False, dispatch_uid="realuptime_errors_prerun")
    task_postrun.connect(_on_task_postrun, weak=False, dispatch_uid="realuptime_errors_postrun")
    task_failure.connect(_on_task_failure, weak=False, dispatch_uid="realuptime_errors_failure")
    worker_process_shutdown.connect(_on_process_shutdown, weak=False, dispatch_uid="realuptime_errors_shutdown")
    return _on_task_failure  # exposed for tests and for explicit disconnect
