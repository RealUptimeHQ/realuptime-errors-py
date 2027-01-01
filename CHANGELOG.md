# Changelog

## 0.5.0 (2027-01-01)


### Features

* **errors:** ship the framework adapters in the npm and PyPI packages
* **errors:** ship the framework adapters in the npm and PyPI packages


### Bug Fixes

* **errors-py:** count a captured error once when the program ends from it
* **errors-py:** keep the flush limit when no thread can start
* **errors-py:** one exit limit for all waits, and init() while a thread starts
* **errors:** deliver where a process ends without its exit hooks
* **errors:** hide a base64 secret whole wherever its first sign stands
* **errors:** hide a base64 secret with a plus sign whole
* **errors:** hide a dotted token whole, and never send an empty text from PHP
* **errors:** hide more secrets of well-known services before an error is sent
* **errors:** hide more secrets of well-known services before an error is sent
* **errors:** never hold a customer's app while a report is sent
* **errors:** never hold a customer's app while a report is sent
* **errors:** report crashes in Go, PHP, Python and Ruby once and leave them crashes
* **errors:** share one exit limit and keep early startup errors

## 0.4.5 (2026-12-31)


### Bug Fixes

* **errors:** give a new thread its own event context on every version
* **errors:** keep the event context while a response is streamed
* keep user, tags, context and breadcrumbs per request, job and thread
* keep user, tags, context and breadcrumbs per request, job and thread

## 0.4.4 (2026-12-30)


### Bug Fixes

* **errors:** a capture or flush never waits for events other threads add later (REA-2348)
* **errors:** one event that is too large no longer blocks the ones after it (REA-2348)
* **errors:** one event that is too large no longer blocks the ones after it (REA-2348)

## 0.4.3 (2026-12-23)


### Bug Fixes

* **errors:** scrub credential values in JSON, dict, colon and Authorization text (REA-2171)

## 0.4.2 (2026-11-13)


### Bug Fixes

* **errors:** scrub credential values in name=value text and query strings (REA-1260)

## 0.4.1 (2026-11-12)

### Features

* Scrubbing: a case-insensitive key-name denylist (password, secret, token, api key, authorization, credential, private key, access key, session) is applied before the pattern scrub, matching whole camelCase or snake_case segments.
* Scrubbing: new pattern rules for AWS access key ids, Stripe webhook signing secrets and credentials in URL userinfo.
* `init()` rejects a DSN that is not the full ingest URL (a bare key never worked and failed silently), and `is_enabled()` reports whether reporting is on.
* New DSNs name the dedicated intake host, `ingest.realuptime.io`. DSNs already issued keep working.

### Bug Fixes

* The thread that fetches the project's scrub rules is stopped and joined on close and at exit, so a process that calls `init()` repeatedly no longer crashes while the interpreter shuts down.

## 0.4.0 (2026-08-24)

First published release.

### Features

* Error capture with bounded buffering and honest drop counters, standard library only.
* Scrub-by-default for sensitive values before an event leaves the process.
* Wire contract v2: identity, tags, context and device fields.
* Flask, Django, FastAPI and Celery adapters.
* Additive-only custom scrub rules served for the project.
