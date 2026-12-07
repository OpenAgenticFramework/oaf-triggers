---
title: Development
nav_order: 4
---

# Development

## Repository layout

`src/` holds the service and migrations. The root `Dockerfile` builds the service image. Tests live in `tests/`.

## Local checks

Use Python 3.12 and uv. The lockfile fetches the organisation's own dependencies from GitHub over
https, so no GitHub account or SSH key is needed.

```bash
uv sync --frozen
uv run pytest -q --ignore=tests/db --ignore=tests/contract
```


The database and contract suites run separately in CI.

## Design rules

These hold for every change in this repository. A change that cannot keep one of them is a design question, not a patch.

1. **No open webhooks.** Every hook needs a signing secret (checked by handle through
   `M03.verify_webhook_signature`) or a header key (hash stored here), **checked before the body is
   parsed**. Unknown, disabled and suspended hooks all answer `webhook.not_found` (404).
2. **A webhook's answer follows the run, never precedes it** (R31). 202 only after M9 has committed the
   queued run; 429 at once over a limit; 503 only when the start is known not to have committed. The
   same delivery key retries the same firing exactly once; never two live credentials per firing.
3. **No worker passes a tenant id or borrows a user's credential.** Every firing, poll and email is a
   job enqueued by a definer keyed on its own row; the job's credential carries the tenant (R6).
4. **Never fetch an outside address directly.** Watcher polls go only through `M10.proxy_fetch` (R8,
   R18). Extension code never runs here.
5. **This module holds no secret value.** Signing secrets live in M3; this repository keeps only the
   `sec_…` handle or a header key's hash, and shows a new secret once.
6. **Restore switches nothing back on.** Reactivation re-enables exactly the triggers suspension
   turned off; a restore re-enables none.
7. **Schedules always carry a time zone**, fire once after downtime (or not at all when `skip`), and a
   slot never fires twice. A watcher records an item as seen only after its start is accepted.
8. **Per-firing state in one object dropped at its end**; nothing about one tenant's firing may reach
   another's (ADR 0014 open bug class).
