---
title: How it works
nav_order: 2
---

# How it works

> **Design, not code.** Nothing on this page is built. It describes what `oaf-triggers` is specified to do, with the phase that delivers each part. Where this page and the contract differ, the [M11 contract](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M11-triggers.html) wins.

## Processes and entry points (planned)

One image, `ghcr.io/openagenticframework/oaf-triggers`, run as the `triggers` service:

| Entry point | Listens on | Does | Phase |
|---|---|---|---|
| main service | public `:8004`, internal `:9000` | `/v1/triggers` administration and `/v1/hooks/{hook_token}` webhooks, routed here by the API gateway; the internal operations; the schedule and watcher loops | 2 |
| `oaf-triggers smtp` | port 2525 inside the container | Receives inbound email | 4 |

### Before you turn the SMTP listener on

**The sender allowlist authorises a sender it does not authenticate. Do not expose this listener
directly.**

The listener takes the sender from the SMTP `MAIL FROM` command — a value the connecting client
types. It runs no `AUTH` and checks no sending host. So the allowlist answers *is this address
allowed to start this trigger*, never *is this really that address*: anyone who can open a
connection to the listener can claim an allowed sender.

**And a trigger need not have an allowlist at all.** When none is set, any sender is admitted and
the envelope is not consulted — so for that trigger the address alone is the entire control.

The address is a real control: its local part comes from a cryptographic random source, so guessing
it is not a practical attack. But it is a secret rather than an authentication, and there is only
one of it. Treat it accordingly — a forwarded mail, a ticket, a mailing list or a logged envelope
hands over the whole control for a trigger with no allowlist, and one of two halves for the rest.

**What to do:**

1. Put a mail relay in front of it, enforcing SPF, DKIM and DMARC for `in.<mail domain>` and
   forwarding only what passes. **That is not enough on its own:** those three authenticate a
   *domain*, while the allowlist matches a *full address*, so anyone who can send through an
   authorised host for that domain can still choose the local part in `MAIL FROM`. The relay must
   bind the identity it authenticates to the envelope sender, or rewrite the envelope to one it
   has authenticated.
2. Reach the listener only from that relay — a private network or a host allowlist. Port 2525 is
   inside the container and its compose profile is off by default; keep it that way until step 1
   exists.
3. Set MX records for `in.<mail domain>` to the relay, never to this listener.

**Steps 1 and 2 are both required, not alternatives.** Restricting the peer to a relay achieves
nothing if that relay authenticates nobody, and a relay that authenticates perfectly achieves
nothing if a client can reach port 2525 directly.

Without step 1 the allowlist does still reject a sender it does not list — it is not useless — but
it cannot stop a direct client naming one, so it should not be the only thing between a stranger
and a run.

One smaller thing worth knowing when you place this: an unknown address and a known address with a
disallowed sender both answer `550`, with different text, so a client can tell them apart. With a
hundred-bit local part that is not a route to discovering an address, but it does let someone who
has obtained one confirm it is live.

## Packages (planned)

| Package | Responsibility | Phase |
|---|---|---|
| `admin/` | trigger administration service and routes | 2, 3, 5 |
| `webhooks/` | the handler, the signature check, signature profiles | 2, 6 |
| `schedules/` | schedule parsing and the schedule loop | 2 |
| `consumers.py` | tenant suspension and deletion consumer | 2 |
| `watchers/` | RSS and HTTP poll watchers; later `connectors/` for email and GitHub | 2, 4 |
| `agent_targets.py`, `workflows.py` | triggers that follow agent publish and stop; triggers made from workflow trigger nodes | 3, 4 |
| `email/` | SMTP listener and intake | 4 |

## The core idea: every firing is a job

Nothing here borrows a user's credential or passes a tenant id. Each firing, poll or email is a **job** enqueued by a database function that finds the tenant on the trigger's own row. The run is then started through the orchestrator's `start_triggered_run`, with that job's credential. A webhook's answer follows the run: it says 202 only after the orchestrator has committed the queued run.

### A webhook delivery

```mermaid
sequenceDiagram
  participant S as sender
  participant H as webhook handler
  participant DB as Postgres
  participant V as oaf-api vault
  participant O as oaf-orchestrator
  S->>H: POST /v1/hooks/token with signature or key and delivery key
  H->>DB: resolve_webhook_endpoint(token)
  alt unknown, disabled or suspended
    H-->>S: 404 webhook.not_found
  end
  H->>V: verify_webhook_signature by handle, before parsing the body
  alt wrong or missing
    H-->>S: 401 webhook.unauthenticated
  end
  H->>DB: enqueue_webhook_firing(endpoint, firing key, payload)
  alt over max_starts_per_minute
    H-->>S: 429 webhook.rate_limited
  end
  DB-->>H: firing id, pre-allocated run id, bound job credential (10 min at most)
  H->>O: start_triggered_run(..., run_id)
  alt max_running reached
    H-->>S: 429 webhook.too_many_running
  else committed
    H->>DB: record started, revoke the firing credential
    H-->>S: 202 with run_id and status_url
  else no answer in time
    H->>DB: firing_outcome: revoke credentials, ask whether the run committed
    H-->>S: 202 if committed, else 503 webhook.unavailable
  end
```

A retry with the same delivery key is safe:

```mermaid
flowchart TD
  R[retry with the same delivery key] --> F{firing row state}
  F -- started --> A202[202 with the run id, start nothing]
  F -- pending, credential live --> P503[503 webhook.delivery_in_progress]
  F -- abandoned, or pending with a dead credential --> FO[firing_outcome: revoke all, ask run_committed]
  FO -- committed --> A202
  FO -- not committed --> RO[reopen the same row and run id, mint one new credential, start]
```

A sender that sends no delivery key may get a duplicate run if the outcome lookup times out. The design accepts this and recommends delivery keys.

### Schedules and watchers

```mermaid
sequenceDiagram
  participant L as schedule and poll loops
  participant DB as Postgres
  participant J as firing job
  participant P as oaf-runner proxy_fetch
  participant O as oaf-orchestrator
  L->>DB: enqueue_due_schedules, every 15 s and on wake-up
  DB-->>J: one job per due slot
  J->>O: start_triggered_run (firing key is the slot)
  L->>DB: enqueue_watcher_polls
  DB-->>J: one poll job per due watcher
  J->>P: proxy_fetch
  loop each new item
    J->>O: start_triggered_run (firing key is the item)
    J->>DB: record the item as seen, only after the start is accepted
  end
```

A watcher moves from active to `failing` after 3 failed polls in a row and to `stopped` after 10, and raises an alert when it stops. Watcher intervals are at least 60 seconds.

## Data it owns

Schema `m11_triggers`. Tenant tables carry `tenant_id` with row-level security enabled and forced.

| Table | Holds |
|---|---|
| `triggers` | kind, target (agent or workflow; a diagnostic target in phase 2), pinned published version, enabled flag, limits, creator |
| `webhook_endpoints` | the random path token, auth mode, the header key's hash or the signing secret's vault handle, response mode, wait timeout |
| `schedules` | cron or interval, required time zone, missed-run policy, next fire time |
| `watchers`, `watcher_seen` | source, interval, status, last poll and error; item keys already seen |
| `email_addresses`, `inbound_email_settings` | the random local part and optional sender allowlist; the installation's mail domain |
| `trigger_firings` | firing key, pre-allocated run id, payload until the run starts, outcome |
| `outbox` | this module's events |

## Security boundaries

- **No open webhooks.** A signing secret or header key is checked before the body is parsed and before any job exists. The vault checks the signature by handle; the secret never reaches this service.
- An unknown token, a disabled trigger and a suspended tenant all answer 404, so a URL reveals nothing about the tenant.
- The firing's bound credential reaches only that trigger's firing actions, expires within 10 minutes and is revoked when the handler answers. One firing never holds two live credentials.
- Webhook payloads, polled items and email are **outside text**: the orchestrator marks every triggered run as having seen untrusted input.
- Watchers fetch only through the runner's egress proxy, which refuses private, loopback, link-local, metadata and internal addresses.
- Secrets are shown once when created or rotated and never returned again.
- Inbound email answers `550` for any recipient while no mail domain is set, and for an unknown address without revealing whether the tenant exists.
- Webhook body limit 1 MiB; with-result wait default 30 seconds, maximum 120.

## Sending to a webhook

- **Header key:** send `OAF-Webhook-Key: <key>`.
- **Signing secret:** send `OAF-Webhook-Timestamp: <unix seconds>` and `OAF-Webhook-Signature: v1=<hex>`, the HMAC-SHA256 under the secret of `v1:<timestamp>:<delivery key, or empty>:<raw body>`. A timestamp more than 5 minutes from the receiver's clock is refused.
- **Delivery key:** send `Idempotency-Key: <key>` (printable, no spaces, at most 200 characters). A retry with the same key is the same firing and never starts a second run. It is required with a signing secret (400 without it). With a header key it is optional, and without one each call is its own firing.
- The body is JSON: an object is the run's input, any other value arrives as `{"body": <value>}`.

## Exact interfaces

- [M11 Triggers contract](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M11-triggers.html)
- [M9 Orchestrator contract](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M09-orchestrator.html), triggered starts
- [M10 Runner contract](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M10-runner.html), `proxy_fetch`
- [ADR 0014, tenant isolation](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0014-tenant-isolation.html), [ADR 0015, queue and event transport](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0015-queue-and-event-transport.html), [ADR 0020, internal service calls](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0020-internal-service-calls.html)
- [Platform rules](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rules.html) and [rulings](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rulings.html)
