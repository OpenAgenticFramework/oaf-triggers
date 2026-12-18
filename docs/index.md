---
title: Home
nav_order: 1
---

# oaf-triggers

`oaf-triggers` is the part of [OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/) that **starts runs from the outside world**. A trigger says "when this happens, run that published agent or workflow". The things that can happen are a webhook call, a schedule coming due, a watcher seeing a new item in a feed or inbox, or an inbound email. It is module **M11**.

## What it will do

- **Trigger administration** (phase 2). Create, update, enable, disable, delete, rotate a secret, test and read the firing history, always against a published version of the target.
- **Webhooks** (phase 2). One unguessable URL per trigger, checked by a signing secret or a header key before the body is read, with two response modes (answer at once, or wait for the result) and per-trigger limits.
- **Schedules** (phase 2). Cron or a plain interval, always with a time zone, correct across daylight-saving changes, with a missed-run policy.
- **Watchers** (phase 2 sample watcher, phase 4 connector watchers). Poll an RSS feed or an HTTP endpoint, later new email or new GitHub issues; one run per new item and never a replay after a restart.
- **Inbound email** (phase 4). A random address per trigger on the installation's mail domain, a sender allowlist, attachments stored as files. The allowlist is optional — a trigger that names no senders admits any — and where it is set it authorises a sender it does not authenticate, so the listener belongs behind an authenticating relay **and** must be unreachable except from it — see [before you turn the SMTP listener on](how-it-works.md#before-you-turn-the-smtp-listener-on).
- **Suspension handling.** Stops a tenant's triggers when the tenant is suspended and turns exactly those back on.

It does not run anything itself. It asks [oaf-orchestrator](https://openagenticframework.github.io/oaf-orchestrator/) to start the run. See [How it works](how-it-works.md).

## Where it sits

```mermaid
flowchart LR
  S[outside sender] -- POST hooks --> GW[oaf-api gateway]
  UI[oaf-ui and API clients] --> GW
  GW -- routed --> TRIG[oaf-triggers<br/>M11]:::me
  MAIL[mail server] -- SMTP --> TRIG
  TRIG -- start_triggered_run --> ORCH[oaf-orchestrator]
  TRIG -- proxy_fetch for watchers --> RUN[oaf-runner]
  TRIG -- signatures, secrets, published targets, audit --> API[oaf-api]
  API -- enable or disable on publish and stop --> TRIG
  TRIG --> PG[(Postgres)]
  classDef me fill:#fde9a8,stroke:#b8860b,stroke-width:3px,color:#000
```

## Status

The triggers service handles webhooks, schedules, watcher events and inbound email. The
platform release manifest pins the triggers image by digest. Inbound SMTP is optional.

## Where to go next

- [How it works](how-it-works.md): the planned processes, flows, data and security rules.
- [In the platform](platform.md): the modules it implements, who calls it, what it calls and its phases.
- [Development](development.md): what is in the repository today and how it will be built.
- [SPEC](SPEC.md): the full specification slice.
- [Platform home](https://openagenticframework.github.io/OpenAgenticFramework/), [how the platform works](https://openagenticframework.github.io/OpenAgenticFramework/how-it-works.html) and [all components](https://openagenticframework.github.io/OpenAgenticFramework/components.html).
