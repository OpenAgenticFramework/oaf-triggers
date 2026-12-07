---
title: In the platform
nav_order: 3
---

# In the platform

> Everything here is **planned**. No code exists yet; the connections below are the design.

## Modules it implements

| Module | Contract | What this repository does for it |
|---|---|---|
| M11 Triggers | [M11](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M11-triggers.html) | All of it: administration, webhooks, schedules, watchers, inbound email, suspension handling. |

## Who calls it, and through what

| Caller | Through | For |
|---|---|---|
| Outside senders | HTTP `POST /v1/hooks/{hook_token}`, via the [oaf-api](https://openagenticframework.github.io/oaf-api/) gateway | Webhook deliveries |
| [oaf-ui](https://openagenticframework.github.io/oaf-ui/) and API clients | HTTP `/v1/triggers`, via the gateway | Administering triggers |
| [oaf-api](https://openagenticframework.github.io/oaf-api/) agent and workflow modules | internal listener | Enabling or disabling a target's triggers on publish and stop |
| [oaf-api](https://openagenticframework.github.io/oaf-api/) install and setup | internal listener | Reading and updating the inbound-email settings (phase 4) |
| Mail servers | SMTP on port 2525 | Inbound email (phase 4) |

## What it calls

| Target | Through | For |
|---|---|---|
| [oaf-orchestrator](https://openagenticframework.github.io/oaf-orchestrator/) | internal listener | `start_triggered_run`, `get_triggered_run`, `await_trigger_response`; a database function that asks whether a run committed |
| [oaf-runner](https://openagenticframework.github.io/oaf-runner/) | internal listener | `proxy_fetch` for every watcher poll |
| [oaf-api](https://openagenticframework.github.io/oaf-api/) | internal listener and database functions | Authorisation, signature checks and secrets (vault), published targets, tool connections, audit and alerts, file storage for attachments, bound job credentials |
| [oaf-kernel](https://openagenticframework.github.io/oaf-kernel/) | library import | Contract types, test fakes |
| Postgres | database | Schema `m11_triggers` |

## Place in the roadmap

| Phase | What this repository delivers | State |
|---|---|---|
| 2 Run engine | Administration and webhooks, schedules and the tenancy consumer, the sample watcher | Planned |
| 3 Agents | Agent triggers that follow publish and stop | Planned |
| 4 Workflows | Workflow triggers, inbound email, connector watchers (new email, new GitHub issue) | Planned |
| 5 Outside doors | Delegations on installation triggers | Planned |
| 6 Software factory | The GitHub signature profile for webhook triggers | Planned |

Turning on inbound email in a hosted installation also needs a mail domain decision that is still open. See the [platform walk-through](https://openagenticframework.github.io/OpenAgenticFramework/how-it-works.html) and the [component list](https://openagenticframework.github.io/OpenAgenticFramework/components.html).
