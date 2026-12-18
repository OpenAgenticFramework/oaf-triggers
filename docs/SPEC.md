# oaf-triggers — specification slice

> Section numbers below ("6.10", "8.2") refer to the platform design. The design is
> summarised in the [architecture documents](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md):
> one contract per module, plus the ADRs that decided each shape.


This is the part of the OpenAgenticFramework design that `oaf-triggers` builds. It summarises; the
authority is the contract [M11][m11], the design section [6.9][d69] and the rulings named below. When
this file and those disagree, they win; say so on the issue.

[m11]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M11-triggers.md
[m09]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M09-orchestrator.md
[m10]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M10-runner.md
[m01]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M01-identity.md
[d69]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md
[rulings]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/rulings.md

## 1. Purpose and scope

**Owns (module M11):**

- **Trigger administration**: create, read, update, delete, enable, disable, rotate secret, test
  button, firing history — on a **published** target version.
- **Webhooks**: one unguessable URL per trigger, a signing secret or header key, two response modes
  (at once, with result), per-trigger limits, delivery keys.
- **Schedules**: cron or plain interval, always with a time zone, correct across daylight-saving
  changes, a missed-run policy.
- **Watchers**: the credential-free sample watcher (RSS, HTTP poll; phase 2), then connector watchers
  (new email, new GitHub issue; phase 4). One run per new item; a restart never replays.
- **Inbound email** (phase 4): `<random>@in.<install domain>`, a sender allowlist, attachments as files.
  The allowlist is optional (a trigger naming no senders admits any) and where set is an authorisation
  check over an unauthenticated `MAIL FROM`; the listener runs no `AUTH`. SPF, DKIM and DMARC authenticate
  a domain, not a mailbox, so it must sit behind a relay that binds the identity it authenticates to the
  envelope sender **and** be unreachable except from that relay.
- **Suspension handling**: stop a tenant's triggers and switch exactly those back on.
- **Its own `oaf.*` definers** (written, tested and migrated here; pinned by M1's guard).

**Does not own (and must not do):**

- Starting, running and answering runs: **M9** (`oaf-orchestrator`). M11 calls `start_triggered_run`;
  the per-tenant fairness cap and `max_running` are checked by M9; what a with-result webhook answers
  comes from M9's `await_trigger_response`.
- Holding signing secrets or connection secrets: **M3** (`oaf-api`). M11 keeps a handle.
- Opening outside sockets: **M10**'s `proxy_fetch` (`oaf-runner`).
- The API / MCP trigger (`startRun` through M12) and workflow → workflow (an M9 child run).
- Refusing more than one respond node on a path: **M8**'s publish check.
- The trigger list on an agent's profile and its test button: **M6**'s screens in `oaf-ui`.

## 2. Modules and design sections

| Piece | Design | Contract ([M11][m11]) | Rulings |
|---|---|---|---|
| Administration | 6.9, 6.6 and 6.8 (stop stops triggers) | section 2 `Triggers`, section 3 | R6 |
| Webhooks | 6.9 webhooks; 6.1 (signing secrets) | section 2 *Worker behaviour*, the firing sequences | R24, R31, L57; fixes I11, I12, rounds 3–5 |
| Schedules | 6.9 | section 2 *Schedule* | R6 |
| Watchers | 6.9, 6.3, 6.5 | section 2 *Watcher* | R8, R18 |
| Inbound email | 6.9 | section 2 *Inbound email* | OQ 4 → phase 4 Gaps G11 |
| Suspension | 6.2 | section 4 *Consumed* | R38, event-consumer rule |

## 3. Diagrams

### Where it sits

```mermaid
flowchart LR
  S[Outside sender] -- POST /v1/hooks/token --> GW[oaf-api gateway M12]
  UI[oaf-ui / API clients] -- /v1/triggers --> GW
  GW -- routed --> TRIG[oaf-triggers M11 :8004]
  MAIL[Mail server] -- SMTP :2525 --> TRIG
  TRIG -- start_triggered_run, get_triggered_run, await_trigger_response --> ORCH[oaf-orchestrator M9]
  TRIG -- proxy_fetch (watcher polls) --> RUN[oaf-runner M10]
  RUN -- address-checked --> FEED[(Feeds, APIs)]
  TRIG -- verify_webhook_signature, secrets by handle, use_secret --> API[oaf-api<br/>M1 M3 M5 M6 M8 M13 M18]
  API -- set_triggers_enabled_for (publish, stop) --> TRIG
  TRIG --> PG[(Postgres<br/>m11_triggers)]
```

### A webhook delivery (respond at once)

```mermaid
sequenceDiagram
  participant S as sender
  participant H as webhook handler (no credential yet)
  participant DB as Postgres (definers)
  participant M3 as oaf-api M3
  participant O as oaf-orchestrator M9
  S->>H: POST /v1/hooks/{hook_token} (+ signature or key, delivery key)
  H->>DB: oaf.resolve_webhook_endpoint(token)
  alt unknown, disabled or suspended
    H-->>S: 404 webhook.not_found
  end
  H->>M3: verify_webhook_signature(secret handle, endpoint id, ...) — before parsing the body
  alt wrong or missing
    H-->>S: 401 webhook.unauthenticated
  end
  H->>DB: oaf.enqueue_webhook_firing(endpoint, firing_key, payload)
  alt over max_starts_per_minute
    H-->>S: 429 webhook.rate_limited (Retry-After)
  end
  DB-->>H: firing id, pre-allocated run id, bound job credential (≤ 10 min)
  H->>O: start_triggered_run(job ctx, ..., run_id)
  alt max_running reached
    H-->>S: 429 webhook.too_many_running
  else committed
    H->>DB: record outcome started, revoke the firing credential
    H-->>S: 202 {run_id, status_url}
  else no answer in time
    H->>DB: oaf.firing_outcome(firing id) — revoke every credential, then run_committed?
    H-->>S: 202 if committed, else 503 webhook.unavailable (Retry-After)
  end
```

### A keyed retry

```mermaid
flowchart TD
  R[retry with the same delivery key] --> F{firing row state}
  F -- started --> A202[202 with the run id, start nothing]
  F -- pending, credential live --> P503[503 webhook.delivery_in_progress]
  F -- abandoned, or pending with a dead credential --> FO[oaf.firing_outcome: revoke all, ask run_committed]
  FO -- committed --> A202
  FO -- not committed --> RO[reopen the same row, same run id, mint one new credential, start as new]
```

### Firing outcome states (`trigger_firings.outcome`)

```mermaid
stateDiagram-v2
  [*] --> pending: firing definer inserted it (run id pre-allocated)
  pending --> started: run committed
  pending --> limited: over a per-trigger limit
  pending --> refused: refused (e.g. sender not allowed)
  pending --> abandoned: firing_outcome found no committed run
  abandoned --> pending: reopened by a keyed retry
  started --> [*]
  limited --> [*]
  refused --> [*]
```

### Watcher states

```mermaid
stateDiagram-v2
  [*] --> active
  active --> failing: 3 failed polls in a row
  failing --> stopped: 10 failed polls in a row (alert raised)
  stopped --> [*]
```

### A schedule slot and a watcher item

```mermaid
sequenceDiagram
  participant L as schedule / poll loop
  participant DB as Postgres (definers)
  participant J as firing job (job credential)
  participant P as oaf-runner proxy_fetch
  participant O as oaf-orchestrator
  L->>DB: oaf.enqueue_due_schedules() every 15 s and on wake-up (missed-run policy, firing key = slot)
  DB-->>J: one job per due slot
  J->>O: start_triggered_run (firing key = slot)
  L->>DB: oaf.enqueue_watcher_polls()
  DB-->>J: one poll job per due watcher
  J->>P: proxy_fetch (route kind watcher)
  loop each new item
    J->>O: start_triggered_run (firing key = item key)
    J->>DB: record watcher_seen only after the start is accepted
  end
```

## 4. Interfaces

### Produces

Internal operations (`oaf_kernel.contracts.m11`, `/internal/m11/v1/…`):

| Operation | Callers | Kinds | Phase |
|---|---|---|---|
| `Triggers.create_trigger`, `get_trigger`, `list_triggers`, `update_trigger`, `delete_trigger`, `set_trigger_enabled`, `rotate_webhook_secret`, `fire_test` | oaf-api | session, api_key, delegation (installation items, phase 5) | 2 |
| `Triggers.set_triggers_enabled_for` | oaf-api (M6, M8) | session, api_key, delegation, run (on-behalf-of) | declared 2; agents 3; workflows 4 |
| `InboundEmailSettingsApi.get_inbound_email_settings`, `update_inbound_email_settings` | oaf-api (M17) | none (installation, operator) | 4 |

Public operations ([M11 section 3][m11]): `createTrigger`, `listTriggers`, `getTrigger`,
`updateTrigger`, `deleteTrigger`, `enableTrigger`, `disableTrigger`, `rotateTriggerSecret`,
`testTrigger`, `listTriggerFirings`, `receiveWebhook` (`POST /v1/hooks/{hook_token}`, kinds **none**:
authenticated by the trigger's signature or header key), `getInboundEmailSettings`,
`updateInboundEmailSettings` (operator, phase 4).

Events (module outbox `m11_triggers.outbox`, R10): `trigger.trigger.created`, `.updated`, `.deleted`,
`.enabled`, `.disabled`, `.fired`, `.limited`; `trigger.schedule.missed`; `trigger.watcher.failing`,
`trigger.watcher.stopped`; `trigger.secret.rotated`. No secret in any payload.

Definers written, tested and migrated here (owners whose grants reach only the named M11 tables):
`oaf.resolve_webhook_endpoint(text)` (A79), `oaf.enqueue_webhook_firing(uuid, text, jsonb)` (A80),
`oaf.enqueue_due_schedules()` (A81), `oaf.enqueue_trigger_run(uuid, text)` (A14),
`oaf.enqueue_watcher_polls()` (A16), `oaf.enqueue_email_intake(text)` (A17),
`oaf.firing_outcome(uuid)` (A100), `m11_triggers.firing_binding(uuid)` (A97),
`m11_triggers.on_tenant_lifecycle(uuid)` (A89), `m11_triggers.read_outbox`, `enqueue_event_job`,
`purge_tenant_rows`.

`read_outbox` (A76, replaced at 0004) returns `(seq, event_id, event_type, subject_id, xact)` for
whole finished transactions; `subject_id` is the stopped watcher's `trg_` id, from the row's
`trigger_id`, for `trigger.watcher.stopped` and NULL otherwise (oaf-api#423 ruling 1). It never
returns a payload. It and `enqueue_event_job` (A77, 0004) are `oaf_worker`'s alone, and each body
refuses every other login.

Errors: `trigger.*`, `webhook.*`, `watcher.*`, `inbound_email.*` ([M11 section 5][m11]), each in `en`
and `es`.

### Consumes

| Call | From | Why |
|---|---|---|
| `M09.start_triggered_run`, `get_triggered_run`, `await_trigger_response`; `m09_orchestrator.run_committed(uuid)` (inside `oaf.firing_outcome`) | oaf-orchestrator | start the run with the pre-allocated id; look up a timed-out start; with-result responses |
| `M10.proxy_fetch` (kind `job`, route kind `watcher`) | oaf-runner | every watcher poll |
| `oaf.mint_bound_job_credential(text, uuid)` (A95), `oaf.revoke_firing_credentials(uuid)` (A105) | M1 definers in `oaf` | the firing's bound `job` credential |
| `M01.authorize`, `M01.require_operator` | oaf-api | administration; the mail domain |
| `M03.verify_webhook_signature` (no credential, by handle), `create_secret`, `replace_secret_value`, `delete_secret`, `use_secret` (`vault.for_module("M11")`) | oaf-api | signing secrets (`purpose="webhook_signing"`); connector watchers (phase 4) |
| `M05.get_connection` | oaf-api | connector watchers (phase 4) |
| `M06.current_published`, `M08.current_published`, `M08.trigger_nodes` | oaf-api | published targets; workflow trigger nodes (phase 4) |
| `M13.record_audit`, `record_installation_audit`, `raise_alert` | oaf-api | audit; "a watcher stops" |
| `M18.store_file` (owner kind `trigger`) | oaf-api | inbound-email attachments (phase 4) |
| Events `tenancy.tenant.suspended`, `.deleted`, `.reactivated`, `.restored` | M2 outbox | stop and re-enable triggers (through A89) |

## 5. Data it owns

Schema `m11_triggers` (ADR 0010). Tenant tables carry `tenant_id`, RLS `ENABLE` + `FORCE` with one
pinned policy; `installation_id` where a trigger belongs to an installed template. Tables whose policy
admits the `job` credential: `triggers` (read; a failing watcher's status), `trigger_firings`,
`watchers`, `watcher_seen`, `email_addresses` (read), `outbox`. `webhook_endpoints` and `schedules` are
read and written only by the definers.

| Table | Holds |
|---|---|
| `triggers` | kind, target (`agent` or `workflow`, plus `diagnostic` in phase 2), pinned published version, `source_node_id`, enabled, `disabled_by_suspension`, `max_running`, `max_starts_per_minute`, creator, `installation_id` |
| `webhook_endpoints` | trigger, the random path token, auth mode, the header key's **hash** or the signing secret's **M3 handle**, response mode, wait timeout; `signature_profile` (phase 6) |
| `schedules` | cron or interval, **time zone (required)**, missed-run policy, next fire time, last fired slot |
| `watchers` | source kind, URL or connection, interval, push subscription, status, last poll, last error |
| `watcher_seen` | item keys already seen |
| `email_addresses` | the random local part, optional sender allowlist |
| `trigger_firings` | random uuid id, firing key, pre-allocated run id, payload until the run starts, outcome, `reopened_txid`, `credential_expires_at`, the with-result response |
| `inbound_email_settings` | installation scope: the mail domain (inbound email is off until set) |
| `outbox` | this module's events |

## 6. Security rules

- **No open webhooks**; the signature or key is checked before the body is parsed and before any job
  exists. M3 checks the MAC by handle and answers true or false; no M3 definer reads an M11 table (R24).
- `receiveWebhook` answers 404 alike for an unknown token, a disabled trigger and a suspended tenant, so
  the URL reveals nothing about the tenant.
- The firing's bound `job` credential reaches only that trigger's firing actions, expires within
  10 minutes and is revoked when the handler answers. One firing never holds two live credentials.
- No worker passes a tenant id or borrows a user's credential; every start goes through a job whose
  tenant the definer took from the trigger's own row.
- Webhook payloads, polled items and email are **outside text**: M9 marks every triggered start
  `untrusted_input_seen`; M11 relies on no box to report it.
- Watchers fetch only through `proxy_fetch` (no private, loopback, link-local, metadata or internal
  address). Connector watchers use the connection's secret as M11's service identity, audited.
- Secrets are shown once (`TriggerSecretIssued`) and never returned again.
- Inbound email: `550` for any recipient while no domain is set, and for an unknown local part without
  saying whether the tenant exists.

## 7. Non-functional requirements

| What | Value | Source |
|---|---|---|
| Webhook body | ≤ 1 MiB (`webhook.payload_too_large`) — an unsigned 2 MiB body is still 401, not 413 | phase 2 Global Constraints; P2-6 |
| With-result wait | default 30 s, max 120 s; on timeout 202 and the run carries on | P2-6 |
| Per-trigger limits | `max_running` default 10 (1–1,000); `max_starts_per_minute` default 60 (1–6,000) | phase 2 Gaps |
| Webhook client rate | `/v1/hooks/*` exempt from the 60/min unauthenticated cap; 1,200/min per client address | phase 2 Gaps G6 |
| Bound firing credential | expires within 10 minutes; revoked when the handler answers | M11 |
| Schedule loop | every 15 s and on a coalesced wake-up | P2-6b |
| Watchers | interval ≥ 60 s; `failing` after 3 failed polls in a row, `stopped` after 10 | P2-7 |
| Flood | 500 calls against `max_running` 5 and 20/min start at most 20 runs, never more than 5 at once | P2-6 |
| Concurrency | 2 tenants × 200 concurrent firings never cross state | P2-6 |
| Inbound email | message ≤ 25 MiB (`552`); local part 20 base32 characters; listener port 2525 | P4-5g |

## 8. Decisions that bind it

- **ADR 0014** — enqueue paths keyed on the trigger's own row; the open bug class for workers.
- **ADR 0020** point 4 — work with neither a user nor a run borrows no credential.
- **ADR 0015** — coalesced wake-ups and a backstop poll; module events through the outbox.
- **ADR 0010** — schema `m11_triggers`; **ADR 0006** — attachments stored by M18.
- **R6** every firing, poll and email is a job. **R8, R18** watcher polls only through the egress
  proxy. **R10, R38** module events through this module's own outbox and reader definers. **R24**
  webhook signatures checked by M3 by handle. **R31** a webhook's 202 follows the queued run. **L57**
  accepted residual: a sender without delivery keys may create duplicate runs when the outcome lookup
  times out; delivery keys are recommended on the trigger's profile and in the API docs.

## 9. Open questions touching this repository

- M11 OQ 4 (inbound email reception) — phase 4 Gaps G11: an `aiosmtpd` listener in this repository;
  the hosted mail domain and MX records are an open deployment decision, D5 (it blocks only turning the feature on
  in the hosted install).
- M11 OQ 5 / M9 OQ 12 (status URL) — phase 2 Gaps G20: `{run_id, status_url: "/v1/runs/<run_id>"}`,
  readable with a credential.
- Phase 2 G2: target kind `diagnostic` exists so phase 2 can show triggers before agents and workflows;
  `agent` and `workflow` targets answer `trigger.kind_not_available` until phases 3 and 4.
- Phase 2 G5: this process serves `/v1/triggers` and `/v1/hooks` (written into M11 by P2-0h).
- Phase 4 G16: the connector watchers are `gmail.new_message`, `imap.new_message`, `github.new_issue`.
- Phase 6 G2: a per-endpoint `signature_profile` (`oaf` default, `github`).
