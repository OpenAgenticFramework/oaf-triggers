# oaf-triggers

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Webhook, schedule, watcher and inbound-email triggers for [OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/). It is module M11: it turns outside events into runs of published agents and workflows, by asking the orchestrator to start them.

## Where it fits

```mermaid
flowchart LR
  S[outside sender] --> GW[oaf-api gateway]
  GW --> TRIG[oaf-triggers]
  TRIG --> ORCH[oaf-orchestrator]
  TRIG --> RUN[oaf-runner]
  TRIG --> API[oaf-api]
```

## Status

The triggers service handles webhooks, schedules, watcher events and inbound email. The
platform release manifest pins the triggers image by digest. Inbound SMTP is optional.

**Testing the platform?** You do not build this repository. Install the whole platform from a
release with the [install guide](https://openagenticframework.github.io/OpenAgenticFramework/operations/install.html), and report problems on the
[main repository](https://github.com/OpenAgenticFramework/OpenAgenticFramework/issues) if you are not sure which component is at fault.

## Quick start

Use the [platform install guide](https://openagenticframework.github.io/OpenAgenticFramework/operations/install.html)
to run this component with the platform. See the [development guide](docs/development.md) for
local checks.

## Documentation

- This component: <https://openagenticframework.github.io/oaf-triggers/>
- The platform: <https://openagenticframework.github.io/OpenAgenticFramework/>
- In this repository: [`docs/SPEC.md`](docs/SPEC.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributors sign the CLA described there.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

Apache License 2.0. Copyright (c) 2026 AInvirion LLC.
