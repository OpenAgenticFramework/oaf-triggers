---
name: Bug report
about: Something does not work as the documentation says
title: '[BUG] '
labels: 'bug'
assignees: ''
---

<!--
Thank you for testing. Installing or setting up the platform? File it on the main repository,
https://github.com/OpenAgenticFramework/OpenAgenticFramework/issues, if you are not sure which
component is at fault: we move issues to the right repository.

A security problem? Do not open an issue. See SECURITY.md for the private route.

Before you paste logs, remove secrets. The setup link (`/setup#...`), the `oaf_maint` password
printed by `bootstrap`, provider keys and access tokens must never appear in an issue.
-->

## What happened

A clear description of what went wrong, and the exact error message if there was one.

## What you expected

What you expected to happen instead, and the documentation page that told you so, if any.

## Steps to reproduce

1. First step
2. Second step
3. What you saw

## Your setup

- **Release tag** (`git describe --tags` in your clone, for example `v2026.12.3`), or `main` with its commit:
- **Installed how** (the install guide's Docker Compose install, or something else):
- **OS and CPU** (for example Ubuntu 24.04, x86_64):
- **Docker and Compose** (`docker --version`, `docker compose version`):
- **Settings you changed** (names and values from your `.env` or shell, secrets removed):
- **Browser**, if it is a problem in the web UI:
- **AI provider**, if it is a problem with agents or the assistant (OpenAI, Anthropic, Ollama, ...):

## Logs

The output of `docker compose ps -a`, and the log of the service or job that failed
(`docker compose logs --no-log-prefix <service>`). Remove secrets first.

```text

```

## Anything else

Screenshots, workarounds you found, or what you think the cause is.
