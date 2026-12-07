## What this changes

<!-- One or two sentences. What is different after this merges? -->

## Why

<!-- Link the issue. If there is no issue, say why this did not need one. -->

Closes #

## How it was verified

<!-- Name the command and quote its result, e.g. `uv run pytest -q` — 412 passed, 3 skipped.
     "The suite passed" is not a result. If the suite has not run since your last edit, say
     "implemented, not verified whole" rather than "done". -->

## Checklist

- [ ] The commit stages only files this change needs, by name
- [ ] Tests cover the behaviour this changes, including the failing case
- [ ] Documentation and contracts updated where this changes them
- [ ] A migration, if any, announces its revision number and says which `down_revision` moves if another lands first
- [ ] Nothing here is a breaking change, or the body says what breaks and for whom
