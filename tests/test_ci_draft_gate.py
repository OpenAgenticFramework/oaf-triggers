# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Draft pull requests: required jobs fail at once, other pull-request jobs skip, and
ready starts the run.

A skipped job counts as passing for a required check, so a required job must FAIL on a draft rather
than skip. Branch protection is not readable from a workflow, so the required contexts
are named here; keep them in step with the branch rule. Read as text, so comments and
layout stay out of the question.
"""

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
REQUIRED = {"test", "db-tests"}
# ci.yml is the light Validate. merge-result.yml (oaf-api) gates its own pull-request jobs on the
# draft flag and posts no status on a draft; it is a three-job security shape, so it is
# not rewritten.
LIGHT = {"ci.yml", "merge-result.yml", "cla-auto-sign.yml", "main-red.yml"}
NOT_DRAFT = "!(github.event_name == 'pull_request' && github.event.pull_request.draft)"
# Steps that must keep running whatever happened before them: one asserts a publishing rule and
# cannot fire on a pull request; one only reads and prints the job's memory peak, and another test
# requires its condition to be exactly `always()`.
EXEMPT_STEPS = {"only a tag or main may publish", "memory high-water mark"}
TYPES = {"opened", "synchronize", "reopened", "ready_for_review", "converted_to_draft"}
GATE = "(github.event_name != 'pull_request' || !github.event.pull_request.draft)"
FAIL_IF = "if: ${{ github.event_name == 'pull_request' && github.event.pull_request.draft }}"


def pr_workflows() -> dict[str, str]:
    out = {}
    for p in sorted(WORKFLOWS.glob("*.y*ml")):
        text = p.read_text()
        if p.name not in LIGHT and re.search(r"^  pull_request:", text, re.M):
            out[p.name] = text
    return out


def jobs(text: str) -> dict[str, str]:
    body = text[re.search(r"^jobs:\n", text, re.M).end() :]
    parts = re.split(r"(?m)^(?=  [A-Za-z0-9_-]+:\s*$)", body)
    named = re.compile(r"  ([A-Za-z0-9_-]+):")
    return {m.group(1): p for p in parts if (m := named.match(p))}


def name_of(jid: str, block: str) -> str:
    m = re.search(r"^    name:\s*(.+?)\s*$", block, re.M)
    return m.group(1).strip("'\"") if m else jid


def first_step(block: str) -> str:
    steps = block[re.search(r"^    steps:\n", block, re.M).end() :]
    lines = [ln for ln in steps.splitlines() if not ln.strip().startswith("#")]
    out = []
    for ln in lines:
        if ln.lstrip().startswith("- ") and out:
            break
        out.append(ln.strip())
    return "\n".join(out)


def late_steps(block: str) -> list[tuple[str, str]]:
    """(step name, condition) for every step whose `if:` runs after a failure: always(),
    cancelled() or failure(). Multi-line conditions are joined."""
    out, name = [], ""
    lines = block.splitlines()
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s.startswith("- name:"):
            name = s[len("- name:") :].strip().strip("'\"")
        elif s.startswith("- "):
            name = s[2:]
        m = re.match(r"^(\s{6,})(?:- )?if:\s*(.*)$", ln)
        if not m:
            continue
        cond = m.group(2)
        if cond in (">", ">-", "|", "|-"):
            ind = len(m.group(1))
            cont = []
            for nxt in lines[i + 1 :]:
                if len(nxt) - len(nxt.lstrip()) <= ind:
                    break
                cont.append(nxt.strip())
            cond = " ".join(cont)
        if any(k in cond for k in ("always()", "cancelled()", "failure()")):
            out.append((name, cond))
    return out


def faults(wfs: dict[str, str]) -> list[str]:
    bad, seen = [], set()
    for f, text in wfs.items():
        m = re.search(
            r"^  pull_request:\n(?:    .*\n|\s*#.*\n)*?    types: \[([^\]]*)\]", text, re.M
        )
        got = {t.strip() for t in m.group(1).split(",")} if m else set()
        if TYPES - got:
            bad.append(f"{f}: pull_request types lack {sorted(TYPES - got)}")
        for jid, block in jobs(text).items():
            name = name_of(jid, block)
            job_if = " ".join(ln.strip() for ln in block.splitlines() if ln.startswith("    if:"))
            if name in REQUIRED:
                seen.add(name)
                step = first_step(block)
                if FAIL_IF not in step or "exit 1" not in step:
                    bad.append(f"{f}:{jid}: required, must fail first on a draft")
                if job_if:
                    # Any job-level condition can skip it, and a skipped required job
                    # counts as passing.
                    bad.append(f"{f}:{jid}: required, must have no job-level if")
                for step_name, cond in late_steps(block):
                    # The draft clause must be ANDed onto the whole condition, so a `||` cannot
                    # reopen it: the condition must end with ") && <not-draft> }}".
                    ended = cond.rstrip().endswith(") && " + NOT_DRAFT + " }}")
                    if step_name not in EXEMPT_STEPS and not ended:
                        bad.append(f"{f}:{jid}: step {step_name!r} runs after the draft failure")
            elif not (
                job_if == "if: ${{ " + GATE + " }}" or job_if.endswith(") && " + GATE + " }}")
            ):
                # The gate must be the whole condition or ANDed onto all of it, so
                # `|| true` cannot reopen it.
                bad.append(
                    f"{f}:{jid}: runs on every draft push; its job-level if must be or"
                    " AND the draft gate"
                )
    if REQUIRED - seen:
        bad.append(f"required checks with no job: {sorted(REQUIRED - seen)}")
    return bad


def test_drafts_fail_required_jobs_and_skip_the_rest():
    assert faults(pr_workflows()) == []


def mutated(wfs: dict[str, str], old: str, new: str) -> dict[str, str] | None:
    """The whole set with one workflow mutated, so a fault is not hidden by another
    file's absence."""
    for f, text in wfs.items():
        if old in text:
            return {**wfs, f: text.replace(old, new, 1)}
    return None


def test_the_reader_can_fail():
    wfs = pr_workflows()
    assert wfs, "no pull-request workflows read: the test would pass on nothing"
    assert faults(wfs) == []
    cases = [
        (", converted_to_draft", ""),
        (FAIL_IF, "if: ${{ false }}"),
        (" && " + GATE + " }}", " }}"),
        ("    if: ${{ " + GATE + " }}\n", ""),
        (" && " + NOT_DRAFT, ""),
        ("if: ${{ " + GATE + " }}", "if: ${{ " + GATE + " || true }}"),
        (") && " + GATE + " }}", ") && " + GATE + " || true }}"),
        (") && " + NOT_DRAFT, ") || " + NOT_DRAFT),
    ]
    tried = 0
    for old, new in cases:
        m = mutated(wfs, old, new)
        if m is not None:
            tried += 1
            assert faults(m), f"mutation not caught: {old!r}"
    assert tried >= 2
    # a required job given any job-level if is refused
    for f, text in wfs.items():
        for jid, block in jobs(text).items():
            if name_of(jid, block) in REQUIRED:
                bad = text.replace(block, block.replace("\n", "\n    if: ${{ true }}\n", 1), 1)
                assert faults({**wfs, f: bad}), "a job-level if on a required job was not caught"
                return
