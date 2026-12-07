# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every workflow file must be one GitHub can load.

Usage: python3 -I .github/scripts/check_workflows.py [directory]

Two pull requests, each green alone, can merge into a workflow file with a repeated key or with a
`needs:` on a job the other one renamed. GitHub rejects such a file whole: the run ends `failure`
with no job executed, and nothing says why. A YAML loader does not see it either -- PyYAML keeps
the LAST of two equal keys and says nothing (oaf-runner#105).

This runs in `Validate Repository Files` (ci.yml), a required job in a file of its own, so a broken
`test.yml` or `image.yml` cannot stop it from running. It reads the tree it is given: the pull
request merged with main as main was when the run started, and main itself on a push. It cannot see
a merge that happened after that run.
"""

import sys
from pathlib import Path

import yaml


class Fault(Exception):
    pass


class UniqueKeyLoader(yaml.BaseLoader):
    """Every scalar a plain string, as GitHub reads a key (so `on` and `yes` are not booleans, and
    not one key), and a mapping with a repeated key refused."""

    def construct_mapping(self, node, deep=False):
        seen = {}
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            line = key_node.start_mark.line + 1
            if key in seen:
                raise Fault(f"duplicate key {key!r} at line {line} (first at line {seen[key]})")
            seen[key] = line
        return super().construct_mapping(node, deep)


def problem(text: str) -> str | None:
    """The first fault in one workflow's text; None if it is sound."""
    try:
        doc = yaml.load(text, Loader=UniqueKeyLoader)  # noqa: S506 - BaseLoader subclass
    except Fault as e:
        return str(e)
    except yaml.YAMLError as e:
        return f"does not parse: {e}"
    if not isinstance(doc, dict):
        return "not a mapping"
    if not doc.get("on"):
        return "no `on:` trigger"
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return "no `jobs:`"
    left: dict[str, set[str]] = {}
    for name, job in jobs.items():
        if not isinstance(job, dict):
            return f"job {name!r} is not a mapping"
        needs = job.get("needs") or []
        left[name] = {needs} if isinstance(needs, str) else set(needs)
        for need in sorted(left[name]):
            if need not in jobs:
                return f"job {name!r} needs {need!r}, which is not a job in this file"
    # Take away every job whose needs are all gone; what cannot be taken away waits on itself.
    while ready := [name for name, needs in left.items() if not needs & left.keys()]:
        for name in ready:
            del left[name]
    if left:
        return f"jobs that can never start, a cycle in `needs:`: {', '.join(sorted(left))}"
    return None


#: One planted file per fault, and a sound one. A checker that cannot see these proves nothing.
CONTROLS = (
    (
        "on: x\njobs:\n  a:\n    if: x\n    if: y\n",
        "duplicate key 'if' at line 5 (first at line 4)",
    ),
    ("on: x\njobs:\n  a:\n    needs: b\n", "job 'a' needs 'b', which is not a job in this file"),
    ("on: x\njobs:\n  a:\n    needs: a\n", "jobs that can never start, a cycle in `needs:`: a"),
    (
        "on: x\njobs:\n  a:\n    needs: b\n  b:\n    needs: [a]\n  c:\n    if: x\n",
        "jobs that can never start, a cycle in `needs:`: a, b",
    ),
    ("a: [", "does not parse"),
    ("- a\n", "not a mapping"),
    ("jobs:\n  a:\n    if: x\n", "no `on:` trigger"),
    ("on: push\n", "no `jobs:`"),
    ("on: x\njobs:\n  a:\n    if: x\n  b:\n    needs: [a]\n", None),
    ("on: x\njobs:\n  on:\n    if: x\n  yes:\n    needs: on\n", None),
)


def main(argv: list[str]) -> int:
    for text, want in CONTROLS:
        got = problem(text)
        if not (got is None if want is None else got is not None and got.startswith(want)):
            print(f"this check is broken: {text!r} gave {got!r}, expected {want!r}")
            return 2
    root = Path(argv[1] if len(argv) > 1 else ".github/workflows")
    files = sorted([*root.glob("*.yml"), *root.glob("*.yaml")])
    if not files:
        print(f"no workflow files under {root}: this check cannot have looked")
        return 2
    bad = 0
    for path in files:
        fault = problem(path.read_text(encoding="utf-8"))
        print(f"{'FAIL' if fault else 'ok  '}  {path}{f': {fault}' if fault else ''}")
        bad += fault is not None
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
