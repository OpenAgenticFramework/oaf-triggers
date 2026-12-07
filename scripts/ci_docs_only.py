# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Decide whether a change is documentation-only, so CI can skip the expensive jobs (#698).

Usage:
    python3 -I scripts/ci_docs_only.py <base> <head>

Prints one line per changed path (`light` or `heavy`, with the reason), then `docs_only=true` or
`docs_only=false`, and appends the same `docs_only=` line to $GITHUB_OUTPUT when it is set. It
always exits 0: the answer is the output, and any doubt is `false`.

A path is light by EXTENSION: a `*.md` file, or a `*.svg` or `*.png` file under `docs/`, and none
of the paths below. Any other file type is heavy wherever it is, including under `docs/` (a YAML,
JSON or script there may be something a check or the image reads -- `docs/_config.yml` is the one
in this repository today). A change is documentation-only when it has at least one path and every
path is light.

**Which copy of this script runs.** CI never runs the pull request's own copy: the `changes` job
takes this file from the trusted base revision (`git show <base>:scripts/ci_docs_only.py`), so a
pull request cannot edit the classifier to skip its own expensive jobs. A base with no copy of the
script answers `false`.

**Fail safe toward running.** Every way of not knowing answers `false`, which runs the expensive
jobs: an all-zero base (a new branch or a first push), a base or head git cannot find, a failed
diff, an empty diff, and any exception. A wrong `false` costs one run; a wrong `true` merges an
untested change.

**This repository's heavy-documentation exception list is EMPTY, and that is a finding, not an
omission.** glue carries three entries because checks there read those markdown paths. Derived
here by searching `scripts/`, `tests/`, `ci/`, `e2e/` and `src/` for `docs`, for `.md` and for
`README`: the only two hits in `scripts/` and `tests/` are the word "docstring". No script and no
test opens a markdown file. The only checks that read markdown at all are in the
`validate` job of ci.yml -- `test -f README.md` and friends, and markdownlint over `**/*.md` --
and that job is cheap, ungated and always runs, so a markdown change is still checked by it.
The image reads none: `docs` is in `.dockerignore` and the Dockerfile copies `pyproject.toml`,
`uv.lock` and `src` only.

And a `*.md` outside `docs/` stays heavy under the directories in HEAVY_MD_DIRS below, which are
this repository's own code-adjacent directories: a markdown file there may be a fixture, a
template or something a script reads, and being wrong in that direction costs one run.

**`.github/` is in that list, and the three prose templates under it are allowlisted BY EXACT
PATH instead.** An earlier version of this exempted the whole directory, which was wrong in the
expensive direction: it made every present *and future* markdown file under `.github/` light, so
an operational fixture dropped there later -- something a workflow or a script reads -- would have
read as documentation and skipped the gated jobs. With the directory heavy and three paths
allowlisted, a fourth markdown file under `.github/` is heavy by default, and
`TrackedMarkdown::test_the_template_allowlist_matches_the_tree` goes red so somebody has to decide
about it rather than inheriting an exemption.

The three are verified, not assumed: `git ls-files '.github/**/*.md' '.github/*.md'` returns
exactly these three, and a grep of `.github/`, `scripts/`, `tests/`, `src/` and `ci/` for any
`.github/<path>.md` reference finds nothing that reads them. They are matched by **equality, not
prefix**, so `.github/ISSUE_TEMPLATE/bug_report_v2.md` is heavy.

"""

import os
import re
import subprocess
import sys

# Markdown paths that a gated check in THIS repository reads, so a change to one must run the
# expensive jobs. Empty: see this module's docstring for how that was derived. If a later change
# makes db-tests or the image read a markdown file, its path belongs here.
HEAVY_DOCS: tuple[str, ...] = ()

# Markdown that IS documentation although it sits in a code-adjacent directory, matched by
# EQUALITY and never by prefix. Only GitHub's own prose templates qualify, and only because every
# one was checked: nothing in .github/, scripts/, tests/, src/ or ci/ reads any of them. A new
# file under .github/ does NOT inherit this -- it is heavy, and the inventory test says so.
LIGHT_PATHS = (
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/ISSUE_TEMPLATE/feature_request.md",
    ".github/pull_request_template.md",
)

DOCS_IMAGE_EXTS = (".svg", ".png")

# This repository's code-adjacent directories, from `git ls-files | awk -F/ 'NF>1{print $1}'`.
# `e2e/` is in the list because it holds code. `.github/` is in it too: its three prose
# templates are allowlisted above by exact path, so a FOURTH markdown file there is heavy.
HEAVY_MD_DIRS = (".github/", "ci/", "e2e/", "scripts/", "src/", "tests/")

_ZERO = re.compile(r"^0+$")
_SHA = re.compile(r"^[0-9a-f]{7,64}$")


def classify(path: str) -> tuple[bool, str]:
    """(light, reason) for one changed path."""
    for heavy in HEAVY_DOCS:
        if path == heavy or (heavy.endswith("/") and path.startswith(heavy)):
            return False, f"read by a check ({heavy})"
    if path in LIGHT_PATHS:
        return True, "an allowlisted prose template"
    if path.startswith("docs/") and path.endswith(DOCS_IMAGE_EXTS):
        return True, "image under docs/"
    if path.endswith(".md"):
        for heavy in HEAVY_MD_DIRS:
            if path.startswith(heavy):
                return False, f"markdown under {heavy}"
        return True, "markdown file"
    return False, "not documentation"


def decide(paths: list[str]) -> tuple[bool, list[str]]:
    """(docs_only, report lines). An empty change is not documentation-only."""
    if not paths:
        return False, ["heavy  <no changed paths: cannot tell, so run>"]
    lines, light_all = [], True
    for path in paths:
        light, reason = classify(path)
        light_all = light_all and light
        lines.append(f"{'light' if light else 'heavy'}  {path}  ({reason})")
    return light_all, lines


def changed_paths(base: str, head: str) -> list[str] | None:
    """The paths changed from the merge base of base and head to head.

    None when git cannot say, which the caller turns into `docs_only=false`.
    """
    if not (_SHA.match(base) and _SHA.match(head)) or _ZERO.match(base):
        return None
    r = subprocess.run(
        ["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}"],
        capture_output=True,
    )
    if r.returncode != 0:
        sys.stderr.write(r.stderr.decode(errors="replace"))
        return None
    return [p for p in r.stdout.decode(errors="replace").split("\0") if p]


def main(argv: list[str]) -> int:
    docs_only = False
    try:
        if len(argv) != 3:
            print("usage: ci_docs_only.py <base> <head>", file=sys.stderr)
            print("heavy  <bad arguments: cannot tell, so run>")
        else:
            paths = changed_paths(argv[1], argv[2])
            if paths is None:
                print(f"heavy  <no usable range {argv[1]!r}...{argv[2]!r}: cannot tell, so run>")
            else:
                docs_only, lines = decide(paths)
                print("\n".join(lines))
    except Exception as exc:  # any doubt runs the expensive jobs
        print(f"heavy  <error: {exc!r}: cannot tell, so run>")
        docs_only = False
    line = f"docs_only={'true' if docs_only else 'false'}"
    print(line)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(line + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
