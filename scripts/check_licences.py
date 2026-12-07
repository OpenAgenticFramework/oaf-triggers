# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every runtime dependency's licence, against an allowlist.

Run on the **runtime** environment (``uv sync --frozen --no-dev``): a development tool is not
distributed with the image, so its licence does not bind what we ship.

**Why an allowlist and not a denylist.** A denylist passes anything it has not heard of, which is
exactly the case that needs a person: a new dependency under a licence nobody has read. So an
unknown licence fails, and clearing it means adding that licence to ``ALLOWED`` -- a decision with
a name on it in the history -- or declaring the distribution's licence in ``DECLARED`` when the
package's own metadata does not say.

**What this does not claim.** It reads the metadata the package publishes, which is not the same as
reading its ``LICENSE`` file, and it says nothing about a dependency's own dependencies beyond
those actually installed. The expression reader handles ``AND`` and ``OR`` and refuses everything
else -- parentheses, ``WITH``, a trailing ``+`` -- as unknown, because a licence expression this
cannot read is one nobody here has read either. It is a gate against the obvious mistake, not a
licence audit; a question about who owns what goes to a person.
"""

import argparse
import re
import sys
from importlib.metadata import Distribution, distributions

#: Licences we may distribute inside an Apache-2.0 image. Permissive only; see ``NAMED_ONLY``
#: for the one weak-copyleft exception, which is granted per distribution rather than per licence.
ALLOWED: frozenset[str] = frozenset(
    {
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "MIT",
        "MIT-0",
        "MPL-2.0",
        "PSF-2.0",
        "Python-2.0",
        "Unlicense",
    }
)

#: The one weak-copyleft exception, granted per distribution (#587). The old reasoning here was
#: that GPL-3.0 section 13 permits combination with an AGPL-3.0 work, so an AGPL-3.0 image may
#: carry an LGPL library. **That reasoning does not survive the move to Apache-2.0** and must not
#: be reused: the licence of the work it is combined with is not what makes this permissible.
#:
#: What makes it permissible is the LGPL itself. It allows use from software under any licence,
#: including Apache-2.0, provided the library is unmodified and the recipient can replace it. Both
#: hold for psycopg: it is an unmodified PyPI distribution and nothing here needs a patched build.
#: ``oaf-kernel``'s THIRD_PARTY_NOTICES.md records that and says where its source is.
#:
#: Named per distribution so that a second LGPL dependency has to be argued for rather than
#: arriving green, which matches the hub allowlist.
NAMED_ONLY: dict[str, frozenset[str]] = {
    "LGPL-3.0-only": frozenset({"psycopg", "psycopg-binary"}),
    "LGPL-3.0-or-later": frozenset({"psycopg", "psycopg-binary"}),
}


def _normalise(name: str) -> str:
    """A distribution name as PEP 503 compares it."""
    return re.sub(r"[-_.]+", "-", (name or "").strip()).lower()


#: Distributions whose published metadata names no licence, with the licence read from the project
#: by hand and the place it was read from. A line here is a statement somebody checked.
DECLARED: dict[str, str] = {
    # https://github.com/oittaa/uuid6-python/blob/main/LICENSE
    "uuid6": "MIT",
    # https://github.com/protocolbuffers/protobuf/blob/main/LICENSE
    "protobuf": "BSD-3-Clause",
    # Ours, and its LICENSE file in the pinned revision is the Apache version 2.0.
    "oaf-kernel": "Apache-2.0",
}

#: ``License ::`` trove classifiers, mapped to the SPDX identifier ``ALLOWED`` is written in.
_CLASSIFIERS = {
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: GNU Affero General Public License v3": "AGPL-3.0-only",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
}

# A free-text licence field that is one of these spellings and nothing else.
_SPELLINGS = {
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC",
    "mit": "MIT",
    "mit license": "MIT",
    "mpl-2.0": "MPL-2.0",
    "psf-2.0": "PSF-2.0",
    "python-2.0": "Python-2.0",
    "the unlicense (unlicense)": "Unlicense",
    "unlicense": "Unlicense",
}


def licence_of(dist: Distribution) -> str | None:
    """The SPDX identifier for ``dist``, or ``None`` when its metadata does not say.

    ``License-Expression`` first, because it is the field that means what it says; then the trove
    classifiers; then the free-text ``License`` field, but **only** when it is a known spelling.
    A long licence body pasted into that field is read as "it does not say", because guessing from
    prose is how an unexpected licence passes a check like this.
    """
    name = (dist.metadata["Name"] or "").lower().replace("_", "-")
    if name in DECLARED:
        return DECLARED[name]
    expression = dist.metadata.get("License-Expression")
    if expression:
        return expression.strip()
    for classifier in dist.metadata.get_all("Classifier") or []:
        if classifier in _CLASSIFIERS:
            return _CLASSIFIERS[classifier]
    free_text = (dist.metadata.get("License") or "").strip()
    if free_text and "\n" not in free_text and len(free_text) <= 60:
        return _SPELLINGS.get(re.sub(r"\s+", " ", free_text).lower())
    return None


def allowed(expression: str, package: str) -> bool:
    """Whether an SPDX expression names a licence combination permitted for *package*.

    ``package`` is required rather than defaulted, because an entry in ``NAMED_ONLY`` must not
    cover every distribution just because a caller forgot to say which one it was reading.

    ``AND`` binds tighter than ``OR`` (SPDX): a disjunct is satisfied when **every** licence it
    names is allowed, and the expression when **any** disjunct is. Anything with another operator
    is refused here and reported as unknown, so an expression this reader does not understand
    never passes for having no recognised operator in it.
    """
    if any(mark in expression for mark in "()+") or re.search(r"\bWITH\b", expression):
        return False
    for disjunct in re.split(r"\bOR\b", expression):
        parts = [part.strip() for part in re.split(r"\bAND\b", disjunct) if part.strip()]
        if not parts:
            continue
        if all(
            part in ALLOWED or _normalise(package) in NAMED_ONLY.get(part, frozenset())
            for part in parts
        ):
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", help="a file to append a job summary to")
    args = parser.parse_args(argv)

    rows: list[tuple[str, str, str]] = []
    bad: list[str] = []
    for dist in distributions():
        name = dist.metadata["Name"]
        if not name:
            continue
        licence = licence_of(dist)
        if licence is None:
            verdict = "UNKNOWN"
            bad.append(f"{name}: its metadata names no licence; add it to DECLARED once read")
        elif not allowed(licence, name):
            verdict = "REFUSED"
            extra = ", ".join(
                sorted(n for lic, pkgs in NAMED_ONLY.items() if lic in licence for n in pkgs)
            )
            why = f"; it is permitted only for {extra}" if extra else ""
            bad.append(f"{name}: {licence} is not permitted by ALLOWED{why}")
        else:
            verdict = "ok"
        rows.append((name, licence or "-", verdict))

    rows.sort()
    lines = ["| distribution | licence | verdict |", "|---|---|---|"]
    lines += [f"| {name} | {licence} | {verdict} |" for name, licence, verdict in rows]
    report = "\n".join(lines)
    print(report)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as handle:
            handle.write(f"### Runtime dependency licences\n\n{report}\n\n")
            handle.write("**Result: FAIL**\n" if bad else "**Result: PASS**\n")
    for problem in bad:
        print(f"licences: {problem}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
