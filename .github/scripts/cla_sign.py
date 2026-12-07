# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Record a contributor's acceptance of the CLA. Called by .github/workflows/cla-auto-sign.yml.

Usage:
  python3 -I .github/scripts/cla_sign.py check
      Reads the comment from COMMENT_BODY. Writes accepted=true|false to $GITHUB_OUTPUT.
  python3 -I .github/scripts/cla_sign.py sign
      Reads LOGIN, COMMENT_URL, SIGNED_AT and BASE (the default branch) from the environment,
      appends the signature to the signatures branch and pushes it. Run in a checkout of the
      default branch. Writes result=signed|already and cla_sha256 to $GITHUB_OUTPUT.
  python3 -I .github/scripts/cla_sign.py status
      Reads PR_NUMBER and SIGNER (empty unless a signature was just recorded), GITHUB_TOKEN and
      GITHUB_REPOSITORY. Posts the `cla/signatures` status on that pull request's head and, after
      a signature, on every open pull request with a commit by the signer.
  python3 -I .github/scripts/cla_sign.py verdict
      Reads LOGINS_JSON (the pull request's commit author logins, null for a commit with no
      account), the default branch's .clabot and the signatures branch. Writes state=success|
      failure|error and description for the commit status to $GITHUB_OUTPUT.
  python3 -I .github/scripts/cla_sign.py copies [--ref REF]
      Compares this file, its test and the workflow across the 13 repositories through `gh api`,
      and exits 1 if any copy differs. Run by hand; it needs a token that can read all 13.

This file, test_cla_sign.py and cla-auto-sign.yml are identical in all 13 repositories, apart from
the workflow's `runs-on:` lines (four repositories run it on the org's self-hosted runners). Change
all 13 together, and run `copies` to confirm.

WHAT COUNTS AS ACCEPTANCE (decided 2026-12-02, OpenAgenticFramework#711)

The comment's WHOLE body must be the sentence, after three normalisations and nothing else:

  * leading and trailing whitespace is removed;
  * every run of internal whitespace counts as one space, so a client that wraps the line still
    signs (which is why the workflow's prefilter is the one word "hereby");
  * case is ignored, so "i have read the contributor license agreement ..." signs. Case carries no
    meaning in the sentence and refusing it would leave a contributor unrecorded and unanswered.
  * the sentence may end with one full stop or with none. Any other trailing punctuation ("!",
    "..", ":") does not sign.

So a quote ("> I have read ..."), a negation ("I can't agree to: I have read ..."), the sentence
inside a longer comment, or the sentence in Markdown emphasis or a code span signs nobody. The
contributor posts the sentence as a comment of its own.

WHAT IS RECORDED, AND WHERE (decided 2026-12-02, OpenAgenticFramework#711)

Each signature appends one line to .github/cla-signatures.jsonl ON THE BRANCH `cla-signatures`,
never on the default branch, which is protected: the login, the comment's URL, the comment's
creation time, and the SHA-256 of the CLA text the contributor was shown (the `message` field of
the default branch's .clabot, UTF-8). The workflow cuts the branch from the default branch the
first time anyone signs. The same login accepting a CHANGED text gets a second line with the new
hash, so who accepted which wording stays answerable. Lines are only ever appended; the comment the
URL points at is the contributor's own words. Protecting the branch against force-push and deletion
is a go-public checklist item.

THE CHECK ON A PULL REQUEST

The `cla-check` job posts the commit status STATUS_CONTEXT on the pull request's head: success when
every commit author either is in the default branch's .clabot `contributors` (everyone listed
before signatures moved to their own branch) or has a signature for the current CLA text on the
signatures branch. It reads both from the base repository and never checks out pull request code.
The head is read once and the status goes on that sha, decided from that sha's commits, every page
of them; a list longer than MAX_COMMITS, or one that cannot be read to the end, is an error status,
never a pass. A new signature re-decides every open pull request with a commit by the signer, among
the MAX_REFRESH most recently updated.
The cla-bot app's own check reads only the default branch's .clabot, so it cannot see a signature
on the signatures branch; STATUS_CONTEXT is the check that can.

CONCURRENT SIGNERS

The workflow queues its signing jobs (one at a time per repository, none dropped), and this script
also fetches, re-applies and retries the push a bounded number of times, so a push to the
signatures branch by anything else between the fetch and the push costs a retry, not a signature.
Two first signers racing to create the branch are the same case: the loser retries on the branch.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SENTENCE = "I have read the Contributor License Agreement and I hereby accept the terms"
#: The workflow starts a job only for comments containing this word (`contains` ignores case). One
#: word, because a wrapped comment may break the sentence anywhere else.
PREFILTER = "hereby"
CLABOT = ".clabot"
SIGNATURES = ".github/cla-signatures.jsonl"
#: The branch signatures are pushed to; the default branch is protected and never written.
SIGNATURE_BRANCH = "cla-signatures"
#: The commit status the `cla-check` job posts on a pull request's head.
STATUS_CONTEXT = "cla/signatures"
#: Most commits one pull request is checked for. Above it the status is an error, never a pass on a
#: list that was not read to the end.
MAX_COMMITS = 1000
#: Most open pull requests a new signature refreshes the status of (newest updated first).
MAX_REFRESH = 50
ATTEMPTS = 6
REPOSITORIES = (
    "OpenAgenticFramework",
    "oaf-api",
    "oaf-box",
    "oaf-engines",
    "oaf-kernel",
    "oaf-orchestrator",
    "oaf-remote-runner",
    "oaf-runner",
    "oaf-sample-app",
    "oaf-sdk-python",
    "oaf-sdk-typescript",
    "oaf-triggers",
    "oaf-ui",
)
COPIED = (
    ".github/workflows/cla-auto-sign.yml",
    ".github/scripts/cla_sign.py",
    ".github/scripts/test_cla_sign.py",
)
#: What GitHub prints when branch protection (GH006) or a ruleset (GH013) refuses a push.
PROTECTED = ("GH006", "GH013", "protected branch")
LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
RUNS_ON = re.compile(r"^(\s*)runs-on:.*$", re.MULTILINE)


class Refused(Exception):
    pass


def _normal(text: str) -> str:
    return " ".join(text.split()).casefold()


def is_acceptance(body: str) -> bool:
    """True only if the whole comment is the sentence; see the module docstring for the rule."""
    text = _normal(body or "")
    want = _normal(SENTENCE)
    return text in (want, want + ".")


def cla_sha256(clabot: dict) -> str:
    message = clabot.get("message")
    if not isinstance(message, str) or not message:
        raise Refused(f"{CLABOT} has no `message`: there is no CLA text to record a hash of")
    return hashlib.sha256(message.encode("utf-8")).hexdigest()


def cla_digest(root: Path) -> str:
    return cla_sha256(json.loads((root / CLABOT).read_text(encoding="utf-8")))


def _read_records(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except ValueError as e:
            raise Refused(f"{SIGNATURES}:{n} is not JSON ({e}); refusing to append to it") from e
    return records


def check_inputs(login: str, comment_url: str, signed_at: str) -> None:
    if not LOGIN.match(login or ""):
        raise Refused(f"not a GitHub login: {login!r}")
    if not (comment_url or "").startswith("https://github.com/"):
        raise Refused(f"not a GitHub comment URL: {comment_url!r}")
    if not re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", signed_at or ""):
        raise Refused(f"not a timestamp: {signed_at!r}")


def has_signed(records: list[dict], login: str, digest: str) -> bool:
    """Whether `login` accepted the CLA text with this hash. Logins compare without case, as
    GitHub's do."""
    want = (login or "").casefold()
    return any(
        str(r.get("login", "")).casefold() == want and r.get("cla_sha256") == digest
        for r in records
    )


def append_signature(root: Path, login: str, comment_url: str, signed_at: str, digest: str) -> bool:
    """Append one acceptance to SIGNATURES in the working tree at `root` (a checkout of the
    signatures branch). Returns False when this login already accepted this text."""
    check_inputs(login, comment_url, signed_at)
    sig_path = root / SIGNATURES
    if has_signed(_read_records(sig_path), login, digest):
        return False
    record = {
        "cla_sha256": digest,
        "comment_url": comment_url,
        "login": login,
        "signed_at": signed_at,
    }
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    existing = sig_path.read_bytes() if sig_path.exists() else b""
    if existing and not existing.endswith(b"\n"):
        existing += b"\n"
    line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    sig_path.write_bytes(existing + line.encode("utf-8"))
    return True


def _git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=check, capture_output=True, text=True
    )


def _branch_name(name: str) -> str:
    if not re.match(r"^[A-Za-z0-9._/-]+$", name or ""):
        raise Refused(f"not a branch name: {name!r}")
    return name


def _remote_has(root: Path, remote: str, branch: str) -> bool | None:
    """Whether the remote has `branch`: True, False, or None when the remote could not be asked.
    Absent and unreachable are different answers, and only the first may create the branch."""
    out = _git(root, "ls-remote", "--heads", remote, f"refs/heads/{branch}", check=False)
    if out.returncode != 0:
        return None
    return bool(out.stdout.strip())


def sign(
    root: Path,
    login: str,
    comment_url: str,
    signed_at: str,
    digest: str,
    base: str,
    branch: str = SIGNATURE_BRANCH,
    remote: str = "origin",
    attempts: int = ATTEMPTS,
    before_push=None,
    pause=time.sleep,
) -> str:
    """Append one acceptance to the signatures branch and push it, rebuilt on the branch's latest
    commit until the push lands. The branch is cut from `base` (the default branch) the first time.

    Returns "signed" or "already". Raises Refused when every attempt failed (a rejected push or a
    remote that could not be read), or at once when branch protection refuses. `before_push`
    exists for the tests: it runs between commit and push, which is where a concurrent signer has
    to land to make a push lose. The default branch is never written.
    """
    _branch_name(branch)
    _branch_name(base)
    check_inputs(login, comment_url, signed_at)
    last = ""
    for attempt in range(1, attempts + 1):
        exists = _remote_has(root, remote, branch)
        fetched = None
        if exists is not None:
            start = branch if exists else base
            fetched = _git(root, "fetch", "--quiet", remote, f"refs/heads/{start}", check=False)
        if fetched is None or fetched.returncode != 0:
            last = fetched.stderr.strip() if fetched is not None else f"could not list {remote}"
            print(f"attempt {attempt}/{attempts}: could not read {remote}: {last}", file=sys.stderr)
            if attempt < attempts:
                pause(min(2**attempt, 20) * random.uniform(0.5, 1.5))
            continue
        _git(root, "reset", "--quiet", "--hard", "FETCH_HEAD")
        if not append_signature(root, login, comment_url, signed_at, digest):
            return "already"
        _git(root, "add", "--", SIGNATURES)
        _git(
            root,
            "-c",
            "user.name=github-actions[bot]",
            "-c",
            "user.email=41898282+github-actions[bot]@users.noreply.github.com",
            "commit",
            "--quiet",
            "-m",
            f"chore: record CLA acceptance by {login} [skip ci]\n\n"
            f"CLA text sha256: {digest}\nComment: {comment_url}\nSigned at: {signed_at}\n",
        )
        if before_push is not None:
            before_push(attempt)
        pushed = _git(root, "push", "--quiet", remote, f"HEAD:refs/heads/{branch}", check=False)
        if pushed.returncode == 0:
            return "signed"
        last = pushed.stderr.strip()
        if any(mark in last for mark in PROTECTED):
            # A retry cannot get past branch protection; say so now rather than six times.
            raise Refused(f"signature for {login} not recorded: {branch} refuses this push: {last}")
        print(
            f"push attempt {attempt}/{attempts} rejected, retrying on the new tip: {last}",
            file=sys.stderr,
        )
        if attempt < attempts:
            pause(min(2**attempt, 20) * random.uniform(0.5, 1.5))
    raise Refused(f"signature for {login} not recorded after {attempts} attempts; last: {last}")


def branch_records(
    root: Path, remote: str = "origin", branch: str = SIGNATURE_BRANCH
) -> list[dict]:
    """The signatures on the remote's signatures branch; [] when the branch does not exist yet.
    A remote that cannot be read raises, so an outage is an error status, never a verdict."""
    exists = _remote_has(root, remote, _branch_name(branch))
    if exists is None:
        raise Refused(f"could not list {remote}")
    if not exists:
        return []
    fetched = _git(root, "fetch", "--quiet", remote, f"refs/heads/{branch}", check=False)
    if fetched.returncode != 0:
        raise Refused(f"could not fetch {branch}: {fetched.stderr.strip()}")
    shown = _git(root, "show", f"FETCH_HEAD:{SIGNATURES}", check=False)
    if shown.returncode != 0:
        return []
    records = []
    for n, line in enumerate(shown.stdout.splitlines(), 1):
        if line.strip():
            try:
                records.append(json.loads(line))
            except ValueError as e:
                raise Refused(f"{branch}:{SIGNATURES}:{n} is not JSON ({e})") from e
    return records


def verdict(
    logins: list, contributors: list, records: list[dict], digest: str
) -> tuple[str, str, list[str]]:
    """(state, description, unsigned) for a pull request whose commits have these author logins.

    A login has signed when it is in the default branch's .clabot `contributors` (the list kept
    before signatures moved to their own branch) or has a signature for the CURRENT CLA text on the
    signatures branch. A commit with no GitHub account (None) cannot be matched and fails."""
    listed = {str(c).casefold() for c in contributors}
    unsigned: list[str] = []
    for login in dict.fromkeys(logins):
        if not login:
            name = "a commit author with no GitHub account"
        elif str(login).casefold() in listed or has_signed(records, str(login), digest):
            continue
        else:
            name = str(login)
        if name not in unsigned:
            unsigned.append(name)
    if not logins:
        return "failure", "No commits to check.", ["(none)"]
    if unsigned:
        text = "CLA not signed by: " + ", ".join(unsigned)
        return "failure", (text if len(text) <= 140 else text[:137] + "..."), unsigned
    return "success", "Every commit author has signed the CLA.", []


def github_api(method: str, path: str, body: dict | None = None):
    """One GitHub REST call for this repository's workflow token. `path` is relative to the
    repository (`pulls/7`). Raises Refused on any failure."""
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not repo or not token:
        raise Refused("GITHUB_REPOSITORY and GITHUB_TOKEN are needed to read pull requests")
    request = urllib.request.Request(
        f"{base}/repos/{repo}/{path}",
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read() or b"null")
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Refused(f"{method} {path}: {e}") from e


def commit_authors(api, number: int) -> tuple[str, list, str]:
    """(head sha, commit author logins, why incomplete or "") for pull request `number`.

    The head is read ONCE and the commits are those of exactly that sha (compare base...sha), so a
    push landing meanwhile cannot pair a new head with an old commit list: the status goes on the
    sha whose commits were read. Every page is read; a list that cannot be read to the end, or is
    longer than MAX_COMMITS, comes back with a reason instead of being treated as complete."""
    pr = api("GET", f"pulls/{int(number)}")
    sha, base = pr["head"]["sha"], pr["base"]["sha"]
    logins: list = []
    total = None
    page = 1
    while True:
        part = api("GET", f"compare/{base}...{sha}?per_page=100&page={page}")
        total = part.get("total_commits", 0) if total is None else total
        if total > MAX_COMMITS:
            return sha, [], f"{total} commits is more than the {MAX_COMMITS} this check reads"
        commits = part.get("commits") or []
        logins += [(c.get("author") or {}).get("login") for c in commits]
        if len(logins) >= total or not commits:
            break
        page += 1
    if len(logins) != total:
        return sha, logins, f"read {len(logins)} of {total} commits"
    return sha, logins, ""


def post_status(api, sha: str, state: str, description: str, target_url: str = "") -> None:
    body = {
        "state": state,
        "context": STATUS_CONTEXT,
        "description": " ".join(description.split())[:140],
    }
    if target_url:
        body["target_url"] = target_url
    api("POST", f"statuses/{sha}", body)


def refresh(api, number: int, contributors: list, records: list[dict], digest: str, url=""):
    """Decide pull request `number` and post the status on the exact sha decided. Returns
    (sha, state, logins)."""
    sha, logins, incomplete = commit_authors(api, number)
    if incomplete:
        state, description = "error", f"Could not check every commit: {incomplete}."
    else:
        state, description, _ = verdict(logins, contributors, records, digest)
    post_status(api, sha, state, description, url)
    return sha, state, logins


def update_statuses(
    api, number: int, signer: str, decide, limit: int = MAX_REFRESH
) -> tuple[list[tuple[int, str, str]], list[str]]:
    """Post the status for pull request `number` FIRST, then, after a signature by `signer`, for
    every open pull request with a commit by that signer among the `limit` most recently updated.

    `decide(n)` posts pull request n's status and returns (sha, state). A failure on any one pull
    request is logged and the rest still go ahead: an unrelated pull request that cannot be read
    must not hold up the one the signature was made on. Returns what was decided and the errors;
    the caller fails the run only after everything was tried."""
    decided: list[tuple[int, str, str]] = []
    errors: list[str] = []

    def attempt(n: int) -> None:
        try:
            sha, state = decide(n)
            decided.append((n, sha, state))
        except (Refused, KeyError, TypeError, ValueError) as e:
            errors.append(f"#{n}: {e}")

    if number:
        attempt(int(number))
    if not signer:
        return decided, errors
    try:
        page = api("GET", f"pulls?state=open&sort=updated&direction=desc&per_page={limit}") or []
    except Refused as e:
        errors.append(f"listing open pull requests: {e}")
        return decided, errors
    if len(page) >= limit:
        print(
            f"refreshing only the {limit} most recently updated open pull requests", file=sys.stderr
        )
    me = signer.casefold()
    for pr in page[:limit]:
        n = int(pr["number"])
        if n == int(number or 0):
            continue
        try:
            _, logins, _ = commit_authors(api, n)
        except (Refused, KeyError, TypeError, ValueError) as e:
            errors.append(f"#{n}: {e}")
            continue
        if any(str(x or "").casefold() == me for x in logins):
            attempt(n)
    return decided, errors


def _canonical(path: str, text: str) -> tuple[str, str]:
    """A copy's text with the signing job's `runs-on:` (the first one) made equal, and its runner.

    Only that one may differ: the self-test job runs pull request code, so it stays on a hosted
    runner in every repository, and a difference there is drift."""
    if not path.endswith(".yml"):
        return text, ""
    first = RUNS_ON.search(text)
    if first is None:
        return text, ""
    runner = first.group(0).split("runs-on:", 1)[1].strip()
    return RUNS_ON.sub(r"\1runs-on: <runner>", text, count=1), runner


def compare_copies(fetch, repositories=REPOSITORIES, paths=COPIED) -> tuple[bool, list[str]]:
    """Whether every repository holds the same copy of every path. `fetch(repo, path)` returns the
    text, or None when the file is absent. An absent file is drift, never a pass."""
    lines, same = [], True
    for path in paths:
        groups: dict[str, list[str]] = {}
        runners: dict[str, str] = {}
        for repo in repositories:
            text = fetch(repo, path)
            if text is None:
                key = "MISSING"
            else:
                body, runners[repo] = _canonical(path, text)
                key = hashlib.sha256(body.encode("utf-8")).hexdigest()[:12]
            groups.setdefault(key, []).append(repo)
        if len(groups) != 1 or "MISSING" in groups:
            same = False
            lines.append(f"DRIFT {path}: {len(groups)} versions")
        else:
            lines.append(f"same  {path}: {len(repositories)} copies")
        for key, repos in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            lines.append(f"      {key}  {', '.join(repos)}")
        if path.endswith(".yml"):
            for runner in sorted(set(runners.values())):
                named = [r for r, v in runners.items() if v == runner]
                lines.append(f"      runs-on {runner}: {len(named)} ({', '.join(named)})")
    return same, lines


def _gh_fetch(owner: str, ref: str):
    def fetch(repo: str, path: str):
        out = subprocess.run(
            [
                "gh",
                "api",
                "-H",
                "Accept: application/vnd.github.raw",
                f"repos/{owner}/{repo}/contents/{path}?ref={ref}",
            ],
            capture_output=True,
            text=True,
        )
        if out.returncode != 0:
            if "Not Found" in out.stderr or "404" in out.stderr:
                return None
            raise Refused(f"could not read {repo}/{path}@{ref}: {out.stderr.strip()}")
        return out.stdout

    return fetch


def _output(**values: str) -> None:
    target = os.environ.get("GITHUB_OUTPUT")
    for key, value in values.items():
        print(f"{key}={value}")
        if target:
            with open(target, "a", encoding="utf-8") as fh:
                fh.write(f"{key}={value}\n")


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else ""
    try:
        if command == "check":
            _output(
                accepted="true" if is_acceptance(os.environ.get("COMMENT_BODY", "")) else "false"
            )
            return 0
        if command == "sign":
            env = os.environ
            # The hash of the CLA text contributors are shown: the default branch's .clabot, read
            # before the checkout is moved to the signatures branch.
            digest = cla_digest(Path.cwd())
            result = sign(
                Path.cwd(),
                env.get("LOGIN", ""),
                env.get("COMMENT_URL", ""),
                env.get("SIGNED_AT", ""),
                digest,
                env.get("BASE", ""),
            )
            _output(result=result, cla_sha256=digest)
            return 0
        if command == "verdict":
            try:
                logins = json.loads(os.environ.get("LOGINS_JSON", ""))
                if not isinstance(logins, list):
                    raise ValueError("not a list")
                clabot = json.loads((Path.cwd() / CLABOT).read_text(encoding="utf-8"))
                state, description, _ = verdict(
                    logins,
                    clabot.get("contributors") or [],
                    branch_records(Path.cwd()),
                    cla_sha256(clabot),
                )
            except (Refused, ValueError, OSError) as e:
                state, description = "error", f"Could not check the CLA: {e}"[:140]
            _output(state=state, description=" ".join(description.split()))
            return 0
        if command == "status":
            env = os.environ
            clabot = json.loads((Path.cwd() / CLABOT).read_text(encoding="utf-8"))
            contributors = clabot.get("contributors") or []
            digest = cla_sha256(clabot)
            run_url = "{}/{}/actions/runs/{}".format(
                env.get("GITHUB_SERVER_URL", "https://github.com"),
                env.get("GITHUB_REPOSITORY", ""),
                env.get("GITHUB_RUN_ID", ""),
            )
            number = int(env.get("PR_NUMBER") or 0)
            try:
                records = branch_records(Path.cwd())
            except Refused as e:
                # No verdict without the signatures; say so on the pull request in hand.
                sha = github_api("GET", f"pulls/{number}")["head"]["sha"]
                post_status(
                    github_api, sha, "error", f"Could not read the signatures: {e}", run_url
                )
                raise

            def decide(n: int) -> tuple[str, str]:
                sha, state, _ = refresh(github_api, n, contributors, records, digest, run_url)
                return sha, state

            decided, errors = update_statuses(github_api, number, env.get("SIGNER", ""), decide)
            for n, sha, state in decided:
                print(f"#{n} {sha}: {state}")
            for error in errors:
                print(f"error: {error}", file=sys.stderr)
            return 1 if errors else 0
        if command == "copies":
            ref = argv[argv.index("--ref") + 1] if "--ref" in argv[:-1] else "main"
            same, lines = compare_copies(_gh_fetch("OpenAgenticFramework", ref))
            print("\n".join(lines))
            print("all copies identical" if same else "copies differ", file=sys.stderr)
            return 0 if same else 1
    except Refused as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
