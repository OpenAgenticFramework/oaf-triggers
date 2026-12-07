# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Tests for cla_sign.py and the workflow that calls it.

Run: python3 -I -m unittest discover -s .github/scripts -p 'test_cla_sign.py' -v

The signing tests drive real git: a bare repository standing in for GitHub, seeded with this
repository's own .clabot, and clones standing in for the workflow's checkout.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SCRIPT = HERE / "cla_sign.py"
WORKFLOW = ROOT / ".github" / "workflows" / "cla-auto-sign.yml"
sys.path.insert(0, str(HERE))

import cla_sign  # noqa: E402

S = cla_sign.SENTENCE
URL = "https://github.com/OpenAgenticFramework/oaf-api/pull/1#issuecomment-1"
WHEN = "2026-12-02T10:00:00Z"


class Acceptance(unittest.TestCase):
    def test_the_sentence_alone_signs(self):
        self.assertTrue(cla_sign.is_acceptance(S + "."))
        self.assertTrue(cla_sign.is_acceptance(S))

    def test_the_sentence_matches_what_clabot_tells_contributors_to_post(self):
        message = json.loads((ROOT / ".clabot").read_text())["message"]
        self.assertIn("> " + S + ".", message)

    def test_surrounding_whitespace_and_a_wrapped_line_sign(self):
        self.assertTrue(cla_sign.is_acceptance("\n  " + S + ".  \r\n"))
        self.assertTrue(cla_sign.is_acceptance(S.replace(" and ", "\nand ") + "."))

    def test_case_is_ignored(self):
        self.assertTrue(cla_sign.is_acceptance(S.lower() + "."))
        self.assertTrue(cla_sign.is_acceptance(S.upper()))

    def test_a_quote_does_not_sign(self):
        self.assertFalse(cla_sign.is_acceptance("> " + S + "."))
        self.assertFalse(cla_sign.is_acceptance("> " + S + ".\n\n+1"))

    def test_a_negation_does_not_sign(self):
        self.assertFalse(cla_sign.is_acceptance("I can't agree to this: " + S + "."))
        self.assertFalse(cla_sign.is_acceptance("I do not say " + S))

    def test_a_longer_comment_does_not_sign(self):
        self.assertFalse(cla_sign.is_acceptance(S + ". Thanks!"))
        self.assertFalse(cla_sign.is_acceptance("Hi.\n\n" + S + "."))
        self.assertFalse(cla_sign.is_acceptance(S + ".\n\n" + S + "."))

    def test_other_trailing_punctuation_and_markup_do_not_sign(self):
        for body in (S + "!", S + "..", S + ":", "**" + S + ".**", "`" + S + "`", '"' + S + '."'):
            self.assertFalse(cla_sign.is_acceptance(body), body)

    def test_empty_does_not_sign(self):
        for body in ("", "   ", None):
            self.assertFalse(cla_sign.is_acceptance(body))

    def test_check_command_reads_the_body_from_the_environment(self):
        for body, want in ((S + ".", "accepted=true"), ("> " + S, "accepted=false")):
            out = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "check"],
                env={**os.environ, "COMMENT_BODY": body, "GITHUB_OUTPUT": ""},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(out.stdout.strip(), want)


def digest_of_repo():
    return cla_sign.cla_digest(ROOT)


class Record(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.digest = digest_of_repo()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def records(self):
        path = self.dir / cla_sign.SIGNATURES
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def sign(self, login, url=URL, when=WHEN, digest=None):
        return cla_sign.append_signature(self.dir, login, url, when, digest or self.digest)

    def test_the_hash_is_of_the_cla_text_in_clabot(self):
        message = json.loads((ROOT / ".clabot").read_text())["message"]
        self.assertEqual(self.digest, hashlib.sha256(message.encode("utf-8")).hexdigest())

    def test_a_signature_records_login_comment_time_and_cla_hash(self):
        self.assertTrue(self.sign("newcomer"))
        self.assertEqual(
            self.records(),
            [
                {
                    "cla_sha256": self.digest,
                    "comment_url": URL,
                    "login": "newcomer",
                    "signed_at": WHEN,
                }
            ],
        )

    def test_signing_twice_records_once_whatever_the_case(self):
        self.sign("newcomer")
        self.assertFalse(self.sign("NewComer", URL + "2"))
        self.assertEqual(len(self.records()), 1)

    def test_accepting_a_changed_text_appends_a_second_record(self):
        self.sign("newcomer")
        self.assertTrue(self.sign("newcomer", URL + "2", digest="0" * 64))
        self.assertEqual([r["cla_sha256"] for r in self.records()], [self.digest, "0" * 64])

    def test_existing_records_are_kept_byte_for_byte(self):
        self.sign("first")
        before = (self.dir / cla_sign.SIGNATURES).read_bytes()
        self.sign("second", URL + "2")
        self.assertTrue((self.dir / cla_sign.SIGNATURES).read_bytes().startswith(before))

    def test_bad_inputs_are_refused_and_nothing_is_written(self):
        for login, url, when in (
            ("bad login", URL, WHEN),
            ("ok", "https://evil.example/x", WHEN),
            ("ok", URL, "yesterday"),
        ):
            with self.assertRaises(cla_sign.Refused):
                self.sign(login, url, when)
        self.assertFalse((self.dir / cla_sign.SIGNATURES).exists())


def git(cwd, *args):
    return subprocess.run(
        ["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True
    ).stdout


def commit(cwd, message):
    git(cwd, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", message)


class SignatureBranch(unittest.TestCase):
    """A bare repository stands in for GitHub: `main` holds this repository's .clabot, and every
    signature must land on `cla-signatures`, never on `main`, however many signers race."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.remote = self.dir / "remote.git"
        git(self.dir, "init", "--quiet", "--bare", "-b", "main", str(self.remote))
        seed = self.dir / "seed"
        git(self.dir, "clone", "--quiet", str(self.remote), str(seed))
        shutil.copy(ROOT / ".clabot", seed / ".clabot")
        git(seed, "add", ".clabot")
        commit(seed, "seed")
        git(seed, "push", "--quiet", "origin", "HEAD:refs/heads/main")
        self.main_before = self.tip("main")
        self.digest = digest_of_repo()
        self.quiet = lambda s: None

    def tearDown(self):
        shutil.rmtree(self.dir)

    def tip(self, ref):
        out = git(self.dir, "ls-remote", str(self.remote), f"refs/heads/{ref}").split()
        return out[0] if out else None

    def checkout(self, name):
        path = self.dir / name
        git(self.dir, "clone", "--quiet", "--depth", "1", str(self.remote), str(path))
        return path

    def sign(self, where, login, **kw):
        return cla_sign.sign(
            where, login, f"{URL}{login}", WHEN, self.digest, "main", pause=self.quiet, **kw
        )

    def landed(self):
        return [
            r["login"] for r in cla_sign.branch_records(self.checkout(f"v{os.urandom(3).hex()}"))
        ]

    def assert_main_untouched(self):
        self.assertEqual(self.tip("main"), self.main_before)

    def test_the_first_signature_creates_the_branch_from_main_and_main_is_not_written(self):
        self.assertIsNone(self.tip(cla_sign.SIGNATURE_BRANCH))
        self.assertEqual(self.sign(self.checkout("a"), "alice"), "signed")
        self.assertIsNotNone(self.tip(cla_sign.SIGNATURE_BRANCH))
        self.assert_main_untouched()
        self.assertEqual(self.landed(), ["alice"])
        parent = git(self.remote, "rev-parse", f"{cla_sign.SIGNATURE_BRANCH}~1")
        self.assertEqual(parent.strip(), self.main_before)

    def test_signing_again_is_already_and_pushes_nothing(self):
        self.sign(self.checkout("a"), "alice")
        tip = self.tip(cla_sign.SIGNATURE_BRANCH)
        self.assertEqual(self.sign(self.checkout("b"), "alice"), "already")
        self.assertEqual(self.tip(cla_sign.SIGNATURE_BRANCH), tip)

    def test_a_signer_whose_push_loses_the_race_retries_and_both_land(self):
        self.sign(self.checkout("first"), "first")  # the branch exists from here on
        a, b = self.checkout("a"), self.checkout("b")
        raced = []

        def a_lands_first(attempt):
            # b has fetched and committed on the old tip; a pushes now, so b's first push loses.
            if attempt == 1:
                raced.append(self.sign(a, "alice"))

        self.assertEqual(self.sign(b, "bob", before_push=a_lands_first), "signed")
        self.assertEqual(raced, ["signed"])
        self.assertEqual(sorted(self.landed()), ["alice", "bob", "first"])
        self.assert_main_untouched()

    def test_two_first_signers_racing_to_create_the_branch_both_land(self):
        a, b = self.checkout("a"), self.checkout("b")
        raced = []

        def a_creates_it_first(attempt):
            if attempt == 1:
                raced.append(self.sign(a, "alice"))

        self.assertEqual(self.sign(b, "bob", before_push=a_creates_it_first), "signed")
        self.assertEqual(sorted(self.landed()), ["alice", "bob"])
        self.assert_main_untouched()

    def test_a_push_that_never_lands_is_an_error_not_a_success(self):
        self.sign(self.checkout("first"), "first")
        n = iter(range(100))

        def someone_else_always_lands(attempt):
            other = self.dir / f"other{next(n)}"
            git(
                self.dir,
                "clone",
                "-q",
                "-b",
                cla_sign.SIGNATURE_BRANCH,
                str(self.remote),
                str(other),
            )
            (other / "noise").write_text(str(attempt))
            git(other, "add", "noise")
            commit(other, "x")
            git(other, "push", "--quiet", "origin", f"HEAD:refs/heads/{cla_sign.SIGNATURE_BRANCH}")

        with self.assertRaises(cla_sign.Refused):
            self.sign(self.checkout("b"), "bob", attempts=3, before_push=someone_else_always_lands)
        self.assertNotIn("bob", self.landed())

    def test_a_push_refused_by_branch_protection_fails_at_once_and_says_why(self):
        hook = self.remote / "hooks" / "pre-receive"
        hook.write_text(
            "#!/bin/sh\n"
            "echo 'GH006: Protected branch update failed for refs/heads/cla-signatures.' >&2\n"
            "exit 1\n"
        )
        hook.chmod(0o755)
        tries = []
        with self.assertRaises(cla_sign.Refused) as caught:
            self.sign(self.checkout("b"), "bob", before_push=tries.append)
        self.assertEqual(tries, [1])
        self.assertIn("refuses this push", str(caught.exception))
        self.assertIn("GH006", str(caught.exception))

    def test_an_unreachable_remote_is_retried_then_refused_and_never_creates_the_branch(self):
        b = self.checkout("b")
        git(b, "remote", "set-url", "origin", str(self.dir / "gone.git"))
        waits = []
        with self.assertRaises(cla_sign.Refused):
            cla_sign.sign(b, "bob", URL, WHEN, self.digest, "main", attempts=3, pause=waits.append)
        self.assertEqual(len(waits), 2)
        with self.assertRaises(cla_sign.Refused):
            cla_sign.branch_records(b)

    def test_four_signers_started_together_all_land_through_the_cli(self):
        names = ["ana", "ben", "cai", "dee"]
        paths = {n: self.checkout(n) for n in names}
        start = threading.Barrier(len(names))
        errors = []

        def run(name):
            env = {
                **os.environ,
                "LOGIN": name,
                "COMMENT_URL": f"{URL}{name}",
                "SIGNED_AT": WHEN,
                "BASE": "main",
                "GITHUB_OUTPUT": "",
            }
            start.wait()
            out = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "sign"],
                cwd=paths[name],
                env=env,
                capture_output=True,
                text=True,
            )
            if out.returncode != 0 or "result=signed" not in out.stdout:
                errors.append((name, out.stdout, out.stderr))

        threads = [threading.Thread(target=run, args=(n,)) for n in names]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=300)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(self.landed()), names)
        self.assert_main_untouched()

    def verdict_cli(self, where, logins):
        out = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "verdict"],
            cwd=where,
            env={**os.environ, "LOGINS_JSON": json.dumps(logins), "GITHUB_OUTPUT": ""},
            capture_output=True,
            text=True,
            check=True,
        )
        return dict(line.split("=", 1) for line in out.stdout.splitlines())

    def test_the_check_passes_a_contributor_listed_on_main_and_one_signed_on_the_branch(self):
        listed = json.loads((ROOT / ".clabot").read_text())["contributors"][0]
        here = self.checkout("check")
        # Before anyone signs: no branch yet; the listed contributor passes, a newcomer does not.
        self.assertEqual(self.verdict_cli(here, [listed])["state"], "success")
        self.assertEqual(self.verdict_cli(here, ["newcomer"])["state"], "failure")
        self.sign(self.checkout("a"), "newcomer")
        result = self.verdict_cli(here, [listed, "newcomer", "NewComer"])
        self.assertEqual(result["state"], "success", result)
        result = self.verdict_cli(here, ["newcomer", "stranger", None])
        self.assertEqual(result["state"], "failure")
        self.assertIn("stranger", result["description"])
        self.assertIn("no GitHub account", result["description"])

    def test_the_check_reports_an_unreadable_branch_as_an_error_not_a_verdict(self):
        here = self.checkout("check")
        git(here, "remote", "set-url", "origin", str(self.dir / "gone.git"))
        self.assertEqual(self.verdict_cli(here, ["anyone"])["state"], "error")


class Verdict(unittest.TestCase):
    def setUp(self):
        clabot = json.loads((ROOT / ".clabot").read_text())
        self.listed = clabot["contributors"]
        self.digest = cla_sign.cla_sha256(clabot)

    def rec(self, login, digest=None):
        return {"login": login, "cla_sha256": digest or self.digest, "comment_url": URL}

    def test_everyone_listed_on_main_passes_with_no_signatures_at_all(self):
        state, _, unsigned = cla_sign.verdict(list(self.listed), self.listed, [], self.digest)
        self.assertEqual((state, unsigned), ("success", []))

    def test_a_signature_for_the_current_text_passes(self):
        state, _, _ = cla_sign.verdict(["new"], self.listed, [self.rec("new")], self.digest)
        self.assertEqual(state, "success")

    def test_a_signature_for_an_older_text_does_not(self):
        state, desc, unsigned = cla_sign.verdict(
            ["new"], self.listed, [self.rec("new", "0" * 64)], self.digest
        )
        self.assertEqual((state, unsigned), ("failure", ["new"]))
        self.assertIn("new", desc)

    def test_one_unsigned_author_fails_the_pull_request(self):
        state, _, unsigned = cla_sign.verdict(
            [self.listed[0], "new", "other", "other"], self.listed, [self.rec("new")], self.digest
        )
        self.assertEqual((state, unsigned), ("failure", ["other"]))

    def test_a_commit_with_no_account_fails_and_no_commits_fails(self):
        self.assertEqual(cla_sign.verdict([None], self.listed, [], self.digest)[0], "failure")
        self.assertEqual(cla_sign.verdict([], self.listed, [], self.digest)[0], "failure")

    def test_the_description_fits_a_commit_status(self):
        many = [f"user{i:03d}" for i in range(60)]
        _, desc, unsigned = cla_sign.verdict(many, [], [], self.digest)
        self.assertLessEqual(len(desc), 140)
        self.assertEqual(len(unsigned), 60)


class FakeGitHub:
    """The REST calls `status` makes, served from a table of pull requests. `heads` lets a push
    land between two reads of the same pull request."""

    def __init__(self, prs, open_order=None):
        self.prs = prs  # number -> {"heads": [sha, ...], "commits": {sha: [login, ...]}}
        self.open_order = open_order if open_order is not None else sorted(prs)
        self.reads = {n: 0 for n in prs}
        self.statuses = []  # (sha, state, description)
        self.calls = []
        self.short_pages = False
        self.broken = set()  # pull requests whose reads fail, as an outage or a 500 would

    def __call__(self, method, path, body=None):
        self.calls.append((method, path))
        m = re.fullmatch(r"pulls/(\d+)", path)
        if m and int(m.group(1)) in self.broken:
            raise cla_sign.Refused(f"GET {path}: HTTP Error 502: Bad Gateway")
        if method == "POST" and path.startswith("statuses/"):
            self.statuses.append((path.split("/", 1)[1], body["state"], body["description"]))
            assert body["context"] == cla_sign.STATUS_CONTEXT
            return {}
        if path.startswith("pulls?"):
            per = int(re.search(r"per_page=(\d+)", path).group(1))
            return [{"number": n} for n in self.open_order[:per]]
        m = re.fullmatch(r"pulls/(\d+)", path)
        if m:
            n = int(m.group(1))
            heads = self.prs[n]["heads"]
            sha = heads[min(self.reads[n], len(heads) - 1)]
            self.reads[n] += 1
            return {"head": {"sha": sha}, "base": {"sha": "base"}}
        m = re.fullmatch(r"compare/base\.\.\.(\w+)\?per_page=100&page=(\d+)", path)
        if m:
            sha, page = m.group(1), int(m.group(2))
            logins = next(p["commits"][sha] for p in self.prs.values() if sha in p["commits"])
            chunk = logins[(page - 1) * 100 : page * 100]
            if self.short_pages and page > 1:
                chunk = []
            return {
                "total_commits": len(logins),
                "commits": [{"author": {"login": x} if x else None} for x in chunk],
            }
        raise AssertionError(f"unexpected call {method} {path}")


class PinnedHead(unittest.TestCase):
    def setUp(self):
        clabot = json.loads((ROOT / ".clabot").read_text())
        self.listed = clabot["contributors"]
        self.digest = cla_sign.cla_sha256(clabot)

    def refresh(self, api, n, records=()):
        return cla_sign.refresh(api, n, self.listed, list(records), self.digest)

    def test_the_status_goes_on_the_sha_whose_commits_were_read(self):
        # Head s1 has only a listed author; a push makes it s2, adding an unsigned commit. However
        # the reads interleave, s1 may be marked success only for s1's commits, and s2 is never
        # marked success on s1's list.
        api = FakeGitHub(
            {
                7: {
                    "heads": ["s1", "s2"],
                    "commits": {"s1": [self.listed[0]], "s2": [self.listed[0], "intruder"]},
                }
            }
        )
        sha, state, _ = self.refresh(api, 7)
        self.assertEqual((sha, state), ("s1", "success"))
        self.assertEqual(api.statuses, [("s1", "success", api.statuses[0][2])])
        compares = [p for m, p in api.calls if p.startswith("compare/")]
        self.assertTrue(all("...s1?" in p for p in compares), compares)
        sha, state, _ = self.refresh(api, 7)
        self.assertEqual((sha, state), ("s2", "failure"))
        self.assertEqual(api.reads[7], 2, "one read of the pull request per decision")

    def test_every_page_of_commits_is_read(self):
        logins = [self.listed[0]] * 230 + ["late"]
        api = FakeGitHub({1: {"heads": ["h"], "commits": {"h": logins}}})
        _, state, read = self.refresh(api, 1)
        self.assertEqual(len(read), 231)
        self.assertEqual(state, "failure", "the unsigned author on page 3 was found")

    def test_a_list_that_stops_short_is_an_error_never_success(self):
        api = FakeGitHub({1: {"heads": ["h"], "commits": {"h": [self.listed[0]] * 150}}})
        api.short_pages = True
        _, state, _ = self.refresh(api, 1)
        self.assertEqual(state, "error")
        self.assertIn("read 100 of 150 commits", api.statuses[0][2])

    def test_more_commits_than_the_cap_is_an_error_saying_why(self):
        many = [self.listed[0]] * (cla_sign.MAX_COMMITS + 1)
        api = FakeGitHub({1: {"heads": ["h"], "commits": {"h": many}}})
        _, state, _ = self.refresh(api, 1)
        self.assertEqual(state, "error")
        self.assertIn(f"more than the {cla_sign.MAX_COMMITS}", api.statuses[0][2])
        self.assertEqual(len([p for m, p in api.calls if p.startswith("compare/")]), 1)


class RefreshAfterSigning(unittest.TestCase):
    def setUp(self):
        clabot = json.loads((ROOT / ".clabot").read_text())
        self.listed = clabot["contributors"]
        self.digest = cla_sign.cla_sha256(clabot)

    def update(self, api, number, signer, **kw):
        def decide(n):
            sha, state, _ = cla_sign.refresh(api, n, self.listed, [], self.digest)
            return sha, state

        return cla_sign.update_statuses(api, number, signer, decide, **kw)

    def test_a_signature_refreshes_every_open_pull_request_with_the_signers_commits(self):
        api = FakeGitHub(
            {
                1: {"heads": ["a"], "commits": {"a": ["Signer", "x"]}},
                2: {"heads": ["b"], "commits": {"b": ["other"]}},
                3: {"heads": ["c"], "commits": {"c": ["y", "signer"]}},
                4: {"heads": ["d"], "commits": {"d": ["z"]}},
            }
        )
        decided, errors = self.update(api, 2, "signer")
        self.assertEqual(errors, [])
        self.assertEqual(sorted(n for n, _, _ in decided), [1, 2, 3])  # 2: commented on
        self.assertEqual(api.statuses[0][0], "b", "the pull request signed on is posted first")

    def test_an_unreadable_pull_request_does_not_stop_the_signing_one_or_the_rest(self):
        api = FakeGitHub(
            {
                1: {"heads": ["a"], "commits": {"a": ["signer"]}},
                2: {"heads": ["b"], "commits": {"b": ["signer"]}},
                3: {"heads": ["c"], "commits": {"c": ["signer"]}},
            },
            open_order=[3, 1, 2],
        )
        api.broken = {3}
        decided, errors = self.update(api, 2, "signer")
        self.assertEqual([s for s, _, _ in api.statuses], ["b", "a"])
        self.assertEqual(sorted(n for n, _, _ in decided), [1, 2])
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("#3: "), errors)

    def test_a_failure_on_the_signing_pull_request_is_reported_and_the_rest_still_run(self):
        api = FakeGitHub(
            {
                1: {"heads": ["a"], "commits": {"a": ["signer"]}},
                2: {"heads": ["b"], "commits": {"b": ["signer"]}},
            }
        )
        api.broken = {2}
        decided, errors = self.update(api, 2, "signer")
        self.assertEqual([n for n, _, _ in decided], [1])
        self.assertEqual([e.split(":")[0] for e in errors], ["#2"])

    def test_without_a_signature_only_the_pull_request_in_hand(self):
        api = FakeGitHub({1: {"heads": ["a"], "commits": {"a": ["x"]}}})
        decided, errors = self.update(api, 1, "")
        self.assertEqual(([n for n, _, _ in decided], errors), ([1], []))
        self.assertFalse(any(p.startswith("pulls?") for _, p in api.calls))

    def test_the_refresh_is_bounded(self):
        prs = {n: {"heads": [f"h{n}"], "commits": {f"h{n}": ["signer"]}} for n in range(1, 61)}
        api = FakeGitHub(prs)
        decided, _ = self.update(api, 60, "signer", limit=10)
        self.assertEqual(len(decided), 11)  # the commented one, and the ten examined


class StatusCommand(unittest.TestCase):
    """`status` end to end: a local HTTP server stands in for the REST API, a bare repository for
    the git remote, so the request plumbing and the wiring in main() are what is tested."""

    def run_status(self, fake, pr, signer=""):
        import http.server

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self):
                assert self.headers["Authorization"] == "Bearer t0ken"
                path = self.path.split("/repos/o/r/", 1)[1]
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                try:
                    data, code = json.dumps(fake(self.command, path, body)).encode(), 200
                except cla_sign.Refused:
                    data, code = b'{"message": "Bad Gateway"}', 502
                self.send_response(code)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _serve

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        work = Path(tempfile.mkdtemp())
        try:
            remote = work / "remote.git"
            git(work, "init", "-q", "--bare", "-b", "main", str(remote))
            here = work / "here"
            git(work, "clone", "-q", str(remote), str(here))
            shutil.copy(ROOT / ".clabot", here / ".clabot")
            return subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "status"],
                cwd=here,
                env={
                    **os.environ,
                    "GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}",
                    "GITHUB_REPOSITORY": "o/r",
                    "GITHUB_TOKEN": "t0ken",
                    "PR_NUMBER": pr,
                    "SIGNER": signer,
                },
                capture_output=True,
                text=True,
            )
        finally:
            server.shutdown()
            shutil.rmtree(work)

    def test_status_posts_on_each_refreshed_pull_request(self):
        listed = json.loads((ROOT / ".clabot").read_text())["contributors"][0]
        fake = FakeGitHub(
            {
                5: {"heads": ["e5"], "commits": {"e5": ["newcomer"]}},
                6: {"heads": ["e6"], "commits": {"e6": [listed]}},
            }
        )
        out = self.run_status(fake, pr="5")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual([(s, st) for s, st, _ in fake.statuses], [("e5", "failure")])
        self.assertIn("newcomer", fake.statuses[0][2])

    def test_status_posts_the_signing_pull_request_even_when_another_cannot_be_read(self):
        fake = FakeGitHub(
            {
                5: {"heads": ["e5"], "commits": {"e5": ["newcomer"]}},
                6: {"heads": ["e6"], "commits": {"e6": ["newcomer"]}},
            },
            open_order=[6, 5],
        )
        fake.broken = {6}
        out = self.run_status(fake, pr="5", signer="newcomer")
        self.assertEqual(out.returncode, 1, "a pull request was not updated: the run says so")
        self.assertEqual([s for s, _, _ in fake.statuses], ["e5"])
        self.assertIn("#6", out.stderr)


class Copies(unittest.TestCase):
    def files(self):
        return {p: (ROOT / p).read_text() for p in cla_sign.COPIED}

    def test_identical_copies_pass_even_with_a_different_runner(self):
        files = self.files()
        local = files[cla_sign.COPIED[0]]
        hosted = cla_sign.RUNS_ON.sub(r"\1runs-on: ubuntu-latest", local, count=1)
        selfhosted = cla_sign.RUNS_ON.sub(r"\1runs-on: [self-hosted, oaf]", local, count=1)
        self.assertNotEqual(selfhosted, hosted)
        files[cla_sign.COPIED[0]] = hosted

        def fetch(repo, path):
            if path.endswith(".yml") and repo == "oaf-sdk-python":
                return selfhosted
            return files[path]

        same, lines = cla_sign.compare_copies(fetch)
        self.assertTrue(same, "\n".join(lines))

    def test_the_self_test_job_on_another_runner_is_drift(self):
        files = self.files()
        wf = files[cla_sign.COPIED[0]]
        head, tail = wf.split("\n  self-test:\n")
        moved = (
            head + "\n  self-test:\n" + tail.replace("runs-on: ubuntu-latest", "runs-on: [x]", 1)
        )
        self.assertNotEqual(moved, wf)
        same, _ = cla_sign.compare_copies(
            lambda repo, path: (
                moved if (repo, path) == ("oaf-ui", cla_sign.COPIED[0]) else files[path]
            )
        )
        self.assertFalse(same)

    def test_a_changed_copy_is_reported_by_name(self):
        files = self.files()

        def fetch(repo, path):
            text = files[path]
            return (
                text + "# local edit\n" if (repo, path) == ("oaf-ui", cla_sign.COPIED[1]) else text
            )

        same, lines = cla_sign.compare_copies(fetch)
        self.assertFalse(same)
        drift = [x for x in lines if x.startswith("DRIFT")]
        self.assertEqual(drift, [f"DRIFT {cla_sign.COPIED[1]}: 2 versions"])
        self.assertTrue(any(x.strip().endswith(" oaf-ui") for x in lines), "\n".join(lines))

    def test_a_missing_copy_is_drift(self):
        files = self.files()
        same, _ = cla_sign.compare_copies(
            lambda repo, path: None if repo == "oaf-box" else files[path]
        )
        self.assertFalse(same)

    def test_the_list_names_all_thirteen_repositories(self):
        self.assertEqual(len(set(cla_sign.REPOSITORIES)), 13)


class Workflow(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text()

    def job(self, name):
        """One job's text without comment lines: from `  <name>:` to the next line indented exactly
        two spaces. Comments are dropped so a sentence ABOUT a setting cannot satisfy a test."""
        lines = self.text[self.text.index(f"\n  {name}:\n") + 1 :].splitlines()
        out = lines[:1]
        for line in lines[1:]:
            if line.startswith("  ") and not line.startswith("   "):
                break
            if not line.strip().startswith("#"):
                out.append(line)
        return "\n".join(out)

    def test_the_decision_is_the_script_not_a_substring(self):
        sign = self.job("auto-sign")
        self.assertIn("cla_sign.py check", sign)
        self.assertIn("steps.decide.outputs.accepted == 'true'", sign)
        self.assertIn("cla_sign.py sign", sign)

    def test_expressions_appear_only_in_conditions_and_environment_values(self):
        # Every `${{ }}` sits in an `if:` or as the whole value of one `KEY: ${{ ... }}` line, so no
        # event text is ever spliced into a command or a script.
        env_value = re.compile(r"^[A-Z_][A-Z0-9_]*: \$\{\{ [^}]+ \}\}$")
        # A job output passes one step's output through, nothing from the event.
        job_output = re.compile(r"^[a-z_]+: \$\{\{ steps\.[a-z_]+\.outputs\.[a-z_0-9]+ \}\}$")
        for line in self.text.splitlines():
            stripped = line.strip()
            if "${{" in stripped and not stripped.startswith("#"):
                self.assertTrue(
                    stripped.startswith("if:")
                    or env_value.match(stripped)
                    or job_output.match(stripped),
                    line,
                )

    def test_the_prefilter_is_one_word_of_the_sentence(self):
        word = cla_sign.PREFILTER
        self.assertEqual(word.split(), [word])
        self.assertIn(word.casefold(), S.casefold().split())
        self.assertIn(f"contains(github.event.comment.body, '{word}')", self.job("auto-sign"))
        self.assertIn(word, S.replace(" and ", "\nand ").replace(" the ", "\n the "))

    def test_signers_are_never_dropped(self):
        # A concurrency group would cancel a waiting signer; concurrency.queue, which prevented
        # that, does not start on a public repository. So no group, and the script retries.
        sign = self.job("auto-sign")
        self.assertNotIn("concurrency:", sign)
        self.assertNotIn("queue:", sign)
        self.assertGreaterEqual(cla_sign.ATTEMPTS, 3)

    def test_the_signing_job_never_checks_out_pull_request_code(self):
        sign = self.job("auto-sign")
        self.assertNotIn("ref:", sign)
        self.assertNotIn("head", sign.replace("github.event.issue.pull_request", ""))
        self.assertIn("github.event_name == 'issue_comment'", sign)

    def test_signatures_go_to_the_signatures_branch_not_the_default_branch(self):
        sign = self.job("auto-sign")
        self.assertIn("BASE: ${{ github.event.repository.default_branch }}", sign)
        self.assertNotIn("BRANCH:", sign)
        self.assertEqual(cla_sign.SIGNATURE_BRANCH, "cla-signatures")
        self.assertNotIn("@cla-bot", self.text)

    def test_the_check_job_runs_base_code_only_and_posts_its_status(self):
        check = self.job("cla-check")
        self.assertIn("pull_request_target:\n    types: [opened, synchronize, reopened]", self.text)
        self.assertIn("github.event_name == 'pull_request_target'", check)
        self.assertIn("needs.auto-sign.outputs.result == 'signed'", check)
        self.assertIn("needs: auto-sign", check)
        # Its only checkout takes no `with:`, so it is the base repository's default branch.
        self.assertEqual(check.count("actions/checkout@"), 1)
        after = check.split("actions/checkout@", 1)[1].splitlines()[1]
        self.assertNotIn("with:", after)
        self.assertNotIn("ref:", check)
        self.assertIn("run: python3 -I .github/scripts/cla_sign.py status", check)
        # No second, separate read of the pull request in the workflow: the script reads the head
        # once and posts on that sha (PinnedHead below).
        self.assertNotIn("github-script", check)
        self.assertIn(
            "PR_NUMBER: ${{ github.event.pull_request.number || github.event.issue.number }}", check
        )
        self.assertIn("SIGNER: ${{ github.event.comment.user.login }}", check)
        self.assertIn("statuses: write", check)
        self.assertNotIn("contents: write", check)
        self.assertNotIn("pull-requests: write", check)
        self.assertIn("\n    runs-on: ubuntu-latest\n", check)
        # Every other job refuses the pull_request_target event.
        for name in ("auto-sign", "self-test"):
            self.assertNotIn("pull_request_target", self.job(name))

    def test_both_confirmations_carry_the_comment_link(self):
        sign = self.job("auto-sign")
        self.assertIn("'Your CLA signature has been recorded: ' + COMMENT_URL", sign)
        self.assertIn(
            "'Your CLA signature was already on record for this CLA text; this comment: ' +\n"
            "                COMMENT_URL",
            sign,
        )

    def test_the_self_test_runs_read_only_on_pull_requests(self):
        test = self.job("self-test")
        self.assertIn("github.event_name == 'pull_request'", test)
        self.assertIn("contents: read", test)
        self.assertIn("test_cla_sign.py", test)
        self.assertNotIn("write", test)
        self.assertIn("\n    runs-on: ubuntu-latest\n", test)


if __name__ == "__main__":
    unittest.main()
