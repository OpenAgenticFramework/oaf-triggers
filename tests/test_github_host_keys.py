# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""github.com's SSH host keys are pinned, and nothing learns a host key from the network.

OpenAgenticFramework#712. Every build that fetches the private kernel over SSH used to append
whatever key github.com's address answered with to known_hosts, so an impostor on the path (a
self-hosted runner's LAN, an image build) would have been trusted, and handed the deploy key's
session. The keys now come from one checked-in file, .github/github_known_hosts, which must match
the checked-in snapshot of GitHub's /meta response; and the test at the end shows a connection
presenting any other key being refused, through the same ssh options the workflows use.

Identical in oaf-api, oaf-box, oaf-engines, oaf-orchestrator, oaf-runner and oaf-triggers.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINNED = ROOT / ".github" / "github_known_hosts"
SNAPSHOT = ROOT / ".github" / "github-meta-ssh.json"
ACTION = ROOT / ".github" / "actions" / "github-host-keys" / "action.yml"
USES_ACTION = "uses: ./.github/actions/github-host-keys"
# Spelled in two halves so this file is not itself a hit for the check it makes.
SCAN = "ssh-" + "keyscan"
WEAK = re.compile(
    "StrictHostKeyChecking" + r"[ =](?:no|accept-new|ask|off|false)\b"
    "|" + "UserKnownHostsFile" + r"[ =]/dev/null",
    re.IGNORECASE,
)
FETCHES = re.compile(
    r"\b(?:uvx|uv (?:sync|run|pip|lock|tool|build)|pip install"
    r"|git (?:clone|fetch|ls-remote|pull|push|submodule)|ssh .*git@github\.com)\b"
)
FINGERPRINT_NAMES = {
    "ssh-ed25519": "SHA256_ED25519",
    "ecdsa-sha2-nistp256": "SHA256_ECDSA",
    "ssh-rsa": "SHA256_RSA",
}


def pinned_lines() -> list[str]:
    return [
        line
        for line in PINNED.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]


def tracked() -> list[Path]:
    out = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True
    ).stdout
    paths = [ROOT / p for p in out.decode().split("\0") if p]
    assert len(paths) > 20, f"git ls-files listed {len(paths)} files: the scan would prove nothing"
    return paths


def text_of(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
        return None


def run_action(runner_temp: Path) -> str:
    """Run the action's own shell script, as the runner would, and return the GIT_SSH_COMMAND it
    exported."""
    text = ACTION.read_text()
    script = textwrap.dedent(text.split("      run: |\n", 1)[1])
    env_file = runner_temp / "github_env"
    env_file.write_text("")
    subprocess.run(
        ["bash", "-c", script],
        env={
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_ACTION_PATH": str(ACTION.parent),
            "GITHUB_ENV": str(env_file),
        },
        check=True,
    )
    lines = [x for x in env_file.read_text().splitlines() if x.startswith("GIT_SSH_COMMAND=")]
    assert len(lines) == 1, lines
    return lines[0].split("=", 1)[1]


def jobs(workflow_text: str) -> dict[str, str]:
    """Each job's text, split at the lines indented exactly two spaces under `jobs:`."""
    body = workflow_text.split("\njobs:\n", 1)[-1]
    found = {}
    for chunk in re.split(r"(?m)^(?=  [A-Za-z0-9_-]+:\s*$)", body):
        m = re.match(r"  ([A-Za-z0-9_-]+):\s*$", chunk.split("\n", 1)[0])
        if m:
            found[m.group(1)] = chunk
    return found


class PinnedKeys(unittest.TestCase):
    def setUp(self):
        self.snapshot = json.loads(SNAPSHOT.read_text())

    def test_the_pinned_keys_are_exactly_the_snapshot_of_githubs_published_keys(self):
        self.assertEqual(
            sorted(pinned_lines()), sorted(f"github.com {k}" for k in self.snapshot["ssh_keys"])
        )
        self.assertEqual(len(pinned_lines()), 3)

    def test_each_key_has_githubs_published_fingerprint(self):
        seen = set()
        for line in pinned_lines():
            host, kind, blob = line.split()
            self.assertEqual(host, "github.com")
            digest = hashlib.sha256(base64.b64decode(blob)).digest()
            fingerprint = base64.b64encode(digest).decode().rstrip("=")
            self.assertEqual(
                fingerprint, self.snapshot["ssh_key_fingerprints"][FINGERPRINT_NAMES[kind]], kind
            )
            seen.add(kind)
        self.assertEqual(seen, set(FINGERPRINT_NAMES))

    def test_the_file_says_where_the_keys_came_from_and_how_to_rotate_them(self):
        header = PINNED.read_text()
        self.assertIn(self.snapshot["source"], header)
        self.assertIn(f"fetched\n# {self.snapshot['fetched']}", header)
        self.assertIn("WHEN GITHUB ROTATES A KEY", header)
        for name, fingerprint in self.snapshot["ssh_key_fingerprints"].items():
            self.assertIn(f"SHA256:{fingerprint}", header, name)


class NothingLearnsAKeyFromTheNetwork(unittest.TestCase):
    def test_no_tracked_file_scans_for_a_host_key(self):
        hits = [
            f"{p.relative_to(ROOT)}:{n}: {line.strip()}"
            for p in tracked()
            if (t := text_of(p)) is not None
            for n, line in enumerate(t.splitlines(), 1)
            if SCAN in line
        ]
        self.assertEqual(hits, [], f"{len(hits)} line(s) learn a host key from the network")

    def test_no_tracked_file_weakens_host_key_checking(self):
        me = Path(__file__).resolve()
        hits = [
            f"{p.relative_to(ROOT)}:{n}: {line.strip()}"
            for p in tracked()
            if p.resolve() != me and (t := text_of(p)) is not None
            for n, line in enumerate(t.splitlines(), 1)
            if WEAK.search(line)
        ]
        self.assertEqual(hits, [])

    def test_the_action_points_git_at_the_pinned_file_alone_and_strictly(self):
        with tempfile.TemporaryDirectory() as tmp:
            # A runner directory with a space in it: the path must still be one argument.
            runner_temp = Path(tmp) / "runner temp"
            runner_temp.mkdir()
            command = run_action(runner_temp)
            argv = shlex.split(command)  # as sh splits it when git runs the command
            self.assertEqual(argv[0], "ssh")
            options = [argv[i + 1] for i, a in enumerate(argv) if a == "-o"]
            self.assertEqual(len(options) * 2 + 1, len(argv), argv)
            # ssh takes the FIRST value it is given, so the pinned file must be the only one named,
            # and quoted for ssh itself, which splits an unquoted value on spaces.
            self.assertEqual(
                [o for o in options if o.startswith("UserKnownHostsFile=")],
                [f'UserKnownHostsFile="{runner_temp}/github_known_hosts"'],
            )
            self.assertIn("GlobalKnownHostsFile=/dev/null", options)
            self.assertIn("StrictHostKeyChecking=yes", options)
            self.assertEqual((runner_temp / "github_known_hosts").read_bytes(), PINNED.read_bytes())

    def test_every_job_that_fetches_over_ssh_on_the_runner_trusts_the_pinned_keys(self):
        # A job that only forwards its key into `docker build --ssh` is covered by the image's own
        # pinned known_hosts (Images, below); one that runs git or uv on the runner needs these.
        checked = 0
        for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            for name, job in jobs(wf.read_text()).items():
                if "webfactory/ssh-agent" not in job and "oaf-box-key" not in job:
                    continue
                code = "\n".join(x for x in job.splitlines() if not x.strip().startswith("#"))
                if not FETCHES.search(code):
                    continue
                checked += 1
                where = f"{wf.name}: job {name}"
                self.assertIn(USES_ACTION, job, f"{where} loads an SSH key without pinned keys")
                self.assertLess(
                    job.index("actions/checkout"),
                    job.index(USES_ACTION),
                    f"{where}: checkout first",
                )
                # And before the first step that fetches over SSH, or that step trusts nothing.
                pinned_at = code.index(USES_ACTION)
                first_fetch = FETCHES.search(code)
                self.assertLess(
                    pinned_at, first_fetch.start(), f"{where}: {first_fetch.group(0)!r} runs first"
                )
        self.assertGreater(checked, 0, "no job fetches over SSH: this check looked at nothing")

    def test_any_other_ssh_config_written_by_an_action_is_pinned_and_strict(self):
        for action in sorted((ROOT / ".github" / "actions").glob("*/action.yml")):
            text = action.read_text()
            if action == ACTION or "UserKnownHostsFile" not in text:
                continue
            self.assertIn("github_known_hosts", text, action)
            self.assertIn("StrictHostKeyChecking yes", text, action)
            self.assertNotIn("~/.ssh/known_hosts", text, action)


class Images(unittest.TestCase):
    def dockerfiles(self):
        return [p for p in tracked() if p.name == "Dockerfile" or p.name.endswith(".Dockerfile")]

    def test_every_image_with_an_ssh_client_copies_the_pinned_keys_and_checks_strictly(self):
        with_ssh = [p for p in self.dockerfiles() if "openssh-client" in p.read_text()]
        for p in with_ssh:
            text = p.read_text()
            self.assertIn(
                "COPY .github/github_known_hosts /root/.ssh/known_hosts", text, p.relative_to(ROOT)
            )
            self.assertIn("StrictHostKeyChecking yes", text, p.relative_to(ROOT))
            # An alias for github.com (oaf-box.github.com in the engine images) is a different
            # Host to ssh: it must be named on the strict line too, not left to the default.
            strict = set()
            for hosts in re.findall(r"Host ([^\\']+)\\n  StrictHostKeyChecking yes", text):
                strict |= set(hosts.split())
            aliases = set(re.findall(r"'Host (\S+)' '  HostName github\.com'", text))
            self.assertIn("github.com", strict, p.relative_to(ROOT))
            self.assertEqual(aliases - strict, set(), p.relative_to(ROOT))

    def test_the_build_context_includes_the_pinned_keys(self):
        ignore = ROOT / ".dockerignore"
        patterns = docker_patterns(ignore.read_text()) if ignore.exists() else []
        self.assertFalse(docker_ignored(".github/github_known_hosts", patterns))
        # Not only the file: its directory must not be excluded either. A builder that prunes an
        # excluded directory never reaches an exception inside it, so `.github` +
        # `!.github/github_known_hosts` is not enough; `.github/*` + the exception is.
        self.assertFalse(docker_ignored(".github", patterns))
        if any(not neg and pat.startswith(".github") for neg, pat in patterns):
            # The control: the rest of .github is still kept out of the image.
            self.assertTrue(docker_ignored(".github/workflows/test.yml", patterns))

    def test_the_dockerignore_reader_matches_dockers_rules(self):
        old = docker_patterns(".github\n!.github/github_known_hosts\n")
        new = docker_patterns(".github/*\n!.github/github_known_hosts\n")
        self.assertTrue(docker_ignored(".github", old))
        self.assertFalse(docker_ignored(".github", new))
        self.assertTrue(docker_ignored(".github/actions/x/action.yml", new))
        self.assertFalse(docker_ignored(".github/github_known_hosts", new))
        self.assertTrue(docker_ignored("a/b/__pycache__/c.pyc", docker_patterns("**/__pycache__")))
        self.assertFalse(docker_ignored("src/x.py", docker_patterns("tests\n# c\n")))


def docker_patterns(text: str) -> list[tuple[bool, str]]:
    """A .dockerignore's rules as (is_exception, cleaned pattern), in order."""
    rules = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pattern = os.path.normpath(line[1:].strip() if negated else line).lstrip("/")
        rules.append((negated, pattern))
    return rules


def _docker_regex(pattern: str) -> re.Pattern:
    """Docker's patternmatcher: `**` spans directories, `*` and `?` stay within one."""
    out, i = "", 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**", i):
            i += 2
            if pattern.startswith("/", i):
                i += 1
                out += "(?:.*/)?"
            else:
                out += ".*"
            continue
        out += "[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c)
        i += 1
    return re.compile(f"^{out}$")


def docker_ignored(path: str, rules: list[tuple[bool, str]]) -> bool:
    """Whether `docker build` leaves `path` out of the context: the last rule matching the path or
    one of its parent directories decides, as in moby's patternmatcher."""
    parts = path.split("/")
    candidates = ["/".join(parts[: n + 1]) for n in range(len(parts))]
    ignored = False
    for negated, pattern in rules:
        rx = _docker_regex(pattern)
        if any(rx.match(c) for c in candidates):
            ignored = not negated
    return ignored


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None)


@unittest.skipUnless(SSHD and shutil.which("ssh") and shutil.which("ssh-keygen"), "needs sshd")
class AnotherKeyIsRefused(unittest.TestCase):
    """A local sshd answers for github.com with a key of its own: the workflows' ssh options refuse
    it. The control, the same options trusting that key instead, gets past the host key check."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.dir / "hostkey")],
            check=True,
        )
        self.port = free_port()
        (self.dir / "sshd_config").write_text(
            f"Port {self.port}\nListenAddress 127.0.0.1\nHostKey {self.dir / 'hostkey'}\n"
            f"PidFile {self.dir / 'pid'}\nUsePAM no\nStrictModes no\nAuthorizedKeysFile none\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        )
        self.sshd = subprocess.Popen(
            [SSHD, "-D", "-e", "-f", str(self.dir / "sshd_config")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        for _ in range(50):
            if self.sshd.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        # Some hosts cannot run an unprivileged sshd (no privilege separation directory, a
        # sandbox). That says nothing about the pinning, so it is a stated skip, not a failure.
        self.sshd.kill()
        why = (self.sshd.communicate(timeout=10)[1] or b"").decode(errors="replace").strip()
        shutil.rmtree(self.dir)
        self.skipTest(f"a test sshd could not start on this host: {why or 'no listener'}")

    def tearDown(self):
        self.sshd.terminate()
        self.sshd.wait(timeout=10)
        shutil.rmtree(self.dir)

    def connect(self, known_hosts: Path) -> subprocess.CompletedProcess:
        """Connect as the workflows do: GIT_SSH_COMMAND from the action, with $RUNNER_TEMP set."""
        # With a space in it, as a runner's work directory may have.
        runner_temp = self.dir / "runner temp"
        runner_temp.mkdir(exist_ok=True)
        command = run_action(runner_temp)
        shutil.copy(known_hosts, runner_temp / "github_known_hosts")
        # Exactly how git runs it: `sh -c '<GIT_SSH_COMMAND> "$@"'` with ssh's arguments after.
        return subprocess.run(
            [
                "sh", "-c", command + ' "$@"', command,
                # The impostor: this address answers for github.com.
                "-o", "HostKeyAlias=github.com",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=10",
                "-o", "IdentitiesOnly=yes",
                "-o", "IdentityAgent=none",
                "-p", str(self.port),
                "git@127.0.0.1",
                "true",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )  # fmt: skip

    def test_a_host_presenting_another_key_is_refused(self):
        out = self.connect(PINNED)
        self.assertEqual(out.returncode, 255, out.stderr)
        self.assertIn("Host key verification failed", out.stderr)

    def test_control_the_same_options_trusting_that_key_get_past_the_host_check(self):
        mine = self.dir / "mine"
        kind, blob = (self.dir / "hostkey.pub").read_text().split()[:2]
        mine.write_text(f"github.com {kind} {blob}\n")
        out = self.connect(mine)
        self.assertNotIn("Host key verification failed", out.stderr)
        self.assertIn("Permission denied", out.stderr)


if __name__ == "__main__":
    unittest.main()
