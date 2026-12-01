"""Offline enrollment checks. No real az, kubectl or HTTP clients are used."""

import hashlib
import io
import json
import os
import pty
import subprocess
import sys
import tty
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, mock_open, patch

import enroll as e


def settings(replace=False):
    return SimpleNamespace(client_id="public-fixture", reviewer_login="Reviewer", vault="fixture-vault", subscription="chosen-sub",
                           context="fixture-cluster", namespace="fixture-namespace", replace_existing=replace)


class Clock:
    def __init__(self):
        self.now = 1800000000
        self.delays = []

    def sleep(self, delay):
        self.delays.append(delay)
        self.now += delay

    def __call__(self):
        return self.now


class GitHub:
    def __init__(self):
        self.clock = Clock()
        self.d = dict(user_code="TEST-CODE", device_code="fixture-device-" * 3, interval=5, expires_in=900,
                      verification_uri="https://github.com/login/device")
        self.g = dict(access_token="ghu_" + "fake-access", refresh_token="ghr_" + "fake-refresh",
                      token_type="bearer", expires_in=28800, refresh_token_expires_in=15897600)
        self.user = dict(type="User", login="Reviewer")
        self.replies = [self.g]
        self.ops, self.display = [], []

    def call(self, op, data):
        self.ops.append(op)
        if op == "begin" and data == {"client_id": "public-fixture", "scope": "offline_access"}:
            return self.d
        if op == "poll" and data == {"client_id": "public-fixture", "device_code": self.d["device_code"],
                                     "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}:
            return self.replies.pop(0)
        if op == "user" and data == self.g["access_token"]:
            return self.user
        raise AssertionError("unexpected GitHub exchange")

    def auth(self, client="public-fixture", login="Reviewer", display=None):
        return e.authorize(client, login, display or self.display.append, self.call, self.clock, self.clock.sleep, self.clock)


class CLI:
    def __init__(self):
        self.owner = None
        self.crons, self.jobs, self.pods = b"rotator:true\n", b"", b""
        self.ident = "https://fixture-vault.vault.azure.net/secrets/Reviewer-Rotation"
        self.versions = []
        self.argv, self.publications = [], []

    def __call__(self, argv, data=None, discard=False):
        self.argv.append(argv)
        if argv[0] == "kubectl":
            if "create" in argv:
                if self.owner is not None:
                    raise e.Stop("Lease busy.")
                self.owner = json.loads(data)["spec"]["holderIdentity"]
                return b"lease/fixture"
            if "delete" in argv and "enrollment-id=" + self.owner in argv:
                self.owner = None
                return b""
            return {"lease": (self.owner or "").encode(), "cronjobs.batch": self.crons,
                    "jobs.batch": self.jobs, "pods": self.pods}[argv[argv.index("get") + 1]]
        if "cloud" in argv:
            assert "--subscription" not in argv and argv[argv.index("--name") + 1] == "AzureCloud"
            return b'["AzureCloud", ".vault.azure.net"]'
        if argv[:3] == ["az", "account", "show"] and argv[argv.index("--subscription") + 1] == "chosen-sub":
            return b"AzureCloud\n"
        if "list-versions" in argv:
            return json.dumps([{"id": self.ident + "/" + x, "managed": None} for x in self.versions]).encode()
        if "set" in argv and discard:
            self.publications.append(json.loads(data))
            return
        raise AssertionError("unexpected operator CLI operation")


class Tests(unittest.TestCase):
    def test_complete_workflow_exposes_only_one_code_to_operator(self):
        gh, cli = GitHub(), CLI()
        gh.replies = [{"error": "authorization_pending"}, {"error": "slow_down", "interval": 12}, gh.g]
        out, err, confirmations = io.StringIO(), io.StringIO(), []
        with redirect_stdout(out), redirect_stderr(err):
            e.enroll(settings(), e.Target(settings(), cli), confirmations.append, gh.display.append, gh.auth, gh.clock)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
        self.assertEqual(gh.display, [gh.d["user_code"]])
        self.assertEqual(gh.clock.delays, [5, 5, 12])
        self.assertEqual(gh.ops, ["begin", "poll", "poll", "poll", "user"])
        self.assertEqual(confirmations, ["create reviewer-rotation in fixture-vault"])
        self.assertEqual(cli.publications, [{"phase": "ready", "refresh_token": gh.g["refresh_token"],
                                            "refresh_expires_at": "2027-07-18T08:00:22+00:00"}])
        self.assertIsNone(cli.owner)
        args = json.dumps(cli.argv)
        for private in [gh.d["user_code"], gh.d["device_code"], gh.g["access_token"], gh.g["refresh_token"]]:
            self.assertNotIn(private, args)
        self.assertIn(["az", "keyvault", "secret", "set", "--subscription", "chosen-sub", "--vault-name", "fixture-vault", "--name", "reviewer-rotation",
                       "--file", "/dev/stdin", "--encoding", "utf-8", "--output", "none", "--only-show-errors"], cli.argv)

    def test_untrusted_codes_tokens_and_identity_fail_closed(self):
        for where, key, value in [("d", "verification_uri", "https://not-github.invalid"),
                                  ("d", "user_code", "BAD\nCODE"), ("d", "interval", 0),
                                  ("g", "access_token", "ghp_" + "wrong"), ("g", "refresh_token", "not-refresh"),
                                  ("g", "refresh_token_expires_in", 300), ("g", "expires_in", 120),
                                  ("g", "scope", "repo"), ("user", "login", "reviewer"), ("user", "type", "Bot")]:
            with self.subTest(where=where, field=key):
                gh, cli = GitHub(), CLI()
                getattr(gh, where)[key] = value
                with self.assertRaises(e.Stop):
                    e.enroll(settings(), e.Target(settings(), cli), lambda _: None, gh.display.append, gh.auth, gh.clock)
                self.assertFalse(cli.publications)
                self.assertIsNone(cli.owner)
                if where == "d":
                    self.assertFalse(gh.display)

    def test_denial_and_timeout_stop_polling(self):
        for error in ("access_denied", "authorization_pending"):
            gh = GitHub()
            gh.d["expires_in"] = 10
            gh.replies = [{"error": error}]
            with self.assertRaises(e.Stop):
                gh.auth()
            self.assertEqual(gh.ops, ["begin", "poll"])

    def test_writer_and_overwrite_guards_precede_authorization(self):
        for field, value in [("owner", "another-holder"), ("crons", b"rotator:false\n"), ("jobs", b"new-job:\n"),
                             ("pods", b"lingering-job:Running\n"), ("versions", ["b" * 32])]:
            with self.subTest(guard=field):
                gh, cli = GitHub(), CLI()
                setattr(cli, field, value)
                with self.assertRaises(e.Stop):
                    e.enroll(settings(), e.Target(settings(), cli), lambda _: None, gh.display.append, gh.auth, gh.clock)
                self.assertFalse(cli.publications or gh.ops)
                if field == "owner":
                    self.assertEqual(cli.owner, value)

    def test_enrollment_needs_metadata_only_for_its_named_secret(self):
        cli = CLI()
        self.assertEqual(e.Target(settings(), cli).versions(), ())
        self.assertEqual(len(cli.argv), 1)
        self.assertIn("list-versions", cli.argv[0])
        self.assertIn("reviewer-rotation", cli.argv[0])
        self.assertIn("--subscription", cli.argv[0])
        self.assertIn("chosen-sub", cli.argv[0])

    def test_only_explicit_secret_not_found_means_uninitialized(self):
        argv = ["az", "keyvault", "secret", "list-versions", "--name", "reviewer-rotation"]
        for error, missing in [(b"Code: SecretNotFound\n", True), (b"Code: Forbidden\n", False)]:
            with patch.object(e.subprocess, "run", return_value=SimpleNamespace(returncode=1, stderr=error)):
                if missing:
                    self.assertEqual(e.run(argv), b"[]")
                else:
                    with self.assertRaises(e.Stop):
                        e.run(argv)

    def test_rechecks_and_deliberate_replacement(self):
        for scenario in ("version change", "resumed", "stale", "replace"):
            with self.subTest(scenario=scenario):
                gh, cli = GitHub(), CLI()
                cli.versions = ["c" * 32]
                confirmations = []

                def auth(*args):
                    result = gh.auth(*args)
                    if scenario == "version change":
                        cli.versions.append("d" * 32)
                    elif scenario == "resumed":
                        cli.crons = b"rotator:false\n"
                    elif scenario == "stale":
                        gh.clock.sleep(28800)
                    return result

                def run():
                    e.enroll(settings(True), e.Target(settings(True), cli), confirmations.append, gh.display.append, auth, gh.clock)

                if scenario == "replace":
                    run()
                    self.assertEqual(len(cli.publications), 1)
                else:
                    with self.assertRaises(e.Stop):
                        run()
                    self.assertFalse(cli.publications)
                self.assertEqual(confirmations, ["replace reviewer-rotation in fixture-vault"])
                self.assertIsNone(cli.owner)

    def test_https_rejects_redirect_and_never_uses_location(self):
        conn = Mock()
        conn.getresponse.return_value.status = 307
        with patch.object(e.http.client, "HTTPSConnection", return_value=conn) as ctor, self.assertRaises(e.Stop):
            e.github("poll", {"device_code": "test-only"})
        self.assertEqual(ctor.call_count, 1)
        self.assertEqual(ctor.call_args.args, ("github.com",))
        conn.request.assert_called_once()
        method, path, body, headers = conn.request.call_args.args
        self.assertEqual((method, path, body), ("POST", "/login/oauth/access_token", "device_code=test-only"))
        self.assertNotIn("Authorization", headers)
        conn.getresponse.return_value.read.assert_not_called()
        conn.close.assert_called_once()

    def test_identity_request_goes_only_to_fixed_api_host(self):
        conn = Mock()
        conn.getresponse.return_value.status = 200
        conn.getresponse.return_value.read.return_value = b'{"login":"Reviewer","type":"User"}'
        with patch.object(e.http.client, "HTTPSConnection", return_value=conn) as ctor:
            self.assertEqual(e.github("user", "fixture"), {"login": "Reviewer", "type": "User"})
        self.assertEqual(ctor.call_args.args, ("api.github.com",))
        self.assertEqual(conn.request.call_args.args, ("GET", "/user"))
        self.assertEqual(conn.request.call_args.kwargs["headers"]["Authorization"], "Bearer fixture")

    def test_secret_cli_uses_stdin_and_scrubbed_environment(self):
        with patch.dict(os.environ, {"GH_TOKEN": "fixture", "SSLKEYLOGFILE": "fixture", "AZURE_CLIENT_SECRET": "fixture"}), \
             patch.object(e.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=None)) as proc:
            e.Target(settings()).publish({"refresh_token": "test-only"})
        argv = proc.call_args.args[0]
        kw = proc.call_args.kwargs
        self.assertNotIn("test-only", " ".join(argv))
        self.assertEqual(json.loads(kw["input"]), {"refresh_token": "test-only"})
        self.assertEqual((kw["stdout"], kw["stderr"]), (subprocess.DEVNULL, subprocess.DEVNULL))
        self.assertFalse({"GH_TOKEN", "SSLKEYLOGFILE", "AZURE_CLIENT_SECRET"} & kw["env"].keys())

    def test_unconfirmed_vault_write_is_not_retried_or_disclosed(self):
        runner = Mock(side_effect=subprocess.TimeoutExpired("az", 1, stderr=b"private-fixture"))
        with self.assertRaises(e.Stop) as result:
            e.Target(settings(), runner).publish({"refresh_token": "private-fixture"})
        self.assertIn("not confirmed", str(result.exception))
        self.assertNotIn("private-fixture", str(result.exception))
        runner.assert_called_once()

    def test_linux_stdin_file_handoff_to_subprocess(self):
        payload = b'{"phase":"ready","refresh_token":"test-only"}'
        # A stand-in for Azure CLI's open(file_path).read(); emit only a digest.
        stub = "import hashlib; print(hashlib.sha256(open('/dev/stdin','rb').read()).hexdigest())"
        digest = e.run([sys.executable, "-I", "-B", "-c", stub], payload)
        self.assertEqual(digest.strip().decode(), hashlib.sha256(payload).hexdigest())

    def test_cli_cannot_start_in_pipeline(self):
        cmd = [sys.executable, "-I", "-B", str(Path(__file__).with_name("enroll.py")), "--trusted-ssh", "--subscription", "chosen-sub", "--client-id", "fixture",
               "--vault", "fixture-vault", "--context", "test", "--namespace", "test", "--reviewer-login", "Reviewer"]
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, env={"PATH": ""})
        self.assertNotEqual(p.returncode, 0)
        self.assertIn(b"private Linux TTY", p.stderr)
        self.assertEqual(p.stdout, b"")

    def test_ci_cannot_qualify_by_allocating_a_pty(self):
        argv = ["enroll", "--trusted-ssh", "--subscription", "chosen-sub", "--client-id", "fixture", "--vault", "test-vault", "--context", "cluster",
                "--namespace", "queue", "--reviewer-login", "Reviewer"]
        with patch.object(sys, "argv", argv), patch.dict(os.environ, {"CI": "true"}, clear=True), \
             patch.object(os, "isatty", return_value=True), self.assertRaisesRegex(e.Stop, "private Linux TTY"):
            e.main()

    def test_interactive_ssh_needs_opt_in_and_foreground(self):
        argv = ["enroll", "--subscription", "chosen-sub", "--client-id", "fixture", "--vault", "test-vault",
                "--context", "cluster", "--namespace", "queue", "--reviewer-login", "Reviewer"]
        with patch.object(sys, "argv", argv), patch.dict(os.environ, {"SSH_CONNECTION": "fixture"}, clear=True), \
             patch.object(os, "isatty", return_value=True), patch("builtins.open", mock_open()), \
             patch.object(e.resource, "setrlimit"), patch.object(os, "tcgetpgrp", return_value=-1) as group, \
             patch.object(e, "enroll") as flow:
            with self.assertRaisesRegex(e.Stop, "--trusted-ssh"):
                e.main()
            with patch.object(sys, "argv", argv + ["--trusted-ssh"]):
                with self.assertRaisesRegex(e.Stop, "foreground"):
                    e.main()
                flow.assert_not_called()
                group.return_value = os.getpgrp()
                e.main()
                flow.assert_called_once()

    def test_partial_ssh_terminal_line_still_times_out(self):
        master, slave = pty.openpty()
        try:
            tty.setcbreak(slave)
            os.write(master, b"x")
            probe = ("import sys,enroll\ntry: enroll.confirm_line(sys.stdin, 'fixture', 0.1)\n"
                     "except enroll.Stop as err: sys.exit(str(err))")
            proc = subprocess.run([sys.executable, "-B", "-c", probe], stdin=slave, capture_output=True,
                                  cwd=Path(__file__).parent, timeout=5)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr.strip(), b"Enrollment confirmation timed out.")
        finally:
            os.close(slave)
            os.close(master)


if __name__ == "__main__":
    unittest.main()
