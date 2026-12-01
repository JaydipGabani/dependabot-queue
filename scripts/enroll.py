"""Interactive Linux operator bootstrap; not a worker or CI entry point."""

import argparse
import contextlib
import datetime as dt
import http.client
import json
import os
import re
import resource
import signal
import ssl
import subprocess
import sys
import time
import urllib.parse
import uuid


class Stop(Exception):
    """Only constant, safe-to-display messages belong here."""


STATE = "reviewer-rotation"
LOCK = "dependabot-queue-enrollment"
DEVICE_URL = "https://github.com/login/device"


def check(ok, message):
    if not ok:
        raise Stop(message)


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value, re.ASCII)


def seconds(value, low, high):
    return type(value) is int and low <= value <= high


def github(op, data):
    host, path = {
        "begin": ("github.com", "/login/device/code"),
        "poll": ("github.com", "/login/oauth/access_token"),
        "user": ("api.github.com", "/user"),
    }[op]
    # HTTPSConnection uses direct TLS, does not follow redirects, and does not
    # consult proxy/netrc configuration. main rejects TLS environment overrides.
    tls = ssl.create_default_context()
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(host, timeout=15, context=tls)
    headers = {"Accept": "application/json", "User-Agent": "dependabot-queue-enroll"}
    try:
        if op == "user":
            headers.update({"Authorization": "Bearer " + data, "X-GitHub-Api-Version": "2022-11-28"})
            conn.request("GET", path, headers=headers)
        else:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            conn.request("POST", path, urllib.parse.urlencode(data), headers)
        response = conn.getresponse()
        check(response.status == 200, "GitHub refused the request; redirects are not followed.")
        raw = response.read(65537)
        check(len(raw) <= 65536, "Oversized GitHub response.")
        obj = json.loads(raw)
        check(isinstance(obj, dict), "Invalid GitHub response.")
        return obj
    finally:
        conn.close()


def authorize(client, login, display, call=github, clock=time.monotonic, sleep=time.sleep, wall=time.time):
    start = clock()
    d = call("begin", {"client_id": client, "scope": "offline_access"})
    interval, ttl = d.get("interval"), d.get("expires_in")
    check(d.get("verification_uri") == DEVICE_URL and matches(d.get("user_code"), r"[A-Z0-9]{4}-[A-Z0-9]{4}")
          and matches(d.get("device_code"), r"[A-Za-z0-9_-]{20,128}") and seconds(ttl, 1, 900)
          and seconds(interval, 1, ttl) and clock() < start + ttl, "Invalid device authorization response.")
    display(d["user_code"])  # Never display the device_code, even to the operator.
    params = {"client_id": client, "device_code": d["device_code"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}
    while clock() + interval < start + ttl:
        sleep(interval)
        check(clock() < start + ttl, "Device authorization expired.")
        issued = int(wall())
        grant = call("poll", params)
        check(clock() < start + ttl, "Device authorization expired.")
        if grant.get("error") == "authorization_pending":
            continue
        if grant.get("error") == "slow_down":
            suggested = grant.get("interval", interval + 5)
            check(seconds(suggested, 1, 900), "Invalid polling interval.")
            interval = max(suggested, interval + 5)
            continue
        check("error" not in grant, "Device authorization denied, expired, or unavailable.")
        access, refresh = grant.get("access_token"), grant.get("refresh_token")
        expires, refresh_ttl = grant.get("expires_in"), grant.get("refresh_token_expires_in")
        token_chars = r"[A-Za-z0-9/+=.~_-]{1,8192}"
        check(grant.get("token_type") == "bearer" and grant.get("scope", "") == ""
              and matches(access, "ghu_" + token_chars) and matches(refresh, "ghr_" + token_chars)
              and seconds(expires, 121, 28800) and seconds(refresh_ttl, expires + 1, 366 * 86400),
              "Expected fresh, expiring GitHub App user and refresh tokens.")
        user = call("user", access)
        check(user.get("type") == "User" and user.get("login") == login, "Unexpected GitHub user; nothing written.")
        # Store no access token: the rotator must first exchange under its client ID.
        expires_at = dt.datetime.fromtimestamp(issued + refresh_ttl, dt.timezone.utc).isoformat()
        return {"phase": "ready", "refresh_token": refresh, "refresh_expires_at": expires_at}, issued + expires
    raise Stop("Device authorization expired.")


def run(argv, data=None, discard=False):
    # az/kubectl use the operator's existing login/config. Never forward token,
    # debug, TLS/proxy override, extension installer or process-injection env.
    env = {k: os.environ[k] for k in ("HOME", "PATH", "AZURE_CONFIG_DIR", "KUBECONFIG") if k in os.environ}
    env.update(AZURE_CORE_COLLECT_TELEMETRY="false", AZURE_LOGGING_ENABLE_LOG_FILE="false",
               AZURE_EXTENSION_USE_DYNAMIC_INSTALL="no", AZURE_CORE_ONLY_SHOW_ERRORS="true")
    versions = argv[:4] == ["az", "keyvault", "secret", "list-versions"] and not discard
    result = subprocess.run(argv, input=data or b"", env=env, cwd="/", timeout=60,
                            stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
                            stderr=subprocess.PIPE if versions else subprocess.DEVNULL)
    if versions and result.returncode and b"Code: SecretNotFound" in result.stderr.splitlines():
        return b"[]"
    check(result.returncode == 0, "Operator CLI failed; check the named context, vault, permissions and enrollment lease.")
    return result.stdout


class Target:
    def __init__(self, args, execute=run):
        self.k = ["kubectl", "--context", args.context, "--namespace", args.namespace, "--request-timeout=20s"]
        self.az = ["az", "keyvault", "secret"]
        self.subscription = ["--subscription", args.subscription]
        self.vault = self.subscription + ["--vault-name", args.vault]
        self.secret_prefix = "https://" + args.vault + ".vault.azure.net/secrets/"
        self.execute = execute

    @contextlib.contextmanager
    def lock(self):
        # No automatic time-based stealing: a crashed or slow operator must not
        # overlap another. Only the owner label matches this invocation's cleanup.
        owner = uuid.uuid4().hex
        obj = {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
               "metadata": {"name": LOCK, "labels": {"enrollment-id": owner}}, "spec": {"holderIdentity": owner}}
        self.execute(self.k + ["create", "-f", "-", "-o", "name"], json.dumps(obj).encode())
        try:
            yield owner
        finally:
            self.execute(self.k + ["delete", "leases.coordination.k8s.io", "-l", "enrollment-id=" + owner, "--wait=false"])

    def fenced(self, owner):
        held = self.execute(self.k + ["get", "lease", LOCK, "-o", "jsonpath={.spec.holderIdentity}"])
        check(held == owner.encode(), "Lost enrollment lease.")
        # Check *all* schedules/jobs in the dedicated namespace, including
        # Jobs with no active count yet and finishing Jobs owned by old schedules.
        prefix = "jsonpath={range .items[*]}{.metadata.name}{\":\"}"
        crons = self.execute(self.k + ["get", "cronjobs.batch", "-o", prefix + r'{.spec.suspend}{"\n"}{end}'])
        check(all(line.partition(b":")[2] == b"true" for line in crons.splitlines()), "Suspend all rotator schedules first.")
        jobs = self.execute(self.k + ["get", "jobs.batch", "-o", prefix +
                                      r'{range .status.conditions[*]}{.type}{"="}{.status}{","}{end}{"\n"}{end}'])
        for line in jobs.splitlines():
            conditions = line.partition(b":")[2].split(b",")
            check(b"Complete=True" in conditions or b"Failed=True" in conditions, "Wait for every Job to terminate.")
        pods = self.execute(self.k + ["get", "pods", "-l", "job-name", "-o", prefix + r'{.status.phase}{"\n"}{end}'])
        check(all(line.partition(b":")[2] in (b"Succeeded", b"Failed") for line in pods.splitlines()), "Wait for all Job pods to exit.")
        account_cloud = self.execute(["az", "account", "show"] + self.subscription + ["--query", "environmentName", "-o", "tsv"])
        check(account_cloud.strip() == b"AzureCloud", "Expected a public Azure subscription.")
        # `az cloud show` addresses global cloud metadata, not a subscription.
        cloud = self.execute(["az", "cloud", "show", "--name", "AzureCloud", "--query", "[name,suffixes.keyvaultDns]", "-o", "json"])
        check(json.loads(cloud) == ["AzureCloud", ".vault.azure.net"], "Expected public Azure Key Vault.")

    def versions(self):
        rows = json.loads(self.execute(self.az + ["list-versions"] + self.vault + ["--name", STATE, "--query",
                                                                                   "[].{id:id,managed:managed}", "-o", "json"]))
        check(isinstance(rows, list) and all(row.get("managed") in (None, False) for row in rows),
              "Refusing to replace a managed or ambiguous secret.")
        ids = [row["id"].lower() for row in rows]
        check(len(ids) == len(set(ids)) and all(matches(v, re.escape(self.secret_prefix + STATE) + "/[a-f0-9]{32}") for v in ids),
              "Invalid secret version metadata.")
        return tuple(sorted(ids))

    def publish(self, state):
        # Linux: Azure CLI opens the pipe as a file. No --value, temp file,
        # terminal output or shell interpolation anywhere on this path.
        try:
            self.execute(self.az + ["set"] + self.vault + ["--name", STATE, "--file", "/dev/stdin", "--encoding", "utf-8",
                                                           "--output", "none", "--only-show-errors"], json.dumps(state).encode(), True)
        except (Stop, OSError, subprocess.TimeoutExpired):
            raise Stop("Vault write not confirmed; inspect version metadata before retrying.") from None


def enroll(args, target, confirm, display, auth=authorize, wall=time.time):
    with target.lock() as owner:
        target.fenced(owner)
        versions = target.versions()
        check(bool(versions) == args.replace_existing, "Existing state needs --replace-existing; creation must omit it.")
        confirm(("replace" if versions else "create") + " " + STATE + " in " + args.vault)
        state, access_expiry = auth(args.client_id, args.reviewer_login, display)
        target.fenced(owner)
        check(target.versions() == versions, "State changed during enrollment; nothing written.")
        check(access_expiry > wall() + 120, "Grant near expiry; nothing written.")
        target.publish(state)


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid arguments; provide public identifiers only.\n")


def confirm_line(inp, phrase, timeout=900):
    def expired(_signum, _frame):
        raise Stop("Enrollment confirmation timed out.")

    # A noncanonical SSH TTY can make one byte readable before the newline.
    # Bound the entire read, not just the wait for its first byte.
    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, timeout)
        check(inp.readline(256).rstrip("\n") == phrase, "Enrollment cancelled.")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def main():
    p = Parser(description="Enroll the maintainer from a private, unrecorded Linux terminal.", allow_abbrev=False)
    for flag in ("client-id", "reviewer-login", "subscription", "vault", "context", "namespace"):
        p.add_argument("--" + flag, required=True)
    p.add_argument("--replace-existing", action="store_true", help="explicit recovery of an existing grant, not routine rotation")
    p.add_argument("--trusted-ssh", action="store_true", help="allow interactive SSH on a host trusted with the delegated credential")
    args = p.parse_args()
    check(matches(args.subscription, r"[A-Za-z0-9][A-Za-z0-9._ -]{0,100}") and matches(args.client_id, r"[A-Za-z0-9._-]{1,100}") and matches(args.reviewer_login, r"[A-Za-z0-9][A-Za-z0-9-]{0,38}")
          and matches(args.vault, r"[a-z][a-z0-9-]{1,22}[a-z0-9]") and "--" not in args.vault
          and matches(args.context, r"[A-Za-z0-9][A-Za-z0-9._/@:-]{0,252}")
          and matches(args.namespace, r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"), "Invalid public identifier.")
    blocked = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "JENKINS_URL", "BUILDKITE",
               "CODESPACES", "KUBERNETES_SERVICE_HOST", "SSLKEYLOGFILE", "SSL_CERT_FILE", "SSL_CERT_DIR")
    check(sys.platform.startswith("linux") and all(os.isatty(i) for i in (0, 1, 2)) and not any(k in os.environ for k in blocked),
          "Requires a private Linux TTY, no CI, TLS overrides, pipes or redirections.")
    check(args.trusted_ssh or not any(k in os.environ for k in ("SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT")),
          "For a trusted SSH host and an unrecorded terminal, explicitly pass --trusted-ssh.")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with open("/dev/tty", "r", encoding="ascii") as inp, open("/dev/tty", "w", encoding="ascii", buffering=1) as out:
        check(os.tcgetpgrp(inp.fileno()) == os.getpgrp(), "Requires a foreground terminal.")

        def confirm(phrase):
            out.write(f"Target {args.context}/{args.namespace}; reviewer {args.reviewer_login}; client {args.client_id}.\n"
                      f"Private, unrecorded terminal only. Keep all writers suspended. Within 15 minutes type exactly: {phrase}\n")
            confirm_line(inp, phrase)

        def display(code):
            out.write(f"Visit {DEVICE_URL} yourself and enter {code}. Verify the app and account; do not share this code.\n")

        enroll(args, Target(args), confirm, display)
        out.write("Private rotation state saved. Resume the rotator and verify publication before enabling approvals.\n")


if __name__ == "__main__":
    try:
        main()
    except Stop as err:
        sys.exit(str(err))
    except (Exception, KeyboardInterrupt):
        # Credential-bearing provider/CLI errors must not escape in tracebacks.
        sys.exit("Enrollment interrupted or unavailable; inspect metadata before retrying.")
