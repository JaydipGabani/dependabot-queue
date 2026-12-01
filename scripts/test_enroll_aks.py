"""Exercise the administrator wrapper on a private PTY with no real cloud tools."""

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).parent.resolve()
STUB = r"""
import base64, json, os, sys
from pathlib import Path
tool, a = Path(sys.argv[0]).name, sys.argv[1:]
home = Path(os.environ["HOME"])
scope = "/subscriptions/sub/resourceGroups/group/providers/Microsoft.KeyVault/vaults/vault/secrets/reviewer-rotation"
role = "/subscriptions/sub/providers/Microsoft.Authorization/roleDefinitions/b86a8fe4-44ce-4948-aee5-eccb2c155cd7"
user = "00000000-0000-4000-8000-000000000001"
def emit(x): print(x); sys.exit()
def record(x):
    with (home/"calls").open("a") as f: print(x, file=f)
if os.environ.get("EARLY_DENIAL"):
    record("unexpected tool invocation"); sys.exit(99)
if tool == "python3":
    if any(v.endswith("/enroll.py") for v in a):
        assert a[a.index("--subscription")+1]=="sub"
        assert ("--trusted-ssh" in a) == ("SSH_CONNECTION" in os.environ)
        record("enroll"); sys.exit(int(os.environ["FAIL"]))
    os.execv(sys.executable, [sys.executable,*a])
if tool == "kubelogin": sys.exit()
if tool == "kubectl": emit("test-aks" if a==["config","current-context"] else "true")
if a[:2] == ["cloud","show"]: emit("AzureCloud")
if a[:2] == ["account","show"]: emit("user" if "user.type" in a else "sub")
if a[:2] == ["keyvault","show"]: emit("true" if "properties.enableRbacAuthorization" in a else scope.rsplit("/secrets/",1)[0])
if a[:2] == ["account","get-access-token"]: emit("test."+base64.urlsafe_b64encode(json.dumps({"oid":user}).encode()).decode()+".test")
if a[:2]==["aks","get-credentials"]: Path(a[a.index("-f")+1]).touch(); sys.exit()
if a[:3]==["keyvault","secret","list-versions"]: emit("0")
if a[0] == "rest":
    method,url=a[a.index("--method")+1],a[a.index("--url")+1]
    assert url.startswith("https://management.azure.com"+scope+"/providers/Microsoft.Authorization/roleAssignments")
    if method=="get":
        rows=[]
        if os.environ["EXISTS"]=="1" or (home/"grant").exists():
            rows=[{"id":(home/"grant").read_text() if (home/"grant").exists() else "existing",
                   "properties":{"scope":scope,"principalId":user,"roleDefinitionId":role}}]
        emit(json.dumps({"value":rows}))
    ident=url.split("management.azure.com")[1].split("?")[0]
    if method=="put":
        assert json.loads(a[a.index("--body")+1])["properties"]["roleDefinitionId"]==role
        (home/"grant").write_text(ident); record("grant"); sys.exit()
    if method=="delete":
        assert (home/"grant").read_text()==ident
        (home/"grant").unlink(); record("revoke"); sys.exit()
raise SystemExit("unexpected fake operation")
"""


class BootstrapTests(unittest.TestCase):
    def test_scoped_cleanup_even_when_enrollment_fails(self):
        for result, exists, flags, session in (
                (0, False, [], {}), (1, False, [], {}), (0, True, [], {}),
                (0, False, ["--trusted-ssh"], {"SSH_CONNECTION": "fixture"}),
                (2, False, [], {"SSH_TTY": "/dev/pts/fixture"}),
                (2, False, ["--trusted-ssh"], {"SSH_CONNECTION": "fixture", "GITLAB_CI": "true"})):
            with self.subTest(result=result, exists=exists, flags=flags, session=session), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                tools = root / "tools"
                tools.mkdir()
                for name in ("bash", "jq", "dirname", "mktemp", "rmdir", "rm", "sleep"):
                    (tools / name).symlink_to(shutil.which(name))
                for name in ("az", "kubectl", "kubelogin", "python3"):
                    stub = tools / name
                    stub.write_text(f"#!{sys.executable}\n" + STUB)
                    stub.chmod(0o700)
                cmd = shlex.join(["bash", str(ROOT / "enroll-aks.sh"), *flags, "sub", "group", "cluster", "vault", "client", "Reviewer"])
                proc = subprocess.run([shutil.which("script"), "-eqc", cmd, "/dev/null"], input=b"grant\n",
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20,
                                      env={"PATH": str(tools), "HOME": d, "TMPDIR": d, "SHELL": shutil.which("bash"),
                                           "FAIL": str(int(result == 1)), "EXISTS": str(int(exists)),
                                           "EARLY_DENIAL": "1" if result == 2 else "", **session})
                self.assertEqual(proc.returncode, result, proc.stdout.decode())
                if result == 2:
                    self.assertFalse((root / "calls").exists())
                else:
                    self.assertEqual((root / "calls").read_text().splitlines(),
                                     ["enroll"] if exists else ["grant", "enroll", "revoke"])
                self.assertFalse((root / "grant").exists())
