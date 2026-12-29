"""Exercise installed console command on synthetic fixture only."""
import json
from pathlib import Path
import subprocess
import tempfile


def run(args, code):
    result = subprocess.run(args, capture_output=True, text=True, timeout=15)
    if result.returncode != code:
        raise RuntimeError("unexpected installed command exit code")
    return result.stdout


assert run(["privatepathcheck", "--version"], 0).strip() == "0.1.0"
assert "--root" in run(["privatepathcheck", "--help"], 0)
with tempfile.TemporaryDirectory(prefix="ppc-install-") as tmp:
    root = Path(tmp).resolve()
    file = root / "synthetic"
    file.touch(mode=0o600)
    cmd = ["privatepathcheck", "--root", str(root), "--file", file.name, "--json"]
    assert json.loads(run(cmd, 0))["status"] == "pass"
    subprocess.run(["/bin/chmod", "+a", "everyone allow read", str(file)],
                   check=True, capture_output=True)
    file.chmod(0o600)
    report = json.loads(run(cmd, 1))
    assert report["findings"][0]["code"] == "file-acl-present"
    assert str(root) not in json.dumps(report)
    assert json.loads(run(cmd + ["--file", file.name], 2))["status"] == "incomplete"
print("Installed CLI smoke PASS: help/version plus exits 0/1/2 using synthetic metadata.")
