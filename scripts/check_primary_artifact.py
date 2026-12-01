"""Build the primary fragment using the unchanged component builder."""
import hashlib
import json
import os
import platform
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

SOURCE = "604ca28148e388bacc1cb00cd7fd34eb667b41db"
TREE = "93d973639bc43789a90728d9c7d8f4428657104b"
TARGET = "macos-arm64"
MIB = 2 ** 20


def need(v, name):
    if not v:
        raise ValueError(name)


def out(*argv):
    return subprocess.check_output(argv, timeout=30, text=True).strip()


def h(b):
    return hashlib.sha256(b).hexdigest()


def main():
    root = Path.cwd()
    product = root / "product"
    def verify():
        need(out("git", "-C", str(product), "rev-parse", "HEAD") == SOURCE and
             out("git", "-C", str(product), "rev-parse", "HEAD^{tree}") == TREE and
             not out("git", "-C", str(product), "status", "--porcelain"), "product source")
    verify()
    need(out("git", "-C", str(root / "control"), "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "control source")
    need(platform.system() == "Darwin" and platform.machine() == "arm64" and
         os.environ["RUNNER_ARCH"] == "ARM64" and "host: aarch64-apple-darwin" in out("rustc", "-vV").splitlines()
         and out("rustc", "--version").startswith("rustc 1.98.0 ") and
         out("cargo", "--version").startswith("cargo 1.98.0 "), "native identity")
    scratch = Path(os.environ["RUNNER_TEMP"])
    need(shutil.disk_usage(scratch).free >= 9 * 1024**3, "minimum initial scratch")
    with tempfile.TemporaryDirectory(dir=scratch) as td:
        w = Path(td)
        dest = w / "fragment"
        env = os.environ.copy()
        env["IICP_PRE1_REQUIRED_STEP_PATH"] = str(w / "steps.json")
        subprocess.run([sys.executable, "-B", str(product / "scripts/build_pre1_candidate_artifacts.py"),
                        "--output", str(dest), "--target", TARGET], env=env, check=True, cwd=product)
        verify()
        frag = dest / "artifact-fragment.json"
        need(frag.is_file() and not frag.is_symlink() and frag.stat().st_size <= 32768, "fragment size")
        f = json.loads(frag.read_bytes())
        need(f["component"] == "management" and f["source_commit"] == SOURCE and f["build_target"] == TARGET and
             f["source_version"] == "0.11.0" and f["non_authorizing"] is True, "fragment source")
        expected = {'iicp-management-0.11.0-macos-arm64.tar.gz': ('binary', 'macos-arm64'), 'iicp-management-core-0.11.0.crate': ('crate', 'any'), 'iicp-management-0.11.0-release-manifest.json': ('release-manifest', 'any')}
        need(set(p.name for p in dest.iterdir()) == set(expected) | {frag.name} and
             len(f["artifacts"]) == len(expected), "complete primary inventory")
        for a in f["artifacts"]:
            k = a["name"]
            need(k in expected and (a["kind"], a["target"]) == expected[k], "artifact type")
            p = dest / k
            need(p.is_file() and not p.is_symlink() and 0 < p.stat().st_size <= 16*MIB and
                 p.stat().st_size == a["size_bytes"] and "sha256:"+h(p.read_bytes()) == a["sha256"], "bytes")
        need({a["name"] for a in f["artifacts"]} == set(expected), "duplicate rows")
        manifest = json.loads((dest / 'iicp-management-0.11.0-release-manifest.json').read_bytes())
        names = {"iicp-management", "iicp-management-conformance", "iicp-management-controller"}
        need(manifest["source_commit"] == SOURCE and manifest["version"] == "0.11.0" and
             set(manifest["binaries"]) == names and manifest["non_authorizing"] is True and
             manifest["publication_authorized"] is False and manifest["deployment_authorized"] is False, "manifest")
        seen = set()
        total = 0
        with tarfile.open(dest / "iicp-management-0.11.0-macos-arm64.tar.gz", "r:gz") as t:
            for m in t:
                need(m.isreg() and m.name in names - seen and m.mode & 0o111 and 32 <= m.size <= 96*MIB-total, "binary member")
                data = t.extractfile(m).read()
                need(struct.unpack_from("<IIII", data)[:2] == (0xfeedfacf, 0x0100000c) and
                     struct.unpack_from("<I", data, 12)[0] == 2, "thin Mach-O ARM64 executable")
                total += len(data); seen.add(m.name)
                if m.name == "iicp-management":
                    cli = w / m.name
                    cli.write_bytes(data); cli.chmod(0o700)
        need(seen == names and subprocess.check_output([str(cli), "--version"], timeout=30) == b"iicp-management 0.11.0\n", "binary identity")
        steps = json.loads((w / "steps.json").read_bytes())
        need(steps["source_commit"] == SOURCE and steps["target"] == TARGET and
             [(r["id"], r["status"], r["exit_code"]) for r in steps["steps"]] ==
             [(s, "PASS", 0) for s in ("locked-tests", "release-build", "package-vendor", "online-install", "offline-install", "publish-fragment")], "gates")
        stage = root / "primary-output"
        stage.mkdir()
        for p in dest.iterdir():
            shutil.copyfile(p, stage / p.name)
        shutil.copyfile(w / "steps.json", stage / "steps.json")
        (stage / "producer.json").write_text(json.dumps({"product": SOURCE, "tree": TREE, "target": TARGET,
             "workflow": os.environ["GITHUB_SHA"], "run": os.environ["GITHUB_RUN_ID"], "job": os.environ["GITHUB_JOB"],
             "non_authorizing": True}, sort_keys=True) + chr(10))
        need(sum(p.stat().st_size for p in stage.iterdir()) < 17*MIB-65536, "upload envelope")


if __name__ == "__main__":
    main()
