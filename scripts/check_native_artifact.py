"""Run the selected native builder; export only its checked, public evidence."""
import hashlib
import io
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

SOURCE = "604ca28148e388bacc1cb00cd7fd34eb667b41db"
TREE = "93d973639bc43789a90728d9c7d8f4428657104b"
LOCK = "6e1738b1181e51c39b6c2066c9d8860ca81ec1b9bbefd93d6340e774f7364cec"
STEPS = "locked-tests release-build package-vendor online-install offline-install publish-fragment".split()
BINS = ("iicp-management", "iicp-management-controller", "iicp-management-conformance")
MIB = 1024**2


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def output(*cmd):
    return subprocess.check_output(cmd, text=True, timeout=30).strip()


def main():
    root = Path.cwd()
    product = root / "product"
    target = os.environ["PRODUCER_TARGET"]
    windows = target == "windows-x86_64"
    native = "x86_64-pc-windows-msvc" if windows else "x86_64-unknown-linux-gnu"
    require(target in {"windows-x86_64", "linux-x86_64"} and
            platform.system() == ("Windows" if windows else "Linux") and
            platform.machine().lower() in {"amd64", "x86_64"} and os.environ["RUNNER_ARCH"] == "X64" and
            ("host: " + native) in output("rustc", "-vV").splitlines() and
            output("rustc", "--version").startswith("rustc 1.98.0 ") and
            output("cargo", "--version").startswith("cargo 1.98.0 "), "native toolchain")

    def git(*args):
        return output("git", "-C", str(product), *args)

    def verify():
        require(git("rev-parse", "HEAD") == SOURCE and git("rev-parse", "HEAD^{tree}") == TREE and
                not git("status", "--porcelain") and digest((product / "Cargo.lock").read_bytes()) == LOCK,
                "selected source")

    verify()
    require(output("git", "-C", str(root / "control"), "rev-parse", "HEAD") == os.environ["GITHUB_SHA"],
            "workflow revision")
    scratch = Path(os.environ["RUNNER_TEMP"])
    require(shutil.disk_usage(scratch).free >= 9 * 1024**3, "scratch floor")
    with tempfile.TemporaryDirectory(prefix="mg-", dir=scratch) as temporary:
        work = Path(temporary)
        report = work / "steps.json"
        destination = work / "out"
        env = os.environ.copy()
        env["IICP_PRE1_REQUIRED_STEP_PATH"] = str(report)
        subprocess.run([sys.executable, "-B", str(product / "scripts/build_pre1_candidate_artifacts.py"),
                        "--output", str(destination), "--target", target], cwd=product, check=True, env=env)
        verify()
        archive = destination / f"iicp-management-0.11.0-{target}.tar.gz"
        fragment = destination / "artifact-fragment.json"
        require(set(destination.iterdir()) == {archive, fragment} and not archive.is_symlink() and
                0 < archive.stat().st_size <= 16*MIB and 0 < fragment.stat().st_size <= 32768 and
                0 < report.stat().st_size <= 32768, "bounded output")
        f = json.loads(fragment.read_bytes())
        artifact = f["artifacts"]
        require(f["source_commit"] == SOURCE and f["build_target"] == target and f["source_version"] == "0.11.0"
                and len(artifact) == 1 and artifact[0] == dict(kind="binary", target=target, name=archive.name,
                sha256="sha256:" + digest(archive.read_bytes()), size_bytes=archive.stat().st_size), "fragment")
        rows = json.loads(report.read_bytes())
        require(rows["source_commit"] == SOURCE and rows["target"] == target and
                [r["id"] for r in rows["steps"]] == STEPS and
                all(r["status"] == "PASS" and r["exit_code"] == 0 for r in rows["steps"]), "component gates")
        names = {name + (".exe" if windows else "") for name in BINS}
        hashes = {}
        total = 0
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                require(member.name in names and member.name not in hashes and member.isreg() and
                        64 <= member.size <= 96*MIB-total, "archive membership")
                data = tar.extractfile(member).read()
                total += len(data)
                if windows:
                    offset = struct.unpack_from("<I", data, 60)[0]
                    require(data[:2] == b"MZ" and data[offset:offset+6] == b"PE\0\0\x64\x86" and
                            data[offset+24:offset+26] == b"\x0b\x02", "PE x64")
                else:
                    require(data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b"\x3e\0" and
                            member.mode & 0o111, "ELF x64")
                hashes[member.name] = digest(data)
                if member.name == "iicp-management" + (".exe" if windows else ""):
                    cli = work / member.name
                    cli.write_bytes(data)
                    cli.chmod(0o700)
        require(set(hashes) == names, "three executables")
        version = subprocess.check_output([str(cli), "--version"], timeout=30)
        require(version in {b"iicp-management 0.11.0\n", b"iicp-management 0.11.0\r\n"}, "runtime identity")
        stage = root / "native-output"
        stage.mkdir()
        for path in (report, archive, fragment):
            shutil.copyfile(path, stage / path.name)
        (stage / "producer.json").write_text(json.dumps(dict(source=SOURCE, tree=TREE, target=target,
            lock=LOCK, workflow=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
            job=os.environ["GITHUB_JOB"], rust_host=native, runner_arch=os.environ["RUNNER_ARCH"],
            members=hashes, version="iicp-management 0.11.0", non_authorizing=True), sort_keys=True) + "\n")
        require(sum(p.stat().st_size for p in stage.iterdir()) < 17*MIB-65536, "upload envelope")


if __name__ == "__main__":
    main()
