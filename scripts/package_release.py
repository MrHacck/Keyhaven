"""Create source and standalone Windows x64 archives from a committed source tree."""

import argparse
import base64
import csv
import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "3.14.11"
ARCHIVE = f"python-{VERSION}-embed-amd64.zip"
RUNTIME_URL = f"https://www.python.org/ftp/python/{VERSION}/{ARCHIVE}"
RUNTIME_SHA256 = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def assemble_runtime(work, cache):
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / ARCHIVE
    if not archive.is_file():
        with urllib.request.urlopen(RUNTIME_URL, timeout=60) as response, archive.open("xb") as output:
            shutil.copyfileobj(response, output)
    if file_digest(archive) != RUNTIME_SHA256:
        raise ValueError("Windows runtime checksum does not match the published Python release.")
    runtime = work / "runtime"
    with ZipFile(archive) as package:
        package.extractall(runtime)
    # Isolated Windows Python needs explicit paths to the project and its packages.
    (runtime / "python314._pth").write_bytes(
        b"python314.zip\r\n.\r\nLib/site-packages\r\n..\r\nimport site\r\n"
    )
    # pip evaluates environment markers on the build host, including on a cross-platform download.
    lock = (ROOT / "requirements.txt").read_text().replace(" ; sys_platform == 'win32'", "")
    lock = lock.replace(" ; implementation_name != 'PyPy'", "")
    requirements = work / "windows-requirements.txt"
    requirements.write_text(lock)
    wheels = work / "wheels"
    command = [
        sys.executable,
        "-m",
        "pip",
        "download",
        "--disable-pip-version-check",
        "--require-hashes",
        "--platform",
        "win_amd64",
        "--python-version",
        "3.14",
        "--implementation",
        "cp",
        "--only-binary=:all:",
        "--dest",
        str(wheels),
        "-r",
        str(requirements),
    ]
    if (cache / "wheels").is_dir():
        command += ["--find-links", str(cache / "wheels")]
    subprocess.run(command, check=True)
    site = runtime / "Lib" / "site-packages"
    for wheel in sorted(wheels.glob("*.whl")):
        with ZipFile(wheel) as package:
            names = package.namelist()
            if any(
                ".data/" in name or name.startswith("/") or ".." in Path(name).parts for name in names
            ):
                raise ValueError(f"Review wheel installation layout for {wheel.name}")
            record = next(name for name in names if name.endswith(".dist-info/RECORD"))
            for name, checksum, _ in csv.reader(io.StringIO(package.read(record).decode())):
                if checksum:
                    actual = (
                        base64.urlsafe_b64encode(hashlib.sha256(package.read(name)).digest())
                        .decode()
                        .rstrip("=")
                    )
                    if checksum != "sha256=" + actual:
                        raise ValueError(f"Wheel RECORD mismatch in {wheel.name}")
            package.extractall(site)
        if not (cache / "wheels" / wheel.name).exists():
            (cache / "wheels").mkdir(exist_ok=True)
            shutil.copy2(wheel, cache / "wheels" / wheel.name)
    return runtime


def write_archive(path, source, runtime=None):
    with ZipFile(path, "w", compression=ZIP_DEFLATED, compresslevel=7) as archive:
        for name in source:
            archive.write(ROOT / name, "Keyhaven/" + name)
        if runtime:
            for file in sorted(runtime.rglob("*")):
                if file.is_file():
                    archive.write(file, "Keyhaven/runtime/" + file.relative_to(runtime).as_posix())
    with ZipFile(path) as archive:
        wrong = archive.testzip()
        if wrong:
            raise ValueError(f"Archive integrity check failed for {wrong}")
    print(f"{path.name}  {path.stat().st_size:,} bytes  SHA256 {file_digest(path)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument(
        "--cache", type=Path, help="Optional cache for the verified runtime and downloaded wheels"
    )
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    result = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    tracked = sorted(name for name in result.decode().split("\0") if name)
    if not tracked or "manage.py" not in tracked:
        raise ValueError("Package a Git checkout with the project sources tracked.")
    if subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=ROOT).returncode:
        raise ValueError("Commit tracked source changes before building the release.")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        runtime = assemble_runtime(work, args.cache or work / "cache")
        write_archive(args.output / "Keyhaven-Source.zip", tracked)
        write_archive(args.output / "Keyhaven-Windows-x64.zip", tracked, runtime)


if __name__ == "__main__":
    main()
