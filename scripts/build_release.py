#!/usr/bin/env python3
"""Build the distributable zip from the committed tree.

The zip is what a user downloads: the program, the packaging (launcher, desktop
entry, icon), both installers and INSTALL.txt at the top level. It is built from
`git archive HEAD`, so the archive can only ever contain committed code — a
dirty worktree cannot leak half-finished work into a release.

    python3 scripts/build_release.py             # → dist/scryvane-<version>.zip
    python3 scripts/build_release.py --verify    # also extract + self-check
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"

#: files copied in on top of the committed tree (they are committed too, but
#: these three must also exist at the archive root for a one-step install)
ROOT_FILES = ("install.sh", "install.fish", "INSTALL.txt")

#: never ship these, even if they are somehow tracked
EXCLUDE_DIRS = {".git", "__pycache__", "dist", "reports", "rounds", "logs"}
EXCLUDE_SUFFIX = {".pyc", ".jsonl", ".log"}


def version() -> str:
    text = (ROOT / "scryvane" / "core" / "__init__.py").read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.startswith("__version__"):
            return line.split("=", 1)[1].strip().strip('"\'')
    return "0"


def _git_archive(dest: Path) -> list[str]:
    """`git archive` of HEAD → zip, returned as the tracked file list."""
    out = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "--format=zip",
         f"--prefix=Scryvane/", "-o", str(dest), "HEAD"],
        capture_output=True, text=True, check=False,
    )
    if out.returncode != 0:
        raise SystemExit(f"git archive failed: {out.stderr.strip()}")
    names = subprocess.run(
        ["git", "-C", str(ROOT), "ls-tree", "-r", "--name-only", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    return names


def build() -> Path:
    ver = version()
    DIST.mkdir(exist_ok=True)
    target = DIST / f"scryvane-{ver}.zip"

    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp) / "scryvane.zip"
        names = _git_archive(staged)

        with zipfile.ZipFile(staged) as src, \
                zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as out:
            for info in src.infolist():
                if info.is_dir():            # directories are implied by paths
                    continue
                rel = info.filename.split("/", 1)[-1]
                if not rel:
                    continue
                parts = rel.split("/")
                if any(p in EXCLUDE_DIRS for p in parts):
                    continue
                if any(rel.endswith(sfx) for sfx in EXCLUDE_SUFFIX):
                    continue
                data = src.read(info.filename)
                # keep the executable bit for anything that had it in git
                mode = 0o755 if rel in ("install.sh", "install.fish",
                                        "scripts/setup-autopush.fish",
                                        "packaging/scryvane",
                                        "packaging/install.sh",
                                        "packaging/install.fish") else 0o644
                zinfo = zipfile.ZipInfo("Scryvane/" + rel,
                                        date_time=info.date_time)
                zinfo.external_attr = (mode & 0xFFFF) << 16
                zinfo.compress_type = zipfile.ZIP_DEFLATED
                out.writestr(zinfo, data)

            # installers + quickstart at the archive root
            shipped = {i.filename.split("/", 1)[-1]
                       for i in src.infolist()}
            for extra in ROOT_FILES:
                if extra in shipped:        # already in the committed tree
                    continue
                path = ROOT / extra
                if not path.exists():          # installers live in packaging/
                    path = ROOT / "packaging" / extra
                if not path.exists():
                    raise SystemExit(f"missing {extra} (repo root or packaging/)")
                data = path.read_bytes()
                zinfo = zipfile.ZipInfo("Scryvane/" + extra,
                                        date_time=time_tuple(path))
                zinfo.external_attr = (0o755 if extra.endswith(("sh", "fish"))
                                       else 0o644) << 16
                zinfo.compress_type = zipfile.ZIP_DEFLATED
                out.writestr(zinfo, data)

    size = target.stat().st_size
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    print(f"built {target.relative_to(ROOT)}  ({size/1024/1024:.1f} MB)")
    print(f"sha256 {digest}")
    print(f"files  {len(names)} tracked + {len(ROOT_FILES)} root files")
    return target


def time_tuple(path: Path) -> tuple[int, int, int, int, int, int]:
    import time

    return time.localtime(max(path.stat().st_mtime, 315532800))[:6]


def verify(zip_path: Path) -> int:
    """Extract the archive somewhere clean and prove it runs."""
    problems = 0
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "Scryvane"
        with zipfile.ZipFile(zip_path) as zf:
            bad = zf.testzip()
            if bad:
                print(f"FAIL corrupt member: {bad}")
                problems += 1
            zf.extractall(tmp)
        if not (dest / "scryvane" / "core" / "server.py").is_file():
            print("FAIL extracted tree has no program")
            problems += 1
        for required in ("install.sh", "install.fish", "INSTALL.txt",
                         "packaging/scryvane", "packaging/scryvane.desktop",
                         "packaging/scryvane.svg", "README.md"):
            if not (dest / required).exists():
                print(f"FAIL missing {required}")
                problems += 1
        # the program must start from the extracted copy, with a fake HOME
        env = dict(os.environ)
        env["PYTHONPATH"] = str(dest)
        env["SCRYVANE_AUTO_UPDATE"] = "0"
        proc = subprocess.run(
            [sys.executable, "-c",
             "import scryvane.core.server as s, scryvane.core.updater as u;"
             "print('import-ok', s.__version__ if hasattr(s,'__version__') else '')"],
            cwd=str(dest), env=env, capture_output=True, text=True, timeout=120,
        )
        if proc.returncode != 0:
            print(f"FAIL program does not import from the archive: {proc.stderr[-400:]}")
            problems += 1
        suite = subprocess.run(
            [sys.executable, "-m", "unittest", "discover",
             "-s", "scryvane/tests", "-t", "."],
            cwd=str(dest), env=env, capture_output=True, text=True, timeout=1800,
        )
        tail = (suite.stdout + suite.stderr).strip().splitlines()[-3:]
        print("suite:", " / ".join(tail))
        if suite.returncode != 0:
            print("FAIL the archived tree does not pass its own test suite")
            problems += 1
        print("verify:", "OK" if problems == 0 else f"{problems} problem(s)")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    zip_path = build()
    return verify(zip_path) if args.verify else 0


if __name__ == "__main__":
    raise SystemExit(main())
