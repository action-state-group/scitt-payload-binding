# SPDX-License-Identifier: BSD-3-Clause
"""Installed-package checks for the cpb-check built-in vector suite."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

_LIB_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = _LIB_ROOT.parent
_SOURCE_VECTORS = _REPO_ROOT / "vectors" / "cpb-check"
_PACKAGED_VECTORS = _LIB_ROOT / "cpb" / "_vectors" / "cpb-check"


def test_packaged_self_test_vectors_match_the_canonical_copies() -> None:
    """The installable copies cannot silently drift from vectors/cpb-check."""
    source = {
        path.relative_to(_SOURCE_VECTORS): path.read_bytes()
        for path in _SOURCE_VECTORS.rglob("*.json")
    }
    packaged = {
        path.relative_to(_PACKAGED_VECTORS): path.read_bytes()
        for path in _PACKAGED_VECTORS.rglob("*.json")
    }
    assert packaged == source


def test_noneditable_install_can_run_self_test_outside_checkout(tmp_path: Path) -> None:
    """Regression: ``pip install ./lib`` used to look for ``../../vectors``.

    Install to an isolated target (a regular wheel install, not editable), run
    from a directory outside the checkout, and require all packaged vectors to
    execute. This reproduces the user-facing command without network access.
    """
    target = tmp_path / "site"
    install = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--no-build-isolation",
            "--target",
            str(target),
            str(_LIB_ROOT),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert install.returncode == 0, install.stdout + install.stderr

    env = os.environ.copy()
    env["PYTHONPATH"] = str(target)
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    run = subprocess.run(
        [sys.executable, "-m", "cpb._cli", "--self-test"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    n = len(list(_SOURCE_VECTORS.rglob("*.json")))
    assert f"{n}/{n} passed, 0 failed, 0 skipped" in run.stdout


def test_source_package_carries_both_licence_texts(tmp_path: Path) -> None:
    """The source package ships both licence texts, the wheel BSD-3-Clause only."""
    # Build a copy: an egg-info left in the checkout can add files to the package.
    lib = tmp_path / "lib"
    shutil.copytree(
        _LIB_ROOT,
        lib,
        symlinks=True,
        ignore=shutil.ignore_patterns("*.egg-info", "build", "dist", "__pycache__", ".*"),
    )
    texts = {}
    for name in ("LICENSE", "LICENSE-APACHE"):
        shutil.copy(_REPO_ROOT / name, tmp_path / name)
        texts[name] = (_REPO_ROOT / name).read_bytes()

    def build(kind: str, source: Path) -> Path:
        out = tmp_path / kind
        out.mkdir()
        run = subprocess.run(
            [
                sys.executable,
                "-c",
                f"import sys, setuptools.build_meta as b; b.build_{kind}(sys.argv[1])",
                str(out),
            ],
            cwd=source,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert run.returncode == 0, run.stdout + run.stderr
        (built,) = out.iterdir()
        return built

    with tarfile.open(build("sdist", lib)) as sdist:
        shipped = {}
        for member in sdist.getmembers():
            path = member.name.partition("/")[2]
            if path.startswith("LICENSE"):
                # A link would point outside the package.
                assert member.isfile(), path
                shipped[path] = sdist.extractfile(member).read()
            elif member.isfile():
                target = tmp_path / "unpacked" / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(sdist.extractfile(member).read())
    assert shipped == texts

    # Installers build the wheel from the source package, so build it from there.
    for name, text in shipped.items():
        (tmp_path / "unpacked" / name).write_bytes(text)
    with zipfile.ZipFile(build("wheel", tmp_path / "unpacked")) as wheel:
        licences = [n for n in wheel.namelist() if "LICENSE" in n]
        assert [wheel.read(n) for n in licences] == [texts["LICENSE"]], licences
