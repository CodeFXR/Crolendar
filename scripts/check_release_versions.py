#!/usr/bin/env python3
"""Verify release version consistency across code, download page, docs, and tags.

Single source of truth: defaultReleaseVersion in internal/sshinit/sshinit.go.
Fails if:
  - site/download/index.html mixes /releases/latest/download/ with pinned packages
  - Any package, checksums.txt, or Cosign bundle URL on site/download/index.html
    drifts from defaultReleaseVersion
  - Any install command, badge, or VERSION= assignment in README.md,
    docs/REFERENCE.md, or site/docs/index.html drifts from defaultReleaseVersion
  - docs/SECURITY.md Supported Versions minor line drifts from vX.Y.x
  - internal/sshinit/sshinit_test.go fallback assertion drifts
  - When running on a Git tag (GITHUB_REF_TYPE=tag), the tag name != vX.Y.Z
"""

from __future__ import annotations

import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def read_default_release_version() -> str:
    path = ROOT / "internal/sshinit/sshinit.go"
    text = path.read_text(encoding="utf-8")
    m = re.search(r'defaultReleaseVersion\s*=\s*"(\d+\.\d+\.\d+)"', text)
    if not m:
        raise RuntimeError(f"could not find defaultReleaseVersion in {path}")
    return m.group(1)


def check_download_page(ver: str, errors: list[str]) -> None:
    path = ROOT / "site/download/index.html"
    text = path.read_text(encoding="utf-8")

    if "/releases/latest/download/" in text:
        errors.append(
            "site/download/index.html: uses /releases/latest/download/ instead of "
            f"pinned /releases/download/v{ver}/ (causes sha256sum skew on release)"
        )

    url_re = re.compile(
        r"https://github\.com/CodeFXR/Crolendar/releases/download/v(\d+\.\d+\.\d+)/([^\s\"'<>]+)"
    )
    matches = url_re.findall(text)
    if not matches:
        errors.append("site/download/index.html: no GitHub release download URLs found")
        return

    pkg_count = 0
    saw_checksums = False
    saw_sigstore = False
    for tag_ver, asset in matches:
        if tag_ver != ver:
            errors.append(
                f"site/download/index.html: URL tag v{tag_ver}/{asset} != v{ver}"
            )
        if asset == "checksums.txt":
            saw_checksums = True
        elif asset == "checksums.txt.sigstore.json":
            saw_sigstore = True
        else:
            pkg_count += 1
            asset_m = re.search(r"_(\d+\.\d+\.\d+)_linux_", asset)
            if not asset_m:
                errors.append(
                    f"site/download/index.html: unexpected package asset filename {asset}"
                )
            elif asset_m.group(1) != ver:
                errors.append(
                    f"site/download/index.html: package filename {asset} != {ver}"
                )

    if pkg_count != 30:
        errors.append(
            f"site/download/index.html: expected 30 package download URLs, found {pkg_count}"
        )
    if not saw_checksums:
        errors.append(
            f"site/download/index.html: missing pinned v{ver}/checksums.txt link"
        )
    if not saw_sigstore:
        errors.append(
            f"site/download/index.html: missing pinned v{ver}/checksums.txt.sigstore.json link"
        )


def check_install_surface(rel_path: str, ver: str, errors: list[str]) -> None:
    path = ROOT / rel_path
    text = path.read_text(encoding="utf-8")

    patterns = [
        ("release download URL", re.compile(r"releases/download/v(\d+\.\d+\.\d+)/")),
        ("package filename", re.compile(r"crolendar(?:-(?:core|inbox))?_(\d+\.\d+\.\d+)_linux_")),
        ("VERSION assignment", re.compile(r"(?<![A-Z0-9_])VERSION=(\d+\.\d+\.\d+)\b")),
        ("go install pin", re.compile(r"cmd/crolendar@v(\d+\.\d+\.\d+)\b")),
        ("version badge", re.compile(r"Version-v(\d+\.\d+\.\d+)-")),
    ]
    for label, pat in patterns:
        for line_no, line in enumerate(text.splitlines(), 1):
            for found in pat.findall(line):
                if found != ver:
                    errors.append(
                        f"{rel_path}:{line_no}: {label} has {found}, expected {ver}"
                    )


def check_security_md(ver: str, errors: list[str]) -> None:
    m = SEMVER_RE.match(ver)
    assert m is not None
    expected_line = f"`v{m.group(1)}.{m.group(2)}.x`"
    path = ROOT / "docs/SECURITY.md"
    text = path.read_text(encoding="utf-8")
    if expected_line not in text:
        errors.append(
            f"docs/SECURITY.md: Supported Versions table missing {expected_line}"
        )


def check_sshinit_test(ver: str, errors: list[str]) -> None:
    path = ROOT / "internal/sshinit/sshinit_test.go"
    text = path.read_text(encoding="utf-8")
    want = f"crolendar-core_{ver}_linux_arm64.tar.gz"
    if want not in text:
        errors.append(
            f"internal/sshinit/sshinit_test.go: missing fallback version assertion for {want}"
        )


def check_git_tag(ver: str, errors: list[str]) -> None:
    if os.environ.get("GITHUB_REF_TYPE") == "tag":
        ref_name = os.environ.get("GITHUB_REF_NAME", "").strip()
        if ref_name != f"v{ver}":
            errors.append(
                f"Git tag {ref_name!r} does not match defaultReleaseVersion v{ver} "
                "(update defaultReleaseVersion, site/download/index.html, and docs in one release-prep commit)"
            )


def main() -> int:
    ver = read_default_release_version()
    if not SEMVER_RE.match(ver):
        print(f"check_release_versions: invalid semver {ver!r}", file=sys.stderr)
        return 1

    errors: list[str] = []
    check_download_page(ver, errors)
    for doc_path in ("README.md", "docs/REFERENCE.md", "site/docs/index.html"):
        check_install_surface(doc_path, ver, errors)
    check_security_md(ver, errors)
    check_sshinit_test(ver, errors)
    check_git_tag(ver, errors)

    if errors:
        print(f"Release version skew detected (expected v{ver}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: release version v{ver} is consistent across sshinit.go, "
        "site/download/index.html (30 packages + checksums + Cosign), "
        "README.md, docs/REFERENCE.md, site/docs/index.html, and docs/SECURITY.md."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
