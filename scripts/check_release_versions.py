#!/usr/bin/env python3
"""Verify release version consistency across code, download page, docs, and tags.

Single source of truth: defaultReleaseVersion in internal/sshinit/sshinit.go.
Fails if:
  - site/download/index.html mixes /releases/latest/download/ with pinned packages
  - Any GitHub release URL on site/download/index.html uses http:// instead of https://
  - Any package, checksums.txt, or Cosign bundle URL on site/download/index.html
    drifts from defaultReleaseVersion (matched case-insensitively)
  - The 30 package assets on site/download/index.html do not match the exact
    expected set ({crolendar,crolendar-core,crolendar-inbox} x {amd64,arm64} x
    {tar.gz,deb,rpm,pkg.tar.zst,apk}) — catches duplicate-arch or format swaps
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

EXPECTED_BINARIES = ("crolendar", "crolendar-core", "crolendar-inbox")
EXPECTED_ARCHES = ("amd64", "arm64")
EXPECTED_FORMATS = ("tar.gz", "deb", "rpm", "pkg.tar.zst", "apk")
FREEBSD_MIN_VERSION = (0, 4, 0)


def parse_semver(ver: str) -> tuple[int, int, int]:
    m = SEMVER_RE.match(ver)
    if not m:
        raise ValueError(f"invalid semver {ver!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def expected_package_assets(ver: str) -> set[str]:
    assets = {
        f"{binary}_{ver}_linux_{arch}.{ext}"
        for binary in EXPECTED_BINARIES
        for arch in EXPECTED_ARCHES
        for ext in EXPECTED_FORMATS
    }
    if parse_semver(ver) >= FREEBSD_MIN_VERSION:
        assets.update(
            f"{binary}_{ver}_freebsd_{arch}.tar.gz"
            for binary in EXPECTED_BINARIES
            for arch in EXPECTED_ARCHES
        )
    return assets


def read_default_release_version(root: pathlib.Path = ROOT) -> str:
    path = root / "internal/sshinit/sshinit.go"
    text = path.read_text(encoding="utf-8")
    m = re.search(r'defaultReleaseVersion\s*=\s*"(\d+\.\d+\.\d+)"', text)
    if not m:
        raise RuntimeError(f"could not find defaultReleaseVersion in {path}")
    return m.group(1)


def check_download_page(ver: str, errors: list[str], root: pathlib.Path = ROOT) -> None:
    path = root / "site/download/index.html"
    text = path.read_text(encoding="utf-8")

    if re.search(r"/releases/latest/download/", text, re.IGNORECASE):
        errors.append(
            "site/download/index.html: uses /releases/latest/download/ instead of "
            f"pinned /releases/download/v{ver}/ (causes sha256sum skew on release)"
        )

    url_re = re.compile(
        r"(?:([a-zA-Z][a-zA-Z0-9+.-]*):)?//github\.com/codefxr/crolendar/releases/download/v(\d+\.\d+\.\d+)/([^\s\"'<>]+)",
        re.IGNORECASE,
    )
    matches = url_re.findall(text)
    if not matches:
        errors.append("site/download/index.html: no GitHub release download URLs found")
        return

    found_pkgs: list[str] = []
    checksums_count = 0
    sigstore_count = 0
    for scheme, tag_ver, asset in matches:
        if scheme.lower() != "https":
            shown_scheme = f"{scheme}://" if scheme else "//"
            errors.append(
                f"site/download/index.html: insecure non-HTTPS download URL ({shown_scheme}.../{asset})"
            )
        if tag_ver != ver:
            errors.append(
                f"site/download/index.html: URL tag v{tag_ver}/{asset} != v{ver}"
            )
        if asset == "checksums.txt":
            checksums_count += 1
        elif asset == "checksums.txt.sigstore.json":
            sigstore_count += 1
        else:
            found_pkgs.append(asset)
            asset_m = re.search(r"_(\d+\.\d+\.\d+)_(?:linux|freebsd)_", asset)
            if not asset_m:
                errors.append(
                    f"site/download/index.html: unexpected package asset filename {asset}"
                )
            elif asset_m.group(1) != ver:
                errors.append(
                    f"site/download/index.html: package filename {asset} != {ver}"
                )

    expected_pkgs = expected_package_assets(ver)
    seen_pkgs: set[str] = set()
    dup_pkgs: list[str] = []
    for asset in found_pkgs:
        if asset in seen_pkgs:
            dup_pkgs.append(asset)
        seen_pkgs.add(asset)
    if dup_pkgs:
        errors.append(
            f"site/download/index.html: duplicate package download URL(s): {', '.join(sorted(set(dup_pkgs)))}"
        )
    missing_pkgs = sorted(expected_pkgs - seen_pkgs)
    extra_pkgs = sorted(seen_pkgs - expected_pkgs)
    if missing_pkgs:
        errors.append(
            f"site/download/index.html: missing expected package asset(s): {', '.join(missing_pkgs)}"
        )
    if extra_pkgs:
        errors.append(
            f"site/download/index.html: unexpected extra package asset(s): {', '.join(extra_pkgs)}"
        )
    if len(found_pkgs) != len(expected_pkgs):
        errors.append(
            f"site/download/index.html: expected {len(expected_pkgs)} package download URLs, found {len(found_pkgs)}"
        )
    if checksums_count == 0:
        errors.append(
            f"site/download/index.html: missing pinned v{ver}/checksums.txt link"
        )
    elif checksums_count > 1:
        errors.append(
            f"site/download/index.html: duplicate checksums.txt download URLs ({checksums_count})"
        )
    if sigstore_count == 0:
        errors.append(
            f"site/download/index.html: missing pinned v{ver}/checksums.txt.sigstore.json link"
        )
    elif sigstore_count > 1:
        errors.append(
            f"site/download/index.html: duplicate checksums.txt.sigstore.json download URLs ({sigstore_count})"
        )


def check_install_surface(rel_path: str, ver: str, errors: list[str], root: pathlib.Path = ROOT) -> None:
    path = root / rel_path
    text = path.read_text(encoding="utf-8")

    patterns = [
        ("release download URL", re.compile(r"releases/download/v(\d+\.\d+\.\d+)/", re.IGNORECASE)),
        ("package filename", re.compile(r"crolendar(?:-(?:core|inbox))?_(\d+\.\d+\.\d+)_(?:linux|freebsd)_", re.IGNORECASE)),
        ("VERSION assignment", re.compile(r"(?<![A-Z0-9_])VERSION=(\d+\.\d+\.\d+)\b")),
        ("go install pin", re.compile(r"cmd/crolendar@v(\d+\.\d+\.\d+)\b")),
        ("version badge", re.compile(r"Version-v(\d+\.\d+\.\d+)-")),
    ]
    non_https_re = re.compile(
        r"(?:([a-zA-Z][a-zA-Z0-9+.-]*):)?//github\.com/codefxr/crolendar/releases/download/",
        re.IGNORECASE,
    )
    for line_no, line in enumerate(text.splitlines(), 1):
        for scheme in non_https_re.findall(line):
            if scheme.lower() != "https":
                shown = f"{scheme}://" if scheme else "//"
                errors.append(
                    f"{rel_path}:{line_no}: insecure non-HTTPS release download URL ({shown})"
                )
    for label, pat in patterns:
        for line_no, line in enumerate(text.splitlines(), 1):
            for found in pat.findall(line):
                if found != ver:
                    errors.append(
                        f"{rel_path}:{line_no}: {label} has {found}, expected {ver}"
                    )


def check_security_md(ver: str, errors: list[str], root: pathlib.Path = ROOT) -> None:
    m = SEMVER_RE.match(ver)
    assert m is not None
    expected_line = f"`v{m.group(1)}.{m.group(2)}.x`"
    path = root / "docs/SECURITY.md"
    text = path.read_text(encoding="utf-8")
    if expected_line not in text:
        errors.append(
            f"docs/SECURITY.md: Supported Versions table missing {expected_line}"
        )


def check_sshinit_test(ver: str, errors: list[str], root: pathlib.Path = ROOT) -> None:
    path = root / "internal/sshinit/sshinit_test.go"
    text = path.read_text(encoding="utf-8")
    want = f"crolendar-core_{ver}_linux_arm64.tar.gz"
    if want not in text:
        errors.append(
            f"internal/sshinit/sshinit_test.go: missing fallback version assertion for {want}"
        )


def check_git_tag(ver: str, errors: list[str], env: dict[str, str] | None = None) -> None:
    environ = os.environ if env is None else env
    if environ.get("GITHUB_REF_TYPE") == "tag":
        ref_name = environ.get("GITHUB_REF_NAME", "").strip()
        if ref_name != f"v{ver}":
            errors.append(
                f"Git tag {ref_name!r} does not match defaultReleaseVersion v{ver} "
                "(update defaultReleaseVersion, site/download/index.html, and docs in one release-prep commit)"
            )


def run_checks(root: pathlib.Path = ROOT, env: dict[str, str] | None = None) -> tuple[str, list[str]]:
    ver = read_default_release_version(root)
    if not SEMVER_RE.match(ver):
        return ver, [f"invalid semver {ver!r}"]

    errors: list[str] = []
    check_download_page(ver, errors, root)
    for doc_path in ("README.md", "docs/REFERENCE.md", "site/docs/index.html"):
        check_install_surface(doc_path, ver, errors, root)
    check_security_md(ver, errors, root)
    check_sshinit_test(ver, errors, root)
    check_git_tag(ver, errors, env)
    return ver, errors


def main() -> int:
    ver, errors = run_checks()
    if errors:
        print(f"Release version skew detected (expected v{ver}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    pkg_count = len(expected_package_assets(ver))
    print(
        f"OK: release version v{ver} is consistent across sshinit.go, "
        f"site/download/index.html ({pkg_count} unique packages + checksums + Cosign), "
        "README.md, docs/REFERENCE.md, site/docs/index.html, and docs/SECURITY.md."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
