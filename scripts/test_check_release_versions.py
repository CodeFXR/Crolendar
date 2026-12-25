#!/usr/bin/env python3
"""Unit tests for scripts/check_release_versions.py."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_release_versions as crv


def write_valid_fixture(root: pathlib.Path, ver: str = "0.2.0") -> None:
    (root / "internal/sshinit").mkdir(parents=True, exist_ok=True)
    (root / "site/download").mkdir(parents=True, exist_ok=True)
    (root / "site/docs").mkdir(parents=True, exist_ok=True)
    (root / "docs").mkdir(parents=True, exist_ok=True)

    (root / "internal/sshinit/sshinit.go").write_text(
        f'package sshinit\nconst defaultReleaseVersion = "{ver}"\n',
        encoding="utf-8",
    )
    (root / "internal/sshinit/sshinit_test.go").write_text(
        f'package sshinit\n// crolendar-core_{ver}_linux_arm64.tar.gz\n',
        encoding="utf-8",
    )
    links = [
        f'<a href="https://github.com/CodeFXR/Crolendar/releases/download/v{ver}/{asset}">{asset}</a>'
        for asset in sorted(crv.expected_package_assets(ver))
    ]
    links.append(
        f'<a href="https://github.com/CodeFXR/Crolendar/releases/download/v{ver}/checksums.txt">checksums</a>'
    )
    links.append(
        f'<a href="https://github.com/CodeFXR/Crolendar/releases/download/v{ver}/checksums.txt.sigstore.json">sigstore</a>'
    )
    (root / "site/download/index.html").write_text("\n".join(links) + "\n", encoding="utf-8")

    install_doc = (
        f"VERSION={ver}\n"
        f"https://github.com/CodeFXR/Crolendar/releases/download/v{ver}/crolendar_{ver}_linux_amd64.tar.gz\n"
        f"go install github.com/CodeFXR/Crolendar/cmd/crolendar@v{ver}\n"
        f"Version-v{ver}-blue\n"
    )
    (root / "README.md").write_text(install_doc, encoding="utf-8")
    (root / "docs/REFERENCE.md").write_text(install_doc, encoding="utf-8")
    (root / "site/docs/index.html").write_text(install_doc, encoding="utf-8")
    major, minor, _ = ver.split(".")
    (root / "docs/SECURITY.md").write_text(
        f"| `v{major}.{minor}.x` | Supported |\n", encoding="utf-8"
    )


class TestCheckReleaseVersions(unittest.TestCase):
    def test_valid_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_fixture(root, "0.2.0")
            ver, errors = crv.run_checks(root, env={})
            self.assertEqual(ver, "0.2.0")
            self.assertEqual(errors, [])

    def test_duplicate_arch_swap_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_fixture(root, "0.2.0")
            dl = root / "site/download/index.html"
            text = dl.read_text(encoding="utf-8")
            # Swap one arm64 asset to duplicate its amd64 counterpart (still 30 links total!).
            swapped = text.replace(
                "crolendar_0.2.0_linux_arm64.deb",
                "crolendar_0.2.0_linux_amd64.deb",
                1,
            )
            dl.write_text(swapped, encoding="utf-8")
            _, errors = crv.run_checks(root, env={})
            joined = "\n".join(errors)
            self.assertIn("duplicate package", joined)
            self.assertIn("missing expected package", joined)
            self.assertIn("crolendar_0.2.0_linux_arm64.deb", joined)

    def test_http_and_lowercase_download_links_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_fixture(root, "0.2.0")
            dl = root / "site/download/index.html"
            text = dl.read_text(encoding="utf-8")
            # Downgrade one link to lowercase http:// with a stale tag version.
            bad = text.replace(
                "https://github.com/CodeFXR/Crolendar/releases/download/v0.2.0/crolendar_0.2.0_linux_amd64.tar.gz",
                "http://github.com/codefxr/crolendar/releases/download/v0.1.0/crolendar_0.2.0_linux_amd64.tar.gz",
                1,
            )
            dl.write_text(bad, encoding="utf-8")
            _, errors = crv.run_checks(root, env={})
            joined = "\n".join(errors)
            self.assertIn("insecure non-HTTPS", joined)
            self.assertIn("v0.1.0/", joined)

    def test_latest_download_path_rejected_case_insensitively(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_fixture(root, "0.2.0")
            dl = root / "site/download/index.html"
            dl.write_text(
                dl.read_text(encoding="utf-8")
                + '<a href="https://github.com/codefxr/crolendar/Releases/Latest/Download/checksums.txt">latest</a>\n',
                encoding="utf-8",
            )
            _, errors = crv.run_checks(root, env={})
            self.assertTrue(any("/releases/latest/download/" in e for e in errors), errors)

    def test_ftp_protocol_relative_and_duplicate_checksums_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_fixture(root, "0.2.0")
            dl = root / "site/download/index.html"
            text = dl.read_text(encoding="utf-8")
            bad = text.replace(
                "https://github.com/CodeFXR/Crolendar/releases/download/v0.2.0/crolendar_0.2.0_linux_amd64.apk",
                "ftp://github.com/CodeFXR/Crolendar/releases/download/v0.2.0/crolendar_0.2.0_linux_amd64.apk",
                1,
            ).replace(
                "https://github.com/CodeFXR/Crolendar/releases/download/v0.2.0/crolendar_0.2.0_linux_arm64.apk",
                "//github.com/CodeFXR/Crolendar/releases/download/v0.2.0/crolendar_0.2.0_linux_arm64.apk",
                1,
            )
            bad += '<a href="https://github.com/CodeFXR/Crolendar/releases/download/v0.2.0/checksums.txt">dup</a>\n'
            dl.write_text(bad, encoding="utf-8")
            _, errors = crv.run_checks(root, env={})
            joined = "\n".join(errors)
            self.assertIn("ftp://", joined)
            self.assertIn("//...", joined)
            self.assertIn("duplicate checksums.txt", joined)

    def test_git_tag_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_fixture(root, "0.2.0")
            _, errors = crv.run_checks(
                root, env={"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": "v0.3.0"}
            )
            self.assertTrue(any("does not match defaultReleaseVersion" in e for e in errors), errors)

    def test_v040_requires_six_freebsd_tarballs(self) -> None:
        self.assertEqual(len(crv.expected_package_assets("0.3.0")), 30)
        self.assertEqual(len(crv.expected_package_assets("0.4.0")), 36)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_fixture(root, "0.4.0")
            ver, errors = crv.run_checks(root, env={})
            self.assertEqual(ver, "0.4.0")
            self.assertEqual(errors, [])

            # Dropping one FreeBSD tarball must fail cleanly.
            dl = root / "site/download/index.html"
            lines = [
                ln for ln in dl.read_text(encoding="utf-8").splitlines()
                if "crolendar-core_0.4.0_freebsd_arm64.tar.gz" not in ln
            ]
            dl.write_text("\n".join(lines) + "\n", encoding="utf-8")
            _, errors = crv.run_checks(root, env={})
            joined = "\n".join(errors)
            self.assertIn("crolendar-core_0.4.0_freebsd_arm64.tar.gz", joined)
            self.assertIn("missing expected package", joined)


if __name__ == "__main__":
    unittest.main()
