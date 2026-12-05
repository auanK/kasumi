"""Contract checks for Windows MSI, CPack DEB/RPM, and Arch Linux packaging."""

from __future__ import annotations

import gzip
import hashlib
import io
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import build_arch_package  # noqa: E402


WIX_NS = "http://wixtoolset.org/schemas/v4/wxs"
EXPECTED_UPGRADE_CODE = "B9E7C4A2-8D13-4F6E-9A51-2C6D8E4F1B70"


def read_cmake_version() -> str:
    cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    match = re.search(
        r"(?im)^\s*project\(kasumi\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)",
        cmake,
    )
    if match is None:
        raise AssertionError("could not parse kasumi version in CMakeLists.txt")
    return match.group(1)


class PackagingContractTest(unittest.TestCase):
    def test_arch_pkgbuild_version_matches_cmake(self):
        cmake_version = read_cmake_version()
        pkgbuild = (ROOT / "packaging" / "arch" / "PKGBUILD").read_text(encoding="utf-8")
        match = re.search(r"(?m)^pkgver=([0-9]+\.[0-9]+\.[0-9]+)\s*$", pkgbuild)
        self.assertIsNotNone(match, "PKGBUILD missing pkgver")
        self.assertEqual(match.group(1), cmake_version)

    def test_linux_desktop_entry_uses_lf_and_required_fields(self):
        desktop_path = ROOT / "packaging" / "linux" / "kasumi.desktop"
        self.assertTrue(desktop_path.is_file())
        raw = desktop_path.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        text = raw.decode("utf-8")
        self.assertIn("[Desktop Entry]", text)
        self.assertIn("Exec=/usr/bin/kasumi web", text)
        self.assertIn("Terminal=false", text)

    def test_cpack_deb_and_rpm_configuration_present(self):
        deb_postinst = (ROOT / "packaging" / "linux" / "deb" / "postinst").read_bytes()
        rpm_post = (ROOT / "packaging" / "linux" / "rpm" / "post.sh").read_bytes()
        self.assertNotIn(b"\r\n", deb_postinst)
        self.assertNotIn(b"\r\n", rpm_post)
        self.assertTrue(deb_postinst.startswith(b"#!/bin/sh\n"))

    def test_wix_manifest_and_license_rtf_contract(self):
        wxs_path = ROOT / "packaging" / "wix" / "kasumi.wxs"
        tree = ET.parse(wxs_path)
        root = tree.getroot()
        self.assertEqual(root.tag, f"{{{WIX_NS}}}Wix")

        pkg = root.find(f"{{{WIX_NS}}}Package")
        self.assertIsNotNone(pkg)
        self.assertEqual(pkg.attrib.get("Name"), "Kasumi")
        self.assertEqual(pkg.attrib.get("UpgradeCode"), EXPECTED_UPGRADE_CODE)
        self.assertEqual(pkg.attrib.get("Scope"), "perMachine")

        upgrade = pkg.find(f"{{{WIX_NS}}}MajorUpgrade")
        self.assertIsNotNone(upgrade)
        self.assertEqual(upgrade.attrib.get("AllowSameVersionUpgrades"), "yes")

        actions = {
            a.attrib.get("Id"): a
            for a in pkg.findall(f".//{{{WIX_NS}}}CustomAction")
        }
        self.assertIn("StopKasumiDaemon", actions)

        exec_seq = pkg.find(f"{{{WIX_NS}}}InstallExecuteSequence")
        self.assertIsNotNone(exec_seq)
        stop_customs = [
            c for c in exec_seq.findall(f"{{{WIX_NS}}}Custom")
            if c.attrib.get("Action") == "StopKasumiDaemon"
        ]
        self.assertEqual(len(stop_customs), 1)
        self.assertEqual(stop_customs[0].attrib.get("Before"), "InstallValidate")

        env_elems = pkg.findall(f".//{{{WIX_NS}}}Environment")
        path_envs = [
            e for e in env_elems
            if e.attrib.get("Name") == "PATH" and e.attrib.get("System") == "yes"
        ]
        self.assertEqual(len(path_envs), 1)
        self.assertEqual(path_envs[0].attrib.get("Value"), "[INSTALLFOLDER]")
        self.assertEqual(path_envs[0].attrib.get("Permanent"), "no")

        wxl_path = ROOT / "packaging" / "wix" / "KasumiStrings.wxl"
        wxl_root = ET.parse(wxl_path).getroot()
        self.assertEqual(
            wxl_root.tag, "{http://wixtoolset.org/schemas/v4/wxl}WixLocalization"
        )

        for comp in pkg.findall(f".//{{{WIX_NS}}}Component"):
            keypaths = [
                child for child in comp if child.attrib.get("KeyPath") == "yes"
            ]
            self.assertEqual(
                len(keypaths),
                1,
                f"Component {comp.attrib.get('Id')} must have exactly one KeyPath",
            )

        rtf = (ROOT / "packaging" / "wix" / "LICENSE.rtf").read_text(encoding="utf-8")
        self.assertTrue(rtf.lstrip().startswith(r"{\rtf1"))
        self.assertIn("GNU GENERAL PUBLIC LICENSE", rtf)
        self.assertIn("Version 3, 29 June 2007", rtf)

    def test_arch_package_tar_layout_pkginfo_and_mtree(self):
        version = read_cmake_version()
        fake_binary_bytes = b"\x7fELFdummy-kasumi-binary-bytes-for-test"
        license_path = ROOT / "LICENSE"
        notices_path = ROOT / "THIRD_PARTY_NOTICES.md"
        install_path = ROOT / "packaging" / "arch" / "kasumi.install"
        desktop_path = ROOT / "packaging" / "linux" / "kasumi.desktop"
        license_bytes = license_path.read_bytes()
        notices_bytes = notices_path.read_bytes()
        install_bytes = install_path.read_bytes().replace(b"\r\n", b"\n")
        desktop_bytes = desktop_path.read_bytes().replace(b"\r\n", b"\n")

        with tempfile.TemporaryDirectory(prefix="kasumi-arch-pkg-test-") as tmp:
            tmp_dir = Path(tmp)
            fake_bin = tmp_dir / "kasumi"
            fake_bin.write_bytes(fake_binary_bytes)
            out_tar = tmp_dir / f"kasumi-v{version}-linux-x86_64.pkg.tar"

            build_arch_package.build_arch_package(
                binary_path=fake_bin,
                version=version,
                output_path=out_tar,
                license_path=license_path,
                notices_path=notices_path,
                install_script_path=install_path,
                desktop_entry_path=desktop_path,
                builddate=1700000000,
            )

            expected_order = [
                ".PKGINFO",
                ".MTREE",
                ".INSTALL",
                "usr",
                "usr/bin",
                "usr/bin/kasumi",
                "usr/share",
                "usr/share/applications",
                "usr/share/applications/kasumi.desktop",
                "usr/share/licenses",
                "usr/share/licenses/kasumi",
                "usr/share/licenses/kasumi/LICENSE",
                "usr/share/licenses/kasumi/THIRD_PARTY_NOTICES.md",
            ]

            payloads: dict[str, bytes] = {}
            with tarfile.open(out_tar, "r:") as tf:
                members = tf.getmembers()
                self.assertEqual([m.name for m in members], expected_order)
                for member in members:
                    self.assertEqual(member.uid, 0)
                    self.assertEqual(member.gid, 0)
                    self.assertEqual(member.uname, "root")
                    self.assertEqual(member.gname, "root")
                    self.assertEqual(member.mtime, 1700000000)
                    if member.isdir():
                        self.assertEqual(member.mode, 0o755)
                    elif member.name == "usr/bin/kasumi":
                        self.assertEqual(member.mode, 0o755)
                    else:
                        self.assertEqual(member.mode, 0o644)
                    if member.isreg():
                        f = tf.extractfile(member)
                        assert f is not None
                        payloads[member.name] = f.read()

            pkginfo_text = payloads[".PKGINFO"].decode("utf-8")
            self.assertIn("pkgname = kasumi\n", pkginfo_text)
            self.assertIn(f"pkgver = {version}-1\n", pkginfo_text)
            expected_size = (
                len(fake_binary_bytes)
                + len(license_bytes)
                + len(notices_bytes)
                + len(desktop_bytes)
            )
            self.assertIn(f"size = {expected_size}\n", pkginfo_text)
            self.assertIn("arch = x86_64\n", pkginfo_text)
            self.assertIn("license = GPL-3.0-only\n", pkginfo_text)
            self.assertIn("depend = glibc\n", pkginfo_text)
            self.assertIn("depend = gcc-libs\n", pkginfo_text)

            mtree_text = gzip.decompress(payloads[".MTREE"]).decode("utf-8")
            self.assertTrue(mtree_text.startswith("#mtree\n"))

            for tar_name, expected_data in (
                (".PKGINFO", payloads[".PKGINFO"]),
                (".INSTALL", install_bytes),
                ("usr/bin/kasumi", fake_binary_bytes),
                ("usr/share/applications/kasumi.desktop", desktop_bytes),
                ("usr/share/licenses/kasumi/LICENSE", license_bytes),
                ("usr/share/licenses/kasumi/THIRD_PARTY_NOTICES.md", notices_bytes),
            ):
                self.assertEqual(payloads[tar_name], expected_data)
                md5_hex = hashlib.md5(expected_data).hexdigest()
                sha256_hex = hashlib.sha256(expected_data).hexdigest()
                line = next(
                    (l for l in mtree_text.splitlines() if l.startswith(f"./{tar_name} ")),
                    None,
                )
                self.assertIsNotNone(line, f"missing .MTREE line for {tar_name}")
                self.assertIn(f"size={len(expected_data)}", line)
                self.assertIn(f"md5digest={md5_hex}", line)
                self.assertIn(f"sha256digest={sha256_hex}", line)

            zstd = shutil.which("zstd")
            if zstd:
                out_zst = tmp_dir / f"kasumi-v{version}-linux-x86_64.pkg.tar.zst"
                build_arch_package.build_arch_package(
                    binary_path=fake_bin,
                    version=version,
                    output_path=out_zst,
                    license_path=license_path,
                    notices_path=notices_path,
                    install_script_path=install_path,
                    desktop_entry_path=desktop_path,
                    builddate=1700000000,
                    zstd_exe=zstd,
                )
                decompressed = subprocess.run(
                    [zstd, "-dc", str(out_zst)],
                    capture_output=True,
                    check=True,
                ).stdout
                with tarfile.open(fileobj=io.BytesIO(decompressed), mode="r:") as ztf:
                    self.assertEqual([m.name for m in ztf.getmembers()], expected_order)


if __name__ == "__main__":
    unittest.main(verbosity=2)
