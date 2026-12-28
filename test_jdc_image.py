import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import jdc_image


class JdcImageTest(unittest.TestCase):
    def test_publish_verifies_every_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            image = out / "test-sysupgrade.bin"
            sums = out / "SHA256SUMS"
            for content in (None, b"", b"firmware"):
                if content is not None:
                    image.write_bytes(content)
                with self.assertRaises(ValueError):
                    jdc_image.verify_firmware_output(out)
            for invalid in ("", "0" * 64 + "  " + image.name):
                sums.write_text(invalid)
                with self.assertRaises(ValueError):
                    jdc_image.verify_firmware_output(out)
            line = f"{jdc_image.digest(image)}  {image.name}\n"
            sums.write_text(line)
            self.assertEqual(jdc_image.verify_firmware_output(out), [image])
            extra = out / "test-factory.ubi"
            extra.write_bytes(b"extra")
            with self.assertRaises(ValueError):
                jdc_image.verify_firmware_output(out)
            sums.write_text(line + f"{jdc_image.digest(extra)}  {extra.name}\n")
            self.assertEqual(jdc_image.verify_firmware_output(out), [extra, image])

    def setUp(self):
        self.entry = {"name": "jdc-sysupgrade.bin", "filesystem": "squashfs", "type": "sysupgrade"}
        self.profile = {"supported_devices": ["jdcloud,re-cs-02"], "images": [self.entry]}
        self.data = {"target": "qualcommax/ipq60xx", "profiles": {"jdcloud_re-cs-02": self.profile}}

    def json_file(self):
        return Mock(read_text=Mock(return_value=json.dumps(self.data)))

    def test_selection_catalog_loads_kiddin9_and_immortalwrt(self):
        meta, allowed = jdc_image.load_selection()
        self.assertEqual(meta["profile"], "jdcloud_re-cs-02")
        self.assertIn("luci-app-wolplus", allowed)
        self.assertIn("luci-app-iperf3-server", allowed)
        self.assertIn("luci-theme-design", allowed)
        self.assertIn("luci-app-statistics", allowed)
        self.assertEqual(allowed["luci-app-wolplus"]["source"], "kiddin9/op-packages")

    def test_parse_legacy_and_custom_packages(self):
        _, allowed = jdc_image.load_selection()
        self.assertEqual(
            jdc_image.parse_requested_packages("statistics-nlbwmon", allowed),
            ["luci-app-statistics", "luci-app-nlbwmon"],
        )
        self.assertEqual(
            jdc_image.parse_requested_packages("luci-app-wolplus,luci-app-iperf3-server,luci-app-wolplus", allowed),
            ["luci-app-wolplus", "luci-app-iperf3-server"],
        )

    def test_rejects_unwhitelisted_or_injection_tokens(self):
        _, allowed = jdc_image.load_selection()
        for bad in ["", "luci-app-unknown", "luci-app-wolplus;id", "../evil", "luci-app-statistics$(id)"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    jdc_image.parse_requested_packages(bad, allowed)

    def test_exact_profile_and_type(self):
        self.assertEqual(jdc_image.sysupgrade_entry(self.json_file()), self.entry)

    def test_wrong_board_is_rejected(self):
        self.profile["supported_devices"] = ["jdcloud,re-cs-07"]
        with self.assertRaises(ValueError):
            jdc_image.sysupgrade_entry(self.json_file())

    def test_factory_image_is_rejected(self):
        self.entry["type"] = "factory"
        with self.assertRaises(ValueError):
            jdc_image.sysupgrade_entry(self.json_file())

    def test_manifest_and_baseline_versions(self):
        manifest = Mock(read_text=Mock(return_value="kernel - 6.12.116-r1\nluci-app-statistics - 1-r1\n"))
        actual = jdc_image.manifest(manifest)
        jdc_image.check_packages({"kernel": "6.12.116-r1"}, actual, ["luci-app-statistics"])
        with self.assertRaises(ValueError):
            jdc_image.check_packages({"kernel": "6.12.115-r1"}, actual, ["luci-app-statistics"])
        with self.assertRaises(ValueError):
            jdc_image.check_packages({"kernel": "6.12.116-r1"}, actual, ["luci-app-nlbwmon"])

    def test_excludes_imagebuilder_defaults_absent_from_native_manifest(self):
        info = """Default Packages: kernel dnsmasq firewall4
Available Profiles:
jdcloud_re-cs-02:
    Packages: kmod-nss -wpad-basic
other:
    Packages: kmod-other
"""
        result = jdc_image.package_arguments(info, {"kernel": "1", "dnsmasq-full": "1", "kmod-nss": "1"},
                                             ["luci-app-statistics"])
        self.assertEqual(result, "dnsmasq-full kernel kmod-nss luci-app-statistics -dnsmasq -firewall4")

    def test_artifact_label_short_and_hashed(self):
        self.assertEqual(jdc_image.artifact_label(["luci-app-wolplus", "luci-app-iperf3-server"]), "wolplus-iperf3-server")
        long_label = jdc_image.artifact_label([
            "luci-app-statistics", "luci-app-nlbwmon", "luci-app-wolplus",
            "luci-app-iperf3-server", "luci-app-tailscale-community", "luci-theme-design",
        ])
        self.assertTrue(long_label.startswith("custom-6pkgs-"))

    def test_batch1_wildcard_selection_and_empty_board(self):
        sel_path = jdc_image.Path(__file__).resolve().parent / "catalog" / "batch1-selection.json"
        _, allowed = jdc_image.load_selection(sel_path, target="mediatek/filogic", profile="asus_tuf-ax6000")
        self.assertIn("luci-app-wolplus", allowed)
        self.assertEqual(allowed["luci-app-tailscale-community"]["source"], "immortalwrt/luci")
        with self.assertRaises(ValueError):
            jdc_image.load_selection(sel_path, target="ath79/generic", profile="generic")
        _, x86_allowed = jdc_image.load_selection(sel_path, target="x86/64", profile="generic")
        self.assertIn("luci-app-statistics", x86_allowed)
        with tempfile.TemporaryDirectory() as td:
            p = jdc_image.Path(td) / "profiles.json"
            p.write_text(jdc_image.json.dumps({
                "target": "mediatek/filogic",
                "profiles": {
                    "asus_tuf-ax6000": {
                        "supported_devices": ["asus,tuf-ax6000"],
                        "images": [{"filesystem": "squashfs", "type": "sysupgrade", "name": "fw-sysupgrade.itb", "sha256": "abc"}],
                    }
                },
            }), encoding="utf-8")
            entry = jdc_image.sysupgrade_entry(p, target="mediatek/filogic", profile="asus_tuf-ax6000", board="")
            self.assertEqual(entry["name"], "fw-sysupgrade.itb")

    def test_accelerate_imagebuilder_patches_and_batches_abi(self):
        import subprocess, sys
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "include").mkdir()
            for gz_cmd in (
                '$(STAGING_DIR_HOST)/bin/libdeflate-gzip -f -12 -n -S ".gz"',
                '$(STAGING_DIR_HOST)/bin/gzip -f -9n -S ".gz"',
            ):
                (root / "Makefile").write_text(
                    "define GetABISuffix\n$(shell $(APK) query $(1))\nendef\n\n"
                    "define FormatPackages\n$(strip $(foreach pkg,$(1),$(pkg)))\nendef\n",
                    encoding="utf-8",
                )
                (root / "include" / "rootfs.mk").write_text(
                    "\t\tfor script in $$IPKG_POSTINST_PATH; do \\\n"
                    "\t\t\t[ -n \"$(CONFIG_USE_APK)\" ] && $(STAGING_DIR_HOST)/bin/tar --delete -f ./lib/apk/db/scripts.tar $$(basename $$script); \\\n"
                    "\t\tdone; \\\n"
                    f"\t\t[ -n \"$(CONFIG_USE_APK)\" ] && {gz_cmd} ./lib/apk/db/scripts.tar; \\\n",
                    encoding="utf-8",
                )
                applied = jdc_image.accelerate_imagebuilder(root)
                self.assertIn("batch-apk-abi", applied)
                self.assertIn("batch-tar-delete", applied)
            self.assertTrue((root / "repositories").is_file())
            self.assertIn("_fast_format_pkgs.py", (root / "Makefile").read_text(encoding="utf-8"))
            rmk = (root / "include" / "rootfs.mk").read_text(encoding="utf-8")
            self.assertIn("xargs -0 -r $(STAGING_DIR_HOST)/bin/tar --delete", rmk)
            # Test _fast_format_pkgs.py against a fake apk emitting JSON
            fake_apk = root / "fake_apk.py"
            fake_apk.write_text(
                "#!/usr/bin/env python3\nimport json\n"
                "print(json.dumps([\n"
                "  {'name': 'libubox20260213', 'provides': ['libubox=1.0'], 'tags': ['openwrt:abiversion=20260213']},\n"
                "  {'name': 'base-files', 'provides': [], 'tags': []},\n"
                "]))\n",
                encoding="utf-8",
            )
            fake_apk.chmod(0o755)
            out = subprocess.check_output(
                [sys.executable, str(root / "tmp" / "_fast_format_pkgs.py"),
                 f"IPKG_INSTROOT=/tmp/r {sys.executable} {fake_apk}",
                 "libubox", "libubox20260213", "base-files=1600-r1", "luci-app-sqm"],
                text=True,
            )
            self.assertEqual(out, "libubox20260213 libubox20260213 base-files=1600-r1 luci-app-sqm")


if __name__ == "__main__":
    unittest.main()
