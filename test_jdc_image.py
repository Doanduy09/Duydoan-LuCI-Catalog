import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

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


    def test_eqos_alias_resolution(self):
        resolved, aliases = jdc_image.resolve_target_packages(
            ["luci-app-eqos", "luci-app-sqm"],
            baseline={"kernel": "6.12", "luci-app-eqos-mtk": "1.0"},
            available={"luci-app-sqm", "luci-app-eqos-mtk"},
            target="mediatek/filogic",
            profile="viettel_nr3053",
            authoritative=True,
        )
        self.assertEqual(resolved, ["luci-app-eqos-mtk", "luci-app-sqm"])
        self.assertEqual(aliases, {"luci-app-eqos": "luci-app-eqos-mtk"})
        with self.assertRaises(ValueError):
            jdc_image.resolve_target_packages(
                ["luci-app-eqos"],
                baseline={"kernel": "6.12"},
                available={"luci-app-sqm"},
                target="qualcommax/ipq60xx",
                profile="jdcloud_re-cs-02",
                authoritative=True,
            )
        # Non-authoritative (unknown inventory) passes through instead of falsely rejecting
        passed, aliases2 = jdc_image.resolve_target_packages(
            ["ntfs-3g", "luci-app-eqos"],
            baseline={},
            available={"luci-app-eqos-mtk"},
            target="mediatek/filogic",
            profile="viettel_nr3053",
            authoritative=False,
        )
        self.assertEqual(passed, ["ntfs-3g", "luci-app-eqos-mtk"])
        self.assertEqual(aliases2, {"luci-app-eqos": "luci-app-eqos-mtk"})
        import gzip
        with tempfile.TemporaryDirectory() as td:
            b = Path(td)
            pdir = b / "packages"
            pdir.mkdir()
            (pdir / "ntfs-3g-2022.10.3-r1.apk").write_bytes(b"")
            avail_no_idx, auth_no_idx = jdc_image.scan_available_packages(b)
            self.assertFalse(auth_no_idx)
            self.assertEqual(avail_no_idx, set())
            with gzip.open(pdir / "Packages.gz", "wt", encoding="utf-8") as fh:
                fh.write("Package: ntfs-3g\nVersion: 2022.10.3\n\nPackage: luci-app-eqos-mtk\nVersion: 1.0\n\n")
            avail, auth = jdc_image.scan_available_packages(b)
            self.assertTrue(auth)
            self.assertIn("ntfs-3g", avail)
            self.assertIn("luci-app-eqos-mtk", avail)
            # Also verify apk mkndx + adbdump fallback parses only top-level "  - name: " entries
            (pdir / "Packages.gz").unlink()
            fake_apk_dir = b / "staging_dir/host/bin"
            fake_apk_dir.mkdir(parents=True)
            fake_apk = fake_apk_dir / "apk"
            fake_apk.write_text(
                "#!/usr/bin/env python3\n"
                "import pathlib, sys\n"
                "if sys.argv[1] == 'mkndx':\n"
                "    out = pathlib.Path(sys.argv[sys.argv.index('--output') + 1])\n"
                "    out.write_bytes(b'ADB')\n"
                "elif sys.argv[1] == 'adbdump':\n"
                "    print('packages: # 1 items\\n  - name: luci-app-eqos-mtk\\n    depends: # 1 items\\n      - libc\\n    nested:\\n      - name: ignore-me\\n')\n",
                encoding="utf-8",
            )
            fake_apk.chmod(0o755)
            avail_adb, deps_adb, auth_adb = jdc_image.scan_package_index(b)
            self.assertTrue(auth_adb)
            self.assertEqual(avail_adb, {"luci-app-eqos-mtk"})
            self.assertEqual(deps_adb.get("luci-app-eqos-mtk"), {"libc"})

    def test_private_wifi_validation_and_publish_guard(self):
        self.assertEqual(jdc_image.validate_custom_wifi("MyWiFi", "StrongPass!1"), ("MyWiFi", "StrongPass!1"))
        for bad_s, bad_k in [
            ("a" * 33, "12345678"),
            ("bad\nssid", "12345678"),
            ("ok", "short"),
            ("ok", "a" * 64),
            ("ok", "bad\x00key"),
            ("OnlySSID", ""),
        ]:
            with self.assertRaises(ValueError):
                jdc_image.validate_custom_wifi(bad_s, bad_k)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            ov = out / "ov"
            jdc_image._write_custom_wifi_overlay(ov, "TestSSID", "StrongPass!1")
            det = (ov / "etc/uci-defaults/00-doanduy-custom-wifi-detect").read_text(encoding="utf-8")
            scr = (ov / "etc/uci-defaults/zzzz-doanduy-custom-wifi").read_text(encoding="utf-8")
            dat = ov / "etc/uci-defaults/.doanduy-custom-wifi.dat"
            self.assertIn("doanduy_branding_init", det)
            self.assertIn("preserved_upgrade", det)
            self.assertIn("dd_cwifi", scr)
            self.assertIn("doanduy_custom_wifi_failed", scr)
            self.assertNotIn("DOANDUY*|", scr)
            self.assertEqual(dat.read_text(encoding="utf-8"), "TestSSID\nStrongPass!1\n")
            img = out / "doanduy-custom-test-sqm-sysupgrade.bin"
            img.write_bytes(b"fw")
            (out / "SHA256SUMS").write_text(f"{jdc_image.digest(img)}  {img.name}\n", encoding="utf-8")
            (out / "evidence.json").write_text(json.dumps({
                "profile": "test", "preset": "sqm", "image": img.name, "private_wifi": True
            }), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                jdc_image.prepare_release(out, "ib-test", "12345")

    def test_image_variant_validation_and_extension_contract(self):
        # Valid extensions and filesystems match live baseline-profiles.json inventory.
        for name, fs, itype, expected in [
            ("fw-sysupgrade.img.gz", "ext4", "sysupgrade", "doanduy-dev-sqm-sysupgrade.img.gz"),
            ("fw-factory.ubi", "squashfs", "factory", "doanduy-dev-sqm-squashfs-factory.ubi"),
            ("fw-factory.ubin", "", "factory", "doanduy-dev-sqm-factory.ubin"),
            ("fw-factory.trx", "", "factory", "doanduy-dev-sqm-factory.trx"),
            ("fw-factory.img", "ext4", "factory", "doanduy-dev-sqm-ext4-factory.img"),
            ("fw-factory.tar", "", "factory", "doanduy-dev-sqm-factory.tar"),
        ]:
            got = jdc_image.format_output_image_name(
                "doanduy", "dev", "sqm",
                {"name": name, "filesystem": fs, "type": itype},
                profiles_baseline=True,
                is_primary=(itype == "sysupgrade"),
            )
            self.assertEqual(got, expected)
        # Unsupported filesystem or extension MUST raise rather than collapse silently to -factory.bin!
        with self.assertRaises(ValueError):
            jdc_image.format_output_image_name(
                "doanduy", "dev", "sqm",
                {"name": "a.bin", "filesystem": "vendor-a", "type": "factory"},
                profiles_baseline=True, is_primary=False,
            )
        for bad_name in ("c.fip", "d.gz"):
            with self.assertRaises(ValueError):
                jdc_image.format_output_image_name(
                    "doanduy", "dev", "sqm",
                    {"name": bad_name, "filesystem": "", "type": "factory"},
                    profiles_baseline=True, is_primary=False,
                )

    def test_build_extra_image_collision_dedup_and_rejection(self):
        def run_case(dup_bytes):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                base = root / "base"
                base.mkdir()
                out = root / "out"
                sel = root / "selection.json"
                commit = "a" * 40
                (base / "source-commit.txt").write_text(commit + "\n", encoding="utf-8")
                (base / "baseline.manifest").write_text("base-files - 1\n", encoding="utf-8")
                (base / "imagebuilder.tar.zst").write_bytes(b"fake-ib")
                prof_base = {
                    "target": "mediatek/filogic",
                    "profiles": {
                        "dev": {
                            "supported_devices": ["dev"],
                            "images": [{"name": "sys.bin", "type": "sysupgrade", "filesystem": "squashfs", "sha256": "0" * 64}],
                        }
                    },
                }
                (base / "baseline-profiles.json").write_text(json.dumps(prof_base), encoding="utf-8")
                sel.write_text(json.dumps({
                    "target": "mediatek/filogic",
                    "profile": "dev",
                    "packages": [{"name": "luci-app-sqm", "source": "feeds"}],
                }), encoding="utf-8")

                def fake_extract(archive, dest):
                    bdir = Path(dest) / "ib"
                    bdir.mkdir()
                    (bdir / "Makefile").write_text("all:\n", encoding="utf-8")
                    tdir = bdir / "bin/targets/mediatek/filogic"
                    tdir.mkdir(parents=True)
                    (tdir / "sys.bin").write_bytes(b"sysupgrade-data")
                    (tdir / "f1.bin").write_bytes(b"factory-one")
                    (tdir / "f2.bin").write_bytes(dup_bytes)
                    (tdir / "openwrt-mediatek-filogic-dev.manifest").write_text("base-files - 1\nluci-app-sqm - 1\n", encoding="utf-8")
                    pjson = {
                        "target": "mediatek/filogic",
                        "profiles": {
                            "dev": {
                                "supported_devices": ["dev"],
                                "images": [
                                    {"name": "sys.bin", "type": "sysupgrade", "filesystem": "squashfs", "sha256": jdc_image.digest(tdir / "sys.bin")},
                                    {"name": "f1.bin", "type": "factory", "filesystem": "", "sha256": jdc_image.digest(tdir / "f1.bin")},
                                    {"name": "f2.bin", "type": "factory", "filesystem": "", "sha256": jdc_image.digest(tdir / "f2.bin")},
                                ],
                            }
                        },
                    }
                    (tdir / "profiles.json").write_text(json.dumps(pjson), encoding="utf-8")
                    return "mock"

                with patch.object(jdc_image, "extract_archive", side_effect=fake_extract), \
                        patch.object(jdc_image, "accelerate_imagebuilder", return_value=[]), \
                        patch.object(jdc_image, "scan_package_index", return_value=({"luci-app-sqm"}, {}, True)), \
                        patch.object(jdc_image, "pick_temp_root", return_value=(str(root), False)), \
                        patch.object(jdc_image.subprocess, "check_output", return_value="Default Packages: base-files\nAvailable Profiles:\ndev:\n    Packages: base-files\n"), \
                        patch.object(jdc_image.subprocess, "run", return_value=Mock(returncode=0)):
                    jdc_image.build(
                        base, out, commit, "luci-app-sqm", selection_path=sel,
                        target="mediatek/filogic", profile="dev", board="dev", prefix="doanduy",
                        profiles_baseline=True, skip_base_sha256=True,
                    )
                    return json.loads((out / "evidence.json").read_text(encoding="utf-8"))

        # Identical content deduplicates cleanly to one extra image.
        ev = run_case(b"factory-one")
        self.assertEqual([x["name"] for x in ev["extra_images"]], ["doanduy-dev-sqm-factory.bin"])
        # Distinct content colliding on same destination filename MUST raise ValueError.
        with self.assertRaisesRegex(ValueError, "Destination filename collision"):
            run_case(b"factory-two")

    def test_fast_libdeflate_wrapper_and_x86_combined_extra_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "ib"
            bindir = bdir / "staging_dir/host/bin"
            bindir.mkdir(parents=True)
            real_bin = bindir / "libdeflate-gzip"
            real_bin.write_text("#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
            real_bin.chmod(0o755)
            applied = jdc_image.accelerate_imagebuilder(bdir)
            self.assertIn("fast-libdeflate-l6", applied)
            self.assertTrue((bindir / "libdeflate-gzip.real").is_file())
            if os.name == "posix":
                out = subprocess.check_output(
                    [str(bindir / "libdeflate-gzip"), "-f", "-12", "-k", "-S", ".new", "file with space.img"],
                    text=True,
                )
                self.assertEqual(json.loads(out), ["-f", "-6", "-k", "-S", ".new", "file with space.img"])
                out_dec = subprocess.check_output([str(bindir / "libdeflate-gzip"), "-d", "x.gz"], text=True)
                self.assertEqual(json.loads(out_dec), ["-d", "x.gz"])
            # Idempotent second call
            self.assertNotIn("fast-libdeflate-l6", jdc_image.accelerate_imagebuilder(bdir))

            # Verify x86/64 combined & ext4-combined-efi extra images are all harvested with unique names
            base = root / "base"
            base.mkdir()
            commit = "a" * 40
            (base / "source-commit.txt").write_text(commit + "\n", encoding="utf-8")
            (base / "baseline.manifest").write_text("base-files - 1\n", encoding="utf-8")
            (base / "imagebuilder.tar.zst").write_bytes(b"archive")
            sel = root / "sel.json"
            sel.write_text(json.dumps({"targets": ["x86/64"], "profiles": ["*"], "packages": [{"name": "luci-app-sqm", "source": "feed"}]}), encoding="utf-8")
            ib = root / "ib2"
            tdir = ib / "bin/targets/x86/64"
            tdir.mkdir(parents=True)
            imgs_meta = []
            for nm, fs, itype, payload in (
                ("fw-sq-efi.img.gz", "squashfs", "combined-efi", b"sq-efi"),
                ("fw-ext4-efi.img.gz", "ext4", "combined-efi", b"ext4-efi"),
                ("fw-sq-bios.img.gz", "squashfs", "combined", b"sq-bios"),
                ("fw-ext4-bios.img.gz", "ext4", "combined", b"ext4-bios"),
            ):
                p = tdir / nm
                p.write_bytes(payload)
                imgs_meta.append({"name": nm, "filesystem": fs, "type": itype, "sha256": jdc_image.digest(p)})
            prof_json = {"target": "x86/64", "profiles": {"generic": {"images": imgs_meta}}}
            (base / "baseline-profiles.json").write_text(json.dumps(prof_json), encoding="utf-8")
            (tdir / "profiles.json").write_text(json.dumps(prof_json), encoding="utf-8")
            (tdir / "openwrt-generic.manifest").write_text("base-files - 1\nluci-app-sqm - 2\n", encoding="utf-8")
            (ib / "Makefile").write_text("", encoding="utf-8")
            out_dir = root / "out"
            def fake_extract(_arch, dst):
                ib_dst = Path(dst) / "ib"
                shutil.copytree(ib, ib_dst)
                return "mock"
            with patch.object(jdc_image, "extract_archive", side_effect=fake_extract), \
                    patch.object(jdc_image, "accelerate_imagebuilder", return_value=["fast-libdeflate-l6"]), \
                    patch.object(jdc_image, "scan_package_index", return_value=({"luci-app-sqm"}, {}, True)), \
                    patch.object(jdc_image, "pick_temp_root", return_value=(str(root), False)), \
                    patch.object(jdc_image.subprocess, "check_output", return_value="Default Packages: base-files\nAvailable Profiles:\ngeneric:\n    Packages: base-files\n"), \
                    patch.object(jdc_image.subprocess, "run", return_value=Mock(returncode=0)):
                jdc_image.build(
                    base, out_dir, commit, "luci-app-sqm", selection_path=sel,
                    target="x86/64", profile="generic", board="", prefix="doanduy-custom",
                    profiles_baseline=True, skip_base_sha256=True,
                )
            ev = json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))
            self.assertEqual(ev["image"], "doanduy-custom-generic-sqm-combined-efi.img.gz")
            self.assertEqual(
                sorted(x["name"] for x in ev["extra_images"]),
                [
                    "doanduy-custom-generic-sqm-ext4-combined-efi.img.gz",
                    "doanduy-custom-generic-sqm-ext4-combined.img.gz",
                    "doanduy-custom-generic-sqm-squashfs-combined.img.gz",
                ],
            )

    def test_modem_selection_and_empty_packages(self):
        _, allowed = jdc_image.load_selection()
        self.assertEqual(jdc_image.normalize_modem_selection("doanduy", ""), ("doanduy", ()))
        self.assertEqual(jdc_image.normalize_modem_selection("none", "xmm"), ("none", ()))
        self.assertEqual(jdc_image.normalize_modem_selection("proto", "xmm,mbim,xmm"), ("proto", ("mbim", "xmm")))
        self.assertEqual(jdc_image.normalize_modem_selection("proto", "all"), ("proto", jdc_image.MODEM_PROTO_NAMES))
        with self.assertRaises(ValueError):
            jdc_image.normalize_modem_selection("proto", "")
        with self.assertRaises(ValueError):
            jdc_image.parse_requested_packages("", allowed, allow_empty=False)
        self.assertEqual(jdc_image.parse_requested_packages("", allowed, allow_empty=True), [])
        lbl_none = jdc_image.artifact_label([], modem_mode="none")
        lbl_xmm = jdc_image.artifact_label([], modem_mode="proto", modem_protos=("xmm",))
        self.assertRegex(lbl_none, r"^custom-0pkgs-[0-9a-f]{10}$")
        self.assertRegex(lbl_xmm, r"^custom-0pkgs-[0-9a-f]{10}$")
        self.assertNotEqual(lbl_none, lbl_xmm)

    def test_modem_none_transitive_deps_and_proto_failfast(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "packages"
            pdir.mkdir()
            (pdir / "Packages").write_text(
                "Package: kmod-usb-net-rtl8152\nDepends: kmod-usb-net, kmod-usb-net-cdc-ncm\n\n"
                "Package: usbmuxd\nDepends: kmod-usb-net-ipheth, kmod-usb-acm\n\n"
                "Package: luci-app-doanduy-modem\nDepends: uqmi, umbim, atinout\n\n"
                "Package: uqmi\nDepends: kmod-usb-net-qmi-wwan, kmod-usb-wdm\n\n",
                encoding="utf-8",
            )
            avail, deps, auth = jdc_image.scan_package_index(root)
            self.assertTrue(auth)
            self.assertIn("kmod-usb-net-cdc-ncm", deps["kmod-usb-net-rtl8152"])
            mod_none_pkgs = {
                "luci-app-doanduy-mesh",
                "luci-app-doanduy-mwan",
                "luci-app-doanduy-adshield",
                "luci-app-doanduy-smarthome",
                "luci-app-doanduy-sentinel",
            }
            avail_none = avail | mod_none_pkgs | {"luci-app-doanduy-dialer", "luci-app-doanduy-sms", "doanduy-modem-common"}
            baseline = {
                "base-files": "1",
                "kmod-usb-net-rtl8152": "1",
                "kmod-usb-net": "1",
                "kmod-usb-net-cdc-ncm": "1",
                "usbmuxd": "1",
                "kmod-usb-net-ipheth": "1",
                "kmod-usb-acm": "1",
                "luci-app-doanduy-modem": "2.9.0",
                "uqmi": "1",
                "umbim": "1",
                "atinout": "1",
                "kmod-usb-net-qmi-wwan": "1",
                "kmod-usb-wdm": "1",
            }
            added, removed, forbidden = jdc_image.plan_modem_packages("none", (), baseline, [], avail_none, deps, auth)
            self.assertEqual(set(added), mod_none_pkgs)
            for kept in ("kmod-usb-net-cdc-ncm", "kmod-usb-acm", "kmod-usb-net", "kmod-usb-net-ipheth"):
                self.assertNotIn(kept, removed)
            for gone in ("luci-app-doanduy-modem", "uqmi", "umbim", "atinout", "kmod-usb-net-qmi-wwan", "kmod-usb-wdm", "luci-app-doanduy-dialer", "luci-app-doanduy-sms", "doanduy-modem-common"):
                self.assertIn(gone, removed)
            self.assertIn("luci-app-doanduy-modem", forbidden)
            self.assertIn("luci-app-doanduy-sms", forbidden)
            self.assertIn("doanduy-modem-common", forbidden)
            # Strict leak check must fail if removed package leaks into manifest
            res_ok = {k: v for k, v in baseline.items() if k not in removed}
            res_ok.update({p: "3.0.0" for p in added})
            jdc_image.check_packages(baseline, res_ok, added, removed=removed, forbidden=forbidden)
            res_bad = dict(res_ok, **{"luci-app-doanduy-modem": "2.9.0"})
            with self.assertRaisesRegex(ValueError, "leaked"):
                jdc_image.check_packages(baseline, res_bad, added, removed=removed, forbidden=forbidden)
            # Missing xmm-modem in proto mode must raise clear Vietnamese error
            mod_proto_pkgs = mod_none_pkgs | {"doanduy-modem-common", "luci-app-doanduy-sms", "luci-app-doanduy-rf"}
            avail_proto_base = avail | mod_proto_pkgs
            with self.assertRaisesRegex(ValueError, "xmm-modem"):
                jdc_image.plan_modem_packages("proto", ("xmm",), baseline, [], avail_proto_base, deps, auth)
            # P1 #8: mode=none rejects wanted package depending on forbidden userland (usb-modeswitch)
            deps_bad = dict(deps, **{"my-dongle-tool": {"usb-modeswitch", "kmod-usb-net-cdc-ncm"}})
            with self.assertRaisesRegex(ValueError, "usb-modeswitch"):
                jdc_image.plan_modem_packages("none", (), baseline, ["my-dongle-tool"], avail_none | {"my-dongle-tool", "usb-modeswitch"}, deps_bad, True)
            # P1 #8: hard_forbidden retains USERLAND_WWAN_PACKAGES unconditionally (never subtracted by retained)
            self.assertIn("usb-modeswitch", forbidden)
            self.assertIn("uqmi", forbidden)
            # P1 #9: proto=xmm excludes baseline QMI/MBIM/NCM frontends and keeps atinout/sms-tool for default SMS+ATI modules
            avail_x = avail_proto_base | {"xmm-modem", "luci-proto-xmm", "comgt", "usb-modeswitch", "luci-proto-qmi", "luci-proto-mbim", "luci-proto-ncm", "comgt-ncm", "umbim", "atinout", "sms-tool"}
            base_x = dict(baseline, **{"luci-proto-qmi": "1", "luci-proto-mbim": "1", "luci-proto-ncm": "1", "comgt-ncm": "1"})
            add_x, rem_x, forb_x = jdc_image.plan_modem_packages("proto", ("xmm",), base_x, [], avail_x, deps, True)
            self.assertIn("xmm-modem", add_x)
            self.assertIn("luci-proto-xmm", add_x)
            self.assertIn("atinout", add_x)
            self.assertIn("sms-tool", add_x)
            for gone in ("luci-app-doanduy-modem", "luci-proto-qmi", "luci-proto-mbim", "luci-proto-ncm", "uqmi", "umbim", "comgt-ncm"):
                self.assertIn(gone, rem_x)
            for badp in ("luci-app-doanduy-modem", "luci-proto-qmi", "luci-proto-mbim", "luci-proto-ncm"):
                self.assertIn(badp, forb_x)
            # P2 #12: issue_modem parsing
            self.assertEqual(jdc_image.issue_modem("no header"), ("doanduy", ()))
            self.assertEqual(jdc_image.issue_modem('text\nCustom-Modem: {"modem_mode":"proto","modem_protos":["xmm","mbim"]}'), ("proto", ("mbim", "xmm")))
            self.assertEqual(jdc_image.issue_modem('Custom-Modem: {"modem_mode":"none"}'), ("none", ()))
            with self.assertRaises(ValueError):
                jdc_image.issue_modem('Custom-Modem: {"modem_mode":"none","extra":1}')

    def test_empty_sentinels_for_modem_none_and_proto(self):
        _, allowed = jdc_image.load_selection()
        for tok in ("", "-", "none", " - "):
            self.assertEqual(jdc_image.parse_requested_packages(tok, allowed, allow_empty=True), [])
            with self.assertRaises(ValueError):
                jdc_image.parse_requested_packages(tok, allowed, allow_empty=False)

    def test_pure_mesh_wwan_kmod_strip_and_modular_pruning(self):
        baseline = {
            "base-files": "1",
            "luci-app-doanduy-mesh": "3.0",
            "doanduy-modem-common": "3.0",
            "luci-app-doanduy-mwan": "3.0",
            "luci-app-doanduy-dialer": "3.0",
            "luci-app-doanduy-sms": "3.0",
            "luci-app-doanduy-rf": "3.0",
            "luci-app-doanduy-adshield": "3.0",
            "luci-app-doanduy-smarthome": "3.0",
            "luci-app-doanduy-sentinel": "3.0",
            "kmod-wwan": "1",
            "kmod-mhi-bus": "1",
            "kmod-usb-net-qmi-wwan": "1",
            "kmod-usb-wdm": "1",
        }
        avail = set(baseline) | {"extra-tool"}
        deps = {"extra-tool": {"kmod-usb-wdm"}}
        # (a) Pure-Mesh strips unused WWAN kmods, respects deps_map for wanted package
        added, removed, forbidden = jdc_image.plan_modem_packages(
            "doanduy", (), baseline, ["extra-tool"], avail, deps, True, doanduy_modules=(),
        )
        self.assertEqual(added, ["luci-app-doanduy-mesh"])
        for kmod in ("kmod-wwan", "kmod-mhi-bus", "kmod-usb-net-qmi-wwan"):
            self.assertIn(kmod, removed)
        self.assertNotIn("kmod-usb-wdm", removed)
        # (b) 9+1 baseline unselected module pruning (Mesh + MWAN + AdShield)
        for mod_pkg in (
            "doanduy-modem-common", "luci-app-doanduy-dialer", "luci-app-doanduy-sms",
            "luci-app-doanduy-rf", "luci-app-doanduy-smarthome", "luci-app-doanduy-sentinel",
        ):
            self.assertIn(mod_pkg, removed)
            self.assertIn(mod_pkg, forbidden)
        add2, rem2, forb2 = jdc_image.plan_modem_packages(
            "doanduy", (), baseline, [], avail, deps, True, doanduy_modules="mwan,adshield",
        )
        self.assertEqual(add2, ["luci-app-doanduy-mesh", "luci-app-doanduy-mwan", "luci-app-doanduy-adshield"])
        self.assertNotIn("luci-app-doanduy-mwan", rem2)
        self.assertNotIn("luci-app-doanduy-adshield", rem2)
        self.assertIn("luci-app-doanduy-smarthome", rem2)
        self.assertIn("luci-app-doanduy-sentinel", forb2)
        self.assertIn("doanduy-modem-common", rem2)
        self.assertIn("kmod-usb-wdm", rem2)

    def test_inject_modular_apk_rglob_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            builder = root / "ib"
            pkgs = builder / "packages"
            sub = pkgs / "base"
            sub.mkdir(parents=True)
            (pkgs / "packages.adb").write_bytes(b"old")
            (sub / "base-pkg-1.apk").write_bytes(b"base")
            mod_dir = root / "mods"
            mod_dir.mkdir()
            (mod_dir / "luci-app-doanduy-mesh-1.apk").write_bytes(b"mesh")

            # Missing apk binary must fail closed
            with patch.object(jdc_image, "scan_package_index", return_value=(set(), {}, False)), \
                    patch.object(jdc_image.shutil, "which", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "apk"):
                    jdc_image.inject_modular_packages_if_needed(builder, mod_dir)

            # Missing signing key after _check_keys must fail closed (never emit unsigned packages.adb)
            apk_bin = builder / "staging_dir/host/bin/apk"
            apk_bin.parent.mkdir(parents=True)
            apk_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            apk_bin.chmod(0o755)
            with patch.object(jdc_image, "scan_package_index", return_value=(set(), {}, False)), \
                    patch.object(jdc_image.subprocess, "run", return_value=Mock(returncode=1)):
                with self.assertRaisesRegex(RuntimeError, "local-private-key.pem"):
                    jdc_image.inject_modular_packages_if_needed(builder, mod_dir)

            # With signing key present, mkndx receives BOTH recursive subdir apk and injected apk + --sign
            keys_dir = builder / "keys"
            keys_dir.mkdir()
            priv_key = keys_dir / "local-private-key.pem"
            priv_key.write_text("KEY", encoding="utf-8")
            calls = []
            def fake_run(cmd, **kwargs):
                calls.append(list(cmd))
                return Mock(returncode=0)
            with patch.object(jdc_image, "scan_package_index", return_value=(set(), {}, False)), \
                    patch.object(jdc_image.subprocess, "run", side_effect=fake_run):
                self.assertTrue(jdc_image.inject_modular_packages_if_needed(builder, mod_dir))
            self.assertEqual(len(calls), 1)
            cmd = calls[0]
            self.assertIn("--sign", cmd)
            self.assertIn(str(priv_key), cmd)
            self.assertIn(str(sub / "base-pkg-1.apk"), cmd)
            self.assertIn(str(pkgs / "luci-app-doanduy-mesh-1.apk"), cmd)

    def test_inject_modular_opkg_usign_resign_and_stale_removal(self):
        import io, tarfile
        def make_ipk(path, name):
            ctrl = f"Package: {name}\nVersion: 1.0\nArchitecture: all\n".encode("utf-8")
            inner_buf = io.BytesIO()
            with tarfile.open(fileobj=inner_buf, mode="w:gz") as inner:
                ti = tarfile.TarInfo("control")
                ti.size = len(ctrl)
                inner.addfile(ti, io.BytesIO(ctrl))
            inner_bytes = inner_buf.getvalue()
            with tarfile.open(path, mode="w:gz") as outer:
                ti = tarfile.TarInfo("control.tar.gz")
                ti.size = len(inner_bytes)
                outer.addfile(ti, io.BytesIO(inner_bytes))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod_dir = root / "mods"
            mod_dir.mkdir()
            make_ipk(mod_dir / "luci-app-doanduy-mesh_1.0_all.ipk", "luci-app-doanduy-mesh")

            # Without key-build/usign -> stale Packages.sig removed
            b1 = root / "b1"
            p1 = b1 / "packages"
            p1.mkdir(parents=True)
            stale_sig = p1 / "Packages.sig"
            stale_sig.write_text("stale", encoding="utf-8")
            with patch.object(jdc_image, "scan_package_index", return_value=(set(), {}, False)):
                self.assertTrue(jdc_image.inject_modular_packages_if_needed(b1, mod_dir))
            self.assertFalse(stale_sig.exists())
            self.assertIn("Package: luci-app-doanduy-mesh", (p1 / "Packages").read_text(encoding="utf-8"))

            # With key-build & usign -> re-signs Packages -> Packages.sig
            b2 = root / "b2"
            p2 = b2 / "packages"
            p2.mkdir(parents=True)
            kb = b2 / "key-build"
            kb.write_text("KEY", encoding="utf-8")
            usign = b2 / "staging_dir/host/bin/usign"
            usign.parent.mkdir(parents=True)
            usign.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            usign.chmod(0o755)
            calls = []
            with patch.object(jdc_image, "scan_package_index", return_value=(set(), {}, False)), \
                    patch.object(jdc_image.subprocess, "run", side_effect=lambda c, **kw: calls.append(list(c)) or Mock(returncode=0)):
                self.assertTrue(jdc_image.inject_modular_packages_if_needed(b2, mod_dir))
            self.assertEqual(calls, [[str(usign), "-S", "-m", str(p2 / "Packages"), "-s", str(kb)]])

    def test_custom_ota_stamp_overlay(self):
        with tempfile.TemporaryDirectory() as td:
            ov = Path(td) / "ov"
            jdc_image._write_custom_ota_stamp(ov)
            sf = ov / "etc/uci-defaults/98-doanduy-custom-ota-stamp"
            self.assertTrue(sf.is_file())
            txt = sf.read_text(encoding="utf-8")
            self.assertNotIn("\r", txt)
            self.assertIn('OTA_CUSTOM_PROFILE="1"', txt)
            self.assertIn("/rom$OTA_CFG", txt)
            if os.name == "posix":
                self.assertEqual(sf.stat().st_mode & 0o777, 0o755)
                subprocess.run(["sh", "-n", str(sf)], check=True)
                # Exercise shell logic in isolated sandbox dir for all 4 cases
                for name, init_etc, init_rom, expect_exists in (
                    ("non_ota_noop", None, None, False),
                    ("rom_only", None, 'OTA_VER="1"', True),
                    ("append_missing", 'OTA_VER="1"', None, True),
                    ("update_zero", 'OTA_CUSTOM_PROFILE="0"\nOTA_VER="1"\n', None, True),
                ):
                    box = Path(td) / name
                    (box / "etc").mkdir(parents=True)
                    (box / "rom/etc").mkdir(parents=True)
                    if init_etc is not None:
                        (box / "etc/doanduy_ota").write_text(init_etc, encoding="utf-8")
                    if init_rom is not None:
                        (box / "rom/etc/doanduy_ota").write_text(init_rom, encoding="utf-8")
                    patched = txt.replace('OTA_CFG="/etc/doanduy_ota"', f'OTA_CFG="{box}/etc/doanduy_ota"').replace('"/rom$OTA_CFG"', f'"{box}/rom/etc/doanduy_ota"')
                    ps = box / "run.sh"
                    ps.write_text(patched, encoding="utf-8")
                    subprocess.run(["sh", str(ps)], check=True)
                    subprocess.run(["sh", str(ps)], check=True)  # idempotent second run
                    target_cfg = box / "etc/doanduy_ota"
                    self.assertEqual(target_cfg.exists(), expect_exists)
                    if expect_exists:
                        lines = target_cfg.read_text(encoding="utf-8").splitlines()
                        self.assertEqual(lines.count('OTA_CUSTOM_PROFILE="1"'), 1)

    def test_proto_mbim_64_matrix_on_9plus1_baseline(self):
        import itertools
        all_mods = list(jdc_image.DOANDUY_OPTIONAL_MODULES)
        non_dialer = [m for m in all_mods if m != "dialer"]
        all_mod_pkgs = set(jdc_image.DOANDUY_MODULE_PKGS.values()) | {jdc_image.DOANDUY_COMMON_PKG}
        baseline = {p: "3.0.0-r3" for p in all_mod_pkgs | {jdc_image.DOANDUY_CORE_PKG, "luci-app-doanduy-modem"}}
        baseline.update({"umbim": "1", "luci-proto-mbim": "1", "uqmi": "1", "luci-proto-qmi": "1", "atinout": "1", "sms-tool": "1"})
        avail = set(baseline) | {"usb-modeswitch", "wwan"}
        count = 0
        for r in range(len(non_dialer) + 1):
            for sub in itertools.combinations(non_dialer, r):
                spec = ",".join(sub) if sub else "mesh"
                added, removed, forbidden = jdc_image.plan_modem_packages("proto", ("mbim",), baseline, [], avail, {}, True, doanduy_modules=spec)
                added_set = set(added)
                self.assertFalse(added_set & forbidden, f"forbidden overlap for {spec}: {added_set & forbidden}")
                res = {k: v for k, v in baseline.items() if k not in removed}
                for p in added:
                    res[p] = "3.0.0-r3"
                self.assertFalse(set(res) & forbidden, f"baseline leak for {spec}: {set(res) & forbidden}")
                self.assertIn("luci-app-doanduy-mesh", res)
                self.assertNotIn("luci-app-doanduy-dialer", res)
                self.assertNotIn("luci-app-doanduy-modem", res)
                for m in non_dialer:
                    pkg = jdc_image.DOANDUY_MODULE_PKGS[m]
                    self.assertEqual(pkg in res, m in sub, f"{pkg} mismatch for {spec}")
                if "sms" in sub or "rf" in sub:
                    self.assertIn("atinout", res, f"atinout missing for proto+mbim {spec}")
                    self.assertIn("usb-modeswitch", res, f"usb-modeswitch missing for proto+mbim {spec}")
                self.assertEqual("sms-tool" in res, "sms" in sub, f"sms-tool mismatch for proto+mbim {spec}")
                count += 1
        self.assertEqual(count, 64)

    def test_doanduy_no_dialer_keeps_sms_ati_and_usb_modeswitch(self):
        all_mod_pkgs = set(jdc_image.DOANDUY_MODULE_PKGS.values()) | {jdc_image.DOANDUY_COMMON_PKG}
        baseline = {p: "3.0.0-r5" for p in all_mod_pkgs | {jdc_image.DOANDUY_CORE_PKG, "luci-app-doanduy-modem"}}
        baseline.update({"atinout": "1", "sms-tool": "1", "usb-modeswitch": "1", "uqmi": "1", "umbim": "1", "comgt": "1", "wwan": "1"})
        avail = set(baseline) | {"kmod-usb-serial-option"}
        added, removed, forbidden = jdc_image.plan_modem_packages(
            "doanduy", (), baseline, [], avail, {}, True, doanduy_modules="mesh,mwan,sms,rf,adshield"
        )
        res = {k: v for k, v in baseline.items() if k not in removed}
        for p in added:
            res[p] = "3.0.0-r5"
        for must in ("luci-app-doanduy-mesh", "doanduy-modem-common", "luci-app-doanduy-sms", "luci-app-doanduy-rf", "atinout", "sms-tool", "usb-modeswitch", "uqmi", "umbim"):
            self.assertIn(must, res)
        for ban in ("luci-app-doanduy-dialer", "luci-app-doanduy-modem", "comgt", "wwan"):
            self.assertNotIn(ban, res)
        self.assertFalse(set(res) & forbidden)


    def test_enforce_package_budget_bloat_gate(self):
        base = {f"p{i}": "1" for i in range(480)}
        # Pure-Mesh mode="none" with 0 requested packages MUST NOT grow beyond native v3 baseline
        ok_none = jdc_image.enforce_package_budget(base, {f"p{i}": "1" for i in range(473)}, [], modem_mode="none", doanduy_modules="mesh")
        self.assertEqual(ok_none, {"baseline": 480, "actual": 473, "delta": -7, "budget_max_delta": 0})
        with self.assertRaisesRegex(ValueError, "Package bloat gate exceeded"):
            jdc_image.enforce_package_budget(base, {**base, "extra1": "1"}, [], modem_mode="none", doanduy_modules="mesh")
        # Legacy monolith baseline (no luci-app-doanduy-mesh) on Ethernet-only board allows split up to +6
        legacy_base = {**base, "luci-app-doanduy-modem": "2.9.0-r273"}
        ok_leg = jdc_image.enforce_package_budget(legacy_base, {**legacy_base, **{f"m{i}": "3.0.0" for i in range(5)}}, [], modem_mode="none", doanduy_modules="all")
        self.assertEqual(ok_leg["budget_max_delta"], 6)
        with self.assertRaisesRegex(ValueError, "Package bloat gate exceeded"):
            jdc_image.enforce_package_budget(legacy_base, {**legacy_base, **{f"m{i}": "3.0.0" for i in range(7)}}, [], modem_mode="none", doanduy_modules="all")
        # Non-dialer / proto mode within budget passes; runaway transitive bloat fails
        ok_proto = jdc_image.enforce_package_budget(base, {**base, **{f"x{i}": "1" for i in range(25)}}, [], modem_mode="proto", doanduy_modules="all")
        self.assertEqual(ok_proto["delta"], 25)
        with self.assertRaisesRegex(ValueError, "Package bloat gate exceeded"):
            jdc_image.enforce_package_budget(base, {**base, **{f"x{i}": "1" for i in range(40)}}, [], modem_mode="proto", doanduy_modules="all")
        # Requested package expands budget proportionally
        ok_req = jdc_image.enforce_package_budget(base, {**base, **{f"x{i}": "1" for i in range(40)}}, ["luci-app-passwall2"], modem_mode="doanduy", doanduy_modules="all")
        self.assertEqual(ok_req["budget_max_delta"], 63)


if __name__ == "__main__":
    unittest.main()
