import json
import unittest
from unittest.mock import Mock

import jdc_image


class JdcImageTest(unittest.TestCase):
    def setUp(self):
        self.entry = {"name": "jdc-sysupgrade.bin", "filesystem": "squashfs", "type": "sysupgrade"}
        self.profile = {"supported_devices": ["jdcloud,re-cs-02"], "images": [self.entry]}
        self.data = {"target": "qualcommax/ipq60xx", "profiles": {"jdcloud_re-cs-02": self.profile}}

    def json_file(self):
        return Mock(read_text=Mock(return_value=json.dumps(self.data)))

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


if __name__ == "__main__":
    unittest.main()
