import unittest
from unittest.mock import patch

import catalog


class CatalogTest(unittest.TestCase):
    def setUp(self):
        self.sources = [
            {"repo": "example/official", "ref": "main"},
            {"repo": "example/addon", "ref": "main", "root_package": "luci-app-addon"},
        ]
        self.package = {
            "name": "luci-app-statistics", "version": "1.0-r1", "repo": "example/official",
            "commit": "a" * 40, "image_sha256": "b" * 64,
            "checks": {
                "dependency_resolution": True, "image_build": True, "manifest_contains_version": True,
            },
        }
        self.build = {
            "target": "qualcommax/ipq60xx", "profile": "jdcloud_re-cs-02", "build_id": "r0-b6025db",
            "imagebuilder_sha256": "c" * 64, "packages": [self.package],
        }
        self.document = {"schema": 1, "builds": [self.build]}

    @staticmethod
    def entry(path, mode="100644"):
        return {"path": path, "mode": mode}

    @patch("catalog.github")
    def test_discovery_preserves_collisions_and_root_packages(self, github):
        head = {"sha": "a" * 40, "commit": {"tree": {"sha": "b" * 40}}}
        github.side_effect = [
            head, {"tree": [
                self.entry("applications/luci-app-statistics/Makefile"),
                self.entry("applications/luci-app-link/Makefile", "120000"),
                self.entry("applications/luci-app-ignored/README.md"),
            ]},
            head, {"tree": [self.entry("Makefile"), self.entry("luci-app-statistics/Makefile")]},
        ]
        packages = catalog.discover(self.sources)["packages"]
        self.assertEqual(list(packages), ["luci-app-addon", "luci-app-statistics"])
        self.assertEqual(len(packages["luci-app-statistics"]), 2)
        self.assertEqual(packages["luci-app-addon"][0]["path"], "Makefile")

    @patch("catalog.github")
    def test_truncated_tree_cannot_replace_catalog(self, github):
        head = {"sha": "a" * 40, "commit": {"tree": {"sha": "b" * 40}}}
        github.side_effect = [head, {"tree": [], "truncated": True}]
        with self.assertRaises(ValueError):
            catalog.discover(self.sources)

    def test_accepts_evidence_for_exact_profile(self):
        item = catalog.qualified(self.document, self.sources)["builds"][0]
        self.assertEqual(item["profile"], "jdcloud_re-cs-02")
        self.assertEqual(item["packages"][0]["name"], "luci-app-statistics")

    def test_rejects_failed_and_missing_checks(self):
        for value in [False, 1, None]:
            with self.subTest(value=value):
                self.package["checks"]["image_build"] = value
                with self.assertRaises(ValueError):
                    catalog.qualified(self.document, self.sources)

    def test_rejects_duplicate_packages(self):
        self.build["packages"].append(self.package.copy())
        with self.assertRaises(ValueError):
            catalog.qualified(self.document, self.sources)

    def test_rejects_unknown_source(self):
        self.package["repo"] = "example/untrusted"
        with self.assertRaises(ValueError):
            catalog.qualified(self.document, self.sources)

    def test_rejects_wrong_target_and_unsafe_endpoint(self):
        self.build["target"] = "../ipq60xx"
        with self.assertRaises(ValueError):
            catalog.qualified(self.document, self.sources)
        with self.assertRaises(ValueError):
            catalog.fetch_server("http://example.com/catalog.json")


if __name__ == "__main__":
    unittest.main()
