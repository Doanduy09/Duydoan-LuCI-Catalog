import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import custom_index
import jdc_image as image


class ReleaseTests(unittest.TestCase):
    def test_network(self):
        self.assertEqual(image.issue_network("legacy"), ("", ""))
        self.assertEqual(image.issue_network('abc\nCustom-Net: {"hostname":"Test-1","lan_ip":"10.0.1.0"}'),
                         ("10.0.1.0", "Test-1"))
        for ip in ("0.1.1.1", "127.0.0.1", "224.0.0.1", "255.255.255.255", "10.01.1.1"):
            with self.assertRaises(ValueError):
                image.validate_custom_net(ip)
        for data in ('{"token":"x"}', '{"hostname":"bad name"}', 'null', '{}\nCustom-Net: {}'):
            with self.assertRaises(ValueError):
                image.issue_network("Custom-Net: " + data)

    def test_cached_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            names = ["doanduy-custom-router-sqm-" + t + ".bin" for t in ("sysupgrade", "factory")]
            for name in names:
                (out / name).write_bytes(b"demo")
            (out / "SHA256SUMS").write_text("".join(f"{image.digest(out / n)}  {n}\n" for n in names))
            ev = dict(profile="router", preset="sqm", image=names[0], extra_images=[{"name": names[1]}],
                      lan_ip="192.168.10.1", hostname="PrivateHost")
            (out / "evidence.json").write_text(json.dumps(ev))
            files = image.prepare_release(out, "ib-test", "4321")
            self.assertEqual(len(files), 2)
            data = json.loads((out / "evidence.json").read_text())
            self.assertTrue(data["custom_lan_ip"] and data["custom_hostname"])
            self.assertNotIn("PrivateHost", str(data))
            self.assertEqual({data["image"], data["extra_images"][0]["name"]}, {f.name for f in files})
            self.assertTrue(all("-run4321-" in f.name for f in files))

    def test_public_fields(self):
        a = dict(name="doanduy-custom-test.evidence.json", state="uploaded", size=1,
                 updated_at="2026-01-01", browser_download_url="https://example.test")
        for data in ({"lan_ip": "10.0.0.1", "hostname": "hidden", "run_id": "9"}, {"custom_lan_ip": True}):
            idx = custom_index.make_index([a], lambda _: data)
            self.assertNotIn("10.0.0.1", str(idx))
            self.assertNotIn("hidden", str(idx))
            self.assertTrue(idx["evidence"]["doanduy-custom-test"]["custom_lan_ip"])

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_retry(self, api, sleep, exists):
        page = b'[[{"name":"doanduy-example.bin","browser_download_url":"url","state":"uploaded","size":4,"updated_at":"now"}]]'
        api.side_effect = [b'{"sha":"1","content":""}', b'{"id":1}', page, subprocess.CalledProcessError(1, "gh"),
                           b'{"sha":"2","content":""}', b'{"id":1}', page, b'{}']
        custom_index.refresh()
        self.assertEqual(api.call_args.kwargs["body"]["sha"], "2")
