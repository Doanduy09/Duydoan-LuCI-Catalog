import base64
from datetime import datetime, timedelta, timezone
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import custom_index
import jdc_image as image


def _ev_asset(stem, aid, sha, updated_at, state="uploaded"):
    return {
        "id": aid,
        "name": f"{stem}.evidence.json",
        "state": state,
        "size": 100,
        "updated_at": updated_at,
        "browser_download_url": f"https://example.test/{stem}.evidence.json",
        "digest": f"sha256:{sha}" if sha else None,
    }


def _file_asset(name, aid, updated_at, state="uploaded", size=1024):
    return {
        "id": aid,
        "name": name,
        "state": state,
        "size": size,
        "updated_at": updated_at,
        "browser_download_url": f"https://example.test/{name}",
    }


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        custom_index._PENDING_DELETES.clear()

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
        for data in ({"lan_ip": "10.0.0.1", "hostname": "hidden", "run_id": "9", "wifi_key": "pw123456",
                      "imagebuilder_sha256": "abc123",
                      "requested": ["luci-app-sqm", {"hostname": "nested-leak"}, "BAD PKG"],
                      "timings": {"total_s": 12.5, "secret": "leak-val", "flag": True},
                      "extra_images": [{"name": "doanduy-custom-test-factory.bin", "secret": "x"}]},
                     {"custom_lan_ip": True}):
            idx = custom_index.make_index([a], lambda _: data)
            self.assertNotIn("10.0.0.1", str(idx))
            self.assertNotIn("hidden", str(idx))
            self.assertNotIn("pw123456", str(idx))
            self.assertNotIn("secret", str(idx))
            self.assertNotIn("nested-leak", str(idx))
            self.assertNotIn("leak-val", str(idx))
            self.assertTrue(idx["evidence"]["doanduy-custom-test"]["custom_lan_ip"])
            if "requested" in idx["evidence"]["doanduy-custom-test"]:
                self.assertEqual(idx["evidence"]["doanduy-custom-test"]["requested"], ["luci-app-sqm"])
                self.assertEqual(idx["evidence"]["doanduy-custom-test"]["timings"], {"total_s": 12.5})

    def test_prune_blocks_cross_group_claim_and_deletes_evidence_last(self):
        now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        old_ts = (now - timedelta(days=20)).isoformat().replace("+00:00", "Z")
        fresh_ts = (now - timedelta(hours=2)).isoformat().replace("+00:00", "Z")

        old_stem = "doanduy-custom-r1-sqm-run100"
        other_stem = "doanduy-custom-r1-sqm-run200"
        nested_stem = "doanduy-custom-r1-run100-extra-run999"

        assets = [
            _ev_asset(old_stem, 1, "1" * 64, old_ts),
            _file_asset(f"{old_stem}-sysupgrade.bin", 2, old_ts),
            _file_asset(f"{old_stem}.manifest", 3, old_ts),
            # Another run's firmware must NOT be stolen via malicious/buggy evidence or substring match!
            _ev_asset(other_stem, 4, "2" * 64, fresh_ts),
            _file_asset(f"{other_stem}-sysupgrade.bin", 5, fresh_ts),
            _ev_asset(nested_stem, 6, "3" * 64, fresh_ts),
            _file_asset(f"{nested_stem}-sysupgrade.bin", 7, fresh_ts),
        ]
        ev_map = {
            old_stem: {"image": f"{old_stem}-sysupgrade.bin", "extra_images": [{"name": f"{other_stem}-sysupgrade.bin"}]},
            other_stem: {"image": f"{other_stem}-sysupgrade.bin"},
            nested_stem: {"image": f"{nested_stem}-sysupgrade.bin"},
        }
        del_order = []
        rem = custom_index.prune_release_groups(assets, ev_map, lambda a: del_order.append(a["name"]), now=now)
        # Only old_stem's own assets deleted, with .evidence.json strictly LAST!
        self.assertEqual(del_order[-1], f"{old_stem}.evidence.json")
        self.assertEqual(set(del_order), {f"{old_stem}-sysupgrade.bin", f"{old_stem}.manifest", f"{old_stem}.evidence.json"})
        self.assertEqual({a["id"] for a in rem}, {4, 5, 6, 7})

    def test_prune_all_expired_updates_empty_index(self):
        old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        stem = "doanduy-custom-old-sqm-run11"
        assets = [
            _ev_asset(stem, 1, "a" * 64, old_ts),
            _file_asset(f"{stem}-sysupgrade.bin", 2, old_ts),
        ]
        ev_data = json.dumps({"profile": "old", "image": f"{stem}-sysupgrade.bin", "imagebuilder_sha256": "b" * 64}).encode()
        prev_obj = {"schema": 2, "updated_at": old_ts, "assets": [{"name": f"{stem}-sysupgrade.bin", "browser_download_url": f"https://example.test/{stem}-sysupgrade.bin", "updated_at": old_ts, "size": 1024}], "evidence": {}}
        prev_b64 = base64.b64encode(json.dumps(prev_obj).encode()).decode()
        with patch.dict("os.environ", GITHUB_REPOSITORY="example/test"), \
                patch("custom_index.Path.exists", return_value=True), \
                patch("custom_index.time.sleep"), \
                patch("custom_index.gh") as api:
            api.side_effect = [
                json.dumps({"sha": "oldsha", "content": prev_b64}).encode(),
                b'{"id":1}',
                json.dumps([assets]).encode(),
                ev_data,
                b'{"content":{"sha":"ckptsha"}}',  # pre-delete durable checkpoint PUT
                b'',  # DELETE firmware
                json.dumps([[{"id": 1, "name": f"{stem}.evidence.json", "state": "uploaded", "size": 100, "updated_at": old_ts, "browser_download_url": f"https://example.test/{stem}.evidence.json"}]]).encode(),  # live Stage-C check
                b'',  # DELETE evidence
                b'{}',  # PUT empty index
            ]
            custom_index.refresh()
            put_calls = [c for c in api.call_args_list if "--method" in c.args and "PUT" in c.args]
            self.assertEqual(len(put_calls), 2)
            ckpt = json.loads(base64.b64decode(put_calls[0].kwargs["body"]["content"]).decode())
            self.assertTrue(ckpt["pending_deletes"][0]["final_removal"])
            self.assertEqual(put_calls[1].kwargs["body"]["sha"], "ckptsha")
            written = json.loads(base64.b64decode(put_calls[1].kwargs["body"]["content"]).decode())
            self.assertEqual(written["assets"], [])
            self.assertEqual(written["evidence"], {})
            self.assertNotIn("pending_deletes", written)

    def test_evidence_reuse_and_sanitization(self):
        sha_same = "a" * 64
        sha_changed = "b" * 64
        stem = "doanduy-custom-r1-sqm-run100"
        ev_a = _ev_asset(stem, 10, sha_same, "2026-12-20T00:00:00Z")
        prev_index = {
            "schema": 2,
            "assets": [{"name": ev_a["name"], "sha256": sha_same}],
            "evidence": {
                stem: {
                    "profile": "r1",
                    "image": f"{stem}-sysupgrade.bin",
                    "imagebuilder_sha256": "d" * 64,
                    "lan_ip": "10.0.0.9",
                    "hostname": "leak-me",
                    "wifi_key": "topsecret",
                    "extra_images": [{"name": f"{stem}-factory.bin", "token": "bad"}],
                }
            },
        }
        calls = []

        def read_fn(asset):
            calls.append(asset["name"])
            return {"profile": "r1", "imagebuilder_sha256": "e" * 64}

        # 1. Matching digest + imagebuilder_sha256 -> 0 reads, re-sanitized!
        idx = custom_index.make_index([ev_a], read_fn, prev_index=prev_index)
        self.assertEqual(calls, [])
        entry = idx["evidence"][stem]
        self.assertEqual(entry["imagebuilder_sha256"], "d" * 64)
        self.assertTrue(entry["custom_lan_ip"] and entry["custom_hostname"])
        self.assertNotIn("leak-me", str(idx))
        self.assertNotIn("topsecret", str(idx))
        self.assertNotIn("token", str(idx))
        self.assertEqual(entry["extra_images"], [{"name": f"{stem}-factory.bin"}])

        # 2. Missing imagebuilder_sha256 in cached entry -> forces fresh read!
        prev_no_ib = json.loads(json.dumps(prev_index))
        del prev_no_ib["evidence"][stem]["imagebuilder_sha256"]
        idx2 = custom_index.make_index([ev_a], read_fn, prev_index=prev_no_ib)
        self.assertEqual(calls, [ev_a["name"]])
        self.assertEqual(idx2["evidence"][stem]["imagebuilder_sha256"], "e" * 64)

        # 3. Changed digest, missing digest, wrong schema, malformed prev_index -> forces fresh read!
        for bad_prev, asset in (
            (prev_index, _ev_asset(stem, 10, sha_changed, "2026-12-20T00:00:00Z")),
            (prev_index, _ev_asset(stem, 10, "", "2026-12-20T00:00:00Z")),
            ({**prev_index, "schema": 1}, ev_a),
            (None, ev_a),
        ):
            calls.clear()
            custom_index.make_index([asset], read_fn, prev_index=bad_prev)
            self.assertEqual(calls, [asset["name"]])

    def test_prune_legacy_img_gz_and_protections(self):
        now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        old_ts = (now - timedelta(days=14, seconds=1)).isoformat().replace("+00:00", "Z")
        keep_ts = (now - timedelta(days=14)).isoformat().replace("+00:00", "Z")
        recent_ts = (now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

        leg1 = "doanduy-custom-x86-sysupgrade"
        leg2 = "doanduy-custom-x86-combined-efi"
        rec_stem = "doanduy-custom-r2-sqm-run999"
        inc_stem = "doanduy-custom-r3-sqm-run888"

        assets = [
            _ev_asset(leg1, 1, "1" * 64, old_ts),
            _file_asset(f"{leg1}.img.gz", 2, old_ts),
            _file_asset(f"{leg1}.manifest", 3, old_ts),
            _file_asset(f"{leg1}.sha256sums", 4, old_ts),
            _ev_asset(leg2, 5, "2" * 64, keep_ts),
            _file_asset(f"{leg2}.img.gz", 6, keep_ts),
            _file_asset(f"{leg2}.manifest", 7, keep_ts),
            _file_asset(f"{leg2}.sha256sums", 8, keep_ts),
            # Recent (<15m) group must be protected even if old check ran
            _ev_asset(rec_stem, 9, "3" * 64, recent_ts),
            _file_asset(f"{rec_stem}-sysupgrade.bin", 10, recent_ts),
            # Incomplete group (missing primary firmware) must be protected
            _ev_asset(inc_stem, 11, "4" * 64, old_ts),
            # Starter / unknown assets must be protected
            _file_asset("doanduy-custom-starter.bin", 12, old_ts, state="starter"),
            _file_asset("random-keep.txt", 13, old_ts),
        ]
        ev_map = {
            leg1: {"image": f"{leg1}.img.gz"},
            leg2: {"image": f"{leg2}.img.gz"},
            rec_stem: {"image": f"{rec_stem}-sysupgrade.bin"},
            inc_stem: {"image": f"{inc_stem}-sysupgrade.bin"},
        }
        deleted = []
        rem = custom_index.prune_release_groups(assets, ev_map, lambda a: deleted.append(a["id"]), now=now)
        self.assertEqual(sorted(deleted), [1, 2, 3, 4])
        rem_ids = {a["id"] for a in rem}
        self.assertEqual(rem_ids, {5, 6, 7, 8, 9, 10, 11, 12, 13})

    def test_prune_group_asset_limits_and_failed_delete(self):
        now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        assets = []
        ev_map = {}
        aid = 1
        # Build 145 complete groups of 6 assets each -> 140 max groups AND 750 max total assets (125*6=750)
        for i in range(145):
            ts = (now - timedelta(hours=1, minutes=i)).isoformat().replace("+00:00", "Z")
            stem = f"doanduy-custom-dev-p-run{1000 + i}"
            ev_map[stem] = {"image": f"{stem}-sysupgrade.bin"}
            assets.append(_ev_asset(stem, aid, "a" * 64, ts)); aid += 1
            assets.append(_file_asset(f"{stem}-sysupgrade.bin", aid, ts)); aid += 1
            assets.append(_file_asset(f"{stem}-factory.bin", aid, ts)); aid += 1
            assets.append(_file_asset(f"{stem}.manifest", aid, ts)); aid += 1
            assets.append(_file_asset(f"{stem}.sha256sums", aid, ts)); aid += 1
            assets.append(_file_asset(f"{stem}-combined.bin", aid, ts)); aid += 1
        # Add 10 unknown protected assets -> available=740 -> floor(740/6)=123 kept groups
        for j in range(10):
            ts = (now - timedelta(days=30)).isoformat().replace("+00:00", "Z")
            assets.append(_file_asset(f"unknown-{j}.txt", aid, ts)); aid += 1

        fail_id = assets[-11]["id"]
        deleted = []
        failed = []

        def del_fn(a):
            if a["id"] == fail_id:
                failed.append(a["id"])
                raise RuntimeError("delete failed")
            deleted.append(a["id"])

        rem = custom_index.prune_release_groups(assets, ev_map, del_fn, now=now)
        self.assertEqual(failed, [fail_id])
        # Group 144 aborted on optional companion failure -> all 6 assets of group 144 survive intact (no orphan!).
        self.assertEqual(len(rem), 124 * 6 + 10)
        self.assertIn(fail_id, {a["id"] for a in rem})

        # Pass 2 with transient error cleared: pending group 144 does NOT penalize capacity headroom,
        # so only group 144 (6 assets) is deleted and 123 groups + 10 unknown remain (748 assets <= 750).
        deleted2 = []
        rem2 = custom_index.prune_release_groups(rem, ev_map, lambda a: deleted2.append(a["id"]), now=now)
        self.assertEqual(len(deleted2), 6)
        self.assertEqual(len(rem2), 123 * 6 + 10)
        self.assertLessEqual(len(rem2), custom_index.MAX_TOTAL_ASSETS)
        deleted3 = []
        rem3 = custom_index.prune_release_groups(rem2, ev_map, lambda a: deleted3.append(a["id"]), now=now)
        self.assertEqual(deleted3, [])
        self.assertEqual(len(rem3), len(rem2))

        # R4-5: 3 complete 2-asset groups with max_total_assets=4 -> Pass 2 deletes ONLY oldest 2 assets!
        custom_index._PENDING_DELETES.clear()
        g_assets = []
        g_ev = {}
        for i, age_h in enumerate((10, 2, 1)):
            ts = (now - timedelta(hours=age_h)).isoformat().replace("+00:00", "Z")
            st = f"doanduy-custom-cap-p-run{3000 + i}"
            g_ev[st] = {"image": f"{st}-sysupgrade.bin"}
            g_assets.append(_ev_asset(st, 100 + i * 2, "d" * 64, ts))
            g_assets.append(_file_asset(f"{st}-sysupgrade.bin", 101 + i * 2, ts))
        rem_cap1 = custom_index.prune_release_groups(
            g_assets, g_ev, lambda a: (_ for _ in ()).throw(RuntimeError("fail")), now=now, max_total_assets=4
        )
        self.assertEqual(len(rem_cap1), 6)
        del_cap2 = []
        rem_cap2 = custom_index.prune_release_groups(
            rem_cap1, g_ev, lambda a: del_cap2.append(a["id"]), now=now, max_total_assets=4
        )
        self.assertEqual(len(del_cap2), 2)
        self.assertEqual(len(rem_cap2), 4)

        # Verify max_groups=140 caps even when total assets < 750
        small_assets = []
        small_ev = {}
        aid = 1
        for i in range(142):
            ts = (now - timedelta(hours=1, minutes=i)).isoformat().replace("+00:00", "Z")
            stem = f"doanduy-custom-dev-s-run{2000 + i}"
            small_ev[stem] = {"image": f"{stem}-sysupgrade.bin"}
            small_assets.append(_ev_asset(stem, aid, "c" * 64, ts)); aid += 1
            small_assets.append(_file_asset(f"{stem}-sysupgrade.bin", aid, ts)); aid += 1
        rem_small = custom_index.prune_release_groups(small_assets, small_ev, lambda a: None, now=now)
        self.assertEqual(len(rem_small), 140 * 2)

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_large_blob_fallback_and_noop_put(self, api, sleep, exists):
        sha_ev = "f" * 64
        stem = "doanduy-custom-r9-sqm-run77"
        ev_asset = _ev_asset(stem, 99, sha_ev, "2026-12-28T00:00:00Z")
        prev_obj = {
            "schema": 2,
            "updated_at": "2026-12-28T00:00:00Z",
            "assets": [{
                "name": ev_asset["name"],
                "browser_download_url": ev_asset["browser_download_url"],
                "updated_at": ev_asset["updated_at"],
                "size": ev_asset["size"],
                "sha256": sha_ev,
            }],
            "evidence": {
                stem: {
                    "custom_hostname": False,
                    "custom_lan_ip": False,
                    "image": f"{stem}-sysupgrade.bin",
                    "imagebuilder_sha256": "9" * 64,
                }
            },
        }
        prev_raw = (json.dumps(prev_obj, sort_keys=True, indent=2) + "\n").encode()
        api.side_effect = [
            json.dumps({"sha": "blob123", "content": "", "encoding": "none", "size": 1200000}).encode(),
            json.dumps({"content": base64.b64encode(prev_raw).decode()}).encode(),
            b'{"id":1}',
            json.dumps([[ev_asset]]).encode(),
        ]
        custom_index.refresh()
        # Calls: contents GET, blob GET, release GET, assets GET. Zero evidence read, zero PUT!
        self.assertEqual(api.call_count, 4)

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_retry(self, api, sleep, exists):
        page = b'[[{"name":"doanduy-example.bin","browser_download_url":"url","state":"uploaded","size":4,"updated_at":"now"}]]'
        prev_b64 = base64.b64encode(json.dumps({"schema": 2, "updated_at": "2026-12-28T00:00:00Z", "assets": [], "evidence": {}}).encode()).decode()
        api.side_effect = [json.dumps({"sha": "1", "content": prev_b64}).encode(), b'{"id":1}', page, subprocess.CalledProcessError(1, "gh"),
                           json.dumps({"sha": "2", "content": prev_b64}).encode(), b'{"id":1}', page, b'{}']
        custom_index.refresh()
        self.assertEqual(api.call_args.kwargs["body"]["sha"], "2")

    def test_prune_two_pass_recovery_every_member(self):
        now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        old_ts = (now - timedelta(days=20)).isoformat().replace("+00:00", "Z")
        stem = "doanduy-custom-rec-sqm-run555"
        inc_stem = "doanduy-custom-inc-sqm-run556"
        for fail_target in (f"{stem}.manifest", f"{stem}-sysupgrade.bin", f"{stem}.evidence.json"):
            with self.subTest(fail_target=fail_target):
                custom_index._PENDING_DELETES.clear()
                assets = [
                    _ev_asset(stem, 1, "a" * 64, old_ts),
                    _file_asset(f"{stem}-sysupgrade.bin", 2, old_ts),
                    _file_asset(f"{stem}.manifest", 3, old_ts),
                    # Genuine incomplete group must remain protected
                    _ev_asset(inc_stem, 4, "b" * 64, old_ts),
                ]
                ev_map = {
                    stem: {"image": f"{stem}-sysupgrade.bin"},
                    inc_stem: {"image": f"{inc_stem}-sysupgrade.bin"},
                }
                p1_attempts = []
                def del_p1(a):
                    p1_attempts.append(a["name"])
                    if a["name"] == fail_target:
                        raise RuntimeError("transient delete error")
                rem1 = custom_index.prune_release_groups(assets, ev_map, del_p1, now=now)
                if fail_target == f"{stem}.manifest":
                    self.assertEqual(p1_attempts, [fail_target])
                    self.assertEqual({a["id"] for a in rem1}, {1, 2, 3, 4})
                elif fail_target == f"{stem}-sysupgrade.bin":
                    self.assertEqual(p1_attempts, [f"{stem}.manifest", fail_target])
                    self.assertEqual({a["id"] for a in rem1}, {1, 2, 4})
                else:
                    self.assertEqual(p1_attempts, [f"{stem}.manifest", f"{stem}-sysupgrade.bin", fail_target])
                    self.assertEqual({a["id"] for a in rem1}, {1, 4})

                p2_attempts = []
                rem2 = custom_index.prune_release_groups(rem1, ev_map, lambda a: p2_attempts.append(a["name"]), now=now)
                self.assertIn(fail_target, p2_attempts)
                self.assertEqual({a["id"] for a in rem2}, {4})
                self.assertEqual(custom_index._PENDING_DELETES, {})

        # Lost primary DELETE response (asset already vanished server-side) -> Pass 2 cleans evidence survivor!
        custom_index._PENDING_DELETES.clear()
        assets_lost = [
            _ev_asset(stem, 10, "a" * 64, old_ts),
            _file_asset(f"{stem}-sysupgrade.bin", 11, old_ts),
            _file_asset(f"{stem}.manifest", 12, old_ts),
        ]
        ev_lost = {stem: {"image": f"{stem}-sysupgrade.bin"}}
        server_removed = set()
        def del_lost(a):
            server_removed.add(a["id"])
            if a["id"] == 11:
                raise RuntimeError("connection reset after delete")
        custom_index.prune_release_groups(assets_lost, ev_lost, del_lost, now=now)
        after_lost = [a for a in assets_lost if a["id"] not in server_removed]
        self.assertEqual([a["id"] for a in after_lost], [10])
        rem_final = custom_index.prune_release_groups(after_lost, ev_lost, lambda a: server_removed.add(a["id"]), now=now)
        self.assertEqual(rem_final, [])
        self.assertEqual(custom_index._PENDING_DELETES, {})

    def test_prune_full_stem_ownership_and_ext4_suffixes(self):
        now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        old_ts = (now - timedelta(days=20)).isoformat().replace("+00:00", "Z")
        fresh_ts = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        s1 = "doanduy-custom-router1-sqm-run12345"
        s2 = "doanduy-custom-r2-sqm-run12345"
        assets = [
            _ev_asset(s1, 1, "1" * 64, old_ts),
            _file_asset(f"{s1}-sysupgrade.bin", 2, old_ts),
            _file_asset(f"{s1}-ext4-kernel.bin", 3, old_ts),
            _file_asset(f"{s1}-ext4-recovery.bin", 4, old_ts),
            _file_asset(f"{s1}-extra.bin", 5, old_ts),  # unknown suffix -> protected!
            _file_asset("doanduy-other-run12345", 6, old_ts),  # extensionless -> protected!
            _ev_asset(s2, 7, "2" * 64, fresh_ts),
            _file_asset(f"{s2}-sysupgrade.bin", 8, fresh_ts),
        ]
        ev_map = {
            s1: {"image": f"{s1}-sysupgrade.bin", "extra_images": [{"name": f"{s2}-sysupgrade.bin"}]},
            s2: {"image": f"{s2}-sysupgrade.bin"},
        }
        deleted = []
        rem = custom_index.prune_release_groups(assets, ev_map, lambda a: deleted.append(a["id"]), now=now)
        self.assertEqual(set(deleted), {1, 2, 3, 4})
        self.assertEqual({a["id"] for a in rem}, {5, 6, 7, 8})

    def test_strict_sanitizer_curated_and_finite_timings(self):
        a = dict(name="doanduy-custom-test.evidence.json", state="uploaded", size=1,
                 updated_at="2026-01-01", browser_download_url="https://example.test")
        bad = {
            "requested": ["luci-app-sqm", "10.0.0.1", "router-7", "fake-pkg-123"],
            "timings": {"total_s": 12.5, "extract_s": float("inf"), "verify_s": -1.0, "make_info_s": 10**309, "wifi_key": 12345678},
            "imagebuilder_sha256": "a" * 64,
        }
        idx = custom_index.make_index([a], lambda _: bad)
        ev = idx["evidence"]["doanduy-custom-test"]
        self.assertEqual(ev["requested"], ["luci-app-sqm"])
        self.assertEqual(ev["timings"], {"total_s": 12.5})
        serialized = json.dumps(idx, allow_nan=False)
        self.assertNotIn("10.0.0.1", serialized)
        self.assertNotIn("router-7", serialized)
        self.assertNotIn("wifi_key", serialized)

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_empty_index_guard_and_idempotent_timestamp(self, api, sleep, exists):
        populated_prev = {
            "schema": 2,
            "updated_at": "2026-12-28T00:00:00Z",
            "assets": [{"name": "doanduy-custom-r1-run1-sysupgrade.bin", "browser_download_url": "u", "updated_at": "2026-12-28T00:00:00Z", "size": 100}],
            "evidence": {},
        }
        pop_bytes = base64.b64encode(json.dumps(populated_prev).encode()).decode()
        starter = [_file_asset("doanduy-custom-starter.bin", 99, "2026-12-29T00:00:00Z", state="starter")]
        api.side_effect = [
            json.dumps({"sha": "s1", "content": pop_bytes}).encode(),
            b'{"id":1}',
            json.dumps([starter]).encode(),
        ]
        with self.assertRaises(ValueError):
            custom_index.refresh()

        empty_prev = {"schema": 2, "updated_at": "2026-12-28T00:00:00Z", "assets": [], "evidence": {}}
        empty_raw = (json.dumps(empty_prev, sort_keys=True, indent=2) + "\n").encode()
        api.reset_mock()
        api.side_effect = [
            json.dumps({"sha": "s2", "content": base64.b64encode(empty_raw).decode()}).encode(),
            b'{"id":1}',
            b'[[]]',
        ]
        custom_index.refresh()
        # Only GET contents, GET release, GET assets — zero PUT because timestamp is preserved!
        self.assertEqual(api.call_count, 3)

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_final_delete_put_failure_recovery_and_starter_deferral(self, api, sleep, exists):
        old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        stem = "doanduy-custom-old-sqm-run11"
        ev_a = _ev_asset(stem, 1, "a" * 64, old_ts)
        fw_a = _file_asset(f"{stem}-sysupgrade.bin", 2, old_ts)
        ev_data = json.dumps({"profile": "old", "image": fw_a["name"], "imagebuilder_sha256": "b" * 64}).encode()
        prev_pop = {"schema": 2, "updated_at": old_ts, "assets": [{"name": fw_a["name"], "browser_download_url": fw_a["browser_download_url"], "updated_at": old_ts, "size": 1024}], "evidence": {}}
        prev_pop_b64 = base64.b64encode(json.dumps(prev_pop).encode()).decode()

        # 1. Starter asset during final expiry defers pruning without error or DELETE calls.
        starter = _file_asset("doanduy-custom-starter.bin", 99, old_ts, state="starter")
        api.side_effect = [
            json.dumps({"sha": "s0", "content": prev_pop_b64}).encode(),
            b'{"id":1}',
            json.dumps([[ev_a, fw_a, starter]]).encode(),
            ev_data,
            b'{}',
        ]
        custom_index.refresh()
        self.assertFalse(any("--method" in c.args and "DELETE" in c.args for c in api.call_args_list))

        # 2. Pre-delete checkpoint succeeds, DELETEs succeed, final PUT fails; recovery publishes empty index!
        saved_ckpt = {}
        api.reset_mock()
        call_seq = iter([
            json.dumps({"sha": "s1", "content": prev_pop_b64}).encode(),
            b'{"id":1}',
            json.dumps([[ev_a, fw_a]]).encode(),
            ev_data,
            "CKPT_PUT",
            b'',  # DELETE fw
            json.dumps([[ev_a]]).encode(),  # live Stage-C check
            b'',  # DELETE ev
            subprocess.CalledProcessError(1, "gh"),  # Final PUT fails on attempt 0
            # Attempt 1 reads checkpoint with pending_deletes + empty release -> recovers & publishes empty index!
            "READ_CKPT",
            b'{"id":1}',
            b'[[]]',
            b'{}',
        ])
        def scripted_gh(route, *args, body=None):
            nxt = next(call_seq)
            if nxt == "CKPT_PUT":
                saved_ckpt["content"] = body["content"]
                return b'{"content":{"sha":"ckptsha"}}'
            if nxt == "READ_CKPT":
                return json.dumps({"sha": "ckptsha", "content": saved_ckpt["content"]}).encode()
            if isinstance(nxt, Exception):
                raise nxt
            return nxt
        api.side_effect = scripted_gh
        custom_index.refresh()
        ckpt_obj = json.loads(base64.b64decode(saved_ckpt["content"]).decode())
        self.assertTrue(ckpt_obj["pending_deletes"][0]["final_removal"])
        final_put = api.call_args_list[-1]
        final_obj = json.loads(base64.b64decode(final_put.kwargs["body"]["content"]).decode())
        self.assertEqual(final_obj["assets"], [])
        self.assertNotIn("pending_deletes", final_obj)

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_r4_mixed_groups_blob_error_replacement_and_pending_starter_deferral(self, api, sleep, exists):
        old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_ts = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sa = "doanduy-custom-ga-sqm-run10"
        sb = "doanduy-custom-gb-sqm-run20"
        ev_a = _ev_asset(sa, 1, "a" * 64, old_ts)
        fw_a = _file_asset(f"{sa}-sysupgrade.bin", 2, old_ts)
        ev_b = _ev_asset(sb, 3, "b" * 64, fresh_ts)
        fw_b = _file_asset(f"{sb}-sysupgrade.bin", 4, fresh_ts)
        ev_a_data = json.dumps({"profile": "ga", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64}).encode()
        ev_b_data = json.dumps({"profile": "gb", "image": fw_b["name"], "imagebuilder_sha256": "b" * 64}).encode()

        # R4-1: Staggered expiration — A fails while B is fresh, then B expires & deletes while A fails again,
        # then A deletes on Refresh 3 and publishes empty index cleanly!
        state = {"index_obj": {"schema": 2, "updated_at": old_ts, "assets": [{"name": fw_a["name"], "browser_download_url": fw_a["browser_download_url"], "updated_at": old_ts, "size": 1024}, {"name": fw_b["name"], "browser_download_url": fw_b["browser_download_url"], "updated_at": fresh_ts, "size": 1024}], "evidence": {}}, "assets": [ev_a, fw_a, ev_b, fw_b], "fail_id": 2}
        def sim_gh(route, *args, body=None):
            if route.endswith("/contents/" + custom_index.INDEX) and "--method" not in args:
                raw = json.dumps(state["index_obj"]).encode()
                return json.dumps({"sha": "sha1", "content": base64.b64encode(raw).decode()}).encode()
            if route.endswith("/contents/" + custom_index.INDEX) and "PUT" in args:
                state["index_obj"] = json.loads(base64.b64decode(body["content"]).decode())
                return b'{"content":{"sha":"sha2"}}'
            if route.endswith("/releases/tags/custom-roms"):
                return b'{"id":1}'
            if "/assets?per_page=100" in route:
                return json.dumps([state["assets"]]).encode()
            if "/releases/assets/" in route and "--method" not in args:
                aid = int(route.rsplit("/", 1)[-1])
                return ev_a_data if aid == 1 else ev_b_data
            if "/releases/assets/" in route and "DELETE" in args:
                aid = int(route.rsplit("/", 1)[-1])
                if aid == state["fail_id"]:
                    raise RuntimeError("transient primary delete failure")
                state["assets"] = [a for a in state["assets"] if a["id"] != aid]
                return b''
            raise AssertionError(f"Unexpected call: {route} {args}")
        api.side_effect = sim_gh
        custom_index.refresh()  # R1: A fails (non-final), B kept
        self.assertEqual([a["id"] for a in state["assets"]], [1, 2, 3, 4])
        self.assertFalse(state["index_obj"]["pending_deletes"][0]["final_removal"])
        # Expire B and keep failing A -> B deleted, A upgraded to final_removal=True!
        state["assets"][2] = _ev_asset(sb, 3, "b" * 64, old_ts)
        state["assets"][3] = _file_asset(f"{sb}-sysupgrade.bin", 4, old_ts)
        custom_index.refresh()
        self.assertEqual([a["id"] for a in state["assets"]], [1, 2])
        self.assertTrue(state["index_obj"]["pending_deletes"][0]["final_removal"])
        # R4-6: Starter asset appears while A is pending final -> defer ALL DELETEs!
        state["assets"].append(_file_asset("doanduy-custom-starter.bin", 5, old_ts, state="starter"))
        state["fail_id"] = None
        custom_index.refresh()
        self.assertEqual(sorted(a["id"] for a in state["assets"]), [1, 2, 5])
        # Starter resolves -> A deletes & empty index publishes!
        state["assets"] = [a for a in state["assets"] if a["id"] != 5]
        custom_index.refresh()
        self.assertEqual(state["assets"], [])
        self.assertEqual(state["index_obj"]["assets"], [])
        self.assertNotIn("pending_deletes", state["index_obj"])

        # R4-2: Unreadable previous index blob MUST abort refresh() before any DELETE or PUT!
        api.reset_mock()
        api.side_effect = [
            json.dumps({"sha": "b1", "content": "", "encoding": "none", "size": 2000000}).encode(),
            subprocess.CalledProcessError(1, "gh"),
            json.dumps({"sha": "b1", "content": "", "encoding": "none", "size": 2000000}).encode(),
            subprocess.CalledProcessError(1, "gh"),
            json.dumps({"sha": "b1", "content": "", "encoding": "none", "size": 2000000}).encode(),
            subprocess.CalledProcessError(1, "gh"),
        ]
        with self.assertRaises(subprocess.CalledProcessError):
            custom_index.refresh()
        self.assertFalse(any("DELETE" in c.args or "PUT" in c.args for c in api.call_args_list))

        # R4-3: Replacement firmware ID uploaded under same stem suspends old pending deletion & preserves evidence!
        pending = {sa: {"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": True}}
        repl_fw = _file_asset(f"{sa}-sysupgrade.bin", 55, fresh_ts)
        rem_repl = custom_index.prune_release_groups(
            [ev_a, repl_fw],
            {sa: {"image": fw_a["name"]}},
            lambda a: (_ for _ in ()).throw(AssertionError(f"Must not delete replacement group asset {a}")),
            pending_deletes=pending,
        )
        self.assertEqual({a["id"] for a in rem_repl}, {1, 55})
        self.assertEqual(pending, {})

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_r5_non_final_empty_checkpoint_decode_and_starter_deferral(self, api, sleep, exists):
        old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sa = "doanduy-custom-ga-sqm-run10"
        sb = "doanduy-custom-gb-sqm-run20"
        fw_a = _file_asset(f"{sa}-sysupgrade.bin", 2, old_ts)
        fw_b = _file_asset(f"{sb}-sysupgrade.bin", 4, old_ts)
        ev_a = _ev_asset(sa, 1, "a" * 64, old_ts)
        # R5-1: Non-final checkpoint encountering unexplained empty release MUST abort with 0 PUTs/DELETEs!
        non_final_idx = {
            "schema": 2,
            "updated_at": old_ts,
            "assets": [
                {"name": fw_a["name"], "browser_download_url": fw_a["browser_download_url"], "updated_at": old_ts, "size": 1024},
                {"name": fw_b["name"], "browser_download_url": fw_b["browser_download_url"], "updated_at": old_ts, "size": 1024},
            ],
            "evidence": {},
            "pending_deletes": [{"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": False}],
        }
        api.side_effect = [
            json.dumps({"sha": "nf1", "content": base64.b64encode(json.dumps(non_final_idx).encode()).decode()}).encode(),
            b'{"id":1}',
            b'[[]]',
        ]
        with self.assertRaises(ValueError):
            custom_index.refresh()
        self.assertFalse(any("PUT" in c.args or "DELETE" in c.args for c in api.call_args_list))

        # R4-2: Empty content with size 0, missing content/size, and malformed pending_deletes all retry 3x & abort!
        for bad_resp in (
            {"sha": "e1", "content": "", "size": 0},
            {"sha": "e2"},
            {"sha": "e3", "content": base64.b64encode(json.dumps({
                "schema": 2, "updated_at": old_ts, "assets": [], "evidence": {},
                "pending_deletes": [{"stem": sa, "optional_ids": [], "primary_ids": ["bad"], "evidence_id": 1, "final_removal": True}],
            }).encode()).decode()},
        ):
            api.reset_mock()
            api.side_effect = [json.dumps(bad_resp).encode()] * 3
            with self.assertRaises(ValueError):
                custom_index.refresh()
            self.assertFalse(any("PUT" in c.args or "DELETE" in c.args for c in api.call_args_list))

        # R4-6 / N5: Hidden evidence with prev assets=[] AND disappeared pending members both defer cleanly with starter!
        starter = _file_asset("doanduy-custom-starter.bin", 99, old_ts, state="starter")
        hidden_idx = {
            "schema": 2, "updated_at": old_ts, "assets": [], "evidence": {},
            "pending_deletes": [{"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": True}],
        }
        hidden_b64 = base64.b64encode(json.dumps(hidden_idx).encode()).decode()
        for rel_assets in ([ev_a, starter], [starter]):
            api.reset_mock()
            seq = [
                json.dumps({"sha": "h1", "content": hidden_b64}).encode(),
                b'{"id":1}',
                json.dumps([rel_assets]).encode(),
            ]
            if ev_a in rel_assets:
                seq.append(json.dumps({"profile": "ga", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64}).encode())
            api.side_effect = seq
            custom_index.refresh()
            self.assertFalse(any("PUT" in c.args or "DELETE" in c.args for c in api.call_args_list))

    def test_r4_3_and_r5_3_starter_live_revalidation_and_suspended_incomplete_replacements(self):
        now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        old_ts = (now - timedelta(days=30)).isoformat().replace("+00:00", "Z")
        fresh_ts = (now - timedelta(minutes=2)).isoformat().replace("+00:00", "Z")
        sa = "doanduy-custom-ga-sqm-run10"
        sb = "doanduy-custom-gb-sqm-run20"
        ev_a = _ev_asset(sa, 1, "a" * 64, old_ts)
        fw_a = _file_asset(f"{sa}-sysupgrade.bin", 2, old_ts)
        ev_b = _ev_asset(sb, 3, "b" * 64, fresh_ts)
        fw_b = _file_asset(f"{sb}-sysupgrade.bin", 4, fresh_ts)

        # 1. Starter replacement firmware ID 5 while retained [3, 4] exist -> 0 DELETEs, suspended & hidden!
        pending = {sa: {"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": False}}
        repl_starter = _file_asset(f"{sa}-sysupgrade.bin", 5, fresh_ts, state="starter")
        plan = custom_index.plan_prune_groups([ev_a, repl_starter, ev_b, fw_b], {}, now=now, pending_deletes=pending)
        self.assertEqual(plan["executable_pending"], {})
        self.assertTrue(plan["active_pending"][sa]["suspended"])
        idx = custom_index.make_index([ev_a, repl_starter, ev_b, fw_b], lambda a: {"imagebuilder_sha256": "b" * 64}, pending_deletes=plan["serialized_pending"])
        self.assertEqual({r["name"] for r in idx["assets"]}, {ev_b["name"], fw_b["name"]})
        # Once ID 5 becomes uploaded, pending clears and [1, 5, 3, 4] all survive!
        repl_up = _file_asset(f"{sa}-sysupgrade.bin", 5, fresh_ts, state="uploaded")
        plan2 = custom_index.plan_prune_groups([ev_a, repl_up, ev_b, fw_b], {sa: {"image": fw_a["name"]}, sb: {"image": fw_b["name"]}}, now=now, pending_deletes=plan["serialized_pending"])
        self.assertEqual(plan2["active_pending"], {})

        # 2. Live replacement appearing mid-execute_prune_plan after primary ID 2 deleted aborts Stage C!
        plan_exec = custom_index.plan_prune_groups([ev_a, fw_a, ev_b, fw_b], {sa: {"image": fw_a["name"]}, sb: {"image": fw_b["name"]}}, now=now, pending_deletes=pending)
        deleted = []
        rem, still_p, _ = custom_index.execute_prune_plan(
            [ev_a, fw_a, ev_b, fw_b], plan_exec,
            lambda a: deleted.append(a["id"]),
            fetch_assets=lambda: [ev_a, _file_asset(f"{sa}-sysupgrade.bin", 5, fresh_ts, state="starter"), ev_b, fw_b],
        )
        self.assertEqual(deleted, [2])
        self.assertIn(1, {a["id"] for a in rem})
        self.assertIn(5, {a["id"] for a in rem})
        self.assertTrue(still_p[sa]["suspended"])

        # 3. R5-3: Independent replacement of manifest, sha256sums, and evidence while primary is absent!
        for rep_name in (f"{sa}.manifest", f"{sa}.sha256sums", f"{sa}.evidence.json"):
            with self.subTest(rep_name=rep_name):
                is_ev_rep = rep_name.endswith(".evidence.json")
                base_fresh = [_file_asset(rep_name, 7, fresh_ts), ev_b, fw_b] if is_ev_rep else [ev_a, _file_asset(rep_name, 7, fresh_ts), ev_b, fw_b]
                base_old = [_file_asset(rep_name, 7, old_ts), ev_b, fw_b] if is_ev_rep else [ev_a, _file_asset(rep_name, 7, old_ts), ev_b, fw_b]
                expected_del = {7} if is_ev_rep else {1, 7}
                p_fresh = custom_index.plan_prune_groups(
                    base_fresh,
                    {sa: {"image": fw_a["name"]}, sb: {"image": fw_b["name"]}},
                    now=now, pending_deletes=pending,
                )
                self.assertTrue(p_fresh["active_pending"][sa]["suspended"])
                self.assertEqual(p_fresh["executable_pending"], {})
                idx_s = custom_index.make_index(
                    base_fresh,
                    lambda a: {"imagebuilder_sha256": "b" * 64},
                    pending_deletes=p_fresh["serialized_pending"],
                )
                self.assertEqual({r["name"] for r in idx_s["assets"]}, {ev_b["name"], fw_b["name"]})
                # Past grace with no primary & no starter -> un-suspends and folds orphan ID 7 for cleanup!
                p_old = custom_index.plan_prune_groups(
                    base_old,
                    {sa: {"image": fw_a["name"]}, sb: {"image": fw_b["name"]}},
                    now=now, pending_deletes=p_fresh["serialized_pending"],
                )
                self.assertIn(sa, p_old["executable_pending"])
                self.assertFalse(p_old["active_pending"][sa].get("suspended", False))
                d_ids = []
                rem_o, still_o, _ = custom_index.execute_prune_plan(base_old, p_old, lambda a: d_ids.append(a["id"]))
                self.assertEqual(set(d_ids), expected_del)
                self.assertEqual({a["id"] for a in rem_o}, {3, 4})
                self.assertEqual(still_o, {})

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_r6_merge_gates_interrupted_final_replacement_fw_live_ev_and_ownership(self, api, sleep, exists):
        now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        old_ts = (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        over_grace_ts = (now - timedelta(minutes=16)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_ts = (now - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sa = "doanduy-custom-ga-sqm-run10"
        sb = "doanduy-custom-gb-sqm-run20"
        ev_a = _ev_asset(sa, 1, "a" * 64, old_ts)
        fw_a = _file_asset(f"{sa}-sysupgrade.bin", 2, old_ts)
        ev_b = _ev_asset(sb, 3, "b" * 64, old_ts)
        fw_b = _file_asset(f"{sb}-sysupgrade.bin", 4, old_ts)

        # Gate 1 (R6-1): Process crash right after Group A finishes deleting in an authorized 2-group final plan.
        state = {
            "index_obj": {
                "schema": 2, "updated_at": old_ts,
                "assets": [
                    {"name": fw_a["name"], "browser_download_url": fw_a["browser_download_url"], "updated_at": old_ts, "size": 1024},
                    {"name": ev_a["name"], "browser_download_url": ev_a["browser_download_url"], "updated_at": old_ts, "size": 100},
                    {"name": fw_b["name"], "browser_download_url": fw_b["browser_download_url"], "updated_at": old_ts, "size": 1024},
                    {"name": ev_b["name"], "browser_download_url": ev_b["browser_download_url"], "updated_at": old_ts, "size": 100},
                ],
                "evidence": {},
            },
            "assets": [ev_a, fw_a, ev_b, fw_b],
            "crash_after_a": True,
        }
        ev_by_id = {
            1: {"profile": "owner1", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64},
            3: {"profile": "ownerb", "image": fw_b["name"], "imagebuilder_sha256": "b" * 64},
        }
        def sim_crash(route, *args, body=None):
            if route.endswith("/contents/" + custom_index.INDEX) and "--method" not in args:
                return json.dumps({"sha": "s1", "content": base64.b64encode(json.dumps(state["index_obj"]).encode()).decode()}).encode()
            if route.endswith("/contents/" + custom_index.INDEX) and "PUT" in args:
                state["index_obj"] = json.loads(base64.b64decode(body["content"]).decode())
                return b'{"content":{"sha":"s2"}}'
            if route.endswith("/releases/tags/custom-roms"):
                return b'{"id":1}'
            if "/assets?per_page=100" in route:
                return json.dumps([state["assets"]]).encode()
            if "/releases/assets/" in route and "--method" not in args:
                return json.dumps(ev_by_id[int(route.rsplit("/", 1)[-1])]).encode()
            if "/releases/assets/" in route and "DELETE" in args:
                aid = int(route.rsplit("/", 1)[-1])
                state["assets"] = [a for a in state["assets"] if a["id"] != aid]
                if state["crash_after_a"] and aid == 1:
                    state["crash_after_a"] = False
                    raise KeyboardInterrupt("simulated hard crash after deleting A")
                return b''
            raise AssertionError(f"Unexpected call: {route} {args}")
        api.side_effect = sim_crash
        with self.assertRaises(KeyboardInterrupt):
            custom_index.refresh()  # Hard crash after A [2, 1] deleted, leaving checkpoint [A(final), B(final)]!
        self.assertEqual([a["id"] for a in state["assets"]], [3, 4])
        self.assertEqual(len(state["index_obj"]["pending_deletes"]), 2)
        custom_index.refresh()
        self.assertEqual(state["assets"], [])
        self.assertEqual(state["index_obj"]["assets"], [])
        self.assertNotIn("pending_deletes", state["index_obj"])

        # Gate 2 (R6-2): Replacement primary firmware ID 5 (no evidence) survives at both 2m AND 16m!
        pending_fw = {sa: {"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": False}}
        ev_b_keep = _ev_asset(sb, 3, "b" * 64, fresh_ts)
        fw_b_keep = _file_asset(f"{sb}-sysupgrade.bin", 4, fresh_ts)
        for age_ts in (fresh_ts, over_grace_ts):
            repl_fw = _file_asset(f"{sa}-sysupgrade.bin", 5, age_ts)
            p_fw = custom_index.plan_prune_groups([repl_fw, ev_b_keep, fw_b_keep], {sb: {"image": fw_b_keep["name"]}}, now=now, pending_deletes=pending_fw)
            self.assertTrue(p_fw["active_pending"][sa]["suspended"])
            self.assertEqual(p_fw["executable_pending"], {})
            deleted = []
            rem_fw, still_fw, _ = custom_index.execute_prune_plan([repl_fw, ev_b_keep, fw_b_keep], p_fw, lambda a: deleted.append(a["id"]))
            self.assertEqual(deleted, [])
            self.assertIn(5, {a["id"] for a in rem_fw})
            self.assertTrue(still_fw[sa]["suspended"])

        # Gate 3 (R6-3): (a) Live replacement of BOTH evidence (1->7, digest 77, owner7) & primary (2->5) mid-prune!
        ev_7 = _ev_asset(sa, 7, "7" * 64, fresh_ts)
        fw_5 = _file_asset(f"{sa}-sysupgrade.bin", 5, fresh_ts)
        st3 = {
            "index_obj": {"schema": 2, "updated_at": old_ts, "assets": [], "evidence": {}, "pending_deletes": [{"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": False}]},
            "assets": [ev_a, fw_a, ev_b, fw_b],
            "swapped": False,
        }
        ev3 = {
            1: {"profile": "owner1", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64},
            3: {"profile": "ownerb", "image": fw_b["name"], "imagebuilder_sha256": "b" * 64},
            7: {"profile": "owner7", "image": fw_5["name"], "imagebuilder_sha256": "7" * 64},
        }
        def sim_r63(route, *args, body=None):
            if route.endswith("/contents/" + custom_index.INDEX) and "--method" not in args:
                return json.dumps({"sha": "s1", "content": base64.b64encode(json.dumps(st3["index_obj"]).encode()).decode()}).encode()
            if route.endswith("/contents/" + custom_index.INDEX) and "PUT" in args:
                st3["index_obj"] = json.loads(base64.b64decode(body["content"]).decode())
                return b'{"content":{"sha":"s2"}}'
            if route.endswith("/releases/tags/custom-roms"):
                return b'{"id":1}'
            if "/assets?per_page=100" in route:
                return json.dumps([st3["assets"]]).encode()
            if "/releases/assets/" in route and "--method" not in args:
                return json.dumps(ev3[int(route.rsplit("/", 1)[-1])]).encode()
            if "/releases/assets/" in route and "DELETE" in args:
                aid = int(route.rsplit("/", 1)[-1])
                st3["assets"] = [a for a in st3["assets"] if a["id"] != aid]
                if aid == 2 and not st3["swapped"]:
                    st3["swapped"] = True
                    st3["assets"] = [ev_7, fw_5, ev_b, fw_b]
                return b''
            raise AssertionError(f"Unexpected call: {route} {args}")
        api.side_effect = sim_r63
        for _ in range(3):
            custom_index.refresh()
        ev_rows = [r for r in st3["index_obj"]["assets"] if r["name"] == ev_a["name"]]
        self.assertEqual(len(ev_rows), 1)
        self.assertEqual(ev_rows[0]["sha256"], "7" * 64)
        self.assertEqual(st3["index_obj"]["evidence"][sa]["profile"], "owner7")

        # Gate 3 (b): Factory-only replacement while declared sysupgrade is absent keeps evidence & suspended!
        factory_5 = _file_asset(f"{sa}-factory.bin", 5, fresh_ts)
        p_fac = custom_index.plan_prune_groups([ev_a, fw_a, ev_b_keep, fw_b_keep], {sa: {"image": fw_a["name"]}, sb: {"image": fw_b_keep["name"]}}, now=now, pending_deletes=pending_fw)
        d_fac = []
        rem_fac, still_fac, _ = custom_index.execute_prune_plan(
            [ev_a, fw_a, ev_b_keep, fw_b_keep], p_fac, lambda a: d_fac.append(a["id"]),
            fetch_assets=lambda: [ev_a, factory_5, ev_b_keep, fw_b_keep],
            read_evidence=lambda a: {"profile": "owner1", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64},
            evidence_map={sa: {"profile": "owner1", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64}},
        )
        self.assertEqual(d_fac, [2])
        self.assertIn(1, {a["id"] for a in rem_fac})
        self.assertTrue(still_fac[sa]["suspended"])

        # Gate 5 (R6-5): (a) Suspended-only metadata replacement persists checkpoint with assets=[];
        # (b) Last unrelated group expiring during suspension deletes B and persists suspended A!
        fresh_real_ts = (datetime.now(timezone.utc) - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for rep_name in (f"{sa}.manifest", f"{sa}.sha256sums", f"{sa}.evidence.json"):
            with self.subTest(suspended_only=rep_name):
                st5 = {
                    "index_obj": {"schema": 2, "updated_at": old_ts, "assets": [], "evidence": {}, "pending_deletes": [{"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": True}]},
                    "assets": [ev_a, _file_asset(rep_name, 7, fresh_real_ts)],
                }
                def sim_r65(route, *args, body=None):
                    if route.endswith("/contents/" + custom_index.INDEX) and "--method" not in args:
                        return json.dumps({"sha": "s1", "content": base64.b64encode(json.dumps(st5["index_obj"]).encode()).decode()}).encode()
                    if route.endswith("/contents/" + custom_index.INDEX) and "PUT" in args:
                        st5["index_obj"] = json.loads(base64.b64decode(body["content"]).decode())
                        return b'{"content":{"sha":"s2"}}'
                    if route.endswith("/releases/tags/custom-roms"):
                        return b'{"id":1}'
                    if "/assets?per_page=100" in route:
                        return json.dumps([st5["assets"]]).encode()
                    if "/releases/assets/" in route and "--method" not in args:
                        return json.dumps({"profile": "ga", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64}).encode()
                    raise AssertionError(f"Unexpected call: {route} {args}")
                api.side_effect = sim_r65
                custom_index.refresh()
                custom_index.refresh()
                self.assertEqual(st5["index_obj"]["assets"], [])
                self.assertTrue(st5["index_obj"]["pending_deletes"][0]["suspended"])

        st5b = {
            "index_obj": {
                "schema": 2, "updated_at": old_ts,
                "assets": [{"name": fw_b["name"], "browser_download_url": fw_b["browser_download_url"], "updated_at": old_ts, "size": 1024}],
                "evidence": {},
                "pending_deletes": [{"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": False, "suspended": True}],
            },
            "assets": [ev_a, _file_asset(f"{sa}.manifest", 7, fresh_real_ts), ev_b, fw_b],
        }
        def sim_r65b(route, *args, body=None):
            if route.endswith("/contents/" + custom_index.INDEX) and "--method" not in args:
                return json.dumps({"sha": "s1", "content": base64.b64encode(json.dumps(st5b["index_obj"]).encode()).decode()}).encode()
            if route.endswith("/contents/" + custom_index.INDEX) and "PUT" in args:
                st5b["index_obj"] = json.loads(base64.b64decode(body["content"]).decode())
                return b'{"content":{"sha":"s2"}}'
            if route.endswith("/releases/tags/custom-roms"):
                return b'{"id":1}'
            if "/assets?per_page=100" in route:
                return json.dumps([st5b["assets"]]).encode()
            if "/releases/assets/" in route and "--method" not in args:
                return json.dumps(ev_by_id[int(route.rsplit("/", 1)[-1])]).encode()
            if "/releases/assets/" in route and "DELETE" in args:
                aid = int(route.rsplit("/", 1)[-1])
                st5b["assets"] = [a for a in st5b["assets"] if a["id"] != aid]
                return b''
            raise AssertionError(f"Unexpected call: {route} {args}")
        api.side_effect = sim_r65b
        custom_index.refresh()
        self.assertEqual({a["id"] for a in st5b["assets"]}, {1, 7})
        self.assertEqual(st5b["index_obj"]["assets"], [])
        self.assertTrue(st5b["index_obj"]["pending_deletes"][0]["suspended"])

        # Gate 6 (R4-2): pending_deletes=null, empty {}, duplicate stems, conflicting IDs, and cross-stem ownership!
        for bad_idx in (
            {"schema": 2, "updated_at": old_ts, "assets": [], "evidence": {}, "pending_deletes": None},
            {"schema": 2, "updated_at": old_ts, "assets": [], "evidence": {}, "pending_deletes": [
                {"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": False},
                {"stem": sa, "optional_ids": [], "primary_ids": [4], "evidence_id": 3, "final_removal": False},
            ]},
            {"schema": 2, "updated_at": old_ts, "assets": [], "evidence": {}, "pending_deletes": [
                {"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": False},
                {"stem": sb, "optional_ids": [], "primary_ids": [2], "evidence_id": 3, "final_removal": False},
            ]},
        ):
            api.reset_mock()
            api.side_effect = [json.dumps({"sha": "b", "content": base64.b64encode(json.dumps(bad_idx).encode()).decode()}).encode()] * 3
            with self.assertRaises(ValueError):
                custom_index.refresh()
            self.assertFalse(any("DELETE" in c.args or "PUT" in c.args for c in api.call_args_list))

        api.reset_mock()
        api.side_effect = [b'{}'] * 3
        with self.assertRaises(ValueError):
            custom_index.refresh()
        self.assertFalse(any("DELETE" in c.args or "PUT" in c.args for c in api.call_args_list))

        # Cross-stem live ownership: Group A record referencing healthy Group B primary ID 4 MUST abort!
        cross_idx = {
            "schema": 2, "updated_at": old_ts, "assets": [], "evidence": {},
            "pending_deletes": [{"stem": sa, "optional_ids": [], "primary_ids": [4], "evidence_id": 1, "final_removal": False}],
        }
        api.reset_mock()
        api.side_effect = [
            json.dumps({"sha": "cx", "content": base64.b64encode(json.dumps(cross_idx).encode()).decode()}).encode(),
            b'{"id":1}',
            json.dumps([[ev_a, fw_a, ev_b, fw_b]]).encode(),
            json.dumps(ev_by_id[1]).encode(),
            json.dumps(ev_by_id[3]).encode(),
        ]
        with self.assertRaises(ValueError):
            custom_index.refresh()
        self.assertFalse(any("DELETE" in c.args or "PUT" in c.args for c in api.call_args_list))

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_r8_merge_gates_list_only_nonfw_primary_ev_role_and_suspended_starter(self, api, sleep, exists):
        now = datetime.now(timezone.utc)
        old_ts = (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_ts = (now - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sa = "doanduy-custom-ga-sqm-run10"
        sb = "doanduy-custom-gb-sqm-run20"
        ev_a = _ev_asset(sa, 1, "a" * 64, old_ts)
        fw_a = _file_asset(f"{sa}-sysupgrade.bin", 2, old_ts)
        mf_a = _file_asset(f"{sa}.manifest", 6, old_ts)
        ev_b = _ev_asset(sb, 3, "b" * 64, old_ts)
        fw_b = _file_asset(f"{sb}-sysupgrade.bin", 4, old_ts)
        starter = _file_asset("doanduy-custom-starter.bin", 99, fresh_ts, state="starter")

        # Gate 1 (R7-1): Persisted dictionary-form pending_deletes ({} and populated) MUST abort with 0 writes!
        fresh_ev_a = _ev_asset(sa, 1, "a" * 64, fresh_ts)
        fresh_fw_a = _file_asset(f"{sa}-sysupgrade.bin", 2, fresh_ts)
        for bad_pd in (
            {},
            {sa: {"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": True}},
        ):
            idx_obj = {"schema": 2, "updated_at": fresh_ts, "assets": [], "evidence": {}, "pending_deletes": bad_pd}
            api.reset_mock()
            api.side_effect = [json.dumps({"sha": "d1", "content": base64.b64encode(json.dumps(idx_obj).encode()).decode()}).encode()] * 3
            with self.assertRaises(ValueError):
                custom_index.refresh()
            self.assertFalse(any("DELETE" in c.args or "PUT" in c.args for c in api.call_args_list))

        # Gate 2 (R7-2): Non-firmware declared primary (.manifest) is protected from pruning & keeps replacement suspended!
        p_bad_img = custom_index.plan_prune_groups([ev_a, fw_a, mf_a], {sa: {"image": mf_a["name"]}}, now=now)
        self.assertEqual(p_bad_img["executable_pending"], {})
        self.assertEqual(p_bad_img["active_pending"], {})
        pending_sa = {sa: {"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": False}}
        p_bad_repl = custom_index.plan_prune_groups(
            [_ev_asset(sa, 7, "7" * 64, fresh_ts), _file_asset(f"{sa}.manifest", 6, fresh_ts), _ev_asset(sb, 3, "b" * 64, fresh_ts), _file_asset(f"{sb}-sysupgrade.bin", 4, fresh_ts)],
            {sa: {"image": f"{sa}.manifest"}, sb: {"image": fw_b["name"]}},
            now=now, pending_deletes=pending_sa,
        )
        self.assertTrue(p_bad_repl["active_pending"][sa]["suspended"])

        # Gate 3 (R4-2): Evidence placed in optional_ids MUST abort before any DELETE or PUT!
        bad_role_idx = {
            "schema": 2, "updated_at": old_ts, "assets": [], "evidence": {},
            "pending_deletes": [{"stem": sa, "optional_ids": [1], "primary_ids": [2], "evidence_id": None, "final_removal": True}],
        }
        api.reset_mock()
        api.side_effect = [
            json.dumps({"sha": "r1", "content": base64.b64encode(json.dumps(bad_role_idx).encode()).decode()}).encode(),
            b'{"id":1}',
            json.dumps([[ev_a, fw_a]]).encode(),
            json.dumps({"profile": "ga", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64}).encode(),
        ]
        with self.assertRaises(ValueError):
            custom_index.refresh()
        self.assertFalse(any("DELETE" in c.args or "PUT" in c.args for c in api.call_args_list))

        # Gate 7 (R6-5 / N5): Suspended metadata replacements combined with starter defer cleanly with 0 writes & 0 errors!
        for case_assets in (
            [ev_a, _file_asset(f"{sa}.manifest", 7, fresh_ts), starter],
            [_ev_asset(sa, 7, "7" * 64, fresh_ts), _file_asset(f"{sa}.manifest", 8, fresh_ts), starter],
            [ev_a, _file_asset(f"{sa}.manifest", 7, fresh_ts), starter, ev_b, fw_b],
        ):
            idx_prev = {
                "schema": 2, "updated_at": old_ts,
                "assets": [{"name": fw_b["name"], "browser_download_url": fw_b["browser_download_url"], "updated_at": old_ts, "size": 1024}] if fw_b in case_assets else [],
                "evidence": {},
                "pending_deletes": [{"stem": sa, "optional_ids": [], "primary_ids": [2], "evidence_id": 1, "final_removal": fw_b not in case_assets}],
            }
            api.reset_mock()
            ev_resps = []
            for a_item in case_assets:
                if a_item.get("state") == "uploaded" and a_item["name"].endswith(".evidence.json"):
                    ev_resps.append(json.dumps({"profile": "ga", "image": fw_a["name"] if a_item["name"].startswith(sa) else fw_b["name"], "imagebuilder_sha256": "a" * 64}).encode())
            has_b = fw_b in case_assets
            api.side_effect = [
                json.dumps({"sha": "st1", "content": base64.b64encode(json.dumps(idx_prev).encode()).decode()}).encode(),
                b'{"id":1}',
                json.dumps([case_assets]).encode(),
                *ev_resps,
                *([b'{"content":{"sha":"st2"}}'] if has_b else []),
            ]
            custom_index.refresh()
            self.assertFalse(any("DELETE" in c.args for c in api.call_args_list))
            if has_b:
                put_calls = [c for c in api.call_args_list if "PUT" in c.args]
                self.assertEqual(len(put_calls), 1)
                saved = json.loads(base64.b64decode(put_calls[0].kwargs["body"]["content"]).decode())
                self.assertEqual({r["name"] for r in saved["assets"]}, {ev_b["name"], fw_b["name"]})
                self.assertTrue(saved["pending_deletes"][0]["suspended"])
            else:
                self.assertFalse(any("PUT" in c.args for c in api.call_args_list))

    @patch.dict("os.environ", GITHUB_REPOSITORY="example/test")
    @patch("custom_index.Path.exists", return_value=True)
    @patch("custom_index.time.sleep")
    @patch("custom_index.gh")
    def test_r9_merge_gates_malformed_primary_types_and_companion_ids(self, api, sleep, exists):
        old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sa = "doanduy-custom-ga-sqm-run10"
        ev_a = _ev_asset(sa, 1, "a" * 64, old_ts)
        fw_a = _file_asset(f"{sa}-sysupgrade.bin", 2, old_ts)
        mf_a = _file_asset(f"{sa}.manifest", 6, old_ts)

        # Gate 5 (R7-2 Ext A): Non-string/empty/null primary declarations MUST stay protected across full refresh()!
        for bad_image in ([mf_a["name"]], 42, {}, False, None, ""):
            with self.subTest(bad_image=bad_image):
                st = {"index_obj": {"schema": 2, "updated_at": old_ts, "assets": [], "evidence": {}}}
                raw_ev = json.dumps({"profile": "ga", "image": bad_image, "imagebuilder_sha256": "a" * 64}).encode()
                def sim_gh(route, *args, body=None, _raw=raw_ev):
                    if route.endswith("/contents/" + custom_index.INDEX) and "--method" not in args:
                        return json.dumps({"sha": "s1", "content": base64.b64encode(json.dumps(st["index_obj"]).encode()).decode()}).encode()
                    if route.endswith("/contents/" + custom_index.INDEX) and "PUT" in args:
                        st["index_obj"] = json.loads(base64.b64decode(body["content"]).decode())
                        return b'{"content":{"sha":"s2"}}'
                    if route.endswith("/releases/tags/custom-roms"):
                        return b'{"id":1}'
                    if "/assets?per_page=100" in route:
                        return json.dumps([[ev_a, fw_a, mf_a]]).encode()
                    if "/releases/assets/1" in route and "--method" not in args:
                        return _raw
                    raise AssertionError(f"Must not DELETE on malformed image={bad_image!r}: {route} {args}")
                api.side_effect = sim_gh
                custom_index.refresh()
                custom_index.refresh()
                self.assertEqual(len(st["index_obj"]["assets"]), 3)
                self.assertNotIn("_invalid_image", st["index_obj"]["evidence"][sa])

        # Gate 6 (R7-2 Ext B): Malformed companion IDs (None or "6") protect entire group with 0 PUTs & 0 DELETEs!
        for bad_cid in (None, "6"):
            with self.subTest(bad_companion_id=bad_cid):
                bad_mf = _file_asset(f"{sa}.manifest", bad_cid, old_ts)
                raw_good_ev = json.dumps({"profile": "ga", "image": fw_a["name"], "imagebuilder_sha256": "a" * 64}).encode()
                p = custom_index.plan_prune_groups([ev_a, fw_a, bad_mf], {sa: {"image": fw_a["name"]}})
                self.assertEqual(p["executable_pending"], {})
                self.assertEqual(p["active_pending"], {})
                idx_prev = {"schema": 2, "updated_at": old_ts, "assets": [], "evidence": {}}
                api.reset_mock()
                api.side_effect = [
                    json.dumps({"sha": "s1", "content": base64.b64encode(json.dumps(idx_prev).encode()).decode()}).encode(),
                    b'{"id":1}',
                    json.dumps([[ev_a, fw_a, bad_mf]]).encode(),
                    raw_good_ev,
                    b'{"content":{"sha":"s2"}}',
                ]
                custom_index.refresh()
                self.assertFalse(any("DELETE" in c.args for c in api.call_args_list))
                for c in api.call_args_list:
                    if "PUT" in c.args:
                        saved = json.loads(base64.b64decode(c.kwargs["body"]["content"]).decode())
                        self.assertNotIn("pending_deletes", saved)
