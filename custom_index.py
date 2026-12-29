"""Refresh the public custom firmware index from a single GitHub release."""
import base64
from datetime import datetime, timedelta, timezone
import json
import math
import os
import re
import subprocess
import time
from pathlib import Path

INDEX = "catalog/custom-roms-index.json"
ASSET_NAME_RE = re.compile(r"doanduy-[A-Za-z0-9_.+-]+")
SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
SHA256_DIGEST_RE = re.compile(r"sha256:([0-9a-f]{64})")
RUN_STEM_RE = re.compile(r"-run(\d+)$")
FS_PREFIX = r"(?:(?:squashfs|ext4|initramfs|ubifs|erofs|f2fs|jffs2(?:-(?:64|128)k)?)-)?"
IMG_TYPES = r"(?:sysupgrade|factory|combined-efi|combined|initramfs(?:-kernel)?|kernel|recovery)"
FW_EXTS = (".bin", ".itb", ".ubi", ".img.gz")
META_SUFFIXES = (".evidence.json", ".manifest", ".sha256sums")
FW_SUFFIX_RE = re.compile(rf"-{FS_PREFIX}{IMG_TYPES}$", re.I)
FW_TAIL_RE = re.compile(rf"(-{FS_PREFIX}{IMG_TYPES})(\.(?:bin|itb|ubi|img\.gz))$", re.I)
ALLOWED_TIMING_KEYS = frozenset(("extract_s", "make_info_s", "make_image_s", "verify_s", "total_s"))
SCALAR_EVIDENCE_FIELDS = (
    "profile",
    "target",
    "ib_tag",
    "run_id",
    "image",
    "image_sha256",
    "imagebuilder_sha256",
    "source_commit",
)
MAX_GROUPS = 140
MAX_TOTAL_ASSETS = 750
MAX_AGE = timedelta(days=14)
RECENT_GRACE = timedelta(minutes=15)
_CURATED_PACKAGES = None
_PENDING_DELETE_IDS = set()


def _curated_packages():
    global _CURATED_PACKAGES
    if _CURATED_PACKAGES is not None:
        return _CURATED_PACKAGES
    pkgs = set()
    cat_dir = Path(__file__).resolve().parent / "catalog"
    for fn in ("batch1-selection.json", "luci-selection.json", "zx7981pd-selection.json"):
        fp = cat_dir / fn
        if not fp.is_file():
            continue
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for item in data.get("packages") or []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                pkgs.add(item["name"])
            elif isinstance(item, str):
                pkgs.add(item)
    _CURATED_PACKAGES = frozenset(pkgs)
    return _CURATED_PACKAGES


def gh(route, *args, body=None):
    cmd = ["gh", "api", route, *args]
    if body is not None:
        cmd += ["--input", "-"]
    return subprocess.check_output(cmd, input=None if body is None else json.dumps(body).encode())


def _parse_ts(raw):
    if not isinstance(raw, str) or not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _extract_sha256(asset):
    m = SHA256_DIGEST_RE.fullmatch(asset.get("digest") or "")
    return m.group(1) if m else ""


def _parse_custom_asset(name):
    if not isinstance(name, str) or not ASSET_NAME_RE.fullmatch(name):
        return None
    low = name.lower()
    for suf in META_SUFFIXES:
        if low.endswith(suf):
            return name[: -len(suf)], "meta"
    m = FW_TAIL_RE.search(name)
    if m:
        return name[: m.start()], "fw"
    for ext in FW_EXTS:
        if low.endswith(ext):
            base = name[: -len(ext)]
            if not RUN_STEM_RE.search(base) and FW_SUFFIX_RE.search(base):
                return base, "legacy_fw"
            return None
    return None


def _asset_build_stem(name):
    parsed = _parse_custom_asset(name)
    return parsed[0] if parsed is not None else ""


def _extract_run_id(stem):
    m = RUN_STEM_RE.search(str(stem or ""))
    return m.group(1) if m else ""


def _belongs_to_stem(asset_name, ev_stem):
    parsed = _parse_custom_asset(asset_name)
    if parsed is None or not isinstance(ev_stem, str) or not ev_stem:
        return False
    stem, kind = parsed
    if RUN_STEM_RE.search(ev_stem):
        return kind in ("meta", "fw") and stem == ev_stem
    if RUN_STEM_RE.search(stem):
        return False
    if stem == ev_stem:
        return True
    if kind == "fw":
        low = asset_name.lower()
        for ext in FW_EXTS:
            if low.endswith(ext):
                return asset_name[: -len(ext)] == ev_stem
    return False


def sanitize_evidence_entry(source):
    if not isinstance(source, dict):
        return {"custom_lan_ip": False, "custom_hostname": False}
    entry = {}
    for k in SCALAR_EVIDENCE_FIELDS:
        if k in source:
            v = source[k]
            if isinstance(v, str) or (k == "run_id" and isinstance(v, int) and not isinstance(v, bool)):
                entry[k] = v
    raw_req = source.get("requested")
    if isinstance(raw_req, list):
        curated = _curated_packages()
        entry["requested"] = [x for x in raw_req if isinstance(x, str) and x in curated]
    raw_timings = source.get("timings")
    if isinstance(raw_timings, dict):
        entry["timings"] = {
            k: v
            for k, v in raw_timings.items()
            if isinstance(k, str)
            and k in ALLOWED_TIMING_KEYS
            and isinstance(v, (int, float))
            and not isinstance(v, bool)
            and math.isfinite(v)
            and v >= 0
        }
    raw_extra = source.get("extra_images")
    if isinstance(raw_extra, list):
        safe_extra = []
        for item in raw_extra:
            nm = item.get("name") if isinstance(item, dict) else item
            if isinstance(nm, str) and ASSET_NAME_RE.fullmatch(nm):
                safe_extra.append({"name": nm})
        if safe_extra:
            entry["extra_images"] = safe_extra
    for field in ("lan_ip", "hostname"):
        entry["custom_" + field] = bool(source.get(field) or source.get("custom_" + field))
    return entry


def _build_prev_evidence_cache(prev_index):
    if not isinstance(prev_index, dict) or prev_index.get("schema") != 2:
        return {}, {}
    prev_assets = prev_index.get("assets")
    prev_ev = prev_index.get("evidence")
    if not isinstance(prev_assets, list) or not isinstance(prev_ev, dict):
        return {}, {}
    prev_sha = {}
    for a in prev_assets:
        if not isinstance(a, dict):
            continue
        nm = a.get("name")
        sha = a.get("sha256")
        if (
            isinstance(nm, str)
            and nm.endswith(".evidence.json")
            and ASSET_NAME_RE.fullmatch(nm)
            and isinstance(sha, str)
            and SHA256_HEX_RE.fullmatch(sha)
        ):
            prev_sha[nm] = sha
    return prev_sha, prev_ev


def _collect_evidence(assets, read, prev_index=None):
    prev_sha, prev_ev = _build_prev_evidence_cache(prev_index)
    evidence = {}
    for asset in assets:
        name = asset.get("name") or ""
        if asset.get("state") != "uploaded" or not ASSET_NAME_RE.fullmatch(name):
            continue
        if not name.endswith(".evidence.json"):
            continue
        stem = name.removesuffix(".evidence.json")
        sha = _extract_sha256(asset)
        cached = prev_ev.get(stem) if (sha and sha == prev_sha.get(name)) else None
        if (
            isinstance(cached, dict)
            and isinstance(cached.get("imagebuilder_sha256"), str)
            and cached["imagebuilder_sha256"].strip()
        ):
            source = cached
        else:
            source = read(asset)
        evidence[stem] = sanitize_evidence_entry(source)
    return evidence


def make_index(
    assets,
    read,
    prev_index=None,
    evidence_map=None,
    allow_empty=False,
    now=None,
    pending_delete_ids=None,
):
    prev_sha, prev_ev = ({}, {}) if evidence_map is not None else _build_prev_evidence_cache(prev_index)
    pending_set = sorted(
        {
            int(x)
            for x in (pending_delete_ids or ())
            if isinstance(x, int) and not isinstance(x, bool)
        }
    )
    pending_lookup = set(pending_set)
    files, evidence = [], {}
    for asset in assets:
        name = asset["name"]
        if asset["state"] != "uploaded" or not ASSET_NAME_RE.fullmatch(name):
            continue
        aid = asset.get("id")
        if name.endswith(".evidence.json") and isinstance(aid, int) and not isinstance(aid, bool) and aid in pending_lookup:
            continue
        row = {k: asset[k] for k in ("name", "browser_download_url", "updated_at", "size")}
        sha = _extract_sha256(asset)
        if sha:
            row["sha256"] = sha
        files.append(row)
        if not name.endswith(".evidence.json"):
            continue
        stem = name.removesuffix(".evidence.json")
        if evidence_map is not None and stem in evidence_map:
            evidence[stem] = sanitize_evidence_entry(evidence_map[stem])
            continue
        cached = prev_ev.get(stem) if (sha and sha == prev_sha.get(name)) else None
        if (
            isinstance(cached, dict)
            and isinstance(cached.get("imagebuilder_sha256"), str)
            and cached["imagebuilder_sha256"].strip()
        ):
            source = cached
        else:
            source = read(asset)
        evidence[stem] = sanitize_evidence_entry(source)
    if not files:
        if allow_empty:
            prev_pending = []
            if isinstance(prev_index, dict) and isinstance(prev_index.get("pending_delete_ids"), list):
                prev_pending = sorted(
                    {int(x) for x in prev_index["pending_delete_ids"] if isinstance(x, int) and not isinstance(x, bool)}
                )
            if (
                isinstance(prev_index, dict)
                and prev_index.get("schema") == 2
                and prev_index.get("assets") == []
                and prev_index.get("evidence") == {}
                and prev_pending == pending_set
                and isinstance(prev_index.get("updated_at"), str)
                and prev_index["updated_at"]
            ):
                ts = prev_index["updated_at"]
            else:
                ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            out = {"schema": 2, "updated_at": ts, "assets": [], "evidence": {}}
            if pending_set:
                out["pending_delete_ids"] = pending_set
            return out
        raise ValueError("No published custom ROM assets")
    out = {"schema": 2, "updated_at": max(a["updated_at"] for a in files),
           "assets": files, "evidence": evidence}
    if pending_set:
        out["pending_delete_ids"] = pending_set
    return out


def prune_release_groups(
    assets,
    evidence_by_stem,
    delete_asset,
    now=None,
    max_groups=MAX_GROUPS,
    max_total_assets=MAX_TOTAL_ASSETS,
    max_age=MAX_AGE,
    recent_grace=RECENT_GRACE,
    pending_delete_ids=None,
):
    """Prune complete old build groups atomically by immutable asset ID.

    Unclaimed, ambiguous, incomplete, non-uploaded, unparseable-timestamp, or
    recent (<15 min) assets are protected and counted against max_total_assets
    headroom. Each group deletes optional companions -> primary firmware ->
    evidence sequentially, stopping that group on the first failure. Any
    evidence-only survivor whose delete fails after firmware removal is tracked
    in pending_delete_ids and retried first on the next pass.
    """
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    def asset_key(a):
        return ("id", a["id"]) if "id" in a and a["id"] is not None else ("obj", id(a))

    use_global_pending = pending_delete_ids is None
    eff_pending = {
        int(x)
        for x in (_PENDING_DELETE_IDS if use_global_pending else pending_delete_ids)
        if isinstance(x, int) and not isinstance(x, bool)
    }
    present_ids = {
        a["id"] for a in assets if isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool)
    }
    eff_pending &= present_ids
    deleted_keys = set()
    protected_keys = set()

    # Pass 0: Retry any evidence-only survivors whose firmware was already removed.
    for a in assets:
        aid = a.get("id")
        if isinstance(aid, int) and not isinstance(aid, bool) and aid in eff_pending:
            try:
                delete_asset(a)
                deleted_keys.add(asset_key(a))
                eff_pending.discard(aid)
            except Exception as exc:
                protected_keys.add(asset_key(a))
                print(f">> [PRUNE] Failed retrying pending asset {a.get('name')} (id={aid}): {exc}", flush=True)

    active_assets = [a for a in assets if asset_key(a) not in deleted_keys]
    uploaded_by_name = {}
    for a in active_assets:
        aid = a.get("id")
        if isinstance(aid, int) and not isinstance(aid, bool) and aid in eff_pending:
            protected_keys.add(asset_key(a))
            continue
        nm = a.get("name") or ""
        if a.get("state") == "uploaded" and ASSET_NAME_RE.fullmatch(nm):
            uploaded_by_name[nm] = a
        else:
            protected_keys.add(asset_key(a))

    ev_stems = sorted(
        (nm.removesuffix(".evidence.json") for nm in uploaded_by_name if nm.endswith(".evidence.json")),
        key=len,
        reverse=True,
    )

    # Determine unique ownership strictly by full normalized build stem.
    owners_by_name = {}
    ambiguous_stems = set()
    for nm, a in uploaded_by_name.items():
        owners = [s for s in ev_stems if _belongs_to_stem(nm, s)]
        owners_by_name[nm] = owners
        if len(owners) != 1:
            protected_keys.add(asset_key(a))
            if len(owners) > 1:
                ambiguous_stems.update(owners)

    claimed_keys = set()
    groups = {}

    for stem in ev_stems:
        ev = evidence_by_stem.get(stem) or {}
        g_names = []
        for exact_nm in (f"{stem}.evidence.json", f"{stem}.manifest", f"{stem}.sha256sums"):
            if exact_nm in uploaded_by_name and owners_by_name.get(exact_nm) == [stem]:
                g_names.append(exact_nm)
        primary_img = ev.get("image") if isinstance(ev.get("image"), str) else ""
        if primary_img and primary_img in uploaded_by_name and owners_by_name.get(primary_img) == [stem]:
            g_names.append(primary_img)
        for item in ev.get("extra_images") or []:
            ex_nm = item.get("name") if isinstance(item, dict) else item
            if isinstance(ex_nm, str) and ex_nm in uploaded_by_name and owners_by_name.get(ex_nm) == [stem]:
                g_names.append(ex_nm)
        group_assets = []
        seen_k = set()
        for nm in g_names:
            a = uploaded_by_name[nm]
            k = asset_key(a)
            if k not in seen_k and k not in claimed_keys:
                seen_k.add(k)
                claimed_keys.add(k)
                group_assets.append(a)
        groups[stem] = {"stem": stem, "ev": ev, "assets": group_assets}

    # Claim remaining companion assets uniquely belonging to this exact stem.
    for stem in ev_stems:
        g = groups[stem]
        for nm, a in uploaded_by_name.items():
            k = asset_key(a)
            if k in claimed_keys:
                continue
            if owners_by_name.get(nm) == [stem]:
                claimed_keys.add(k)
                g["assets"].append(a)

    for a in active_assets:
        k = asset_key(a)
        if k not in claimed_keys:
            protected_keys.add(k)

    prunable_groups = []
    age_cutoff = now - max_age
    grace_cutoff = now - recent_grace

    for stem, g in groups.items():
        g_assets = g["assets"]
        names_in_group = {a.get("name") or "" for a in g_assets}
        ev = g["ev"]
        primary_img = ev.get("image") if isinstance(ev.get("image"), str) else ""
        has_primary = (primary_img in names_in_group) if primary_img else any(n.lower().endswith(FW_EXTS) for n in names_in_group)
        timestamps = [_parse_ts(a.get("updated_at")) for a in g_assets]
        if (
            stem in ambiguous_stems
            or not has_primary
            or f"{stem}.evidence.json" not in names_in_group
            or not timestamps
            or any(t is None for t in timestamps)
        ):
            for a in g_assets:
                protected_keys.add(asset_key(a))
            continue
        max_ts = max(timestamps)
        if max_ts > grace_cutoff:
            for a in g_assets:
                protected_keys.add(asset_key(a))
            continue
        prunable_groups.append((max_ts, stem, g_assets, primary_img))

    prunable_groups.sort(key=lambda item: (item[0], item[1]), reverse=True)
    available_assets = max(0, max_total_assets - len(protected_keys))
    kept_assets = 0

    for idx, (max_ts, stem, g_assets, primary_img) in enumerate(prunable_groups):
        if (
            idx < max_groups
            and max_ts >= age_cutoff
            and (kept_assets + len(g_assets)) <= available_assets
        ):
            kept_assets += len(g_assets)
            continue

        ev_name = f"{stem}.evidence.json"
        ev_asset = next((a for a in g_assets if (a.get("name") or "") == ev_name), None)
        if ev_asset is None:
            continue
        primary_assets = [
            a for a in g_assets
            if a is not ev_asset and (
                (a.get("name") or "") == primary_img
                if primary_img
                else (a.get("name") or "").lower().endswith(FW_EXTS)
            )
        ]
        primary_keys = {asset_key(a) for a in primary_assets}
        optional_assets = sorted(
            (a for a in g_assets if a is not ev_asset and asset_key(a) not in primary_keys),
            key=lambda a: a.get("name") or "",
        )
        primary_assets.sort(key=lambda a: a.get("name") or "")

        # Stage A: optional companions first — abort this group on any failure.
        group_ok = True
        for a in optional_assets:
            try:
                delete_asset(a)
                deleted_keys.add(asset_key(a))
            except Exception as exc:
                print(f">> [PRUNE] Failed deleting companion {a.get('name')} (id={a.get('id')}): {exc}", flush=True)
                group_ok = False
                break
        if not group_ok:
            continue

        # Stage B: primary firmware — only after every optional companion succeeded.
        for a in primary_assets:
            try:
                delete_asset(a)
                deleted_keys.add(asset_key(a))
            except Exception as exc:
                print(f">> [PRUNE] Failed deleting primary {a.get('name')} (id={a.get('id')}): {exc}", flush=True)
                group_ok = False
                break
        if not group_ok:
            continue

        # Stage C: evidence last — record pending ID before delete so survivor retries next pass.
        ev_id = ev_asset.get("id")
        if isinstance(ev_id, int) and not isinstance(ev_id, bool):
            eff_pending.add(ev_id)
        try:
            delete_asset(ev_asset)
            deleted_keys.add(asset_key(ev_asset))
            if isinstance(ev_id, int) and not isinstance(ev_id, bool):
                eff_pending.discard(ev_id)
        except Exception as exc:
            print(f">> [PRUNE] Failed deleting evidence {ev_asset.get('name')} (id={ev_id}): {exc}", flush=True)

    if use_global_pending:
        _PENDING_DELETE_IDS.clear()
        _PENDING_DELETE_IDS.update(eff_pending)
    elif isinstance(pending_delete_ids, set):
        pending_delete_ids.clear()
        pending_delete_ids.update(eff_pending)

    return [a for a in assets if asset_key(a) not in deleted_keys]


def _decode_current_content(repo, current):
    if not isinstance(current, dict):
        return None
    raw_b64 = current.get("content") or ""
    if raw_b64:
        return base64.b64decode(raw_b64)
    sha = current.get("sha")
    if sha and (current.get("encoding") == "none" or int(current.get("size") or 0) > 0):
        blob = json.loads(gh(f"{repo}/git/blobs/{sha}"))
        blob_b64 = blob.get("content") or ""
        if blob_b64:
            return base64.b64decode(blob_b64)
    return None


def refresh():
    repo = "repos/" + os.environ["GITHUB_REPOSITORY"]
    route = repo + "/contents/" + INDEX
    carry_pending = set()
    for attempt in range(3):
        # Re-read the release after a concurrent update. Never merge deleted assets.
        current = json.loads(gh(route)) if Path(INDEX).exists() or attempt else {}
        prev_bytes = None
        prev_index = None
        if current:
            try:
                prev_bytes = _decode_current_content(repo, current)
                if prev_bytes:
                    prev_index = json.loads(prev_bytes.decode("utf-8"))
            except Exception as exc:
                print(f">> [INDEX] Ignoring unreadable previous index (will refresh evidence): {exc}", flush=True)
                prev_index = None

        run_pending_ids = set(carry_pending)
        if isinstance(prev_index, dict) and isinstance(prev_index.get("pending_delete_ids"), list):
            for x in prev_index["pending_delete_ids"]:
                if isinstance(x, int) and not isinstance(x, bool):
                    run_pending_ids.add(x)

        release = json.loads(gh(repo + "/releases/tags/custom-roms"))
        pages = json.loads(gh(f"{repo}/releases/{release['id']}/assets?per_page=100", "--paginate", "--slurp"))
        all_assets = [a for page in pages for a in page]

        def read(asset):
            return json.loads(gh(f"{repo}/releases/assets/{asset['id']}", "-H", "Accept: application/octet-stream"))

        def delete_asset(asset):
            gh(f"{repo}/releases/assets/{asset['id']}", "--method", "DELETE")

        evidence_map = _collect_evidence(all_assets, read, prev_index=prev_index)
        initial_uploaded = [
            a for a in all_assets
            if a.get("state") == "uploaded" and ASSET_NAME_RE.fullmatch(a.get("name") or "")
        ]
        has_non_uploaded = any(a.get("state") != "uploaded" for a in all_assets)
        remaining_assets = prune_release_groups(
            all_assets,
            evidence_map,
            delete_asset,
            pending_delete_ids=run_pending_ids,
        )
        carry_pending.update(run_pending_ids)
        rem_uploaded = [
            a for a in remaining_assets
            if a.get("state") == "uploaded"
            and ASSET_NAME_RE.fullmatch(a.get("name") or "")
            and a.get("id") not in run_pending_ids
        ]
        prev_was_empty = (
            isinstance(prev_index, dict)
            and prev_index.get("schema") == 2
            and prev_index.get("assets") == []
        )
        allow_empty = (not has_non_uploaded) and (
            (len(initial_uploaded) > 0 and len(rem_uploaded) == 0)
            or (prev_was_empty and len(all_assets) == 0)
            or bool(run_pending_ids)
        )
        index = make_index(
            remaining_assets,
            read,
            prev_index=prev_index,
            evidence_map=evidence_map,
            allow_empty=allow_empty,
            pending_delete_ids=run_pending_ids,
        )
        payload = (json.dumps(index, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
        if prev_bytes is not None and prev_bytes == payload:
            return
        body = {"message": "Sync published custom firmware index", "branch": "main",
                "content": base64.b64encode(payload).decode()}
        if current:
            body["sha"] = current["sha"]
        try:
            gh(route, "--method", "PUT", body=body)
            return
        except subprocess.CalledProcessError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


if __name__ == "__main__":
    refresh()
