"""Refresh the public custom firmware index from a single GitHub release."""
import base64
from datetime import datetime, timedelta, timezone
import json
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
PKG_NAME_RE = re.compile(r"[a-z0-9][a-z0-9+._-]{0,80}")
TIMING_KEY_RE = re.compile(r"[a-z0-9_]{1,40}")
FW_EXTS = (".bin", ".itb", ".ubi", ".img.gz")
FW_SUFFIX_RE = re.compile(
    r"-(?:squashfs-)?(?:sysupgrade|factory|combined-efi|combined|initramfs(?:-kernel)?|kernel|recovery)$",
    re.I,
)
LEGACY_COMPANION_RE = re.compile(
    r"^(?:\.(?:evidence\.json|manifest|sha256sums|bin|itb|ubi|img\.gz)"
    r"|-(?:squashfs-)?(?:sysupgrade|factory|combined-efi|combined|initramfs(?:-kernel)?|kernel|recovery)\.(?:bin|itb|ubi|img\.gz))$"
)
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


def _asset_build_stem(name):
    s = str(name or "")
    for suf in (".evidence.json", ".manifest", ".sha256sums"):
        if s.lower().endswith(suf):
            return s[: -len(suf)]
    low = s.lower()
    for ext in FW_EXTS:
        if low.endswith(ext):
            s = s[: -len(ext)]
            break
    return FW_SUFFIX_RE.sub("", s)


def _extract_run_id(stem):
    m = RUN_STEM_RE.search(str(stem or ""))
    return m.group(1) if m else ""


def _belongs_to_stem(asset_name, ev_stem):
    if not isinstance(asset_name, str) or not ASSET_NAME_RE.fullmatch(asset_name):
        return False
    run_id = _extract_run_id(ev_stem)
    if run_id:
        return _extract_run_id(_asset_build_stem(asset_name)) == run_id
    return asset_name.startswith(ev_stem) and bool(LEGACY_COMPANION_RE.fullmatch(asset_name[len(ev_stem):]))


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
        entry["requested"] = [x for x in raw_req if isinstance(x, str) and PKG_NAME_RE.fullmatch(x)]
    raw_timings = source.get("timings")
    if isinstance(raw_timings, dict):
        entry["timings"] = {
            k: v
            for k, v in raw_timings.items()
            if isinstance(k, str)
            and TIMING_KEY_RE.fullmatch(k)
            and isinstance(v, (int, float))
            and not isinstance(v, bool)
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


def make_index(assets, read, prev_index=None, evidence_map=None, allow_empty=False, now=None):
    prev_sha, prev_ev = ({}, {}) if evidence_map is not None else _build_prev_evidence_cache(prev_index)
    files, evidence = [], {}
    for asset in assets:
        name = asset["name"]
        if asset["state"] != "uploaded" or not ASSET_NAME_RE.fullmatch(name):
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
            ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            return {"schema": 2, "updated_at": ts, "assets": [], "evidence": {}}
        raise ValueError("No published custom ROM assets")
    return {"schema": 2, "updated_at": max(a["updated_at"] for a in files),
            "assets": files, "evidence": evidence}


def prune_release_groups(
    assets,
    evidence_by_stem,
    delete_asset,
    now=None,
    max_groups=MAX_GROUPS,
    max_total_assets=MAX_TOTAL_ASSETS,
    max_age=MAX_AGE,
    recent_grace=RECENT_GRACE,
):
    """Prune complete old build groups atomically by immutable asset ID.

    Unclaimed, incomplete, non-uploaded, unparseable-timestamp, or recent
    (<15 min) assets are protected and counted against max_total_assets headroom.
    """
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    uploaded_by_name = {}
    protected_keys = set()

    def asset_key(a):
        return ("id", a["id"]) if "id" in a and a["id"] is not None else ("obj", id(a))

    for a in assets:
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

    claimed_keys = set()
    groups = {}

    for stem in ev_stems:
        ev = evidence_by_stem.get(stem) or {}
        g_names = []
        for exact_nm in (f"{stem}.evidence.json", f"{stem}.manifest", f"{stem}.sha256sums"):
            if exact_nm in uploaded_by_name:
                g_names.append(exact_nm)
        primary_img = ev.get("image") if isinstance(ev.get("image"), str) else ""
        if primary_img and primary_img in uploaded_by_name and _belongs_to_stem(primary_img, stem):
            g_names.append(primary_img)
        for item in ev.get("extra_images") or []:
            ex_nm = item.get("name") if isinstance(item, dict) else item
            if isinstance(ex_nm, str) and ex_nm in uploaded_by_name and _belongs_to_stem(ex_nm, stem):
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

    # Claim remaining companion assets belonging strictly to this group's run ID or legacy stem.
    for stem in ev_stems:
        g = groups[stem]
        for nm, a in uploaded_by_name.items():
            k = asset_key(a)
            if k in claimed_keys:
                continue
            if _belongs_to_stem(nm, stem):
                claimed_keys.add(k)
                g["assets"].append(a)

    for a in assets:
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
        has_primary = (primary_img in names_in_group) if primary_img else any(n.endswith(FW_EXTS) for n in names_in_group)
        timestamps = [_parse_ts(a.get("updated_at")) for a in g_assets]
        if (
            not has_primary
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
        prunable_groups.append((max_ts, stem, g_assets))

    prunable_groups.sort(key=lambda item: (item[0], item[1]), reverse=True)
    available_assets = max(0, max_total_assets - len(protected_keys))
    kept_assets = 0
    to_delete = []

    for idx, (max_ts, _stem, g_assets) in enumerate(prunable_groups):
        if (
            idx < max_groups
            and max_ts >= age_cutoff
            and (kept_assets + len(g_assets)) <= available_assets
        ):
            kept_assets += len(g_assets)
        else:
            # Delete companions first and .evidence.json last so partial failure stays recoverable.
            to_delete.extend(sorted(g_assets, key=lambda a: (1 if (a.get("name") or "").endswith(".evidence.json") else 0, a.get("name") or "")))

    deleted_keys = set()
    for a in to_delete:
        try:
            delete_asset(a)
            deleted_keys.add(asset_key(a))
        except Exception as exc:
            print(f">> [PRUNE] Failed deleting asset {a.get('name')} (id={a.get('id')}): {exc}", flush=True)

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

        release = json.loads(gh(repo + "/releases/tags/custom-roms"))
        pages = json.loads(gh(f"{repo}/releases/{release['id']}/assets?per_page=100", "--paginate", "--slurp"))
        all_assets = [a for page in pages for a in page]

        def read(asset):
            return json.loads(gh(f"{repo}/releases/assets/{asset['id']}", "-H", "Accept: application/octet-stream"))

        def delete_asset(asset):
            gh(f"{repo}/releases/assets/{asset['id']}", "--method", "DELETE")

        evidence_map = _collect_evidence(all_assets, read, prev_index=prev_index)
        remaining_assets = prune_release_groups(all_assets, evidence_map, delete_asset)
        index = make_index(remaining_assets, read, evidence_map=evidence_map, allow_empty=True)
        payload = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode()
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
