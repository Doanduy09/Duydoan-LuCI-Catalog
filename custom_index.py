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
FS_PREFIX = r"(?:(?:squashfs|ext4|initramfs|ubifs|erofs|f2fs|jffs2(?:-[a-z0-9]+)?|vfat)-)?"
IMG_TYPES = r"(?:sysupgrade|factory|combined-efi|combined|initramfs(?:-kernel)?|kernel|recovery)"
FW_EXTS = (".bin", ".itb", ".ubi", ".ubin", ".img.gz", ".img", ".trx", ".tar")
META_SUFFIXES = (".evidence.json", ".manifest", ".sha256sums")
FW_SUFFIX_RE = re.compile(rf"-{FS_PREFIX}{IMG_TYPES}$", re.I)
FW_TAIL_RE = re.compile(rf"(-{FS_PREFIX}{IMG_TYPES})(\.(?:bin|itb|ubi|ubin|img\.gz|img|trx|tar))$", re.I)
ALLOWED_TIMING_KEYS = frozenset(("extract_s", "make_info_s", "make_image_s", "verify_s", "total_s"))
MAX_TIMING_VALUE = 1_000_000
SCALAR_EVIDENCE_FIELDS = (
    "profile",
    "target",
    "ib_tag",
    "run_id",
    "image",
    "image_sha256",
    "imagebuilder_sha256",
    "source_commit",
    "modem_mode",
    "doanduy_modules",
)
MAX_GROUPS = 140
MAX_TOTAL_ASSETS = 750
MAX_AGE = timedelta(days=14)
RECENT_GRACE = timedelta(minutes=15)
_CURATED_PACKAGES = None
_PENDING_DELETES = {}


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


def _is_valid_timing_number(v):
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return 0 <= v <= MAX_TIMING_VALUE
    if isinstance(v, float):
        return math.isfinite(v) and 0.0 <= v <= float(MAX_TIMING_VALUE)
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
    raw_protos = source.get("modem_protos")
    if isinstance(raw_protos, list):
        entry["modem_protos"] = [
            x for x in raw_protos
            if isinstance(x, str) and x in ("mbim", "modemmanager", "xmm", "qmi", "ncm", "3g")
        ]
    raw_pc = source.get("package_counts")
    if isinstance(raw_pc, dict):
        safe_pc = {}
        for pk in ("baseline", "actual", "delta", "budget_max_delta"):
            pv = raw_pc.get(pk)
            if isinstance(pv, int) and not isinstance(pv, bool) and -500 <= pv <= 5000:
                safe_pc[pk] = pv
        if len(safe_pc) == 4:
            entry["package_counts"] = safe_pc
    raw_timings = source.get("timings")
    if isinstance(raw_timings, dict):
        entry["timings"] = {
            k: v
            for k, v in raw_timings.items()
            if isinstance(k, str)
            and k in ALLOWED_TIMING_KEYS
            and _is_valid_timing_number(v)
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


def _is_valid_asset_id(val):
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _has_malformed_image_field(raw_ev):
    if not isinstance(raw_ev, dict):
        return True
    if "image" not in raw_ev:
        return False
    v = raw_ev["image"]
    return not (isinstance(v, str) and bool(v.strip()))


def _collect_planner_evidence_entry(source):
    entry = sanitize_evidence_entry(source)
    if _has_malformed_image_field(source) or (isinstance(source, dict) and source.get("_invalid_image")):
        entry["_invalid_image"] = True
    return entry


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
            and _is_valid_declared_primary_name(stem, cached.get("image"))
        ):
            source = cached
        else:
            source = read(asset)
        evidence[stem] = _collect_planner_evidence_entry(source)
    return evidence


def _normalize_pending_deletes(raw):
    out = {}
    if isinstance(raw, dict):
        items = raw.values()
    elif isinstance(raw, list):
        items = raw
    else:
        return out
    for item in items:
        if not isinstance(item, dict):
            continue
        stem = item.get("stem")
        if not isinstance(stem, str) or not stem:
            continue
        opt_ids = sorted({int(x) for x in (item.get("optional_ids") or []) if isinstance(x, int) and not isinstance(x, bool)})
        pri_ids = sorted({int(x) for x in (item.get("primary_ids") or []) if isinstance(x, int) and not isinstance(x, bool)})
        ev_id = item.get("evidence_id")
        ev_id = int(ev_id) if isinstance(ev_id, int) and not isinstance(ev_id, bool) else None
        rec = {
            "stem": stem,
            "optional_ids": opt_ids,
            "primary_ids": pri_ids,
            "evidence_id": ev_id,
            "final_removal": bool(item.get("final_removal")),
        }
        if item.get("suspended"):
            rec["suspended"] = True
        out[stem] = rec
    return out


def _validate_pending_records_structure(raw, allow_dict=False):
    if isinstance(raw, list):
        items = raw
    elif allow_dict and isinstance(raw, dict):
        items = []
        for k, v in raw.items():
            if not isinstance(v, dict):
                raise ValueError("pending_deletes entry must be a dict")
            if isinstance(k, str) and v.get("stem") != k:
                raise ValueError("pending_deletes dict key does not match entry 'stem'")
            items.append(v)
    else:
        raise ValueError("Previous index 'pending_deletes' must be a list")
    seen_stems = set()
    seen_ids = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("pending_deletes entry must be a dict")
        stem = item.get("stem")
        if not isinstance(stem, str) or not stem or not ASSET_NAME_RE.fullmatch(stem):
            raise ValueError("pending_deletes entry missing valid 'stem'")
        if stem in seen_stems:
            raise ValueError(f"Duplicate pending_deletes stem: {stem!r}")
        seen_stems.add(stem)
        rec_ids = set()
        for k in ("optional_ids", "primary_ids"):
            vals = item.get(k)
            if not isinstance(vals, list):
                raise ValueError(f"pending_deletes entry has invalid {k!r}")
            for x in vals:
                if not isinstance(x, int) or isinstance(x, bool) or x <= 0:
                    raise ValueError(f"pending_deletes entry has invalid {k!r} ID: {x!r}")
                if x in rec_ids:
                    raise ValueError(f"Duplicate asset ID {x} within pending_deletes entry {stem!r}")
                rec_ids.add(x)
        ev_id = item.get("evidence_id")
        if ev_id is not None:
            if not isinstance(ev_id, int) or isinstance(ev_id, bool) or ev_id <= 0:
                raise ValueError("pending_deletes entry has invalid 'evidence_id'")
            if ev_id in rec_ids:
                raise ValueError(f"Conflicting evidence_id {ev_id} within pending_deletes entry {stem!r}")
            rec_ids.add(ev_id)
        if not rec_ids:
            raise ValueError(f"pending_deletes entry {stem!r} references no asset IDs")
        overlap = rec_ids & seen_ids
        if overlap:
            raise ValueError(f"Conflicting asset IDs {sorted(overlap)} across pending_deletes entries")
        seen_ids.update(rec_ids)
        if not isinstance(item.get("final_removal"), bool):
            raise ValueError("pending_deletes entry 'final_removal' must be a bool")
        if "suspended" in item and not isinstance(item["suspended"], bool):
            raise ValueError("pending_deletes entry 'suspended' must be a bool")


def _validate_pending_live_ownership(pending_map, assets):
    by_id = {}
    for a in assets:
        aid = a.get("id")
        if isinstance(aid, int) and not isinstance(aid, bool):
            if aid in by_id:
                raise ValueError(f"Duplicate live asset ID {aid}")
            by_id[aid] = a
    for stem, rec in pending_map.items():
        for oid in rec.get("optional_ids") or []:
            a = by_id.get(oid)
            if a is not None:
                nm = a.get("name") or ""
                if not _belongs_to_stem(nm, stem) or nm.lower().endswith(".evidence.json"):
                    raise ValueError(f"Pending optional ID {oid} ({nm!r}) is invalid for stem {stem!r}")
        for pid in rec.get("primary_ids") or []:
            a = by_id.get(pid)
            if a is not None:
                nm = a.get("name") or ""
                if not _belongs_to_stem(nm, stem) or not nm.lower().endswith(FW_EXTS):
                    raise ValueError(f"Pending primary ID {pid} ({nm!r}) does not belong to stem {stem!r}")
        ev_id = rec.get("evidence_id")
        if isinstance(ev_id, int) and not isinstance(ev_id, bool):
            a = by_id.get(ev_id)
            if a is not None and (a.get("name") or "") != f"{stem}.evidence.json":
                raise ValueError(f"Pending evidence ID {ev_id} does not match {stem}.evidence.json")


def _is_valid_declared_primary_name(stem, primary_img):
    return (
        isinstance(primary_img, str)
        and bool(primary_img)
        and _belongs_to_stem(primary_img, stem)
        and primary_img.lower().endswith(FW_EXTS)
    )


def _has_declared_primary(stem, up_by_name, ev_entry):
    if f"{stem}.evidence.json" not in up_by_name:
        return False
    if ev_entry is not None and not isinstance(ev_entry, dict):
        return False
    ev = ev_entry if isinstance(ev_entry, dict) else {}
    if ev.get("_invalid_image"):
        return False
    if "image" in ev:
        raw_img = ev["image"]
        return _is_valid_declared_primary_name(stem, raw_img) and (raw_img in up_by_name)
    return any(n.lower().endswith(FW_EXTS) for n in up_by_name)


def _validate_index_checkpoint(obj):
    if not isinstance(obj, dict) or obj.get("schema") != 2:
        raise ValueError("Previous index must be a schema-2 JSON object")
    assets = obj.get("assets")
    if not isinstance(assets, list):
        raise ValueError("Previous index 'assets' must be a list")
    for row in assets:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not row["name"]:
            raise ValueError("Previous index asset entry must be a dict with non-empty 'name'")
    if not isinstance(obj.get("evidence"), dict):
        raise ValueError("Previous index 'evidence' must be a dict")
    if "pending_deletes" in obj:
        _validate_pending_records_structure(obj["pending_deletes"], allow_dict=False)


def _pending_record_ids(rec):
    ids = set(rec.get("optional_ids") or []) | set(rec.get("primary_ids") or [])
    ev_id = rec.get("evidence_id")
    if isinstance(ev_id, int) and not isinstance(ev_id, bool):
        ids.add(ev_id)
    return ids


def _serialize_pending_deletes(pending_map):
    return [pending_map[k] for k in sorted(pending_map)]


def make_index(
    assets,
    read,
    prev_index=None,
    evidence_map=None,
    allow_empty=False,
    now=None,
    pending_deletes=None,
):
    prev_sha, prev_ev = ({}, {}) if evidence_map is not None else _build_prev_evidence_cache(prev_index)
    pending_map = _normalize_pending_deletes(pending_deletes)
    pending_list = _serialize_pending_deletes(pending_map)
    present_ids = {
        a["id"] for a in assets if isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool)
    }
    hidden_ids = set()
    hidden_stems = set()
    for rec in pending_map.values():
        pri = rec.get("primary_ids") or []
        if rec.get("suspended") or not pri or any(pid not in present_ids for pid in pri):
            hidden_ids.update(_pending_record_ids(rec))
            hidden_stems.add(rec["stem"])
    files, evidence = [], {}
    for asset in assets:
        name = asset["name"]
        if asset["state"] != "uploaded" or not ASSET_NAME_RE.fullmatch(name):
            continue
        aid = asset.get("id")
        if (isinstance(aid, int) and not isinstance(aid, bool) and aid in hidden_ids) or any(
            _belongs_to_stem(name, hs) for hs in hidden_stems
        ):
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
            prev_pending = _serialize_pending_deletes(
                _normalize_pending_deletes(prev_index.get("pending_deletes") if isinstance(prev_index, dict) else None)
            )
            if (
                isinstance(prev_index, dict)
                and prev_index.get("schema") == 2
                and prev_index.get("assets") == []
                and prev_index.get("evidence") == {}
                and prev_pending == pending_list
                and isinstance(prev_index.get("updated_at"), str)
                and prev_index["updated_at"]
            ):
                ts = prev_index["updated_at"]
            else:
                ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            out = {"schema": 2, "updated_at": ts, "assets": [], "evidence": {}}
            if pending_list:
                out["pending_deletes"] = pending_list
            return out
        raise ValueError("No published custom ROM assets")
    out = {"schema": 2, "updated_at": max(a["updated_at"] for a in files),
           "assets": files, "evidence": evidence}
    if pending_list:
        out["pending_deletes"] = pending_list
    return out


def plan_prune_groups(
    assets,
    evidence_by_stem,
    now=None,
    max_groups=MAX_GROUPS,
    max_total_assets=MAX_TOTAL_ASSETS,
    max_age=MAX_AGE,
    recent_grace=RECENT_GRACE,
    pending_deletes=None,
    prev_index=None,
):
    """Compute a durable group-deletion plan before issuing any DELETE calls."""
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    def asset_key(a):
        return ("id", a["id"]) if "id" in a and a["id"] is not None else ("obj", id(a))

    if pending_deletes is not None:
        _validate_pending_records_structure(pending_deletes, allow_dict=True)
    prior_pending = _normalize_pending_deletes(pending_deletes)
    _validate_pending_live_ownership(prior_pending, assets)
    present_ids = {
        a["id"] for a in assets if isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool)
    }
    has_non_uploaded = any(a.get("state") != "uploaded" for a in assets)
    all_uploaded_keys = {
        asset_key(a)
        for a in assets
        if a.get("state") == "uploaded" and ASSET_NAME_RE.fullmatch(a.get("name") or "")
    }
    grace_cutoff = now - recent_grace
    prev_published_names = [
        r["name"]
        for r in (prev_index.get("assets") or [])
        if isinstance(r, dict) and isinstance(r.get("name"), str)
    ] if isinstance(prev_index, dict) else []

    def _prev_has_unaccounted(stems_set):
        return any(
            not any(_belongs_to_stem(nm, s) for s in stems_set)
            for nm in prev_published_names
        )

    active_pending = {}
    reconciled_final_empty = False
    pending_asset_ids = set()
    protected_stem_ids = set()
    prior_stems = set(prior_pending)
    prior_had_final = any(r.get("final_removal") for r in prior_pending.values())
    for stem, rec in prior_pending.items():
        rids = _pending_record_ids(rec)
        stem_assets = [a for a in assets if _belongs_to_stem(a.get("name") or "", stem)]
        stem_ids = {
            a["id"] for a in stem_assets if isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool)
        }
        new_ids = stem_ids - rids
        stem_has_non_uploaded = any(a.get("state") != "uploaded" for a in stem_assets)
        if new_ids or stem_has_non_uploaded or rec.get("suspended"):
            up_by_name = {
                a["name"]: a
                for a in stem_assets
                if a.get("state") == "uploaded" and ASSET_NAME_RE.fullmatch(a.get("name") or "")
            }
            ev_name = f"{stem}.evidence.json"
            if (not stem_has_non_uploaded) and _has_declared_primary(stem, up_by_name, evidence_by_stem.get(stem)):
                # Complete uploaded replacement group matching declared primary: re-enter normal grouping.
                continue
            ts_list = [_parse_ts(a.get("updated_at")) for a in stem_assets]
            within_grace = (not ts_list) or any(t is None or t > grace_cutoff for t in ts_list)
            has_any_firmware = any((a.get("name") or "").lower().endswith(FW_EXTS) for a in stem_assets)
            has_new_firmware = any(
                (a.get("name") or "").lower().endswith(FW_EXTS)
                and not (isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool) and a["id"] in rids)
                for a in stem_assets
            )
            if stem_has_non_uploaded or (stem_assets and (within_grace or has_new_firmware or has_any_firmware)):
                # R4-3 / R5-3 / R6-2: Never fold surviving firmware into orphan metadata cleanup.
                rec_s = dict(rec)
                rec_s["suspended"] = True
                active_pending[stem] = rec_s
                protected_stem_ids.update(stem_ids)
                continue
            if stem_assets:
                # Abandoned incomplete metadata-only replacement past grace with zero firmware files.
                rec_c = dict(rec)
                rec_c.pop("suspended", None)
                old_ev = rec_c.get("evidence_id")
                new_ev_asset = up_by_name.get(ev_name)
                new_ev_id = (
                    int(new_ev_asset["id"])
                    if new_ev_asset is not None and isinstance(new_ev_asset.get("id"), int) and not isinstance(new_ev_asset.get("id"), bool)
                    else old_ev
                )
                pri_set = set(rec_c.get("primary_ids") or [])
                opt_set = set(rec_c.get("optional_ids") or [])
                if isinstance(old_ev, int) and old_ev != new_ev_id and old_ev in present_ids:
                    raise ValueError(f"Multiple evidence asset IDs ({old_ev}, {new_ev_id}) exist for stem {stem!r}")
                for a_st in stem_assets:
                    aid = a_st.get("id")
                    nm_st = a_st.get("name") or ""
                    if isinstance(aid, int) and not isinstance(aid, bool) and aid not in pri_set and aid != new_ev_id:
                        if nm_st.lower().endswith(".evidence.json"):
                            raise ValueError(f"Refusing to classify evidence asset {nm_st!r} (id={aid}) as optional")
                        opt_set.add(aid)
                rec_c["evidence_id"] = new_ev_id
                rec_c["optional_ids"] = sorted(opt_set)
                active_pending[stem] = rec_c
                pending_asset_ids.update(_pending_record_ids(rec_c) & present_ids)
                continue
        if rids & present_ids:
            rec_a = dict(rec)
            rec_a.pop("suspended", None)
            active_pending[stem] = rec_a
            pending_asset_ids.update(rids & present_ids)
        elif not all_uploaded_keys:
            if has_non_uploaded and (rec.get("final_removal") or not _prev_has_unaccounted(prior_stems)):
                active_pending[stem] = dict(rec)
            elif (rec.get("final_removal") or prior_had_final) and not has_non_uploaded and not _prev_has_unaccounted(prior_stems):
                reconciled_final_empty = True

    protected_keys = set()
    uploaded_by_name = {}
    for a in assets:
        aid = a.get("id")
        if isinstance(aid, int) and not isinstance(aid, bool) and aid in pending_asset_ids:
            # R4-5: Pending-deletion assets are already scheduled for removal; do not penalize capacity headroom.
            continue
        if isinstance(aid, int) and not isinstance(aid, bool) and aid in protected_stem_ids:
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
        raw_ev = evidence_by_stem.get(stem)
        ev = raw_ev if isinstance(raw_ev, dict) else {}
        g_names = []
        for exact_nm in (f"{stem}.evidence.json", f"{stem}.manifest", f"{stem}.sha256sums"):
            if exact_nm in uploaded_by_name and owners_by_name.get(exact_nm) == [stem]:
                g_names.append(exact_nm)
        raw_img = ev.get("image") if not ev.get("_invalid_image") else ""
        primary_img = raw_img if _is_valid_declared_primary_name(stem, raw_img) else ""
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
        groups[stem] = {"stem": stem, "ev": raw_ev, "assets": group_assets}

    for stem in ev_stems:
        g = groups[stem]
        for nm, a in uploaded_by_name.items():
            k = asset_key(a)
            if k in claimed_keys:
                continue
            if owners_by_name.get(nm) == [stem]:
                claimed_keys.add(k)
                g["assets"].append(a)

    for a in assets:
        aid = a.get("id")
        if isinstance(aid, int) and not isinstance(aid, bool) and (aid in pending_asset_ids or aid in protected_stem_ids):
            continue
        k = asset_key(a)
        if k not in claimed_keys:
            protected_keys.add(k)

    prunable_groups = []
    age_cutoff = now - max_age
    for stem, g in groups.items():
        g_assets = g["assets"]
        names_in_group = {a.get("name") or "" for a in g_assets}
        raw_ev = g["ev"]
        if raw_ev is not None and not isinstance(raw_ev, dict):
            primary_img = ""
            has_primary = False
        else:
            ev = raw_ev if isinstance(raw_ev, dict) else {}
            if ev.get("_invalid_image"):
                primary_img = ""
                has_primary = False
            elif "image" in ev:
                raw_img = ev["image"]
                if _is_valid_declared_primary_name(stem, raw_img):
                    primary_img = raw_img
                    has_primary = primary_img in names_in_group
                else:
                    primary_img = ""
                    has_primary = False
            else:
                primary_img = ""
                has_primary = any(n.lower().endswith(FW_EXTS) for n in names_in_group)
        timestamps = [_parse_ts(a.get("updated_at")) for a in g_assets]
        valid_ids = (
            all(_is_valid_asset_id(a.get("id")) for a in g_assets)
            and len({a["id"] for a in g_assets}) == len(g_assets)
        )
        if (
            stem in ambiguous_stems
            or not has_primary
            or not valid_ids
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
    candidate_records = {}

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
        primary_assets = sorted(
            (
                a for a in g_assets
                if a is not ev_asset and (
                    (a.get("name") or "") == primary_img
                    if primary_img
                    else (a.get("name") or "").lower().endswith(FW_EXTS)
                )
            ),
            key=lambda a: a.get("name") or "",
        )
        primary_keys = {asset_key(a) for a in primary_assets}
        optional_assets = sorted(
            (a for a in g_assets if a is not ev_asset and asset_key(a) not in primary_keys),
            key=lambda a: a.get("name") or "",
        )
        opt_ids = [int(a["id"]) for a in optional_assets if _is_valid_asset_id(a.get("id"))]
        pri_ids = [int(a["id"]) for a in primary_assets if _is_valid_asset_id(a.get("id"))]
        ev_id = ev_asset.get("id")
        ev_id = int(ev_id) if _is_valid_asset_id(ev_id) else None
        if (
            len(opt_ids) != len(optional_assets)
            or len(pri_ids) != len(primary_assets)
            or not pri_ids
            or ev_id is None
            or len(set(opt_ids) | set(pri_ids) | {ev_id}) != len(g_assets)
        ):
            for a in g_assets:
                protected_keys.add(asset_key(a))
            continue
        candidate_records[stem] = {
            "stem": stem,
            "optional_ids": opt_ids,
            "primary_ids": pri_ids,
            "evidence_id": ev_id,
            "final_removal": False,
        }

    def _publishable_uploaded_assets(records_map):
        ex_keys = {
            ("id", aid)
            for r in records_map.values()
            if not r.get("suspended")
            for aid in _pending_record_ids(r)
        }
        hid_stems = {
            s for s, r in records_map.items()
            if r.get("suspended")
            or not (r.get("primary_ids") or [])
            or any(pid not in present_ids for pid in (r.get("primary_ids") or []))
        }
        return [
            a for a in assets
            if a.get("state") == "uploaded"
            and ASSET_NAME_RE.fullmatch(a.get("name") or "")
            and asset_key(a) not in ex_keys
            and not any(_belongs_to_stem(a.get("name") or "", hs) for hs in hid_stems)
        ]

    combined = {**active_pending, **candidate_records}
    defer_execution = False
    if has_non_uploaded and len(_publishable_uploaded_assets(combined)) == 0:
        # Defer both new candidate removals and existing pending final removals while starter assets exist.
        candidate_records = {}
        if active_pending and len(_publishable_uploaded_assets(active_pending)) == 0:
            defer_execution = True
    else:
        active_pending.update(candidate_records)

    publishable_after_assets = _publishable_uploaded_assets(active_pending)
    publishable_after_names = {a["name"] for a in publishable_after_assets}
    publishable_kept_count = len(publishable_after_assets)
    # R6-1: Account for completed groups from prior_pending so interrupted multi-group final plans recover cleanly.
    accounted_stems = prior_stems | set(active_pending)
    unexplained_vanished = any(
        (nm not in publishable_after_names) and not any(_belongs_to_stem(nm, s) for s in accounted_stems)
        for nm in prev_published_names
    )
    # R4-1 / R5-1 / R6-1 / R6-5: Recompute final_removal using publishable inventory without authorizing unexplained empties.
    if active_pending and not defer_execution:
        is_final = (publishable_kept_count == 0) and (not has_non_uploaded) and (not unexplained_vanished)
        for rec in active_pending.values():
            rec["final_removal"] = bool(is_final)

    serialized_pending = _serialize_pending_deletes(active_pending)
    if serialized_pending:
        # R7-2: Never emit a checkpoint that our own validator would reject on the next refresh.
        _validate_pending_records_structure(serialized_pending, allow_dict=False)
        _validate_pending_live_ownership(active_pending, assets)

    executable_pending = {} if defer_execution else {k: v for k, v in active_pending.items() if not v.get("suspended")}
    return {
        "active_pending": active_pending,
        "executable_pending": executable_pending,
        "defer_execution": defer_execution,
        "serialized_pending": serialized_pending,
        "newly_planned": bool(candidate_records),
        "reconciled_final_empty": reconciled_final_empty,
        "has_non_uploaded": has_non_uploaded,
        "publishable_kept_count": publishable_kept_count,
        "unexplained_vanished": unexplained_vanished,
    }


def execute_prune_plan(assets, plan, delete_asset, fetch_assets=None, read_evidence=None, evidence_map=None):
    """Execute staged deletion (optional -> primary -> evidence) using immutable IDs."""
    if plan.get("defer_execution"):
        return list(assets), dict(plan.get("active_pending") or {}), False

    def asset_key(a):
        return ("id", a["id"]) if "id" in a and a["id"] is not None else ("obj", id(a))

    by_id = {
        a["id"]: a for a in assets if isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool)
    }
    snap_ev_by_stem = {
        (a.get("name") or "").removesuffix(".evidence.json"): a
        for a in assets
        if a.get("state") == "uploaded" and (a.get("name") or "").endswith(".evidence.json")
    }
    deleted_keys = set()
    still_pending = {k: dict(v) for k, v in (plan.get("active_pending") or {}).items() if v.get("suspended")}
    rebuilt_stems = {}
    did_empty_final = False

    for stem, rec in sorted((plan.get("executable_pending") or {}).items()):
        rec_ids = _pending_record_ids(rec)
        group_ok = True
        for oid in rec.get("optional_ids") or []:
            a = by_id.get(oid)
            if a is None:
                continue
            nm_o = a.get("name") or ""
            if not _belongs_to_stem(nm_o, stem) or nm_o.lower().endswith(".evidence.json"):
                print(f">> [PRUNE] Refusing invalid optional delete {nm_o} (id={oid}) for {stem}", flush=True)
                group_ok = False
                break
            try:
                delete_asset(a)
                deleted_keys.add(asset_key(a))
            except Exception as exc:
                print(f">> [PRUNE] Failed deleting companion {a.get('name')} (id={oid}): {exc}", flush=True)
                group_ok = False
                break
        if not group_ok:
            still_pending[stem] = dict(rec)
            continue

        for pid in rec.get("primary_ids") or []:
            a = by_id.get(pid)
            if a is None:
                continue
            nm_p = a.get("name") or ""
            if not _belongs_to_stem(nm_p, stem) or not nm_p.lower().endswith(FW_EXTS):
                print(f">> [PRUNE] Refusing cross-stem primary delete {nm_p} (id={pid}) for {stem}", flush=True)
                group_ok = False
                break
            try:
                delete_asset(a)
                deleted_keys.add(asset_key(a))
            except Exception as exc:
                print(f">> [PRUNE] Failed deleting primary {a.get('name')} (id={pid}): {exc}", flush=True)
                group_ok = False
                break
        if not group_ok:
            still_pending[stem] = dict(rec)
            continue

        ev_id = rec.get("evidence_id")
        if isinstance(ev_id, int) and ev_id in by_id:
            if (by_id[ev_id].get("name") or "") != f"{stem}.evidence.json":
                print(f">> [PRUNE] Refusing cross-stem evidence delete id={ev_id} for {stem}", flush=True)
                still_pending[stem] = dict(rec)
                continue
            # R4-3 / R6-3: Revalidate live stem membership and evidence identity/digest before Stage C delete.
            try:
                live_assets = fetch_assets() if fetch_assets is not None else assets
            except Exception as exc:
                print(f">> [PRUNE] Live revalidation failed before evidence delete for {stem}: {exc}", flush=True)
                still_pending[stem] = dict(rec)
                continue
            live_stem_assets = [a for a in live_assets if _belongs_to_stem(a.get("name") or "", stem)]
            live_new = [
                a for a in live_stem_assets
                if not (isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool) and a["id"] in rec_ids)
            ]
            snap_new = [
                a for a in assets
                if _belongs_to_stem(a.get("name") or "", stem)
                and not (isinstance(a.get("id"), int) and not isinstance(a.get("id"), bool) and a["id"] in rec_ids)
            ]
            if live_new or snap_new:
                rebuilt = [a for a in live_stem_assets if asset_key(a) not in deleted_keys]
                rebuilt_stems[stem] = rebuilt
                live_up_by_name = {
                    a["name"]: a
                    for a in rebuilt
                    if a.get("state") == "uploaded" and ASSET_NAME_RE.fullmatch(a.get("name") or "")
                }
                live_ev_asset = live_up_by_name.get(f"{stem}.evidence.json")
                snap_ev_asset = snap_ev_by_stem.get(stem)
                ev_changed = (
                    live_ev_asset is None
                    or snap_ev_asset is None
                    or live_ev_asset.get("id") != snap_ev_asset.get("id")
                    or _extract_sha256(live_ev_asset) != _extract_sha256(snap_ev_asset)
                )
                live_ev_entry = None
                if live_ev_asset is not None:
                    if not ev_changed and isinstance(evidence_map, dict) and stem in evidence_map:
                        live_ev_entry = evidence_map[stem]
                    else:
                        if isinstance(evidence_map, dict):
                            evidence_map.pop(stem, None)
                        if read_evidence is not None:
                            try:
                                live_ev_entry = _collect_planner_evidence_entry(read_evidence(live_ev_asset))
                                if isinstance(evidence_map, dict):
                                    evidence_map[stem] = live_ev_entry
                            except Exception as exc:
                                print(f">> [PRUNE] Failed reading replacement evidence for {stem}: {exc}", flush=True)
                                rec_s = dict(rec)
                                rec_s["suspended"] = True
                                still_pending[stem] = rec_s
                                continue
                elif isinstance(evidence_map, dict):
                    evidence_map.pop(stem, None)
                stem_has_non_uploaded = any(a.get("state") != "uploaded" for a in rebuilt)
                has_complete_repl = (
                    (not stem_has_non_uploaded)
                    and (live_ev_entry is not None)
                    and _has_declared_primary(stem, live_up_by_name, live_ev_entry)
                )
                if not has_complete_repl:
                    rec_s = dict(rec)
                    rec_s["suspended"] = True
                    still_pending[stem] = rec_s
                continue

            a = by_id[ev_id]
            try:
                delete_asset(a)
                deleted_keys.add(asset_key(a))
            except Exception as exc:
                print(f">> [PRUNE] Failed deleting evidence {a.get('name')} (id={ev_id}): {exc}", flush=True)
                still_pending[stem] = dict(rec)
                continue

        if rec.get("final_removal"):
            did_empty_final = True

    remaining = [
        a for a in assets
        if asset_key(a) not in deleted_keys
        and not any(_belongs_to_stem(a.get("name") or "", rs) for rs in rebuilt_stems)
    ]
    seen_rem = {asset_key(a) for a in remaining}
    for rs_assets in rebuilt_stems.values():
        for a in rs_assets:
            k = asset_key(a)
            if k not in seen_rem and k not in deleted_keys:
                seen_rem.add(k)
                remaining.append(a)
    if did_empty_final:
        hidden_rem_stems = {s for s, r in still_pending.items() if r.get("suspended")}
        rem_pub = [
            a for a in remaining
            if a.get("state") == "uploaded"
            and ASSET_NAME_RE.fullmatch(a.get("name") or "")
            and not any(_belongs_to_stem(a.get("name") or "", hs) for hs in hidden_rem_stems)
        ]
        if rem_pub:
            did_empty_final = False
    return remaining, still_pending, did_empty_final


def prune_release_groups(
    assets,
    evidence_by_stem,
    delete_asset,
    now=None,
    max_groups=MAX_GROUPS,
    max_total_assets=MAX_TOTAL_ASSETS,
    max_age=MAX_AGE,
    recent_grace=RECENT_GRACE,
    pending_deletes=None,
):
    """Plan and execute recoverable group pruning atomically by immutable asset ID."""
    use_global = pending_deletes is None
    base_pending = _PENDING_DELETES if use_global else pending_deletes
    plan = plan_prune_groups(
        assets,
        evidence_by_stem,
        now=now,
        max_groups=max_groups,
        max_total_assets=max_total_assets,
        max_age=max_age,
        recent_grace=recent_grace,
        pending_deletes=base_pending,
    )
    remaining, still_pending, _ = execute_prune_plan(assets, plan, delete_asset)
    if use_global:
        _PENDING_DELETES.clear()
        _PENDING_DELETES.update(still_pending)
    elif isinstance(pending_deletes, dict):
        pending_deletes.clear()
        pending_deletes.update(still_pending)
    elif isinstance(pending_deletes, list):
        pending_deletes[:] = _serialize_pending_deletes(still_pending)
    return remaining


def _decode_current_content(repo, current):
    if not isinstance(current, dict) or not current:
        return None
    raw_b64 = current.get("content") or ""
    if raw_b64:
        decoded = base64.b64decode(raw_b64)
        if not decoded:
            raise ValueError("Existing index decoded to empty content")
        return decoded
    sha = current.get("sha")
    if sha and (current.get("encoding") == "none" or int(current.get("size") or 0) > 0):
        blob = json.loads(gh(f"{repo}/git/blobs/{sha}"))
        blob_b64 = blob.get("content") or ""
        if not blob_b64:
            raise RuntimeError(f"Missing content in git blob {sha}")
        decoded = base64.b64decode(blob_b64)
        if not decoded:
            raise RuntimeError(f"Empty decoded content in git blob {sha}")
        return decoded
    raise ValueError("Existing index metadata missing decodable content")


def _extract_put_sha(raw_resp):
    try:
        obj = json.loads(raw_resp) if raw_resp else {}
        return str(((obj or {}).get("content") or {}).get("sha") or "")
    except Exception:
        return ""


def refresh():
    repo = "repos/" + os.environ["GITHUB_REPOSITORY"]
    route = repo + "/contents/" + INDEX
    carry_pending = {}
    for attempt in range(3):
        # Re-read the release after a concurrent update. Never merge deleted assets.
        expect_existing = bool(Path(INDEX).exists() or attempt)
        current = json.loads(gh(route)) if expect_existing else {}
        prev_bytes = None
        prev_index = None
        if expect_existing or current:
            try:
                prev_bytes = _decode_current_content(repo, current)
                if prev_bytes is None:
                    raise ValueError("Existing index returned no content")
                prev_index = json.loads(prev_bytes.decode("utf-8"))
                _validate_index_checkpoint(prev_index)
            except Exception:
                # R4-2: Never discard operational recovery state on transient read/decode failure.
                if attempt == 2:
                    raise
                time.sleep(2 ** attempt)
                continue

        prev_pending = _normalize_pending_deletes(
            prev_index.get("pending_deletes") if isinstance(prev_index, dict) else None
        )
        merged_pending = dict(prev_pending)
        merged_pending.update(carry_pending)

        release = json.loads(gh(repo + "/releases/tags/custom-roms"))

        def fetch_live_assets():
            pages = json.loads(gh(f"{repo}/releases/{release['id']}/assets?per_page=100", "--paginate", "--slurp"))
            return [a for page in pages for a in page]

        all_assets = fetch_live_assets()

        def read(asset):
            return json.loads(gh(f"{repo}/releases/assets/{asset['id']}", "-H", "Accept: application/octet-stream"))

        def delete_asset(asset):
            gh(f"{repo}/releases/assets/{asset['id']}", "--method", "DELETE")

        evidence_map = _collect_evidence(all_assets, read, prev_index=prev_index)
        plan = plan_prune_groups(all_assets, evidence_map, pending_deletes=merged_pending, prev_index=prev_index)

        if plan["defer_execution"] and isinstance(prev_index, dict) and prev_index.get("schema") == 2:
            return

        prev_was_empty = (
            isinstance(prev_index, dict)
            and prev_index.get("schema") == 2
            and prev_index.get("assets") == []
        )
        # R6-1 / R6-5: Verify publishability BEFORE issuing any checkpoint PUT or irreversible DELETE.
        if plan["publishable_kept_count"] == 0:
            can_publish_empty = (
                (not plan["has_non_uploaded"])
                and (not plan["unexplained_vanished"])
                and (
                    bool(plan["active_pending"])
                    or plan["reconciled_final_empty"]
                    or (prev_was_empty and len(all_assets) == 0)
                )
            )
            if not can_publish_empty:
                raise ValueError("No published custom ROM assets")
        prev_ser = _serialize_pending_deletes(prev_pending)
        has_any_suspended = any(r.get("suspended") for r in plan["active_pending"].values())
        # R4-1 / R5-3: Persist ANY change to executable or suspended pending records BEFORE DELETEs.
        if plan["serialized_pending"] != prev_ser and (plan["executable_pending"] or has_any_suspended):
            ckpt_has_uploaded = any(a.get("state") == "uploaded" and ASSET_NAME_RE.fullmatch(a.get("name") or "") for a in all_assets)
            ckpt_has_final = any(r.get("final_removal") for r in plan["active_pending"].values())
            ckpt_index = make_index(
                all_assets,
                read,
                prev_index=prev_index,
                evidence_map=evidence_map,
                allow_empty=bool(ckpt_has_final or (prev_was_empty and not ckpt_has_uploaded)),
                pending_deletes=plan["serialized_pending"],
            )
            ckpt_payload = (json.dumps(ckpt_index, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
            ckpt_body = {
                "message": "Record pending custom firmware prune plan",
                "branch": "main",
                "content": base64.b64encode(ckpt_payload).decode(),
            }
            if current:
                ckpt_body["sha"] = current["sha"]
            try:
                put_raw = gh(route, "--method", "PUT", body=ckpt_body)
            except subprocess.CalledProcessError:
                if attempt == 2:
                    raise
                time.sleep(2 ** attempt)
                continue
            new_sha = _extract_put_sha(put_raw)
            if new_sha:
                current = {"sha": new_sha}
            elif current:
                current = json.loads(gh(route))
            prev_bytes = ckpt_payload
            prev_index = ckpt_index

        remaining_assets, still_pending, did_empty_final = execute_prune_plan(
            all_assets, plan, delete_asset,
            fetch_assets=fetch_live_assets,
            read_evidence=read,
            evidence_map=evidence_map,
        )
        carry_pending = dict(still_pending)
        if did_empty_final:
            for k, v in plan["active_pending"].items():
                if v.get("final_removal"):
                    carry_pending[k] = dict(v)

        still_pending_list = _serialize_pending_deletes(still_pending)
        still_has_final = any(r.get("final_removal") for r in still_pending.values())
        allow_empty = (not plan["has_non_uploaded"]) and (
            did_empty_final
            or plan["reconciled_final_empty"]
            or (prev_was_empty and len(all_assets) == 0)
            or still_has_final
        )
        index = make_index(
            remaining_assets,
            read,
            prev_index=prev_index,
            evidence_map=evidence_map,
            allow_empty=allow_empty,
            pending_deletes=still_pending_list,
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
