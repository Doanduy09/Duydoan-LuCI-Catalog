"""Build one custom LuCI selection from a standalone ImageBuilder archive."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

DEFAULT_TARGET = "qualcommax/ipq60xx"
DEFAULT_PROFILE = "jdcloud_re-cs-02"
DEFAULT_BOARD = "jdcloud,re-cs-02"
DEFAULT_PREFIX = "doanduy-jdc"
SELECTION_PATH = Path(__file__).resolve().parent / "catalog" / "luci-selection.json"
RAMDISK_MIN_FREE_BYTES = 3_500_000_000
PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+._-]*$")
LEGACY_PRESETS = {
    "statistics": ["luci-app-statistics"],
    "nlbwmon": ["luci-app-nlbwmon"],
    "statistics-nlbwmon": ["luci-app-statistics", "luci-app-nlbwmon"],
}


def load_selection(path=SELECTION_PATH, target=DEFAULT_TARGET, profile=DEFAULT_PROFILE):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    allowed_targets = data.get("targets") or [data.get("target")]
    allowed_profiles = data.get("profiles") or ([data.get("profile")] if data.get("profile") else [])
    if target not in allowed_targets or ("*" not in allowed_profiles and profile not in allowed_profiles):
        raise ValueError(f"Unexpected target/profile in {Path(path).name}: {target}/{profile}")
    packages = data.get("packages") or []
    allowed = {}
    for entry in packages:
        name = entry.get("name", "")
        if not PKG_NAME_RE.fullmatch(name) or name in allowed:
            raise ValueError(f"Invalid or duplicate package in selection catalog: {name!r}")
        allowed[name] = entry
    return data, allowed


def validate_custom_net(lan_ip="", hostname=""):
    if not isinstance(lan_ip, str) or not isinstance(hostname, str):
        raise ValueError("Invalid network fields")
    lan_ip, hostname = lan_ip.strip(), hostname.strip()
    if lan_ip:
        first = ipaddress.IPv4Address(lan_ip).packed[0]
        if first in (0, 127) or first >= 224:
            raise ValueError("Invalid LAN address range")
    if hostname and not re.fullmatch(r"[a-zA-Z0-9-]{1,32}", hostname):
        raise ValueError("Invalid hostname")
    return lan_ip, hostname


def issue_network(body):
    lines = [line.strip() for line in body.splitlines() if line.strip().startswith("Custom-Net:")]
    if not lines:
        return "", ""
    if len(lines) != 1:
        raise ValueError("Duplicate network settings")
    data = json.loads(lines[0].removeprefix("Custom-Net:").strip())
    if not isinstance(data, dict) or data.keys() - {"lan_ip", "hostname"}:
        raise ValueError("Unexpected network settings")
    return validate_custom_net(**data)


def parse_requested_packages(raw_spec, allowed):
    raw = (raw_spec or "").strip()
    if not raw:
        raise ValueError("Empty package selection")
    if raw in LEGACY_PRESETS:
        names = list(LEGACY_PRESETS[raw])
    else:
        names = [item.strip() for item in raw.split(",") if item.strip()]
    if not names:
        raise ValueError("No valid packages requested")
    unique = []
    seen = set()
    for name in names:
        if not PKG_NAME_RE.fullmatch(name):
            raise ValueError(f"Invalid package token: {name!r}")
        if name not in allowed:
            raise ValueError(f"Package is not in the curated whitelist: {name!r}")
        if name not in seen:
            unique.append(name)
            seen.add(name)
    return unique


def manifest(path):
    packages = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        name, separator, version = line.partition(" - ")
        if not separator or not name or not version or any(char.isspace() for char in name) or name in packages:
            raise ValueError(f"Invalid package manifest entry in {path.name}: {line!r}")
        packages[name] = version
    if not packages:
        raise ValueError(f"Empty package manifest: {path}")
    return packages


def check_packages(baseline, result, wanted):
    changed = {name: version for name, version in baseline.items() if result.get(name) != version}
    absent = set(wanted) - result.keys()
    if changed or absent:
        raise ValueError(f"Baseline packages changed: {sorted(changed)}; selected packages missing: {sorted(absent)}")


def package_arguments(info, baseline, wanted, profile=DEFAULT_PROFILE):
    defaults = None
    profile_packages = None
    selected_profile = False
    for line in info.splitlines():
        if line.startswith("Default Packages:"):
            defaults = line.partition(":")[2].split()
        elif line and not line[0].isspace():
            selected_profile = line == f"{profile}:"
        elif selected_profile and line.lstrip().startswith("Packages:"):
            profile_packages = line.partition(":")[2].split()
    if defaults is None or profile_packages is None:
        raise ValueError(f"Cannot identify the ImageBuilder default and {profile} profile packages")
    include = baseline.keys() | set(wanted)
    tokens = set(defaults + profile_packages)
    exclude = {f"-{name}" for name in tokens if not name.startswith("-") and name not in include}
    return " ".join(sorted(include) + sorted(exclude))


def sysupgrade_entry(path, target=DEFAULT_TARGET, profile=DEFAULT_PROFILE, board=DEFAULT_BOARD):
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["target"] != target or profile not in data["profiles"]:
        raise ValueError("Unexpected target or device profile")
    prof = data["profiles"][profile]
    if board and board not in prof["supported_devices"]:
        raise ValueError(f"Board {board} is missing from supported_devices")
    all_imgs = prof["images"]
    images = [im for im in all_imgs if im.get("filesystem") == "squashfs" and im.get("type") == "sysupgrade"]
    if not images:
        images = [im for im in all_imgs if im.get("type") == "sysupgrade"]
    if not images:
        images = [im for im in all_imgs if im.get("filesystem") == "squashfs" and im.get("type") == "combined-efi"]
    if not images:
        images = [im for im in all_imgs if im.get("type") in ("combined-efi", "combined")]
    if not images or Path(images[0]["name"]).name != images[0]["name"]:
        raise ValueError("Expected at least one local sysupgrade/combined image")
    return images[0]


def verify_firmware_output(out):
    images = sorted(p for p in out.iterdir() if p.is_file() and
                    p.name.endswith((".bin", ".itb", ".ubi", ".img.gz")))
    if not images or any(not image.stat().st_size for image in images):
        raise ValueError("Missing or empty firmware image")
    sums = out / "SHA256SUMS"
    if not sums.is_file():
        raise ValueError("Missing SHA256SUMS")
    expected = [f"{digest(image)}  {image.name}" for image in images]
    if sorted(sums.read_text(encoding="utf-8").splitlines()) != sorted(expected):
        raise ValueError("SHA256SUMS does not match the complete firmware set")
    return images


def prepare_release(out, ib_tag, run_id):
    """Name cached and fresh images per run without changing firmware bytes."""
    images = verify_firmware_output(out)
    ev = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    stem = f"doanduy-custom-{ev['profile']}-{ev['preset']}"
    if not re.fullmatch(r"[0-9]+", run_id) or any(not p.name.startswith(stem + "-") for p in images):
        raise ValueError("Invalid custom release name")
    names = {p.name: p.name.replace(stem, f"{stem}-run{run_id}", 1) for p in images}
    ev.update(ib_tag=ib_tag, run_id=run_id, image=names[ev["image"]])
    for extra in ev.get("extra_images", []):
        extra["name"] = names[extra["name"]]
    for p in images:
        p.rename(out / names[p.name])
    for field in ("lan_ip", "hostname"):
        ev["custom_" + field] = bool(ev.pop(field, ""))
    (out / "evidence.json").write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")
    sums = "".join(f"{digest(out / name)}  {name}\n" for name in names.values())
    (out / "SHA256SUMS").write_text(sums, encoding="utf-8")
    return verify_firmware_output(out)


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def artifact_label(packages):
    joined = "-".join(name.removeprefix("luci-app-").removeprefix("luci-") for name in packages)
    if len(joined) <= 40:
        return joined
    short_hash = hashlib.sha256(",".join(sorted(packages)).encode("utf-8")).hexdigest()[:10]
    return f"custom-{len(packages)}pkgs-{short_hash}"


def pick_temp_root(min_free=RAMDISK_MIN_FREE_BYTES):
    shm = Path("/dev/shm")
    if shm.is_dir() and os.access(shm, os.W_OK | os.X_OK):
        try:
            mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore")
            for ln in mounts.splitlines():
                parts = ln.split()
                if len(parts) >= 4 and parts[1] == "/dev/shm" and "noexec" in parts[3].split(","):
                    return None, False
        except OSError:
            pass
        try:
            if shutil.disk_usage(shm).free >= min_free:
                return str(shm), True
        except OSError:
            pass
    return None, False


def extract_archive(archive, dest):
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        with subprocess.Popen([zstd_bin, "-dc", "-T4", str(archive)], stdout=subprocess.PIPE) as dec:
            tar_res = subprocess.run(["tar", "-xf", "-", "-C", str(dest)], stdin=dec.stdout)
            dec.stdout.close()
            dec_rc = dec.wait()
            if dec_rc != 0 or tar_res.returncode != 0:
                raise RuntimeError(f"Fast zstd extraction failed (zstd={dec_rc}, tar={tar_res.returncode})")
        return "zstd-T4"
    subprocess.run(["tar", "--zstd", "-xf", str(archive), "-C", str(dest)], check=True)
    return "tar-zstd"


_FAST_FORMAT_PKGS_SCRIPT = r'''#!/usr/bin/env python3
import json, os, re, shlex, subprocess, sys

apk_cmd = sys.argv[1]
pkgs = sys.argv[2:]
if not pkgs:
    raise SystemExit(0)

tokens = shlex.split(apk_cmd)
env = os.environ.copy()
while tokens and "=" in tokens[0] and not tokens[0].startswith("-") and "/" not in tokens[0].split("=", 1)[0]:
    k, v = tokens.pop(0).split("=", 1)
    env[k] = v

abi_map = {}
loaded = False
for extra in (
    ["query", "--no-network", "--format", "json", "--fields", "name,provides,tags", "*"],
    ["query", "--format", "json", "--fields", "name,provides,tags", "*"],
):
    res = subprocess.run(tokens + extra, env=env, capture_output=True, text=True)
    if res.returncode == 0 and res.stdout.strip():
        try:
            data = json.loads(res.stdout)
            if isinstance(data, dict) and "packages" in data:
                data = data["packages"]
            if isinstance(data, list) and data:
                for p in data:
                    if not isinstance(p, dict):
                        continue
                    pname = str(p.get("name") or "")
                    abi = ""
                    for t in (p.get("tags") or []):
                        if isinstance(t, str) and t.startswith("openwrt:abiversion="):
                            abi = t.split("=", 1)[1]
                            break
                    if not abi or not pname:
                        continue
                    if pname.endswith(abi) and len(pname) > len(abi):
                        abi_map[pname[:-len(abi)]] = abi
                    for prov in (p.get("provides") or []):
                        base = re.split(r"[=<>~]", str(prov), 1)[0]
                        if base and not base.endswith(abi) and pname == base + abi:
                            abi_map[base] = abi
                loaded = True
                break
        except Exception:
            pass

out = []
if loaded:
    for pkg in pkgs:
        pkg_name, sep, pkg_ver = pkg.partition("=")
        suf = abi_map.get(pkg_name, "")
        out.append(f"{pkg_name}{suf}{sep}{pkg_ver}")
else:
    # Fail-safe fallback matching stock OpenWrt GetABISuffix behavior
    for pkg in pkgs:
        pkg_name, sep, pkg_ver = pkg.partition("=")
        r = subprocess.run(tokens + ["query", "--fields", "tags", "--match", "provides", pkg_name], env=env, capture_output=True, text=True)
        suf = ""
        for tok in r.stdout.split():
            if tok.startswith("openwrt:abiversion="):
                suf = tok.split("=", 1)[1]
                break
        out.append(f"{pkg_name}{suf}{sep}{pkg_ver}")

sys.stdout.write(" ".join(out))
'''


def accelerate_imagebuilder(builder: Path) -> list[str]:
    """Apply bit-for-bit equivalent speedups to an extracted ImageBuilder root in RAM disk."""
    applied: list[str] = []
    tmp_dir = builder / "tmp"
    tmp_dir.mkdir(exist_ok=True)
    # Prevent apk from printing 500+ 'failed to read repositories' errors when standalone IB omits empty file
    repo_file = builder / "repositories"
    if not repo_file.exists():
        repo_file.write_text("", encoding="utf-8")
        applied.append("empty-repositories")

    # Speedup 1: Batch FormatPackages ABI lookup from ~514 serial apk forks (~28s) into 1 JSON query (~0.05s)
    mk_path = builder / "Makefile"
    if mk_path.is_file():
        mk_txt = mk_path.read_text(encoding="utf-8", errors="replace")
        fmt_re = re.compile(
            r"define FormatPackages\n.*?^endef$",
            re.MULTILINE | re.DOTALL,
        )
        if "define GetABISuffix" in mk_txt and fmt_re.search(mk_txt):
            helper = tmp_dir / "_fast_format_pkgs.py"
            helper.write_text(_FAST_FORMAT_PKGS_SCRIPT, encoding="utf-8")
            helper.chmod(0o755)
            fast_block = (
                "define FormatPackages\n"
                "$(shell python3 $(TOPDIR)/tmp/_fast_format_pkgs.py '$(subst ','\"'\"',$(APK))' $(strip $(subst \",,$(1))))\n"
                "endef"
            )
            mk_new, n = fmt_re.subn(lambda _m: fast_block, mk_txt, count=1)
            if n == 1:
                mk_path.write_text(mk_new, encoding="utf-8")
                applied.append("batch-apk-abi")

    # Speedup 2: Batch O(N^2) tar --delete inside prepare_rootfs (~450 full tar rewrites = ~14s -> 1 call = ~0.02s)
    rootfs_mk = builder / "include" / "rootfs.mk"
    if rootfs_mk.is_file():
        rmk_txt = rootfs_mk.read_text(encoding="utf-8", errors="replace")
        old_del = '[ -n "$(CONFIG_USE_APK)" ] && $(STAGING_DIR_HOST)/bin/tar --delete -f ./lib/apk/db/scripts.tar $$(basename $$script); \\'
        gz_re = re.compile(
            r'\[ -n "\$\(CONFIG_USE_APK\)" \] && \$\(STAGING_DIR_HOST\)/bin/(?:libdeflate-)?gzip [^\n]*\./lib/apk/db/scripts\.tar; \\'
        )
        m_gz = gz_re.search(rmk_txt)
        if old_del in rmk_txt and m_gz:
            old_gz = m_gz.group(0)
            rmk_new = rmk_txt.replace(
                "for script in $$IPKG_POSTINST_PATH; do \\",
                'rm -f "$(TMP_DIR)/_postinst_del.list"; \\\n\t\tfor script in $$IPKG_POSTINST_PATH; do \\',
                1,
            ).replace(
                old_del,
                '[ -n "$(CONFIG_USE_APK)" ] && printf \'%s\\0\' "$$(basename $$script)" >> "$(TMP_DIR)/_postinst_del.list"; \\',
                1,
            ).replace(
                old_gz,
                '[ -n "$(CONFIG_USE_APK)" ] && [ -s "$(TMP_DIR)/_postinst_del.list" ] && xargs -0 -r $(STAGING_DIR_HOST)/bin/tar --delete -f ./lib/apk/db/scripts.tar < "$(TMP_DIR)/_postinst_del.list" && rm -f "$(TMP_DIR)/_postinst_del.list"; \\\n\t\t' + old_gz,
                1,
            )
            if rmk_new != rmk_txt:
                rootfs_mk.write_text(rmk_new, encoding="utf-8")
                applied.append("batch-tar-delete")
    return applied


def _read_sha256sum_entry(sums_path: Path, filename: str) -> str:
    if not sums_path.is_file():
        return ""
    for line in sums_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = re.split(r"\s+", line.strip(), maxsplit=1)
        if len(parts) == 2 and parts[1].lstrip("./") == filename and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return parts[0].lower()
    return ""


def write_summary(profile, label, timings, used_ramdisk, extract_mode, image_name, accel_patches=None):
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    accel_str = ",".join(accel_patches or []) or "none"
    lines = [
        f"### ImageBuilder Timing · `{profile}` (`{label}`)",
        f"- Output: `{image_name}`",
        f"- Workspace: `{'/dev/shm (RAM disk)' if used_ramdisk else 'runner disk'}` · Decompress: `{extract_mode}` · Accel: `{accel_str}`",
        f"- Extract: **{timings['extract_s']:.2f}s** · `make info`: **{timings['make_info_s']:.2f}s** · `make image`: **{timings['make_image_s']:.2f}s** · Verify: **{timings['verify_s']:.2f}s** · **Total: {timings['total_s']:.2f}s**",
    ]
    print("\n".join(lines), flush=True)
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n\n")


def build(base, out, source, raw_spec, selection_path=SELECTION_PATH,
          target=DEFAULT_TARGET, profile=DEFAULT_PROFILE, board=DEFAULT_BOARD, prefix=DEFAULT_PREFIX,
          profiles_baseline=False, strict_baseline_versions=True, lan_ip="", hostname="",
          skip_base_sha256=False):
    lan_ip, hostname = validate_custom_net(lan_ip, hostname)
    t_start = time.monotonic()
    _, allowed = load_selection(selection_path, target=target, profile=profile)
    packages = parse_requested_packages(raw_spec, allowed)
    label = artifact_label(packages)
    if not skip_base_sha256:
        subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=base, check=True)
    actual_source = (base / "source-commit.txt").read_text(encoding="utf-8").strip()
    if source == "auto":
        if not re.fullmatch(r"[0-9a-f]{40}", actual_source):
            raise ValueError(f"Invalid source commit in source-commit.txt: {actual_source!r}")
        source = actual_source
    elif actual_source != source:
        raise ValueError("Unexpected source commit")
    base_prof_data = json.loads((base / "baseline-profiles.json").read_text(encoding="utf-8"))
    sysupgrade_entry(base / "baseline-profiles.json", target=target, profile=profile, board=board)
    baseline_path = base / "baseline.manifest"
    if not baseline_path.is_file() and (base / "manifests.tar").is_file():
        with tempfile.TemporaryDirectory() as mf_td:
            subprocess.run(["tar", "-xf", str(base / "manifests.tar"), "-C", mf_td], check=True)
            matches = [p for p in Path(mf_td).glob("*.manifest") if p.name == f"{profile}.manifest" or p.name.endswith(f"-{profile}.manifest")]
            if len(matches) != 1:
                matches = list(Path(mf_td).glob(f"*{profile}*.manifest"))
            if len(matches) != 1:
                all_mfs = list(Path(mf_td).glob("*.manifest"))
                if len(all_mfs) == 1:
                    matches = all_mfs
            if len(matches) != 1:
                raise ValueError(f"Expected 1 baseline manifest for {profile} in manifests.tar, found {len(matches)}")
            baseline = manifest(matches[0])
            strict_baseline_versions = True
    elif baseline_path.is_file():
        baseline = manifest(baseline_path)
    else:
        raise ValueError(f"Missing baseline.manifest (and manifests.tar) for {profile} — refusing to build a stripped ROM!")
    required_builtins = set()
    if profiles_baseline:
        base_pkgs = set(base_prof_data.get("default_packages") or [])
        base_pkgs.update((base_prof_data.get("profiles") or {}).get(profile, {}).get("device_packages") or [])
        if "luci-app-doanduy-modem" in base_pkgs:
            required_builtins.add("luci-app-doanduy-modem")
    archive = base / "imagebuilder.tar.zst"
    ib_sha256 = _read_sha256sum_entry(base / "SHA256SUMS", "imagebuilder.tar.zst")

    temp_root, used_ramdisk = pick_temp_root()
    timings = {}
    with tempfile.TemporaryDirectory(dir=temp_root) as temp:
        tmp = Path(temp)
        t0 = time.monotonic()
        extract_mode = extract_archive(archive, tmp)
        timings["extract_s"] = round(time.monotonic() - t0, 2)

        candidates = list(tmp.glob("*/Makefile"))
        if len(candidates) != 1:
            raise ValueError("ImageBuilder archive must contain one build root")
        builder = candidates[0].parent
        accel_patches = accelerate_imagebuilder(builder)

        t0 = time.monotonic()
        info = subprocess.check_output(["make", "info"], cwd=builder, text=True)
        timings["make_info_s"] = round(time.monotonic() - t0, 2)

        pkg_arg = package_arguments(info, baseline, packages, profile=profile)
        args = ["make", "image", f"PROFILE={profile}", "PACKAGES=" + pkg_arg]
        has_overlay = (base / "rootfs-overlay.tar").exists()
        if has_overlay or lan_ip or hostname:
            overlay = tmp / "overlay"
            overlay.mkdir()
            if has_overlay:
                subprocess.run(["tar", "-xf", str(base / "rootfs-overlay.tar"), "-C", str(overlay)], check=True)
            if lan_ip or hostname:
                uci_dir = overlay / "etc" / "uci-defaults"
                uci_dir.mkdir(parents=True, exist_ok=True)
                uci_lines = ["#!/bin/sh"]
                if lan_ip:
                    uci_lines += [f"uci set network.lan.ipaddr='{lan_ip}'", "uci commit network"]
                if hostname:
                    uci_lines += [f"uci set system.@system[0].hostname='{hostname}'", "uci commit system"]
                uci_lines.append("exit 0")
                uci_file = uci_dir / "99-doanduy-custom-net"
                uci_file.write_text("\n".join(uci_lines) + "\n", encoding="utf-8", newline="\n")
                uci_file.chmod(0o755)
            args.append(f"FILES={overlay}")

        t0 = time.monotonic()
        subprocess.run(args, cwd=builder, check=True)
        timings["make_image_s"] = round(time.monotonic() - t0, 2)

        t0 = time.monotonic()
        target_dir = builder / "bin/targets" / target
        entry = sysupgrade_entry(target_dir / "profiles.json", target=target, profile=profile, board=board)
        image = target_dir / entry["name"]
        if digest(image) != entry["sha256"]:
            raise ValueError("Firmware digest does not match profiles.json")
        manifests = list(target_dir.glob(f"*{profile}*.manifest"))
        if len(manifests) != 1:
            raise ValueError(f"Expected exactly one {profile} package manifest")
        actual = manifest(manifests[0])
        if strict_baseline_versions:
            check_packages(baseline, actual, packages)
        else:
            missing_base = (baseline.keys() | set(packages) | required_builtins) - actual.keys()
            if missing_base:
                raise ValueError(f"Packages missing from built manifest: {sorted(missing_base)[:30]} (total {len(missing_base)})")
        out.mkdir(parents=True, exist_ok=True)
        ext = ".img.gz" if entry["name"].endswith(".img.gz") else (".itb" if entry["name"].endswith(".itb") else ".bin")
        primary_type = entry.get("type") or "sysupgrade"
        firmware_name = (f"{prefix}-{profile}-{label}-{primary_type}{ext}" if profiles_baseline
                         else f"{prefix}-{label}-sysupgrade.bin")
        shutil.copyfile(image, out / firmware_name)
        extra_images = []
        if profiles_baseline:
            prof_data = json.loads((target_dir / "profiles.json").read_text(encoding="utf-8"))
            for im in (prof_data.get("profiles") or {}).get(profile, {}).get("images") or []:
                iname = im.get("name") or ""
                itype = im.get("type") or ""
                if not iname or iname == entry["name"] or Path(iname).name != iname:
                    continue
                if itype in ("factory", "initramfs", "kernel", "recovery") and (target_dir / iname).is_file():
                    if digest(target_dir / iname) != im.get("sha256"):
                        raise ValueError(f"Digest mismatch for extra image {iname}")
                    suffix = "-".join(p for p in (im.get("filesystem") or "", itype) if p)
                    iext = ".img.gz" if iname.endswith(".img.gz") else (Path(iname).suffix or ".bin")
                    dst_name = f"{prefix}-{profile}-{label}-{suffix}{iext}"
                    if (out / dst_name).exists():
                        continue
                    shutil.copyfile(target_dir / iname, out / dst_name)
                    extra_images.append({"name": dst_name, "type": itype, "filesystem": im.get("filesystem") or "", "sha256": im["sha256"]})
        shutil.copyfile(manifests[0], out / "packages.manifest")
        timings["verify_s"] = round(time.monotonic() - t0, 2)
        timings["total_s"] = round(time.monotonic() - t_start, 2)

        evidence = {
            "schema": 2, "target": target, "profile": profile, "board": board,
            "source_commit": source, "preset": label, "requested": packages,
            "image": firmware_name, "image_sha256": entry["sha256"],
            "extra_images": extra_images,
            "imagebuilder_sha256": ib_sha256 or digest(archive),
            "packages": {name: actual[name] for name in packages},
            "sources": {name: allowed[name]["source"] for name in packages},
            "ramdisk": used_ramdisk, "extract_mode": extract_mode,
            "accel_patches": accel_patches, "timings": timings,
        }
        if lan_ip:
            evidence["lan_ip"] = lan_ip
        if hostname:
            evidence["hostname"] = hostname
        (out / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        sum_lines = [f"{entry['sha256']}  {firmware_name}"] + [f"{x['sha256']}  {x['name']}" for x in extra_images]
        (out / "SHA256SUMS").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")
        write_summary(profile, label, timings, used_ramdisk, extract_mode, firmware_name, accel_patches=accel_patches)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("source")
    parser.add_argument("packages", help="Legacy preset name or comma-separated whitelisted LuCI package names")
    parser.add_argument("--selection", type=Path, default=SELECTION_PATH)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument("--profile", default=DEFAULT_PROFILE)
    parser.add_argument("--board", default=DEFAULT_BOARD)
    parser.add_argument("--prefix", default=DEFAULT_PREFIX)
    parser.add_argument("--profiles-baseline", action="store_true",
                        help="Allow multi-profile ImageBuilder archive using manifests.tar or external baseline.manifest")
    parser.add_argument("--relaxed-baseline-versions", action="store_true",
                        help="Enforce full baseline package preservation (exact names, allow minor version bumps when manifest comes from latest published release)")
    parser.add_argument("--skip-base-sha256", action="store_true",
                        help="Skip redundant sha256sum --check SHA256SUMS when caller already verified or restored content-addressed base cache")
    parser.add_argument("--lan-ip", default="", help="Optional custom LAN IPv4 written to /etc/uci-defaults/99-doanduy-custom-net")
    parser.add_argument("--hostname", default="", help="Optional custom hostname written to /etc/uci-defaults/99-doanduy-custom-net")
    args = parser.parse_args()
    build(args.base.resolve(), args.out.resolve(), args.source, args.packages,
          args.selection.resolve(), args.target, args.profile, args.board, args.prefix,
          profiles_baseline=args.profiles_baseline,
          strict_baseline_versions=not args.relaxed_baseline_versions,
          lan_ip=args.lan_ip,
          hostname=args.hostname,
          skip_base_sha256=args.skip_base_sha256)
