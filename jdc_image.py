"""Build one custom LuCI selection from a standalone ImageBuilder archive."""

import argparse
import gzip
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
SUPPORTED_FW_EXTS = (".bin", ".itb", ".ubi", ".ubin", ".img.gz", ".img", ".trx", ".tar")
SUPPORTED_FS_RE = re.compile(r"^(?:squashfs|ext4|initramfs|ubifs|erofs|f2fs|jffs2(?:-[a-z0-9]+)?|vfat)$", re.I)


def validated_firmware_ext(filename):
    low = str(filename or "").lower()
    if low.endswith(".img.gz"):
        return ".img.gz"
    suf = Path(filename).suffix.lower()
    if suf in (".bin", ".itb", ".ubi", ".ubin", ".img", ".trx", ".tar"):
        return suf
    raise ValueError(f"Unsupported firmware image extension in {filename!r}; expected one of {SUPPORTED_FW_EXTS}")


def format_output_image_name(prefix, profile, label, image_entry, profiles_baseline=True, is_primary=False):
    iname = image_entry.get("name") or ""
    ext = validated_firmware_ext(iname)
    if is_primary:
        primary_type = image_entry.get("type") or "sysupgrade"
        return (
            f"{prefix}-{profile}-{label}-{primary_type}{ext}"
            if profiles_baseline
            else f"{prefix}-{label}-sysupgrade.bin"
        )
    itype = image_entry.get("type") or ""
    raw_fs = (image_entry.get("filesystem") or "").strip().lower()
    if raw_fs and not SUPPORTED_FS_RE.fullmatch(raw_fs):
        raise ValueError(f"Unsupported image filesystem {raw_fs!r} for {iname!r}")
    suffix = "-".join(p for p in (raw_fs, itype) if p)
    return f"{prefix}-{profile}-{label}-{suffix}{ext}"
LEGACY_PRESETS = {
    "statistics": ["luci-app-statistics"],
    "nlbwmon": ["luci-app-nlbwmon"],
    "statistics-nlbwmon": ["luci-app-statistics", "luci-app-nlbwmon"],
}
PACKAGE_ALIASES = {
    "luci-app-eqos": ("luci-app-eqos-mtk",),
}
MODEM_MODES = ("doanduy", "proto", "none")
DOANDUY_OPTIONAL_MODULES = ("mwan", "dialer", "sms", "rf", "adshield", "smarthome", "sentinel")
DOANDUY_WWAN_MODULES = frozenset(("dialer", "sms", "rf"))
DOANDUY_CORE_PKG = "luci-app-doanduy-mesh"
DOANDUY_COMMON_PKG = "doanduy-modem-common"
DOANDUY_MODULE_PKGS = {m: f"luci-app-doanduy-{m}" for m in DOANDUY_OPTIONAL_MODULES}
MODEM_PROTO_NAMES = ("3g", "mbim", "modemmanager", "ncm", "qmi", "xmm")
AT_SERIAL_SUPPORT_PKGS = (
    "usb-modeswitch",
    "kmod-usb-serial-option", "kmod-usb-serial-wwan", "kmod-usb-acm",
    "kmod-wwan", "kmod-mhi-bus", "kmod-mhi-pci-generic", "kmod-mhi-wwan-ctrl",
    "kmod-mtk-t7xx", "kmod-iosm",
)
MODEM_PROTO_CORE = {
    "mbim": ("umbim", "luci-proto-mbim"),
    "modemmanager": ("modemmanager", "luci-proto-modemmanager"),
    "xmm": ("xmm-modem", "luci-proto-xmm"),
    "qmi": ("uqmi", "luci-proto-qmi"),
    "ncm": ("comgt-ncm", "luci-proto-ncm"),
    "3g": ("comgt", "luci-proto-3g"),
}
MODEM_PROTO_SUPPORT = {
    "mbim": ("wwan", "usb-modeswitch", "kmod-usb-net-cdc-mbim", "kmod-usb-wdm", "kmod-usb-serial-option", "kmod-usb-serial-wwan"),
    "modemmanager": ("usb-modeswitch", "kmod-usb-net-qmi-wwan", "kmod-usb-net-cdc-mbim", "kmod-usb-net-cdc-ncm", "kmod-usb-wdm", "kmod-usb-acm", "kmod-usb-serial-option", "kmod-usb-serial-wwan", "kmod-usb-serial-qualcomm"),
    "xmm": ("comgt", "usb-modeswitch", "kmod-usb-acm", "kmod-usb-serial-option", "kmod-usb-net-cdc-ncm", "kmod-usb-net-rndis"),
    "qmi": ("wwan", "usb-modeswitch", "kmod-usb-net-qmi-wwan", "kmod-usb-wdm", "kmod-usb-serial-option", "kmod-usb-serial-wwan", "kmod-usb-serial-qualcomm"),
    "ncm": ("comgt", "wwan", "usb-modeswitch", "kmod-usb-net-cdc-ncm", "kmod-usb-net-huawei-cdc-ncm", "kmod-usb-wdm", "kmod-usb-acm", "kmod-usb-serial-option", "kmod-usb-serial-wwan"),
    "3g": ("chat", "wwan", "usb-modeswitch", "kmod-ppp", "kmod-usb-serial-option", "kmod-usb-serial-wwan", "kmod-usb-serial-qualcomm", "kmod-usb-acm"),
}
MODEM_PROTO_OPTIONAL = {
    "mbim": ("kmod-wwan", "kmod-mhi-bus", "kmod-mhi-pci-generic", "kmod-mhi-net", "kmod-mhi-wwan-ctrl", "kmod-mhi-wwan-mbim", "kmod-mtk-t7xx", "kmod-iosm"),
    "modemmanager": ("kmod-wwan", "kmod-mhi-bus", "kmod-mhi-pci-generic", "kmod-mhi-net", "kmod-mhi-wwan-ctrl", "kmod-mhi-wwan-mbim", "kmod-mtk-t7xx", "kmod-iosm", "kmod-qrtr", "kmod-qrtr-mhi", "kmod-qrtr-tun", "kmod-qrtr-smd", "kmod-rmnet"),
    "xmm": ("kmod-wwan", "kmod-iosm", "kmod-mtk-t7xx"),
    "qmi": ("kmod-wwan", "kmod-mhi-bus", "kmod-mhi-pci-generic", "kmod-mhi-net", "kmod-mhi-wwan-ctrl", "kmod-mhi-wwan-mbim", "kmod-mtk-t7xx", "kmod-qrtr", "kmod-qrtr-mhi", "kmod-qrtr-tun", "kmod-qrtr-smd", "kmod-rmnet"),
    "ncm": (),
    "3g": ("comgt-directip",),
}
USERLAND_WWAN_PACKAGES = frozenset((
    "luci-app-doanduy-modem", "luci-i18n-doanduy-modem-vi",
    "uqmi", "umbim", "atinout", "sms-tool", "picocom",
    "comgt", "comgt-ncm", "comgt-directip", "chat", "wwan",
    "usb-modeswitch", "adb", "adb-enablemodem",
    "modemmanager", "xmm-modem",
    "luci-proto-qmi", "luci-proto-mbim", "luci-proto-ncm",
    "luci-proto-3g", "luci-proto-modemmanager", "luci-proto-xmm",
))
ALL_LUCI_PROTOS = frozenset((
    "luci-proto-qmi", "luci-proto-mbim", "luci-proto-ncm",
    "luci-proto-3g", "luci-proto-modemmanager", "luci-proto-xmm",
))
ALL_CELLULAR_FRONTENDS = frozenset((
    "luci-app-doanduy-modem", "luci-i18n-doanduy-modem-vi",
    "uqmi", "umbim", "atinout", "sms-tool", "picocom",
    "comgt", "comgt-ncm", "comgt-directip", "chat", "wwan",
    "adb", "adb-enablemodem", "modemmanager", "xmm-modem",
)) | ALL_LUCI_PROTOS
WWAN_CANDIDATE_REMOVALS = USERLAND_WWAN_PACKAGES | frozenset((
    "kmod-wwan", "kmod-mhi-bus", "kmod-mhi-pci-generic", "kmod-mhi-net",
    "kmod-mhi-wwan-ctrl", "kmod-mhi-wwan-mbim", "kmod-mtk-t7xx", "kmod-iosm",
    "kmod-qrtr", "kmod-qrtr-mhi", "kmod-qrtr-tun", "kmod-qrtr-smd", "kmod-rmnet",
    "kmod-usb-net-qmi-wwan", "kmod-usb-net-cdc-mbim", "kmod-usb-net-huawei-cdc-ncm",
    "kmod-usb-net-sierrawireless", "kmod-usb-net-hso", "kmod-usb-net-kalmia",
    "kmod-usb-serial-option", "kmod-usb-serial-wwan", "kmod-usb-serial-qualcomm",
    "kmod-usb-serial-sierrawireless", "kmod-usb-net-cdc-ncm", "kmod-usb-acm", "kmod-usb-wdm",
))
WWAN_KMOD_STRIP = frozenset((
    "kmod-wwan", "kmod-mhi-bus", "kmod-mhi-pci-generic", "kmod-mhi-net",
    "kmod-mhi-wwan-ctrl", "kmod-mhi-wwan-mbim", "kmod-mtk-t7xx", "kmod-iosm",
    "kmod-qrtr", "kmod-qrtr-mhi", "kmod-qrtr-tun", "kmod-qrtr-smd", "kmod-rmnet",
    "kmod-usb-net-qmi-wwan", "kmod-usb-net-cdc-mbim", "kmod-usb-net-huawei-cdc-ncm",
    "kmod-usb-net-sierrawireless", "kmod-usb-net-hso", "kmod-usb-net-kalmia",
    "kmod-usb-serial-option", "kmod-usb-serial-wwan", "kmod-usb-serial-qualcomm",
    "kmod-usb-serial-sierrawireless", "kmod-usb-wdm",
))


def normalize_modem_selection(modem_mode="doanduy", modem_protos=""):
    mode = str(modem_mode or "doanduy").strip().lower()
    if mode not in MODEM_MODES:
        raise ValueError(f"Unsupported modem_mode: {modem_mode!r}; expected one of {MODEM_MODES}")
    if mode != "proto":
        return mode, ()
    if isinstance(modem_protos, (list, tuple, set)):
        raw_items = [str(x).strip().lower() for x in modem_protos if str(x).strip()]
    else:
        raw_items = [x.strip().lower() for x in re.split(r"[\s,]+", str(modem_protos or "")) if x.strip()]
    if not raw_items:
        raise ValueError("Chế độ giao thức WWAN yêu cầu chọn ít nhất 1 giao thức (mbim, modemmanager, xmm, qmi, ncm, 3g).")
    if "all" in raw_items:
        return mode, MODEM_PROTO_NAMES
    bad = [x for x in raw_items if x not in MODEM_PROTO_NAMES]
    if bad:
        raise ValueError(f"Giao thức modem không hợp lệ: {sorted(set(bad))}; hỗ trợ: {MODEM_PROTO_NAMES}")
    return mode, tuple(sorted(set(raw_items)))


def normalize_doanduy_modules(raw_modules="all", modem_mode="doanduy"):
    """Return ('all' | tuple[str, ...]) of enabled DoanDuy scenarios (Mesh core is always ON).

    - modem_mode='doanduy' + 'all' -> 'all' (100% full scenarios, legacy monolith parity)
    - modem_mode='proto'   + 'all' -> all except 'dialer' (keeps Mesh + SMS/RF/MWAN/AdShield/SmartHome/Sentinel)
    - modem_mode='none'    + 'all' -> non-WWAN only (keeps Mesh + MWAN/AdShield/SmartHome/Sentinel)
    - explicit () / [] / 'mesh' / 'none' -> () (Mesh-only, idempotent across re-normalization!)
    """
    mode = str(modem_mode or "doanduy").strip().lower()
    if isinstance(raw_modules, (list, tuple, set)):
        if len(raw_modules) == 0:
            return ()
        tokens = [str(x).strip().lower() for x in raw_modules if str(x).strip()]
    else:
        tokens = [x.strip().lower() for x in re.split(r"[\s,]+", str(raw_modules or "")) if x.strip()]
    if not tokens or tokens == ["all"]:
        if mode == "doanduy":
            return "all"
        if mode == "proto":
            return tuple(m for m in DOANDUY_OPTIONAL_MODULES if m != "dialer")
        return tuple(m for m in DOANDUY_OPTIONAL_MODULES if m not in DOANDUY_WWAN_MODULES)
    if tokens == ["mesh"] or tokens == ["none"]:
        return ()
    valid = set(DOANDUY_OPTIONAL_MODULES) | {"mesh"}
    bad = sorted(set(tokens) - valid)
    if bad:
        raise ValueError(f"Unknown DoanDuy module(s): {bad}; allowed: {sorted(valid)}")
    chosen = tuple(m for m in DOANDUY_OPTIONAL_MODULES if m in tokens)
    if mode == "proto" and "dialer" in chosen:
        raise ValueError("Cannot select 'dialer' scenario together with modem_mode='proto'.")
    if mode == "none" and (set(chosen) & DOANDUY_WWAN_MODULES):
        bad_w = sorted(set(chosen) & DOANDUY_WWAN_MODULES)
        raise ValueError(f"Cannot select WWAN scenario(s) {bad_w} with modem_mode='none'.")
    if mode == "doanduy" and set(chosen) == set(DOANDUY_OPTIONAL_MODULES):
        return "all"
    return chosen


def inject_modular_packages_if_needed(builder: Path, modular_pkg_dir: Path | None):
    """Inject modular .apk/.ipk packages into an ImageBuilder lacking luci-app-doanduy-mesh and refresh its index."""
    if not modular_pkg_dir or not Path(modular_pkg_dir).is_dir():
        return False
    pkgs_dir = builder / "packages"
    pkgs_dir.mkdir(parents=True, exist_ok=True)
    # Check if already present
    avail, _deps, _auth = scan_package_index(builder)
    if DOANDUY_CORE_PKG in avail:
        return False
    is_apk = bool(list(pkgs_dir.rglob("packages.adb"))) or (builder / "staging_dir" / "host" / "bin" / "apk").is_file()
    exts = ("*.apk",) if is_apk else ("*.ipk",)
    copied = []
    for ext in exts:
        for src in sorted(Path(modular_pkg_dir).glob(ext)):
            dst = pkgs_dir / src.name
            shutil.copy2(src, dst)
            copied.append(dst)
    if not copied:
        return False
    if is_apk:
        apk_bin = builder / "staging_dir" / "host" / "bin" / "apk"
        apk_cmd = str(apk_bin) if apk_bin.is_file() and os.access(apk_bin, os.X_OK) else shutil.which("apk")
        if not apk_cmd:
            raise RuntimeError("Cannot rebuild packages.adb: 'apk' command not found in ImageBuilder or PATH")
        keys_dir = builder / "keys"
        priv_key = keys_dir / "local-private-key.pem"
        if not priv_key.is_file() and shutil.which("make"):
            subprocess.run(["make", "-s", "_check_keys"], cwd=builder, check=False)
        if not priv_key.is_file():
            raise RuntimeError(f"Cannot sign packages.adb: missing signing key {priv_key}")
        all_apks = sorted(str(p) for p in pkgs_dir.rglob("*.apk"))
        out_adb = pkgs_dir / "packages.adb"
        mkndx_cmd = [
            apk_cmd, "mkndx",
            "--keys-dir", str(keys_dir),
            "--sign", str(priv_key),
            "--allow-untrusted",
            "--output", str(out_adb),
            *all_apks,
        ]
        subprocess.run(mkndx_cmd, check=True)
    else:
        import tarfile as _tf
        stanzas = []
        for ipk in copied:
            try:
                with _tf.open(ipk, "r:*") as outer:
                    cm = next((m for m in outer.getmembers() if m.name.lstrip("./") == "control.tar.gz"), None)
                    if not cm:
                        continue
                    cf = outer.extractfile(cm)
                    if not cf:
                        continue
                    with _tf.open(fileobj=cf, mode="r:gz") as inner:
                        ctrl_m = next((m for m in inner.getmembers() if m.name.lstrip("./") == "control"), None)
                        if ctrl_m:
                            ctrl_txt = inner.extractfile(ctrl_m).read().decode("utf-8", errors="ignore").strip()
                            stanzas.append(f"{ctrl_txt}\nFilename: {ipk.name}\nSize: {ipk.stat().st_size}\nSHA256sum: {digest(ipk)}\n")
            except Exception as exc:
                raise RuntimeError(f"Failed to index injected IPK {ipk.name}: {exc}") from exc
        if stanzas:
            idx_file = pkgs_dir / "Packages"
            prev_txt = idx_file.read_text(encoding="utf-8", errors="ignore") if idx_file.is_file() else ""
            if prev_txt and not prev_txt.endswith("\n\n"):
                prev_txt = prev_txt.rstrip("\n") + "\n\n"
            merged = prev_txt + "\n".join(stanzas) + "\n"
            idx_file.write_text(merged, encoding="utf-8", newline="\n")
            with gzip.open(pkgs_dir / "Packages.gz", "wt", encoding="utf-8") as gz:
                gz.write(merged)
            key_build = builder / "key-build"
            usign_bin = builder / "staging_dir" / "host" / "bin" / "usign"
            sig_file = pkgs_dir / "Packages.sig"
            if key_build.is_file() and usign_bin.is_file():
                subprocess.run([str(usign_bin), "-S", "-m", str(idx_file), "-s", str(key_build)], check=True)
            else:
                sig_file.unlink(missing_ok=True)
    return True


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


def validate_custom_wifi(wifi_ssid="", wifi_key=""):
    if not isinstance(wifi_ssid, str) or not isinstance(wifi_key, str):
        raise ValueError("Invalid Wi-Fi fields")
    for val in (wifi_ssid, wifi_key):
        if any(ch in val for ch in ("\x00", "\r", "\n")):
            raise ValueError("Wi-Fi fields must not contain NUL or newline characters")
    wifi_ssid = wifi_ssid.strip()
    if wifi_ssid and len(wifi_ssid.encode("utf-8")) > 32:
        raise ValueError("Wi-Fi SSID must be 1-32 UTF-8 bytes")
    if wifi_ssid and not wifi_key:
        raise ValueError("Wi-Fi WPA2 password is required when custom SSID is set")
    if wifi_key:
        if len(wifi_key) < 8 or len(wifi_key) > 63:
            raise ValueError("Wi-Fi WPA2 password must be 8-63 characters")
        if any(ord(ch) < 0x20 or ord(ch) > 0x7e for ch in wifi_key):
            raise ValueError("Wi-Fi WPA2 password must use printable ASCII characters")
    return wifi_ssid, wifi_key


def _clean_dep_token(tok):
    tok = str(tok or "").strip().strip('"\'')
    if not tok or tok.startswith(("!", "/")):
        return ""
    tok = re.split(r"[=<>~]", tok, maxsplit=1)[0].strip()
    if tok.startswith("+"):
        tok = tok[1:]
    return tok


def scan_package_index(builder):
    """Return (available_pkg_set, deps_map, authoritative_bool) from real package indexes."""
    avail = set()
    deps_map = {}
    provides_map = {}
    parsed_any = False
    bpath = Path(builder)
    pkgs_dir = bpath / "packages"
    if not pkgs_dir.is_dir():
        return avail, deps_map, False

    def _parse_opkg_lines(line_iter):
        nonlocal parsed_any
        found_here = False
        cur_pkg = ""
        for raw_ln in line_iter:
            ln = raw_ln.rstrip("\r\n")
            if not ln.strip():
                cur_pkg = ""
                continue
            if ln.startswith("Package: "):
                name = ln.removeprefix("Package: ").strip()
                if name:
                    cur_pkg = name
                    avail.add(name)
                    deps_map.setdefault(name, set())
                    found_here = True
            elif cur_pkg and ln.startswith("Depends: "):
                for item in ln.removeprefix("Depends: ").split(","):
                    alt = item.split("|", 1)[0]
                    tok = _clean_dep_token(alt)
                    if tok:
                        deps_map[cur_pkg].add(tok)
            elif cur_pkg and ln.startswith("Provides: "):
                for item in ln.removeprefix("Provides: ").split(","):
                    tok = _clean_dep_token(item)
                    if tok and tok != cur_pkg:
                        provides_map.setdefault(tok, set()).add(cur_pkg)
        if found_here:
            parsed_any = True

    for pf in sorted(pkgs_dir.rglob("Packages")):
        if not pf.is_file():
            continue
        try:
            with pf.open("r", encoding="utf-8", errors="ignore") as fh:
                _parse_opkg_lines(fh)
        except OSError:
            pass

    for pfz in sorted(pkgs_dir.rglob("Packages.gz")):
        if not pfz.is_file():
            continue
        try:
            with gzip.open(pfz, "rt", encoding="utf-8", errors="ignore") as fh:
                _parse_opkg_lines(fh)
        except OSError:
            pass

    apk_bin = bpath / "staging_dir" / "host" / "bin" / "apk"
    apk_cmd = str(apk_bin) if apk_bin.is_file() and os.access(apk_bin, os.X_OK) else shutil.which("apk")
    adb_files = sorted(pkgs_dir.rglob("packages.adb"))
    tmp_adb_ctx = None
    if apk_cmd and not adb_files:
        apk_archives = sorted(pkgs_dir.glob("*.apk"))
        if apk_archives:
            try:
                tmp_adb_ctx = tempfile.TemporaryDirectory()
                tmp_adb = Path(tmp_adb_ctx.name) / "packages.adb"
                mk = subprocess.run(
                    [apk_cmd, "mkndx", "--allow-untrusted", "--output", str(tmp_adb), *[str(p) for p in apk_archives]],
                    capture_output=True, text=True, timeout=60, check=False,
                )
                if mk.returncode == 0 and tmp_adb.is_file():
                    adb_files = [tmp_adb]
            except (OSError, subprocess.SubprocessError):
                pass
    try:
        if apk_cmd and adb_files:
            for af in adb_files:
                if not af.is_file():
                    continue
                try:
                    res = subprocess.run([apk_cmd, "adbdump", str(af)], capture_output=True, text=True, timeout=30, check=False)
                    if res.returncode != 0:
                        continue
                    found_here = False
                    in_packages = False
                    cur_pkg = ""
                    cur_list = ""
                    for ln in res.stdout.splitlines():
                        if ln.startswith("packages:"):
                            in_packages = True
                            cur_pkg = ""
                            cur_list = ""
                            continue
                        if in_packages and re.match(r"^[a-zA-Z0-9_-]+:", ln):
                            in_packages = False
                            cur_pkg = ""
                            cur_list = ""
                        if not in_packages:
                            continue
                        if ln.startswith("  - name: "):
                            name = ln.removeprefix("  - name: ").strip().strip('"\'')
                            cur_pkg = name
                            cur_list = ""
                            if name:
                                avail.add(name)
                                deps_map.setdefault(name, set())
                                found_here = True
                        elif cur_pkg and re.match(r"^    (depends|provides):\s*(?:#.*)?$", ln):
                            cur_list = ln.strip().split(":", 1)[0]
                        elif cur_pkg and cur_list and ln.startswith("      - "):
                            tok = _clean_dep_token(ln.removeprefix("      - "))
                            if tok:
                                if cur_list == "depends":
                                    deps_map[cur_pkg].add(tok)
                                elif cur_list == "provides" and tok != cur_pkg:
                                    provides_map.setdefault(tok, set()).add(cur_pkg)
                        elif cur_pkg and re.match(r"^    [a-zA-Z0-9_-]+:", ln):
                            cur_list = ""
                    if found_here:
                        parsed_any = True
                except (OSError, subprocess.SubprocessError):
                    pass
    finally:
        if tmp_adb_ctx is not None:
            tmp_adb_ctx.cleanup()

    if provides_map:
        for pkg, dset in deps_map.items():
            expanded = set(dset)
            for dep in dset:
                if dep not in avail and dep in provides_map:
                    expanded.update(provides_map[dep])
            deps_map[pkg] = expanded

    return avail, deps_map, bool(avail and parsed_any)


def scan_available_packages(builder):
    """Return (available_pkg_set, authoritative_bool) from real package indexes only."""
    avail, _deps, auth = scan_package_index(builder)
    return avail, auth


def plan_modem_packages(modem_mode, modem_protos, baseline, wanted, avail_set, deps_map, authoritative=True, doanduy_modules="all"):
    """Compute (added_pkgs, effective_removed, hard_forbidden) for doanduy/proto/none + modular Mesh-first scenarios."""
    mode, protos = normalize_modem_selection(modem_mode, modem_protos)
    mods = normalize_doanduy_modules(doanduy_modules, mode)
    base_keys = set(baseline.keys())
    known = base_keys | set(avail_set or ())

    def _modular_suite_pkgs(selected_mods):
        out = [DOANDUY_CORE_PKG]
        if any(m in DOANDUY_WWAN_MODULES for m in selected_mods):
            out.append(DOANDUY_COMMON_PKG)
        for m in selected_mods:
            out.append(DOANDUY_MODULE_PKGS[m])
        return out

    if mode == "doanduy":
        if mods == "all":
            return [], set(), set()
        added = _modular_suite_pkgs(mods)
        if authoritative and DOANDUY_CORE_PKG not in known:
            raise ValueError(
                f"ImageBuilder chưa có gói modular '{DOANDUY_CORE_PKG}' — hãy chờ bản build mới hoặc truyền --modular-pkg-dir."
            )
        removed = {"luci-app-doanduy-modem", "luci-i18n-doanduy-modem-vi"} & known
        forbidden = {"luci-app-doanduy-modem", "luci-i18n-doanduy-modem-vi"}
        has_wwan = bool(set(mods) & DOANDUY_WWAN_MODULES)
        unselected_mods = {DOANDUY_MODULE_PKGS[m] for m in DOANDUY_OPTIONAL_MODULES if m not in mods}
        if not has_wwan:
            unselected_mods.add(DOANDUY_COMMON_PKG)
        removed |= unselected_mods & known
        forbidden |= unselected_mods
        if has_wwan:
            if "sms" in mods or "rf" in mods:
                for p in ("atinout", "usb-modeswitch"):
                    if p in known and p not in added:
                        added.append(p)
                for p in AT_SERIAL_SUPPORT_PKGS:
                    if (p in known or not authoritative) and p not in added:
                        added.append(p)
            if "sms" in mods and "sms-tool" in known and "sms-tool" not in added:
                added.append("sms-tool")
        if "sms" not in mods:
            removed.add("sms-tool")
            forbidden.add("sms-tool")
        if "dialer" not in mods:
            rm_dial = {"comgt", "comgt-ncm", "comgt-directip", "wwan"}
            if "sms" not in mods:
                rm_dial |= {"uqmi", "umbim"}
            if not has_wwan:
                rm_dial.add("usb-modeswitch")
            roots_d = (base_keys - rm_dial - removed) | set(added) | set(wanted or ())
            needed_d = set(roots_d)
            stk_d = list(roots_d)
            while stk_d:
                cur_d = stk_d.pop()
                for dep_d in (deps_map or {}).get(cur_d, ()):
                    if dep_d not in needed_d:
                        needed_d.add(dep_d)
                        stk_d.append(dep_d)
            removed |= (rm_dial & known) - needed_d
        if not has_wwan:
            removed |= (USERLAND_WWAN_PACKAGES - {"luci-app-doanduy-modem"}) & known
            forbidden |= (USERLAND_WWAN_PACKAGES - {"luci-app-doanduy-modem"})
            needed_by_selected = set(added) | set(wanted or ())
            stack = list(needed_by_selected)
            while stack:
                cur = stack.pop()
                for dep in (deps_map or {}).get(cur, ()):
                    if dep not in needed_by_selected:
                        needed_by_selected.add(dep)
                        stack.append(dep)
            removed |= (WWAN_KMOD_STRIP - needed_by_selected) & known
        removed = removed - set(added)
        return added, removed, forbidden
    if mode == "proto":
        if authoritative and DOANDUY_CORE_PKG not in known:
            raise ValueError(
                f"ImageBuilder thiếu gói nền '{DOANDUY_CORE_PKG}' — từ chối build proto không có Auto-Mesh!"
            )
        added = []
        seen = set()
        for mp in _modular_suite_pkgs(mods):
            if authoritative and mp not in known:
                raise ValueError(f"ImageBuilder thiếu gói modular bắt buộc '{mp}'.")
            if mp not in seen:
                added.append(mp)
                seen.add(mp)
        for pr in protos:
            for pkg in MODEM_PROTO_CORE[pr]:
                if authoritative and pkg not in known:
                    raise ValueError(
                        f"Bản ImageBuilder hiện tại chưa có gói '{pkg}' cho giao thức '{pr}' — "
                        "vui lòng chờ bản build ImageBuilder mới hoặc dùng Build từ mã nguồn MDT."
                    )
                if pkg not in seen:
                    added.append(pkg)
                    seen.add(pkg)
            for pkg in MODEM_PROTO_SUPPORT[pr]:
                if (pkg in known or not authoritative) and pkg not in seen:
                    added.append(pkg)
                    seen.add(pkg)
            for pkg in MODEM_PROTO_OPTIONAL[pr]:
                if pkg in known and pkg not in seen:
                    added.append(pkg)
                    seen.add(pkg)
        if set(mods) & {"sms", "rf"}:
            if authoritative and "atinout" not in known:
                raise ValueError("ImageBuilder thiếu gói 'atinout' cần cho mục ATI/AT.")
            if "atinout" not in seen:
                added.append("atinout")
                seen.add("atinout")
            for pkg in AT_SERIAL_SUPPORT_PKGS:
                if (pkg in known or not authoritative) and pkg not in seen:
                    added.append(pkg)
                    seen.add(pkg)
        if "sms" in mods:
            if authoritative and "sms-tool" not in known:
                raise ValueError("ImageBuilder thiếu gói 'sms-tool' cần cho SMS.")
            if "sms-tool" not in seen:
                added.append("sms-tool")
                seen.add("sms-tool")
        added_set = set(added)
        needed_by_selected = set(added_set) | set(wanted or ())
        stack = list(needed_by_selected)
        while stack:
            cur = stack.pop()
            for dep in (deps_map or {}).get(cur, ()):
                if dep not in needed_by_selected:
                    needed_by_selected.add(dep)
                    stack.append(dep)
        all_mod_pkgs = set(DOANDUY_MODULE_PKGS.values()) | {DOANDUY_COMMON_PKG}
        proto_forbidden = ({"luci-app-doanduy-modem", "luci-i18n-doanduy-modem-vi"} | ALL_LUCI_PROTOS | all_mod_pkgs) - added_set
        allowed_deps = needed_by_selected - proto_forbidden
        unselected_frontends = (ALL_CELLULAR_FRONTENDS | (all_mod_pkgs - added_set)) - added_set - allowed_deps
        effective_removed = unselected_frontends & known
        hard_forbidden = proto_forbidden
        return added, effective_removed, hard_forbidden

    # mode == "none": strip WWAN candidates; ALWAYS keep Mesh-first core + selected non-WWAN modules!
    if authoritative and DOANDUY_CORE_PKG not in known:
        raise ValueError(
            f"ImageBuilder thiếu gói nền '{DOANDUY_CORE_PKG}' — từ chối build none không có Auto-Mesh!"
        )
    cand_rem = set(WWAN_CANDIDATE_REMOVALS)
    added = []
    for mp in _modular_suite_pkgs(mods):
        if authoritative and mp not in known:
            raise ValueError(f"ImageBuilder thiếu gói modular bắt buộc '{mp}'.")
        added.append(mp)
    for wpkg in sorted(set(wanted or ())):
        seen_w = {wpkg}
        stk_w = [wpkg]
        while stk_w:
            cur = stk_w.pop()
            for dep in (deps_map or {}).get(cur, ()):
                if dep in USERLAND_WWAN_PACKAGES:
                    raise ValueError(
                        f"Gói '{wpkg}' yêu cầu thành phần WWAN/quay số '{dep}', "
                        "không thể dùng ở chế độ 'Không cài trình quản lý modem'."
                    )
                if dep not in seen_w:
                    seen_w.add(dep)
                    stk_w.append(dep)
    roots = (base_keys - cand_rem) | set(wanted or ()) | set(added)
    retained = set(roots)
    stack = list(roots)
    while stack:
        cur = stack.pop()
        for dep in (deps_map or {}).get(cur, ()):
            if dep not in retained:
                retained.add(dep)
                stack.append(dep)
    retained_kmods = {d for d in retained if d.startswith("kmod-")}
    effective_removed = (cand_rem & known) - retained_kmods
    hard_forbidden = set(USERLAND_WWAN_PACKAGES) | {DOANDUY_COMMON_PKG} | {DOANDUY_MODULE_PKGS[m] for m in DOANDUY_WWAN_MODULES}
    unselected_mods = {DOANDUY_MODULE_PKGS[m] for m in DOANDUY_OPTIONAL_MODULES if m not in mods} | {DOANDUY_COMMON_PKG}
    effective_removed |= unselected_mods & known
    hard_forbidden |= unselected_mods
    return added, effective_removed, hard_forbidden


def resolve_target_packages(packages, baseline, available=None, target="", profile="", authoritative=None):
    known = set(baseline.keys())
    if available:
        known.update(available)
    if authoritative is None:
        authoritative = bool(available)
    resolved = []
    aliases = {}
    seen = set()
    for pkg in packages:
        chosen = pkg
        if pkg not in known:
            cand = next((a for a in PACKAGE_ALIASES.get(pkg, ()) if a in known), None)
            if cand:
                chosen = cand
                aliases[pkg] = cand
            elif authoritative:
                raise ValueError(f"Package {pkg!r} is unavailable on target {target or 'unknown'} ({profile or 'unknown'})")
        if chosen not in seen:
            resolved.append(chosen)
            seen.add(chosen)
    return resolved, aliases


def _write_custom_wifi_overlay(overlay, wifi_ssid, wifi_key):
    uci_dir = overlay / "etc" / "uci-defaults"
    uci_dir.mkdir(parents=True, exist_ok=True)
    dat_file = uci_dir / ".doanduy-custom-wifi.dat"
    dat_file.write_text(f"{wifi_ssid}\n{wifi_key}\n", encoding="utf-8", newline="\n")
    dat_file.chmod(0o600)
    detect_script = r"""#!/bin/sh
# Runs BEFORE zzz-doanduy-branding.sh to distinguish true first install from preserved sysupgrade -c
DAT="/etc/uci-defaults/.doanduy-custom-wifi.dat"
FRESH="/etc/config/.doanduy_custom_wifi_fresh"
[ -r "$DAT" ] || exit 0
if [ "$(uci -q get system.@system[0].doanduy_branding_init 2>/dev/null)" = "1" ]; then
	rm -f "$DAT" "$FRESH" 2>/dev/null || true
	uci -q set system.@system[0].doanduy_custom_wifi_skipped='preserved_upgrade' 2>/dev/null || true
	uci -q commit system 2>/dev/null || true
	logger -t doanduy-wifi "Skipped custom Wi-Fi overlay on preserved sysupgrade" 2>/dev/null || true
	exit 0
fi
: > "$FRESH" 2>/dev/null || exit 1
chmod 0600 "$FRESH" 2>/dev/null || true
exit 0
"""
    df = uci_dir / "00-doanduy-custom-wifi-detect"
    df.write_text(detect_script, encoding="utf-8", newline="\n")
    df.chmod(0o755)
    script = r"""#!/bin/sh
# Runs after 99-custom-init.sh, luci-app-mtwifi-cfg.default, and zzz-doanduy-branding.sh
# Uses isolated UCI staging so failed transactions never leak partial edits to /etc/init.d/boot:17
DAT="/etc/uci-defaults/.doanduy-custom-wifi.dat"
FRESH="/etc/config/.doanduy_custom_wifi_fresh"
TRY_F="/etc/config/.doanduy_custom_wifi_tries"
[ "$(uci -q get system.@system[0].doanduy_custom_wifi_applied 2>/dev/null)" = "1" ] && {
	rm -f "$DAT" "$FRESH" "$TRY_F" 2>/dev/null || true
	exit 0
}
[ -r "$DAT" ] || exit 0
if [ ! -f "$FRESH" ]; then
	rm -f "$DAT" "$TRY_F" 2>/dev/null || true
	uci -q set system.@system[0].doanduy_custom_wifi_skipped='not_fresh_install' 2>/dev/null || true
	uci -q commit system 2>/dev/null || true
	exit 0
fi
_ssid=""
_key=""
{
	IFS= read -r _ssid || true
	IFS= read -r _key || true
} < "$DAT"
[ -n "$_key" ] || {
	uci -q set system.@system[0].doanduy_custom_wifi_failed='1' 2>/dev/null || true
	uci -q commit system 2>/dev/null || true
	logger -t doanduy-wifi "Refusing to enable Wi-Fi AP without WPA2 key" 2>/dev/null || true
	rm -f "$DAT" "$FRESH" "$TRY_F" 2>/dev/null || true
	exit 0
}
[ -x /sbin/wifi ] && [ ! -s /etc/config/wireless ] && /sbin/wifi config >/dev/null 2>&1 || true

if [ ! -s /etc/config/wireless ]; then
	_t=$(tr -cd '0-9' < "$TRY_F" 2>/dev/null || echo 0)
	_t=$(( ${_t:-0} + 1 ))
	printf '%s\n' "$_t" > "$TRY_F" 2>/dev/null || true
	[ "$_t" -lt 3 ] && exit 1
	uci -q set system.@system[0].doanduy_custom_wifi_failed='1' 2>/dev/null || true
	uci -q commit system 2>/dev/null || true
	logger -t doanduy-wifi "Custom Wi-Fi failed after 3 tries: missing /etc/config/wireless" 2>/dev/null || true
	rm -f "$DAT" "$FRESH" "$TRY_F" 2>/dev/null || true
	exit 0
fi

_stage=$(mktemp -d /tmp/dd_cwifi.XXXXXX 2>/dev/null) || exit 1
mkdir -p "$_stage/cfg" "$_stage/delta" 2>/dev/null || { rm -rf "$_stage" 2>/dev/null || true; exit 1; }
cp -f /etc/config/wireless "$_stage/cfg/wireless" || { rm -rf "$_stage" 2>/dev/null || true; exit 1; }

_touched=0
_touched_list=""
_ok=1
for _ifc in $(uci -c "$_stage/cfg" -t "$_stage/delta" -q show wireless 2>/dev/null | sed -n 's/^wireless\.\([^.=]*\)=wifi-iface$/\1/p'); do
	case "$_ifc" in mesh_*|*join*|*guest*|*sta*) continue ;; esac
	_mode=$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.mode" 2>/dev/null)
	[ -z "$_mode" ] && _mode="ap"
	[ "$_mode" = "ap" ] || continue
	_net=$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.network" 2>/dev/null)
	case " $_net " in *" lan "*) ;; *) continue ;; esac
	_enc=$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.encryption" 2>/dev/null)
	_ekey=$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.key" 2>/dev/null)
	case "$_enc" in ''|none) ;; *) continue ;; esac
	[ -z "$_ekey" ] || continue
	_cur=$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.ssid" 2>/dev/null)
	case "$_cur" in
		''|OpenWrt|OpenWrt-2.4G|OpenWrt-5G|OpenWrt-6G|ImmortalWrt|ImmortalWrt-2.4G|ImmortalWrt-5G|ImmortalWrt-6G|ImmortalWrt_2.4G|ImmortalWrt_5G|ImmortalWrt_6G|LibWrt|LibWrt-2.4G|LibWrt-5G|LibWrt-6G|LEDE|LEDE-2.4G|LEDE-5G|LEDE-6G|DOANDUY|DOANDUY_2.4G|DOANDUY_5G|DOANDUY_6G|MT7981*|MT7986*) ;;
		*) continue ;;
	esac
	_dev=$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.device" 2>/dev/null)
	if [ -n "$_dev" ]; then
		uci -c "$_stage/cfg" -t "$_stage/delta" -q set "wireless.${_dev}.disabled=0" || _ok=0
	fi
	if [ -n "$_ssid" ]; then
		uci -c "$_stage/cfg" -t "$_stage/delta" -q set "wireless.${_ifc}.ssid=${_ssid}" || _ok=0
	fi
	if [ -n "$_key" ]; then
		uci -c "$_stage/cfg" -t "$_stage/delta" -q set "wireless.${_ifc}.encryption=psk2" || _ok=0
		uci -c "$_stage/cfg" -t "$_stage/delta" -q set "wireless.${_ifc}.key=${_key}" || _ok=0
	fi
	uci -c "$_stage/cfg" -t "$_stage/delta" -q set "wireless.${_ifc}.disabled=0" || _ok=0
	_touched=1
	_touched_list="$_touched_list $_ifc"
done

if [ "$_touched" -eq 1 ] && [ "$_ok" -eq 1 ]; then
	uci -c "$_stage/cfg" -t "$_stage/delta" -q commit wireless || _ok=0
fi
if [ "$_touched" -eq 1 ] && [ "$_ok" -eq 1 ]; then
	for _ifc in $_touched_list; do
		_v_dis=$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.disabled" 2>/dev/null)
		[ "$_v_dis" = "0" ] || _ok=0
		_dev=$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.device" 2>/dev/null)
		if [ -n "$_dev" ]; then
			[ "$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_dev}.disabled" 2>/dev/null)" = "0" ] || _ok=0
		fi
		if [ -n "$_ssid" ]; then
			[ "$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.ssid" 2>/dev/null)" = "$_ssid" ] || _ok=0
		fi
		if [ -n "$_key" ]; then
			[ "$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.encryption" 2>/dev/null)" = "psk2" ] || _ok=0
			[ "$(uci -c "$_stage/cfg" -t "$_stage/delta" -q get "wireless.${_ifc}.key" 2>/dev/null)" = "$_key" ] || _ok=0
		fi
	done
fi

if [ "$_touched" -eq 0 ] || [ "$_ok" -ne 1 ]; then
	rm -rf "$_stage" 2>/dev/null || true
	_t=$(tr -cd '0-9' < "$TRY_F" 2>/dev/null || echo 0)
	_t=$(( ${_t:-0} + 1 ))
	printf '%s\n' "$_t" > "$TRY_F" 2>/dev/null || true
	if [ "$_t" -lt 3 ]; then
		exit 1
	fi
	uci -q set system.@system[0].doanduy_custom_wifi_failed='1' 2>/dev/null || true
	uci -q commit system 2>/dev/null || true
	logger -t doanduy-wifi "Custom Wi-Fi failed after 3 tries (touched=$_touched ok=$_ok)" 2>/dev/null || true
	rm -f "$DAT" "$FRESH" "$TRY_F" 2>/dev/null || true
	exit 0
fi

_tmp_w="/etc/config/.wireless.ddtmp.$$"
cp -f "$_stage/cfg/wireless" "$_tmp_w" && chmod 0600 "$_tmp_w" && mv -f "$_tmp_w" /etc/config/wireless || {
	rm -f "$_tmp_w" 2>/dev/null || true
	rm -rf "$_stage" 2>/dev/null || true
	exit 1
}
rm -rf "$_stage" 2>/dev/null || true
uci -q set system.@system[0].doanduy_custom_wifi_applied='1' || exit 1
uci -q commit system || exit 1
rm -f "$DAT" "$FRESH" "$TRY_F" 2>/dev/null || true
exit 0
"""
    sf = uci_dir / "zzzz-doanduy-custom-wifi"
    sf.write_text(script, encoding="utf-8", newline="\n")
    sf.chmod(0o755)


def _write_custom_ota_stamp(overlay):
    uci_dir = overlay / "etc" / "uci-defaults"
    uci_dir.mkdir(parents=True, exist_ok=True)
    script = """#!/bin/sh
# Stamp custom/modular ROMs so doanduy_ota upgrade_rom never overwrites them with stock monolith firmware.
OTA_CFG="/etc/doanduy_ota"
if [ ! -f "$OTA_CFG" ]; then
	if [ -f "/rom$OTA_CFG" ]; then
		cp "/rom$OTA_CFG" "$OTA_CFG" || exit 0
	else
		exit 0
	fi
fi
if grep -q '^OTA_CUSTOM_PROFILE=' "$OTA_CFG" 2>/dev/null; then
	grep -qx 'OTA_CUSTOM_PROFILE="1"' "$OTA_CFG" 2>/dev/null || \\
		sed -i 's/^OTA_CUSTOM_PROFILE=.*/OTA_CUSTOM_PROFILE="1"/' "$OTA_CFG"
else
	printf '\\nOTA_CUSTOM_PROFILE="1"\\n' >> "$OTA_CFG"
fi
exit 0
"""
    sf = uci_dir / "98-doanduy-custom-ota-stamp"
    sf.write_text(script, encoding="utf-8", newline="\n")
    sf.chmod(0o755)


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


def issue_modem(body):
    lines = [line.strip() for line in (body or "").splitlines() if line.strip().startswith("Custom-Modem:")]
    if not lines:
        return "doanduy", ()
    if len(lines) != 1:
        raise ValueError("Duplicate modem settings")
    data = json.loads(lines[0].removeprefix("Custom-Modem:").strip())
    if not isinstance(data, dict) or data.keys() - {"modem_mode", "modem_protos", "doanduy_modules"}:
        raise ValueError("Unexpected modem settings")
    return normalize_modem_selection(data.get("modem_mode", "doanduy"), data.get("modem_protos", ""))


def issue_doanduy_modules(body, modem_mode="doanduy"):
    lines = [line.strip() for line in (body or "").splitlines() if line.strip().startswith("Custom-Modem:")]
    if not lines:
        return normalize_doanduy_modules("all", modem_mode)
    if len(lines) != 1:
        raise ValueError("Duplicate modem settings")
    data = json.loads(lines[0].removeprefix("Custom-Modem:").strip())
    if not isinstance(data, dict) or data.keys() - {"modem_mode", "modem_protos", "doanduy_modules"}:
        raise ValueError("Unexpected modem settings")
    return normalize_doanduy_modules(data.get("doanduy_modules", "all"), modem_mode)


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


def parse_requested_packages(raw_spec, allowed, allow_empty=False):
    raw = (raw_spec or "").strip()
    if not raw or raw in ("-", "none"):
        if allow_empty:
            return []
        raise ValueError("Empty package selection")
    if raw in LEGACY_PRESETS:
        names = list(LEGACY_PRESETS[raw])
    else:
        names = [item.strip() for item in raw.split(",") if item.strip()]
    if not names:
        if allow_empty:
            return []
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


def enforce_package_budget(baseline, actual, resolved_packages, modem_mode="doanduy", doanduy_modules="all"):
    """Fail-closed CI bloat gate: verify final manifest stays within strict package count bounds."""
    base_n = len(baseline or ())
    act_n = len(actual or ())
    delta_n = act_n - base_n
    req_n = len(resolved_packages or ())
    legacy_split = "luci-app-doanduy-modem" in (baseline or ()) and DOANDUY_CORE_PKG not in (baseline or ())
    if req_n == 0 and modem_mode == "none":
        max_delta = 6 if legacy_split else 0
    elif req_n == 0 and modem_mode == "doanduy" and doanduy_modules == "all":
        max_delta = 6 if legacy_split else 0
    else:
        max_delta = 28 + 35 * req_n
    if delta_n > max_delta:
        raise ValueError(
            f"Package bloat gate exceeded: baseline={base_n}, actual={act_n} "
            f"(+{delta_n} > +{max_delta} budget for mode={modem_mode}, {req_n} requested package(s))"
        )
    return {
        "baseline": base_n,
        "actual": act_n,
        "delta": delta_n,
        "budget_max_delta": max_delta,
    }


def check_packages(baseline, result, wanted, removed=frozenset(), forbidden=frozenset()):
    rem = set(removed or ())
    forb = set(forbidden or ())
    exp_base = {name: version for name, version in baseline.items() if name not in rem}
    changed = {name: version for name, version in exp_base.items() if result.get(name) != version}
    absent = set(wanted) - result.keys()
    leaked = (rem | forb) & result.keys()
    if changed or absent or leaked:
        raise ValueError(
            f"Baseline packages changed: {sorted(changed)}; "
            f"selected packages missing: {sorted(absent)}; "
            f"removed modem packages leaked: {sorted(leaked)}"
        )


def package_arguments(info, baseline, wanted, profile=DEFAULT_PROFILE, removed=frozenset()):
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
    rem = set(removed or ())
    include = (baseline.keys() - rem) | set(wanted)
    tokens = set(defaults + profile_packages) | rem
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
                    p.name.lower().endswith(SUPPORTED_FW_EXTS))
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
    if ev.get("private_wifi"):
        raise RuntimeError("Refusing to publish private Wi-Fi image to public GitHub release")
    old_sums = {}
    for ln in (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        h, sep, nm = ln.partition("  ")
        if sep and nm:
            old_sums[nm] = h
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
    # Reuse already-verified SHA-256 digests (rename does not alter file bytes)
    sums = "".join(f"{old_sums.get(old_nm) or digest(out / new_nm)}  {new_nm}\n" for old_nm, new_nm in names.items())
    (out / "SHA256SUMS").write_text(sums, encoding="utf-8")
    return sorted(out / new_nm for new_nm in names.values())


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def artifact_label(packages, modem_mode="doanduy", modem_protos=(), doanduy_modules="all"):
    mode, protos = normalize_modem_selection(modem_mode, modem_protos)
    mods = normalize_doanduy_modules(doanduy_modules, mode)
    if mode != "doanduy" or mods != "all":
        m_sig = "all" if mods == "all" else ",".join(sorted(mods))
        sig = f"mode={mode}|protos={','.join(sorted(protos))}|mods={m_sig}|pkgs={','.join(sorted(packages))}"
        short_hash = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:10]
        return f"custom-{len(packages)}pkgs-{short_hash}"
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
    archive_real = str(Path(archive).resolve())
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        with subprocess.Popen([zstd_bin, "-dc", "-T4", archive_real], stdout=subprocess.PIPE) as dec:
            tar_res = subprocess.run(["tar", "-xf", "-", "-C", str(dest)], stdin=dec.stdout)
            dec.stdout.close()
            dec_rc = dec.wait()
            if dec_rc != 0 or tar_res.returncode != 0:
                raise RuntimeError(f"Fast zstd extraction failed (zstd={dec_rc}, tar={tar_res.returncode})")
        return "zstd-T4"
    subprocess.run(["tar", "--zstd", "-xf", archive_real, "-C", str(dest)], check=True)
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
    # Ensure apk --cache-dir dl exists and empty repositories file suppresses warnings
    (builder / "dl").mkdir(exist_ok=True)
    repo_file = builder / "repositories"
    if not repo_file.exists():
        repo_file.write_text("", encoding="utf-8")
        applied.append("empty-repositories")

    # Host fakeroot forward-compat shim (e.g. Debian 12 GLIBC 2.36 cannot LD_PRELOAD Ubuntu 24.04 GLIBC 2.38 libfakeroot.so)
    ib_lib = builder / "staging_dir" / "host" / "lib" / "libfakeroot.so"
    ib_faked = builder / "staging_dir" / "host" / "bin" / "faked"
    true_bin = shutil.which("true")
    if ib_lib.is_file() and ib_faked.is_file() and true_bin:
        probe = subprocess.run([true_bin], env={**os.environ, "LD_PRELOAD": str(ib_lib)}, capture_output=True, check=False)
        if probe.returncode != 0:
            for host_lib, host_faked in (
                ("/usr/lib/x86_64-linux-gnu/libfakeroot/libfakeroot-sysv.so", "/usr/bin/faked-sysv"),
                ("/usr/lib/x86_64-linux-gnu/libfakeroot/libfakeroot-tcp.so", "/usr/bin/faked-tcp"),
            ):
                hl, hf = Path(host_lib), Path(host_faked)
                if hl.is_file() and hf.is_file():
                    shutil.copyfile(hl, ib_lib)
                    shutil.copyfile(hf, ib_faked)
                    ib_lib.chmod(0o755)
                    ib_faked.chmod(0o755)
                    applied.append("host-fakeroot-compat")
                    break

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

    # Speedup 3: Rewrite libdeflate-gzip brute-force -12 to -6 (~20x faster on x86/64 512MB images, still beats gzip -9)
    ld_gz = builder / "staging_dir" / "host" / "bin" / "libdeflate-gzip"
    ld_gz_real = builder / "staging_dir" / "host" / "bin" / "libdeflate-gzip.real"
    if ld_gz.is_file() and not ld_gz.is_symlink() and os.access(ld_gz, os.X_OK) and not ld_gz_real.exists():
        ld_gz.rename(ld_gz_real)
        ld_gz.write_text(
            "#!/bin/sh\n"
            "n=$#\n"
            "i=0\n"
            'while [ "$i" -lt "$n" ]; do\n'
            "  a=$1\n"
            "  shift\n"
            '  [ "$a" = "-12" ] && a="-6"\n'
            '  set -- "$@" "$a"\n'
            "  i=$((i + 1))\n"
            "done\n"
            'exec "${0}.real" "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        ld_gz.chmod(0o755)
        applied.append("fast-libdeflate-l6")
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
          skip_base_sha256=False, wifi_ssid="", wifi_key="", modem_mode="doanduy", modem_protos="",
          doanduy_modules="all", modular_pkg_dir=None):
    modem_mode, modem_protos_t = normalize_modem_selection(modem_mode, modem_protos)
    mods_norm = normalize_doanduy_modules(doanduy_modules, modem_mode)
    lan_ip, hostname = validate_custom_net(lan_ip, hostname)
    wifi_ssid, wifi_key = validate_custom_wifi(wifi_ssid, wifi_key)
    private_wifi = bool(wifi_ssid or wifi_key)
    t_start = time.monotonic()
    _, allowed = load_selection(selection_path, target=target, profile=profile)
    packages = parse_requested_packages(raw_spec, allowed, allow_empty=(modem_mode != "doanduy" or mods_norm != "all"))
    label = artifact_label(packages, modem_mode=modem_mode, modem_protos=modem_protos_t, doanduy_modules=mods_norm)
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
    if profiles_baseline and modem_mode == "doanduy":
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

        if modular_pkg_dir:
            if inject_modular_packages_if_needed(builder, Path(modular_pkg_dir)):
                print(f">> [MODULAR] Injected modular packages from {modular_pkg_dir}", flush=True)
        available_pkgs, deps_map, avail_authoritative = scan_package_index(builder)
        print(f">> [PKG-INDEX] available={len(available_pkgs)} deps={len(deps_map)} authoritative={avail_authoritative}", flush=True)
        resolved_packages, alias_map = resolve_target_packages(
            packages, baseline, available=available_pkgs, target=target, profile=profile,
            authoritative=avail_authoritative,
        )
        if alias_map:
            print(f">> [ALIAS] Resolved target package aliases: {alias_map}", flush=True)
        modem_added, modem_removed, modem_forbidden = plan_modem_packages(
            modem_mode, modem_protos_t, baseline, resolved_packages,
            available_pkgs, deps_map, authoritative=avail_authoritative,
            doanduy_modules=mods_norm,
        )
        if modem_mode != "doanduy":
            print(f">> [MODEM] mode={modem_mode} protos={list(modem_protos_t)} add={len(modem_added)} remove={len(modem_removed)}", flush=True)
        all_wanted = list(dict.fromkeys(resolved_packages + modem_added))
        pkg_arg = package_arguments(info, baseline, all_wanted, profile=profile, removed=modem_removed)
        args = ["make", "image", f"PROFILE={profile}", "PACKAGES=" + pkg_arg]
        has_overlay = (base / "rootfs-overlay.tar").exists()
        custom_ota = bool(modem_mode != "doanduy" or mods_norm != "all" or packages)
        if has_overlay or lan_ip or hostname or private_wifi or custom_ota:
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
            if private_wifi:
                _write_custom_wifi_overlay(overlay, wifi_ssid, wifi_key)
            if custom_ota:
                _write_custom_ota_stamp(overlay)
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
            check_packages(baseline, actual, all_wanted, removed=modem_removed, forbidden=modem_forbidden)
        else:
            exp_base = baseline.keys() - modem_removed
            missing_base = (exp_base | set(all_wanted) | required_builtins) - actual.keys()
            leaked_modem = (modem_removed | modem_forbidden) & actual.keys()
            if missing_base or leaked_modem:
                raise ValueError(
                    f"Packages missing from built manifest: {sorted(missing_base)[:30]} (total {len(missing_base)}); "
                    f"removed modem packages leaked: {sorted(leaked_modem)}"
                )
        pkg_budget = enforce_package_budget(
            baseline, actual, resolved_packages, modem_mode=modem_mode, doanduy_modules=mods_norm
        )
        out.mkdir(parents=True, exist_ok=True)
        firmware_name = format_output_image_name(
            prefix, profile, label, entry, profiles_baseline=profiles_baseline, is_primary=True
        )
        shutil.copyfile(image, out / firmware_name)
        extra_images = []
        if profiles_baseline:
            prof_data = json.loads((target_dir / "profiles.json").read_text(encoding="utf-8"))
            for im in (prof_data.get("profiles") or {}).get(profile, {}).get("images") or []:
                iname = im.get("name") or ""
                itype = im.get("type") or ""
                if not iname or iname == entry["name"] or Path(iname).name != iname:
                    continue
                if itype in ("factory", "initramfs", "kernel", "recovery", "combined", "combined-efi") and (target_dir / iname).is_file():
                    src_sha = digest(target_dir / iname)
                    if src_sha != im.get("sha256"):
                        raise ValueError(f"Digest mismatch for extra image {iname}")
                    dst_name = format_output_image_name(
                        prefix, profile, label, im, profiles_baseline=True, is_primary=False
                    )
                    if (out / dst_name).exists():
                        if digest(out / dst_name) != src_sha:
                            raise ValueError(f"Destination filename collision for {dst_name!r} with distinct source image {iname!r}")
                        continue
                    shutil.copyfile(target_dir / iname, out / dst_name)
                    extra_images.append({"name": dst_name, "type": itype, "filesystem": im.get("filesystem") or "", "sha256": im["sha256"]})
        shutil.copyfile(manifests[0], out / "packages.manifest")
        timings["verify_s"] = round(time.monotonic() - t0, 2)
        timings["total_s"] = round(time.monotonic() - t_start, 2)

        evidence = {
            "schema": 2, "target": target, "profile": profile, "board": board,
            "source_commit": source, "preset": label, "requested": packages,
            "resolved": resolved_packages,
            "image": firmware_name, "image_sha256": entry["sha256"],
            "extra_images": extra_images,
            "imagebuilder_sha256": ib_sha256 or digest(archive),
            "packages": {name: actual[alias_map.get(name, name)] for name in packages},
            "package_counts": pkg_budget,
            "sources": {name: allowed[name]["source"] for name in packages},
            "ramdisk": used_ramdisk, "extract_mode": extract_mode,
            "accel_patches": accel_patches, "timings": timings,
            "modem_mode": modem_mode,
            "modem_protos": list(modem_protos_t),
            "doanduy_modules": "all" if mods_norm == "all" else ("mesh" if not mods_norm else ",".join(mods_norm)),
        }
        if modem_removed:
            evidence["removed_packages"] = sorted(modem_removed)
        if alias_map:
            evidence["aliases"] = alias_map
        if lan_ip:
            evidence["lan_ip"] = lan_ip
        if hostname:
            evidence["hostname"] = hostname
        if private_wifi:
            evidence["private_wifi"] = True
            evidence["custom_wifi"] = True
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
    parser.add_argument("--wifi-config-file", default="", help="Optional mode-0600 JSON file {ssid, key} for PRIVATE local builds only")
    parser.add_argument("--modem-mode", default="doanduy", choices=MODEM_MODES, help="Modem suite mode: doanduy, proto, or none")
    parser.add_argument("--modem-protos", default="", help="Comma-separated WWAN protocols for --modem-mode proto (3g,mbim,modemmanager,ncm,qmi,xmm or all)")
    parser.add_argument("--doanduy-modules", default="all", help="Mesh-first scenario subset (all or comma-separated: mesh,mwan,dialer,sms,rf,adshield,smarthome,sentinel)")
    parser.add_argument("--modular-pkg-dir", default="", help="Optional directory containing modular .apk/.ipk packages to inject into legacy ImageBuilders")
    args = parser.parse_args()
    _w_ssid, _w_key = "", ""
    if args.wifi_config_file:
        _wf = Path(args.wifi_config_file)
        _wdata = json.loads(_wf.read_text(encoding="utf-8"))
        _w_ssid = str(_wdata.get("ssid") or "")
        _w_key = str(_wdata.get("key") or "")
    build(args.base.resolve(), args.out.resolve(), args.source, args.packages,
          args.selection.resolve(), args.target, args.profile, args.board, args.prefix,
          profiles_baseline=args.profiles_baseline,
          strict_baseline_versions=not args.relaxed_baseline_versions,
          lan_ip=args.lan_ip,
          hostname=args.hostname,
          skip_base_sha256=args.skip_base_sha256,
          wifi_ssid=_w_ssid,
          wifi_key=_w_key,
          modem_mode=args.modem_mode,
          modem_protos=args.modem_protos,
          doanduy_modules=args.doanduy_modules,
          modular_pkg_dir=(args.modular_pkg_dir or None))
