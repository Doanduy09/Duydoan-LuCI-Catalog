"""Build one JDC custom LuCI selection from the standalone ImageBuilder archive."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

TARGET = "qualcommax/ipq60xx"
PROFILE = "jdcloud_re-cs-02"
SELECTION_PATH = Path(__file__).resolve().parent / "catalog" / "luci-selection.json"
PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+._-]*$")
LEGACY_PRESETS = {
    "statistics": ["luci-app-statistics"],
    "nlbwmon": ["luci-app-nlbwmon"],
    "statistics-nlbwmon": ["luci-app-statistics", "luci-app-nlbwmon"],
}


def load_selection(path=SELECTION_PATH):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("target") != TARGET or data.get("profile") != PROFILE:
        raise ValueError("Unexpected target or profile in luci-selection.json")
    packages = data.get("packages") or []
    allowed = {}
    for entry in packages:
        name = entry.get("name", "")
        if not PKG_NAME_RE.fullmatch(name) or name in allowed:
            raise ValueError(f"Invalid or duplicate package in selection catalog: {name!r}")
        allowed[name] = entry
    return data, allowed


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


def package_arguments(info, baseline, wanted):
    defaults = None
    profile_packages = None
    selected_profile = False
    for line in info.splitlines():
        if line.startswith("Default Packages:"):
            defaults = line.partition(":")[2].split()
        elif line and not line[0].isspace():
            selected_profile = line == f"{PROFILE}:"
        elif selected_profile and line.lstrip().startswith("Packages:"):
            profile_packages = line.partition(":")[2].split()
    if defaults is None or profile_packages is None:
        raise ValueError("Cannot identify the ImageBuilder default and JDC profile packages")
    include = baseline.keys() | set(wanted)
    tokens = set(defaults + profile_packages)
    exclude = {f"-{name}" for name in tokens if not name.startswith("-") and name not in include}
    return " ".join(sorted(include) + sorted(exclude))


def sysupgrade_entry(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["target"] != TARGET or set(data["profiles"]) != {PROFILE}:
        raise ValueError("Unexpected target or device profile")
    profile = data["profiles"][PROFILE]
    if "jdcloud,re-cs-02" not in profile["supported_devices"]:
        raise ValueError("JDC board is missing from supported_devices")
    images = [image for image in profile["images"] if
              image.get("filesystem") == "squashfs" and image.get("type") == "sysupgrade"]
    if len(images) != 1 or Path(images[0]["name"]).name != images[0]["name"]:
        raise ValueError("Expected exactly one local SquashFS sysupgrade image")
    return images[0]


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def artifact_label(packages):
    joined = "-".join(name.removeprefix("luci-app-").removeprefix("luci-") for name in packages)
    if len(joined) <= 40:
        return joined
    short_hash = hashlib.sha256(",".join(sorted(packages)).encode("utf-8")).hexdigest()[:10]
    return f"custom-{len(packages)}pkgs-{short_hash}"


def build(base, out, source, raw_spec, selection_path=SELECTION_PATH):
    _, allowed = load_selection(selection_path)
    packages = parse_requested_packages(raw_spec, allowed)
    label = artifact_label(packages)
    subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=base, check=True)
    if (base / "source-commit.txt").read_text(encoding="utf-8").strip() != source:
        raise ValueError("Unexpected source commit")
    sysupgrade_entry(base / "baseline-profiles.json")
    baseline = manifest(base / "baseline.manifest")
    archive = base / "imagebuilder.tar.zst"

    with tempfile.TemporaryDirectory() as temp:
        tmp = Path(temp)
        subprocess.run(["tar", "--zstd", "-xf", archive, "-C", tmp], check=True)
        candidates = list(tmp.glob("*/Makefile"))
        if len(candidates) != 1:
            raise ValueError("ImageBuilder archive must contain one build root")
        builder = candidates[0].parent
        info = subprocess.check_output(["make", "info"], cwd=builder, text=True)
        args = ["make", "image", f"PROFILE={PROFILE}", "PACKAGES=" + package_arguments(info, baseline, packages)]
        if (base / "rootfs-overlay.tar").exists():
            overlay = tmp / "overlay"
            overlay.mkdir()
            subprocess.run(["tar", "-xf", base / "rootfs-overlay.tar", "-C", overlay], check=True)
            args.append(f"FILES={overlay}")
        subprocess.run(args, cwd=builder, check=True)
        target = builder / "bin/targets" / TARGET
        entry = sysupgrade_entry(target / "profiles.json")
        image = target / entry["name"]
        if digest(image) != entry["sha256"]:
            raise ValueError("Firmware digest does not match profiles.json")
        manifests = list(target.glob(f"*{PROFILE}*.manifest"))
        if len(manifests) != 1:
            raise ValueError("Expected exactly one JDC package manifest")
        actual = manifest(manifests[0])
        check_packages(baseline, actual, packages)
        out.mkdir(parents=True, exist_ok=True)
        firmware_name = f"doanduy-jdc-{label}-sysupgrade.bin"
        shutil.copyfile(image, out / firmware_name)
        shutil.copyfile(manifests[0], out / "packages.manifest")
        evidence = {
            "schema": 1, "target": TARGET, "profile": PROFILE, "source_commit": source,
            "preset": label, "requested": packages, "image": firmware_name, "image_sha256": entry["sha256"],
            "imagebuilder_sha256": digest(archive),
            "packages": {name: actual[name] for name in packages},
            "sources": {name: allowed[name]["source"] for name in packages},
        }
        (out / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        (out / "SHA256SUMS").write_text(f"{entry['sha256']}  {firmware_name}\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("source")
    parser.add_argument("packages", help="Legacy preset name or comma-separated whitelisted LuCI package names")
    parser.add_argument("--selection", type=Path, default=SELECTION_PATH)
    args = parser.parse_args()
    build(args.base.resolve(), args.out.resolve(), args.source, args.packages, args.selection.resolve())
