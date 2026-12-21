"""Build one JDC preset from the standalone archive produced by the pilot."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

TARGET = "qualcommax/ipq60xx"
PROFILE = "jdcloud_re-cs-02"
PRESETS = {
    "statistics": ["luci-app-statistics"],
    "nlbwmon": ["luci-app-nlbwmon"],
    "statistics-nlbwmon": ["luci-app-statistics", "luci-app-nlbwmon"],
}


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


def build(base, out, source, preset):
    subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=base, check=True)
    if (base / "source-commit.txt").read_text(encoding="utf-8").strip() != source:
        raise ValueError("Unexpected source commit")
    sysupgrade_entry(base / "baseline-profiles.json")
    baseline = manifest(base / "baseline.manifest")
    packages = PRESETS[preset]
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
        firmware_name = f"doanduy-jdc-{preset}-sysupgrade.bin"
        shutil.copyfile(image, out / firmware_name)
        shutil.copyfile(manifests[0], out / "packages.manifest")
        evidence = {
            "schema": 1, "target": TARGET, "profile": PROFILE, "source_commit": source,
            "preset": preset, "image": firmware_name, "image_sha256": entry["sha256"],
            "imagebuilder_sha256": digest(archive),
            "packages": {name: actual[name] for name in packages},
        }
        (out / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        (out / "SHA256SUMS").write_text(f"{entry['sha256']}  {firmware_name}\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("source")
    parser.add_argument("preset", choices=PRESETS)
    args = parser.parse_args()
    build(args.base.resolve(), args.out.resolve(), args.source, args.preset)
