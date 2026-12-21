"""Collect LuCI recipe locations and consume qualified packages from the build server."""

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

PACKAGE = re.compile(r"luci-(?:app|theme|proto)-[a-z0-9][a-z0-9+_.-]*")
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
MAX_DOCUMENT = 4 * 1024 * 1024


def github(path):
    raw = subprocess.check_output(["gh", "api", path], timeout=90)
    return json.loads(raw)


def discover(sources):
    revisions = []
    packages = defaultdict(list)
    for source in sources:
        repo, ref = source["repo"], source["ref"]
        head = github(f"repos/{repo}/commits/{quote(ref, safe='')}")
        commit = head["sha"]
        tree = github(f"repos/{repo}/git/trees/{head['commit']['tree']['sha']}?recursive=1")
        if tree.get("truncated") or not COMMIT.fullmatch(commit):
            raise ValueError(f"Cannot inventory the full tree for {repo}")
        revisions.append({"repo": repo, "ref": ref, "commit": commit})
        package_count = 0
        for entry in tree["tree"]:
            path = PurePosixPath(entry["path"])
            if entry["mode"] not in {"100644", "100755"} or path.name != "Makefile":
                continue
            name = path.parent.name or source.get("root_package", "")
            if not PACKAGE.fullmatch(name):
                continue
            packages[name].append({"repo": repo, "commit": commit, "path": str(path)})
            package_count += 1
        if not package_count:
            raise ValueError(f"No LuCI recipes found in {repo}; previous catalog kept")
    return {"schema": 1, "sources": revisions, "packages": dict(sorted(packages.items()))}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_server(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("BUILD_CATALOG_URL must be a direct HTTPS endpoint")
    headers = {"Accept": "application/json"}
    if token := os.environ.get("BUILD_CATALOG_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    with build_opener(NoRedirect()).open(Request(url, headers=headers), timeout=30) as response:
        raw = response.read(MAX_DOCUMENT + 1)
    if len(raw) > MAX_DOCUMENT:
        raise ValueError("Build catalog exceeds size limit")
    return json.loads(raw)


def qualified(document, sources):
    if document["schema"] != 1 or not isinstance(document["builds"], list):
        raise ValueError("Unsupported build catalog")
    known = {source["repo"] for source in sources}
    builds = {}
    for build in document["builds"]:
        target = build["target"]
        profile, build_id = build["profile"], build["build_id"]
        parts = target.split("/")
        if len(parts) != 2 or not all(IDENTIFIER.fullmatch(part) for part in [*parts, profile, build_id]):
            raise ValueError("Invalid target, profile or build ID")
        if not DIGEST.fullmatch(build["imagebuilder_sha256"]):
            raise ValueError("Invalid ImageBuilder digest")
        key = (target, profile, build_id)
        if key in builds:
            raise ValueError(f"Repeated build {key}")
        packages = {}
        for package in build["packages"]:
            name = package["name"]
            checks = package["checks"]
            passed = {"dependency_resolution", "image_build", "manifest_contains_version"}
            if (not PACKAGE.fullmatch(name) or name in packages or package["repo"] not in known
                    or not COMMIT.fullmatch(package["commit"])
                    or not DIGEST.fullmatch(package["image_sha256"])
                    or not isinstance(package["version"], str) or not package["version"]
                    or not isinstance(checks, dict) or checks.keys() != passed
                    or any(value is not True for value in checks.values())):
                raise ValueError(f"Unqualified or repeated package {name}")
            packages[name] = {field: package[field] for field in
                              ("name", "repo", "commit", "version", "image_sha256")}
        builds[key] = {
            "target": target, "profile": profile, "build_id": build_id,
            "imagebuilder_sha256": build["imagebuilder_sha256"],
            "packages": [packages[name] for name in sorted(packages)],
        }
    return {"schema": 1, "builds": [builds[key] for key in sorted(builds)]}


def write_json(path, document):
    path.parent.mkdir(exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    temp.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("catalog"))
    options = parser.parse_args()
    sources = json.loads(Path(__file__).with_name("sources.json").read_text(encoding="utf-8"))
    discovery = discover(sources)
    server = os.environ.get("BUILD_CATALOG_URL")
    ready = qualified(fetch_server(server), sources) if server else {"schema": 1, "builds": []}
    write_json(options.output / "discovery.json", discovery)
    write_json(options.output / "builds.json", ready)


if __name__ == "__main__":
    main()
