"""Refresh the public custom firmware index from a single GitHub release."""
import base64
import json
import os
import re
import subprocess
import time
from pathlib import Path

INDEX = "catalog/custom-roms-index.json"


def gh(route, *args, body=None):
    cmd = ["gh", "api", route, *args]
    if body is not None:
        cmd += ["--input", "-"]
    return subprocess.check_output(cmd, input=None if body is None else json.dumps(body).encode())


def make_index(assets, read):
    files, evidence = [], {}
    for asset in assets:
        name = asset["name"]
        if asset["state"] != "uploaded" or not re.fullmatch(r"doanduy-[A-Za-z0-9_.+-]+", name):
            continue
        row = {k: asset[k] for k in ("name", "browser_download_url", "updated_at", "size")}
        if re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest") or ""):
            row["sha256"] = asset["digest"][7:]
        files.append(row)
        if not name.endswith(".evidence.json"):
            continue
        source = read(asset)
        entry = {k: source[k] for k in ("profile", "target", "ib_tag", "run_id", "image",
                 "image_sha256", "requested", "source_commit", "timings") if k in source}
        for field in ("lan_ip", "hostname"):
            entry["custom_" + field] = bool(source.get(field) or source.get("custom_" + field))
        evidence[name.removesuffix(".evidence.json")] = entry
    if not files:
        raise ValueError("No published custom ROM assets")
    return {"schema": 2, "updated_at": max(a["updated_at"] for a in files),
            "assets": files, "evidence": evidence}


def refresh():
    repo = "repos/" + os.environ["GITHUB_REPOSITORY"]
    route = repo + "/contents/" + INDEX
    for attempt in range(3):
        # Re-read the release after a concurrent update. Never merge deleted assets.
        current = json.loads(gh(route)) if Path(INDEX).exists() or attempt else {}
        release = json.loads(gh(repo + "/releases/tags/custom-roms"))
        pages = json.loads(gh(f"{repo}/releases/{release['id']}/assets?per_page=100", "--paginate", "--slurp"))

        def read(asset):
            return json.loads(gh(f"{repo}/releases/assets/{asset['id']}", "-H", "Accept: application/octet-stream"))

        index = make_index([a for page in pages for a in page], read)
        payload = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode()
        if current and base64.b64decode(current["content"]) == payload:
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
