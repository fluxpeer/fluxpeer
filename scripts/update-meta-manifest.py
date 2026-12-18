#!/usr/bin/env python3
"""Update releases.json on the `next` branch from a release's SHA256SUMS.txt."""

from __future__ import annotations

import datetime
import json
import os
import re
import sys


def main() -> None:
    if len(sys.argv) != 5:
        sys.exit(
            "Usage: update-meta-manifest.py <releases.json> <component> <tag> <SHA256SUMS.txt>"
        )
    manifest_path, component, tag, sums_path = sys.argv[1:5]
    version = tag.lstrip("v")
    channel = "beta" if "-" in version else "stable"
    repo_map = {
        "cli": "fluxpeer/fluxpeer",
        "desktop": "fluxpeer/fluxpeer-desktop",
        "android": "fluxpeer/fluxpeer-app",
        "admin": "fluxpeer/fluxpeer-admin",
    }
    repo = repo_map[component]
    base_url = f"https://github.com/{repo}/releases/download/{tag}"

    assets: dict[str, dict[str, str]] = {}
    with open(sums_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            sha, fname = parts[0].lower(), parts[1].lstrip("*")
            key = classify_asset(component, tag, fname)
            if key:
                # GitHub Releases rewrites '~' in uploaded package filenames to '.'.
                url_fname = fname.replace("~", ".")
                assets[key] = {"url": f"{base_url}/{url_fname}", "sha256": sha}

    if not assets:
        sys.exit(f"No recognized assets found in {sums_path} for component={component}")

    if os.path.exists(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    else:
        data = {"schema_version": 1, "channels": {}}

    data["schema_version"] = 1
    data["updated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    channels = data.setdefault("channels", {})
    ch_obj = channels.setdefault(channel, {})
    ch_obj[component] = {
        "version": version,
        "tag": tag,
        "release_url": f"https://github.com/{repo}/releases/tag/{tag}",
        "assets": dict(sorted(assets.items())),
    }

    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def classify_asset(component: str, tag: str, fname: str) -> str | None:
    if component == "cli":
        m = re.match(rf"^fluxpeer-{re.escape(tag)}-(.+)\.(tar\.gz|zip)$", fname)
        if m:
            return m.group(1)
        m = re.match(r"^fluxpeer_.*_(amd64|arm64)\.deb$", fname)
        if m:
            return f"deb-{m.group(1)}"
        m = re.match(r"^fluxpeer-.*\.(x86_64|aarch64)\.rpm$", fname)
        if m:
            arch = "amd64" if m.group(1) == "x86_64" else "arm64"
            return f"rpm-{arch}"
    elif component == "desktop":
        m = re.match(
            rf"^fluxpeer-desktop-{re.escape(tag)}-(.+)-setup\.exe$", fname
        )
        if m:
            return f"setup-{m.group(1)}"
        m = re.match(
            rf"^fluxpeer-desktop-{re.escape(tag)}-(.+)\.(dmg|pkg|msi|AppImage)$",
            fname,
        )
        if m:
            return f"{m.group(2).lower()}-{m.group(1)}"
        m = re.match(
            rf"^fluxpeer-desktop-{re.escape(tag)}-(.+)\.(tar\.gz|zip)$", fname
        )
        if m:
            return m.group(1)
        m = re.match(r"^fluxpeer-desktop_.*_(amd64|arm64)\.deb$", fname)
        if m:
            return f"deb-{m.group(1)}"
        m = re.match(r"^fluxpeer-desktop-.*\.(x86_64|aarch64)\.rpm$", fname)
        if m:
            arch = "amd64" if m.group(1) == "x86_64" else "arm64"
            return f"rpm-{arch}"
    elif component == "android":
        if fname.endswith(".apk"):
            return "apk"
    elif component == "admin":
        if fname.endswith(".tar.gz"):
            return "tarball"
    return None


if __name__ == "__main__":
    main()
