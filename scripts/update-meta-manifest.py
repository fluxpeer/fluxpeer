#!/usr/bin/env python3
"""Update releases.json on the `next` branch from a release's SHA256SUMS.txt.

Preserves all v1 releases.json fields and optionally emits a sidecar provenance
manifest (`--provenance-out`) carrying commit SHA, compiled TLS provider /
carrier metadata, signature references, and freshness expiration.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Update releases.json (v1) and optional sidecar provenance metadata."
    )
    parser.add_argument("manifest_path", help="Path to releases.json")
    parser.add_argument(
        "component",
        choices=("cli", "desktop", "android", "admin"),
        help="Component key in releases.json",
    )
    parser.add_argument("tag", help="Release tag (e.g. v0.9.0-beta.3)")
    parser.add_argument("sums_path", help="Path to SHA256SUMS.txt")
    parser.add_argument(
        "--provenance-out",
        help="Optional sidecar provenance JSON path (never modifies v1 releases.json schema)",
    )
    parser.add_argument("--commit", default="", help="40-hex git commit SHA")
    parser.add_argument("--ci-run-url", default="", help="Originating CI workflow run URL")
    parser.add_argument("--signature-url", default="", help="Detached signature URL for SHA256SUMS.txt")
    parser.add_argument("--signing-key-id", default="", help="Signer key identifier")
    parser.add_argument("--tls-provider", default="ring", help="Compiled default TLS provider")
    parser.add_argument(
        "--tls-hybrid-compiled",
        action="store_true",
        help="Mark build as compiled with RFC 10024 X25519MLKEM768 support",
    )
    parser.add_argument(
        "--peer-hybrid-carriers",
        default="",
        help="Comma-separated approved peer hybrid carriers (empty by default)",
    )
    parser.add_argument(
        "--expires-days",
        type=int,
        default=30,
        help="Freshness horizon in days for sidecar provenance (default: 30)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    manifest_path, component, tag, sums_path = (
        args.manifest_path,
        args.component,
        args.tag,
        args.sums_path,
    )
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

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    data["schema_version"] = 1
    data["updated_at"] = now_iso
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

    if args.provenance_out:
        update_provenance(
            args.provenance_out,
            channel=channel,
            component=component,
            version=version,
            tag=tag,
            repo=repo,
            assets=dict(sorted(assets.items())),
            now_utc=now_utc,
            commit=args.commit,
            ci_run_url=args.ci_run_url,
            signature_url=args.signature_url,
            signing_key_id=args.signing_key_id,
            tls_provider=args.tls_provider,
            tls_hybrid_compiled=args.tls_hybrid_compiled,
            peer_hybrid_carriers=[
                c.strip() for c in args.peer_hybrid_carriers.split(",") if c.strip()
            ],
            expires_days=args.expires_days,
        )


def update_provenance(
    path: str,
    *,
    channel: str,
    component: str,
    version: str,
    tag: str,
    repo: str,
    assets: dict[str, dict[str, str]],
    now_utc: datetime.datetime,
    commit: str,
    ci_run_url: str,
    signature_url: str,
    signing_key_id: str,
    tls_provider: str,
    tls_hybrid_compiled: bool,
    peer_hybrid_carriers: list[str],
    expires_days: int,
) -> None:
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            prov = json.load(fh)
    else:
        prov = {"schema_version": 1, "channels": {}}

    expires_at = (now_utc + datetime.timedelta(days=max(1, expires_days))).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    prov["schema_version"] = 1
    prov["updated_at"] = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    prov["expires_at"] = expires_at
    ch = prov.setdefault("channels", {}).setdefault(channel, {})
    ch[component] = {
        "version": version,
        "tag": tag,
        "repo": repo,
        "commit": commit,
        "ci_run_url": ci_run_url,
        "signature_url": signature_url,
        "signing_key_id": signing_key_id,
        "kernel_identity": {
            "tls_provider": tls_provider,
            "tls_hybrid_compiled": tls_hybrid_compiled,
            "tls_hybrid_groups": ["X25519MLKEM768"] if tls_hybrid_compiled else [],
            "peer_hybrid_carriers": peer_hybrid_carriers,
        },
        "assets": {k: v["sha256"] for k, v in assets.items()},
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(prov, fh, indent=2)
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
