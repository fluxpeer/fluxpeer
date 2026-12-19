#!/usr/bin/env python3
"""Verify release manifest v1 integrity, sidecar provenance, detached signatures,
and cross-channel consistency (fluxpeer.org, homebrew-tap, scoop-bucket).

Fail-closed verifier implementing E01 / V15:
- Preserves and validates every v1 releases.json field.
- Rejects missing/bad signatures, expired manifests, version rollbacks, missing
  components, SHA-256 drift, same-version binary substitution, and channel URL
  or hash mismatches.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from typing import Any

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
EXPECTED_COMPONENTS = ("cli", "desktop", "android", "admin")


def parse_semver(ver: str) -> tuple[int, int, int, int, str]:
    """Parse semver so stable > prerelease of the same X.Y.Z."""
    m = SEMVER_RE.match(ver.lstrip("v"))
    if not m:
        raise ValueError(f"invalid semver: {ver!r}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre = m.group(4)
    # Stable has rank 1, prerelease has rank 0.
    return (major, minor, patch, 1 if pre is None else 0, pre or "")


def parse_iso8601(ts: str) -> datetime.datetime:
    if not isinstance(ts, str) or not ts:
        raise ValueError("missing ISO-8601 timestamp")
    normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp missing timezone: {ts!r}")
    return dt.astimezone(datetime.timezone.utc)


def verify_v1_manifest(
    data: dict[str, Any],
    *,
    channel: str,
    required_components: tuple[str, ...] = EXPECTED_COMPONENTS,
    min_version: str | None = None,
) -> list[str]:
    errors: list[str] = []
    if data.get("schema_version") != 1:
        errors.append(f"releases.json schema_version must be 1, got {data.get('schema_version')!r}")
    try:
        parse_iso8601(data.get("updated_at", ""))
    except ValueError as exc:
        errors.append(f"releases.json updated_at invalid: {exc}")

    channels = data.get("channels")
    if not isinstance(channels, dict) or channel not in channels:
        errors.append(f"releases.json missing channel {channel!r}")
        return errors

    ch = channels[channel]
    if not isinstance(ch, dict):
        errors.append(f"releases.json channel {channel!r} must be an object")
        return errors

    min_sv = parse_semver(min_version) if min_version else None

    for comp in required_components:
        if comp not in ch:
            errors.append(f"missing required component {comp!r} in channel {channel!r}")
            continue
        entry = ch[comp]
        if not isinstance(entry, dict):
            errors.append(f"component {comp!r} must be an object")
            continue
        for req_key in ("version", "tag", "release_url", "assets"):
            if req_key not in entry:
                errors.append(f"component {comp!r} missing required v1 field {req_key!r}")
        version = entry.get("version", "")
        tag = entry.get("tag", "")
        if not isinstance(version, str) or not version:
            errors.append(f"component {comp!r} empty version")
        elif not isinstance(tag, str) or tag != f"v{version}":
            errors.append(f"component {comp!r} tag {tag!r} does not match version {version!r}")
        else:
            try:
                sv = parse_semver(version)
                if min_sv is not None and sv < min_sv:
                    errors.append(
                        f"rollback detected for {comp!r}: version {version} < minimum {min_version}"
                    )
            except ValueError as exc:
                errors.append(f"component {comp!r}: {exc}")

        rel_url = entry.get("release_url", "")
        if not isinstance(rel_url, str) or not rel_url.startswith("https://github.com/fluxpeer/"):
            errors.append(f"component {comp!r} invalid release_url {rel_url!r}")

        assets = entry.get("assets")
        if not isinstance(assets, dict) or not assets:
            errors.append(f"component {comp!r} has empty assets")
            continue
        for key, asset in assets.items():
            if not isinstance(asset, dict):
                errors.append(f"{comp}.assets.{key} must be an object")
                continue
            url = asset.get("url", "")
            sha = asset.get("sha256", "")
            if not isinstance(url, str) or not url.startswith("https://github.com/fluxpeer/"):
                errors.append(f"{comp}.assets.{key} invalid url {url!r}")
            if not isinstance(sha, str) or not SHA256_RE.match(sha):
                errors.append(f"{comp}.assets.{key} invalid sha256 {sha!r}")

    return errors


def verify_provenance(
    manifest: dict[str, Any],
    prov: dict[str, Any],
    *,
    channel: str,
    now_utc: datetime.datetime,
    allow_g2_carriers: bool = False,
) -> list[str]:
    errors: list[str] = []
    if prov.get("schema_version") != 1:
        errors.append(f"provenance schema_version must be 1, got {prov.get('schema_version')!r}")
    try:
        expires = parse_iso8601(prov.get("expires_at", ""))
        if expires <= now_utc:
            errors.append(
                f"provenance manifest expired at {prov.get('expires_at')} (now={now_utc.isoformat()})"
            )
    except ValueError as exc:
        errors.append(f"provenance expires_at invalid: {exc}")

    m_ch = manifest.get("channels", {}).get(channel, {})
    p_ch = prov.get("channels", {}).get(channel, {})
    if not isinstance(p_ch, dict):
        errors.append(f"provenance missing channel {channel!r}")
        return errors

    for comp, m_entry in m_ch.items():
        if comp not in p_ch:
            errors.append(f"provenance missing component {comp!r}")
            continue
        p_entry = p_ch[comp]
        if p_entry.get("version") != m_entry.get("version") or p_entry.get("tag") != m_entry.get("tag"):
            errors.append(
                f"provenance version/tag mismatch for {comp!r}: "
                f"{p_entry.get('version')}/{p_entry.get('tag')} != {m_entry.get('version')}/{m_entry.get('tag')}"
            )
        commit = p_entry.get("commit", "")
        if not isinstance(commit, str) or not COMMIT_RE.match(commit):
            errors.append(f"provenance {comp!r} missing valid 40-hex commit SHA")
        kernel = p_entry.get("kernel_identity")
        if not isinstance(kernel, dict) or not kernel.get("tls_provider"):
            errors.append(f"provenance {comp!r} missing kernel_identity.tls_provider")
        else:
            carriers = kernel.get("peer_hybrid_carriers", [])
            if carriers and not allow_g2_carriers:
                errors.append(
                    f"provenance {comp!r} claims peer_hybrid_carriers={carriers!r} without --allow-g2-carriers"
                )
        p_assets = p_entry.get("assets", {})
        m_assets = m_entry.get("assets", {})
        for akey, aobj in m_assets.items():
            if akey not in p_assets:
                errors.append(f"provenance {comp!r} missing asset digest for {akey!r}")
            elif p_assets[akey] != aobj.get("sha256"):
                errors.append(
                    f"same-version digest substitution detected for {comp}.{akey}: "
                    f"manifest={aobj.get('sha256')} != provenance={p_assets[akey]}"
                )
    return errors


def verify_signature(
    payload_path: str,
    sig_path: str | None,
    key_path: str | None,
    *,
    scheme: str = "ssh",
    namespace: str = "fluxpeer-release",
) -> list[str]:
    """Fail-closed detached signature verification entry point.

    Supports:
    - `ssh`: OpenSSH `ssh-keygen -Y verify` with an allowed-signers file.
    - `hmac-sha256-test`: Deterministic offline test scheme for negative-control unit tests.
    """
    if not sig_path or not os.path.exists(sig_path):
        return [f"missing required detached signature file: {sig_path!r}"]
    if not key_path or not os.path.exists(key_path):
        return [f"missing required verification key/allowed-signers file: {key_path!r}"]

    if scheme == "hmac-sha256-test":
        with open(payload_path, "rb") as fh:
            payload = fh.read()
        with open(key_path, "rb") as fh:
            key = fh.read().strip()
        with open(sig_path, "r", encoding="utf-8") as fh:
            provided = fh.read().strip().lower()
        expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided, expected):
            return ["signature verification failed: digest mismatch"]
        return []

    if scheme == "ssh":
        with open(payload_path, "rb") as fh:
            payload = fh.read()
        # Extract principal from first non-comment line of allowed-signers file.
        principal = ""
        with open(key_path, "r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith("#"):
                    principal = s.split()[0]
                    break
        if not principal:
            return ["allowed-signers file contains no signer principal"]
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                key_path,
                "-I",
                principal,
                "-n",
                namespace,
                "-s",
                sig_path,
            ],
            input=payload,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            return [f"ssh signature verification failed: {err or proc.returncode}"]
        return []

    return [f"unsupported signature scheme: {scheme!r}"]


def verify_site_downloads(
    manifest: dict[str, Any], site_download_svelte: str, *, channel: str
) -> list[str]:
    errors: list[str] = []
    with open(site_download_svelte, "r", encoding="utf-8") as fh:
        src = fh.read()

    m_tag = re.search(r"const\s+BETA_TAG\s*=\s*['\"]([^'\"]+)['\"]", src)
    m_pkg = re.search(r"const\s+PKG_VER\s*=\s*['\"]([^'\"]+)['\"]", src)
    if not m_tag or not m_pkg:
        return [f"could not parse BETA_TAG / PKG_VER from {site_download_svelte}"]
    beta_tag = m_tag.group(1)
    pkg_ver = m_pkg.group(1)

    ch = manifest.get("channels", {}).get(channel, {})
    manifest_urls: set[str] = set()
    for comp, entry in ch.items():
        if entry.get("tag") != beta_tag:
            errors.append(
                f"site BETA_TAG={beta_tag!r} != manifest {channel}.{comp}.tag={entry.get('tag')!r}"
            )
        for asset in entry.get("assets", {}).values():
            manifest_urls.add(asset["url"])

    # Extract every release download href template from Download.svelte.
    href_re = re.compile(
        r"href:\s*`(https://github\.com/fluxpeer/[^`]+/releases/download/[^`]+)`"
    )
    found_urls = [
        u.replace("${BETA_TAG}", beta_tag).replace("${PKG_VER}", pkg_ver)
        for u in href_re.findall(src)
    ]
    if not found_urls:
        errors.append(f"no release download URLs extracted from {site_download_svelte}")
    for url in found_urls:
        if url not in manifest_urls:
            errors.append(f"site download URL missing from releases.json: {url}")
    return errors


def verify_homebrew_formula(
    manifest: dict[str, Any], formula_path: str, *, channel: str, component: str = "cli"
) -> list[str]:
    errors: list[str] = []
    with open(formula_path, "r", encoding="utf-8") as fh:
        src = fh.read()
    comp = manifest.get("channels", {}).get(channel, {}).get(component, {})
    assets_by_url = {a["url"]: a["sha256"] for a in comp.get("assets", {}).values()}

    m_ver = re.search(r'^\s*version\s+"([^"]+)"', src, re.MULTILINE)
    if not m_ver:
        errors.append(f"homebrew formula missing version: {formula_path}")
    elif m_ver.group(1) != comp.get("version"):
        errors.append(
            f"homebrew version {m_ver.group(1)!r} != manifest {component} version {comp.get('version')!r}"
        )

    pairs = re.findall(r'url\s+"([^"]+)"\s*\n\s*sha256\s+"([0-9a-fA-F]{64})"', src)
    if not pairs:
        errors.append(f"homebrew formula has no url+sha256 pairs: {formula_path}")
    for url, sha in pairs:
        sha_l = sha.lower()
        if url not in assets_by_url:
            errors.append(f"homebrew url not in releases.json: {url}")
        elif assets_by_url[url] != sha_l:
            errors.append(
                f"homebrew sha256 mismatch for {url}: formula={sha_l} != manifest={assets_by_url[url]}"
            )
    return errors


def verify_scoop_manifest(
    manifest: dict[str, Any], scoop_path: str, *, channel: str, component: str = "cli"
) -> list[str]:
    errors: list[str] = []
    with open(scoop_path, "r", encoding="utf-8") as fh:
        sc = json.load(fh)
    comp = manifest.get("channels", {}).get(channel, {}).get(component, {})
    assets_by_url = {a["url"]: a["sha256"] for a in comp.get("assets", {}).values()}

    if sc.get("version") != comp.get("version"):
        errors.append(
            f"scoop version {sc.get('version')!r} != manifest {component} version {comp.get('version')!r}"
        )
    entries: list[tuple[str, str]] = []
    if "url" in sc and "hash" in sc:
        entries.append((sc["url"], str(sc["hash"]).lower()))
    for arch_obj in (sc.get("architecture") or {}).values():
        if isinstance(arch_obj, dict) and "url" in arch_obj and "hash" in arch_obj:
            entries.append((arch_obj["url"], str(arch_obj["hash"]).lower()))
    if not entries:
        errors.append(f"scoop manifest has no url+hash entries: {scoop_path}")
    for url, sha in entries:
        if url not in assets_by_url:
            errors.append(f"scoop url not in releases.json: {url}")
        elif assets_by_url[url] != sha:
            errors.append(
                f"scoop hash mismatch for {url}: scoop={sha} != manifest={assets_by_url[url]}"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Fluxpeer release manifest, provenance, signatures, and channels."
    )
    parser.add_argument("--manifest", required=True, help="Path to releases.json")
    parser.add_argument("--channel", default="beta", help="Release channel (default: beta)")
    parser.add_argument("--provenance", help="Optional sidecar provenance JSON path")
    parser.add_argument("--min-version", help="Minimum acceptable version (anti-rollback guard)")
    parser.add_argument("--require-signature", action="store_true", help="Require detached signature check")
    parser.add_argument("--signature", help="Path to detached signature for --manifest")
    parser.add_argument("--signing-key", help="Path to verification key / allowed-signers file")
    parser.add_argument(
        "--signature-scheme",
        default="ssh",
        choices=("ssh", "hmac-sha256-test"),
        help="Signature verification scheme",
    )
    parser.add_argument("--site-download", help="Path to fluxpeer.org/src/pages/Download.svelte")
    parser.add_argument("--homebrew-cli", help="Path to homebrew-tap Formula/fluxpeer.rb")
    parser.add_argument("--homebrew-desktop", help="Path to homebrew-tap Casks/fluxpeer-desktop.rb")
    parser.add_argument("--scoop-cli", help="Path to scoop-bucket bucket/fluxpeer.json")
    parser.add_argument("--scoop-desktop", help="Path to scoop-bucket bucket/fluxpeer-desktop.json")
    parser.add_argument("--now", help="Override current UTC timestamp (ISO-8601) for deterministic tests")
    parser.add_argument("--allow-g2-carriers", action="store_true")
    args = parser.parse_args(argv)

    now_utc = parse_iso8601(args.now) if args.now else datetime.datetime.now(datetime.timezone.utc)
    errors: list[str] = []

    try:
        with open(args.manifest, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except Exception as exc:
        print(f"FAIL: cannot load manifest {args.manifest}: {exc}", file=sys.stderr)
        return 1

    errors.extend(
        verify_v1_manifest(manifest, channel=args.channel, min_version=args.min_version)
    )

    if args.require_signature:
        errors.extend(
            verify_signature(
                args.manifest,
                args.signature,
                args.signing_key,
                scheme=args.signature_scheme,
            )
        )

    if args.provenance:
        try:
            with open(args.provenance, "r", encoding="utf-8") as fh:
                prov = json.load(fh)
        except Exception as exc:
            errors.append(f"cannot load provenance {args.provenance}: {exc}")
        else:
            errors.extend(
                verify_provenance(
                    manifest,
                    prov,
                    channel=args.channel,
                    now_utc=now_utc,
                    allow_g2_carriers=args.allow_g2_carriers,
                )
            )

    if args.site_download:
        errors.extend(verify_site_downloads(manifest, args.site_download, channel=args.channel))
    if args.homebrew_cli:
        errors.extend(verify_homebrew_formula(manifest, args.homebrew_cli, channel=args.channel, component="cli"))
    if args.homebrew_desktop:
        errors.extend(
            verify_homebrew_formula(manifest, args.homebrew_desktop, channel=args.channel, component="desktop")
        )
    if args.scoop_cli:
        errors.extend(verify_scoop_manifest(manifest, args.scoop_cli, channel=args.channel, component="cli"))
    if args.scoop_desktop:
        errors.extend(
            verify_scoop_manifest(manifest, args.scoop_desktop, channel=args.channel, component="desktop")
        )

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(f"PASS: release consistency verified for channel={args.channel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
