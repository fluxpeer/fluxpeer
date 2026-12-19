# SPDX-License-Identifier: BSD-3-Clause
"""Negative-control and positive-path unit tests for E01 / V15 release
manifest integrity, signature verification, and channel consistency.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent


def _load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


update_mod = _load_module("update_meta_manifest", "update-meta-manifest.py")
verify_mod = _load_module("verify_release_consistency", "verify-release-consistency.py")


class ReleaseConsistencyTests(unittest.TestCase):
    def _load_real_manifest(self) -> dict:
        with open(REPO_ROOT / "releases.json", "r", encoding="utf-8") as fh:
            return json.load(fh)

    def _build_matching_provenance(self, manifest: dict, expires_at: str = "2027-01-20T00:00:00Z") -> dict:
        ch = {}
        for comp, entry in manifest["channels"]["beta"].items():
            ch[comp] = {
                "version": entry["version"],
                "tag": entry["tag"],
                "repo": f"fluxpeer/{comp}",
                "commit": "a" * 40,
                "ci_run_url": "https://github.com/fluxpeer/fluxpeer/actions/runs/1",
                "signature_url": "https://github.com/fluxpeer/fluxpeer/releases/download/v0.9.0-beta.3/SHA256SUMS.txt.sig",
                "signing_key_id": "release-key-1",
                "kernel_identity": {
                    "tls_provider": "ring",
                    "tls_hybrid_compiled": False,
                    "tls_hybrid_groups": [],
                    "peer_hybrid_carriers": [],
                },
                "assets": {k: v["sha256"] for k, v in entry["assets"].items()},
            }
        return {
            "schema_version": 1,
            "updated_at": "2026-12-19T00:00:00Z",
            "expires_at": expires_at,
            "channels": {"beta": ch},
        }

    def test_real_releases_json_and_site_downloads_pass(self) -> None:
        manifest = self._load_real_manifest()
        self.assertEqual(verify_mod.verify_v1_manifest(manifest, channel="beta"), [])

        site_download = REPO_ROOT.parent / "fluxpeer.org" / "src" / "pages" / "Download.svelte"
        if site_download.exists():
            self.assertEqual(
                verify_mod.verify_site_downloads(manifest, str(site_download), channel="beta"),
                [],
            )

    def test_update_meta_manifest_preserves_v1_fields_and_emits_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mpath = Path(tmp) / "releases.json"
            ppath = Path(tmp) / "releases-provenance.json"
            sums = Path(tmp) / "SHA256SUMS.txt"
            sha = "1" * 64
            sums.write_text(
                f"{sha}  fluxpeer-v0.9.0-beta.4-aarch64-apple-darwin.tar.gz\n",
                encoding="utf-8",
            )
            update_mod.main(
                [
                    str(mpath),
                    "cli",
                    "v0.9.0-beta.4",
                    str(sums),
                    "--provenance-out",
                    str(ppath),
                    "--commit",
                    "b" * 40,
                    "--tls-provider",
                    "ring",
                ]
            )
            m = json.loads(mpath.read_text(encoding="utf-8"))
            self.assertEqual(m["schema_version"], 1)
            self.assertIn("updated_at", m)
            cli = m["channels"]["beta"]["cli"]
            self.assertEqual(cli["version"], "0.9.0-beta.4")
            self.assertEqual(cli["tag"], "v0.9.0-beta.4")
            self.assertEqual(cli["assets"]["aarch64-apple-darwin"]["sha256"], sha)
            # v1 manifest must stay clean without breaking old consumers.
            self.assertNotIn("kernel_identity", cli)

            prov = json.loads(ppath.read_text(encoding="utf-8"))
            self.assertEqual(prov["channels"]["beta"]["cli"]["commit"], "b" * 40)
            self.assertEqual(
                prov["channels"]["beta"]["cli"]["kernel_identity"]["peer_hybrid_carriers"], []
            )

    def test_v15_negative_controls_fail_closed(self) -> None:
        manifest = self._load_real_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mpath = t / "releases.json"
            mpath.write_text(json.dumps(manifest), encoding="utf-8")

            key_path = t / "test.key"
            key_bytes = b"unit-test-hmac-key"
            key_path.write_bytes(key_bytes)
            sig_path = t / "releases.json.sig"
            good_sig = hmac.new(key_bytes, mpath.read_bytes(), hashlib.sha256).hexdigest()
            sig_path.write_text(good_sig, encoding="utf-8")

            prov = self._build_matching_provenance(manifest)
            ppath = t / "prov.json"
            ppath.write_text(json.dumps(prov), encoding="utf-8")

            cli_assets = manifest["channels"]["beta"]["cli"]["assets"]
            brew_rb = t / "fluxpeer.rb"
            brew_rb.write_text(
                f'class Fluxpeer < Formula\n'
                f'  version "0.9.0-beta.3"\n'
                f'  url "{cli_assets["aarch64-apple-darwin"]["url"]}"\n'
                f'  sha256 "{cli_assets["aarch64-apple-darwin"]["sha256"]}"\n'
                f'end\n',
                encoding="utf-8",
            )
            scoop_json = t / "fluxpeer.json"
            scoop_json.write_text(
                json.dumps(
                    {
                        "version": "0.9.0-beta.3",
                        "architecture": {
                            "64bit": {
                                "url": cli_assets["x86_64-pc-windows-msvc"]["url"],
                                "hash": cli_assets["x86_64-pc-windows-msvc"]["sha256"],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # 0. Full positive path passes.
            rc = verify_mod.main(
                [
                    "--manifest", str(mpath),
                    "--provenance", str(ppath),
                    "--require-signature",
                    "--signature", str(sig_path),
                    "--signing-key", str(key_path),
                    "--signature-scheme", "hmac-sha256-test",
                    "--homebrew-cli", str(brew_rb),
                    "--scoop-cli", str(scoop_json),
                    "--min-version", "0.9.0-beta.3",
                    "--now", "2026-12-19T12:00:00Z",
                ]
            )
            self.assertEqual(rc, 0)

            # 1. Missing signature -> fail closed.
            self.assertNotEqual(
                verify_mod.main(
                    [
                        "--manifest", str(mpath),
                        "--require-signature",
                        "--signature", str(t / "missing.sig"),
                        "--signing-key", str(key_path),
                        "--signature-scheme", "hmac-sha256-test",
                    ]
                ),
                0,
            )

            # 2. Bad / mismatched signature -> fail closed.
            bad_sig = t / "bad.sig"
            bad_sig.write_text("0" * 64, encoding="utf-8")
            self.assertNotEqual(
                verify_mod.main(
                    [
                        "--manifest", str(mpath),
                        "--require-signature",
                        "--signature", str(bad_sig),
                        "--signing-key", str(key_path),
                        "--signature-scheme", "hmac-sha256-test",
                    ]
                ),
                0,
            )

            # 3. Missing component -> fail closed.
            missing_comp = json.loads(json.dumps(manifest))
            del missing_comp["channels"]["beta"]["desktop"]
            errs = verify_mod.verify_v1_manifest(missing_comp, channel="beta")
            self.assertTrue(any("desktop" in e for e in errs))

            # 4. Same version, different daemon/CLI binary digest -> fail closed.
            tampered_prov = json.loads(json.dumps(prov))
            tampered_prov["channels"]["beta"]["cli"]["assets"]["aarch64-apple-darwin"] = "f" * 64
            errs = verify_mod.verify_provenance(
                manifest,
                tampered_prov,
                channel="beta",
                now_utc=verify_mod.parse_iso8601("2026-12-19T12:00:00Z"),
            )
            self.assertTrue(any("substitution" in e for e in errs))

            # 5. Expired provenance manifest -> fail closed.
            expired_prov = self._build_matching_provenance(manifest, expires_at="2026-12-01T00:00:00Z")
            errs = verify_mod.verify_provenance(
                manifest,
                expired_prov,
                channel="beta",
                now_utc=verify_mod.parse_iso8601("2026-12-19T12:00:00Z"),
            )
            self.assertTrue(any("expired" in e for e in errs))

            # 6. Downgrade / rollback below min-version -> fail closed.
            errs = verify_mod.verify_v1_manifest(manifest, channel="beta", min_version="0.9.0-beta.4")
            self.assertTrue(any("rollback" in e for e in errs))

            # 7. Homebrew SHA-256 mismatch -> fail closed.
            bad_brew = t / "bad_fluxpeer.rb"
            bad_brew.write_text(
                brew_rb.read_text(encoding="utf-8").replace(
                    cli_assets["aarch64-apple-darwin"]["sha256"], "e" * 64
                ),
                encoding="utf-8",
            )
            self.assertTrue(verify_mod.verify_homebrew_formula(manifest, str(bad_brew), channel="beta"))

            # 8. Scoop hash mismatch -> fail closed.
            bad_scoop = t / "bad_fluxpeer.json"
            bad_scoop.write_text(
                scoop_json.read_text(encoding="utf-8").replace(
                    cli_assets["x86_64-pc-windows-msvc"]["sha256"], "d" * 64
                ),
                encoding="utf-8",
            )
            self.assertTrue(verify_mod.verify_scoop_manifest(manifest, str(bad_scoop), channel="beta"))

            # 9. Site Download.svelte drift -> fail closed.
            bad_site = t / "Download.svelte"
            bad_site.write_text(
                "const BETA_TAG = 'v0.9.0-beta.2'\nconst PKG_VER = '0.9.0.beta.2'\n"
                "href: `https://github.com/fluxpeer/fluxpeer/releases/download/${BETA_TAG}/fluxpeer-${BETA_TAG}-aarch64-apple-darwin.tar.gz`\n",
                encoding="utf-8",
            )
            self.assertTrue(verify_mod.verify_site_downloads(manifest, str(bad_site), channel="beta"))

    def test_ssh_detached_signature_positive_and_tampered_negative(self) -> None:
        import shutil
        import subprocess

        if shutil.which("ssh-keygen") is None:
            self.skipTest("ssh-keygen not installed")
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            priv = t / "rel_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(priv)],
                check=True,
            )
            pub = (t / "rel_ed25519.pub").read_text(encoding="utf-8").strip()
            allowed = t / "allowed_signers"
            allowed.write_text(f"release@fluxpeer.org {pub}\n", encoding="utf-8")

            payload = t / "releases.json"
            payload.write_text('{"schema_version": 1}\n', encoding="utf-8")
            subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "sign",
                    "-f",
                    str(priv),
                    "-n",
                    "fluxpeer-release",
                    str(payload),
                ],
                check=True,
                capture_output=True,
            )
            sig = t / "releases.json.sig"
            self.assertEqual(
                verify_mod.verify_signature(str(payload), str(sig), str(allowed), scheme="ssh"),
                [],
            )
            # Tamper 1 byte -> MUST fail closed.
            payload.write_text('{"schema_version": 2}\n', encoding="utf-8")
            errs = verify_mod.verify_signature(str(payload), str(sig), str(allowed), scheme="ssh")
            self.assertTrue(errs, "tampered payload must fail ssh signature verification")


if __name__ == "__main__":
    unittest.main()
