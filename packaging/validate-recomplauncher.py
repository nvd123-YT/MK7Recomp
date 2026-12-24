#!/usr/bin/env python3
"""Validate the RecompLauncher contract and the files in each release package.

This deliberately uses only Python's standard library so every GitHub Actions
runner can run it without installing another dependency.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO = "nvd123-YT/MK7Recomp"

# RecompLauncher resolves the first executable that exists in a platform's
# installed game folder. Linux AppImages must be named as AppImages here:
# RecompLauncher unpacks them and launches their AppRun automatically.
REQUIRED_PROGRAMS = {
    "windows": "mario-kart-7.exe",
    "macos": "Mario Kart 7 Recompiled.app",
    "linux-appimage": "mario-kart-7-linux-x86_64.AppImage",
    "linux-tarball": "mario-kart-7",
}

PLATFORM_ASSETS = {
    "windows": ("mario-kart-7.exe", "ffmpeg/ffmpeg.exe"),
    "macos": (
        "Mario Kart 7 Recompiled.app",
        "Mario Kart 7 Recompiled.app/Contents/MacOS/mario-kart-7",
        "Mario Kart 7 Recompiled.app/Contents/Resources/recomplauncher.json",
    ),
    "linux-appimage": (
        "AppRun",
        "usr/bin/mario-kart-7",
        "usr/bin/ffmpeg/ffmpeg",
    ),
    "linux-tarball": ("mario-kart-7", "ffmpeg/ffmpeg"),
}


def fail(message: str) -> None:
    print(f"RecompLauncher validation failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        fail(f"cannot read {path}: {exc}")
    except json.JSONDecodeError as exc:
        fail(f"{path} is not valid JSON: {exc}")

    if not isinstance(value, dict):
        fail("the manifest root must be a JSON object")
    return value


def validate(path: Path, expected_repo: str, platform: str | None, assets: list[str]) -> None:
    manifest = load_manifest(path)

    if manifest.get("format") != 1:
        fail('top-level "format" must be 1')
    if manifest.get("repo") != expected_repo:
        fail(f'top-level "repo" must be "{expected_repo}" (got {manifest.get("repo")!r})')
    if not manifest.get("name"):
        fail('top-level "name" must be present')

    inputs = manifest.get("inputs")
    if not isinstance(inputs, list):
        fail('"inputs" must be an array')
    game_inputs = [item for item in inputs if isinstance(item, dict) and item.get("id") == "game"]
    if len(game_inputs) != 1:
        fail('there must be exactly one input with id "game"')
    game = game_inputs[0]
    if game.get("role") != "game":
        fail('the "game" input must explicitly declare "role": "game"')
    formats = game.get("formats", [])
    if not any(
        isinstance(item, dict)
        and item.get("type") == "file"
        and {"3ds", "cci", "cxi", "cia"}.issubset(set(item.get("extensions", [])))
        for item in formats
    ):
        fail('the "game" input must accept .3ds, .cci, .cxi and .cia files')

    for section in ("start", "prepare"):
        config = manifest.get(section)
        if not isinstance(config, dict):
            fail(f'"{section}" must be an object')
        programs = config.get("program")
        if not isinstance(programs, list) or not all(isinstance(item, str) for item in programs):
            fail(f'"{section}.program" must be an array of executable names')
        missing = [name for name in REQUIRED_PROGRAMS.values() if name not in programs]
        if missing:
            fail(f'"{section}.program" is missing cross-platform targets: {", ".join(missing)}')
        if any(name in programs for name in ("AppRun", "usr/bin/mario-kart-7")):
            fail(
                f'"{section}.program" must name the .AppImage, not AppRun or an internal '
                "usr/bin path; RecompLauncher launches AppRun itself after unpacking"
            )
        args = config.get("args", [])
        if not any("{input:game}" in str(arg) for arg in args):
            fail(f'"{section}.args" must pass the selected Mario Kart 7 dump via {{input:game}}')

    # The optional CTGP-7 input lets the player pick the complete CTGP-7 folder
    # or ZIP during setup. RecompLauncher omits every argument containing an
    # unpicked optional input, so the flag and placeholder must share one arg.
    for item in inputs:
        if not isinstance(item, dict) or item.get("id") != "ctgp":
            continue
        if item.get("role") != "other":
            fail('the optional "ctgp" input must declare "role": "other"')
        if item.get("optional") is not True:
            fail('the "ctgp" input must be optional')
        formats = item.get("formats", [])
        accepts_folder = any(isinstance(entry, dict) and entry.get("type") == "folder" for entry in formats)
        accepts_zip = any(
            isinstance(entry, dict)
            and entry.get("type") == "file"
            and "zip" in [str(ext).lower() for ext in entry.get("extensions", [])]
            for entry in formats
        )
        if not (accepts_folder and accepts_zip):
            fail('the "ctgp" input must accept a folder or a .zip file')
        prepare_args = manifest.get("prepare", {}).get("args", [])
        if not any("--ctgp={input:ctgp}" == str(arg) for arg in prepare_args):
            fail('"prepare.args" must include "--ctgp={input:ctgp}" as one optional argument')

    if platform:
        root = path.parent
        for asset in PLATFORM_ASSETS[platform]:
            candidate = root / asset
            if not candidate.exists():
                fail(f"{platform} package is missing {asset}")
        for asset in assets:
            candidate = root / asset
            if not candidate.exists():
                fail(f"{platform} package is missing requested asset {asset}")

        # The Linux tarball is a plain executable; the AppImage's executable is
        # reached through AppRun once the launcher has unpacked the image.
        if platform == "linux-tarball":
            binary = root / "mario-kart-7"
            if not os.access(binary, os.X_OK):
                fail("Linux tarball mario-kart-7 is not executable")
        if platform == "linux-appimage":
            apprun = root / "AppRun"
            if not os.access(apprun, os.X_OK):
                fail("AppImage AppRun is not executable")
        if platform == "macos":
            binary = root / "Mario Kart 7 Recompiled.app/Contents/MacOS/mario-kart-7"
            if not os.access(binary, os.X_OK):
                fail("macOS app executable is not executable")

    print(f"RecompLauncher manifest OK: {path} ({platform or 'source'})")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--repo", default=REPO)
    parser.add_argument(
        "--platform",
        choices=tuple(PLATFORM_ASSETS),
        help="also check the extracted release package for this platform",
    )
    parser.add_argument(
        "--asset",
        action="append",
        default=[],
        help="additional required path relative to the manifest (may be repeated)",
    )
    args = parser.parse_args()
    validate(args.manifest, args.repo, args.platform, args.asset)


if __name__ == "__main__":
    main()
