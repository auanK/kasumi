#!/usr/bin/env python3
"""
Sync and verify the curated Papirus-Dark SVG icon subset for Kasumi Web UI.

Copies only real SVG files (resolving all upstream symlinks) into
web/src/shared/assets/papirus/{places,mimetypes}/ and records exact SHA-256 digests
and upstream metadata in web/src/shared/assets/papirus/icons.manifest.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEST_DIR = ROOT / "web" / "src" / "shared" / "assets" / "papirus"
MANIFEST_PATH = DEST_DIR / "icons.manifest.json"
UPSTREAM_URL = "https://github.com/PapirusDevelopmentTeam/papirus-icon-theme"
UPSTREAM_SUBDIR = Path("Papirus-Dark") / "48x48"

PLACES_ICONS = (
    ("folder.svg", "folder-violet.svg"),
    ("folder-open.svg", "folder-violet-open.svg"),
    ("folder-violet.svg", "folder-violet.svg"),
    ("folder-indigo.svg", "folder-indigo.svg"),
    ("folder-blue.svg", "folder-blue.svg"),
    ("folder-cyan.svg", "folder-cyan.svg"),
    ("folder-teal.svg", "folder-teal.svg"),
    ("folder-green.svg", "folder-green.svg"),
    ("folder-yellow.svg", "folder-yellow.svg"),
    ("folder-orange.svg", "folder-orange.svg"),
    ("folder-red.svg", "folder-red.svg"),
    ("folder-pink.svg", "folder-pink.svg"),
    ("folder-magenta.svg", "folder-magenta.svg"),
    ("folder-grey.svg", "folder-grey.svg"),
    ("folder-black.svg", "folder-black.svg"),
    ("folder-bluegrey.svg", "folder-bluegrey.svg"),
    ("folder-brown.svg", "folder-brown.svg"),
    ("folder-nordic.svg", "folder-nordic.svg"),
    ("folder-yaru.svg", "folder-yaru.svg"),
    ("folder-locked.svg", "folder-violet-locked.svg"),
    ("folder-unlocked.svg", "folder-violet-unlocked.svg"),
    ("folder-documents.svg", "folder-violet-documents.svg"),
    ("folder-download.svg", "folder-violet-download.svg"),
    ("folder-downloads.svg", "folder-violet-downloads.svg"),
    ("folder-pictures.svg", "folder-violet-pictures.svg"),
    ("folder-music.svg", "folder-violet-music.svg"),
    ("folder-videos.svg", "folder-violet-videos.svg"),
    ("folder-code.svg", "folder-violet-code.svg"),
    ("folder-development.svg", "folder-violet-development.svg"),
    ("folder-git.svg", "folder-violet-git.svg"),
    ("folder-github.svg", "folder-violet-github.svg"),
    ("folder-gitlab.svg", "folder-violet-gitlab.svg"),
    ("folder-docker.svg", "folder-violet-docker.svg"),
    ("folder-games.svg", "folder-violet-games.svg"),
    ("folder-steam.svg", "folder-violet-steam.svg"),
    ("folder-obsidian.svg", "folder-violet-obsidian.svg"),
    ("folder-notes.svg", "folder-violet-notes.svg"),
    ("folder-books.svg", "folder-violet-books.svg"),
    ("folder-projects.svg", "folder-violet-projects.svg"),
    ("folder-script.svg", "folder-violet-script.svg"),
    ("folder-templates.svg", "folder-violet-templates.svg"),
    ("folder-cloud.svg", "folder-violet-mail-cloud.svg"),
    ("folder-google-drive.svg", "folder-violet-google-drive.svg"),
    ("folder-onedrive.svg", "folder-violet-onedrive.svg"),
    ("folder-dropbox.svg", "folder-violet-dropbox.svg"),
    ("folder-nextcloud.svg", "folder-violet-nextcloud.svg"),
    ("folder-sync.svg", "folder-violet-sync.svg"),
    ("folder-syncthing.svg", "folder-violet-syncthing.svg"),
    ("folder-backup.svg", "folder-violet-backup.svg"),
    ("folder-tar.svg", "folder-violet-tar.svg"),
    ("folder-favorites.svg", "folder-violet-favorites.svg"),
    ("folder-important.svg", "folder-violet-important.svg"),
    ("folder-private.svg", "folder-violet-private.svg"),
    ("folder-network.svg", "folder-violet-network.svg"),
    ("folder-remote.svg", "folder-violet-remote.svg"),
    ("folder-linux.svg", "folder-violet-linux.svg"),
    ("folder-android.svg", "folder-violet-android.svg"),
    ("folder-wine.svg", "folder-violet-wine.svg"),
    ("folder-torrent.svg", "folder-violet-torrent.svg"),
    ("user-home.svg", "user-violet-home.svg"),
    ("user-desktop.svg", "user-violet-desktop.svg"),
)

MIMETYPES_ICONS = (
    "application-octet-stream.svg",
    "application-pdf.svg",
    "application-msword.svg",
    "application-msexcel.svg",
    "application-mspowerpoint.svg",
    "application-rtf.svg",
    "application-epub+zip.svg",
    "application-javascript.svg",
    "application-json.svg",
    "application-yaml.svg",
    "application-toml.svg",
    "application-sql.svg",
    "application-java.svg",
    "application-zip.svg",
    "application-7zip.svg",
    "application-x-executable.svg",
    "application-x-shellscript.svg",
    "application-vnd.debian.binary-package.svg",
    "application-x-rpm.svg",
    "application-certificate.svg",
    "text-plain.svg",
    "text-markdown.svg",
    "text-csv.svg",
    "text-html.svg",
    "text-css.svg",
    "text-xml.svg",
    "text-x-csrc.svg",
    "text-x-c++src.svg",
    "text-x-python.svg",
    "text-x-rust.svg",
    "text-x-go.svg",
    "text-x-cmake.svg",
    "text-x-makefile.svg",
    "text-x-vue.svg",
    "text-x-patch.svg",
    "text-x-readme.svg",
    "text-x-copying.svg",
    "image-x-generic.svg",
    "image-svg+xml.svg",
    "video-x-generic.svg",
    "audio-x-generic.svg",
    "font-x-generic.svg",
)

CURATED_SETS = {
    "places": PLACES_ICONS,
    "mimetypes": MIMETYPES_ICONS,
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


FOLDER_PALETTE_COLORS = (
    "violet",
    "indigo",
    "blue",
    "cyan",
    "teal",
    "green",
    "yellow",
    "orange",
    "red",
    "pink",
    "magenta",
    "grey",
    "black",
    "bluegrey",
    "brown",
    "nordic",
    "yaru",
)


def extract_folder_palettes(places_dir: Path) -> dict[str, dict[str, str]]:
    palettes: dict[str, dict[str, str]] = {}
    for color in FOLDER_PALETTE_COLORS:
        sample = places_dir / f"folder-{color}-games.svg"
        if not sample.exists():
            sample = places_dir / f"folder-{color}.svg"
        text = sample.resolve(strict=True).read_text(encoding="utf-8")
        fills = re.findall(r"fill:(#[0-9a-fA-F]{6})", text)
        # Expected order in Papirus 48x48 folders: [back, paper, front, #ffffff, emblem]
        back = fills[0].lower()
        paper = fills[1].lower()
        front = fills[2].lower()
        emblem = fills[4].lower() if len(fills) >= 5 else back
        palettes[color] = {
            "back": back,
            "paper": paper,
            "front": front,
            "emblem": emblem,
        }
    return palettes


def git_metadata(source_dir: Path) -> tuple[str, str]:
    commit = "unknown"
    version = "unknown"
    try:
        commit = subprocess.check_output(
            ["git", "-C", str(source_dir), "rev-parse", "HEAD"],
            text=True,
        ).strip()
        version = subprocess.check_output(
            ["git", "-C", str(source_dir), "describe", "--tags", "--always"],
            text=True,
        ).strip()
    except Exception:
        pass
    return commit, version


def sync_from_source(source_dir: Path) -> int:
    icons_root = source_dir / UPSTREAM_SUBDIR
    if not icons_root.is_dir():
        print(f"Missing upstream Papirus-Dark directory: {icons_root}", file=sys.stderr)
        return 1

    DEST_DIR.mkdir(parents=True, exist_ok=True)
    for category in CURATED_SETS:
        cat_dir = DEST_DIR / category
        cat_dir.mkdir(parents=True, exist_ok=True)
        for existing in list(cat_dir.iterdir()):
            if existing.is_file() or existing.is_symlink():
                existing.unlink()

    manifest_icons: dict[str, dict[str, object]] = {}
    total_bytes = 0

    for category, entries in CURATED_SETS.items():
        items = [
            entry if isinstance(entry, tuple) else (entry, entry)
            for entry in entries
        ]
        for dest_name, src_name in sorted(items, key=lambda pair: pair[0]):
            src_file = (icons_root / category / src_name).resolve(strict=True)
            payload = src_file.read_bytes().replace(b"\r\n", b"\n")
            if not payload.lstrip().startswith(b"<svg"):
                print(f"Unexpected SVG payload for {src_file}", file=sys.stderr)
                return 1
            dest_file = DEST_DIR / category / dest_name
            dest_file.write_bytes(payload)
            rel_key = f"{category}/{dest_name}"
            manifest_icons[rel_key] = {
                "upstream_path": f"{UPSTREAM_SUBDIR.as_posix()}/{category}/{src_name}",
                "sha256": sha256_bytes(payload),
                "bytes": len(payload),
            }
            total_bytes += len(payload)

    commit, version = git_metadata(source_dir)
    folder_palettes = extract_folder_palettes(icons_root / "places")
    manifest = {
        "upstream": UPSTREAM_URL,
        "theme": "Papirus-Dark",
        "size": "48x48",
        "license": "GPL-3.0-only",
        "commit": commit,
        "version": version,
        "count": len(manifest_icons),
        "total_bytes": total_bytes,
        "folder_palettes": folder_palettes,
        "icons": manifest_icons,
    }
    MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        f"Synced {len(manifest_icons)} Papirus-Dark SVGs "
        f"({total_bytes} bytes) at commit {commit[:12]}."
    )
    return 0


def verify_vendored() -> int:
    if not MANIFEST_PATH.is_file():
        print(f"Missing manifest: {MANIFEST_PATH}", file=sys.stderr)
        return 1

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    entries = manifest.get("icons")
    if not isinstance(entries, dict) or not entries:
        print("Manifest missing icons map", file=sys.stderr)
        return 1

    errors: list[str] = []
    seen: set[str] = set()
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(DEST_DIR):
        dir_p = Path(dirpath)
        for d in dirnames:
            if (dir_p / d).is_symlink():
                errors.append(f"Symlink directory not allowed: {dir_p / d}")
        for f in filenames:
            fp = dir_p / f
            if fp.is_symlink():
                errors.append(f"Symlink file not allowed: {fp}")
                continue
            if fp == MANIFEST_PATH:
                continue
            rel = fp.relative_to(DEST_DIR).as_posix()
            seen.add(rel)
            if rel not in entries:
                errors.append(f"Unlisted icon file: {rel}")

    for rel, meta in entries.items():
        fp = DEST_DIR / rel
        if rel not in seen or not fp.is_file():
            errors.append(f"Missing manifest icon: {rel}")
            continue
        data = fp.read_bytes().replace(b"\r\n", b"\n")
        if len(data) != meta.get("bytes"):
            errors.append(f"Byte size mismatch for {rel}: {len(data)} != {meta.get('bytes')}")
        if sha256_bytes(data) != meta.get("sha256"):
            errors.append(f"SHA-256 mismatch for {rel}")
        total_bytes += len(data)

    if total_bytes != manifest.get("total_bytes"):
        errors.append(f"Total bytes mismatch: {total_bytes} != {manifest.get('total_bytes')}")
    if len(entries) != manifest.get("count"):
        errors.append(f"Count mismatch: {len(entries)} != {manifest.get('count')}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"Verified {len(entries)} Papirus-Dark SVGs ({total_bytes} bytes, 0 symlinks).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        type=Path,
        help="Path to local papirus-icon-theme clone to copy SVGs from.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify vendored SVGs and manifest without modifying files.",
    )
    args = parser.parse_args()

    if args.verify:
        return verify_vendored()
    if not args.source:
        parser.error("Provide --source <papirus-icon-theme-dir> or --verify")
    rc = sync_from_source(args.source)
    if rc != 0:
        return rc
    return verify_vendored()


if __name__ == "__main__":
    raise SystemExit(main())
