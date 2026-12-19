#!/usr/bin/env python3
"""Render packaging/homebrew/acg.rb.tmpl using a verified release SHA256SUMS file."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$")
CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})  ([^\s]+)$")

TARGET_PLACEHOLDERS = {
    "acg-aarch64-apple-darwin": "@SHA256_DARWIN_ARM64@",
    "acg-x86_64-apple-darwin": "@SHA256_DARWIN_X86_64@",
    "acg-aarch64-unknown-linux-musl": "@SHA256_LINUX_ARM64@",
    "acg-x86_64-unknown-linux-musl": "@SHA256_LINUX_X86_64@",
}


def parse_checksums(path: pathlib.Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    raw = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(raw.splitlines(), start=1):
        if not line:
            continue
        match = CHECKSUM_LINE_RE.match(line)
        if not match:
            raise ValueError(f"Malformed SHA256SUMS line {lineno}: {line!r}")
        digest, name = match.group(1).lower(), match.group(2)
        if name in digests:
            raise ValueError(f"Duplicate SHA256SUMS entry for {name!r} at line {lineno}")
        digests[name] = digest
    return digests


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release version without leading v (e.g. 1.0.0)")
    parser.add_argument("--checksums", required=True, type=pathlib.Path, help="Path to SHA256SUMS")
    parser.add_argument(
        "--template",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent / "acg.rb.tmpl",
        help="Path to Homebrew formula template",
    )
    parser.add_argument("--output", required=True, type=pathlib.Path, help="Destination path for acg.rb")
    args = parser.parse_args()

    version = args.version.strip()
    if not SEMVER_RE.match(version):
        print(f"ERROR: invalid --version {version!r}; expected X.Y.Z", file=sys.stderr)
        return 2

    try:
        digests = parse_checksums(args.checksums)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    missing = [asset for asset in TARGET_PLACEHOLDERS if asset not in digests]
    if missing:
        print(f"ERROR: missing SHA256SUMS entries for: {', '.join(missing)}", file=sys.stderr)
        return 2

    try:
        rendered = args.template.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: unable to read template: {exc}", file=sys.stderr)
        return 2

    rendered = rendered.replace("@VERSION@", version).replace("@TAG@", f"v{version}")
    for asset, placeholder in TARGET_PLACEHOLDERS.items():
        rendered = rendered.replace(placeholder, digests[asset])

    leftover = re.findall(r"@[A-Z0-9_]+@", rendered)
    if leftover:
        print(f"ERROR: unresolved template placeholders: {', '.join(leftover)}", file=sys.stderr)
        return 2

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
