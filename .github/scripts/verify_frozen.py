"""Compare the exact frozen file set and SHA256 digests on every runner."""

import hashlib
import json
from pathlib import Path


def main():
    root = Path("tests/corpus/test")
    lock = root / "FREEZE-SHA256.json"
    manifest = json.loads(lock.read_bytes())
    expected = manifest["sha256"]
    paths = [path for path in root.rglob("*") if path != lock]
    links = sorted(path.relative_to(root).as_posix() for path in paths if path.is_symlink())
    actual = {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in paths
        if not path.is_symlink() and path.is_file()
    }
    missing = sorted(expected.keys() - actual.keys())
    extra = sorted(actual.keys() - expected.keys())
    mismatches = sorted(
        name for name in expected.keys() & actual.keys()
        if expected[name].lower() != actual[name]
    )
    count = manifest.get("fileCount")
    print(f"Frozen check: count={len(actual)} declared={count} missing={len(missing)} "
          f"extra={len(extra)} mismatches={len(mismatches)} links={len(links)}")
    for label, names in [("missing", missing), ("extra", extra),
                         ("mismatch", mismatches), ("link", links)]:
        for name in names:
            print(f"{label}: {name!r}")
    if missing or extra or mismatches or links or count != len(actual) or count != 308:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
