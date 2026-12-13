"""Verify the draft after upload using one JSON object per asset from gh api."""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
from package_release_artifacts import RELEASE_PRODUCTS


def check_release_assets(archives, assets):
    remaining = {name + ".zip" for name in RELEASE_PRODUCTS}
    for asset in assets:
        name = asset["name"]
        if name not in remaining:
            raise ValueError(f"Unexpected or duplicate draft asset {name!r}")
        if asset["state"] != "uploaded" or asset["size"] != (archives / name).stat().st_size:
            raise ValueError(f"Incomplete or mismatched upload for {name}")
        remaining.remove(name)
    if remaining:
        raise ValueError(f"Missing draft assets {sorted(remaining)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    args = parser.parse_args()
    check_release_assets(args.archives, map(json.loads, sys.stdin))
