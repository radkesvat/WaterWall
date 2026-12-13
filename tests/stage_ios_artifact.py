"""Stage the single iOS bundle executable for the workflow's product upload."""
import argparse
from pathlib import Path
import shutil


def stage_ios_artifact(build, destination):
    candidates = list(build.glob("Release-*/Waterwall.app/Waterwall"))
    if len(candidates) != 1 or not candidates[0].is_file():
        raise ValueError(f"Expected one Release bundle executable under {build}, found {candidates}")
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(candidates[0], destination / "Waterwall")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    stage_ios_artifact(args.build, args.destination)
