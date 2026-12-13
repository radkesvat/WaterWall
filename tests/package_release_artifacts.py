"""Package final Waterwall executables while keeping CI diagnostics out of releases."""
import argparse
from pathlib import Path
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


RELEASE_PRODUCTS = frozenset("Waterwall-" + platform for platform in (
    "android-armeabi-v7a", "android-arm64-v8a", "android-x86", "android-x86-64",
    "freebsd-x86-64", "ios-arm64", "ios-sim-arm64", "macos-arm64",
    "linux-gcc-x64", "linux-clang-x64", "linux-gcc-x64-old-cpu",
    "linux-gcc-arm64", "linux-gcc-arm64-old-cpu", "linux-clang-avx512f-x64",
    "windows-clang-x64", "windows-mingw-x32", "windows-mingw-x64",
    "windows-mingw-ucrt-x64", "windows-arm64", "windows-x86", "windows-x86-64",
))


def package_release_artifacts(artifacts, output, required=RELEASE_PRODUCTS):
    products = {p.name for p in artifacts.glob("Waterwall-*")
                if p.is_dir() and not p.name.endswith("-diagnostics")}
    if products != required:
        raise ValueError(f"Missing products {sorted(required - products)}, unexpected {sorted(products - required)}")

    executables = []
    for product in sorted(products):
        directory = artifacts / product
        executable = directory / ("Waterwall.exe" if product.startswith("Waterwall-windows-") else "Waterwall")
        if not executable.is_file() or executable.stat().st_size == 0:
            raise ValueError(f'No final Waterwall executable in {directory}')
        executables.append(executable)

    # Leave no partial set behind if compression fails. A retry can prepare
    # the complete set from the same downloads before creating the tag.
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        staging = Path(temporary) / "archives"
        staging.mkdir()
        for executable in executables:
            if executable.name == "Waterwall":
                # The artifact download does not preserve the executable bit.
                executable.chmod(0o755)
            with ZipFile(staging / (executable.parent.name + ".zip"), "w", compression=ZIP_DEFLATED) as archive:
                archive.write(executable, arcname=executable.name)
        staging.rename(output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifacts', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    package_release_artifacts(args.artifacts, args.output)
