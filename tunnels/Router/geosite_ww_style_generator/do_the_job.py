#!/usr/bin/env python3

from pathlib import Path
import tempfile

import download_domain_list_community
import generate


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="domain-list-community-", dir=generate.OUTPUT_JSON.parent) as work:
        repo = download_domain_list_community.fetch_repo(Path(work))
        generate.write_database(repo / "data", generate.OUTPUT_JSON)
    print(f"Done: {generate.OUTPUT_JSON}")


if __name__ == "__main__":
    main()
