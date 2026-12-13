#!/usr/bin/env python3
"""Check GeoSite normalization and database replacement using local fixtures.

Exercises keyword and domain normalization and verifies that failed refreshes,
including NULs in list data, leave the previous database intact. No download is required.
Run: python3 tests/router_geosite_generator_test.py
CTest: waterwall.router_geosite_generator_unit
"""

from __future__ import annotations

import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch


sys.dont_write_bytecode = True
GENERATOR_DIR = Path(__file__).resolve().parents[1] / "tunnels/Router/geosite_ww_style_generator"
with patch.object(sys, "path", [str(GENERATOR_DIR), *sys.path]):
    import do_the_job
    import generate as generator


class GeositeGeneratorTest(unittest.TestCase):
    def generate_domains(self, source: str) -> list[dict]:
        with tempfile.TemporaryDirectory(prefix="waterwall-geosite-generator-") as directory:
            data_dir = Path(directory)
            (data_dir / "example").write_text(source, encoding="utf-8")
            raw = generator.read_raw_lists(data_dir)
            output = generator.generate_json_data(generator.resolve_lists(raw))
            return output["lists"][0]["domains"]

    def test_keyword_trailing_dot_remains_distinct(self) -> None:
        domains = self.generate_domains("keyword:GOOGLE.\nkeyword:google\n")
        self.assertEqual(
            {(rule["type"], rule["value"]) for rule in domains},
            {("plain", "google."), ("plain", "google")},
        )

    def test_punctuation_only_keyword_survives(self) -> None:
        domains = self.generate_domains("keyword:.\n")
        self.assertEqual(domains, [{"type": "plain", "value": ".", "attributes": []}])

    def test_full_and_root_domains_normalize_trailing_dot(self) -> None:
        domains = self.generate_domains("domain:EXAMPLE.COM.\nfull:HOST.EXAMPLE.COM.\n")
        self.assertEqual(
            {(rule["type"], rule["value"]) for rule in domains},
            {("domain", "example.com"), ("full", "host.example.com")},
        )

    def test_refresh_replaces_the_previous_database_only_on_success(self) -> None:
        def partial_write(output, file, **kwargs):
            file.write('{"lists":')
            raise OSError("disk full")

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            data = root / "data"
            data.mkdir()
            source = data / "example"
            database = root / "geosite_generated.json"
            previous = b'{"lists":[]}\n'
            database.write_bytes(previous)
            database.chmod(0o640)
            mode = stat.S_IMODE(database.stat().st_mode)

            with patch.object(generator, "OUTPUT_JSON", database), patch.object(
                do_the_job.download_domain_list_community, "fetch_repo", return_value=root
            ) as fetch:
                fetch.side_effect = OSError("download failed")
                with self.assertRaises(OSError):
                    do_the_job.main()
                self.assertEqual(database.read_bytes(), previous)

                fetch.side_effect = None
                with self.assertRaises(ValueError):
                    do_the_job.main()
                self.assertEqual(database.read_bytes(), previous)

                source.write_text("include:missing\n", encoding="utf-8")
                with self.assertRaises(KeyError):
                    do_the_job.main()
                self.assertEqual(database.read_bytes(), previous)

                for invalid in ("example.or\x00g", "example.org @we\x00b"):
                    source.write_text(invalid + "\n", encoding="utf-8")
                    with self.assertRaises(ValueError):
                        do_the_job.main()
                    self.assertEqual(database.read_bytes(), previous)

                source.write_text("example.org # ignored \x00\n", encoding="utf-8")
                with patch.object(json, "dump", partial_write), self.assertRaises(OSError):
                    do_the_job.main()
                self.assertEqual(database.read_bytes(), previous)
                self.assertEqual(set(root.iterdir()), {data, database})

                do_the_job.main()
                result = json.loads(database.read_text(encoding="utf-8"))
                self.assertEqual(result["lists"][0]["domains"][0]["value"], "example.org")
                self.assertEqual(stat.S_IMODE(database.stat().st_mode), mode)
                self.assertEqual(set(root.iterdir()), {data, database})


if __name__ == "__main__":
    unittest.main()
