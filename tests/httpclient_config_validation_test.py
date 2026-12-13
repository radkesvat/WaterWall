#!/usr/bin/env python3
"""Check HttpClient limits and client-only stay-alive through the startup loader.
Private loopback only. CTest: waterwall.httpclient_close_drain_config.
"""
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest.fixtures.http_settings import check_limits, run_case
from wwtest.process import install_termination_handler


def main():
    client = (Path(sys.argv[1]).resolve(), "HttpClient", 29904)
    check_limits(*client)
    flag = "stay-alive"
    for value in (True, False):
        run_case(*client, f"stay-alive-{value}", {flag: value})
    for index, value in enumerate((None, "true", 1, [], {})):
        run_case(*client, f"stay-alive-invalid-{index}", {flag: value}, flag)
    run_case(*client, "stay-alive-nul-alias", {flag: False, flag + "\0suffix": True}, flag)
    print("HttpClient constructor cases passed")


if __name__ == "__main__":
    install_termination_handler()
    main()
