#!/usr/bin/env python3
"""Check HttpServer limits and embedded-NUL aliases through the startup loader.
Private loopback only. CTest: waterwall.httpserver_close_drain_config.
"""
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))
from wwtest.fixtures.http_settings import check_limits
from wwtest.process import install_termination_handler


if __name__ == "__main__":
    install_termination_handler()
    check_limits(Path(sys.argv[1]).resolve(), "HttpServer", 29903)
    print("HttpServer constructor cases passed")
