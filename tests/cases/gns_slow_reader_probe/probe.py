"""waterwall.gns_slow_reader_probe checks both paused readers and block echo.

Both senders use the 10 MiB/s rate from the GNS roundtrip test. The default
256 KiB/s would take three seconds to send the two-second probe's reply.
"""
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest.fixtures.stream_progress import run_probe


if __name__ == "__main__":
    run_probe()
