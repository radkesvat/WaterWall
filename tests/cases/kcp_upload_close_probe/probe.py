"""waterwall.kcp_upload_close_probe checks the full 4 MiB upload and EOF.

With a 128-segment KCP receive window, the final bytes
are still queued when the caller closes. Run via the namespace probe runner.
"""
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parents[2] / "support" / "python")))
from wwtest.fixtures.stream_close import run_probe, upload_close


if __name__ == "__main__":
    run_probe(upload_close, service_port=26697, udp_port=26694, direct_port=26696, rounds=3)
