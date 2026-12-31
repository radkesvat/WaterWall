"""waterwall.quic_slow_reader_probe checks both paused readers and block echo.

The namespace probe runner supplies the repository's local TLS identity.
The client verifies tls.integration.test against that certificate.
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
