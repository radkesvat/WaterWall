"""Constructor checkpoints for a configured, private WaterWall run directory."""
import signal
import time

from . import require
from .config import STARTED_MARKER
from .process import Process


def check_startup(command, root, name, *, timeout, shutdown_timeout, error=None):
    """Verify acceptance through the worker-start checkpoint or rejection before it.

    The checkpoint precedes socket-manager startup. Transport tests own readiness.
    For a refusal, supply a diagnostic substring or a tuple of alternatives.
    Require that cause and status 1. Only native lifecycle checks prove rollback.
    """
    log = root / "stdout.log"
    with Process(command, cwd=root, log_path=log, cleanup_signal=signal.SIGTERM) as process:
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{name}: no startup verdict within {timeout}s")
            if STARTED_MARKER in log.read_text(errors="replace"):
                require(error is None, f"{name}: invalid configuration reached worker startup")
                process.check_running(f"{name}: early exit at worker startup")
                process.send_signal(signal.SIGTERM)
                status = process.wait(timeout=shutdown_timeout)
                require(status == 128 + signal.SIGTERM, f"{name}: unexpected shutdown status {status}")
                return log.read_text(errors="replace")
            time.sleep(0.01)

        # A short-lived child can write the checkpoint and exit between polls.
        output = log.read_text(errors="replace")
        status = process.returncode
        require(error is not None, f"{name}: early exit {status} before requested shutdown")
        require(STARTED_MARKER not in output, f"{name}: invalid configuration reached worker startup")
        require(status == 1, f"{name}: expected startup refusal with status 1, got {status}")
        reasons = (error,) if isinstance(error, str) else error
        require(any(reason in output for reason in reasons), f"{name}: missing diagnostic {error!r}")
        return output
