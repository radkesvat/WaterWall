"""Private standard-library test helpers for WaterWall."""

# Check before any fixture setup, including for probes copied into a run directory.
if not __debug__:
    raise RuntimeError("WaterWall tests require Python assertions enabled. Unset PYTHONOPTIMIZE and omit -O.")


def require(condition, message=None):
    """Evaluate required operations, such as child waits, outside Python assert statements."""
    if not condition:
        if message is None:
            raise AssertionError
        raise AssertionError(message)
