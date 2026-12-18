from datetime import datetime, timezone


def utc_now() -> str:
    """Includes the offset, because browsers read a time without one as local time."""
    return datetime.now(timezone.utc).isoformat()
