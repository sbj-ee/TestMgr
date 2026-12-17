"""Display of stored timestamps in a configurable time zone.

All timestamps in the database are UTC (SQLite CURRENT_TIMESTAMP and the app's
own UTC writes). Pages show them converted to DISPLAY_TIMEZONE (default
America/Chicago) with the zone abbreviation, e.g. "2026-12-17 08:30 CST".
"""
from datetime import datetime, timezone
import os

try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:  # pragma: no cover - Python < 3.9
    ZoneInfo = None
    ZoneInfoNotFoundError = Exception

DEFAULT_TIMEZONE = "America/Chicago"

_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S")


def display_timezone():
    """Return (tzinfo, label_if_fixed). Falls back to UTC if the name is unknown."""
    name = os.environ.get("DISPLAY_TIMEZONE", "").strip() or DEFAULT_TIMEZONE
    if ZoneInfo is None:
        return timezone.utc, "UTC"
    try:
        return ZoneInfo(name), None
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc, "UTC"


def localtime(value):
    """Format a stored UTC timestamp for display, with its time zone label."""
    if value is None or value == "":
        return ""
    text = str(value).strip()
    parsed = None
    for fmt in _FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
            break
        except ValueError:
            continue
    if parsed is None:
        return text
    tz, _ = display_timezone()
    local = parsed.replace(tzinfo=timezone.utc).astimezone(tz)
    label = local.tzname() or "UTC"
    return local.strftime("%Y-%m-%d %H:%M ") + label


def timezone_label():
    tz, _ = display_timezone()
    return datetime.now(timezone.utc).astimezone(tz).tzname() or "UTC"
