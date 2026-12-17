"""Invite-only registration: one-time invite tokens issued by admins.

Only a SHA-256 hash of each token is stored. The raw token exists only in the
invite link shown once to the admin who created it, and is never logged.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets

TOKEN_BYTES = 32
# bounds for the optional expiry, in hours
MIN_EXPIRY_HOURS = 1
MAX_EXPIRY_HOURS = 24 * 365
DEFAULT_EXPIRY_HOURS = 72

_TIME_FMT = "%Y-%m-%d %H:%M:%S"


def utcnow():
    """Current UTC time as a naive datetime (stored like SQLite CURRENT_TIMESTAMP)."""
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def format_time(dt):
    return dt.strftime(_TIME_FMT)


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token():
    """Return (raw_token, token_hash)."""
    token = secrets.token_urlsafe(TOKEN_BYTES)
    return token, hash_token(token)


def parse_expiry_hours(raw):
    """Parse the optional expiry field. Returns (hours or None, error or None)."""
    raw = (raw or "").strip()
    if not raw:
        return None, None
    try:
        hours = int(raw)
    except ValueError:
        return None, "Expiry must be a whole number of hours."
    if hours < MIN_EXPIRY_HOURS or hours > MAX_EXPIRY_HOURS:
        return None, f"Expiry must be between {MIN_EXPIRY_HOURS} and {MAX_EXPIRY_HOURS} hours."
    return hours, None


def expiry_from_hours(hours, now=None):
    if hours is None:
        return None
    return format_time((now or utcnow()) + timedelta(hours=hours))


def find_invite(conn, token):
    """Look up an invite by raw token. Returns the row or None."""
    if not token or len(token) > 200:
        return None
    digest = hash_token(token)
    row = conn.execute("SELECT * FROM invites WHERE token_hash = ?", (digest,)).fetchone()
    if row is None:
        return None
    # constant-time check of the stored hash against the computed digest
    if not hmac.compare_digest(row["token_hash"], digest):
        return None
    return row


def invite_problem(row, now=None):
    """Return None if the invite can be used, else a user-facing reason."""
    if row is None:
        return "This invite link is not valid. Ask an administrator for a new invite."
    if row["revoked_at"]:
        return "This invite link has been revoked. Ask an administrator for a new invite."
    if row["used_at"]:
        return "This invite link has already been used. Ask an administrator for a new invite."
    if row["expires_at"] and row["expires_at"] <= format_time(now or utcnow()):
        return "This invite link has expired. Ask an administrator for a new invite."
    return None


def invite_status(row, now=None):
    if row["revoked_at"]:
        return "revoked"
    if row["used_at"]:
        return "used"
    if row["expires_at"] and row["expires_at"] <= format_time(now or utcnow()):
        return "expired"
    return "unused"


def users_exist(conn):
    return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None
