"""Per-user API tokens: creation, lookup and revocation.

Tokens look like ``tm_<43 url-safe chars>``. Only a SHA-256 hash is stored; the raw
token is shown once, right after it is created, and is never logged.
Scope is ``full`` (read and write) or ``read`` (GET/HEAD only).
"""
from datetime import datetime, timezone
import hashlib
import hmac
import secrets

TOKEN_PREFIX = "tm_"
SCOPES = ("full", "read")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_token(conn, user_id, name, scope="full"):
    """Insert a token for user_id. Returns (raw_token, row_id). Caller commits."""
    if scope not in SCOPES:
        raise ValueError("invalid scope")
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    cur = conn.execute(
        "INSERT INTO api_tokens (user_id, name, token_hash, prefix, scope, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, name, hash_token(raw), raw[: len(TOKEN_PREFIX) + 6], scope, _now()),
    )
    return raw, cur.lastrowid


def lookup_token(conn, raw):
    """Return the active token row joined with its user, or None."""
    if not raw or not raw.startswith(TOKEN_PREFIX) or len(raw) > 200:
        return None
    digest = hash_token(raw)
    row = conn.execute(
        "SELECT t.id AS token_id, t.scope, t.token_hash, t.revoked_at, u.* "
        "FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?",
        (digest,),
    ).fetchone()
    if row is None or row["revoked_at"]:
        return None
    if not hmac.compare_digest(row["token_hash"], digest):
        return None
    return row


def bearer_from_request(request):
    """Return the bearer credential, '' if the header is present but malformed, or None."""
    header = request.headers.get("Authorization")
    if header is None:
        return None
    parts = header.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
        return parts[1].strip()
    return ""


def revoke_token(conn, token_id, revoked_by, owner_id=None):
    """Revoke a token. If owner_id is given, only that user's token can be revoked.

    Returns True if the token exists (revoked now or already), False if not found.
    """
    sql = "SELECT id, revoked_at FROM api_tokens WHERE id = ?"
    params = [token_id]
    if owner_id is not None:
        sql += " AND user_id = ?"
        params.append(owner_id)
    row = conn.execute(sql, params).fetchone()
    if row is None:
        return False
    if not row["revoked_at"]:
        conn.execute(
            "UPDATE api_tokens SET revoked_at = ?, revoked_by = ? WHERE id = ?",
            (_now(), revoked_by, token_id),
        )
    return True
