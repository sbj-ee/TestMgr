"""Authentication: login/register/logout, CSRF protection and access decorators."""
from functools import wraps
import hmac
import sqlite3
import secrets

from flask import (
    Blueprint, current_app, g, redirect, render_template, request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db
from . import apitokens
from . import invites

bp = Blueprint("auth", __name__)


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        if not g.user["is_admin"]:
            return "Access denied", 403
        return f(*args, **kwargs)
    return decorated


def csrf_token():
    """Return the per-session CSRF token, creating it if needed."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def csrf_protect():
    if not current_app.config.get("CSRF_ENABLED", True):
        return None
    # API calls authenticated with a Bearer token carry no ambient cookie credentials,
    # so they are not vulnerable to CSRF. A request that sends Authorization is never
    # authenticated by the session (see load_user), so exempting it is safe.
    if request.path.startswith("/api/") and apitokens.bearer_from_request(request) is not None:
        return None
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    expected = session.get("csrf_token")
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        current_app.logger.warning("CSRF check failed: %s %s from %s",
                                   request.method, request.path, request.remote_addr)
        if request.path.startswith("/api/"):
            from flask import jsonify
            return jsonify({"error": {
                "code": "csrf_failed",
                "message": "Session-authenticated API writes need the CSRF token in the X-CSRF-Token header.",
            }}), 400
        return "Invalid or missing CSRF token. Reload the page and try again.", 400
    return None


def load_user():
    g.user = None
    g.api_token = None
    g.auth_via = None
    bearer = apitokens.bearer_from_request(request)
    if bearer is not None:
        # an Authorization header selects token auth; never fall back to the session
        row = apitokens.lookup_token(get_db(), bearer) if bearer else None
        if row is not None:
            g.api_token = row
            g.auth_via = "token"
            g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
            get_db().execute(
                "UPDATE api_tokens SET last_used_at = ? WHERE id = ?",
                (apitokens._now(), row["token_id"]),
            )
            get_db().commit()
        return
    if "user_id" in session:
        g.user = get_db().execute(
            "SELECT * FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
        if g.user is None:
            # user was deleted while logged in; drop the stale session
            session.clear()
    if g.user is not None:
        g.auth_via = "session"


NO_INVITE_MESSAGE = (
    "Registration is by invitation only. Ask an administrator for an invite link."
)


def _request_token():
    """Invite token from the form (POST) or the query string."""
    if request.method == "POST":
        token = request.form.get("token", "")
        if token:
            return token.strip()
    return request.args.get("token", "").strip()


@bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            current_app.logger.info("Login successful: %s", username)
            return redirect(url_for("main.index"))
        current_app.logger.warning("Login failed: %s", username)
        error = "Invalid username or password."
    conn = get_db()
    token = request.args.get("token", "").strip()
    # show the Register link only for first-run setup, or when a usable invite is present
    show_register = not invites.users_exist(conn)
    if not show_register and token:
        show_register = invites.invite_problem(invites.find_invite(conn, token)) is None
    return render_template("login.html", error=error, show_register=show_register,
                           invite_token=token if show_register else "")


def _invite_rejected(message, token=""):
    return render_template("register.html", invite_error=message, token=token), 403


@bp.route("/register", methods=["GET", "POST"])
def register():
    conn = get_db()
    token = _request_token()
    bootstrap = not invites.users_exist(conn)
    invite = None
    if not bootstrap:
        if not token:
            return _invite_rejected(NO_INVITE_MESSAGE)
        invite = invites.find_invite(conn, token)
        problem = invites.invite_problem(invite)
        if problem:
            return _invite_rejected(problem)

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if not username or not password:
            error = "Username and password are required."
        elif password != confirm_password:
            error = "Passwords do not match."
        else:
            password_hash = generate_password_hash(password)
            try:
                # one write transaction covers the re-check, the user insert and
                # marking the invite used, so an invite cannot be used twice
                conn.execute("BEGIN IMMEDIATE")
                if conn.execute(
                    "SELECT id FROM users WHERE username = ?", (username,)
                ).fetchone():
                    conn.rollback()
                    error = "Username already taken."
                else:
                    user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                    invite_id = None
                    if user_count > 0:
                        # re-check under the write lock: the invite may have been
                        # used, revoked or expired since the check above
                        invite = invites.find_invite(conn, token) if token else None
                        problem = invites.invite_problem(invite)
                        if problem:
                            conn.rollback()
                            return _invite_rejected(
                                problem if token else NO_INVITE_MESSAGE
                            )
                        invite_id = invite["id"]
                    # first user becomes admin
                    is_admin = 1 if user_count == 0 else 0
                    cursor = conn.execute(
                        "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)",
                        (username, password_hash, is_admin),
                    )
                    user_id = cursor.lastrowid
                    if invite_id is not None:
                        updated = conn.execute(
                            "UPDATE invites SET used_at = ?, used_by = ? "
                            "WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL",
                            (invites.format_time(invites.utcnow()), username, invite_id),
                        ).rowcount
                        if updated != 1:
                            conn.rollback()
                            return _invite_rejected(invites.invite_problem(
                                invites.find_invite(conn, token)))
                    conn.commit()
            except sqlite3.Error:
                conn.rollback()
                raise
            if error is None:
                session["user_id"] = user_id
                if invite_id is not None:
                    current_app.logger.info("User registered: %s (admin=%s, invite id=%s)",
                                            username, is_admin, invite_id)
                else:
                    current_app.logger.info("User registered: %s (admin=%s)", username, is_admin)
                return redirect(url_for("main.index"))
    return render_template(
        "register.html", error=error, token="" if bootstrap else token,
        bootstrap=bootstrap,
    )


@bp.route("/logout", methods=["POST"])
def logout():
    """Log out. POST only (with CSRF token) so a cross-site GET cannot log users out."""
    username = g.user["username"] if g.user else "unknown"
    session.clear()
    current_app.logger.info("Logout: %s", username)
    return redirect(url_for("auth.login"))
