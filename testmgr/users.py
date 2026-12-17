"""Admin-only user management."""
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

from .auth import admin_required
from .db import get_db
from . import invites

bp = Blueprint("users", __name__)


def _all_users():
    return get_db().execute("SELECT * FROM users ORDER BY created_at DESC, id DESC").fetchall()


def _all_invites():
    now = invites.utcnow()
    rows = get_db().execute("SELECT * FROM invites ORDER BY id DESC").fetchall()
    return [dict(row, status=invites.invite_status(row, now)) for row in rows]


def _render_users(**kwargs):
    kwargs.setdefault("invites", _all_invites())
    kwargs.setdefault("default_expiry_hours", invites.DEFAULT_EXPIRY_HOURS)
    return render_template("users.html", users=_all_users(), **kwargs)


@bp.route("/users")
@admin_required
def user_list():
    return _render_users()


@bp.route("/users/invites", methods=["POST"])
@admin_required
def create_invite():
    hours, error = invites.parse_expiry_hours(request.form.get("expires_hours"))
    if error:
        return _render_users(invite_error=error)
    token, token_hash = invites.new_token()
    now = invites.utcnow()
    conn = get_db()
    cursor = conn.execute(
        "INSERT INTO invites (token_hash, created_by, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token_hash, g.user["username"], invites.format_time(now), invites.expiry_from_hours(hours, now)),
    )
    conn.commit()
    invite_id = cursor.lastrowid
    current_app.logger.info("Invite created: id=%s by %s (expires_hours=%s)",
                            invite_id, g.user["username"], hours if hours else "never")
    # absolute link so the admin can send it as-is; honours the proxy scheme/host when
    # TRUST_PROXY is enabled
    link = url_for("auth.register", token=token, _external=True)
    # render directly (no redirect) so the raw token is shown exactly once and never stored
    return _render_users(new_invite={"id": invite_id, "link": link})


@bp.route("/users/invites/<int:invite_id>/revoke", methods=["POST"])
@admin_required
def revoke_invite(invite_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM invites WHERE id = ?", (invite_id,)).fetchone()
    if row is None:
        return "Invite not found", 404
    if row["used_at"]:
        flash("That invite has already been used and cannot be revoked.")
    elif row["revoked_at"]:
        flash("That invite is already revoked.")
    else:
        conn.execute(
            "UPDATE invites SET revoked_at = ?, revoked_by = ? "
            "WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL",
            (invites.format_time(invites.utcnow()), g.user["username"], invite_id),
        )
        conn.commit()
        current_app.logger.info("Invite revoked: id=%s by %s", invite_id, g.user["username"])
        flash("Invite revoked.")
    return redirect(url_for("users.user_list"))


@bp.route("/users/add", methods=["POST"])
@admin_required
def add_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    is_admin = 1 if request.form.get("is_admin") else 0
    conn = get_db()
    if not username or not password:
        error = "Username and password are required."
    elif conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
        error = "Username already taken."
    else:
        conn.execute(
            "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), is_admin),
        )
        conn.commit()
        current_app.logger.info("User added: '%s' (admin=%s) by %s", username, is_admin, g.user["username"])
        flash("User added.")
        return redirect(url_for("users.user_list"))
    return _render_users(error=error)


@bp.route("/users/<int:user_id>/toggle-admin", methods=["POST"])
@admin_required
def toggle_admin(user_id):
    if user_id == g.user["id"]:
        return redirect(url_for("users.user_list"))
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user:
        new_val = 0 if user["is_admin"] else 1
        conn.execute("UPDATE users SET is_admin = ? WHERE id = ?", (new_val, user_id))
        conn.commit()
        current_app.logger.info("Admin toggled: '%s' admin=%s by %s",
                                user["username"], new_val, g.user["username"])
        flash("Admin role updated.")
    return redirect(url_for("users.user_list"))


@bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def reset_password(user_id):
    new_password = request.form.get("new_password", "")
    if new_password:
        conn = get_db()
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), user_id),
        )
        conn.commit()
        current_app.logger.info("Password reset: user_id=%s by %s", user_id, g.user["username"])
        flash("Password reset.")
    return redirect(url_for("users.user_list"))


@bp.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    if user_id == g.user["id"]:
        return redirect(url_for("users.user_list"))
    conn = get_db()
    user = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    current_app.logger.info("User deleted: '%s' (id=%s) by %s",
                            user["username"] if user else "unknown", user_id, g.user["username"])
    flash("User deleted.")
    return redirect(url_for("users.user_list"))
