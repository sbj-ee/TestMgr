"""API token management pages: users manage their own tokens, admins can revoke any."""
from flask import (
    Blueprint, current_app, flash, g, redirect, render_template, request, url_for,
)

from .auth import login_required
from .db import get_db
from . import apitokens

bp = Blueprint("tokens", __name__)

MAX_NAME = 100


def _own_tokens():
    return get_db().execute(
        "SELECT * FROM api_tokens WHERE user_id = ? ORDER BY id DESC", (g.user["id"],)
    ).fetchall()


def _all_tokens():
    if not g.user["is_admin"]:
        return []
    return get_db().execute(
        "SELECT t.*, u.username FROM api_tokens t JOIN users u ON u.id = t.user_id "
        "ORDER BY t.id DESC"
    ).fetchall()


def _render(**kwargs):
    return render_template("tokens.html", tokens=_own_tokens(), all_tokens=_all_tokens(), **kwargs)


@bp.route("/tokens")
@login_required
def token_page():
    return _render()


@bp.route("/tokens", methods=["POST"])
@login_required
def create_token():
    name = request.form.get("name", "").strip()
    scope = request.form.get("scope", "full")
    if not name or len(name) > MAX_NAME:
        return _render(error=f"Token name is required (up to {MAX_NAME} characters).")
    if scope not in apitokens.SCOPES:
        return _render(error="Scope must be 'full' or 'read'.")
    conn = get_db()
    raw, token_id = apitokens.create_token(conn, g.user["id"], name, scope)
    conn.commit()
    current_app.logger.info("API token created: id=%s scope=%s by %s", token_id, scope, g.user["username"])
    # shown once; only the hash is stored
    return _render(new_token=raw, new_token_name=name)


@bp.route("/tokens/<int:token_id>/revoke", methods=["POST"])
@login_required
def revoke_token(token_id):
    conn = get_db()
    owner = None if g.user["is_admin"] else g.user["id"]
    if not apitokens.revoke_token(conn, token_id, g.user["username"], owner_id=owner):
        return "Token not found", 404
    conn.commit()
    current_app.logger.info("API token revoked: id=%s by %s", token_id, g.user["username"])
    flash("API token revoked.")
    return redirect(url_for("tokens.token_page"))
