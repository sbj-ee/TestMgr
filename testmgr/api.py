"""JSON API under /api.

Auth: ``Authorization: Bearer <token>`` (CSRF not needed), or the browser session
for same-origin calls. Session-authenticated POST/PATCH/DELETE need the session CSRF
token in the ``X-CSRF-Token`` header (checked by auth.csrf_protect).

Tests are addressed by their per-project number (``/api/projects/<id>/tests/<number>``).
The global database id is returned alongside as ``id``.
"""
from datetime import datetime, timezone
from functools import wraps
import json
import os

from flask import Blueprint, current_app, g, jsonify, request, render_template

from .db import STATUS_LABELS, allocate_test_number, get_db

bp = Blueprint("api", __name__)

SPEC_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "openapi.json")

DEFAULT_LIMIT = 50
MAX_LIMIT = 200
MAX_TEXT = 10000
MAX_SHORT = 500

_STATUS_TO_DB = {"pass": 1, "fail": 0, "pending": None}
_STATUS_FROM_DB = {1: "pass", 0: "fail", None: "pending"}


class ApiError(Exception):
    def __init__(self, status, code, message, details=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details


def _error(status, code, message, details=None):
    body = {"error": {"code": code, "message": message}}
    if details:
        body["error"]["details"] = details
    resp = jsonify(body)
    resp.status_code = status
    if status == 401:
        resp.headers["WWW-Authenticate"] = 'Bearer realm="Test Repository API"'
    return resp


def api_auth(write=False):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return _error(401, "unauthorized", "Authentication required. Send an API token as 'Authorization: Bearer <token>' or sign in.")
            if write and g.api_token is not None and g.api_token["scope"] == "read":
                return _error(403, "read_only_token", "This API token is read-only.")
            return f(*args, **kwargs)
        return wrapped
    return decorator


def _json_body(allowed, required=()):
    if not request.is_json:
        raise ApiError(415, "unsupported_media_type", "Send a JSON body with Content-Type: application/json.")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError(400, "invalid_json", "Request body must be a JSON object.")
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        raise ApiError(400, "validation_error", "Unknown field(s).", {"unknown": unknown, "allowed": sorted(allowed)})
    missing = [k for k in required if k not in data]
    if missing:
        raise ApiError(400, "validation_error", "Missing required field(s).", {"missing": missing})
    return data


def _text(data, key, *, required_nonempty=False, max_len=MAX_TEXT):
    value = data[key]
    if value is None and not required_nonempty:
        return ""
    if not isinstance(value, str):
        raise ApiError(400, "validation_error", f"'{key}' must be a string.")
    value = value.strip() if max_len == MAX_SHORT or required_nonempty else value
    if required_nonempty and not value:
        raise ApiError(400, "validation_error", f"'{key}' must not be empty.")
    if len(value) > max_len:
        raise ApiError(400, "validation_error", f"'{key}' is longer than {max_len} characters.")
    return value


def _status(value):
    if not isinstance(value, str) or value.lower() not in _STATUS_TO_DB:
        raise ApiError(400, "validation_error", "'status' must be one of: pass, fail, pending.")
    return _STATUS_TO_DB[value.lower()]


def _int_arg(name, default, minimum, maximum=None):
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ApiError(400, "validation_error", f"'{name}' must be an integer.")
    if value < minimum or (maximum is not None and value > maximum):
        limit = f"between {minimum} and {maximum}" if maximum is not None else f"at least {minimum}"
        raise ApiError(400, "validation_error", f"'{name}' must be {limit}.")
    return value


def _page_args():
    return _int_arg("limit", DEFAULT_LIMIT, 1, MAX_LIMIT), _int_arg("offset", 0, 0)


def _project_json(row):
    keys = row.keys()
    data = {
        "id": row["id"],
        "name": row["name"],
        "archived": bool(row["archived"]),
        "created_at": row["created_at"],
    }
    if "test_count" in keys:
        data["test_count"] = row["test_count"]
    return data


def _test_json(row):
    return {
        "id": row["id"],
        "project_id": row["project_id"],
        "number": row["test_number"],
        "description": row["description"],
        "steps": row["steps"],
        "expected_result": row["expected_result"] or "",
        "version_tested": row["version_tested"] or "",
        "section": row["section"] or "",
        "status": _STATUS_FROM_DB.get(row["passed"], "pending"),
        "output": row["output"] or "",
        "notes": row["notes"] or "",
        "assigned_to": row["assigned_to"] or "",
        "sort_order": row["sort_order"],
        "created_by": row["created_by"] or "",
        "created_at": row["created_at"],
        "executed_by": row["executed_by"] or "",
        "executed_at": row["executed_at"],
    }


def _get_project(project_id):
    row = get_db().execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
    if row is None:
        raise ApiError(404, "not_found", "Project not found.")
    return row


def _get_test(project_id, number):
    _get_project(project_id)
    row = get_db().execute(
        "SELECT * FROM tests WHERE project_id = ? AND test_number = ?", (project_id, number)
    ).fetchone()
    if row is None:
        raise ApiError(404, "not_found", "Test not found.")
    return row


def _check_assignee(username):
    if username and not get_db().execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        raise ApiError(400, "validation_error", f"'assigned_to' user '{username}' does not exist.")
    return username


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- spec / index

def load_spec():
    """The OpenAPI document with info.version set to the running app version (VERSION file)."""
    with open(SPEC_PATH, encoding="utf-8") as f:
        spec = json.load(f)
    spec.setdefault("info", {})["version"] = current_app.config.get("APP_VERSION") or spec["info"].get("version", "")
    return spec


@bp.route("/api/openapi.json")
def openapi_spec():
    """The OpenAPI spec (public; openapi.json from the repository, with info.version from VERSION)."""
    body = json.dumps(load_spec(), indent=2, ensure_ascii=False) + "\n"
    resp = current_app.response_class(body, mimetype="application/json")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@bp.route("/api/docs")
def api_docs():
    """Self-contained interactive API docs (public). Scripts and styles are same-origin files."""
    return render_template("api_docs.html")


@bp.route("/api")
@bp.route("/api/")
def api_index():
    return jsonify({"name": "Test Repository API", "openapi": "/api/openapi.json",
                    "docs": "/api/docs", "version": current_app.config.get("APP_VERSION", "")})


# ---------------------------------------------------------------- projects

_PROJECT_SELECT = (
    "SELECT p.*, (SELECT COUNT(*) FROM tests t WHERE t.project_id = p.id) AS test_count FROM projects p "
)


@bp.route("/api/projects")
@api_auth()
def list_projects():
    limit, offset = _page_args()
    archived = request.args.get("archived", "false").lower()
    if archived not in ("true", "false", "all"):
        raise ApiError(400, "validation_error", "'archived' must be true, false or all.")
    where, params = "", []
    if archived != "all":
        where = "WHERE p.archived = ?"
        params.append(1 if archived == "true" else 0)
    conn = get_db()
    total = conn.execute(f"SELECT COUNT(*) FROM projects p {where}", params).fetchone()[0]
    rows = conn.execute(
        _PROJECT_SELECT + where + " ORDER BY p.id LIMIT ? OFFSET ?", params + [limit, offset]
    ).fetchall()
    return jsonify({"items": [_project_json(r) for r in rows], "total": total,
                    "limit": limit, "offset": offset})


@bp.route("/api/projects", methods=["POST"])
@api_auth(write=True)
def create_project():
    data = _json_body({"name"}, required=("name",))
    name = _text(data, "name", required_nonempty=True, max_len=MAX_SHORT)
    conn = get_db()
    cur = conn.execute("INSERT INTO projects (name) VALUES (?)", (name,))
    conn.commit()
    current_app.logger.info("API project created: '%s' by %s", name, g.user["username"])
    row = conn.execute(_PROJECT_SELECT + "WHERE p.id = ?", (cur.lastrowid,)).fetchone()
    resp = jsonify(_project_json(row))
    resp.status_code = 201
    resp.headers["Location"] = f"/api/projects/{cur.lastrowid}"
    return resp


@bp.route("/api/projects/<int:project_id>")
@api_auth()
def get_project(project_id):
    _get_project(project_id)
    row = get_db().execute(_PROJECT_SELECT + "WHERE p.id = ?", (project_id,)).fetchone()
    return jsonify(_project_json(row))


@bp.route("/api/projects/<int:project_id>", methods=["PATCH"])
@api_auth(write=True)
def update_project(project_id):
    _get_project(project_id)
    data = _json_body({"name", "archived"})
    if not data:
        raise ApiError(400, "validation_error", "Send at least one of: name, archived.")
    sets, params = [], []
    if "name" in data:
        sets.append("name = ?")
        params.append(_text(data, "name", required_nonempty=True, max_len=MAX_SHORT))
    if "archived" in data:
        if not isinstance(data["archived"], bool):
            raise ApiError(400, "validation_error", "'archived' must be true or false.")
        sets.append("archived = ?")
        params.append(1 if data["archived"] else 0)
    conn = get_db()
    conn.execute(f"UPDATE projects SET {', '.join(sets)} WHERE id = ?", params + [project_id])
    conn.commit()
    current_app.logger.info("API project updated: id=%s by %s", project_id, g.user["username"])
    row = conn.execute(_PROJECT_SELECT + "WHERE p.id = ?", (project_id,)).fetchone()
    return jsonify(_project_json(row))


@bp.route("/api/projects/<int:project_id>", methods=["DELETE"])
@api_auth(write=True)
def delete_project(project_id):
    from .db import remove_attachment_files
    project = _get_project(project_id)
    conn = get_db()
    remove_attachment_files("t.project_id = ?", (project_id,))
    conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
    conn.commit()
    current_app.logger.info("API project deleted: '%s' (id=%s) by %s",
                            project["name"], project_id, g.user["username"])
    return "", 204


# ---------------------------------------------------------------- tests

_TEST_FIELDS = {"description", "steps", "expected_result", "version_tested", "section",
                "status", "output", "notes", "assigned_to", "sort_order"}
_TEXT_FIELDS = {"steps": MAX_TEXT, "expected_result": MAX_TEXT, "output": MAX_TEXT,
                "notes": MAX_TEXT, "version_tested": MAX_SHORT, "section": MAX_SHORT}


def _sort_order(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ApiError(400, "validation_error", "'sort_order' must be a non-negative integer.")
    return value


def _collect_test_fields(data):
    values = {}
    if "description" in data:
        values["description"] = _text(data, "description", required_nonempty=True, max_len=MAX_SHORT)
    if "steps" in data:
        values["steps"] = _text(data, "steps", required_nonempty=True)
    for key, max_len in _TEXT_FIELDS.items():
        if key in data and key != "steps":
            values[key] = _text(data, key, max_len=max_len)
    if "assigned_to" in data:
        values["assigned_to"] = _check_assignee(_text(data, "assigned_to", max_len=MAX_SHORT))
    if "status" in data:
        values["passed"] = _status(data["status"])
    if "sort_order" in data:
        values["sort_order"] = _sort_order(data["sort_order"])
    return values


@bp.route("/api/projects/<int:project_id>/tests")
@api_auth()
def list_tests(project_id):
    _get_project(project_id)
    limit, offset = _page_args()
    where, params = "WHERE project_id = ?", [project_id]
    if "status" in request.args:
        where += " AND passed IS ?"
        params.append(_status(request.args["status"]))
    if "section" in request.args:
        where += " AND COALESCE(section, '') = ?"
        params.append(request.args["section"].strip())
    if "assigned_to" in request.args:
        where += " AND assigned_to = ?"
        params.append(request.args["assigned_to"])
    conn = get_db()
    total = conn.execute(f"SELECT COUNT(*) FROM tests {where}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT * FROM tests {where} ORDER BY sort_order, id LIMIT ? OFFSET ?", params + [limit, offset]
    ).fetchall()
    return jsonify({"items": [_test_json(r) for r in rows], "total": total,
                    "limit": limit, "offset": offset})


@bp.route("/api/projects/<int:project_id>/tests", methods=["POST"])
@api_auth(write=True)
def create_test(project_id):
    _get_project(project_id)
    data = _json_body(_TEST_FIELDS - {"sort_order"}, required=("description", "steps"))
    values = _collect_test_fields(data)
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        number = allocate_test_number(conn, project_id)
        sort_order = conn.execute(
            "SELECT COALESCE(MAX(sort_order), -1) + 1 FROM tests WHERE project_id = ?", (project_id,)
        ).fetchone()[0]
        passed = values.get("passed")
        cur = conn.execute(
            "INSERT INTO tests (project_id, description, steps, expected_result, version_tested, section, "
            "passed, output, notes, assigned_to, created_by, sort_order, test_number, executed_by, executed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (project_id, values["description"], values["steps"], values.get("expected_result", ""),
             values.get("version_tested", ""), values.get("section", ""), passed,
             values.get("output", ""), values.get("notes", ""), values.get("assigned_to", ""),
             g.user["username"], sort_order, number,
             g.user["username"] if passed is not None else "",
             _now() if passed is not None else None),
        )
        test_id = cur.lastrowid
        if passed is not None:
            conn.execute(
                "INSERT INTO test_history (test_id, old_status, new_status, changed_by) VALUES (?, ?, ?, ?)",
                (test_id, STATUS_LABELS[None], STATUS_LABELS[passed], g.user["username"]),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    current_app.logger.info("API test created: #%s in project %s by %s", number, project_id, g.user["username"])
    row = conn.execute("SELECT * FROM tests WHERE id = ?", (test_id,)).fetchone()
    resp = jsonify(_test_json(row))
    resp.status_code = 201
    resp.headers["Location"] = f"/api/projects/{project_id}/tests/{number}"
    return resp


@bp.route("/api/projects/<int:project_id>/tests/<int:number>")
@api_auth()
def get_test(project_id, number):
    return jsonify(_test_json(_get_test(project_id, number)))


def _apply_status_change(conn, test, new_passed):
    """Record history and executed_by/executed_at when the status changes (as the UI does)."""
    if new_passed == test["passed"]:
        return {}
    conn.execute(
        "INSERT INTO test_history (test_id, old_status, new_status, changed_by) VALUES (?, ?, ?, ?)",
        (test["id"], STATUS_LABELS[test["passed"]], STATUS_LABELS[new_passed], g.user["username"]),
    )
    return {"passed": new_passed, "executed_by": g.user["username"], "executed_at": _now()}


@bp.route("/api/projects/<int:project_id>/tests/<int:number>", methods=["PATCH"])
@api_auth(write=True)
def update_test(project_id, number):
    test = _get_test(project_id, number)
    data = _json_body(_TEST_FIELDS)
    if not data:
        raise ApiError(400, "validation_error", "Send at least one field to update.")
    values = _collect_test_fields(data)
    conn = get_db()
    if "passed" in values:
        values.update(_apply_status_change(conn, test, values["passed"]))
        if "passed" not in values:
            values.pop("passed", None)
    if values:
        sets = ", ".join(f"{k} = ?" for k in values)  # keys come from the whitelist above
        conn.execute(f"UPDATE tests SET {sets} WHERE id = ?", list(values.values()) + [test["id"]])
    conn.commit()
    current_app.logger.info("API test updated: #%s in project %s by %s", number, project_id, g.user["username"])
    row = conn.execute("SELECT * FROM tests WHERE id = ?", (test["id"],)).fetchone()
    return jsonify(_test_json(row))


@bp.route("/api/projects/<int:project_id>/tests/<int:number>/status", methods=["PUT", "PATCH", "POST"])
@api_auth(write=True)
def update_test_status(project_id, number):
    test = _get_test(project_id, number)
    data = _json_body({"status"}, required=("status",))
    new_passed = _status(data["status"])
    conn = get_db()
    changes = _apply_status_change(conn, test, new_passed)
    if changes:
        conn.execute(
            "UPDATE tests SET passed = ?, executed_by = ?, executed_at = ? WHERE id = ?",
            (changes["passed"], changes["executed_by"], changes["executed_at"], test["id"]),
        )
    conn.commit()
    current_app.logger.info("API test status: #%s in project %s -> %s by %s",
                            number, project_id, _STATUS_FROM_DB[new_passed], g.user["username"])
    row = conn.execute("SELECT * FROM tests WHERE id = ?", (test["id"],)).fetchone()
    return jsonify(_test_json(row))


@bp.route("/api/projects/<int:project_id>/tests/<int:number>", methods=["DELETE"])
@api_auth(write=True)
def delete_test(project_id, number):
    from .db import remove_attachment_files
    test = _get_test(project_id, number)
    conn = get_db()
    remove_attachment_files("t.id = ?", (test["id"],))
    conn.execute("DELETE FROM tests WHERE id = ?", (test["id"],))
    conn.commit()
    current_app.logger.info("API test deleted: #%s in project %s by %s", number, project_id, g.user["username"])
    return "", 204


def register_error_handlers(app):
    @app.errorhandler(ApiError)
    def _handle_api_error(err):
        return _error(err.status, err.code, err.message, err.details)

    def _api_request():
        return request.path == "/api" or request.path.startswith("/api/")

    @app.errorhandler(404)
    def _handle_404(err):
        if _api_request():
            return _error(404, "not_found", "No such API endpoint.")
        return err

    @app.errorhandler(405)
    def _handle_405(err):
        if _api_request():
            resp = _error(405, "method_not_allowed", "Method not allowed for this endpoint.")
            if getattr(err, "valid_methods", None):
                resp.headers["Allow"] = ", ".join(err.valid_methods)
            return resp
        return err

    @app.errorhandler(413)
    def _handle_413(err):
        if _api_request():
            return _error(413, "payload_too_large", "Request body too large.")
        return err
