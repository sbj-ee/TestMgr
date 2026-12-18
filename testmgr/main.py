"""Top-level pages: project index, dashboard and global search."""
from flask import Blueprint, current_app, render_template, request, send_from_directory

from .auth import login_required
from .db import get_db

bp = Blueprint("main", __name__)

# per-project counts, shared by the index and dashboard
_PROJECT_STATS_SQL = (
    "SELECT p.*, "
    "COUNT(t.id) AS test_count, "
    "COALESCE(SUM(t.passed = 1), 0) AS pass_count, "
    "COALESCE(SUM(t.passed = 0), 0) AS fail_count, "
    "COALESCE(SUM(t.id IS NOT NULL AND t.passed IS NULL), 0) AS pending_count "
    "FROM projects p LEFT JOIN tests t ON t.project_id = p.id "
    "WHERE p.archived = ? GROUP BY p.id "
)


@bp.route("/favicon.ico")
def favicon():
    """Serve the favicon at the root path browsers request by default (public)."""
    response = send_from_directory(
        current_app.static_folder, "favicon.ico", mimetype="image/vnd.microsoft.icon"
    )
    response.headers["Cache-Control"] = "public, max-age=86400"
    return response


@bp.route("/")
@login_required
def index():
    conn = get_db()
    order = "ORDER BY p.created_at DESC, p.id DESC"
    projects = conn.execute(_PROJECT_STATS_SQL + order, (0,)).fetchall()
    archived_count = conn.execute(
        "SELECT COUNT(*) FROM projects WHERE archived = 1"
    ).fetchone()[0]
    return render_template("index.html", projects=projects, archived_projects=[],
                           archived_count=archived_count, show_archived=False)


@bp.route("/archived")
@login_required
def archived():
    """Archived projects, on their own page linked from the home page."""
    conn = get_db()
    archived_projects = conn.execute(
        _PROJECT_STATS_SQL + "ORDER BY p.created_at DESC, p.id DESC", (1,)
    ).fetchall()
    return render_template("index.html", projects=[], archived_projects=archived_projects,
                           archived_count=len(archived_projects), show_archived=True)


@bp.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()
    project_stats = conn.execute(_PROJECT_STATS_SQL + "ORDER BY p.name", (0,)).fetchall()
    total_projects = len(project_stats)
    total_tests = sum(p["test_count"] for p in project_stats)
    total_pass = sum(p["pass_count"] for p in project_stats)
    total_fail = sum(p["fail_count"] for p in project_stats)
    total_pending = total_tests - total_pass - total_fail
    pass_rate = round(total_pass / total_tests * 100, 1) if total_tests > 0 else 0

    recent = conn.execute(
        "SELECT h.*, t.description AS test_desc, p.name AS project_name, p.id AS project_id "
        "FROM test_history h "
        "JOIN tests t ON h.test_id = t.id "
        "JOIN projects p ON t.project_id = p.id "
        "ORDER BY h.changed_at DESC, h.id DESC LIMIT 10"
    ).fetchall()

    return render_template("dashboard.html",
        total_projects=total_projects, total_tests=total_tests,
        total_pass=total_pass, total_fail=total_fail, total_pending=total_pending,
        pass_rate=pass_rate, project_stats=project_stats, recent=recent)


@bp.route("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    results = []
    if q:
        like = f"%{q}%"
        results = get_db().execute(
            "SELECT t.*, p.name AS project_name FROM tests t "
            "JOIN projects p ON t.project_id = p.id "
            "WHERE t.description LIKE ? OR t.steps LIKE ? OR t.output LIKE ? OR t.notes LIKE ? "
            "OR t.expected_result LIKE ? OR t.section LIKE ? OR t.version_tested LIKE ? "
            "ORDER BY p.name, t.sort_order",
            (like, like, like, like, like, like, like),
        ).fetchall()
    return render_template("search.html", q=q, results=results)
