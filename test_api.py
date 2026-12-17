"""Tests for 1.3.0: JSON API, API tokens, per-project test numbers and concurrent migrations."""
import multiprocessing
import os
import re
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import app as flask_app
from testmgr.db import SCHEMA_VERSION, init_db
from test_app import create_project, create_test_case, register_invited  # noqa: F401
from test_app import test_app, client, auth_client  # noqa: F401

REPO = os.path.dirname(os.path.abspath(__file__))


def make_token(app, username="admin", scope="full", name="t"):
    from testmgr import apitokens
    conn = sqlite3.connect(app.config["DATABASE"])
    uid = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()[0]
    raw, tid = apitokens.create_token(conn, uid, name, scope)
    conn.commit()
    conn.close()
    return raw, tid


def bearer(raw):
    return {"Authorization": f"Bearer {raw}"}


def q(app, sql, params=()):
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return rows


class Api:
    def __init__(self, client, raw):
        self.c = client
        self.h = bearer(raw)

    def get(self, url):
        return self.c.get(url, headers=self.h)

    def post(self, url, body=None):
        return self.c.post(url, json=body if body is not None else {}, headers=self.h)

    def patch(self, url, body):
        return self.c.patch(url, json=body, headers=self.h)

    def put(self, url, body):
        return self.c.put(url, json=body, headers=self.h)

    def delete(self, url):
        return self.c.delete(url, headers=self.h)


@pytest.fixture
def api(auth_client, test_app):
    raw, _ = make_token(test_app)
    return Api(auth_client, raw)


def new_project(api, name="P"):
    r = api.post("/api/projects", {"name": name})
    assert r.status_code == 201, r.get_json()
    return r.get_json()["id"]


def new_test(api, pid, title="T", **kw):
    body = {"description": title, "steps": "do it"}
    body.update(kw)
    r = api.post(f"/api/projects/{pid}/tests", body)
    assert r.status_code == 201, r.get_json()
    return r.get_json()


def err_code(resp):
    data = resp.get_json()
    assert set(data) == {"error"}, data
    return data["error"]["code"]


# ---------------------------------------------------------------- projects

class TestApiProjects:
    def test_create_get_list(self, api):
        r = api.post("/api/projects", {"name": "Alpha"})
        assert r.status_code == 201
        p = r.get_json()
        assert p["name"] == "Alpha" and p["archived"] is False and p["test_count"] == 0
        assert r.headers["Location"] == f"/api/projects/{p['id']}"
        assert api.get(f"/api/projects/{p['id']}").get_json() == p
        lst = api.get("/api/projects").get_json()
        assert lst["total"] == 1 and lst["items"][0]["id"] == p["id"]
        assert lst["limit"] == 50 and lst["offset"] == 0

    def test_update_archive_and_filter(self, api):
        pid = new_project(api, "Old")
        r = api.patch(f"/api/projects/{pid}", {"name": "New", "archived": True})
        assert r.status_code == 200
        assert r.get_json()["name"] == "New" and r.get_json()["archived"] is True
        assert api.get("/api/projects").get_json()["total"] == 0
        assert api.get("/api/projects?archived=true").get_json()["total"] == 1
        assert api.get("/api/projects?archived=all").get_json()["total"] == 1
        assert api.patch(f"/api/projects/{pid}", {"archived": False}).get_json()["archived"] is False

    def test_delete(self, api, test_app):
        pid = new_project(api)
        new_test(api, pid)
        assert api.delete(f"/api/projects/{pid}").status_code == 204
        assert api.get(f"/api/projects/{pid}").status_code == 404
        assert q(test_app, "SELECT COUNT(*) AS n FROM tests")[0]["n"] == 0

    def test_pagination(self, api):
        for i in range(5):
            new_project(api, f"P{i}")
        page = api.get("/api/projects?limit=2&offset=2").get_json()
        assert page["total"] == 5 and len(page["items"]) == 2
        assert [p["name"] for p in page["items"]] == ["P2", "P3"]
        assert page["limit"] == 2 and page["offset"] == 2

    @pytest.mark.parametrize("qs", ["limit=0", "limit=201", "limit=abc", "offset=-1", "archived=maybe"])
    def test_bad_query(self, api, qs):
        r = api.get("/api/projects?" + qs)
        assert r.status_code == 400 and err_code(r) == "validation_error"

    def test_validation(self, api):
        assert api.post("/api/projects", {}).status_code == 400
        assert api.post("/api/projects", {"name": "  "}).status_code == 400
        assert api.post("/api/projects", {"name": 5}).status_code == 400
        r = api.post("/api/projects", {"name": "x", "bogus": 1})
        assert r.status_code == 400 and r.get_json()["error"]["details"]["unknown"] == ["bogus"]
        r = api.c.post("/api/projects", data="name=x", headers=api.h)
        assert r.status_code == 415 and err_code(r) == "unsupported_media_type"
        r = api.c.post("/api/projects", data="{bad", content_type="application/json", headers=api.h)
        assert r.status_code == 400
        pid = new_project(api)
        assert api.patch(f"/api/projects/{pid}", {}).status_code == 400
        assert api.patch(f"/api/projects/{pid}", {"archived": "yes"}).status_code == 400

    def test_not_found_and_method(self, api):
        r = api.get("/api/projects/999")
        assert r.status_code == 404 and err_code(r) == "not_found"
        r = api.get("/api/nope")
        assert r.status_code == 404 and r.is_json
        r = api.delete("/api/projects")
        assert r.status_code == 405 and err_code(r) == "method_not_allowed"


# ---------------------------------------------------------------- tests

class TestApiTests:
    def test_create_fields_and_get_by_number(self, api):
        pid = new_project(api)
        t = new_test(api, pid, "Boot", steps="power on", expected_result="LED on",
                     version_tested="1.2", section="Power", notes="n", output="o")
        assert t["number"] == 1 and t["project_id"] == pid
        assert t["expected_result"] == "LED on" and t["version_tested"] == "1.2"
        assert t["section"] == "Power" and t["status"] == "pending"
        assert t["notes"] == "n" and t["output"] == "o" and t["created_by"] == "admin"
        g = api.get(f"/api/projects/{pid}/tests/1")
        assert g.status_code == 200 and g.get_json() == t

    def test_numbers_are_per_project(self, api):
        a, b = new_project(api, "A"), new_project(api, "B")
        assert [new_test(api, a)["number"] for _ in range(3)] == [1, 2, 3]
        assert [new_test(api, b)["number"] for _ in range(2)] == [1, 2]

    def test_deleted_numbers_not_reused(self, api):
        pid = new_project(api)
        for _ in range(3):
            new_test(api, pid)
        assert api.delete(f"/api/projects/{pid}/tests/3").status_code == 204
        assert api.get(f"/api/projects/{pid}/tests/3").status_code == 404
        assert new_test(api, pid)["number"] == 4
        assert api.delete(f"/api/projects/{pid}/tests/2").status_code == 204
        assert new_test(api, pid)["number"] == 5

    def test_list_order_filters_pagination(self, api):
        pid = new_project(api)
        new_test(api, pid, "one", section="S1", status="pass")
        new_test(api, pid, "two", section="S2")
        new_test(api, pid, "three", section="S1", status="fail", assigned_to="admin")
        lst = api.get(f"/api/projects/{pid}/tests").get_json()
        assert [t["description"] for t in lst["items"]] == ["one", "two", "three"]
        assert lst["total"] == 3
        assert [t["number"] for t in api.get(f"/api/projects/{pid}/tests?section=S1").get_json()["items"]] == [1, 3]
        assert [t["number"] for t in api.get(f"/api/projects/{pid}/tests?status=pending").get_json()["items"]] == [2]
        assert [t["number"] for t in api.get(f"/api/projects/{pid}/tests?status=pass").get_json()["items"]] == [1]
        assert [t["number"] for t in api.get(f"/api/projects/{pid}/tests?assigned_to=admin").get_json()["items"]] == [3]
        page = api.get(f"/api/projects/{pid}/tests?limit=1&offset=1").get_json()
        assert [t["description"] for t in page["items"]] == ["two"] and page["total"] == 3
        assert api.get(f"/api/projects/{pid}/tests?status=maybe").status_code == 400
        assert api.get("/api/projects/999/tests").status_code == 404

    def test_patch(self, api):
        pid = new_project(api)
        new_test(api, pid)
        r = api.patch(f"/api/projects/{pid}/tests/1", {
            "description": "renamed", "section": "Sec", "expected_result": "ok",
            "version_tested": "2.0", "assigned_to": "admin", "sort_order": 7})
        assert r.status_code == 200
        t = r.get_json()
        assert t["description"] == "renamed" and t["section"] == "Sec" and t["expected_result"] == "ok"
        assert t["version_tested"] == "2.0" and t["assigned_to"] == "admin" and t["sort_order"] == 7
        assert t["number"] == 1
        assert api.patch(f"/api/projects/{pid}/tests/1", {"assigned_to": ""}).get_json()["assigned_to"] == ""

    def test_patch_validation(self, api):
        pid = new_project(api)
        new_test(api, pid)
        url = f"/api/projects/{pid}/tests/1"
        assert api.patch(url, {}).status_code == 400
        assert api.patch(url, {"number": 9}).status_code == 400
        assert api.patch(url, {"description": ""}).status_code == 400
        assert api.patch(url, {"steps": 3}).status_code == 400
        assert api.patch(url, {"assigned_to": "ghost"}).status_code == 400
        assert api.patch(url, {"sort_order": -1}).status_code == 400
        assert api.patch(url, {"sort_order": True}).status_code == 400
        assert api.patch(url, {"status": "broken"}).status_code == 400
        assert api.patch(url, {"notes": "x" * 10001}).status_code == 400
        assert api.post(f"/api/projects/{pid}/tests", {"description": "a"}).status_code == 400
        assert api.post(f"/api/projects/{pid}/tests", {"description": "a", "steps": "b", "sort_order": 1}).status_code == 400
        assert api.patch(f"/api/projects/{pid}/tests/42", {"notes": "x"}).status_code == 404

    def test_wrong_project_number_is_404(self, api):
        a, b = new_project(api, "A"), new_project(api, "B")
        new_test(api, a)
        assert api.get(f"/api/projects/{b}/tests/1").status_code == 404


class TestApiStatus:
    def test_status_endpoint_records_history(self, api, test_app):
        pid = new_project(api)
        t = new_test(api, pid)
        for method in ("put", "patch", "post"):
            r = getattr(api, method)(f"/api/projects/{pid}/tests/1/status", {"status": "pending"})
            assert r.status_code == 200
        r = api.put(f"/api/projects/{pid}/tests/1/status", {"status": "pass"})
        t = r.get_json()
        assert t["status"] == "pass" and t["executed_by"] == "admin" and t["executed_at"]
        api.patch(f"/api/projects/{pid}/tests/1/status", {"status": "fail"})
        api.post(f"/api/projects/{pid}/tests/1/status", {"status": "pending"})
        hist = q(test_app, "SELECT old_status, new_status FROM test_history WHERE test_id = ? ORDER BY id", (t["id"],))
        assert [(h["old_status"], h["new_status"]) for h in hist] == [
            ("Pending", "Pass"), ("Pass", "Fail"), ("Fail", "Pending")]

    def test_status_validation(self, api):
        pid = new_project(api)
        new_test(api, pid)
        url = f"/api/projects/{pid}/tests/1/status"
        assert api.put(url, {}).status_code == 400
        assert api.put(url, {"status": "maybe"}).status_code == 400
        assert api.put(url, {"status": 1}).status_code == 400
        assert api.put(f"/api/projects/{pid}/tests/9/status", {"status": "pass"}).status_code == 404

    def test_patch_status_and_create_with_status(self, api, test_app):
        pid = new_project(api)
        t = new_test(api, pid, status="fail")
        assert t["status"] == "fail" and t["executed_by"] == "admin"
        r = api.patch(f"/api/projects/{pid}/tests/1", {"status": "pass", "notes": "fixed"})
        assert r.get_json()["status"] == "pass" and r.get_json()["notes"] == "fixed"
        hist = q(test_app, "SELECT new_status FROM test_history WHERE test_id = ? ORDER BY id", (t["id"],))
        assert [h["new_status"] for h in hist] == ["Fail", "Pass"]


# ---------------------------------------------------------------- auth

class TestApiAuth:
    def test_no_credentials(self, client):
        r = client.get("/api/projects")
        assert r.status_code == 401 and err_code(r) == "unauthorized"
        assert r.headers["WWW-Authenticate"].startswith("Bearer")
        assert client.post("/api/projects", json={"name": "x"}).status_code == 401

    @pytest.mark.parametrize("header", ["Bearer nope", "Bearer", "Basic abc", "Bearer tm_wrong"])
    def test_bad_token(self, auth_client, header):
        r = auth_client.get("/api/projects", headers={"Authorization": header})
        # a bad Authorization header never falls back to the logged-in session
        assert r.status_code == 401 and err_code(r) == "unauthorized"

    def test_revoked_token(self, auth_client, test_app):
        raw, tid = make_token(test_app)
        assert auth_client.get("/api/projects", headers=bearer(raw)).status_code == 200
        assert auth_client.post(f"/tokens/{tid}/revoke").status_code == 302
        assert auth_client.get("/api/projects", headers=bearer(raw)).status_code == 401

    def test_deleted_user_token(self, auth_client, test_app):
        register_invited(auth_client, "user2")
        raw, _ = make_token(test_app, "user2")
        conn = sqlite3.connect(test_app.config["DATABASE"])
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("DELETE FROM users WHERE username = 'user2'")
        conn.commit()
        conn.close()
        assert auth_client.get("/api/projects", headers=bearer(raw)).status_code == 401

    def test_last_used_updated(self, api, test_app):
        api.get("/api/projects")
        assert q(test_app, "SELECT last_used_at FROM api_tokens")[0]["last_used_at"]

    def test_read_only_token(self, auth_client, test_app):
        raw, _ = make_token(test_app, scope="read")
        ro = Api(auth_client, raw)
        assert ro.get("/api/projects").status_code == 200
        r = ro.post("/api/projects", {"name": "x"})
        assert r.status_code == 403 and err_code(r) == "read_only_token"

    def test_session_reads(self, auth_client):
        assert auth_client.get("/api/projects").status_code == 200

    def test_session_writes_need_csrf(self, auth_client, test_app):
        test_app.config["CSRF_ENABLED"] = True
        try:
            r = auth_client.post("/api/projects", json={"name": "x"})
            assert r.status_code == 400 and err_code(r) == "csrf_failed"
            auth_client.get("/tokens")
            with auth_client.session_transaction() as s:
                tok = s["csrf_token"]
            r = auth_client.post("/api/projects", json={"name": "x"}, headers={"X-CSRF-Token": "wrong"})
            assert r.status_code == 400
            r = auth_client.post("/api/projects", json={"name": "x"}, headers={"X-CSRF-Token": tok})
            assert r.status_code == 201
            pid = r.get_json()["id"]
            assert auth_client.delete(f"/api/projects/{pid}").status_code == 400
            assert auth_client.delete(f"/api/projects/{pid}", headers={"X-CSRF-Token": tok}).status_code == 204
        finally:
            test_app.config["CSRF_ENABLED"] = False

    def test_bearer_write_without_csrf(self, api, test_app):
        test_app.config["CSRF_ENABLED"] = True
        try:
            assert api.post("/api/projects", {"name": "x"}).status_code == 201
        finally:
            test_app.config["CSRF_ENABLED"] = False

    def test_non_admin_has_same_project_rights_as_ui(self, client, test_app):
        client.post("/register", data={"username": "admin", "password": "password123", "confirm_password": "password123"})
        register_invited(client, "user2")
        raw, _ = make_token(test_app, "user2")
        a = Api(client, raw)
        pid = new_project(a)
        assert new_test(a, pid)["created_by"] == "user2"


# ---------------------------------------------------------------- token pages

class TestTokenPages:
    def _create(self, c, name="ci", scope="full"):
        r = c.post("/tokens", data={"name": name, "scope": scope})
        assert r.status_code == 200
        m = re.search(r'value="(tm_[^"]+)"', r.get_data(as_text=True))
        return r, (m.group(1) if m else None)

    def test_requires_login(self, client):
        assert client.get("/tokens").status_code == 302

    def test_create_shows_once_and_stores_hash(self, auth_client, test_app):
        r, raw = self._create(auth_client)
        assert raw and raw in r.get_data(as_text=True)
        row = q(test_app, "SELECT * FROM api_tokens")[0]
        assert row["token_hash"] != raw and raw not in row["token_hash"]
        assert len(row["token_hash"]) == 64
        page = auth_client.get("/tokens").get_data(as_text=True)
        assert raw not in page and "ci" in page
        assert auth_client.get("/api/projects", headers=bearer(raw)).status_code == 200
        assert 'href="/tokens"' in auth_client.get("/").get_data(as_text=True)

    def test_create_validation(self, auth_client):
        assert b"required" in auth_client.post("/tokens", data={"name": " "}).data
        assert b"Scope" in auth_client.post("/tokens", data={"name": "a", "scope": "admin"}).data

    def test_user_cannot_revoke_others_token(self, client, test_app):
        client.post("/register", data={"username": "admin", "password": "password123", "confirm_password": "password123"})
        _, admin_tid = make_token(test_app, "admin")
        register_invited(client, "user2")
        client.post("/login", data={"username": "user2", "password": "password123"})
        assert client.post(f"/tokens/{admin_tid}/revoke").status_code == 404
        assert q(test_app, "SELECT revoked_at FROM api_tokens WHERE id = ?", (admin_tid,))[0]["revoked_at"] is None
        assert "All Users" not in client.get("/tokens").get_data(as_text=True)

    def test_admin_revokes_any(self, auth_client, test_app):
        register_invited(auth_client, "user2")
        raw, tid = make_token(test_app, "user2")
        auth_client.post("/login", data={"username": "admin", "password": "password123"})
        page = auth_client.get("/tokens").get_data(as_text=True)
        assert "All Users" in page and "user2" in page
        assert auth_client.post(f"/tokens/{tid}/revoke").status_code == 302
        row = q(test_app, "SELECT revoked_at, revoked_by FROM api_tokens WHERE id = ?", (tid,))[0]
        assert row["revoked_at"] and row["revoked_by"] == "admin"
        assert auth_client.get("/api/projects", headers=bearer(raw)).status_code == 401

    def test_token_page_csrf(self, auth_client, test_app):
        test_app.config["CSRF_ENABLED"] = True
        try:
            assert auth_client.post("/tokens", data={"name": "x"}).status_code == 400
        finally:
            test_app.config["CSRF_ENABLED"] = False


# ---------------------------------------------------------------- numbering in UI

class TestNumberingUI:
    def test_ui_shows_numbers_and_assigns(self, auth_client, test_app):
        create_project(auth_client)
        pid = q(test_app, "SELECT id FROM projects")[0]["id"]
        for i in range(3):
            create_test_case(auth_client, pid, f"Case {i}")
        nums = [r["test_number"] for r in q(test_app, "SELECT test_number FROM tests ORDER BY id")]
        assert nums == [1, 2, 3]
        page = auth_client.get(f"/projects/{pid}").get_data(as_text=True)
        for n in (1, 2, 3):
            assert f">#{n}</span>" in page

    def test_duplicate_gets_new_number(self, auth_client, test_app):
        create_project(auth_client)
        pid = q(test_app, "SELECT id FROM projects")[0]["id"]
        create_test_case(auth_client, pid, "A")
        tid = q(test_app, "SELECT id FROM tests")[0]["id"]
        auth_client.post(f"/tests/{tid}/duplicate", follow_redirects=True)
        nums = sorted(r["test_number"] for r in q(test_app, "SELECT test_number FROM tests"))
        assert nums == [1, 2]


# ---------------------------------------------------------------- migrations

def build_120_db(path):
    """Create a database with the 1.2.0 schema and some data, using 1.2.0's own init_db."""
    import importlib.util
    spec = importlib.util.spec_from_loader("db120", loader=None)
    mod = importlib.util.module_from_spec(spec)
    src = DB_120_SOURCE
    exec(compile(src, "db120", "exec"), mod.__dict__)
    mod.init_db(path)
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO users (username, password_hash, is_admin) VALUES ('admin', 'x', 1)")
    conn.execute("INSERT INTO projects (name) VALUES ('Alpha')")
    conn.execute("INSERT INTO projects (name, archived) VALUES ('Beta', 1)")
    conn.execute("INSERT INTO projects (name) VALUES ('Empty')")
    # Alpha: sort order differs from insertion order; ties broken by id
    rows = [("a1", 1, 2), ("a2", 1, 0), ("a3", 1, 1), ("a4", 1, 1),
            ("b1", 2, 5), ("b2", 2, 3)]
    for desc, proj, order in rows:
        conn.execute("INSERT INTO tests (project_id, description, steps, sort_order, section) VALUES (?, ?, 's', ?, 'Sec')",
                     (proj, desc, order))
    conn.commit()
    conn.close()


def _load_120_source():
    import subprocess
    return subprocess.run(["git", "show", "0479e7e:testmgr/db.py"], cwd=REPO, capture_output=True, text=True, check=True).stdout


DB_120_SOURCE = None


def check_migrated(path, expect_alpha=None):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert "test_number" in [r[1] for r in conn.execute("PRAGMA table_info(tests)")]
    assert "next_test_number" in [r[1] for r in conn.execute("PRAGMA table_info(projects)")]
    assert conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='api_tokens'").fetchone()
    assert conn.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_tests_project_number'").fetchone()
    if expect_alpha:
        got = {r["description"]: r["test_number"] for r in conn.execute("SELECT description, test_number FROM tests")}
        assert got == expect_alpha, got
        nxt = {r["name"]: r["next_test_number"] for r in conn.execute("SELECT name, next_test_number FROM projects")}
        assert nxt == {"Alpha": 5, "Beta": 3, "Empty": 1}, nxt
    # every test numbered, unique per project
    assert conn.execute("SELECT COUNT(*) FROM tests WHERE test_number IS NULL").fetchone()[0] == 0
    conn.close()


ALPHA_EXPECTED = {"a2": 1, "a3": 2, "a4": 3, "a1": 4, "b2": 1, "b1": 2}


class TestNumberingMigration:
    def test_120_db_is_numbered_in_sort_order(self, tmp_path):
        global DB_120_SOURCE
        DB_120_SOURCE = _load_120_source()
        path = str(tmp_path / "old.db")
        build_120_db(path)
        init_db(path)
        check_migrated(path, ALPHA_EXPECTED)
        init_db(path)  # idempotent
        check_migrated(path, ALPHA_EXPECTED)

    def test_backfill_not_rerun_after_upgrade(self, tmp_path):
        global DB_120_SOURCE
        DB_120_SOURCE = _load_120_source()
        path = str(tmp_path / "old.db")
        build_120_db(path)
        init_db(path)
        conn = sqlite3.connect(path)
        conn.execute("DELETE FROM tests WHERE description = 'a2'")  # number 1 deleted
        conn.commit()
        conn.close()
        init_db(path)
        check_migrated(path, {k: v for k, v in ALPHA_EXPECTED.items() if k != "a2"})


def _worker(path, barrier, results):
    try:
        barrier.wait(timeout=30)
        init_db(path)
        results.put(None)
    except Exception as exc:  # noqa: BLE001
        results.put(repr(exc))


def run_concurrent(path, n=4):
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(n)
    results = ctx.Queue()
    procs = [ctx.Process(target=_worker, args=(path, barrier, results)) for _ in range(n)]
    for p in procs:
        p.start()
    out = [results.get(timeout=120) for _ in procs]
    for p in procs:
        p.join(60)
    assert all(p.exitcode == 0 for p in procs), [p.exitcode for p in procs]
    return out


class TestConcurrentInit:
    def test_fresh_db(self, tmp_path):
        path = str(tmp_path / "fresh.db")
        for _ in range(3):  # repeat to make races likely
            for suffix in ("", "-journal", "-wal"):
                if os.path.exists(path + suffix):
                    os.remove(path + suffix)
            out = run_concurrent(path)
            assert out == [None] * 4, out
            check_migrated(path)

    def test_120_db(self, tmp_path):
        global DB_120_SOURCE
        DB_120_SOURCE = _load_120_source()
        for i in range(3):
            path = str(tmp_path / f"old{i}.db")
            build_120_db(path)
            out = run_concurrent(path)
            assert out == [None] * 4, out
            check_migrated(path, ALPHA_EXPECTED)


def test_clone_and_csv_import_number_tests(auth_client, test_app):
    import io
    create_project(auth_client)
    pid = q(test_app, "SELECT id FROM projects")[0]["id"]
    create_test_case(auth_client, pid, "A")
    create_test_case(auth_client, pid, "B")
    auth_client.post(f"/projects/{pid}/clone")
    clone = q(test_app, "SELECT id FROM projects ORDER BY id DESC")[0]["id"]
    assert clone != pid
    assert sorted(r["test_number"] for r in q(test_app, "SELECT test_number FROM tests WHERE project_id = ?", (clone,))) == [1, 2]
    data = {"file": (io.BytesIO(b"Description,Steps\nC,s\nD,s\n"), "tests.csv")}
    auth_client.post(f"/projects/{pid}/import", data=data, content_type="multipart/form-data")
    assert [r["test_number"] for r in q(test_app, "SELECT test_number FROM tests WHERE project_id = ? ORDER BY id", (pid,))] == [1, 2, 3, 4]


class TestOpenApi:
    def test_served_spec_matches_committed_file(self, client):
        r = client.get("/api/openapi.json")
        assert r.status_code == 200
        with open(os.path.join(REPO, "openapi.json"), "rb") as f:
            assert r.data == f.read()
        assert r.get_json()["openapi"].startswith("3.")

    def test_documented_routes_exist(self, test_app):
        import json
        with open(os.path.join(REPO, "openapi.json")) as f:
            spec = json.load(f)
        rules = {}
        for rule in test_app.url_map.iter_rules():
            rules.setdefault(re.sub(r"<int:(\w+)>", r"{\1}", rule.rule), set()).update(rule.methods)
        documented = set()
        for path, item in spec["paths"].items():
            assert path in rules, path
            for method in item:
                if method == "parameters":
                    continue
                assert method.upper() in rules[path], (path, method)
                documented.add((path, method.upper()))
        # every /api route is documented
        for path, methods in rules.items():
            if (path == "/api" or path.startswith("/api/")) and path != "/api/":
                for m in methods - {"HEAD", "OPTIONS"}:
                    assert (path, m) in documented, (path, m)

    def test_index_public(self, client):
        assert client.get("/api").get_json()["openapi"] == "/api/openapi.json"
