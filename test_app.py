import pytest
import os
import io
import re
import sys
import sqlite3

sys.path.insert(0, os.path.dirname(__file__))

import app as flask_app
from testmgr import load_secret_key
from testmgr.db import init_db


# --- Fixtures ---

@pytest.fixture
def test_app(tmp_path, monkeypatch):
    db_path = str(tmp_path / "test.db")
    upload_dir = str(tmp_path / "uploads")
    os.makedirs(upload_dir, exist_ok=True)

    monkeypatch.setitem(flask_app.app.config, "DATABASE", db_path)
    monkeypatch.setitem(flask_app.app.config, "UPLOAD_DIR", upload_dir)

    flask_app.app.config["TESTING"] = True
    flask_app.app.config["SECRET_KEY"] = "test-secret"
    # CSRF is exercised explicitly in TestSecurity; disable it for the rest of the suite
    flask_app.app.config["CSRF_ENABLED"] = False

    init_db(db_path)

    yield flask_app.app


@pytest.fixture
def client(test_app):
    return test_app.test_client()


@pytest.fixture
def auth_client(client):
    """Register first user (auto-admin) and stay logged in."""
    client.post("/register", data={
        "username": "admin",
        "password": "password123",
        "confirm_password": "password123",
    })
    return client


@pytest.fixture
def non_admin_client(client):
    """Register admin first, then a second non-admin user, logged in as the non-admin."""
    client.post("/register", data={
        "username": "admin",
        "password": "password123",
        "confirm_password": "password123",
    })
    client.post("/logout")
    register_invited(client, "user2")
    return client


# --- Helpers ---

def issue_invite(expires_at=None):
    """Insert an invite directly (as an admin would create one) and return its raw token."""
    from testmgr import invites
    token, token_hash = invites.new_token()
    conn = flask_app.get_db()
    conn.execute(
        "INSERT INTO invites (token_hash, created_by, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token_hash, "admin", invites.format_time(invites.utcnow()), expires_at),
    )
    conn.commit()
    conn.close()
    return token


def register_invited(client, username, password="password123", token=None):
    """Register a user after the first one, using a fresh invite."""
    token = token or issue_invite()
    return client.post("/register", data={
        "username": username,
        "password": password,
        "confirm_password": password,
        "token": token,
    })


def create_project(client, name="Test Project"):
    return client.post("/projects", data={"name": name}, follow_redirects=True)


def create_test_case(client, project_id, description="Test Case 1", steps="Step 1"):
    # confirm_duplicate keeps setup working when a test reuses the default title
    return client.post(f"/projects/{project_id}/tests", data={
        "description": description,
        "steps": steps,
        "confirm_duplicate": "1",
    }, follow_redirects=True)


def get_project_id(client):
    """Create a project and return its id."""
    create_project(client)
    conn = flask_app.get_db()
    project = conn.execute("SELECT id FROM projects ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    return project["id"]


def get_test_id(client, project_id):
    """Create a test case and return its id."""
    create_test_case(client, project_id)
    conn = flask_app.get_db()
    test = conn.execute("SELECT id FROM tests ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    return test["id"]


# ============================================================
# 1. Authentication
# ============================================================

class TestAuth:
    def test_login_page_renders(self, client):
        resp = client.get("/login")
        assert resp.status_code == 200
        assert b"Login" in resp.data

    def test_register_page_renders(self, client):
        resp = client.get("/register")
        assert resp.status_code == 200
        assert b"Register" in resp.data

    def test_register_first_user_is_admin(self, auth_client):
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = 'admin'").fetchone()
        conn.close()
        assert user["is_admin"] == 1

    def test_register_second_user_is_not_admin(self, non_admin_client):
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = 'user2'").fetchone()
        conn.close()
        assert user["is_admin"] == 0

    def test_register_duplicate_username(self, auth_client):
        resp = auth_client.post("/register", data={
            "username": "admin",
            "password": "other",
            "confirm_password": "other",
            "token": issue_invite(),
        }, follow_redirects=True)
        assert b"Username already taken" in resp.data

    def test_register_password_mismatch(self, client):
        resp = client.post("/register", data={
            "username": "newuser",
            "password": "abc",
            "confirm_password": "xyz",
        }, follow_redirects=True)
        assert b"Passwords do not match" in resp.data

    def test_register_empty_fields(self, client):
        resp = client.post("/register", data={
            "username": "",
            "password": "",
            "confirm_password": "",
        }, follow_redirects=True)
        assert b"Username and password are required" in resp.data

    def test_login_valid_credentials(self, client):
        client.post("/register", data={
            "username": "testuser",
            "password": "pass",
            "confirm_password": "pass",
        })
        client.post("/logout")
        resp = client.post("/login", data={
            "username": "testuser",
            "password": "pass",
        }, follow_redirects=True)
        assert b"Projects" in resp.data

    def test_login_invalid_credentials(self, client):
        client.post("/register", data={
            "username": "testuser",
            "password": "pass",
            "confirm_password": "pass",
        })
        client.post("/logout")
        resp = client.post("/login", data={
            "username": "testuser",
            "password": "wrong",
        }, follow_redirects=True)
        assert b"Invalid username or password" in resp.data

    def test_logout(self, auth_client):
        resp = auth_client.post("/logout", follow_redirects=True)
        assert b"Login" in resp.data


# ============================================================
# 2. Login Required
# ============================================================

class TestLoginRequired:
    def test_index_requires_login(self, client):
        resp = client.get("/")
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]

    def test_dashboard_requires_login(self, client):
        resp = client.get("/dashboard")
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]

    def test_search_requires_login(self, client):
        resp = client.get("/search")
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]


# ============================================================
# 3. Projects CRUD
# ============================================================

class TestProjects:
    def test_index_lists_projects(self, auth_client):
        create_project(auth_client, "My Project")
        resp = auth_client.get("/")
        assert b"My Project" in resp.data

    def test_create_project(self, auth_client):
        resp = create_project(auth_client, "New Project")
        assert b"Project created" in resp.data
        assert b"New Project" in resp.data

    def test_create_project_empty_name(self, auth_client):
        resp = create_project(auth_client, "")
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
        conn.close()
        assert count == 0

    def test_project_detail(self, auth_client):
        pid = get_project_id(auth_client)
        resp = auth_client.get(f"/projects/{pid}")
        assert resp.status_code == 200
        assert b"Test Project" in resp.data

    def test_project_detail_not_found(self, auth_client):
        resp = auth_client.get("/projects/9999")
        assert resp.status_code == 404

    def test_rename_project(self, auth_client):
        pid = get_project_id(auth_client)
        resp = auth_client.post(f"/projects/{pid}/rename", data={"name": "Renamed"}, follow_redirects=True)
        assert b"Project renamed" in resp.data
        assert b"Renamed" in resp.data

    def test_delete_project(self, auth_client):
        pid = get_project_id(auth_client)
        resp = auth_client.post(f"/projects/{pid}/delete", follow_redirects=True)
        assert b"Project deleted" in resp.data
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
        conn.close()
        assert count == 0

    def test_archive_project(self, auth_client):
        pid = get_project_id(auth_client)
        resp = auth_client.post(f"/projects/{pid}/archive", follow_redirects=True)
        assert b"archived" in resp.data
        conn = flask_app.get_db()
        project = conn.execute("SELECT archived FROM projects WHERE id = ?", (pid,)).fetchone()
        conn.close()
        assert project["archived"] == 1

    def test_unarchive_project(self, auth_client):
        pid = get_project_id(auth_client)
        auth_client.post(f"/projects/{pid}/archive")  # archive
        resp = auth_client.post(f"/projects/{pid}/archive", follow_redirects=True)  # unarchive
        assert b"unarchived" in resp.data
        conn = flask_app.get_db()
        project = conn.execute("SELECT archived FROM projects WHERE id = ?", (pid,)).fetchone()
        conn.close()
        assert project["archived"] == 0

    def test_clone_project(self, auth_client):
        pid = get_project_id(auth_client)
        create_test_case(auth_client, pid, "Clone Me", "Steps")
        resp = auth_client.post(f"/projects/{pid}/clone", follow_redirects=True)
        assert b"Project cloned" in resp.data
        conn = flask_app.get_db()
        projects = conn.execute("SELECT * FROM projects ORDER BY id").fetchall()
        conn.close()
        assert len(projects) == 2
        assert projects[1]["name"] == "Test Project (Copy)"


# ============================================================
# 4. Tests CRUD
# ============================================================

class TestTestsCRUD:
    def test_create_test(self, auth_client):
        pid = get_project_id(auth_client)
        resp = create_test_case(auth_client, pid, "My Test", "Do stuff")
        assert b"Test added" in resp.data

    def test_create_test_empty_fields(self, auth_client):
        pid = get_project_id(auth_client)
        auth_client.post(f"/projects/{pid}/tests", data={
            "description": "",
            "steps": "",
        })
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM tests").fetchone()[0]
        conn.close()
        assert count == 0

    def test_update_test_description(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Updated",
            "steps": "New steps",
            "output": "some output",
            "notes": "a note",
            "assigned_to": "",
            "passed": "",
        }, follow_redirects=True)
        conn = flask_app.get_db()
        test = conn.execute("SELECT * FROM tests WHERE id = ?", (tid,)).fetchone()
        conn.close()
        assert test["description"] == "Updated"
        assert test["steps"] == "New steps"
        assert test["output"] == "some output"
        assert test["notes"] == "a note"

    def test_update_test_status_pass(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Test", "steps": "Steps",
            "output": "", "notes": "", "assigned_to": "",
            "passed": "1",
        })
        conn = flask_app.get_db()
        test = conn.execute("SELECT * FROM tests WHERE id = ?", (tid,)).fetchone()
        conn.close()
        assert test["passed"] == 1
        assert test["executed_by"] == "admin"
        assert test["executed_at"] is not None

    def test_update_test_status_fail(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Test", "steps": "Steps",
            "output": "", "notes": "", "assigned_to": "",
            "passed": "0",
        })
        conn = flask_app.get_db()
        test = conn.execute("SELECT * FROM tests WHERE id = ?", (tid,)).fetchone()
        conn.close()
        assert test["passed"] == 0

    def test_update_test_status_creates_history(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Test", "steps": "Steps",
            "output": "", "notes": "", "assigned_to": "",
            "passed": "1",
        })
        conn = flask_app.get_db()
        history = conn.execute("SELECT * FROM test_history WHERE test_id = ?", (tid,)).fetchall()
        conn.close()
        assert len(history) == 1
        assert history[0]["old_status"] == "Pending"
        assert history[0]["new_status"] == "Pass"

    def test_update_test_assign_to(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Test", "steps": "Steps",
            "output": "", "notes": "", "assigned_to": "admin",
            "passed": "",
        })
        conn = flask_app.get_db()
        test = conn.execute("SELECT * FROM tests WHERE id = ?", (tid,)).fetchone()
        conn.close()
        assert test["assigned_to"] == "admin"

    def test_delete_test(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        resp = auth_client.post(f"/tests/{tid}/delete", follow_redirects=True)
        assert b"Test deleted" in resp.data
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM tests").fetchone()[0]
        conn.close()
        assert count == 0

    def test_delete_test_not_found(self, auth_client):
        resp = auth_client.post("/tests/9999/delete")
        assert resp.status_code == 404

    def test_update_test_not_found(self, auth_client):
        resp = auth_client.post("/tests/9999/update", data={
            "description": "x", "steps": "x",
            "output": "", "notes": "", "assigned_to": "",
            "passed": "",
        })
        assert resp.status_code == 404


# ============================================================
# 4b. Test Duplication
# ============================================================

class TestDuplicate:
    def test_duplicate_test(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        # Update original with some data
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Original", "steps": "Step 1\nStep 2",
            "output": "some output", "notes": "a note",
            "assigned_to": "admin", "passed": "1",
        })
        resp = auth_client.post(f"/tests/{tid}/duplicate", follow_redirects=True)
        assert b"Test duplicated" in resp.data
        conn = flask_app.get_db()
        tests = conn.execute("SELECT * FROM tests WHERE project_id = ? ORDER BY id", (pid,)).fetchall()
        conn.close()
        assert len(tests) == 2
        clone = tests[1]
        assert clone["description"] == "Original (Copy)"
        assert clone["steps"] == "Step 1\nStep 2"
        assert clone["notes"] == "a note"
        assert clone["passed"] is None  # reset to pending
        assert clone["output"] == ""  # cleared
        assert clone["assigned_to"] == ""  # cleared
        assert clone["created_by"] == "admin"

    def test_duplicate_test_sort_order(self, auth_client):
        pid = get_project_id(auth_client)
        tid1 = get_test_id(auth_client, pid)
        tid2 = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid1}/duplicate")
        conn = flask_app.get_db()
        tests = conn.execute(
            "SELECT sort_order FROM tests WHERE project_id = ? ORDER BY sort_order", (pid,)
        ).fetchall()
        conn.close()
        assert len(tests) == 3
        # Duplicated test should be at the end
        assert tests[2]["sort_order"] > tests[1]["sort_order"]

    def test_duplicate_test_not_found(self, auth_client):
        resp = auth_client.post("/tests/9999/duplicate")
        assert resp.status_code == 404


# ============================================================
# 5. Test Reordering
# ============================================================

class TestReordering:
    def test_move_test_down(self, auth_client):
        pid = get_project_id(auth_client)
        tid1 = get_test_id(auth_client, pid)
        tid2 = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid1}/move/down", follow_redirects=True)
        conn = flask_app.get_db()
        t1 = conn.execute("SELECT sort_order FROM tests WHERE id = ?", (tid1,)).fetchone()
        t2 = conn.execute("SELECT sort_order FROM tests WHERE id = ?", (tid2,)).fetchone()
        conn.close()
        assert t1["sort_order"] > t2["sort_order"]

    def test_move_test_up(self, auth_client):
        pid = get_project_id(auth_client)
        tid1 = get_test_id(auth_client, pid)
        tid2 = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid2}/move/up", follow_redirects=True)
        conn = flask_app.get_db()
        t1 = conn.execute("SELECT sort_order FROM tests WHERE id = ?", (tid1,)).fetchone()
        t2 = conn.execute("SELECT sort_order FROM tests WHERE id = ?", (tid2,)).fetchone()
        conn.close()
        assert t2["sort_order"] < t1["sort_order"]

    def test_move_test_invalid_direction(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        resp = auth_client.post(f"/tests/{tid}/move/sideways")
        assert resp.status_code == 400


# ============================================================
# 6. Status Filtering
# ============================================================

class TestFiltering:
    def _setup_tests(self, auth_client):
        pid = get_project_id(auth_client)
        tid1 = get_test_id(auth_client, pid)
        tid2 = get_test_id(auth_client, pid)
        tid3 = get_test_id(auth_client, pid)
        # tid1 = pass, tid2 = fail, tid3 = pending
        auth_client.post(f"/tests/{tid1}/update", data={
            "description": "Pass Test", "steps": "s", "output": "", "notes": "", "assigned_to": "", "passed": "1",
        })
        auth_client.post(f"/tests/{tid2}/update", data={
            "description": "Fail Test", "steps": "s", "output": "", "notes": "", "assigned_to": "", "passed": "0",
        })
        return pid

    def test_filter_by_pass(self, auth_client):
        pid = self._setup_tests(auth_client)
        resp = auth_client.get(f"/projects/{pid}?status=pass")
        assert b"Pass Test" in resp.data
        assert b"Fail Test" not in resp.data

    def test_filter_by_fail(self, auth_client):
        pid = self._setup_tests(auth_client)
        resp = auth_client.get(f"/projects/{pid}?status=fail")
        assert b"Fail Test" in resp.data
        assert b"Pass Test" not in resp.data

    def test_filter_by_pending(self, auth_client):
        pid = self._setup_tests(auth_client)
        resp = auth_client.get(f"/projects/{pid}?status=pending")
        assert b"Test Case 1" in resp.data
        assert b"Pass Test" not in resp.data
        assert b"Fail Test" not in resp.data


# ============================================================
# 7. Attachments
# ============================================================

class TestAttachments:
    def test_upload_attachment(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"file": (io.BytesIO(b"hello world"), "test.txt")}
        resp = auth_client.post(f"/tests/{tid}/attachments", data=data,
                                content_type="multipart/form-data", follow_redirects=True)
        assert b"Attachment uploaded" in resp.data
        conn = flask_app.get_db()
        att = conn.execute("SELECT * FROM attachments WHERE test_id = ?", (tid,)).fetchone()
        conn.close()
        assert att is not None
        assert att["original_name"] == "test.txt"
        assert os.path.exists(os.path.join(flask_app.app.config["UPLOAD_DIR"], att["stored_name"]))

    def test_upload_attachment_no_file(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        resp = auth_client.post(f"/tests/{tid}/attachments", data={},
                                content_type="multipart/form-data", follow_redirects=True)
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM attachments").fetchone()[0]
        conn.close()
        assert count == 0

    def test_download_attachment(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"file": (io.BytesIO(b"file content"), "doc.txt")}
        auth_client.post(f"/tests/{tid}/attachments", data=data,
                         content_type="multipart/form-data")
        conn = flask_app.get_db()
        att = conn.execute("SELECT id FROM attachments LIMIT 1").fetchone()
        conn.close()
        resp = auth_client.get(f"/attachments/{att['id']}")
        assert resp.status_code == 200
        assert b"file content" in resp.data

    def test_download_attachment_not_found(self, auth_client):
        resp = auth_client.get("/attachments/9999")
        assert resp.status_code == 404

    def test_delete_attachment(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"file": (io.BytesIO(b"content"), "remove.txt")}
        auth_client.post(f"/tests/{tid}/attachments", data=data,
                         content_type="multipart/form-data")
        conn = flask_app.get_db()
        att = conn.execute("SELECT * FROM attachments LIMIT 1").fetchone()
        stored_path = os.path.join(flask_app.app.config["UPLOAD_DIR"], att["stored_name"])
        conn.close()
        assert os.path.exists(stored_path)
        resp = auth_client.post(f"/attachments/{att['id']}/delete", follow_redirects=True)
        assert b"Attachment removed" in resp.data
        assert not os.path.exists(stored_path)


# ============================================================
# 8. Comments
# ============================================================

class TestComments:
    def test_add_comment(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        resp = auth_client.post(f"/tests/{tid}/comments", data={"body": "Nice test!"},
                                follow_redirects=True)
        assert b"Comment added" in resp.data
        conn = flask_app.get_db()
        cmt = conn.execute("SELECT * FROM test_comments WHERE test_id = ?", (tid,)).fetchone()
        conn.close()
        assert cmt["body"] == "Nice test!"
        assert cmt["username"] == "admin"

    def test_add_empty_comment(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/comments", data={"body": ""})
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM test_comments").fetchone()[0]
        conn.close()
        assert count == 0

    def test_delete_comment_by_author(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/comments", data={"body": "delete me"})
        conn = flask_app.get_db()
        cmt = conn.execute("SELECT id FROM test_comments LIMIT 1").fetchone()
        conn.close()
        resp = auth_client.post(f"/comments/{cmt['id']}/delete", follow_redirects=True)
        assert b"Comment deleted" in resp.data

    def test_delete_comment_by_admin(self, client):
        # Register admin
        client.post("/register", data={
            "username": "admin", "password": "pass", "confirm_password": "pass",
        })
        pid = get_project_id(client)
        tid = get_test_id(client, pid)
        client.post("/logout")
        # Register user2
        client.post("/register", data={
            "username": "user2", "password": "pass", "confirm_password": "pass",
            "token": issue_invite(),
        })
        # user2 adds a comment
        client.post(f"/tests/{tid}/comments", data={"body": "user2 comment"})
        conn = flask_app.get_db()
        cmt = conn.execute("SELECT id FROM test_comments LIMIT 1").fetchone()
        conn.close()
        # Log in as admin
        client.post("/logout")
        client.post("/login", data={"username": "admin", "password": "pass"})
        # Admin deletes user2's comment
        resp = client.post(f"/comments/{cmt['id']}/delete", follow_redirects=True)
        assert b"Comment deleted" in resp.data

    def test_delete_comment_non_author_non_admin(self, client):
        # Register admin
        client.post("/register", data={
            "username": "admin", "password": "pass", "confirm_password": "pass",
        })
        pid = get_project_id(client)
        tid = get_test_id(client, pid)
        # Admin adds a comment
        client.post(f"/tests/{tid}/comments", data={"body": "admin comment"})
        conn = flask_app.get_db()
        cmt = conn.execute("SELECT id FROM test_comments LIMIT 1").fetchone()
        conn.close()
        # Register and log in as user2 (non-admin)
        client.post("/logout")
        client.post("/register", data={
            "username": "user2", "password": "pass", "confirm_password": "pass",
            "token": issue_invite(),
        })
        resp = client.post(f"/comments/{cmt['id']}/delete")
        assert resp.status_code == 403


# ============================================================
# 9. User Management (Admin Routes)
# ============================================================

class TestUserManagement:
    def test_user_list_admin(self, auth_client):
        resp = auth_client.get("/users")
        assert resp.status_code == 200
        assert b"admin" in resp.data

    def test_user_list_non_admin(self, non_admin_client):
        resp = non_admin_client.get("/users")
        assert resp.status_code == 403

    def test_user_list_unauthenticated(self, client):
        resp = client.get("/users")
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]

    def test_add_user_admin(self, auth_client):
        resp = auth_client.post("/users/add", data={
            "username": "newuser",
            "password": "pass123",
        }, follow_redirects=True)
        assert b"User added" in resp.data
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = 'newuser'").fetchone()
        conn.close()
        assert user is not None

    def test_add_user_duplicate(self, auth_client):
        auth_client.post("/users/add", data={"username": "dup", "password": "pass"})
        resp = auth_client.post("/users/add", data={"username": "dup", "password": "pass"},
                                follow_redirects=True)
        assert b"Username already taken" in resp.data

    def test_toggle_admin(self, auth_client):
        auth_client.post("/users/add", data={"username": "user2", "password": "pass"})
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = 'user2'").fetchone()
        conn.close()
        assert user["is_admin"] == 0
        auth_client.post(f"/users/{user['id']}/toggle-admin", follow_redirects=True)
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = 'user2'").fetchone()
        conn.close()
        assert user["is_admin"] == 1

    def test_toggle_admin_self(self, auth_client):
        conn = flask_app.get_db()
        admin = conn.execute("SELECT * FROM users WHERE username = 'admin'").fetchone()
        conn.close()
        auth_client.post(f"/users/{admin['id']}/toggle-admin", follow_redirects=True)
        conn = flask_app.get_db()
        admin = conn.execute("SELECT * FROM users WHERE username = 'admin'").fetchone()
        conn.close()
        assert admin["is_admin"] == 1  # unchanged

    def test_reset_password(self, auth_client):
        auth_client.post("/users/add", data={"username": "user2", "password": "old"})
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = 'user2'").fetchone()
        conn.close()
        resp = auth_client.post(f"/users/{user['id']}/reset-password",
                                data={"new_password": "newpass"}, follow_redirects=True)
        assert b"Password reset" in resp.data
        # Verify new password works
        auth_client.post("/logout")
        resp = auth_client.post("/login", data={"username": "user2", "password": "newpass"},
                                follow_redirects=True)
        assert b"Projects" in resp.data

    def test_delete_user(self, auth_client):
        auth_client.post("/users/add", data={"username": "todelete", "password": "pass"})
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = 'todelete'").fetchone()
        conn.close()
        resp = auth_client.post(f"/users/{user['id']}/delete", follow_redirects=True)
        assert b"User deleted" in resp.data
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username = 'todelete'").fetchone()
        conn.close()
        assert user is None

    def test_delete_user_self(self, auth_client):
        conn = flask_app.get_db()
        admin = conn.execute("SELECT * FROM users WHERE username = 'admin'").fetchone()
        conn.close()
        auth_client.post(f"/users/{admin['id']}/delete", follow_redirects=True)
        conn = flask_app.get_db()
        admin = conn.execute("SELECT * FROM users WHERE username = 'admin'").fetchone()
        conn.close()
        assert admin is not None  # not deleted


# ============================================================
# 10. Search
# ============================================================

class TestSearch:
    def test_search_empty_query(self, auth_client):
        resp = auth_client.get("/search?q=")
        assert resp.status_code == 200

    def test_search_finds_by_description(self, auth_client):
        pid = get_project_id(auth_client)
        create_test_case(auth_client, pid, "UniqueSearchTerm", "steps")
        resp = auth_client.get("/search?q=UniqueSearchTerm")
        assert b"UniqueSearchTerm" in resp.data

    def test_search_finds_by_steps(self, auth_client):
        pid = get_project_id(auth_client)
        create_test_case(auth_client, pid, "desc", "SpecialStepKeyword")
        resp = auth_client.get("/search?q=SpecialStepKeyword")
        assert b"SpecialStepKeyword" in resp.data


# ============================================================
# 11. Dashboard
# ============================================================

class TestDashboard:
    def test_dashboard_renders(self, auth_client):
        resp = auth_client.get("/dashboard")
        assert resp.status_code == 200

    def test_dashboard_stats_accuracy(self, auth_client):
        pid = get_project_id(auth_client)
        tid1 = get_test_id(auth_client, pid)
        tid2 = get_test_id(auth_client, pid)
        get_test_id(auth_client, pid)  # pending
        auth_client.post(f"/tests/{tid1}/update", data={
            "description": "t", "steps": "s", "output": "", "notes": "", "assigned_to": "", "passed": "1",
        })
        auth_client.post(f"/tests/{tid2}/update", data={
            "description": "t", "steps": "s", "output": "", "notes": "", "assigned_to": "", "passed": "0",
        })
        resp = auth_client.get("/dashboard")
        # Total 3 tests, 1 pass, 1 fail, 1 pending
        assert b"3" in resp.data


# ============================================================
# 12. Export
# ============================================================

class TestExport:
    def test_export_markdown(self, auth_client):
        pid = get_project_id(auth_client)
        create_test_case(auth_client, pid, "Export Test", "Do things")
        resp = auth_client.get(f"/projects/{pid}/export")
        assert resp.status_code == 200
        assert "text/markdown" in resp.content_type
        assert b"Content-Disposition" in b"".join(
            f"{k}: {v}".encode() for k, v in resp.headers
        ) or "attachment" in resp.headers.get("Content-Disposition", "")

    def test_export_markdown_content(self, auth_client):
        pid = get_project_id(auth_client)
        create_test_case(auth_client, pid, "Export Test", "Do things")
        resp = auth_client.get(f"/projects/{pid}/export")
        assert b"Export Test" in resp.data
        assert b"PENDING" in resp.data

    def test_export_csv(self, auth_client):
        pid = get_project_id(auth_client)
        create_test_case(auth_client, pid, "CSV Test", "Steps here")
        resp = auth_client.get(f"/projects/{pid}/export?format=csv")
        assert resp.status_code == 200
        assert "text/csv" in resp.content_type

    def test_export_csv_content(self, auth_client):
        pid = get_project_id(auth_client)
        create_test_case(auth_client, pid, "CSV Test", "Steps here")
        resp = auth_client.get(f"/projects/{pid}/export?format=csv")
        assert b"CSV Test" in resp.data
        assert b"Pending" in resp.data


# ============================================================
# 13. CSV Import
# ============================================================

class TestImport:
    def test_import_csv_basic(self, auth_client):
        pid = get_project_id(auth_client)
        csv_data = "Description,Steps\nImported Test,Step 1\n"
        data = {"file": (io.BytesIO(csv_data.encode()), "tests.csv")}
        resp = auth_client.post(f"/projects/{pid}/import", data=data,
                                content_type="multipart/form-data", follow_redirects=True)
        assert b"Imported 1 test(s)" in resp.data

    def test_import_csv_with_status(self, auth_client):
        pid = get_project_id(auth_client)
        csv_data = "Description,Steps,Status\nT1,S1,Pass\nT2,S2,Fail\nT3,S3,Pending\n"
        data = {"file": (io.BytesIO(csv_data.encode()), "tests.csv")}
        auth_client.post(f"/projects/{pid}/import", data=data,
                         content_type="multipart/form-data")
        conn = flask_app.get_db()
        tests = conn.execute("SELECT * FROM tests WHERE project_id = ? ORDER BY id", (pid,)).fetchall()
        conn.close()
        assert tests[0]["passed"] == 1
        assert tests[1]["passed"] == 0
        assert tests[2]["passed"] is None

    def test_import_csv_no_file(self, auth_client):
        pid = get_project_id(auth_client)
        resp = auth_client.post(f"/projects/{pid}/import", data={},
                                content_type="multipart/form-data", follow_redirects=True)
        assert b"No file selected" in resp.data

    def test_import_csv_missing_columns(self, auth_client):
        pid = get_project_id(auth_client)
        csv_data = "Name,Value\nA,B\n"
        data = {"file": (io.BytesIO(csv_data.encode()), "bad.csv")}
        resp = auth_client.post(f"/projects/{pid}/import", data=data,
                                content_type="multipart/form-data", follow_redirects=True)
        assert b"Description" in resp.data and b"Steps" in resp.data

    def test_import_csv_skips_empty_rows(self, auth_client):
        pid = get_project_id(auth_client)
        csv_data = "Description,Steps\nGood,Steps\n,\n"
        data = {"file": (io.BytesIO(csv_data.encode()), "tests.csv")}
        resp = auth_client.post(f"/projects/{pid}/import", data=data,
                                content_type="multipart/form-data", follow_redirects=True)
        assert b"Imported 1 test(s)" in resp.data


# ============================================================
# 14. Bulk Actions
# ============================================================

class TestBulkActions:
    def _setup(self, auth_client):
        pid = get_project_id(auth_client)
        tid1 = get_test_id(auth_client, pid)
        tid2 = get_test_id(auth_client, pid)
        return pid, tid1, tid2

    def test_bulk_pass(self, auth_client):
        pid, tid1, tid2 = self._setup(auth_client)
        auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": f"{tid1},{tid2}",
            "action": "pass",
        }, follow_redirects=True)
        conn = flask_app.get_db()
        tests = conn.execute("SELECT passed FROM tests WHERE project_id = ?", (pid,)).fetchall()
        conn.close()
        assert all(t["passed"] == 1 for t in tests)

    def test_bulk_fail(self, auth_client):
        pid, tid1, tid2 = self._setup(auth_client)
        auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": f"{tid1},{tid2}",
            "action": "fail",
        })
        conn = flask_app.get_db()
        tests = conn.execute("SELECT passed FROM tests WHERE project_id = ?", (pid,)).fetchall()
        conn.close()
        assert all(t["passed"] == 0 for t in tests)

    def test_bulk_pending(self, auth_client):
        pid, tid1, tid2 = self._setup(auth_client)
        # First mark as pass
        auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": f"{tid1},{tid2}", "action": "pass",
        })
        # Then reset to pending
        auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": f"{tid1},{tid2}", "action": "pending",
        })
        conn = flask_app.get_db()
        tests = conn.execute("SELECT passed FROM tests WHERE project_id = ?", (pid,)).fetchall()
        conn.close()
        assert all(t["passed"] is None for t in tests)

    def test_bulk_assign(self, auth_client):
        pid, tid1, tid2 = self._setup(auth_client)
        auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": f"{tid1},{tid2}",
            "action": "assign",
            "assign_to": "admin",
        })
        conn = flask_app.get_db()
        tests = conn.execute("SELECT assigned_to FROM tests WHERE project_id = ?", (pid,)).fetchall()
        conn.close()
        assert all(t["assigned_to"] == "admin" for t in tests)

    def test_bulk_delete(self, auth_client):
        pid, tid1, tid2 = self._setup(auth_client)
        auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": f"{tid1},{tid2}",
            "action": "delete",
        })
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM tests WHERE project_id = ?", (pid,)).fetchone()[0]
        conn.close()
        assert count == 0


# ============================================================
# 15. Cascade / Edge Cases
# ============================================================

class TestCascade:
    def test_delete_project_cascades_attachments(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"file": (io.BytesIO(b"data"), "att.txt")}
        auth_client.post(f"/tests/{tid}/attachments", data=data,
                         content_type="multipart/form-data")
        conn = flask_app.get_db()
        att = conn.execute("SELECT stored_name FROM attachments LIMIT 1").fetchone()
        stored_path = os.path.join(flask_app.app.config["UPLOAD_DIR"], att["stored_name"])
        conn.close()
        assert os.path.exists(stored_path)
        auth_client.post(f"/projects/{pid}/delete")
        assert not os.path.exists(stored_path)

    def test_delete_project_cascades_comments(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/comments", data={"body": "comment"})
        auth_client.post(f"/projects/{pid}/delete")
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM test_comments").fetchone()[0]
        conn.close()
        assert count == 0

    def test_delete_project_cascades_history(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "t", "steps": "s", "output": "", "notes": "", "assigned_to": "", "passed": "1",
        })
        auth_client.post(f"/projects/{pid}/delete")
        conn = flask_app.get_db()
        count = conn.execute("SELECT COUNT(*) FROM test_history").fetchone()[0]
        conn.close()
        assert count == 0

    def test_delete_test_cascades_attachments(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"file": (io.BytesIO(b"data"), "att.txt")}
        auth_client.post(f"/tests/{tid}/attachments", data=data,
                         content_type="multipart/form-data")
        conn = flask_app.get_db()
        att = conn.execute("SELECT stored_name FROM attachments LIMIT 1").fetchone()
        stored_path = os.path.join(flask_app.app.config["UPLOAD_DIR"], att["stored_name"])
        conn.close()
        auth_client.post(f"/tests/{tid}/delete")
        assert not os.path.exists(stored_path)

    def test_clone_project_copies_attachments(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"file": (io.BytesIO(b"clone me"), "clone.txt")}
        auth_client.post(f"/tests/{tid}/attachments", data=data,
                         content_type="multipart/form-data")
        auth_client.post(f"/projects/{pid}/clone")
        conn = flask_app.get_db()
        atts = conn.execute("SELECT * FROM attachments ORDER BY id").fetchall()
        conn.close()
        assert len(atts) == 2
        assert atts[0]["stored_name"] != atts[1]["stored_name"]
        assert atts[1]["original_name"] == "clone.txt"
        assert os.path.exists(os.path.join(flask_app.app.config["UPLOAD_DIR"], atts[1]["stored_name"]))

    def test_clone_project_resets_status(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "t", "steps": "s", "output": "", "notes": "", "assigned_to": "", "passed": "1",
        })
        auth_client.post(f"/projects/{pid}/clone")
        conn = flask_app.get_db()
        cloned = conn.execute(
            "SELECT * FROM tests WHERE project_id != ?", (pid,)
        ).fetchone()
        conn.close()
        assert cloned["passed"] is None


# ============================================================
# 16. Migration (old schema)
# ============================================================

class TestMigration:
    def test_migrate_adds_missing_columns(self, tmp_path, monkeypatch):
        """Create an old-schema DB missing columns and verify init_db migrates them."""
        db_path = str(tmp_path / "old.db")
        upload_dir = str(tmp_path / "uploads")
        os.makedirs(upload_dir, exist_ok=True)

        # Create old-schema tables without the columns that get migrated
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE tests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                description TEXT NOT NULL,
                steps TEXT NOT NULL,
                passed INTEGER DEFAULT NULL,
                output TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                test_id INTEGER NOT NULL,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE test_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                test_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE test_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                test_id INTEGER NOT NULL,
                old_status TEXT,
                new_status TEXT,
                changed_by TEXT NOT NULL,
                changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # Insert a user so admin promotion runs
        from werkzeug.security import generate_password_hash
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            ("olduser", generate_password_hash("pass")),
        )
        # Insert a project and test so sort_order migration runs
        conn.execute("INSERT INTO projects (name) VALUES ('Old Project')")
        conn.execute(
            "INSERT INTO tests (project_id, description, steps) VALUES (1, 'Old Test', 'Steps')"
        )
        conn.commit()
        conn.close()

        init_db(db_path)

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        # Check users got is_admin column and first user promoted
        user = conn.execute("SELECT * FROM users WHERE username = 'olduser'").fetchone()
        assert user["is_admin"] == 1
        # Check projects got archived column
        proj_cols = [row[1] for row in conn.execute("PRAGMA table_info(projects)").fetchall()]
        assert "archived" in proj_cols
        # Check tests got all migrated columns
        test_cols = [row[1] for row in conn.execute("PRAGMA table_info(tests)").fetchall()]
        for col in ["created_by", "executed_by", "executed_at", "notes", "assigned_to", "sort_order"]:
            assert col in test_cols
        # Check sort_order was initialized
        test = conn.execute("SELECT sort_order FROM tests LIMIT 1").fetchone()
        assert test["sort_order"] is not None
        conn.close()


# ============================================================
# 17. 404 on not-found resources
# ============================================================

class TestNotFound:
    def test_clone_project_not_found(self, auth_client):
        resp = auth_client.post("/projects/9999/clone")
        assert resp.status_code == 404

    def test_archive_project_not_found(self, auth_client):
        resp = auth_client.post("/projects/9999/archive")
        assert resp.status_code == 404

    def test_export_project_not_found(self, auth_client):
        resp = auth_client.get("/projects/9999/export")
        assert resp.status_code == 404

    def test_bulk_project_not_found(self, auth_client):
        resp = auth_client.post("/projects/9999/bulk", data={
            "test_ids": "1", "action": "pass",
        })
        assert resp.status_code == 404

    def test_import_project_not_found(self, auth_client):
        csv_data = "Description,Steps\nT,S\n"
        data = {"file": (io.BytesIO(csv_data.encode()), "t.csv")}
        resp = auth_client.post("/projects/9999/import", data=data,
                                content_type="multipart/form-data")
        assert resp.status_code == 404

    def test_move_test_not_found(self, auth_client):
        resp = auth_client.post("/tests/9999/move/up")
        assert resp.status_code == 404

    def test_upload_attachment_test_not_found(self, auth_client):
        data = {"file": (io.BytesIO(b"x"), "f.txt")}
        resp = auth_client.post("/tests/9999/attachments", data=data,
                                content_type="multipart/form-data")
        assert resp.status_code == 404

    def test_add_comment_test_not_found(self, auth_client):
        resp = auth_client.post("/tests/9999/comments", data={"body": "hi"})
        assert resp.status_code == 404

    def test_delete_comment_not_found(self, auth_client):
        resp = auth_client.post("/comments/9999/delete")
        assert resp.status_code == 404

    def test_delete_attachment_not_found(self, auth_client):
        resp = auth_client.post("/attachments/9999/delete")
        assert resp.status_code == 404


# ============================================================
# 18. Bulk action edge cases
# ============================================================

class TestBulkEdgeCases:
    def test_bulk_empty_test_ids(self, auth_client):
        pid = get_project_id(auth_client)
        resp = auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": "", "action": "pass",
        })
        assert resp.status_code == 302

    def test_bulk_no_action(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        resp = auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": str(tid), "action": "",
        })
        assert resp.status_code == 302

    def test_bulk_invalid_test_ids(self, auth_client):
        pid = get_project_id(auth_client)
        resp = auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": "abc,xyz", "action": "pass",
        })
        assert resp.status_code == 302

    def test_bulk_delete_with_attachments(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"file": (io.BytesIO(b"data"), "att.txt")}
        auth_client.post(f"/tests/{tid}/attachments", data=data,
                         content_type="multipart/form-data")
        conn = flask_app.get_db()
        att = conn.execute("SELECT stored_name FROM attachments LIMIT 1").fetchone()
        stored_path = os.path.join(flask_app.app.config["UPLOAD_DIR"], att["stored_name"])
        conn.close()
        assert os.path.exists(stored_path)
        auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": str(tid), "action": "delete",
        })
        assert not os.path.exists(stored_path)


# ============================================================
# 19. Import edge cases
# ============================================================

class TestImportEdgeCases:
    def test_import_csv_unicode_error(self, auth_client):
        pid = get_project_id(auth_client)
        # Invalid UTF-8 bytes
        data = {"file": (io.BytesIO(b"\xff\xfe\x00\x01"), "bad.csv")}
        resp = auth_client.post(f"/projects/{pid}/import", data=data,
                                content_type="multipart/form-data", follow_redirects=True)
        assert b"Could not read file" in resp.data

    def test_import_csv_empty_file(self, auth_client):
        pid = get_project_id(auth_client)
        data = {"file": (io.BytesIO(b""), "empty.csv")}
        resp = auth_client.post(f"/projects/{pid}/import", data=data,
                                content_type="multipart/form-data", follow_redirects=True)
        assert b"empty or has no headers" in resp.data


# ============================================================
# 20. Export with rich content (covers markdown branches)
# ============================================================

class TestExportRichContent:
    def test_export_markdown_with_all_fields(self, auth_client):
        """Cover markdown export branches for assigned_to, executed_by, output, notes, attachments, history, comments."""
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        # Set status to pass (creates history, sets executed_by/executed_at)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Rich Test", "steps": "Step 1\nStep 2",
            "output": "test output here", "notes": "some notes",
            "assigned_to": "admin", "passed": "1",
        })
        # Add attachment
        data = {"file": (io.BytesIO(b"attach"), "report.pdf")}
        auth_client.post(f"/tests/{tid}/attachments", data=data,
                         content_type="multipart/form-data")
        # Add comment
        auth_client.post(f"/tests/{tid}/comments", data={"body": "Looks good"})
        # Change status again to add more history
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Rich Test", "steps": "Step 1\nStep 2",
            "output": "test output here", "notes": "some notes",
            "assigned_to": "admin", "passed": "0",
        })

        resp = auth_client.get(f"/projects/{pid}/export")
        content = resp.data.decode()
        assert "FAIL" in content
        assert "Assigned to:" in content
        assert "Executed by:" in content
        assert "test output here" in content
        assert "some notes" in content
        assert "report.pdf" in content
        assert "History:" in content
        assert "Comments:" in content
        assert "Looks good" in content

    def test_export_markdown_pass_status(self, auth_client):
        """Cover the PASS branch in markdown export."""
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "Passing Test", "steps": "s",
            "output": "", "notes": "", "assigned_to": "", "passed": "1",
        })
        resp = auth_client.get(f"/projects/{pid}/export")
        assert b"PASS" in resp.data

    def test_export_csv_with_all_fields(self, auth_client):
        """Cover CSV export branches for pass/fail status labels."""
        pid = get_project_id(auth_client)
        tid1 = get_test_id(auth_client, pid)
        tid2 = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid1}/update", data={
            "description": "T1", "steps": "S", "output": "", "notes": "",
            "assigned_to": "", "passed": "1",
        })
        auth_client.post(f"/tests/{tid2}/update", data={
            "description": "T2", "steps": "S", "output": "", "notes": "",
            "assigned_to": "", "passed": "0",
        })
        resp = auth_client.get(f"/projects/{pid}/export?format=csv")
        content = resp.data.decode()
        assert "Pass" in content
        assert "Fail" in content


# ============================================================
# 21. Assigned filter
# ============================================================

class TestAssignedFilter:
    def test_filter_assigned_to_me(self, auth_client):
        pid = get_project_id(auth_client)
        tid1 = get_test_id(auth_client, pid)
        tid2 = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid1}/update", data={
            "description": "MyAssignedTask", "steps": "s", "output": "", "notes": "",
            "assigned_to": "admin", "passed": "",
        })
        auth_client.post(f"/tests/{tid2}/update", data={
            "description": "SomeoneElseTask", "steps": "s", "output": "", "notes": "",
            "assigned_to": "", "passed": "",
        })
        resp = auth_client.get(f"/projects/{pid}?assigned=me")
        assert b"MyAssignedTask" in resp.data
        assert b"SomeoneElseTask" not in resp.data


# ============================================================
# 22. Admin add user empty fields
# ============================================================

class TestAdminEdgeCases:
    def test_add_user_empty_fields(self, auth_client):
        resp = auth_client.post("/users/add", data={
            "username": "", "password": "",
        }, follow_redirects=True)
        assert b"Username and password are required" in resp.data


# ============================================================
# 21. Security hardening
# ============================================================

def _csrf_token_from(resp):
    import re
    m = re.search(rb'name="csrf_token" value="([0-9a-f]+)"', resp.data)
    assert m, "page should contain a CSRF token"
    return m.group(1).decode()


class TestSecurity:
    def test_download_forces_attachment(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"file": (io.BytesIO(b"<script>alert(1)</script>"), "evil.html")}
        auth_client.post(f"/tests/{tid}/attachments", data=data,
                         content_type="multipart/form-data")
        conn = flask_app.get_db()
        att = conn.execute("SELECT id FROM attachments LIMIT 1").fetchone()
        conn.close()
        resp = auth_client.get(f"/attachments/{att['id']}")
        assert resp.status_code == 200
        assert resp.headers["Content-Disposition"].startswith("attachment")
        assert resp.headers["X-Content-Type-Options"] == "nosniff"

    def test_session_cookie_samesite_lax(self, test_app):
        assert test_app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
        assert test_app.config["SESSION_COOKIE_HTTPONLY"] is True

    def test_secret_key_from_env(self, monkeypatch):
        monkeypatch.setenv("SECRET_KEY", "from-env")
        assert load_secret_key() == "from-env"

    def test_secret_key_generated_and_persisted(self, monkeypatch, tmp_path):
        monkeypatch.delenv("SECRET_KEY", raising=False)
        key_file = tmp_path / ".secret_key"
        key1 = load_secret_key(str(key_file))
        assert len(key1) == 64
        assert key1 != "change-me-in-production"
        assert oct(key_file.stat().st_mode & 0o777) == "0o600"
        assert load_secret_key(str(key_file)) == key1

    def test_csrf_rejects_post_without_token(self, test_app, client):
        test_app.config["CSRF_ENABLED"] = True
        resp = client.post("/register", data={
            "username": "x", "password": "p", "confirm_password": "p",
        })
        assert resp.status_code == 400
        conn = flask_app.get_db()
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        conn.close()

    def test_csrf_rejects_wrong_token(self, test_app, client):
        test_app.config["CSRF_ENABLED"] = True
        client.get("/register")
        resp = client.post("/register", data={
            "username": "x", "password": "p", "confirm_password": "p",
            "csrf_token": "0" * 64,
        })
        assert resp.status_code == 400

    def test_csrf_accepts_valid_token(self, test_app, client):
        test_app.config["CSRF_ENABLED"] = True
        token = _csrf_token_from(client.get("/register"))
        resp = client.post("/register", data={
            "username": "x", "password": "p", "confirm_password": "p",
            "csrf_token": token,
        })
        assert resp.status_code == 302
        # token keeps working for subsequent forms in the same session
        token = _csrf_token_from(client.get("/"))
        resp = client.post("/projects", data={"name": "P", "csrf_token": token})
        assert resp.status_code == 302
        conn = flask_app.get_db()
        assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 1
        conn.close()

    def test_all_post_forms_have_csrf_token(self, auth_client):
        import re
        pid = get_project_id(auth_client)
        get_test_id(auth_client, pid)
        for url in ["/", f"/projects/{pid}", "/users"]:
            html = auth_client.get(url).data.decode()
            forms = re.findall(r'<form\b[^>]*method="POST"[^>]*>(.{0,200})', html, re.I | re.S)
            assert forms, url
            for body in forms:
                assert 'name="csrf_token"' in body, url

    def test_bulk_delete_ignores_tests_from_other_project(self, auth_client):
        pid_a = get_project_id(auth_client)
        tid_a = get_test_id(auth_client, pid_a)
        auth_client.post(f"/tests/{tid_a}/attachments",
                         data={"file": (io.BytesIO(b"keep"), "keep.txt")},
                         content_type="multipart/form-data")
        auth_client.post(f"/tests/{tid_a}/comments", data={"body": "keep me"})
        auth_client.post(f"/tests/{tid_a}/update", data={
            "description": "d", "steps": "s", "passed": "1",
        })
        conn = flask_app.get_db()
        stored = conn.execute("SELECT stored_name FROM attachments").fetchone()["stored_name"]
        conn.close()
        stored_path = os.path.join(flask_app.app.config["UPLOAD_DIR"], stored)

        pid_b = get_project_id(auth_client)
        # try to delete project A's test via project B's bulk endpoint
        auth_client.post(f"/projects/{pid_b}/bulk", data={
            "test_ids": str(tid_a), "action": "delete",
        })
        conn = flask_app.get_db()
        assert conn.execute("SELECT COUNT(*) FROM tests WHERE id = ?", (tid_a,)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM attachments WHERE test_id = ?", (tid_a,)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM test_comments WHERE test_id = ?", (tid_a,)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM test_history WHERE test_id = ?", (tid_a,)).fetchone()[0] == 1
        conn.close()
        assert os.path.exists(stored_path)

    def test_deleted_user_session_is_logged_out(self, test_app, client):
        client.post("/register", data={
            "username": "admin", "password": "pw", "confirm_password": "pw",
        })
        client.post("/logout")
        client.post("/register", data={
            "username": "victim", "password": "pw", "confirm_password": "pw",
            "token": issue_invite(),
        })
        # admin deletes "victim" while victim is still logged in
        conn = flask_app.get_db()
        conn.execute("DELETE FROM users WHERE username = 'victim'")
        conn.commit()
        conn.close()
        for method, url in [("get", "/"), ("get", "/dashboard"),
                            ("post", "/projects"), ("get", "/users")]:
            resp = getattr(client, method)(url, data={"name": "x"} if method == "post" else None)
            assert resp.status_code == 302, url
            assert "/login" in resp.headers["Location"]
        with client.session_transaction() as sess:
            assert "user_id" not in sess


# ============================================================
# 22. Correctness fixes
# ============================================================

class TestCorrectnessFixes:
    def test_foreign_keys_enabled(self, test_app):
        conn = flask_app.get_db()
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        conn.close()

    def test_create_test_in_missing_project_404(self, auth_client):
        resp = auth_client.post("/projects/9999/tests", data={
            "description": "orphan", "steps": "s",
        })
        assert resp.status_code == 404
        conn = flask_app.get_db()
        assert conn.execute("SELECT COUNT(*) FROM tests").fetchone()[0] == 0
        conn.close()

    def test_create_test_requires_fields_flash(self, auth_client):
        pid = get_project_id(auth_client)
        resp = create_test_case(auth_client, pid, description="  ", steps="s")
        assert b"Description and steps are required." in resp.data

    def test_delete_project_cascades_comments_and_history(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        auth_client.post(f"/tests/{tid}/comments", data={"body": "hi"})
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "d", "steps": "s", "passed": "0",
        })
        auth_client.post(f"/projects/{pid}/delete")
        conn = flask_app.get_db()
        for table in ("tests", "test_comments", "test_history", "attachments"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0, table
        conn.close()

    def test_markdown_export_generated_is_now(self, auth_client):
        from datetime import datetime, timezone
        pid = get_project_id(auth_client)
        conn = flask_app.get_db()
        conn.execute("UPDATE projects SET created_at = '2001-01-01 00:00:00' WHERE id = ?", (pid,))
        conn.commit()
        conn.close()
        body = auth_client.get(f"/projects/{pid}/export").data.decode()
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        assert f"**Generated:** {today}" in body
        assert "**Project created:** 2001-01-01 00:00:00" in body

    @pytest.mark.parametrize("field", ["description", "steps"])
    def test_update_rejects_blank_fields(self, auth_client, field):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        data = {"description": "New desc", "steps": "New steps", "passed": "1"}
        data[field] = "   "
        resp = auth_client.post(f"/tests/{tid}/update", data=data, follow_redirects=True)
        assert b"Changes were not saved" in resp.data
        conn = flask_app.get_db()
        t = conn.execute("SELECT * FROM tests WHERE id = ?", (tid,)).fetchone()
        assert conn.execute("SELECT COUNT(*) FROM test_history").fetchone()[0] == 0
        conn.close()
        assert t["description"] == "Test Case 1"
        assert t["steps"] == "Step 1"
        assert t["passed"] is None

    def test_bulk_status_only_touches_changed_tests(self, auth_client):
        pid = get_project_id(auth_client)
        t1 = get_test_id(auth_client, pid)
        t2 = get_test_id(auth_client, pid)
        conn = flask_app.get_db()
        conn.execute(
            "UPDATE tests SET passed = 1, executed_by = 'someone', executed_at = '2001-01-01 00:00:00' WHERE id = ?",
            (t1,),
        )
        conn.commit()
        conn.close()
        resp = auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": f"{t1},{t2},99999", "action": "pass",
        }, follow_redirects=True)
        assert b"Marked 1 test(s) as Pass. 1 already Pass." in resp.data
        conn = flask_app.get_db()
        r1 = conn.execute("SELECT * FROM tests WHERE id = ?", (t1,)).fetchone()
        r2 = conn.execute("SELECT * FROM tests WHERE id = ?", (t2,)).fetchone()
        hist = conn.execute("SELECT test_id FROM test_history").fetchall()
        conn.close()
        assert (r1["executed_by"], r1["executed_at"]) == ("someone", "2001-01-01 00:00:00")
        assert r2["passed"] == 1 and r2["executed_by"] == "admin"
        assert [h["test_id"] for h in hist] == [t2]

    def test_bulk_assign_counts_only_project_tests(self, auth_client):
        pid = get_project_id(auth_client)
        tid = get_test_id(auth_client, pid)
        resp = auth_client.post(f"/projects/{pid}/bulk", data={
            "test_ids": f"{tid},99999", "action": "assign", "assign_to": "admin",
        }, follow_redirects=True)
        assert b"Assigned 1 test(s) to admin." in resp.data

    @pytest.mark.parametrize("fmt", ["markdown", "csv"])
    def test_export_filename_with_quotes_and_unicode(self, auth_client, fmt):
        from urllib.parse import unquote
        create_project(auth_client, name='Ünïcode "Quoted" Tést')
        conn = flask_app.get_db()
        pid = conn.execute("SELECT id FROM projects").fetchone()["id"]
        conn.close()
        resp = auth_client.get(f"/projects/{pid}/export?format={fmt}")
        assert resp.status_code == 200
        cd = resp.headers["Content-Disposition"]
        cd.encode("latin-1")  # must be a valid header value
        ascii_part = cd.split('filename="')[1].split('"')[0]
        assert '"' not in ascii_part and ascii_part.isascii()
        ext = "_report.md" if fmt == "markdown" else "_report.csv"
        utf8_part = cd.split("filename*=UTF-8''")[1]
        assert unquote(utf8_part) == 'Ünïcode_"Quoted"_Tést' + ext


# ============================================================
# 23. Structure: app factory, per-request connections, query counts
# ============================================================

class TestStructure:
    def _count_queries(self, monkeypatch):
        """Wrap testmgr.db.connect so every SQL statement is counted."""
        import testmgr.db as dbmod
        counter = {"n": 0, "open": 0}
        real_connect = dbmod.connect

        def counting_connect(path):
            conn = real_connect(path)
            counter["open"] += 1

            def trace(sql):
                if not sql.lstrip().upper().startswith("PRAGMA"):
                    counter["n"] += 1
            conn.set_trace_callback(trace)
            return conn
        monkeypatch.setattr(dbmod, "connect", counting_connect)
        return counter

    def _seed(self, client, pid, n):
        for i in range(n):
            tid = get_test_id(client, pid)
            client.post(f"/tests/{tid}/comments", data={"body": f"c{i}"})
            client.post(f"/tests/{tid}/attachments",
                        data={"file": (io.BytesIO(b"x"), f"a{i}.txt")},
                        content_type="multipart/form-data")

    @pytest.mark.parametrize("url", ["/projects/{pid}", "/projects/{pid}/export",
                                     "/projects/{pid}/export?format=csv"])
    def test_query_count_independent_of_test_count(self, auth_client, monkeypatch, url):
        pid = get_project_id(auth_client)
        self._seed(auth_client, pid, 2)
        counter = self._count_queries(monkeypatch)
        auth_client.get(url.format(pid=pid))
        small = counter["n"]
        assert small > 0
        self._seed(auth_client, pid, 8)
        counter["n"] = 0
        auth_client.get(url.format(pid=pid))
        assert counter["n"] == small

    def test_one_connection_per_request(self, auth_client, monkeypatch):
        pid = get_project_id(auth_client)
        get_test_id(auth_client, pid)
        counter = self._count_queries(monkeypatch)
        auth_client.get(f"/projects/{pid}")
        assert counter["open"] == 1

    def test_connection_closed_after_request(self, test_app, auth_client):
        from flask import g
        with test_app.test_request_context("/"):
            from testmgr.db import get_db
            conn = get_db()
            assert g.db is conn
        with pytest.raises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    def test_uncommitted_work_rolled_back_on_error(self, test_app):
        from testmgr.db import get_db
        with pytest.raises(RuntimeError):
            with test_app.app_context():
                get_db().execute("INSERT INTO projects (name) VALUES ('half-done')")
                raise RuntimeError("boom")
        conn = flask_app.get_db()
        assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 0
        conn.close()

    def test_create_app_with_config(self, tmp_path):
        from testmgr import create_app
        app2 = create_app({
            "DATABASE": str(tmp_path / "other.db"),
            "UPLOAD_DIR": str(tmp_path / "up"),
            "LOG_DIR": str(tmp_path / "logs"),
            "CSRF_ENABLED": False,
        })
        assert os.path.exists(tmp_path / "other.db")
        assert os.path.isdir(tmp_path / "up")
        c = app2.test_client()
        resp = c.post("/register", data={
            "username": "u", "password": "p", "confirm_password": "p",
        })
        assert resp.status_code == 302
        # a second app with the same log dir must not attach a duplicate handler
        before = len(app2.logger.handlers)
        create_app({"DATABASE": str(tmp_path / "other.db"),
                    "UPLOAD_DIR": str(tmp_path / "up"),
                    "LOG_DIR": str(tmp_path / "logs")})
        assert len(app2.logger.handlers) == before

    def test_not_found_messages(self, auth_client):
        for url, text in [("/projects/9999", b"Project not found"),
                          ("/attachments/9999", b"Attachment not found")]:
            resp = auth_client.get(url)
            assert resp.status_code == 404 and resp.data == text
        resp = auth_client.post("/tests/9999/update", data={"description": "d", "steps": "s"})
        assert resp.status_code == 404 and resp.data == b"Test not found"
        resp = auth_client.post("/comments/9999/delete")
        assert resp.status_code == 404 and resp.data == b"Comment not found"

    def test_import_ignores_extra_columns(self, auth_client):
        pid = get_project_id(auth_client)
        csv_data = b"Description,Steps\nd1,s1,EXTRA,MORE\n"
        resp = auth_client.post(f"/projects/{pid}/import",
                                data={"file": (io.BytesIO(csv_data), "t.csv")},
                                content_type="multipart/form-data", follow_redirects=True)
        assert b"Imported 1 test(s)." in resp.data




# ============================================================
# Invite-only registration
# ============================================================

import re as _re


def _register_admin(client):
    resp = client.post("/register", data={
        "username": "admin", "password": "password123", "confirm_password": "password123",
    })
    assert resp.status_code == 302
    return resp


def _create_invite_via_ui(client, expires_hours="72"):
    """Admin creates an invite on /users; return (response, raw token from the shown link)."""
    data = {} if expires_hours is None else {"expires_hours": expires_hours}
    resp = client.post("/users/invites", data=data)
    m = _re.search(rb'id="invite-link" value="([^"]+)"', resp.data)
    token = None
    if m:
        from urllib.parse import urlparse, parse_qs
        token = parse_qs(urlparse(m.group(1).decode().replace("&amp;", "&")).query)["token"][0]
    return resp, token


def _user_count():
    conn = flask_app.get_db()
    n = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close()
    return n


def _invite_rows():
    conn = flask_app.get_db()
    rows = conn.execute("SELECT * FROM invites ORDER BY id").fetchall()
    conn.close()
    return rows


def _set_invite(invite_id, **cols):
    conn = flask_app.get_db()
    sets = ", ".join(f"{k} = ?" for k in cols)
    conn.execute(f"UPDATE invites SET {sets} WHERE id = ?", (*cols.values(), invite_id))
    conn.commit()
    conn.close()


class TestInvites:
    def test_bootstrap_first_user_needs_no_invite_and_is_admin(self, client):
        resp = client.get("/register")
        assert resp.status_code == 200
        assert b"first account" in resp.data
        assert b">Register</a>" in client.get("/login").data
        _register_admin(client)
        conn = flask_app.get_db()
        assert conn.execute("SELECT is_admin FROM users WHERE username='admin'").fetchone()[0] == 1
        conn.close()

    def test_admin_creates_invite_stores_only_hash_and_shows_link_once(self, client):
        from testmgr import invites
        _register_admin(client)
        resp, token = _create_invite_via_ui(client)
        assert resp.status_code == 200
        assert token and len(token) >= 40
        rows = _invite_rows()
        assert len(rows) == 1
        assert rows[0]["token_hash"] == invites.hash_token(token)
        assert rows[0]["token_hash"] != token
        assert rows[0]["created_by"] == "admin"
        assert rows[0]["expires_at"] is not None
        # the raw token is not shown again on later page loads
        again = client.get("/users")
        assert token.encode() not in again.data
        assert b"unused" in again.data

    def test_invite_token_not_written_to_log(self, client, test_app):
        _register_admin(client)
        _, token = _create_invite_via_ui(client)
        client.post("/logout")
        client.get(f"/register?token={token}")
        log_dir = test_app.config["LOG_DIR"]
        found = False
        for name in os.listdir(log_dir):
            with open(os.path.join(log_dir, name), errors="replace") as f:
                text = f.read()
            assert token not in text
            found = True
        assert found

    def test_invite_without_expiry(self, client):
        _register_admin(client)
        resp, token = _create_invite_via_ui(client, expires_hours="")
        assert token
        assert _invite_rows()[0]["expires_at"] is None
        assert b"never" in client.get("/users").data

    def test_invite_bad_expiry_rejected(self, client):
        _register_admin(client)
        for bad in ("abc", "0", "-3", "99999", "1.5"):
            resp, token = _create_invite_via_ui(client, expires_hours=bad)
            assert token is None, bad
            assert b"Expiry must be" in resp.data
        assert _invite_rows() == []

    def test_register_with_valid_invite(self, client):
        _register_admin(client)
        _, token = _create_invite_via_ui(client)
        client.post("/logout")
        page = client.get(f"/register?token={token}")
        assert page.status_code == 200
        assert f'name="token" value="{token}"'.encode() in page.data
        resp = client.post("/register", data={
            "username": "newbie", "password": "pw", "confirm_password": "pw", "token": token,
        })
        assert resp.status_code == 302
        conn = flask_app.get_db()
        user = conn.execute("SELECT * FROM users WHERE username='newbie'").fetchone()
        conn.close()
        assert user is not None and user["is_admin"] == 0
        row = _invite_rows()[0]
        assert row["used_at"] is not None and row["used_by"] == "newbie"

    def test_invite_single_use_reuse_rejected(self, client):
        _register_admin(client)
        _, token = _create_invite_via_ui(client)
        client.post("/logout")
        assert register_invited(client, "first", token=token).status_code == 302
        client.post("/logout")
        resp = client.get(f"/register?token={token}")
        assert resp.status_code == 403
        assert b"already been used" in resp.data
        resp = register_invited(client, "second", token=token)
        assert resp.status_code == 403
        assert _user_count() == 2

    def test_register_missing_token_rejected(self, client):
        _register_admin(client)
        client.post("/logout")
        resp = client.get("/register")
        assert resp.status_code == 403
        assert b"invitation only" in resp.data
        assert b'name="username"' not in resp.data
        resp = client.post("/register", data={
            "username": "intruder", "password": "pw", "confirm_password": "pw",
        })
        assert resp.status_code == 403
        assert _user_count() == 1

    def test_register_invalid_token_rejected(self, client):
        _register_admin(client)
        _create_invite_via_ui(client)
        client.post("/logout")
        for bad in ("not-a-real-token", "x" * 500):
            assert client.get(f"/register?token={bad}").status_code == 403
            resp = register_invited(client, "intruder", token=bad)
            assert resp.status_code == 403
            assert b"not valid" in resp.data
        assert _user_count() == 1
        assert _invite_rows()[0]["used_at"] is None

    def test_register_expired_invite_rejected(self, client):
        _register_admin(client)
        token = issue_invite(expires_at="2000-01-01 00:00:00")
        client.post("/logout")
        resp = client.get(f"/register?token={token}")
        assert resp.status_code == 403
        assert b"expired" in resp.data
        assert register_invited(client, "late", token=token).status_code == 403
        assert _user_count() == 1
        client.post("/login", data={"username": "admin", "password": "password123"})
        assert b"expired" in client.get("/users").data

    def test_register_revoked_invite_rejected(self, client):
        _register_admin(client)
        _, token = _create_invite_via_ui(client)
        invite_id = _invite_rows()[0]["id"]
        resp = client.post(f"/users/invites/{invite_id}/revoke", follow_redirects=True)
        assert b"Invite revoked" in resp.data
        row = _invite_rows()[0]
        assert row["revoked_at"] is not None and row["revoked_by"] == "admin"
        assert b"revoked" in client.get("/users").data
        client.post("/logout")
        resp = register_invited(client, "revokeduser", token=token)
        assert resp.status_code == 403
        assert b"revoked" in resp.data
        assert _user_count() == 1

    def test_revoke_used_invite_refused_and_unknown_404(self, client):
        _register_admin(client)
        _, token = _create_invite_via_ui(client)
        invite_id = _invite_rows()[0]["id"]
        client.post("/logout")
        register_invited(client, "u", token=token)
        client.post("/logout")
        client.post("/login", data={"username": "admin", "password": "password123"})
        resp = client.post(f"/users/invites/{invite_id}/revoke", follow_redirects=True)
        assert b"already been used" in resp.data
        assert _invite_rows()[0]["revoked_at"] is None
        assert client.post("/users/invites/9999/revoke").status_code == 404

    def test_failed_registration_does_not_consume_invite(self, client):
        _register_admin(client)
        token = issue_invite()
        client.post("/logout")
        resp = client.post("/register", data={
            "username": "admin", "password": "pw", "confirm_password": "pw", "token": token,
        })
        assert b"Username already taken" in resp.data
        assert f'name="token" value="{token}"'.encode() in resp.data
        resp = client.post("/register", data={
            "username": "zz", "password": "a", "confirm_password": "b", "token": token,
        })
        assert b"Passwords do not match" in resp.data
        assert _invite_rows()[0]["used_at"] is None
        assert register_invited(client, "zz", token=token).status_code == 302

    def test_invite_list_shows_who_used(self, client):
        _register_admin(client)
        token = issue_invite()
        client.post("/logout")
        register_invited(client, "listed", token=token)
        client.post("/logout")
        client.post("/login", data={"username": "admin", "password": "password123"})
        page = client.get("/users").data
        assert b"listed" in page

    def test_non_admin_blocked_from_invite_routes(self, non_admin_client):
        before = len(_invite_rows())
        assert non_admin_client.get("/users").status_code == 403
        assert non_admin_client.post("/users/invites", data={"expires_hours": "5"}).status_code == 403
        assert non_admin_client.post("/users/invites/1/revoke").status_code == 403
        assert len(_invite_rows()) == before

    def test_anonymous_redirected_from_invite_routes(self, client):
        _register_admin(client)
        client.post("/logout")
        resp = client.post("/users/invites", data={})
        assert resp.status_code == 302 and "/login" in resp.headers["Location"]
        assert _invite_rows() == []

    def test_invite_routes_require_csrf(self, client, test_app):
        _register_admin(client)
        test_app.config["CSRF_ENABLED"] = True
        assert client.post("/users/invites", data={}).status_code == 400
        assert _invite_rows() == []
        token = _csrf_token_from(client.get("/users"))
        resp = client.post("/users/invites", data={"csrf_token": token})
        assert resp.status_code == 200
        invite_id = _invite_rows()[0]["id"]
        assert client.post(f"/users/invites/{invite_id}/revoke", data={}).status_code == 400
        assert _invite_rows()[0]["revoked_at"] is None

    def test_login_hides_register_link_without_token(self, client):
        _register_admin(client)
        client.post("/logout")
        page = client.get("/login").data
        assert b">Register</a>" not in page
        assert b">Register</a>" not in client.get("/login?token=bogus").data

    def test_login_shows_register_link_with_valid_token(self, client):
        _register_admin(client)
        token = issue_invite()
        client.post("/logout")
        page = client.get(f"/login?token={token}").data
        assert b">Register</a>" in page
        assert f"/register?token={token}".encode() in page

    def test_migration_adds_invites_table_and_keeps_users(self, tmp_path):
        db_path = str(tmp_path / "old.db")
        conn = sqlite3.connect(db_path)
        conn.execute("""CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
        conn.execute("INSERT INTO users (username, password_hash, is_admin) VALUES ('old', 'h', 1)")
        conn.commit()
        conn.close()
        init_db(db_path)
        init_db(db_path)  # idempotent
        conn = sqlite3.connect(db_path)
        assert conn.execute("SELECT username, is_admin FROM users").fetchall() == [("old", 1)]
        cols = [r[1] for r in conn.execute("PRAGMA table_info(invites)").fetchall()]
        conn.close()
        assert "token_hash" in cols and "revoked_at" in cols


# ============================================================
# Reverse proxy (ProxyFix) and Secure session cookie
# ============================================================

def _make_app(tmp_path, monkeypatch, **env):
    from testmgr import create_app
    for k in ("TRUST_PROXY", "SESSION_COOKIE_SECURE", "PREFERRED_URL_SCHEME"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return create_app({
        "DATABASE": str(tmp_path / "proxy.db"),
        "UPLOAD_DIR": str(tmp_path / "up"),
        "LOG_DIR": str(tmp_path / "logs"),
        "CSRF_ENABLED": False,
    })


def _session_cookie(resp):
    cookies = [c for c in resp.headers.getlist("Set-Cookie") if c.startswith("session=")]
    assert cookies, "expected a session cookie"
    return cookies[0]


class TestProxyAndSecureCookie:
    def test_proxyfix_off_by_default_ignores_forwarded_headers(self, tmp_path, monkeypatch):
        app = _make_app(tmp_path, monkeypatch)
        c = app.test_client()
        lan = "http://lan-host.example:5022"
        c.post("/register", data={"username": "admin", "password": "pw", "confirm_password": "pw"},
               base_url=lan)
        resp = c.post("/users/invites", data={}, headers={"X-Forwarded-Proto": "https"},
                      base_url=lan)
        assert resp.status_code == 200
        m = _re.search(rb'id="invite-link" value="([^"]+)"', resp.data)
        assert m.group(1).startswith(b"http://lan-host.example:5022/register?token=")

    def test_http_request_session_cookie_not_secure(self, tmp_path, monkeypatch):
        app = _make_app(tmp_path, monkeypatch, TRUST_PROXY="1")
        c = app.test_client()
        resp = c.post("/register", data={"username": "admin", "password": "pw", "confirm_password": "pw"},
                      base_url="http://lan-host.example:5022")
        assert resp.status_code == 302
        assert "Secure" not in _session_cookie(resp)
        # and LAN HTTP login still works: the cookie is sent back and the session sticks
        c.post("/logout")
        resp = c.post("/login", data={"username": "admin", "password": "pw"},
                      base_url="http://lan-host.example:5022")
        assert resp.status_code == 302
        assert "Secure" not in _session_cookie(resp)
        assert c.get("/", base_url="http://lan-host.example:5022").status_code == 200

    def test_forwarded_https_sets_secure_cookie_and_https_links(self, tmp_path, monkeypatch):
        app = _make_app(tmp_path, monkeypatch, TRUST_PROXY="1")
        c = app.test_client()
        fwd = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "testmgr.example.ts.net"}
        resp = c.post("/register", data={"username": "admin", "password": "pw", "confirm_password": "pw"},
                      headers=fwd, base_url="http://127.0.0.1:5022")
        assert resp.status_code == 302
        assert "Secure" in _session_cookie(resp)
        resp = c.post("/users/invites", data={}, headers=fwd, base_url="http://127.0.0.1:5022")
        m = _re.search(rb'id="invite-link" value="([^"]+)"', resp.data)
        assert m.group(1).startswith(b"https://testmgr.example.ts.net/register?token=")

    def test_forwarded_for_sets_logged_client_ip(self, tmp_path, monkeypatch):
        app = _make_app(tmp_path, monkeypatch, TRUST_PROXY="1")
        c = app.test_client()
        c.get("/login", headers={"X-Forwarded-For": "192.0.2.10"})
        text = ""
        for name in os.listdir(tmp_path / "logs"):
            text += (tmp_path / "logs" / name).read_text()
        assert "192.0.2.10" in text

    def test_cookie_secure_env_override_on(self, tmp_path, monkeypatch):
        app = _make_app(tmp_path, monkeypatch, SESSION_COOKIE_SECURE="1")
        c = app.test_client()
        resp = c.post("/register", data={"username": "admin", "password": "pw", "confirm_password": "pw"},
                      base_url="http://lan-host.example:5022")
        assert "Secure" in _session_cookie(resp)

    def test_cookie_secure_env_override_off(self, tmp_path, monkeypatch):
        app = _make_app(tmp_path, monkeypatch, TRUST_PROXY="1", SESSION_COOKIE_SECURE="off")
        c = app.test_client()
        resp = c.post("/register", data={"username": "admin", "password": "pw", "confirm_password": "pw"},
                      headers={"X-Forwarded-Proto": "https"}, base_url="http://127.0.0.1:5022")
        assert "Secure" not in _session_cookie(resp)


# ============================================================
# 1.2.0: sections, reorder, new fields, duplicate titles,
# archived view, delete placement, time zones, logout, headers
# ============================================================

def _rows(sql, params=()):
    conn = flask_app.get_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return rows


def _add(client, pid, description, **extra):
    data = {"description": description, "steps": "Step 1"}
    data.update(extra)
    return client.post(f"/projects/{pid}/tests", data=data)


class TestSections:
    def test_section_saved_on_create_and_edit(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "Login works", section="Login")
        row = _rows("SELECT * FROM tests WHERE description = 'Login works'")[0]
        assert row["section"] == "Login"
        auth_client.post(f"/tests/{row['id']}/update", data={
            "description": "Login works", "steps": "Step 1", "section": "Auth"})
        assert _rows("SELECT section FROM tests WHERE id = ?", (row["id"],))[0]["section"] == "Auth"

    def test_project_groups_tests_by_section(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "A1", section="Alpha")
        _add(auth_client, pid, "B1", section="Beta")
        _add(auth_client, pid, "A2", section="Alpha")
        _add(auth_client, pid, "U1")
        html = auth_client.get(f"/projects/{pid}").data.decode()
        headings = re.findall(r'class="section-heading">\s*([^<]*?)\s*<', html)
        assert headings == ["Alpha", "Beta", "No section"]
        # Alpha group lists A1 then A2 together
        assert html.index("A1") < html.index("A2") < html.index("B1") < html.index("U1")

    def test_filter_by_section(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "A1", section="Alpha")
        _add(auth_client, pid, "B1", section="Beta")
        _add(auth_client, pid, "U1")
        html = auth_client.get(f"/projects/{pid}?section=Alpha").data.decode()
        assert "A1" in html and "B1" not in html and "U1" not in html
        html = auth_client.get(f"/projects/{pid}?section=__none__").data.decode()
        assert "U1" in html and "A1" not in html and "B1" not in html
        html = auth_client.get(f"/projects/{pid}?section=Nope").data.decode()
        assert "A1" in html and "B1" in html  # unknown section falls back to all

    def test_no_headings_without_sections(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "Plain")
        html = auth_client.get(f"/projects/{pid}").data.decode()
        assert 'class="section-heading"' not in html

    def test_section_copied_by_duplicate_and_clone_and_exported(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "Orig", section="Alpha")
        tid = _rows("SELECT id FROM tests WHERE description = 'Orig'")[0]["id"]
        auth_client.post(f"/tests/{tid}/duplicate")
        assert _rows("SELECT section FROM tests WHERE description = 'Orig (Copy)'")[0]["section"] == "Alpha"
        auth_client.post(f"/projects/{pid}/clone")
        clone_pid = _rows("SELECT id FROM projects ORDER BY id DESC LIMIT 1")[0]["id"]
        assert clone_pid != pid
        secs = [r["section"] for r in _rows("SELECT section FROM tests WHERE project_id = ?", (clone_pid,))]
        assert secs == ["Alpha", "Alpha"]
        csv_text = auth_client.get(f"/projects/{pid}/export?format=csv").data.decode()
        assert "Section" in csv_text.splitlines()[0]
        md = auth_client.get(f"/projects/{pid}/export").data.decode()
        assert "**Section:** Alpha" in md

    def test_csv_import_reads_section(self, auth_client):
        pid = get_project_id(auth_client)
        csv_data = "Description,Steps,Section,Expected Result,Version Tested\nImp,Do it,Imported,Works,2.0\n"
        auth_client.post(f"/projects/{pid}/import", data={
            "file": (io.BytesIO(csv_data.encode()), "tests.csv")},
            content_type="multipart/form-data")
        row = _rows("SELECT * FROM tests WHERE description = 'Imp'")[0]
        assert (row["section"], row["expected_result"], row["version_tested"]) == ("Imported", "Works", "2.0")


class TestReorderEndpoint:
    def _ids(self, pid):
        return [r["id"] for r in _rows(
            "SELECT id FROM tests WHERE project_id = ? ORDER BY sort_order, id", (pid,))]

    def test_reorder_persists_order(self, auth_client):
        pid = get_project_id(auth_client)
        for d in ("R1", "R2", "R3"):
            _add(auth_client, pid, d)
        a, b, c = self._ids(pid)
        resp = auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": f"{c},{a},{b}"},
                                headers={"X-Requested-With": "fetch"})
        assert resp.status_code == 204
        assert self._ids(pid) == [c, a, b]
        html = auth_client.get(f"/projects/{pid}").data.decode()
        assert html.index("R3") < html.index("R1") < html.index("R2")

    def test_reorder_subset_keeps_other_tests_in_place(self, auth_client):
        pid = get_project_id(auth_client)
        for d in ("S1", "S2", "S3", "S4"):
            _add(auth_client, pid, d)
        a, b, c, d = self._ids(pid)
        # reorder only the 1st and 3rd displayed tests (e.g. a filtered view)
        auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": f"{c},{a}"})
        assert self._ids(pid) == [c, b, a, d]

    def test_reorder_rejects_bad_input(self, auth_client):
        pid = get_project_id(auth_client)
        other = auth_client.post("/projects", data={"name": "Other"})
        other_pid = _rows("SELECT id FROM projects WHERE name = 'Other'")[0]["id"]
        _add(auth_client, pid, "X1")
        _add(auth_client, other_pid, "Y1")
        a = self._ids(pid)[0]
        y = self._ids(other_pid)[0]
        assert auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": ""}).status_code == 400
        assert auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": "abc"}).status_code == 400
        assert auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": f"{a},{a}"}).status_code == 400
        assert auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": f"{a},{y}"}).status_code == 400
        assert self._ids(pid) == [a]
        assert auth_client.post("/projects/9999/tests/reorder", data={"order": "1"}).status_code == 404

    def test_reorder_requires_login_and_csrf(self, auth_client, test_app):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "C1")
        a = self._ids(pid)[0]
        test_app.config["CSRF_ENABLED"] = True
        assert auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": str(a)}).status_code == 400
        token = _csrf_token_from(auth_client.get(f"/projects/{pid}"))
        resp = auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": str(a), "csrf_token": token},
                                headers={"X-Requested-With": "fetch"})
        assert resp.status_code == 204
        test_app.config["CSRF_ENABLED"] = False
        auth_client.post("/logout")
        resp = auth_client.post(f"/projects/{pid}/tests/reorder", data={"order": str(a)})
        assert resp.status_code == 302 and "/login" in resp.headers["Location"]

    def test_move_buttons_still_present_as_fallback(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "M1")
        html = auth_client.get(f"/projects/{pid}").data
        assert b"Move Up" in html and b"Move Down" in html
        assert b"drag-handle" in html and b"/static/project.js" in html


class TestExpectedResultAndVersion:
    def test_fields_saved_on_create_and_shown(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "EV", expected_result="Shows welcome", version_tested="1.2.0")
        row = _rows("SELECT * FROM tests WHERE description = 'EV'")[0]
        assert row["expected_result"] == "Shows welcome"
        assert row["version_tested"] == "1.2.0"
        html = auth_client.get(f"/projects/{pid}").data.decode()
        assert "Expected Result" in html and "Version Tested" in html
        assert "Shows welcome" in html and 'value="1.2.0"' in html

    def test_fields_saved_on_edit(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "EV2")
        tid = _rows("SELECT id FROM tests WHERE description = 'EV2'")[0]["id"]
        auth_client.post(f"/tests/{tid}/update", data={
            "description": "EV2", "steps": "Step 1",
            "expected_result": "Done", "version_tested": "3.1"})
        row = _rows("SELECT * FROM tests WHERE id = ?", (tid,))[0]
        assert (row["expected_result"], row["version_tested"]) == ("Done", "3.1")

    def test_fields_in_exports_duplicate_clone_and_search(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "EV3", expected_result="Unique expected text", version_tested="9.9")
        tid = _rows("SELECT id FROM tests WHERE description = 'EV3'")[0]["id"]
        csv_text = auth_client.get(f"/projects/{pid}/export?format=csv").data.decode()
        assert "Expected Result,Version Tested" in csv_text.splitlines()[0]
        assert "Unique expected text,9.9" in csv_text
        md = auth_client.get(f"/projects/{pid}/export").data.decode()
        assert "**Expected result:**" in md and "Unique expected text" in md
        assert "**Version tested:** 9.9" in md
        auth_client.post(f"/tests/{tid}/duplicate")
        row = _rows("SELECT * FROM tests WHERE description = 'EV3 (Copy)'")[0]
        assert (row["expected_result"], row["version_tested"]) == ("Unique expected text", "9.9")
        auth_client.post(f"/projects/{pid}/clone")
        clone_pid = _rows("SELECT id FROM projects ORDER BY id DESC LIMIT 1")[0]["id"]
        rows = _rows("SELECT * FROM tests WHERE project_id = ?", (clone_pid,))
        assert all(r["expected_result"] == "Unique expected text" for r in rows)
        assert b"EV3" in auth_client.get("/search?q=Unique+expected").data

    def test_migration_adds_columns_and_keeps_existing_tests(self, tmp_path):
        db_path = str(tmp_path / "v11.db")
        conn = sqlite3.connect(db_path)
        conn.executescript("""
            CREATE TABLE projects (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                archived INTEGER DEFAULT 0, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE tests (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL,
                description TEXT NOT NULL, steps TEXT NOT NULL, passed INTEGER DEFAULT NULL,
                output TEXT DEFAULT '', created_by TEXT DEFAULT '', executed_by TEXT DEFAULT '',
                executed_at TIMESTAMP DEFAULT NULL, sort_order INTEGER DEFAULT 0, notes TEXT DEFAULT '',
                assigned_to TEXT DEFAULT '', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
            INSERT INTO projects (name) VALUES ('Old');
            INSERT INTO tests (project_id, description, steps, passed, sort_order) VALUES (1, 'Old test', 'steps', 1, 0);
        """)
        conn.commit()
        conn.close()
        init_db(db_path)
        init_db(db_path)
        conn = sqlite3.connect(db_path)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(tests)").fetchall()]
        row = conn.execute("SELECT description, passed, section, expected_result, version_tested FROM tests").fetchone()
        conn.close()
        for col in ("section", "expected_result", "version_tested"):
            assert col in cols
        assert row == ("Old test", 1, "", "", "")


class TestDuplicateTitleWarning:
    def test_create_duplicate_title_warns_and_does_not_save(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "Same title")
        resp = _add(auth_client, pid, "same TITLE", steps="kept steps")
        assert resp.status_code == 409
        assert b"already exists in this project" in resp.data
        assert b'name="confirm_duplicate"' in resp.data
        assert b"kept steps" in resp.data
        assert len(_rows("SELECT id FROM tests WHERE project_id = ?", (pid,))) == 1

    def test_create_duplicate_title_override(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "Same title")
        resp = _add(auth_client, pid, "Same title", confirm_duplicate="1")
        assert resp.status_code == 302
        assert len(_rows("SELECT id FROM tests WHERE project_id = ?", (pid,))) == 2

    def test_same_title_in_other_project_is_fine(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "Shared")
        auth_client.post("/projects", data={"name": "Second"})
        pid2 = _rows("SELECT id FROM projects WHERE name = 'Second'")[0]["id"]
        assert _add(auth_client, pid2, "Shared").status_code == 302

    def test_edit_duplicate_title_warns_then_override(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "First")
        _add(auth_client, pid, "Second")
        tid = _rows("SELECT id FROM tests WHERE description = 'Second'")[0]["id"]
        resp = auth_client.post(f"/tests/{tid}/update", data={
            "description": "First", "steps": "edited steps", "notes": "edited note"})
        assert resp.status_code == 409
        assert b"already titled" in resp.data
        assert b"edited steps" in resp.data and b"edited note" in resp.data
        assert _rows("SELECT description FROM tests WHERE id = ?", (tid,))[0][0] == "Second"
        resp = auth_client.post(f"/tests/{tid}/update", data={
            "description": "First", "steps": "edited steps", "confirm_duplicate": "1"})
        assert resp.status_code == 302
        assert _rows("SELECT description FROM tests WHERE id = ?", (tid,))[0][0] == "First"

    def test_edit_keeping_own_title_does_not_warn(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "Keep")
        tid = _rows("SELECT id FROM tests WHERE description = 'Keep'")[0]["id"]
        resp = auth_client.post(f"/tests/{tid}/update", data={"description": "Keep", "steps": "changed"})
        assert resp.status_code == 302


class TestArchivedView:
    def test_home_shows_archived_link_with_count(self, auth_client):
        pid = get_project_id(auth_client)
        home = auth_client.get("/").data.decode()
        assert 'id="archived-link"' in home and "Archived projects (0)" in home
        auth_client.post(f"/projects/{pid}/archive")
        home = auth_client.get("/").data.decode()
        assert "Archived projects (1)" in home
        assert "Test Project" not in home

    def test_archived_page_lists_archived_projects(self, auth_client):
        pid = get_project_id(auth_client)
        auth_client.post(f"/projects/{pid}/archive")
        page = auth_client.get("/archived")
        assert page.status_code == 200
        assert b"Test Project" in page.data and b"Unarchive" in page.data
        assert b"Back to projects" in page.data

    def test_unarchive_from_archived_page_returns_there(self, auth_client):
        pid = get_project_id(auth_client)
        auth_client.post(f"/projects/{pid}/archive")
        resp = auth_client.post(f"/projects/{pid}/archive", data={"return_to": "archived"})
        assert resp.headers["Location"].endswith("/archived")
        assert _rows("SELECT archived FROM projects WHERE id = ?", (pid,))[0][0] == 0

    def test_archived_requires_login(self, client):
        resp = client.get("/archived")
        assert resp.status_code == 302 and "/login" in resp.headers["Location"]


class TestDeletePlacement:
    def test_delete_is_separated_from_rename_and_clone(self, auth_client):
        get_project_id(auth_client)
        html = auth_client.get("/").data.decode()
        card = html[html.index('<div class="test-header">'):]
        group_end = card.index("danger-zone")
        actions = card[:group_end]
        assert "Rename" in actions and "Clone" in actions
        assert "delete_project" not in actions and "/delete" not in actions
        assert "Delete project" in card[group_end:]
        assert 'data-confirm="Delete this project and all its tests?"' in card[group_end:]


class TestTimezones:
    def test_localtime_converts_utc_to_chicago(self, monkeypatch):
        from testmgr.timefmt import localtime
        monkeypatch.delenv("DISPLAY_TIMEZONE", raising=False)
        assert localtime("2026-12-17 14:30:00") == "2026-12-17 08:30 CST"
        assert localtime("2026-07-01 14:30:00") == "2026-07-01 09:30 CDT"
        assert localtime("") == "" and localtime(None) == ""

    def test_display_timezone_override_and_bad_value(self, monkeypatch):
        from testmgr.timefmt import localtime
        monkeypatch.setenv("DISPLAY_TIMEZONE", "UTC")
        assert localtime("2026-12-17 14:30:00") == "2026-12-17 14:30 UTC"
        monkeypatch.setenv("DISPLAY_TIMEZONE", "Not/AZone")
        assert localtime("2026-12-17 14:30:00") == "2026-12-17 14:30 UTC"

    def test_pages_show_zone_label(self, auth_client, monkeypatch):
        monkeypatch.setenv("DISPLAY_TIMEZONE", "America/Chicago")
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "TZ")
        tid = _rows("SELECT id FROM tests WHERE description = 'TZ'")[0]["id"]
        auth_client.post(f"/tests/{tid}/update", data={"description": "TZ", "steps": "Step 1", "passed": "1"})
        conn = flask_app.get_db()
        conn.execute("UPDATE tests SET executed_at = '2026-12-17 14:30:00' WHERE id = ?", (tid,))
        conn.execute("UPDATE test_history SET changed_at = '2026-12-17 14:30:00'")
        conn.commit()
        conn.close()
        html = auth_client.get(f"/projects/{pid}").data.decode()
        assert "2026-12-17 08:30 CST" in html
        assert "2026-12-17 14:30:00" not in html
        dash = auth_client.get("/dashboard").data.decode()
        assert "2026-12-17 08:30 CST" in dash
        users = auth_client.get("/users").data.decode()
        assert "Created (CST)" in users or "Created (CDT)" in users or "(CST)" in users or "(CDT)" in users


class TestLogoutPostAndHeaders:
    def test_get_logout_not_allowed(self, auth_client):
        assert auth_client.get("/logout").status_code == 405
        # still logged in
        assert auth_client.get("/").status_code == 200

    def test_post_logout_logs_out(self, auth_client):
        resp = auth_client.post("/logout")
        assert resp.status_code == 302 and "/login" in resp.headers["Location"]
        assert auth_client.get("/").status_code == 302

    def test_post_logout_requires_csrf(self, auth_client, test_app):
        test_app.config["CSRF_ENABLED"] = True
        assert auth_client.post("/logout").status_code == 400
        token = _csrf_token_from(auth_client.get("/"))
        resp = auth_client.post("/logout", data={"csrf_token": token})
        assert resp.status_code == 302

    def test_header_logout_is_post_form(self, auth_client):
        html = auth_client.get("/").data.decode()
        assert 'action="/logout"' in html
        assert 'href="/logout"' not in html

    def test_security_headers_on_pages(self, auth_client):
        pid = get_project_id(auth_client)
        for path in ("/", "/archived", "/dashboard", "/search", "/users", f"/projects/{pid}"):
            resp = auth_client.get(path)
            assert resp.status_code == 200, path
            assert resp.headers["X-Frame-Options"] == "DENY", path
            assert resp.headers["X-Content-Type-Options"] == "nosniff", path
            assert resp.headers["Referrer-Policy"] == "same-origin", path
            csp = resp.headers["Content-Security-Policy"]
            assert "script-src 'self'" in csp and "unsafe-inline" not in csp.split("style-src")[0], path
            assert "frame-ancestors 'none'" in csp, path

    def test_security_headers_on_login_page(self, client):
        resp = client.get("/login")
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert "Content-Security-Policy" in resp.headers

    def test_no_inline_scripts_or_handlers_in_pages(self, auth_client):
        pid = get_project_id(auth_client)
        _add(auth_client, pid, "Inline check")
        auth_client.post(f"/projects/{pid}/archive")
        pages = ["/", "/archived", "/dashboard", "/search", "/users", f"/projects/{pid}", "/login", "/register"]
        for path in pages:
            html = auth_client.get(path).data.decode()
            assert not re.search(r"\son(click|change|submit|load|input)=\s*[\"']", html), path
            for m in re.finditer(r"<script([^>]*)>(.*?)</script>", html, re.S):
                assert "src=" in m.group(1), path
                assert m.group(2).strip() == "", path

    def test_static_js_served(self, client):
        for name in ("app.js", "project.js"):
            resp = client.get(f"/static/{name}")
            assert resp.status_code == 200
            assert b"use strict" in resp.data
