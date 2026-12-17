"""Tests for showing the app version from VERSION in the page header."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(__file__))

import app as flask_app
from testmgr import read_version
from test_app import test_app, client, auth_client, create_project, get_project_id  # noqa: F401

REPO = os.path.dirname(os.path.abspath(__file__))


def version_in(html):
    m = re.search(r'<h1>Test Repository</h1>\s*<div class="app-version">v([^<]+)</div>', html)
    return m.group(1) if m else None


def file_version():
    with open(os.path.join(REPO, "VERSION")) as f:
        return f.read().strip()


class TestAppVersion:
    def test_login_page_shows_version(self, client):
        html = client.get("/login").get_data(as_text=True)
        assert "<h1>Test Repository</h1>" in html
        assert version_in(html) == file_version()

    def test_register_page_shows_version(self, client):
        assert version_in(client.get("/register").get_data(as_text=True)) == file_version()

    def test_logged_in_pages_show_version(self, auth_client):
        pid = get_project_id(auth_client)
        for url in ("/", "/dashboard", "/search", "/users", "/tokens", f"/projects/{pid}"):
            resp = auth_client.get(url)
            assert resp.status_code == 200, url
            assert version_in(resp.get_data(as_text=True)) == file_version(), url

    def test_version_comes_from_config_not_hardcoded(self, client, test_app):
        test_app.config["APP_VERSION"] = "9.9.9-test"
        try:
            assert version_in(client.get("/login").get_data(as_text=True)) == "9.9.9-test"
        finally:
            test_app.config["APP_VERSION"] = file_version()

    def test_read_version(self, tmp_path):
        p = tmp_path / "VERSION"
        p.write_text("2.0.1\n")
        assert read_version(str(p)) == "2.0.1"
        assert read_version(str(tmp_path / "missing")) == ""
        assert read_version() == file_version()
