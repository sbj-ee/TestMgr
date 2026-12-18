"""Tests for 1.4.0: OpenAPI 3.1 document, version sync, route coverage and /api/docs."""
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from testmgr import read_version
from test_app import test_app, client, auth_client  # noqa: F401

REPO = os.path.dirname(os.path.abspath(__file__))
HTTP_METHODS = {"get", "put", "post", "delete", "patch", "options", "head", "trace"}


def committed_spec():
    with open(os.path.join(REPO, "openapi.json"), encoding="utf-8") as f:
        return json.load(f)


def served_spec(client):
    r = client.get("/api/openapi.json")
    assert r.status_code == 200
    assert r.mimetype == "application/json"
    return r.get_json()


def walk(node, path="$"):
    if isinstance(node, dict):
        yield path, node
        for k, v in node.items():
            yield from walk(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk(v, f"{path}[{i}]")


def flask_api_routes(app):
    """Map of OpenAPI-style path -> set of methods for every /api rule."""
    routes = {}
    for rule in app.url_map.iter_rules():
        path = re.sub(r"<int:(\w+)>", r"{\1}", rule.rule)
        if path == "/api/" or not (path == "/api" or path.startswith("/api/")):
            continue
        routes.setdefault(path, set()).update(m.lower() for m in rule.methods - {"HEAD", "OPTIONS"})
    return routes


class TestOpenApi31:
    def test_declares_openapi_31(self, client):
        assert committed_spec()["openapi"] == "3.1.0"
        assert served_spec(client)["openapi"] == "3.1.0"

    def test_valid_against_openapi_31_schema(self, client):
        osv = pytest.importorskip("openapi_spec_validator")
        osv.validate(committed_spec())
        osv.validate(served_spec(client))

    def test_no_openapi_30_only_keywords(self):
        for path, node in walk(committed_spec()):
            assert "nullable" not in node, path
            for key in ("exclusiveMinimum", "exclusiveMaximum"):
                assert not isinstance(node.get(key), bool), f"{path}.{key}"

    def test_no_ref_siblings_problems_and_refs_resolve(self):
        spec = committed_spec()
        for path, node in walk(spec):
            ref = node.get("$ref")
            if ref is None:
                continue
            assert ref.startswith("#/"), ref
            target = spec
            for part in ref[2:].split("/"):
                assert part in target, f"{path}: unresolved {ref}"
                target = target[part]

    def test_operations_have_unique_ids_and_responses(self):
        ids = []
        for path, item in committed_spec()["paths"].items():
            for method, op in item.items():
                if method not in HTTP_METHODS:
                    continue
                assert op.get("responses"), (path, method)
                ids.append(op["operationId"])
        assert len(ids) == len(set(ids))

    def test_docs_route_documented(self):
        docs = committed_spec()["paths"]["/api/docs"]["get"]
        assert "text/html" in docs["responses"]["200"]["content"]
        assert docs["security"] == []


class TestVersionSync:
    def test_committed_spec_version_matches_app(self):
        assert committed_spec()["info"]["version"] == read_version()

    def test_served_spec_version_matches_app(self, client):
        assert served_spec(client)["info"]["version"] == read_version()

    def test_served_version_follows_app_version(self, client, test_app):
        old = test_app.config["APP_VERSION"]
        test_app.config["APP_VERSION"] = "9.9.9-test"
        try:
            assert served_spec(client)["info"]["version"] == "9.9.9-test"
        finally:
            test_app.config["APP_VERSION"] = old

    def test_served_spec_matches_committed_file(self, client):
        with open(os.path.join(REPO, "openapi.json"), "rb") as f:
            assert client.get("/api/openapi.json").data == f.read()

    def test_index_links_docs_and_reports_version(self, client):
        data = client.get("/api").get_json()
        assert data["openapi"] == "/api/openapi.json"
        assert data["docs"] == "/api/docs"
        assert data["version"] == read_version()


class TestRouteCoverage:
    def test_every_api_route_is_documented(self, test_app):
        spec_paths = committed_spec()["paths"]
        routes = flask_api_routes(test_app)
        assert "/api/docs" in routes
        for path, methods in routes.items():
            assert path in spec_paths, f"{path} missing from openapi.json"
            for m in methods:
                assert m in spec_paths[path], f"{m.upper()} {path} missing from openapi.json"

    def test_every_documented_operation_exists(self, test_app):
        routes = flask_api_routes(test_app)
        for path, item in committed_spec()["paths"].items():
            assert path in routes, f"{path} documented but not a route"
            for m in item:
                if m in HTTP_METHODS:
                    assert m in routes[path], f"{m.upper()} {path} documented but not a route"


class TestApiDocs:
    def test_docs_public_html(self, client):
        r = client.get("/api/docs")
        assert r.status_code == 200
        assert r.mimetype == "text/html"
        html = r.get_data(as_text=True)
        assert "/static/api_docs.js" in html
        assert "/static/api_docs.css" in html
        assert 'data-spec-url="/api/openapi.json"' in html

    def test_docs_assets_served(self, client):
        for name in ("api_docs.js", "api_docs.css"):
            r = client.get(f"/static/{name}")
            assert r.status_code == 200, name

    def test_docs_csp_strict_and_no_inline_code(self, client):
        r = client.get("/api/docs")
        csp = r.headers["Content-Security-Policy"]
        assert "script-src 'self'" in csp
        assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
        assert "unsafe-eval" not in csp
        html = r.get_data(as_text=True)
        # every <script> must load an external same-origin file; no inline handlers
        scripts = re.findall(r"<script\b([^>]*)>(.*?)</script>", html, re.S | re.I)
        assert scripts
        for attrs, inner in scripts:
            assert re.search(r'src="/static/', attrs), attrs
            assert not inner.strip()
        assert not re.search(r"\son[a-z]+\s*=", html, re.I)
        assert "<style" not in html.lower()
        assert not re.search(r"\sstyle\s*=", html, re.I)

    def test_docs_assets_have_no_external_dependencies(self, client):
        html = client.get("/api/docs").get_data(as_text=True)
        js = client.get("/static/api_docs.js").get_data(as_text=True)
        css = client.get("/static/api_docs.css").get_data(as_text=True)
        for text in (html, js, css):
            assert not re.search(r"(src|href)\s*=\s*[\"']?(https?:)?//", text, re.I)
            assert "@import" not in text
        assert "eval(" not in js
        assert "new Function" not in js
        assert "innerHTML" not in js
        assert "localStorage" not in js and "sessionStorage" not in js

    def test_docs_embeds_csrf_for_session_writes(self, auth_client):
        html = auth_client.get("/api/docs").get_data(as_text=True)
        m = re.search(r'<meta name="csrf-token" content="([0-9a-f]+)">', html)
        assert m
        with auth_client.session_transaction() as sess:
            assert m.group(1) == sess["csrf_token"]

    def test_docs_linked_from_nav_and_tokens_page(self, auth_client):
        for url in ("/", "/tokens"):
            assert 'href="/api/docs"' in auth_client.get(url).get_data(as_text=True), url
