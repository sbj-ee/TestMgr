"""Tests for 1.4.1: favicon files, the /favicon.ico route and favicon links in templates."""
import io
import os
import struct
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(__file__))

from test_app import test_app, client, auth_client  # noqa: F401

REPO = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(REPO, "static")

SVG_LINK = '<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">'
ICO_LINK = '<link rel="icon" href="/static/favicon.ico" sizes="any">'
APPLE_LINK = '<link rel="apple-touch-icon" href="/static/apple-touch-icon.png">'


def disk(name):
    with open(os.path.join(STATIC, name), "rb") as f:
        return f.read()


def ico_sizes(data):
    reserved, kind, count = struct.unpack("<HHH", data[:6])
    assert reserved == 0 and kind == 1, "not an ICO header"
    sizes = []
    for i in range(count):
        w, h, _c, _r, _p, _bpp, size, offset = struct.unpack("<BBBBHHII", data[6 + 16 * i:22 + 16 * i])
        assert offset + size <= len(data), "ICO entry runs past end of file"
        sizes.append((w or 256, h or 256))
    return sizes


def png_size(data):
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    return struct.unpack(">II", data[16:24])


class TestFaviconFiles:
    def test_favicon_ico_route_public(self, client):
        r = client.get("/favicon.ico")
        assert r.status_code == 200
        assert r.mimetype in ("image/vnd.microsoft.icon", "image/x-icon")
        assert r.data and r.data == disk("favicon.ico")
        assert "Location" not in r.headers

    def test_favicon_ico_is_valid_with_16_and_32(self, client):
        sizes = ico_sizes(client.get("/favicon.ico").data)
        assert (16, 16) in sizes and (32, 32) in sizes

    def test_static_favicon_ico(self, client):
        r = client.get("/static/favicon.ico")
        assert r.status_code == 200 and r.data == disk("favicon.ico")

    def test_static_favicon_svg(self, client):
        r = client.get("/static/favicon.svg")
        assert r.status_code == 200
        assert r.mimetype == "image/svg+xml"
        assert r.data
        root = ET.fromstring(r.data)
        assert root.tag == "{http://www.w3.org/2000/svg}svg"

    def test_static_apple_touch_icon(self, client):
        r = client.get("/static/apple-touch-icon.png")
        assert r.status_code == 200
        assert r.mimetype == "image/png"
        assert png_size(r.data) == (180, 180)

    def test_icons_allowed_by_csp(self, client):
        csp = client.get("/favicon.ico").headers["Content-Security-Policy"]
        assert "img-src 'self'" in csp


class TestFaviconLinks:
    def _assert_links(self, html):
        for link in (SVG_LINK, ICO_LINK, APPLE_LINK):
            assert link in html, link

    def test_login_and_register_pages_link_icons(self, client):
        for url in ("/login", "/register"):
            r = client.get(url)
            assert r.status_code == 200, url
            self._assert_links(r.get_data(as_text=True))

    def test_logged_in_pages_link_icons(self, auth_client):
        for url in ("/", "/dashboard", "/tokens"):
            r = auth_client.get(url)
            assert r.status_code == 200, url
            self._assert_links(r.get_data(as_text=True))

    def test_api_docs_links_icons(self, client):
        r = client.get("/api/docs")
        assert r.status_code == 200
        self._assert_links(r.get_data(as_text=True))

    def test_linked_icons_load(self, client):
        for url in ("/static/favicon.svg", "/static/favicon.ico", "/static/apple-touch-icon.png"):
            assert client.get(url).status_code == 200, url
