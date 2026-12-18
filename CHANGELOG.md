# Changelog

## 1.4.1 - 2026-12-18

### Added
- Favicon: a white clipboard with a green check mark on an indigo rounded square, so browser tabs are easy to tell apart. `static/favicon.svg`, a `static/favicon.ico` with 16x16 and 32x32 images, and a 180x180 `static/apple-touch-icon.png` are linked from every page and from `/api/docs`. `GET /favicon.ico` serves the icon directly, without signing in, so browsers that request it at the root path no longer get a 404. All icons are same-origin static files, which the strict Content-Security-Policy allows.

## 1.4.0 - 2026-12-18

### Added
- Interactive API docs at `/api/docs`: a self-contained page (no external CDN, works offline and under the strict Content-Security-Policy) that loads `/api/openapi.json` and shows every endpoint grouped by tag, with parameters, request and response schemas, and example bodies. "Try it" sends requests from the browser using a pasted Bearer token (kept only in the page's memory) or the signed-in browser session (writes then send the session CSRF token automatically). Linked from the header ("API Docs"), the API Tokens page, and the `/api` index.
- Tests that keep the OpenAPI document in sync: `info.version` must match the `VERSION` file, every `/api` route and method must be documented (and every documented operation must exist), and the document must be valid OpenAPI 3.1.

### Changed
- `openapi.json` upgraded from OpenAPI 3.0.3 to 3.1.0 (the schemas already used 3.1-style `type: ["string", "null"]`, which was not valid in 3.0). `/api/openapi.json` now sets `info.version` from the `VERSION` file when serving, so it always reports the running app version. The `/api` index also returns `docs` and `version`.

## 1.3.2 - 2026-12-17

### Changed
- README refreshed to cover every feature through 1.3.1: sections, drag-to-reorder and Move Up/Down, Expected Result and Version Tested, the duplicate-title warning, the Archived projects page, per-project test numbers, the JSON API and API tokens, the version display, and startup migrations that are safe with multiple workers. The production gunicorn example now uses port 5022, matching the deployment and the reverse-proxy notes. Added screenshots of the project list, project view, duplicate-title warning, archived projects, Manage Users with invites, and API Tokens.

## 1.3.1 - 2026-12-17

### Added
- The app version from the `VERSION` file is shown as e.g. `v1.3.1` in small muted text under the "Test Repository" heading in the header, on every page including Login and Register. It is read once at startup.

## 1.3.0 - 2026-12-17

### Added
- JSON API under `/api` for projects and tests: list, get, create, update and delete, plus `PUT`/`PATCH`/`POST /api/projects/<id>/tests/<number>/status` to set pass, fail or pending (status changes record history like the UI). Tests include section, expected result, version tested and sort order.
- Consistent JSON errors (`{"error": {"code", "message", "details"}}`) with matching HTTP status codes, request validation, and list pagination (`limit` default 50, max 200; `offset`).
- Per-user API tokens, managed on the new **API Tokens** page (`/tokens`). Tokens are sent as `Authorization: Bearer <token>`; only a SHA-256 hash is stored and the token is shown once. Tokens can be full access or read only. Users manage their own tokens; admins can see and revoke any token.
- The API also accepts the browser session for same-origin calls. Session-authenticated writes need the session CSRF token in the `X-CSRF-Token` header; Bearer-token requests do not.
- Per-project test numbers (#1, #2, ...) shown in the project view and used in API URLs. Numbers are assigned on create, including duplicate, clone and CSV import. A per-project counter means numbers of deleted tests are not reused.
- OpenAPI 3.0 spec in `openapi.json`, served at `/api/openapi.json` (no login needed).
- README section with curl examples for the API.

### Fixed
- Startup migrations (`init_db`) are now safe when several gunicorn workers start at the same time. On the 1.2.0 deploy, two workers ran migrations together and one crashed with `sqlite3.OperationalError: duplicate column name: section`. All schema creation and migrations now run in one `BEGIN IMMEDIATE` write transaction (busy timeout 30 s), columns and tables are checked inside that transaction, and a "duplicate column name" error is treated as already applied. `PRAGMA user_version` records the schema version (3 for 1.3.0), so later starts skip migration. The new test-number backfill runs exactly once.

### Changed
- Database: `tests.test_number`, `projects.next_test_number` and the `api_tokens` table are added automatically on startup. Existing tests are numbered per project from 1 in their current display order (`sort_order`, then id).

## 1.2.0 - 2026-12-17

### Added
- Sections for tests: an optional Section on each test. The project view groups tests under section headings and has a Section filter (including "(No section)").
- Drag-to-reorder tests with a drag handle. The new order is saved through `POST /projects/<id>/tests/reorder` (CSRF protected, login required). Move Up / Move Down stay as the non-drag fallback.
- Expected Result and Version Tested fields on tests, shown in the add and edit forms, Markdown/CSV export, CSV import, duplicate and project clone.
- Duplicate-title warning when adding or editing a test whose title already exists in the same project (case-insensitive). Nothing is saved until the user ticks "Add it anyway" / "Save anyway".
- An "Archived projects (N)" link on the home page that opens a separate `/archived` page.
- Time zone labels: stored UTC timestamps are shown in `DISPLAY_TIMEZONE` (default `America/Chicago`) with the zone abbreviation, e.g. `2026-12-17 08:30 CST`. Export files label their timestamps as UTC.
- Security headers on every response: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, and a Content-Security-Policy whose `script-src` is `'self'` (no inline scripts). Inline scripts and handlers moved to `static/app.js` and `static/project.js`; no external CDN.

### Changed
- On project cards, Delete moved out of the Rename/Clone/Archive row into a separate row at the bottom right of the card. The confirmation prompt is kept.
- Logout is now a POST form with a CSRF token. `GET /logout` returns 405.
- Search also matches Section, Expected Result and Version Tested.
- Database: `tests` gains `section`, `expected_result` and `version_tested` columns (empty for existing tests), added automatically on startup.

## 1.1.0 - 2026-12-17

### Added
- Invite-only registration. Admins create one-time invite links on **Manage Users** (`/users`) with an optional expiry, see each invite's status (unused, used, expired, revoked), creator and user, and can revoke unused invites.
- Invite tokens are generated with `secrets.token_urlsafe`; only a SHA-256 hash is stored, and the full link is shown once when it is created. An invite is marked used in the same transaction that creates the account.
- `TRUST_PROXY` (off by default) enables Werkzeug `ProxyFix` (`x_for=1, x_proto=1, x_host=1`) for running behind an HTTPS reverse proxy such as `tailscale serve`.
- `SESSION_COOKIE_SECURE` (`auto` by default): the session cookie is marked `Secure` only on HTTPS requests, so plain HTTP access on the LAN keeps working. `on`/`off` force the flag.
- `PREFERRED_URL_SCHEME` can be set from the environment.

### Changed
- `/register` rejects requests without a valid, unused, unexpired, unrevoked invite once any account exists. The first account on a fresh install still registers without an invite and becomes admin.
- The **Register** link on `/login` is shown only during first-run setup or when the page is opened with a usable invite token.
- Database: new `invites` table, created automatically on startup. Existing users are unchanged.

## 1.0.0

- Initial tracked version (the app before invite-only registration).
