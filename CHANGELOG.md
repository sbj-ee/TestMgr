# Changelog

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
