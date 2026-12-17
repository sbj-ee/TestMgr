# Test Repository

A Flask web application for managing test cases across projects. Track test descriptions, steps, results, output, and attachments with full user authentication and audit history.

## Features

- **Projects**: Create, rename, clone, archive/unarchive, and delete test projects with progress bars
- **Test Cases**: Each test includes description, steps, expected result, version tested, section, pass/fail/pending status, output, notes, and duplicate
- **Test Assignment**: Assign tests to specific users, filter by "Assigned to Me"
- **Comments**: Discussion thread per test, with delete for authors and admins
- **File Attachments**: Upload and manage files attached to individual tests
- **User Authentication**: Login with hashed passwords, session-based auth; registration is by admin invite (the first account on a fresh install registers freely and becomes admin)
- **Admin User Management**: Add users, reset passwords, toggle admin roles, delete users, issue and revoke one-time invite links
- **Test Reordering**: Drag tests by the handle, or move them up/down, within a project
- **Status Filtering**: Filter tests by All, Passed, Failed, Pending, or Assigned to Me
- **Global Search**: Search across all test descriptions, steps, output, and notes
- **Test History**: Audit log tracking who changed test results and when
- **Dashboard**: Cross-project stats with total pass rate, per-project summary, and recent activity
- **Dark Mode**: Toggle between light and dark themes, persisted in browser
- **Collapsible Test Cards**: Tests collapse by default; expand individually or all at once
- **Flash Messages**: Confirmation banners for all actions with auto-dismiss
- **Export**: Download project test results as Markdown or CSV
- **Import**: Bulk-create tests from a CSV file (round-trip compatible with CSV export)
- **Bulk Actions**: Select multiple tests to mark pass/fail/pending, assign, or delete at once
- **Logging**: Request and application event logging with rotating log files

## Requirements

- Python 3
- Flask (`pip install flask`)

## Quick Start

```bash
pip install -r requirements.txt

# Development (set FLASK_DEBUG=1 for auto-reload and the debugger -- never on a shared network)
python3 app.py

# Production
gunicorn -b 0.0.0.0:5021 -w 2 app:app
```

If `SECRET_KEY` is not set, a random key is generated on first run and saved to `.secret_key` (mode 600, gitignored). To manage the key yourself, set the environment variable:

```bash
export SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
```

The SQLite database and uploads directory are created automatically.

The first user to register is automatically granted admin privileges. After that, registration is **invite-only** (see below).

All POST forms are protected by a per-session CSRF token, and attachments are always served as downloads.

## Display Time Zone

Timestamps are stored in UTC. Pages show them converted to `DISPLAY_TIMEZONE` (default `America/Chicago`) with the zone abbreviation, for example `2026-12-17 08:30 CST`. Set `DISPLAY_TIMEZONE` to any IANA zone name (for example `UTC`) to change this; an unknown name falls back to UTC. Markdown and CSV exports keep UTC and label it.

## Security Headers

Every response includes `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and a `Content-Security-Policy` with `script-src 'self'`. All JavaScript is served from `static/`; there are no inline scripts or inline event handlers and no external CDN. Inline `style="..."` attributes remain, so `style-src` allows `'unsafe-inline'`. Logout is a POST form with a CSRF token.

## Project Structure

```
app.py                  # Entry point (python3 app.py / gunicorn app:app)
testmgr/
  __init__.py           # App factory: config, secret key, logging, CSRF, blueprints
  db.py                 # Per-request connections, schema + migrations, shared query helpers
  auth.py               # Login/register/logout, CSRF, login/admin decorators
  invites.py            # Invite tokens: generation, hashing, validity and status
  main.py               # Project index, dashboard, global search
  projects.py           # Project CRUD, clone/archive, import/export, bulk actions
  testcases.py          # Test case CRUD, reordering, attachments, comments
  users.py              # Admin user management and invite links
  api.py                # JSON API under /api
  apitokens.py          # API token generation, hashing and lookup
  tokens.py             # API Tokens page: create, list, revoke
openapi.json            # OpenAPI 3.0 description of the JSON API
test_app.py             # Pytest test suite
test_api.py             # Pytest tests for the JSON API, tokens, numbering and migrations
requirements.txt        # Python dependencies
templates/
  base.html             # Base layout template
  index.html            # Project listing page
  project.html          # Project detail with test management
  login.html            # Login form
  register.html         # Registration form
  users.html            # Admin user management
  search.html           # Global search page
  dashboard.html        # Cross-project stats dashboard
uploads/                # Uploaded attachment files (auto-created)
logs/                   # Application log files (auto-created)
tests.db                # SQLite database (auto-created)
```

## Database Schema

| Table | Purpose |
|-------|---------|
| `users` | User accounts with hashed passwords and admin flag |
| `projects` | Test project containers with archive support |
| `tests` | Test cases with status, output, notes, assignment, ordering, and user tracking |
| `attachments` | File attachments linked to tests |
| `test_comments` | Discussion comments on individual tests |
| `test_history` | Audit log of test result status changes |
| `invites` | One-time registration invites (SHA-256 token hash, creator, expiry, used/revoked info) |
| `api_tokens` | Per-user API tokens (SHA-256 token hash, prefix, scope, last used, revoked info) |

## JSON API

Version 1.3.0 adds a JSON API under `/api`. The OpenAPI 3.0 description is in `openapi.json` and is served at `/api/openapi.json`.

**Authentication.** Create a token on the **API Tokens** page (`/tokens`). The token is shown once; only a hash is stored. Send it as `Authorization: Bearer <token>`. Read-only tokens can use `GET` only. Users can revoke their own tokens; admins can revoke any token. The browser session also works for same-origin calls, but session-authenticated `POST`, `PATCH`, `PUT` and `DELETE` requests must send the session CSRF token in the `X-CSRF-Token` header. Bearer-token requests do not need CSRF. Any logged-in user can manage projects and tests through the API, the same as in the web UI.

**Test numbers.** Each test has a number within its project, starting at 1 and shown as `#1` in the project view. API URLs use this number. The global database id is also returned as `id`. Numbers of deleted tests are not reused. On upgrade, existing tests are numbered per project in their current display order.

**Errors** are JSON: `{"error": {"code": "...", "message": "..."}}`. Lists are paginated with `limit` (default 50, max 200) and `offset`.

Examples (replace the host and token):

```bash
HOST=https://testmgr.example.ts.net
TOKEN=tm_your_token_here

# list projects
curl -s -H "Authorization: Bearer $TOKEN" $HOST/api/projects

# create a project
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "Firmware 2.0"}' $HOST/api/projects

# add a test to project 1
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"description": "Boots", "steps": "Power on", "expected_result": "LED on", "section": "Power"}' \
  $HOST/api/projects/1/tests

# get test #1 in project 1
curl -s -H "Authorization: Bearer $TOKEN" $HOST/api/projects/1/tests/1

# mark test #1 as passed
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"status": "pass"}' $HOST/api/projects/1/tests/1/status

# list pending tests in a section
curl -s -H "Authorization: Bearer $TOKEN" "$HOST/api/projects/1/tests?status=pending&section=Power"
```

The API accepts duplicate test titles; the duplicate-title warning is only shown in the web UI.

## Testing

251 tests using pytest. Run the test suite with:

```bash
pip install pytest
pytest test_app.py test_api.py -v
```

Tests cover authentication, invite-only registration, reverse-proxy handling, projects CRUD, test cases CRUD, reordering, status filtering, attachments, comments, user management, search, dashboard, export, CSV import, bulk actions, cascading deletes, schema migration, the JSON API, API tokens, per-project test numbers, and concurrent startup migrations.

## License

This project is licensed under the [MIT License](LICENSE).

## Invite-Only Registration

Once at least one account exists, `/register` only works with a valid invite link.

**Issuing an invite (admins):**

1. Open **Manage Users** (`/users`) and scroll to **Invites**.
2. Optionally set **Expires after (hours)** (default 72; leave blank for no expiry).
3. Click **Create Invite Link**. The full link is shown **once**; copy it and send it to the new user. Only a SHA-256 hash of the token is stored, so a lost link cannot be recovered: revoke it and create a new one.
4. The invite list shows each invite's status (unused, used, expired, revoked), who created it, when, and who used it. **Revoke** disables an unused invite.

Each invite works once. The invite is marked used in the same database transaction that creates the account, so it cannot be used twice. Requests to `/register` without a valid, unused, unexpired, unrevoked token get a clear error and no account is created. The **Register** link on `/login` is hidden unless the login page was opened with a usable invite token.

Admins can still create accounts directly with **Add User** on `/users`.

**First admin / lockout recovery:** on a fresh install (no users), `/register` stays open and the first account becomes admin. If every account were ever deleted, `/register` opens again the same way. Admins can also be managed directly in the SQLite database if needed.

**Upgrade:** the `invites` table is created automatically on startup (`CREATE TABLE IF NOT EXISTS`, the same in-place migration approach as earlier schema changes). Existing users and data are not changed. After the upgrade, open registration stops working; new users need an invite or must be added by an admin.

## Behind a Reverse Proxy (HTTPS)

The app can be served over HTTPS by a reverse proxy such as `tailscale serve`, which forwards to the local port and sets `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`. Example (placeholder hostnames only):

```bash
tailscale serve --bg --https=443 http://127.0.0.1:5022
# then https://<host>.example.ts.net/ reaches the app
```

Environment variables (set them in the systemd unit with `Environment=`; put secrets in an `EnvironmentFile=` with restricted permissions):

| Variable | Default | Meaning |
|----------|---------|---------|
| `TRUST_PROXY` | off | `1` enables Werkzeug `ProxyFix` with `x_for=1, x_proto=1, x_host=1` (exactly one proxy hop). The app then uses the proxy's `X-Forwarded-*` headers for the client IP, the scheme and the host. |
| `SESSION_COOKIE_SECURE` | `auto` | `auto`: the session cookie gets the `Secure` flag only when that request arrived over HTTPS (after ProxyFix), so plain HTTP on the LAN keeps working. `1`/`on`: always `Secure`. `0`/`off`: never `Secure`. |
| `PREFERRED_URL_SCHEME` | Flask default (`http`) | Scheme for URLs built outside a request. Not needed for invite links, which are built during the admin's request. |

Example systemd user unit snippet:

```ini
[Service]
Environment=TRUST_PROXY=1
# SESSION_COOKIE_SECURE left unset (auto): Secure on HTTPS, not on LAN HTTP
ExecStart=/path/to/venv/bin/gunicorn -b 0.0.0.0:5022 -w 2 app:app
```

With `TRUST_PROXY=1`, an admin who creates an invite while using the HTTPS URL gets an `https://<host>.example.ts.net/register?token=...` link; an admin using the plain HTTP LAN address gets an `http://` link for that address.

**gunicorn:** gunicorn trusts `X-Forwarded-Proto` only from peers in `forwarded_allow_ips` (default `127.0.0.1,::1`). A local proxy such as `tailscale serve` connects from localhost, so gunicorn marks those requests as HTTPS itself; ProxyFix additionally applies `X-Forwarded-Host` and `X-Forwarded-For`. Leave `forwarded_allow_ips` at its default (do not set it to `*`). ProxyFix is the component that handles the forwarded headers for host and client IP.

**Forged headers:** if the app also listens on the LAN over plain HTTP (for example `0.0.0.0:5022`), a LAN client can connect directly and send its own `X-Forwarded-*` headers, and ProxyFix will believe them. That can change the scheme and host in URLs generated for that client's own requests (for example an invite link that client creates), make that client's session cookie `Secure` (breaking its own HTTP login until the header is dropped), and put a forged client IP in the app log. It does not bypass login, CSRF or admin checks. On a trusted LAN this is low risk. To avoid it entirely, bind gunicorn to `127.0.0.1:5022` so only the local proxy can reach it (this ends plain-HTTP LAN access).
