# Changelog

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
