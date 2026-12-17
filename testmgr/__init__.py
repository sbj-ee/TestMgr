"""TestMgr: a Flask app for managing test cases across projects."""
from logging.handlers import RotatingFileHandler
import logging
import os
import secrets

from flask import Flask, g, request
from flask.sessions import SecureCookieSessionInterface

from . import db

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_version(path=None):
    """Return the version string from the VERSION file, or '' if it cannot be read."""
    try:
        with open(path or os.path.join(BASE_DIR, "VERSION")) as f:
            return f.read().strip()
    except OSError:
        return ""


# read once, when the application is imported/started
APP_VERSION = read_version()


def load_secret_key(key_file=None):
    """Use SECRET_KEY from the environment, else a random key persisted to key_file."""
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    key_file = key_file or os.path.join(BASE_DIR, ".secret_key")
    if os.path.exists(key_file):
        with open(key_file) as f:
            key = f.read().strip()
        if key:
            return key
    # write to a temp file, then hard-link it into place: the link fails if another
    # process (e.g. a second gunicorn worker) won the race, so everyone uses one key
    tmp = "%s.%d.tmp" % (key_file, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_hex(32))
    try:
        os.link(tmp, key_file)
    except FileExistsError:
        pass
    finally:
        os.remove(tmp)
    with open(key_file) as f:
        return f.read().strip()


def _configure_logging(app, log_dir):
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.abspath(os.path.join(log_dir, "app.log"))
    app.logger.setLevel(logging.INFO)
    # the logger is shared across app instances; don't attach the same file twice
    if any(getattr(h, "baseFilename", None) == log_path for h in app.logger.handlers):
        return
    handler = RotatingFileHandler(log_path, maxBytes=1_000_000, backupCount=5)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    handler.setLevel(logging.INFO)
    app.logger.addHandler(handler)


class RequestSecureSessionInterface(SecureCookieSessionInterface):
    """Set the session cookie's Secure flag per request.

    SESSION_COOKIE_SECURE_MODE:
      "auto" (default): Secure only when this request arrived over HTTPS
                        (after ProxyFix, so X-Forwarded-Proto: https counts).
                        Plain HTTP on the LAN keeps working.
      "on":  always Secure.
      "off": never Secure.
    """

    def get_cookie_secure(self, app):
        mode = app.config.get("SESSION_COOKIE_SECURE_MODE", "auto")
        if mode == "on":
            return True
        if mode == "off":
            return False
        return request.is_secure


def _cookie_secure_mode(raw):
    """Map SESSION_COOKIE_SECURE env value to 'auto' (unset), 'on' or 'off'."""
    value = (raw or "").strip().lower()
    if not value or value == "auto":
        return "auto"
    if value in ("1", "true", "yes", "on"):
        return "on"
    if value in ("0", "false", "no", "off"):
        return "off"
    return "auto"


def _env_flag(name, default=False):
    """Read a boolean environment variable (1/true/yes/on)."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def create_app(config=None):
    app = Flask(
        __name__,
        template_folder=os.path.join(BASE_DIR, "templates"),
        static_folder=os.path.join(BASE_DIR, "static"),
    )
    app.secret_key = load_secret_key()
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        CSRF_ENABLED=True,
        DATABASE=os.path.join(BASE_DIR, "tests.db"),
        UPLOAD_DIR=os.path.join(BASE_DIR, "uploads"),
        LOG_DIR=os.path.join(BASE_DIR, "logs"),
        # reverse proxy (e.g. tailscale serve): trust one hop of X-Forwarded-* headers
        TRUST_PROXY=_env_flag("TRUST_PROXY"),
        # "auto": Secure cookie only on HTTPS requests; "on"/"off" force it
        SESSION_COOKIE_SECURE_MODE=_cookie_secure_mode(os.environ.get("SESSION_COOKIE_SECURE")),
    )
    scheme = os.environ.get("PREFERRED_URL_SCHEME", "").strip().lower()
    if scheme in ("http", "https"):
        app.config["PREFERRED_URL_SCHEME"] = scheme
    if config:
        app.config.update(config)
    app.config.setdefault("APP_VERSION", APP_VERSION)

    @app.context_processor
    def inject_app_version():
        return {"app_version": app.config["APP_VERSION"]}

    app.session_interface = RequestSecureSessionInterface()

    if app.config.get("TRUST_PROXY"):
        # the app also listens on the LAN over plain HTTP, so a LAN client could send
        # forged X-Forwarded-* headers; see README "Behind a reverse proxy"
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)
    _configure_logging(app, app.config["LOG_DIR"])

    from . import api, auth, main, projects, testcases, tokens, users
    for module in (auth, main, projects, testcases, users, tokens, api):
        app.register_blueprint(module.bp)

    # order matters: reject bad CSRF before touching the database
    app.before_request(auth.csrf_protect)
    app.before_request(auth.load_user)
    app.jinja_env.globals["csrf_token"] = auth.csrf_token
    from .timefmt import localtime, timezone_label
    app.jinja_env.filters["localtime"] = localtime
    app.jinja_env.globals["timezone_label"] = timezone_label
    app.teardown_appcontext(db.close_db)

    @app.after_request
    def log_request(response):
        user = g.user["username"] if g.get("user") else "anonymous"
        app.logger.info("%s %s %s %s %s", request.remote_addr, user,
                        request.method, request.path, response.status_code)
        return response

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        # same-origin: invite tokens travel in URLs, so never send them to other sites
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'self'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        return response

    api.register_error_handlers(app)

    db.init_db(app.config["DATABASE"])
    return app
