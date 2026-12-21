import os
import secrets

from flask import Flask, g, request
from flask_wtf.csrf import CSRFProtect

from . import db

csrf = CSRFProtect()


def create_app():
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    app.config.update(
        # Real secret comes from the environment; random fallback for local dev.
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.path.join(app.instance_path, "secureshop.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Set SESSION_COOKIE_SECURE=1 once the site runs over HTTPS.
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
        PERMANENT_SESSION_LIFETIME=3600,  # a session cookie older than 1 hour is refused
        MAX_CONTENT_LENGTH=1024 * 1024,   # 1 MB: no huge request bodies
    )

    csrf.init_app(app)  # every POST form must include {{ csrf_token() }}
    db.init_app(app)

    from .auth import bp as auth_bp        # Patrick
    from .shop import bp as shop_bp        # Danial
    from .orders import bp as orders_bp    # Menna
    from .admin import bp as admin_bp      # Menna
    from .account import bp as account_bp  # Patrick

    app.register_blueprint(auth_bp)
    app.register_blueprint(shop_bp)
    app.register_blueprint(orders_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(account_bp)

    from . import saml                     # Selim (Lab 8)
    saml.init_app(app)
    app.register_blueprint(saml.bp)
    # The IdP posts the SAMLResponse from its own site, so it cannot carry our CSRF token.
    # The signed response + one-time InResponseTo protect that one route instead.
    csrf.exempt(saml.acs)

    from .security import has_permission, load_user

    @app.context_processor
    def permissions():
        # Templates show links with can('manage_users'). Hiding a link is only for usability:
        # every route checks the permission again on the server.
        return {"can": lambda perm: has_permission(g.get("user"), perm)}

    @app.before_request
    def load_logged_in_user():
        # g.user available in every view and template.
        # Must return None: anything returned here would replace the page.
        load_user()

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        # Lab 9 (ZAP baseline): CSP is a second wall against XSS. No inline scripts or styles
        # anywhere, so 'unsafe-inline' is not needed. form-action 'self' stops forms posting away.
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'self'"
        )
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        # Pages can show credit, orders and 2FA keys: do not let the browser cache them.
        if not request.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    return app
