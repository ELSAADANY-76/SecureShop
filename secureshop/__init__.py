import os
import secrets

from flask import Flask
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
        # Set to True once the site runs over HTTPS.
        SESSION_COOKIE_SECURE=False,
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

    from .security import load_user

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
        return resp

    return app
