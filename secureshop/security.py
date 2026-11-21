"""Shared access-control helpers. Use these on EVERY protected route."""
from functools import wraps

from flask import abort, flash, g, redirect, session, url_for

from .db import get_db


def load_user():
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
    else:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return g.user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if load_user() is None:
            flash("Please log in first.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = load_user()
        if user is None:
            return redirect(url_for("auth.login"))
        if not user["is_admin"]:
            abort(403)  # checked on the server, not by hiding the link
        return view(*args, **kwargs)
    return wrapped
