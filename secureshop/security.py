"""Shared access-control helpers. Use these on EVERY protected route.

Lab 7 (authorization models) as used in SecureShop:
- Authentication (who are you?) is auth.py. Authorization (what may you do?) is here.
- RBAC: the user's role gives a fixed set of permissions (ROLE_PERMISSIONS below).
  Routes ask for a permission, never for a role name, so a role can change in one place.
- ABAC: attributes of the account are checked on every request too:
  the account must be active and confirmed, and admin work needs 2FA switched on.
- Ownership (DAC-style): a customer only sees their own orders, see orders.py and account.py.
- Default deny: a permission that is not listed is refused.
"""
from functools import wraps

from flask import abort, flash, g, redirect, session, url_for

from .db import get_db

ROLE_PERMISSIONS = {
    "customer": set(),
    # staff run the shop but cannot touch user accounts
    "staff": {"admin_panel", "manage_products", "manage_coupons"},
    "admin": {"admin_panel", "manage_products", "manage_coupons", "manage_users", "view_security_log"},
}

# Permissions that change the shop. The user must have 2FA on to use them (ABAC rule).
NEEDS_2FA = {"manage_products", "manage_coupons", "manage_users", "view_security_log"}


def load_user():
    user_id = session.get("user_id")
    g.user = None
    if user_id is not None:
        user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        # A disabled account is logged out on its next request, not only at its next login.
        if user is not None and user["is_active"]:
            g.user = user
        else:
            session.clear()
    return g.user


def has_permission(user, permission):
    if user is None or not user["is_active"]:
        return False
    return permission in ROLE_PERMISSIONS.get(user["role"], set())


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if load_user() is None:
            flash("Please log in first.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def permission_required(permission):
    """@permission_required("manage_users") -> 403 unless the role has that permission."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = load_user()
            if user is None:
                return redirect(url_for("auth.login"))
            if not has_permission(user, permission):
                abort(403)  # checked on the server, not by hiding the link
            if permission in NEEDS_2FA and not user["totp_enabled"]:
                flash("Turn on two-factor authentication before using the admin panel.", "warning")
                return redirect(url_for("auth.totp_setup"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


# Kept so older code still reads naturally: the whole admin panel needs this permission.
admin_required = permission_required("admin_panel")
