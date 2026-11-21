"""OWNER: Menna (Blue). Manage users, products, coupons.

Every route here MUST use @admin_required. Every form needs {{ csrf_token() }}.
"""
from flask import Blueprint, render_template

from .security import admin_required

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/")
@admin_required
def dashboard():
    return render_template("todo.html", feature="Admin panel", owner="Menna")
