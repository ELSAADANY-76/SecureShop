"""OWNER: Patrick (Blue). View/update profile, view OWN orders only.

TODO: every query filters by g.user["id"] from the session, never by an id from the URL/form.
"""
from flask import Blueprint, render_template

from .security import login_required

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/")
@login_required
def profile():
    return render_template("todo.html", feature="Account page", owner="Patrick")
