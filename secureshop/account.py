<<<<<<< Updated upstream
"""OWNER: Patrick. View/update profile, view OWN orders only.
=======
""" View/update profile, view OWN orders only.
>>>>>>> Stashed changes

Every query uses g.user["id"] from the session, never an id from the URL or form (stops IDOR).
"""
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .security import login_required

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name or len(name) > 50:
            flash("Name must be 1 to 50 characters.", "danger")
        else:
            db.execute("UPDATE users SET name = ? WHERE id = ?", (name, g.user["id"]))
            db.commit()
            flash("Profile updated.", "success")
        return redirect(url_for("account.profile"))

    orders = db.execute(
        "SELECT id, total, created_at FROM orders WHERE user_id = ? ORDER BY id DESC",
        (g.user["id"],),
    ).fetchall()
    # Users can spot a login that was not them (Lab 4 idea: the owner knows their own pattern).
    logins = db.execute(
        "SELECT created_at, ip, risk, result FROM login_events WHERE user_id = ? ORDER BY id DESC LIMIT 5",
        (g.user["id"],),
    ).fetchall()
    return render_template("account/profile.html", orders=orders, logins=logins)
