"""OWNER: Selim. Registration, account confirmation, login, logout.

Defenses: password hashing, generic login error (no user enumeration),
lockout after 5 failed logins, session.clear() on login (session fixation),
logout is POST only (CSRF-protected).
"""
import secrets

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db

bp = Blueprint("auth", __name__, url_prefix="/auth")

MAX_FAILED_LOGINS = 5


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        name = request.form.get("name", "").strip()
        password = request.form.get("password", "")

        if "@" not in email or not name or len(name) > 50 or len(password) < 8:
            flash("Enter a valid email, a name (max 50 characters) and a password of 8+ characters.", "danger")
            return render_template("auth/register.html")

        db = get_db()
        token = secrets.token_urlsafe(32)
        try:
            db.execute(
                "INSERT INTO users (email, name, password_hash, confirm_token) VALUES (?, ?, ?, ?)",
                (email, name, generate_password_hash(password), token),
            )
            db.commit()
        except db.IntegrityError:
            flash("That email is already registered.", "danger")
            return render_template("auth/register.html")

        # There is no email server in this project, so the link is shown on screen.
        link = url_for("auth.confirm", token=token, _external=True)
        flash(f"Account created. Confirm it by opening this link: {link}", "info")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html")


@bp.route("/confirm/<token>")
def confirm(token):
    db = get_db()
    user = db.execute("SELECT id FROM users WHERE confirm_token = ?", (token,)).fetchone()
    if user is None:
        flash("Invalid or already used confirmation link.", "danger")
    else:
        db.execute("UPDATE users SET is_confirmed = 1, confirm_token = NULL WHERE id = ?", (user["id"],))
        db.commit()
        flash("Account confirmed. You can log in now.", "success")
    return redirect(url_for("auth.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if user is not None and user["failed_logins"] >= MAX_FAILED_LOGINS:
            flash("This account is locked after 5 failed logins. Ask an admin to unlock it.", "danger")
        elif user is None or not check_password_hash(user["password_hash"], password):
            if user is not None:
                db.execute("UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?", (user["id"],))
                db.commit()
            flash("Wrong email or password.", "danger")  # same message either way
        elif not user["is_confirmed"]:
            flash("Please confirm your account first.", "warning")
        else:
            db.execute("UPDATE users SET failed_logins = 0 WHERE id = ?", (user["id"],))
            db.commit()
            cart = session.get("cart")  # keep the cart the visitor filled before logging in
            session.clear()  # new session on login: stops session fixation
            session["user_id"] = user["id"]
            if cart:
                session["cart"] = cart
            flash(f"Welcome, {user['name']}!", "success")
            return redirect(url_for("shop.index"))

    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You are logged out.", "info")
    return redirect(url_for("shop.index"))
