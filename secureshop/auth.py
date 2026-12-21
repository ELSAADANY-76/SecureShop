<<<<<<< Updated upstream
"""OWNER: Patrick. Registration, account confirmation, login, 2FA, logout.
=======
""" Registration, account confirmation, login, logout.
>>>>>>> Stashed changes

Defenses: password hashing, generic login error (no user enumeration),
lockout after 5 failed logins, session.clear() on login (session fixation),
logout is POST only (CSRF-protected), length limits on every field (Lab 2.2).

Phase 2:
- TOTP 2FA (Labs 3 and 5). The user who is half logged in is kept in the signed session,
  never in a cookie the browser can edit (the Lab 3.1 bug was verify=carlos).
  Wrong codes are counted in the DB and lock the account after 5. A code works once.
- Risky-login check (Labs 4 and 5): hour window, z-score of the login hour, new IP.
  A risky login needs the 2FA code. Without 2FA it is blocked and logged.
"""
import secrets
import time

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from . import mfa
from .db import get_db
from .security import login_required

bp = Blueprint("auth", __name__, url_prefix="/auth")

MAX_FAILED_LOGINS = 5
MFA_TIMEOUT = 300  # seconds to type the 2FA code after the password


def client_ip():
    # request.remote_addr only. X-Forwarded-For is typed by the client, so it is not trusted.
    return request.remote_addr or "unknown"


def log_event(db, user_id, risk, result):
    db.execute(
        "INSERT INTO login_events (user_id, ip, user_agent, hour, risk, result) VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, client_ip(), request.headers.get("User-Agent", "")[:200],
         time.localtime().tm_hour, "; ".join(risk), result),
    )


def finish_login(user):
    """Swap to a brand-new session for this user (stops session fixation)."""
    cart = session.get("cart")  # keep the cart the visitor filled before logging in
    session.clear()
    session["user_id"] = user["id"]
    if cart:
        session["cart"] = cart
    flash(f"Welcome, {user['name']}!", "success")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        name = request.form.get("name", "").strip()
        password = request.form.get("password", "")

        # Lab 2.2: reject long input instead of cutting it (a cut email can turn into someone else's)
        if ("@" not in email or len(email) > 254 or not name or len(name) > 50
                or not 8 <= len(password) <= 128):
            flash("Enter a valid email (max 254 characters), a name (max 50) and a password of 8 to 128 characters.", "danger")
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
        email = request.form.get("email", "").strip().lower()[:254]
        password = request.form.get("password", "")[:128]
        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE email = ? AND auth_source = 'local'", (email,)
        ).fetchone()

        if user is not None and user["failed_logins"] >= MAX_FAILED_LOGINS:
            flash("This account is locked after 5 failed logins. Ask an admin to unlock it.", "danger")
        elif user is None or not check_password_hash(user["password_hash"], password):
            if user is not None:
                db.execute("UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?", (user["id"],))
                db.commit()
            flash("Wrong email or password.", "danger")  # same message either way
        elif not user["is_confirmed"]:
            flash("Please confirm your account first.", "warning")
        elif not user["is_active"]:
            flash("This account is disabled. Contact the shop.", "danger")
        else:
            db.execute("UPDATE users SET failed_logins = 0 WHERE id = ?", (user["id"],))
            risk = mfa.login_risk(db, user["id"], client_ip())

            if user["totp_enabled"]:
                # Password is right, but the user is NOT logged in yet. Only the server-signed
                # session knows who is waiting for 2FA.
                log_event(db, user["id"], risk, "mfa_required")
                db.commit()
                cart = session.get("cart")
                session.clear()
                session["mfa_user_id"] = user["id"]
                session["mfa_started"] = int(time.time())
                if cart:
                    session["cart"] = cart
                return redirect(url_for("auth.two_factor"))

            if risk:
                # Lab 4/5 decision: a risky login needs a second factor. There is none, so block.
                log_event(db, user["id"], risk, "blocked")
                db.commit()
                flash("This sign-in looks unusual (" + "; ".join(risk) + ") and was blocked. "
                      "Sign in from your usual device and hours, then turn on 2FA in your account.", "danger")
                return render_template("auth/login.html")

            log_event(db, user["id"], risk, "ok")
            db.commit()
            finish_login(user)
            return redirect(url_for("shop.index"))

    return render_template("auth/login.html")


@bp.route("/2fa", methods=["GET", "POST"])
def two_factor():
    user_id = session.get("mfa_user_id")
    started = session.get("mfa_started", 0)
    if user_id is None or time.time() - started > MFA_TIMEOUT:
        session.pop("mfa_user_id", None)
        flash("Log in with your password first.", "warning")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None or not user["totp_enabled"] or user["failed_logins"] >= MAX_FAILED_LOGINS:
            session.clear()
            flash("Log in again.", "warning")
            return redirect(url_for("auth.login"))

        step = mfa.verify(user["totp_secret"], request.form.get("code"), user["totp_last_step"])
        if step is None:
            fails = user["mfa_failed"] + 1
            if fails >= mfa.MAX_MFA_FAILS:
                # Brute force of the 6-digit code (Lab 3.1 Intruder step) stops here.
                db.execute("UPDATE users SET mfa_failed = 0, failed_logins = ? WHERE id = ?",
                           (MAX_FAILED_LOGINS, user_id))
                log_event(db, user_id, [], "mfa_failed")
                db.commit()
                session.clear()
                flash("Too many wrong codes. The account is locked; ask an admin to unlock it.", "danger")
                return redirect(url_for("auth.login"))
            db.execute("UPDATE users SET mfa_failed = ? WHERE id = ?", (fails, user_id))
            db.commit()
            flash(f"Wrong code. Tries left: {mfa.MAX_MFA_FAILS - fails}.", "danger")
            return render_template("auth/two_factor.html")

        db.execute("UPDATE users SET mfa_failed = 0, totp_last_step = ? WHERE id = ?", (step, user_id))
        log_event(db, user_id, [], "mfa_ok")
        db.commit()
        finish_login(user)
        return redirect(url_for("shop.index"))

    return render_template("auth/two_factor.html")


@bp.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def totp_setup():
    db = get_db()
    user = g.user
    if user["auth_source"] != "local":
        flash("Single sign-on accounts use the 2FA of their identity provider.", "info")
        return redirect(url_for("account.profile"))

    if request.method == "POST":
        action = request.form.get("action")
        step = mfa.verify(user["totp_secret"] or "", request.form.get("code"), user["totp_last_step"]) \
            if user["totp_secret"] else None
        if step is None:
            flash("That code is not right. Check the time on your phone and try again.", "danger")
        elif action == "enable" and not user["totp_enabled"]:
            db.execute("UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?", (step, user["id"]))
            db.commit()
            flash("Two-factor authentication is on.", "success")
            return redirect(url_for("account.profile"))
        elif action == "disable" and user["totp_enabled"]:
            # Turning 2FA off needs a valid code too, so a stolen session cannot remove it.
            db.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_step = 0 WHERE id = ?",
                       (user["id"],))
            db.commit()
            flash("Two-factor authentication is off.", "info")
            return redirect(url_for("account.profile"))
        return redirect(url_for("auth.totp_setup"))

    if not user["totp_enabled"] and not user["totp_secret"]:
        # The secret is kept on the server only. It is shown once, on this page.
        db.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (mfa.new_secret(), user["id"]))
        db.commit()
        user = db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()

    uri = mfa.provisioning_uri(user["totp_secret"], user["email"])
    return render_template("auth/totp_setup.html", user=user,
                           qr=None if user["totp_enabled"] else mfa.qr_svg_data_uri(uri),
                           secret=None if user["totp_enabled"] else user["totp_secret"])


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You are logged out.", "info")
    return redirect(url_for("shop.index"))
