"""OWNER: Patrick (Blue). Registration, account confirmation, login, logout.

TODO:
- register: validate email/password, hash with generate_password_hash, create confirm_token
- confirm/<token>: set is_confirmed = 1
- login: check_password_hash, refuse unconfirmed users, lock after 5 failed tries,
  session.clear() BEFORE setting session["user_id"] (prevents session fixation)
- logout: POST only, session.clear()
"""
from flask import Blueprint, render_template

bp = Blueprint("auth", __name__, url_prefix="/auth")


@bp.route("/login", methods=["GET", "POST"])
def login():
    return render_template("todo.html", feature="Login", owner="Patrick")


@bp.route("/register", methods=["GET", "POST"])
def register():
    return render_template("todo.html", feature="Registration", owner="Patrick")


@bp.route("/logout", methods=["POST"])
def logout():
    return render_template("todo.html", feature="Logout", owner="Patrick")
