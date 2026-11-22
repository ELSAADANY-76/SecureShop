"""OWNER: Selim. Manage users, products, coupons.

Every route uses @admin_required (checked on the server). Every form has a CSRF token.
"""
from flask import Blueprint, flash, redirect, render_template, request, url_for

from .db import get_db
from .security import admin_required

bp = Blueprint("admin", __name__, url_prefix="/admin")


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@bp.route("/")
@admin_required
def dashboard():
    users = get_db().execute(
        "SELECT id, email, name, is_admin, is_confirmed, store_credit, failed_logins FROM users ORDER BY id"
    ).fetchall()
    return render_template("admin/dashboard.html", users=users)


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@admin_required
def unlock_user(user_id):
    db = get_db()
    db.execute("UPDATE users SET failed_logins = 0 WHERE id = ?", (user_id,))
    db.commit()
    flash("User unlocked.", "success")
    return redirect(url_for("admin.dashboard"))


@bp.route("/products", methods=["GET", "POST"])
@admin_required
def products():
    db = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        category = request.form.get("category", "").strip()
        price = to_int(request.form.get("price"))  # in piasters, e.g. 4500 = 45.00 EGP
        stock = to_int(request.form.get("stock"))
        if not name or not description or not category or price is None or price <= 0 or stock is None or stock < 0:
            flash("Fill every field. Price must be above 0 and stock 0 or more.", "danger")
        else:
            db.execute(
                "INSERT INTO products (name, description, category, price, stock) VALUES (?, ?, ?, ?, ?)",
                (name, description, category, price, stock),
            )
            db.commit()
            flash("Product added.", "success")
        return redirect(url_for("admin.products"))
    rows = db.execute("SELECT * FROM products ORDER BY id").fetchall()
    return render_template("admin/products.html", products=rows)


@bp.route("/products/<int:product_id>/stock", methods=["POST"])
@admin_required
def update_stock(product_id):
    stock = to_int(request.form.get("stock"))
    if stock is None or stock < 0:
        flash("Stock must be 0 or more.", "danger")
    else:
        db = get_db()
        db.execute("UPDATE products SET stock = ? WHERE id = ?", (stock, product_id))
        db.commit()
        flash("Stock updated.", "success")
    return redirect(url_for("admin.products"))


@bp.route("/coupons", methods=["GET", "POST"])
@admin_required
def coupons():
    db = get_db()
    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        percent = to_int(request.form.get("percent_off"))
        max_uses = to_int(request.form.get("max_uses"))
        if not code or percent is None or not 1 <= percent <= 100 or max_uses is None or max_uses < 1:
            flash("Code is required, percent must be 1 to 100, max uses at least 1.", "danger")
        else:
            try:
                db.execute(
                    "INSERT INTO coupons (code, percent_off, max_uses) VALUES (?, ?, ?)",
                    (code, percent, max_uses),
                )
                db.commit()
                flash("Coupon added.", "success")
            except db.IntegrityError:
                flash("That coupon code already exists.", "danger")
        return redirect(url_for("admin.coupons"))
    rows = db.execute(
        "SELECT c.*, (SELECT COUNT(*) FROM coupon_uses u WHERE u.coupon_id = c.id) AS uses"
        " FROM coupons c ORDER BY c.id"
    ).fetchall()
    return render_template("admin/coupons.html", coupons=rows)


@bp.route("/coupons/<int:coupon_id>/disable", methods=["POST"])
@admin_required
def disable_coupon(coupon_id):
    db = get_db()
    db.execute("UPDATE coupons SET active = 0 WHERE id = ?", (coupon_id,))
    db.commit()
    flash("Coupon disabled.", "success")
    return redirect(url_for("admin.coupons"))
