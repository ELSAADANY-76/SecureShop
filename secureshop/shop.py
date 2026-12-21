<<<<<<< Updated upstream
"""OWNER: Danial. Catalogue, search/filter, product page, cart, newsletter coupon.
=======
"""Catalogue, search/filter, product page, cart, newsletter coupon.
>>>>>>> Stashed changes

Defenses: every query uses ? placeholders (SQL injection), all output goes through
Jinja autoescape and never |safe (XSS), cart quantity must be a whole number from 1
to stock (business logic), cart POSTs are CSRF-protected, one newsletter coupon per user.

The cart lives in the session as session["cart"] = {"<product_id>": quantity}.
orders.py (Selim) reads this same format at checkout and re-prices everything from the DB.
"""
import secrets

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from .db import get_db
from .security import login_required

bp = Blueprint("shop", __name__)

NEWSLETTER_PERCENT_OFF = 15


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@bp.route("/")
def index():
    db = get_db()
    q = request.args.get("q", "").strip()[:100]
    category = request.args.get("category", "").strip()

    sql = "SELECT id, name, description, category, price, stock FROM products WHERE is_active = 1"
    params = []
    if q:
        # The search text goes in params, NEVER into the SQL string itself.
        sql += " AND (name LIKE ? OR description LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
    if category:
        sql += " AND category = ?"
        params.append(category)
    sql += " ORDER BY name"  # only fixed text is ever added to sql; user text is only in params
    products = db.execute(sql, params).fetchall()

    categories = [r["category"] for r in db.execute("SELECT DISTINCT category FROM products WHERE is_active = 1 ORDER BY category")]
    subscribed = g.user is not None and db.execute(
        "SELECT 1 FROM newsletter WHERE email = ?", (g.user["email"],)
    ).fetchone() is not None
    return render_template(
        "shop/index.html", products=products, q=q, category=category,
        categories=categories, subscribed=subscribed,
    )


@bp.route("/product/<int:product_id>")
def product(product_id):
    p = get_db().execute("SELECT * FROM products WHERE id = ? AND is_active = 1", (product_id,)).fetchone()
    if p is None:
        abort(404)
    return render_template("shop/product.html", p=p)


@bp.route("/cart")
def cart():
    db = get_db()
    rows, total = [], 0
    for pid, qty in session.get("cart", {}).items():
        p = db.execute("SELECT id, name, price, stock FROM products WHERE id = ? AND is_active = 1", (to_int(pid),)).fetchone()
        if p is not None:
            rows.append({"product": p, "qty": qty, "line": p["price"] * qty})
            total += p["price"] * qty
    return render_template("shop/cart.html", rows=rows, total=total)


@bp.route("/cart/add", methods=["POST"])
def cart_add():
    pid = to_int(request.form.get("product_id"))
    qty = to_int(request.form.get("quantity", 1))
    p = get_db().execute("SELECT id, stock FROM products WHERE id = ? AND is_active = 1", (pid,)).fetchone()
    if p is None:
        abort(404)
    cart = session.get("cart", {})
    new_qty = cart.get(str(pid), 0) + (qty or 0)
    if qty is None or qty < 1 or new_qty > p["stock"]:  # no zero, no negatives, not more than stock
        flash(f"Quantity must be a whole number from 1 to {p['stock']} in total.", "danger")
        return redirect(url_for("shop.product", product_id=pid))
    cart[str(pid)] = new_qty
    session["cart"] = cart
    flash("Added to cart.", "success")
    return redirect(url_for("shop.cart"))


@bp.route("/cart/update", methods=["POST"])
def cart_update():
    pid = to_int(request.form.get("product_id"))
    qty = to_int(request.form.get("quantity"))
    p = get_db().execute("SELECT stock FROM products WHERE id = ? AND is_active = 1", (pid,)).fetchone()
    cart = session.get("cart", {})
    if p is None or str(pid) not in cart:
        abort(404)
    if qty is None or qty < 1 or qty > p["stock"]:
        flash(f"Quantity must be a whole number from 1 to {p['stock']}.", "danger")
    else:
        cart[str(pid)] = qty
        session["cart"] = cart
    return redirect(url_for("shop.cart"))


@bp.route("/cart/remove", methods=["POST"])
def cart_remove():
    cart = session.get("cart", {})
    cart.pop(str(to_int(request.form.get("product_id"))), None)
    session["cart"] = cart
    return redirect(url_for("shop.cart"))


@bp.route("/newsletter", methods=["POST"])
@login_required
def newsletter():
    db = get_db()
    email = g.user["email"]
    if db.execute("SELECT 1 FROM newsletter WHERE email = ?", (email,)).fetchone():
        flash("You are already subscribed.", "info")  # stops farming unlimited coupons
        return redirect(url_for("shop.index"))
    code = "NEWS-" + secrets.token_hex(4).upper()  # random, can't be guessed
    db.execute("INSERT INTO newsletter (email) VALUES (?)", (email,))
    db.execute(
        "INSERT INTO coupons (code, percent_off, max_uses, owner_user_id) VALUES (?, ?, 1, ?)",
        (code, NEWSLETTER_PERCENT_OFF, g.user["id"]),  # only this user, only once
    )
    db.commit()
    flash(f"Subscribed! Your one-time {NEWSLETTER_PERCENT_OFF}% coupon: {code}", "success")
    return redirect(url_for("shop.index"))
