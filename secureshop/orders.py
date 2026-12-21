"""OWNER: Menna. Checkout with store credit, order confirmation page.

Defenses: prices and totals come from the DB (never from the form), quantity re-checked
against stock, coupon checked (active, owner, one use per user, max_uses), credit check +
deduction + order creation in ONE transaction, order page filtered by user_id (stops IDOR).
"""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from .db import get_db
from .security import login_required

bp = Blueprint("orders", __name__, url_prefix="/orders")


def load_cart(db):
    """Read session["cart"] = {"<product_id>": quantity} and price it from the DB."""
    items, total = [], 0
    for pid, qty in session.get("cart", {}).items():
        try:
            pid, qty = int(pid), int(qty)
        except (TypeError, ValueError):
            continue
        p = db.execute("SELECT id, name, price, stock FROM products WHERE id = ? AND is_active = 1", (pid,)).fetchone()
        if p is not None and 1 <= qty <= p["stock"]:
            items.append({"product": p, "qty": qty, "line": p["price"] * qty})
            total += p["price"] * qty
    return items, total


def find_coupon(db, code, user_id):
    """Return the coupon row if this user may use it, else None."""
    coupon = db.execute(
        "SELECT * FROM coupons WHERE code = ? AND active = 1"
        " AND (owner_user_id IS NULL OR owner_user_id = ?)",
        (code, user_id),
    ).fetchone()
    if coupon is None:
        return None
    used_by_me = db.execute(
        "SELECT 1 FROM coupon_uses WHERE coupon_id = ? AND user_id = ?", (coupon["id"], user_id)
    ).fetchone()
    total_uses = db.execute(
        "SELECT COUNT(*) FROM coupon_uses WHERE coupon_id = ?", (coupon["id"],)
    ).fetchone()[0]
    if used_by_me or total_uses >= coupon["max_uses"]:
        return None
    return coupon


@bp.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    db = get_db()
    items, total = load_cart(db)

    if request.method == "GET":
        return render_template("orders/checkout.html", items=items, total=total)

    if not items:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("shop.index"))

    coupon = None
    code = request.form.get("coupon", "").strip()
    if code:
        coupon = find_coupon(db, code, g.user["id"])
        if coupon is None:
            flash("This coupon is invalid or already used.", "danger")
            return redirect(url_for("orders.checkout"))
        total = total * (100 - coupon["percent_off"]) // 100

    try:
        db.execute("BEGIN IMMEDIATE")  # lock the DB: all steps below happen together or not at all
        credit = db.execute(
            "SELECT store_credit FROM users WHERE id = ?", (g.user["id"],)
        ).fetchone()[0]
        if credit < total:
            db.rollback()
            flash("You don't have enough store credit for this order.", "danger")
            return redirect(url_for("orders.checkout"))

        db.execute("UPDATE users SET store_credit = store_credit - ? WHERE id = ?", (total, g.user["id"]))
        cur = db.execute(
            "INSERT INTO orders (user_id, total, coupon_id) VALUES (?, ?, ?)",
            (g.user["id"], total, coupon["id"] if coupon else None),
        )
        order_id = cur.lastrowid
        for item in items:
            p = item["product"]
            db.execute(
                "INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (?, ?, ?, ?)",
                (order_id, p["id"], item["qty"], p["price"]),
            )
            # CHECK (stock >= 0) in schema.sql makes this fail if someone else bought it first
            db.execute("UPDATE products SET stock = stock - ? WHERE id = ?", (item["qty"], p["id"]))
        if coupon:
            db.execute(
                "INSERT INTO coupon_uses (coupon_id, user_id, order_id) VALUES (?, ?, ?)",
                (coupon["id"], g.user["id"], order_id),
            )
        db.commit()
    except db.Error:
        db.rollback()
        flash("The order failed and nothing was charged. Please try again.", "danger")
        return redirect(url_for("orders.checkout"))

    session.pop("cart", None)
    flash("Order placed!", "success")
    return redirect(url_for("orders.view", order_id=order_id))


@bp.route("/<int:order_id>")
@login_required
def view(order_id):
    db = get_db()
    order = db.execute(
        "SELECT o.*, c.code AS coupon_code FROM orders o LEFT JOIN coupons c ON c.id = o.coupon_id"
        " WHERE o.id = ? AND o.user_id = ?",  # only YOUR orders: stops IDOR
        (order_id, g.user["id"]),
    ).fetchone()
    if order is None:
        abort(404)
    items = db.execute(
        "SELECT p.name, oi.quantity, oi.unit_price FROM order_items oi"
        " JOIN products p ON p.id = oi.product_id WHERE oi.order_id = ?",
        (order_id,),
    ).fetchall()
    return render_template("orders/view.html", order=order, items=items)
