"""OWNER: Menna. Manage users, products, coupons, and read the security log.

Every route asks for a permission (RBAC, security.py), checked on the server.
Staff can manage products and coupons. Only admins can manage users and read the log.
Every form has a CSRF token. Numbers from forms are parsed and range-checked here.
"""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .security import ROLE_PERMISSIONS, has_permission, permission_required

bp = Blueprint("admin", __name__, url_prefix="/admin")

MAX_CREDIT_CHANGE = 10_000_000  # 100,000.00 EGP in piasters: stops typos and overflow tricks


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@bp.route("/")
@permission_required("admin_panel")
def dashboard():
    # Send each role to the first page it may open.
    if has_permission(g.user, "manage_users"):
        return redirect(url_for("admin.users"))
    return redirect(url_for("admin.products"))


@bp.route("/users")
@permission_required("manage_users")
def users():
    rows = get_db().execute(
        "SELECT id, email, name, role, is_active, is_confirmed, auth_source, store_credit,"
        " failed_logins, totp_enabled FROM users ORDER BY id"
    ).fetchall()
    return render_template("admin/dashboard.html", users=rows, roles=list(ROLE_PERMISSIONS))


def load_target(db, user_id):
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    return target


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@permission_required("manage_users")
def unlock_user(user_id):
    db = get_db()
    load_target(db, user_id)
    db.execute("UPDATE users SET failed_logins = 0, mfa_failed = 0 WHERE id = ?", (user_id,))
    db.commit()
    flash("User unlocked.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@permission_required("manage_users")
def set_role(user_id):
    db = get_db()
    target = load_target(db, user_id)
    role = request.form.get("role", "")
    if role not in ROLE_PERMISSIONS:  # allow-list, not whatever the form says
        flash("Unknown role.", "danger")
    elif target["id"] == g.user["id"]:
        flash("You cannot change your own role.", "danger")  # stops the last admin locking everyone out
    elif target["auth_source"] != "local" and role != "customer":
        flash("Single sign-on accounts stay customers.", "danger")
    else:
        db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        db.commit()
        flash(f"Role set to {role}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/active", methods=["POST"])
@permission_required("manage_users")
def set_active(user_id):
    db = get_db()
    target = load_target(db, user_id)
    if target["id"] == g.user["id"]:
        flash("You cannot disable your own account.", "danger")
    else:
        db.execute("UPDATE users SET is_active = ? WHERE id = ?", (0 if target["is_active"] else 1, user_id))
        db.commit()
        flash("Account " + ("disabled." if target["is_active"] else "enabled."), "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/credit", methods=["POST"])
@permission_required("manage_users")
def add_credit(user_id):
    db = get_db()
    load_target(db, user_id)
    amount = to_int(request.form.get("amount"))  # piasters, may be negative to take credit back
    if amount is None or amount == 0 or abs(amount) > MAX_CREDIT_CHANGE:
        flash("Amount must be a whole number of piasters, not 0, at most 10,000,000.", "danger")
        return redirect(url_for("admin.users"))
    try:
        # CHECK (store_credit >= 0) in schema.sql refuses taking more than the user has.
        db.execute("UPDATE users SET store_credit = store_credit + ? WHERE id = ?", (amount, user_id))
        db.commit()
        flash("Store credit updated.", "success")
    except db.IntegrityError:
        db.rollback()
        flash("Credit cannot go below 0.", "danger")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/reset-2fa", methods=["POST"])
@permission_required("manage_users")
def reset_2fa(user_id):
    db = get_db()
    load_target(db, user_id)
    db.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_step = 0, mfa_failed = 0"
               " WHERE id = ?", (user_id,))
    db.commit()
    flash("2FA reset. The user can set it up again from their account page.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/security-log")
@permission_required("view_security_log")
def security_log():
    rows = get_db().execute(
        "SELECT e.*, u.email FROM login_events e JOIN users u ON u.id = e.user_id"
        " ORDER BY e.id DESC LIMIT 200"
    ).fetchall()
    return render_template("admin/security_log.html", events=rows)


@bp.route("/products", methods=["GET", "POST"])
@permission_required("manage_products")
def products():
    db = get_db()
    if request.method == "POST":
        f, error = read_product_form()
        if error:
            flash(error, "danger")
        else:
            db.execute(
                "INSERT INTO products (name, description, category, price, stock) VALUES (?, ?, ?, ?, ?)",
                (f["name"], f["description"], f["category"], f["price"], f["stock"]),
            )
            db.commit()
            flash("Product added.", "success")
        return redirect(url_for("admin.products"))
    rows = db.execute("SELECT * FROM products WHERE is_active = 1 ORDER BY id").fetchall()
    return render_template("admin/products.html", products=rows)


def read_product_form():
    """Return (fields, error). Lengths and numbers are checked on the server."""
    f = {
        "name": request.form.get("name", "").strip(),
        "description": request.form.get("description", "").strip(),
        "category": request.form.get("category", "").strip(),
        "price": to_int(request.form.get("price")),  # in piasters, e.g. 4500 = 45.00 EGP
        "stock": to_int(request.form.get("stock")),
    }
    if (not f["name"] or len(f["name"]) > 100 or not f["description"] or len(f["description"]) > 1000
            or not f["category"] or len(f["category"]) > 50):
        return f, "Name (max 100), description (max 1000) and category (max 50) are required."
    if f["price"] is None or not 0 < f["price"] <= 100_000_000 or f["stock"] is None or not 0 <= f["stock"] <= 100_000:
        return f, "Price must be 1 to 100,000,000 piasters and stock 0 to 100,000."
    return f, None


@bp.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
@permission_required("manage_products")
def edit_product(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE id = ? AND is_active = 1", (product_id,)).fetchone()
    if product is None:
        abort(404)
    if request.method == "POST":
        f, error = read_product_form()
        if error:
            flash(error, "danger")
            return redirect(url_for("admin.edit_product", product_id=product_id))
        # Old orders keep their own unit_price, so changing the price never changes past orders.
        db.execute(
            "UPDATE products SET name = ?, description = ?, category = ?, price = ?, stock = ? WHERE id = ?",
            (f["name"], f["description"], f["category"], f["price"], f["stock"], product_id),
        )
        db.commit()
        flash("Product saved.", "success")
        return redirect(url_for("admin.products"))
    return render_template("admin/product_edit.html", product=product)


@bp.route("/products/<int:product_id>/stock", methods=["POST"])
@permission_required("manage_products")
def update_stock(product_id):
    stock = to_int(request.form.get("stock"))
    if stock is None or not 0 <= stock <= 100_000:
        flash("Stock must be 0 to 100,000.", "danger")
    else:
        db = get_db()
        db.execute("UPDATE products SET stock = ? WHERE id = ? AND is_active = 1", (stock, product_id))
        db.commit()
        flash("Stock updated.", "success")
    return redirect(url_for("admin.products"))


@bp.route("/products/<int:product_id>/delete", methods=["POST"])
@permission_required("manage_products")
def delete_product(product_id):
    db = get_db()
    # Hide it instead of deleting the row: order history still points at it.
    db.execute("UPDATE products SET is_active = 0 WHERE id = ?", (product_id,))
    db.commit()
    flash("Product removed from the shop.", "success")
    return redirect(url_for("admin.products"))


@bp.route("/coupons", methods=["GET", "POST"])
@permission_required("manage_coupons")
def coupons():
    db = get_db()
    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        percent = to_int(request.form.get("percent_off"))
        max_uses = to_int(request.form.get("max_uses"))
        if (not code or len(code) > 30 or not code.replace("-", "").isalnum() or percent is None
                or not 1 <= percent <= 100 or max_uses is None or not 1 <= max_uses <= 100_000):
            flash("Code: letters, digits and - (max 30). Percent 1 to 100. Max uses 1 to 100,000.", "danger")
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
@permission_required("manage_coupons")
def disable_coupon(coupon_id):
    db = get_db()
    db.execute("UPDATE coupons SET active = 0 WHERE id = ?", (coupon_id,))
    db.commit()
    flash("Coupon disabled.", "success")
    return redirect(url_for("admin.coupons"))
