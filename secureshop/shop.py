"""OWNER: Danial (Blue). Catalogue, search/filter, cart, coupons, newsletter.

The product list below already works so you can see the site running.
TODO:
- product detail page /product/<int:id>
- search ?q= and ?category= using ? placeholders (LIKE ? with '%' + q + '%' as the parameter)
- cart in session: add/remove/update; quantity must be an int between 1 and stock
- newsletter signup issues a one-time coupon tied to that user
"""
from flask import Blueprint, render_template

from .db import get_db
from .security import load_user

bp = Blueprint("shop", __name__)


@bp.route("/")
def index():
    load_user()
    products = get_db().execute(
        "SELECT id, name, description, category, price, stock FROM products ORDER BY name"
    ).fetchall()
    return render_template("shop/index.html", products=products)
