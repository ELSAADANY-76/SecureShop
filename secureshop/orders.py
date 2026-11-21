"""OWNER: Menna (Blue). Checkout with store credit, confirmation, order history.

TODO:
- recompute prices and totals from the DB on the server (never trust prices from the form)
- check store_credit >= total inside ONE transaction, then deduct and create the order
- apply coupon: active, not already used by this user (coupon_uses), within max_uses
- order pages: WHERE id = ? AND user_id = ? (stops IDOR)
"""
from flask import Blueprint, render_template

from .security import login_required

bp = Blueprint("orders", __name__, url_prefix="/orders")


@bp.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    return render_template("todo.html", feature="Checkout", owner="Menna")
