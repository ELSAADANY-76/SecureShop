# Requirements and design (owner: Lojain)

## 1. Features

| Feature | Owner | Pages |
|---|---|---|
| Registration + account confirmation | Selim | `/auth/register`, `/auth/confirm/<token>` |
| Login / logout (lockout after 5 failures) | Selim | `/auth/login`, `/auth/logout` |
| Product catalogue, search, category filter | Lojain | `/` |
| Product details | Lojain | `/product/<id>` |
| Shopping cart (add, update, remove) | Lojain | `/cart` |
| Newsletter signup → one-time 15% coupon | Lojain | `/newsletter` |
| Checkout with store credit + coupons | Selim | `/orders/checkout` |
| Order confirmation / order details | Selim | `/orders/<id>` |
| Account page: profile + own order history | Selim | `/account/` |
| Admin panel: users (unlock), products, coupons | Selim | `/admin/`, `/admin/products`, `/admin/coupons` |

## 2. Architecture

```
 Browser (Bootstrap 5 pages)
     |  HTTP, session cookie (signed, HttpOnly, SameSite=Lax), CSRF token on every POST
     v
 Flask app  (run.py -> secureshop/__init__.py)
     |-- before every request: load_user()  -> g.user
     |-- after every request: security headers (nosniff, X-Frame-Options DENY, Referrer-Policy)
     |
     |-- auth.py     register / confirm / login / logout
     |-- shop.py     catalogue / search / product / cart / newsletter
     |-- orders.py   checkout / order page
     |-- account.py  profile / my orders
     |-- admin.py    users / products / coupons      (@admin_required)
     |-- security.py login_required, admin_required
     v
 db.py  (sqlite3, ? placeholders only)
     v
 SQLite file: instance/secureshop.db   (schema.sql + seed.py)
```

## 3. Database tables

| Table | What it stores | Important rules |
|---|---|---|
| `users` | email, name, password hash, admin flag, confirmed flag, store credit, failed logins | email UNIQUE, `store_credit >= 0` |
| `products` | name, description, category, price, stock | `price > 0`, `stock >= 0` |
| `coupons` | code, % off, max uses, active, owner (for newsletter coupons) | code UNIQUE, % between 1 and 100 |
| `coupon_uses` | which user used which coupon in which order | primary key (coupon, user) = one use per user |
| `newsletter` | subscribed emails | email primary key = subscribe once |
| `orders` | user, total, coupon, date | `total >= 0` |
| `order_items` | product, quantity, unit price at time of purchase | `quantity > 0` |

Money is stored as whole piasters (4500 = 45.00 EGP) so there are no rounding errors.

## 4. Test accounts

See README: `admin@secureshop.local` / `Admin#2026pass` and `user@secureshop.local` / `User#2026pass` (500.00 EGP credit).

## 5. Libraries

Flask, Flask-WTF (CSRF), Werkzeug (password hashing), Bootstrap 5 (CSS, from jsDelivr CDN).
