# Security Coverage Matrix (owner: Lojain)

Screenshots go in `docs/evidence/`. Take each one through Burp (Proxy > HTTP history).

| Topic | Attack scenario in SecureShop | Root cause (in a naive app) | Defense implemented | Where in code | Evidence |
|---|---|---|---|---|---|
| SQL injection | `' UNION SELECT email, password_hash FROM users--` in the search box | User text glued into the SQL string | `?` placeholders everywhere | `shop.py` `index()`, all `db.execute` calls | `evidence/sqli-naive.png` (works on naive app, port 5001), `evidence/sqli-real.png` ("No products found") |
| XSS (reflected) | `<script>alert(1)</script>` in the search box | Output not escaped | Jinja autoescape, no `\|safe` anywhere | `templates/shop/index.html` | `evidence/xss-search.png` (script shown as text) |
| XSS (stored) | `<script>alert(1)</script>` as your name at register / account | Output not escaped | Jinja autoescape | `templates/account/profile.html`, `admin/dashboard.html` | `evidence/xss-name.png` |
| CSRF | Attacker page auto-submits a form to `/cart/add` or `/account/` | No token on forms | Flask-WTF `CSRFProtect` on every POST, `SameSite=Lax` cookie | `__init__.py` | `evidence/csrf.png` (Burp: remove `csrf_token` → 400 Bad Request) |
| Broken access control / IDOR | Log in as user A, open `/orders/<id of B's order>` | No owner check | `WHERE id = ? AND user_id = ?` → 404 | `orders.py` `view()` | `evidence/idor.png` |
| Broken access control (admin) | Normal user opens `/admin/` | Admin link hidden but route not checked | `@admin_required` → 403 | `admin.py`, `security.py` | `evidence/admin-403.png` |
| Authentication: brute force | 6 wrong passwords in Burp Intruder | No limit on attempts | Lockout after 5 failures, admin can unlock | `auth.py` `login()` | `evidence/lockout.png` |
| Authentication: passwords | Read the DB file | Plain-text passwords | Werkzeug salted hash | `auth.py` `register()` | `evidence/hashes.png` (DB Browser showing hashes) |
| Session management | Session fixation / cookie theft | Session id reused after login, JS can read cookie | `session.clear()` on login, `HttpOnly`, `SameSite=Lax` | `auth.py`, `__init__.py` | `evidence/cookie-flags.png` (Burp response headers) |
| Business logic: quantity | `quantity=-5` or `0` or `9999` in Burp | Trusting the client | int from 1 to stock on server, re-checked at checkout | `shop.py` `cart_add()`, `orders.py` `load_cart()` | `evidence/negative-qty.png` |
| Business logic: price | Change price in the request | Price taken from the form | Prices only from the DB | `orders.py` `load_cart()` | `evidence/price-tamper.png` |
| Business logic: coupon reuse | Use `WELCOME10` twice, or another user's NEWS- coupon | No usage tracking | `coupon_uses` PK (coupon, user), owner check, `max_uses` | `orders.py` `find_coupon()`, `schema.sql` | `evidence/coupon-reuse.png` |
| Business logic: overspending | Buy more than your store credit | Credit not checked, or checked outside a transaction | Check + deduct in ONE transaction, `CHECK (store_credit >= 0)` | `orders.py` `checkout()` | `evidence/no-credit.png` |
| Business logic: newsletter farming | Subscribe many times for many coupons | No limit | One subscription per email, coupon tied to user | `shop.py` `newsletter()` | `evidence/newsletter-once.png` |
