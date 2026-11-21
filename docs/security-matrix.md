# Security Coverage Matrix (owner: Hossam)

| Topic | Attack scenario in SecureShop | Root cause | Defense implemented | Where in code | Evidence |
|---|---|---|---|---|---|
| SQL injection | `' OR 1=1--` in search box | String-built SQL | `?` placeholders everywhere | `shop.py` | |
| XSS | `<script>` in profile name | Unescaped output | Jinja autoescape, no `|safe` | templates | |
| CSRF | Hidden form on attacker page buys/updates profile | No token | Flask-WTF CSRFProtect | `__init__.py` | |
| Broken access control / IDOR | Change order id in URL | No owner check | `WHERE id=? AND user_id=?`, `@admin_required` | `orders.py`, `security.py` | |
| Auth / sessions | Brute force, session fixation | No lockout, session reused | Lockout, `session.clear()` on login, HttpOnly cookie | `auth.py` | |
| Business logic | Negative quantity, coupon reuse, overspending credit | Trusting client values | Server-side checks + DB CHECK constraints | `shop.py`, `orders.py`, `schema.sql` | |
