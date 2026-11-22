# Threat model (owner: Lojain)

## Assets (what an attacker wants)

| Asset | Why it matters |
|---|---|
| User accounts and passwords | Taking over an account lets the attacker spend that user's credit and see their orders |
| Store credit balances | This is real money inside the shop |
| Orders and order history | Private data: what a user bought and when |
| Coupon codes | Free money if they can be reused, guessed or used by the wrong person |
| Admin access | Full control: users, products, prices, coupons |
| Product stock and prices | Changing them breaks the shop and causes losses |

## Attackers

| Attacker | What they can do |
|---|---|
| Anonymous visitor | Reach every public page and form: search, product pages, cart, register, login |
| Logged-in normal user | Everything above, plus account, checkout and orders. Tries to reach other users' data or admin pages |
| Attacker hosting a malicious page | Cannot log in as the victim, but can make the victim's browser send requests to SecureShop (CSRF) |

## Entry points

Every place where data from the outside enters the app.

| # | Entry point | Who can reach it | Possible attack | Defense in SecureShop |
|---|---|---|---|---|
| 1 | `GET /?q=` search box | anyone | SQL injection, reflected XSS | `?` placeholders in `shop.index`, Jinja autoescape |
| 2 | `GET /?category=` filter | anyone | SQL injection | `?` placeholder |
| 3 | `GET /product/<id>` | anyone | SQL injection, reading hidden data | `<int:id>` route + `?` placeholder, 404 if missing |
| 4 | `POST /cart/add` product_id, quantity | anyone | negative / zero / huge quantity, CSRF | whole number from 1 to stock, CSRF token |
| 5 | `POST /cart/update`, `/cart/remove` | anyone | same as above | same checks, CSRF token |
| 6 | `session["cart"]` cookie | anyone | tampering with quantities or prices | cookie is signed with SECRET_KEY; checkout re-checks quantity and takes prices from the DB |
| 7 | `POST /auth/register` email, name, password | anyone | SQL injection, stored XSS in name, weak passwords, duplicate accounts | placeholders, autoescape, 8+ char password, UNIQUE email |
| 8 | `GET /auth/confirm/<token>` | anyone | guessing tokens | 32-byte random token, deleted after use |
| 9 | `POST /auth/login` | anyone | brute force, SQL injection, user enumeration, session fixation | lockout after 5 tries, placeholders, same error message, `session.clear()` |
| 10 | `POST /auth/logout` | logged-in | CSRF logout | POST only + CSRF token |
| 11 | `POST /account/` name | logged-in | stored XSS, changing another user's name (IDOR) | autoescape, `WHERE id = g.user.id` |
| 12 | `POST /newsletter` | logged-in | getting unlimited coupons | one subscription per email, coupon tied to that user, `max_uses = 1` |
| 13 | `POST /orders/checkout` coupon | logged-in | coupon reuse, using someone else's coupon, overspending credit, race condition | `coupon_uses` primary key, owner check, credit check + deduction in ONE transaction, `CHECK (store_credit >= 0)` |
| 14 | `GET /orders/<id>` | logged-in | IDOR: reading other users' orders | `WHERE id = ? AND user_id = ?` → 404 |
| 15 | `/admin/*` (users, products, coupons) | admin only | normal user opening admin URLs, CSRF on admin forms, bad values | `@admin_required` on every route (403), CSRF token, server-side int/range checks |
| 16 | Session cookie | anyone | stealing it with JavaScript, sending it cross-site | `HttpOnly`, `SameSite=Lax` |
