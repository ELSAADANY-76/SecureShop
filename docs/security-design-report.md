# SecureShop: Security Design Report

CET431 Software Security, Fall 2026 · Phase 2
Team: Selim, Lojain, Hossam (Red Team) · Patrick, Danial, Menna (Blue Team)
Owner of this report: Lojain

## 1. Purpose and scope

SecureShop is a small e-commerce site: registration with confirmation, login (password, 2FA, or SAML
single sign-on), a product catalogue with search, a cart, coupons and a newsletter coupon, checkout
with store credit, order history, an account page, and an admin panel for users, products, coupons
and a security log.

This report gives the threat model (assets, attackers, entry points), the security design, and the
complete Security Coverage Matrix linking each attack taught in the course to its root cause, the
defense in SecureShop, where it is in the code, and the evidence.

Course topics covered: business logic flaws (Labs 1, 2), authentication and broken 2FA logic (Lab 3),
anomaly behaviour detection (Lab 4), location, time and TOTP (Lab 5), password hashing (Lab 6),
authorization models (Lab 7), SAML single sign-on (Lab 8), static and dynamic scanning (Lab 9),
plus SQL injection, XSS, CSRF, IDOR and session management.

## 2. Architecture

```
 Browser (Bootstrap 5, no inline JS/CSS)
   |  session cookie: signed, HttpOnly, SameSite=Lax, 1 hour     CSRF token on every POST
   v
 Flask app  run.py -> secureshop/__init__.py
   |-- before each request: load_user() -> g.user (disabled accounts are logged out)
   |-- after each request : CSP and other security headers
   |-- auth.py, mfa.py, account.py   identity: register, login, 2FA, risk score, profile
   |-- shop.py, orders.py            catalogue, cart, coupons, checkout, orders
   |-- admin.py                      users, roles, credit, products, coupons, security log
   |-- saml.py                       SAML Service Provider
   |-- security.py                   RBAC permission map and decorators
   v
 db.py (sqlite3, ? placeholders only) -> instance/secureshop.db
                                      ^
 mocksaml.com (SAML IdP) --signed SAMLResponse via the browser--> /saml/acs
```

**Trust boundaries.** (1) Browser to Flask: everything in a request is attacker-controlled, including
hidden fields, cookies other than the signed session, headers such as `X-Forwarded-For`, and the
order of requests. (2) IdP to Flask: a SAMLResponse is trusted only after its signature and conditions
are checked. (3) Flask to SQLite: only fixed SQL text with `?` placeholders crosses it.

### 2.1 Database

| Table | What it stores | Security rules |
|---|---|---|
| `users` | email, name, password hash, role, active, auth source, credit, failed logins, TOTP secret, 2FA state | email UNIQUE, role in an allow-list (CHECK), `store_credit >= 0`, last TOTP step stored to stop code reuse |
| `products` | name, description, category, price, stock, active | `price > 0`, `stock >= 0`; deleted products are hidden, not removed |
| `coupons` / `coupon_uses` | codes, % off, max uses, owner; who used which coupon | one use per user per coupon (primary key) |
| `newsletter` | subscribed emails | one subscription per email |
| `orders` / `order_items` | orders and the unit price at purchase time | `total >= 0`, `quantity > 0` |
| `login_events` | every login that passed the password: IP, hour, risk reasons, result | read by the risk score and the admin security log |
| `saml_requests` | every SAML AuthnRequest id we sent | used once, valid 5 minutes |

## 3. Threat model

### 3.1 Assets

| Asset | Why it matters |
|---|---|
| User accounts, passwords and 2FA secrets | Account takeover lets an attacker spend credit and see orders |
| Store credit | Real money inside the shop |
| Orders and order history | Private data |
| Coupon codes | Free money if reused, guessed, stacked or used by the wrong person |
| Admin and staff access | Full control over users, roles, credit, prices and coupons |
| Product prices and stock | Changing them causes direct losses |
| Session cookie and SECRET_KEY | Whoever holds them is the user / can forge any session |
| Trust in the SAML IdP | A forged assertion would be a login as anyone |

### 3.2 Attackers

| Attacker | Capability |
|---|---|
| Anonymous visitor | Every public page and form, Burp to edit any request |
| Logged-in customer | Everything above plus account, cart, checkout; tries to reach other users' data or admin functions |
| Staff member | Products and coupons; tries to reach user management or raise their own role |
| Attacker with a stolen password | Knows one user's password but not their phone (2FA) or their usual login pattern |
| Malicious website | Makes the victim's browser send requests (CSRF) or frames our pages (clickjacking) |
| Malicious or fake IdP user | Can log in at mocksaml.com with any email and any role, and can replay or edit SAMLResponses |

### 3.3 Entry points

| # | Entry point | Who | Possible attacks | Defense |
|---|---|---|---|---|
| 1 | `GET /?q=&category=` | anyone | SQLi, reflected XSS | `?` placeholders, autoescape, 100-char limit |
| 2 | `GET /product/<id>` | anyone | SQLi, hidden products | `<int:id>`, placeholder, `is_active = 1` |
| 3 | `POST /cart/add`, `/cart/update`, `/cart/remove` | anyone | negative/huge quantity, CSRF | whole number 1 to stock, CSRF token |
| 4 | session cookie `cart` | anyone | tampering | signed cookie; checkout re-checks quantity and takes prices from the DB |
| 5 | `POST /auth/register` | anyone | SQLi, stored XSS, truncation (Lab 2.2), weak passwords | placeholders, autoescape, reject long input, 8 to 128 char password |
| 6 | `GET /auth/confirm/<token>` | anyone | guessing tokens | 32-byte random token, single use |
| 7 | `POST /auth/login` | anyone | brute force, enumeration, fixation, stolen password at odd hours | lockout after 5, same message, `session.clear()`, risk score |
| 8 | `POST /auth/2fa` | half-logged-in | Lab 3.1 user swap, code brute force, code replay, skipping the step | pending user in signed session, 5 tries then lock, last step stored, `user_id` set only after the code |
| 9 | `GET/POST /auth/2fa/setup` | logged-in | turning off a victim's 2FA with a stolen session, reading the secret | needs a valid code to enable or disable; secret kept server-side and shown only during setup |
| 10 | `GET /saml/login`, `POST /saml/acs` | anyone | forged, tampered, replayed or unsolicited assertions, account takeover by email | signature, issuer, audience, time, recipient, one-time InResponseTo, no linking to password accounts, IdP role ignored |
| 11 | `POST /account/` | logged-in | stored XSS, IDOR | autoescape, `WHERE id = g.user.id` |
| 12 | `POST /newsletter` | logged-in | coupon farming | one subscription per email, coupon owned by the user, single use |
| 13 | `POST /orders/checkout` | logged-in | price tamper, coupon reuse/stacking, overspending, race | DB prices, one coupon per order, `coupon_uses` PK, credit check + deduction in one transaction |
| 14 | `GET /orders/<id>` | logged-in | IDOR | `WHERE id = ? AND user_id = ?` → 404 |
| 15 | `/admin/users/*` | admin | privilege escalation, CSRF, bad values | `manage_users` permission + 2FA, role allow-list, no self-change, credit range check, CSRF |
| 16 | `/admin/products*`, `/admin/coupons*` | staff, admin | customer access, bad values | `manage_products` / `manage_coupons` + 2FA, length and range checks |
| 17 | `/admin/security-log` | admin | data leak to staff | `view_security_log` permission |
| 18 | Response headers | anyone | XSS, clickjacking, MIME sniffing, caching | CSP, X-Frame-Options DENY, nosniff, no-store |

### 3.4 STRIDE summary

| Threat | Example in SecureShop | Main defenses |
|---|---|---|
| Spoofing | stolen password, forged SAML assertion, Lab 3.1 user swap | hashing, lockout, TOTP, risk score, SAML signature checks |
| Tampering | price, quantity, coupon, role or SAML email edited in Burp | server-side values from the DB, allow-lists, XML signature |
| Repudiation | "that login was not me" | `login_events` table, security log, recent sign-ins on the account page |
| Information disclosure | other users' orders, password hashes via SQLi, cached pages | ownership checks, placeholders, no-store, generic errors |
| Denial of service | locking accounts on purpose | admin unlock; lockout is per account, not per IP (trade-off noted in section 6) |
| Elevation of privilege | customer → staff → admin, IdP role "admin" | RBAC permission map, default deny, no self role change, SAML users stay customers |

## 4. Security design by course topic

### 4.1 Business logic (Labs 1 and 2)
The server never trusts a value that the server already knows. Prices, totals and coupon discounts are
read from the database at checkout. Quantity must be a whole number from 1 to the current stock, checked
when adding to the cart and again at checkout. Only one coupon can be applied to one order, so coupons
cannot be stacked or alternated (Lab 2.1). Long input is rejected, never silently cut (Lab 2.2). Checkout
is one POST that validates the cart, the coupon and the credit and writes the order in one `BEGIN
IMMEDIATE` transaction, so no step can be skipped or reordered (Lab 2.3).

### 4.2 Authentication and 2FA (Labs 3 and 6)
Passwords are hashed with Werkzeug's salted hash (Lab 6). Five wrong passwords lock the account until an
admin unlocks it, and the error message is the same for an unknown email and a wrong password. After a
correct password, a user with 2FA is **not** logged in: the signed session holds `mfa_user_id`, which the
browser cannot change without the SECRET_KEY. This is the exact fix for Lab 3.1, where the user being
verified was a plain `verify=` cookie. Wrong codes are counted in the database (so replaying an older
cookie does not reset them), and five wrong codes lock the account, which stops the Intruder brute force
of Lab 3.1. `user_id` is set only after a correct code, so browsing to `/account/` after the password
step still asks for a login.

### 4.3 TOTP, location and time (Lab 5)
TOTP follows RFC 6238: HMAC-SHA1 of the 30-second step, 6 digits, one step of clock drift allowed each
way. The last accepted step is stored, so a code that was seen once cannot be used again. Codes are
compared with `hmac.compare_digest`. The secret (160 bits) is stored on the server and shown once as a
QR code. Turning 2FA off requires a valid code. Lab 5's time policy is implemented as the login-hour
window [08:00, 22:00). Real geolocation is not available on a local network, so a new IP address stands
in for "far from home". Passkeys (FIDO2) were not implemented; see section 6.

### 4.4 Anomaly behaviour detection (Lab 4)
Every login that passes the password is written to `login_events`. With at least five past logins, the
z-score of the current hour against the user's history is computed (`|hour − mean| / std`, std floored
at 1). Above 3.0 is an anomaly, as in Lab 4. A risky login (anomaly, outside hours, or new IP) must pass
2FA; if the user has no 2FA, the login is blocked and logged. Admins see every event, with its risk
reasons, in Admin > Security log, and users see their last five sign-ins on the account page.

### 4.5 Authorization (Lab 7)
**RBAC:** three roles map to permissions in one place (`ROLE_PERMISSIONS` in `security.py`). Routes ask
for a permission, never a role name, and anything not listed is denied. **ABAC:** account attributes are
checked on every request: a disabled account is logged out immediately, and any permission that changes
the shop requires `totp_enabled`. **Ownership (DAC):** orders and profiles are always filtered by the
logged-in user's id. **Separation of duties:** an admin cannot change their own role or disable
themselves, and staff cannot manage users.

### 4.6 SAML single sign-on (Lab 8)
SecureShop is the Service Provider. It reads the IdP's certificate from its metadata and accepts a
SAMLResponse only if: the XML signature is valid (only the signed assertion is read afterwards, which
stops signature wrapping), the Issuer is the IdP, the Audience is us, NotBefore/NotOnOrAfter are valid,
the Recipient is our ACS URL, and InResponseTo matches a request id we stored less than 5 minutes ago
and that was never used. The last check stops both replay and unsolicited responses, and keeping the ids
in the database means the session cookie can stay `SameSite=Lax` (the Lab 8 code switched it to `None`).
Because mocksaml.com lets anyone type any email and role, a SAML login never logs into an existing
password account, and the IdP's role is ignored: SAML users are always customers.

### 4.7 Injection, XSS, CSRF and sessions
All SQL uses `?` placeholders. All output goes through Jinja autoescape and `|safe` is never used. A CSP
without `unsafe-inline` is the second layer against XSS. Flask-WTF checks a CSRF token on every POST,
and the session cookie is `HttpOnly` and `SameSite=Lax`. The session is cleared on every login
(fixation) and expires after one hour.

### 4.8 Scanning (Lab 9)
Bandit and Semgrep (with our own rules for SQL built from strings, `debug=True`, hard-coded secret keys,
`render_template_string` and `|safe`) report nothing in `secureshop/`; their only findings are in
`naive/`, which is vulnerable on purpose. OWASP ZAP baseline is run against the live site; its header
findings are fixed by the CSP, Permissions-Policy, Cache-Control and SRI on the Bootstrap CDN link.

## 5. Security Coverage Matrix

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
| Business logic: coupon stacking (Lab 2.1) | Apply `WELCOME10`, then the NEWS- coupon, then `WELCOME10` again to stack discounts | Each coupon only checked against the last one used | Only ONE coupon per order, read from the form at checkout, never kept in the session | `orders.py` `checkout()` | `evidence/coupon-stacking.png` |
| Business logic: exceptional input (Lab 2.2) | Register with a 300-character email that gets cut to `...@secureshop.local` | Input silently truncated by the DB | Too-long input is rejected, not cut: email ≤ 254, name ≤ 50, password 8 to 128 | `auth.py` `register()` | `evidence/long-email.png` |
| Business logic: workflow (Lab 2.3) | Skip checkout and open the confirmation page, or replay the checkout POST | Steps trusted to happen in order | Checkout is one POST that does the whole order in one transaction; the order page only shows orders that exist and are yours | `orders.py` | `evidence/workflow.png` |
| 2FA broken logic (Lab 3.1) | After your own password, change who is being verified (`verify=carlos`) and brute force the code | User being verified kept in an editable cookie, unlimited code guesses | Pending user kept in the server-signed session; 5 wrong codes lock the account (counter in the DB); a code works only once | `auth.py` `login()`, `two_factor()` | `evidence/2fa-wrong-code.png`, `evidence/2fa-lockout.png` |
| 2FA: skip the second step (Lab 3) | Type the password, then browse straight to `/account/` | Logged in as soon as the password is right | `user_id` is only set after the code is right | `auth.py` `two_factor()` | `evidence/2fa-skip.png`, `evidence/2fa-setup.png` |
| TOTP (Lab 5) | Reuse a code you saw, or guess one | Static or reusable codes | RFC 6238 TOTP, 30 s window ±1, `totp_last_step` stops reuse, compare in constant time | `mfa.py` `verify()` | `evidence/totp-replay.png` |
| Anomaly detection (Lab 4) | Stolen password used at an unusual hour | Password is the only check | z-score of the login hour vs the user's last 50 logins (> 3 = anomaly) → needs 2FA, else blocked; all events in the security log | `mfa.py` `login_risk()`, `admin/security-log` | `evidence/anomaly-blocked.png` |
| Location / time policy (Lab 5) | Log in from a new place or at 03:00 | No context checks | Login hours 08 to 22 and new IP → step-up 2FA or block | `mfa.py` `login_risk()` | `evidence/new-ip-blocked.png` |
| Authorization: RBAC (Lab 7) | Staff user opens `/admin/users`, customer opens `/admin/products` | Admin link hidden, role not checked per action | Roles customer/staff/admin → permission map, `@permission_required` on every admin route, default deny | `security.py`, `admin.py` | `evidence/rbac-staff-403.png`, `evidence/rbac-admin-403.png` |
| Authorization: ABAC (Lab 7) | Disabled user keeps using an old session; admin without 2FA | Only checked at login | `is_active` checked on every request; admin work needs `totp_enabled` | `security.py` `load_user()`, `permission_required()` | `evidence/abac-disabled.png` |
| Privilege escalation via role form (Lab 7) | Send `role=superadmin`, or change your own role | Form value trusted | Allow-list of roles, cannot change your own role, SAML users stay customers | `admin.py` `set_role()` | `evidence/role-allowlist.png` |
| SAML: forged / tampered response (Lab 8) | Edit the email in the SAMLResponse, or sign it with your own key | Signature not checked, or unsigned parts read | XML signature checked with the IdP certificate; only the signed assertion is read | `saml.py` `validate()` | `evidence/saml-tampered.png` |
| SAML: replay / unsolicited (Lab 8) | Send the same SAMLResponse again, or one we never asked for | No InResponseTo check | InResponseTo must be a request id in `saml_requests`, < 5 min old, used once | `saml.py` `validate()` | `evidence/saml-replay.png`, `evidence/saml-login.png` |
| SAML: audience / expiry (Lab 8) | Response meant for another site, or an old one | Conditions ignored | Issuer, Audience, NotBefore, NotOnOrAfter, Recipient checked | `saml.py` `validate()` | `evidence/saml-audience.png` |
| SAML: account takeover by email (Lab 8) | `victim@example.com` has a password account; the attacker logs in at mocksaml.com as `victim@example.com` (mocksaml only allows its own domains, so `@secureshop.local` cannot be used there) | Accounts linked by email, IdP role trusted | SAML never logs into a password account; IdP roles ignored, SAML users are customers | `saml.py` `acs()` | `evidence/saml-takeover.png` |
| SAST (Lab 9) | Bandit + Semgrep on the code | SQL built from strings, secrets in code, debug on | No findings in `secureshop/`; the only findings are in `naive/` on purpose | `security-scans/` | `evidence/bandit.png`, `evidence/semgrep.png`, `security-scans/bandit-report.txt`, `semgrep-report.txt` |
| DAST: security headers (Lab 9) | ZAP baseline scan of the running site | Missing CSP, framing allowed, caching of private pages | CSP (no inline script/style), X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, Cache-Control no-store, SRI on Bootstrap | `__init__.py` `security_headers()`, `base.html` | `evidence/security-headers.png`, `evidence/zap-summary.png`, `security-scans/zap-report.html` |
| Secrets and debug (Lab 9) | Read the source for keys, trigger the debugger | Secret key in the file, `debug=True` | SECRET_KEY from the environment (random if missing), `debug=False` | `__init__.py`, `run.py` | `security-scans/bandit-report.txt` |

## 6. Known limits and trade-offs

| Limit | Why | What would fix it |
|---|---|---|
| Account lockout can be abused to lock out a user on purpose | Simple and stops brute force; admin can unlock | Time-based lockout or CAPTCHA |
| No real geolocation | Local network only; IP addresses are all private | GeoIP database in production |
| Passkeys (FIDO2/WebAuthn) not built | Time; TOTP covers the second factor | WebAuthn library and a passkey registration page |
| No HTTPS in the demo | Runs on localhost | Reverse proxy with TLS, then `SESSION_COOKIE_SECURE=1` and HSTS |
| SQLite | Course project size | PostgreSQL with a least-privilege DB user |
| No email server | Confirmation link is shown on screen | Send the link by email |

## 7. References

- PortSwigger Web Security Academy labs used in Labs 1 to 3.
- RFC 6238, TOTP: Time-Based One-Time Password Algorithm.
- OASIS SAML 2.0 Core and Profiles; signxml documentation.
- OWASP Cheat Sheets: Authentication, Session Management, CSRF, Content Security Policy.
- Bandit, Semgrep and OWASP ZAP documentation.
