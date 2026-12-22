# SecureShop: Attack Evidence Report

Owner: Menna · Phase 2 · Every attack taught in the course, tried against SecureShop, with proof that it fails.

**✅** = screenshot in `docs/evidence/`. **✅ test** = proven by the automated check named in the row (screenshot can be added). **☐** = screenshot still to take.

**How to read this.** Each section is one row of the Security Coverage Matrix. *Naive* is where the attack
works (the `naive/` app, the PortSwigger lab, or the lab script from class). *SecureShop* is the same attack
on our site. Screenshots are in `docs/evidence/`. Take each one in Burp (Proxy > HTTP history, or Repeater)
so the request and the response are both visible.

Setup for every test: `flask --app run init-db`, `python run.py`, Burp proxy on, browse http://localhost:5000.

| # | Attack | Naive evidence | SecureShop result | Evidence | Done |
|---|---|---|---|---|---|
| 1 | SQL injection in search | `sqli-naive.png` | "No products found" | `sqli-real.png` | ✅ |
| 2 | Reflected XSS in search | Lab / naive | script shown as text | `xss-search.png` | ✅ |
| 3 | Stored XSS in name | Lab / naive | script shown as text | `xss-name.png` | ✅ |
| 4 | CSRF (remove token) | Lab | 400 Bad Request | `csrf.png` | ✅ |
| 5 | IDOR on `/orders/<id>` | Lab | 404 | `idor.png` | ✅ |
| 6 | Customer opens `/admin/` | Lab | 403 | `admin-403.png` | ✅ |
| 7 | Password brute force | Lab | locked after 5 | `lockout.png` | ✅ |
| 8 | Read password hashes | Lab 6 | salted hashes only | `hashes.png` | ✅ |
| 9 | Session cookie flags | | HttpOnly, SameSite=Lax | `cookie-flags.png` | ✅ |
| 10 | Negative / huge quantity (Lab 1) | PortSwigger Lab 1 | rejected | `negative-qty.png` | ✅ |
| 11 | Price tamper (Lab 1) | PortSwigger Lab 1 | DB price used | `price-tamper.png` | ✅ |
| 12 | Coupon reuse | | "invalid or already used" | `coupon-reuse.png` | ✅ |
| 13 | Spend more than credit | | "not enough store credit" | `no-credit.png` | ✅ |
| 14 | Newsletter farming | | "already subscribed" | `newsletter-once.png` | ✅ |
| 15 | Coupon stacking (Lab 2.1) | PortSwigger Lab 2.1 | one coupon per order | `coupon-stacking.png` | ☐ |
| 16 | Long email truncation (Lab 2.2) | PortSwigger Lab 2.2 | rejected, "max 254" | `long-email.png` · automated: `check_app.py` "long email rejected" | ✅ test |
| 17 | Skip workflow step (Lab 2.3) | PortSwigger Lab 2.3 | 404 / redirect | `workflow.png` | ☐ |
| 18 | 2FA user swap (Lab 3.1) | PortSwigger Lab 3.1 | session cookie edit → refused | `2fa-tamper.png` | ☐ |
| 19 | 2FA code brute force (Lab 3.1) | PortSwigger Lab 3.1 | "Wrong code. Tries left", then locked after 5 codes | `2fa-wrong-code.png`, `2fa-lockout.png` | ✅ |
| 20 | Skip 2FA step | | `/account/` → login | `2fa-skip.png` | ✅ |
| 21 | TOTP replay (Lab 5) | | "Wrong code" | `totp-replay.png` · automated: `check_app.py` "replayed code rejected" | ✅ test |
| 22 | Unusual-hour login (Lab 4) | Lab 4 script | blocked / 2FA | `anomaly-blocked.png` | ✅ |
| 23 | New IP / outside hours (Lab 5) | Lab 5 script | blocked / 2FA | `anomaly-blocked.png` (hours) · automated: `check_app.py` "new IP without 2fa blocked" | ✅ test |
| 24 | Staff → user management (Lab 7) | Lab 7 script | 403 | `rbac-staff-403.png`, `rbac-admin-403.png` | ✅ |
| 25 | Disabled user keeps session (Lab 7) | | logged out | `abac-disabled.png` · automated: `check_app.py` "disabled account logged out" | ✅ test |
| 26 | `role=superadmin` / own role (Lab 7) | | "Unknown role" / refused | `role-allowlist.png` · automated: `check_app.py` "role allow-list", "cannot change own role" | ✅ test |
| 27 | Tampered SAMLResponse (Lab 8) | Lab 8 without signature check | rejected | `tests-saml.png` ("tampered email rejected", "attacker-signed response rejected") | ✅ test |
| 28 | Replayed SAMLResponse (Lab 8) | | 302 to `/auth/login`, rejected | `saml-replay.png` | ✅ |
| 29 | SAML login as an existing password account (`victim@example.com`) (Lab 8) | | "This email belongs to a password account" | `saml-takeover.png` | ✅ |
| 30 | Bandit + Semgrep (Lab 9) | findings in `naive/` | none in `secureshop/` | `bandit.png`, `semgrep.png`, `security-scans/*.txt` | ✅ |
| 31 | ZAP baseline (Lab 9) | ShopLite v1 | High 0, Medium 0, Low 4, Info 4 | `zap-summary.png`, `security-headers.png`, `security-scans/zap-report.html` | ✅ |

Extra screenshots for working features: `2fa-setup.png` (QR setup), `saml-login.png` (SAML login works),
`admin-credit.png` (admin adds store credit).

The automated checks in `tests/check_app.py` and `tests/check_saml.py` run most of these attacks
in code. `tests-saml.png` shows the 8 SAML checks passing. Run `check_app.py` between 08:00 and 22:00,
or set `LOGIN_HOUR_START=0` and `LOGIN_HOUR_END=24` first, because outside those hours the site
(correctly) blocks logins without 2FA.

## How to reproduce the new attacks (Phase 2)

### 15. Coupon stacking (Lab 2.1)
1. Log in as `user@secureshop.local`, subscribe to the newsletter to get a NEWS- coupon, add a product.
2. At checkout, in Burp Repeater send the POST with `coupon=WELCOME10`, then edit the body to
   `coupon=WELCOME10&coupon=NEWS-XXXX`.
3. **Result:** only the first value is read and only one discount is applied. The order page shows one coupon.

### 16. Long email truncation (Lab 2.2)
1. Register with `aaaa…(250 a's)…@secureshop.local.attacker.com` (over 254 characters). Use Burp, because the form has `maxlength`.
2. **Result:** "Enter a valid email (max 254 characters)". No account is created.

### 17. Skip a workflow step (Lab 2.3)
1. Log in, open `/orders/999` (an order that does not exist) and `/orders/<another user's id>`.
2. Replay a finished checkout POST in Repeater after the cart is empty.
3. **Result:** 404 for the orders; "Your cart is empty" for the replay. Nothing is charged twice.

### 18. 2FA user swap (Lab 3.1)
1. Turn on 2FA for `user@secureshop.local` (Account > Manage). Log out.
2. Log in with the password. In Burp, look at the `Set-Cookie: session=` value. There is no `verify=` cookie.
3. Try to change the session cookie (any character) and send `GET /auth/2fa`.
4. **Result:** the signature breaks, Flask drops the session, and you are sent back to the login page.

### 19. 2FA brute force (Lab 3.1)
1. After the password step, send `POST /auth/2fa` to Intruder with `code` as the payload, numbers 000000 to 000010.
2. **Result:** "Tries left: 4 … 1", then "Too many wrong codes. The account is locked". The 6th request goes to login.
   Admin > Users shows the account as locked.

### 20. Skip the 2FA step
1. After the password step, browse straight to `/account/`.
2. **Result:** "Please log in first". You are not logged in until the code is right.

### 21. TOTP replay (Lab 5)
1. Log in with a code. Log out and log in again within 30 seconds with the same code.
2. **Result:** "Wrong code". Each code works once.

### 22 and 23. Risky login (Labs 4 and 5)
1. As admin, set `LOGIN_HOUR_START=23` before starting the app (PowerShell: `$env:LOGIN_HOUR_START=23; python run.py`) so now is "outside hours".
2. Log in as `staff@secureshop.local` (no 2FA). **Result:** "This sign-in looks unusual (login at HH:00, outside 23-22) and was blocked".
3. Log in as a user with 2FA: the code is asked as usual.
4. New IP: start with `$env:HOST="0.0.0.0"; python run.py`, log in once from the laptop, then from a phone on the same Wi-Fi at http://<laptop IP>:5000. **Result:** "new IP address" in the message and in Admin > Security log.

### 24 to 26. Authorization (Lab 7)
1. Log in as staff, open `/admin/users`. **Result:** 403.
2. As admin, disable the test user while they are logged in in another browser. Their next click goes to the login page.
3. In Repeater, send `POST /admin/users/3/role` with `role=superadmin`. **Result:** "Unknown role". Send it for your own id: "You cannot change your own role".

### 27 to 29. SAML (Lab 8)
1. Click *Log in with SAML*, log in at mocksaml.com. Catch the `POST /saml/acs` in Burp.
2. Tampered: Base64-decode `SAMLResponse`, change the email, encode it again, forward. **Result:** "Single sign-on login was rejected" (the terminal shows "Digest mismatch").
3. Replay: send the original, valid request again from Repeater. **Result:** rejected ("already used InResponseTo").
4. Takeover: register a normal password account `victim@example.com` and confirm it. Then click *Log in with SAML*
   and at mocksaml.com log in as `victim@example.com` (mocksaml only accepts its own domains such as `example.com`,
   so `admin@secureshop.local` cannot be typed there; the defense is the same). **Result:** "This email belongs to a
   password account. Log in with your password." No session is created.

### 31. ZAP baseline (Lab 9)
Run the Docker command from the README with the site running. Save `zap-report.html` in `security-scans/`
and screenshot the summary. Any remaining warning goes in the table below with the reason.

Result: **High 0, Medium 0, Low 4, Informational 4** (`zap-summary.png`).

| ZAP alert (plugin id) | Risk | Fixed / accepted | Why |
|---|---|---|---|
| Server leaks version via `Server` header (10036) | Low | Accepted | The header (`Werkzeug/x Python/x`) is added by Flask's development server after our code runs, so the app cannot remove it. In production a WSGI server (Waitress/Gunicorn) behind a proxy would hide it. Knowing the version gives no exploit on its own. |
| Cross-Origin-Embedder-Policy missing (90004) | Low | Accepted | COEP only matters for pages that need cross-origin isolation (SharedArrayBuffer). SecureShop loads no cross-origin scripts and already sends CSP, X-Frame-Options and COOP. Can be added as `require-corp` because the Bootstrap link already has `crossorigin`. |
| Cross-Origin-Resource-Policy missing (90004) | Low | Accepted | Stops other sites embedding our files. Our pages are HTML and `no-store`; nothing secret is loaded as an image or script. Can be added as `same-origin` later. |
| Big redirect on `/saml/login` (10044) | Low | Accepted, false positive | The redirect body only repeats the `Location` URL, which holds the SAMLRequest (our own AuthnRequest: an id, time and our URLs). It carries no user data or secrets; the browser sees the same URL anyway. |
| User-controllable HTML attribute (10031) | Info | Not a vulnerability | `q` and `category` are put back in the search box `value=` and the `<option>`; ZAP flags this only as a place to test. Jinja autoescape encodes `"` and `<`, and `xss-search.png` shows the payload printed as text. The CSP blocks inline scripts as a second layer. |
| Authentication request identified (10111) | Info | Not a vulnerability | ZAP found the login form. Informational only. |
| Session management response identified (10112) | Info | Not a vulnerability | ZAP found our session cookie. It is HttpOnly and SameSite=Lax (`cookie-flags.png`). |
| Non-storable content (10049) | Info | Intended | We send `Cache-Control: no-store` on purpose so pages with credit, orders and the 2FA key are never cached. |
