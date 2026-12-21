# SecureShop: Attack Evidence Report

Owner: Menna · Phase 2 · Every attack taught in the course, tried against SecureShop, with proof that it fails.

**How to read this.** Each section is one row of the Security Coverage Matrix. *Naive* is where the attack
works (the `naive/` app, the PortSwigger lab, or the lab script from class). *SecureShop* is the same attack
on our site. Screenshots are in `docs/evidence/`. Take each one in Burp (Proxy > HTTP history, or Repeater)
so the request and the response are both visible.

Setup for every test: `flask --app run init-db`, `python run.py`, Burp proxy on, browse http://localhost:5000.

| # | Attack | Naive evidence | SecureShop result | Screenshot | Done |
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
| 16 | Long email truncation (Lab 2.2) | PortSwigger Lab 2.2 | rejected, "max 254" | `long-email.png` | ☐ |
| 17 | Skip workflow step (Lab 2.3) | PortSwigger Lab 2.3 | 404 / redirect | `workflow.png` | ☐ |
| 18 | 2FA user swap (Lab 3.1) | PortSwigger Lab 3.1 | session cookie edit → refused | `2fa-tamper.png` | ☐ |
| 19 | 2FA code brute force (Lab 3.1) | PortSwigger Lab 3.1 | locked after 5 codes | `2fa-bruteforce.png` | ☐ |
| 20 | Skip 2FA step | | `/account/` → login | `2fa-skip.png` | ☐ |
| 21 | TOTP replay (Lab 5) | | "Wrong code" | `totp-replay.png` | ☐ |
| 22 | Unusual-hour login (Lab 4) | Lab 4 script | blocked / 2FA | `anomaly-blocked.png` | ☐ |
| 23 | New IP / outside hours (Lab 5) | Lab 5 script | blocked / 2FA | `new-ip-blocked.png` | ☐ |
| 24 | Staff → user management (Lab 7) | Lab 7 script | 403 | `rbac-staff-403.png` | ☐ |
| 25 | Disabled user keeps session (Lab 7) | | logged out | `abac-disabled.png` | ☐ |
| 26 | `role=superadmin` / own role (Lab 7) | | "Unknown role" / refused | `role-allowlist.png` | ☐ |
| 27 | Tampered SAMLResponse (Lab 8) | Lab 8 without signature check | rejected | `saml-tampered.png` | ☐ |
| 28 | Replayed SAMLResponse (Lab 8) | | rejected | `saml-replay.png` | ☐ |
| 29 | SAML login as admin email (Lab 8) | | "belongs to a password account" | `saml-takeover.png` | ☐ |
| 30 | Bandit + Semgrep (Lab 9) | findings in `naive/` | none in `secureshop/` | `security-scans/*.txt` | ✅ |
| 31 | ZAP baseline (Lab 9) | ShopLite v1 | headers present | `security-scans/zap-report.html` | ☐ |

The automated checks in `tests/check_app.py` and `tests/check_saml.py` run most of these attacks
in code. Run them and screenshot the PASS lines as extra evidence (`tests-pass.png`).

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
4. Takeover: at mocksaml.com use the email `admin@secureshop.local`. **Result:** "This email belongs to a password account".

### 31. ZAP baseline (Lab 9)
Run the Docker command from the README with the site running. Save `zap-report.html` in `security-scans/`
and screenshot the summary. Any remaining warning goes in the table below with the reason.

| ZAP alert | Risk | Fixed / accepted | Why |
|---|---|---|---|
| | | | |
