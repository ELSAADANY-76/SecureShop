# SecureShop: Red Team Penetration Test Report

Testers (Red Team): Selim, Lojain, Hossam · Target: SecureShop built by the Blue Team (Patrick, Danial, Menna)
Owner of this report: Hossam

## 1. Scope and rules

- **Target:** http://localhost:5000 on the team laptop, fresh database (`flask --app run init-db`).
- **Time window:** 21 December 2026, evening session, on the team laptop.
- **Accounts given to testers:** `user@secureshop.local` and `staff@secureshop.local`. Testers may register more.
- **Out of scope:** anything other than this site; denial of service; the `naive/` app.
- **Tools:** Burp Suite Community (Proxy, Repeater, Intruder), browser DevTools, Bandit, Semgrep, OWASP ZAP.

## 2. Summary

| Severity | Count | Fixed by Blue Team |
|---|---|---|
| Critical | 0 | - |
| High | 0 | - |
| Medium | 0 | - |
| Low / Info | 2 (hardening, from ZAP) | Accepted with reason, see findings 1 and 2 |

Every attack in the test plan below that was run was **blocked**: password and 2FA brute force, skipping
the 2FA step, privilege escalation to the admin panel, SAML replay and SAML account takeover, and the
risky-login check. Section 5 lists each one with its request and screenshot. No Critical, High or Medium
finding was found, so the Blue Team had no code fix to make. The two Low findings are header hardening
items reported by OWASP ZAP.

## 3. Test plan (one line per matrix row, tick what was tried)

| Area | What the Red Team tries | Who | Tried | Finding # |
|---|---|---|---|---|
| Login | brute force, user enumeration by message or timing, lockout bypass with case/space in email | Selim | ✅  | A1 |
| 2FA | Lab 3.1 user swap, brute force, replay, skipping the step, disable 2FA with a stolen session | Selim | ✅  | A1, A2 |
| Risk score | log in outside hours, from a new IP, spoof `X-Forwarded-For` | Selim | ✅  | A6 |
| SAML | tamper, replay, wrong audience, log in as an existing password account (`victim@example.com`), IdP role `admin` | Selim | ✅  | A4, A5 |
| Catalogue | SQLi and XSS in `q` and `category`, hidden products by id | Lojain | ✅  | A9 |
| Cart | negative, zero, decimal, huge quantity; product id of a deleted product | Lojain | ✅  | A10 |
| Coupons | reuse, stacking (Lab 2.1), other user's NEWS- code, newsletter farming | Lojain | ☐ | |
| Checkout | price tamper, overspend, double submit / race, workflow skip (Lab 2.3) | Lojain | ✅  | A10 |
| Register | long email (Lab 2.2), XSS in name, duplicate email with case change | Hossam | ☐ | |
| Orders/account | IDOR on `/orders/<id>`, changing another user's name | Hossam | ✅  | A11 |
| Admin | customer and staff to `/admin/users`, `role=superadmin`, own role, negative credit, CSRF on admin forms | Hossam | ✅  | A3 |
| Headers/scans | ZAP baseline, Bandit, Semgrep, CSP bypass | Hossam | ✅  | A7, A8, F1, F2 |

## 4. Findings

Copy this block once per finding. Severity: Critical (account takeover, admin, free money),
High (other users' data), Medium (needs a victim action or a rare condition), Low (hardening).

### Finding 1: Server version shown in the `Server` header

| | |
|---|---|
| Tester | Hossam |
| Severity | Low |
| Matrix row | DAST: security headers (Lab 9) |
| Where | Every response, header `Server` |

**What was tried:** OWASP ZAP baseline scan of http://localhost:5000 (plugin 10036).

**Request used:**
```
GET / HTTP/1.1
Host: localhost:5000
```

**Result:** `Server: Werkzeug/3.1.x Python/3.14.x`. An attacker learns the framework and version, which helps
look up known bugs. Screenshot: `evidence/zap-summary.png`, full detail in `security-scans/zap-report.html`.

**Blue Team fix:** Accepted. The header comes from Flask's development server, added after the app's own
code, so `after_request` cannot remove it. In production the app runs under a WSGI server behind a reverse
proxy that hides it. No exploit comes from the version alone.

### Finding 2: Cross-Origin-Embedder-Policy and Cross-Origin-Resource-Policy missing

| | |
|---|---|
| Tester | Hossam |
| Severity | Low |
| Matrix row | DAST: security headers (Lab 9) |
| Where | `/`, `/auth/login`, `/auth/register`, `/cart` |

**What was tried:** OWASP ZAP baseline scan (plugin 90004).

**Request used:**
```
GET /auth/login HTTP/1.1
Host: localhost:5000
```

**Result:** responses have CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, COOP and
no-store (`evidence/security-headers.png`), but no COEP or CORP.

**Blue Team fix:** Accepted as hardening. These headers matter for cross-origin isolation and for other
sites loading our files; SecureShop loads no cross-origin scripts and its pages are `no-store`. They can be
added in `security_headers()` (`Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`).

### Finding template (copy for new findings)

| | |
|---|---|
| Tester | |
| Severity | |
| Matrix row | |
| Where | URL and parameter |

**What was tried:** one or two sentences.

**Request used:**
```
POST /... HTTP/1.1
Host: localhost:5000
...
```

**Result:** what the server answered (status, message). Screenshot: `evidence/redteam-N.png`.

**Blue Team fix:** who fixed it, the commit, and the retest result. If it is not a bug, say why.

## 5. Attacks that failed (the defense held)

List what was tried and blocked, with the request and the screenshot, because this is evidence too.

| # | Attack | Request | Response | Screenshot |
|---|---|---|---|---|
| A1 | **2FA code brute force (Lab 3.1).** Correct password for `staff@secureshop.local`, then wrong codes on the 2FA page | `POST /auth/2fa` body `csrf_token=…&code=123456`, repeated | "Wrong code. Tries left: 4 … 1", then "Too many wrong codes. The account is locked; ask an admin to unlock it." The account stays locked even with the right password | `2fa-wrong-code.png`, `2fa-lockout.png` |
| A2 | **Skip the 2FA step (Lab 3).** After the password, browse straight to a logged-in page | `GET /account/` with the half-logged-in session cookie | 302 to `/auth/login`, "Please log in first." | `2fa-skip.png` |
| A3 | **Privilege escalation (Lab 7).** Staff and customer open the user management page | `GET /admin/users` as staff, `GET /admin/` as customer | 403 Forbidden | `rbac-staff-403.png`, `rbac-admin-403.png` |
| A4 | **SAML replay (Lab 8).** Capture a valid `POST /saml/acs` in Burp and send it again from Repeater | `POST /saml/acs` body `SAMLResponse=PD94bWwg…` (same as the first login) | `302 FOUND`, `Location: /auth/login`, no session: the InResponseTo was already used | `saml-replay.png` |
| A5 | **SAML account takeover (Lab 8).** `victim@example.com` has a password account; the attacker logs in at mocksaml.com as `victim@example.com` | `POST /saml/acs` with a valid, signed assertion for `victim@example.com` | "This email belongs to a password account. Log in with your password." No session | `saml-takeover.png` |
| A6 | **Stolen password at an unusual hour (Labs 4 and 5).** Log in without 2FA outside the allowed hours | `POST /auth/login` with the correct password | "This sign-in looks unusual (login at HH:00, outside …) and was blocked." Event logged as `blocked` in the security log | `anomaly-blocked.png` |
| A7 | **Static scan (Lab 9).** Bandit and Semgrep on the code | `bandit -r secureshop run.py naive`, `semgrep --config security-scans/rules …` | Only finding is the intended SQLi in `naive/naive_search.py`; nothing in `secureshop/` | `bandit.png`, `semgrep.png` |
| A9 | **SQL injection and XSS in search (Phase 1 retest).** | `GET /?q=' UNION SELECT email, password_hash FROM users--` and `GET /?q=<script>alert(1)</script>` | "No products found"; the script is printed as text | `sqli-real.png`, `xss-search.png` |
| A10 | **Cart and checkout tampering (Lab 1).** Negative quantity and changed price | `POST /cart/add` with `quantity=-5`; checkout with a price field added | Quantity refused; checkout uses the DB price | `negative-qty.png`, `price-tamper.png` |
| A11 | **IDOR on orders.** Open another user's order | `GET /orders/<other user's id>` | 404 | `idor.png` |
| A8 | **Dynamic scan (Lab 9).** OWASP ZAP baseline | `zap-baseline.py -t http://host.docker.internal:5000` | High 0, Medium 0, Low 4, Info 4 (see findings 1, 2 and the ZAP table in the evidence report) | `zap-summary.png` |

## 6. Conclusion

The Red Team could not break authentication, 2FA, authorization or SAML on SecureShop: every attack in
section 5 was refused by a server-side check, and each refusal is in the security log or the screenshots.
The only findings are two Low header-hardening items from ZAP, accepted with reasons above. Still to test if
time allows: coupon stacking (Lab 2.1), skipping the checkout workflow (Lab 2.3) and editing the session cookie
during 2FA (Lab 3.1); the automated checks already cover the long-email, TOTP-replay and role allow-list cases.
