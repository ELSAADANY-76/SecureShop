# SecureShop

CET431 Software Security project, Fall 2026. A small e-commerce site built to resist the attacks
covered in the course: business logic (Labs 1-2), authentication and 2FA (Lab 3), anomaly
detection (Lab 4), location/time/TOTP (Lab 5), password hashing (Lab 6), authorization models (Lab 7),
SAML single sign-on (Lab 8), and SAST/DAST scanning (Lab 9), plus SQL injection, XSS, CSRF and IDOR.

## Setup (Windows PowerShell)

```
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
flask --app run init-db
python run.py
```

macOS / Linux: `source venv/bin/activate` instead of the second line.

Open **http://localhost:5000** (use `localhost`, not `127.0.0.1`, so SAML sends you back to the same site).

`flask --app run init-db` deletes and recreates the database. Run it again after pulling schema changes.

Optional environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `SECRET_KEY` | random at each start | Key that signs the session cookie. Set it so logins survive a restart. |
| `LOGIN_HOUR_START` / `LOGIN_HOUR_END` | 8 / 22 | Normal login hours. Outside them a login needs 2FA. |
| `SAML_BASE_URL` | http://localhost:5000 | Our address, as the IdP sees it. |
| `SAML_IDP_METADATA` | https://mocksaml.com/api/saml/metadata | Identity provider metadata. |
| `SESSION_COOKIE_SECURE` | off | Set to `1` when running over HTTPS. |

## Test accounts

| Role | Email | Password | Notes |
|---|---|---|---|
| Admin | admin@secureshop.local | Admin#2026pass | Must turn on 2FA at first visit to the admin panel |
| Staff | staff@secureshop.local | Staff#2026pass | Products and coupons only, needs 2FA too |
| User | user@secureshop.local | User#2026pass | 500.00 EGP store credit |

For 2FA, scan the QR code with Google Authenticator or Microsoft Authenticator.
An admin can reset another user's 2FA and unlock locked accounts from **Admin > Users**.

**SAML login:** click *Log in with SAML* on the login page. mocksaml.com accepts any email and password.
SAML users are always customers and can never log into a password account with the same email.

## Architecture (one page)

```
 Browser (Bootstrap 5, no inline JS/CSS)
   |  session cookie: signed, HttpOnly, SameSite=Lax, 1 hour     CSRF token on every POST
   v
 Flask app  run.py -> secureshop/__init__.py
   |-- before each request: load_user() -> g.user (disabled accounts are logged out)
   |-- after each request : CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, no-store
   |
   |-- auth.py     register, confirm, login, 2FA step, 2FA setup, logout       (Patrick)
   |-- mfa.py      TOTP (RFC 6238) and the risky-login score                   (Patrick)
   |-- account.py  profile, own orders, recent sign-ins                        (Patrick)
   |-- shop.py     catalogue, search, product, cart, newsletter coupon         (Danial)
   |-- orders.py   checkout with store credit and coupon, order page           (Menna)
   |-- admin.py    users, roles, credit, products, coupons, security log       (Menna)
   |-- saml.py     SAML Service Provider: metadata, login, ACS                 (Selim)
   |-- security.py RBAC permission map, login_required, permission_required    (Selim)
   v
 db.py (sqlite3, ? placeholders only)  ->  instance/secureshop.db  (schema.sql + seed.py)
```

**Login flow:** password (hash check, lockout after 5) -> risk check (hours, z-score, new IP)
-> 2FA code if enabled (5 tries, one use per code) -> new session.
A risky login with no 2FA is blocked. Every login is written to `login_events` (Admin > Security log).

**Authorization:** `customer` (shop only), `staff` (products, coupons), `admin` (also users and the log).
Every admin route has `@permission_required(...)`. Hiding links is only for usability.

**Money:** stored as whole piasters (4500 = 45.00 EGP). Prices always come from the DB.
Checkout checks credit, takes it, creates the order and lowers stock in one transaction.

## Security checks

```
python tests/check_app.py      # 32 checks: roles, 2FA, lockout, risk, admin, checkout, CSRF
python tests/check_saml.py     # 8 checks with a fake IdP: forged, tampered, replayed, wrong audience
python -m pip install bandit semgrep
bandit -r secureshop run.py naive
semgrep --config security-scans/rules secureshop naive run.py
```

ZAP baseline (needs Docker Desktop, site running on port 5000):

```
docker run --rm -v ${PWD}/security-scans:/zap/wrk -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:5000 -r zap-report.html
```

The naive SQL injection demo is `python naive/naive_search.py` (port 5001). Do not deploy it.

## Documents

| File | What it is |
|---|---|
| `docs/security-design-report.md` | Threat model, design, and the full Security Coverage Matrix |
| `docs/security-matrix.md` | The matrix on its own (one row per attack) |
| `docs/attack-evidence-report.md` | How each attack was tried and the evidence that it fails |
| `docs/red-team-report.md` | Red Team penetration test of the Blue Team's site |
| `docs/evidence/` | Screenshots |
| `security-scans/` | Bandit, Semgrep and ZAP output, Semgrep rules |

## Who owns what

| Member | Team | Files |
|---|---|---|
| Selim | Red | skeleton, `__init__.py`, `db.py`, `schema.sql`, `security.py`, `saml.py`, README |
| Lojain | Red | `docs/threat-model.md`, `docs/design.md`, `docs/security-design-report.md` |
| Hossam | Red | `docs/security-matrix.md`, `docs/red-team-report.md`, `naive/`, `security-scans/` |
| Patrick | Blue | `auth.py`, `mfa.py`, `account.py` and their templates |
| Danial | Blue | `shop.py` (catalogue, cart, coupons, newsletter) and its templates |
| Menna | Blue | `orders.py`, `admin.py` and their templates, `docs/attack-evidence-report.md` |

## Libraries used (cited)

Flask, Flask-WTF (CSRF), Werkzeug (password hashing), qrcode (2FA QR code), signxml + lxml + requests
(SAML signature check, based on the Lab 8 code), Bootstrap 5 (CSS). TOTP follows RFC 6238.
Scanners: Bandit, Semgrep, OWASP ZAP.
